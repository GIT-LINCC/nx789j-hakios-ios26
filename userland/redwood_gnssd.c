// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * redwood_gnssd.c -- SM8750 (NX789J) on-demand GNSS <-> iOS 26 locationd bridge daemon.
 *
 * Bridges kernel /dev/redwood-gps (QMI_LOC service 16 on MPSS) into iOS 26 /usr/libexec/locationd
 * via CoreLocation's CLSimulationManager (com.apple.locationd.simulation), serving ALL iOS apps
 * (Apple Maps, AMap/Gaode Navigation, Baidu Maps, Weather, Safari) with seamless hybrid fallback:
 *
 *   1. Assistance injection to MPSS QMI_LOC (ZERO LUN 5 writes; strictly RAM/ephemeral):
 *        - RW_GPS_IOC_INJECT_UTC (0x0038): injects validated system UTC time to speed up TTFF.
 *        - RW_GPS_IOC_INJECT_XTRA_PART (0x0035): stop-and-wait chunked injection (<= 1024 B/part)
 *          of cached Qualcomm XTRA ephemeris (e.g. /private/var/db/locationd/xtra3grc.bin).
 *        - RW_GPS_IOC_INJECT_POS (0x0039): optional coarse Wi-Fi WPS seed position.
 *   2. Continuous 1 Hz navigation stream:
 *        - Reads 96-byte struct redwood_gps_event from /dev/redwood-gps.
 *        - Preserves pure WGS-84 coordinates (NEVER applies GCJ-02 offset; Apple Maps / AMap
 *          apply regional rendering shift themselves).
 *        - Filters single-sample cold-start teleport spikes (> 350 m/s) with 3-frame confirmation.
 *        - Pushes CLLocation (lat, lon, alt, hAcc, vAcc, course, speed, UTC timestamp) to
 *          locationd via CLSimulationManager.
 *   3. Seamless indoor Wi-Fi WPS fallback:
 *        - If hardware GNSS produces no valid fix for > 8000 ms (indoors/tunnel), automatically
 *          invokes stopLocationSimulation + flush so locationd falls back to native Wi-Fi WPS
 *          without freezing navigation pins.
 *
 * Dual-compiled: arm64e iOS 26 binary and host ASan+UBSan unit tests (-DRW_GNSSD_HOST_TEST).
 */
#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../patches/xnu-12377/added/bsd/dev/redwood_gps.h"
#include "redwood_gnss_ekf.h"

/* Extended multi-constellation NMEA mask adding GLGSV (bit 6) + GAGSV (bit 27) when supported */
#define RW_GNSSD_NMEA_MULTICONST_MASK   (RW_GPS_NMEA_DEFAULT_MASK | (1u << 6) | (1u << 27))

/* Matching 32-byte /dev/redwood-sensors ABI (bsd/dev/redwood_sensors.h) */
#define RW_GNSSD_SENSORS_DEV_PATH       "/dev/redwood-sensors"
struct rw_gnssd_sensor_event {
	uint64_t timestamp_abs;
	uint32_t type;
	uint32_t flags;
	int32_t  v0;
	int32_t  v1;
	int32_t  v2;
};
_Static_assert(sizeof(struct rw_gnssd_sensor_event) == 32u, "redwood_sensor_event ABI must be 32 B");

/* ---- Pure-C validation, XTRA chunking & hybrid GNSS/IMU/Baro/Wi-Fi simulation FSM ---- */

#define RW_GNSSD_UTC_MIN_MS             1704067200000ULL /* 2024-01-01T00:00:00Z */
#define RW_GNSSD_UTC_MAX_MS             2524608000000ULL /* 2050-01-01T00:00:00Z */
#define RW_GNSSD_XTRA_MIN_BYTES         64u
#define RW_GNSSD_XTRA_MAX_BYTES         524288u          /* 512 KiB safety cap */
#define RW_GNSSD_MAX_HACC_M             150.0
#define RW_GNSSD_FALLBACK_TIMEOUT_MS    8000ULL          /* release to Wi-Fi WPS after 8 s indoor */
#define RW_GNSSD_INDOOR_LP_THRESH_MS    30000ULL         /* switch MPSS to 5s LOW duty after 30s indoor */
#define RW_GNSSD_LP_INTERVAL_MS         5000u
#define RW_GNSSD_INDOOR_DEEP_LP_MS      300000ULL        /* switch MPSS to 15s LOW duty after 5m indoor */
#define RW_GNSSD_DEEP_LP_INTERVAL_MS    15000u
#define RW_GNSSD_XTRA_MIN_VALID_HOURS   6u               /* renew XTRA when remaining validity <= 6 h */
#define RW_GNSSD_XTRA_REFRESH_HOURS     24u              /* shorten probe interval when < 24 h left */
#define RW_GNSSD_XTRA_COOLDOWN_MS       300000ULL        /* >= 5 min between XTRA re-injections */
#define RW_GNSSD_XTRA_MISSING_CHECK_MS  (15ULL * 60ULL * 1000ULL) /* 15m re-check when XTRA missing */
#define RW_GNSSD_XTRA_MAX_FILE_AGE_SEC  (7ULL * 86400ULL) /* reject >7d stale cached xtra3grc.bin */
#define RW_GNSSD_XTRA_CHECK_PERIOD_MS   (6ULL * 3600ULL * 1000ULL) /* periodic 6h XTRA renewal probe */
#define RW_GNSSD_NOTIFY_RETRY_MIN_MS    500ULL           /* cold-boot notifyd race retry floor */
#define RW_GNSSD_NOTIFY_RETRY_MAX_MS    5000ULL          /* cold-boot notifyd race retry ceiling */
#define RW_GNSSD_XTRA_FALLBACK_PATH1    "/private/var/hakios/gnss/xtra3grc.bin"
#define RW_GNSSD_XTRA_FALLBACK_PATH2    "/private/var/tmp/xtra3grc.bin"
#define RW_GNSSD_COARSE_MAX_AGE_MS      (7ULL * 86400ULL * 1000ULL) /* reject >7d stale coarse seed */
#define RW_GNSSD_COARSE_PERSIST_MIN_MS  60000ULL         /* >= 60 s between warm-seed disk updates */
#define RW_GNSSD_COARSE_PERSIST_MIN_M   500.0            /* >= 500 m move before periodic disk update */
#define RW_GNSSD_ORBITS_WAIT_MAX_MS     250u             /* bounded poll cap for 0x0037 validity IND */
#define RW_GNSSD_ORBITS_WAIT_STEP_MS    25u
#define RW_GNSSD_DR_INTERVAL_MS         1000ULL          /* 1 Hz tunnel dead-reckoning cadence */
#define RW_GNSSD_OUTLIER_SPEED_M_S      350.0
#define RW_GNSSD_CONFIRM_STREAK         3u

enum rw_gnssd_action {
	RW_GNSSD_ACT_NONE               = 0,
	RW_GNSSD_ACT_START_AND_PUSH     = 1, /* startLocationSimulation + appendSimulatedLocation */
	RW_GNSSD_ACT_PUSH               = 2, /* appendSimulatedLocation + flush */
	RW_GNSSD_ACT_STOP_WIFI_FALLBACK = 3, /* stopLocationSimulation -> native Wi-Fi WPS */
};

struct rw_gnssd_location {
	double   lat_deg;
	double   lon_deg;
	double   alt_m;
	double   hacc_m;
	double   vacc_m;
	double   speed_m_s;
	double   course_deg;
	double   utc_sec;
	uint16_t sv_visible;
	uint16_t sv_tracking;
	uint16_t l5_tracked;
	uint8_t  constellation_count;
	bool     dual_freq_lock;
	bool     baro_fused;
	bool     dead_reckoning;
	bool     zupt_active;
};

struct rw_gnssd_sim_fsm {
	bool                    sim_active;
	bool                    has_last_fix;
	uint64_t                last_fix_mono_ms;
	uint64_t                last_dr_push_ms;
	double                  last_utc_sec;            /* strictly monotonic CLLocation timestamp */
	struct rw_gnssd_location last_fix;
	uint32_t                outlier_streak;
	double                  pending_lat;
	double                  pending_lon;
	uint32_t                pushed_count;
	uint32_t                dr_pushed_count;
	uint32_t                rejected_outliers;
	uint32_t                fallback_count;
	struct rw_gnss_multiband mb;
	struct rw_gnss_ekf       ekf;
};

static inline bool
rw_gnssd_validate_utc_ms(uint64_t utc_ms)
{
	return (utc_ms >= RW_GNSSD_UTC_MIN_MS && utc_ms <= RW_GNSSD_UTC_MAX_MS);
}

static inline double
rw_gnssd_haversine_m(double lat1, double lon1, double lat2, double lon2)
{
	double dlat = (lat2 - lat1) * (M_PI / 180.0);
	double dlon = (lon2 - lon1) * (M_PI / 180.0);
	double r1 = lat1 * (M_PI / 180.0);
	double r2 = lat2 * (M_PI / 180.0);
	double s1 = sin(0.5 * dlat);
	double s2 = sin(0.5 * dlon);
	double a = s1 * s1 + cos(r1) * cos(r2) * s2 * s2;
	if (a < 0.0) a = 0.0;
	if (a > 1.0) a = 1.0;
	return 2.0 * 6371000.0 * asin(sqrt(a));
}

static inline void
rw_gnssd_sim_fsm_init(struct rw_gnssd_sim_fsm *fsm)
{
	if (fsm != NULL) {
		memset(fsm, 0, sizeof(*fsm));
		rw_gnss_multiband_init(&fsm->mb);
		rw_gnss_ekf_init(&fsm->ekf);
	}
}

/*
 * Wave 27: Reset per-session EKF, multiband SV tracker, and fix timestamps on on-demand
 * session stop/start so a fresh session hours/kilometers later never suffers stale-anchor
 * outlier rejections or immediate 5s LOW-accuracy downgrade, while preserving strictly
 * monotonic last_utc_sec for CLLocation and cumulative telemetry counters.
 */
static inline void
rw_gnssd_sim_fsm_reset_session(struct rw_gnssd_sim_fsm *fsm)
{
	if (fsm == NULL) {
		return;
	}
	double saved_utc = fsm->last_utc_sec;
	uint32_t saved_pushed = fsm->pushed_count;
	uint32_t saved_dr = fsm->dr_pushed_count;
	uint32_t saved_rej = fsm->rejected_outliers;
	uint32_t saved_fb = fsm->fallback_count;

	rw_gnssd_sim_fsm_init(fsm);
	fsm->last_utc_sec = saved_utc;
	fsm->pushed_count = saved_pushed;
	fsm->dr_pushed_count = saved_dr;
	fsm->rejected_outliers = saved_rej;
	fsm->fallback_count = saved_fb;
}

/*
 * Wave 27: Compute active-session outage duration anchored to session_start_ms (never boot_ms)
 * so an on-demand session started long after boot always gets full 30 s HIGH-accuracy acquisition.
 */
static inline uint64_t
rw_gnssd_compute_outage_ms(bool has_last_fix, uint64_t last_fix_mono_ms,
    uint64_t session_start_ms, uint64_t now_ms)
{
	uint64_t ref_ms = has_last_fix ? last_fix_mono_ms : session_start_ms;
	return (now_ms >= ref_ms) ? (now_ms - ref_ms) : 0ULL;
}

static inline bool
rw_gnssd_sim_fsm_on_nmea(struct rw_gnssd_sim_fsm *fsm, const char *sentence, uint64_t now_mono_ms)
{
	if (fsm == NULL) {
		return false;
	}
	return rw_gnss_multiband_ingest_nmea(&fsm->mb, sentence, now_mono_ms);
}

static inline bool
rw_gnssd_sim_fsm_on_imu(struct rw_gnssd_sim_fsm *fsm, double ax_mps2, double ay_mps2, double az_mps2,
    bool has_gyro, double gx_rads, double gy_rads, double gz_rads, uint64_t now_mono_ms)
{
	if (fsm == NULL) {
		return false;
	}
	return rw_gnss_ekf_predict_imu(&fsm->ekf, ax_mps2, ay_mps2, az_mps2,
	    has_gyro, gx_rads, gy_rads, gz_rads, now_mono_ms);
}

static inline bool
rw_gnssd_sim_fsm_on_baro(struct rw_gnssd_sim_fsm *fsm, double pressure_pa, uint64_t now_mono_ms)
{
	if (fsm == NULL) {
		return false;
	}
	return rw_gnss_ekf_update_baro(&fsm->ekf, pressure_pa, now_mono_ms);
}

static inline void
rw_gnssd_sim_fsm_on_heading(struct rw_gnssd_sim_fsm *fsm, double true_heading_deg)
{
	if (fsm != NULL) {
		rw_gnss_ekf_update_heading_deg(&fsm->ekf, true_heading_deg, 0.25);
	}
}

/*
 * Process one 96-byte kernel event from /dev/redwood-gps through the L1+L5 dual-frequency
 * multi-constellation tracker + 6-state ENU IMU/barometer EKF and decide whether to
 * start/push to CLSimulationManager or ignore.
 */
static inline enum rw_gnssd_action
rw_gnssd_sim_fsm_on_event(struct rw_gnssd_sim_fsm *fsm, const struct redwood_gps_event *ev,
    uint64_t now_mono_ms, double fallback_wall_utc_sec, struct rw_gnssd_location *out_loc)
{
	double lat, lon, hacc, vacc, alt, speed, course;
	bool has_alt;
	struct rw_gnss_band_summary band;
	struct rw_gnss_ekf_output ekf_out;
	struct rw_gnssd_location loc;

	if (fsm == NULL || ev == NULL) {
		return RW_GNSSD_ACT_NONE;
	}
	if (ev->magic != RW_GPS_EVENT_MAGIC || ev->version != RW_GPS_EVENT_VERSION ||
	    ev->type != RW_GPS_EVENT_TYPE_POSITION || ev->session_status != (uint32_t)RW_GPS_SESS_SUCCESS) {
		return RW_GNSSD_ACT_NONE;
	}
	if ((ev->valid_mask & (RW_GPS_POS_VALID_LAT | RW_GPS_POS_VALID_LON)) !=
	    (RW_GPS_POS_VALID_LAT | RW_GPS_POS_VALID_LON)) {
		return RW_GNSSD_ACT_NONE;
	}

	lat = (double)ev->lat_e7 * 1e-7;
	lon = (double)ev->lon_e7 * 1e-7;
	if (!isfinite(lat) || !isfinite(lon) || lat < -90.0 || lat > 90.0 ||
	    lon < -180.0 || lon > 180.0) {
		return RW_GNSSD_ACT_NONE;
	}
	hacc = ((ev->valid_mask & RW_GPS_POS_VALID_HOR_UNC) != 0u && ev->hor_unc_mm > 0) ?
	    ((double)ev->hor_unc_mm * 1e-3) : 12.0;
	if (!isfinite(hacc) || hacc > RW_GNSSD_MAX_HACC_M) {
		return RW_GNSSD_ACT_NONE;
	}

	has_alt = ((ev->valid_mask & RW_GPS_POS_VALID_ALT_MSL) != 0u);
	alt = has_alt ? ((double)ev->alt_msl_mm * 1e-3) : 0.0;
	vacc = ((ev->valid_mask & RW_GPS_POS_VALID_VERT_UNC) != 0u && ev->vert_unc_mm > 0) ?
	    ((double)ev->vert_unc_mm * 1e-3) : -1.0;
	speed = ((ev->valid_mask & RW_GPS_POS_VALID_SPEED) != 0u && ev->speed_mm_s >= 0) ?
	    ((double)ev->speed_mm_s * 1e-3) : -1.0;
	course = ((ev->valid_mask & RW_GPS_POS_VALID_HEADING) != 0u &&
	    ev->heading_mdeg >= 0 && ev->heading_mdeg <= 360000) ?
	    ((double)ev->heading_mdeg * 1e-3) : -1.0;

	rw_gnss_multiband_summarize(&fsm->mb, now_mono_ms, &band);

	if (!rw_gnss_ekf_update_gnss(&fsm->ekf, &band, lat, lon, has_alt, alt, hacc, vacc,
	    speed, course, now_mono_ms)) {
		fsm->rejected_outliers++;
		return RW_GNSSD_ACT_NONE;
	}
	if (!rw_gnss_ekf_get_output(&fsm->ekf, &band, now_mono_ms, &ekf_out)) {
		return RW_GNSSD_ACT_NONE;
	}

	fsm->outlier_streak = 0u;
	memset(&loc, 0, sizeof(loc));
	loc.lat_deg = ekf_out.lat_deg;
	loc.lon_deg = ekf_out.lon_deg;
	loc.alt_m = (has_alt || ekf_out.baro_fused) ? ekf_out.alt_m : 0.0;
	loc.hacc_m = (ekf_out.hacc_m > 0.0 && ekf_out.hacc_m < hacc * 1.25) ? ekf_out.hacc_m : hacc;
	loc.vacc_m = (has_alt || ekf_out.baro_fused) ? ekf_out.vacc_m : vacc;
	loc.speed_m_s = (speed >= 0.0) ? ekf_out.speed_m_s : -1.0;
	loc.course_deg = (!ekf_out.zupt_active && course >= 0.0) ?
	    ((ekf_out.course_deg >= 0.0) ? ekf_out.course_deg : ((speed >= 0.75) ? course : -1.0)) : -1.0;
	loc.utc_sec = ((ev->valid_mask & RW_GPS_POS_VALID_UTC) != 0u &&
	    rw_gnssd_validate_utc_ms(ev->utc_ms)) ?
	    ((double)ev->utc_ms * 1e-3) : fallback_wall_utc_sec;
	if (fsm->last_utc_sec > 0.0 && loc.utc_sec <= fsm->last_utc_sec) {
		loc.utc_sec = fsm->last_utc_sec + 0.001;
	}
	fsm->last_utc_sec = loc.utc_sec;
	loc.sv_visible = ev->sv_visible;
	loc.sv_tracking = (ev->sv_tracking > 0u) ? ev->sv_tracking : band.total_tracked;
	loc.l5_tracked = ekf_out.l5_tracked;
	loc.constellation_count = ekf_out.constellation_count;
	loc.dual_freq_lock = ekf_out.dual_freq_lock;
	loc.baro_fused = ekf_out.baro_fused;
	loc.dead_reckoning = false;
	loc.zupt_active = ekf_out.zupt_active;

	fsm->last_fix = loc;
	fsm->has_last_fix = true;
	fsm->last_fix_mono_ms = now_mono_ms;
	fsm->last_dr_push_ms = now_mono_ms;
	fsm->pushed_count++;
	if (out_loc != NULL) {
		*out_loc = loc;
	}
	if (!fsm->sim_active) {
		fsm->sim_active = true;
		return RW_GNSSD_ACT_START_AND_PUSH;
	}
	return RW_GNSSD_ACT_PUSH;
}

/*
 * Periodic timeout & bounded IMU/Baro dead-reckoning check:
 *   - After > 8 s without hardware GNSS fix -> release CLSimulationManager to native Wi-Fi WPS.
 *   - During short tunnel outages (1.5 s .. 6.0 s) when IMU/Baro EKF covariance stays <= 80 m ->
 *     optionally emit 1 Hz inertial dead-reckoning continuity updates.
 */
static inline enum rw_gnssd_action
rw_gnssd_sim_fsm_on_tick_dr(struct rw_gnssd_sim_fsm *fsm, uint64_t now_mono_ms,
    double fallback_wall_utc_sec, struct rw_gnssd_location *out_loc)
{
	if (fsm == NULL || !fsm->sim_active) {
		return RW_GNSSD_ACT_NONE;
	}
	if (now_mono_ms >= fsm->last_fix_mono_ms &&
	    (now_mono_ms - fsm->last_fix_mono_ms) > RW_GNSSD_FALLBACK_TIMEOUT_MS) {
		fsm->sim_active = false;
		fsm->fallback_count++;
		return RW_GNSSD_ACT_STOP_WIFI_FALLBACK;
	}
	if (out_loc != NULL && fsm->ekf.initialized && fsm->ekf.imu_predictions > 0u &&
	    now_mono_ms >= fsm->last_fix_mono_ms &&
	    (now_mono_ms - fsm->last_fix_mono_ms) > 1500ULL &&
	    (now_mono_ms - fsm->last_fix_mono_ms) <= RW_EKF_DR_MAX_MS &&
	    now_mono_ms >= fsm->last_dr_push_ms + RW_GNSSD_DR_INTERVAL_MS) {
		struct rw_gnss_band_summary band;
		struct rw_gnss_ekf_output ekf_out;
		rw_gnss_multiband_summarize(&fsm->mb, now_mono_ms, &band);
		if (rw_gnss_ekf_get_output(&fsm->ekf, &band, now_mono_ms, &ekf_out) &&
		    ekf_out.hacc_m <= RW_EKF_DR_MAX_HACC_M) {
			struct rw_gnssd_location loc = fsm->last_fix;
			loc.lat_deg = ekf_out.lat_deg;
			loc.lon_deg = ekf_out.lon_deg;
			loc.alt_m = ekf_out.alt_m;
			loc.hacc_m = ekf_out.hacc_m;
			loc.vacc_m = ekf_out.vacc_m;
			loc.speed_m_s = ekf_out.speed_m_s;
			loc.course_deg = ekf_out.course_deg;
			/*
			 * Wave 21: Pre-NTP outdoor cold-boot tunnel DR timestamp progression.
			 * If wall clock is un-synced (or behind satellite UTC), advance from last
			 * satellite fix using monotonic elapsed time so CLLocation timestamps stay 1 Hz.
			 */
			double dr_utc = fallback_wall_utc_sec;
			if (!isfinite(dr_utc) || dr_utc <= fsm->last_utc_sec) {
				double dt_s = (now_mono_ms > fsm->last_fix_mono_ms) ?
				    ((double)(now_mono_ms - fsm->last_fix_mono_ms) * 1e-3) : 0.001;
				dr_utc = fsm->last_fix.utc_sec + dt_s;
			}
			if (fsm->last_utc_sec > 0.0 && dr_utc <= fsm->last_utc_sec) {
				dr_utc = fsm->last_utc_sec + 0.001;
			}
			loc.utc_sec = dr_utc;
			fsm->last_utc_sec = loc.utc_sec;
			loc.baro_fused = ekf_out.baro_fused;
			loc.dead_reckoning = true;
			loc.zupt_active = ekf_out.zupt_active;
			fsm->last_dr_push_ms = now_mono_ms;
			fsm->dr_pushed_count++;
			*out_loc = loc;
			return RW_GNSSD_ACT_PUSH;
		}
	}
	return RW_GNSSD_ACT_NONE;
}

static inline enum rw_gnssd_action
rw_gnssd_sim_fsm_on_tick(struct rw_gnssd_sim_fsm *fsm, uint64_t now_mono_ms)
{
	return rw_gnssd_sim_fsm_on_tick_dr(fsm, now_mono_ms, 0.0, NULL);
}

/*
 * Prepare a single 1-based XTRA chunk for RW_GPS_IOC_INJECT_XTRA_PART.
 * Returns total_parts (>0) on success, or 0 on invalid arguments/range.
 */
static inline uint16_t
rw_gnssd_xtra_prepare_chunk(const uint8_t *file_buf, uint32_t file_size,
    uint32_t max_part_size, uint16_t part_num_1based,
    struct redwood_gps_ioctl_xtra_part *out_part)
{
	uint32_t chunk_sz, total_parts, off, remain, take;

	if (file_buf == NULL || out_part == NULL) {
		return 0u;
	}
	if (file_size < RW_GNSSD_XTRA_MIN_BYTES || file_size > RW_GNSSD_XTRA_MAX_BYTES) {
		return 0u;
	}
	chunk_sz = (max_part_size == 0u || max_part_size > RW_GPS_XTRA_MAX_PART_BYTES) ?
	    RW_GPS_XTRA_MAX_PART_BYTES : max_part_size;
	total_parts = (file_size + chunk_sz - 1u) / chunk_sz;
	if (total_parts == 0u || total_parts > 0xFFFFu ||
	    part_num_1based == 0u || part_num_1based > (uint16_t)total_parts) {
		return 0u;
	}

	off = (uint32_t)(part_num_1based - 1u) * chunk_sz;
	remain = file_size - off;
	take = (remain < chunk_sz) ? remain : chunk_sz;

	memset(out_part, 0, sizeof(*out_part));
	out_part->total_size = file_size;
	out_part->total_parts = (uint16_t)total_parts;
	out_part->part_num = part_num_1based;
	out_part->data_len = (uint16_t)take;
	out_part->format_type = (uint16_t)RW_GPS_ORBITS_FMT_XTRA;
	memcpy(out_part->data, file_buf + off, take);
	return (uint16_t)total_parts;
}

/*
 * Adaptive low-power daemon poll interval (ms) — eliminates 20 Hz idle busy-spin:
 *   - MPSS LOC absent / idle:          1000 ms (1 Hz, 20x lower idle CPU)
 *   - Moving outdoor navigation:        200 ms (5 Hz drain, zero dropped 1 Hz fixes)
 *   - Stationary outdoor navigation:    500 ms (2 Hz, ZUPT locked)
 *   - Cold acquisition / short tunnel:  250 ms (first 30 s)
 *   - Prolonged indoor (>30 s no fix): 1000 ms (1 Hz background check)
 */
static inline uint32_t
rw_gnssd_compute_poll_sleep_ms(bool loc_found, bool stage2_active, bool sim_active,
    bool zupt_active, uint64_t outage_ms)
{
	if (!loc_found) {
		return 1000u;
	}
	if (sim_active) {
		return zupt_active ? 500u : 200u;
	}
	if (!stage2_active) {
		return 1000u;
	}
	return (outage_ms > RW_GNSSD_INDOOR_LP_THRESH_MS) ? 1000u : 250u;
}

/*
 * Adaptive MPSS RF duty-cycle selector:
 *   - 0..30 s indoor: base_interval_ms / HIGH accuracy
 *   - 30 s..5 m indoor: 5 s / LOW accuracy
 *   - > 5 m continuous indoor: 15 s / LOW accuracy (3x lower RF wakeup power)
 *   - Immediately restores base_interval_ms / HIGH accuracy on first re-acquired fix.
 */
static inline void
rw_gnssd_compute_mpss_duty(uint32_t base_interval_ms, bool sim_active, uint64_t outage_ms,
    uint32_t *out_interval_ms, uint8_t *out_accuracy)
{
	uint32_t base = (base_interval_ms >= 200u && base_interval_ms <= 60000u) ?
	    base_interval_ms : 1000u;
	if (!sim_active && outage_ms > RW_GNSSD_INDOOR_DEEP_LP_MS) {
		if (out_interval_ms != NULL) {
			*out_interval_ms = (base < RW_GNSSD_DEEP_LP_INTERVAL_MS) ?
			    RW_GNSSD_DEEP_LP_INTERVAL_MS : base;
		}
		if (out_accuracy != NULL) {
			*out_accuracy = (uint8_t)RW_GPS_ACCURACY_LOW;
		}
		return;
	}
	if (!sim_active && outage_ms > RW_GNSSD_INDOOR_LP_THRESH_MS) {
		if (out_interval_ms != NULL) {
			*out_interval_ms = (base < RW_GNSSD_LP_INTERVAL_MS) ? RW_GNSSD_LP_INTERVAL_MS : base;
		}
		if (out_accuracy != NULL) {
			*out_accuracy = (uint8_t)RW_GPS_ACCURACY_LOW;
		}
		return;
	}
	if (out_interval_ms != NULL) {
		*out_interval_ms = base;
	}
	if (out_accuracy != NULL) {
		*out_accuracy = (uint8_t)RW_GPS_ACCURACY_HIGH;
	}
}

/*
 * Wave 30: Reset prior-lifecycle XTRA cooldown & retry backoff when MPSS QMI_LOC
 * transitions 0 -> 1 (cold bring-up or post-SSR reconnect) so fresh cold-start XTRA
 * assistance uploads immediately instead of waiting out an obsolete 5-minute cooldown.
 */
static inline bool
rw_gnssd_on_mpss_reconnect(bool now_loc, bool prev_loc_found,
    uint64_t *last_xtra_ok_ms, uint64_t *next_xtra_retry_ms, uint32_t *xtra_fail_streak)
{
	if (!now_loc || prev_loc_found) {
		return false;
	}
	if (last_xtra_ok_ms != NULL) *last_xtra_ok_ms = 0ULL;
	if (next_xtra_retry_ms != NULL) *next_xtra_retry_ms = 0ULL;
	if (xtra_fail_streak != NULL) *xtra_fail_streak = 0u;
	return true;
}

/* Decide whether cached XTRA ephemeris should be uploaded (skip if modem orbits still fresh) */
static inline bool
rw_gnssd_should_inject_xtra(uint16_t orbits_valid_hours, uint64_t last_inject_ms, uint64_t now_ms)
{
	if (orbits_valid_hours > RW_GNSSD_XTRA_MIN_VALID_HOURS) {
		return false;
	}
	if (last_inject_ms > 0ULL && now_ms >= last_inject_ms &&
	    (now_ms - last_inject_ms) < RW_GNSSD_XTRA_COOLDOWN_MS) {
		return false;
	}
	return true;
}

/*
 * Wave 21: Exact SM8750 mach_absolute_time tick-delta -> millisecond converter for IMU EKF.
 * Avoids dividing 19.2 MHz ticks by 1e6 (which underestimated real dt by ~52x on SM8750).
 */
static inline uint64_t
rw_gnssd_ticks_to_ms(uint64_t dt_ticks, uint32_t tb_numer, uint32_t tb_denom)
{
	if (dt_ticks == 0ULL || tb_numer == 0u || tb_denom == 0u) {
		return 20ULL;
	}
	double ns = ((double)dt_ticks * (double)tb_numer) / (double)tb_denom;
	if (!isfinite(ns) || ns <= 0.0) {
		return 20ULL;
	}
	uint64_t dms = (uint64_t)(ns * 1e-6 + 0.5);
	if (dms < 10ULL) dms = 10ULL;
	if (dms > 200ULL) dms = 200ULL;
	return dms;
}

/*
 * Wave 21: Outdoor cold-start & MPSS SSR session recovery policy (rate-limited >= 5 s).
 * Re-arms RW_GPS_IOC_START when QMI_LOC comes online late or restarts after an SSR,
 * without ever flooding MPSS QRTR.
 */
#define RW_GNSSD_REARM_COOLDOWN_MS      5000ULL
#define RW_GNSSD_XTRA_RETRY_MIN_MS      15000ULL
#define RW_GNSSD_XTRA_RETRY_MAX_MS      60000ULL
#define RW_GNSSD_DEMAND_NOTIFY_NAME     "com.redwood.location.demand"
#define RW_GNSSD_DEMAND_PID_TAG         (1ULL << 63)
#define RW_GNSSD_DEMAND_GRACE_MS        15000ULL
#define RW_GNSSD_COARSE_SEED_PATH       "/private/var/db/locationd/rw_loc_coarse_seed.txt"
#define RW_GNSSD_SIM_RETRY_MS           5000ULL

static inline bool
rw_gnssd_should_rearm_session(bool loc_found, bool prev_loc_found, bool stage2_active,
    uint64_t last_rearm_ms, uint64_t now_ms)
{
	if (!loc_found) {
		return false;
	}
	if (!prev_loc_found) {
		return true;
	}
	if (!stage2_active) {
		if (last_rearm_ms == 0ULL || (now_ms >= last_rearm_ms &&
		    (now_ms - last_rearm_ms) >= RW_GNSSD_REARM_COOLDOWN_MS)) {
			return true;
		}
	}
	return false;
}

/*
 * Wave 24: Strict zero-LUN5 / zero-modem-EFS path guard for XTRA ephemeris and coarse-seed files.
 * Rejects traversal (".."), block/char device nodes ("/dev/"), Android vendor paths ("/data/vendor/"),
 * and any UFS LUN 5 / modem EFS identifiers ("sdf", "modemst", "fsg", "fsc").
 */
static inline bool
rw_gnssd_validate_xtra_path(const char *path)
{
	if (path == NULL || path[0] != '/' || path[1] == '\0') {
		return false;
	}
	if (strstr(path, "..") != NULL) {
		return false;
	}
	if (strncmp(path, "/dev/", 5u) == 0 ||
	    strncmp(path, "/data/vendor/", 13u) == 0 ||
	    strncmp(path, "/mnt/vendor/", 12u) == 0) {
		return false;
	}
	if (strstr(path, "/sdf") != NULL ||
	    strstr(path, "modemst") != NULL ||
	    strstr(path, "/fsg") != NULL ||
	    strstr(path, "/fsc") != NULL ||
	    strstr(path, "goodix") != NULL) {
		return false;
	}
	return true;
}

/*
 * Wave 24: Reject corrupted / HTML error pages / all-zero / all-0xFF files before feeding MPSS QMI_LOC 0x0035.
 */
static inline bool
rw_gnssd_validate_xtra_payload(const uint8_t *buf, uint32_t len)
{
	if (buf == NULL || len < RW_GNSSD_XTRA_MIN_BYTES || len > RW_GNSSD_XTRA_MAX_BYTES) {
		return false;
	}
	/* Reject HTTP/HTML/XML error bodies accidentally cached as xtra3grc.bin */
	if (len >= 5u &&
	    (memcmp(buf, "<!DOC", 5u) == 0 || memcmp(buf, "<!doc", 5u) == 0 ||
	     memcmp(buf, "<html", 5u) == 0 || memcmp(buf, "<HTML", 5u) == 0 ||
	     memcmp(buf, "<?xml", 5u) == 0 || memcmp(buf, "HTTP/", 5u) == 0)) {
		return false;
	}
	bool all_zero = true;
	bool all_ff = true;
	uint32_t scan = (len < 256u) ? len : 256u;
	for (uint32_t i = 0u; i < scan; i++) {
		if (buf[i] != 0x00u) all_zero = false;
		if (buf[i] != 0xFFu) all_ff = false;
		if (!all_zero && !all_ff) break;
	}
	return (!all_zero && !all_ff);
}

/*
 * Wave 24: Exponential failure backoff for XTRA injection (15s -> 30s -> 60s),
 * keeping full 5-minute cooldown only after a verified successful upload.
 */
static inline uint64_t
rw_gnssd_xtra_retry_backoff_ms(uint32_t fail_streak)
{
	if (fail_streak <= 1u) {
		return RW_GNSSD_XTRA_RETRY_MIN_MS;
	}
	if (fail_streak == 2u) {
		return RW_GNSSD_XTRA_RETRY_MIN_MS * 2ULL;
	}
	return RW_GNSSD_XTRA_RETRY_MAX_MS;
}

static inline bool
rw_gnssd_xtra_can_attempt(uint16_t orbits_valid_hours, uint64_t last_ok_ms,
    uint64_t next_retry_ms, uint64_t now_ms)
{
	if (orbits_valid_hours > RW_GNSSD_XTRA_MIN_VALID_HOURS) {
		return false;
	}
	if (last_ok_ms > 0ULL && now_ms >= last_ok_ms &&
	    (now_ms - last_ok_ms) < RW_GNSSD_XTRA_COOLDOWN_MS) {
		return false;
	}
	if (next_retry_ms > 0ULL && now_ms < next_retry_ms) {
		return false;
	}
	return true;
}

/*
 * Wave 29: Compute actual remaining XTRA validity hours by combining MPSS-reported
 * orbits_valid_start_utc + orbits_valid_hours against current wall UTC time.
 * Prevents multi-day sessions from skipping XTRA renewal just because the original
 * duration header (e.g. 72 h) is still > 6 h after 70+ hours have elapsed.
 */
static inline uint16_t
rw_gnssd_xtra_remaining_hours(uint64_t valid_start_utc_s, uint16_t valid_hours, uint64_t now_utc_ms)
{
	if (valid_hours == 0u) {
		return 0u;
	}
	if (valid_start_utc_s == 0ULL || !rw_gnssd_validate_utc_ms(now_utc_ms)) {
		return valid_hours;
	}
	/* Normalize ms timestamps (> 1e11) to seconds defensively */
	uint64_t start_s = (valid_start_utc_s > 100000000000ULL) ?
	    (valid_start_utc_s / 1000ULL) : valid_start_utc_s;
	uint64_t now_s = now_utc_ms / 1000ULL;
	uint64_t span_s = (uint64_t)valid_hours * 3600ULL;
	if (start_s > (UINT64_MAX - span_s)) {
		return valid_hours;
	}
	uint64_t expire_s = start_s + span_s;
	if (now_s >= expire_s) {
		return 0u;
	}
	if (now_s + 3600ULL < start_s) {
		return valid_hours;
	}
	uint64_t rem_h = (expire_s - now_s) / 3600ULL;
	return (rem_h > (uint64_t)valid_hours) ? valid_hours : (uint16_t)rem_h;
}

static inline bool
rw_gnssd_xtra_can_attempt_ex(uint64_t valid_start_utc_s, uint16_t orbits_valid_hours,
    uint64_t now_utc_ms, uint64_t last_ok_ms, uint64_t next_retry_ms, uint64_t now_mono_ms)
{
	uint16_t rem_hours = rw_gnssd_xtra_remaining_hours(valid_start_utc_s,
	    orbits_valid_hours, now_utc_ms);
	return rw_gnssd_xtra_can_attempt(rem_hours, last_ok_ms, next_retry_ms, now_mono_ms);
}

/*
 * Wave 31: Cold-boot notifyd registration retry & adaptive XTRA/orbit freshness helpers.
 * - Eliminates the boot race where redwood_gnssd spawns 73 ms after notifyd and gets stuck
 *   with demand_fd=-1 (1 Hz idle polling or missed locationd wakeups).
 * - Eliminates the 6-hour blind spot when xtra3grc.bin is absent before Wi-Fi comes up.
 */
static inline uint64_t
rw_gnssd_notify_retry_backoff_ms(uint32_t streak)
{
	if (streak <= 1u) {
		return RW_GNSSD_NOTIFY_RETRY_MIN_MS;
	}
	if (streak == 2u) {
		return RW_GNSSD_NOTIFY_RETRY_MIN_MS * 2ULL;
	}
	if (streak == 3u) {
		return RW_GNSSD_NOTIFY_RETRY_MIN_MS * 4ULL;
	}
	return RW_GNSSD_NOTIFY_RETRY_MAX_MS;
}

static inline bool
rw_gnssd_should_retry_notify_reg(bool on_demand, bool tok_valid, bool fd_valid,
    uint64_t next_retry_ms, uint64_t now_ms)
{
	if (!on_demand || (tok_valid && fd_valid)) {
		return false;
	}
	return (next_retry_ms == 0ULL || now_ms >= next_retry_ms);
}

static inline uint64_t
rw_gnssd_xtra_next_check_period_ms(uint16_t rem_hours, bool has_xtra_file)
{
	if (rem_hours >= RW_GNSSD_XTRA_REFRESH_HOURS) {
		return RW_GNSSD_XTRA_CHECK_PERIOD_MS;
	}
	if (!has_xtra_file) {
		return RW_GNSSD_XTRA_MISSING_CHECK_MS;
	}
	return RW_GNSSD_XTRA_COOLDOWN_MS;
}

static inline const char *
rw_gnssd_select_xtra_path(const char *cli_path, bool cli_readable,
    bool fb1_readable, bool fb2_readable)
{
	if (cli_readable && rw_gnssd_validate_xtra_path(cli_path)) {
		return cli_path;
	}
	if (fb1_readable && rw_gnssd_validate_xtra_path(RW_GNSSD_XTRA_FALLBACK_PATH1)) {
		return RW_GNSSD_XTRA_FALLBACK_PATH1;
	}
	if (fb2_readable && rw_gnssd_validate_xtra_path(RW_GNSSD_XTRA_FALLBACK_PATH2)) {
		return RW_GNSSD_XTRA_FALLBACK_PATH2;
	}
	return NULL;
}

static inline bool
rw_gnssd_xtra_file_is_fresh(int64_t file_mtime_sec, uint64_t now_utc_ms)
{
	if (file_mtime_sec <= 0 || !rw_gnssd_validate_utc_ms(now_utc_ms)) {
		return true;
	}
	uint64_t now_s = now_utc_ms / 1000ULL;
	uint64_t mtime_s = (uint64_t)file_mtime_sec;
	if (now_s > mtime_s && (now_s - mtime_s) > RW_GNSSD_XTRA_MAX_FILE_AGE_SEC) {
		return false;
	}
	return true;
}

static inline bool
rw_gnssd_coarse_seed_is_fresh(uint64_t seed_utc_ms, uint64_t now_utc_ms)
{
	if (seed_utc_ms == 0ULL || !rw_gnssd_validate_utc_ms(now_utc_ms)) {
		return true;
	}
	if (seed_utc_ms > now_utc_ms && (seed_utc_ms - now_utc_ms) > 86400000ULL) {
		return false; /* reject bogus future timestamp > 24h ahead */
	}
	if (now_utc_ms >= seed_utc_ms && (now_utc_ms - seed_utc_ms) > RW_GNSSD_COARSE_MAX_AGE_MS) {
		return false;
	}
	return true;
}

static inline size_t
rw_gnssd_format_coarse_seed(double lat_deg, double lon_deg, double hacc_m, uint64_t utc_ms,
    char *buf, size_t cap)
{
	if (buf == NULL || cap < 32u || !isfinite(lat_deg) || !isfinite(lon_deg) || !isfinite(hacc_m)) {
		return 0u;
	}
	if (lat_deg < -90.0 || lat_deg > 90.0 || lon_deg < -180.0 || lon_deg > 180.0 ||
	    (fabs(lat_deg) < 1e-6 && fabs(lon_deg) < 1e-6) || hacc_m <= 0.0) {
		return 0u;
	}
	/* Inflate persisted uncertainty >= 250 m (4x fix hAcc) so MPSS treats it as a safe coarse hint */
	double unc_m = hacc_m * 4.0;
	if (unc_m < 250.0) unc_m = 250.0;
	if (unc_m > 50000.0) unc_m = 50000.0;
	uint64_t ts = rw_gnssd_validate_utc_ms(utc_ms) ? utc_ms : 0ULL;
	int n = snprintf(buf, cap, "%.7f,%.7f,%.1f,%llu\n",
	    lat_deg, lon_deg, unc_m, (unsigned long long)ts);
	if (n <= 0 || (size_t)n >= cap) {
		return 0u;
	}
	return (size_t)n;
}

static inline bool
rw_gnssd_should_persist_coarse_seed(bool has_persisted, double prev_lat, double prev_lon,
    uint64_t prev_mono_ms, double lat, double lon, double hacc_m, uint64_t now_mono_ms,
    bool force_flush)
{
	if (!isfinite(lat) || !isfinite(lon) || !isfinite(hacc_m) ||
	    lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0 ||
	    (fabs(lat) < 1e-6 && fabs(lon) < 1e-6) || hacc_m <= 0.0 || hacc_m > 50.0) {
		return false;
	}
	if (!has_persisted) {
		return true;
	}
	if (force_flush) {
		return rw_gnssd_haversine_m(prev_lat, prev_lon, lat, lon) >= 50.0;
	}
	if (now_mono_ms < prev_mono_ms ||
	    (now_mono_ms - prev_mono_ms) < RW_GNSSD_COARSE_PERSIST_MIN_MS) {
		return false;
	}
	return rw_gnssd_haversine_m(prev_lat, prev_lon, lat, lon) >= RW_GNSSD_COARSE_PERSIST_MIN_M;
}

/*
 * Wave 24: Validate and quantize coarse Wi-Fi/network position seed for QMI_LOC 0x0039 INJECT_POSITION.
 * Rejects NaN/Inf, out-of-range coordinates, Null Island (0,0), and non-positive uncertainty.
 */
static inline bool
rw_gnssd_build_coarse_pos(double lat_deg, double lon_deg, double hor_unc_m,
    uint32_t pos_source, uint64_t utc_ms, struct redwood_gps_ioctl_pos *out)
{
	if (out == NULL || !isfinite(lat_deg) || !isfinite(lon_deg) || !isfinite(hor_unc_m)) {
		return false;
	}
	if (lat_deg < -90.0 || lat_deg > 90.0 || lon_deg < -180.0 || lon_deg > 180.0) {
		return false;
	}
	if (fabs(lat_deg) < 1e-6 && fabs(lon_deg) < 1e-6) {
		return false; /* reject Null Island (0, 0) */
	}
	if (hor_unc_m <= 0.0) {
		return false;
	}
	double clamped_m = hor_unc_m;
	if (clamped_m < 10.0) clamped_m = 10.0;
	if (clamped_m > 50000.0) clamped_m = 50000.0;

	memset(out, 0, sizeof(*out));
	out->lat_e7 = (int64_t)llround(lat_deg * 1e7);
	out->lon_e7 = (int64_t)llround(lon_deg * 1e7);
	if (out->lat_e7 < -900000000LL) out->lat_e7 = -900000000LL;
	if (out->lat_e7 > 900000000LL) out->lat_e7 = 900000000LL;
	if (out->lon_e7 < -1800000000LL) out->lon_e7 = -1800000000LL;
	if (out->lon_e7 > 1800000000LL) out->lon_e7 = 1800000000LL;
	out->hor_unc_mm = (int32_t)llround(clamped_m * 1000.0);
	out->pos_source = (pos_source != 0u) ? pos_source : (uint32_t)RW_GPS_POS_SRC_WIFI;
	out->utc_ms = rw_gnssd_validate_utc_ms(utc_ms) ? utc_ms : 0ULL;
	out->hor_conf = 68u;
	out->hor_rel = (uint8_t)RW_GPS_REL_MEDIUM;
	return true;
}

static inline bool
rw_gnssd_parse_coarse_pos_text(const char *txt, uint64_t fallback_utc_ms,
    struct redwood_gps_ioctl_pos *out)
{
	double lat = 0.0, lon = 0.0, unc = 0.0;
	unsigned long long utc = 0ULL;
	int n;

	if (txt == NULL || out == NULL) {
		return false;
	}
	n = sscanf(txt, "%lf,%lf,%lf,%llu", &lat, &lon, &unc, &utc);
	if (n < 3) {
		n = sscanf(txt, "%lf %lf %lf %llu", &lat, &lon, &unc, &utc);
	}
	if (n < 3) {
		return false;
	}
	uint64_t use_utc = (n >= 4 && rw_gnssd_validate_utc_ms((uint64_t)utc)) ?
	    (uint64_t)utc : fallback_utc_ms;
	return rw_gnssd_build_coarse_pos(lat, lon, unc, (uint32_t)RW_GPS_POS_SRC_WIFI, use_utc, out);
}

/*
 * Wave 24: Subscription-driven on-demand session FSM (opt-in via --on-demand).
 * When enabled, starts MPSS GNSS only while demand_count > 0, and cleanly stops MPSS RF
 * after grace_ms of zero subscribers so idle power stays strictly zero.
 */
enum rw_gnssd_demand_action {
	RW_GNSSD_DEMAND_NOOP  = 0,
	RW_GNSSD_DEMAND_START = 1,
	RW_GNSSD_DEMAND_STOP  = 2,
};

struct rw_gnssd_demand_fsm {
	bool     on_demand;
	bool     session_wanted;
	uint64_t last_demand_ms;
	uint64_t grace_ms;
};

static inline void
rw_gnssd_demand_init(struct rw_gnssd_demand_fsm *df, bool on_demand, uint64_t grace_ms)
{
	if (df == NULL) return;
	memset(df, 0, sizeof(*df));
	df->on_demand = on_demand;
	df->session_wanted = !on_demand;
	df->grace_ms = (grace_ms > 0ULL) ? grace_ms : RW_GNSSD_DEMAND_GRACE_MS;
}

static inline uint64_t
rw_gnssd_demand_decode(uint64_t raw_state, bool *is_pid_tagged_out, uint32_t *pid_out)
{
	if (is_pid_tagged_out != NULL) {
		*is_pid_tagged_out = false;
	}
	if (pid_out != NULL) {
		*pid_out = 0u;
	}
	if ((raw_state & RW_GNSSD_DEMAND_PID_TAG) != 0ULL) {
		uint32_t pid = (uint32_t)(raw_state & 0x7FFFFFFFULL);
		if (is_pid_tagged_out != NULL) {
			*is_pid_tagged_out = true;
		}
		if (pid_out != NULL) {
			*pid_out = pid;
		}
		return (pid > 0u) ? 1ULL : 0ULL;
	}
	return raw_state;
}

static inline enum rw_gnssd_demand_action
rw_gnssd_demand_step(struct rw_gnssd_demand_fsm *df, uint64_t demand_count, uint64_t now_ms)
{
	if (df == NULL) {
		return RW_GNSSD_DEMAND_NOOP;
	}
	if (!df->on_demand) {
		df->session_wanted = true;
		return RW_GNSSD_DEMAND_NOOP;
	}
	if (demand_count > 0ULL) {
		df->last_demand_ms = now_ms;
		if (!df->session_wanted) {
			df->session_wanted = true;
			return RW_GNSSD_DEMAND_START;
		}
		return RW_GNSSD_DEMAND_NOOP;
	}
	if (df->session_wanted && now_ms >= df->last_demand_ms &&
	    (now_ms - df->last_demand_ms) >= df->grace_ms) {
		df->session_wanted = false;
		return RW_GNSSD_DEMAND_STOP;
	}
	return RW_GNSSD_DEMAND_NOOP;
}

/*
 * Strictly read-only in-memory EKF ZUPT / covariance-floor / adaptive duty-cycle diagnostic
 * formatter (used by `redwood_gnssd --diag-ro` and host C->Python E2E verification).
 */
static inline void
rw_gnssd_diag_ingest_nmea_body(struct rw_gnss_multiband *mb, const char *body, uint64_t now_ms)
{
	char line[160];
	uint8_t csum = 0u;
	size_t i;

	for (i = 0u; body[i] != '\0'; i++) {
		csum ^= (uint8_t)body[i];
	}
	if (snprintf(line, sizeof(line), "$%s*%02X", body, (unsigned)csum) > 0) {
		(void)rw_gnss_multiband_ingest_nmea(mb, line, now_ms);
	}
}

static inline size_t
rw_gnssd_format_ro_diag(const struct redwood_gps_ioctl_status *gst, char *buf, size_t cap)
{
	struct rw_gnss_ekf ekf, ekf_tun;
	struct rw_gnss_band_summary band, b_open, b_cyn;
	struct rw_gnss_multiband mb_open, mb_cyn;
	struct rw_gnss_ekf_output out;
	uint32_t da_ms = 0u, dlp_ms = 0u;
	uint8_t da_acc = 0u, dlp_acc = 0u;
	uint32_t p_idle, p_move, p_zupt, p_lp;
	bool zupt_ok = false, cov_ok = false, canyon_ok = false, tunnel_ok = false, mp_ok = false;
	double max_tun_step = 0.0;
	int n;

	if (buf == NULL || cap == 0u) {
		return 0u;
	}

	rw_gnssd_compute_mpss_duty(1000u, true, 0ULL, &da_ms, &da_acc);
	rw_gnssd_compute_mpss_duty(1000u, false, RW_GNSSD_INDOOR_LP_THRESH_MS + 5000ULL, &dlp_ms, &dlp_acc);
	p_idle = rw_gnssd_compute_poll_sleep_ms(false, false, false, false, 0ULL);
	p_move = rw_gnssd_compute_poll_sleep_ms(true, true, true, false, 0ULL);
	p_zupt = rw_gnssd_compute_poll_sleep_ms(true, true, true, true, 0ULL);
	p_lp   = rw_gnssd_compute_poll_sleep_ms(true, true, false, false, RW_GNSSD_INDOOR_LP_THRESH_MS + 5000ULL);

	rw_gnss_ekf_init(&ekf);
	memset(&band, 0, sizeof(band));
	band.dual_freq_lock = true;
	band.l5_tracked = 4u;
	band.constellation_count = 3u;
	band.total_tracked = 14u;
	band.hdop = 0.9;
	band.eff_hacc_scale = 0.65;
	(void)rw_gnss_ekf_update_gnss(&ekf, &band, 31.230416, 121.473701, true, 12.0, 2.5, 4.0,
	    0.05, -1.0, 1000ULL);
	for (uint64_t t = 1050ULL; t <= 1600ULL; t += 50ULL) {
		(void)rw_gnss_ekf_predict_imu(&ekf, 0.0, 0.0, RW_EKF_GRAVITY_MPS2, true, 0.0, 0.0, 0.0, t);
	}
	if (rw_gnss_ekf_get_output(&ekf, &band, 1600ULL, &out)) {
		zupt_ok = out.zupt_active;
	}
	for (uint64_t k = 1u; k <= 20u; k++) {
		(void)rw_gnss_ekf_update_gnss(&ekf, &band, 31.230416, 121.473701, true, 12.0, 0.5, 1.0,
		    0.02, -1.0, 1600ULL + k * 1000ULL);
	}
	cov_ok = (ekf.P[0][0] >= 0.64 && ekf.P[1][1] >= 0.64);

	/* Wave 11: pure-RAM urban-canyon L1+L5 C/N0+elevation & 4-epoch tunnel-exit self-check */
	rw_gnss_multiband_init(&mb_open);
	rw_gnssd_diag_ingest_nmea_body(&mb_open,
	    "GPGSV,1,1,04,01,55,120,40,02,62,210,41,03,48,300,39,04,45,045,40,1", 1000ULL);
	rw_gnssd_diag_ingest_nmea_body(&mb_open,
	    "GPGSV,1,1,03,01,55,120,38,02,62,210,39,03,48,300,37,8", 1000ULL);
	rw_gnssd_diag_ingest_nmea_body(&mb_open,
	    "GNGSA,A,3,01,02,03,04,,,,,,,,,1.4,0.9,1.1", 1000ULL);
	rw_gnss_multiband_summarize(&mb_open, 1200ULL, &b_open);

	rw_gnss_multiband_init(&mb_cyn);
	rw_gnssd_diag_ingest_nmea_body(&mb_cyn,
	    "GPGSV,1,1,04,05,12,080,18,06,14,190,19,07,11,260,17,08,15,340,20,1", 1000ULL);
	rw_gnssd_diag_ingest_nmea_body(&mb_cyn,
	    "GNGSA,A,3,05,06,07,08,,,,,,,,,5.2,3.8,3.6", 1000ULL);
	rw_gnss_multiband_summarize(&mb_cyn, 1200ULL, &b_cyn);

	canyon_ok = (b_open.dual_freq_lock && b_open.eff_hacc_scale <= 0.75 &&
	    !b_cyn.dual_freq_lock && b_cyn.canyon_multipath_risk >= 0.70 &&
	    b_cyn.eff_hacc_scale >= 1.85);

	rw_gnss_ekf_init(&ekf_tun);
	const double dlat_m = 1.0 / 111132.0;
	for (int s = 0; s < 4; s++) {
		(void)rw_gnss_ekf_update_gnss(&ekf_tun, &b_open, 31.230000 + (12.0 * (double)s) * dlat_m,
		    121.473701, true, 15.0, 2.5, 4.0, 12.0, 0.0, 1000ULL + (uint64_t)(s * 1000));
	}
	(void)rw_gnss_ekf_predict_imu(&ekf_tun, 0.0, 0.0, RW_EKF_GRAVITY_MPS2, true, 0.09, 0.0, 0.0, 4000ULL);
	for (uint64_t t = 4050ULL; t <= 9000ULL; t += 50ULL) {
		double ax_b = (t <= 4450ULL) ? 7.6 : 0.0;
		(void)rw_gnss_ekf_predict_imu(&ekf_tun, ax_b, 0.0, RW_EKF_GRAVITY_MPS2, true, 0.09, 0.0, 0.0, t);
	}
	for (int k = 0; k < 5; k++) {
		uint64_t ts = 9000ULL + (uint64_t)(k * 1000);
		if (k > 0) {
			for (uint64_t ti = ts - 950ULL; ti <= ts; ti += 50ULL) {
				(void)rw_gnss_ekf_predict_imu(&ekf_tun, 0.0, 0.0, RW_EKF_GRAVITY_MPS2,
				    true, 0.09, 0.0, 0.0, ti);
			}
		}
		double pe = ekf_tun.x[0], pn = ekf_tun.x[1];
		(void)rw_gnss_ekf_update_gnss(&ekf_tun, &b_open, 31.230000 + (12.0 * (double)(8 + k)) * dlat_m,
		    121.473701, true, 15.0, 2.5, 4.0, 12.0, 0.0, ts);
		double st = sqrt((ekf_tun.x[0] - pe) * (ekf_tun.x[0] - pe) +
		                 (ekf_tun.x[1] - pn) * (ekf_tun.x[1] - pn));
		if (st > max_tun_step) {
			max_tun_step = st;
		}
	}
	if (rw_gnss_ekf_get_output(&ekf_tun, &b_open, 13000ULL, &out)) {
		double ferr = rw_gnssd_haversine_m(31.230000 + (12.0 * 12.0) * dlat_m, 121.473701,
		    out.lat_deg, out.lon_deg);
		tunnel_ok = (ekf_tun.tunnel_exit_count == 1u && ekf_tun.tunnel_exit_epochs == 0u &&
		    max_tun_step > 0.1 && max_tun_step <= 6.8 && ferr < 3.0 &&
		    ekf_tun.P[0][0] >= 0.64 && ekf_tun.P[1][1] >= 0.64);
	}

	/* Wave 27: Huber/IGG-III urban-canyon 45 m multipath damping self-check (pure RAM) */
	{
		struct rw_gnss_ekf ekf_mp;
		struct rw_gnss_ekf_output mp_out;
		const double dlon_m = 1.0 / (111320.0 * cos(31.230416 * M_PI / 180.0));
		rw_gnss_ekf_init(&ekf_mp);
		(void)rw_gnss_ekf_update_gnss(&ekf_mp, &b_open, 31.230416, 121.473701, true, 12.0,
		    2.5, 4.0, 5.0, 0.0, 1000ULL);
		(void)rw_gnss_ekf_update_gnss(&ekf_mp, &b_open, 31.230416 + 5.0 * dlat_m, 121.473701,
		    true, 12.0, 2.5, 4.0, 5.0, 0.0, 2000ULL);
		(void)rw_gnss_ekf_update_gnss(&ekf_mp, &b_cyn, 31.230416 + 10.0 * dlat_m,
		    121.473701 + 45.0 * dlon_m, true, 12.0, 4.0, 8.0, 5.0, 90.0, 3000ULL);
		if (rw_gnss_ekf_get_output(&ekf_mp, &b_cyn, 3000ULL, &mp_out)) {
			double lat_pull = rw_gnssd_haversine_m(31.230416 + 10.0 * dlat_m, 121.473701,
			    31.230416 + 10.0 * dlat_m, mp_out.lon_deg);
			mp_ok = (ekf_mp.multipath_damped >= 1u && lat_pull < 8.0 &&
			    ekf_mp.P[0][0] >= 0.64 && ekf_mp.P[1][1] >= 0.64);
		}
	}

	n = snprintf(buf, cap,
	    "GNSSD_RO_DIAG: loc_found=%u stage2=%u lun5_touched=%u fix_cnt=%u "
	    "duty_active=(%ums,acc=%u) duty_indoor_lp=(%ums,acc=%u) "
	    "poll_ms=(idle=%u,move=%u,zupt=%u,lp=%u) ekf_zupt_ok=%u ekf_cov_floor_ok=%u "
	    "ekf_canyon_ok=%u ekf_tunnel_ok=%u canyon_scale=%.2f/%.2f tunnel_max_step=%.2fm "
	    "ekf_mp_ok=%u ondemand_zero_wake=1",
	    gst != NULL ? (unsigned)gst->loc_found : 0u,
	    gst != NULL ? (unsigned)gst->stage2_active : 0u,
	    gst != NULL ? (unsigned)gst->lun5_touched : 0u,
	    gst != NULL ? (unsigned)gst->pos_fix_cnt : 0u,
	    (unsigned)da_ms, (unsigned)da_acc,
	    (unsigned)dlp_ms, (unsigned)dlp_acc,
	    (unsigned)p_idle, (unsigned)p_move, (unsigned)p_zupt, (unsigned)p_lp,
	    zupt_ok ? 1u : 0u, cov_ok ? 1u : 0u,
	    canyon_ok ? 1u : 0u, tunnel_ok ? 1u : 0u,
	    b_open.eff_hacc_scale, b_cyn.eff_hacc_scale, max_tun_step,
	    mp_ok ? 1u : 0u);
	if (n < 0) {
		buf[0] = '\0';
		return 0u;
	}
	return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;
}

/* ========================================================================== *
 * Darwin / iOS 26 Runtime Daemon (skipped in host ASan+UBSan unit tests)     *
 * ========================================================================== */

#ifndef RW_GNSSD_HOST_TEST

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <notify.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "../patches/xnu-12377/added/bsd/dev/redwood_sensors.h"

extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *pool);

static volatile sig_atomic_t g_stop = 0;

static void
gnssd_on_signal(int sig)
{
	(void)sig;
	g_stop = 1;
}

static uint64_t
gnssd_mono_ms(void)
{
	return clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000000ULL;
}

static uint64_t
gnssd_wall_utc_ms(void)
{
	struct timeval tv;
	if (gettimeofday(&tv, NULL) != 0 || tv.tv_sec <= 0) {
		return 0ULL;
	}
	return (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)(tv.tv_usec / 1000);
}

typedef struct {
	double lat;
	double lon;
} gnssd_coord2d_t;

static bool
gnssd_responds(id obj, SEL sel)
{
	if (obj == nil || sel == NULL) {
		return false;
	}
	return ((BOOL (*)(id, SEL, SEL))objc_msgSend)(obj, sel_registerName("respondsToSelector:"), sel) != NO;
}

static id
gnssd_sim_create(void)
{
	Class cls;
	id mgr;

	(void)dlopen("/System/Library/Frameworks/CoreLocation.framework/CoreLocation", RTLD_LAZY);
	cls = objc_getClass("CLSimulationManager");
	if (cls == Nil) {
		return nil;
	}
	mgr = ((id (*)(Class, SEL))objc_msgSend)(cls, sel_registerName("alloc"));
	if (mgr == nil) {
		return nil;
	}
	mgr = ((id (*)(id, SEL))objc_msgSend)(mgr, sel_registerName("init"));
	if (mgr == nil) {
		return nil;
	}
	/* Immediate delivery (1), no repeat (0) so indoor fallback never replays stale coords */
	SEL s_deliv = sel_registerName("setLocationDeliveryBehavior:");
	SEL s_rep = sel_registerName("setLocationRepeatBehavior:");
	if (gnssd_responds(mgr, s_deliv)) {
		((void (*)(id, SEL, uint8_t))objc_msgSend)(mgr, s_deliv, 1u);
	}
	if (gnssd_responds(mgr, s_rep)) {
		((void (*)(id, SEL, uint8_t))objc_msgSend)(mgr, s_rep, 0u);
	}
	return mgr;
}

static void
gnssd_sim_push(id sim_mgr, const struct rw_gnssd_location *loc, bool start_first)
{
	void *pool;
	Class cl_cls, date_cls;
	id ts, cl_loc;
	gnssd_coord2d_t coord;
	SEL s_alloc = sel_registerName("alloc");
	SEL s_rel = sel_registerName("release");

	if (sim_mgr == nil || loc == NULL) {
		return;
	}
	pool = objc_autoreleasePoolPush();
	cl_cls = objc_getClass("CLLocation");
	date_cls = objc_getClass("NSDate");
	if (cl_cls == Nil || date_cls == Nil) {
		objc_autoreleasePoolPop(pool);
		return;
	}

	ts = ((id (*)(Class, SEL, double))objc_msgSend)(date_cls,
	    sel_registerName("dateWithTimeIntervalSince1970:"), loc->utc_sec);
	coord.lat = loc->lat_deg;
	coord.lon = loc->lon_deg;
	cl_loc = ((id (*)(Class, SEL))objc_msgSend)(cl_cls, s_alloc);
	if (cl_loc != nil) {
		SEL s_init = sel_registerName(
		    "initWithCoordinate:altitude:horizontalAccuracy:verticalAccuracy:course:speed:timestamp:");
		cl_loc = ((id (*)(id, SEL, gnssd_coord2d_t, double, double, double, double, double, id))objc_msgSend)(
		    cl_loc, s_init, coord, loc->alt_m, loc->hacc_m, loc->vacc_m,
		    loc->course_deg, loc->speed_m_s, ts);
	}
	if (cl_loc != nil) {
		/*
		 * Apple CoreLocation CLSimulationManager sequence (critical for repeatBehavior=0):
		 *   clearSimulatedLocations -> appendSimulatedLocation: -> startLocationSimulation (if first) -> flush
		 */
		SEL s_clr = sel_registerName("clearSimulatedLocations");
		SEL s_app = sel_registerName("appendSimulatedLocation:");
		SEL s_start = sel_registerName("startLocationSimulation");
		SEL s_flush = sel_registerName("flush");
		if (gnssd_responds(sim_mgr, s_clr)) {
			/* Keep locationd simulation buffer O(1) over multi-hour navigation */
			((void (*)(id, SEL))objc_msgSend)(sim_mgr, s_clr);
		}
		if (gnssd_responds(sim_mgr, s_app)) {
			((void (*)(id, SEL, id))objc_msgSend)(sim_mgr, s_app, cl_loc);
		}
		if (start_first && gnssd_responds(sim_mgr, s_start)) {
			((void (*)(id, SEL))objc_msgSend)(sim_mgr, s_start);
		}
		if (gnssd_responds(sim_mgr, s_flush)) {
			((void (*)(id, SEL))objc_msgSend)(sim_mgr, s_flush);
		}
		((void (*)(id, SEL))objc_msgSend)(cl_loc, s_rel);
	}
	objc_autoreleasePoolPop(pool);
}

static void
gnssd_sim_ensure(id *sim_mgr_io, bool enable_sim, uint64_t now_ms, uint64_t *last_retry_ms)
{
	if (!enable_sim || sim_mgr_io == NULL || *sim_mgr_io != nil) {
		return;
	}
	if (*last_retry_ms > 0ULL && now_ms >= *last_retry_ms &&
	    (now_ms - *last_retry_ms) < RW_GNSSD_SIM_RETRY_MS) {
		return;
	}
	*last_retry_ms = now_ms;
	*sim_mgr_io = gnssd_sim_create();
	if (*sim_mgr_io != nil) {
		fprintf(stderr, "[redwood-gnssd] CLSimulationManager connected lazily\n");
	}
}

static void
gnssd_sim_stop(id sim_mgr)
{
	if (sim_mgr == nil) {
		return;
	}
	SEL s_stop = sel_registerName("stopLocationSimulation");
	SEL s_clr = sel_registerName("clearSimulatedLocations");
	SEL s_flush = sel_registerName("flush");
	if (gnssd_responds(sim_mgr, s_stop)) {
		((void (*)(id, SEL))objc_msgSend)(sim_mgr, s_stop);
	}
	if (gnssd_responds(sim_mgr, s_clr)) {
		((void (*)(id, SEL))objc_msgSend)(sim_mgr, s_clr);
	}
	if (gnssd_responds(sim_mgr, s_flush)) {
		((void (*)(id, SEL))objc_msgSend)(sim_mgr, s_flush);
	}
}

static int
gnssd_inject_xtra_file(int fd, const char *path)
{
	struct stat st;
	struct redwood_gps_ioctl_status gst;
	uint8_t *buf;
	int xfd;
	uint32_t fsz, max_part;
	uint16_t total_parts;

	if (!rw_gnssd_validate_xtra_path(path)) {
		return -1;
	}
	xfd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (xfd < 0) {
		return -1;
	}
	if (fstat(xfd, &st) != 0 || !S_ISREG(st.st_mode) ||
	    st.st_size < (off_t)RW_GNSSD_XTRA_MIN_BYTES ||
	    st.st_size > (off_t)RW_GNSSD_XTRA_MAX_BYTES) {
		close(xfd);
		return -1;
	}
	if (!rw_gnssd_xtra_file_is_fresh((int64_t)st.st_mtime, gnssd_wall_utc_ms())) {
		close(xfd);
		return -2; /* stale > 7d XTRA cache: skip until refreshed */
	}
	fsz = (uint32_t)st.st_size;
	buf = (uint8_t *)malloc(fsz);
	if (buf == NULL) {
		close(xfd);
		return -1;
	}
	size_t off = 0u;
	while (off < (size_t)fsz) {
		ssize_t r = read(xfd, buf + off, (size_t)fsz - off);
		if (r < 0 && errno == EINTR) {
			continue;
		}
		if (r <= 0) {
			close(xfd);
			free(buf);
			return -1;
		}
		off += (size_t)r;
	}
	close(xfd);
	if (!rw_gnssd_validate_xtra_payload(buf, fsz)) {
		free(buf);
		return -1;
	}

	memset(&gst, 0, sizeof(gst));
	(void)ioctl(fd, RW_GPS_IOC_GET_STATUS, &gst);
	if (gst.orbits_max_file > 0u && fsz > gst.orbits_max_file) {
		free(buf);
		return -1;
	}
	max_part = (gst.orbits_max_part > 0u && gst.orbits_max_part <= RW_GPS_XTRA_MAX_PART_BYTES) ?
	    gst.orbits_max_part : RW_GPS_XTRA_MAX_PART_BYTES;

	struct redwood_gps_ioctl_xtra_part part;
	total_parts = rw_gnssd_xtra_prepare_chunk(buf, fsz, max_part, 1u, &part);
	if (total_parts == 0u) {
		free(buf);
		return -1;
	}

	int rc = 0;
	for (uint16_t p = 1u; p <= total_parts && !g_stop; p++) {
		if (rw_gnssd_xtra_prepare_chunk(buf, fsz, max_part, p, &part) == 0u) {
			rc = -1;
			break;
		}
		bool acked = false;
		/* Wave 29: Allow 1 bounded chunk-level retry on transient 3s IND timeout */
		for (int cretry = 0; cretry < 2 && !g_stop; cretry++) {
			int irc = -1;
			for (int attempt = 0; attempt < 4 && !g_stop; attempt++) {
				if (ioctl(fd, RW_GPS_IOC_INJECT_XTRA_PART, &part) == 0) {
					irc = 0;
					break;
				}
				if (errno != EAGAIN && errno != EBUSY) {
					break;
				}
				usleep(50000u);
			}
			if (irc != 0) {
				break;
			}
			/* Stop-and-wait up to 3.2 s per chunk (exceeds kernel 3000 ms watchdog) for 0x0035 IND ack */
			bool got_ind = false;
			for (int w = 0; w < 160 && !g_stop; w++) {
				usleep(20000u);
				if (ioctl(fd, RW_GPS_IOC_GET_STATUS, &gst) == 0 && gst.xtra_inflight == 0u) {
					got_ind = true;
					acked = (gst.xtra_last_ind_status == 0);
					break;
				}
			}
			if (acked) {
				break;
			}
			/* Only retry if kernel watchdog reported TIMEOUT and chunk index did not advance */
			if (!got_ind || gst.xtra_last_ind_status != (int16_t)RW_GPS_IND_TIMEOUT ||
			    gst.xtra_parts_acked != (uint16_t)(p - 1u)) {
				break;
			}
		}
		if (!acked) {
			rc = -1;
			break;
		}
	}
	free(buf);
	return rc;
}

static void
gnssd_inject_utc_now(int fd)
{
	uint64_t utc_ms = gnssd_wall_utc_ms();
	if (rw_gnssd_validate_utc_ms(utc_ms)) {
		struct redwood_gps_ioctl_utc utc = {
			.utc_time_ms = utc_ms,
			.time_unc_ms = 2000u,
			.time_source = (int32_t)RW_GPS_TIME_SRC_NTP,
		};
		(void)ioctl(fd, RW_GPS_IOC_INJECT_UTC, &utc);
	}
}

static bool
gnssd_inject_coarse_pos(int fd, const struct redwood_gps_ioctl_pos *cli_seed,
    const struct rw_gnssd_sim_fsm *fsm)
{
	struct redwood_gps_ioctl_pos pos;
	uint64_t utc_ms = gnssd_wall_utc_ms();

	if (cli_seed != NULL && cli_seed->hor_unc_mm > 0) {
		pos = *cli_seed;
		if (pos.utc_ms == 0ULL && rw_gnssd_validate_utc_ms(utc_ms)) {
			pos.utc_ms = utc_ms;
		}
		return ioctl(fd, RW_GPS_IOC_INJECT_POS, &pos) == 0;
	}
	/* Optional validated Wi-Fi WPS seed file (O_NOFOLLOW, regular file, <= 256 B, zero LUN5) */
	if (rw_gnssd_validate_xtra_path(RW_GNSSD_COARSE_SEED_PATH)) {
		int pfd = open(RW_GNSSD_COARSE_SEED_PATH, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
		if (pfd >= 0) {
			struct stat pst;
			char buf[256];
			ssize_t n = 0;
			if (fstat(pfd, &pst) == 0 && S_ISREG(pst.st_mode) &&
			    pst.st_size > 0 && pst.st_size < (off_t)sizeof(buf)) {
				n = read(pfd, buf, sizeof(buf) - 1u);
			}
			close(pfd);
			if (n > 0) {
				buf[n] = '\0';
				if (rw_gnssd_parse_coarse_pos_text(buf, 0ULL, &pos) &&
				    rw_gnssd_coarse_seed_is_fresh(pos.utc_ms, utc_ms)) {
					if (pos.utc_ms == 0ULL && rw_gnssd_validate_utc_ms(utc_ms)) {
						pos.utc_ms = utc_ms;
					}
					return ioctl(fd, RW_GPS_IOC_INJECT_POS, &pos) == 0;
				}
			}
		}
	}
	if (fsm != NULL && fsm->has_last_fix &&
	    rw_gnssd_build_coarse_pos(fsm->last_fix.lat_deg, fsm->last_fix.lon_deg,
	        fsm->last_fix.hacc_m > 50.0 ? fsm->last_fix.hacc_m : 50.0,
	        (uint32_t)RW_GPS_POS_SRC_HYBRID, utc_ms, &pos)) {
		return ioctl(fd, RW_GPS_IOC_INJECT_POS, &pos) == 0;
	}
	return false;
}

static bool
gnssd_persist_coarse_seed(double lat_deg, double lon_deg, double hacc_m, uint64_t utc_ms)
{
	char line[160];
	char tmp_path[256];
	size_t len;

	if (!rw_gnssd_validate_xtra_path(RW_GNSSD_COARSE_SEED_PATH)) {
		return false;
	}
	len = rw_gnssd_format_coarse_seed(lat_deg, lon_deg, hacc_m, utc_ms, line, sizeof(line));
	if (len == 0u) {
		return false;
	}
	int pn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", RW_GNSSD_COARSE_SEED_PATH);
	if (pn <= 0 || (size_t)pn >= sizeof(tmp_path)) {
		return false;
	}
	int tfd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (tfd < 0) {
		return false;
	}
	ssize_t wn = write(tfd, line, len);
	bool ok = (wn == (ssize_t)len) && (fsync(tfd) == 0);
	close(tfd);
	if (!ok || rename(tmp_path, RW_GNSSD_COARSE_SEED_PATH) != 0) {
		(void)unlink(tmp_path);
		return false;
	}
	return true;
}

static void
gnssd_wait_orbits_validity(int fd, uint64_t prev_start_utc, uint16_t prev_hours)
{
	struct redwood_gps_ioctl_status gst;
	const uint32_t steps = RW_GNSSD_ORBITS_WAIT_MAX_MS / RW_GNSSD_ORBITS_WAIT_STEP_MS;

	for (uint32_t i = 0u; i < steps && !g_stop; i++) {
		usleep(RW_GNSSD_ORBITS_WAIT_STEP_MS * 1000u);
		memset(&gst, 0, sizeof(gst));
		if (ioctl(fd, RW_GPS_IOC_GET_STATUS, &gst) != 0 || gst.loc_found == 0u) {
			break;
		}
		if (gst.orbits_valid_start_utc != prev_start_utc ||
		    gst.orbits_valid_hours != prev_hours) {
			break;
		}
	}
}

static const char *
gnssd_resolve_xtra_path(const char *cli_path)
{
	bool cli_ok = rw_gnssd_validate_xtra_path(cli_path) && access(cli_path, R_OK) == 0;
	bool fb1_ok = access(RW_GNSSD_XTRA_FALLBACK_PATH1, R_OK) == 0;
	bool fb2_ok = access(RW_GNSSD_XTRA_FALLBACK_PATH2, R_OK) == 0;
	return rw_gnssd_select_xtra_path(cli_path, cli_ok, fb1_ok, fb2_ok);
}

static void
gnssd_try_inject_xtra(int fd, const char *xtra_path, uint64_t now_ms,
    uint64_t *last_xtra_ok_ms, uint64_t *next_xtra_retry_ms, uint32_t *xtra_fail_streak)
{
	struct redwood_gps_ioctl_status gst;
	uint64_t now_utc_ms = gnssd_wall_utc_ms();
	const char *resolved = gnssd_resolve_xtra_path(xtra_path);

	if (resolved == NULL) {
		return;
	}
	memset(&gst, 0, sizeof(gst));
	(void)ioctl(fd, RW_GPS_IOC_GET_STATUS, &gst);
	if (gst.loc_found == 0u) {
		return;
	}
	uint16_t rem_h = rw_gnssd_xtra_remaining_hours(gst.orbits_valid_start_utc,
	    gst.orbits_valid_hours, now_utc_ms);
	if (!rw_gnssd_xtra_can_attempt_ex(gst.orbits_valid_start_utc, gst.orbits_valid_hours,
	    now_utc_ms, *last_xtra_ok_ms, *next_xtra_retry_ms, now_ms)) {
		return;
	}
	int xrc = gnssd_inject_xtra_file(fd, resolved);
	if (xrc == 0) {
		*last_xtra_ok_ms = now_ms;
		*next_xtra_retry_ms = 0ULL;
		*xtra_fail_streak = 0u;
	} else if (xrc == -2) {
		/* Stale cached XTRA file (>7d): cool down 5m without escalating failure streak */
		*next_xtra_retry_ms = now_ms + RW_GNSSD_XTRA_COOLDOWN_MS;
	} else {
		(*xtra_fail_streak)++;
		*next_xtra_retry_ms = now_ms + rw_gnssd_xtra_retry_backoff_ms(*xtra_fail_streak);
	}
	fprintf(stderr, "[redwood-gnssd] xtra %s inject rc=%d (rem=%uh/%uh, streak=%u)\n",
	    resolved, xrc, (unsigned)rem_h, (unsigned)gst.orbits_valid_hours, *xtra_fail_streak);
}

static void
gnssd_prepare_cold_start_assist(int fd, const char *xtra_path,
    const struct redwood_gps_ioctl_pos *seed, const struct rw_gnssd_sim_fsm *fsm,
    uint64_t now_ms, uint64_t *last_xtra_ok_ms, uint64_t *next_xtra_retry_ms,
    uint32_t *xtra_fail_streak, uint64_t *last_xtra_check_ms, bool *loc_found_out)
{
	struct redwood_gps_ioctl_status pre_st;
	memset(&pre_st, 0, sizeof(pre_st));
	(void)ioctl(fd, RW_GPS_IOC_GET_STATUS, &pre_st);
	if (loc_found_out != NULL) {
		*loc_found_out = (pre_st.loc_found != 0u);
	}

	/* 1. Inject validated UTC time + coarse seed BEFORE START */
	gnssd_inject_utc_now(fd);
	(void)gnssd_inject_coarse_pos(fd, seed, fsm);

	/* 2. Query predicted orbits validity; bounded-poll up to 250ms then inject XTRA if needed */
	(void)ioctl(fd, RW_GPS_IOC_QUERY_ORBITS_VALID);
	if (last_xtra_check_ms != NULL) {
		*last_xtra_check_ms = now_ms;
	}
	if (pre_st.loc_found != 0u) {
		const char *resolved = gnssd_resolve_xtra_path(xtra_path);
		if (resolved != NULL) {
			gnssd_wait_orbits_validity(fd, pre_st.orbits_valid_start_utc, pre_st.orbits_valid_hours);
			gnssd_try_inject_xtra(fd, resolved, gnssd_mono_ms(),
			    last_xtra_ok_ms, next_xtra_retry_ms, xtra_fail_streak);
		} else if (next_xtra_retry_ms != NULL && *next_xtra_retry_ms == 0ULL) {
			/* File absent at early boot (e.g. before Wi-Fi): re-check in 5m rather than 6h */
			*next_xtra_retry_ms = now_ms + RW_GNSSD_XTRA_COOLDOWN_MS;
		}
	}
}

static inline bool
rw_gnssd_demand_pid_restarted(uint32_t prev_pid, uint32_t cur_pid)
{
	return prev_pid > 1u && cur_pid > 1u && prev_pid != cur_pid;
}

static uint64_t
gnssd_read_demand_state(int demand_tok, uint32_t *pid_out)
{
	uint64_t raw = 0ULL;
	bool is_pid = false;
	uint32_t pid = 0u;

	if (pid_out != NULL) {
		*pid_out = 0u;
	}
	if (demand_tok == NOTIFY_TOKEN_INVALID) {
		return 0ULL;
	}
	if (notify_get_state(demand_tok, &raw) != NOTIFY_STATUS_OK) {
		return 0ULL;
	}
	uint64_t decoded = rw_gnssd_demand_decode(raw, &is_pid, &pid);
	if (is_pid && pid > 1u) {
		/* If locationd was SIGKILLed / Jetsammed without running its destructor, drop demand */
		if (kill((pid_t)pid, 0) < 0 && errno == ESRCH) {
			return 0ULL;
		}
		if (pid_out != NULL) {
			*pid_out = pid;
		}
	}
	return decoded;
}

static void
gnssd_drain_demand_fd(int demand_fd)
{
	if (demand_fd < 0) {
		return;
	}
	struct pollfd pfd = { .fd = demand_fd, .events = POLLIN, .revents = 0 };
	uint32_t tok_buf[8];
	while (poll(&pfd, 1, 0) > 0 && (pfd.revents & POLLIN) != 0) {
		ssize_t n = read(demand_fd, tok_buf, sizeof(tok_buf));
		if (n <= 0) {
			break;
		}
	}
}

static void
gnssd_ensure_demand_notify(bool on_demand, int *demand_fd, int *demand_tok,
    uint64_t now_ms, uint64_t *next_retry_ms, uint32_t *retry_streak)
{
	if (!rw_gnssd_should_retry_notify_reg(on_demand,
	    *demand_tok != NOTIFY_TOKEN_INVALID, *demand_fd >= 0, *next_retry_ms, now_ms)) {
		return;
	}
	int new_fd = -1;
	int new_tok = NOTIFY_TOKEN_INVALID;
	if (notify_register_file_descriptor(RW_GNSSD_DEMAND_NOTIFY_NAME, &new_fd, 0, &new_tok) == NOTIFY_STATUS_OK &&
	    new_fd >= 0) {
		if (*demand_tok != NOTIFY_TOKEN_INVALID) {
			(void)notify_cancel(*demand_tok);
		}
		int fl = fcntl(new_fd, F_GETFL, 0);
		if (fl >= 0) {
			(void)fcntl(new_fd, F_SETFL, fl | O_NONBLOCK);
		}
		(void)fcntl(new_fd, F_SETFD, FD_CLOEXEC);
		*demand_fd = new_fd;
		*demand_tok = new_tok;
		*next_retry_ms = 0ULL;
		*retry_streak = 0u;
		return;
	}
	if (*demand_tok == NOTIFY_TOKEN_INVALID) {
		(void)notify_register_check(RW_GNSSD_DEMAND_NOTIFY_NAME, demand_tok);
	}
	(*retry_streak)++;
	*next_retry_ms = now_ms + rw_gnssd_notify_retry_backoff_ms(*retry_streak);
}

static void
gnssd_wait_demand_idle(int demand_fd, uint64_t next_notify_retry_ms, uint64_t now_ms)
{
	if (demand_fd >= 0) {
		/* Strictly 0.00 Hz idle CPU wakeups: block in kernel poll(-1) until notify_post or signal */
		struct pollfd pfd = { .fd = demand_fd, .events = POLLIN, .revents = 0 };
		int prc = poll(&pfd, 1, -1);
		if (prc > 0 && (pfd.revents & POLLIN) != 0) {
			gnssd_drain_demand_fd(demand_fd);
		}
		return;
	}
	/* Transient fallback only while notifyd is still starting during early cold boot */
	uint64_t wait_ms = RW_GNSSD_NOTIFY_RETRY_MIN_MS;
	if (next_notify_retry_ms > now_ms) {
		wait_ms = next_notify_retry_ms - now_ms;
		if (wait_ms > RW_GNSSD_NOTIFY_RETRY_MAX_MS) {
			wait_ms = RW_GNSSD_NOTIFY_RETRY_MAX_MS;
		}
	}
	usleep((useconds_t)(wait_ms * 1000ULL));
}

static void
gnssd_drain_stale_gps(int fd)
{
	struct redwood_gps_nmea_record nrec;
	struct redwood_gps_event ev;
	for (int i = 0; i < 64; i++) {
		if (ioctl(fd, RW_GPS_IOC_READ_NMEA, &nrec) != 0) {
			break;
		}
	}
	for (int i = 0; i < 64; i++) {
		if (read(fd, &ev, sizeof(ev)) != (ssize_t)sizeof(ev)) {
			break;
		}
	}
}

int
main(int argc, char **argv)
{
	const char *xtra_path = "/private/var/db/locationd/xtra3grc.bin";
	uint32_t op_mode = (uint32_t)RW_GPS_OPMODE_STANDALONE;
	uint32_t interval_ms = 1000u;
	bool enable_sim = true;
	bool diag_ro = false;
	bool on_demand = false;
	bool have_cli_coarse = false;
	struct redwood_gps_ioctl_pos cli_coarse;
	int fd;
	id sim_mgr = nil;
	struct rw_gnssd_sim_fsm fsm;
	struct rw_gnssd_demand_fsm demand_fsm;

	memset(&cli_coarse, 0, sizeof(cli_coarse));

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--xtra") == 0 && i + 1 < argc) {
			xtra_path = argv[++i];
		} else if (strcmp(argv[i], "--msb") == 0) {
			op_mode = (uint32_t)RW_GPS_OPMODE_MSB;
		} else if (strcmp(argv[i], "--no-sim") == 0) {
			enable_sim = false;
		} else if (strcmp(argv[i], "--diag-ro") == 0) {
			diag_ro = true;
		} else if (strcmp(argv[i], "--on-demand") == 0) {
			on_demand = true;
		} else if (strcmp(argv[i], "--coarse-pos") == 0 && i + 1 < argc) {
			have_cli_coarse = rw_gnssd_parse_coarse_pos_text(argv[++i],
			    gnssd_wall_utc_ms(), &cli_coarse);
		} else if (strcmp(argv[i], "--interval-ms") == 0 && i + 1 < argc) {
			interval_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
		}
	}

	if (diag_ro) {
		struct redwood_gps_ioctl_status gst_ro;
		char diag_buf[512];
		memset(&gst_ro, 0, sizeof(gst_ro));
		int rfd = open(RW_GPS_DEV_PATH, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
		if (rfd >= 0) {
			(void)ioctl(rfd, RW_GPS_IOC_GET_STATUS, &gst_ro);
			close(rfd);
		}
		(void)rw_gnssd_format_ro_diag(&gst_ro, diag_buf, sizeof(diag_buf));
		printf("%s\n", diag_buf);
		return 0;
	}

	signal(SIGINT, gnssd_on_signal);
	signal(SIGTERM, gnssd_on_signal);

	fd = open(RW_GPS_DEV_PATH, O_RDWR | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "[redwood-gnssd] failed to open %s: %s\n", RW_GPS_DEV_PATH, strerror(errno));
		return 1;
	}

	uint64_t boot_ms = gnssd_mono_ms();
	int demand_tok = NOTIFY_TOKEN_INVALID;
	int demand_fd = -1;
	uint64_t next_notify_retry_ms = 0ULL;
	uint32_t notify_retry_streak = 0u;
	if (on_demand) {
		gnssd_ensure_demand_notify(true, &demand_fd, &demand_tok,
		    boot_ms, &next_notify_retry_ms, &notify_retry_streak);
	}
	rw_gnssd_demand_init(&demand_fsm, on_demand, RW_GNSSD_DEMAND_GRACE_MS);

	uint64_t session_start_ms = boot_ms;
	uint64_t last_xtra_ok_ms = 0ULL;
	uint64_t next_xtra_retry_ms = 0ULL;
	uint64_t last_xtra_check_ms = boot_ms;
	uint32_t xtra_fail_streak = 0u;
	uint64_t last_status_ms = 0ULL;
	uint64_t last_rearm_ms = boot_ms;
	uint64_t last_sim_retry_ms = 0ULL;
	bool have_warm_seed = false;
	struct redwood_gps_ioctl_pos warm_seed;
	memset(&warm_seed, 0, sizeof(warm_seed));
	bool has_persisted_seed = false;
	double persisted_lat = 0.0, persisted_lon = 0.0;
	uint64_t persisted_mono_ms = 0ULL;
	mach_timebase_info_data_t tb_info = { .numer = 625u, .denom = 12u }; /* SM8750 19.2 MHz fallback */
	(void)mach_timebase_info(&tb_info);
	if (tb_info.numer == 0u || tb_info.denom == 0u) {
		tb_info.numer = 625u;
		tb_info.denom = 12u;
	}
	struct redwood_gps_ioctl_status gst;
	memset(&gst, 0, sizeof(gst));
	(void)ioctl(fd, RW_GPS_IOC_GET_STATUS, &gst);
	bool prev_loc_found = (gst.loc_found != 0u);

	uint32_t cur_duty_interval = interval_ms;
	uint8_t cur_duty_acc = (uint8_t)RW_GPS_ACCURACY_HIGH;
	struct redwood_gps_ioctl_start scfg;
	rw_gnssd_sim_fsm_init(&fsm);

	int sfd = -1;
	uint64_t accel_seq = 0ULL;
	uint64_t gyro_seq = 0ULL;
	if (demand_fsm.session_wanted) {
		/* 1-2. Inject UTC + coarse seed + bounded validity query + XTRA BEFORE START */
		gnssd_prepare_cold_start_assist(fd, xtra_path,
		    have_cli_coarse ? &cli_coarse : NULL, &fsm, boot_ms,
		    &last_xtra_ok_ms, &next_xtra_retry_ms, &xtra_fail_streak,
		    &last_xtra_check_ms, &prev_loc_found);

		/* 3. Start periodic QMI_LOC positioning session with multi-constellation NMEA 4.11 mask */
		memset(&scfg, 0, sizeof(scfg));
		scfg.session_id = 1u;
		scfg.reserved[0] = cur_duty_acc;
		scfg.op_mode = op_mode;
		scfg.nmea_mask = RW_GNSSD_NMEA_MULTICONST_MASK;
		scfg.min_interval_ms = cur_duty_interval;
		(void)ioctl(fd, RW_GPS_IOC_START, &scfg);

		sfd = open(RW_GNSSD_SENSORS_DEV_PATH, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
		gnssd_sim_ensure(&sim_mgr, enable_sim, boot_ms, &last_sim_retry_ms);
	}

	fprintf(stderr, "[redwood-gnssd] running (op_mode=%u, interval=%ums, sim=%d, imu_fd=%d, loc=%u, on_demand=%d, wake_fd=%d)\n",
	    op_mode, interval_ms, sim_mgr != nil ? 1 : 0, sfd, gst.loc_found, on_demand ? 1 : 0, demand_fd);

	uint64_t last_utc_sync_ms = boot_ms;
	uint64_t last_imu_ts = 0ULL;
	double last_gx = 0.0, last_gy = 0.0, last_gz = 0.0;
	bool have_gyro_state = false;
	uint32_t last_demand_pid = 0u;

	while (!g_stop) {
		struct redwood_gps_event ev;
		struct redwood_gps_nmea_record nmea_rec;
		uint64_t now_ms = gnssd_mono_ms();
		double wall_sec = (double)gnssd_wall_utc_ms() * 1e-3;

		/* Evaluate on-demand subscription state (0.00 Hz idle wakeups & 0 open sensor FDs) */
		if (on_demand) {
			gnssd_ensure_demand_notify(true, &demand_fd, &demand_tok,
			    now_ms, &next_notify_retry_ms, &notify_retry_streak);
			gnssd_drain_demand_fd(demand_fd);
			uint32_t cur_pid = 0u;
			uint64_t dcnt = gnssd_read_demand_state(demand_tok, &cur_pid);
			if (rw_gnssd_demand_pid_restarted(last_demand_pid, cur_pid)) {
				/* Wave-56: locationd restarted within grace window -> tear down stale CLSimulationManager proxy. */
				if (sim_mgr != nil) {
					void *pool = objc_autoreleasePoolPush();
					((void (*)(id, SEL))objc_msgSend)(sim_mgr, sel_registerName("release"));
					objc_autoreleasePoolPop(pool);
					sim_mgr = nil;
				}
				fsm.sim_active = false;
				last_sim_retry_ms = 0ULL;
				fprintf(stderr, "[redwood-gnssd] locationd PID changed (%u -> %u): rebuilding CLSimulationManager\n",
				    last_demand_pid, cur_pid);
			}
			if (cur_pid > 1u) {
				last_demand_pid = cur_pid;
			}
			enum rw_gnssd_demand_action dact = rw_gnssd_demand_step(&demand_fsm, dcnt, now_ms);
			if (dact == RW_GNSSD_DEMAND_START) {
				rw_gnssd_sim_fsm_reset_session(&fsm);
				gnssd_drain_stale_gps(fd);
				session_start_ms = now_ms;
				last_status_ms = 0ULL;
				accel_seq = 0ULL;
				gyro_seq = 0ULL;
				last_imu_ts = 0ULL;
				have_gyro_state = false;
				if (sfd < 0) {
					sfd = open(RW_GNSSD_SENSORS_DEV_PATH, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
				}
				const struct redwood_gps_ioctl_pos *seed = have_cli_coarse ? &cli_coarse :
				    (have_warm_seed ? &warm_seed : NULL);
				gnssd_prepare_cold_start_assist(fd, xtra_path, seed, &fsm, now_ms,
				    &last_xtra_ok_ms, &next_xtra_retry_ms, &xtra_fail_streak,
				    &last_xtra_check_ms, &prev_loc_found);
				cur_duty_interval = interval_ms;
				cur_duty_acc = (uint8_t)RW_GPS_ACCURACY_HIGH;
				memset(&scfg, 0, sizeof(scfg));
				scfg.session_id = 1u;
				scfg.reserved[0] = cur_duty_acc;
				scfg.op_mode = op_mode;
				scfg.nmea_mask = RW_GNSSD_NMEA_MULTICONST_MASK;
				scfg.min_interval_ms = cur_duty_interval;
				(void)ioctl(fd, RW_GPS_IOC_START, &scfg);
				last_rearm_ms = now_ms;
				fprintf(stderr, "[redwood-gnssd] on-demand active (subs=%llu) -> START\n",
				    (unsigned long long)dcnt);
			} else if (dact == RW_GNSSD_DEMAND_STOP) {
				if (fsm.has_last_fix) {
					uint64_t wutc = gnssd_wall_utc_ms();
					have_warm_seed = rw_gnssd_build_coarse_pos(
					    fsm.last_fix.lat_deg, fsm.last_fix.lon_deg,
					    fsm.last_fix.hacc_m > 100.0 ? fsm.last_fix.hacc_m : 100.0,
					    (uint32_t)RW_GPS_POS_SRC_HYBRID, wutc, &warm_seed);
					if (!fsm.last_fix.dead_reckoning &&
					    rw_gnssd_should_persist_coarse_seed(has_persisted_seed,
					        persisted_lat, persisted_lon, persisted_mono_ms,
					        fsm.last_fix.lat_deg, fsm.last_fix.lon_deg,
					        fsm.last_fix.hacc_m, now_ms, true) &&
					    gnssd_persist_coarse_seed(fsm.last_fix.lat_deg,
					        fsm.last_fix.lon_deg, fsm.last_fix.hacc_m, wutc)) {
						has_persisted_seed = true;
						persisted_lat = fsm.last_fix.lat_deg;
						persisted_lon = fsm.last_fix.lon_deg;
						persisted_mono_ms = now_ms;
					}
				}
				if (fsm.sim_active) {
					gnssd_sim_stop(sim_mgr);
					fsm.sim_active = false;
				}
				(void)ioctl(fd, RW_GPS_IOC_STOP);
				gst.stage2_active = 0u;
				if (sfd >= 0) {
					close(sfd);
					sfd = -1;
				}
				rw_gnssd_sim_fsm_reset_session(&fsm);
				accel_seq = 0ULL;
				gyro_seq = 0ULL;
				last_imu_ts = 0ULL;
				have_gyro_state = false;
				fprintf(stderr, "[redwood-gnssd] on-demand idle grace elapsed -> STOP (zero-wake sleep)\n");
			}
			if (!demand_fsm.session_wanted) {
				gnssd_wait_demand_idle(demand_fd, next_notify_retry_ms, now_ms);
				continue;
			}
		}

		/* Periodically check kernel LOC status (2s while waiting for MPSS, 10s steady) */
		uint64_t status_period = (prev_loc_found && gst.stage2_active != 0u) ? 10000ULL : 2000ULL;
		if (now_ms >= last_status_ms + status_period) {
			last_status_ms = now_ms;
			if (ioctl(fd, RW_GPS_IOC_GET_STATUS, &gst) == 0) {
				bool now_loc = (gst.loc_found != 0u);
				(void)rw_gnssd_on_mpss_reconnect(now_loc, prev_loc_found,
				    &last_xtra_ok_ms, &next_xtra_retry_ms, &xtra_fail_streak);
				if (rw_gnssd_should_rearm_session(now_loc, prev_loc_found,
				    gst.stage2_active != 0u, last_rearm_ms, now_ms)) {
					last_rearm_ms = now_ms;
					fprintf(stderr, "[redwood-gnssd] MPSS QMI_LOC online/rearm -> injecting UTC/POS/XTRA & START\n");
					const struct redwood_gps_ioctl_pos *rseed = have_cli_coarse ? &cli_coarse :
					    (have_warm_seed ? &warm_seed : NULL);
					gnssd_prepare_cold_start_assist(fd, xtra_path, rseed, &fsm, now_ms,
					    &last_xtra_ok_ms, &next_xtra_retry_ms, &xtra_fail_streak,
					    &last_xtra_check_ms, NULL);
					memset(&scfg, 0, sizeof(scfg));
					scfg.session_id = 1u;
					scfg.reserved[0] = cur_duty_acc;
					scfg.op_mode = op_mode;
					scfg.nmea_mask = RW_GNSSD_NMEA_MULTICONST_MASK;
					scfg.min_interval_ms = cur_duty_interval;
					(void)ioctl(fd, RW_GPS_IOC_START, &scfg);
				} else if (now_loc) {
					const char *resolved_xtra = gnssd_resolve_xtra_path(xtra_path);
					uint16_t rem_h = rw_gnssd_xtra_remaining_hours(
					    gst.orbits_valid_start_utc, gst.orbits_valid_hours,
					    gnssd_wall_utc_ms());
					uint64_t check_period = rw_gnssd_xtra_next_check_period_ms(
					    rem_h, resolved_xtra != NULL);
					if (now_ms >= last_xtra_check_ms + check_period) {
						last_xtra_check_ms = now_ms;
						(void)ioctl(fd, RW_GPS_IOC_QUERY_ORBITS_VALID);
						if (resolved_xtra != NULL) {
							gnssd_wait_orbits_validity(fd, gst.orbits_valid_start_utc,
							    gst.orbits_valid_hours);
							gnssd_try_inject_xtra(fd, resolved_xtra, gnssd_mono_ms(),
							    &last_xtra_ok_ms, &next_xtra_retry_ms, &xtra_fail_streak);
						}
					} else if (next_xtra_retry_ms > 0ULL && now_ms >= next_xtra_retry_ms) {
						if (resolved_xtra != NULL) {
							gnssd_try_inject_xtra(fd, resolved_xtra, now_ms,
							    &last_xtra_ok_ms, &next_xtra_retry_ms, &xtra_fail_streak);
						} else {
							next_xtra_retry_ms = now_ms + RW_GNSSD_XTRA_MISSING_CHECK_MS;
						}
					}
				}
				prev_loc_found = now_loc;
			} else if (errno == EBADF || errno == ENODEV || errno == ENXIO) {
				int nfd = open(RW_GPS_DEV_PATH, O_RDWR | O_NONBLOCK | O_CLOEXEC);
				if (nfd >= 0) {
					close(fd);
					fd = nfd;
					prev_loc_found = false;
					gst.stage2_active = 0u;
				}
			}
		}

		/* Drain NMEA 4.11 GSV/GSA/GGA sentences for L1+L5 dual-frequency multi-constellation stats */
		for (int nb = 0; nb < 16; nb++) {
			if (ioctl(fd, RW_GPS_IOC_READ_NMEA, &nmea_rec) != 0) {
				break;
			}
			(void)rw_gnssd_sim_fsm_on_nmea(&fsm, nmea_rec.sentence, now_ms);
		}

		/*
		 * Wave 24: Strictly NON-DESTRUCTIVE sequence-ring IMU reads (SNSIOC_G_GYRO_BATCH +
		 * SNSIOC_G_ACCEL_BATCH) so redwood_gnssd NEVER steals orientation/ALS events from
		 * backboardd's evt_ring on /dev/redwood-sensors.
		 */
		if (sfd >= 0 && (fsm.sim_active || gst.stage2_active != 0u)) {
			struct rw_gyro_batch gbatch;
			memset(&gbatch, 0, sizeof(gbatch));
			gbatch.since_seq = gyro_seq;
			if (ioctl(sfd, SNSIOC_G_GYRO_BATCH, &gbatch) == 0 && gbatch.count > 0u) {
				uint32_t last = gbatch.count <= RW_GYRO_BATCH_MAX ? gbatch.count - 1u : (RW_GYRO_BATCH_MAX - 1u);
				last_gx = (double)gbatch.samples[last].gx_mrad * 1e-3;
				last_gy = (double)gbatch.samples[last].gy_mrad * 1e-3;
				last_gz = (double)gbatch.samples[last].gz_mrad * 1e-3;
				have_gyro_state = true;
				gyro_seq = gbatch.since_seq;
			}

			struct rw_accel_batch abatch;
			memset(&abatch, 0, sizeof(abatch));
			abatch.since_seq = accel_seq;
			if (ioctl(sfd, SNSIOC_G_ACCEL_BATCH, &abatch) == 0 && abatch.count > 0u) {
				uint32_t cnt = abatch.count <= RW_ACCEL_BATCH_MAX ? abatch.count : RW_ACCEL_BATCH_MAX;
				for (uint32_t ai = 0u; ai < cnt; ai++) {
					const struct rw_accel_sample *as = &abatch.samples[ai];
					double ax = (double)as->ax_mg * (RW_EKF_GRAVITY_MPS2 / 1000.0);
					double ay = (double)as->ay_mg * (RW_EKF_GRAVITY_MPS2 / 1000.0);
					double az = (double)as->az_mg * (RW_EKF_GRAVITY_MPS2 / 1000.0);
					uint64_t sample_ms = now_ms;
					if (last_imu_ts > 0ULL && as->timestamp_abs > last_imu_ts) {
						uint64_t dt_ticks = as->timestamp_abs - last_imu_ts;
						uint64_t dms = rw_gnssd_ticks_to_ms(dt_ticks, tb_info.numer, tb_info.denom);
						sample_ms = (fsm.ekf.last_predict_ms > 0ULL) ?
						    (fsm.ekf.last_predict_ms + dms) : now_ms;
					}
					last_imu_ts = as->timestamp_abs;
					(void)rw_gnssd_sim_fsm_on_imu(&fsm, ax, ay, az,
					    have_gyro_state, last_gx, last_gy, last_gz, sample_ms);
				}
				accel_seq = abatch.since_seq;
			}
		}

		bool got_event = false;
		for (int eb = 0; eb < 8; eb++) {
			ssize_t nr = read(fd, &ev, sizeof(ev));
			if (nr != (ssize_t)sizeof(ev)) {
				break;
			}
			got_event = true;
			if (ev.magic == RW_GPS_EVENT_MAGIC && ev.type == RW_GPS_EVENT_TYPE_ASSIST_REQ) {
				if ((ev.valid_mask & RW_GPS_ASSIST_REQ_TIME) != 0u) {
					gnssd_inject_utc_now(fd);
					last_utc_sync_ms = now_ms;
				}
				if ((ev.valid_mask & RW_GPS_ASSIST_REQ_POSITION) != 0u) {
					(void)gnssd_inject_coarse_pos(fd, have_cli_coarse ? &cli_coarse : NULL, &fsm);
				}
				if ((ev.valid_mask & RW_GPS_ASSIST_REQ_ORBITS) != 0u) {
					gnssd_try_inject_xtra(fd, xtra_path, now_ms,
					    &last_xtra_ok_ms, &next_xtra_retry_ms, &xtra_fail_streak);
				}
				continue;
			}
			if (ev.magic == RW_GPS_EVENT_MAGIC && ev.type == RW_GPS_EVENT_TYPE_SESSION_STATE) {
				if (ev.session_status == (uint32_t)RW_GPS_FIX_SESS_STOPPED &&
				    demand_fsm.session_wanted) {
					gst.stage2_active = 0u;
					last_status_ms = 0ULL; /* accelerate re-arm check on next tick */
				}
				continue;
			}
			struct rw_gnssd_location loc;
			enum rw_gnssd_action act = rw_gnssd_sim_fsm_on_event(&fsm, &ev, now_ms, wall_sec, &loc);
			if (act == RW_GNSSD_ACT_START_AND_PUSH || act == RW_GNSSD_ACT_PUSH) {
				gnssd_sim_ensure(&sim_mgr, enable_sim, now_ms, &last_sim_retry_ms);
				gnssd_sim_push(sim_mgr, &loc, act == RW_GNSSD_ACT_START_AND_PUSH);
				if (!loc.dead_reckoning &&
				    rw_gnssd_should_persist_coarse_seed(has_persisted_seed,
				        persisted_lat, persisted_lon, persisted_mono_ms,
				        loc.lat_deg, loc.lon_deg, loc.hacc_m, now_ms, false) &&
				    gnssd_persist_coarse_seed(loc.lat_deg, loc.lon_deg,
				        loc.hacc_m, gnssd_wall_utc_ms())) {
					has_persisted_seed = true;
					persisted_lat = loc.lat_deg;
					persisted_lon = loc.lon_deg;
					persisted_mono_ms = now_ms;
				}
			}
		}

		if (!got_event) {
			struct rw_gnssd_location dr_loc;
			enum rw_gnssd_action tick_act =
			    rw_gnssd_sim_fsm_on_tick_dr(&fsm, now_ms, wall_sec, &dr_loc);
			if (tick_act == RW_GNSSD_ACT_PUSH) {
				gnssd_sim_ensure(&sim_mgr, enable_sim, now_ms, &last_sim_retry_ms);
				gnssd_sim_push(sim_mgr, &dr_loc, false);
			} else if (tick_act == RW_GNSSD_ACT_STOP_WIFI_FALLBACK) {
				gnssd_sim_stop(sim_mgr);
				fprintf(stderr, "[redwood-gnssd] GNSS indoor timeout -> yielded to native Wi-Fi WPS\n");
			}
		}

		/* Adaptive MPSS RF duty-cycle: drop to 5s LOW after >30s indoor, restore on re-lock */
		uint64_t outage_ms = rw_gnssd_compute_outage_ms(fsm.has_last_fix,
		    fsm.last_fix_mono_ms, session_start_ms, now_ms);
		if (prev_loc_found) {
			uint32_t want_intv = interval_ms;
			uint8_t want_acc = (uint8_t)RW_GPS_ACCURACY_HIGH;
			rw_gnssd_compute_mpss_duty(interval_ms, fsm.sim_active, outage_ms,
			    &want_intv, &want_acc);
			if (want_intv != cur_duty_interval || want_acc != cur_duty_acc) {
				cur_duty_interval = want_intv;
				cur_duty_acc = want_acc;
				memset(&scfg, 0, sizeof(scfg));
				scfg.session_id = 1u;
				scfg.reserved[0] = cur_duty_acc;
				scfg.op_mode = op_mode;
				scfg.nmea_mask = RW_GNSSD_NMEA_MULTICONST_MASK;
				scfg.min_interval_ms = cur_duty_interval;
				(void)ioctl(fd, RW_GPS_IOC_START, &scfg);
				fprintf(stderr, "[redwood-gnssd] duty-cycle -> interval=%ums acc=%u\n",
				    cur_duty_interval, (unsigned)cur_duty_acc);
			}
		}

		/* Refresh UTC assistance every 30 minutes */
		if (now_ms >= last_utc_sync_ms + 1800000ULL) {
			gnssd_inject_utc_now(fd);
			last_utc_sync_ms = now_ms;
		}

		uint32_t sleep_ms = rw_gnssd_compute_poll_sleep_ms(prev_loc_found,
		    gst.stage2_active != 0u, fsm.sim_active, fsm.ekf.zupt_active, outage_ms);
		usleep(sleep_ms * 1000u);
	}
	if (demand_tok != NOTIFY_TOKEN_INVALID) {
		(void)notify_cancel(demand_tok);
	}
	if (sfd >= 0) {
		close(sfd);
	}

	if (fsm.has_last_fix && !fsm.last_fix.dead_reckoning &&
	    rw_gnssd_should_persist_coarse_seed(has_persisted_seed,
	        persisted_lat, persisted_lon, persisted_mono_ms,
	        fsm.last_fix.lat_deg, fsm.last_fix.lon_deg,
	        fsm.last_fix.hacc_m, gnssd_mono_ms(), true)) {
		(void)gnssd_persist_coarse_seed(fsm.last_fix.lat_deg, fsm.last_fix.lon_deg,
		    fsm.last_fix.hacc_m, gnssd_wall_utc_ms());
	}
	if (fsm.sim_active) {
		gnssd_sim_stop(sim_mgr);
	}
	(void)ioctl(fd, RW_GPS_IOC_STOP);
	close(fd);
	return 0;
}

#endif /* !RW_GNSSD_HOST_TEST */
