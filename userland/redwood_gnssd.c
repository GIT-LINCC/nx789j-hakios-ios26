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

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

/* ---- Pure-C validation, XTRA chunking & hybrid GNSS/Wi-Fi simulation FSM ---- */

#define RW_GNSSD_UTC_MIN_MS             1704067200000ULL /* 2024-01-01T00:00:00Z */
#define RW_GNSSD_UTC_MAX_MS             2524608000000ULL /* 2050-01-01T00:00:00Z */
#define RW_GNSSD_XTRA_MIN_BYTES         64u
#define RW_GNSSD_XTRA_MAX_BYTES         524288u          /* 512 KiB safety cap */
#define RW_GNSSD_MAX_HACC_M             150.0
#define RW_GNSSD_FALLBACK_TIMEOUT_MS    8000ULL          /* release to Wi-Fi WPS after 8 s indoor */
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
};

struct rw_gnssd_sim_fsm {
	bool                    sim_active;
	bool                    has_last_fix;
	uint64_t                last_fix_mono_ms;
	struct rw_gnssd_location last_fix;
	uint32_t                outlier_streak;
	double                  pending_lat;
	double                  pending_lon;
	uint32_t                pushed_count;
	uint32_t                rejected_outliers;
	uint32_t                fallback_count;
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
	}
}

/*
 * Process one 96-byte kernel event from /dev/redwood-gps and decide whether to
 * start/push to CLSimulationManager or ignore.
 */
static inline enum rw_gnssd_action
rw_gnssd_sim_fsm_on_event(struct rw_gnssd_sim_fsm *fsm, const struct redwood_gps_event *ev,
    uint64_t now_mono_ms, double fallback_wall_utc_sec, struct rw_gnssd_location *out_loc)
{
	double lat, lon, hacc;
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

	if (fsm->has_last_fix && now_mono_ms >= fsm->last_fix_mono_ms) {
		double dt_s = (double)(now_mono_ms - fsm->last_fix_mono_ms) * 1e-3;
		if (dt_s < 0.25) {
			dt_s = 0.25;
		}
		double dist_m = rw_gnssd_haversine_m(fsm->last_fix.lat_deg, fsm->last_fix.lon_deg, lat, lon);
		if (dist_m / dt_s > RW_GNSSD_OUTLIER_SPEED_M_S && dist_m > 500.0) {
			if (fsm->outlier_streak > 0u &&
			    rw_gnssd_haversine_m(fsm->pending_lat, fsm->pending_lon, lat, lon) < 250.0) {
				fsm->outlier_streak++;
			} else {
				fsm->outlier_streak = 1u;
			}
			fsm->pending_lat = lat;
			fsm->pending_lon = lon;
			if (fsm->outlier_streak < RW_GNSSD_CONFIRM_STREAK) {
				fsm->rejected_outliers++;
				return RW_GNSSD_ACT_NONE;
			}
		}
	}

	fsm->outlier_streak = 0u;
	memset(&loc, 0, sizeof(loc));
	loc.lat_deg = lat;
	loc.lon_deg = lon;
	loc.alt_m = ((ev->valid_mask & RW_GPS_POS_VALID_ALT_MSL) != 0u) ?
	    ((double)ev->alt_msl_mm * 1e-3) : 0.0;
	loc.hacc_m = hacc;
	loc.vacc_m = ((ev->valid_mask & RW_GPS_POS_VALID_VERT_UNC) != 0u && ev->vert_unc_mm > 0) ?
	    ((double)ev->vert_unc_mm * 1e-3) : -1.0;
	loc.speed_m_s = ((ev->valid_mask & RW_GPS_POS_VALID_SPEED) != 0u && ev->speed_mm_s >= 0) ?
	    ((double)ev->speed_mm_s * 1e-3) : -1.0;
	loc.course_deg = ((ev->valid_mask & RW_GPS_POS_VALID_HEADING) != 0u &&
	    ev->heading_mdeg >= 0 && ev->heading_mdeg <= 360000) ?
	    ((double)ev->heading_mdeg * 1e-3) : -1.0;
	loc.utc_sec = ((ev->valid_mask & RW_GPS_POS_VALID_UTC) != 0u &&
	    rw_gnssd_validate_utc_ms(ev->utc_ms)) ?
	    ((double)ev->utc_ms * 1e-3) : fallback_wall_utc_sec;
	loc.sv_visible = ev->sv_visible;
	loc.sv_tracking = ev->sv_tracking;

	fsm->last_fix = loc;
	fsm->has_last_fix = true;
	fsm->last_fix_mono_ms = now_mono_ms;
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
 * Periodic timeout check: if GNSS has gone silent indoors (> 8 s), release CLSimulationManager
 * so native iOS locationd Wi-Fi WPS immediately takes over.
 */
static inline enum rw_gnssd_action
rw_gnssd_sim_fsm_on_tick(struct rw_gnssd_sim_fsm *fsm, uint64_t now_mono_ms)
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
	return RW_GNSSD_ACT_NONE;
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

/* ========================================================================== *
 * Darwin / iOS 26 Runtime Daemon (skipped in host ASan+UBSan unit tests)     *
 * ========================================================================== */

#ifndef RW_GNSSD_HOST_TEST

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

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
		if (start_first) {
			SEL s_clr = sel_registerName("clearSimulatedLocations");
			SEL s_start = sel_registerName("startLocationSimulation");
			if (gnssd_responds(sim_mgr, s_clr)) {
				((void (*)(id, SEL))objc_msgSend)(sim_mgr, s_clr);
			}
			if (gnssd_responds(sim_mgr, s_start)) {
				((void (*)(id, SEL))objc_msgSend)(sim_mgr, s_start);
			}
		}
		SEL s_app = sel_registerName("appendSimulatedLocation:");
		SEL s_flush = sel_registerName("flush");
		if (gnssd_responds(sim_mgr, s_app)) {
			((void (*)(id, SEL, id))objc_msgSend)(sim_mgr, s_app, cl_loc);
		}
		if (gnssd_responds(sim_mgr, s_flush)) {
			((void (*)(id, SEL))objc_msgSend)(sim_mgr, s_flush);
		}
		((void (*)(id, SEL))objc_msgSend)(cl_loc, s_rel);
	}
	objc_autoreleasePoolPop(pool);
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
	FILE *fp;
	uint32_t fsz, max_part;
	uint16_t total_parts;

	if (path == NULL || stat(path, &st) != 0 || st.st_size < (off_t)RW_GNSSD_XTRA_MIN_BYTES ||
	    st.st_size > (off_t)RW_GNSSD_XTRA_MAX_BYTES) {
		return -1;
	}
	fsz = (uint32_t)st.st_size;
	buf = (uint8_t *)malloc(fsz);
	if (buf == NULL) {
		return -1;
	}
	fp = fopen(path, "rb");
	if (fp == NULL || fread(buf, 1, fsz, fp) != fsz) {
		if (fp != NULL) fclose(fp);
		free(buf);
		return -1;
	}
	fclose(fp);

	memset(&gst, 0, sizeof(gst));
	(void)ioctl(fd, RW_GPS_IOC_GET_STATUS, &gst);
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
		if (ioctl(fd, RW_GPS_IOC_INJECT_XTRA_PART, &part) != 0) {
			rc = -1;
			break;
		}
		/* Stop-and-wait up to 1.5 s per chunk for QMI_LOC 0x0035 IND ack */
		bool acked = false;
		for (int w = 0; w < 75 && !g_stop; w++) {
			usleep(20000u);
			if (ioctl(fd, RW_GPS_IOC_GET_STATUS, &gst) == 0 && gst.xtra_inflight == 0u) {
				acked = (gst.xtra_last_ind_status == 0);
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

int
main(int argc, char **argv)
{
	const char *xtra_path = "/private/var/db/locationd/xtra3grc.bin";
	uint32_t op_mode = (uint32_t)RW_GPS_OPMODE_STANDALONE;
	uint32_t interval_ms = 1000u;
	bool enable_sim = true;
	int fd;
	id sim_mgr = nil;
	struct rw_gnssd_sim_fsm fsm;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--xtra") == 0 && i + 1 < argc) {
			xtra_path = argv[++i];
		} else if (strcmp(argv[i], "--msb") == 0) {
			op_mode = (uint32_t)RW_GPS_OPMODE_MSB;
		} else if (strcmp(argv[i], "--no-sim") == 0) {
			enable_sim = false;
		} else if (strcmp(argv[i], "--interval-ms") == 0 && i + 1 < argc) {
			interval_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
		}
	}

	signal(SIGINT, gnssd_on_signal);
	signal(SIGTERM, gnssd_on_signal);

	fd = open(RW_GPS_DEV_PATH, O_RDWR | O_NONBLOCK);
	if (fd < 0) {
		fprintf(stderr, "[redwood-gnssd] failed to open %s: %s\n", RW_GPS_DEV_PATH, strerror(errno));
		return 1;
	}

	/* 1. Inject validated UTC time */
	uint64_t utc_ms = gnssd_wall_utc_ms();
	if (rw_gnssd_validate_utc_ms(utc_ms)) {
		struct redwood_gps_ioctl_utc utc = {
			.utc_time_ms = utc_ms,
			.time_unc_ms = 2000u,
			.time_source = (int32_t)RW_GPS_TIME_SRC_NTP,
		};
		(void)ioctl(fd, RW_GPS_IOC_INJECT_UTC, &utc);
	}

	/* 2. Opportunistically inject cached XTRA ephemeris if present */
	if (access(xtra_path, R_OK) == 0) {
		int xrc = gnssd_inject_xtra_file(fd, xtra_path);
		fprintf(stderr, "[redwood-gnssd] xtra %s inject rc=%d\n", xtra_path, xrc);
	}

	/* 3. Start periodic QMI_LOC positioning session */
	struct redwood_gps_ioctl_start scfg = {
		.session_id = 1u,
		.op_mode = op_mode,
		.nmea_mask = RW_GPS_NMEA_DEFAULT_MASK,
		.min_interval_ms = interval_ms,
	};
	(void)ioctl(fd, RW_GPS_IOC_START, &scfg);

	rw_gnssd_sim_fsm_init(&fsm);
	if (enable_sim) {
		sim_mgr = gnssd_sim_create();
	}

	fprintf(stderr, "[redwood-gnssd] running (op_mode=%u, interval=%ums, sim=%d)\n",
	    op_mode, interval_ms, sim_mgr != nil ? 1 : 0);

	uint64_t last_utc_sync_ms = gnssd_mono_ms();
	while (!g_stop) {
		struct redwood_gps_event ev;
		uint64_t now_ms = gnssd_mono_ms();
		double wall_sec = (double)gnssd_wall_utc_ms() * 1e-3;
		ssize_t nr = read(fd, &ev, sizeof(ev));

		if (nr == (ssize_t)sizeof(ev)) {
			struct rw_gnssd_location loc;
			enum rw_gnssd_action act = rw_gnssd_sim_fsm_on_event(&fsm, &ev, now_ms, wall_sec, &loc);
			if (act == RW_GNSSD_ACT_START_AND_PUSH) {
				gnssd_sim_push(sim_mgr, &loc, true);
			} else if (act == RW_GNSSD_ACT_PUSH) {
				gnssd_sim_push(sim_mgr, &loc, false);
			}
		} else {
			if (rw_gnssd_sim_fsm_on_tick(&fsm, now_ms) == RW_GNSSD_ACT_STOP_WIFI_FALLBACK) {
				gnssd_sim_stop(sim_mgr);
				fprintf(stderr, "[redwood-gnssd] GNSS indoor timeout -> yielded to native Wi-Fi WPS\n");
			}
			/* Refresh UTC assistance every 30 minutes */
			if (now_ms - last_utc_sync_ms >= 1800000ULL) {
				uint64_t u = gnssd_wall_utc_ms();
				if (rw_gnssd_validate_utc_ms(u)) {
					struct redwood_gps_ioctl_utc utc = {
						.utc_time_ms = u,
						.time_unc_ms = 2000u,
						.time_source = (int32_t)RW_GPS_TIME_SRC_NTP,
					};
					(void)ioctl(fd, RW_GPS_IOC_INJECT_UTC, &utc);
				}
				last_utc_sync_ms = now_ms;
			}
			usleep(100000u);
		}
	}

	if (fsm.sim_active) {
		gnssd_sim_stop(sim_mgr);
	}
	(void)ioctl(fd, RW_GPS_IOC_STOP);
	close(fd);
	return 0;
}

#endif /* !RW_GNSSD_HOST_TEST */
