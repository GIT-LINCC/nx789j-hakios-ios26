// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * libredwood26_location.dylib -- Step 25 Stage 2B companion dylib for NX789J iOS 26 (23G90).
 *
 * Strictly process-gated via getprogname() to:
 *   1. locationd (root):
 *        - Ensures required runtime cache/db directories exist (/private/var/root/Library/Caches/locationd,
 *          /private/var/db/locationd, /private/var/mobile/Library/locationd).
 *        - Initializes LocationServicesEnabledIn8.0 = true in mobile's com.apple.locationd preferences
 *          ONLY when unset (NULL) on a fresh boot -- never overrides an explicit user toggle to false
 *          in Settings -> Privacy & Security -> Location Services.
 *        - Logs native Wi-Fi WPS (CLWifiLocationProviderAdapter / CLWifiServiceAdapter) readiness.
 *        - Spawns ZERO background threads inside locationd so ExitTimeOut=3 fast shutdown stays <1 ms.
 *   2. Compass / Maps / Weather (mobile):
 *        - Provides a real 3D tilt-compensated magnetic compass heading bridge from SM8750 ADSP SSC
 *          ak0991x magnetometer (REDWOOD_SENSOR_EVT_MAG = 5) + bmi26x accelerometer
 *          (REDWOOD_SENSOR_EVT_ACCEL = 2) on /dev/redwood-sensors (or hw.nx789j_sensor_stats fallback),
 *          delivering ABI-verified 88-byte CLHeading objects via -[CLHeading initWithClientHeading:]
 *          to active CLLocationManager delegates (locationManager:didUpdateHeading:).
 *        - Computes WMM-2025 approximate geomagnetic declination from the manager's live Wi-Fi WPS
 *          CLLocation (lat, lon) for trueHeading (or -1.0 when no location fix exists yet).
 *        - Strictly on-demand (reader thread runs ONLY while >= 1 CLLocationManager has
 *          startUpdatingHeading active; 0% idle CPU/power), never hooks startUpdatingLocation /
 *          didUpdateLocations (Wi-Fi WPS flows 100% natively from locationd), and yields immediately
 *          if locationd itself delivers native headings.
 *
 * Zero hardcoded slide offsets, zero private framework hard links, zero LUN 5 / MPSS contact.
 * Dual-compiled: arm64e iOS 26 dylib and host ASan+UBSan unit tests (-DRW_LOCATION_HOST_TEST).
 */
#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__clang__) && !defined(RW_LOCATION_HOST_TEST)
#pragma clang attribute push (__attribute__((minsize)), apply_to = function)
#endif

/* Full 6-DOF ENU IMU/Baro EKF + L1/L5 NMEA 4.11 parser runs centrally inside
 * redwood_gnssd so we never duplicate 6x6 matrices across every injected client
 * process (locationd/Compass/Maps/Weather) and keep libredwood26_location.dylib
 * well within the 12,288 B compressed ramdisk budget. Host unit tests (and
 * optional -DRW_LOC_EMBED_FULL_EKF builds) enable the full embedded EKF path. */
#if defined(RW_LOCATION_HOST_TEST) || defined(RW_LOC_EMBED_FULL_EKF)
#define RW_LOC_HAS_EMBEDDED_EKF 1
#include "redwood_gnss_ekf.h"
#else
#define RW_LOC_HAS_EMBEDDED_EKF 0
#endif

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

/* ---- Shared /dev/redwood-sensors 32-byte ABI (matches bsd/dev/redwood_sensors.h) ---- */

#define RW_LOC_SENSORS_DEV_PATH         "/dev/redwood-sensors"
#define RW_LOC_SENSOR_EVT_ORIENTATION   1u
#define RW_LOC_SENSOR_EVT_ACCEL         2u
#define RW_LOC_SENSOR_EVT_ALS           3u
#define RW_LOC_SENSOR_EVT_PROX          4u
#define RW_LOC_SENSOR_EVT_MAG           5u      /* opt-in ak0991x: v0/v1/v2 = mx/my/mz in milli-uT */

struct rw_loc_sensor_event {
	uint64_t timestamp_abs;
	uint32_t type;
	uint32_t flags;
	int32_t  v0;
	int32_t  v1;
	int32_t  v2;
};

_Static_assert(sizeof(struct rw_loc_sensor_event) == 32u, "redwood_sensor_event ABI must be 32 B");

/* Shared on-demand IMU sequence ring ABI (matches bsd/dev/redwood_sensors.h verbatim). */
#define RW_LOC_IMU_BATCH_MAX            32u
#define RW_LOC_MAG_ACC_QSH_CAL          0x100   /* accuracy flag bit: kernel already applied ADSP mag_cal */

struct rw_loc_rotv_sample {
	uint64_t timestamp_abs;
	uint64_t seq;
	int32_t  qx_q16;
	int32_t  qy_q16;
	int32_t  qz_q16;
	int32_t  qw_q16;
	int32_t  acc_mrad;
	int32_t  status;
};

_Static_assert(sizeof(struct rw_loc_rotv_sample) == 40u, "rw_loc_rotv_sample ABI must be 40 B");

struct rw_loc_imu_sample {
	uint64_t timestamp_abs;
	int32_t  v0;
	int32_t  v1;
	int32_t  v2;
	int32_t  accuracy;
};

struct rw_loc_imu_ctl {
	uint32_t enable;                /* 0=release, 1=acquire, 2=update/keepalive */
	uint32_t rate_hz;
	uint32_t active_refs;
	uint32_t applied_mhz;
};

struct rw_loc_imu_batch {
	uint64_t since_seq;
	uint32_t count;
	uint32_t dropped;
	struct rw_loc_imu_sample samples[RW_LOC_IMU_BATCH_MAX];
};

_Static_assert(sizeof(struct rw_loc_imu_sample) == 24u, "rw_loc_imu_sample ABI must be 24 B");
_Static_assert(sizeof(struct rw_loc_imu_ctl) == 16u, "rw_loc_imu_ctl ABI must be 16 B");
_Static_assert(sizeof(struct rw_loc_imu_batch) == 784u, "rw_loc_imu_batch ABI must be 784 B");

/*
 * Exact 23G90 CoreLocation.framework CLClientHeading struct layout verified from DSC __objc_methtype:
 *   {?="x"d"y"d"z"d"magneticHeading"d"trueHeading"d"accuracy"d"timestamp"d
 *      "temperature"d"magnitude"d"inclination"d"calibration"i"headingMode"i}
 */
struct rw_cl_client_heading {
	double  x;                  /* geomagnetic X in microteslas */
	double  y;                  /* geomagnetic Y in microteslas */
	double  z;                  /* geomagnetic Z in microteslas */
	double  magneticHeading;    /* [0, 360) deg relative to magnetic north */
	double  trueHeading;        /* [0, 360) deg relative to true north, or -1.0 if unknown */
	double  accuracy;           /* max deviation in degrees (>0 valid, <0 invalid) */
	double  timestamp;          /* CFAbsoluteTime (seconds since 2001-01-01) */
	double  temperature;        /* sensor temperature in Celsius */
	double  magnitude;          /* |B| in microteslas */
	double  inclination;        /* geomagnetic dip angle in degrees */
	int32_t calibration;        /* calibration quality 0..3 */
	int32_t headingMode;        /* 0 = standard */
};

_Static_assert(sizeof(struct rw_cl_client_heading) == 88u, "23G90 CLClientHeading ABI must be 88 B");

/*
 * Exact 23G90 CoreMotion.framework -[CMDeviceMotion initWithDeviceMotion:internal:timestamp:] ABI
 * verified directly from DSC disassembly (0x19c616db8..0x19c6172ac):
 *   @128@0:8{?={?=dddd}{?=fff}{?=fff}{?=fff}iBBBfBBi}16{?=f{?=fff}}104d120
 * Note: internal CMAttitude quaternion layout stores scalar w FIRST: {w, x, y, z}
 * (verified in sub_19c61721c / sub_19c617228 / sub_19c6172a0!).
 */
struct rw_cm_quat {
	double w, x, y, z;
};

struct rw_cm_vec3f {
	float x, y, z;
};

struct rw_cm_device_motion_arg {
	struct rw_cm_quat  quaternion;
	struct rw_cm_vec3f userAcceleration;
	struct rw_cm_vec3f rotationRate;
	struct rw_cm_vec3f magneticField;
	int32_t            magneticFieldCalibrationLevel;
	uint8_t            doingYawCorrection;
	uint8_t            doingBiasEstimation;
	uint8_t            isInitialized;
	uint8_t            _pad0;
	float              heading;
	uint8_t            fusedWithVision;
	uint8_t            usingVisionCorrections;
	uint8_t            _pad1[2];
	int32_t            sensorLocation;
};

struct rw_cm_device_motion_internal_arg {
	float              headingAccuracy;
	struct rw_cm_vec3f magnetometerBiasEstimateVariance;
};

_Static_assert(sizeof(struct rw_cm_device_motion_arg) == 88u, "23G90 CMDeviceMotion arg ABI must be 88 B");
_Static_assert(sizeof(struct rw_cm_device_motion_internal_arg) == 16u, "23G90 CMDeviceMotion internal ABI must be 16 B");

static inline bool
rw_loc_verify_dm_type_encoding(const char *enc)
{
	return enc != NULL &&
	       strstr(enc, "{?={?=dddd}{?=fff}{?=fff}{?=fff}iBBBfBBi}") != NULL &&
	       strstr(enc, "{?=f{?=fff}}") != NULL;
}

/* ---- Process gating (pure helper, host-tested) ---- */

#define RW_LOC_ROLE_NONE       0u
#define RW_LOC_ROLE_LOCATIOND  1u
#define RW_LOC_ROLE_CLIENT_APP 2u

static inline uint32_t
rw_loc_process_role(const char *progname)
{
	if (progname == NULL) {
		return RW_LOC_ROLE_NONE;
	}
	if (strcmp(progname, "locationd") == 0) {
		return RW_LOC_ROLE_LOCATIOND;
	}
	if (strcmp(progname, "Compass") == 0 ||
	    strcmp(progname, "Maps") == 0 ||
	    strcmp(progname, "Weather") == 0) {
		return RW_LOC_ROLE_CLIENT_APP;
	}
	return RW_LOC_ROLE_NONE;
}

/*
 * Runtime verifier for 23G90 -[CLHeading initWithClientHeading:] ObjC type encoding.
 * Ensures the struct parameter contains exactly 10 doubles followed by 2 int32s (88 B)
 * before we ever pass struct rw_cl_client_heading by value into objc_msgSend.
 */
static inline bool
rw_loc_verify_heading_type_encoding(const char *enc)
{
	const char *p = enc;
	int d_cnt = 0, i_cnt = 0;

	if (p == NULL) {
		return false;
	}
	while (*p != '\0' && *p != '{') p++;
	while (*p != '\0' && *p != '=') p++;
	if (*p != '=') {
		return false;
	}
	for (p++; *p != '\0' && *p != '}'; p++) {
		if (*p == '"') {
			for (p++; *p != '\0' && *p != '"'; p++) {}
			if (*p != '"') {
				return false;
			}
		} else if (*p == 'd' && i_cnt == 0) {
			d_cnt++;
		} else if (*p == 'i') {
			i_cnt++;
		} else {
			return false;
		}
	}
	return (*p == '}') && (d_cnt == 10) && (i_cnt == 2);
}

/* ---- Pure-C angle & WMM-2025 geomagnetic declination helpers ---- */

static __attribute__((noinline, unused)) double
rw_wrap_deg360(double deg)
{
	double r = fmod(deg, 360.0);
	if (r < 0.0) {
		r += 360.0;
	}
	if (r >= 360.0 || r == -0.0) {
		r = 0.0;
	}
	return r;
}

static inline double
rw_angular_diff_deg(double a, double b)
{
	double d = fabs(rw_wrap_deg360(a) - rw_wrap_deg360(b));
	return (d > 180.0) ? (360.0 - d) : d;
}

/*
 * Compact coarse WMM-2025 geomagnetic declination table (degrees East positive, West negative).
 * Grid: latitudes [-60, -30, 0, +30, +60] (5 rows) x longitudes [-180..+150 step 30] (12 cols).
 * Bilinear interpolation gives ~1.5 deg accuracy over all populated regions (China, Japan,
 * Europe, North America, Australia) with zero external files and zero heap.
 */
static double
rw_wmm2025_declination_deg(double lat_deg, double lon_deg)
{
	static const int8_t grid[5][12] = {
		/* lon: -180 -150 -120  -90  -60  -30    0   30   60   90  120  150 */
		/* -60 */ {  23,  30,  31,  19,  -2, -19, -24, -37, -48, -50, -28,   7 },
		/* -30 */ {  14,  15,  14,   7, -11, -22, -21, -20, -20, -14,   0,  11 },
		/*   0 */ {   9,   9,   7,  -1, -15, -18,  -4,   1,  -2,  -1,   1,   5 },
		/* +30 */ {   6,   9,  11,  -1, -15, -12,   0,   5,   3,   0,  -6,  -5 },
		/* +60 */ {   3,  14,  16,  -4, -22, -13,   1,  12,  16,   7, -10,  -9 },
	};
	double lat_c, lon_w, fy, fx;
	int r0, r1, c0, c1;
	double v00, v01, v10, v11, top, bot;

	if (!isfinite(lat_deg) || !isfinite(lon_deg) || lat_deg < -90.0 || lat_deg > 90.0) {
		return 0.0;
	}
	lat_c = lat_deg;
	if (lat_c < -60.0) lat_c = -60.0;
	if (lat_c >  60.0) lat_c =  60.0;

	lon_w = fmod(lon_deg + 180.0, 360.0);
	if (lon_w < 0.0) {
		lon_w += 360.0;
	}
	/* lon_w in [0, 360), corresponding to -180..+180 */
	fy = (lat_c + 60.0) / 30.0;
	r0 = (int)floor(fy);
	if (r0 < 0) r0 = 0;
	if (r0 > 3) r0 = 3;
	r1 = r0 + 1;
	fy -= (double)r0;

	fx = lon_w / 30.0;
	c0 = ((int)floor(fx)) % 12;
	if (c0 < 0) c0 += 12;
	c1 = (c0 + 1) % 12;
	fx -= floor(fx);

	v00 = (double)grid[r0][c0];
	v01 = (double)grid[r0][c1];
	v10 = (double)grid[r1][c0];
	v11 = (double)grid[r1][c1];
	top = v00 * (1.0 - fx) + v01 * fx;
	bot = v10 * (1.0 - fx) + v11 * fx;
	return top * (1.0 - fy) + bot * fy;
}

/* ---- 3D Tilt-Compensated Magnetic Compass Engine (host ASan+UBSan verified) ---- */

#define RW_MAG_FIELD_MIN_UT             10.0    /* below 10 uT -> invalid / shielded */
#define RW_MAG_FIELD_MAX_UT             150.0   /* above 150 uT -> strong local magnet interference */
#define RW_MAG_RAW_HI_TRIGGER_UT        80.0    /* >80 uT exceeds Earth field (~25..65 uT) -> force hard-iron cal even if a==3 */
#define RW_MAG_RAW_MAX_UT               350.0   /* hard ceiling rejecting gross local magnet saturation (aligned with verify_sensors_arkit_live.py) */
#define RW_ACCEL_MIN_G                  0.35    /* reject free-fall / severe shock */
#define RW_ACCEL_MAX_G                  2.20
#define RW_COMP_HARD_IRON_SPAN_UT       15.0    /* min axis span before trusting adaptive bias */
#define RW_COMP_EMA_ALPHA               0.25    /* smooth circular vector EMA */
#define RW_COMP_STILL_ACCEL_G           0.045   /* L1 accel delta threshold for desk-still detection */
#define RW_COMP_STILL_MAG_UT            6.5     /* L1 mag delta threshold covering ak0991x + fan 60 Hz noise */
#define RW_COMP_STILL_DEADBAND_DEG      1.50    /* 6-axis fallback stationary heading hysteresis deadband */
#define RW_COMP_STILL_BREAKOUT_DEG      4.50    /* 6-axis fallback immediate unlock threshold */
#define RW_COMP_ROTV_STILL_STEP_DEG     0.15    /* 9-axis rotv step threshold for desk-still detection */
#define RW_COMP_ROTV_DEADBAND_DEG       0.35    /* 9-axis rotv razor-tight stationary deadband (<=0.4 deg) */
#define RW_COMP_ROTV_BREAKOUT_DEG       1.20    /* 9-axis rotv immediate unlock threshold */

/* CLDeviceOrientation values matching Apple CoreLocation CLDeviceOrientation */
#define RW_CL_ORIENT_UNKNOWN            0
#define RW_CL_ORIENT_PORTRAIT           1
#define RW_CL_ORIENT_UPSIDE_DOWN        2
#define RW_CL_ORIENT_LANDSCAPE_LEFT     3
#define RW_CL_ORIENT_LANDSCAPE_RIGHT    4

struct rw_compass_state {
	bool    has_accel;
	double  ax_g, ay_g, az_g;       /* proper acceleration in g (Android/QSH frame: +Z up flat, +Y up portrait) */

	bool    has_mag;
	double  raw_mx_ut, raw_my_ut, raw_mz_ut;
	double  filt_mx_ut, filt_my_ut, filt_mz_ut;
	bool    filt_mag_init;
	int32_t mag_accuracy;           /* SSC accuracy 0..3 */

	/* Wave-99: Qualcomm ADSP 9-axis Rotation Vector (accel+gyro+mag ENU quaternion) */
	bool    has_rotv;
	double  rv_q[4];
	int32_t rv_status;              /* 0..3 */
	int32_t rv_acc_mrad;            /* estimated heading accuracy in milli-rad, or -1 */
	bool    rv_deg_init;
	double  rv_last_raw_deg;

	/* Stationary detection (eliminates desk resting drift & 100 FPS needle twitch) */
	double  last_accel_l1_g;
	uint8_t still_streak;
	bool    still_locked;

	/* Running adaptive hard-iron min/max estimator (fallback only when uncalibrated) */
	bool    minmax_init;
	double  min_m[3];
	double  max_m[3];
	double  bias_m[3];
	bool    bias_valid;
	uint32_t mag_samples;

	/* Circular EMA smoothed heading + stationary hysteresis latch */
	bool    heading_init;
	double  ema_sin;
	double  ema_cos;
	double  last_mag_heading;
	bool    pub_init;
	double  pub_heading;

	/* Optional latest Wi-Fi WPS lat/lon for trueHeading */
	bool    has_location;
	double  lat_deg;
	double  lon_deg;
};

static inline void
rw_compass_init(struct rw_compass_state *st)
{
	if (st != NULL) {
		memset(st, 0, sizeof(*st));
		st->az_g = 1.0; /* sensible default flat posture until first accel arrives */
	}
}

static __attribute__((noinline, unused)) void
rw_compass_update_location(struct rw_compass_state *st, double lat_deg, double lon_deg)
{
	if (st == NULL || !isfinite(lat_deg) || !isfinite(lon_deg)) {
		return;
	}
	if (lat_deg < -90.0 || lat_deg > 90.0 || lon_deg < -180.0 || lon_deg > 180.0) {
		return;
	}
	st->lat_deg = lat_deg;
	st->lon_deg = lon_deg;
	st->has_location = true;
}

static __attribute__((unused)) void
rw_compass_update_accel_mg(struct rw_compass_state *st, int32_t ax_mg, int32_t ay_mg, int32_t az_mg)
{
	double ax, ay, az, mag;

	if (st == NULL) {
		return;
	}
	ax = (double)ax_mg / 1000.0;
	ay = (double)ay_mg / 1000.0;
	az = (double)az_mg / 1000.0;
	mag = sqrt(ax * ax + ay * ay + az * az);
	if (!isfinite(mag) || mag < RW_ACCEL_MIN_G || mag > RW_ACCEL_MAX_G) {
		return;
	}
	if (!st->has_accel) {
		st->ax_g = ax;
		st->ay_g = ay;
		st->az_g = az;
		st->last_accel_l1_g = 0.0;
		st->has_accel = true;
	} else {
		double da = fabs(ax - st->ax_g) + fabs(ay - st->ay_g) + fabs(az - st->az_g);
		double alpha = st->still_locked ? 0.08 : 0.30;
		st->last_accel_l1_g = da;
		if (da >= RW_COMP_STILL_ACCEL_G) {
			st->still_streak = 0u;
			st->still_locked = false;
		}
		/* Adaptive low-pass gravity vector: crisp convergence until still_locked, tight once locked */
		st->ax_g = st->ax_g * (1.0 - alpha) + ax * alpha;
		st->ay_g = st->ay_g * (1.0 - alpha) + ay * alpha;
		st->az_g = st->az_g * (1.0 - alpha) + az * alpha;
	}
}

static __attribute__((noinline, unused)) bool
rw_compass_update_rotv(struct rw_compass_state *st, int32_t qx_q16, int32_t qy_q16,
    int32_t qz_q16, int32_t qw_q16, int32_t acc_mrad, int32_t status)
{
	double q[4] = {
		(double)qx_q16 / 65536.0, (double)qy_q16 / 65536.0,
		(double)qz_q16 / 65536.0, (double)qw_q16 / 65536.0,
	};
	double n2 = q[0] * q[0] + q[1] * q[1] + q[2] * q[2] + q[3] * q[3];
	double inv;

	if (st == NULL || !isfinite(n2) || n2 < 0.64 || n2 > 1.44) {
		return false;
	}
	inv = 1.0 / sqrt(n2);
	for (int i = 0; i < 4; i++) {
		st->rv_q[i] = q[i] * inv;
	}
	st->rv_acc_mrad = acc_mrad;
	st->rv_status = (status < 0) ? 0 : ((status > 3) ? 3 : status);
	st->has_rotv = true;
	return true;
}

static __attribute__((noinline, unused)) bool
rw_compass_update_mag_mut(struct rw_compass_state *st, int32_t mx_mut, int32_t my_mut, int32_t mz_mut,
    int32_t accuracy)
{
	double m[3];
	double span_x, span_y, span_z;
	bool qsh_cal = ((accuracy & RW_LOC_MAG_ACC_QSH_CAL) != 0);
	int32_t acc_lv = accuracy & 0xFF;

	if (st == NULL) {
		return false;
	}
	m[0] = (double)mx_mut / 1000.0;
	m[1] = (double)my_mut / 1000.0;
	m[2] = (double)mz_mut / 1000.0;
	if (!isfinite(m[0]) || !isfinite(m[1]) || !isfinite(m[2])) {
		return false;
	}
	/* Reject gross local magnetic saturation (> 300 uT raw) before contaminating hard-iron min/max */
	double raw_norm = sqrt(m[0] * m[0] + m[1] * m[1] + m[2] * m[2]);
	if (raw_norm < 1.0 || raw_norm > RW_MAG_RAW_MAX_UT) {
		return false;
	}

	st->raw_mx_ut = m[0];
	st->raw_my_ut = m[1];
	st->raw_mz_ut = m[2];
	st->mag_accuracy = acc_lv;
	st->has_mag = true;
	st->mag_samples++;

	if (!st->filt_mag_init) {
		st->filt_mx_ut = m[0];
		st->filt_my_ut = m[1];
		st->filt_mz_ut = m[2];
		st->filt_mag_init = true;
	} else {
		double dm = fabs(m[0] - st->filt_mx_ut) + fabs(m[1] - st->filt_my_ut) +
		            fabs(m[2] - st->filt_mz_ut);
		if (!st->has_rotv) {
			if (dm < RW_COMP_STILL_MAG_UT && st->last_accel_l1_g < RW_COMP_STILL_ACCEL_G) {
				if (st->still_streak < 60u) {
					st->still_streak++;
				}
			} else {
				st->still_streak = 0u;
				st->still_locked = false;
			}
		}
		double malpha = st->still_locked ? 0.03 : ((dm >= 8.0) ? 0.65 : 0.35);
		st->filt_mx_ut += (m[0] - st->filt_mx_ut) * malpha;
		st->filt_my_ut += (m[1] - st->filt_my_ut) * malpha;
		st->filt_mz_ut += (m[2] - st->filt_mz_ut) * malpha;
	}

	/*
	 * Wave-97/99: When kernel / Qualcomm ADSP mag_cal already calibrated the sample
	 * (RW_LOC_MAG_ACC_QSH_CAL, even during transient status=0/1 shakes!) OR when accuracy>=2
	 * inside Earth's envelope, NEVER layer a second conflicting min/max box on top.
	 */
	if (qsh_cal || (acc_lv >= 2 && raw_norm <= RW_MAG_RAW_HI_TRIGGER_UT)) {
		st->bias_m[0] = 0.0;
		st->bias_m[1] = 0.0;
		st->bias_m[2] = 0.0;
		st->bias_valid = false;
		st->minmax_init = false;
	} else if (acc_lv < 2 || raw_norm > RW_MAG_RAW_HI_TRIGGER_UT || st->minmax_init) {
		if (!st->minmax_init) {
			for (int i = 0; i < 3; i++) {
				st->min_m[i] = m[i];
				st->max_m[i] = m[i];
			}
			st->minmax_init = true;
		} else {
			for (int i = 0; i < 3; i++) {
				if (m[i] < st->min_m[i]) st->min_m[i] = m[i];
				if (m[i] > st->max_m[i]) st->max_m[i] = m[i];
			}
		}
		span_x = st->max_m[0] - st->min_m[0];
		span_y = st->max_m[1] - st->min_m[1];
		span_z = st->max_m[2] - st->min_m[2];
		if (span_x >= RW_COMP_HARD_IRON_SPAN_UT &&
		    span_y >= RW_COMP_HARD_IRON_SPAN_UT) {
			st->bias_m[0] = 0.5 * (st->min_m[0] + st->max_m[0]);
			st->bias_m[1] = 0.5 * (st->min_m[1] + st->max_m[1]);
			st->bias_m[2] = (span_z >= RW_COMP_HARD_IRON_SPAN_UT) ?
			    0.5 * (st->min_m[2] + st->max_m[2]) : 0.0;
			st->bias_valid = true;
		}
	}
	return true;
}

/*
 * Computes a complete 88-byte CLClientHeading from current tilt + magnetic field using the
 * standard East-North-Up (ENU) rotation matrix (same math as Android SensorManager.getRotationMatrix
 * + getOrientation, converted to Apple CoreLocation heading conventions):
 *   Device frame (Android / QSH SSC): +X right, +Y top, +Z out of screen.
 *   When phone lies flat pointing magnetic North (+Y = North, +X = East, +Z = Up):
 *     g = (0, 0, +1), B = (0, +Bh, -Bv)  (Northern hemisphere dip downward -> -Z)
 *     E = normalize(B x g)  -> (+1, 0, 0) = East
 *     N = normalize(g x E)  -> (0, +1, 0) = North
 *     Azimuth of device +Y (top edge) clockwise from magnetic North:
 *       heading = atan2(E_y, N_y)   (since E_y = dot(+Y, East), N_y = dot(+Y, North))
 *   Verify:
 *     Phone points North (+Y = N): E = (+1, 0, 0), N = (0, +1, 0) -> atan2(0, 1) =   0 deg
 *     Phone points East  (+Y = E): B = (-Bh, 0, -Bv) -> E = (0, +1, 0), N = (-1, 0, 0) -> atan2(1, 0) =  90 deg
 *     Phone points South (+Y = S): B = (0, -Bh, -Bv) -> E = (-1, 0, 0), N = (0, -1, 0) -> atan2(0, -1) = 180 deg
 *     Phone points West  (+Y = W): B = (+Bh, 0, -Bv) -> E = (0, -1, 0), N = (+1, 0, 0) -> atan2(-1, 0) = 270 deg
 *   And when tilted upright (held vertically facing North, g = (0, +1, 0), screen faces South,
 *   camera/-Z faces North): we smoothly project the reference axis from +Y (flat) to -Z (vertical)
 *   matching Apple Compass.app's seamless flat-to-upright transition!
 */
static __attribute__((noinline, unused)) bool
rw_norm3(double *x, double *y, double *z)
{
	double n = sqrt((*x) * (*x) + (*y) * (*y) + (*z) * (*z));
	if (!isfinite(n) || n < 1e-3) {
		return false;
	}
	*x /= n;
	*y /= n;
	*z /= n;
	return true;
}

static __attribute__((noinline, unused)) bool
rw_compass_compute_heading_ex(struct rw_compass_state *st, int32_t heading_orient,
    double cf_abs_time, struct rw_cl_client_heading *out, double enu_opt[9])
{
	double mx, my, mz, b_norm;
	double gx, gy, gz;
	double ex, ey, ez;
	double nx, ny, nz;
	double rx = 0.0, ry = 0.0, rz = 0.0;
	double east_comp, north_comp, raw_deg, rad, smooth_deg;
	double incl_deg = 0.0, acc_deg;
	int32_t cal;
	bool use_rotv;
	bool z_offset_pending = false;

	if (st == NULL || out == NULL || (!st->has_rotv && !st->has_mag)) {
		return false;
	}
	use_rotv = st->has_rotv;

	if (st->has_mag) {
		mx = (st->filt_mag_init ? st->filt_mx_ut : st->raw_mx_ut) - (st->bias_valid ? st->bias_m[0] : 0.0);
		my = (st->filt_mag_init ? st->filt_my_ut : st->raw_my_ut) - (st->bias_valid ? st->bias_m[1] : 0.0);
		mz = (st->filt_mag_init ? st->filt_mz_ut : st->raw_mz_ut) - (st->bias_valid ? st->bias_m[2] : 0.0);
		b_norm = sqrt(mx * mx + my * my + mz * mz);
	} else {
		mx = 0.0; my = 0.0; mz = 0.0; b_norm = 0.0;
	}

	if (use_rotv) {
		double qx = st->rv_q[0], qy = st->rv_q[1], qz = st->rv_q[2], qw = st->rv_q[3];
		double x2 = 2.0 * qx, y2 = 2.0 * qy, z2 = 2.0 * qz;
		double xx = x2 * qx, yy = y2 * qy, zz = z2 * qz;
		double xy = x2 * qy, xz = x2 * qz, yz = y2 * qz;
		double wx = x2 * qw, wy = y2 * qw, wz = z2 * qw;
		ex = 1.0 - yy - zz; ey = xy - wz;       ez = xz + wy;
		nx = xy + wz;       ny = 1.0 - xx - zz; nz = yz - wx;
		gx = xz - wy;       gy = yz + wx;       gz = 1.0 - xx - yy;
	} else {
		if (!isfinite(b_norm) || b_norm < RW_MAG_FIELD_MIN_UT || b_norm > RW_MAG_RAW_MAX_UT) {
			return false;
		}
		gx = st->ax_g; gy = st->ay_g; gz = st->az_g;
		if (!rw_norm3(&gx, &gy, &gz)) {
			gx = 0.0; gy = 0.0; gz = 1.0;
		}
		ex = my * gz - mz * gy;
		ey = mz * gx - mx * gz;
		ez = mx * gy - my * gx;
		if (!rw_norm3(&ex, &ey, &ez)) {
			return false;
		}
		nx = gy * ez - gz * ey;
		ny = gz * ex - gx * ez;
		nz = gx * ey - gy * ex;
	}

	if (st->has_mag && isfinite(b_norm) && b_norm >= RW_MAG_FIELD_MIN_UT) {
		double b_up = mx * gx + my * gy + mz * gz;
		double b_horiz = sqrt(fmax(0.0, b_norm * b_norm - b_up * b_up));
		z_offset_pending = (!use_rotv && b_norm > RW_MAG_FIELD_MAX_UT);
		if (z_offset_pending && (b_horiz < RW_MAG_FIELD_MIN_UT || b_horiz > RW_MAG_FIELD_MAX_UT)) {
			return false;
		}
		incl_deg = atan2(-b_up, b_horiz) * (180.0 / M_PI);
	}

	if (heading_orient == RW_CL_ORIENT_UPSIDE_DOWN) {
		ry = -1.0;
	} else if (heading_orient == RW_CL_ORIENT_LANDSCAPE_LEFT) {
		rx = 1.0;
	} else if (heading_orient == RW_CL_ORIENT_LANDSCAPE_RIGHT) {
		rx = -1.0;
	} else if (fabs(gz) < 0.45 && gy > 0.55) {
		rz = -1.0;
	} else {
		ry = 1.0;
	}

	east_comp  = rx * ex + ry * ey + rz * ez;
	north_comp = rx * nx + ry * ny + rz * nz;
	raw_deg = rw_wrap_deg360(atan2(east_comp, north_comp) * (180.0 / M_PI));

	if (use_rotv) {
		if (st->rv_deg_init && rw_angular_diff_deg(raw_deg, st->rv_last_raw_deg) < RW_COMP_ROTV_STILL_STEP_DEG) {
			if (st->still_streak < 60u) st->still_streak++;
		} else {
			st->still_streak = 0u;
			st->still_locked = false;
		}
		st->rv_last_raw_deg = raw_deg;
		st->rv_deg_init = true;
	}

	double deadband_deg = use_rotv ? RW_COMP_ROTV_DEADBAND_DEG : RW_COMP_STILL_DEADBAND_DEG;
	double breakout_deg = use_rotv ? RW_COMP_ROTV_BREAKOUT_DEG : RW_COMP_STILL_BREAKOUT_DEG;
	rad = raw_deg * (M_PI / 180.0);
	if (st->still_locked &&
	    (st->still_streak < 4u || !st->pub_init ||
	     rw_angular_diff_deg(raw_deg, st->pub_heading) >= breakout_deg)) {
		st->still_locked = false;
	}
	double c_alpha = use_rotv ? (st->still_locked ? 0.12 : 0.72)
	                          : (st->still_locked ? 0.05 : ((st->still_streak >= 4u) ? 0.28 : 0.38));
	if (!st->heading_init) {
		st->ema_sin = sin(rad);
		st->ema_cos = cos(rad);
		st->heading_init = true;
	} else {
		st->ema_sin += (sin(rad) - st->ema_sin) * c_alpha;
		st->ema_cos += (cos(rad) - st->ema_cos) * c_alpha;
		double norm_sc = sqrt(st->ema_sin * st->ema_sin + st->ema_cos * st->ema_cos);
		if (norm_sc > 1e-4) {
			st->ema_sin /= norm_sc;
			st->ema_cos /= norm_sc;
		}
	}
	smooth_deg = rw_wrap_deg360(atan2(st->ema_sin, st->ema_cos) * (180.0 / M_PI));
	if (st->still_locked) {
		if (rw_angular_diff_deg(smooth_deg, st->pub_heading) >= deadband_deg) {
			st->still_locked = false;
			st->pub_heading = smooth_deg;
		} else {
			smooth_deg = st->pub_heading;
		}
	} else {
		st->pub_heading = smooth_deg;
		st->pub_init = true;
		if (st->still_streak >= 8u && (use_rotv || st->last_accel_l1_g < 0.030) &&
		    rw_angular_diff_deg(raw_deg, smooth_deg) < (use_rotv ? 0.15 : 0.35)) {
			st->still_locked = true;
		}
	}
	st->last_mag_heading = smooth_deg;

	if (use_rotv) {
		cal = (st->rv_status > st->mag_accuracy) ? st->rv_status : st->mag_accuracy;
		if (cal <= 0) cal = 1;
		acc_deg = (st->rv_acc_mrad > 0) ? ((double)st->rv_acc_mrad * (180.0 / (1000.0 * M_PI)))
		                                : ((cal >= 3) ? 5.0 : ((cal == 2) ? 10.0 : 18.0));
		if (acc_deg < 3.0) acc_deg = 3.0;
		if (acc_deg > 25.0) acc_deg = 25.0;
	} else {
		cal = (!z_offset_pending && st->mag_accuracy >= 3) ? 3 :
		      (!z_offset_pending && (st->mag_accuracy == 2 || st->bias_valid)) ? 2 : 1;
		acc_deg = (cal == 3) ? 8.0 : ((cal == 2) ? 12.0 : (z_offset_pending || st->mag_accuracy == 1 ? 20.0 : 25.0));
	}

	memset(out, 0, sizeof(*out));
	out->x = mx;
	out->y = my;
	out->z = mz;
	out->magneticHeading = smooth_deg;
	if (st->has_location) {
		double decl = rw_wmm2025_declination_deg(st->lat_deg, st->lon_deg);
		out->trueHeading = rw_wrap_deg360(smooth_deg + decl);
	} else {
		out->trueHeading = -1.0;
	}
	out->accuracy = acc_deg;
	out->timestamp = cf_abs_time;
	out->temperature = 25.0;
	out->magnitude = b_norm;
	out->inclination = incl_deg;
	out->calibration = cal;
	out->headingMode = 0;
	if (enu_opt != NULL) {
		enu_opt[0] = nx;  enu_opt[1] = ny;  enu_opt[2] = nz;
		enu_opt[3] = -ex; enu_opt[4] = -ey; enu_opt[5] = -ez;
		enu_opt[6] = gx;  enu_opt[7] = gy;  enu_opt[8] = gz;
	}
	return true;
}

static inline bool
rw_compass_compute_heading(struct rw_compass_state *st, int32_t heading_orient,
    double cf_abs_time, struct rw_cl_client_heading *out)
{
	return rw_compass_compute_heading_ex(st, heading_orient, cf_abs_time, out, NULL);
}

/*
 * Convert a proper 3x3 Device->Reference rotation matrix R (det=+1) to unit quaternion
 * {w, x, y, z} matching 23G90 CoreMotion CMAttitudeInternal (sub_19c617228 / sub_19c6172a0):
 *   R[2] = (2*(x*z - w*y), 2*(y*z + w*x), 1 - 2*(x*x + y*y)) -> fGravity = -R[2].
 */
static __attribute__((unused)) struct rw_cm_quat
rw_compass_rot_to_quat(const double r[3][3])
{
	double c[4];
	double tr = r[0][0] + r[1][1] + r[2][2];
	double d, inv;

	if (tr > 0.0) {
		d = 1.0 + tr;
		c[0] = d;
		c[1] = r[2][1] - r[1][2];
		c[2] = r[0][2] - r[2][0];
		c[3] = r[1][0] - r[0][1];
	} else if (r[0][0] >= r[1][1] && r[0][0] >= r[2][2]) {
		d = 1.0 + r[0][0] - r[1][1] - r[2][2];
		c[0] = r[2][1] - r[1][2];
		c[1] = d;
		c[2] = r[0][1] + r[1][0];
		c[3] = r[0][2] + r[2][0];
	} else if (r[1][1] >= r[2][2]) {
		d = 1.0 + r[1][1] - r[0][0] - r[2][2];
		c[0] = r[0][2] - r[2][0];
		c[1] = r[0][1] + r[1][0];
		c[2] = d;
		c[3] = r[1][2] + r[2][1];
	} else {
		d = 1.0 + r[2][2] - r[0][0] - r[1][1];
		c[0] = r[1][0] - r[0][1];
		c[1] = r[0][2] + r[2][0];
		c[2] = r[1][2] + r[2][1];
		c[3] = d;
	}
	/* All 4 branches are proportional to (4*q_k)*q -> single sqrt normalization suffices! */
	inv = sqrt(c[0] * c[0] + c[1] * c[1] + c[2] * c[2] + c[3] * c[3]);
	if (isfinite(inv) && inv > 1e-12) {
		inv = 1.0 / inv;
		return (struct rw_cm_quat){ c[0] * inv, c[1] * inv, c[2] * inv, c[3] * inv };
	}
	return (struct rw_cm_quat){ 1.0, 0.0, 0.0, 0.0 };
}

/*
 * Build exact 23G90 CMDeviceMotion + internal structs from current tilt + magnetometer state.
 * Rotation frame matches Apple CMAttitudeReferenceFrameXMagneticNorthZVertical:
 *   Row 0 = North, Row 1 = West (-East), Row 2 = Up -> CoreMotion fGravity = -Up = (-gx,-gy,-gz).
 */
static __attribute__((unused)) bool
rw_compass_compute_device_motion(struct rw_compass_state *st, bool want_true_north,
    struct rw_cm_device_motion_arg *out_dm, struct rw_cm_device_motion_internal_arg *out_int)
{
	struct rw_cl_client_heading ch;
	double r_flat[9];
	double r[3][3];
	double hdeg;

	if (st == NULL || out_dm == NULL || out_int == NULL) {
		return false;
	}
	if (!rw_compass_compute_heading_ex(st, RW_CL_ORIENT_PORTRAIT, 0.0, &ch, r_flat)) {
		return false;
	}
	memcpy(r, r_flat, sizeof(r));
	hdeg = (want_true_north && ch.trueHeading >= 0.0) ? ch.trueHeading : ch.magneticHeading;
	memset(out_dm, 0, sizeof(*out_dm));
	out_dm->quaternion = rw_compass_rot_to_quat(r);
	out_dm->magneticField.x = (float)ch.x;
	out_dm->magneticField.y = (float)ch.y;
	out_dm->magneticField.z = (float)ch.z;
	out_dm->magneticFieldCalibrationLevel = (ch.calibration > 0) ? ch.calibration : 1;
	out_dm->doingYawCorrection = 1u;
	out_dm->doingBiasEstimation = 1u;
	out_dm->isInitialized = 1u;
	out_dm->heading = (float)hdeg;
	out_dm->sensorLocation = 0;

	memset(out_int, 0, sizeof(*out_int));
	out_int->headingAccuracy = (float)ch.accuracy;
	return true;
}

/*
 * Parse optional `mag_ut=(mx,my,mz,a=N)` and `accel_mg=(ax,ay,az,a=N)` tokens from
 * `hw.nx789j_sensor_stats` as a zero-overhead fallback if /dev/redwood-sensors does not emit EVT_MAG.
 */
static __attribute__((unused)) bool
rw_parse_sensor_stats_mag(const char *stats, int32_t *mx_mut, int32_t *my_mut,
    int32_t *mz_mut, int32_t *acc_out)
{
	const char *p;
	int mx = 0, my = 0, mz = 0, acc = 0;
	bool ok = false;

	if (stats == NULL) {
		return false;
	}
	p = strstr(stats, "mag_mut=(");
	if (p != NULL && sscanf(p, "mag_mut=(%d,%d,%d,a=%d)", &mx, &my, &mz, &acc) == 4) {
		ok = true;
	}
#ifdef RW_LOCATION_HOST_TEST
	else if ((p = strstr(stats, "mag_ut=(")) != NULL) {
		double dx = 0.0, dy = 0.0, dz = 0.0;
		if (sscanf(p, "mag_ut=(%lf,%lf,%lf,a=%d)", &dx, &dy, &dz, &acc) == 4) {
			mx = (int)llround(dx * 1000.0);
			my = (int)llround(dy * 1000.0);
			mz = (int)llround(dz * 1000.0);
			ok = true;
		}
	}
#endif
	if (!ok) {
		return false;
	}
	if (mx_mut) *mx_mut = mx;
	if (my_mut) *my_mut = my;
	if (mz_mut) *mz_mut = mz;
	if (acc_out) *acc_out = acc;
	return true;
}

static inline bool
rw_parse_sensor_stats_accel(const char *stats, int32_t *ax_mg, int32_t *ay_mg, int32_t *az_mg)
{
	const char *p;
	int ax = 0, ay = 0, az = 0, acc = 0;

	if (stats == NULL) {
		return false;
	}
	p = strstr(stats, "accel_mg=(");
	if (p != NULL && sscanf(p, "accel_mg=(%d,%d,%d,a=%d)", &ax, &ay, &az, &acc) == 4) {
		if (ax_mg) *ax_mg = ax;
		if (ay_mg) *ay_mg = ay;
		if (az_mg) *az_mg = az;
		return true;
	}
	return false;
}

/* ---- Pure-C reader-thread lifecycle, per-manager heading filter & monotonic throttle ---- */

struct rw_reader_ctl {
	bool running;
	bool stop_req;
};

static inline bool
rw_reader_ctl_on_start(struct rw_reader_ctl *ctl, unsigned active_cnt)
{
	if (ctl == NULL || active_cnt == 0u) {
		return false;
	}
	/* Always cancel any pending stop request from a recent stopUpdatingHeading (<100 ms ago) */
	ctl->stop_req = false;
	if (!ctl->running) {
		ctl->running = true;
		return true; /* caller must spawn reader thread */
	}
	return false;
}

static inline void
rw_reader_ctl_on_stop(struct rw_reader_ctl *ctl, unsigned active_cnt)
{
	if (ctl != NULL && active_cnt == 0u) {
		ctl->stop_req = true;
	}
}

/*
 * Atomically checks (under g_loc_lock) whether the reader thread should exit.
 * Only exits when active_cnt == 0; if a new startUpdatingHeading arrived during sleep,
 * active_cnt > 0 and stop_req == false so the existing thread seamlessly keeps running.
 */
static inline bool
rw_reader_ctl_should_exit(struct rw_reader_ctl *ctl, unsigned active_cnt)
{
	if (ctl == NULL) {
		return true;
	}
	if (active_cnt == 0u) {
		ctl->running = false;
		ctl->stop_req = false;
		return true;
	}
	ctl->stop_req = false;
	return false;
}

struct rw_heading_filter_state {
	bool   has_reported;
	double last_reported_heading;
};

static inline bool
rw_heading_filter_should_deliver(struct rw_heading_filter_state *flt,
    double heading_deg, double filter_deg)
{
	if (flt == NULL) {
		return true;
	}
	if (flt->has_reported && isfinite(filter_deg) && filter_deg > 0.0 &&
	    rw_angular_diff_deg(heading_deg, flt->last_reported_heading) < filter_deg) {
		return false;
	}
	flt->last_reported_heading = heading_deg;
	flt->has_reported = true;
	return true;
}

static inline bool
rw_rate_limit_allow(bool *has_last, uint64_t *last_mono_ms,
    uint64_t now_mono_ms, uint64_t min_interval_ms)
{
	if (has_last == NULL || last_mono_ms == NULL) {
		return true;
	}
	if (!*has_last || now_mono_ms < *last_mono_ms ||
	    (now_mono_ms - *last_mono_ms) >= min_interval_ms) {
		*has_last = true;
		*last_mono_ms = now_mono_ms;
		return true;
	}
	return false;
}

/* ---- Shared /dev/redwood-gps 96-byte ABI & GNSS/Wi-Fi WPS hybrid fusion arbiter ---- */

#define RW_LOC_GPS_DEV_PATH             "/dev/redwood-gps"
#define RW_LOC_GPS_EVT_MAGIC            0x52574750u     /* "RWGP" */
#define RW_LOC_GPS_EVT_VERSION          1u
#define RW_LOC_GPS_EVT_POSITION         1u
#define RW_LOC_GPS_VALID_LAT            (1u << 0)
#define RW_LOC_GPS_VALID_LON            (1u << 1)
#define RW_LOC_GPS_VALID_HOR_UNC        (1u << 2)
#define RW_LOC_GPS_VALID_ALT_MSL        (1u << 3)
#define RW_LOC_GPS_VALID_VERT_UNC       (1u << 4)
#define RW_LOC_GPS_VALID_SPEED          (1u << 5)
#define RW_LOC_GPS_VALID_HEADING        (1u << 6)

struct rw_loc_gps_event {
	uint32_t magic;
	uint16_t version;
	uint16_t type;
	uint64_t timestamp_abs;
	uint64_t utc_ms;
	int64_t  lat_e7;
	int64_t  lon_e7;
	int32_t  alt_msl_mm;
	int32_t  hor_unc_mm;
	int32_t  vert_unc_mm;
	int32_t  speed_mm_s;
	int32_t  heading_mdeg;
	uint32_t valid_mask;
	uint32_t tech_mask;
	uint32_t session_status;
	uint16_t sv_visible;
	uint16_t sv_tracking;
	int32_t  max_snr_mdb;
	uint32_t engine_state;
	uint32_t reserved[3];
};

_Static_assert(sizeof(struct rw_loc_gps_event) == 96u, "redwood_gps_event ABI must be 96 B");

#define RW_LOC_SRC_NONE                 0u
#define RW_LOC_SRC_GNSS                 1u
#define RW_LOC_SRC_WIFI_WPS             2u

#define RW_LOC_GNSS_MAX_HACC_M          150.0   /* drop coarse GNSS fixes worse than 150 m */
#define RW_LOC_GNSS_STALE_MS            5000ULL /* yield to Wi-Fi WPS if GNSS silent > 5 s */
#define RW_LOC_WIFI_STALE_MS            60000ULL
#define RW_LOC_OUTLIER_SPEED_M_S        350.0   /* reject single-sample teleport spikes */
#define RW_LOC_REACQ_CONFIRM_FRAMES     3u      /* require 3 consistent samples to accept jump */

struct rw_loc_fix {
	uint32_t source;            /* RW_LOC_SRC_* */
	double   lat_deg;           /* pure WGS-84 (never apply GCJ-02 shift in HAL) */
	double   lon_deg;           /* pure WGS-84 */
	double   alt_m;
	double   hor_acc_m;
	double   vert_acc_m;        /* -1.0 if unknown */
	double   speed_m_s;         /* -1.0 if unknown */
	double   course_deg;        /* -1.0 if unknown */
	uint64_t utc_ms;
	uint64_t mono_ms;
	uint16_t sv_tracking;
	uint16_t l5_tracked;
	uint8_t  constellation_count;
	bool     dual_freq_lock;
	bool     baro_fused;
	bool     dead_reckoning;
};

struct rw_loc_fusion_state {
	bool              has_gnss;
	struct rw_loc_fix gnss;
	bool              has_wifi;
	struct rw_loc_fix wifi;
	uint32_t          outlier_streak;
	double            pending_lat_deg;
	double            pending_lon_deg;
	uint32_t          gnss_accepted;
	uint32_t          gnss_rejected_outliers;
	bool              ekf_enabled;
#if RW_LOC_HAS_EMBEDDED_EKF
	struct rw_gnss_multiband mb;
	struct rw_gnss_ekf       ekf;
#endif
};

static inline void
rw_loc_fusion_init(struct rw_loc_fusion_state *st)
{
	if (st != NULL) {
		memset(st, 0, sizeof(*st));
#if RW_LOC_HAS_EMBEDDED_EKF
		rw_gnss_multiband_init(&st->mb);
		rw_gnss_ekf_init(&st->ekf);
#endif
	}
}

#if RW_LOC_HAS_EMBEDDED_EKF
static inline void
rw_loc_fusion_enable_ekf(struct rw_loc_fusion_state *st, bool enable)
{
	if (st != NULL) {
		st->ekf_enabled = enable;
	}
}

static inline bool
rw_loc_fusion_ingest_nmea(struct rw_loc_fusion_state *st, const char *sentence, uint64_t now_mono_ms)
{
	if (st == NULL) {
		return false;
	}
	bool ok = rw_gnss_multiband_ingest_nmea(&st->mb, sentence, now_mono_ms);
	if (ok) {
		st->ekf_enabled = true;
	}
	return ok;
}

static inline bool
rw_loc_fusion_ingest_imu(struct rw_loc_fusion_state *st, double ax_mps2, double ay_mps2,
    double az_mps2, bool has_gyro, double gx_rads, double gy_rads, double gz_rads,
    uint64_t now_mono_ms)
{
	if (st == NULL) {
		return false;
	}
	st->ekf_enabled = true;
	return rw_gnss_ekf_predict_imu(&st->ekf, ax_mps2, ay_mps2, az_mps2,
	    has_gyro, gx_rads, gy_rads, gz_rads, now_mono_ms);
}

static inline bool
rw_loc_fusion_ingest_baro(struct rw_loc_fusion_state *st, double pressure_pa, uint64_t now_mono_ms)
{
	if (st == NULL) {
		return false;
	}
	st->ekf_enabled = true;
	return rw_gnss_ekf_update_baro(&st->ekf, pressure_pa, now_mono_ms);
}
#endif /* RW_LOC_HAS_EMBEDDED_EKF */

static __attribute__((unused)) double
rw_haversine_m(double lat1_deg, double lon1_deg, double lat2_deg, double lon2_deg)
{
	double dlat = (lat2_deg - lat1_deg) * (M_PI / 180.0);
	double dlon = (lon2_deg - lon1_deg) * (M_PI / 180.0);
	double rlat1 = lat1_deg * (M_PI / 180.0);
	double rlat2 = lat2_deg * (M_PI / 180.0);
	double s1 = sin(0.5 * dlat);
	double s2 = sin(0.5 * dlon);
	double a = s1 * s1 + cos(rlat1) * cos(rlat2) * s2 * s2;
	if (a < 0.0) a = 0.0;
	if (a > 1.0) a = 1.0;
	return 2.0 * 6371000.0 * asin(sqrt(a));
}

static __attribute__((unused)) bool
rw_loc_fusion_ingest_gnss(struct rw_loc_fusion_state *st, const struct rw_loc_gps_event *ev,
    uint64_t now_mono_ms)
{
	double lat, lon, hacc;

	if (st == NULL || ev == NULL) {
		return false;
	}
	if (ev->magic != RW_LOC_GPS_EVT_MAGIC || ev->version != RW_LOC_GPS_EVT_VERSION ||
	    ev->type != RW_LOC_GPS_EVT_POSITION || ev->session_status != 0u) {
		return false;
	}
	if ((ev->valid_mask & (RW_LOC_GPS_VALID_LAT | RW_LOC_GPS_VALID_LON)) !=
	    (RW_LOC_GPS_VALID_LAT | RW_LOC_GPS_VALID_LON)) {
		return false;
	}
	lat = (double)ev->lat_e7 * 1e-7;
	lon = (double)ev->lon_e7 * 1e-7;
	if (!isfinite(lat) || !isfinite(lon) || lat < -90.0 || lat > 90.0 ||
	    lon < -180.0 || lon > 180.0) {
		return false;
	}
	if ((ev->valid_mask & RW_LOC_GPS_VALID_HOR_UNC) != 0u && ev->hor_unc_mm > 0) {
		hacc = (double)ev->hor_unc_mm * 1e-3;
	} else {
		hacc = 15.0;
	}
	if (hacc > RW_LOC_GNSS_MAX_HACC_M) {
		return false;
	}

#if RW_LOC_HAS_EMBEDDED_EKF
	if (st->ekf_enabled) {
		struct rw_gnss_band_summary band;
		struct rw_gnss_ekf_output eo;
		bool has_alt = ((ev->valid_mask & RW_LOC_GPS_VALID_ALT_MSL) != 0u);
		double alt = has_alt ? ((double)ev->alt_msl_mm * 1e-3) : 0.0;
		double vacc = ((ev->valid_mask & RW_LOC_GPS_VALID_VERT_UNC) != 0u &&
		    ev->vert_unc_mm > 0) ? ((double)ev->vert_unc_mm * 1e-3) : -1.0;
		double spd = ((ev->valid_mask & RW_LOC_GPS_VALID_SPEED) != 0u &&
		    ev->speed_mm_s >= 0) ? ((double)ev->speed_mm_s * 1e-3) : -1.0;
		double crs = ((ev->valid_mask & RW_LOC_GPS_VALID_HEADING) != 0u &&
		    ev->heading_mdeg >= 0 && ev->heading_mdeg <= 360000) ?
		    ((double)ev->heading_mdeg * 1e-3) : -1.0;
		rw_gnss_multiband_summarize(&st->mb, now_mono_ms, &band);
		if (!rw_gnss_ekf_update_gnss(&st->ekf, &band, lat, lon, has_alt, alt, hacc, vacc,
		    spd, crs, now_mono_ms)) {
			st->gnss_rejected_outliers++;
			return false;
		}
		if (!rw_gnss_ekf_get_output(&st->ekf, &band, now_mono_ms, &eo)) {
			return false;
		}
		st->outlier_streak = 0u;
		st->gnss.source = RW_LOC_SRC_GNSS;
		st->gnss.lat_deg = eo.lat_deg;
		st->gnss.lon_deg = eo.lon_deg;
		st->gnss.alt_m = (has_alt || eo.baro_fused) ? eo.alt_m : 0.0;
		st->gnss.hor_acc_m = (eo.hacc_m < hacc * 1.25) ? eo.hacc_m : hacc;
		st->gnss.vert_acc_m = (has_alt || eo.baro_fused) ? eo.vacc_m : vacc;
		st->gnss.speed_m_s = (spd >= 0.0) ? eo.speed_m_s : -1.0;
		st->gnss.course_deg = (crs >= 0.0) ? ((eo.course_deg >= 0.0) ? eo.course_deg : crs) : -1.0;
		st->gnss.utc_ms = ev->utc_ms;
		st->gnss.mono_ms = now_mono_ms;
		st->gnss.sv_tracking = (ev->sv_tracking > 0u) ? ev->sv_tracking : band.total_tracked;
		st->gnss.l5_tracked = eo.l5_tracked;
		st->gnss.constellation_count = eo.constellation_count;
		st->gnss.dual_freq_lock = eo.dual_freq_lock;
		st->gnss.baro_fused = eo.baro_fused;
		st->gnss.dead_reckoning = false;
		st->has_gnss = true;
		st->gnss_accepted++;
		return true;
	}
#endif /* RW_LOC_HAS_EMBEDDED_EKF */

#if defined(RW_LOCATION_HOST_TEST) || RW_LOC_HAS_EMBEDDED_EKF
	/* Single-sample spike/teleport guard with 3-frame consistent relocation acceptance
	 * (in production dylib, /dev/redwood-gps already passes redwood_gnssd's full 6-DOF EKF). */
	if (st->has_gnss && now_mono_ms >= st->gnss.mono_ms) {
		double dt_s = (double)(now_mono_ms - st->gnss.mono_ms) * 1e-3;
		if (dt_s < 0.25) {
			dt_s = 0.25;
		}
		double dist_m = rw_haversine_m(st->gnss.lat_deg, st->gnss.lon_deg, lat, lon);
		if (dist_m / dt_s > RW_LOC_OUTLIER_SPEED_M_S && dist_m > 500.0) {
			if (st->outlier_streak > 0u &&
			    rw_haversine_m(st->pending_lat_deg, st->pending_lon_deg, lat, lon) < 250.0) {
				st->outlier_streak++;
			} else {
				st->outlier_streak = 1u;
			}
			st->pending_lat_deg = lat;
			st->pending_lon_deg = lon;
			if (st->outlier_streak < RW_LOC_REACQ_CONFIRM_FRAMES) {
				st->gnss_rejected_outliers++;
				return false;
			}
		}
	}
#endif

	st->outlier_streak = 0u;
	memset(&st->gnss, 0, sizeof(st->gnss));
	st->gnss.source = RW_LOC_SRC_GNSS;
	st->gnss.lat_deg = lat;
	st->gnss.lon_deg = lon;
	st->gnss.hor_acc_m = hacc;
	st->gnss.mono_ms = now_mono_ms;
#if defined(RW_LOCATION_HOST_TEST) || RW_LOC_HAS_EMBEDDED_EKF
	st->gnss.alt_m = ((ev->valid_mask & RW_LOC_GPS_VALID_ALT_MSL) != 0u) ?
	    ((double)ev->alt_msl_mm * 1e-3) : 0.0;
	st->gnss.vert_acc_m = ((ev->valid_mask & RW_LOC_GPS_VALID_VERT_UNC) != 0u &&
	    ev->vert_unc_mm > 0) ? ((double)ev->vert_unc_mm * 1e-3) : -1.0;
	st->gnss.speed_m_s = ((ev->valid_mask & RW_LOC_GPS_VALID_SPEED) != 0u &&
	    ev->speed_mm_s >= 0) ? ((double)ev->speed_mm_s * 1e-3) : -1.0;
	st->gnss.course_deg = ((ev->valid_mask & RW_LOC_GPS_VALID_HEADING) != 0u &&
	    ev->heading_mdeg >= 0 && ev->heading_mdeg <= 360000) ?
	    ((double)ev->heading_mdeg * 1e-3) : -1.0;
	st->gnss.utc_ms = ev->utc_ms;
	st->gnss.sv_tracking = ev->sv_tracking;
#endif
	st->has_gnss = true;
	st->gnss_accepted++;
	return true;
}

static inline bool
rw_loc_fusion_ingest_wifi(struct rw_loc_fusion_state *st, double lat_deg, double lon_deg,
    double hor_acc_m, uint64_t now_mono_ms)
{
	if (st == NULL || !isfinite(lat_deg) || !isfinite(lon_deg) || !isfinite(hor_acc_m)) {
		return false;
	}
	if (lat_deg < -90.0 || lat_deg > 90.0 || lon_deg < -180.0 || lon_deg > 180.0 ||
	    hor_acc_m < 0.0 || hor_acc_m > 50000.0) {
		return false;
	}
	memset(&st->wifi, 0, sizeof(st->wifi));
	st->wifi.source = RW_LOC_SRC_WIFI_WPS;
	st->wifi.lat_deg = lat_deg;
	st->wifi.lon_deg = lon_deg;
	st->wifi.hor_acc_m = hor_acc_m;
#ifdef RW_LOCATION_HOST_TEST
	st->wifi.vert_acc_m = -1.0;
	st->wifi.speed_m_s = -1.0;
	st->wifi.course_deg = -1.0;
#endif
	st->wifi.mono_ms = now_mono_ms;
	st->has_wifi = true;
	return true;
}

static inline uint32_t
rw_loc_fusion_select(const struct rw_loc_fusion_state *st, uint64_t now_mono_ms,
    struct rw_loc_fix *out)
{
	if (st == NULL) {
		return RW_LOC_SRC_NONE;
	}
	if (st->has_gnss && now_mono_ms >= st->gnss.mono_ms) {
		uint64_t age = now_mono_ms - st->gnss.mono_ms;
		if (age <= RW_LOC_GNSS_STALE_MS) {
			if (out != NULL) {
				*out = st->gnss;
			}
			return RW_LOC_SRC_GNSS;
		}
#if RW_LOC_HAS_EMBEDDED_EKF
		/* Bounded tunnel IMU/baro DR continuity (5..6 s) before Wi-Fi WPS handoff */
		if (st->ekf_enabled && st->ekf.initialized && st->ekf.imu_predictions > 0u &&
		    age <= RW_EKF_DR_MAX_MS) {
			struct rw_gnss_band_summary band;
			struct rw_gnss_ekf_output eo;
			rw_gnss_multiband_summarize(&st->mb, now_mono_ms, &band);
			if (rw_gnss_ekf_get_output(&st->ekf, &band, now_mono_ms, &eo) &&
			    eo.hacc_m <= RW_EKF_DR_MAX_HACC_M) {
				if (out != NULL) {
					*out = st->gnss;
					out->lat_deg = eo.lat_deg;
					out->lon_deg = eo.lon_deg;
					out->alt_m = eo.alt_m;
					out->hor_acc_m = eo.hacc_m;
					out->vert_acc_m = eo.vacc_m;
					out->speed_m_s = eo.speed_m_s;
					out->course_deg = eo.course_deg;
					out->baro_fused = eo.baro_fused;
					out->dead_reckoning = true;
				}
				return RW_LOC_SRC_GNSS;
			}
		}
#endif /* RW_LOC_HAS_EMBEDDED_EKF */
	}
	if (st->has_wifi && now_mono_ms >= st->wifi.mono_ms &&
	    (now_mono_ms - st->wifi.mono_ms) <= RW_LOC_WIFI_STALE_MS) {
		if (out != NULL) {
			*out = st->wifi;
		}
		return RW_LOC_SRC_WIFI_WPS;
	}
	return RW_LOC_SRC_NONE;
}

/*
 * Wave 9: Adaptive empty-batch backoff + post-freeze/dark-resume MAG_CTL keepalive re-arm
 * + CLDeviceOrientation normalization (pure C, shared verbatim with host ASan+UBSan tests).
 */
#define RW_LOC_POLL_ACTIVE_US           50000u  /* 20 Hz while magnetometer streaming */
#define RW_LOC_POLL_MID_US              150000u /* ~6.7 Hz after 10 empty batches */
#define RW_LOC_POLL_DEEP_US             250000u /* 4 Hz during dark-screen / idle */
#define RW_LOC_EMPTY_MID_STREAK         10u
#define RW_LOC_EMPTY_DEEP_STREAK        25u

static inline uint32_t
rw_loc_compass_poll_sleep_us(uint32_t empty_streak)
{
	if (empty_streak >= RW_LOC_EMPTY_DEEP_STREAK) {
		return RW_LOC_POLL_DEEP_US;
	}
	if (empty_streak >= RW_LOC_EMPTY_MID_STREAK) {
		return RW_LOC_POLL_MID_US;
	}
	return RW_LOC_POLL_ACTIVE_US;
}

static inline uint32_t
rw_loc_compass_backoff_step(uint32_t *empty_streak, bool got_samples)
{
	uint32_t st = (empty_streak != NULL) ? *empty_streak : 0u;

	if (got_samples) {
		st = 0u;
	} else if (st < 1000u) {
		st++;
	}
	if (empty_streak != NULL) {
		*empty_streak = st;
	}
	return rw_loc_compass_poll_sleep_us(st);
}

static inline bool
rw_loc_compass_rearm_step(uint32_t *rearm_streak, bool got_samples)
{
	uint32_t st = (rearm_streak != NULL) ? *rearm_streak : 0u;
	bool fire = false;

	if (got_samples) {
		st = 0u;
	} else {
		st++;
		if (st == 6u || st == RW_LOC_EMPTY_DEEP_STREAK) {
			fire = true;
		} else if (st >= RW_LOC_EMPTY_DEEP_STREAK + 12u) {
			st = RW_LOC_EMPTY_DEEP_STREAK;
			fire = true;
		}
	}
	if (rearm_streak != NULL) {
		*rearm_streak = st;
	}
	return fire;
}

static inline int32_t
rw_loc_normalize_heading_orient(int64_t raw_orient)
{
	if (raw_orient >= RW_CL_ORIENT_PORTRAIT && raw_orient <= RW_CL_ORIENT_LANDSCAPE_RIGHT) {
		return (int32_t)raw_orient;
	}
	return RW_CL_ORIENT_PORTRAIT;
}

/* Wave 27: locationd <-> redwood_gnssd zero-idle on-demand demand token encoder */
#define RW_LOC_DEMAND_NOTIFY_NAME       "com.redwood.location.demand"
#define RW_LOC_DEMAND_PID_TAG           (1ULL << 63)

static inline uint64_t
rw_loc_demand_encode_pid(uint32_t pid)
{
	return (pid > 0u) ? (RW_LOC_DEMAND_PID_TAG | (uint64_t)(pid & 0x7FFFFFFFu)) : 0ULL;
}

static inline uint64_t
rw_loc_demand_for_enabled(int enabled_state, uint32_t pid)
{
	return (enabled_state == 0) ? 0ULL : rw_loc_demand_encode_pid(pid);
}

/* ========================================================================== *
 * Darwin / iOS 26 Runtime Integration (arm64e dylib only; skipped in tests)  *
 * ========================================================================== */

#ifndef RW_LOCATION_HOST_TEST

#include <CoreFoundation/CoreFoundation.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <notify.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <os/lock.h>
#include <pthread.h>
#include <stdarg.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

#define RW_LOC_SNSIOC_MAG_CTL           _IOWR('S', 3, struct rw_loc_imu_ctl)
#define RW_LOC_SNSIOC_G_MAG_BATCH       _IOWR('S', 4, struct rw_loc_imu_batch)
#define RW_LOC_SNSIOC_G_ACCEL_BATCH     _IOWR('S', 6, struct rw_loc_imu_batch)
#define RW_LOC_SNSIOC_G_ROTV            _IOR('S', 8, struct rw_loc_rotv_sample)

extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *pool);
extern id   objc_storeWeak(id *location, id obj);
extern id   objc_loadWeakRetained(id *location);

static void say(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void
say(const char *fmt, ...)
{
	char line[512];
	va_list ap;
	int n, con;

	va_start(ap, fmt);
	n = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	if (n <= 0) {
		return;
	}
	if (n >= (int)sizeof(line)) {
		n = (int)sizeof(line) - 1;
	}
	(void)write(2, line, (size_t)n);
	con = open("/dev/console", O_WRONLY | O_NOCTTY);
	if (con >= 0) {
		(void)write(con, line, (size_t)n);
		(void)close(con);
	}
}

static id
rw_msg0(id obj, const char *sel)
{
	if (obj == nil) {
		return nil;
	}
	return ((id (*)(id, SEL))objc_msgSend)(obj, sel_registerName(sel));
}

static inline void
rw_objc_rel(id obj)
{
	(void)rw_msg0(obj, "release");
}

static bool
rw_responds(id obj, SEL sel)
{
	if (obj == nil || sel == NULL) {
		return false;
	}
	return ((BOOL (*)(id, SEL, SEL))objc_msgSend)(obj, sel_registerName("respondsToSelector:"), sel) != NO;
}

static void
rw_mkdir_p(const char *path, mode_t mode)
{
	char tmp[96];
	size_t n = 0u;

	while (path[n] != '\0' && n + 1u < sizeof(tmp)) {
		tmp[n] = path[n];
		if (n > 0u && tmp[n] == '/') {
			tmp[n] = '\0';
			(void)mkdir(tmp, mode);
			tmp[n] = '/';
		}
		n++;
	}
	tmp[n] = '\0';
	(void)mkdir(tmp, mode);
}

/* ---- Role 1: locationd startup hygiene & runtime Location Services toggle sync ---- */

static int g_locd_demand_tok;           /* valid iff g_locd_demand_ok (zero-init -> __bss, 0 __DATA file bytes!) */
static bool g_locd_demand_ok;
static uint8_t g_locd_last_en_plus1;    /* 0=unset, 1=disabled(0), 2=enabled(1) (zero-init -> __bss!) */
static uint32_t g_locd_pid;

static int
rw_locationd_sync_pref(bool allow_seed)
{
	CFStringRef k_en = CFSTR("LocationServicesEnabledIn8.0");
	CFStringRef k_dom = CFSTR("com.apple.locationd");
	CFStringRef k_mob = CFSTR("mobile");
	int en = -1;
	bool seeded = false;

	(void)CFPreferencesSynchronize(k_dom, k_mob, kCFPreferencesCurrentHost);
	CFPropertyListRef cur = CFPreferencesCopyValue(k_en, k_dom, k_mob, kCFPreferencesCurrentHost);
	if (cur == NULL) {
		if (allow_seed) {
			CFPreferencesSetValue(k_en, kCFBooleanTrue, k_dom, k_mob, kCFPreferencesCurrentHost);
			(void)CFPreferencesSynchronize(k_dom, k_mob, kCFPreferencesCurrentHost);
			seeded = true;
			en = 1;
		}
	} else {
		if (CFGetTypeID(cur) == CFBooleanGetTypeID()) {
			en = CFBooleanGetValue((CFBooleanRef)cur) ? 1 : 0;
		}
		CFRelease(cur);
	}
	uint8_t enc = (en >= 0) ? (uint8_t)(en + 1) : 0u;
	if (g_locd_demand_ok && (allow_seed || (enc != 0u && enc != g_locd_last_en_plus1))) {
		g_locd_last_en_plus1 = enc;
		(void)notify_set_state(g_locd_demand_tok, rw_loc_demand_for_enabled(en, g_locd_pid));
		(void)notify_post(RW_LOC_DEMAND_NOTIFY_NAME);
	}
	return seeded ? 2 : en;
}

static void
rw_locd_prefs_cb(CFNotificationCenterRef center, void *obs, CFNotificationName name,
    const void *obj, CFDictionaryRef info)
{
	(void)center;
	(void)obs;
	(void)name;
	(void)obj;
	(void)info;
	(void)rw_locationd_sync_pref(false);
}

static int
rw_cls_supported(const char *cls_name)
{
	Class c = objc_getClass(cls_name);
	SEL s = sel_registerName("isSupported");
	if (c != Nil && rw_responds((id)c, s)) {
		return ((BOOL (*)(Class, SEL))objc_msgSend)(c, s) ? 1 : 0;
	}
	return -1;
}

static void
rw_locationd_init(void)
{
	void *pool = objc_autoreleasePoolPush();
	g_locd_pid = (uint32_t)getpid();

	rw_mkdir_p("/private/var/root/Library/Caches/locationd", 0755);
	rw_mkdir_p("/private/var/db/locationd", 0755);
	rw_mkdir_p("/private/var/mobile/Library/locationd", 0755);

	g_locd_demand_ok = (notify_register_check(RW_LOC_DEMAND_NOTIFY_NAME, &g_locd_demand_tok) == NOTIFY_STATUS_OK);
	/*
	 * 23G90 locationd reads LocationServicesEnabledIn8.0 in mobile/com.apple.locationd.
	 * Seed true ONLY if absent on fresh boot, and observe runtime toggles via Darwin notify.
	 */
	int st = rw_locationd_sync_pref(true);
	if (g_locd_demand_ok) {
		CFNotificationCenterRef dc = CFNotificationCenterGetDarwinNotifyCenter();
		if (dc != NULL) {
			CFNotificationCenterAddObserver(dc, NULL, rw_locd_prefs_cb,
			    CFSTR("com.apple.locationd/Prefs"), NULL,
			    CFNotificationSuspensionBehaviorDeliverImmediately);
		}
	}
	say("[redwood26-location] locationd ready (pid=%u, loc_en=%d%s, wifi_loc=%d, wifi_svc=%d)\n",
	    g_locd_pid, st == 2 ? 1 : st, st == 2 ? ":seeded" : "",
	    rw_cls_supported("CLWifiLocationProviderAdapter"),
	    rw_cls_supported("CLWifiServiceAdapter"));
	objc_autoreleasePoolPop(pool);
}

/* ---- Role 2: Compass / Maps / Weather tilt-compensated ak0991x CLHeading bridge ---- */

#define RW_MAX_HEADING_MANAGERS 16u
#define RW_MAX_CM_MANAGERS      8u

struct rw_mgr_slot {
	uintptr_t mgr_key;                    /* identity tag matching (uintptr_t)mgr */
	id        weak_mgr;                   /* ObjC weak ref via objc_storeWeak / objc_loadWeakRetained */
	id        last_heading;               /* retained CLHeading* (always released OUTSIDE g_loc_lock!) */
	struct rw_heading_filter_state flt;   /* independent per-manager headingFilter state */
	bool      native_seen;                /* set true if locationd itself delivers native heading */
};

struct rw_cm_slot {
	uintptr_t mgr_key;
	uint64_t  ref_frame;                  /* CMAttitudeReferenceFrame (8 = TrueNorth) */
	bool      native_seen;                /* set true once native CoreMotion returns heading >= 0 */
};

static os_unfair_lock g_loc_lock = OS_UNFAIR_LOCK_INIT;
static bool g_state_inited = false;
static bool g_cl_hooked = false;
static bool g_heading_abi_ok = false;
static bool g_cm_hooked = false;
static bool g_dm_abi_ok = false;
static struct rw_reader_ctl g_reader_ctl;
static struct rw_mgr_slot g_mgrs[RW_MAX_HEADING_MANAGERS];
static struct rw_cm_slot g_cm_mgrs[RW_MAX_CM_MANAGERS];
static struct rw_compass_state g_compass;
static struct rw_loc_fusion_state g_fusion;
static int32_t g_heading_orient; /* 0 in __bss (normalized to RW_CL_ORIENT_PORTRAIT on read; zero __DATA page bloat!) */

typedef BOOL     (*fn_cls_bool_t)(id, SEL);
typedef uint64_t (*fn_cls_u64_t)(id, SEL);
typedef void     (*fn_void_t)(id, SEL);
typedef void     (*fn_void_id_t)(id, SEL, id);
typedef void     (*fn_void_u64_t)(id, SEL, uint64_t);
typedef id       (*fn_id_t)(id, SEL);

enum {
	RW_ORIG_CL_CLS_AVAIL = 0,
	RW_ORIG_CL_INST_AVAIL,
	RW_ORIG_CL_START,
	RW_ORIG_CL_STOP,
	RW_ORIG_CL_GET,
	RW_ORIG_CL_ON_EVT,
	RW_ORIG_CL_DEALLOC,
	RW_ORIG_CM_AVAIL,
	RW_ORIG_CM_FRAMES,
	RW_ORIG_CM_START,
	RW_ORIG_CM_START_REF,
	RW_ORIG_CM_STOP,
	RW_ORIG_CM_DM,
	RW_ORIG_CM_DEALLOC,
	RW_ORIG_COUNT
};

static IMP g_orig[RW_ORIG_COUNT];

static bool
rw_sensors_available_on_device(void)
{
	char buf[256];
	size_t len = sizeof(buf) - 1u;

	if (access(RW_LOC_SENSORS_DEV_PATH, F_OK) == 0) {
		return true;
	}
	if (sysctlbyname("hw.nx789j_sensor_stats", buf, &len, NULL, 0) == 0 && len > 0u) {
		buf[len] = '\0';
		return strstr(buf, "mag:") != NULL && strstr(buf, "mag:none") == NULL;
	}
	return false;
}

static unsigned
rw_active_mgr_count_locked(void)
{
	unsigned n = 0u;
	for (unsigned i = 0u; i < RW_MAX_HEADING_MANAGERS; i++) {
		if (g_mgrs[i].mgr_key != 0u && !g_mgrs[i].native_seen) {
			n++;
		}
	}
	for (unsigned i = 0u; i < RW_MAX_CM_MANAGERS; i++) {
		if (g_cm_mgrs[i].mgr_key != 0u && !g_cm_mgrs[i].native_seen) {
			n++;
		}
	}
	return n;
}

/* Clears slot under g_loc_lock and returns any retained last_heading for release OUTSIDE lock. */
static inline id
rw_clear_slot_locked(unsigned idx)
{
	id old_h = g_mgrs[idx].last_heading;

	g_mgrs[idx].mgr_key = 0u;
	(void)objc_storeWeak(&g_mgrs[idx].weak_mgr, nil);
	g_mgrs[idx].last_heading = nil;
	memset(&g_mgrs[idx].flt, 0, sizeof(g_mgrs[idx].flt));
	g_mgrs[idx].native_seen = false;
	return old_h;
}

static int
rw_find_mgr_locked(uintptr_t key)
{
	if (key != 0u) {
		for (unsigned i = 0u; i < RW_MAX_HEADING_MANAGERS; i++) {
			if (g_mgrs[i].mgr_key == key) {
				return (int)i;
			}
		}
	}
	return -1;
}

static int
rw_find_cm_locked(uintptr_t key)
{
	if (key != 0u) {
		for (unsigned i = 0u; i < RW_MAX_CM_MANAGERS; i++) {
			if (g_cm_mgrs[i].mgr_key == key) {
				return (int)i;
			}
		}
	}
	return -1;
}

static inline id
rw_remove_mgr_locked(id mgr)
{
	int idx = rw_find_mgr_locked((uintptr_t)mgr);
	return (idx >= 0) ? rw_clear_slot_locked((unsigned)idx) : nil;
}

static inline id
rw_make_cl_heading(const struct rw_cl_client_heading *ch)
{
	Class cls;
	id obj;

	if (!g_heading_abi_ok || ch == NULL) {
		return nil;
	}
	cls = objc_getClass("CLHeading");
	obj = rw_msg0((id)cls, "alloc");
	if (obj == nil) {
		return nil;
	}
	return ((id (*)(id, SEL, struct rw_cl_client_heading))objc_msgSend)(
	    obj, sel_registerName("initWithClientHeading:"), *ch);
}

typedef struct {
	double lat;
	double lon;
} rw_cl_coord2d_t;

struct rw_heading_dispatch_ctx {
	struct rw_cl_client_heading ch;
	unsigned count;
	id mgrs[RW_MAX_HEADING_MANAGERS]; /* strongly retained via objc_loadWeakRetained; released in main cb */
};

static inline int32_t
rw_read_heading_orient(id mgr)
{
	SEL s_ho = sel_registerName("headingOrientation");
	if (rw_responds(mgr, s_ho)) {
		return rw_loc_normalize_heading_orient(
		    (int64_t)((int (*)(id, SEL))objc_msgSend)(mgr, s_ho));
	}
	return RW_CL_ORIENT_PORTRAIT;
}

static __attribute__((noinline)) bool
rw_loc_mag_ctl(int fd, uint32_t en)
{
	struct rw_loc_imu_ctl ctl = { .enable = en, .rate_hz = en ? 50u : 0u };
	return (fd >= 0) && (ioctl(fd, RW_LOC_SNSIOC_MAG_CTL, &ctl) == 0);
}

static inline uint64_t
rw_mono_uptime_ms(void)
{
	return clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000000ULL;
}

static void
rw_dispatch_heading_main_cb(void *raw_ctx)
{
	struct rw_heading_dispatch_ctx *ctx = (struct rw_heading_dispatch_ctx *)raw_ctx;
	void *pool;
	SEL s_del, s_cb, s_loc, s_coord, s_hacc, s_hfilt;

	if (ctx == NULL) {
		return;
	}
	pool = objc_autoreleasePoolPush();
	s_del = sel_registerName("delegate");
	s_cb = sel_registerName("locationManager:didUpdateHeading:");
	s_loc = sel_registerName("location");
	s_coord = sel_registerName("coordinate");
	s_hacc = sel_registerName("horizontalAccuracy");
	s_hfilt = sel_registerName("headingFilter");

	for (unsigned i = 0u; i < ctx->count; i++) {
		id mgr = ctx->mgrs[i]; /* strongly retained until loop iteration end */
		uintptr_t key = (uintptr_t)mgr;
		bool still_active = false;

		if (mgr == nil) {
			continue;
		}
		os_unfair_lock_lock(&g_loc_lock);
		int j = rw_find_mgr_locked(key);
		still_active = (j >= 0 && !g_mgrs[j].native_seen);
		os_unfair_lock_unlock(&g_loc_lock);
		if (!still_active) {
			rw_objc_rel(mgr);
			continue;
		}

		/* Opportunistically sample live Wi-Fi WPS location for hybrid fusion & WMM-2025 trueHeading */
		if (rw_responds(mgr, s_loc)) {
			id loc = ((id (*)(id, SEL))objc_msgSend)(mgr, s_loc);
			if (loc != nil && rw_responds(loc, s_coord) && rw_responds(loc, s_hacc)) {
				double hacc = ((double (*)(id, SEL))objc_msgSend)(loc, s_hacc);
				if (hacc >= 0.0 && hacc < 50000.0) {
					rw_cl_coord2d_t c = ((rw_cl_coord2d_t (*)(id, SEL))objc_msgSend)(loc, s_coord);
					uint64_t now_ms = rw_mono_uptime_ms();
					struct rw_loc_fix best;
					os_unfair_lock_lock(&g_loc_lock);
					(void)rw_loc_fusion_ingest_wifi(&g_fusion, c.lat, c.lon, hacc, now_ms);
					if (rw_loc_fusion_select(&g_fusion, now_ms, &best) != RW_LOC_SRC_NONE) {
						rw_compass_update_location(&g_compass, best.lat_deg, best.lon_deg);
					}
					os_unfair_lock_unlock(&g_loc_lock);
				}
			}
		}

		double filter_deg = 1.0;
		if (rw_responds(mgr, s_hfilt)) {
			filter_deg = ((double (*)(id, SEL))objc_msgSend)(mgr, s_hfilt);
		}
		int32_t norm_o = rw_read_heading_orient(mgr);

		id heading = rw_make_cl_heading(&ctx->ch);
		if (heading == nil) {
			rw_objc_rel(mgr);
			continue;
		}

		bool should_deliver = false;
		id old_h = nil;
		id new_h_ret = rw_msg0(heading, "retain");

		os_unfair_lock_lock(&g_loc_lock);
		g_heading_orient = norm_o;
		j = rw_find_mgr_locked(key);
		if (j >= 0 && !g_mgrs[j].native_seen) {
			should_deliver = rw_heading_filter_should_deliver(
			    &g_mgrs[j].flt, ctx->ch.magneticHeading, filter_deg);
			old_h = g_mgrs[j].last_heading;
			g_mgrs[j].last_heading = new_h_ret;
			new_h_ret = nil; /* ownership transferred into slot */
		}
		os_unfair_lock_unlock(&g_loc_lock);

		/* Always release ObjC objects strictly OUTSIDE os_unfair_lock */
		rw_objc_rel(old_h);
		rw_objc_rel(new_h_ret);

		if (should_deliver && rw_responds(mgr, s_del)) {
			id del = ((id (*)(id, SEL))objc_msgSend)(mgr, s_del);
			if (del != nil && rw_responds(del, s_cb)) {
				((void (*)(id, SEL, id, id))objc_msgSend)(del, s_cb, mgr, heading);
			}
		}
		rw_objc_rel(heading);
		rw_objc_rel(mgr);
	}
	objc_autoreleasePoolPop(pool);
	free(ctx);
}

static inline void
rw_dispatch_heading_on_main(struct rw_cl_client_heading ch)
{
	struct rw_heading_dispatch_ctx *ctx =
	    (struct rw_heading_dispatch_ctx *)calloc(1, sizeof(*ctx));
	id reaped_headings[RW_MAX_HEADING_MANAGERS];
	unsigned reaped_cnt = 0u;

	if (ctx == NULL) {
		return;
	}
	ctx->ch = ch;
	os_unfair_lock_lock(&g_loc_lock);
	for (unsigned i = 0u; i < RW_MAX_HEADING_MANAGERS; i++) {
		if (g_mgrs[i].mgr_key != 0u && !g_mgrs[i].native_seen) {
			id strong_mgr = objc_loadWeakRetained(&g_mgrs[i].weak_mgr);
			if (strong_mgr != nil) {
				ctx->mgrs[ctx->count++] = strong_mgr;
			} else {
				/* Target deallocated concurrently: reap slot safely */
				id old_h = rw_clear_slot_locked(i);
				if (old_h != nil) {
					reaped_headings[reaped_cnt++] = old_h;
				}
			}
		}
	}
	os_unfair_lock_unlock(&g_loc_lock);

	for (unsigned i = 0u; i < reaped_cnt; i++) {
		rw_objc_rel(reaped_headings[i]);
	}
	if (ctx->count == 0u) {
		free(ctx);
		return;
	}
	dispatch_async_f(dispatch_get_main_queue(), ctx, rw_dispatch_heading_main_cb);
}

static bool
rw_poll_imu_batch(int fd, unsigned long cmd, uint64_t *seq, bool is_mag)
{
	struct rw_loc_imu_batch batch;
	bool got = false;

	memset(&batch, 0, sizeof(batch));
	batch.since_seq = *seq;
	if (ioctl(fd, cmd, &batch) != 0 || batch.count == 0u) {
		return false;
	}
	uint32_t cnt = (batch.count <= RW_LOC_IMU_BATCH_MAX) ? batch.count : RW_LOC_IMU_BATCH_MAX;
	*seq = batch.since_seq;
	os_unfair_lock_lock(&g_loc_lock);
	for (uint32_t i = 0u; i < cnt; i++) {
		const struct rw_loc_imu_sample *s = &batch.samples[i];
		if (is_mag) {
			if (rw_compass_update_mag_mut(&g_compass, s->v0, s->v1, s->v2, s->accuracy)) {
				got = true;
			}
		} else {
			rw_compass_update_accel_mg(&g_compass, s->v0, s->v1, s->v2);
		}
	}
	os_unfair_lock_unlock(&g_loc_lock);
	return got;
}

static void *
rw_compass_reader_thread(void *arg)
{
	int fd = -1;
	int gps_fd = -1;
	bool has_last_emit = false;
	uint64_t last_emit_mono_ms = 0u;
	bool has_pub = false;
	double last_pub_deg = 0.0;
	uint64_t last_pub_ms = 0ULL;
	bool mag_ctl_held = false;
	uint32_t empty_streak = 0u;
	uint32_t rearm_streak = 0u;
	uint64_t accel_seq = 0ULL;
	uint64_t mag_seq = 0ULL;
	uint64_t rotv_seq = 0ULL;

	(void)arg;
	pthread_setname_np("redwood compass");

	fd = open(RW_LOC_SENSORS_DEV_PATH, O_RDONLY | O_NONBLOCK);
	mag_ctl_held = rw_loc_mag_ctl(fd, 1u);
	gps_fd = open(RW_LOC_GPS_DEV_PATH, O_RDONLY | O_NONBLOCK);

	for (;;) {
		os_unfair_lock_lock(&g_loc_lock);
		bool should_exit = rw_reader_ctl_should_exit(&g_reader_ctl, rw_active_mgr_count_locked());
		os_unfair_lock_unlock(&g_loc_lock);
		if (should_exit) {
			break;
		}

		/* Opportunistically drain /dev/redwood-gps for offline GNSS trueHeading & fusion */
		if (gps_fd >= 0) {
			struct rw_loc_gps_event gev;
			uint64_t now_g_ms = rw_mono_uptime_ms();
			for (int gburst = 0; gburst < 8; gburst++) {
				if (read(gps_fd, &gev, sizeof(gev)) != (ssize_t)sizeof(gev)) {
					break;
				}
				os_unfair_lock_lock(&g_loc_lock);
				if (rw_loc_fusion_ingest_gnss(&g_fusion, &gev, now_g_ms)) {
					rw_compass_update_location(&g_compass,
					    g_fusion.gnss.lat_deg, g_fusion.gnss.lon_deg);
				}
				os_unfair_lock_unlock(&g_loc_lock);
			}
		}

		bool updated_mag = false;
		/* Non-destructive sequence-ring ioctls: zero contention with backboardd's evt_ring read(). */
		if (fd >= 0 && mag_ctl_held) {
			struct rw_loc_rotv_sample rv;
			(void)rw_poll_imu_batch(fd, RW_LOC_SNSIOC_G_ACCEL_BATCH, &accel_seq, false);
			updated_mag = rw_poll_imu_batch(fd, RW_LOC_SNSIOC_G_MAG_BATCH, &mag_seq, true);
			if (ioctl(fd, RW_LOC_SNSIOC_G_ROTV, &rv) == 0 && rv.seq != rotv_seq) {
				rotv_seq = rv.seq;
				os_unfair_lock_lock(&g_loc_lock);
				if (rw_compass_update_rotv(&g_compass, rv.qx_q16, rv.qy_q16,
				    rv.qz_q16, rv.qw_q16, rv.acc_mrad, rv.status)) {
					updated_mag = true;
				}
				os_unfair_lock_unlock(&g_loc_lock);
			}
		}

		if (updated_mag &&
		    rw_rate_limit_allow(&has_last_emit, &last_emit_mono_ms, rw_mono_uptime_ms(), 50ULL)) {
			struct rw_cl_client_heading ch;
			uint64_t now_e_ms = rw_mono_uptime_ms();
			bool still_now = false;
			os_unfair_lock_lock(&g_loc_lock);
			bool ok = rw_compass_compute_heading(&g_compass,
			    rw_loc_normalize_heading_orient(g_heading_orient),
			    (double)CFAbsoluteTimeGetCurrent(), &ch);
			still_now = (g_compass.still_streak >= 4u);
			os_unfair_lock_unlock(&g_loc_lock);
			if (ok) {
				bool unchanged_still = still_now && has_pub &&
				    rw_angular_diff_deg(ch.magneticHeading, last_pub_deg) < 0.05 &&
				    now_e_ms >= last_pub_ms && (now_e_ms - last_pub_ms) < 1500ULL;
				if (!unchanged_still) {
					has_pub = true;
					last_pub_deg = ch.magneticHeading;
					last_pub_ms = now_e_ms;
					rw_dispatch_heading_on_main(ch);
				}
			}
		}

		{
			uint32_t sleep_us = rw_loc_compass_backoff_step(&empty_streak, updated_mag);
			if (rw_loc_compass_rearm_step(&rearm_streak, updated_mag) && rw_loc_mag_ctl(fd, 2u)) {
				mag_ctl_held = true;
			}
			usleep(sleep_us);
		}
	}

	if (fd >= 0) {
		if (mag_ctl_held) {
			(void)rw_loc_mag_ctl(fd, 0u);
		}
		close(fd);
	}
	if (gps_fd >= 0) {
		close(gps_fd);
	}
	return NULL;
}

static BOOL
rw_avail_common(id self, SEL cmd, unsigned orig_idx, bool abi_ok)
{
	fn_cls_bool_t orig = (fn_cls_bool_t)g_orig[orig_idx];
	return ((orig != NULL && orig(self, cmd)) ||
	        (abi_ok && rw_sensors_available_on_device())) ? YES : NO;
}

static BOOL
rw_cls_heading_available(id self, SEL cmd)
{
	return rw_avail_common(self, cmd, RW_ORIG_CL_CLS_AVAIL, g_heading_abi_ok);
}

static BOOL
rw_inst_heading_available(id self, SEL cmd)
{
	return rw_avail_common(self, cmd, RW_ORIG_CL_INST_AVAIL, g_heading_abi_ok);
}

static void
rw_maybe_spawn_reader_thread(bool start_thread)
{
	if (!start_thread) {
		return;
	}
	pthread_t th;
	if (pthread_create(&th, NULL, rw_compass_reader_thread, NULL) == 0) {
		pthread_detach(th);
	} else {
		os_unfair_lock_lock(&g_loc_lock);
		g_reader_ctl.running = false;
		os_unfair_lock_unlock(&g_loc_lock);
	}
}

static inline void
rw_cl_detach(id self)
{
	id old_h;

	os_unfair_lock_lock(&g_loc_lock);
	old_h = rw_remove_mgr_locked(self);
	rw_reader_ctl_on_stop(&g_reader_ctl, rw_active_mgr_count_locked());
	os_unfair_lock_unlock(&g_loc_lock);
	rw_objc_rel(old_h);
}

static inline void
rw_cm_detach(id mgr)
{
	os_unfair_lock_lock(&g_loc_lock);
	int idx = rw_find_cm_locked((uintptr_t)mgr);
	if (idx >= 0) {
		g_cm_mgrs[idx].mgr_key = 0u;
		g_cm_mgrs[idx].ref_frame = 0u;
		g_cm_mgrs[idx].native_seen = false;
	}
	rw_reader_ctl_on_stop(&g_reader_ctl, rw_active_mgr_count_locked());
	os_unfair_lock_unlock(&g_loc_lock);
}

static void
rw_start_updating_heading(id self, SEL cmd)
{
	bool start_thread = false;
	uintptr_t key = (uintptr_t)self;

	fn_void_t orig = (fn_void_t)g_orig[RW_ORIG_CL_START];
	if (orig != NULL) {
		orig(self, cmd);
	}
	if (!g_heading_abi_ok || self == nil) {
		return;
	}
	int32_t norm_o = rw_read_heading_orient(self);

	os_unfair_lock_lock(&g_loc_lock);
	g_heading_orient = norm_o;
	int slot = -1;
	bool found = false;
	for (unsigned i = 0u; i < RW_MAX_HEADING_MANAGERS; i++) {
		if (g_mgrs[i].mgr_key == key) {
			found = true;
			break;
		}
		if (slot < 0 && g_mgrs[i].mgr_key == 0u) {
			slot = (int)i;
		}
	}
	if (!found && slot >= 0) {
		g_mgrs[slot].mgr_key = key;
		(void)objc_storeWeak(&g_mgrs[slot].weak_mgr, self);
		g_mgrs[slot].last_heading = nil;
		memset(&g_mgrs[slot].flt, 0, sizeof(g_mgrs[slot].flt));
		g_mgrs[slot].native_seen = false;
	}
	start_thread = rw_reader_ctl_on_start(&g_reader_ctl, rw_active_mgr_count_locked());
	os_unfair_lock_unlock(&g_loc_lock);
	rw_maybe_spawn_reader_thread(start_thread);
}

static void
rw_detach_and_call(id self, SEL cmd, unsigned orig_idx, bool is_cm)
{
	fn_void_t orig = (fn_void_t)g_orig[orig_idx];
	if (is_cm) {
		rw_cm_detach(self);
	} else {
		rw_cl_detach(self);
	}
	if (orig != NULL) {
		orig(self, cmd);
	}
}

static void
rw_stop_updating_heading(id self, SEL cmd)
{
	rw_detach_and_call(self, cmd, RW_ORIG_CL_STOP, false);
}

static void
rw_mgr_dealloc(id self, SEL cmd)
{
	rw_detach_and_call(self, cmd, RW_ORIG_CL_DEALLOC, false);
}

static id
rw_get_heading(id self, SEL cmd)
{
	fn_id_t orig = (fn_id_t)g_orig[RW_ORIG_CL_GET];
	id native_h = (orig != NULL) ? orig(self, cmd) : nil;
	if (native_h != nil) {
		return native_h;
	}
	id cached = nil;
	os_unfair_lock_lock(&g_loc_lock);
	int i = rw_find_mgr_locked((uintptr_t)self);
	if (i >= 0) {
		cached = rw_msg0(g_mgrs[i].last_heading, "retain");
	}
	os_unfair_lock_unlock(&g_loc_lock);
	return rw_msg0(cached, "autorelease");
}

static void
rw_on_client_event_heading(id self, SEL cmd, id evt)
{
	os_unfair_lock_lock(&g_loc_lock);
	int i = rw_find_mgr_locked((uintptr_t)self);
	if (i >= 0) {
		g_mgrs[i].native_seen = true; /* yield to native locationd heading */
	}
	rw_reader_ctl_on_stop(&g_reader_ctl, rw_active_mgr_count_locked());
	os_unfair_lock_unlock(&g_loc_lock);

	fn_void_id_t orig = (fn_void_id_t)g_orig[RW_ORIG_CL_ON_EVT];
	if (orig != NULL) {
		orig(self, cmd, evt);
	}
}

struct rw_swizzle_spec {
	const char *sel;
	IMP         imp;
	uint8_t     idx;
	bool        is_cls;
};

static void
rw_try_hook_group(bool *hooked, bool *abi_ok, const char *cls_name, const char *abi_cls,
    const char *abi_sel, bool is_dm, const struct rw_swizzle_spec *specs,
    unsigned n, const char *label, const char *abi_tag)
{
	os_unfair_lock_lock(&g_loc_lock);
	if (*hooked) {
		os_unfair_lock_unlock(&g_loc_lock);
		return;
	}
	Class target = objc_getClass(cls_name);
	Class abi_c = objc_getClass(abi_cls);
	if (target == Nil || abi_c == Nil) {
		os_unfair_lock_unlock(&g_loc_lock);
		return;
	}
	Method m_abi = class_getInstanceMethod(abi_c, sel_registerName(abi_sel));
	const char *enc = (m_abi != NULL) ? method_getTypeEncoding(m_abi) : NULL;
	*abi_ok = (enc != NULL) && (is_dm ? rw_loc_verify_dm_type_encoding(enc) :
	    rw_loc_verify_heading_type_encoding(enc));

	int hooks = 0;
	for (unsigned i = 0u; i < n; i++) {
		SEL s = sel_registerName(specs[i].sel);
		Method m = specs[i].is_cls ? class_getClassMethod(target, s) : class_getInstanceMethod(target, s);
		if (m != NULL) {
			g_orig[specs[i].idx] = method_setImplementation(m, specs[i].imp);
			hooks++;
		}
	}
	if (!g_state_inited) {
		rw_compass_init(&g_compass);
		rw_loc_fusion_init(&g_fusion);
		g_state_inited = true;
	}
	*hooked = true;
	os_unfair_lock_unlock(&g_loc_lock);

	const char *pn = getprogname();
	say("[redwood26-location] %s %s armed (hooks=%d, %s=%d)\n",
	    pn ? pn : "?", label, hooks, abi_tag, *abi_ok ? 1 : 0);
}

static inline void
rw_try_hook_corelocation(void)
{
	static const struct rw_swizzle_spec kClSpecs[7] = {
		{ "headingAvailable",      (IMP)rw_cls_heading_available,  RW_ORIG_CL_CLS_AVAIL,  true  },
		{ "headingAvailable",      (IMP)rw_inst_heading_available, RW_ORIG_CL_INST_AVAIL, false },
		{ "startUpdatingHeading",  (IMP)rw_start_updating_heading, RW_ORIG_CL_START,      false },
		{ "stopUpdatingHeading",   (IMP)rw_stop_updating_heading,  RW_ORIG_CL_STOP,       false },
		{ "heading",               (IMP)rw_get_heading,            RW_ORIG_CL_GET,        false },
		{ "onClientEventHeading:", (IMP)rw_on_client_event_heading,RW_ORIG_CL_ON_EVT,     false },
		{ "dealloc",               (IMP)rw_mgr_dealloc,            RW_ORIG_CL_DEALLOC,    false },
	};
	rw_try_hook_group(&g_cl_hooked, &g_heading_abi_ok, "CLLocationManager", "CLHeading",
	    "initWithClientHeading:", false, kClSpecs, 7u,
	    "CoreLocation heading bridge", "abi88");
}

/* ---- Native-yielding CMMotionManager DeviceMotion fallback (Compass / Maps / Weather) ---- */

static void
rw_cm_start_common(id self, uint64_t ref_frame)
{
	bool start_thread = false;
	uintptr_t key = (uintptr_t)self;

	if (!g_dm_abi_ok || self == nil) {
		return;
	}
	os_unfair_lock_lock(&g_loc_lock);
	int slot = -1;
	for (unsigned i = 0u; i < RW_MAX_CM_MANAGERS; i++) {
		if (g_cm_mgrs[i].mgr_key == key) {
			slot = (int)i;
			break;
		}
		if (slot < 0 && g_cm_mgrs[i].mgr_key == 0u) {
			slot = (int)i;
		}
	}
	if (slot >= 0) {
		g_cm_mgrs[slot].mgr_key = key;
		g_cm_mgrs[slot].ref_frame = ref_frame;
		g_cm_mgrs[slot].native_seen = false;
	}
	start_thread = rw_reader_ctl_on_start(&g_reader_ctl, rw_active_mgr_count_locked());
	os_unfair_lock_unlock(&g_loc_lock);
	rw_maybe_spawn_reader_thread(start_thread);
}

static BOOL
rw_cm_is_dm_available(id self, SEL cmd)
{
	return rw_avail_common(self, cmd, RW_ORIG_CM_AVAIL, g_dm_abi_ok);
}

static uint64_t
rw_cm_avail_ref_frames(id self, SEL cmd)
{
	fn_cls_u64_t orig_fn = (fn_cls_u64_t)g_orig[RW_ORIG_CM_FRAMES];
	uint64_t orig = (orig_fn != NULL) ? orig_fn(self, cmd) : 0ULL;
	return (g_dm_abi_ok && rw_sensors_available_on_device()) ? (orig | 0xFULL) : orig;
}

static void
rw_cm_start_dm(id self, SEL cmd)
{
	fn_void_t orig = (fn_void_t)g_orig[RW_ORIG_CM_START];
	if (orig != NULL) {
		orig(self, cmd);
	}
	rw_cm_start_common(self, 4ULL);
}

static void
rw_cm_start_dm_ref(id self, SEL cmd, uint64_t ref_frame)
{
	fn_void_u64_t orig = (fn_void_u64_t)g_orig[RW_ORIG_CM_START_REF];
	if (orig != NULL) {
		orig(self, cmd, ref_frame);
	}
	rw_cm_start_common(self, ref_frame);
}

static void
rw_cm_stop_dm(id self, SEL cmd)
{
	rw_detach_and_call(self, cmd, RW_ORIG_CM_STOP, true);
}

static void
rw_cm_dealloc(id self, SEL cmd)
{
	rw_detach_and_call(self, cmd, RW_ORIG_CM_DEALLOC, true);
}

static id
rw_cm_get_device_motion(id self, SEL cmd)
{
	fn_id_t orig = (fn_id_t)g_orig[RW_ORIG_CM_DM];
	id native_dm = (orig != NULL) ? orig(self, cmd) : nil;
	uintptr_t key = (uintptr_t)self;

	if (native_dm != nil) {
		double nh = ((double (*)(id, SEL))objc_msgSend)(native_dm, sel_registerName("heading"));
		if (isfinite(nh) && nh >= 0.0) {
			os_unfair_lock_lock(&g_loc_lock);
			int idx = rw_find_cm_locked(key);
			if (idx >= 0) {
				g_cm_mgrs[idx].native_seen = true;
			}
			rw_reader_ctl_on_stop(&g_reader_ctl, rw_active_mgr_count_locked());
			os_unfair_lock_unlock(&g_loc_lock);
			return native_dm;
		}
	}
	if (!g_dm_abi_ok || self == nil) {
		return native_dm;
	}

	struct rw_cm_device_motion_arg dm_arg;
	struct rw_cm_device_motion_internal_arg dm_int;
	bool ok = false;

	os_unfair_lock_lock(&g_loc_lock);
	int idx = rw_find_cm_locked(key);
	if (idx >= 0) {
		ok = rw_compass_compute_device_motion(&g_compass,
		    g_cm_mgrs[idx].ref_frame == 8ULL, &dm_arg, &dm_int);
	}
	os_unfair_lock_unlock(&g_loc_lock);
	if (!ok) {
		return native_dm;
	}

	id obj = rw_msg0((id)objc_getClass("CMDeviceMotion"), "alloc");
	if (obj == nil) {
		return native_dm;
	}
	double ts_s = (double)clock_gettime_nsec_np(CLOCK_UPTIME_RAW) * 1e-9;
	obj = ((id (*)(id, SEL, struct rw_cm_device_motion_arg,
	    struct rw_cm_device_motion_internal_arg, double))objc_msgSend)(
	    obj, sel_registerName("initWithDeviceMotion:internal:timestamp:"), dm_arg, dm_int, ts_s);
	return (obj != nil) ? rw_msg0(obj, "autorelease") : native_dm;
}

static inline void
rw_try_hook_coremotion(void)
{
	static const struct rw_swizzle_spec kCmSpecs[7] = {
		{ "isDeviceMotionAvailable",                      (IMP)rw_cm_is_dm_available,   RW_ORIG_CM_AVAIL,     false },
		{ "availableAttitudeReferenceFrames",             (IMP)rw_cm_avail_ref_frames,  RW_ORIG_CM_FRAMES,    true  },
		{ "startDeviceMotionUpdates",                     (IMP)rw_cm_start_dm,          RW_ORIG_CM_START,     false },
		{ "startDeviceMotionUpdatesUsingReferenceFrame:", (IMP)rw_cm_start_dm_ref,      RW_ORIG_CM_START_REF, false },
		{ "stopDeviceMotionUpdates",                      (IMP)rw_cm_stop_dm,           RW_ORIG_CM_STOP,      false },
		{ "deviceMotion",                                 (IMP)rw_cm_get_device_motion, RW_ORIG_CM_DM,        false },
		{ "dealloc",                                      (IMP)rw_cm_dealloc,           RW_ORIG_CM_DEALLOC,   false },
	};
	rw_try_hook_group(&g_cm_hooked, &g_dm_abi_ok, "CMMotionManager", "CMDeviceMotion",
	    "initWithDeviceMotion:internal:timestamp:", true, kCmSpecs, 7u,
	    "CoreMotion fallback", "dm_abi");
}

static void
rw_try_hook_all(void)
{
	if (!g_cl_hooked) {
		rw_try_hook_corelocation();
	}
	if (!g_cm_hooked) {
		rw_try_hook_coremotion();
	}
}

static void
rw_location_add_image_cb(const struct mach_header *header, intptr_t slide)
{
	(void)header;
	(void)slide;
	rw_try_hook_all();
}

__attribute__((constructor)) static void
rw_location26_init(void)
{
	uint32_t role = rw_loc_process_role(getprogname());

	if (role == RW_LOC_ROLE_LOCATIOND) {
		rw_locationd_init();
	} else if (role == RW_LOC_ROLE_CLIENT_APP) {
		rw_try_hook_all();
		if (!g_cl_hooked || !g_cm_hooked) {
			_dyld_register_func_for_add_image(rw_location_add_image_cb);
		}
	}
}

#endif /* !RW_LOCATION_HOST_TEST */

#if defined(__clang__) && !defined(RW_LOCATION_HOST_TEST)
#pragma clang attribute pop
#endif
