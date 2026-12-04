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
	const char *p;
	int d_cnt = 0;
	int i_cnt = 0;

	if (enc == NULL) {
		return false;
	}
	p = strchr(enc, '{');
	if (p == NULL) {
		return false;
	}
	p = strchr(p, '=');
	if (p == NULL) {
		return false;
	}
	p++;
	while (*p != '\0' && *p != '}') {
		if (*p == '"') {
			p++;
			while (*p != '\0' && *p != '"') {
				p++;
			}
			if (*p == '"') {
				p++;
			}
			continue;
		}
		if (*p == 'd') {
			if (i_cnt > 0) {
				return false;
			}
			d_cnt++;
		} else if (*p == 'i') {
			i_cnt++;
		} else {
			return false;
		}
		p++;
	}
	return (*p == '}') && (d_cnt == 10) && (i_cnt == 2);
}

/* ---- Pure-C angle & WMM-2025 geomagnetic declination helpers ---- */

static inline double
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
#define RW_ACCEL_MIN_G                  0.35    /* reject free-fall / severe shock */
#define RW_ACCEL_MAX_G                  2.20
#define RW_COMP_HARD_IRON_SPAN_UT       15.0    /* min axis span before trusting adaptive bias */
#define RW_COMP_EMA_ALPHA               0.25    /* smooth circular vector EMA */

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
	int32_t mag_accuracy;           /* SSC accuracy 0..3 */

	/* Running adaptive hard-iron min/max estimator */
	bool    minmax_init;
	double  min_m[3];
	double  max_m[3];
	double  bias_m[3];
	bool    bias_valid;
	uint32_t mag_samples;

	/* Circular EMA smoothed heading */
	bool    heading_init;
	double  ema_sin;
	double  ema_cos;
	double  last_mag_heading;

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

static inline void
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

static inline void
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
		st->has_accel = true;
	} else {
		/* Low-pass gravity vector (alpha = 0.25) to reject hand jitter */
		st->ax_g = st->ax_g * 0.75 + ax * 0.25;
		st->ay_g = st->ay_g * 0.75 + ay * 0.25;
		st->az_g = st->az_g * 0.75 + az * 0.25;
	}
}

static inline bool
rw_compass_update_mag_mut(struct rw_compass_state *st, int32_t mx_mut, int32_t my_mut, int32_t mz_mut,
    int32_t accuracy)
{
	double m[3];
	double span_x, span_y, span_z;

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
	if (raw_norm < 1.0 || raw_norm > 300.0) {
		return false;
	}

	st->raw_mx_ut = m[0];
	st->raw_my_ut = m[1];
	st->raw_mz_ut = m[2];
	st->mag_accuracy = accuracy;
	st->has_mag = true;
	st->mag_samples++;

	/* Update running min/max ONLY when SSC reports uncalibrated/low accuracy (< 3) */
	if (accuracy < 3) {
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
	} else {
		/* SSC already delivered calibrated microteslas; clear soft bias */
		st->bias_m[0] = 0.0;
		st->bias_m[1] = 0.0;
		st->bias_m[2] = 0.0;
		st->bias_valid = false;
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
static inline bool
rw_compass_compute_heading(struct rw_compass_state *st, int32_t heading_orient,
    double cf_abs_time, struct rw_cl_client_heading *out)
{
	double mx, my, mz, b_norm;
	double gx, gy, gz, g_norm;
	double ex, ey, ez, e_norm;
	double nx, ny, nz;
	double rx, ry, rz;
	double east_comp, north_comp, raw_deg, rad, smooth_deg;
	double incl_deg, acc_deg;
	int32_t cal;

	if (st == NULL || out == NULL || !st->has_mag) {
		return false;
	}
	mx = st->raw_mx_ut - (st->bias_valid ? st->bias_m[0] : 0.0);
	my = st->raw_my_ut - (st->bias_valid ? st->bias_m[1] : 0.0);
	mz = st->raw_mz_ut - (st->bias_valid ? st->bias_m[2] : 0.0);
	b_norm = sqrt(mx * mx + my * my + mz * mz);
	if (!isfinite(b_norm) || b_norm < RW_MAG_FIELD_MIN_UT || b_norm > RW_MAG_FIELD_MAX_UT) {
		return false;
	}

	gx = st->ax_g;
	gy = st->ay_g;
	gz = st->az_g;
	g_norm = sqrt(gx * gx + gy * gy + gz * gz);
	if (!isfinite(g_norm) || g_norm < 1e-3) {
		gx = 0.0;
		gy = 0.0;
		gz = 1.0;
		g_norm = 1.0;
	}
	gx /= g_norm;
	gy /= g_norm;
	gz /= g_norm;

	/* E = normalize(B x g) */
	ex = my * gz - mz * gy;
	ey = mz * gx - mx * gz;
	ez = mx * gy - my * gx;
	e_norm = sqrt(ex * ex + ey * ey + ez * ez);
	if (!isfinite(e_norm) || e_norm < 1e-3) {
		return false;
	}
	ex /= e_norm;
	ey /= e_norm;
	ez /= e_norm;

	/* N = g x E (already unit length since g ⟂ E and both unit) */
	nx = gy * ez - gz * ey;
	ny = gz * ex - gx * ez;
	nz = gx * ey - gy * ex;

	/* Choose reference pointing axis in device frame based on CLDeviceOrientation & vertical tilt */
	switch (heading_orient) {
	case RW_CL_ORIENT_UPSIDE_DOWN:
		rx = 0.0; ry = -1.0; rz = 0.0;
		break;
	case RW_CL_ORIENT_LANDSCAPE_LEFT:
		rx = 1.0; ry = 0.0; rz = 0.0;
		break;
	case RW_CL_ORIENT_LANDSCAPE_RIGHT:
		rx = -1.0; ry = 0.0; rz = 0.0;
		break;
	case RW_CL_ORIENT_PORTRAIT:
	case RW_CL_ORIENT_UNKNOWN:
	default:
		/* Upright handheld (|gz| < 0.45): point along back camera (-Z) so screen faces user smoothly */
		if (fabs(gz) < 0.45 && gy > 0.55) {
			rx = 0.0; ry = 0.0; rz = -1.0;
		} else {
			rx = 0.0; ry = 1.0; rz = 0.0;
		}
		break;
	}

	east_comp  = rx * ex + ry * ey + rz * ez;
	north_comp = rx * nx + ry * ny + rz * nz;
	raw_deg = rw_wrap_deg360(atan2(east_comp, north_comp) * (180.0 / M_PI));

	/* Circular (sin, cos) vector EMA smoothing -- zero wraparound discontinuity across 359 <-> 0 deg */
	rad = raw_deg * (M_PI / 180.0);
	if (!st->heading_init) {
		st->ema_sin = sin(rad);
		st->ema_cos = cos(rad);
		st->heading_init = true;
	} else {
		st->ema_sin = st->ema_sin * (1.0 - RW_COMP_EMA_ALPHA) + sin(rad) * RW_COMP_EMA_ALPHA;
		st->ema_cos = st->ema_cos * (1.0 - RW_COMP_EMA_ALPHA) + cos(rad) * RW_COMP_EMA_ALPHA;
		double norm_sc = sqrt(st->ema_sin * st->ema_sin + st->ema_cos * st->ema_cos);
		if (norm_sc > 1e-4) {
			st->ema_sin /= norm_sc;
			st->ema_cos /= norm_sc;
		}
	}
	smooth_deg = rw_wrap_deg360(atan2(st->ema_sin, st->ema_cos) * (180.0 / M_PI));
	st->last_mag_heading = smooth_deg;

	/* Inclination (dip angle): positive downward in Northern hemisphere */
	double b_up = mx * gx + my * gy + mz * gz;
	double b_horiz = sqrt(fmax(0.0, b_norm * b_norm - b_up * b_up));
	incl_deg = atan2(-b_up, b_horiz) * (180.0 / M_PI);

	if (st->mag_accuracy >= 3) {
		acc_deg = 8.0;
		cal = 3;
	} else if (st->mag_accuracy == 2 || st->bias_valid) {
		acc_deg = 12.0;
		cal = 2;
	} else if (st->mag_accuracy == 1) {
		acc_deg = 20.0;
		cal = 1;
	} else {
		acc_deg = 25.0;
		cal = 1;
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
	return true;
}

/*
 * Parse optional `mag_ut=(mx,my,mz,a=N)` and `accel_mg=(ax,ay,az,a=N)` tokens from
 * `hw.nx789j_sensor_stats` as a zero-overhead fallback if /dev/redwood-sensors does not emit EVT_MAG.
 */
static inline bool
rw_parse_sensor_stats_mag(const char *stats, int32_t *mx_mut, int32_t *my_mut,
    int32_t *mz_mut, int32_t *acc_out)
{
	const char *p;
	int mx = 0, my = 0, mz = 0, acc = 0;

	if (stats == NULL) {
		return false;
	}
	p = strstr(stats, "mag_mut=(");
	if (p != NULL && sscanf(p, "mag_mut=(%d,%d,%d,a=%d)", &mx, &my, &mz, &acc) == 4) {
		if (mx_mut) *mx_mut = mx;
		if (my_mut) *my_mut = my;
		if (mz_mut) *mz_mut = mz;
		if (acc_out) *acc_out = acc;
		return true;
	}
	p = strstr(stats, "mag_ut=(");
	if (p != NULL) {
		double dx = 0.0, dy = 0.0, dz = 0.0;
		if (sscanf(p, "mag_ut=(%lf,%lf,%lf,a=%d)", &dx, &dy, &dz, &acc) == 4) {
			if (mx_mut) *mx_mut = (int32_t)llround(dx * 1000.0);
			if (my_mut) *my_mut = (int32_t)llround(dy * 1000.0);
			if (mz_mut) *mz_mut = (int32_t)llround(dz * 1000.0);
			if (acc_out) *acc_out = acc;
			return true;
		}
	}
	return false;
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

static inline double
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

static inline bool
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

	/* Single-sample spike/teleport guard with 3-frame consistent relocation acceptance */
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

	st->outlier_streak = 0u;
	st->gnss.source = RW_LOC_SRC_GNSS;
	st->gnss.lat_deg = lat;
	st->gnss.lon_deg = lon;
	st->gnss.alt_m = ((ev->valid_mask & RW_LOC_GPS_VALID_ALT_MSL) != 0u) ?
	    ((double)ev->alt_msl_mm * 1e-3) : 0.0;
	st->gnss.hor_acc_m = hacc;
	st->gnss.vert_acc_m = ((ev->valid_mask & RW_LOC_GPS_VALID_VERT_UNC) != 0u &&
	    ev->vert_unc_mm > 0) ? ((double)ev->vert_unc_mm * 1e-3) : -1.0;
	st->gnss.speed_m_s = ((ev->valid_mask & RW_LOC_GPS_VALID_SPEED) != 0u &&
	    ev->speed_mm_s >= 0) ? ((double)ev->speed_mm_s * 1e-3) : -1.0;
	st->gnss.course_deg = ((ev->valid_mask & RW_LOC_GPS_VALID_HEADING) != 0u &&
	    ev->heading_mdeg >= 0 && ev->heading_mdeg <= 360000) ?
	    ((double)ev->heading_mdeg * 1e-3) : -1.0;
	st->gnss.utc_ms = ev->utc_ms;
	st->gnss.mono_ms = now_mono_ms;
	st->gnss.sv_tracking = ev->sv_tracking;
	st->gnss.l5_tracked = 0u;
	st->gnss.constellation_count = 0u;
	st->gnss.dual_freq_lock = false;
	st->gnss.baro_fused = false;
	st->gnss.dead_reckoning = false;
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
	st->wifi.vert_acc_m = -1.0;
	st->wifi.speed_m_s = -1.0;
	st->wifi.course_deg = -1.0;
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

/* ========================================================================== *
 * Darwin / iOS 26 Runtime Integration (arm64e dylib only; skipped in tests)  *
 * ========================================================================== */

#ifndef RW_LOCATION_HOST_TEST

#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <os/lock.h>
#include <pthread.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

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
	char tmp[256];
	size_t len;

	if (path == NULL) {
		return;
	}
	len = strlen(path);
	if (len == 0u || len >= sizeof(tmp)) {
		return;
	}
	memcpy(tmp, path, len + 1u);
	for (char *p = tmp + 1; *p != '\0'; p++) {
		if (*p == '/') {
			*p = '\0';
			(void)mkdir(tmp, mode);
			*p = '/';
		}
	}
	(void)mkdir(tmp, mode);
}

/* ---- Role 1: locationd startup hygiene (zero background threads, fast ExitTimeOut=3) ---- */

static void
rw_locationd_init(void)
{
	CFPropertyListRef cur;
	bool seeded = false;
	int enabled_state = -1;
	int wifi_loc_sup = -1;
	int wifi_svc_sup = -1;
	void *pool = objc_autoreleasePoolPush();

	rw_mkdir_p("/private/var/root/Library/Caches/locationd", 0755);
	rw_mkdir_p("/private/var/db/locationd", 0755);
	rw_mkdir_p("/private/var/mobile/Library/locationd", 0755);

	/*
	 * 23G90 locationd 0x100512d1c -> 0x100512e40 reads:
	 *   CFPreferencesCopyValue(CFSTR("LocationServicesEnabledIn8.0"),
	 *                          CFSTR("com.apple.locationd"), CFSTR("mobile"), kCFPreferencesCurrentHost)
	 * Only seed true if completely absent (NULL) on a fresh boot; NEVER override explicit user false!
	 */
	cur = CFPreferencesCopyValue(CFSTR("LocationServicesEnabledIn8.0"),
	    CFSTR("com.apple.locationd"), CFSTR("mobile"), kCFPreferencesCurrentHost);
	if (cur == NULL) {
		CFPreferencesSetValue(CFSTR("LocationServicesEnabledIn8.0"),
		    kCFBooleanTrue, CFSTR("com.apple.locationd"), CFSTR("mobile"), kCFPreferencesCurrentHost);
		(void)CFPreferencesSynchronize(CFSTR("com.apple.locationd"),
		    CFSTR("mobile"), kCFPreferencesCurrentHost);
		seeded = true;
		enabled_state = 1;
	} else {
		if (CFGetTypeID(cur) == CFBooleanGetTypeID()) {
			enabled_state = CFBooleanGetValue((CFBooleanRef)cur) ? 1 : 0;
		}
		CFRelease(cur);
	}

	Class wlp = objc_getClass("CLWifiLocationProviderAdapter");
	Class wsv = objc_getClass("CLWifiServiceAdapter");
	SEL s_sup = sel_registerName("isSupported");
	if (wlp != Nil && rw_responds((id)wlp, s_sup)) {
		wifi_loc_sup = ((BOOL (*)(Class, SEL))objc_msgSend)(wlp, s_sup) ? 1 : 0;
	}
	if (wsv != Nil && rw_responds((id)wsv, s_sup)) {
		wifi_svc_sup = ((BOOL (*)(Class, SEL))objc_msgSend)(wsv, s_sup) ? 1 : 0;
	}

	say("[redwood26-location] locationd ready (pid=%d, loc_en=%d%s, wifi_loc=%d, wifi_svc=%d)\n",
	    (int)getpid(), enabled_state, seeded ? ":seeded" : "", wifi_loc_sup, wifi_svc_sup);
	objc_autoreleasePoolPop(pool);
}

/* ---- Role 2: Compass / Maps / Weather tilt-compensated ak0991x CLHeading bridge ---- */

#define RW_MAX_HEADING_MANAGERS 16u

struct rw_mgr_slot {
	uintptr_t mgr_key;                    /* identity tag matching (uintptr_t)mgr */
	id        weak_mgr;                   /* ObjC weak ref via objc_storeWeak / objc_loadWeakRetained */
	id        last_heading;               /* retained CLHeading* (always released OUTSIDE g_loc_lock!) */
	struct rw_heading_filter_state flt;   /* independent per-manager headingFilter state */
	bool      native_seen;                /* set true if locationd itself delivers native heading */
};

static os_unfair_lock g_loc_lock = OS_UNFAIR_LOCK_INIT;
static bool g_cl_hooked = false;
static bool g_heading_abi_ok = false;
static struct rw_reader_ctl g_reader_ctl;
static struct rw_mgr_slot g_mgrs[RW_MAX_HEADING_MANAGERS];
static struct rw_compass_state g_compass;
static struct rw_loc_fusion_state g_fusion;

typedef BOOL (*fn_cls_bool_t)(id, SEL);
typedef void (*fn_void_t)(id, SEL);
typedef void (*fn_void_id_t)(id, SEL, id);
typedef id   (*fn_id_t)(id, SEL);

static fn_cls_bool_t g_orig_cls_heading_avail = NULL;
static fn_cls_bool_t g_orig_inst_heading_avail = NULL;
static fn_void_t     g_orig_start_heading = NULL;
static fn_void_t     g_orig_stop_heading = NULL;
static fn_id_t       g_orig_get_heading = NULL;
static fn_void_id_t  g_orig_on_client_heading = NULL;
static fn_void_t     g_orig_dealloc = NULL;

static bool
rw_sensors_available_on_device(void)
{
	struct stat st;
	char buf[256];
	size_t len = sizeof(buf) - 1u;

	if (stat(RW_LOC_SENSORS_DEV_PATH, &st) == 0) {
		return true;
	}
	if (sysctlbyname("hw.nx789j_sensor_stats", buf, &len, NULL, 0) == 0 && len > 0u) {
		buf[len] = '\0';
		if (strstr(buf, "mag:") != NULL && strstr(buf, "mag:none") == NULL) {
			return true;
		}
	}
	return false;
}

static unsigned
rw_active_mgr_count_locked(void)
{
	unsigned n = 0u;
	for (unsigned i = 0u; i < RW_MAX_HEADING_MANAGERS; i++) {
		if (g_mgrs[i].mgr_key != 0u) {
			n++;
		}
	}
	return n;
}

/* Clears slot under g_loc_lock and returns any retained last_heading for release OUTSIDE lock. */
static id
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

static id
rw_remove_mgr_locked(id mgr)
{
	uintptr_t key = (uintptr_t)mgr;
	for (unsigned i = 0u; i < RW_MAX_HEADING_MANAGERS; i++) {
		if (g_mgrs[i].mgr_key == key && key != 0u) {
			return rw_clear_slot_locked(i);
		}
	}
	return nil;
}

static id
rw_make_cl_heading(const struct rw_cl_client_heading *ch)
{
	Class cls;
	SEL s_alloc, s_init;
	id obj;

	if (!g_heading_abi_ok || ch == NULL) {
		return nil;
	}
	cls = objc_getClass("CLHeading");
	if (cls == Nil) {
		return nil;
	}
	s_alloc = sel_registerName("alloc");
	s_init = sel_registerName("initWithClientHeading:");
	obj = ((id (*)(Class, SEL))objc_msgSend)(cls, s_alloc);
	if (obj == nil) {
		return nil;
	}
	return ((id (*)(id, SEL, struct rw_cl_client_heading))objc_msgSend)(obj, s_init, *ch);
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

static void
rw_dispatch_heading_main_cb(void *raw_ctx)
{
	struct rw_heading_dispatch_ctx *ctx = (struct rw_heading_dispatch_ctx *)raw_ctx;
	void *pool;
	SEL s_del, s_cb, s_loc, s_coord, s_hacc, s_hfilt, s_ret, s_rel;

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
	s_ret = sel_registerName("retain");
	s_rel = sel_registerName("release");

	for (unsigned i = 0u; i < ctx->count; i++) {
		id mgr = ctx->mgrs[i]; /* strongly retained until loop iteration end */
		uintptr_t key = (uintptr_t)mgr;
		bool still_active = false;

		if (mgr == nil) {
			continue;
		}
		os_unfair_lock_lock(&g_loc_lock);
		for (unsigned j = 0u; j < RW_MAX_HEADING_MANAGERS; j++) {
			if (g_mgrs[j].mgr_key == key && !g_mgrs[j].native_seen) {
				still_active = true;
				break;
			}
		}
		os_unfair_lock_unlock(&g_loc_lock);
		if (!still_active) {
			((void (*)(id, SEL))objc_msgSend)(mgr, s_rel);
			continue;
		}

		/* Opportunistically sample live Wi-Fi WPS location for hybrid fusion & WMM-2025 trueHeading */
		if (rw_responds(mgr, s_loc)) {
			id loc = ((id (*)(id, SEL))objc_msgSend)(mgr, s_loc);
			if (loc != nil && rw_responds(loc, s_coord) && rw_responds(loc, s_hacc)) {
				double hacc = ((double (*)(id, SEL))objc_msgSend)(loc, s_hacc);
				if (hacc >= 0.0 && hacc < 50000.0) {
					rw_cl_coord2d_t c = ((rw_cl_coord2d_t (*)(id, SEL))objc_msgSend)(loc, s_coord);
					uint64_t now_ms = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000000ULL;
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

		id heading = rw_make_cl_heading(&ctx->ch);
		if (heading == nil) {
			((void (*)(id, SEL))objc_msgSend)(mgr, s_rel);
			continue;
		}

		bool should_deliver = false;
		id old_h = nil;
		id new_h_ret = ((id (*)(id, SEL))objc_msgSend)(heading, s_ret);

		os_unfair_lock_lock(&g_loc_lock);
		for (unsigned j = 0u; j < RW_MAX_HEADING_MANAGERS; j++) {
			if (g_mgrs[j].mgr_key == key && !g_mgrs[j].native_seen) {
				should_deliver = rw_heading_filter_should_deliver(
				    &g_mgrs[j].flt, ctx->ch.magneticHeading, filter_deg);
				old_h = g_mgrs[j].last_heading;
				g_mgrs[j].last_heading = new_h_ret;
				new_h_ret = nil; /* ownership transferred into slot */
				break;
			}
		}
		os_unfair_lock_unlock(&g_loc_lock);

		/* Always release ObjC objects strictly OUTSIDE os_unfair_lock */
		if (old_h != nil) {
			((void (*)(id, SEL))objc_msgSend)(old_h, s_rel);
		}
		if (new_h_ret != nil) {
			((void (*)(id, SEL))objc_msgSend)(new_h_ret, s_rel);
		}

		if (should_deliver && rw_responds(mgr, s_del)) {
			id del = ((id (*)(id, SEL))objc_msgSend)(mgr, s_del);
			if (del != nil && rw_responds(del, s_cb)) {
				((void (*)(id, SEL, id, id))objc_msgSend)(del, s_cb, mgr, heading);
			}
		}
		((void (*)(id, SEL))objc_msgSend)(heading, s_rel);
		((void (*)(id, SEL))objc_msgSend)(mgr, s_rel);
	}
	objc_autoreleasePoolPop(pool);
	free(ctx);
}

static void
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

	if (reaped_cnt > 0u) {
		SEL s_rel = sel_registerName("release");
		for (unsigned i = 0u; i < reaped_cnt; i++) {
			((void (*)(id, SEL))objc_msgSend)(reaped_headings[i], s_rel);
		}
	}
	if (ctx->count == 0u) {
		free(ctx);
		return;
	}
	dispatch_async_f(dispatch_get_main_queue(), ctx, rw_dispatch_heading_main_cb);
}

static uint64_t
rw_mono_uptime_ms(void)
{
	return clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000000ULL;
}

static void *
rw_compass_reader_thread(void *arg)
{
	int fd = -1;
	int gps_fd = -1;
	int32_t last_orient = RW_CL_ORIENT_PORTRAIT;
	bool has_last_emit = false;
	uint64_t last_emit_mono_ms = 0u;
	bool dev_mag_seen = false;
	char stats_buf[1280];

	(void)arg;
	pthread_setname_np("redwood compass");

	fd = open(RW_LOC_SENSORS_DEV_PATH, O_RDONLY | O_NONBLOCK);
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
				ssize_t gnr = read(gps_fd, &gev, sizeof(gev));
				if (gnr != (ssize_t)sizeof(gev)) {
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
		if (fd >= 0) {
			struct rw_loc_sensor_event ev;
			for (int burst = 0; burst < 32; burst++) {
				ssize_t nr = read(fd, &ev, sizeof(ev));
				if (nr != (ssize_t)sizeof(ev)) {
					break;
				}
				os_unfair_lock_lock(&g_loc_lock);
				if (ev.type == RW_LOC_SENSOR_EVT_ACCEL) {
					rw_compass_update_accel_mg(&g_compass, ev.v0, ev.v1, ev.v2);
#if RW_LOC_HAS_EMBEDDED_EKF
					if (g_fusion.ekf_enabled) {
						(void)rw_loc_fusion_ingest_imu(&g_fusion,
						    (double)ev.v0 * (RW_EKF_GRAVITY_MPS2 / 1000.0),
						    (double)ev.v1 * (RW_EKF_GRAVITY_MPS2 / 1000.0),
						    (double)ev.v2 * (RW_EKF_GRAVITY_MPS2 / 1000.0),
						    false, 0.0, 0.0, 0.0, rw_mono_uptime_ms());
					}
#endif
				} else if (ev.type == RW_LOC_SENSOR_EVT_ORIENTATION) {
					uint32_t o = ev.flags & 0xFFu;
					if (o >= 1u && o <= 4u) {
						last_orient = (int32_t)o;
					}
					rw_compass_update_accel_mg(&g_compass, ev.v0, ev.v1, ev.v2);
				} else if (ev.type == RW_LOC_SENSOR_EVT_MAG) {
					dev_mag_seen = true;
					if (rw_compass_update_mag_mut(&g_compass, ev.v0, ev.v1, ev.v2,
					    (int32_t)(ev.flags & 0xFFu))) {
						updated_mag = true;
					}
#if RW_LOC_HAS_EMBEDDED_EKF
				} else if (ev.type == RW_EKF_SENSOR_EVT_BARO) {
					(void)rw_loc_fusion_ingest_baro(&g_fusion, (double)ev.v0,
					    rw_mono_uptime_ms());
#endif
				}
				os_unfair_lock_unlock(&g_loc_lock);
			}
		}

		/* Sysctl telemetry fallback if /dev/redwood-sensors is not streaming EVT_MAG */
		if (!dev_mag_seen) {
			size_t slen = sizeof(stats_buf) - 1u;
			if (sysctlbyname("hw.nx789j_sensor_stats", stats_buf, &slen, NULL, 0) == 0 && slen > 0u) {
				int32_t ax = 0, ay = 0, az = 0, mx = 0, my = 0, mz = 0, macc = 0;
				stats_buf[slen] = '\0';
				os_unfair_lock_lock(&g_loc_lock);
				if (rw_parse_sensor_stats_accel(stats_buf, &ax, &ay, &az)) {
					rw_compass_update_accel_mg(&g_compass, ax, ay, az);
				}
				if (rw_parse_sensor_stats_mag(stats_buf, &mx, &my, &mz, &macc)) {
					if (rw_compass_update_mag_mut(&g_compass, mx, my, mz, macc)) {
						updated_mag = true;
					}
				}
				os_unfair_lock_unlock(&g_loc_lock);
			}
		}

		if (updated_mag) {
			uint64_t now_mono_ms = rw_mono_uptime_ms();
			if (rw_rate_limit_allow(&has_last_emit, &last_emit_mono_ms, now_mono_ms, 100ULL)) {
				CFAbsoluteTime now_cf = CFAbsoluteTimeGetCurrent();
				struct rw_cl_client_heading ch;
				bool ok;
				os_unfair_lock_lock(&g_loc_lock);
				ok = rw_compass_compute_heading(&g_compass, last_orient, (double)now_cf, &ch);
				os_unfair_lock_unlock(&g_loc_lock);
				if (ok) {
					rw_dispatch_heading_on_main(ch);
				}
			}
		}

		usleep(100000u); /* 10 Hz max cadence while active; exits atomically when active_cnt==0 */
	}

	if (fd >= 0) {
		close(fd);
	}
	if (gps_fd >= 0) {
		close(gps_fd);
	}
	return NULL;
}

static BOOL
rw_cls_heading_available(id self, SEL cmd)
{
	if (g_orig_cls_heading_avail != NULL && g_orig_cls_heading_avail(self, cmd)) {
		return YES;
	}
	return (g_heading_abi_ok && rw_sensors_available_on_device()) ? YES : NO;
}

static BOOL
rw_inst_heading_available(id self, SEL cmd)
{
	if (g_orig_inst_heading_avail != NULL && g_orig_inst_heading_avail(self, cmd)) {
		return YES;
	}
	return (g_heading_abi_ok && rw_sensors_available_on_device()) ? YES : NO;
}

static void
rw_start_updating_heading(id self, SEL cmd)
{
	bool start_thread = false;
	uintptr_t key = (uintptr_t)self;

	if (g_orig_start_heading != NULL) {
		g_orig_start_heading(self, cmd);
	}
	if (!g_heading_abi_ok || self == nil) {
		return;
	}

	os_unfair_lock_lock(&g_loc_lock);
	bool found = false;
	for (unsigned i = 0u; i < RW_MAX_HEADING_MANAGERS; i++) {
		if (g_mgrs[i].mgr_key == key) {
			found = true;
			break;
		}
	}
	if (!found) {
		for (unsigned i = 0u; i < RW_MAX_HEADING_MANAGERS; i++) {
			if (g_mgrs[i].mgr_key == 0u) {
				g_mgrs[i].mgr_key = key;
				(void)objc_storeWeak(&g_mgrs[i].weak_mgr, self);
				g_mgrs[i].last_heading = nil;
				memset(&g_mgrs[i].flt, 0, sizeof(g_mgrs[i].flt));
				g_mgrs[i].native_seen = false;
				break;
			}
		}
	}
	start_thread = rw_reader_ctl_on_start(&g_reader_ctl, rw_active_mgr_count_locked());
	os_unfair_lock_unlock(&g_loc_lock);

	if (start_thread) {
		pthread_t th;
		if (pthread_create(&th, NULL, rw_compass_reader_thread, NULL) == 0) {
			pthread_detach(th);
		} else {
			os_unfair_lock_lock(&g_loc_lock);
			g_reader_ctl.running = false;
			os_unfair_lock_unlock(&g_loc_lock);
		}
	}
}

static void
rw_stop_updating_heading(id self, SEL cmd)
{
	id old_h;

	os_unfair_lock_lock(&g_loc_lock);
	old_h = rw_remove_mgr_locked(self);
	rw_reader_ctl_on_stop(&g_reader_ctl, rw_active_mgr_count_locked());
	os_unfair_lock_unlock(&g_loc_lock);

	if (old_h != nil) {
		((void (*)(id, SEL))objc_msgSend)(old_h, sel_registerName("release"));
	}
	if (g_orig_stop_heading != NULL) {
		g_orig_stop_heading(self, cmd);
	}
}

static void
rw_mgr_dealloc(id self, SEL cmd)
{
	id old_h;

	os_unfair_lock_lock(&g_loc_lock);
	old_h = rw_remove_mgr_locked(self);
	rw_reader_ctl_on_stop(&g_reader_ctl, rw_active_mgr_count_locked());
	os_unfair_lock_unlock(&g_loc_lock);

	if (old_h != nil) {
		((void (*)(id, SEL))objc_msgSend)(old_h, sel_registerName("release"));
	}
	if (g_orig_dealloc != NULL) {
		g_orig_dealloc(self, cmd);
	}
}

static id
rw_get_heading(id self, SEL cmd)
{
	id native_h = (g_orig_get_heading != NULL) ? g_orig_get_heading(self, cmd) : nil;
	if (native_h != nil) {
		return native_h;
	}
	id cached = nil;
	uintptr_t key = (uintptr_t)self;
	os_unfair_lock_lock(&g_loc_lock);
	for (unsigned i = 0u; i < RW_MAX_HEADING_MANAGERS; i++) {
		if (g_mgrs[i].mgr_key == key && key != 0u && g_mgrs[i].last_heading != nil) {
			cached = ((id (*)(id, SEL))objc_msgSend)(g_mgrs[i].last_heading, sel_registerName("retain"));
			break;
		}
	}
	os_unfair_lock_unlock(&g_loc_lock);
	if (cached != nil) {
		return ((id (*)(id, SEL))objc_msgSend)(cached, sel_registerName("autorelease"));
	}
	return nil;
}

static void
rw_on_client_event_heading(id self, SEL cmd, id evt)
{
	uintptr_t key = (uintptr_t)self;
	os_unfair_lock_lock(&g_loc_lock);
	for (unsigned i = 0u; i < RW_MAX_HEADING_MANAGERS; i++) {
		if (g_mgrs[i].mgr_key == key && key != 0u) {
			g_mgrs[i].native_seen = true; /* yield to native locationd heading */
			break;
		}
	}
	os_unfair_lock_unlock(&g_loc_lock);

	if (g_orig_on_client_heading != NULL) {
		g_orig_on_client_heading(self, cmd, evt);
	}
}

static void
rw_try_hook_corelocation(void)
{
	os_unfair_lock_lock(&g_loc_lock);
	if (g_cl_hooked) {
		os_unfair_lock_unlock(&g_loc_lock);
		return;
	}
	Class clm = objc_getClass("CLLocationManager");
	Class clh = objc_getClass("CLHeading");
	if (clm == Nil || clh == Nil) {
		os_unfair_lock_unlock(&g_loc_lock);
		return;
	}

	Method m_init_h = class_getInstanceMethod(clh, sel_registerName("initWithClientHeading:"));
	g_heading_abi_ok = (m_init_h != NULL) &&
	    rw_loc_verify_heading_type_encoding(method_getTypeEncoding(m_init_h));

	int hooks = 0;
	Method m;
	if ((m = class_getClassMethod(clm, sel_registerName("headingAvailable"))) != NULL) {
		g_orig_cls_heading_avail = (fn_cls_bool_t)method_setImplementation(m, (IMP)rw_cls_heading_available);
		hooks++;
	}
	if ((m = class_getInstanceMethod(clm, sel_registerName("headingAvailable"))) != NULL) {
		g_orig_inst_heading_avail = (fn_cls_bool_t)method_setImplementation(m, (IMP)rw_inst_heading_available);
		hooks++;
	}
	if ((m = class_getInstanceMethod(clm, sel_registerName("startUpdatingHeading"))) != NULL) {
		g_orig_start_heading = (fn_void_t)method_setImplementation(m, (IMP)rw_start_updating_heading);
		hooks++;
	}
	if ((m = class_getInstanceMethod(clm, sel_registerName("stopUpdatingHeading"))) != NULL) {
		g_orig_stop_heading = (fn_void_t)method_setImplementation(m, (IMP)rw_stop_updating_heading);
		hooks++;
	}
	if ((m = class_getInstanceMethod(clm, sel_registerName("heading"))) != NULL) {
		g_orig_get_heading = (fn_id_t)method_setImplementation(m, (IMP)rw_get_heading);
		hooks++;
	}
	if ((m = class_getInstanceMethod(clm, sel_registerName("onClientEventHeading:"))) != NULL) {
		g_orig_on_client_heading = (fn_void_id_t)method_setImplementation(m, (IMP)rw_on_client_event_heading);
		hooks++;
	}
	if ((m = class_getInstanceMethod(clm, sel_registerName("dealloc"))) != NULL) {
		g_orig_dealloc = (fn_void_t)method_setImplementation(m, (IMP)rw_mgr_dealloc);
		hooks++;
	}

	rw_compass_init(&g_compass);
	rw_loc_fusion_init(&g_fusion);
	g_cl_hooked = true;
	os_unfair_lock_unlock(&g_loc_lock);

	say("[redwood26-location] %s CoreLocation heading bridge armed (hooks=%d, abi88=%d)\n",
	    getprogname() ? getprogname() : "?", hooks, g_heading_abi_ok ? 1 : 0);
}

static void
rw_location_add_image_cb(const struct mach_header *header, intptr_t slide)
{
	(void)header;
	(void)slide;
	if (!g_cl_hooked) {
		rw_try_hook_corelocation();
	}
}

__attribute__((constructor)) static void
rw_location26_init(void)
{
	uint32_t role = rw_loc_process_role(getprogname());

	if (role == RW_LOC_ROLE_LOCATIOND) {
		rw_locationd_init();
	} else if (role == RW_LOC_ROLE_CLIENT_APP) {
		rw_try_hook_corelocation();
		if (!g_cl_hooked) {
			_dyld_register_func_for_add_image(rw_location_add_image_cb);
		}
	}
}

#endif /* !RW_LOCATION_HOST_TEST */
