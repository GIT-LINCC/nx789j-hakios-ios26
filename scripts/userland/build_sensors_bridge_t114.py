#!/usr/bin/env python3
"""Build & ad-hoc sign libredwood26_sensors.dylib (backboardd + SpringBoard companion dylib for NX789J iOS 26 / 23G90).

Loaded ONLY into backboardd and SpringBoard via XNU's multi-group kern.exec_inject
(/etc/inject.conf '; /redwood/lib/libredwood26_sensors.dylib backboardd SpringBoard').
Leaves libredwood26.dylib (t96), libredwood26_t112.dylib (SpringBoard slider/shutdown),
and libredwood26_settings.dylib (Preferences) 100% untouched.

Two strictly scoped, instruction-verified 23G90__iPhone18,1 halves:
  A. backboardd half (verified against /usr/libexec/backboardd):
     1. Primary orientation delivery (0x1000a7320 -> 0x10009c77c -> 0x10009b704):
          [[BKHIDSystemInterface sharedInstance] hidSystem:sys receivedUpdatedDeviceOrientation:orient]
        which atomically updates BKOrientationManager, posts Darwin notifications
        ("com.apple.backboardd.rawOrientation", "com.apple.backboardd.orientation",
         "com.apple.backboardd.unambiguousOrientation"), automatically respects Control Center
        Portrait Orientation Lock, and notifies all BKOrientationManagerObservers.
     2. Best-effort built-in virtual HID motion service (PrimaryUsagePage=0xFF00, PrimaryUsage=0x0003,
        Built-In=true) via dlsym("IOHIDVirtualServiceClientCreateWithCallbacks"), matching
        BKOrientationManager's BKIOHIDServiceMatcher (0x10009aca8) and enabling optional raw
        accelerometer dispatch as well as HID fallback delivery.
  B. SpringBoard half (verified against 23G90__iPhone18,1 SpringBoard.framework + BackBoardServices):
     Fixes the exact boot-order bug in -[SBTraitsEmbeddedDisplayPipelineManager setupDefaultPipelineForArbiter:]
     (0x2246b4664): Apple calls _updateOrientationEventsEnabledState (0x2246b4a74) BEFORE initializing
     _backlightIsOn from [[SBBacklightController sharedInstanceIfExists] screenIsOn] (0x2246b4b98..0x2246b4bc4),
     leaving BKSAccelerometer.orientationEventsEnabled == NO (and never registering as SBBacklightController
     observer if SBBacklightController was nil at setup time). Without orientationEventsEnabled == YES,
     BKSAccelerometer never calls notify_register_dispatch("com.apple.backboardd.rawOrientation", ...)
     (0x18694e540), so SBTraitsEmbeddedDisplayPipelineManager never receives device orientation updates
     to rotate foreground apps (Safari, etc.). Uses 100% dynamic ObjC runtime (zero hardcoded offsets,
     zero private framework hard links) and strictly honors Control Center Portrait Lock & screen-off.
"""
import argparse
import hashlib
import os
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

BASE = Path("/root/hakios-nx789j")
IOS_SDK = BASE / "sdk/iPhoneOS.sdk"
DEFAULT_OUT_DYLIB = BASE / "tmp_test/libredwood26_sensors.dylib"
# Aligned with 5-service built-in virtual HID bridge (Accel/Gyro/Compass/6-DoF SPU Fusion/Proximity)
# plus Wave-77 bright-screen SPU stationary coalescing & exact rate decimation.
MAX_ZLIB_BYTES = 14336
TARGET_ZLIB_BYTES = 12288

BUILD_ENV = os.environ.copy()
BUILD_ENV["PATH"] = (
    "/root/hakios-nx789j/host-bin:"
    "/opt/unixnu-linux/CommandLineTools/usr/bin:"
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

SENSORS_BRIDGE_T114_C = r'''/*
 * libredwood26_sensors.dylib -- backboardd-only SSC orientation/motion bridge for NX789J iOS 26 (23G90).
 *
 * Reads struct redwood_sensor_event records from /dev/redwood-sensors in a dedicated background
 * pthread and delivers native device orientation updates into 23G90 backboardd's BKOrientationManager
 * via [BKHIDSystemInterface sharedInstance] -hidSystem:receivedUpdatedDeviceOrientation:.
 * Zero hardcoded slide offsets, zero hard links to private IOKit SPIs, strictly backboardd-scoped.
 */
#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define RW_SENSORS_DEVICE_PATH          "/dev/redwood-sensors"
#define RW_SENSOR_EVT_ORIENTATION       1u
#define RW_SENSOR_EVT_ACCEL             2u
#define RW_SENSOR_EVT_ALS               3u
#define RW_SENSOR_EVT_PROX              4u
#define RW_SENSOR_FLAG_TEST             (1u << 16)

/* Matches bsd/dev/redwood_sensors.h struct redwood_sensor_event verbatim (32 B ABI). */
struct rw_sensor_dev_event {
	uint64_t timestamp_abs;
	uint32_t type;
	uint32_t flags;
	int32_t  v0;
	int32_t  v1;
	int32_t  v2;
};

_Static_assert(sizeof(struct rw_sensor_dev_event) == 32u, "redwood_sensor_event ABI must be 32 B");

/* ---- Pure decision helpers (shared verbatim with host ASan+UBSan unit tests) ---- */

#define RW_SENSORS_ROLE_NONE        0u
#define RW_SENSORS_ROLE_BACKBOARDD  1u
#define RW_SENSORS_ROLE_SPRINGBOARD 2u

#define RW_SB_ACT_SYNC_IVAR         0x1u
#define RW_SB_ACT_UPDATE_STATE      0x2u
#define RW_SB_ACT_FORWARD_RAW       0x4u

static inline uint32_t
rw_sensors_process_role(const char *progname)
{
	if (progname == NULL) {
		return RW_SENSORS_ROLE_NONE;
	}
	if (strcmp(progname, "backboardd") == 0) {
		return RW_SENSORS_ROLE_BACKBOARDD;
	}
	if (strcmp(progname, "SpringBoard") == 0) {
		return RW_SENSORS_ROLE_SPRINGBOARD;
	}
	return RW_SENSORS_ROLE_NONE;
}

static inline bool
rw_sensors_is_target_process(const char *progname)
{
	return rw_sensors_process_role(progname) != RW_SENSORS_ROLE_NONE;
}

/*
 * Pure SpringBoard SBTraitsEmbeddedDisplayPipelineManager sync decision:
 *   bc_screen_on:  1 if SBBacklightController.screenIsOn, 0 if off, -1 if controller not yet created
 *   ivar_bk_on:    current _backlightIsOn ivar (0 or 1, -1 if unavailable)
 *   accel_enabled: current BKSAccelerometer.orientationEventsEnabled (0 or 1, -1 if nil)
 *   val_defer:     current _orientationLockInputsValidator._prefersDeferringOrientationUpdates (0/1/-1)
 *   sys_defer:     current _systemOrientationLockManager.isCurrentlyDeferringOrientationUpdates (0/1/-1)
 *   raw_orient:    current raw orientation (0..6)
 *
 * Strictly honors screen-off (want_on == 0) and active system deferral (sys_defer == 1);
 * never overrides Control Center user Portrait Orientation Lock.
 */
static inline uint32_t
rw_sb_orient_sync_actions(int bc_screen_on, int ivar_bk_on, int accel_enabled,
    int val_defer, int sys_defer, uint32_t raw_orient)
{
	uint32_t act = 0u;
	int want_on;
	int want_defer;

	if (bc_screen_on < 0) {
		return 0u;
	}
	want_on = (bc_screen_on != 0) ? 1 : 0;
	if (ivar_bk_on >= 0 && ivar_bk_on != want_on) {
		act |= RW_SB_ACT_SYNC_IVAR | RW_SB_ACT_UPDATE_STATE;
	}
	if (accel_enabled >= 0 && accel_enabled != want_on) {
		act |= RW_SB_ACT_UPDATE_STATE;
	}
	if (val_defer >= 0 && sys_defer >= 0) {
		want_defer = (sys_defer != 0 || want_on == 0) ? 1 : 0;
		if (val_defer != want_defer) {
			act |= RW_SB_ACT_UPDATE_STATE;
		}
	}
	if (want_on == 1 && accel_enabled == 0 && raw_orient >= 1u && raw_orient <= 6u) {
		act |= RW_SB_ACT_FORWARD_RAW;
	}
	return act;
}

static inline bool
rw_sensors_is_valid_orient(uint32_t orient)
{
	return orient >= 1u && orient <= 4u;
}

/*
 * Exact mapping verified against 23G90 backboardd 0x1000685d0 & 0x100089d5c:
 *   1 (Portrait)           -> 0x65
 *   2 (PortraitUpsideDown) -> 0x66
 *   3 (LandscapeLeft)      -> 0x67
 *   4 (LandscapeRight)     -> 0x68
 *   5 (FaceUp)             -> 0x69
 *   6 (FaceDown)           -> 0x6a
 *   other                  -> 0x64 (Unknown)
 */
static inline uint32_t
rw_sensors_orient_to_hid_usage(uint32_t orient)
{
	if (orient >= 1u && orient <= 6u) {
		return 0x64u + orient;
	}
	return 0x64u;
}

/*
 * Android/QSH accel reports proper acceleration (+1000 mg along +Y when upright);
 * Apple CoreMotion/IOHID accelerometer uses opposite sign (-1.0 g along +Y when upright).
 */
static inline double
rw_sensors_mg_to_apple_g(int32_t mg)
{
	return -(double)mg / 1000.0;
}

/*
 * Verified against 23G90 CoreMotion (0x19c63edfc) + ARKitCore ARIOMotionSensor (0x1c528c67c)
 * and ARMotionSensor (0x1c52911e8): IOHIDEventCreateGyroEvent takes rad/s directly in the same
 * right-handed device frame (+X right, +Y up, +Z out of screen).
 */
static inline double
rw_sensors_mrad_to_apple_rad(int32_t mrad)
{
	return (double)mrad / 1000.0;
}

/*
 * Verified against 23G90 CoreMotion CLMagnetometer/CLCompass6 (0x19c8625d0..0x19c8626a0):
 * IOHIDEventCreateCompassEvent (kIOHIDEventTypeCompass=0x15) on {0xFF0C, 0x0004} takes uT.
 */
static inline double
rw_sensors_mut_to_apple_ut(int32_t mut)
{
	return (double)mut / 1000.0;
}

/*
 * Normalize IOHID ReportInterval (microseconds):
 *   - <= 0 or >= 60 s (catches Apple IOHIDEventSystem INT32_MAX / UINT32_MAX disable sentinels) -> 0 (stopped)
 *   - > 10 s -> clamped to 10 s (10000000 us)
 */
#define RW_SENSORS_INTERVAL_DISABLE_US  60000000LL

static inline uint32_t
rw_sensors_normalize_interval_us(int64_t interval_us)
{
	if (interval_us <= 0LL || interval_us >= RW_SENSORS_INTERVAL_DISABLE_US) {
		return 0u;
	}
	if (interval_us > 10000000LL) {
		return 10000000u;
	}
	return (uint32_t)interval_us;
}

/*
 * Convert IOHID ReportInterval (microseconds) to bounded kernel sensor Hz.
 * Returns 0 when interval_us == 0 (client stopped / idle -> zero ADSP power).
 */
static inline uint32_t
rw_sensors_interval_us_to_hz(uint32_t interval_us, uint32_t min_hz, uint32_t max_hz)
{
	uint32_t hz;

	if (interval_us == 0u) {
		return 0u;
	}
	hz = (1000000u + (interval_us / 2u)) / interval_us;
	if (hz < min_hz) {
		hz = min_hz;
	} else if (hz > max_hz) {
		hz = max_hz;
	}
	return hz;
}

static inline const char *
rw_sensors_orient_label(uint32_t orient)
{
	static const char * const kLabels[5] = {
		"unknown", "portrait", "upside_down", "land_left", "land_right"
	};
	return (orient <= 4u) ? kLabels[orient] : kLabels[0];
}

/*
 * B1 (trial-119) pure EDR 1.0x clamp helpers (shared verbatim with host ASan+UBSan unit tests):
 *   On NX789J MiniIOMobileFramebuffer (no DPU hardware EDR matrix), CoreBrightness's libEDR
 *   grants 1.200000x headroom (Nits=177.6375 -> NitsPhysical=213.165) on iOS 26 Liquid Glass,
 *   scaling GPU-composited SDR white to sRGB(1/1.2)*255 = RGB(235,235,235) while Direct Scanout
 *   emits raw RGB(255,255,255) on app-launch completion -> single-frame +20% brightness flash.
 *   Clamping EDR headroom to 1.0f in backboardd keeps GPU compositing and Direct Scanout
 *   bit-identical (RGB 255, NitsPhysical == Nits) while preserving manual backlight control.
 */
#ifdef RW_SENSORS_BRIDGE_HOST_TEST
#define RW_NOINLINE_PROD
#else
#define RW_NOINLINE_PROD __attribute__((noinline))
#endif

static RW_NOINLINE_PROD __attribute__((unused)) bool
rw_bb_edr_clamp_disabled(const char *env_val)
{
	if (env_val == NULL || env_val[0] == '\0') {
		return false;
	}
	return strcmp(env_val, "1") == 0 || strcmp(env_val, "true") == 0 ||
	       strcmp(env_val, "TRUE") == 0 || strcmp(env_val, "yes") == 0;
}

static RW_NOINLINE_PROD __attribute__((unused)) float
rw_bb_clamp_edr_headroom(float h)
{
	if (!(h == h) || h <= 0.0f || h > 1.0f) {
		return 1.0f;
	}
	return h;
}

/*
 * Exact 23G90 CoreMotion CLSensorFusionServiceSPU::populateDeviceMotion (0x19c614204)
 * VendorDefined HID report layout for usage pair {0xFF0C, 0x0005} ({65292, 5}):
 *   - Size table @ 0x19c9ad340: type 1=5 B, type 2=100 B, type 3=52 B, type 4=52 B.
 *   - Quaternion order verified from 0x19c6141a8 & 0x19c61567c: scalar w LAST {qx, qy, qz, qw}.
 *   - Gravity formula verified from 0x19c63f850:
 *       gx = 2*(qy*qw - qx*qz), gy = -2*(qx*qw + qy*qz), gz = 2*(qx*qx + qy*qy) - 1.
 */
struct __attribute__((packed)) rw_spu_fusion_report_v3 {
	uint8_t  type;          /* +0x00: 3 (6-DoF SPU fusion, 52 B) */
	uint16_t status;        /* +0x01: 0x0100 = initialized */
	uint8_t  pad0;          /* +0x03: 0 */
	uint64_t client_id;     /* +0x04: monotonic sample sequence */
	float    qx;            /* +0x0c: unit quaternion x */
	float    qy;            /* +0x10: unit quaternion y */
	float    qz;            /* +0x14: unit quaternion z */
	float    qw;            /* +0x18: unit quaternion w (scalar LAST) */
	float    rx;            /* +0x1c: rotationRate.x (rad/s) */
	float    ry;            /* +0x20: rotationRate.y (rad/s) */
	float    rz;            /* +0x24: rotationRate.z (rad/s) */
	float    ax;            /* +0x28: userAcceleration.x (g) */
	float    ay;            /* +0x2c: userAcceleration.y (g) */
	float    az;            /* +0x30: userAcceleration.z (g) */
};

_Static_assert(sizeof(struct rw_spu_fusion_report_v3) == 52u,
    "23G90 CLSensorFusionServiceSPU type-3 report ABI must be 52 B");

struct rw_fusion6_state {
	float    qx, qy, qz, qw;
	float    last_ax, last_ay, last_az;
	uint64_t last_ts_abs;
	uint64_t seq;
	bool     initialized;
	bool     has_accel;
};

static inline uint32_t
rw_sensors_effective_slot_hz(uint32_t slot_hz, uint32_t fusion_hz)
{
	return (fusion_hz > slot_hz) ? fusion_hz : slot_hz;
}

static inline void
rw_fusion6_init(struct rw_fusion6_state *st)
{
	memset(st, 0, sizeof(*st));
	st->qw = 1.0f;
	st->last_az = -1.0f;
}

static RW_NOINLINE_PROD __attribute__((unused)) void
rw_fusion6_gravity(float qx, float qy, float qz, float qw,
    float *gx, float *gy, float *gz)
{
	*gx = 2.0f * (qy * qw - qx * qz);
	*gy = -2.0f * (qx * qw + qy * qz);
	*gz = 2.0f * (qx * qx + qy * qy) - 1.0f;
}

static inline void
rw_fusion6_feed_accel(struct rw_fusion6_state *st, int32_t mg_x, int32_t mg_y, int32_t mg_z)
{
	float ax = -(float)mg_x * 0.001f;
	float ay = -(float)mg_y * 0.001f;
	float az = -(float)mg_z * 0.001f;
	float n2 = ax * ax + ay * ay + az * az;

	if (!(n2 == n2) || n2 < 0.09f || n2 > 9.0f) {
		return;
	}
	st->last_ax = ax;
	st->last_ay = ay;
	st->last_az = az;
	st->has_accel = true;
	if (!st->initialized) {
		float inv = 1.0f / sqrtf(n2);
		float ux = ax * inv, uy = ay * inv, uz = az * inv;
		float w = 1.0f - uz;
		if (w < 1e-4f) {
			/* Antipodal face-down (u ~= (0,0,+1)): 180 deg around +X */
			st->qx = 1.0f; st->qy = 0.0f; st->qz = 0.0f; st->qw = 0.0f;
		} else {
			float qx = -uy, qy = ux, qn = sqrtf(qx * qx + qy * qy + w * w);
			st->qx = qx / qn; st->qy = qy / qn; st->qz = 0.0f; st->qw = w / qn;
		}
		st->initialized = true;
	}
}

static inline void
rw_fusion6_step_gyro(struct rw_fusion6_state *st, int32_t mrad_x, int32_t mrad_y,
    int32_t mrad_z, float dt_s, struct rw_spu_fusion_report_v3 *out)
{
	float rx = (float)mrad_x * 0.001f;
	float ry = (float)mrad_y * 0.001f;
	float rz = (float)mrad_z * 0.001f;
	float wx = rx, wy = ry, wz = rz;
	float gx, gy, gz, qx, qy, qz, qw, qn;

	if (!(dt_s == dt_s) || dt_s <= 0.0f) {
		dt_s = 0.01f;
	} else if (dt_s < 0.0005f) {
		dt_s = 0.0005f;
	} else if (dt_s > 0.05f) {
		dt_s = 0.05f;
	}
	if (st->has_accel) {
		float a2 = st->last_ax * st->last_ax + st->last_ay * st->last_ay + st->last_az * st->last_az;
		if (a2 >= 0.36f && a2 <= 1.96f) {
			float inv = 1.0f / sqrtf(a2);
			float mx = st->last_ax * inv, my = st->last_ay * inv, mz = st->last_az * inv;
			rw_fusion6_gravity(st->qx, st->qy, st->qz, st->qw, &gx, &gy, &gz);
			/* Complementary tilt feedback: e = g_meas x g_pred cancels pitch/roll drift */
			wx += 1.5f * (my * gz - mz * gy);
			wy += 1.5f * (mz * gx - mx * gz);
			wz += 1.5f * (mx * gy - my * gx);
		}
	}
	qx = st->qx + 0.5f * dt_s * ( st->qw * wx + st->qy * wz - st->qz * wy);
	qy = st->qy + 0.5f * dt_s * ( st->qw * wy + st->qz * wx - st->qx * wz);
	qz = st->qz + 0.5f * dt_s * ( st->qw * wz + st->qx * wy - st->qy * wx);
	qw = st->qw + 0.5f * dt_s * (-st->qx * wx - st->qy * wy - st->qz * wz);
	qn = sqrtf(qx * qx + qy * qy + qz * qz + qw * qw);
	if (!(qn == qn) || qn < 1e-6f) {
		st->qx = 0.0f; st->qy = 0.0f; st->qz = 0.0f; st->qw = 1.0f;
	} else {
		st->qx = qx / qn; st->qy = qy / qn; st->qz = qz / qn; st->qw = qw / qn;
	}
	rw_fusion6_gravity(st->qx, st->qy, st->qz, st->qw, &gx, &gy, &gz);
	memset(out, 0, sizeof(*out));
	out->type = 3u;
	out->status = 0x0100u;
	out->client_id = ++st->seq;
	out->qx = st->qx; out->qy = st->qy; out->qz = st->qz; out->qw = st->qw;
	out->rx = rx; out->ry = ry; out->rz = rz;
	if (st->has_accel) {
		out->ax = st->last_ax - gx;
		out->ay = st->last_ay - gy;
		out->az = st->last_az - gz;
	}
}

/*
 * Wave 8: Adaptive empty-batch backoff for rw_imu_pump_thread() during dark-screen / stalled-client
 * windows (when kernel redwoods_sensors unsubscribes SSC on panel-off while a client kept desired_hz>0).
 *   - Active Compass / Measure / ARKit (got_samples==true) or g_imu_cond wakeup (cond_woken==true):
 *     immediately resets empty_streak=0 -> 10 ms (100 Hz), zero active latency regression.
 *   - Consecutive empty batches smoothly back off: 10 ms (<10) -> 100 ms (10..24) -> 250 ms (>=25, 25x fewer wakeups).
 */
#define RW_IMU_POLL_ACTIVE_US           10000u
#define RW_IMU_POLL_LOW_RATE_US         20000u   /* 50 Hz active poll when max_eff_hz <= 50 */
#define RW_IMU_POLL_IDLE_MID_US         100000u
#define RW_IMU_POLL_IDLE_DEEP_US        250000u
#define RW_IMU_POLL_STATIONARY_US       250000u  /* 4 Hz SPU stationary keepalive (matches 250 ms QSH batch) */
#define RW_IMU_POLL_PROX_ONLY_US        3000000u /* 0.33 Hz prox-only keepalive (well under 10 s watchdog) */
#define RW_IMU_EMPTY_MID_STREAK         10u
#define RW_IMU_EMPTY_DEEP_STREAK        25u
#define RW_IMU_STILL_ACCEL_L1_MG        55LL     /* L1 sum |dax|+|day|+|daz| <= 55 mg (desk noise ~10-25 mg) */
#define RW_IMU_STILL_GYRO_L1_MRAD       45LL     /* L1 sum |gx|+|gy|+|gz| <= 45 mrad/s (desk noise ~1-6 mrad/s) */
#define RW_IMU_STILL_ENTER_MS           2000u    /* 2.0 s continuous stillness before releasing high-rate refs */

/*
 * Wave-77 Bright-Screen SPU Stationary Coalescing & Exact Rate Decimation (pure C, host-testable):
 *   - Strictly scoped to background/UI <= 50 Hz accel/fusion clients (e.g. SpringBoard BKSAccelerometer
 *     & CMMotionManager on static Home Screen). Compass (mag > 0), direct raw Gyro (gyro > 0),
 *     and high-rate ARKit/Measure/Games (> 50 Hz) NEVER enter stationary coalescing.
 *   - When stationary >= 2.0 s, releases kernel ACCEL_CTL/GYRO_CTL high-rate refs so SM8750 ADSP
 *     automatically drops from 104 Hz accel + 200 Hz gyro (bp=0) back to 20 Hz + 250 ms QSH FIFO
 *     batching (4 ADSP IRQs/s, 0 gyro) while still reading 20 Hz batched samples via SNSIOC_G_ACCEL_BATCH.
 *   - Any sample exceeding 55 mg L1 delta immediately exits stationary and restores full want_hz.
 */
struct rw_imu_still_state {
	int32_t  ref_ax;
	int32_t  ref_ay;
	int32_t  ref_az;
	uint32_t still_ms;
	bool     has_ref;
	bool     stationary;
};

static inline void
rw_sensors_still_reset(struct rw_imu_still_state *st)
{
	if (st != NULL) {
		st->ref_ax = 0;
		st->ref_ay = 0;
		st->ref_az = 0;
		st->still_ms = 0u;
		st->has_ref = false;
		st->stationary = false;
	}
}

static inline bool
rw_sensors_allow_stationary_coalesce(uint32_t accel_hz, uint32_t gyro_hz,
    uint32_t mag_hz, uint32_t fusion_hz)
{
	if (mag_hz > 0u || gyro_hz > 0u) {
		return false;
	}
	if (accel_hz > 50u || fusion_hz > 50u) {
		return false;
	}
	return (accel_hz > 0u || fusion_hz > 0u);
}

static inline int64_t
rw_sensors_abs64(int64_t v)
{
	return (v < 0) ? -v : v;
}

static inline bool
rw_sensors_still_observe_accel(struct rw_imu_still_state *st,
    int32_t ax_mg, int32_t ay_mg, int32_t az_mg)
{
	if (st == NULL) {
		return true;
	}
	bool moved = st->has_ref && (
	    rw_sensors_abs64((int64_t)ax_mg - (int64_t)st->ref_ax) +
	    rw_sensors_abs64((int64_t)ay_mg - (int64_t)st->ref_ay) +
	    rw_sensors_abs64((int64_t)az_mg - (int64_t)st->ref_az) > RW_IMU_STILL_ACCEL_L1_MG);
	if (!st->has_ref || moved) {
		st->ref_ax = ax_mg;
		st->ref_ay = ay_mg;
		st->ref_az = az_mg;
		st->has_ref = true;
		st->still_ms = 0u;
		st->stationary = false;
	}
	return moved;
}

static inline bool
rw_sensors_still_observe_gyro(struct rw_imu_still_state *st,
    int32_t gx_mrad, int32_t gy_mrad, int32_t gz_mrad)
{
	int64_t l1 = rw_sensors_abs64((int64_t)gx_mrad) +
	             rw_sensors_abs64((int64_t)gy_mrad) +
	             rw_sensors_abs64((int64_t)gz_mrad);
	if (l1 > RW_IMU_STILL_GYRO_L1_MRAD) {
		if (st != NULL) {
			st->still_ms = 0u;
			st->stationary = false;
		}
		return true;
	}
	return false;
}

static inline bool
rw_sensors_still_advance(struct rw_imu_still_state *st, uint32_t dt_ms, bool moved)
{
	if (st == NULL) {
		return false;
	}
	if (moved || !st->has_ref) {
		st->still_ms = 0u;
		st->stationary = false;
		return false;
	}
	if (dt_ms > 500u) {
		dt_ms = 500u;
	}
	if (st->still_ms < RW_IMU_STILL_ENTER_MS) {
		st->still_ms = (st->still_ms + dt_ms >= RW_IMU_STILL_ENTER_MS)
		    ? RW_IMU_STILL_ENTER_MS : (st->still_ms + dt_ms);
	}
	st->stationary = (st->still_ms >= RW_IMU_STILL_ENTER_MS);
	return st->stationary;
}

static RW_NOINLINE_PROD __attribute__((unused)) bool
rw_sensors_dispatch_due(uint64_t ts_abs, uint64_t *last_disp_ts, uint32_t disp_hz,
    uint32_t numer, uint32_t denom)
{
	if (last_disp_ts == NULL) {
		return true;
	}
	if (*last_disp_ts == 0ULL || disp_hz == 0u || disp_hz >= 200u || denom == 0u) {
		*last_disp_ts = ts_abs;
		return true;
	}
	if (ts_abs <= *last_disp_ts) {
		return false;
	}
	uint64_t dt_ticks = ts_abs - *last_disp_ts;
	if (dt_ticks >= (1ULL << 40)) {
		*last_disp_ts = ts_abs;
		return true;
	}
	uint64_t dt_ns = (dt_ticks * (uint64_t)numer) / (uint64_t)denom;
	uint64_t min_gap_ns = 850000000ULL / (uint64_t)disp_hz;
	if (dt_ns >= min_gap_ns) {
		*last_disp_ts = ts_abs;
		return true;
	}
	return false;
}

static inline uint32_t
rw_sensors_active_poll_us(uint32_t max_eff_hz, bool stationary)
{
	if (stationary) {
		return RW_IMU_POLL_STATIONARY_US;
	}
	if (max_eff_hz > 0u && max_eff_hz <= 50u) {
		return RW_IMU_POLL_LOW_RATE_US;
	}
	return RW_IMU_POLL_ACTIVE_US;
}

static inline uint32_t
rw_sensors_imu_poll_sleep_us(uint32_t empty_streak)
{
	if (empty_streak >= RW_IMU_EMPTY_DEEP_STREAK) {
		return RW_IMU_POLL_IDLE_DEEP_US;
	}
	if (empty_streak >= RW_IMU_EMPTY_MID_STREAK) {
		return RW_IMU_POLL_IDLE_MID_US;
	}
	return RW_IMU_POLL_ACTIVE_US;
}

static inline uint32_t
rw_sensors_imu_backoff_step(uint32_t *empty_streak, bool got_samples, bool cond_woken)
{
	uint32_t st = (empty_streak != NULL) ? *empty_streak : 0u;

	if (got_samples || cond_woken) {
		st = 0u;
	} else if (st < 1000u) {
		st++;
	}
	if (empty_streak != NULL) {
		*empty_streak = st;
	}
	return rw_sensors_imu_poll_sleep_us(st);
}

/*
 * Wave-16 bright-idle prox-only low-power scheduler:
 * Proximity events arrive asynchronously via /dev/redwood-sensors blocking read();
 * when only proximity is active (no accel/gyro/mag streams), sleep 3000 ms (0.33 Hz)
 * on g_imu_cond instead of 10 ms -> 250 ms empty-batch polling (-91.7% wakeups).
 */
static inline uint32_t
rw_sensors_pump_sleep_us(uint32_t *empty_streak, bool any_imu, bool got_samples, bool active_prox)
{
	if (!any_imu && active_prox) {
		if (empty_streak != NULL) {
			*empty_streak = 0u;
		}
		return RW_IMU_POLL_PROX_ONLY_US;
	}
	return rw_sensors_imu_backoff_step(empty_streak, got_samples, false);
}

/*
 * Wave 9 + Wave 11 (P0 live crash hotfix): Proximity HID detection mask, exact 23G90
 * BKHIDUIDiscreteProximityServiceWrapper::applyUIMode: (0x100051094, table @ 0x1000c67c4,
 * names @ 0x100104fe0) DetectionMode classification, unified vhid slot rate/power/mode helper,
 * and post-watchdog / post-dark-resume keepalive re-arm cadence (shared with host tests).
 *
 * Exact 23G90 backboardd DetectionMode values:
 *   0 = "off"           (idle / screen off)                      -> RW_PROX_WANT_NONE (0 refs)
 *   1 = "passive"       (BKSHID mode 1: standby passive)         -> RW_PROX_WANT_NONE (preserve dark sub=0x0)
 *   2 = "active"        (BKSHID mode 3/6: call ear-blanking)     -> RW_PROX_WANT_ACTIVE_DARK (wake_dark=1)
 *   3 = "pocket"        (estimatedProximityMode / wake-unocclude)-> RW_PROX_WANT_BRIGHT (wake_dark=0)
 *   4 = "monitoring"    (BKSHID mode 2/12: passive monitoring)   -> RW_PROX_WANT_NONE (preserve dark sub=0x0)
 *   5 = "passivePocket" (BKSHID mode 13: passive lockscreen)     -> RW_PROX_WANT_NONE (preserve dark sub=0x0)
 */
#define RW_HID_PROX_MASK_RECEIVER       0x0040u /* kIOHIDProximityDetectionReceiver (1 << 6) */

#define RW_PROX_DMODE_OFF               0u
#define RW_PROX_DMODE_PASSIVE           1u
#define RW_PROX_DMODE_ACTIVE            2u
#define RW_PROX_DMODE_POCKET            3u
#define RW_PROX_DMODE_MONITORING        4u
#define RW_PROX_DMODE_PASSIVE_POCKET    5u

#define RW_PROX_WANT_NONE               0u
#define RW_PROX_WANT_BRIGHT             1u      /* bright-only ON_CHANGE prox (wake_dark=0) */
#define RW_PROX_WANT_ACTIVE_DARK        2u      /* active call ear-blanking prox (wake_dark=1) */

static inline uint32_t
rw_sensors_prox_to_hid_mask(bool near)
{
	return near ? RW_HID_PROX_MASK_RECEIVER : 0u;
}

static inline uint32_t
rw_sensors_bks_prox_mode_to_detection_mode(uint32_t bks_mode, bool estimated_prox)
{
	static const uint8_t kTable[13] = {
		1u, 4u, 2u, 0u, 0u, 2u, 0u, 0u, 0u, 0u, 0u, 4u, 5u
	};
	if (estimated_prox) {
		return RW_PROX_DMODE_POCKET;
	}
	if (bks_mode >= 1u && bks_mode <= 13u) {
		return (uint32_t)kTable[bks_mode - 1u];
	}
	return RW_PROX_DMODE_OFF;
}

static inline uint32_t
rw_sensors_prox_mode_to_want(uint32_t det_mode)
{
	if (det_mode == RW_PROX_DMODE_ACTIVE) {
		return RW_PROX_WANT_ACTIVE_DARK;
	}
	if (det_mode == RW_PROX_DMODE_POCKET) {
		return RW_PROX_WANT_BRIGHT;
	}
	return RW_PROX_WANT_NONE;
}

static inline uint32_t
rw_sensors_prox_ctl_wake_dark(uint32_t want_prox)
{
	return (want_prox == RW_PROX_WANT_ACTIVE_DARK) ? 1u : 0u;
}

static inline uint32_t
rw_sensors_prox_ctl_enable_for_transition(uint32_t active_prox, uint32_t want_prox)
{
	if (want_prox == RW_PROX_WANT_NONE) {
		return 0u;
	}
	return (active_prox == RW_PROX_WANT_NONE) ? 1u : 2u;
}

static inline bool
rw_sensors_prox_needs_far_reset(uint32_t active_prox, uint32_t want_prox, bool last_near)
{
	return active_prox != RW_PROX_WANT_NONE && want_prox == RW_PROX_WANT_NONE && last_near;
}

static inline bool
rw_sensors_imu_rearm_step(uint32_t *slot_empty, bool got_slot_samples)
{
	uint32_t st = (slot_empty != NULL) ? *slot_empty : 0u;
	bool fire = false;

	if (got_slot_samples) {
		st = 0u;
	} else {
		st++;
		if (st == 8u || st == RW_IMU_EMPTY_DEEP_STREAK) {
			fire = true;
		} else if (st >= RW_IMU_EMPTY_DEEP_STREAK + 16u) {
			st = RW_IMU_EMPTY_DEEP_STREAK;
			fire = true;
		}
	}
	if (slot_empty != NULL) {
		*slot_empty = st;
	}
	return fire;
}

static inline uint32_t
rw_sensors_slot_desired_hz(uint32_t report_interval_us, uint32_t min_hz, uint32_t max_hz,
    bool reporting_enabled, bool power_enabled, bool is_prox, uint32_t prox_mode)
{
	if (!reporting_enabled || !power_enabled) {
		return 0u;
	}
	if (is_prox) {
		uint32_t want = rw_sensors_prox_mode_to_want(prox_mode);
		if (want != RW_PROX_WANT_NONE) {
			return want;
		}
		return (report_interval_us != 0u) ? RW_PROX_WANT_BRIGHT : RW_PROX_WANT_NONE;
	}
	return rw_sensors_interval_us_to_hz(report_interval_us, min_hz, max_hz);
}

/*
 * Wave 10: Strict per-slot monotonic mach_absolute_time guard & bounded burst catch-up drain
 * for high-rate (100-200 Hz) ARKit 6-DoF VIO & SPU DeviceMotion delivery (zero silent drops).
 */
#define RW_IMU_BURST_CATCHUP_MAX        4u

static inline uint64_t
rw_sensors_mono_ts(uint64_t sample_ts, uint64_t fallback_ts, uint64_t *last_ts)
{
	uint64_t ts = (sample_ts != 0ULL) ? sample_ts : fallback_ts;

	if (last_ts != NULL) {
		if (*last_ts != 0ULL && ts <= *last_ts) {
			ts = (*last_ts < ~0ULL) ? (*last_ts + 1ULL) : ~0ULL;
		}
		*last_ts = ts;
	}
	return ts;
}

/*
 * Wave 15: Sleep/gap-safe 6-DoF fusion dt_s calculator.
 * For normal 50..200 Hz IMU spacing (0 < dns <= 100 ms), uses exact mach_timebase_info delta;
 * across panel-off / deep-sleep resume gaps (> 100 ms) or non-monotonic jumps, falls back to
 * nominal 1/hz step so the first post-wake quaternion frame never integrates a stale 50 ms jump.
 */
static inline float
rw_sensors_fusion_dt_s(uint64_t prev_ts, uint64_t ts, uint32_t hz, uint32_t numer, uint32_t denom)
{
	float nom = (hz > 0u) ? (1.0f / (float)hz) : 0.01f;
	if (prev_ts == 0ULL || ts <= prev_ts || denom == 0u || (ts - prev_ts) >= (1ULL << 40)) {
		return nom;
	}
	uint64_t dns = ((ts - prev_ts) * (uint64_t)numer) / (uint64_t)denom;
	if (dns == 0ULL || dns > 100000000ULL) {
		return nom;
	}
	return (float)dns * 1e-9f;
}

static inline bool
rw_sensors_burst_should_catchup(bool any_full, uint32_t *catchup_cnt)
{
	if (!any_full) {
		if (catchup_cnt != NULL) {
			*catchup_cnt = 0u;
		}
		return false;
	}
	if (catchup_cnt != NULL) {
		if (*catchup_cnt >= RW_IMU_BURST_CATCHUP_MAX) {
			*catchup_cnt = 0u;
			return false;
		}
		(*catchup_cnt)++;
	}
	return true;
}

#ifndef RW_SENSORS_BRIDGE_HOST_TEST

#if defined(__clang__)
#pragma clang attribute push (__attribute__((minsize)), apply_to = function)
#endif

#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <mach/mach_time.h>
#include <notify.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

/* Matches bsd/dev/redwood_sensors.h on-demand IMU ring ioctl ABI verbatim. */
#define RW_IMU_BATCH_MAX                32u
#define RW_IMU_ACCEL_HZ_MIN             20u
#define RW_IMU_ACCEL_HZ_MAX             200u
#define RW_IMU_GYRO_HZ_MIN              50u
#define RW_IMU_GYRO_HZ_MAX              200u
#define RW_IMU_MAG_HZ_MIN               10u
#define RW_IMU_MAG_HZ_MAX               100u

struct rw_imu_sample {
	uint64_t timestamp_abs;
	int32_t  v0;
	int32_t  v1;
	int32_t  v2;
	int32_t  accuracy;
};

struct rw_imu_ctl {
	uint32_t enable;
	uint32_t rate_hz;
	uint32_t active_refs;
	uint32_t applied_mhz;
};

struct rw_imu_batch {
	uint64_t since_seq;
	uint32_t count;
	uint32_t dropped;
	struct rw_imu_sample samples[RW_IMU_BATCH_MAX];
};

_Static_assert(sizeof(struct rw_imu_sample) == 24u, "rw_imu_sample ABI must be 24 B");
_Static_assert(sizeof(struct rw_imu_ctl) == 16u, "rw_imu_ctl ABI must be 16 B");
_Static_assert(sizeof(struct rw_imu_batch) == 784u, "rw_imu_batch ABI must be 784 B");

#define RW_SNSIOC_GYRO_CTL              _IOWR('S', 1, struct rw_imu_ctl)
#define RW_SNSIOC_G_GYRO_BATCH          _IOWR('S', 2, struct rw_imu_batch)
#define RW_SNSIOC_MAG_CTL               _IOWR('S', 3, struct rw_imu_ctl)
#define RW_SNSIOC_G_MAG_BATCH           _IOWR('S', 4, struct rw_imu_batch)
#define RW_SNSIOC_ACCEL_CTL             _IOWR('S', 5, struct rw_imu_ctl)
#define RW_SNSIOC_G_ACCEL_BATCH         _IOWR('S', 6, struct rw_imu_batch)
#define RW_SNSIOC_PROX_CTL              _IOWR('S', 7, struct rw_imu_ctl)

extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *pool);

/* Dynamic IOKit HID SPI prototypes (resolved via dlsym; zero hard link dependency) */
typedef struct __IOHIDEvent *IOHIDEventRef;
typedef struct __IOHIDEventSystemClient *IOHIDEventSystemClientRef;
typedef struct __IOHIDServiceClient *IOHIDServiceClientRef;

struct rw_vhid_callbacks_v2 {
	uint64_t version;               /* 2 */
	void (*notification)(void *target, void *refcon, IOHIDServiceClientRef service, uint32_t type, CFDictionaryRef property);
	Boolean (*setProperty)(void *target, void *refcon, IOHIDServiceClientRef service, CFStringRef key, CFTypeRef value);
	CFTypeRef (*copyProperty)(void *target, void *refcon, IOHIDServiceClientRef service, CFStringRef key);
	IOHIDEventRef (*copyEvent)(void *target, void *refcon, IOHIDServiceClientRef service, uint32_t type, IOHIDEventRef matching, uint32_t options);
	int (*setOutputEvent)(void *target, void *refcon, IOHIDServiceClientRef service, IOHIDEventRef event);
	CFTypeRef (*copyMatchingEvent)(void *target, void *refcon, IOHIDServiceClientRef service, CFDictionaryRef matching);
};

typedef IOHIDEventSystemClientRef (*fn_hid_client_create_t)(CFAllocatorRef, int, CFDictionaryRef);
typedef void (*fn_hid_client_sched_t)(IOHIDEventSystemClientRef, dispatch_queue_t);
typedef IOHIDServiceClientRef (*fn_vhid_create_t)(IOHIDEventSystemClientRef, CFDictionaryRef,
    const struct rw_vhid_callbacks_v2 *, void *, void *);
typedef Boolean (*fn_vhid_remove_t)(IOHIDServiceClientRef);
typedef Boolean (*fn_vhid_dispatch_t)(IOHIDServiceClientRef, IOHIDEventRef);
typedef IOHIDEventRef (*fn_ev_create_orient_usage_t)(CFAllocatorRef, uint64_t, uint32_t, uint32_t);
typedef IOHIDEventRef (*fn_ev_create_motion3_t)(CFAllocatorRef, uint64_t, double, double, double, uint32_t);
typedef IOHIDEventRef (*fn_ev_create_vendor_t)(CFAllocatorRef, uint64_t, uint32_t, uint32_t, uint32_t,
    const uint8_t *, CFIndex, uint32_t);
typedef void (*fn_ev_set_int_t)(IOHIDEventRef, uint32_t, CFIndex);

struct rw_hid_api {
	fn_hid_client_create_t     client_create;
	fn_hid_client_sched_t      client_sched;
	fn_vhid_create_t           vhid_create;
	fn_vhid_remove_t           vhid_remove;
	fn_vhid_dispatch_t         vhid_dispatch;
	fn_ev_create_orient_usage_t ev_orient_usage;
	fn_ev_create_motion3_t     ev_accel;
	fn_ev_create_motion3_t     ev_gyro;
	fn_ev_create_motion3_t     ev_compass;
	fn_ev_create_vendor_t      ev_vendor;
	fn_ev_set_int_t            ev_set_int;
	fn_ev_create_orient_usage_t ev_prox;
};

#define RW_VHID_SLOT_ACCEL              0u
#define RW_VHID_SLOT_GYRO               1u
#define RW_VHID_SLOT_MAG                2u
#define RW_VHID_SLOT_FUSION             3u
#define RW_VHID_SLOT_PROX               4u
#define RW_VHID_SLOT_HW_COUNT           3u
#define RW_VHID_SLOT_COUNT              5u

struct rw_vhid_svc_ctx {
	CFMutableDictionaryRef properties;
	volatile bool          opened;
	uint32_t               slot;
	uint32_t               min_hz;
	uint32_t               max_hz;
	uint32_t               report_interval_us;
	uint32_t               desired_hz;
	uint32_t               prox_mode;
	bool                   reporting_enabled;
	bool                   power_enabled;
	IOHIDServiceClientRef  svc;
};

#define RW_HID_CLIENT_SIMPLE            4
#define RW_HID_CLIENT_RATE_CONTROLLED   3
#define RW_HID_PAGE_APPLE_VENDOR        0xFF00
#define RW_HID_PAGE_APPLE_SENSOR        0xFF0C  /* CLIoHidInterface {65292, 4/5} Compass + SPU SensorFusion */
#define RW_HID_USAGE_MOTION             0x0003  /* BKOrientationManager + CLIoHidInterface/ARIOMotionSensor Accel */
#define RW_HID_USAGE_PROXIMITY          0x0008  /* BKProximitySensorHardware {0xFF00, 0x0008} Call Ear Proximity */
#define RW_HID_USAGE_GYRO               0x0009  /* CLIoHidInterface + ARIOMotionSensor Gyro */
#define RW_HID_USAGE_COMPASS            0x0004  /* CLIoHidInterface Compass/Magnetometer */
#define RW_HID_USAGE_FUSION             0x0005  /* CLSensorFusionServiceSPU {65292, 5} 6-DoF DeviceMotion */
#define RW_HID_FIELD_IS_BUILT_IN        0x0004u

static pthread_mutex_t g_imu_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_imu_cond = PTHREAD_COND_INITIALIZER;
static uint32_t        g_imu_gen = 0u;
static bool            g_imu_rearm_hint = false;
static uint32_t        g_prox_last_near = 0u;
static struct rw_vhid_svc_ctx g_vhid_ctxs[RW_VHID_SLOT_COUNT];
static struct rw_hid_api g_hid_api;

static void say(const char *format, ...) __attribute__((format(printf, 1, 2)));

static void
say(const char *format, ...)
{
	char line[384];
	va_list ap;
	int n, console;

	va_start(ap, format);
	n = vsnprintf(line, sizeof(line), format, ap);
	va_end(ap);
	if (n <= 0) {
		return;
	}
	if (n >= (int)sizeof(line)) {
		n = (int)sizeof(line) - 1;
	}
	(void)write(2, line, (size_t)n);
	console = open("/dev/console", O_WRONLY | O_NOCTTY);
	if (console >= 0) {
		(void)write(console, line, (size_t)n);
		(void)close(console);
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
rw_vhid_notification(void *target, void *refcon, IOHIDServiceClientRef service,
    uint32_t type, CFDictionaryRef property)
{
	(void)target;
	(void)refcon;
	(void)service;
	(void)type;
	(void)property;
}

static CFTypeRef
rw_vhid_copy_property(void *target, void *refcon, IOHIDServiceClientRef service, CFStringRef key)
{
	struct rw_vhid_svc_ctx *ctx = (struct rw_vhid_svc_ctx *)refcon;
	CFTypeRef val = NULL;

	(void)target;
	(void)service;
	if (ctx == NULL || key == NULL) {
		return NULL;
	}
	pthread_mutex_lock(&g_imu_lock);
	if (ctx->properties != NULL) {
		val = CFDictionaryGetValue(ctx->properties, key);
		if (val != NULL) {
			CFRetain(val);
		}
	}
	pthread_mutex_unlock(&g_imu_lock);
	return val;
}

static bool
rw_cf_as_i64(CFTypeRef value, int64_t *out)
{
	if (value == NULL || out == NULL) {
		return false;
	}
	if (CFGetTypeID(value) == CFNumberGetTypeID()) {
		if (CFNumberGetValue((CFNumberRef)value, kCFNumberSInt64Type, out)) {
			return true;
		}
		double d = 0.0;
		if (CFNumberGetValue((CFNumberRef)value, kCFNumberFloat64Type, &d) &&
		    d == d && d >= -1.0e15 && d <= 1.0e15) {
			*out = (int64_t)d;
			return true;
		}
		return false;
	}
	if (CFGetTypeID(value) == CFBooleanGetTypeID()) {
		*out = CFBooleanGetValue((CFBooleanRef)value) ? 1 : 0;
		return true;
	}
	return false;
}

static Boolean
rw_vhid_set_property(void *target, void *refcon, IOHIDServiceClientRef service,
    CFStringRef key, CFTypeRef value)
{
	struct rw_vhid_svc_ctx *ctx = (struct rw_vhid_svc_ctx *)refcon;
	char kbuf[48];

	(void)target;
	(void)service;
	if (ctx == NULL || key == NULL) {
		return true;
	}
	pthread_mutex_lock(&g_imu_lock);
	if (ctx->properties != NULL) {
		if (value != NULL) {
			CFDictionarySetValue(ctx->properties, key, value);
		} else {
			CFDictionaryRemoveValue(ctx->properties, key);
		}
	}
	if (CFStringGetCString(key, kbuf, (CFIndex)sizeof(kbuf), kCFStringEncodingASCII)) {
		int64_t num = 0;
		bool is_interval = (strcmp(kbuf, "ReportInterval") == 0 ||
		    strcmp(kbuf, "ReportIntervalUS") == 0 ||
		    strcmp(kbuf, "SensorPropertyReportInterval") == 0);
		bool is_prox_mode = (strcmp(kbuf, "DetectionMode") == 0 ||
		    strcmp(kbuf, "ProximityDetectionMode") == 0 ||
		    strcmp(kbuf, "ProxDetectionMode") == 0);
		bool upd = false;
		if (value == NULL) {
			if (is_interval) {
				ctx->report_interval_us = 0u;
				upd = true;
			} else if (is_prox_mode) {
				ctx->prox_mode = 0u;
				upd = true;
			}
		} else if (strcmp(kbuf, "DeviceOpenedByEventSystem") == 0 &&
		    CFGetTypeID(value) == CFBooleanGetTypeID() &&
		    CFBooleanGetValue((CFBooleanRef)value)) {
			if (!ctx->opened) {
				ctx->opened = true;
				g_imu_gen++;
				pthread_cond_signal(&g_imu_cond);
			}
		} else if (rw_cf_as_i64(value, &num)) {
			if (is_interval) {
				ctx->report_interval_us = rw_sensors_normalize_interval_us(num);
				upd = true;
			} else if (strcmp(kbuf, "SensorPropertyReportingState") == 0) {
				ctx->reporting_enabled = (num != 0);
				upd = true;
			} else if (strcmp(kbuf, "SensorPropertyPowerState") == 0) {
				ctx->power_enabled = (num != 0);
				upd = true;
			} else if (is_prox_mode) {
				ctx->prox_mode = (num <= 0 || num > 255) ? 0u : (uint32_t)num;
				upd = true;
			}
		}
		if (upd) {
			uint32_t nhz = rw_sensors_slot_desired_hz(
			    ctx->report_interval_us, ctx->min_hz, ctx->max_hz,
			    ctx->reporting_enabled, ctx->power_enabled,
			    ctx->slot == RW_VHID_SLOT_PROX, ctx->prox_mode);
			if (nhz != ctx->desired_hz) {
				ctx->desired_hz = nhz;
				g_imu_gen++;
				pthread_cond_signal(&g_imu_cond);
			}
		}
	}
	pthread_mutex_unlock(&g_imu_lock);
	return true;
}

static const struct rw_vhid_callbacks_v2 g_vhid_cbs = {
	.version = 2ULL,
	.notification = rw_vhid_notification,
	.setProperty = rw_vhid_set_property,
	.copyProperty = rw_vhid_copy_property,
};

static void
rw_resolve_hid_api(struct rw_hid_api *api)
{
	static const char * const kSyms[12] = {
		"IOHIDEventSystemClientCreateWithType",
		"IOHIDEventSystemClientScheduleWithDispatchQueue",
		"IOHIDVirtualServiceClientCreateWithCallbacks",
		"IOHIDVirtualServiceClientRemove",
		"IOHIDVirtualServiceClientDispatchEvent",
		"IOHIDEventCreateDeviceOrientationEventWithUsage",
		"IOHIDEventCreateAccelerometerEvent",
		"IOHIDEventCreateGyroEvent",
		"IOHIDEventCreateCompassEvent",
		"IOHIDEventCreateVendorDefinedEvent",
		"IOHIDEventSetIntegerValue",
		"IOHIDEventCreateProximtyEvent",
	};
	void *p[12];
	for (unsigned i = 0u; i < 12u; i++) {
		p[i] = dlsym(RTLD_DEFAULT, kSyms[i]);
	}
	if (p[11] == NULL) {
		p[11] = dlsym(RTLD_DEFAULT, "IOHIDEventCreateProximityEvent");
	}
	memcpy(api, p, sizeof(p));
}

static void
rw_dispatch_hid(IOHIDServiceClientRef svc, IOHIDEventRef hev)
{
	if (hev == NULL) {
		return;
	}
	if (svc != NULL && g_hid_api.vhid_dispatch != NULL) {
		if (g_hid_api.ev_set_int != NULL) {
			g_hid_api.ev_set_int(hev, RW_HID_FIELD_IS_BUILT_IN, 1);
		}
		(void)g_hid_api.vhid_dispatch(svc, hev);
	}
	CFRelease(hev);
}

static void
rw_dispatch_prox_state(bool near, uint64_t ts)
{
	IOHIDServiceClientRef prox_svc = g_vhid_ctxs[RW_VHID_SLOT_PROX].svc;
	if (prox_svc != NULL && g_hid_api.ev_prox != NULL) {
		uint32_t mask = rw_sensors_prox_to_hid_mask(near);
		__atomic_store_n(&g_prox_last_near, near ? 1u : 0u, __ATOMIC_RELEASE);
		rw_dispatch_hid(prox_svc,
		    g_hid_api.ev_prox(NULL, ts ? ts : mach_absolute_time(), mask, 0u));
	}
}

static CFNumberRef
rw_cf_int(int v)
{
	return CFNumberCreate(NULL, kCFNumberIntType, &v);
}

static void
rw_dict_set_k(CFMutableDictionaryRef d, const char *k, CFTypeRef v)
{
	CFStringRef ks = CFStringCreateWithCString(NULL, k, kCFStringEncodingASCII);
	if (ks != NULL) {
		CFDictionarySetValue(d, ks, v);
		CFRelease(ks);
	}
}

static void
rw_dict_set_s(CFMutableDictionaryRef d, const char *k, const char *v)
{
	CFStringRef vs = CFStringCreateWithCString(NULL, v, kCFStringEncodingASCII);
	if (vs != NULL) {
		rw_dict_set_k(d, k, vs);
		CFRelease(vs);
	}
}

static CFMutableDictionaryRef
rw_build_vhid_props(int page, int usage, const char *product)
{
	CFMutableDictionaryRef props, pair;
	CFNumberRef page_num, usage_num, zero_num;
	CFArrayRef pairs;

	props = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	pair = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	page_num = rw_cf_int(page);
	usage_num = rw_cf_int(usage);
	zero_num = rw_cf_int(0);
	if (props == NULL || pair == NULL || page_num == NULL || usage_num == NULL || zero_num == NULL) {
		CFTypeRef objs[5] = { props, pair, page_num, usage_num, zero_num };
		for (unsigned i = 0u; i < 5u; i++) {
			if (objs[i] != NULL) CFRelease(objs[i]);
		}
		return NULL;
	}
	rw_dict_set_k(pair, "DeviceUsagePage", page_num);
	rw_dict_set_k(pair, "DeviceUsage", usage_num);
	pairs = CFArrayCreate(NULL, (const void **)&pair, 1, &kCFTypeArrayCallBacks);

	static const char * const kKeys[9] = {
		"PrimaryUsagePage", "PrimaryUsage",
		"DeviceUsagePage",  "DeviceUsage",
		"Built-In",         "VendorID",
		"ProductID",        "ReportInterval",
		"BatchInterval",
	};
	CFTypeRef vals[9] = {
		page_num, usage_num, page_num, usage_num,
		kCFBooleanTrue, zero_num, zero_num, zero_num, zero_num,
	};
	for (unsigned i = 0u; i < 9u; i++) {
		rw_dict_set_k(props, kKeys[i], vals[i]);
	}
	rw_dict_set_s(props, "Transport", "SSC");
	rw_dict_set_s(props, "Manufacturer", "redwood");
	rw_dict_set_s(props, "Product", product);
	if (pairs != NULL) {
		rw_dict_set_k(props, "DeviceUsagePairs", pairs);
		CFRelease(pairs);
	}
	if (page == RW_HID_PAGE_APPLE_VENDOR && usage == RW_HID_USAGE_PROXIMITY) {
		/*
		 * 23G90 backboardd +[BKHIDUISensorConfiguratorFactory _proximityServiceWrapper]
		 * (0x10006b790 / sub_10006b864) matches {0xFF00, 0x0008} and REQUIRES
		 * "Placement" == 1 (top placement); omitting it returns nil into Apple's bs_map:
		 * (0x100019c98 -> [NSNull null]) -> SIGABRT x3 in applyUIMode:.
		 * "NeedsHostState" == false selects BKHIDUIDiscreteProximityServiceWrapper.
		 */
		CFNumberRef one_num = rw_cf_int(1);
		if (one_num == NULL) {
			CFRelease(props);
			props = NULL;
		} else {
			rw_dict_set_k(props, "Placement", one_num);
			CFRelease(one_num);
			rw_dict_set_k(props, "NeedsHostState", kCFBooleanFalse);
		}
	}
	CFRelease(pair);
	CFRelease(page_num);
	CFRelease(usage_num);
	CFRelease(zero_num);
	return props;
}

static IOHIDServiceClientRef
rw_attach_one_vhid(const struct rw_hid_api *api, IOHIDEventSystemClientRef client,
    struct rw_vhid_svc_ctx *ctx, int page, int usage, const char *product,
    uint32_t slot, uint32_t min_hz, uint32_t max_hz)
{
	CFMutableDictionaryRef props = rw_build_vhid_props(page, usage, product);
	IOHIDServiceClientRef svc = NULL;

	if (props == NULL) {
		return NULL;
	}
	pthread_mutex_lock(&g_imu_lock);
	memset(ctx, 0, sizeof(*ctx));
	ctx->properties = props;
	ctx->slot = slot;
	ctx->min_hz = min_hz;
	ctx->max_hz = max_hz;
	ctx->reporting_enabled = true;
	ctx->power_enabled = true;
	pthread_mutex_unlock(&g_imu_lock);

	for (int attempt = 0; attempt < 8; attempt++) {
		ctx->opened = false;
		svc = api->vhid_create(client, props, &g_vhid_cbs, NULL, ctx);
		if (svc == NULL) {
			break;
		}
		for (int t = 0; t < 10 && !ctx->opened; t++) {
			usleep(100000u);
		}
		if (ctx->opened) {
			break;
		}
		(void)api->vhid_remove(svc);
		CFRelease(svc);
		svc = NULL;
	}
	pthread_mutex_lock(&g_imu_lock);
	ctx->svc = svc;
	if (svc == NULL) {
		ctx->properties = NULL;
	}
	pthread_mutex_unlock(&g_imu_lock);
	if (svc == NULL) {
		CFRelease(props);
	}
	return svc;
}

static IOHIDEventSystemClientRef
rw_create_sensor_vhid_services(const struct rw_hid_api *api)
{
	static const int types[2] = { RW_HID_CLIENT_SIMPLE, RW_HID_CLIENT_RATE_CONTROLLED };
	IOHIDEventSystemClientRef client = NULL;
	dispatch_queue_t q;

	if (api->client_create == NULL || api->client_sched == NULL ||
	    api->vhid_create == NULL || api->vhid_remove == NULL) {
		return NULL;
	}
	q = dispatch_queue_create("redwood.sensors.hid", NULL);
	for (unsigned ti = 0; ti < 2u; ti++) {
		client = api->client_create(NULL, types[ti], NULL);
		if (client == NULL) {
			continue;
		}
		api->client_sched(client, q);
		if (rw_attach_one_vhid(api, client, &g_vhid_ctxs[RW_VHID_SLOT_ACCEL],
		    RW_HID_PAGE_APPLE_VENDOR, RW_HID_USAGE_MOTION, "Redwood motion",
		    RW_VHID_SLOT_ACCEL, RW_IMU_ACCEL_HZ_MIN, RW_IMU_ACCEL_HZ_MAX) != NULL) {
			break;
		}
		CFRelease(client);
		client = NULL;
	}
	if (client == NULL) {
		return NULL;
	}
	{
		static const struct {
			int page, usage;
			uint32_t slot, min_hz, max_hz;
			const char *name;
		} extra[4] = {
			{ RW_HID_PAGE_APPLE_VENDOR, RW_HID_USAGE_GYRO,      RW_VHID_SLOT_GYRO,   RW_IMU_GYRO_HZ_MIN, RW_IMU_GYRO_HZ_MAX, "Redwood gyro" },
			{ RW_HID_PAGE_APPLE_SENSOR, RW_HID_USAGE_COMPASS,   RW_VHID_SLOT_MAG,    RW_IMU_MAG_HZ_MIN,  RW_IMU_MAG_HZ_MAX,  "Redwood compass" },
			{ RW_HID_PAGE_APPLE_SENSOR, RW_HID_USAGE_FUSION,    RW_VHID_SLOT_FUSION, RW_IMU_GYRO_HZ_MIN, RW_IMU_GYRO_HZ_MAX, "Redwood fusion" },
			{ RW_HID_PAGE_APPLE_VENDOR, RW_HID_USAGE_PROXIMITY, RW_VHID_SLOT_PROX,   1u,                 2u,                 "Redwood proximity" },
		};
		for (unsigned i = 0u; i < 4u; i++) {
			(void)rw_attach_one_vhid(api, client, &g_vhid_ctxs[extra[i].slot],
			    extra[i].page, extra[i].usage, extra[i].name,
			    extra[i].slot, extra[i].min_hz, extra[i].max_hz);
		}
	}
	return client;
}

static RW_NOINLINE_PROD int
rw_imu_ioctl_ctl(int fd, unsigned long cmd, uint32_t enable, uint32_t rate_hz, uint32_t *out_applied)
{
	struct rw_imu_ctl ctl;
	memset(&ctl, 0, sizeof(ctl));
	ctl.enable = enable;
	ctl.rate_hz = rate_hz;
	int rc = ioctl(fd, cmd, &ctl);
	if (out_applied != NULL) {
		*out_applied = ctl.applied_mhz;
	}
	return rc;
}

static void *
rw_imu_pump_thread(void *arg)
{
	static const unsigned long kCtlCmd[RW_VHID_SLOT_HW_COUNT] = {
		RW_SNSIOC_ACCEL_CTL, RW_SNSIOC_GYRO_CTL, RW_SNSIOC_MAG_CTL
	};
	static const unsigned long kBatchCmd[RW_VHID_SLOT_HW_COUNT] = {
		RW_SNSIOC_G_ACCEL_BATCH, RW_SNSIOC_G_GYRO_BATCH, RW_SNSIOC_G_MAG_BATCH
	};
	uint32_t active_hz[RW_VHID_SLOT_HW_COUNT] = { 0u, 0u, 0u };
	uint64_t since_seq[RW_VHID_SLOT_HW_COUNT] = { 0ULL, 0ULL, 0ULL };
	uint64_t last_ts[RW_VHID_SLOT_HW_COUNT] = { 0ULL, 0ULL, 0ULL };
	uint64_t last_disp_ts[RW_VHID_SLOT_COUNT] = { 0ULL, 0ULL, 0ULL, 0ULL, 0ULL };
	uint32_t slot_empty[RW_VHID_SLOT_HW_COUNT] = { 0u, 0u, 0u };
	uint32_t active_prox = RW_PROX_WANT_NONE;
	uint32_t prox_keep = 0u;
	uint32_t empty_streak = 0u;
	uint32_t burst_catchup = 0u;
	uint32_t seen_gen = 0u;
	uint32_t ctl_log_cnt = 0u;
	bool allow_still_env = !rw_bb_edr_clamp_disabled(getenv("RW_SENSORS_NO_STILL"));
	struct rw_imu_still_state still;
	struct rw_fusion6_state fusion;
	mach_timebase_info_data_t tb = { 0u, 0u };
	int fd = -1;

	(void)arg;
	pthread_setname_np("redwood imu");
	rw_sensors_still_reset(&still);
	rw_fusion6_init(&fusion);
	(void)mach_timebase_info(&tb);
	if (tb.denom == 0u) {
		tb.numer = 1u;
		tb.denom = 1u;
	}
	fd = open(RW_SENSORS_DEVICE_PATH, O_RDONLY);
	if (fd < 0) {
		return NULL;
	}

	for (;;) {
		uint32_t want_hz[RW_VHID_SLOT_COUNT];
		uint32_t eff_hz[RW_VHID_SLOT_HW_COUNT];
		IOHIDServiceClientRef svcs[RW_VHID_SLOT_COUNT];
		bool any_imu = false;
		bool any_active = false;
		bool wake_rearm = false;

		pthread_mutex_lock(&g_imu_lock);
		g_imu_rearm_hint = false;
		for (;;) {
			bool busy = false;
			for (unsigned i = 0u; i < RW_VHID_SLOT_COUNT; i++) {
				want_hz[i] = g_vhid_ctxs[i].desired_hz;
				svcs[i] = g_vhid_ctxs[i].svc;
				if (want_hz[i] != 0u) {
					busy = true;
				}
			}
			for (unsigned i = 0u; i < RW_VHID_SLOT_HW_COUNT; i++) {
				if (active_hz[i] != 0u) {
					busy = true;
				}
			}
			if (active_prox != RW_PROX_WANT_NONE) {
				busy = true;
			}
			if (busy) {
				if (seen_gen != g_imu_gen) {
					seen_gen = g_imu_gen;
					wake_rearm = true;
					(void)rw_sensors_imu_backoff_step(&empty_streak, false, true);
				}
				break;
			}
			empty_streak = 0u;
			burst_catchup = 0u;
			seen_gen = g_imu_gen;
			pthread_cond_wait(&g_imu_cond, &g_imu_lock);
		}
		pthread_mutex_unlock(&g_imu_lock);

		bool can_still = allow_still_env && rw_sensors_allow_stationary_coalesce(
		    want_hz[RW_VHID_SLOT_ACCEL], want_hz[RW_VHID_SLOT_GYRO],
		    want_hz[RW_VHID_SLOT_MAG], want_hz[RW_VHID_SLOT_FUSION]);
		if (!can_still) {
			rw_sensors_still_reset(&still);
		}
		bool in_still = can_still && still.stationary;

		eff_hz[RW_VHID_SLOT_ACCEL] = in_still ? 0u : rw_sensors_effective_slot_hz(
		    want_hz[RW_VHID_SLOT_ACCEL], want_hz[RW_VHID_SLOT_FUSION]);
		eff_hz[RW_VHID_SLOT_GYRO] = in_still ? 0u : rw_sensors_effective_slot_hz(
		    want_hz[RW_VHID_SLOT_GYRO], want_hz[RW_VHID_SLOT_FUSION]);
		eff_hz[RW_VHID_SLOT_MAG] = want_hz[RW_VHID_SLOT_MAG];
		if (want_hz[RW_VHID_SLOT_FUSION] == 0u && fusion.initialized) {
			rw_fusion6_init(&fusion);
		}

		bool ctl_failed = false;
		for (unsigned i = 0u; i < RW_VHID_SLOT_HW_COUNT; i++) {
			if (eff_hz[i] != active_hz[i]) {
				uint32_t prev_hz = active_hz[i];
				if (eff_hz[i] == 0u) {
					(void)rw_imu_ioctl_ctl(fd, kCtlCmd[i], 0u, 0u, NULL);
					active_hz[i] = 0u;
					if (!(in_still && i == RW_VHID_SLOT_ACCEL)) {
						since_seq[i] = 0ULL;
					}
					slot_empty[i] = 0u;
				} else if (rw_imu_ioctl_ctl(fd, kCtlCmd[i],
				    (active_hz[i] == 0u) ? 1u : 2u, eff_hz[i], NULL) == 0) {
					active_hz[i] = eff_hz[i];
					slot_empty[i] = 0u;
				} else {
					ctl_failed = true;
				}
				if (active_hz[i] != prev_hz && ++ctl_log_cnt <= 24u) {
					say("[redwood26-sensors] imu slot=%u hz=%u->%u\n",
					    i, prev_hz, active_hz[i]);
				}
			}
			if (active_hz[i] != 0u && wake_rearm && slot_empty[i] >= 8u) {
				(void)rw_imu_ioctl_ctl(fd, kCtlCmd[i], 2u, active_hz[i], NULL);
				slot_empty[i] = 0u;
			}
			if (active_hz[i] != 0u) {
				any_imu = true;
				any_active = true;
			}
		}
		if (in_still) {
			any_imu = true;
			any_active = true;
		}

		/*
		 * On-demand proximity control (strictly 0 idle refs on off/passive/monitoring/passivePocket):
		 *   RW_PROX_WANT_ACTIVE_DARK (2): DetectionMode==2 ("active", call ear-blanking) -> wake_dark=1
		 *   RW_PROX_WANT_BRIGHT      (1): DetectionMode==3 ("pocket", wake-unocclude)    -> wake_dark=0
		 *   RW_PROX_WANT_NONE        (0): all standby/idle modes                         -> release ref
		 */
		{
			uint32_t want_prox = want_hz[RW_VHID_SLOT_PROX];
			uint32_t applied = 0u;
			if (want_prox != active_prox) {
				uint32_t en = rw_sensors_prox_ctl_enable_for_transition(active_prox, want_prox);
				uint32_t wd = rw_sensors_prox_ctl_wake_dark(want_prox);
				int prc = rw_imu_ioctl_ctl(fd, RW_SNSIOC_PROX_CTL, en, wd, &applied);
				if (want_prox == RW_PROX_WANT_NONE || prc == 0) {
					uint32_t prev_prox = active_prox;
					if (want_prox == RW_PROX_WANT_NONE) {
						if (rw_sensors_prox_needs_far_reset(prev_prox, want_prox,
						    __atomic_load_n(&g_prox_last_near, __ATOMIC_ACQUIRE) != 0u)) {
							rw_dispatch_prox_state(false, 0ULL);
						}
					} else if (prev_prox == RW_PROX_WANT_NONE && (applied & 1u) != 0u) {
						rw_dispatch_prox_state((applied & 2u) != 0u, 0ULL);
					}
					say("[redwood26-sensors] prox mode=%u->%u\n", prev_prox, want_prox);
					active_prox = want_prox;
					prox_keep = 0u;
				} else {
					ctl_failed = true;
				}
			} else if (active_prox != RW_PROX_WANT_NONE &&
			    (!any_imu || wake_rearm || ++prox_keep >= (empty_streak >= RW_IMU_EMPTY_MID_STREAK ? 8u : 100u))) {
				(void)rw_imu_ioctl_ctl(fd, RW_SNSIOC_PROX_CTL, 2u,
				    rw_sensors_prox_ctl_wake_dark(active_prox), NULL);
				prox_keep = 0u;
			}
			if (active_prox != RW_PROX_WANT_NONE) {
				any_active = true;
			}
		}

		if (!any_active) {
			empty_streak = 0u;
			burst_catchup = 0u;
			if (ctl_failed) {
				usleep(200000u);
			}
			continue;
		}

		bool got_samples = false;
		bool any_full = false;
		bool moved_now = false;
		uint32_t max_eff_hz = 0u;
		for (unsigned i = 0u; i < RW_VHID_SLOT_HW_COUNT; i++) {
			if (active_hz[i] > max_eff_hz) {
				max_eff_hz = active_hz[i];
			}
		}
		for (unsigned i = 0u; i < RW_VHID_SLOT_HW_COUNT; i++) {
			struct rw_imu_batch batch;
			fn_ev_create_motion3_t mk = (i == RW_VHID_SLOT_ACCEL) ? g_hid_api.ev_accel :
			    (i == RW_VHID_SLOT_GYRO) ? g_hid_api.ev_gyro : g_hid_api.ev_compass;
			bool poll_still_accel = (in_still && i == RW_VHID_SLOT_ACCEL);
			if (active_hz[i] == 0u && !poll_still_accel) {
				continue;
			}
			memset(&batch, 0, sizeof(batch));
			batch.since_seq = since_seq[i];
			if (ioctl(fd, kBatchCmd[i], &batch) != 0) {
				continue;
			}
			since_seq[i] = batch.since_seq;
			if (batch.count > RW_IMU_BATCH_MAX) {
				batch.count = RW_IMU_BATCH_MAX;
			}
			if (batch.count > 0u) {
				got_samples = true;
				if (!poll_still_accel && batch.count == RW_IMU_BATCH_MAX) {
					any_full = true;
				}
			}
			if (!poll_still_accel && rw_sensors_imu_rearm_step(&slot_empty[i], batch.count > 0u)) {
				(void)rw_imu_ioctl_ctl(fd, kCtlCmd[i], 2u, active_hz[i], NULL);
			}
			for (uint32_t k = 0u; k < batch.count; k++) {
				const struct rw_imu_sample *s = &batch.samples[k];
				uint64_t raw_ts = s->timestamp_abs ? s->timestamp_abs : mach_absolute_time();
				uint64_t ts = rw_sensors_mono_ts(raw_ts, raw_ts, &last_ts[i]);
				double div = (i == RW_VHID_SLOT_ACCEL) ? -1000.0 : 1000.0;
				double x = (double)s->v0 / div;
				double y = (double)s->v1 / div;
				double z = (double)s->v2 / div;

				if (can_still) {
					if (i == RW_VHID_SLOT_ACCEL &&
					    rw_sensors_still_observe_accel(&still, s->v0, s->v1, s->v2)) {
						moved_now = true;
					} else if (i == RW_VHID_SLOT_GYRO &&
					    rw_sensors_still_observe_gyro(&still, s->v0, s->v1, s->v2)) {
						moved_now = true;
					}
				}
				if (i == RW_VHID_SLOT_ACCEL && want_hz[RW_VHID_SLOT_FUSION] != 0u) {
					rw_fusion6_feed_accel(&fusion, s->v0, s->v1, s->v2);
				}
				if (poll_still_accel && !moved_now && k + 1u < batch.count) {
					continue; /* Stationary 250 ms batch: emit only latest keepalive sample */
				}
				if (want_hz[i] != 0u && svcs[i] != NULL && mk != NULL) {
					uint32_t dhz = (poll_still_accel && !moved_now) ? 4u : want_hz[i];
					if (moved_now || rw_sensors_dispatch_due(ts, &last_disp_ts[i], dhz, tb.numer, tb.denom)) {
						rw_dispatch_hid(svcs[i], mk(NULL, ts, x, y, z, 0u));
					}
				}
				{
					bool still_fus = (poll_still_accel && !moved_now);
					if ((i == RW_VHID_SLOT_GYRO || still_fus) && want_hz[RW_VHID_SLOT_FUSION] != 0u &&
					    svcs[RW_VHID_SLOT_FUSION] != NULL && g_hid_api.ev_vendor != NULL) {
						struct rw_spu_fusion_report_v3 rep;
						float dt_s = still_fus ? 0.02f : rw_sensors_fusion_dt_s(fusion.last_ts_abs, ts,
						    active_hz[RW_VHID_SLOT_GYRO], tb.numer, tb.denom);
						uint32_t fhz = still_fus ? 4u : want_hz[RW_VHID_SLOT_FUSION];
						fusion.last_ts_abs = ts;
						rw_fusion6_step_gyro(&fusion, still_fus ? 0 : s->v0,
						    still_fus ? 0 : s->v1, still_fus ? 0 : s->v2, dt_s, &rep);
						if (rw_sensors_dispatch_due(ts, &last_disp_ts[RW_VHID_SLOT_FUSION],
						    fhz, tb.numer, tb.denom)) {
							rw_dispatch_hid(svcs[RW_VHID_SLOT_FUSION],
							    g_hid_api.ev_vendor(NULL, ts, RW_HID_PAGE_APPLE_SENSOR,
							        RW_HID_USAGE_FUSION, 0u, (const uint8_t *)&rep,
							        (CFIndex)sizeof(rep), 0u));
						}
					}
				}
			}
		}
		if (in_still && moved_now) {
			/* Instant wakeup out of stationary standby: re-acquire full want_hz immediately */
			empty_streak = 0u;
			burst_catchup = 0u;
			continue;
		}
		if (rw_sensors_burst_should_catchup(any_full, &burst_catchup)) {
			empty_streak = 0u;
			continue;
		}
		{
			uint32_t sleep_us = rw_sensors_pump_sleep_us(&empty_streak, any_imu,
			    got_samples, active_prox != RW_PROX_WANT_NONE);
			if (got_samples && any_imu) {
				uint32_t active_us = rw_sensors_active_poll_us(max_eff_hz, in_still);
				if (can_still) {
					(void)rw_sensors_still_advance(&still, active_us / 1000u, moved_now);
					if (!in_still && still.stationary) {
						continue; /* Release kernel high-rate refs immediately upon entering stationary */
					}
				}
				sleep_us = active_us;
			} else if (in_still && sleep_us < RW_IMU_POLL_STATIONARY_US) {
				sleep_us = RW_IMU_POLL_STATIONARY_US;
			}
			if (sleep_us <= RW_IMU_POLL_LOW_RATE_US) {
				usleep(sleep_us);
			} else {
				pthread_mutex_lock(&g_imu_lock);
				g_imu_rearm_hint = any_imu && !in_still;
				if (seen_gen == g_imu_gen) {
#if defined(__APPLE__)
					struct timespec rel_ts;
					rel_ts.tv_sec = (time_t)(sleep_us / 1000000u);
					rel_ts.tv_nsec = (long)((sleep_us % 1000000u) * 1000u);
					(void)pthread_cond_timedwait_relative_np(&g_imu_cond, &g_imu_lock, &rel_ts);
#else
					struct timespec abs_ts;
					clock_gettime(CLOCK_REALTIME, &abs_ts);
					uint64_t nsec = (uint64_t)abs_ts.tv_nsec + (uint64_t)sleep_us * 1000ULL;
					abs_ts.tv_sec += (time_t)(nsec / 1000000000ULL);
					abs_ts.tv_nsec = (long)(nsec % 1000000000ULL);
					(void)pthread_cond_timedwait(&g_imu_cond, &g_imu_lock, &abs_ts);
#endif
				}
				g_imu_rearm_hint = false;
				pthread_mutex_unlock(&g_imu_lock);
			}
		}
	}
	close(fd);
	return NULL;
}

static id
rw_get_bkhid_system_iface(void)
{
	Class cls = objc_getClass("BKHIDSystemInterface");
	SEL s_shared = sel_registerName("sharedInstance");

	if (cls == Nil || !rw_responds((id)cls, s_shared)) {
		return nil;
	}
	return ((id (*)(Class, SEL))objc_msgSend)(cls, s_shared);
}

static uint64_t
rw_read_notify_state(int *tok, const char *name)
{
	uint64_t st = 0;

	if (*tok == NOTIFY_TOKEN_INVALID) {
		if (notify_register_check(name, tok) != NOTIFY_STATUS_OK) {
			*tok = NOTIFY_TOKEN_INVALID;
			return 0;
		}
	}
	(void)notify_get_state(*tok, &st);
	return st;
}

static void *
rw_sensors_bridge_thread(void *arg)
{
	IOHIDEventSystemClientRef hid_client = NULL;
	IOHIDServiceClientRef motion_svc = NULL;
	SEL s_system = sel_registerName("system");
	SEL s_recv_orient = sel_registerName("hidSystem:receivedUpdatedDeviceOrientation:");
	int fd = -1;
	int raw_tok = NOTIFY_TOKEN_INVALID;
	int eff_tok = NOTIFY_TOKEN_INVALID;
	unsigned orient_sent = 0u;
	id hid_iface = nil;
	pthread_t imu_thr;

	(void)arg;
	pthread_setname_np("redwood sensors");
	/* Let backboardd startHIDSystem and libredwood26 touch/button services settle first */
	sleep(4);

	for (int tries = 0; tries < 60 && fd < 0; tries++) {
		fd = open(RW_SENSORS_DEVICE_PATH, O_RDONLY);
		if (fd < 0) {
			usleep(500000u);
		}
	}
	if (fd < 0) {
		say("[redwood26-sensors] open(%s) err=%d\n", RW_SENSORS_DEVICE_PATH, errno);
		return NULL;
	}

	for (int tries = 0; tries < 75 && hid_iface == nil; tries++) {
		void *pool = objc_autoreleasePoolPush();
		hid_iface = rw_get_bkhid_system_iface();
		objc_autoreleasePoolPop(pool);
		if (hid_iface == nil) {
			usleep(200000u);
		}
	}

	rw_resolve_hid_api(&g_hid_api);
	hid_client = rw_create_sensor_vhid_services(&g_hid_api);
	motion_svc = g_vhid_ctxs[RW_VHID_SLOT_ACCEL].svc;
	if (hid_client != NULL && pthread_create(&imu_thr, NULL, rw_imu_pump_thread, NULL) == 0) {
		pthread_detach(imu_thr);
	}
	say("[redwood26-sensors] ready dev=%d vhid=%p/%p/%p/%p prox=%p\n",
	    fd, (void *)g_vhid_ctxs[RW_VHID_SLOT_ACCEL].svc,
	    (void *)g_vhid_ctxs[RW_VHID_SLOT_GYRO].svc,
	    (void *)g_vhid_ctxs[RW_VHID_SLOT_MAG].svc,
	    (void *)g_vhid_ctxs[RW_VHID_SLOT_FUSION].svc,
	    (void *)g_vhid_ctxs[RW_VHID_SLOT_PROX].svc);
	(void)hid_client;

	for (;;) {
		struct rw_sensor_dev_event ev;
		ssize_t nr = read(fd, &ev, sizeof(ev));

		if (nr < 0) {
			if (errno == EINTR) {
				continue;
			}
			say("[redwood26-sensors] read err=%d\n", errno);
			break;
		}
		if (nr != (ssize_t)sizeof(ev)) {
			if (nr == 0) {
				break;
			}
			continue;
		}

		if (ev.type == RW_SENSOR_EVT_ALS || ev.type == RW_SENSOR_EVT_ORIENTATION) {
			pthread_mutex_lock(&g_imu_lock);
			if (g_imu_rearm_hint) {
				g_imu_rearm_hint = false;
				g_imu_gen++;
				pthread_cond_signal(&g_imu_cond);
			}
			pthread_mutex_unlock(&g_imu_lock);
		}
		if (ev.type == RW_SENSOR_EVT_ORIENTATION) {
			uint32_t orient = ev.flags & 0xFFu;
			bool is_test = (ev.flags & RW_SENSOR_FLAG_TEST) != 0u;
			const char *via = "none";
			void *pool;

			if (!rw_sensors_is_valid_orient(orient)) {
				continue;
			}
			pool = objc_autoreleasePoolPush();
			if (hid_iface == nil) {
				hid_iface = rw_get_bkhid_system_iface();
			}
			if (hid_iface != nil && rw_responds(hid_iface, s_recv_orient)) {
				id sys = rw_responds(hid_iface, s_system) ?
				    ((id (*)(id, SEL))objc_msgSend)(hid_iface, s_system) : nil;
				((void (*)(id, SEL, id, long long))objc_msgSend)(
				    hid_iface, s_recv_orient, sys, (long long)orient);
				via = "BKHIDSystemInterface";
			} else if (motion_svc != NULL && g_hid_api.ev_orient_usage != NULL) {
				uint32_t usage = rw_sensors_orient_to_hid_usage(orient);
				uint64_t ts = ev.timestamp_abs ? ev.timestamp_abs : mach_absolute_time();
				rw_dispatch_hid(motion_svc, g_hid_api.ev_orient_usage(NULL, ts, usage, 0u));
				via = "IOHIDVirtualService";
			}
			objc_autoreleasePoolPop(pool);

			orient_sent++;
			if (is_test || orient_sent <= 12u || (orient_sent % 16u) == 0u) {
				usleep(20000u); /* let BKOrientationManager._notifyQueue publish states */
				uint64_t raw_st = rw_read_notify_state(&raw_tok, "com.apple.backboardd.rawOrientation");
				uint64_t eff_st = rw_read_notify_state(&eff_tok, "com.apple.backboardd.orientation");
				say("[redwood26-sensors] orient=%u (%s%s) via=%s raw=%llu eff=%llu (#%u)\n",
				    orient, rw_sensors_orient_label(orient), is_test ? ",test" : "",
				    via, (unsigned long long)raw_st, (unsigned long long)eff_st, orient_sent);
			}
		} else if (ev.type == RW_SENSOR_EVT_ACCEL) {
			if (motion_svc != NULL && g_hid_api.ev_accel != NULL) {
				uint64_t ts = ev.timestamp_abs ? ev.timestamp_abs : mach_absolute_time();
				rw_dispatch_hid(motion_svc, g_hid_api.ev_accel(NULL, ts,
				    rw_sensors_mg_to_apple_g(ev.v0),
				    rw_sensors_mg_to_apple_g(ev.v1),
				    rw_sensors_mg_to_apple_g(ev.v2), 0u));
			}
		} else if (ev.type == RW_SENSOR_EVT_PROX) {
			rw_dispatch_prox_state((ev.flags & 1u) != 0u, ev.timestamp_abs);
		}
	}

	close(fd);
	return NULL;
}

/* ---- SpringBoard half: 23G90 SBTraitsEmbeddedDisplayPipelineManager boot-order & sync fix ---- */

typedef void (*fn_sb_setup_pipeline_t)(id, SEL, id);
static fn_sb_setup_pipeline_t g_orig_sb_setup_pipeline = NULL;
static id g_sb_pipeline = nil;
static bool g_sb_bc_observer_added = false;
static bool g_sb_notify_armed = false;
static int g_sb_raw_tok = NOTIFY_TOKEN_INVALID;
static unsigned g_sb_raw_seen = 0u;

static void *
rw_ivar_ptr(id obj, const char *ivar_name)
{
	Ivar iv;

	if (obj == nil || ivar_name == NULL) {
		return NULL;
	}
	iv = class_getInstanceVariable(object_getClass(obj), ivar_name);
	return (iv != NULL) ? ((char *)obj + ivar_getOffset(iv)) : NULL;
}

static bool
rw_ivar_read_bool(id obj, const char *ivar_name, int *out_val)
{
	const uint8_t *p = (const uint8_t *)rw_ivar_ptr(obj, ivar_name);
	if (p == NULL || out_val == NULL) {
		return false;
	}
	*out_val = (*p) ? 1 : 0;
	return true;
}

static bool
rw_ivar_write_bool(id obj, const char *ivar_name, uint8_t val)
{
	uint8_t *p = (uint8_t *)rw_ivar_ptr(obj, ivar_name);
	if (p == NULL) {
		return false;
	}
	*p = val ? 1u : 0u;
	return true;
}

static id
rw_ivar_read_id(id obj, const char *ivar_name)
{
	id *p = (id *)rw_ivar_ptr(obj, ivar_name);
	return (p != NULL) ? *p : nil;
}

static id
rw_sb_backlight_controller(void)
{
	Class cls = objc_getClass("SBBacklightController");
	SEL s_shared = sel_registerName("sharedInstanceIfExists");

	if (cls == Nil || !rw_responds((id)cls, s_shared)) {
		return nil;
	}
	return ((id (*)(Class, SEL))objc_msgSend)(cls, s_shared);
}

struct rw_sb_state_snap {
	int bc_on;
	int ivar_bk;
	int acc_en;
	int val_defer;
	int sys_defer;
	id bc;
};

static int
rw_call_bool(id obj, const char *sel_name)
{
	SEL s = sel_registerName(sel_name);
	if (obj == nil || !rw_responds(obj, s)) {
		return -1;
	}
	return ((BOOL (*)(id, SEL))objc_msgSend)(obj, s) ? 1 : 0;
}

static void
rw_sb_capture_state(id pipeline, struct rw_sb_state_snap *st)
{
	id val_obj;

	st->bc = rw_sb_backlight_controller();
	st->bc_on = rw_call_bool(st->bc, "screenIsOn");
	st->ivar_bk = -1;
	(void)rw_ivar_read_bool(pipeline, "_backlightIsOn", &st->ivar_bk);
	st->acc_en = rw_call_bool(rw_ivar_read_id(pipeline, "_accelerometer"), "orientationEventsEnabled");
	st->val_defer = -1;
	val_obj = rw_ivar_read_id(pipeline, "_orientationLockInputsValidator");
	if (val_obj != nil) {
		(void)rw_ivar_read_bool(val_obj, "_prefersDeferringOrientationUpdates", &st->val_defer);
	}
	st->sys_defer = rw_call_bool(rw_ivar_read_id(pipeline, "_systemOrientationLockManager"),
	    "isCurrentlyDeferringOrientationUpdates");
}

static void
rw_sb_forward_raw_cb(void *ctx)
{
	void *pool = objc_autoreleasePoolPush();
	id pl = g_sb_pipeline;
	id acc = rw_ivar_read_id(pl, "_accelerometer");
	SEL s_did = sel_registerName("accelerometer:didChangeDeviceOrientation:");
	if (pl != nil && rw_responds(pl, s_did)) {
		((void (*)(id, SEL, id, long long))objc_msgSend)(
		    pl, s_did, acc, (long long)(uintptr_t)ctx);
	}
	objc_autoreleasePoolPop(pool);
}

static uint32_t
rw_sb_sync_pipeline(id pipeline, const char *reason, uint32_t raw_orient, bool verbose)
{
	struct rw_sb_state_snap st;
	uint32_t act;
	SEL s_add_obs = sel_registerName("addObserver:");
	SEL s_upd_en = sel_registerName("_updateOrientationEventsEnabledState");
	SEL s_upd_def = sel_registerName("_updateOrientationInputsDeferralAnimated:");

	if (pipeline == nil) {
		return 0u;
	}
	rw_sb_capture_state(pipeline, &st);
	if (st.bc != nil && !g_sb_bc_observer_added) {
		if (rw_responds(st.bc, s_add_obs)) {
			((void (*)(id, SEL, id))objc_msgSend)(st.bc, s_add_obs, pipeline);
		}
		g_sb_bc_observer_added = true;
	}
	act = rw_sb_orient_sync_actions(st.bc_on, st.ivar_bk, st.acc_en,
	    st.val_defer, st.sys_defer, raw_orient);
	if ((act & RW_SB_ACT_SYNC_IVAR) != 0u) {
		(void)rw_ivar_write_bool(pipeline, "_backlightIsOn", (uint8_t)(st.bc_on ? 1 : 0));
	}
	if ((act & RW_SB_ACT_UPDATE_STATE) != 0u) {
		if (rw_responds(pipeline, s_upd_en)) {
			((void (*)(id, SEL))objc_msgSend)(pipeline, s_upd_en);
		}
		if (rw_responds(pipeline, s_upd_def)) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(pipeline, s_upd_def, NO);
		}
	}
	if ((act & RW_SB_ACT_FORWARD_RAW) != 0u) {
		dispatch_after_f(dispatch_time(DISPATCH_TIME_NOW, 60LL * NSEC_PER_MSEC),
		    dispatch_get_main_queue(), (void *)(uintptr_t)raw_orient, rw_sb_forward_raw_cb);
	}
	if (verbose || act != 0u) {
		say("[redwood26-sensors-sb] %s bc=%d iv=%d acc=%d act=%#x\n",
		    reason, st.bc_on, st.ivar_bk, st.acc_en, act);
	}
	return act;
}

static void
rw_sb_resync_cb(void *ctx)
{
	void *pool = objc_autoreleasePoolPush();
	uint64_t raw = 0;
	if (g_sb_raw_tok != NOTIFY_TOKEN_INVALID) {
		(void)notify_get_state(g_sb_raw_tok, &raw);
	}
	(void)rw_sb_sync_pipeline(g_sb_pipeline, (const char *)ctx, (uint32_t)raw, false);
	objc_autoreleasePoolPop(pool);
}

static void
rw_sb_arm_raw_orientation_observer(void)
{
	if (g_sb_notify_armed) {
		return;
	}
	if (notify_register_dispatch("com.apple.backboardd.rawOrientation", &g_sb_raw_tok,
	    dispatch_get_main_queue(), ^(int tok) {
		void *pool = objc_autoreleasePoolPush();
		uint64_t raw = 0;
		id pl = g_sb_pipeline;

		(void)notify_get_state(tok, &raw);
		g_sb_raw_seen++;
		if (pl != nil) {
			uint32_t act = rw_sb_sync_pipeline(pl, "notify", (uint32_t)raw, false);
			if (g_sb_raw_seen <= 8u || (g_sb_raw_seen % 16u) == 0u) {
				say("[redwood26-sensors-sb] raw=%llu(%s) act=%#x\n",
				    (unsigned long long)raw, rw_sensors_orient_label((uint32_t)raw), act);
			}
		}
		objc_autoreleasePoolPop(pool);
	}) == NOTIFY_STATUS_OK) {
		g_sb_notify_armed = true;
	}
}

static void
rw_sb_setup_default_pipeline_hook(id self, SEL _cmd, id arbiter)
{
	if (g_orig_sb_setup_pipeline != NULL) {
		g_orig_sb_setup_pipeline(self, _cmd, arbiter);
	}
	g_sb_pipeline = self;
	g_sb_bc_observer_added = (rw_sb_backlight_controller() != nil);
	(void)rw_sb_sync_pipeline(self, "setup", 0u, true);
	rw_sb_arm_raw_orientation_observer();
	dispatch_after_f(dispatch_time(DISPATCH_TIME_NOW, 2LL * NSEC_PER_SEC),
	    dispatch_get_main_queue(), (void *)"boot+2s", rw_sb_resync_cb);
	dispatch_after_f(dispatch_time(DISPATCH_TIME_NOW, 6LL * NSEC_PER_SEC),
	    dispatch_get_main_queue(), (void *)"boot+6s", rw_sb_resync_cb);
}

static bool
rw_sb_install_traits_hook(void)
{
	Class cls = objc_getClass("SBTraitsEmbeddedDisplayPipelineManager");
	SEL sel = sel_registerName("setupDefaultPipelineForArbiter:");
	Method m;

	if (cls == Nil) {
		return false;
	}
	m = class_getInstanceMethod(cls, sel);
	if (m == NULL) {
		return false;
	}
	g_orig_sb_setup_pipeline = (fn_sb_setup_pipeline_t)method_setImplementation(
	    m, (IMP)rw_sb_setup_default_pipeline_hook);
	return g_orig_sb_setup_pipeline != NULL;
}

/* ---- B1 (trial-119): backboardd early EDR 1.0x clamp (eliminates RGB 235->255 launch brightness flash) ---- */
static volatile int g_bb_edr_enabled;
static volatile int g_bb_edr_cbedr_hooked;
static volatile int g_bb_edr_proxy_hooked;

typedef id (*fn_cbedr_init_t)(id, SEL, unsigned long, float, float);
typedef void (*fn_cb_set_f_t)(id, SEL, float);
typedef float (*fn_cb_get_f_t)(id, SEL);
typedef float (*fn_cb_map_f_t)(id, SEL, float);

static SEL g_bb_sel[8];
static IMP g_bb_orig[8];

static IMP
rw_bb_find_orig(SEL cmd, unsigned lo, unsigned hi)
{
	for (unsigned i = lo; i < hi; i++) {
		if (g_bb_sel[i] == cmd) {
			return g_bb_orig[i];
		}
	}
	return NULL;
}

static id
rw_bb_cbedr_init_hook(id self, SEL _cmd, unsigned long policy, float pot, float ref)
{
	fn_cbedr_init_t orig = (fn_cbedr_init_t)g_bb_orig[0];
	pot = rw_bb_clamp_edr_headroom(pot);
	ref = rw_bb_clamp_edr_headroom(ref);
	return orig != NULL ? orig(self, _cmd, policy, pot, ref) : self;
}

static float
rw_bb_cbedr_avail_hook(id self, SEL _cmd)
{
	fn_cb_get_f_t orig = (fn_cb_get_f_t)g_bb_orig[1];
	return rw_bb_clamp_edr_headroom(orig != NULL ? orig(self, _cmd) : 1.0f);
}

static float
rw_bb_map_f_hook(id self, SEL _cmd, float h)
{
	fn_cb_map_f_t orig = (fn_cb_map_f_t)rw_bb_find_orig(_cmd, 2u, 4u);
	float r = orig != NULL ? orig(self, _cmd, rw_bb_clamp_edr_headroom(h)) : 1.0f;
	return rw_bb_clamp_edr_headroom(r);
}

static void
rw_bb_set_f_hook(id self, SEL _cmd, float h)
{
	fn_cb_set_f_t orig = (fn_cb_set_f_t)rw_bb_find_orig(_cmd, 4u, 8u);
	if (orig != NULL) {
		orig(self, _cmd, rw_bb_clamp_edr_headroom(h));
	}
}

static int
rw_bb_install_range(Class cls, unsigned lo, unsigned hi)
{
	static const char * const kSels[8] = {
		"initWithRampPolicy:potentialHeadroom:andReferenceHeadroom:",
		"availableHeadroom",
		"clampHeadroom:",
		"cappedHeadroomFromUncapped:",
		"setMaxHeadroom:",
		"setHeadroom:",
		"setPotentialHeadroom:",
		"setReferenceHeadroom:",
	};
	int mask = 0;

	for (unsigned i = lo; i < hi; i++) {
		SEL s = sel_registerName(kSels[i]);
		Method m = class_getInstanceMethod(cls, s);
		IMP repl = (i == 0u) ? (IMP)rw_bb_cbedr_init_hook :
		           (i == 1u) ? (IMP)rw_bb_cbedr_avail_hook :
		           (i < 4u)  ? (IMP)rw_bb_map_f_hook : (IMP)rw_bb_set_f_hook;
		IMP cur;

		if (m == NULL) {
			continue;
		}
		cur = method_getImplementation(m);
		if (cur != repl) {
			g_bb_sel[i] = s;
			if (g_bb_orig[i] == NULL) {
				g_bb_orig[i] = cur;
			}
			__sync_synchronize();
			method_setImplementation(m, repl);
		}
		mask |= (1 << (i - lo));
	}
	return mask;
}

static void
rw_bb_apply_edr_hooks(void)
{
	if (!g_bb_edr_enabled) {
		return;
	}
	if (!g_bb_edr_cbedr_hooked) {
		Class c = objc_getClass("CBEDR");
		if (c != Nil && __sync_bool_compare_and_swap(&g_bb_edr_cbedr_hooked, 0, 1)) {
			say("[redwood26-sensors] edr CBEDR=%#x\n", rw_bb_install_range(c, 0u, 5u));
		}
	}
	if (!g_bb_edr_proxy_hooked) {
		Class p = objc_getClass("CBBrightnessProxyCA");
		if (p != Nil && __sync_bool_compare_and_swap(&g_bb_edr_proxy_hooked, 0, 1)) {
			say("[redwood26-sensors] edr Proxy=%#x\n", rw_bb_install_range(p, 5u, 8u));
		}
	}
}

static void
rw_bb_edr_image_added(const struct mach_header *mh, intptr_t slide)
{
	(void)mh;
	(void)slide;
	rw_bb_apply_edr_hooks();
}

static void
rw_bb_init_edr_clamp(void)
{
	static const char * const kEnv[5][2] = {
		{ "CA_DISPLAY_EDR_HEADROOM",     "1" },
		{ "CA_FRAMEBUFFER_EDR_HEADROOM", "1" },
		{ "CA_FP16_MIN_HEADROOM",        "1e30" },
		{ "CA_ALLOW_EDR_MIRRORING",      "0" },
		{ "CA_USE_IOMFB_EDRFACTOR",      "0" },
	};
	if (rw_bb_edr_clamp_disabled(getenv("RW_ALLOW_EDR"))) {
		return;
	}
	for (unsigned i = 0u; i < 5u; i++) {
		setenv(kEnv[i][0], kEnv[i][1], 1);
	}
	g_bb_edr_enabled = 1;
	rw_bb_apply_edr_hooks();
	_dyld_register_func_for_add_image(rw_bb_edr_image_added);
}

__attribute__((constructor))
static void
redwood26_sensors_init(void)
{
	const char *name = getprogname();
	uint32_t role = rw_sensors_process_role(name);
	pthread_t thr;

	if (role == RW_SENSORS_ROLE_BACKBOARDD) {
		say("[redwood26-sensors] t114v2+b1 companion loaded in backboardd\n");
		rw_bb_init_edr_clamp();
		if (pthread_create(&thr, NULL, rw_sensors_bridge_thread, NULL) == 0) {
			pthread_detach(thr);
		}
	} else if (role == RW_SENSORS_ROLE_SPRINGBOARD) {
		bool hooked = rw_sb_install_traits_hook();
		say("[redwood26-sensors] t114v2+b1 companion loaded in SpringBoard (traits_hook=%d)\n",
		    hooked ? 1 : 0);
	}
}

#if defined(__clang__)
#pragma clang attribute pop
#endif

#endif /* !RW_SENSORS_BRIDGE_HOST_TEST */
'''


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def zlib_size(p: Path) -> int:
    return len(zlib.compress(p.read_bytes(), 9))


def run(cmd, **kwargs):
    print("$", " ".join(str(x) for x in cmd))
    return subprocess.run(cmd, env=BUILD_ENV, check=True, **kwargs)


def main() -> int:
    ap = argparse.ArgumentParser(description="Build & sign libredwood26_sensors.dylib (backboardd companion)")
    ap.add_argument("--out-dylib", type=Path, default=DEFAULT_OUT_DYLIB, help="Output dylib path")
    ap.add_argument("--emit-c", type=Path, default=None, help="Optional path to save generated C source")
    args = ap.parse_args()

    out_dylib: Path = args.out_dylib
    out_dylib.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="sensors_bridge_t114_") as td:
        src_c = Path(td) / "sensors_bridge_t114.c"
        src_c.write_text(SENSORS_BRIDGE_T114_C, encoding="utf-8", newline="\n")
        if args.emit_c is not None:
            args.emit_c.parent.mkdir(parents=True, exist_ok=True)
            args.emit_c.write_text(SENSORS_BRIDGE_T114_C, encoding="utf-8", newline="\n")

        run([
            "xnu-clang", "-arch", "arm64e",
            "-isysroot", str(IOS_SDK),
            "-miphoneos-version-min=17.0",
            "-Oz", "-fno-math-errno", "-fvisibility=hidden", "-fmerge-all-constants",
            "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
            "-fblocks", "-dynamiclib", "-Wl,-dead_strip",
            "-Wall", "-Wextra", "-Wformat=2", "-Werror",
            "-install_name", "/redwood/lib/libredwood26_sensors.dylib",
            "-framework", "CoreFoundation",
            "-lobjc",
            "-o", str(out_dylib),
            str(src_c),
        ])

    run(["strip", "-x", str(out_dylib)])
    run(["codesign", "-f", "-s", "-", str(out_dylib)])
    run(["codesign", "-v", str(out_dylib)])
    os.chmod(out_dylib, 0o755)

    otool_l = subprocess.run(["otool", "-L", str(out_dylib)], env=BUILD_ENV, capture_output=True, text=True, check=True).stdout
    nm_u = subprocess.run(["nm", "-u", str(out_dylib)], env=BUILD_ENV, capture_output=True, text=True, check=True).stdout
    strings_out = subprocess.run(["strings", str(out_dylib)], env=BUILD_ENV, capture_output=True, text=True, check=True).stdout

    print("\n--- otool -L ---")
    print(otool_l.strip())
    print("\n--- nm -u ---")
    print(nm_u.strip())

    # Strict symbol, install_name & selector audits (verified against 23G90__iPhone18,1 backboardd + SpringBoard)
    assert "/redwood/lib/libredwood26_sensors.dylib" in otool_l
    for forbidden in ("IOKit.framework", "SpringBoard.framework", "BackBoardServices.framework", "UIKitCore.framework", "CoreBrightness.framework", "QuartzCore.framework"):
        assert forbidden not in otool_l, f"Must NOT hard-link private framework {forbidden} (use ObjC runtime/dlsym)"
    for tok in (
        "backboardd",
        "SpringBoard",
        "/dev/redwood-sensors",
        "BKHIDSystemInterface",
        "hidSystem:receivedUpdatedDeviceOrientation:",
        "IOHIDVirtualServiceClientCreateWithCallbacks",
        "IOHIDEventCreateDeviceOrientationEventWithUsage",
        "IOHIDEventCreateAccelerometerEvent",
        "IOHIDEventCreateGyroEvent",
        "IOHIDEventCreateCompassEvent",
        "IOHIDEventCreateVendorDefinedEvent",
        "IOHIDEventCreateProximtyEvent",
        "Redwood gyro",
        "Redwood compass",
        "Redwood fusion",
        "Redwood proximity",
        "Placement",
        "NeedsHostState",
        "DetectionMode",
        "ProximityDetectionMode",
        "ReportInterval",
        "com.apple.backboardd.rawOrientation",
        "com.apple.backboardd.orientation",
        "SBTraitsEmbeddedDisplayPipelineManager",
        "setupDefaultPipelineForArbiter:",
        "_updateOrientationEventsEnabledState",
        "_updateOrientationInputsDeferralAnimated:",
        "SBBacklightController",
        "accelerometer:didChangeDeviceOrientation:",
        "CA_DISPLAY_EDR_HEADROOM",
        "CA_FRAMEBUFFER_EDR_HEADROOM",
        "CA_USE_IOMFB_EDRFACTOR",
        "RW_ALLOW_EDR",
        "CBEDR",
        "CBBrightnessProxyCA",
        "initWithRampPolicy:potentialHeadroom:andReferenceHeadroom:",
        "setPotentialHeadroom:",
        "cappedHeadroomFromUncapped:",
    ):
        assert tok in strings_out, f"Missing expected token in dylib: {tok}"

    sz = out_dylib.stat().st_size
    zsz = zlib_size(out_dylib)
    sha = sha256_file(out_dylib)
    print(f"\nBUILT {out_dylib}: raw={sz} B, zlib={zsz} B (target < {TARGET_ZLIB_BYTES} B, hard cap < {MAX_ZLIB_BYTES} B), sha256={sha}")
    assert zsz < MAX_ZLIB_BYTES, f"Compressed dylib too large: {zsz} B >= {MAX_ZLIB_BYTES} B"
    print("LIBREDWOOD26_SENSORS_T114_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
