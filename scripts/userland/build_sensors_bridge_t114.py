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
MAX_ZLIB_BYTES = 10240
TARGET_ZLIB_BYTES = 8192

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
	switch (orient) {
	case 1u: return "portrait";
	case 2u: return "upside_down";
	case 3u: return "land_left";
	case 4u: return "land_right";
	default: return "unknown";
	}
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
static inline bool
rw_bb_edr_clamp_disabled(const char *env_val)
{
	if (env_val == NULL || env_val[0] == '\0') {
		return false;
	}
	return strcmp(env_val, "1") == 0 || strcmp(env_val, "true") == 0 ||
	       strcmp(env_val, "TRUE") == 0 || strcmp(env_val, "yes") == 0;
}

static inline float
rw_bb_clamp_edr_headroom(float h)
{
	if (!(h == h) || h <= 0.0f || h > 1.0f) {
		return 1.0f;
	}
	return h;
}

#ifndef RW_SENSORS_BRIDGE_HOST_TEST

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
	fn_ev_set_int_t            ev_set_int;
};

#define RW_VHID_SLOT_ACCEL              0u
#define RW_VHID_SLOT_GYRO               1u
#define RW_VHID_SLOT_MAG                2u
#define RW_VHID_SLOT_COUNT              3u

struct rw_vhid_svc_ctx {
	CFMutableDictionaryRef properties;
	volatile bool          opened;
	uint32_t               slot;
	uint32_t               min_hz;
	uint32_t               max_hz;
	uint32_t               report_interval_us;
	uint32_t               desired_hz;
	bool                   reporting_enabled;
	IOHIDServiceClientRef  svc;
};

#define RW_HID_CLIENT_SIMPLE            4
#define RW_HID_CLIENT_RATE_CONTROLLED   3
#define RW_HID_PAGE_APPLE_VENDOR        0xFF00
#define RW_HID_PAGE_APPLE_SENSOR        0xFF0C  /* CLIoHidInterface {65292, 4} Magnetometer/Compass */
#define RW_HID_USAGE_MOTION             0x0003  /* BKOrientationManager + CLIoHidInterface/ARIOMotionSensor Accel */
#define RW_HID_USAGE_GYRO               0x0009  /* CLIoHidInterface + ARIOMotionSensor Gyro */
#define RW_HID_USAGE_COMPASS            0x0004  /* CLIoHidInterface Compass/Magnetometer */
#define RW_HID_FIELD_IS_BUILT_IN        0x0004u

static pthread_mutex_t g_imu_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_imu_cond = PTHREAD_COND_INITIALIZER;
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

static Boolean
rw_vhid_set_property(void *target, void *refcon, IOHIDServiceClientRef service,
    CFStringRef key, CFTypeRef value)
{
	struct rw_vhid_svc_ctx *ctx = (struct rw_vhid_svc_ctx *)refcon;
	bool notify_pump = false;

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
	if (value != NULL &&
	    CFEqual(key, CFSTR("DeviceOpenedByEventSystem")) &&
	    CFGetTypeID(value) == CFBooleanGetTypeID() &&
	    CFBooleanGetValue((CFBooleanRef)value)) {
		ctx->opened = true;
	} else if (value != NULL && CFGetTypeID(value) == CFNumberGetTypeID()) {
		int64_t num = 0;
		if (CFNumberGetValue((CFNumberRef)value, kCFNumberSInt64Type, &num)) {
			if (CFEqual(key, CFSTR("ReportInterval")) ||
			    CFEqual(key, CFSTR("ReportIntervalUS"))) {
				uint32_t iv = (num <= 0) ? 0u :
				    (num > 10000000LL ? 10000000u : (uint32_t)num);
				uint32_t nhz = ctx->reporting_enabled ?
				    rw_sensors_interval_us_to_hz(iv, ctx->min_hz, ctx->max_hz) : 0u;
				ctx->report_interval_us = iv;
				if (nhz != ctx->desired_hz) {
					ctx->desired_hz = nhz;
					notify_pump = true;
				}
			} else if (CFEqual(key, CFSTR("SensorPropertyReportingState"))) {
				bool en = (num != 0);
				uint32_t nhz = en ?
				    rw_sensors_interval_us_to_hz(ctx->report_interval_us, ctx->min_hz, ctx->max_hz) : 0u;
				ctx->reporting_enabled = en;
				if (nhz != ctx->desired_hz) {
					ctx->desired_hz = nhz;
					notify_pump = true;
				}
			}
		}
	}
	if (notify_pump) {
		pthread_cond_signal(&g_imu_cond);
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
	memset(api, 0, sizeof(*api));
	api->client_create   = (fn_hid_client_create_t)dlsym(RTLD_DEFAULT, "IOHIDEventSystemClientCreateWithType");
	api->client_sched    = (fn_hid_client_sched_t)dlsym(RTLD_DEFAULT, "IOHIDEventSystemClientScheduleWithDispatchQueue");
	api->vhid_create     = (fn_vhid_create_t)dlsym(RTLD_DEFAULT, "IOHIDVirtualServiceClientCreateWithCallbacks");
	api->vhid_remove     = (fn_vhid_remove_t)dlsym(RTLD_DEFAULT, "IOHIDVirtualServiceClientRemove");
	api->vhid_dispatch   = (fn_vhid_dispatch_t)dlsym(RTLD_DEFAULT, "IOHIDVirtualServiceClientDispatchEvent");
	api->ev_orient_usage = (fn_ev_create_orient_usage_t)dlsym(RTLD_DEFAULT, "IOHIDEventCreateDeviceOrientationEventWithUsage");
	api->ev_accel        = (fn_ev_create_motion3_t)dlsym(RTLD_DEFAULT, "IOHIDEventCreateAccelerometerEvent");
	api->ev_gyro         = (fn_ev_create_motion3_t)dlsym(RTLD_DEFAULT, "IOHIDEventCreateGyroEvent");
	api->ev_compass      = (fn_ev_create_motion3_t)dlsym(RTLD_DEFAULT, "IOHIDEventCreateCompassEvent");
	api->ev_set_int      = (fn_ev_set_int_t)dlsym(RTLD_DEFAULT, "IOHIDEventSetIntegerValue");
}

static CFNumberRef
rw_cf_int(int v)
{
	return CFNumberCreate(NULL, kCFNumberIntType, &v);
}

static CFMutableDictionaryRef
rw_build_vhid_props(int page, int usage, CFStringRef product)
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
		if (props != NULL) CFRelease(props);
		if (pair != NULL) CFRelease(pair);
		if (page_num != NULL) CFRelease(page_num);
		if (usage_num != NULL) CFRelease(usage_num);
		if (zero_num != NULL) CFRelease(zero_num);
		return NULL;
	}
	CFDictionarySetValue(pair, CFSTR("DeviceUsagePage"), page_num);
	CFDictionarySetValue(pair, CFSTR("DeviceUsage"), usage_num);
	pairs = CFArrayCreate(NULL, (const void **)&pair, 1, &kCFTypeArrayCallBacks);

	CFDictionarySetValue(props, CFSTR("PrimaryUsagePage"), page_num);
	CFDictionarySetValue(props, CFSTR("PrimaryUsage"), usage_num);
	CFDictionarySetValue(props, CFSTR("DeviceUsagePage"), page_num);
	CFDictionarySetValue(props, CFSTR("DeviceUsage"), usage_num);
	if (pairs != NULL) {
		CFDictionarySetValue(props, CFSTR("DeviceUsagePairs"), pairs);
		CFRelease(pairs);
	}
	CFDictionarySetValue(props, CFSTR("Built-In"), kCFBooleanTrue);
	CFDictionarySetValue(props, CFSTR("Transport"), CFSTR("SSC"));
	CFDictionarySetValue(props, CFSTR("Manufacturer"), CFSTR("redwood"));
	CFDictionarySetValue(props, CFSTR("Product"), product);
	CFDictionarySetValue(props, CFSTR("VendorID"), zero_num);
	CFDictionarySetValue(props, CFSTR("ProductID"), zero_num);
	CFDictionarySetValue(props, CFSTR("ReportInterval"), zero_num);
	CFDictionarySetValue(props, CFSTR("BatchInterval"), zero_num);
	CFRelease(pair);
	CFRelease(page_num);
	CFRelease(usage_num);
	CFRelease(zero_num);
	return props;
}

static IOHIDServiceClientRef
rw_attach_one_vhid(const struct rw_hid_api *api, IOHIDEventSystemClientRef client,
    struct rw_vhid_svc_ctx *ctx, int page, int usage, CFStringRef product,
    uint32_t slot, uint32_t min_hz, uint32_t max_hz)
{
	CFMutableDictionaryRef props = rw_build_vhid_props(page, usage, product);
	IOHIDServiceClientRef svc = NULL;

	if (props == NULL) {
		return NULL;
	}
	pthread_mutex_lock(&g_imu_lock);
	ctx->properties = props;
	ctx->opened = false;
	ctx->slot = slot;
	ctx->min_hz = min_hz;
	ctx->max_hz = max_hz;
	ctx->report_interval_us = 0u;
	ctx->desired_hz = 0u;
	ctx->reporting_enabled = true;
	ctx->svc = NULL;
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
	if (svc != NULL) {
		pthread_mutex_lock(&g_imu_lock);
		ctx->svc = svc;
		pthread_mutex_unlock(&g_imu_lock);
	} else {
		pthread_mutex_lock(&g_imu_lock);
		ctx->properties = NULL;
		pthread_mutex_unlock(&g_imu_lock);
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
		    RW_HID_PAGE_APPLE_VENDOR, RW_HID_USAGE_MOTION, CFSTR("Redwood motion"),
		    RW_VHID_SLOT_ACCEL, RW_IMU_ACCEL_HZ_MIN, RW_IMU_ACCEL_HZ_MAX) != NULL) {
			break;
		}
		CFRelease(client);
		client = NULL;
	}
	if (client == NULL) {
		return NULL;
	}
	(void)rw_attach_one_vhid(api, client, &g_vhid_ctxs[RW_VHID_SLOT_GYRO],
	    RW_HID_PAGE_APPLE_VENDOR, RW_HID_USAGE_GYRO, CFSTR("Redwood gyro"),
	    RW_VHID_SLOT_GYRO, RW_IMU_GYRO_HZ_MIN, RW_IMU_GYRO_HZ_MAX);
	(void)rw_attach_one_vhid(api, client, &g_vhid_ctxs[RW_VHID_SLOT_MAG],
	    RW_HID_PAGE_APPLE_SENSOR, RW_HID_USAGE_COMPASS, CFSTR("Redwood compass"),
	    RW_VHID_SLOT_MAG, RW_IMU_MAG_HZ_MIN, RW_IMU_MAG_HZ_MAX);
	return client;
}

static void *
rw_imu_pump_thread(void *arg)
{
	static const unsigned long kCtlCmd[RW_VHID_SLOT_COUNT] = {
		RW_SNSIOC_ACCEL_CTL, RW_SNSIOC_GYRO_CTL, RW_SNSIOC_MAG_CTL
	};
	static const unsigned long kBatchCmd[RW_VHID_SLOT_COUNT] = {
		RW_SNSIOC_G_ACCEL_BATCH, RW_SNSIOC_G_GYRO_BATCH, RW_SNSIOC_G_MAG_BATCH
	};
	uint32_t active_hz[RW_VHID_SLOT_COUNT] = { 0u, 0u, 0u };
	uint64_t since_seq[RW_VHID_SLOT_COUNT] = { 0ULL, 0ULL, 0ULL };
	int fd = -1;

	(void)arg;
	pthread_setname_np("redwood imu");
	fd = open(RW_SENSORS_DEVICE_PATH, O_RDONLY);
	if (fd < 0) {
		return NULL;
	}

	for (;;) {
		uint32_t want_hz[RW_VHID_SLOT_COUNT];
		IOHIDServiceClientRef svcs[RW_VHID_SLOT_COUNT];
		bool any_active = false;

		pthread_mutex_lock(&g_imu_lock);
		for (;;) {
			bool busy = false;
			for (unsigned i = 0u; i < RW_VHID_SLOT_COUNT; i++) {
				want_hz[i] = g_vhid_ctxs[i].desired_hz;
				svcs[i] = g_vhid_ctxs[i].svc;
				if (want_hz[i] != 0u || active_hz[i] != 0u) {
					busy = true;
				}
			}
			if (busy) {
				break;
			}
			pthread_cond_wait(&g_imu_cond, &g_imu_lock);
		}
		pthread_mutex_unlock(&g_imu_lock);

		bool ctl_failed = false;
		for (unsigned i = 0u; i < RW_VHID_SLOT_COUNT; i++) {
			if (want_hz[i] != active_hz[i]) {
				struct rw_imu_ctl ctl;
				uint32_t prev_hz = active_hz[i];
				memset(&ctl, 0, sizeof(ctl));
				if (want_hz[i] == 0u) {
					ctl.enable = 0u;
					ctl.rate_hz = 0u;
					(void)ioctl(fd, kCtlCmd[i], &ctl);
					active_hz[i] = 0u;
					since_seq[i] = 0ULL;
				} else {
					ctl.enable = (active_hz[i] == 0u) ? 1u : 2u;
					ctl.rate_hz = want_hz[i];
					if (ioctl(fd, kCtlCmd[i], &ctl) == 0) {
						active_hz[i] = want_hz[i];
					} else {
						ctl_failed = true;
					}
				}
				if (active_hz[i] != prev_hz) {
					say("[redwood26-sensors] imu slot=%u hz=%u->%u\n",
					    i, prev_hz, active_hz[i]);
				}
			}
			if (active_hz[i] != 0u) {
				any_active = true;
			}
		}

		if (!any_active) {
			if (ctl_failed) {
				usleep(200000u);
			}
			continue;
		}

		for (unsigned i = 0u; i < RW_VHID_SLOT_COUNT; i++) {
			struct rw_imu_batch batch;
			fn_ev_create_motion3_t mk = (i == RW_VHID_SLOT_ACCEL) ? g_hid_api.ev_accel :
			    (i == RW_VHID_SLOT_GYRO) ? g_hid_api.ev_gyro : g_hid_api.ev_compass;
			if (active_hz[i] == 0u || svcs[i] == NULL || mk == NULL ||
			    g_hid_api.vhid_dispatch == NULL) {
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
			for (uint32_t k = 0u; k < batch.count; k++) {
				const struct rw_imu_sample *s = &batch.samples[k];
				uint64_t ts = s->timestamp_abs ? s->timestamp_abs : mach_absolute_time();
				double x, y, z;
				IOHIDEventRef hev;

				if (i == RW_VHID_SLOT_ACCEL) {
					x = rw_sensors_mg_to_apple_g(s->v0);
					y = rw_sensors_mg_to_apple_g(s->v1);
					z = rw_sensors_mg_to_apple_g(s->v2);
				} else if (i == RW_VHID_SLOT_GYRO) {
					x = rw_sensors_mrad_to_apple_rad(s->v0);
					y = rw_sensors_mrad_to_apple_rad(s->v1);
					z = rw_sensors_mrad_to_apple_rad(s->v2);
				} else {
					x = rw_sensors_mut_to_apple_ut(s->v0);
					y = rw_sensors_mut_to_apple_ut(s->v1);
					z = rw_sensors_mut_to_apple_ut(s->v2);
				}
				hev = mk(NULL, ts, x, y, z, 0u);
				if (hev != NULL) {
					if (g_hid_api.ev_set_int != NULL) {
						g_hid_api.ev_set_int(hev, RW_HID_FIELD_IS_BUILT_IN, 1);
					}
					(void)g_hid_api.vhid_dispatch(svcs[i], hev);
					CFRelease(hev);
				}
			}
		}
		usleep(10000u);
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
		say("[redwood26-sensors] open(%s) failed: %s; exiting\n",
		    RW_SENSORS_DEVICE_PATH, strerror(errno));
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
	say("[redwood26-sensors] ready: dev=%d bkhid=%p vhid=(a=%p g=%p m=%p)\n",
	    fd, (void *)hid_iface, (void *)g_vhid_ctxs[RW_VHID_SLOT_ACCEL].svc,
	    (void *)g_vhid_ctxs[RW_VHID_SLOT_GYRO].svc,
	    (void *)g_vhid_ctxs[RW_VHID_SLOT_MAG].svc);
	(void)hid_client;

	for (;;) {
		struct rw_sensor_dev_event ev;
		ssize_t nr = read(fd, &ev, sizeof(ev));

		if (nr < 0) {
			if (errno == EINTR) {
				continue;
			}
			say("[redwood26-sensors] read(%s) error: %s; stopping\n",
			    RW_SENSORS_DEVICE_PATH, strerror(errno));
			break;
		}
		if (nr != (ssize_t)sizeof(ev)) {
			if (nr == 0) {
				break;
			}
			continue;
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
			} else if (motion_svc != NULL && g_hid_api.ev_orient_usage != NULL && g_hid_api.vhid_dispatch != NULL) {
				uint32_t usage = rw_sensors_orient_to_hid_usage(orient);
				uint64_t ts = ev.timestamp_abs ? ev.timestamp_abs : mach_absolute_time();
				IOHIDEventRef hev = g_hid_api.ev_orient_usage(NULL, ts, usage, 0u);
				if (hev != NULL) {
					if (g_hid_api.ev_set_int != NULL) {
						g_hid_api.ev_set_int(hev, RW_HID_FIELD_IS_BUILT_IN, 1);
					}
					(void)g_hid_api.vhid_dispatch(motion_svc, hev);
					CFRelease(hev);
					via = "IOHIDVirtualService";
				}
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
			if (motion_svc != NULL && g_hid_api.ev_accel != NULL && g_hid_api.vhid_dispatch != NULL) {
				uint64_t ts = ev.timestamp_abs ? ev.timestamp_abs : mach_absolute_time();
				IOHIDEventRef aev = g_hid_api.ev_accel(NULL, ts,
				    rw_sensors_mg_to_apple_g(ev.v0),
				    rw_sensors_mg_to_apple_g(ev.v1),
				    rw_sensors_mg_to_apple_g(ev.v2), 0u);
				if (aev != NULL) {
					if (g_hid_api.ev_set_int != NULL) {
						g_hid_api.ev_set_int(aev, RW_HID_FIELD_IS_BUILT_IN, 1);
					}
					(void)g_hid_api.vhid_dispatch(motion_svc, aev);
					CFRelease(aev);
				}
			}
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

static bool
rw_ivar_read_bool(id obj, const char *ivar_name, int *out_val)
{
	Ivar iv;
	ptrdiff_t off;

	if (obj == nil || ivar_name == NULL || out_val == NULL) {
		return false;
	}
	iv = class_getInstanceVariable(object_getClass(obj), ivar_name);
	if (iv == NULL) {
		return false;
	}
	off = ivar_getOffset(iv);
	*out_val = (*(const uint8_t *)((const char *)obj + off)) ? 1 : 0;
	return true;
}

static bool
rw_ivar_write_bool(id obj, const char *ivar_name, uint8_t val)
{
	Ivar iv;
	ptrdiff_t off;

	if (obj == nil || ivar_name == NULL) {
		return false;
	}
	iv = class_getInstanceVariable(object_getClass(obj), ivar_name);
	if (iv == NULL) {
		return false;
	}
	off = ivar_getOffset(iv);
	*(uint8_t *)((char *)obj + off) = val ? 1u : 0u;
	return true;
}

static id
rw_ivar_read_id(id obj, const char *ivar_name)
{
	Ivar iv;
	ptrdiff_t off;

	if (obj == nil || ivar_name == NULL) {
		return nil;
	}
	iv = class_getInstanceVariable(object_getClass(obj), ivar_name);
	if (iv == NULL) {
		return nil;
	}
	off = ivar_getOffset(iv);
	return *(id *)((char *)obj + off);
}

static bool
rw_ivar_read_i64(id obj, const char *ivar_name, int64_t *out_val)
{
	Ivar iv;
	ptrdiff_t off;

	if (obj == nil || ivar_name == NULL || out_val == NULL) {
		return false;
	}
	iv = class_getInstanceVariable(object_getClass(obj), ivar_name);
	if (iv == NULL) {
		return false;
	}
	off = ivar_getOffset(iv);
	*out_val = *(const int64_t *)((const char *)obj + off);
	return true;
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

static long long
rw_sb_active_interface_orientation(void)
{
	Class cls = objc_getClass("UIApplication");
	SEL s_app = sel_registerName("sharedApplication");
	SEL s_active = sel_registerName("activeInterfaceOrientation");
	id app;

	if (cls == Nil || !rw_responds((id)cls, s_app)) {
		return -1;
	}
	app = ((id (*)(Class, SEL))objc_msgSend)(cls, s_app);
	if (app == nil || !rw_responds(app, s_active)) {
		return -1;
	}
	return ((long long (*)(id, SEL))objc_msgSend)(app, s_active);
}

struct rw_sb_state_snap {
	int bc_on;
	long long bls_state;
	int ivar_bk;
	int acc_en;
	int user_lock;
	int eff_lock;
	int64_t val_lock;
	int val_defer;
	int sys_defer;
	id bc;
	id acc;
};

static void
rw_sb_capture_state(id pipeline, struct rw_sb_state_snap *st)
{
	SEL s_screen_on = sel_registerName("screenIsOn");
	SEL s_bl_state = sel_registerName("backlightState");
	SEL s_acc_en = sel_registerName("orientationEventsEnabled");
	SEL s_user_lock = sel_registerName("isUserLocked");
	SEL s_eff_lock = sel_registerName("isEffectivelyLocked");
	SEL s_sys_defer = sel_registerName("isCurrentlyDeferringOrientationUpdates");
	id lock_mgr, val_obj, sys_mgr;

	memset(st, 0, sizeof(*st));
	st->bc_on = -1;
	st->bls_state = -1;
	st->ivar_bk = -1;
	st->acc_en = -1;
	st->user_lock = -1;
	st->eff_lock = -1;
	st->val_lock = -1;
	st->val_defer = -1;
	st->sys_defer = -1;

	st->bc = rw_sb_backlight_controller();
	if (st->bc != nil) {
		if (rw_responds(st->bc, s_screen_on)) {
			st->bc_on = ((BOOL (*)(id, SEL))objc_msgSend)(st->bc, s_screen_on) ? 1 : 0;
		}
		if (rw_responds(st->bc, s_bl_state)) {
			st->bls_state = ((long long (*)(id, SEL))objc_msgSend)(st->bc, s_bl_state);
		}
	}
	(void)rw_ivar_read_bool(pipeline, "_backlightIsOn", &st->ivar_bk);
	st->acc = rw_ivar_read_id(pipeline, "_accelerometer");
	if (st->acc != nil && rw_responds(st->acc, s_acc_en)) {
		st->acc_en = ((BOOL (*)(id, SEL))objc_msgSend)(st->acc, s_acc_en) ? 1 : 0;
	}
	lock_mgr = rw_ivar_read_id(pipeline, "_userOrientationLockManager");
	if (lock_mgr != nil) {
		if (rw_responds(lock_mgr, s_user_lock)) {
			st->user_lock = ((BOOL (*)(id, SEL))objc_msgSend)(lock_mgr, s_user_lock) ? 1 : 0;
		}
		if (rw_responds(lock_mgr, s_eff_lock)) {
			st->eff_lock = ((BOOL (*)(id, SEL))objc_msgSend)(lock_mgr, s_eff_lock) ? 1 : 0;
		}
	}
	val_obj = rw_ivar_read_id(pipeline, "_orientationLockInputsValidator");
	if (val_obj != nil) {
		(void)rw_ivar_read_i64(val_obj, "_lockOrientation", &st->val_lock);
		(void)rw_ivar_read_bool(val_obj, "_prefersDeferringOrientationUpdates", &st->val_defer);
	}
	sys_mgr = rw_ivar_read_id(pipeline, "_systemOrientationLockManager");
	if (sys_mgr != nil && rw_responds(sys_mgr, s_sys_defer)) {
		st->sys_defer = ((BOOL (*)(id, SEL))objc_msgSend)(sys_mgr, s_sys_defer) ? 1 : 0;
	}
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
		/*
		 * Turning orientationEventsEnabled 0->1 triggers backboardd's one-time
		 * CMDeviceOrientationManager deviceOrientationBlocking (0x10009b408), which
		 * briefly emits Unknown (0) on non-SPU hardware. Re-deliver raw_orient after
		 * 60 ms on the main queue so it lands cleanly after that one-time reset.
		 */
		uint32_t captured_raw = raw_orient;
		dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 60LL * NSEC_PER_MSEC),
		    dispatch_get_main_queue(), ^{
			void *pool = objc_autoreleasePoolPush();
			id pl = g_sb_pipeline;
			id acc = rw_ivar_read_id(pl, "_accelerometer");
			SEL s_did = sel_registerName("accelerometer:didChangeDeviceOrientation:");
			if (pl != nil && rw_responds(pl, s_did)) {
				((void (*)(id, SEL, id, long long))objc_msgSend)(
				    pl, s_did, acc, (long long)captured_raw);
			}
			objc_autoreleasePoolPop(pool);
		});
	}
	if (verbose || act != 0u) {
		struct rw_sb_state_snap after;
		rw_sb_capture_state(pipeline, &after);
		say("[redwood26-sensors-sb] sync(%s): bc=%d(bls=%lld) ivar=%d->%d accEn=%d->%d lock=%d/%d/%lld defer=%d/%d act=0x%x\n",
		    reason, after.bc_on, after.bls_state, st.ivar_bk, after.ivar_bk,
		    st.acc_en, after.acc_en, after.user_lock, after.eff_lock,
		    (long long)after.val_lock, after.val_defer, after.sys_defer, act);
	}
	return act;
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
			struct rw_sb_state_snap st;
			uint32_t act = rw_sb_sync_pipeline(pl, "notify", (uint32_t)raw, false);
			rw_sb_capture_state(pl, &st);
			if (g_sb_raw_seen <= 16u || (g_sb_raw_seen % 16u) == 0u) {
				long long aif = rw_sb_active_interface_orientation();
				say("[redwood26-sensors-sb] raw=%llu (%s) bc=%d ivar=%d accEn=%d lock=%d/%d/%lld defer=%d/%d act=0x%x activeIF=%lld (#%u)\n",
				    (unsigned long long)raw, rw_sensors_orient_label((uint32_t)raw),
				    st.bc_on, st.ivar_bk, st.acc_en, st.user_lock, st.eff_lock,
				    (long long)st.val_lock, st.val_defer, st.sys_defer,
				    act, aif, g_sb_raw_seen);
				if (raw >= 1ULL && raw <= 4ULL && g_sb_raw_seen <= 12u) {
					uint64_t captured_raw = raw;
					dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 250LL * NSEC_PER_MSEC),
					    dispatch_get_main_queue(), ^{
						void *p2 = objc_autoreleasePoolPush();
						long long settled_if = rw_sb_active_interface_orientation();
						say("[redwood26-sensors-sb] settled raw=%llu -> activeIF=%lld\n",
						    (unsigned long long)captured_raw, settled_if);
						objc_autoreleasePoolPop(p2);
					});
				}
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
	/*
	 * Fix 23G90 0x2246b4a74 vs 0x2246b4b98 boot ordering bug immediately after
	 * setupDefaultPipelineForArbiter: has read screenIsOn, plus schedule delayed
	 * boot-settle re-syncs in case SBBacklightController finishes init slightly later.
	 */
	(void)rw_sb_sync_pipeline(self, "setup", 0u, true);
	rw_sb_arm_raw_orientation_observer();

	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2LL * NSEC_PER_SEC),
	    dispatch_get_main_queue(), ^{
		void *pool = objc_autoreleasePoolPush();
		uint64_t raw = 0;
		if (g_sb_raw_tok != NOTIFY_TOKEN_INVALID) {
			(void)notify_get_state(g_sb_raw_tok, &raw);
		}
		(void)rw_sb_sync_pipeline(g_sb_pipeline, "boot+2s", (uint32_t)raw, false);
		objc_autoreleasePoolPop(pool);
	});
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 6LL * NSEC_PER_SEC),
	    dispatch_get_main_queue(), ^{
		void *pool = objc_autoreleasePoolPush();
		uint64_t raw = 0;
		if (g_sb_raw_tok != NOTIFY_TOKEN_INVALID) {
			(void)notify_get_state(g_sb_raw_tok, &raw);
		}
		(void)rw_sb_sync_pipeline(g_sb_pipeline, "boot+6s", (uint32_t)raw, false);
		objc_autoreleasePoolPop(pool);
	});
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

static fn_cbedr_init_t g_orig_cbedr_init;
static fn_cb_set_f_t g_orig_cbedr_set_max;
static fn_cb_map_f_t g_orig_cbedr_clamp;
static fn_cb_get_f_t g_orig_cbedr_avail;
static fn_cb_map_f_t g_orig_cbedr_capped;
static fn_cb_set_f_t g_orig_proxy_set_hr;
static fn_cb_set_f_t g_orig_proxy_set_pot;
static fn_cb_set_f_t g_orig_proxy_set_ref;

static int
rw_bb_hook_inst(Class cls, const char *sel_name, IMP repl, IMP *orig)
{
	Method m = cls != Nil ? class_getInstanceMethod(cls, sel_registerName(sel_name)) : NULL;
	IMP cur;

	if (m == NULL) {
		return 0;
	}
	cur = method_getImplementation(m);
	if (cur != repl) {
		if (orig != NULL && *orig == NULL) {
			*orig = cur;
		}
		method_setImplementation(m, repl);
	}
	return 1;
}

static id
rw_bb_cbedr_init_hook(id self, SEL _cmd, unsigned long policy, float pot, float ref)
{
	pot = rw_bb_clamp_edr_headroom(pot);
	ref = rw_bb_clamp_edr_headroom(ref);
	return g_orig_cbedr_init != NULL ? g_orig_cbedr_init(self, _cmd, policy, pot, ref) : self;
}

static void
rw_bb_cbedr_set_max_hook(id self, SEL _cmd, float h)
{
	if (g_orig_cbedr_set_max != NULL) {
		g_orig_cbedr_set_max(self, _cmd, rw_bb_clamp_edr_headroom(h));
	}
}

static float
rw_bb_cbedr_clamp_hook(id self, SEL _cmd, float h)
{
	float r = g_orig_cbedr_clamp != NULL ? g_orig_cbedr_clamp(self, _cmd, rw_bb_clamp_edr_headroom(h)) : 1.0f;
	return rw_bb_clamp_edr_headroom(r);
}

static float
rw_bb_cbedr_avail_hook(id self, SEL _cmd)
{
	float r = g_orig_cbedr_avail != NULL ? g_orig_cbedr_avail(self, _cmd) : 1.0f;
	return rw_bb_clamp_edr_headroom(r);
}

static float
rw_bb_cbedr_capped_hook(id self, SEL _cmd, float h)
{
	float r = g_orig_cbedr_capped != NULL ? g_orig_cbedr_capped(self, _cmd, rw_bb_clamp_edr_headroom(h)) : 1.0f;
	return rw_bb_clamp_edr_headroom(r);
}

static void
rw_bb_proxy_set_hr_hook(id self, SEL _cmd, float h)
{
	if (g_orig_proxy_set_hr != NULL) {
		g_orig_proxy_set_hr(self, _cmd, rw_bb_clamp_edr_headroom(h));
	}
}

static void
rw_bb_proxy_set_pot_hook(id self, SEL _cmd, float h)
{
	if (g_orig_proxy_set_pot != NULL) {
		g_orig_proxy_set_pot(self, _cmd, rw_bb_clamp_edr_headroom(h));
	}
}

static void
rw_bb_proxy_set_ref_hook(id self, SEL _cmd, float h)
{
	if (g_orig_proxy_set_ref != NULL) {
		g_orig_proxy_set_ref(self, _cmd, rw_bb_clamp_edr_headroom(h));
	}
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
			int h1 = rw_bb_hook_inst(c, "initWithRampPolicy:potentialHeadroom:andReferenceHeadroom:",
			    (IMP)rw_bb_cbedr_init_hook, (IMP *)&g_orig_cbedr_init);
			int h2 = rw_bb_hook_inst(c, "setMaxHeadroom:",
			    (IMP)rw_bb_cbedr_set_max_hook, (IMP *)&g_orig_cbedr_set_max);
			int h3 = rw_bb_hook_inst(c, "clampHeadroom:",
			    (IMP)rw_bb_cbedr_clamp_hook, (IMP *)&g_orig_cbedr_clamp);
			int h4 = rw_bb_hook_inst(c, "availableHeadroom",
			    (IMP)rw_bb_cbedr_avail_hook, (IMP *)&g_orig_cbedr_avail);
			int h5 = rw_bb_hook_inst(c, "cappedHeadroomFromUncapped:",
			    (IMP)rw_bb_cbedr_capped_hook, (IMP *)&g_orig_cbedr_capped);
			say("[redwood26-sensors] edr-clamp: CBEDR hooks=%d/%d/%d/%d/%d\n", h1, h2, h3, h4, h5);
		}
	}
	if (!g_bb_edr_proxy_hooked) {
		Class p = objc_getClass("CBBrightnessProxyCA");
		if (p != Nil && __sync_bool_compare_and_swap(&g_bb_edr_proxy_hooked, 0, 1)) {
			int h1 = rw_bb_hook_inst(p, "setHeadroom:",
			    (IMP)rw_bb_proxy_set_hr_hook, (IMP *)&g_orig_proxy_set_hr);
			int h2 = rw_bb_hook_inst(p, "setPotentialHeadroom:",
			    (IMP)rw_bb_proxy_set_pot_hook, (IMP *)&g_orig_proxy_set_pot);
			int h3 = rw_bb_hook_inst(p, "setReferenceHeadroom:",
			    (IMP)rw_bb_proxy_set_ref_hook, (IMP *)&g_orig_proxy_set_ref);
			say("[redwood26-sensors] edr-clamp: CBBrightnessProxyCA hooks=%d/%d/%d\n", h1, h2, h3);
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
	if (rw_bb_edr_clamp_disabled(getenv("RW_ALLOW_EDR"))) {
		say("[redwood26-sensors] edr-clamp: bypassed via RW_ALLOW_EDR\n");
		return;
	}
	/* Set QuartzCore EDR/IOMFB env vars at constructor time BEFORE CARenderServerStart(). */
	setenv("CA_DISPLAY_EDR_HEADROOM", "1", 1);
	setenv("CA_FRAMEBUFFER_EDR_HEADROOM", "1", 1);
	setenv("CA_FP16_MIN_HEADROOM", "1e30", 1);
	setenv("CA_ALLOW_EDR_MIRRORING", "0", 1);
	setenv("CA_USE_IOMFB_EDRFACTOR", "0", 1);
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
            "-Oz", "-fblocks", "-dynamiclib",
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
        "Redwood gyro",
        "Redwood compass",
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
