#!/usr/bin/env python3
"""Build & ad-hoc sign libredwood26_t112.dylib (SpringBoard companion dylib for NX789J iOS 26 / 23G90).

Loaded alongside untouched /redwood/lib/libredwood26.dylib (libredwood26_t96.dylib) into SpringBoard
via XNU's multi-group kern.exec_inject (/etc/inject.conf '; /redwood/lib/libredwood26_t112.dylib SpringBoard').

Contains two SpringBoard-only features verified by 23G90__iPhone18,1 DSC disassembly:
  1. Step 27A: RedMagic side physical gaming slider -> native iOS 26 Silent/Ring mode + Dynamic Island
     / Top Pill HUD (SBRingerControl previewRingerStateForReason: + setRingerMuted:withFeedback:reason:clientType:
     + SBRingerAlertElement sync + SBSystemActionPreviewAssertion invalidateWithResult:0 auto-dismiss).
     Reads packed 64-bit hw.nx789j_slider_event sysctl (zero boot popup, zero double vibration,
     100% silent automated testing via hw.nx789j_slider_test).
  2. Step 29C-v5 (@cam-modes #400): Slide-to-power-off instant OLED blackout via hw.nx789j_shutdown_blank
     (<50 ms) + skip blocking FBAsynchronousShutdownTask / CBController LPM waits during shutdown.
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
DEFAULT_OUT_DYLIB = BASE / "tmp_test/libredwood26_t112.dylib"

BUILD_ENV = os.environ.copy()
BUILD_ENV["PATH"] = (
    "/root/hakios-nx789j/host-bin:"
    "/opt/unixnu-linux/CommandLineTools/usr/bin:"
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

INJECT26_T112_C = r'''/*
 * libredwood26_t112.dylib -- SpringBoard companion hooks for NX789J iOS 26 (23G90__iPhone18,1):
 *   1. Step 27A: RedMagic side physical gaming slider -> native iOS 26 Silent Mode + Dynamic Island HUD
 *   2. Step 29C-v5: Instant OLED shutdown blackout + skip blocking shutdown LPEM tasks (#400)
 *   3. B1-v2 (trial-122): Scope NX789J 6pt physical display corners strictly to Full-Screen
 *      SBSwitcherModifier endpoints (_SBFullScreenAppFloorSwitcherModifier, Deck->FullScreen,
 *      CenterZoom, Dosido, Grid->FullScreen). Leaves UIScreen._displayCornerRadius (62pt),
 *      Dynamic Island (SystemAperture), App Switcher cards (SBDeckSwitcherModifier), and
 *      icon-zoom start/Genie large corners 100% native so apps smoothly morph from large
 *      rounded corners to the 6pt screen edge with zero four-corner pop-in.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ---- B1-v2 pure full-screen corner-radius decision helpers (shared with host ASan+UBSan unit tests) ---- */
#define RW_DISPLAY_CORNER_RADIUS_DEFAULT         6.0
#define RW_DISPLAY_CORNER_RADIUS_FS_THRESHOLD    38.0
#define RW_DISPLAY_CORNER_RADIUS_MAX             62.0

typedef struct {
	double topLeft;
	double bottomLeft;
	double bottomRight;
	double topRight;
} rw_corner_radii_t;

static inline double
rw_sb_parse_corner_radius_env(const char *env_val, bool *override_enabled)
{
	char *endp = NULL;
	double v;

	if (override_enabled != NULL) {
		*override_enabled = true;
	}
	if (env_val == NULL || env_val[0] == '\0') {
		return RW_DISPLAY_CORNER_RADIUS_DEFAULT;
	}
	if (strcmp(env_val, "native") == 0 || strcmp(env_val, "off") == 0 || strcmp(env_val, "-1") == 0) {
		if (override_enabled != NULL) {
			*override_enabled = false;
		}
		return RW_DISPLAY_CORNER_RADIUS_MAX;
	}
	v = strtod(env_val, &endp);
	if (endp == env_val || (endp != NULL && *endp != '\0') || !(v == v) ||
	    v < 0.0 || v > RW_DISPLAY_CORNER_RADIUS_MAX) {
		return RW_DISPLAY_CORNER_RADIUS_DEFAULT;
	}
	return v;
}

/* Only rewrite full-screen display-bezel corners (>= 38pt, e.g. V53AP 62pt) down to target;
 * never inflate smaller corners (split-view inner corners, home-button fallback) and never alter NaN. */
static inline double
rw_sb_fullscreen_corner_radius(double r, double target)
{
	if (!(r == r)) {
		return r;
	}
	return (r >= RW_DISPLAY_CORNER_RADIUS_FS_THRESHOLD && target < r) ? target : r;
}

static inline rw_corner_radii_t
rw_sb_fullscreen_corner_radii(rw_corner_radii_t r, double target)
{
	r.topLeft = rw_sb_fullscreen_corner_radius(r.topLeft, target);
	r.bottomLeft = rw_sb_fullscreen_corner_radius(r.bottomLeft, target);
	r.bottomRight = rw_sb_fullscreen_corner_radius(r.bottomRight, target);
	r.topRight = rw_sb_fullscreen_corner_radius(r.topRight, target);
	return r;
}

static inline bool
rw_sb_deck_to_fs_should_flatten(long direction, bool is_updating_layout)
{
	/* Verified against 23G90 SBDeckToFullScreenSwitcherModifier: _direction == 0 is Deck->FullScreen. */
	return direction == 0 && is_updating_layout;
}

/* ---- Pure v26 SpringBoard slider dark-poll cadence helper (host-testable) ---- */
#define RW_SLIDER_POLL_US           50000u  /* 50 ms bright (~0.003% CPU; <50 ms UI reaction) */
#define RW_SLIDER_POLL_DARK_US      400000u /* v26: 400 ms (2.5 Hz) dark standby (matches 200 ms kernel poll) */

#define RW_SLIDER_FLAG_MUTED        (1ULL << 0)
#define RW_SLIDER_FLAG_USABLE       (1ULL << 1)
#define RW_SLIDER_FLAG_IOS_HAPTIC   (1ULL << 2)
#define RW_SLIDER_FLAG_SIMULATED    (1ULL << 3)
#define RW_SLIDER_FLAG_INIT         (1ULL << 4)
#define RW_SLIDER_FLAG_PANEL_DARK   (1ULL << 5)

static inline uint32_t
rw_sb_slider_poll_us(uint64_t ev)
{
	return (ev & RW_SLIDER_FLAG_PANEL_DARK) ? RW_SLIDER_POLL_DARK_US : RW_SLIDER_POLL_US;
}
/* ---- End pure v26 SpringBoard slider dark-poll cadence helper ---- */

/* ---- Pure v27 HearingModeService anti-storm guard helpers (host-testable) ---- */
#define RW_HM_SERVICE_NAME          "com.apple.HearingModeService"
#define RW_HM_RETRY_BURST_MAX       3u
#define RW_HM_RETRY_COOLDOWN_NS     (30ULL * 1000000000ULL) /* 30 s cooldown after burst cap */

typedef struct {
	uint64_t window_start_ns;
	uint32_t rapid_count;
	uint32_t suppressed_count;
} rw_hm_retry_state_t;

static inline bool
rw_hm_guard_env_enabled(const char *env_val)
{
	if (env_val == NULL || env_val[0] == '\0') {
		return true;
	}
	if (strcmp(env_val, "0") == 0 ||
	    strcmp(env_val, "off") == 0 || strcmp(env_val, "OFF") == 0 ||
	    strcmp(env_val, "false") == 0 || strcmp(env_val, "FALSE") == 0) {
		return false;
	}
	return true;
}

static inline bool
rw_hm_should_short_circuit(bool guard_enabled, bool service_available)
{
	return guard_enabled && !service_available;
}

/*
 * Anti-storm guard for -[PAHMSManager setupHearingModeService] (23G90 PersonalAudio 0x268c19e18):
 *   - When com.apple.HearingModeService (owned by pruned com.apple.cloudpaird/audioaccessoryd)
 *     is absent, return false immediately (0 alloc, 0 dlopen, 0 XPC, 0 CPU, 0 dark wakeups).
 *   - When the service IS present, still bound rapid invalidationHandler/interruptionHandler
 *     re-entry to RW_HM_RETRY_BURST_MAX attempts per 30 s window so a crashing daemon can
 *     never trigger an unbounded tight retry loop or memory leak.
 */
static inline bool
rw_hm_setup_allow(bool guard_enabled, bool service_available, uint64_t now_ns, rw_hm_retry_state_t *st)
{
	if (!guard_enabled) {
		return true;
	}
	if (!service_available) {
		if (st != NULL) {
			st->suppressed_count++;
		}
		return false;
	}
	if (st == NULL) {
		return true;
	}
	if (st->rapid_count == 0u ||
	    now_ns < st->window_start_ns ||
	    (now_ns - st->window_start_ns) >= RW_HM_RETRY_COOLDOWN_NS) {
		st->window_start_ns = now_ns;
		st->rapid_count = 1u;
		return true;
	}
	if (st->rapid_count < RW_HM_RETRY_BURST_MAX) {
		st->rapid_count++;
		return true;
	}
	st->suppressed_count++;
	return false;
}
/* ---- End pure v27 HearingModeService anti-storm guard helpers ---- */

/* ---- Pure v79 SpringBoard carrier OTA provisioning alert guard (host-testable) ---- */
static inline bool
rw_sb_prov_guard_env_enabled(const char *env_val)
{
	if (env_val == NULL || env_val[0] == '\0') {
		return true;
	}
	if (strcmp(env_val, "0") == 0 ||
	    strcmp(env_val, "off") == 0 || strcmp(env_val, "OFF") == 0 ||
	    strcmp(env_val, "false") == 0 || strcmp(env_val, "FALSE") == 0) {
		return false;
	}
	return true;
}

/*
 * Suppress legacy CoreTelephony carrier OTA activation alerts in
 * -[SBTelephonyManager _provisioningUpdateWithStatus:slot:] (23G90 0x22445e300):
 *   status 0 -> WAITING_FOR_ACTIVATION_TITLE ("正在等待激活")
 *   status 1 -> PHONE_ACTIVATED ("iPhone已被激活")
 *   status 2 -> SBActivationFailedAlertItem / ACTIVATION_FAILED_TITLE ("iPhone尚未激活")
 * That method solely constructs and presents activation alert items via
 * _setCurrentActivationAlertItem:; suppressing it leaves SIM PIN/PUK, cellular
 * registration, 5G/LTE data, VoLTE, calls, SMS, and SBLockdownManager 100% untouched.
 */
static inline bool
rw_sb_prov_should_suppress(bool guard_enabled, int status)
{
	return guard_enabled && (status == 0 || status == 1 || status == 2);
}
/* ---- End pure v79 SpringBoard carrier OTA provisioning alert guard ---- */

/* ---- Pure Spotlight Siri Suggestions flat-icon helpers (host-testable) ---- */
static inline bool
rw_sp_icon_fix_env_enabled(const char *env_val)
{
	if (env_val == NULL || env_val[0] == '\0') {
		return true;
	}
	if (strcmp(env_val, "0") == 0 ||
	    strcmp(env_val, "off") == 0 || strcmp(env_val, "OFF") == 0 ||
	    strcmp(env_val, "false") == 0 || strcmp(env_val, "FALSE") == 0) {
		return false;
	}
	return true;
}

static inline bool
rw_sp_icon_should_apply_for_proc(const char *proc_name)
{
	return proc_name != NULL && strcmp(proc_name, "Spotlight") == 0;
}

static inline bool
rw_sp_icon_image_matches(uint32_t filetype, bool has_dylib_id, const char *base_name)
{
	if (!has_dylib_id) {
		return filetype == 2u || filetype == 8u; /* MH_EXECUTE || MH_BUNDLE */
	}
	if (base_name == NULL || base_name[0] == '\0') {
		return false;
	}
	return strcmp(base_name, "SpringBoardHome") == 0 ||
	       strcmp(base_name, "SearchUI") == 0 ||
	       strcmp(base_name, "SpotlightUIInternal") == 0;
}
/* ---- End pure Spotlight Siri Suggestions flat-icon helpers ---- */

/* ---- Wave 21: unified dyld add_image filter, Mach-O bounds, console noise & zero-IPC probe gate ---- */
#define RW_T112_MH_MAGIC_64         0xfeedfacfu
#define RW_T112_MAX_NCMDS           4096u
#define RW_T112_MAX_SIZEOFCMDS      (4u * 1024u * 1024u)
#define RW_T112_MIN_DYLIB_NAME_OFF  24u
#define RW_T112_MH_EXECUTE          2u
#define RW_T112_MH_BUNDLE           8u

#define RW_T112_IMG_NONE            0u
#define RW_T112_IMG_SHUTDOWN        1u
#define RW_T112_IMG_CORNER          2u
#define RW_T112_IMG_HEARING         4u

static inline bool
rw_t112_truthy_env(const char *env_val)
{
	if (env_val == NULL || env_val[0] == '\0') {
		return false;
	}
	return strcmp(env_val, "1") == 0 ||
	       strcmp(env_val, "on") == 0 || strcmp(env_val, "ON") == 0 ||
	       strcmp(env_val, "true") == 0 || strcmp(env_val, "TRUE") == 0 ||
	       strcmp(env_val, "yes") == 0 || strcmp(env_val, "YES") == 0;
}

static inline bool
rw_t112_verbose_enabled(const char *env_val)
{
	return rw_t112_truthy_env(env_val);
}

static inline bool
rw_t112_force_probe_enabled(const char *env_val)
{
	return rw_t112_truthy_env(env_val);
}

static inline bool
rw_t112_should_log_hook_detail(bool verbose)
{
	return verbose;
}

static inline bool
rw_hm_should_probe_mach(bool daemon_files_present, bool force_probe)
{
	return daemon_files_present || force_probe;
}

static inline bool
rw_t112_macho_header_valid(uint32_t magic, uint32_t ncmds, uint32_t sizeofcmds)
{
	if (magic != RW_T112_MH_MAGIC_64) {
		return false;
	}
	if (ncmds == 0u || ncmds > RW_T112_MAX_NCMDS) {
		return false;
	}
	if (sizeofcmds < 8u || sizeofcmds > RW_T112_MAX_SIZEOFCMDS) {
		return false;
	}
	return true;
}

static inline bool
rw_t112_dylib_name_offset_valid(uint32_t name_off, uint32_t cmdsize)
{
	return name_off >= RW_T112_MIN_DYLIB_NAME_OFF && name_off < cmdsize;
}

static inline bool
rw_t112_all_hooks_done(
    bool sd_enabled, bool sd_done,
    bool corner_enabled, bool corner_done,
    bool hm_enabled, bool hm_done)
{
	if (sd_enabled && !sd_done) {
		return false;
	}
	if (corner_enabled && !corner_done) {
		return false;
	}
	if (hm_enabled && !hm_done) {
		return false;
	}
	return true;
}

static inline unsigned
rw_t112_image_action(
    bool in_register,
    bool sd_need,
    bool corner_need,
    bool hm_need,
    uint32_t filetype,
    bool has_dylib_id,
    const char *base_name)
{
	unsigned act = RW_T112_IMG_NONE;

	if (in_register || (!sd_need && !corner_need && !hm_need)) {
		return RW_T112_IMG_NONE;
	}
	if (!has_dylib_id) {
		if (filetype == RW_T112_MH_EXECUTE || filetype == RW_T112_MH_BUNDLE) {
			if (sd_need) {
				act |= RW_T112_IMG_SHUTDOWN;
			}
			if (corner_need) {
				act |= RW_T112_IMG_CORNER;
			}
			if (hm_need) {
				act |= RW_T112_IMG_HEARING;
			}
		}
		return act;
	}
	if (base_name == NULL || base_name[0] == '\0') {
		return RW_T112_IMG_NONE;
	}
	if (sd_need && (
	    strcmp(base_name, "SpringBoard") == 0 ||
	    strcmp(base_name, "SpringBoardUI") == 0 ||
	    strcmp(base_name, "SpringBoardUIServices") == 0 ||
	    strcmp(base_name, "FrontBoard") == 0 ||
	    strcmp(base_name, "FrontBoardServices") == 0 ||
	    strcmp(base_name, "CoreBluetooth") == 0)) {
		act |= RW_T112_IMG_SHUTDOWN;
	}
	if (corner_need && (
	    strcmp(base_name, "SpringBoard") == 0 ||
	    strcmp(base_name, "SpringBoardHome") == 0 ||
	    strcmp(base_name, "SpringBoardFoundation") == 0)) {
		act |= RW_T112_IMG_CORNER;
	}
	if (hm_need && (
	    strcmp(base_name, "HearingModeService") == 0 ||
	    strcmp(base_name, "PersonalAudio") == 0 ||
	    strcmp(base_name, "HearingUtilities") == 0 ||
	    strcmp(base_name, "HearingCore") == 0)) {
		act |= RW_T112_IMG_HEARING;
	}
	return act;
}
/* ---- End Wave 21 pure helpers ---- */

#ifndef RW_T112_HOST_TEST

#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

_Static_assert(RW_T112_MH_EXECUTE == MH_EXECUTE && RW_T112_MH_BUNDLE == MH_BUNDLE,
    "Mach-O filetype constants mismatch");
_Static_assert(RW_T112_MH_MAGIC_64 == MH_MAGIC_64 &&
    RW_T112_MIN_DYLIB_NAME_OFF == sizeof(struct dylib_command),
    "Mach-O 64/dylib_command constants mismatch");

extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *pool);

static bool g_rw_t112_verbose = false;
static bool g_rw_hm_force_probe = false;
static volatile int g_rw_t112_in_add_image_register = 0;

static void say(const char *format, ...) __attribute__((format(printf, 1, 2)));

static void
say(const char *format, ...)
{
	char line[768];
	va_list ap;
	int n, console;
	ssize_t wr;

	va_start(ap, format);
	n = vsnprintf(line, sizeof(line), format, ap);
	va_end(ap);
	if (n <= 0) {
		return;
	}
	if (n >= (int)sizeof(line)) {
		n = (int)sizeof(line) - 1;
	}
	do {
		wr = write(2, line, (size_t)n);
	} while (wr < 0 && errno == EINTR);
	do {
		console = open("/dev/console", O_WRONLY | O_APPEND | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
	} while (console < 0 && errno == EINTR);
	if (console >= 0) {
		do {
			wr = write(console, line, (size_t)n);
		} while (wr < 0 && errno == EINTR);
		(void)wr;
		(void)close(console);
	}
}

static int
rw_hook_class_method_inst(Class cls, const char *sel_name, IMP repl, IMP *orig)
{
	Method m = cls != Nil ? class_getInstanceMethod(cls, sel_registerName(sel_name)) : NULL;
	IMP cur;

	if (m == NULL) {
		return 0;
	}
	cur = method_getImplementation(m);
	if (cur != repl) {
		if (orig != NULL && *orig == NULL) {
			__atomic_store_n(orig, cur, __ATOMIC_RELEASE);
		}
		method_setImplementation(m, repl);
	}
	return 1;
}

static bool
rw_responds(id obj, SEL sel)
{
	if (obj == nil || sel == NULL) {
		return false;
	}
	return ((BOOL (*)(id, SEL, SEL))objc_msgSend)(obj, sel_registerName("respondsToSelector:"), sel) != NO;
}

/* ---- Instant OLED shutdown blank + skip blocking LPEM tasks (trial-112, SpringBoard only) ---- */
static volatile int g_rw_sd_enabled;
static volatile int g_rw_sd_active;
static volatile int g_rw_sd_blanked;
static volatile int g_rw_sd_hooked_view;
static volatile int g_rw_sd_hooked_vc;
static volatile int g_rw_sd_hooked_rm;
static volatile int g_rw_sd_hooked_fb;
static volatile int g_rw_sd_hooked_cb;

static void (*orig_sb_slider_complete)(id, SEL);
static void (*orig_sb_vc_req_pd)(id, SEL, id);
static void (*orig_sb_rm_shutdown)(id, SEL, id);
static void (*orig_sb_rm_kill_apps)(id, SEL, long long, id, double, id);
static void (*orig_fb_async_start)(id, SEL, id, double, id);
static void (*orig_cb_activate)(id, SEL, void (^)(id));

static void
rw_trigger_shutdown_blank(const char *tag)
{
	int one = 1;
	if (__sync_bool_compare_and_swap(&g_rw_sd_blanked, 0, 1)) {
		int rc = sysctlbyname("hw.nx789j_shutdown_blank", NULL, NULL, &one, sizeof(one));
		say("[redwood26] shutdown-blank(%s) -> rc=%d errno=%d\n", tag, rc, rc != 0 ? errno : 0);
	}
}

static void
rw_sb_slider_complete(id self, SEL sel)
{
	void (*orig_fn)(id, SEL) = __atomic_load_n(&orig_sb_slider_complete, __ATOMIC_ACQUIRE);

	rw_trigger_shutdown_blank("slider");
	/* Panel is already physically dark; skip 0.35s fade animation & notify delegate directly. */
	SEL s_notify = sel_registerName("_notifyDelegatePowerDown");
	if (self != nil && ((BOOL (*)(id, SEL, SEL))objc_msgSend)(self, sel_registerName("respondsToSelector:"), s_notify)) {
		((void (*)(id, SEL))objc_msgSend)(self, s_notify);
		return;
	}
	if (orig_fn != NULL) {
		orig_fn(self, sel);
	}
}

static void
rw_sb_vc_req_pd(id self, SEL sel, id view)
{
	void (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_sb_vc_req_pd, __ATOMIC_ACQUIRE);

	rw_trigger_shutdown_blank("vc");
	if (orig_fn != NULL) {
		orig_fn(self, sel, view);
	}
}

static void
rw_sb_rm_shutdown(id self, SEL sel, id options)
{
	void (*orig_fn)(id, SEL, id) = __atomic_load_n(&orig_sb_rm_shutdown, __ATOMIC_ACQUIRE);
	BOOL is_sd = NO, is_rb = NO;
	SEL s_resp = sel_registerName("respondsToSelector:");
	SEL s_sd = sel_registerName("isShutdown");
	SEL s_rb = sel_registerName("isReboot");

	if (options != nil) {
		if (((BOOL (*)(id, SEL, SEL))objc_msgSend)(options, s_resp, s_sd)) {
			is_sd = ((BOOL (*)(id, SEL))objc_msgSend)(options, s_sd);
		}
		if (((BOOL (*)(id, SEL, SEL))objc_msgSend)(options, s_resp, s_rb)) {
			is_rb = ((BOOL (*)(id, SEL))objc_msgSend)(options, s_rb);
		}
	}
	if (is_sd && !is_rb) {
		__atomic_store_n(&g_rw_sd_active, 1, __ATOMIC_RELEASE);
		rw_trigger_shutdown_blank("restart_mgr");
	}
	if (orig_fn != NULL) {
		orig_fn(self, sel, options);
	}
}

static void
rw_sb_rm_kill_apps(id self, SEL sel, long long reason, id desc, double expiration, id completion)
{
	void (*orig_fn)(id, SEL, long long, id, double, id) =
	    __atomic_load_n(&orig_sb_rm_kill_apps, __ATOMIC_ACQUIRE);

	if (__atomic_load_n(&g_rw_sd_active, __ATOMIC_ACQUIRE) && expiration > 0.25) {
		expiration = 0.25;
	}
	if (orig_fn != NULL) {
		orig_fn(self, sel, reason, desc, expiration, completion);
	}
}

static void
rw_fb_async_start(id self, SEL sel, id name, double timeout, id workItem)
{
	void (*orig_fn)(id, SEL, id, double, id) =
	    __atomic_load_n(&orig_fb_async_start, __ATOMIC_ACQUIRE);

	if (__atomic_load_n(&g_rw_sd_active, __ATOMIC_ACQUIRE)) {
		say("[redwood26] shutdown: skip blocking FBAsynchronousShutdownTask (timeout=%.1fs)\n", timeout);
		return;
	}
	if (orig_fn != NULL) {
		orig_fn(self, sel, name, timeout, workItem);
	}
}

static void
rw_cb_activate(id self, SEL sel, void (^completion)(id))
{
	void (*orig_fn)(id, SEL, void (^)(id)) =
	    __atomic_load_n(&orig_cb_activate, __ATOMIC_ACQUIRE);

	if (__atomic_load_n(&g_rw_sd_active, __ATOMIC_ACQUIRE)) {
		say("[redwood26] shutdown: bypass CBController LPM activate wait\n");
		if (completion != NULL) {
			completion(nil);
		}
		return;
	}
	if (orig_fn != NULL) {
		orig_fn(self, sel, completion);
	}
}

static bool
rw_sb_fast_shutdown_done(void)
{
	return __atomic_load_n(&g_rw_sd_hooked_view, __ATOMIC_ACQUIRE) != 0 &&
	       __atomic_load_n(&g_rw_sd_hooked_vc, __ATOMIC_ACQUIRE) != 0 &&
	       __atomic_load_n(&g_rw_sd_hooked_rm, __ATOMIC_ACQUIRE) != 0 &&
	       __atomic_load_n(&g_rw_sd_hooked_fb, __ATOMIC_ACQUIRE) != 0 &&
	       __atomic_load_n(&g_rw_sd_hooked_cb, __ATOMIC_ACQUIRE) != 0;
}

static int
rw_sb_fast_shutdown_hook_count(void)
{
	return (__atomic_load_n(&g_rw_sd_hooked_view, __ATOMIC_ACQUIRE) ? 1 : 0) +
	       (__atomic_load_n(&g_rw_sd_hooked_vc, __ATOMIC_ACQUIRE) ? 1 : 0) +
	       (__atomic_load_n(&g_rw_sd_hooked_rm, __ATOMIC_ACQUIRE) ? 1 : 0) +
	       (__atomic_load_n(&g_rw_sd_hooked_fb, __ATOMIC_ACQUIRE) ? 1 : 0) +
	       (__atomic_load_n(&g_rw_sd_hooked_cb, __ATOMIC_ACQUIRE) ? 1 : 0);
}

static void
rw_sb_fast_shutdown_apply_hooks(void)
{
	if (!g_rw_sd_enabled || rw_sb_fast_shutdown_done()) {
		return;
	}
	if (!__atomic_load_n(&g_rw_sd_hooked_view, __ATOMIC_ACQUIRE)) {
		Class c = objc_getClass("SBUIPowerDownView");
		if (c != Nil && __sync_bool_compare_and_swap(&g_rw_sd_hooked_view, 0, 1)) {
			int ok = rw_hook_class_method_inst(c, "_powerDownSliderDidCompleteSlide",
			    (IMP)rw_sb_slider_complete, (IMP *)&orig_sb_slider_complete);
			if (rw_t112_should_log_hook_detail(g_rw_t112_verbose)) {
				say("[redwood26] hook SBUIPowerDownView slider -> %d\n", ok);
			}
		}
	}
	if (!__atomic_load_n(&g_rw_sd_hooked_vc, __ATOMIC_ACQUIRE)) {
		Class c = objc_getClass("SBPowerDownViewController");
		if (c != Nil && __sync_bool_compare_and_swap(&g_rw_sd_hooked_vc, 0, 1)) {
			int ok = rw_hook_class_method_inst(c, "powerDownViewRequestPowerDown:",
			    (IMP)rw_sb_vc_req_pd, (IMP *)&orig_sb_vc_req_pd);
			if (rw_t112_should_log_hook_detail(g_rw_t112_verbose)) {
				say("[redwood26] hook SBPowerDownViewController req -> %d\n", ok);
			}
		}
	}
	if (!__atomic_load_n(&g_rw_sd_hooked_rm, __ATOMIC_ACQUIRE)) {
		Class c = objc_getClass("SBRestartManager");
		if (c != Nil && __sync_bool_compare_and_swap(&g_rw_sd_hooked_rm, 0, 1)) {
			int ok1 = rw_hook_class_method_inst(c, "_shutdownUsingOptions:",
			    (IMP)rw_sb_rm_shutdown, (IMP *)&orig_sb_rm_shutdown);
			int ok2 = rw_hook_class_method_inst(c,
			    "_killAllAppsForPendingExitWithReason:description:expiration:completion:",
			    (IMP)rw_sb_rm_kill_apps, (IMP *)&orig_sb_rm_kill_apps);
			if (rw_t112_should_log_hook_detail(g_rw_t112_verbose)) {
				say("[redwood26] hook SBRestartManager shutdown=%d kill=%d\n", ok1, ok2);
			}
		}
	}
	if (!__atomic_load_n(&g_rw_sd_hooked_fb, __ATOMIC_ACQUIRE)) {
		Class c = objc_getClass("FBAsynchronousShutdownTask");
		if (c != Nil && __sync_bool_compare_and_swap(&g_rw_sd_hooked_fb, 0, 1)) {
			Class mc = object_getClass((id)c);
			int ok = mc != Nil ? rw_hook_class_method_inst(mc, "startTaskWithName:timeout:workItem:",
			    (IMP)rw_fb_async_start, (IMP *)&orig_fb_async_start) : 0;
			if (rw_t112_should_log_hook_detail(g_rw_t112_verbose)) {
				say("[redwood26] hook FBAsynchronousShutdownTask -> %d\n", ok);
			}
		}
	}
	if (!__atomic_load_n(&g_rw_sd_hooked_cb, __ATOMIC_ACQUIRE)) {
		Class c = objc_getClass("CBController");
		if (c != Nil && __sync_bool_compare_and_swap(&g_rw_sd_hooked_cb, 0, 1)) {
			int ok = rw_hook_class_method_inst(c, "activateWithCompletion:",
			    (IMP)rw_cb_activate, (IMP *)&orig_cb_activate);
			if (rw_t112_should_log_hook_detail(g_rw_t112_verbose)) {
				say("[redwood26] hook CBController activate -> %d\n", ok);
			}
		}
	}
}

static void
rw_sb_fast_shutdown_fixes(const char *name)
{
	if (name != NULL && strcmp(name, "SpringBoard") == 0) {
		g_rw_sd_enabled = 1;
		rw_sb_fast_shutdown_apply_hooks();
	}
}

/* ---- Step 27A: RedMagic side physical slider -> native iOS 26 Silent/Ring UI (SpringBoard only) ---- */

#define RW_SLIDER_HUD_HOLD_MS       2200LL  /* Native Dynamic Island / Top Pill visibility window */
#define RW_SLIDER_SYNC_DELAY_MS     120LL   /* Post-AVSC belt-and-suspenders element sync */

static id g_slider_preview;                 /* Main-queue-only retained SBSystemActionPreviewAssertion */
static uint64_t g_slider_preview_gen;       /* Main-queue-only monotonic dismissal generation */

static id
rw_sb_get_ringer_control(void)
{
	Class uiapp_cls = objc_getClass("UIApplication");
	SEL s_shared = sel_registerName("sharedApplication");
	SEL s_rc = sel_registerName("ringerControl");
	id app;

	if (uiapp_cls == Nil || !rw_responds((id)uiapp_cls, s_shared)) {
		return nil;
	}
	app = ((id (*)(Class, SEL))objc_msgSend)(uiapp_cls, s_shared);
	if (app == nil || !rw_responds(app, s_rc)) {
		return nil;
	}
	return ((id (*)(id, SEL))objc_msgSend)(app, s_rc);
}

static id
rw_sb_get_ivar_obj(id obj, const char *ivar_name)
{
	Ivar iv;

	if (obj == nil || ivar_name == NULL) {
		return nil;
	}
	iv = class_getInstanceVariable(object_getClass(obj), ivar_name);
	if (iv == NULL) {
		return nil;
	}
	return object_getIvar(obj, iv);
}

static void
rw_sb_nudge_hud_presentable(id elem, BOOL muted)
{
	SEL s_is_silent = sel_registerName("isRingerSilent");
	SEL s_is_prev = sel_registerName("isActivatedForPreviewing");
	SEL s_set_prev = sel_registerName("setActivatedForPreviewing:");
	SEL s_set_silent = sel_registerName("setRingerSilent:");
	SEL s_present = sel_registerName("presentForMuteChange:");
	BOOL cur_silent = !muted;
	BOOL cur_prev = YES;

	if (elem == nil) {
		return;
	}
	if (rw_responds(elem, s_is_silent)) {
		cur_silent = ((BOOL (*)(id, SEL))objc_msgSend)(elem, s_is_silent);
	}
	if (rw_responds(elem, s_is_prev)) {
		cur_prev = ((BOOL (*)(id, SEL))objc_msgSend)(elem, s_is_prev);
	}
	if (cur_silent != muted || cur_prev) {
		if (rw_responds(elem, s_set_prev)) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(elem, s_set_prev, NO);
		}
		if (rw_responds(elem, s_set_silent)) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(elem, s_set_silent, muted);
		}
		if (rw_responds(elem, s_present)) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(elem, s_present, YES);
		}
	}
}

static void
rw_sb_dismiss_slider_preview_main(uint64_t expected_gen)
{
	void *pool;
	id p;

	if (expected_gen != g_slider_preview_gen || g_slider_preview == nil) {
		return;
	}
	pool = objc_autoreleasePoolPush();
	p = g_slider_preview;
	g_slider_preview = nil;
	/*
	 * Disassembly-verified on 23G90__iPhone18,1 SBSystemActionPreviewAssertion (0x2243dfdb8):
	 * does NOT implement -invalidate; uses -invalidateWithResult:(NSUInteger)0 (ActionPerformed)
	 * which clears previewing & invalidates SBRingerAlertElement alertAssertion cleanly!
	 */
	if (rw_responds(p, sel_registerName("invalidateWithResult:"))) {
		((void (*)(id, SEL, unsigned long))objc_msgSend)(p, sel_registerName("invalidateWithResult:"), 0UL);
	} else if (rw_responds(p, sel_registerName("invalidateAfterDefaultTimeoutForActionCancelled"))) {
		((void (*)(id, SEL))objc_msgSend)(p, sel_registerName("invalidateAfterDefaultTimeoutForActionCancelled"));
	}
	((void (*)(id, SEL))objc_msgSend)(p, sel_registerName("release"));
	objc_autoreleasePoolPop(pool);
}

static void
rw_sb_apply_slider_main(uint64_t seq, BOOL muted, BOOL ios_feedback, BOOL simulated, int retry_left)
{
	void *pool;
	id rc;
	CFStringRef reason = CFSTR("RedMagicSlider");
	SEL s_preview = sel_registerName("previewRingerStateForReason:");
	SEL s_set_muted = sel_registerName("setRingerMuted:withFeedback:reason:clientType:");
	uint64_t my_gen;

	if (__atomic_load_n(&g_rw_sd_active, __ATOMIC_ACQUIRE)) {
		return;
	}
	pool = objc_autoreleasePoolPush();
	rc = rw_sb_get_ringer_control();
	if (rc == nil) {
		objc_autoreleasePoolPop(pool);
		if (retry_left > 0) {
			dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 500LL * NSEC_PER_MSEC),
			    dispatch_get_main_queue(), ^{
				rw_sb_apply_slider_main(seq, muted, ios_feedback, simulated, retry_left - 1);
			});
		} else {
			say("[redwood26] slider-ui: seq=%llu ringerControl nil (dropped)\n",
			    (unsigned long long)seq);
		}
		return;
	}

	/*
	 * 1. Acquire preview assertion FIRST on iPhone18,1 (MGGetBoolAnswer(@"ringer-switch") == NO):
	 *    creates & presents SBRingerAlertElement (+0x40) in Dynamic Island / Top Pill so
	 *    -[SBRingerControl cache:didUpdateRingerMuted:] passes isHUDActive (0x224c69084)
	 *    and runs activateRingerHUD -> presentForMuteChange:YES!
	 *    Also check -isValid in case the user or system dismissed a prior preview early.
	 */
	if (g_slider_preview != nil && rw_responds(g_slider_preview, sel_registerName("isValid"))) {
		if (!((BOOL (*)(id, SEL))objc_msgSend)(g_slider_preview, sel_registerName("isValid"))) {
			((void (*)(id, SEL))objc_msgSend)(g_slider_preview, sel_registerName("release"));
			g_slider_preview = nil;
		}
	}
	if (g_slider_preview == nil && rw_responds(rc, s_preview)) {
		id p = ((id (*)(id, SEL, id))objc_msgSend)(rc, s_preview, (id)reason);
		if (p != nil) {
			g_slider_preview = ((id (*)(id, SEL))objc_msgSend)(p, sel_registerName("retain"));
		}
	}

	/* 2. Toggle true system Silent Mode via AVSystemController (clientType=2, same as Control Center). */
	if (rw_responds(rc, s_set_muted)) {
		((void (*)(id, SEL, BOOL, BOOL, id, long long))objc_msgSend)(
		    rc, s_set_muted, muted, ios_feedback, (id)reason, 2LL);
	}

	my_gen = ++g_slider_preview_gen;

	/*
	 * 3. Belt-and-suspenders 120 ms sync: if AVSystemController already held the target state
	 *    (e.g. repeated test toggle) or was asynchronous, ensure SBRingerAlertElement reflects
	 *    exact target mute state with presentForMuteChange:YES, and log verifiable telemetry.
	 */
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, RW_SLIDER_SYNC_DELAY_MS * NSEC_PER_MSEC),
	    dispatch_get_main_queue(), ^{
		void *ipool;
		id cur_rc, elem, hud_vc;
		BOOL elem_silent = NO;

		if (my_gen != g_slider_preview_gen || __atomic_load_n(&g_rw_sd_active, __ATOMIC_ACQUIRE)) {
			return;
		}
		ipool = objc_autoreleasePoolPush();
		cur_rc = rw_sb_get_ringer_control();
		elem = rw_sb_get_ivar_obj(cur_rc, "_ringerAlertElement");
		hud_vc = rw_sb_get_ivar_obj(cur_rc, "_ringerHUDViewController");
		if (elem != nil) {
			rw_sb_nudge_hud_presentable(elem, muted);
			if (rw_responds(elem, sel_registerName("isRingerSilent"))) {
				elem_silent = ((BOOL (*)(id, SEL))objc_msgSend)(elem, sel_registerName("isRingerSilent"));
			}
		} else if (hud_vc != nil) {
			rw_sb_nudge_hud_presentable(hud_vc, muted);
		}
		say("[redwood26] slider-ui: seq=%llu state=%s sim=%d fb=%d preview=%p elem=%p elem_silent=%d\n",
		    (unsigned long long)seq, muted ? "SILENT" : "RING",
		    simulated ? 1 : 0, ios_feedback ? 1 : 0,
		    (void *)g_slider_preview, (void *)elem, elem_silent ? 1 : 0);
		objc_autoreleasePoolPop(ipool);
	});

	/* 4. Smoothly auto-dismiss Dynamic Island / Top Pill after native hold window. */
	dispatch_after(dispatch_time(DISPATCH_TIME_NOW, RW_SLIDER_HUD_HOLD_MS * NSEC_PER_MSEC),
	    dispatch_get_main_queue(), ^{
		rw_sb_dismiss_slider_preview_main(my_gen);
	});

	objc_autoreleasePoolPop(pool);
}

static int rw_sb_corner_hook_done(void);
static int rw_sb_hearing_mode_hook_count(void);

static void *
rw_sb_slider_watch_thread(void *arg)
{
	uint64_t ev = 0;
	uint64_t last_seq = 0;
	bool latched = false;
	int enoent_cnt = 0;

	(void)arg;
	while (!__atomic_load_n(&g_rw_sd_active, __ATOMIC_ACQUIRE)) {
		size_t len = sizeof(ev);
		if (sysctlbyname("hw.nx789j_slider_event", &ev, &len, NULL, 0) == 0 && len == sizeof(ev)) {
			uint64_t seq = ev >> 8;
			enoent_cnt = 0;
			if (!latched) {
				/* Record initial sequence silently on SpringBoard startup (#262 silent boot!). */
				last_seq = seq;
				latched = true;
				say("[redwood26] t112 ready (boot seq=%llu state=%s usable=%u init=%u dark_poll=400ms sd=%d/5 cr=%d hm=%d/2)\n",
				    (unsigned long long)seq,
				    (ev & RW_SLIDER_FLAG_MUTED) ? "SILENT" : "RING",
				    (unsigned)((ev & RW_SLIDER_FLAG_USABLE) ? 1u : 0u),
				    (unsigned)((ev & RW_SLIDER_FLAG_INIT) ? 1u : 0u),
				    rw_sb_fast_shutdown_hook_count(),
				    rw_sb_corner_hook_done(),
				    rw_sb_hearing_mode_hook_count());
			} else if (seq != last_seq) {
				BOOL muted = (ev & RW_SLIDER_FLAG_MUTED) ? YES : NO;
				BOOL simulated = (ev & RW_SLIDER_FLAG_SIMULATED) ? YES : NO;
				BOOL ios_fb = (!simulated && (ev & RW_SLIDER_FLAG_IOS_HAPTIC)) ? YES : NO;
				last_seq = seq;
				dispatch_async(dispatch_get_main_queue(), ^{
					rw_sb_apply_slider_main(seq, muted, ios_fb, simulated, 6);
				});
			}
			usleep(rw_sb_slider_poll_us(ev));
		} else {
			if (errno == ENOENT) {
				enoent_cnt++;
				if (enoent_cnt >= 30) {
					say("[redwood26] slider-watch: hw.nx789j_slider_event absent; stopping\n");
					return NULL;
				}
			}
			usleep(500000u);
		}
	}
	return NULL;
}

static void
rw_sb_slider_ringer_fixes(const char *name)
{
	pthread_t thr;

	if (name == NULL || strcmp(name, "SpringBoard") != 0) {
		return;
	}
	if (pthread_create(&thr, NULL, rw_sb_slider_watch_thread, NULL) == 0) {
		pthread_detach(thr);
	}
}

/* ---- B1-v2: Full-Screen-only 6pt bezel corners in SpringBoard (preserves Dynamic Island, Switcher cards & smooth icon->edge morph) ---- */
static bool g_rw_corner_override = true;
static double g_rw_corner_target = RW_DISPLAY_CORNER_RADIUS_DEFAULT;
static volatile int g_rw_corner_fs_hooked;
static ptrdiff_t g_rw_deck_to_fs_dir_off = -1;

typedef rw_corner_radii_t (*rw_corner_radii_for_index_fn)(id, SEL, unsigned long);
static rw_corner_radii_for_index_fn orig_rw_fs_floor_cr;
static rw_corner_radii_for_index_fn orig_rw_deck_to_fs_cr;
static rw_corner_radii_for_index_fn orig_rw_home_center_zoom_cr;
static rw_corner_radii_for_index_fn orig_rw_fs_center_down_cr;
static rw_corner_radii_for_index_fn orig_rw_dosido_cr;
static rw_corner_radii_for_index_fn orig_rw_grid_to_active_cr;

static bool
rw_sb_call_bool_sel(id obj, const char *sel_name)
{
	SEL s = sel_registerName(sel_name);
	if (obj == nil || !((BOOL (*)(id, SEL, SEL))objc_msgSend)(obj, sel_registerName("respondsToSelector:"), s)) {
		return false;
	}
	return ((BOOL (*)(id, SEL))objc_msgSend)(obj, s) ? true : false;
}

static int
rw_sb_corner_hook_done(void)
{
	return __atomic_load_n(&g_rw_corner_fs_hooked, __ATOMIC_ACQUIRE) ? 1 : 0;
}

static rw_corner_radii_t
rw_sb_fs_floor_corner_radii(id self, SEL sel, unsigned long idx)
{
	rw_corner_radii_for_index_fn orig_fn = __atomic_load_n(&orig_rw_fs_floor_cr, __ATOMIC_ACQUIRE);
	rw_corner_radii_t r = { 0.0, 0.0, 0.0, 0.0 };

	if (orig_fn == NULL) {
		return r;
	}
	r = orig_fn(self, sel, idx);
	if (g_rw_corner_override) {
		r = rw_sb_fullscreen_corner_radii(r, g_rw_corner_target);
	}
	return r;
}

static rw_corner_radii_t
rw_sb_deck_to_fs_corner_radii(id self, SEL sel, unsigned long idx)
{
	rw_corner_radii_for_index_fn orig_fn = __atomic_load_n(&orig_rw_deck_to_fs_cr, __ATOMIC_ACQUIRE);
	rw_corner_radii_t r = { 0.0, 0.0, 0.0, 0.0 };

	if (orig_fn == NULL) {
		return r;
	}
	r = orig_fn(self, sel, idx);
	if (g_rw_corner_override && g_rw_deck_to_fs_dir_off > 0) {
		long dir = 1;
		memcpy(&dir, (const char *)self + g_rw_deck_to_fs_dir_off, sizeof(dir));
		if (rw_sb_deck_to_fs_should_flatten(dir, rw_sb_call_bool_sel(self, "isUpdatingLayout"))) {
			r = rw_sb_fullscreen_corner_radii(r, g_rw_corner_target);
		}
	}
	return r;
}

static rw_corner_radii_t
rw_sb_home_center_zoom_corner_radii(id self, SEL sel, unsigned long idx)
{
	rw_corner_radii_for_index_fn orig_fn = __atomic_load_n(&orig_rw_home_center_zoom_cr, __ATOMIC_ACQUIRE);
	rw_corner_radii_t r = { 0.0, 0.0, 0.0, 0.0 };

	if (orig_fn == NULL) {
		return r;
	}
	r = orig_fn(self, sel, idx);
	if (g_rw_corner_override && rw_sb_call_bool_sel(self, "isUpdatingLayout")) {
		r = rw_sb_fullscreen_corner_radii(r, g_rw_corner_target);
	}
	return r;
}

static rw_corner_radii_t
rw_sb_fs_center_down_corner_radii(id self, SEL sel, unsigned long idx)
{
	rw_corner_radii_for_index_fn orig_fn = __atomic_load_n(&orig_rw_fs_center_down_cr, __ATOMIC_ACQUIRE);
	rw_corner_radii_t r = { 0.0, 0.0, 0.0, 0.0 };

	if (orig_fn == NULL) {
		return r;
	}
	r = orig_fn(self, sel, idx);
	if (g_rw_corner_override && rw_sb_call_bool_sel(self, "isPreparingLayout")) {
		r = rw_sb_fullscreen_corner_radii(r, g_rw_corner_target);
	}
	return r;
}

static rw_corner_radii_t
rw_sb_dosido_corner_radii(id self, SEL sel, unsigned long idx)
{
	rw_corner_radii_for_index_fn orig_fn = __atomic_load_n(&orig_rw_dosido_cr, __ATOMIC_ACQUIRE);
	rw_corner_radii_t r = { 0.0, 0.0, 0.0, 0.0 };

	if (orig_fn == NULL) {
		return r;
	}
	r = orig_fn(self, sel, idx);
	if (g_rw_corner_override && rw_sb_call_bool_sel(self, "isUpdatingLayout")) {
		r = rw_sb_fullscreen_corner_radii(r, g_rw_corner_target);
	}
	return r;
}

static rw_corner_radii_t
rw_sb_grid_to_active_corner_radii(id self, SEL sel, unsigned long idx)
{
	rw_corner_radii_for_index_fn orig_fn = __atomic_load_n(&orig_rw_grid_to_active_cr, __ATOMIC_ACQUIRE);
	rw_corner_radii_t r = { 0.0, 0.0, 0.0, 0.0 };

	if (orig_fn == NULL) {
		return r;
	}
	r = orig_fn(self, sel, idx);
	if (g_rw_corner_override && rw_sb_call_bool_sel(self, "_isEffectivelyFullScreen")) {
		r = rw_sb_fullscreen_corner_radii(r, g_rw_corner_target);
	}
	return r;
}

static void
rw_sb_corner_apply_hooks(void)
{
	if (!g_rw_corner_override || __atomic_load_n(&g_rw_corner_fs_hooked, __ATOMIC_ACQUIRE)) {
		return;
	}
	Class fs_floor = objc_getClass("_SBFullScreenAppFloorSwitcherModifier");
	if (fs_floor == Nil || !__sync_bool_compare_and_swap(&g_rw_corner_fs_hooked, 0, 1)) {
		return;
	}
	int ok_fs = rw_hook_class_method_inst(fs_floor, "cornerRadiiForIndex:",
	    (IMP)rw_sb_fs_floor_corner_radii, (IMP *)&orig_rw_fs_floor_cr);

	int ok_deck = 0;
	Class deck_to_fs = objc_getClass("SBDeckToFullScreenSwitcherModifier");
	if (deck_to_fs != Nil) {
		Ivar dir_iv = class_getInstanceVariable(deck_to_fs, "_direction");
		if (dir_iv != NULL) {
			g_rw_deck_to_fs_dir_off = ivar_getOffset(dir_iv);
			ok_deck = rw_hook_class_method_inst(deck_to_fs, "cornerRadiiForIndex:",
			    (IMP)rw_sb_deck_to_fs_corner_radii, (IMP *)&orig_rw_deck_to_fs_cr);
		}
	}

	int ok_hcz = 0;
	Class hcz = objc_getClass("SBHomeToFullScreenCenterZoomSwitcherModifier");
	if (hcz != Nil) {
		ok_hcz = rw_hook_class_method_inst(hcz, "cornerRadiiForIndex:",
		    (IMP)rw_sb_home_center_zoom_corner_radii, (IMP *)&orig_rw_home_center_zoom_cr);
	}

	int ok_fcd = 0;
	Class fcd = objc_getClass("SBFullScreenToHomeCenterZoomDownSwitcherModifier");
	if (fcd != Nil) {
		ok_fcd = rw_hook_class_method_inst(fcd, "cornerRadiiForIndex:",
		    (IMP)rw_sb_fs_center_down_corner_radii, (IMP *)&orig_rw_fs_center_down_cr);
	}

	int ok_dos = 0;
	Class dos = objc_getClass("SBDosidoSwitcherModifier");
	if (dos != Nil) {
		ok_dos = rw_hook_class_method_inst(dos, "cornerRadiiForIndex:",
		    (IMP)rw_sb_dosido_corner_radii, (IMP *)&orig_rw_dosido_cr);
	}

	int ok_grid = 0;
	Class g2a = objc_getClass("SBGridToActiveAppLayoutsSwitcherModifier");
	if (g2a != Nil) {
		ok_grid = rw_hook_class_method_inst(g2a, "cornerRadiiForIndex:",
		    (IMP)rw_sb_grid_to_active_corner_radii, (IMP *)&orig_rw_grid_to_active_cr);
	}

	if (rw_t112_should_log_hook_detail(g_rw_t112_verbose)) {
		say("[redwood26] corner-radius-v2: full-screen endpoints -> %.1fpt "
		    "(floor=%d deck2fs=%d dirOff=%td hcz=%d fcd=%d dosido=%d grid2fs=%d; UIScreen/Island/Switcher native)\n",
		    g_rw_corner_target, ok_fs, ok_deck, g_rw_deck_to_fs_dir_off, ok_hcz, ok_fcd, ok_dos, ok_grid);
	}
}

static void
rw_sb_display_corner_fixes(const char *name)
{
	if (name == NULL || strcmp(name, "SpringBoard") != 0) {
		return;
	}
	g_rw_corner_target = rw_sb_parse_corner_radius_env(
	    getenv("RW_DISPLAY_CORNER_RADIUS"), &g_rw_corner_override);
	if (!g_rw_corner_override) {
		say("[redwood26] corner-radius-v2: native override disabled via RW_DISPLAY_CORNER_RADIUS\n");
		return;
	}
	rw_sb_corner_apply_hooks();
}

/* ---- v27 P0: Double-belt HearingModeService anti-storm guard (PAHMSManager + HMServiceClient) ---- */
typedef kern_return_t (*rw_hm_bootstrap_lookup_fn)(mach_port_t, const char *, mach_port_t *);

static bool g_rw_hm_guard_enabled = true;
static volatile int g_rw_hm_svc_cache;     /* 0=unprobed, 1=available, -1=absent */
static volatile int g_rw_hm_hooked_client;
static volatile int g_rw_hm_hooked_pahms;
static volatile int g_rw_hm_logged_client;
static volatile int g_rw_hm_logged_pahms;
static pthread_mutex_t g_rw_hm_retry_lock = PTHREAD_MUTEX_INITIALIZER;
static rw_hm_retry_state_t g_rw_hm_retry_state;

static id (*orig_rw_hm_ensure_xpc)(id, SEL);
static void (*orig_rw_pahms_setup)(id, SEL);

static void rw_sb_hearing_mode_apply_hooks(void);

static rw_hm_bootstrap_lookup_fn g_rw_hm_bs_lookup = NULL;
static dispatch_once_t g_rw_hm_bs_once;

static void
rw_hm_resolve_bs_lookup(void *ctx)
{
	(void)ctx;
	g_rw_hm_bs_lookup = (rw_hm_bootstrap_lookup_fn)dlsym(RTLD_DEFAULT, "bootstrap_look_up");
}

static bool
rw_hm_daemon_files_present(void)
{
	/*
	 * Check LaunchDaemon plists ONLY (stock read-only APFS still carries /usr/libexec
	 * binaries even when their LaunchDaemon plists are pruned and unlaunchable).
	 */
	static const char *const k_paths[] = {
		"/System/Library/LaunchDaemons/com.apple.audioaccessoryd.plist",
		"/System/Library/LaunchDaemons/com.apple.cloudpaird.plist",
		"/System/Library/LaunchDaemons/com.apple.HearingModeService.plist",
	};
	for (size_t i = 0u; i < sizeof(k_paths) / sizeof(k_paths[0]); i++) {
		if (access(k_paths[i], F_OK) == 0) {
			return true;
		}
	}
	return false;
}

static bool
rw_hm_service_available_cached(void)
{
	int cached = __atomic_load_n(&g_rw_hm_svc_cache, __ATOMIC_ACQUIRE);
	mach_port_t bp = MACH_PORT_NULL;
	mach_port_t sp = MACH_PORT_NULL;
	kern_return_t kr;
	bool ok = false;

	if (cached != 0) {
		return cached > 0;
	}
	if (!rw_hm_should_probe_mach(rw_hm_daemon_files_present(), g_rw_hm_force_probe)) {
		__atomic_store_n(&g_rw_hm_svc_cache, -1, __ATOMIC_RELEASE);
		return false;
	}
	dispatch_once_f(&g_rw_hm_bs_once, NULL, rw_hm_resolve_bs_lookup);
	if (g_rw_hm_bs_lookup != NULL &&
	    task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &bp) == KERN_SUCCESS &&
	    bp != MACH_PORT_NULL) {
		kr = g_rw_hm_bs_lookup(bp, RW_HM_SERVICE_NAME, &sp);
		if (kr == KERN_SUCCESS && sp != MACH_PORT_NULL) {
			ok = true;
			(void)mach_port_deallocate(mach_task_self(), sp);
		}
		(void)mach_port_deallocate(mach_task_self(), bp);
	}
	__atomic_store_n(&g_rw_hm_svc_cache, ok ? 1 : -1, __ATOMIC_RELEASE);
	return ok;
}

static id
rw_hm_make_xpc_invalid_error(void)
{
	Class err_cls = objc_getClass("NSError");

	if (err_cls == Nil) {
		return nil;
	}
	return ((id (*)(id, SEL, id, long, id))objc_msgSend)(
	    (id)err_cls,
	    sel_registerName("errorWithDomain:code:userInfo:"),
	    (id)CFSTR("NSCocoaErrorDomain"),
	    4099L,
	    nil);
}

static id
rw_hm_client_ensure_xpc(id self, SEL _cmd)
{
	id (*orig_fn)(id, SEL);

	if (rw_hm_should_short_circuit(g_rw_hm_guard_enabled, rw_hm_service_available_cached())) {
		if (__sync_bool_compare_and_swap(&g_rw_hm_logged_client, 0, 1)) {
			say("[redwood26] hearing-mode: short-circuit HMServiceClient _ensureXPCStarted (%s absent)\n",
			    RW_HM_SERVICE_NAME);
		}
		return rw_hm_make_xpc_invalid_error();
	}
	orig_fn = __atomic_load_n(&orig_rw_hm_ensure_xpc, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? orig_fn(self, _cmd) : nil;
}

static void
rw_pahms_setup_service(id self, SEL _cmd)
{
	void (*orig_fn)(id, SEL);
	bool svc_up;
	bool allow;
	uint64_t now_ns;

	rw_sb_hearing_mode_apply_hooks();
	svc_up = rw_hm_service_available_cached();
	now_ns = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
	pthread_mutex_lock(&g_rw_hm_retry_lock);
	allow = rw_hm_setup_allow(g_rw_hm_guard_enabled, svc_up, now_ns, &g_rw_hm_retry_state);
	pthread_mutex_unlock(&g_rw_hm_retry_lock);
	if (!allow) {
		if (__sync_bool_compare_and_swap(&g_rw_hm_logged_pahms, 0, 1)) {
			say("[redwood26] hearing-mode: suppressed PAHMSManager setupHearingModeService loop (svc_up=%d)\n",
			    svc_up ? 1 : 0);
		}
		return;
	}
	orig_fn = __atomic_load_n(&orig_rw_pahms_setup, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd);
	}
}

static int
rw_sb_hearing_mode_hook_count(void)
{
	return (__atomic_load_n(&g_rw_hm_hooked_client, __ATOMIC_ACQUIRE) ? 1 : 0) +
	       (__atomic_load_n(&g_rw_hm_hooked_pahms, __ATOMIC_ACQUIRE) ? 1 : 0);
}

static bool
rw_sb_hearing_mode_done(void)
{
	return __atomic_load_n(&g_rw_hm_hooked_client, __ATOMIC_ACQUIRE) != 0 &&
	       __atomic_load_n(&g_rw_hm_hooked_pahms, __ATOMIC_ACQUIRE) != 0;
}

static void
rw_sb_hearing_mode_apply_hooks(void)
{
	if (!g_rw_hm_guard_enabled || rw_sb_hearing_mode_done()) {
		return;
	}
	if (!__atomic_load_n(&g_rw_hm_hooked_client, __ATOMIC_ACQUIRE)) {
		Class c = objc_getClass("HMServiceClient");
		if (c != Nil && __sync_bool_compare_and_swap(&g_rw_hm_hooked_client, 0, 1)) {
			int ok = rw_hook_class_method_inst(c, "_ensureXPCStarted",
			    (IMP)rw_hm_client_ensure_xpc, (IMP *)&orig_rw_hm_ensure_xpc);
			if (rw_t112_should_log_hook_detail(g_rw_t112_verbose)) {
				say("[redwood26] hook HMServiceClient _ensureXPCStarted -> %d\n", ok);
			}
		}
	}
	if (!__atomic_load_n(&g_rw_hm_hooked_pahms, __ATOMIC_ACQUIRE)) {
		Class c = objc_getClass("PAHMSManager");
		if (c != Nil && __sync_bool_compare_and_swap(&g_rw_hm_hooked_pahms, 0, 1)) {
			int ok = rw_hook_class_method_inst(c, "setupHearingModeService",
			    (IMP)rw_pahms_setup_service, (IMP *)&orig_rw_pahms_setup);
			if (rw_t112_should_log_hook_detail(g_rw_t112_verbose)) {
				say("[redwood26] hook PAHMSManager setupHearingModeService -> %d\n", ok);
			}
		}
	}
}

static void
rw_sb_hearing_mode_fixes(const char *name)
{
	if (name == NULL || strcmp(name, "SpringBoard") != 0) {
		return;
	}
	g_rw_hm_guard_enabled = rw_hm_guard_env_enabled(getenv("RW_HEARING_MODE_GUARD"));
	g_rw_hm_force_probe = rw_t112_force_probe_enabled(getenv("RW_HEARING_MODE_FORCE_PROBE"));
	if (!g_rw_hm_guard_enabled) {
		say("[redwood26] hearing-mode: guard disabled via RW_HEARING_MODE_GUARD\n");
		return;
	}
	rw_sb_hearing_mode_apply_hooks();
}

/* ---- v79: Suppress carrier OTA "iPhone尚未激活" (SBActivationFailedAlertItem) popup ---- */
static bool g_rw_prov_guard_enabled = true;
static volatile int g_rw_prov_hooked = 0;
static volatile int g_rw_prov_log_cnt = 0;
static void (*orig_sb_tel_prov_update)(id, SEL, int, long);

static void
rw_sb_tel_prov_update(id self, SEL _cmd, int status, long slot)
{
	void (*orig_fn)(id, SEL, int, long);

	if (rw_sb_prov_should_suppress(g_rw_prov_guard_enabled, status)) {
		int n = __sync_add_and_fetch(&g_rw_prov_log_cnt, 1);
		if (n <= 4) {
			say("[redwood26] telephony-prov: suppressed _provisioningUpdateWithStatus:(%d) slot=%ld (#%d)\n",
			    status, slot, n);
		}
		return;
	}
	orig_fn = __atomic_load_n(&orig_sb_tel_prov_update, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, status, slot);
	}
}

static bool
rw_sb_prov_guard_done(void)
{
	return __atomic_load_n(&g_rw_prov_hooked, __ATOMIC_ACQUIRE) != 0;
}

static void
rw_sb_prov_apply_hooks(void)
{
	if (!g_rw_prov_guard_enabled || rw_sb_prov_guard_done()) {
		return;
	}
	Class tel = objc_getClass("SBTelephonyManager");
	if (tel != Nil && __sync_bool_compare_and_swap(&g_rw_prov_hooked, 0, 1)) {
		int ok = rw_hook_class_method_inst(tel, "_provisioningUpdateWithStatus:slot:",
		    (IMP)rw_sb_tel_prov_update, (IMP *)&orig_sb_tel_prov_update);
		if (rw_t112_should_log_hook_detail(g_rw_t112_verbose)) {
			say("[redwood26] hook SBTelephonyManager _provisioningUpdateWithStatus:slot: -> %d\n", ok);
		}
	}
}

static void
rw_sb_prov_fixes(const char *name)
{
	if (name == NULL || strcmp(name, "SpringBoard") != 0) {
		return;
	}
	g_rw_prov_guard_enabled = rw_sb_prov_guard_env_enabled(getenv("RW_SB_PROV_GUARD"));
	if (!g_rw_prov_guard_enabled) {
		say("[redwood26] telephony-prov: guard disabled via RW_SB_PROV_GUARD\n");
		return;
	}
	rw_sb_prov_apply_hooks();
}

static bool g_rw_sp_icon_enabled;
static volatile int g_rw_sp_icon_hooked;

static BOOL
rw_sp_icon_ret_no(id self, SEL sel)
{
	(void)self;
	(void)sel;
	return NO;
}

static BOOL
rw_sp_icon_ret_yes(id self, SEL sel)
{
	(void)self;
	(void)sel;
	return YES;
}

static bool
rw_sp_icon_done(void)
{
	return __atomic_load_n(&g_rw_sp_icon_hooked, __ATOMIC_ACQUIRE) != 0;
}

static int
rw_sp_swizzle_inst(Class cls, const char *sel_name, IMP repl)
{
	Method m = class_getInstanceMethod(cls, sel_registerName(sel_name));
	if (m == NULL) {
		return 0;
	}
	method_setImplementation(m, repl);
	return 1;
}

static int
rw_sp_swizzle_cls(Class cls, const char *sel_name, IMP repl)
{
	Method m = class_getClassMethod(cls, sel_registerName(sel_name));
	if (m == NULL) {
		return 0;
	}
	method_setImplementation(m, repl);
	return 1;
}

static void
rw_sp_icon_apply_hooks(void)
{
	Class cls;
	int cnt = 0;

	if (!g_rw_sp_icon_enabled || rw_sp_icon_done()) {
		return;
	}
	cls = objc_getClass("SBIconImageView");
	if (cls == Nil) {
		return;
	}
	if (__sync_lock_test_and_set(&g_rw_sp_icon_hooked, 1) != 0) {
		return;
	}
	cnt += rw_sp_swizzle_inst(cls, "shouldDisplayImageLayer", (IMP)rw_sp_icon_ret_no);
	cnt += rw_sp_swizzle_inst(cls, "prefersFlatImageLayers", (IMP)rw_sp_icon_ret_yes);
	cnt += rw_sp_swizzle_inst(cls, "shouldForceBitmapImages", (IMP)rw_sp_icon_ret_yes);
	cnt += rw_sp_swizzle_cls(cls, "allowsImageLayer", (IMP)rw_sp_icon_ret_no);
	if (rw_t112_should_log_hook_detail(g_rw_t112_verbose)) {
		say("[redwood26] Spotlight flat SBIconImageView hooks installed: %d/4\n", cnt);
	}
}

static bool
rw_t112_hooks_complete_now(void)
{
	return rw_t112_all_hooks_done(
	    g_rw_sd_enabled != 0, rw_sb_fast_shutdown_done() && (!g_rw_prov_guard_enabled || rw_sb_prov_guard_done()),
	    g_rw_corner_override, rw_sb_corner_hook_done() != 0,
	    g_rw_hm_guard_enabled, rw_sb_hearing_mode_done());
}

static void
rw_t112_image_added(const struct mach_header *mh, intptr_t slide)
{
	const struct mach_header_64 *hdr64;
	const uint8_t *cmds_base;
	uint32_t cmds_size, off = 0u, i;
	const char *name = NULL;
	const char *base = NULL;
	bool sd_need, cr_need, hm_need, sp_need;
	unsigned act;

	(void)slide;
	if (__atomic_load_n(&g_rw_t112_in_add_image_register, __ATOMIC_ACQUIRE) != 0) {
		return;
	}
	sd_need = ((g_rw_sd_enabled != 0) && !rw_sb_fast_shutdown_done()) ||
	          (g_rw_prov_guard_enabled && !rw_sb_prov_guard_done());
	cr_need = g_rw_corner_override && (rw_sb_corner_hook_done() == 0);
	hm_need = g_rw_hm_guard_enabled && !rw_sb_hearing_mode_done();
	sp_need = g_rw_sp_icon_enabled && !rw_sp_icon_done();
	if (!sd_need && !cr_need && !hm_need && !sp_need) {
		return;
	}
	if (mh == NULL || mh->magic != MH_MAGIC_64) {
		return;
	}
	hdr64 = (const struct mach_header_64 *)mh;
	if (!rw_t112_macho_header_valid(hdr64->magic, hdr64->ncmds, hdr64->sizeofcmds)) {
		return;
	}
	cmds_base = (const uint8_t *)(hdr64 + 1);
	cmds_size = hdr64->sizeofcmds;
	for (i = 0u; i < hdr64->ncmds && off <= cmds_size; i++) {
		const struct load_command *cmd;
		if (cmds_size - off < sizeof(struct load_command)) {
			break;
		}
		cmd = (const struct load_command *)(cmds_base + off);
		if (cmd->cmdsize < sizeof(struct load_command) || cmd->cmdsize > cmds_size - off) {
			break;
		}
		if (cmd->cmd == LC_ID_DYLIB && cmd->cmdsize >= sizeof(struct dylib_command)) {
			uint32_t noff = ((const struct dylib_command *)cmd)->dylib.name.offset;
			if (rw_t112_dylib_name_offset_valid(noff, cmd->cmdsize)) {
				const char *cand = (const char *)cmd + noff;
				size_t avail = (size_t)(cmd->cmdsize - noff);
				if (memchr(cand, '\0', avail) != NULL) {
					name = cand;
				}
			}
			break;
		}
		off += cmd->cmdsize;
	}
	if (name != NULL) {
		base = strrchr(name, '/');
		base = base != NULL ? base + 1 : name;
	}
	if (sp_need && rw_sp_icon_image_matches(hdr64->filetype, base != NULL, base)) {
		rw_sp_icon_apply_hooks();
	}
	act = rw_t112_image_action(false, sd_need, cr_need, hm_need, hdr64->filetype, base != NULL, base);
	if ((act & RW_T112_IMG_SHUTDOWN) != 0u) {
		rw_sb_fast_shutdown_apply_hooks();
		rw_sb_prov_apply_hooks();
	}
	if ((act & RW_T112_IMG_CORNER) != 0u) {
		rw_sb_corner_apply_hooks();
	}
	if ((act & RW_T112_IMG_HEARING) != 0u) {
		rw_sb_hearing_mode_apply_hooks();
	}
}

static void
rw_t112_register_add_image_once(void)
{
	__atomic_store_n(&g_rw_t112_in_add_image_register, 1, __ATOMIC_RELEASE);
	_dyld_register_func_for_add_image(rw_t112_image_added);
	__atomic_store_n(&g_rw_t112_in_add_image_register, 0, __ATOMIC_RELEASE);
}

__attribute__((constructor))
static void
redwood26_t112_init(void)
{
	const char *name = getprogname();

	if (name != NULL && strcmp(name, "SpringBoard") == 0) {
		g_rw_t112_verbose = rw_t112_verbose_enabled(getenv("RW_T112_VERBOSE"));
		if (rw_t112_should_log_hook_detail(g_rw_t112_verbose)) {
			say("[redwood26] t112 companion loaded in SpringBoard (Step 27A slider UI + Step 29C-v5 fast shutdown + B1-v2 full-screen 6pt corners + v27 HearingMode guard)\n");
		}
		rw_sb_fast_shutdown_fixes(name);
		rw_sb_prov_fixes(name);
		rw_sb_display_corner_fixes(name);
		rw_sb_hearing_mode_fixes(name);
		if (!rw_t112_hooks_complete_now()) {
			rw_t112_register_add_image_once();
			if (!rw_t112_hooks_complete_now()) {
				rw_sb_fast_shutdown_apply_hooks();
				rw_sb_prov_apply_hooks();
				rw_sb_corner_apply_hooks();
				rw_sb_hearing_mode_apply_hooks();
			}
		}
		rw_sb_slider_ringer_fixes(name);
	} else if (rw_sp_icon_should_apply_for_proc(name)) {
		g_rw_t112_verbose = rw_t112_verbose_enabled(getenv("RW_T112_VERBOSE"));
		g_rw_sp_icon_enabled = rw_sp_icon_fix_env_enabled(getenv("RW_SPOTLIGHT_ICON_FIX"));
		if (g_rw_sp_icon_enabled) {
			setenv("FORCE_SOFTWARE_RENDERER", "1", 1);
			rw_sp_icon_apply_hooks();
			if (!rw_sp_icon_done()) {
				rw_t112_register_add_image_once();
				if (!rw_sp_icon_done()) {
					rw_sp_icon_apply_hooks();
				}
			}
		}
	}
}

#endif /* !RW_T112_HOST_TEST */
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
    ap = argparse.ArgumentParser(description="Build & sign libredwood26_t112.dylib (SpringBoard companion)")
    ap.add_argument("--out-dylib", type=Path, default=DEFAULT_OUT_DYLIB, help="Output dylib path")
    ap.add_argument("--emit-c", type=Path, default=None, help="Optional path to save generated C source")
    args = ap.parse_args()

    out_dylib: Path = args.out_dylib
    out_dylib.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="inject26_t112_") as td:
        src_c = Path(td) / "inject26_t112.c"
        src_c.write_text(INJECT26_T112_C, encoding="utf-8", newline="\n")
        if args.emit_c is not None:
            args.emit_c.parent.mkdir(parents=True, exist_ok=True)
            args.emit_c.write_text(INJECT26_T112_C, encoding="utf-8", newline="\n")

        run([
            "xnu-clang", "-arch", "arm64e",
            "-isysroot", str(IOS_SDK),
            "-miphoneos-version-min=17.0",
            "-Os", "-fblocks", "-dynamiclib",
            "-Wall", "-Wextra", "-Wformat=2", "-Werror",
            "-install_name", "/redwood/lib/libredwood26_t112.dylib",
            "-framework", "CoreFoundation",
            "-lobjc",
            "-o", str(out_dylib),
            str(src_c),
        ])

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

    # Strict symbol & selector audits (verified against 23G90__iPhone18,1 DSC)
    assert "/redwood/lib/libredwood26_t112.dylib" in otool_l
    assert "PrivateFrameworks" not in otool_l, f"Forbidden PrivateFrameworks linkage:\n{otool_l}"
    assert "_bootstrap_look_up" not in nm_u, "bootstrap_look_up must be dlsym-resolved, not hard-linked"
    for tok in (
        "hw.nx789j_slider_event",
        "hw.nx789j_shutdown_blank",
        "previewRingerStateForReason:",
        "setRingerMuted:withFeedback:reason:clientType:",
        "invalidateWithResult:",
        "presentForMuteChange:",
        "_ringerAlertElement",
        "SBUIPowerDownView",
        "_powerDownSliderDidCompleteSlide",
        "SBPowerDownViewController",
        "powerDownViewRequestPowerDown:",
        "SBRestartManager",
        "_shutdownUsingOptions:",
        "_killAllAppsForPendingExitWithReason:description:expiration:completion:",
        "FBAsynchronousShutdownTask",
        "startTaskWithName:timeout:workItem:",
        "CBController",
        "activateWithCompletion:",
        "_SBFullScreenAppFloorSwitcherModifier",
        "SBDeckToFullScreenSwitcherModifier",
        "SBHomeToFullScreenCenterZoomSwitcherModifier",
        "SBFullScreenToHomeCenterZoomDownSwitcherModifier",
        "SBDosidoSwitcherModifier",
        "SBGridToActiveAppLayoutsSwitcherModifier",
        "cornerRadiiForIndex:",
        "isUpdatingLayout",
        "isPreparingLayout",
        "_isEffectivelyFullScreen",
        "RW_DISPLAY_CORNER_RADIUS",
        "HMServiceClient",
        "_ensureXPCStarted",
        "PAHMSManager",
        "setupHearingModeService",
        "com.apple.HearingModeService",
        "RW_HEARING_MODE_GUARD",
        "SBTelephonyManager",
        "_provisioningUpdateWithStatus:slot:",
        "RW_SB_PROV_GUARD",
        "SBIconImageView",
        "shouldDisplayImageLayer",
        "prefersFlatImageLayers",
        "shouldForceBitmapImages",
        "allowsImageLayer",
        "RW_SPOTLIGHT_ICON_FIX",
        "FORCE_SOFTWARE_RENDERER",
    ):
        assert tok in strings_out, f"Missing expected token in dylib: {tok}"
    for forbidden in ("_displayCornerRadius", "SBAppSwitcherPageView", "SBFluidSwitcherItemContainer"):
        assert forbidden not in strings_out, f"Forbidden global hook token still present: {forbidden}"

    sz = out_dylib.stat().st_size
    zsz = zlib_size(out_dylib)
    sha = sha256_file(out_dylib)
    print(f"\nBUILT {out_dylib}: raw={sz} B, zlib={zsz} B, sha256={sha}")
    print("LIBREDWOOD26_T112_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
