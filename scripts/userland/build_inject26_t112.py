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
 *   3. B1 (trial-119): Match UIScreen._displayCornerRadius & SBFluidSwitcher card corners to NX789J
 *      physical 6pt OLED bezel curvature (eliminates V53AP 62pt/186px four-corner pop-in on app launch)
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ---- B1 pure corner-radius decision helpers (shared verbatim with host ASan+UBSan unit tests) ---- */
#define RW_DISPLAY_CORNER_RADIUS_DEFAULT         6.0
#define RW_DISPLAY_CORNER_RADIUS_CLAMP_THRESHOLD 28.0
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

static inline double
rw_sb_clamp_corner_radius(double r, double target)
{
	if (!(r == r)) {
		return r;
	}
	return (r > RW_DISPLAY_CORNER_RADIUS_CLAMP_THRESHOLD) ? target : r;
}

static inline rw_corner_radii_t
rw_sb_clamp_corner_radii(rw_corner_radii_t r, double target)
{
	r.topLeft = rw_sb_clamp_corner_radius(r.topLeft, target);
	r.bottomLeft = rw_sb_clamp_corner_radius(r.bottomLeft, target);
	r.bottomRight = rw_sb_clamp_corner_radius(r.bottomRight, target);
	r.topRight = rw_sb_clamp_corner_radius(r.topRight, target);
	return r;
}

#ifndef RW_T112_HOST_TEST

#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <sys/sysctl.h>
#include <unistd.h>

extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *pool);

static void say(const char *format, ...) __attribute__((format(printf, 1, 2)));

static void
say(const char *format, ...)
{
	char line[768];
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
			*orig = cur;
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
	rw_trigger_shutdown_blank("slider");
	/* Panel is already physically dark; skip 0.35s fade animation & notify delegate directly. */
	SEL s_notify = sel_registerName("_notifyDelegatePowerDown");
	if (self != nil && ((BOOL (*)(id, SEL, SEL))objc_msgSend)(self, sel_registerName("respondsToSelector:"), s_notify)) {
		((void (*)(id, SEL))objc_msgSend)(self, s_notify);
		return;
	}
	if (orig_sb_slider_complete != NULL) {
		orig_sb_slider_complete(self, sel);
	}
}

static void
rw_sb_vc_req_pd(id self, SEL sel, id view)
{
	rw_trigger_shutdown_blank("vc");
	if (orig_sb_vc_req_pd != NULL) {
		orig_sb_vc_req_pd(self, sel, view);
	}
}

static void
rw_sb_rm_shutdown(id self, SEL sel, id options)
{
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
	if (orig_sb_rm_shutdown != NULL) {
		orig_sb_rm_shutdown(self, sel, options);
	}
}

static void
rw_sb_rm_kill_apps(id self, SEL sel, long long reason, id desc, double expiration, id completion)
{
	if (__atomic_load_n(&g_rw_sd_active, __ATOMIC_ACQUIRE) && expiration > 0.25) {
		expiration = 0.25;
	}
	if (orig_sb_rm_kill_apps != NULL) {
		orig_sb_rm_kill_apps(self, sel, reason, desc, expiration, completion);
	}
}

static void
rw_fb_async_start(id self, SEL sel, id name, double timeout, id workItem)
{
	if (__atomic_load_n(&g_rw_sd_active, __ATOMIC_ACQUIRE)) {
		say("[redwood26] shutdown: skip blocking FBAsynchronousShutdownTask (timeout=%.1fs)\n", timeout);
		return;
	}
	if (orig_fb_async_start != NULL) {
		orig_fb_async_start(self, sel, name, timeout, workItem);
	}
}

static void
rw_cb_activate(id self, SEL sel, void (^completion)(id))
{
	if (__atomic_load_n(&g_rw_sd_active, __ATOMIC_ACQUIRE)) {
		say("[redwood26] shutdown: bypass CBController LPM activate wait\n");
		if (completion != NULL) {
			completion(nil);
		}
		return;
	}
	if (orig_cb_activate != NULL) {
		orig_cb_activate(self, sel, completion);
	}
}

static void
rw_sb_fast_shutdown_apply_hooks(void)
{
	if (!g_rw_sd_enabled) {
		return;
	}
	if (!g_rw_sd_hooked_view) {
		Class c = objc_getClass("SBUIPowerDownView");
		if (c != Nil && __sync_bool_compare_and_swap(&g_rw_sd_hooked_view, 0, 1)) {
			int ok = rw_hook_class_method_inst(c, "_powerDownSliderDidCompleteSlide",
			    (IMP)rw_sb_slider_complete, (IMP *)&orig_sb_slider_complete);
			say("[redwood26] hook SBUIPowerDownView slider -> %d\n", ok);
		}
	}
	if (!g_rw_sd_hooked_vc) {
		Class c = objc_getClass("SBPowerDownViewController");
		if (c != Nil && __sync_bool_compare_and_swap(&g_rw_sd_hooked_vc, 0, 1)) {
			int ok = rw_hook_class_method_inst(c, "powerDownViewRequestPowerDown:",
			    (IMP)rw_sb_vc_req_pd, (IMP *)&orig_sb_vc_req_pd);
			say("[redwood26] hook SBPowerDownViewController req -> %d\n", ok);
		}
	}
	if (!g_rw_sd_hooked_rm) {
		Class c = objc_getClass("SBRestartManager");
		if (c != Nil && __sync_bool_compare_and_swap(&g_rw_sd_hooked_rm, 0, 1)) {
			int ok1 = rw_hook_class_method_inst(c, "_shutdownUsingOptions:",
			    (IMP)rw_sb_rm_shutdown, (IMP *)&orig_sb_rm_shutdown);
			int ok2 = rw_hook_class_method_inst(c,
			    "_killAllAppsForPendingExitWithReason:description:expiration:completion:",
			    (IMP)rw_sb_rm_kill_apps, (IMP *)&orig_sb_rm_kill_apps);
			say("[redwood26] hook SBRestartManager shutdown=%d kill=%d\n", ok1, ok2);
		}
	}
	if (!g_rw_sd_hooked_fb) {
		Class c = objc_getClass("FBAsynchronousShutdownTask");
		if (c != Nil && __sync_bool_compare_and_swap(&g_rw_sd_hooked_fb, 0, 1)) {
			Class mc = object_getClass((id)c);
			int ok = mc != Nil ? rw_hook_class_method_inst(mc, "startTaskWithName:timeout:workItem:",
			    (IMP)rw_fb_async_start, (IMP *)&orig_fb_async_start) : 0;
			say("[redwood26] hook FBAsynchronousShutdownTask -> %d\n", ok);
		}
	}
	if (!g_rw_sd_hooked_cb) {
		Class c = objc_getClass("CBController");
		if (c != Nil && __sync_bool_compare_and_swap(&g_rw_sd_hooked_cb, 0, 1)) {
			int ok = rw_hook_class_method_inst(c, "activateWithCompletion:",
			    (IMP)rw_cb_activate, (IMP *)&orig_cb_activate);
			say("[redwood26] hook CBController activate -> %d\n", ok);
		}
	}
}

static void
rw_sb_fast_shutdown_image_added(const struct mach_header *mh, intptr_t slide)
{
	(void)mh;
	(void)slide;
	rw_sb_fast_shutdown_apply_hooks();
}

static void
rw_sb_fast_shutdown_fixes(const char *name)
{
	if (name != NULL && strcmp(name, "SpringBoard") == 0) {
		g_rw_sd_enabled = 1;
		rw_sb_fast_shutdown_apply_hooks();
		_dyld_register_func_for_add_image(rw_sb_fast_shutdown_image_added);
	}
}

/* ---- Step 27A: RedMagic side physical slider -> native iOS 26 Silent/Ring UI (SpringBoard only) ---- */

#define RW_SLIDER_POLL_US           50000u  /* 50 ms (~0.003% CPU; <50 ms UI reaction) */
#define RW_SLIDER_HUD_HOLD_MS       2200LL  /* Native Dynamic Island / Top Pill visibility window */
#define RW_SLIDER_SYNC_DELAY_MS     120LL   /* Post-AVSC belt-and-suspenders element sync */

#define RW_SLIDER_FLAG_MUTED        (1ULL << 0)
#define RW_SLIDER_FLAG_USABLE       (1ULL << 1)
#define RW_SLIDER_FLAG_IOS_HAPTIC   (1ULL << 2)
#define RW_SLIDER_FLAG_SIMULATED    (1ULL << 3)
#define RW_SLIDER_FLAG_INIT         (1ULL << 4)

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
				say("[redwood26] slider-watch ready (boot seq=%llu state=%s usable=%u init=%u)\n",
				    (unsigned long long)seq,
				    (ev & RW_SLIDER_FLAG_MUTED) ? "SILENT" : "RING",
				    (unsigned)((ev & RW_SLIDER_FLAG_USABLE) ? 1u : 0u),
				    (unsigned)((ev & RW_SLIDER_FLAG_INIT) ? 1u : 0u));
			} else if (seq != last_seq) {
				BOOL muted = (ev & RW_SLIDER_FLAG_MUTED) ? YES : NO;
				BOOL simulated = (ev & RW_SLIDER_FLAG_SIMULATED) ? YES : NO;
				BOOL ios_fb = (!simulated && (ev & RW_SLIDER_FLAG_IOS_HAPTIC)) ? YES : NO;
				last_seq = seq;
				dispatch_async(dispatch_get_main_queue(), ^{
					rw_sb_apply_slider_main(seq, muted, ios_fb, simulated, 6);
				});
			}
			usleep(RW_SLIDER_POLL_US);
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

/* ---- B1: NX789J 6pt physical display corner radius in SpringBoard (fixes 62pt/186px four-corner pop-in) ---- */
static bool g_rw_corner_override = true;
static double g_rw_corner_target = RW_DISPLAY_CORNER_RADIUS_DEFAULT;
static volatile int g_rw_corner_scr_hooked;
static volatile int g_rw_corner_sw_hooked;
static double (*orig_rw_scr_dcr)(id, SEL);
static void (*orig_rw_pv_set_cr)(id, SEL, rw_corner_radii_t);
static void (*orig_rw_ic_set_cr)(id, SEL, rw_corner_radii_t);

static double
rw_sb_scr_display_corner_radius(id self, SEL sel)
{
	if (g_rw_corner_override) {
		return g_rw_corner_target;
	}
	return orig_rw_scr_dcr != NULL ? orig_rw_scr_dcr(self, sel) : RW_DISPLAY_CORNER_RADIUS_MAX;
}

static void
rw_sb_pv_set_corner_radii(id self, SEL sel, rw_corner_radii_t r)
{
	if (g_rw_corner_override) {
		r = rw_sb_clamp_corner_radii(r, g_rw_corner_target);
	}
	if (orig_rw_pv_set_cr != NULL) {
		orig_rw_pv_set_cr(self, sel, r);
	}
}

static void
rw_sb_ic_set_content_corner_radii(id self, SEL sel, rw_corner_radii_t r)
{
	if (g_rw_corner_override) {
		r = rw_sb_clamp_corner_radii(r, g_rw_corner_target);
	}
	if (orig_rw_ic_set_cr != NULL) {
		orig_rw_ic_set_cr(self, sel, r);
	}
}

static void
rw_sb_corner_apply_hooks(void)
{
	if (!g_rw_corner_override) {
		return;
	}
	if (!g_rw_corner_scr_hooked) {
		Class scr = objc_getClass("UIScreen");
		if (scr != Nil && __sync_bool_compare_and_swap(&g_rw_corner_scr_hooked, 0, 1)) {
			int ok = rw_hook_class_method_inst(scr, "_displayCornerRadius",
			    (IMP)rw_sb_scr_display_corner_radius, (IMP *)&orig_rw_scr_dcr);
			say("[redwood26] corner-radius: UIScreen._displayCornerRadius -> %.1fpt (hook=%d)\n",
			    g_rw_corner_target, ok);
		}
	}
	if (!g_rw_corner_sw_hooked) {
		Class pv = objc_getClass("SBAppSwitcherPageView");
		Class ic = objc_getClass("SBFluidSwitcherItemContainer");
		if (pv != Nil && ic != Nil && __sync_bool_compare_and_swap(&g_rw_corner_sw_hooked, 0, 1)) {
			int ok1 = rw_hook_class_method_inst(pv, "setCornerRadii:",
			    (IMP)rw_sb_pv_set_corner_radii, (IMP *)&orig_rw_pv_set_cr);
			int ok2 = rw_hook_class_method_inst(ic, "setContentCornerRadii:",
			    (IMP)rw_sb_ic_set_content_corner_radii, (IMP *)&orig_rw_ic_set_cr);
			say("[redwood26] corner-radius: switcher hooks pv=%d ic=%d (target=%.1fpt)\n",
			    ok1, ok2, g_rw_corner_target);
		}
	}
}

static void
rw_sb_corner_image_added(const struct mach_header *mh, intptr_t slide)
{
	(void)mh;
	(void)slide;
	rw_sb_corner_apply_hooks();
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
		say("[redwood26] corner-radius: native override disabled via RW_DISPLAY_CORNER_RADIUS\n");
		return;
	}
	rw_sb_corner_apply_hooks();
	_dyld_register_func_for_add_image(rw_sb_corner_image_added);
}

__attribute__((constructor))
static void
redwood26_t112_init(void)
{
	const char *name = getprogname();

	if (name != NULL && strcmp(name, "SpringBoard") == 0) {
		say("[redwood26] t112 companion loaded in SpringBoard (Step 27A slider UI + Step 29C-v5 fast shutdown + B1 6pt corners)\n");
		rw_sb_fast_shutdown_fixes(name);
		rw_sb_slider_ringer_fixes(name);
		rw_sb_display_corner_fixes(name);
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
        "UIScreen",
        "_displayCornerRadius",
        "SBAppSwitcherPageView",
        "setCornerRadii:",
        "SBFluidSwitcherItemContainer",
        "setContentCornerRadii:",
        "RW_DISPLAY_CORNER_RADIUS",
    ):
        assert tok in strings_out, f"Missing expected token in dylib: {tok}"

    sz = out_dylib.stat().st_size
    zsz = zlib_size(out_dylib)
    sha = sha256_file(out_dylib)
    print(f"\nBUILT {out_dylib}: raw={sz} B, zlib={zsz} B, sha256={sha}")
    print("LIBREDWOOD26_T112_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
