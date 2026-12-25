// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * inject_bio26.m -- NX789J opt-in local biometric confirmation bridge,
 * Dynamic Island / under-display optical ring HUD with CoreAnimation & haptics,
 * and AFU-only (After-First-Unlock) convenience lockscreen layer.
 *
 * Strictly scoped:
 *   - LAContext bridge: AppStore / Passwords / Preferences (+ Store/AuthKit daemons)
 *     ONLY when user explicitly opts in via /private/var/hakios/bio/mode.txt
 *     (face | ufp | face+ufp) and enrolls a local template.
 *   - SpringBoard convenience unlock: double opt-in (mode != off AND
 *     /private/var/hakios/bio/lockscreen.txt == on|1), strictly AFU-only:
 *     NEVER hooks LAContext in SpringBoard, NEVER bypasses Before-First-Unlock (BFU)
 *     native passcode, NEVER bypasses KeyStore backoff or damaged keybag, and
 *     NEVER spoofs SEP / Apple Pay / biometric Keychain ACLs.
 *   - Zero UIKit / QuartzCore / PrivateFrameworks static linkage (100% objc_getClass + objc_msgSend).
 *   - Zero subprocess launch (in-process OV16A1Q /dev/redwood-camera + /dev/redwood-fp).
 */
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <notify.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

#include "redwood_bio_cam.h"
#include "redwood_bio_ui_geom.h"

#define RW_LA_POLICY_BIOMETRICS 1L
#define RW_LA_POLICY_OWNER_AUTH 2L
#define RW_LA_BIOMETRY_TOUCHID  1L
#define RW_LA_BIOMETRY_FACEID   2L
#define RW_LA_ERR_AUTH_FAILED  -1L
#define RW_LA_ERR_LOCKOUT      -8L

static char g_proc[64] = "unknown";
static bool g_allowed_proc = false;
static bool g_is_ui_proc = false;
static bool g_is_springboard = false;
static bool g_is_preferences = false;
static __thread int g_tls_stock_la_passthrough = 0;
static pthread_mutex_t g_bio_hook_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile int g_bio_hooked = 0;
static volatile int g_settings_dto_hooked = 0;
static volatile int g_settings_rm_hooked = 0;
static volatile int g_settings_ui_hooked = 0;
static volatile int g_settings_enrolling = 0;
static volatile int g_settings_enroll_cancel = 0;
static volatile uint64_t g_ui_gen_seq = 0;

/* Main-queue-only foreground overlay references (zero static UIKit/QuartzCore linkage) */
static uint64_t g_ui_active_gen = 0;
static id g_ui_container = nil;
static id g_ui_bloom_ring = nil;
static id g_ui_outer_ring = nil;
static id g_ui_inner_ring = nil;
static id g_ui_island = nil;
static id g_ui_island_glyph = nil;
static id g_ui_island_label = nil;
static id g_ui_pill = nil;
static id g_ui_label = nil;

typedef struct { double x; double y; } rw_cgpt_t;
typedef struct { double w; double h; } rw_cgsz_t;
typedef struct { rw_cgpt_t origin; rw_cgsz_t size; } rw_cgrect_t;

typedef id (*rw_alloc_fn_t)(id, SEL) __attribute__((ns_returns_retained));
typedef id (*rw_init_fn_t)(__attribute__((ns_consumed)) id, SEL) __attribute__((ns_returns_retained));
typedef id (*rw_init_frame_fn_t)(__attribute__((ns_consumed)) id, SEL, rw_cgrect_t) __attribute__((ns_returns_retained));
typedef id (*rw_init_style_fn_t)(__attribute__((ns_consumed)) id, SEL, long) __attribute__((ns_returns_retained));

struct rw_fp_caps_bio {
	uint32_t abi_version;
	uint32_t sensor_kind;
	uint32_t spi_boundary;
	uint32_t qup_id;
	uint32_t spi_max_hz;
	uint16_t gpio_pwr;
	uint16_t gpio_rst;
	uint16_t gpio_irq;
	uint16_t ufp_center_x;
	uint16_t ufp_center_y;
	uint16_t ufp_radius;
	uint16_t hbm_dbv;
	uint16_t hbm_max_ms;
	uint32_t qsee_ta_bytes;
	uint32_t sep_apple_pay_supported;
	char     qsee_ta_name[32];
};
struct rw_fp_qtee_caps_bio {
	uint32_t abi_version;
	uint32_t probed;
	uint32_t smcinvoke_call_id;
	uint32_t shm_bridge_create_id;
	uint32_t qseecompat_apploader_uid;
	uint32_t smcinvoke_avail;
	uint32_t shm_bridge_avail;
	uint32_t spi_clk_refcnt;
	uint32_t spi_clk_enable_count;
	uint32_t spi_clk_disable_count;
	uint64_t dma_max_phys_addr;
	uint32_t sep_apple_pay_supported;
	uint32_t reserved[3];
};
_Static_assert(sizeof(struct rw_fp_qtee_caps_bio) == 64u, "rw_fp_qtee_caps_bio ABI must be 64 B");
#define RW_FP_IOC_GET_CAPS_BIO      _IOR('F', 1, struct rw_fp_caps_bio)
#define RW_FP_IOC_GET_QTEE_CAPS_BIO _IOR('F', 8, struct rw_fp_qtee_caps_bio)

static uint64_t
rw_bio_mono_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		return 0ULL;
	}
	return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static void
rw_bio_log(const char *fmt, ...)
{
	char line[320];
	va_list ap;
	int n;
	va_start(ap, fmt);
	n = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	if (n <= 0) return;
	if (n > (int)sizeof(line) - 1) n = (int)sizeof(line) - 1;
	int fd = open("/dev/console", O_WRONLY | O_APPEND | O_NONBLOCK);
	if (fd >= 0) {
		(void)write(fd, line, (size_t)n);
		close(fd);
	}
}

enum rw_bio_mode_kind {
	RW_MODE_OFF = 0,
	RW_MODE_FACE = 1,
	RW_MODE_UFP = 2,
	RW_MODE_BOTH = 3,
};

static enum rw_bio_mode_kind
rw_read_active_mode(void)
{
	char buf[32] = "";
	int fd = open(RW_BIO_MODE_PATH, O_RDONLY);
	if (fd < 0) return RW_MODE_OFF;
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0) return RW_MODE_OFF;
	buf[n] = '\0';
	buf[strcspn(buf, "\r\n \t")] = '\0';
	if (strcmp(buf, "face") == 0) return RW_MODE_FACE;
	if (strcmp(buf, "ufp") == 0) return RW_MODE_UFP;
	if (strcmp(buf, "face+ufp") == 0) return RW_MODE_BOTH;
	return RW_MODE_OFF;
}

static bool
rw_read_lockscreen_opt_in(void)
{
	char buf[32] = "";
	int fd = open(RW_BIO_LOCKSCREEN_PATH, O_RDONLY);
	if (fd < 0) return false;
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0) return false;
	buf[n] = '\0';
	buf[strcspn(buf, "\r\n \t")] = '\0';
	return (strcmp(buf, "1") == 0 || strcmp(buf, "on") == 0 || strcmp(buf, "true") == 0);
}

static bool
rw_read_fp_f2_opt_in(void)
{
	char buf[32] = "";
	int fd = open(RW_BIO_FP_F2_OPTIN_PATH, O_RDONLY);
	if (fd < 0) return false;
	ssize_t n = read(fd, buf, sizeof(buf) - 1u);
	close(fd);
	if (n <= 0) return false;
	buf[n] = '\0';
	buf[strcspn(buf, "\r\n \t")] = '\0';
	return (strcmp(buf, "1") == 0 || strcmp(buf, "on") == 0 || strcmp(buf, "true") == 0);
}

static bool
rw_ufp_load_state_file(struct rw_bio_ufp_state *st)
{
	if (st == NULL) return false;
	rw_bio_ufp_state_init(st);
	if (!rw_bio_validate_path(RW_BIO_UFP_STATE_PATH)) return false;
	int fd = open(RW_BIO_UFP_STATE_PATH, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0) return (errno == ENOENT); /* fresh clean state only when absent */
	struct stat sb;
	if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode) || sb.st_size != (off_t)sizeof(*st)) {
		close(fd);
		return false;
	}
	struct rw_bio_ufp_state tmp;
	ssize_t n = read(fd, &tmp, sizeof(tmp));
	close(fd);
	if (n == (ssize_t)sizeof(tmp) && rw_bio_ufp_state_validate(&tmp)) {
		*st = tmp;
		return true;
	}
	return false;
}

static void
rw_ufp_save_state_file(const struct rw_bio_ufp_state *st)
{
	if (st == NULL || !rw_bio_validate_path(RW_BIO_UFP_STATE_PATH)) return;
	(void)rw_bio_write_atomic_file(RW_BIO_UFP_STATE_PATH, st, sizeof(*st), 0644);
}

static bool
rw_face_template_ready(void)
{
	struct rw_bio_face_store st;
	return rw_bio_load_store_file(&st) == RW_BIO_FACE_OK && st.pose_count > 0 && st.locked_out == 0;
}

static bool
rw_face_is_locked_out(void)
{
	struct rw_bio_face_store st;
	return rw_bio_load_store_file(&st) == RW_BIO_FACE_OK && st.pose_count > 0 && st.locked_out != 0u;
}

static bool
rw_ufp_is_locked_out(void)
{
	struct rw_bio_ufp_state st;
	return rw_ufp_load_state_file(&st) && st.locked_out != 0u;
}

static bool
rw_mode_ready(enum rw_bio_mode_kind m)
{
	if (m == RW_MODE_OFF) return false;
	if (m == RW_MODE_FACE) {
		return rw_face_template_ready() && access(REDWOOD_CAMERA_DEVICE, R_OK | W_OK) == 0;
	}
	if (m == RW_MODE_UFP) {
		return !rw_ufp_is_locked_out() && access("/dev/redwood-fp", R_OK) == 0;
	}
	if (m == RW_MODE_BOTH) {
		bool face_ok = rw_face_template_ready() && access(REDWOOD_CAMERA_DEVICE, R_OK | W_OK) == 0;
		bool ufp_ok = !rw_ufp_is_locked_out() && access("/dev/redwood-fp", R_OK) == 0;
		return face_ok || ufp_ok;
	}
	return false;
}

static bool
rw_mode_locked_out(enum rw_bio_mode_kind m)
{
	if (m == RW_MODE_FACE) return rw_face_is_locked_out();
	if (m == RW_MODE_UFP) return rw_ufp_is_locked_out();
	if (m == RW_MODE_BOTH) return rw_face_is_locked_out() && rw_ufp_is_locked_out();
	return false;
}

static void rw_bio_query_keystore_telemetry(struct rw_bio_ks_telemetry *out);

static bool
rw_eval_options_not_interactive(id options)
{
	if (options == nil || ![options isKindOfClass:[NSDictionary class]]) {
		return false;
	}
	id val = [(NSDictionary *)options objectForKey:@(1004)]; /* LAOptionNotInteractive */
	if (val != nil && [val respondsToSelector:sel_registerName("boolValue")]) {
		return [val boolValue] != NO;
	}
	return false;
}

static enum rw_bio_la_decision
rw_eval_policy_gate(long policy, id options, enum rw_bio_mode_kind *mode_out)
{
	enum rw_bio_mode_kind m = rw_read_active_mode();
	if (mode_out != NULL) *mode_out = m;
	if (!g_allowed_proc || m == RW_MODE_OFF) {
		return RW_BIO_LA_PASSTHROUGH_ACM;
	}
	struct rw_bio_la_policy_input pin;
	memset(&pin, 0, sizeof(pin));
	pin.proc_allowed = g_allowed_proc;
	pin.policy = policy;
	pin.mode_kind = (int)m;
	pin.mode_ready = rw_mode_ready(m);
	pin.sep_or_pay_restricted = false;
	pin.local_locked_out = rw_mode_locked_out(m);
	pin.is_preferences = g_is_preferences;
	pin.not_interactive = rw_eval_options_not_interactive(options);
	if (g_is_preferences && policy == RW_LA_POLICY_OWNER_AUTH) {
		struct rw_bio_ks_telemetry ks;
		rw_bio_query_keystore_telemetry(&ks);
		pin.has_real_passcode = (ks.valid && ks.has_pass != 0u);
	}
	return rw_bio_la_policy_decide(&pin);
}

static int
rw_run_face_verify_inproc(float *score_out, uint32_t *locked_out)
{
	uint32_t strikes = 0;
	int rc = rw_bio_verify_face_inproc(score_out, &strikes, locked_out, false);
	return rc;
}

static void rw_bio_ui_set_pressing(uint64_t gen, enum rw_bio_mode_kind m);

static int
rw_run_ufp_wait(int timeout_sec, uint64_t ui_gen, enum rw_bio_mode_kind m, uint32_t *locked_out)
{
	struct rw_bio_ufp_state ust;
	(void)rw_ufp_load_state_file(&ust);
	if (ust.locked_out != 0u) {
		if (locked_out != NULL) *locked_out = 1u;
		return -1;
	}

	int fd = open("/dev/redwood-fp", O_RDONLY | O_NONBLOCK);
	if (fd < 0) return -1;

	/* Optional read-only QTEE capability audit when Phase F2 opt-in flag is explicitly armed */
	if (rw_read_fp_f2_opt_in()) {
		struct rw_fp_qtee_caps_bio qcaps;
		memset(&qcaps, 0, sizeof(qcaps));
		if (ioctl(fd, RW_FP_IOC_GET_QTEE_CAPS_BIO, &qcaps) == 0) {
			rw_bio_log("redwood_bio[%s]: F2 QTEE probe smc=%u shm=%u uid=0x%x sep_pay=%u\n",
			    g_proc, qcaps.smcinvoke_avail, qcaps.shm_bridge_avail,
			    qcaps.qseecompat_apploader_uid, qcaps.sep_apple_pay_supported);
		}
	}

	uint8_t ev[64];
	/* Security: drain any stale pre-existing ring events so an earlier touch never auto-approves */
	for (int d = 0; d < 128; d++) {
		if (read(fd, ev, sizeof(ev)) != (ssize_t)sizeof(ev)) break;
	}
	/* Note: /dev/redwood-fp uses eno_select; non-blocking read() also advances rw_fp_poll_tick() */
	int ok = -1;
	bool pressed_notified = false;
	bool saw_hbm_timeout = false;
	int steps = (timeout_sec > 0 ? timeout_sec : 1) * 25; /* 40 ms cadence */
	for (int t = 0; t < steps && ok != 0 && !saw_hbm_timeout; t++) {
		for (int b = 0; b < 16; b++) {
			ssize_t n = read(fd, ev, sizeof(ev));
			if (n != (ssize_t)sizeof(ev)) break;
			uint32_t magic = (uint32_t)ev[0] | ((uint32_t)ev[1] << 8) |
			                 ((uint32_t)ev[2] << 16) | ((uint32_t)ev[3] << 24);
			uint16_t etype = (uint16_t)(ev[6] | ((uint16_t)ev[7] << 8));
			if (magic != 0x52574650u) continue;
			if ((etype == 1u || etype == 4u) && !pressed_notified) {
				/* RW_FP_EVT_FINGER_DOWN(1) / RW_FP_EVT_HBM_ON(4): optical pressing HUD + haptic */
				pressed_notified = true;
				if (ui_gen != 0ULL) {
					rw_bio_ui_set_pressing(ui_gen, m);
				}
			} else if (etype == 6u) {
				/* RW_FP_EVT_HBM_TIMEOUT(6): OLED anti-burn-in 1500ms cutoff halted capture */
				saw_hbm_timeout = true;
				break;
			} else if (etype == 2u) {
				/* RW_FP_EVT_FINGER_HOLD(2): >=80ms dwell inside optical circle */
				ok = 0;
				break;
			}
		}
		if (ok == 0 || saw_hbm_timeout) break;
		usleep(40000);
	}
	close(fd);
	rw_bio_ufp_state_record_attempt(&ust, ok == 0, saw_hbm_timeout);
	rw_ufp_save_state_file(&ust);
	if (locked_out != NULL && ust.locked_out != 0u) {
		*locked_out = 1u;
	}
	return ok;
}

static BOOL (*orig_can_eval)(id, SEL, long, NSError *__autoreleasing *);
static BOOL
hook_can_eval(id self, SEL _cmd, long policy, NSError *__autoreleasing *error)
{
	if (rw_bio_should_bypass_la_hook_in_can_remove_passcode(g_tls_stock_la_passthrough > 0)) {
		return orig_can_eval(self, _cmd, policy, error);
	}
	enum rw_bio_mode_kind m = RW_MODE_OFF;
	enum rw_bio_la_decision dec = rw_eval_policy_gate(policy, nil, &m);
	if (dec == RW_BIO_LA_ALLOW_LOCAL) {
		if (error != NULL) *error = nil;
		return YES;
	}
	if (dec == RW_BIO_LA_DENY_LOCKOUT) {
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"com.apple.LocalAuthentication"
			                             code:RW_LA_ERR_LOCKOUT
			                         userInfo:@{ NSLocalizedDescriptionKey: @"Local biometric lockout active" }];
		}
		return NO;
	}
	return orig_can_eval(self, _cmd, policy, error);
}

static BOOL (*orig_can_eval_core)(id, SEL, long, NSError *__autoreleasing *);
static BOOL
hook_can_eval_core(id self, SEL _cmd, long policy, NSError *__autoreleasing *error)
{
	if (rw_bio_should_bypass_la_hook_in_can_remove_passcode(g_tls_stock_la_passthrough > 0)) {
		return orig_can_eval_core(self, _cmd, policy, error);
	}
	enum rw_bio_mode_kind m = RW_MODE_OFF;
	enum rw_bio_la_decision dec = rw_eval_policy_gate(policy, nil, &m);
	if (dec == RW_BIO_LA_ALLOW_LOCAL) {
		if (error != NULL) *error = nil;
		return YES;
	}
	if (dec == RW_BIO_LA_DENY_LOCKOUT) {
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"com.apple.LocalAuthentication"
			                             code:RW_LA_ERR_LOCKOUT
			                         userInfo:@{ NSLocalizedDescriptionKey: @"Local biometric lockout active" }];
		}
		return NO;
	}
	return orig_can_eval_core(self, _cmd, policy, error);
}

static long (*orig_biometry_type)(id, SEL);
static long
hook_biometry_type(id self, SEL _cmd)
{
	if (rw_bio_should_bypass_la_hook_in_can_remove_passcode(g_tls_stock_la_passthrough > 0)) {
		return orig_biometry_type(self, _cmd);
	}
	enum rw_bio_mode_kind m = rw_read_active_mode();
	if (g_allowed_proc && (rw_mode_ready(m) || rw_mode_locked_out(m))) {
		return (m == RW_MODE_UFP) ? RW_LA_BIOMETRY_TOUCHID : RW_LA_BIOMETRY_FACEID;
	}
	return orig_biometry_type(self, _cmd);
}

static void
rw_bio_read_ufp_circle(double *cx_out, double *cy_out, double *r_out)
{
	double cx = RW_BIO_UI_DEFAULT_CX_PX;
	double cy = RW_BIO_UI_DEFAULT_CY_PX;
	double r = RW_BIO_UI_DEFAULT_R_PX;
	int fd = open("/dev/redwood-fp", O_RDONLY | O_NONBLOCK);
	if (fd >= 0) {
		struct rw_fp_caps_bio caps;
		memset(&caps, 0, sizeof(caps));
		if (ioctl(fd, RW_FP_IOC_GET_CAPS_BIO, &caps) == 0 &&
		    caps.ufp_center_x > 0u && caps.ufp_center_y > 0u && caps.ufp_radius > 0u) {
			cx = (double)caps.ufp_center_x;
			cy = (double)caps.ufp_center_y;
			r = (double)caps.ufp_radius;
		}
		close(fd);
	}
	if (cx_out != NULL) *cx_out = cx;
	if (cy_out != NULL) *cy_out = cy;
	if (r_out != NULL) *r_out = r;
}

static id
rw_bio_uicolor(double r, double g, double b, double a)
{
	Class cls = objc_getClass("UIColor");
	if (cls == Nil) return nil;
	return ((id (*)(id, SEL, double, double, double, double))objc_msgSend)(
	    (id)cls, sel_registerName("colorWithRed:green:blue:alpha:"), r, g, b, a);
}

static void
rw_bio_set_layer_border(id view, struct rw_bio_rgba_d col_rgba, double width, double radius, bool masks_to_bounds)
{
	if (view == nil) return;
	id layer = ((id (*)(id, SEL))objc_msgSend)(view, sel_registerName("layer"));
	if (layer == nil) return;
	((void (*)(id, SEL, double))objc_msgSend)(layer, sel_registerName("setCornerRadius:"), radius);
	((void (*)(id, SEL, double))objc_msgSend)(layer, sel_registerName("setBorderWidth:"), width);
	((void (*)(id, SEL, BOOL))objc_msgSend)(layer, sel_registerName("setMasksToBounds:"), masks_to_bounds ? YES : NO);
	id uic = rw_bio_uicolor(col_rgba.r, col_rgba.g, col_rgba.b, col_rgba.a);
	if (uic != nil) {
		void *cg = ((void *(*)(id, SEL))objc_msgSend)(uic, sel_registerName("CGColor"));
		if (cg != NULL) {
			((void (*)(id, SEL, void *))objc_msgSend)(layer, sel_registerName("setBorderColor:"), cg);
		}
	}
}

static void
rw_bio_set_layer_glow(id view, struct rw_bio_rgba_d col_rgba, double radius, float opacity)
{
	if (view == nil) return;
	id layer = ((id (*)(id, SEL))objc_msgSend)(view, sel_registerName("layer"));
	if (layer == nil) return;
	id uic = rw_bio_uicolor(col_rgba.r, col_rgba.g, col_rgba.b, 1.0);
	if (uic != nil) {
		void *cg = ((void *(*)(id, SEL))objc_msgSend)(uic, sel_registerName("CGColor"));
		if (cg != NULL) {
			((void (*)(id, SEL, void *))objc_msgSend)(layer, sel_registerName("setShadowColor:"), cg);
		}
	}
	rw_cgsz_t zero_off = { 0.0, 0.0 };
	((void (*)(id, SEL, rw_cgsz_t))objc_msgSend)(layer, sel_registerName("setShadowOffset:"), zero_off);
	((void (*)(id, SEL, double))objc_msgSend)(layer, sel_registerName("setShadowRadius:"), radius);
	((void (*)(id, SEL, float))objc_msgSend)(layer, sel_registerName("setShadowOpacity:"), opacity);
}

/* Dynamic CoreAnimation helpers (zero static QuartzCore linkage) */
static void
rw_bio_anim_pulse(id view, NSString *key, NSString *keyPath, double fromVal, double toVal, double periodSec)
{
	if (view == nil || periodSec <= 0.0) return;
	Class animCls = objc_getClass("CABasicAnimation");
	if (animCls == Nil) return;
	id layer = ((id (*)(id, SEL))objc_msgSend)(view, sel_registerName("layer"));
	if (layer == nil) return;
	id anim = ((id (*)(id, SEL, id))objc_msgSend)((id)animCls, sel_registerName("animationWithKeyPath:"), keyPath);
	if (anim == nil) return;
	((void (*)(id, SEL, id))objc_msgSend)(anim, sel_registerName("setFromValue:"), @(fromVal));
	((void (*)(id, SEL, id))objc_msgSend)(anim, sel_registerName("setToValue:"), @(toVal));
	((void (*)(id, SEL, double))objc_msgSend)(anim, sel_registerName("setDuration:"), periodSec * 0.5);
	((void (*)(id, SEL, BOOL))objc_msgSend)(anim, sel_registerName("setAutoreverses:"), YES);
	((void (*)(id, SEL, float))objc_msgSend)(anim, sel_registerName("setRepeatCount:"), 1.0e20f);
	((void (*)(id, SEL, BOOL))objc_msgSend)(anim, sel_registerName("setRemovedOnCompletion:"), NO);
	((void (*)(id, SEL, id, id))objc_msgSend)(layer, sel_registerName("addAnimation:forKey:"), anim, key);
}

static void
rw_bio_anim_remove_all(id view)
{
	if (view == nil) return;
	id layer = ((id (*)(id, SEL))objc_msgSend)(view, sel_registerName("layer"));
	if (layer != nil) {
		((void (*)(id, SEL))objc_msgSend)(layer, sel_registerName("removeAllAnimations"));
	}
}

static void
rw_bio_anim_spring_bounce(id view, double peakScale, double durSec)
{
	if (view == nil) return;
	Class kfCls = objc_getClass("CAKeyframeAnimation");
	if (kfCls == Nil) return;
	id layer = ((id (*)(id, SEL))objc_msgSend)(view, sel_registerName("layer"));
	if (layer == nil) return;
	id anim = ((id (*)(id, SEL, id))objc_msgSend)((id)kfCls, sel_registerName("animationWithKeyPath:"), @"transform.scale");
	if (anim == nil) return;
	((void (*)(id, SEL, id))objc_msgSend)(anim, sel_registerName("setValues:"),
	    @[@0.82, @(peakScale), @0.97, @1.0]);
	((void (*)(id, SEL, id))objc_msgSend)(anim, sel_registerName("setKeyTimes:"),
	    @[@0.0, @0.45, @0.75, @1.0]);
	((void (*)(id, SEL, double))objc_msgSend)(anim, sel_registerName("setDuration:"), durSec);
	((void (*)(id, SEL, id, id))objc_msgSend)(layer, sel_registerName("addAnimation:forKey:"), anim, @"rwBioBounce");
}

static void
rw_bio_anim_shake_x(id view, double ampPt, double durSec)
{
	if (view == nil || ampPt <= 0.0) return;
	Class kfCls = objc_getClass("CAKeyframeAnimation");
	if (kfCls == Nil) return;
	id layer = ((id (*)(id, SEL))objc_msgSend)(view, sel_registerName("layer"));
	if (layer == nil) return;
	id anim = ((id (*)(id, SEL, id))objc_msgSend)((id)kfCls, sel_registerName("animationWithKeyPath:"), @"transform.translation.x");
	if (anim == nil) return;
	((void (*)(id, SEL, id))objc_msgSend)(anim, sel_registerName("setValues:"),
	    @[@0.0, @(-ampPt), @(ampPt), @(-ampPt * 0.7), @(ampPt * 0.7), @(-ampPt * 0.3), @(ampPt * 0.3), @0.0]);
	((void (*)(id, SEL, id))objc_msgSend)(anim, sel_registerName("setKeyTimes:"),
	    @[@0.0, @0.14, @0.28, @0.44, @0.60, @0.76, @0.88, @1.0]);
	((void (*)(id, SEL, double))objc_msgSend)(anim, sel_registerName("setDuration:"), durSec);
	((void (*)(id, SEL, id, id))objc_msgSend)(layer, sel_registerName("addAnimation:forKey:"), anim, @"rwBioShake");
}

static void
rw_bio_fire_impact_main(long style)
{
	Class impCls = objc_getClass("UIImpactFeedbackGenerator");
	if (impCls == Nil) return;
	id a = ((rw_alloc_fn_t)objc_msgSend)((id)impCls, sel_registerName("alloc"));
	id fb = a != nil ? ((rw_init_style_fn_t)objc_msgSend)(a, sel_registerName("initWithStyle:"), style) : nil;
	if (fb != nil) {
		((void (*)(id, SEL))objc_msgSend)(fb, sel_registerName("prepare"));
		((void (*)(id, SEL))objc_msgSend)(fb, sel_registerName("impactOccurred"));
	}
}

static void
rw_bio_fire_haptic_main(bool ok)
{
	Class fbCls = objc_getClass("UINotificationFeedbackGenerator");
	if (fbCls == Nil) return;
	id a = ((rw_alloc_fn_t)objc_msgSend)((id)fbCls, sel_registerName("alloc"));
	id fb = a != nil ? ((rw_init_fn_t)objc_msgSend)(a, sel_registerName("init")) : nil;
	if (fb != nil) {
		((void (*)(id, SEL))objc_msgSend)(fb, sel_registerName("prepare"));
		((void (*)(id, SEL, long))objc_msgSend)(fb, sel_registerName("notificationOccurred:"), ok ? 0L : 2L);
	}
}

static void
rw_bio_fire_state_haptic_main(enum rw_bio_ui_state st)
{
	enum rw_bio_haptic_kind hk = rw_bio_haptic_for_state(st);
	if (hk == RW_BIO_HAPTIC_IMPACT_LIGHT) {
		rw_bio_fire_impact_main(0L);
	} else if (hk == RW_BIO_HAPTIC_IMPACT_MEDIUM) {
		rw_bio_fire_impact_main(1L);
	} else if (hk == RW_BIO_HAPTIC_NOTIFY_SUCCESS) {
		rw_bio_fire_haptic_main(true);
	} else if (hk == RW_BIO_HAPTIC_NOTIFY_ERROR) {
		rw_bio_fire_haptic_main(false);
	}
}

static id
rw_bio_find_key_window_main(void)
{
	Class appCls = objc_getClass("UIApplication");
	if (appCls == Nil) return nil;
	id app = ((id (*)(id, SEL))objc_msgSend)((id)appCls, sel_registerName("sharedApplication"));
	if (app == nil) return nil;

	id fallback = nil;
	if ([app respondsToSelector:sel_registerName("connectedScenes")]) {
		id scenes = ((id (*)(id, SEL))objc_msgSend)(app, sel_registerName("connectedScenes"));
		if ([scenes isKindOfClass:[NSSet class]]) {
			for (id sc in (NSSet *)scenes) {
				if (![sc respondsToSelector:sel_registerName("windows")]) continue;
				long act = -1;
				if ([sc respondsToSelector:sel_registerName("activationState")]) {
					act = ((long (*)(id, SEL))objc_msgSend)(sc, sel_registerName("activationState"));
				}
				id wins = ((id (*)(id, SEL))objc_msgSend)(sc, sel_registerName("windows"));
				if (![wins isKindOfClass:[NSArray class]]) continue;
				for (id w in (NSArray *)wins) {
					BOOL hidden = ((BOOL (*)(id, SEL))objc_msgSend)(w, sel_registerName("isHidden"));
					if (hidden) continue;
					BOOL isKey = ((BOOL (*)(id, SEL))objc_msgSend)(w, sel_registerName("isKeyWindow"));
					if (act == 0L && isKey) return w;
					if (isKey && fallback == nil) fallback = w;
					if (act == 0L && fallback == nil) fallback = w;
				}
			}
		}
	}
	if (fallback != nil) return fallback;
	if ([app respondsToSelector:sel_registerName("keyWindow")]) {
		return ((id (*)(id, SEL))objc_msgSend)(app, sel_registerName("keyWindow"));
	}
	return nil;
}

static void
rw_bio_ui_clear_main(void)
{
	rw_bio_anim_remove_all(g_ui_bloom_ring);
	rw_bio_anim_remove_all(g_ui_outer_ring);
	rw_bio_anim_remove_all(g_ui_inner_ring);
	rw_bio_anim_remove_all(g_ui_island);
	rw_bio_anim_remove_all(g_ui_island_glyph);
	if (g_ui_container != nil) {
		((void (*)(id, SEL))objc_msgSend)(g_ui_container, sel_registerName("removeFromSuperview"));
	}
	g_ui_container = nil;
	g_ui_bloom_ring = nil;
	g_ui_outer_ring = nil;
	g_ui_inner_ring = nil;
	g_ui_island = nil;
	g_ui_island_glyph = nil;
	g_ui_island_label = nil;
	g_ui_pill = nil;
	g_ui_label = nil;
}

static uint64_t
rw_bio_ui_begin(enum rw_bio_mode_kind m)
{
	if ((!g_is_ui_proc && !g_is_springboard) || [NSThread isMainThread]) {
		return 0ULL;
	}
	uint64_t gen = __atomic_add_fetch(&g_ui_gen_seq, 1ULL, __ATOMIC_ACQ_REL);
	double cx_px = RW_BIO_UI_DEFAULT_CX_PX;
	double cy_px = RW_BIO_UI_DEFAULT_CY_PX;
	double r_px = RW_BIO_UI_DEFAULT_R_PX;
	if (m == RW_MODE_UFP || m == RW_MODE_BOTH) {
		rw_bio_read_ufp_circle(&cx_px, &cy_px, &r_px);
	}

	dispatch_async(dispatch_get_main_queue(), ^{
		@try {
			if (gen != __atomic_load_n(&g_ui_gen_seq, __ATOMIC_ACQUIRE)) return;
			Class viewCls = objc_getClass("UIView");
			Class lblCls = objc_getClass("UILabel");
			Class scrCls = objc_getClass("UIScreen");
			Class fontCls = objc_getClass("UIFont");
			if (viewCls == Nil || lblCls == Nil) return;

			id win = rw_bio_find_key_window_main();
			if (win == nil) return;

			rw_bio_ui_clear_main();
			id prev = ((id (*)(id, SEL, long))objc_msgSend)(win, sel_registerName("viewWithTag:"), RW_BIO_UI_TAG);
			if (prev != nil) {
				((void (*)(id, SEL))objc_msgSend)(prev, sel_registerName("removeFromSuperview"));
			}

			rw_cgrect_t wbounds = ((rw_cgrect_t (*)(id, SEL))objc_msgSend)(win, sel_registerName("bounds"));
			double scale = 3.0;
			if (scrCls != Nil) {
				id mscr = ((id (*)(id, SEL))objc_msgSend)((id)scrCls, sel_registerName("mainScreen"));
				if (mscr != nil) {
					scale = ((double (*)(id, SEL))objc_msgSend)(mscr, sel_registerName("scale"));
				}
			}

			struct rw_bio_overlay_layout lay;
			rw_bio_compute_overlay_layout(wbounds.size.w, wbounds.size.h, scale,
			    cx_px, cy_px, r_px, (m == RW_MODE_UFP || m == RW_MODE_BOTH), &lay);
			struct rw_bio_island_layout ilay;
			rw_bio_compute_island_layout(wbounds.size.w, wbounds.size.h, &lay, RW_BIO_UI_WAITING, &ilay);
			struct rw_bio_rgba_d acc = rw_bio_state_accent_rgba(RW_BIO_UI_WAITING);
			struct rw_bio_anim_spec sp = rw_bio_state_anim_spec(RW_BIO_UI_WAITING);

			id ca = ((rw_alloc_fn_t)objc_msgSend)((id)viewCls, sel_registerName("alloc"));
			id cont = ca != nil ? ((rw_init_frame_fn_t)objc_msgSend)(ca, sel_registerName("initWithFrame:"), wbounds) : nil;
			if (cont == nil) return;
			((void (*)(id, SEL, long))objc_msgSend)(cont, sel_registerName("setTag:"), RW_BIO_UI_TAG);
			((void (*)(id, SEL, BOOL))objc_msgSend)(cont, sel_registerName("setUserInteractionEnabled:"), NO);
			((void (*)(id, SEL, id))objc_msgSend)(cont, sel_registerName("setBackgroundColor:"), rw_bio_uicolor(0.0, 0.0, 0.0, 0.0));

			/* 1. Top Dynamic Island animated capsule HUD */
			rw_cgrect_t crct = { { ilay.capsule.x, ilay.capsule.y }, { ilay.capsule.w, ilay.capsule.h } };
			id cpa = ((rw_alloc_fn_t)objc_msgSend)((id)viewCls, sel_registerName("alloc"));
			id island = cpa != nil ? ((rw_init_frame_fn_t)objc_msgSend)(cpa, sel_registerName("initWithFrame:"), crct) : nil;
			id iglyph = nil;
			id ilbl = nil;
			if (island != nil) {
				((void (*)(id, SEL, BOOL))objc_msgSend)(island, sel_registerName("setUserInteractionEnabled:"), NO);
				((void (*)(id, SEL, id))objc_msgSend)(island, sel_registerName("setBackgroundColor:"), rw_bio_uicolor(0.03, 0.04, 0.07, 0.94));
				rw_bio_set_layer_border(island, acc, 1.5, ilay.capsule_corner_r, false);
				rw_bio_set_layer_glow(island, acc, sp.shadow_radius, 0.55f);

				rw_cgrect_t grct = { { ilay.glyph_box.x, ilay.glyph_box.y }, { ilay.glyph_box.w, ilay.glyph_box.h } };
				id ga = ((rw_alloc_fn_t)objc_msgSend)((id)lblCls, sel_registerName("alloc"));
				iglyph = ga != nil ? ((rw_init_frame_fn_t)objc_msgSend)(ga, sel_registerName("initWithFrame:"), grct) : nil;
				if (iglyph != nil) {
					((void (*)(id, SEL, BOOL))objc_msgSend)(iglyph, sel_registerName("setUserInteractionEnabled:"), NO);
					((void (*)(id, SEL, long))objc_msgSend)(iglyph, sel_registerName("setTextAlignment:"), 1L);
					((void (*)(id, SEL, id))objc_msgSend)(iglyph, sel_registerName("setTextColor:"),
					    rw_bio_uicolor(acc.r, acc.g, acc.b, 1.0));
					if (fontCls != Nil) {
						id gfnt = ((id (*)(id, SEL, double, double))objc_msgSend)(
						    (id)fontCls, sel_registerName("systemFontOfSize:weight:"), 17.0, 0.40);
						if (gfnt != nil) {
							((void (*)(id, SEL, id))objc_msgSend)(iglyph, sel_registerName("setFont:"), gfnt);
						}
					}
					NSString *gstr = [NSString stringWithUTF8String:rw_bio_state_glyph_utf8((int)m, RW_BIO_UI_WAITING)];
					((void (*)(id, SEL, id))objc_msgSend)(iglyph, sel_registerName("setText:"), gstr);
					((void (*)(id, SEL, id))objc_msgSend)(island, sel_registerName("addSubview:"), iglyph);
					rw_bio_anim_pulse(iglyph, @"rwGlyphPulse", @"transform.scale",
					    sp.pulse_scale_min, sp.pulse_scale_max, sp.pulse_period_s);
				}

				rw_cgrect_t lrct = { { ilay.label_box.x, ilay.label_box.y }, { ilay.label_box.w, ilay.label_box.h } };
				id la = ((rw_alloc_fn_t)objc_msgSend)((id)lblCls, sel_registerName("alloc"));
				ilbl = la != nil ? ((rw_init_frame_fn_t)objc_msgSend)(la, sel_registerName("initWithFrame:"), lrct) : nil;
				if (ilbl != nil) {
					((void (*)(id, SEL, BOOL))objc_msgSend)(ilbl, sel_registerName("setUserInteractionEnabled:"), NO);
					((void (*)(id, SEL, long))objc_msgSend)(ilbl, sel_registerName("setTextAlignment:"), 0L);
					((void (*)(id, SEL, id))objc_msgSend)(ilbl, sel_registerName("setTextColor:"), rw_bio_uicolor(0.95, 0.97, 1.0, 1.0));
					if (fontCls != Nil) {
						id fnt = ((id (*)(id, SEL, double, double))objc_msgSend)(
						    (id)fontCls, sel_registerName("systemFontOfSize:weight:"), 13.5, 0.25);
						if (fnt != nil) {
							((void (*)(id, SEL, id))objc_msgSend)(ilbl, sel_registerName("setFont:"), fnt);
						}
					}
					NSString *cap = [NSString stringWithUTF8String:rw_bio_state_caption_utf8((int)m, RW_BIO_UI_WAITING)];
					((void (*)(id, SEL, id))objc_msgSend)(ilbl, sel_registerName("setText:"), cap);
					((void (*)(id, SEL, id))objc_msgSend)(island, sel_registerName("addSubview:"), ilbl);
				}

				((void (*)(id, SEL, id))objc_msgSend)(cont, sel_registerName("addSubview:"), island);
				rw_bio_anim_spring_bounce(island, sp.bounce_scale, 0.30);
			}

			/* 2. Three-layer under-display optical fingerprint ring with breathing halo */
			id bloom = nil;
			id outer = nil;
			id inner = nil;
			id pill = nil;
			id lbl = nil;
			if (lay.show_ring) {
				if (ilay.has_bloom_ring) {
					rw_cgrect_t brct = { { ilay.bloom_ring.x, ilay.bloom_ring.y }, { ilay.bloom_ring.w, ilay.bloom_ring.h } };
					id ba = ((rw_alloc_fn_t)objc_msgSend)((id)viewCls, sel_registerName("alloc"));
					bloom = ba != nil ? ((rw_init_frame_fn_t)objc_msgSend)(ba, sel_registerName("initWithFrame:"), brct) : nil;
					if (bloom != nil) {
						((void (*)(id, SEL, BOOL))objc_msgSend)(bloom, sel_registerName("setUserInteractionEnabled:"), NO);
						((void (*)(id, SEL, id))objc_msgSend)(bloom, sel_registerName("setBackgroundColor:"),
						    rw_bio_uicolor(acc.r, acc.g, acc.b, 0.12));
						struct rw_bio_rgba_d bcol = { acc.r, acc.g, acc.b, 0.55 };
						rw_bio_set_layer_border(bloom, bcol, 2.0, ilay.bloom_corner_r, false);
						rw_bio_set_layer_glow(bloom, acc, sp.shadow_radius, 0.72f);
						((void (*)(id, SEL, id))objc_msgSend)(cont, sel_registerName("addSubview:"), bloom);
						rw_bio_anim_pulse(bloom, @"rwBloomScale", @"transform.scale",
						    sp.pulse_scale_min, sp.pulse_scale_max, sp.pulse_period_s);
						rw_bio_anim_pulse(bloom, @"rwBloomAlpha", @"opacity",
						    sp.bloom_opacity_min, sp.bloom_opacity_max, sp.pulse_period_s);
					}
				}

				rw_cgrect_t orct = { { lay.outer_ring.x, lay.outer_ring.y }, { lay.outer_ring.w, lay.outer_ring.h } };
				id oa = ((rw_alloc_fn_t)objc_msgSend)((id)viewCls, sel_registerName("alloc"));
				outer = oa != nil ? ((rw_init_frame_fn_t)objc_msgSend)(oa, sel_registerName("initWithFrame:"), orct) : nil;
				if (outer != nil) {
					((void (*)(id, SEL, BOOL))objc_msgSend)(outer, sel_registerName("setUserInteractionEnabled:"), NO);
					((void (*)(id, SEL, id))objc_msgSend)(outer, sel_registerName("setBackgroundColor:"), rw_bio_uicolor(0.04, 0.08, 0.14, 0.62));
					rw_bio_set_layer_border(outer, acc, 3.0, lay.outer_corner_r, true);
					((void (*)(id, SEL, id))objc_msgSend)(cont, sel_registerName("addSubview:"), outer);
				}

				rw_cgrect_t irct = { { lay.inner_ring.x, lay.inner_ring.y }, { lay.inner_ring.w, lay.inner_ring.h } };
				id ia = ((rw_alloc_fn_t)objc_msgSend)((id)viewCls, sel_registerName("alloc"));
				inner = ia != nil ? ((rw_init_frame_fn_t)objc_msgSend)(ia, sel_registerName("initWithFrame:"), irct) : nil;
				if (inner != nil) {
					((void (*)(id, SEL, BOOL))objc_msgSend)(inner, sel_registerName("setUserInteractionEnabled:"), NO);
					((void (*)(id, SEL, id))objc_msgSend)(inner, sel_registerName("setBackgroundColor:"), rw_bio_uicolor(acc.r, acc.g, acc.b, 0.22));
					struct rw_bio_rgba_d inner_col = { acc.r, acc.g, acc.b, 0.85 };
					rw_bio_set_layer_border(inner, inner_col, 1.75, lay.inner_corner_r, true);
					((void (*)(id, SEL, id))objc_msgSend)(cont, sel_registerName("addSubview:"), inner);
				}

				rw_cgrect_t prct = { { lay.pill.x, lay.pill.y }, { lay.pill.w, lay.pill.h } };
				id pa = ((rw_alloc_fn_t)objc_msgSend)((id)viewCls, sel_registerName("alloc"));
				pill = pa != nil ? ((rw_init_frame_fn_t)objc_msgSend)(pa, sel_registerName("initWithFrame:"), prct) : nil;
				if (pill != nil) {
					((void (*)(id, SEL, BOOL))objc_msgSend)(pill, sel_registerName("setUserInteractionEnabled:"), NO);
					((void (*)(id, SEL, id))objc_msgSend)(pill, sel_registerName("setBackgroundColor:"), rw_bio_uicolor(0.05, 0.07, 0.11, 0.86));
					rw_bio_set_layer_border(pill, acc, 1.25, lay.pill_corner_r, true);

					rw_cgrect_t plrct = { { 8.0, 0.0 }, { lay.pill.w - 16.0, lay.pill.h } };
					id pla = ((rw_alloc_fn_t)objc_msgSend)((id)lblCls, sel_registerName("alloc"));
					lbl = pla != nil ? ((rw_init_frame_fn_t)objc_msgSend)(pla, sel_registerName("initWithFrame:"), plrct) : nil;
					if (lbl != nil) {
						((void (*)(id, SEL, BOOL))objc_msgSend)(lbl, sel_registerName("setUserInteractionEnabled:"), NO);
						((void (*)(id, SEL, long))objc_msgSend)(lbl, sel_registerName("setTextAlignment:"), 1L);
						((void (*)(id, SEL, id))objc_msgSend)(lbl, sel_registerName("setTextColor:"), rw_bio_uicolor(0.95, 0.97, 1.0, 1.0));
						if (fontCls != Nil) {
							id fnt = ((id (*)(id, SEL, double, double))objc_msgSend)(
							    (id)fontCls, sel_registerName("systemFontOfSize:weight:"), 12.5, 0.22);
							if (fnt != nil) {
								((void (*)(id, SEL, id))objc_msgSend)(lbl, sel_registerName("setFont:"), fnt);
							}
						}
						NSString *cap = [NSString stringWithUTF8String:rw_bio_state_caption_utf8((int)m, RW_BIO_UI_WAITING)];
						((void (*)(id, SEL, id))objc_msgSend)(lbl, sel_registerName("setText:"), cap);
						((void (*)(id, SEL, id))objc_msgSend)(pill, sel_registerName("addSubview:"), lbl);
					}
					((void (*)(id, SEL, id))objc_msgSend)(cont, sel_registerName("addSubview:"), pill);
				}
			}

			((void (*)(id, SEL, id))objc_msgSend)(win, sel_registerName("addSubview:"), cont);
			g_ui_active_gen = gen;
			g_ui_container = cont;
			g_ui_bloom_ring = bloom;
			g_ui_outer_ring = outer;
			g_ui_inner_ring = inner;
			g_ui_island = island;
			g_ui_island_glyph = iglyph;
			g_ui_island_label = ilbl;
			g_ui_pill = pill;
			g_ui_label = lbl;

			rw_bio_fire_state_haptic_main(RW_BIO_UI_WAITING);
		} @catch (NSException *ex) {
			(void)ex;
		}
	});
	return gen;
}

static void
rw_bio_ui_set_pressing(uint64_t gen, enum rw_bio_mode_kind m)
{
	if (!g_is_ui_proc && !g_is_springboard) {
		return;
	}
	dispatch_async(dispatch_get_main_queue(), ^{
		@try {
			if (gen == 0ULL || gen != g_ui_active_gen || g_ui_container == nil) {
				return;
			}
			struct rw_bio_rgba_d acc = rw_bio_state_accent_rgba(RW_BIO_UI_PRESSING);
			struct rw_bio_anim_spec sp = rw_bio_state_anim_spec(RW_BIO_UI_PRESSING);
			rw_bio_fire_state_haptic_main(RW_BIO_UI_PRESSING);

			if (g_ui_bloom_ring != nil) {
				id layer = ((id (*)(id, SEL))objc_msgSend)(g_ui_bloom_ring, sel_registerName("layer"));
				double cr = layer != nil ? ((double (*)(id, SEL))objc_msgSend)(layer, sel_registerName("cornerRadius")) : 54.0;
				((void (*)(id, SEL, id))objc_msgSend)(g_ui_bloom_ring, sel_registerName("setBackgroundColor:"),
				    rw_bio_uicolor(acc.r, acc.g, acc.b, 0.36));
				rw_bio_set_layer_border(g_ui_bloom_ring, acc, 3.0, cr, false);
				rw_bio_set_layer_glow(g_ui_bloom_ring, acc, sp.shadow_radius, 0.95f);
				rw_bio_anim_pulse(g_ui_bloom_ring, @"rwBloomScale", @"transform.scale",
				    sp.pulse_scale_min, sp.pulse_scale_max, sp.pulse_period_s);
			}
			if (g_ui_inner_ring != nil) {
				id layer = ((id (*)(id, SEL))objc_msgSend)(g_ui_inner_ring, sel_registerName("layer"));
				double cr = layer != nil ? ((double (*)(id, SEL))objc_msgSend)(layer, sel_registerName("cornerRadius")) : 26.0;
				((void (*)(id, SEL, id))objc_msgSend)(g_ui_inner_ring, sel_registerName("setBackgroundColor:"),
				    rw_bio_uicolor(0.95, 1.0, 1.0, 0.92));
				rw_bio_set_layer_border(g_ui_inner_ring, acc, 2.5, cr, true);
			}
			if (g_ui_island_glyph != nil) {
				NSString *gstr = [NSString stringWithUTF8String:rw_bio_state_glyph_utf8((int)m, RW_BIO_UI_PRESSING)];
				((void (*)(id, SEL, id))objc_msgSend)(g_ui_island_glyph, sel_registerName("setText:"), gstr);
				((void (*)(id, SEL, id))objc_msgSend)(g_ui_island_glyph, sel_registerName("setTextColor:"),
				    rw_bio_uicolor(acc.r, acc.g, acc.b, 1.0));
			}
			if (g_ui_island_label != nil) {
				NSString *cap = [NSString stringWithUTF8String:rw_bio_state_caption_utf8((int)m, RW_BIO_UI_PRESSING)];
				((void (*)(id, SEL, id))objc_msgSend)(g_ui_island_label, sel_registerName("setText:"), cap);
			}
			if (g_ui_label != nil) {
				NSString *cap = [NSString stringWithUTF8String:rw_bio_state_caption_utf8((int)m, RW_BIO_UI_PRESSING)];
				((void (*)(id, SEL, id))objc_msgSend)(g_ui_label, sel_registerName("setText:"), cap);
			}
		} @catch (NSException *ex) {
			(void)ex;
		}
	});
}

static void
rw_bio_ui_end(uint64_t gen, enum rw_bio_mode_kind m, bool ok)
{
	if (!g_is_ui_proc && !g_is_springboard) {
		return;
	}
	dispatch_async(dispatch_get_main_queue(), ^{
		@try {
			enum rw_bio_ui_state st = ok ? RW_BIO_UI_VERIFIED : RW_BIO_UI_DENIED;
			rw_bio_fire_state_haptic_main(st);
			if (gen == 0ULL || gen != g_ui_active_gen || g_ui_container == nil) {
				return;
			}
			struct rw_bio_rgba_d acc = rw_bio_state_accent_rgba(st);
			struct rw_bio_anim_spec sp = rw_bio_state_anim_spec(st);

			rw_bio_anim_remove_all(g_ui_bloom_ring);
			rw_bio_anim_remove_all(g_ui_island_glyph);

			if (g_ui_bloom_ring != nil) {
				id layer = ((id (*)(id, SEL))objc_msgSend)(g_ui_bloom_ring, sel_registerName("layer"));
				double cr = layer != nil ? ((double (*)(id, SEL))objc_msgSend)(layer, sel_registerName("cornerRadius")) : 54.0;
				((void (*)(id, SEL, id))objc_msgSend)(g_ui_bloom_ring, sel_registerName("setBackgroundColor:"),
				    rw_bio_uicolor(acc.r, acc.g, acc.b, 0.24));
				rw_bio_set_layer_border(g_ui_bloom_ring, acc, 2.5, cr, false);
				rw_bio_set_layer_glow(g_ui_bloom_ring, acc, sp.shadow_radius, 0.85f);
				if (ok) {
					rw_bio_anim_spring_bounce(g_ui_bloom_ring, sp.bounce_scale, 0.28);
				} else {
					rw_bio_anim_shake_x(g_ui_bloom_ring, sp.shake_amp_pt, sp.shake_duration_s);
				}
			}
			if (g_ui_outer_ring != nil) {
				id layer = ((id (*)(id, SEL))objc_msgSend)(g_ui_outer_ring, sel_registerName("layer"));
				double cr = layer != nil ? ((double (*)(id, SEL))objc_msgSend)(layer, sel_registerName("cornerRadius")) : 42.0;
				rw_bio_set_layer_border(g_ui_outer_ring, acc, 3.5, cr, true);
				if (!ok) {
					rw_bio_anim_shake_x(g_ui_outer_ring, sp.shake_amp_pt, sp.shake_duration_s);
				}
			}
			if (g_ui_inner_ring != nil) {
				id layer = ((id (*)(id, SEL))objc_msgSend)(g_ui_inner_ring, sel_registerName("layer"));
				double cr = layer != nil ? ((double (*)(id, SEL))objc_msgSend)(layer, sel_registerName("cornerRadius")) : 26.0;
				((void (*)(id, SEL, id))objc_msgSend)(g_ui_inner_ring, sel_registerName("setBackgroundColor:"),
				    rw_bio_uicolor(acc.r, acc.g, acc.b, 0.34));
				rw_bio_set_layer_border(g_ui_inner_ring, acc, 2.0, cr, true);
			}
			if (g_ui_island != nil) {
				id layer = ((id (*)(id, SEL))objc_msgSend)(g_ui_island, sel_registerName("layer"));
				double cr = layer != nil ? ((double (*)(id, SEL))objc_msgSend)(layer, sel_registerName("cornerRadius")) : 22.0;
				rw_bio_set_layer_border(g_ui_island, acc, 2.0, cr, false);
				rw_bio_set_layer_glow(g_ui_island, acc, sp.shadow_radius, 0.78f);
				if (ok) {
					rw_bio_anim_spring_bounce(g_ui_island, sp.bounce_scale, 0.28);
				} else {
					rw_bio_anim_shake_x(g_ui_island, sp.shake_amp_pt, sp.shake_duration_s);
				}
			}
			if (g_ui_island_glyph != nil) {
				NSString *gstr = [NSString stringWithUTF8String:rw_bio_state_glyph_utf8((int)m, st)];
				((void (*)(id, SEL, id))objc_msgSend)(g_ui_island_glyph, sel_registerName("setText:"), gstr);
				((void (*)(id, SEL, id))objc_msgSend)(g_ui_island_glyph, sel_registerName("setTextColor:"),
				    rw_bio_uicolor(acc.r, acc.g, acc.b, 1.0));
				if (ok) {
					rw_bio_anim_spring_bounce(g_ui_island_glyph, 1.24, 0.32);
				}
			}
			if (g_ui_island_label != nil) {
				NSString *cap = [NSString stringWithUTF8String:rw_bio_state_caption_utf8((int)m, st)];
				((void (*)(id, SEL, id))objc_msgSend)(g_ui_island_label, sel_registerName("setText:"), cap);
				((void (*)(id, SEL, id))objc_msgSend)(g_ui_island_label, sel_registerName("setTextColor:"),
				    rw_bio_uicolor(acc.r, acc.g, acc.b, 1.0));
			}
			if (g_ui_pill != nil) {
				id layer = ((id (*)(id, SEL))objc_msgSend)(g_ui_pill, sel_registerName("layer"));
				double cr = layer != nil ? ((double (*)(id, SEL))objc_msgSend)(layer, sel_registerName("cornerRadius")) : 15.0;
				rw_bio_set_layer_border(g_ui_pill, acc, 1.5, cr, true);
			}
			if (g_ui_label != nil) {
				NSString *cap = [NSString stringWithUTF8String:rw_bio_state_caption_utf8((int)m, st)];
				((void (*)(id, SEL, id))objc_msgSend)(g_ui_label, sel_registerName("setText:"), cap);
				((void (*)(id, SEL, id))objc_msgSend)(g_ui_label, sel_registerName("setTextColor:"),
				    rw_bio_uicolor(acc.r, acc.g, acc.b, 1.0));
			}

			int64_t holdNs = (int64_t)sp.hold_ms * NSEC_PER_MSEC;
			double fadeSec = (double)sp.fade_ms / 1000.0;
			dispatch_after(dispatch_time(DISPATCH_TIME_NOW, holdNs), dispatch_get_main_queue(), ^{
				if (gen != g_ui_active_gen || g_ui_container == nil) {
					return;
				}
				Class viewCls = objc_getClass("UIView");
				SEL fadeSel = sel_registerName("animateWithDuration:delay:options:animations:completion:");
				id cont = g_ui_container;
				if (viewCls != Nil && [viewCls respondsToSelector:fadeSel]) {
					void (^animBlk)(void) = ^{
						((void (*)(id, SEL, double))objc_msgSend)(cont, sel_registerName("setAlpha:"), 0.0);
					};
					void (^doneBlk)(BOOL) = ^(BOOL finished) {
						(void)finished;
						if (gen == g_ui_active_gen) {
							rw_bio_ui_clear_main();
						}
					};
					((void (*)(id, SEL, double, double, unsigned long, void (^)(void), void (^)(BOOL)))objc_msgSend)(
					    (id)viewCls, fadeSel, fadeSec, 0.0, 0UL, animBlk, doneBlk);
				} else {
					rw_bio_ui_clear_main();
				}
			});
		} @catch (NSException *ex) {
			(void)ex;
		}
	});
}

static int
rw_eval_local_auth_sync(enum rw_bio_mode_kind m, float *score_out, uint32_t *locked_out)
{
	int ok = -1;
	float score = 0.0f;
	uint32_t locked = 0;
	uint64_t ui_gen = rw_bio_ui_begin(m);
	if (m == RW_MODE_FACE) {
		ok = (rw_run_face_verify_inproc(&score, &locked) == RW_BIO_FACE_OK) ? 0 : -1;
	} else if (m == RW_MODE_UFP) {
		ok = rw_run_ufp_wait(5, ui_gen, m, &locked);
	} else if (m == RW_MODE_BOTH) {
		if (rw_face_template_ready()) {
			ok = (rw_run_face_verify_inproc(&score, &locked) == RW_BIO_FACE_OK) ? 0 : -1;
		}
		if (ok != 0 && !rw_ufp_is_locked_out()) {
			uint32_t ufp_lk = 0u;
			ok = rw_run_ufp_wait(4, ui_gen, m, &ufp_lk);
			if (ok != 0 && ufp_lk != 0u && rw_face_is_locked_out()) {
				locked = 1u;
			}
		}
	}
	rw_bio_ui_end(ui_gen, m, ok == 0);
	if (score_out != NULL) *score_out = score;
	if (locked_out != NULL) *locked_out = locked;
	rw_bio_log("redwood_bio[%s]: local confirm mode=%d score=%.3f locked=%u ui=%d result=%s\n",
	    g_proc, (int)m, score, locked, ui_gen != 0ULL ? 1 : 0, ok == 0 ? "VERIFIED" : "DENIED");
	return ok;
}

static void
rw_dispatch_local_auth(enum rw_bio_mode_kind m, void (^reply)(BOOL, NSError *))
{
	dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
		float score = 0.0f;
		uint32_t locked = 0;
		int ok = rw_eval_local_auth_sync(m, &score, &locked);
		if (ok == 0) {
			reply(YES, nil);
		} else {
			NSError *err = [NSError errorWithDomain:@"com.apple.LocalAuthentication"
			                                   code:(locked ? RW_LA_ERR_LOCKOUT : RW_LA_ERR_AUTH_FAILED)
			                               userInfo:@{ NSLocalizedDescriptionKey: @"Local biometric confirmation failed" }];
			reply(NO, err);
		}
	});
}

static id (*orig_eval_opts_sync)(id, SEL, long, id, NSError *__autoreleasing *);
static id
hook_eval_opts_sync(id self, SEL _cmd, long policy, id options, NSError *__autoreleasing *error)
{
	if (rw_bio_should_bypass_la_hook_in_can_remove_passcode(g_tls_stock_la_passthrough > 0)) {
		return orig_eval_opts_sync(self, _cmd, policy, options, error);
	}
	enum rw_bio_mode_kind m = RW_MODE_OFF;
	enum rw_bio_la_decision dec = rw_eval_policy_gate(policy, options, &m);
	if (dec == RW_BIO_LA_DENY_LOCKOUT) {
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"com.apple.LocalAuthentication"
			                             code:RW_LA_ERR_LOCKOUT
			                         userInfo:@{ NSLocalizedDescriptionKey: @"Local biometric lockout active" }];
		}
		return nil;
	}
	if (dec == RW_BIO_LA_ALLOW_LOCAL) {
		float score = 0.0f;
		uint32_t locked = 0;
		int ok = rw_eval_local_auth_sync(m, &score, &locked);
		if (ok == 0) {
			if (error != NULL) *error = nil;
			return @{};
		}
		if (error != NULL) {
			*error = [NSError errorWithDomain:@"com.apple.LocalAuthentication"
			                             code:(locked ? RW_LA_ERR_LOCKOUT : RW_LA_ERR_AUTH_FAILED)
			                         userInfo:@{ NSLocalizedDescriptionKey: @"Local biometric confirmation failed" }];
		}
		return nil;
	}
	return orig_eval_opts_sync(self, _cmd, policy, options, error);
}

static void (*orig_eval_reason)(id, SEL, long, id, void (^)(BOOL, NSError *));
static void
hook_eval_reason(id self, SEL _cmd, long policy, id reason, void (^reply)(BOOL, NSError *))
{
	if (rw_bio_should_bypass_la_hook_in_can_remove_passcode(g_tls_stock_la_passthrough > 0)) {
		orig_eval_reason(self, _cmd, policy, reason, reply);
		return;
	}
	enum rw_bio_mode_kind m = RW_MODE_OFF;
	enum rw_bio_la_decision dec = rw_eval_policy_gate(policy, nil, &m);
	if (reply != nil && dec == RW_BIO_LA_DENY_LOCKOUT) {
		NSError *err = [NSError errorWithDomain:@"com.apple.LocalAuthentication"
		                                   code:RW_LA_ERR_LOCKOUT
		                               userInfo:@{ NSLocalizedDescriptionKey: @"Local biometric lockout active" }];
		reply(NO, err);
		return;
	}
	if (reply != nil && dec == RW_BIO_LA_ALLOW_LOCAL) {
		rw_dispatch_local_auth(m, reply);
		return;
	}
	orig_eval_reason(self, _cmd, policy, reason, reply);
}

static void (*orig_eval_opts)(id, SEL, long, id, void (^)(NSDictionary *, NSError *));
static void
hook_eval_opts(id self, SEL _cmd, long policy, id options, void (^reply)(NSDictionary *, NSError *))
{
	if (rw_bio_should_bypass_la_hook_in_can_remove_passcode(g_tls_stock_la_passthrough > 0)) {
		orig_eval_opts(self, _cmd, policy, options, reply);
		return;
	}
	enum rw_bio_mode_kind m = RW_MODE_OFF;
	enum rw_bio_la_decision dec = rw_eval_policy_gate(policy, options, &m);
	if (reply != nil && dec == RW_BIO_LA_DENY_LOCKOUT) {
		NSError *err = [NSError errorWithDomain:@"com.apple.LocalAuthentication"
		                                   code:RW_LA_ERR_LOCKOUT
		                               userInfo:@{ NSLocalizedDescriptionKey: @"Local biometric lockout active" }];
		reply(nil, err);
		return;
	}
	if (reply != nil && dec == RW_BIO_LA_ALLOW_LOCAL) {
		rw_dispatch_local_auth(m, ^(BOOL ok, NSError *err) {
			reply(ok ? @{} : nil, err);
		});
		return;
	}
	orig_eval_opts(self, _cmd, policy, options, reply);
}

/* =========================================================================
 * SpringBoard AFU-Only Convenience Lockscreen Watcher (Double Opt-In)
 * ========================================================================= */

static void
rw_bio_query_keystore_telemetry(struct rw_bio_ks_telemetry *out)
{
	char line[256] = "";
	size_t len = sizeof(line) - 1u;
	memset(out, 0, sizeof(*out));
	if (sysctlbyname("hw.nx789j_keystore", line, &len, NULL, 0) == 0 && len > 0u) {
		line[len < sizeof(line) ? len : sizeof(line) - 1u] = '\0';
		if (rw_bio_parse_keystore_sysctl(line, out)) {
			return;
		}
	}
	/* Fail-closed if hw.nx789j_keystore is unavailable: assume BFU locked unless MKB explicitly reports disabled (3) */
	out->valid = true;
	out->has_pass = 1u;
	out->locked = 1u;
	out->unlocked_once = 0u;
	static int (*fn_mkb_state)(void *) = NULL;
	static bool mkb_probed = false;
	if (!mkb_probed) {
		mkb_probed = true;
		void *mkb = dlopen("/System/Library/PrivateFrameworks/MobileKeyBag.framework/MobileKeyBag", RTLD_LAZY);
		if (mkb != NULL) {
			fn_mkb_state = (int (*)(void *))dlsym(mkb, "MKBGetDeviceLockState");
		}
	}
	if (fn_mkb_state != NULL && fn_mkb_state(NULL) == 3) {
		out->has_pass = 0u;
		out->locked = 0u;
		out->unlocked_once = 1u;
		out->sls = 3u;
	}
}

static void
rw_sb_query_lock_and_backlight_sync(bool *screen_on_out, bool *ui_locked_out)
{
	__block bool s_on = false;
	__block bool u_lk = false;
	dispatch_sync(dispatch_get_main_queue(), ^{
		@try {
			Class blCls = objc_getClass("SBBacklightController");
			if (blCls != Nil && [blCls respondsToSelector:sel_registerName("sharedInstanceIfExists")]) {
				id bl = ((id (*)(id, SEL))objc_msgSend)((id)blCls, sel_registerName("sharedInstanceIfExists"));
				if (bl != nil && [bl respondsToSelector:sel_registerName("screenIsOn")]) {
					s_on = ((BOOL (*)(id, SEL))objc_msgSend)(bl, sel_registerName("screenIsOn")) != NO;
				}
			}
			Class lsCls = objc_getClass("SBLockScreenManager");
			if (lsCls != Nil && [lsCls respondsToSelector:sel_registerName("sharedInstanceIfExists")]) {
				id ls = ((id (*)(id, SEL))objc_msgSend)((id)lsCls, sel_registerName("sharedInstanceIfExists"));
				if (ls != nil && [ls respondsToSelector:sel_registerName("isUILocked")]) {
					u_lk = ((BOOL (*)(id, SEL))objc_msgSend)(ls, sel_registerName("isUILocked")) != NO;
				}
			}
		} @catch (NSException *ex) {
			(void)ex;
		}
	});
	*screen_on_out = s_on;
	*ui_locked_out = u_lk;
}

static void
rw_sb_request_convenience_unlock_main(void)
{
	dispatch_async(dispatch_get_main_queue(), ^{
		@try {
			Class lsCls = objc_getClass("SBLockScreenManager");
			if (lsCls == Nil || ![lsCls respondsToSelector:sel_registerName("sharedInstanceIfExists")]) {
				return;
			}
			id ls = ((id (*)(id, SEL))objc_msgSend)((id)lsCls, sel_registerName("sharedInstanceIfExists"));
			if (ls == nil) return;
			if ([ls respondsToSelector:sel_registerName("isUILocked")] &&
			    !((BOOL (*)(id, SEL))objc_msgSend)(ls, sel_registerName("isUILocked"))) {
				return;
			}
			/* Trigger subtle native SystemAperture bloom on 23G90 if supported */
			SEL bloomSel = sel_registerName("acquireSystemApertureLockElementBloomAssertionWithReason:");
			if ([ls respondsToSelector:bloomSel]) {
				id assertion = ((id (*)(id, SEL, id))objc_msgSend)(ls, bloomSel, @"RedwoodBioAFU");
				if (assertion != nil && [assertion respondsToSelector:sel_registerName("invalidate")]) {
					dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 450LL * NSEC_PER_MSEC),
					    dispatch_get_main_queue(), ^{
						((void (*)(id, SEL))objc_msgSend)(assertion, sel_registerName("invalidate"));
					});
				}
			}
			/* Verified 23G90 SBLockScreenManager unlock entrypoints */
			SEL unlockSel = sel_registerName("unlockUIFromSource:withOptions:");
			SEL finishSel = sel_registerName("_finishUIUnlockFromSource:withOptions:");
			if ([ls respondsToSelector:unlockSel]) {
				((void (*)(id, SEL, int, id))objc_msgSend)(ls, unlockSel, 0, nil);
			} else if ([ls respondsToSelector:finishSel]) {
				((void (*)(id, SEL, int, id))objc_msgSend)(ls, finishSel, 0, nil);
			}
		} @catch (NSException *ex) {
			(void)ex;
		}
	});
}

/*
 * Wave 21: Strictly event-driven SpringBoard AFU convenience lockscreen observer.
 *   - ZERO background pthread, ZERO periodic usleep()/timer polling (0 wakeups/sec, 0.0% CPU).
 *   - In mode=off or lockscreen=off (boot default), ONLY one passive Darwin notify listener
 *     ("com.redwood.bio.config_changed") exists; ZERO OS screen/lock/keybag observers are armed.
 *   - Under explicit double opt-in (mode != off AND lockscreen == on), dynamically registers
 *     Darwin notify observers for lockstate / hasBlankedScreen / keybagd.lock_status and cancels
 *     them immediately upon disarm.
 */
static dispatch_queue_t g_sb_bio_queue = nil;
static struct rw_bio_sb_watcher_state g_sb_watch;
static int g_sb_tok_cfg = NOTIFY_TOKEN_INVALID;
static int g_sb_tok_lock = NOTIFY_TOKEN_INVALID;
static int g_sb_tok_blank = NOTIFY_TOKEN_INVALID;
static int g_sb_tok_keybag = NOTIFY_TOKEN_INVALID;

static void
rw_sb_disarm_os_observers_on_queue(void)
{
	if (g_sb_tok_lock != NOTIFY_TOKEN_INVALID) {
		(void)notify_cancel(g_sb_tok_lock);
		g_sb_tok_lock = NOTIFY_TOKEN_INVALID;
	}
	if (g_sb_tok_blank != NOTIFY_TOKEN_INVALID) {
		(void)notify_cancel(g_sb_tok_blank);
		g_sb_tok_blank = NOTIFY_TOKEN_INVALID;
	}
	if (g_sb_tok_keybag != NOTIFY_TOKEN_INVALID) {
		(void)notify_cancel(g_sb_tok_keybag);
		g_sb_tok_keybag = NOTIFY_TOKEN_INVALID;
	}
}

static void
rw_sb_try_eval_on_queue(void)
{
	enum rw_bio_mode_kind m = rw_read_active_mode();
	bool ls_opt = rw_read_lockscreen_opt_in();
	if (m == RW_MODE_OFF || !ls_opt) {
		if (rw_bio_sb_watcher_reconcile(&g_sb_watch, (int)m, ls_opt) == RW_BIO_SB_ACT_DISARM) {
			rw_sb_disarm_os_observers_on_queue();
		}
		return;
	}

	uint64_t blank_state = 0ULL;
	if (g_sb_tok_blank != NOTIFY_TOKEN_INVALID &&
	    notify_get_state(g_sb_tok_blank, &blank_state) == NOTIFY_STATUS_OK &&
	    blank_state != 0ULL) {
		rw_bio_sb_watcher_on_display_state(&g_sb_watch, true, g_sb_watch.ui_locked);
		return;
	}

	bool screen_on = false, ui_locked = false;
	rw_sb_query_lock_and_backlight_sync(&screen_on, &ui_locked);
	rw_bio_sb_watcher_on_display_state(&g_sb_watch, !screen_on, ui_locked);
	if (!screen_on || !ui_locked) {
		return;
	}

	struct rw_bio_ls_gate_input gin;
	memset(&gin, 0, sizeof(gin));
	gin.mode_kind = (int)m;
	gin.lockscreen_opt_in = ls_opt;
	gin.mode_ready = rw_mode_ready(m);
	gin.screen_is_on = screen_on;
	gin.ui_is_locked = ui_locked;
	gin.now_ms = rw_bio_mono_ms();
	gin.last_fail_ms = g_sb_watch.last_fail_ms;
	rw_bio_query_keystore_telemetry(&gin.ks);

	enum rw_bio_ls_decision dec = rw_bio_sb_watcher_try_begin_eval(&g_sb_watch, &gin);
	if (dec == RW_BIO_LS_DENY_FIRST_UNLOCK_REQUIRED) {
		if (!g_sb_watch.bfu_logged_this_wake) {
			g_sb_watch.bfu_logged_this_wake = true;
			rw_bio_log("redwood_bio[SpringBoard]: BFU active (has_pass=1 unlocked_once=0) -> native passcode required\n");
		}
		return;
	}
	if (dec != RW_BIO_LS_ALLOW_AFU) {
		return;
	}

	dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
		float score = 0.0f;
		uint32_t locked = 0u;
		int ok = rw_eval_local_auth_sync(m, &score, &locked);
		bool unlocked_now = false;
		if (ok == 0) {
			/* Wave 24 TOCTOU guard: re-verify live mode, lockscreen opt-in, display/lock state & keystore */
			struct rw_bio_ls_gate_input recheck;
			memset(&recheck, 0, sizeof(recheck));
			enum rw_bio_mode_kind cur_m = rw_read_active_mode();
			bool cur_ls = rw_read_lockscreen_opt_in();
			bool cur_screen_on = false, cur_ui_locked = false;
			rw_sb_query_lock_and_backlight_sync(&cur_screen_on, &cur_ui_locked);
			recheck.mode_kind = (int)cur_m;
			recheck.lockscreen_opt_in = cur_ls;
			recheck.mode_ready = rw_mode_ready(cur_m);
			recheck.screen_is_on = cur_screen_on;
			recheck.ui_is_locked = cur_ui_locked;
			rw_bio_query_keystore_telemetry(&recheck.ks);
			recheck.now_ms = rw_bio_mono_ms();
			recheck.last_fail_ms = 0ULL;
			if (rw_bio_lockscreen_gate_decide(&recheck) == RW_BIO_LS_ALLOW_AFU) {
				rw_bio_log("redwood_bio[SpringBoard]: AFU convenience unlock granted (mode=%d score=%.3f)\n",
				    (int)cur_m, score);
				rw_sb_request_convenience_unlock_main();
				unlocked_now = true;
			}
		}
		dispatch_async(g_sb_bio_queue, ^{
			rw_bio_sb_watcher_finish_eval(&g_sb_watch, unlocked_now, rw_bio_mono_ms());
		});
	});
}

static void
rw_sb_reconcile_on_queue(void)
{
	enum rw_bio_mode_kind m = rw_read_active_mode();
	bool ls_opt = rw_read_lockscreen_opt_in();
	enum rw_bio_sb_watch_action act = rw_bio_sb_watcher_reconcile(&g_sb_watch, (int)m, ls_opt);
	if (act == RW_BIO_SB_ACT_DISARM) {
		rw_sb_disarm_os_observers_on_queue();
		rw_bio_log("redwood_bio[SpringBoard]: disarmed AFU observers (mode=%d ls_opt=%d idle_poll_hz=0)\n",
		    (int)m, ls_opt ? 1 : 0);
		return;
	}
	if (act == RW_BIO_SB_ACT_ARM) {
		rw_sb_disarm_os_observers_on_queue();
		notify_handler_t on_os_evt = ^(int tok) {
			(void)tok;
			rw_sb_try_eval_on_queue();
		};
		uint32_t armed_cnt = 0u;
		if (notify_register_dispatch(RW_BIO_NOTIFY_SB_LOCKSTATE, &g_sb_tok_lock, g_sb_bio_queue, on_os_evt) == NOTIFY_STATUS_OK) {
			armed_cnt++;
		}
		if (notify_register_dispatch(RW_BIO_NOTIFY_SB_BLANKED, &g_sb_tok_blank, g_sb_bio_queue, on_os_evt) == NOTIFY_STATUS_OK) {
			armed_cnt++;
		}
		if (notify_register_dispatch(RW_BIO_NOTIFY_KEYBAG_LOCK, &g_sb_tok_keybag, g_sb_bio_queue, on_os_evt) == NOTIFY_STATUS_OK) {
			armed_cnt++;
		}
		g_sb_watch.os_observers_active = armed_cnt;
		rw_bio_log("redwood_bio[SpringBoard]: armed event-driven AFU observers (mode=%d os_observers=%u idle_poll_hz=0)\n",
		    (int)m, g_sb_watch.os_observers_active);
		rw_sb_try_eval_on_queue();
	}
}

/* =========================================================================
 * Wave 22: Native Settings Passcode Compatibility & Local Non-SEP Bio UI
 *   - Strictly scoped to Preferences process ONLY (g_is_preferences == true).
 *   - ZERO static linkage to UIKit / Preferences / PrivateFrameworks
 *     (100% objc_getClass + objc_msgSend with fail-closed Nil guards).
 *   - Kernel MiniAppleCredentialManager continues to reject SEP/DTO Ratchet
 *     honestly; inside Preferences, when DTO is not enabled, native Turn On /
 *     Change / Turn Off passcode flows proceed directly to stock numeric PIN UI
 *     -> MCProfileConnection -> keybagd -> MiniAppleKeyStore persistence.
 * ========================================================================= */

static void (*orig_laps_dto_authorize)(id, SEL, void (^)(NSError *));
static void
hook_laps_dto_authorize(id self, SEL _cmd, void (^completion)(NSError *))
{
	if (rw_bio_should_bypass_dto_ratchet_in_settings(g_is_preferences, false)) {
		rw_bio_log("redwood_bio[Preferences]: DTO not enabled on non-SEP device -> proceeding to native passcode UI\n");
		if (completion != nil) {
			completion(nil);
		}
		return;
	}
	if (orig_laps_dto_authorize != NULL) {
		orig_laps_dto_authorize(self, _cmd, completion);
	}
}

static BOOL (*orig_laps_can_remove_passcode)(id, SEL, NSError *__autoreleasing *);
static BOOL
hook_laps_can_remove_passcode(id self, SEL _cmd, NSError *__autoreleasing *error)
{
	if (orig_laps_can_remove_passcode == NULL) {
		return YES;
	}
	g_tls_stock_la_passthrough++;
	BOOL ok = orig_laps_can_remove_passcode(self, _cmd, error);
	g_tls_stock_la_passthrough--;
	return ok;
}

static void
rw_settings_reload_vc(id vc)
{
	if (vc == nil) {
		return;
	}
	dispatch_async(dispatch_get_main_queue(), ^{
		@try {
			SEL rsel = sel_registerName("reloadSpecifiers");
			if ([vc respondsToSelector:rsel]) {
				((void (*)(id, SEL))objc_msgSend)(vc, rsel);
			}
		} @catch (NSException *ex) {
			(void)ex;
		}
	});
}

static id
rw_settings_present_alert(id vc, NSString *title, NSString *message,
    NSString *primaryTitle, BOOL primaryDestructive, void (^primaryHandler)(void),
    NSString *cancelTitle, void (^cancelHandler)(void))
{
	if (vc == nil) {
		return nil;
	}
	Class alertCls = objc_getClass("UIAlertController");
	Class actCls = objc_getClass("UIAlertAction");
	if (alertCls == Nil || actCls == Nil) {
		return nil;
	}
	SEL alertSel = sel_registerName("alertControllerWithTitle:message:preferredStyle:");
	SEL actSel = sel_registerName("actionWithTitle:style:handler:");
	SEL addSel = sel_registerName("addAction:");
	SEL presSel = sel_registerName("presentViewController:animated:completion:");
	if (![alertCls respondsToSelector:alertSel] || ![actCls respondsToSelector:actSel] ||
	    ![vc respondsToSelector:presSel]) {
		return nil;
	}
	@try {
		id alert = ((id (*)(id, SEL, id, id, long))objc_msgSend)(
		    (id)alertCls, alertSel, title, message, 1L);
		if (alert == nil) {
			return nil;
		}
		if (cancelTitle != nil) {
			void (^cblk)(id) = ^(id a) {
				(void)a;
				if (cancelHandler != nil) {
					cancelHandler();
				}
			};
			id cact = ((id (*)(id, SEL, id, long, void (^)(id)))objc_msgSend)(
			    (id)actCls, actSel, cancelTitle, 1L, cblk);
			if (cact != nil) {
				((void (*)(id, SEL, id))objc_msgSend)(alert, addSel, cact);
			}
		}
		if (primaryTitle != nil) {
			void (^pblk)(id) = ^(id a) {
				(void)a;
				if (primaryHandler != nil) {
					primaryHandler();
				}
			};
			id pact = ((id (*)(id, SEL, id, long, void (^)(id)))objc_msgSend)(
			    (id)actCls, actSel, primaryTitle, primaryDestructive ? 2L : 0L, pblk);
			if (pact != nil) {
				((void (*)(id, SEL, id))objc_msgSend)(alert, addSel, pact);
			}
		}
		((void (*)(id, SEL, id, BOOL, void (^)(void)))objc_msgSend)(vc, presSel, alert, YES, nil);
		return alert;
	} @catch (NSException *ex) {
		(void)ex;
		return nil;
	}
}

static id
rw_pabs_face_status_value(id self, SEL _cmd, id spec)
{
	(void)self;
	(void)_cmd;
	(void)spec;
	struct rw_bio_face_store st;
	if (rw_bio_load_store_file(&st) != RW_BIO_FACE_OK || st.pose_count == 0u) {
		return @"未设置";
	}
	if (st.locked_out != 0u) {
		return @"已锁定（请重新录入）";
	}
	return @"已录入";
}

static void
rw_pabs_enroll_face_tapped(id self, SEL _cmd, id spec)
{
	(void)_cmd;
	(void)spec;
	if (__atomic_exchange_n(&g_settings_enrolling, 1, __ATOMIC_ACQ_REL) != 0) {
		return;
	}
	__atomic_store_n(&g_settings_enroll_cancel, 0, __ATOMIC_RELEASE);
	__weak id weakSelf = self;

	id progressAlert = rw_settings_present_alert(
	    self,
	    @"本地面容录入（非 SEP）",
	    @"请正对前置摄像头并保持光线充足，正在采集多帧本地 2D 特征…",
	    nil, NO, nil,
	    @"取消",
	    ^{
		__atomic_store_n(&g_settings_enroll_cancel, 1, __ATOMIC_RELEASE);
	    });

	dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
		int added = 0;
		float sim = 0.0f;
		int rc = rw_bio_enroll_face_inproc_cancellable(&g_settings_enroll_cancel, &added, &sim, false);
		if (rc == RW_BIO_FACE_OK) {
			int cur = (int)rw_read_active_mode();
			int next = rw_bio_settings_on_face_enrolled(cur);
			int wrc = rw_bio_write_mode_file(rw_bio_settings_mode_to_cstr(next));
			rw_bio_log("redwood_bio[Preferences]: enrolled local 2D face poses=%d self_cos=%.3f mode=%s write_rc=%d\n",
			    added, sim, rw_bio_settings_mode_to_cstr(next), wrc);
		} else {
			rw_bio_log("redwood_bio[Preferences]: local 2D face enroll exited rc=%d\n", rc);
		}
		dispatch_async(dispatch_get_main_queue(), ^{
			__block bool finished = false;
			void (^finishUI)(void) = ^{
				if (finished) {
					return;
				}
				finished = true;
				__atomic_store_n(&g_settings_enrolling, 0, __ATOMIC_RELEASE);
				id strongSelf = weakSelf;
				if (strongSelf == nil) {
					return;
				}
				rw_settings_reload_vc(strongSelf);
				if (rc == RW_BIO_FACE_ERR_CANCELLED) {
					return;
				}
				/* Guard against presenting alert on a view controller already popped from navigation stack */
				SEL vSel = sel_registerName("viewIfLoaded");
				SEL wSel = sel_registerName("window");
				if ([strongSelf respondsToSelector:vSel]) {
					id v = ((id (*)(id, SEL))objc_msgSend)(strongSelf, vSel);
					if (v == nil || ([v respondsToSelector:wSel] &&
					    ((id (*)(id, SEL))objc_msgSend)(v, wSel) == nil)) {
						return;
					}
				}
				if (rc == RW_BIO_FACE_OK) {
					NSString *msg = [NSString stringWithFormat:
					    @"已原子保存 %d 帧本地面容模板（不经过 Apple SEP）。可在下方开关中按需启用 App 认证或首次密码解锁后的便捷解锁。",
					    added];
					(void)rw_settings_present_alert(strongSelf, @"本地面容已设置", msg,
					    @"好", NO, nil, nil, nil);
				} else if (rc == RW_BIO_FACE_ERR_QUALITY) {
					(void)rw_settings_present_alert(strongSelf, @"未能采集清晰画面",
					    @"光线偏暗或面部特征不清晰，前摄已自动断电。请在明亮环境中重试。",
					    @"好", NO, nil, nil, nil);
				} else {
					(void)rw_settings_present_alert(strongSelf, @"无法打开前置摄像头",
					    @"前置摄像头忙或不可用，设备已安全释放，请关闭占用相机的应用后重试。",
					    @"好", NO, nil, nil, nil);
				}
			};
			SEL dismissSel = sel_registerName("dismissViewControllerAnimated:completion:");
			if (progressAlert != nil && [progressAlert respondsToSelector:dismissSel]) {
				@try {
					((void (*)(id, SEL, BOOL, void (^)(void)))objc_msgSend)(
					    progressAlert, dismissSel, YES, finishUI);
				} @catch (NSException *ex) {
					(void)ex;
					finishUI();
				}
			} else {
				finishUI();
			}
		});
	});
}

static void
rw_pabs_remove_face_tapped(id self, SEL _cmd, id spec)
{
	(void)_cmd;
	(void)spec;
	__weak id weakSelf = self;
	(void)rw_settings_present_alert(
	    self,
	    @"移除本地面容",
	    @"移除后将删除本机 /private/var/hakios/bio/face_v1.bin 模板文件，不会影响系统数字密码。",
	    @"移除", YES,
	    ^{
		(void)unlink(RW_BIO_TEMPLATE_PATH);
		int cur = (int)rw_read_active_mode();
		int next = rw_bio_settings_on_face_removed(cur);
		int wrc = rw_bio_write_mode_file(rw_bio_settings_mode_to_cstr(next));
		rw_bio_log("redwood_bio[Preferences]: removed local 2D face template -> mode=%s write_rc=%d\n",
		    rw_bio_settings_mode_to_cstr(next), wrc);
		rw_settings_reload_vc(weakSelf);
	    },
	    @"取消", nil);
}

static id
rw_pabs_ufp_enabled(id self, SEL _cmd, id spec)
{
	(void)self;
	(void)_cmd;
	(void)spec;
	enum rw_bio_mode_kind m = rw_read_active_mode();
	return @(m == RW_MODE_UFP || m == RW_MODE_BOTH);
}

static void
rw_pabs_set_ufp_enabled(id self, SEL _cmd, id val, id spec)
{
	(void)_cmd;
	(void)spec;
	bool on = (val != nil && [val respondsToSelector:sel_registerName("boolValue")]) ?
	    ([val boolValue] != NO) : false;
	int cur = (int)rw_read_active_mode();
	bool face_ok = rw_face_template_ready();
	int next = rw_bio_settings_on_ufp_toggled(cur, face_ok, on);
	int wrc = rw_bio_write_mode_file(rw_bio_settings_mode_to_cstr(next));
	rw_bio_log("redwood_bio[Preferences]: ufp_toggle=%d -> mode=%s write_rc=%d\n",
	    on ? 1 : 0, rw_bio_settings_mode_to_cstr(next), wrc);
	rw_settings_reload_vc(self);
}

static id
rw_pabs_app_auth_enabled(id self, SEL _cmd, id spec)
{
	(void)self;
	(void)_cmd;
	(void)spec;
	return @(rw_read_active_mode() != RW_MODE_OFF);
}

static void
rw_pabs_set_app_auth_enabled(id self, SEL _cmd, id val, id spec)
{
	(void)_cmd;
	(void)spec;
	bool on = (val != nil && [val respondsToSelector:sel_registerName("boolValue")]) ?
	    ([val boolValue] != NO) : false;
	int cur = (int)rw_read_active_mode();
	bool face_ok = rw_face_template_ready();
	int next = rw_bio_settings_on_app_auth_toggled(cur, face_ok, on);
	int wrc = rw_bio_write_mode_file(rw_bio_settings_mode_to_cstr(next));
	rw_bio_log("redwood_bio[Preferences]: app_auth_toggle=%d -> mode=%s write_rc=%d\n",
	    on ? 1 : 0, rw_bio_settings_mode_to_cstr(next), wrc);
	rw_settings_reload_vc(self);
}

static id
rw_pabs_lockscreen_enabled(id self, SEL _cmd, id spec)
{
	(void)self;
	(void)_cmd;
	(void)spec;
	return @(rw_read_lockscreen_opt_in());
}

static void
rw_pabs_set_lockscreen_enabled(id self, SEL _cmd, id val, id spec)
{
	(void)_cmd;
	(void)spec;
	bool on = (val != nil && [val respondsToSelector:sel_registerName("boolValue")]) ?
	    ([val boolValue] != NO) : false;
	bool new_ls = false;
	(void)rw_bio_settings_on_lockscreen_toggled((int)rw_read_active_mode(), on, &new_ls);
	int wrc = rw_bio_write_lockscreen_opt_file(new_ls);
	rw_bio_log("redwood_bio[Preferences]: lockscreen_afu_toggle=%d write_rc=%d\n",
	    new_ls ? 1 : 0, wrc);
	rw_settings_reload_vc(self);
}

static id
rw_settings_make_spec(Class psSpecCls, NSString *name, id target, SEL setter, SEL getter,
    long cellType, NSString *ident)
{
	SEL factorySel = sel_registerName("preferenceSpecifierNamed:target:set:get:detail:cell:edit:");
	if (![psSpecCls respondsToSelector:factorySel]) {
		return nil;
	}
	id spec = ((id (*)(id, SEL, id, id, SEL, SEL, Class, long, Class))objc_msgSend)(
	    (id)psSpecCls, factorySel, name, target, setter, getter, Nil, cellType, Nil);
	if (spec != nil && ident != nil) {
		SEL idSel = sel_registerName("setIdentifier:");
		if ([spec respondsToSelector:idSel]) {
			((void (*)(id, SEL, id))objc_msgSend)(spec, idSel, ident);
		}
	}
	return spec;
}

static id (*orig_pabs_specifiers)(id, SEL);
static id
hook_pabs_specifiers(id self, SEL _cmd)
{
	id arr = orig_pabs_specifiers != NULL ? orig_pabs_specifiers(self, _cmd) : nil;
	if (!g_is_preferences || arr == nil || ![arr isKindOfClass:[NSMutableArray class]]) {
		return arr;
	}
	Class psSpecCls = objc_getClass("PSSpecifier");
	if (psSpecCls == Nil) {
		return arr;
	}
	SEL grpSel = sel_registerName("groupSpecifierWithID:name:");
	SEL propSel = sel_registerName("setProperty:forKey:");
	SEL btnSel = sel_registerName("setButtonAction:");
	SEL identSel = sel_registerName("identifier");
	SEL cellSel = sel_registerName("cellType");
	if (![psSpecCls respondsToSelector:grpSel]) {
		return arr;
	}
	@try {
		NSMutableArray *list = (NSMutableArray *)arr;
		NSUInteger cnt = [list count];
		const char *ids_buf[128];
		int types_buf[128];
		size_t scan = cnt < 128u ? (size_t)cnt : 128u;
		for (size_t i = 0u; i < scan; i++) {
			id item = [list objectAtIndex:i];
			NSString *sid = nil;
			if ([item respondsToSelector:identSel]) {
				sid = ((id (*)(id, SEL))objc_msgSend)(item, identSel);
			}
			if (sid != nil && [sid isEqualToString:@"RW_LOCAL_BIO_GROUP"]) {
				return arr; /* already attached for this specifier build */
			}
			ids_buf[i] = (sid != nil) ? [sid UTF8String] : NULL;
			long ct = 0;
			if ([item respondsToSelector:cellSel]) {
				ct = ((long (*)(id, SEL))objc_msgSend)(item, cellSel);
			}
			types_buf[i] = (int)ct;
		}

		size_t insertIdx = rw_bio_settings_find_insert_index(ids_buf, types_buf, scan);
		if (insertIdx > (size_t)cnt) {
			insertIdx = (size_t)cnt;
		}

		struct rw_bio_face_store fst;
		bool faceEnrolled = (rw_bio_load_store_file(&fst) == RW_BIO_FACE_OK && fst.pose_count > 0u);
		enum rw_bio_mode_kind curMode = rw_read_active_mode();

		NSMutableArray *section = [NSMutableArray arrayWithCapacity:8];

		id grp = ((id (*)(id, SEL, id, id))objc_msgSend)(
		    (id)psSpecCls, grpSel, @"RW_LOCAL_BIO_GROUP", @"面容与屏下解锁（本地非 SEP）");
		if (grp != nil && [grp respondsToSelector:propSel]) {
			NSString *footer =
			    @"本地非 SEP 便捷确认，不替代 Apple SEP、Apple Pay 或硬件钥匙串 ACL。\n"
			    @"• 本地面容：前摄 OV16A1Q 多帧 2D 匹配，模板隔离存储于 /private/var/hakios/bio/。\n"
			    @"• 屏下指纹：当前为 Goodix 光学区域按压确认（非加密纹路比对），后续 QTEE TA 闭环后无感升级。\n"
			    @"• 锁屏解锁：仅限开机首次数字密码解锁后（AFU）；关闭时后台零轮询（0 wakeups/s）。";
			((void (*)(id, SEL, id, id))objc_msgSend)(grp, propSel, footer, @"footerText");
			[section addObject:grp];
		}

		id statusSpec = rw_settings_make_spec(psSpecCls, @"本地面容状态", self, NULL,
		    sel_registerName("rwBioFaceStatusValue:"), 4L, @"RW_LOCAL_BIO_FACE_STATUS");
		if (statusSpec != nil) {
			[section addObject:statusSpec];
		}

		id enrollSpec = rw_settings_make_spec(psSpecCls,
		    faceEnrolled ? @"重新录入本地面容" : @"设置本地面容",
		    self, NULL, NULL, 13L, @"RW_LOCAL_BIO_FACE_ENROLL");
		if (enrollSpec != nil) {
			if ([enrollSpec respondsToSelector:btnSel]) {
				((void (*)(id, SEL, SEL))objc_msgSend)(
				    enrollSpec, btnSel, sel_registerName("rwBioEnrollFaceTapped:"));
			}
			[section addObject:enrollSpec];
		}

		if (faceEnrolled) {
			id removeSpec = rw_settings_make_spec(psSpecCls, @"移除本地面容",
			    self, NULL, NULL, 13L, @"RW_LOCAL_BIO_FACE_REMOVE");
			if (removeSpec != nil) {
				if ([removeSpec respondsToSelector:btnSel]) {
					((void (*)(id, SEL, SEL))objc_msgSend)(
					    removeSpec, btnSel, sel_registerName("rwBioRemoveFaceTapped:"));
				}
				[section addObject:removeSpec];
			}
		}

		id ufpSpec = rw_settings_make_spec(psSpecCls, @"屏下指纹区域确认（Goodix UFP）",
		    self, sel_registerName("rwBioSetUfpEnabled:specifier:"),
		    sel_registerName("rwBioUfpEnabled:"), 6L, @"RW_LOCAL_BIO_UFP_SWITCH");
		if (ufpSpec != nil) {
			[section addObject:ufpSpec];
		}

		id appAuthSpec = rw_settings_make_spec(psSpecCls, @"用于 App Store、密码与设置认证",
		    self, sel_registerName("rwBioSetAppAuthEnabled:specifier:"),
		    sel_registerName("rwBioAppAuthEnabled:"), 6L, @"RW_LOCAL_BIO_APP_AUTH_SWITCH");
		if (appAuthSpec != nil) {
			[section addObject:appAuthSpec];
		}

		id lsSpec = rw_settings_make_spec(psSpecCls, @"解锁屏幕（首次密码解锁后 / AFU）",
		    self, sel_registerName("rwBioSetLockscreenEnabled:specifier:"),
		    sel_registerName("rwBioLockscreenEnabled:"), 6L, @"RW_LOCAL_BIO_LOCKSCREEN_SWITCH");
		if (lsSpec != nil) {
			if ([lsSpec respondsToSelector:propSel]) {
				((void (*)(id, SEL, id, id))objc_msgSend)(
				    lsSpec, propSel, @(curMode != RW_MODE_OFF), @"enabled");
			}
			[section addObject:lsSpec];
		}

		NSIndexSet *idxSet = [NSIndexSet indexSetWithIndexesInRange:NSMakeRange(insertIdx, [section count])];
		[list insertObjects:section atIndexes:idxSet];
	} @catch (NSException *ex) {
		(void)ex;
	}
	return arr;
}

static void
rw_bio_try_install_settings_hooks(void)
{
	if (!g_is_preferences) {
		return;
	}
	pthread_mutex_lock(&g_bio_hook_lock);

	if (!__atomic_load_n(&g_settings_dto_hooked, __ATOMIC_RELAXED)) {
		Class dtoCls = objc_getClass("LAPSPasscodeChangeAuthorizerDTOAdapter");
		if (dtoCls != Nil) {
			Method m = class_getInstanceMethod(dtoCls, sel_registerName("authorizeWithCompletion:"));
			if (m != NULL) {
				orig_laps_dto_authorize = (void (*)(id, SEL, void (^)(NSError *)))method_getImplementation(m);
				method_setImplementation(m, (IMP)hook_laps_dto_authorize);
				__atomic_store_n(&g_settings_dto_hooked, 1, __ATOMIC_RELEASE);
				rw_bio_log("redwood_bio[Preferences]: armed native passcode DTO non-SEP compatibility hook\n");
			}
		}
	}

	if (!__atomic_load_n(&g_settings_rm_hooked, __ATOMIC_RELAXED)) {
		Class rmCls = objc_getClass("LAPSPasscodePersistenceLAAdapter");
		if (rmCls != Nil) {
			Method m = class_getInstanceMethod(rmCls, sel_registerName("canRemovePasscode:"));
			if (m != NULL) {
				orig_laps_can_remove_passcode = (BOOL (*)(id, SEL, NSError *__autoreleasing *))method_getImplementation(m);
				method_setImplementation(m, (IMP)hook_laps_can_remove_passcode);
				__atomic_store_n(&g_settings_rm_hooked, 1, __ATOMIC_RELEASE);
				rw_bio_log("redwood_bio[Preferences]: armed passcode removal stock-LA passthrough hook\n");
			}
		}
	}

	if (!__atomic_load_n(&g_settings_ui_hooked, __ATOMIC_RELAXED)) {
		Class pabsCls = objc_getClass("PABSPasscodeLockController");
		if (pabsCls != Nil) {
			(void)class_addMethod(pabsCls, sel_registerName("rwBioFaceStatusValue:"),
			    (IMP)rw_pabs_face_status_value, "@@:@");
			(void)class_addMethod(pabsCls, sel_registerName("rwBioEnrollFaceTapped:"),
			    (IMP)rw_pabs_enroll_face_tapped, "v@:@");
			(void)class_addMethod(pabsCls, sel_registerName("rwBioRemoveFaceTapped:"),
			    (IMP)rw_pabs_remove_face_tapped, "v@:@");
			(void)class_addMethod(pabsCls, sel_registerName("rwBioUfpEnabled:"),
			    (IMP)rw_pabs_ufp_enabled, "@@:@");
			(void)class_addMethod(pabsCls, sel_registerName("rwBioSetUfpEnabled:specifier:"),
			    (IMP)rw_pabs_set_ufp_enabled, "v@:@@");
			(void)class_addMethod(pabsCls, sel_registerName("rwBioAppAuthEnabled:"),
			    (IMP)rw_pabs_app_auth_enabled, "@@:@");
			(void)class_addMethod(pabsCls, sel_registerName("rwBioSetAppAuthEnabled:specifier:"),
			    (IMP)rw_pabs_set_app_auth_enabled, "v@:@@");
			(void)class_addMethod(pabsCls, sel_registerName("rwBioLockscreenEnabled:"),
			    (IMP)rw_pabs_lockscreen_enabled, "@@:@");
			(void)class_addMethod(pabsCls, sel_registerName("rwBioSetLockscreenEnabled:specifier:"),
			    (IMP)rw_pabs_set_lockscreen_enabled, "v@:@@");
			Method m = class_getInstanceMethod(pabsCls, sel_registerName("specifiers"));
			if (m != NULL) {
				orig_pabs_specifiers = (id (*)(id, SEL))method_getImplementation(m);
				method_setImplementation(m, (IMP)hook_pabs_specifiers);
				__atomic_store_n(&g_settings_ui_hooked, 1, __ATOMIC_RELEASE);
				rw_bio_log("redwood_bio[Preferences]: mounted local non-SEP bio group on PABSPasscodeLockController\n");
			}
		}
	}

	pthread_mutex_unlock(&g_bio_hook_lock);
}

static void
rw_bio_try_install_hooks(void)
{
	if (!g_allowed_proc || __atomic_load_n(&g_bio_hooked, __ATOMIC_ACQUIRE)) {
		return;
	}
	Class cls = objc_getClass("LAContext");
	if (cls == Nil) {
		return;
	}
	pthread_mutex_lock(&g_bio_hook_lock);
	if (__atomic_load_n(&g_bio_hooked, __ATOMIC_RELAXED)) {
		pthread_mutex_unlock(&g_bio_hook_lock);
		return;
	}
	int cnt = 0;
	Method m;
	if ((m = class_getInstanceMethod(cls, sel_registerName("canEvaluatePolicy:error:"))) != NULL) {
		orig_can_eval = (BOOL (*)(id, SEL, long, NSError *__autoreleasing *))method_getImplementation(m);
		method_setImplementation(m, (IMP)hook_can_eval);
		cnt++;
	}
	if ((m = class_getInstanceMethod(cls, sel_registerName("canEvaluateCorePolicy:error:"))) != NULL) {
		orig_can_eval_core = (BOOL (*)(id, SEL, long, NSError *__autoreleasing *))method_getImplementation(m);
		method_setImplementation(m, (IMP)hook_can_eval_core);
		cnt++;
	}
	if ((m = class_getInstanceMethod(cls, sel_registerName("biometryType"))) != NULL) {
		orig_biometry_type = (long (*)(id, SEL))method_getImplementation(m);
		method_setImplementation(m, (IMP)hook_biometry_type);
		cnt++;
	}
	if ((m = class_getInstanceMethod(cls, sel_registerName("evaluatePolicy:localizedReason:reply:"))) != NULL) {
		orig_eval_reason = (void (*)(id, SEL, long, id, void (^)(BOOL, NSError *)))method_getImplementation(m);
		method_setImplementation(m, (IMP)hook_eval_reason);
		cnt++;
	}
	if ((m = class_getInstanceMethod(cls, sel_registerName("evaluatePolicy:options:reply:"))) != NULL) {
		orig_eval_opts = (void (*)(id, SEL, long, id, void (^)(NSDictionary *, NSError *)))method_getImplementation(m);
		method_setImplementation(m, (IMP)hook_eval_opts);
		cnt++;
	}
	if ((m = class_getInstanceMethod(cls, sel_registerName("evaluatePolicy:options:error:"))) != NULL) {
		orig_eval_opts_sync = (id (*)(id, SEL, long, id, NSError *__autoreleasing *))method_getImplementation(m);
		method_setImplementation(m, (IMP)hook_eval_opts_sync);
		cnt++;
	}
	if (cnt > 0) {
		__atomic_store_n(&g_bio_hooked, 1, __ATOMIC_RELEASE);
		rw_bio_log("redwood_bio[%s]: armed opt-in LAContext bridge (%d hooks, active_mode=%d)\n",
		    g_proc, cnt, (int)rw_read_active_mode());
	}
	pthread_mutex_unlock(&g_bio_hook_lock);
}

static void
rw_bio_image_added(const struct mach_header *mh, intptr_t slide)
{
	(void)mh;
	(void)slide;
	if (!__atomic_load_n(&g_bio_hooked, __ATOMIC_ACQUIRE)) {
		rw_bio_try_install_hooks();
	}
	if (g_is_preferences &&
	    (!__atomic_load_n(&g_settings_dto_hooked, __ATOMIC_ACQUIRE) ||
	     !__atomic_load_n(&g_settings_rm_hooked, __ATOMIC_ACQUIRE) ||
	     !__atomic_load_n(&g_settings_ui_hooked, __ATOMIC_ACQUIRE))) {
		rw_bio_try_install_settings_hooks();
	}
}

__attribute__((constructor))
static void
redwood_bio26_init(void)
{
	const char *pn = getprogname();
	if (pn != NULL && *pn != '\0') {
		strlcpy(g_proc, pn, sizeof(g_proc));
	}
	g_is_springboard = (strcmp(g_proc, "SpringBoard") == 0);
	if (g_is_springboard) {
		/* SpringBoard NEVER hooks LAContext and NEVER spawns polling threads (0 wakeups/sec in mode=off) */
		rw_bio_sb_watcher_init(&g_sb_watch);
		g_sb_bio_queue = dispatch_queue_create("com.redwood.bio.sb.afu", DISPATCH_QUEUE_SERIAL);
		if (g_sb_bio_queue != nil) {
			(void)notify_register_dispatch(RW_BIO_NOTIFY_CONFIG_CHANGED, &g_sb_tok_cfg, g_sb_bio_queue,
			    ^(int tok) {
				(void)tok;
				rw_sb_reconcile_on_queue();
			});
			enum rw_bio_mode_kind boot_m = rw_read_active_mode();
			bool boot_ls = rw_read_lockscreen_opt_in();
			if (boot_m != RW_MODE_OFF && boot_ls) {
				/* One-shot delayed arm after SpringBoard initial bring-up (no repeating timer) */
				dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 4LL * NSEC_PER_SEC), g_sb_bio_queue, ^{
					rw_sb_reconcile_on_queue();
				});
			}
			rw_bio_log("redwood_bio[SpringBoard]: armed zero-poll AFU config listener (active_mode=%d, ls_opt=%d, os_observers=%u, idle_poll_hz=0)\n",
			    (int)boot_m, boot_ls ? 1 : 0, g_sb_watch.os_observers_active);
		}
		return;
	}
	g_is_preferences = (strcmp(g_proc, "Preferences") == 0);
	g_is_ui_proc = (strcmp(g_proc, "AppStore") == 0 ||
	                strcmp(g_proc, "Passwords") == 0 ||
	                g_is_preferences);
	g_allowed_proc = (g_is_ui_proc ||
	                  strcmp(g_proc, "appstored") == 0 ||
	                  strcmp(g_proc, "amsaccountsd") == 0 ||
	                  strcmp(g_proc, "amsengagementd") == 0 ||
	                  strcmp(g_proc, "storekitd") == 0 ||
	                  strcmp(g_proc, "itunesstored") == 0);
	if (!g_allowed_proc) {
		return;
	}
	rw_bio_try_install_hooks();
	if (!__atomic_load_n(&g_bio_hooked, __ATOMIC_ACQUIRE)) {
		/*
		 * On iOS 26 dyld4, lazy dlopen() of a dyld_shared_cache framework runs add_image
		 * callbacks before libobjc registers its classes ("move loaded to delayed").
		 * Pre-opening LocalAuthentication (already resident in dyld_shared_cache) ensures
		 * LAContext is registered and hooked before main() in all 8 whitelisted processes.
		 */
		(void)dlopen("/System/Library/Frameworks/LocalAuthentication.framework/LocalAuthentication", RTLD_LAZY);
		rw_bio_try_install_hooks();
	}
	if (g_is_preferences) {
		/*
		 * Defer PasscodeAndBiometricsSettings / LocalAuthenticationEmbeddedUI dlopen
		 * to the first main-queue turn after UIApplicationMain starts so UIKit/SwiftUI
		 * initializers never run inside a pre-main dylib constructor.
		 */
		rw_bio_try_install_settings_hooks();
		dispatch_async(dispatch_get_main_queue(), ^{
			(void)dlopen("/System/Library/Frameworks/LocalAuthenticationEmbeddedUI.framework/LocalAuthenticationEmbeddedUI", RTLD_LAZY);
			(void)dlopen("/System/Library/PrivateFrameworks/PasscodeAndBiometricsSettings.framework/PasscodeAndBiometricsSettings", RTLD_LAZY);
			rw_bio_try_install_settings_hooks();
		});
	}
	_dyld_register_func_for_add_image(rw_bio_image_added);
}
