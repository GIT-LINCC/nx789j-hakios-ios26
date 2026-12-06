/*
 * inject_bio26.m -- NX789J opt-in local biometric confirmation bridge (LAContext).
 *
 * Strictly scoped to AppStore / Passwords / Preferences when the user explicitly opts in
 * via /private/var/hakios/bio/mode.txt (face | ufp | face+ufp) and enrolls a local template.
 *
 * Security invariants:
 *   - Default OFF (when mode.txt is absent or "off", 100% passthrough).
 *   - NEVER activates in Passbook, Apple Pay, SpringBoard lock-screen, or Keychain SEP daemons.
 *   - NEVER fabricates success: executes real in-process OV16A1Q 2D face verification
 *     (/dev/redwood-camera sensor=2, direct ioctl with no subprocess launch) and/or /dev/redwood-fp
 *     optical circle dwell confirmation.
 */
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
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
static pthread_mutex_t g_bio_hook_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile int g_bio_hooked = 0;
static volatile uint64_t g_ui_gen_seq = 0;

/* Main-queue-only foreground overlay references (used exclusively in AppStore/Passwords/Preferences) */
static uint64_t g_ui_active_gen = 0;
static id g_ui_container = nil;
static id g_ui_outer_ring = nil;
static id g_ui_inner_ring = nil;
static id g_ui_pill = nil;
static id g_ui_label = nil;

typedef struct { double x; double y; } rw_cgpt_t;
typedef struct { double w; double h; } rw_cgsz_t;
typedef struct { rw_cgpt_t origin; rw_cgsz_t size; } rw_cgrect_t;

typedef id (*rw_alloc_fn_t)(id, SEL) __attribute__((ns_returns_retained));
typedef id (*rw_init_fn_t)(__attribute__((ns_consumed)) id, SEL) __attribute__((ns_returns_retained));
typedef id (*rw_init_frame_fn_t)(__attribute__((ns_consumed)) id, SEL, rw_cgrect_t) __attribute__((ns_returns_retained));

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
#define RW_FP_IOC_GET_CAPS_BIO _IOR('F', 1, struct rw_fp_caps_bio)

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
	int fd = open("/dev/console", O_WRONLY | O_APPEND);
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
rw_face_template_ready(void)
{
	struct rw_bio_face_store st;
	return rw_bio_load_store_file(&st) == RW_BIO_FACE_OK && st.pose_count > 0 && st.locked_out == 0;
}

static bool
rw_mode_ready(enum rw_bio_mode_kind m)
{
	if (m == RW_MODE_OFF) return false;
	if (m == RW_MODE_FACE) return rw_face_template_ready() && access(REDWOOD_CAMERA_DEVICE, R_OK | W_OK) == 0;
	if (m == RW_MODE_UFP) return access("/dev/redwood-fp", R_OK) == 0;
	if (m == RW_MODE_BOTH) {
		return (rw_face_template_ready() && access(REDWOOD_CAMERA_DEVICE, R_OK | W_OK) == 0) ||
		       access("/dev/redwood-fp", R_OK) == 0;
	}
	return false;
}

static int
rw_run_face_verify_inproc(float *score_out, uint32_t *locked_out)
{
	uint32_t strikes = 0;
	int rc = rw_bio_verify_face_inproc(score_out, &strikes, locked_out, false);
	return rc;
}

static int
rw_run_ufp_wait(int timeout_sec)
{
	int fd = open("/dev/redwood-fp", O_RDONLY | O_NONBLOCK);
	if (fd < 0) return -1;
	uint8_t ev[64];
	/* Security: drain any stale pre-existing ring events so an earlier touch never auto-approves */
	for (int d = 0; d < 128; d++) {
		if (read(fd, ev, sizeof(ev)) != (ssize_t)sizeof(ev)) break;
	}
	/* Note: /dev/redwood-fp uses eno_select; non-blocking read() also advances rw_fp_poll_tick() */
	int ok = -1;
	int steps = (timeout_sec > 0 ? timeout_sec : 1) * 25; /* 40 ms cadence */
	for (int t = 0; t < steps && ok != 0; t++) {
		for (int b = 0; b < 16; b++) {
			ssize_t n = read(fd, ev, sizeof(ev));
			if (n != (ssize_t)sizeof(ev)) break;
			uint32_t magic = (uint32_t)ev[0] | ((uint32_t)ev[1] << 8) |
			                 ((uint32_t)ev[2] << 16) | ((uint32_t)ev[3] << 24);
			uint16_t etype = (uint16_t)(ev[6] | ((uint16_t)ev[7] << 8));
			if (magic == 0x52574650u && etype == 2u) {
				/* RW_FP_EVT_FINGER_HOLD (>=80ms dwell inside optical circle) */
				ok = 0;
				break;
			}
		}
		if (ok == 0) break;
		usleep(40000);
	}
	close(fd);
	return ok;
}

static BOOL (*orig_can_eval)(id, SEL, long, NSError *__autoreleasing *);
static BOOL
hook_can_eval(id self, SEL _cmd, long policy, NSError *__autoreleasing *error)
{
	enum rw_bio_mode_kind m = rw_read_active_mode();
	if (g_allowed_proc && (policy == RW_LA_POLICY_BIOMETRICS || policy == RW_LA_POLICY_OWNER_AUTH) && rw_mode_ready(m)) {
		if (error != NULL) *error = nil;
		return YES;
	}
	return orig_can_eval(self, _cmd, policy, error);
}

static BOOL (*orig_can_eval_core)(id, SEL, long, NSError *__autoreleasing *);
static BOOL
hook_can_eval_core(id self, SEL _cmd, long policy, NSError *__autoreleasing *error)
{
	enum rw_bio_mode_kind m = rw_read_active_mode();
	if (g_allowed_proc && (policy == RW_LA_POLICY_BIOMETRICS || policy == RW_LA_POLICY_OWNER_AUTH) && rw_mode_ready(m)) {
		if (error != NULL) *error = nil;
		return YES;
	}
	return orig_can_eval_core(self, _cmd, policy, error);
}

static long (*orig_biometry_type)(id, SEL);
static long
hook_biometry_type(id self, SEL _cmd)
{
	enum rw_bio_mode_kind m = rw_read_active_mode();
	if (g_allowed_proc && rw_mode_ready(m)) {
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
rw_bio_set_layer_border(id view, struct rw_bio_rgba_d col_rgba, double width, double radius)
{
	if (view == nil) return;
	id layer = ((id (*)(id, SEL))objc_msgSend)(view, sel_registerName("layer"));
	if (layer == nil) return;
	((void (*)(id, SEL, double))objc_msgSend)(layer, sel_registerName("setCornerRadius:"), radius);
	((void (*)(id, SEL, double))objc_msgSend)(layer, sel_registerName("setBorderWidth:"), width);
	((void (*)(id, SEL, BOOL))objc_msgSend)(layer, sel_registerName("setMasksToBounds:"), YES);
	id uic = rw_bio_uicolor(col_rgba.r, col_rgba.g, col_rgba.b, col_rgba.a);
	if (uic != nil) {
		void *cg = ((void *(*)(id, SEL))objc_msgSend)(uic, sel_registerName("CGColor"));
		if (cg != NULL) {
			((void (*)(id, SEL, void *))objc_msgSend)(layer, sel_registerName("setBorderColor:"), cg);
		}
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
	if (g_ui_container != nil) {
		((void (*)(id, SEL))objc_msgSend)(g_ui_container, sel_registerName("removeFromSuperview"));
	}
	g_ui_container = nil;
	g_ui_outer_ring = nil;
	g_ui_inner_ring = nil;
	g_ui_pill = nil;
	g_ui_label = nil;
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

static uint64_t
rw_bio_ui_begin(enum rw_bio_mode_kind m)
{
	if (!g_is_ui_proc || [NSThread isMainThread]) {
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
			struct rw_bio_rgba_d acc = rw_bio_state_accent_rgba(RW_BIO_UI_WAITING);

			id ca = ((rw_alloc_fn_t)objc_msgSend)((id)viewCls, sel_registerName("alloc"));
			id cont = ca != nil ? ((rw_init_frame_fn_t)objc_msgSend)(ca, sel_registerName("initWithFrame:"), wbounds) : nil;
			if (cont == nil) return;
			((void (*)(id, SEL, long))objc_msgSend)(cont, sel_registerName("setTag:"), RW_BIO_UI_TAG);
			((void (*)(id, SEL, BOOL))objc_msgSend)(cont, sel_registerName("setUserInteractionEnabled:"), NO);
			((void (*)(id, SEL, id))objc_msgSend)(cont, sel_registerName("setBackgroundColor:"), rw_bio_uicolor(0.0, 0.0, 0.0, 0.0));

			id outer = nil;
			id inner = nil;
			if (lay.show_ring) {
				rw_cgrect_t orct = { { lay.outer_ring.x, lay.outer_ring.y }, { lay.outer_ring.w, lay.outer_ring.h } };
				id oa = ((rw_alloc_fn_t)objc_msgSend)((id)viewCls, sel_registerName("alloc"));
				outer = oa != nil ? ((rw_init_frame_fn_t)objc_msgSend)(oa, sel_registerName("initWithFrame:"), orct) : nil;
				if (outer != nil) {
					((void (*)(id, SEL, BOOL))objc_msgSend)(outer, sel_registerName("setUserInteractionEnabled:"), NO);
					((void (*)(id, SEL, id))objc_msgSend)(outer, sel_registerName("setBackgroundColor:"), rw_bio_uicolor(0.05, 0.09, 0.14, 0.56));
					rw_bio_set_layer_border(outer, acc, 3.0, lay.outer_corner_r);
					((void (*)(id, SEL, id))objc_msgSend)(cont, sel_registerName("addSubview:"), outer);
				}

				rw_cgrect_t irct = { { lay.inner_ring.x, lay.inner_ring.y }, { lay.inner_ring.w, lay.inner_ring.h } };
				id ia = ((rw_alloc_fn_t)objc_msgSend)((id)viewCls, sel_registerName("alloc"));
				inner = ia != nil ? ((rw_init_frame_fn_t)objc_msgSend)(ia, sel_registerName("initWithFrame:"), irct) : nil;
				if (inner != nil) {
					((void (*)(id, SEL, BOOL))objc_msgSend)(inner, sel_registerName("setUserInteractionEnabled:"), NO);
					((void (*)(id, SEL, id))objc_msgSend)(inner, sel_registerName("setBackgroundColor:"), rw_bio_uicolor(acc.r, acc.g, acc.b, 0.14));
					struct rw_bio_rgba_d inner_col = { acc.r, acc.g, acc.b, 0.72 };
					rw_bio_set_layer_border(inner, inner_col, 1.5, lay.inner_corner_r);
					((void (*)(id, SEL, id))objc_msgSend)(cont, sel_registerName("addSubview:"), inner);
				}
			}

			rw_cgrect_t prct = { { lay.pill.x, lay.pill.y }, { lay.pill.w, lay.pill.h } };
			id pa = ((rw_alloc_fn_t)objc_msgSend)((id)viewCls, sel_registerName("alloc"));
			id pill = pa != nil ? ((rw_init_frame_fn_t)objc_msgSend)(pa, sel_registerName("initWithFrame:"), prct) : nil;
			id lbl = nil;
			if (pill != nil) {
				((void (*)(id, SEL, BOOL))objc_msgSend)(pill, sel_registerName("setUserInteractionEnabled:"), NO);
				((void (*)(id, SEL, id))objc_msgSend)(pill, sel_registerName("setBackgroundColor:"), rw_bio_uicolor(0.06, 0.08, 0.12, 0.84));
				rw_bio_set_layer_border(pill, acc, 1.25, lay.pill_corner_r);

				rw_cgrect_t lrct = { { 8.0, 0.0 }, { lay.pill.w - 16.0, lay.pill.h } };
				id la = ((rw_alloc_fn_t)objc_msgSend)((id)lblCls, sel_registerName("alloc"));
				lbl = la != nil ? ((rw_init_frame_fn_t)objc_msgSend)(la, sel_registerName("initWithFrame:"), lrct) : nil;
				if (lbl != nil) {
					((void (*)(id, SEL, BOOL))objc_msgSend)(lbl, sel_registerName("setUserInteractionEnabled:"), NO);
					((void (*)(id, SEL, long))objc_msgSend)(lbl, sel_registerName("setTextAlignment:"), 1L);
					((void (*)(id, SEL, id))objc_msgSend)(lbl, sel_registerName("setTextColor:"), rw_bio_uicolor(0.95, 0.97, 1.0, 1.0));
					if (fontCls != Nil) {
						id fnt = ((id (*)(id, SEL, double, double))objc_msgSend)(
						    (id)fontCls, sel_registerName("systemFontOfSize:weight:"), 13.0, 0.23);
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

			((void (*)(id, SEL, id))objc_msgSend)(win, sel_registerName("addSubview:"), cont);
			g_ui_active_gen = gen;
			g_ui_container = cont;
			g_ui_outer_ring = outer;
			g_ui_inner_ring = inner;
			g_ui_pill = pill;
			g_ui_label = lbl;
		} @catch (NSException *ex) {
			(void)ex;
		}
	});
	return gen;
}

static void
rw_bio_ui_end(uint64_t gen, enum rw_bio_mode_kind m, bool ok)
{
	if (!g_is_ui_proc) {
		return;
	}
	dispatch_async(dispatch_get_main_queue(), ^{
		@try {
			rw_bio_fire_haptic_main(ok);
			if (gen == 0ULL || gen != g_ui_active_gen || g_ui_container == nil) {
				return;
			}
			enum rw_bio_ui_state st = ok ? RW_BIO_UI_VERIFIED : RW_BIO_UI_DENIED;
			struct rw_bio_rgba_d acc = rw_bio_state_accent_rgba(st);
			if (g_ui_outer_ring != nil) {
				id layer = ((id (*)(id, SEL))objc_msgSend)(g_ui_outer_ring, sel_registerName("layer"));
				double cr = layer != nil ? ((double (*)(id, SEL))objc_msgSend)(layer, sel_registerName("cornerRadius")) : 42.0;
				rw_bio_set_layer_border(g_ui_outer_ring, acc, 3.5, cr);
			}
			if (g_ui_inner_ring != nil) {
				id layer = ((id (*)(id, SEL))objc_msgSend)(g_ui_inner_ring, sel_registerName("layer"));
				double cr = layer != nil ? ((double (*)(id, SEL))objc_msgSend)(layer, sel_registerName("cornerRadius")) : 26.0;
				((void (*)(id, SEL, id))objc_msgSend)(g_ui_inner_ring, sel_registerName("setBackgroundColor:"),
				    rw_bio_uicolor(acc.r, acc.g, acc.b, 0.28));
				rw_bio_set_layer_border(g_ui_inner_ring, acc, 1.5, cr);
			}
			if (g_ui_pill != nil) {
				id layer = ((id (*)(id, SEL))objc_msgSend)(g_ui_pill, sel_registerName("layer"));
				double cr = layer != nil ? ((double (*)(id, SEL))objc_msgSend)(layer, sel_registerName("cornerRadius")) : 15.0;
				rw_bio_set_layer_border(g_ui_pill, acc, 1.5, cr);
			}
			if (g_ui_label != nil) {
				NSString *cap = [NSString stringWithUTF8String:rw_bio_state_caption_utf8((int)m, st)];
				((void (*)(id, SEL, id))objc_msgSend)(g_ui_label, sel_registerName("setText:"), cap);
				((void (*)(id, SEL, id))objc_msgSend)(g_ui_label, sel_registerName("setTextColor:"),
				    rw_bio_uicolor(acc.r, acc.g, acc.b, 1.0));
			}
			dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 340LL * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
				if (gen == g_ui_active_gen) {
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
		ok = rw_run_ufp_wait(5);
	} else if (m == RW_MODE_BOTH) {
		if (rw_face_template_ready()) {
			ok = (rw_run_face_verify_inproc(&score, &locked) == RW_BIO_FACE_OK) ? 0 : -1;
		}
		if (ok != 0) {
			ok = rw_run_ufp_wait(4);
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
	enum rw_bio_mode_kind m = rw_read_active_mode();
	if (g_allowed_proc &&
	    (policy == RW_LA_POLICY_BIOMETRICS || policy == RW_LA_POLICY_OWNER_AUTH) &&
	    rw_mode_ready(m)) {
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
	enum rw_bio_mode_kind m = rw_read_active_mode();
	if (g_allowed_proc && reply != nil &&
	    (policy == RW_LA_POLICY_BIOMETRICS || policy == RW_LA_POLICY_OWNER_AUTH) &&
	    rw_mode_ready(m)) {
		rw_dispatch_local_auth(m, reply);
		return;
	}
	orig_eval_reason(self, _cmd, policy, reason, reply);
}

static void (*orig_eval_opts)(id, SEL, long, id, void (^)(NSDictionary *, NSError *));
static void
hook_eval_opts(id self, SEL _cmd, long policy, id options, void (^reply)(NSDictionary *, NSError *))
{
	enum rw_bio_mode_kind m = rw_read_active_mode();
	if (g_allowed_proc && reply != nil &&
	    (policy == RW_LA_POLICY_BIOMETRICS || policy == RW_LA_POLICY_OWNER_AUTH) &&
	    rw_mode_ready(m)) {
		rw_dispatch_local_auth(m, ^(BOOL ok, NSError *err) {
			reply(ok ? @{} : nil, err);
		});
		return;
	}
	orig_eval_opts(self, _cmd, policy, options, reply);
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
}

__attribute__((constructor))
static void
redwood_bio26_init(void)
{
	const char *pn = getprogname();
	if (pn != NULL && *pn != '\0') {
		strlcpy(g_proc, pn, sizeof(g_proc));
	}
	g_is_ui_proc = (strcmp(g_proc, "AppStore") == 0 ||
	                strcmp(g_proc, "Passwords") == 0 ||
	                strcmp(g_proc, "Preferences") == 0);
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
	_dyld_register_func_for_add_image(rw_bio_image_added);
}
