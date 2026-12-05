/*
 * inject_bio26.m -- NX789J opt-in local biometric confirmation bridge (LAContext).
 *
 * Strictly scoped to AppStore / Passwords / Preferences when the user explicitly opts in
 * via /private/var/hakios/bio/mode.txt (face | ufp | face+ufp) and enrolls a local template.
 *
 * Security invariants:
 *   - Default OFF (when mode.txt is absent or "off", 100% passthrough).
 *   - NEVER activates in Passbook, Apple Pay, SpringBoard lock-screen, or Keychain SEP daemons.
 *   - NEVER fabricates success: executes real on-device OV16A1Q 2D face verification
 *     (redwood_bio_ctl verify-face) and/or /dev/redwood-fp optical circle dwell confirmation.
 */
#import <Foundation/Foundation.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <poll.h>
#include <pthread.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "redwood_bio_face.h"

extern char **environ;

#define RW_BIO_CTL_SYS_PATH "/redwood/bin/redwood_bio_ctl"
#define RW_BIO_CTL_VAR_PATH "/private/var/hakios/bio/redwood_bio_ctl"
#define RW_LA_POLICY_BIOMETRICS 1L
#define RW_LA_POLICY_OWNER_AUTH 2L
#define RW_LA_BIOMETRY_TOUCHID  1L
#define RW_LA_BIOMETRY_FACEID   2L
#define RW_LA_ERR_AUTH_FAILED  -1L
#define RW_LA_ERR_LOCKOUT      -8L

static char g_proc[64] = "unknown";
static bool g_allowed_proc = false;
static pthread_mutex_t g_bio_hook_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile int g_bio_hooked = 0;

static const char *
rw_bio_ctl_path(void)
{
	if (access(RW_BIO_CTL_SYS_PATH, X_OK) == 0) {
		return RW_BIO_CTL_SYS_PATH;
	}
	if (access(RW_BIO_CTL_VAR_PATH, X_OK) == 0) {
		return RW_BIO_CTL_VAR_PATH;
	}
	return NULL;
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
	int fd = open(RW_BIO_TEMPLATE_PATH, O_RDONLY);
	if (fd < 0) return false;
	ssize_t n = read(fd, &st, sizeof(st));
	close(fd);
	if (n != (ssize_t)sizeof(st)) return false;
	return rw_bio_store_validate(&st) == RW_BIO_FACE_OK && st.pose_count > 0 && st.locked_out == 0;
}

static bool
rw_mode_ready(enum rw_bio_mode_kind m)
{
	if (m == RW_MODE_OFF) return false;
	if (m == RW_MODE_FACE) return rw_face_template_ready() && rw_bio_ctl_path() != NULL;
	if (m == RW_MODE_UFP) return access("/dev/redwood-fp", R_OK) == 0;
	if (m == RW_MODE_BOTH) return rw_face_template_ready() && rw_bio_ctl_path() != NULL;
	return false;
}

static int
rw_run_face_verify(void)
{
	const char *ctl = rw_bio_ctl_path();
	if (ctl == NULL) {
		return -1;
	}
	char *argv[] = { (char *)ctl, (char *)"verify-face", (char *)"5", NULL };
	pid_t pid = 0;
	int rc = posix_spawn(&pid, ctl, NULL, NULL, argv, environ);
	if (rc != 0 || pid <= 0) {
		return -1;
	}
	int status = 0;
	if (waitpid(pid, &status, 0) < 0) {
		return -1;
	}
	return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static int
rw_run_ufp_wait(int timeout_sec)
{
	int fd = open("/dev/redwood-fp", O_RDONLY | O_NONBLOCK);
	if (fd < 0) return -1;
	struct pollfd pfd = { .fd = fd, .events = POLLIN };
	int ok = -1;
	for (int t = 0; t < timeout_sec * 5; t++) {
		if (poll(&pfd, 1, 200) > 0) {
			uint8_t ev[64];
			ssize_t n = read(fd, ev, sizeof(ev));
			if (n == 64) {
				uint16_t etype = (uint16_t)(ev[6] | ((uint16_t)ev[7] << 8));
				if (etype == 2u) { /* RW_FP_EVT_FINGER_HOLD (>=80ms dwell inside optical circle) */
					ok = 0;
					break;
				}
			}
		}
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
rw_dispatch_local_auth(enum rw_bio_mode_kind m, void (^reply)(BOOL, NSError *))
{
	dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
		int ok = -1;
		if (m == RW_MODE_FACE) {
			ok = rw_run_face_verify();
		} else if (m == RW_MODE_UFP) {
			ok = rw_run_ufp_wait(5);
		} else if (m == RW_MODE_BOTH) {
			ok = rw_run_face_verify();
			if (ok != 0) ok = rw_run_ufp_wait(4);
		}
		rw_bio_log("redwood_bio[%s]: local confirm mode=%d result=%s\n",
		    g_proc, (int)m, ok == 0 ? "VERIFIED" : "DENIED");
		if (ok == 0) {
			reply(YES, nil);
		} else {
			NSError *err = [NSError errorWithDomain:@"com.apple.LocalAuthentication"
			                                   code:RW_LA_ERR_AUTH_FAILED
			                               userInfo:@{ NSLocalizedDescriptionKey: @"Local biometric confirmation failed" }];
			reply(NO, err);
		}
	});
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
	g_allowed_proc = (strcmp(g_proc, "AppStore") == 0 ||
	                  strcmp(g_proc, "Passwords") == 0 ||
	                  strcmp(g_proc, "Preferences") == 0);
	if (!g_allowed_proc) {
		return;
	}
	rw_bio_try_install_hooks();
	_dyld_register_func_for_add_image(rw_bio_image_added);
}
