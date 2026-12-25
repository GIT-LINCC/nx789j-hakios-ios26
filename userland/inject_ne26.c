// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * inject_ne26.c -- NX789J iOS 26.6.2 (23G90) opt-in NetworkExtension VPN save compatibility dylib.
 *
 * Strictly scoped to /usr/libexec/nehelper via /redwood/etc/inject.conf:
 *   ; /redwood/lib/libredwood26_ne.dylib nehelper
 *
 * Root cause fixed:
 *   On NX789J without Apple SEP / device passcode (MKBGetDeviceLockState(NULL) == 3),
 *   coreauthd returns LAErrorInvalidContext (-10, pre-Stage2) or LAErrorUnknown (-1000,
 *   Stage 2 MiniAppleCredentialManager "ACM verification of DeviceOwnerAuthentication
 *   on ACMContext N failed: -7") instead of LAErrorPasscodeNotSet (-5) for
 *   -[LAContext canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:].
 *   Inside nehelper, +[NEUserNotification shouldPromptForLocalAuthentication] (0x1bd3402ac)
 *   checks strictly `err.code == -5` (`cmn x0, #0x5`). Because -10/-1000 != -5, it returns YES,
 *   deferring VPN save to Preferences (LocalAuthenticationTrigger) where
 *   +[NEUserNotification promptForLocalAuthenticationWithReason:...] fails immediately
 *   and Preferences bounces back to the caller app via SBSLaunchApplicationWithIdentifier,
 *   causing an endless "Allow -> Settings -> bounce back" loop without saving.
 *
 * Safety & reversibility invariants:
 *   - Default OFF: when /private/var/hakios/ne_vpn_compat is absent or contains "0"/"off",
 *     100% passthrough to Apple's unmodified +[NEUserNotification shouldPromptForLocalAuthentication].
 *   - Root-owned regular file gate (C1): flag files are opened with O_RDONLY | O_NOFOLLOW | O_NONBLOCK
 *     and validated via fstat() for S_ISREG, st_uid == 0, (st_mode & 0022) == 0, and size <= 256 B,
 *     preventing unprivileged/mobile spoofing, symlink escapes, or FIFO stalls.
 *   - Dynamic toggle: flag is checked at call time (only when user taps "Allow" on a VPN prompt);
 *     enabling (`printf '1\n' > /private/var/hakios/ne_vpn_compat && chmod 0644 ...`) or reverting
 *     (`rm -f ...`) takes effect immediately with no reboot or nehelper restart required.
 *   - Fail-closed: NEVER bypasses Apple's "Allow / Don't Allow" consent dialog; NEVER activates
 *     when a device passcode is set (MKBGetDeviceLockState != 3), when LAContext can evaluate,
 *     or when LAContext returns any error other than com.apple.LocalAuthentication codes
 *     -10 (LAErrorInvalidContext), -1000 (LAErrorUnknown), or -5 (LAErrorPasscodeNotSet).
 */
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define RW_NE_FLAG_PATH_PRIMARY  "/private/var/hakios/ne_vpn_compat"
#define RW_NE_FLAG_PATH_FALLBACK "/private/var/preferences/com.apple.networkextension.hakios_compat"
#define RW_NE_FLAG_MAX_BYTES     256
#define RW_LA_FRAMEWORK_PATH     "/System/Library/Frameworks/LocalAuthentication.framework/LocalAuthentication"
#define RW_LA_ERROR_DOMAIN       "com.apple.LocalAuthentication"
#define RW_LA_POLICY_OWNER_AUTH     2L
#define RW_LA_ERR_PASSCODE_NOT_SET  (-5L)
#define RW_LA_ERR_INVALID_CTX       (-10L)
#define RW_LA_ERR_UNKNOWN           (-1000L)
#define RW_MKB_LOCK_DISABLED        3
#define RW_NE_COMPAT_LOG_CAP_DEFAULT 2u
#define RW_NE_COMPAT_LOG_CAP_VERBOSE 8u

/* ---- Pure decision helpers (shared verbatim with host ASan+UBSan unit tests) ---- */

static inline bool
rw_ne_verbose_enabled(const char *env_val)
{
	if (env_val == NULL || env_val[0] == '\0') {
		return false;
	}
	return strcmp(env_val, "1") == 0 ||
	       strcmp(env_val, "on") == 0 ||
	       strcmp(env_val, "ON") == 0 ||
	       strcmp(env_val, "true") == 0 ||
	       strcmp(env_val, "TRUE") == 0 ||
	       strcmp(env_val, "yes") == 0 ||
	       strcmp(env_val, "YES") == 0;
}

static inline bool
rw_ne_should_log_compat(uint32_t prior_count, bool verbose)
{
	uint32_t cap = verbose ? RW_NE_COMPAT_LOG_CAP_VERBOSE : RW_NE_COMPAT_LOG_CAP_DEFAULT;
	return prior_count < cap;
}

static inline bool
rw_ne_image_wants_probe(bool in_register, bool hook_installed, bool has_dylib_id, const char *base_name)
{
	if (in_register || hook_installed || !has_dylib_id || base_name == NULL || base_name[0] == '\0') {
		return false;
	}
	return strcmp(base_name, "NetworkExtension") == 0;
}

static inline bool
rw_ne_is_target_process(const char *progname)
{
	return progname != NULL && strcmp(progname, "nehelper") == 0;
}

static inline bool
rw_ne_parse_flag_text(const char *buf, size_t len)
{
	size_t i = 0;
	char tok[16];
	size_t n = 0;

	if (buf == NULL || len == 0) {
		return false;
	}
	while (i < len && (buf[i] == ' ' || buf[i] == '\t' || buf[i] == '\r' || buf[i] == '\n')) {
		i++;
	}
	while (i < len &&
	       buf[i] != ' ' && buf[i] != '\t' && buf[i] != '\r' && buf[i] != '\n' && buf[i] != '\0') {
		if (n + 1 >= sizeof(tok)) {
			return false;
		}
		tok[n++] = buf[i++];
	}
	tok[n] = '\0';
	while (i < len && (buf[i] == ' ' || buf[i] == '\t' || buf[i] == '\r' || buf[i] == '\n')) {
		i++;
	}
	if (i != len) {
		return false;
	}
	return strcmp(tok, "1") == 0 ||
	       strcmp(tok, "on") == 0 ||
	       strcmp(tok, "ON") == 0 ||
	       strcmp(tok, "true") == 0 ||
	       strcmp(tok, "TRUE") == 0 ||
	       strcmp(tok, "yes") == 0 ||
	       strcmp(tok, "YES") == 0;
}

static inline bool
rw_ne_should_skip_local_auth_no_passcode(
    bool flag_enabled,
    bool orig_should_prompt,
    int mkb_lock_state,
    bool la_can_evaluate,
    const char *la_err_domain,
    long la_err_code)
{
	if (!flag_enabled || !orig_should_prompt) {
		return false;
	}
	if (mkb_lock_state != RW_MKB_LOCK_DISABLED) {
		return false;
	}
	if (la_can_evaluate) {
		return false;
	}
	if (la_err_domain == NULL || strcmp(la_err_domain, RW_LA_ERROR_DOMAIN) != 0) {
		return false;
	}
	return la_err_code == RW_LA_ERR_INVALID_CTX ||
	       la_err_code == RW_LA_ERR_UNKNOWN ||
	       la_err_code == RW_LA_ERR_PASSCODE_NOT_SET;
}

#ifndef _WIN32
static inline bool
rw_ne_validate_flag_stat(mode_t mode, uid_t uid, off_t size, uid_t expected_uid)
{
	if (!S_ISREG(mode)) {
		return false;
	}
	if (uid != expected_uid) {
		return false;
	}
	if ((mode & (mode_t)0022) != 0) {
		return false;
	}
	if (size <= 0 || size > (off_t)RW_NE_FLAG_MAX_BYTES) {
		return false;
	}
	return true;
}

static inline bool
rw_ne_read_flag_file_uid(const char *path, uid_t expected_uid)
{
	char buf[RW_NE_FLAG_MAX_BYTES + 2];
	struct stat st;
	int fd;
	size_t total = 0;

	if (path == NULL || path[0] == '\0') {
		return false;
	}
	do {
		fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	} while (fd < 0 && errno == EINTR);
	if (fd < 0) {
		return false;
	}
	if (fstat(fd, &st) != 0 ||
	    !rw_ne_validate_flag_stat(st.st_mode, st.st_uid, st.st_size, expected_uid)) {
		close(fd);
		return false;
	}
	while (total < (size_t)RW_NE_FLAG_MAX_BYTES + 1u) {
		ssize_t r = read(fd, buf + total, ((size_t)RW_NE_FLAG_MAX_BYTES + 1u) - total);
		if (r < 0) {
			if (errno == EINTR) {
				continue;
			}
			close(fd);
			return false;
		}
		if (r == 0) {
			break;
		}
		total += (size_t)r;
	}
	close(fd);
	if (total == 0 || total > (size_t)RW_NE_FLAG_MAX_BYTES) {
		return false;
	}
	buf[total] = '\0';
	return rw_ne_parse_flag_text(buf, total);
}
#endif /* !_WIN32 */

#if !defined(RW_NE_HOST_TEST) || defined(RW_NE_MOCK_OBJC_TEST)

#ifndef RW_NE_MOCK_OBJC_TEST
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <objc/message.h>
#include <objc/runtime.h>
#endif
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#ifndef RW_NE_MOCK_OBJC_TEST
extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *pool);
#endif

typedef BOOL (*rw_should_prompt_fn_t)(id, SEL);
typedef int (*rw_mkb_lock_state_fn_t)(CFDictionaryRef);

static IMP g_orig_should_prompt = NULL;
static volatile int g_hooked = 0;
static uint32_t g_log_count = 0u;
static int g_ne_verbose = 0;
#ifndef RW_NE_MOCK_OBJC_TEST
static pthread_mutex_t g_hook_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_ne_hook_installed = 0;
static int g_in_add_image_register = 0;
#endif
static pthread_mutex_t g_mkb_lock = PTHREAD_MUTEX_INITIALIZER;
static rw_mkb_lock_state_fn_t g_mkb_fn = NULL;
static volatile int g_mkb_resolved = 0;
static int g_mkb_fail_count = 0;
static pthread_mutex_t g_la_lock = PTHREAD_MUTEX_INITIALIZER;
static Class g_la_ctx_cls = Nil;
static volatile int g_la_resolved = 0;
static int g_la_fail_count = 0;
static _Thread_local int t_in_ne_hook = 0;

static void
rw_ne_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

static void
rw_ne_log(const char *fmt, ...)
{
	char line[320];
	va_list ap;
	int n;
	int fd;

	va_start(ap, fmt);
	n = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	if (n <= 0) {
		return;
	}
	if (n >= (int)sizeof(line)) {
		n = (int)sizeof(line) - 1;
	}
	do {
		fd = open("/dev/console", O_WRONLY | O_APPEND | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
	} while (fd < 0 && errno == EINTR);
	if (fd >= 0) {
		ssize_t wr;
		do {
			wr = write(fd, line, (size_t)n);
		} while (wr < 0 && errno == EINTR);
		(void)wr;
		close(fd);
	}
}

#ifndef RW_NE_MOCK_OBJC_TEST
static bool
rw_ne_compat_flag_enabled(void)
{
	return rw_ne_read_flag_file_uid(RW_NE_FLAG_PATH_PRIMARY, (uid_t)0) ||
	       rw_ne_read_flag_file_uid(RW_NE_FLAG_PATH_FALLBACK, (uid_t)0);
}
#endif

static int
rw_ne_query_mkb_lock_state(void)
{
	rw_mkb_lock_state_fn_t fn;

	if (!__atomic_load_n(&g_mkb_resolved, __ATOMIC_ACQUIRE)) {
		pthread_mutex_lock(&g_mkb_lock);
		if (!__atomic_load_n(&g_mkb_resolved, __ATOMIC_RELAXED)) {
			void *h = dlopen("/System/Library/PrivateFrameworks/MobileKeyBag.framework/MobileKeyBag",
			    RTLD_LAZY | RTLD_LOCAL);
			rw_mkb_lock_state_fn_t p = h != NULL ? (rw_mkb_lock_state_fn_t)dlsym(h, "MKBGetDeviceLockState") : NULL;
			if (p != NULL) {
				__atomic_store_n(&g_mkb_fn, p, __ATOMIC_RELEASE);
				__atomic_store_n(&g_mkb_resolved, 1, __ATOMIC_RELEASE);
			} else {
				/* Bounded retry cap prevents both permanent failure on transient dlopen error and dlopen storms. */
				g_mkb_fail_count++;
				if (g_mkb_fail_count >= 3) {
					__atomic_store_n(&g_mkb_resolved, 1, __ATOMIC_RELEASE);
				}
			}
		}
		pthread_mutex_unlock(&g_mkb_lock);
	}
	fn = __atomic_load_n(&g_mkb_fn, __ATOMIC_ACQUIRE);
	return fn != NULL ? fn(NULL) : -1;
}

static Class
rw_ne_resolve_la_context_class(void)
{
	if (!__atomic_load_n(&g_la_resolved, __ATOMIC_ACQUIRE)) {
		pthread_mutex_lock(&g_la_lock);
		if (!__atomic_load_n(&g_la_resolved, __ATOMIC_RELAXED)) {
			Class cls = objc_getClass("LAContext");
			if (cls == Nil) {
				(void)dlopen(RW_LA_FRAMEWORK_PATH, RTLD_LAZY | RTLD_GLOBAL);
				cls = objc_getClass("LAContext");
			}
			if (cls != Nil) {
				__atomic_store_n(&g_la_ctx_cls, cls, __ATOMIC_RELEASE);
				__atomic_store_n(&g_la_resolved, 1, __ATOMIC_RELEASE);
			} else {
				/* Bounded retry cap prevents dlopen storms if LocalAuthentication is unavailable. */
				g_la_fail_count++;
				if (g_la_fail_count >= 3) {
					__atomic_store_n(&g_la_resolved, 1, __ATOMIC_RELEASE);
				}
			}
		}
		pthread_mutex_unlock(&g_la_lock);
	}
	return __atomic_load_n(&g_la_ctx_cls, __ATOMIC_ACQUIRE);
}

static id
rw_ne_alloc_init_la_context(void)
{
	Class la_cls = rw_ne_resolve_la_context_class();
	if (la_cls == Nil) {
		return nil;
	}
	id raw = ((id (*)(id, SEL))objc_msgSend)((id)la_cls, sel_registerName("alloc"));
	if (raw == nil) {
		return nil;
	}
	return ((id (*)(id, SEL))objc_msgSend)(raw, sel_registerName("init"));
}

static bool
rw_ne_cfstr_to_cstr(id obj, char *out, size_t cap)
{
	if (out != NULL && cap > 0) {
		out[0] = '\0';
	}
	if (obj == nil || out == NULL || cap < 2) {
		return false;
	}
	if (CFGetTypeID((CFTypeRef)obj) != CFStringGetTypeID()) {
		return false;
	}
	if (!CFStringGetCString((CFStringRef)obj, out, (CFIndex)cap, kCFStringEncodingUTF8)) {
		out[0] = '\0';
		return false;
	}
	return true;
}

static BOOL
hook_should_prompt_local_auth(id self, SEL _cmd)
{
	IMP orig_imp = __atomic_load_n(&g_orig_should_prompt, __ATOMIC_ACQUIRE);

	if (t_in_ne_hook > 0) {
		return orig_imp != NULL ? ((rw_should_prompt_fn_t)orig_imp)(self, _cmd) : YES;
	}
	t_in_ne_hook++;
	BOOL orig = orig_imp != NULL ? ((rw_should_prompt_fn_t)orig_imp)(self, _cmd) : YES;
	if (!orig) {
		t_in_ne_hook--;
		return NO;
	}
	if (!rw_ne_compat_flag_enabled()) {
		t_in_ne_hook--;
		return YES;
	}

	int lock_state = rw_ne_query_mkb_lock_state();
	if (lock_state != RW_MKB_LOCK_DISABLED) {
		t_in_ne_hook--;
		return YES;
	}

	void *pool = objc_autoreleasePoolPush();
	BOOL skip = NO;
	id ctx = rw_ne_alloc_init_la_context();
	if (ctx != nil) {
		id err = nil;
		BOOL can = ((BOOL (*)(id, SEL, long, id *))objc_msgSend)(
		    ctx, sel_registerName("canEvaluatePolicy:error:"), RW_LA_POLICY_OWNER_AUTH, &err);
		char dom_buf[64];
		long code = 0;
		dom_buf[0] = '\0';
		if (!can && err != nil) {
			id dom = ((id (*)(id, SEL))objc_msgSend)(err, sel_registerName("domain"));
			(void)rw_ne_cfstr_to_cstr(dom, dom_buf, sizeof(dom_buf));
			code = ((long (*)(id, SEL))objc_msgSend)(err, sel_registerName("code"));
		}
		/* Explicitly invalidate transient coreauthd XPC session and balance +1 alloc/init ownership (C2). */
		((void (*)(id, SEL))objc_msgSend)(ctx, sel_registerName("invalidate"));
		((void (*)(id, SEL))objc_msgSend)(ctx, sel_registerName("release"));
		ctx = nil;
		if (rw_ne_should_skip_local_auth_no_passcode(
		        true, true, lock_state, can ? true : false, dom_buf[0] ? dom_buf : NULL, code)) {
			skip = YES;
			bool verbose = __atomic_load_n(&g_ne_verbose, __ATOMIC_RELAXED) != 0;
			uint32_t prior = __atomic_load_n(&g_log_count, __ATOMIC_RELAXED);
			if (rw_ne_should_log_compat(prior, verbose)) {
				uint32_t seq = __atomic_fetch_add(&g_log_count, 1u, __ATOMIC_RELAXED);
				if (rw_ne_should_log_compat(seq, verbose)) {
					rw_ne_log("redwood_ne[nehelper]: no-passcode compat (MKB=%d, LA=%s/%ld) -> shouldPromptForLocalAuthentication=NO\n",
					    lock_state, dom_buf, code);
				}
			}
		}
	}
	objc_autoreleasePoolPop(pool);
	t_in_ne_hook--;
	return skip ? NO : YES;
}

static bool
rw_ne_hook_class_method(const char *cls_name, const char *sel_name, IMP replacement, IMP *orig_out)
{
	Class cls;
	SEL sel;
	Method m;
	Class meta;
	Class super_meta;
	IMP cur_imp;

	if (cls_name == NULL || sel_name == NULL || replacement == NULL) {
		return false;
	}
	cls = objc_getClass(cls_name);
	sel = sel_registerName(sel_name);
	if (cls == Nil) {
		return false;
	}
	m = class_getClassMethod(cls, sel);
	if (m == NULL) {
		return false;
	}
	cur_imp = method_getImplementation(m);
	if (cur_imp == replacement) {
		return true;
	}
	meta = object_getClass((id)cls);
	if (meta == Nil) {
		return false;
	}
	super_meta = class_getSuperclass(meta);
	if (super_meta != Nil && class_getInstanceMethod(super_meta, sel) == m) {
		if (orig_out != NULL) {
			__atomic_store_n(orig_out, cur_imp, __ATOMIC_RELEASE);
		}
		return class_addMethod(meta, sel, replacement, method_getTypeEncoding(m)) != NO;
	}
	if (orig_out != NULL) {
		__atomic_store_n(orig_out, cur_imp, __ATOMIC_RELEASE);
	}
	method_setImplementation(m, replacement);
	return true;
}

#ifndef RW_NE_MOCK_OBJC_TEST
static const char *
rw_ne_image_dylib_base(const struct mach_header *mh)
{
	if (mh == NULL || mh->magic != MH_MAGIC_64) {
		return NULL;
	}
	const struct mach_header_64 *mh64 = (const struct mach_header_64 *)mh;
	if (mh64->ncmds == 0u || mh64->ncmds > 4096u || mh64->sizeofcmds > (4u * 1024u * 1024u)) {
		return NULL;
	}
	const uint8_t *cmd_base = (const uint8_t *)(mh64 + 1);
	const uint8_t *cmd_end = cmd_base + mh64->sizeofcmds;
	const uint8_t *cur = cmd_base;
	for (uint32_t i = 0u; i < mh64->ncmds; i++) {
		if ((size_t)(cmd_end - cur) < sizeof(struct load_command)) {
			return NULL;
		}
		const struct load_command *lc = (const struct load_command *)cur;
		if (lc->cmdsize < sizeof(struct load_command) ||
		    (size_t)(cmd_end - cur) < (size_t)lc->cmdsize) {
			return NULL;
		}
		if (lc->cmd == LC_ID_DYLIB && lc->cmdsize >= sizeof(struct dylib_command)) {
			const struct dylib_command *dc = (const struct dylib_command *)cur;
			uint32_t off = dc->dylib.name.offset;
			if (off >= sizeof(struct dylib_command) && off < lc->cmdsize) {
				const char *name = (const char *)(cur + off);
				size_t max_len = (size_t)(lc->cmdsize - off);
				if (memchr(name, '\0', max_len) != NULL) {
					const char *slash = strrchr(name, '/');
					return (slash != NULL && slash[1] != '\0') ? (slash + 1) : name;
				}
			}
			return NULL;
		}
		cur += lc->cmdsize;
	}
	return NULL;
}

static bool
rw_ne_try_arm_hook(bool deferred)
{
	bool armed = false;

	pthread_mutex_lock(&g_hook_lock);
	if (__atomic_load_n(&g_ne_hook_installed, __ATOMIC_RELAXED) != 0) {
		pthread_mutex_unlock(&g_hook_lock);
		return true;
	}
	if (rw_ne_hook_class_method(
	        "NEUserNotification",
	        "shouldPromptForLocalAuthentication",
	        (IMP)hook_should_prompt_local_auth,
	        &g_orig_should_prompt)) {
		__atomic_store_n(&g_ne_hook_installed, 1, __ATOMIC_RELEASE);
		armed = true;
	}
	pthread_mutex_unlock(&g_hook_lock);
	if (armed) {
		rw_ne_log("redwood_ne[nehelper]: armed opt-in NEUserNotification hook (flag=%d%s)\n",
		    rw_ne_compat_flag_enabled() ? 1 : 0,
		    deferred ? ", deferred=1" : "");
	}
	return armed;
}

static void
rw_ne_image_added(const struct mach_header *mh, intptr_t vmaddr_slide)
{
	(void)vmaddr_slide;
	bool in_reg = __atomic_load_n(&g_in_add_image_register, __ATOMIC_ACQUIRE) != 0;
	bool installed = __atomic_load_n(&g_ne_hook_installed, __ATOMIC_ACQUIRE) != 0;
	if (in_reg || installed) {
		return;
	}
	const char *base = rw_ne_image_dylib_base(mh);
	if (!rw_ne_image_wants_probe(false, false, base != NULL, base)) {
		return;
	}
	(void)rw_ne_try_arm_hook(true);
}

__attribute__((constructor))
static void
redwood_ne26_init(void)
{
	const char *pn = getprogname();

	if (!rw_ne_is_target_process(pn)) {
		return;
	}
	if (!__sync_bool_compare_and_swap(&g_hooked, 0, 1)) {
		return;
	}
	__atomic_store_n(&g_ne_verbose,
	    rw_ne_verbose_enabled(getenv("RW_NE_VERBOSE")) ? 1 : 0, __ATOMIC_RELEASE);
	if (rw_ne_try_arm_hook(false)) {
		return;
	}
	/*
	 * NetworkExtension not yet loaded at constructor time: register a lazy add_image
	 * observer while suppressing dyld's synchronous 400-600x already-loaded replay storm.
	 */
	__atomic_store_n(&g_in_add_image_register, 1, __ATOMIC_RELEASE);
	_dyld_register_func_for_add_image(rw_ne_image_added);
	__atomic_store_n(&g_in_add_image_register, 0, __ATOMIC_RELEASE);
	if (!rw_ne_try_arm_hook(true)) {
		rw_ne_log("redwood_ne[nehelper]: NEUserNotification deferred pending NetworkExtension load\n");
	}
}

#endif /* !RW_NE_MOCK_OBJC_TEST */
#endif /* !RW_NE_HOST_TEST || RW_NE_MOCK_OBJC_TEST */
