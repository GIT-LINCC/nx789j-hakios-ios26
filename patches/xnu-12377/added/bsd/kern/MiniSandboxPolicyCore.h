/*
 * MiniSandboxPolicyCore.h
 *
 * Self-contained, pure-integer (FP_ARITH=0, 0 ___udivti3), lock-free atomic
 * policy & serial-log noise-convergence helpers shared between:
 *   1. XNU-12377 kernel MAC policy stand-in (bsd/kern/kern_minimac.c)
 *   2. Host dual-compiler ASan+UBSan+LSan+TSan suite (test_effaceable_sec_w6_host.py)
 *
 * Wave 6/7 real-silicon fixes (post v58-wave23e & v58-wave24-diag-usb23e COM6 audit):
 *   1. Eliminate 335-344 lines/boot of "mobileassetd: AppleImage4 [DEBUG]/[INFO]/[INIT]":
 *      - Root-cause Layer 1 (Wave 7, mpo_system_check_sysctlbyname):
 *        On live silicon v58-wave24-diag-usb23e, mpo_vnode_check_open stayed at
 *        img4_cons_deny=0 because com.apple.mobileassetd.plist has no UserName
 *        (runs as uid=0 root) and label-free MiniSandbox leaves its ucred equal to
 *        proc_ucred_unsafe(kernproc), causing XNU security/mac_vfs.c:1658
 *        (mac_cred_check_enforce) to short-circuit mac_vnode_check_open() before
 *        invoking any policy. By contrast, XNU security/mac_system.c:209
 *        (mac_system_check_sysctlbyname) has NO mac_cred_check_enforce() gate and
 *        runs unconditionally for both sysctlbyname("kern.bootargs") and
 *        sysctlnametomib()+sysctl(mib) (bsd/kern/kern_newsysctl.c:1623-1785).
 *        In stock 23G90 libimage4.dylib (bootarg_rd_check @ 0x2a443e7c0), the ONLY
 *        two boot-arg lookups are os_parse_boot_arg_int("restore") and
 *        os_parse_boot_arg_string("rd"), both strictly NULL-safe on EPERM
 *        (0x2a52f54bc -> strsep(&NULL) -> free(NULL) -> returns 0 / not found).
 *        Denying read queries of exact "kern.bootargs" ONLY for exact "mobileassetd"
 *        prevents RestoreOS ramdisk misdetection at the source so __darwin_runtime_log
 *        stays on stock os_log and emits 0 lines to /dev/console.
 *      - Defense-in-depth Layer 2 (Wave 6, mpo_vnode_check_open):
 *        Kept intact to deflect write opens of /dev/console (VCHR, rdev==0) by
 *        mobileassetd whenever cred != proc_ucred_unsafe(kernproc).
 *   2. Eliminate 43 lines/boot of routine "minisandbox:" noise while preserving 100%
 *      of errors, unknown syscall numbers, and first-time privilege refusals, and
 *      fixing pre-existing non-atomic counter/bitmap races under SMP concurrency.
 */

#ifndef _SECURITY_MINISANDBOXPOLICYCORE_H
#define _SECURITY_MINISANDBOXPOLICYCORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__clang__) || defined(__GNUC__)
#define RW_MSBX_INLINE static inline __attribute__((unused))
#else
#define RW_MSBX_INLINE static inline
#endif

/* Standard BSD FWRITE bit (sys/fcntl.h) */
#define RW_MSBX_FWRITE                  0x0002

/* DevFS /dev/console canonical rdev = makedev(0, 0) = 0 (bsd/dev/arm64/conf.c cdevsw[0]) */
#define RW_MSBX_CONSOLE_RDEV            0u

/* Sysctl name queried by stock 23G90 libimage4 bootarg_rd_check (os_parse_boot_arg_*) */
#define RW_MSBX_BOOTARGS_SYSCTL         "kern.bootargs"

/* Standard XNU CS_ADHOC bit (sys/codesign.h) */
#define RW_MSBX_CS_ADHOC                0x00000002u

/* Standard XNU CS_VALIDATION_CATEGORY_* values (osfmk/kern/cs_blobs.h) */
#define RW_MSBX_VALCAT_INVALID          0u
#define RW_MSBX_VALCAT_PLATFORM         1u
#define RW_MSBX_VALCAT_APP_STORE        4u

/* Standard XNU CS_MAX_TEAMID_LEN (bsd/sys/codesign.h) */
#define RW_MSBX_MAX_TEAMID_LEN          64u

/* Canonical third-party App Store / user app bundle container prefixes on iOS */
#define RW_MSBX_APP_BUNDLE_PREFIX_PRIV  "/private/var/containers/Bundle/Application/"
#define RW_MSBX_APP_BUNDLE_PREFIX       "/var/containers/Bundle/Application/"

/* Max error lines logged by minisandbox_sb_log (prevents serial flood on fault storms) */
#define RW_MSBX_SB_LOG_MAX              32u

/* Max distinct privilege refusals tracked in minisandbox_priv_grant */
#define RW_MSBX_PRIV_SEEN_MAX           32u

/*
 * Audited routine iOS 26.6.2 (23G90) Sandbox __mac_syscall numbers seen on every
 * normal cold boot (11 requests total in v58-wave23e COM6):
 *   1, 2 (CHECK), 4 (CONTAINER_PATH), 5 (EXT_ISSUE), 6 (EXT_CONSUME),
 *   7, 12, 15, 16, 22, 28
 * Routine first-seen prints for these known numbers are suppressed by default
 * (recorded atomically in seenMask for hw.nx789j_minimac_stats), while any
 * unknown new request number is STILL logged once on first sight.
 */
#define RW_MSBX_KNOWN_SYSCALL_MASK ( \
	(1ULL << 1)  | (1ULL << 2)  | (1ULL << 4)  | (1ULL << 5)  | \
	(1ULL << 6)  | (1ULL << 7)  | (1ULL << 12) | (1ULL << 15) | \
	(1ULL << 16) | (1ULL << 22) | (1ULL << 28))

struct RwMiniSandboxState {
	uint64_t seenSyscallMask;
	uint64_t sbIssueOk;
	uint64_t sbConsumeOk;
	uint64_t sbErrCount;
	uint64_t img4ConsoleDenied;
	uint64_t img4BootargsDenied;
	uint64_t appNoPlatformCount;
	uint64_t appValCatCount;
	uint64_t teamidSynthCount;
	uint64_t jbHideCount;
	uint32_t sbErrLogged;
	uint32_t sbVerboseLogged;
	uint32_t privSeenCount;
	int32_t  privSeen[RW_MSBX_PRIV_SEEN_MAX];
};

RW_MSBX_INLINE void
rw_msbx_state_init(struct RwMiniSandboxState *st)
{
	if (st == NULL) {
		return;
	}
	memset(st, 0, sizeof(*st));
}

/*
 * Exact match for processes whose RestoreOS-misdetected libimg4 /dev/console
 * write spam should be deflected with EPERM (so libimg4 caches stderr=/dev/null).
 * Only matches "mobileassetd" — never affects init, launchd, hotd, cam3ad,
 * SpringBoard, vktest, or any other daemon.
 */
RW_MSBX_INLINE bool
rw_msbx_is_img4_console_spam_proc(const char *p_comm, const char *p_name)
{
	if (p_comm != NULL && strcmp(p_comm, "mobileassetd") == 0) {
		return true;
	}
	if (p_name != NULL && strcmp(p_name, "mobileassetd") == 0) {
		return true;
	}
	return false;
}

/*
 * Hot-path check for mpo_vnode_check_open:
 *   - Caller already short-circuited (!isChr || (accMode & FWRITE) == 0).
 *   - Denies ONLY write opens of /dev/console (rdev == 0) by mobileassetd
 *     when verboseDebug == 0.
 *   - Lock-free, allocation-free, FP-free.
 */
RW_MSBX_INLINE bool
rw_msbx_should_deny_console_open(struct RwMiniSandboxState *st, bool isChr,
    uint32_t specRdev, int accMode, const char *p_comm, const char *p_name,
    uint32_t verboseDebug)
{
	if (verboseDebug != 0u) {
		return false;
	}
	if (!isChr || (accMode & RW_MSBX_FWRITE) == 0 || specRdev != RW_MSBX_CONSOLE_RDEV) {
		return false;
	}
	if (!rw_msbx_is_img4_console_spam_proc(p_comm, p_name)) {
		return false;
	}
	if (st != NULL) {
		(void)__atomic_add_fetch(&st->img4ConsoleDenied, 1ULL, __ATOMIC_RELAXED);
	}
	return true;
}

/*
 * Hot-path check for mpo_system_check_sysctlbyname (Wave 7 primary root-cause fix):
 *   - mac_system_check_sysctlbyname has NO mac_cred_check_enforce() gate, so it
 *     intercepts uid=0 mobileassetd even when cred == proc_ucred_unsafe(kernproc).
 *   - Ultra-fast reject on first char ('k'), write attempts, or verboseDebug != 0.
 *   - Denies ONLY read queries of exact "kern.bootargs" by exact "mobileassetd".
 *   - Lock-free, allocation-free, FP-free.
 */
RW_MSBX_INLINE bool
rw_msbx_should_deny_bootargs_sysctl(struct RwMiniSandboxState *st,
    const char *namestring, bool isWrite, const char *p_comm,
    const char *p_name, uint32_t verboseDebug)
{
	if (verboseDebug != 0u || isWrite || namestring == NULL) {
		return false;
	}
	if (namestring[0] != 'k' || strcmp(namestring, RW_MSBX_BOOTARGS_SYSCTL) != 0) {
		return false;
	}
	if (!rw_msbx_is_img4_console_spam_proc(p_comm, p_name)) {
		return false;
	}
	if (st != NULL) {
		(void)__atomic_add_fetch(&st->img4BootargsDenied, 1ULL, __ATOMIC_RELAXED);
	}
	return true;
}

/*
 * Decide whether minisandbox_extension_{issue,consume} should emit a console
 * printf line, while atomically accounting ok/error telemetry.
 *   - Routine success (error == 0): suppressed by default (32 -> 0 lines/boot),
 *     restored up to RW_MSBX_SB_LOG_MAX lines when verboseDebug != 0.
 *   - Any real failure (error != 0): ALWAYS logged up to RW_MSBX_SB_LOG_MAX.
 */
RW_MSBX_INLINE bool
rw_msbx_record_sb_op(struct RwMiniSandboxState *st, bool isIssue, int error,
    uint32_t verboseDebug)
{
	if (st == NULL) {
		return (error != 0 || verboseDebug != 0u);
	}
	if (error == 0) {
		if (isIssue) {
			(void)__atomic_add_fetch(&st->sbIssueOk, 1ULL, __ATOMIC_RELAXED);
		} else {
			(void)__atomic_add_fetch(&st->sbConsumeOk, 1ULL, __ATOMIC_RELAXED);
		}
		if (verboseDebug == 0u) {
			return false;
		}
		uint32_t prev = __atomic_fetch_add(&st->sbVerboseLogged, 1u, __ATOMIC_RELAXED);
		return prev < RW_MSBX_SB_LOG_MAX;
	}
	(void)__atomic_add_fetch(&st->sbErrCount, 1ULL, __ATOMIC_RELAXED);
	uint32_t prevErr = __atomic_fetch_add(&st->sbErrLogged, 1u, __ATOMIC_RELAXED);
	return prevErr < RW_MSBX_SB_LOG_MAX;
}

/*
 * Atomically record first sight of a Sandbox MAC syscall number in [0..63].
 * Returns true iff the caller should emit the one-time printf line:
 *   - Known routine iOS 26.6.2 requests (RW_MSBX_KNOWN_SYSCALL_MASK): silent
 *     unless verboseDebug != 0 (eliminates 11 routine lines/boot).
 *   - Any unknown request number: ALWAYS logs once on first sight.
 */
RW_MSBX_INLINE bool
rw_msbx_record_syscall_first_seen(struct RwMiniSandboxState *st, int call,
    uint32_t verboseDebug)
{
	if (st == NULL || call < 0 || call >= 64) {
		return false;
	}
	uint64_t bit = 1ULL << (unsigned int)call;
	uint64_t prev = __atomic_fetch_or(&st->seenSyscallMask, bit, __ATOMIC_RELAXED);
	if ((prev & bit) != 0ULL) {
		return false;
	}
	if (verboseDebug != 0u) {
		return true;
	}
	return (RW_MSBX_KNOWN_SYSCALL_MASK & bit) == 0ULL;
}

/*
 * Lock-free atomic first-time deduplication for refused privileges in
 * minisandbox_priv_grant. Preserves 100% of EPERM enforcement and first-time
 * refusal visibility while fixing SMP races on seen[] / seen_count.
 * Returns true iff this thread is the first to record `priv`.
 */
RW_MSBX_INLINE bool
rw_msbx_record_priv_refused(struct RwMiniSandboxState *st, int32_t priv)
{
	if (st == NULL || priv == 0) {
		return false;
	}
	uint32_t cnt = __atomic_load_n(&st->privSeenCount, __ATOMIC_ACQUIRE);
	if (cnt > RW_MSBX_PRIV_SEEN_MAX) {
		cnt = RW_MSBX_PRIV_SEEN_MAX;
	}
	for (uint32_t i = 0u; i < cnt; i++) {
		if (__atomic_load_n(&st->privSeen[i], __ATOMIC_ACQUIRE) == priv) {
			return false;
		}
	}
	/* Claim a fresh slot atomically (0 == unclaimed sentinel; XNU PRIV_* are > 0) */
	for (uint32_t i = 0u; i < RW_MSBX_PRIV_SEEN_MAX; i++) {
		int32_t expected = 0;
		int32_t cur = __atomic_load_n(&st->privSeen[i], __ATOMIC_ACQUIRE);
		if (cur == priv) {
			return false;
		}
		if (cur == 0 && __atomic_compare_exchange_n(&st->privSeen[i], &expected, priv,
		    false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
			/* Advance privSeenCount high-water mark monotonically */
			uint32_t want = i + 1u;
			uint32_t oldCnt = __atomic_load_n(&st->privSeenCount, __ATOMIC_RELAXED);
			while (oldCnt < want && !__atomic_compare_exchange_n(&st->privSeenCount,
			    &oldCnt, want, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
			}
			return true;
		}
		if (expected == priv) {
			return false;
		}
	}
	return false;
}

/*
 * Identify binaries/frameworks/extensions residing inside third-party user app
 * bundle containers (/private/var/containers/Bundle/Application/ or /var/...).
 * System binaries (/System, /usr, /Applications, /sbin, /bin, /redwood, /var/jb)
 * NEVER match this predicate and continue to receive CS_PLATFORM_BINARY.
 * Lock-free, allocation-free, FP-free.
 */
RW_MSBX_INLINE bool
rw_msbx_is_thirdparty_app_bundle_path(const char *path)
{
	if (path == NULL) {
		return false;
	}
	if (strncmp(path, RW_MSBX_APP_BUNDLE_PREFIX_PRIV,
	    sizeof(RW_MSBX_APP_BUNDLE_PREFIX_PRIV) - 1u) == 0) {
		return true;
	}
	if (strncmp(path, RW_MSBX_APP_BUNDLE_PREFIX,
	    sizeof(RW_MSBX_APP_BUNDLE_PREFIX) - 1u) == 0) {
		return true;
	}
	return false;
}

/*
 * Decide whether miniamfi_vnode_check_signature() should grant CS_PLATFORM_BINARY
 * for an ad-hoc signed binary:
 *   - Non-ad-hoc binaries: unchanged (returns false).
 *   - System binaries or NULL/unavailable paths: fail-safe to true (keeps
 *     CS_PLATFORM_BINARY intact so launchd & all stock daemons never regress).
 *   - Third-party app container paths when appNoPlatform != 0: returns false
 *     (withholds CS_PLATFORM_BINARY, matching real iOS semantics and allowing
 *     XNU ubc_subr.c to keep csb_platform_binary == 0 & parse TeamID).
 */
RW_MSBX_INLINE bool
rw_msbx_should_grant_platform_binary(struct RwMiniSandboxState *st,
    uint32_t cs_flags, const char *vnode_path, uint32_t appNoPlatform)
{
	if ((cs_flags & RW_MSBX_CS_ADHOC) == 0u) {
		return false;
	}
	if (appNoPlatform != 0u && rw_msbx_is_thirdparty_app_bundle_path(vnode_path)) {
		if (st != NULL) {
			(void)__atomic_add_fetch(&st->appNoPlatformCount, 1ULL, __ATOMIC_RELAXED);
		}
		return false;
	}
	return true;
}

/*
 * Choose XNU CS_VALIDATION_CATEGORY_* for a validated vnode signature:
 *   - Platform binary -> CS_VALIDATION_CATEGORY_PLATFORM (1)
 *   - Third-party app bundle (non-platform) -> CS_VALIDATION_CATEGORY_APP_STORE (4)
 *   - Otherwise -> CS_VALIDATION_CATEGORY_INVALID (0, leave unset)
 * Lock-free, allocation-free, FP-free.
 */
RW_MSBX_INLINE uint32_t
rw_msbx_choose_validation_category(struct RwMiniSandboxState *st,
    bool isPlatformBinary, const char *vnode_path)
{
	if (isPlatformBinary) {
		return RW_MSBX_VALCAT_PLATFORM;
	}
	if (rw_msbx_is_thirdparty_app_bundle_path(vnode_path)) {
		if (st != NULL) {
			(void)__atomic_add_fetch(&st->appValCatCount, 1ULL, __ATOMIC_RELAXED);
		}
		return RW_MSBX_VALCAT_APP_STORE;
	}
	return RW_MSBX_VALCAT_INVALID;
}

/*
 * Validate an Apple TeamIdentifier string (strict ASCII [A-Za-z0-9], 1..63 chars).
 */
RW_MSBX_INLINE bool
rw_msbx_is_valid_teamid(const char *s, size_t len)
{
	if (s == NULL || len == 0u || len >= RW_MSBX_MAX_TEAMID_LEN) {
		return false;
	}
	for (size_t i = 0u; i < len; i++) {
		unsigned char c = (unsigned char)s[i];
		bool ok = (c >= '0' && c <= '9') ||
		    (c >= 'A' && c <= 'Z') ||
		    (c >= 'a' && c <= 'z');
		if (!ok) {
			return false;
		}
	}
	return true;
}

/*
 * Extract TeamIdentifier from a third-party app's embedded XML entitlements when
 * its CodeDirectory carries teamOffset == 0 (e.g. ldid 2.1.5 re-sign):
 *   1. Prefer exact "com.apple.developer.team-identifier" (e.g. "88L2Q4487U").
 *   2. Fallback to strict 10-char [A-Z0-9] prefix before '.' in
 *      "application-identifier" (e.g. "532LCLCWL8.com.tencent.xin").
 * Lock-free, allocation-free, FP-free.
 */
RW_MSBX_INLINE bool
rw_msbx_extract_teamid_from_entitlements(struct RwMiniSandboxState *st,
    const char *team_ent, const char *app_id_ent, char *out_buf, size_t out_size)
{
	if (out_buf == NULL || out_size < 2u) {
		return false;
	}
	out_buf[0] = '\0';

	if (team_ent != NULL) {
		size_t tlen = strlen(team_ent);
		if (tlen < out_size && rw_msbx_is_valid_teamid(team_ent, tlen)) {
			memcpy(out_buf, team_ent, tlen);
			out_buf[tlen] = '\0';
			if (st != NULL) {
				(void)__atomic_add_fetch(&st->teamidSynthCount, 1ULL, __ATOMIC_RELAXED);
			}
			return true;
		}
	}

	if (app_id_ent != NULL) {
		const char *dot = strchr(app_id_ent, '.');
		if (dot != NULL && dot[1] != '\0') {
			size_t plen = (size_t)(dot - app_id_ent);
			if (plen == 10u && plen < out_size) {
				bool upper_alnum = true;
				for (size_t i = 0u; i < plen; i++) {
					unsigned char c = (unsigned char)app_id_ent[i];
					if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z'))) {
						upper_alnum = false;
						break;
					}
				}
				if (upper_alnum) {
					memcpy(out_buf, app_id_ent, plen);
					out_buf[plen] = '\0';
					if (st != NULL) {
						(void)__atomic_add_fetch(&st->teamidSynthCount, 1ULL, __ATOMIC_RELAXED);
					}
					return true;
				}
			}
		}
	}

	return false;
}

/*
 * Match rootless jailbreak prefix (/var/jb and /private/var/jb, exact or child),
 * collapsing redundant leading slashes. Never matches /var/hakios*, /var/containers,
 * /var/mobile, /redwood, /System, or /Applications.
 * Lock-free, allocation-free, FP-free.
 */
RW_MSBX_INLINE bool
rw_msbx_is_jb_hidden_path(const char *path)
{
	if (path == NULL || path[0] != '/') {
		return false;
	}
	while (path[0] == '/' && path[1] == '/') {
		path++;
	}
	if (path[1] == 'v' && strncmp(path, "/var/jb", 7u) == 0 &&
	    (path[7] == '\0' || path[7] == '/')) {
		return true;
	}
	if (path[1] == 'p' && strncmp(path, "/private/var/jb", 15u) == 0 &&
	    (path[15] == '\0' || path[15] == '/')) {
		return true;
	}
	return false;
}

/*
 * Hide /var/jb strictly from App Store third-party apps (CS_VALIDATION_CATEGORY_APP_STORE).
 * System daemons (PLATFORM), SSH/shell/jb tools (INVALID/PLATFORM), and boot-arg
 * hakios_hide_jb_apps=0 are completely unaffected.
 * Lock-free, allocation-free, FP-free.
 */
RW_MSBX_INLINE bool
rw_msbx_should_hide_jb_path(struct RwMiniSandboxState *st,
    uint32_t valcat, const char *path, uint32_t hideEnabled)
{
	if (hideEnabled == 0u || valcat != RW_MSBX_VALCAT_APP_STORE) {
		return false;
	}
	if (!rw_msbx_is_jb_hidden_path(path)) {
		return false;
	}
	if (st != NULL) {
		(void)__atomic_add_fetch(&st->jbHideCount, 1ULL, __ATOMIC_RELAXED);
	}
	return true;
}

#ifdef __cplusplus
}
#endif

#endif /* _SECURITY_MINISANDBOXPOLICYCORE_H */
