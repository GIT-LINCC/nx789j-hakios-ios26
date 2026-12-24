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

/* Standard BSD FWRITE bit (sys/fcntl.h) & VWRITE bit (sys/vnode.h) */
#define RW_MSBX_FWRITE                  0x0002
#define RW_MSBX_VWRITE                  0x0080

/* Standard BSD address families (sys/socket.h) */
#define RW_MSBX_AF_INET                 2u
#define RW_MSBX_AF_INET6                30u

/* DevFS /dev/console canonical rdev = makedev(0, 0) = 0 (bsd/dev/arm64/conf.c cdevsw[0]) */
#define RW_MSBX_CONSOLE_RDEV            0u

/* Sysctl names queried by libimage4 or jailbreak/environment detectors */
#define RW_MSBX_BOOTARGS_SYSCTL         "kern.bootargs"
#define RW_MSBX_EXEC_INJECT_SYSCTL      "kern.exec_inject"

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
	uint64_t jbForkDenyCount;
	uint64_t jbWriteDenyCount;
	uint64_t jbPortDenyCount;
	uint64_t jbSysctlDenyCount;
	uint64_t jbReaddirDenyCount;
	uint64_t jbMountHideCount;
	uint64_t jbProcInfoDenyCount;
	uint64_t jbAmfiParityCount;
	uint64_t jbIokitDenyCount;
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
 * Internal helper: strip leading redundant slashes and check exact or subtree
 * match (`path == prefix` or `path` starts with `prefix + "/"`).
 */
RW_MSBX_INLINE const char *
rw_msbx_skip_extra_slashes(const char *path)
{
	while (path[0] == '/' && path[1] == '/') {
		path++;
	}
	return path;
}

RW_MSBX_INLINE bool
rw_msbx_path_eq_or_under(const char *path, const char *prefix, size_t plen)
{
	if (strncmp(path, prefix, plen) != 0) {
		return false;
	}
	return path[plen] == '\0' || path[plen] == '/';
}

/*
 * Check if `path` is a direct single-component child of `dir` (e.g.
 * dir="/private/var" matches "/private/var/jb_test.txt" but NEVER matches
 * "/private/var/mobile/Containers/..." or "/private/var/folders/...").
 */
RW_MSBX_INLINE bool
rw_msbx_path_is_direct_child(const char *path, const char *dir, size_t dlen)
{
	if (strncmp(path, dir, dlen) != 0 || path[dlen] != '/') {
		return false;
	}
	const char *rest = path + dlen + 1u;
	while (*rest == '/') {
		rest++;
	}
	if (*rest == '\0') {
		return false;
	}
	const char *slash = strchr(rest, '/');
	if (slash == NULL) {
		return true;
	}
	while (*slash == '/') {
		slash++;
	}
	return *slash == '\0';
}

/*
 * Wave 57f: Match jailbreak / package-manager / sideload / non-stock diagnostic
 * bundle IDs & artifacts under /(private/)var/mobile/Library/{HTTPStorages,
 * Caches,Preferences,Saved Application State,SplashBoard/Snapshots,
 * Application Support,Cookies,WebKit}/.
 *
 * CRITICAL PRESERVATION:
 *   - NEVER matches GPU shader caches (RedwoodMetal, com.redwood.turnip-cache,
 *     org.unixnu.metal) or any com.apple.* / App Store app prefs/caches.
 */
RW_MSBX_INLINE bool
rw_msbx_is_jb_leaf_name(const char *leaf)
{
	if (leaf == NULL || leaf[0] == '\0') {
		return false;
	}
	if (rw_msbx_path_eq_or_under(leaf, "RedwoodMetal", 12u) ||
	    rw_msbx_path_eq_or_under(leaf, "com.redwood.turnip-cache", 24u) ||
	    rw_msbx_path_eq_or_under(leaf, "org.unixnu.metal", 16u)) {
		return false;
	}
	return strncmp(leaf, "org.coolstar.", 13u) == 0 ||
	    strncmp(leaf, "com.opa334.", 11u) == 0 ||
	    strncmp(leaf, "com.saurik.", 11u) == 0 ||
	    strncmp(leaf, "xyz.willy.", 10u) == 0 ||
	    strncmp(leaf, "com.tigisoftware.", 17u) == 0 ||
	    strncmp(leaf, "ws.hbang.", 9u) == 0 ||
	    strncmp(leaf, "com.ellekit.", 12u) == 0 ||
	    strncmp(leaf, "org.ellekit.", 12u) == 0 ||
	    strncmp(leaf, "com.ex.substitute", 17u) == 0 ||
	    strncmp(leaf, "com.roothide.", 13u) == 0 ||
	    strncmp(leaf, "com.palera1n.", 13u) == 0 ||
	    strncmp(leaf, "science.xnu.undecimus", 21u) == 0 ||
	    strncmp(leaf, "com.electrateam.", 16u) == 0 ||
	    strncmp(leaf, "org.taurine.", 12u) == 0 ||
	    strncmp(leaf, "com.rileytestut.", 16u) == 0 ||
	    strncmp(leaf, "com.SideStore.", 14u) == 0 ||
	    strncmp(leaf, "com.redwood.", 12u) == 0 ||
	    strncmp(leaf, "redwood-", 8u) == 0 ||
	    strncmp(leaf, "Sileo", 5u) == 0 ||
	    strncmp(leaf, "Cydia", 5u) == 0 ||
	    strncmp(leaf, "Zebra", 5u) == 0 ||
	    strncmp(leaf, "Filza", 5u) == 0 ||
	    strncmp(leaf, "Dopamine", 8u) == 0 ||
	    strncmp(leaf, "TrollStore", 10u) == 0 ||
	    strncmp(leaf, "RootHide", 8u) == 0 ||
	    strncmp(leaf, "Serotonin", 9u) == 0 ||
	    strncmp(leaf, "probe_sec", 9u) == 0 ||
	    strncmp(leaf, "v43_appleid_", 12u) == 0 ||
	    strncmp(leaf, "v50_ak_", 7u) == 0;
}

RW_MSBX_INLINE bool
rw_msbx_is_jb_mobile_library_path(const char *path)
{
	const char *sub = NULL;
	if (strncmp(path, "/private/var/mobile/Library/", 28u) == 0) {
		sub = path + 28u;
	} else if (strncmp(path, "/var/mobile/Library/", 20u) == 0) {
		sub = path + 20u;
	} else {
		return false;
	}
	while (*sub == '/') {
		sub++;
	}
	const char *leaf = NULL;
	if (strncmp(sub, "HTTPStorages/", 13u) == 0) {
		leaf = sub + 13u;
	} else if (strncmp(sub, "Caches/", 7u) == 0) {
		leaf = sub + 7u;
	} else if (strncmp(sub, "Preferences/", 12u) == 0) {
		leaf = sub + 12u;
	} else if (strncmp(sub, "Saved Application State/", 24u) == 0) {
		leaf = sub + 24u;
	} else if (strncmp(sub, "SplashBoard/Snapshots/", 22u) == 0) {
		leaf = sub + 22u;
	} else if (strncmp(sub, "Application Support/", 20u) == 0) {
		leaf = sub + 20u;
	} else if (strncmp(sub, "Cookies/", 8u) == 0) {
		leaf = sub + 8u;
	} else if (strncmp(sub, "WebKit/", 7u) == 0) {
		leaf = sub + 7u;
	} else {
		return false;
	}
	while (*leaf == '/') {
		leaf++;
	}
	return rw_msbx_is_jb_leaf_name(leaf);
}

/*
 * Match jailbreak, bootstrap, and non-stock management paths that do not exist
 * on stock unjailbroken iOS and must return ENOENT to App Store third-party apps.
 *
 * CRITICAL RUNTIME PRESERVATION:
 *   - NEVER matches /redwood/lib/... (RedwoodMetal.bundle, libvulkan_freedreno,
 *     libredwood-vt, RedwoodAudio.driver), /redwood/videodecoders/...,
 *     /redwood/videoencoders/..., /redwood/hal/..., /redwood/vision/...,
 *     /redwood/metallib-cache/..., /redwood/share/..., /redwood/fw/..., or
 *     /private/var/hakios_fonts/... (CJK font redirect).
 *   - NEVER matches /var/containers/..., /var/mobile/..., /System/..., /usr/lib/...
 * Lock-free, allocation-free, FP-free.
 */
RW_MSBX_INLINE bool
rw_msbx_is_jb_hidden_path(const char *path)
{
	if (path == NULL || path[0] != '/') {
		return false;
	}
	path = rw_msbx_skip_extra_slashes(path);
	char c1 = path[1];
	switch (c1) {
	case 'v':
		return rw_msbx_is_jb_mobile_library_path(path) ||
		    rw_msbx_path_eq_or_under(path, "/var/jb", 7u) ||
		    rw_msbx_path_eq_or_under(path, "/var/root", 9u) ||
		    rw_msbx_path_eq_or_under(path, "/var/hakios", 11u) ||
		    rw_msbx_path_eq_or_under(path, "/var/hakios_sapd", 16u) ||
		    rw_msbx_path_eq_or_under(path, "/var/hakios_clash", 17u) ||
		    rw_msbx_path_eq_or_under(path, "/var/hakios-effaceable", 22u) ||
		    rw_msbx_path_eq_or_under(path, "/var/hakios-keybag", 18u) ||
		    rw_msbx_path_eq_or_under(path, "/var/redwood-hot", 16u) ||
		    rw_msbx_path_eq_or_under(path, "/var/redwood-lib-orig", 21u) ||
		    rw_msbx_path_eq_or_under(path, "/var/redwood-rtc.offset", 23u) ||
		    rw_msbx_path_eq_or_under(path, "/var/.redwood_hfs_migrated", 26u) ||
		    rw_msbx_path_eq_or_under(path, "/var/anisetted.log", 18u) ||
		    rw_msbx_path_eq_or_under(path, "/var/sapd.log", 13u) ||
		    rw_msbx_path_eq_or_under(path, "/var/log/redwood_fpdec.log", 26u) ||
		    rw_msbx_path_eq_or_under(path, "/var/mobile/t113_persist_sentinel.txt", 37u) ||
		    rw_msbx_path_eq_or_under(path, "/var/mobile/t118_hfs_sentinel.txt", 33u) ||
		    rw_msbx_path_eq_or_under(path, "/var/mobile/tmp_fpdiag", 22u);
	case 'p':
		return rw_msbx_is_jb_mobile_library_path(path) ||
		    rw_msbx_path_eq_or_under(path, "/private/var/jb", 15u) ||
		    rw_msbx_path_eq_or_under(path, "/private/var/root", 17u) ||
		    rw_msbx_path_eq_or_under(path, "/private/etc/inject.conf", 24u) ||
		    rw_msbx_path_eq_or_under(path, "/private/etc/master.passwd", 26u) ||
		    rw_msbx_path_eq_or_under(path, "/private/var/hakios", 19u) ||
		    rw_msbx_path_eq_or_under(path, "/private/var/hakios_sapd", 24u) ||
		    rw_msbx_path_eq_or_under(path, "/private/var/hakios_clash", 25u) ||
		    rw_msbx_path_eq_or_under(path, "/private/var/hakios-effaceable", 30u) ||
		    rw_msbx_path_eq_or_under(path, "/private/var/hakios-keybag", 26u) ||
		    rw_msbx_path_eq_or_under(path, "/private/var/redwood-hot", 24u) ||
		    rw_msbx_path_eq_or_under(path, "/private/var/redwood-lib-orig", 29u) ||
		    rw_msbx_path_eq_or_under(path, "/private/var/redwood-rtc.offset", 31u) ||
		    rw_msbx_path_eq_or_under(path, "/private/var/.redwood_hfs_migrated", 34u) ||
		    rw_msbx_path_eq_or_under(path, "/private/var/anisetted.log", 26u) ||
		    rw_msbx_path_eq_or_under(path, "/private/var/sapd.log", 21u) ||
		    rw_msbx_path_eq_or_under(path, "/private/var/log/redwood_fpdec.log", 34u) ||
		    rw_msbx_path_eq_or_under(path, "/private/var/mobile/t113_persist_sentinel.txt", 45u) ||
		    rw_msbx_path_eq_or_under(path, "/private/var/mobile/t118_hfs_sentinel.txt", 41u) ||
		    rw_msbx_path_eq_or_under(path, "/private/var/mobile/tmp_fpdiag", 30u);
	case 'j':
		return rw_msbx_path_eq_or_under(path, "/jb", 3u);
	case 'A':
		return rw_msbx_path_eq_or_under(path, "/Applications/Sileo.app", 23u) ||
		    rw_msbx_path_eq_or_under(path, "/Applications/RedwoodTriangle.app", 33u) ||
		    rw_msbx_path_eq_or_under(path, "/Applications/Cydia.app", 23u) ||
		    rw_msbx_path_eq_or_under(path, "/Applications/Zebra.app", 23u) ||
		    rw_msbx_path_eq_or_under(path, "/Applications/Filza.app", 23u) ||
		    rw_msbx_path_eq_or_under(path, "/Applications/NewTerm.app", 25u);
	case 'L':
		return rw_msbx_path_eq_or_under(path, "/Library/LaunchDaemons", 22u);
	case 'S':
		return strncmp(path, "/System/Library/LaunchDaemons/com.redwood.", 42u) == 0;
	case 'b':
		return rw_msbx_path_eq_or_under(path, "/bin/chmod", 10u) ||
		    rw_msbx_path_eq_or_under(path, "/bin/cp", 7u) ||
		    rw_msbx_path_eq_or_under(path, "/bin/mv", 7u) ||
		    rw_msbx_path_eq_or_under(path, "/bin/rm", 7u) ||
		    rw_msbx_path_eq_or_under(path, "/bin/mkdir", 10u) ||
		    rw_msbx_path_eq_or_under(path, "/bin/ps", 7u) ||
		    rw_msbx_path_eq_or_under(path, "/bin/df", 7u) ||
		    rw_msbx_path_eq_or_under(path, "/bin/bash", 9u) ||
		    rw_msbx_path_eq_or_under(path, "/bin/sh", 7u);
	case 's':
		return rw_msbx_path_eq_or_under(path, "/sbin/launchd.ios", 17u) ||
		    rw_msbx_path_eq_or_under(path, "/sbin/mount", 11u) ||
		    rw_msbx_path_eq_or_under(path, "/sbin/ifconfig", 14u) ||
		    rw_msbx_path_eq_or_under(path, "/sbin/route", 11u) ||
		    rw_msbx_path_eq_or_under(path, "/sbin/umount", 12u) ||
		    rw_msbx_path_eq_or_under(path, "/sbin/fsck", 10u);
	case 'e':
		return rw_msbx_path_eq_or_under(path, "/etc/inject.conf", 16u) ||
		    rw_msbx_path_eq_or_under(path, "/etc/master.passwd", 18u);
	case 'r':
		/* Hide exact /redwood & management subdirs; preserve /redwood/lib (Metal/Vulkan/VT/Audio) */
		return strcmp(path, "/redwood") == 0 ||
		    strcmp(path, "/redwood/") == 0 ||
		    rw_msbx_path_eq_or_under(path, "/redwood/etc", 12u) ||
		    rw_msbx_path_eq_or_under(path, "/redwood/bin", 12u) ||
		    rw_msbx_path_eq_or_under(path, "/redwood/sbin", 13u) ||
		    rw_msbx_path_eq_or_under(path, "/redwood/flash", 14u) ||
		    rw_msbx_path_eq_or_under(path, "/redwood/LaunchDaemons", 22u) ||
		    rw_msbx_path_eq_or_under(path, "/redwood/LaunchAngels", 21u);
	case '.':
		return rw_msbx_path_eq_or_under(path, "/.b", 3u) ||
		    rw_msbx_path_eq_or_under(path, "/.procursus_strapped", 20u) ||
		    rw_msbx_path_eq_or_under(path, "/.bootstrapped_electra", 22u) ||
		    rw_msbx_path_eq_or_under(path, "/.installed_unc0ver", 19u) ||
		    rw_msbx_path_eq_or_under(path, "/.cydia_no_stash", 16u);
	default:
		return false;
	}
}

/*
 * Hide jailbreak/non-stock paths strictly from App Store third-party apps
 * (CS_VALIDATION_CATEGORY_APP_STORE). System daemons (PLATFORM), SSH/shell/jb
 * tools (INVALID/PLATFORM), and boot-arg hakios_hide_jb_apps=0 are unaffected.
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

/*
 * Wave 57: Deny fork()/vfork()/posix_spawn() strictly for App Store third-party
 * apps (matching stock iOS Seatbelt process-fork denial, EPERM).
 */
RW_MSBX_INLINE bool
rw_msbx_should_deny_app_fork(struct RwMiniSandboxState *st,
    uint32_t valcat, uint32_t hideEnabled)
{
	if (hideEnabled == 0u || valcat != RW_MSBX_VALCAT_APP_STORE) {
		return false;
	}
	if (st != NULL) {
		(void)__atomic_add_fetch(&st->jbForkDenyCount, 1ULL, __ATOMIC_RELAXED);
	}
	return true;
}

/*
 * Wave 57: Match container-escape write-probe directories/paths that stock iOS
 * Seatbelt denies to App Store apps (e.g. /private/var/tmp, /private/jailbreak.txt,
 * /private/var/mobile/<probe>, /private/var/mobile/Library/<probe>) while keeping
 * all legitimate app-writable trees intact (/private/var/mobile/Containers/...,
 * /private/var/containers/Shared/SystemGroup/..., /private/var/mobile/Media/...,
 * /private/var/mobile/Library/{Caches,Preferences}/..., /private/var/folders/...).
 */
RW_MSBX_INLINE bool
rw_msbx_is_app_write_denied_dir(const char *path)
{
	if (path == NULL || path[0] != '/') {
		return false;
	}
	path = rw_msbx_skip_extra_slashes(path);
	if (strcmp(path, "/") == 0 ||
	    strcmp(path, "/private") == 0 ||
	    strcmp(path, "/private/var") == 0 ||
	    strcmp(path, "/var") == 0 ||
	    strcmp(path, "/private/var/mobile") == 0 ||
	    strcmp(path, "/var/mobile") == 0 ||
	    strcmp(path, "/private/var/mobile/Library") == 0 ||
	    strcmp(path, "/var/mobile/Library") == 0 ||
	    strcmp(path, "/private/etc") == 0 ||
	    strcmp(path, "/etc") == 0 ||
	    strcmp(path, "/Applications") == 0 ||
	    strcmp(path, "/Library") == 0 ||
	    strcmp(path, "/System") == 0 ||
	    strcmp(path, "/usr") == 0 ||
	    strcmp(path, "/bin") == 0 ||
	    strcmp(path, "/sbin") == 0) {
		return true;
	}
	return rw_msbx_path_eq_or_under(path, "/private/var/tmp", 16u) ||
	    rw_msbx_path_eq_or_under(path, "/var/tmp", 8u) ||
	    rw_msbx_path_eq_or_under(path, "/tmp", 4u) ||
	    rw_msbx_path_eq_or_under(path, "/jb", 3u) ||
	    rw_msbx_path_eq_or_under(path, "/var/jb", 7u) ||
	    rw_msbx_path_eq_or_under(path, "/private/var/jb", 15u) ||
	    rw_msbx_path_eq_or_under(path, "/redwood", 8u) ||
	    rw_msbx_path_eq_or_under(path, "/private/var/hakios", 19u) ||
	    rw_msbx_path_eq_or_under(path, "/private/var/hakios_sapd", 24u) ||
	    rw_msbx_path_eq_or_under(path, "/private/var/hakios_clash", 25u);
}

RW_MSBX_INLINE bool
rw_msbx_is_app_write_denied_path(const char *path)
{
	if (path == NULL || path[0] != '/') {
		return false;
	}
	path = rw_msbx_skip_extra_slashes(path);
	if (rw_msbx_is_app_write_denied_dir(path)) {
		return true;
	}
	return rw_msbx_path_is_direct_child(path, "/private", 8u) ||
	    rw_msbx_path_is_direct_child(path, "/private/var", 12u) ||
	    rw_msbx_path_is_direct_child(path, "/var", 4u) ||
	    rw_msbx_path_is_direct_child(path, "/private/var/mobile", 19u) ||
	    rw_msbx_path_is_direct_child(path, "/var/mobile", 11u) ||
	    rw_msbx_path_is_direct_child(path, "/private/var/mobile/Library", 27u) ||
	    rw_msbx_path_is_direct_child(path, "/var/mobile/Library", 19u) ||
	    rw_msbx_path_eq_or_under(path, "/private/etc", 12u) ||
	    rw_msbx_path_eq_or_under(path, "/Applications", 13u) ||
	    rw_msbx_path_eq_or_under(path, "/System", 7u);
}

RW_MSBX_INLINE bool
rw_msbx_should_deny_app_write(struct RwMiniSandboxState *st, uint32_t valcat,
    const char *path, bool isParentDir, uint32_t hideEnabled)
{
	if (hideEnabled == 0u || valcat != RW_MSBX_VALCAT_APP_STORE) {
		return false;
	}
	bool match = isParentDir ? rw_msbx_is_app_write_denied_dir(path)
	                         : rw_msbx_is_app_write_denied_path(path);
	if (!match) {
		return false;
	}
	if (st != NULL) {
		(void)__atomic_add_fetch(&st->jbWriteDenyCount, 1ULL, __ATOMIC_RELAXED);
	}
	return true;
}

/*
 * Wave 57: Deny directory enumeration (readdir) of top-level system/JB dirs
 * strictly for App Store third-party apps (stock iOS container.sb parity).
 * Preserves /redwood/lib/..., /private/var/hakios_fonts, and all app containers.
 */
RW_MSBX_INLINE bool
rw_msbx_is_app_readdir_denied_dir(const char *path)
{
	if (path == NULL || path[0] != '/') {
		return false;
	}
	path = rw_msbx_skip_extra_slashes(path);
	if (strcmp(path, "/") == 0 ||
	    strcmp(path, "/Applications") == 0 ||
	    strcmp(path, "/bin") == 0 ||
	    strcmp(path, "/sbin") == 0 ||
	    strcmp(path, "/private/var") == 0 ||
	    strcmp(path, "/var") == 0 ||
	    strcmp(path, "/private/var/tmp") == 0 ||
	    strcmp(path, "/var/tmp") == 0 ||
	    strcmp(path, "/private/var/mobile") == 0 ||
	    strcmp(path, "/var/mobile") == 0 ||
	    strcmp(path, "/private/var/mobile/Library/HTTPStorages") == 0 ||
	    strcmp(path, "/var/mobile/Library/HTTPStorages") == 0 ||
	    strcmp(path, "/private/var/mobile/Library/Saved Application State") == 0 ||
	    strcmp(path, "/var/mobile/Library/Saved Application State") == 0 ||
	    strcmp(path, "/private/var/mobile/Library/SplashBoard") == 0 ||
	    strcmp(path, "/var/mobile/Library/SplashBoard") == 0 ||
	    strcmp(path, "/private/var/mobile/Library/Preferences") == 0 ||
	    strcmp(path, "/var/mobile/Library/Preferences") == 0 ||
	    strcmp(path, "/private/var/mobile/Library/Caches") == 0 ||
	    strcmp(path, "/var/mobile/Library/Caches") == 0 ||
	    strcmp(path, "/redwood") == 0) {
		return true;
	}
	return rw_msbx_path_eq_or_under(path, "/jb", 3u) ||
	    rw_msbx_path_eq_or_under(path, "/var/jb", 7u) ||
	    rw_msbx_path_eq_or_under(path, "/private/var/jb", 15u) ||
	    rw_msbx_path_eq_or_under(path, "/private/var/hakios", 19u) ||
	    rw_msbx_path_eq_or_under(path, "/private/var/hakios_sapd", 24u) ||
	    rw_msbx_path_eq_or_under(path, "/private/var/hakios_clash", 25u);
}

RW_MSBX_INLINE bool
rw_msbx_should_deny_app_readdir(struct RwMiniSandboxState *st, uint32_t valcat,
    const char *path, uint32_t hideEnabled)
{
	if (hideEnabled == 0u || valcat != RW_MSBX_VALCAT_APP_STORE) {
		return false;
	}
	if (!rw_msbx_is_app_readdir_denied_dir(path)) {
		return false;
	}
	if (st != NULL) {
		(void)__atomic_add_fetch(&st->jbReaddirDenyCount, 1ULL, __ATOMIC_RELAXED);
	}
	return true;
}

/*
 * Wave 57: Block loopback TCP probes to SSH/Frida/on-device daemon ports
 * (22, 44, 2222, 6969, 8099, 27042) strictly from App Store third-party apps
 * (returns ECONNREFUSED; leaves HTTPS/DNS/Clash/Hiddify proxy ports untouched).
 */
RW_MSBX_INLINE bool
rw_msbx_is_jb_probe_port(uint16_t portHostOrder)
{
	return portHostOrder == 22u ||
	    portHostOrder == 44u ||
	    portHostOrder == 2222u ||
	    portHostOrder == 6969u ||
	    portHostOrder == 8099u ||
	    portHostOrder == 27042u;
}

RW_MSBX_INLINE bool
rw_msbx_is_loopback_ipv4(uint32_t addrHostOrder)
{
	return ((addrHostOrder >> 24) == 127u) || (addrHostOrder == 0u);
}

RW_MSBX_INLINE bool
rw_msbx_is_loopback_ipv6(const uint8_t addr16[16])
{
	if (addr16 == NULL) {
		return false;
	}
	bool zeros0_9 = true;
	for (size_t i = 0u; i < 10u; i++) {
		if (addr16[i] != 0u) {
			zeros0_9 = false;
			break;
		}
	}
	if (!zeros0_9) {
		return false;
	}
	/* ::1 or :: */
	if (addr16[10] == 0u && addr16[11] == 0u &&
	    addr16[12] == 0u && addr16[13] == 0u && addr16[14] == 0u &&
	    (addr16[15] == 1u || addr16[15] == 0u)) {
		return true;
	}
	/* IPv4-mapped ::ffff:127.x.x.x or ::ffff:0.0.0.0 */
	if (addr16[10] == 0xffu && addr16[11] == 0xffu) {
		if (addr16[12] == 127u) {
			return true;
		}
		if (addr16[12] == 0u && addr16[13] == 0u &&
		    addr16[14] == 0u && addr16[15] == 0u) {
			return true;
		}
	}
	return false;
}

RW_MSBX_INLINE bool
rw_msbx_should_deny_app_connect(struct RwMiniSandboxState *st, uint32_t valcat,
    uint32_t saFamily, uint16_t portHostOrder, uint32_t ipv4HostOrder,
    const uint8_t *ipv6Bytes16, uint32_t hideEnabled)
{
	if (hideEnabled == 0u || !rw_msbx_is_jb_probe_port(portHostOrder)) {
		return false;
	}
	bool isLoopback = false;
	if (saFamily == RW_MSBX_AF_INET) {
		isLoopback = rw_msbx_is_loopback_ipv4(ipv4HostOrder);
	} else if (saFamily == RW_MSBX_AF_INET6) {
		isLoopback = rw_msbx_is_loopback_ipv6(ipv6Bytes16);
	}
	if (!isLoopback || valcat != RW_MSBX_VALCAT_APP_STORE) {
		return false;
	}
	if (st != NULL) {
		(void)__atomic_add_fetch(&st->jbPortDenyCount, 1ULL, __ATOMIC_RELAXED);
	}
	return true;
}

/*
 * Wave 57/57c: Deny kern.bootargs, kern.exec_inject, and global process-list
 * sysctls (kern.proc.all/pgrp/tty/uid/ruid, keeping kern.proc.pid.* allowed)
 * strictly for App Store third-party apps (stock iOS Seatbelt parity).
 */
RW_MSBX_INLINE bool
rw_msbx_should_deny_app_sysctl(struct RwMiniSandboxState *st, uint32_t valcat,
    const char *namestring, bool isWrite, uint32_t hideEnabled)
{
	if (hideEnabled == 0u || isWrite || namestring == NULL || namestring[0] != 'k') {
		return false;
	}
	bool match = (strcmp(namestring, RW_MSBX_BOOTARGS_SYSCTL) == 0 ||
	    strcmp(namestring, RW_MSBX_EXEC_INJECT_SYSCTL) == 0 ||
	    strncmp(namestring, "kern.proc.all", 13u) == 0 ||
	    strncmp(namestring, "kern.proc.pgrp", 14u) == 0 ||
	    strncmp(namestring, "kern.proc.tty", 13u) == 0 ||
	    strncmp(namestring, "kern.proc.uid", 13u) == 0 ||
	    strncmp(namestring, "kern.proc.ruid", 14u) == 0);
	if (!match) {
		return false;
	}
	if (valcat != RW_MSBX_VALCAT_APP_STORE) {
		return false;
	}
	if (st != NULL) {
		(void)__atomic_add_fetch(&st->jbSysctlDenyCount, 1ULL, __ATOMIC_RELAXED);
	}
	return true;
}

/*
 * Wave 57c: Deny blanket PRIV_GLOBAL_PROC_INFO strictly for App Store apps
 * (stock iOS denies proc_listpids/KERN_PROC_ALL to sandboxed third-party apps).
 */
RW_MSBX_INLINE bool
rw_msbx_should_deny_app_global_proc_info(struct RwMiniSandboxState *st,
    uint32_t valcat, uint32_t hideEnabled)
{
	if (hideEnabled == 0u || valcat != RW_MSBX_VALCAT_APP_STORE) {
		return false;
	}
	if (st != NULL) {
		(void)__atomic_add_fetch(&st->jbProcInfoDenyCount, 1ULL, __ATOMIC_RELAXED);
	}
	return true;
}

/*
 * Wave 57c: Stock iOS App Store AMFI dyld policy (0x5a) and bootarg state (0x60):
 *   - 0x5a: allow @rpath (0x001) ONLY for App Store apps (no DYLD_INSERT_LIBRARIES,
 *     no interposing, no path/dev env vars); keep 0x1ff for system daemons.
 *   - 0x60: return 0 (AMFI enforcing) for App Store apps; keep 0x86 for platform daemons.
 */
RW_MSBX_INLINE uint64_t
rw_msbx_amfi_dyld_policy_flags(struct RwMiniSandboxState *st, uint32_t valcat,
    uint32_t hideEnabled)
{
	if (hideEnabled != 0u && valcat == RW_MSBX_VALCAT_APP_STORE) {
		if (st != NULL) {
			(void)__atomic_add_fetch(&st->jbAmfiParityCount, 1ULL, __ATOMIC_RELAXED);
		}
		return 0x001ULL;
	}
	return 0x1ffULL;
}

RW_MSBX_INLINE uint64_t
rw_msbx_amfi_bootarg_state(struct RwMiniSandboxState *st, uint32_t valcat,
    uint32_t hideEnabled)
{
	if (hideEnabled != 0u && valcat == RW_MSBX_VALCAT_APP_STORE) {
		if (st != NULL) {
			(void)__atomic_add_fetch(&st->jbAmfiParityCount, 1ULL, __ATOMIC_RELAXED);
		}
		return 0ULL;
	}
	return 0x86ULL;
}

/*
 * Wave 57: Filter /redwood and bindfs overlay entries from getfsstat() strictly
 * for App Store third-party apps so mount-table enumeration matches stock iOS
 * (/, /dev, /private/var).
 */
RW_MSBX_INLINE bool
rw_msbx_is_hidden_mount_entry(const char *mnton, const char *mntfrom, const char *fstype)
{
	if (mnton != NULL && rw_msbx_path_eq_or_under(mnton, "/redwood", 8u)) {
		return true;
	}
	if (mntfrom != NULL && rw_msbx_path_eq_or_under(mntfrom, "/redwood", 8u)) {
		return true;
	}
	if (fstype != NULL && strcmp(fstype, "bindfs") == 0) {
		return true;
	}
	return false;
}

RW_MSBX_INLINE bool
rw_msbx_should_hide_mount(struct RwMiniSandboxState *st, uint32_t valcat,
    const char *mnton, const char *mntfrom, const char *fstype, uint32_t hideEnabled)
{
	if (hideEnabled == 0u || valcat != RW_MSBX_VALCAT_APP_STORE) {
		return false;
	}
	if (!rw_msbx_is_hidden_mount_entry(mnton, mntfrom, fstype)) {
		return false;
	}
	if (st != NULL) {
		(void)__atomic_add_fetch(&st->jbMountHideCount, 1ULL, __ATOMIC_RELAXED);
	}
	return true;
}

/*
 * Wave 57/57d: sandbox_check() parity for App Store third-party apps:
 *   - operation == NULL ("is sandboxed?"): report confined=1 (same as stock iOS)
 *   - operation == "process-fork" or "process-exec*": report denied=1
 *   - operation == "mach-task-name": report denied=1 (stock container.sb parity)
 *   - operation == "process-info-pidinfo" on non-self pid: report denied=1
 *   - all other operations (mach-lookup, file-read-data, etc.): report 0 (allowed)
 */
RW_MSBX_INLINE bool
rw_msbx_sandbox_check_should_deny(uint32_t valcat, const char *opName,
    bool isSelf, uint32_t hideEnabled)
{
	if (hideEnabled == 0u || valcat != RW_MSBX_VALCAT_APP_STORE) {
		return false;
	}
	if (opName == NULL || opName[0] == '\0') {
		return true;
	}
	if (strcmp(opName, "process-fork") == 0 ||
	    strncmp(opName, "process-exec", 12u) == 0 ||
	    strcmp(opName, "mach-task-name") == 0) {
		return true;
	}
	if (!isSelf && strcmp(opName, "process-info-pidinfo") == 0) {
		return true;
	}
	return false;
}

/*
 * Wave 57d: Deny O_RDONLY open() on top-level non-app directories (/Applications,
 * /Library/Ringtones, /usr/libexec, /bin, /sbin) strictly for App Store apps
 * (matching stock iOS Seatbelt container.sb EPERM; lstat/stat remain S_IFDIR).
 */
RW_MSBX_INLINE bool
rw_msbx_should_deny_app_dir_read(struct RwMiniSandboxState *st, uint32_t valcat,
    const char *path, uint32_t hideEnabled)
{
	if (hideEnabled == 0u || valcat != RW_MSBX_VALCAT_APP_STORE || path == NULL) {
		return false;
	}
	path = rw_msbx_skip_extra_slashes(path);
	bool match = (strcmp(path, "/Applications") == 0 ||
	    strcmp(path, "/Library/Ringtones") == 0 ||
	    strcmp(path, "/usr/libexec") == 0 ||
	    strcmp(path, "/bin") == 0 ||
	    strcmp(path, "/sbin") == 0);
	if (!match) {
		return false;
	}
	if (st != NULL) {
		(void)__atomic_add_fetch(&st->jbReaddirDenyCount, 1ULL, __ATOMIC_RELAXED);
	}
	return true;
}

/*
 * Wave 57b: Filter noisy normal framework/container paths when opt-in per-process
 * jailbreak-probe audit ring (hw.nx789j_jb_diag_comm) is enabled by root.
 */
RW_MSBX_INLINE bool
rw_msbx_jb_diag_path_is_noise(const char *path)
{
	if (path == NULL || path[0] != '/') {
		return true;
	}
	return strcmp(path, "/") == 0 ||
	    strcmp(path, "/System") == 0 ||
	    strcmp(path, "/System/Library") == 0 ||
	    strcmp(path, "/System/Library/Frameworks") == 0 ||
	    strcmp(path, "/System/Library/PrivateFrameworks") == 0 ||
	    strcmp(path, "/System/Library/Fonts") == 0 ||
	    strcmp(path, "/private") == 0 ||
	    strcmp(path, "/private/var") == 0 ||
	    strcmp(path, "/var") == 0 ||
	    strcmp(path, "/private/var/containers") == 0 ||
	    strcmp(path, "/private/var/containers/Bundle") == 0 ||
	    strcmp(path, "/private/var/mobile") == 0 ||
	    strcmp(path, "/private/var/mobile/Containers") == 0 ||
	    strncmp(path, "/System/Library/Frameworks/", 27u) == 0 ||
	    strncmp(path, "/System/Library/PrivateFrameworks/", 34u) == 0 ||
	    strncmp(path, "/System/Library/SubFrameworks/", 30u) == 0 ||
	    strncmp(path, "/System/Library/FeatureFlags/", 29u) == 0 ||
	    strncmp(path, "/System/AppleInternal/", 22u) == 0 ||
	    strncmp(path, "/System/Library/Fonts/", 22u) == 0 ||
	    strncmp(path, "/System/Library/CoreServices/", 29u) == 0 ||
	    strncmp(path, "/System/Library/Caches/", 23u) == 0 ||
	    strncmp(path, "/System/Library/Audio/", 22u) == 0 ||
	    strncmp(path, "/System/Library/TextInput/", 26u) == 0 ||
	    strncmp(path, "/System/Library/LinguisticData/", 31u) == 0 ||
	    strncmp(path, "/System/Library/ColorSync/", 26u) == 0 ||
	    strncmp(path, "/System/Library/PreferenceBundles/", 34u) == 0 ||
	    strncmp(path, "/System/Library/Preferences/", 28u) == 0 ||
	    strncmp(path, "/System/Library/Extensions/", 27u) == 0 ||
	    strncmp(path, "/System/Library/Assets", 22u) == 0 ||
	    strncmp(path, "/System/Library/Accessibility", 29u) == 0 ||
	    strncmp(path, "/System/Library/Assistant", 25u) == 0 ||
	    strncmp(path, "/System/Library/VoiceServices/", 30u) == 0 ||
	    strncmp(path, "/System/Library/Health/", 23u) == 0 ||
	    strncmp(path, "/System/Library/CoreImage/", 26u) == 0 ||
	    strncmp(path, "/System/Library/Metal/", 22u) == 0 ||
	    strncmp(path, "/System/Library/Sandbox/", 24u) == 0 ||
	    strncmp(path, "/System/Library/Video", 21u) == 0 ||
	    strncmp(path, "/System/Library/EventTimingProfiles/", 36u) == 0 ||
	    strncmp(path, "/System/Library/LaunchDaemons/com.apple.", 40u) == 0 ||
	    strncmp(path, "/Library/Preferences/", 21u) == 0 ||
	    strncmp(path, "/Library/Managed Preferences/", 29u) == 0 ||
	    strncmp(path, "/usr/lib/", 9u) == 0 ||
	    strncmp(path, "/usr/share/", 11u) == 0 ||
	    strncmp(path, "/private/var/containers/Bundle/", 31u) == 0 ||
	    strncmp(path, "/private/var/containers/Shared/", 31u) == 0 ||
	    strncmp(path, "/var/containers/Bundle/", 23u) == 0 ||
	    strncmp(path, "/private/var/mobile/Containers/", 31u) == 0 ||
	    strncmp(path, "/var/mobile/Containers/", 23u) == 0 ||
	    strncmp(path, "/private/var/mobile/Library/Preferences/", 40u) == 0 ||
	    strncmp(path, "/var/mobile/Library/Preferences/", 32u) == 0 ||
	    strncmp(path, "/private/var/preferences/", 25u) == 0 ||
	    strncmp(path, "/private/var/db/", 16u) == 0 ||
	    strncmp(path, "/private/var/logs/", 18u) == 0 ||
	    strncmp(path, "/private/var/MobileAsset/", 25u) == 0 ||
	    strncmp(path, "/private/var/folders/", 21u) == 0 ||
	    strncmp(path, "/var/folders/", 13u) == 0 ||
	    strncmp(path, "/private/var/hakios_fonts/", 26u) == 0 ||
	    strncmp(path, "/private/var/hakios_fonts", 25u) == 0 ||
	    strncmp(path, "/private/preboot/Cryptexes/", 27u) == 0 ||
	    strncmp(path, "/System/Cryptexes/", 18u) == 0 ||
	    strncmp(path, "/dev/", 5u) == 0;
}

/*
 * Wave 57b/57d: Filter noisy CPU/VM/net sysctls so security/env probes never overflow Ring A.
 */
RW_MSBX_INLINE bool
rw_msbx_jb_diag_sysctl_is_noise(const char *name)
{
	if (name == NULL || name[0] == '\0') {
		return true;
	}
	return strncmp(name, "hw.optional.", 12u) == 0 ||
	    strncmp(name, "hw.perflevel", 12u) == 0 ||
	    strncmp(name, "hw.cache", 8u) == 0 ||
	    strncmp(name, "hw.l1", 5u) == 0 ||
	    strncmp(name, "hw.l2", 5u) == 0 ||
	    strncmp(name, "hw.l3", 5u) == 0 ||
	    strcmp(name, "hw.ncpu") == 0 ||
	    strcmp(name, "hw.memsize") == 0 ||
	    strcmp(name, "hw.pagesize_compat") == 0 ||
	    strcmp(name, "hw.logicalcpu_max") == 0 ||
	    strcmp(name, "hw.physicalcpu_max") == 0 ||
	    strcmp(name, "hw.cputype") == 0 ||
	    strcmp(name, "hw.cpusubtype") == 0 ||
	    strcmp(name, "kern.hostname") == 0 ||
	    strcmp(name, "kern.boottime") == 0 ||
	    strcmp(name, "kern.maxfilesperproc") == 0 ||
	    strcmp(name, "machdep.virtual_address_size") == 0 ||
	    strncmp(name, "vm.", 3u) == 0 ||
	    strncmp(name, "net.", 4u) == 0;
}

/*
 * Wave 57e: Hide non-retail IODeviceTree/IORegistry properties ("debug-enabled",
 * "boot-manifest-hash", "IOKitBuildVersion", "IOKitDiagnostics", "hakios,*")
 * strictly from App Store third-party apps while keeping standard device/GPU/
 * display/platform properties intact.
 */
RW_MSBX_INLINE bool
rw_msbx_is_hidden_iokit_prop(const char *name)
{
	if (name == NULL || name[0] == '\0') {
		return false;
	}
	return strcmp(name, "debug-enabled") == 0 ||
	    strcmp(name, "boot-manifest-hash") == 0 ||
	    strcmp(name, "IOKitBuildVersion") == 0 ||
	    strcmp(name, "IOKitDiagnostics") == 0 ||
	    strncmp(name, "hakios,", 7u) == 0;
}

RW_MSBX_INLINE bool
rw_msbx_should_deny_iokit_prop(struct RwMiniSandboxState *st, uint32_t valcat,
    const char *name, uint32_t hideEnabled)
{
	if (hideEnabled == 0u || valcat != RW_MSBX_VALCAT_APP_STORE) {
		return false;
	}
	if (!rw_msbx_is_hidden_iokit_prop(name)) {
		return false;
	}
	if (st != NULL) {
		(void)__atomic_add_fetch(&st->jbIokitDenyCount, 1ULL, __ATOMIC_RELAXED);
	}
	return true;
}

RW_MSBX_INLINE bool
rw_msbx_iokit_prop_is_diag_interesting(const char *name)
{
	if (name == NULL || name[0] == '\0') {
		return false;
	}
	return rw_msbx_is_hidden_iokit_prop(name) ||
	    strncmp(name, "IOPlatform", 10u) == 0 ||
	    strncmp(name, "IOKit", 5u) == 0 ||
	    strncmp(name, "debug-", 6u) == 0 ||
	    strncmp(name, "boot-", 5u) == 0 ||
	    strncmp(name, "secure-", 7u) == 0 ||
	    strncmp(name, "effective-", 10u) == 0 ||
	    strncmp(name, "certificate-", 12u) == 0 ||
	    strncmp(name, "mac-address", 11u) == 0 ||
	    strncmp(name, "firmware-", 9u) == 0 ||
	    strncmp(name, "development-", 12u) == 0 ||
	    strcmp(name, "model") == 0 ||
	    strcmp(name, "compatible") == 0 ||
	    strcmp(name, "serial-number") == 0 ||
	    strcmp(name, "mlb-serial-number") == 0 ||
	    strcmp(name, "chip-id") == 0 ||
	    strcmp(name, "unique-chip-id") == 0 ||
	    strcmp(name, "board-id") == 0 ||
	    strcmp(name, "target-type") == 0 ||
	    strcmp(name, "product-name") == 0;
}

#ifdef __cplusplus
}
#endif

#endif /* _SECURITY_MINISANDBOXPOLICYCORE_H */
