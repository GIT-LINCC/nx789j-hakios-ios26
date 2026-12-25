// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * bluetool_nx789j.c -- NX789J (SM8750) QCC2072 com.apple.BlueTool XPC shim
 *
 * Replaces Apple's /usr/sbin/BlueTool (via LaunchDaemon com.apple.BlueTool.plist
 * AND zero-cmdline kern_exec.c exec_swap fallback) so iOS 26 23G90 bluetoothd
 * accepts the kernel-managed Qualcomm QCC2072/WCN7851 controller.
 *
 * Responsibilities:
 *   1. Ensure /private/var/mobile/Library/Preferences/com.apple.MobileBluetooth.debug.plist
 *      uses the exact nested-dictionary schema expected by iOS 26 23G90 bluetoothd
 *      (DebugPrefs::getBool @ 0x10005ee00 checks [CFPreferencesCopyAppValue(section)
 *      isKindOfClass:[NSDictionary class]]) to disable all Apple-proprietary scan VSCs
 *      (LowPowerCoreScan 0xFDD7, VSCScanParams, ScanCore, ScanEnhancements 0xFF3E/0xFF42,
 *      AE Extended Scans) so bluetoothd scans via standard HCI LE 0x200B/0x200C +
 *      0x3E/0x02 LE Advertising Reports. Also synchronizes mobile's cfprefsd cache
 *      (via posix_spawn self-reexec --sync-cfprefsd + setuid(501) + dlopen CoreFoundation,
 *      zero fork() for ObjC fork-safety) before answering bluetoothd,
 *      upgrading any legacy flat plist restored from var_store.
 *   2. Listen on Mach service "com.apple.BlueTool" and reply to RunBuiltinScript /
 *      RunExternalScript / RunCommand with result=0, manufacturer=15 (Broadcom, so
 *      bluetoothd drives the UART H4 Skywalk transport whose VSCs redwood_bt.c shims).
 *   3. On "boot" / "init" / "reset" scripts, check hw.nx789j_bt_stats: respect
 *      nx789j_bt=0 (s3(en=0)), wait cleanly for nx789j-bt-auto on state=idle/probing
 *      (<= 40 s), and only trigger hw.nx789j_bt_ctl=1 when recovering state=off/error.
 *      Never touches s7i or shared Wi-Fi rails, and never hardcodes a fake device name
 *      (device name comes from SystemConfiguration/preferences.plist -> configd).
 *   4. Exit cleanly (<1 ms) on SIGTERM / SIGINT so orderly shutdown stays fast.
 *
 * Build (arm64e iOS 26 SDK -- zero extra linker flags required):
 *   xnu-clang -arch arm64e -isysroot "$IOS_SDK" -Os -Wall -Wextra -Werror \
 *     -fblocks -o bluetool_nx789j userland/bluetool_nx789j.c
 *   codesign -f -s - bluetool_nx789j
 */
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <xpc/xpc.h>

/* Present in iOS libSystem/libxpc, marked unavailable in public SDK headers */
extern xpc_connection_t bt_listen_on(const char *name, dispatch_queue_t queue, uint64_t flags)
    __asm__("_xpc_connection_create_mach_service");
extern void bt_set_target_queue(xpc_connection_t connection, dispatch_queue_t targetq)
    __asm__("_xpc_connection_set_target_queue");
extern int bt_posix_spawn(pid_t *pid, const char *path, const void *file_actions,
    const void *attrp, char *const argv[], char *const envp[])
    __asm__("_posix_spawn");

static const char kBluetoolDefaultExecPath[] = "/redwood/bin/bluetool";
static const char kBluetoolSyncCfprefsdArg[] = "--sync-cfprefsd";
static const char *g_self_argv0 = NULL;

static const char kMobileBtDebugDomain[] = "com.apple.MobileBluetooth.debug";
static const char kMobileBtDebugPlistPath[] =
    "/private/var/mobile/Library/Preferences/com.apple.MobileBluetooth.debug.plist";
static const char kMobileBtDebugPlistTmpPath[] =
    "/private/var/mobile/Library/Preferences/.com.apple.MobileBluetooth.debug.plist.tmp";

/*
 * Exact nested-dictionary schema verified against iOS 26 23G90 bluetoothd
 * (DebugPrefs::getBool @ 0x10005ee00, initCoreStack @ 0x1005a41e0..0x1005a482c,
 * LE_Scan @ 0x10008c38c..0x10008c470, ADV/MatchBuffers @ 0x1004a34a4..0x1004a40fc,
 * AppleExtendedAdvertisingReport @ 0x1003d7e14..0x1003d7fec):
 *   - AE.DisableExtScans = true                      -> forces standard 0x200B/0x200C
 *   - LE.AppleExtendedAdvertisingReport = false      -> disables Apple enhanced adv reports
 *   - LE.DisableADVBuffers = true                    -> disables HW ADV buffering (0x1004a34a4)
 *   - LE.DisableMatchBuffers = true                  -> disables HW Match buffering (0x1004a3808)
 *   - LowPowerCoreScan.DisableLowPowerCoreScan = true
 *   - LowPowerCoreScan.DisableLowPowerCoreScanWithLimitedRSSIReading = true
 *   - LowPowerCoreScan.DisableLEConnectionStatsV1 = true
 *   - Scan.DisableMatchTableConfigV2 = true          -> disables 0xFFF0 MatchTableV2 (0x1004a3ec4)
 *   - Scan.DisableMatchTableConfigV3 = true          -> disables MatchTableV3 (0x1004a4060)
 *   - ScanCore.EnableScanCore = false                -> clears 0x100b56630
 *   - ScanEnhancements.DisableScanEnhancements = true -> clears 0x100b5662d (0xFF3E/0xFF42)
 *   - ScanEnhancements.DisableRemoveMultipleDupliateEntries = true
 *   - ScanEnhancements.KeepDupFilterWhenScanEnable = true -> clears 0x100b56631
 *   - VSCScanParams.DisableVSCScanParams = true      -> clears 0x100b5662b
 */
static const char kMobileBtDebugPlistXml[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
    "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
    "<plist version=\"1.0\">\n"
    "<dict>\n"
    "\t<key>AE</key>\n"
    "\t<dict>\n"
    "\t\t<key>DisableExtScans</key>\n"
    "\t\t<true/>\n"
    "\t</dict>\n"
    "\t<key>LE</key>\n"
    "\t<dict>\n"
    "\t\t<key>AppleExtendedAdvertisingReport</key>\n"
    "\t\t<false/>\n"
    "\t\t<key>DisableADVBuffers</key>\n"
    "\t\t<true/>\n"
    "\t\t<key>DisableMatchBuffers</key>\n"
    "\t\t<true/>\n"
    "\t</dict>\n"
    "\t<key>LowPowerCoreScan</key>\n"
    "\t<dict>\n"
    "\t\t<key>DisableLEConnectionStatsV1</key>\n"
    "\t\t<true/>\n"
    "\t\t<key>DisableLowPowerCoreScan</key>\n"
    "\t\t<true/>\n"
    "\t\t<key>DisableLowPowerCoreScanWithLimitedRSSIReading</key>\n"
    "\t\t<true/>\n"
    "\t</dict>\n"
    "\t<key>Scan</key>\n"
    "\t<dict>\n"
    "\t\t<key>DisableMatchTableConfigV2</key>\n"
    "\t\t<true/>\n"
    "\t\t<key>DisableMatchTableConfigV3</key>\n"
    "\t\t<true/>\n"
    "\t</dict>\n"
    "\t<key>ScanCore</key>\n"
    "\t<dict>\n"
    "\t\t<key>EnableScanCore</key>\n"
    "\t\t<false/>\n"
    "\t</dict>\n"
    "\t<key>ScanEnhancements</key>\n"
    "\t<dict>\n"
    "\t\t<key>DisableRemoveMultipleDupliateEntries</key>\n"
    "\t\t<true/>\n"
    "\t\t<key>DisableScanEnhancements</key>\n"
    "\t\t<true/>\n"
    "\t\t<key>KeepDupFilterWhenScanEnable</key>\n"
    "\t\t<true/>\n"
    "\t</dict>\n"
    "\t<key>VSCScanParams</key>\n"
    "\t<dict>\n"
    "\t\t<key>DisableVSCScanParams</key>\n"
    "\t\t<true/>\n"
    "\t</dict>\n"
    "</dict>\n"
    "</plist>\n";

static volatile sig_atomic_t g_stopping = 0;

static void
on_term_signal(int sig __unused)
{
	g_stopping = 1;
	_exit(0);
}

/*
 * Pure policy helper (shared with host unit tests):
 * Returns true if the on-disk com.apple.MobileBluetooth.debug.plist content is
 * missing, truncated, using the legacy flat-boolean schema, or missing the
 * trial-114-v2 LE/Scan HW-offload disable dictionaries (e.g. restored from var_store).
 */
static bool
bluetool_plist_needs_upgrade(const char *xml)
{
	if (xml == NULL || xml[0] == '\0') {
		return true;
	}
	if (strstr(xml, "<key>LowPowerCoreScan</key>") == NULL ||
	    strstr(xml, "<key>DisableLowPowerCoreScan</key>") == NULL ||
	    strstr(xml, "<key>DisableVSCScanParams</key>") == NULL ||
	    strstr(xml, "<key>DisableScanEnhancements</key>") == NULL ||
	    strstr(xml, "<key>DisableExtScans</key>") == NULL ||
	    strstr(xml, "<key>KeepDupFilterWhenScanEnable</key>") == NULL ||
	    strstr(xml, "<key>ScanCore</key>") == NULL ||
	    strstr(xml, "<key>DisableADVBuffers</key>") == NULL ||
	    strstr(xml, "<key>DisableMatchBuffers</key>") == NULL ||
	    strstr(xml, "<key>AppleExtendedAdvertisingReport</key>") == NULL ||
	    strstr(xml, "<key>DisableMatchTableConfigV2</key>") == NULL ||
	    strstr(xml, "<key>DisableMatchTableConfigV3</key>") == NULL) {
		return true;
	}
	/* Reject legacy flat layout where <key>LowPowerCoreScan</key> was followed by <false/> */
	const char *lp = strstr(xml, "<key>LowPowerCoreScan</key>");
	const char *sub_dict = strstr(lp, "<dict>");
	const char *sub_false = strstr(lp, "<false/>");
	if (sub_dict == NULL || (sub_false != NULL && sub_false < sub_dict)) {
		return true;
	}
	return false;
}

/*
 * Wave-22 pure policy helper (host-testable, FP_ARITH=0):
 * Only spawn the uid-501 CoreFoundation helper to flush cfprefsd when the
 * on-disk MobileBluetooth.debug.plist actually required creation or upgrade.
 * On clean subsequent boots where the 7-dict plist is already intact on disk,
 * fresh cfprefsd loads it directly without extra spawn/IPC churn.
 */
static inline bool
bluetool_should_sync_cfprefsd(bool plist_was_upgraded)
{
	return plist_was_upgraded;
}

/*
 * Wave-25 pure policy helpers (host-testable, FP_ARITH=0):
 * Eliminate fork() completely so libobjc never aborts with +[NSString initialize]
 * fork-safety failure (namespace 8 code 0x1). Instead, sync_bt_debug_prefs_via_cfprefsd()
 * launches a fresh single-threaded child via posix_spawn(self, "--sync-cfprefsd").
 */
static inline bool
bluetool_is_cfprefsd_helper_argv_w25(int argc, const char *const *argv)
{
	return argc >= 2 && argv != NULL && argv[1] != NULL &&
	    strcmp(argv[1], "--sync-cfprefsd") == 0;
}

static inline const char *
bluetool_select_self_exec_path_w25(const char *ns_path, const char *argv0)
{
	if (ns_path != NULL && ns_path[0] == '/' && ns_path[1] != '\0' &&
	    strcmp(ns_path, "/usr/sbin/BlueTool") != 0) {
		return ns_path;
	}
	if (argv0 != NULL && argv0[0] == '/' && argv0[1] != '\0' &&
	    strcmp(argv0, "/usr/sbin/BlueTool") != 0) {
		return argv0;
	}
	return "/redwood/bin/bluetool";
}

/*
 * Synchronize mobile's (uid 501) running cfprefsd in-memory cache with the exact
 * nested-dictionary schema via dlopen(CoreFoundation) in a short-lived uid-501 child.
 * Zero extra link-time frameworks required; bounded <= 500 ms wait so startup never stalls.
 */
struct bt_cf_kv {
	const char *key;
	bool        val;
};

struct bt_cf_section {
	const char           *section;
	const struct bt_cf_kv *items;
	size_t                count;
};

static bool
bt_cf_sync_as_mobile_child(void)
{
	typedef const void *(*cf_str_fn)(const void *, const char *, uint32_t);
	typedef const void *(*cf_dict_fn)(const void *, const void **, const void **,
	    long, const void *, const void *);
	typedef void (*cf_set_app_fn)(const void *, const void *, const void *);
	typedef unsigned char (*cf_sync_app_fn)(const void *);
	typedef void (*cf_rel_fn)(const void *);

	static const struct bt_cf_kv ae_kv[] = {
		{ "DisableExtScans", true },
	};
	static const struct bt_cf_kv le_kv[] = {
		{ "AppleExtendedAdvertisingReport", false },
		{ "DisableADVBuffers", true },
		{ "DisableMatchBuffers", true },
	};
	static const struct bt_cf_kv lp_kv[] = {
		{ "DisableLowPowerCoreScan", true },
		{ "DisableLowPowerCoreScanWithLimitedRSSIReading", true },
		{ "DisableLEConnectionStatsV1", true },
	};
	static const struct bt_cf_kv scan_kv[] = {
		{ "DisableMatchTableConfigV2", true },
		{ "DisableMatchTableConfigV3", true },
	};
	static const struct bt_cf_kv sc_kv[] = {
		{ "EnableScanCore", false },
	};
	static const struct bt_cf_kv se_kv[] = {
		{ "DisableScanEnhancements", true },
		{ "DisableRemoveMultipleDupliateEntries", true },
		{ "KeepDupFilterWhenScanEnable", true },
	};
	static const struct bt_cf_kv vsc_kv[] = {
		{ "DisableVSCScanParams", true },
	};
	static const struct bt_cf_section sections[] = {
		{ "AE", ae_kv, sizeof(ae_kv) / sizeof(ae_kv[0]) },
		{ "LE", le_kv, sizeof(le_kv) / sizeof(le_kv[0]) },
		{ "LowPowerCoreScan", lp_kv, sizeof(lp_kv) / sizeof(lp_kv[0]) },
		{ "Scan", scan_kv, sizeof(scan_kv) / sizeof(scan_kv[0]) },
		{ "ScanCore", sc_kv, sizeof(sc_kv) / sizeof(sc_kv[0]) },
		{ "ScanEnhancements", se_kv, sizeof(se_kv) / sizeof(se_kv[0]) },
		{ "VSCScanParams", vsc_kv, sizeof(vsc_kv) / sizeof(vsc_kv[0]) },
	};
	static const char *const legacy_flat_keys[] = {
		"DisableLowPowerCoreScan",
		"EnableScanCore",
	};

	void *cf = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY);
	if (cf == NULL) {
		return false;
	}
	cf_str_fn p_str = (cf_str_fn)dlsym(cf, "CFStringCreateWithCString");
	cf_dict_fn p_dict = (cf_dict_fn)dlsym(cf, "CFDictionaryCreate");
	cf_set_app_fn p_set = (cf_set_app_fn)dlsym(cf, "CFPreferencesSetAppValue");
	cf_sync_app_fn p_sync = (cf_sync_app_fn)dlsym(cf, "CFPreferencesAppSynchronize");
	cf_rel_fn p_rel = (cf_rel_fn)dlsym(cf, "CFRelease");
	const void *kcb = dlsym(cf, "kCFTypeDictionaryKeyCallBacks");
	const void *vcb = dlsym(cf, "kCFTypeDictionaryValueCallBacks");
	const void *const *p_true = (const void *const *)dlsym(cf, "kCFBooleanTrue");
	const void *const *p_false = (const void *const *)dlsym(cf, "kCFBooleanFalse");

	if (p_str == NULL || p_dict == NULL || p_set == NULL || p_sync == NULL ||
	    p_rel == NULL || kcb == NULL || vcb == NULL || p_true == NULL || p_false == NULL) {
		return false;
	}
	const uint32_t kUtf8 = 0x08000100u;
	const void *domain = p_str(NULL, kMobileBtDebugDomain, kUtf8);
	if (domain == NULL) {
		return false;
	}

	/* Clear obsolete flat top-level keys from pre-trial-114 var_store */
	for (size_t i = 0; i < sizeof(legacy_flat_keys) / sizeof(legacy_flat_keys[0]); i++) {
		const void *k = p_str(NULL, legacy_flat_keys[i], kUtf8);
		if (k != NULL) {
			p_set(k, NULL, domain);
			p_rel(k);
		}
	}

	/* Write all 5 nested dictionaries expected by bluetoothd DebugPrefs::getBool */
	for (size_t s = 0; s < sizeof(sections) / sizeof(sections[0]); s++) {
		const void *keys[4];
		const void *vals[4];
		size_t n = sections[s].count;
		if (n > 4u) {
			n = 4u;
		}
		size_t built = 0;
		for (size_t j = 0; j < n; j++) {
			keys[j] = p_str(NULL, sections[s].items[j].key, kUtf8);
			vals[j] = sections[s].items[j].val ? *p_true : *p_false;
			if (keys[j] == NULL) {
				break;
			}
			built++;
		}
		if (built == n) {
			const void *sec_key = p_str(NULL, sections[s].section, kUtf8);
			const void *dict = p_dict(NULL, keys, vals, (long)n, kcb, vcb);
			if (sec_key != NULL && dict != NULL) {
				p_set(sec_key, dict, domain);
			}
			if (dict != NULL) {
				p_rel(dict);
			}
			if (sec_key != NULL) {
				p_rel(sec_key);
			}
		}
		for (size_t j = 0; j < built; j++) {
			p_rel(keys[j]);
		}
	}

	bool synced = p_sync(domain) != 0;
	p_rel(domain);
	return synced;
}

static int
run_cfprefsd_helper_mode(void)
{
	if (setgid(501) != 0 || setuid(501) != 0) {
		return 2;
	}
	(void)setenv("HOME", "/private/var/mobile", 1);
	return bt_cf_sync_as_mobile_child() ? 0 : 1;
}

static bool
sync_bt_debug_prefs_via_cfprefsd(void)
{
	char ns_buf[512];
	uint32_t ns_sz = (uint32_t)sizeof(ns_buf);
	const char *ns_path = NULL;
	if (_NSGetExecutablePath(ns_buf, &ns_sz) == 0) {
		ns_buf[sizeof(ns_buf) - 1u] = '\0';
		ns_path = ns_buf;
	}

	const char *exec_path = bluetool_select_self_exec_path_w25(ns_path, g_self_argv0);
	char arg0[512];
	char arg1[32];
	char env_home[] = "HOME=/private/var/mobile";
	char env_user[] = "USER=mobile";
	char env_path[] = "PATH=/usr/bin:/bin";
	if (strlen(exec_path) >= sizeof(arg0)) {
		exec_path = kBluetoolDefaultExecPath;
	}
	snprintf(arg0, sizeof(arg0), "%s", exec_path);
	snprintf(arg1, sizeof(arg1), "%s", kBluetoolSyncCfprefsdArg);
	char *spawn_argv[3] = { arg0, arg1, NULL };
	char *spawn_envp[4] = { env_home, env_user, env_path, NULL };

	pid_t pid = -1;
	int sp_rc = bt_posix_spawn(&pid, exec_path, NULL, NULL, spawn_argv, spawn_envp);
	if (sp_rc == ENOENT && strcmp(exec_path, kBluetoolDefaultExecPath) != 0) {
		exec_path = kBluetoolDefaultExecPath;
		snprintf(arg0, sizeof(arg0), "%s", exec_path);
		sp_rc = bt_posix_spawn(&pid, exec_path, NULL, NULL, spawn_argv, spawn_envp);
	}
	if (sp_rc != 0 || pid <= 0) {
		fprintf(stderr, "bluetool: posix_spawn(%s %s) failed: %s (%d)\n",
		    exec_path, kBluetoolSyncCfprefsdArg, strerror(sp_rc), sp_rc);
		return false;
	}

	int status = 0;
	for (unsigned i = 0; i < 100u && !g_stopping; i++) {
		pid_t r = waitpid(pid, &status, WNOHANG);
		if (r == pid) {
			return WIFEXITED(status) && WEXITSTATUS(status) == 0;
		}
		if (r < 0) {
			if (errno == EINTR) {
				continue;
			}
			return false;
		}
		usleep(10000);
	}
	(void)kill(pid, SIGKILL);
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
	}
	return false;
}

static void
ensure_bt_scan_debug_prefs(void)
{
	char cur[2048];
	bool need_write = true;

	int rfd = open(kMobileBtDebugPlistPath, O_RDONLY | O_CLOEXEC);
	if (rfd >= 0) {
		ssize_t got = read(rfd, cur, sizeof(cur) - 1u);
		close(rfd);
		if (got > 0) {
			cur[got] = '\0';
			need_write = bluetool_plist_needs_upgrade(cur);
		}
	}

	if (need_write) {
		int fd = open(kMobileBtDebugPlistTmpPath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
		if (fd < 0) {
			fprintf(stderr, "bluetool: open(%s) failed: %s\n",
			    kMobileBtDebugPlistTmpPath, strerror(errno));
		} else {
			size_t want = sizeof(kMobileBtDebugPlistXml) - 1u;
			ssize_t wr = write(fd, kMobileBtDebugPlistXml, want);
			(void)fchown(fd, 501, 501);
			(void)fchmod(fd, 0600);
			close(fd);
			if (wr == (ssize_t)want && rename(kMobileBtDebugPlistTmpPath, kMobileBtDebugPlistPath) == 0) {
				fprintf(stderr, "bluetool: upgraded MobileBluetooth.debug.plist to nested-dict schema\n");
			} else {
				(void)unlink(kMobileBtDebugPlistTmpPath);
			}
		}
	}

	if (bluetool_should_sync_cfprefsd(need_write)) {
		bool cf_ok = sync_bt_debug_prefs_via_cfprefsd();
		fprintf(stderr, "bluetool: cfprefsd sync (uid=501, posix_spawn nested scan overrides) -> %s\n",
		    cf_ok ? "ok" : "fallback-disk");
	}
}

/*
 * Wave-20 fast read-only plist integrity check on BT toggle ON / reset:
 * Zero disk writes and zero spawn/cfprefsd cost when the nested-dict schema is intact;
 * self-heals automatically if iOS restored or truncated MobileBluetooth.debug.plist.
 */
static void
ensure_bt_scan_debug_prefs_if_needed(void)
{
	char cur[2048];
	int rfd = open(kMobileBtDebugPlistPath, O_RDONLY | O_CLOEXEC);
	if (rfd >= 0) {
		ssize_t got = read(rfd, cur, sizeof(cur) - 1u);
		close(rfd);
		if (got > 0) {
			cur[got] = '\0';
			if (!bluetool_plist_needs_upgrade(cur)) {
				return;
			}
		}
	}
	ensure_bt_scan_debug_prefs();
}

static bool
read_bt_stats(char *buf, size_t cap)
{
	size_t len = cap > 0 ? cap - 1u : 0;
	if (len == 0) {
		return false;
	}
	if (sysctlbyname("hw.nx789j_bt_stats", buf, &len, NULL, 0) != 0) {
		buf[0] = '\0';
		return false;
	}
	buf[len < cap ? len : cap - 1u] = '\0';
	return true;
}

enum bt_wait_action {
	BT_ACT_READY = 0,       /* Already ready or sleep/off script: reply immediately */
	BT_ACT_DISABLED = 1,    /* s3(en=0) escape hatch: do NOT trigger ctl=1, fail closed */
	BT_ACT_WAIT_AUTO = 2,   /* state=idle/probing with s3(en=1): let nx789j-bt-auto wait for Wi-Fi */
	BT_ACT_TRIGGER_UP = 3,  /* state=off/error with s3(en=1): safe post-boot ctl=1 recovery */
};

static bool
bluetool_script_is_power_down(const char *script)
{
	return script != NULL &&
	    (strstr(script, "sleep") != NULL || strstr(script, "off") != NULL ||
	     strstr(script, "shutdown") != NULL || strstr(script, "powerdown") != NULL);
}

static enum bt_wait_action
bluetool_decide_action(const char *script, const char *stats)
{
	if (bluetool_script_is_power_down(script)) {
		return BT_ACT_READY;
	}
	if (stats == NULL || stats[0] == '\0') {
		return BT_ACT_DISABLED;
	}
	/* Respect nx789j_bt=0 escape hatch strictly: never write hw.nx789j_bt_ctl=1. */
	if (strstr(stats, "s3(en=0") != NULL) {
		return BT_ACT_DISABLED;
	}
	if (strstr(stats, "state=ready") != NULL) {
		return BT_ACT_READY;
	}
	/*
	 * While state=idle or state=probing under s3(en=1), nx789j-bt-auto is already
	 * waiting cleanly for Wi-Fi (nw_wifi_stats.stage >= 6) before raising BT_EN.
	 * Never preempt it with ctl=1!
	 */
	if (strstr(stats, "state=idle") != NULL || strstr(stats, "state=probing") != NULL) {
		return BT_ACT_WAIT_AUTO;
	}
	/* Only trigger ctl=1 when recovering from state=off or state=error. */
	if (strstr(stats, "state=off") != NULL || strstr(stats, "state=error") != NULL) {
		return BT_ACT_TRIGGER_UP;
	}
	return BT_ACT_WAIT_AUTO;
}

#define BT_AUDIO_ROUTE_SPEAKER          0u
#define BT_AUDIO_ROUTE_RECEIVER         1u
#define BT_AUDIO_ROUTE_BT_A2DP          2u
#define BT_AUDIO_ROUTE_BT_HFP           3u
#define BT_AUDIO_ROUTE_USBC             4u
#define BT_AUDIO_ROUTE_DEBOUNCE_TICKS   3u /* 3 * 250 ms = 750 ms glitch-free exit debounce */

struct bt_audio_link_state {
	uint32_t serving;
	uint32_t acl;
	uint32_t sco;
	uint32_t iso;
	uint32_t a2dp;
	uint32_t a2dp_codec;    /* 0=none, 1=SBC, 2=AAC, 3=other */
	uint32_t hfp_codec;     /* 0=none, 1=CVSD, 2=mSBC */
	uint32_t hint;          /* 0=local, 2=BT_A2DP, 3=BT_HFP */
	uint32_t acl_tx;
	uint32_t sco_tx;
	uint32_t a2dp_tx;
};

struct bt_route_fsm {
	uint32_t saved_local_route; /* BT_AUDIO_ROUTE_SPEAKER or BT_AUDIO_ROUTE_RECEIVER */
	uint32_t active_bt_route;   /* 0=local, 2=BT_A2DP, 3=BT_HFP */
	uint32_t exit_debounce;     /* consecutive ticks requesting downgrade / exit from BT */
	uint32_t pending_route;     /* target route waiting for debounce completion */
	uint32_t switches;
};

static bool
bt_parse_kv_u32(const char *s, const char *key, uint32_t *val_out)
{
	size_t klen;
	const char *p;

	if (s == NULL || key == NULL || val_out == NULL) {
		return false;
	}
	klen = strlen(key);
	p = s;
	while ((p = strstr(p, key)) != NULL) {
		if (p == s || p[-1] == ' ' || p[-1] == '\t') {
			const char *q = p + klen;
			uint32_t v = 0;
			bool any = false;

			while (*q >= '0' && *q <= '9') {
				uint32_t d = (uint32_t)(*q - '0');
				if (v > (0xffffffffu - d) / 10u) {
					v = 0xffffffffu;
				} else {
					v = v * 10u + d;
				}
				any = true;
				q++;
			}
			if (any) {
				*val_out = v;
				return true;
			}
		}
		p += klen;
	}
	return false;
}

static bool
bluetool_parse_bt_audio_link(const char *s, struct bt_audio_link_state *out)
{
	if (out == NULL) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	if (s == NULL || s[0] == '\0') {
		return false;
	}
	if (!bt_parse_kv_u32(s, "srv=", &out->serving)) {
		return false;
	}
	(void)bt_parse_kv_u32(s, "acl=", &out->acl);
	(void)bt_parse_kv_u32(s, "sco=", &out->sco);
	(void)bt_parse_kv_u32(s, "iso=", &out->iso);
	(void)bt_parse_kv_u32(s, "a2dp=", &out->a2dp);
	(void)bt_parse_kv_u32(s, "a2dp_codec=", &out->a2dp_codec);
	(void)bt_parse_kv_u32(s, "hfp_codec=", &out->hfp_codec);
	(void)bt_parse_kv_u32(s, "hint=", &out->hint);
	(void)bt_parse_kv_u32(s, "acl_tx=", &out->acl_tx);
	(void)bt_parse_kv_u32(s, "sco_tx=", &out->sco_tx);
	(void)bt_parse_kv_u32(s, "a2dp_tx=", &out->a2dp_tx);
	return true;
}

/*
 * Glitch-free BT A2DP/HFP audio route state machine (250 ms tick):
 *   - Unified priority matching RedwoodAudio: BT_HFP > USBC > BT_A2DP > RECEIVER > SPEAKER.
 *   - Immediate entry/upgrade into BT_A2DP or BT_HFP (0-tick) to prevent local speaker leak.
 *   - 3-tick (750 ms) debounce on BT_HFP -> BT_A2DP or BT -> LOCAL exit so track skips or
 *     brief eSCO renegotiation never pop back to speakers.
 *   - Immediate recovery to saved local route (SPEAKER or RECEIVER) if controller stops serving.
 */
static void
bluetool_bt_audio_route_step(struct bt_route_fsm *fsm, const struct bt_audio_link_state *link,
    uint32_t cur_sys_route, bool *apply_out, uint32_t *target_out)
{
	bool bt_serving = (link != NULL && link->serving != 0u);
	bool bt_hfp = bt_serving && (link->sco > 0u);
	bool bt_a2dp = bt_serving && (link->a2dp != 0u || link->hint == BT_AUDIO_ROUTE_BT_A2DP);
	uint32_t want;

	if (apply_out != NULL) {
		*apply_out = false;
	}
	if (target_out != NULL) {
		*target_out = cur_sys_route;
	}
	if (fsm == NULL) {
		return;
	}
	/* Respect USB-C audio unless HFP voice call takes top priority */
	if (cur_sys_route == BT_AUDIO_ROUTE_USBC && !bt_hfp) {
		fsm->active_bt_route = 0u;
		fsm->exit_debounce = 0u;
		return;
	}
	/*
	 * Wave-19 cross-component sync (RedwoodAudio 100 ms poll <-> BlueTool 250/2000 ms poll):
	 *   1. If RedwoodAudio already switched the kernel to BT_A2DP or BT_HFP before BlueTool
	 *      observed it, adopt that active BT route so a subsequent BT disconnect or downgrade
	 *      never leaves the kernel stranded on a dangling BT route with local amps/mic muted.
	 *   2. If BT is no longer active (!bt_hfp && !bt_a2dp) and the kernel is ALREADY on a local
	 *      route (e.g. an active VoLTE RECEIVER call or user-selected SPEAKER), adopt it cleanly
	 *      without clobbering RECEIVER back to a stale saved_local_route == SPEAKER.
	 */
	if (fsm->active_bt_route == 0u &&
	    (cur_sys_route == BT_AUDIO_ROUTE_BT_A2DP || cur_sys_route == BT_AUDIO_ROUTE_BT_HFP)) {
		fsm->active_bt_route = cur_sys_route;
	}
	if (!bt_hfp && !bt_a2dp &&
	    (cur_sys_route == BT_AUDIO_ROUTE_SPEAKER || cur_sys_route == BT_AUDIO_ROUTE_RECEIVER)) {
		fsm->saved_local_route = cur_sys_route;
		fsm->active_bt_route = 0u;
		fsm->exit_debounce = 0u;
		fsm->pending_route = cur_sys_route;
		return;
	}
	/* Remember user's active local route before BT takes ownership */
	if (fsm->active_bt_route == 0u &&
	    (cur_sys_route == BT_AUDIO_ROUTE_SPEAKER || cur_sys_route == BT_AUDIO_ROUTE_RECEIVER)) {
		fsm->saved_local_route = cur_sys_route;
	}

	if (bt_hfp) {
		want = BT_AUDIO_ROUTE_BT_HFP;
	} else if (bt_a2dp) {
		want = BT_AUDIO_ROUTE_BT_A2DP;
	} else {
		want = (fsm->saved_local_route == BT_AUDIO_ROUTE_RECEIVER) ?
		    BT_AUDIO_ROUTE_RECEIVER : BT_AUDIO_ROUTE_SPEAKER;
	}

	/* Fast entry / upgrade into BT_HFP or BT_A2DP */
	if (want == BT_AUDIO_ROUTE_BT_HFP) {
		fsm->exit_debounce = 0u;
		fsm->pending_route = want;
		fsm->active_bt_route = BT_AUDIO_ROUTE_BT_HFP;
		if (cur_sys_route != BT_AUDIO_ROUTE_BT_HFP) {
			if (apply_out != NULL) {
				*apply_out = true;
			}
			if (target_out != NULL) {
				*target_out = BT_AUDIO_ROUTE_BT_HFP;
			}
			fsm->switches++;
		}
		return;
	}
	if (want == BT_AUDIO_ROUTE_BT_A2DP &&
	    (fsm->active_bt_route == 0u ||
	     (fsm->active_bt_route == BT_AUDIO_ROUTE_BT_A2DP && cur_sys_route != BT_AUDIO_ROUTE_BT_A2DP))) {
		if (cur_sys_route == BT_AUDIO_ROUTE_SPEAKER || cur_sys_route == BT_AUDIO_ROUTE_RECEIVER) {
			fsm->saved_local_route = cur_sys_route;
		}
		fsm->exit_debounce = 0u;
		fsm->pending_route = want;
		fsm->active_bt_route = BT_AUDIO_ROUTE_BT_A2DP;
		if (cur_sys_route != BT_AUDIO_ROUTE_BT_A2DP) {
			if (apply_out != NULL) {
				*apply_out = true;
			}
			if (target_out != NULL) {
				*target_out = BT_AUDIO_ROUTE_BT_A2DP;
			}
			fsm->switches++;
		}
		return;
	}

	/* Downgrade (BT_HFP -> BT_A2DP) or exit (BT -> LOCAL) */
	if (fsm->active_bt_route != 0u && want != fsm->active_bt_route) {
		bool all_links_gone = (link == NULL || !bt_serving ||
		    (link->acl == 0u && link->sco == 0u && link->iso == 0u &&
		     link->a2dp == 0u && link->hint == 0u));
		if (all_links_gone) {
			/* Controller went down or all physical BT links disconnected: restore local route immediately */
			fsm->active_bt_route = 0u;
			fsm->exit_debounce = 0u;
			fsm->pending_route = want;
			if (cur_sys_route != want) {
				if (apply_out != NULL) {
					*apply_out = true;
				}
				if (target_out != NULL) {
					*target_out = want;
				}
				fsm->switches++;
			}
			return;
		}
		if (want == fsm->pending_route) {
			fsm->exit_debounce++;
		} else {
			fsm->pending_route = want;
			fsm->exit_debounce = 1u;
		}
		if (fsm->exit_debounce >= BT_AUDIO_ROUTE_DEBOUNCE_TICKS) {
			fsm->exit_debounce = 0u;
			fsm->active_bt_route = (want == BT_AUDIO_ROUTE_BT_A2DP ||
			    want == BT_AUDIO_ROUTE_BT_HFP) ? want : 0u;
			if (cur_sys_route != want) {
				if (apply_out != NULL) {
					*apply_out = true;
				}
				if (target_out != NULL) {
					*target_out = want;
				}
				fsm->switches++;
			}
		}
		return;
	}

	/* Settled */
	fsm->exit_debounce = 0u;
	fsm->pending_route = want;
}

/* ---- Pure Wave-20 bluetool fast-reconnect recovery helpers (host-testable, FP_ARITH=0) ---- */
static inline bool
bluetool_ctl_trigger_accepted(int sysctl_rc, bool is_ebusy)
{
	return sysctl_rc == 0 || (sysctl_rc != 0 && is_ebusy);
}

static inline uint32_t
bluetool_ready_wait_step_us(uint32_t poll_idx, bool triggered)
{
	/* First 10 polls after recovery trigger sample at 100 ms (vs 250 ms) for faster BT toggle ON. */
	return (triggered && poll_idx < 10u) ? 100000u : 250000u;
}

static bool
ensure_kernel_bt_ready(const char *script, char *diag_out, size_t diag_cap)
{
	char stats[1280];

	if (diag_out != NULL && diag_cap > 0) {
		diag_out[0] = '\0';
	}
	if (bluetool_script_is_power_down(script)) {
		return true;
	}

	if (!read_bt_stats(stats, sizeof(stats))) {
		if (diag_out != NULL && diag_cap > 0) {
			snprintf(diag_out, diag_cap, "sysctl hw.nx789j_bt_stats unavailable");
		}
		return false;
	}
	enum bt_wait_action act = bluetool_decide_action(script, stats);
	if (act == BT_ACT_READY) {
		return true;
	}
	if (act == BT_ACT_DISABLED) {
		fprintf(stderr, "bluetool: s3 disabled (nx789j_bt=0), skipping ctl=1\n");
		if (diag_out != NULL && diag_cap > 0) {
			snprintf(diag_out, diag_cap, "bt disabled via nx789j_bt=0");
		}
		return false;
	}

	bool triggered = false;
	unsigned idle_polls = 0;
	uint32_t waited_ms = 0u;
	if (act == BT_ACT_TRIGGER_UP) {
		int mode = 1;
		errno = 0;
		int rc = sysctlbyname("hw.nx789j_bt_ctl", NULL, NULL, &mode, sizeof(mode));
		int saved_err = (rc == 0) ? 0 : errno;
		triggered = bluetool_ctl_trigger_accepted(rc, saved_err == EBUSY);
		fprintf(stderr, "bluetool: recovery trigger hw.nx789j_bt_ctl=1 (rc=%d, errno=%d, accepted=%u)\n",
		    rc, saved_err, triggered ? 1u : 0u);
	} else {
		fprintf(stderr, "bluetool: waiting for nx789j-bt-auto post-Wi-Fi bring-up (<=45 s)\n");
	}

	/*
	 * Bounded wait <= 45 s (180 * 250 ms budget, aligned with bt_dev_open / bt_kctl_connect
	 * and bt_auto_bringup_thread 35 s Wi-Fi settle + firmware stream).
	 * If state remains idle for > 38 s (152 * 250 ms, e.g. Wi-Fi absent or auto hook delayed),
	 * issue one fallback hw.nx789j_bt_ctl=1 trigger while strictly respecting s3(en=0).
	 */
	for (unsigned i = 0; i < 180u && waited_ms < 45000u && !g_stopping; i++) {
		uint32_t step_us = bluetool_ready_wait_step_us(i, triggered);
		usleep(step_us);
		waited_ms += step_us / 1000u;
		if (!read_bt_stats(stats, sizeof(stats))) {
			break;
		}
		if (strstr(stats, "s3(en=0") != NULL) {
			if (diag_out != NULL && diag_cap > 0) {
				snprintf(diag_out, diag_cap, "bt disabled");
			}
			return false;
		}
		if (strstr(stats, "state=ready") != NULL) {
			fprintf(stderr, "bluetool: kernel QCC2072 ready after %u ms\n", waited_ms);
			return true;
		}
		if (strstr(stats, "state=idle") != NULL) {
			idle_polls++;
			/* Fallback trigger only after 38 s (152 * 250 ms) so Wi-Fi stage 6 always goes first */
			if (!triggered && idle_polls == 152u) {
				int mode = 1;
				errno = 0;
				int rc = sysctlbyname("hw.nx789j_bt_ctl", NULL, NULL, &mode, sizeof(mode));
				triggered = bluetool_ctl_trigger_accepted(rc, rc != 0 && errno == EBUSY);
				fprintf(stderr, "bluetool: idle fallback trigger hw.nx789j_bt_ctl=1 (rc=%d)\n", rc);
			}
		} else {
			idle_polls = 0;
		}
		if ((!triggered || waited_ms >= 1000u) &&
		    (strstr(stats, "state=error") != NULL || strstr(stats, "state=off") != NULL)) {
			fprintf(stderr, "bluetool: kernel QCC2072 stopped waiting (%s)\n", stats);
			if (diag_out != NULL && diag_cap > 0) {
				snprintf(diag_out, diag_cap, "kernel bt state=%s",
				    strstr(stats, "state=error") != NULL ? "error" : "off");
			}
			return false;
		}
	}
	if (diag_out != NULL && diag_cap > 0) {
		snprintf(diag_out, diag_cap, "timed out waiting for QCC2072 ready");
	}
	return false;
}

static void bt_route_notify_xpc_event(bool power_down);

static void
answer_message(xpc_object_t message)
{
	const char *id = xpc_dictionary_get_string(message, "kMsgId");
	xpc_object_t args = xpc_dictionary_get_value(message, "kMsgArgs");
	const char *script = (args != NULL && xpc_get_type(args) == XPC_TYPE_DICTIONARY) ?
	    xpc_dictionary_get_string(args, "script") : NULL;
	xpc_object_t reply = xpc_dictionary_create_reply(message);
	xpc_connection_t peer = xpc_dictionary_get_remote_connection(message);
	char diag[128];
	bool power_down = bluetool_script_is_power_down(script);

	if (!power_down) {
		ensure_bt_scan_debug_prefs_if_needed();
	}
	bool ready = ensure_kernel_bt_ready(script, diag, sizeof(diag));
	int64_t rc = ready ? 0 : -1;
	fprintf(stderr, "bluetool: %s script=%s ready=%u -> result=%lld manufacturer=15 (%s)\n",
	    id != NULL ? id : "(none)", script != NULL ? script : "(none)",
	    ready ? 1u : 0u, (long long)rc, diag[0] ? diag : "ok");

	if (reply != NULL && peer != NULL) {
		xpc_dictionary_set_int64(reply, "result", rc);
		xpc_dictionary_set_int64(reply, "manufacturer", 15); /* Broadcom SIG ID expected by iOS bluetoothd */
		xpc_dictionary_set_string(reply, "firmware", "Qualcomm QCC2072 ganges, managed by redwood_bt");
		xpc_dictionary_set_string(reply, "output", diag);
		xpc_connection_send_message(peer, reply);
		xpc_release(reply);
	} else if (reply != NULL) {
		xpc_release(reply);
	}
	if (ready) {
		bt_route_notify_xpc_event(power_down);
	}
}

static struct bt_route_fsm g_bt_route_fsm;
static dispatch_queue_t g_route_q;
static dispatch_source_t g_route_timer;
static uint32_t g_route_timer_ms = 250u;
static uint32_t g_route_reconn_boost = 0u;

/* ---- Pure v26 bluetool adaptive route-poll cadence (host-testable, FP_ARITH=0) ---- */
#define BT_ROUTE_POLL_ACTIVE_MS     250u
#define BT_ROUTE_POLL_IDLE_MS       2000u
#define BT_ROUTE_LEEWAY_ACTIVE_MS   50u
#define BT_ROUTE_LEEWAY_IDLE_MS     500u

static inline uint32_t
bluetool_route_poll_interval_ms(const struct bt_audio_link_state *lnk,
    const struct bt_route_fsm *fsm, uint32_t cur_route)
{
	if (lnk == NULL || fsm == NULL) {
		return BT_ROUTE_POLL_IDLE_MS;
	}
	bool link_active = (lnk->acl != 0u || lnk->sco != 0u || lnk->iso != 0u ||
	    lnk->a2dp != 0u || lnk->hint != 0u);
	bool route_active = (fsm->active_bt_route != 0u || fsm->exit_debounce != 0u ||
	    cur_route == BT_AUDIO_ROUTE_BT_A2DP || cur_route == BT_AUDIO_ROUTE_BT_HFP);
	return (link_active || route_active) ? BT_ROUTE_POLL_ACTIVE_MS : BT_ROUTE_POLL_IDLE_MS;
}

static inline uint32_t
bluetool_route_poll_leeway_ms(uint32_t interval_ms)
{
	return (interval_ms >= BT_ROUTE_POLL_IDLE_MS) ? BT_ROUTE_LEEWAY_IDLE_MS : BT_ROUTE_LEEWAY_ACTIVE_MS;
}
/* ---- End pure v26 bluetool adaptive route-poll cadence ---- */

/* Wave-20 fast-reconnect boost window (layered atop v26 without altering v26 invariants):
 * Keeps route polling at 250 ms for up to 4 s (16 ticks) after BT toggle ON / stack reset
 * so reconnecting headphones switch audio in <= 250 ms instead of waiting for a 2000 ms idle timer. */
#define BT_ROUTE_RECONN_BOOST_TICKS 16u

static inline uint32_t
bluetool_route_poll_interval_ms_w20(const struct bt_audio_link_state *lnk,
    const struct bt_route_fsm *fsm, uint32_t cur_route, uint32_t reconn_boost_ticks)
{
	if (reconn_boost_ticks > 0u) {
		return BT_ROUTE_POLL_ACTIVE_MS;
	}
	return bluetool_route_poll_interval_ms(lnk, fsm, cur_route);
}

static void
write_bt_audio_state_file(uint32_t route, const struct bt_audio_link_state *lnk)
{
	static const char kStatePath[] = "/tmp/redwood_bt_audio_state";
	static const char kStateTmp[] = "/tmp/.redwood_bt_audio_state.tmp";
	char buf[160];
	int n = snprintf(buf, sizeof(buf),
	    "route=%u srv=%u acl=%u sco=%u a2dp=%u a2dp_codec=%u hfp_codec=%u switches=%u\n",
	    route, lnk->serving, lnk->acl, lnk->sco, lnk->a2dp,
	    lnk->a2dp_codec, lnk->hfp_codec, g_bt_route_fsm.switches);
	if (n <= 0 || (size_t)n >= sizeof(buf)) {
		return;
	}
	int fd = open(kStateTmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0644);
	if (fd < 0) {
		return;
	}
	ssize_t wr = write(fd, buf, (size_t)n);
	close(fd);
	if (wr == (ssize_t)n) {
		(void)rename(kStateTmp, kStatePath);
	} else {
		(void)unlink(kStateTmp);
	}
}

/* Roll back optimistic FSM transition when sysctlbyname("hw.nx789j_audio_route") fails. */
static void
bluetool_bt_audio_route_commit(struct bt_route_fsm *fsm, const struct bt_route_fsm *prev, int sysctl_rc)
{
	if (fsm != NULL && prev != NULL && sysctl_rc != 0) {
		*fsm = *prev;
	}
}

static void
bt_audio_route_poll_tick(void)
{
	char link_buf[256];
	size_t link_len = sizeof(link_buf) - 1u;
	struct bt_audio_link_state lnk;
	uint32_t cur_route = BT_AUDIO_ROUTE_SPEAKER;
	size_t rlen = sizeof(cur_route);
	bool apply = false;
	uint32_t target = BT_AUDIO_ROUTE_SPEAKER;

	if (g_stopping) {
		return;
	}
	if (sysctlbyname("hw.nx789j_bt_audio_link", link_buf, &link_len, NULL, 0) != 0) {
		return;
	}
	link_buf[link_len < sizeof(link_buf) ? link_len : sizeof(link_buf) - 1u] = '\0';
	if (!bluetool_parse_bt_audio_link(link_buf, &lnk)) {
		return;
	}
	if (sysctlbyname("hw.nx789j_audio_route", &cur_route, &rlen, NULL, 0) != 0) {
		return;
	}
	struct bt_route_fsm prev_fsm = g_bt_route_fsm;
	bluetool_bt_audio_route_step(&g_bt_route_fsm, &lnk, cur_route, &apply, &target);
	if (apply) {
		int next_r = (int)target;
		int rc = sysctlbyname("hw.nx789j_audio_route", NULL, NULL, &next_r, sizeof(next_r));
		fprintf(stderr, "bluetool: bt audio route %u -> %u (a2dp=%u/%u sco=%u/%u rc=%d)\n",
		    cur_route, target, lnk.a2dp, lnk.a2dp_codec, lnk.sco, lnk.hfp_codec, rc);
		if (rc == 0) {
			cur_route = target;
			write_bt_audio_state_file(target, &lnk);
		} else {
			bluetool_bt_audio_route_commit(&g_bt_route_fsm, &prev_fsm, rc);
		}
	}
	if (g_route_reconn_boost > 0u) {
		g_route_reconn_boost--;
	}
	if (g_route_timer != NULL) {
		uint32_t want_ms = bluetool_route_poll_interval_ms_w20(&lnk, &g_bt_route_fsm,
		    cur_route, g_route_reconn_boost);
		if (want_ms != g_route_timer_ms) {
			uint32_t lw_ms = bluetool_route_poll_leeway_ms(want_ms);
			g_route_timer_ms = want_ms;
			dispatch_source_set_timer(g_route_timer,
			    dispatch_time(DISPATCH_TIME_NOW, (int64_t)want_ms * 1000000LL),
			    (uint64_t)want_ms * 1000000ULL, (uint64_t)lw_ms * 1000000ULL);
		}
	}
}

static void
bt_route_notify_xpc_event(bool power_down)
{
	if (g_route_q == NULL || g_stopping) {
		return;
	}
	dispatch_async(g_route_q, ^{
		if (g_stopping) {
			return;
		}
		if (power_down) {
			g_route_reconn_boost = 0u;
		} else {
			g_route_reconn_boost = BT_ROUTE_RECONN_BOOST_TICKS;
			if (g_route_timer != NULL && g_route_timer_ms != BT_ROUTE_POLL_ACTIVE_MS) {
				g_route_timer_ms = BT_ROUTE_POLL_ACTIVE_MS;
				dispatch_source_set_timer(g_route_timer,
				    dispatch_time(DISPATCH_TIME_NOW, (int64_t)BT_ROUTE_POLL_ACTIVE_MS * 1000000LL),
				    (uint64_t)BT_ROUTE_POLL_ACTIVE_MS * 1000000ULL,
				    (uint64_t)BT_ROUTE_LEEWAY_ACTIVE_MS * 1000000ULL);
			}
		}
		bt_audio_route_poll_tick();
	});
}

int
main(int argc, char **argv)
{
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_term_signal;
	sigemptyset(&sa.sa_mask);
	(void)sigaction(SIGTERM, &sa, NULL);
	(void)sigaction(SIGINT, &sa, NULL);

	if (bluetool_is_cfprefsd_helper_argv_w25(argc, (const char *const *)argv)) {
		_exit(run_cfprefsd_helper_mode());
	}
	if (argc > 0 && argv != NULL && argv[0] != NULL) {
		g_self_argv0 = argv[0];
	}

	setvbuf(stderr, NULL, _IOLBF, 0);
	ensure_bt_scan_debug_prefs();

	dispatch_queue_t xpc_q = dispatch_queue_create("com.redwood.bluetool.xpc", DISPATCH_QUEUE_SERIAL);
	xpc_connection_t listener = bt_listen_on("com.apple.BlueTool", xpc_q,
	    XPC_CONNECTION_MACH_SERVICE_LISTENER);
	if (listener == NULL) {
		fprintf(stderr, "bluetool: failed to bind mach service com.apple.BlueTool\n");
		return 1;
	}

	xpc_connection_set_event_handler(listener, ^(xpc_object_t peer) {
		xpc_type_t ptype = xpc_get_type(peer);
		if (ptype == XPC_TYPE_ERROR) {
			fprintf(stderr, "bluetool: listener xpc error\n");
			return;
		}
		if (ptype != XPC_TYPE_CONNECTION) {
			return;
		}
		xpc_connection_t conn = (xpc_connection_t)peer;
		if (xpc_q != NULL) {
			bt_set_target_queue(conn, xpc_q);
		}
		xpc_connection_set_event_handler(conn, ^(xpc_object_t message) {
			xpc_type_t mtype = xpc_get_type(message);
			if (mtype == XPC_TYPE_DICTIONARY) {
				answer_message(message);
			} else if (mtype == XPC_TYPE_ERROR) {
				xpc_connection_cancel(conn);
			}
		});
		xpc_connection_resume(conn);
	});
	xpc_connection_resume(listener);

	dispatch_queue_t route_q = dispatch_queue_create("com.redwood.bluetool.route", DISPATCH_QUEUE_SERIAL);
	g_route_q = route_q;
	if (route_q != NULL) {
		dispatch_source_t route_timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, route_q);
		if (route_timer != NULL) {
			g_route_timer = route_timer;
			g_route_timer_ms = BT_ROUTE_POLL_ACTIVE_MS;
			dispatch_source_set_timer(route_timer,
			    dispatch_time(DISPATCH_TIME_NOW, (int64_t)BT_ROUTE_POLL_ACTIVE_MS * 1000000LL),
			    (uint64_t)BT_ROUTE_POLL_ACTIVE_MS * 1000000ULL,
			    (uint64_t)BT_ROUTE_LEEWAY_ACTIVE_MS * 1000000ULL);
			dispatch_source_set_event_handler(route_timer, ^{
				bt_audio_route_poll_tick();
			});
			dispatch_resume(route_timer);
		}
	}

	fprintf(stderr, "bluetool: serving com.apple.BlueTool (NX789J QCC2072 Stage 3 + BT audio router)\n");
	dispatch_main();
}
