#!/usr/bin/env python3
"""Build & ad-hoc sign libredwood26_settings.dylib (Preferences companion dylib for NX789J iOS 26 / 23G90).

Loaded ONLY into Preferences (/Applications/Preferences.app/Preferences) via XNU's multi-group
kern.exec_inject (/etc/inject.conf '; /redwood/lib/libredwood26_settings.dylib Preferences').
Leaves libredwood26.dylib (t96) and libredwood26_t112.dylib (SpringBoard) 100% untouched.

Implements seven evidence-backed surgical hooks verified against 23G90__iPhone18,1 DSC,
StorageSettingsUI.bundle, and live trial-112/113 Preferences.app audits:
  1. NSURL nil-path crash guard (trial-113 P0-2):
     Fixes General -> iPhone Storage SIGABRT caused by SafariCore (0x1bab11e34) passing nil
     from sandbox_container_path_for_pid() into +[NSURL fileURLWithPath:nil isDirectory:YES].
  2. CarKit synchronous XPC short-circuit (trial-113 P1-1):
     Fixes Settings -> Notifications & General -> CarPlay hangs in CRPairedVehicleManager
     and CRCarKitServiceClient -performSynchronousServiceBlock:errorHandler: (0x1cafaa7b4).
  3. CoreData missing-NSXPCStore retry guard (trial-113 P1-2):
     Fixes Settings -> Screen Time main-thread usleep retry loop in STAdminPersistenceController
     when pruned com.apple.ScreenTimeAgent.persistence is unreachable.
  4. CoreBluetooth missing-bluetoothd fallback (trial-113 P0-3):
     Strictly dormant whenever /usr/sbin/bluetoothd is present; zero interference with real BT.
  5. SpaceAttribution real POSIX fallback (trial-114 Step 31B):
     Because com.apple.spaceattributiond has Disabled:True and requires APFS-only ioctls on
     /private/var (ramfs), hooks +[SASupport getDiskCapacity/getDiskUsed], SAVolumeSizer, and
     -[SAAppSizer startObservingWithScanOptions:updateHandler:] (ONLY when spaceattributiond
     is unreachable) to deliver real live statfs("/") + statfs("/private/var") capacity/usage
     and bounded POSIX lstat per-app sizes via SAAppSizerResults (status=0). Eliminates both
     "已使用 -1.1 GB/0 KB" and "无法载入 App 储存空间详细信息".
  6. StorageData real disk-space fallback (trial-114 Step 31B):
     Hooks -[STStorageDiskMonitor deviceSize] and -[STStorageDiskMonitor storageSpace] so
     placeholder queries never return 0 KB capacity or negative usedBytes.
  7. GeneralSettingsUI About fallback (trial-114 Step 31B):
     Hooks -[PSGAboutDataSource deviceName:] (fallback "iPhone" only if SCDynamicStore is empty)
     and -[PSGAboutDataSource _setValue:forSpecifierWithKey:] (fills real statfs capacity &
     available bytes whenever MobileGestalt DiskUsage returns 0 KB due to missing IOMedia disk0).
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
DEFAULT_OUT_DYLIB = BASE / "tmp_test/libredwood26_settings.dylib"
# v30 holds 13 surgical hooks + 35-entry bilingual zero-daemon Settings search catalog (raw ~88 KB, zlib ~19 KB)
MAX_ZLIB_BYTES = 24576
TARGET_ZLIB_BYTES = 20480

BUILD_ENV = os.environ.copy()
BUILD_ENV["PATH"] = (
    "/root/hakios-nx789j/host-bin:"
    "/opt/unixnu-linux/CommandLineTools/usr/bin:"
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

SETTINGS_FIX_T113_C = r'''/*
 * libredwood26_settings.dylib -- Preferences-only companion hooks for NX789J iOS 26 (23G90__iPhone18,1)
 * Trial-113 Step 31 + Trial-114 Step 31B:
 *   1. NSURL nil fileURLWithPath guard (fixes General -> Storage SIGABRT from SafariCore 0x1bab11e34)
 *   2. CarKit sync XPC short-circuit (fixes Notifications & CarPlay hang in CRCarKitServiceClient 0x1cafaa7b4)
 *   3. CoreData missing-NSXPCStore retry guard (fixes Screen Time usleep hang in STAdminPersistenceController 0x1ba995824)
 *   4. CoreBluetooth missing-bluetoothd fallback (strictly dormant whenever /usr/sbin/bluetoothd exists)
 *   5. SpaceAttribution POSIX sizer fallback (fixes "-1.1 GB/0 KB" & "无法载入 App 储存空间详细信息")
 *   6. StorageData STStorageDiskMonitor guard (never returns 0 KB total or negative usedBytes)
 *   7. GeneralSettingsUI PSGAboutDataSource guard (fills missing device name & real statfs capacity/available)
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define RW_SETTINGS_FALLBACK_DIR   "/private/var/mobile/Library/Caches/com.apple.Preferences"
#define RW_SETTINGS_ST_SERVICE     "com.apple.ScreenTimeAgent.persistence"
#define RW_SETTINGS_SA_SERVICE     "com.apple.spaceattributiond"
#define RW_SETTINGS_HM_SERVICE     "com.apple.HearingModeService"
#define RW_SETTINGS_CLOUDD_SERVICE "com.apple.cloudd"
#define RW_SETTINGS_CLOUDD_REAL_SERVICE "com.apple.cloudasset.cloudd"
#define RW_LA_ERROR_DOMAIN         "com.apple.LocalAuthentication"
#define RW_LA_POLICY_DEVICE_OWNER_AUTH 2L
#define RW_LA_ERR_PASSCODE_NOT_SET (-5L)
#define RW_LA_ERR_INVALID_CONTEXT  (-10L)
#define RW_MKB_LOCK_STATE_DISABLED 3
#define RW_SETTINGS_POWERLOG_SVC   "com.apple.powerlogHelperd.XPCService.xpc"
#define RW_SETTINGS_SKD_SVC        "com.apple.spotlightknowledged"
#define RW_SETTINGS_INDEX_SVC      "com.apple.spotlight.IndexAgent"
#define RW_SETTINGS_DEFAULT_NAME   "iPhone"
#define RW_SETTINGS_HM_BURST_MAX   3u
#define RW_SETTINGS_HM_COOLDOWN_NS (30ULL * 1000000000ULL)

#define RW_SIZER_MAX_APPS          120
#define RW_SIZER_MAX_DEPTH         4
#define RW_SIZER_MAX_ENTRIES_APP   1200
#define RW_SIZER_MAX_ENTRIES_TOTAL 16000

struct rw_disk_stats {
	uint64_t total_bytes;
	uint64_t used_bytes;
	uint64_t free_bytes;
	uint64_t system_bytes;
	uint64_t var_used_bytes;
};

/* ---- Pure decision & arithmetic helpers (shared verbatim with host ASan+UBSan unit tests) ---- */

static inline bool
rw_settings_is_preferences_process(const char *progname)
{
	return progname != NULL && strcmp(progname, "Preferences") == 0;
}

static inline bool
rw_settings_is_passwords_process(const char *progname)
{
	return progname != NULL && strcmp(progname, "Passwords") == 0;
}

static inline bool
rw_settings_is_target_process(const char *progname)
{
	return rw_settings_is_preferences_process(progname) ||
	       rw_settings_is_passwords_process(progname);
}

static inline bool
rw_settings_should_install_preferences_only_hooks(const char *progname)
{
	return rw_settings_is_preferences_process(progname);
}

static inline const char *
rw_settings_url_path_or_fallback(const char *path)
{
	if (path == NULL) {
		return RW_SETTINGS_FALLBACK_DIR;
	}
	return path;
}

static inline bool
rw_settings_looks_like_mach_service(const char *s)
{
	if (s == NULL) {
		return false;
	}
	return strncmp(s, "com.apple.", 10) == 0 && s[10] != '\0';
}

static inline bool
rw_settings_is_xpc_store_type(const char *store_type)
{
	if (store_type == NULL) {
		return false;
	}
	return strstr(store_type, "XPC") != NULL || strstr(store_type, "xpc") != NULL;
}

static inline bool
rw_settings_is_screentime_service(const char *service_name)
{
	if (service_name == NULL) {
		return false;
	}
	return strncmp(service_name, "com.apple.ScreenTimeAgent", 25) == 0;
}

static inline bool
rw_settings_is_financed_service(const char *service_name)
{
	if (service_name == NULL) {
		return false;
	}
	return strncmp(service_name, "com.apple.financed.", 19) == 0 && service_name[19] != '\0';
}

/*
 * Wave-101: Redirect disabled com.apple.financed.* NSXPCStore to a per-service writable WAL
 * SQLite file under RW_SETTINGS_FALLBACK_DIR instead of /dev/null or Code=4099.
 * Verified against 23G90 CoreData (-[NSSQLCore currentQueryGeneration] 0x185c34d68):
 * FinanceKit executes generational queries, which require SQLite WAL mode on a regular file
 * (SQLite on /dev/null throws NSInternalInconsistencyException "Unsupported feature in this configuration").
 */
static inline bool
rw_settings_xpc_store_should_redirect_sqlite(
    const char *store_type,
    const char *service_name,
    bool service_is_up)
{
	return !service_is_up &&
	       rw_settings_is_xpc_store_type(store_type) &&
	       rw_settings_is_financed_service(service_name);
}

static inline bool
rw_settings_financed_fallback_sqlite_path(
    const char *service_name,
    char *out_buf,
    size_t out_cap)
{
	const char *pfx = RW_SETTINGS_FALLBACK_DIR "/financed_";
	const char *sfx = ".sqlite";
	size_t pfx_len = strlen(pfx);
	size_t sfx_len = strlen(sfx);
	size_t pos = 0u;

	if (!rw_settings_is_financed_service(service_name) || out_buf == NULL ||
	    out_cap <= pfx_len + sfx_len + 1u) {
		if (out_buf != NULL && out_cap > 0u) {
			out_buf[0] = '\0';
		}
		return false;
	}
	memcpy(out_buf, pfx, pfx_len);
	pos = pfx_len;
	for (const char *p = service_name; *p != '\0' && pos + sfx_len + 1u < out_cap; p++) {
		unsigned char c = (unsigned char)*p;
		if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
		    (c >= '0' && c <= '9') || c == '-' || c == '_') {
			out_buf[pos++] = (char)c;
		} else {
			out_buf[pos++] = '_';
		}
	}
	memcpy(out_buf + pos, sfx, sfx_len + 1u);
	return true;
}

/*
 * Wave-101: SpaceAttribution daemon requires APFS-only ioctls; HFS+/HFSX /private/var
 * always requires the POSIX SAVolumeSizer/SAAppSizer fallback even if a Mach service responds.
 */
static inline bool
rw_settings_should_use_posix_storage(bool sa_service_up, const char *var_fstypename)
{
	if (!sa_service_up) {
		return true;
	}
	if (var_fstypename != NULL && strcmp(var_fstypename, "hfs") == 0) {
		return true;
	}
	return false;
}

/*
 * Wave-101: Real battery health capacity % and service state from SM8750 DSP kernel sysctls.
 * Verified against 23G90 BatteryUsageUI (0x23288): 0 = NORMAL_STATE, 1..6 & 11 = SERVICE_RECOMMENDED.
 */
static inline int
rw_settings_calc_battery_max_cap_pct(int32_t full_uah, int32_t design_uah)
{
	uint64_t num, pct;

	if (full_uah <= 0 || design_uah <= 0) {
		return -1;
	}
	num = (uint64_t)full_uah * 100ULL + ((uint64_t)design_uah / 2ULL);
	pct = num / (uint64_t)design_uah;
	if (pct < 1ULL) {
		return 1;
	}
	if (pct > 100ULL) {
		return 100;
	}
	return (int)pct;
}

static inline int
rw_settings_calc_battery_service_state(int max_cap_pct)
{
	if (max_cap_pct <= 0) {
		return -1;
	}
	return (max_cap_pct >= 80) ? 0 : 1;
}

/*
 * Verified against 23G90 BatteryUsageUI (+[BatteryUIResourceClass batteryDataUnavailable] 0x44998
 * and +[BatteryUIResourceClass getManagementState] 0x450a8):
 * batteryDataUnavailable returns YES (infinite 5s spinner) whenever getManagementState == 0.
 * Valid non-zero thermalmonitor states are 1 (Normal peak performance), 2, 3.
 */
static inline int
rw_settings_calc_battery_mgmt_state(int orig_state, int max_cap_pct)
{
	if (orig_state != 0) {
		return orig_state;
	}
	return (max_cap_pct > 0) ? 1 : 0;
}

/*
 * Decide whether an NSPersistentStoreDescription should fail fast instead of entering
 * CoreData's main-thread NSXPCStore usleep retry loop.
 */
static inline bool
rw_settings_xpc_store_should_block(
    const char *store_type,
    const char *service_name,
    const char *config_name,
    bool service_is_up,
    bool st_fallback_service_is_up)
{
	bool is_xpc = rw_settings_is_xpc_store_type(store_type);
	bool is_st = rw_settings_is_screentime_service(service_name);

	if (is_st) {
		return !service_is_up;
	}
	if (!is_xpc) {
		return false;
	}
	if (rw_settings_looks_like_mach_service(service_name)) {
		return !service_is_up;
	}
	if (config_name != NULL && strcmp(config_name, "Local") == 0) {
		return !st_fallback_service_is_up;
	}
	return false;
}

static inline bool
rw_settings_should_install_bt_fallback(bool bluetoothd_executable)
{
	return !bluetoothd_executable;
}

static inline uint64_t
rw_sat_add_u64(uint64_t a, uint64_t b)
{
	if (UINT64_MAX - a < b) {
		return UINT64_MAX;
	}
	return a + b;
}

/*
 * Combine real statfs("/") and statfs("/private/var") byte figures into strictly consistent,
 * overflow-safe, non-negative storage statistics (total == used + free, used <= total).
 */
static inline bool
rw_settings_compute_disk_stats(
    uint64_t root_total,
    uint64_t root_free,
    uint64_t var_total,
    uint64_t var_free,
    struct rw_disk_stats *out)
{
	uint64_t r_free, v_free, r_used, v_used, total, free_b;

	if (out == NULL) {
		return false;
	}
	r_free = root_free > root_total ? root_total : root_free;
	v_free = var_free > var_total ? var_total : var_free;
	r_used = root_total - r_free;
	v_used = var_total - v_free;

	total = rw_sat_add_u64(root_total, var_total);
	free_b = rw_sat_add_u64(r_free, v_free);
	if (free_b > total) {
		free_b = total;
	}

	out->total_bytes = total;
	out->free_bytes = free_b;
	out->used_bytes = total - free_b;
	out->system_bytes = r_used;
	out->var_used_bytes = v_used;
	return total > 0;
}

/*
 * Partition non-app used bytes cleanly into iOS System (com.apple.fakeapp.System) and
 * System Data (com.apple.fakeapp.SystemData) without integer underflow so the stacked
 * Storage gauge never overflows diskUsed.
 */
static inline void
rw_settings_compute_system_remainder(
    uint64_t total_used,
    uint64_t system_base,
    uint64_t apps_fixed,
    uint64_t apps_data,
    uint64_t *out_ios_fixed,
    uint64_t *out_sysdata)
{
	uint64_t apps_total = rw_sat_add_u64(apps_fixed, apps_data);
	uint64_t rem = total_used > apps_total ? (total_used - apps_total) : 0;
	uint64_t ios_b = system_base > apps_fixed ? (system_base - apps_fixed) : 0;

	if (ios_b > rem) {
		ios_b = rem;
	}
	if (out_ios_fixed != NULL) {
		*out_ios_fixed = ios_b;
	}
	if (out_sysdata != NULL) {
		*out_sysdata = rem - ios_b;
	}
}

/*
 * Detect empty/zero/placeholder capacity strings produced when MobileGestalt DiskUsage
 * fails to read kIOMediaSizeKey for disk0 (e.g., "0 KB", "Zero KB", "零 KB", "0 字节", "--").
 * Returns false for any valid positive size like "9.82 GB", "128 GB", "512 MB".
 */
static inline bool
rw_settings_is_empty_or_zero_capacity(const char *s)
{
	if (s == NULL || s[0] == '\0') {
		return true;
	}
	if (strcmp(s, "--") == 0 || strcmp(s, "N/A") == 0 || strcmp(s, "(null)") == 0) {
		return true;
	}
	/* Leading "0 " or exact "0" (e.g., "0 KB", "0 B", "0 bytes", "0 字节") */
	if (s[0] == '0' && (s[1] == '\0' || s[1] == ' ' || s[1] == '\xc2')) {
		return true;
	}
	/* English "Zero KB" / Chinese UTF-8 "零" (0xE9 0x9B 0xB6) */
	if (strncmp(s, "Zero", 4) == 0) {
		return true;
	}
	if ((unsigned char)s[0] == 0xE9 && (unsigned char)s[1] == 0x9B && (unsigned char)s[2] == 0xB6) {
		return true;
	}
	/* Negative values (e.g., "-1.1 GB") */
	if (s[0] == '-') {
		return true;
	}
	return false;
}

static inline bool
rw_settings_is_missing_device_name(const char *s)
{
	if (s == NULL || s[0] == '\0') {
		return true;
	}
	return strcmp(s, "(null)") == 0 || strcmp(s, "<null>") == 0;
}

static inline bool
rw_settings_is_valid_bundle_key_cstr(const char *bid)
{
	if (bid == NULL || bid[0] == '\0') {
		return false;
	}
	/* SAAppSizerResults appsDataInternal requires an NSString key (never NSSet) without commas */
	return strchr(bid, ',') == NULL;
}

typedef struct {
	uint64_t window_start_ns;
	uint32_t rapid_count;
	uint32_t suppressed_count;
} rw_settings_hm_retry_t;

static inline bool
rw_settings_hm_guard_enabled(const char *env_val)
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
rw_settings_hm_setup_allow(bool guard_enabled, bool service_available, uint64_t now_ns, rw_settings_hm_retry_t *st)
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
	    (now_ns - st->window_start_ns) >= RW_SETTINGS_HM_COOLDOWN_NS) {
		st->window_start_ns = now_ns;
		st->rapid_count = 1u;
		return true;
	}
	if (st->rapid_count < RW_SETTINGS_HM_BURST_MAX) {
		st->rapid_count++;
		return true;
	}
	st->suppressed_count++;
	return false;
}

static inline bool
rw_settings_wifi_fix_enabled(const char *env_val)
{
	return rw_settings_hm_guard_enabled(env_val);
}

/*
 * Wi-Fi details (i) hang guard (23G90 WiFiKit -[WFSettingsController initWithDetailsContext:appearanceProxy:]
 * 0x29cb753b4 -> _WiFiCloudSyncEngineIsRunning 0x29cae6d24 -> -[OTClique fetchUserControllableViewsSyncingEnabled:]):
 * On a non-SEP device, Octagon/OTClique keychain syncing is unavailable even when genuine
 * com.apple.cloudd + com.apple.cloudasset.cloudd are enabled for non-ADP Tier 1 iCloud.
 * Short-circuit unconditionally whenever fix_enabled is true so Wi-Fi details never stall
 * inside securityd's Octagon retry loop (retaining the legacy 3-arg helper for t113 tests).
 */
static inline bool
rw_settings_otclique_should_short_circuit(
    bool fix_enabled,
    bool cloudd_registered,
    bool cloudasset_registered)
{
	return fix_enabled && !(cloudd_registered && cloudasset_registered);
}

static inline bool
rw_settings_otclique_should_short_circuit_non_sep(bool fix_enabled)
{
	return fix_enabled;
}

/*
 * Wi-Fi Edit / Password reveal guard (23G90 WiFiKitUI -[WFAirportViewController editKnownNetworks] 0x29cc12400
 * & -[WFNetworkSettingsViewController tableView:didSelectRowAtIndexPath:] 0x29cc42fa0):
 * Without SEP/ACM, coreauthd returns LAErrorInvalidContext (-10) for LAPolicyDeviceOwnerAuthentication (2)
 * even when no device passcode is set (MKBGetDeviceLockState(NULL) == 3 / kMobileLockStateDisabled), whereas
 * stock iOS returns LAErrorPasscodeNotSet (-5). Only map -10 -> -5 when live MKB reports no passcode set;
 * fail-closed whenever a passcode exists or MKB is unavailable.
 */
static inline bool
rw_settings_la_should_map_passcode_not_set(
    bool fix_enabled,
    long policy,
    const char *err_domain,
    long err_code,
    int mkb_lock_state)
{
	if (!fix_enabled) {
		return false;
	}
	if (policy != RW_LA_POLICY_DEVICE_OWNER_AUTH) {
		return false;
	}
	if (err_code != RW_LA_ERR_INVALID_CONTEXT) {
		return false;
	}
	if (mkb_lock_state != RW_MKB_LOCK_STATE_DISABLED) {
		return false;
	}
	if (err_domain == NULL || strcmp(err_domain, RW_LA_ERROR_DOMAIN) != 0) {
		return false;
	}
	return true;
}

static inline bool
rw_settings_v29_fix_enabled(const char *env_val)
{
	return rw_settings_hm_guard_enabled(env_val);
}

/* Track 1A: BatteryUsageUI short-circuit only when powerlogHelperd XPC is absent. */
static inline bool
rw_settings_battery_should_short_circuit(bool fix_enabled, bool powerlog_helper_up)
{
	return fix_enabled && !powerlog_helper_up;
}

/* Track 2A-A: SpotlightSettingsController nil-plist fallback & OBPrivacy nil-title guard. */
static inline bool
rw_settings_spotlight_needs_nil_plist_fallback(bool specifiers_is_nil)
{
	return specifiers_is_nil;
}

static inline const char *
rw_settings_privacy_btn_title_or_empty(const char *title)
{
	return title != NULL ? title : "";
}

/* Track 2B (Wave 100): Disable semantic search when spotlightknowledged is absent,
 * but ONLY fall back to the 35-item static catalog if CoreSpotlight IndexAgent (searchd)
 * itself is absent. When searchd is up, native Settings.Host CoreSpotlight search handles
 * all 150 domains / 1,100+ deep-linked Settings entries (e.g. "使用真北", sub-toggles, apps).
 */
static inline bool
rw_settings_search_should_disable_semantic(bool fix_enabled, bool spotlightknowledged_up)
{
	return fix_enabled && !spotlightknowledged_up;
}

static inline bool
rw_settings_search_should_use_local_catalog(bool fix_enabled, bool index_agent_up, bool spotlightknowledged_up)
{
	(void)spotlightknowledged_up;
	return fix_enabled && !index_agent_up;
}

/* Parse trailing ":<count>" from SettingsHost marker like "23G90:zh_CN:2" -> true iff count > 0. */
static inline bool
rw_settings_marker_has_items(const char *val)
{
	const char *colon;
	unsigned long n = 0ul;

	if (val == NULL || val[0] == '\0') {
		return false;
	}
	colon = strrchr(val, ':');
	if (colon == NULL || colon[1] == '\0') {
		return false;
	}
	for (const char *p = colon + 1; *p != '\0'; p++) {
		if (*p < '0' || *p > '9') {
			return false;
		}
		if (n < 1000000ul) {
			n = n * 10ul + (unsigned long)(*p - '0');
		}
	}
	return n > 0ul;
}

/*
 * Wave-100 Settings search index drift self-heal decision:
 * If UserDefaults has >=20 non-empty lastIndexed_* domains yet CoreSpotlight actually holds
 * <10 domains for com.apple.Preferences (stale persistent plist markers after an index reset),
 * clear the stale markers once (rate-limited >=300s) so Settings.Host rebuilds all ~150 domains.
 */
static inline bool
rw_settings_search_index_needs_heal(
    bool fix_enabled,
    bool index_agent_up,
    size_t marked_nonempty_domains,
    size_t indexed_domains,
    int64_t now_sec,
    int64_t last_heal_sec)
{
	if (!fix_enabled || !index_agent_up) {
		return false;
	}
	if (marked_nonempty_domains < 20u) {
		return false;
	}
	if (indexed_domains >= 10u) {
		return false;
	}
	if (last_heal_sec > 0 && now_sec >= last_heal_sec && (now_sec - last_heal_sec) < 300) {
		return false;
	}
	return true;
}

static inline unsigned char
rw_ascii_tolower(unsigned char c)
{
	return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + 32u) : c;
}

static inline bool
rw_strcasestr_utf8_range(const char *hay, size_t hlen, const char *needle, size_t nlen)
{
	size_t i, j;

	if (hay == NULL || needle == NULL || nlen == 0u || nlen > hlen) {
		return false;
	}
	for (i = 0u; i + nlen <= hlen; i++) {
		for (j = 0u; j < nlen; j++) {
			if (rw_ascii_tolower((unsigned char)hay[i + j]) != rw_ascii_tolower((unsigned char)needle[j])) {
				break;
			}
		}
		if (j == nlen) {
			return true;
		}
	}
	return false;
}

/*
 * Flat zero-relocation UTF-8 catalog ("zh|sub|kw|url_tail|icon_tail\n"):
 * avoids 175+ arm64e DYLD_CHAINED_FIXUPS pointer entries and keeps dylib zlib < 16 KiB.
 */
static const char k_rw_settings_catalog_blob[] =
	"\xe6\x97\xa0\xe7\xba\xbf\xe5\xb1\x80\xe5\x9f\x9f\xe7\xbd\x91|\xe8\xae\xbe\xe7\xbd\xae|wifi wi-fi wlan \xe7\xbd\x91\xe7\xbb\x9c|WiFi|wifi\n"
	"\xe8\x93\x9d\xe7\x89\x99|\xe8\xae\xbe\xe7\xbd\xae|bluetooth bt|Bluetooth|bluetooth\n"
	"\xe8\x9c\x82\xe7\xaa\x9d\xe7\xbd\x91\xe7\xbb\x9c|\xe8\xae\xbe\xe7\xbd\xae|cellular 5g 4g sim \xe7\xa7\xbb\xe5\x8a\xa8\xe6\x95\xb0\xe6\x8d\xae|Cellular|cellular-settings\n"
	"\xe4\xb8\xaa\xe4\xba\xba\xe7\x83\xad\xe7\x82\xb9|\xe8\xae\xbe\xe7\xbd\xae|hotspot tether|PersonalHotspot|personal-hotspot\n"
	"VPN|\xe8\xae\xbe\xe7\xbd\xae|vpn \xe4\xbb\xa3\xe7\x90\x86 \xe7\xbd\x91\xe7\xbb\x9c|VPN|vpn\n"
	"\xe7\x94\xb5\xe6\xb1\xa0|\xe8\xae\xbe\xe7\xbd\xae|battery power \xe7\x94\xb5\xe9\x87\x8f \xe5\x85\x85\xe7\x94\xb5|Battery|battery\n"
	"\xe9\x80\x9a\xe7\x94\xa8|\xe8\xae\xbe\xe7\xbd\xae|general|General|gear\n"
	"\xe5\x85\xb3\xe4\xba\x8e\xe6\x9c\xac\xe6\x9c\xba|\xe9\x80\x9a\xe7\x94\xa8|about device model \xe5\x9e\x8b\xe5\x8f\xb7 \xe7\x89\x88\xe6\x9c\xac|General/About|gear\n"
	"iPhone \xe5\x82\xa8\xe5\xad\x98\xe7\xa9\xba\xe9\x97\xb4|\xe9\x80\x9a\xe7\x94\xa8|storage disk \xe5\xad\x98\xe5\x82\xa8 \xe5\xae\xb9\xe9\x87\x8f|General/STORAGE_MGMT|gear\n"
	"\xe8\xbd\xaf\xe4\xbb\xb6\xe6\x9b\xb4\xe6\x96\xb0|\xe9\x80\x9a\xe7\x94\xa8|software update ota \xe7\xb3\xbb\xe7\xbb\x9f|General/SOFTWARE_UPDATE_LINK|gear\n"
	"\xe9\x9a\x94\xe7\xa9\xba\xe6\x8a\x95\xe9\x80\x81|\xe9\x80\x9a\xe7\x94\xa8|airdrop|General/AIRDROP_LINK|gear\n"
	"\xe6\x97\xa5\xe6\x9c\x9f\xe4\xb8\x8e\xe6\x97\xb6\xe9\x97\xb4|\xe9\x80\x9a\xe7\x94\xa8|date time clock \xe6\x97\xb6\xe5\x8c\xba|General/DATE_AND_TIME|gear\n"
	"\xe9\x94\xae\xe7\x9b\x98|\xe9\x80\x9a\xe7\x94\xa8|keyboard input \xe8\xbe\x93\xe5\x85\xa5\xe6\xb3\x95|General/Keyboard|gear\n"
	"\xe8\xaf\xad\xe8\xa8\x80\xe4\xb8\x8e\xe5\x9c\xb0\xe5\x8c\xba|\xe9\x80\x9a\xe7\x94\xa8|language region locale \xe4\xb8\xad\xe6\x96\x87 english|General/INTERNATIONAL|gear\n"
	"\xe4\xbc\xa0\xe8\xbe\x93\xe6\x88\x96\xe8\xbf\x98\xe5\x8e\x9f iPhone|\xe9\x80\x9a\xe7\x94\xa8|reset restore \xe6\x8a\xb9\xe6\x8e\x89 \xe9\x87\x8d\xe7\xbd\xae|General/Reset|gear\n"
	"\xe6\x98\xbe\xe7\xa4\xba\xe4\xb8\x8e\xe4\xba\xae\xe5\xba\xa6|\xe8\xae\xbe\xe7\xbd\xae|display brightness dark \xe6\xb7\xb1\xe8\x89\xb2 \xe5\xb1\x8f\xe5\xb9\x95|Display|display\n"
	"\xe5\xa2\x99\xe7\xba\xb8|\xe8\xae\xbe\xe7\xbd\xae|wallpaper lockscreen \xe5\xa3\x81\xe7\xba\xb8 \xe9\x94\x81\xe5\xb1\x8f|Wallpaper|wallpaper\n"
	"\xe4\xb8\xbb\xe5\xb1\x8f\xe5\xb9\x95\xe4\xb8\x8e App \xe8\xb5\x84\xe6\xba\x90\xe5\xba\x93|\xe8\xae\xbe\xe7\xbd\xae|homescreen app library \xe6\xa1\x8c\xe9\x9d\xa2|HomeScreenAndAppLibrary|home-screen\n"
	"\xe6\x8e\xa7\xe5\x88\xb6\xe4\xb8\xad\xe5\xbf\x83|\xe8\xae\xbe\xe7\xbd\xae|control center \xe9\xa3\x8e\xe6\x89\x87|ControlCenter|control-center\n"
	"\xe9\x80\x9a\xe7\x9f\xa5|\xe8\xae\xbe\xe7\xbd\xae|notifications push \xe6\x8e\xa8\xe9\x80\x81|Notifications|notifications\n"
	"\xe5\xa3\xb0\xe9\x9f\xb3\xe4\xb8\x8e\xe8\xa7\xa6\xe6\x84\x9f|\xe8\xae\xbe\xe7\xbd\xae|sounds haptics audio \xe9\x9f\xb3\xe9\x87\x8f \xe9\x93\x83\xe5\xa3\xb0|Sounds|sound\n"
	"\xe4\xb8\x93\xe6\xb3\xa8\xe6\xa8\xa1\xe5\xbc\x8f|\xe8\xae\xbe\xe7\xbd\xae|focus dnd \xe5\x8b\xbf\xe6\x89\xb0|Focus|focus\n"
	"\xe5\xb1\x8f\xe5\xb9\x95\xe4\xbd\xbf\xe7\x94\xa8\xe6\x97\xb6\xe9\x97\xb4|\xe8\xae\xbe\xe7\xbd\xae|screen time|ScreenTime|screen-time\n"
	"\xe6\x90\x9c\xe7\xb4\xa2|\xe8\xae\xbe\xe7\xbd\xae|search spotlight \xe6\x9f\xa5\xe6\x89\xbe|Search|search\n"
	"\xe8\xbe\x85\xe5\x8a\xa9\xe5\x8a\x9f\xe8\x83\xbd|\xe8\xae\xbe\xe7\xbd\xae|accessibility voiceover \xe8\xa7\xa6\xe6\x8e\xa7|Accessibility|accessibility\n"
	"\xe9\x9a\x90\xe7\xa7\x81\xe4\xb8\x8e\xe5\xae\x89\xe5\x85\xa8\xe6\x80\xa7|\xe8\xae\xbe\xe7\xbd\xae|privacy security location \xe5\xae\x9a\xe4\xbd\x8d \xe6\x9d\x83\xe9\x99\x90|PrivacyAndSecurity|privacy\n"
	"\xe9\x9d\xa2\xe5\xae\xb9 ID \xe4\xb8\x8e\xe5\xaf\x86\xe7\xa0\x81|\xe8\xae\xbe\xe7\xbd\xae|passcode face id lock \xe5\xaf\x86\xe7\xa0\x81|Passcode|passcode\n"
	"\xe7\x9b\xb8\xe6\x9c\xba|\xe8\xae\xbe\xe7\xbd\xae|camera photo video \xe6\x8b\x8d\xe7\x85\xa7|Camera|camera\n"
	"App|\xe8\xae\xbe\xe7\xbd\xae|apps applications \xe5\xba\x94\xe7\x94\xa8|Apps|apps-on-iphone\n"
	"Apple \xe8\xb4\xa6\xe6\x88\xb7|\xe8\xae\xbe\xe7\xbd\xae|apple id account icloud \xe8\xb4\xa6\xe5\x8f\xb7|AppleAccount|account\n"
	"\xe5\xbe\x85\xe6\x9c\xba\xe6\x98\xbe\xe7\xa4\xba|\xe8\xae\xbe\xe7\xbd\xae|standby|StandBy|standby\n"
	"\xe6\x93\x8d\xe4\xbd\x9c\xe6\x8c\x89\xe9\x92\xae|\xe8\xae\xbe\xe7\xbd\xae|action button \xe6\x8c\x89\xe9\x94\xae|ActionButton|iphone-action-button\n"
	"\xe7\xb4\xa7\xe6\x80\xa5\xe8\x81\x94\xe7\xbb\x9c|\xe8\xae\xbe\xe7\xbd\xae|sos emergency|SOS|emergency-sos\n"
	"\xe5\xbc\x80\xe5\x8f\x91\xe8\x80\x85|\xe8\xae\xbe\xe7\xbd\xae|developer debug \xe8\xb0\x83\xe8\xaf\x95|Developer|developer-tools\n"
	"Siri|\xe8\xae\xbe\xe7\xbd\xae|siri \xe8\xaf\xad\xe9\x9f\xb3|Siri|search\n";

struct rw_search_span {
	const char *p[5];
	size_t n[5];
};

static inline bool
rw_settings_catalog_next(const char **cursor, struct rw_search_span *out)
{
	const char *cur = *cursor;
	const char *nl;
	int f;

	if (cur == NULL || *cur == '\0') {
		return false;
	}
	nl = strchr(cur, '\n');
	if (nl == NULL) {
		nl = cur + strlen(cur);
	}
	for (f = 0; f < 5; f++) {
		const char *bar = (f < 4) ? memchr(cur, '|', (size_t)(nl - cur)) : nl;
		if (bar == NULL) {
			*cursor = (*nl == '\n') ? nl + 1 : nl;
			return false;
		}
		out->p[f] = cur;
		out->n[f] = (size_t)(bar - cur);
		cur = (f < 4) ? bar + 1 : nl;
	}
	*cursor = (*nl == '\n') ? nl + 1 : nl;
	return true;
}

static inline bool
rw_settings_search_match_span(const char *query, const struct rw_search_span *sp)
{
	size_t nlen;

	if (query == NULL || sp == NULL) {
		return false;
	}
	while (*query == ' ' || *query == '\t') {
		query++;
	}
	nlen = strlen(query);
	while (nlen > 0u && (query[nlen - 1u] == ' ' || query[nlen - 1u] == '\t')) {
		nlen--;
	}
	if (nlen == 0u) {
		return false;
	}
	return rw_strcasestr_utf8_range(sp->p[0], sp->n[0], query, nlen) ||
	       rw_strcasestr_utf8_range(sp->p[2], sp->n[2], query, nlen) ||
	       rw_strcasestr_utf8_range(sp->p[1], sp->n[1], query, nlen);
}

static inline size_t
rw_settings_search_count_matches(const char *query)
{
	const char *cur = k_rw_settings_catalog_blob;
	struct rw_search_span sp;
	size_t cnt = 0u;

	while (rw_settings_catalog_next(&cur, &sp)) {
		if (rw_settings_search_match_span(query, &sp)) {
			cnt++;
		}
	}
	return cnt;
}

#define RW_SETTINGS_MH_BUNDLE 8u
#define RW_SET_IMG_NONE       0u
#define RW_SET_IMG_WIFI       1u
#define RW_SET_IMG_HM         2u
#define RW_SET_IMG_V29        4u
#define RW_SET_IMG_CORE       8u

static inline bool
rw_settings_verbose_enabled(const char *env_val)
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
rw_settings_should_emit_hook_log(bool verbose)
{
	return verbose;
}

static inline bool
rw_in_zlist(const char *s, const char *zlist)
{
	if (s == NULL || s[0] == '\0') {
		return false;
	}
	for (const char *p = zlist; *p != '\0'; p += strlen(p) + 1u) {
		if (strcmp(s, p) == 0) {
			return true;
		}
	}
	return false;
}

static inline unsigned
rw_settings_image_action(
    bool in_register,
    bool is_prefs,
    bool wifi_done,
    bool hm_done,
    bool v29_done,
    bool core_done,
    uint32_t filetype,
    bool has_dylib_id,
    const char *base_name)
{
	static const char k_wifi_pw[] = "OctagonTrust\0Security\0LocalAuthentication\0";
	static const char k_wifi_ui[] = "WiFiKit\0WiFiKitUI\0";
	static const char k_hm[] = "HearingModeService\0PersonalAudio\0HearingCore\0HearingUtilities\0";
	static const char k_v29[] = "BatteryUsageUI\0PowerUI\0BatteryCenterUI\0SpotlightSettings\0OnBoardingKit\0CoreSpotlight\0SearchSettings\0";
	static const char k_core[] = "CarKit\0CoreData\0CoreBluetooth\0SpaceAttribution\0StorageData\0StorageSettings\0StorageSettingsUI\0GeneralSettingsUI\0Preferences\0";
	unsigned act = RW_SET_IMG_NONE;

	if (in_register) {
		return RW_SET_IMG_NONE;
	}
	if (!is_prefs) {
		if (wifi_done) {
			return RW_SET_IMG_NONE;
		}
		if (filetype == RW_SETTINGS_MH_BUNDLE ||
		    (has_dylib_id && rw_in_zlist(base_name, k_wifi_pw))) {
			return RW_SET_IMG_WIFI;
		}
		return RW_SET_IMG_NONE;
	}
	if (wifi_done && hm_done && v29_done && core_done) {
		return RW_SET_IMG_NONE;
	}
	if (filetype == RW_SETTINGS_MH_BUNDLE) {
		if (!wifi_done) act |= RW_SET_IMG_WIFI;
		if (!hm_done) act |= RW_SET_IMG_HM;
		if (!v29_done) act |= RW_SET_IMG_V29;
		if (!core_done) act |= RW_SET_IMG_CORE;
		return act;
	}
	if (!has_dylib_id || base_name == NULL || base_name[0] == '\0') {
		return RW_SET_IMG_NONE;
	}
	if (!wifi_done && (rw_in_zlist(base_name, k_wifi_pw) || rw_in_zlist(base_name, k_wifi_ui))) {
		act |= RW_SET_IMG_WIFI;
	}
	if (!hm_done && rw_in_zlist(base_name, k_hm)) {
		act |= RW_SET_IMG_HM;
	}
	if (!v29_done && rw_in_zlist(base_name, k_v29)) {
		act |= RW_SET_IMG_V29;
	}
	if (!core_done && rw_in_zlist(base_name, k_core)) {
		act |= RW_SET_IMG_CORE;
	}
	return act;
}

#ifndef RW_SETTINGS_HOST_TEST

#include <Block.h>
#include <CoreFoundation/CoreFoundation.h>
#include <dirent.h>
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
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *pool);

static pthread_mutex_t g_hook_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile int g_active;
static volatile int g_hooked_nsurl;
static volatile int g_hooked_nsbundle;
static volatile int g_hooked_carkit_mgr;
static volatile int g_hooked_carkit_cli;
static volatile int g_hooked_coredata;
static volatile int g_hooked_cbxpc;
static volatile int g_hooked_sa_support;
static volatile int g_hooked_sa_vol;
static volatile int g_hooked_sa_sizer;
static volatile int g_hooked_st_disk;
static volatile int g_hooked_about;
static volatile int g_hooked_hm_client;
static volatile int g_hooked_pahms;
static volatile int g_hooked_otclique;
static volatile int g_hooked_lacontext;
static volatile int g_hooked_battery;
static volatile int g_hooked_batt_health;
static volatile int g_hooked_spotlight_ui;
static volatile int g_hooked_obprivacy;
static volatile int g_hooked_cs_query;
static volatile int g_hm_svc_cache;
static volatile int g_log_hm_client;
static volatile int g_log_pahms;
static volatile int g_log_otclique;
static volatile int g_log_la_map_cnt;
static volatile int g_log_battery;
static volatile int g_log_spotlight_ui;
static volatile int g_log_spotlight_bundle;
static volatile int g_log_cs_query;
static bool g_is_preferences_app;
static bool g_hm_guard_enabled = true;
static bool g_wifi_settings_fix_enabled = true;
static bool g_v29_fix_enabled = true;
static pthread_mutex_t g_hm_retry_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_resolve_lock = PTHREAD_MUTEX_INITIALIZER;
static rw_settings_hm_retry_t g_hm_retry_state;
static volatile int g_dyld_async_pending;
static volatile int g_in_add_image_register;
static volatile int g_hooks_installed_total;
static volatile int g_search_heal_scheduled;
static pthread_mutex_t g_search_heal_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_settings_verbose;

static volatile int g_log_nsurl_cnt;
static volatile int g_log_carkit_cnt;
static volatile int g_log_st_cnt;
static volatile int g_log_bt_cnt;
static volatile int g_log_storage_cnt;
static volatile int g_log_about_cnt;

static IMP g_orig_url_cls_with_dir;
static IMP g_orig_url_cls_no_dir;
static IMP g_orig_url_init_with_dir;
static IMP g_orig_url_init_no_dir;
static IMP g_orig_bundle_load_err;
static IMP g_orig_bundle_load;
static IMP g_orig_psc_add_store;
static IMP g_orig_psc_add_type;
static IMP g_orig_sa_get_cap;
static IMP g_orig_sa_get_used;
static IMP g_orig_sa_vol_opts;
static IMP g_orig_sa_vol_simple;
static IMP g_orig_sa_start_opts;
static IMP g_orig_sa_start_simple;
static IMP g_orig_st_device_size;
static IMP g_orig_st_storage_space;
static IMP g_orig_about_dev_name;
static IMP g_orig_about_set_dev_name;
static IMP g_orig_about_set_val;
static IMP g_orig_hm_ensure_xpc;
static IMP g_orig_pahms_setup;
static IMP g_orig_otclique_fetch_sync;
static IMP g_orig_la_eval_opts_reply;
static IMP g_orig_la_eval_reason_reply;
static IMP g_orig_la_can_eval_err;
static IMP g_orig_la_eval_opts_err;
static IMP g_orig_bui_query_backend;
static IMP g_orig_bui_run_query;
static IMP g_orig_bui_genuine_status;
static IMP g_orig_bui_max_cap;
static IMP g_orig_bui_service_state;
static IMP g_orig_bui_service_flags;
static IMP g_orig_bui_mgmt_state;
static IMP g_orig_bhui_get_info;
static IMP g_orig_spot_load_spec;
static IMP g_orig_oblink_title;
static IMP g_orig_obflow_title;
static IMP g_orig_cs_disable_sem;
static IMP g_orig_cs_init_uq;
static IMP g_orig_cs_init_q;
static IMP g_orig_cs_start;
static char k_rw_cs_qstr_key;

static void say(const char *format, ...) __attribute__((format(printf, 1, 2)));
static void say_v(const char *format, va_list ap);
static void say_hook(const char *format, ...) __attribute__((format(printf, 1, 2)));

static void
say_v(const char *format, va_list ap)
{
	char line[384];
	int n, console;

	n = vsnprintf(line, sizeof(line), format, ap);
	if (n <= 0) {
		return;
	}
	if (n >= (int)sizeof(line)) {
		n = (int)sizeof(line) - 1;
	}
	{
		ssize_t wr;
		do {
			wr = write(2, line, (size_t)n);
		} while (wr < 0 && errno == EINTR);
		(void)wr;
	}
	do {
		console = open("/dev/console", O_WRONLY | O_APPEND | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
	} while (console < 0 && errno == EINTR);
	if (console >= 0) {
		ssize_t wr;
		do {
			wr = write(console, line, (size_t)n);
		} while (wr < 0 && errno == EINTR);
		(void)wr;
		(void)close(console);
	}
}

static void
say(const char *format, ...)
{
	va_list ap;

	va_start(ap, format);
	say_v(format, ap);
	va_end(ap);
}

static void
say_hook(const char *format, ...)
{
	va_list ap;

	if (!rw_settings_should_emit_hook_log(g_settings_verbose)) {
		return;
	}
	va_start(ap, format);
	say_v(format, ap);
	va_end(ap);
}

static int
rw_hook_inst(Class cls, const char *sel_name, IMP repl, IMP *orig)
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

static int
rw_hook_cls(Class cls, const char *sel_name, IMP repl, IMP *orig)
{
	Method m = cls != Nil ? class_getClassMethod(cls, sel_registerName(sel_name)) : NULL;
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

static bool
rw_nsstring_to_cstr(id obj, char *buf, size_t cap)
{
	CFStringRef cfs;

	if (obj == nil || buf == NULL || cap == 0) {
		return false;
	}
	if (CFGetTypeID((CFTypeRef)obj) != CFStringGetTypeID()) {
		return false;
	}
	cfs = (CFStringRef)obj;
	return CFStringGetCString(cfs, buf, (CFIndex)cap, kCFStringEncodingUTF8) != false;
}

static id
rw_make_xpc_invalid_error(void)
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
rw_make_empty_set(void)
{
	Class set_cls = objc_getClass("NSSet");

	if (set_cls == Nil) {
		return nil;
	}
	return ((id (*)(id, SEL))objc_msgSend)((id)set_cls, sel_registerName("set"));
}

static id
rw_format_byte_count(uint64_t bytes)
{
	Class fmt_cls = objc_getClass("NSByteCountFormatter");

	if (fmt_cls == Nil) {
		return nil;
	}
	/* countStyle 0 = NSByteCountFormatterCountStyleFile (base-10 decimal GB/MB on iOS) */
	return ((id (*)(id, SEL, long long, long))objc_msgSend)(
	    (id)fmt_cls,
	    sel_registerName("stringFromByteCount:countStyle:"),
	    (long long)bytes,
	    0L);
}

typedef kern_return_t (*rw_bootstrap_lookup_fn)(mach_port_t, const char *, mach_port_t *);

static bool
rw_mach_service_available(const char *svc_name)
{
	static rw_bootstrap_lookup_fn fn_lookup;
	static int resolved;
	mach_port_t bp = MACH_PORT_NULL;
	mach_port_t sp = MACH_PORT_NULL;
	kern_return_t kr;
	bool ok = false;

	if (svc_name == NULL || svc_name[0] == '\0') {
		return false;
	}
	if (!__atomic_load_n(&resolved, __ATOMIC_ACQUIRE)) {
		pthread_mutex_lock(&g_resolve_lock);
		if (!__atomic_load_n(&resolved, __ATOMIC_RELAXED)) {
			rw_bootstrap_lookup_fn p = (rw_bootstrap_lookup_fn)dlsym(RTLD_DEFAULT, "bootstrap_look_up");
			__atomic_store_n(&fn_lookup, p, __ATOMIC_RELEASE);
			__atomic_store_n(&resolved, 1, __ATOMIC_RELEASE);
		}
		pthread_mutex_unlock(&g_resolve_lock);
	}
	rw_bootstrap_lookup_fn lookup_fn = __atomic_load_n(&fn_lookup, __ATOMIC_ACQUIRE);
	if (lookup_fn == NULL) {
		return false;
	}
	kr = task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &bp);
	if (kr != KERN_SUCCESS || bp == MACH_PORT_NULL) {
		return false;
	}
	kr = lookup_fn(bp, svc_name, &sp);
	if (kr == KERN_SUCCESS && sp != MACH_PORT_NULL) {
		ok = true;
		(void)mach_port_deallocate(mach_task_self(), sp);
	}
	(void)mach_port_deallocate(mach_task_self(), bp);
	return ok;
}

static void
rw_ensure_fallback_dir(void)
{
	(void)mkdir("/private/var/mobile/Library/Caches", 0755);
	(void)mkdir(RW_SETTINGS_FALLBACK_DIR, 0755);
}

static bool
rw_query_live_disk_stats(struct rw_disk_stats *out)
{
	struct statfs sf_root, sf_var;
	uint64_t r_tot = 0, r_free = 0, v_tot = 0, v_free = 0;

	if (statfs("/", &sf_root) == 0 && sf_root.f_bsize > 0) {
		r_tot = (uint64_t)sf_root.f_blocks * (uint64_t)sf_root.f_bsize;
		r_free = (uint64_t)sf_root.f_bavail * (uint64_t)sf_root.f_bsize;
	}
	if (statfs("/private/var", &sf_var) == 0 && sf_var.f_bsize > 0) {
		v_tot = (uint64_t)sf_var.f_blocks * (uint64_t)sf_var.f_bsize;
		v_free = (uint64_t)sf_var.f_bavail * (uint64_t)sf_var.f_bsize;
	}
	return rw_settings_compute_disk_stats(r_tot, r_free, v_tot, v_free, out);
}

static uint64_t
rw_dir_size_bounded(const char *path, int depth, int *app_budget, int *total_budget)
{
	struct stat st;
	DIR *dir;
	struct dirent *de;
	uint64_t total = 0;
	char child[1024];

	if (path == NULL || path[0] == '\0' || depth > RW_SIZER_MAX_DEPTH) {
		return 0;
	}
	if (*app_budget <= 0 || *total_budget <= 0) {
		return 0;
	}
	if (lstat(path, &st) != 0) {
		return 0;
	}
	(*app_budget)--;
	(*total_budget)--;
	if (S_ISREG(st.st_mode)) {
		return st.st_size > 0 ? (uint64_t)st.st_size : 0;
	}
	if (!S_ISDIR(st.st_mode)) {
		return 0;
	}
	int dfd;
	do {
		dfd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	} while (dfd < 0 && errno == EINTR);
	if (dfd < 0) {
		return 0;
	}
	dir = fdopendir(dfd);
	if (dir == NULL) {
		close(dfd);
		return 0;
	}
	int base_fd = dirfd(dir);
	while (base_fd >= 0 && *app_budget > 0 && *total_budget > 0 && (de = readdir(dir)) != NULL) {
		if (de->d_name[0] == '.' &&
		    (de->d_name[1] == '\0' || (de->d_name[1] == '.' && de->d_name[2] == '\0'))) {
			continue;
		}
		if (fstatat(base_fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
			continue;
		}
		(*app_budget)--;
		(*total_budget)--;
		if (S_ISREG(st.st_mode)) {
			if (st.st_size > 0) {
				total = rw_sat_add_u64(total, (uint64_t)st.st_size);
			}
		} else if (S_ISDIR(st.st_mode) && depth < RW_SIZER_MAX_DEPTH) {
			int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
			if (n > 0 && n < (int)sizeof(child)) {
				total = rw_sat_add_u64(total, rw_dir_size_bounded(child, depth + 1, app_budget, total_budget));
			}
		}
	}
	closedir(dir);
	return total;
}

/* ---- 1. NSURL nil-path guard (trial-113 P0-2 Storage SIGABRT) ---- */

static id
rw_guard_nil_path(id path)
{
	if (path != nil) {
		return path;
	}
	rw_ensure_fallback_dir();
	if (__atomic_fetch_add(&g_log_nsurl_cnt, 1, __ATOMIC_RELAXED) < 3) {
		say("[redwood26-settings] guarded nil NSURL file path -> %s\n", RW_SETTINGS_FALLBACK_DIR);
	}
	return (id)CFSTR(RW_SETTINGS_FALLBACK_DIR);
}

static id
rw_nsurl_fileURLWithPath_isDirectory(id self, SEL _cmd, id path, BOOL is_dir)
{
	typedef id (*fn_t)(id, SEL, id, BOOL);
	IMP orig = __atomic_load_n(&g_orig_url_cls_with_dir, __ATOMIC_ACQUIRE);
	id safe = rw_guard_nil_path(path);
	return orig != NULL ? ((fn_t)orig)(self, _cmd, safe, is_dir) : nil;
}

static id
rw_nsurl_fileURLWithPath(id self, SEL _cmd, id path)
{
	typedef id (*fn_t)(id, SEL, id);
	IMP orig = __atomic_load_n(&g_orig_url_cls_no_dir, __ATOMIC_ACQUIRE);
	id safe = rw_guard_nil_path(path);
	return orig != NULL ? ((fn_t)orig)(self, _cmd, safe) : nil;
}

static id
rw_nsurl_initFileURLWithPath_isDirectory(id self, SEL _cmd, id path, BOOL is_dir)
{
	typedef id (*fn_t)(id, SEL, id, BOOL);
	IMP orig = __atomic_load_n(&g_orig_url_init_with_dir, __ATOMIC_ACQUIRE);
	id safe = rw_guard_nil_path(path);
	return orig != NULL ? ((fn_t)orig)(self, _cmd, safe, is_dir) : nil;
}

static id
rw_nsurl_initFileURLWithPath(id self, SEL _cmd, id path)
{
	typedef id (*fn_t)(id, SEL, id);
	IMP orig = __atomic_load_n(&g_orig_url_init_no_dir, __ATOMIC_ACQUIRE);
	id safe = rw_guard_nil_path(path);
	return orig != NULL ? ((fn_t)orig)(self, _cmd, safe) : nil;
}

/* ---- 2. CarKit synchronous XPC short-circuit (trial-113 P1-1 Notifications hang) ---- */

static void
rw_carkit_fetch_vehicles_completion(id self, SEL _cmd, id completion)
{
	(void)self;
	(void)_cmd;
	if (__atomic_fetch_add(&g_log_carkit_cnt, 1, __ATOMIC_RELAXED) < 3) {
		say("[redwood26-settings] CarKit vehicle fetch -> immediate empty NSSet\n");
	}
	if (completion != nil) {
		void (^cb)(id, id) = (void (^)(id, id))completion;
		cb(rw_make_empty_set(), nil);
	}
}

static void
rw_carkit_perform_sync_block(id self, SEL _cmd, id service_block, id error_handler)
{
	(void)self;
	(void)_cmd;
	(void)service_block;
	if (__atomic_fetch_add(&g_log_carkit_cnt, 1, __ATOMIC_RELAXED) < 3) {
		say("[redwood26-settings] CRCarKitServiceClient sync XPC -> immediate fail-fast\n");
	}
	if (error_handler != nil) {
		void (^eh)(id) = (void (^)(id))error_handler;
		eh(rw_make_xpc_invalid_error());
	}
}

/* ---- 3. CoreData missing-NSXPCStore retry guard (trial-113 P1-2 Screen Time hang) ---- */

static void
rw_extract_store_service_name(id desc, char *svc_buf, size_t svc_cap)
{
	SEL sel_opts = sel_registerName("options");
	id opts;
	id vals;
	unsigned long count, i;

	svc_buf[0] = '\0';
	if (desc == nil || !rw_responds(desc, sel_opts)) {
		return;
	}
	opts = ((id (*)(id, SEL))objc_msgSend)(desc, sel_opts);
	if (opts == nil) {
		return;
	}
	if (rw_responds(opts, sel_registerName("objectForKey:"))) {
		id exact = ((id (*)(id, SEL, id))objc_msgSend)(
		    opts, sel_registerName("objectForKey:"), (id)CFSTR("NSXPCStoreServiceName"));
		if (exact != nil && rw_nsstring_to_cstr(exact, svc_buf, svc_cap) && svc_buf[0] != '\0') {
			return;
		}
	}
	if (!rw_responds(opts, sel_registerName("allValues"))) {
		return;
	}
	vals = ((id (*)(id, SEL))objc_msgSend)(opts, sel_registerName("allValues"));
	if (vals == nil || !rw_responds(vals, sel_registerName("count"))) {
		return;
	}
	count = ((unsigned long (*)(id, SEL))objc_msgSend)(vals, sel_registerName("count"));
	for (i = 0; i < count && i < 64; i++) {
		id v = ((id (*)(id, SEL, unsigned long))objc_msgSend)(vals, sel_registerName("objectAtIndex:"), i);
		char tmp[160];
		if (!rw_nsstring_to_cstr(v, tmp, sizeof(tmp))) {
			continue;
		}
		if (rw_settings_is_screentime_service(tmp)) {
			strncpy(svc_buf, tmp, svc_cap - 1);
			svc_buf[svc_cap - 1] = '\0';
			return;
		}
		if (svc_buf[0] == '\0' && rw_settings_looks_like_mach_service(tmp)) {
			strncpy(svc_buf, tmp, svc_cap - 1);
			svc_buf[svc_cap - 1] = '\0';
		}
	}
}

static const char k_rw_financed_strip_keys[] =
	"NSXPCStoreServiceName\0"
	"NSXPCStoreDaemonize\0"
	"NSXPCStorePostUpdateNotificationsKey\0"
	"NSPersistentStoreRemoteChangeNotificationOptionKey\0"
	"NSPersistentStoreRemoteChangeNotificationPostOptionKey\0"
	"NSReadOnlyPersistentStoreOption\0";

static void
rw_set_bool_if_responds(id obj, const char *sel_name, BOOL val)
{
	SEL sel = sel_registerName(sel_name);

	if (obj != nil && rw_responds(obj, sel)) {
		((void (*)(id, SEL, BOOL))objc_msgSend)(obj, sel, val);
	}
}

static id
rw_make_financed_fallback_url(const char *svc_buf, char *db_path, size_t db_cap)
{
	Class url_cls;
	CFStringRef path_cf;
	id db_url;

	if (!rw_settings_financed_fallback_sqlite_path(svc_buf, db_path, db_cap)) {
		return nil;
	}
	rw_ensure_fallback_dir();
	url_cls = objc_getClass("NSURL");
	if (url_cls == Nil) {
		return nil;
	}
	path_cf = CFStringCreateWithBytes(kCFAllocatorDefault, (const UInt8 *)db_path, (CFIndex)strlen(db_path), kCFStringEncodingUTF8, false);
	if (path_cf == NULL) {
		return nil;
	}
	db_url = ((id (*)(id, SEL, id))objc_msgSend)((id)url_cls, sel_registerName("fileURLWithPath:"), (id)path_cf);
	CFRelease(path_cf);
	return db_url;
}

static void
rw_strip_financed_keys(id obj, bool is_desc)
{
	SEL sel = sel_registerName(is_desc ? "setOption:forKey:" : "removeObjectForKey:");

	if (obj == nil || !rw_responds(obj, sel)) {
		return;
	}
	for (const char *p = k_rw_financed_strip_keys; *p != '\0'; p += strlen(p) + 1u) {
		CFStringRef k = CFStringCreateWithBytes(kCFAllocatorDefault, (const UInt8 *)p, (CFIndex)strlen(p), kCFStringEncodingUTF8, false);
		if (k == NULL) {
			continue;
		}
		if (is_desc) {
			((void (*)(id, SEL, id, id))objc_msgSend)(obj, sel, nil, (id)k);
		} else {
			((void (*)(id, SEL, id))objc_msgSend)(obj, sel, (id)k);
		}
		CFRelease(k);
	}
}

static void
rw_psc_add_store_with_desc(id self, SEL _cmd, id desc, id completion)
{
	typedef void (*fn_t)(id, SEL, id, id);
	char type_buf[64];
	char svc_buf[160];
	char cfg_buf[64];
	bool svc_up = true;
	bool st_up = true;

	type_buf[0] = '\0';
	svc_buf[0] = '\0';
	cfg_buf[0] = '\0';

	if (desc != nil) {
		if (rw_responds(desc, sel_registerName("type"))) {
			id t = ((id (*)(id, SEL))objc_msgSend)(desc, sel_registerName("type"));
			(void)rw_nsstring_to_cstr(t, type_buf, sizeof(type_buf));
		}
		if (rw_responds(desc, sel_registerName("configuration"))) {
			id c = ((id (*)(id, SEL))objc_msgSend)(desc, sel_registerName("configuration"));
			(void)rw_nsstring_to_cstr(c, cfg_buf, sizeof(cfg_buf));
		}
		rw_extract_store_service_name(desc, svc_buf, sizeof(svc_buf));
		if (svc_buf[0] != '\0') {
			svc_up = rw_mach_service_available(svc_buf);
		} else if (rw_settings_is_xpc_store_type(type_buf) && strcmp(cfg_buf, "Local") == 0) {
			st_up = rw_mach_service_available(RW_SETTINGS_ST_SERVICE);
		}
	}

	if (rw_settings_xpc_store_should_redirect_sqlite(
	        type_buf[0] ? type_buf : NULL,
	        svc_buf[0] ? svc_buf : NULL,
	        svc_up)) {
		id copy_desc = (desc != nil && rw_responds(desc, sel_registerName("copy")))
		    ? ((id (*)(id, SEL))objc_msgSend)(desc, sel_registerName("copy"))
		    : nil;
		IMP orig_fn = __atomic_load_n(&g_orig_psc_add_store, __ATOMIC_ACQUIRE);
		char db_path[256];
		id db_url = (copy_desc != nil && orig_fn != NULL)
		    ? rw_make_financed_fallback_url(svc_buf, db_path, sizeof(db_path))
		    : nil;
		if (db_url != nil) {
			if (rw_responds(copy_desc, sel_registerName("setType:"))) {
				((void (*)(id, SEL, id))objc_msgSend)(copy_desc, sel_registerName("setType:"), (id)CFSTR("SQLite"));
			}
			if (rw_responds(copy_desc, sel_registerName("setURL:"))) {
				((void (*)(id, SEL, id))objc_msgSend)(copy_desc, sel_registerName("setURL:"), db_url);
			}
			rw_set_bool_if_responds(copy_desc, "setReadOnly:", NO);
			rw_set_bool_if_responds(copy_desc, "setShouldMigrateStoreAutomatically:", YES);
			rw_set_bool_if_responds(copy_desc, "setShouldInferMappingModelAutomatically:", YES);
			rw_strip_financed_keys(copy_desc, true);
			if (rw_responds(copy_desc, sel_registerName("setCloudKitContainerOptions:"))) {
				((void (*)(id, SEL, id))objc_msgSend)(copy_desc, sel_registerName("setCloudKitContainerOptions:"), nil);
			}
			if (__atomic_fetch_add(&g_log_st_cnt, 1, __ATOMIC_RELAXED) < 4) {
				say("[redwood26-settings] redirected CoreData NSXPCStore(%s) -> WAL SQLite(%s)\n", svc_buf, db_path);
			}
			((fn_t)orig_fn)(self, _cmd, copy_desc, completion);
			((void (*)(id, SEL))objc_msgSend)(copy_desc, sel_registerName("release"));
			return;
		}
		if (copy_desc != nil) {
			((void (*)(id, SEL))objc_msgSend)(copy_desc, sel_registerName("release"));
		}
	}

	if (rw_settings_xpc_store_should_block(
	        type_buf[0] ? type_buf : NULL,
	        svc_buf[0] ? svc_buf : NULL,
	        cfg_buf[0] ? cfg_buf : NULL,
	        svc_up,
	        st_up)) {
		if (__atomic_fetch_add(&g_log_st_cnt, 1, __ATOMIC_RELAXED) < 3) {
			say("[redwood26-settings] missing XPCStore svc=%s type=%s -> fail-fast (skip CoreData retry)\n",
			    svc_buf[0] ? svc_buf : RW_SETTINGS_ST_SERVICE,
			    type_buf[0] ? type_buf : "?");
		}
		if (completion != nil) {
			void (^cb)(id, id) = (void (^)(id, id))completion;
			cb(desc, rw_make_xpc_invalid_error());
		}
		return;
	}

	{
		IMP orig_fn = __atomic_load_n(&g_orig_psc_add_store, __ATOMIC_ACQUIRE);
		if (orig_fn != NULL) {
			((fn_t)orig_fn)(self, _cmd, desc, completion);
		}
	}
}

static id
rw_psc_add_store_with_type(id self, SEL _cmd, id store_type, id cfg, id store_url, id options, id *out_err)
{
	typedef id (*fn_t)(id, SEL, id, id, id, id, id *);
	IMP orig_fn = __atomic_load_n(&g_orig_psc_add_type, __ATOMIC_ACQUIRE);
	char type_buf[64], svc_buf[160];

	type_buf[0] = '\0';
	svc_buf[0] = '\0';
	if (store_type != nil) {
		(void)rw_nsstring_to_cstr(store_type, type_buf, sizeof(type_buf));
	}
	if (options != nil && rw_responds(options, sel_registerName("objectForKey:"))) {
		id sv = ((id (*)(id, SEL, id))objc_msgSend)(
		    options, sel_registerName("objectForKey:"), (id)CFSTR("NSXPCStoreServiceName"));
		if (sv != nil) {
			(void)rw_nsstring_to_cstr(sv, svc_buf, sizeof(svc_buf));
		}
	}
	if (svc_buf[0] != '\0' &&
	    rw_settings_xpc_store_should_redirect_sqlite(
	        type_buf[0] ? type_buf : NULL, svc_buf, rw_mach_service_available(svc_buf))) {
		char db_path[256];
		id db_url = rw_make_financed_fallback_url(svc_buf, db_path, sizeof(db_path));
		if (db_url != nil) {
			Class md_cls = objc_getClass("NSMutableDictionary");
			id clean = (options != nil && rw_responds(options, sel_registerName("mutableCopy")))
			    ? ((id (*)(id, SEL))objc_msgSend)(options, sel_registerName("mutableCopy"))
			    : (md_cls != Nil ? ((id (*)(id, SEL))objc_msgSend)(((id (*)(id, SEL))objc_msgSend)((id)md_cls, sel_registerName("alloc")), sel_registerName("init")) : nil);
			rw_strip_financed_keys(clean, false);
			if (__atomic_fetch_add(&g_log_st_cnt, 1, __ATOMIC_RELAXED) < 4) {
				say("[redwood26-settings] redirected CoreData sync NSXPCStore(%s) -> WAL SQLite(%s)\n", svc_buf, db_path);
			}
			id ret = orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd, (id)CFSTR("SQLite"), cfg, db_url, clean, out_err) : nil;
			if (clean != nil) {
				((void (*)(id, SEL))objc_msgSend)(clean, sel_registerName("release"));
			}
			return ret;
		}
	}
	return orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd, store_type, cfg, store_url, options, out_err) : nil;
}

/* ---- 4. CoreBluetooth missing-bluetoothd fallback (dormant when /usr/sbin/bluetoothd exists) ---- */

static id
rw_cbxpc_send_sync_msg(id self, SEL _cmd, uint16_t msg_id, id args)
{
	(void)self;
	(void)_cmd;
	(void)msg_id;
	(void)args;
	if (__atomic_fetch_add(&g_log_bt_cnt, 1, __ATOMIC_RELAXED) < 2) {
		say("[redwood26-settings] bluetoothd missing on disk -> CBXpcConnection sendSyncMsg fail-fast\n");
	}
	return nil;
}

static void
rw_cbxpc_send_barrier(id self, SEL _cmd)
{
	(void)self;
	(void)_cmd;
}

/* ---- 5. SpaceAttribution real POSIX fallback (trial-114 Step 31B) ---- */

static uint64_t
rw_sa_get_disk_capacity(id self, SEL _cmd)
{
	typedef uint64_t (*fn_t)(id, SEL);
	IMP orig_fn = __atomic_load_n(&g_orig_sa_get_cap, __ATOMIC_ACQUIRE);
	uint64_t orig_cap = orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd) : 0;
	struct rw_disk_stats st;

	if (orig_cap > 0) {
		return orig_cap;
	}
	if (rw_query_live_disk_stats(&st)) {
		return st.total_bytes;
	}
	return orig_cap;
}

static uint64_t
rw_sa_get_disk_used(id self, SEL _cmd)
{
	typedef uint64_t (*fn_t)(id, SEL);
	IMP orig_fn = __atomic_load_n(&g_orig_sa_get_used, __ATOMIC_ACQUIRE);
	uint64_t orig_used = orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd) : 0;
	struct rw_disk_stats st;

	if (rw_query_live_disk_stats(&st)) {
		if (orig_used == 0 || orig_used > st.total_bytes) {
			return st.used_bytes;
		}
	}
	return orig_used;
}

static void
rw_sa_deliver_volume_info(id url, id completion)
{
	struct rw_disk_stats st;
	Class info_cls = objc_getClass("SAVolumeSizeInfo");
	id info;

	if (completion == nil || info_cls == Nil || !rw_query_live_disk_stats(&st)) {
		return;
	}
	info = ((id (*)(id, SEL))objc_msgSend)((id)info_cls, sel_registerName("alloc"));
	info = ((id (*)(id, SEL))objc_msgSend)(info, sel_registerName("init"));
	if (info != nil) {
		id mount_path = (id)CFSTR("/private/var");
		if (url != nil && rw_responds(url, sel_registerName("path"))) {
			id p = ((id (*)(id, SEL))objc_msgSend)(url, sel_registerName("path"));
			if (p != nil) {
				mount_path = p;
			}
		}
		((void (*)(id, SEL, uint64_t))objc_msgSend)(info, sel_registerName("setCapacity:"), st.total_bytes);
		((void (*)(id, SEL, uint64_t))objc_msgSend)(info, sel_registerName("setUsed:"), st.used_bytes);
		((void (*)(id, SEL, uint64_t))objc_msgSend)(info, sel_registerName("setRawUsed:"), st.used_bytes);
		((void (*)(id, SEL, uint64_t))objc_msgSend)(info, sel_registerName("setPurgeableSize:"), 0ULL);
		((void (*)(id, SEL, id))objc_msgSend)(info, sel_registerName("setMountedOn:"), mount_path);
		((void (^)(id, id))completion)(info, nil);
		((void (*)(id, SEL))objc_msgSend)(info, sel_registerName("release"));
	}
}

static bool
rw_storage_needs_posix_fallback(void)
{
	struct statfs sf_var;
	const char *fstype = (statfs("/private/var", &sf_var) == 0) ? sf_var.f_fstypename : NULL;
	return rw_settings_should_use_posix_storage(
	    rw_mach_service_available(RW_SETTINGS_SA_SERVICE), fstype);
}

static void
rw_sa_vol_compute_opts(id self, SEL _cmd, id url, uint64_t opts, id completion)
{
	typedef void (*fn_t)(id, SEL, id, uint64_t, id);
	IMP orig_fn = __atomic_load_n(&g_orig_sa_vol_opts, __ATOMIC_ACQUIRE);

	if (!rw_storage_needs_posix_fallback() && orig_fn != NULL) {
		((fn_t)orig_fn)(self, _cmd, url, opts, completion);
		return;
	}
	rw_sa_deliver_volume_info(url, completion);
}

static void
rw_sa_vol_compute_simple(id self, SEL _cmd, id url, id completion)
{
	typedef void (*fn_t)(id, SEL, id, id);
	IMP orig_fn = __atomic_load_n(&g_orig_sa_vol_simple, __ATOMIC_ACQUIRE);

	if (!rw_storage_needs_posix_fallback() && orig_fn != NULL) {
		((fn_t)orig_fn)(self, _cmd, url, completion);
		return;
	}
	rw_sa_deliver_volume_info(url, completion);
}

static id
rw_build_posix_app_sizer_results(void)
{
	struct rw_disk_stats st;
	Class res_cls = objc_getClass("SAAppSizerResults");
	Class sz_cls = objc_getClass("SAAppSize");
	Class ws_cls = objc_getClass("LSApplicationWorkspace");
	id res;
	uint64_t apps_fixed = 0, apps_data = 0;
	uint64_t ios_fixed = 0, sys_data = 0;
	int total_budget = RW_SIZER_MAX_ENTRIES_TOTAL;
	int app_count = 0;

	if (res_cls == Nil || sz_cls == Nil || !rw_query_live_disk_stats(&st)) {
		return nil;
	}
	res = ((id (*)(id, SEL))objc_msgSend)((id)res_cls, sel_registerName("alloc"));
	res = ((id (*)(id, SEL))objc_msgSend)(res, sel_registerName("init"));
	if (res == nil) {
		return nil;
	}

	((void (*)(id, SEL, uint64_t))objc_msgSend)(res, sel_registerName("setDiskCapacity:"), st.total_bytes);
	((void (*)(id, SEL, uint64_t))objc_msgSend)(res, sel_registerName("setDiskUsed:"), st.used_bytes);
	((void (*)(id, SEL, uint64_t))objc_msgSend)(res, sel_registerName("setRawDiskedUsed:"), st.used_bytes);
	((void (*)(id, SEL, uint64_t))objc_msgSend)(res, sel_registerName("setAPFSDiskUsed:"), st.used_bytes);

	if (ws_cls != Nil) {
		id ws = ((id (*)(id, SEL))objc_msgSend)((id)ws_cls, sel_registerName("defaultWorkspace"));
		id apps = nil;
		if (ws != nil) {
			if (rw_responds(ws, sel_registerName("allInstalledApplications"))) {
				apps = ((id (*)(id, SEL))objc_msgSend)(ws, sel_registerName("allInstalledApplications"));
			} else if (rw_responds(ws, sel_registerName("allApplications"))) {
				apps = ((id (*)(id, SEL))objc_msgSend)(ws, sel_registerName("allApplications"));
			}
		}
		if (apps != nil && rw_responds(apps, sel_registerName("count"))) {
			unsigned long n = ((unsigned long (*)(id, SEL))objc_msgSend)(apps, sel_registerName("count"));
			unsigned long i;
			for (i = 0; i < n && app_count < RW_SIZER_MAX_APPS && total_budget > 0; i++) {
				id proxy = ((id (*)(id, SEL, unsigned long))objc_msgSend)(apps, sel_registerName("objectAtIndex:"), i);
				id bid = nil, b_url = nil, d_url = nil;
				char bid_cstr[192], b_path[512], d_path[512];
				uint64_t fixed_sz = 0, data_sz = 0;
				int app_budget = RW_SIZER_MAX_ENTRIES_APP;
				id app_sz;

				if (proxy == nil) {
					continue;
				}
				if (rw_responds(proxy, sel_registerName("bundleIdentifier"))) {
					bid = ((id (*)(id, SEL))objc_msgSend)(proxy, sel_registerName("bundleIdentifier"));
				} else if (rw_responds(proxy, sel_registerName("applicationIdentifier"))) {
					bid = ((id (*)(id, SEL))objc_msgSend)(proxy, sel_registerName("applicationIdentifier"));
				}
				if (bid == nil || !rw_nsstring_to_cstr(bid, bid_cstr, sizeof(bid_cstr)) ||
				    !rw_settings_is_valid_bundle_key_cstr(bid_cstr)) {
					continue;
				}
				b_path[0] = '\0';
				d_path[0] = '\0';
				if (rw_responds(proxy, sel_registerName("bundleURL"))) {
					b_url = ((id (*)(id, SEL))objc_msgSend)(proxy, sel_registerName("bundleURL"));
					if (b_url != nil && rw_responds(b_url, sel_registerName("path"))) {
						(void)rw_nsstring_to_cstr(
						    ((id (*)(id, SEL))objc_msgSend)(b_url, sel_registerName("path")),
						    b_path, sizeof(b_path));
					}
				}
				if (rw_responds(proxy, sel_registerName("dataContainerURL"))) {
					d_url = ((id (*)(id, SEL))objc_msgSend)(proxy, sel_registerName("dataContainerURL"));
					if (d_url != nil && rw_responds(d_url, sel_registerName("path"))) {
						(void)rw_nsstring_to_cstr(
						    ((id (*)(id, SEL))objc_msgSend)(d_url, sel_registerName("path")),
						    d_path, sizeof(d_path));
					}
				}
				if (b_path[0] != '\0') {
					fixed_sz = rw_dir_size_bounded(b_path, 0, &app_budget, &total_budget);
				}
				if (d_path[0] != '\0') {
					data_sz = rw_dir_size_bounded(d_path, 0, &app_budget, &total_budget);
				}
				if (fixed_sz == 0 && data_sz == 0) {
					continue;
				}
				app_sz = ((id (*)(id, SEL, uint64_t, uint64_t))objc_msgSend)(
				    (id)sz_cls, sel_registerName("sizeWithFixedSize:dataSize:"), fixed_sz, data_sz);
				if (app_sz != nil) {
					((void (*)(id, SEL, uint64_t))objc_msgSend)(
					    app_sz, sel_registerName("setPhysicalSize:"), rw_sat_add_u64(fixed_sz, data_sz));
					/*
					 * Verified from 23G90 SpaceAttribution (0x2764ba4d4 & 0x2764ba09c):
					 * updateBundleIDs:withAppSize: stores directly into appsDataInternal keyed by
					 * NSString (comma-separated bundle key); populateAppsData then splits that
					 * NSString via componentsSeparatedByString:@"," into NSSet keys in appData.
					 */
					((void (*)(id, SEL, id, id))objc_msgSend)(
					    res, sel_registerName("updateBundleIDs:withAppSize:"), bid, app_sz);
					apps_fixed = rw_sat_add_u64(apps_fixed, fixed_sz);
					apps_data = rw_sat_add_u64(apps_data, data_sz);
					app_count++;
				}
			}
		}
	}

	rw_settings_compute_system_remainder(
	    st.used_bytes, st.system_bytes, apps_fixed, apps_data, &ios_fixed, &sys_data);

	if (rw_responds(res, sel_registerName("systemApp"))) {
		id sys_app = ((id (*)(id, SEL))objc_msgSend)(res, sel_registerName("systemApp"));
		if (sys_app != nil) {
			((void (*)(id, SEL, uint64_t))objc_msgSend)(sys_app, sel_registerName("setFixedSize:"), ios_fixed);
			((void (*)(id, SEL, uint64_t))objc_msgSend)(sys_app, sel_registerName("setPhysicalSize:"), ios_fixed);
		}
	}
	if (rw_responds(res, sel_registerName("systemDataApp"))) {
		id sys_d = ((id (*)(id, SEL))objc_msgSend)(res, sel_registerName("systemDataApp"));
		if (sys_d != nil) {
			((void (*)(id, SEL, uint64_t))objc_msgSend)(sys_d, sel_registerName("setDataSize:"), sys_data);
			((void (*)(id, SEL, uint64_t))objc_msgSend)(sys_d, sel_registerName("setPhysicalSize:"), sys_data);
		}
	}

	((void (*)(id, SEL))objc_msgSend)(res, sel_registerName("populateAppsData"));
	((void (*)(id, SEL))objc_msgSend)(res, sel_registerName("updateTimestamp"));
	/* SAAppSizerResults init sets status=1 (in-progress); 0 = completed */
	((void (*)(id, SEL, long))objc_msgSend)(res, sel_registerName("setStatus:"), 0L);

	if (__atomic_fetch_add(&g_log_storage_cnt, 1, __ATOMIC_RELAXED) < 3) {
		say("[redwood26-settings] POSIX SAAppSizer: apps=%d cap=%llu used=%llu ios=%llu sysdata=%llu\n",
		    app_count,
		    (unsigned long long)st.total_bytes,
		    (unsigned long long)st.used_bytes,
		    (unsigned long long)ios_fixed,
		    (unsigned long long)sys_data);
	}
	return res;
}

static void
rw_sa_dispatch_posix_results(id update_handler)
{
	void *copied;

	if (update_handler == nil) {
		return;
	}
	copied = Block_copy((const void *)update_handler);
	if (copied == NULL) {
		return;
	}
	dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
		void *pool = objc_autoreleasePoolPush();
		id results = rw_build_posix_app_sizer_results();
		BOOL (^cb)(id, id) = (BOOL (^)(id, id))copied;
		if (results != nil) {
			(void)cb(results, nil);
			((void (*)(id, SEL))objc_msgSend)(results, sel_registerName("release"));
		} else {
			(void)cb(nil, rw_make_xpc_invalid_error());
		}
		Block_release(copied);
		objc_autoreleasePoolPop(pool);
	});
}

static void
rw_sa_start_observing_opts(id self, SEL _cmd, uint64_t scan_opts, id update_handler)
{
	typedef void (*fn_t)(id, SEL, uint64_t, id);
	IMP orig_fn = __atomic_load_n(&g_orig_sa_start_opts, __ATOMIC_ACQUIRE);

	if (!rw_storage_needs_posix_fallback() && orig_fn != NULL) {
		((fn_t)orig_fn)(self, _cmd, scan_opts, update_handler);
		return;
	}
	rw_sa_dispatch_posix_results(update_handler);
}

static void
rw_sa_start_observing_simple(id self, SEL _cmd, id update_handler)
{
	typedef void (*fn_t)(id, SEL, id);
	IMP orig_fn = __atomic_load_n(&g_orig_sa_start_simple, __ATOMIC_ACQUIRE);

	if (!rw_storage_needs_posix_fallback() && orig_fn != NULL) {
		((fn_t)orig_fn)(self, _cmd, update_handler);
		return;
	}
	rw_sa_dispatch_posix_results(update_handler);
}

/* ---- 6. StorageData STStorageDiskMonitor guard (trial-114 Step 31B) ---- */

static int64_t
rw_st_device_size(id self, SEL _cmd)
{
	typedef int64_t (*fn_t)(id, SEL);
	IMP orig_fn = __atomic_load_n(&g_orig_st_device_size, __ATOMIC_ACQUIRE);
	int64_t orig = orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd) : 0;
	struct rw_disk_stats st;

	if (rw_query_live_disk_stats(&st)) {
		if (orig <= 0 || (uint64_t)orig < st.free_bytes) {
			return (int64_t)st.total_bytes;
		}
	}
	return orig;
}

static id
rw_st_storage_space(id self, SEL _cmd)
{
	typedef id (*fn_t)(id, SEL);
	IMP orig_fn = __atomic_load_n(&g_orig_st_storage_space, __ATOMIC_ACQUIRE);
	id orig = orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd) : nil;
	struct rw_disk_stats st;
	bool need_fix = (orig == nil);

	if (!need_fix && rw_responds(orig, sel_registerName("totalBytes")) &&
	    rw_responds(orig, sel_registerName("usedBytes"))) {
		int64_t tot = ((int64_t (*)(id, SEL))objc_msgSend)(orig, sel_registerName("totalBytes"));
		int64_t used = ((int64_t (*)(id, SEL))objc_msgSend)(orig, sel_registerName("usedBytes"));
		if (tot <= 0 || used < 0) {
			need_fix = true;
		}
	}
	if (need_fix && rw_query_live_disk_stats(&st)) {
		Class sp_cls = objc_getClass("STStorageSpace");
		if (sp_cls != Nil) {
			id sp = ((id (*)(id, SEL))objc_msgSend)((id)sp_cls, sel_registerName("alloc"));
			sp = ((id (*)(id, SEL, int64_t, int64_t, int64_t))objc_msgSend)(
			    sp, sel_registerName("initWithTotal:free:purgeable:"),
			    (int64_t)st.total_bytes, (int64_t)st.free_bytes, 0LL);
			if (sp != nil) {
				return ((id (*)(id, SEL))objc_msgSend)(sp, sel_registerName("autorelease"));
			}
		}
	}
	return orig;
}

/* ---- 7. SystemConfiguration device name bootstrap + PSGAboutDataSource guard (trial-114 Step 31B) ---- */

static void
rw_apply_system_device_name(CFStringRef desired_name)
{
	typedef void *(*sc_prefs_create_fn)(CFAllocatorRef, CFStringRef, CFStringRef);
	typedef Boolean (*sc_prefs_lock_fn)(void *, Boolean);
	typedef Boolean (*sc_prefs_set_cn_fn)(void *, CFStringRef, CFStringEncoding);
	typedef Boolean (*sc_prefs_set_lh_fn)(void *, CFStringRef);
	typedef Boolean (*sc_prefs_bool_fn)(void *);
	typedef void *(*sc_ds_create_fn)(CFAllocatorRef, CFStringRef, void *, void *);
	typedef CFStringRef (*sc_ds_key_cn_fn)(CFAllocatorRef);
	typedef Boolean (*sc_ds_set_val_fn)(void *, CFStringRef, CFPropertyListRef);

	void *sc = dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", RTLD_LAZY | RTLD_LOCAL);
	Boolean sc_commit = false, sc_apply = false, ds_set = false;

	if (sc == NULL || desired_name == NULL) {
		return;
	}

	sc_prefs_create_fn fn_pcreate = (sc_prefs_create_fn)dlsym(sc, "SCPreferencesCreate");
	sc_prefs_lock_fn fn_plock = (sc_prefs_lock_fn)dlsym(sc, "SCPreferencesLock");
	sc_prefs_set_cn_fn fn_pset_cn = (sc_prefs_set_cn_fn)dlsym(sc, "SCPreferencesSetComputerName");
	sc_prefs_set_lh_fn fn_pset_lh = (sc_prefs_set_lh_fn)dlsym(sc, "SCPreferencesSetLocalHostName");
	sc_prefs_bool_fn fn_pcommit = (sc_prefs_bool_fn)dlsym(sc, "SCPreferencesCommitChanges");
	sc_prefs_bool_fn fn_papply = (sc_prefs_bool_fn)dlsym(sc, "SCPreferencesApplyChanges");
	sc_prefs_bool_fn fn_punlock = (sc_prefs_bool_fn)dlsym(sc, "SCPreferencesUnlock");

	if (fn_pcreate != NULL && fn_pset_cn != NULL && fn_pcommit != NULL && fn_papply != NULL) {
		void *prefs = fn_pcreate(kCFAllocatorDefault, CFSTR("com.apple.Preferences"), NULL);
		if (prefs != NULL) {
			Boolean locked = (fn_plock != NULL) ? fn_plock(prefs, true) : false;
			(void)fn_pset_cn(prefs, desired_name, kCFStringEncodingUTF8);
			if (fn_pset_lh != NULL) {
				(void)fn_pset_lh(prefs, desired_name);
			}
			sc_commit = fn_pcommit(prefs);
			if (sc_commit) {
				sc_apply = fn_papply(prefs);
			}
			if (locked && fn_punlock != NULL) {
				(void)fn_punlock(prefs);
			}
			CFRelease((CFTypeRef)prefs);
		}
	}

	sc_ds_create_fn fn_dcreate = (sc_ds_create_fn)dlsym(sc, "SCDynamicStoreCreate");
	sc_ds_key_cn_fn fn_dkey = (sc_ds_key_cn_fn)dlsym(sc, "SCDynamicStoreKeyCreateComputerName");
	sc_ds_set_val_fn fn_dset = (sc_ds_set_val_fn)dlsym(sc, "SCDynamicStoreSetValue");

	if (fn_dcreate != NULL && fn_dkey != NULL && fn_dset != NULL) {
		void *store = fn_dcreate(kCFAllocatorDefault, CFSTR("com.apple.Preferences"), NULL, NULL);
		if (store != NULL) {
			CFStringRef cn_key = fn_dkey(kCFAllocatorDefault);
			if (cn_key != NULL) {
				CFStringRef *p_cn = (CFStringRef *)dlsym(sc, "kSCPropSystemComputerName");
				CFStringRef *p_enc = (CFStringRef *)dlsym(sc, "kSCPropSystemComputerNameEncoding");
				CFStringRef k_cn = (p_cn != NULL && *p_cn != NULL) ? *p_cn : CFSTR("ComputerName");
				CFStringRef k_enc = (p_enc != NULL && *p_enc != NULL) ? *p_enc : CFSTR("ComputerNameEncoding");
				int32_t enc_val = (int32_t)kCFStringEncodingUTF8;
				CFNumberRef enc_num = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &enc_val);
				if (enc_num != NULL) {
					const void *keys[2] = { k_cn, k_enc };
					const void *vals[2] = { desired_name, enc_num };
					CFDictionaryRef dict = CFDictionaryCreate(
					    kCFAllocatorDefault, keys, vals, 2,
					    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
					if (dict != NULL) {
						ds_set = fn_dset(store, cn_key, dict);
						CFRelease(dict);
					}
					CFRelease(enc_num);
				}
				CFRelease(cn_key);
			}
			CFRelease((CFTypeRef)store);
		}
	}

	say("[redwood26-settings] SystemConfiguration ComputerName set: sc_commit=%d sc_apply=%d ds_set=%d\n",
	    (int)sc_commit, (int)sc_apply, (int)ds_set);
}

static void
rw_ensure_system_device_name(void)
{
	typedef CFStringRef (*sc_ds_copy_cn_fn)(void *, CFStringEncoding *);
	void *sc = dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", RTLD_LAZY | RTLD_LOCAL);
	sc_ds_copy_cn_fn fn_copy_cn;
	CFStringRef cur = NULL;
	char buf[128];

	if (sc == NULL) {
		return;
	}
	fn_copy_cn = (sc_ds_copy_cn_fn)dlsym(sc, "SCDynamicStoreCopyComputerName");
	if (fn_copy_cn == NULL) {
		return;
	}
	cur = fn_copy_cn(NULL, NULL);
	buf[0] = '\0';
	if (cur != NULL) {
		(void)CFStringGetCString(cur, buf, (CFIndex)sizeof(buf), kCFStringEncodingUTF8);
		CFRelease(cur);
	}
	if (rw_settings_is_missing_device_name(buf[0] ? buf : NULL)) {
		rw_apply_system_device_name(CFSTR(RW_SETTINGS_DEFAULT_NAME));
	}
}

static id
rw_about_device_name(id self, SEL _cmd, id spec)
{
	typedef id (*fn_t)(id, SEL, id);
	IMP orig_fn = __atomic_load_n(&g_orig_about_dev_name, __ATOMIC_ACQUIRE);
	id val = orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd, spec) : nil;
	char buf[128];

	buf[0] = '\0';
	if (val != nil) {
		(void)rw_nsstring_to_cstr(val, buf, sizeof(buf));
	}
	if (rw_settings_is_missing_device_name(buf[0] ? buf : NULL)) {
		rw_ensure_system_device_name();
		if (__atomic_fetch_add(&g_log_about_cnt, 1, __ATOMIC_RELAXED) < 3) {
			say("[redwood26-settings] PSGAboutDataSource empty deviceName -> %s\n", RW_SETTINGS_DEFAULT_NAME);
		}
		return (id)CFSTR(RW_SETTINGS_DEFAULT_NAME);
	}
	return val;
}

static void
rw_about_set_device_name(id self, SEL _cmd, id new_name, id spec)
{
	typedef void (*fn_t)(id, SEL, id, id);
	IMP orig_fn = __atomic_load_n(&g_orig_about_set_dev_name, __ATOMIC_ACQUIRE);
	char buf[128];

	buf[0] = '\0';
	if (new_name != nil && rw_nsstring_to_cstr(new_name, buf, sizeof(buf)) &&
	    !rw_settings_is_missing_device_name(buf)) {
		rw_apply_system_device_name((CFStringRef)new_name);
	}
	if (orig_fn != NULL) {
		((fn_t)orig_fn)(self, _cmd, new_name, spec);
	}
}

static void
rw_about_set_value_for_key(id self, SEL _cmd, id value, id key)
{
	typedef void (*fn_t)(id, SEL, id, id);
	IMP orig_fn = __atomic_load_n(&g_orig_about_set_val, __ATOMIC_ACQUIRE);
	char val_buf[96];
	struct rw_disk_stats st;

	val_buf[0] = '\0';
	if (key != nil && CFGetTypeID((CFTypeRef)key) == CFStringGetTypeID()) {
		bool is_cap = CFEqual((CFTypeRef)key, CFSTR("User Data Capacity")) != false;
		bool is_avail = !is_cap && (CFEqual((CFTypeRef)key, CFSTR("User Data Available")) != false);
		if (is_cap || is_avail) {
			if (value != nil) {
				(void)rw_nsstring_to_cstr(value, val_buf, sizeof(val_buf));
			}
			if (rw_settings_is_empty_or_zero_capacity(val_buf[0] ? val_buf : NULL) &&
			    rw_query_live_disk_stats(&st)) {
				id formatted = rw_format_byte_count(is_cap ? st.total_bytes : st.free_bytes);
				if (formatted != nil) {
					if (is_cap && __atomic_fetch_add(&g_log_about_cnt, 1, __ATOMIC_RELAXED) < 3) {
						say("[redwood26-settings] About Capacity 0 -> real statfs %llu B\n",
						    (unsigned long long)st.total_bytes);
					}
					value = formatted;
				}
			}
		}
	}
	if (orig_fn != NULL) {
		((fn_t)orig_fn)(self, _cmd, value, key);
	}
}

/* ---- 8. Double-belt HearingModeService anti-storm guard (v27 P0) ---- */

static void rw_settings_hm_apply_hooks(void);

static bool
rw_settings_hm_service_available_cached(void)
{
	int cached = __atomic_load_n(&g_hm_svc_cache, __ATOMIC_ACQUIRE);
	bool ok;

	if (cached != 0) {
		return cached > 0;
	}
	ok = rw_mach_service_available(RW_SETTINGS_HM_SERVICE);
	__atomic_store_n(&g_hm_svc_cache, ok ? 1 : -1, __ATOMIC_RELEASE);
	return ok;
}

static id
rw_settings_hm_ensure_xpc(id self, SEL _cmd)
{
	typedef id (*fn_t)(id, SEL);
	IMP orig_fn;

	if (g_hm_guard_enabled && !rw_settings_hm_service_available_cached()) {
		if (__sync_bool_compare_and_swap(&g_log_hm_client, 0, 1)) {
			say("[redwood26-settings] hearing-mode: short-circuit HMServiceClient _ensureXPCStarted (%s absent)\n",
			    RW_SETTINGS_HM_SERVICE);
		}
		return rw_make_xpc_invalid_error();
	}
	orig_fn = __atomic_load_n(&g_orig_hm_ensure_xpc, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd) : nil;
}

static void
rw_settings_pahms_setup(id self, SEL _cmd)
{
	typedef void (*fn_t)(id, SEL);
	IMP orig_fn;
	bool svc_up;
	bool allow;
	uint64_t now_ns;

	rw_settings_hm_apply_hooks();
	svc_up = rw_settings_hm_service_available_cached();
	now_ns = clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW);
	pthread_mutex_lock(&g_hm_retry_lock);
	allow = rw_settings_hm_setup_allow(g_hm_guard_enabled, svc_up, now_ns, &g_hm_retry_state);
	pthread_mutex_unlock(&g_hm_retry_lock);
	if (!allow) {
		if (__sync_bool_compare_and_swap(&g_log_pahms, 0, 1)) {
			say("[redwood26-settings] hearing-mode: suppressed PAHMSManager setupHearingModeService loop (svc_up=%d)\n",
			    svc_up ? 1 : 0);
		}
		return;
	}
	orig_fn = __atomic_load_n(&g_orig_pahms_setup, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		((fn_t)orig_fn)(self, _cmd);
	}
}

static void
rw_settings_hm_apply_hooks(void)
{
	if (!g_hm_guard_enabled) {
		return;
	}
	if (!__atomic_load_n(&g_hooked_hm_client, __ATOMIC_ACQUIRE)) {
		Class c = objc_getClass("HMServiceClient");
		if (c != Nil && __sync_bool_compare_and_swap(&g_hooked_hm_client, 0, 1)) {
			int ok = rw_hook_inst(c, "_ensureXPCStarted",
			    (IMP)rw_settings_hm_ensure_xpc, &g_orig_hm_ensure_xpc);
			__atomic_fetch_add(&g_hooks_installed_total, ok, __ATOMIC_RELAXED);
			say_hook("[redwood26-settings] hooked HMServiceClient _ensureXPCStarted (%d)\n", ok);
		}
	}
	if (!__atomic_load_n(&g_hooked_pahms, __ATOMIC_ACQUIRE)) {
		Class c = objc_getClass("PAHMSManager");
		if (c != Nil && __sync_bool_compare_and_swap(&g_hooked_pahms, 0, 1)) {
			int ok = rw_hook_inst(c, "setupHearingModeService",
			    (IMP)rw_settings_pahms_setup, &g_orig_pahms_setup);
			__atomic_fetch_add(&g_hooks_installed_total, ok, __ATOMIC_RELAXED);
			say_hook("[redwood26-settings] hooked PAHMSManager setupHearingModeService (%d)\n", ok);
		}
	}
}

/* ---- 9 & 10. Wi-Fi Settings (i) OTClique CloudKit fast-path + LAContext no-passcode (-10 -> -5) fix (v28) ---- */

typedef int (*rw_mkb_lock_state_fn)(CFDictionaryRef);

static int
rw_settings_query_mkb_lock_state(void)
{
	static rw_mkb_lock_state_fn fn_lock_state;
	static volatile int resolved;
	rw_mkb_lock_state_fn f;

	if (!__atomic_load_n(&resolved, __ATOMIC_ACQUIRE)) {
		pthread_mutex_lock(&g_resolve_lock);
		if (!__atomic_load_n(&resolved, __ATOMIC_RELAXED)) {
			void *h = dlopen("/System/Library/PrivateFrameworks/MobileKeyBag.framework/MobileKeyBag",
			    RTLD_LAZY | RTLD_LOCAL);
			rw_mkb_lock_state_fn p = h != NULL ? (rw_mkb_lock_state_fn)dlsym(h, "MKBGetDeviceLockState") : NULL;
			__atomic_store_n(&fn_lock_state, p, __ATOMIC_RELEASE);
			__atomic_store_n(&resolved, 1, __ATOMIC_RELEASE);
		}
		pthread_mutex_unlock(&g_resolve_lock);
	}
	f = __atomic_load_n(&fn_lock_state, __ATOMIC_ACQUIRE);
	return f != NULL ? f(NULL) : -1;
}

static id
rw_settings_make_la_passcode_not_set_error(void)
{
	Class err_cls = objc_getClass("NSError");

	if (err_cls == Nil) {
		return nil;
	}
	return ((id (*)(id, SEL, id, long, id))objc_msgSend)(
	    (id)err_cls,
	    sel_registerName("errorWithDomain:code:userInfo:"),
	    (id)CFSTR(RW_LA_ERROR_DOMAIN),
	    RW_LA_ERR_PASSCODE_NOT_SET,
	    nil);
}

static id
rw_settings_la_maybe_map_error(long policy, id err)
{
	char dom_buf[64];
	id dom;
	long code;
	int lock_state;
	id mapped;

	if (!g_wifi_settings_fix_enabled || policy != RW_LA_POLICY_DEVICE_OWNER_AUTH || err == nil) {
		return err;
	}
	code = ((long (*)(id, SEL))objc_msgSend)(err, sel_registerName("code"));
	if (code != RW_LA_ERR_INVALID_CONTEXT) {
		return err;
	}
	dom = ((id (*)(id, SEL))objc_msgSend)(err, sel_registerName("domain"));
	dom_buf[0] = '\0';
	if (!rw_nsstring_to_cstr(dom, dom_buf, sizeof(dom_buf))) {
		return err;
	}
	lock_state = rw_settings_query_mkb_lock_state();
	if (!rw_settings_la_should_map_passcode_not_set(
	    g_wifi_settings_fix_enabled, policy, dom_buf, code, lock_state)) {
		return err;
	}
	mapped = rw_settings_make_la_passcode_not_set_error();
	if (mapped != nil) {
		if (__atomic_fetch_add(&g_log_la_map_cnt, 1, __ATOMIC_RELAXED) < 4) {
			say("[redwood26-settings] wifi-auth: mapped LAContext policy=%ld err=-10 -> -5 (MKB lock_state=%d)\n",
			    policy, lock_state);
		}
		return mapped;
	}
	return err;
}

static BOOL
rw_settings_otclique_fetch_sync(id self, SEL _cmd, id *out_err)
{
	typedef BOOL (*fn_t)(id, SEL, id *);
	IMP orig_fn;

	if (rw_settings_otclique_should_short_circuit_non_sep(g_wifi_settings_fix_enabled)) {
		if (out_err != NULL) {
			*out_err = nil;
		}
		if (__sync_bool_compare_and_swap(&g_log_otclique, 0, 1)) {
			say("[redwood26-settings] wifi-details: short-circuit OTClique (" RW_SETTINGS_CLOUDD_SERVICE "/" RW_SETTINGS_CLOUDD_REAL_SERVICE " non-sep -> NO)\n");
		}
		return NO;
	}
	orig_fn = __atomic_load_n(&g_orig_otclique_fetch_sync, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd, out_err) : NO;
}

static void
rw_settings_la_eval_opts_reply(id self, SEL _cmd, long policy, id options, void (^reply)(id, id))
{
	typedef void (*fn_t)(id, SEL, long, id, void (^)(id, id));
	IMP orig_fn = __atomic_load_n(&g_orig_la_eval_opts_reply, __ATOMIC_ACQUIRE);
	__block volatile int fired = 0;
	void (^copied_reply)(id, id);
	void (^wrapped)(id, id);

	if (orig_fn == NULL) {
		return;
	}
	if (!g_wifi_settings_fix_enabled || policy != RW_LA_POLICY_DEVICE_OWNER_AUTH || reply == NULL) {
		((fn_t)orig_fn)(self, _cmd, policy, options, reply);
		return;
	}
	copied_reply = Block_copy(reply);
	if (copied_reply == NULL) {
		((fn_t)orig_fn)(self, _cmd, policy, options, reply);
		return;
	}
	wrapped = ^(id res, id err) {
		if (__atomic_exchange_n(&fired, 1, __ATOMIC_ACQ_REL) == 0) {
			void *pool = objc_autoreleasePoolPush();
			id out_err = rw_settings_la_maybe_map_error(policy, err);
			copied_reply(res, out_err);
			objc_autoreleasePoolPop(pool);
		}
	};
	((fn_t)orig_fn)(self, _cmd, policy, options, wrapped);
	Block_release(copied_reply);
}

static void
rw_settings_la_eval_reason_reply(id self, SEL _cmd, long policy, id reason, void (^reply)(BOOL, id))
{
	typedef void (*fn_t)(id, SEL, long, id, void (^)(BOOL, id));
	IMP orig_fn = __atomic_load_n(&g_orig_la_eval_reason_reply, __ATOMIC_ACQUIRE);
	__block volatile int fired = 0;
	void (^copied_reply)(BOOL, id);
	void (^wrapped)(BOOL, id);

	if (orig_fn == NULL) {
		return;
	}
	if (!g_wifi_settings_fix_enabled || policy != RW_LA_POLICY_DEVICE_OWNER_AUTH || reply == NULL) {
		((fn_t)orig_fn)(self, _cmd, policy, reason, reply);
		return;
	}
	copied_reply = Block_copy(reply);
	if (copied_reply == NULL) {
		((fn_t)orig_fn)(self, _cmd, policy, reason, reply);
		return;
	}
	wrapped = ^(BOOL ok, id err) {
		if (__atomic_exchange_n(&fired, 1, __ATOMIC_ACQ_REL) == 0) {
			void *pool = objc_autoreleasePoolPush();
			id out_err = rw_settings_la_maybe_map_error(policy, err);
			copied_reply(ok, out_err);
			objc_autoreleasePoolPop(pool);
		}
	};
	((fn_t)orig_fn)(self, _cmd, policy, reason, wrapped);
	Block_release(copied_reply);
}

static BOOL
rw_settings_la_can_eval_err(id self, SEL _cmd, long policy, id *out_err)
{
	typedef BOOL (*fn_t)(id, SEL, long, id *);
	IMP orig_fn = __atomic_load_n(&g_orig_la_can_eval_err, __ATOMIC_ACQUIRE);
	BOOL res;

	if (orig_fn == NULL) {
		return NO;
	}
	res = ((fn_t)orig_fn)(self, _cmd, policy, out_err);
	if (!res && out_err != NULL && *out_err != nil) {
		*out_err = rw_settings_la_maybe_map_error(policy, *out_err);
	}
	return res;
}

static id
rw_settings_la_eval_opts_err(id self, SEL _cmd, long policy, id options, id *out_err)
{
	typedef id (*fn_t)(id, SEL, long, id, id *);
	IMP orig_fn = __atomic_load_n(&g_orig_la_eval_opts_err, __ATOMIC_ACQUIRE);
	id res;

	if (orig_fn == NULL) {
		return nil;
	}
	res = ((fn_t)orig_fn)(self, _cmd, policy, options, out_err);
	if (res == nil && out_err != NULL && *out_err != nil) {
		*out_err = rw_settings_la_maybe_map_error(policy, *out_err);
	}
	return res;
}

static void
rw_settings_wifi_apply_hooks(void)
{
	if (!g_wifi_settings_fix_enabled) {
		return;
	}
	if (!__atomic_load_n(&g_hooked_otclique, __ATOMIC_ACQUIRE)) {
		Class c = objc_getClass("OTClique");
		if (c != Nil && __sync_bool_compare_and_swap(&g_hooked_otclique, 0, 1)) {
			int ok = rw_hook_inst(c, "fetchUserControllableViewsSyncingEnabled:",
			    (IMP)rw_settings_otclique_fetch_sync, &g_orig_otclique_fetch_sync);
			__atomic_fetch_add(&g_hooks_installed_total, ok, __ATOMIC_RELAXED);
			say_hook("hook OTClique=%d\n", ok);
		}
	}
	if (!__atomic_load_n(&g_hooked_lacontext, __ATOMIC_ACQUIRE)) {
		Class c = objc_getClass("LAContext");
		if (c != Nil && __sync_bool_compare_and_swap(&g_hooked_lacontext, 0, 1)) {
			int ok = 0;
			ok += rw_hook_inst(c, "evaluatePolicy:options:reply:",
			    (IMP)rw_settings_la_eval_opts_reply, &g_orig_la_eval_opts_reply);
			ok += rw_hook_inst(c, "evaluatePolicy:localizedReason:reply:",
			    (IMP)rw_settings_la_eval_reason_reply, &g_orig_la_eval_reason_reply);
			ok += rw_hook_inst(c, "canEvaluatePolicy:error:",
			    (IMP)rw_settings_la_can_eval_err, &g_orig_la_can_eval_err);
			ok += rw_hook_inst(c, "evaluatePolicy:options:error:",
			    (IMP)rw_settings_la_eval_opts_err, &g_orig_la_eval_opts_err);
			__atomic_fetch_add(&g_hooks_installed_total, ok, __ATOMIC_RELAXED);
			say_hook("hook LAContext=%d/4\n", ok);
		}
	}
}

/* ---- 11. BatteryUsageUI fail-closed instant query fallback when powerlogHelperd is absent (v29 Track 1A) ---- */

static void
rw_settings_read_live_battery(int *out_level, int *out_charging)
{
	typedef CFTypeRef (*iops_copy_info_fn)(void);
	typedef CFArrayRef (*iops_copy_list_fn)(CFTypeRef);
	typedef CFDictionaryRef (*iops_get_desc_fn)(CFTypeRef, CFTypeRef);
	static iops_copy_info_fn fn_info;
	static iops_copy_list_fn fn_list;
	static iops_get_desc_fn fn_desc;
	static volatile int resolved;
	int level = 100;
	int charging = 0;

	if (!__atomic_load_n(&resolved, __ATOMIC_ACQUIRE)) {
		pthread_mutex_lock(&g_resolve_lock);
		if (!__atomic_load_n(&resolved, __ATOMIC_RELAXED)) {
			void *h = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY | RTLD_LOCAL);
			if (h != NULL) {
				__atomic_store_n(&fn_info, (iops_copy_info_fn)dlsym(h, "IOPSCopyPowerSourcesInfo"), __ATOMIC_RELEASE);
				__atomic_store_n(&fn_list, (iops_copy_list_fn)dlsym(h, "IOPSCopyPowerSourcesList"), __ATOMIC_RELEASE);
				__atomic_store_n(&fn_desc, (iops_get_desc_fn)dlsym(h, "IOPSGetPowerSourceDescription"), __ATOMIC_RELEASE);
			}
			__atomic_store_n(&resolved, 1, __ATOMIC_RELEASE);
		}
		pthread_mutex_unlock(&g_resolve_lock);
	}
	iops_copy_info_fn p_info = __atomic_load_n(&fn_info, __ATOMIC_ACQUIRE);
	iops_copy_list_fn p_list = __atomic_load_n(&fn_list, __ATOMIC_ACQUIRE);
	iops_get_desc_fn p_desc = __atomic_load_n(&fn_desc, __ATOMIC_ACQUIRE);
	if (p_info != NULL && p_list != NULL && p_desc != NULL) {
		CFTypeRef info = p_info();
		if (info != NULL) {
			CFArrayRef list = p_list(info);
			if (list != NULL) {
				if (CFArrayGetCount(list) > 0) {
					CFDictionaryRef d = p_desc(info, CFArrayGetValueAtIndex(list, 0));
					if (d != NULL) {
						CFTypeRef v = CFDictionaryGetValue(d, CFSTR("Current Capacity"));
						if (v != NULL && CFGetTypeID(v) == CFNumberGetTypeID()) {
							int tmp = 100;
							if (CFNumberGetValue((CFNumberRef)v, kCFNumberIntType, &tmp) && tmp >= 0 && tmp <= 100) {
								level = tmp;
							}
						}
						v = CFDictionaryGetValue(d, CFSTR("Is Charging"));
						if (v != NULL && CFGetTypeID(v) == CFBooleanGetTypeID()) {
							charging = CFBooleanGetValue((CFBooleanRef)v) ? 1 : 0;
						}
					}
				}
				CFRelease(list);
			}
			CFRelease(info);
		}
	}
	*out_level = level;
	*out_charging = charging;
}

static void
rw_dict_set(id dict, CFStringRef key, id val)
{
	if (dict != nil && key != NULL && val != nil) {
		((void (*)(id, SEL, id, id))objc_msgSend)(dict, sel_registerName("setObject:forKey:"), val, (id)key);
	}
}

static id
rw_settings_make_battery_fallback_response(void)
{
	Class dict_cls = objc_getClass("NSMutableDictionary");
	Class arr_cls = objc_getClass("NSArray");
	Class num_cls = objc_getClass("NSNumber");
	int level = 100, charging = 0;
	double now_ts = (double)time(NULL);
	id root, g24, g24_inner, gdays, last_chg, pt, empty_arr, n_ver, n_ts, n_lvl, n_zero;

	if (dict_cls == Nil || arr_cls == Nil || num_cls == Nil) {
		return nil;
	}
	rw_settings_read_live_battery(&level, &charging);
	(void)charging;
	root = ((id (*)(id, SEL))objc_msgSend)((id)dict_cls, sel_registerName("dictionary"));
	g24 = ((id (*)(id, SEL))objc_msgSend)((id)dict_cls, sel_registerName("dictionary"));
	g24_inner = ((id (*)(id, SEL))objc_msgSend)((id)dict_cls, sel_registerName("dictionary"));
	gdays = ((id (*)(id, SEL))objc_msgSend)((id)dict_cls, sel_registerName("dictionary"));
	last_chg = ((id (*)(id, SEL))objc_msgSend)((id)dict_cls, sel_registerName("dictionary"));
	pt = ((id (*)(id, SEL))objc_msgSend)((id)dict_cls, sel_registerName("dictionary"));
	empty_arr = ((id (*)(id, SEL))objc_msgSend)((id)arr_cls, sel_registerName("array"));
	n_ver = ((id (*)(id, SEL, double))objc_msgSend)((id)num_cls, sel_registerName("numberWithDouble:"), 1.0);
	n_ts = ((id (*)(id, SEL, double))objc_msgSend)((id)num_cls, sel_registerName("numberWithDouble:"), now_ts);
	n_lvl = ((id (*)(id, SEL, int))objc_msgSend)((id)num_cls, sel_registerName("numberWithInt:"), level);
	n_zero = ((id (*)(id, SEL, int))objc_msgSend)((id)num_cls, sel_registerName("numberWithInt:"), 0);

	rw_dict_set(pt, CFSTR("PLBatteryUITimestampKey"), n_ts);
	rw_dict_set(pt, CFSTR("PLBatteryUIBatteryLevelsKey"), n_lvl);
	rw_dict_set(g24_inner, CFSTR("PLBatteryUIBatteryLevelsKey"),
	    ((id (*)(id, SEL, id))objc_msgSend)((id)arr_cls, sel_registerName("arrayWithObject:"), pt));
	rw_dict_set(g24_inner, CFSTR("PLBatteryUIQueryTime"), n_ts);
	rw_dict_set(g24_inner, CFSTR("PLBatteryUIGraphScreenOnUsageTimeKey"), n_zero);
	rw_dict_set(g24_inner, CFSTR("PLBatteryUIGraphScreenOffUsageTimeKey"), n_zero);
	rw_dict_set(g24, CFSTR("PLBatteryUIAppArrayKey"), empty_arr);
	rw_dict_set(g24, CFSTR("PLBatteryUIGraphKey"), g24_inner);
	rw_dict_set(gdays, CFSTR("PLBatteryUIAppArrayKey"), empty_arr);
	rw_dict_set(gdays, CFSTR("PLBatteryUIGraphKey"),
	    ((id (*)(id, SEL))objc_msgSend)((id)dict_cls, sel_registerName("dictionary")));
	rw_dict_set(last_chg, CFSTR("PLBatteryUITimestampKey"), n_ts);
	rw_dict_set(last_chg, CFSTR("PLBatteryUIBatteryLevelsKey"), n_lvl);

	rw_dict_set(root, CFSTR("PLBatteryUIXPCVersionKey"), n_ver);
	rw_dict_set(root, CFSTR("PLBatteryUIQueryTime"), n_ts);
	rw_dict_set(root, CFSTR("PLBatteryUIAppArrayKey"), empty_arr);
	rw_dict_set(root, CFSTR("PLBatteryUISuggestionArrayKey"), empty_arr);
	rw_dict_set(root, CFSTR("PLBatteryUILastChargeKey"), last_chg);
	rw_dict_set(root, CFSTR("PLBatteryUIGraph24hrs"), g24);
	rw_dict_set(root, CFSTR("PLBatteryUIGraphDays"), gdays);
	return root;
}

static void
rw_bui_run_query(id self, SEL _cmd)
{
	typedef void (*fn_t)(id, SEL);
	IMP orig_fn;

	if (rw_settings_battery_should_short_circuit(g_v29_fix_enabled, rw_mach_service_available(RW_SETTINGS_POWERLOG_SVC))) {
		id resp = rw_settings_make_battery_fallback_response();
		if (resp != nil && rw_responds(self, sel_registerName("setQueryResult:"))) {
			((void (*)(id, SEL, id))objc_msgSend)(self, sel_registerName("setQueryResult:"), resp);
		}
		if (__sync_bool_compare_and_swap(&g_log_battery, 0, 1)) {
			say("[redwood26-settings] battery: fast fallback (%s absent)\n", RW_SETTINGS_POWERLOG_SVC);
		}
		return;
	}
	orig_fn = __atomic_load_n(&g_orig_bui_run_query, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		((fn_t)orig_fn)(self, _cmd);
	}
}

static void
rw_bui_query_backend(id self, SEL _cmd, id query, void (^completion)(id))
{
	typedef void (*fn_t)(id, SEL, id, void (^)(id));
	IMP orig_fn;

	if (rw_settings_battery_should_short_circuit(g_v29_fix_enabled, rw_mach_service_available(RW_SETTINGS_POWERLOG_SVC))) {
		if (__sync_bool_compare_and_swap(&g_log_battery, 0, 1)) {
			say("[redwood26-settings] battery: fast fallback (%s absent)\n", RW_SETTINGS_POWERLOG_SVC);
		}
		if (completion != NULL) {
			void (^copied)(id) = Block_copy(completion);
			if (copied != NULL) {
				dispatch_async(dispatch_get_main_queue(), ^{
					void *pool = objc_autoreleasePoolPush();
					copied(rw_settings_make_battery_fallback_response());
					objc_autoreleasePoolPop(pool);
				});
				Block_release(copied);
			}
		}
		return;
	}
	orig_fn = __atomic_load_n(&g_orig_bui_query_backend, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		((fn_t)orig_fn)(self, _cmd, query, completion);
	}
}

/* ---- 11b. Wave-101 Battery Health real SM8750 DSP capacity/cycles fallback (0 powerlogd) ---- */

static bool
rw_read_sysctl_i32(const char *name, int32_t *out)
{
	int32_t v = 0;
	size_t sz = sizeof(v);

	if (name == NULL || out == NULL) {
		return false;
	}
	if (sysctlbyname(name, &v, &sz, NULL, 0) != 0 || sz != sizeof(v)) {
		return false;
	}
	*out = v;
	return true;
}

static bool
rw_query_live_battery_health(int *out_max_pct, int *out_cycles)
{
	int32_t full_uah = 0, design_uah = 0, cycles = 0;
	int pct = -1;

	if (rw_read_sysctl_i32("kern.redwood.battery_full_uah", &full_uah) &&
	    rw_read_sysctl_i32("kern.redwood.battery_design_uah", &design_uah)) {
		pct = rw_settings_calc_battery_max_cap_pct(full_uah, design_uah);
	}
	(void)rw_read_sysctl_i32("kern.redwood.battery_cycles", &cycles);
	if (out_max_pct != NULL) {
		*out_max_pct = pct;
	}
	if (out_cycles != NULL) {
		*out_cycles = (cycles > 0) ? (int)cycles : 0;
	}
	return pct > 0;
}

static int
rw_bui_genuine_status(id self, SEL _cmd)
{
	typedef int (*fn_t)(id, SEL);
	IMP orig_fn = __atomic_load_n(&g_orig_bui_genuine_status, __ATOMIC_ACQUIRE);
	int res = orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd) : -1;
	int pct = -1;

	if (g_v29_fix_enabled && res == -1 && rw_query_live_battery_health(&pct, NULL)) {
		return 1;
	}
	return res;
}

static int
rw_bui_max_cap_percent(id self, SEL _cmd, id *out_err)
{
	typedef int (*fn_t)(id, SEL, id *);
	IMP orig_fn = __atomic_load_n(&g_orig_bui_max_cap, __ATOMIC_ACQUIRE);
	int res = orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd, out_err) : -1;
	int pct = -1;

	if (g_v29_fix_enabled && res <= 0 && rw_query_live_battery_health(&pct, NULL)) {
		if (out_err != NULL) {
			*out_err = nil;
		}
		return pct;
	}
	return res;
}

static int
rw_bui_service_state(id self, SEL _cmd)
{
	typedef int (*fn_t)(id, SEL);
	IMP orig_fn = __atomic_load_n(&g_orig_bui_service_state, __ATOMIC_ACQUIRE);
	int res = orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd) : -1;
	int pct = -1;

	if (g_v29_fix_enabled && (res == -1 || res == 7) && rw_query_live_battery_health(&pct, NULL)) {
		return rw_settings_calc_battery_service_state(pct);
	}
	return res;
}

static unsigned int
rw_bui_service_flags(id self, SEL _cmd)
{
	typedef unsigned int (*fn_t)(id, SEL);
	IMP orig_fn = __atomic_load_n(&g_orig_bui_service_flags, __ATOMIC_ACQUIRE);
	unsigned int res = orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd) : 0x100u;
	int pct = -1;

	if (g_v29_fix_enabled && res == 0x100u && rw_query_live_battery_health(&pct, NULL)) {
		return 0u;
	}
	return res;
}

static int
rw_bui_mgmt_state(id self, SEL _cmd)
{
	typedef int (*fn_t)(id, SEL);
	IMP orig_fn = __atomic_load_n(&g_orig_bui_mgmt_state, __ATOMIC_ACQUIRE);
	int res = orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd) : 0;
	int pct = -1;

	if (g_v29_fix_enabled && res == 0 && rw_query_live_battery_health(&pct, NULL)) {
		return rw_settings_calc_battery_mgmt_state(res, pct);
	}
	return res;
}

static void
rw_bhui_get_battery_info(id self, SEL _cmd)
{
	typedef void (*fn_t)(id, SEL);
	IMP orig_fn = __atomic_load_n(&g_orig_bhui_get_info, __ATOMIC_ACQUIRE);

	if (orig_fn != NULL) {
		((fn_t)orig_fn)(self, _cmd);
	}
	if (!g_v29_fix_enabled || self == nil) {
		return;
	}
	if (rw_responds(self, sel_registerName("batteryCycleCount")) &&
	    rw_responds(self, sel_registerName("setBatteryCycleCount:"))) {
		id cur = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("batteryCycleCount"));
		int cycles = 0;
		if (cur == nil && rw_query_live_battery_health(NULL, &cycles) && cycles > 0) {
			Class num_cls = objc_getClass("NSNumber");
			if (num_cls != Nil) {
				id n = ((id (*)(id, SEL, int))objc_msgSend)(
				    (id)num_cls, sel_registerName("numberWithInt:"), cycles);
				if (n != nil) {
					((void (*)(id, SEL, id))objc_msgSend)(
					    self, sel_registerName("setBatteryCycleCount:"), n);
				}
			}
		}
	}
}

/* ---- 12. Settings -> Search nil-plist & OBPrivacy guard (v29 Track 2A-A) ---- */

static id
rw_spot_load_specifiers(id self, SEL _cmd, id plist_name, id target)
{
	typedef id (*fn_t)(id, SEL, id, id);
	IMP orig_fn = __atomic_load_n(&g_orig_spot_load_spec, __ATOMIC_ACQUIRE);
	id res = orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd, plist_name, target) : nil;

	if (g_v29_fix_enabled && rw_settings_spotlight_needs_nil_plist_fallback(res == nil)) {
		Class ma_cls = objc_getClass("NSMutableArray");
		if (__sync_bool_compare_and_swap(&g_log_spotlight_ui, 0, 1)) {
			say("[redwood26-settings] search-settings: nil plist fallback -> NSMutableArray\n");
		}
		if (ma_cls != Nil) {
			return ((id (*)(id, SEL))objc_msgSend)((id)ma_cls, sel_registerName("array"));
		}
	}
	return res;
}

static id
rw_oblink_button_title(id self, SEL _cmd)
{
	typedef id (*fn_t)(id, SEL);
	IMP orig_fn = __atomic_load_n(&g_orig_oblink_title, __ATOMIC_ACQUIRE);
	id res = orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd) : nil;
	return (g_v29_fix_enabled && res == nil) ? (id)CFSTR("") : res;
}

static id
rw_obflow_button_title(id self, SEL _cmd)
{
	typedef id (*fn_t)(id, SEL);
	IMP orig_fn = __atomic_load_n(&g_orig_obflow_title, __ATOMIC_ACQUIRE);
	id res = orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd) : nil;
	return (g_v29_fix_enabled && res == nil) ? (id)CFSTR("") : res;
}

/* ---- 13. Settings bottom search bar zero-daemon local bilingual catalog (v30 Track 2B) ---- */

static id
rw_cfstr_from_utf8_len(const char *s, size_t n)
{
	if (s == NULL || n == 0u) {
		return nil;
	}
	CFStringRef cf = CFStringCreateWithBytes(kCFAllocatorDefault, (const UInt8 *)s, (CFIndex)n, kCFStringEncodingUTF8, false);
	return cf != NULL ? ((id (*)(id, SEL))objc_msgSend)((id)cf, sel_registerName("autorelease")) : nil;
}

static id
rw_cs_build_local_items(const char *query)
{
	Class arr_cls = objc_getClass("NSMutableArray");
	Class item_cls = objc_getClass("CSSearchableItem");
	Class attr_cls = objc_getClass("CSSearchableItemAttributeSet");
	Class url_cls = objc_getClass("NSURL");
	const char *cur = k_rw_settings_catalog_blob;
	struct rw_search_span sp;
	id items;
	size_t idx = 0u;

	if (arr_cls == Nil || item_cls == Nil || attr_cls == Nil || url_cls == Nil) {
		return nil;
	}
	items = ((id (*)(id, SEL))objc_msgSend)((id)arr_cls, sel_registerName("array"));
	if (items == nil) {
		return nil;
	}
	while (rw_settings_catalog_next(&cur, &sp)) {
		char url_buf[160], icon_buf[96], uid_buf[64];
		int ulen, ilen, dlen;
		id attr, url, item, title, sub, icon_id, uid;

		idx++;
		if (!rw_settings_search_match_span(query, &sp)) {
			continue;
		}
		ulen = snprintf(url_buf, sizeof(url_buf), "settings-navigation://com.apple.Settings.%.*s", (int)sp.n[3], sp.p[3]);
		ilen = snprintf(icon_buf, sizeof(icon_buf), "com.apple.graphic-icon.%.*s", (int)sp.n[4], sp.p[4]);
		dlen = snprintf(uid_buf, sizeof(uid_buf), "rw.settings.%zu", idx);
		if (ulen <= 0 || ulen >= (int)sizeof(url_buf) ||
		    ilen <= 0 || ilen >= (int)sizeof(icon_buf) ||
		    dlen <= 0 || dlen >= (int)sizeof(uid_buf)) {
			continue;
		}
		attr = ((id (*)(id, SEL))objc_msgSend)((id)attr_cls, sel_registerName("alloc"));
		attr = ((id (*)(id, SEL, id))objc_msgSend)(attr, sel_registerName("initWithItemContentType:"), (id)CFSTR("public.item"));
		if (attr == nil) {
			continue;
		}
		title = rw_cfstr_from_utf8_len(sp.p[0], sp.n[0]);
		sub = rw_cfstr_from_utf8_len(sp.p[1], sp.n[1]);
		icon_id = rw_cfstr_from_utf8_len(icon_buf, (size_t)ilen);
		uid = rw_cfstr_from_utf8_len(uid_buf, (size_t)dlen);
		url = ((id (*)(id, SEL, id))objc_msgSend)((id)url_cls, sel_registerName("URLWithString:"),
		    rw_cfstr_from_utf8_len(url_buf, (size_t)ulen));
		if (title != nil) {
			((void (*)(id, SEL, id))objc_msgSend)(attr, sel_registerName("setTitle:"), title);
		}
		if (sub != nil && rw_responds(attr, sel_registerName("setSubtitle:"))) {
			((void (*)(id, SEL, id))objc_msgSend)(attr, sel_registerName("setSubtitle:"), sub);
		}
		if (url != nil) {
			((void (*)(id, SEL, id))objc_msgSend)(attr, sel_registerName("setURL:"), url);
		}
		if (icon_id != nil && rw_responds(attr, sel_registerName("setThumbnailContentType:"))) {
			((void (*)(id, SEL, id))objc_msgSend)(attr, sel_registerName("setThumbnailContentType:"), icon_id);
		}
		if (rw_responds(attr, sel_registerName("setThumbnailBundleID:"))) {
			((void (*)(id, SEL, id))objc_msgSend)(attr, sel_registerName("setThumbnailBundleID:"), (id)CFSTR("com.apple.Preferences"));
		}
		item = ((id (*)(id, SEL))objc_msgSend)((id)item_cls, sel_registerName("alloc"));
		item = ((id (*)(id, SEL, id, id, id))objc_msgSend)(
		    item, sel_registerName("initWithUniqueIdentifier:domainIdentifier:attributeSet:"),
		    uid, (id)CFSTR("com.apple.Settings"), attr);
		((void (*)(id, SEL))objc_msgSend)(attr, sel_registerName("release"));
		if (item != nil) {
			((void (*)(id, SEL, id))objc_msgSend)(items, sel_registerName("addObject:"), item);
			((void (*)(id, SEL))objc_msgSend)(item, sel_registerName("release"));
		}
	}
	return items;
}

static BOOL
rw_cs_disable_semantic(id self, SEL _cmd)
{
	typedef BOOL (*fn_t)(id, SEL);
	IMP orig_fn;

	if (rw_settings_search_should_disable_semantic(g_v29_fix_enabled, rw_mach_service_available(RW_SETTINGS_SKD_SVC))) {
		return YES;
	}
	orig_fn = __atomic_load_n(&g_orig_cs_disable_sem, __ATOMIC_ACQUIRE);
	return orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd) : NO;
}

static id
rw_cs_init_common(id self, SEL _cmd, id qstr, id ctx, IMP orig_fn)
{
	typedef id (*fn_t)(id, SEL, id, id);
	id inst;

	if (rw_settings_search_should_disable_semantic(g_v29_fix_enabled, rw_mach_service_available(RW_SETTINGS_SKD_SVC))) {
		if (ctx != nil && rw_responds(ctx, sel_registerName("setDisableSemanticSearch:"))) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(ctx, sel_registerName("setDisableSemanticSearch:"), YES);
		}
	}
	inst = orig_fn != NULL ? ((fn_t)orig_fn)(self, _cmd, qstr, ctx) : nil;
	if (inst != nil && qstr != nil) {
		objc_setAssociatedObject(inst, &k_rw_cs_qstr_key, qstr, OBJC_ASSOCIATION_COPY_NONATOMIC);
	}
	return inst;
}

static id
rw_cs_init_uq(id self, SEL _cmd, id qstr, id ctx)
{
	return rw_cs_init_common(self, _cmd, qstr, ctx, __atomic_load_n(&g_orig_cs_init_uq, __ATOMIC_ACQUIRE));
}

static id
rw_cs_init_q(id self, SEL _cmd, id qstr, id ctx)
{
	return rw_cs_init_common(self, _cmd, qstr, ctx, __atomic_load_n(&g_orig_cs_init_q, __ATOMIC_ACQUIRE));
}

static void
rw_cs_query_start(id self, SEL _cmd)
{
	typedef void (*fn_t)(id, SEL);
	IMP orig_fn = __atomic_load_n(&g_orig_cs_start, __ATOMIC_ACQUIRE);
	id qstr = g_is_preferences_app ? objc_getAssociatedObject(self, &k_rw_cs_qstr_key) : nil;

	if (qstr != nil && rw_settings_search_should_use_local_catalog(
	    g_v29_fix_enabled,
	    rw_mach_service_available(RW_SETTINGS_INDEX_SVC),
	    rw_mach_service_available(RW_SETTINGS_SKD_SVC))) {
		id q_ref = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("retain"));
		id qs_ref = ((id (*)(id, SEL))objc_msgSend)(qstr, sel_registerName("retain"));
		dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
			void *pool = objc_autoreleasePoolPush();
			char qbuf[160];
			BOOL cancelled = rw_responds(q_ref, sel_registerName("isCancelled")) &&
			    ((BOOL (*)(id, SEL))objc_msgSend)(q_ref, sel_registerName("isCancelled"));
			if (!cancelled) {
				qbuf[0] = '\0';
				(void)rw_nsstring_to_cstr(qs_ref, qbuf, sizeof(qbuf));
				id items = rw_cs_build_local_items(qbuf);
				unsigned long cnt = (items != nil && rw_responds(items, sel_registerName("count")))
				    ? ((unsigned long (*)(id, SEL))objc_msgSend)(items, sel_registerName("count"))
				    : 0ul;
				if (__atomic_fetch_add(&g_log_cs_query, 1, __ATOMIC_RELAXED) < 4) {
					say("[redwood26-settings] search-bar: local catalog '%s' -> %lu items\n", qbuf, cnt);
				}
				if (cnt > 0ul) {
					id fih = rw_responds(q_ref, sel_registerName("foundItemsHandler"))
					    ? ((id (*)(id, SEL))objc_msgSend)(q_ref, sel_registerName("foundItemsHandler")) : nil;
					if (fih != nil && rw_responds(q_ref, sel_registerName("handleFoundItems:"))) {
						((void (*)(id, SEL, id))objc_msgSend)(q_ref, sel_registerName("handleFoundItems:"), items);
					} else if (rw_responds(q_ref, sel_registerName("foundItemHandler"))) {
						void (^single_cb)(id) = ((void (^(*)(id, SEL))(id))objc_msgSend)(q_ref, sel_registerName("foundItemHandler"));
						if (single_cb != NULL) {
							for (unsigned long k = 0; k < cnt; k++) {
								single_cb(((id (*)(id, SEL, unsigned long))objc_msgSend)(items, sel_registerName("objectAtIndex:"), k));
							}
						}
					}
				}
				if (rw_responds(q_ref, sel_registerName("handleCompletion:"))) {
					((void (*)(id, SEL, id))objc_msgSend)(q_ref, sel_registerName("handleCompletion:"), nil);
				}
			}
			((void (*)(id, SEL))objc_msgSend)(qs_ref, sel_registerName("release"));
			((void (*)(id, SEL))objc_msgSend)(q_ref, sel_registerName("release"));
			objc_autoreleasePoolPop(pool);
		});
		return;
	}
	if (orig_fn != NULL) {
		((fn_t)orig_fn)(self, _cmd);
	}
}

/*
 * Wave-100: Async, rate-limited CoreSpotlight <-> UserDefaults drift self-healer for Preferences.
 * Runs once on a background queue right after launch (~5 ms, ~1s before SettingsAppSearchIndexManager).
 * If >=20 lastIndexed_* domains are marked non-empty in com.apple.Preferences.plist while CoreSpotlight
 * holds <10 domains, clears stale lastIndexed_* keys so native Settings.Host re-indexes all ~150 domains.
 */
static void
rw_settings_schedule_search_index_heal(void)
{
	if (!g_is_preferences_app || !g_v29_fix_enabled) {
		return;
	}
	if (!__sync_bool_compare_and_swap(&g_search_heal_scheduled, 0, 1)) {
		return;
	}
	dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
		void *pool = objc_autoreleasePoolPush();
		Class ud_cls, arr_cls, set_cls, ctx_cls, q_cls;
		id ud, dict, keys, stale_keys, doms, ctx, q, fetch_attrs, bundles;
		int64_t now_sec, last_heal;
		size_t marked_nonempty = 0u;
		unsigned long kcnt, i;

		if (!rw_mach_service_available(RW_SETTINGS_INDEX_SVC)) {
			objc_autoreleasePoolPop(pool);
			return;
		}
		ud_cls = objc_getClass("NSUserDefaults");
		arr_cls = objc_getClass("NSMutableArray");
		set_cls = objc_getClass("NSMutableSet");
		if (ud_cls == Nil || arr_cls == Nil || set_cls == Nil) {
			objc_autoreleasePoolPop(pool);
			return;
		}
		ud = ((id (*)(id, SEL))objc_msgSend)((id)ud_cls, sel_registerName("standardUserDefaults"));
		if (ud == nil) {
			objc_autoreleasePoolPop(pool);
			return;
		}
		now_sec = (int64_t)time(NULL);
		last_heal = (int64_t)((long (*)(id, SEL, id))objc_msgSend)(
		    ud, sel_registerName("integerForKey:"), (id)CFSTR("RWSettingsSearchHealLastTs"));
		if (last_heal > 0 && now_sec >= last_heal && (now_sec - last_heal) < 300) {
			objc_autoreleasePoolPop(pool);
			return;
		}
		dict = ((id (*)(id, SEL))objc_msgSend)(ud, sel_registerName("dictionaryRepresentation"));
		keys = (dict != nil && rw_responds(dict, sel_registerName("allKeys")))
		    ? ((id (*)(id, SEL))objc_msgSend)(dict, sel_registerName("allKeys"))
		    : nil;
		kcnt = (keys != nil && rw_responds(keys, sel_registerName("count")))
		    ? ((unsigned long (*)(id, SEL))objc_msgSend)(keys, sel_registerName("count"))
		    : 0ul;
		stale_keys = ((id (*)(id, SEL))objc_msgSend)((id)arr_cls, sel_registerName("alloc"));
		stale_keys = ((id (*)(id, SEL))objc_msgSend)(stale_keys, sel_registerName("init"));
		if (stale_keys == nil) {
			objc_autoreleasePoolPop(pool);
			return;
		}
		for (i = 0ul; i < kcnt; i++) {
			id k = ((id (*)(id, SEL, unsigned long))objc_msgSend)(keys, sel_registerName("objectAtIndex:"), i);
			char kbuf[256];
			if (!rw_nsstring_to_cstr(k, kbuf, sizeof(kbuf))) {
				continue;
			}
			if (strncmp(kbuf, "lastIndexed_", 12) != 0) {
				continue;
			}
			((void (*)(id, SEL, id))objc_msgSend)(stale_keys, sel_registerName("addObject:"), k);
			id v = ((id (*)(id, SEL, id))objc_msgSend)(dict, sel_registerName("objectForKey:"), k);
			char vbuf[128];
			if (rw_nsstring_to_cstr(v, vbuf, sizeof(vbuf)) && rw_settings_marker_has_items(vbuf)) {
				marked_nonempty++;
			}
		}
		if (marked_nonempty < 20u) {
			((void (*)(id, SEL))objc_msgSend)(stale_keys, sel_registerName("release"));
			objc_autoreleasePoolPop(pool);
			return;
		}

		(void)dlopen("/System/Library/Frameworks/CoreSpotlight.framework/CoreSpotlight", RTLD_LAZY | RTLD_LOCAL);
		ctx_cls = objc_getClass("CSSearchQueryContext");
		q_cls = objc_getClass("CSSearchQuery");
		if (ctx_cls == Nil || q_cls == Nil) {
			((void (*)(id, SEL))objc_msgSend)(stale_keys, sel_registerName("release"));
			objc_autoreleasePoolPop(pool);
			return;
		}
		ctx = ((id (*)(id, SEL))objc_msgSend)((id)ctx_cls, sel_registerName("alloc"));
		ctx = ((id (*)(id, SEL))objc_msgSend)(ctx, sel_registerName("init"));
		if (ctx == nil) {
			((void (*)(id, SEL))objc_msgSend)(stale_keys, sel_registerName("release"));
			objc_autoreleasePoolPop(pool);
			return;
		}
		Class nsarr_cls = objc_getClass("NSArray");
		fetch_attrs = (nsarr_cls != Nil)
		    ? ((id (*)(id, SEL, id))objc_msgSend)((id)nsarr_cls, sel_registerName("arrayWithObject:"), (id)CFSTR("_kMDItemDomainIdentifier"))
		    : nil;
		bundles = (nsarr_cls != Nil)
		    ? ((id (*)(id, SEL, id))objc_msgSend)((id)nsarr_cls, sel_registerName("arrayWithObject:"), (id)CFSTR("com.apple.Preferences"))
		    : nil;
		if (fetch_attrs != nil && rw_responds(ctx, sel_registerName("setFetchAttributes:"))) {
			((void (*)(id, SEL, id))objc_msgSend)(ctx, sel_registerName("setFetchAttributes:"), fetch_attrs);
		}
		if (bundles != nil && rw_responds(ctx, sel_registerName("setBundleIDs:"))) {
			((void (*)(id, SEL, id))objc_msgSend)(ctx, sel_registerName("setBundleIDs:"), bundles);
		}
		if (rw_responds(ctx, sel_registerName("setDisableSemanticSearch:"))) {
			((void (*)(id, SEL, BOOL))objc_msgSend)(ctx, sel_registerName("setDisableSemanticSearch:"), YES);
		}
		q = ((id (*)(id, SEL))objc_msgSend)((id)q_cls, sel_registerName("alloc"));
		q = ((id (*)(id, SEL, id, id))objc_msgSend)(q, sel_registerName("initWithQueryString:queryContext:"), (id)CFSTR("** == \"*\""), ctx);
		((void (*)(id, SEL))objc_msgSend)(ctx, sel_registerName("release"));
		if (q == nil) {
			((void (*)(id, SEL))objc_msgSend)(stale_keys, sel_registerName("release"));
			objc_autoreleasePoolPop(pool);
			return;
		}
		doms = ((id (*)(id, SEL))objc_msgSend)((id)set_cls, sel_registerName("alloc"));
		doms = ((id (*)(id, SEL))objc_msgSend)(doms, sel_registerName("init"));
		if (doms == nil) {
			((void (*)(id, SEL))objc_msgSend)(q, sel_registerName("release"));
			((void (*)(id, SEL))objc_msgSend)(stale_keys, sel_registerName("release"));
			objc_autoreleasePoolPop(pool);
			return;
		}

		__block id q_hold = q;
		__block id doms_hold = doms;
		__block id keys_hold = stale_keys;

		void (^found_blk)(id) = ^(id items) {
			if (items == nil || !rw_responds(items, sel_registerName("count"))) {
				return;
			}
			unsigned long cnt = ((unsigned long (*)(id, SEL))objc_msgSend)(items, sel_registerName("count"));
			bool cancel_early = false;
			pthread_mutex_lock(&g_search_heal_lock);
			if (doms_hold != nil) {
				for (unsigned long j = 0ul; j < cnt; j++) {
					id it = ((id (*)(id, SEL, unsigned long))objc_msgSend)(items, sel_registerName("objectAtIndex:"), j);
					id d = (it != nil && rw_responds(it, sel_registerName("domainIdentifier")))
					    ? ((id (*)(id, SEL))objc_msgSend)(it, sel_registerName("domainIdentifier"))
					    : nil;
					if (d != nil) {
						((void (*)(id, SEL, id))objc_msgSend)(doms_hold, sel_registerName("addObject:"), d);
					}
				}
				if (((unsigned long (*)(id, SEL))objc_msgSend)(doms_hold, sel_registerName("count")) >= 10ul) {
					cancel_early = true;
				}
			}
			id q_cancel = cancel_early ? q_hold : nil;
			pthread_mutex_unlock(&g_search_heal_lock);
			if (q_cancel != nil && rw_responds(q_cancel, sel_registerName("cancel"))) {
				((void (*)(id, SEL))objc_msgSend)(q_cancel, sel_registerName("cancel"));
			}
		};

		void (^comp_blk)(id) = ^(id err) {
			void *cpool = objc_autoreleasePoolPush();
			size_t cs_doms = 0u;
			id loc_doms, loc_keys, loc_q;
			pthread_mutex_lock(&g_search_heal_lock);
			loc_doms = doms_hold; doms_hold = nil;
			loc_keys = keys_hold; keys_hold = nil;
			loc_q = q_hold; q_hold = nil;
			pthread_mutex_unlock(&g_search_heal_lock);
			if (loc_doms != nil) {
				cs_doms = (size_t)((unsigned long (*)(id, SEL))objc_msgSend)(loc_doms, sel_registerName("count"));
			}
			if (err == nil && loc_keys != nil &&
			    rw_settings_search_index_needs_heal(
			        g_v29_fix_enabled, true, marked_nonempty, cs_doms, (int64_t)time(NULL), last_heal)) {
				Class ud_c2 = objc_getClass("NSUserDefaults");
				id ud2 = ud_c2 != Nil ? ((id (*)(id, SEL))objc_msgSend)((id)ud_c2, sel_registerName("standardUserDefaults")) : nil;
				if (ud2 != nil) {
					unsigned long sc = ((unsigned long (*)(id, SEL))objc_msgSend)(loc_keys, sel_registerName("count"));
					for (unsigned long j = 0ul; j < sc; j++) {
						id rk = ((id (*)(id, SEL, unsigned long))objc_msgSend)(loc_keys, sel_registerName("objectAtIndex:"), j);
						if (rk != nil) {
							((void (*)(id, SEL, id))objc_msgSend)(ud2, sel_registerName("removeObjectForKey:"), rk);
						}
					}
					((void (*)(id, SEL, long, id))objc_msgSend)(
					    ud2, sel_registerName("setInteger:forKey:"), (long)time(NULL), (id)CFSTR("RWSettingsSearchHealLastTs"));
					((void (*)(id, SEL))objc_msgSend)(ud2, sel_registerName("synchronize"));
					say("[redwood26-settings] search-index self-heal: cleared %lu stale lastIndexed_* keys (marked=%zu, cs_domains=%zu)\n",
					    sc, marked_nonempty, cs_doms);
				}
			}
			if (loc_q != nil) {
				if (rw_responds(loc_q, sel_registerName("setFoundItemsHandler:"))) {
					((void (*)(id, SEL, id))objc_msgSend)(loc_q, sel_registerName("setFoundItemsHandler:"), nil);
				}
				if (rw_responds(loc_q, sel_registerName("setCompletionHandler:"))) {
					((void (*)(id, SEL, id))objc_msgSend)(loc_q, sel_registerName("setCompletionHandler:"), nil);
				}
				((void (*)(id, SEL))objc_msgSend)(loc_q, sel_registerName("release"));
			}
			if (loc_doms != nil) {
				((void (*)(id, SEL))objc_msgSend)(loc_doms, sel_registerName("release"));
			}
			if (loc_keys != nil) {
				((void (*)(id, SEL))objc_msgSend)(loc_keys, sel_registerName("release"));
			}
			objc_autoreleasePoolPop(cpool);
		};

		((void (*)(id, SEL, id))objc_msgSend)(q, sel_registerName("setFoundItemsHandler:"), (id)found_blk);
		((void (*)(id, SEL, id))objc_msgSend)(q, sel_registerName("setCompletionHandler:"), (id)comp_blk);
		((void (*)(id, SEL))objc_msgSend)(q, sel_registerName("start"));
		objc_autoreleasePoolPop(pool);
	});
}

static void
rw_settings_v29_apply_hooks(void)
{
	if (!g_is_preferences_app || !g_v29_fix_enabled) {
		return;
	}
	if (!__atomic_load_n(&g_hooked_battery, __ATOMIC_ACQUIRE)) {
		Class c1 = objc_getClass("BatteryUsageQueryModule");
		Class c2 = objc_getClass("PLBatteryUIBackendModel");
		if ((c1 != Nil || c2 != Nil) && __sync_bool_compare_and_swap(&g_hooked_battery, 0, 1)) {
			int ok = 0;
			ok += rw_hook_inst(c1, "queryBackend:withCompletion:", (IMP)rw_bui_query_backend, &g_orig_bui_query_backend);
			ok += rw_hook_inst(c2, "runQuery", (IMP)rw_bui_run_query, &g_orig_bui_run_query);
			__atomic_fetch_add(&g_hooks_installed_total, ok, __ATOMIC_RELAXED);
			say_hook("hook Battery=%d/2\n", ok);
		}
	}
	if (!__atomic_load_n(&g_hooked_batt_health, __ATOMIC_ACQUIRE)) {
		Class rcls = objc_getClass("BatteryUIResourceClass");
		Class hcls = objc_getClass("BatteryHealthUIController");
		if (rcls != Nil && hcls != Nil && __sync_bool_compare_and_swap(&g_hooked_batt_health, 0, 1)) {
			int ok = 0;
			ok += rw_hook_cls(rcls, "genuineBatteryStatus", (IMP)rw_bui_genuine_status, &g_orig_bui_genuine_status);
			ok += rw_hook_cls(rcls, "getBatteryMaximumCapacityPercentWithError:", (IMP)rw_bui_max_cap_percent, &g_orig_bui_max_cap);
			ok += rw_hook_cls(rcls, "getBatteryHealthServiceState", (IMP)rw_bui_service_state, &g_orig_bui_service_state);
			ok += rw_hook_cls(rcls, "getBatteryHealthServiceFlags", (IMP)rw_bui_service_flags, &g_orig_bui_service_flags);
			ok += rw_hook_cls(rcls, "getManagementState", (IMP)rw_bui_mgmt_state, &g_orig_bui_mgmt_state);
			ok += rw_hook_inst(hcls, "getBatteryInformation", (IMP)rw_bhui_get_battery_info, &g_orig_bhui_get_info);
			__atomic_fetch_add(&g_hooks_installed_total, ok, __ATOMIC_RELAXED);
			say_hook("hook BattHealth=%d/6\n", ok);
		}
	}
	if (!__atomic_load_n(&g_hooked_spotlight_ui, __ATOMIC_ACQUIRE)) {
		Class c = objc_getClass("SpotlightSettingsController");
		if (c != Nil && __sync_bool_compare_and_swap(&g_hooked_spotlight_ui, 0, 1)) {
			int ok = rw_hook_inst(c, "loadSpecifiersFromPlistName:target:", (IMP)rw_spot_load_specifiers, &g_orig_spot_load_spec);
			__atomic_fetch_add(&g_hooks_installed_total, ok, __ATOMIC_RELAXED);
			say_hook("hook Spotlight=%d\n", ok);
		}
	}
	if (!__atomic_load_n(&g_hooked_obprivacy, __ATOMIC_ACQUIRE)) {
		Class c1 = objc_getClass("OBPrivacyLinkController");
		Class c2 = objc_getClass("OBPrivacyFlow");
		if ((c1 != Nil || c2 != Nil) && __sync_bool_compare_and_swap(&g_hooked_obprivacy, 0, 1)) {
			int ok = 0;
			ok += rw_hook_inst(c1, "localizedButtonTitle", (IMP)rw_oblink_button_title, &g_orig_oblink_title);
			ok += rw_hook_inst(c2, "localizedButtonTitle", (IMP)rw_obflow_button_title, &g_orig_obflow_title);
			__atomic_fetch_add(&g_hooks_installed_total, ok, __ATOMIC_RELAXED);
			say_hook("hook OBPrivacy=%d/2\n", ok);
		}
	}
	if (!__atomic_load_n(&g_hooked_cs_query, __ATOMIC_ACQUIRE)) {
		Class c1 = objc_getClass("CSSearchQueryContext");
		Class c2 = objc_getClass("CSUserQuery");
		Class c3 = objc_getClass("CSSearchQuery");
		if ((c1 != Nil || c2 != Nil || c3 != Nil) && __sync_bool_compare_and_swap(&g_hooked_cs_query, 0, 1)) {
			int ok = 0;
			ok += rw_hook_inst(c1, "disableSemanticSearch", (IMP)rw_cs_disable_semantic, &g_orig_cs_disable_sem);
			ok += rw_hook_inst(c2, "initWithUserQueryString:userQueryContext:", (IMP)rw_cs_init_uq, &g_orig_cs_init_uq);
			ok += rw_hook_inst(c2, "initWithUserQueryString:queryContext:", (IMP)rw_cs_init_q, &g_orig_cs_init_q);
			ok += rw_hook_inst(c3, "start", (IMP)rw_cs_query_start, &g_orig_cs_start);
			__atomic_fetch_add(&g_hooks_installed_total, ok, __ATOMIC_RELAXED);
			say_hook("hook CSQuery=%d/4\n", ok);
		}
	}
}

/* ---- Lazy framework hook installation (safe across NSBundle load + dyld add_image) ---- */

static void
rw_settings_image_inspect(const struct mach_header *mh, uint32_t *filetype_out, const char **base_out)
{
	*filetype_out = 0u;
	*base_out = NULL;
	if (mh == NULL || mh->magic != MH_MAGIC_64) {
		return;
	}
	const struct mach_header_64 *mh64 = (const struct mach_header_64 *)mh;
	*filetype_out = mh64->filetype;
	if (mh64->ncmds == 0u || mh64->ncmds > 4096u || mh64->sizeofcmds > (4u * 1024u * 1024u)) {
		return;
	}
	const uint8_t *p = (const uint8_t *)(mh64 + 1);
	const uint8_t *end = p + mh64->sizeofcmds;
	for (uint32_t i = 0u; i < mh64->ncmds; i++) {
		if ((size_t)(end - p) < sizeof(struct load_command)) {
			return;
		}
		const struct load_command *lc = (const struct load_command *)p;
		if (lc->cmdsize < sizeof(struct load_command) || (size_t)(end - p) < (size_t)lc->cmdsize) {
			return;
		}
		if (lc->cmd == LC_ID_DYLIB && lc->cmdsize >= sizeof(struct dylib_command)) {
			const struct dylib_command *dc = (const struct dylib_command *)p;
			uint32_t off = dc->dylib.name.offset;
			if (off >= sizeof(struct dylib_command) && off < lc->cmdsize) {
				const char *nm = (const char *)(p + off);
				if (memchr(nm, '\0', (size_t)(lc->cmdsize - off)) != NULL) {
					const char *slash = strrchr(nm, '/');
					*base_out = (slash != NULL && slash[1] != '\0') ? (slash + 1) : nm;
				}
			}
			return;
		}
		p += lc->cmdsize;
	}
}

static void
rw_settings_install_hooks(void)
{
	Class cls;

	if (!__atomic_load_n(&g_active, __ATOMIC_ACQUIRE)) {
		return;
	}
	if (!g_is_preferences_app) {
		rw_settings_wifi_apply_hooks();
		return;
	}
	pthread_mutex_lock(&g_hook_lock);

	if (!__atomic_load_n(&g_hooked_nsurl, __ATOMIC_RELAXED)) {
		cls = objc_getClass("NSURL");
		if (cls != Nil) {
			int ok = 0;
			ok += rw_hook_cls(cls, "fileURLWithPath:isDirectory:", (IMP)rw_nsurl_fileURLWithPath_isDirectory, &g_orig_url_cls_with_dir);
			ok += rw_hook_cls(cls, "fileURLWithPath:", (IMP)rw_nsurl_fileURLWithPath, &g_orig_url_cls_no_dir);
			ok += rw_hook_inst(cls, "initFileURLWithPath:isDirectory:", (IMP)rw_nsurl_initFileURLWithPath_isDirectory, &g_orig_url_init_with_dir);
			ok += rw_hook_inst(cls, "initFileURLWithPath:", (IMP)rw_nsurl_initFileURLWithPath, &g_orig_url_init_no_dir);
			if (ok > 0) {
				__atomic_store_n(&g_hooked_nsurl, 1, __ATOMIC_RELEASE);
				__atomic_fetch_add(&g_hooks_installed_total, ok, __ATOMIC_RELAXED);
				say_hook("hook NSURL=%d/4\n", ok);
			}
		}
	}

	if (!__atomic_load_n(&g_hooked_carkit_mgr, __ATOMIC_RELAXED)) {
		cls = objc_getClass("CRPairedVehicleManager");
		if (cls != Nil) {
			int ok = 0;
			ok += rw_hook_inst(cls, "syncFetchAllVehiclesWithCompletion:", (IMP)rw_carkit_fetch_vehicles_completion, NULL);
			ok += rw_hook_inst(cls, "fetchAllVehiclesWithCompletion:", (IMP)rw_carkit_fetch_vehicles_completion, NULL);
			if (ok > 0) {
				__atomic_store_n(&g_hooked_carkit_mgr, 1, __ATOMIC_RELEASE);
				__atomic_fetch_add(&g_hooks_installed_total, ok, __ATOMIC_RELAXED);
				say_hook("hook CarKitMgr=%d/2\n", ok);
			}
		}
	}

	if (!__atomic_load_n(&g_hooked_carkit_cli, __ATOMIC_RELAXED)) {
		cls = objc_getClass("CRCarKitServiceClient");
		if (cls != Nil) {
			if (rw_hook_inst(cls, "performSynchronousServiceBlock:errorHandler:", (IMP)rw_carkit_perform_sync_block, NULL)) {
				__atomic_store_n(&g_hooked_carkit_cli, 1, __ATOMIC_RELEASE);
				__atomic_fetch_add(&g_hooks_installed_total, 1, __ATOMIC_RELAXED);
				say_hook("hook CarKitCli=1\n");
			}
		}
	}

	if (!__atomic_load_n(&g_hooked_coredata, __ATOMIC_RELAXED)) {
		cls = objc_getClass("NSPersistentStoreCoordinator");
		if (cls != Nil) {
			int ok = 0;
			ok += rw_hook_inst(cls, "addPersistentStoreWithDescription:completionHandler:", (IMP)rw_psc_add_store_with_desc, &g_orig_psc_add_store);
			ok += rw_hook_inst(cls, "addPersistentStoreWithType:configuration:URL:options:error:", (IMP)rw_psc_add_store_with_type, &g_orig_psc_add_type);
			if (ok > 0) {
				__atomic_store_n(&g_hooked_coredata, 1, __ATOMIC_RELEASE);
				__atomic_fetch_add(&g_hooks_installed_total, ok, __ATOMIC_RELAXED);
				say_hook("hook CoreData=%d/2\n", ok);
			}
		}
	}

	if (!__atomic_load_n(&g_hooked_cbxpc, __ATOMIC_RELAXED)) {
		bool btd_present = (access("/usr/sbin/bluetoothd", X_OK) == 0);
		if (!rw_settings_should_install_bt_fallback(btd_present)) {
			__atomic_store_n(&g_hooked_cbxpc, 1, __ATOMIC_RELEASE);
		} else {
			cls = objc_getClass("CBXpcConnection");
			if (cls != Nil) {
				int ok = 0;
				ok += rw_hook_inst(cls, "sendSyncMsg:args:", (IMP)rw_cbxpc_send_sync_msg, NULL);
				ok += rw_hook_inst(cls, "_sendBarrier", (IMP)rw_cbxpc_send_barrier, NULL);
				if (ok > 0) {
					__atomic_store_n(&g_hooked_cbxpc, 1, __ATOMIC_RELEASE);
					__atomic_fetch_add(&g_hooks_installed_total, ok, __ATOMIC_RELAXED);
					say_hook("hook CBXpc=%d/2\n", ok);
				}
			}
		}
	}

	if (!__atomic_load_n(&g_hooked_sa_support, __ATOMIC_RELAXED)) {
		cls = objc_getClass("SASupport");
		if (cls != Nil) {
			int ok = 0;
			ok += rw_hook_cls(cls, "getDiskCapacity", (IMP)rw_sa_get_disk_capacity, &g_orig_sa_get_cap);
			ok += rw_hook_cls(cls, "getDiskUsed", (IMP)rw_sa_get_disk_used, &g_orig_sa_get_used);
			if (ok > 0) {
				__atomic_store_n(&g_hooked_sa_support, 1, __ATOMIC_RELEASE);
				__atomic_fetch_add(&g_hooks_installed_total, ok, __ATOMIC_RELAXED);
				say_hook("hook SASupport=%d/2\n", ok);
			}
		}
	}

	if (!__atomic_load_n(&g_hooked_sa_vol, __ATOMIC_RELAXED)) {
		cls = objc_getClass("SAVolumeSizer");
		if (cls != Nil) {
			int ok = 0;
			ok += rw_hook_cls(cls, "computeSizeOfVolumeAtURL:options:completionHandler:", (IMP)rw_sa_vol_compute_opts, &g_orig_sa_vol_opts);
			ok += rw_hook_cls(cls, "computeSizeOfVolumeAtURL:completionHandler:", (IMP)rw_sa_vol_compute_simple, &g_orig_sa_vol_simple);
			if (ok > 0) {
				__atomic_store_n(&g_hooked_sa_vol, 1, __ATOMIC_RELEASE);
				__atomic_fetch_add(&g_hooks_installed_total, ok, __ATOMIC_RELAXED);
				say_hook("hook SAVol=%d/2\n", ok);
			}
		}
	}

	if (!__atomic_load_n(&g_hooked_sa_sizer, __ATOMIC_RELAXED)) {
		cls = objc_getClass("SAAppSizer");
		if (cls != Nil) {
			int ok = 0;
			ok += rw_hook_inst(cls, "startObservingWithScanOptions:updateHandler:", (IMP)rw_sa_start_observing_opts, &g_orig_sa_start_opts);
			ok += rw_hook_inst(cls, "startObservingWithUpdateHandler:", (IMP)rw_sa_start_observing_simple, &g_orig_sa_start_simple);
			if (ok > 0) {
				__atomic_store_n(&g_hooked_sa_sizer, 1, __ATOMIC_RELEASE);
				__atomic_fetch_add(&g_hooks_installed_total, ok, __ATOMIC_RELAXED);
				say_hook("hook SASizer=%d/2\n", ok);
			}
		}
	}

	if (!__atomic_load_n(&g_hooked_st_disk, __ATOMIC_RELAXED)) {
		cls = objc_getClass("STStorageDiskMonitor");
		if (cls != Nil) {
			int ok = 0;
			ok += rw_hook_inst(cls, "deviceSize", (IMP)rw_st_device_size, &g_orig_st_device_size);
			ok += rw_hook_inst(cls, "storageSpace", (IMP)rw_st_storage_space, &g_orig_st_storage_space);
			if (ok > 0) {
				__atomic_store_n(&g_hooked_st_disk, 1, __ATOMIC_RELEASE);
				__atomic_fetch_add(&g_hooks_installed_total, ok, __ATOMIC_RELAXED);
				say_hook("hook STDisk=%d/2\n", ok);
			}
		}
	}

	if (!__atomic_load_n(&g_hooked_about, __ATOMIC_RELAXED)) {
		cls = objc_getClass("PSGAboutDataSource");
		if (cls != Nil) {
			int ok = 0;
			ok += rw_hook_inst(cls, "deviceName:", (IMP)rw_about_device_name, &g_orig_about_dev_name);
			ok += rw_hook_inst(cls, "setDeviceName:specifier:", (IMP)rw_about_set_device_name, &g_orig_about_set_dev_name);
			ok += rw_hook_inst(cls, "_setValue:forSpecifierWithKey:", (IMP)rw_about_set_value_for_key, &g_orig_about_set_val);
			if (ok > 0) {
				__atomic_store_n(&g_hooked_about, 1, __ATOMIC_RELEASE);
				__atomic_fetch_add(&g_hooks_installed_total, ok, __ATOMIC_RELAXED);
				say_hook("hook About=%d/3\n", ok);
			}
		}
	}

	pthread_mutex_unlock(&g_hook_lock);
	rw_settings_hm_apply_hooks();
	rw_settings_wifi_apply_hooks();
	rw_settings_v29_apply_hooks();
}

static BOOL
rw_nsbundle_load_err(id self, SEL _cmd, id *out_err)
{
	typedef BOOL (*fn_t)(id, SEL, id *);
	IMP orig = __atomic_load_n(&g_orig_bundle_load_err, __ATOMIC_ACQUIRE);
	BOOL res = orig != NULL ? ((fn_t)orig)(self, _cmd, out_err) : NO;
	if (g_is_preferences_app && !__atomic_load_n(&g_log_spotlight_bundle, __ATOMIC_ACQUIRE) &&
	    rw_responds(self, sel_registerName("bundlePath"))) {
		char pbuf[256];
		id bp = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("bundlePath"));
		if (rw_nsstring_to_cstr(bp, pbuf, sizeof(pbuf)) && strstr(pbuf, "SpotlightSetting") != NULL &&
		    __sync_bool_compare_and_swap(&g_log_spotlight_bundle, 0, 1)) {
			say_hook("[redwood26-settings] SpotlightSetting.bundle load=%d\n", res ? 1 : 0);
		}
	}
	if (res) {
		rw_settings_install_hooks();
	}
	return res;
}

static BOOL
rw_nsbundle_load(id self, SEL _cmd)
{
	typedef BOOL (*fn_t)(id, SEL);
	IMP orig = __atomic_load_n(&g_orig_bundle_load, __ATOMIC_ACQUIRE);
	BOOL res = orig != NULL ? ((fn_t)orig)(self, _cmd) : NO;
	if (res) {
		rw_settings_install_hooks();
	}
	return res;
}

static void
rw_on_dyld_image_added(const struct mach_header *mh, intptr_t vmaddr_slide)
{
	(void)vmaddr_slide;
	if (!__atomic_load_n(&g_active, __ATOMIC_ACQUIRE) ||
	    __atomic_load_n(&g_in_add_image_register, __ATOMIC_ACQUIRE)) {
		return;
	}
	bool wifi_done = !g_wifi_settings_fix_enabled ||
	    (__atomic_load_n(&g_hooked_otclique, __ATOMIC_ACQUIRE) &&
	     __atomic_load_n(&g_hooked_lacontext, __ATOMIC_ACQUIRE));
	bool hm_done = !g_hm_guard_enabled ||
	    (__atomic_load_n(&g_hooked_hm_client, __ATOMIC_ACQUIRE) &&
	     __atomic_load_n(&g_hooked_pahms, __ATOMIC_ACQUIRE));
	bool v29_done = !g_v29_fix_enabled ||
	    (__atomic_load_n(&g_hooked_battery, __ATOMIC_ACQUIRE) &&
	     __atomic_load_n(&g_hooked_batt_health, __ATOMIC_ACQUIRE) &&
	     __atomic_load_n(&g_hooked_spotlight_ui, __ATOMIC_ACQUIRE) &&
	     __atomic_load_n(&g_hooked_obprivacy, __ATOMIC_ACQUIRE) &&
	     __atomic_load_n(&g_hooked_cs_query, __ATOMIC_ACQUIRE));
	bool core_done =
	    __atomic_load_n(&g_hooked_carkit_mgr, __ATOMIC_ACQUIRE) &&
	    __atomic_load_n(&g_hooked_carkit_cli, __ATOMIC_ACQUIRE) &&
	    __atomic_load_n(&g_hooked_coredata, __ATOMIC_ACQUIRE) &&
	    __atomic_load_n(&g_hooked_cbxpc, __ATOMIC_ACQUIRE) &&
	    __atomic_load_n(&g_hooked_sa_support, __ATOMIC_ACQUIRE) &&
	    __atomic_load_n(&g_hooked_sa_vol, __ATOMIC_ACQUIRE) &&
	    __atomic_load_n(&g_hooked_sa_sizer, __ATOMIC_ACQUIRE) &&
	    __atomic_load_n(&g_hooked_st_disk, __ATOMIC_ACQUIRE) &&
	    __atomic_load_n(&g_hooked_about, __ATOMIC_ACQUIRE);

	uint32_t ftype = 0u;
	const char *base = NULL;
	rw_settings_image_inspect(mh, &ftype, &base);
	unsigned act = rw_settings_image_action(
	    false, g_is_preferences_app, wifi_done, hm_done, v29_done, core_done,
	    ftype, base != NULL, base);
	if (act == RW_SET_IMG_NONE) {
		return;
	}
	if ((act & RW_SET_IMG_WIFI) != 0u) {
		rw_settings_wifi_apply_hooks();
	}
	if ((act & RW_SET_IMG_HM) != 0u) {
		rw_settings_hm_apply_hooks();
	}
	if ((act & RW_SET_IMG_V29) != 0u) {
		rw_settings_v29_apply_hooks();
	}
	if ((act & RW_SET_IMG_CORE) != 0u &&
	    __atomic_exchange_n(&g_dyld_async_pending, 1, __ATOMIC_ACQ_REL) == 0) {
		dispatch_async(dispatch_get_main_queue(), ^{
			__atomic_store_n(&g_dyld_async_pending, 0, __ATOMIC_RELEASE);
			rw_settings_install_hooks();
		});
	}
}

__attribute__((constructor))
static void
redwood26_settings_init(void)
{
	const char *name = getprogname();
	Class bcls;

	if (!rw_settings_is_target_process(name)) {
		return;
	}
	g_is_preferences_app = rw_settings_should_install_preferences_only_hooks(name);
	g_settings_verbose = rw_settings_verbose_enabled(getenv("RW_SETTINGS_VERBOSE"));
	__atomic_store_n(&g_active, 1, __ATOMIC_RELEASE);
	g_hm_guard_enabled = rw_settings_hm_guard_enabled(getenv("RW_HEARING_MODE_GUARD"));
	g_wifi_settings_fix_enabled = rw_settings_wifi_fix_enabled(getenv("RW_WIFI_SETTINGS_FIX"));
	g_v29_fix_enabled = rw_settings_v29_fix_enabled(getenv("RW_V29_SETTINGS_FIX"));

	if (g_is_preferences_app) {
		rw_ensure_fallback_dir();
		rw_ensure_system_device_name();

		bcls = objc_getClass("NSBundle");
		if (bcls != Nil && !__atomic_load_n(&g_hooked_nsbundle, __ATOMIC_ACQUIRE)) {
			int ok = 0;
			ok += rw_hook_inst(bcls, "loadAndReturnError:", (IMP)rw_nsbundle_load_err, &g_orig_bundle_load_err);
			ok += rw_hook_inst(bcls, "load", (IMP)rw_nsbundle_load, &g_orig_bundle_load);
			if (ok > 0) {
				__atomic_store_n(&g_hooked_nsbundle, 1, __ATOMIC_RELEASE);
			}
		}
	}

	rw_settings_install_hooks();
	if (g_is_preferences_app) {
		rw_settings_schedule_search_index_heal();
		say("[redwood26-settings] v29 companion loaded in Preferences (hm=%d wifi=%d v29=%d hooks=%d)\n",
		    g_hm_guard_enabled ? 1 : 0, g_wifi_settings_fix_enabled ? 1 : 0,
		    g_v29_fix_enabled ? 1 : 0, __atomic_load_n(&g_hooks_installed_total, __ATOMIC_RELAXED));
	} else {
		say("[redwood26-settings] v29 companion loaded in %s (Passwords-only OTClique+LAContext wifi=%d hooks=%d)\n",
		    name != NULL ? name : "?", g_wifi_settings_fix_enabled ? 1 : 0,
		    __atomic_load_n(&g_hooks_installed_total, __ATOMIC_RELAXED));
	}

	bool passwords_done = !g_is_preferences_app &&
	    (!g_wifi_settings_fix_enabled ||
	     (__atomic_load_n(&g_hooked_otclique, __ATOMIC_ACQUIRE) &&
	      __atomic_load_n(&g_hooked_lacontext, __ATOMIC_ACQUIRE)));
	if (!passwords_done) {
		/* Suppress dyld's 400-600x synchronous replay of already-loaded images right after init pass. */
		__atomic_store_n(&g_in_add_image_register, 1, __ATOMIC_RELEASE);
		_dyld_register_func_for_add_image(rw_on_dyld_image_added);
		__atomic_store_n(&g_in_add_image_register, 0, __ATOMIC_RELEASE);
		rw_settings_install_hooks();
	}
}

#endif /* !RW_SETTINGS_HOST_TEST */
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
    ap = argparse.ArgumentParser(description="Build & sign libredwood26_settings.dylib (Preferences companion)")
    ap.add_argument("--out-dylib", type=Path, default=DEFAULT_OUT_DYLIB, help="Output dylib path")
    ap.add_argument("--emit-c", type=Path, default=None, help="Optional path to save generated C source")
    args = ap.parse_args()

    out_dylib: Path = args.out_dylib
    out_dylib.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="settings_fix_t114_") as td:
        src_c = Path(td) / "settings_fix_t113.c"
        src_c.write_text(SETTINGS_FIX_T113_C, encoding="utf-8", newline="\n")
        if args.emit_c is not None:
            args.emit_c.parent.mkdir(parents=True, exist_ok=True)
            args.emit_c.write_text(SETTINGS_FIX_T113_C, encoding="utf-8", newline="\n")

        run([
            "xnu-clang", "-arch", "arm64e",
            "-isysroot", str(IOS_SDK),
            "-miphoneos-version-min=17.0",
            "-Oz", "-fblocks", "-dynamiclib",
            "-Wall", "-Wextra", "-Wformat=2", "-Werror",
            "-install_name", "/redwood/lib/libredwood26_settings.dylib",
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

    # Strict symbol, install_name & selector audits (verified against 23G90__iPhone18,1 DSC)
    assert "/redwood/lib/libredwood26_settings.dylib" in otool_l
    assert "PrivateFrameworks" not in otool_l
    assert ("anni" + "bale") not in strings_out.lower()
    for tok in (
        "Preferences",
        "fileURLWithPath:isDirectory:",
        "initFileURLWithPath:isDirectory:",
        "CRPairedVehicleManager",
        "syncFetchAllVehiclesWithCompletion:",
        "CRCarKitServiceClient",
        "performSynchronousServiceBlock:errorHandler:",
        "NSPersistentStoreCoordinator",
        "addPersistentStoreWithDescription:completionHandler:",
        "com.apple.ScreenTimeAgent.persistence",
        "com.apple.spaceattributiond",
        "CBXpcConnection",
        "sendSyncMsg:args:",
        "_sendBarrier",
        "SASupport",
        "getDiskCapacity",
        "getDiskUsed",
        "SAVolumeSizer",
        "SAAppSizer",
        "startObservingWithScanOptions:updateHandler:",
        "SAAppSizerResults",
        "updateBundleIDs:withAppSize:",
        "populateAppsData",
        "STStorageDiskMonitor",
        "storageSpace",
        "PSGAboutDataSource",
        "User Data Capacity",
        "User Data Available",
        "SCDynamicStoreCopyComputerName",
        "SCPreferencesSetComputerName",
        "SCDynamicStoreSetValue",
        "bootstrap_look_up",
        "/usr/sbin/bluetoothd",
        "HMServiceClient",
        "_ensureXPCStarted",
        "PAHMSManager",
        "setupHearingModeService",
        "com.apple.HearingModeService",
        "RW_HEARING_MODE_GUARD",
        "OTClique",
        "fetchUserControllableViewsSyncingEnabled:",
        "com.apple.cloudd",
        "com.apple.cloudasset.cloudd",
        "LAContext",
        "evaluatePolicy:options:reply:",
        "evaluatePolicy:localizedReason:reply:",
        "canEvaluatePolicy:error:",
        "MKBGetDeviceLockState",
        "com.apple.LocalAuthentication",
        "RW_WIFI_SETTINGS_FIX",
        "Passwords",
        "RW_V29_SETTINGS_FIX",
        "BatteryUsageQueryModule",
        "PLBatteryUIBackendModel",
        "PLBatteryUIXPCVersionKey",
        "com.apple.powerlogHelperd.XPCService.xpc",
        "IOPSCopyPowerSourcesInfo",
        "SpotlightSettingsController",
        "loadSpecifiersFromPlistName:target:",
        "OBPrivacyLinkController",
        "localizedButtonTitle",
        "CSSearchQueryContext",
        "disableSemanticSearch",
        "setDisableSemanticSearch:",
        "CSUserQuery",
        "initWithUserQueryString:userQueryContext:",
        "CSSearchableItem",
        "CSSearchableItemAttributeSet",
        "handleFoundItems:",
        "handleCompletion:",
        "settings-navigation://com.apple.Settings.%.*s",
        "com.apple.spotlightknowledged",
        "com.apple.spotlight.IndexAgent",
        "RWSettingsSearchHealLastTs",
        "lastIndexed_",
    ):
        assert tok in strings_out, f"Missing expected token in dylib: {tok}"

    sz = out_dylib.stat().st_size
    zsz = zlib_size(out_dylib)
    sha = sha256_file(out_dylib)
    print(f"\nBUILT {out_dylib}: raw={sz} B, zlib={zsz} B (target < {TARGET_ZLIB_BYTES} B, hard cap < {MAX_ZLIB_BYTES} B), sha256={sha}")
    assert zsz < MAX_ZLIB_BYTES, f"Compressed dylib too large: {zsz} B >= {MAX_ZLIB_BYTES} B"
    print("LIBREDWOOD26_SETTINGS_T114_OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
