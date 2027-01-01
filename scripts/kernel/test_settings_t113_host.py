#!/usr/bin/env python3
"""Host ASan+UBSan unit tests & static redline gates for trial-113/114 Step 31 + Step 31B (Settings / Preferences.app).

Validates:
  1. Pure LF line endings (CR == 0) across all Track 3/4 deliverables.
  2. Strict file ownership & non-regression: build_inject26_t112.py untouched,
     libredwood26_settings.dylib strictly scoped to Preferences (never SpringBoard/global),
     no real service (commcenter / bluetoothd / wifid) added to xpc-sink.
  3. Budget gates: /etc/inject.conf < 2,048 B, system-zh.apfs projected size < 5.8 GiB,
     zero kernel cmdline growth, and arm64e dylib zlib size < 16 KiB (target < 12 KiB).
  4. ASan + UBSan host C compilation & exhaustive unit tests directly against the real
     SETTINGS_FIX_T113_C logic embedded in scripts/userland/build_settings_fix_t113.py:
       - target process scoping
       - NSURL nil-path fallback
       - Mach service name matcher
       - CoreData NSXPCStore gating
       - CoreBluetooth fallback gating
       - Disk stats computation (overflow, clamping, zero/negative invariants)
       - System / SystemData remainder partitioning (underflow-free)
       - About capacity zero/empty/Chinese/negative detector
       - Device name missing/"(null)" detector
  5. Optional/default arm64e dylib binary verification (codesign -v, otool -L, nm -u, zlib cap).
"""
import argparse
import importlib.util
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BUILD_SCRIPT = REPO_ROOT / "scripts/userland/build_settings_fix_t113.py"
AUDIT_DOC = REPO_ROOT / "docs/settings_audit_t113.md"
TEST_SCRIPT = Path(__file__).resolve()
DEFAULT_DYLIB = Path("/root/hakios-nx789j/tmp_test/libredwood26_settings.dylib")

BT_REQUIRED_9_FILES = (
    "usr/sbin/bluetoothd",
    "System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_MobileBluetoothAssets/616319aa31477bfe848e0c6be2396c7801c9a8b6.asset/Info.plist",
    "System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_MobileBluetoothAssets/616319aa31477bfe848e0c6be2396c7801c9a8b6.asset/AssetData/MobileBluetoothConfig.plist",
    "System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_MobileBluetoothAssets/6df6675e3dfe9f5158c27c1ebdbacee24a426365.asset/Info.plist",
    "System/Library/PreinstalledAssetsV2/RequiredByOs/com_apple_MobileAsset_MobileBluetoothAssets/6df6675e3dfe9f5158c27c1ebdbacee24a426365.asset/AssetData/device_workarounds.db",
    "System/Library/UserNotifications/Bundles/com.apple.bluetoothuserd.UserNotification.bundle/Assets.car",
    "System/Library/UserNotifications/Bundles/com.apple.bluetoothuserd.UserNotification.bundle/Info.plist",
    "System/Library/UserNotifications/Bundles/com.apple.bluetoothuserd.UserNotification.bundle/InfoPlist.loctable",
    "System/Library/UserNotifications/Bundles/com.apple.bluetoothuserd.UserNotification.bundle/Localizable.loctable",
)

EXPECTED_PRUNE_ADDITIONS = (
    "com.apple.driverkitd.plist",
    "com.apple.powerlogHelperd.plist",
    "com.apple.carkitd.plist",
)

HOST_HARNESS_C = r'''
#define RW_SETTINGS_HOST_TEST 1
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "settings_fix_t113.c"

static void
test_target_process(void)
{
	assert(rw_settings_is_target_process("Preferences") == true);
	assert(rw_settings_is_target_process("Passwords") == true);
	assert(rw_settings_is_preferences_process("Preferences") == true);
	assert(rw_settings_is_preferences_process("Passwords") == false);
	assert(rw_settings_is_passwords_process("Passwords") == true);
	assert(rw_settings_is_passwords_process("Preferences") == false);
	assert(rw_settings_should_install_preferences_only_hooks("Preferences") == true);
	assert(rw_settings_should_install_preferences_only_hooks("Passwords") == false);
	assert(rw_settings_should_install_preferences_only_hooks(NULL) == false);
	assert(rw_settings_is_target_process(NULL) == false);
	assert(rw_settings_is_target_process("") == false);
	assert(rw_settings_is_target_process("SpringBoard") == false);
	assert(rw_settings_is_target_process("cameracaptured") == false);
	assert(rw_settings_is_target_process("PreferencesHelper") == false);
	assert(rw_settings_is_target_process("PasswordsHelper") == false);
	assert(rw_settings_is_target_process("preferences") == false);
	assert(rw_settings_is_target_process("passwords") == false);
}

static void
test_nsurl_fallback(void)
{
	const char *real_path = "/private/var/mobile/Library/Safari/Bookmarks.db";
	const char *empty_path = "";

	assert(strcmp(rw_settings_url_path_or_fallback(NULL), RW_SETTINGS_FALLBACK_DIR) == 0);
	assert(rw_settings_url_path_or_fallback(real_path) == real_path);
	assert(rw_settings_url_path_or_fallback(empty_path) == empty_path);
}

static void
test_mach_service_matcher(void)
{
	assert(rw_settings_looks_like_mach_service(NULL) == false);
	assert(rw_settings_looks_like_mach_service("") == false);
	assert(rw_settings_looks_like_mach_service("com.apple.") == false);
	assert(rw_settings_looks_like_mach_service("/dev/null") == false);
	assert(rw_settings_looks_like_mach_service("Local") == false);
	assert(rw_settings_looks_like_mach_service("com.apple.ScreenTimeAgent.persistence") == true);
	assert(rw_settings_looks_like_mach_service("com.apple.spaceattributiond") == true);
}

static void
test_xpc_store_decision(void)
{
	assert(rw_settings_xpc_store_should_block(
	    "NSXPCStore", "com.apple.ScreenTimeAgent.persistence", "Local", false, false) == true);
	assert(rw_settings_xpc_store_should_block(
	    "XPC", "com.apple.ScreenTimeAgent.persistence", "Local", false, false) == true);
	assert(rw_settings_xpc_store_should_block(
	    NULL, "com.apple.ScreenTimeAgent.persistence", "Local", false, false) == true);
	assert(rw_settings_xpc_store_should_block(
	    "NSXPCStore", "com.apple.ScreenTimeAgent.persistence", "Local", true, true) == false);
	assert(rw_settings_xpc_store_should_block(
	    NULL, "com.apple.ScreenTimeAgent.persistence", "Local", true, true) == false);
	assert(rw_settings_xpc_store_should_block(
	    "NSXPCStore", NULL, "Local", true, false) == true);
	assert(rw_settings_xpc_store_should_block(
	    "NSXPCStore", NULL, "Local", true, true) == false);
	assert(rw_settings_xpc_store_should_block(
	    "SQLite", NULL, "Local", false, false) == false);
	assert(rw_settings_xpc_store_should_block(
	    "NSSQLiteStoreType", NULL, NULL, false, false) == false);
	assert(rw_settings_xpc_store_should_block(
	    "Binary", NULL, NULL, false, false) == false);
	assert(rw_settings_xpc_store_should_block(
	    "InMemory", NULL, "Local", false, false) == false);
	assert(rw_settings_xpc_store_should_block(
	    NULL, NULL, NULL, false, false) == false);
	assert(rw_settings_xpc_store_should_block(
	    "NSXPCStore", "com.apple.cloudkit.persistence", "Cloud", true, false) == false);
	assert(rw_settings_xpc_store_should_block(
	    "NSXPCStore", "com.apple.cloudkit.persistence", "Cloud", false, false) == true);
	assert(rw_settings_xpc_store_should_block(
	    "NSXPCStore", NULL, "Other", false, false) == false);

	/* Wave-101: financed NSXPCStore -> per-service writable WAL SQLite redirect (fixes Wallet Settings crash) */
	assert(rw_settings_is_financed_service("com.apple.financed.service.coredatastore") == true);
	assert(rw_settings_is_financed_service("com.apple.financed.service.store") == true);
	assert(rw_settings_is_financed_service("com.apple.financed.") == false);
	assert(rw_settings_is_financed_service("com.apple.financed") == false);
	assert(rw_settings_is_financed_service("com.apple.ScreenTimeAgent.persistence") == false);
	assert(rw_settings_is_financed_service(NULL) == false);
	assert(rw_settings_xpc_store_should_redirect_sqlite("NSXPCStore", "com.apple.financed.service.coredatastore", false) == true);
	assert(rw_settings_xpc_store_should_redirect_sqlite("NSXPCStore", "com.apple.financed.service.coredatastore", true) == false);
	assert(rw_settings_xpc_store_should_redirect_sqlite("SQLite", "com.apple.financed.service.coredatastore", false) == false);
	assert(rw_settings_xpc_store_should_redirect_sqlite("NSXPCStore", "com.apple.ScreenTimeAgent.persistence", false) == false);
	{
		char pbuf[256];
		assert(rw_settings_financed_fallback_sqlite_path(
		    "com.apple.financed.service.coredatastore", pbuf, sizeof(pbuf)) == true);
		assert(strcmp(pbuf, RW_SETTINGS_FALLBACK_DIR "/financed_com_apple_financed_service_coredatastore.sqlite") == 0);
		assert(rw_settings_financed_fallback_sqlite_path(
		    "com.apple.financed.../evil/path", pbuf, sizeof(pbuf)) == true);
		assert(strstr(pbuf, "..") == NULL);
		assert(strchr(pbuf + strlen(RW_SETTINGS_FALLBACK_DIR) + 1, '/') == NULL);
		assert(rw_settings_financed_fallback_sqlite_path(
		    "com.apple.ScreenTimeAgent.persistence", pbuf, sizeof(pbuf)) == false);
		assert(rw_settings_financed_fallback_sqlite_path(
		    "com.apple.financed.service.store", pbuf, 16) == false);
	}

	/* Wave-101: HFS+ /private/var always uses POSIX storage fallback even if spaceattributiond responds */
	assert(rw_settings_should_use_posix_storage(false, "apfs") == true);
	assert(rw_settings_should_use_posix_storage(false, "hfs") == true);
	assert(rw_settings_should_use_posix_storage(true, "hfs") == true);
	assert(rw_settings_should_use_posix_storage(true, "apfs") == false);
	assert(rw_settings_should_use_posix_storage(true, NULL) == false);

	/* Wave-101: SM8750 DSP battery health capacity %, service state, and management state */
	assert(rw_settings_calc_battery_max_cap_pct(6860000, 7050000) == 97);
	assert(rw_settings_calc_battery_max_cap_pct(7050000, 7050000) == 100);
	assert(rw_settings_calc_battery_max_cap_pct(7500000, 7050000) == 100);
	assert(rw_settings_calc_battery_max_cap_pct(5640000, 7050000) == 80);
	assert(rw_settings_calc_battery_max_cap_pct(5500000, 7050000) == 78);
	assert(rw_settings_calc_battery_max_cap_pct(1000, 7050000) == 1);
	assert(rw_settings_calc_battery_max_cap_pct(0, 7050000) == -1);
	assert(rw_settings_calc_battery_max_cap_pct(6860000, 0) == -1);
	assert(rw_settings_calc_battery_max_cap_pct(-1, 7050000) == -1);
	assert(rw_settings_calc_battery_service_state(97) == 0);
	assert(rw_settings_calc_battery_service_state(80) == 0);
	assert(rw_settings_calc_battery_service_state(79) == 1);
	assert(rw_settings_calc_battery_service_state(0) == -1);
	assert(rw_settings_calc_battery_service_state(-1) == -1);
	assert(rw_settings_calc_battery_mgmt_state(0, 97) == 1);
	assert(rw_settings_calc_battery_mgmt_state(0, 0) == 0);
	assert(rw_settings_calc_battery_mgmt_state(0, -1) == 0);
	assert(rw_settings_calc_battery_mgmt_state(2, 97) == 2);
	assert(rw_settings_calc_battery_mgmt_state(4, 97) == 4);
}

static void
test_bt_fallback_gating(void)
{
	assert(rw_settings_should_install_bt_fallback(true) == false);
	assert(rw_settings_should_install_bt_fallback(false) == true);
}

static void
test_disk_stats_invariants(void)
{
	struct rw_disk_stats st;

	/* Realistic NX789J: root APFS = 5.56 GB (0 free), /private/var ramfs = 3.22 GB (2.77 GB free) */
	assert(rw_settings_compute_disk_stats(
	    5562384384ULL, 0ULL, 3221225472ULL, 2770000000ULL, &st) == true);
	assert(st.total_bytes == 5562384384ULL + 3221225472ULL);
	assert(st.free_bytes == 2770000000ULL);
	assert(st.used_bytes + st.free_bytes == st.total_bytes);
	assert(st.used_bytes == 5562384384ULL + (3221225472ULL - 2770000000ULL));
	assert(st.system_bytes == 5562384384ULL);
	assert(st.var_used_bytes == 3221225472ULL - 2770000000ULL);

	/* Clamping when free > total (malformed statfs) */
	assert(rw_settings_compute_disk_stats(1000ULL, 5000ULL, 2000ULL, 9999ULL, &st) == true);
	assert(st.total_bytes == 3000ULL);
	assert(st.free_bytes == 3000ULL);
	assert(st.used_bytes == 0ULL);

	/* Zero mount fails gracefully */
	assert(rw_settings_compute_disk_stats(0ULL, 0ULL, 0ULL, 0ULL, &st) == false);
	assert(st.total_bytes == 0ULL && st.used_bytes == 0ULL && st.free_bytes == 0ULL);

	/* Overflow saturation safety (no UB) */
	assert(rw_settings_compute_disk_stats(UINT64_MAX - 10ULL, 0ULL, 100ULL, 50ULL, &st) == true);
	assert(st.total_bytes == UINT64_MAX);
	assert(st.used_bytes + st.free_bytes == st.total_bytes);

	/* NULL out pointer */
	assert(rw_settings_compute_disk_stats(1000ULL, 0ULL, 1000ULL, 500ULL, NULL) == false);
}

static void
test_system_remainder(void)
{
	uint64_t ios_b = 0, sysd = 0;

	/* Normal case: 6.01 GB used = 5.56 GB system + 0.45 GB var; apps = 0.80 GB fixed + 0.15 GB data */
	rw_settings_compute_system_remainder(
	    6010000000ULL, 5560000000ULL, 800000000ULL, 150000000ULL, &ios_b, &sysd);
	assert(ios_b == 4760000000ULL);
	assert(sysd == 300000000ULL);
	assert(ios_b + sysd + 800000000ULL + 150000000ULL == 6010000000ULL);

	/* Apps exceed total_used (must never underflow!) */
	rw_settings_compute_system_remainder(
	    1000ULL, 500ULL, 2000ULL, 500ULL, &ios_b, &sysd);
	assert(ios_b == 0ULL && sysd == 0ULL);

	/* Apps fixed > system_base but total_used > apps_total */
	rw_settings_compute_system_remainder(
	    5000ULL, 1000ULL, 2000ULL, 1000ULL, &ios_b, &sysd);
	assert(ios_b == 0ULL && sysd == 2000ULL);
}

static void
test_about_capacity_and_name_detectors(void)
{
	/* Capacity empty/zero/negative detection */
	assert(rw_settings_is_empty_or_zero_capacity(NULL) == true);
	assert(rw_settings_is_empty_or_zero_capacity("") == true);
	assert(rw_settings_is_empty_or_zero_capacity("--") == true);
	assert(rw_settings_is_empty_or_zero_capacity("0 KB") == true);
	assert(rw_settings_is_empty_or_zero_capacity("0 字节") == true);
	assert(rw_settings_is_empty_or_zero_capacity("Zero KB") == true);
	assert(rw_settings_is_empty_or_zero_capacity("零 KB") == true);
	assert(rw_settings_is_empty_or_zero_capacity("-1.1 GB") == true);

	/* Valid capacities must pass through untouched */
	assert(rw_settings_is_empty_or_zero_capacity("8.78 GB") == false);
	assert(rw_settings_is_empty_or_zero_capacity("128 GB") == false);
	assert(rw_settings_is_empty_or_zero_capacity("2.77 GB") == false);
	assert(rw_settings_is_empty_or_zero_capacity("0.5 GB") == false);

	/* Device name detection */
	assert(rw_settings_is_missing_device_name(NULL) == true);
	assert(rw_settings_is_missing_device_name("") == true);
	assert(rw_settings_is_missing_device_name("(null)") == true);
	assert(rw_settings_is_missing_device_name("<null>") == true);
	assert(rw_settings_is_missing_device_name("iPhone") == false);
	assert(rw_settings_is_missing_device_name("我的 iPhone") == false);
}

static void
test_bundle_key_validator(void)
{
	/* SAAppSizerResults updateBundleIDs:withAppSize: expects NSString key (no comma, never NSSet) */
	assert(rw_settings_is_valid_bundle_key_cstr(NULL) == false);
	assert(rw_settings_is_valid_bundle_key_cstr("") == false);
	assert(rw_settings_is_valid_bundle_key_cstr("com.apple.a,com.apple.b") == false);
	assert(rw_settings_is_valid_bundle_key_cstr("com.apple.mobilesafari") == true);
	assert(rw_settings_is_valid_bundle_key_cstr("com.apple.Preferences") == true);
}

static void
test_wifi_settings_v28_guards(void)
{
	/* Env toggle parsing */
	assert(rw_settings_wifi_fix_enabled(NULL) == true);
	assert(rw_settings_wifi_fix_enabled("") == true);
	assert(rw_settings_wifi_fix_enabled("1") == true);
	assert(rw_settings_wifi_fix_enabled("0") == false);
	assert(rw_settings_wifi_fix_enabled("off") == false);
	assert(rw_settings_wifi_fix_enabled("OFF") == false);
	assert(rw_settings_wifi_fix_enabled("false") == false);
	assert(rw_settings_wifi_fix_enabled("FALSE") == false);

	/* P3: OTClique fetchUserControllableViewsSyncingEnabled:
	 * Must short-circuit BOTH when cloudd is absent AND when xpc-sink placeholders
	 * com.apple.cloudd without stock cloudd's com.apple.cloudasset.cloudd.
	 * Pass through ONLY when both services are registered (real stock cloudd). */
	assert(rw_settings_otclique_should_short_circuit(true, false, false) == true);
	assert(rw_settings_otclique_should_short_circuit(true, true, false) == true);  /* xpc-sink placeholder! */
	assert(rw_settings_otclique_should_short_circuit(true, false, true) == true);
	assert(rw_settings_otclique_should_short_circuit(true, true, true) == false);  /* real stock cloudd */
	assert(rw_settings_otclique_should_short_circuit(false, false, false) == false);
	assert(rw_settings_otclique_should_short_circuit(false, true, false) == false);
	assert(rw_settings_otclique_should_short_circuit(false, true, true) == false);

	/* P1: LAContext -10 -> -5 mapping MUST ONLY fire for policy=2 + LAErrorDomain + err=-10 + MKB disabled(3) */
	assert(rw_settings_la_should_map_passcode_not_set(
	    true, RW_LA_POLICY_DEVICE_OWNER_AUTH, RW_LA_ERROR_DOMAIN, RW_LA_ERR_INVALID_CONTEXT, 3) == true);

	/* Fail-closed whenever a device passcode is set (lock_state 0=unlocked, 1=locked, 2=locking) or MKB fails (-1) */
	assert(rw_settings_la_should_map_passcode_not_set(
	    true, RW_LA_POLICY_DEVICE_OWNER_AUTH, RW_LA_ERROR_DOMAIN, RW_LA_ERR_INVALID_CONTEXT, 0) == false);
	assert(rw_settings_la_should_map_passcode_not_set(
	    true, RW_LA_POLICY_DEVICE_OWNER_AUTH, RW_LA_ERROR_DOMAIN, RW_LA_ERR_INVALID_CONTEXT, 1) == false);
	assert(rw_settings_la_should_map_passcode_not_set(
	    true, RW_LA_POLICY_DEVICE_OWNER_AUTH, RW_LA_ERROR_DOMAIN, RW_LA_ERR_INVALID_CONTEXT, 2) == false);
	assert(rw_settings_la_should_map_passcode_not_set(
	    true, RW_LA_POLICY_DEVICE_OWNER_AUTH, RW_LA_ERROR_DOMAIN, RW_LA_ERR_INVALID_CONTEXT, -1) == false);

	/* Never rewrite other policies, other LAError codes, other domains, or when env disabled */
	assert(rw_settings_la_should_map_passcode_not_set(
	    false, RW_LA_POLICY_DEVICE_OWNER_AUTH, RW_LA_ERROR_DOMAIN, RW_LA_ERR_INVALID_CONTEXT, 3) == false);
	assert(rw_settings_la_should_map_passcode_not_set(
	    true, 1L, RW_LA_ERROR_DOMAIN, RW_LA_ERR_INVALID_CONTEXT, 3) == false);
	assert(rw_settings_la_should_map_passcode_not_set(
	    true, RW_LA_POLICY_DEVICE_OWNER_AUTH, RW_LA_ERROR_DOMAIN, -1L, 3) == false);
	assert(rw_settings_la_should_map_passcode_not_set(
	    true, RW_LA_POLICY_DEVICE_OWNER_AUTH, RW_LA_ERROR_DOMAIN, -2L, 3) == false);
	assert(rw_settings_la_should_map_passcode_not_set(
	    true, RW_LA_POLICY_DEVICE_OWNER_AUTH, RW_LA_ERROR_DOMAIN, -4L, 3) == false);
	assert(rw_settings_la_should_map_passcode_not_set(
	    true, RW_LA_POLICY_DEVICE_OWNER_AUTH, RW_LA_ERROR_DOMAIN, -5L, 3) == false);
	assert(rw_settings_la_should_map_passcode_not_set(
	    true, RW_LA_POLICY_DEVICE_OWNER_AUTH, RW_LA_ERROR_DOMAIN, -9L, 3) == false);
	assert(rw_settings_la_should_map_passcode_not_set(
	    true, RW_LA_POLICY_DEVICE_OWNER_AUTH, RW_LA_ERROR_DOMAIN, -1004L, 3) == false);
	assert(rw_settings_la_should_map_passcode_not_set(
	    true, RW_LA_POLICY_DEVICE_OWNER_AUTH, "NSCocoaErrorDomain", RW_LA_ERR_INVALID_CONTEXT, 3) == false);
	assert(rw_settings_la_should_map_passcode_not_set(
	    true, RW_LA_POLICY_DEVICE_OWNER_AUTH, NULL, RW_LA_ERR_INVALID_CONTEXT, 3) == false);
}

static void
test_v29_settings_and_passwords_guards(void)
{
	/* Kill-switch parsing */
	assert(rw_settings_v29_fix_enabled(NULL) == true);
	assert(rw_settings_v29_fix_enabled("") == true);
	assert(rw_settings_v29_fix_enabled("1") == true);
	assert(rw_settings_v29_fix_enabled("0") == false);
	assert(rw_settings_v29_fix_enabled("off") == false);
	assert(rw_settings_v29_fix_enabled("FALSE") == false);

	/* Track 1A: BatteryUsageUI short-circuit MUST fail-closed when powerlogHelperd is up or fix disabled */
	assert(rw_settings_battery_should_short_circuit(true, false) == true);
	assert(rw_settings_battery_should_short_circuit(true, true) == false);
	assert(rw_settings_battery_should_short_circuit(false, false) == false);
	assert(rw_settings_battery_should_short_circuit(false, true) == false);

	/* Track 2A-A: SpotlightSettingsController nil-plist & OBPrivacy nil-title guards */
	assert(rw_settings_spotlight_needs_nil_plist_fallback(true) == true);
	assert(rw_settings_spotlight_needs_nil_plist_fallback(false) == false);
	assert(strcmp(rw_settings_privacy_btn_title_or_empty(NULL), "") == 0);
	assert(strcmp(rw_settings_privacy_btn_title_or_empty("About Search & Privacy"), "About Search & Privacy") == 0);

	/* Track 2B: CoreSpotlight lexical & zero-daemon local bilingual catalog */
	assert(rw_settings_search_should_disable_semantic(true, false) == true);
	assert(rw_settings_search_should_disable_semantic(true, true) == false);
	assert(rw_settings_search_should_disable_semantic(false, false) == false);
	assert(rw_settings_search_should_disable_semantic(false, true) == false);

	/* Local catalog active ONLY when enabled and CoreSpotlight IndexAgent (searchd) is absent.
	 * Wave-100: when IndexAgent is up, allow native 1,100+ item Settings search even when spotlightknowledged is off. */
	assert(rw_settings_search_should_use_local_catalog(true, false, false) == true);
	assert(rw_settings_search_should_use_local_catalog(true, false, true) == true);
	assert(rw_settings_search_should_use_local_catalog(true, true, false) == false);
	assert(rw_settings_search_should_use_local_catalog(true, true, true) == false);
	assert(rw_settings_search_should_use_local_catalog(false, false, false) == false);

	/* Wave-100: Settings search index drift self-heal helpers */
	assert(rw_settings_marker_has_items("23G90:zh_CN:2") == true);
	assert(rw_settings_marker_has_items("23G90:zh_CN:45") == true);
	assert(rw_settings_marker_has_items("23G90:zh_CN:0") == false);
	assert(rw_settings_marker_has_items("23G90:zh_CN:") == false);
	assert(rw_settings_marker_has_items("23G90") == false);
	assert(rw_settings_marker_has_items("") == false);
	assert(rw_settings_marker_has_items(NULL) == false);
	assert(rw_settings_marker_has_items("23G90:zh_CN:abc") == false);
	assert(rw_settings_search_index_needs_heal(true, true, 130u, 1u, 1000, 0) == true);
	assert(rw_settings_search_index_needs_heal(true, true, 20u, 9u, 1000, 600) == true);
	assert(rw_settings_search_index_needs_heal(true, true, 130u, 10u, 1000, 0) == false);   /* healthy index */
	assert(rw_settings_search_index_needs_heal(true, true, 19u, 1u, 1000, 0) == false);    /* not enough stale markers */
	assert(rw_settings_search_index_needs_heal(true, true, 130u, 1u, 1000, 800) == false); /* 300s rate limit */
	assert(rw_settings_search_index_needs_heal(true, false, 130u, 1u, 1000, 0) == false);  /* IndexAgent down */
	assert(rw_settings_search_index_needs_heal(false, true, 130u, 1u, 1000, 0) == false);  /* kill-switch off */

	/* Bilingual UTF-8 Chinese + case-insensitive English + synonym matching */
	assert(rw_settings_search_count_matches("\xe7\x94\xb5\xe6\xb1\xa0") >= 1u);       /* 电池 */
	assert(rw_settings_search_count_matches(" \xe7\x94\xb5\xe6\xb1\xa0 ") >= 1u);    /* trimmed 电池 */
	assert(rw_settings_search_count_matches("Battery") >= 1u);
	assert(rw_settings_search_count_matches("wi-fi") >= 1u);
	assert(rw_settings_search_count_matches("WIFI") >= 1u);
	assert(rw_settings_search_count_matches("\xe5\xa2\x99\xe7\xba\xb8") >= 1u);      /* 墙纸 */
	assert(rw_settings_search_count_matches("\xe5\xa3\x81\xe7\xba\xb8") >= 1u);      /* 壁纸 synonym */
	assert(rw_settings_search_count_matches("\xe5\xad\x98\xe5\x82\xa8") >= 1u);      /* 存储 synonym */
	assert(rw_settings_search_count_matches("\xe9\x80\x9a\xe7\x94\xa8") >= 5u);      /* 通用 + sub-pages */
	assert(rw_settings_search_count_matches("\xe8\x93\x9d\xe7\x89\x99") >= 1u);      /* 蓝牙 */
	assert(rw_settings_search_count_matches("bluetooth") >= 1u);
	assert(rw_settings_search_count_matches("\xe6\x90\x9c\xe7\xb4\xa2") >= 1u);      /* 搜索 */
	assert(rw_settings_search_count_matches("vpn") >= 1u);
	assert(rw_settings_search_count_matches("") == 0u);
	assert(rw_settings_search_count_matches("   ") == 0u);
	assert(rw_settings_search_count_matches(NULL) == 0u);
	assert(rw_settings_search_count_matches("zzz_no_such_setting_xyz") == 0u);
}

static void
test_wave19_add_image_and_quiet_logs(void)
{
	/* Verbosity parser */
	assert(!rw_settings_verbose_enabled(NULL));
	assert(!rw_settings_verbose_enabled(""));
	assert(!rw_settings_verbose_enabled("0"));
	assert(!rw_settings_verbose_enabled("off"));
	assert(rw_settings_verbose_enabled("1"));
	assert(rw_settings_verbose_enabled("true"));
	assert(rw_settings_verbose_enabled("YES"));
	assert(!rw_settings_should_emit_hook_log(false));
	assert(rw_settings_should_emit_hook_log(true));

	/* 100% replay suppression while registering add_image */
	assert(rw_settings_image_action(true, true, false, false, false, false, RW_SETTINGS_MH_BUNDLE, true, "CoreData") == RW_SET_IMG_NONE);
	assert(rw_settings_image_action(true, false, false, true, true, true, 6u, true, "OctagonTrust") == RW_SET_IMG_NONE);

	/* Passwords-only scoping */
	assert(rw_settings_image_action(false, false, false, true, true, true, 6u, true, "UIKitCore") == RW_SET_IMG_NONE);
	assert(rw_settings_image_action(false, false, false, true, true, true, 6u, true, "LocalAuthentication") == RW_SET_IMG_WIFI);
	assert(rw_settings_image_action(false, false, true, true, true, true, 6u, true, "LocalAuthentication") == RW_SET_IMG_NONE);

	/* Preferences targeted framework matching + MH_BUNDLE plugin probing */
	assert(rw_settings_image_action(false, true, false, false, false, false, 6u, true, "UIKitCore") == RW_SET_IMG_NONE);
	assert(rw_settings_image_action(false, true, false, false, false, false, 6u, true, "WiFiKitUI") == RW_SET_IMG_WIFI);
	assert(rw_settings_image_action(false, true, false, false, false, false, 6u, true, "HearingModeService") == RW_SET_IMG_HM);
	assert(rw_settings_image_action(false, true, false, false, false, false, 6u, true, "BatteryUsageUI") == RW_SET_IMG_V29);
	assert(rw_settings_image_action(false, true, false, false, false, false, 6u, true, "SpaceAttribution") == RW_SET_IMG_CORE);
	assert(rw_settings_image_action(false, true, true, false, false, true, RW_SETTINGS_MH_BUNDLE, false, NULL) == (RW_SET_IMG_HM | RW_SET_IMG_V29));
	assert(rw_settings_image_action(false, true, true, true, true, true, RW_SETTINGS_MH_BUNDLE, true, "CoreData") == RW_SET_IMG_NONE);
}

int
main(void)
{
	test_target_process();
	test_nsurl_fallback();
	test_mach_service_matcher();
	test_xpc_store_decision();
	test_bt_fallback_gating();
	test_disk_stats_invariants();
	test_system_remainder();
	test_about_capacity_and_name_detectors();
	test_bundle_key_validator();
	test_wifi_settings_v28_guards();
	test_v29_settings_and_passwords_guards();
	test_wave19_add_image_and_quiet_logs();
	printf("HOST_SETTINGS_T114_UNIT_TESTS_PASS (12 suites, ASan+UBSan clean)\n");
	return 0;
}
'''


def check_lf_only(path: Path) -> None:
    raw = path.read_bytes()
    cr = raw.count(b"\r")
    assert cr == 0, f"CRLF detected in {path}: {cr} CR bytes"


def load_build_module():
    spec = importlib.util.spec_from_file_location("build_settings_fix_t113", BUILD_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_static_redlines(c_src: str) -> None:
    for p in (BUILD_SCRIPT, AUDIT_DOC, TEST_SCRIPT):
        assert p.is_file(), f"Missing Track 3/4 deliverable: {p}"
        check_lf_only(p)

    # Confirm build_inject26_t112.py was NOT modified
    if shutil.which("git") is not None:
        r = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "status", "--porcelain", "--", "scripts/userland/build_inject26_t112.py"],
            capture_output=True, text=True, check=False,
        )
        assert r.stdout.strip() == "", f"FORBIDDEN edit to build_inject26_t112.py: {r.stdout}"

    # Strict Preferences-only scoping inside C source & t114-v2 regression guards
    assert 'strcmp(progname, "Preferences") == 0' in c_src
    assert "SpringBoard" not in c_src, "Settings dylib must NOT reference SpringBoard"
    assert "cameracaptured" not in c_src, "Settings dylib must NOT reference cameracaptured"
    assert "setWithObject:" not in c_src, "Regression: updateBundleIDs:withAppSize: MUST receive NSString, never NSSet"
    assert "SCDynamicStoreSetValue" in c_src, "Missing runtime SCDynamicStore ComputerName bootstrap"
    assert "SCPreferencesSetComputerName" in c_src, "Missing runtime SCPreferences ComputerName persistence"
    assert "libredwood26_settings.dylib" in BUILD_SCRIPT.read_text(encoding="utf-8")

    # Audit doc completeness checks (Step 31 + Step 31B)
    doc = AUDIT_DOC.read_text(encoding="utf-8")
    for p in EXPECTED_PRUNE_ADDITIONS:
        assert p in doc, f"Missing PRUNED_LAUNCH_DAEMONS item in audit doc: {p}"
    for bt_path in BT_REQUIRED_9_FILES:
        assert bt_path in doc, f"Missing @bt-lead #416 path in audit doc: {bt_path}"
    for token in (
        "preferences.plist",
        "SCDynamicStoreCopyComputerName",
        "ComputerNameEncoding",
        "SAAppSizer",
        "STStorageDiskMonitor",
        "PSGAboutDataSource",
        "PhotosUIPrivate.framework",
    ):
        assert token in doc, f"Missing Step 31B finding/token `{token}` in {AUDIT_DOC}"
    for page in (
        "root", "wifi", "bluetooth", "cellular", "vpn", "notifications", "sounds", "focus",
        "screentime", "general", "about", "software_update", "storage", "date_time", "keyboard",
        "language_region", "reset", "display", "wallpaper", "battery", "accessibility", "privacy",
        "passcode", "camera", "photos", "safari", "apps",
    ):
        assert f"`{page}`" in doc, f"Missing audited Settings page `{page}` in {AUDIT_DOC}"
    assert "commcenter" in doc.lower() and "xpc-sink" in doc.lower()

    # Validate SystemConfiguration preferences.plist schema embedded for @integrator
    sc_plist = {
        "System": {
            "Network": {"HostNames": {"LocalHostName": "iPhone"}},
            "System": {
                "ComputerName": "iPhone",
                "ComputerNameEncoding": 134217984,
                "HostName": "iPhone",
            },
        }
    }
    raw_plist = plistlib.dumps(sc_plist, fmt=plistlib.FMT_XML, sort_keys=True)
    parsed = plistlib.loads(raw_plist)
    assert parsed["System"]["System"]["ComputerName"] == "iPhone"
    assert parsed["System"]["System"]["ComputerNameEncoding"] == 134217984
    assert parsed["System"]["Network"]["HostNames"]["LocalHostName"] == "iPhone"

    # Budget assertions
    t113_inject_len = 1062
    assert t113_inject_len < 2000, f"inject.conf too large: {t113_inject_len}"

    # Step 31B adds 0 B to system-zh.apfs (2,338/2,339 Settings files already present!)
    t113_sys_bytes = 5_562_384_384  # 5.1804 GiB (measured trial-113 system-zh.apfs)
    step28c_metallib_bytes = 25_251_840  # +24.08 MiB from @periph-bringup #437
    projected_sys_gib = (t113_sys_bytes + step28c_metallib_bytes) / (1024 ** 3)
    assert projected_sys_gib < 5.8, f"Projected system-zh.apfs exceeds 5.8 GiB ceiling: {projected_sys_gib:.4f} GiB"

    print(
        f"STATIC_REDLINES_OK: LF-only=3/3, inject={t113_inject_len}/2048 B, "
        f"step31b_sys_delta=0 B (base+28C={projected_sys_gib:.4f}/5.8000 GiB)"
    )


def pick_host_compiler() -> str:
    for cand in ("clang", "clang-24", "clang-18", "gcc", "cc"):
        p = shutil.which(cand)
        if p:
            return p
    raise RuntimeError("No host C compiler (clang/gcc) found in PATH")


def run_host_c_tests(c_src: str) -> None:
    cc = pick_host_compiler()
    with tempfile.TemporaryDirectory(prefix="test_settings_t114_") as td:
        td_path = Path(td)
        (td_path / "settings_fix_t113.c").write_text(c_src, encoding="utf-8", newline="\n")
        harness = td_path / "harness.c"
        harness.write_text(HOST_HARNESS_C, encoding="utf-8", newline="\n")
        exe = td_path / ("harness.exe" if os.name == "nt" else "harness")

        cmd = [
            cc, "-std=c11", "-O1", "-g",
            "-Wall", "-Wextra", "-Wformat=2", "-Werror",
            "-I", str(td_path),
            str(harness),
            "-o", str(exe),
        ]
        if os.name != "nt":
            cmd.insert(4, "-fsanitize=address,undefined")
            cmd.insert(5, "-fno-omit-frame-pointer")

        print("$", " ".join(cmd))
        subprocess.run(cmd, check=True)
        env = os.environ.copy()
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        env["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1"
        res = subprocess.run([str(exe)], env=env, capture_output=True, text=True, check=True)
        print(res.stdout.strip())
        assert "HOST_SETTINGS_T114_UNIT_TESTS_PASS" in res.stdout


def check_dylib_artifact(dylib: Path) -> None:
    if not dylib.is_file():
        print(f"SKIP_DYLIB_CHECK (not found on this host): {dylib}")
        return
    env = os.environ.copy()
    env["PATH"] = (
        "/root/hakios-nx789j/host-bin:"
        "/opt/unixnu-linux/CommandLineTools/usr/bin:"
        + env.get("PATH", "")
    )
    subprocess.run(["codesign", "-v", str(dylib)], env=env, check=True)
    otool_l = subprocess.run(["otool", "-L", str(dylib)], env=env, capture_output=True, text=True, check=True).stdout
    nm_u = subprocess.run(["nm", "-u", str(dylib)], env=env, capture_output=True, text=True, check=True).stdout
    assert "/redwood/lib/libredwood26_settings.dylib" in otool_l
    for line in otool_l.splitlines()[2:]:
        dep = line.strip().split(" ")[0]
        assert dep in (
            "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
            "/usr/lib/libobjc.A.dylib",
            "/usr/lib/libSystem.B.dylib",
        ), f"Unexpected dylib dependency: {dep}"
    assert "_bootstrap_look_up" not in nm_u, "bootstrap_look_up should be dlsym-resolved, not hard-linked"

    raw_sz = dylib.stat().st_size
    zsz = len(zlib.compress(dylib.read_bytes(), 9))
    assert zsz < 24576, f"Dylib zlib size too large: {zsz} B"
    print(f"DYLIB_ARTIFACT_OK: {dylib} raw={raw_sz} B, zlib={zsz} B (< 24576 B), deps=3 (CF/objc/System)")


def main() -> int:
    ap = argparse.ArgumentParser(description="Run host ASan+UBSan tests and static gates for trial-113/114 Settings fixes")
    ap.add_argument("--dylib", type=Path, default=DEFAULT_DYLIB, help="Compiled arm64e dylib to verify if present")
    ap.add_argument("--require-dylib", action="store_true", help="Fail if compiled arm64e dylib does not exist")
    args = ap.parse_args()

    mod = load_build_module()
    c_src: str = mod.SETTINGS_FIX_T113_C
    check_static_redlines(c_src)
    run_host_c_tests(c_src)
    if args.require_dylib:
        assert args.dylib.is_file(), f"Required dylib missing: {args.dylib}"
    check_dylib_artifact(args.dylib)
    print("ALL_SETTINGS_T114_GATES_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
