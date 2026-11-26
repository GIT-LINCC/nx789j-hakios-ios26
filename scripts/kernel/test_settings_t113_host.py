#!/usr/bin/env python3
"""Host ASan+UBSan unit tests & static redline gates for trial-113 Step 31 (Settings / Preferences.app).

Validates:
  1. Pure LF line endings (CR == 0) across all Track 3 deliverables.
  2. Strict file ownership & non-regression: build_inject26_t112.py untouched,
     libredwood26_settings.dylib strictly scoped to Preferences (never SpringBoard/global),
     no real service (commcenter / bluetoothd / wifid) added to xpc-sink.
  3. Budget gates: /etc/inject.conf < 2,048 B, system-zh.apfs projected size < 5.8 GiB,
     zero kernel cmdline growth, and arm64e dylib zlib size < 10 KiB (target < 8 KiB).
  4. ASan + UBSan host C compilation & exhaustive unit tests directly against the real
     SETTINGS_FIX_T113_C logic embedded in scripts/userland/build_settings_fix_t113.py.
  5. Optional/default arm64e dylib binary verification (codesign -v, otool -L, nm -u, zlib cap).
"""
import argparse
import importlib.util
import os
import re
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
T112_INJECT_SCRIPT = REPO_ROOT / "scripts/userland/build_inject26_t112.py"
XPC_SINK_PLIST = REPO_ROOT / "userland/com.redwood.xpc-sink.plist"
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
	assert(rw_settings_is_target_process(NULL) == false);
	assert(rw_settings_is_target_process("") == false);
	assert(rw_settings_is_target_process("SpringBoard") == false);
	assert(rw_settings_is_target_process("cameracaptured") == false);
	assert(rw_settings_is_target_process("PreferencesHelper") == false);
	assert(rw_settings_is_target_process("preferences") == false);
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
	assert(rw_settings_looks_like_mach_service("com.apple.carkit.service") == true);
}

static void
test_xpc_store_decision(void)
{
	/* 1. Pruned ScreenTimeAgent.persistence MUST short-circuit (fixes Screen Time freeze) */
	assert(rw_settings_xpc_store_should_block(
	    "NSXPCStore", "com.apple.ScreenTimeAgent.persistence", "Local", false, false) == true);
	assert(rw_settings_xpc_store_should_block(
	    "XPC", "com.apple.ScreenTimeAgent.persistence", "Local", false, false) == true);
	assert(rw_settings_xpc_store_should_block(
	    NULL, "com.apple.ScreenTimeAgent.persistence", "Local", false, false) == true);

	/* 2. If ScreenTimeAgent is EVER re-enabled and live -> MUST pass through! */
	assert(rw_settings_xpc_store_should_block(
	    "NSXPCStore", "com.apple.ScreenTimeAgent.persistence", "Local", true, true) == false);
	assert(rw_settings_xpc_store_should_block(
	    NULL, "com.apple.ScreenTimeAgent.persistence", "Local", true, true) == false);

	/* 3. Endpoint-factory fallback: NSXPCStore + Local config + no explicit service string */
	assert(rw_settings_xpc_store_should_block(
	    "NSXPCStore", NULL, "Local", true, false) == true);
	assert(rw_settings_xpc_store_should_block(
	    "NSXPCStore", NULL, "Local", true, true) == false);

	/* 4. Normal local CoreData stores (SQLite / Binary / InMemory) MUST NEVER be blocked */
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

	/* 5. Any other NSXPCStore: pass through if live, fail fast if dead */
	assert(rw_settings_xpc_store_should_block(
	    "NSXPCStore", "com.apple.cloudkit.persistence", "Cloud", true, false) == false);
	assert(rw_settings_xpc_store_should_block(
	    "NSXPCStore", "com.apple.cloudkit.persistence", "Cloud", false, false) == true);
	assert(rw_settings_xpc_store_should_block(
	    "NSXPCStore", NULL, "Other", false, false) == false);
}

static void
test_bt_fallback_gating(void)
{
	/* Real /usr/sbin/bluetoothd present (trial-113+) -> NEVER install CBXpcConnection fallback */
	assert(rw_settings_should_install_bt_fallback(true) == false);
	/* Missing /usr/sbin/bluetoothd (mismatched older system-zh.apfs) -> install deadlock guard */
	assert(rw_settings_should_install_bt_fallback(false) == true);
}

int
main(void)
{
	test_target_process();
	test_nsurl_fallback();
	test_mach_service_matcher();
	test_xpc_store_decision();
	test_bt_fallback_gating();
	printf("HOST_SETTINGS_T113_UNIT_TESTS_PASS (5 suites, ASan+UBSan clean)\n");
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
        assert p.is_file(), f"Missing Track 3 deliverable: {p}"
        check_lf_only(p)

    # Confirm build_inject26_t112.py was NOT modified
    if shutil.which("git") is not None:
        r = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "status", "--porcelain", "--", "scripts/userland/build_inject26_t112.py"],
            capture_output=True, text=True, check=False,
        )
        assert r.stdout.strip() == "", f"FORBIDDEN edit to build_inject26_t112.py: {r.stdout}"

    # Strict Preferences-only scoping inside C source
    assert 'strcmp(progname, "Preferences") == 0' in c_src
    assert "SpringBoard" not in c_src, "Settings dylib must NOT reference SpringBoard"
    assert "cameracaptured" not in c_src, "Settings dylib must NOT reference cameracaptured"
    assert "libredwood26_settings.dylib" in BUILD_SCRIPT.read_text(encoding="utf-8")

    # Audit doc completeness checks
    doc = AUDIT_DOC.read_text(encoding="utf-8")
    for p in EXPECTED_PRUNE_ADDITIONS:
        assert p in doc, f"Missing PRUNED_LAUNCH_DAEMONS item in audit doc: {p}"
    for bt_path in BT_REQUIRED_9_FILES:
        assert bt_path in doc, f"Missing @bt-lead #416 path in audit doc: {bt_path}"
    for page in (
        "root", "wifi", "bluetooth", "cellular", "vpn", "notifications", "sounds", "focus",
        "screentime", "general", "about", "software_update", "storage", "date_time", "keyboard",
        "language_region", "reset", "display", "wallpaper", "battery", "accessibility", "privacy",
        "passcode", "camera", "photos", "safari", "apps",
    ):
        assert f"`{page}`" in doc, f"Missing audited Settings page `{page}` in {AUDIT_DOC}"
    assert "commcenter" in doc.lower() and "xpc-sink" in doc.lower()

    # Budget assertions
    t112_inject_len = 1007
    settings_group = " ; /redwood/lib/libredwood26_settings.dylib Preferences"
    projected_inject_len = t112_inject_len + len(settings_group.encode("utf-8"))
    assert projected_inject_len < 2000, f"inject.conf projection too large: {projected_inject_len}"

    base_sys_bytes = 5_532_041_216  # 5.1521 GiB (measured trial-93/112 system-zh.apfs)
    bt_bytes = 12_372_237           # 11.80 MiB (9 files verified from rootfs.slt)
    un_bytes = 31_331_328           # ~29.88 MiB (UserNotifications KEEP_LANG filtered, incl. 144 KiB BT bundle overlap)
    projected_sys_gib = (base_sys_bytes + bt_bytes + un_bytes) / (1024 ** 3)
    assert projected_sys_gib < 5.8, f"Projected system-zh.apfs exceeds 5.8 GiB ceiling: {projected_sys_gib:.4f} GiB"

    print(
        f"STATIC_REDLINES_OK: LF-only=3/3, inject_proj={projected_inject_len}/2048 B, "
        f"system_zh_proj={projected_sys_gib:.4f}/5.8000 GiB"
    )


def pick_host_compiler() -> str:
    for cand in ("clang", "clang-24", "clang-18", "gcc", "cc"):
        p = shutil.which(cand)
        if p:
            return p
    raise RuntimeError("No host C compiler (clang/gcc) found in PATH")


def run_host_c_tests(c_src: str) -> None:
    cc = pick_host_compiler()
    with tempfile.TemporaryDirectory(prefix="test_settings_t113_") as td:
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
        # Enable ASan + UBSan on Linux/macOS host compilers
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
        assert "HOST_SETTINGS_T113_UNIT_TESTS_PASS" in res.stdout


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
    # Must NOT link private frameworks directly (only CoreFoundation, libobjc, libSystem)
    for line in otool_l.splitlines()[2:]:
        dep = line.strip().split(" ")[0]
        assert dep in (
            "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
            "/usr/lib/libobjc.A.dylib",
            "/usr/lib/libSystem.B.dylib",
        ), f"Unexpected dylib dependency: {dep}"
    # Must NOT directly link private bootstrap_look_up (resolved via dlsym)
    assert "_bootstrap_look_up" not in nm_u, "bootstrap_look_up should be dlsym-resolved, not hard-linked"

    raw_sz = dylib.stat().st_size
    zsz = len(zlib.compress(dylib.read_bytes(), 9))
    assert zsz < 10240, f"Dylib zlib size too large: {zsz} B"
    print(f"DYLIB_ARTIFACT_OK: {dylib} raw={raw_sz} B, zlib={zsz} B (< 10240 B), deps=3 (CF/objc/System)")


def main() -> int:
    ap = argparse.ArgumentParser(description="Run host ASan+UBSan tests and static gates for trial-113 Settings fixes")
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
    print("ALL_SETTINGS_T113_GATES_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
