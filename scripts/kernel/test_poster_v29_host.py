#!/usr/bin/env python3
"""Host ASan+UBSan unit tests & arm64e binary audit for libredwood26_poster.dylib (v29 Track 3A-1 + 3A-2)."""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
POSTER_C = REPO_ROOT / "userland/inject_poster26.c"
TEST_SCRIPT = Path(__file__).resolve()
DEFAULT_DYLIB = Path("/root/hakios-nx789j-sysopt/v29_out/libredwood26_poster.dylib")

HOST_HARNESS_C = r'''
#define RW_POSTER_HOST_TEST 1
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "inject_poster26.c"

static void
test_process_scoping(void)
{
	assert(rw_poster_is_posterboard_process("PosterBoard") == true);
	assert(rw_poster_is_posterboard_process(NULL) == false);
	assert(rw_poster_is_posterboard_process("") == false);
	assert(rw_poster_is_posterboard_process("SpringBoard") == false);
	assert(rw_poster_is_posterboard_process("Preferences") == false);
	assert(rw_poster_is_posterboard_process("PosterBoardHelper") == false);
	assert(rw_poster_is_posterboard_process("posterboard") == false);
}

static void
test_kill_switch(void)
{
	assert(rw_poster_fix_enabled(NULL) == true);
	assert(rw_poster_fix_enabled("") == true);
	assert(rw_poster_fix_enabled("1") == true);
	assert(rw_poster_fix_enabled("0") == false);
	assert(rw_poster_fix_enabled("off") == false);
	assert(rw_poster_fix_enabled("OFF") == false);
	assert(rw_poster_fix_enabled("false") == false);
	assert(rw_poster_fix_enabled("FALSE") == false);
}

static void
test_3a1_gallery_gating(void)
{
	/* Only substitute PBFBasicPosterGalleryLayoutProvider when enabled, in PosterBoard, and FaceSuggestions absent */
	assert(rw_poster_should_use_basic_gallery(true, true, false) == true);
	assert(rw_poster_should_use_basic_gallery(true, true, true) == false);
	assert(rw_poster_should_use_basic_gallery(true, false, false) == false);
	assert(rw_poster_should_use_basic_gallery(false, true, false) == false);
	assert(rw_poster_should_use_basic_gallery(false, true, true) == false);
}

static void
test_3a2_default_and_persisted_upgrade(void)
{
	assert(rw_poster_is_lockscreen_role("PRPosterRoleLockScreen") == true);
	assert(rw_poster_is_lockscreen_role("PRPosterRoleIncomingCall") == false);
	assert(rw_poster_is_lockscreen_role(NULL) == false);
	assert(rw_poster_is_lockscreen_role("") == false);

	assert(rw_poster_is_broken_heic_poster("com.apple.WallpaperKit.CollectionsPoster", "7565") == true);
	assert(rw_poster_is_broken_heic_poster("com.apple.WallpaperKit.CollectionsPoster", NULL) == true);
	assert(rw_poster_is_broken_heic_poster("com.apple.WallpaperKit.CollectionsPoster", "") == true);
	assert(rw_poster_is_broken_heic_poster("com.apple.WallpaperKit.CollectionsPoster", "9999") == false);
	assert(rw_poster_is_broken_heic_poster("com.apple.GradientPoster.GradientPosterExtension", "hero") == false);
	assert(rw_poster_is_broken_heic_poster("com.apple.MercuryPoster", "fluidity.one") == false);
	assert(rw_poster_is_broken_heic_poster(NULL, "7565") == false);

	/* Auto-upgrade persisted store ONLY when count == 1 AND active == CollectionsPoster:7565 */
	assert(rw_poster_should_upgrade_persisted_7565(
	    true, true, 1, "com.apple.WallpaperKit.CollectionsPoster", "7565") == true);
	assert(rw_poster_should_upgrade_persisted_7565(
	    true, true, 1, "com.apple.WallpaperKit.CollectionsPoster", NULL) == true);

	/* Never touch user-customized stores (count != 1, different provider, different descriptor, or non-PosterBoard) */
	assert(rw_poster_should_upgrade_persisted_7565(
	    true, true, 0, "com.apple.WallpaperKit.CollectionsPoster", "7565") == false);
	assert(rw_poster_should_upgrade_persisted_7565(
	    true, true, 2, "com.apple.WallpaperKit.CollectionsPoster", "7565") == false);
	assert(rw_poster_should_upgrade_persisted_7565(
	    true, true, 1, "com.apple.GradientPoster.GradientPosterExtension", "hero") == false);
	assert(rw_poster_should_upgrade_persisted_7565(
	    true, true, 1, "com.apple.WallpaperKit.CollectionsPoster", "7500") == false);
	assert(rw_poster_should_upgrade_persisted_7565(
	    true, false, 1, "com.apple.WallpaperKit.CollectionsPoster", "7565") == false);
	assert(rw_poster_should_upgrade_persisted_7565(
	    false, true, 1, "com.apple.WallpaperKit.CollectionsPoster", "7565") == false);
}

static void
test_3a1_gallery_whitelist_and_cap(void)
{
	/* Strictly allow ONLY the 5 verified lightweight, zero-crash extensions */
	assert(rw_poster_is_safe_gallery_extension("com.apple.GradientPoster.GradientPosterExtension") == true);
	assert(rw_poster_is_safe_gallery_extension("com.apple.PhotosUIPrivate.PhotosPosterProvider") == true);
	assert(rw_poster_is_safe_gallery_extension("com.apple.EmojiPoster.EmojiPosterExtension") == true);
	assert(rw_poster_is_safe_gallery_extension("com.apple.Posters.KaleidoscopePosterApp.KaleidoscopePoster") == true);
	assert(rw_poster_is_safe_gallery_extension("com.apple.PridePoster.PridePosterExtension") == true);

	/* Strictly block heavy/crashing/watchdog extensions that triggered v29 Jetsam storm */
	assert(rw_poster_is_safe_gallery_extension("com.apple.AegirPoster") == false);
	assert(rw_poster_is_safe_gallery_extension("com.apple.WeatherPoster") == false);
	assert(rw_poster_is_safe_gallery_extension("com.apple.MercuryPoster") == false);
	assert(rw_poster_is_safe_gallery_extension("com.apple.WallpaperKit.CollectionsPoster") == false);
	assert(rw_poster_is_safe_gallery_extension("com.apple.UnityPoster.UnityPosterExtension") == false);
	assert(rw_poster_is_safe_gallery_extension("com.apple.RhizomePoster") == false);
	assert(rw_poster_is_safe_gallery_extension("com.apple.ExtragalacticPoster") == false);
	assert(rw_poster_is_safe_gallery_extension("com.apple.PaperBoard.LegacyPoster") == false);
	assert(rw_poster_is_safe_gallery_extension("com.apple.ClockPoster.ClockPosterExtension") == false);
	assert(rw_poster_is_safe_gallery_extension(NULL) == false);
	assert(rw_poster_is_safe_gallery_extension("") == false);

	/* Must reject any safe extension whose LSApplicationExtensionRecord has nil URL (prevents NSBundle initWithURL:nil crash loop) */
	assert(rw_poster_should_keep_gallery_ext("com.apple.GradientPoster.GradientPosterExtension", true) == true);
	assert(rw_poster_should_keep_gallery_ext("com.apple.GradientPoster.GradientPosterExtension", false) == false);
	assert(rw_poster_should_keep_gallery_ext("com.apple.PhotosUIPrivate.PhotosPosterProvider", true) == true);
	assert(rw_poster_should_keep_gallery_ext("com.apple.PhotosUIPrivate.PhotosPosterProvider", false) == false);
	assert(rw_poster_should_keep_gallery_ext("com.apple.AegirPoster", true) == false);
	assert(rw_poster_should_keep_gallery_ext(NULL, true) == false);

	/* Per-extension preview cap */
	assert(rw_poster_gallery_cap_count(0) == 0);
	assert(rw_poster_gallery_cap_count(1) == 1);
	assert(rw_poster_gallery_cap_count(4) == 4);
	assert(rw_poster_gallery_cap_count(9) == 4);
	assert(rw_poster_gallery_cap_count(50) == 4);

	/* Stale GalleryCache plist filename matcher */
	assert(rw_poster_is_gallery_cache_plist_name("1796502294.735600.plist") == true);
	assert(rw_poster_is_gallery_cache_plist_name(".rw_v30_safe_gallery") == false);
	assert(rw_poster_is_gallery_cache_plist_name(".hidden.plist") == false);
	assert(rw_poster_is_gallery_cache_plist_name(".plist") == false);
	assert(rw_poster_is_gallery_cache_plist_name("plist") == false);
	assert(rw_poster_is_gallery_cache_plist_name("foo.db") == false);
	assert(rw_poster_is_gallery_cache_plist_name(NULL) == false);
}

int
main(void)
{
	test_process_scoping();
	test_kill_switch();
	test_3a1_gallery_gating();
	test_3a2_default_and_persisted_upgrade();
	test_3a1_gallery_whitelist_and_cap();
	printf("HOST_POSTER_V29_UNIT_TESTS_PASS (5 suites, ASan+UBSan clean)\n");
	return 0;
}
'''


def check_lf_only(path: Path) -> None:
    raw = path.read_bytes()
    cr = raw.count(b"\r")
    assert cr == 0, f"CRLF detected in {path}: {cr} CR bytes"


def pick_host_compiler() -> str:
    for cand in ("clang", "clang-24", "clang-18", "gcc", "cc"):
        p = shutil.which(cand)
        if p:
            return p
    raise RuntimeError("No host C compiler (clang/gcc) found in PATH")


def run_host_c_tests() -> None:
    check_lf_only(POSTER_C)
    check_lf_only(TEST_SCRIPT)
    cc = pick_host_compiler()
    with tempfile.TemporaryDirectory(prefix="test_poster_v29_") as td:
        td_path = Path(td)
        shutil.copyfile(POSTER_C, td_path / "inject_poster26.c")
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
        assert "HOST_POSTER_V29_UNIT_TESTS_PASS" in res.stdout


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
    strings_out = subprocess.run(["strings", str(dylib)], env=env, capture_output=True, text=True, check=True).stdout
    assert "/redwood/lib/libredwood26_poster.dylib" in otool_l, f"Bad install_name:\n{otool_l}"
    for line in otool_l.splitlines()[2:]:
        dep = line.strip().split(" ")[0]
        assert dep in (
            "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
            "/usr/lib/libobjc.A.dylib",
            "/usr/lib/libSystem.B.dylib",
        ), f"Unexpected dylib dependency: {dep}"
    assert "_bootstrap_look_up" not in nm_u, "bootstrap_look_up must be dlsym-resolved"
    for tok in (
        "PUIImageOnDiskFormat",
        "defaultATX",
        "atxWithBlockSize:twiddling:",
        "PBFGalleryController",
        "initWithGalleryCacheURL:galleryLayoutProvider:runtimeAssertionProvider:",
        "PBFProactivePosterGalleryLayoutProvider",
        "PBFBasicPosterGalleryLayoutProvider",
        "handlePosterDescriptorsDidChange:withCompletion:",
        "setPosterDescriptorsByExtensionBundleIdentifier:",
        "com.apple.PhotosUIPrivate.PhotosPosterProvider",
        "com.apple.EmojiPoster.EmojiPosterExtension",
        "com.apple.Posters.KaleidoscopePosterApp.KaleidoscopePoster",
        "com.apple.PridePoster.PridePosterExtension",
        ".rw_v30_safe_gallery",
        "com.apple.proactive.FaceSuggestions.xpc",
        "PBFInitialPosterHelper",
        "initialPosterConfigurationsWithModelCoordinatorProvider:role:",
        "PBFPosterExtensionDataStore",
        "switcherConfiguration",
        "resetRole:error:",
        "com.apple.GradientPoster.GradientPosterExtension",
        "com.apple.MercuryPoster",
        "com.apple.WallpaperKit.CollectionsPoster",
        "PRPosterRoleLockScreen",
    ):
        assert tok in strings_out, f"Missing expected token in poster dylib: {tok}"
    raw_sz = dylib.stat().st_size
    zsz = len(zlib.compress(dylib.read_bytes(), 9))
    print(f"POSTER_DYLIB_ARTIFACT_OK: {dylib} raw={raw_sz} B, zlib={zsz} B, deps=3 (CF/objc/System)")


def main() -> int:
    ap = argparse.ArgumentParser(description="Host ASan+UBSan tests and arm64e audit for libredwood26_poster.dylib")
    ap.add_argument("--dylib", type=Path, default=DEFAULT_DYLIB)
    ap.add_argument("--require-dylib", action="store_true")
    args = ap.parse_args()
    run_host_c_tests()
    if args.require_dylib:
        assert args.dylib.is_file(), f"Required dylib missing: {args.dylib}"
    check_dylib_artifact(args.dylib)
    print("ALL_POSTER_V29_GATES_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
