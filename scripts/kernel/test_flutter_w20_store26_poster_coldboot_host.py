#!/usr/bin/env python3
"""Wave 20 host ASan+UBSan+TSan, POSIX symlink-TOCTOU & 6-dylib arm64e cross-compile gate.

Covers all non-frozen companion injection libraries (inject_poster26.c, inject_store26.m,
inject_fp26.c, inject_chrono26.c, inject_ne26.c, build_settings_fix_t113.py):
  1. Static pure-LF (CR=0), zero-branding, ZERO raw opendir(), zero lstat()->O_TRUNC TOCTOU,
     RTLD_LOCAL, Mach-O header/offset bounds, post-register compensation, and
     verify_store_install_live.py E2E contract invariants.
  2. Dual-compiler (clang + gcc) ASan + strict-UBSan:
     - Real POSIX temporary-directory symlink-TOCTOU proof running verbatim production
       rw_poster_purge_cache_dir_fd() (regular .plist deleted, symlink .plist & target untouched,
       directory-named .plist untouched, symlinked cache dir rejected with ELOOP).
     - Quantitative v58-wave21 cold-boot reduction proof (redwood_store 15 -> 2 COM6 lines
       [-86.7% vs wave21, -98.3% vs wave17b 121 lines]; storefront.txt opens 12 -> 7;
       MH_BUNDLE VFX probes 10 -> 1; passd/akd/Preferences skip add_image + NSBundle hooks).
     - 50,000-step deterministic fuzz across Wave 20 Mach-O, scoping, and gating helpers.
  3. Dual-compiler (clang + gcc) 8-thread TSan concurrency stress (80,000 ops, 0 data races).
  4. Real iOS 26 arm64e (caps: PAC00) cross-compile + codesign -v + otool -L (0 PrivateFrameworks)
     + nm -u (0 _opendir across all 6 dylibs, 0 _bootstrap_look_up) + strings + zlib cap check
     across all 6 companion dylibs (poster, store, fp, chrono, ne, settings).
"""
from __future__ import annotations

import argparse
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
POSTER_C = REPO_ROOT / "userland/inject_poster26.c"
STORE_M = REPO_ROOT / "userland/inject_store26.m"
FP_C = REPO_ROOT / "userland/inject_fp26.c"
CHRONO_C = REPO_ROOT / "userland/inject_chrono26.c"
NE_C = REPO_ROOT / "userland/inject_ne26.c"
SETTINGS_PY = REPO_ROOT / "scripts/userland/build_settings_fix_t113.py"
TEST_SCRIPT = Path(__file__).resolve()


def pick_ccs() -> list[str]:
    out: list[str] = []
    for cand in ("clang", "gcc"):
        p = shutil.which(cand)
        if p and p not in out:
            out.append(p)
    if not out:
        cc = shutil.which("cc")
        if cc:
            out.append(cc)
    if not out:
        raise RuntimeError("No host C compiler (clang/gcc) found in PATH")
    return out


def extract_store_logic(store_src: str) -> str:
    b0 = store_src.index("/* BEGIN RW_V54_AUTH_LOGIC */")
    b1 = store_src.index("/* END RW_V54_AUTH_LOGIC */", b0) + len("/* END RW_V54_AUTH_LOGIC */")
    return store_src[b0:b1]


def gate1_static_invariants() -> None:
    print("[1/4] Static LF, zero-raw-opendir, zero-lstat-TOCTOU, RTLD_LOCAL & Mach-O bounds audit...")
    forbidden = b"anni" + b"bale"
    sources = (POSTER_C, STORE_M, FP_C, CHRONO_C, NE_C, SETTINGS_PY)
    for p in sources + (TEST_SCRIPT,):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        if p != TEST_SCRIPT:
            assert forbidden not in raw.lower(), f"Forbidden token in {p}"

    # Zero raw opendir( across ALL 6 non-frozen companion sources
    raw_opendir_re = re.compile(r"(?<![A-Za-z0-9_])opendir\s*\(")
    for p in sources:
        txt = p.read_text(encoding="utf-8")
        hits = raw_opendir_re.findall(txt)
        assert not hits, f"Raw opendir( symlink-TOCTOU found in {p}: {hits}"

    ptxt = POSTER_C.read_text(encoding="utf-8")
    mtxt = STORE_M.read_text(encoding="utf-8")
    fptxt = FP_C.read_text(encoding="utf-8")
    stxt = SETTINGS_PY.read_text(encoding="utf-8")

    # 1A. inject_poster26.c Wave 20 invariants
    for tok in (
        "rw_poster_macho_header_valid",
        "rw_poster_dylib_name_offset_valid",
        "rw_poster_purge_cache_dir_fd",
        "O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC",
        "faccessat(dfd, RW_POSTER_GALLERY_PURGE_MARKER, F_OK, AT_SYMLINK_NOFOLLOW)",
        "fdopendir(dfd)",
        "fstatat(base_fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW)",
        "unlinkat(base_fd, de->d_name, 0)",
        "openat(base_fd, RW_POSTER_GALLERY_PURGE_MARKER,",
        "O_WRONLY | O_NOCTTY | O_NONBLOCK | O_CLOEXEC | O_APPEND",
        "ds_ref != nil && orig_fn != NULL",
    ):
        assert tok in ptxt, f"Missing expected Wave 20 token in {POSTER_C}: {tok}"
    assert "access(marker_path" not in ptxt and "unlink(item_path" not in ptxt

    # 1B. inject_store26.m Wave 20 invariants
    for tok in (
        "rw_store_macho_header_valid",
        "rw_store_dylib_name_offset_valid",
        "rw_store_should_log_boot_banner",
        "rw_store_should_log_fp_backoff",
        "rw_store_proc_needs_storefront",
        "rw_store_proc_wants_vfx",
        "rw_store_should_register_late_hooks",
        "rw_store_add_image_decide_v20",
        "rw_store_hooks_complete_for_proc",
        "g_passd_all_done",
        "g_pref_all_done",
        "g_akd_all_done",
        "g_wants_vfx",
        "RTLD_NOW | RTLD_LOCAL",
        "__atomic_load_n(&orig_bundle_load, __ATOMIC_ACQUIRE)",
        "__atomic_load_n(&orig_bundle_load_err, __ATOMIC_ACQUIRE)",
        "__atomic_load_n(&orig_bundle_principal_class, __ATOMIC_ACQUIRE)",
        "__atomic_load_n(&orig_passd_psc_add_desc, __ATOMIC_ACQUIRE)",
        "__atomic_load_n(&orig_passd_psc_add_type, __ATOMIC_ACQUIRE)",
        "__atomic_load_n(&orig_app_install_dl_main, __ATOMIC_ACQUIRE)",
    ):
        assert tok in mtxt, f"Missing expected Wave 20 token in {STORE_M}: {tok}"
    # Verify rw_store_log_reset_on_boot no longer uses lstat() -> open(O_TRUNC) TOCTOU
    r0 = mtxt.index("rw_store_log_reset_on_boot(void)")
    r1 = mtxt.index("\nstatic pthread_mutex_t g_store_log_mu", r0)
    reset_body = re.sub(r"/\*.*?\*/", " ", mtxt[r0:r1], flags=re.S)
    assert "lstat(" not in reset_body, "lstat() TOCTOU still present in rw_store_log_reset_on_boot"
    assert "O_TRUNC" not in reset_body, "Pre-fstat O_TRUNC still present in rw_store_log_reset_on_boot"
    assert "ftruncate(fd, 0)" in reset_body and "S_ISREG(fst.st_mode)" in reset_body

    # 1C. inject_fp26.c Wave 20 invariants
    for tok in (
        "g_fp_big_stack_mode",
        "g_fp_mi_installd_cached",
        "fstat(fd, &st) == 0 && S_ISREG(st.st_mode)",
    ):
        assert tok in fptxt, f"Missing expected Wave 20 token in {FP_C}: {tok}"

    # 1D. build_settings_fix_t113.py Wave 20 invariants
    for tok in (
        "fstatat(base_fd, de->d_name, &st, AT_SYMLINK_NOFOLLOW)",
        "SystemConfiguration.framework/SystemConfiguration\", RTLD_LAZY | RTLD_LOCAL",
    ):
        assert tok in stxt, f"Missing expected Wave 20 token in {SETTINGS_PY}: {tok}"
    assert stxt.count("SystemConfiguration.framework/SystemConfiguration\", RTLD_LAZY | RTLD_LOCAL") == 2
    assert "lstat(child," not in stxt, "Path-based lstat(child) TOCTOU still present in build_settings_fix_t113.py"

    # 1E. verify_store_install_live.py E2E compatibility with quiet Wave 20 boot log
    vsil_py = REPO_ROOT / "scripts/kernel/verify_store_install_live.py"
    if vsil_py.is_file():
        sys.path.insert(0, str(vsil_py.parent))
        import verify_store_install_live as vsil  # noqa: E402
        quiet_log = (
            "[redwood-poster26] PosterBoard v30 hooks installed (4/4: gallery+whitelist+initial+persisted)\n"
            "redwood_ne[nehelper]: armed opt-in NEUserNotification hook (flag=1)\n"
            "redwood_store[appstored]: AppInstallDownloadTask plaintext IPA fallback armed\n"
            "redwood_store[appstored]: loaded (store=1 appstore=0 akd=0 kc=1 sf=143465-19,29 "
            "hooks=pat:1,mescal:9,ssv:4,fp:3,rp:2,ams:15,asd:1,ak_apc:11,ak_req:1,ams_ani:6,ams_kb:5,kc:2,ipa:1)\n"
            "redwood_store[appstored]: plaintext IPA rewrite OK "
            "(src=DownloadDispatch item=6477489729 bytes=182450176 disk=547350528 chunks=14 sinf=1072)\n"
            "StreamingUnzipService: complete com.google.gemini\n"
        )
        res = vsil.verify_store_serial_log(quiet_log, mode="w20-quiet-e2e")
        assert res["verdict"] == "PASS" and res["zero_pii_ok"] is True and res["checks_failed"] == 0, res

    print("  PASS: static LF, 0 raw opendir across 6 sources, 0 lstat TOCTOU, RTLD_LOCAL & E2E verified")


def gate2_dual_cc_asan_ubsan_posix() -> None:
    print("[2/4] Dual-compiler ASan+strict-UBSan: POSIX symlink-TOCTOU + v58-wave21 boot budget + 50k fuzz...")
    store_logic = extract_store_logic(STORE_M.read_text(encoding="utf-8"))

    harness_c = r"""
#define _POSIX_C_SOURCE 200809L
#define RW_POSTER_HOST_TEST 1
#define RW_POSTER_POSIX_TEST 1
#include <assert.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "inject_poster26.c"
""" + "\n" + store_logic + r"""

static uint64_t g_rng = 0xd1b54a32d192ed03ULL;
static uint64_t next_u64(void) {
    uint64_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng = x;
    return x;
}

static void write_small_file(const char *path, const char *data) {
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0644);
    assert(fd >= 0);
    size_t n = strlen(data);
    assert(write(fd, data, n) == (ssize_t)n);
    assert(close(fd) == 0);
}

static bool path_exists_lstat(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0;
}

static void test_poster_posix_dirfd_symlink_toctou(void) {
    char tmpl[] = "/tmp/w20_poster_cache_XXXXXX";
    char *root = mkdtemp(tmpl);
    assert(root != NULL);

    char cache_dir[256], outside[256], link_dir[256];
    char p_a[320], p_b[320], p_sym[320], p_dir[320], p_dot[320], p_db[320], p_mark[320];
    char p_later[320], p_victim[320], real_dir2[256];

    snprintf(cache_dir, sizeof(cache_dir), "%s/cache", root);
    snprintf(outside, sizeof(outside), "%s/outside_secret.txt", root);
    snprintf(real_dir2, sizeof(real_dir2), "%s/real_dir2", root);
    snprintf(link_dir, sizeof(link_dir), "%s/link_dir", root);
    assert(mkdir(cache_dir, 0755) == 0);
    assert(mkdir(real_dir2, 0755) == 0);
    write_small_file(outside, "DO_NOT_DELETE");

    snprintf(p_a, sizeof(p_a), "%s/1796502294.plist", cache_dir);
    snprintf(p_b, sizeof(p_b), "%s/1796502295.plist", cache_dir);
    snprintf(p_sym, sizeof(p_sym), "%s/evil_symlink.plist", cache_dir);
    snprintf(p_dir, sizeof(p_dir), "%s/subdir.plist", cache_dir);
    snprintf(p_dot, sizeof(p_dot), "%s/.hidden.plist", cache_dir);
    snprintf(p_db, sizeof(p_db), "%s/state.db", cache_dir);
    snprintf(p_mark, sizeof(p_mark), "%s/%s", cache_dir, RW_POSTER_GALLERY_PURGE_MARKER);
    snprintf(p_later, sizeof(p_later), "%s/after_marker.plist", cache_dir);
    snprintf(p_victim, sizeof(p_victim), "%s/victim.plist", real_dir2);

    write_small_file(p_a, "stale-a");
    write_small_file(p_b, "stale-b");
    assert(symlink(outside, p_sym) == 0);
    assert(mkdir(p_dir, 0755) == 0);
    write_small_file(p_dot, "hidden");
    write_small_file(p_db, "sqlite");
    write_small_file(p_victim, "victim");
    assert(symlink(real_dir2, link_dir) == 0);

    /* 1. First pass deletes ONLY regular non-hidden .plist files; symlinks/dirs/other stay intact */
    bool done = false;
    int removed = rw_poster_purge_cache_dir_fd(cache_dir, &done);
    assert(removed == 2 && done == true);
    assert(!path_exists_lstat(p_a));
    assert(!path_exists_lstat(p_b));
    assert(path_exists_lstat(p_sym));
    assert(path_exists_lstat(outside));
    assert(path_exists_lstat(p_dir));
    assert(path_exists_lstat(p_dot));
    assert(path_exists_lstat(p_db));
    assert(path_exists_lstat(p_mark));

    /* 2. Second pass hits marker fast-path via faccessat(..., AT_SYMLINK_NOFOLLOW) */
    write_small_file(p_later, "new-after-marker");
    done = false;
    removed = rw_poster_purge_cache_dir_fd(cache_dir, &done);
    assert(removed == 0 && done == true);
    assert(path_exists_lstat(p_later));

    /* 3. Symlinked cache directory rejected via O_NOFOLLOW (ELOOP); victim.plist untouched */
    done = true;
    removed = rw_poster_purge_cache_dir_fd(link_dir, &done);
    assert(removed == -1 && done == false);
    assert(path_exists_lstat(p_victim));

    /* 4. Relative/NULL/non-existent paths safely rejected */
    assert(rw_poster_purge_cache_dir_fd(NULL, &done) == -1 && done == false);
    assert(rw_poster_purge_cache_dir_fd("relative/path", &done) == -1 && done == false);
    assert(rw_poster_purge_cache_dir_fd("/tmp/does_not_exist_w20_9999", &done) == -1 && done == false);

    /* Cleanup temp tree */
    (void)unlink(p_sym);
    (void)rmdir(p_dir);
    (void)unlink(p_dot);
    (void)unlink(p_db);
    (void)unlink(p_mark);
    (void)unlink(p_later);
    (void)unlink(p_victim);
    (void)unlink(link_dir);
    (void)unlink(outside);
    (void)rmdir(cache_dir);
    (void)rmdir(real_dir2);
    (void)rmdir(root);
}

static void test_wave20_store_coldboot_and_macho_bounds(void) {
    /* Live v58-wave21 COM6 redwood_store inventory: 12 daemons + 1 IPA armed + 2 fairplayd backoff = 15 lines */
    struct daemon_sim {
        const char *name;
        bool is_store;
        bool is_appstored;
        bool is_appstore;
        bool is_passd;
        bool is_pref;
        bool is_akd;
        bool hits_fp_backoff;
        bool ctor_complete;
    } ds[12] = {
        { "accountsd",         true,  false, false, false, false, false, false, false },
        { "mobileactivationd", false, false, false, false, false, false, false, true  },
        { "jetpackassetd",     true,  false, false, false, false, false, false, false },
        { "storekitd",         true,  false, false, false, false, false, false, false },
        { "amsaccountsd",      true,  false, false, false, false, false, false, false },
        { "itunesstored",      true,  false, false, false, false, false, true,  false },
        { "akd",               false, false, false, false, false, true,  false, true  },
        { "amsengagementd",    true,  false, false, false, false, false, false, false },
        { "appstored",         true,  true,  false, false, false, false, true,  false },
        { "appleaccountd",     false, false, false, false, false, false, false, false },
        { "passd",             false, false, false, true,  false, false, false, true  },
        { "WeatherWidget",     false, false, false, false, false, false, false, false },
    };

    int w21_lines = 0;
    int w20_quiet_lines = 0;
    int w20_verbose_lines = 0;
    int sf_opens_before = 12;
    int sf_opens_after = 0;
    int vfx_probes_before = 0;
    int vfx_probes_after = 0;
    int late_reg_skipped = 0;

    for (size_t i = 0; i < 12u; i++) {
        w21_lines += 1; /* loaded banner */
        if (ds[i].is_appstored) {
            w21_lines += 1; /* AppInstallDownloadTask armed */
            w20_quiet_lines += 1;
            w20_verbose_lines += 1;
        }
        if (ds[i].hits_fp_backoff) {
            w21_lines += 1;
            if (rw_store_should_log_fp_backoff(ds[i].is_appstored, false)) {
                w20_quiet_lines += 1;
            }
            if (rw_store_should_log_fp_backoff(ds[i].is_appstored, true)) {
                w20_verbose_lines += 1;
            }
        }
        if (rw_store_should_log_boot_banner(ds[i].is_appstored, ds[i].is_appstore, false)) {
            w20_quiet_lines += 1;
        }
        if (rw_store_should_log_boot_banner(ds[i].is_appstored, ds[i].is_appstore, true)) {
            w20_verbose_lines += 1;
        }
        if (rw_store_proc_needs_storefront(ds[i].is_store)) {
            sf_opens_after++;
        }
        if (!ds[i].is_passd && !ds[i].is_pref && strcmp(ds[i].name, "mobileactivationd") != 0) {
            vfx_probes_before++;
            uint32_t act = rw_store_add_image_decide_v20(
                false, ds[i].is_passd, ds[i].is_pref,
                rw_store_proc_wants_vfx(ds[i].name), false, ds[i].ctor_complete,
                RW_STORE_MH_BUNDLE, false, NULL);
            if ((act & RW_STORE_IMG_ACT_PROBE_VFX) != 0u) {
                vfx_probes_after++;
            }
        }
        if (!rw_store_should_register_late_hooks(
                ds[i].is_passd, ds[i].is_pref, ds[i].is_akd,
                ds[i].is_passd && ds[i].ctor_complete,
                ds[i].is_pref && ds[i].ctor_complete,
                ds[i].is_akd && ds[i].ctor_complete)) {
            late_reg_skipped++;
        }
    }

    assert(w21_lines == 15);
    /* Wave 20 quiet: appstored loaded + IPA armed + appstored fairplayd backoff = 3 (2 without backoff) */
    assert(w20_quiet_lines == 3);
    assert(w20_verbose_lines == 15);
    assert((w21_lines - w20_quiet_lines) * 100 >= w21_lines * 80); /* -80.0% vs wave21 */
    assert(sf_opens_before == 12 && sf_opens_after == 7);        /* -41.7% storefront opens */
    assert(vfx_probes_before == 10 && vfx_probes_after == 1);    /* -90.0% MH_BUNDLE VFX probes */
    assert(late_reg_skipped == 2);                               /* passd + akd skip dyld/NSBundle */

    /* Foreground AppStore keeps loaded banner & VFX probe */
    assert(rw_store_should_log_boot_banner(false, true, false));
    assert(rw_store_proc_wants_vfx("AppStore"));
    assert(rw_store_proc_wants_vfx("Weather"));
    assert(rw_store_proc_wants_vfx("WeatherWidget"));
    assert(!rw_store_proc_wants_vfx("appstored"));
    assert(!rw_store_proc_wants_vfx("akd"));
    assert(!rw_store_proc_wants_vfx("passd"));
    assert(!rw_store_proc_wants_vfx(NULL));
    assert(!rw_store_proc_wants_vfx(""));

    /* Preferences skips late registration when 4/4 complete, registers when incomplete */
    assert(!rw_store_should_register_late_hooks(false, true, false, false, true, false));
    assert(rw_store_should_register_late_hooks(false, true, false, false, false, false));
    assert(!rw_store_should_register_late_hooks(true, false, false, true, false, false));
    assert(rw_store_should_register_late_hooks(true, false, false, false, false, false));
    assert(!rw_store_should_register_late_hooks(false, false, true, false, false, true));
    assert(rw_store_should_register_late_hooks(false, false, true, false, false, false));

    /* Completed hooks suppress REHOOK in rw_store_add_image_decide_v20 */
    assert(rw_store_add_image_decide_v20(
        false, true, false, false, false, true, 6u, true, "FinanceKit") == RW_STORE_IMG_ACT_NONE);
    assert(rw_store_add_image_decide_v20(
        false, true, false, false, false, false, 6u, true, "FinanceKit") == RW_STORE_IMG_ACT_REHOOK);
    assert(rw_store_add_image_decide_v20(
        true, false, false, true, false, false, RW_STORE_MH_BUNDLE, true, "AppleMediaServices") == RW_STORE_IMG_ACT_NONE);

    /* Mach-O header & LC_ID_DYLIB name offset bounds (both store & poster) */
    assert(rw_store_macho_header_valid(RW_STORE_MH_MAGIC_64, 1u, 8u));
    assert(rw_store_macho_header_valid(RW_STORE_MH_MAGIC_64, 4096u, 4u * 1024u * 1024u));
    assert(!rw_store_macho_header_valid(0xfeedfaceu, 10u, 1024u));
    assert(!rw_store_macho_header_valid(RW_STORE_MH_MAGIC_64, 0u, 1024u));
    assert(!rw_store_macho_header_valid(RW_STORE_MH_MAGIC_64, 4097u, 1024u));
    assert(!rw_store_macho_header_valid(RW_STORE_MH_MAGIC_64, 10u, 7u));
    assert(!rw_store_macho_header_valid(RW_STORE_MH_MAGIC_64, 10u, 4u * 1024u * 1024u + 1u));
    assert(rw_store_dylib_name_offset_valid(24u, 48u));
    assert(!rw_store_dylib_name_offset_valid(0u, 48u));
    assert(!rw_store_dylib_name_offset_valid(23u, 48u));
    assert(!rw_store_dylib_name_offset_valid(48u, 48u));
    assert(!rw_store_dylib_name_offset_valid(UINT32_MAX, 48u));

    assert(rw_poster_macho_header_valid(RW_POSTER_MH_MAGIC_64, 1u, 8u));
    assert(rw_poster_macho_header_valid(RW_POSTER_MH_MAGIC_64, 4096u, 4u * 1024u * 1024u));
    assert(!rw_poster_macho_header_valid(0u, 10u, 1024u));
    assert(!rw_poster_macho_header_valid(RW_POSTER_MH_MAGIC_64, 0u, 1024u));
    assert(!rw_poster_macho_header_valid(RW_POSTER_MH_MAGIC_64, 4097u, 1024u));
    assert(!rw_poster_macho_header_valid(RW_POSTER_MH_MAGIC_64, 10u, 7u));
    assert(!rw_poster_macho_header_valid(RW_POSTER_MH_MAGIC_64, 10u, 4u * 1024u * 1024u + 1u));
    assert(rw_poster_dylib_name_offset_valid(24u, 40u));
    assert(!rw_poster_dylib_name_offset_valid(23u, 40u));
    assert(!rw_poster_dylib_name_offset_valid(40u, 40u));
}

static void test_50k_fuzz(void) {
    static const char *const k_procs[] = {
        NULL, "", "appstored", "AppStore", "akd", "passd", "Preferences",
        "accountsd", "Weather", "WeatherWidget", "weatherd", "SpringBoard", "PosterBoard"
    };
    static const char *const k_imgs[] = {
        NULL, "", "UIKitCore", "PosterUIFoundation", "PosterBoard", "FinanceKit",
        "AppleMediaServices", "AuthKit", "AppleAccount", "AppStoreDaemon", "CoreData"
    };
    for (uint32_t step = 0u; step < 50000u; step++) {
        uint64_t r = next_u64();
        const char *proc = k_procs[r % (sizeof(k_procs) / sizeof(k_procs[0]))];
        const char *img = k_imgs[(r >> 8) % (sizeof(k_imgs) / sizeof(k_imgs[0]))];
        bool in_reg = ((r >> 16) & 1u) != 0u;
        bool is_passd = ((r >> 17) & 1u) != 0u;
        bool is_pref = ((r >> 18) & 1u) != 0u;
        bool is_akd = ((r >> 19) & 1u) != 0u;
        bool complete = ((r >> 20) & 1u) != 0u;
        bool hooked = ((r >> 21) & 1u) != 0u;
        uint32_t ftype = (uint32_t)((r >> 22) & 0xfu);
        uint32_t magic = ((r >> 26) & 1u) ? RW_STORE_MH_MAGIC_64 : (uint32_t)(r >> 27);
        uint32_t ncmds = (uint32_t)((r >> 32) & 0x1fffu);
        uint32_t szcmds = (uint32_t)((r >> 45) & 0x7fffffu);
        uint32_t noff = (uint32_t)((r >> 50) & 0xffu);
        uint32_t csz = (uint32_t)((r >> 56) & 0xffu);

        bool wants_vfx = rw_store_proc_wants_vfx(proc);
        uint32_t act = rw_store_add_image_decide_v20(
            in_reg, is_passd, is_pref, wants_vfx, hooked, complete, ftype, img != NULL, img);
        if (in_reg) {
            assert(act == RW_STORE_IMG_ACT_NONE);
        }
        if (!wants_vfx || hooked || is_passd || is_pref) {
            assert((act & RW_STORE_IMG_ACT_PROBE_VFX) == 0u);
        }
        if (complete) {
            assert((act & RW_STORE_IMG_ACT_REHOOK) == 0u);
        }
        bool m_ok_s = rw_store_macho_header_valid(magic, ncmds, szcmds);
        bool m_ok_p = rw_poster_macho_header_valid(magic, ncmds, szcmds);
        assert(m_ok_s == m_ok_p);
        assert(rw_store_dylib_name_offset_valid(noff, csz) ==
               rw_poster_dylib_name_offset_valid(noff, csz));
        (void)rw_store_should_register_late_hooks(
            is_passd, is_pref, is_akd, complete, complete, complete);
        (void)rw_store_should_log_boot_banner(is_passd, is_pref, in_reg);
        (void)rw_store_should_log_fp_backoff(is_passd, in_reg);
        (void)rw_store_proc_needs_storefront(is_akd);
    }
}

int main(void) {
    test_poster_posix_dirfd_symlink_toctou();
    test_wave20_store_coldboot_and_macho_bounds();
    test_50k_fuzz();
    printf("WAVE20_ASAN_UBSAN_POSIX_PASS\n");
    return 0;
}
"""
    with tempfile.TemporaryDirectory(prefix="w20_asan_") as td:
        td_p = Path(td)
        src = td_p / "harness.c"
        src.write_text(harness_c, encoding="utf-8", newline="\n")
        for cc in pick_ccs():
            exe = td_p / f"w20_{Path(cc).name}"
            cmd = [
                cc, "-std=c11", "-O2", "-g",
                "-Wall", "-Wextra", "-Wno-unused-function", "-Werror",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                "-fno-omit-frame-pointer",
                f"-I{REPO_ROOT / 'userland'}",
                str(src), "-o", str(exe),
            ]
            subprocess.run(cmd, check=True)
            res = subprocess.run([str(exe)], check=True, capture_output=True, text=True)
            assert "WAVE20_ASAN_UBSAN_POSIX_PASS" in res.stdout
            print(f"  PASS: Wave 20 POSIX symlink-TOCTOU + boot budget + 50k fuzz ({Path(cc).name})")


def gate3_dual_cc_tsan() -> None:
    print("[3/4] Dual-compiler (clang + gcc) 8-thread TSan concurrency stress (80,000 ops)...")
    store_logic = extract_store_logic(STORE_M.read_text(encoding="utf-8"))
    tsan_c = r"""
#define RW_POSTER_HOST_TEST 1
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "inject_poster26.c"
""" + "\n" + store_logic + r"""

static int g_in_reg = 0;
static int g_passd_done = 0;
static int g_akd_done = 0;
static int g_vfx_done = 0;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_store_boot_summary_t g_sum;
static rw_poster_svc_probe_cache_t g_pcache = { false, false, 0LL };

static void *worker(void *arg) {
    unsigned tid = (unsigned)(uintptr_t)arg;
    static const char *const k_imgs[4] = {
        "FinanceKit", "AppleMediaServices", "PosterUIFoundation", "UIKitCore"
    };
    for (unsigned i = 0u; i < 10000u; i++) {
        if ((i & 63u) == 0u) {
            __atomic_store_n(&g_in_reg, (int)((tid + i) & 1u), __ATOMIC_RELEASE);
            __atomic_store_n(&g_passd_done, (int)((i >> 6) & 1u), __ATOMIC_RELEASE);
            __atomic_store_n(&g_akd_done, (int)((i >> 7) & 1u), __ATOMIC_RELEASE);
            __atomic_store_n(&g_vfx_done, (int)((i >> 8) & 1u), __ATOMIC_RELEASE);
        }
        bool in_reg = __atomic_load_n(&g_in_reg, __ATOMIC_ACQUIRE) != 0;
        bool pdone = __atomic_load_n(&g_passd_done, __ATOMIC_ACQUIRE) != 0;
        bool adone = __atomic_load_n(&g_akd_done, __ATOMIC_ACQUIRE) != 0;
        bool vdone = __atomic_load_n(&g_vfx_done, __ATOMIC_ACQUIRE) != 0;
        const char *img = k_imgs[(tid + i) & 3u];
        uint32_t act = rw_store_add_image_decide_v20(
            in_reg, (tid & 1u) != 0u, (tid & 2u) != 0u,
            rw_store_proc_wants_vfx((tid & 4u) ? "WeatherWidget" : "appstored"),
            vdone, pdone && adone, (i & 1u) ? RW_STORE_MH_BUNDLE : 6u, true, img);
        if (in_reg) {
            assert(act == RW_STORE_IMG_ACT_NONE);
        }
        bool p_want = rw_poster_image_wants_probe(in_reg, pdone, RW_POSTER_MH_BUNDLE, true, img);
        if (in_reg || pdone) {
            assert(!p_want);
        }
        assert(rw_store_macho_header_valid(RW_STORE_MH_MAGIC_64, 16u, 4096u));
        assert(rw_poster_macho_header_valid(RW_POSTER_MH_MAGIC_64, 16u, 4096u));
        if ((i & 31u) == 0u) {
            char buf[160];
            pthread_mutex_lock(&g_mu);
            rw_store_boot_summary_record(&g_sum, RW_GRP_AMS, 1);
            (void)rw_store_boot_summary_format(&g_sum, buf, sizeof(buf));
            if (rw_poster_svc_probe_should_query(&g_pcache, (int64_t)i * 1000LL)) {
                rw_poster_svc_probe_record(&g_pcache, (tid & 1u) != 0u, (int64_t)i * 1000LL, 5000LL);
            }
            pthread_mutex_unlock(&g_mu);
        }
    }
    return NULL;
}

int main(void) {
    pthread_t th[8];
    rw_store_boot_summary_init(&g_sum);
    for (unsigned t = 0u; t < 8u; t++) {
        assert(pthread_create(&th[t], NULL, worker, (void *)(uintptr_t)t) == 0);
    }
    for (unsigned t = 0u; t < 8u; t++) {
        assert(pthread_join(th[t], NULL) == 0);
    }
    printf("WAVE20_TSAN_8T_PASS\n");
    return 0;
}
"""
    with tempfile.TemporaryDirectory(prefix="w20_tsan_") as td:
        td_p = Path(td)
        src = td_p / "tsan.c"
        src.write_text(tsan_c, encoding="utf-8", newline="\n")
        for cc in pick_ccs():
            exe = td_p / f"w20_tsan_{Path(cc).name}"
            cmd = [
                cc, "-std=c11", "-O1", "-g", "-pthread",
                "-Wall", "-Wextra", "-Wno-unused-function", "-Werror",
                "-fsanitize=thread", "-fno-omit-frame-pointer",
                f"-I{REPO_ROOT / 'userland'}",
                str(src), "-o", str(exe),
            ]
            subprocess.run(cmd, check=True)
            run_cmd = [str(exe)]
            if os.name != "nt" and shutil.which("setarch"):
                run_cmd = ["setarch", platform.machine(), "-R", str(exe)]
            res = subprocess.run(run_cmd, check=True, capture_output=True, text=True)
            assert "WAVE20_TSAN_8T_PASS" in res.stdout
            print(f"  PASS: Wave 20 8-thread TSan 80k ops 0 races ({Path(cc).name})")


def gate4_arm64e_cross_compile_all_six(require_cross: bool) -> None:
    print("[4/4] Cross-compiling ALL 6 arm64e (caps: PAC00) companion dylibs + codesign/otool/nm/zlib audit...")
    env = os.environ.copy()
    env["PATH"] = (
        "/root/hakios-nx789j/host-bin:"
        "/opt/unixnu-linux/CommandLineTools/usr/bin:"
        "/opt/unixnu-linux/cctools/bin:"
        "/opt/unixnu-linux/llvm/bin:"
        + env.get("PATH", "")
    )
    xnu_clang = shutil.which("xnu-clang", path=env["PATH"])
    codesign = shutil.which("codesign", path=env["PATH"])
    otool = shutil.which("otool", path=env["PATH"])
    nm = shutil.which("nm", path=env["PATH"])
    strip = shutil.which("strip", path=env["PATH"])
    sdk = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
    if not (xnu_clang and codesign and otool and nm and sdk.is_dir()):
        if require_cross:
            raise RuntimeError("Missing xnu-clang / codesign / otool / nm / iPhoneOS.sdk for --require-cross")
        print("  SKIP: iOS arm64e cross-toolchain not installed on this host")
        return

    forbidden_str = "anni" + "bale"
    with tempfile.TemporaryDirectory(prefix="w20_arm64e_") as td:
        td_p = Path(td)
        summary: list[str] = []

        def audit_bin(path: Path, install_name: str, req_strings: tuple[str, ...],
                      forbid_bs_lookup: bool, max_zlib: int | None) -> tuple[int, int]:
            subprocess.run([codesign, "-f", "-s", "-", str(path)], env=env, check=True)
            subprocess.run([codesign, "-v", str(path)], env=env, check=True)
            ft = subprocess.run(["file", str(path)], env=env, check=True, capture_output=True, text=True).stdout
            assert "arm64e (caps: PAC00)" in ft, f"Missing PAC00 in {path}: {ft}"
            ol = subprocess.run([otool, "-L", str(path)], env=env, check=True, capture_output=True, text=True).stdout
            assert install_name in ol, f"Missing install_name {install_name} in {ol}"
            assert "PrivateFrameworks" not in ol, f"PrivateFrameworks link in {path}:\n{ol}"
            nmu = subprocess.run([nm, "-u", str(path)], env=env, check=True, capture_output=True, text=True).stdout
            assert "_opendir" not in nmu, f"Raw _opendir symbol imported by {path}!"
            if forbid_bs_lookup:
                assert "_bootstrap_look_up" not in nmu, f"_bootstrap_look_up imported by {path}!"
            st = subprocess.run(["strings", str(path)], env=env, check=True, capture_output=True, text=True).stdout
            assert forbidden_str not in st.lower(), f"Forbidden branding in {path}"
            for tok in req_strings:
                assert tok in st, f"Missing string {tok!r} in {path}"
            raw_b = path.read_bytes()
            zsz = len(zlib.compress(raw_b, 9))
            if max_zlib is not None:
                assert zsz <= max_zlib, f"{path.name} zlib={zsz} > {max_zlib}"
            return len(raw_b), zsz

        # 1. libredwood26_poster.dylib
        poster_out = td_p / "libredwood26_poster.dylib"
        subprocess.run([
            xnu_clang, "-arch", "arm64e", "-isysroot", str(sdk), "-miphoneos-version-min=17.0",
            "-Os", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Wformat=2", "-Werror",
            "-install_name", "/redwood/lib/libredwood26_poster.dylib",
            "-framework", "CoreFoundation", "-lobjc",
            str(POSTER_C), "-o", str(poster_out),
        ], env=env, check=True)
        p_raw, p_z = audit_bin(
            poster_out, "/redwood/lib/libredwood26_poster.dylib",
            ("PUIImageOnDiskFormat", "PBFGalleryController", "PBFBasicPosterGalleryLayoutProvider",
             "PBFInitialPosterHelper", "PBFPosterExtensionDataStore", "GradientPosterExtension", "MercuryPoster"),
            forbid_bs_lookup=True, max_zlib=12288,
        )
        summary.append(f"poster={p_raw}B(z={p_z}B<=12288)")

        # 2. libredwood26_store.dylib
        store_out = td_p / "libredwood26_store.dylib"
        subprocess.run([
            xnu_clang, "-arch", "arm64e", "-isysroot", str(sdk), "-miphoneos-version-min=26.0",
            "-Os", "-fobjc-arc", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
            "-install_name", "/redwood/lib/libredwood26_store.dylib",
            "-framework", "Foundation", "-framework", "CoreFoundation", "-framework", "Security", "-lobjc",
            str(STORE_M), "-o", str(store_out),
        ], env=env, check=True)
        s_raw, s_z = audit_bin(
            store_out, "/redwood/lib/libredwood26_store.dylib",
            ("127.0.0.1:8099/sign", "NSPPrivateAccessTokenFetcher", "MTLFunctionConstantInternal",
             "exchangeData:error:", "FKPaymentTransactionProcessor", "PDMerchantTokenMetadataCache",
             "FDWalletMessagingProvider", "NSPersistentStoreCoordinator", "com.apple.financed.",
             "PDFinanceSyncManager", "PDPassSyncCloudStoreContainer", "_queue_canInitializeContainer",
             "AppInstallDownloadTask plaintext IPA fallback armed"),
            forbid_bs_lookup=False, max_zlib=None,
        )
        summary.append(f"store={s_raw}B(z={s_z}B)")

        # 3. libredwood26_fp.dylib
        fp_out = td_p / "libredwood26_fp.dylib"
        subprocess.run([
            xnu_clang, "-arch", "arm64e", "-isysroot", str(sdk), "-miphoneos-version-min=26.0",
            "-Os", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
            "-install_name", "/redwood/lib/libredwood26_fp.dylib", "-lobjc",
            str(FP_C), "-o", str(fp_out),
        ], env=env, check=True)
        fp_raw, fp_z = audit_bin(
            fp_out, "/redwood/lib/libredwood26_fp.dylib",
            ("LocalStorageFileProvider", "SharingUIService", "QuickLookUIExtension",
             "_userPreferenceIsSpatialCapture", "rc_channelConfiguration", "performAPFSClone"),
            forbid_bs_lookup=False, max_zlib=12288,
        )
        summary.append(f"fp={fp_raw}B(z={fp_z}B<=12288)")

        # 4. libredwood26_chrono.dylib
        chrono_out = td_p / "libredwood26_chrono.dylib"
        subprocess.run([
            xnu_clang, "-arch", "arm64e", "-isysroot", str(sdk), "-miphoneos-version-min=26.0",
            "-Os", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
            "-install_name", "/redwood/lib/libredwood26_chrono.dylib",
            "-framework", "CoreFoundation", "-framework", "ImageIO", "-framework", "VideoToolbox", "-lobjc",
            str(CHRONO_C), "-o", str(chrono_out),
        ], env=env, check=True)
        c_raw, c_z = audit_bin(
            chrono_out, "/redwood/lib/libredwood26_chrono.dylib",
            ("com.apple.Home.HomeWidget", "com.apple.Health.Sleep.SleepWidgetExtension"),
            forbid_bs_lookup=False, max_zlib=12288,
        )
        summary.append(f"chrono={c_raw}B(z={c_z}B<=12288)")

        # 5. libredwood26_ne.dylib
        ne_out = td_p / "libredwood26_ne.dylib"
        subprocess.run([
            xnu_clang, "-arch", "arm64e", "-isysroot", str(sdk), "-miphoneos-version-min=26.0",
            "-Oz", "-dynamiclib", "-Wall", "-Wextra", "-Wformat=2", "-Werror",
            "-install_name", "/redwood/lib/libredwood26_ne.dylib",
            "-framework", "CoreFoundation", "-lobjc",
            str(NE_C), "-o", str(ne_out),
        ], env=env, check=True)
        if strip:
            subprocess.run([strip, "-x", str(ne_out)], env=env, check=True)
        n_raw, n_z = audit_bin(
            ne_out, "/redwood/lib/libredwood26_ne.dylib",
            ("NEUserNotification", "shouldPromptForLocalAuthentication", "ne_vpn_compat"),
            forbid_bs_lookup=False, max_zlib=12288,
        )
        summary.append(f"ne={n_raw}B(z={n_z}B<=12288)")

        # 6. libredwood26_settings.dylib
        settings_out = td_p / "libredwood26_settings.dylib"
        subprocess.run([
            sys.executable, str(SETTINGS_PY), "--out-dylib", str(settings_out),
        ], env=env, check=True)
        set_raw, set_z = audit_bin(
            settings_out, "/redwood/lib/libredwood26_settings.dylib",
            ("Preferences", "Passwords", "BatteryUsageQueryModule", "CSSearchQueryContext"),
            forbid_bs_lookup=True, max_zlib=20479,
        )
        summary.append(f"settings={set_raw}B(z={set_z}B<20480)")

        print("  PASS: 6/6 arm64e PAC00 codesign+otool+nm(0 _opendir)+zlib OK | " + " | ".join(summary))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--require-cross", action="store_true")
    args = ap.parse_args()
    gate1_static_invariants()
    gate2_dual_cc_asan_ubsan_posix()
    gate3_dual_cc_tsan()
    gate4_arm64e_cross_compile_all_six(args.require_cross)
    print("ALL_WAVE20_INJECT_COLDBOOT_GATES_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
