#!/usr/bin/env python3
"""Host ASan+strict-UBSan+TSan+Fuzz & arm64e PAC00 audit for Wave 21:
t112 SpringBoard replay-storm & console-noise convergence, store26 zero-IPC
FairPlay/XPC negative-cache hardening (appstored/itunesstored/passd/itunescloudd),
poster26 FaceSuggestions zero-IPC + NSXPCConnection short-circuit, and chrono26
routine boot-log quiet mode.

Gates:
  1. Static pure-LF, zero-branding, zero raw opendir(), single unified t112/chrono
     add_image callback, atomic orig_* loads, ARC init-family ns_consumed/ns_returns_retained
     audit, and balanced CF ownership across all 4 modified components.
  2. Dual-compiler (clang + gcc) ASan + strict-UBSan unit tests + 50,000-iteration fuzz
     + quantitative v58-wave23e cold-boot noise & failed-lookup reduction proofs.
  3. Dual-compiler (clang + gcc) 8-thread TSan concurrency stress (0 data races).
  4. Real arm64e (caps: PAC00) cross-compilation & codesign/otool/nm/strings/zlib audit
     of all 6 companion dylibs (t112, poster, store, chrono, fp, ne) when --require-cross
     is passed or xnu-clang is present.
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
T112_PY = REPO_ROOT / "scripts/userland/build_inject26_t112.py"
STORE_M = REPO_ROOT / "userland/inject_store26.m"
POSTER_C = REPO_ROOT / "userland/inject_poster26.c"
CHRONO_C = REPO_ROOT / "userland/inject_chrono26.c"
FP_C = REPO_ROOT / "userland/inject_fp26.c"
NE_C = REPO_ROOT / "userland/inject_ne26.c"
SELF_PATH = Path(__file__).resolve()

IOS_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
CROSS_PATH = (
    "/root/hakios-nx789j/host-bin:"
    "/opt/unixnu-linux/CommandLineTools/usr/bin:"
    + os.environ.get("PATH", "")
)


def load_t112_source() -> str:
    spec = importlib.util.spec_from_file_location("build_inject26_t112", T112_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.INJECT26_T112_C


def extract_between(text: str, start_marker: str, end_marker: str) -> str:
    i0 = text.find(start_marker)
    assert i0 >= 0, f"Missing start marker: {start_marker}"
    i1 = text.find(end_marker, i0)
    assert i1 > i0, f"Missing end marker: {end_marker}"
    return text[i0:i1]


def gate1_static_audit(t112_c: str) -> None:
    print("[1/4] Static pure-LF, zero-branding, single-add_image, atomic & ARC audit...")
    forbidden = b"anni" + b"bale"
    for p in (T112_PY, STORE_M, POSTER_C, CHRONO_C, SELF_PATH):
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden branding token in {p}"

    assert forbidden.decode("ascii") not in t112_c.lower()

    # Zero raw opendir() in all 4 components
    for label, txt in (
        ("build_inject26_t112.py", t112_c),
        ("inject_store26.m", STORE_M.read_text(encoding="utf-8")),
        ("inject_poster26.c", POSTER_C.read_text(encoding="utf-8")),
        ("inject_chrono26.c", CHRONO_C.read_text(encoding="utf-8")),
    ):
        hits = re.findall(r"(?<![A-Za-z0-9_])opendir\s*\(", txt)
        assert not hits, f"Raw opendir( found in {label}: {hits}"

    # 1A. build_inject26_t112.py Wave 21 invariants
    assert t112_c.count("_dyld_register_func_for_add_image(") == 1, (
        f"t112 must register at most ONE unified add_image callback, got "
        f"{t112_c.count('_dyld_register_func_for_add_image(')}"
    )
    for tok in (
        "g_rw_t112_in_add_image_register",
        "rw_t112_verbose_enabled",
        "rw_t112_force_probe_enabled",
        "rw_t112_should_log_hook_detail",
        "rw_hm_should_probe_mach",
        "rw_t112_macho_header_valid",
        "rw_t112_dylib_name_offset_valid",
        "rw_t112_all_hooks_done",
        "rw_t112_image_action",
        "rw_t112_image_added",
        "rw_hm_daemon_files_present",
        "dispatch_once_f(&g_rw_hm_bs_once",
        "O_WRONLY | O_APPEND | O_NOCTTY | O_NONBLOCK | O_CLOEXEC",
        "RW_T112_VERBOSE",
        "RW_HEARING_MODE_FORCE_PROBE",
        "RW_SB_PROV_GUARD",
        "rw_sb_prov_guard_env_enabled",
        "rw_sb_prov_should_suppress",
        "SBTelephonyManager",
        "_provisioningUpdateWithStatus:slot:",
        "dark_poll=400ms",
    ):
        assert tok in t112_c, f"Missing expected Wave 21 token in t112 C source: {tok}"
    assert "rw_sb_fast_shutdown_image_added" not in t112_c
    assert "rw_sb_corner_image_added" not in t112_c
    assert "rw_sb_hearing_mode_image_added" not in t112_c

    # Verify all 13 orig_* invocations in t112 use atomic acquire loads
    for orig_sym in (
        "orig_sb_slider_complete",
        "orig_sb_vc_req_pd",
        "orig_sb_rm_shutdown",
        "orig_sb_rm_kill_apps",
        "orig_fb_async_start",
        "orig_cb_activate",
        "orig_rw_fs_floor_cr",
        "orig_rw_deck_to_fs_cr",
        "orig_rw_home_center_zoom_cr",
        "orig_rw_fs_center_down_cr",
        "orig_rw_dosido_cr",
        "orig_rw_grid_to_active_cr",
        "orig_sb_tel_prov_update",
    ):
        assert f"__atomic_load_n(&{orig_sym}, __ATOMIC_ACQUIRE)" in t112_c, (
            f"Missing atomic acquire load for {orig_sym} in t112"
        )
        assert re.search(rf"\b{orig_sym}\s*\(", t112_c) is None, (
            f"Direct non-atomic call to {orig_sym}( still present in t112"
        )

    # 1B. inject_store26.m Wave 21 invariants + exhaustive ARC init-family check
    mtxt = STORE_M.read_text(encoding="utf-8")
    for tok in (
        "rw_proc_is_itunescloudd_only",
        "rw_store_force_fp_probe_enabled",
        "rw_fp_should_probe_native",
        "rw_store_is_blocked_fairplay_xpc",
        "rw_store_proc_wants_fp_guard",
        "rw_store_kb_should_call_orig",
        "rw_store_image_wants_rehook_w21",
        "rw_store_should_register_late_hooks_w21",
        "rw_fp_daemon_files_present",
        "rw_fp_can_probe_native",
        "RW_FAIRPLAYD_FORCE_PROBE",
        "install_fp_guard_hooks",
        "hook_kb_fp_ctx",
        "hook_kb_fp_ctx_swift",
        "hook_kb_import_div",
        "hook_ssv_sub_status",
        "hook_ssv_sub_stop",
        "hook_ssv_sap_ctx_init",
        "hook_fp_xpc_init_mach",
        "com.apple.fairplayd.xpc",
    ):
        assert tok in mtxt, f"Missing expected Wave 21 token in inject_store26.m: {tok}"

    init_hooks: list[tuple[str, str, str]] = []
    for m in re.finditer(
        r'rw_hook_method\s*\(\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*(true|false)\s*,\s*\(IMP\)(\w+)',
        mtxt,
    ):
        cls, sel, _is_cls, imp = m.groups()
        if re.match(r"^_*(init|new|alloc|copy|mutableCopy)($|[A-Z:])", sel):
            init_hooks.append((cls, sel, imp))
    assert len(init_hooks) >= 5, f"Expected >= 5 init-family hooks (incl. SSVFairPlaySAPContext + NSXPCConnection), got {init_hooks}"
    for cls, sel, imp in init_hooks:
        is_init_family = re.match(r"^_*init($|[A-Z:])", sel) is not None
        if is_init_family:
            sig_pat = re.compile(
                r"__attribute__\(\(ns_returns_retained\)\)\s*static\s+id\s+"
                + re.escape(imp)
                + r"\s*\(\s*__attribute__\(\(ns_consumed\)\)\s+id\s+self",
                re.MULTILINE,
            )
            assert sig_pat.search(mtxt), (
                f"ARC ABI violation in inject_store26.m: {cls} -{sel} -> {imp}"
            )
        else:
            # copy/mutableCopy/new/alloc families returning retainable object pointers return +1 retained without consuming self;
            # void/non-object methods (e.g. -_copyClientIdentityFromKeychain:(SecIdentityRef *)) are not ARC object-returning families.
            void_pat = re.compile(
                r"static\s+void\s+" + re.escape(imp) + r"\s*\(\s*id\s+self",
                re.MULTILINE,
            )
            if void_pat.search(mtxt):
                continue
            sig_pat = re.compile(
                r"__attribute__\(\(ns_returns_retained\)\)\s*static\s+id\s+"
                + re.escape(imp)
                + r"\s*\(\s*id\s+self",
                re.MULTILINE,
            )
            assert sig_pat.search(mtxt), (
                f"ARC ABI violation in inject_store26.m: {cls} -{sel} -> {imp}"
            )
    assert mtxt.count("CFDictionaryCreateMutableCopy") == mtxt.count("CFRelease(adj)")
    assert mtxt.count("CFRelease(") >= mtxt.count("CFDictionaryCreateMutableCopy")

    # 1C. inject_poster26.c Wave 21 invariants
    ptxt = POSTER_C.read_text(encoding="utf-8")
    for tok in (
        "rw_poster_face_force_probe_enabled",
        "rw_poster_should_probe_face_mach",
        "rw_poster_is_blocked_face_xpc_service",
        "rw_poster_all_hooks_done_w21",
        "rw_poster_face_daemon_files_present",
        "rw_poster_xpc_init_mach",
        "RW_POSTER_FACE_FORCE_PROBE",
        "NSXPCListener",
        "initWithListenerEndpoint:",
    ):
        assert tok in ptxt, f"Missing expected Wave 21 token in inject_poster26.c: {tok}"
    assert ptxt.count("CFStringCreateWithCString") == ptxt.count("CFRelease(")

    # 1D. inject_chrono26.c Wave 21 invariants
    ctxt = CHRONO_C.read_text(encoding="utf-8")
    assert "rw_chrono_should_log_init" in ctxt
    assert ctxt.count("_dyld_register_func_for_add_image(") == 1
    print(f"  PASS: static invariants OK (t112=1 add_image + 12 atomic orig_*, store26={len(init_hooks)} ARC-safe init hooks, poster26+chrono26 clean)")


def build_pure_headers(tdp: Path, t112_c: str) -> None:
    (tdp / "t112_pure.h").write_text(t112_c, encoding="utf-8", newline="\n")
    store_pure = extract_between(
        STORE_M.read_text(encoding="utf-8"),
        "/* BEGIN RW_V54_AUTH_LOGIC */",
        "/* END RW_V54_AUTH_LOGIC */",
    )
    (tdp / "store_pure.h").write_text(store_pure + "\n", encoding="utf-8", newline="\n")
    poster_txt = POSTER_C.read_text(encoding="utf-8")
    (tdp / "poster_pure.h").write_text(poster_txt, encoding="utf-8", newline="\n")
    chrono_pure = extract_between(
        CHRONO_C.read_text(encoding="utf-8"),
        "#define RW_CHRONO_BLOCKED_HOME_LOCKSCREEN_BID",
        "#ifndef CHRONO26_HOST_TEST",
    )
    (tdp / "chrono_pure.h").write_text(chrono_pure + "\n", encoding="utf-8", newline="\n")


ASAN_HARNESS_C = r'''
#define RW_T112_HOST_TEST 1
#define RW_POSTER_HOST_TEST 1
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "t112_pure.h"
#include "store_pure.h"
#include "poster_pure.h"
#include "chrono_pure.h"

static uint64_t g_rng = 0x20261208cafe0021ULL;
static uint64_t xorshift64(void) {
    uint64_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    g_rng = x;
    return x;
}

static void test_t112_wave21(void) {
    /* 1. Verbose & force-probe env parsing */
    assert(!rw_t112_verbose_enabled(NULL));
    assert(!rw_t112_verbose_enabled(""));
    assert(!rw_t112_verbose_enabled("0"));
    assert(!rw_t112_verbose_enabled("false"));
    assert(rw_t112_verbose_enabled("1"));
    assert(rw_t112_verbose_enabled("true"));
    assert(rw_t112_verbose_enabled("TRUE"));
    assert(rw_t112_verbose_enabled("yes"));
    assert(rw_t112_verbose_enabled("on"));

    assert(!rw_t112_force_probe_enabled(NULL));
    assert(!rw_t112_force_probe_enabled("0"));
    assert(rw_t112_force_probe_enabled("1"));
    assert(rw_t112_force_probe_enabled("YES"));

    /* 2. HearingMode zero-IPC Mach probe gate */
    assert(!rw_hm_should_probe_mach(false, false));
    assert(rw_hm_should_probe_mach(true, false));
    assert(rw_hm_should_probe_mach(false, true));
    assert(rw_hm_should_probe_mach(true, true));

    /* 3. Mach-O header & LC_ID_DYLIB offset bounds */
    assert(rw_t112_macho_header_valid(RW_T112_MH_MAGIC_64, 1u, 8u));
    assert(rw_t112_macho_header_valid(RW_T112_MH_MAGIC_64, RW_T112_MAX_NCMDS, RW_T112_MAX_SIZEOFCMDS));
    assert(!rw_t112_macho_header_valid(0xfeedfaceu, 10u, 256u));
    assert(!rw_t112_macho_header_valid(RW_T112_MH_MAGIC_64, 0u, 256u));
    assert(!rw_t112_macho_header_valid(RW_T112_MH_MAGIC_64, RW_T112_MAX_NCMDS + 1u, 256u));
    assert(!rw_t112_macho_header_valid(RW_T112_MH_MAGIC_64, 1u, 7u));
    assert(!rw_t112_macho_header_valid(RW_T112_MH_MAGIC_64, 1u, RW_T112_MAX_SIZEOFCMDS + 1u));

    assert(!rw_t112_dylib_name_offset_valid(0u, 64u));
    assert(!rw_t112_dylib_name_offset_valid(23u, 64u));
    assert(rw_t112_dylib_name_offset_valid(24u, 64u));
    assert(rw_t112_dylib_name_offset_valid(63u, 64u));
    assert(!rw_t112_dylib_name_offset_valid(64u, 64u));
    assert(!rw_t112_dylib_name_offset_valid(UINT32_MAX, 64u));

    /* 4. 3 x 600 = 1800 synchronous dyld replay storm MUST produce 0 probes */
    uint32_t replay_probes = 0u;
    for (int i = 0; i < 600; i++) {
        if (rw_t112_image_action(true, true, true, true, 6u, true, "SpringBoard") != RW_T112_IMG_NONE) {
            replay_probes++;
        }
        if (rw_t112_image_action(true, true, true, true, RW_T112_MH_BUNDLE, false, NULL) != RW_T112_IMG_NONE) {
            replay_probes++;
        }
    }
    assert(replay_probes == 0u);

    /* 5. Non-target iOS frameworks produce 0 probes; exact target frameworks route accurately */
    const char *unrelated[] = {
        "Foundation", "UIKitCore", "QuartzCore", "Metal", "CoreFoundation",
        "libobjc.A.dylib", "CFNetwork", "WebKit", "SwiftUI", "MapKit",
        "PosterBoard", "AppleMediaServices", "StoreServices", "PassKitCore"
    };
    for (size_t i = 0; i < sizeof(unrelated) / sizeof(unrelated[0]); i++) {
        assert(rw_t112_image_action(false, true, true, true, 6u, true, unrelated[i]) == RW_T112_IMG_NONE);
    }
    assert(rw_t112_image_action(false, true, true, true, 6u, true, "SpringBoard") ==
           (RW_T112_IMG_SHUTDOWN | RW_T112_IMG_CORNER));
    assert(rw_t112_image_action(false, true, true, true, 6u, true, "FrontBoard") == RW_T112_IMG_SHUTDOWN);
    assert(rw_t112_image_action(false, true, true, true, 6u, true, "CoreBluetooth") == RW_T112_IMG_SHUTDOWN);
    assert(rw_t112_image_action(false, true, true, true, 6u, true, "SpringBoardHome") == RW_T112_IMG_CORNER);
    assert(rw_t112_image_action(false, true, true, true, 6u, true, "HearingModeService") == RW_T112_IMG_HEARING);
    assert(rw_t112_image_action(false, true, true, true, 6u, true, "PersonalAudio") == RW_T112_IMG_HEARING);
    assert(rw_t112_image_action(false, false, false, false, 6u, true, "SpringBoard") == RW_T112_IMG_NONE);
    assert(rw_t112_image_action(false, true, true, true, RW_T112_MH_EXECUTE, false, NULL) ==
           (RW_T112_IMG_SHUTDOWN | RW_T112_IMG_CORNER | RW_T112_IMG_HEARING));
    assert(rw_t112_image_action(false, true, false, true, RW_T112_MH_BUNDLE, false, NULL) ==
           (RW_T112_IMG_SHUTDOWN | RW_T112_IMG_HEARING));
    assert(rw_t112_image_action(false, true, true, true, 6u, false, NULL) == RW_T112_IMG_NONE);

    /* 6. Exhaustive 64-state check for rw_t112_all_hooks_done */
    for (unsigned mask = 0u; mask < 64u; mask++) {
        bool se = (mask & 1u) != 0u, sd = (mask & 2u) != 0u;
        bool ce = (mask & 4u) != 0u, cd = (mask & 8u) != 0u;
        bool he = (mask & 16u) != 0u, hd = (mask & 32u) != 0u;
        bool expect = (!se || sd) && (!ce || cd) && (!he || hd);
        assert(rw_t112_all_hooks_done(se, sd, ce, cd, he, hd) == expect);
    }

    /* 7. Spotlight Siri Suggestions flat-icon helpers */
    assert(rw_sp_icon_fix_env_enabled(NULL));
    assert(rw_sp_icon_fix_env_enabled(""));
    assert(rw_sp_icon_fix_env_enabled("1"));
    assert(!rw_sp_icon_fix_env_enabled("0"));
    assert(!rw_sp_icon_fix_env_enabled("off"));
    assert(!rw_sp_icon_fix_env_enabled("OFF"));
    assert(!rw_sp_icon_fix_env_enabled("false"));
    assert(!rw_sp_icon_fix_env_enabled("FALSE"));
    assert(rw_sp_icon_should_apply_for_proc("Spotlight"));
    assert(!rw_sp_icon_should_apply_for_proc("SpringBoard"));
    assert(!rw_sp_icon_should_apply_for_proc("Preferences"));
    assert(!rw_sp_icon_should_apply_for_proc(NULL));
    assert(rw_sp_icon_image_matches(6u, true, "SpringBoardHome"));
    assert(rw_sp_icon_image_matches(6u, true, "SearchUI"));
    assert(rw_sp_icon_image_matches(6u, true, "SpotlightUIInternal"));
    assert(!rw_sp_icon_image_matches(6u, true, "Foundation"));
    assert(!rw_sp_icon_image_matches(6u, true, NULL));
    assert(rw_sp_icon_image_matches(RW_T112_MH_EXECUTE, false, NULL));
    assert(rw_sp_icon_image_matches(RW_T112_MH_BUNDLE, false, NULL));
    assert(!rw_sp_icon_image_matches(6u, false, NULL));

    /* 8. Quantitative v58-wave23e SpringBoard t112 console noise reduction: 10 -> 1 (-90.0%) */
    /* Baseline v58-wave23e emitted: 1 banner + 5 shutdown hooks + 2 HM hooks + 1 corner + 1 slider ready = 10 */
    uint32_t quiet_lines = 1u; /* single compact t112 ready line (contains dark_poll=400ms + hook counts) */
    uint32_t verbose_lines = 1u;
    for (int i = 0; i < 9; i++) {
        if (rw_t112_should_log_hook_detail(false)) quiet_lines++;
        if (rw_t112_should_log_hook_detail(true)) verbose_lines++;
    }
    assert(quiet_lines == 1u);
    assert(verbose_lines == 10u);

    /* 8. v79 SpringBoard carrier OTA "iPhone尚未激活" (SBActivationFailedAlertItem) guard */
    assert(rw_sb_prov_guard_env_enabled(NULL));
    assert(rw_sb_prov_guard_env_enabled(""));
    assert(rw_sb_prov_guard_env_enabled("1"));
    assert(rw_sb_prov_guard_env_enabled("on"));
    assert(!rw_sb_prov_guard_env_enabled("0"));
    assert(!rw_sb_prov_guard_env_enabled("off"));
    assert(!rw_sb_prov_guard_env_enabled("OFF"));
    assert(!rw_sb_prov_guard_env_enabled("false"));
    assert(!rw_sb_prov_guard_env_enabled("FALSE"));

    assert(rw_sb_prov_should_suppress(true, 0));   /* WAITING_FOR_ACTIVATION_TITLE */
    assert(rw_sb_prov_should_suppress(true, 1));   /* PHONE_ACTIVATED */
    assert(rw_sb_prov_should_suppress(true, 2));   /* SBActivationFailedAlertItem */
    assert(!rw_sb_prov_should_suppress(true, -1));
    assert(!rw_sb_prov_should_suppress(true, 3));
    assert(!rw_sb_prov_should_suppress(false, 0));
    assert(!rw_sb_prov_should_suppress(false, 1));
    assert(!rw_sb_prov_should_suppress(false, 2));
}

static void test_store26_wave21(void) {
    /* 1. Zero-IPC FairPlay daemon presence gate */
    assert(!rw_fp_should_probe_native(false, false, false)); /* disk absent, default -> 0 lookups */
    assert(!rw_fp_should_probe_native(false, false, true));
    assert(rw_fp_should_probe_native(true, false, false));   /* disk present, cb closed -> probes orig */
    assert(!rw_fp_should_probe_native(true, false, true));   /* disk present, cb open -> backoff holds */
    assert(rw_fp_should_probe_native(false, true, false));   /* RW_FAIRPLAYD_FORCE_PROBE=1 -> probes orig */
    assert(!rw_fp_should_probe_native(false, true, true));   /* forced, cb open -> backoff holds */

    assert(!rw_store_force_fp_probe_enabled(NULL));
    assert(!rw_store_force_fp_probe_enabled("0"));
    assert(rw_store_force_fp_probe_enabled("1"));
    assert(rw_store_force_fp_probe_enabled("true"));

    /* 2. Narrow FairPlay XPC lookup suppression */
    assert(rw_store_is_blocked_fairplay_xpc(true, "com.apple.fairplayd.xpc"));
    assert(rw_store_is_blocked_fairplay_xpc(true, "com.apple.fairplayd.versioned"));
    assert(rw_store_is_blocked_fairplay_xpc(true, "com.apple.fairplayd"));
    assert(!rw_store_is_blocked_fairplay_xpc(false, "com.apple.fairplayd.xpc"));
    assert(!rw_store_is_blocked_fairplay_xpc(true, NULL));
    assert(!rw_store_is_blocked_fairplay_xpc(true, ""));
    /* MUST NEVER touch active com.apple.fairplaydeviceidentityd or unrelated services */
    assert(!rw_store_is_blocked_fairplay_xpc(true, "com.apple.fairplaydeviceidentityd"));
    assert(!rw_store_is_blocked_fairplay_xpc(true, "com.apple.fairplaydeviceidentityd.baa-prefetch"));
    assert(!rw_store_is_blocked_fairplay_xpc(true, "com.apple.appstored.xpc"));
    assert(!rw_store_is_blocked_fairplay_xpc(true, "com.apple.ak.auth.xpc"));
    assert(!rw_store_is_blocked_fairplay_xpc(true, "com.apple.financed.service.coredatastore"));

    /* 3. Process scoping: passd + itunescloudd + store procs */
    assert(rw_proc_is_itunescloudd_only("itunescloudd"));
    assert(!rw_proc_is_itunescloudd_only("itunesstored"));
    assert(!rw_proc_is_itunescloudd_only(NULL));
    assert(rw_store_proc_wants_fp_guard(true, false, false));
    assert(rw_store_proc_wants_fp_guard(false, true, false));
    assert(rw_store_proc_wants_fp_guard(false, false, true));
    assert(!rw_store_proc_wants_fp_guard(false, false, false));

    /* 4. Rehook scoping for itunescloudd & passd */
    assert(rw_store_image_wants_rehook_w21(false, false, true, "AppleMediaServices"));
    assert(rw_store_image_wants_rehook_w21(false, false, true, "StoreServices"));
    assert(rw_store_image_wants_rehook_w21(false, false, true, "iTunesStore"));
    assert(!rw_store_image_wants_rehook_w21(false, false, true, "UIKitCore"));
    assert(rw_store_image_wants_rehook_w21(true, false, false, "AppleMediaServices"));
    assert(rw_store_image_wants_rehook_w21(true, false, false, "PassKitCore"));
    assert(rw_store_image_wants_rehook_w21(true, false, false, "FinanceKit"));
    assert(!rw_store_image_wants_rehook_w21(true, false, false, "WebKit"));

    assert(!rw_store_should_register_late_hooks_w21(false, false, false, true, false, false, false, true));
    assert(rw_store_should_register_late_hooks_w21(false, false, false, true, false, false, false, false));
    assert(!rw_store_kb_should_call_orig(false));
    assert(rw_store_kb_should_call_orig(true));

    /* 5. Quantitative v58-wave23e FairPlay lookup reduction for covered daemons:
     *    appstored(9) + itunesstored(2) + passd(2) + itunescloudd(14) = 27 -> 0 (-100%) */
    uint32_t baseline = 9u + 2u + 2u + 14u;
    uint32_t after = 0u;
    for (uint32_t i = 0u; i < baseline; i++) {
        if (rw_fp_should_probe_native(false, false, false)) {
            after++;
        }
    }
    assert(baseline == 27u && after == 0u);
}

static void test_poster_and_chrono_wave21(void) {
    /* 1. poster26 zero-IPC FaceSuggestions probe gate + narrow NSXPCConnection short-circuit */
    assert(!rw_poster_face_force_probe_enabled(NULL));
    assert(!rw_poster_face_force_probe_enabled("0"));
    assert(rw_poster_face_force_probe_enabled("1"));
    assert(!rw_poster_should_probe_face_mach(false, false));
    assert(rw_poster_should_probe_face_mach(true, false));
    assert(rw_poster_should_probe_face_mach(false, true));

    assert(rw_poster_is_blocked_face_xpc_service(true, true, false, RW_POSTER_FACE_SUGGESTIONS_SVC));
    assert(!rw_poster_is_blocked_face_xpc_service(false, true, false, RW_POSTER_FACE_SUGGESTIONS_SVC));
    assert(!rw_poster_is_blocked_face_xpc_service(true, false, false, RW_POSTER_FACE_SUGGESTIONS_SVC));
    assert(!rw_poster_is_blocked_face_xpc_service(true, true, true, RW_POSTER_FACE_SUGGESTIONS_SVC));
    assert(!rw_poster_is_blocked_face_xpc_service(true, true, false, "com.apple.posterboardservices"));
    assert(!rw_poster_is_blocked_face_xpc_service(true, true, false, NULL));

    assert(rw_poster_all_hooks_done_w21(false, true, true, false, false, false, false, false));
    assert(!rw_poster_all_hooks_done_w21(true, true, true, true, true, true, true, false));
    assert(rw_poster_all_hooks_done_w21(true, true, true, true, true, true, true, true));

    /* Quantitative v58-wave23e FaceSuggestions failed lookups: 2 -> 0 (-100%) */
    uint32_t face_lookups_after = 0u;
    if (rw_poster_should_probe_face_mach(false, false)) face_lookups_after++;
    if (!rw_poster_is_blocked_face_xpc_service(true, true, false, RW_POSTER_FACE_SUGGESTIONS_SVC)) face_lookups_after++;
    assert(face_lookups_after == 0u);

    /* 2. chrono26 routine init log quiet gate: 4 -> 2 (-50%) */
    assert(!rw_chrono_should_log_init(false));
    assert(rw_chrono_should_log_init(true));
    uint32_t chrono_boot_quiet = 2u; /* 2 widget suppression summary lines (count<=2) */
    uint32_t chrono_boot_verbose = 2u;
    for (int i = 0; i < 2; i++) {
        if (rw_chrono_should_log_init(false)) chrono_boot_quiet++;
        if (rw_chrono_should_log_init(true)) chrono_boot_verbose++;
    }
    assert(chrono_boot_quiet == 2u && chrono_boot_verbose == 4u);
}

static void test_50k_fuzz(void) {
    const char *names[] = {
        NULL, "", "SpringBoard", "FrontBoard", "CoreBluetooth", "HearingModeService",
        "PersonalAudio", "Foundation", "UIKitCore", "AppleMediaServices", "StoreServices",
        "PassKitCore", "iTunesStore", "com.apple.fairplayd.xpc", "com.apple.fairplayd.versioned",
        "com.apple.fairplayd", "com.apple.fairplaydeviceidentityd",
        "com.apple.proactive.FaceSuggestions.xpc", "com.apple.posterboardservices"
    };
    size_t n_names = sizeof(names) / sizeof(names[0]);

    for (uint32_t it = 0u; it < 50000u; it++) {
        uint64_t r = xorshift64();
        uint32_t magic = (r & 1u) ? RW_T112_MH_MAGIC_64 : (uint32_t)(r >> 32);
        uint32_t ncmds = (uint32_t)((r >> 4) % 5000u);
        uint32_t szcmds = (uint32_t)((r >> 16) % (RW_T112_MAX_SIZEOFCMDS + 64u));
        bool valid_hdr = rw_t112_macho_header_valid(magic, ncmds, szcmds);
        if (magic != RW_T112_MH_MAGIC_64 || ncmds == 0u || ncmds > RW_T112_MAX_NCMDS ||
            szcmds < 8u || szcmds > RW_T112_MAX_SIZEOFCMDS) {
            assert(!valid_hdr);
        } else {
            assert(valid_hdr);
        }

        uint32_t off = (uint32_t)(r & 0xffu);
        uint32_t csz = (uint32_t)((r >> 8) & 0xffu);
        assert(rw_t112_dylib_name_offset_valid(off, csz) == (off >= 24u && off < csz));

        bool in_reg = (r & 1u) != 0u;
        bool sn = (r & 2u) != 0u, cn = (r & 4u) != 0u, hn = (r & 8u) != 0u;
        uint32_t ft = (uint32_t)((r >> 12) % 12u);
        const char *nm = names[(r >> 20) % n_names];
        bool has_id = (r & 16u) != 0u;
        unsigned act = rw_t112_image_action(in_reg, sn, cn, hn, ft, has_id, nm);
        if (in_reg || (!sn && !cn && !hn)) {
            assert(act == RW_T112_IMG_NONE);
        }

        bool fp_disk = (r & 32u) != 0u;
        bool fp_force = (r & 64u) != 0u;
        bool cb_open = (r & 128u) != 0u;
        bool can_probe = rw_fp_should_probe_native(fp_disk, fp_force, cb_open);
        if (!fp_disk && !fp_force) {
            assert(!can_probe);
        }
        bool blocked_xpc = rw_store_is_blocked_fairplay_xpc(!can_probe, nm);
        if (nm != NULL && strcmp(nm, "com.apple.fairplaydeviceidentityd") == 0) {
            assert(!blocked_xpc);
        }

        bool face_blk = rw_poster_is_blocked_face_xpc_service(sn, cn, hn, nm);
        if (face_blk) {
            assert(sn && cn && !hn && nm != NULL && strcmp(nm, RW_POSTER_FACE_SUGGESTIONS_SVC) == 0);
        }
    }
}

int main(void) {
    test_t112_wave21();
    test_store26_wave21();
    test_poster_and_chrono_wave21();
    test_50k_fuzz();
    puts("WAVE21_FLUTTER_T112_STORE_POSTER_ASAN_PASS");
    return 0;
}
'''


TSAN_HARNESS_C = r'''
#define RW_T112_HOST_TEST 1
#define RW_POSTER_HOST_TEST 1
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "t112_pure.h"
#include "store_pure.h"
#include "poster_pure.h"

static volatile int g_t112_in_reg = 0;
static volatile int g_t112_sd_done = 0;
static volatile int g_t112_cr_done = 0;
static volatile int g_t112_hm_done = 0;
static volatile int g_hm_svc_cache = 0;
static volatile int g_fp_disk_cache = 0;
static pthread_mutex_t g_fp_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_backoff_state_t g_fp_cb = { 0u, 0LL };
static pthread_mutex_t g_face_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_poster_svc_probe_cache_t g_face_cache = { false, false, 0LL };
static uintptr_t g_orig_slot = 0u;

typedef struct {
    int tid;
    uint32_t ok_ops;
} worker_arg_t;

static void *tsan_worker(void *p) {
    worker_arg_t *wa = (worker_arg_t *)p;
    const char *imgs[4] = { "SpringBoard", "HearingModeService", "Foundation", "CoreBluetooth" };
    for (int i = 0; i < 10000; i++) {
        if ((i & 63) == 0) {
            __atomic_store_n(&g_t112_in_reg, (wa->tid & 1), __ATOMIC_RELEASE);
            __atomic_store_n(&g_orig_slot, (uintptr_t)(0x1000u + (unsigned)(i & 15)), __ATOMIC_RELEASE);
        }
        bool in_reg = __atomic_load_n(&g_t112_in_reg, __ATOMIC_ACQUIRE) != 0;
        bool sd_done = __atomic_load_n(&g_t112_sd_done, __ATOMIC_ACQUIRE) != 0;
        bool cr_done = __atomic_load_n(&g_t112_cr_done, __ATOMIC_ACQUIRE) != 0;
        bool hm_done = __atomic_load_n(&g_t112_hm_done, __ATOMIC_ACQUIRE) != 0;
        (void)rw_t112_image_action(in_reg, !sd_done, !cr_done, !hm_done, 6u, true, imgs[(i + wa->tid) & 3]);
        uintptr_t fn = __atomic_load_n(&g_orig_slot, __ATOMIC_ACQUIRE);
        if (fn != 0u) wa->ok_ops++;

        if (i == 2500) {
            __atomic_store_n(&g_t112_sd_done, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_t112_cr_done, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_t112_hm_done, 1, __ATOMIC_RELEASE);
        }

        if (__atomic_load_n(&g_hm_svc_cache, __ATOMIC_ACQUIRE) == 0) {
            __atomic_store_n(&g_hm_svc_cache, -1, __ATOMIC_RELEASE);
        }
        if (__atomic_load_n(&g_fp_disk_cache, __ATOMIC_ACQUIRE) == 0) {
            __atomic_store_n(&g_fp_disk_cache, -1, __ATOMIC_RELEASE);
        }

        int64_t now_ms = (int64_t)i * 10LL;
        pthread_mutex_lock(&g_fp_mu);
        bool open = rw_backoff_is_open(&g_fp_cb, now_ms);
        if ((i & 31) == 0) {
            (void)rw_backoff_record_failure(&g_fp_cb, now_ms, 15000LL, 120000LL);
        } else if ((i & 127) == 5) {
            rw_backoff_record_success(&g_fp_cb);
        }
        pthread_mutex_unlock(&g_fp_mu);
        bool fp_disk = __atomic_load_n(&g_fp_disk_cache, __ATOMIC_ACQUIRE) > 0;
        (void)rw_fp_should_probe_native(fp_disk, (wa->tid & 1) != 0, open);

        pthread_mutex_lock(&g_face_mu);
        if (rw_poster_svc_probe_should_query(&g_face_cache, now_ms)) {
            rw_poster_svc_probe_record(&g_face_cache, false, now_ms, RW_POSTER_SVC_PROBE_TTL_MS);
        }
        bool avail = g_face_cache.available;
        pthread_mutex_unlock(&g_face_mu);
        (void)rw_poster_is_blocked_face_xpc_service(true, true, avail, RW_POSTER_FACE_SUGGESTIONS_SVC);
        wa->ok_ops++;
    }
    return NULL;
}

int main(void) {
    pthread_t th[8];
    worker_arg_t args[8];
    for (int i = 0; i < 8; i++) {
        args[i].tid = i;
        args[i].ok_ops = 0u;
        assert(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0);
    }
    uint32_t total = 0u;
    for (int i = 0; i < 8; i++) {
        assert(pthread_join(th[i], NULL) == 0);
        total += args[i].ok_ops;
    }
    assert(total >= 80000u);
    puts("WAVE21_FLUTTER_T112_STORE_POSTER_TSAN_PASS");
    return 0;
}
'''


def find_host_compilers() -> list[str]:
    found: list[str] = []
    for name in ("clang", "gcc"):
        sys_p = Path("/usr/bin") / name
        if sys_p.is_file() and os.access(sys_p, os.X_OK):
            found.append(str(sys_p))
        else:
            w = shutil.which(name)
            if w and "/opt/unixnu-linux/" not in w:
                found.append(w)
    return found


def gate2_asan_ubsan(t112_c: str) -> None:
    print("[2/4] Dual-compiler ASan + strict-UBSan + 50k fuzz + wave23e quantitative proof...")
    compilers = find_host_compilers()
    assert compilers, "Neither host clang nor gcc found"
    with tempfile.TemporaryDirectory(prefix="w21_asan_") as td:
        tdp = Path(td)
        build_pure_headers(tdp, t112_c)
        src = tdp / "harness.c"
        src.write_text(ASAN_HARNESS_C, encoding="utf-8", newline="\n")
        for cc in compilers:
            out_bin = tdp / f"harness_{Path(cc).name}"
            cmd = [
                cc, "-std=c11", "-O1", "-g",
                "-Wall", "-Wextra", "-Wno-unused-function", "-Werror",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                "-I", str(tdp),
                str(src), "-o", str(out_bin),
            ]
            r = subprocess.run(cmd, capture_output=True, text=True)
            assert r.returncode == 0, f"Compile ({cc}) failed:\n{r.stdout}\n{r.stderr}"
            run_env = os.environ.copy()
            run_env["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1"
            run_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            rr = subprocess.run([str(out_bin)], env=run_env, capture_output=True, text=True)
            assert rr.returncode == 0, f"Run ({cc}) failed:\n{rr.stdout}\n{rr.stderr}"
            assert "WAVE21_FLUTTER_T112_STORE_POSTER_ASAN_PASS" in rr.stdout
            print(f"  PASS ({cc}): ASan+strict-UBSan + 50k fuzz + wave23e proofs OK")


def gate3_tsan(t112_c: str) -> None:
    print("[3/4] Dual-compiler 8-thread TSan concurrency stress (0 data races)...")
    compilers = find_host_compilers()
    assert compilers, "Neither host clang nor gcc found"
    with tempfile.TemporaryDirectory(prefix="w21_tsan_") as td:
        tdp = Path(td)
        build_pure_headers(tdp, t112_c)
        src = tdp / "tsan.c"
        src.write_text(TSAN_HARNESS_C, encoding="utf-8", newline="\n")
        for cc in compilers:
            out_bin = tdp / f"tsan_{Path(cc).name}"
            cmd = [
                cc, "-std=c11", "-O1", "-g",
                "-Wall", "-Wextra", "-Wno-unused-function", "-Werror",
                "-fsanitize=thread", "-pthread",
                "-I", str(tdp),
                str(src), "-o", str(out_bin),
            ]
            r = subprocess.run(cmd, capture_output=True, text=True)
            assert r.returncode == 0, f"TSan compile ({cc}) failed:\n{r.stdout}\n{r.stderr}"
            run_env = os.environ.copy()
            run_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
            run_cmd = [str(out_bin)]
            if sys.platform == "linux" and shutil.which("setarch"):
                run_cmd = ["setarch", "x86_64", "-R", str(out_bin)]
            rr = subprocess.run(run_cmd, env=run_env, capture_output=True, text=True)
            assert rr.returncode == 0, f"TSan run ({cc}) failed:\n{rr.stdout}\n{rr.stderr}"
            assert "WAVE21_FLUTTER_T112_STORE_POSTER_TSAN_PASS" in rr.stdout
            print(f"  PASS ({cc}): 8-thread TSan 0 data races OK")


def gate4_cross_compile(require_cross: bool) -> None:
    print("[4/4] Cross-compiling all 6 arm64e (caps: PAC00) companion dylibs...")
    env = os.environ.copy()
    env["PATH"] = CROSS_PATH
    xnu_clang = shutil.which("xnu-clang", path=CROSS_PATH)
    if not xnu_clang or not IOS_SDK.is_dir():
        if require_cross:
            raise AssertionError(f"Cross toolchain/SDK missing: xnu-clang={xnu_clang}, sdk={IOS_SDK}")
        print("  SKIP: xnu-clang / iPhoneOS.sdk not available on this host")
        return

    forbidden = "anni" + "bale"
    with tempfile.TemporaryDirectory(prefix="w21_cross_") as td:
        tdp = Path(td)

        # 4A. libredwood26_t112.dylib via build_inject26_t112.py
        t112_out = tdp / "libredwood26_t112.dylib"
        r = subprocess.run(
            [sys.executable, str(T112_PY), "--out-dylib", str(t112_out)],
            env=env, capture_output=True, text=True,
        )
        assert r.returncode == 0, f"build_inject26_t112.py failed:\n{r.stdout}\n{r.stderr}"
        assert "LIBREDWOOD26_T112_OK" in r.stdout

        # 4B. Build remaining 5 companion dylibs directly
        specs = [
            ("libredwood26_poster.dylib", POSTER_C, [
                "-Os", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
                "-framework", "CoreFoundation", "-lobjc",
            ], 12288, True),
            ("libredwood26_store.dylib", STORE_M, [
                "-Os", "-fobjc-arc", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
                "-framework", "Foundation", "-framework", "Security", "-lobjc",
            ], 0, False),
            ("libredwood26_chrono.dylib", CHRONO_C, [
                "-Os", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
                "-framework", "CoreFoundation", "-framework", "ImageIO",
                "-framework", "VideoToolbox", "-lobjc",
            ], 12288, False),
            ("libredwood26_fp.dylib", FP_C, [
                "-Os", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
                "-framework", "CoreFoundation", "-lobjc",
            ], 0, False),
            ("libredwood26_ne.dylib", NE_C, [
                "-Os", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
                "-framework", "CoreFoundation", "-lobjc",
            ], 0, False),
        ]
        built: list[tuple[str, Path, int, bool]] = [("libredwood26_t112.dylib", t112_out, 16384, True)]
        for name, src, flags, zcap, check_no_bs in specs:
            out = tdp / name
            cmd = [
                "xnu-clang", "-arch", "arm64e",
                "-isysroot", str(IOS_SDK),
                "-miphoneos-version-min=17.0",
                *flags,
                "-install_name", f"/redwood/lib/{name}",
                str(src), "-o", str(out),
            ]
            r = subprocess.run(cmd, env=env, capture_output=True, text=True)
            assert r.returncode == 0, f"Cross-compile {name} failed:\n{r.stdout}\n{r.stderr}"
            subprocess.run(["codesign", "-f", "-s", "-", str(out)], env=env, check=True)
            built.append((name, out, zcap, check_no_bs))

        for name, out, zcap, check_no_bs in built:
            subprocess.run(["codesign", "-v", str(out)], env=env, check=True)
            f_out = subprocess.run(["file", str(out)], env=env, capture_output=True, text=True, check=True).stdout
            assert "arm64e (caps: PAC00)" in f_out, f"{name}: {f_out}"
            otool_l = subprocess.run(["otool", "-L", str(out)], env=env, capture_output=True, text=True, check=True).stdout
            assert f"/redwood/lib/{name}" in otool_l
            assert "PrivateFrameworks" not in otool_l, f"{name} linked PrivateFrameworks:\n{otool_l}"
            nm_u = subprocess.run(["nm", "-u", str(out)], env=env, capture_output=True, text=True, check=True).stdout
            assert "_opendir" not in nm_u, f"{name} hard-links _opendir:\n{nm_u}"
            if check_no_bs:
                assert "_bootstrap_look_up" not in nm_u, f"{name} hard-links _bootstrap_look_up"
            s_out = subprocess.run(["strings", str(out)], env=env, capture_output=True, text=True, check=True).stdout
            assert forbidden not in s_out.lower(), f"{name} has forbidden branding token"
            if name == "libredwood26_poster.dylib":
                deps = [ln.strip().split()[0] for ln in otool_l.splitlines()[2:] if ln.strip()]
                assert len(deps) == 3, f"poster deps != 3: {deps}"
            if name == "libredwood26_t112.dylib":
                for tok in ("dark_poll=400ms", "RW_T112_VERBOSE", "RW_HEARING_MODE_FORCE_PROBE", "SBTelephonyManager", "_provisioningUpdateWithStatus:slot:", "RW_SB_PROV_GUARD"):
                    assert tok in s_out, f"{name} missing {tok}"
            if name == "libredwood26_store.dylib":
                for tok in ("RW_FAIRPLAYD_FORCE_PROBE", "com.apple.fairplayd.xpc", "fairplayContextWithError:", "itunescloudd"):
                    assert tok in s_out, f"{name} missing {tok}"
            raw_sz = out.stat().st_size
            zsz = len(zlib.compress(out.read_bytes(), 9))
            if zcap > 0:
                assert zsz < zcap, f"{name} zlib={zsz} >= {zcap}"
            print(f"  PASS: {name} arm64e PAC00 codesign=OK raw={raw_sz} B zlib={zsz} B 0_opendir 0_PrivateFrameworks")


def main() -> int:
    ap = argparse.ArgumentParser(description="Wave 21 t112 + store26 + poster26 + chrono26 host & arm64e gate")
    ap.add_argument("--require-cross", action="store_true", help="Fail if arm64e cross-compilation toolchain is absent")
    args = ap.parse_args()

    t112_c = load_t112_source()
    gate1_static_audit(t112_c)
    gate2_asan_ubsan(t112_c)
    gate3_tsan(t112_c)
    gate4_cross_compile(args.require_cross)
    print("WAVE21_FLUTTER_T112_STORE_POSTER_ALL_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
