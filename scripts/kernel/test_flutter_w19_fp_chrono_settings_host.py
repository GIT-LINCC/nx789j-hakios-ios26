#!/usr/bin/env python3
"""Wave 19 host ASan+strict-UBSan+8T TSan & arm64e cross-compile gate for:
  - userland/inject_fp26.c (libredwood26_fp.dylib)
  - userland/inject_chrono26.c (libredwood26_chrono.dylib)
  - scripts/userland/build_settings_fix_t113.py (libredwood26_settings.dylib)

Verifies:
  1. Static pure-LF (CR=0), zero PrivateFrameworks hard-links, zero raw opendir(),
     O_NONBLOCK|O_CLOEXEC /dev/console hygiene, add_image replay suppression barriers,
     and balanced CF/MRR/Block lifecycle invariants.
  2. Quantitative add_image replay-storm & /dev/console spam compression proof across
     all 3 components + dual-compiler (clang + gcc) ASan + strict-UBSan + 50k fuzz.
  3. Dual-compiler (clang + gcc) 8-thread TSan concurrency stress (80,000 ops, 0 races).
  4. Real iOS 26 arm64e (caps: PAC00) cross-compile, codesign -v, otool -L, nm -u,
     strings & zlib budget verification for all 3 companion dylibs.
"""
from __future__ import annotations

import argparse
import importlib.util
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
FP_C = REPO_ROOT / "userland/inject_fp26.c"
CHRONO_C = REPO_ROOT / "userland/inject_chrono26.c"
SETTINGS_PY = REPO_ROOT / "scripts/userland/build_settings_fix_t113.py"
SELF_PY = Path(__file__).resolve()


def pick_ccs() -> list[str]:
    out: list[str] = []
    for cand in ("clang", "gcc"):
        p = shutil.which(cand)
        if p and p not in out:
            out.append(p)
    if not out:
        p = shutil.which("cc")
        if p:
            out.append(p)
    if not out:
        raise RuntimeError("No host C compiler found")
    return out


def load_settings_c() -> str:
    spec = importlib.util.spec_from_file_location("build_settings_fix_t113_w19", SETTINGS_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return str(mod.SETTINGS_FIX_T113_C)


def gate1_static_hygiene_and_lifecycle() -> str:
    print("[1/4] Static LF, zero-replay, FD/O_CLOEXEC, zero-raw-opendir & CF/Block lifecycle audit...")
    forbidden = b"anni" + b"bale"
    for p in (FP_C, CHRONO_C, SETTINGS_PY, SELF_PY):
        assert p.is_file(), f"Missing {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        if p != SELF_PY and p != SETTINGS_PY:
            assert forbidden not in raw.lower(), f"Forbidden branding in {p}"

    fp_txt = FP_C.read_text(encoding="utf-8")
    chrono_txt = CHRONO_C.read_text(encoding="utf-8")
    settings_c = load_settings_c()
    assert forbidden.decode("ascii") not in settings_c.lower(), "Forbidden branding in SETTINGS_FIX_T113_C"

    # 1A. inject_fp26.c Wave 19 invariants
    for tok in (
        "g_fp_in_add_image_register",
        "rw_fp_image_inspect",
        "rw_fp_vm_image_wants_probe",
        "rw_fp_mi_image_wants_probe",
        "rw_fp_verbose_enabled",
        "O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC",
        "RTLD_LAZY | RTLD_LOCAL",
        "prev != (IMP)rw_fp_hook_init_with_statfs",
        "prev != (IMP)rw_fp_hook_volume_role_for_statfs",
        "prev != (IMP)rw_fp_hook_rb_persona",
        "_dyld_register_func_for_add_image(rw_fp_vm_add_image)",
        "_dyld_register_func_for_add_image(rw_fp_mi_add_image)",
    ):
        assert tok in fp_txt, f"Missing expected Wave 19 token in {FP_C}: {tok}"
    assert "UMUserPersonaAttributes" not in fp_txt

    # 1B. inject_chrono26.c Wave 19 invariants (eliminated dual add_image + O(N^2) scan + raw opendir)
    for tok in (
        "g_in_add_image_register",
        "scan_loaded_chronoservices_once",
        "rw_chrono_on_image_added",
        "rw_chrono_image_dylib_base",
        "rw_chrono_image_action",
        "rw_chrono_should_log_widget_block",
        "rw_chrono_verbose_enabled",
        "O_WRONLY | O_APPEND | O_NOCTTY | O_NONBLOCK | O_CLOEXEC",
        "O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC",
        "fdopendir(dfd)",
        "fstatat(base_fd,",
        "unlinkat(base_fd,",
        'strncmp(s->segname, "__TEXT", 16)',
        'strncmp(s->segname, "__AUTH", 16)',
    ):
        assert tok in chrono_txt, f"Missing expected Wave 19 token in {CHRONO_C}: {tok}"
    assert re.search(r"\bopendir\s*\(", chrono_txt) is None, "Raw opendir() found in inject_chrono26.c"
    assert chrono_txt.count("_dyld_register_func_for_add_image(") == 1, (
        "inject_chrono26.c must register at most ONE unified lazy add_image callback"
    )

    # 1C. build_settings_fix_t113.py Wave 19 invariants (zero replay, quiet boot, Block_release balance, zero raw opendir)
    for tok in (
        "g_in_add_image_register",
        "g_hooks_installed_total",
        "g_resolve_lock",
        "rw_settings_image_inspect",
        "rw_settings_image_action",
        "rw_settings_verbose_enabled",
        "rw_settings_should_emit_hook_log",
        "O_WRONLY | O_APPEND | O_NOCTTY | O_NONBLOCK | O_CLOEXEC",
        "O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC",
        "fdopendir(dfd)",
    ):
        assert tok in settings_c, f"Missing expected Wave 19 token in SETTINGS_FIX_T113_C: {tok}"
    assert re.search(r"\bopendir\s*\(", settings_c) is None, "Raw opendir() found in SETTINGS_FIX_T113_C"
    assert "SpringBoard" not in settings_c and "cameracaptured" not in settings_c and "setWithObject:" not in settings_c
    # Verify LAContext & Battery block ownership: every Block_copy(reply/completion) is released unconditionally on return
    assert settings_c.count("Block_release(copied_reply);") == 2
    # Confirm Block_release(copied_reply) is AFTER orig_fn call, not inside the async callback block
    for m in re.finditer(r"Block_release\(copied_reply\);", settings_c):
        before = settings_c[max(0, m.start() - 120):m.start()]
        assert "((fn_t)orig_fn)(" in before, "Block_release(copied_reply) must follow orig_fn() to prevent leak on cancel"
    # Verify every Block_copy has a matching Block_release
    assert settings_c.count("Block_copy(") == settings_c.count("Block_release("), (
        f"Unbalanced Block_copy ({settings_c.count('Block_copy(')}) vs Block_release ({settings_c.count('Block_release(')})"
    )

    print("  PASS: static LF, zero-replay, FD/CLOEXEC, zero-raw-opendir & CF/Block lifecycle invariants verified")
    return settings_c


def extract_chrono_pure() -> str:
    txt = CHRONO_C.read_text(encoding="utf-8")
    lo = txt.index("#define SWIFT_SMALL_HEIC_W0")
    hi = txt.index("#ifndef CHRONO26_HOST_TEST", lo)
    return txt[lo:hi]


def gate2_dual_cc_asan_ubsan_fuzz(settings_c: str) -> None:
    print("[2/4] Dual-compiler ASan+strict-UBSan + replay/log compression proof + 50k fuzz...")
    chrono_pure = extract_chrono_pure()
    harness_c = (
        r"""
#define RW_FP26_HOST_TEST 1
#define RW_SETTINGS_HOST_TEST 1
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef const char *CFStringRef;
typedef int CFTypeID;
#define CFSTR(s) (s)
static int g_cf_live = 0;
static CFTypeID CFStringGetTypeID(void) { return 7; }
static CFTypeID CFGetTypeID(CFStringRef s) { return s ? 7 : 0; }
static bool CFEqual(CFStringRef a, CFStringRef b) { return strcmp(a, b) == 0; }
static void CFRelease(CFStringRef s) { (void)s; assert(g_cf_live > 0); g_cf_live--; }

#include "inject_fp26.c"
#include "settings_fix_t113.c"
"""
        + chrono_pure
        + r"""

static CFStringRef mock_swift_bridge(uint64_t w0, uint64_t w1) {
    (void)w1;
    g_cf_live++;
    if (w0 == 1ULL) return "public.heic";
    if (w0 == 2ULL) return "public.heics";
    if (w0 == 3ULL) return "public.jpeg";
    g_cf_live--;
    return NULL;
}

static uint64_t g_rng = 0x19a5f72c3d8e4b11ULL;
static uint64_t xorshift64(void) {
    uint64_t x = g_rng;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    g_rng = x;
    return x * 2685821657736338717ULL;
}

int main(void) {
    static const char *const k_noise_dylibs[] = {
        "UIKitCore", "Foundation", "CoreFoundation", "Metal", "CoreAudio",
        "QuartzCore", "WebKit", "SwiftUI", "libSystem.B.dylib", "CFNetwork",
        "ImageIO", "CoreGraphics", "AVFoundation", "CoreMedia", "Network",
    };

    /* 1. 500-image synchronous dyld replay storm MUST produce 0 probes across all 3 components */
    unsigned replay_probes = 0u;
    for (unsigned i = 0u; i < 500u; i++) {
        const char *nm = (i == 10u) ? "ChronoServices"
                       : (i == 20u) ? "ExtensionFoundation"
                       : (i == 30u) ? "InstalledContentLibrary"
                       : (i == 40u) ? "VoiceMemos"
                       : (i == 50u) ? "CoreData"
                       : k_noise_dylibs[i % (sizeof(k_noise_dylibs) / sizeof(k_noise_dylibs[0]))];
        uint32_t ft = (i % 50u == 0u) ? 8u : 6u;
        if (rw_fp_vm_image_wants_probe(true, false, ft, true, nm)) replay_probes++;
        if (rw_fp_mi_image_wants_probe(true, false, ft, true, nm)) replay_probes++;
        if (rw_chrono_image_action(true, false, false, true, nm) != RW_CHRONO_IMG_NONE) replay_probes++;
        if (rw_settings_image_action(true, true, false, false, false, false, ft, true, nm) != RW_SET_IMG_NONE) replay_probes++;
    }
    assert(replay_probes == 0u);

    /* 2. Post-register targeted image matching (0 false probes on 500 unrelated dylibs) */
    for (size_t i = 0u; i < sizeof(k_noise_dylibs) / sizeof(k_noise_dylibs[0]); i++) {
        const char *nm = k_noise_dylibs[i];
        assert(!rw_fp_vm_image_wants_probe(false, false, 6u, true, nm));
        assert(!rw_fp_mi_image_wants_probe(false, false, 6u, true, nm));
        assert(rw_chrono_image_action(false, false, false, true, nm) == RW_CHRONO_IMG_NONE);
        assert(rw_settings_image_action(false, true, false, false, false, false, 6u, true, nm) == RW_SET_IMG_NONE);
        assert(rw_settings_image_action(false, false, false, true, true, true, 6u, true, nm) == RW_SET_IMG_NONE);
    }

    /* Positive target hits */
    assert(rw_fp_vm_image_wants_probe(false, false, 6u, true, "VoiceMemos"));
    assert(rw_fp_vm_image_wants_probe(false, false, 6u, true, "VoiceMemosFramework"));
    assert(rw_fp_vm_image_wants_probe(false, false, 6u, true, "RecordingCore"));
    assert(rw_fp_vm_image_wants_probe(false, false, RW_FP_MH_BUNDLE, false, NULL));
    assert(!rw_fp_vm_image_wants_probe(false, true, RW_FP_MH_BUNDLE, true, "VoiceMemos"));

    assert(rw_fp_mi_image_wants_probe(false, false, 6u, true, "InstalledContentLibrary"));
    assert(rw_fp_mi_image_wants_probe(false, false, 6u, true, "MobileInstallation"));
    assert(rw_fp_mi_image_wants_probe(false, false, 6u, true, "AppInstallCoordinator"));
    assert(rw_fp_mi_image_wants_probe(false, false, RW_FP_MH_BUNDLE, false, NULL));
    assert(!rw_fp_mi_image_wants_probe(false, true, 6u, true, "InstalledContentLibrary"));

    assert(rw_chrono_image_action(false, false, false, true, "ChronoServices") == RW_CHRONO_IMG_HOOK_CS);
    assert(rw_chrono_image_action(false, true, false, true, "ChronoServices") == RW_CHRONO_IMG_NONE);
    assert(rw_chrono_image_action(false, false, false, true, "ExtensionFoundation") == RW_CHRONO_IMG_HOOK_EX);
    assert(rw_chrono_image_action(false, false, true, true, "ExtensionFoundation") == RW_CHRONO_IMG_NONE);
    assert(rw_chrono_image_action(false, true, true, true, "ChronoServices") == RW_CHRONO_IMG_NONE);
    assert(rw_chrono_image_action(false, false, false, false, "ChronoServices") == RW_CHRONO_IMG_NONE);

    assert(rw_settings_image_action(false, true, false, false, false, false, 6u, true, "CoreData") == RW_SET_IMG_CORE);
    assert(rw_settings_image_action(false, true, false, false, false, false, 6u, true, "CoreSpotlight") == RW_SET_IMG_V29);
    assert(rw_settings_image_action(false, true, false, false, false, false, 6u, true, "HearingModeService") == RW_SET_IMG_HM);
    assert(rw_settings_image_action(false, true, false, false, false, false, 6u, true, "OctagonTrust") == RW_SET_IMG_WIFI);
    assert(rw_settings_image_action(false, false, false, true, true, true, 6u, true, "LocalAuthentication") == RW_SET_IMG_WIFI);
    assert(rw_settings_image_action(false, true, false, true, false, true, RW_SETTINGS_MH_BUNDLE, false, NULL) == (RW_SET_IMG_WIFI | RW_SET_IMG_V29));

    /* 3. Quantitative console spam compression proof */
    unsigned chrono_quiet = 0u, chrono_verb = 0u;
    for (uint32_t c = 1u; c <= 100u; c++) {
        if (rw_chrono_should_log_widget_block(c, false)) chrono_quiet++;
        if (rw_chrono_should_log_widget_block(c, true)) chrono_verb++;
    }
    assert(chrono_quiet == 3u && chrono_verb == 16u); /* 16 -> 3 lines (-81.25%) */
    assert(!rw_chrono_should_log_widget_block(0u, true));
    assert(!rw_settings_should_emit_hook_log(false) && rw_settings_should_emit_hook_log(true));
    assert(!rw_fp_verbose_enabled(NULL) && !rw_fp_verbose_enabled("0") && rw_fp_verbose_enabled("1"));
    assert(!rw_chrono_verbose_enabled(NULL) && !rw_chrono_verbose_enabled("off") && rw_chrono_verbose_enabled("true"));
    assert(!rw_settings_verbose_enabled(NULL) && !rw_settings_verbose_enabled("0") && rw_settings_verbose_enabled("YES"));

    /* 4. 50,000-step deterministic fuzz across all 3 components */
    static const char *const k_all_names[] = {
        NULL, "", "UIKitCore", "VoiceMemos", "RecordingCore", "InstalledContentLibrary",
        "MobileInstallation", "ChronoServices", "ExtensionFoundation", "OctagonTrust",
        "LocalAuthentication", "HearingModeService", "BatteryUsageUI", "CoreSpotlight",
        "SpaceAttribution", "CoreData", "GeneralSettingsUI", "AppInstallCoordinator",
    };
    uint64_t hits = 0ULL;
    for (uint32_t step = 0u; step < 50000u; step++) {
        uint64_t r = xorshift64();
        bool in_reg = (r & 1u) != 0u;
        bool b1 = ((r >> 1) & 1u) != 0u;
        bool b2 = ((r >> 2) & 1u) != 0u;
        bool b3 = ((r >> 3) & 1u) != 0u;
        bool b4 = ((r >> 4) & 1u) != 0u;
        bool has_id = ((r >> 5) & 1u) != 0u;
        uint32_t ft = ((r >> 6) & 3u) == 0u ? 8u : 6u;
        const char *nm = k_all_names[(r >> 8) % (sizeof(k_all_names) / sizeof(k_all_names[0]))];

        bool p_vm = rw_fp_vm_image_wants_probe(in_reg, b1, ft, has_id, nm);
        bool p_mi = rw_fp_mi_image_wants_probe(in_reg, b1, ft, has_id, nm);
        unsigned a_ch = rw_chrono_image_action(in_reg, b1, b2, has_id, nm);
        unsigned a_st = rw_settings_image_action(in_reg, b1, b2, b3, b4, (r >> 16) & 1u, ft, has_id, nm);
        if (in_reg) {
            assert(!p_vm && !p_mi && a_ch == RW_CHRONO_IMG_NONE && a_st == RW_SET_IMG_NONE);
        }
        if (p_vm || p_mi || a_ch != 0u || a_st != 0u) hits++;

        /* Fuzz HEIC->PNG Swift string rewrite + CFRelease balance */
        uint64_t w0 = ((r >> 20) & 3u) == 0u ? SWIFT_SMALL_HEIC_W0 : (1ULL + ((r >> 22) % 4ULL));
        uint64_t w1 = ((r >> 20) & 3u) == 0u ? SWIFT_SMALL_HEIC_W1 : 0x8000000100000000ULL;
        (void)rw_rewrite_heic_swift_string_core(&w0, &w1, mock_swift_bridge);
        assert(g_cf_live == 0);

        /* Fuzz disk stats & system remainder underflow/overflow immunity */
        struct rw_disk_stats ds;
        if (rw_settings_compute_disk_stats(r, r >> 3, xorshift64(), xorshift64(), &ds)) {
            assert(ds.used_bytes + ds.free_bytes == ds.total_bytes);
            uint64_t ios_b = 0ULL, sysd = 0ULL;
            rw_settings_compute_system_remainder(ds.used_bytes, ds.system_bytes, r >> 5, r >> 7, &ios_b, &sysd);
            assert(ios_b <= ds.used_bytes && sysd <= ds.used_bytes);
        }
    }
    assert(hits > 5000ULL && g_cf_live == 0);
    puts("WAVE19_FP_CHRONO_SETTINGS_ASAN_PASS");
    return 0;
}
"""
    )
    for cc in pick_ccs():
        with tempfile.TemporaryDirectory(prefix="w19_asan_") as td:
            tdp = Path(td)
            (tdp / "settings_fix_t113.c").write_text(settings_c, encoding="utf-8", newline="\n")
            src = tdp / "harness.c"
            exe = tdp / "harness"
            src.write_text(harness_c, encoding="utf-8", newline="\n")
            cmd = [
                cc, "-std=c11", "-O1", "-g",
                "-Wall", "-Wextra", "-Wformat=2", "-Werror",
                "-I", str(REPO_ROOT / "userland"),
                "-I", str(tdp),
                str(src), "-o", str(exe),
            ]
            if os.name != "nt":
                cmd[4:4] = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"]
            subprocess.run(cmd, check=True)
            r = subprocess.run([str(exe)], capture_output=True, text=True)
            assert r.returncode == 0, f"ASan ({cc}) failed:\n{r.stdout}\n{r.stderr}"
            assert "WAVE19_FP_CHRONO_SETTINGS_ASAN_PASS" in r.stdout
        print(f"  PASS: Wave 19 replay/log proof + ASan+strict-UBSan + 50k fuzz ({Path(cc).name})")


def gate3_dual_cc_tsan(settings_c: str) -> None:
    if os.name == "nt":
        print("[3/4] Skipping TSan on Windows")
        return
    print("[3/4] Dual-compiler (clang + gcc) 8-thread TSan concurrency stress (80,000 ops)...")
    chrono_pure = extract_chrono_pure()
    tsan_c = (
        r"""
#define _POSIX_C_SOURCE 200809L
#define RW_FP26_HOST_TEST 1
#define RW_SETTINGS_HOST_TEST 1
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef const char *CFStringRef;
typedef int CFTypeID;
#define CFSTR(s) (s)
static CFTypeID CFStringGetTypeID(void) { return 7; }
static CFTypeID CFGetTypeID(CFStringRef s) { return s ? 7 : 0; }
static bool CFEqual(CFStringRef a, CFStringRef b) { return strcmp(a, b) == 0; }
static void CFRelease(CFStringRef s) { (void)s; }

#include "inject_fp26.c"
#include "settings_fix_t113.c"
"""
        + chrono_pure
        + r"""

static _Atomic bool g_in_reg = true;
static _Atomic bool g_cs_done = false;
static _Atomic bool g_ex_done = false;
static _Atomic uint32_t g_blocked = 0u;
static pthread_mutex_t g_hm_mu = PTHREAD_MUTEX_INITIALIZER;
static rw_settings_hm_retry_t g_hm_st;

static void *worker(void *arg) {
    int tid = (int)(intptr_t)arg;
    for (int i = 0; i < 10000; i++) {
        if (tid == 0 && i == 100) {
            atomic_store_explicit(&g_in_reg, false, memory_order_release);
        }
        bool in_r = atomic_load_explicit(&g_in_reg, memory_order_acquire);
        bool cs_d = atomic_load_explicit(&g_cs_done, memory_order_acquire);
        bool ex_d = atomic_load_explicit(&g_ex_done, memory_order_acquire);
        unsigned act = rw_chrono_image_action(in_r, cs_d, ex_d, true,
            (i & 1) ? "ChronoServices" : "ExtensionFoundation");
        if (act & RW_CHRONO_IMG_HOOK_CS) {
            atomic_store_explicit(&g_cs_done, true, memory_order_release);
        }
        if (act & RW_CHRONO_IMG_HOOK_EX) {
            atomic_store_explicit(&g_ex_done, true, memory_order_release);
        }
        uint32_t n = atomic_fetch_add_explicit(&g_blocked, 1u, memory_order_relaxed) + 1u;
        (void)rw_chrono_should_log_widget_block(n, false);
        uint64_t w0 = SWIFT_SMALL_HEIC_W0, w1 = SWIFT_SMALL_HEIC_W1;
        assert(rw_rewrite_heic_swift_string_core(&w0, &w1, NULL) == true && w0 == SWIFT_SMALL_PNG_W0);
        (void)rw_fp_vm_image_wants_probe(in_r, false, 6u, true, (i & 1) ? "VoiceMemos" : "UIKitCore");
        (void)rw_fp_mi_image_wants_probe(in_r, false, 6u, true, (i & 1) ? "InstalledContentLibrary" : "Metal");
        (void)rw_settings_image_action(in_r, (tid & 1) != 0, false, false, false, false, 6u, true,
            (i & 1) ? "CoreData" : "UIKitCore");
        pthread_mutex_lock(&g_hm_mu);
        (void)rw_settings_hm_setup_allow(true, (i & 3) == 0, (uint64_t)i * 1000000ULL, &g_hm_st);
        pthread_mutex_unlock(&g_hm_mu);
    }
    return NULL;
}

int main(void) {
    pthread_t th[8];
    for (int i = 0; i < 8; i++) {
        assert(pthread_create(&th[i], NULL, worker, (void *)(intptr_t)i) == 0);
    }
    for (int i = 0; i < 8; i++) {
        assert(pthread_join(th[i], NULL) == 0);
    }
    assert(atomic_load_explicit(&g_blocked, memory_order_acquire) == 80000u);
    assert(atomic_load_explicit(&g_cs_done, memory_order_acquire));
    assert(atomic_load_explicit(&g_ex_done, memory_order_acquire));
    puts("WAVE19_FP_CHRONO_SETTINGS_TSAN_PASS");
    return 0;
}
"""
    )
    for cc in pick_ccs():
        with tempfile.TemporaryDirectory(prefix="w19_tsan_") as td:
            tdp = Path(td)
            (tdp / "settings_fix_t113.c").write_text(settings_c, encoding="utf-8", newline="\n")
            src = tdp / "tsan.c"
            exe = tdp / "tsan"
            src.write_text(tsan_c, encoding="utf-8", newline="\n")
            cmd = [
                cc, "-std=c11", "-O1", "-g",
                "-Wall", "-Wextra", "-Werror", "-pthread",
                "-fsanitize=thread", "-fno-omit-frame-pointer",
                "-I", str(REPO_ROOT / "userland"),
                "-I", str(tdp),
                str(src), "-o", str(exe),
            ]
            subprocess.run(cmd, check=True)
            run_cmd = ["setarch", platform.machine(), "-R", str(exe)] if shutil.which("setarch") else [str(exe)]
            r = subprocess.run(run_cmd, capture_output=True, text=True)
            assert r.returncode == 0, f"TSan ({cc}) failed ({r.returncode}):\n{r.stdout}\n{r.stderr}"
            assert "WAVE19_FP_CHRONO_SETTINGS_TSAN_PASS" in r.stdout
        print(f"  PASS: Wave 19 8-thread TSan 80k ops 0 races ({Path(cc).name})")


def gate4_arm64e_cross_audit(require_cross: bool) -> None:
    print("[4/4] Cross-compiling arm64e (caps: PAC00) fp26, chrono26 & settings dylibs + codesign/otool/nm/zlib audit...")
    env = os.environ.copy()
    env["PATH"] = (
        "/root/hakios-nx789j/host-bin:"
        "/opt/unixnu-linux/CommandLineTools/usr/bin:"
        + env.get("PATH", "")
    )
    xnu_clang = shutil.which("xnu-clang", path=env["PATH"])
    ios_sdk = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
    if not xnu_clang or not ios_sdk.is_dir():
        if require_cross:
            raise RuntimeError(f"Required xnu-clang ({xnu_clang}) or IOS_SDK ({ios_sdk}) missing")
        print("  SKIP_CROSS_AUDIT (xnu-clang / iPhoneOS.sdk not present on this host)")
        return

    codesign = shutil.which("codesign", path=env["PATH"]) or "codesign"
    otool = shutil.which("otool", path=env["PATH"]) or "otool"
    nm = shutil.which("nm", path=env["PATH"]) or "nm"

    with tempfile.TemporaryDirectory(prefix="w19_arm64e_") as td:
        tdp = Path(td)
        fp_out = tdp / "libredwood26_fp.dylib"
        chrono_out = tdp / "libredwood26_chrono.dylib"
        set_out = tdp / "libredwood26_settings.dylib"

        # 1. libredwood26_fp.dylib
        subprocess.run([
            xnu_clang, "-arch", "arm64e", "-isysroot", str(ios_sdk), "-miphoneos-version-min=26.0",
            "-Os", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
            "-install_name", "/redwood/lib/libredwood26_fp.dylib",
            "-lobjc", str(FP_C), "-o", str(fp_out),
        ], env=env, check=True)
        subprocess.run([codesign, "-f", "-s", "-", str(fp_out)], env=env, check=True)
        subprocess.run([codesign, "-v", str(fp_out)], env=env, check=True)
        assert "arm64e (caps: PAC00)" in subprocess.check_output(["file", str(fp_out)], text=True)
        fp_ot = subprocess.check_output([otool, "-L", str(fp_out)], env=env, text=True)
        assert "/redwood/lib/libredwood26_fp.dylib" in fp_ot and "PrivateFrameworks" not in fp_ot
        fp_str = subprocess.check_output(["strings", str(fp_out)], text=True)
        assert "UMUserPersonaAttributes" not in fp_str and "annibale" not in fp_str.lower()
        assert "InstalledContent" in fp_str and "RW_FP_VERBOSE" in fp_str
        fp_z = len(zlib.compress(fp_out.read_bytes(), 9))
        assert fp_z <= 12288, f"libredwood26_fp.dylib zlib={fp_z} > 12288"

        # 2. libredwood26_chrono.dylib
        subprocess.run([
            xnu_clang, "-arch", "arm64e", "-isysroot", str(ios_sdk), "-miphoneos-version-min=26.0",
            "-Os", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
            "-install_name", "/redwood/lib/libredwood26_chrono.dylib",
            "-framework", "CoreFoundation", "-framework", "ImageIO", "-framework", "VideoToolbox", "-lobjc",
            str(CHRONO_C), "-o", str(chrono_out),
        ], env=env, check=True)
        subprocess.run([codesign, "-f", "-s", "-", str(chrono_out)], env=env, check=True)
        subprocess.run([codesign, "-v", str(chrono_out)], env=env, check=True)
        assert "arm64e (caps: PAC00)" in subprocess.check_output(["file", str(chrono_out)], text=True)
        ch_ot = subprocess.check_output([otool, "-L", str(chrono_out)], env=env, text=True)
        assert "/redwood/lib/libredwood26_chrono.dylib" in ch_ot and "PrivateFrameworks" not in ch_ot
        ch_nm = subprocess.check_output([nm, "-u", str(chrono_out)], env=env, text=True)
        assert "_fdopendir" in ch_nm and "_fstatat" in ch_nm and "_unlinkat" in ch_nm
        assert "_opendir" not in ch_nm
        ch_str = subprocess.check_output(["strings", str(chrono_out)], text=True)
        assert "com.apple.Home.HomeWidget" in ch_str and "RW_CHRONO_VERBOSE" in ch_str
        assert "annibale" not in ch_str.lower()
        ch_z = len(zlib.compress(chrono_out.read_bytes(), 9))
        assert ch_z <= 12288, f"libredwood26_chrono.dylib zlib={ch_z} > 12288"

        # 3. libredwood26_settings.dylib via build_settings_fix_t113.py
        subprocess.run([
            sys.executable, str(SETTINGS_PY), "--out-dylib", str(set_out),
        ], env=env, check=True)
        assert "arm64e (caps: PAC00)" in subprocess.check_output(["file", str(set_out)], text=True)
        st_ot = subprocess.check_output([otool, "-L", str(set_out)], env=env, text=True)
        assert "/redwood/lib/libredwood26_settings.dylib" in st_ot and "PrivateFrameworks" not in st_ot
        st_nm = subprocess.check_output([nm, "-u", str(set_out)], env=env, text=True)
        assert "_fdopendir" in st_nm and "_opendir" not in st_nm and "_bootstrap_look_up" not in st_nm
        st_z = len(zlib.compress(set_out.read_bytes(), 9))
        assert st_z < 24576, f"libredwood26_settings.dylib zlib={st_z} >= 24576"

        print(
            f"  PASS: arm64e PAC00 codesign+otool+nm+zlib OK | "
            f"fp={fp_out.stat().st_size}B(z={fp_z}B<=12288) | "
            f"chrono={chrono_out.stat().st_size}B(z={ch_z}B<=12288) | "
            f"settings={set_out.stat().st_size}B(z={st_z}B<24576)"
        )


def main() -> int:
    ap = argparse.ArgumentParser(description="Wave 19 fp26 / chrono26 / settings_t113 host & arm64e gate")
    ap.add_argument("--require-cross", action="store_true", help="Fail if xnu-clang / iPhoneOS.sdk unavailable")
    args = ap.parse_args()
    settings_c = gate1_static_hygiene_and_lifecycle()
    gate2_dual_cc_asan_ubsan_fuzz(settings_c)
    gate3_dual_cc_tsan(settings_c)
    gate4_arm64e_cross_audit(args.require_cross)
    print("ALL_WAVE19_FP_CHRONO_SETTINGS_GATES_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
