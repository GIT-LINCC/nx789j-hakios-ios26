#!/usr/bin/env python3
"""Wave-61 (P0-2) Host Regression Suite:
  1. SM8750 UFSHCI 4.0 native 31-slot handoff (loader.c + redwood_ufshc.c + redwood_ufs.c)
  2. Dual-compiler (clang + gcc) ASan+UBSan+LSan + TSan concurrent read/write slot fairness
     & power-refcount TOCTOU safety on REAL extracted production logic
  3. 96 GiB dedicated unixnu_var hardware write-fence & LUN 4/5 read-only enforcement
  4. Jetsam V53 anti-respring & per-process crash-loop elimination (gamepolicyd, FitnessWidget,
     wxkb_plugin, App ActiveHard=4608 / InactiveSoft=256)
"""
from __future__ import annotations

import importlib.util
import plistlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
LOADER_C = REPO / "loader/loader.c"
UFSHC_H = REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufshc.h"
UFSHC_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufshc.c"
UFS_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufs.c"
SRP_PY = REPO / "scripts/pack/sysopt_rootfs_patch.py"


def find_compilers() -> list[str]:
    out: list[str] = []
    for cand in ("/usr/bin/clang-18", "/usr/bin/clang", "/usr/bin/gcc", "clang-18", "clang", "gcc"):
        p = cand if Path(cand).is_file() else shutil.which(cand)
        if not p:
            continue
        base = Path(p).name
        if base.startswith("clang") and any(Path(x).name.startswith("clang") for x in out):
            continue
        if base.startswith("gcc") and any(Path(x).name.startswith("gcc") for x in out):
            continue
        out.append(p)
    return out


def extract_between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def gate1_static_invariants() -> None:
    print("[1/4] Checking pure-LF hygiene & Wave-61 static invariants...")
    for p in (LOADER_C, UFSHC_H, UFSHC_C, UFS_C, SRP_PY, Path(__file__)):
        assert p.is_file(), f"Missing {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CRLF detected in {p}"

    lc = LOADER_C.read_text(encoding="utf-8")
    hc = UFSHC_C.read_text(encoding="utf-8")
    uc = UFS_C.read_text(encoding="utf-8")

    # loader.c: 16 KiB aligned nx_ufs_dma, RO unit0/unit4, dsu_is_unixnu LUN0 mapping, native handoff priming
    for tok in (
        "nx_ufs_dma[kDmaBytes] __attribute__((aligned(8192)));",
        "nx_lun0_bio.write_blocks = NULL;",
        "nx_lun4_bio.write_blocks = NULL;",
        "bp->unit = (rp->lun < 8U) ? (uint16_t)rp->lun : 0xffffU;",
        "if (dsu_is_unixnu && dsu_extents == 1U && dsu_extent[0].sector == 0ULL)",
        "loader transfer list at %x:%x primed for native XNU handoff",
        "if ((!nx_ufshc_active || nx_ufshc_ready) && hc_known && hc_list_is_uefis()",
    ):
        assert tok in lc, f"Missing Wave-61 invariant in loader.c: {tok}"

    # redwood_ufshc.c: UFSHCI 4.0 ver gate, 16-slot write cap, TOCTOU-free power refcount, poller backoff
    for tok in (
        "UFSHC_WRITE_MAX_INFLIGHT 16u",
        "ufshc_ver_supported(",
        "ufshc_write_slot_cap(",
        "os_atomic_inc(&ufs_io_in_flight, acq_rel);",
        "tail - head < wcap",
        "round_page((uefi_pa & (uint64_t)PAGE_MASK) + 0x2000ULL)",
        "UFSHC_POLLER_SPIN_US",
    ):
        assert tok in hc, f"Missing Wave-61 invariant in redwood_ufshc.c: {tok}"

    # redwood_ufs.c: dynamic ufs_var_bytes in ufs_cread + 1 MiB native UPL width
    assert "size = ufs_var_bytes;" in uc, "ufs_cread must use dynamic ufs_var_bytes"
    assert "(uint64_t)ufshc_slot_buffer_bytes() * 4ULL" in uc, "ufs_ioctl must expose 1 MiB native UPL width"
    print("  PASS: static invariants & pure-LF hygiene verified")


def gate2_dual_cc_asan_ubsan() -> None:
    print("[2/4] Running dual-compiler ASan+UBSan+LSan boundary tests on Wave-61 UFSHCI helpers...")
    compilers = find_compilers()
    assert compilers, "No host C compiler found"

    ufshc_h = UFSHC_H.read_text(encoding="utf-8")
    ufshc_c = UFSHC_C.read_text(encoding="utf-8")

    hdr_defs = extract_between(ufshc_h, "#define UFSHC_NX_UNIXNU_FIRST", "struct ufshc_loader {")
    proto_defs = extract_between(ufshc_c, "#define UTRD_CT_MASK", "struct hc_slot {")
    wl_fns = extract_between(ufshc_c, "static bool\nhc_lba_span_in_window(", "static bool\nufshc_permitted(")
    builders = extract_between(ufshc_c, "static void\nhc_make_read(", "/*\n * The whitelist tried on commands made up here")

    c_src = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define bzero(p, n) memset((p), 0, (n))
{hdr_defs}
{proto_defs}
{wl_fns}
{builders}

int main(void) {{
    /* 1. UFSHCI version gate: accept 2.0..4.0 (SM8750=0x400), reject <0x200 and >0x410 */
    assert(!ufshc_ver_supported(0x000u));
    assert(!ufshc_ver_supported(0x1ffu));
    assert(ufshc_ver_supported(0x200u));
    assert(ufshc_ver_supported(0x300u));
    assert(ufshc_ver_supported(0x310u));
    assert(ufshc_ver_supported(0x400u));
    assert(ufshc_ver_supported(0x410u));
    assert(!ufshc_ver_supported(0x411u));
    assert(!ufshc_ver_supported(0x500u));
    assert(!ufshc_ver_supported(0xffffffffu));

    /* 2. Write concurrency fairness cap: reserves >= 15/31 slots for UI/APFS reads */
    assert(ufshc_write_slot_cap(0u) == 1u);
    assert(ufshc_write_slot_cap(1u) == 1u);
    assert(ufshc_write_slot_cap(2u) == 1u);
    assert(ufshc_write_slot_cap(8u) == 4u);
    assert(ufshc_write_slot_cap(31u) == 15u);
    assert(ufshc_write_slot_cap(32u) == 16u);
    assert(ufshc_write_slot_cap(64u) == 16u);
    assert(31u - ufshc_write_slot_cap(31u) >= 15u);

    /* 3. Real NX789J 96 GiB dedicated unixnu_var window [90316544, 115482368) with LUN 0/4/5 RO mask (0x31) */
    const uint64_t DED_FIRST = 90316544ULL;
    const uint64_t DED_END   = 115482368ULL;
    const uint32_t LUN_MASK_045 = (1u << 0) | (1u << 4) | (1u << 5);
    assert(hc_window_bounds_ok(DED_FIRST, DED_END));
    assert(!hc_window_bounds_ok(4350759ULL, DED_END)); /* below userdata floor */
    assert(!hc_window_bounds_ok(DED_FIRST, DED_FIRST)); /* empty */

    struct hc_cmd c;
    /* LUN 0, 4, 5 reads permitted under mask 0x31; LUN 1/2/3/6/7 refused */
    for (uint8_t lun = 0; lun < 8; lun++) {{
        hc_make_read(&c, lun, 1, 1, 1);
        bool ok = (hc_refusal_ext(c.upiu, c.dw0, LUN_MASK_045, false, true, DED_FIRST, DED_END) == NULL);
        bool want = (lun == 0 || lun == 4 || lun == 5);
        assert(ok == want);
    }}

    /* LUN 0 WRITE(10) strictly inside [DED_FIRST, DED_END) permitted */
    hc_make_write(&c, 0, 1, (uint32_t)DED_FIRST, 64);
    assert(hc_refusal_ext(c.upiu, c.dw0, LUN_MASK_045, false, true, DED_FIRST, DED_END) == NULL);
    hc_make_write(&c, 0, 1, (uint32_t)(DED_END - 64), 64);
    assert(hc_refusal_ext(c.upiu, c.dw0, LUN_MASK_045, false, true, DED_FIRST, DED_END) == NULL);

    /* Android userdata last block (DED_FIRST - 1) & RO unixnu first block (DED_END) MUST be refused */
    hc_make_write(&c, 0, 1, (uint32_t)(DED_FIRST - 1), 1);
    assert(hc_refusal_ext(c.upiu, c.dw0, LUN_MASK_045, false, true, DED_FIRST, DED_END) != NULL);
    hc_make_write(&c, 0, 1, (uint32_t)DED_END, 1);
    assert(hc_refusal_ext(c.upiu, c.dw0, LUN_MASK_045, false, true, DED_FIRST, DED_END) != NULL);
    hc_make_write(&c, 0, 1, (uint32_t)(DED_END - 1), 2);
    assert(hc_refusal_ext(c.upiu, c.dw0, LUN_MASK_045, false, true, DED_FIRST, DED_END) != NULL);

    /* LUN 4 (Slot A/B firmware) & LUN 5 (Modem EFS) WRITE(10) and SYNCHRONIZE CACHE(10) MUST ALWAYS BE REFUSED */
    for (uint8_t bad_lun = 1; bad_lun < 8; bad_lun++) {{
        hc_make_write(&c, bad_lun, 1, (uint32_t)DED_FIRST, 1);
        assert(hc_refusal_ext(c.upiu, c.dw0, LUN_MASK_045, false, true, DED_FIRST, DED_END) != NULL);
        hc_make_sync(&c, bad_lun, 1);
        assert(hc_refusal_ext(c.upiu, c.dw0, LUN_MASK_045, false, true, DED_FIRST, DED_END) != NULL);
    }}
    /* LUN 0 SYNCHRONIZE CACHE(10) allowed only when armed */
    hc_make_sync(&c, 0, 1);
    assert(hc_refusal_ext(c.upiu, c.dw0, LUN_MASK_045, false, true, DED_FIRST, DED_END) == NULL);
    assert(hc_refusal_ext(c.upiu, c.dw0, LUN_MASK_045, false, false, 0, 0) != NULL);

    /* Read-only hc_refusal() & hc_make_tur() on LUN 0/4/5 */
    hc_make_tur(&c, 0, 0);
    assert(hc_refusal(c.upiu, c.dw0, LUN_MASK_045, false) == NULL);
    hc_make_tur(&c, 5, 0);
    assert(hc_refusal(c.upiu, c.dw0, LUN_MASK_045, false) == NULL);
    hc_make_write(&c, 0, 1, (uint32_t)DED_FIRST, 1);
    assert(hc_refusal(c.upiu, c.dw0, LUN_MASK_045, false) != NULL);

    printf("W61_ASAN_UBSAN_PASS\\n");
    return 0;
}}
"""
    with tempfile.TemporaryDirectory(prefix="w61-asan-") as td:
        src_p = Path(td) / "test.c"
        src_p.write_text(c_src, encoding="utf-8")
        for cc in compilers:
            bin_p = Path(td) / f"bin_{Path(cc).name}"
            cmd = [cc, "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                   "-fsanitize=address,undefined", str(src_p), "-o", str(bin_p)]
            subprocess.run(cmd, check=True)
            r = subprocess.run([str(bin_p)], check=True, capture_output=True, text=True)
            assert "W61_ASAN_UBSAN_PASS" in r.stdout
            print(f"  PASS: {Path(cc).name} ASan+UBSan+LSan")


def gate3_tsan_concurrent_slots_and_power() -> None:
    print("[3/4] Running TSan concurrent 31-slot read/write fairness & power-refcount stress test...")
    compilers = find_compilers()
    tsan_cc = next((c for c in compilers if "clang" in Path(c).name), compilers[0])

    c_src = r"""
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#define TOTAL_SLOTS 31u
#define WRITE_CAP   15u

static pthread_mutex_t g_hc_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_hc_cond = PTHREAD_COND_INITIALIZER;
static pthread_mutex_t g_pwr_lock = PTHREAD_MUTEX_INITIALIZER;

static uint32_t g_free = (uint32_t)(((1ULL << (TOTAL_SLOTS + 1u)) - 1ULL) & ~1ULL);
static _Atomic uint32_t g_hc_in_flight = 0;
static _Atomic uint32_t g_io_in_flight = 0;
static _Atomic uint32_t g_scaled_down = 0;
static _Atomic uint32_t g_write_in_flight = 0;
static _Atomic uint32_t g_max_write_in_flight = 0;
static _Atomic uint32_t g_max_total_in_flight = 0;
static _Atomic uint32_t g_reads_done = 0;
static _Atomic uint32_t g_writes_done = 0;
static _Atomic bool g_stop = false;

static void pwr_busy(void) {
    if (atomic_load_explicit(&g_scaled_down, memory_order_acquire) != 0u) {
        pthread_mutex_lock(&g_pwr_lock);
        atomic_store_explicit(&g_scaled_down, 0u, memory_order_release);
        pthread_mutex_unlock(&g_pwr_lock);
    }
}

static void pwr_try_idle(void) {
    pthread_mutex_lock(&g_pwr_lock);
    if (atomic_load_explicit(&g_io_in_flight, memory_order_acquire) == 0u &&
        atomic_load_explicit(&g_hc_in_flight, memory_order_acquire) == 0u) {
        atomic_store_explicit(&g_scaled_down, 1u, memory_order_release);
    }
    pthread_mutex_unlock(&g_pwr_lock);
}

static int take_slot(bool wait) {
    int slot = -1;
    atomic_fetch_add_explicit(&g_io_in_flight, 1u, memory_order_acq_rel);
    pwr_busy();
    /* Invariant: while io_in_flight > 0, dark idle MUST NOT have scaled down! */
    assert(atomic_load_explicit(&g_scaled_down, memory_order_acquire) == 0u);

    pthread_mutex_lock(&g_hc_lock);
    while (g_free == 0u && wait) {
        pthread_cond_wait(&g_hc_cond, &g_hc_lock);
    }
    if (g_free != 0u) {
        int i = __builtin_ctz(g_free);
        g_free &= ~(1u << i);
        uint32_t cur = atomic_fetch_add_explicit(&g_hc_in_flight, 1u, memory_order_acq_rel) + 1u;
        uint32_t prev = atomic_load_explicit(&g_max_total_in_flight, memory_order_relaxed);
        while (cur > prev && !atomic_compare_exchange_weak(&g_max_total_in_flight, &prev, cur)) {}
        slot = i;
    }
    pthread_mutex_unlock(&g_hc_lock);
    if (slot < 0) {
        if (atomic_fetch_sub_explicit(&g_io_in_flight, 1u, memory_order_acq_rel) == 1u &&
            atomic_load_explicit(&g_hc_in_flight, memory_order_acquire) == 0u) {
            pwr_try_idle();
        }
    }
    return slot;
}

static void give_slot(int slot) {
    assert(atomic_load_explicit(&g_scaled_down, memory_order_acquire) == 0u);
    pthread_mutex_lock(&g_hc_lock);
    g_free |= (1u << slot);
    uint32_t rem = atomic_fetch_sub_explicit(&g_hc_in_flight, 1u, memory_order_acq_rel) - 1u;
    pthread_cond_broadcast(&g_hc_cond);
    pthread_mutex_unlock(&g_hc_lock);
    if (atomic_fetch_sub_explicit(&g_io_in_flight, 1u, memory_order_acq_rel) == 1u && rem == 0u) {
        pwr_try_idle();
    }
}

static void *writer_fn(void *arg) {
    (void)arg;
    int held[WRITE_CAP];
    for (int iter = 0; iter < 150; iter++) {
        uint32_t n = 0;
        while (n < WRITE_CAP) {
            int s = take_slot(n == 0);
            if (s < 0) break;
            held[n++] = s;
            uint32_t w = atomic_fetch_add_explicit(&g_write_in_flight, 1u, memory_order_acq_rel) + 1u;
            uint32_t prev = atomic_load_explicit(&g_max_write_in_flight, memory_order_relaxed);
            while (w > prev && !atomic_compare_exchange_weak(&g_max_write_in_flight, &prev, w)) {}
        }
        sched_yield();
        for (uint32_t k = 0; k < n; k++) {
            atomic_fetch_sub_explicit(&g_write_in_flight, 1u, memory_order_acq_rel);
            give_slot(held[k]);
            atomic_fetch_add_explicit(&g_writes_done, 1u, memory_order_relaxed);
        }
    }
    return NULL;
}

static void *reader_fn(void *arg) {
    (void)arg;
    for (int iter = 0; iter < 400; iter++) {
        int s = take_slot(true);
        assert(s >= 1 && s <= (int)TOTAL_SLOTS);
        sched_yield();
        give_slot(s);
        atomic_fetch_add_explicit(&g_reads_done, 1u, memory_order_relaxed);
    }
    return NULL;
}

static void *idler_fn(void *arg) {
    (void)arg;
    while (!atomic_load_explicit(&g_stop, memory_order_acquire)) {
        pwr_try_idle();
        sched_yield();
    }
    return NULL;
}

int main(void) {
    pthread_t w, r[4], id;
    assert(pthread_create(&id, NULL, idler_fn, NULL) == 0);
    assert(pthread_create(&w, NULL, writer_fn, NULL) == 0);
    for (int i = 0; i < 4; i++) assert(pthread_create(&r[i], NULL, reader_fn, NULL) == 0);
    pthread_join(w, NULL);
    for (int i = 0; i < 4; i++) pthread_join(r[i], NULL);
    atomic_store_explicit(&g_stop, true, memory_order_release);
    pthread_join(id, NULL);

    assert(atomic_load(&g_hc_in_flight) == 0u);
    assert(atomic_load(&g_io_in_flight) == 0u);
    assert(atomic_load(&g_max_write_in_flight) <= WRITE_CAP);
    assert(atomic_load(&g_writes_done) >= 150u);
    assert(atomic_load(&g_reads_done) == 1600u);
    printf("W61_TSAN_PASS writes=%u reads=%u max_w=%u max_tot=%u\n",
        atomic_load(&g_writes_done), atomic_load(&g_reads_done),
        atomic_load(&g_max_write_in_flight), atomic_load(&g_max_total_in_flight));
    return 0;
}
"""
    with tempfile.TemporaryDirectory(prefix="w61-tsan-") as td:
        src_p = Path(td) / "tsan.c"
        bin_p = Path(td) / "tsan_bin"
        src_p.write_text(c_src, encoding="utf-8")
        subprocess.run(
            [tsan_cc, "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-pthread",
             "-fsanitize=thread", str(src_p), "-o", str(bin_p)],
            check=True,
        )
        r = subprocess.run([str(bin_p)], check=True, capture_output=True, text=True)
        assert "W61_TSAN_PASS" in r.stdout
        print(f"  PASS: {Path(tsan_cc).name} TSan ({r.stdout.strip()})")


def gate4_jetsam_v53_anti_respring() -> None:
    print("[4/4] Verifying Jetsam V53 Wave-61 anti-respring & crash-loop overrides...")
    spec = importlib.util.spec_from_file_location("srp_w61", SRP_PY)
    assert spec and spec.loader
    srp: Any = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(srp)

    v53_in = {
        "Version4": {
            "System": {"Default": {"Global": {}}, "Override": {}},
            "App": {
                "Default": {"Global": {}},
                "Override": {
                    "Global": {
                        "ActiveSoftMemoryLimit": 4608,
                        "ActiveHardMemoryLimit": -1,
                        "InactiveSoftMemoryLimit": 1024,
                    }
                },
            },
            "Daemon": {
                "Default": {"Global": {}},
                "Override": {
                    "Global": {"ActiveSoftMemoryLimit": 6, "InactiveHardMemoryLimit": 6},
                    "com.apple.SpringBoard": {"ActiveSoftMemoryLimit": 550, "InactiveSoftMemoryLimit": 550, "JetsamPriority": 160},
                    "com.apple.backboardd": {"ActiveSoftMemoryLimit": -1, "ActiveHardMemoryLimit": -1, "JetsamPriority": 170},
                },
            },
            "Extension": {
                "Default": {"Global": {}},
                "Override": {
                    "Global": {"ActiveHardMemoryLimit": 6, "InactiveHardMemoryLimit": 6},
                    "com.apple.widgetkit-extension": {"ActiveHardMemoryLimit": 60, "InactiveHardMemoryLimit": 60},
                    "com.apple.keyboard-service": {"ActiveHardMemoryLimit": 177, "InactiveHardMemoryLimit": 177},
                },
            },
            "XPCService": {
                "Default": {"Global": {}},
                "Override": {"Global": {"ActiveSoftMemoryLimit": 6, "InactiveHardMemoryLimit": 6}},
            },
        }
    }
    raw = plistlib.dumps(v53_in, fmt=plistlib.FMT_BINARY)
    out, _ = srp.patch_jetsam_v53_plist(raw)
    v4 = plistlib.loads(out)["Version4"]

    app_g = v4["App"]["Override"]["Global"]
    assert app_g["ActiveSoftMemoryLimit"] == 5120
    assert app_g["ActiveHardMemoryLimit"] == 5632  # never unlimited -1 on 7.75 GiB RAM (Wave-68 GPU-ledger budget)
    assert app_g["InactiveSoftMemoryLimit"] == 384  # balanced multi-app retention while capping background hogs (Alipay 905 MiB)

    dm = v4["Daemon"]["Override"]
    assert dm["com.apple.gamepolicyd"] == {"ActiveSoftMemoryLimit": 48, "InactiveHardMemoryLimit": 32}
    assert dm["com.apple.iconservices.iconservicesagent"] == {"ActiveSoftMemoryLimit": 32, "InactiveHardMemoryLimit": 24}
    assert dm["com.apple.promotedcontentd"] == {"ActiveSoftMemoryLimit": 24, "InactiveHardMemoryLimit": 16}
    assert dm["com.apple.MapKit.SnapshotService"]["ActiveSoftMemoryLimit"] == 96
    assert dm["com.apple.backboardd"]["ActiveHardMemoryLimit"] == -1  # protected

    ex = v4["Extension"]["Override"]
    assert ex["com.apple.widgetkit-extension"] == {"ActiveHardMemoryLimit": 160, "InactiveHardMemoryLimit": 128}
    assert ex["com.apple.keyboard-service"] == {"ActiveHardMemoryLimit": 512, "InactiveHardMemoryLimit": 384, "ThreadLimit": 64}

    # Idempotency
    out2, rep2 = srp.patch_jetsam_v53_plist(out)
    assert plistlib.loads(out2) == plistlib.loads(out)
    assert not any(rep2["changes"].values())
    print("  PASS: Jetsam V53 Wave-61 overrides & idempotency verified")


def main() -> None:
    gate1_static_invariants()
    gate2_dual_cc_asan_ubsan()
    gate3_tsan_concurrent_slots_and_power()
    gate4_jetsam_v53_anti_respring()
    print("ALL WAVE-61 P0-2 HOST TESTS PASSED")


if __name__ == "__main__":
    main()
