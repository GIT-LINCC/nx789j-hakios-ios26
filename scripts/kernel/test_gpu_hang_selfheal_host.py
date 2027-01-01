#!/usr/bin/env python3
"""Host static + ASan/UBSan 8-thread concurrency verification for Wave-96
per-ring self-healing GPU hang tracker & MiniIOMobileFramebuffer anti-flood fix:
  - Eliminates permanent global `gGPUReported` latch that killed `MiniIOSurfaceDrawn()`
    (15 us early-return false -> half-rendered frames scanned out to DPU) after any
    transient >=1000 ms GPU wait on SM8750 (where `dada_gpu_recover()` returns false).
  - Verifies per-ring isolation (Ring-1 hang never poisons Ring-0 compositor waits).
  - Verifies forward-progress guard (`end_done > start_done` skips false hang latch).
  - Verifies lock-free ABA-free even/odd epoch self-healing on hardware fence advance
    (including 32-bit wraparound across 0xFFFFFFFF -> 0x00000001).
  - Verifies diagnostic rate-limiting (5 s cooldown, max 16 reports per boot) and
    MiniIOMobileFramebuffer `fb_should_log_gpu_not_done_w96()` rate-limit + elapsed us log.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REDWOOD_GPU = ROOT / "patches" / "xnu-12377" / "added" / "iokit" / "Kernel" / "RedwoodGPU.cpp"
DADA_GPU = ROOT / "patches" / "xnu-12377" / "added" / "bsd" / "dev" / "hakios_dada_gpu.c"
ADRENO_C = ROOT / "patches" / "xnu-12377" / "added" / "bsd" / "dev" / "redwood_adreno.c"
MINI_FB = ROOT / "patches" / "xnu-12377" / "added" / "iokit" / "Kernel" / "MiniIOMobileFramebuffer.cpp"


def extract_between(text: str, start_marker: str, end_marker: str) -> str:
    s = text.find(start_marker)
    e = text.find(end_marker)
    assert s >= 0 and e > s, f"Missing markers {start_marker!r} .. {end_marker!r}"
    return text[s + len(start_marker) : e]


def check_static_invariants() -> tuple[str, str]:
    for p in (REDWOOD_GPU, DADA_GPU, ADRENO_C, MINI_FB):
        assert p.exists(), f"Missing {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"{p.name} contains CR bytes (must be pure LF)"

    gpu_src = REDWOOD_GPU.read_text(encoding="utf-8")
    dada_src = DADA_GPU.read_text(encoding="utf-8")
    adreno_src = ADRENO_C.read_text(encoding="utf-8")
    fb_src = MINI_FB.read_text(encoding="utf-8")

    # 1. Permanent global gGPUReported must be completely removed
    assert "gGPUReported" not in gpu_src, "Legacy global gGPUReported must not remain in RedwoodGPU.cpp"

    # 2. Hardware completed-fence accessor wired end-to-end
    assert "uint32_t dada_gpu_completed_on(uint32_t ring);" in dada_src
    assert "dada_gpu_completed_on(uint32_t ring)" in adreno_src
    assert "redwood_gpu_completed_on(uint32_t ring)" in adreno_src
    assert "uint32_t redwood_gpu_completed_on(uint32_t ring);" in gpu_src

    # 3. Required Wave-96 tokens in RedwoodGPU.cpp
    for tok in (
        "/* BEGIN REDWOOD_GPU_HANG_CORE */",
        "/* END REDWOOD_GPU_HANG_CORE */",
        "gpuRingIsHung(ring)",
        "redwood_gpu_hang_should_latch(",
        "redwood_gpu_hang_latch_locked(",
        "redwood_gpu_hang_clear_all_locked(",
        "gpuHangReportAllowedLocked()",
        "SYSCTL_PROC(_hw, OID_AUTO, nx789j_gpu_hang_stats,",
        "__atomic_load_n(&surface->drawn, __ATOMIC_ACQUIRE)",
        "__atomic_store_n(&b->surface->drawn, request->fence, __ATOMIC_RELEASE)",
    ):
        assert tok in gpu_src, f"Missing required Wave-96 token in RedwoodGPU.cpp: {tok}"

    # 4. MiniIOMobileFramebuffer elapsed-time logging + rate limiter
    for tok in (
        "uint32_t        fGpuNotDoneStreak;",
        "fb_should_log_gpu_not_done_w96(",
        "MiniIOSurfaceDrawn(surfaces[layer], SWAP_GPU_MS)",
        "if (!anyGpuNotDone)",
    ):
        assert tok in fb_src, f"Missing required Wave-96 token in MiniIOMobileFramebuffer.cpp: {tok}"

    # 5. Pure integer cores (no float/double/__int128)
    core_gpu = extract_between(gpu_src, "/* BEGIN REDWOOD_GPU_HANG_CORE */", "/* END REDWOOD_GPU_HANG_CORE */")
    core_fb = extract_between(
        fb_src,
        "/* ---- Pure Wave-96 GPU-not-done COM6 log rate-limiter (host-testable, FP_ARITH=0) -------------- */",
        "/* ---- End pure Wave-96 GPU-not-done COM6 log rate-limiter -------------------------------------- */",
    )
    for bad in ("float", "double", "__int128"):
        assert bad not in core_gpu, f"Forbidden type {bad} in REDWOOD_GPU_HANG_CORE"
        assert bad not in core_fb, f"Forbidden type {bad} in fb_should_log_gpu_not_done_w96"

    print("  [STATIC] Wave-96 per-ring self-healing GPU hang tracker & FB rate-limit verified (CR=0, FP_ARITH=0)")
    return core_gpu, core_fb


C_HARNESS = r"""
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__CORE_GPU__
__CORE_FB__

static void test_per_ring_isolation_and_self_heal(void) {
    struct redwood_gpu_ring_hang rings[REDWOOD_GPU_HANG_RINGS];
    memset(rings, 0, sizeof(rings));

    /* Ring mapping: dual-ring uses fence LSB; single-ring always maps to 0 */
    assert(redwood_gpu_hang_ring_for_fence(100u, true) == 0u);
    assert(redwood_gpu_hang_ring_for_fence(101u, true) == 1u);
    assert(redwood_gpu_hang_ring_for_fence(101u, false) == 0u);

    /* Forward progress during wait skips latching hung */
    assert(!redwood_gpu_hang_should_latch(rings, 1u, 105u, 101u, 103u));
    assert(rings[1].busy_skip_count == 1u);
    assert((rings[1].state & 1u) == 0u);

    /* Already-done target skips latching hung */
    assert(!redwood_gpu_hang_should_latch(rings, 1u, 105u, 105u, 105u));

    /* Zero forward progress (start_done == end_done == 101, target 105) latches Ring 1 ONLY */
    assert(redwood_gpu_hang_should_latch(rings, 1u, 105u, 101u, 101u));
    redwood_gpu_hang_latch_locked(rings, 1u, 105u, 101u);
    assert(rings[1].latch_count == 1u);

    /* Ring 0 MUST remain healthy while Ring 1 is hung */
    bool healed = false;
    uint32_t os = 0, ot = 0;
    assert(!redwood_gpu_hang_check_or_heal(rings, 0u, 200u, &healed, &os, &ot));
    assert(!healed);

    /* Ring 1 remains hung while cur_done == snap_done (101) */
    assert(redwood_gpu_hang_check_or_heal(rings, 1u, 101u, &healed, &os, &ot));
    assert(!healed);

    /* Hardware advances Ring 1 from 101 -> 103 (partial progress) -> auto-heals immediately! */
    assert(!redwood_gpu_hang_check_or_heal(rings, 1u, 103u, &healed, &os, &ot));
    assert(healed);
    assert(os == 101u && ot == 105u);
    assert(rings[1].heal_count == 1u);

    /* Subsequent check is fast-path healthy with healed==false */
    assert(!redwood_gpu_hang_check_or_heal(rings, 1u, 103u, &healed, &os, &ot));
    assert(!healed);

    /* Ring-full (target_fence == 0) stays hung until cur_done > snap_done */
    redwood_gpu_hang_latch_locked(rings, 0u, 0u, 500u);
    assert(redwood_gpu_hang_check_or_heal(rings, 0u, 500u, &healed, &os, &ot));
    assert(!healed);
    assert(!redwood_gpu_hang_check_or_heal(rings, 0u, 502u, &healed, &os, &ot));
    assert(healed && os == 500u && ot == 0u);

    /* 32-bit wraparound across 0xFFFFFFFF -> 0x00000001 */
    redwood_gpu_hang_latch_locked(rings, 1u, 0x00000003u, 0xFFFFFFFFu);
    assert(redwood_gpu_hang_check_or_heal(rings, 1u, 0xFFFFFFFFu, &healed, &os, &ot));
    assert(!redwood_gpu_hang_check_or_heal(rings, 1u, 0x00000001u, &healed, &os, &ot));
    assert(healed && os == 0xFFFFFFFFu && ot == 0x00000003u);

    /* clear_all_locked clears both rings cleanly and is idempotent */
    redwood_gpu_hang_latch_locked(rings, 0u, 10u, 8u);
    redwood_gpu_hang_latch_locked(rings, 1u, 11u, 9u);
    redwood_gpu_hang_clear_all_locked(rings);
    assert((rings[0].state & 1u) == 0u && (rings[1].state & 1u) == 0u);
    uint32_t s0 = rings[0].state, s1 = rings[1].state;
    redwood_gpu_hang_clear_all_locked(rings);
    assert(rings[0].state == s0 && rings[1].state == s1);
}

static void test_report_rate_limit_and_fb_streak(void) {
    uint64_t last_ns = 0;
    uint32_t cnt = 0;
    uint64_t t = 1000000000ULL;

    assert(redwood_gpu_hang_report_allowed_locked(t, &last_ns, &cnt));
    assert(cnt == 1u);
    /* Blocked during 5 s cooldown */
    assert(!redwood_gpu_hang_report_allowed_locked(t + 4999999999ULL, &last_ns, &cnt));
    assert(cnt == 1u);
    /* Allowed at 5 s */
    t += 5000000000ULL;
    assert(redwood_gpu_hang_report_allowed_locked(t, &last_ns, &cnt));
    assert(cnt == 2u);
    /* Hard boot cap at REDWOOD_GPU_HANG_REPORT_MAX (16) */
    for (uint32_t i = 2u; i < REDWOOD_GPU_HANG_REPORT_MAX; i++) {
        t += 6000000000ULL;
        assert(redwood_gpu_hang_report_allowed_locked(t, &last_ns, &cnt));
    }
    assert(cnt == REDWOOD_GPU_HANG_REPORT_MAX);
    assert(!redwood_gpu_hang_report_allowed_locked(t + 60000000000ULL, &last_ns, &cnt));

    /* FB rate-limiter: logs 1..8, suppresses 9..63, logs 64, 128, ... */
    for (uint32_t s = 1u; s <= 8u; s++) {
        assert(fb_should_log_gpu_not_done_w96(s));
    }
    for (uint32_t s = 9u; s <= 63u; s++) {
        assert(!fb_should_log_gpu_not_done_w96(s));
    }
    assert(fb_should_log_gpu_not_done_w96(64u));
    assert(!fb_should_log_gpu_not_done_w96(65u));
    assert(fb_should_log_gpu_not_done_w96(128u));
}

/* 8-thread ASan/UBSan concurrency & ABA stress test */
static struct redwood_gpu_ring_hang g_mt_rings[REDWOOD_GPU_HANG_RINGS];
static pthread_mutex_t g_mt_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic uint32_t g_mt_done[2] = { 0, 1 };
static _Atomic uint32_t g_mt_heals = 0;
static _Atomic bool g_mt_stop = false;

static void *mt_reader_fn(void *arg) {
    uint32_t tid = (uint32_t)(uintptr_t)arg;
    for (uint32_t iter = 0; !atomic_load_explicit(&g_mt_stop, memory_order_relaxed) && iter < 50000u; iter++) {
        uint32_t r = (tid + iter) & 1u;
        uint32_t cur = atomic_load_explicit(&g_mt_done[r], memory_order_acquire);
        bool healed = false;
        (void)redwood_gpu_hang_check_or_heal(g_mt_rings, r, cur, &healed, NULL, NULL);
        if (healed) {
            atomic_fetch_add_explicit(&g_mt_heals, 1u, memory_order_relaxed);
        }
    }
    return NULL;
}

static void *mt_writer_fn(void *arg) {
    uint32_t r = (uint32_t)(uintptr_t)arg;
    for (uint32_t i = 0; i < 2000u; i++) {
        pthread_mutex_lock(&g_mt_lock);
        uint32_t cur = atomic_load_explicit(&g_mt_done[r], memory_order_acquire);
        redwood_gpu_hang_latch_locked(g_mt_rings, r, cur + 2u, cur);
        pthread_mutex_unlock(&g_mt_lock);
        /* Advance hardware fence by 2 (same parity for dual-ring) */
        atomic_fetch_add_explicit(&g_mt_done[r], 2u, memory_order_release);
        bool healed = false;
        (void)redwood_gpu_hang_check_or_heal(g_mt_rings, r,
            atomic_load_explicit(&g_mt_done[r], memory_order_acquire), &healed, NULL, NULL);
        if (healed) {
            atomic_fetch_add_explicit(&g_mt_heals, 1u, memory_order_relaxed);
        }
    }
    return NULL;
}

static void test_mt_aba_stress(void) {
    memset(g_mt_rings, 0, sizeof(g_mt_rings));
    pthread_t readers[6], writers[2];
    for (int i = 0; i < 6; i++) {
        assert(pthread_create(&readers[i], NULL, mt_reader_fn, (void *)(uintptr_t)i) == 0);
    }
    for (int i = 0; i < 2; i++) {
        assert(pthread_create(&writers[i], NULL, mt_writer_fn, (void *)(uintptr_t)i) == 0);
    }
    for (int i = 0; i < 2; i++) {
        pthread_join(writers[i], NULL);
    }
    atomic_store_explicit(&g_mt_stop, true, memory_order_release);
    for (int i = 0; i < 6; i++) {
        pthread_join(readers[i], NULL);
    }
    /* Final check: both rings must cleanly auto-heal to healthy with exact latch==heal balance */
    for (uint32_t r = 0; r < 2u; r++) {
        uint32_t cur = atomic_load_explicit(&g_mt_done[r], memory_order_acquire);
        bool h = false;
        assert(!redwood_gpu_hang_check_or_heal(g_mt_rings, r, cur, &h, NULL, NULL));
        if (h) {
            atomic_fetch_add_explicit(&g_mt_heals, 1u, memory_order_relaxed);
        }
        assert((g_mt_rings[r].state & 1u) == 0u);
        assert(g_mt_rings[r].latch_count == g_mt_rings[r].heal_count);
    }
    assert(atomic_load(&g_mt_heals) == g_mt_rings[0].heal_count + g_mt_rings[1].heal_count);
    printf("  [MT] 8-thread ASan/UBSan ABA stress PASS (r0 latch/heal=%u/%u, r1 latch/heal=%u/%u)\n",
           g_mt_rings[0].latch_count, g_mt_rings[0].heal_count,
           g_mt_rings[1].latch_count, g_mt_rings[1].heal_count);
}

int main(void) {
    test_per_ring_isolation_and_self_heal();
    test_report_rate_limit_and_fb_streak();
    test_mt_aba_stress();
    printf("  [PASS] Wave-96 GPU hang self-heal & FB rate-limit host tests ALL PASSED\n");
    return 0;
}
"""


def main() -> int:
    core_gpu, core_fb = check_static_invariants()
    cc = shutil.which("clang") or shutil.which("gcc")
    if not cc:
        print("ERROR: neither clang nor gcc found in PATH", file=sys.stderr)
        return 1
    code = C_HARNESS.replace("__CORE_GPU__", core_gpu).replace("__CORE_FB__", core_fb)
    with tempfile.TemporaryDirectory(prefix="test_w96_gpu_hang_") as td:
        src = Path(td) / "harness.c"
        exe = Path(td) / "harness"
        src.write_text(code, encoding="utf-8", newline="\n")
        cmd = [cc, "-O2", "-Wall", "-Wextra", "-Werror", "-pthread"]
        if os.name != "nt":
            cmd += ["-fsanitize=address,undefined"]
        cmd += [str(src), "-o", str(exe)]
        subprocess.run(cmd, check=True)
        subprocess.run([str(exe)], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
