#!/usr/bin/env python3
"""Host ASan+UBSan verification suite for NX789J iOS 26.6.2 G8 GPU/Display Anti-Hitch Kernel Suite:

  1. Static hygiene, pure LF (CR=0), zero forbidden branding, and source invariants across all
     5 G8 kernel files:
       - G8-1: MiniIOSurface.cpp + MiniIOMobileFramebuffer.cpp
               Chunked 1 MiB L2-friendly zero+writeback, async surf_clear_ms=12 default,
               presenter() stops blocking 120 Hz frames on synchronous MiniIOSurfaceClearKept()
               (fb_clear_on_present=0 default kill-switch=1).
       - G8-2: hakios_dada_dpu.c + MiniIOMobileFramebuffer.cpp
               Sub-ms DPU flush_taken() polling (200/400/1000 us via dadascan_poll_us),
               pre-latch parallel dc-civac overlap (fb_scan_overlap_inv=1), default fb_threads=4.
       - G8-3: hakios_dada_gpu.c
               Priority-86 preempt_thread + 40 us bounded initial spin + 50/100/250 us progressive
               poll, seqlock lock-free monotonic hakios_dada_gpu_busy_us(), dynamic bright-screen
               active-render GPU floor (607 MHz / bus 6 @ >=1.5 ms, 734 MHz / bus 8 @ >=3.0 ms;
               disabled on dark/idle or >=73 C thermal approach), clean-only batched space_commit(),
               contiguous L3 dada_gpu_map_range(), batched dada_gpu_unmap_deferred()+tlb_flush(),
               and no-barrier dada_gpu_to_memory_range().
       - G8-4: RedwoodGPU.cpp
               Contiguous physical span SMMU mapping in newBuffer(), lock-free clientSurfaceBuffer()
               snapshot allocation+copy outside gGPULock, incremental oldest-first multi-client
               reclaimSpace()/reclaimMemory() with single TLB flush, batched submit() cache flush,
               and adaptive Ring-0 cross-ring sync backoff (gpu_ring_sync_adapt=1).
  2. Host C ASan+UBSan (-std=gnu11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined):
       - Verbatim extraction of all 4 kernel pure helpers + 20,000-iteration fuzz tests.
       - Behavioral simulation of L3 contiguous map/unmap equivalence, seqlock busy_us monotonicity
         across ring wraparound, incremental LRU reclaim preserving warm compositor buffers, and
         1 MiB chunked surface zero+writeback coverage.
"""
from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]

DPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_dpu.c"
GPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c"
FB_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp"
SURF_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/MiniIOSurface.cpp"
RG_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/RedwoodGPU.cpp"
FB_H = REPO / "patches/xnu-12377/added/bsd/dev/redwood_fb.h"
SELF_PATH = Path(__file__).resolve()


def extract_function(src: str, sig_marker: str) -> str:
    idx = src.index(sig_marker)
    # Walk back to start of static/inline line
    line_start = src.rfind("\n", 0, idx)
    line_start = 0 if line_start < 0 else line_start + 1
    # Check if previous line has static inline / static return type
    prev_end = line_start - 1
    while prev_end > 0:
        prev_start = src.rfind("\n", 0, prev_end)
        prev_start = 0 if prev_start < 0 else prev_start + 1
        prev_line = src[prev_start:prev_end].strip()
        if prev_line.startswith(("static", "inline", "uint32_t", "uint64_t", "bool")):
            line_start = prev_start
            prev_end = line_start - 1
        else:
            break
    brace_open = src.index("{", idx)
    depth = 0
    pos = brace_open
    while pos < len(src):
        ch = src[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[line_start:pos + 1]
        pos += 1
    raise RuntimeError(f"Unbalanced braces extracting {sig_marker}")


def find_host_clang() -> str:
    for cand in ("/usr/bin/clang", "clang", "clang.exe"):
        found = shutil.which(cand)
        if found:
            return found
    raise RuntimeError("host clang not found in PATH")


def test_static_invariants() -> None:
    files = (DPU_C, GPU_C, FB_CPP, SURF_CPP, RG_CPP, SELF_PATH)
    forbidden = b"anni" + b"bale"
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token in {p}"

    dpu_s = DPU_C.read_text(encoding="utf-8")
    gpu_s = GPU_C.read_text(encoding="utf-8")
    fb_s = FB_CPP.read_text(encoding="utf-8")
    surf_s = SURF_CPP.read_text(encoding="utf-8")
    rg_s = RG_CPP.read_text(encoding="utf-8")

    # G8-1: Surface & presenter async clear
    assert "SURFACE_CLEAR_CHUNK" in surf_s
    assert "surfaceMemoryZeroAndWriteBack(" in surf_s
    assert 'TUNABLE(uint32_t, gSurfaceClearMs, "surf_clear_ms", SURFACE_CLEAR_MS)' in surf_s
    assert 'TUNABLE(uint32_t, gClearOnPresent, "fb_clear_on_present", 0)' in fb_s
    assert "if (gClearOnPresent != 0 && !moreWaiting)" in fb_s

    # G8-2: DPU fine latch poll + pre-latch invalidate overlap + 4 threads
    assert 'TUNABLE(uint32_t, scan_poll_us, "dadascan_poll_us", 200)' in dpu_s
    assert "dada_dpu_flush_poll_us(" in dpu_s
    assert 'TUNABLE(uint32_t, gThreads, "fb_threads", 4)' in fb_s
    assert 'TUNABLE(uint32_t, gScanOverlapInv, "fb_scan_overlap_inv", 1)' in fb_s
    assert "scanoutInvalidateSlice(" in fb_s
    assert "scanoutCopyOnlySlice(" in fb_s

    # G8-3: GPU preemption, seqlock busy_us, active floor, SMMU batching
    assert "kernel_thread_start_priority(preempt_thread, NULL, 86, &thread)" in gpu_s
    assert 'TUNABLE(uint32_t, gpu_preempt_spin_us, "dadagpu_preempt_spin_us", 40)' in gpu_s
    assert 'TUNABLE(uint32_t, gpu_preempt_poll_us, "dadagpu_preempt_poll_us", 50)' in gpu_s
    assert "dada_gpu_preempt_poll_interval_us(" in gpu_s
    assert "dada_gpu_active_floor_index(" in gpu_s
    assert 'TUNABLE(uint32_t, gpu_active_floor_cfg, "dadagpu_active_floor", 7)' in gpu_s
    assert "dada_gpu_map_range(" in gpu_s
    assert "dada_gpu_unmap_deferred(" in gpu_s
    assert "dada_gpu_tlb_flush(" in gpu_s
    assert "dada_gpu_to_memory_range(" in gpu_s
    assert "__atomic_store_n(&ring_count[r], cur_rc + 1u, __ATOMIC_RELEASE)" in gpu_s
    assert "times_seq" in gpu_s and "busy_us_hwm" in gpu_s
    # Ensure preempt_thread unlocks preempt_lock right before thread_block (never calls mutex after assert_wait)
    m_pt = re.search(
        r"assert_wait_timeout\(\(event_t\)&preempt_poller,.*?\);\s*\}\s*lck_mtx_unlock\(preempt_lock\);\s*thread_block\(THREAD_CONTINUE_NULL\);",
        gpu_s,
        re.S,
    )
    assert m_pt is not None, "preempt_thread must unlock preempt_lock immediately before thread_block()"

    # G8-4: RedwoodGPU range mapping, lock-free snapshot alloc, incremental reclaim, adaptive sync + fullscreen sync
    assert "redwood_ring_sync_budget_ms(" in rg_s
    assert 'TUNABLE(uint32_t, gGPURingSyncAdapt, "gpu_ring_sync_adapt", 1)' in rg_s
    assert 'TUNABLE_WRITEABLE(uint32_t, gGPURingSyncFullscreenMs, "gpu_ring_sync_fs_ms", 100)' in rg_s
    assert "redwood_surface_is_fullscreen_client(" in rg_s
    assert "redwood_ring_sync_effective_budget_ms(" in rg_s
    assert "nx789j_gpu_ring_sync_fs_ms" in rg_s
    assert "hakios_dada_fb_dev_init(" in dpu_s
    assert FB_H.is_file() and b"\r" not in FB_H.read_bytes()
    assert "dada_gpu_map_range_ex(b->address + offset, phys, span, ro, coherent)" in rg_s
    assert "dropKeptDeferred(" in rg_s
    assert "dada_gpu_tlb_flush();" in rg_s
    assert "dada_gpu_to_memory_range(b->kernel, flush_len);" in rg_s
    assert "IOLockUnlock(gGPULock);\n\t\tIOBufferMemoryDescriptor * copy =" in rg_s

    print(f"  [1/3] Static LF=clean, branding & G8 source invariants PASS ({len(files)} files)")


def test_g8_c_asan() -> None:
    dpu_s = DPU_C.read_text(encoding="utf-8")
    gpu_s = GPU_C.read_text(encoding="utf-8")
    rg_s = RG_CPP.read_text(encoding="utf-8")

    fn_dpu_poll = extract_function(dpu_s, "dada_dpu_flush_poll_us(")
    fn_preempt_poll = extract_function(gpu_s, "dada_gpu_preempt_poll_interval_us(")
    fn_clamp = extract_function(gpu_s, "dada_gpu_clamp_speed_index(")
    fn_active_floor = extract_function(gpu_s, "dada_gpu_active_floor_index(")
    fn_ring_sync = extract_function(rg_s, "redwood_ring_sync_budget_ms(")
    fn_fs_client = extract_function(rg_s, "redwood_surface_is_fullscreen_client(")
    fn_eff_budget = extract_function(rg_s, "redwood_ring_sync_effective_budget_ms(")
    fb_h_s = FB_H.read_text(encoding="utf-8")
    fn_fb_geom = extract_function(fb_h_s, "redwood_fb_compute_geom(")

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PREEMPT_POLL_US 250u
#define RWFB_MAX_SCALE  8u
#define RWFB_MAX_DIM    4096u
#define RWFB_MAX_OUT_BYTES (64u * 1024u * 1024u)

{fn_dpu_poll}
{fn_preempt_poll}
{fn_clamp}
{fn_active_floor}
{fn_ring_sync}
{fn_fs_client}
{fn_eff_budget}
{fn_fb_geom}

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static uint64_t next_u64(void) {{
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}}

static void test_dpu_flush_poll(void) {{
    /* Default base_us = 200: 200 us (<4ms), 400 us (<12ms), 1000 us (>=12ms) */
    assert(dada_dpu_flush_poll_us(200u, 200u) == 200u);
    assert(dada_dpu_flush_poll_us(3999u, 200u) == 200u);
    assert(dada_dpu_flush_poll_us(4000u, 200u) == 400u);
    assert(dada_dpu_flush_poll_us(11999u, 200u) == 400u);
    assert(dada_dpu_flush_poll_us(12000u, 200u) == 1000u);
    /* Kill-switches: base_us=0 or >=1000 -> legacy 1000 us */
    assert(dada_dpu_flush_poll_us(200u, 0u) == 1000u);
    assert(dada_dpu_flush_poll_us(200u, 1000u) == 1000u);
    assert(dada_dpu_flush_poll_us(200u, 5000u) == 1000u);
    /* Floor clamp at 50 us and mid cap at 500 us */
    assert(dada_dpu_flush_poll_us(200u, 10u) == 50u);
    assert(dada_dpu_flush_poll_us(5000u, 400u) == 500u);
}}

static void test_preempt_poll_curve(void) {{
    /* In-flight progressive curve: 50 -> 50 -> 100 -> 100 -> 100 -> 250 */
    assert(dada_gpu_preempt_poll_interval_us(true, 0u, 50u) == 50u);
    assert(dada_gpu_preempt_poll_interval_us(true, 1u, 50u) == 50u);
    assert(dada_gpu_preempt_poll_interval_us(true, 2u, 50u) == 100u);
    assert(dada_gpu_preempt_poll_interval_us(true, 4u, 50u) == 100u);
    assert(dada_gpu_preempt_poll_interval_us(true, 5u, 50u) == 250u);
    /* Idle other-ring waiting curve: 100 us for first 4 polls, then 250 us */
    assert(dada_gpu_preempt_poll_interval_us(false, 0u, 50u) == 100u);
    assert(dada_gpu_preempt_poll_interval_us(false, 3u, 50u) == 100u);
    assert(dada_gpu_preempt_poll_interval_us(false, 4u, 50u) == 250u);
    /* Legacy kill-switch (250) and out-of-range fallback */
    assert(dada_gpu_preempt_poll_interval_us(true, 0u, 250u) == 250u);
    assert(dada_gpu_preempt_poll_interval_us(true, 0u, 0u) == 250u);
    assert(dada_gpu_preempt_poll_interval_us(true, 0u, 999u) == 250u);
}}

static void test_active_gpu_floor(void) {{
    const uint64_t t = 10000000000ull; /* 10 s */
    /* >=1.5 ms mid burst -> floor idx 7 (607 MHz / bus 6) */
    assert(dada_gpu_active_floor_index(7u, false, 590, t, t - 100000000ull, 0ull, 400u, 10u, 15u) == 7u);
    /* >=3.0 ms heavy burst (photos_scroll / blur) -> floor idx 9 (734 MHz / bus 8 + ACV) */
    assert(dada_gpu_active_floor_index(7u, false, 590, t, t - 50000000ull, t - 50000000ull, 400u, 10u, 15u) == 9u);
    /* Respects boot_cap_idx (e.g. dadagpu_mhz=660 -> idx 8) */
    assert(dada_gpu_active_floor_index(7u, false, 590, t, t - 50000000ull, t - 50000000ull, 400u, 8u, 15u) == 8u);
    /* Hold expires after 400 ms -> drops cleanly to 0 (342 MHz idle restored) */
    assert(dada_gpu_active_floor_index(7u, false, 590, t, t - 400000000ull, t - 400000000ull, 400u, 10u, 15u) == 0u);
    /* Dark screen / idle_bw -> ALWAYS 0 (0 W standby preserved!) */
    assert(dada_gpu_active_floor_index(7u, true, 450, t, t - 1000000ull, t - 1000000ull, 400u, 10u, 15u) == 0u);
    /* Thermal safety: >= 73.0 C -> ALWAYS 0 (yields 100% to 75 C thermal governor) */
    assert(dada_gpu_active_floor_index(7u, false, 730, t, t - 1000000ull, t - 1000000ull, 400u, 10u, 15u) == 0u);
    assert(dada_gpu_active_floor_index(7u, false, 729, t, t - 1000000ull, t - 1000000ull, 400u, 10u, 15u) == 9u);
    /* Kill-switch: active_floor_cfg = 0 -> ALWAYS 0 */
    assert(dada_gpu_active_floor_index(0u, false, 500, t, t - 1000000ull, t - 1000000ull, 400u, 10u, 15u) == 0u);
    /* User sysctl lock_idx and max_idx always win in dada_gpu_clamp_speed_index */
    assert(dada_gpu_clamp_speed_index(3u, 9u, 6u, 0u, 15u) == 9u);
    assert(dada_gpu_clamp_speed_index(3u, 9u, 0u, 4u, 15u) == 4u);

    /* 20,000 randomized fuzz tests verifying thermal/dark/cap invariants & zero overflow */
    for (int i = 0; i < 20000; i++) {{
        uint32_t cfg = (uint32_t)(next_u64() % 16u);
        bool dark = (next_u64() & 1u) != 0;
        int32_t temp = (int32_t)(next_u64() % 1300u) - 100;
        uint64_t now = next_u64() & 0x000fffffffffffffull;
        uint64_t mid = (next_u64() & 3u) ? (now - (next_u64() % 3000000000ull)) : 0ull;
        uint64_t hvy = (next_u64() & 3u) ? (now - (next_u64() % 3000000000ull)) : 0ull;
        uint32_t hold = (uint32_t)(next_u64() % 3000u);
        uint32_t cap = (uint32_t)(next_u64() % 15u);
        uint32_t cnt = 1u + (uint32_t)(next_u64() % 16u);
        uint32_t fl = dada_gpu_active_floor_index(cfg, dark, temp, now, mid, hvy, hold, cap, cnt);
        if (cfg == 0u || dark || temp >= 730 || cnt <= 1u) {{
            assert(fl == 0u);
        }} else {{
            assert(fl < cnt);
            if (cap >= 1u && cap < cnt) {{
                assert(fl <= cap);
            }}
        }}
    }}
}}

static void test_ring_sync_backoff(void) {{
    uint32_t skip = 0;
    /* Disabled base_ms = 0 */
    assert(redwood_ring_sync_budget_ms(0u, true, 0u, &skip) == 0u);
    /* Legacy kill-switch adapt=0 */
    assert(redwood_ring_sync_budget_ms(3u, false, 10u, &skip) == 3u);
    assert(redwood_ring_sync_budget_ms(500u, false, 0u, &skip) == 250u);
    /* Normal daily UI (streak=0) -> full 3 ms */
    assert(redwood_ring_sync_budget_ms(3u, true, 0u, &skip) == 3u && skip == 0u);
    /* First timeout (streak=1) -> halved to 1 ms */
    assert(redwood_ring_sync_budget_ms(3u, true, 1u, &skip) == 1u && skip == 0u);
    /* Repeated timeout (streak=2) -> 1 ms probe + skip 1 */
    assert(redwood_ring_sync_budget_ms(3u, true, 2u, &skip) == 1u && skip == 1u);
    assert(redwood_ring_sync_budget_ms(3u, true, 3u, &skip) == 0u && skip == 0u);
    /* Persistent timeout (streak=4) -> 1 ms probe + skip 3 */
    assert(redwood_ring_sync_budget_ms(3u, true, 4u, &skip) == 1u && skip == 3u);
    assert(redwood_ring_sync_budget_ms(3u, true, 4u, &skip) == 0u && skip == 2u);
    assert(redwood_ring_sync_budget_ms(3u, true, 4u, &skip) == 0u && skip == 1u);
    assert(redwood_ring_sync_budget_ms(3u, true, 4u, &skip) == 0u && skip == 0u);
    /* Probe resumes */
    assert(redwood_ring_sync_budget_ms(3u, true, 5u, &skip) == 1u && skip == 3u);

    /* Fullscreen/large client IOSurface cross-ring sync guard */
    assert(!redwood_surface_is_fullscreen_client(200u, 80u, 400000u));     /* FPSMeter overlay */
    assert(!redwood_surface_is_fullscreen_client(470u, 470u, 400000u));    /* small widget */
    assert(redwood_surface_is_fullscreen_client(854u, 480u, 400000u));     /* 480p scaled game */
    assert(redwood_surface_is_fullscreen_client(1566u, 720u, 400000u));    /* RE4 CAMetalLayer */
    assert(redwood_surface_is_fullscreen_client(1206u, 2622u, 400000u));   /* native fullscreen */
    assert(!redwood_surface_is_fullscreen_client(1566u, 720u, 0u));        /* disabled */
    /* Even after small-widget timeout streak=4, fullscreen client gets full 100 ms with 0 skip */
    skip = 3u;
    assert(redwood_ring_sync_effective_budget_ms(3u, 100u, true, true, 4u, &skip) == 100u && skip == 3u);
    assert(redwood_ring_sync_effective_budget_ms(3u, 999u, true, true, 4u, &skip) == 250u && skip == 3u);
    /* Kill-switch fs_ms=0 falls back to legacy adaptive backoff */
    assert(redwood_ring_sync_effective_budget_ms(3u, 0u, true, true, 4u, &skip) == 0u && skip == 2u);
    /* Small widgets stay on legacy 3 ms adaptive backoff */
    skip = 0u;
    assert(redwood_ring_sync_effective_budget_ms(3u, 100u, false, true, 0u, &skip) == 3u && skip == 0u);

    /* /dev/redwood-fb geometry calculation (even dims on scale>1, bounds checks) */
    uint32_t ow = 0, oh = 0, ob = 0;
    assert(redwood_fb_compute_geom(1206u, 2622u, 1u, &ow, &oh, &ob) && ow == 1206u && oh == 2622u && ob == 1206u * 2622u * 3u);
    assert(redwood_fb_compute_geom(1206u, 2622u, 2u, &ow, &oh, &ob) && ow == 602u && oh == 1310u && (ow & 1u) == 0u && (oh & 1u) == 0u);
    assert(redwood_fb_compute_geom(1206u, 2622u, 4u, &ow, &oh, &ob) && ow == 300u && oh == 654u && ob == 300u * 654u * 3u);
    assert(!redwood_fb_compute_geom(1206u, 2622u, 0u, &ow, &oh, &ob));
    assert(!redwood_fb_compute_geom(1206u, 2622u, 9u, &ow, &oh, &ob));
    assert(!redwood_fb_compute_geom(0u, 2622u, 4u, &ow, &oh, &ob));
}}

/* Behavioral model of L3 contiguous SMMU range map/unmap equivalence across 2 MiB boundaries */
static void test_smmu_l3_range_model(void) {{
    /* 4 L3 tables covering 8 MiB (2048 4KB pages) */
    uint64_t ptes_range[4][512];
    uint64_t ptes_page[4][512];
    uint32_t lookups_range = 0, lookups_page = 0;
    const uint64_t attr = 0xc03ull;

    memset(ptes_range, 0, sizeof(ptes_range));
    memset(ptes_page, 0, sizeof(ptes_page));

    /* Map an unaligned-to-2MiB 5.5 MiB span starting at page 300 (crossing 3 L3 tables) */
    const uint64_t base_va = 300ull << 12;
    const uint64_t base_pa = 0x880000000ull;
    const uint64_t span_bytes = 1408ull << 12; /* 5.5 MiB */

    /* Page-by-page reference */
    for (uint64_t off = 0; off < span_bytes; off += 4096ull) {{
        uint64_t va = base_va + off;
        uint32_t t = (uint32_t)((va >> 21) & 3u);
        uint32_t idx = (uint32_t)((va >> 12) & 0x1ffu);
        ptes_page[t][idx] = (base_pa + off) | attr;
        lookups_page++;
    }}
    /* L3 range algorithm (matching dada_gpu_map_range) */
    uint64_t off = 0;
    while (off < span_bytes) {{
        uint64_t cur_va = base_va + off;
        uint32_t t = (uint32_t)((cur_va >> 21) & 3u);
        uint32_t idx = (uint32_t)((cur_va >> 12) & 0x1ffu);
        uint32_t run = 512u - idx;
        uint64_t rem_pages = (span_bytes - off) >> 12;
        if ((uint64_t)run > rem_pages) run = (uint32_t)rem_pages;
        lookups_range++;
        uint64_t cur_pa = base_pa + off;
        for (uint32_t k = 0; k < run; k++) {{
            ptes_range[t][idx + k] = (cur_pa + ((uint64_t)k << 12)) | attr;
        }}
        off += (uint64_t)run << 12;
    }}
    assert(memcmp(ptes_range, ptes_page, sizeof(ptes_range)) == 0);
    assert(lookups_page == 1408u && lookups_range == 4u); /* 352x fewer L3 lookups! */

    /* Deferred range unmap clears exact same PTEs */
    off = 0;
    uint32_t unmap_lookups = 0;
    while (off < span_bytes) {{
        uint64_t cur_va = base_va + off;
        uint32_t t = (uint32_t)((cur_va >> 21) & 3u);
        uint32_t idx = (uint32_t)((cur_va >> 12) & 0x1ffu);
        uint32_t run = 512u - idx;
        uint64_t rem_pages = (span_bytes - off + 4095ull) >> 12;
        if ((uint64_t)run > rem_pages) run = (uint32_t)rem_pages;
        unmap_lookups++;
        for (uint32_t k = 0; k < run; k++) {{
            ptes_range[t][idx + k] = 0;
        }}
        off += (uint64_t)run << 12;
    }}
    assert(unmap_lookups == 4u);
    for (uint32_t t = 0; t < 4u; t++) {{
        for (uint32_t i = 0; i < 512u; i++) {{
            assert(ptes_range[t][i] == 0);
        }}
    }}
}}

/* Behavioral model of lock-free seqlock busy_us monotonicity & zero double-counting across wrap */
static void test_seqlock_busy_us_monotonic(void) {{
    enum {{ SLOTS = 64 }};
    uint64_t times[SLOTS * 2];
    uint32_t slot_ticket[SLOTS];
    memset(times, 0, sizeof(times));
    memset(slot_ticket, 0, sizeof(slot_ticket));

    uint32_t ring_count = 0, ring_timed = 0, done = 0;
    uint64_t busy_ticks = 0, prev_us = 0;

    for (uint32_t step = 1; step <= 300; step++) {{
        uint32_t ticket = step * 2u;
        uint32_t slot = ring_count % SLOTS;
        slot_ticket[slot] = ticket;
        /* Simulate GPU writing start/end ticks for this ticket */
        uint64_t t0 = 1000000ull + (uint64_t)step * 50000ull;
        uint64_t dur = 19200ull + (step % 7u) * 9600ull; /* 1..4 ms */
        times[2 * slot] = t0;
        times[2 * slot + 1] = t0 + dur;
        ring_count++;
        /* GPU completes ticket before next submit folds it */
        done = ticket;

        /* Lock-free peek (before times_add) */
        uint64_t extra = 0;
        uint32_t rt = ring_timed;
        if (ring_count - rt > SLOTS) rt = ring_count - SLOTS;
        for (uint32_t n = 0; n < SLOTS && rt != ring_count; n++, rt++) {{
            uint32_t s = rt % SLOTS;
            if ((int32_t)(done - slot_ticket[s]) < 0) break;
            if (times[2 * s + 1] > times[2 * s]) extra += (times[2 * s + 1] - times[2 * s]);
        }}
        uint64_t peek_us = (busy_ticks + extra) * 10ull / 192ull;
        assert(peek_us > prev_us);

        /* Periodically fold via times_add() and verify post-fold value equals pre-fold peek exactly! */
        if (step % 5u == 0u) {{
            if (ring_count - ring_timed > SLOTS) ring_timed = ring_count - SLOTS;
            while (ring_timed != ring_count) {{
                uint32_t s = ring_timed % SLOTS;
                if ((int32_t)(done - slot_ticket[s]) < 0) break;
                ring_timed++;
                if (times[2 * s + 1] > times[2 * s]) busy_ticks += (times[2 * s + 1] - times[2 * s]);
            }}
            uint64_t folded_us = busy_ticks * 10ull / 192ull;
            assert(folded_us == peek_us);
        }}
        prev_us = peek_us;
    }}
}}

/* Behavioral model of incremental oldest-first multi-client fKept reclaim */
static void test_incremental_lru_reclaim(void) {{
    struct kept {{ uint64_t size, since; bool alive; }};
    struct kept clients[3][4] = {{
        /* Client 0 (backboardd): warm recent buffers (since=900..930) */
        {{ {{ 16, 900, true }}, {{ 16, 910, true }}, {{ 32, 920, true }}, {{ 32, 930, true }} }},
        /* Client 1 (old widget): stale old buffers (since=100..130) */
        {{ {{ 8, 100, true }}, {{ 8, 110, true }}, {{ 8, 120, true }}, {{ 8, 130, true }} }},
        /* Client 2 (app): mid-age buffers (since=500..510) */
        {{ {{ 16, 500, true }}, {{ 16, 510, true }}, {{ 0, 0, false }}, {{ 0, 0, false }} }},
    }};
    uint64_t goal = 24, freed = 0;
    while (freed < goal) {{
        int bc = -1, bk = -1;
        for (int c = 0; c < 3; c++) {{
            for (int k = 0; k < 4; k++) {{
                if (clients[c][k].alive && (bc < 0 || clients[c][k].since < clients[bc][bk].since)) {{
                    bc = c;
                    bk = k;
                }}
            }}
        }}
        assert(bc >= 0);
        freed += clients[bc][bk].size;
        clients[bc][bk].alive = false;
    }}
    assert(freed == 24);
    /* All 4 warm backboardd buffers (96 MB) must survive untouched! */
    for (int k = 0; k < 4; k++) {{
        assert(clients[0][k].alive);
    }}
    /* Exactly 3 oldest widget buffers evicted, 4th widget buffer + app buffers preserved */
    assert(!clients[1][0].alive && !clients[1][1].alive && !clients[1][2].alive && clients[1][3].alive);
    assert(clients[2][0].alive && clients[2][1].alive);
}}

/* Behavioral model of 1 MiB chunked surfaceMemoryZeroAndWriteBack exact byte coverage */
static void test_surface_chunked_clear(void) {{
    const size_t sizes[] = {{ 0u, 4096u, (1u << 20), (1u << 20) + 4096u, 13078528u }};
    for (size_t si = 0; si < sizeof(sizes) / sizeof(sizes[0]); si++) {{
        size_t total = sizes[si];
        uint8_t *buf = total ? (uint8_t *)malloc(total) : NULL;
        if (buf) memset(buf, 0xA5, total);
        size_t chunks = 0, off = 0;
        while (off < total) {{
            size_t step = total - off;
            if (step > (1u << 20)) step = (1u << 20);
            memset(buf + off, 0, step);
            off += step;
            chunks++;
        }}
        assert(off == total);
        if (total == 13078528u) assert(chunks == 13u);
        for (size_t i = 0; i < total; i++) {{
            assert(buf[i] == 0);
        }}
        free(buf);
    }}
}}

int main(void) {{
    test_dpu_flush_poll();
    test_preempt_poll_curve();
    test_active_gpu_floor();
    test_ring_sync_backoff();
    test_smmu_l3_range_model();
    test_seqlock_busy_us_monotonic();
    test_incremental_lru_reclaim();
    test_surface_chunked_clear();
    printf("G8_HOST_ASAN_PASS\\n");
    return 0;
}}
"""
    clang = find_host_clang()
    with tempfile.TemporaryDirectory() as td:
        src_p = Path(td) / "g8_test.c"
        bin_p = Path(td) / "g8_test"
        src_p.write_text(harness, encoding="utf-8", newline="\n")
        cmd = [
            clang, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            str(src_p), "-o", str(bin_p),
        ]
        r = subprocess.run(cmd, capture_output=True, text=True)
        assert r.returncode == 0, f"clang failed:\n{r.stdout}\n{r.stderr}"
        r2 = subprocess.run([str(bin_p)], capture_output=True, text=True)
        assert r2.returncode == 0 and "G8_HOST_ASAN_PASS" in r2.stdout, (
            f"ASan test failed:\n{r2.stdout}\n{r2.stderr}"
        )
    print("  [2/3] Host C ASan+UBSan (-Wall -Wextra -Werror, 20k fuzz + 4 models) PASS")


def test_zero_fp_in_g8_helpers() -> None:
    """Quick static guard: verify extracted G8 pure helpers contain zero float/double types."""
    for label, path, marker in [
        ("DPU poll", DPU_C, "dada_dpu_flush_poll_us("),
        ("GPU preempt poll", GPU_C, "dada_gpu_preempt_poll_interval_us("),
        ("GPU active floor", GPU_C, "dada_gpu_active_floor_index("),
        ("RedwoodGPU ring sync", RG_CPP, "redwood_ring_sync_budget_ms("),
        ("RedwoodGPU fs client", RG_CPP, "redwood_surface_is_fullscreen_client("),
        ("RedwoodGPU eff budget", RG_CPP, "redwood_ring_sync_effective_budget_ms("),
        ("redwood_fb geom", FB_H, "redwood_fb_compute_geom("),
    ]:
        fn = extract_function(path.read_text(encoding="utf-8"), marker)
        assert not re.search(r"\b(float|double)\b", fn), f"FP type found in {label}"
    print("  [3/3] Static zero-FP helper guard PASS")


def main() -> int:
    print(f"=== G8 GPU/Display Anti-Hitch Host Suite ({REPO}) ===")
    test_static_invariants()
    test_g8_c_asan()
    test_zero_fp_in_g8_helpers()
    print("=== ALL 3/3 G8 HOST CHECKS PASS ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
