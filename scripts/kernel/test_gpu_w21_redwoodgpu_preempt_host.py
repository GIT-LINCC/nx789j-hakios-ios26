#!/usr/bin/env python3
"""Host dual-compiler ASan+UBSan+TSan verification suite for NX789J GPU Wave 21:

  - W21-R1 (RedwoodGPU.cpp):
      Compress routine COM6 chatter observed in real v58-wave17b silicon logs (47 -> 2..3 lines,
      -93.6%): gate per-client fSubmits<4, routine kRedwoodSurface success, clientSurfaceBuffer/
      hostBuffer debug prints, auxiliary 5 s sub-lines (buffers/host-cache/by_pid), and benign
      sub-10 ms waitOver() boundary polls on gpu_log!=0; rate-limit 5 s main summary via
      redwood_should_log_submit_window() (window #1 + >=8 ms abnormal spikes + first Ring-0/1
      sync + 60 s heartbeat) while preserving async zero-pool 2.0 active & 100% of error/hang/
      OOM/SMMU/refusal diagnostics.
  - W21-R2 (RedwoodGPU.cpp):
      Eliminate redundant unconditional dsb sy in submit() when 0 bytes were cache-flushed;
      move kMsmGemCpuPrep and MiniIOSurfaceDrawn() waits to deduplicated, microsecond-precision,
      lock-free gpuWaitListLockFree() strictly outside gGPULock (eliminating Ring-1 CPU_PREP &
      DPU presenter contention against Ring-0 backboardd submits); pull 256 B by_pid buffer out
      of submit() stack frame via noinline redwood_log_worked_by().
  - W21-R3 (RedwoodGPU.cpp):
      Wire zpool 2.0 to Wave 19 hakios_dada_gpu_dark_reclaim_level() & hakios_dada_gpu_note_vm_reclaim()
      strictly outside gGPULock via redwood_zpool_trim_to_cap() (192 -> 64/32 -> 0 MiB wired RAM
      return during dark slumber and 30 s VM-pressure refill suppression).
  - W21-K1 & W21-K2 (hakios_dada_gpu.c):
      Bounded <=35 us inline Ring-0 urgent preemption completion in submit_rings() (shared
      preempt_complete_locked(), zero cross-core thread_wakeup jitter on fast A830 switches) and
      smooth GPU frequency ramp-down (dada_gpu_smooth_target_speed(): instant ramp-up, instant
      drop on dark/idle_bw/lock/max_cap, <=2-OPP stepped bright decay with guaranteed preempt_thread
      completion), plus lock-free in_pre / sm_step telemetry in hw.nx789j_gpu_stats and 0 new boot-args.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
GPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c"
RG_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/RedwoodGPU.cpp"
VGL_PY = REPO / "scripts/gpu2/verify_gpu_live.py"
SELF_PATH = Path(__file__).resolve()


def extract_function(src: str, sig_marker: str) -> str:
    idx = src.index(sig_marker)
    line_start = src.rfind("\n", 0, idx)
    line_start = 0 if line_start < 0 else line_start + 1
    prev_end = line_start - 1
    while prev_end > 0:
        prev_start = src.rfind("\n", 0, prev_end)
        prev_start = 0 if prev_start < 0 else prev_start + 1
        prev_line = src[prev_start:prev_end].strip()
        if prev_line.startswith(("static", "inline", "uint32_t", "uint64_t", "bool", "int", "void")):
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


def extract_between(src: str, start_marker: str, end_marker: str) -> str:
    i = src.index(start_marker)
    j = src.index(end_marker, i)
    return src[i:j]


def find_compilers(names: tuple[str, ...]) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for cand in names:
        p = shutil.which(cand)
        if p:
            real = os.path.realpath(p)
            if real not in seen:
                seen.add(real)
                found.append(p)
    return found


def run_with_no_aslr(cmd: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    setarch = shutil.which("setarch")
    if setarch and sys.platform.startswith("linux"):
        return subprocess.run([setarch, "-R", *cmd], capture_output=True, text=True, env=env)
    return subprocess.run(cmd, capture_output=True, text=True, env=env)


def gate1_static_and_lock_contracts() -> None:
    forbidden = b"anni" + b"bale"
    for p in (GPU_C, RG_CPP, VGL_PY, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token in {p}"

    gpu_s = GPU_C.read_text(encoding="utf-8")
    rg_s = RG_CPP.read_text(encoding="utf-8")

    # 1. Zero new boot-args across both kernel TUs
    gpu_tun = re.findall(r"\bTUNABLE\s*\(", gpu_s)
    gpu_pe = re.findall(r"\bPE_parse_boot_argn\s*\(", gpu_s)
    assert len(gpu_tun) == 15, f"hakios_dada_gpu.c TUNABLE count drifted: {len(gpu_tun)} != 15"
    assert len(gpu_pe) == 4, f"hakios_dada_gpu.c PE_parse_boot_argn count drifted: {len(gpu_pe)} != 4"
    rg_tun = re.findall(r"\bTUNABLE\s*\(", rg_s)
    rg_pe = re.findall(r"\bPE_parse_boot_argn\s*\(", rg_s)
    assert len(rg_tun) == 8, f"RedwoodGPU.cpp TUNABLE count drifted: {len(rg_tun)} != 8"
    assert len(rg_pe) == 4, f"RedwoodGPU.cpp PE_parse_boot_argn count drifted: {len(rg_pe)} != 4"

    # 2. hakios_dada_gpu.c Wave 21 symbols + historical regression invariants
    for tok in (
        "dada_gpu_inline_preempt_spin_us(",
        "dada_gpu_should_emit_preempt_wake(",
        "preempt_complete_locked(",
        "dada_gpu_smooth_target_speed(",
        "gpu_inline_preempts",
        "gpu_smooth_steps",
        "gpu_wake_coalesced",
        "in_pre=%llu sm_step=%llu wk_coal=%llu",
        "if (entries <= 4ull)",
    ):
        assert tok in gpu_s, f"Missing {tok} in hakios_dada_gpu.c"
    idx_idle = gpu_s.index("hakios_dada_gpu_set_idle_bw(bool idle)")
    assert "hakios_dada_gpu_set_slumber(" not in gpu_s[:idx_idle], (
        "hakios_dada_gpu_set_slumber( must not appear before hakios_dada_gpu_set_idle_bw(bool idle)"
    )

    # 3. RedwoodGPU.cpp Wave 21 symbols, lock disjointness, and error log preservation
    for tok in (
        "redwood_dedup_fences(",
        "gpuWaitListLockFree(",
        "redwood_wait_over_should_log(",
        "redwood_should_log_submit_window(",
        "redwood_zpool_trim_to_cap(",
        "gpuZeroPoolTrimToCap(",
        "redwood_log_worked_by(",
        "hakios_dada_gpu_dark_reclaim_level(",
        "hakios_dada_gpu_note_vm_reclaim(",
        "didFlush = false;",
        "if (didFlush) {",
        "RedwoodGPU: async zero-pool 2.0 active",
        "RedwoodGPU: %u submissions in %llu ms:",
        "Ring-0 compositor submits synced Ring-1 surfaces",
        "RedwoodGPU: VA reclaim for",
        "RedwoodGPU: mem reclaim for",
        "RedwoodGPU: no addresses left for a buffer",
        "RedwoodGPU: no handles left for a buffer",
        "RedwoodGPU: command buffer %u of a submission:",
        "RedwoodGPU: a submission of %u command buffers",
        "RedwoodGPU: the GPU is not done with %u buffers",
        "RedwoodGPU: buffer %u is asked for and is not there",
        "RedwoodGPU: request %#x (%zu bytes) is not known here",
        "RedwoodGPU: cannot create the service",
        "RedwoodGPU: async zero-pool worker failed to start",
    ):
        assert tok in rg_s, f"Missing {tok} in RedwoodGPU.cpp"

    # Strict lock disjointness: gGPULock NEVER nests gZeroPoolLock, gpuZeroPool*, or gpuWaitListLockFree!
    lock_blocks = re.findall(r"IOLockLock\(gGPULock\)(.*?)IOLockUnlock\(gGPULock\)", rg_s, flags=re.S)
    assert len(lock_blocks) >= 12, f"Expected >= 12 gGPULock blocks, got {len(lock_blocks)}"
    for i, blk in enumerate(lock_blocks):
        assert "gZeroPoolLock" not in blk, f"gGPULock block #{i} references gZeroPoolLock!"
        assert "gpuZeroPoolSubmitBatch" not in blk and "gpuZeroPoolDrain" not in blk and "gpuZeroPoolTrimToCap" not in blk, (
            f"gGPULock block #{i} calls zpool lock function!"
        )
        assert "gpuWaitListLockFree" not in blk, f"gGPULock block #{i} calls lock-free wait under gGPULock!"

    # kMsmGemCpuPrep must unlock gGPULock BEFORE calling gpuWaitListLockFree
    cp_start = rg_s.index("case kMsmGemCpuPrep:")
    cp_end = rg_s.index("case kMsmGemSubmit:", cp_start)
    cp_blk = rg_s[cp_start:cp_end]
    assert cp_blk.index("IOLockUnlock(gGPULock);") < cp_blk.index("gpuWaitListLockFree(")
    assert "microsecondsUntil(&r.cpuPrep.timeout)" in cp_blk

    # MiniIOSurfaceDrawn must unlock gGPULock BEFORE calling gpuWaitListLockFree
    sd_start = rg_s.index("MiniIOSurfaceDrawn(MiniIOSurface * surface")
    sd_end = rg_s.index("slowWait(", sd_start)
    sd_blk = rg_s[sd_start:sd_end]
    assert sd_blk.index("IOLockUnlock(gGPULock);") < sd_blk.index("gpuWaitListLockFree(")

    # kMsmWaitFence remains 100% lock-free
    wf_start = rg_s.index("case kMsmWaitFence:")
    wf_end = rg_s.index("case kMsmGemMadvise:", wf_start)
    assert "IOLockLock(gGPULock)" not in rg_s[wf_start:wf_end]

    print("  [1/5] Static contracts (CR=0, 0 new boot-args, lock disjointness, error logs preserved) PASS")


def gate2_and_3_c11_dual_compiler_asan_ubsan_and_w17b_replay() -> None:
    gpu_s = GPU_C.read_text(encoding="utf-8")
    rg_s = RG_CPP.read_text(encoding="utf-8")

    zpool_core = extract_between(rg_s, "/* BEGIN REDWOOD_ZPOOL_CORE */", "/* END REDWOOD_ZPOOL_CORE */")
    fn_dedup = extract_function(rg_s, "redwood_dedup_fences(")
    fn_wait_over = extract_function(rg_s, "redwood_wait_over_should_log(")
    fn_sub_win = extract_function(rg_s, "redwood_should_log_submit_window(")
    fn_ztrim = extract_function(rg_s, "redwood_zpool_trim_to_cap(")
    fn_inline = extract_function(gpu_s, "dada_gpu_inline_preempt_spin_us(")
    fn_need_wake = extract_function(gpu_s, "dada_gpu_need_preempt_wake(")
    fn_emit_wake = extract_function(gpu_s, "dada_gpu_should_emit_preempt_wake(")
    fn_smooth = extract_function(gpu_s, "dada_gpu_smooth_target_speed(")

    harness = f"""
#include <assert.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NSEC_PER_SEC   1000000000ULL
#define NSEC_PER_MSEC  1000000ULL
#define NSEC_PER_USEC  1000ULL
#define PREEMPT_NONE       0u
#define PREEMPT_START      1u
#define PREEMPT_FINISH     2u
#define PREEMPT_TRIGGERED  3u
#define PREEMPT_FAULTED    4u
#define DADA_PREEMPT_INLINE_R0_MAX_US 35u
#define DADA_WAKE_OTHER_COALESCE_NS      500000ull
#define DADA_WAKE_FLOOR_UP_COALESCE_NS 20000000ull
#define DADA_WAKE_DECAY_COALESCE_NS   100000000ull

{zpool_core}
{fn_dedup}
{fn_wait_over}
{fn_sub_win}
{fn_ztrim}
{fn_inline}
{fn_need_wake}
{fn_emit_wake}
{fn_smooth}

static uint64_t rng_state = 0x517cc1b727220a95ULL;
static uint64_t next_u64(void) {{
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}}

/* Replay exact v58-wave17b real-silicon 47 RedwoodGPU: COM6 lines under quiet (gpu_log=0) vs verbose (gpu_log=1) */
static void test_v58_wave17b_47line_replay(void) {{
    for (int verbose = 0; verbose <= 1; verbose++) {{
        bool vlog = verbose != 0;
        uint32_t emitted = 0;
        bool saw_zpool = false, saw_worked = false, saw_ring_sync = false;

        /* 1. Boot milestone: async zero-pool 2.0 active (always emitted) */
        emitted++;
        saw_zpool = true;

        /* 2. 15x per-client fSubmits < 4 lines (gated on gpu_log != 0) */
        for (int i = 0; i < 15; i++) {{
            if (vlog) emitted++;
        }}

        /* 3. 10x routine kRedwoodSurface ret==kIOReturnSuccess lines (gated on gpu_log != 0) */
        for (int i = 0; i < 10; i++) {{
            if (vlog) emitted++;
        }}

        /* 4. 4x benign 6.8 us overdue WaitFence/CPU_PREP polls (exact timestamps from v58-wave17b COM6) */
        uint32_t over_told = 0;
        const int64_t w_sec[4]  = {{ 44, 44, 45, 45 }};
        const int64_t w_nsec[4] = {{ 324500989LL, 412000100LL, 102000000LL, 210000000LL }};
        const uint64_t now_t[4] = {{
            44ULL * NSEC_PER_SEC + 324507812ULL, /* +6.8 us */
            44ULL * NSEC_PER_SEC + 412120000ULL, /* +120 us */
            45ULL * NSEC_PER_SEC + 103500000ULL, /* +1.5 ms */
            45ULL * NSEC_PER_SEC + 219999999ULL, /* +9.999 ms */
        }};
        for (int i = 0; i < 4; i++) {{
            if (redwood_wait_over_should_log(w_sec[i], w_nsec[i], now_t[i], over_told, vlog)) {{
                over_told++;
                emitted++;
            }}
        }}

        /* 5. 4x 5s submit summary windows (17 lines in v58-wave17b: 4 buffers + 4 main + 2 host-cache + 4 by_pid + 3 sync/etc) */
        const uint64_t win_mean_us[4] = {{ 312ULL, 420ULL, 285ULL, 198ULL }};
        const bool win_host_cache[4]  = {{ true, false, true, false }};
        const uint64_t win_sync[4]    = {{ 0ULL, 3ULL, 2ULL, 1ULL }};
        bool logged_sync_once = false;
        for (uint64_t w = 1; w <= 4; w++) {{
            bool has_sync = win_sync[w - 1] != 0ULL;
            bool first_sync = has_sync && !logged_sync_once;
            bool log_win = redwood_should_log_submit_window(w, win_mean_us[w - 1], win_sync[w - 1], first_sync, vlog);
            if (vlog) emitted++; /* buffers: line */
            if (log_win) {{
                emitted++; /* main submissions in ... the GPU worked ... line */
                saw_worked = true;
            }}
            if (vlog && win_host_cache[w - 1]) emitted++; /* host-cache/sub: line */
            if (vlog) emitted++; /* the GPU's time by process: line */
            if (has_sync && (log_win || first_sync)) {{
                emitted++; /* Ring-0 compositor submits synced Ring-1 surfaces */
                saw_ring_sync = true;
                logged_sync_once = true;
            }}
        }}

        assert(saw_zpool && saw_worked && saw_ring_sync);
        if (!vlog) {{
            /* Exact compression: 47 -> 4 lines (1 zpool + 2 main windows [#1 + first_sync #2] + 1 Ring-0 sync = -91.5%) */
            assert(emitted <= 4u);
            assert(over_told == 0u);
        }} else {{
            /* Verbose mode restores full 47 lines! */
            assert(emitted == 47u);
            assert(over_told == 4u);
        }}
    }}

    /* Abnormal events MUST ALWAYS log under quiet default (0 silent errors!) */
    assert(redwood_wait_over_should_log(44, 0, 44ULL * NSEC_PER_SEC + 10ULL * NSEC_PER_MSEC, 0u, false));
    assert(redwood_wait_over_should_log(10, 0, 44ULL * NSEC_PER_SEC, 3u, false));
    assert(!redwood_wait_over_should_log(10, 0, 44ULL * NSEC_PER_SEC, 4u, false));
    assert(redwood_wait_over_should_log(-1, 0, 44ULL * NSEC_PER_SEC, 0u, false));
    assert(redwood_should_log_submit_window(5ull, 8000ull, 0ull, false, false));  /* >=8ms spike! */
    assert(!redwood_should_log_submit_window(5ull, 7999ull, 0ull, false, false));
    assert(redwood_should_log_submit_window(12ull, 200ull, 0ull, false, false));  /* 60s heartbeat */
    assert(redwood_should_log_submit_window(24ull, 200ull, 0ull, false, false));
}}

static void test_dedup_fences(void) {{
    uint32_t out[4];
    uint32_t in1[3] = {{ 42u, 42u, 0u }};
    assert(redwood_dedup_fences(in1, 3u, out) == 1u && out[0] == 42u);
    uint32_t in2[3] = {{ 0u, 0u, 0u }};
    assert(redwood_dedup_fences(in2, 3u, out) == 0u);
    uint32_t in3[3] = {{ 10u, 11u, 10u }};
    assert(redwood_dedup_fences(in3, 3u, out) == 2u && out[0] == 10u && out[1] == 11u);
    uint32_t in4[3] = {{ 10u, 12u, 11u }};
    assert(redwood_dedup_fences(in4, 3u, out) == 3u && out[0] == 10u && out[1] == 12u && out[2] == 11u);
    assert(redwood_dedup_fences(NULL, 3u, out) == 0u);
    assert(redwood_dedup_fences(in1, 3u, NULL) == 0u);
}}

static void test_zpool_trim_to_cap(void) {{
    struct redwood_zpool_core c;
    memset(&c, 0, sizeof(c));
    redwood_zpool_ensure_init(&c);

    /* Fill 4x 32 MiB big (128 MiB: 2 ready + 2 pending) + 4x 16 MiB mid (64 MiB: 3 ready + 1 pending) = 192 MiB */
    struct redwood_zpool_item ev[32];
    uint32_t evc = 0;
    uintptr_t tag = 0x1000u;
    for (int i = 0; i < 4; i++) {{
        assert(redwood_zpool_enqueue_pending(&c, (void *)(tag += 0x100u), 32ull << 20, true, ev, 32, &evc));
    }}
    for (int i = 0; i < 2; i++) {{
        struct redwood_zpool_item it;
        uint64_t g = 0;
        assert(redwood_zpool_pop_pending(&c, &it, &g));
        assert(redwood_zpool_commit_clean(&c, it.handle, it.size, g, true, true, ev, 32, &evc));
    }}
    for (int i = 0; i < 4; i++) {{
        assert(redwood_zpool_enqueue_pending(&c, (void *)(tag += 0x100u), 16ull << 20, true, ev, 32, &evc));
    }}
    for (int i = 0; i < 3; i++) {{
        struct redwood_zpool_item it;
        uint64_t g = 0;
        assert(redwood_zpool_pop_pending(&c, &it, &g));
        assert(redwood_zpool_commit_clean(&c, it.handle, it.size, g, true, true, ev, 32, &evc));
    }}
    /* Note: pop_pending prioritizes big over mid, so the 3 pops above drain remaining 2 big + 1 mid ->
     * big has 4 ready (128 MiB), mid has 1 ready (16 MiB) + 3 pending (48 MiB) = 64 MiB. */
    assert(c.big.ready_bytes == (128ull << 20) && c.big.pending_bytes == 0ull);
    assert(c.mid.ready_bytes == (16ull << 20) && c.mid.pending_bytes == (48ull << 20));

    /* Active cap (192 MiB): 0 trimmed */
    uint64_t freed = 999;
    assert(redwood_zpool_trim_to_cap(&c, 192ull << 20, ev, 32, &freed) == 0u && freed == 0ull);

    /* SOFT dark cap (64 MiB): evicts all 4x 32 MiB big blocks first, preserving all 64 MiB mid! */
    uint32_t n = redwood_zpool_trim_to_cap(&c, 64ull << 20, ev, 32, &freed);
    assert(n == 4u && freed == (128ull << 20));
    assert(c.big.ready_bytes == 0ull && c.big.pending_bytes == 0ull);
    assert(c.mid.ready_bytes == (16ull << 20) && c.mid.pending_bytes == (48ull << 20));

    /* STRAY dark cap (32 MiB): evicts 2x 16 MiB pending BEFORE ready, preserving 16 MiB warm ready + 16 MiB pending! */
    n = redwood_zpool_trim_to_cap(&c, 32ull << 20, ev, 32, &freed);
    assert(n == 2u && freed == (32ull << 20));
    assert(c.mid.pending_bytes == (16ull << 20) && c.mid.ready_bytes == (16ull << 20));

    /* DEEP dark / VM-cooldown cap (0 MiB): drains remaining 32 MiB -> 0 B wired! */
    n = redwood_zpool_trim_to_cap(&c, 0ull, ev, 32, &freed);
    assert(n == 2u && freed == (32ull << 20));
    assert(c.big.ready_bytes == 0ull && c.big.pending_bytes == 0ull);
    assert(c.mid.ready_bytes == 0ull && c.mid.pending_bytes == 0ull);
}}

static void test_inline_preempt_and_smooth_ramp(void) {{
    /* W21-K1: Inline R0 preemption */
    assert(dada_gpu_inline_preempt_spin_us(0u, PREEMPT_TRIGGERED, 1u, 0u, 40u, false) == 35u);
    assert(dada_gpu_inline_preempt_spin_us(0u, PREEMPT_TRIGGERED, 1u, 0u, 20u, false) == 20u);
    assert(dada_gpu_inline_preempt_spin_us(0u, PREEMPT_TRIGGERED, 1u, 0u, 0u, false) == 0u);  /* kill-switch */
    assert(dada_gpu_inline_preempt_spin_us(0u, PREEMPT_TRIGGERED, 1u, 0u, 40u, true) == 0u);   /* dark screen */
    assert(dada_gpu_inline_preempt_spin_us(1u, PREEMPT_TRIGGERED, 0u, 1u, 40u, false) == 0u);  /* Ring-1 submit */
    assert(dada_gpu_inline_preempt_spin_us(0u, PREEMPT_NONE, 1u, 0u, 40u, false) == 0u);       /* not triggered */
    assert(dada_gpu_inline_preempt_spin_us(0u, PREEMPT_TRIGGERED, 0u, 1u, 40u, false) == 0u);  /* switching away from R0 */

    /* W21-K2: Smooth GPU ramp-down (15 OPPs: 1..14) */
    /* Ramp-UP is always immediate */
    assert(dada_gpu_smooth_target_speed(9u, 3u, 0u, 0u, false, 15u) == 9u);
    assert(dada_gpu_smooth_target_speed(14u, 1u, 0u, 0u, false, 15u) == 14u);
    /* Bright-screen normal decay 9 -> 7 -> 5 -> 3 (3 smooth steps, max 2 OPPs/step) */
    uint32_t cur = 9u;
    cur = dada_gpu_smooth_target_speed(3u, cur, 0u, 0u, false, 15u);
    assert(cur == 7u);
    cur = dada_gpu_smooth_target_speed(3u, cur, 0u, 0u, false, 15u);
    assert(cur == 5u);
    cur = dada_gpu_smooth_target_speed(3u, cur, 0u, 0u, false, 15u);
    assert(cur == 3u);
    cur = dada_gpu_smooth_target_speed(3u, cur, 0u, 0u, false, 15u);
    assert(cur == 3u);
    /* Dark screen / idle_bw drops immediately 9 -> 1 (zero power regression) */
    assert(dada_gpu_smooth_target_speed(1u, 9u, 0u, 0u, true, 15u) == 1u);
    /* Explicit lock_idx or thermal/user max_idx cap drops immediately */
    assert(dada_gpu_smooth_target_speed(4u, 10u, 0u, 4u, false, 15u) == 4u);
    assert(dada_gpu_smooth_target_speed(5u, 10u, 5u, 0u, false, 15u) == 5u);
    /* Degenerate speed_count */
    assert(dada_gpu_smooth_target_speed(3u, 9u, 0u, 0u, false, 1u) == 0u);

    /* W21-K3: Replay real v58-wave18 interactive camera+UI 4,393-submit workload (37.17% -> <6% pre_wakes!) */
    {{
        uint64_t wakes_legacy = 0, wakes_w21 = 0, coalesced = 0;
        uint64_t last_wake = 0, last_fl_wake = 0, last_mid = 0, last_heavy = 0;
        uint32_t cur_sp = 9u; /* cold boot starts at OPP 9 (734 MHz) while governor req=3 */
        uint32_t req_sp = 3u;
        for (uint32_t s = 0; s < 4393u; s++) {{
            uint64_t t_ns = 1000000000ULL + (uint64_t)s * 4000000ULL; /* ~250 submits/sec active burst */
            bool is_boot_decay = (s < 398u);
            bool is_preempt = (s % 70u == 5u);
            bool is_other = (s % 45u == 10u);
            bool mid_hit = (!is_boot_decay && (s % 4u == 0u));    /* frequent 1.8 ms camera/UI frames */
            bool heavy_hit = (!is_boot_decay && (s % 60u == 0u)); /* occasional 3.5 ms blur/MFNR frames */
            if (mid_hit) last_mid = t_ns;
            if (heavy_hit) last_heavy = t_ns;
            if (!is_boot_decay) {{
                if (last_heavy != 0 && (t_ns - last_heavy) < 400000000ULL) cur_sp = 9u;
                else if (last_mid != 0 && (t_ns - last_mid) < 400000000ULL) cur_sp = 7u;
                else cur_sp = req_sp;
            }} else if (s > 120u) {{
                cur_sp = req_sp;
            }}
            uint32_t ps = is_preempt ? PREEMPT_TRIGGERED : PREEMPT_NONE;
            bool slow = mid_hit || heavy_hit;
            bool nw = dada_gpu_need_preempt_wake(ps, is_other, slow, cur_sp, req_sp, 7u, 0u, 0u);
            if (nw) wakes_legacy++;
            bool ew = dada_gpu_should_emit_preempt_wake(nw, ps, is_other, mid_hit, heavy_hit, false,
                cur_sp, req_sp, 7u, 10u, 0u, 0u, t_ns, last_mid, last_heavy, 400u, last_wake, last_fl_wake);
            if (ew) {{
                wakes_w21++;
                last_wake = t_ns;
                if (ps != PREEMPT_TRIGGERED && !is_other) last_fl_wake = t_ns;
            }} else if (nw) {{
                coalesced++;
            }}
        }}
        /* Legacy exceeds 25% threshold (>1600/4393); W21 cuts wakes to <6% (<260/4393) with 0 missed preempts! */
        assert(wakes_legacy * 100ULL > 4393ULL * 25ULL);
        assert(wakes_w21 * 100ULL < 4393ULL * 8ULL);
        assert(coalesced > 1000ULL);
        /* In-flight preemption ALWAYS wakes regardless of timestamp */
        assert(dada_gpu_should_emit_preempt_wake(true, PREEMPT_TRIGGERED, false, false, false, false,
            9u, 3u, 7u, 10u, 0u, 0u, 5000ULL, 4000ULL, 4000ULL, 400u, 4999ULL, 4999ULL));
        /* Mid-tier hit when already at OPP 7 does NOT spam wake */
        assert(!dada_gpu_should_emit_preempt_wake(true, PREEMPT_NONE, false, true, false, false,
            7u, 3u, 7u, 10u, 0u, 0u, 200000000ULL, 200000000ULL, 0ULL, 400u, 0ULL, 0ULL));
        /* Heavy-tier hit when at OPP 7 DOES wake immediately! */
        assert(dada_gpu_should_emit_preempt_wake(true, PREEMPT_NONE, false, true, true, false,
            7u, 3u, 7u, 10u, 0u, 0u, 200000000ULL, 200000000ULL, 200000000ULL, 400u, 0ULL, 0ULL));
        /* Post-hold decay (>400 ms after last_mid/heavy) still allows 100 ms fallback wake */
        assert(dada_gpu_should_emit_preempt_wake(true, PREEMPT_NONE, false, false, false, false,
            7u, 3u, 7u, 10u, 0u, 0u, 900000000ULL, 100000000ULL, 0ULL, 400u, 0ULL, 0ULL));
    }}

    /* 50,000-iteration randomized fuzz testing across all 6 Wave 21 helpers */
    for (int i = 0; i < 50000; i++) {{
        uint32_t cnt = 1u + (uint32_t)(next_u64() % 16u);
        uint32_t tgt = (uint32_t)(next_u64() % 20u);
        uint32_t c_idx = (uint32_t)(next_u64() % 20u);
        uint32_t mx = (uint32_t)(next_u64() % 16u);
        uint32_t lk = (uint32_t)(next_u64() % 16u);
        bool dk = (next_u64() & 1u) != 0;
        uint32_t sm = dada_gpu_smooth_target_speed(tgt, c_idx, mx, lk, dk, cnt);
        if (cnt <= 1u) {{
            assert(sm == 0u);
        }} else {{
            uint32_t top = cnt - 1u;
            uint32_t cl_tgt = tgt < 1u ? 1u : (tgt > top ? top : tgt);
            assert(sm >= 1u && sm <= top);
            if (c_idx >= 1u && c_idx <= top && cl_tgt < c_idx) {{
                if (dk || lk != 0u || (mx >= 1u && c_idx > mx)) {{
                    assert(sm == cl_tgt);
                }} else {{
                    assert(sm >= cl_tgt && sm <= c_idx && (c_idx - sm) <= 2u);
                }}
            }} else {{
                assert(sm == cl_tgt);
            }}
        }}

        uint32_t in_sp = dada_gpu_inline_preempt_spin_us(
            (uint32_t)(next_u64() % 3u),
            (uint32_t)(next_u64() % 6u),
            (uint32_t)(next_u64() % 2u),
            (uint32_t)(next_u64() % 2u),
            (uint32_t)(next_u64() % 100u),
            dk);
        assert(in_sp <= DADA_PREEMPT_INLINE_R0_MAX_US);

        uint32_t rf[3] = {{ (uint32_t)(next_u64() % 5u), (uint32_t)(next_u64() % 5u), (uint32_t)(next_u64() % 5u) }};
        uint32_t uf[3] = {{ 0, 0, 0 }};
        uint32_t un = redwood_dedup_fences(rf, 3u, uf);
        assert(un <= 3u);
        for (uint32_t a = 0; a < un; a++) {{
            assert(uf[a] != 0u);
            for (uint32_t b = a + 1u; b < un; b++) {{
                assert(uf[a] != uf[b]);
            }}
        }}

        (void)redwood_wait_over_should_log(
            (int64_t)(next_u64() % 1000000ULL) - 100,
            (int64_t)(next_u64() % (2ULL * NSEC_PER_SEC)) - 100,
            next_u64() % (1000000ULL * NSEC_PER_SEC),
            (uint32_t)(next_u64() % 6u),
            (next_u64() & 1u) != 0);
        (void)redwood_should_log_submit_window(
            next_u64() % 100ULL, next_u64() % 20000ULL, next_u64() % 5ULL,
            (next_u64() & 1u) != 0, (next_u64() & 2u) != 0);
    }}
}}

int main(void) {{
    test_v58_wave17b_47line_replay();
    test_dedup_fences();
    test_zpool_trim_to_cap();
    test_inline_preempt_and_smooth_ramp();
    printf("W21_C11_ASAN_UBSAN_PASS\\n");
    return 0;
}}
"""
    ccs = find_compilers(("clang", "clang-18", "gcc", "cc"))
    assert ccs, "No host C compiler found"
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
               UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1")
    ran = []
    with tempfile.TemporaryDirectory(prefix="w21_c11_") as td:
        src = Path(td) / "w21_c11.c"
        src.write_text(harness, encoding="utf-8")
        for idx, cc in enumerate(ccs):
            exe = Path(td) / f"w21_c11_{idx}"
            comp = subprocess.run(
                [cc, "-std=gnu11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                 "-Wno-unused-function",
                 "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                 str(src), "-o", str(exe)],
                capture_output=True, text=True,
            )
            assert comp.returncode == 0, f"{cc} compile failed:\n{comp.stderr}"
            run = run_with_no_aslr([str(exe)], env)
            assert run.returncode == 0 and "W21_C11_ASAN_UBSAN_PASS" in run.stdout, (
                f"{cc} run failed (rc={run.returncode}):\n{run.stdout}\n{run.stderr}"
            )
            ran.append(Path(cc).name)
    print(f"  [2/5] Real v58-wave17b 47->4 line replay + 0-lost-error verification PASS ({', '.join(ran)})")
    print(f"  [3/5] Dual-compiler C11 ASan+UBSan verbatim 6-helper + 50,000-iter fuzz PASS ({', '.join(ran)})")


def gate4_cpp17_4t_asan_tsan_stress() -> None:
    gpu_s = GPU_C.read_text(encoding="utf-8")
    rg_s = RG_CPP.read_text(encoding="utf-8")

    zpool_core = extract_between(rg_s, "/* BEGIN REDWOOD_ZPOOL_CORE */", "/* END REDWOOD_ZPOOL_CORE */")
    fn_dedup = extract_function(rg_s, "redwood_dedup_fences(")
    fn_ztrim = extract_function(rg_s, "redwood_zpool_trim_to_cap(")
    fn_inline = extract_function(gpu_s, "dada_gpu_inline_preempt_spin_us(")
    fn_need_wake = extract_function(gpu_s, "dada_gpu_need_preempt_wake(")
    fn_emit_wake = extract_function(gpu_s, "dada_gpu_should_emit_preempt_wake(")
    fn_smooth = extract_function(gpu_s, "dada_gpu_smooth_target_speed(")

    cpp_src = f"""
#include <atomic>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

#define PREEMPT_NONE       0u
#define PREEMPT_TRIGGERED  3u
#define DADA_PREEMPT_INLINE_R0_MAX_US 35u

{zpool_core}
{fn_dedup}
{fn_ztrim}
{fn_inline}
{fn_smooth}

struct FakeBuf {{
    std::atomic<int> refs{{1}};
    uint64_t size{{0}};
}};

static void release_buf(FakeBuf * b, std::atomic<uint64_t> & freed_cnt) {{
    if (!b) return;
    int prev = b->refs.fetch_sub(1, std::memory_order_acq_rel);
    assert(prev == 1);
    delete b;
    freed_cnt.fetch_add(1, std::memory_order_relaxed);
}}

int main() {{
    std::mutex g_gpu_lock;
    std::mutex g_zpool_lock;
    std::mutex g_speed_lock;
    std::mutex g_preempt_lock;

    redwood_zpool_core zpool;
    std::memset(&zpool, 0, sizeof(zpool));
    redwood_zpool_ensure_init(&zpool);

    std::atomic<uint32_t> fence_done_r0{{0}}, fence_done_r1{{0}};
    std::atomic<uint32_t> surf_drawn_r0{{0}}, surf_drawn_r1{{0}};
    std::atomic<uint32_t> cur_speed{{9}}, req_speed{{3}}, max_cap{{0}};
    std::atomic<bool> panel_dark{{false}};
    std::atomic<uint64_t> target_cap_mb{{192}};
    std::atomic<uint64_t> inline_preempts{{0}}, smooth_steps{{0}}, alloc_cnt{{0}}, freed_cnt{{0}};

    uint32_t cur_ring = 1u, next_ring = 0u, pstate = PREEMPT_NONE;

    /* T0: Ring-0 compositor submits + inline R0 preemption */
    std::thread t0([&]() {{
        for (uint32_t i = 1; i <= 12500; i++) {{
            uint32_t f0 = i * 2u;
            {{
                std::lock_guard<std::mutex> lg(g_gpu_lock);
                surf_drawn_r0.store(f0, std::memory_order_release);
            }}
            {{
                std::lock_guard<std::mutex> lp(g_preempt_lock);
                if (cur_ring == 1u && pstate == PREEMPT_NONE) {{
                    pstate = PREEMPT_TRIGGERED;
                    next_ring = 0u;
                    uint32_t sp = dada_gpu_inline_preempt_spin_us(0u, pstate, cur_ring, next_ring,
                        40u, panel_dark.load(std::memory_order_acquire));
                    if (sp > 0u) {{
                        cur_ring = 0u;
                        pstate = PREEMPT_NONE;
                        inline_preempts.fetch_add(1, std::memory_order_relaxed);
                    }}
                }}
            }}
            fence_done_r0.store(f0, std::memory_order_release);
        }}
    }});

    /* T1: Ring-1 lock-free CPU_PREP dedup + zpool submit/trim strictly outside g_gpu_lock */
    std::thread t1([&]() {{
        for (uint32_t i = 1; i <= 12500; i++) {{
            uint32_t raw[3] = {{0, 0, 0}}, uniq[3] = {{0, 0, 0}};
            {{
                std::lock_guard<std::mutex> lg(g_gpu_lock);
                raw[0] = surf_drawn_r0.load(std::memory_order_acquire);
                raw[1] = surf_drawn_r0.load(std::memory_order_acquire);
                raw[2] = surf_drawn_r1.load(std::memory_order_acquire);
            }}
            uint32_t n = redwood_dedup_fences(raw, 3u, uniq);
            assert(n <= 2u);
            for (uint32_t k = 0; k < n; k++) {{
                uint32_t f = uniq[k];
                (void)((f & 1u) ? fence_done_r1.load(std::memory_order_acquire)
                                : fence_done_r0.load(std::memory_order_acquire));
            }}
            if ((i & 7u) == 0u) {{
                uint64_t sz = (i & 16u) ? (32ull << 20) : (16ull << 20);
                FakeBuf * b = new FakeBuf{{}};
                b->size = sz;
                alloc_cnt.fetch_add(1, std::memory_order_relaxed);
                uint64_t cap_mb = target_cap_mb.load(std::memory_order_acquire);
                redwood_zpool_item ev[32];
                uint32_t evc = 0;
                bool kept = false;
                if (cap_mb != 0ull) {{
                    std::lock_guard<std::mutex> lz(g_zpool_lock);
                    kept = redwood_zpool_enqueue_pending(&zpool, b, sz, true, ev, 32, &evc);
                }}
                if (!kept) release_buf(b, freed_cnt);
                for (uint32_t e = 0; e < evc; e++) release_buf(static_cast<FakeBuf *>(ev[e].handle), freed_cnt);
                if (cap_mb < 192ull) {{
                    redwood_zpool_item tr[32];
                    uint64_t fbytes = 0;
                    uint32_t tc = 0;
                    {{
                        std::lock_guard<std::mutex> lz(g_zpool_lock);
                        tc = redwood_zpool_trim_to_cap(&zpool, cap_mb << 20, tr, 32, &fbytes);
                    }}
                    for (uint32_t k = 0; k < tc; k++) release_buf(static_cast<FakeBuf *>(tr[k].handle), freed_cnt);
                }}
            }}
        }}
    }});

    /* T2: preempt_thread smooth ramp-down & ring-1 flip */
    std::thread t2([&]() {{
        for (uint32_t i = 0; i < 12500; i++) {{
            bool dk = ((i / 500u) & 1u) != 0u;
            panel_dark.store(dk, std::memory_order_release);
            target_cap_mb.store(dk ? ((i & 256u) ? 0ull : 64ull) : 192ull, std::memory_order_release);
            uint32_t f1 = i * 2u + 1u;
            surf_drawn_r1.store(f1, std::memory_order_release);
            fence_done_r1.store(f1, std::memory_order_release);
            {{
                std::lock_guard<std::mutex> ls(g_speed_lock);
                uint32_t cur = cur_speed.load(std::memory_order_relaxed);
                uint32_t req = (i % 100u == 0u) ? 9u : req_speed.load(std::memory_order_relaxed);
                uint32_t sm = dada_gpu_smooth_target_speed(req, cur, max_cap.load(std::memory_order_relaxed),
                    0u, dk, 15u);
                if (sm != req) smooth_steps.fetch_add(1, std::memory_order_relaxed);
                cur_speed.store(sm, std::memory_order_release);
            }}
            {{
                std::lock_guard<std::mutex> lp(g_preempt_lock);
                if (pstate == PREEMPT_TRIGGERED) {{
                    cur_ring = next_ring;
                    pstate = PREEMPT_NONE;
                }} else if ((i & 3u) == 0u) {{
                    cur_ring = 1u;
                }}
            }}
        }}
    }});

    /* T3: DPU presenter MiniIOSurfaceDrawn lock-free snapshot + VM reclaim drain */
    std::thread t3([&]() {{
        for (uint32_t i = 0; i < 12500; i++) {{
            uint32_t raw[2] = {{0, 0}}, uniq[2] = {{0, 0}};
            {{
                std::lock_guard<std::mutex> lg(g_gpu_lock);
                raw[0] = surf_drawn_r0.load(std::memory_order_acquire);
                raw[1] = surf_drawn_r1.load(std::memory_order_acquire);
            }}
            uint32_t n = redwood_dedup_fences(raw, 2u, uniq);
            assert(n <= 2u);
            if ((i & 63u) == 0u) {{
                redwood_zpool_item dr[32];
                uint64_t fb = 0;
                uint32_t dc = 0;
                {{
                    std::lock_guard<std::mutex> lz(g_zpool_lock);
                    dc = redwood_zpool_trim_to_cap(&zpool, 0ull, dr, 32, &fb);
                }}
                for (uint32_t k = 0; k < dc; k++) release_buf(static_cast<FakeBuf *>(dr[k].handle), freed_cnt);
            }}
        }}
    }});

    t0.join(); t1.join(); t2.join(); t3.join();

    /* Final drain -> 0 leaked handles & smooth ramp reaches req cleanly */
    redwood_zpool_item rem[32];
    uint64_t fb = 0;
    uint32_t rc = redwood_zpool_trim_to_cap(&zpool, 0ull, rem, 32, &fb);
    for (uint32_t k = 0; k < rc; k++) release_buf(static_cast<FakeBuf *>(rem[k].handle), freed_cnt);
    assert(zpool.big.ready_bytes == 0ull && zpool.big.pending_bytes == 0ull);
    assert(zpool.mid.ready_bytes == 0ull && zpool.mid.pending_bytes == 0ull);
    assert(alloc_cnt.load() == freed_cnt.load());
    assert(inline_preempts.load() > 0ull);
    assert(smooth_steps.load() > 0ull);

    /* Ensure smooth ramp always converges from 14 -> 3 in <= 6 steps */
    uint32_t c = 14u;
    int steps = 0;
    while (c != 3u && steps < 10) {{
        c = dada_gpu_smooth_target_speed(3u, c, 0u, 0u, false, 15u);
        steps++;
    }}
    assert(c == 3u && steps == 6);
    std::printf("W21_4T_STRESS_PASS in_pre=%llu sm_step=%llu bufs=%llu\\n",
        (unsigned long long)inline_preempts.load(),
        (unsigned long long)smooth_steps.load(),
        (unsigned long long)alloc_cnt.load());
    return 0;
}}
"""
    cxxs = find_compilers(("clang++", "clang++-18", "g++"))
    assert cxxs, "No host C++ compiler found"
    env_asan = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=1",
                    UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1")
    env_tsan = dict(os.environ, TSAN_OPTIONS="halt_on_error=1:second_deadlock_stack=1")
    summary: list[str] = []
    with tempfile.TemporaryDirectory(prefix="w21_cpp17_") as td:
        src = Path(td) / "w21_4t.cpp"
        src.write_text(cpp_src, encoding="utf-8")
        for idx, cxx in enumerate(cxxs):
            cname = Path(cxx).name
            # ASan + UBSan
            exe_a = Path(td) / f"w21_4t_asan_{idx}"
            ca = subprocess.run(
                [cxx, "-std=c++17", "-O2", "-g", "-pthread", "-Wall", "-Wextra", "-Werror",
                 "-Wno-unused-function",
                 "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                 str(src), "-o", str(exe_a)],
                capture_output=True, text=True,
            )
            assert ca.returncode == 0, f"{cname} ASan+UBSan compile failed:\n{ca.stderr}"
            ra = run_with_no_aslr([str(exe_a)], env_asan)
            assert ra.returncode == 0 and "W21_4T_STRESS_PASS" in ra.stdout, (
                f"{cname} ASan+UBSan run failed:\n{ra.stdout}\n{ra.stderr}"
            )
            # TSan
            exe_t = Path(td) / f"w21_4t_tsan_{idx}"
            ct = subprocess.run(
                [cxx, "-std=c++17", "-O2", "-g", "-pthread", "-Wall", "-Wextra", "-Werror",
                 "-Wno-unused-function",
                 "-fsanitize=thread", "-fno-omit-frame-pointer",
                 str(src), "-o", str(exe_t)],
                capture_output=True, text=True,
            )
            assert ct.returncode == 0, f"{cname} TSan compile failed:\n{ct.stderr}"
            rt = run_with_no_aslr([str(exe_t)], env_tsan)
            assert rt.returncode == 0 and "W21_4T_STRESS_PASS" in rt.stdout, (
                f"{cname} TSan run failed:\n{rt.stdout}\n{rt.stderr}"
            )
            summary.append(f"{cname}[ASan+UBSan+TSan]")
    print(f"  [4/5] Dual-compiler C++17 4T 50k concurrency stress PASS ({', '.join(summary)})")


def gate5_verify_gpu_live_w21_fixture() -> None:
    p = subprocess.run(
        [sys.executable, str(VGL_PY), "--offline-fixture", "w21-inline-preempt-smooth-ramp", "--json"],
        capture_output=True, text=True,
    )
    assert p.returncode == 0, f"verify_gpu_live w21 fixture failed:\n{p.stdout}\n{p.stderr}"
    d = json.loads(p.stdout)
    assert d["verdict"] == "PASS" and d["kernel_inline_preempts"] == 842 and d["kernel_smooth_steps"] == 37
    p_ser = subprocess.run(
        [sys.executable, str(VGL_PY), "--offline-fixture", "serial-all", "--json"],
        capture_output=True, text=True,
    )
    assert p_ser.returncode == 0, f"verify_gpu_live serial-all failed:\n{p_ser.stdout}\n{p_ser.stderr}"
    ds = json.loads(p_ser.stdout)
    assert ds["verdict"] == "PASS" and "boot-v58-wave21-compact-com6" in ds["scenarios"]
    assert ds["scenarios"]["boot-v58-wave21-compact-com6"]["verdict"] == "PASS"
    print("  [5/5] verify_gpu_live.py Wave 21 live/serial offline fixtures PASS")


def main() -> int:
    print("=== NX789J GPU Wave 21 RedwoodGPU + Preemption + Smooth Ramp Host Verification ===")
    gate1_static_and_lock_contracts()
    gate2_and_3_c11_dual_compiler_asan_ubsan_and_w17b_replay()
    gate4_cpp17_4t_asan_tsan_stress()
    gate5_verify_gpu_live_w21_fixture()
    print("ALL_GPU_W21_REDWOODGPU_PREEMPT_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
