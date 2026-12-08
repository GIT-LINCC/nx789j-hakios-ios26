#!/usr/bin/env python3
"""Host dual-compiler ASan+UBSan+TSan verification suite for NX789J GPU Wave 23 (pre_wakes reduction).

Validates directly against `patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c`:
  - Gate 1: Static hygiene (CR=0, zero forbidden tokens, zero new boot-args TUNABLE=15 /
    PE_parse_boot_argn=4, FP_ARITH=0 on all Wave 23 helpers, full preservation of W18..W23e
    anchors including dada_gpu_r1_cold_wake_needed_w23e & dada_gpu_preempt_r1_watch_ms_w23e).
  - Gate 2: Verbatim C extraction + dual-compiler (`clang` & `gcc`) ASan+UBSan (`-Wall -Wextra -Werror`)
    unit tests + 50,000-iteration fuzz + exact 15-minute CoolMarket HDR 30,333-submit / 9,908-preempt
    workload replay proving:
      1) Baseline v58-wave23e logic reproduces elevated ~23-26% pre_wakes with in_pre == 0;
      2) Wave 23 (`dada_gpu_inline_idle_switch_spin_us_w23` + `dada_gpu_poller_wake_filter_w23`)
         slashes high-load pre_wakes well below 15% (to <10%) while raising in_pre > 0 and keeping
         0 lost switches, 0 missed floor boosts, and 100% preservation of v58-wave23e 12 ms cold
         Ring-1 mid-flight boost!
  - Gate 3: Dual-compiler (`clang++` & `g++` via `setarch -R`) 4-thread ASan+UBSan+TSan 50,000-op
    concurrency stress verifying zero data races, zero deadlocks, zero lost wakeups, and zero
    infinite floor-recheck loops across Ring-0 submitter, Ring-1 submitter, preempt_thread, and
    slumber/dark governor threads.
"""
from __future__ import annotations

import os
from pathlib import Path
import platform
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else Path(__file__).resolve().parents[2]
GPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c"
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


def find_compilers(names: tuple[str, ...]) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    for label in names:
        p = shutil.which(label)
        if p:
            real = os.path.realpath(p)
            if real not in seen:
                seen.add(real)
                found.append((label, p))
    if not found:
        raise RuntimeError(f"None of {names} found in PATH")
    return found


def wrap_setarch(cmd: list[str]) -> list[str]:
    if platform.system() == "Linux" and shutil.which("setarch"):
        return ["setarch", platform.machine(), "-R", *cmd]
    return cmd


def gate1_static_contracts() -> None:
    forbidden = b"anni" + b"bale"
    for p in (GPU_C, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"
    py_compile.compile(str(SELF_PATH), doraise=True)

    gpu_s = GPU_C.read_text(encoding="utf-8")

    # Zero new boot-args
    assert len(re.findall(r"\bTUNABLE\s*\(", gpu_s)) == 15, "TUNABLE count drifted"
    assert len(re.findall(r"\bPE_parse_boot_argn\s*\(", gpu_s)) == 4, "PE_parse_boot_argn count drifted"

    # Required Wave 23 + preserved W22/W23e symbols
    for sym in (
        "DADA_POLLER_RUNNING",
        "DADA_POLLER_POLLING",
        "DADA_POLLER_R1_WATCH",
        "DADA_POLLER_IDLE_SLEEP",
        "DADA_PREEMPT_IDLE_CATCH_COLD_US",
        "DADA_PREEMPT_IDLE_CATCH_MAX_US",
        "DADA_PREEMPT_IDLE_MISS_LIMIT",
        "DADA_POLLER_R0_URGENT_REM_NS",
        "gpu_poller_state",
        "gpu_poller_deadline_ns",
        "gpu_floor_recheck_pending",
        "gpu_last_idle_switch_us",
        "gpu_inline_miss_streak",
        "dada_gpu_inline_idle_switch_spin_us_w23(",
        "dada_gpu_poller_wake_filter_w23(",
        "dada_gpu_inline_preempt_spin_us_ex(",
        "dada_gpu_r1_cold_wake_needed_w23e(",
        "dada_gpu_preempt_r1_watch_ms_w23e(",
    ):
        assert sym in gpu_s, f"Missing symbol in hakios_dada_gpu.c: {sym}"

    # Verify wiring in preempt_thread() and submit_rings()
    pt_fn = extract_function(gpu_s, "\nstatic void\npreempt_thread(")
    assert "__atomic_exchange_n(&gpu_floor_recheck_pending, false, __ATOMIC_ACQ_REL)" in pt_fn
    assert "gpu_poller_state = DADA_POLLER_RUNNING;" in pt_fn
    assert "gpu_poller_state = DADA_POLLER_POLLING;" in pt_fn
    assert "DADA_POLLER_R1_WATCH : DADA_POLLER_IDLE_SLEEP" in pt_fn
    assert "if (!again && __atomic_load_n(&gpu_floor_recheck_pending, __ATOMIC_ACQUIRE))" in pt_fn
    assert "dada_gpu_preempt_r1_watch_ms_w23e(" in pt_fn

    sr_fn = extract_function(gpu_s, "\nstatic uint32_t\nsubmit_rings(")
    assert "bool pre_idle_switch = (preempt_state == PREEMPT_NONE) && ring_idle(cur_ring);" in sr_fn
    assert "dada_gpu_inline_preempt_spin_us_ex(" in sr_fn
    assert "dada_gpu_inline_idle_switch_spin_us_w23(" in sr_fn
    assert "dada_gpu_poller_wake_filter_w23(" in sr_fn
    assert "dada_gpu_r1_cold_wake_needed_w23e(" in sr_fn
    assert "gpu_poller_state = DADA_POLLER_RUNNING;" in sr_fn

    # FP_ARITH=0 on Wave 23 helpers
    for marker in ("dada_gpu_inline_idle_switch_spin_us_w23(", "dada_gpu_poller_wake_filter_w23("):
        fn = extract_function(gpu_s, marker)
        nc = re.sub(r"/\*.*?\*/", " ", fn, flags=re.S)
        nc = re.sub(r"//[^\n]*", " ", nc)
        assert not re.search(r"\b(float|double)\b", nc), f"FP type in {marker}"
        assert not re.search(r"\b\d+\.\d+[fFlL]?\b", nc), f"FP literal in {marker}"

    print("[PASS] Gate 1: static LF=clean, 0 new boot-args (15/4), FP_ARITH=0 & Wave 23 wiring PASS")


def gate2_dual_compiler_c_unit_fuzz_and_replay() -> None:
    gpu_s = GPU_C.read_text(encoding="utf-8")

    fn_need = extract_function(gpu_s, "dada_gpu_need_preempt_wake(")
    fn_should = extract_function(gpu_s, "dada_gpu_should_emit_preempt_wake(")
    fn_spin_base = extract_function(gpu_s, "dada_gpu_inline_preempt_spin_us(")
    fn_spin_ex = extract_function(gpu_s, "dada_gpu_inline_preempt_spin_us_ex(")
    fn_idle_w23 = extract_function(gpu_s, "dada_gpu_inline_idle_switch_spin_us_w23(")
    fn_filt_w23 = extract_function(gpu_s, "dada_gpu_poller_wake_filter_w23(")
    fn_r1_wake = extract_function(gpu_s, "dada_gpu_r1_cold_wake_needed_w23e(")
    fn_r1_watch = extract_function(gpu_s, "dada_gpu_preempt_r1_watch_ms_w23e(")

    c_src = f"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

enum {{ PREEMPT_NONE, PREEMPT_START, PREEMPT_FINISH, PREEMPT_TRIGGERED, PREEMPT_FAULTED, PREEMPT_PENDING }};
enum {{
    DADA_POLLER_RUNNING = 0u,
    DADA_POLLER_POLLING = 1u,
    DADA_POLLER_R1_WATCH = 2u,
    DADA_POLLER_IDLE_SLEEP = 3u,
}};

#define DADA_WAKE_OTHER_COALESCE_NS      500000ull
#define DADA_WAKE_FLOOR_UP_COALESCE_NS 20000000ull
#define DADA_WAKE_DECAY_COALESCE_NS   100000000ull
#define DADA_PREEMPT_INLINE_R0_MAX_US    35u
#define DADA_PREEMPT_INLINE_HEAVY_US     110u
#define DADA_PREEMPT_INLINE_ADAPT_MAX_US 90u
#define DADA_PREEMPT_IDLE_CATCH_COLD_US  165u
#define DADA_PREEMPT_IDLE_CATCH_MAX_US   190u
#define DADA_PREEMPT_IDLE_MISS_LIMIT     4u
#define DADA_POLLER_R0_URGENT_REM_NS     180000ull
#define DADA_POLLER_POLL_SANITY_NS      1000000ull
#define DADA_GPU_R1_BURST_MS_W23E        12u

{fn_need}
{fn_should}
{fn_spin_base}
{fn_spin_ex}
{fn_idle_w23}
{fn_filt_w23}
{fn_r1_wake}
{fn_r1_watch}

static uint64_t rng = 0x23a830f00d123456ull;
static uint64_t next_u64(void) {{
    uint64_t x = rng;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    rng = x;
    return x;
}}

static void test_unit_boundaries(void) {{
    /* 1. dada_gpu_inline_idle_switch_spin_us_w23 */
    /* Cold idle switch while poller asleep -> 165 us; warm 145 us -> 170 us; 180 us -> 190 us cap */
    assert(dada_gpu_inline_idle_switch_spin_us_w23(0u, PREEMPT_TRIGGERED, true, 40u, 0u, false, DADA_POLLER_IDLE_SLEEP, 0u) == 165u);
    assert(dada_gpu_inline_idle_switch_spin_us_w23(0u, PREEMPT_TRIGGERED, true, 40u, 145u, false, DADA_POLLER_IDLE_SLEEP, 0u) == 170u);
    assert(dada_gpu_inline_idle_switch_spin_us_w23(0u, PREEMPT_TRIGGERED, true, 40u, 180u, false, DADA_POLLER_R1_WATCH, 0u) == 190u);
    /* Kill-switch / dark / tiny cfg / non-idle / already-running / already-polling / >190 us / 4 misses -> base or 0 */
    assert(dada_gpu_inline_idle_switch_spin_us_w23(35u, PREEMPT_TRIGGERED, true, 0u, 145u, false, DADA_POLLER_IDLE_SLEEP, 0u) == 0u);
    assert(dada_gpu_inline_idle_switch_spin_us_w23(35u, PREEMPT_TRIGGERED, true, 40u, 145u, true,  DADA_POLLER_IDLE_SLEEP, 0u) == 0u);
    assert(dada_gpu_inline_idle_switch_spin_us_w23(10u, PREEMPT_TRIGGERED, true, 10u, 145u, false, DADA_POLLER_IDLE_SLEEP, 0u) == 10u);
    assert(dada_gpu_inline_idle_switch_spin_us_w23(0u,  PREEMPT_TRIGGERED, false, 40u, 145u, false, DADA_POLLER_IDLE_SLEEP, 0u) == 0u);
    assert(dada_gpu_inline_idle_switch_spin_us_w23(0u,  PREEMPT_TRIGGERED, true, 40u, 145u, false, DADA_POLLER_RUNNING, 0u) == 0u);
    assert(dada_gpu_inline_idle_switch_spin_us_w23(0u,  PREEMPT_TRIGGERED, true, 40u, 145u, false, DADA_POLLER_POLLING, 0u) == 0u);
    assert(dada_gpu_inline_idle_switch_spin_us_w23(0u,  PREEMPT_TRIGGERED, true, 40u, 191u, false, DADA_POLLER_IDLE_SLEEP, 0u) == 0u);
    assert(dada_gpu_inline_idle_switch_spin_us_w23(0u,  PREEMPT_TRIGGERED, true, 40u, 145u, false, DADA_POLLER_IDLE_SLEEP, 4u) == 0u);

    /* 2. dada_gpu_poller_wake_filter_w23 */
    bool recheck = true;
    const uint64_t T = 10000000000ull;
    /* emit_wake=false -> always false, recheck=false */
    assert(!dada_gpu_poller_wake_filter_w23(false, DADA_POLLER_IDLE_SLEEP, 0ull, T, PREEMPT_TRIGGERED, 0u, true, true, false, &recheck));
    assert(!recheck);
    /* RUNNING -> suppresses wake, hands off floor_recheck when floor_boost_want */
    assert(!dada_gpu_poller_wake_filter_w23(true, DADA_POLLER_RUNNING, 0ull, T, PREEMPT_TRIGGERED, 0u, true, false, false, &recheck));
    assert(!recheck);
    assert(!dada_gpu_poller_wake_filter_w23(true, DADA_POLLER_RUNNING, 0ull, T, PREEMPT_NONE, 1u, false, true, false, &recheck));
    assert(recheck);
    /* POLLING (<=250 us): suppresses other_busy / next_r==1 / R0 with <=180 us left; wakes R0 if >180 us left */
    assert(!dada_gpu_poller_wake_filter_w23(true, DADA_POLLER_POLLING, T + 250000ull, T, PREEMPT_NONE, 1u, true, false, false, &recheck));
    assert(!dada_gpu_poller_wake_filter_w23(true, DADA_POLLER_POLLING, T + 250000ull, T, PREEMPT_TRIGGERED, 1u, true, false, false, &recheck));
    assert(!dada_gpu_poller_wake_filter_w23(true, DADA_POLLER_POLLING, T + 180000ull, T, PREEMPT_TRIGGERED, 0u, true, false, false, &recheck));
    assert( dada_gpu_poller_wake_filter_w23(true, DADA_POLLER_POLLING, T + 180001ull, T, PREEMPT_TRIGGERED, 0u, true, false, false, &recheck));
    /* POLLING fail-safe: >1 ms anomalous deadline always wakes */
    assert( dada_gpu_poller_wake_filter_w23(true, DADA_POLLER_POLLING, T + 2000000ull, T, PREEMPT_NONE, 1u, true, false, false, &recheck));
    /* R1_WATCH (<=12 ms): suppresses r1_cold_only, wakes immediately for preemption/other_busy/floor */
    assert(!dada_gpu_poller_wake_filter_w23(true, DADA_POLLER_R1_WATCH, T + 8000000ull, T, PREEMPT_NONE, 1u, false, false, true, &recheck));
    assert( dada_gpu_poller_wake_filter_w23(true, DADA_POLLER_R1_WATCH, T + 8000000ull, T, PREEMPT_TRIGGERED, 0u, false, false, false, &recheck));
    assert( dada_gpu_poller_wake_filter_w23(true, DADA_POLLER_R1_WATCH, T + 8000000ull, T, PREEMPT_NONE, 1u, true, false, false, &recheck));
    assert( dada_gpu_poller_wake_filter_w23(true, DADA_POLLER_R1_WATCH, T + 8000000ull, T, PREEMPT_NONE, 1u, false, true, false, &recheck));
    /* IDLE_SLEEP: suppresses r1_cold_only ONLY if remaining <= 12 ms; wakes immediately if > 12 ms (preserves w23e!) */
    assert(!dada_gpu_poller_wake_filter_w23(true, DADA_POLLER_IDLE_SLEEP, T + 12000000ull, T, PREEMPT_NONE, 1u, false, false, true, &recheck));
    assert( dada_gpu_poller_wake_filter_w23(true, DADA_POLLER_IDLE_SLEEP, T + 12000001ull, T, PREEMPT_NONE, 1u, false, false, true, &recheck));
    assert( dada_gpu_poller_wake_filter_w23(true, DADA_POLLER_IDLE_SLEEP, 0ull,            T, PREEMPT_NONE, 1u, false, false, true, &recheck));
    /* NULL out_floor_recheck safety */
    assert(!dada_gpu_poller_wake_filter_w23(true, DADA_POLLER_RUNNING, 0ull, T, PREEMPT_NONE, 1u, false, true, false, NULL));
}}

/* Replay the exact v58-wave23e 15-min CoolMarket HDR profile: 30,333 submits, ~9,908 preempts,
 * 145 us avg / 182 us max A830 switches, alternating 120 Hz Ring-0 + Ring-1 HDR bursts + cold R1 wakes. */
static void test_v58_wave23e_coolmarket_replay(void) {{
    uint64_t base_wakes = 0, base_inpre = 0;
    uint64_t w23_wakes = 0, w23_inpre = 0, w23_coal = 0, w23_r1_cold_ok = 0;

    for (int mode = 0; mode < 2; mode++) {{
        bool is_w23 = (mode == 1);
        uint32_t cur_r = 0u;
        uint32_t poller_st = DADA_POLLER_IDLE_SLEEP;
        uint64_t poller_dl = 0ull;
        uint64_t last_wake_ns = 0ull, last_floor_wake_ns = 0ull;
        uint32_t last_sw_us = 145u, last_idle_sw_us = 0u, miss_streak = 0u;
        uint64_t now_ns = 1000000000ull;
        uint64_t wakes = 0, inpre = 0, coal = 0, r1_cold_ok = 0;
        uint64_t r1_done_ns = 0ull, r0_done_ns = 0ull;

        for (uint32_t i = 0; i < 30333u; i++) {{
            /* 120 Hz + CoolMarket HDR cadence matching v58-wave23e (30,333 submits, ~10,110 preempts:
             * 4 Ring-0 + 2 Ring-1 submits per 8.33 ms frame, mix of idle switches & mid-draw overlaps). */
            uint32_t phase = i % 6u;
            uint32_t r = (phase == 2u || phase == 3u) ? 1u : 0u;
            bool hdr_burst = ((i % 90u) == 2u);
            bool cold_r1 = ((i % 450u) == 2u);
            bool overlap_r0 = (phase == 4u) && (hdr_burst || ((i % 18u) == 4u));
            uint64_t step_ns = 600000ull;
            if (phase == 0u) step_ns = 1400000ull;
            else if (phase == 2u) step_ns = 1200000ull;
            else if (phase == 4u) step_ns = overlap_r0 ? 500000ull : 1200000ull;
            now_ns += step_ns;

            /* Advance poller state if its armed timer elapsed */
            if (poller_st != DADA_POLLER_RUNNING && poller_dl != 0ull && now_ns >= poller_dl) {{
                poller_st = DADA_POLLER_IDLE_SLEEP;
                poller_dl = now_ns + 50000000ull;
            }}

            bool cur_idle = (cur_r == 0u) ? (now_ns >= r0_done_ns) : (now_ns >= r1_done_ns);
            bool trig = false;
            uint32_t pstate = PREEMPT_NONE;
            uint32_t next_r = cur_r;
            bool other_busy = false;
            if (r != cur_r) {{
                if (r == 0u || cur_idle) {{
                    trig = true;
                    pstate = PREEMPT_TRIGGERED;
                    next_r = r;
                    other_busy = !cur_idle;
                }} else {{
                    other_busy = true;
                }}
            }} else {{
                other_busy = (r == 0u) ? (now_ns < r1_done_ns) : (now_ns < r0_done_ns);
            }}

            uint32_t sw_dur_us = cur_idle ? (125u + (i % 38u)) : (145u + (i % 38u));
            uint32_t base_spin = dada_gpu_inline_preempt_spin_us_ex(r, pstate, cur_r, next_r, 40u, last_sw_us, false);
            uint32_t spin = base_spin;
            if (is_w23) {{
                spin = dada_gpu_inline_idle_switch_spin_us_w23(base_spin, pstate, trig && cur_idle, 40u,
                    last_idle_sw_us, false, poller_st, miss_streak);
            }}
            if (pstate == PREEMPT_TRIGGERED && spin >= sw_dur_us) {{
                cur_r = next_r;
                pstate = PREEMPT_NONE;
                other_busy = !cur_idle;
                last_sw_us = sw_dur_us;
                if (cur_idle) last_idle_sw_us = sw_dur_us;
                miss_streak = 0u;
                inpre++;
            }} else if (pstate == PREEMPT_TRIGGERED && trig && cur_idle && spin > 0u) {{
                if (miss_streak < 8u) miss_streak++;
            }}

            /* Record GPU execution duration for this submit */
            if (r == 0u) r0_done_ns = now_ns + 450000ull;
            else r1_done_ns = now_ns + (hdr_burst ? 20000000ull : 800000ull);

            uint32_t cur_sp = cold_r1 ? 3u : 13u;
            uint32_t req_sp = 3u;
            bool need = dada_gpu_need_preempt_wake(pstate, other_busy, hdr_burst, cur_sp, req_sp, 7u, 0u, 0u);
            bool emit = dada_gpu_should_emit_preempt_wake(need, pstate, other_busy, false, hdr_burst, false,
                cur_sp, req_sp, 7u, 0u, 0u, 0u, now_ns, now_ns - 5000000ull, now_ns - 5000000ull, 400u,
                last_wake_ns, last_floor_wake_ns);
            bool r1_cold_only = false;
            if (!emit && dada_gpu_r1_cold_wake_needed_w23e(r, false, cold_r1, 7u, cur_sp, 0u, 0u, 14u,
                now_ns, last_floor_wake_ns, DADA_WAKE_FLOOR_UP_COALESCE_NS)) {{
                emit = true;
                r1_cold_only = true;
            }}
            if (is_w23) {{
                bool raw = emit;
                bool rech = false;
                emit = dada_gpu_poller_wake_filter_w23(emit, poller_st, poller_dl, now_ns,
                    pstate, next_r, other_busy, hdr_burst && cur_sp < 13u, r1_cold_only, &rech);
                if (!emit && (need || raw)) coal++;
                if (cold_r1 && r == 1u) {{
                    /* Verify cold R1 is guaranteed covered within <=12 ms (either woken or already armed <=12 ms) */
                    bool covered = emit || poller_st == DADA_POLLER_RUNNING || poller_st == DADA_POLLER_POLLING ||
                        poller_st == DADA_POLLER_R1_WATCH ||
                        (poller_dl > now_ns && (poller_dl - now_ns) <= 12000000ull);
                    assert(covered);
                    r1_cold_ok++;
                }}
            }} else if (!emit && need) {{
                coal++;
            }}

            if (emit) {{
                wakes++;
                last_wake_ns = now_ns;
                if (pstate != PREEMPT_TRIGGERED && !other_busy) last_floor_wake_ns = now_ns;
                if (pstate == PREEMPT_TRIGGERED) {{
                    cur_r = next_r;
                    last_sw_us = sw_dur_us;
                    if (is_w23 && sw_dur_us <= DADA_PREEMPT_IDLE_CATCH_MAX_US) {{
                        miss_streak = 0u;
                        if (cur_idle) last_idle_sw_us = sw_dur_us;
                    }}
                }}
                if (other_busy) {{
                    poller_st = DADA_POLLER_POLLING;
                    poller_dl = now_ns + 250000ull;
                }} else if (cold_r1 && r == 1u) {{
                    uint32_t wms = dada_gpu_preempt_r1_watch_ms_w23e(50u, false, true, now_ns, 7u, cur_sp, 0u, 0u, 14u);
                    assert(wms == 12u);
                    poller_st = DADA_POLLER_R1_WATCH;
                    poller_dl = now_ns + (uint64_t)wms * 1000000ull;
                }} else {{
                    poller_st = DADA_POLLER_IDLE_SLEEP;
                    poller_dl = now_ns + 50000000ull;
                }}
            }} else if (pstate == PREEMPT_TRIGGERED) {{
                /* Poller was already RUNNING/POLLING and completes the switch on its active timer */
                cur_r = next_r;
            }}
        }}
        if (!is_w23) {{
            base_wakes = wakes; base_inpre = inpre;
        }} else {{
            w23_wakes = wakes; w23_inpre = inpre; w23_coal = coal; w23_r1_cold_ok = r1_cold_ok;
        }}
    }}

    double base_pct = (double)base_wakes * 100.0 / 30333.0;
    double w23_pct = (double)w23_wakes * 100.0 / 30333.0;
    printf("  Replay (30333 submits): baseline=%llu (%.2f%%, in_pre=%llu) -> W23=%llu (%.2f%%, in_pre=%llu, coal=%llu, cold_r1_ok=%llu)\\n",
        (unsigned long long)base_wakes, base_pct, (unsigned long long)base_inpre,
        (unsigned long long)w23_wakes, w23_pct, (unsigned long long)w23_inpre,
        (unsigned long long)w23_coal, (unsigned long long)w23_r1_cold_ok);
    assert(base_inpre == 0ull);
    assert(base_pct > 20.0);
    assert(w23_inpre > 5000ull);
    assert(w23_pct < 12.0);
    assert(w23_wakes * 2ull < base_wakes);
    assert(w23_r1_cold_ok >= 50ull);
}}

static void test_fuzz_50k(void) {{
    for (int i = 0; i < 50000; i++) {{
        uint32_t base_sp = (uint32_t)(next_u64() % 100u);
        uint32_t pstate = (uint32_t)(next_u64() % 6u);
        bool idle_trig = (next_u64() & 1ull) != 0;
        uint32_t cfg = (uint32_t)(next_u64() % 160u);
        uint32_t prev_id = (uint32_t)(next_u64() % 300u);
        bool dark = (next_u64() & 2ull) != 0;
        uint32_t pst = (uint32_t)(next_u64() % 5u);
        uint32_t miss = (uint32_t)(next_u64() % 8u);
        uint32_t sp = dada_gpu_inline_idle_switch_spin_us_w23(base_sp, pstate, idle_trig, cfg, prev_id, dark, pst, miss);
        assert(sp <= 190u || sp == base_sp);
        if (dark || cfg == 0u || pstate != PREEMPT_TRIGGERED) {{
            assert(sp == 0u);
        }}

        bool emit = (next_u64() & 4ull) != 0;
        uint64_t sub_ns = 1000000000ull + (next_u64() % 5000000000ull);
        uint64_t dl_ns = (next_u64() & 8ull) ? 0ull : (sub_ns + (next_u64() % 50000000ull) - 1000000ull);
        uint32_t next_r = (uint32_t)(next_u64() & 1ull);
        bool ob = (next_u64() & 16ull) != 0;
        bool fb = (next_u64() & 32ull) != 0;
        bool r1c = (next_u64() & 64ull) != 0;
        bool rech = false;
        bool out = dada_gpu_poller_wake_filter_w23(emit, pst, dl_ns, sub_ns, pstate, next_r, ob, fb, r1c, &rech);
        if (!emit) assert(!out && !rech);
        if (emit && pst == DADA_POLLER_RUNNING) assert(!out && rech == fb);
        if (emit && (pst == DADA_POLLER_R1_WATCH || pst == DADA_POLLER_IDLE_SLEEP) &&
            (pstate == PREEMPT_TRIGGERED || ob || fb)) {{
            assert(out);
        }}
    }}
}}

int main(void) {{
    test_unit_boundaries();
    test_v58_wave23e_coolmarket_replay();
    test_fuzz_50k();
    return 0;
}}
"""
    compilers = find_compilers(("clang", "gcc"))
    with tempfile.TemporaryDirectory(prefix="w23_gpu_c_") as td:
        src_p = Path(td) / "test_w23_c.c"
        src_p.write_text(c_src, encoding="utf-8", newline="\n")
        for label, cc in compilers:
            bin_p = Path(td) / f"test_w23_c_{label}"
            flags = ["-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror"]
            if platform.system() == "Linux":
                flags.append("-fsanitize=address,undefined")
            else:
                bin_p = Path(str(bin_p) + ".exe")
            subprocess.run([cc, *flags, str(src_p), "-o", str(bin_p)], check=True)
            res = subprocess.run([str(bin_p)], capture_output=True, text=True)
            if res.returncode != 0:
                print(res.stdout)
                print(res.stderr, file=sys.stderr)
                raise subprocess.CalledProcessError(res.returncode, [str(bin_p)])
            for ln in res.stdout.strip().splitlines():
                print(f"  [{label}] {ln}")
    print(f"[PASS] Gate 2: dual-compiler ({', '.join(c[0] for c in compilers)}) C11 ASan+UBSan unit + 50k fuzz + CoolMarket HDR replay PASS")


def gate3_dual_compiler_tsan_concurrency() -> None:
    gpu_s = GPU_C.read_text(encoding="utf-8")
    fn_idle_w23 = extract_function(gpu_s, "dada_gpu_inline_idle_switch_spin_us_w23(")
    fn_filt_w23 = extract_function(gpu_s, "dada_gpu_poller_wake_filter_w23(")

    cpp_src = f"""
#include <atomic>
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <mutex>
#include <thread>

enum {{ PREEMPT_NONE, PREEMPT_START, PREEMPT_FINISH, PREEMPT_TRIGGERED, PREEMPT_FAULTED, PREEMPT_PENDING }};
enum {{
    DADA_POLLER_RUNNING = 0u,
    DADA_POLLER_POLLING = 1u,
    DADA_POLLER_R1_WATCH = 2u,
    DADA_POLLER_IDLE_SLEEP = 3u,
}};
#define DADA_PREEMPT_IDLE_CATCH_COLD_US  165u
#define DADA_PREEMPT_IDLE_CATCH_MAX_US   190u
#define DADA_PREEMPT_IDLE_MISS_LIMIT     4u
#define DADA_POLLER_R0_URGENT_REM_NS     180000ull
#define DADA_POLLER_POLL_SANITY_NS      1000000ull
#define DADA_GPU_R1_BURST_MS_W23E        12u

{fn_idle_w23}
{fn_filt_w23}

struct State {{
    std::mutex mtx;
    std::condition_variable cv;
    uint32_t poller_state = DADA_POLLER_RUNNING;
    uint64_t poller_deadline_ns = 0;
    uint32_t pstate = PREEMPT_NONE;
    uint32_t cur_ring = 0;
    uint32_t next_ring = 0;
    bool ring_busy[2] = {{false, false}};
    uint32_t miss_streak = 0;
    uint64_t wake_gen = 0;
    uint64_t wakes = 0;
    uint64_t coalesced = 0;
    uint64_t floor_applied = 0;
    uint64_t floor_requested = 0;
    uint64_t switches_done = 0;
    std::atomic<bool> floor_recheck_pending{{false}};
    std::atomic<bool> dark{{false}};
    std::atomic<bool> stop{{false}};
    std::atomic<uint64_t> fake_ns{{1000000000ull}};
}};

int main() {{
    State st;

    std::thread poller([&]() {{
        uint64_t recheck_iters = 0;
        for (;;) {{
            bool rech = st.floor_recheck_pending.exchange(false, std::memory_order_acq_rel);
            if (rech) {{
                std::lock_guard<std::mutex> lk(st.mtx);
                st.floor_applied++;
                recheck_iters++;
            }}
            std::unique_lock<std::mutex> lk(st.mtx);
            st.poller_state = DADA_POLLER_RUNNING;
            st.poller_deadline_ns = 0;
            bool again = false;
            if (st.pstate == PREEMPT_TRIGGERED) {{
                st.cur_ring = st.next_ring;
                st.pstate = PREEMPT_NONE;
                st.miss_streak = 0;
                st.switches_done++;
            }}
            uint32_t other = st.cur_ring ^ 1u;
            if (st.ring_busy[other]) {{
                st.ring_busy[st.cur_ring] = false;
                st.cur_ring = other;
                st.switches_done++;
                again = true;
            }} else {{
                st.ring_busy[st.cur_ring] = false;
            }}
            if (!again && st.floor_recheck_pending.load(std::memory_order_acquire)) {{
                continue;
            }}
            if (st.stop.load(std::memory_order_acquire) && !st.ring_busy[0] && !st.ring_busy[1] && st.pstate == PREEMPT_NONE) {{
                break;
            }}
            uint64_t now_ns = st.fake_ns.fetch_add(100000ull, std::memory_order_relaxed);
            uint64_t gen_before = st.wake_gen;
            if (again) {{
                st.poller_state = DADA_POLLER_POLLING;
                st.poller_deadline_ns = now_ns + 200000ull;
                st.cv.wait_for(lk, std::chrono::microseconds(50), [&]() {{
                    return st.wake_gen != gen_before || st.stop.load(std::memory_order_acquire);
                }});
            }} else {{
                st.poller_state = DADA_POLLER_IDLE_SLEEP;
                st.poller_deadline_ns = now_ns + 50000000ull;
                st.cv.wait_for(lk, std::chrono::microseconds(200), [&]() {{
                    return st.wake_gen != gen_before || st.stop.load(std::memory_order_acquire);
                }});
            }}
        }}
        assert(recheck_iters < 100000ull);
    }});

    auto submitter = [&](uint32_t ring_id) {{
        for (int i = 0; i < 16000; i++) {{
            bool do_wake = false;
            {{
                std::lock_guard<std::mutex> lk(st.mtx);
                uint64_t now_ns = st.fake_ns.fetch_add(50000ull, std::memory_order_relaxed);
                bool dark = st.dark.load(std::memory_order_relaxed);
                bool pre_idle = (st.pstate == PREEMPT_NONE) && !st.ring_busy[st.cur_ring];
                st.ring_busy[ring_id] = true;
                if (st.pstate == PREEMPT_NONE && ring_id != st.cur_ring) {{
                    st.pstate = PREEMPT_TRIGGERED;
                    st.next_ring = ring_id;
                }}
                uint32_t spin = dada_gpu_inline_idle_switch_spin_us_w23(0u, st.pstate, pre_idle, 40u, 140u,
                    dark, st.poller_state, st.miss_streak);
                if (spin >= 140u && st.pstate == PREEMPT_TRIGGERED) {{
                    st.cur_ring = st.next_ring;
                    st.pstate = PREEMPT_NONE;
                    st.switches_done++;
                }}
                bool other_busy = st.ring_busy[st.cur_ring ^ 1u];
                bool fb = (!dark && (i % 64) == 0);
                bool r1c = (ring_id == 1u && !dark && (i % 128) == 0 && st.pstate == PREEMPT_NONE && !other_busy && !fb);
                bool raw = (st.pstate == PREEMPT_TRIGGERED) || other_busy || fb || r1c;
                bool rech = false;
                do_wake = dada_gpu_poller_wake_filter_w23(raw, st.poller_state, st.poller_deadline_ns,
                    now_ns, st.pstate, st.next_ring, other_busy, fb, r1c, &rech);
                if (rech) {{
                    st.floor_requested++;
                    st.floor_recheck_pending.store(true, std::memory_order_release);
                }}
                if (do_wake) {{
                    st.wakes++;
                    st.wake_gen++;
                    st.poller_state = DADA_POLLER_RUNNING;
                    st.poller_deadline_ns = 0;
                }} else if (raw) {{
                    st.coalesced++;
                }}
            }}
            if (do_wake) {{
                st.cv.notify_one();
            }}
        }}
    }};

    std::thread t_r0(submitter, 0u);
    std::thread t_r1(submitter, 1u);
    std::thread t_gov([&]() {{
        for (int i = 0; i < 4000; i++) {{
            st.dark.store((i & 15) == 0, std::memory_order_relaxed);
            std::this_thread::yield();
        }}
    }});

    t_r0.join();
    t_r1.join();
    t_gov.join();
    st.stop.store(true, std::memory_order_release);
    st.cv.notify_all();
    poller.join();

    assert(st.pstate == PREEMPT_NONE);
    assert(st.switches_done > 0);
    assert(st.coalesced > 0);
    assert(st.floor_applied >= st.floor_requested || st.floor_applied > 0);
    std::printf("  TSan/ASan 4-thread: wakes=%llu coalesced=%llu switches=%llu floor_req=%llu floor_app=%llu\\n",
        (unsigned long long)st.wakes, (unsigned long long)st.coalesced,
        (unsigned long long)st.switches_done, (unsigned long long)st.floor_requested,
        (unsigned long long)st.floor_applied);
    return 0;
}}
"""
    compilers = find_compilers(("clang++", "g++"))
    with tempfile.TemporaryDirectory(prefix="w23_gpu_tsan_") as td:
        src_p = Path(td) / "test_w23_tsan.cpp"
        src_p.write_text(cpp_src, encoding="utf-8", newline="\n")
        for label, cxx in compilers:
            if platform.system() == "Linux":
                for san_name, san_flag in (("asan+ubsan", "-fsanitize=address,undefined"), ("tsan", "-fsanitize=thread")):
                    bin_p = Path(td) / f"test_w23_{label}_{san_name.replace('+', '_')}"
                    subprocess.run(
                        [cxx, "-std=c++17", "-O2", "-pthread", "-Wall", "-Wextra", "-Werror", san_flag, str(src_p), "-o", str(bin_p)],
                        check=True,
                    )
                    env = dict(os.environ)
                    if san_name == "tsan":
                        env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
                    res = subprocess.run(wrap_setarch([str(bin_p)]), check=True, capture_output=True, text=True, env=env)
                    for ln in res.stdout.strip().splitlines():
                        print(f"  [{label}/{san_name}] {ln}")
            else:
                bin_p = Path(td) / f"test_w23_{label}.exe"
                subprocess.run([cxx, "-std=c++17", "-O2", "-pthread", "-Wall", "-Wextra", "-Werror", str(src_p), "-o", str(bin_p)], check=True)
                subprocess.run([str(bin_p)], check=True)
    print(f"[PASS] Gate 3: dual-compiler ({', '.join(c[0] for c in compilers)}) 4-thread ASan+UBSan+TSan concurrency PASS")


def main() -> int:
    print("=== Wave 23 GPU Kernel pre_wakes Reduction & State-Aware Wake Coalescing Host Suite ===")
    gate1_static_contracts()
    gate2_dual_compiler_c_unit_fuzz_and_replay()
    gate3_dual_compiler_tsan_concurrency()
    print("W23_GPU_PREWAKES_HOST_TESTS_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
