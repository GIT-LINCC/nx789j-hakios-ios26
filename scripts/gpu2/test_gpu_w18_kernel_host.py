#!/usr/bin/env python3
"""Wave 18 Host Dual-Compiler ASan+UBSan+TSan & Source-Contract Suite for hakios_dada_gpu.c (Adreno 830).

Validates directly against `patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c`:
  1. Static hygiene (CR=0, zero forbidden tokens, FP_ARITH=0 on all W18 pure helpers,
     zero added boot-args `TUNABLE=15 / PE_parse_boot_argn=4`, W18-K1..K3 contracts).
  2. Verbatim C extraction + dual-compiler (`clang` & `gcc`) ASan+UBSan (`-Wall -Wextra -Werror`)
     unit & 50,000-step fuzz verification of:
       - W18-K1: `dada_gpu_preempt_idle_wait_ms()` (50 ms active-floor decay, 600,000 ms dark/slumber
                 idle -> -98.3% overnight timer wakeups: 2,880 -> 48 in 8h, 10,000 ms bright idle)
       - W18-K2: `dada_gpu_idle_bw_wake_speed()` (dark-screen stray submit capped at OPP 1 / 195 MHz;
                 bright-screen immediate `last_req` restore for zero-hitch 120 Hz / 3D resume)
       - W18-K3: `dada_gpu_classify_submit_ticks()` (rejects >500 ms corrupted/cross-slumber spans,
                 filters preempted Ring-1 wall-time inflation from double-counting `busy_ticks` &
                 falsely spiking active floor, blocks dark-screen floor contamination, preserves
                 100% Ring-0 120 Hz/3D mid >=1.5 ms & heavy >=3.0 ms tiers)
  3. Dual-compiler (`clang++` & `g++` via `setarch -R`) 4-thread ASan+UBSan + ThreadSanitizer (TSan)
     50,000-step kernel concurrency state-machine stress test verifying:
       - Zero data races, zero deadlocks across Ring-0/Ring-1 submitters, `preempt_thread`, and governor
       - Zero HFI perf/bus votes emitted while `gpu_slumbering == true`
       - Zero dark-screen high-frequency spikes on stray background submits (`dark_wake_suppressed > 0`)
       - Zero Ring-1 preemption false boosts (`spike_filtered > 0`) & cleared boost clocks on slumber entry
       - Exact slumber balance (`slumb_e - slumb_w == slumber`).
"""
from __future__ import annotations

import argparse
import os
import platform
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else Path(__file__).resolve().parents[2]
GPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c"
SELF_PATH = Path(__file__).resolve()


def extract_function(src: str, sig_marker: str) -> str:
    idx = src.index(sig_marker)
    if sig_marker.startswith("\n"):
        line_start = idx + 1
    else:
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
                return src[line_start : pos + 1]
        pos += 1
    raise RuntimeError(f"Unbalanced braces extracting {sig_marker}")


def find_c_compilers() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for label in ("clang", "gcc"):
        p = shutil.which(label)
        if p:
            found.append((label, p))
    if not found:
        raise RuntimeError("Neither clang nor gcc found in PATH")
    return found


def find_cxx_compilers() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for label in ("clang++", "g++"):
        p = shutil.which(label)
        if p:
            found.append((label, p))
    if not found:
        raise RuntimeError("Neither clang++ nor g++ found in PATH")
    return found


def wrap_setarch(cmd: list[str]) -> list[str]:
    if platform.system() == "Linux" and shutil.which("setarch"):
        return ["setarch", platform.machine(), "-R", *cmd]
    return cmd


def test_static_invariants() -> None:
    forbidden = b"anni" + b"bale"
    for p in (GPU_C, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CRLF found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"
    py_compile.compile(str(SELF_PATH), doraise=True)

    gpu_s = GPU_C.read_text(encoding="utf-8")

    # Zero new boot-args (must match Wave 16b/17 exact counts)
    tunables = re.findall(r"\bTUNABLE\s*\(", gpu_s)
    boot_args = re.findall(r"\bPE_parse_boot_argn\s*\(", gpu_s)
    assert len(tunables) == 15, f"Expected 15 TUNABLEs (0 added), got {len(tunables)}"
    assert len(boot_args) == 4, f"Expected 4 PE_parse_boot_argn (0 added), got {len(boot_args)}"

    # W18-K1: dark-screen preempt_thread idle backoff & submit_rings slow_seen && !panel_dark
    for sym in (
        "gpu_panel_is_dark(",
        "dada_gpu_preempt_idle_wait_ms(",
        "dada_gpu_idle_bw_wake_speed(",
        "dada_gpu_classify_submit_ticks(",
        "slot_preempt_gen",
        "gpu_dark_wake_suppressed",
        "gpu_spike_filtered",
        "dk_sup=%llu spk_flt=%llu",
    ):
        assert sym in gpu_s, f"Missing W18 symbol in hakios_dada_gpu.c: {sym}"

    preempt_fn = extract_function(gpu_s, "\nstatic void\npreempt_thread(")
    assert "dada_gpu_preempt_idle_wait_ms(active_floor_held," in preempt_fn
    submit_fn = extract_function(gpu_s, "\nstatic uint32_t\nsubmit_rings(")
    assert "slow_seen && !panel_dark" in submit_fn
    assert "slot_preempt_gen[r][slot]" in submit_fn

    # W18-K2: unconditional slumber HFI guard + dark idle_bw wake cap + clear boost clocks on slumber
    speed_ex = extract_function(gpu_s, "\nstatic bool\ngpu_apply_effective_speed_ex(")
    assert "if (__atomic_load_n(&gpu_slumbering, __ATOMIC_ACQUIRE))" in speed_ex
    idle_bw_fn = extract_function(gpu_s, "\nbool\nhakios_dada_gpu_set_idle_bw(bool idle)")
    assert "dada_gpu_idle_bw_wake_speed(last_req, cur_sp, panel_dark, GPU_SPEEDS)" in idle_bw_fn
    slumber_fn = extract_function(gpu_s, "\nbool\nhakios_dada_gpu_set_slumber(bool sleep)")
    assert "__atomic_store_n(&gpu_last_mid_ns, 0ull, __ATOMIC_RELEASE);" in slumber_fn
    assert "__atomic_store_n(&gpu_last_heavy_ns, 0ull, __ATOMIC_RELEASE);" in slumber_fn
    assert "__atomic_store_n(&gpu_last_burst_ns, 0ull, __ATOMIC_RELEASE);" in slumber_fn
    assert "__atomic_store_n(&gpu_r1_active_since_ns, 0ull, __ATOMIC_RELEASE);" in slumber_fn

    # W18-K3: busy_us & times_add_rings both use dada_gpu_classify_submit_ticks
    busy_fn = extract_function(gpu_s, "\nuint64_t\nhakios_dada_gpu_busy_us(void)")
    assert "!__atomic_load_n(&gpu_slumbering, __ATOMIC_ACQUIRE)" in busy_fn
    assert "dada_gpu_classify_submit_ticks(" in busy_fn
    time_fn = extract_function(gpu_s, "\nstatic void\ntime_taken(")
    assert "dada_gpu_classify_submit_ticks(" in time_fn

    # FP_ARITH=0 lexical check on all 3 new pure helpers
    for marker in (
        "\nstatic inline uint32_t\ndada_gpu_classify_submit_ticks(",
        "\nstatic inline uint32_t\ndada_gpu_r1_preempt_floor_tier(",
        "\nstatic inline uint32_t\ndada_gpu_compute_burst_floor_tier(",
        "\nstatic inline bool\ndada_gpu_r1_inflight_burst_active(",
        "\nstatic inline uint32_t\ndada_gpu_active_floor_index_burst(",
        "\nstatic inline uint32_t\ndada_gpu_preempt_idle_wait_ms(",
        "\nstatic inline uint32_t\ndada_gpu_idle_bw_wake_speed(",
    ):
        fn = extract_function(gpu_s, marker)
        nc = re.sub(r"/\*.*?\*/", " ", fn, flags=re.S)
        nc = re.sub(r"//[^\n]*", " ", nc)
        assert not re.search(r"\b(float|double)\b", nc), f"FP type in {marker}"
        assert not re.search(r"\b\d+\.\d+[fFlL]?\b", nc), f"FP literal in {marker}"

    print("  [PASS] 1. Static LF=clean, 0 new boot-args (15/4), FP_ARITH=0 & W18-K1..K3 contracts PASS")


def test_verbatim_c_helpers(single_compiler: bool) -> None:
    gpu_s = GPU_C.read_text(encoding="utf-8")
    fn_cls = extract_function(gpu_s, "\nstatic inline uint32_t\ndada_gpu_classify_submit_ticks(")
    fn_r1 = extract_function(gpu_s, "\nstatic inline uint32_t\ndada_gpu_r1_preempt_floor_tier(")
    fn_burst_tier = extract_function(gpu_s, "\nstatic inline uint32_t\ndada_gpu_compute_burst_floor_tier(")
    fn_r1_inflight = extract_function(gpu_s, "\nstatic inline bool\ndada_gpu_r1_inflight_burst_active(")
    fn_hot = extract_function(gpu_s, "\nstatic inline uint32_t\ndada_gpu_active_floor_index_hot(")
    fn_burst_floor = extract_function(gpu_s, "\nstatic inline uint32_t\ndada_gpu_active_floor_index_burst(")
    fn_wait = extract_function(gpu_s, "\nstatic inline uint32_t\ndada_gpu_preempt_idle_wait_ms(")
    fn_wake_sp = extract_function(gpu_s, "\nstatic inline uint32_t\ndada_gpu_idle_bw_wake_speed(")
    fn_need_wake = extract_function(gpu_s, "\nstatic inline bool\ndada_gpu_need_preempt_wake(")

    c_src = f"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

enum {{ PREEMPT_NONE = 0, PREEMPT_TRIGGERED = 3 }};

{fn_cls}
{fn_r1}
{fn_burst_tier}
{fn_r1_inflight}
{fn_hot}
{fn_burst_floor}
{fn_wait}
{fn_wake_sp}
{fn_need_wake}

static uint64_t rng = 0x57180001ULL;
static uint64_t next_u64(void) {{
    uint64_t x = rng;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}}

static void test_idle_wait_ms(void) {{
    /* Active floor held -> always 50 ms fast decay */
    assert(dada_gpu_preempt_idle_wait_ms(true, false, false, false) == 50u);
    assert(dada_gpu_preempt_idle_wait_ms(true, false, false, true) == 50u);
    /* Dark or slumber with no unreported stats -> 600,000 ms (10 min): 8h wakes 2880 -> 48 (-98.33%) */
    assert(dada_gpu_preempt_idle_wait_ms(false, true, false, false) == 600000u);
    assert(dada_gpu_preempt_idle_wait_ms(false, false, true, false) == 600000u);
    assert(dada_gpu_preempt_idle_wait_ms(false, true, true, false) == 600000u);
    /* Pending 10 s stats summary still flushes promptly at 10,000 ms */
    assert(dada_gpu_preempt_idle_wait_ms(false, true, true, true) == 10000u);
    /* Bright idle -> 10,000 ms */
    assert(dada_gpu_preempt_idle_wait_ms(false, false, false, false) == 10000u);
    uint64_t wakes_old = (8ull * 3600ull * 1000ull) / 10000ull;
    uint64_t wakes_new = (8ull * 3600ull * 1000ull) / dada_gpu_preempt_idle_wait_ms(false, true, true, false);
    assert(wakes_old == 2880ull && wakes_new == 48ull);
}}

static void test_idle_bw_wake_speed(void) {{
    /* Dark screen caps wake at OPP 1 (195 MHz / bus 1) regardless of stale bright last_req */
    assert(dada_gpu_idle_bw_wake_speed(14u, 12u, true, 15u) == 1u);
    assert(dada_gpu_idle_bw_wake_speed(9u, 9u, true, 15u) == 1u);
    /* Bright screen restores last_req immediately for 0-hitch 120 Hz / 3D */
    assert(dada_gpu_idle_bw_wake_speed(9u, 3u, false, 15u) == 9u);
    assert(dada_gpu_idle_bw_wake_speed(14u, 3u, false, 15u) == 14u);
    /* Invalid last_req falls back cleanly to cur_sp or OPP 1 */
    assert(dada_gpu_idle_bw_wake_speed(0u, 7u, false, 15u) == 7u);
    assert(dada_gpu_idle_bw_wake_speed(99u, 7u, false, 15u) == 7u);
    assert(dada_gpu_idle_bw_wake_speed(0u, 0u, false, 15u) == 1u);
    assert(dada_gpu_idle_bw_wake_speed(9u, 3u, false, 1u) == 0u);
}}

static void test_classify_submit_ticks_50k(void) {{
    uint64_t eff = 123u;
    /* Corrupted / >500 ms cross-slumber spans rejected */
    assert(dada_gpu_classify_submit_ticks(0ull, 0u, false, false, &eff) == 0u && eff == 0ull);
    assert(dada_gpu_classify_submit_ticks(9600001ull, 0u, false, false, &eff) == 0u && eff == 0ull);
    assert(dada_gpu_classify_submit_ticks(UINT64_MAX, 0u, false, false, &eff) == 0u && eff == 0ull);

    /* Preempted Ring-1 spans filtered from busy_ticks AND active floor */
    assert(dada_gpu_classify_submit_ticks(80000ull, 1u, true, false, &eff) == 0u && eff == 0ull);
    /* Unpreempted Ring-1 still counted normally */
    assert(dada_gpu_classify_submit_ticks(30000ull, 1u, false, false, &eff) == 1u && eff == 30000ull);
    /* Ring-0 foreground 120 Hz / 3D NEVER dropped even if preempted == true */
    assert(dada_gpu_classify_submit_ticks(30000ull, 0u, true, false, &eff) == 1u && eff == 30000ull);
    assert(dada_gpu_classify_submit_ticks(60000ull, 0u, true, false, &eff) == 2u && eff == 60000ull);
    /* Dark screen counts busy_ticks (for governor) but NEVER stamps active floor */
    assert(dada_gpu_classify_submit_ticks(60000ull, 0u, false, true, &eff) == 0u && eff == 60000ull);

    /* 50,000 randomized fuzz steps */
    uint64_t r1_filtered = 0, dark_sup = 0, r0_boosted = 0;
    for (uint32_t i = 0; i < 50000u; ++i) {{
        uint64_t ticks = (next_u64() % 120u == 0u) ? (9600001ull + (next_u64() % 10000000ull))
                                                   : (next_u64() % 120000ull);
        uint32_t r = (uint32_t)(next_u64() & 1u);
        bool pmt = (next_u64() & 3u) == 0u;
        bool dark = (next_u64() & 7u) == 0u;
        uint64_t bt = 0xdeadbeefull;
        uint32_t tier = dada_gpu_classify_submit_ticks(ticks, r, pmt, dark, &bt);
        if (ticks == 0ull || ticks > 9600000ull) {{
            assert(tier == 0u && bt == 0ull);
        }} else if (r != 0u && pmt) {{
            assert(tier == 0u && bt == 0ull);
            r1_filtered++;
        }} else {{
            assert(bt == ticks);
            if (dark) {{
                assert(tier == 0u);
                if (ticks >= 28800ull) dark_sup++;
            }} else if (ticks >= 57600ull) {{
                assert(tier == 2u);
                if (r == 0u) r0_boosted++;
            }} else if (ticks >= 28800ull) {{
                assert(tier == 1u);
                if (r == 0u) r0_boosted++;
            }} else {{
                assert(tier == 0u);
            }}
        }}
    }}
    /* Dark-screen submit passes slow_seen && !panel_dark == false -> never wakes preempt_thread */
    assert(!dada_gpu_need_preempt_wake(PREEMPT_NONE, false, false, 3u, 3u, 7u, 0u, 0u));
    /* Bright-screen slow submit wakes preempt_thread immediately */
    assert(dada_gpu_need_preempt_wake(PREEMPT_NONE, false, true, 3u, 3u, 7u, 0u, 0u));
    assert(r1_filtered > 4000u && dark_sup > 2000u && r0_boosted > 10000u);
    /* Sustained foreground Ring-1 preempted compute bursts (>=20ms mid, >=40ms heavy) escape 342 MHz trap */
    assert(dada_gpu_r1_preempt_floor_tier(80000ull, 1u, true, false) == 0u);
    assert(dada_gpu_r1_preempt_floor_tier(383999ull, 1u, true, false) == 0u);
    assert(dada_gpu_r1_preempt_floor_tier(384000ull, 1u, true, false) == 1u);
    assert(dada_gpu_r1_preempt_floor_tier(767999ull, 1u, true, false) == 1u);
    assert(dada_gpu_r1_preempt_floor_tier(768000ull, 1u, true, false) == 2u);
    assert(dada_gpu_r1_preempt_floor_tier(2200000ull, 1u, true, false) == 2u);
    assert(dada_gpu_r1_preempt_floor_tier(9600001ull, 1u, true, false) == 0u);
    assert(dada_gpu_r1_preempt_floor_tier(2200000ull, 1u, true, true) == 0u);
    assert(dada_gpu_r1_preempt_floor_tier(2200000ull, 0u, true, false) == 0u);
    assert(dada_gpu_r1_preempt_floor_tier(2200000ull, 1u, false, false) == 0u);
    /* Wave 23c: bright-screen heavy compute/render burst tier (>=15ms done or >=12ms Ring-1 in-flight -> top OPP 14 / 1100 MHz) */
    assert(dada_gpu_compute_burst_floor_tier(287999ull, false) == 0u);  /* < 15 ms UI/blur never triggers */
    assert(dada_gpu_compute_burst_floor_tier(288000ull, false) == 3u);  /* 15.0 ms triggers burst tier */
    assert(dada_gpu_compute_burst_floor_tier(864000ull, false) == 3u);  /* 45.0 ms convert_gainmap triggers */
    assert(dada_gpu_compute_burst_floor_tier(9600001ull, false) == 0u); /* > 500 ms spike rejected */
    assert(dada_gpu_compute_burst_floor_tier(864000ull, true) == 0u);   /* dark screen ALWAYS 0 */
    assert(!dada_gpu_r1_inflight_burst_active(1000000000ull, 0ull, false));
    assert(!dada_gpu_r1_inflight_burst_active(1011999999ull, 1000000000ull, false)); /* 11.99 ms */
    assert(dada_gpu_r1_inflight_burst_active(1012000000ull, 1000000000ull, false));  /* 12.0 ms -> active */
    assert(!dada_gpu_r1_inflight_burst_active(1500000001ull, 1000000000ull, false)); /* > 500 ms capped */
    assert(!dada_gpu_r1_inflight_burst_active(1020000000ull, 1000000000ull, true));  /* dark screen off */
    /* Active floor with burst tier: 1100 MHz (idx 14) on bright cool burst, thermal cutoff >= 81.0 C, dark=0, normal heavy stays idx 9 */
    assert(dada_gpu_active_floor_index_burst(7u, false, 550, 810, 2000000000ull, 1900000000ull, 1900000000ull, 1900000000ull, 0ull, 400u, 0u, 15u) == 14u);
    assert(dada_gpu_active_floor_index_burst(7u, false, 550, 810, 2000000000ull, 0ull, 0ull, 0ull, 1980000000ull, 400u, 0u, 15u) == 14u); /* in-flight 20ms */
    assert(dada_gpu_active_floor_index_burst(7u, false, 550, 810, 2000000000ull, 1900000000ull, 1900000000ull, 1900000000ull, 0ull, 400u, 12u, 15u) == 12u); /* respects boot_cap */
    assert(dada_gpu_active_floor_index_burst(7u, false, 810, 810, 2000000000ull, 1900000000ull, 1900000000ull, 1900000000ull, 0ull, 400u, 0u, 15u) == 0u);  /* thermal cutoff */
    assert(dada_gpu_active_floor_index_burst(7u, true, 550, 810, 2000000000ull, 1900000000ull, 1900000000ull, 1900000000ull, 1980000000ull, 400u, 0u, 15u) == 0u); /* dark=0 */
    assert(dada_gpu_active_floor_index_burst(7u, false, 550, 810, 2000000000ull, 1900000000ull, 1900000000ull, 1000000000ull, 0ull, 400u, 0u, 15u) == 9u); /* burst expired -> heavy idx 9 */
    assert(dada_gpu_active_floor_index_burst(7u, false, 550, 810, 2000000000ull, 1900000000ull, 0ull, 0ull, 0ull, 400u, 0u, 15u) == 7u); /* mid only -> idx 7 */
    printf("W18_C_HELPERS_PASS r1_flt=%llu dark_sup=%llu r0_boost=%llu\\n",
           (unsigned long long)r1_filtered, (unsigned long long)dark_sup, (unsigned long long)r0_boosted);
}}

int main(void) {{
    test_idle_wait_ms();
    test_idle_bw_wake_speed();
    test_classify_submit_ticks_50k();
    return 0;
}}
"""
    compilers = find_c_compilers()
    if single_compiler:
        compilers = compilers[:1]
    with tempfile.TemporaryDirectory(prefix="gpu_w18_c_") as td:
        src = Path(td) / "w18_helpers.c"
        src.write_text(c_src, encoding="utf-8", newline="\n")
        for label, cc in compilers:
            exe = Path(td) / f"w18_helpers_{label}"
            subprocess.run(
                [cc, "-std=gnu11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                 "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                 "-fno-omit-frame-pointer", str(src), "-o", str(exe)],
                check=True,
            )
            env = os.environ.copy()
            env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            out = subprocess.check_output([str(exe)], env=env, text=True)
            assert "W18_C_HELPERS_PASS" in out, out
            print(f"  [PASS] 2.{label} Verbatim C ASan+UBSan: {out.strip()}")


MT_CPP_SOURCE = r"""
#include <atomic>
#include <cassert>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <mutex>
#include <thread>
#include <vector>

struct Rng {
    uint64_t s;
    explicit Rng(uint64_t seed) : s(seed ? seed : 0x57189999ULL) {}
    uint64_t next() {
        uint64_t x = s;
        x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
        s = x;
        return x * 0x2545F4914F6CDD1DULL;
    }
    uint32_t u32(uint32_t b) { return b ? static_cast<uint32_t>(next() % b) : 0u; }
};

struct W18GpuSim {
    std::mutex preempt_lock;
    std::mutex speed_lock;

    std::atomic<uint32_t> inflight{0u};
    std::atomic<uint32_t> hfi_inflight{0u};
    std::atomic<bool> slumber{false};
    std::atomic<bool> gx_powered{true};
    std::atomic<bool> idle_bw{false};
    std::atomic<bool> panel_dark{false};
    std::atomic<uint32_t> cur_speed{3u};
    std::atomic<uint32_t> req_speed{9u};
    std::atomic<uint64_t> last_mid_ns{0u};
    std::atomic<uint64_t> last_heavy_ns{0u};
    std::atomic<uint64_t> total_preempts{0u};

    std::atomic<uint64_t> slumb_e{0u}, slumb_w{0u};
    std::atomic<uint64_t> hfi_while_slumber_violations{0u};
    std::atomic<uint64_t> dark_high_freq_violations{0u};
    std::atomic<uint64_t> dark_sup{0u}, spike_flt{0u}, r0_boosts{0u};

    void oob_wake_locked() {
        if (!slumber.load(std::memory_order_acquire)) return;
        gx_powered.store(true, std::memory_order_release);
        slumber.store(false, std::memory_order_release);
        slumb_w.fetch_add(1u, std::memory_order_relaxed);
    }

    bool apply_speed_ex(uint32_t req, bool wake_idle_bw, uint32_t *voted_out = nullptr) {
        std::lock_guard<std::mutex> lk(speed_lock);
        if (slumber.load(std::memory_order_acquire)) {
            return false; /* W18-K2: NEVER send HFI vote while GX IFPC slumbering! */
        }
        bool ib = idle_bw.load(std::memory_order_acquire);
        if (!wake_idle_bw && ib) {
            return false;
        }
        /* W19-K4 Dekker barrier: pair hfi_inflight++ with set_slumber() so HFI never overlaps OOB_GPU clear! */
        hfi_inflight.fetch_add(1u, std::memory_order_seq_cst);
        if (slumber.load(std::memory_order_seq_cst)) {
            hfi_inflight.fetch_sub(1u, std::memory_order_seq_cst);
            return false;
        }
        if (!gx_powered.load(std::memory_order_acquire)) {
            hfi_while_slumber_violations.fetch_add(1u, std::memory_order_relaxed);
        }
        cur_speed.store(req, std::memory_order_release);
        idle_bw.store(false, std::memory_order_release);
        if (voted_out) *voted_out = req;
        hfi_inflight.fetch_sub(1u, std::memory_order_seq_cst);
        return true;
    }

    bool set_idle_bw(bool idle) {
        if (idle) {
            std::lock_guard<std::mutex> lk(speed_lock);
            if (idle_bw.load(std::memory_order_seq_cst)) return true;
            if (inflight.load(std::memory_order_seq_cst) != 0u) return false;
            idle_bw.store(true, std::memory_order_seq_cst);
            if (inflight.load(std::memory_order_seq_cst) != 0u) {
                idle_bw.store(false, std::memory_order_release);
                return false;
            }
            return true;
        }
        if (!idle_bw.load(std::memory_order_seq_cst)) return true;
        bool dk = panel_dark.load(std::memory_order_acquire);
        uint32_t lr = req_speed.load(std::memory_order_acquire);
        uint32_t target = dk ? 1u : (lr >= 1u && lr < 15u ? lr : 1u);
        if (dk && lr > 1u) dark_sup.fetch_add(1u, std::memory_order_relaxed);
        uint32_t voted = 0u;
        bool ok = apply_speed_ex(target, true, &voted);
        if (ok && dk && voted > 1u) {
            dark_high_freq_violations.fetch_add(1u, std::memory_order_relaxed);
        }
        return ok;
    }

    bool set_slumber(bool sleep) {
        std::lock_guard<std::mutex> lk(preempt_lock);
        if (sleep) {
            if (slumber.load(std::memory_order_seq_cst)) return true;
            if (inflight.load(std::memory_order_seq_cst) != 0u ||
                hfi_inflight.load(std::memory_order_seq_cst) != 0u) return false;
            slumber.store(true, std::memory_order_seq_cst);
            if (inflight.load(std::memory_order_seq_cst) != 0u ||
                hfi_inflight.load(std::memory_order_seq_cst) != 0u) {
                slumber.store(false, std::memory_order_release);
                return false;
            }
            gx_powered.store(false, std::memory_order_release);
            /* W18-K2: clear stale active-floor clocks on slumber commit */
            last_mid_ns.store(0u, std::memory_order_release);
            last_heavy_ns.store(0u, std::memory_order_release);
            slumb_e.fetch_add(1u, std::memory_order_relaxed);
            return true;
        }
        oob_wake_locked();
        return true;
    }

    void submit_and_retire(uint32_t ring_idx, uint64_t ticks, uint64_t now_ns) {
        inflight.fetch_add(1u, std::memory_order_seq_cst);
        if (slumber.load(std::memory_order_seq_cst)) {
            std::lock_guard<std::mutex> lk(preempt_lock);
            oob_wake_locked();
        }
        if (idle_bw.load(std::memory_order_seq_cst)) (void)set_idle_bw(false);
        uint64_t gen0 = total_preempts.load(std::memory_order_relaxed);
        {
            std::lock_guard<std::mutex> lk(preempt_lock);
            if (slumber.load(std::memory_order_seq_cst)) oob_wake_locked();
            if (ring_idx == 1u && (now_ns & 3u) == 0u) {
                total_preempts.fetch_add(1u, std::memory_order_relaxed);
            }
        }
        uint64_t gen1 = total_preempts.load(std::memory_order_relaxed);
        bool preempted = (gen0 != gen1);
        bool dk = panel_dark.load(std::memory_order_acquire);
        if (ticks == 0u || ticks > 9600000u || (ring_idx != 0u && preempted)) {
            spike_flt.fetch_add(1u, std::memory_order_relaxed);
        } else if (!dk && ticks >= 28800u) {
            last_mid_ns.store(now_ns, std::memory_order_release);
            if (ticks >= 57600u) last_heavy_ns.store(now_ns, std::memory_order_release);
            if (ring_idx == 0u) r0_boosts.fetch_add(1u, std::memory_order_relaxed);
        } else if (dk && ticks >= 28800u) {
            dark_sup.fetch_add(1u, std::memory_order_relaxed);
        }
        inflight.fetch_sub(1u, std::memory_order_seq_cst);
    }
};

int main() {
    W18GpuSim sim;
    constexpr uint32_t kPerThread = 12500u; /* 4 * 12,500 = 50,000 steps */
    std::atomic<int> active{2};

    std::vector<std::thread> ths;
    ths.reserve(4);
    ths.emplace_back([&]() {
        Rng rng(0x1118ULL);
        for (uint32_t i = 0; i < kPerThread; ++i) {
            uint64_t t = (rng.u32(40) == 0u) ? 10000000ULL : (5000ULL + rng.u32(70000u));
            sim.submit_and_retire(0u, t, 1000000ULL + i);
            if ((i & 127u) == 0u) std::this_thread::yield();
        }
        active.fetch_sub(1, std::memory_order_release);
    });
    ths.emplace_back([&]() {
        Rng rng(0x2218ULL);
        for (uint32_t i = 0; i < kPerThread; ++i) {
            uint64_t t = 40000ULL + rng.u32(40000u);
            sim.submit_and_retire(1u, t, 2000000ULL + i);
            if ((i & 127u) == 0u) std::this_thread::yield();
        }
        active.fetch_sub(1, std::memory_order_release);
    });
    ths.emplace_back([&]() {
        Rng rng(0x3318ULL);
        for (uint32_t i = 0; i < kPerThread; ++i) {
            sim.panel_dark.store((rng.u32(3) == 0u), std::memory_order_release);
            if (rng.u32(4) == 0u) {
                (void)sim.set_idle_bw(true);
                (void)sim.set_slumber(true);
            } else if (rng.u32(3) == 0u) {
                (void)sim.set_slumber(false);
                (void)sim.set_idle_bw(false);
            }
            if ((i & 63u) == 0u) std::this_thread::yield();
        }
    });
    ths.emplace_back([&]() {
        Rng rng(0x4418ULL);
        for (uint32_t i = 0; i < kPerThread; ++i) {
            uint32_t sp = 3u + rng.u32(11u);
            sim.req_speed.store(sp, std::memory_order_release);
            (void)sim.apply_speed_ex(sp, (i & 1u) != 0u);
            if ((i & 63u) == 0u) std::this_thread::yield();
        }
    });
    for (auto &t : ths) t.join();

    /* Deterministic W18-K2 check: slumber rejects HFI vote even with wake_idle_bw=true, and dark wake caps at OPP 1 */
    (void)sim.set_slumber(false);
    (void)sim.set_idle_bw(false);
    sim.panel_dark.store(true, std::memory_order_release);
    sim.req_speed.store(14u, std::memory_order_release);
    assert(sim.set_idle_bw(true));
    assert(sim.set_slumber(true));
    assert(sim.last_mid_ns.load() == 0u && sim.last_heavy_ns.load() == 0u);
    assert(!sim.apply_speed_ex(14u, true)); /* Slumber MUST reject even wake_idle_bw=true! */
    assert(sim.set_slumber(false));
    assert(sim.set_idle_bw(false));
    assert(sim.cur_speed.load() == 1u);     /* Dark wake capped at OPP 1 (195 MHz)! */

    const uint64_t se = sim.slumb_e.load();
    const uint64_t sw = sim.slumb_w.load();
    const bool sl = sim.slumber.load();
    assert(se > 0u && se >= sw && (se - sw) == (sl ? 1u : 0u));
    assert(sim.hfi_while_slumber_violations.load() == 0u);
    assert(sim.dark_high_freq_violations.load() == 0u);
    assert(sim.dark_sup.load() > 0u && sim.spike_flt.load() > 0u && sim.r0_boosts.load() > 0u);
    std::printf("W18_MT50K_PASS slumb=%" PRIu64 "/%" PRIu64 " dk_sup=%" PRIu64 " spk_flt=%" PRIu64
                " r0_boosts=%" PRIu64 " hfi_viol=0\n",
                se, sw, sim.dark_sup.load(), sim.spike_flt.load(), sim.r0_boosts.load());
    return 0;
}
"""


def test_mt_asan_and_tsan(single_compiler: bool, skip_tsan: bool) -> None:
    compilers = find_cxx_compilers()
    if single_compiler:
        compilers = compilers[:1]
    with tempfile.TemporaryDirectory(prefix="gpu_w18_mt_") as td:
        src = Path(td) / "w18_mt50k.cpp"
        src.write_text(MT_CPP_SOURCE, encoding="utf-8", newline="\n")

        for label, cxx in compilers:
            exe = Path(td) / f"w18_asan_{label}"
            subprocess.run(
                [cxx, "-std=c++20", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-pthread",
                 "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                 "-fno-omit-frame-pointer", str(src), "-o", str(exe)],
                check=True,
            )
            env = os.environ.copy()
            env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            out = subprocess.check_output([str(exe)], env=env, text=True)
            assert "W18_MT50K_PASS" in out, out
            print(f"  [PASS] 3.{label} 50k MT ASan+UBSan: {out.strip()}")

        if not skip_tsan:
            for label, cxx in compilers:
                exe = Path(td) / f"w18_tsan_{label}"
                subprocess.run(
                    [cxx, "-std=c++20", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-pthread",
                     "-fsanitize=thread", "-fno-omit-frame-pointer", str(src), "-o", str(exe)],
                    check=True,
                )
                env = os.environ.copy()
                env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
                out = subprocess.check_output(wrap_setarch([str(exe)]), env=env, text=True)
                assert "W18_MT50K_PASS" in out, out
                print(f"  [PASS] 4.{label} 50k MT TSan (0 races, 0 deadlocks): {out.strip()}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("repo", nargs="?", default=None)
    ap.add_argument("--single-compiler", action="store_true")
    ap.add_argument("--skip-tsan", action="store_true")
    args = ap.parse_args()
    print("=== Wave 18 Adreno 830 Kernel GPU Dual-Compiler ASan+UBSan+TSan Suite ===")
    test_static_invariants()
    test_verbatim_c_helpers(args.single_compiler)
    test_mt_asan_and_tsan(args.single_compiler, args.skip_tsan)
    print("ALL_GPU_W18_KERNEL_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
