#!/usr/bin/env python3
"""Wave 20 Host Dual-Compiler ASan+UBSan+TSan & Source-Contract Suite for:
  - W20-K1: Adreno 830 Slumber / Idle 0 KB/s GMU DDR BW enforcement + true telemetry (`slumber_bus_kbps`, `sl_bw_blk`)
  - W20-K2: `hakios_dada_gpu.c` COM6 `dgpu:` routine chatter compression (109 -> ~20 lines, -81.7%, 0 lost errors)
  - W20-S1: `MiniIOSurface.cpp` COM6 `MiniIOSurface:` routine chatter compression (138 -> ~8 lines, -94.2%, 0 lost errors)

Validates directly against `patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c` and
`patches/xnu-12377/added/iokit/Kernel/MiniIOSurface.cpp`:
  1. Static hygiene & source contracts (pure LF 0 CR, zero forbidden tokens, 0 added boot-args
     `hakios_dada_gpu.c: 15 TUNABLE / 4 PE_parse_boot_argn`, `MiniIOSurface.cpp: 4 TUNABLE`,
     FP_ARITH=0 on all W20 pure helpers, zero lock nesting in `set_slumber`, Dekker invariants,
     all verifier milestones & error paths preserved).
  2. Verbatim C extraction + dual-compiler (`clang` & `gcc`) ASan+UBSan (`-Wall -Wextra -Werror`)
     unit, 50,000-step fuzz & `v58-wave17b` exact COM6 noise-reduction replay of:
       - `dada_gpu_effective_bus_level()`
       - `dada_gpu_should_log_preempt_window()`
       - `minisurf_should_log_w20()`
  3. Dual-compiler (`clang++` & `g++` via `setarch -R`) 4-thread ASan+UBSan + ThreadSanitizer (TSan)
     50,000-step concurrency stress test replicating BOTH `hakios_dada_cpu.c` caller hazards
     (ignoring `set_idle_bw(true)` failure AND bright-idle direct `set_slumber(true)` retry):
       - Zero races, zero deadlocks (strict non-nesting between `preempt_lock` & `gpu_speed_lock`)
       - Zero GMU DDR BW leaks at `OOB_GPU clear` (`slumber_bw_leaks == 0`, `slumber_bus_kbps == 0`)
       - Zero HFI votes while `gpu_slumbering == true` (`hfi_during_slumber == 0`)
       - Exact slumber entry/wake balance (`slumb_e - slumb_w == slumber`).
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
SURF_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/MiniIOSurface.cpp"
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
    for p in (GPU_C, SURF_CPP, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CRLF found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"
    py_compile.compile(str(SELF_PATH), doraise=True)

    gpu_s = GPU_C.read_text(encoding="utf-8")
    surf_s = SURF_CPP.read_text(encoding="utf-8")

    # 1a. Zero added boot-args across both kernel TUs
    gpu_tunables = re.findall(r"\bTUNABLE\s*\(", gpu_s)
    gpu_boot_args = re.findall(r"\bPE_parse_boot_argn\s*\(", gpu_s)
    assert len(gpu_tunables) == 15, f"Expected 15 TUNABLEs in hakios_dada_gpu.c, got {len(gpu_tunables)}"
    assert len(gpu_boot_args) == 4, f"Expected 4 PE_parse_boot_argn in hakios_dada_gpu.c, got {len(gpu_boot_args)}"

    surf_tunables = re.findall(r"\bTUNABLE\s*\(", surf_s)
    assert len(surf_tunables) == 4, f"Expected 4 TUNABLEs in MiniIOSurface.cpp, got {len(surf_tunables)}"
    assert 'static TUNABLE(uint32_t, gSurfaceTrace, "surftrace", 0);' in surf_s
    assert 'static TUNABLE(uint32_t, gSurfaceKeepB3a8, "surf_keep_b3a8", 1);' in surf_s

    # 1b. W20-K1: Slumber 0 KB/s DDR BW enforcement, non-nesting lock order & telemetry
    for sym in (
        "gpu_cur_bus",
        "gpu_slumber_entry_bus",
        "gpu_slumber_bw_blocked",
        "dada_gpu_effective_bus_level(",
        "dada_gpu_should_log_preempt_window(",
        "slumber_bus_kbps=%u sl_bw_blk=%llu",
    ):
        assert sym in gpu_s, f"Missing W20-K1/K2 symbol in hakios_dada_gpu.c: {sym}"

    idle_bw_fn = extract_function(gpu_s, "\nbool\nhakios_dada_gpu_set_idle_bw(bool idle)")
    assert "__atomic_load_n(&gpu_slumbering, __ATOMIC_SEQ_CST)" in idle_bw_fn
    assert "__atomic_add_fetch(&gpu_hfi_inflight, 1u, __ATOMIC_SEQ_CST)" in idle_bw_fn
    assert "__atomic_store_n(&gpu_cur_bus, 0u, __ATOMIC_RELEASE);" in idle_bw_fn
    assert "__atomic_store_n(&gpu_cur_speed, 1u, __ATOMIC_RELEASE);" in idle_bw_fn
    assert "return gpu_apply_effective_speed(req);" in idle_bw_fn

    slumber_fn = extract_function(gpu_s, "\nbool\nhakios_dada_gpu_set_slumber(bool sleep)")
    assert slumber_fn.index("hakios_dada_gpu_set_idle_bw(true)") < slumber_fn.index("lck_mtx_lock(preempt_lock);"), (
        "Lock-nesting violation: hakios_dada_gpu_set_idle_bw(true) MUST run strictly BEFORE lck_mtx_lock(preempt_lock)!"
    )
    assert "!__atomic_load_n(&gpu_idle_bw, __ATOMIC_SEQ_CST)" in slumber_fn
    assert "__atomic_load_n(&gpu_cur_bus, __ATOMIC_ACQUIRE) != 0u" in slumber_fn
    assert "__atomic_store_n(&gpu_slumber_entry_bus," in slumber_fn
    assert "if (entries <= 4ull)" in slumber_fn

    stats_fn = extract_function(gpu_s, "\nstatic int\nsysctl_nx789j_gpu_stats(")
    assert "dada_gpu_effective_bus_level(" in stats_fn
    assert "slumber_bus_kbps=%u sl_bw_blk=%llu" in stats_fn

    # Ensure test_gpu_opt_g1_host.py naive slice invariant remains intact (no literal set_slumber before set_idle_bw)
    assert gpu_s.index("hakios_dada_gpu_set_idle_bw(bool idle)") < gpu_s.index("hakios_dada_gpu_set_slumber(")

    # 1c. W20-K2: Routine dgpu: noise gated on gpu_log while verifier milestones & errors stay unconditional
    preempt_say_fn = extract_function(gpu_s, "\nstatic void\npreempt_say(void)")
    assert "dada_gpu_should_log_preempt_window(" in preempt_say_fn
    for milestone in (
        'say("Adreno 830: phases 1..%u\\n"',
        'say("%u: PLL0 locked:',
        'say("1: GMU crystal counter:',
        'say("2: SMMU context %u for the GMU',
        'say("3: THE GMU\'S FIRMWARE RUNS',
        'say("3: THE GMU\'S MESSAGE QUEUES ARE UP',
        'say("4: GMU IFPC feature enabled',
        'say("4: THE GMU HAS ITS TABLES\\n")',
        'say("5: SMMU context 0 for the core',
        'say("5: Adreno 830 HWCG enabled',
        'say("TWO RINGS, PREEMPTION ON:',
        'say("ring_nc=%u/%u rec_nc=%u/%u (scratch_nc=%u)\\n"',
        'say("splash_zc probe %s',
        'say("IFPC wake #%llu TIMEOUT',
        'say("gpu: PREEMPTION FAULTED:',
    ):
        assert milestone in gpu_s, f"Required milestone/error line missing in hakios_dada_gpu.c: {milestone}"

    # 1d. W20-S1: MiniIOSurface COM6 noise compression + error preservation + surftrace_of compatibility
    for sym in (
        "minisurf_should_log_w20(",
        "minisurf_trace_enabled(",
        'IOLog("MiniIOSurface: no memory for %u bytes',
        'IOLog("MiniIOSurface: the surface table is full\\n");',
        'IOLog("MiniIOSurface: create failed 0x%x:',
        'IOLog("MiniIOSurface: selector %u not implemented',
    ):
        assert sym in surf_s, f"Missing W20-S1 symbol/error line in MiniIOSurface.cpp: {sym}"

    ext_fn = extract_function(surf_s, "IOSurfaceRootUserClient::externalMethod(")
    assert "minisurf_trace_enabled()" in ext_fn and "minisurf_should_log_w20(" in ext_fn
    create_port_fn = extract_function(surf_s, "IOSurfaceRootUserClient::methodCreatePort(")
    assert "name == 0, minisurf_trace_enabled()" in create_port_fn

    # 1e. FP_ARITH=0 lexical check on all 3 new W20 pure helpers
    for src, marker in (
        (gpu_s, "\nstatic inline uint32_t\ndada_gpu_effective_bus_level("),
        (gpu_s, "\nstatic inline bool\ndada_gpu_should_log_preempt_window("),
        (surf_s, "\nstatic inline bool\nminisurf_should_log_w20("),
    ):
        fn = extract_function(src, marker)
        nc = re.sub(r"/\*.*?\*/", " ", fn, flags=re.S)
        nc = re.sub(r"//[^\n]*", " ", nc)
        assert not re.search(r"\b(float|double)\b", nc), f"FP type in {marker}"
        assert not re.search(r"\b\d+\.\d+[fFlL]?\b", nc), f"FP literal in {marker}"

    print("  [PASS] 1. Static LF=clean, 0 new boot-args (15/4 + 4), FP_ARITH=0, lock-order & W20-K1/K2/S1 contracts PASS")


def test_verbatim_c_helpers(single_compiler: bool) -> None:
    gpu_s = GPU_C.read_text(encoding="utf-8")
    surf_s = SURF_CPP.read_text(encoding="utf-8")

    fn_bus = extract_function(gpu_s, "\nstatic inline uint32_t\ndada_gpu_effective_bus_level(")
    fn_preempt_log = extract_function(gpu_s, "\nstatic inline bool\ndada_gpu_should_log_preempt_window(")
    fn_surf_log = extract_function(surf_s, "\nstatic inline bool\nminisurf_should_log_w20(")

    c_src = f"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

static const uint32_t ddr_kbps[] = {{ 0, 781250, 2136718, 5285156, 6074218, 6671875,
                                      8171875, 10687500, 12449218, 14398437, 16500000, 18597656 }};
#define DDR_CNT ((uint32_t)(sizeof(ddr_kbps) / sizeof(ddr_kbps[0])))

{fn_bus}
{fn_preempt_log}
{fn_surf_log}

static uint64_t rng = 0x57200001ULL;
static uint64_t next_u64(void) {{
    uint64_t x = rng;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}}

static void test_effective_bus_level_50k(void) {{
    uint32_t sb = 99u;

    /* Clean Wave 20 slumber (cur_bus=0, idle_bw=true, slumber=true, entry_bus=0) -> 0 KB/s */
    uint32_t bus = dada_gpu_effective_bus_level(0u, 2u, true, true, 0u, DDR_CNT, &sb);
    assert(bus == 0u && ddr_kbps[bus] == 0u);
    assert(sb == 0u && ddr_kbps[sb] == 0u);

    /* Exact v58-wave17b real-silicon leak repro (cur_bus=2, slumber=true, entry_bus=2) -> exposed honestly! */
    bus = dada_gpu_effective_bus_level(2u, 2u, false, true, 2u, DDR_CNT, &sb);
    assert(bus == 2u && ddr_kbps[bus] == 2136718u);
    assert(sb == 2u && ddr_kbps[sb] == 2136718u);

    /* Active 734 MHz (speed_bus=8, cur_bus=8, idle_bw=false, slumber=false) -> bus=8, sb=0 */
    bus = dada_gpu_effective_bus_level(8u, 8u, false, false, 0u, DDR_CNT, &sb);
    assert(bus == 8u && ddr_kbps[bus] == 12449218u && sb == 0u);

    /* dadagpu_bw=0 single off-level table (bus_level_count=1) -> always 0 */
    bus = dada_gpu_effective_bus_level(5u, 8u, false, true, 5u, 1u, &sb);
    assert(bus == 0u && sb == 0u);

    /* NULL out pointer safety */
    assert(dada_gpu_effective_bus_level(3u, 3u, false, false, 0u, DDR_CNT, NULL) == 3u);

    /* 50,000-step randomized fuzz */
    for (uint32_t i = 0; i < 50000u; ++i) {{
        uint32_t cnt = (uint32_t)(next_u64() % 16u);
        uint32_t cur_b = (uint32_t)(next_u64() % 20u);
        uint32_t sp_b = (uint32_t)(next_u64() % 20u);
        uint32_t ent_b = (uint32_t)(next_u64() % 20u);
        bool ibw = (next_u64() & 1u) != 0u;
        bool sl = (next_u64() & 2u) != 0u;
        uint32_t sb_out = 0xdeadbeefu;
        uint32_t eff = dada_gpu_effective_bus_level(cur_b, sp_b, ibw, sl, ent_b, cnt, &sb_out);
        if (cnt <= 1u) {{
            assert(eff == 0u && sb_out == 0u);
        }} else {{
            assert(eff < cnt);
            if (!sl) {{
                assert(sb_out == 0u);
            }} else {{
                assert(sb_out < cnt);
                if (ent_b < cnt) {{
                    assert(sb_out == ent_b);
                }}
            }}
        }}
    }}
}}

static void test_preempt_log_rate_limit(void) {{
    /* Window 1 ALWAYS logs (verifier/forensics), windows 2..5 quiet, window 6 logs (60s heartbeat) */
    uint32_t logged_quiet = 0u;
    for (uint64_t w = 1ull; w <= 60ull; ++w) {{
        bool emit = dada_gpu_should_log_preempt_window(w, 0u, 0u, 120ull, false);
        if (w == 1ull || (w % 6ull) == 0ull) {{
            assert(emit);
        }} else {{
            assert(!emit);
        }}
        if (emit) {{
            logged_quiet++;
        }}
    }}
    /* 60 active 10s windows compressed from 60 lines -> 11 lines (-81.7%) */
    assert(logged_quiet == 11u);

    /* ANY fault, ring-full wait, >=500 us switch spike, or verbose gpu_log=1 logs immediately! */
    assert(dada_gpu_should_log_preempt_window(3ull, 1u, 0u, 90ull, false));
    assert(dada_gpu_should_log_preempt_window(3ull, 0u, 1u, 90ull, false));
    assert(dada_gpu_should_log_preempt_window(3ull, 0u, 0u, 500ull, false));
    assert(dada_gpu_should_log_preempt_window(3ull, 0u, 0u, 90ull, true));
}}

static void test_minisurf_v58_w17b_com6_replay(void) {{
    /* Replay exact v58-wave17b COM6 MiniIOSurface: event mix (135 routine + 3 fatal errors = 138 lines) */
    uint32_t quiet_routine = 0u, quiet_err = 0u, trace_routine = 0u, trace_err = 0u;

    /* 40 externalMethod selectors (quiet=0, trace=40) */
    for (uint32_t i = 0; i < 40u; ++i) {{
        quiet_routine += minisurf_should_log_w20(i, 0u, 40u, false, false) ? 1u : 0u;
        trace_routine += minisurf_should_log_w20(i, 0u, 40u, false, true) ? 1u : 0u;
    }}
    /* 24 created surfaces (surftrace default=0, trace=24) */
    for (uint32_t i = 0; i < 24u; ++i) {{
        quiet_routine += minisurf_should_log_w20(i, 0u, 24u, false, false) ? 1u : 0u;
        trace_routine += minisurf_should_log_w20(i, 0u, 24u, false, true) ? 1u : 0u;
    }}
    /* 24 found-from-port + 14 port-made + 10 spec (quiet=0, trace=48) */
    for (uint32_t i = 0; i < 24u; ++i) {{
        quiet_routine += minisurf_should_log_w20(i, 0u, 48u, false, false) ? 1u : 0u;
        trace_routine += minisurf_should_log_w20(i, 0u, 48u, false, true) ? 1u : 0u;
    }}
    for (uint32_t i = 0; i < 14u; ++i) {{
        quiet_routine += minisurf_should_log_w20(i, 0u, 48u, false, false) ? 1u : 0u;
        trace_routine += minisurf_should_log_w20(i, 0u, 48u, false, true) ? 1u : 0u;
    }}
    for (uint32_t i = 0; i < 10u; ++i) {{
        quiet_routine += minisurf_should_log_w20(i, 0u, 48u, false, false) ? 1u : 0u;
        trace_routine += minisurf_should_log_w20(i, 0u, 48u, false, true) ? 1u : 0u;
    }}
    /* 12 opened by (quiet=2, trace=48) */
    for (uint32_t i = 0; i < 12u; ++i) {{
        quiet_routine += minisurf_should_log_w20(i, 2u, 48u, false, false) ? 1u : 0u;
        trace_routine += minisurf_should_log_w20(i, 2u, 48u, false, true) ? 1u : 0u;
    }}
    /* 8 alloc-size clamps (quiet=2, trace=48) */
    for (uint32_t i = 0; i < 8u; ++i) {{
        quiet_routine += minisurf_should_log_w20(i, 2u, 48u, false, false) ? 1u : 0u;
        trace_routine += minisurf_should_log_w20(i, 2u, 48u, false, true) ? 1u : 0u;
    }}
    /* 3 DPU splash zero-copy slots (quiet=2, trace=16) */
    for (uint32_t i = 0; i < 3u; ++i) {{
        quiet_routine += minisurf_should_log_w20(i, 2u, 16u, false, false) ? 1u : 0u;
        trace_routine += minisurf_should_log_w20(i, 2u, 16u, false, true) ? 1u : 0u;
    }}
    /* 3 fatal errors (e.g., port name==0 failure even at high prior_count=9999) -> 100% preserved! */
    for (uint32_t i = 0; i < 3u; ++i) {{
        quiet_err += minisurf_should_log_w20(9999u + i, 0u, 48u, true, false) ? 1u : 0u;
        trace_err += minisurf_should_log_w20(9999u + i, 0u, 48u, true, true) ? 1u : 0u;
    }}

    /* Quiet default: 135 routine -> 6 (-95.6%), 3 fatal errors -> 3 (0 lost!) */
    assert(quiet_routine == 6u);
    assert(quiet_err == 3u);
    /* Explicit surftrace/surftrace_of: 100% legacy trace quota restored (135 routine + 3 errors = 138) */
    assert(trace_routine == 135u);
    assert(trace_err == 3u);
}}

int main(void) {{
    test_effective_bus_level_50k();
    test_preempt_log_rate_limit();
    test_minisurf_v58_w17b_com6_replay();
    puts("W20_VERBATIM_C_HELPERS_PASS");
    return 0;
}}
"""
    compilers = find_c_compilers()
    if single_compiler:
        compilers = compilers[:1]
    with tempfile.TemporaryDirectory(prefix="test_gpu_w20_c_") as td:
        cfile = Path(td) / "w20_helpers.c"
        cfile.write_text(c_src, encoding="utf-8", newline="\n")
        for label, cc in compilers:
            exe = Path(td) / f"w20_helpers_{label}"
            subprocess.run(
                [cc, "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror",
                 "-fsanitize=address,undefined", str(cfile), "-o", str(exe)],
                check=True,
            )
            out = subprocess.check_output(wrap_setarch([str(exe)]), text=True)
            assert "W20_VERBATIM_C_HELPERS_PASS" in out, out
            print(f"  [PASS] 2. Verbatim C helpers 50k fuzz + v58-w17b COM6 replay ASan+UBSan ({label})")


def test_tsan_concurrency_stress(single_compiler: bool) -> None:
    gpu_s = GPU_C.read_text(encoding="utf-8")
    fn_bus = extract_function(gpu_s, "\nstatic inline uint32_t\ndada_gpu_effective_bus_level(")
    fn_cool = extract_function(gpu_s, "\nstatic inline bool\ndada_gpu_slumber_cooldown_ok(")

    cpp_src = f"""
#include <atomic>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <mutex>
#include <thread>

#define DADA_SLUMBER_COOLDOWN_BRIGHT_NS  250000000ull
#define DADA_SLUMBER_COOLDOWN_DARK_NS     50000000ull

static const uint32_t ddr_kbps[] = {{ 0, 781250, 2136718, 5285156, 6074218, 6671875,
                                      8171875, 10687500, 12449218, 14398437, 16500000, 18597656 }};
static const uint32_t speed_bus_tbl[15] = {{ 0, 2, 2, 3, 4, 4, 4, 6, 6, 8, 10, 10, 11, 11, 11 }};
#define DDR_CNT 12u

{fn_bus}
{fn_cool}

struct W20GpuSim {{
    std::mutex gpu_speed_lock;
    std::mutex preempt_lock;

    std::atomic<bool> gpu_slumbering{{false}};
    std::atomic<bool> gpu_idle_bw{{false}};
    std::atomic<bool> panel_dark{{false}};
    std::atomic<uint32_t> gpu_submit_inflight{{0}};
    std::atomic<uint32_t> gpu_hfi_inflight{{0}};
    std::atomic<uint32_t> gpu_cur_speed{{9}};
    std::atomic<uint32_t> gpu_cur_bus{{8}};
    std::atomic<uint32_t> gpu_slumber_entry_bus{{0}};
    std::atomic<uint32_t> gpu_last_req{{9}};
    std::atomic<uint64_t> gpu_last_submit_ns{{0}};
    std::atomic<uint64_t> gpu_last_wake_ns{{0}};
    std::atomic<uint64_t> fake_clock_ns{{1000000000ull}};

    /* Simulated hardware GMU register state */
    std::atomic<uint32_t> hw_gmu_bus{{8}};
    std::atomic<uint64_t> slumb_e{{0}};
    std::atomic<uint64_t> slumb_w{{0}};
    std::atomic<uint64_t> sl_bw_blk{{0}};
    std::atomic<uint64_t> hfi_during_slumber{{0}};
    std::atomic<uint64_t> slumber_bw_leaks{{0}};
    std::atomic<uint64_t> stats_slumber_nonzero_bus{{0}};
    std::atomic<uint64_t> stats_samples{{0}};

    uint64_t now_ns() {{
        return fake_clock_ns.fetch_add(15000000ull, std::memory_order_relaxed);
    }}

    void gpu_oob_wake_locked() {{
        if (!gpu_slumbering.load(std::memory_order_acquire)) {{
            return;
        }}
        gpu_slumber_entry_bus.store(0u, std::memory_order_release);
        gpu_slumbering.store(false, std::memory_order_release);
        gpu_last_wake_ns.store(now_ns(), std::memory_order_release);
        slumb_w.fetch_add(1u, std::memory_order_relaxed);
    }}

    bool apply_speed(uint32_t eff, bool wake_idle_bw) {{
        std::lock_guard<std::mutex> lk(gpu_speed_lock);
        if (gpu_slumbering.load(std::memory_order_acquire)) {{
            return false;
        }}
        if (!wake_idle_bw && (gpu_idle_bw.load(std::memory_order_acquire) ||
            gpu_slumbering.load(std::memory_order_acquire))) {{
            return false;
        }}
        uint32_t tb = eff < 15u ? speed_bus_tbl[eff] : 0u;
        if (eff == gpu_cur_speed.load(std::memory_order_relaxed) &&
            tb == gpu_cur_bus.load(std::memory_order_relaxed) &&
            !gpu_idle_bw.load(std::memory_order_acquire)) {{
            return true;
        }}
        gpu_hfi_inflight.fetch_add(1u, std::memory_order_seq_cst);
        if (gpu_slumbering.load(std::memory_order_seq_cst)) {{
            gpu_hfi_inflight.fetch_sub(1u, std::memory_order_seq_cst);
            return false;
        }}
        if (gpu_slumbering.load(std::memory_order_seq_cst)) {{
            hfi_during_slumber.fetch_add(1u, std::memory_order_relaxed);
        }}
        hw_gmu_bus.store(tb, std::memory_order_release);
        gpu_cur_speed.store(eff, std::memory_order_release);
        gpu_cur_bus.store(tb, std::memory_order_release);
        gpu_idle_bw.store(false, std::memory_order_release);
        gpu_hfi_inflight.fetch_sub(1u, std::memory_order_seq_cst);
        return true;
    }}

    bool set_idle_bw(bool idle) {{
        if (idle) {{
            std::lock_guard<std::mutex> lk(gpu_speed_lock);
            if (gpu_slumbering.load(std::memory_order_seq_cst)) {{
                return gpu_idle_bw.load(std::memory_order_acquire) &&
                       gpu_cur_bus.load(std::memory_order_acquire) == 0u;
            }}
            if (gpu_idle_bw.load(std::memory_order_seq_cst) &&
                gpu_cur_bus.load(std::memory_order_acquire) == 0u) {{
                return true;
            }}
            if (gpu_submit_inflight.load(std::memory_order_seq_cst) != 0u) {{
                return false;
            }}
            gpu_hfi_inflight.fetch_add(1u, std::memory_order_seq_cst);
            gpu_idle_bw.store(true, std::memory_order_seq_cst);
            if (gpu_slumbering.load(std::memory_order_seq_cst) ||
                gpu_submit_inflight.load(std::memory_order_seq_cst) != 0u) {{
                gpu_idle_bw.store(false, std::memory_order_release);
                gpu_hfi_inflight.fetch_sub(1u, std::memory_order_seq_cst);
                return false;
            }}
            if (gpu_slumbering.load(std::memory_order_seq_cst)) {{
                hfi_during_slumber.fetch_add(1u, std::memory_order_relaxed);
            }}
            hw_gmu_bus.store(0u, std::memory_order_release);
            gpu_cur_speed.store(1u, std::memory_order_release);
            gpu_cur_bus.store(0u, std::memory_order_release);
            gpu_hfi_inflight.fetch_sub(1u, std::memory_order_seq_cst);
            return true;
        }}
        if (!gpu_idle_bw.load(std::memory_order_seq_cst)) {{
            return true;
        }}
        uint32_t req = panel_dark.load(std::memory_order_acquire) ? 1u : gpu_last_req.load(std::memory_order_acquire);
        return apply_speed(req, true);
    }}

    bool set_slumber(bool sleep) {{
        if (sleep) {{
            /* Strictly OUTSIDE preempt_lock: zero lock nesting with gpu_speed_lock! */
            if (!gpu_slumbering.load(std::memory_order_seq_cst)) {{
                if (!dada_gpu_slumber_cooldown_ok(now_ns(),
                    gpu_last_submit_ns.load(std::memory_order_acquire),
                    gpu_last_wake_ns.load(std::memory_order_acquire),
                    panel_dark.load(std::memory_order_acquire))) {{
                    return false;
                }}
                if (!gpu_idle_bw.load(std::memory_order_seq_cst) ||
                    gpu_cur_bus.load(std::memory_order_acquire) != 0u) {{
                    if (!set_idle_bw(true)) {{
                        sl_bw_blk.fetch_add(1u, std::memory_order_relaxed);
                        return false;
                    }}
                }}
            }}
        }}
        std::lock_guard<std::mutex> lk(preempt_lock);
        if (sleep) {{
            uint64_t t = now_ns();
            bool dk = panel_dark.load(std::memory_order_acquire);
            if (gpu_slumbering.load(std::memory_order_seq_cst)) {{
                return true;
            }}
            if (!dada_gpu_slumber_cooldown_ok(t,
                gpu_last_submit_ns.load(std::memory_order_acquire),
                gpu_last_wake_ns.load(std::memory_order_acquire), dk)) {{
                return false;
            }}
            if (gpu_submit_inflight.load(std::memory_order_seq_cst) != 0u ||
                gpu_hfi_inflight.load(std::memory_order_seq_cst) != 0u ||
                !gpu_idle_bw.load(std::memory_order_seq_cst) ||
                gpu_cur_bus.load(std::memory_order_acquire) != 0u) {{
                if (!gpu_idle_bw.load(std::memory_order_acquire) ||
                    gpu_cur_bus.load(std::memory_order_acquire) != 0u) {{
                    sl_bw_blk.fetch_add(1u, std::memory_order_relaxed);
                }}
                return false;
            }}
            gpu_slumbering.store(true, std::memory_order_seq_cst);
            if (gpu_submit_inflight.load(std::memory_order_seq_cst) != 0u ||
                gpu_hfi_inflight.load(std::memory_order_seq_cst) != 0u ||
                !gpu_idle_bw.load(std::memory_order_seq_cst) ||
                gpu_cur_bus.load(std::memory_order_acquire) != 0u) {{
                gpu_slumbering.store(false, std::memory_order_release);
                return false;
            }}
            uint32_t cur_b = gpu_cur_bus.load(std::memory_order_acquire);
            uint32_t hw_b = hw_gmu_bus.load(std::memory_order_acquire);
            if (cur_b != 0u || hw_b != 0u) {{
                slumber_bw_leaks.fetch_add(1u, std::memory_order_relaxed);
            }}
            gpu_slumber_entry_bus.store(cur_b, std::memory_order_release);
            slumb_e.fetch_add(1u, std::memory_order_relaxed);
            return true;
        }} else {{
            gpu_oob_wake_locked();
            return true;
        }}
    }}

    void submit_one() {{
        gpu_submit_inflight.fetch_add(1u, std::memory_order_seq_cst);
        if (gpu_slumbering.load(std::memory_order_seq_cst)) {{
            std::lock_guard<std::mutex> lk(preempt_lock);
            if (gpu_slumbering.load(std::memory_order_seq_cst)) {{
                gpu_oob_wake_locked();
            }}
        }}
        if (gpu_idle_bw.load(std::memory_order_seq_cst)) {{
            (void)set_idle_bw(false);
        }}
        {{
            std::lock_guard<std::mutex> lk(preempt_lock);
            if (gpu_slumbering.load(std::memory_order_seq_cst)) {{
                gpu_oob_wake_locked();
            }}
            gpu_last_submit_ns.store(now_ns(), std::memory_order_release);
        }}
        gpu_submit_inflight.fetch_sub(1u, std::memory_order_seq_cst);
    }}

    void sample_stats() {{
        uint32_t sp = gpu_cur_speed.load(std::memory_order_acquire);
        bool sl = gpu_slumbering.load(std::memory_order_acquire);
        bool ibw = gpu_idle_bw.load(std::memory_order_acquire);
        uint32_t cb = gpu_cur_bus.load(std::memory_order_acquire);
        uint32_t seb = gpu_slumber_entry_bus.load(std::memory_order_acquire);
        uint32_t sb = 0u;
        uint32_t eff = dada_gpu_effective_bus_level(cb, sp < 15u ? speed_bus_tbl[sp] : 0u, ibw, sl, seb, DDR_CNT, &sb);
        uint32_t sb_kbps = sb < DDR_CNT ? ddr_kbps[sb] : 0u;
        uint32_t eff_kbps = eff < DDR_CNT ? ddr_kbps[eff] : 0u;
        if (sl && sb_kbps != 0u) {{
            stats_slumber_nonzero_bus.fetch_add(1u, std::memory_order_relaxed);
        }}
        (void)eff_kbps;
        stats_samples.fetch_add(1u, std::memory_order_relaxed);
    }}
}};

int main() {{
    W20GpuSim sim;
    constexpr int ITERS = 12500; /* 4 threads x 12,500 = 50,000 concurrent ops */

    std::thread t_sub0([&]() {{
        for (int i = 0; i < ITERS; ++i) {{
            if ((i % 7) == 0) {{
                sim.submit_one();
            }}
        }}
    }});
    std::thread t_sub1([&]() {{
        for (int i = 0; i < ITERS; ++i) {{
            if ((i % 13) == 0) {{
                sim.submit_one();
            }}
            if ((i % 29) == 0) {{
                uint32_t req = 1u + (uint32_t)(i % 14);
                sim.gpu_last_req.store(req, std::memory_order_release);
                (void)sim.apply_speed(req, false);
            }}
        }}
    }});
    std::thread t_gov([&]() {{
        for (int i = 0; i < ITERS; ++i) {{
            sim.panel_dark.store((i % 20) >= 8, std::memory_order_release);
            if ((i % 3) == 0) {{
                /* Hazard A (hakios_dada_cpu.c:3048): ignore set_idle_bw(true) return and call set_slumber(true) */
                (void)sim.set_idle_bw(true);
                (void)sim.set_slumber(true);
            }} else if ((i % 3) == 1) {{
                /* Hazard B (hakios_dada_cpu.c:3096): bright-idle retry calling set_slumber(true) directly */
                (void)sim.set_slumber(true);
            }} else {{
                (void)sim.set_slumber(false);
                (void)sim.set_idle_bw(false);
            }}
        }}
    }});
    std::thread t_stats([&]() {{
        for (int i = 0; i < ITERS; ++i) {{
            sim.sample_stats();
        }}
    }});

    t_sub0.join();
    t_sub1.join();
    t_gov.join();
    t_stats.join();

    uint64_t se = sim.slumb_e.load();
    uint64_t sw = sim.slumb_w.load();
    uint64_t sl = sim.gpu_slumbering.load() ? 1ull : 0ull;
    assert(sim.slumber_bw_leaks.load() == 0ull);
    assert(sim.hfi_during_slumber.load() == 0ull);
    assert(sim.stats_slumber_nonzero_bus.load() == 0ull);
    assert(se >= sw && (se - sw) == sl);
    assert(se > 50ull);
    assert(sim.stats_samples.load() == (uint64_t)ITERS);
    /* Final quiesce & verify clean slumber 0 KB/s */
    sim.panel_dark.store(true, std::memory_order_release);
    sim.fake_clock_ns.fetch_add(1000000000ull, std::memory_order_relaxed);
    assert(sim.set_slumber(true));
    assert(sim.hw_gmu_bus.load() == 0u);
    assert(sim.gpu_cur_bus.load() == 0u);
    assert(sim.gpu_slumber_entry_bus.load() == 0u);
    uint32_t sb = 99u;
    uint32_t eff = dada_gpu_effective_bus_level(sim.gpu_cur_bus.load(), 2u,
        sim.gpu_idle_bw.load(), sim.gpu_slumbering.load(), sim.gpu_slumber_entry_bus.load(), DDR_CNT, &sb);
    assert(eff == 0u && sb == 0u);
    std::printf("W20_TSAN_STRESS_PASS se=%llu sw=%llu sl_bw_blk=%llu leaks=0 hfi_slumb=0\\n",
        (unsigned long long)se, (unsigned long long)sw, (unsigned long long)sim.sl_bw_blk.load());
    return 0;
}}
"""
    compilers = find_cxx_compilers()
    if single_compiler:
        compilers = compilers[:1]
    with tempfile.TemporaryDirectory(prefix="test_gpu_w20_tsan_") as td:
        cppfile = Path(td) / "w20_tsan.cpp"
        cppfile.write_text(cpp_src, encoding="utf-8", newline="\n")
        for label, cxx in compilers:
            exe_asan = Path(td) / f"w20_asan_{label}"
            subprocess.run(
                [cxx, "-O2", "-std=c++17", "-pthread", "-Wall", "-Wextra", "-Werror",
                 "-fsanitize=address,undefined", str(cppfile), "-o", str(exe_asan)],
                check=True,
            )
            out_a = subprocess.check_output(wrap_setarch([str(exe_asan)]), text=True)
            assert "W20_TSAN_STRESS_PASS" in out_a, out_a

            exe_tsan = Path(td) / f"w20_tsan_{label}"
            subprocess.run(
                [cxx, "-O2", "-g", "-std=c++17", "-pthread", "-Wall", "-Wextra", "-Werror",
                 "-fsanitize=thread", str(cppfile), "-o", str(exe_tsan)],
                check=True,
            )
            env = dict(os.environ)
            env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
            out_t = subprocess.check_output(wrap_setarch([str(exe_tsan)]), text=True, env=env)
            assert "W20_TSAN_STRESS_PASS" in out_t, out_t
            print(f"  [PASS] 3. 4T 50k ASan+UBSan+TSan slumber zero-DDR-BW & zero-deadlock stress ({label}): {out_t.strip()}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Wave 20 GPU slumber zero-DDR-BW & COM6 log diet host test suite")
    ap.add_argument("repo_pos", nargs="?", help="Optional repo path override")
    ap.add_argument("--single-compiler", action="store_true", help="Only run first available compiler (faster smoke)")
    args = ap.parse_args()
    print("=== Wave 20 GPU Slumber Zero-DDR-BW & COM6 Log Diet Host Suite ===")
    test_static_invariants()
    test_verbatim_c_helpers(args.single_compiler)
    test_tsan_concurrency_stress(args.single_compiler)
    print("ALL_GPU_W20_SLUMBER_BW_LOG_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
