#!/usr/bin/env python3
"""Wave 19 Host Dual-Compiler ASan+UBSan+TSan & Source-Contract Suite for hakios_dada_gpu.c (Adreno 830).

Validates directly against `patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c`:
  1. Static hygiene (CR=0, zero forbidden tokens, FP_ARITH=0 on all W19 pure helpers,
     zero added boot-args `TUNABLE=15 / PE_parse_boot_argn=4`, W19-K1..K3 contracts).
  2. Verbatim C extraction + dual-compiler (`clang` & `gcc`) ASan+UBSan (`-Wall -Wextra -Werror`)
     unit & 50,000-step fuzz verification of all 4 Wave 19 pure helpers:
       - W19-K1: `dada_gpu_slumber_cooldown_ok()` (250 ms bright / 50 ms dark quiet window
                 eliminating ~150 ms IFPC enter->wake thrashing observed in v58-wave17 COM6 logs;
                 safe against clock skew / unsigned underflow)
       - W19-K2a: `dada_gpu_preempt_spin_budget_us()` (adaptive Ring-0 spin up to 120 us to catch
                 ~55-110 us A830 GMEM switches without timer-quantum jitter; Ring-1 <= 40 us;
                 cfg==0 kill-switch; UINT32_MAX overflow-proof)
       - W19-K2b: `dada_gpu_should_defer_r1_switch()` (350 us Ring-0 burst coalescing holdoff
                 avoiding 2x168 us Ring-0/1 ping-pong; strict 1500 us Ring-1 anti-starvation ceiling;
                 instant bypass when Ring-1 is >=50% full or switching to Ring-0)
       - W19-K3: `dada_gpu_dark_reclaim_step()` (3-stage dark-screen reclaim hysteresis:
                 0..15 s grace -> 15..120 s SOFT 64 MiB -> >=120 s DEEP 0 MiB; stray dark-screen
                 submits capped <=32 MiB and monotonically non-increasing on re-slumber; 30 s VM-drain
                 refill suppression; immediate 192 MiB restore on bright-screen wake)
  3. Dual-compiler (`clang++` & `g++` via `setarch -R`) 4-thread ASan+UBSan + ThreadSanitizer (TSan)
     50,000-step concurrent kernel state-machine stress test verifying:
       - Zero data races, zero deadlocks across Ring-0 submitter, Ring-1 submitter,
         `preempt_thread`, and governor/VM-reclaim threads
       - IFPC cooldown defers rapid thrashing (`slumber_deferred > 0`) & maintains exact slumber balance
       - Ring-0 -> Ring-1 coalescing defers ping-pong (`r1_deferred > 0`) with 0 Ring-1 starvation
       - Lock-free dark-screen reclaim queries always observe valid hysteresis invariants.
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


def extract_struct(src: str, marker: str) -> str:
    idx = src.index(marker)
    end = src.index("};", idx) + 2
    return src[idx:end]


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

    # Zero new boot-args (exact Wave 16b/17/18 counts)
    tunables = re.findall(r"\bTUNABLE\s*\(", gpu_s)
    boot_args = re.findall(r"\bPE_parse_boot_argn\s*\(", gpu_s)
    assert len(tunables) == 15, f"Expected 15 TUNABLEs (0 added), got {len(tunables)}"
    assert len(boot_args) == 4, f"Expected 4 PE_parse_boot_argn (0 added), got {len(boot_args)}"

    # W19-K1..K3 symbols & additive telemetry contract
    for sym in (
        "DADA_SLUMBER_COOLDOWN_BRIGHT_NS",
        "DADA_SLUMBER_COOLDOWN_DARK_NS",
        "DADA_R0_COALESCE_NS",
        "DADA_R1_MAX_DEFER_NS",
        "dada_gpu_slumber_cooldown_ok(",
        "dada_gpu_preempt_spin_budget_us(",
        "dada_gpu_should_defer_r1_switch(",
        "dada_gpu_dark_reclaim_step(",
        "hakios_dada_gpu_dark_reclaim_level(",
        "hakios_dada_gpu_note_vm_reclaim(",
        "gpu_slumber_deferred",
        "gpu_r1_switch_deferred",
        "gpu_total_preempt_faults",
        "gpu_hfi_inflight",
        "sl_def=%llu r1_def=%llu rclm=%u/%u pre_flt=%llu",
    ):
        assert sym in gpu_s, f"Missing W19 symbol in hakios_dada_gpu.c: {sym}"

    speed_ex_fn = extract_function(gpu_s, "\nstatic bool\ngpu_apply_effective_speed_ex(")
    assert "__atomic_add_fetch(&gpu_hfi_inflight, 1u, __ATOMIC_SEQ_CST)" in speed_ex_fn
    assert "__atomic_load_n(&gpu_slumbering, __ATOMIC_SEQ_CST)" in speed_ex_fn
    assert "__atomic_sub_fetch(&gpu_hfi_inflight, 1u, __ATOMIC_SEQ_CST)" in speed_ex_fn

    slumber_fn = extract_function(gpu_s, "\nbool\nhakios_dada_gpu_set_slumber(bool sleep)")
    assert "dada_gpu_slumber_cooldown_ok(" in slumber_fn
    assert "__atomic_add_fetch(&gpu_slumber_deferred, 1ull, __ATOMIC_RELAXED)" in slumber_fn
    assert slumber_fn.count("__atomic_load_n(&gpu_hfi_inflight, __ATOMIC_SEQ_CST) != 0u") >= 2
    assert "gpu_reclaim_update_locked(" in slumber_fn

    oob_fn = extract_function(gpu_s, "\nstatic void\ngpu_oob_wake_locked(void)")
    assert "__atomic_store_n(&gpu_last_wake_ns, wake_ns, __ATOMIC_RELEASE)" in oob_fn
    assert "gpu_reclaim_update_locked(" in oob_fn

    trig_fn = extract_function(gpu_s, "\nstatic void\npreempt_trigger(void)")
    assert "dada_gpu_should_defer_r1_switch(" in trig_fn
    assert "__atomic_add_fetch(&gpu_r1_switch_deferred, 1ull, __ATOMIC_RELAXED)" in trig_fn

    poll_fn = extract_function(gpu_s, "\nstatic bool\npreempt_poll(")
    assert "dada_gpu_preempt_spin_budget_us(gpu_preempt_spin_us, next_ring," in poll_fn
    assert "__atomic_add_fetch(&gpu_total_preempt_faults, 1ull, __ATOMIC_RELAXED)" in poll_fn
    assert "__atomic_store_n(&gpu_last_switch_us, sw_us, __ATOMIC_RELAXED)" in poll_fn

    sub_fn = extract_function(gpu_s, "\nstatic uint32_t\nsubmit_rings(")
    assert "__atomic_store_n(&gpu_last_submit_ns, sub_ns, __ATOMIC_RELEASE)" in sub_fn
    assert "__atomic_store_n(&gpu_last_r0_submit_ns, sub_ns, __ATOMIC_RELEASE)" in sub_fn
    assert "gpu_reclaim_update_locked(sub_ns, panel_dark, false, true)" in sub_fn

    # FP_ARITH=0 lexical check on all 4 new pure helpers
    for marker in (
        "\nstatic inline bool\ndada_gpu_slumber_cooldown_ok(",
        "\nstatic inline uint32_t\ndada_gpu_preempt_spin_budget_us(",
        "\nstatic inline bool\ndada_gpu_should_defer_r1_switch(",
        "\nstatic inline uint32_t\ndada_gpu_dark_reclaim_step(",
    ):
        fn = extract_function(gpu_s, marker)
        nc = re.sub(r"/\*.*?\*/", " ", fn, flags=re.S)
        nc = re.sub(r"//[^\n]*", " ", nc)
        assert not re.search(r"\b(float|double)\b", nc), f"FP type in {marker}"
        assert not re.search(r"\b\d+\.\d+[fFlL]?\b", nc), f"FP literal in {marker}"

    print("  [PASS] 1. Static LF=clean, 0 new boot-args (15/4), FP_ARITH=0 & W19-K1..K3 contracts PASS")


def test_verbatim_c_helpers(single_compiler: bool) -> None:
    gpu_s = GPU_C.read_text(encoding="utf-8")
    defs_start = gpu_s.index("#define DADA_SLUMBER_COOLDOWN_BRIGHT_NS")
    defs_end = gpu_s.index("struct dada_gpu_reclaim_state {", defs_start)
    macro_block = gpu_s[defs_start:defs_end]
    st_def = extract_struct(gpu_s, "struct dada_gpu_reclaim_state {")
    fn_cool = extract_function(gpu_s, "\nstatic inline bool\ndada_gpu_slumber_cooldown_ok(")
    fn_spin = extract_function(gpu_s, "\nstatic inline uint32_t\ndada_gpu_preempt_spin_budget_us(")
    fn_defer = extract_function(gpu_s, "\nstatic inline bool\ndada_gpu_should_defer_r1_switch(")
    fn_rclm = extract_function(gpu_s, "\nstatic inline uint32_t\ndada_gpu_dark_reclaim_step(")

    c_src = f"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

{macro_block}
{st_def}
{fn_cool}
{fn_spin}
{fn_defer}
{fn_rclm}

static uint64_t rng = 0x57190001ULL;
static uint64_t next_u64(void) {{
    uint64_t x = rng;
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}}

static void test_w19_slumber_cooldown(void) {{
    const uint64_t T = 10000000000ull; /* 10 s */
    /* First boot slumber (0 timestamps) allowed immediately */
    assert(dada_gpu_slumber_cooldown_ok(T, 0ull, 0ull, false) == true);
    assert(dada_gpu_slumber_cooldown_ok(T, 0ull, 0ull, true) == true);
    /* Repro of v58-wave17 COM6 L4566->L4570 (~150 ms gap on bright screen): MUST defer! */
    assert(dada_gpu_slumber_cooldown_ok(T, T - 150000000ull, 0ull, false) == false);
    assert(dada_gpu_slumber_cooldown_ok(T, 0ull, T - 150000000ull, false) == false);
    assert(dada_gpu_slumber_cooldown_ok(T, T - 249999999ull, 0ull, false) == false);
    assert(dada_gpu_slumber_cooldown_ok(T, T - 250000000ull, T - 250000000ull, false) == true);
    /* Dark screen uses fast 50 ms cooldown */
    assert(dada_gpu_slumber_cooldown_ok(T, T - 49999999ull, 0ull, true) == false);
    assert(dada_gpu_slumber_cooldown_ok(T, 0ull, T - 49999999ull, true) == false);
    assert(dada_gpu_slumber_cooldown_ok(T, T - 50000000ull, T - 50000000ull, true) == true);
    /* Clock skew / concurrent future timestamp: NEVER underflows, returns false */
    assert(dada_gpu_slumber_cooldown_ok(T, T + 5000ull, 0ull, true) == false);
    assert(dada_gpu_slumber_cooldown_ok(0ull, 1ull, 0ull, true) == false);
    assert(dada_gpu_slumber_cooldown_ok(T, 0ull, UINT64_MAX, false) == false);
}}

static void test_w19_spin_and_r1_coalesce(void) {{
    /* Kill-switch: cfg_spin_us == 0 -> always 0 */
    assert(dada_gpu_preempt_spin_budget_us(0u, 0u, 90u) == 0u);
    assert(dada_gpu_preempt_spin_budget_us(0u, 1u, 90u) == 0u);
    /* Ring 0 adaptive spin: initial 80 us, tracks prev + 15 up to 120 us, UINT32_MAX overflow-safe */
    assert(dada_gpu_preempt_spin_budget_us(40u, 0u, 0u) == 80u);
    assert(dada_gpu_preempt_spin_budget_us(40u, 0u, 20u) == 40u);
    assert(dada_gpu_preempt_spin_budget_us(40u, 0u, 65u) == 80u);
    assert(dada_gpu_preempt_spin_budget_us(40u, 0u, 95u) == 110u);
    assert(dada_gpu_preempt_spin_budget_us(40u, 0u, 168u) == 120u);
    assert(dada_gpu_preempt_spin_budget_us(40u, 0u, UINT32_MAX) == 120u);
    assert(dada_gpu_preempt_spin_budget_us(150u, 0u, 10u) == 120u);
    /* Ring 1 stays conservative <= 40 us */
    assert(dada_gpu_preempt_spin_budget_us(40u, 1u, 120u) == 40u);
    assert(dada_gpu_preempt_spin_budget_us(25u, 1u, 120u) == 25u);
    assert(dada_gpu_preempt_spin_budget_us(100u, 1u, 120u) == 40u);

    const uint64_t T = 5000000000ull;
    /* NEVER defers Ring 1 -> Ring 0 (backboardd 120 Hz has absolute priority!) */
    assert(dada_gpu_should_defer_r1_switch(1u, 0u, T, T - 50000ull, T - 10000ull, false) == false);
    /* NEVER defers when Ring 1 is near-full */
    assert(dada_gpu_should_defer_r1_switch(0u, 1u, T, T - 50000ull, T - 10000ull, true) == false);
    /* Within 350 us of R0 submit and R1 wait < 1500 us -> defer to absorb backboardd burst */
    assert(dada_gpu_should_defer_r1_switch(0u, 1u, T, T - 200000ull, T - 100000ull, false) == true);
    assert(dada_gpu_should_defer_r1_switch(0u, 1u, T, T - 349999ull, T - 1499999ull, false) == true);
    /* Past 350 us after R0 submit -> switch down cleanly */
    assert(dada_gpu_should_defer_r1_switch(0u, 1u, T, T - 350000ull, T - 100000ull, false) == false);
    /* Strict 1500 us anti-starvation ceiling -> switch down even if R0 just submitted 1 us ago! */
    assert(dada_gpu_should_defer_r1_switch(0u, 1u, T, T - 1000ull, T - 1500000ull, false) == false);
    /* Clock skew / zero timestamp safety */
    assert(dada_gpu_should_defer_r1_switch(0u, 1u, T, 0ull, 0ull, false) == false);
    assert(dada_gpu_should_defer_r1_switch(0u, 1u, T, T + 1000ull, 0ull, false) == false);
}}

static void test_w19_dark_reclaim_hysteresis(void) {{
    struct dada_gpu_reclaim_state st = {{ 0ull, 0ull, DADA_RECLAIM_LVL_ACTIVE, DADA_RECLAIM_CAP_ACTIVE_MB }};
    uint64_t cap = 999ull;
    const uint64_t S = 1000000000ull;

    /* 1. NULL safety */
    assert(dada_gpu_dark_reclaim_step(NULL, 10ull * S, true, true, false, &cap) == DADA_RECLAIM_LVL_ACTIVE && cap == 192ull);

    /* 2. Quick 5 s lock-check: 0 thrash (stays ACTIVE/192 MiB) */
    assert(dada_gpu_dark_reclaim_step(&st, 10ull * S, true, true, false, &cap) == 0u && cap == 192ull);
    assert(dada_gpu_dark_reclaim_step(&st, 15ull * S, true, true, false, &cap) == 0u && cap == 192ull);
    assert(dada_gpu_dark_reclaim_step(&st, 16ull * S, false, false, false, &cap) == 0u && cap == 192ull);

    /* 3. Overnight dark slumber: <15 s ACTIVE(192) -> 15 s SOFT(64) -> 120 s DEEP(0) */
    assert(dada_gpu_dark_reclaim_step(&st, 20ull * S, true, true, false, &cap) == 0u && cap == 192ull);
    assert(dada_gpu_dark_reclaim_step(&st, 34ull * S, true, true, false, &cap) == 0u && cap == 192ull);
    assert(dada_gpu_dark_reclaim_step(&st, 35ull * S, true, true, false, &cap) == 1u && cap == 64ull);
    assert(dada_gpu_dark_reclaim_step(&st, 139ull * S, true, true, false, &cap) == 1u && cap == 64ull);
    assert(dada_gpu_dark_reclaim_step(&st, 140ull * S, true, true, false, &cap) == 2u && cap == 0ull);

    /* 4. Stray dark-screen background submit at t=200 s: NEVER bounces to 192 MiB (capped 32 MiB) */
    assert(dada_gpu_dark_reclaim_step(&st, 200ull * S, true, false, true, &cap) == 1u && cap == 32ull);
    /* Re-entering dark slumber MUST keep cap monotonically non-increasing (32 -> 32 -> 0, never 64!) */
    assert(dada_gpu_dark_reclaim_step(&st, 201ull * S, true, true, false, &cap) == 1u && cap == 32ull);
    assert(dada_gpu_dark_reclaim_step(&st, 220ull * S, true, true, false, &cap) == 1u && cap == 32ull);
    assert(dada_gpu_dark_reclaim_step(&st, 321ull * S, true, true, false, &cap) == 2u && cap == 0ull);

    /* 5. Bright screen unlock -> immediate 192 MiB restore for 0-hitch 120 Hz / 3D */
    assert(dada_gpu_dark_reclaim_step(&st, 322ull * S, false, false, false, &cap) == 0u && cap == 192ull);

    /* 6. VM pressure drain cooldown (30 s): suppresses refill to 0 MiB even on bright screen */
    st.vm_cooldown_until_ns = 352ull * S;
    assert(dada_gpu_dark_reclaim_step(&st, 323ull * S, false, false, false, &cap) == 0u && cap == 0ull);
    assert(dada_gpu_dark_reclaim_step(&st, 351ull * S, false, false, false, &cap) == 0u && cap == 0ull);
    assert(dada_gpu_dark_reclaim_step(&st, 352ull * S, false, false, false, &cap) == 0u && cap == 192ull);
}}

static void test_fuzz_50k(void) {{
    /* Stateful Markov dark/slumber bursts so 15 s SOFT, 120 s DEEP & stray-32M all exercise deeply */
    struct dada_gpu_reclaim_state st = {{ 0ull, 0ull, DADA_RECLAIM_LVL_ACTIVE, DADA_RECLAIM_CAP_ACTIVE_MB }};
    uint64_t now = 1000000000ull;
    uint64_t cool_deferred = 0, r1_deferred = 0, deep_hits = 0, stray_caps = 0;
    bool dark = false;

    for (uint32_t i = 0; i < 50000u; ++i) {{
        uint64_t r = next_u64();
        if ((i % 40u) == 0u) {{
            dark = !dark;
        }}
        now += dark ? (5000000000ull + (r % 15000000000ull)) : (10000ull + (r % 500000ull));
        uint64_t lsub = (r & 32u) ? (now - (r % 400000000ull)) : 0ull;
        uint64_t lwake = (r & 64u) ? (now - ((r >> 8) % 400000000ull)) : 0ull;
        if (!dada_gpu_slumber_cooldown_ok(now, lsub, lwake, dark)) {{
            cool_deferred++;
        }}

        uint32_t cfg = (uint32_t)((r >> 12) % 160u);
        uint32_t tgt = (uint32_t)((r >> 20) & 1u);
        uint32_t prev = (uint32_t)((r >> 22) % 300u);
        uint32_t sp = dada_gpu_preempt_spin_budget_us(cfg, tgt, prev);
        if (cfg == 0u) assert(sp == 0u);
        else if (tgt == 0u) assert(sp <= DADA_PREEMPT_SPIN_R0_MAX_US);
        else assert(sp <= DADA_PREEMPT_SPIN_R1_MAX_US);

        uint64_t lr0 = (r & 128u) ? (now - ((r >> 16) % 600000ull)) : 0ull;
        uint64_t r1w = (r & 256u) ? (now - ((r >> 24) % 2500000ull)) : 0ull;
        bool near_full = (r & 512u) != 0u;
        bool def = dada_gpu_should_defer_r1_switch(0u, 1u, now, lr0, r1w, near_full);
        if (near_full || (r1w != 0ull && now >= r1w && (now - r1w) >= DADA_R1_MAX_DEFER_NS)) {{
            assert(!def);
        }}
        if (def) r1_deferred++;

        bool sub = dark ? ((r & 31u) == 0u) : ((r & 3u) != 0u);
        bool slumb = dark && !sub;
        if ((r & 0x3fffu) == 0u) st.vm_cooldown_until_ns = now + DADA_RECLAIM_VM_COOLDOWN_NS;
        uint64_t cap = 0;
        uint32_t lvl = dada_gpu_dark_reclaim_step(&st, now, dark, slumb, sub, &cap);
        assert(lvl <= 2u);
        assert(cap == 0ull || cap == 32ull || cap == 64ull || cap == 192ull);
        if (lvl == 2u) {{
            assert(cap == 0ull);
            deep_hits++;
        }}
        if (dark && sub && cap == 32ull) stray_caps++;
    }}
    assert(cool_deferred > 10000u && r1_deferred > 2000u && deep_hits > 500u && stray_caps > 100u);
    printf("W19_C_HELPERS_PASS cool_def=%llu r1_def=%llu deep=%llu stray32=%llu\\n",
           (unsigned long long)cool_deferred, (unsigned long long)r1_deferred,
           (unsigned long long)deep_hits, (unsigned long long)stray_caps);
}}

int main(void) {{
    test_w19_slumber_cooldown();
    test_w19_spin_and_r1_coalesce();
    test_w19_dark_reclaim_hysteresis();
    test_fuzz_50k();
    return 0;
}}
"""
    compilers = find_c_compilers()
    if single_compiler:
        compilers = compilers[:1]
    with tempfile.TemporaryDirectory(prefix="gpu_w19_c_") as td:
        src = Path(td) / "w19_helpers.c"
        src.write_text(c_src, encoding="utf-8", newline="\n")
        for label, cc in compilers:
            exe = Path(td) / f"w19_helpers_{label}"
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
            assert "W19_C_HELPERS_PASS" in out, out
            print(f"  [PASS] 2.{label} Verbatim C ASan+UBSan (50k fuzz): {out.strip()}")


def test_mt_tsan_50k(single_compiler: bool, skip_tsan: bool) -> None:
    gpu_s = GPU_C.read_text(encoding="utf-8")
    defs_start = gpu_s.index("#define DADA_SLUMBER_COOLDOWN_BRIGHT_NS")
    defs_end = gpu_s.index("struct dada_gpu_reclaim_state {", defs_start)
    macro_block = gpu_s[defs_start:defs_end]
    st_def = extract_struct(gpu_s, "struct dada_gpu_reclaim_state {")
    fn_cool = extract_function(gpu_s, "\nstatic inline bool\ndada_gpu_slumber_cooldown_ok(")
    fn_spin = extract_function(gpu_s, "\nstatic inline uint32_t\ndada_gpu_preempt_spin_budget_us(")
    fn_defer = extract_function(gpu_s, "\nstatic inline bool\ndada_gpu_should_defer_r1_switch(")
    fn_rclm = extract_function(gpu_s, "\nstatic inline uint32_t\ndada_gpu_dark_reclaim_step(")

    cpp_src = f"""
#include <atomic>
#include <cassert>
#include <cinttypes>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <mutex>
#include <thread>

{macro_block}
{st_def}
{fn_cool}
{fn_spin}
{fn_defer}
{fn_rclm}

struct SimClock {{
    std::atomic<uint64_t> ns{{1000000000ull}};
    uint64_t advance(uint64_t delta) {{
        return ns.fetch_add(delta, std::memory_order_acq_rel) + delta;
    }}
    uint64_t now() const {{ return ns.load(std::memory_order_acquire); }}
}};

struct W19KernelModel {{
    std::mutex preempt_mtx;
    SimClock clk;
    std::atomic<bool> stop{{false}};
    std::atomic<bool> panel_dark{{false}};
    std::atomic<bool> slumbering{{false}};
    std::atomic<uint32_t> submit_inflight{{0}};
    std::atomic<uint64_t> last_submit_ns{{0}};
    std::atomic<uint64_t> last_r0_submit_ns{{0}};
    std::atomic<uint64_t> last_wake_ns{{0}};
    std::atomic<uint32_t> last_switch_us{{0}};
    std::atomic<uint64_t> slumb_e{{0}}, slumb_w{{0}}, slumb_def{{0}};
    std::atomic<uint64_t> r1_def{{0}}, r1_switched{{0}}, r0_switched{{0}};
    std::atomic<uint64_t> vm_cooldown_until{{0}};
    std::atomic<uint64_t> rclm_dark_since_pub{{0}};
    std::atomic<uint32_t> rclm_lvl_pub{{DADA_RECLAIM_LVL_ACTIVE}};
    std::atomic<uint32_t> rclm_cap_pub{{DADA_RECLAIM_CAP_ACTIVE_MB}};
    std::atomic<uint64_t> lockfree_reads{{0}};

    /* Protected by preempt_mtx */
    uint32_t cur_ring = 0u;
    uint32_t pending[2] = {{0u, 0u}};
    uint64_t r1_wait_start_ns = 0ull;
    dada_gpu_reclaim_state rclm_st{{0ull, 0ull, DADA_RECLAIM_LVL_ACTIVE, DADA_RECLAIM_CAP_ACTIVE_MB}};

    void update_reclaim_locked(uint64_t now_ns, bool dark, bool slumb, bool sub) {{
        rclm_st.vm_cooldown_until_ns = vm_cooldown_until.load(std::memory_order_acquire);
        (void)dada_gpu_dark_reclaim_step(&rclm_st, now_ns, dark, slumb, sub, nullptr);
        rclm_dark_since_pub.store(rclm_st.dark_idle_since_ns, std::memory_order_release);
        rclm_lvl_pub.store(rclm_st.level, std::memory_order_release);
        rclm_cap_pub.store(rclm_st.target_cap_mb, std::memory_order_release);
    }}

    void query_lockfree() {{
        dada_gpu_reclaim_state snap;
        snap.dark_idle_since_ns = rclm_dark_since_pub.load(std::memory_order_acquire);
        snap.vm_cooldown_until_ns = vm_cooldown_until.load(std::memory_order_acquire);
        snap.level = rclm_lvl_pub.load(std::memory_order_acquire);
        snap.target_cap_mb = rclm_cap_pub.load(std::memory_order_acquire);
        uint64_t cap = 0;
        uint32_t lvl = dada_gpu_dark_reclaim_step(
            &snap, clk.now(), panel_dark.load(std::memory_order_acquire),
            slumbering.load(std::memory_order_acquire), false, &cap);
        assert(lvl <= 2u);
        assert(cap == 0ull || cap == 32ull || cap == 64ull || cap == 192ull);
        if (lvl == 2u) assert(cap == 0ull);
        lockfree_reads.fetch_add(1u, std::memory_order_relaxed);
    }}

    void wake_locked() {{
        if (!slumbering.load(std::memory_order_acquire)) return;
        slumbering.store(false, std::memory_order_release);
        uint64_t wns = clk.advance(40000ull);
        last_wake_ns.store(wns, std::memory_order_release);
        slumb_w.fetch_add(1u, std::memory_order_relaxed);
        update_reclaim_locked(wns, panel_dark.load(std::memory_order_acquire), false, false);
    }}

    void try_switch_locked(uint64_t now_ns) {{
        int next = (pending[0] > 0u) ? 0 : (pending[1] > 0u ? 1 : -1);
        if (next < 0 || static_cast<uint32_t>(next) == cur_ring) {{
            if (pending[1] == 0u) r1_wait_start_ns = 0ull;
            return;
        }}
        uint32_t target = static_cast<uint32_t>(next);
        if (cur_ring == 0u && target == 1u) {{
            if (r1_wait_start_ns == 0ull) r1_wait_start_ns = now_ns;
            if (dada_gpu_should_defer_r1_switch(0u, 1u, now_ns,
                    last_r0_submit_ns.load(std::memory_order_acquire),
                    r1_wait_start_ns, pending[1] >= 8u)) {{
                r1_def.fetch_add(1u, std::memory_order_relaxed);
                return;
            }}
            r1_wait_start_ns = 0ull;
        }}
        uint32_t spin = dada_gpu_preempt_spin_budget_us(40u, target, last_switch_us.load(std::memory_order_relaxed));
        assert(spin <= (target == 0u ? DADA_PREEMPT_SPIN_R0_MAX_US : DADA_PREEMPT_SPIN_R1_MAX_US));
        uint32_t actual_sw = (target == 0u) ? 75u : 95u;
        last_switch_us.store(actual_sw, std::memory_order_relaxed);
        cur_ring = target;
        if (target == 1u) r1_switched.fetch_add(1u, std::memory_order_relaxed);
        else r0_switched.fetch_add(1u, std::memory_order_relaxed);
    }}

    void submit(uint32_t r) {{
        submit_inflight.fetch_add(1u, std::memory_order_seq_cst);
        {{
            std::lock_guard<std::mutex> lk(preempt_mtx);
            wake_locked();
            if (pending[r] < 4u) pending[r]++;
            uint64_t sns = clk.advance(r == 0u ? 40000ull : 60000ull);
            last_submit_ns.store(sns, std::memory_order_release);
            if (r == 0u) last_r0_submit_ns.store(sns, std::memory_order_release);
            else if (cur_ring == 0u && r1_wait_start_ns == 0ull) r1_wait_start_ns = sns;
            update_reclaim_locked(sns, panel_dark.load(std::memory_order_acquire), false, true);
            try_switch_locked(sns);
        }}
        submit_inflight.fetch_sub(1u, std::memory_order_seq_cst);
    }}

    void try_slumber() {{
        std::lock_guard<std::mutex> lk(preempt_mtx);
        uint64_t now_ns = clk.now();
        bool dark = panel_dark.load(std::memory_order_acquire);
        if (slumbering.load(std::memory_order_seq_cst)) {{
            update_reclaim_locked(now_ns, dark, true, false);
            return;
        }}
        if (!dada_gpu_slumber_cooldown_ok(now_ns,
                last_submit_ns.load(std::memory_order_acquire),
                last_wake_ns.load(std::memory_order_acquire), dark)) {{
            slumb_def.fetch_add(1u, std::memory_order_relaxed);
            return;
        }}
        if (submit_inflight.load(std::memory_order_seq_cst) != 0u || pending[0] != 0u || pending[1] != 0u) {{
            return;
        }}
        slumbering.store(true, std::memory_order_seq_cst);
        if (submit_inflight.load(std::memory_order_seq_cst) != 0u || pending[0] != 0u || pending[1] != 0u) {{
            slumbering.store(false, std::memory_order_release);
            return;
        }}
        slumb_e.fetch_add(1u, std::memory_order_relaxed);
        update_reclaim_locked(now_ns, dark, true, false);
    }}
}};

int main() {{
    W19KernelModel m;

    /* T1: Ring-0 backboardd bursty submitter (15,000 submits) */
    std::thread t_r0([&]() {{
        for (uint32_t i = 0; i < 15000u; ++i) {{
            m.submit(0u);
            if ((i & 31u) == 0u) m.clk.advance(400000ull);
        }}
    }});

    /* T2: Ring-1 background App submitter (5,000 submits) */
    std::thread t_r1([&]() {{
        for (uint32_t i = 0; i < 5000u; ++i) {{
            m.submit(1u);
            if ((i & 15u) == 0u) m.clk.advance(600000ull);
        }}
    }});

    /* T3: preempt_thread draining rings + advancing time + updating reclaim state */
    std::thread t_preempt([&]() {{
        uint32_t steps = 0;
        while (!m.stop.load(std::memory_order_acquire) || steps < 15000u) {{
            {{
                std::lock_guard<std::mutex> lk(m.preempt_mtx);
                uint64_t t = m.clk.advance(100000ull);
                if (!m.slumbering.load(std::memory_order_acquire)) {{
                    if (m.pending[m.cur_ring] > 0u) m.pending[m.cur_ring]--;
                    m.try_switch_locked(t);
                }}
                m.update_reclaim_locked(t, m.panel_dark.load(std::memory_order_acquire),
                                        m.slumbering.load(std::memory_order_acquire), false);
            }}
            steps++;
            if (steps > 40000u && m.stop.load(std::memory_order_acquire)) break;
        }}
    }});

    /* T4: Governor + VM-reclaim + lock-free stats reader (15,000 steps) */
    std::thread t_gov([&]() {{
        for (uint32_t i = 0; i < 15000u; ++i) {{
            if ((i % 400u) == 0u) {{
                bool next_dark = !m.panel_dark.load(std::memory_order_relaxed);
                m.panel_dark.store(next_dark, std::memory_order_release);
            }}
            if ((i % 250u) == 0u) {{
                m.clk.advance(300000000ull); /* jump 300 ms to test both deferred & eligible slumbers */
            }}
            if ((i % 1500u) == 0u) {{
                uint64_t until = m.clk.now() + DADA_RECLAIM_VM_COOLDOWN_NS;
                m.vm_cooldown_until.store(until, std::memory_order_release);
            }}
            m.try_slumber();
            m.query_lockfree();
        }}
    }});

    t_r0.join();
    t_r1.join();
    t_gov.join();
    m.stop.store(true, std::memory_order_release);
    t_preempt.join();

    /* Deterministic post-MT W19-K1..K3 contract verification (immune to TSan thread scheduling) */
    {{
        std::lock_guard<std::mutex> lk(m.preempt_mtx);
        m.wake_locked();
        m.panel_dark.store(false, std::memory_order_release);
        m.cur_ring = 0u;
        m.pending[0] = 0u;
        m.pending[1] = 1u;
        uint64_t t0 = m.clk.advance(1000000ull);
        m.last_r0_submit_ns.store(t0, std::memory_order_release);
        m.r1_wait_start_ns = t0;
        uint64_t before_r1_def = m.r1_def.load(std::memory_order_relaxed);
        /* 100 us after R0 submit (< 350 us) -> MUST defer switching down to R1! */
        m.try_switch_locked(t0 + 100000ull);
        assert(m.cur_ring == 0u && m.r1_def.load(std::memory_order_relaxed) == before_r1_def + 1u);
        /* 400 us after R0 submit (>= 350 us) -> MUST switch to R1 (zero starvation)! */
        m.try_switch_locked(t0 + 400000ull);
        assert(m.cur_ring == 1u);
        m.pending[1] = 0u;
        m.last_submit_ns.store(t0 + 400000ull, std::memory_order_release);
    }}
    /* Rapid bright slumber at +150 ms (< 250 ms) MUST defer; at +260 ms MUST enter cleanly */
    m.clk.advance(150000000ull);
    {{
        uint64_t before_sd = m.slumb_def.load(std::memory_order_relaxed);
        m.try_slumber();
        assert(!m.slumbering.load(std::memory_order_acquire));
        assert(m.slumb_def.load(std::memory_order_relaxed) == before_sd + 1u);
    }}
    m.clk.advance(120000000ull);
    m.try_slumber();
    assert(m.slumbering.load(std::memory_order_acquire));

    /* Final drain & exact balance assertions */
    {{
        std::lock_guard<std::mutex> lk(m.preempt_mtx);
        uint64_t se = m.slumb_e.load(std::memory_order_acquire);
        uint64_t sw = m.slumb_w.load(std::memory_order_acquire);
        uint64_t sl = m.slumbering.load(std::memory_order_acquire) ? 1ull : 0ull;
        assert(se >= sw && (se - sw) == sl);
        assert(m.slumb_def.load(std::memory_order_acquire) > 0u);
        assert(m.r1_def.load(std::memory_order_acquire) > 0u);
        assert(m.r1_switched.load(std::memory_order_acquire) > 0u);
        assert(m.lockfree_reads.load(std::memory_order_acquire) == 15000u);
        std::printf("W19_TSAN_MT50K_PASS slumb=%" PRIu64 "/%" PRIu64 " sl_def=%" PRIu64
                    " r1_def=%" PRIu64 " r1_sw=%" PRIu64 " lf_reads=%" PRIu64 "\\n",
                    se, sw, m.slumb_def.load(), m.r1_def.load(),
                    m.r1_switched.load(), m.lockfree_reads.load());
    }}
    return 0;
}}
"""
    compilers = find_cxx_compilers()
    if single_compiler:
        compilers = compilers[:1]
    with tempfile.TemporaryDirectory(prefix="gpu_w19_mt_") as td:
        src = Path(td) / "w19_mt.cpp"
        src.write_text(cpp_src, encoding="utf-8", newline="\n")
        for label, cxx in compilers:
            exe = Path(td) / f"w19_mt_asan_{label}"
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
            assert "W19_TSAN_MT50K_PASS" in out, out
            print(f"  [PASS] 3.{label} 4T ASan+UBSan (50k steps): {out.strip()}")

        if not skip_tsan:
            for label, cxx in compilers:
                exe = Path(td) / f"w19_mt_tsan_{label}"
                subprocess.run(
                    [cxx, "-std=c++20", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-pthread",
                     "-fsanitize=thread", "-fno-omit-frame-pointer", str(src), "-o", str(exe)],
                    check=True,
                )
                env = os.environ.copy()
                env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
                out = subprocess.check_output(wrap_setarch([str(exe)]), env=env, text=True)
                assert "W19_TSAN_MT50K_PASS" in out, out
                print(f"  [PASS] 4.{label} 4T ThreadSanitizer (50k steps, 0 races, 0 deadlocks): {out.strip()}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("repo", nargs="?", default=None)
    ap.add_argument("--single-compiler", action="store_true")
    ap.add_argument("--skip-tsan", action="store_true")
    args = ap.parse_args()
    print("=== Wave 19 Adreno 830 Kernel (hakios_dada_gpu.c) Dual-Compiler ASan+UBSan+TSan Suite ===")
    test_static_invariants()
    test_verbatim_c_helpers(args.single_compiler)
    test_mt_tsan_50k(args.single_compiler, args.skip_tsan)
    print("ALL_GPU_W19_KERNEL_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
