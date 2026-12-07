#!/usr/bin/env python3
"""Wave 24 Host Regression Suite: pandora_sink Console Coalescing, Bright CL5 Concurrency Inhibit & Prime Thermal Ramp Damping.

Targets real silicon findings from v58-wave17 COM6 serial log:
  - pandora-sink L1820..2230: 24 identical spam lines worsening QCOM USB LOSS contention=218
  - dcpu/psci L3829..7962: boot high-concurrency (Perf 55-65%, Prime 31-44%) triggering cl5=1014,
    d=165 (16.3% DENIED) and L3829 hottest 86.9 C peak with Prime at 3283 MHz

Gates:
  [1/5] Static hygiene (pure LF, FP_ARITH=0, 0 new boot-args, 0 new timers, wiring invariants)
  [2/5] Dual-compiler (clang + gcc) ASan+UBSan pandora_sink coalescer + v58-wave17 replay
  [3/5] Dual-compiler (clang + gcc) ASan+UBSan CPU/PSCI bright CL5 inhibit & Prime thermal ramp damping
  [4/5] Dual-compiler (clang + gcc) TSan concurrency stress (setarch -R)
  [5/5] Unified runner auto-enrollment (sysopt + core, other=0)
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
SINK_C = REPO / "userland/pandora_sink.c"
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
PSCI_C = REPO / "patches/xnu-12377/added/osfmk/arm64/psci_smp.c"
RUNNER_PY = REPO / "scripts/kernel/run_all_host_tests.py"


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i + len(start))
    return src[i:j]


def strip_c_comments(s: str) -> str:
    s = re.sub(r"/\*.*?\*/", " ", s, flags=re.S)
    s = re.sub(r"//[^\n]*", "", s)
    return s


def assert_no_fp_tokens(code: str, label: str) -> None:
    nc = strip_c_comments(code)
    for bad in ("float", "double", "__fp16", "_Float16"):
        assert not re.search(rf"\b{bad}\b", nc), f"Forbidden FP type {bad!r} in {label}"
        assert bad not in nc, f"Forbidden FP substring {bad!r} in {label}"
    assert not re.search(r"\b\d+\.\d+", nc), f"Forbidden FP literal in {label}"


def find_compilers() -> list[str]:
    found: list[str] = []
    for name in ("clang", "gcc"):
        sys_cc = Path("/usr/bin") / name
        if os.name == "posix" and sys_cc.is_file() and os.access(sys_cc, os.X_OK):
            found.append(str(sys_cc))
            continue
        p = shutil.which(name)
        if p:
            found.append(p)
    assert found, "No host C compiler (clang/gcc) found"
    return found


def compile_and_run_c(
    cc: str,
    src_text: str,
    extra_flags: list[str],
    expect: str,
    tag: str,
    disable_aslr: bool = False,
) -> None:
    with tempfile.TemporaryDirectory(prefix=f"w24-{tag}-") as td:
        src = Path(td) / f"{tag}.c"
        exe = Path(td) / tag
        src.write_text(src_text, encoding="utf-8")
        cmd = [
            cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Wno-unused-function", "-Werror",
            *extra_flags, str(src), "-o", str(exe),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        assert proc.returncode == 0, f"{tag} compile failed ({Path(cc).name}):\n{proc.stderr}"
        run_cmd = [str(exe)]
        if disable_aslr and os.name == "posix" and shutil.which("setarch"):
            run_cmd = ["setarch", os.uname().machine, "-R", str(exe)]
        run = subprocess.run(run_cmd, capture_output=True, text=True, timeout=60)
        assert run.returncode == 0, f"{tag} run failed ({Path(cc).name}):\n{run.stdout}\n{run.stderr}"
        assert expect in run.stdout, f"{tag} missing marker {expect!r}: {run.stdout}"


def gate1_static() -> None:
    forbidden = b"anni" + b"bale"
    for p in (SINK_C, CPU_C, PSCI_C, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CRLF detected in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"
        raw.decode("utf-8")

    sink_s = SINK_C.read_text(encoding="utf-8")
    cpu_s = CPU_C.read_text(encoding="utf-8")
    psci_s = PSCI_C.read_text(encoding="utf-8")

    # 1A. pandora_sink.c pure block, zero background timers, coalescing wiring
    sink_w24 = between(sink_s, "/* PANDORA_SINK_W24_PURE_START */", "/* PANDORA_SINK_W24_PURE_END */")
    assert_no_fp_tokens(sink_w24, "pandora_sink.c Wave-24 pure block")
    sink_nc = strip_c_comments(sink_s)
    for bad_timer in ("dispatch_source", "setitimer", "timer_create", "pthread_create"):
        assert bad_timer not in sink_nc, f"Forbidden background timer/thread {bad_timer!r} in pandora_sink.c"
    assert "pandora_sink_log_record_w24(" in sink_nc
    assert "shutdown summary total=" in sink_nc

    # 1B. psci_smp.c pure block, 0 new boot-args, idle ordering intact
    psci_w24 = between(psci_s, "/* W24_PSCI_BRIGHT_CL5_PURE_START */", "/* W24_PSCI_BRIGHT_CL5_PURE_END */")
    assert_no_fp_tokens(psci_w24, "psci_smp.c Wave-24 pure block")
    assert psci_s.count("PE_parse_boot_argn(") == 5, f"Unexpected boot-arg count in psci_smp.c: {psci_s.count('PE_parse_boot_argn(')}"
    idle_fn = between(psci_s, "bool\npsci_smp_idle(uint64_t rem_ns)\n{", "\nextern void hakios_cpu_idle_set_panel_dark")
    idle_nc = strip_c_comments(idle_fn)
    assert "printf(" not in idle_nc and "kprintf(" not in idle_nc
    assert idle_nc.index("psci_cl5_bright_busy_block_w24(") < idle_nc.index("psci_should_vote_cl5_w23(")
    assert "void\nhakios_psci_set_bright_cl5_inhibit(bool inhibit)" in psci_s
    assert "uint64_t\npsci_smp_cl5_busy_skips(void)" in psci_s

    # 1C. hakios_dada_cpu.c pure block, 0 new boot-args, wiring & sysctl telemetry
    cpu_w24 = between(
        cpu_s,
        "/* ---- Pure v58-w24 bright CL5 concurrency inhibit & Prime thermal ramp damping",
        "/* ---- End pure v58-w24 bright CL5 concurrency inhibit & Prime thermal ramp damping",
    )
    assert_no_fp_tokens(cpu_w24, "hakios_dada_cpu.c Wave-24 pure block")
    assert "PE_parse_boot_argn" not in strip_c_comments(cpu_w24)
    cpu_nc = strip_c_comments(cpu_s)
    assert "dada_cpu_init_level_w24(" in cpu_nc
    assert "dada_bright_cl5_inhibit_update_w24(" in cpu_nc
    assert "dada_cpu_prime_ramp_damp_lvl_w24(" in cpu_nc
    assert "hakios_psci_set_bright_cl5_inhibit(" in cpu_nc
    assert "cl5_inh=%u/%llu pr_damp=%llu" in cpu_s

    print("  [1/5] Static hygiene, pure LF (CR=0), FP_ARITH=0, 0 new boot-args/timers PASS")


def gate2_pandora_sink_dual_cc_asan() -> None:
    sink_s = SINK_C.read_text(encoding="utf-8")
    sink_w24 = between(sink_s, "/* PANDORA_SINK_W24_PURE_START */", "/* PANDORA_SINK_W24_PURE_END */")

    harness = (
        r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
"""
        + sink_w24
        + r"""
static void test_v58_wave17_boot_replay(void) {
    /* Exact replay of v58-wave17 COM6 L1820..2230 (24 messages across 3 services) */
    struct pandora_log_tracker_w24 tr;
    memset(&tr, 0, sizeof(tr));
    struct pandora_log_decision_w24 dec;

    const struct { int32_t svc; uint8_t act; uint64_t t_ms; } seq[24] = {
        { 0, PANDORA_ACT_IMM_DROP_W24, 100 }, { 0, PANDORA_ACT_IMM_DROP_W24, 102 },
        { 0, PANDORA_ACT_IMM_DROP_W24, 150 }, { 2, PANDORA_ACT_IMM_DROP_W24, 200 },
        { 0, PANDORA_ACT_IMM_DROP_W24, 210 }, { 0, PANDORA_ACT_IMM_DROP_W24, 212 },
        { 0, PANDORA_ACT_IMM_DROP_W24, 214 }, { 0, PANDORA_ACT_IMM_DROP_W24, 220 },
        { 0, PANDORA_ACT_IMM_DROP_W24, 225 }, { 0, PANDORA_ACT_BURST_W24,    227 },
        { 0, PANDORA_ACT_BURST_W24,    260 }, { 1, PANDORA_ACT_IMM_DROP_W24, 262 },
        { 1, PANDORA_ACT_IMM_DROP_W24, 340 }, { 0, PANDORA_ACT_IMM_DROP_W24, 342 },
        { 1, PANDORA_ACT_IMM_DROP_W24, 344 }, { 1, PANDORA_ACT_IMM_DROP_W24, 346 },
        { 0, PANDORA_ACT_IMM_DROP_W24, 420 }, { 2, PANDORA_ACT_IMM_DROP_W24, 435 },
        { 2, PANDORA_ACT_IMM_DROP_W24, 437 }, { 0, PANDORA_ACT_IMM_DROP_W24, 450 },
        { 0, PANDORA_ACT_IMM_DROP_W24, 452 }, { 0, PANDORA_ACT_IMM_DROP_W24, 470 },
        { 0, PANDORA_ACT_IMM_DROP_W24, 480 }, { 1, PANDORA_ACT_IMM_DROP_W24, 530 },
    };
    uint32_t cons = 0u, summary = 0u;
    for (unsigned i = 0; i < 24u; i++) {
        pandora_sink_log_record_w24(&tr, seq[i].svc, 1999646836, seq[i].act,
            seq[i].t_ms * 1000000ull, &dec);
        if (dec.emit_console) cons++;
        if (dec.is_summary) summary++;
    }
    /* Exact 24 -> 4 console lines (-83.3% spam) while accounting 100% of all 24 drops */
    assert(cons == 4u && tr.console_emitted == 4u);
    assert(summary == 0u);
    assert(tr.total_messages == 24ull && tr.overflow_messages == 0ull);
}

static void test_milestones_interval_and_budgets(void) {
    struct pandora_log_tracker_w24 tr;
    memset(&tr, 0, sizeof(tr));
    struct pandora_log_decision_w24 dec;
    uint64_t t = 1000000000ull;

    /* 1..5000 identical messages on 1 key -> emits at 1, 64, 256, 1024, 4096 (5 total!) */
    uint32_t emitted = 0u;
    uint64_t milestones[5] = { 1ull, 64ull, 256ull, 1024ull, 4096ull };
    uint64_t exp_supp[5]   = { 0ull, 63ull, 192ull, 768ull, 3072ull };
    for (uint64_t n = 1ull; n <= 5000ull; n++) {
        t += 1000000ull; /* +1 ms (well below 60 s interval) */
        pandora_sink_log_record_w24(&tr, 0, 1999646836, PANDORA_ACT_IMM_DROP_W24, t, &dec);
        if (dec.emit_console) {
            assert(emitted < 5u);
            assert(dec.key_total == milestones[emitted]);
            assert(dec.key_suppressed == exp_supp[emitted]);
            assert(dec.is_summary == (emitted > 0u));
            emitted++;
        }
    }
    assert(emitted == 5u && tr.total_messages == 5000ull);

    /* Clock rollback must NOT falsely trigger 60 s interval */
    pandora_sink_log_record_w24(&tr, 0, 1999646836, PANDORA_ACT_IMM_DROP_W24, 100ull, &dec);
    assert(!dec.emit_console && !dec.emit_oslog && tr.total_messages == 5001ull);

    /* 59.9 s after last emit: still suppressed */
    uint64_t last_t = tr.slots[0].last_emit_ns;
    pandora_sink_log_record_w24(&tr, 0, 1999646836, PANDORA_ACT_IMM_DROP_W24,
        last_t + PANDORA_LOG_SUMMARY_NS_W24 - 1ull, &dec);
    assert(!dec.emit_console && !dec.emit_oslog);

    /* Exactly +60.0 s after last emit: message-driven summary fires */
    pandora_sink_log_record_w24(&tr, 0, 1999646836, PANDORA_ACT_IMM_DROP_W24,
        last_t + PANDORA_LOG_SUMMARY_NS_W24, &dec);
    assert(dec.emit_console && dec.emit_oslog && dec.is_summary);
    assert(dec.key_total == 5003ull && dec.key_suppressed == 907ull);

    /* Table saturation (>32 unique keys) + console budget cap (32) */
    memset(&tr, 0, sizeof(tr));
    for (int32_t k = 0; k < 50; k++) {
        pandora_sink_log_record_w24(&tr, k, 100 + k, PANDORA_ACT_IMM_DROP_W24,
            1000000000ull + (uint64_t)k * 1000ull, &dec);
        if (k < (int32_t)PANDORA_LOG_SLOTS_W24) {
            assert(dec.emit_console && !dec.is_summary);
        } else {
            assert(!dec.emit_console && !dec.emit_oslog);
        }
    }
    assert(tr.total_messages == 50ull);
    assert(tr.overflow_messages == 18ull);
    assert(tr.console_emitted == PANDORA_LOG_CONSOLE_BUDGET_W24);
    assert(tr.oslog_emitted == PANDORA_LOG_SLOTS_W24);

    /* Console budget exhausted, os_log budget still accepts milestones up to 128 */
    uint64_t t2 = 2000000000ull;
    for (int i = 0; i < 63; i++) {
        t2 += 1000ull;
        pandora_sink_log_record_w24(&tr, 0, 100, PANDORA_ACT_IMM_DROP_W24, t2, &dec);
    }
    assert(!dec.emit_console && dec.emit_oslog && dec.is_summary && dec.key_total == 64ull);
    assert(tr.console_emitted == PANDORA_LOG_CONSOLE_BUDGET_W24);
}

int main(void) {
    test_v58_wave17_boot_replay();
    test_milestones_interval_and_budgets();
    printf("W24_PANDORA_SINK_ASAN_PASS\n");
    return 0;
}
"""
    )

    compilers = find_compilers()
    for cc in compilers:
        compile_and_run_c(
            cc,
            harness,
            ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"],
            "W24_PANDORA_SINK_ASAN_PASS",
            f"sink-{Path(cc).name}",
        )
    print(f"  [2/5] pandora_sink Wave 24 ASan+UBSan + v58-wave17 replay PASS ({', '.join(Path(c).name for c in compilers)})")


def gate3_cpu_psci_dual_cc_asan() -> None:
    cpu_s = CPU_C.read_text(encoding="utf-8")
    psci_s = PSCI_C.read_text(encoding="utf-8")

    cpu_w24 = between(
        cpu_s,
        "/* ---- Pure v58-w24 bright CL5 concurrency inhibit & Prime thermal ramp damping",
        "/* ---- End pure v58-w24 bright CL5 concurrency inhibit & Prime thermal ramp damping",
    )
    psci_w24 = between(psci_s, "/* W24_PSCI_BRIGHT_CL5_PURE_START */", "/* W24_PSCI_BRIGHT_CL5_PURE_END */")

    harness = (
        r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define WINDOW_MS 20u
"""
        + cpu_w24 + "\n"
        + psci_w24 + "\n"
        + r"""
/* SM8750 Oryon Prime 16-level OPP table (kHz) */
static const uint32_t prime_khz[16] = {
    1017600u, 1248000u, 1478400u, 1689600u,
    1958400u, 2246400u, 2476800u, 2668800u,
    2880000u, 3072000u, 3283200u, 3532800u,
    3763200u, 4089600u, 4185600u, 4320000u,
};

static void test_init_level(void) {
    assert(dada_cpu_init_level_w24(8u, 13u, 16u) == 8u);
    assert(dada_cpu_init_level_w24(5u, 11u, 16u) == 5u);
    assert(dada_cpu_init_level_w24(11u, 11u, 16u) == 11u);
    assert(dada_cpu_init_level_w24(14u, 11u, 16u) == 11u); /* > top_sustained -> clamp */
    assert(dada_cpu_init_level_w24(~0u, 11u, 16u) == 11u); /* invalid SCMI read -> fallback */
    assert(dada_cpu_init_level_w24(0u, 0u, 0u) == 0u);
}

static void test_bright_cl5_inhibit_and_v58_wave17_boot_replay(void) {
    struct dada_bright_cl5_inhibit_w24 st;
    memset(&st, 0, sizeof(st));

    /* Dark screen ALWAYS returns false regardless of load */
    assert(!dada_bright_cl5_inhibit_update_w24(&st, true, true, 20u, 900u, 1800u, 900u));
    assert(!psci_cl5_bright_busy_block_w24(true, true));
    assert(psci_cl5_bright_busy_block_w24(false, true));
    assert(!psci_cl5_bright_busy_block_w24(false, false));

    /* Disabled ALWAYS returns false */
    assert(!dada_bright_cl5_inhibit_update_w24(&st, false, false, 20u, 900u, 1800u, 900u));

    /* Quiet bright load stays uninhibited (allows Prime CL5) */
    assert(!dada_bright_cl5_inhibit_update_w24(&st, true, false, 20u, 80u, 120u, 150u));
    assert(st.active == 0u && st.hold_ms == 0u);

    /* Replay v58-wave17 boot 30 s (1500 ticks @ 20 ms):
     *   0..10 s: Perf 57%, Prime 34%/34% (sum 680)
     *  10..20 s: Perf 65%, Prime 42%/44% (sum 860)
     *  20..30 s: Perf 60%, Prime 38%/31% (sum 690)
     *  30..35 s: Settled bright idle (Perf 10%, Prime 4%/2%) */
    uint32_t boot_inhibited = 0u;
    for (int tick = 0; tick < 1500; tick++) {
        uint32_t p0 = (tick < 500) ? 570u : (tick < 1000 ? 650u : 600u);
        uint32_t p1 = (tick < 500) ? 340u : (tick < 1000 ? 440u : 380u);
        uint32_t p1_sum = (tick < 500) ? 680u : (tick < 1000 ? 860u : 690u);
        bool inh = dada_bright_cl5_inhibit_update_w24(&st, true, false, 20u, p1, p1_sum, p0);
        if (psci_cl5_bright_busy_block_w24(false, inh)) {
            boot_inhibited++;
        }
    }
    /* 100% of boot storm inhibited -> cuts doomed Prime CL5 & DENIED traps during boot */
    assert(boot_inhibited == 1500u);

    /* Settled bright idle: holds for exactly 400 ms (19 ticks remaining), clears on tick 20 */
    for (int tick = 0; tick < 19; tick++) {
        assert(dada_bright_cl5_inhibit_update_w24(&st, true, false, 20u, 40u, 60u, 100u));
    }
    assert(!dada_bright_cl5_inhibit_update_w24(&st, true, false, 20u, 40u, 60u, 100u));
    assert(st.active == 0u && st.hold_ms == 0u);

    /* Instant clear on panel_dark transition even while hold_ms == 400 */
    assert(dada_bright_cl5_inhibit_update_w24(&st, true, false, 20u, 300u, 500u, 400u));
    assert(!dada_bright_cl5_inhibit_update_w24(&st, true, true, 20u, 300u, 500u, 400u));
    assert(st.active == 0u && st.hold_ms == 0u);
}

static void test_prime_thermal_ramp_damping(void) {
    const uint32_t knee = 5u; /* 2246.4 MHz */
    const uint32_t cap = 11u; /* 3532.8 MHz */

    /* 1. Strict bypasses: Perf, touch, Gaming, legacy, dark, sub-knee */
    assert(dada_cpu_prime_ramp_damp_lvl_w24(1, 1, 0u, false, 0u, 869, 0, 5u, 11u, knee, cap, prime_khz) == 11u);
    assert(dada_cpu_prime_ramp_damp_lvl_w24(1, 1, 1u, false, 1u, 869, 0, 5u, 11u, knee, cap, prime_khz) == 11u);
    assert(dada_cpu_prime_ramp_damp_lvl_w24(1, 1, 1u, false, 2u, 869, 0, 5u, 11u, knee, cap, prime_khz) == 11u);
    assert(dada_cpu_prime_ramp_damp_lvl_w24(1, 2, 1u, false, 0u, 869, 0, 5u, 11u, knee, cap, prime_khz) == 11u);
    assert(dada_cpu_prime_ramp_damp_lvl_w24(0, 1, 1u, false, 0u, 869, 0, 5u, 11u, knee, cap, prime_khz) == 11u);
    assert(dada_cpu_prime_ramp_damp_lvl_w24(1, 1, 1u, true,  0u, 869, 0, 5u, 11u, knee, cap, prime_khz) == 11u);
    assert(dada_cpu_prime_ramp_damp_lvl_w24(1, 1, 1u, false, 0u, 869, 0, 0u, 5u,  knee, cap, prime_khz) == 5u);

    /* 2. Cool non-touch Geekbench/sustained compute (65 C, fan=0): +2 OPP/tick -> reaches full 3.53 GHz in 3 ticks (60 ms) */
    uint32_t cur = 5u;
    cur = dada_cpu_prime_ramp_damp_lvl_w24(1, 1, 1u, false, 0u, 650, 0, cur, 11u, knee, cap, prime_khz);
    assert(cur == 7u); /* 2668.8 MHz */
    cur = dada_cpu_prime_ramp_damp_lvl_w24(1, 1, 1u, false, 0u, 650, 0, cur, 11u, knee, cap, prime_khz);
    assert(cur == 9u); /* 3072.0 MHz */
    cur = dada_cpu_prime_ramp_damp_lvl_w24(1, 1, 1u, false, 0u, 650, 0, cur, 11u, knee, cap, prime_khz);
    assert(cur == 11u); /* 3532.8 MHz full peak in 60 ms! */

    /* 3. Passive pre-throttle zone:
     *    - 79.0 C (>=78 C): +1 OPP/tick without soft ceiling yet
     *    - 82.5 C (>=82 C): soft ceiling <= 2880 MHz (L8)
     *    - 86.9 C (L3829 peak, >=85 C): soft ceiling <= 2668.8 MHz (L7), even when cur==want==L10! */
    assert(dada_cpu_prime_ramp_damp_lvl_w24(1, 1, 1u, false, 0u, 790, 0, 5u, 11u, knee, cap, prime_khz) == 6u);
    assert(dada_cpu_prime_ramp_damp_lvl_w24(1, 1, 1u, false, 0u, 825, 0, 9u, 11u, knee, cap, prime_khz) == 8u);
    assert(prime_khz[8] == 2880000u);
    assert(dada_cpu_prime_ramp_damp_lvl_w24(1, 1, 1u, false, 0u, 869, 0, 10u, 10u, knee, cap, prime_khz) == 7u);
    assert(prime_khz[7] == 2668800u);

    /* 4. Active RedMagic fan (fan=50% >= 40%): respects user fan -> NO passive thermal soft cap, normal +2 OPP/tick */
    assert(dada_cpu_prime_ramp_damp_lvl_w24(1, 1, 1u, false, 0u, 869, 50, 9u, 11u, knee, cap, prime_khz) == 11u);
}

int main(void) {
    test_init_level();
    test_bright_cl5_inhibit_and_v58_wave17_boot_replay();
    test_prime_thermal_ramp_damping();
    printf("W24_CPU_PSCI_ASAN_PASS\n");
    return 0;
}
"""
    )

    compilers = find_compilers()
    for cc in compilers:
        compile_and_run_c(
            cc,
            harness,
            ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"],
            "W24_CPU_PSCI_ASAN_PASS",
            f"cpu-psci-{Path(cc).name}",
        )
    print(f"  [3/5] CPU/PSCI Wave 24 ASan+UBSan + boot trace replay PASS ({', '.join(Path(c).name for c in compilers)})")


def gate4_dual_cc_tsan() -> None:
    psci_s = PSCI_C.read_text(encoding="utf-8")
    psci_w24 = between(psci_s, "/* W24_PSCI_BRIGHT_CL5_PURE_START */", "/* W24_PSCI_BRIGHT_CL5_PURE_END */")

    harness = (
        r"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
"""
        + psci_w24
        + r"""
static volatile uint32_t g_bright_cl5_inh = 0u;
static volatile uint32_t g_policy_flags = 0u;
static volatile uint64_t g_busy_skips = 0ull;
static volatile uint32_t g_done = 0u;

static void *worker_governor(void *arg) {
    (void)arg;
    for (int i = 0; i < 8000; i++) {
        uint32_t dark = (i % 10 == 0) ? 2u : 0u;
        uint32_t inh = (dark == 0u && (i & 1) != 0) ? 1u : 0u;
        __atomic_store_n(&g_policy_flags, dark, __ATOMIC_RELEASE);
        if (__atomic_load_n(&g_bright_cl5_inh, __ATOMIC_RELAXED) != inh) {
            __atomic_store_n(&g_bright_cl5_inh, inh, __ATOMIC_RELEASE);
        }
    }
    __atomic_store_n(&g_done, 1u, __ATOMIC_RELEASE);
    return NULL;
}

static void *worker_prime_idle(void *arg) {
    (void)arg;
    while (!__atomic_load_n(&g_done, __ATOMIC_ACQUIRE)) {
        bool dark = (__atomic_load_n(&g_policy_flags, __ATOMIC_RELAXED) & 2u) != 0u;
        bool inh = __atomic_load_n(&g_bright_cl5_inh, __ATOMIC_RELAXED) != 0u;
        if (psci_cl5_bright_busy_block_w24(dark, inh)) {
            __atomic_add_fetch(&g_busy_skips, 1ull, __ATOMIC_RELAXED);
        }
    }
    return NULL;
}

int main(void) {
    pthread_t gov, p5, p6;
    assert(pthread_create(&gov, NULL, worker_governor, NULL) == 0);
    assert(pthread_create(&p5, NULL, worker_prime_idle, NULL) == 0);
    assert(pthread_create(&p6, NULL, worker_prime_idle, NULL) == 0);
    pthread_join(gov, NULL);
    pthread_join(p5, NULL);
    pthread_join(p6, NULL);
    printf("W24_TSAN_CONCURRENCY_PASS\n");
    return 0;
}
"""
    )

    compilers = find_compilers()
    for cc in compilers:
        compile_and_run_c(
            cc,
            harness,
            ["-fsanitize=thread", "-pthread"],
            "W24_TSAN_CONCURRENCY_PASS",
            f"tsan-{Path(cc).name}",
            disable_aslr=True,
        )
    print(f"  [4/5] Dual-compiler TSan concurrency stress PASS ({', '.join(Path(c).name for c in compilers)})")


def gate5_runner_enrollment() -> None:
    with tempfile.TemporaryDirectory(prefix="w24-runner-") as td:
        full_json = Path(td) / "full.json"
        fast_json = Path(td) / "fast.json"
        core_json = Path(td) / "core.json"

        for args, out in (
            (["--list"], full_json),
            (["--fast", "--list"], fast_json),
            (["--tier", "core", "--list"], core_json),
        ):
            subprocess.run(
                [sys.executable, str(RUNNER_PY), "--repo", str(REPO), *args, "--json", str(out)],
                capture_output=True,
                text=True,
                check=True,
            )

        full_d = json.loads(full_json.read_text(encoding="utf-8"))
        fast_d = json.loads(fast_json.read_text(encoding="utf-8"))
        core_d = json.loads(core_json.read_text(encoding="utf-8"))

        assert full_d["by_subsystem"].get("other", 0) == 0, f"Unclassified suites in 'other': {full_d['by_subsystem']}"
        assert 5 <= fast_d["selected_total"] <= 20, f"Fast tier budget exceeded: {fast_d['selected_total']}"
        core_by_name = {s["name"]: s for s in core_d["suites"]}
        assert "test_sysopt_wave24_host.py" in core_by_name
        assert core_by_name["test_sysopt_wave24_host.py"]["subsystem"] == "sysopt"

    print(
        f"  [5/5] Unified runner auto-enrollment PASS (discovered={full_d['discovered_total']}, "
        f"fast={fast_d['selected_total']}, core={core_d['selected_total']}, other=0)"
    )


def main() -> int:
    print(f"=== NX789J Wave 24 pandora_sink + Bright CL5 + Prime Thermal Ramp Suite (repo={REPO}) ===")
    gate1_static()
    gate2_pandora_sink_dual_cc_asan()
    gate3_cpu_psci_dual_cc_asan()
    gate4_dual_cc_tsan()
    gate5_runner_enrollment()
    print("=== ALL WAVE 24 SYSOPT GATES PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
