#!/usr/bin/env python3
"""Host ASan+UBSan dual-compiler unit tests for Wave-47 (cool 1T 4.32 GHz Prime turbo &
stock-aligned peak DDR/LLCC BCM IB tiering).
"""
from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CPU_C = ROOT / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def main() -> int:
    cpu_src = CPU_C.read_text(encoding="utf-8")
    assert "dada_cpu_prime_sc_turbo_cap_w47" in cpu_src
    assert "dada_ddr_target_ib_w47" in cpu_src
    assert "dada_ddr_step_down_ib_w47" in cpu_src
    assert "nx789j_prime_turbo" in cpu_src
    assert "nx789j_ddr_peak_ib" in cpu_src

    blocks = [
        ("/* ---- Pure CPU profile & ceiling calculation", "/* ---- End pure CPU profile calculation"),
        ("/* ---- Pure Wave-4 anti-hitch DVFS target & hysteresis helpers", "/* ---- End pure Wave-4 anti-hitch DVFS helpers"),
        ("/* ---- Pure v28 bright-screen efficiency DVFS helpers", "/* ---- End pure v28 bright-screen efficiency DVFS helpers"),
        ("/* ---- Pure v54 bright-screen GPU slumber, battery thermal & light-load C4 helpers", "/* ---- End pure v54 bright-screen thermal, GPU slumber & light-load C4 helpers"),
        ("/* ---- Pure v56 bright-screen light-load CPU DVFS, DDR tier & fan-thermal helpers", "/* ---- End pure v56 bright-screen light-load CPU DVFS, DDR tier & fan-thermal helpers"),
        ("/* ---- Pure v58-w24 bright CL5 concurrency inhibit & Prime thermal ramp damping", "/* ---- End pure v58-w24 bright CL5 concurrency inhibit & Prime thermal ramp damping"),
        ("/* ---- Pure v58-w25 cold-boot thermal envelope, dark CL5 burst inhibit & iOS thermal pressure", "/* ---- End pure v58-w25 cold-boot thermal envelope, dark CL5 burst inhibit & iOS thermal pressure"),
        ("/* ---- Pure v58-w26 smooth light-load & dark-screen DDR IB tiering helpers", "/* ---- End pure v58-w26 smooth light-load & dark-screen DDR IB tiering helpers"),
        ("/* ---- Pure v58-w29 cold-boot headroom envelope, Prime boost & dark ACV hysteresis helpers", "/* ---- End pure v58-w29 cold-boot headroom envelope, Prime boost & dark ACV hysteresis helpers"),
        ("/* ---- Pure v58-w46 WALT compute-burst, deadlock-free DVFS & thermal headroom helpers", "/* ---- End pure v58-w46 WALT compute-burst, deadlock-free DVFS & thermal headroom helpers"),
        ("/* ---- Pure v58-w47 thermal-guarded 1T 4.32 GHz Prime turbo & stock-aligned DDR/LLCC peak IB", "/* ---- End pure v58-w47 thermal-guarded 1T 4.32 GHz Prime turbo & stock-aligned DDR/LLCC peak IB"),
    ]
    extracted = "\n".join(between(cpu_src, s, e) for s, e in blocks)

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define WINDOW_MS 20u
#define NSEC_PER_MSEC 1000000ull

{extracted}

int main(void) {{
    const uint32_t prime_khz[16] = {{
        1017600, 1209600, 1401600, 1689600, 1958400, 2246400, 2476800, 2688000,
        2880000, 3110400, 3302400, 3532800, 3801600, 4089600, 4204800, 4320000
    }};

    /* 1. Cool 1T profile=1 compute burst -> unlocks L15 (4320.0 MHz) */
    assert(dada_cpu_prime_sc_turbo_cap_w47(true, 1, false, true, 11, 11, 13, 16, prime_khz, 0, 200, 1000, 620, 330, 0) == 15u);
    /* turbo_en=false -> falls back to W46 4.09 GHz (L13) */
    assert(dada_cpu_prime_sc_turbo_cap_w47(false, 1, false, true, 11, 11, 13, 16, prime_khz, 0, 200, 1000, 620, 330, 0) == 13u);
    /* Cool 1T gaming profile=2 -> unlocks L15 (4320.0 MHz) */
    assert(dada_cpu_prime_sc_turbo_cap_w47(true, 2, false, false, 13, 13, 13, 16, prime_khz, 0, 200, 1000, 620, 330, 0) == 15u);
    /* Multi-core (2x Prime or heavy Perf) -> falls back strictly to L11 (p1) / L13 (p2) */
    assert(dada_cpu_prime_sc_turbo_cap_w47(true, 1, false, true, 11, 11, 13, 16, prime_khz, 0, 200, 1800, 620, 330, 0) == 11u);
    assert(dada_cpu_prime_sc_turbo_cap_w47(true, 2, false, true, 13, 13, 13, 16, prime_khz, 0, 2500, 1000, 620, 330, 0) == 13u);
    /* Thermal guards: SoC >= 74.0 C drops from L15 back to L13 (4.09G); SoC >= 78.0 C drops to L11 */
    assert(dada_cpu_prime_sc_turbo_cap_w47(true, 1, false, true, 11, 11, 13, 16, prime_khz, 0, 200, 1000, 740, 330, 0) == 13u);
    assert(dada_cpu_prime_sc_turbo_cap_w47(true, 1, false, true, 11, 11, 13, 16, prime_khz, 0, 200, 1000, 780, 330, 0) == 11u);
    /* Battery >= 38.5 C drops to L13; dark or override stays clamped */
    assert(dada_cpu_prime_sc_turbo_cap_w47(true, 1, false, true, 11, 11, 13, 16, prime_khz, 0, 200, 1000, 620, 385, 0) == 13u);
    assert(dada_cpu_prime_sc_turbo_cap_w47(true, 1, true,  true, 11, 11, 13, 16, prime_khz, 0, 200, 1000, 620, 330, 0) == 11u);
    assert(dada_cpu_prime_sc_turbo_cap_w47(true, 1, false, true, 11, 11, 13, 16, prime_khz, 3532800, 200, 1000, 620, 330, 0) == 11u);

    /* 2. Stock-aligned peak DDR/LLCC IB scaling */
    /* Heavy Prime >= 3.51 GHz compute burst -> 0x3fff peak */
    assert(dada_ddr_target_ib_w47(1, false, false, 0, true, 0, 0, 0, 10, 2400000, 200, 500000, 13, 4089600, 1000, 4089000, 0x3fff, 0x2000, 0x600, 0x200) == 0x3fffu);
    /* Heavy GPU idx>=11 ema>=450 -> 0x3fff peak */
    assert(dada_ddr_target_ib_w47(1, false, false, 0, false, 11, 900, 500, 5, 1363200, 200, 300000, 0, 1017600, 0, 0, 0x3fff, 0x2000, 0x600, 0x200) == 0x3fffu);
    /* Normal touch Stage-1 without heavy Prime/GPU -> stays 0x2000 (zero light-UI extra power) */
    assert(dada_ddr_target_ib_w47(1, false, false, 1, false, 7, 100, 100, 7, 1785600, 300, 500000, 5, 2246400, 200, 400000, 0x3fff, 0x2000, 0x600, 0x200) == 0x2000u);
    /* Bright idle -> stays 0x600 */
    assert(dada_ddr_target_ib_w47(1, false, false, 0, false, 0, 0, 0, 0, 384000, 100, 40000, 0, 1017600, 0, 0, 0x3fff, 0x2000, 0x600, 0x200) == 0x600u);
    /* Dark standby -> stays 0x200 even if compute_burst passed */
    assert(dada_ddr_target_ib_w47(1, true,  false, 0, true, 12, 1000, 1000, 14, 3072000, 1000, 3072000, 13, 4089600, 1000, 4089000, 0x3fff, 0x2000, 0x600, 0x200) == 0x200u);
    /* Smooth step-down: bright 0x3fff -> 0x2000 -> 0x1000 -> 0x600 */
    assert(dada_ddr_step_down_ib_w47(1, false, 0, 0x3fff, 0x600, 0x2000, 0x600, 0x200) == 0x2000u);
    assert(dada_ddr_step_down_ib_w47(1, false, 0, 0x2000, 0x600, 0x2000, 0x600, 0x200) == 0x1000u);
    assert(dada_ddr_step_down_ib_w47(1, false, 0, 0x1000, 0x600, 0x2000, 0x600, 0x200) == 0x600u);
    /* Dark fadeout preserves W26: dark_ticks<5 -> 0x600, dark_ticks>=5 -> 0x200 */
    assert(dada_ddr_step_down_ib_w47(1, true, 2, 0x3fff, 0x200, 0x2000, 0x600, 0x200) == 0x600u);
    assert(dada_ddr_step_down_ib_w47(1, true, 6, 0x3fff, 0x200, 0x2000, 0x600, 0x200) == 0x200u);

    puts("test_sysopt_w47_host: ALL PASSED");
    return 0;
}}
"""

    with tempfile.TemporaryDirectory(prefix="test_w47_") as td:
        src = Path(td) / "test_w47.c"
        src.write_text(harness, encoding="utf-8")
        for cc in ("clang", "gcc"):
            out = Path(td) / f"test_w47_{cc}"
            subprocess.run(
                [cc, "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                 "-fsanitize=address,undefined", str(src), "-o", str(out)],
                check=True,
            )
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=0"
            subprocess.run([str(out)], check=True, env=env)
            print(f"PASS ({cc} ASan+UBSan)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
