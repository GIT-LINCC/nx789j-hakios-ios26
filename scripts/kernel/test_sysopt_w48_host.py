#!/usr/bin/env python3
"""Host ASan+UBSan dual-compiler unit tests for Wave-48 (Ring-1 GPU compute-burst floor
and fast saturation ramp in hakios_dada_cpu.c)."""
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
    assert "dada_gpu_next_level_w48" in cpu_src
    prof = between(
        cpu_src,
        "/* ---- Pure CPU profile & ceiling calculation",
        "/* ---- End pure CPU profile calculation",
    )
    v28 = between(
        cpu_src,
        "/* ---- Pure v28 bright-screen efficiency DVFS helpers",
        "/* ---- End pure v28 bright-screen efficiency DVFS helpers",
    )
    w48 = between(
        cpu_src,
        "/* ---- Pure v58-w48 Ring-1 GPU compute-burst instant floor & fast saturation ramp",
        "/* ---- End pure v58-w48 Ring-1 GPU compute-burst instant floor & fast saturation ramp",
    )
    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define WINDOW_MS 20u
#define NSEC_PER_MSEC 1000000ull
{prof}
{v28}
{w48}
int main(void) {{
    uint32_t dn = 2;
    /* 1. Ring-1 GPU burst early wake (gpu=3, busy=0, ema=0) -> instant mid_idx=9 (734 MHz), resets dn=0 */
    assert(dada_gpu_next_level_w48(1, false, 0, true, 3, 0, 0, 3, 14, 9, 9, 15, &dn) == 9u);
    assert(dn == 0u);
    /* 2. Heavy saturation (busy=950, ema=700, gpu=9) -> fast +4 jump to 13 (next tick 14 = 1100 MHz!) */
    assert(dada_gpu_next_level_w48(1, false, 0, true, 9, 950, 700, 3, 14, 9, 9, 15, &dn) == 13u);
    assert(dada_gpu_next_level_w48(1, false, 0, true, 13, 950, 850, 3, 14, 9, 9, 15, &dn) == 14u);
    /* 3. Respects thermal/battery gpu_cap */
    assert(dada_gpu_next_level_w48(1, false, 0, true, 9, 950, 700, 3, 11, 9, 9, 15, &dn) == 11u);
    /* 4. Bright idle (!gpu_burst, busy=0, ema=0): bit-exact v28 parity (steps down cleanly) */
    uint32_t dn_a = 2, dn_b = 2;
    assert(dada_gpu_next_level_w48(1, false, 0, false, 6, 0, 0, 3, 14, 9, 9, 15, &dn_a) ==
           dada_gpu_next_level_v28(1, false, 0, 6, 0, 0, 3, 14, 9, 9, 15, &dn_b));
    assert(dn_a == dn_b);
    /* 5. Dark standby: ALWAYS drops to gpu_low even if gpu_burst passed */
    assert(dada_gpu_next_level_w48(1, true, 0, true, 14, 1000, 1000, 3, 14, 9, 9, 15, &dn) == 3u);
    puts("test_sysopt_w48_host: ALL PASSED");
    return 0;
}}
"""
    with tempfile.TemporaryDirectory(prefix="test_w48_") as td:
        src = Path(td) / "test_w48.c"
        src.write_text(harness, encoding="utf-8")
        for cc in ("clang", "gcc"):
            out = Path(td) / f"test_w48_{cc}"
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
