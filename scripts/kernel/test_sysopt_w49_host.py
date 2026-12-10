#!/usr/bin/env python3
"""Host-side unit tests (Clang + GCC ASan+UBSan) for v58 Wave 49:
  - dada_cpu_dark_cap_lvl_w49: dark-standby Oryon efficiency ceiling (Perf 1.79 GHz / Prime 1.96 GHz)
  - dada_ddr_hold_ticks_w49 & dada_ddr_step_down_ib_w49: fast post-burst 0x3fff peak release
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DADA_CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"


def extract_between(text: str, start_marker: str, end_marker: str) -> str:
    s = text.index(start_marker)
    e = text.index(end_marker, s) + len(end_marker)
    return text[s:e]


def main() -> int:
    src = DADA_CPU_C.read_text(encoding="utf-8")
    ddr_hold_m = re.search(
        r"static inline uint32_t\s+dada_ddr_hold_ticks_v56\(.*?\n\}\n",
        src,
        re.S,
    )
    assert ddr_hold_m, "dada_ddr_hold_ticks_v56 not found"
    w26_blk = extract_between(
        src,
        "/* ---- Pure v58-w26 smooth light-load & dark-screen DDR IB tiering helpers",
        "/* ---- End pure v58-w26 smooth light-load & dark-screen DDR IB tiering helpers ---- */",
    )
    ddr_step_w47_m = re.search(
        r"static inline uint32_t\s+dada_ddr_step_down_ib_w47\(.*?\n\}\n",
        src,
        re.S,
    )
    assert ddr_step_w47_m, "dada_ddr_step_down_ib_w47 not found"
    w49_blk = extract_between(
        src,
        "/* ---- Pure v58-w49 dark-standby Oryon efficiency cap & fast post-burst DDR peak release",
        "/* ---- End pure v58-w49 dark-standby Oryon efficiency cap & fast post-burst DDR peak release ---- */",
    )

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define WINDOW_MS 20u

{ddr_hold_m.group(0)}
{w26_blk}
{ddr_step_w47_m.group(0)}
{w49_blk}

int main(void) {{
    static const uint32_t perf_khz[16] = {{
        384000, 556800, 748800, 960000, 1171200, 1382400, 1593600, 1785600,
        1996800, 2227200, 2400000, 2572800, 2745600, 2918400, 3072000, 3532800
    }};
    static const uint32_t prime_khz[16] = {{
        1017600, 1248000, 1478400, 1728000, 1958400, 2246400, 2476800, 2688000,
        2880000, 3091200, 3302400, 3513600, 3801600, 4089600, 4204800, 4320000
    }};

    /* 1. Dark-standby Oryon cap active ONLY when enabled && panel_dark && eff_mode>0 && profile!=2 */
    assert(dada_cpu_dark_cap_lvl_w49(true, 1, 1, 0u, true, 14u, 16u, perf_khz) == 7u);  /* Perf <= 1785.6 MHz */
    assert(dada_cpu_dark_cap_lvl_w49(true, 1, 1, 1u, true, 11u, 16u, prime_khz) == 4u); /* Prime <= 1958.4 MHz */
    /* Already below dark cap (e.g. thermal cap L3): never raise */
    assert(dada_cpu_dark_cap_lvl_w49(true, 1, 1, 1u, true, 3u, 16u, prime_khz) == 3u);
    /* Bright screen: 100% transparent */
    assert(dada_cpu_dark_cap_lvl_w49(true, 1, 1, 0u, false, 14u, 16u, perf_khz) == 14u);
    assert(dada_cpu_dark_cap_lvl_w49(true, 1, 1, 1u, false, 15u, 16u, prime_khz) == 15u);
    /* Gaming profile=2 / disabled / legacy eff=0 / invalid domain / null: 100% transparent */
    assert(dada_cpu_dark_cap_lvl_w49(true, 1, 2, 1u, true, 13u, 16u, prime_khz) == 13u);
    assert(dada_cpu_dark_cap_lvl_w49(false, 1, 1, 1u, true, 11u, 16u, prime_khz) == 11u);
    assert(dada_cpu_dark_cap_lvl_w49(true, 0, 1, 1u, true, 11u, 16u, prime_khz) == 11u);
    assert(dada_cpu_dark_cap_lvl_w49(true, 1, 1, 2u, true, 11u, 16u, prime_khz) == 11u);
    assert(dada_cpu_dark_cap_lvl_w49(true, 1, 1, 1u, true, 11u, 16u, NULL) == 11u);

    /* 2. Fast post-burst DDR peak (0x3fff) hold into bright idle */
    assert(dada_ddr_hold_ticks_w49(1, false, 0u, 0x3fffu, 0x600u, 0x2000u, 0x600u, 0u, 20u) == 5u);
    assert(dada_ddr_hold_ticks_w49(1, false, 0u, 0x3fffu, 0x600u, 0x2000u, 0x600u, 0u, 60u) == 2u);
    assert(dada_ddr_hold_ticks_w49(1, false, 1u, 0x3fffu, 0x600u, 0x2000u, 0x600u, 0u, 20u) ==
           dada_ddr_hold_ticks_v56(1, false, 1u, 0x600u, 0x600u, 0u, 20u));
    assert(dada_ddr_hold_ticks_w49(1, false, 0u, 0x3fffu, 0x2000u, 0x2000u, 0x600u, 0u, 20u) ==
           dada_ddr_hold_ticks_v56(1, false, 0u, 0x2000u, 0x600u, 0u, 20u));
    assert(dada_ddr_hold_ticks_w49(1, true, 0u, 0x3fffu, 0x200u, 0x2000u, 0x600u, 0u, 20u) == 1u);

    /* 3. Step-down trajectory: 0x3fff -> 0x1000 -> 0x600 on idle; 0x3fff -> 0x2000 when still active; dark fadeout intact */
    assert(dada_ddr_step_down_ib_w49(1, false, 0u, 0x3fffu, 0x600u, 0x2000u, 0x600u, 0x200u) == 0x1000u);
    assert(dada_ddr_step_down_ib_w49(1, false, 0u, 0x1000u, 0x600u, 0x2000u, 0x600u, 0x200u) == 0x600u);
    assert(dada_ddr_step_down_ib_w49(1, false, 0u, 0x3fffu, 0x1000u, 0x2000u, 0x600u, 0x200u) == 0x2000u);
    assert(dada_ddr_step_down_ib_w49(1, true, 2u, 0x3fffu, 0x200u, 0x2000u, 0x600u, 0x200u) == 0x600u);
    assert(dada_ddr_step_down_ib_w49(1, true, 6u, 0x600u, 0x200u, 0x2000u, 0x600u, 0x200u) == 0x200u);
    (void)dada_ddr_smooth_target_ib_w26;

    puts("TEST_SYSOPT_W49_HOST_ALL_PASS");
    return 0;
}}
"""
    with tempfile.TemporaryDirectory(prefix="test_w49_") as td:
        cpath = Path(td) / "test_w49.c"
        cpath.write_text(harness, encoding="utf-8")
        for cc in ("clang", "gcc"):
            out = Path(td) / f"test_w49_{cc}"
            subprocess.run(
                [cc, "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", str(cpath), "-o", str(out)],
                check=True,
            )
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=0"
            subprocess.run([str(out)], check=True, env=env)
            print(f"  PASS ({cc} ASan+UBSan)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
