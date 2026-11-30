#!/usr/bin/env python3
"""Host ASan+UBSan unit test for trial-130 GPU DVFS fast-jump boost (hakios_dada_cpu.c)."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CPU_C = REPO / "patches" / "xnu-12377" / "added" / "bsd" / "dev" / "hakios_dada_cpu.c"

HARNESS = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#define MIN(a,b) ((a)<(b)?(a):(b))
#define MAX(a,b) ((a)>(b)?(a):(b))

__HELPER_BODY__

int main(void) {
    uint32_t down = 0;
    /* 1. Sudden app-launch GPU load >70% from 342 MHz (level 3) jumps directly to gpu_boost (9 = 734 MHz) */
    assert(dada_gpu_next_level(false, false, 3, 750, 3, 10, 9, 12, &down) == 9 && down == 0);
    /* 2. Already at level 9 with >70% busy climbs to cap 10 (832 MHz) */
    assert(dada_gpu_next_level(false, false, 9, 850, 3, 10, 9, 12, &down) == 10 && down == 0);
    /* 3. Moderate load (50..70%) steps smoothly by +1 */
    assert(dada_gpu_next_level(false, false, 3, 600, 3, 10, 9, 12, &down) == 4 && down == 0);
    /* 4. Respects thermal cap below gpu_boost */
    assert(dada_gpu_next_level(false, true, 3, 900, 3, 6, 9, 12, &down) == 6 && down == 0);
    /* 5. Panel dark ALWAYS forces gpu_low even with boosted=true and busy=1000 */
    assert(dada_gpu_next_level(true, true, 9, 1000, 3, 10, 9, 12, &down) == 3 && down == 0);
    /* 6. Idle (busy=0) steps down after 5 ticks -> zero standby regression */
    uint32_t g = 9;
    for (int i = 0; i < 4; i++) {
        g = dada_gpu_next_level(false, false, g, 0, 3, 10, 9, 12, &down);
    }
    assert(g == 9 && down == 4);
    g = dada_gpu_next_level(false, false, g, 0, 3, 10, 9, 12, &down);
    assert(g == 8 && down == 0);
    /* 7. Touch boost while screen on raises idle gpu_low to gpu_boost */
    assert(dada_gpu_next_level(false, true, 3, 100, 3, 10, 9, 12, &down) == 9 && down == 0);
    puts("TEST_GPU_BOOST_T130_HOST_ALL_PASS");
    return 0;
}
'''


def extract_helper(src: str) -> str:
    start = src.index("static uint32_t\ndada_gpu_next_level(")
    end = src.index("\nstatic void\ngovernor_thread(", start)
    return src[start:end]


def main() -> int:
    src = CPU_C.read_text(encoding="utf-8")
    helper = extract_helper(src)
    cc = os.environ.get("HOST_CC", "clang")
    with tempfile.TemporaryDirectory(prefix="test_gpu_boost_t130_") as td:
        cfile = Path(td) / "harness.c"
        exe = Path(td) / "harness"
        cfile.write_text(HARNESS.replace("__HELPER_BODY__", helper), encoding="utf-8")
        subprocess.run(
            [cc, "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", str(cfile), "-o", str(exe)],
            check=True,
        )
        out = subprocess.check_output([str(exe)], text=True)
        print(out.strip())
        assert "TEST_GPU_BOOST_T130_HOST_ALL_PASS" in out
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
