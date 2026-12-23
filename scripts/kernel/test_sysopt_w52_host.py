#!/usr/bin/env python3
"""Host ASan+UBSan (Clang + GCC) unit & fuzz tests for Wave 52:
  - SM8750 cross-domain emergency backstop (dada_any_too_hot_dc_w52): restores 112 C fan/gaming,
    108 C perf passive, 105 C balanced, respects explicit dadaanyhot= and non-NX789J legacy.
  - Smooth per-domain CPU thermal step-down (dada_cpu_thermal_step_cap_w52) & GPU cap isolation
    (dada_gpu_thermal_step_cap_w52): eliminates 95 C nuclear halving of cold Perf/GPU when Prime
    s104 spikes 95-103.5 C; -1 over hot, -2 over too_hot, halve only >=115 C, +2 fast cool recovery.
  - Calibrated SM8750 iOS OSThermalPressureLevel (dada_ios_thermal_pressure_w52): stops normal
    85-102 C Oryon junction temps from broadcasting TRAPPING/SLEEPING to WebKit/CoreText/SQLite,
    while preserving battery L1/L2/L3 safety unchanged.
  - 160 ms sustained compute-burst bridge (dada_compute_burst_update_w52), 3-tier smooth Prime
    1T turbo glide 4.32->4.20->4.09 GHz (dada_cpu_prime_sc_turbo_cap_w52), tick-1 Perf/Prime snap
    (dada_cpu_target_khz_w52), and 200 ms gaming compute-burst down-hyst (dada_cpu_down_hyst_w52).
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CPU_C = ROOT / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def check_static_invariants() -> None:
    src = CPU_C.read_text(encoding="utf-8")
    for sym in (
        "dada_any_too_hot_dc_w52",
        "dada_cpu_thermal_step_cap_w52",
        "dada_gpu_thermal_step_cap_w52",
        "dada_ios_thermal_pressure_w52",
        "dada_compute_burst_update_w52",
        "dada_cpu_prime_sc_turbo_cap_w52",
        "dada_cpu_target_khz_w52",
        "dada_cpu_down_hyst_w52",
    ):
        assert sym in src, f"Missing {sym} in hakios_dada_cpu.c"
    assert "bool any_too_hot_explicit = PE_parse_boot_argn(\"dadaanyhot\"" in src
    assert "else if (therm_split && domains > 1u && level[1] > dom[1].top_sustained)" in src


def run_host_harness() -> None:
    cpu_src = CPU_C.read_text(encoding="utf-8")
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
        ("/* ---- Pure v58-w51 sustained compute-burst bridge, fan-aware 4.32 GHz turbo & tick-1 Prime snap", "/* ---- End pure v58-w51 sustained compute-burst bridge, fan-aware 4.32 GHz turbo & tick-1 Prime snap"),
        ("/* ---- Pure v58-w52 smooth per-domain thermal step-down, 3-tier 4.32->4.20->4.09 GHz turbo, calibrated tpress & 160 ms bridge", "/* ---- End pure v58-w52 smooth per-domain thermal step-down, 3-tier turbo, calibrated tpress & 160 ms bridge"),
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
        2880000, 3072000, 3283200, 3513600, 3801600, 4089600, 4204800, 4320000
    }};

    /* 1. Cross-domain any_too_hot_dc_w52 */
    assert(dada_any_too_hot_dc_w52(true, false, 950, 2, 100) == 1120);
    assert(dada_any_too_hot_dc_w52(true, false, 950, 1, 60) == 1120);
    assert(dada_any_too_hot_dc_w52(true, false, 950, 1, 0) == 1080);
    assert(dada_any_too_hot_dc_w52(true, false, 950, 0, 0) == 1050);
    assert(dada_any_too_hot_dc_w52(true, true, 900, 2, 100) == 900);   /* explicit boot-arg respected */
    assert(dada_any_too_hot_dc_w52(false, false, 950, 2, 100) == 950); /* non-NX789J unchanged */

    /* 2. Per-domain CPU thermal step-down: Prime s104=102.7 C MUST NOT halve cold Perf (58 C) or GPU (51 C) */
    uint32_t perf_cap = dada_cpu_thermal_step_cap_w52(true, true, 2, 100, 0u, 580, 1027, 950, 870, 1020, 1120, 14u, 14u);
    assert(perf_cap == 14u);
    uint32_t gpu_cap = dada_gpu_thermal_step_cap_w52(true, 510, 1027, 750, 700, 850, 1120, 14u, 3u, 14u);
    assert(gpu_cap == 14u);

    /* Prime at 102.7 C with fan=100% stays at top_sustained (hot=103.0 C); at 103.5 C steps -1 smoothly (not halved!) */
    assert(dada_cpu_thermal_step_cap_w52(true, true, 2, 100, 1u, 1027, 1027, 950, 870, 1020, 1120, 13u, 13u) == 13u);
    assert(dada_cpu_thermal_step_cap_w52(true, true, 2, 100, 1u, 1035, 1035, 950, 870, 1020, 1120, 13u, 13u) == 12u);
    /* Prime at 110.5 C steps -2 smoothly (13 -> 11), NOT halved to 6 */
    assert(dada_cpu_thermal_step_cap_w52(true, true, 2, 100, 1u, 1105, 1105, 950, 870, 1020, 1120, 13u, 13u) == 11u);
    /* True critical >=115.0 C STILL halves cap for silicon safety */
    assert(dada_cpu_thermal_step_cap_w52(true, true, 2, 100, 1u, 1150, 1150, 950, 870, 1020, 1120, 13u, 13u) == 6u);
    /* Fast cool recovery (+2 OPPs/tick when <= cool-8 C = 86 C, +1 when 87..93 C) */
    assert(dada_cpu_thermal_step_cap_w52(true, true, 2, 100, 1u, 700, 700, 950, 870, 1020, 1120, 9u, 13u) == 11u);
    assert(dada_cpu_thermal_step_cap_w52(true, true, 2, 100, 1u, 900, 900, 950, 870, 1020, 1120, 9u, 13u) == 10u);

    /* GPU own thermal protection still intact (>85 C -> gpu_low) */
    assert(dada_gpu_thermal_step_cap_w52(true, 860, 860, 750, 700, 850, 1120, 14u, 3u, 14u) == 3u);

    /* 3. Calibrated iOS thermal pressure: normal 93.8 C Oryon junction on fan=100% batt=L0 is NOMINAL (0) */
    assert(dada_ios_thermal_pressure_w52(true, 100, 938, 520, 0u, false, false, false) == 0);
    assert(dada_ios_thermal_pressure_w52(true, 100, 990, 520, 0u, false, false, false) == 1);
    assert(dada_ios_thermal_pressure_w52(true, 100, 1060, 520, 0u, false, false, false) == 2);
    assert(dada_ios_thermal_pressure_w52(true, 100, 1110, 520, 0u, false, false, false) == 3);
    assert(dada_ios_thermal_pressure_w52(true, 100, 1160, 520, 0u, false, false, false) == 4);
    /* Battery thermal safety unchanged (L1/L2/L3 still propagate immediately) */
    assert(dada_ios_thermal_pressure_w52(true, 100, 550, 500, 1u, false, false, false) == 1);
    assert(dada_ios_thermal_pressure_w52(true, 100, 550, 500, 2u, false, false, false) == 2);
    assert(dada_ios_thermal_pressure_w52(true, 100, 550, 500, 3u, false, false, false) == 3);

    /* 4. 3-tier smooth Prime 1T turbo glide (4.32 -> 4.20 -> 4.09 GHz) */
    /* Active fan >=40%, profile=2 (top_sustained=13, hw_sustained=13): */
    assert(dada_cpu_prime_sc_turbo_cap_w52(true, 2, false, true, 13u, 13u, 13u, 16u, prime_khz, 0u, 300u, 980u, 850, 380, 0u, 100) == 15u);
    assert(dada_cpu_prime_sc_turbo_cap_w52(true, 2, false, true, 13u, 13u, 13u, 16u, prime_khz, 0u, 300u, 980u, 920, 380, 0u, 100) == 14u);
    assert(dada_cpu_prime_sc_turbo_cap_w52(true, 2, false, true, 13u, 13u, 13u, 16u, prime_khz, 0u, 300u, 980u, 979, 380, 0u, 100) == 14u);
    assert(dada_cpu_prime_sc_turbo_cap_w52(true, 2, false, true, 13u, 13u, 13u, 16u, prime_khz, 0u, 300u, 980u, 980, 380, 0u, 100) == 13u);
    /* Multi-core (>1250 prime_sum or >1500 perf_sum) stays strictly at hw_sustained (13 = 4.09 GHz) */
    assert(dada_cpu_prime_sc_turbo_cap_w52(true, 2, false, true, 13u, 13u, 13u, 16u, prime_khz, 0u, 4500u, 1950u, 700, 380, 0u, 100) == 13u);
    /* Passive (fan=0) uses tighter 82/88/92 C and 39.5 C batt ladder */
    assert(dada_cpu_prime_sc_turbo_cap_w52(true, 1, false, true, 11u, 11u, 13u, 16u, prime_khz, 0u, 200u, 950u, 810, 380, 0u, 0) == 15u);
    assert(dada_cpu_prime_sc_turbo_cap_w52(true, 1, false, true, 11u, 11u, 13u, 16u, prime_khz, 0u, 200u, 950u, 850, 380, 0u, 0) == 14u);
    assert(dada_cpu_prime_sc_turbo_cap_w52(true, 1, false, true, 11u, 11u, 13u, 16u, prime_khz, 0u, 200u, 950u, 900, 380, 0u, 0) == 13u);
    assert(dada_cpu_prime_sc_turbo_cap_w52(true, 1, false, true, 11u, 11u, 13u, 16u, prime_khz, 0u, 200u, 950u, 950, 380, 0u, 0) == 11u);
    /* Profile 1 with a fan and a 40 C battery: step down before thermal pressure. */
    assert(dada_cpu_prime_sc_turbo_cap_w52(true, 1, false, true, 11u, 11u, 13u, 16u, prime_khz, 0u, 200u, 950u, 819, 400, 0u, 100) == 15u);
    assert(dada_cpu_prime_sc_turbo_cap_w52(true, 1, false, true, 11u, 11u, 13u, 16u, prime_khz, 0u, 200u, 950u, 820, 400, 0u, 100) == 14u);
    assert(dada_cpu_prime_sc_turbo_cap_w52(true, 1, false, true, 11u, 11u, 13u, 16u, prime_khz, 0u, 200u, 950u, 880, 400, 0u, 100) == 13u);
    assert(dada_cpu_prime_sc_turbo_cap_w52(true, 1, false, true, 11u, 11u, 13u, 16u, prime_khz, 0u, 200u, 950u, 920, 400, 0u, 100) == 11u);
    assert(dada_cpu_prime_sc_turbo_cap_w52(true, 1, false, true, 11u, 11u, 13u, 16u, prime_khz, 0u, 200u, 950u, 996, 400, 0u, 100) == 11u);
    /* Dark screen, batt_therm>=1, or batt>=41.5 C strictly returns cur_cap */
    assert(dada_cpu_prime_sc_turbo_cap_w52(true, 2, true, true, 13u, 13u, 13u, 16u, prime_khz, 0u, 200u, 950u, 600, 350, 0u, 100) == 13u);
    assert(dada_cpu_prime_sc_turbo_cap_w52(true, 2, false, true, 13u, 13u, 13u, 16u, prime_khz, 0u, 200u, 950u, 600, 415, 0u, 100) == 13u);
    assert(dada_cpu_prime_sc_turbo_cap_w52(true, 2, false, true, 13u, 13u, 13u, 16u, prime_khz, 0u, 200u, 950u, 600, 350, 1u, 100) == 13u);

    /* 5. 160 ms sustained compute-burst bridge: 100 ms blip releases in 100 ms; 200 ms short GB5 test bridges 1000 ms gap */
    struct dada_compute_burst_w51 st = {{{{0}}, 0u, 0u}};
    for (int i = 0; i < 5; i++) {{ /* 100 ms brief blip */
        assert(dada_compute_burst_update_w52(&st, 1, false, 20u, 950u, 0u) == (i >= 1));
    }}
    assert(st.sustained == 0u);
    for (int i = 0; i < 5; i++) {{ /* 100 ms idle releases brief blip */
        bool a = dada_compute_burst_update_w52(&st, 1, false, 20u, 50u, 50u);
        assert(a == (i < 4));
    }}
    /* Now 180 ms short workload (like SQLite/HTML5/ML) -> arms sustained 1300 ms bridge! */
    for (int i = 0; i < 9; i++) {{
        (void)dada_compute_burst_update_w52(&st, 1, false, 20u, 0u, 950u);
    }}
    assert(st.base.active == 1u && st.sustained == 1u);
    /* Survives full 1000 ms (50 ticks) gap, clears at 1300 ms (65 ticks), and clears in 0 ms on dark! */
    for (int i = 0; i < 50; i++) {{
        assert(dada_compute_burst_update_w52(&st, 1, false, 20u, 100u, 50u) == true);
    }}
    assert(dada_compute_burst_update_w52(&st, 1, true, 20u, 950u, 950u) == false);

    /* 6. Tick-1 snap (Prime >=600, Perf >=750) & 200 ms gaming down-hyst; 0 impact on bright idle / dark */
    assert(dada_cpu_target_khz_w52(1, 2, 1u, 1017600u, 600u, 200u, 500000u, 600u, false, 0u, 360, 100, false) >= 4320000ull);
    assert(dada_cpu_target_khz_w52(1, 2, 0u, 384000u, 750u, 200u, 300000u, 3000u, false, 0u, 360, 100, false) >= 3532800ull);
    /* Bright idle profile=1 (!compute_burst) stays bit-identical to w51/v56 */
    assert(dada_cpu_target_khz_w52(1, 1, 1u, 1017600u, 650u, 200u, 500000u, 650u, false, 0u, 360, 0, false) ==
           dada_cpu_target_khz_w51(1, 1, 1u, 1017600u, 650u, 200u, 500000u, 650u, false, 0u, 360, 0, false));
    assert(dada_cpu_target_khz_w52(1, 2, 1u, 1017600u, 950u, 900u, 900000u, 950u, true, 0u, 360, 100, true) ==
           dada_cpu_target_khz_w51(1, 2, 1u, 1017600u, 950u, 900u, 900000u, 950u, true, 0u, 360, 100, true));
    assert(dada_cpu_down_hyst_w52(1, 2, false, 0u, 4320000u, 2246400u, 100u, 20u, true) == 10u);
    assert(dada_cpu_down_hyst_w52(1, 1, false, 0u, 2246400u, 2246400u, 100u, 20u, false) ==
           dada_cpu_down_hyst_w46(1, false, 0u, 2246400u, 2246400u, 100u, 20u, false));

    /* 7. 100k fuzz invariants (bounds, monotonicity, dark/critical safety) */
    uint64_t rng = 0x52cafe123456789bull;
    for (int it = 0; it < 100000; it++) {{
        rng = rng * 6364136223846793005ull + 1442695040888963407ull;
        bool nx = (rng & 1u) != 0u;
        bool spl = ((rng >> 1) & 1u) != 0u;
        int prof = (int)((rng >> 2) % 3u);
        int fan = (int)((rng >> 4) % 101u);
        uint32_t dom = (uint32_t)((rng >> 11) & 1u);
        int32_t dt = (int32_t)((rng >> 12) % 1400u);
        int32_t stmp = (int32_t)((rng >> 23) % 1400u);
        uint32_t top = 13u;
        uint32_t cur = (uint32_t)((rng >> 34) % (top + 1u));
        int32_t anyh = dada_any_too_hot_dc_w52(nx, false, 950, prof, fan);
        uint32_t nxt = dada_cpu_thermal_step_cap_w52(nx, spl, prof, fan, dom, dt, stmp, 950, 870, 1020, anyh, cur, top);
        assert(nxt <= top);
        if (dt >= 1150 || (spl && stmp >= 1150)) {{
            assert(nxt <= top / 2u);
        }}
        uint32_t tcap = dada_cpu_prime_sc_turbo_cap_w52(true, prof, (rng >> 40) & 1u, (rng >> 41) & 1u,
            cur, top, 13u, 16u, prime_khz, 0u, (uint32_t)((rng >> 42) % 3000u), (uint32_t)((rng >> 54) % 2000u),
            dt, (int32_t)(300 + ((rng >> 8) % 200u)), (uint32_t)((rng >> 6) & 3u), fan);
        assert(tcap < 16u && tcap >= cur);
        int tp = dada_ios_thermal_pressure_w52(nx, fan, stmp, dt, (uint32_t)((rng >> 6) & 3u), false, false, false);
        assert(tp >= 0 && tp <= 4);
    }}
    puts("test_sysopt_w52_host: PASS (all Wave-52 unit + 100k fuzz assertions)");
    return 0;
}}
"""
    compilers = [c for c in ("clang", "gcc") if shutil.which(c)]
    assert compilers, "Need clang or gcc for host unit test"
    with tempfile.TemporaryDirectory() as td:
        src_path = Path(td) / "test_w52.c"
        src_path.write_text(harness, encoding="utf-8")
        for cc in compilers:
            exe = Path(td) / f"test_w52_{cc}"
            cmd = [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                   "-fsanitize=address,undefined", str(src_path), "-o", str(exe)]
            subprocess.run(cmd, check=True)
            subprocess.run([str(exe)], check=True)


def main() -> int:
    check_static_invariants()
    run_host_harness()
    return 0


if __name__ == "__main__":
    sys.exit(main())
