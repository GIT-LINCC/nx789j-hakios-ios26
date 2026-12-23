#!/usr/bin/env python3
"""Host ASan+UBSan dual-compiler unit tests for Wave-46 (WALT compute-burst upmigration,
deadlock-free DVFS, 100 ms compute down-hysteresis, cool Prime ramp unlock, 78/82/86 C
steady passive thermal headroom, and profile=1 single-core 4.09 GHz cool Prime boost).
"""
from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
IDLE_C = ROOT / "patches/xnu-12377/added/osfmk/arm64/hakios_cpu_idle.c"
CPU_C = ROOT / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
PATCH_W46 = ROOT / "patches/xnu-12377/sched-w46-upmigrate.patch"


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def main() -> int:
    idle_src = IDLE_C.read_text(encoding="utf-8")
    cpu_src = CPU_C.read_text(encoding="utf-8")
    patch_src = PATCH_W46.read_text(encoding="utf-8")

    # Static wiring invariants
    assert "hakios_should_migrate_perf_to_prime" in patch_src
    assert "int hakios_pri = (thread->base_pri > thread->sched_pri) ? thread->base_pri : thread->sched_pri;" in patch_src
    assert patch_src.count("int hakios_pri =") == 4
    assert "AST_QUANTUM" in patch_src
    assert "avoid_processor = true;" in patch_src
    assert "return check_reason | AST_PREEMPT;" in patch_src
    assert "hakios_cpu_idle_set_compute_burst" in cpu_src
    assert "dada_compute_burst_update_w46" in cpu_src
    assert "dada_cpu_target_khz_w46" in cpu_src
    assert "dada_cpu_down_hyst_w46" in cpu_src
    assert "dada_cpu_prime_ramp_damp_lvl_w46" in cpu_src
    assert "dada_cpu_thermal_soft_cap_lvl_w46" in cpu_src
    assert "dada_cpu_prime_sc_boost_cap_w46" in cpu_src
    assert "cbst=%u/%u cmig=%llu" in cpu_src

    idle_pure = between(
        idle_src,
        "/* ---- Pure Oryon Prime-aware idle CPU selection",
        "/* ---- End pure Oryon Prime-aware idle CPU selection",
    )
    idle_v54 = between(idle_src, "/* V54_PRIME_STICKY_PURE_START */", "/* V54_PRIME_STICKY_PURE_END */")
    idle_w46 = between(idle_src, "/* W46_COMPUTE_UPMIGRATE_PURE_START */", "/* W46_COMPUTE_UPMIGRATE_PURE_END */")

    cpu_prof = between(
        cpu_src,
        "/* ---- Pure CPU profile & ceiling calculation",
        "/* ---- End pure CPU profile calculation",
    )
    cpu_w4 = between(
        cpu_src,
        "/* ---- Pure Wave-4 anti-hitch DVFS target & hysteresis helpers",
        "/* ---- End pure Wave-4 anti-hitch DVFS helpers",
    )
    cpu_v28 = between(
        cpu_src,
        "/* ---- Pure v28 bright-screen efficiency DVFS helpers",
        "/* ---- End pure v28 bright-screen efficiency DVFS helpers",
    )
    cpu_v54 = between(
        cpu_src,
        "/* ---- Pure v54 bright-screen GPU slumber, battery thermal & light-load C4 helpers",
        "/* ---- End pure v54 bright-screen thermal, GPU slumber & light-load C4 helpers",
    )
    cpu_v56 = between(
        cpu_src,
        "/* ---- Pure v56 bright-screen light-load CPU DVFS, DDR tier & fan-thermal helpers",
        "/* ---- End pure v56 bright-screen light-load CPU DVFS, DDR tier & fan-thermal helpers",
    )
    cpu_w24 = between(
        cpu_src,
        "/* ---- Pure v58-w24 bright CL5 concurrency inhibit & Prime thermal ramp damping",
        "/* ---- End pure v58-w24 bright CL5 concurrency inhibit & Prime thermal ramp damping",
    )
    cpu_w25 = between(
        cpu_src,
        "/* ---- Pure v58-w25 cold-boot thermal envelope, dark CL5 burst inhibit & iOS thermal pressure",
        "/* ---- End pure v58-w25 cold-boot thermal envelope, dark CL5 burst inhibit & iOS thermal pressure",
    )
    cpu_w29 = between(
        cpu_src,
        "/* ---- Pure v58-w29 cold-boot headroom envelope, Prime boost & dark ACV hysteresis helpers",
        "/* ---- End pure v58-w29 cold-boot headroom envelope, Prime boost & dark ACV hysteresis helpers",
    )
    cpu_w46 = between(
        cpu_src,
        "/* ---- Pure v58-w46 WALT compute-burst, deadlock-free DVFS & thermal headroom helpers",
        "/* ---- End pure v58-w46 WALT compute-burst, deadlock-free DVFS & thermal headroom helpers",
    )

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define WINDOW_MS 20u
#define NSEC_PER_MSEC 1000000ull

{idle_pure}
{idle_v54}
{idle_w46}

{cpu_prof}
{cpu_w4}
{cpu_v28}
{cpu_v54}
{cpu_v56}
{cpu_w24}
{cpu_w25}
{cpu_w29}
{cpu_w46}

int main(void) {{
    /* 1. Scheduler W46 compute-burst upmigration & hint override invariants */
    const uint64_t pmask = (1ULL << 5) | (1ULL << 6);   /* CPUs 5,6 = Prime; 0..4 = Perf */
    const uint64_t all_idle = 0x7fULL;
    const uint64_t only_perf_idle = 0x1fULL;
    int rr = -1;

    /* Bright idle (compute_burst=false): pri=31 stays on Perf, zero upmigration */
    assert(!hakios_should_migrate_perf_to_prime_w46(1, all_idle, pmask, 31, 1, false, false));
    assert(!hakios_should_override_idle_hint_w46(1, all_idle, pmask, 31, 1, false, false, false));
    assert(hakios_pick_idle_cpu_w46(all_idle, pmask, 31, 1, &rr, false, false, false) == 0);

    /* Sustained bright compute (compute_burst=true): pri=31..79 migrates Perf -> Prime! */
    assert(hakios_should_migrate_perf_to_prime_w46(1, all_idle, pmask, 31, 1, false, true));
    assert(hakios_should_migrate_perf_to_prime_w46(0, all_idle, pmask, 46, 1, false, true));
    assert(hakios_should_override_idle_hint_w46(1, all_idle, pmask, 31, 1, false, false, true));
    int c1 = hakios_pick_idle_cpu_w46(all_idle, pmask, 31, 1, &rr, false, false, true);
    int c2 = hakios_pick_idle_cpu_w46(all_idle, pmask, 31, 1, &rr, false, false, true);
    assert(c1 == 5 && c2 == 6);

    /* Already on Prime: NEVER migrate/bounce! */
    assert(!hakios_should_migrate_perf_to_prime_w46(5, all_idle, pmask, 31, 1, false, true));
    assert(!hakios_should_migrate_perf_to_prime_w46(6, all_idle, pmask, 46, 2, false, true));

    /* No idle Prime cores: NEVER trigger pointless preemption! */
    assert(!hakios_should_migrate_perf_to_prime_w46(1, only_perf_idle, pmask, 31, 1, false, true));

    /* Background (pri<=20) and kernel housekeeping (pri 80..96): NEVER migrate or wake Prime! */
    assert(!hakios_should_migrate_perf_to_prime_w46(1, all_idle, pmask, 4, 1, false, true));
    assert(!hakios_should_migrate_perf_to_prime_w46(1, all_idle, pmask, 20, 1, false, true));
    assert(!hakios_should_migrate_perf_to_prime_w46(1, all_idle, pmask, 81, 1, false, true));
    assert(!hakios_should_migrate_perf_to_prime_w46(1, all_idle, pmask, 85, 1, false, true));
    assert(!hakios_should_override_idle_hint_w46(1, all_idle, pmask, 20, 1, false, false, true));
    assert(hakios_pick_idle_cpu_w46(all_idle, pmask, 20, 1, &rr, false, false, true) == 0);
    assert(hakios_pick_idle_cpu_w46(all_idle, pmask, 85, 1, &rr, false, false, true) == 0);

    /* Dark screen (panel_dark=true): ALWAYS false, zero dark Prime wakeups! */
    assert(!hakios_should_migrate_perf_to_prime_w46(1, all_idle, pmask, 31, 1, true, true));
    assert(!hakios_should_migrate_perf_to_prime_w46(1, all_idle, pmask, 46, 2, true, true));
    assert(!hakios_should_override_idle_hint_w46(1, all_idle, pmask, 31, 1, true, false, true));
    assert(hakios_pick_idle_cpu_w46(all_idle, pmask, 31, 1, &rr, true, false, true) == 0);

    /* Lease pure expiry check */
    assert(hakios_compute_burst_active_pure_w46(1000, 900, 300));
    assert(!hakios_compute_burst_active_pure_w46(1200, 900, 300));
    assert(!hakios_compute_burst_active_pure_w46(1000, 0, 300));

    /* 2. WALT compute-burst detector (rejects 20 ms blip, confirms at 40 ms, 100 ms release, instant dark clear) */
    struct dada_compute_burst_w46 cb = {{0}};
    assert(!dada_compute_burst_update_w46(&cb, 1, false, 20, 1000, 0)); /* 20 ms blip -> NOT armed */
    assert(!dada_compute_burst_update_w46(&cb, 1, false, 20, 100, 0));  /* idle resets streak */
    assert(!dada_compute_burst_update_w46(&cb, 1, false, 20, 900, 0));  /* 20 ms */
    assert(dada_compute_burst_update_w46(&cb, 1, false, 20, 900, 0));   /* 40 ms -> ARMED! */
    assert(dada_gov_sleep_ms_w46(100, false, true) == 20u);
    assert(!dada_quiet_light_guard_w46(true, true));
    assert(dada_quiet_light_guard_w46(true, false));
    /* Release hysteresis: 80 ms low stays active, 100 ms low releases */
    for (int i = 0; i < 4; i++) {{
        assert(dada_compute_burst_update_w46(&cb, 1, false, 20, 100, 0));
    }}
    assert(!dada_compute_burst_update_w46(&cb, 1, false, 20, 100, 0));  /* 100 ms -> released */
    /* Dark clears instantly */
    assert(!dada_compute_burst_update_w46(&cb, 1, false, 20, 0, 850));
    assert(dada_compute_burst_update_w46(&cb, 1, false, 20, 0, 850));
    assert(!dada_compute_burst_update_w46(&cb, 1, true, 20, 1000, 1000));

    /* 3. Deadlock-free DVFS target (breaks Wave-45 Perf 1785 MHz & Prime 1017 MHz deadlocks) */
    /* Wave-45 Perf deadlock: cur=1785.6 MHz, busy=100%, ema=100%, lagging demand=1196 MHz (<70% knee) */
    uint64_t w_v56 = dada_cpu_target_khz_v56(1, 1, 0, 1785600, 1000, 1000, 1196000, 1000, false, 0, 320, 0);
    uint64_t w_w46 = dada_cpu_target_khz_w46(1, 1, 0, 1785600, 1000, 1000, 1196000, 1000, false, 0, 320, 0, true);
    assert(w_v56 == 1785600ull);       /* proves legacy deadlock existed */
    assert(w_w46 >= 3500000ull);       /* W46 breaks straight out to 2x -> 3.07+ GHz! */

    /* Wave-45 Prime fixed-point deadlock: cur=1017.6 MHz, busy=80%, ema=65%, demand=814 MHz */
    uint64_t p_v56 = dada_cpu_target_khz_v56(1, 1, 1, 1017600, 800, 650, 814000, 800, false, 0, 320, 0);
    uint64_t p_w46 = dada_cpu_target_khz_w46(1, 1, 1, 1017600, 800, 650, 814000, 800, false, 0, 320, 0, true);
    assert(p_v56 == 1017600ull);       /* proves legacy fixed-point deadlock */
    assert(p_w46 >= 2246400ull);       /* W46 snaps immediately to Prime knee (2.25 GHz)! */

    /* Next tick on Prime at knee (2246.4 MHz) -> immediately doubles to 4.09+ GHz! */
    uint64_t p2_w46 = dada_cpu_target_khz_w46(1, 1, 1, 2246400, 950, 750, 1100000, 950, false, 0, 320, 0, true);
    assert(p2_w46 >= 4089600ull);

    /* Bright idle (!compute_burst) or dark screen: 100% identical to v56 */
    assert(dada_cpu_target_khz_w46(1, 1, 0, 384000, 150, 100, 50000, 150, false, 0, 320, 0, false) ==
           dada_cpu_target_khz_v56(1, 1, 0, 384000, 150, 100, 50000, 150, false, 0, 320, 0));
    assert(dada_cpu_target_khz_w46(1, 1, 1, 1017600, 800, 650, 814000, 800, true, 0, 320, 0, true) ==
           dada_cpu_target_khz_v56(1, 1, 1, 1017600, 800, 650, 814000, 800, true, 0, 320, 0));

    /* 4. Down hysteresis (100 ms in compute_burst, 40 ms idle, 20 ms dark) */
    assert(dada_cpu_down_hyst_w46(1, false, 0, 3532800, 2246400, 100, 20, true) == 5u);
    assert(dada_cpu_down_hyst_w46(1, false, 0, 3532800, 2246400, 100, 20, false) == 2u);
    assert(dada_cpu_down_hyst_w46(1, true,  0, 3532800, 2246400, 100, 20, true) == 1u);

    /* 5. Cool Prime ramp damping bypass & steady-state 78/82/86 C thermal headroom */
    const uint32_t prime_khz[16] = {{
        1017600, 1209600, 1401600, 1689600, 1958400, 2246400, 2476800, 2688000,
        2880000, 3110400, 3302400, 3532800, 3801600, 4089600, 4204800, 4320000
    }};
    /* Cool 50 C compute burst: zero damping (jumps L5 -> L13 in 1 tick!) */
    assert(dada_cpu_prime_ramp_damp_lvl_w46(1, 1, 1, false, 0, 500, 0, 5, 13, 5, 13, prime_khz, true) == 13u);
    /* Hot 78 C passive: still smoothly dampens (+1 OPP) */
    assert(dada_cpu_prime_ramp_damp_lvl_w46(1, 1, 1, false, 0, 780, 0, 5, 13, 5, 13, prime_khz, true) == 6u);
    /* Active fan >=40%: zero damping even at 80 C */
    assert(dada_cpu_prime_ramp_damp_lvl_w46(1, 1, 1, false, 0, 800, 40, 5, 13, 5, 13, prime_khz, true) == 13u);

    /* Steady state (>=45 s): 76 C is transparent (bcap=0!), 79 C -> <=3513.6 MHz, 83 C -> <=2880 MHz, 87 C -> <=2476.8 MHz */
    assert(dada_cpu_thermal_soft_cap_lvl_w46(1, 1, 1, false, 0, 120, 760, 760, 0, 13, 5, 13, prime_khz) == 13u);
    assert(prime_khz[dada_cpu_thermal_soft_cap_lvl_w46(1, 1, 1, false, 0, 120, 790, 790, 0, 13, 5, 13, prime_khz)] <= 3513600u);
    assert(prime_khz[dada_cpu_thermal_soft_cap_lvl_w46(1, 1, 1, false, 0, 120, 830, 830, 0, 13, 5, 13, prime_khz)] <= 2880000u);
    assert(prime_khz[dada_cpu_thermal_soft_cap_lvl_w46(1, 1, 1, false, 0, 120, 870, 870, 0, 13, 5, 13, prime_khz)] <= 2476800u);
    /* Active fan >=40% bypasses steady soft-cap */
    assert(dada_cpu_thermal_soft_cap_lvl_w46(1, 1, 1, false, 0, 120, 850, 850, 40, 13, 5, 13, prime_khz) == 13u);
    /* Balanced startup guard enters at 86 C, releases below 82 C or at 45 s. */
    assert(!dada_boot_hot(false, 10, 859));
    assert(dada_boot_hot(false, 10, 860));
    assert(dada_boot_hot(true, 44, 820));
    assert(!dada_boot_hot(true, 44, 819));
    assert(!dada_boot_hot(true, 45, 1000));
    assert(!dada_boot_hot(false, 10, -2730));
    assert(!dada_boot_hot(false, 10, 1500));
    /* Cold boot (<45 s): preserves W29 cold-boot cap */
    assert(dada_cpu_thermal_soft_cap_lvl_w46(1, 1, 1, false, 0, 10, 620, 620, 0, 13, 5, 13, prime_khz) ==
           dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 1, false, 0, 10, 620, 620, 0, 13, 5, 13, prime_khz));

    /* 6. Profile=1 cool single-core 4.09 GHz Prime boost (and strict multi-core / warm / dark cutoffs) */
    assert(dada_cpu_prime_sc_boost_cap_w46(1, false, true, 11, 11, 13, 16, prime_khz, 0, 200, 1000, 600, 330, 0) == 13u);
    /* Dual-Prime or heavy all-core load -> stays at 3.53 GHz (L11) */
    assert(dada_cpu_prime_sc_boost_cap_w46(1, false, true, 11, 11, 13, 16, prime_khz, 0, 200, 1800, 600, 330, 0) == 11u);
    assert(dada_cpu_prime_sc_boost_cap_w46(1, false, true, 11, 11, 13, 16, prime_khz, 0, 2500, 1000, 600, 330, 0) == 11u);
    /* Warm SoC (>=78 C), warm battery (>=39.5 C), batt_therm_lvl>0, dark, or manual override -> stays L11 */
    assert(dada_cpu_prime_sc_boost_cap_w46(1, false, true, 11, 11, 13, 16, prime_khz, 0, 200, 1000, 780, 330, 0) == 11u);
    assert(dada_cpu_prime_sc_boost_cap_w46(1, false, true, 11, 11, 13, 16, prime_khz, 0, 200, 1000, 600, 395, 0) == 11u);
    assert(dada_cpu_prime_sc_boost_cap_w46(1, false, true, 11, 11, 13, 16, prime_khz, 0, 200, 1000, 600, 330, 1) == 11u);
    assert(dada_cpu_prime_sc_boost_cap_w46(1, true,  true, 11, 11, 13, 16, prime_khz, 0, 200, 1000, 600, 330, 0) == 11u);
    assert(dada_cpu_prime_sc_boost_cap_w46(1, false, true, 11, 11, 13, 16, prime_khz, 3532800, 200, 1000, 600, 330, 0) == 11u);

    puts("test_sysopt_w46_host: ALL PASSED");
    return 0;
}}
"""

    with tempfile.TemporaryDirectory(prefix="test_w46_") as td:
        src = Path(td) / "test_w46.c"
        src.write_text(harness, encoding="utf-8")
        for cc in ("clang", "gcc"):
            out = Path(td) / f"test_w46_{cc}"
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
