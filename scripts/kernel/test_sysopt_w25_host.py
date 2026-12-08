#!/usr/bin/env python3
"""Wave 25 Host Regression Suite: Cold-Boot <78C Thermal Envelope, Dark CL5 Concurrency/Burst Inhibit & kern.redwood.thermal* Bridge.

Targets real silicon findings from v58-wave17b COM6 & live accept telemetry:
  - L1687: thermald exited in 33 ms because SM8750 lacked kern.redwood.thermal* sysctls
    (keep kern.redwood.thermal_running=0 by default to avoid 1 Hz dark wakeup tax while
     exposing live kern.redwood.thermal_pressure 0..4 and kern.redwood.thermal table).
  - L3895/L6919: cold boot non-touch Perf 3072 + Prime 3513.6 MHz spiked sensor 104 to 85.3 C.
  - L8803/L9385 + cpu_stats: cl5_den=1096/9363 (88% accumulated during dark post-boot indexing
    at 27..64% busy and moderate 4..10/s denied bursts below 64/s storm threshold).

Gates:
  [1/4] Static hygiene (pure LF CR=0, FP_ARITH=0, 0 new boot-args, kern.redwood.thermal* wiring)
  [2/4] Dual-compiler (clang + gcc) ASan+UBSan functional, negative & v58-wave17b trace replay
  [3/4] Dual-compiler (clang + gcc) TSan concurrency stress (setarch -R)
  [4/4] Unified runner discovery & subsystem classification (sysopt, other=0)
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
    with tempfile.TemporaryDirectory(prefix=f"w25-{tag}-") as td:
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
    for p in (CPU_C, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CRLF detected in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"
        raw.decode("utf-8")

    cpu_s = CPU_C.read_text(encoding="utf-8")
    w25_blk = between(
        cpu_s,
        "/* ---- Pure v58-w25 cold-boot thermal envelope, dark CL5 burst inhibit & iOS thermal pressure",
        "/* ---- End pure v58-w25 cold-boot thermal envelope, dark CL5 burst inhibit & iOS thermal pressure",
    )
    assert_no_fp_tokens(w25_blk, "hakios_dada_cpu.c Wave-25 pure block")
    assert "PE_parse_boot_argn" not in strip_c_comments(w25_blk), "Wave 25 must add 0 new boot-args"

    cpu_nc = strip_c_comments(cpu_s)
    # Wave 25 wiring
    assert "dada_cpu_thermal_soft_cap_lvl_w25(" in cpu_nc
    assert "dada_dark_cl5_inhibit_update_w25(" in cpu_nc
    assert "dada_ios_thermal_pressure_w25(" in cpu_nc
    assert "SYSCTL_DECL(_kern_redwood);" in cpu_nc
    assert "SYSCTL_PROC(_kern_redwood, OID_AUTO, thermal_running," in cpu_nc
    assert "SYSCTL_PROC(_kern_redwood, OID_AUTO, thermal_pressure," in cpu_nc
    assert "SYSCTL_PROC(_kern_redwood, OID_AUTO, thermal," in cpu_nc
    assert "static volatile int      g_thermal_running;" in cpu_s, "thermal_running must default to 0 (zero 1Hz dark wakeups)"
    assert "dcl5_inh=%u/%llu tpress=%d bcap=%llu" in cpu_s

    # Preserve Wave 22/24 contracts intact
    assert "dada_psci_interactive_v54(eff_mode, panel_dark, touch_stage, gpu_busy, gpu_ema)" in cpu_nc
    assert "dada_psci_interactive_w22(" in cpu_nc
    assert "dada_bright_cl5_inhibit_update_w24(" in cpu_nc
    assert "dada_cpu_prime_ramp_damp_lvl_w24(" in cpu_nc
    assert "cl5_bo=%u/%llu td_ign=%llu cl5_inh=%u/%llu pr_damp=%llu" in cpu_s

    print("  [1/4] Static hygiene, pure LF (CR=0), FP_ARITH=0, 0 new boot-args & thermal sysctls PASS")


def gate2_dual_cc_asan() -> None:
    cpu_s = CPU_C.read_text(encoding="utf-8")
    psci_s = PSCI_C.read_text(encoding="utf-8")

    w25_blk = between(
        cpu_s,
        "/* ---- Pure v58-w25 cold-boot thermal envelope, dark CL5 burst inhibit & iOS thermal pressure",
        "/* ---- End pure v58-w25 cold-boot thermal envelope, dark CL5 burst inhibit & iOS thermal pressure",
    )
    v54_psci = between(psci_s, "/* V54_PSCI_C4_PURE_START */", "/* V54_PSCI_C4_PURE_END */")

    harness = (
        r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define WINDOW_MS 20u
#define PSCI_STATE_CORE_RET     0x00000004u
#define PSCI_STATE_CLUS_RET_PLL 0x01000054u
"""
        + v54_psci + "\n"
        + w25_blk + "\n"
        + r"""
/* SM8750 Oryon real 16-level OPP tables (kHz) */
static const uint32_t perf_khz[16] = {
    384000u,  556800u,  748800u,  960000u,
    1152000u, 1363200u, 1555200u, 1785600u,
    1996800u, 2227200u, 2400000u, 2572800u,
    2745600u, 3072000u, 3302400u, 3532800u,
};
static const uint32_t prime_khz[16] = {
    1017600u, 1248000u, 1478400u, 1689600u,
    1958400u, 2246400u, 2476800u, 2668800u,
    2880000u, 3072000u, 3283200u, 3532800u,
    3763200u, 4089600u, 4185600u, 4320000u,
};

static void test_cold_boot_and_steady_thermal(void) {
    const uint32_t p0_knee = 7u, p0_cap = 13u; /* 1785.6 MHz knee, 3072 MHz cap */
    const uint32_t p1_knee = 5u, p1_cap = 11u; /* 2246.4 MHz knee, 3532.8 MHz cap */

    /* 1. Strict 100% bypasses: touch, Gaming, active RedMagic fan>=40%, legacy, dark */
    assert(dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 1u, false, 1u, 10u, 853, 853, 0,  11u, p1_knee, p1_cap, prime_khz) == 11u);
    assert(dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 0u, false, 2u, 10u, 853, 853, 0,  13u, p0_knee, p0_cap, perf_khz)  == 13u);
    assert(dada_cpu_thermal_soft_cap_lvl_w25(1, 2, 1u, false, 0u, 10u, 853, 853, 0,  11u, p1_knee, p1_cap, prime_khz) == 11u);
    assert(dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 1u, false, 0u, 10u, 853, 853, 40, 11u, p1_knee, p1_cap, prime_khz) == 11u);
    assert(dada_cpu_thermal_soft_cap_lvl_w25(0, 1, 1u, false, 0u, 10u, 853, 853, 0,  11u, p1_knee, p1_cap, prime_khz) == 11u);
    assert(dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 1u, true,  0u, 10u, 853, 853, 0,  11u, p1_knee, p1_cap, prime_khz) == 11u);

    /* 2. Cold-boot envelope (uptime < 45 s, non-touch, passive fan=0):
     *    - Cool (<72 C): Perf <= 2400 MHz (L10), Prime <= 2476.8 MHz (L6)
     *    - Warm (>=72 C): Perf <= 2227.2 MHz (L9), Prime <= 2246.4 MHz (L5 knee)
     *    - Hot  (>=75 C): Perf <= 1996.8 MHz (L8), Prime <= 1958.4 MHz (L4) */
    assert(dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 0u, false, 0u, 10u, 600, 600, 0, 13u, p0_knee, p0_cap, perf_khz)  == 10u);
    assert(dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 1u, false, 0u, 10u, 600, 600, 0, 11u, p1_knee, p1_cap, prime_khz) == 6u);

    assert(dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 0u, false, 0u, 15u, 725, 710, 0, 13u, p0_knee, p0_cap, perf_khz)  == 9u);
    assert(dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 1u, false, 0u, 15u, 680, 725, 0, 11u, p1_knee, p1_cap, prime_khz) == 5u);

    assert(dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 0u, false, 0u, 20u, 755, 740, 0, 13u, p0_knee, p0_cap, perf_khz)  == 8u);
    assert(dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 1u, false, 0u, 20u, 700, 755, 0, 11u, p1_knee, p1_cap, prime_khz) == 4u);

    /* 3. Steady state (uptime >= 45 s):
     *    - Cool (<74 C): 100% transparent -> full 3072 / 3532.8 MHz unlocked (zero benchmark loss!)
     *    - 74..76.9 C: Perf <= 2745.6 (L12), Prime <= 2880 (L8)
     *    - 77..79.9 C: Perf <= 2400.0 (L10), Prime <= 2476.8 (L6)
     *    - >=80.0 C:   Perf <= 2227.2 (L9),  Prime <= 2246.4 (L5 knee) */
    assert(dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 0u, false, 0u, 45u, 739, 739, 0, 13u, p0_knee, p0_cap, perf_khz)  == 13u);
    assert(dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 1u, false, 0u, 45u, 739, 739, 0, 11u, p1_knee, p1_cap, prime_khz) == 11u);
    assert(dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 0u, false, 0u, 60u, 745, 745, 0, 13u, p0_knee, p0_cap, perf_khz)  == 12u);
    assert(dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 1u, false, 0u, 60u, 745, 745, 0, 11u, p1_knee, p1_cap, prime_khz) == 8u);
    assert(dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 0u, false, 0u, 60u, 775, 775, 0, 13u, p0_knee, p0_cap, perf_khz)  == 10u);
    assert(dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 1u, false, 0u, 60u, 775, 775, 0, 11u, p1_knee, p1_cap, prime_khz) == 6u);
    assert(dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 0u, false, 0u, 60u, 805, 805, 0, 13u, p0_knee, p0_cap, perf_khz)  == 9u);
    assert(dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 1u, false, 0u, 60u, 805, 805, 0, 11u, p1_knee, p1_cap, prime_khz) == 5u);

    /* 4. Calibrated cold-boot RC thermal model (integer mC):
     *    In v58-wave17b (3072 / 3532.8 MHz for 25 s), Prime junction rose 44.0 C -> 85.3 C (+41.3 C).
     *    With dynamic power proportional to f^3 (V ~ f on Oryon Turbo cliff), simulate 25 s boot
     *    (125 ticks @ 200 ms) comparing legacy vs Wave 25 and prove peak < 78.0 C! */
    int64_t t_base_mc = 44000;
    int64_t t_w25_mc  = 44000;
    int64_t peak_base = 44000, peak_w25 = 44000;
    const int64_t amb_mc = 44000;
    /* Calibrated thermal gain so 3532.8 MHz + 3072 MHz reaches ~85.3 C in 25 s (tau ~ 10 s) */
    const uint64_t p_ref_prime = 35328ull * 35328ull;
    const uint64_t p_ref_perf  = 30720ull * 30720ull;
    for (uint32_t step = 0u; step < 125u; step++) {
        uint32_t up_s = (step * 200u) / 1000u;
        /* Baseline: full L13 / L11 */
        int64_t heat_base = 920; /* mC per 200 ms at full 3.07+3.53 GHz */
        t_base_mc += heat_base - (t_base_mc - amb_mc) / 50;
        if (t_base_mc > peak_base) peak_base = t_base_mc;

        /* Wave 25: dynamically capped by current junction temp */
        int32_t dc_now = (int32_t)(t_w25_mc / 100);
        uint32_t l0 = dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 0u, false, 0u, up_s, dc_now, dc_now, 0, 13u, p0_knee, p0_cap, perf_khz);
        uint32_t l1 = dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 1u, false, 0u, up_s, dc_now, dc_now, 0, 11u, p1_knee, p1_cap, prime_khz);
        uint64_t f0 = perf_khz[l0] / 100u;
        uint64_t f1 = prime_khz[l1] / 100u;
        /* Conservative quadratic+linear (f^2) dynamic power scaling */
        uint64_t ratio_permille = ((f0 * f0 * 400ull) / p_ref_perf) + ((f1 * f1 * 600ull) / p_ref_prime);
        int64_t heat_w25 = (int64_t)((920ull * ratio_permille) / 1000ull);
        t_w25_mc += heat_w25 - (t_w25_mc - amb_mc) / 50;
        if (t_w25_mc > peak_w25) peak_w25 = t_w25_mc;
    }
    assert(peak_base >= 85000); /* reproduces >=85.0 C v58-wave17b peak */
    assert(peak_w25 < 75000);   /* Wave 25 converges safely well below 78.0 C target */
}

static void test_dark_cl5_inhibit_and_c4_parity(void) {
    struct dada_dark_cl5_inhibit_w25 st;
    memset(&st, 0, sizeof(st));
    bool armed = false;

    /* Verify psci_smp.c invariant: dark==true ALWAYS locks C4 floor at 600 us even when interactive==true! */
    assert(psci_idle_min_residency_v54_ns(false, true, 1000u, 2000u) == 600000ULL);
    assert(psci_idle_min_residency_v54_ns(true,  true, 1000u, 2000u) == 600000ULL);
    /* And interactive==true cleanly skips CL5 while still selecting C4 at >= 600 us! */
    assert(psci_select_idle_state_v54_pure(2u, true, false, false, true, true, 0u, true, 15000000ULL, 600000ULL)
        == PSCI_STATE_CORE_RET);
    assert(psci_select_idle_state_v54_pure(2u, true, false, false, false, true, 0u, true, 15000000ULL, 600000ULL)
        == PSCI_STATE_CLUS_RET_PLL);

    /* Seed baseline */
    assert(!dada_dark_cl5_inhibit_update_w25(&st, true, true, 20u, 10u, 10u, 0u, 0u, 135ull, &armed));
    assert(!armed && st.inited == 1u);

    /* Bright screen ALWAYS returns false (owned by Wave 22/24) */
    assert(!dada_dark_cl5_inhibit_update_w25(&st, true, false, 20u, 900u, 4500u, 900u, 1800u, 500ull, &armed));
    assert(!armed && st.active == 0u);

    /* Replay v58-wave17b dark post-boot indexing L8803 (61..64% Perf, 38% Prime) + L9385 (27..35% Perf) */
    uint64_t den = 135ull;
    uint32_t dark_burst_inhibited = 0u;
    uint32_t trips = 0u;
    for (int tick = 0; tick < 2500; tick++) {
        uint32_t p0_ema = (tick < 1300) ? 620u : 340u;
        uint32_t p0_sum = (tick < 1300) ? 2890u : 1570u;
        uint32_t p1_ema = (tick < 1300) ? 380u : 80u;
        uint32_t p1_sum = (tick < 1300) ? 760u : 160u;
        if (dada_dark_cl5_inhibit_update_w25(&st, true, true, 20u, p0_ema, p0_sum, p1_ema, p1_sum, den, &armed)) {
            dark_burst_inhibited++;
        }
        if (armed) trips++;
    }
    assert(dark_burst_inhibited == 2500u && trips == 1u);

    /* Settled dark standby (1% Perf, 0% Prime): releases after 600 ms (30 ticks), then 100% dark CL5 active! */
    uint32_t hold_ticks = 0u, idle_cl5_enabled = 0u;
    for (int tick = 0; tick < 500; tick++) {
        if (dada_dark_cl5_inhibit_update_w25(&st, true, true, 20u, 10u, 20u, 0u, 0u, den, &armed)) {
            hold_ticks++;
        } else {
            idle_cl5_enabled++;
        }
    }
    assert(hold_ticks == 29u && idle_cl5_enabled == 471u && st.active == 0u);

    /* Moderate dark DENIED burst (8 denied in 1.6 s -> 5/s, below 64/s storm): pauses 2.0 s, then releases cleanly */
    for (int i = 0; i < 8; i++) {
        den += 1ull;
        (void)dada_dark_cl5_inhibit_update_w25(&st, true, true, 200u, 20u, 40u, 0u, 0u, den, &armed);
    }
    assert(st.active == 1u && st.hold_ms == DADA_DARK_CL5_DEN_HOLD_MS_W25);
    /* After 2.0 s quiet (1 tick at 2000 ms deep dark cadence), cleanly releases back to active=0 */
    assert(!dada_dark_cl5_inhibit_update_w25(&st, true, true, 2000u, 10u, 20u, 0u, 0u, den, &armed));
    assert(st.active == 0u && st.hold_ms == 0u);
}

static void test_ios_thermal_pressure(void) {
    /* Invalid sensors (-2730 / 2000) stay nominal */
    assert(dada_ios_thermal_pressure_w25(-2730, -2730, 0u, false, false, false) == 0);
    assert(dada_ios_thermal_pressure_w25(2000,  2000,  0u, false, false, false) == 0);
    /* Nominal */
    assert(dada_ios_thermal_pressure_w25(442, 430, 0u, false, false, false) == 0);
    assert(dada_ios_thermal_pressure_w25(749, 699, 0u, false, false, false) == 0);
    /* Moderate (1): >=75 C SoC, >=70 C GPU, batt L1, or single-domain throttle */
    assert(dada_ios_thermal_pressure_w25(750, 500, 0u, false, false, false) == 1);
    assert(dada_ios_thermal_pressure_w25(600, 700, 0u, false, false, false) == 1);
    assert(dada_ios_thermal_pressure_w25(500, 500, 1u, false, false, false) == 1);
    assert(dada_ios_thermal_pressure_w25(600, 500, 0u, false, true,  false) == 1);
    /* Heavy (2): >=85 C SoC (v58-wave17b L3895 85.3 C!), >=78 C GPU, batt L2, or dual CPU throttle */
    assert(dada_ios_thermal_pressure_w25(853, 540, 0u, false, false, false) == 2);
    assert(dada_ios_thermal_pressure_w25(600, 780, 0u, false, false, false) == 2);
    assert(dada_ios_thermal_pressure_w25(500, 500, 2u, false, false, false) == 2);
    assert(dada_ios_thermal_pressure_w25(600, 500, 0u, true,  true,  false) == 2);
    /* Trapping (3): >=92 C SoC, >=85 C GPU, or batt L3 */
    assert(dada_ios_thermal_pressure_w25(920, 500, 0u, false, false, false) == 3);
    assert(dada_ios_thermal_pressure_w25(600, 850, 0u, false, false, false) == 3);
    assert(dada_ios_thermal_pressure_w25(500, 500, 3u, false, false, false) == 3);
    /* Sleeping (4): >=98 C SoC or >=90 C GPU */
    assert(dada_ios_thermal_pressure_w25(980, 500, 0u, false, false, false) == 4);
    assert(dada_ios_thermal_pressure_w25(600, 900, 0u, false, false, false) == 4);
}

int main(void) {
    test_cold_boot_and_steady_thermal();
    test_dark_cl5_inhibit_and_c4_parity();
    test_ios_thermal_pressure();
    printf("W25_SYSOPT_THERM_DARK_CL5_ASAN_PASS\n");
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
            "W25_SYSOPT_THERM_DARK_CL5_ASAN_PASS",
            f"asan-{Path(cc).name}",
        )
    print(f"  [2/4] Wave 25 ASan+UBSan thermal envelope + dark CL5 + iOS pressure PASS ({', '.join(Path(c).name for c in compilers)})")


def gate3_dual_cc_tsan() -> None:
    cpu_s = CPU_C.read_text(encoding="utf-8")
    w25_blk = between(
        cpu_s,
        "/* ---- Pure v58-w25 cold-boot thermal envelope, dark CL5 burst inhibit & iOS thermal pressure",
        "/* ---- End pure v58-w25 cold-boot thermal envelope, dark CL5 burst inhibit & iOS thermal pressure",
    )

    harness = (
        r"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define WINDOW_MS 20u
"""
        + w25_blk
        + r"""
static volatile int g_tpress = 0;
static volatile uint32_t g_pflags = 0u;
static volatile uint64_t g_bcap = 0ull;
static volatile uint32_t g_done = 0u;

static void *worker_gov(void *arg) {
    (void)arg;
    struct dada_dark_cl5_inhibit_w25 st;
    memset(&st, 0, sizeof(st));
    for (int i = 0; i < 6000; i++) {
        bool dark = (i % 3 != 0);
        bool armed = false;
        bool dinh = dada_dark_cl5_inhibit_update_w25(&st, true, dark, 20u,
            (i & 1) ? 400u : 20u, (i & 1) ? 1400u : 40u, 100u, 150u, (uint64_t)i, &armed);
        uint32_t f = (dinh ? 1u : 0u) | (dark ? 2u : 0u);
        __atomic_store_n(&g_pflags, f, __ATOMIC_RELEASE);
        int tp = dada_ios_thermal_pressure_w25(500 + (i % 500), 450, (uint32_t)(i % 4), false, false, false);
        __atomic_store_n(&g_tpress, tp, __ATOMIC_RELEASE);
        __atomic_add_fetch(&g_bcap, 1ull, __ATOMIC_RELAXED);
    }
    __atomic_store_n(&g_done, 1u, __ATOMIC_RELEASE);
    return NULL;
}

static void *worker_reader(void *arg) {
    (void)arg;
    while (!__atomic_load_n(&g_done, __ATOMIC_ACQUIRE)) {
        int tp = __atomic_load_n(&g_tpress, __ATOMIC_ACQUIRE);
        uint32_t f = __atomic_load_n(&g_pflags, __ATOMIC_ACQUIRE);
        uint64_t bc = __atomic_load_n(&g_bcap, __ATOMIC_RELAXED);
        assert(tp >= 0 && tp <= 4);
        assert((f & ~3u) == 0u);
        (void)bc;
    }
    return NULL;
}

int main(void) {
    pthread_t t1, t2, t3;
    assert(pthread_create(&t1, NULL, worker_gov, NULL) == 0);
    assert(pthread_create(&t2, NULL, worker_reader, NULL) == 0);
    assert(pthread_create(&t3, NULL, worker_reader, NULL) == 0);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    pthread_join(t3, NULL);
    assert(__atomic_load_n(&g_bcap, __ATOMIC_RELAXED) == 6000ull);
    printf("W25_TSAN_CONCURRENCY_PASS\n");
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
            "W25_TSAN_CONCURRENCY_PASS",
            f"tsan-{Path(cc).name}",
            disable_aslr=True,
        )
    print(f"  [3/4] Dual-compiler TSan concurrency stress PASS ({', '.join(Path(c).name for c in compilers)})")


def gate4_runner_classification() -> None:
    with tempfile.TemporaryDirectory(prefix="w25-runner-") as td:
        full_json = Path(td) / "full.json"
        fast_json = Path(td) / "fast.json"
        for args, out in ((["--list"], full_json), (["--fast", "--list"], fast_json)):
            subprocess.run(
                [sys.executable, str(RUNNER_PY), "--repo", str(REPO), *args, "--json", str(out)],
                capture_output=True,
                text=True,
                check=True,
            )
        full_d = json.loads(full_json.read_text(encoding="utf-8"))
        fast_d = json.loads(fast_json.read_text(encoding="utf-8"))
        assert full_d["by_subsystem"].get("other", 0) == 0, f"Unclassified suites: {full_d['by_subsystem']}"
        assert 5 <= fast_d["selected_total"] <= 20
        by_name = {s["name"]: s for s in full_d["suites"]}
        assert "test_sysopt_w25_host.py" in by_name
        assert by_name["test_sysopt_w25_host.py"]["subsystem"] == "sysopt"
    print(
        f"  [4/4] Unified runner discovery & classification PASS (discovered={full_d['discovered_total']}, "
        f"fast={fast_d['selected_total']}, other=0)"
    )


def main() -> int:
    print(f"=== NX789J Wave 25 Thermal Envelope + Dark CL5 + thermald Sysctl Suite (repo={REPO}) ===")
    gate1_static()
    gate2_dual_cc_asan()
    gate3_dual_cc_tsan()
    gate4_runner_classification()
    print("=== ALL WAVE 25 SYSOPT GATES PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
