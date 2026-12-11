#!/usr/bin/env python3
"""Host ASan+UBSan (Clang + GCC) unit & fuzz tests for Wave 51:
  - Development hot-path overhead strip (MASTER.arm64.bcm2837 + MakeInc.def BCM2837 UBSan gate,
    CONFIG_SKIP_PRECISE_USER_KERNEL_TIME, keeping development/dynamic_codesigning/union_mounts intact).
  - ARM64 16-bit ASID (HAS_16BIT_ASID), runtime-guarded FEAT_TLBIRANGE (__ARM_RANGE_TLBI__ +
    gARM_FEAT_TLBIRANGE + +tlb-rmi), idle-wake local flush_core_tlb(), pmap_remove_options arm64
    128-leaf batching, and runtime CTR_EL0 DIC/PIPT/IDC fast paths in caches_asm.s.
  - Sustained compute-burst 1300 ms inter-workload bridge (dada_compute_burst_update_w51),
    fan-aware 1T 4.32 GHz Prime turbo thermal gate (dada_cpu_prime_sc_turbo_cap_w51), and
    tick-1 Prime saturation snap (dada_cpu_target_khz_w51) + 100k fuzz invariants.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PATCH = ROOT / "patches/xnu-12377/arm64-perf-w51.patch"
BCM_H = ROOT / "patches/xnu-12377/added/pexpert/pexpert/arm64/BCM2837.h"
MASTER = ROOT / "patches/xnu-12377/added/config/MASTER.arm64.bcm2837"
CPU_C = ROOT / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def check_static_invariants() -> None:
    pt = PATCH.read_text(encoding="utf-8")
    assert "\r" not in pt, "arm64-perf-w51.patch must use pure LF line endings"

    # 1. BCM2837.h defines 16-bit ASID and range TLBI
    bcm = BCM_H.read_text(encoding="utf-8")
    assert "#define HAS_16BIT_ASID               1" in bcm
    assert "#define __ARM_RANGE_TLBI__           1" in bcm

    # 2. MASTER.arm64.bcm2837 strips hot-path dev overhead while keeping required dev/JB facilities
    master = MASTER.read_text(encoding="utf-8")
    dev_lines = {}
    for ln in master.splitlines():
        for key in ("KERNEL_DEV", "BSD_DEV", "IOKIT_DEV", "LIBKERN_DEV", "PERF_DBG_DEV", "MACH_DEV", "VM_DEV", "FILESYS_DEV", "SCHED_DEV", "SECURITY_DEV"):
            if f"#  {key} =" in ln:
                dev_lines[key] = ln
    assert "mach_assert" not in dev_lines["KERNEL_DEV"]
    assert "proc_ref_debug" not in dev_lines["KERNEL_DEV"]
    assert "config_xnupost" not in dev_lines["KERNEL_DEV"]
    assert "development" in dev_lines["KERNEL_DEV"]
    assert "config_ext_paniclog" in dev_lines["KERNEL_DEV"]
    assert "pgo" not in dev_lines["BSD_DEV"]
    assert "iokitstats" not in dev_lines["IOKIT_DEV"] and "iotracking" not in dev_lines["IOKIT_DEV"]
    assert "iotracking" not in dev_lines["LIBKERN_DEV"]
    for forbidden in ("config_dtrace", "lock_stats", "zleaks", "config_debug_syscall_rejection", "config_iotrace", "config_memory_microstackshot"):
        assert forbidden not in dev_lines["PERF_DBG_DEV"], f"{forbidden} still in PERF_DBG_DEV"
    assert "config_skip_precise_user_kernel_time" in dev_lines["MACH_DEV"]
    assert "importance_trace" not in dev_lines["MACH_DEV"]
    assert "dynamic_codesigning" in dev_lines["VM_DEV"]
    assert "config_union_mounts" in dev_lines["FILESYS_DEV"]
    assert "config_sched_rt_allow" in dev_lines["SCHED_DEV"]
    assert "config_setuid" in dev_lines["SECURITY_DEV"] and "config_kas_info" in dev_lines["SECURITY_DEV"]

    # 3. arm64-perf-w51.patch critical hunks
    assert "+MACHINE_FLAGS_ARM64_BCM2837 = -DARM64_BOARD_CONFIG_BCM2837 -Xclang -target-feature -Xclang +pan -Xclang -target-feature -Xclang +tlb-rmi" in pt
    assert "+ifeq ($(filter BCM2837,$(CURRENT_MACHINE_CONFIG)),)" in pt
    assert "+\tflush_core_tlb();" in pt
    assert "+#if XNU_TARGET_OS_XR || defined(__arm64__)" in pt
    assert "+SECURITY_READ_ONLY_LATE(bool) gARM_FEAT_TLBIRANGE = false;" in pt
    assert "ID_AA64ISAR0_EL1" in pt
    assert "+\tif (gARM_FEAT_TLBIRANGE && npages > ARM64_RANGE_TLB_FLUSH_THRESHOLD) {" in pt
    assert "+\tmrs\t\tx9, CTR_EL0" in pt
    assert "+\ttbnz\tx9, #29, L_ipui_dic_rt" in pt
    assert "+\ttbnz\tx9, #28, L_cpudr_done" in pt
    assert "+\tic\t\tivau, x0" in pt


def run_host_harness() -> None:
    cpu_src = CPU_C.read_text(encoding="utf-8")
    for sym in (
        "dada_compute_burst_update_w51",
        "dada_cpu_prime_sc_turbo_cap_w51",
        "dada_cpu_target_khz_w51",
    ):
        assert sym in cpu_src, f"Missing {sym} in hakios_dada_cpu.c"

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

    /* 1. Short burst (<400 ms active) keeps exact 100 ms Wave-46 release */
    {{
        struct dada_compute_burst_w51 st = {{ {{ 0 }}, 0u, 0u }};
        assert(!dada_compute_burst_update_w51(&st, 1, false, 20u, 900u, 0u));
        assert(dada_compute_burst_update_w51(&st, 1, false, 20u, 900u, 0u)); /* 40 ms armed */
        for (int i = 0; i < 5; i++) {{ /* +100 ms -> total 140 ms < 400 ms */
            assert(dada_compute_burst_update_w51(&st, 1, false, 20u, 900u, 0u));
        }}
        assert(st.sustained == 0u);
        for (int i = 0; i < 4; i++) {{ /* 80 ms idle: still active */
            assert(dada_compute_burst_update_w51(&st, 1, false, 20u, 100u, 0u));
        }}
        assert(!dada_compute_burst_update_w51(&st, 1, false, 20u, 100u, 0u)); /* 100 ms -> released! */
    }}

    /* 2. Sustained compute (>=400 ms) bridges 1000 ms Geekbench workload_gap up to 1300 ms */
    {{
        struct dada_compute_burst_w51 st = {{ {{ 0 }}, 0u, 0u }};
        for (int i = 0; i < 20; i++) {{ /* 400 ms continuous Prime saturation */
            (void)dada_compute_burst_update_w51(&st, 1, false, 20u, 100u, 950u);
        }}
        assert(st.base.active == 1u && st.sustained == 1u);
        /* 1000 ms (50 ticks) of 0% idle gap -> MUST stay active! */
        for (int i = 0; i < 50; i++) {{
            assert(dada_compute_burst_update_w51(&st, 1, false, 20u, 0u, 0u));
        }}
        /* Next workload starts at T+1000 ms -> resets lo_ms cleanly */
        assert(dada_compute_burst_update_w51(&st, 1, false, 20u, 0u, 950u));
        assert(st.base.lo_ms == 0u && st.sustained == 1u);
        /* Genuine 1300 ms idle (65 ticks) -> releases cleanly */
        for (int i = 0; i < 64; i++) {{
            assert(dada_compute_burst_update_w51(&st, 1, false, 20u, 0u, 0u));
        }}
        assert(!dada_compute_burst_update_w51(&st, 1, false, 20u, 0u, 0u));
        assert(st.base.active == 0u && st.sustained == 0u);
    }}

    /* 3. panel_dark clears sustained compute_burst in 0 ms */
    {{
        struct dada_compute_burst_w51 st = {{ {{ 0 }}, 0u, 0u }};
        for (int i = 0; i < 25; i++) {{
            (void)dada_compute_burst_update_w51(&st, 1, false, 20u, 0u, 950u);
        }}
        assert(st.base.active == 1u && st.sustained == 1u);
        assert(!dada_compute_burst_update_w51(&st, 1, true, 20u, 0u, 950u));
        assert(st.base.active == 0u && st.sustained == 0u && st.sust_ms == 0u);
    }}

    /* 4. Fan-aware 1T 4.32 GHz Prime turbo thermal gate */
    /* Passive (fan<40): bit-exact W47 -> batt=39.0 C or SoC=74.0 C drops from L15 to L13 */
    assert(dada_cpu_prime_sc_turbo_cap_w51(true, 2, false, true, 13, 13, 13, 16, prime_khz, 0, 200, 1000, 650, 390, 0, 0) == 13u);
    assert(dada_cpu_prime_sc_turbo_cap_w51(true, 2, false, true, 13, 13, 13, 16, prime_khz, 0, 200, 1000, 740, 350, 0, 39) == 13u);
    /* Active fan (fan>=40): batt=39.0 C / 40.9 C and SoC=79.9 C KEEP L15 (4.32 GHz)! */
    assert(dada_cpu_prime_sc_turbo_cap_w51(true, 2, false, true, 13, 13, 13, 16, prime_khz, 0, 200, 1000, 799, 409, 0, 100) == 15u);
    assert(dada_cpu_prime_sc_turbo_cap_w51(true, 1, false, true, 11, 11, 13, 16, prime_khz, 0, 200, 1000, 780, 395, 0, 40) == 15u);
    /* Active fan safety boundaries: batt>=41.0 C or SoC>=80.0 C or multi-core or dark or override -> clamped */
    assert(dada_cpu_prime_sc_turbo_cap_w51(true, 2, false, true, 13, 13, 13, 16, prime_khz, 0, 200, 1000, 800, 350, 0, 100) == 13u);
    assert(dada_cpu_prime_sc_turbo_cap_w51(true, 2, false, true, 13, 13, 13, 16, prime_khz, 0, 200, 1000, 650, 410, 0, 100) == 13u);
    assert(dada_cpu_prime_sc_turbo_cap_w51(true, 2, false, true, 13, 13, 13, 16, prime_khz, 0, 200, 1800, 650, 350, 0, 100) == 13u);
    assert(dada_cpu_prime_sc_turbo_cap_w51(true, 2, true,  true, 13, 13, 13, 16, prime_khz, 0, 200, 1000, 650, 350, 0, 100) == 13u);
    assert(dada_cpu_prime_sc_turbo_cap_w51(true, 2, false, true, 13, 13, 13, 16, prime_khz, 3532800, 200, 1000, 650, 350, 0, 100) == 13u);

    /* 5. Tick-1 Prime saturation snap */
    /* Bright Prime saturated (>=80%) in profile=2 or compute_burst -> straight to 4.32 GHz from 1017 MHz */
    assert(dada_cpu_target_khz_w51(1, 2, 1u, 1017600u, 900u, 450u, 900000u, 900u, false, 0u, 350, 100, false) >= 4320000ull);
    assert(dada_cpu_target_khz_w51(1, 1, 1u, 1017600u, 850u, 400u, 800000u, 850u, false, 0u, 350, 0, true) >= 4320000ull);
    /* Bright idle / <80% / dark / Perf domain -> exact W46 parity */
    assert(dada_cpu_target_khz_w51(1, 1, 1u, 1017600u, 500u, 500u, 500000u, 500u, false, 0u, 350, 0, true) ==
           dada_cpu_target_khz_w46(1, 1, 1u, 1017600u, 500u, 500u, 500000u, 500u, false, 0u, 350, 0, true));
    assert(dada_cpu_target_khz_w51(1, 2, 1u, 1017600u, 950u, 950u, 950000u, 950u, true,  0u, 350, 100, true) ==
           dada_cpu_target_khz_w46(1, 2, 1u, 1017600u, 950u, 950u, 950000u, 950u, true,  0u, 350, 100, true));
    assert(dada_cpu_target_khz_w51(1, 2, 0u,  384000u, 950u, 950u, 950000u, 950u, false, 0u, 350, 100, true) ==
           dada_cpu_target_khz_w46(1, 2, 0u,  384000u, 950u, 950u, 950000u, 950u, false, 0u, 350, 100, true));

    /* 6. 100k deterministic fuzz */
    uint64_t rng = 0x51515151deadbeefULL;
    struct dada_compute_burst_w51 fst = {{ {{ 0 }}, 0u, 0u }};
    for (int i = 0; i < 100000; i++) {{
        rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
        int eff = (int)(rng & 3u);
        bool dark = ((rng >> 2) & 7u) == 0u;
        uint32_t win = 20u + (uint32_t)((rng >> 5) & 255u);
        uint32_t p0 = (uint32_t)((rng >> 13) % 1001u);
        uint32_t p1 = (uint32_t)((rng >> 23) % 1001u);
        bool act = dada_compute_burst_update_w51(&fst, eff, dark, win, p0, p1);
        if (dark || eff <= 0) {{
            assert(!act && fst.sustained == 0u && fst.sust_ms == 0u);
        }}
        int fan = (int)((rng >> 33) % 101u);
        int prof = (int)((rng >> 40) % 3u);
        int32_t soc = 300 + (int32_t)((rng >> 42) % 700u);
        int32_t batt = 250 + (int32_t)((rng >> 52) % 250u);
        uint32_t cap = dada_cpu_prime_sc_turbo_cap_w51(true, prof, dark, act, 11, 11, 13, 16, prime_khz, 0, p0 * 2u, p1 * 2u, soc, batt, 0, fan);
        assert(cap < 16u);
        if (dark || soc >= 800 || batt >= 410) {{
            assert(cap <= 13u);
        }}
        if (fan < 40) {{
            uint32_t w47 = dada_cpu_prime_sc_turbo_cap_w47(true, prof, dark, act, 11, 11, 13, 16, prime_khz, 0, p0 * 2u, p1 * 2u, soc, batt, 0);
            assert(cap == w47);
        }}
    }}

    printf("TEST_SYSOPT_W51_HOST_PASS\\n");
    return 0;
}}
"""
    with tempfile.TemporaryDirectory(prefix="test_w51_") as td:
        td_p = Path(td)
        src = td_p / "harness.c"
        src.write_text(harness, encoding="utf-8")
        ran = 0
        for cc in ("clang", "gcc"):
            if not shutil.which(cc):
                continue
            out = td_p / f"harness_{cc}"
            subprocess.run(
                [cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                 "-fsanitize=address,undefined", "-fno-omit-frame-pointer", str(src), "-o", str(out)],
                check=True,
            )
            r = subprocess.run([str(out)], capture_output=True, text=True, check=True)
            assert "TEST_SYSOPT_W51_HOST_PASS" in r.stdout, r.stdout
            print(f"  [{cc}] ASan+UBSan PASS")
            ran += 1
        assert ran >= 1, "Neither clang nor gcc found"


def main() -> int:
    check_static_invariants()
    run_host_harness()
    print("ALL_W51_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
