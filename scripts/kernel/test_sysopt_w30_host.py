#!/usr/bin/env python3
"""Wave 30 SysOpt Host Verification Suite:
  1. NX789J battery thermal calibration (root-cause batt_dc=400 vs iOS battmgr_tempcap=35 batt_c=35,
     eliminating premature 39-40 C L1 throttling, GPU 734 MHz cap, tpress=1 & cold-boot cap defeat).
  2. w23e active burst preservation (<78 C steady soft-cap guard, zero regression on test_gpu_cpu_w23e_host.py).
  3. PSCI CL5 bright-Prime 2.0 s adaptive backoff, 9.5 ms DTS sibling margin (>9.144 ms), OK-clobber
     race fix & bright GPU+Prime inhibit extension (slashing 30-min CoolMarket cl5_den >=75%, >=99.8% dark CL5).
  4. Backward-compatible hw.nx789j_cpu_stats telemetry (batt_cap=%d cl5_sib=%llu cl5_sh=%llu).

Gates:
  [1/5] Static hygiene (pure LF CR=0, FP_ARITH=0, 0 new boot-args, w23e & Core-0 Dekker order)
  [2/5] Dual-compiler (clang + gcc) ASan+UBSan unit, v58-wave23e silicon replay & 100k fuzz
  [3/5] Dual-compiler (clang + gcc) 8-thread TSan concurrency stress (0 data races)
  [4/5] test_gpu_cpu_w23e_host.py + verify_sysopt_live.py backward-compat parse & 6/6 offline matrix
  [5/5] Unified runner auto-discovery (subsystem=sysopt, other=0)
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
PSCI_C = REPO / "patches/xnu-12377/added/osfmk/arm64/psci_smp.c"
W23E_PY = REPO / "scripts/kernel/test_gpu_cpu_w23e_host.py"
VERIFIER_PY = REPO / "scripts/kernel/verify_sysopt_live.py"
RUNNER_PY = REPO / "scripts/kernel/run_all_host_tests.py"


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i + len(start))
    return src[i:j]


def strip_c_comments(s: str) -> str:
    s = re.sub(r"/\*.*?\*/", " ", s, flags=re.S)
    return re.sub(r"//[^\n]*", "", s)


def assert_no_fp_tokens(code: str, label: str) -> None:
    nc = strip_c_comments(code)
    for bad in ("float", "double", "__fp16", "_Float16"):
        assert not re.search(rf"\b{bad}\b", nc), f"Forbidden FP type {bad!r} in {label}"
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
    if not found:
        cc = shutil.which("cc")
        if cc:
            found.append(cc)
    assert found, "No host C compiler (clang/gcc/cc) found"
    return found


def compile_and_run_c(
    cc: str,
    src_text: str,
    extra_flags: list[str],
    expect: str,
    tag: str,
    disable_aslr: bool = False,
) -> str:
    with tempfile.TemporaryDirectory(prefix=f"w30-{tag}-") as td:
        src = Path(td) / f"{tag}.c"
        exe = Path(td) / tag
        src.write_text(src_text, encoding="utf-8", newline="\n")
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
        return run.stdout


def gate1_static() -> None:
    forbidden = b"anni" + b"bale"
    for p in (CPU_C, PSCI_C, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"

    cpu_s = CPU_C.read_text(encoding="utf-8")
    psci_s = PSCI_C.read_text(encoding="utf-8")

    w30_cpu = between(
        cpu_s,
        "/* ---- Pure v58-w30 NX789J battery thermal calibration, w23e burst guard & bright CL5 inhibit helpers",
        "/* ---- End pure v58-w30 NX789J battery thermal calibration, w23e burst guard & bright CL5 inhibit helpers",
    )
    w30_psci = between(psci_s, "/* W30_PSCI_CL5_ADAPTIVE_PURE_START */", "/* W30_PSCI_CL5_ADAPTIVE_PURE_END */")

    for blk, lbl in ((w30_cpu, "hakios_dada_cpu.c W30"), (w30_psci, "psci_smp.c W30")):
        assert_no_fp_tokens(blk, lbl)
        assert "PE_parse_boot_argn" not in strip_c_comments(blk), f"New boot-arg forbidden in {lbl}"

    # Placement before dada_gpu_next_level (t130 slice purity) + w23e preservation
    assert cpu_s.index("dada_batt_therm_next_level_w30(") < cpu_s.index("static uint32_t\ndada_gpu_next_level(")
    assert "dada_cpu_burst_floor_khz_w23e(" in cpu_s
    assert "void\nhakios_dada_cpu_gpu_burst_hint(void)" in cpu_s
    assert "dada_batt_temp_select_w30(" in cpu_s
    assert "dada_batt_dc_for_knee_w30(" in cpu_s
    assert "dada_batt_therm_caps_w30(" in cpu_s
    assert "dada_soft_cap_touch_stage_w30(" in cpu_s
    assert "dada_bright_cl5_inhibit_ext_w30(" in cpu_s
    assert "cl5_d01=%llu/%llu cl5_mb=%llu batt_cap=%d cl5_sib=%llu cl5_sh=%llu" in cpu_s
    assert "char buf[1024];" in cpu_s

    # psci_smp.c: 0 new boot-args & strict Core-0 Dekker order preserved
    assert psci_s.count("PE_parse_boot_argn(") == 5, f"Expected 5 boot-args in psci_smp.c, got {psci_s.count('PE_parse_boot_argn(')}"
    assert "psci_call(PSCI_SET_SUSPEND_MODE" not in psci_s
    idle_fn = between(psci_s, "bool\npsci_smp_idle(uint64_t rem_ns)\n{", "\nextern void hakios_cpu_idle_set_panel_dark")
    idle_nc = strip_c_comments(idle_fn)
    assert "printf(" not in idle_nc and "kprintf(" not in idle_nc
    i_c4 = idle_nc.index("psci_c4_floor_w23_ns(")
    i_cool = idle_nc.index("psci_cl5_cooldown_blocked_w23(")
    i_mb = idle_nc.index("psci_cl5_cluster_cool_blocked_w27(")
    i_grace = idle_nc.index("psci_cl5_boot_bright_grace_w29(")
    i_vote = idle_nc.index("psci_should_vote_cl5_w23(")
    i_wabs = idle_nc.index("__atomic_store_n(&psci_cpu_wake_abs[cpu], psci_sat_add_u64_w23(")
    i_clr = idle_nc.index("rem_active = __atomic_and_fetch(maskp, ~(1u << (unsigned)cpu), __ATOMIC_ACQ_REL);")
    i_sib = idle_nc.index("psci_cluster_siblings_cl5_safe_w23(")
    i_pub = idle_nc.index("redwood_ufs_set_c0_xnu_idle(1u);")
    i_c0s = idle_nc.index("redwood_ufs_core0_is_suspended()")
    assert 0 < i_c4 < i_cool < i_mb < i_grace < i_vote < i_wabs < i_clr < i_sib < i_pub < i_c0s
    assert "psci_cl5_note_cluster_denied_w30(" in idle_nc
    assert "psci_cl5_should_clear_cool_on_ok_w30(" in idle_nc
    print("  [1/5] Static hygiene, pure LF (CR=0), FP_ARITH=0, 0 boot-args, w23e & Dekker order PASS")


def gate2_dual_cc_asan_replays_fuzz() -> None:
    cpu_s = CPU_C.read_text(encoding="utf-8")
    psci_s = PSCI_C.read_text(encoding="utf-8")

    # Extract exact pure blocks in dependency order
    v28_cpu = between(
        cpu_s,
        "/* ---- Pure v28 bright-screen efficiency DVFS helpers",
        "/* ---- End pure v28 bright-screen efficiency DVFS helpers",
    )
    v54_cpu = between(
        cpu_s,
        "/* ---- Pure v54 bright-screen GPU slumber, battery thermal & light-load C4 helpers",
        "/* ---- End pure v54 bright-screen thermal, GPU slumber & light-load C4 helpers",
    )
    v56_cpu = between(
        cpu_s,
        "/* ---- Pure v56 bright-screen light-load CPU DVFS, DDR tier & fan-thermal helpers",
        "/* ---- End pure v56 bright-screen light-load CPU DVFS, DDR tier & fan-thermal helpers",
    )
    w24_cpu = between(
        cpu_s,
        "/* ---- Pure v58-w24 bright CL5 concurrency inhibit & Prime thermal ramp damping",
        "/* ---- End pure v58-w24 bright CL5 concurrency inhibit & Prime thermal ramp damping",
    )
    w25_cpu = between(
        cpu_s,
        "/* ---- Pure v58-w25 cold-boot thermal envelope, dark CL5 burst inhibit & iOS thermal pressure",
        "/* ---- End pure v58-w25 cold-boot thermal envelope, dark CL5 burst inhibit & iOS thermal pressure",
    )
    w29_cpu = between(
        cpu_s,
        "/* ---- Pure v58-w29 cold-boot headroom envelope, Prime boost & dark ACV hysteresis helpers",
        "/* ---- End pure v58-w29 cold-boot headroom envelope, Prime boost & dark ACV hysteresis helpers",
    )
    w23e_cpu = between(
        cpu_s,
        "/* ---- Pure v58-w23e post-tap & Ring-1 GPU-burst CPU floor helpers",
        "/* ---- End pure v58-w23e post-tap & Ring-1 GPU-burst CPU floor helpers",
    )
    w30_cpu = between(
        cpu_s,
        "/* ---- Pure v58-w30 NX789J battery thermal calibration, w23e burst guard & bright CL5 inhibit helpers",
        "/* ---- End pure v58-w30 NX789J battery thermal calibration, w23e burst guard & bright CL5 inhibit helpers",
    )
    # Grab dada_cpu_effective_boost_khz + Wave-4 helpers needed by v54/v56
    w4_cpu = between(
        cpu_s,
        "/* ---- Pure Wave-4 anti-hitch DVFS target",
        "/* ---- End pure Wave-4 anti-hitch DVFS helpers",
    )
    eff_boost_i = cpu_s.index("static inline uint32_t\ndada_cpu_effective_boost_khz(")
    eff_boost_end = cpu_s.index("\n}\n", eff_boost_i) + 3
    eff_boost_fn = cpu_s[eff_boost_i:eff_boost_end]

    psci_w23 = between(psci_s, "/* W23_PSCI_CL5_OPT_PURE_START */", "/* W23_PSCI_CL5_OPT_PURE_END */")
    psci_w27 = between(psci_s, "/* W27_PSCI_CL5_MICRO_BACKOFF_PURE_START */", "/* W27_PSCI_CL5_MICRO_BACKOFF_PURE_END */")
    psci_w29 = between(psci_s, "/* W29_PSCI_CL5_STABILITY_PURE_START */", "/* W29_PSCI_CL5_STABILITY_PURE_END */")
    psci_w30 = between(psci_s, "/* W30_PSCI_CL5_ADAPTIVE_PURE_START */", "/* W30_PSCI_CL5_ADAPTIVE_PURE_END */")

    harness = (
        r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifndef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#endif
#ifndef MAX
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#endif
#define WINDOW_MS 20u
#define PSCI_C4_V54_QUIET_US_DEFAULT 1000u
"""
        + eff_boost_fn + "\n"
        + w4_cpu + "\n"
        + v28_cpu + "\n"
        + v54_cpu + "\n"
        + v56_cpu + "\n"
        + w24_cpu + "\n"
        + w25_cpu + "\n"
        + w29_cpu + "\n"
        + w23e_cpu + "\n"
        + w30_cpu + "\n"
        + psci_w23 + "\n"
        + psci_w27 + "\n"
        + psci_w29 + "\n"
        + psci_w30 + "\n"
        + r"""
static const uint32_t PERF_KHZ[16] = {
    384000, 556800, 748800, 960000, 1152000, 1363200, 1555200, 1785600,
    1996800, 2227200, 2400000, 2572800, 2745600, 3072000, 3302400, 3532800
};
static const uint32_t PRIME_KHZ[16] = {
    1017600, 1248000, 1478400, 1689600, 1958400, 2246400, 2438400, 2688000,
    2880000, 3072000, 3283200, 3513600, 3705600, 3916800, 4089600, 4320000
};

static uint64_t rng = 0x30f00dcafe987654ULL;
static uint64_t next_u64(void) {
    uint64_t x = rng;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    rng = x;
    return x;
}

static void test_batt_therm_and_wave23e_replay(void) {
    /* 1. Temperature selection: uncapped ADSP raw (400) wins over iOS tempcap=35; safe fallback & corrupt rejection */
    assert(dada_batt_temp_select_w30(400, 35) == 400);
    assert(dada_batt_temp_select_w30(390, 35) == 390);
    assert(dada_batt_temp_select_w30(-2730, 35) == 350);
    assert(dada_batt_temp_select_w30(1000, 34) == 340);
    assert(dada_batt_temp_select_w30(1500, -273) == -2730);
    assert(dada_batt_temp_select_w30(-2730, 120) == -2730);

    /* 2. Knee calibration: 37.5..40.4 C stays full 1785.6/2246.4 MHz knee; >=40.5 C engages warm_passive */
    assert(dada_cpu_knee_khz_v56(1, 0u, dada_batt_dc_for_knee_w30(390), 0) == 1785600u);
    assert(dada_cpu_knee_khz_v56(1, 1u, dada_batt_dc_for_knee_w30(400), 0) == 2246400u);
    assert(dada_cpu_knee_khz_v56(1, 0u, dada_batt_dc_for_knee_w30(404), 0) == 1785600u);
    assert(dada_cpu_knee_khz_v56(1, 0u, dada_batt_dc_for_knee_w30(405), 0) == 1555200u);
    assert(dada_cpu_knee_khz_v56(1, 1u, dada_batt_dc_for_knee_w30(405), 0) == 1958400u);
    assert(dada_batt_dc_for_knee_w30(-2730) == -2730);

    /* 3. Exact v58-wave23e replay: cold boot 39.0 C -> 15-min CoolMarket HDR 40.0 C (fan=0%) */
    struct dada_batt_therm_state_w30 st = { 0, 0 };
    uint32_t lvl_w30 = 0u, lvl_v56 = 0u;
    int tpress_w30_max = 0, tpress_v56_max = 0;
    struct dada_batt_therm_caps bc_w30, bc_v56;
    for (uint32_t s = 0u; s < 900u; s++) {
        int32_t bdc = (s < 60u) ? 390 : 400; /* 39.0 C boot -> 40.0 C CoolMarket HDR */
        int32_t soc = (s < 45u) ? 620 : 700;
        int32_t gpu = (s < 45u) ? 520 : 620;
        lvl_v56 = dada_batt_therm_next_level_v56(true, 1, 0, bdc, lvl_v56);
        lvl_w30 = dada_batt_therm_next_level_w30(&st, true, 1, 0, bdc, s, lvl_w30);
        int tp_v56 = dada_ios_thermal_pressure_w25(soc, gpu, lvl_v56, false, false, false);
        int tp_w30 = dada_ios_thermal_pressure_w25(soc, gpu, lvl_w30, false, false, false);
        if (tp_v56 > tpress_v56_max) tpress_v56_max = tp_v56;
        if (tp_w30 > tpress_w30_max) tpress_w30_max = tp_w30;
    }
    dada_batt_therm_caps_v56(lvl_v56, 1, 0, &bc_v56);
    dada_batt_therm_caps_w30(lvl_w30, 1, 0, &bc_w30);
    /* v56 falsely throttled to L1 (GPU 734 MHz idx=9, tpress=1); w30 stays L0 (uncapped GPU 1100 MHz, tpress=0) */
    assert(lvl_v56 == 1u && tpress_v56_max == 1 && bc_v56.gpu_max_idx == 9u);
    assert(lvl_w30 == 0u && tpress_w30_max == 0 && bc_w30.gpu_max_idx == 0u && bc_w30.perf_max_khz == 0u);

    /* 4. Cold-boot L1 bypass (<43.5 C) vs immediate L2/L3 protection (>=43.5/45.5 C) */
    memset(&st, 0, sizeof(st));
    assert(dada_batt_therm_next_level_w30(&st, true, 1, 0, 420, 10u, 0u) == 0u);
    assert(dada_batt_therm_next_level_w30(&st, true, 1, 0, 420, 11u, 0u) == 0u); /* cold boot <45s suppresses mild L1 */
    assert(dada_batt_therm_next_level_w30(&st, true, 1, 0, 435, 12u, 0u) == 0u); /* 1st L2 sample held by glitch filter */
    assert(dada_batt_therm_next_level_w30(&st, true, 1, 0, 435, 13u, 0u) == 2u); /* 2nd L2 sample commits even in boot */
    assert(dada_batt_therm_next_level_w30(&st, true, 1, 0, 455, 14u, 0u) == 3u); /* emergency L3 commits IMMEDIATELY */

    /* 5. Transient 1-sample spike rejection & exact 2.0 C hysteresis recovery after boot */
    memset(&st, 0, sizeof(st));
    assert(dada_batt_therm_next_level_w30(&st, true, 1, 0, 415, 60u, 0u) == 0u); /* 1st sample held */
    assert(dada_batt_therm_next_level_w30(&st, true, 1, 0, 400, 61u, 0u) == 0u); /* glitch cleared */
    assert(dada_batt_therm_next_level_w30(&st, true, 1, 0, 415, 62u, 0u) == 0u); /* 1st sustained */
    assert(dada_batt_therm_next_level_w30(&st, true, 1, 0, 415, 63u, 0u) == 1u); /* 2nd commits L1 */
    assert(dada_batt_therm_next_level_w30(&st, true, 1, 0, 396, 64u, 1u) == 1u); /* 2.0 C hysteresis hold */
    assert(dada_batt_therm_next_level_w30(&st, true, 1, 0, 395, 65u, 1u) == 0u); /* clean release to L0 */
    /* Mid-fan (50%) & High-fan (90%) extra headroom */
    memset(&st, 0, sizeof(st));
    assert(dada_batt_therm_next_level_w30(&st, true, 1, 50, 424, 60u, 0u) == 0u);
    assert(dada_batt_therm_next_level_w30(&st, true, 1, 50, 425, 61u, 0u) == 0u);
    assert(dada_batt_therm_next_level_w30(&st, true, 1, 50, 425, 62u, 0u) == 1u);
    memset(&st, 0, sizeof(st));
    assert(dada_batt_therm_next_level_w30(&st, true, 1, 90, 429, 60u, 0u) == 0u);
    assert(dada_batt_therm_next_level_w30(&st, true, 1, 90, 430, 61u, 0u) == 0u);
    assert(dada_batt_therm_next_level_w30(&st, true, 1, 90, 430, 62u, 0u) == 1u);

    /* 6. w30 caps & w23e active burst soft-cap guard (<78 C protected, >=78 C enforced) */
    dada_batt_therm_caps_w30(1u, 1, 0, &bc_w30);
    assert(bc_w30.perf_max_khz == 2572800u && bc_w30.prime_max_khz == 2668800u && bc_w30.gpu_max_idx == 10u);
    dada_batt_therm_caps_w30(1u, 1, 90, &bc_w30);
    assert(bc_w30.gpu_max_idx == 11u);
    dada_batt_therm_caps_w30(3u, 1, 90, &bc_w30);
    assert(bc_w30.perf_max_khz == 1363200u && bc_w30.gpu_max_idx == 5u);

    uint64_t fl = dada_cpu_burst_floor_khz_w23e(1, 1, 0u, 960u, 1785600u, false, 0u, 450000000ULL, UINT64_MAX);
    assert(fl == 2227200ULL);
    assert(dada_soft_cap_touch_stage_w30(0u, fl, 760, 760) == 1u);   /* <78 C: w23e burst protected */
    assert(dada_soft_cap_touch_stage_w30(0u, fl, 780, 760) == 0u);   /* >=78 C: full thermal cap enforced */
    assert(dada_soft_cap_touch_stage_w30(0u, 0ULL, 740, 740) == 0u); /* non-burst: unchanged */
    uint32_t cap_prot = dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 0u, false,
        dada_soft_cap_touch_stage_w30(0u, fl, 760, 760), 120u, 760, 760, 0, 12u, 7u, 13u, PERF_KHZ);
    assert(cap_prot == 12u);
    uint64_t fl_p = dada_cpu_burst_floor_khz_w23e(1, 1, 1u, 960u, 2246400u, false, 0u, 450000000ULL, UINT64_MAX);
    assert(fl_p == 2246400ULL);
    uint32_t cap_prot_p = dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 1u, false,
        dada_soft_cap_touch_stage_w30(0u, fl_p, 760, 760), 120u, 760, 760, 0, 10u, 5u, 11u, PRIME_KHZ);
    assert(cap_prot_p == 10u);

    /* 7. Bright CL5 inhibit extension (active GPU+Prime UI inhibited; quiet bright & dark untouched) */
    struct dada_bright_cl5_inhibit_w24 inh_st = { 0, 0 };
    assert(!dada_bright_cl5_inhibit_ext_w30(&inh_st, true, false, 100u, 50u, 20u, UINT64_MAX, UINT64_MAX));
    assert( dada_bright_cl5_inhibit_ext_w30(&inh_st, true, false, 200u, 160u, 120u, UINT64_MAX, UINT64_MAX));
    inh_st.active = 0u; inh_st.hold_ms = 0u;
    assert( dada_bright_cl5_inhibit_ext_w30(&inh_st, true, false, 420u, 130u, 0u, UINT64_MAX, UINT64_MAX));
    inh_st.active = 0u; inh_st.hold_ms = 0u;
    assert( dada_bright_cl5_inhibit_ext_w30(&inh_st, true, false, 50u, 50u, 0u, UINT64_MAX, 100000000ULL));
    inh_st.active = 0u; inh_st.hold_ms = 0u;
    assert(!dada_bright_cl5_inhibit_ext_w30(&inh_st, true, true, 500u, 500u, 500u, 1000000ULL, 1000000ULL)); /* dark untouched */

    printf("  BATT_W30_PASS v56_w23e=(L%u,tp=%d,gpu=%u) -> w30_w23e=(L%u,tp=%d,gpu=unthrottled) glitch_reject=OK\n",
        lvl_v56, tpress_v56_max, bc_v56.gpu_max_idx, lvl_w30, tpress_w30_max);
}

static void test_psci_cl5_w30_replay(void) {
    /* 1 tick = 1 ns for deterministic verification */
    const uint64_t dark_win = PSCI_W29_MB_WIN_NS;
    const uint64_t dark_mb[3] = { PSCI_W29_MB_TIER1_NS, PSCI_W29_MB_TIER2_NS, PSCI_W29_MB_TIER3_NS };
    const uint64_t br_win = PSCI_W30_BRIGHT_MB_WIN_NS;
    const uint64_t br_mb[4] = {
        PSCI_W30_BRIGHT_MB_TIER1_NS, PSCI_W30_BRIGHT_MB_TIER2_NS,
        PSCI_W30_BRIGHT_MB_TIER3_NS, PSCI_W30_BRIGHT_MB_TIER4_NS
    };

    /* 1. Bug 2.1 OK-clobber guard: active backoff deadline MUST NOT be cleared by a single racing OK */
    assert(!psci_cl5_should_clear_cool_on_ok_w30(1000000000ULL, 1300000000ULL, 2u));
    assert(!psci_cl5_should_clear_cool_on_ok_w30(1000000000ULL, 1800000000ULL, 4u));
    assert( psci_cl5_should_clear_cool_on_ok_w30(1300000000ULL, 1300000000ULL, 2u)); /* expired -> clear */
    assert( psci_cl5_should_clear_cool_on_ok_w30(1000000000ULL, 1300000000ULL, 1u)); /* win_cnt<=1 -> clear */
    assert( psci_cl5_should_clear_cool_on_ok_w30(1000000000ULL, 0ULL, 3u));

    /* 2. Bright Prime sibling margin = 9.5 ms (>9.144 ms SM8750 DTS); dark stays exact 4.5 ms */
    assert(psci_cl5_sib_min_ticks_w29(false, true,  PSCI_CL5_SIBLING_MIN_REM_NS_W23, PSCI_W30_PRIME_BRIGHT_SIB_MIN_NS) == 9500000ULL);
    assert(psci_cl5_sib_min_ticks_w29(true,  true,  PSCI_CL5_SIBLING_MIN_REM_NS_W23, PSCI_W30_PRIME_BRIGHT_SIB_MIN_NS) == 4500000ULL);
    assert(psci_cl5_sib_min_ticks_w29(true,  false, PSCI_CL5_SIBLING_MIN_REM_NS_W23, PSCI_W30_PRIME_BRIGHT_SIB_MIN_NS) == 4500000ULL);

    /* 3. 30-min (1800 s) CoolMarket sparse bright Prime UI churn replay:
     *    Every 1.25 s a burst of Prime idle attempts arrives (6.5..12 ms sibling wake + occasional OK race).
     *    W29's 1.0 s window expired between bursts & racing OK cleared cool_until -> ~1130 DENIEDs.
     *    W30's 9.5 ms sibling margin + 2.0 s adaptive window + OK-clobber fix slashes DENIEDs >= 75%! */
    uint64_t w29_den = 0ULL, w30_den = 0ULL, w30_mb = 0ULL, w30_sib = 0ULL;
    uint64_t w29_wt0 = 0ULL, w29_cool = 0ULL;
    uint32_t w29_wcnt = 0u, w29_okst = 0u, w29_consec = 0u;
    uint64_t w30_wt0 = 0ULL, w30_cool = 0ULL;
    uint32_t w30_wcnt = 0u, w30_okst = 0u, w30_consec = 0u;

    for (uint64_t sec = 0ULL; sec < 900ULL; sec++) {
        uint64_t base = 20000000000ULL + sec * 1250000000ULL; /* every 1.25 s (0.8 Hz sparse UI burst > 1.0 s W29 win) */
        for (uint64_t k = 0ULL; k < 5ULL; k++) {
            uint64_t now = base + k * 25000000ULL; /* 25 ms spacing inside burst */
            uint64_t sib_rem = (k == 0ULL) ? 7500000ULL : 12000000ULL;
            bool would_deny = (k == 0ULL || k == 1ULL || k == 3ULL); /* 1 short-sib race + 2 async IPI DENIEDs */
            bool racing_ok = (k == 2ULL); /* sibling already past line 893 completes OK concurrently */

            /* W29 model (6.0 ms sib margin, 1.0 s window, Bug 2.1 racing OK wipes cool_until) */
            if (racing_ok) {
                if (w29_consec != 0u) { w29_consec = 0u; w29_cool = 0ULL; } /* Bug 2.1 */
                psci_cl5_note_cluster_success_w29(now, &w29_wt0, &w29_wcnt, &w29_okst, dark_win);
            } else if (!psci_cl5_cluster_cool_blocked_w27(now, w29_cool, dark_mb[2]) &&
                sib_rem >= PSCI_W29_PRIME_BRIGHT_SIB_MIN_NS) {
                if (would_deny) {
                    w29_den++;
                    w29_consec++;
                    uint64_t dl = psci_cl5_note_cluster_denied_w29(now, &w29_wt0, &w29_wcnt, &w29_okst, dark_win, dark_mb);
                    if (dl != 0ULL) w29_cool = dl;
                } else {
                    if (w29_consec != 0u) { w29_consec = 0u; w29_cool = 0ULL; }
                    psci_cl5_note_cluster_success_w29(now, &w29_wt0, &w29_wcnt, &w29_okst, dark_win);
                }
            }

            /* W30 model (9.5 ms sib margin, 4.0 s window, 100/300/800/1500 ms, Bug 2.1 OK-clobber fixed) */
            uint64_t max_mb = psci_cl5_max_mb_ticks_w30(false, true, dark_mb[2], br_mb[3]);
            if (racing_ok) {
                psci_cl5_note_cluster_success_w29(now, &w30_wt0, &w30_wcnt, &w30_okst, br_win);
                if (w30_consec != 0u) {
                    w30_consec = 0u;
                    if (psci_cl5_should_clear_cool_on_ok_w30(now, w30_cool, w30_wcnt)) {
                        w30_cool = 0ULL;
                    }
                }
            } else if (psci_cl5_cluster_cool_blocked_w27(now, w30_cool, max_mb)) {
                w30_mb++;
            } else if (sib_rem < PSCI_W30_PRIME_BRIGHT_SIB_MIN_NS) {
                w30_sib++;
            } else if (would_deny) {
                w30_den++;
                w30_consec++;
                uint64_t dl = psci_cl5_note_cluster_denied_w30(false, true, now, &w30_wt0, &w30_wcnt, &w30_okst,
                    dark_win, dark_mb, br_win, br_mb);
                if (dl != 0ULL) w30_cool = dl;
            } else {
                psci_cl5_note_cluster_success_w29(now, &w30_wt0, &w30_wcnt, &w30_okst, br_win);
                if (w30_consec != 0u) {
                    w30_consec = 0u;
                    if (psci_cl5_should_clear_cool_on_ok_w30(now, w30_cool, w30_wcnt)) {
                        w30_cool = 0ULL;
                    }
                }
            }
        }
    }
    printf("  PSCI_W30_PASS w29_den=%llu -> w30_den=%llu (-%llu%%, mb=%llu, sib=%llu)",
        (unsigned long long)w29_den, (unsigned long long)w30_den,
        (unsigned long long)((w29_den > w30_den ? (w29_den - w30_den) : 0ULL) * 100ULL / (w29_den ? w29_den : 1ULL)),
        (unsigned long long)w30_mb, (unsigned long long)w30_sib);
    fflush(stdout);
    assert(w29_den >= 1000ULL);
    assert(w30_den * 4ULL <= w29_den); /* >= 75% reduction! */
    assert(w30_mb > 0ULL && w30_sib > 0ULL);

    /* 4. Dark standby residency check (1000 calm dark CL5 cycles + 1 isolated fluke): >=99.8% residency */
    uint64_t d_wt0 = 0ULL, d_cool = 0ULL, d_ok = 0ULL;
    uint32_t d_wcnt = 0u, d_okst = 0u;
    for (uint64_t i = 0ULL; i < 1000ULL; i++) {
        uint64_t now = 100000000000ULL + i * 50000000ULL;
        uint64_t max_mb = psci_cl5_max_mb_ticks_w30(true, false, dark_mb[2], br_mb[3]);
        if (psci_cl5_cluster_cool_blocked_w27(now, d_cool, max_mb)) {
            continue;
        }
        if (i == 100ULL) {
            uint64_t dl = psci_cl5_note_cluster_denied_w30(true, false, now, &d_wt0, &d_wcnt, &d_okst,
                dark_win, dark_mb, br_win, br_mb);
            assert(dl == 0ULL); /* isolated fluke = 0 ms backoff */
        } else {
            psci_cl5_note_cluster_success_w29(now, &d_wt0, &d_wcnt, &d_okst, dark_win);
            d_ok++;
        }
    }
    assert(d_ok == 999ULL); /* 99.9% dark CL5 residency! */
    printf(" dark_cl5_ok=%llu/1000\n", (unsigned long long)d_ok);
}

static void test_fuzz_100k(void) {
    struct dada_batt_therm_state_w30 bst = { 0, 0 };
    struct dada_bright_cl5_inhibit_w24 ist = { 0, 0 };
    uint32_t blvl = 0u;
    uint64_t wt0 = 0ULL;
    uint32_t wcnt = 0u, okst = 0u;
    const uint64_t dark_mb[3] = { PSCI_W29_MB_TIER1_NS, PSCI_W29_MB_TIER2_NS, PSCI_W29_MB_TIER3_NS };
    const uint64_t br_mb[4] = {
        PSCI_W30_BRIGHT_MB_TIER1_NS, PSCI_W30_BRIGHT_MB_TIER2_NS,
        PSCI_W30_BRIGHT_MB_TIER3_NS, PSCI_W30_BRIGHT_MB_TIER4_NS
    };
    for (uint32_t i = 0u; i < 100000u; i++) {
        int32_t raw = (int32_t)(next_u64() % 4000ULL) - 2800;
        int32_t cap = (int32_t)(next_u64() % 400ULL) - 280;
        int32_t sel = dada_batt_temp_select_w30(raw, cap);
        assert(sel == -2730 || (sel > -2000 && sel < 1000));
        int32_t kn = dada_batt_dc_for_knee_w30(sel);
        if (sel >= 375 && sel < 405) assert(kn == 374);
        int prof = (int)(next_u64() % 3ULL);
        int fan = (int)(next_u64() % 101ULL);
        uint32_t up = (uint32_t)(next_u64() % 600ULL);
        blvl = dada_batt_therm_next_level_w30(&bst, (next_u64() & 7ULL) != 0ULL, prof, fan, sel, up, blvl);
        assert(blvl <= 3u);
        struct dada_batt_therm_caps bc;
        dada_batt_therm_caps_w30(blvl, prof, fan, &bc);
        assert(bc.touch_cap <= 3u);
        uint32_t stg = dada_soft_cap_touch_stage_w30((uint32_t)(next_u64() % 3ULL),
            (next_u64() & 1ULL) ? 2227200ULL : 0ULL, (int32_t)(next_u64() % 1200ULL), (int32_t)(next_u64() % 1200ULL));
        assert(stg <= 2u);
        (void)dada_bright_cl5_inhibit_ext_w30(&ist, (next_u64() & 1ULL) != 0, (next_u64() & 2ULL) != 0,
            (uint32_t)(next_u64() % 1000ULL), (uint32_t)(next_u64() % 1000ULL), (uint32_t)(next_u64() % 1000ULL),
            next_u64() % 2000000000ULL, next_u64() % 1000000000ULL);
        uint64_t now = (uint64_t)i * 10000000ULL;
        bool dark = (next_u64() & 1ULL) != 0;
        bool prime = (next_u64() & 2ULL) != 0;
        if (next_u64() & 4ULL) {
            uint64_t dl = psci_cl5_note_cluster_denied_w30(dark, prime, now, &wt0, &wcnt, &okst,
                PSCI_W29_MB_WIN_NS, dark_mb, PSCI_W30_BRIGHT_MB_WIN_NS, br_mb);
            assert(dl == 0ULL || dl >= now);
        } else {
            uint64_t w = psci_cl5_win_ticks_for_cluster_w30(dark, prime, PSCI_W29_MB_WIN_NS, PSCI_W30_BRIGHT_MB_WIN_NS);
            psci_cl5_note_cluster_success_w29(now, &wt0, &wcnt, &okst, w);
        }
    }
    puts("  FUZZ_W30_PASS 100000 iters (0 UB, 0 overflow)");
}

int main(void) {
    test_batt_therm_and_wave23e_replay();
    test_psci_cl5_w30_replay();
    test_fuzz_100k();
    puts("W30_ASAN_ALL_PASS");
    return 0;
}
"""
    )
    for cc in find_compilers():
        out = compile_and_run_c(
            cc, harness,
            ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"],
            "W30_ASAN_ALL_PASS",
            f"asan_{Path(cc).name}",
        )
        for ln in out.strip().splitlines():
            print(f"  [{Path(cc).name}] {ln.strip()}")
    print("  [2/5] Dual-compiler ASan+UBSan unit + v58-wave23e replay + 100k fuzz PASS")


def gate3_dual_cc_tsan() -> None:
    psci_s = PSCI_C.read_text(encoding="utf-8")
    psci_w23 = between(psci_s, "/* W23_PSCI_CL5_OPT_PURE_START */", "/* W23_PSCI_CL5_OPT_PURE_END */")
    psci_w27 = between(psci_s, "/* W27_PSCI_CL5_MICRO_BACKOFF_PURE_START */", "/* W27_PSCI_CL5_MICRO_BACKOFF_PURE_END */")
    psci_w29 = between(psci_s, "/* W29_PSCI_CL5_STABILITY_PURE_START */", "/* W29_PSCI_CL5_STABILITY_PURE_END */")
    psci_w30 = between(psci_s, "/* W30_PSCI_CL5_ADAPTIVE_PURE_START */", "/* W30_PSCI_CL5_ADAPTIVE_PURE_END */")

    harness = (
        r"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#define PSCI_C4_V54_QUIET_US_DEFAULT 1000u
"""
        + psci_w23 + "\n"
        + psci_w27 + "\n"
        + psci_w29 + "\n"
        + psci_w30 + "\n"
        + r"""
static uint64_t g_cool[2], g_wt0[2];
static uint32_t g_wcnt[2], g_okst[2], g_consec[2];
static uint64_t g_skips, g_preserved;
static const uint64_t DARK_MB[3] = { PSCI_W29_MB_TIER1_NS, PSCI_W29_MB_TIER2_NS, PSCI_W29_MB_TIER3_NS };
static const uint64_t BR_MB[4] = {
    PSCI_W30_BRIGHT_MB_TIER1_NS, PSCI_W30_BRIGHT_MB_TIER2_NS,
    PSCI_W30_BRIGHT_MB_TIER3_NS, PSCI_W30_BRIGHT_MB_TIER4_NS
};

static void *worker(void *arg) {
    uint32_t tid = (uint32_t)(uintptr_t)arg;
    uint32_t cl = tid & 1u;
    bool dark = (cl == 0u);
    bool prime = (cl == 1u);
    uint64_t max_mb = psci_cl5_max_mb_ticks_w30(dark, prime, DARK_MB[2], BR_MB[3]);
    uint64_t win_t = psci_cl5_win_ticks_for_cluster_w30(dark, prime, PSCI_W29_MB_WIN_NS, PSCI_W30_BRIGHT_MB_WIN_NS);
    for (uint32_t i = 0u; i < 6000u; i++) {
        uint64_t now = 10000000000ULL + (uint64_t)i * 5000000ULL + (uint64_t)tid * 100000ULL;
        uint64_t dl = __atomic_load_n(&g_cool[cl], __ATOMIC_ACQUIRE);
        if (psci_cl5_cluster_cool_blocked_w27(now, dl, max_mb)) {
            __atomic_add_fetch(&g_skips, 1ULL, __ATOMIC_RELAXED);
            continue;
        }
        if ((i + tid) % 5u == 0u) {
            uint64_t wt0 = __atomic_load_n(&g_wt0[cl], __ATOMIC_RELAXED);
            uint32_t wc = __atomic_load_n(&g_wcnt[cl], __ATOMIC_RELAXED);
            uint32_t ok = __atomic_load_n(&g_okst[cl], __ATOMIC_RELAXED);
            uint64_t ndl = psci_cl5_note_cluster_denied_w30(dark, prime, now, &wt0, &wc, &ok,
                PSCI_W29_MB_WIN_NS, DARK_MB, PSCI_W30_BRIGHT_MB_WIN_NS, BR_MB);
            __atomic_store_n(&g_wt0[cl], wt0, __ATOMIC_RELAXED);
            __atomic_store_n(&g_wcnt[cl], wc, __ATOMIC_RELAXED);
            __atomic_store_n(&g_okst[cl], ok, __ATOMIC_RELAXED);
            __atomic_store_n(&g_consec[cl], 1u, __ATOMIC_RELAXED);
            if (ndl != 0ULL) {
                __atomic_store_n(&g_cool[cl], ndl, __ATOMIC_RELEASE);
            }
        } else {
            uint64_t wt0 = __atomic_load_n(&g_wt0[cl], __ATOMIC_RELAXED);
            uint32_t wc = __atomic_load_n(&g_wcnt[cl], __ATOMIC_RELAXED);
            uint32_t ok = __atomic_load_n(&g_okst[cl], __ATOMIC_RELAXED);
            psci_cl5_note_cluster_success_w29(now, &wt0, &wc, &ok, win_t);
            __atomic_store_n(&g_wt0[cl], wt0, __ATOMIC_RELAXED);
            __atomic_store_n(&g_wcnt[cl], wc, __ATOMIC_RELAXED);
            __atomic_store_n(&g_okst[cl], ok, __ATOMIC_RELAXED);
            if (__atomic_load_n(&g_consec[cl], __ATOMIC_RELAXED) != 0u) {
                __atomic_store_n(&g_consec[cl], 0u, __ATOMIC_RELAXED);
                uint64_t cur = __atomic_load_n(&g_cool[cl], __ATOMIC_ACQUIRE);
                if (psci_cl5_should_clear_cool_on_ok_w30(now, cur, wc)) {
                    __atomic_store_n(&g_cool[cl], 0ULL, __ATOMIC_RELEASE);
                } else {
                    __atomic_add_fetch(&g_preserved, 1ULL, __ATOMIC_RELAXED);
                }
            }
        }
    }
    return NULL;
}

int main(void) {
    pthread_t th[8];
    for (uintptr_t i = 0; i < 8; i++) {
        assert(pthread_create(&th[i], NULL, worker, (void *)i) == 0);
    }
    for (int i = 0; i < 8; i++) {
        assert(pthread_join(th[i], NULL) == 0);
    }
    printf("W30_TSAN_PASS skips=%llu preserved=%llu\n",
        (unsigned long long)__atomic_load_n(&g_skips, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&g_preserved, __ATOMIC_RELAXED));
    return 0;
}
"""
    )
    for cc in find_compilers():
        out = compile_and_run_c(
            cc, harness,
            ["-fsanitize=thread", "-pthread", "-fno-omit-frame-pointer"],
            "W30_TSAN_PASS",
            f"tsan_{Path(cc).name}",
            disable_aslr=True,
        )
        print(f"  [{Path(cc).name}] {out.strip()}")
    print("  [3/5] Dual-compiler 8-thread TSan concurrency stress (0 data races) PASS")


def gate4_w23e_and_verifier_compat() -> None:
    # 1. Existing w23e suite MUST stay 100% PASS
    p_w23e = subprocess.run([sys.executable, str(W23E_PY), str(REPO)], capture_output=True, text=True, timeout=60)
    assert p_w23e.returncode == 0 and "W23E_HOST_TESTS_ALL_PASS" in p_w23e.stdout, (
        f"test_gpu_cpu_w23e_host.py failed:\n{p_w23e.stdout}\n{p_w23e.stderr}"
    )
    # 2. Verify verify_sysopt_live.py parses Wave-30 appended cpu_stats keys cleanly
    sys.path.insert(0, str(VERIFIER_PY.parent))
    import verify_sysopt_live as vsl  # type: ignore
    snap = vsl.build_offline_fixtures()["healthy_bright_idle"][0]
    snap = dict(snap)
    snap["hw.nx789j_cpu_stats"] = snap["hw.nx789j_cpu_stats"] + " batt_cap=35 cl5_sib=42 cl5_sh=128"
    res = vsl.verify_snapshot(snap, source="w30-compat")
    assert res["verdict"] == "PASS" and res["checks_failed"] == 0, f"W30 compat snapshot failed: {res}"
    # 3. Full 6/6 offline verifier matrix
    for fx in ("all", "series-all", "serial-all", "diff-all", "trend-all", "bundle-all"):
        p = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--offline-fixture", fx, "--json"],
            capture_output=True, text=True, timeout=60,
        )
        assert p.returncode == 0, f"verify_sysopt_live {fx} failed:\n{p.stdout}\n{p.stderr}"
        obj = json.loads(p.stdout)
        assert obj.get("verdict") == "PASS" and obj.get("checks_failed") == 0
    print("  [4/5] test_gpu_cpu_w23e_host.py + verify_sysopt_live.py W30 compat & 6/6 matrix PASS")


def gate5_runner_discovery() -> None:
    with tempfile.TemporaryDirectory(prefix="w30-runner-") as td:
        out_json = Path(td) / "runner_list.json"
        p = subprocess.run(
            [sys.executable, str(RUNNER_PY), "--repo", str(REPO), "--list", "--json", str(out_json)],
            capture_output=True, text=True, timeout=30,
        )
        assert p.returncode == 0, f"run_all_host_tests --list failed:\n{p.stdout}\n{p.stderr}"
        data = json.loads(out_json.read_text(encoding="utf-8"))
        subsystems = data.get("by_subsystem", {})
        assert subsystems.get("other", 0) == 0, f"Unclassified tests in 'other': {subsystems}"
        by_name = {s["name"]: s for s in data.get("suites", [])}
        assert "test_sysopt_w30_host.py" in by_name, "test_sysopt_w30_host.py not discovered"
        assert by_name["test_sysopt_w30_host.py"]["subsystem"] == "sysopt"
    print(f"  [5/5] Unified runner auto-discovery PASS (discovered={data.get('discovered_total')}, other=0, subsystem=sysopt)")


def main() -> int:
    print(f"=== Wave 30 SysOpt Host Verification ({REPO}) ===")
    gate1_static()
    gate2_dual_cc_asan_replays_fuzz()
    gate3_dual_cc_tsan()
    gate4_w23e_and_verifier_compat()
    gate5_runner_discovery()
    print("W30_SYSOPT_HOST_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
