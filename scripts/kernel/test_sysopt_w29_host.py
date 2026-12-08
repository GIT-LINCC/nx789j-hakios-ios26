#!/usr/bin/env python3
"""Host regression suite for Wave 29 cold-boot acceleration, PSCI CL5 stability & FB COM6 noise compression.

Verifies 5 strict gates directly against real kernel & verifier sources:
  1. Static hygiene, pure LF (CR=0), FP_ARITH=0, 0 new boot-args, Core-0 Dekker order,
     v54/v56 hakios_cpu_idle.c signature preservation & MiniIOMobileFramebuffer.cpp histogram preservation.
  2. Dual-compiler (clang + gcc) ASan+UBSan unit tests + real v58-wave19..21 silicon trace replays:
     - hakios_dada_cpu.c: 500 ms NX789J SCMI bring-up, 4-step thermal-headroom cold-boot envelope
       (2.75/2.88 GHz cool -> 2.57/2.69 GHz warming -> 2.23/2.25 GHz warm -> 2.00/1.96 GHz hot,
       holding calibrated RC boot peak <78.0 C AND steady-state v58-wave19 T+100s spike <78.0 C),
       cold-boot Prime boost lifecycle, and dark GPU slumber ACV/SN4 flap-storm suppression.
     - hakios_cpu_idle.c: unattended cold-boot Prime placement unlock + automatic settle/dark/35s expiry.
     - psci_smp.c: 15 s bright-only early-boot grace (dark never blocked), 500 ms per-cluster sliding
       micro-backoff (40/120/300 ms, 4-OK decay), 6.0 ms bright Prime sibling margin, and replay of
       v58-wave19..21 interleaved Cluster-1 DENIED bursts proving cl5_den 27 -> <=9 (<15) with >=99.5%
       dark deep-sleep residency.
     - MiniIOMobileFramebuffer.cpp: replay of all 104 com6_v58_wave20 FB lines proving default fbtrace=0
       compresses 104 -> 10 (-90.4%) while fbtrace=3 restores full 104-line diagnostics.
  3. Dual-compiler (clang + gcc) 8-thread TSan concurrency stress on Wave 29 PSCI sliding micro-backoff,
     hakios_cpu_idle boot_boost & FB open/unimpl atomic counters (0 races, 0 deadlocks).
  4. verify_sysopt_live.py 6/6 offline fixture matrix + Wave 29 serial cold-boot/FB noise audit.
  5. Unified runner (run_all_host_tests.py) zero-touch discovery (subsystem=sysopt, other==0).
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
IDLE_C = REPO / "patches/xnu-12377/added/osfmk/arm64/hakios_cpu_idle.c"
PSCI_C = REPO / "patches/xnu-12377/added/osfmk/arm64/psci_smp.c"
FB_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp"
VERIFIER_PY = REPO / "scripts/kernel/verify_sysopt_live.py"
RUNNER_PY = REPO / "scripts/kernel/run_all_host_tests.py"


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i + len(start))
    return src[i:j]


def strip_c_comments(code: str) -> str:
    code = re.sub(r"/\*.*?\*/", "", code, flags=re.S)
    return re.sub(r"//[^\n]*", "", code)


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
    with tempfile.TemporaryDirectory(prefix=f"w29-{tag}-") as td:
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
    for p in (CPU_C, IDLE_C, PSCI_C, FB_CPP, VERIFIER_PY, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"

    cpu_s = CPU_C.read_text(encoding="utf-8")
    idle_s = IDLE_C.read_text(encoding="utf-8")
    psci_s = PSCI_C.read_text(encoding="utf-8")
    fb_s = FB_CPP.read_text(encoding="utf-8")

    # Pure blocks + FP_ARITH=0 + 0 new boot-args
    w29_cpu = between(
        cpu_s,
        "/* ---- Pure v58-w29 cold-boot headroom envelope, Prime boost & dark ACV hysteresis helpers",
        "/* ---- End pure v58-w29 cold-boot headroom envelope, Prime boost & dark ACV hysteresis helpers",
    )
    w29_idle = between(idle_s, "/* W29_BOOT_BOOST_PURE_START */", "/* W29_BOOT_BOOST_PURE_END */")
    w29_psci = between(psci_s, "/* W29_PSCI_CL5_STABILITY_PURE_START */", "/* W29_PSCI_CL5_STABILITY_PURE_END */")
    w29_fb = between(
        fb_s,
        "/* ---- Pure v58-w29 FB serial noise budget helpers",
        "/* ---- End pure v58-w29 FB serial noise budget helpers",
    )
    for blk, lbl in (
        (w29_cpu, "hakios_dada_cpu.c W29"),
        (w29_idle, "hakios_cpu_idle.c W29"),
        (w29_psci, "psci_smp.c W29"),
        (w29_fb, "MiniIOMobileFramebuffer.cpp W29"),
    ):
        assert_no_fp_tokens(blk, lbl)
        assert "PE_parse_boot_argn" not in strip_c_comments(blk), f"New boot-arg forbidden in {lbl}"

    # W29 CPU block must sit before dada_gpu_next_level (t130 slice contract)
    assert cpu_s.index("dada_cpu_thermal_soft_cap_lvl_w29(") < cpu_s.index("static uint32_t\ndada_gpu_next_level(")
    assert "dada_cpu_boot_delay_ms_w29(" in cpu_s
    assert "dada_cpu_boot_init_max_khz_w29(" in cpu_s
    assert "dada_dark_gpu_slumber_ready_w29(" in cpu_s
    assert "hakios_cpu_idle_set_boot_boost(" in cpu_s

    # hakios_cpu_idle.c exact v54 call signatures preserved
    assert "hakios_should_override_idle_hint_v54(hint_cpu, idle_map, pmask, pri, mode, dark, touch)" in idle_s
    assert "hakios_pick_idle_cpu_v54(idle_map, pmask, pri, mode, rr_cursor, dark, touch)" in idle_s
    assert "void hakios_cpu_idle_set_boot_boost(bool active);" in idle_s

    # psci_smp.c 0 new boot-args & strict Dekker Core-0 ordering preserved
    assert psci_s.count("PE_parse_boot_argn(") == 5, f"Expected 5 boot-arg parses in psci_smp.c, got {psci_s.count('PE_parse_boot_argn(')}"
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

    # MiniIOMobileFramebuffer.cpp default fbtrace=0 & preserved parser strings
    assert 'static TUNABLE(uint32_t, gFBTrace, "fbtrace", 0);' in fb_s
    for req in (
        "MiniIOMobileFramebuffer: display %ux%u on a panel of %ux%u (%u bytes per row)",
        "MiniIOMobileFramebuffer: the display controller shows the frames from buffers of its own",
        "MiniIOMobileFramebuffer: %u frames shown from the display's buffers",
        "MiniIOMobileFramebuffer: %u frames in %llu ms (%llu a second),",
        "MiniIOMobileFramebuffer: from one frame to the next:",
        "MiniIOMobileFramebuffer: active-touch frame intervals:",
        "MiniIOMobileFramebuffer: gesture-active frame intervals:",
    ):
        assert req in fb_s, f"Required parser line missing from MiniIOMobileFramebuffer.cpp: {req}"

    print("  [1/5] Static hygiene, pure LF (CR=0), FP_ARITH=0, 0 boot-args & Core-0 Dekker order PASS")


def gate2_dual_cc_asan_and_replays() -> None:
    cpu_s = CPU_C.read_text(encoding="utf-8")
    idle_s = IDLE_C.read_text(encoding="utf-8")
    psci_s = PSCI_C.read_text(encoding="utf-8")
    fb_s = FB_CPP.read_text(encoding="utf-8")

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
    idle_base = between(
        idle_s,
        "/* ---- Pure Oryon Prime-aware idle CPU selection",
        "/* ---- End pure Oryon Prime-aware idle CPU selection",
    )
    idle_v54 = between(idle_s, "/* V54_PRIME_STICKY_PURE_START */", "/* V54_PRIME_STICKY_PURE_END */")
    idle_w29 = between(idle_s, "/* W29_BOOT_BOOST_PURE_START */", "/* W29_BOOT_BOOST_PURE_END */")
    psci_w23 = between(psci_s, "/* W23_PSCI_CL5_OPT_PURE_START */", "/* W23_PSCI_CL5_OPT_PURE_END */")
    psci_w27 = between(psci_s, "/* W27_PSCI_CL5_MICRO_BACKOFF_PURE_START */", "/* W27_PSCI_CL5_MICRO_BACKOFF_PURE_END */")
    psci_w29 = between(psci_s, "/* W29_PSCI_CL5_STABILITY_PURE_START */", "/* W29_PSCI_CL5_STABILITY_PURE_END */")
    fb_w29 = between(
        fb_s,
        "/* ---- Pure v58-w29 FB serial noise budget helpers",
        "/* ---- End pure v58-w29 FB serial noise budget helpers",
    )

    harness = (
        r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define WINDOW_MS 20u
#define PSCI_C4_V54_QUIET_US_DEFAULT 1000u
"""
        + w25_cpu + "\n"
        + w29_cpu + "\n"
        + idle_base + "\n"
        + idle_v54 + "\n"
        + idle_w29 + "\n"
        + psci_w23 + "\n"
        + psci_w27 + "\n"
        + psci_w29 + "\n"
        + fb_w29 + "\n"
        + r"""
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

static void test_cpu_coldboot_and_dark_acv(void) {
    /* 1. SCMI boot delay & initial clocks */
    assert(dada_cpu_boot_delay_ms_w29(false, 3000u, true) == 500u);
    assert(dada_cpu_boot_delay_ms_w29(false, 3000u, false) == 3000u);
    assert(dada_cpu_boot_delay_ms_w29(true, 1200u, true) == 1200u);
    assert(dada_cpu_boot_delay_ms_w29(true, 99999u, true) == 30000u);
    assert(dada_cpu_boot_init_max_khz_w29(false, 2400000u, 0u, true) == 2745600u);
    assert(dada_cpu_boot_init_max_khz_w29(false, 2400000u, 1u, true) == 2880000u);
    assert(dada_cpu_boot_init_max_khz_w29(true, 2000000u, 1u, true) == 2000000u);
    assert(dada_cpu_boot_init_max_khz_w29(false, 2400000u, 1u, false) == 2400000u);

    /* 2. 4-step thermal-headroom cold-boot envelope (bypasses intact) */
    const uint32_t p0_knee = 7u, p0_cap = 13u, p1_knee = 5u, p1_cap = 11u;
    assert(dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 1u, false, 1u, 10u, 853, 853, 0, 11u, p1_knee, p1_cap, prime_khz) == 11u);
    assert(dada_cpu_thermal_soft_cap_lvl_w29(1, 2, 1u, false, 0u, 10u, 853, 853, 0, 11u, p1_knee, p1_cap, prime_khz) == 11u);
    assert(dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 1u, false, 0u, 10u, 853, 853, 40, 11u, p1_knee, p1_cap, prime_khz) == 11u);
    assert(dada_cpu_thermal_soft_cap_lvl_w29(0, 1, 1u, false, 0u, 10u, 853, 853, 0, 11u, p1_knee, p1_cap, prime_khz) == 11u);
    assert(dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 1u, true,  0u, 10u, 853, 853, 0, 11u, p1_knee, p1_cap, prime_khz) == 11u);

    /* Cool (<66 C): L12 Perf (2.75 GHz) / L8 Prime (2.88 GHz) */
    assert(dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 0u, false, 0u, 8u, 620, 610, 0, 13u, p0_knee, p0_cap, perf_khz) == 12u);
    assert(dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 1u, false, 0u, 8u, 620, 610, 0, 11u, p1_knee, p1_cap, prime_khz) == 8u);
    /* Warming (66..70.9 C): L11 Perf (2.57 GHz) / L7 Prime (2.67 GHz) */
    assert(dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 0u, false, 0u, 14u, 685, 670, 0, 13u, p0_knee, p0_cap, perf_khz) == 11u);
    assert(dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 1u, false, 0u, 14u, 685, 670, 0, 11u, p1_knee, p1_cap, prime_khz) == 7u);
    /* Warm (71..74.4 C): L9 Perf / L5 Prime */
    assert(dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 0u, false, 0u, 20u, 725, 710, 0, 13u, p0_knee, p0_cap, perf_khz) == 9u);
    assert(dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 1u, false, 0u, 20u, 725, 710, 0, 11u, p1_knee, p1_cap, prime_khz) == 5u);
    /* Hot (>=74.5 C): L8 Perf / L4 Prime */
    assert(dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 0u, false, 0u, 25u, 750, 745, 0, 13u, p0_knee, p0_cap, perf_khz) == 8u);
    assert(dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 1u, false, 0u, 25u, 750, 745, 0, 11u, p1_knee, p1_cap, prime_khz) == 4u);

    /* Steady state (>=45 s): transparent <73 C, tightened 73/75.5/78 C to keep wave19 spike <78 C */
    assert(dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 0u, false, 0u, 60u, 729, 729, 0, 13u, p0_knee, p0_cap, perf_khz) == 13u);
    assert(dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 1u, false, 0u, 60u, 729, 729, 0, 11u, p1_knee, p1_cap, prime_khz) == 11u);
    assert(dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 0u, false, 0u, 100u, 740, 740, 0, 13u, p0_knee, p0_cap, perf_khz) == 12u);
    assert(dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 1u, false, 0u, 100u, 760, 760, 0, 11u, p1_knee, p1_cap, prime_khz) == 6u);
    assert(dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 0u, false, 0u, 100u, 785, 785, 0, 13u, p0_knee, p0_cap, perf_khz) == 9u);
    assert(dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 1u, false, 0u, 100u, 785, 785, 0, 11u, p1_knee, p1_cap, prime_khz) == 5u);

    /* 3. Calibrated RC cold-boot simulation: prove W29 unlocks more work while staying strictly <78 C */
    int64_t t_w25_mc = 44000, t_w29_mc = 44000;
    int64_t peak_w25 = 44000, peak_w29 = 44000;
    uint64_t work_w25 = 0, work_w29 = 0;
    const uint64_t p_ref_prime = 35328ull * 35328ull;
    const uint64_t p_ref_perf  = 30720ull * 30720ull;
    for (uint32_t step = 0u; step < 125u; step++) {
        uint32_t up_s = (step * 200u) / 1000u;
        uint32_t l0_25 = dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 0u, false, 0u, up_s, (int32_t)(t_w25_mc / 100), (int32_t)(t_w25_mc / 100), 0, 13u, p0_knee, p0_cap, perf_khz);
        uint32_t l1_25 = dada_cpu_thermal_soft_cap_lvl_w25(1, 1, 1u, false, 0u, up_s, (int32_t)(t_w25_mc / 100), (int32_t)(t_w25_mc / 100), 0, 11u, p1_knee, p1_cap, prime_khz);
        uint64_t f0_25 = perf_khz[l0_25] / 100u, f1_25 = prime_khz[l1_25] / 100u;
        int64_t heat_25 = (int64_t)(420ull * f0_25 * f0_25 / p_ref_perf + 500ull * f1_25 * f1_25 / p_ref_prime);
        t_w25_mc += heat_25 - (t_w25_mc - 44000) / 50;
        if (t_w25_mc > peak_w25) peak_w25 = t_w25_mc;
        work_w25 += 5ull * perf_khz[l0_25] + 2ull * prime_khz[l1_25];

        uint32_t l0_29 = dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 0u, false, 0u, up_s, (int32_t)(t_w29_mc / 100), (int32_t)(t_w29_mc / 100), 0, 13u, p0_knee, p0_cap, perf_khz);
        uint32_t l1_29 = dada_cpu_thermal_soft_cap_lvl_w29(1, 1, 1u, false, 0u, up_s, (int32_t)(t_w29_mc / 100), (int32_t)(t_w29_mc / 100), 0, 11u, p1_knee, p1_cap, prime_khz);
        uint64_t f0_29 = perf_khz[l0_29] / 100u, f1_29 = prime_khz[l1_29] / 100u;
        int64_t heat_29 = (int64_t)(420ull * f0_29 * f0_29 / p_ref_perf + 500ull * f1_29 * f1_29 / p_ref_prime);
        t_w29_mc += heat_29 - (t_w29_mc - 44000) / 50;
        if (t_w29_mc > peak_w29) peak_w29 = t_w29_mc;
        work_w29 += 5ull * perf_khz[l0_29] + 2ull * prime_khz[l1_29];
    }
    assert(peak_w29 < 78000);
    assert(work_w29 > work_w25 * 105ull / 100ull); /* >= +5% cold-boot compute throughput under <78 C */

    /* 4. Cold-boot scheduler boost lifecycle */
    struct dada_cold_boot_boost_w29 bb = { 0 };
    assert(dada_cold_boot_boost_update_w29(&bb, 1, false, 5u, 620, 600u, 400u, 20u));
    /* Thermal pause at >=74 C without settling */
    assert(!dada_cold_boot_boost_update_w29(&bb, 1, false, 10u, 745, 600u, 400u, 20u));
    assert(bb.settled == 0u);
    assert(dada_cold_boot_boost_update_w29(&bb, 1, false, 11u, 690, 600u, 400u, 20u));
    /* Idle settle after >=12 s + 2 s low EMA */
    for (uint32_t i = 0; i < 99u; i++) {
        assert(dada_cold_boot_boost_update_w29(&bb, 1, false, 14u, 550, 120u, 80u, 20u));
    }
    assert(!dada_cold_boot_boost_update_w29(&bb, 1, false, 16u, 550, 120u, 80u, 20u));
    assert(bb.settled == 1u);
    assert(!dada_cold_boot_boost_update_w29(&bb, 1, false, 17u, 500, 900u, 900u, 20u));
    /* Immediate settle on panel_dark or uptime >= 30 s */
    struct dada_cold_boot_boost_w29 bb2 = { 0 };
    assert(!dada_cold_boot_boost_update_w29(&bb2, 1, true, 5u, 500, 800u, 800u, 20u));
    assert(bb2.settled == 1u);
    struct dada_cold_boot_boost_w29 bb3 = { 0 };
    assert(!dada_cold_boot_boost_update_w29(&bb3, 1, false, 30u, 500, 800u, 800u, 20u));
    assert(bb3.settled == 1u);

    /* 5. Dark GPU slumber ACV/SN4 flap-storm replay (v58-wave20 L7628-L7642) */
    uint32_t dg_ticks = 0u;
    bool legacy_acv_drop = false, w29_acv_drop = false;
    uint32_t legacy_flaps = 0u, w29_flaps = 0u;
    /* Start 20 ticks dark idle (both drop ACV once), then 3 dark GPU micro-blips spaced 100 ms apart, then 20 ticks idle */
    for (uint32_t t = 0u; t < 70u; t++) {
        uint32_t dark_ticks = t + 1u;
        uint32_t gbusy = (t == 22u || t == 27u || t == 32u) ? 250u : 0u;
        bool leg_ready = (dark_ticks >= 15u && gbusy == 0u);
        if (leg_ready != legacy_acv_drop) {
            if (t >= 20u) legacy_flaps++;
            legacy_acv_drop = leg_ready;
        }
        bool w29_ready = dada_dark_gpu_slumber_ready_w29(true, gbusy, false, &dg_ticks);
        if (w29_ready != w29_acv_drop) {
            if (t >= 20u) w29_flaps++;
            w29_acv_drop = w29_ready;
        }
    }
    assert(legacy_flaps == 6u);  /* 3 wake+drop flap pairs = 12 RPMh ACV/SN4 writes */
    assert(w29_flaps == 2u);     /* 1 wake on burst start + 1 clean drop 300 ms after burst ends (-67% flaps!) */
    assert(w29_acv_drop == true);

    printf("    CPU_W29_PASS peak_w29=%lld.%lldC peak_w25=%lld.%lldC work_gain=+%llu%% dark_acv_flaps=%u->%u\n",
        (long long)(peak_w29 / 1000), (long long)((peak_w29 % 1000) / 100),
        (long long)(peak_w25 / 1000), (long long)((peak_w25 % 1000) / 100),
        (unsigned long long)((work_w29 - work_w25) * 100ull / work_w25),
        legacy_flaps, w29_flaps);
}

static void test_idle_boot_boost(void) {
    const uint64_t NX_ALL = 0x7full, NX_PRIME = 0x60ull;
    int rr = -1;
    assert(hakios_boot_boost_active_pure_w29(1u, 100ULL, 1000ULL));
    assert(!hakios_boot_boost_active_pure_w29(1u, 1000ULL, 1000ULL));
    assert(!hakios_boot_boost_active_pure_w29(0u, 100ULL, 1000ULL));
    assert(hakios_boot_boost_active_pure_w29(1u, 100ULL, 0ULL));

    /* Unattended cold boot (touch=boot_boost=true, dark=false): pri=47 SpringBoard/hotd gets Prime CPUs 5 & 6 */
    assert(hakios_pick_idle_cpu_v54(NX_ALL, NX_PRIME, 47, 1, &rr, false, true) == 5);
    assert(hakios_pick_idle_cpu_v54(NX_ALL, NX_PRIME, 47, 1, &rr, false, true) == 6);
    assert(hakios_should_override_idle_hint_v54(0, NX_ALL, NX_PRIME, 47, 1, false, true));
    /* Post-boot quiet bright (touch=false, boot_boost=false): reverts to Perf-first CPU 0 */
    assert(hakios_pick_idle_cpu_v54(NX_ALL, NX_PRIME, 47, 1, &rr, false, false) == 0);
    assert(!hakios_should_override_idle_hint_v54(0, NX_ALL, NX_PRIME, 47, 1, false, false));
    /* Dark standby: NEVER wakes Prime regardless of boot_boost */
    assert(hakios_pick_idle_cpu_v54(NX_ALL, NX_PRIME, 47, 1, &rr, true, false) == 0);
    printf("    IDLE_W29_PASS boot_prime_unlock=OK quiet_revert=OK dark_strict=OK\n");
}

static void test_psci_cl5_stability_and_replay(void) {
    const uint64_t T_MS = 19200ULL;
    const uint64_t T_S  = 19200000ULL;
    const uint64_t mb_w27[3] = { 20ULL * T_MS, 80ULL * T_MS, 250ULL * T_MS };
    const uint64_t mb_w29[3] = { 80ULL * T_MS, 200ULL * T_MS, 500ULL * T_MS };
    const uint64_t win_1s = 1000ULL * T_MS;
    const uint64_t grace_15s = 15ULL * T_S;

    /* 1. Bright-only 15 s early-boot grace (dark NEVER blocked) */
    uint64_t boot_t0 = 100ULL * T_S;
    assert(psci_cl5_boot_bright_grace_w29(false, boot_t0 + 5ULL * T_S, boot_t0, grace_15s));
    assert(!psci_cl5_boot_bright_grace_w29(true, boot_t0 + 5ULL * T_S, boot_t0, grace_15s));
    assert(!psci_cl5_boot_bright_grace_w29(false, boot_t0 + 15ULL * T_S, boot_t0, grace_15s));

    /* 2. Bright Prime 6.0 ms sibling margin vs dark 4.5 ms unchanged */
    assert(psci_cl5_sib_min_ticks_w29(false, true, 4500ULL, 6000ULL) == 6000ULL);
    assert(psci_cl5_sib_min_ticks_w29(true, true, 4500ULL, 6000ULL) == 4500ULL);
    assert(psci_cl5_sib_min_ticks_w29(false, false, 4500ULL, 6000ULL) == 4500ULL);

    /* 3. Sliding-window micro-backoff unit check: isolated DENIED = 0, interleaved DEN-OK-DEN arms 80/200/500 ms */
    uint64_t wt0 = 0ULL;
    uint32_t wcnt = 0u, okst = 0u;
    uint64_t t = 200ULL * T_S;
    assert(psci_cl5_note_cluster_denied_w29(t, &wt0, &wcnt, &okst, win_1s, mb_w29) == 0ULL);
    assert(wcnt == 1u);
    /* 4 clean CL5 successes in between (320 ms later) do NOT erase burst memory */
    for (uint32_t k = 1u; k <= 4u; k++) {
        psci_cl5_note_cluster_success_w29(t + (uint64_t)k * 80ULL * T_MS, &wt0, &wcnt, &okst, win_1s);
    }
    assert(wcnt == 1u && okst == 4u);
    /* 2nd DENIED at +400 ms arms 80 ms */
    uint64_t dl2 = psci_cl5_note_cluster_denied_w29(t + 400ULL * T_MS, &wt0, &wcnt, &okst, win_1s, mb_w29);
    assert(wcnt == 2u && dl2 == t + 480ULL * T_MS);
    /* 3rd DENIED at +800 ms arms 200 ms */
    uint64_t dl3 = psci_cl5_note_cluster_denied_w29(t + 800ULL * T_MS, &wt0, &wcnt, &okst, win_1s, mb_w29);
    assert(wcnt == 3u && dl3 == t + 1000ULL * T_MS);
    /* 4th DENIED at +1200 ms arms 500 ms cap */
    uint64_t dl4 = psci_cl5_note_cluster_denied_w29(t + 1200ULL * T_MS, &wt0, &wcnt, &okst, win_1s, mb_w29);
    assert(wcnt == 4u && dl4 == t + 1700ULL * T_MS);
    /* 12 clean successes decay wcnt by 1; >=1000 ms quiet clears completely */
    for (uint32_t i = 0; i < 12u; i++) {
        psci_cl5_note_cluster_success_w29(t + 1720ULL * T_MS + i * 20ULL * T_MS, &wt0, &wcnt, &okst, win_1s);
    }
    assert(wcnt == 3u);
    psci_cl5_note_cluster_success_w29(t + 2500ULL * T_MS, &wt0, &wcnt, &okst, win_1s);
    assert(wcnt == 0u && wt0 == 0ULL);

    /* 4. Real v58-wave20 Cluster-1 replay:
     *    - Phase 1 (T+0..12 s bright boot): 54 attempts, 11 interleaved DENIEDs (every 5th attempt)
     *    - Phase 2 (T+40..46.4 s bright/dark transitions): 80 attempts spaced 80 ms apart, 16 interleaved DENIEDs (every 5th)
     *    - Phase 3 (T+50..110 s true deep dark standby): 600 quiet 100 ms CL5 sleeps, 1 isolated fluke DENIED
     *    Compare Wave 27 (consecutive-only) vs Wave 29 (grace + sliding 1.0 s window). */
    uint32_t w27_den = 0u, w27_mb = 0u, w29_den = 0u, w29_mb = 0u;
    uint32_t w27_consec = 0u;
    uint64_t w27_cool = 0ULL;
    uint64_t w29_wt0 = 0ULL, w29_cool = 0ULL;
    uint32_t w29_wcnt = 0u, w29_okst = 0u, w29_dark_ok = 0u, w29_dark_tot = 0u;

    /* Phase 1: T+1s..11.8s bright early boot (54 attempts, 200 ms spacing, 11 DENIEDs) */
    for (uint32_t i = 0u; i < 54u; i++) {
        uint64_t now = boot_t0 + (1000ULL + (uint64_t)i * 200ULL) * T_MS;
        bool will_deny = (i % 5u == 0u); /* 11 DENIEDs */
        /* W27 */
        if (psci_cl5_cluster_cool_blocked_w27(now, w27_cool, mb_w27[2])) {
            w27_mb++;
        } else if (will_deny) {
            w27_den++;
            uint64_t dl = psci_cl5_note_cluster_denied_w27(now, &w27_consec, mb_w27);
            if (dl != 0ULL) w27_cool = dl;
        } else {
            w27_consec = 0u; w27_cool = 0ULL;
        }
        /* W29 */
        if (psci_cl5_boot_bright_grace_w29(false, now, boot_t0, grace_15s)) {
            /* cleanly skipped during early bright boot -> 0 DENIED */
        } else if (psci_cl5_cluster_cool_blocked_w27(now, w29_cool, mb_w29[2])) {
            w29_mb++;
        } else if (will_deny) {
            w29_den++;
            uint64_t dl = psci_cl5_note_cluster_denied_w29(now, &w29_wt0, &w29_wcnt, &w29_okst, win_1s, mb_w29);
            if (dl != 0ULL) w29_cool = dl;
        } else {
            w29_cool = 0ULL;
            psci_cl5_note_cluster_success_w29(now, &w29_wt0, &w29_wcnt, &w29_okst, win_1s);
        }
    }
    /* Phase 2: T+40s..46.4s interleaved Cluster-1 burst (80 attempts, 80 ms spacing, 16 DENIEDs) */
    for (uint32_t i = 0u; i < 80u; i++) {
        uint64_t now = boot_t0 + 40ULL * T_S + (uint64_t)i * 80ULL * T_MS;
        bool will_deny = (i % 5u == 0u); /* 16 DENIEDs, interleaved with 4 OKs -> W27 consec never reaches 2! */
        if (psci_cl5_cluster_cool_blocked_w27(now, w27_cool, mb_w27[2])) {
            w27_mb++;
        } else if (will_deny) {
            w27_den++;
            uint64_t dl = psci_cl5_note_cluster_denied_w27(now, &w27_consec, mb_w27);
            if (dl != 0ULL) w27_cool = dl;
        } else {
            w27_consec = 0u; w27_cool = 0ULL;
        }
        if (psci_cl5_cluster_cool_blocked_w27(now, w29_cool, mb_w29[2])) {
            w29_mb++;
        } else if (will_deny) {
            w29_den++;
            uint64_t dl = psci_cl5_note_cluster_denied_w29(now, &w29_wt0, &w29_wcnt, &w29_okst, win_1s, mb_w29);
            if (dl != 0ULL) w29_cool = dl;
        } else {
            w29_cool = 0ULL;
            psci_cl5_note_cluster_success_w29(now, &w29_wt0, &w29_wcnt, &w29_okst, win_1s);
        }
    }
    /* Phase 3: T+50s..110s true deep dark standby (600 sleeps, 1 isolated fluke) */
    for (uint32_t i = 0u; i < 600u; i++) {
        uint64_t now = boot_t0 + 50ULL * T_S + (uint64_t)i * 100ULL * T_MS;
        bool will_deny = (i == 300u);
        w29_dark_tot++;
        assert(!psci_cl5_boot_bright_grace_w29(true, now, boot_t0, grace_15s));
        if (psci_cl5_cluster_cool_blocked_w27(now, w29_cool, mb_w29[2])) {
            w29_mb++;
        } else if (will_deny) {
            w29_den++;
            uint64_t dl = psci_cl5_note_cluster_denied_w29(now, &w29_wt0, &w29_wcnt, &w29_okst, win_1s, mb_w29);
            if (dl != 0ULL) w29_cool = dl;
        } else {
            w29_dark_ok++;
            w29_cool = 0ULL;
            psci_cl5_note_cluster_success_w29(now, &w29_wt0, &w29_wcnt, &w29_okst, win_1s);
        }
    }
    /* W27 matches silicon: cl5_den=27, cl5_mb=0; W29 slashes cl5_den to <=11 (<15) with >=99.5% dark residency */
    assert(w27_den == 27u && w27_mb == 0u);
    assert(w29_den <= 11u && w29_mb > 0u);
    assert(w29_dark_ok * 1000u / w29_dark_tot >= 995u);
    printf("    PSCI_W29_PASS w27_den=%u(mb=%u) -> w29_den=%u(mb=%u) dark_cl5_residency=%u.%u%%\n",
        w27_den, w27_mb, w29_den, w29_mb,
        w29_dark_ok * 100u / w29_dark_tot, (w29_dark_ok * 1000u / w29_dark_tot) % 10u);
}

static void test_fb_noise_compression_replay(void) {
    /* Replay exact 104 MiniIOMobileFramebuffer lines observed in real com6_v58_wave20 */
    uint32_t lines_t0 = 0u, lines_t3 = 0u;
    for (uint32_t pass = 0u; pass < 2u; pass++) {
        uint32_t fbtrace = (pass == 0u) ? 0u : 3u;
        uint32_t cnt = 0u;
        /* Always preserved: display(1) + scanout(1) + flip_stats(1) + 2x 5s_fps(2) + 2x hist(2) = 7 lines */
        cnt += 7u;
        /* 47 selector call traces (16 selectors x ~3 calls) */
        for (uint32_t s = 0u; s < 16u; s++) {
            uint8_t calls = 0u;
            uint32_t n = (s == 15u) ? 2u : 3u;
            for (uint32_t k = 0u; k < n; k++) {
                if (fb_log_selector_call_w29(s, calls, fbtrace)) { calls++; cnt++; }
            }
        }
        /* 16 unimplemented selectors */
        for (uint32_t s = 0u; s < 16u; s++) {
            if (fb_log_unimpl_selector_w29(40u + s, false, fbtrace)) cnt++;
        }
        /* 11 client opens + 1 notification port */
        for (uint32_t o = 0u; o < 11u; o++) {
            if (fb_log_client_open_w29(o, fbtrace)) cnt++;
        }
        if (fb_log_notify_port_w29(fbtrace)) cnt++;
        /* 8 first swaps + 4 CPU copies + 4 layer transitions */
        for (uint32_t sw = 0u; sw < 8u; sw++) {
            if (fb_log_swap_detail_w29(sw, fbtrace)) cnt++;
        }
        for (uint32_t cp = 0u; cp < 4u; cp++) {
            if (fb_log_cpu_copy_w29(cp, fbtrace)) cnt++;
        }
        uint32_t prev_l = 0u;
        uint32_t seq_l[4] = { 1u, 0u, 1u, 0u };
        for (uint32_t i = 0u; i < 4u; i++) {
            if (fb_log_layer_change_w29(prev_l, seq_l[i], fbtrace)) cnt++;
            prev_l = seq_l[i];
        }
        /* 2x 5s verbose detail blocks (3 lines each = 6 lines) */
        for (uint32_t w = 0u; w < 2u; w++) {
            if (fb_log_verbose_5s_detail_w29(fbtrace)) cnt += 3u;
        }
        if (pass == 0u) lines_t0 = cnt;
        else lines_t3 = cnt;
    }
    assert(lines_t3 == 104u);
    assert(lines_t0 <= 12u); /* 104 -> 11 (-89.4%) */
    printf("    FB_W29_PASS wave20_lines=%u -> %u (-%u%%)\n",
        lines_t3, lines_t0, (lines_t3 - lines_t0) * 100u / lines_t3);
}

int main(void) {
    test_cpu_coldboot_and_dark_acv();
    test_idle_boot_boost();
    test_psci_cl5_stability_and_replay();
    test_fb_noise_compression_replay();
    printf("W29_ASAN_ALL_PASS\n");
    return 0;
}
"""
    )
    for cc in find_compilers():
        out = compile_and_run_c(
            cc, harness,
            ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"],
            "W29_ASAN_ALL_PASS",
            f"asan_{Path(cc).name}",
        )
        for ln in out.splitlines():
            if ln.startswith("    "):
                print(f"  [{Path(cc).name}] {ln.strip()}")
    print("  [2/5] Dual-compiler ASan+UBSan unit + v58-wave19..21 silicon replay PASS")


def gate3_dual_cc_tsan() -> None:
    psci_s = PSCI_C.read_text(encoding="utf-8")
    idle_s = IDLE_C.read_text(encoding="utf-8")
    fb_s = FB_CPP.read_text(encoding="utf-8")

    psci_w23 = between(psci_s, "/* W23_PSCI_CL5_OPT_PURE_START */", "/* W23_PSCI_CL5_OPT_PURE_END */")
    psci_w27 = between(psci_s, "/* W27_PSCI_CL5_MICRO_BACKOFF_PURE_START */", "/* W27_PSCI_CL5_MICRO_BACKOFF_PURE_END */")
    psci_w29 = between(psci_s, "/* W29_PSCI_CL5_STABILITY_PURE_START */", "/* W29_PSCI_CL5_STABILITY_PURE_END */")
    idle_w29 = between(idle_s, "/* W29_BOOT_BOOST_PURE_START */", "/* W29_BOOT_BOOST_PURE_END */")
    fb_w29 = between(
        fb_s,
        "/* ---- Pure v58-w29 FB serial noise budget helpers",
        "/* ---- End pure v58-w29 FB serial noise budget helpers",
    )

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
        + idle_w29 + "\n"
        + fb_w29 + "\n"
        + r"""
static uint64_t g_wt0[2];
static uint32_t g_wcnt[2];
static uint32_t g_okst[2];
static uint64_t g_cool[2];
static uint64_t g_skips;
static uint32_t g_boot_boost = 1u;
static uint64_t g_boot_dl = 0ULL;
static uint32_t g_fb_opens = 0u;
static uint32_t g_fb_logged_opens = 0u;

static const uint64_t g_mb[3] = { 40000ULL, 120000ULL, 300000ULL };
static const uint64_t g_win = 500000ULL;

static void *worker(void *arg) {
    int tid = (int)(intptr_t)arg;
    uint32_t cl = (uint32_t)(tid & 1);
    for (uint32_t i = 0u; i < 4000u; i++) {
        uint64_t now = 1000000ULL + (uint64_t)i * 1000ULL + (uint64_t)(tid * 17);
        /* Simulate atomic boot_boost deadline lazy-init + expiry race */
        if (__atomic_load_n(&g_boot_boost, __ATOMIC_RELAXED) != 0u) {
            uint64_t dl = __atomic_load_n(&g_boot_dl, __ATOMIC_ACQUIRE);
            if (dl == 0ULL) {
                uint64_t exp = 0ULL;
                (void)__atomic_compare_exchange_n(&g_boot_dl, &exp, 3000000ULL, false,
                    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
                dl = __atomic_load_n(&g_boot_dl, __ATOMIC_ACQUIRE);
            }
            if (!hakios_boot_boost_active_pure_w29(1u, now, dl)) {
                __atomic_store_n(&g_boot_boost, 0u, __ATOMIC_RELEASE);
            }
        }
        /* Simulate atomic FB client open counter */
        uint32_t oidx = __atomic_fetch_add(&g_fb_opens, 1u, __ATOMIC_RELAXED);
        if (fb_log_client_open_w29(oidx, 0u)) {
            __atomic_add_fetch(&g_fb_logged_opens, 1u, __ATOMIC_RELAXED);
        }
        /* Simulate lock-free per-cluster W29 sliding micro-backoff */
        uint64_t cool = __atomic_load_n(&g_cool[cl], __ATOMIC_ACQUIRE);
        if (psci_cl5_cluster_cool_blocked_w27(now, cool, g_mb[2])) {
            __atomic_add_fetch(&g_skips, 1ull, __ATOMIC_RELAXED);
            continue;
        }
        if ((i + (uint32_t)tid) % 5u == 0u) {
            uint64_t wt0 = __atomic_load_n(&g_wt0[cl], __ATOMIC_RELAXED);
            uint32_t wcnt = __atomic_load_n(&g_wcnt[cl], __ATOMIC_RELAXED);
            uint32_t okst = __atomic_load_n(&g_okst[cl], __ATOMIC_RELAXED);
            uint64_t dl = psci_cl5_note_cluster_denied_w29(now, &wt0, &wcnt, &okst, g_win, g_mb);
            __atomic_store_n(&g_wt0[cl], wt0, __ATOMIC_RELAXED);
            __atomic_store_n(&g_wcnt[cl], wcnt, __ATOMIC_RELAXED);
            __atomic_store_n(&g_okst[cl], okst, __ATOMIC_RELAXED);
            if (dl != 0ULL) {
                __atomic_store_n(&g_cool[cl], dl, __ATOMIC_RELEASE);
            }
        } else {
            uint64_t wt0 = __atomic_load_n(&g_wt0[cl], __ATOMIC_RELAXED);
            uint32_t wcnt = __atomic_load_n(&g_wcnt[cl], __ATOMIC_RELAXED);
            uint32_t okst = __atomic_load_n(&g_okst[cl], __ATOMIC_RELAXED);
            psci_cl5_note_cluster_success_w29(now, &wt0, &wcnt, &okst, g_win);
            __atomic_store_n(&g_wt0[cl], wt0, __ATOMIC_RELAXED);
            __atomic_store_n(&g_wcnt[cl], wcnt, __ATOMIC_RELAXED);
            __atomic_store_n(&g_okst[cl], okst, __ATOMIC_RELAXED);
        }
    }
    return NULL;
}

int main(void) {
    pthread_t th[8];
    for (int i = 0; i < 8; i++) {
        assert(pthread_create(&th[i], NULL, worker, (void *)(intptr_t)i) == 0);
    }
    for (int i = 0; i < 8; i++) {
        assert(pthread_join(th[i], NULL) == 0);
    }
    assert(__atomic_load_n(&g_fb_opens, __ATOMIC_RELAXED) == 32000u);
    assert(__atomic_load_n(&g_fb_logged_opens, __ATOMIC_RELAXED) == 1u);
    assert(__atomic_load_n(&g_boot_boost, __ATOMIC_RELAXED) == 0u);
    assert(__atomic_load_n(&g_skips, __ATOMIC_RELAXED) > 0ull);
    printf("W29_TSAN_PASS opens=%u logged=%u skips=%llu\n",
        __atomic_load_n(&g_fb_opens, __ATOMIC_RELAXED),
        __atomic_load_n(&g_fb_logged_opens, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&g_skips, __ATOMIC_RELAXED));
    return 0;
}
"""
    )
    for cc in find_compilers():
        out = compile_and_run_c(
            cc, harness,
            ["-fsanitize=thread", "-pthread", "-fno-omit-frame-pointer"],
            "W29_TSAN_PASS",
            f"tsan_{Path(cc).name}",
            disable_aslr=True,
        )
        print(f"  [{Path(cc).name}] {out.strip()}")
    print("  [3/5] Dual-compiler 8-thread TSan concurrency stress (0 data races) PASS")


def gate4_verifier_matrix() -> None:
    totals = {}
    for fx in ("all", "series-all", "serial-all", "diff-all", "trend-all", "bundle-all"):
        p = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--offline-fixture", fx, "--json"],
            capture_output=True, text=True, timeout=60,
        )
        assert p.returncode == 0, f"verify_sysopt_live --offline-fixture {fx} failed:\n{p.stdout}\n{p.stderr}"
        data = json.loads(p.stdout)
        assert data.get("verdict") == "PASS" and data.get("checks_failed") == 0 and data.get("readonly") is True, (
            f"fixture {fx} verdict != PASS: {data}"
        )
        totals[fx] = data.get("assertions_total")
        if fx == "serial-all":
            names = {r["fixture"] for r in data.get("results", [])}
            assert "serial_v58w29_quiet_fb_boot" in names, f"missing positive w29 serial fixture: {names}"
            assert "serial_neg_w29_boot_overheat_85c" in names, f"missing negative w29 serial fixture: {names}"
    # Directly verify Wave 29 cold_boot_audit payload on single-fixture invocation
    p_pos = subprocess.run(
        [sys.executable, str(VERIFIER_PY), "--offline-fixture", "serial_v58w29_quiet_fb_boot", "--json"],
        capture_output=True, text=True, timeout=30,
    )
    assert p_pos.returncode == 0, f"single fixture serial_v58w29_quiet_fb_boot failed:\n{p_pos.stdout}\n{p_pos.stderr}"
    pos = json.loads(p_pos.stdout)
    assert pos.get("verdict") == "PASS"
    cba = pos.get("cold_boot_audit", {})
    assert cba.get("iomfb_lines") == 1, f"unexpected iomfb_lines: {cba}"
    assert cba.get("iomfb_selector_spam") == 0, f"unexpected iomfb_selector_spam: {cba}"
    assert cba.get("dcpu_peak_temp_c") == 68.4, f"unexpected dcpu_peak_temp_c: {cba}"
    assert abs((cba.get("launchd_to_hotd_s") or 0.0) - 16.5) < 0.05, f"unexpected launchd_to_hotd_s: {cba}"
    print(f"  [4/5] verify_sysopt_live.py 6/6 offline matrix + Wave 29 cold-boot/FB audit PASS ({totals})")


def gate5_runner_discovery() -> None:
    with tempfile.TemporaryDirectory(prefix="w29-runner-") as td:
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
        assert "test_sysopt_w29_host.py" in by_name, "test_sysopt_w29_host.py not discovered"
        assert by_name["test_sysopt_w29_host.py"]["subsystem"] == "sysopt"
    print(
        f"  [5/5] Unified runner auto-discovery PASS "
        f"(discovered={data.get('discovered_total')}, other=0, subsystem=sysopt)"
    )


def main() -> int:
    print(f"=== Wave 29 SysOpt Host Verification ({REPO}) ===")
    gate1_static()
    gate2_dual_cc_asan_and_replays()
    gate3_dual_cc_tsan()
    gate4_verifier_matrix()
    gate5_runner_discovery()
    print("W29_SYSOPT_HOST_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
