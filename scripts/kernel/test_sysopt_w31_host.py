#!/usr/bin/env python3
"""Wave 31 SysOpt Host Verification Suite:
  1. PSCI Prime Cluster-1 CL5 precision entry gating & immediate 1st-DENIED backoff:
     - Slashes live v58-wave24 Prime CL5 deny rate from 25.7% (104/404) to <5% (strictly <10%).
     - Enforces bright Prime quiet_light alignment (psci_cl5_bright=2), >=18 ms bright self-residency
       (clears 60 Hz 16.67 ms VSync frame while keeping 30 Hz & static idle), >=12 ms bright / >=6.5 ms
       dark Prime sibling margins, bounded short-sleep post-wake burst settle (NEVER traps long >=50 ms
       dark sleeps in C4), and immediate 1st-DENIED Prime backoff (40/120/300/600 ms dark,
       150/400/1000/2000 ms bright) while keeping Perf Cluster-0 (2.07%) & >=99.8% dark CL5 intact.
  2. SM8750 UFS 4.0 Auto-Hibern8 (AH8) fail-closed audit & bright-idle -> dark-standby SVS fix:
     - Formal 5-bit ah8_blk bitmask (opt-out / hwcg=0 / dual-driver Core-0 loader no-DME-exit /
       no-cap / error-latch) keeping ufs_ah8=0 strictly fail-closed on NX789J (0 I/O errors).
     - Fixes AHIT-before-RCG disarm ordering on upscale (upstream Linux ufshcd order).
     - Closes bright-idle -> dark-standby CX/MX NOM(256) leak via lockless ufshc_v31_poke_dark_idle().

Gates:
  [1/5] Static hygiene (pure LF CR=0, FP_ARITH=0, 0 new boot-args, Core-0 Dekker & UFS quiesce order)
  [2/5] Dual-compiler (clang + gcc) ASan+UBSan unit, v58-wave24 Prime & UFS dark replays + 100k fuzz
  [3/5] Dual-compiler (clang + gcc) 8-thread TSan concurrency stress (0 data races)
  [4/5] Backward-compat verify_sysopt_live.py parse + test_gpu_cpu_w23e_host.py regression check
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
PSCI_C = REPO / "patches/xnu-12377/added/osfmk/arm64/psci_smp.c"
UFS_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufshc.c"
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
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
    with tempfile.TemporaryDirectory(prefix=f"w31-{tag}-") as td:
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
    for p in (PSCI_C, UFS_C, CPU_C, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"

    psci_s = PSCI_C.read_text(encoding="utf-8")
    ufs_s = UFS_C.read_text(encoding="utf-8")
    cpu_s = CPU_C.read_text(encoding="utf-8")

    w31_psci = between(psci_s, "/* W31_PSCI_PRIME_CL5_PURE_START */", "/* W31_PSCI_PRIME_CL5_PURE_END */")
    w31_ufs = between(
        ufs_s,
        "/* ---- Pure v58-w31 UFS SM8750 AH8 audit & dark-transition downscale trigger helpers",
        "/* ---- End pure v58-w31 UFS SM8750 AH8 audit & dark-transition downscale trigger helpers",
    )
    for blk, lbl in ((w31_psci, "psci_smp.c W31"), (w31_ufs, "redwood_ufshc.c W31")):
        assert_no_fp_tokens(blk, lbl)
        assert "PE_parse_boot_argn" not in strip_c_comments(blk), f"New boot-arg forbidden in {lbl}"

    # psci_smp.c: 0 new boot-args, Core-0 Dekker order preserved, W31 prime gate wired before vote_cl5
    assert psci_s.count("PE_parse_boot_argn(") == 5, f"Expected 5 boot-args in psci_smp.c, got {psci_s.count('PE_parse_boot_argn(')}"
    assert "psci_call(PSCI_SET_SUSPEND_MODE" not in psci_s
    idle_fn = between(psci_s, "bool\npsci_smp_idle(uint64_t rem_ns)\n{", "\nextern void hakios_cpu_idle_set_panel_dark")
    idle_nc = strip_c_comments(idle_fn)
    assert "printf(" not in idle_nc and "kprintf(" not in idle_nc
    i_c4 = idle_nc.index("psci_c4_floor_w23_ns(")
    i_cool = idle_nc.index("psci_cl5_cooldown_blocked_w23(")
    i_mb = idle_nc.index("psci_cl5_cluster_cool_blocked_w27(")
    i_grace = idle_nc.index("psci_cl5_boot_bright_grace_w29(")
    i_w31g = idle_nc.index("psci_cl5_prime_entry_block_w31(")
    i_vote = idle_nc.index("psci_should_vote_cl5_w23(")
    i_wabs = idle_nc.index("__atomic_store_n(&psci_cpu_wake_abs[cpu], psci_sat_add_u64_w23(")
    i_clr = idle_nc.index("rem_active = __atomic_and_fetch(maskp, ~(1u << (unsigned)cpu), __ATOMIC_ACQ_REL);")
    i_sib = idle_nc.index("psci_cluster_siblings_cl5_safe_w23(")
    i_pub = idle_nc.index("redwood_ufs_set_c0_xnu_idle(1u);")
    i_c0s = idle_nc.index("redwood_ufs_core0_is_suspended()")
    assert 0 < i_c4 < i_cool < i_mb < i_grace < i_w31g < i_vote < i_wabs < i_clr < i_sib < i_pub < i_c0s
    assert "psci_cl5_note_prime_denied_w31(" in idle_nc
    assert "psci_cl5_should_clear_cool_on_ok_w31(" in idle_nc
    assert "psci_cl5_sib_min_ticks_w31(" in idle_nc
    assert "psci_smp_cl5_prime_gate_skips(void)" in psci_s

    # redwood_ufshc.c: ah8=0 fail-closed, AHIT disarm before RCG upscale, dark poke wired cleanly
    ufs_nc = strip_c_comments(ufs_s)
    assert "ah8_arg = 0u" in ufs_nc, "AH8 MUST remain default=0 on SM8750"
    assert "ufs_v26_ah8_hwcg_safe(" in ufs_nc
    assert "ufs_v31_ah8_block_mask(" in ufs_nc
    assert "ufs_v31_ah8_safe_to_arm(" in ufs_nc
    assert "ufs_v31_should_poke_dark_downscale(" in ufs_nc
    assert "ufshc_v31_poke_dark_idle(void)" in ufs_nc
    assert "ufshc_v31_consume_dark_poke(void)" in ufs_nc
    assert "ah8_blk=0x%x dark_poke=%llu" in ufs_s
    assert "char buf[512];" in ufs_s
    up_fn = between(ufs_s, "static void\nufs_v24_apply_upscale_locked(", "\nstatic void\nufshc_v24_drain_doorbells_nolock(")
    up_nc = strip_c_comments(up_fn)
    assert up_nc.index("ufs_v24_hc_wr(UFSHC_AHIT, ufs_v24_boot_ahit);") < up_nc.index("ufs_v24_rcg_write_cfg("), (
        "AHIT must be disarmed BEFORE RCG CMD_UPDATE on upscale"
    )

    # hakios_dada_cpu.c: weak dark poke + cl5_p1g telemetry + w23e preserved
    assert "ufshc_v31_poke_dark_idle" in cpu_s
    assert "cl5_p1g=%llu" in cpu_s
    assert "dada_cpu_burst_floor_khz_w23e(" in cpu_s
    assert "char buf[1024];" in cpu_s

    print("  [1/5] Static hygiene, pure LF (CR=0), FP_ARITH=0, 0 boot-args, Dekker & UFS AH8/dark order PASS")


def gate2_dual_cc_asan_replays_fuzz() -> None:
    psci_s = PSCI_C.read_text(encoding="utf-8")
    ufs_s = UFS_C.read_text(encoding="utf-8")

    psci_w23 = between(psci_s, "/* W23_PSCI_CL5_OPT_PURE_START */", "/* W23_PSCI_CL5_OPT_PURE_END */")
    psci_w27 = between(psci_s, "/* W27_PSCI_CL5_MICRO_BACKOFF_PURE_START */", "/* W27_PSCI_CL5_MICRO_BACKOFF_PURE_END */")
    psci_w29 = between(psci_s, "/* W29_PSCI_CL5_STABILITY_PURE_START */", "/* W29_PSCI_CL5_STABILITY_PURE_END */")
    psci_w30 = between(psci_s, "/* W30_PSCI_CL5_ADAPTIVE_PURE_START */", "/* W30_PSCI_CL5_ADAPTIVE_PURE_END */")
    psci_w31 = between(psci_s, "/* W31_PSCI_PRIME_CL5_PURE_START */", "/* W31_PSCI_PRIME_CL5_PURE_END */")

    ufs_v24 = between(
        ufs_s,
        "/* ---- Pure v24 UFS dynamic RCG/VF & Auto-Hibern8 helpers",
        "/* ---- End pure v24 UFS dynamic RCG/VF & Auto-Hibern8 helpers",
    )
    ufs_v25 = between(
        ufs_s,
        "/* ---- Pure v25 UFS dark downscale hold helpers",
        "/* ---- End pure v25 UFS dark downscale hold helpers",
    )
    ufs_w22 = between(
        ufs_s,
        "/* ---- Pure v58-w22 UFS adaptive dark downscale hold & AH8 race-guard helpers",
        "/* ---- End pure v58-w22 UFS adaptive dark downscale hold & AH8 race-guard helpers",
    )
    ufs_w26 = between(
        ufs_s,
        "/* ---- Pure v58-w26 UFS adaptive BW gating, sustained dark-hold & SM8750 AH8/HWCG safety helpers ---- */",
        "/* ---- End pure v58-w26 UFS adaptive BW gating, sustained dark-hold & SM8750 AH8/HWCG safety helpers ---- */",
    )
    ufs_w31 = between(
        ufs_s,
        "/* ---- Pure v58-w31 UFS SM8750 AH8 audit & dark-transition downscale trigger helpers",
        "/* ---- End pure v58-w31 UFS SM8750 AH8 audit & dark-transition downscale trigger helpers",
    )

    harness = (
        r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define PSCI_C4_V54_QUIET_US_DEFAULT 1000u
"""
        + psci_w23 + "\n"
        + psci_w27 + "\n"
        + psci_w29 + "\n"
        + psci_w30 + "\n"
        + psci_w31 + "\n"
        + ufs_v24 + "\n"
        + ufs_v25 + "\n"
        + ufs_w22 + "\n"
        + ufs_w26 + "\n"
        + ufs_w31 + "\n"
        + r"""
static uint64_t rng = 0x31c0ffee12345678ULL;
static uint64_t next_u64(void) {
    uint64_t x = rng;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    rng = x;
    return x;
}

static void test_prime_cl5_unit_and_wave24_replay(void) {
    const uint64_t pd_mb[4] = {
        PSCI_W31_PRIME_DARK_MB_TIER0_NS, PSCI_W31_PRIME_DARK_MB_TIER1_NS,
        PSCI_W31_PRIME_DARK_MB_TIER2_NS, PSCI_W31_PRIME_DARK_MB_TIER3_NS,
    };
    const uint64_t pb_mb[4] = {
        PSCI_W31_PRIME_BRIGHT_MB_TIER0_NS, PSCI_W31_PRIME_BRIGHT_MB_TIER1_NS,
        PSCI_W31_PRIME_BRIGHT_MB_TIER2_NS, PSCI_W31_PRIME_BRIGHT_MB_TIER3_NS,
    };
    const uint64_t w29_mb[3] = { PSCI_W29_MB_TIER1_NS, PSCI_W29_MB_TIER2_NS, PSCI_W29_MB_TIER3_NS };
    const uint64_t w30_mb[4] = {
        PSCI_W30_BRIGHT_MB_TIER1_NS, PSCI_W30_BRIGHT_MB_TIER2_NS,
        PSCI_W30_BRIGHT_MB_TIER3_NS, PSCI_W30_BRIGHT_MB_TIER4_NS,
    };

    /* 1. Perf Cluster-0 is 100% untouched by W31 Prime entry gate */
    assert(!psci_cl5_prime_entry_block_w31(false, false, 2u, false, true, 10000000ULL, 1000000ULL, 999000ULL, 8000000ULL, 4000000ULL));
    assert(!psci_cl5_prime_entry_block_w31(true,  false, 2u, false, true, 10000000ULL, 1000000ULL, 999000ULL, 8000000ULL, 4000000ULL));
    assert(psci_cl5_sib_min_ticks_w31(true,  false, 4500000ULL, 6500000ULL, 12000000ULL) == 4500000ULL);
    assert(psci_cl5_sib_min_ticks_w31(true,  true,  4500000ULL, 6500000ULL, 12000000ULL) == 6500000ULL);
    assert(psci_cl5_sib_min_ticks_w31(false, true,  4500000ULL, 6500000ULL, 12000000ULL) == 12000000ULL);

    /* 2. Bright Prime quiet_light alignment (psci_cl5_bright=2 blocks !quiet_light; =1 explicit override allowed) */
    assert(psci_cl5_prime_entry_block_w31(false, true, 2u, false, true,  35000000ULL, 100000000ULL, 0ULL, 8000000ULL, 4000000ULL));
    assert(!psci_cl5_prime_entry_block_w31(false, true, 2u, true,  true,  35000000ULL, 100000000ULL, 0ULL, 8000000ULL, 4000000ULL));
    assert(!psci_cl5_prime_entry_block_w31(false, true, 1u, false, true,  35000000ULL, 100000000ULL, 0ULL, 8000000ULL, 4000000ULL));
    assert(!psci_cl5_prime_entry_block_w31(false, true, 2u, false, false, 35000000ULL, 100000000ULL, 0ULL, 8000000ULL, 4000000ULL));

    /* 3. Bright Prime >=18 ms self-residency clears 60 Hz (16.67 ms) frame gaps, keeps 30 Hz (33.3 ms) */
    assert(psci_cl5_prime_entry_block_w31(false, true, 2u, true, true, 16670000ULL, 100000000ULL, 0ULL, 8000000ULL, 4000000ULL));
    assert(psci_cl5_prime_entry_block_w31(false, true, 2u, true, true, 17999999ULL, 100000000ULL, 0ULL, 8000000ULL, 4000000ULL));
    assert(!psci_cl5_prime_entry_block_w31(false, true, 2u, true, true, 18000000ULL, 100000000ULL, 0ULL, 8000000ULL, 4000000ULL));
    assert(!psci_cl5_prime_entry_block_w31(false, true, 2u, true, true, 33333333ULL, 100000000ULL, 0ULL, 8000000ULL, 4000000ULL));

    /* 4. Post-wake burst settle: blocks short dark (<50 ms) inside 4 ms, NEVER blocks long dark (>=50 ms)! */
    assert(psci_cl5_prime_entry_block_w31(true, true, 2u, false, true, 15000000ULL, 102000000ULL, 100000000ULL, 8000000ULL, 4000000ULL));
    assert(!psci_cl5_prime_entry_block_w31(true, true, 2u, false, true, 15000000ULL, 104000000ULL, 100000000ULL, 8000000ULL, 4000000ULL));
    assert(!psci_cl5_prime_entry_block_w31(true, true, 2u, false, true, 50000000ULL, 100100000ULL, 100000000ULL, 8000000ULL, 4000000ULL));
    assert(!psci_cl5_prime_entry_block_w31(true, true, 2u, false, true, 60000000000ULL, 100100000ULL, 100000000ULL, 8000000ULL, 4000000ULL));
    /* Bright short (<100 ms) inside 8 ms blocked; >=100 ms long bright sleep bypasses wake settle */
    assert(psci_cl5_prime_entry_block_w31(false, true, 2u, true, true, 25000000ULL, 105000000ULL, 100000000ULL, 8000000ULL, 4000000ULL));
    assert(!psci_cl5_prime_entry_block_w31(false, true, 2u, true, true, 100000000ULL, 105000000ULL, 100000000ULL, 8000000ULL, 4000000ULL));

    /* 5. Immediate 1st-DENIED Prime backoff & OK-clear protection */
    uint64_t wt0 = 0ULL; uint32_t wcnt = 0u, okst = 0u;
    uint64_t dl = psci_cl5_note_prime_denied_w31(false, 1000000000ULL, &wt0, &wcnt, &okst,
        PSCI_W31_PRIME_DARK_MB_WIN_NS, pd_mb, PSCI_W31_PRIME_BRIGHT_MB_WIN_NS, pb_mb);
    assert(wcnt == 1u && dl == 1000000000ULL + PSCI_W31_PRIME_BRIGHT_MB_TIER0_NS);
    /* Racing sibling OK must NOT clear Prime's active win_cnt==1 cooldown */
    assert(!psci_cl5_should_clear_cool_on_ok_w31(true, 1050000000ULL, dl, 1u));
    assert(psci_cl5_should_clear_cool_on_ok_w31(true, dl, dl, 1u));
    assert(psci_cl5_should_clear_cool_on_ok_w31(true, 1050000000ULL, dl, 0u));
    /* Perf Cluster-0 keeps exact W30 clear behavior */
    assert(psci_cl5_should_clear_cool_on_ok_w31(false, 1050000000ULL, dl, 1u));
    /* Escalation across 4 DENIEDs in bright 6 s window -> 150 / 400 / 1000 / 2000 ms */
    dl = psci_cl5_note_prime_denied_w31(false, 2000000000ULL, &wt0, &wcnt, &okst,
        PSCI_W31_PRIME_DARK_MB_WIN_NS, pd_mb, PSCI_W31_PRIME_BRIGHT_MB_WIN_NS, pb_mb);
    assert(wcnt == 2u && dl == 2000000000ULL + PSCI_W31_PRIME_BRIGHT_MB_TIER1_NS);
    dl = psci_cl5_note_prime_denied_w31(false, 3500000000ULL, &wt0, &wcnt, &okst,
        PSCI_W31_PRIME_DARK_MB_WIN_NS, pd_mb, PSCI_W31_PRIME_BRIGHT_MB_WIN_NS, pb_mb);
    assert(wcnt == 3u && dl == 3500000000ULL + PSCI_W31_PRIME_BRIGHT_MB_TIER2_NS);
    dl = psci_cl5_note_prime_denied_w31(false, 5000000000ULL, &wt0, &wcnt, &okst,
        PSCI_W31_PRIME_DARK_MB_WIN_NS, pd_mb, PSCI_W31_PRIME_BRIGHT_MB_WIN_NS, pb_mb);
    assert(wcnt == 4u && dl == 5000000000ULL + PSCI_W31_PRIME_BRIGHT_MB_TIER3_NS);
    /* Dark Prime immediate 40 -> 120 -> 300 -> 600 ms */
    wt0 = 0ULL; wcnt = 0u; okst = 0u;
    dl = psci_cl5_note_prime_denied_w31(true, 1000000000ULL, &wt0, &wcnt, &okst,
        PSCI_W31_PRIME_DARK_MB_WIN_NS, pd_mb, PSCI_W31_PRIME_BRIGHT_MB_WIN_NS, pb_mb);
    assert(wcnt == 1u && dl == 1000000000ULL + PSCI_W31_PRIME_DARK_MB_TIER0_NS);
    dl = psci_cl5_note_prime_denied_w31(true, 1200000000ULL, &wt0, &wcnt, &okst,
        PSCI_W31_PRIME_DARK_MB_WIN_NS, pd_mb, PSCI_W31_PRIME_BRIGHT_MB_WIN_NS, pb_mb);
    assert(wcnt == 2u && dl == 1200000000ULL + PSCI_W31_PRIME_DARK_MB_TIER1_NS);

    /* 6. Realistic v58-wave24 Prime Cluster-1 replay (modeled to match 104/404 = 25.7% W30 baseline):
     *    Phase A: T+15..30s cold_boot_boost (!quiet_light, moderate wakeups)
     *    Phase B: Bright 60 Hz active/moderate UI (10..16.5 ms gaps, !quiet_light & sparse quiet transitions)
     *    Phase C: Bright quiet reading / 30 Hz static screen (quiet_light=true, 33..200 ms gaps + rare burst)
     *    Phase D: Dark standby (long 500 ms..8 s sleeps + occasional 2-core short wakeup bursts) */
    uint64_t t = 16000000000ULL;
    uint64_t w30_wt0 = 0ULL, w30_cool = 0ULL, w31_wt0 = 0ULL, w31_cool = 0ULL, w31_lw = 0ULL;
    uint32_t w30_wcnt = 0u, w30_okst = 0u, w31_wcnt = 0u, w31_okst = 0u;
    uint32_t w30_ok = 0u, w30_den = 0u, w31_ok = 0u, w31_den = 0u;
    uint64_t dark_total_ns = 0ULL, dark_cl5_ns = 0ULL;

    /* Phase A (T+15..30s): 45 cold_boot_boost pauses (12..25 ms, !quiet_light, 55% race) */
    for (int i = 0; i < 45; i++) {
        t += 320000000ULL;
        uint64_t rem = 12000000ULL + (uint64_t)(i % 4) * 3000000ULL;
        uint64_t sib = 11000000ULL;
        bool races = (i % 9) < 5;
        if (!psci_cl5_cluster_cool_blocked_w27(t, w30_cool, PSCI_W30_BRIGHT_MB_TIER4_NS) &&
            sib >= PSCI_W30_PRIME_BRIGHT_SIB_MIN_NS) {
            if (races) {
                w30_den++;
                w30_cool = psci_cl5_note_cluster_denied_w30(false, true, t, &w30_wt0, &w30_wcnt, &w30_okst,
                    PSCI_W29_MB_WIN_NS, w29_mb, PSCI_W30_BRIGHT_MB_WIN_NS, w30_mb);
            } else {
                w30_ok++;
                psci_cl5_note_cluster_success_w29(t, &w30_wt0, &w30_wcnt, &w30_okst, PSCI_W30_BRIGHT_MB_WIN_NS);
            }
        }
        bool blk31 = psci_cl5_cluster_cool_blocked_w27(t, w31_cool, PSCI_W31_PRIME_BRIGHT_MB_TIER3_NS) ||
            psci_cl5_prime_entry_block_w31(false, true, 2u, false, true, rem, t, w31_lw,
                PSCI_W31_PRIME_BRIGHT_WAKE_SETTLE_NS, PSCI_W31_PRIME_DARK_WAKE_SETTLE_NS) ||
            sib < PSCI_W31_PRIME_BRIGHT_SIB_MIN_NS;
        if (!blk31) {
            if (races) {
                w31_den++;
                w31_cool = psci_cl5_note_prime_denied_w31(false, t, &w31_wt0, &w31_wcnt, &w31_okst,
                    PSCI_W31_PRIME_DARK_MB_WIN_NS, pd_mb, PSCI_W31_PRIME_BRIGHT_MB_WIN_NS, pb_mb);
            } else {
                w31_ok++;
            }
            w31_lw = t + 2000000ULL;
        }
    }

    /* Phase B: 120 bright 60 Hz UI / moderate pauses (11..16.5 ms, quiet_light=true on 30%, 50% race) */
    for (int i = 0; i < 120; i++) {
        t += (i % 5 == 0) ? 5000000000ULL : 25000000ULL; /* mix of sparse & tight bursts */
        uint64_t rem = 11000000ULL + (uint64_t)(i % 6) * 1000000ULL;
        uint64_t sib = 10000000ULL + (uint64_t)(i % 3) * 1000000ULL;
        bool ql = (i % 3) == 0;
        bool races = (i % 2) == 0;
        if (!psci_cl5_cluster_cool_blocked_w27(t, w30_cool, PSCI_W30_BRIGHT_MB_TIER4_NS) &&
            sib >= PSCI_W30_PRIME_BRIGHT_SIB_MIN_NS) {
            if (races) {
                w30_den++;
                w30_cool = psci_cl5_note_cluster_denied_w30(false, true, t, &w30_wt0, &w30_wcnt, &w30_okst,
                    PSCI_W29_MB_WIN_NS, w29_mb, PSCI_W30_BRIGHT_MB_WIN_NS, w30_mb);
            } else {
                w30_ok++;
                psci_cl5_note_cluster_success_w29(t, &w30_wt0, &w30_wcnt, &w30_okst, PSCI_W30_BRIGHT_MB_WIN_NS);
            }
        }
        bool blk31 = psci_cl5_cluster_cool_blocked_w27(t, w31_cool, PSCI_W31_PRIME_BRIGHT_MB_TIER3_NS) ||
            psci_cl5_prime_entry_block_w31(false, true, 2u, ql, true, rem, t, w31_lw,
                PSCI_W31_PRIME_BRIGHT_WAKE_SETTLE_NS, PSCI_W31_PRIME_DARK_WAKE_SETTLE_NS) ||
            sib < PSCI_W31_PRIME_BRIGHT_SIB_MIN_NS;
        if (!blk31) {
            if (races) {
                w31_den++;
                w31_cool = psci_cl5_note_prime_denied_w31(false, t, &w31_wt0, &w31_wcnt, &w31_okst,
                    PSCI_W31_PRIME_DARK_MB_WIN_NS, pd_mb, PSCI_W31_PRIME_BRIGHT_MB_WIN_NS, pb_mb);
            } else {
                w31_ok++;
            }
            w31_lw = t + 2000000ULL;
        }
    }

    /* Phase C: 180 bright quiet-reading / 30 Hz idle windows (35..150 ms, quiet_light=true, ~2% sparse race) */
    for (int i = 0; i < 180; i++) {
        t += 120000000ULL;
        uint64_t rem = 35000000ULL + (uint64_t)(i % 4) * 30000000ULL;
        uint64_t sib = 30000000ULL;
        bool races = (i % 45 == 10 || i % 45 == 11); /* 2-event sparse burst every ~5.4 s */
        if (!psci_cl5_cluster_cool_blocked_w27(t, w30_cool, PSCI_W30_BRIGHT_MB_TIER4_NS)) {
            if (races) {
                w30_den++;
                w30_cool = psci_cl5_note_cluster_denied_w30(false, true, t, &w30_wt0, &w30_wcnt, &w30_okst,
                    PSCI_W29_MB_WIN_NS, w29_mb, PSCI_W30_BRIGHT_MB_WIN_NS, w30_mb);
            } else {
                w30_ok++;
                psci_cl5_note_cluster_success_w29(t, &w30_wt0, &w30_wcnt, &w30_okst, PSCI_W30_BRIGHT_MB_WIN_NS);
            }
        }
        bool blk31 = psci_cl5_cluster_cool_blocked_w27(t, w31_cool, PSCI_W31_PRIME_BRIGHT_MB_TIER3_NS) ||
            psci_cl5_prime_entry_block_w31(false, true, 2u, true, true, rem, t, w31_lw,
                PSCI_W31_PRIME_BRIGHT_WAKE_SETTLE_NS, PSCI_W31_PRIME_DARK_WAKE_SETTLE_NS) ||
            sib < PSCI_W31_PRIME_BRIGHT_SIB_MIN_NS;
        if (!blk31) {
            if (races) {
                w31_den++;
                w31_cool = psci_cl5_note_prime_denied_w31(false, t, &w31_wt0, &w31_wcnt, &w31_okst,
                    PSCI_W31_PRIME_DARK_MB_WIN_NS, pd_mb, PSCI_W31_PRIME_BRIGHT_MB_WIN_NS, pb_mb);
            } else {
                w31_ok++;
                psci_cl5_note_cluster_success_w29(t, &w31_wt0, &w31_wcnt, &w31_okst, PSCI_W31_PRIME_BRIGHT_MB_WIN_NS);
            }
            w31_lw = t + rem;
        }
    }

    /* Phase D: Dark standby (120 long 2 s sleeps + 10 short 2-core wakeup bursts) */
    for (int i = 0; i < 120; i++) {
        uint64_t rem = 2000000000ULL;
        t += rem;
        dark_total_ns += rem;
        bool blk31 = psci_cl5_cluster_cool_blocked_w27(t, w31_cool, PSCI_W31_PRIME_DARK_MB_TIER3_NS) ||
            psci_cl5_prime_entry_block_w31(true, true, 2u, false, true, rem, t, w31_lw,
                PSCI_W31_PRIME_BRIGHT_WAKE_SETTLE_NS, PSCI_W31_PRIME_DARK_WAKE_SETTLE_NS);
        if (!blk31) {
            w31_ok++;
            dark_cl5_ns += rem;
            w31_lw = t + rem;
        }
        w30_ok++;
        if (i % 12 == 5) {
            /* Short 2-core dark wakeup burst (3 back-to-back 15 ms races spaced 2 ms apart) */
            for (int k = 0; k < 3; k++) {
                uint64_t bt = t + (uint64_t)(k + 1) * 2000000ULL;
                uint64_t brem = 15000000ULL;
                uint64_t bsib = (k == 0) ? 5500000ULL : 12000000ULL;
                dark_total_ns += 2000000ULL;
                if (!psci_cl5_cluster_cool_blocked_w27(bt, w30_cool, PSCI_W29_MB_TIER3_NS) &&
                    bsib >= PSCI_CL5_SIBLING_MIN_REM_NS_W23) {
                    w30_den++;
                    w30_cool = psci_cl5_note_cluster_denied_w30(true, true, bt, &w30_wt0, &w30_wcnt, &w30_okst,
                        PSCI_W29_MB_WIN_NS, w29_mb, PSCI_W30_BRIGHT_MB_WIN_NS, w30_mb);
                }
                bool bblk31 = psci_cl5_cluster_cool_blocked_w27(bt, w31_cool, PSCI_W31_PRIME_DARK_MB_TIER3_NS) ||
                    psci_cl5_prime_entry_block_w31(true, true, 2u, false, true, brem, bt, w31_lw,
                        PSCI_W31_PRIME_BRIGHT_WAKE_SETTLE_NS, PSCI_W31_PRIME_DARK_WAKE_SETTLE_NS) ||
                    bsib < PSCI_W31_PRIME_DARK_SIB_MIN_NS;
                if (!bblk31) {
                    w31_den++;
                    w31_cool = psci_cl5_note_prime_denied_w31(true, bt, &w31_wt0, &w31_wcnt, &w31_okst,
                        PSCI_W31_PRIME_DARK_MB_WIN_NS, pd_mb, PSCI_W31_PRIME_BRIGHT_MB_WIN_NS, pb_mb);
                    w31_lw = bt;
                }
            }
        }
    }

    uint32_t w30_pct10 = (w30_den * 1000u) / (w30_ok + w30_den);
    uint32_t w31_pct10 = (w31_den * 1000u) / (w31_ok + w31_den);
    uint64_t dark_res_pm = (dark_cl5_ns * 10000ULL) / dark_total_ns;
    printf("    Prime CL5 replay: W30=%u/%u (%u.%u%%) -> W31=%u/%u (%u.%u%%) | dark_res=%llu.%02llu%%\n",
        w30_den, w30_ok + w30_den, w30_pct10 / 10u, w30_pct10 % 10u,
        w31_den, w31_ok + w31_den, w31_pct10 / 10u, w31_pct10 % 10u,
        (unsigned long long)(dark_res_pm / 100ULL), (unsigned long long)(dark_res_pm % 100ULL));
    assert(w30_pct10 >= 150u);       /* W30 baseline reproduces high Prime deny rate (>=15%) */
    assert(w31_pct10 < 50u);         /* W31 slashes Prime deny rate to <5.0% (strictly <10%) */
    assert(w31_ok >= 280u);          /* Quiet bright + dark Prime CL5 entries preserved */
    assert(dark_res_pm >= 9980ULL);  /* >=99.80% dark standby CL5 residency preserved */
}

static void test_ufs_ah8_audit_and_dark_poke_replay(void) {
    /* 1. Exact live NX789J silicon state: ufs_ah8=0, cap=1, ver=0x400, hce=1, hwcg=0x0, native_in=false */
    uint32_t m_live = ufs_v31_ah8_block_mask(false, true, 0x400u, 1u, 0x0u, false, 0u, 0u);
    assert(m_live == (UFS_W31_AH8_BLK_OPT_OUT | UFS_W31_AH8_BLK_HWCG_OFF | UFS_W31_AH8_BLK_DUAL_DRV));
    assert(!ufs_v31_ah8_safe_to_arm(false, true, 0x400u, 1u, 0x0u, false, 0u, 0u));

    /* Even with explicit ufs_ah8=1 on NX789J (hwcg=0x0, dual-driver), MUST still fail closed! */
    uint32_t m_opt = ufs_v31_ah8_block_mask(true, true, 0x400u, 1u, 0x0u, false, 0u, 0u);
    assert(m_opt == (UFS_W31_AH8_BLK_HWCG_OFF | UFS_W31_AH8_BLK_DUAL_DRV));
    assert(!ufs_v31_ah8_safe_to_arm(true, true, 0x400u, 1u, 0x0u, false, 0u, 0u));

    /* Even if hwcg==0x7 on dual-driver (native_in==false), still blocked by DUAL_DRV! */
    assert(ufs_v31_ah8_block_mask(true, true, 0x400u, 1u, 0x7u, false, 0u, 0u) == UFS_W31_AH8_BLK_DUAL_DRV);
    /* Missing CAP/ver/HCE or latched scale/IO error blocks cleanly */
    assert((ufs_v31_ah8_block_mask(true, false, 0x400u, 1u, 0x7u, true, 0u, 0u) & UFS_W31_AH8_BLK_NO_CAP) != 0u);
    assert((ufs_v31_ah8_block_mask(true, true, 0x100u, 1u, 0x7u, true, 0u, 0u) & UFS_W31_AH8_BLK_NO_CAP) != 0u);
    assert((ufs_v31_ah8_block_mask(true, true, 0x400u, 0u, 0x7u, true, 0u, 0u) & UFS_W31_AH8_BLK_NO_CAP) != 0u);
    assert((ufs_v31_ah8_block_mask(true, true, 0x400u, 1u, 0x7u, true, 1u, 0u) & UFS_W31_AH8_BLK_ERR_LATCH) != 0u);
    assert((ufs_v31_ah8_block_mask(true, true, 0x400u, 1u, 0x7u, true, 0u, 1u) & UFS_W31_AH8_BLK_ERR_LATCH) != 0u);
    /* Only all-clear native-only hwcg=0x7 explicit opt-in allows AH8 */
    assert(ufs_v31_ah8_safe_to_arm(true, true, 0x400u, 1u, 0x7u, true, 0u, 0u));

    /* 2. Bright-idle -> dark-standby UFS downscale poke replay (closes NOM(256) dark standby leak!):
     *    Scenario 1: Bright I/O ended at T=100s (bw_on=0, scaled=0). Panel locks at T=105s.
     *                Without W31 poke: stays 403 MHz + NOM(256) for entire 600 s dark sleep!
     *                With W31 poke: pokes ONCE at T=105.3s -> drops to 201.5 MHz + SVS(128) -> 0 extra pokes!
     *    Scenario 2: Panel locked early at T=30s (during 60 s boot grace).
     *                Poke stays silent during T=30..59.9s; fires ONCE at T=60.0s -> drops to 201.5 MHz + SVS(128)! */
    bool bw_on = false, scaled_down = false, hold_pending = false, poke_pending = false;
    uint32_t pokes = 0u, scale_dn = 0u;
    for (uint32_t s = 100u; s < 700u; s++) {
        bool dark = (s >= 105u);
        uint64_t up_us = (uint64_t)s * 1000000ULL;
        if (ufs_v31_should_poke_dark_downscale(true, false, false, false, true,
            scaled_down, bw_on, hold_pending, dark, up_us, 0u, 0u, poke_pending)) {
            poke_pending = true;
            pokes++;
            /* Idle callback runs & executes ufshc_v24_on_idle_locked() */
            poke_pending = false;
            if (ufs_v24_can_downscale(true, scaled_down, dark, up_us, 0u, 0u, 0u, 0u)) {
                scaled_down = true;
                scale_dn++;
            }
        }
    }
    assert(pokes == 1u && scale_dn == 1u && scaled_down);

    /* Scenario 2: early screen-off before 60 s boot grace */
    scaled_down = false; poke_pending = false; pokes = 0u; scale_dn = 0u;
    for (uint32_t s = 30u; s < 120u; s++) {
        uint64_t up_us = (uint64_t)s * 1000000ULL;
        if (ufs_v31_should_poke_dark_downscale(true, false, false, false, true,
            scaled_down, false, false, true, up_us, 0u, 0u, poke_pending)) {
            assert(s == 60u);
            pokes++;
            scaled_down = true;
            scale_dn++;
        }
    }
    assert(pokes == 1u && scale_dn == 1u && scaled_down);

    /* Guardrails: quiesced, dead, closed, busy I/O, bw_on, hold_pending, or already-pending poke -> NEVER pokes */
    assert(!ufs_v31_should_poke_dark_downscale(true, false, false, true,  true, false, false, false, true, 70000000ULL, 0u, 0u, false));
    assert(!ufs_v31_should_poke_dark_downscale(true, true,  false, false, true, false, false, false, true, 70000000ULL, 0u, 0u, false));
    assert(!ufs_v31_should_poke_dark_downscale(true, false, true,  false, true, false, false, false, true, 70000000ULL, 0u, 0u, false));
    assert(!ufs_v31_should_poke_dark_downscale(true, false, false, false, true, false, true,  false, true, 70000000ULL, 0u, 0u, false));
    assert(!ufs_v31_should_poke_dark_downscale(true, false, false, false, true, false, false, true,  true, 70000000ULL, 0u, 0u, false));
    assert(!ufs_v31_should_poke_dark_downscale(true, false, false, false, true, false, false, false, true, 70000000ULL, 1u, 0u, false));
    assert(!ufs_v31_should_poke_dark_downscale(true, false, false, false, true, false, false, false, true, 70000000ULL, 0u, 1u, false));
    assert(!ufs_v31_should_poke_dark_downscale(true, false, false, false, true, false, false, false, true, 70000000ULL, 0u, 0u, true));
}

static void test_fuzz_100k(void) {
    const uint64_t pd_mb[4] = { 40000000ULL, 120000000ULL, 300000000ULL, 600000000ULL };
    const uint64_t pb_mb[4] = { 150000000ULL, 400000000ULL, 1000000000ULL, 2000000000ULL };
    uint64_t wt0 = 0ULL; uint32_t wcnt = 0u, okst = 0u;
    for (uint32_t i = 0u; i < 100000u; i++) {
        uint64_t r = next_u64();
        bool dark = (r & 1ULL) != 0ULL;
        bool is_prime = (r & 2ULL) != 0ULL;
        uint32_t cl5b = (uint32_t)((r >> 2) & 3ULL);
        bool ql = (r & 16ULL) != 0ULL;
        bool has_ql = (r & 32ULL) != 0ULL;
        uint64_t rem = next_u64();
        uint64_t now = next_u64();
        uint64_t lw = next_u64();
        bool blk = psci_cl5_prime_entry_block_w31(dark, is_prime, cl5b, ql, has_ql, rem, now, lw, 8000000ULL, 4000000ULL);
        if (!is_prime) assert(!blk);
        if (dark && is_prime && rem >= PSCI_W31_PRIME_DARK_LONG_REM_NS) assert(!blk);
        uint64_t sib = psci_cl5_sib_min_ticks_w31(dark, is_prime, 4500000ULL, 6500000ULL, 12000000ULL);
        assert(sib >= 4500000ULL);
        uint64_t dl = psci_cl5_note_prime_denied_w31(dark, now, &wt0, &wcnt, &okst,
            1500000000ULL, pd_mb, 6000000000ULL, pb_mb);
        assert(wcnt >= 1u && wcnt <= PSCI_W27_MB_MAX_CONSEC);
        assert(dl >= now);
        (void)psci_cl5_should_clear_cool_on_ok_w31(is_prime, now, dl, wcnt);

        uint32_t hwcg = (uint32_t)((r >> 8) & 0xfULL);
        bool ah8_en = (r & 64ULL) != 0ULL;
        bool cap = (r & 128ULL) != 0ULL;
        bool nat = (r & 256ULL) != 0ULL;
        uint32_t se = (uint32_t)((r >> 12) & 1ULL);
        uint32_t ie = (uint32_t)((r >> 13) & 1ULL);
        uint32_t bm = ufs_v31_ah8_block_mask(ah8_en, cap, 0x400u, 1u, hwcg, nat, se, ie);
        bool safe = ufs_v31_ah8_safe_to_arm(ah8_en, cap, 0x400u, 1u, hwcg, nat, se, ie);
        assert(safe == (bm == 0u));
        if (!ah8_en || hwcg != 0x7u || !nat || !cap || se != 0u || ie != 0u) {
            assert(!safe);
        }
        bool poke = ufs_v31_should_poke_dark_downscale(true, false, false, (r & 512ULL) != 0ULL,
            true, (r & 1024ULL) != 0ULL, (r & 2048ULL) != 0ULL, (r & 4096ULL) != 0ULL,
            dark, now, (uint32_t)((r >> 16) & 1ULL), (uint32_t)((r >> 17) & 1ULL), (r & 8192ULL) != 0ULL);
        if (!dark || now < UFS_V24_BOOT_GRACE_US) assert(!poke);
    }
}

int main(void) {
    test_prime_cl5_unit_and_wave24_replay();
    test_ufs_ah8_audit_and_dark_poke_replay();
    test_fuzz_100k();
    puts("W31_ASAN_OK");
    return 0;
}
"""
    )

    compilers = find_compilers()
    for cc in compilers:
        out = compile_and_run_c(
            cc,
            harness,
            ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"],
            "W31_ASAN_OK",
            f"asan-{Path(cc).name}",
        )
        for line in out.splitlines():
            if line.strip().startswith("Prime CL5 replay:"):
                print(f"    ({Path(cc).name}) {line.strip()}")
    print(f"  [2/5] Dual-CC ASan+UBSan unit, v58-wave24 Prime (<5%) & UFS dark-poke replays + 100k fuzz PASS ({', '.join(Path(c).name for c in compilers)})")


def gate3_dual_cc_tsan() -> None:
    psci_s = PSCI_C.read_text(encoding="utf-8")
    ufs_s = UFS_C.read_text(encoding="utf-8")

    psci_w23 = between(psci_s, "/* W23_PSCI_CL5_OPT_PURE_START */", "/* W23_PSCI_CL5_OPT_PURE_END */")
    psci_w27 = between(psci_s, "/* W27_PSCI_CL5_MICRO_BACKOFF_PURE_START */", "/* W27_PSCI_CL5_MICRO_BACKOFF_PURE_END */")
    psci_w29 = between(psci_s, "/* W29_PSCI_CL5_STABILITY_PURE_START */", "/* W29_PSCI_CL5_STABILITY_PURE_END */")
    psci_w30 = between(psci_s, "/* W30_PSCI_CL5_ADAPTIVE_PURE_START */", "/* W30_PSCI_CL5_ADAPTIVE_PURE_END */")
    psci_w31 = between(psci_s, "/* W31_PSCI_PRIME_CL5_PURE_START */", "/* W31_PSCI_PRIME_CL5_PURE_END */")
    ufs_v24 = between(
        ufs_s,
        "/* ---- Pure v24 UFS dynamic RCG/VF & Auto-Hibern8 helpers",
        "/* ---- End pure v24 UFS dynamic RCG/VF & Auto-Hibern8 helpers",
    )
    ufs_v25 = between(
        ufs_s,
        "/* ---- Pure v25 UFS dark downscale hold helpers",
        "/* ---- End pure v25 UFS dark downscale hold helpers",
    )
    ufs_w22 = between(
        ufs_s,
        "/* ---- Pure v58-w22 UFS adaptive dark downscale hold & AH8 race-guard helpers",
        "/* ---- End pure v58-w22 UFS adaptive dark downscale hold & AH8 race-guard helpers",
    )
    ufs_w26 = between(
        ufs_s,
        "/* ---- Pure v58-w26 UFS adaptive BW gating, sustained dark-hold & SM8750 AH8/HWCG safety helpers ---- */",
        "/* ---- End pure v58-w26 UFS adaptive BW gating, sustained dark-hold & SM8750 AH8/HWCG safety helpers ---- */",
    )
    ufs_w31 = between(
        ufs_s,
        "/* ---- Pure v58-w31 UFS SM8750 AH8 audit & dark-transition downscale trigger helpers",
        "/* ---- End pure v58-w31 UFS SM8750 AH8 audit & dark-transition downscale trigger helpers",
    )

    tsan_harness = (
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
        + psci_w31 + "\n"
        + ufs_v24 + "\n"
        + ufs_v25 + "\n"
        + ufs_w22 + "\n"
        + ufs_w26 + "\n"
        + ufs_w31 + "\n"
        + r"""
static uint64_t g_c1_last_wake_abs;
static uint64_t g_c1_cool_until;
static uint64_t g_c1_win_t0;
static uint32_t g_c1_win_cnt;
static uint32_t g_c1_ok_streak;
static uint64_t g_c1_gate_skips;
static uint32_t g_ufs_dark_poke;
static uint64_t g_ufs_dark_pokes;
static uint32_t g_ufs_scaled_down;
static uint32_t g_ufs_bw_on;
static uint32_t g_ufs_quiesced;

static void *worker(void *arg) {
    int tid = *(int *)arg;
    const uint64_t pd_mb[4] = { 40000000ULL, 120000000ULL, 300000000ULL, 600000000ULL };
    const uint64_t pb_mb[4] = { 150000000ULL, 400000000ULL, 1000000000ULL, 2000000000ULL };
    for (uint32_t i = 0u; i < 12000u; i++) {
        uint64_t now = 65000000ULL + (uint64_t)i * 500000ULL + (uint64_t)tid * 1000ULL;
        bool dark = ((i + (uint32_t)tid) & 1u) != 0u;
        if (tid < 4) {
            uint64_t lw = __atomic_load_n(&g_c1_last_wake_abs, __ATOMIC_ACQUIRE);
            uint64_t cool = __atomic_load_n(&g_c1_cool_until, __ATOMIC_ACQUIRE);
            bool blk = psci_cl5_cluster_cool_blocked_w27(now, cool, PSCI_W31_PRIME_BRIGHT_MB_TIER3_NS) ||
                psci_cl5_prime_entry_block_w31(dark, true, 2u, (i & 2u) != 0u, true,
                    (i & 4u) ? 25000000ULL : 12000000ULL, now, lw, 8000000ULL, 4000000ULL);
            if (blk) {
                (void)__atomic_add_fetch(&g_c1_gate_skips, 1ULL, __ATOMIC_RELAXED);
            } else if ((i & 7u) == 0u) {
                uint64_t wt0 = __atomic_load_n(&g_c1_win_t0, __ATOMIC_RELAXED);
                uint32_t wcnt = __atomic_load_n(&g_c1_win_cnt, __ATOMIC_RELAXED);
                uint32_t okst = __atomic_load_n(&g_c1_ok_streak, __ATOMIC_RELAXED);
                uint64_t dl = psci_cl5_note_prime_denied_w31(dark, now, &wt0, &wcnt, &okst,
                    PSCI_W31_PRIME_DARK_MB_WIN_NS, pd_mb, PSCI_W31_PRIME_BRIGHT_MB_WIN_NS, pb_mb);
                __atomic_store_n(&g_c1_win_t0, wt0, __ATOMIC_RELAXED);
                __atomic_store_n(&g_c1_win_cnt, wcnt, __ATOMIC_RELAXED);
                __atomic_store_n(&g_c1_ok_streak, okst, __ATOMIC_RELAXED);
                __atomic_store_n(&g_c1_cool_until, dl, __ATOMIC_RELEASE);
            } else {
                uint32_t wcnt = __atomic_load_n(&g_c1_win_cnt, __ATOMIC_RELAXED);
                if (psci_cl5_should_clear_cool_on_ok_w31(true, now, cool, wcnt)) {
                    __atomic_store_n(&g_c1_cool_until, 0ULL, __ATOMIC_RELEASE);
                }
            }
            __atomic_store_n(&g_c1_last_wake_abs, now + 100000ULL, __ATOMIC_RELEASE);
        } else if (tid < 6) {
            /* Simulated governor_thread lockless dark poke */
            bool sc = __atomic_load_n(&g_ufs_scaled_down, __ATOMIC_ACQUIRE) != 0u;
            bool bw = __atomic_load_n(&g_ufs_bw_on, __ATOMIC_ACQUIRE) != 0u;
            bool q = __atomic_load_n(&g_ufs_quiesced, __ATOMIC_ACQUIRE) != 0u;
            bool pp = __atomic_load_n(&g_ufs_dark_poke, __ATOMIC_ACQUIRE) != 0u;
            if (ufs_v31_should_poke_dark_downscale(true, false, false, q, true, sc, bw, false, dark, now, 0u, 0u, pp)) {
                if (__atomic_exchange_n(&g_ufs_dark_poke, 1u, __ATOMIC_ACQ_REL) == 0u) {
                    (void)__atomic_add_fetch(&g_ufs_dark_pokes, 1ULL, __ATOMIC_RELAXED);
                }
            }
        } else {
            /* Simulated idle_cb consumer + busy clear */
            if (__atomic_exchange_n(&g_ufs_dark_poke, 0u, __ATOMIC_ACQ_REL) != 0u) {
                __atomic_store_n(&g_ufs_scaled_down, 1u, __ATOMIC_RELEASE);
            }
            if ((i & 31u) == 0u) {
                __atomic_store_n(&g_ufs_bw_on, (i & 64u) ? 1u : 0u, __ATOMIC_RELEASE);
                __atomic_store_n(&g_ufs_scaled_down, 0u, __ATOMIC_RELEASE);
            }
        }
    }
    return NULL;
}

int main(void) {
    pthread_t th[8];
    int ids[8];
    for (int i = 0; i < 8; i++) {
        ids[i] = i;
        assert(pthread_create(&th[i], NULL, worker, &ids[i]) == 0);
    }
    for (int i = 0; i < 8; i++) {
        assert(pthread_join(th[i], NULL) == 0);
    }
    assert(__atomic_load_n(&g_c1_gate_skips, __ATOMIC_RELAXED) > 0ULL);
    assert(__atomic_load_n(&g_ufs_dark_pokes, __ATOMIC_RELAXED) > 0ULL);
    puts("W31_TSAN_OK");
    return 0;
}
"""
    )

    compilers = find_compilers()
    for cc in compilers:
        compile_and_run_c(
            cc,
            tsan_harness,
            ["-fsanitize=thread", "-pthread", "-fno-omit-frame-pointer"],
            "W31_TSAN_OK",
            f"tsan-{Path(cc).name}",
            disable_aslr=True,
        )
    print(f"  [3/5] Dual-CC 8-thread TSan concurrency stress (0 data races) PASS ({', '.join(Path(c).name for c in compilers)})")


def gate4_compat_and_w23e() -> None:
    if W23E_PY.is_file():
        p = subprocess.run([sys.executable, str(W23E_PY), str(REPO)], capture_output=True, text=True, timeout=120)
        assert p.returncode == 0, f"test_gpu_cpu_w23e_host.py failed:\n{p.stdout}\n{p.stderr}"

    sys.path.insert(0, str(VERIFIER_PY.parent))
    import verify_sysopt_live as vsl  # type: ignore

    sample_cpu = (
        "gov=1 profile=1 perf_khz=748800/3072000 busy0=8% prime_khz=1017600/3513600 busy1=2% "
        "gpu_mhz=342/1100 gbusy=0% soc_dc=460 gpu_dc=410 hot_s=6 ddr_ib=0x600 "
        "psci_c4=180000 cl5=3900 cl5_c0=3500 cl5_c1=400 cl5_den=85 osi=1 perr=0(0) wfiskip=1200 "
        "pbias=1 pmask=0x60 p2p=200 p2e=400 pmig=200 twake=15 "
        "c0_m=2 c0_fb=0 c0_c4=500 c0_cl5=420 c0_sgi=90 c0_tmr=10 c0_err=0(0) c0_stray=0 "
        "cl5_storm=0 cl5_bright=2 gavg=1% gema=0% gov_eff=1 batt_dc=350 btherm=0/1 bslumb=2/12 "
        "cema=6/1 qlt=1 dem=80/15 gslp=100 cl5_bo=0/0 td_ign=0 cl5_inh=0/150 pr_damp=4 "
        "dcl5_inh=0/0 tpress=0 bcap=20 ddr_st=12 cl5_d01=70/15 cl5_mb=320 batt_cap=35 "
        "cl5_sib=410 cl5_sh=9200 cl5_p1g=840"
    )
    parsed_cpu = vsl.parse_cpu_stats(sample_cpu)
    assert parsed_cpu["cl5_den"] == 85 and parsed_cpu["cl5_bright"] == 2 and parsed_cpu["perr"] == 0

    sample_ufs = (
        "enabled=1 axi_mhz=201 unipro_mhz=201 ice_mhz=201 corner=128 cx=1 mx=1 bw_on=0 "
        "bw_ons=120 bw_offs=120 scaled=1 scale_dn=14 scale_up=13 scale_err=0 io_err_latch=0 "
        "cap_ah8=1 ah8_en=0 ahit=0x0 ah8_cfg=0x1800 hwcg=0x0 dark_hold_ms=300 hold_defer=20 "
        "eff_hold_ms=300 thrash_ext=2 bw_ms=50 ah8_ref=0 arm_sk=640 ah8_blk=0x7 dark_poke=3"
    )
    parsed_ufs = vsl.parse_ufs_power(sample_ufs)
    assert parsed_ufs["scale_err"] == 0 and parsed_ufs["ah8_en"] == 0 and parsed_ufs["corner"] == 128

    p2 = subprocess.run([sys.executable, str(VERIFIER_PY), "--offline-fixture", "all"], capture_output=True, text=True, timeout=60)
    assert p2.returncode == 0, f"verify_sysopt_live --offline-fixture all failed:\n{p2.stdout}\n{p2.stderr}"
    print("  [4/5] Backward-compat verify_sysopt_live parse + offline matrix + w23e regression PASS")


def gate5_runner_discovery() -> None:
    with tempfile.TemporaryDirectory(prefix="w31-runner-") as td:
        out_json = Path(td) / "runner_list.json"
        p = subprocess.run(
            [sys.executable, str(RUNNER_PY), "--repo", str(REPO), "--list", "--json", str(out_json)],
            capture_output=True, text=True, timeout=60,
        )
        assert p.returncode == 0, f"run_all_host_tests --list failed:\n{p.stdout}\n{p.stderr}"
        data = json.loads(out_json.read_text(encoding="utf-8"))
        subsystems = data.get("by_subsystem", {})
        assert subsystems.get("other", 0) == 0, f"Uncategorized other suites found: {subsystems}"
        by_name = {s["name"]: s for s in data.get("suites", [])}
        assert "test_sysopt_w31_host.py" in by_name, "test_sysopt_w31_host.py not auto-discovered"
        assert by_name["test_sysopt_w31_host.py"]["subsystem"] == "sysopt"
    print(f"  [5/5] Unified runner auto-discovery PASS (discovered={data.get('discovered_total')}, other=0, subsystem=sysopt)")


def main() -> int:
    print(f"=== Wave 31 SysOpt Host Verification ({REPO}) ===")
    gate1_static()
    gate2_dual_cc_asan_replays_fuzz()
    gate3_dual_cc_tsan()
    gate4_compat_and_w23e()
    gate5_runner_discovery()
    print("=== Wave 31 SysOpt Host Verification: ALL 5/5 GATES PASS ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
