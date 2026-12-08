#!/usr/bin/env python3
"""Wave 26 Host Regression Suite: SM8750 UFS AH8/HWCG Fail-Closed Gate, Adaptive BW/Dark-Hold Anti-Thrash & Smooth DDR IB Tiering.

Targets real silicon findings from v58-wave17b hw.nx789j_ufs_power & DDR dynamic floor:
  - hwcg=0x0, ah8_cfg=0x1800, boot_ahit=0x0 -> ufs_ah8 stays strictly 0 by default AND even
    explicit ufs_ah8=1 fails closed when hwcg!=0x7 or scale_err/io_err_latch!=0.
  - 3 min bw_ons=190 / bw_offs=190 (50 ms fixed gating) & scale_dn=31 / scale_up=30 (thrash_ext=9)
    -> bright adaptive BW gating (100/200/300 ms, dark stays 50 ms) + tier-3 2000 ms dark hold
    with 5 s journal burst detection & 15 s quiet reset.
  - Smooth DDR IB stepping: absorbs 1-tick non-touch GPU blips at 0x600, adds intermediate 0x1000
    step on bright 0x2000->0x600 drop, and adds 100 ms screen-off fadeout (0x2000->0x600->0x200).

Gates:
  [1/4] Static hygiene (pure LF CR=0, FP_ARITH=0, 0 new boot-args, ah8_arg=0u preserved)
  [2/4] Dual-compiler (clang + gcc) ASan+UBSan UFS AH8/HWCG + BW/dark-hold + DDR IB replay
  [3/4] Dual-compiler (clang + gcc) TSan concurrency stress (setarch -R)
  [4/4] Unified runner discovery & classification (sysopt, other=0)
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
UFSHC_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufshc.c"
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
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
    with tempfile.TemporaryDirectory(prefix=f"w26-{tag}-") as td:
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
    for p in (UFSHC_C, CPU_C, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CRLF detected in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"
        raw.decode("utf-8")

    ufs_s = UFSHC_C.read_text(encoding="utf-8")
    cpu_s = CPU_C.read_text(encoding="utf-8")

    ufs_w26 = between(
        ufs_s,
        "/* ---- Pure v58-w26 UFS adaptive BW gating, sustained dark-hold & SM8750 AH8/HWCG safety helpers ---- */",
        "/* ---- End pure v58-w26 UFS adaptive BW gating, sustained dark-hold & SM8750 AH8/HWCG safety helpers ---- */",
    )
    assert_no_fp_tokens(ufs_w26, "redwood_ufshc.c Wave-26 pure block")
    assert "PE_parse_boot_argn" not in strip_c_comments(ufs_w26)

    cpu_w26 = between(
        cpu_s,
        "/* ---- Pure v58-w26 smooth light-load & dark-screen DDR IB tiering helpers",
        "/* ---- End pure v58-w26 smooth light-load & dark-screen DDR IB tiering helpers",
    )
    assert_no_fp_tokens(cpu_w26, "hakios_dada_cpu.c Wave-26 pure block")
    assert "PE_parse_boot_argn" not in strip_c_comments(cpu_w26)

    ufs_nc = strip_c_comments(ufs_s)
    assert "ah8_arg = 0u" in ufs_nc, "AH8 MUST remain default=0 on SM8750"
    assert "ufs_v26_ah8_hwcg_safe(" in ufs_nc
    assert "ufs_v26_dark_hold_ms(" in ufs_nc
    assert "ufshc_v26_bw_gating_delay_ms" in ufs_nc
    assert "ufshc_v26_on_bw_on_locked" in ufs_nc
    assert "bw_ms=%u ah8_ref=%u" in ufs_s

    cpu_nc = strip_c_comments(cpu_s)
    assert "dada_ddr_smooth_target_ib_w26(" in cpu_nc
    assert "dada_ddr_step_down_ib_w26(" in cpu_nc
    assert "ddr_st=%llu" in cpu_s

    print("  [1/4] Static hygiene, pure LF (CR=0), FP_ARITH=0, ah8=0 default & 0 new boot-args PASS")


def gate2_dual_cc_asan() -> None:
    ufs_s = UFSHC_C.read_text(encoding="utf-8")
    cpu_s = CPU_C.read_text(encoding="utf-8")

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
    cpu_w26 = between(
        cpu_s,
        "/* ---- Pure v58-w26 smooth light-load & dark-screen DDR IB tiering helpers",
        "/* ---- End pure v58-w26 smooth light-load & dark-screen DDR IB tiering helpers",
    )

    harness = (
        r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
"""
        + ufs_v24 + "\n"
        + ufs_v25 + "\n"
        + ufs_w22 + "\n"
        + ufs_w26 + "\n"
        + cpu_w26 + "\n"
        + r"""
static void test_ah8_hwcg_fail_closed(void) {
    /* Live NX789J silicon reports hwcg=0x0 -> MUST fail closed even if ufs_ah8=1! */
    assert(!ufs_v26_ah8_hwcg_safe(0x0u, 0u, 0u));
    assert(!ufs_v26_ah8_hwcg_safe(0x1u, 0u, 0u));
    assert(!ufs_v26_ah8_hwcg_safe(0x3u, 0u, 0u));
    assert(!ufs_v26_ah8_hwcg_safe(0x6u, 0u, 0u));
    /* Prior scale or IO error -> MUST fail closed even with hwcg==0x7 */
    assert(!ufs_v26_ah8_hwcg_safe(0x7u, 1u, 0u));
    assert(!ufs_v26_ah8_hwcg_safe(0x7u, 0u, 1u));
    assert(ufs_v26_ah8_hwcg_safe(0x7u, 0u, 0u));
}

static void test_ufs_bw_gating_and_dark_hold_replay(void) {
    /* 1. Bright adaptive BW gating (100 -> 200 -> 300 ms) vs Dark fast 50 ms retirement */
    assert(ufs_v26_bw_gating_delay_ms(true,  0ull, 0u) == 50u);
    assert(ufs_v26_bw_gating_delay_ms(true,  0ull, 1u) == 50u);
    assert(ufs_v26_bw_gating_delay_ms(true,  0ull, 2u) == 100u);
    assert(ufs_v26_bw_gating_delay_ms(false, 0ull, 0u) == 100u);
    assert(ufs_v26_bw_gating_delay_ms(false, 0ull, 1u) == 200u);
    assert(ufs_v26_bw_gating_delay_ms(false, 0ull, 3u) == 300u);
    /* >=2 s quiet resets streak back to base */
    assert(ufs_v26_bw_gating_delay_ms(false, UFS_W26_BW_QUIET_RESET_US, 4u) == 100u);
    assert(ufs_v26_bw_gating_delay_ms(true,  UFS_W26_BW_QUIET_RESET_US, 4u) == 50u);

    /* Replay 180 s bright boot/app-launch UFS page bursts spaced 70..160 ms apart:
     * Compare fixed 50 ms gating vs Wave 26 adaptive gating (100->200->300 ms) */
    uint64_t now_us = 1000000ull;
    uint64_t last_on = 0ull;
    uint32_t streak = 0u;
    uint32_t flaps_50 = 0u, flaps_w26 = 0u;
    const uint64_t gaps_ms[6] = { 70, 90, 120, 80, 160, 2500 };
    for (int cl = 0; cl < 40; cl++) {
        for (int k = 0; k < 6; k++) {
            uint64_t gap_us = gaps_ms[k] * 1000ull;
            if (gap_us >= 50000ull) {
                flaps_50++;
            }
            uint64_t since = (last_on != 0ull && now_us >= last_on) ? (now_us - last_on) : UFS_W26_BW_QUIET_RESET_US;
            uint32_t gate = ufs_v26_bw_gating_delay_ms(false, since, streak);
            if (gap_us >= (uint64_t)gate * 1000ull) {
                flaps_w26++;
                ufs_v26_note_bw_on(now_us + gap_us, &last_on, &streak);
            }
            now_us += gap_us + 2000ull;
        }
    }
    /* Cuts 6-BCM RPMh vote flaps by >=60% during bursty bright I/O */
    assert(flaps_50 == 240u);
    assert(flaps_w26 * 100u <= flaps_50 * 40u);

    /* 2. Wave 26 dark hold extension: base=0 stays 0; streak>=3 extends 1000->2000 ms; >=15 s quiet resets */
    assert(ufs_v26_dark_hold_ms(0u, 0u, 500000ull, 4u) == 0u);
    assert(ufs_v26_dark_hold_ms(300u, 300u, 500000ull, 0u) == 300u);
    assert(ufs_v26_dark_hold_ms(300u, 1000u, 500000ull, 2u) == 1000u);
    assert(ufs_v26_dark_hold_ms(300u, 1000u, 500000ull, 3u) == 2000u);
    assert(ufs_v26_dark_hold_ms(300u, 1000u, UFS_W26_DARK_THRASH_QUIET_US, 4u) == 300u);

    /* Replay iOS dark daemon 1.5 s journal flush burst (30 writes * 1.5 s, followed by 60 s quiet):
     * Wave 22 (1 s cap) flaps 30 times; Wave 26 (2 s tier-3 + 5 s detect + hold-cancel refresh)
     * cuts >=83% and also verifies 3 s spacing escalation + bright wakeup streak clear! */
    uint64_t t_us = UFS_V24_BOOT_GRACE_US;
    uint64_t lup22 = 0ull, lup26 = 0ull;
    uint32_t s22 = 0u, s26 = 0u;
    uint32_t dn22 = 0u, dn26 = 0u;
    bool sc22 = true, sc26 = true;
    bool hp26 = false;
    for (int i = 0; i < 30; i++) {
        uint64_t gap = (i == 29) ? 60000000ull : 1500000ull;
        if (sc22) {
            sc22 = false;
            (void)ufs_v24_note_dark_upscale_w22(300u, t_us, &lup22, &s22);
        }
        if (hp26) {
            hp26 = false;
            ufs_v26_on_dark_hold_cancel(true, true, t_us, &lup26, &s26);
        }
        if (sc26) {
            sc26 = false;
            (void)ufs_v26_note_dark_upscale(300u, t_us, &lup26, &s26);
        }
        uint64_t su22 = (lup22 != 0ull) ? (t_us - lup22) : UFS_V24_DARK_HOLD_QUIET_RESET_US;
        uint64_t su26 = (lup26 != 0ull) ? (t_us - lup26) : UFS_V24_DARK_HOLD_QUIET_RESET_US;
        uint32_t h22 = ufs_v24_adaptive_hold_ms_w22(300u, su22, &s22);
        uint32_t w22_for_26 = ufs_v24_adaptive_hold_ms_w22(300u, su26, &s26);
        uint32_t h26 = ufs_v26_dark_hold_ms(300u, w22_for_26, su26, s26);
        if (gap >= (uint64_t)h22 * 1000ull) { sc22 = true; dn22++; }
        if (gap >= (uint64_t)h26 * 1000ull) { sc26 = true; dn26++; }
        else { hp26 = true; }
        t_us += gap + 2000ull;
    }
    assert(dn22 == 30u);
    assert(dn26 == 4u); /* 30 -> 4 (-86.7%) on 45 s dark 1.5 s burst while ending cleanly in SVS! */
    assert(sc26 == true);

    /* Verify 3.0 s spacing (between 2 s W22 window and 5 s W26 window) still escalates streak -> 3,
     * and bright wakeup clears streak immediately. */
    uint64_t lup3 = 0ull;
    uint32_t s3 = 0u;
    uint64_t t3 = UFS_V24_BOOT_GRACE_US;
    assert(!ufs_v26_note_dark_upscale(300u, t3, &lup3, &s3) && s3 == 0u);
    t3 += 3000000ull; assert(ufs_v26_note_dark_upscale(300u, t3, &lup3, &s3) && s3 == 1u);
    t3 += 3000000ull; assert(ufs_v26_note_dark_upscale(300u, t3, &lup3, &s3) && s3 == 2u);
    t3 += 3000000ull; assert(ufs_v26_note_dark_upscale(300u, t3, &lup3, &s3) && s3 == 3u);
    ufs_v26_on_dark_hold_cancel(true, false, t3 + 100000ull, &lup3, &s3);
    assert(s3 == 0u);
}

static void test_smooth_ddr_ib_tiering(void) {
    const uint32_t ACT = 0x2000u, MID = 0x1000u, IDLE = 0x600u, DARK = 0x200u;

    /* 1. Absorb 1-tick raw gpu_busy blip at 0x600 when gpu_ema < 80 and CPU is light */
    assert(dada_ddr_smooth_target_ib_w26(1, false, false, 0u, IDLE, MID, 40u, 960000u, 300000u, 1017600u, 100000u, ACT, IDLE) == IDLE);
    /* Genuine sustained GPU (ema >= 80), active touch, camera, or high CPU immediately climbs to MID/ACT */
    assert(dada_ddr_smooth_target_ib_w26(1, false, false, 0u, IDLE, MID, 80u, 960000u, 300000u, 1017600u, 100000u, ACT, IDLE) == MID);
    assert(dada_ddr_smooth_target_ib_w26(1, false, false, 2u, IDLE, MID, 0u,  960000u, 300000u, 1017600u, 100000u, ACT, IDLE) == MID);
    assert(dada_ddr_smooth_target_ib_w26(1, false, true,  0u, IDLE, MID, 0u,  960000u, 300000u, 1017600u, 100000u, ACT, IDLE) == MID);
    assert(dada_ddr_smooth_target_ib_w26(1, false, false, 0u, IDLE, MID, 0u, 1785600u, 300000u, 1017600u, 100000u, ACT, IDLE) == MID);
    assert(dada_ddr_smooth_target_ib_w26(0, false, false, 0u, IDLE, MID, 0u,  960000u, 300000u, 1017600u, 100000u, ACT, IDLE) == MID);

    /* 2. Upward scaling is ALWAYS instant (zero latency) */
    assert(dada_ddr_step_down_ib_w26(1, false, 0u, IDLE, ACT, ACT, IDLE, DARK) == ACT);
    assert(dada_ddr_step_down_ib_w26(1, false, 0u, DARK, ACT, ACT, IDLE, DARK) == ACT);

    /* 3. Bright downward stepping: 0x2000 -> 0x1000 -> 0x600 (no 3.3x cliff!) */
    uint32_t cur = ACT;
    cur = dada_ddr_step_down_ib_w26(1, false, 0u, cur, IDLE, ACT, IDLE, DARK);
    assert(cur == MID);
    cur = dada_ddr_step_down_ib_w26(1, false, 0u, cur, IDLE, ACT, IDLE, DARK);
    assert(cur == IDLE);

    /* 4. Dark screen-off fadeout: ticks 0..4 (100 ms) step 0x2000 -> 0x600; tick >=5 drops to 0x200 */
    assert(dada_ddr_step_down_ib_w26(1, true, 1u, ACT,  DARK, ACT, IDLE, DARK) == IDLE);
    assert(dada_ddr_step_down_ib_w26(1, true, 4u, ACT,  DARK, ACT, IDLE, DARK) == IDLE);
    assert(dada_ddr_step_down_ib_w26(1, true, 5u, IDLE, DARK, ACT, IDLE, DARK) == DARK);
    assert(dada_ddr_step_down_ib_w26(1, true, 5u, ACT,  DARK, ACT, IDLE, DARK) == DARK);
    /* Legacy eff=0 drops directly */
    assert(dada_ddr_step_down_ib_w26(0, false, 0u, ACT, IDLE, ACT, IDLE, DARK) == IDLE);
}

int main(void) {
    test_ah8_hwcg_fail_closed();
    test_ufs_bw_gating_and_dark_hold_replay();
    test_smooth_ddr_ib_tiering();
    printf("W26_UFS_DDR_ASAN_PASS\n");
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
            "W26_UFS_DDR_ASAN_PASS",
            f"asan-{Path(cc).name}",
        )
    print(f"  [2/4] Wave 26 ASan+UBSan AH8/HWCG + UFS BW/dark-hold + DDR IB PASS ({', '.join(Path(c).name for c in compilers)})")


def gate3_dual_cc_tsan() -> None:
    ufs_s = UFSHC_C.read_text(encoding="utf-8")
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

    harness = (
        r"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
"""
        + ufs_v24 + "\n"
        + ufs_v25 + "\n"
        + ufs_w22 + "\n"
        + ufs_w26 + "\n"
        + r"""
static pthread_mutex_t g_pwr_mtx = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_last_bw_on = 0ull;
static uint32_t g_bw_streak = 0u;
static uint32_t g_last_gate = 50u;
static uint32_t g_done = 0u;

static void *worker_bw_on(void *arg) {
    (void)arg;
    for (uint64_t i = 1ull; i <= 8000ull; i++) {
        pthread_mutex_lock(&g_pwr_mtx);
        uint64_t lo = __atomic_load_n(&g_last_bw_on, __ATOMIC_RELAXED);
        uint32_t st = __atomic_load_n(&g_bw_streak, __ATOMIC_RELAXED);
        ufs_v26_note_bw_on(i * 100000ull, &lo, &st);
        __atomic_store_n(&g_last_bw_on, lo, __ATOMIC_RELEASE);
        __atomic_store_n(&g_bw_streak, st, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&g_pwr_mtx);
    }
    __atomic_store_n(&g_done, 1u, __ATOMIC_RELEASE);
    return NULL;
}

static void *worker_sched_idle(void *arg) {
    (void)arg;
    while (!__atomic_load_n(&g_done, __ATOMIC_ACQUIRE)) {
        uint64_t lo = __atomic_load_n(&g_last_bw_on, __ATOMIC_ACQUIRE);
        uint32_t st = __atomic_load_n(&g_bw_streak, __ATOMIC_ACQUIRE);
        uint32_t ms = ufs_v26_bw_gating_delay_ms((lo & 1ull) != 0ull, 100000ull, st);
        assert(ms >= 50u && ms <= 300u);
        __atomic_store_n(&g_last_gate, ms, __ATOMIC_RELAXED);
    }
    return NULL;
}

int main(void) {
    pthread_t t1, t2, t3;
    assert(pthread_create(&t1, NULL, worker_bw_on, NULL) == 0);
    assert(pthread_create(&t2, NULL, worker_sched_idle, NULL) == 0);
    assert(pthread_create(&t3, NULL, worker_sched_idle, NULL) == 0);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    pthread_join(t3, NULL);
    printf("W26_TSAN_CONCURRENCY_PASS\n");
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
            "W26_TSAN_CONCURRENCY_PASS",
            f"tsan-{Path(cc).name}",
            disable_aslr=True,
        )
    print(f"  [3/4] Dual-compiler TSan concurrency stress PASS ({', '.join(Path(c).name for c in compilers)})")


def gate4_runner_classification() -> None:
    with tempfile.TemporaryDirectory(prefix="w26-runner-") as td:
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
        assert "test_sysopt_w26_host.py" in by_name
        assert by_name["test_sysopt_w26_host.py"]["subsystem"] == "sysopt"
    print(
        f"  [4/4] Unified runner discovery & classification PASS (discovered={full_d['discovered_total']}, "
        f"fast={fast_d['selected_total']}, other=0)"
    )


def main() -> int:
    print(f"=== NX789J Wave 26 UFS AH8/HWCG + Adaptive Gating + Smooth DDR IB Suite (repo={REPO}) ===")
    gate1_static()
    gate2_dual_cc_asan()
    gate3_dual_cc_tsan()
    gate4_runner_classification()
    print("=== ALL WAVE 26 SYSOPT GATES PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
