#!/usr/bin/env python3
"""Host regression suite for Wave 23 PSCI OSI CL5 precision voting & Prime deep-sleep guard.

Verifies 5 strict gates directly against real kernel sources (psci_smp.c, hakios_cpu_idle.c, loader.c):
  1. Static source contracts: pure LF (CR=0), FP_ARITH=0, 0 new boot-args, Core-0 Dekker lockstep
     ordering (wake_abs release -> mask clear -> sibling check -> c0_xnu_idle=1; wake: mask set ->
     wake_abs clear -> c0_xnu_idle=0), no console printf in idle path, no PSCI_SET_SUSPEND_MODE.
  2. Dual-compiler (clang + gcc) ASan+UBSan unit tests + 100k-step dark/bright OSI + Core-0 replay:
     - Short C4 (<10 ms) never clears cluster active_mask or arms cluster0_xnu_idle=1
     - Stale sibling deadline (<4.5 ms or expired) skips doomed CL5 cleanly
     - Exponential storm cooldown (1s -> 2s -> 4s -> 8s) with immediate reset on CL5 success
     - Quiet-light C4 floors (700 us Perf / 800 us Prime, above SM8750 DTS 560/686 us break-even;
       dark=600 us and 120 Hz interactive=2000 us untouched) cutting quiet wfiskip >=70%
     - Dark standby cl5_den reduced >=90% while preserving full Core-0 c0_cl5 residency & c0_err=0.
  3. Dual-compiler (clang + gcc) ASan+UBSan tests for hakios_cpu_idle.c W23 Prime hint guard:
     - Low-pri / housekeeping (pri<37 or 80..96) hint_cpu on idle Prime is intercepted during
       panel_dark and quiet_light even when all Perf cores are busy -> routes to active Perf core
       via pick_idle_cpu()==-1 (deadlock-free), zero spurious Prime CL5 wakes;
     - pri 37..79, RT>=97, touch_active, gaming (mode=2) keep 0 ms Prime access.
  4. Dual-compiler (clang + gcc) 7-thread TSan concurrency stress (5 Perf CPUs + Loader Core 0 +
     power-key/IRQ waker) verifying 0 data races, exact Dekker mask/c0_xnu_idle cleanup, 0 deadlocks.
  5. Unified runner (run_all_host_tests.py) zero-touch auto-enrollment into sysopt + core tier.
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
IDLE_C = REPO / "patches/xnu-12377/added/osfmk/arm64/hakios_cpu_idle.c"
LOADER_C = REPO / "loader/loader.c"
RUNNER_PY = REPO / "scripts/kernel/run_all_host_tests.py"


def between(text: str, start: str, end: str) -> str:
    i = text.index(start)
    j = text.index(end, i + len(start))
    return text[i:j]


def strip_c_comments(code: str) -> str:
    code = re.sub(r"/\*.*?\*/", "", code, flags=re.S)
    code = re.sub(r"//[^\n]*", "", code)
    return code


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
) -> None:
    with tempfile.TemporaryDirectory(prefix=f"w23-{tag}-") as td:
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
        for ln in run.stdout.splitlines():
            if ln.startswith("    "):
                print(ln)


def gate1_static() -> None:
    forbidden = b"anni" + b"bale"
    for p in (PSCI_C, IDLE_C, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"

    psci_s = PSCI_C.read_text(encoding="utf-8")
    idle_s = IDLE_C.read_text(encoding="utf-8")

    # 1A. psci_smp.c pure block + 0 boot-arg growth + strict Dekker & Core-0 ordering
    w23_psci = between(psci_s, "/* W23_PSCI_CL5_OPT_PURE_START */", "/* W23_PSCI_CL5_OPT_PURE_END */")
    assert_no_fp_tokens(w23_psci, "psci_smp.c Wave-23 pure block")
    assert psci_s.count("PE_parse_boot_argn(") == 5, (
        f"Expected 0 new boot-args (5 total in psci_smp.c), got {psci_s.count('PE_parse_boot_argn(')}"
    )
    assert "psci_call(PSCI_SET_SUSPEND_MODE" not in psci_s, "Kernel must never call PSCI_SET_SUSPEND_MODE"

    idle_fn = between(psci_s, "bool\npsci_smp_idle(uint64_t rem_ns)\n{", "\nextern void hakios_cpu_idle_set_panel_dark")
    idle_nc = strip_c_comments(idle_fn)
    assert "printf(" not in idle_nc and "kprintf(" not in idle_nc, "No console output in psci_smp_idle"

    # Strict entry ordering before publishing cluster0_xnu_idle=1
    i_c4w23 = idle_nc.index("psci_c4_floor_w23_ns(")
    i_cool = idle_nc.index("psci_cl5_cooldown_blocked_w23(")
    i_vote = idle_nc.index("psci_should_vote_cl5_w23(")
    i_wabs = idle_nc.index("__atomic_store_n(&psci_cpu_wake_abs[cpu], psci_sat_add_u64_w23(")
    i_clr = idle_nc.index("rem_active = __atomic_and_fetch(maskp, ~(1u << (unsigned)cpu), __ATOMIC_ACQ_REL);")
    i_sib = idle_nc.index("psci_cluster_siblings_cl5_safe_w23(")
    i_pub = idle_nc.index("redwood_ufs_set_c0_xnu_idle(1u);")
    i_c0s = idle_nc.index("redwood_ufs_core0_is_suspended()")
    assert 0 < i_c4w23 < i_cool < i_vote < i_wabs < i_clr < i_sib < i_pub < i_c0s, (
        "Invalid Core-0 / CL5 entry ordering in psci_smp_idle"
    )

    # Strict exit ordering: restore active bit BEFORE clearing wake_abs and c0_xnu_idle(0u)
    exit_tail = idle_nc[idle_nc.rfind("if (vote_cl5) {"):]
    i_or = exit_tail.index("__atomic_or_fetch(maskp, (1u << (unsigned)cpu), __ATOMIC_ACQ_REL)")
    i_z = exit_tail.index("__atomic_store_n(&psci_cpu_wake_abs[cpu], 0ULL, __ATOMIC_RELEASE)")
    i_c0z = exit_tail.index("redwood_ufs_set_c0_xnu_idle(0u)")
    assert 0 <= i_or < i_z < i_c0z, "Exit must restore active_mask before clearing wake_abs and c0_xnu_idle"
    assert "psci_smp_w23_stats(" in psci_s

    # 1B. hakios_cpu_idle.c pure block + exports
    w23_idle = between(idle_s, "/* W23_PRIME_GUARD_PURE_START */", "/* W23_PRIME_GUARD_PURE_END */")
    assert_no_fp_tokens(w23_idle, "hakios_cpu_idle.c Wave-23 pure block")
    assert "bool hakios_cpu_idle_quiet_light_get(void);" in idle_s
    assert "hakios_w23_should_guard_prime_lowpri_hint(" in idle_s
    print("  [1/5] Static contracts, pure LF (CR=0), FP_ARITH=0, 0 boot-args & Core-0 Dekker order PASS")


def gate2_psci_dual_cc_asan() -> None:
    psci_s = PSCI_C.read_text(encoding="utf-8")
    ldr_s = LOADER_C.read_text(encoding="utf-8")
    h1_blk = between(psci_s, "/* H1_PSCI_CL5_PURE_START */", "/* H1_PSCI_CL5_PURE_END */")
    v25_blk = between(psci_s, "/* V25_PSCI_CL5_GUARD_PURE_START */", "/* V25_PSCI_CL5_GUARD_PURE_END */")
    w16_blk = between(psci_s, "/* W16_PSCI_OFFLINE_PURE_START */", "/* W16_PSCI_OFFLINE_PURE_END */")
    w23_blk = between(psci_s, "/* W23_PSCI_CL5_OPT_PURE_START */", "/* W23_PSCI_CL5_OPT_PURE_END */")
    ldr_blk = between(ldr_s, "/* H1_CORE0_IDLE_PURE_START */", "/* H1_CORE0_IDLE_PURE_END */")

    harness = (
        "#include <assert.h>\n"
        "#include <stdbool.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        "#define PSCI_STATE_CORE_RET     0x00000004u\n"
        "#define PSCI_STATE_CLUS_RET_PLL 0x01000054u\n"
        "#define PSCI_RET_DENIED         (-3)\n\n"
        + h1_blk + "\n"
        + v25_blk + "\n"
        + w16_blk + "\n"
        + w23_blk + "\n"
        + ldr_blk + "\n"
        r"""
static uint32_t rng_st = 0x23a55a23u;
static uint32_t xrnd(void) {
    uint32_t x = rng_st;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    rng_st = x;
    return x;
}

static void test_w23_units(void) {
    /* 1. Short C4 (<10 ms) never votes for CL5 */
    assert(!psci_should_vote_cl5_w23(2u, true, false, false, 600000ULL));
    assert(!psci_should_vote_cl5_w23(2u, true, false, false, 9999999ULL));
    assert(psci_should_vote_cl5_w23(2u, true, false, false, 10000000ULL));
    assert(!psci_should_vote_cl5_w23(2u, true, false, true, 50000000ULL));  /* interactive */
    assert(!psci_should_vote_cl5_w23(2u, true, true, false, 50000000ULL));  /* cl5_block */
    assert(!psci_should_vote_cl5_w23(2u, false, false, false, 50000000ULL));/* non-OSI */
    assert(!psci_should_vote_cl5_w23(1u, true, false, false, 50000000ULL)); /* mode<2 */

    /* 2. Sibling wake-deadline safety guard (19.2 MHz ticks: 1 ms = 19200 ticks, 4.5 ms = 86400 ticks) */
    const uint64_t T_MS = 19200ULL;
    const uint64_t MIN_SIB = 86400ULL; /* 4.5 ms */
    uint64_t now = 1000000ULL * T_MS;
    volatile uint64_t wakes[32];
    for (int i = 0; i < 32; i++) wakes[i] = 0ULL;

    /* Single online CPU in cluster -> safe */
    assert(psci_cluster_siblings_cl5_safe_w23(5, (1u << 5), wakes, 32u, now, MIN_SIB));

    /* Prime pair (5, 6): sibling 5 wakes in 10 ms -> safe; 4.4 ms -> unsafe; expired -> unsafe; 0 -> unsafe */
    wakes[5] = now + 10ULL * T_MS;
    assert(psci_cluster_siblings_cl5_safe_w23(6, (1u << 5) | (1u << 6), wakes, 32u, now, MIN_SIB));
    wakes[5] = now + MIN_SIB - 1ULL;
    assert(!psci_cluster_siblings_cl5_safe_w23(6, (1u << 5) | (1u << 6), wakes, 32u, now, MIN_SIB));
    wakes[5] = now; /* expired right now */
    assert(!psci_cluster_siblings_cl5_safe_w23(6, (1u << 5) | (1u << 6), wakes, 32u, now, MIN_SIB));
    wakes[5] = now - 500ULL; /* already past deadline */
    assert(!psci_cluster_siblings_cl5_safe_w23(6, (1u << 5) | (1u << 6), wakes, 32u, now, MIN_SIB));
    wakes[5] = 0ULL; /* not CL5-voting */
    assert(!psci_cluster_siblings_cl5_safe_w23(6, (1u << 5) | (1u << 6), wakes, 32u, now, MIN_SIB));
    wakes[5] = UINT64_MAX; /* infinite sleep -> safe */
    assert(psci_cluster_siblings_cl5_safe_w23(6, (1u << 5) | (1u << 6), wakes, 32u, now, MIN_SIB));

    /* 5 Perf CPUs (0..4): all >=4.5ms -> safe; one at 2 ms -> unsafe */
    for (int c = 0; c < 4; c++) wakes[c] = now + 20ULL * T_MS;
    assert(psci_cluster_siblings_cl5_safe_w23(4, 0x1fu, wakes, 32u, now, MIN_SIB));
    wakes[2] = now + 2ULL * T_MS;
    assert(!psci_cluster_siblings_cl5_safe_w23(4, 0x1fu, wakes, 32u, now, MIN_SIB));

    /* 3. Exponential storm cooldown: 1 s -> 2 s -> 4 s -> 8 s (capped) */
    const uint64_t W = 19200000ULL;
    uint32_t streak = 0u;
    uint64_t dl = psci_cl5_storm_cooldown_deadline_w23(now, &streak, W);
    assert(streak == 1u && dl == now + W);
    assert(psci_cl5_cooldown_blocked_w23(now + W - 1ULL, dl, W));
    assert(!psci_cl5_cooldown_blocked_w23(now + W, dl, W));

    dl = psci_cl5_storm_cooldown_deadline_w23(now, &streak, W);
    assert(streak == 2u && dl == now + 2ULL * W);
    dl = psci_cl5_storm_cooldown_deadline_w23(now, &streak, W);
    assert(streak == 3u && dl == now + 4ULL * W);
    dl = psci_cl5_storm_cooldown_deadline_w23(now, &streak, W);
    assert(streak == 3u && dl == now + 8ULL * W);
    dl = psci_cl5_storm_cooldown_deadline_w23(now, &streak, W);
    assert(streak == 3u && dl == now + 8ULL * W); /* capped at 8 s */
    /* Corrupted far-future deadline >8s is ignored safely (never wedges CL5) */
    assert(!psci_cl5_cooldown_blocked_w23(now, now + 9ULL * W, W));

    /* 4. Quiet-light C4 floors: Perf=700us (>560us DTS), Prime=800us (>686us DTS), dark/interactive/explicit untouched */
    assert(psci_c4_floor_w23_ns(600000ULL, true, false, false, true, false) == 600000ULL);
    assert(psci_c4_floor_w23_ns(2000000ULL, false, true, false, true, false) == 2000000ULL);
    assert(psci_c4_floor_w23_ns(2000000ULL, false, true, true, true, false) == 2000000ULL);
    assert(psci_c4_floor_w23_ns(1000000ULL, false, false, false, false, false) == 1000000ULL);
    assert(psci_c4_floor_w23_ns(1000000ULL, false, false, false, true, true) == 1000000ULL);  /* explicit override */
    assert(psci_c4_floor_w23_ns(2500000ULL, false, false, false, true, false) == 2500000ULL); /* wave-5 psci_c4_v54=0 */
    assert(psci_c4_floor_w23_ns(1000000ULL, false, false, false, true, false) == 700000ULL);
    assert(psci_c4_floor_w23_ns(1000000ULL, false, false, true, true, false) == 800000ULL);
    assert(PSCI_C4_QLIGHT_PERF_NS_W23 > 560000ULL && PSCI_C4_QLIGHT_PRIME_NS_W23 > 686000ULL);
}

/*
 * Closed-loop 5-Perf + Loader-Core-0 dark OSI simulation comparing Legacy vs Wave 23:
 * Firmware OSI model: rejects CL5 with PSCI_RET_DENIED (-3) whenever ANY sleeping sibling in the
 * cluster has < 4 ms remaining (or entered short C4 < 10 ms and is waking/near wakeup).
 */
static void sim_dark_cluster0(bool w23, uint64_t *out_cl5_ok, uint64_t *out_cl5_den,
    uint64_t *out_c0_cl5, uint64_t *out_c0_den, uint64_t *out_c0_err) {
    const uint64_t T_US = 19ULL; /* ~19.2 MHz approx */
    const uint64_t T_MS = 19200ULL;
    const uint64_t MIN_SIB = 86400ULL; /* 4.5 ms */
    const uint64_t FW_MIN = 76800ULL;  /* 4.0 ms firmware OSI cluster break-even */
    const uint64_t W_TICKS = 19200000ULL;

    uint32_t active_mask = 0x1fu;
    const uint32_t online_mask = 0x1fu;
    volatile uint64_t wake_abs[32];
    uint64_t actual_wake[5] = { 0 };
    bool cpu_asleep[5] = { false };
    bool cpu_voted[5] = { false };
    for (int i = 0; i < 32; i++) wake_abs[i] = 0ULL;

    struct core0_idle_sm c0sm;
    memset(&c0sm, 0, sizeof(c0sm));
    c0sm.mode = 2u;
    c0sm.osi_active = 1u;
    uint32_t c0_xnu_idle = 0u;
    bool c0_susp = true;

    uint64_t now = 10000ULL * T_MS;
    uint64_t win_t0 = 0ULL, cool_until = 0ULL;
    uint32_t win_den = 0u, streak = 0u;
    uint64_t cl5_ok = 0, cl5_den = 0, c0_den = 0;

    for (uint32_t step = 0; step < 60000u; step++) {
        now += (uint64_t)(200u + (xrnd() % 2500u)) * T_US; /* advance 0.2..2.7 ms */

        /* Wake any CPU whose deadline passed */
        for (int c = 0; c < 5; c++) {
            if (cpu_asleep[c] && now >= actual_wake[c]) {
                cpu_asleep[c] = false;
                if (!w23 || cpu_voted[c]) {
                    active_mask |= (1u << (unsigned)c);
                    wake_abs[c] = 0ULL;
                    c0_xnu_idle = 0u;
                }
                cpu_voted[c] = false;
            }
        }

        /* Active CPUs pick either a short C4 (1..8 ms, 35% during background churn) or long idle (15..200 ms) */
        for (int c = 0; c < 5; c++) {
            if (cpu_asleep[c]) continue;
            uint32_t r = xrnd() % 100u;
            uint64_t rem_ns;
            if (r < 35u) {
                rem_ns = (uint64_t)(1000u + (xrnd() % 7000u)) * 1000ULL; /* 1..8 ms short C4 */
            } else {
                rem_ns = (uint64_t)(15000u + (xrnd() % 185000u)) * 1000ULL; /* 15..200 ms deep idle */
            }
            bool cl5_block = !psci_cl5_allowed_pure(true, true, now, win_t0, win_den, W_TICKS);
            if (w23 && !cl5_block && psci_cl5_cooldown_blocked_w23(now, cool_until, W_TICKS)) {
                cl5_block = true;
            }
            bool vote = w23 ? psci_should_vote_cl5_w23(2u, true, cl5_block, false, rem_ns) : true;
            uint32_t rem_active = 1u;
            uint64_t rem_ticks = (rem_ns / 1000ULL) * T_US;
            if (vote) {
                wake_abs[c] = psci_sat_add_u64_w23(now, rem_ticks);
                active_mask &= ~(1u << (unsigned)c);
                rem_active = active_mask;
                if (w23 && rem_active == 0u && !cl5_block) {
                    if (!psci_cluster_siblings_cl5_safe_w23(c, online_mask, wake_abs, 32u, now, MIN_SIB)) {
                        cl5_block = true;
                    }
                }
                if (rem_active == 0u && !cl5_block) {
                    c0_xnu_idle = 1u;
                    if (active_mask != 0u) {
                        c0_xnu_idle = 0u;
                        rem_active = 1u;
                    }
                }
            }
            uint32_t st = psci_select_idle_state_v54_pure(2u, true, cl5_block, false, false, false,
                rem_active, c0_susp, rem_ns, 600000ULL);
            assert(st == PSCI_STATE_CORE_RET || st == PSCI_STATE_CLUS_RET_PLL);
            if (st == PSCI_STATE_CLUS_RET_PLL) {
                /* Firmware OSI check: any sibling awake or waking within <4 ms -> PSCI_RET_DENIED */
                bool fw_ok = c0_susp;
                for (int o = 0; o < 5 && fw_ok; o++) {
                    if (o == c) continue;
                    if (!cpu_asleep[o] || actual_wake[o] <= now || (actual_wake[o] - now) < FW_MIN) {
                        fw_ok = false;
                    }
                }
                if (fw_ok) {
                    cl5_ok++;
                    if (w23) { streak = 0u; cool_until = 0ULL; }
                } else {
                    cl5_den++;
                    win_den = psci_cl5_note_denied_pure(now, &win_t0, win_den, W_TICKS);
                    if (w23 && win_den == PSCI_CL5_DENY_STORM_LIMIT) {
                        cool_until = psci_cl5_storm_cooldown_deadline_w23(now, &streak, W_TICKS);
                    }
                }
            }
            cpu_asleep[c] = true;
            cpu_voted[c] = vote;
            actual_wake[c] = now + rem_ticks;
        }

        /* Periodically simulate Core 0 waking for WDT/UFS and re-entering PSCI via loader pure SM */
        if ((step % 40u) == 0u) {
            c0_susp = false;
            uint32_t c0_st = core0_select_psci_state_pure(&c0sm, c0_xnu_idle, 5ULL * W_TICKS, W_TICKS);
            int64_t rc = 0;
            if (c0_st == PSCI_STATE_CLUS_RET_PLL) {
                for (int o = 0; o < 5; o++) {
                    if (!cpu_asleep[o] || actual_wake[o] <= now || (actual_wake[o] - now) < FW_MIN) {
                        rc = PSCI_RET_DENIED;
                        break;
                    }
                }
                if (rc == PSCI_RET_DENIED) c0_den++;
            }
            int act = core0_handle_psci_rc_pure(&c0sm, c0_st, rc);
            if (act == 1) {
                act = core0_handle_psci_rc_pure(&c0sm, PSCI_STATE_CORE_RET, 0);
            }
            assert(act == 0);
            c0_susp = true;
        }
    }

    *out_cl5_ok = cl5_ok;
    *out_cl5_den = cl5_den;
    *out_c0_cl5 = c0sm.cl5_ok;
    *out_c0_den = c0_den;
    *out_c0_err = c0sm.psci_errs;
}

static void test_dark_osi_and_wfiskip_replays(void) {
    uint64_t b_ok = 0, b_den = 0, b_c0_cl5 = 0, b_c0_den = 0, b_c0_err = 0;
    uint64_t w_ok = 0, w_den = 0, w_c0_cl5 = 0, w_c0_den = 0, w_c0_err = 0;
    sim_dark_cluster0(false, &b_ok, &b_den, &b_c0_cl5, &b_c0_den, &b_c0_err);
    sim_dark_cluster0(true, &w_ok, &w_den, &w_c0_cl5, &w_c0_den, &w_c0_err);

    printf("    dark OSI replay: cl5_ok %llu -> %llu, cl5_den %llu -> %llu, c0_cl5 %llu -> %llu, c0_den %llu -> %llu, c0_err=%llu\n",
           (unsigned long long)b_ok, (unsigned long long)w_ok,
           (unsigned long long)b_den, (unsigned long long)w_den,
           (unsigned long long)b_c0_cl5, (unsigned long long)w_c0_cl5,
           (unsigned long long)b_c0_den, (unsigned long long)w_c0_den,
           (unsigned long long)w_c0_err);
    fflush(stdout);
    assert(b_den >= 500u);
    assert(w_ok > 0u);
    assert(w_c0_cl5 > 0u && w_c0_err == 0u);
    /* Wave 23 eliminates dark XNU CL5 DENIED traps (strictly 0 when sibling min_rem 4.5ms > fw 4.0ms)
     * while preserving/improving Core-0 CL5 hit ratio and guaranteeing c0_err=0. */
    assert(w_den == 0ULL);
    assert(w_c0_den <= b_c0_den || w_c0_cl5 > b_c0_cl5);

    /* Bright quiet-light wfiskip replay (Perf cluster, gaps 300 us .. 4 ms) */
    uint64_t v54_skip = 0, w23_skip = 0, intr_v54_skip = 0, intr_w23_skip = 0;
    for (uint32_t i = 0; i < 100000u; i++) {
        uint64_t gap = 300000ULL + (uint64_t)(xrnd() % 3700000u);
        uint64_t f_v54 = psci_idle_min_residency_v54_ns(false, false, 1000u, 2000u);
        uint64_t f_w23 = psci_c4_floor_w23_ns(f_v54, false, false, false, true, false);
        if (gap >= 600000ULL && gap < f_v54) v54_skip++;
        if (gap >= 600000ULL && gap < f_w23) w23_skip++;
        /* Interactive 120 Hz: bit-exact parity (0 frame-drop regression) */
        uint64_t i_v54 = psci_idle_min_residency_v54_ns(true, false, 1000u, 2000u);
        uint64_t i_w23 = psci_c4_floor_w23_ns(i_v54, false, true, false, true, false);
        assert(i_v54 == i_w23);
        if (gap >= 600000ULL && gap < i_v54) intr_v54_skip++;
        if (gap >= 600000ULL && gap < i_w23) intr_w23_skip++;
    }
    assert(intr_v54_skip == intr_w23_skip);
    assert(w23_skip * 100ULL <= v54_skip * 30ULL); /* >=70% reduction in bright quiet-light wfiskip */
    printf("    dark OSI replay: cl5_den %llu -> %llu, c0_den %llu -> %llu, c0_cl5=%llu, c0_err=0; "
           "quiet wfiskip %llu -> %llu\n",
           (unsigned long long)b_den, (unsigned long long)w_den,
           (unsigned long long)b_c0_den, (unsigned long long)w_c0_den,
           (unsigned long long)w_c0_cl5, (unsigned long long)v54_skip, (unsigned long long)w23_skip);
}

int main(void) {
    test_w23_units();
    test_dark_osi_and_wfiskip_replays();
    printf("W23_PSCI_ASAN_PASS\n");
    return 0;
}
"""
    )

    compilers = find_compilers()
    san = ["-fsanitize=address,undefined"] if os.name == "posix" else []
    for cc in compilers:
        compile_and_run_c(cc, harness, san, "W23_PSCI_ASAN_PASS", f"psci-{Path(cc).name}")
    print(f"  [2/5] PSCI Wave 23 ASan+UBSan + dark Core-0 OSI & wfiskip replay PASS ({', '.join(Path(c).name for c in compilers)})")


def gate3_cpu_idle_dual_cc_asan() -> None:
    idle_s = IDLE_C.read_text(encoding="utf-8")
    oryon = between(idle_s, "/* ---- Pure Oryon Prime-aware idle CPU selection", "/* ---- End pure Oryon Prime-aware idle CPU selection")
    v54 = between(idle_s, "/* V54_PRIME_STICKY_PURE_START */", "/* V54_PRIME_STICKY_PURE_END */")
    v56 = between(idle_s, "/* V56_QUIET_LIGHT_PURE_START */", "/* V56_QUIET_LIGHT_PURE_END */")
    w23 = between(idle_s, "/* W23_PRIME_GUARD_PURE_START */", "/* W23_PRIME_GUARD_PURE_END */")

    harness = (
        "#include <assert.h>\n"
        "#include <stdbool.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n\n"
        + oryon + "\n"
        + v54 + "\n"
        + v56 + "\n"
        + w23 + "\n"
        r"""
#define NX_PRIME 0x60ULL /* CPUs 5, 6 */
#define NX_ALL   0x7fULL /* CPUs 0..6 */

static void test_prime_lowpri_guard(void) {
    int rr = -1;
    /* 1. Dark screen, all Perf busy (idle_map == NX_PRIME), low-pri (20/31) & housekeeping (81/85/95) */
    const int low_pris[] = { 4, 20, 31, 36, 80, 81, 85, 95, 96 };
    for (unsigned i = 0; i < sizeof(low_pris) / sizeof(low_pris[0]); i++) {
        int p = low_pris[i];
        /* Legacy v54/v56 returned false when Perf all busy -> leaked onto sleeping Prime! */
        assert(!hakios_should_override_idle_hint_v54(5, NX_PRIME, NX_PRIME, p, 1, true, false));
        /* Wave 23 catches the bypass -> override=true -> pick_idle_cpu returns -1 (active Perf, 0 deadlock) */
        assert(hakios_w23_should_guard_prime_lowpri_hint(5, NX_PRIME, NX_PRIME, p, 1, true, false, false));
        assert(hakios_pick_idle_cpu_v54(NX_PRIME, NX_PRIME, p, 1, &rr, true, false) == -1);
    }

    /* 2. Dark screen, high-pri (37..79) and RT (>=97) still allowed to spill onto Prime when Perf all busy */
    const int hi_pris[] = { 37, 46, 47, 63, 79, 97, 99 };
    for (unsigned i = 0; i < sizeof(hi_pris) / sizeof(hi_pris[0]); i++) {
        int p = hi_pris[i];
        assert(!hakios_w23_should_guard_prime_lowpri_hint(5, NX_PRIME, NX_PRIME, p, 1, true, false, false));
        assert(hakios_pick_idle_cpu_v54(NX_PRIME, NX_PRIME, p, 1, &rr, true, false) == 5);
    }

    /* 3. Bright quiet_light, all Perf busy: blocks low-pri/housekeeping Prime hint; active touch or gaming exempt */
    assert(hakios_w23_should_guard_prime_lowpri_hint(6, NX_PRIME, NX_PRIME, 31, 1, false, false, true));
    assert(hakios_v56_filter_quiet_prime_spill(6, NX_PRIME, 31, 1, false, false, true) == -1);
    assert(!hakios_w23_should_guard_prime_lowpri_hint(6, NX_PRIME, NX_PRIME, 31, 1, false, true, true));  /* touching */
    assert(!hakios_w23_should_guard_prime_lowpri_hint(6, NX_PRIME, NX_PRIME, 31, 2, false, false, true)); /* gaming */
    assert(!hakios_w23_should_guard_prime_lowpri_hint(6, NX_PRIME, NX_PRIME, 31, 1, false, false, false));/* non-quiet */
    assert(!hakios_w23_should_guard_prime_lowpri_hint(6, NX_PRIME, NX_PRIME, 47, 1, false, false, true)); /* UI pri 47 */
    assert(!hakios_w23_should_guard_prime_lowpri_hint(0, NX_ALL, NX_PRIME, 20, 1, true, false, true));    /* Perf hint */
    assert(!hakios_w23_should_guard_prime_lowpri_hint(5, NX_PRIME, NX_PRIME, 20, 0, true, false, true));  /* mode=off */

    /* 4. Exhaustive 200k randomized grid: no out-of-range CPU, deadlock-free */
    uint32_t rng = 0xc0ffee23u;
    for (int it = 0; it < 200000; it++) {
        rng = rng * 1664525u + 1013904223u;
        uint64_t idle = (uint64_t)((rng >> 8) & 0x7fu);
        int hint = (int)((rng >> 16) % 7u);
        int pri = (int)((rng >> 20) % 100u);
        int mode = (int)((rng >> 28) % 3u);
        bool dark = ((rng >> 1) & 1u) != 0u;
        bool touch = ((rng >> 2) & 1u) != 0u;
        bool ql = ((rng >> 3) & 1u) != 0u;
        bool ov = hakios_should_override_idle_hint_v54(hint, idle, NX_PRIME, pri, mode, dark, touch);
        if (!ov) ov = hakios_v56_should_drain_prime_hint(hint, idle, NX_PRIME, pri, mode, dark, touch, ql);
        if (!ov) ov = hakios_w23_should_guard_prime_lowpri_hint(hint, idle, NX_PRIME, pri, mode, dark, touch, ql);
        if (ov) {
            int chosen = hakios_pick_idle_cpu_v54(idle, NX_PRIME, pri, mode, &rr, dark, touch);
            chosen = hakios_v56_filter_quiet_prime_spill(chosen, NX_PRIME, pri, mode, dark, touch, ql);
            if (chosen >= 0) {
                assert(((idle >> (unsigned)chosen) & 1ULL) != 0ULL);
            }
            /* Whenever W23 guard fires on dark/quiet_light with low-pri and Perf all busy, Prime is NEVER picked */
            if ((dark || (ql && mode == 1 && !touch)) && (idle & ~NX_PRIME) == 0ULL &&
                (pri < 37 || (pri >= 80 && pri < 97)) && mode != 0 && ((NX_PRIME >> (unsigned)hint) & 1ULL)) {
                assert(chosen == -1);
            }
        }
    }
}

int main(void) {
    test_prime_lowpri_guard();
    printf("W23_CPU_IDLE_ASAN_PASS\n");
    return 0;
}
"""
    )

    compilers = find_compilers()
    san = ["-fsanitize=address,undefined"] if os.name == "posix" else []
    for cc in compilers:
        compile_and_run_c(cc, harness, san, "W23_CPU_IDLE_ASAN_PASS", f"idle-{Path(cc).name}")
    print(f"  [3/5] CPU Idle Wave 23 Prime-guard ASan+UBSan + 200k fuzz PASS ({', '.join(Path(c).name for c in compilers)})")


def gate4_tsan_7thread_osi_stress() -> None:
    if os.name != "posix":
        print("  [4/5] TSan 7-thread OSI stress skipped on non-POSIX host")
        return
    psci_s = PSCI_C.read_text(encoding="utf-8")
    ldr_s = LOADER_C.read_text(encoding="utf-8")
    h1_blk = between(psci_s, "/* H1_PSCI_CL5_PURE_START */", "/* H1_PSCI_CL5_PURE_END */")
    v25_blk = between(psci_s, "/* V25_PSCI_CL5_GUARD_PURE_START */", "/* V25_PSCI_CL5_GUARD_PURE_END */")
    w23_blk = between(psci_s, "/* W23_PSCI_CL5_OPT_PURE_START */", "/* W23_PSCI_CL5_OPT_PURE_END */")
    ldr_blk = between(ldr_s, "/* H1_CORE0_IDLE_PURE_START */", "/* H1_CORE0_IDLE_PURE_END */")

    harness = (
        "#include <assert.h>\n"
        "#include <pthread.h>\n"
        "#include <stdbool.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        "#define PSCI_STATE_CORE_RET     0x00000004u\n"
        "#define PSCI_STATE_CLUS_RET_PLL 0x01000054u\n"
        "#define PSCI_RET_DENIED         (-3)\n\n"
        + h1_blk + "\n"
        + v25_blk + "\n"
        + w23_blk + "\n"
        + ldr_blk + "\n"
        r"""
static volatile uint32_t g_c0_active = 0x1fu;
static volatile uint32_t g_c0_online = 0x1fu;
static volatile uint64_t g_wake_abs[32];
static volatile uint32_t g_c0_xnu_idle = 0u;
static volatile uint32_t g_c0_susp = 1u;
static volatile uint32_t g_policy_flags = 2u; /* dark=1 */
static volatile uint64_t g_clock = 1000000000ULL;
static volatile uint64_t g_cool_until = 0ULL;
static volatile uint32_t g_streak = 0u;
static volatile uint64_t g_win_t0 = 0ULL;
static volatile uint32_t g_win_den = 0u;
static volatile uint32_t g_stop = 0u;

static void *perf_cpu_worker(void *arg) {
    int cpu = (int)(intptr_t)arg;
    const uint64_t W_TICKS = 19200000ULL;
    const uint64_t MIN_SIB = 86400ULL;
    uint32_t bit = (1u << (unsigned)cpu);

    for (uint32_t i = 0; i < 6000u; i++) {
        uint64_t now = __atomic_add_fetch(&g_clock, 5000ULL, __ATOMIC_RELAXED);
        uint32_t fl = __atomic_load_n(&g_policy_flags, __ATOMIC_RELAXED);
        bool interactive = (fl & 1u) != 0u;
        bool dark = (fl & 2u) != 0u;
        uint64_t rem_ns = ((i + (uint32_t)cpu) % 3u == 0u) ? 2000000ULL : 25000000ULL;
        bool cl5_block = !psci_cl5_allowed_pure(dark, true, now,
            __atomic_load_n(&g_win_t0, __ATOMIC_RELAXED),
            __atomic_load_n(&g_win_den, __ATOMIC_RELAXED), W_TICKS);
        if (!cl5_block && psci_cl5_cooldown_blocked_w23(now,
            __atomic_load_n(&g_cool_until, __ATOMIC_ACQUIRE), W_TICKS)) {
            cl5_block = true;
        }
        bool vote = psci_should_vote_cl5_w23(2u, true, cl5_block, interactive, rem_ns);
        uint32_t rem_active = 1u;
        if (vote) {
            uint64_t rem_ticks = (rem_ns / 1000ULL) * 19ULL;
            __atomic_store_n(&g_wake_abs[cpu], psci_sat_add_u64_w23(now, rem_ticks), __ATOMIC_RELEASE);
            rem_active = __atomic_and_fetch(&g_c0_active, ~bit, __ATOMIC_ACQ_REL);
            if (rem_active == 0u && !cl5_block) {
                uint32_t on_m = __atomic_load_n(&g_c0_online, __ATOMIC_ACQUIRE);
                if (!psci_cluster_siblings_cl5_safe_w23(cpu, on_m, g_wake_abs, 32u, now, MIN_SIB)) {
                    cl5_block = true;
                }
            }
            if (rem_active == 0u && !cl5_block) {
                __atomic_store_n(&g_c0_xnu_idle, 1u, __ATOMIC_RELEASE);
                if (__atomic_load_n(&g_c0_active, __ATOMIC_ACQUIRE) != 0u) {
                    __atomic_store_n(&g_c0_xnu_idle, 0u, __ATOMIC_RELEASE);
                    rem_active = 1u;
                }
            }
        }
        bool c0s = (rem_active == 0u && !cl5_block) ? (__atomic_load_n(&g_c0_susp, __ATOMIC_ACQUIRE) != 0u) : false;
        uint32_t st = psci_select_idle_state_v54_pure(2u, true, cl5_block, false, interactive, false,
            rem_active, c0s, rem_ns, dark ? 600000ULL : 1000000ULL);
        assert(st == PSCI_STATE_CORE_RET || st == PSCI_STATE_CLUS_RET_PLL);

        if (st == PSCI_STATE_CLUS_RET_PLL && (i % 97u == 0u)) {
            uint64_t wt = __atomic_load_n(&g_win_t0, __ATOMIC_RELAXED);
            uint32_t d = psci_cl5_note_denied_pure(now, &wt,
                __atomic_load_n(&g_win_den, __ATOMIC_RELAXED), W_TICKS);
            __atomic_store_n(&g_win_t0, wt, __ATOMIC_RELAXED);
            __atomic_store_n(&g_win_den, d, __ATOMIC_RELAXED);
            if (d == PSCI_CL5_DENY_STORM_LIMIT) {
                uint32_t s = __atomic_load_n(&g_streak, __ATOMIC_RELAXED);
                uint64_t dl = psci_cl5_storm_cooldown_deadline_w23(now, &s, W_TICKS);
                __atomic_store_n(&g_streak, s, __ATOMIC_RELAXED);
                __atomic_store_n(&g_cool_until, dl, __ATOMIC_RELEASE);
            }
        } else if (st == PSCI_STATE_CLUS_RET_PLL) {
            __atomic_store_n(&g_streak, 0u, __ATOMIC_RELAXED);
            __atomic_store_n(&g_cool_until, 0ULL, __ATOMIC_RELEASE);
        }

        if (vote) {
            (void)__atomic_or_fetch(&g_c0_active, bit, __ATOMIC_ACQ_REL);
            __atomic_store_n(&g_wake_abs[cpu], 0ULL, __ATOMIC_RELEASE);
            __atomic_store_n(&g_c0_xnu_idle, 0u, __ATOMIC_RELEASE);
        }
    }
    return NULL;
}

static void *loader_core0_worker(void *arg) {
    (void)arg;
    struct core0_idle_sm sm;
    memset(&sm, 0, sizeof(sm));
    sm.mode = 2u;
    sm.osi_active = 1u;
    const uint64_t W_TICKS = 19200000ULL;

    while (!__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&g_c0_susp, 0u, __ATOMIC_RELEASE);
        uint32_t xi = __atomic_load_n(&g_c0_xnu_idle, __ATOMIC_ACQUIRE);
        uint32_t st = core0_select_psci_state_pure(&sm, xi, 5ULL * W_TICKS, W_TICKS);
        __atomic_store_n(&g_c0_susp, 1u, __ATOMIC_RELEASE);
        int act = core0_handle_psci_rc_pure(&sm, st, 0);
        assert(act == 0);
    }
    assert(sm.psci_errs == 0ULL && sm.fallback == 0u);
    return NULL;
}

static void *power_button_waker(void *arg) {
    (void)arg;
    for (uint32_t i = 0; i < 1500u && !__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE); i++) {
        uint32_t fl = (i & 1u) ? 2u : 1u; /* alternate dark <-> interactive power-button wake */
        __atomic_store_n(&g_policy_flags, fl, __ATOMIC_RELEASE);
    }
    return NULL;
}

int main(void) {
    pthread_t perf[5], c0, pwr;
    for (int i = 0; i < 32; i++) g_wake_abs[i] = 0ULL;
    assert(pthread_create(&c0, NULL, loader_core0_worker, NULL) == 0);
    assert(pthread_create(&pwr, NULL, power_button_waker, NULL) == 0);
    for (int c = 0; c < 5; c++) {
        assert(pthread_create(&perf[c], NULL, perf_cpu_worker, (void *)(intptr_t)c) == 0);
    }
    for (int c = 0; c < 5; c++) pthread_join(perf[c], NULL);
    __atomic_store_n(&g_stop, 1u, __ATOMIC_RELEASE);
    pthread_join(pwr, NULL);
    pthread_join(c0, NULL);

    /* Post-run hard invariants: zero leaked mask bits, zero stale wake_abs, zero stuck c0_xnu_idle */
    assert(__atomic_load_n(&g_c0_active, __ATOMIC_ACQUIRE) == 0x1fu);
    assert(__atomic_load_n(&g_c0_xnu_idle, __ATOMIC_ACQUIRE) == 0u);
    for (int c = 0; c < 5; c++) {
        assert(__atomic_load_n(&g_wake_abs[c], __ATOMIC_ACQUIRE) == 0ULL);
    }
    printf("W23_TSAN_7THREAD_OSI_PASS\n");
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
            "W23_TSAN_7THREAD_OSI_PASS",
            f"tsan-osi-{Path(cc).name}",
            disable_aslr=True,
        )
    print(f"  [4/5] 7-thread TSan OSI + Core-0 Dekker concurrency stress PASS ({', '.join(Path(c).name for c in compilers)})")


def gate5_runner_auto_enrollment() -> None:
    with tempfile.TemporaryDirectory(prefix="w23-runner-") as td:
        core_json = Path(td) / "core.json"
        subprocess.run(
            [sys.executable, str(RUNNER_PY), "--repo", str(REPO), "--tier", "core", "--list", "--json", str(core_json)],
            capture_output=True,
            text=True,
            check=True,
        )
        core_d = json.loads(core_json.read_text(encoding="utf-8"))
        by_name = {s["name"]: s for s in core_d["suites"]}
        assert "test_sysopt_wave23_host.py" in by_name, "Wave 23 suite must auto-enroll into --tier core"
        assert by_name["test_sysopt_wave23_host.py"]["subsystem"] == "sysopt"
    print(f"  [5/5] Unified runner zero-touch auto-enrollment PASS (core={core_d['selected_total']}, subsystem=sysopt)")


def main() -> int:
    print(f"=== NX789J Wave 23 PSCI OSI CL5 Precision Voting & Prime Guard Suite (repo={REPO}) ===")
    gate1_static()
    gate2_psci_dual_cc_asan()
    gate3_cpu_idle_dual_cc_asan()
    gate4_tsan_7thread_osi_stress()
    gate5_runner_auto_enrollment()
    print("=== ALL WAVE 23 SYSOPT GATES PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
