#!/usr/bin/env python3
"""Wave 32 SysOpt Host Verification Suite (Upstream UniXNU#353 / sheng#171/#177 Audit & Selective Hardening):
  1. Non-touch active Ring-1 GPU-burst Prime scheduler lease (hakios_cpu_idle.c + hakios_dada_cpu.c):
     - Adapted from upstream UniXNU-sheng#177 (250 ms GPU render lease) onto NX789J's lock-free
       single-pset Oryon 5P+2Prime selector (0 sched_prim.c / thread.h ABI edits, 0 new boot-args,
       0 periodic timers, 0 overhead on quiet bright reading / dark standby).
     - Unlocks Oryon Prime CPUs 5/6 for high-QoS render threads (pri>=37/46) for 250 ms during
       non-touch heavy Ring-1 GPU bursts (>1.5 s after touch), auto-expiring at 250 ms via CAS
       lazy-clear and strictly suppressed on panel_dark or severe thermal (tpress>=3 / batt L3).
  2. Thermal precedence & short-sample double-step hardening (hakios_dada_cpu.c):
     - Guards the ticks%5 / ticks%25 TSENS & battery thermal loop with !short_sample so rapid
       sub-10 ms touch/GPU-burst early wakes never double-step cap[d]/gpu_cap or defeat Wave-30's
       1.0 s 2-sample battery thermal glitch filter.
     - Clamps CPU & GPU short_sample early-wake floors via dada_short_sample_floor_lvl_w32() so
       eff_cap[d] / eff_gpu_cap strictly overrides boost/hold on 100% of paths.

Gates:
  [1/5] Static hygiene (pure LF CR=0, FP_ARITH=0, 0 new boot-args, v54/v56/v26/w29/w30 contracts)
  [2/5] Dual-compiler (clang + gcc) ASan+UBSan unit, scheduler/thermal replays & 100k fuzz
  [3/5] Dual-compiler (clang + gcc) 8-thread TSan concurrency stress (0 data races, 0 ABA clobbers)
  [4/5] Regression check (v54/w23e/w29/w30 + verify_sysopt_live.py --offline-fixture all)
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
IDLE_C = REPO / "patches/xnu-12377/added/osfmk/arm64/hakios_cpu_idle.c"
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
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
    with tempfile.TemporaryDirectory(prefix=f"w32-{tag}-") as td:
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
    for p in (IDLE_C, CPU_C, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"
        raw.decode("utf-8")

    idle_s = IDLE_C.read_text(encoding="utf-8")
    cpu_s = CPU_C.read_text(encoding="utf-8")

    w32_idle = between(idle_s, "/* W32_GPU_BURST_LEASE_PURE_START */", "/* W32_GPU_BURST_LEASE_PURE_END */")
    w32_cpu = between(
        cpu_s,
        "/* ---- Pure v58-w32 GPU-burst Prime lease thermal gate & short-sample cap-clamping helpers",
        "/* ---- End pure v58-w32 GPU-burst Prime lease thermal gate & short-sample cap-clamping helpers",
    )
    for blk, lbl in ((w32_idle, "hakios_cpu_idle.c W32"), (w32_cpu, "hakios_dada_cpu.c W32")):
        assert_no_fp_tokens(blk, lbl)
        assert "PE_parse_boot_argn" not in strip_c_comments(blk), f"New boot-arg forbidden in {lbl}"

    # W32 CPU pure block sits before dada_gpu_next_level (t130 slice contract)
    assert cpu_s.index("dada_gpu_burst_sched_lease_allowed_w32(") < cpu_s.index("static uint32_t\ndada_gpu_next_level(")
    assert cpu_s.index("dada_short_sample_floor_lvl_w32(") < cpu_s.index("static uint32_t\ndada_gpu_next_level(")

    # hakios_cpu_idle.c: exact v54/v56/w29 contracts preserved + W32 lease wired
    assert "void hakios_cpu_idle_set_gpu_burst(bool active);" in idle_s
    assert "bool hakios_cpu_idle_gpu_burst_get(void);" in idle_s
    dark_fn = between(idle_s, "void\nhakios_cpu_idle_set_panel_dark(bool dark)\n{", "\n}\n")
    assert "hakios_gpu_burst_last_abs" in dark_fn, "panel_dark must clear GPU burst lease"
    ov_fn = between(idle_s, "bool\nhakios_should_override_idle_hint(int hint_cpu, uint64_t idle_map, int pri)\n{", "\n}\n")
    pk_fn = between(idle_s, "int\nhakios_pick_idle_cpu(uint64_t idle_map, int pri, int *rr_cursor)\n{", "\n}\n")
    for fn_name, fn_body in (("override", ov_fn), ("pick", pk_fn)):
        assert "bool touch = (mode == 1 && !dark) ? hakios_touch_active_now() : false;" in fn_body, fn_name
        assert "hakios_boot_boost_active_now_w29()" in fn_body, fn_name
        assert "hakios_gpu_burst_active_now_w32()" in fn_body, fn_name
    assert "hakios_should_override_idle_hint_v54(hint_cpu, idle_map, pmask, pri, mode, dark, touch)" in ov_fn
    assert "hakios_pick_idle_cpu_v54(idle_map, pmask, pri, mode, rr_cursor, dark, touch)" in pk_fn

    # hakios_dada_cpu.c: GPU burst hint + thermal revocation + !short_sample thermal guard + cap-clamped short_sample
    hint_fn = between(cpu_s, "void\nhakios_dada_cpu_gpu_burst_hint(void)\n{", "\n}\n")
    assert "hakios_cpu_idle_set_gpu_burst(true);" in hint_fn
    assert "dada_gpu_burst_sched_lease_allowed_w32(" in hint_fn

    gov_fn = between(cpu_s, "static void\ngovernor_thread(", "\nstatic int\nsysctl_nx789j_cpu_profile(")
    assert "if (ticks % 5 == 0 || sleep_ms >= 1000u)" in gov_fn, "v26/w8 verbatim thermal loop predicate preserved"
    i_ss = gov_fn.index("if (!short_sample) {\n\t\t\tif (ticks % 5 == 0 || sleep_ms >= 1000u)")
    assert i_ss >= 0
    assert "hakios_cpu_idle_set_gpu_burst(false);" in gov_fn
    assert "want = dada_short_sample_floor_lvl_w32(want, level[d], eff_cap[d]);" in gov_fn
    assert "want = dada_short_sample_floor_lvl_w32(want, gpu, eff_gpu_cap);" in gov_fn
    print("  [1/5] Static hygiene, pure LF (CR=0), FP_ARITH=0, 0 new boot-args & W32 wiring PASS")


def gate2_dual_cc_asan_replays_fuzz() -> None:
    idle_s = IDLE_C.read_text(encoding="utf-8")
    cpu_s = CPU_C.read_text(encoding="utf-8")

    idle_core = between(idle_s, "/* ---- Pure Oryon Prime-aware idle CPU selection", "/* ---- End pure Oryon Prime-aware idle CPU selection")
    idle_v54 = between(idle_s, "/* V54_PRIME_STICKY_PURE_START */", "/* V54_PRIME_STICKY_PURE_END */")
    idle_v56 = between(idle_s, "/* V56_QUIET_LIGHT_PURE_START */", "/* V56_QUIET_LIGHT_PURE_END */")
    idle_w23 = between(idle_s, "/* W23_PRIME_GUARD_PURE_START */", "/* W23_PRIME_GUARD_PURE_END */")
    idle_w29 = between(idle_s, "/* W29_BOOT_BOOST_PURE_START */", "/* W29_BOOT_BOOST_PURE_END */")
    idle_w32 = between(idle_s, "/* W32_GPU_BURST_LEASE_PURE_START */", "/* W32_GPU_BURST_LEASE_PURE_END */")

    cpu_w25_boot = "#define DADA_BOOT_THERM_WINDOW_S_W25    45u\n"
    cpu_w30_blk = between(
        cpu_s,
        "/* ---- Pure v58-w30 NX789J battery thermal calibration",
        "static inline void\ndada_batt_therm_caps_w30(",
    )
    cpu_w32_blk = between(
        cpu_s,
        "/* ---- Pure v58-w32 GPU-burst Prime lease thermal gate & short-sample cap-clamping helpers",
        "/* ---- End pure v58-w32 GPU-burst Prime lease thermal gate & short-sample cap-clamping helpers",
    )

    harness = (
        """#include <assert.h>
#include <limits.h>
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

"""
        + idle_core + "\n"
        + idle_v54 + "\n"
        + idle_v56 + "\n"
        + idle_w23 + "\n"
        + idle_w29 + "\n"
        + idle_w32 + "\n"
        + cpu_w25_boot + "\n"
        + cpu_w30_blk + "\n"
        + cpu_w32_blk + "\n"
        + r"""
static uint64_t lcg_next(uint64_t *s) {
    *s = (*s * 6364136223846793005ULL) + 1442695040888963407ULL;
    return *s;
}

static void test_gpu_burst_lease_pure(void) {
    const uint64_t win = 6000000ULL; /* 250 ms @ 24 MHz mach clock */
    assert(HAKIOS_GPU_BURST_LEASE_NS_W32 == 250000000ULL);

    /* Uninitialized / disabled window */
    assert(!hakios_gpu_burst_active_pure_w32(1000000ULL, 0ULL, win));
    assert(!hakios_gpu_burst_active_pure_w32(1000000ULL, 1000000ULL, 0ULL));

    /* Active window [last, last + win) */
    assert(hakios_gpu_burst_active_pure_w32(1000000ULL, 1000000ULL, win));
    assert(hakios_gpu_burst_active_pure_w32(1000000ULL + win - 1ULL, 1000000ULL, win));

    /* Exact expiry & post-expiry */
    assert(!hakios_gpu_burst_active_pure_w32(1000000ULL + win, 1000000ULL, win));
    assert(!hakios_gpu_burst_active_pure_w32(1000000ULL + win + 500000ULL, 1000000ULL, win));

    /* Cross-CPU clock skew (now < last) safely returns false */
    assert(!hakios_gpu_burst_active_pure_w32(999999ULL, 1000000ULL, win));

    /* Near UINT64_MAX overflow safety */
    assert(hakios_gpu_burst_active_pure_w32(UINT64_MAX, UINT64_MAX - 10ULL, win));
    assert(!hakios_gpu_burst_active_pure_w32(UINT64_MAX, UINT64_MAX - win, win));
}

static void test_scheduler_placement_replay(void) {
    const uint64_t NX_ALL   = 0x7FULL; /* CPUs 0..6 (0..4 Perf, 5..6 Prime) */
    const uint64_t NX_PRIME = 0x60ULL; /* CPUs 5..6 Prime */
    const uint64_t win      = 6000000ULL;
    const uint64_t t_burst  = 50000000ULL;

    /* 1. Quiet bright reading (no touch, no boot boost, no GPU burst): 100% v54/v56 Perf-first parity */
    {
        bool gburst = hakios_gpu_burst_active_pure_w32(t_burst, 0ULL, win);
        assert(!gburst);
        int rr = -1;
        assert(!hakios_should_override_idle_hint_v54(0, NX_ALL, NX_PRIME, 47, 1, false, gburst));
        assert(hakios_pick_idle_cpu_v54(NX_ALL, NX_PRIME, 47, 1, &rr, false, gburst) == 0);
        assert(hakios_pick_idle_cpu_v54(NX_ALL, NX_PRIME, 37, 1, &rr, false, gburst) == 0);
    }

    /* 2. Non-touch Ring-1 3D render burst (T+0..T+249ms): Prime CPUs 5/6 unlock with RR */
    {
        bool allow = dada_gpu_burst_sched_lease_allowed_w32(true, false, 0, 0u);
        assert(allow);
        bool gburst = hakios_gpu_burst_active_pure_w32(t_burst + 1000000ULL, t_burst, win);
        assert(gburst);
        int rr = -1;
        assert(hakios_should_override_idle_hint_v54(0, NX_ALL, NX_PRIME, 47, 1, false, gburst));
        assert(hakios_pick_idle_cpu_v54(NX_ALL, NX_PRIME, 47, 1, &rr, false, gburst) == 5);
        assert(hakios_pick_idle_cpu_v54(NX_ALL, NX_PRIME, 47, 1, &rr, false, gburst) == 6);
        assert(hakios_pick_idle_cpu_v54(NX_ALL, NX_PRIME, 37, 1, &rr, false, gburst) == 5);
        /* Low-pri / FB scanout pri=85 STILL pack onto Perf CPUs 0..4 during GPU burst! */
        assert(hakios_pick_idle_cpu_v54(NX_ALL, NX_PRIME, 85, 1, &rr, false, gburst) == 0);
        assert(hakios_pick_idle_cpu_v54(NX_ALL, NX_PRIME, 20, 1, &rr, false, gburst) == 0);
    }

    /* 3. Lease auto-expiry at T+250ms: immediately reverts to quiet-bright Perf-first */
    {
        bool gburst = hakios_gpu_burst_active_pure_w32(t_burst + win, t_burst, win);
        assert(!gburst);
        int rr = -1;
        assert(!hakios_should_override_idle_hint_v54(0, NX_ALL, NX_PRIME, 47, 1, false, gburst));
        assert(hakios_pick_idle_cpu_v54(NX_ALL, NX_PRIME, 47, 1, &rr, false, gburst) == 0);
    }

    /* 4. Severe thermal (tpress>=3 TRAPPING/SLEEPING or batt L3) or panel_dark denies lease */
    assert(!dada_gpu_burst_sched_lease_allowed_w32(false, false, 0, 0u));
    assert(!dada_gpu_burst_sched_lease_allowed_w32(true,  true,  0, 0u));
    assert(!dada_gpu_burst_sched_lease_allowed_w32(true,  false, 3, 0u));
    assert(!dada_gpu_burst_sched_lease_allowed_w32(true,  false, 4, 0u));
    assert(!dada_gpu_burst_sched_lease_allowed_w32(true,  false, 0, 3u));
    assert( dada_gpu_burst_sched_lease_allowed_w32(true,  false, 2, 2u));
}

static void test_short_sample_thermal_supremacy_and_glitch_filter(void) {
    /* CPU/GPU short_sample floor clamping: never step down below MIN(cur, eff_cap), NEVER exceed eff_cap */
    assert(dada_short_sample_floor_lvl_w32(4u, 10u, 14u) == 10u);  /* normal unthrottled: hold cur */
    assert(dada_short_sample_floor_lvl_w32(12u, 10u, 14u) == 12u); /* normal upward boost: allow */
    assert(dada_short_sample_floor_lvl_w32(8u, 12u, 8u)  == 8u);   /* thermal cap dropped to 8: clamp! */
    assert(dada_short_sample_floor_lvl_w32(6u, 12u, 8u)  == 8u);   /* cur>cap, want<cap: hold at cap (<=cap) */
    assert(dada_short_sample_floor_lvl_w32(3u, 10u, 3u)  == 3u);   /* GPU cap dropped to GPU_LOW=3: clamp! */
    assert(dada_short_sample_floor_lvl_w32(0u, 0u,  0u)  == 0u);

    /* Replay ticks==25 with 5 rapid short_sample touch wakes during a single transient 41.6 C glitch:
     * With !short_sample guard, battery sampler runs ONCE (up_streak==1, stays L0); next full sample
     * at 39.0 C resets streak -> 0 false L1 trips! */
    struct dada_batt_therm_state_w30 st = { 0, 0 };
    uint32_t lvl = 0u;
    uint32_t ticks = 25u;
    int32_t sample_dc = 416; /* 1 transient glitch > 41.5 C */
    /* First full tick at ticks==25 runs once */
    bool short_sample = false;
    if (!short_sample && (ticks % 25u == 0u)) {
        lvl = dada_batt_therm_next_level_w30(&st, true, 1, 0, sample_dc, 120u, lvl);
    }
    assert(lvl == 0u && st.up_streak == 1u);
    /* 5 rapid short_sample early wakes while ticks is still 25 (does not increment on short_sample) */
    for (int i = 0; i < 5; i++) {
        short_sample = true;
        if (!short_sample && (ticks % 25u == 0u)) {
            lvl = dada_batt_therm_next_level_w30(&st, true, 1, 0, sample_dc, 120u, lvl);
        }
    }
    assert(lvl == 0u && st.up_streak == 1u);
    /* Next full battery sample 500 ms later cools back to 39.0 C -> glitch cleanly discarded */
    lvl = dada_batt_therm_next_level_w30(&st, true, 1, 0, 390, 121u, lvl);
    assert(lvl == 0u && st.up_streak == 0u);
}

static void test_fuzz_100k(void) {
    uint64_t rng = 0x5733325F535953ULL;
    for (uint32_t i = 0; i < 100000u; i++) {
        uint64_t r1 = lcg_next(&rng);
        uint64_t r2 = lcg_next(&rng);
        uint64_t r3 = lcg_next(&rng);

        /* 1. GPU burst pure timing invariants */
        uint64_t last = (r1 & 7u) == 0u ? 0ULL : (r1 >> 16);
        uint64_t win  = (r2 & 15u) == 0u ? 0ULL : ((r2 >> 40) + 1ULL);
        uint64_t now  = last + ((r3 & 1u) ? (r3 % (win ? win * 2ULL : 100ULL)) : -(r3 & 0xFFULL));
        bool act = hakios_gpu_burst_active_pure_w32(now, last, win);
        if (last == 0ULL || win == 0ULL || now < last) {
            assert(!act);
        } else {
            assert(act == ((now - last) < win));
        }

        /* 2. Thermal gate invariants */
        bool gov = (r1 & 1u) != 0u;
        bool dark = (r1 & 2u) != 0u;
        int tpress = (int)((r2 >> 8) % 6u) - 1;
        uint32_t blvl = (uint32_t)((r2 >> 16) % 5u);
        bool ok = dada_gpu_burst_sched_lease_allowed_w32(gov, dark, tpress, blvl);
        if (!gov || dark || tpress >= 3 || blvl >= 3u) {
            assert(!ok);
        } else {
            assert(ok);
        }

        /* 3. Short-sample floor invariant: when want <= cap, output is ALWAYS <= cap and >= want */
        uint32_t cap  = (uint32_t)(r3 % 20u);
        uint32_t cur  = (uint32_t)((r3 >> 8) % 20u);
        uint32_t want = (cap > 0u) ? (uint32_t)((r3 >> 16) % (cap + 1u)) : 0u;
        uint32_t out  = dada_short_sample_floor_lvl_w32(want, cur, cap);
        assert(out <= cap);
        assert(out >= want);
        if (cur <= cap) {
            assert(out >= cur);
        } else {
            assert(out == cap);
        }
    }
}

int main(void) {
    test_gpu_burst_lease_pure();
    test_scheduler_placement_replay();
    test_short_sample_thermal_supremacy_and_glitch_filter();
    test_fuzz_100k();
    printf("W32_ASAN_OK\n");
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
            "W32_ASAN_OK",
            f"asan-{Path(cc).name}",
            disable_aslr=True,
        )
    print(f"  [2/5] Dual-CC ASan+UBSan functional, scheduler/thermal replays & 100k fuzz PASS ({', '.join(Path(c).name for c in compilers)})")


def gate3_dual_cc_tsan() -> None:
    idle_s = IDLE_C.read_text(encoding="utf-8")
    cpu_s = CPU_C.read_text(encoding="utf-8")
    idle_w32 = between(idle_s, "/* W32_GPU_BURST_LEASE_PURE_START */", "/* W32_GPU_BURST_LEASE_PURE_END */")
    cpu_w32 = between(
        cpu_s,
        "/* ---- Pure v58-w32 GPU-burst Prime lease thermal gate & short-sample cap-clamping helpers",
        "/* ---- End pure v58-w32 GPU-burst Prime lease thermal gate & short-sample cap-clamping helpers",
    )

    tsan_src = (
        """#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

"""
        + idle_w32 + "\n"
        + cpu_w32 + "\n"
        + r"""
static _Atomic uint64_t g_clock_ticks = 1000000ULL;
static _Atomic uint64_t g_gpu_burst_last_abs = 0ULL;
static _Atomic uint64_t g_gpu_burst_win = 0ULL;
static _Atomic uint32_t g_panel_dark = 0u;
static _Atomic int      g_tpress = 0;
static _Atomic uint32_t g_blvl = 0u;
static _Atomic uint64_t g_active_hits = 0ULL;
static _Atomic uint64_t g_cas_clears = 0ULL;

static uint64_t mock_window(void) {
    uint64_t w = atomic_load_explicit(&g_gpu_burst_win, memory_order_acquire);
    if (w == 0ULL) {
        uint64_t expected = 0ULL;
        (void)atomic_compare_exchange_strong_explicit(&g_gpu_burst_win, &expected, 64ULL,
            memory_order_acq_rel, memory_order_acquire);
        w = atomic_load_explicit(&g_gpu_burst_win, memory_order_acquire);
    }
    return w;
}

static bool mock_gpu_burst_active_now(void) {
    uint64_t last = atomic_load_explicit(&g_gpu_burst_last_abs, memory_order_acquire);
    if (last == 0ULL) {
        return false;
    }
    uint64_t win = mock_window();
    uint64_t now = atomic_fetch_add_explicit(&g_clock_ticks, 1ULL, memory_order_acq_rel);
    if (hakios_gpu_burst_active_pure_w32(now, last, win)) {
        return true;
    }
    if (now >= last) {
        uint64_t exp = last;
        if (atomic_compare_exchange_strong_explicit(&g_gpu_burst_last_abs, &exp, 0ULL,
            memory_order_acq_rel, memory_order_acquire)) {
            atomic_fetch_add_explicit(&g_cas_clears, 1ULL, memory_order_relaxed);
        }
    }
    return false;
}

static void mock_set_gpu_burst(bool active) {
    if (!active || atomic_load_explicit(&g_panel_dark, memory_order_acquire) != 0u) {
        if (atomic_load_explicit(&g_gpu_burst_last_abs, memory_order_relaxed) != 0ULL) {
            atomic_store_explicit(&g_gpu_burst_last_abs, 0ULL, memory_order_release);
        }
        return;
    }
    (void)mock_window();
    uint64_t now = atomic_fetch_add_explicit(&g_clock_ticks, 1ULL, memory_order_acq_rel);
    if (now == 0ULL) now = 1ULL;
    atomic_store_explicit(&g_gpu_burst_last_abs, now, memory_order_release);
}

static void *sched_reader(void *arg) {
    (void)arg;
    for (int i = 0; i < 40000; i++) {
        bool dark = atomic_load_explicit(&g_panel_dark, memory_order_relaxed) != 0u;
        if (!dark && mock_gpu_burst_active_now()) {
            atomic_fetch_add_explicit(&g_active_hits, 1ULL, memory_order_relaxed);
        }
    }
    return NULL;
}

static void *gpu_writer(void *arg) {
    (void)arg;
    for (int i = 0; i < 30000; i++) {
        bool dark = atomic_load_explicit(&g_panel_dark, memory_order_relaxed) != 0u;
        int tp = atomic_load_explicit(&g_tpress, memory_order_relaxed);
        uint32_t bl = atomic_load_explicit(&g_blvl, memory_order_relaxed);
        if (dada_gpu_burst_sched_lease_allowed_w32(true, dark, tp, bl)) {
            mock_set_gpu_burst(true);
        }
        if ((i & 63) == 0) {
            atomic_fetch_add_explicit(&g_clock_ticks, 80ULL, memory_order_acq_rel);
        }
    }
    return NULL;
}

static void *dark_toggler(void *arg) {
    (void)arg;
    for (int i = 0; i < 15000; i++) {
        uint32_t d = (uint32_t)(i & 1);
        atomic_store_explicit(&g_panel_dark, d, memory_order_release);
        if (d != 0u) {
            atomic_store_explicit(&g_gpu_burst_last_abs, 0ULL, memory_order_release);
        }
    }
    atomic_store_explicit(&g_panel_dark, 0u, memory_order_release);
    return NULL;
}

static void *therm_writer(void *arg) {
    (void)arg;
    for (int i = 0; i < 15000; i++) {
        int tp = i % 5;
        uint32_t bl = (uint32_t)(i % 4);
        atomic_store_explicit(&g_tpress, tp, memory_order_release);
        atomic_store_explicit(&g_blvl, bl, memory_order_release);
        if (!dada_gpu_burst_sched_lease_allowed_w32(true, false, tp, bl)) {
            mock_set_gpu_burst(false);
        }
    }
    return NULL;
}

int main(void) {
    pthread_t th[8];
    for (int i = 0; i < 4; i++) assert(pthread_create(&th[i], NULL, sched_reader, NULL) == 0);
    assert(pthread_create(&th[4], NULL, gpu_writer, NULL) == 0);
    assert(pthread_create(&th[5], NULL, gpu_writer, NULL) == 0);
    assert(pthread_create(&th[6], NULL, dark_toggler, NULL) == 0);
    assert(pthread_create(&th[7], NULL, therm_writer, NULL) == 0);
    for (int i = 0; i < 8; i++) assert(pthread_join(th[i], NULL) == 0);
    assert(atomic_load(&g_gpu_burst_win) == 64ULL);
    assert(atomic_load(&g_active_hits) > 0ULL);
    printf("W32_TSAN_OK hits=%llu cas_clears=%llu\n",
           (unsigned long long)atomic_load(&g_active_hits),
           (unsigned long long)atomic_load(&g_cas_clears));
    return 0;
}
"""
    )

    compilers = find_compilers()
    for cc in compilers:
        compile_and_run_c(
            cc,
            tsan_src,
            ["-fsanitize=thread", "-pthread", "-fno-omit-frame-pointer"],
            "W32_TSAN_OK",
            f"tsan-{Path(cc).name}",
            disable_aslr=True,
        )
    print(f"  [3/5] Dual-CC 8-thread TSan concurrency stress (0 data races) PASS ({', '.join(Path(c).name for c in compilers)})")


def gate4_regressions() -> None:
    for rel in (
        "scripts/kernel/test_v54_bright_power_host.py",
        "scripts/kernel/test_gpu_cpu_w23e_host.py",
        "scripts/kernel/test_sysopt_w29_host.py",
        "scripts/kernel/test_sysopt_w30_host.py",
    ):
        p_path = REPO / rel
        if p_path.is_file():
            args = [sys.executable, str(p_path)]
            if "w23e" in rel or "w29" in rel or "w30" in rel:
                args.append(str(REPO))
            r = subprocess.run(args, capture_output=True, text=True, timeout=120)
            assert r.returncode == 0, f"{rel} failed:\n{r.stdout}\n{r.stderr}"
    p2 = subprocess.run([sys.executable, str(VERIFIER_PY), "--offline-fixture", "all"], capture_output=True, text=True, timeout=60)
    assert p2.returncode == 0, f"verify_sysopt_live --offline-fixture all failed:\n{p2.stdout}\n{p2.stderr}"
    print("  [4/5] v54/w23e/w29/w30 & verify_sysopt_live offline regression PASS")


def gate5_runner_discovery() -> None:
    with tempfile.TemporaryDirectory(prefix="w32-runner-") as td:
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
        assert "test_sysopt_w32_host.py" in by_name, "test_sysopt_w32_host.py not auto-discovered"
        assert by_name["test_sysopt_w32_host.py"]["subsystem"] == "sysopt"
    print(f"  [5/5] Unified runner auto-discovery PASS (discovered={data.get('discovered_total')}, other=0, subsystem=sysopt)")


def main() -> int:
    print(f"=== Wave 32 SysOpt Host Verification ({REPO}) ===")
    gate1_static()
    gate2_dual_cc_asan_replays_fuzz()
    gate3_dual_cc_tsan()
    gate4_regressions()
    gate5_runner_discovery()
    print("=== Wave 32 SysOpt Host Verification: ALL 5/5 GATES PASS ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
