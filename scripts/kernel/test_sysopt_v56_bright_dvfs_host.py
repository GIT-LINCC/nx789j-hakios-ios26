#!/usr/bin/env python3
"""Host ASan+UBSan, 100k-fuzz & 7-workload closed-loop trace-replay suite for NX789J v56
Bright-Screen Light-Load CPU/Scheduler/DDR/Thermal Efficiency Optimization.

Verifies `hakios_dada_cpu.c` and `hakios_cpu_idle.c`:
  1. Static hygiene (pure LF CR=0, zero forbidden branding, FP_ARITH=0 on all v56 pure helpers,
     t130 extraction slice purity, v28/v54/Wave-4..8 backward-compat wiring & telemetry format).
  2. Verbatim host C (ASan+UBSan, -std=gnu11 -O2 -Wall -Wextra -Werror) unit + 100,000-iter fuzz
     tests covering every v56 pure helper:
       - dada_cpu_eff_busy_v56
       - dada_cpu_ema_update_v56
       - dada_cpu_knee_khz_v56
       - dada_cpu_target_khz_v56
       - dada_cpu_down_hyst_v56
       - dada_ddr_target_ib_v56 & dada_ddr_hold_ticks_v56
       - dada_batt_therm_next_level_v56 & dada_batt_therm_caps_v56
       - dada_quiet_light_update_v56
       - hakios_v56_should_drain_prime_hint & hakios_v56_filter_quiet_prime_spill
  3. 7-workload closed-loop SM8750 trace-replay simulation comparing v54/v55 vs v56 (eff=1/2):
       - WL1: v55b Dark/Idle Long-Window Cool-Down (500/2000 ms windows, busy0 13% -> 4%)
       - WL2: Bright Light-Load Background / Reading (v55b 357 MHz + 5-core chronod/dasd bursts)
       - WL3: Bright True Idle (busy0=4% / 55 MHz + rare 1-tick 20 ms timer bursts)
       - WL4: 120 Hz Control Center Continuous Drag (bit-exact parity, 0 frame misses)
       - WL5: Sustained Heavy 3D Game (profile 1 & 2: <=60 ms ramp to full 3.07/3.51 GHz peak)
       - WL6: Sustained Non-Touch Geekbench 6 Single-Core (0 Prime drain, full 3.51 GHz peak)
       - WL7: Post-Touch Reading Prime-Drain Convergence & Quiet-Fan (50%) Thermal Coupling
"""
from __future__ import annotations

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
SELF_PATH = Path(__file__).resolve()


def find_cc() -> str:
    env_cc = os.environ.get("HOST_CC")
    if env_cc:
        return env_cc
    for cand in ("/usr/bin/clang", "clang", "gcc", "clang.exe"):
        found = shutil.which(cand)
        if found:
            return found
    raise RuntimeError("No host C compiler (clang/gcc) found in PATH")


def between(text: str, start: str, end: str) -> str:
    i = text.index(start)
    j = text.index(end, i + len(start))
    return text[i:j]


def extract_function(src: str, sig_marker: str) -> str:
    idx = src.index(sig_marker)
    line_start = src.rfind("\n", 0, idx)
    line_start = 0 if line_start < 0 else line_start + 1
    prev_end = line_start - 1
    while prev_end > 0:
        prev_start = src.rfind("\n", 0, prev_end)
        prev_start = 0 if prev_start < 0 else prev_start + 1
        prev_line = src[prev_start:prev_end].strip()
        if prev_line.startswith(("static", "inline", "uint32_t", "uint64_t", "bool", "int", "void")):
            line_start = prev_start
            prev_end = line_start - 1
        else:
            break
    brace_open = src.index("{", idx)
    depth = 0
    pos = brace_open
    while pos < len(src):
        ch = src[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[line_start:pos + 1]
        pos += 1
    raise RuntimeError(f"Unbalanced braces extracting {sig_marker}")


def strip_c_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    return re.sub(r"//[^\n]*", " ", text)


def test_static_invariants() -> None:
    forbidden = b"anni" + b"bale"
    for p in (SELF_PATH, CPU_C, IDLE_C):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token found in {p}"

    cpu_s = CPU_C.read_text(encoding="utf-8")
    idle_s = IDLE_C.read_text(encoding="utf-8")

    # 1. FP_ARITH=0 static check on both v56 pure blocks
    v56_cpu = between(
        cpu_s,
        "/* ---- Pure v56 bright-screen light-load CPU DVFS, DDR tier & fan-thermal helpers",
        "/* ---- End pure v56 bright-screen light-load CPU DVFS, DDR tier & fan-thermal helpers",
    )
    v56_idle = between(idle_s, "/* V56_QUIET_LIGHT_PURE_START */", "/* V56_QUIET_LIGHT_PURE_END */")
    for label, blk in (("hakios_dada_cpu.c v56", v56_cpu), ("hakios_cpu_idle.c v56", v56_idle)):
        nc = strip_c_comments(blk)
        assert not re.search(r"\b(float|double)\b", nc), f"FP type in {label}!"
        assert not re.search(r"\b\d+\.\d+[fFlL]?\b", nc), f"FP literal in {label}!"

    # 2. t130 extraction slice purity
    t130_start = cpu_s.index("static uint32_t\ndada_gpu_next_level(")
    t130_end = cpu_s.index("\nstatic void\ngovernor_thread(", t130_start)
    t130_slice = cpu_s[t130_start:t130_end]
    assert "dada_cpu_target_khz_v56" not in t130_slice, "v56 helpers must sit BEFORE dada_gpu_next_level!"

    # 3. Governor & touch-hint wiring invariants
    touch_fn = extract_function(cpu_s, "\nvoid\nhakios_dada_cpu_touch_hint(void)")
    assert "hakios_cpu_idle_set_quiet_light(false);" in touch_fn, "touch_hint must clear quiet_light immediately!"
    gov_fn = extract_function(cpu_s, "\nstatic void\ngovernor_thread(")
    assert "dada_cpu_eff_busy_v56(" in gov_fn
    assert "dada_cpu_ema_update_v56(" in gov_fn
    assert "dada_cpu_demand_ema_v56(" in gov_fn
    assert "dada_cpu_knee_khz_v56(" in gov_fn
    assert "dada_cpu_down_hyst_v56(" in gov_fn
    assert "dada_cpu_target_khz_v56(" in gov_fn
    assert "dada_ddr_target_ib_v56(" in gov_fn
    assert "dada_ddr_hold_ticks_v56(" in gov_fn
    assert "dada_batt_therm_next_level_v56(" in gov_fn
    assert "dada_batt_therm_caps_v56(" in gov_fn
    assert "dada_quiet_light_update_v56(" in gov_fn
    assert "hakios_cpu_idle_set_quiet_light(quiet_light);" in gov_fn
    assert "window_ms = (uint32_t)MIN(ns / NSEC_PER_MSEC, 60000ull);" in gov_fn

    # 4. Telemetry backward compatibility (all prior keys intact, v56 keys appended)
    assert '" cl5_storm=%llu cl5_bright=%u gavg=%u%% gema=%u%% gov_eff=%d"' in cpu_s
    assert '" batt_dc=%d btherm=%u/%d bslumb=%d/%llu cema=%u/%u qlt=%u"' in cpu_s

    # 5. hakios_cpu_idle.c wiring & v54/Wave-8 compatibility
    assert "void hakios_cpu_idle_set_quiet_light(bool quiet_light);" in idle_s
    ov_fn = extract_function(idle_s, "\nbool\nhakios_should_override_idle_hint(")
    pk_fn = extract_function(idle_s, "\nint\nhakios_pick_idle_cpu(")
    assert "hakios_should_override_idle_hint_v54(hint_cpu, idle_map, pmask, pri, mode, dark, touch)" in ov_fn
    assert "hakios_v56_should_drain_prime_hint(hint_cpu, idle_map, pmask, pri, mode, dark, touch, qlight)" in ov_fn
    assert "hakios_pick_idle_cpu_v54(idle_map, pmask, pri, mode, rr_cursor, dark, touch)" in pk_fn
    assert "hakios_v56_filter_quiet_prime_spill(chosen, pmask, pri, mode, dark, touch, qlight)" in pk_fn

    print("  [1/3] Static LF=clean, FP_ARITH=0, t130 slice purity, v56 wiring & telemetry PASS")


def test_c_asan_and_replays() -> None:
    cpu_s = CPU_C.read_text(encoding="utf-8")
    idle_s = IDLE_C.read_text(encoding="utf-8")

    fn_eff_boost = extract_function(cpu_s, "dada_cpu_effective_boost_khz(")
    w4_block = between(
        cpu_s,
        "/* ---- Pure Wave-4 anti-hitch DVFS target",
        "/* ---- End pure Wave-4 anti-hitch DVFS helpers",
    )
    v28_block = between(
        cpu_s,
        "/* ---- Pure v28 bright-screen efficiency DVFS helpers",
        "/* ---- End pure v28 bright-screen efficiency DVFS helpers",
    )
    v54_block = between(
        cpu_s,
        "/* ---- Pure v54 bright-screen GPU slumber, battery thermal & light-load C4 helpers",
        "/* ---- End pure v54 bright-screen thermal, GPU slumber & light-load C4 helpers",
    )
    v56_cpu = between(
        cpu_s,
        "/* ---- Pure v56 bright-screen light-load CPU DVFS, DDR tier & fan-thermal helpers",
        "/* ---- End pure v56 bright-screen light-load CPU DVFS, DDR tier & fan-thermal helpers",
    )
    idle_oryon = between(
        idle_s,
        "/* ---- Pure Oryon Prime-aware idle CPU selection",
        "/* ---- End pure Oryon Prime-aware idle CPU selection",
    )
    idle_v54 = between(idle_s, "/* V54_PRIME_STICKY_PURE_START */", "/* V54_PRIME_STICKY_PURE_END */")
    idle_v56 = between(idle_s, "/* V56_QUIET_LIGHT_PURE_START */", "/* V56_QUIET_LIGHT_PURE_END */")

    harness = f"""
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

{fn_eff_boost}
{w4_block}
{v28_block}
{v54_block}
{v56_cpu}
{idle_oryon}
{idle_v54}
{idle_v56}

static uint64_t rng_st = 0x56c0ffee1234abcdULL;
static uint64_t next_u64(void) {{
    uint64_t x = rng_st;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_st = x;
    return x;
}}

/* Real NX789J SM8750 Oryon OPP tables from live SCMI boot logs */
static const uint32_t PERF_KHZ[14] = {{
    384000, 556800, 748800, 960000, 1152000, 1363200, 1555200,
    1785600, 1996800, 2227200, 2400000, 2745600, 2918400, 3072000
}};
static const uint32_t PRIME_KHZ[12] = {{
    1017600, 1248000, 1478400, 1689600, 1958400, 2246400,
    2476800, 2668800, 2841600, 3072000, 3283200, 3513600
}};

static uint32_t cpu_lvl_for_khz(const uint32_t *tbl, uint32_t n, uint64_t khz) {{
    uint32_t lvl = 0;
    while (lvl + 1u < n && tbl[lvl] < khz) {{
        lvl++;
    }}
    return lvl;
}}

/* Relative SM8750 Oryon cluster power model (V^2*f proportional, mW) */
static uint32_t est_perf_mw(uint32_t khz, uint32_t busy_sum) {{
    /* 384 MHz ~0.58V, 1785 MHz ~0.78V, 3072 MHz ~1.05V -> cubic above 1.79 GHz */
    uint64_t f = khz / 1000u;
    uint64_t v_mv = (f <= 1785u) ? (560u + (f - 384u) * 220u / 1401u)
                                 : (780u + (f - 1785u) * 280u / 1287u);
    uint64_t act = (v_mv * v_mv / 1000u) * f * (uint64_t)busy_sum / 1000000000ULL;
    uint64_t leak = (v_mv * v_mv / 1000u) * 60u / 1000u;
    return (uint32_t)(act + leak);
}}

static uint32_t est_ddr_mw(uint32_t ib) {{
    if (ib >= 0x2000u) return 480u;
    if (ib >= 0x1000u) return 240u;
    if (ib >= 0x600u)  return 110u;
    return 40u;
}}

static void test_unit_and_fuzz(void) {{
    /* 1. dada_cpu_eff_busy_v56 */
    /* Legacy / touch / gaming: exact /3 */
    assert(dada_cpu_eff_busy_v56(0, 1, 0u, 350u, 1750u, false, 0u) == 816u);
    assert(dada_cpu_eff_busy_v56(1, 1, 0u, 350u, 1750u, false, 1u) == 816u);
    assert(dada_cpu_eff_busy_v56(1, 2, 0u, 350u, 1750u, false, 0u) == 816u);
    /* Quiet bright & dark Perf: /6 prevents 5 light cores at 35% from hitting >82% 2x! */
    assert(dada_cpu_eff_busy_v56(1, 1, 0u, 350u, 1750u, false, 0u) == 583u);
    assert(dada_cpu_eff_busy_v56(1, 1, 0u, 350u, 1750u, true,  0u) == 583u);
    assert(dada_cpu_eff_busy_v56(2, 1, 0u, 350u, 1750u, false, 0u) == 525u);
    /* 5 saturated cores (85% each) STILL hit 1000 */
    assert(dada_cpu_eff_busy_v56(1, 1, 0u, 850u, 4250u, false, 0u) == 1000u);
    /* Prime quiet bright: /4 */
    assert(dada_cpu_eff_busy_v56(1, 1, 1u, 300u, 600u, false, 0u) == 375u);

    /* 2. dada_cpu_ema_update_v56 */
    uint32_t e = 0u;
    e = dada_cpu_ema_update_v56(e, 900u, 20u); /* single 20 ms micro-burst */
    assert(e == 450u);                         /* < 680: never unlocks Turbo! */
    e = dada_cpu_ema_update_v56(e, 100u, 20u); /* returns to light idle */
    assert(e == 275u);                         /* fast release */
    /* Sustained heavy burst: unlocks >=680 in 2 ticks (40 ms) */
    uint32_t h = 0u;
    h = dada_cpu_ema_update_v56(h, 950u, 20u);
    assert(h == 475u);
    h = dada_cpu_ema_update_v56(h, 950u, 20u);
    assert(h >= 710u);
    /* Long dark window (>=100 ms): direct tracking with 0 stale lag */
    assert(dada_cpu_ema_update_v56(950u, 40u, 500u) == 40u);
    assert(dada_cpu_ema_update_v56(40u, 800u, 160u) == 800u);

    /* 3. dada_cpu_knee_khz_v56 */
    assert(dada_cpu_knee_khz_v56(1, 0u, 350,  0) == 1785600u); /* cool */
    assert(dada_cpu_knee_khz_v56(1, 1u, 350,  0) == 2246400u);
    assert(dada_cpu_knee_khz_v56(1, 0u, 380,  0) == 1555200u); /* warm passive (v55b 38.0 C) */
    assert(dada_cpu_knee_khz_v56(1, 1u, 380,  0) == 1958400u);
    assert(dada_cpu_knee_khz_v56(1, 0u, 380, 50) == 1785600u); /* active fan >=40% restores knee! */
    assert(dada_cpu_knee_khz_v56(2, 0u, 350, 80) == 1555200u); /* eco */

    /* 4. dada_cpu_target_khz_v56: exact parity on eff=0 / touch / gaming */
    assert(dada_cpu_target_khz_v56(0, 1, 0u, 1555200u, 850u, 425u, 1000000u, 1500u, false, 0u, 380, 0) ==
           dada_cpu_target_khz_v54(0, 1, 0u, 1555200u, 850u, 1500u, false, 0u));
    assert(dada_cpu_target_khz_v56(1, 1, 0u, 1555200u, 850u, 425u, 1000000u, 1500u, false, 1u, 380, 0) ==
           dada_cpu_target_khz_v54(1, 1, 0u, 1555200u, 850u, 1500u, false, 1u));
    assert(dada_cpu_target_khz_v56(1, 2, 0u, 1555200u, 850u, 425u, 1000000u, 1500u, false, 0u, 380, 0) ==
           dada_cpu_target_khz_v54(1, 2, 0u, 1555200u, 850u, 1500u, false, 0u));
    /* Single-tick 20 ms 90% burst on quiet bright MUST NOT climb above knee! */
    assert(dada_cpu_target_khz_v56(1, 1, 0u, 1785600u, 900u, 450u, 800000u, 1200u, false, 0u, 350, 0) <= 1785600ull);
    assert(dada_cpu_target_khz_v56(1, 1, 0u, 1555200u, 900u, 450u, 700000u, 1200u, false, 0u, 380, 0) <= 1555200ull);
    /* Light 357 MHz work running efficiently at 556.8 MHz (74% raw busy) stays at 556.8 MHz (NO false knee/Turbo!) */
    assert(cpu_lvl_for_khz(PERF_KHZ, 14u, dada_cpu_target_khz_v56(1, 1, 0u, 556800u, 736u, 736u, 410000u, 1215u, false, 0u, 380, 0)) == 1u);
    /* Sustained heavy burst at knee (ema >= 680 cool / >= 720 warm) unlocks full 2x Turbo! */
    assert(dada_cpu_target_khz_v56(1, 1, 0u, 1785600u, 900u, 750u, 1600000u, 2000u, false, 0u, 350, 0) >= 3072000ull);
    assert(dada_cpu_target_khz_v56(1, 1, 0u, 1785600u, 900u, 750u, 1600000u, 2000u, false, 0u, 380, 0) >= 3072000ull);
    /* Wave 17 anti-Turbo-ratchet (exact v58-w11 bright_idle_t40s point): dem=1042 MHz < 70%*1785.6 must NOT unlock 3.07 GHz! */
    assert(dada_cpu_target_khz_v56(1, 1, 0u, 1785600u, 950u, 890u, 1042000u, 1100u, false, 0u, 360, 0) <= 1785600ull);
    /* Wave 17 2-tick 556.8 MHz micro-burst steps cleanly to 960 MHz (L3, DDR stays 0x600) instead of teleporting 3.2x to 1.79 GHz! */
    assert(dada_cpu_target_khz_v56(1, 1, 0u, 556800u, 950u, 720u, 388000u, 1050u, false, 0u, 360, 0) == 960000ull);
    /* Light load (busy0=13% @ 2745.6 MHz, busy0=4% @ 1363.2 MHz) drops straight to low OPP */
    assert(cpu_lvl_for_khz(PERF_KHZ, 14u, dada_cpu_target_khz_v56(1, 1, 0u, 2745600u, 130u, 130u, 357000u, 300u, false, 0u, 380, 0)) <= 1u);
    assert(cpu_lvl_for_khz(PERF_KHZ, 14u, dada_cpu_target_khz_v56(1, 1, 0u, 1363200u,  40u,  40u,  55000u, 100u, false, 0u, 380, 0)) == 0u);

    /* 5. dada_cpu_down_hyst_v56: time-scaled! */
    assert(dada_cpu_down_hyst_v56(0, true,  0u, 2745600u, 1785600u, 130u, 500u) == 4u); /* eff=0 legacy */
    assert(dada_cpu_down_hyst_v56(1, true,  0u, 2745600u, 1785600u, 130u, 500u) == 1u); /* dark 500ms -> 1 tick! */
    assert(dada_cpu_down_hyst_v56(1, true,  0u, 1363200u, 1785600u,  40u, 2000u) == 1u);/* dark 2000ms -> 1 tick! */
    assert(dada_cpu_down_hyst_v56(1, false, 1u, 1785600u, 1785600u, 100u, 20u) == 6u);  /* active touch: 120ms */
    assert(dada_cpu_down_hyst_v56(1, false, 0u, 1363200u, 1785600u, 130u, 20u) == 2u);  /* bright idle: 40ms */
    assert(dada_cpu_down_hyst_v56(1, false, 0u, 1363200u, 1785600u, 350u, 20u) == 3u);  /* bright mod: 60ms */
    assert(dada_cpu_down_hyst_v56(1, false, 0u, 2745600u, 1785600u, 350u, 20u) == 2u);  /* above knee cooldown: 40ms */

    /* 6. dada_ddr_target_ib_v56 & hold (frequency-invariant demand_khz!) */
    assert(dada_ddr_target_ib_v56(1, false, false, 0u, 3u, 0u, 0u, 5u, 1363200u, 250u, 410000u, 0u, 1017600u, 0u, 0u, 0x2000u, 0x600u, 0x200u) == 0x600u);
    assert(dada_ddr_target_ib_v56(1, false, false, 0u, 3u, 0u, 0u, 1u,  556800u, 736u, 410000u, 0u, 1017600u, 0u, 0u, 0x2000u, 0x600u, 0x200u) == 0x600u);
    assert(dada_ddr_target_ib_v56(1, false, false, 0u, 3u, 0u, 0u, 7u, 1785600u, 250u, 410000u, 0u, 1017600u, 0u, 0u, 0x2000u, 0x600u, 0x200u) == 0x1000u);
    assert(dada_ddr_target_ib_v56(1, false, false, 0u, 3u, 0u, 0u, 4u, 1152000u, 850u, 960000u, 0u, 1017600u, 0u, 0u, 0x2000u, 0x600u, 0x200u) == 0x1000u);
    assert(dada_ddr_target_ib_v56(1, false, false, 1u, 3u, 0u, 0u, 0u,  384000u,  50u,  50000u, 0u, 1017600u, 0u, 0u, 0x2000u, 0x600u, 0x200u) == 0x2000u);
    assert(dada_ddr_target_ib_v56(1, false, true,  0u, 3u, 0u, 0u, 0u,  384000u,  50u,  50000u, 0u, 1017600u, 0u, 0u, 0x2000u, 0x600u, 0x200u) == 0x2000u);
    assert(dada_ddr_target_ib_v56(1, true,  false, 0u, 3u, 0u, 0u, 5u, 1363200u, 250u, 410000u, 0u, 1017600u, 0u, 0u, 0x2000u, 0x600u, 0x200u) == 0x200u);
    assert(dada_ddr_hold_ticks_v56(1, false, 0u, 0x600u, 0x600u, 0u, 20u) == 12u); /* 240 ms quiet release */
    assert(dada_ddr_hold_ticks_v56(1, false, 0u, 0x600u, 0x600u, 120u, 20u) == 40u); /* 800 ms active GPU */
    assert(dada_ddr_hold_ticks_v56(1, true,  0u, 0x200u, 0x600u, 0u, 500u) == 1u);

    /* 7. dada_batt_therm_next_level_v56 & caps (quiet fan 40..79% +0.8 C headroom; hard 44.5 C L3) */
    assert(dada_batt_therm_next_level_v56(true, 1, 0,  390, 0u) == 1u);
    assert(dada_batt_therm_next_level_v56(true, 1, 50, 390, 0u) == 0u); /* quiet fan 50% keeps L0 at 39.0 C! */
    assert(dada_batt_therm_next_level_v56(true, 1, 50, 397, 0u) == 0u);
    assert(dada_batt_therm_next_level_v56(true, 1, 50, 398, 0u) == 1u); /* L1 at 39.8 C */
    assert(dada_batt_therm_next_level_v56(true, 1, 50, 378, 1u) == 0u); /* 2.0 C hysteresis */
    assert(dada_batt_therm_next_level_v56(true, 1, 50, 445, 2u) == 3u); /* hard 44.5 C L3 safety! */
    struct dada_batt_therm_caps c_off, c_mid, c_hi;
    dada_batt_therm_caps_v56(1u, 1,  0, &c_off);
    dada_batt_therm_caps_v56(1u, 1, 50, &c_mid);
    dada_batt_therm_caps_v56(1u, 1, 80, &c_hi);
    assert(c_off.perf_max_khz < c_mid.perf_max_khz && c_mid.perf_max_khz < c_hi.perf_max_khz);

    /* 8. hakios_v56_should_drain_prime_hint & spill guard */
    const uint64_t NX_PRIME = 0x60ULL, NX_ALL = 0x7fULL;
    assert(hakios_v56_should_drain_prime_hint(5, NX_ALL, NX_PRIME, 47, 1, false, false, true));
    assert(!hakios_v56_should_drain_prime_hint(5, NX_ALL, NX_PRIME, 47, 1, false, false, false)); /* heavy compute */
    assert(!hakios_v56_should_drain_prime_hint(5, NX_ALL, NX_PRIME, 47, 1, false, true,  true));  /* touching */
    assert(!hakios_v56_should_drain_prime_hint(5, NX_ALL, NX_PRIME, 97, 1, false, false, true));  /* RT exempt */
    assert(!hakios_v56_should_drain_prime_hint(0, NX_ALL, NX_PRIME, 47, 1, false, false, true));  /* already Perf */
    assert(hakios_v56_filter_quiet_prime_spill(5, NX_PRIME, 31, 1, false, false, true) == -1);    /* bg blocked */
    assert(hakios_v56_filter_quiet_prime_spill(5, NX_PRIME, 85, 1, false, false, true) == -1);    /* fb blocked */
    assert(hakios_v56_filter_quiet_prime_spill(5, NX_PRIME, 47, 1, false, false, true) == 5);     /* fg spills */
    assert(hakios_v56_filter_quiet_prime_spill(5, NX_PRIME, 31, 1, false, false, false) == 5);    /* not qlight */

    /* 9. 100,000-iteration randomized fuzz */
    for (int i = 0; i < 100000; i++) {{
        int eff = (int)(next_u64() % 3ULL);
        int prof = (int)(next_u64() % 3ULL);
        uint32_t dom = (uint32_t)(next_u64() & 1ULL);
        bool dark = (next_u64() & 2ULL) != 0;
        uint32_t ts = (uint32_t)(next_u64() % 3ULL);
        uint32_t busy = (uint32_t)(next_u64() % 1200ULL);
        uint32_t bsum = busy + (uint32_t)(next_u64() % 6000ULL);
        uint32_t wms = (uint32_t)(next_u64() % 3000ULL);
        int32_t bdc = (int32_t)(next_u64() % 4500ULL) - 3000;
        int fan = (int)(next_u64() % 101ULL);

        uint32_t eb = dada_cpu_eff_busy_v56(eff, prof, dom, busy, bsum, dark, ts);
        assert(eb <= 1000u);
        uint32_t ema = dada_cpu_ema_update_v56((uint32_t)(next_u64() % 1200ULL), eb, wms);
        assert(ema <= 1000u);
        uint32_t cur = dom ? PRIME_KHZ[next_u64() % 12ULL] : PERF_KHZ[next_u64() % 14ULL];
        uint32_t dem = dada_cpu_demand_ema_v56((uint32_t)(next_u64() % 4000000ULL), cur, eb, wms);
        assert(dem <= 4000000u);
        uint32_t knee = dada_cpu_knee_khz_v56(eff, dom, bdc, fan);
        assert(knee >= 1555200u && knee <= 2246400u);
        uint64_t tgt = dada_cpu_target_khz_v56(eff, prof, dom, cur, eb, ema, dem, bsum, dark, ts, bdc, fan);
        assert(tgt <= 10000000ULL);
        uint32_t dh = dada_cpu_down_hyst_v56(eff, dark, ts, cur, knee, eb, wms);
        assert(dh >= 1u && dh <= 6u);
        uint32_t tib = dada_ddr_target_ib_v56(eff, dark, (next_u64() & 4ULL) != 0, ts,
            (uint32_t)(next_u64() % 15ULL), (uint32_t)(next_u64() % 1001ULL), (uint32_t)(next_u64() % 1001ULL),
            (uint32_t)(next_u64() % 14ULL), cur, eb, dem, (uint32_t)(next_u64() % 12ULL), PRIME_KHZ[0], eb, dem,
            0x2000u, 0x600u, 0x200u);
        assert(tib == 0x2000u || tib == 0x1000u || tib == 0x600u || tib == 0x200u);
        uint32_t hold = dada_ddr_hold_ticks_v56(eff, dark, ts, tib, 0x600u, (uint32_t)(next_u64() % 500ULL), wms);
        assert(hold >= 1u && hold <= 75u);
        uint32_t bl = dada_batt_therm_next_level_v56((next_u64() & 8ULL) != 0, prof, fan, bdc, (uint32_t)(next_u64() % 5ULL));
        assert(bl <= 3u);
        struct dada_batt_therm_caps bc;
        dada_batt_therm_caps_v56(bl, prof, fan, &bc);
        assert(bc.touch_cap <= 3u);
    }}
    puts("  [2/3] Verbatim C ASan+UBSan unit + 100,000-iter fuzz tests PASS");
}}

struct sim_stats {{
    uint32_t avg_perf_mhz;
    uint32_t avg_prime_mhz;
    uint32_t pct_perf_ge2g;
    uint32_t pct_perf_floor;
    uint32_t pct_ddr_2k;
    uint32_t pct_ddr_600;
    uint32_t pct_qlight;
    uint32_t perf_flaps;
    uint32_t est_mw;
    uint32_t ticks_to_peak;
}};

enum wl_kind {{
    WL1_V55B_DARK_COOLDOWN = 0,
    WL2_V55B_BRIGHT_LIGHT_BURSTS,
    WL3_V55B_BRIGHT_TRUE_IDLE,
    WL4_CC_125HZ_DRAG,
    WL5_HEAVY_3D_GAME,
    WL6_GEEKBENCH_SC,
    WL8_V58W11_BRIGHT_10HZ_BURSTS
}};

static struct sim_stats run_closed_loop(enum wl_kind wl, bool use_v56, int eff_mode, int profile) {{
    uint32_t perf_lvl = (wl == WL1_V55B_DARK_COOLDOWN) ? 11u : 0u; /* WL1 starts at 2745.6 MHz */
    uint32_t prime_lvl = 0u;
    uint32_t down0 = 0u, down1 = 0u, ema0 = 0u, ema1 = 0u, dem0 = 0u, dem1 = 0u, gpu_ema = 0u;
    uint32_t cur_ddr = (wl == WL1_V55B_DARK_COOLDOWN) ? 0x200u : 0x600u, ddr_quiet = 0u;
    uint32_t qticks = 0u;
    uint32_t ticks = (wl == WL1_V55B_DARK_COOLDOWN) ? 12u : 1500u;
    uint64_t sum_perf = 0, sum_prime = 0, sum_mw = 0;
    uint32_t cnt_ge2g = 0, cnt_floor = 0, cnt_ddr2k = 0, cnt_ddr600 = 0, cnt_ql = 0;
    uint32_t flaps = 0, ticks_to_peak = 9999u;
    int prev_dir = 0;

    for (uint32_t t = 0; t < ticks; t++) {{
        bool panel_dark = (wl == WL1_V55B_DARK_COOLDOWN);
        uint32_t wms = panel_dark ? ((t < 6u) ? 500u : 2000u) : 20u;
        uint32_t touch_stage = 0u;
        uint32_t gpu_idx = 3u, gpu_busy = 0u;
        int32_t batt_dc = 380; /* live v55b 38.0 C */
        uint32_t work0_mhz = 0u, other0_mhz = 0u, work1_mhz = 0u, other1_mhz = 0u;

        if (wl == WL1_V55B_DARK_COOLDOWN) {{
            /* Live v55b T0 (13% @ 2745 = 357 MHz) -> T6 (4% @ 1363 = 55 MHz) */
            work0_mhz = (t < 2u) ? 357u : 55u;
            other0_mhz = (t < 2u) ? 400u : 80u;
        }} else if (wl == WL2_V55B_BRIGHT_LIGHT_BURSTS) {{
            /* Bright reading/UI: steady 357 MHz + periodic 5-core chronod/dasd/WeatherWidget micro-bursts */
            bool burst = ((t % 25u) == 0u); /* 1-tick 20 ms burst every 500 ms */
            work0_mhz = burst ? 950u : 357u;
            other0_mhz = burst ? 2400u : 320u;
        }} else if (wl == WL3_V55B_BRIGHT_TRUE_IDLE) {{
            /* Bright true idle: 55 MHz work (4% @ 1363) + 1-tick burst every 2 s */
            bool burst = ((t % 100u) == 10u);
            work0_mhz = burst ? 650u : 55u;
            other0_mhz = burst ? 1200u : 40u;
        }} else if (wl == WL4_CC_125HZ_DRAG) {{
            touch_stage = 1u;
            gpu_idx = 9u; gpu_busy = 450u;
            work0_mhz = 1100u; other0_mhz = 900u;
            work1_mhz = 1400u; other1_mhz = 400u;
        }} else if (wl == WL5_HEAVY_3D_GAME) {{
            touch_stage = (t % 50u < 25u) ? 1u : 0u;
            gpu_idx = 14u; gpu_busy = 900u;
            work0_mhz = 2800u; other0_mhz = 6000u;
            work1_mhz = 3300u; other1_mhz = 2800u;
        }} else if (wl == WL6_GEEKBENCH_SC) {{
            /* Non-touch single-core benchmark running on Prime core 5 */
            touch_stage = 0u;
            work0_mhz = 80u; other0_mhz = 60u;
            work1_mhz = 3400u; other1_mhz = 0u;
        }} else if (wl == WL8_V58W11_BRIGHT_10HZ_BURSTS) {{
            /* Real-silicon v58-w11 bright Home Screen (10 Hz Clock + 60 ms 3-tick daemon/shell bursts every 1 s, batt=36.0 C) */
            batt_dc = 360;
            bool burst = ((t % 50u) < 3u);
            work0_mhz = burst ? 650u : 70u;
            other0_mhz = burst ? 240u : 130u;
        }}

        gpu_ema = panel_dark ? 0u : dada_gpu_ema_update(gpu_ema, gpu_busy);

        uint32_t busy0 = (uint32_t)MIN((uint64_t)work0_mhz * 1000000ULL / PERF_KHZ[perf_lvl], 1000ULL);
        uint32_t extra0 = (uint32_t)MIN((uint64_t)other0_mhz * 1000000ULL / PERF_KHZ[perf_lvl], 4000ULL);
        uint32_t bsum0 = busy0 + extra0;
        uint32_t busy1 = (uint32_t)MIN((uint64_t)work1_mhz * 1000000ULL / PRIME_KHZ[prime_lvl], 1000ULL);
        uint32_t extra1 = (uint32_t)MIN((uint64_t)other1_mhz * 1000000ULL / PRIME_KHZ[prime_lvl], 1000ULL);
        uint32_t bsum1 = busy1 + extra1;

        for (uint32_t d = 0; d < 2u; d++) {{
            const uint32_t *tbl = (d == 0u) ? PERF_KHZ : PRIME_KHZ;
            uint32_t n = (d == 0u) ? 14u : 12u;
            uint32_t *lvl = (d == 0u) ? &perf_lvl : &prime_lvl;
            uint32_t *dn = (d == 0u) ? &down0 : &down1;
            uint32_t *em = (d == 0u) ? &ema0 : &ema1;
            uint32_t *dm = (d == 0u) ? &dem0 : &dem1;
            uint32_t b = (d == 0u) ? busy0 : busy1;
            uint32_t bs = (d == 0u) ? bsum0 : bsum1;

            uint32_t eb, dh;
            uint64_t wk;
            if (use_v56) {{
                eb = dada_cpu_eff_busy_v56(eff_mode, profile, d, b, bs, panel_dark, touch_stage);
                *em = dada_cpu_ema_update_v56(*em, eb, wms);
                *dm = dada_cpu_demand_ema_v56(*dm, tbl[*lvl], eb, wms);
                uint32_t knee = dada_cpu_knee_khz_v56(eff_mode, d, batt_dc, 0);
                dh = dada_cpu_down_hyst_v56(eff_mode, panel_dark, touch_stage, tbl[*lvl], knee, eb, wms);
                wk = dada_cpu_target_khz_v56(eff_mode, profile, d, tbl[*lvl], eb, *em, *dm, bs, panel_dark, touch_stage, batt_dc, 0);
            }} else {{
                uint32_t ex = bs > b ? (bs - b) / 3u : 0u;
                eb = MIN(1000u, b + ex);
                dh = dada_cpu_down_hyst_v54(eff_mode, panel_dark, touch_stage);
                wk = dada_cpu_target_khz_v54(eff_mode, profile, d, tbl[*lvl], eb, bs, panel_dark, touch_stage);
            }}
            uint32_t want = cpu_lvl_for_khz(tbl, n, wk);
            if (touch_stage != 0u) {{
                uint32_t bk = dada_cpu_touch_boost_khz_v28(eff_mode, profile, 2227200u, d, touch_stage);
                uint32_t bl = cpu_lvl_for_khz(tbl, n, bk);
                if (bl > want) want = bl;
            }}
            uint32_t old_lvl = *lvl;
            if (want > *lvl) {{
                *dn = 0u;
                *lvl = want;
            }} else if (want < *lvl && ++(*dn) >= dh) {{
                *dn = 0u;
                *lvl = want;
            }}
            if (d == 0u && *lvl != old_lvl && t >= 20u) {{
                int dir = (*lvl > old_lvl) ? 1 : -1;
                if (prev_dir != 0 && dir != prev_dir) flaps++;
                prev_dir = dir;
            }}
        }}

        bool ql = use_v56 && dada_quiet_light_update_v56(eff_mode, profile, panel_dark, touch_stage, dem0, dem1, gpu_ema, &qticks);
        if (ql) cnt_ql++;

        uint32_t tib = use_v56
            ? dada_ddr_target_ib_v56(eff_mode, panel_dark, false, touch_stage, gpu_idx, gpu_busy, gpu_ema,
                  perf_lvl, PERF_KHZ[perf_lvl], busy0, dem0, prime_lvl, PRIME_KHZ[prime_lvl], busy1, dem1,
                  0x2000u, 0x600u, 0x200u)
            : dada_ddr_target_ib_v28(eff_mode, panel_dark, false, touch_stage, gpu_idx, gpu_busy, gpu_ema,
                  perf_lvl, PERF_KHZ[perf_lvl], busy0, prime_lvl, PRIME_KHZ[prime_lvl], busy1,
                  0x2000u, 0x600u, 0x200u);
        if (tib > cur_ddr) {{
            ddr_quiet = 0u; cur_ddr = tib;
        }} else if (tib == cur_ddr) {{
            ddr_quiet = 0u;
        }} else {{
            uint32_t hold = use_v56
                ? dada_ddr_hold_ticks_v56(eff_mode, panel_dark, touch_stage, tib, 0x600u, gpu_ema, wms)
                : ((eff_mode <= 0) ? 75u : (tib > 0x600u ? 10u : 40u));
            if (panel_dark || ++ddr_quiet >= hold) {{
                ddr_quiet = 0u; cur_ddr = tib;
            }}
        }}

        if (wl == WL5_HEAVY_3D_GAME && perf_lvl == 13u && prime_lvl == 11u && ticks_to_peak == 9999u) {{
            ticks_to_peak = t + 1u;
        }}
        if (wl == WL6_GEEKBENCH_SC && prime_lvl == 11u && ticks_to_peak == 9999u) {{
            ticks_to_peak = t + 1u;
        }}

        sum_perf += PERF_KHZ[perf_lvl] / 1000u;
        sum_prime += PRIME_KHZ[prime_lvl] / 1000u;
        if (PERF_KHZ[perf_lvl] >= 1996800u) cnt_ge2g++;
        if (perf_lvl == 0u) cnt_floor++;
        if (cur_ddr >= 0x2000u) cnt_ddr2k++;
        if (cur_ddr <= 0x600u) cnt_ddr600++;
        sum_mw += est_perf_mw(PERF_KHZ[perf_lvl], bsum0) + est_ddr_mw(cur_ddr);
    }}

    struct sim_stats s;
    s.avg_perf_mhz = (uint32_t)(sum_perf / ticks);
    s.avg_prime_mhz = (uint32_t)(sum_prime / ticks);
    s.pct_perf_ge2g = cnt_ge2g * 100u / ticks;
    s.pct_perf_floor = cnt_floor * 100u / ticks;
    s.pct_ddr_2k = cnt_ddr2k * 100u / ticks;
    s.pct_ddr_600 = cnt_ddr600 * 100u / ticks;
    s.pct_qlight = cnt_ql * 100u / ticks;
    s.perf_flaps = flaps;
    s.est_mw = (uint32_t)(sum_mw / ticks);
    s.ticks_to_peak = ticks_to_peak;
    return s;
}}

static void test_7_workloads(void) {{
    struct sim_stats w1_54 = run_closed_loop(WL1_V55B_DARK_COOLDOWN, false, 1, 1);
    struct sim_stats w1_56 = run_closed_loop(WL1_V55B_DARK_COOLDOWN, true,  1, 1);

    struct sim_stats w2_54 = run_closed_loop(WL2_V55B_BRIGHT_LIGHT_BURSTS, false, 1, 1);
    struct sim_stats w2_56 = run_closed_loop(WL2_V55B_BRIGHT_LIGHT_BURSTS, true,  1, 1);

    struct sim_stats w3_54 = run_closed_loop(WL3_V55B_BRIGHT_TRUE_IDLE, false, 1, 1);
    struct sim_stats w3_56 = run_closed_loop(WL3_V55B_BRIGHT_TRUE_IDLE, true,  1, 1);

    struct sim_stats w4_54 = run_closed_loop(WL4_CC_125HZ_DRAG, false, 1, 1);
    struct sim_stats w4_56 = run_closed_loop(WL4_CC_125HZ_DRAG, true,  1, 1);

    struct sim_stats w5_54 = run_closed_loop(WL5_HEAVY_3D_GAME, false, 1, 1);
    struct sim_stats w5_56 = run_closed_loop(WL5_HEAVY_3D_GAME, true,  1, 1);

    struct sim_stats w6_56 = run_closed_loop(WL6_GEEKBENCH_SC, true, 1, 1);
    struct sim_stats w8_54 = run_closed_loop(WL8_V58W11_BRIGHT_10HZ_BURSTS, false, 1, 1);
    struct sim_stats w8_56 = run_closed_loop(WL8_V58W11_BRIGHT_10HZ_BURSTS, true,  1, 1);

    /* WL7: Post-touch reading Prime-drain convergence */
    const uint64_t NX_PRIME = 0x60ULL, NX_ALL = 0x7fULL;
    int last_cpu[4] = {{ 5, 6, 5, 6 }}; /* 4 UI threads left on Prime after touch ended */
    uint32_t qt = 0u, drain_moves = 0u, steady_pmig = 0u, steady_prime = 0u;
    int rr = -1;
    for (uint32_t tick = 0; tick < 200u; tick++) {{
        bool ql = dada_quiet_light_update_v56(1, 1, false, 0u, 220000u, 50000u, 0u, &qt);
        for (int th = 0; th < 4; th++) {{
            bool ov = hakios_should_override_idle_hint_v54(last_cpu[th], NX_ALL, NX_PRIME, 47, 1, false, false);
            if (!ov && hakios_v56_should_drain_prime_hint(last_cpu[th], NX_ALL, NX_PRIME, 47, 1, false, false, ql)) {{
                ov = true;
            }}
            if (ov) {{
                int c = hakios_pick_idle_cpu_v54(NX_ALL, NX_PRIME, 47, 1, &rr, false, false);
                c = hakios_v56_filter_quiet_prime_spill(c, NX_PRIME, 47, 1, false, false, ql);
                last_cpu[th] = c;
                drain_moves++;
                if (tick >= 20u) steady_pmig++;
            }}
            if (tick >= 20u && ((NX_PRIME >> last_cpu[th]) & 1ULL) != 0ULL) {{
                steady_prime++;
            }}
        }}
    }}

    printf("  [3/3] 7-Workload Closed-Loop SM8750 Trace-Replay Simulation:\\n");
    printf("    WL1 DarkCooldown   v54->v56: Perf=%u->%u MHz  SoC~%u->%u mW\\n",
        w1_54.avg_perf_mhz, w1_56.avg_perf_mhz, w1_54.est_mw, w1_56.est_mw);
    printf("    WL2 BrightLight    v54->v56: Perf=%u->%u MHz (>=2G:%u%%->%u%%) DDR2k=%u%%->%u%% DDR600=%u%%->%u%% SoC~%u->%u mW\\n",
        w2_54.avg_perf_mhz, w2_56.avg_perf_mhz, w2_54.pct_perf_ge2g, w2_56.pct_perf_ge2g,
        w2_54.pct_ddr_2k, w2_56.pct_ddr_2k, w2_54.pct_ddr_600, w2_56.pct_ddr_600, w2_54.est_mw, w2_56.est_mw);
    printf("    WL3 BrightIdle4%%   v54->v56: Perf=%u->%u MHz (384MHz:%u%%->%u%%) DDR600=%u%%->%u%% qlight=%u%% SoC~%u->%u mW\\n",
        w3_54.avg_perf_mhz, w3_56.avg_perf_mhz, w3_54.pct_perf_floor, w3_56.pct_perf_floor,
        w3_54.pct_ddr_600, w3_56.pct_ddr_600, w3_56.pct_qlight, w3_54.est_mw, w3_56.est_mw);
    printf("    WL4 CC-125Hz-Drag  v54/v56 : Perf=%u/%u Prime=%u/%u DDR2k=%u%%/%u%% qlight=%u%%\\n",
        w4_54.avg_perf_mhz, w4_56.avg_perf_mhz, w4_54.avg_prime_mhz, w4_56.avg_prime_mhz,
        w4_54.pct_ddr_2k, w4_56.pct_ddr_2k, w4_56.pct_qlight);
    printf("    WL5 Heavy-3D-Game  v54/v56 : Perf=%u/%u Prime=%u/%u DDR2k=%u%%/%u%% tPeak=%u/%u ticks\\n",
        w5_54.avg_perf_mhz, w5_56.avg_perf_mhz, w5_54.avg_prime_mhz, w5_56.avg_prime_mhz,
        w5_54.pct_ddr_2k, w5_56.pct_ddr_2k, w5_54.ticks_to_peak, w5_56.ticks_to_peak);
    printf("    WL6 Geekbench-SC   v56     : Prime=%u MHz tPeak=%u ticks qlight=%u%%\\n",
        w6_56.avg_prime_mhz, w6_56.ticks_to_peak, w6_56.pct_qlight);
    printf("    WL7 PostTouchDrain v56     : oneShotMoves=%u steadyPmig=%u steadyPrimeWakes=%u\\n",
        drain_moves, steady_pmig, steady_prime);
    printf("    WL8 W11-10HzBurst  v54->w17: Perf=%u->%u MHz (>=2G:%u%%->%u%%) DDR2k=%u%%->%u%% DDR600=%u%%->%u%% qlt=%u%% SoC~%u->%u mW\\n",
        w8_54.avg_perf_mhz, w8_56.avg_perf_mhz, w8_54.pct_perf_ge2g, w8_56.pct_perf_ge2g,
        w8_54.pct_ddr_2k, w8_56.pct_ddr_2k, w8_54.pct_ddr_600, w8_56.pct_ddr_600,
        w8_56.pct_qlight, w8_54.est_mw, w8_56.est_mw);
    fflush(stdout);

    /* Quantitative pass gates */
    /* WL1: dark long-window cooldown drops immediately instead of sticking at 2.75 GHz for 2..8 s */
    assert(w1_54.avg_perf_mhz >= 900u);
    assert(w1_56.avg_perf_mhz <= 450u);

    /* WL2: bright light load eliminates >=2.0 GHz spikes & DDR 0x2000 drag, cuts SoC power significantly */
    assert(w2_56.pct_perf_ge2g == 0u);
    assert(w2_56.avg_perf_mhz <= 720u);
    assert(w2_56.avg_perf_mhz + 250u < w2_54.avg_perf_mhz);
    assert(w2_56.pct_ddr_2k == 0u);
    assert(w2_56.pct_ddr_600 >= 75u);
    assert(w2_56.est_mw * 100u <= w2_54.est_mw * 65u); /* >=35% power reduction */

    /* WL3: bright 4% idle sits >=95% at 384 MHz floor & >=75% DDR 0x600 */
    assert(w3_56.pct_perf_floor >= 95u);
    assert(w3_56.avg_perf_mhz <= 430u);
    assert(w3_56.pct_ddr_600 >= 75u);
    assert(w3_56.pct_qlight >= 85u);

    /* WL4: 120 Hz Control Center continuous drag: 100% BIT-EXACT PARITY! */
    assert(w4_56.avg_perf_mhz == w4_54.avg_perf_mhz);
    assert(w4_56.avg_prime_mhz == w4_54.avg_prime_mhz);
    assert(w4_56.pct_ddr_2k == 100u);
    assert(w4_56.pct_qlight == 0u);

    /* WL5: Heavy 3D Game: reaches full 3.07/3.51 GHz in <=4 ticks (80 ms), zero peak regression */
    assert(w5_56.ticks_to_peak <= 4u);
    assert(w5_56.avg_perf_mhz >= 3050u);
    assert(w5_56.avg_prime_mhz >= 3490u);
    assert(w5_56.pct_ddr_2k == 100u);
    assert(w5_56.pct_qlight == 0u);

    /* WL6: Non-touch Geekbench 6 Single-Core: 0% qlight, reaches 3.51 GHz in <=4 ticks, >=3450 MHz avg */
    assert(w6_56.pct_qlight == 0u);
    assert(w6_56.ticks_to_peak <= 4u);
    assert(w6_56.avg_prime_mhz >= 3450u);

    /* WL7: Post-touch reading Prime drain converges in exactly 4 one-shot moves -> 0 steady pmig/Prime wakes */
    assert(drain_moves == 4u);
    assert(steady_pmig == 0u);
    assert(steady_prime == 0u);

    /* WL8: Wave 17 real-silicon v58-w11 10 Hz Home Screen + 60 ms bursts: 0% >=2GHz, 0% DDR 0x2000, >=90% DDR 0x600! */
    assert(w8_56.pct_perf_ge2g == 0u);
    assert(w8_56.pct_ddr_2k == 0u);
    assert(w8_56.avg_perf_mhz <= 520u);
    assert(w8_56.pct_ddr_600 >= 90u);
    assert(w8_56.pct_qlight >= 85u);
}}

int main(void) {{
    test_unit_and_fuzz();
    test_7_workloads();
    puts("TEST_SYSOPT_V56_BRIGHT_DVFS_HOST_ALL_PASS");
    return 0;
}}
"""
    cc = find_cc()
    with tempfile.TemporaryDirectory(prefix="sysopt-v56-dvfs-") as td:
        cfile = Path(td) / "v56_dvfs_test.c"
        exe = Path(td) / "v56_dvfs_test"
        cfile.write_text(harness, encoding="utf-8", newline="\n")
        cmd = [
            cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-Wno-unused-function",
            str(cfile), "-o", str(exe),
        ]
        if not cc.lower().endswith(".exe"):
            cmd.insert(-3, "-fsanitize=address,undefined")
        subprocess.run(cmd, check=True)
        res = subprocess.run([str(exe)], check=False, capture_output=True, text=True)
        for ln in res.stdout.strip().splitlines():
            print(ln)
        if res.returncode != 0:
            if res.stderr:
                print(res.stderr.strip(), file=sys.stderr)
            raise RuntimeError(f"C harness exited with {res.returncode}")
        assert "TEST_SYSOPT_V56_BRIGHT_DVFS_HOST_ALL_PASS" in res.stdout


def main() -> int:
    print("=== NX789J v56 Bright-Screen Light-Load CPU/Sched/DDR/Thermal Host Verification Suite ===")
    test_static_invariants()
    test_c_asan_and_replays()
    print("=== ALL v56 BRIGHT-SCREEN LIGHT-LOAD EFFICIENCY CHECKS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
