#!/usr/bin/env python3
"""Host dual-compiler (Clang + GCC) ASan+UBSan verification suite for v78 Wave 2 GPU Thermal/DVFS & Feed Floor.

Verifies directly against repository sources:
  - patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c
  - patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c
"""
from __future__ import annotations

import os
from pathlib import Path
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 and not sys.argv[1].startswith("-") else Path(__file__).resolve().parents[2]
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
GPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_gpu.c"
SELF_PATH = Path(__file__).resolve()


def extract_block(text: str, start_marker: str, end_marker: str) -> str:
    s = text.find(start_marker)
    assert s >= 0, f"Missing start marker: {start_marker!r}"
    e = text.find(end_marker, s + len(start_marker))
    assert e >= 0, f"Missing end marker: {end_marker!r}"
    return text[s:e]


def find_compilers() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    for name in ("clang", "gcc"):
        p = shutil.which(name)
        if p:
            real = os.path.realpath(p)
            if real not in seen:
                seen.add(real)
                found.append((name, p))
    if not found:
        raise RuntimeError("No C compiler (clang/gcc) found in PATH")
    return found


def gate1_static() -> tuple[str, str]:
    for p in (CPU_C, GPU_C, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
    py_compile.compile(str(SELF_PATH), doraise=True)

    cpu_txt = CPU_C.read_text(encoding="utf-8")
    gpu_txt = GPU_C.read_text(encoding="utf-8")

    for tok in (
        "g_gpu_therm_v78",
        "g_gpu_feed_floor",
        "nx789j_gpu_therm_v78",
        "nx789j_gpu_feed_floor",
        "hakios_dada_cpu_gpu_temp_dc",
        "hakios_dada_cpu_gpu_therm_v78_enabled",
        "hakios_dada_gpu_set_thermal_cap",
        "dada_gpu_thermal_step_cap_v78",
        "dada_ios_thermal_pressure_v78",
        "dada_gpu_next_level_v78",
        "dada_ddr_target_ib_v78",
        "dada_gpu_bridge_update_v79",
        "dada_cpu_burst_floor_khz_v78",
        "dada_gpu_bridge_eff_busy_w58",
        "dada_cpu_feed_eff_busy_w58",
    ):
        assert tok in cpu_txt, f"Missing {tok} in hakios_dada_cpu.c"

    for tok in (
        "gpu_therm_cap_idx",
        "hakios_dada_gpu_set_thermal_cap",
        "dada_gpu_active_hot_cutoff_v78",
        "dada_gpu_effective_min_v78",
        "dada_gpu_active_floor_index_v78",
        "dada_gpu_submit_floor_tier_w58",
        "hakios_dada_cpu_gpu_temp_dc",
        "hakios_dada_cpu_gpu_therm_v78_enabled",
    ):
        assert tok in gpu_txt, f"Missing {tok} in hakios_dada_gpu.c"

    cpu_v78_blk = extract_block(
        cpu_txt,
        "/* ---- Pure v78 SM8750 GPU thermal envelope",
        "/* ---- End pure v78 SM8750 GPU thermal envelope",
    )
    gpu_v78_blk = extract_block(
        gpu_txt,
        "/* Pure-integer v78 thermal-aligned active-render GPU floor",
        "\nstatic uint32_t\ngpu_current_active_floor(",
    )
    cap_start = gpu_txt.index("static inline uint32_t\ngpu_auto_cap_idx(void)")
    cap_end = gpu_txt.index("\n}", cap_start) + 2
    gpu_v78_blk += gpu_txt[cap_start:cap_end]
    w58_gpu_blk = extract_block(
        gpu_txt,
        "/* Pure-integer low-FPS / floating-overlay active-floor filter (v58",
        "\nstatic void\ntime_taken(",
    )
    gpu_v78_blk += "\n" + w58_gpu_blk

    for name, blk in (("hakios_dada_cpu.c", cpu_v78_blk), ("hakios_dada_gpu.c", gpu_v78_blk)):
        code_only = re.sub(r"/\*.*?\*/", "", blk, flags=re.S)
        code_only = re.sub(r"//[^\n]*", "", code_only)
        assert not re.search(r"\b(float|double)\b", code_only), f"Floating point type found in {name} v78 block"

    print("[PASS] Gate 1: static LF=0, FP_ARITH=0 & v78 symbol contracts PASS")
    return cpu_v78_blk, gpu_v78_blk


def gate2_dual_compiler(cpu_v78_blk: str, gpu_v78_blk: str) -> None:
    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define DADA_GPU_THERM_CRIT_DC_V68      1050
#define DADA_DDR_PEAK_MAX_IB_W47        0x3fffu
#define DADA_GPU_BURST_CPU_WIN_NS_W23E  350000000ULL
#define DADA_GPU_R1_LAUNCH_HOLD_NS_V70  200000000ull

/* Minimal faithful stubs for legacy base helpers invoked by v78/v79 wrappers */
struct dada_gpu_bridge_w54 {{
    uint16_t hi_ms;
    uint16_t lo_ms;
    uint8_t  sustained;
}};
static inline bool dada_gpu_bridge_update_w54(struct dada_gpu_bridge_w54 *st, int eff_mode,
    bool panel_dark, uint32_t window_ms, bool gpu_burst_active, uint32_t gpu_busy) {{
    (void)window_ms;
    if (!st || eff_mode <= 0 || panel_dark) {{
        if (st) {{ st->hi_ms = 0u; st->lo_ms = 0u; st->sustained = 0u; }}
        return false;
    }}
    bool heavy = (gpu_busy >= 500u) || (gpu_burst_active && gpu_busy >= 200u);
    if (heavy) st->sustained = 1u;
    return st->sustained != 0u;
}}
static inline uint32_t dada_gpu_thermal_step_cap_v68(bool nx789j, bool therm_split, int profile, int fan_duty,
    int32_t gpu_temp_dc, int32_t soc_temp_dc, int32_t bh, int32_t bc, int32_t bth, int32_t any_th,
    uint32_t cur_cap, uint32_t gpu_low, uint32_t gpu_high) {{
    (void)nx789j; (void)therm_split; (void)profile; (void)fan_duty; (void)bh; (void)bc; (void)bth; (void)any_th;
    if (gpu_temp_dc >= 1050 || soc_temp_dc > any_th) return gpu_low;
    if (gpu_temp_dc > 850) return cur_cap > gpu_low ? cur_cap - 1u : gpu_low;
    if (gpu_temp_dc < 780 && cur_cap < gpu_high) return cur_cap + 1u;
    return cur_cap;
}}

static inline int dada_ios_thermal_pressure_w52(bool nx789j, int fan_duty, int32_t soc_dc, int32_t gpu_dc,
    uint32_t batt_lvl, bool p0, bool p1, bool g) {{
    (void)nx789j; (void)fan_duty; (void)soc_dc; (void)p0; (void)p1; (void)g;
    if (gpu_dc >= 920) return 4;
    if (gpu_dc >= 860 || batt_lvl >= 3u) return 3;
    if (gpu_dc >= 800 || batt_lvl >= 2u) return 2;
    if (gpu_dc >= 720 || batt_lvl >= 1u) return 1;
    return 0;
}}

static inline uint32_t dada_gpu_next_level_v70(int eff_mode, int profile, bool panel_dark, uint32_t touch_stage,
    bool gpu_burst_active, bool gpu_sustained, uint32_t batt_therm_lvl, int32_t gpu_temp_dc,
    uint32_t gpu, uint32_t gpu_busy, uint32_t gpu_ema, uint32_t gpu_low, uint32_t gpu_cap,
    uint32_t eff_boost_lvl, uint32_t mid_idx, uint32_t gpu_speeds, uint32_t *gpu_down) {{
    (void)profile; (void)touch_stage; (void)gpu_ema; (void)eff_boost_lvl; (void)gpu_speeds;
    if (panel_dark) {{ *gpu_down = 0u; return gpu_low; }}
    if (eff_mode > 0 && batt_therm_lvl == 0u && gpu_temp_dc < 800 && gpu_sustained) {{
        if (gpu_burst_active || gpu_busy >= 300u) {{ *gpu_down = 0u; return gpu_cap; }}
        *gpu_down = 0u;
        return MIN(MAX(mid_idx, gpu_low), gpu_cap);
    }}
    return MIN(gpu, gpu_cap);
}}

static inline uint32_t dada_ddr_target_ib_w54(int eff_mode, bool panel_dark, bool cam_live, uint32_t touch_stage,
    bool compute_burst, bool gpu_burst_active, bool gpu_sustained,
    uint32_t gpu_idx, uint32_t gpu_busy, uint32_t gpu_ema,
    uint32_t perf_lvl, uint32_t perf_khz, uint32_t perf_busy, uint32_t perf_demand_khz,
    uint32_t prime_lvl, uint32_t prime_khz, uint32_t prime_busy, uint32_t prime_demand_khz,
    uint32_t ddr_peak_ib, uint32_t ddr_active_ib, uint32_t ddr_idle_ib, uint32_t ddr_dark_ib) {{
    (void)cam_live; (void)touch_stage; (void)compute_burst; (void)perf_lvl; (void)perf_khz;
    (void)perf_busy; (void)perf_demand_khz; (void)prime_lvl; (void)prime_khz; (void)prime_busy; (void)prime_demand_khz;
    if (panel_dark) return ddr_dark_ib;
    if (eff_mode <= 0) return ddr_active_ib;
    if (gpu_sustained && (gpu_burst_active || gpu_busy >= 300u) && gpu_idx >= 11u) {{
        return MIN(ddr_peak_ib, DADA_DDR_PEAK_MAX_IB_W47);
    }}
    if (gpu_busy >= 150u || gpu_ema >= 150u || gpu_burst_active) return ddr_active_ib;
    return ddr_idle_ib;
}}

static inline uint64_t dada_cpu_burst_floor_khz_w23e(int eff_mode, int profile, uint32_t domain,
    uint32_t eff_busy, uint32_t knee_khz, bool panel_dark, uint32_t batt_lvl,
    uint64_t touch_since_ns, uint64_t gburst_since_ns) {{
    (void)touch_since_ns;
    if (panel_dark || eff_mode != 1 || profile == 2 || batt_lvl >= 2u) return 0ull;
    if (gburst_since_ns < DADA_GPU_BURST_CPU_WIN_NS_W23E && eff_busy >= 750u) {{
        if (domain == 0u && eff_busy >= 920u) return MAX((uint64_t)knee_khz, 2227200ull);
        return (uint64_t)knee_khz;
    }}
    return 0ull;
}}

static inline bool dada_gpu_r1_inflight_burst_active(uint64_t now_ns, uint64_t r1_since_ns, bool panel_dark) {{
    if (panel_dark || r1_since_ns == 0ull || now_ns < r1_since_ns) return false;
    uint64_t elapsed = now_ns - r1_since_ns;
    return elapsed >= 12000000ull && elapsed <= 2000000000ull;
}}

static inline uint32_t dada_gpu_active_floor_index_v70(uint32_t active_floor_cfg, bool panel_dark_or_idle,
    int32_t soc_temp_dc, int32_t hot_dc, uint64_t now_ns, uint64_t last_mid_ns, uint64_t last_heavy_ns,
    uint64_t last_burst_ns, uint64_t last_r1_launch_ns, uint64_t r1_since_ns, uint32_t hold_ms,
    uint32_t boot_cap_idx, uint32_t speed_count) {{
    (void)last_mid_ns; (void)last_heavy_ns; (void)last_r1_launch_ns; (void)r1_since_ns; (void)hold_ms;
    if (active_floor_cfg == 0u || panel_dark_or_idle || speed_count <= 1u) return 0u;
    int32_t cutoff = hot_dc < 600 ? 600 : (hot_dc > 840 ? 840 : hot_dc);
    if (soc_temp_dc >= cutoff) return 0u;
    uint32_t top = speed_count - 1u;
    if (boot_cap_idx >= 1u && boot_cap_idx < top) top = boot_cap_idx;
    if (last_burst_ns != 0ull && now_ns >= last_burst_ns && (now_ns - last_burst_ns) < 400000000ull) return top;
    return 0u;
}}

{cpu_v78_blk}

#define GPU_SPEEDS 15u
static uint32_t gpu_therm_cap_idx, gpu_max_idx, gpu_boot_cap_idx;
{gpu_v78_blk}

static uint64_t rng = 0x78c0deface987654ULL;
static uint64_t next_u64(void) {{
    uint64_t x = rng;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    rng = x;
    return x;
}}

int main(void) {{
    assert(gpu_auto_cap_idx() == 14u);
    gpu_max_idx = 11u;
    assert(dada_gpu_effective_min_v78(0u, 14u, gpu_auto_cap_idx()) == 11u);
    gpu_therm_cap_idx = 9u;
    assert(gpu_auto_cap_idx() == 9u);
    gpu_boot_cap_idx = 8u;
    assert(gpu_auto_cap_idx() == 8u);
    assert(dada_gpu_frame_headroom(false, 500000, 60, 180000));
    assert(!dada_gpu_frame_headroom(false, 500000, 50, 150000));
    assert(!dada_gpu_frame_headroom(false, 500000, 60, 300000));
    assert(!dada_gpu_frame_headroom(false, 500000, 0, 0));
    assert(!dada_gpu_frame_headroom(false, 1000000, 120, 360000));
    assert(dada_gpu_frame_headroom(true, 125000, 15, 75000));
    assert(!dada_gpu_frame_headroom(true, 125000, 13, 50000));
    assert(!dada_gpu_frame_headroom(true, 125000, 15, 81000));
    assert(dada_touch_age_ticks(100, 99) == 1);
    assert(dada_touch_age_ticks(100, 100) == 0);
    assert(dada_touch_age_ticks(100, 101) == 0);
    uint32_t spare_us = 0;
    assert(dada_gpu_frame_cap(0, &spare_us, false, 500000, 60, 180000, 500) == 11);
    for (unsigned i = 0; i < 3; i++) {{
        assert(dada_gpu_frame_cap(11, &spare_us, false, 125000, 15, 54000, 500) == 11);
    }}
    assert(dada_gpu_frame_cap(11, &spare_us, false, 125000, 15, 54000, 500) == 10);
    assert(dada_gpu_frame_cap(10, &spare_us, false, 125000, 15, 63000, 500) == 10);
    assert(dada_gpu_frame_cap(10, &spare_us, false, 125000, 15, 66001, 500) == 11);
    assert(spare_us == 0);
    assert(dada_gpu_frame_cap(11, &spare_us, false, 125000, 15, 54000, 750) == 11);
    assert(spare_us == 0);
    assert(dada_gpu_frame_cap(10, &spare_us, true, 125000, 15, 54000, 500) == 0);
    assert(dada_gpu_frame_cap(11, &spare_us, false, 125000, 13, 54000, 500) == 0);
    /* 1. dada_gpu_thermal_step_cap_v78: holds 1100 MHz through 91.9 C passive / 94.9 C fan; critical >= 105 C */
    assert(dada_gpu_thermal_step_cap_v78(true, true, true, 1, 0, 919, 820, 750, 700, 850, 1050, 13u, 3u, 13u) == 13u);
    assert(dada_gpu_thermal_step_cap_v78(true, true, true, 1, 0, 921, 820, 750, 700, 850, 1050, 13u, 3u, 13u) == 12u);
    assert(dada_gpu_thermal_step_cap_v78(true, true, true, 1, 0, 981, 820, 750, 700, 850, 1050, 13u, 3u, 13u) == 11u);
    assert(dada_gpu_thermal_step_cap_v78(true, true, true, 1, 0, 1050, 820, 750, 700, 850, 1050, 13u, 3u, 13u) == 3u);
    assert(dada_gpu_thermal_step_cap_v78(true, true, true, 1, 80, 949, 820, 750, 700, 850, 1050, 13u, 3u, 13u) == 13u);
    assert(dada_gpu_thermal_step_cap_v78(true, true, true, 1, 80, 951, 820, 750, 700, 850, 1050, 13u, 3u, 13u) == 12u);
    assert(dada_gpu_thermal_step_cap_v78(true, true, true, 2, 80, 959, 820, 750, 700, 850, 1050, 13u, 3u, 13u) == 13u);
    assert(dada_gpu_thermal_step_cap_v78(true, true, true, 0, 0, 861, 800, 750, 700, 850, 1050, 13u, 3u, 13u) == 12u);
    /* Disabled -> exact v68 fallback */
    assert(dada_gpu_thermal_step_cap_v78(false, true, true, 1, 0, 880, 820, 750, 700, 850, 1050, 13u, 3u, 13u) == 12u);

    /* 2. dada_ios_thermal_pressure_v78: no premature SLEEPING/TRAPPING at 88-93 C GPU on cool battery */
    assert(dada_ios_thermal_pressure_v78(true, true, 0, 790, 915, 0u, false, false, false) == 2);
    assert(dada_ios_thermal_pressure_v78(true, true, 0, 790, 945, 0u, false, false, false) == 3);
    assert(dada_ios_thermal_pressure_v78(true, true, 0, 790, 990, 0u, false, false, false) == 4);
    assert(dada_ios_thermal_pressure_v78(true, true, 100, 790, 950, 0u, false, false, false) == 2);
    /* Battery thermal L1/L2/L3 stays supreme */
    assert(dada_ios_thermal_pressure_v78(true, true, 100, 500, 500, 3u, false, false, false) == 3);
    assert(dada_ios_thermal_pressure_v78(true, true, 100, 500, 500, 2u, false, false, false) == 2);
    assert(dada_ios_thermal_pressure_v78(false, true, 0, 790, 920, 0u, false, false, false) == 4);

    /* 3. dada_gpu_next_level_v78: holds 1100 MHz at 82 C (Fluid) and 20% busy alternation (Feature Matching) */
    uint32_t gdown = 5u;
    assert(dada_gpu_next_level_v78(true, 1, 1, false, 0u, false, true, 0u, 820, 9u, 200u, 200u, 3u, 13u, 9u, 9u, 14u, &gdown) == 13u);
    assert(gdown == 0u);
    /* At >= 88.0 C cool gate disables sustained snap */
    assert(dada_gpu_next_level_v78(true, 1, 1, false, 0u, false, true, 0u, 880, 9u, 200u, 200u, 3u, 13u, 9u, 9u, 14u, &gdown) == 9u);
    /* Dark screen always drops to gpu_low */
    assert(dada_gpu_next_level_v78(true, 1, 1, true, 0u, true, true, 0u, 500, 13u, 900u, 900u, 3u, 13u, 9u, 9u, 14u, &gdown) == 3u);
    /* Battery thermal L1 blocks v78 sustained snap */
    assert(dada_gpu_next_level_v78(true, 1, 1, false, 0u, false, true, 1u, 600, 9u, 200u, 200u, 3u, 13u, 9u, 9u, 14u, &gdown) == 9u);

    /* 4. dada_ddr_target_ib_v78: keeps 0x3fff peak at gpu_idx=9 (734 MHz) under sustained/heavy GPU, idle untouched */
    assert(dada_ddr_target_ib_v78(true, 1, false, false, 0u, false, false, true,
        9u, 200u, 200u, 0u, 1000000u, 100u, 500000u, 0u, 1017600u, 50u, 200000u,
        0x3fffu, 0x2000u, 0x600u, 0x200u) == 0x3fffu);
    /* Light Bilibili video (gpu_idx=3, gpu_sustained=false, busy=60): strictly idle DDR 0x600 */
    assert(dada_ddr_target_ib_v78(true, 1, false, false, 0u, false, false, false,
        3u, 60u, 60u, 0u, 384000u, 200u, 100000u, 0u, 1017600u, 50u, 100000u,
        0x3fffu, 0x2000u, 0x600u, 0x200u) == 0x600u);
    /* Dark standby: strictly 0x200 */
    assert(dada_ddr_target_ib_v78(true, 1, true, false, 0u, false, true, true,
        13u, 900u, 900u, 0u, 3072000u, 900u, 3000000u, 0u, 3513600u, 900u, 3000000u,
        0x3fffu, 0x2000u, 0x600u, 0x200u) == 0x200u);

    /* 5. dada_cpu_burst_floor_khz_v78: eliminates Background Blur CPU feed starvation, 0 impact on idle/video/dark */
    assert(dada_cpu_burst_floor_khz_v78(true, 1, 1, 0u, 350u, 1785600u, false, 0u, 5000000000ull, 50000000ull, true) == 1785600ull);
    assert(dada_cpu_burst_floor_khz_v78(true, 1, 1, 0u, 500u, 1785600u, false, 0u, 5000000000ull, 50000000ull, true) == 2227200ull);
    assert(dada_cpu_burst_floor_khz_v78(true, 1, 1, 0u, 720u, 1785600u, false, 0u, 5000000000ull, 50000000ull, true) == 2745600ull);
    assert(dada_cpu_burst_floor_khz_v78(true, 1, 1, 1u, 300u, 1958400u, false, 0u, 5000000000ull, 50000000ull, true) == 2246400ull);
    assert(dada_cpu_burst_floor_khz_v78(true, 1, 1, 1u, 600u, 1958400u, false, 0u, 5000000000ull, 50000000ull, true) == 2880000ull);
    /* v79: High-rate short submits (Background Blur: gburst_since_ns=UINT64_MAX, gpu_sustained=true) MUST activate feed floor! */
    assert(dada_cpu_burst_floor_khz_v78(true, 1, 1, 0u, 500u, 1785600u, false, 0u, 5000000000ull, UINT64_MAX, true) == 2227200ull);
    assert(dada_cpu_burst_floor_khz_v78(true, 1, 1, 0u, 720u, 1785600u, false, 0u, 5000000000ull, UINT64_MAX, true) == 2745600ull);
    assert(dada_cpu_burst_floor_khz_v78(true, 1, 1, 1u, 600u, 1958400u, false, 0u, 5000000000ull, UINT64_MAX, true) == 2880000ull);
    /* v79 sustained bridge: arms at 38% continuous GPU load in 140 ms, NEVER arms on 12% video, clears in 0 ms on panel_dark */
    {{
        struct dada_gpu_bridge_w54 bst = {{0, 0, 0}};
        for (int t = 0; t < 50; t++) {{
            assert(!dada_gpu_bridge_update_v79(&bst, true, 1, false, 20u, false, 120u));
        }}
        for (int t = 0; t < 6; t++) {{
            assert(!dada_gpu_bridge_update_v79(&bst, true, 1, false, 20u, false, 380u));
        }}
        assert(dada_gpu_bridge_update_v79(&bst, true, 1, false, 20u, false, 380u));
        assert(!dada_gpu_bridge_update_v79(&bst, true, 1, true, 20u, false, 380u));
        assert(bst.sustained == 0u && bst.hi_ms == 0u && bst.lo_ms == 0u);
    }}
    /* Inactive when !gpu_sustained (video/reading/idle), panel_dark, batt_lvl>=2, eco, or disabled */
    assert(dada_cpu_burst_floor_khz_v78(true, 1, 1, 0u, 500u, 1785600u, false, 0u, 5000000000ull, 50000000ull, false) == 0ull);
    assert(dada_cpu_burst_floor_khz_v78(true, 1, 1, 0u, 500u, 1785600u, true, 0u, 5000000000ull, 50000000ull, true) == 0ull);
    assert(dada_cpu_burst_floor_khz_v78(true, 1, 1, 0u, 500u, 1785600u, false, 2u, 5000000000ull, 50000000ull, true) == 0ull);
    assert(dada_cpu_burst_floor_khz_v78(false, 1, 1, 0u, 500u, 1785600u, false, 0u, 5000000000ull, 50000000ull, true) == 0ull);

    /* 6. Sawtooth killer: active_floor bounded by therm_cap_idx & MAX(soc_dc, gpu_dc) vs 88.0 C cutoff */
    assert(dada_gpu_active_hot_cutoff_v78(810, true) == 880);
    assert(dada_gpu_active_hot_cutoff_v78(810, false) == 810);
    assert(dada_gpu_active_hot_cutoff_v78(950, true) == 900);
    assert(dada_gpu_active_hot_cutoff_v78(760, true) == 760);
    /* therm_cap=8 (660 MHz) caps active_floor=13 -> 8 (ZERO sawtooth), explicit user min_idx=10 still works */
    assert(dada_gpu_effective_min_v78(0u, 13u, 8u) == 8u);
    assert(dada_gpu_effective_min_v78(10u, 13u, 8u) == 10u);
    assert(dada_gpu_active_floor_index_v78(7u, false, 780, 850, 810, true,
        1000000000ull, 0ull, 0ull, 950000000ull, 0ull, 0ull, 400u, 0u, 8u, 14u) == 8u);
    assert(dada_gpu_active_floor_index_v78(7u, false, 780, 850, 810, true,
        1000000000ull, 0ull, 0ull, 950000000ull, 0ull, 0ull, 400u, 0u, 13u, 14u) == 13u);
    /* GPU temp 88.0 C cuts off active_floor even if SoC temp is only 75.0 C! */
    assert(dada_gpu_active_floor_index_v78(7u, false, 750, 880, 810, true,
        1000000000ull, 0ull, 0ull, 950000000ull, 0ull, 0ull, 400u, 0u, 13u, 14u) == 0u);
    /* Dark screen always returns 0 */
    assert(dada_gpu_active_floor_index_v78(7u, true, 500, 500, 810, true,
        1000000000ull, 0ull, 0ull, 950000000ull, 0ull, 0ull, 400u, 0u, 13u, 14u) == 0u);

    /* 6b. Wave-58 frequency-scaled GPU bridge, CPU feed-floor & low-FPS active-floor guards */
    /* RE4 30 FPS static menu (~175-198 MHz real GPU work: 18% EMA @ 1100 MHz, 22.5% @ 734 MHz, or 48% @ 342 MHz) MUST NOT arm or keep gbr */
    assert(dada_gpu_bridge_eff_busy_w58(225u, 225u, 734u, false, false) == 0u);
    assert(dada_gpu_bridge_eff_busy_w58(480u, 480u, 342u, false, false) == 0u);
    assert(dada_gpu_bridge_eff_busy_w58(270u, 180u, 1100u, false, true) == 0u);  /* 30fps aliasing 27% spike on 18% EMA releases cleanly! */
    assert(dada_gpu_bridge_eff_busy_w58(225u, 200u, 734u, false, true) == 0u);
    /* Geekbench 7 Background Blur (38-45% @ 1100 MHz = 418-495 MHz, or 90% @ 342 MHz = 308 MHz) & bursts PASS */
    assert(dada_gpu_bridge_eff_busy_w58(380u, 380u, 1100u, false, false) == 380u);
    assert(dada_gpu_bridge_eff_busy_w58(900u, 750u, 342u, false, false) == 900u);
    assert(dada_gpu_bridge_eff_busy_w58(250u, 250u, 1100u, false, true) == 250u);
    assert(dada_gpu_bridge_eff_busy_w58(200u, 100u, 342u, true, false) == 200u);
    /* CPU feed floor: light <500 MHz demand at low OPP stays 0; genuine >=500 MHz or >=1.15 GHz feed passes */
    assert(dada_cpu_feed_eff_busy_w58(0u, 450u, 960000u, 350000u) == 0u);
    assert(dada_cpu_feed_eff_busy_w58(0u, 600u, 960000u, 580000u) == 600u);
    assert(dada_cpu_feed_eff_busy_w58(0u, 500u, 1555200u, 400000u) == 500u);
    assert(dada_cpu_feed_eff_busy_w58(1u, 300u, 1017600u, 200000u) == 0u);
    assert(dada_cpu_feed_eff_busy_w58(1u, 600u, 1958400u, 1200000u) == 600u);
    /* Low-FPS active_floor filter: 30 FPS untouched 4.8-8.5 ms R1 / 3.0 ms R0 -> 0; touch/60-120Hz/heavy >=10.5ms or >=30% duty -> kept */
    assert(dada_gpu_submit_floor_tier_w58(2u, 1u, 92160ull, 33300000ull, false) == 0u);
    assert(dada_gpu_submit_floor_tier_w58(2u, 1u, 163200ull, 33300000ull, false) == 0u);
    assert(dada_gpu_submit_floor_tier_w58(2u, 0u, 57600ull, 33300000ull, false) == 0u);
    assert(dada_gpu_submit_floor_tier_w58(2u, 0u, 57600ull, 33300000ull, true) == 2u);
    assert(dada_gpu_submit_floor_tier_w58(2u, 1u, 92160ull, 16600000ull, false) == 2u);
    assert(dada_gpu_submit_floor_tier_w58(2u, 1u, 192000ull, 33300000ull, false) == 2u);
    assert(dada_gpu_submit_floor_tier_w58(2u, 1u, 201600ull, 50000000ull, false) == 2u);
    assert(dada_gpu_submit_floor_tier_w58(3u, 1u, 300000ull, 50000000ull, false) == 3u);

    /* 7. 50,000-iteration fuzz invariant sweep */
    for (int i = 0; i < 50000; i++) {{
        bool en = (next_u64() & 1u) != 0;
        bool dark = (next_u64() & 1u) != 0;
        int prof = (int)(next_u64() % 3u);
        int fan = (int)(next_u64() % 101u);
        int32_t gdc = (int32_t)(next_u64() % 1300u) - 50;
        int32_t sdc = (int32_t)(next_u64() % 1300u) - 50;
        uint32_t cap = 3u + (uint32_t)(next_u64() % 11u);
        uint32_t ncap = dada_gpu_thermal_step_cap_v78(en, true, true, prof, fan, gdc, sdc,
            750, 700, 850, 1050, cap, 3u, 13u);
        assert(ncap >= 3u && ncap <= 13u);
        if (gdc >= 1050 || sdc > 1050) {{
            assert(ncap == 3u);
        }}

        uint32_t blvl = (uint32_t)(next_u64() % 4u);
        int tp = dada_ios_thermal_pressure_v78(en, true, fan, sdc, gdc, blvl, false, false, false);
        assert(tp >= 0 && tp <= 4);
        if (blvl >= 3u) assert(tp >= 3);

        uint32_t gd = 0u;
        uint32_t cur_g = 3u + (uint32_t)(next_u64() % 11u);
        uint32_t gbusy = (uint32_t)(next_u64() % 1001u);
        bool gbr = (next_u64() & 1u) != 0;
        bool gba = (next_u64() & 1u) != 0;
        uint32_t ng = dada_gpu_next_level_v78(en, 1, prof, dark, 0u, gba, gbr, blvl, gdc,
            cur_g, gbusy, gbusy, 3u, ncap, 9u, 9u, 14u, &gd);
        assert(ng >= 3u && ng <= ncap);
        if (dark) assert(ng == 3u);

        uint32_t dom = (uint32_t)(next_u64() & 1u);
        uint32_t cbusy = (uint32_t)(next_u64() % 1001u);
        uint64_t gbs = next_u64() % 600000000ull;
        uint64_t fl = dada_cpu_burst_floor_khz_v78(en, 1, prof, dom, cbusy, 1785600u, dark, blvl,
            5000000000ull, gbs, gbr);
        if (dark || blvl >= 2u || prof == 2) {{
            assert(fl == 0ull);
        }}

        uint32_t af = dada_gpu_active_floor_index_v78(7u, dark, sdc, gdc, 810, en,
            1000000000ull, 950000000ull, 950000000ull, 950000000ull, 950000000ull, 950000000ull,
            400u, 0u, ncap, 14u);
        if (dark) {{
            assert(af == 0u);
        }} else {{
            assert(af <= ncap);
        }}
        uint32_t emin = dada_gpu_effective_min_v78(0u, af, ncap);
        assert(emin <= ncap);
    }}

    printf("V78_WAVE2_HOST_TESTS_PASS\\n");
    return 0;
}}
"""
    compilers = find_compilers()
    with tempfile.TemporaryDirectory(prefix="test_v78_gpu_wave2_") as td:
        src = Path(td) / "test_v78.c"
        src.write_text(harness, encoding="utf-8", newline="\n")
        for name, cc in compilers:
            exe = Path(td) / f"test_v78_{name}"
            cmd = [
                cc, "-std=c11", "-O2", "-g",
                "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                str(src), "-o", str(exe),
            ]
            subprocess.run(cmd, check=True)
            r = subprocess.run([str(exe)], check=True, capture_output=True, text=True)
            assert "V78_WAVE2_HOST_TESTS_PASS" in r.stdout
            print(f"[PASS] Gate 2 ({name} ASan+UBSan + 50k fuzz): PASS")


def main() -> None:
    cpu_blk, gpu_blk = gate1_static()
    gate2_dual_compiler(cpu_blk, gpu_blk)
    print("ALL_V78_WAVE2_GATES_PASS")


if __name__ == "__main__":
    main()
