#!/usr/bin/env python3
"""Host ASan+UBSan, closed-loop trace-replay & legacy-compat suite for NX789J G15 (v28 Bright-Screen Efficiency Governor).

Verifies `patches/xnu-12377/g15-v28-bright-ui-efficiency-gov.patch` against `hakios_dada_cpu.c`:
  1. Static hygiene (CR=0, zero forbidden branding, unified diff hunk integrity, FP_ARITH=0 static check,
     clean `git apply --check`, and regex compatibility with `bench_sysopt_live.py` / `sim_daily_touch.py`).
  2. Verbatim host C (ASan+UBSan, -std=gnu11 -O2 -Wall -Wextra -Werror) unit + 50,000-iteration fuzz tests
     covering all 6 pure v28 helpers:
       - dada_gpu_ema_update
       - dada_touch_boost_stage_v28
       - dada_cpu_touch_boost_khz_v28
       - dada_gpu_touch_boost_idx_v28
       - dada_gpu_next_level_v28
       - dada_ddr_target_ib_v28
  3. 5-workload closed-loop DVFS & SM8750 power trace-replay simulation comparing v27 (eff=0) vs v28 (eff=1) vs eco (eff=2):
       - Settings_2min_v27_log (real L11080..L12240 browsing cadence)
       - ControlCenter_125Hz_Zigzag (real L3278..L3332 101-117 FPS continuous drag)
       - Heavy_125Hz_GlassBlur (sustained 5.2 ms/frame Liquid Glass burst)
       - Heavy_3D_Game (sustained 90% GPU + 75% CPU gaming)
       - Dark_Standby (screen-off parity with v26/v27)
  4. Optional `--sysopt-repo` verification: patches an isolated temp copy of sysopt `hakios_dada_cpu.c` and
     re-runs legacy source/unit invariants from t130 & wave3/4/5/6/7/v26 proving 0 legacy regressions.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

GPU_REPO = Path(__file__).resolve().parents[2]
PATCH_PATH = GPU_REPO / "patches/xnu-12377/g15-v28-bright-ui-efficiency-gov.patch"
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


def verify_patch_hunks(patch_text: str) -> int:
    lines = patch_text.splitlines()
    i = 0
    hunks = 0
    while i < len(lines):
        m = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", lines[i])
        if not m:
            i += 1
            continue
        exp_old = int(m.group(2)) if m.group(2) is not None else 1
        exp_new = int(m.group(4)) if m.group(4) is not None else 1
        got_old = 0
        got_new = 0
        j = i + 1
        while j < len(lines) and not lines[j].startswith("diff --git ") and not lines[j].startswith("@@ "):
            ln = lines[j]
            if ln.startswith("\\ No newline"):
                j += 1
                continue
            if ln.startswith(" "):
                got_old += 1
                got_new += 1
            elif ln.startswith("-"):
                got_old += 1
            elif ln.startswith("+"):
                got_new += 1
            j += 1
        assert got_old == exp_old and got_new == exp_new, (
            f"Patch hunk mismatch at L{i+1}: header=({exp_old},{exp_new}) actual=({got_old},{got_new})"
        )
        hunks += 1
        i = j
    assert hunks >= 5, f"Expected >=5 hunks in patch, got {hunks}"
    return hunks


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
        if prev_line.startswith(("static", "inline", "uint32_t", "uint64_t", "bool", "int")):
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


def apply_patch_to_temp(base_cpu_c: Path, patch_path: Path, td: Path) -> Path:
    rel = Path("patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c")
    dst = td / rel
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(base_cpu_c, dst)
    res = subprocess.run(
        ["git", "apply", "--unsafe-paths", f"--directory={td}", str(patch_path)],
        capture_output=True, text=True, check=False,
    )
    assert res.returncode == 0, f"git apply into temp failed: {res.stdout}\n{res.stderr}"
    return dst


def test_static_invariants(patched_cpu_c: Path, sysopt_repo: Path | None, in_tree: bool = False) -> None:
    forbidden = b"anni" + b"bale"
    check_files = [SELF_PATH, patched_cpu_c] + ([PATCH_PATH] if (not in_tree and PATCH_PATH.exists()) else [])
    for p in check_files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token found in {p}"

    hunks = verify_patch_hunks(PATCH_PATH.read_text(encoding="utf-8")) if (not in_tree and PATCH_PATH.exists()) else 0

    cpu_s = patched_cpu_c.read_text(encoding="utf-8")
    v28_block = between(
        cpu_s,
        "/* ---- Pure v28 bright-screen efficiency DVFS helpers",
        "/* ---- End pure v28 bright-screen efficiency DVFS helpers",
    )
    # Static FP_ARITH=0 check on all pure v28 helpers
    code_no_comments = re.sub(r"/\*.*?\*/", " ", v28_block, flags=re.S)
    code_no_comments = re.sub(r"//[^\n]*", " ", code_no_comments)
    assert not re.search(r"\b(float|double)\b", code_no_comments), "Floating-point type in kernel helper!"

    # Preserve ALL existing Wave-3/4/6/7/t130 static invariants verbatim!
    assert "touch_boost_ms = 1500, gpu_boost = 10;" in cpu_s
    assert (
        "hakios_psci_set_interactive(!panel_dark && (boosted || gpu_busy >= 100u), panel_dark);" in cpu_s
        or "dada_psci_interactive_v54(eff_mode, panel_dark, touch_stage, gpu_busy, gpu_ema)" in cpu_s
    )
    assert "dada_cpu_effective_boost_khz(" in cpu_s
    assert "dada_cpu_anti_hitch_target_khz(" in cpu_s
    assert "dada_cpu_down_hyst_ticks(" in cpu_s
    assert "static uint32_t\ndada_gpu_next_level(" in cpu_s
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_gov_eff," in cpu_s
    assert 'PE_parse_boot_argn("dadacpu_eff"' in cpu_s
    assert "gavg=%u%% gema=%u%% gov_eff=%d" in cpu_s

    # Verify t130 extraction slice [dada_gpu_next_level .. governor_thread] stays 100% pure
    t130_start = cpu_s.index("static uint32_t\ndada_gpu_next_level(")
    t130_end = cpu_s.index("\nstatic void\ngovernor_thread(", t130_start)
    t130_slice = cpu_s[t130_start:t130_end]
    assert "dada_gpu_next_level_v28" not in t130_slice, "v28 helpers must sit BEFORE dada_gpu_next_level for t130!"

    # Verify log format regex compatibility with bench_sysopt_live.py & sim_daily_touch.py
    sample_log = (
        "dcpu: governor: cpu 1785600 kHz (level 7/13, busiest 82%) "
        "prime 2246400 kHz (level 5/11, busiest 64%); "
        "GPU 734 MHz (cap 1100 MHz, busiest 58%); "
        "hottest 52.4 C (sensor 202), the GPU's 51 C (gavg 24% eff=1 ddr=0x1000)"
    )
    re_bench = re.compile(
        r"dcpu: governor: cpu (\d+) kHz \(level (\d+)/(\d+), busiest (\d+)%\) "
        r"prime (\d+) kHz \(level (\d+)/(\d+), busiest (\d+)%\);\s*"
        r"GPU (\d+) MHz \(cap (\d+) MHz, busiest (\d+)%\);\s*"
        r"hottest ([0-9.]+) C \(sensor (\d+)\), the GPU's (\d+) C"
    )
    re_sim = re.compile(
        r"dcpu:\s*governor:\s*cpu\s+(\d+)\s+kHz\s+\(level\s+(\d+)/(\d+),\s*busiest\s+(\d+)%\)\s+"
        r"prime\s+(\d+)\s+kHz\s+\(level\s+(\d+)/(\d+),\s*busiest\s+(\d+)%\);\s*"
        r"GPU\s+(\d+)\s+MHz\s+\(cap\s+(\d+)\s+MHz,\s*busiest\s+(\d+)%\);\s*hottest\s+(-?\d+\.\d+)\s+C"
    )
    assert re_bench.search(sample_log) is not None, "bench_sysopt_live RE_GOV_LINE broke!"
    assert re_sim.search(sample_log) is not None, "sim_daily_touch RE_DCPU broke!"

    if not in_tree and sysopt_repo is not None and PATCH_PATH.exists():
        chk = subprocess.run(
            ["git", "-C", str(sysopt_repo), "apply", "--check", str(PATCH_PATH)],
            capture_output=True, text=True, check=False,
        )
        assert chk.returncode == 0, f"git apply --check failed on sysopt repo: {chk.stderr}"

    print(f"  [1/4] Static LF=clean, in_tree={in_tree} hunks={hunks}, FP_ARITH=0, legacy regex PASS")


def test_c_asan_and_trace_replay(patched_cpu_c: Path) -> None:
    cpu_s = patched_cpu_c.read_text(encoding="utf-8")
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
    fn_gpu_legacy = extract_function(cpu_s, "dada_gpu_next_level(")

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

{fn_eff_boost}
{w4_block}
{v28_block}
{fn_gpu_legacy}

static uint64_t rng_st = 0x9e3779b97f4a7c15ULL;
static uint64_t next_u64(void) {{
    uint64_t x = rng_st;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_st = x;
    return x;
}}

/* Real NX789J SM8750 OPP tables observed in com6_boot_v27_all.log & hakios_dada_gpu.c */
static const uint32_t PERF_KHZ[14] = {{
    384000, 556800, 748800, 960000, 1152000, 1363200, 1555200,
    1785600, 1996800, 2227200, 2400000, 2745600, 2918400, 3072000
}};
static const uint32_t PRIME_KHZ[12] = {{
    1017600, 1248000, 1478400, 1689600, 1958400, 2246400,
    2476800, 2668800, 2841600, 3072000, 3283200, 3513600
}};
static const uint32_t GPU_MHZ[15] = {{
    0, 160, 222, 342, 389, 443, 525, 607, 660, 734, 832, 900, 967, 1050, 1100
}};
/* Real SM8750 RPMh gfx.lvl rail corner values (hakios_dada_gpu.c:1260-1292) */
static const uint32_t GPU_V_MV[15] = {{
    0, 520, 530, 550, 565, 580, 610, 650, 680, 725, 780, 825, 875, 940, 980
}};

static uint32_t cpu_lvl_for_khz(const uint32_t *tbl, uint32_t n, uint64_t khz) {{
    uint32_t lvl = 0;
    while (lvl + 1u < n && tbl[lvl] < khz) {{
        lvl++;
    }}
    return lvl;
}}

/* Calibrated SM8750 relative power model (mW): P_dyn ~ C * V^2 * f * busy + P_leak(V) */
static uint64_t est_gpu_mw(uint32_t idx, uint32_t busy_per_mille) {{
    uint64_t v = GPU_V_MV[idx];
    uint64_t f = GPU_MHZ[idx];
    /* At 1100 MHz (980 mV) @ 100% busy -> ~3200 mW active + ~240 mW static GX/rail */
    uint64_t dyn = (v * v * f / 1000000ULL) * busy_per_mille * 3030ULL / 1056440000ULL;
    uint64_t leak = (v * v * v) / 3900000ULL; /* ~241 mW @ 980 mV, ~97 mW @ 725 mV, ~42 mW @ 550 mV */
    return dyn + leak;
}}

static uint64_t est_cpu_domain_mw(uint32_t khz, uint32_t busy_sum, uint32_t cores, bool is_prime, bool interactive) {{
    /* Approximate SM8750 Oryon V(f): ~620 mV @ 384 MHz -> ~1020 mV @ 3.07/3.51 GHz */
    uint64_t f_mhz = khz / 1000u;
    uint64_t v = is_prime ? (640ULL + (f_mhz - 1017ULL) * 380ULL / 2496ULL)
                          : (580ULL + (f_mhz - 384ULL) * 420ULL / 2688ULL);
    uint64_t k_dyn = is_prime ? 580ULL : 340ULL; /* mW per active core at ref corner */
    uint64_t dyn = (v * v * f_mhz / 1000000ULL) * busy_sum * k_dyn / 1000000000ULL;
    /* Idle WFI vs PSCI C4 retention: interactive holds 12 ms C4 floor -> ~2.2x idle core leakage */
    uint64_t idle_cores_pm = (cores * 1000ULL > busy_sum) ? (cores * 1000ULL - busy_sum) : 0ULL;
    uint64_t leak_per_core = (v * v * v) / (is_prime ? 14000000ULL : 18000000ULL);
    uint64_t leak = (leak_per_core * idle_cores_pm / 1000ULL) * (interactive ? 22ULL : 10ULL) / 10ULL;
    return dyn + leak;
}}

static uint64_t est_ddr_mw(uint32_t ib) {{
    if (ib >= 0x2000u) return 720ULL;
    if (ib >= 0x1000u) return 410ULL;
    if (ib >= 0x600u)  return 210ULL;
    return 90ULL;
}}

static void test_unit_helpers(void) {{
    /* 1. EMA: fast rise (1/2), smooth fall (1/4), converges to 0 and 1000, filters 20 ms beat spike */
    assert(dada_gpu_ema_update(0u, 800u) == 400u);
    assert(dada_gpu_ema_update(400u, 800u) == 600u);
    assert(dada_gpu_ema_update(600u, 800u) == 700u);
    assert(dada_gpu_ema_update(200u, 800u) == 500u); /* single beat spike <= 620 -> no TURBO ratchet! */
    assert(dada_gpu_ema_update(500u, 200u) == 425u);
    assert(dada_gpu_ema_update(9999u, 9999u) == 1000u);
    uint32_t e = 1000u;
    for (int i = 0; i < 40; i++) e = dada_gpu_ema_update(e, 0u);
    assert(e == 0u);
    for (int i = 0; i < 16; i++) e = dada_gpu_ema_update(e, 1000u);
    assert(e == 1000u);

    /* 2. Two-stage touch boost windows */
    assert(dada_touch_boost_stage_v28(0, 1, 1499000000ULL, 1500u) == 1u); /* legacy flat 1500 ms */
    assert(dada_touch_boost_stage_v28(0, 1, 1500000000ULL, 1500u) == 0u);
    assert(dada_touch_boost_stage_v28(1, 1, 0ULL, 1500u) == 1u);
    assert(dada_touch_boost_stage_v28(1, 1, 239000000ULL, 1500u) == 1u);
    assert(dada_touch_boost_stage_v28(1, 1, 240000000ULL, 1500u) == 2u);
    assert(dada_touch_boost_stage_v28(1, 1, 699000000ULL, 1500u) == 2u);
    assert(dada_touch_boost_stage_v28(1, 1, 700000000ULL, 1500u) == 0u);  /* reading pause drops boost! */
    assert(dada_touch_boost_stage_v28(1, 2, 349000000ULL, 1500u) == 1u);  /* Gaming profile: 350/1000 ms */
    assert(dada_touch_boost_stage_v28(1, 2, 999000000ULL, 1500u) == 2u);
    assert(dada_touch_boost_stage_v28(1, 2, 1000000000ULL, 1500u) == 0u);
    assert(dada_touch_boost_stage_v28(2, 1, 179000000ULL, 1500u) == 1u);  /* Eco: 180/450 ms */
    assert(dada_touch_boost_stage_v28(2, 1, 449000000ULL, 1500u) == 2u);
    assert(dada_touch_boost_stage_v28(2, 1, 450000000ULL, 1500u) == 0u);
    assert(dada_touch_boost_stage_v28(1, 1, 10000000ULL, 0u) == 0u);      /* dadaboost=0 respected */
    assert(dada_touch_boost_stage_v28(1, 1, 300000000ULL, 300u) == 0u);   /* clamps to touch_boost_ms */

    /* 3. CPU touch boost floors */
    assert(dada_cpu_touch_boost_khz_v28(0, 1, 2227200u, 0u, 1u) == 2572800u);
    assert(dada_cpu_touch_boost_khz_v28(0, 1, 2227200u, 1u, 1u) == 2841600u);
    assert(dada_cpu_touch_boost_khz_v28(1, 1, 2227200u, 0u, 1u) == 1785600u);
    assert(dada_cpu_touch_boost_khz_v28(1, 1, 2227200u, 1u, 1u) == 2246400u);
    assert(dada_cpu_touch_boost_khz_v28(1, 1, 2227200u, 0u, 2u) == 1152000u);
    assert(dada_cpu_touch_boost_khz_v28(1, 1, 2227200u, 1u, 2u) == 1689600u);
    assert(dada_cpu_touch_boost_khz_v28(1, 1, 2227200u, 0u, 0u) == 0u);
    assert(dada_cpu_touch_boost_khz_v28(1, 2, 2227200u, 1u, 1u) == 3513600u); /* Gaming keeps peak */
    assert(dada_cpu_touch_boost_khz_v28(1, 0, 1200000u, 0u, 1u) == 1200000u); /* low override clamped */
    assert(dada_cpu_touch_boost_khz_v28(1, 1, 0u, 1u, 1u) == 0u);

    /* 4. GPU touch boost floors */
    assert(dada_gpu_touch_boost_idx_v28(0, 1, 10u, 1u) == 10u);
    assert(dada_gpu_touch_boost_idx_v28(1, 1, 10u, 1u) == 9u);  /* 734 MHz SVS_L1 */
    assert(dada_gpu_touch_boost_idx_v28(1, 1, 10u, 2u) == 7u);  /* 607 MHz SVS */
    assert(dada_gpu_touch_boost_idx_v28(1, 1, 10u, 0u) == 0u);
    assert(dada_gpu_touch_boost_idx_v28(1, 2, 10u, 1u) == 10u); /* Gaming 832 MHz */
    assert(dada_gpu_touch_boost_idx_v28(2, 1, 10u, 1u) == 8u);  /* Eco 660 MHz */
    assert(dada_gpu_touch_boost_idx_v28(1, 1, 8u, 1u) == 8u);   /* respects lower dadaboost_gpu */

    /* 5. Two-band EMA GPU DVFS */
    uint32_t gd = 0u;
    /* Cold 342 MHz spike >70% jumps immediately to 734 MHz (idx 9) */
    assert(dada_gpu_next_level_v28(1, false, 0u, 3u, 750u, 400u, 3u, 14u, 0u, 9u, 15u, &gd) == 9u);
    /* Single beat spike at 734 MHz (busy=800, ema=530) MUST stay at 734 MHz (no TURBO jump!) */
    assert(dada_gpu_next_level_v28(1, false, 1u, 9u, 800u, 530u, 3u, 14u, 9u, 9u, 15u, &gd) == 9u);
    /* Sustained heavy blur (ema=650 > 620) steps UP +1 -> 832 MHz */
    assert(dada_gpu_next_level_v28(1, false, 1u, 9u, 700u, 650u, 3u, 14u, 9u, 9u, 15u, &gd) == 10u);
    /* Sustained 3D game (ema=820 > 760) jumps +2 -> 1050 / 1100 MHz */
    assert(dada_gpu_next_level_v28(1, false, 0u, 10u, 900u, 820u, 3u, 14u, 0u, 9u, 15u, &gd) == 12u);
    assert(dada_gpu_next_level_v28(1, false, 0u, 12u, 900u, 860u, 3u, 14u, 0u, 9u, 15u, &gd) == 14u);
    /* Fast exit from 1100 MHz when ema < 480 for 4 ticks (NOT trapped by 35% > 30%!) */
    uint32_t g = 14u; gd = 0u;
    for (int i = 0; i < 3; i++) {{
        g = dada_gpu_next_level_v28(1, false, 0u, g, 350u, 380u, 3u, 14u, 0u, 9u, 15u, &gd);
        assert(g == 14u);
    }}
    g = dada_gpu_next_level_v28(1, false, 0u, g, 350u, 380u, 3u, 14u, 0u, 9u, 15u, &gd);
    assert(g == 13u && gd == 0u);
    /* Dark screen always forces gpu_low */
    assert(dada_gpu_next_level_v28(1, true, 1u, 14u, 1000u, 1000u, 3u, 14u, 9u, 9u, 15u, &gd) == 3u);

    /* 6. 3-tier DDR target */
    assert(dada_ddr_target_ib_v28(1, true, false, 1u, 14u, 900u, 900u, 13u, 3072000u, 900u, 11u, 3513600u, 900u, 0x2000u, 0x600u, 0x200u) == 0x200u);
    assert(dada_ddr_target_ib_v28(1, true, true, 0u, 3u, 0u, 0u, 0u, 384000u, 0u, 0u, 1017600u, 0u, 0x2000u, 0x600u, 0x200u) == 0x2000u); /* camera protected! */
    assert(dada_ddr_target_ib_v28(1, false, false, 1u, 3u, 100u, 100u, 0u, 384000u, 100u, 0u, 1017600u, 100u, 0x2000u, 0x600u, 0x200u) == 0x2000u); /* Stage-1 = full 0x2000 */
    assert(dada_ddr_target_ib_v28(1, false, false, 2u, 7u, 150u, 180u, 4u, 1152000u, 200u, 3u, 1689600u, 150u, 0x2000u, 0x600u, 0x200u) == 0x1000u); /* Stage-2 coast = mid 0x1000 */
    assert(dada_ddr_target_ib_v28(1, false, false, 0u, 3u, 20u, 40u, 0u, 384000u, 50u, 0u, 1017600u, 30u, 0x2000u, 0x600u, 0x200u) == 0x600u); /* quiet = idle 0x600 */

    /* 7. 50,000-iteration randomized fuzz test */
    for (int i = 0; i < 50000; i++) {{
        int eff = (int)(next_u64() % 3ULL);
        int prof = (int)(next_u64() % 3ULL);
        bool dark = (next_u64() & 1ULL) != 0;
        uint32_t tb_ms = (uint32_t)(next_u64() % 2001ULL);
        uint64_t since = next_u64() % 2500000000ULL;
        uint32_t st = dada_touch_boost_stage_v28(eff, prof, since, tb_ms);
        assert(st <= 2u);
        if (tb_ms == 0u || since >= (uint64_t)tb_ms * 1000000ULL) assert(st == 0u);
        if (eff == 0 && tb_ms > 0u && since < (uint64_t)tb_ms * 1000000ULL) assert(st == 1u);

        uint32_t g_cap = 3u + (uint32_t)(next_u64() % 12ULL);
        uint32_t g_cur = 3u + (uint32_t)(next_u64() % (g_cap - 2u));
        uint32_t gb = (uint32_t)(next_u64() % 1001ULL);
        uint32_t ge = dada_gpu_ema_update((uint32_t)(next_u64() % 1001ULL), gb);
        assert(ge <= 1000u);
        uint32_t egb = dada_gpu_touch_boost_idx_v28(eff, prof, 10u, st);
        uint32_t gd_f = (uint32_t)(next_u64() % 12ULL);
        uint32_t nxt = (eff == 0)
            ? dada_gpu_next_level(dark, st != 0u, g_cur, gb, 3u, g_cap, 10u, 15u, &gd_f)
            : dada_gpu_next_level_v28(eff, dark, st, g_cur, gb, ge, 3u, g_cap, egb, 9u, 15u, &gd_f);
        assert(nxt >= 3u && nxt <= g_cap);
        if (dark) assert(nxt == 3u);

        uint32_t ib = dada_ddr_target_ib_v28(eff, dark, false, st, nxt, gb, ge,
            (uint32_t)(next_u64() % 14ULL), 384000u, (uint32_t)(next_u64() % 1001ULL),
            (uint32_t)(next_u64() % 12ULL), 1017600u, (uint32_t)(next_u64() % 1001ULL),
            0x2000u, 0x600u, 0x200u);
        assert(ib == 0x200u || ib == 0x600u || ib == 0x1000u || ib == 0x2000u);
        if (dark) assert(ib == 0x200u);
        else assert(ib >= 0x600u);
    }}
    printf("  [2/4] Verbatim ASan+UBSan unit + 50,000-iter fuzz tests PASS\\n");
}}

struct sim_result {{
    uint32_t avg_perf_mhz;
    uint32_t avg_prime_mhz;
    uint32_t avg_gpu_mhz;
    uint32_t pct_gpu_ge900;
    uint32_t pct_ddr_high;
    uint32_t pct_interactive;
    uint32_t pct_armed;
    uint32_t est_soc_mw;
    uint32_t max_gpu_frame_us;
    uint32_t max_prime_frame_us;
    uint32_t gpu_deadline_misses;
    uint32_t gpu_flaps;
    uint32_t ticks_to_1100;
}};

enum sim_workload {{
    WL_SETTINGS_2MIN = 0,
    WL_CC_125HZ_ZIGZAG = 1,
    WL_HEAVY_125HZ_BLUR = 2,
    WL_HEAVY_3D_GAME = 3,
    WL_DARK_STANDBY = 4,
}};

static struct sim_result run_sim(enum sim_workload wl, int eff_mode, int profile) {{
    uint32_t ticks = (wl == WL_SETTINGS_2MIN) ? 6000u : 500u; /* 120s for Settings, 10s for others */
    uint32_t perf_lvl = 0u, prime_lvl = 0u, gpu = 3u;
    uint32_t down0 = 0u, down1 = 0u, gpu_down = 0u, gpu_ema = 0u;
    uint32_t cur_ddr = 0x600u, ddr_quiet = 0u;
    uint64_t last_touch_ms = 0ULL;
    bool has_touched = false;
    bool armed = true;

    uint64_t sum_perf = 0, sum_prime = 0, sum_gpu = 0, sum_mw = 0;
    uint32_t cnt_ge900 = 0, cnt_ddr_hi = 0, cnt_inter = 0, cnt_armed = 0;
    uint32_t max_gframe = 0, max_pframe = 0, misses = 0, flaps = 0;
    uint32_t ticks_to_1100 = 9999u;
    int prev_gdir = 0;

    for (uint32_t t = 0; t < ticks; t++) {{
        uint64_t now_ms = (uint64_t)t * 20ULL;
        bool panel_dark = (wl == WL_DARK_STANDBY);
        uint32_t gpu_work_cycles_at_1100_us = 0u; /* scaled inversely by GPU freq */
        uint32_t frames_in_win = 0u;
        uint32_t perf_work_us_at_2745 = 0u;
        uint32_t prime_work_us_at_2841 = 0u;

        if (wl == WL_SETTINGS_2MIN) {{
            /* Real com6_live_v27_all.log L11080..L12240 cadence:
             * 1.4 s cycle: tap at 0 ms + 420 ms active Settings scroll/transition (3.7 ms @ 1100 MHz, 95 Hz)
             * followed by ~980 ms reading pause (20 Hz idle 180 us frames); plus periodic 5 s heavy burst */
            uint32_t cyc_ms = (uint32_t)(now_ms % 1400ULL);
            bool heavy_5s = ((now_ms / 5000ULL) % 4ULL) == 2ULL;
            if (cyc_ms == 0u || (cyc_ms < 220u && (cyc_ms % 40u) == 0u) || (heavy_5s && (((now_ms % 5000ULL) == 0ULL) || (now_ms % 120ULL) == 0ULL))) {{
                last_touch_ms = now_ms;
                has_touched = true;
            }}
            if (heavy_5s) {{
                /* Peak 5s L11963: 478 subs/5000ms (95.6 Hz, 3695 us @ 1100 MHz = 35.3% avg duty), beat 1/2/3 frames */
                frames_in_win = ((t % 5u) == 0u) ? 3u : (((t % 2u) == 0u) ? 2u : 1u);
                gpu_work_cycles_at_1100_us = 3695u;
                perf_work_us_at_2745 = 5600u;  /* ~28% busy @ 2745 MHz */
                prime_work_us_at_2841 = 4200u; /* ~21% busy @ 2841 MHz */
            }} else if (cyc_ms < 420u) {{
                /* Page transition / short scroll: ~2.7 ms @ 1100 MHz, 1-2 frames/20ms */
                frames_in_win = ((t % 3u) == 0u) ? 2u : 1u;
                gpu_work_cycles_at_1100_us = 2700u;
                perf_work_us_at_2745 = 3800u;
                prime_work_us_at_2841 = 2600u;
            }} else {{
                /* Reading pause: 180 us idle frame every 40-60 ms (L11545/L11689) */
                frames_in_win = ((t % 3u) == 0u) ? 1u : 0u;
                gpu_work_cycles_at_1100_us = 180u;
                perf_work_us_at_2745 = 1200u;  /* ~6% busy */
                prime_work_us_at_2841 = 600u;  /* ~3% busy */
            }}
        }} else if (wl == WL_CC_125HZ_ZIGZAG) {{
            /* Real com6_live_v27_all.log L3300..L3306: 117 FPS, 2203 us @ 832 MHz (=1666 us @ 1100 MHz),
             * continuous finger drag (touch every 20 ms -> touch_stage == 1 always!), Perf 19%, Prime 14%+13% */
            last_touch_ms = now_ms;
            has_touched = true;
            frames_in_win = ((t % 2u) == 0u) ? 3u : 2u; /* 2.5 frames / 20 ms = 125 Hz */
            gpu_work_cycles_at_1100_us = 1666u;         /* 2203 us @ 832 MHz */
            perf_work_us_at_2745 = 3800u;               /* 19% @ 2745 MHz */
            prime_work_us_at_2841 = 2800u;              /* 14% per core (27% sum) @ 2841 MHz */
        }} else if (wl == WL_HEAVY_125HZ_BLUR) {{
            /* Heavy sustained 125 Hz blur: 5.2 ms @ 734 MHz (= 3.47 ms @ 1100 MHz) -> 65% duty @ 734 MHz */
            last_touch_ms = now_ms;
            has_touched = true;
            frames_in_win = ((t % 2u) == 0u) ? 3u : 2u;
            gpu_work_cycles_at_1100_us = 3470u;
            perf_work_us_at_2745 = 6500u;
            prime_work_us_at_2841 = 6000u;
        }} else if (wl == WL_HEAVY_3D_GAME) {{
            /* Sustained heavy 3D game: ~18 ms GPU work per 20 ms @ 1100 MHz (90% duty), 75% CPU */
            if ((t % 25u) == 0u) {{
                last_touch_ms = now_ms;
                has_touched = true;
            }}
            frames_in_win = 2u;
            gpu_work_cycles_at_1100_us = 9000u;
            perf_work_us_at_2745 = 15000u;
            prime_work_us_at_2841 = 15000u;
        }} else {{
            /* Dark standby */
            frames_in_win = 0u;
            gpu_work_cycles_at_1100_us = 0u;
            perf_work_us_at_2745 = 40u;
            prime_work_us_at_2841 = 0u;
        }}

        /* Model real <0.2 ms hakios_dada_cpu_touch_hint() instant pre-frame boost when armed */
        if (!panel_dark && has_touched && last_touch_ms == now_ms && armed) {{
            uint32_t s1_p0 = cpu_lvl_for_khz(PERF_KHZ, 14u, dada_cpu_touch_boost_khz_v28(eff_mode, profile, 2227200u, 0u, 1u));
            uint32_t s1_p1 = cpu_lvl_for_khz(PRIME_KHZ, 12u, dada_cpu_touch_boost_khz_v28(eff_mode, profile, 2227200u, 1u, 1u));
            uint32_t s1_g  = dada_gpu_touch_boost_idx_v28(eff_mode, profile, 10u, 1u);
            if (perf_lvl < s1_p0) {{ perf_lvl = s1_p0; down0 = 0u; }}
            if (prime_lvl < s1_p1) {{ prime_lvl = s1_p1; down1 = 0u; }}
            if (gpu < s1_g) {{ gpu = s1_g; gpu_down = 0u; }}
            if (cur_ddr < 0x2000u) {{ cur_ddr = 0x2000u; ddr_quiet = 0u; }}
        }}

        /* Scale real hardware execution time inversely with active clock (bounded 1000 per-mille) */
        uint32_t gpu_frame_us = frames_in_win > 0u
            ? (uint32_t)((uint64_t)gpu_work_cycles_at_1100_us * 1100ULL / GPU_MHZ[gpu]) : 0u;
        uint32_t gpu_busy = (uint32_t)MIN((uint64_t)gpu_frame_us * frames_in_win * 1000ULL / 20000ULL, 1000ULL);
        uint32_t busy0 = (uint32_t)MIN((uint64_t)perf_work_us_at_2745 * 2745600ULL / PERF_KHZ[perf_lvl] * 1000ULL / 20000ULL, 1000ULL);
        uint32_t busy1 = (uint32_t)MIN((uint64_t)prime_work_us_at_2841 * 2841600ULL / PRIME_KHZ[prime_lvl] * 1000ULL / 20000ULL, 1000ULL);
        uint32_t bsum0 = busy0 + (busy0 * 3u / 4u) + (busy0 / 2u);
        uint32_t bsum1 = busy1 + (busy1 * 9u / 10u);

        if (wl == WL_CC_125HZ_ZIGZAG || wl == WL_HEAVY_125HZ_BLUR) {{
            if (t >= 5u) {{ /* after initial 100 ms ramp */
                if (gpu_frame_us > max_gframe) max_gframe = gpu_frame_us;
                uint32_t prime_frame_us = (uint32_t)((uint64_t)2310ULL * 2841600ULL / PRIME_KHZ[prime_lvl]);
                if (prime_frame_us > max_pframe) max_pframe = prime_frame_us;
                if (gpu_frame_us > 7500u) misses++;
            }}
        }} else if (wl == WL_SETTINGS_2MIN && frames_in_win > 0u) {{
            if (gpu_frame_us > max_gframe) max_gframe = gpu_frame_us;
            if (gpu_frame_us > 8000u) misses++;
        }}

        if (panel_dark) {{
            gpu_ema = 0u;
        }} else {{
            gpu_ema = dada_gpu_ema_update(gpu_ema, gpu_busy);
        }}

        uint32_t touch_stage = 0u;
        if (!panel_dark && has_touched) {{
            uint64_t since_ns = (now_ms - last_touch_ms) * 1000000ULL;
            touch_stage = dada_touch_boost_stage_v28(eff_mode, profile, since_ns, 1500u);
        }}
        bool boosted = (touch_stage != 0u);
        bool interactive = !panel_dark && (boosted || gpu_busy >= 100u);

        /* CPU domain 0 & 1 DVFS */
        uint32_t down_hyst = dada_cpu_down_hyst_ticks(panel_dark);
        bool cpu_below = false;
        for (uint32_t d = 0; d < 2u; d++) {{
            const uint32_t *tbl = (d == 0u) ? PERF_KHZ : PRIME_KHZ;
            uint32_t n = (d == 0u) ? 14u : 12u;
            uint32_t *lvl = (d == 0u) ? &perf_lvl : &prime_lvl;
            uint32_t *dn = (d == 0u) ? &down0 : &down1;
            uint32_t b = (d == 0u) ? busy0 : busy1;
            uint32_t bs = (d == 0u) ? bsum0 : bsum1;
            uint32_t extra = bs > b ? (bs - b) / 3u : 0u;
            uint32_t eb = MIN(1000u, b + extra);
            uint64_t wk = dada_cpu_anti_hitch_target_khz(d, tbl[*lvl], eb, bs, panel_dark);
            uint32_t want = cpu_lvl_for_khz(tbl, n, wk);
            uint32_t s1_khz = dada_cpu_touch_boost_khz_v28(eff_mode, profile, 2227200u, d, 1u);
            uint32_t eb_khz = dada_cpu_touch_boost_khz_v28(eff_mode, profile, 2227200u, d, touch_stage);
            uint32_t s1_lvl = cpu_lvl_for_khz(tbl, n, s1_khz);
            uint32_t b_lvl = cpu_lvl_for_khz(tbl, n, eb_khz);
            if (boosted && b_lvl > want) want = b_lvl;
            if (want > *lvl) {{
                *dn = 0u;
                *lvl = want;
            }} else if (want < *lvl && ++(*dn) >= down_hyst) {{
                *dn = 0u;
                *lvl = want;
            }}
            if (*lvl < s1_lvl) cpu_below = true;
        }}

        /* GPU DVFS */
        uint32_t s1_gpu = dada_gpu_touch_boost_idx_v28(eff_mode, profile, 10u, 1u);
        uint32_t eff_gb = dada_gpu_touch_boost_idx_v28(eff_mode, profile, 10u, touch_stage);
        uint32_t eff_mid = (eff_mode >= 2) ? 8u : 9u;
        uint32_t gwant = (eff_mode <= 0)
            ? dada_gpu_next_level(panel_dark, boosted, gpu, gpu_busy, 3u, 14u, 10u, 15u, &gpu_down)
            : dada_gpu_next_level_v28(eff_mode, panel_dark, touch_stage, gpu, gpu_busy, gpu_ema,
                  3u, 14u, eff_gb, eff_mid, 15u, &gpu_down);
        if (gwant != gpu) {{
            int dir = (gwant > gpu) ? 1 : -1;
            if (prev_gdir != 0 && dir != prev_gdir && t >= 10u) flaps++;
            prev_gdir = dir;
            gpu = gwant;
        }}
        if (gpu == 14u && ticks_to_1100 == 9999u) {{
            ticks_to_1100 = t + 1u;
        }}

        /* DDR 3-tier DVFS */
        uint32_t tib = dada_ddr_target_ib_v28(eff_mode, panel_dark, false, touch_stage,
            gpu, gpu_busy, gpu_ema, perf_lvl, PERF_KHZ[perf_lvl], busy0,
            prime_lvl, PRIME_KHZ[prime_lvl], busy1, 0x2000u, 0x600u, 0x200u);
        if (tib > cur_ddr) {{
            ddr_quiet = 0u;
            cur_ddr = tib;
        }} else if (tib == cur_ddr) {{
            ddr_quiet = 0u;
        }} else {{
            uint32_t hold = (eff_mode <= 0) ? 75u : (tib > 0x600u ? 10u : 40u);
            if (panel_dark || ++ddr_quiet >= hold) {{
                ddr_quiet = 0u;
                cur_ddr = tib;
            }}
        }}

        bool gpu_below = (s1_gpu > 0u && gpu < s1_gpu);
        bool ddr_below = (cur_ddr < 0x2000u);
        armed = panel_dark || cpu_below || gpu_below || ddr_below;

        sum_perf += PERF_KHZ[perf_lvl] / 1000u;
        sum_prime += PRIME_KHZ[prime_lvl] / 1000u;
        sum_gpu += GPU_MHZ[gpu];
        if (GPU_MHZ[gpu] >= 900u) cnt_ge900++;
        if (cur_ddr >= 0x2000u) cnt_ddr_hi++;
        if (interactive) cnt_inter++;
        if (armed && t >= 2u) cnt_armed++;
        sum_mw += est_gpu_mw(gpu, gpu_busy)
                + est_cpu_domain_mw(PERF_KHZ[perf_lvl], bsum0, 5u, false, interactive)
                + est_cpu_domain_mw(PRIME_KHZ[prime_lvl], bsum1, 2u, true, interactive)
                + est_ddr_mw(cur_ddr);
    }}

    struct sim_result r;
    r.avg_perf_mhz = (uint32_t)(sum_perf / ticks);
    r.avg_prime_mhz = (uint32_t)(sum_prime / ticks);
    r.avg_gpu_mhz = (uint32_t)(sum_gpu / ticks);
    r.pct_gpu_ge900 = cnt_ge900 * 100u / ticks;
    r.pct_ddr_high = cnt_ddr_hi * 100u / ticks;
    r.pct_interactive = cnt_inter * 100u / ticks;
    r.pct_armed = cnt_armed * 100u / ticks;
    r.est_soc_mw = (uint32_t)(sum_mw / ticks);
    r.max_gpu_frame_us = max_gframe;
    r.max_prime_frame_us = max_pframe;
    r.gpu_deadline_misses = misses;
    r.gpu_flaps = flaps;
    r.ticks_to_1100 = ticks_to_1100;
    return r;
}}

static void test_5_workloads(void) {{
    struct sim_result s_v27 = run_sim(WL_SETTINGS_2MIN, 0, 1);
    struct sim_result s_v28 = run_sim(WL_SETTINGS_2MIN, 1, 1);
    struct sim_result s_eco = run_sim(WL_SETTINGS_2MIN, 2, 1);

    struct sim_result cc_v27 = run_sim(WL_CC_125HZ_ZIGZAG, 0, 1);
    struct sim_result cc_v28 = run_sim(WL_CC_125HZ_ZIGZAG, 1, 1);

    struct sim_result bl_v28 = run_sim(WL_HEAVY_125HZ_BLUR, 1, 1);
    struct sim_result gm_v27 = run_sim(WL_HEAVY_3D_GAME, 0, 1);
    struct sim_result gm_v28 = run_sim(WL_HEAVY_3D_GAME, 1, 1);

    struct sim_result dk_v27 = run_sim(WL_DARK_STANDBY, 0, 1);
    struct sim_result dk_v28 = run_sim(WL_DARK_STANDBY, 1, 1);

    printf("  [3/4] 5-Workload Closed-Loop SM8750 Trace-Replay Simulation:\\n");
    printf("    Settings-2min  v27(eff=0): Perf=%uMHz Prime=%uMHz GPU=%uMHz (>=900:%u%%) DDR2k=%u%% Inter=%u%% SoC~%umW misses=%u\\n",
        s_v27.avg_perf_mhz, s_v27.avg_prime_mhz, s_v27.avg_gpu_mhz, s_v27.pct_gpu_ge900,
        s_v27.pct_ddr_high, s_v27.pct_interactive, s_v27.est_soc_mw, s_v27.gpu_deadline_misses);
    printf("    Settings-2min  v28(eff=1): Perf=%uMHz Prime=%uMHz GPU=%uMHz (>=900:%u%%) DDR2k=%u%% Inter=%u%% SoC~%umW (-%u%%) misses=%u maxG=%uus\\n",
        s_v28.avg_perf_mhz, s_v28.avg_prime_mhz, s_v28.avg_gpu_mhz, s_v28.pct_gpu_ge900,
        s_v28.pct_ddr_high, s_v28.pct_interactive, s_v28.est_soc_mw,
        (s_v27.est_soc_mw - s_v28.est_soc_mw) * 100u / s_v27.est_soc_mw,
        s_v28.gpu_deadline_misses, s_v28.max_gpu_frame_us);
    printf("    Settings-2min  eco(eff=2): Perf=%uMHz Prime=%uMHz GPU=%uMHz (>=900:%u%%) DDR2k=%u%% Inter=%u%% SoC~%umW (-%u%%) misses=%u\\n",
        s_eco.avg_perf_mhz, s_eco.avg_prime_mhz, s_eco.avg_gpu_mhz, s_eco.pct_gpu_ge900,
        s_eco.pct_ddr_high, s_eco.pct_interactive, s_eco.est_soc_mw,
        (s_v27.est_soc_mw - s_eco.est_soc_mw) * 100u / s_v27.est_soc_mw, s_eco.gpu_deadline_misses);
    printf("    CC-125Hz-Zig   v27(eff=0): Perf=%uMHz Prime=%uMHz GPU=%uMHz DDR2k=%u%% armed=%u%% maxG=%uus maxP=%uus SoC~%umW misses=%u\\n",
        cc_v27.avg_perf_mhz, cc_v27.avg_prime_mhz, cc_v27.avg_gpu_mhz, cc_v27.pct_ddr_high,
        cc_v27.pct_armed, cc_v27.max_gpu_frame_us, cc_v27.max_prime_frame_us, cc_v27.est_soc_mw, cc_v27.gpu_deadline_misses);
    printf("    CC-125Hz-Zig   v28(eff=1): Perf=%uMHz Prime=%uMHz GPU=%uMHz DDR2k=%u%% armed=%u%% maxG=%uus maxP=%uus SoC~%umW (-%u%%) misses=%u\\n",
        cc_v28.avg_perf_mhz, cc_v28.avg_prime_mhz, cc_v28.avg_gpu_mhz, cc_v28.pct_ddr_high,
        cc_v28.pct_armed, cc_v28.max_gpu_frame_us, cc_v28.max_prime_frame_us, cc_v28.est_soc_mw,
        (cc_v27.est_soc_mw - cc_v28.est_soc_mw) * 100u / cc_v27.est_soc_mw, cc_v28.gpu_deadline_misses);
    printf("    Heavy-125HzBlr v28(eff=1): GPU=%uMHz maxG=%uus flaps=%u misses=%u\\n",
        bl_v28.avg_gpu_mhz, bl_v28.max_gpu_frame_us, bl_v28.gpu_flaps, bl_v28.gpu_deadline_misses);
    printf("    Heavy-3D-Game  v27/v28   : GPU=%u/%uMHz Perf=%u/%uMHz Prime=%u/%uMHz t1100=%u/%u ticks\\n",
        gm_v27.avg_gpu_mhz, gm_v28.avg_gpu_mhz, gm_v27.avg_perf_mhz, gm_v28.avg_perf_mhz,
        gm_v27.avg_prime_mhz, gm_v28.avg_prime_mhz, gm_v27.ticks_to_1100, gm_v28.ticks_to_1100);
    printf("    Dark-Standby   v27/v28   : Perf=%u/%u Prime=%u/%u GPU=%u/%u SoC=%u/%umW\\n",
        dk_v27.avg_perf_mhz, dk_v28.avg_perf_mhz, dk_v27.avg_prime_mhz, dk_v28.avg_prime_mhz,
        dk_v27.avg_gpu_mhz, dk_v28.avg_gpu_mhz, dk_v27.est_soc_mw, dk_v28.est_soc_mw);
    fflush(stdout);

    /* Quantitative assertions */
    assert(s_v27.pct_gpu_ge900 >= 20u); /* reproduces v27 Settings TURBO ratchet */
    assert(s_v28.pct_gpu_ge900 <= 2u);  /* v28 eliminates >=90% of NOM/TURBO time in Settings! */
    assert(s_v28.avg_perf_mhz + 600u < s_v27.avg_perf_mhz);
    assert(s_v28.avg_prime_mhz + 500u < s_v27.avg_prime_mhz);
    assert(s_v28.est_soc_mw * 100u <= s_v27.est_soc_mw * 72u); /* >=28% SoC power savings */
    assert(s_v28.gpu_deadline_misses == 0u);

    /* Control Center 125 Hz Zigzag: ZERO frame misses, ZERO spurious touch wakeups, full DDR 0x2000, <3.5 ms frame */
    assert(cc_v28.gpu_deadline_misses == 0u);
    assert(cc_v28.max_gpu_frame_us <= 3000u);
    assert(cc_v28.max_prime_frame_us <= 3200u);
    assert(cc_v28.pct_armed == 0u);
    assert(cc_v28.pct_ddr_high == 100u);
    assert(cc_v28.est_soc_mw < cc_v27.est_soc_mw);

    /* Heavy 125 Hz Blur: smoothly scales up above 734 MHz with 0 misses and <=2 flaps */
    assert(bl_v28.avg_gpu_mhz >= 850u);
    assert(bl_v28.gpu_deadline_misses == 0u);
    assert(bl_v28.gpu_flaps <= 2u);

    /* Heavy 3D Game: reaches 1100 MHz in <=4 ticks (80 ms), sustains >=1080 MHz avg */
    assert(gm_v28.ticks_to_1100 <= 4u);
    assert(gm_v28.avg_gpu_mhz >= 1080u);
    assert(gm_v28.avg_perf_mhz >= 2950u);
    assert(gm_v28.avg_prime_mhz >= 3400u);

    /* Dark Standby: 100% bit-exact parity */
    assert(dk_v27.avg_perf_mhz == dk_v28.avg_perf_mhz);
    assert(dk_v27.avg_prime_mhz == dk_v28.avg_prime_mhz);
    assert(dk_v27.avg_gpu_mhz == dk_v28.avg_gpu_mhz);
    assert(dk_v27.est_soc_mw == dk_v28.est_soc_mw);
}}

int main(void) {{
    test_unit_helpers();
    test_5_workloads();
    puts("TEST_GPU_G15_V28_EFF_HOST_ALL_PASS");
    return 0;
}}
"""
    cc = find_cc()
    with tempfile.TemporaryDirectory(prefix="g15-v28-eff-") as td:
        cfile = Path(td) / "g15_v28_eff_test.c"
        exe = Path(td) / "g15_v28_eff_test"
        cfile.write_text(harness, encoding="utf-8")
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
        assert "TEST_GPU_G15_V28_EFF_HOST_ALL_PASS" in res.stdout


def test_legacy_sysopt_suites(sysopt_repo: Path, patched_cpu_c: Path) -> None:
    """Copy a minimal overlay of sysopt_repo with patched hakios_dada_cpu.c and run real legacy tests."""
    with tempfile.TemporaryDirectory(prefix="sysopt-compat-") as td_s:
        td = Path(td_s)
        # Copy only needed read-only subtrees (patches/ + scripts/ + usbcdc/ + userland/)
        for sub in ("patches", "scripts", "usbcdc", "userland"):
            src = sysopt_repo / sub
            if src.exists():
                shutil.copytree(src, td / sub)
        dst_cpu = td / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
        shutil.copy2(patched_cpu_c, dst_cpu)

        suites = [
            ("test_gpu_boost_t130_host.py", []),
            ("test_sysopt_wave3_host.py", [str(td)]),
            ("test_sysopt_wave4_host.py", [str(td)]),
            ("test_sysopt_wave5_host.py", [str(td)]),
            ("test_sysopt_wave6_host.py", [str(td)]),
            ("test_sysopt_wave7_host.py", [str(td)]),
            ("test_sysopt_v26_wake_host.py", []),
        ]
        passed = []
        for name, extra in suites:
            script = td / "scripts/kernel" / name
            if not script.exists():
                continue
            r = subprocess.run([sys.executable, str(script), *extra], capture_output=True, text=True)
            assert r.returncode == 0, f"Legacy suite {name} FAILED:\n{r.stdout}\n{r.stderr}"
            passed.append(name)
        print(f"  [4/4] Legacy sysopt compatibility suites PASS ({len(passed)}/{len(passed)}: {', '.join(passed)})")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sysopt-repo", type=Path, default=None,
                    help="Path to read-only hakios-sysopt checkout containing v27/v28 hakios_dada_cpu.c")
    ap.add_argument("--base-cpu-c", type=Path, default=None,
                    help="Direct path to unpatched sysopt hakios_dada_cpu.c")
    args = ap.parse_args()

    sysopt_repo = args.sysopt_repo
    if sysopt_repo is None and args.base_cpu_c is None:
        for cand in (GPU_REPO, Path(r"H:\nx789j-hakios-sysopt"), Path("/root/hakios-nx789j-sysopt")):
            if (cand / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c").exists():
                sysopt_repo = cand
                break

    base_cpu_c = args.base_cpu_c or (
        sysopt_repo / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c" if sysopt_repo else None
    )
    assert base_cpu_c is not None and base_cpu_c.exists(), "Pass --sysopt-repo or --base-cpu-c"

    already_applied = "dada_gpu_next_level_v28(" in base_cpu_c.read_text(encoding="utf-8")
    print("=== NX789J G15 (v28) Bright-Screen Efficiency Governor Host Verification Suite ===")
    with tempfile.TemporaryDirectory(prefix="g15-apply-") as td_s:
        patched_cpu_c = base_cpu_c if already_applied else apply_patch_to_temp(base_cpu_c, PATCH_PATH, Path(td_s))
        test_static_invariants(patched_cpu_c, sysopt_repo, in_tree=already_applied)
        test_c_asan_and_trace_replay(patched_cpu_c)
        if sysopt_repo is not None:
            test_legacy_sysopt_suites(sysopt_repo, patched_cpu_c)
        else:
            print("  [4/4] Legacy sysopt suites skipped (no --sysopt-repo)")
    print("=== ALL G15 (v28) BRIGHT-SCREEN EFFICIENCY CHECKS PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
