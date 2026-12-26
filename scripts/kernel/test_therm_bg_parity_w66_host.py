#!/usr/bin/env python3
"""Host dual-compiler (Clang + GCC) ASan+UBSan + 20k Fuzz + Clang TSan suite for Wave-66 (P2-7):
  1. Stock-aligned 6-tier smooth chassis/battery thermal envelope (dada_batt_therm_tier_w66,
     dada_batt_therm_caps_w66, dada_batt_therm_ios_lvl_w66) replacing coarse -25..-27% w30 cliffs.
  2. 500 ms +/-1 OPP thermal ceiling slew-rate glider (dada_therm_cap_slew_w66) with immediate
     emergency T6 bypass and clean unthrottled reset.
  3. Profile-2 Gaming dark-standby Oryon efficiency ceiling (dada_cpu_dark_cap_lvl_w66).
  4. Strict background-thread (pri <= 20) Prime core isolation (hakios_w66_should_block_bg_prime_hint,
     hakios_w66_filter_bg_prime_spill) across bright, gaming, and dark states.
  5. Sustained-gaming Smart Auto fan anti-thrash floor (fan_game_hold_duty_w66).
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
IDLE_C = REPO / "patches/xnu-12377/added/osfmk/arm64/hakios_cpu_idle.c"
FAN_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_rm_fan.c"
SELF_PATH = Path(__file__).resolve()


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
    assert found, "No host C compiler (clang/gcc) found"
    return found


def gate1_static() -> tuple[str, str, str, str]:
    forbidden = b"anni" + b"bale"
    for p in (CPU_C, IDLE_C, FAN_C, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"
    py_compile.compile(str(SELF_PATH), doraise=True)

    cpu_s = CPU_C.read_text(encoding="utf-8")
    idle_s = IDLE_C.read_text(encoding="utf-8")
    fan_s = FAN_C.read_text(encoding="utf-8")

    for tok in (
        "g_therm_smooth_w66",
        "nx789j_therm_smooth",
        "nx789j_bg_prime_iso",
        "nx789j_therm_w66_stats",
        "hakios_dada_cpu_gaming_active",
        "dada_batt_therm_tier_w66",
        "dada_batt_therm_caps_w66",
        "dada_batt_therm_ios_lvl_w66",
        "dada_therm_cap_slew_w66",
        "dada_cpu_dark_cap_lvl_w66",
    ):
        assert tok in cpu_s, f"Missing {tok} in hakios_dada_cpu.c"

    for tok in (
        "hakios_w66_should_block_bg_prime_hint",
        "hakios_w66_filter_bg_prime_spill",
        "hakios_w69_should_block_bg_prime_hint",
        "hakios_w69_filter_bg_prime_spill",
        "hakios_bg_prime_iso_get",
        "hakios_bg_prime_iso_set",
        "hakios_bg_sched_stats_w66",
    ):
        assert tok in idle_s, f"Missing {tok} in hakios_cpu_idle.c"

    assert "fan_game_hold_duty_w66(" in fan_s
    assert "hakios_dada_cpu_gaming_active" in fan_s

    w66_cpu = between(
        cpu_s,
        "/* ---- Pure Wave-66 stock-aligned 6-tier smooth thermal envelope",
        "/* ---- End pure Wave-66 stock-aligned 6-tier smooth thermal envelope",
    )
    w49_cpu = between(
        cpu_s,
        "/* ---- Pure v58-w49 dark-standby Oryon efficiency cap",
        "static inline uint32_t\ndada_ddr_hold_ticks_w49(",
    )
    w66_idle = between(
        idle_s,
        "/* W66_BG_PRIME_ISOLATION_PURE_START */",
        "/* W66_BG_PRIME_ISOLATION_PURE_END */",
    )
    w66_fan = between(
        fan_s,
        "/* ---- Pure Wave-66 sustained-gaming fan anti-thrash floor",
        "/* ---- End pure Wave-66 sustained-gaming fan anti-thrash floor",
    )
    for blk, lbl in ((w66_cpu, "cpu w66"), (w66_idle, "idle w66"), (w66_fan, "fan w66")):
        assert_no_fp_tokens(blk, lbl)
        assert "PE_parse_boot_argn" not in strip_c_comments(blk), f"New boot-arg forbidden in {lbl}"

    # Verify w66 block placed before dada_gpu_next_level (t130 slice purity)
    assert cpu_s.index("dada_batt_therm_tier_w66") < cpu_s.index("static uint32_t\ndada_gpu_next_level(")

    print("[PASS] Gate 1: static LF=0, FP_ARITH=0, 0 boot-args & Wave-66 contracts PASS")
    return w49_cpu, w66_cpu, w66_idle, w66_fan


def run_c(cc: str, code: str, flags: list[str], tag: str, marker: str) -> None:
    with tempfile.TemporaryDirectory(prefix=f"w66-{tag}-") as td:
        src = Path(td) / f"{tag}.c"
        exe = Path(td) / tag
        src.write_text(code, encoding="utf-8", newline="\n")
        cmd = [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Wno-unused-function", "-Werror", *flags, str(src), "-o", str(exe)]
        p = subprocess.run(cmd, capture_output=True, text=True)
        assert p.returncode == 0, f"{tag} compile failed ({cc}):\n{p.stderr}"
        run_cmd = [str(exe)]
        if "thread" in " ".join(flags) and os.name == "posix" and shutil.which("setarch"):
            run_cmd = ["setarch", os.uname().machine, "-R", str(exe)]
        r = subprocess.run(run_cmd, capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, f"{tag} run failed ({cc}):\n{r.stdout}\n{r.stderr}"
        assert marker in r.stdout, f"{tag} missing {marker!r}: {r.stdout}"


def gate2_asan_fuzz(w49_cpu: str, w66_cpu: str, w66_idle: str, w66_fan: str) -> None:
    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define DADA_BOOT_THERM_WINDOW_S_W25 45u

struct dada_batt_therm_caps {{
    uint32_t perf_max_khz;
    uint32_t prime_max_khz;
    uint32_t gpu_max_idx;
    uint32_t touch_cap;
}};

{w49_cpu}
{w66_cpu}
{w66_idle}
{w66_fan}

static uint32_t rng_state = 0x12345678u;
static uint32_t xrand(void) {{
    uint32_t x = rng_state;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    return (rng_state = x);
}}

int main(void) {{
    /* 1. 6-tier smooth thermal progression, 2-sample glitch filter, hysteresis, fan headroom & emergency T6 */
    struct dada_therm_smooth_state_w66 st = {{ 0 }};
    uint32_t tier = 0u;
    /* Cool gaming (41.0 C < 41.8 C T1) -> stays T0 */
    tier = dada_batt_therm_tier_w66(&st, true, 2, 100, 410, 120u, tier);
    assert(tier == 0u);
    /* Single 42.0 C spike -> glitch filter holds T0; 2nd sample commits T1 */
    tier = dada_batt_therm_tier_w66(&st, true, 2, 100, 420, 120u, tier);
    assert(tier == 0u);
    tier = dada_batt_therm_tier_w66(&st, true, 2, 100, 420, 120u, tier);
    assert(tier == 1u);
    assert(dada_batt_therm_ios_lvl_w66(tier) == 0u); /* T1 pre-trim stays iOS NOMINAL! */
    /* Hysteresis: 40.8 C (> 41.8 - 1.5 = 40.3 C) holds T1; 40.3 C drops cleanly to T0 */
    tier = dada_batt_therm_tier_w66(&st, true, 2, 100, 408, 120u, tier);
    assert(tier == 1u);
    tier = dada_batt_therm_tier_w66(&st, true, 2, 100, 403, 120u, tier);
    assert(tier == 0u);
    /* Cold-boot (<45s) warm USB boot at 42.5 C bypasses T1/T2 pre-trim */
    tier = dada_batt_therm_tier_w66(&st, true, 1, 0, 425, 20u, 0u);
    assert(tier == 0u);
    tier = dada_batt_therm_tier_w66(&st, true, 1, 0, 425, 20u, 0u);
    assert(tier == 0u);
    /* Emergency T6 (>=46.0 C gaming) commits IMMEDIATELY on 1st sample (zero glitch delay) */
    tier = dada_batt_therm_tier_w66(&st, true, 2, 100, 460, 20u, 0u);
    assert(tier == 6u);
    assert(dada_batt_therm_ios_lvl_w66(tier) == 3u);
    /* T6 hysteresis 2.0 C: 44.1 C holds T6; 44.0 C steps down to T5/lower */
    assert(dada_batt_therm_tier_w66(&st, true, 2, 100, 441, 120u, 6u) == 6u);
    assert(dada_batt_therm_tier_w66(&st, true, 2, 100, 440, 120u, 6u) < 6u);
    /* Invalid telemetry fails safe to T0 */
    assert(dada_batt_therm_tier_w66(&st, true, 2, 100, -2730, 120u, 4u) == 0u);
    assert(dada_batt_therm_tier_w66(&st, true, 2, 100, 1200, 120u, 4u) == 0u);

    /* 2. Stock-aligned monotonic CPU-first 6-tier caps (no >2 OPP cliff between adjacent tiers T1..T5) */
    struct dada_batt_therm_caps c_prev, c_cur;
    dada_batt_therm_caps_w66(0u, 2, 100, true, &c_prev);
    assert(c_prev.perf_max_khz == 0u && c_prev.prime_max_khz == 0u && c_prev.gpu_max_idx == 0u);
    dada_batt_therm_caps_w66(1u, 2, 100, true, &c_prev);
    assert(c_prev.gpu_max_idx == 13u && c_prev.touch_cap == 0u); /* CPU trimmed first, GPU held high */
    for (uint32_t t = 2u; t <= 6u; t++) {{
        dada_batt_therm_caps_w66(t, 2, 100, true, &c_cur);
        assert(c_cur.perf_max_khz > 0u && c_cur.perf_max_khz <= c_prev.perf_max_khz);
        assert(c_cur.prime_max_khz > 0u && c_cur.prime_max_khz <= c_prev.prime_max_khz);
        assert(c_cur.gpu_max_idx > 0u && c_cur.gpu_max_idx <= c_prev.gpu_max_idx);
        if (t <= 5u) {{
            assert(c_prev.gpu_max_idx - c_cur.gpu_max_idx <= 2u); /* smooth single/dual OPP steps */
        }}
        c_prev = c_cur;
    }}
    assert(c_prev.perf_max_khz == 1363200u && c_prev.prime_max_khz == 1478400u &&
           c_prev.gpu_max_idx == 5u && c_prev.touch_cap == 3u);

    /* 3. 500 ms +/-1 OPP thermal slew-rate glider + emergency T6 instant cut */
    uint32_t s_gpu = 0u;
    bool stp = false;
    /* Unthrottled -> target idx 10 (832 MHz) from max 14 (1100 MHz): glides 13 -> 12 -> 11 -> 10 */
    assert(dada_therm_cap_slew_w66(&s_gpu, true, 10u, false, 3u, 14u, &stp) == 13u && stp);
    assert(dada_therm_cap_slew_w66(&s_gpu, true, 10u, false, 3u, 14u, &stp) == 12u && stp);
    assert(dada_therm_cap_slew_w66(&s_gpu, true, 10u, false, 3u, 14u, &stp) == 11u && stp);
    assert(dada_therm_cap_slew_w66(&s_gpu, true, 10u, false, 3u, 14u, &stp) == 10u && !stp);
    /* Release back to unthrottled (14): glides smoothly 11 -> 12 -> 13 -> 14 and clears state to 0 */
    assert(dada_therm_cap_slew_w66(&s_gpu, false, 0u, false, 3u, 14u, &stp) == 11u && stp);
    assert(dada_therm_cap_slew_w66(&s_gpu, false, 0u, false, 3u, 14u, &stp) == 12u && stp);
    assert(dada_therm_cap_slew_w66(&s_gpu, false, 0u, false, 3u, 14u, &stp) == 13u && stp);
    assert(dada_therm_cap_slew_w66(&s_gpu, false, 0u, false, 3u, 14u, &stp) == 14u && !stp);
    assert(s_gpu == 0u);
    /* Emergency T6 cuts straight from 14 -> 5 in ONE tick */
    assert(dada_therm_cap_slew_w66(&s_gpu, true, 5u, true, 3u, 14u, &stp) == 5u && !stp);

    /* 4. Profile-2 dark-standby Oryon efficiency cap after 500 ms settle */
    const uint32_t perf_khz[10] = {{
        384000, 556800, 748800, 960000, 1152000, 1363200, 1555200, 1785600, 2400000, 3532800
    }};
    bool p2c = false;
    /* Bright profile=2 -> untouched */
    assert(dada_cpu_dark_cap_lvl_w66(true, 1, 2, 0u, false, 50u, 9u, 10u, perf_khz, &p2c) == 9u && !p2c);
    /* Dark profile=2 < 25 ticks -> grace untouched */
    assert(dada_cpu_dark_cap_lvl_w66(true, 1, 2, 0u, true, 24u, 9u, 10u, perf_khz, &p2c) == 9u && !p2c);
    /* Dark profile=2 >= 25 ticks -> capped to 1785.6 MHz (idx 7) */
    assert(dada_cpu_dark_cap_lvl_w66(true, 1, 2, 0u, true, 25u, 9u, 10u, perf_khz, &p2c) == 7u && p2c);

    /* 5. Background-thread (pri <= 20) strict Prime core isolation */
    uint64_t pmask = (1ULL << 5) | (1ULL << 6);
    uint64_t all_idle = 0x7fULL;
    /* BG=4 & UT=20: Prime hint blocked & Prime spill filtered -> -1 in BOTH balanced (1) & gaming (2) */
    assert(hakios_w66_should_block_bg_prime_hint(5, all_idle, pmask, 4, 1, true));
    assert(hakios_w66_should_block_bg_prime_hint(6, all_idle, pmask, 20, 2, true));
    assert(hakios_w66_filter_bg_prime_spill(5, pmask, 4, 1, true) == -1);
    assert(hakios_w66_filter_bg_prime_spill(6, pmask, 20, 2, true) == -1);
    /* Perf CPU (0..4) NEVER blocked for pri<=20 */
    assert(!hakios_w66_should_block_bg_prime_hint(2, all_idle, pmask, 4, 1, true));
    assert(hakios_w66_filter_bg_prime_spill(2, pmask, 20, 2, true) == 2);
    /* Foreground pri>=31 (DEFAULT/UI/UX) & RT>=97 NEVER blocked on Prime */
    assert(!hakios_w66_should_block_bg_prime_hint(5, all_idle, pmask, 31, 1, true));
    assert(!hakios_w66_should_block_bg_prime_hint(5, all_idle, pmask, 47, 2, true));
    assert(hakios_w66_filter_bg_prime_spill(5, pmask, 31, 1, true) == 5);
    assert(hakios_w66_filter_bg_prime_spill(6, pmask, 97, 2, true) == 6);
    /* Disabled toggle (bg_iso_en=false) or mode=0 -> 100% pass-through */
    assert(!hakios_w66_should_block_bg_prime_hint(5, all_idle, pmask, 4, 1, false));
    assert(hakios_w66_filter_bg_prime_spill(5, pmask, 4, 1, false) == 5);
    assert(hakios_w66_filter_bg_prime_spill(5, pmask, 4, 0, true) == 5);

    /* 5b. Wave-69 active bright GPU/compute burst: BG<=10 still blocked, UT 11..20 allowed on Prime */
    assert(hakios_w69_should_block_bg_prime_hint(5, all_idle, pmask, 4, 1, true, false, true));
    assert(hakios_w69_should_block_bg_prime_hint(6, all_idle, pmask, 10, 2, true, false, true));
    assert(hakios_w69_filter_bg_prime_spill(5, pmask, 4, 1, true, false, true) == -1);
    assert(hakios_w69_filter_bg_prime_spill(6, pmask, 10, 2, true, false, true) == -1);
    /* UT=11..20 (UE4 TaskGraphThreadBP / BackgroundThreadPool) allowed during bright active burst */
    assert(!hakios_w69_should_block_bg_prime_hint(5, all_idle, pmask, 11, 1, true, false, true));
    assert(!hakios_w69_should_block_bg_prime_hint(6, all_idle, pmask, 20, 2, true, false, true));
    assert(hakios_w69_filter_bg_prime_spill(5, pmask, 20, 1, true, false, true) == 5);
    assert(hakios_w69_filter_bg_prime_spill(6, pmask, 20, 2, true, false, true) == 6);
    /* Dark screen ALWAYS blocks pri<=20 even if burst flag is set */
    assert(hakios_w69_should_block_bg_prime_hint(5, all_idle, pmask, 20, 2, true, true, true));
    assert(hakios_w69_filter_bg_prime_spill(6, pmask, 20, 2, true, true, true) == -1);

    /* 6. Sustained-gaming Smart Auto fan anti-thrash floor */
    assert(fan_game_hold_duty_w66(2, false, true, 340, 0) == 40);
    assert(fan_game_hold_duty_w66(2, false, true, 380, 65) == 65);
    assert(fan_game_hold_duty_w66(2, false, true, 339, 0) == 0);   /* cool <34C stays silent */
    assert(fan_game_hold_duty_w66(2, true,  true, 380, 0) == 0);   /* dark screen stays untouched */
    assert(fan_game_hold_duty_w66(1, false, true, 380, 0) == 0);   /* quiet mode untouched */
    assert(fan_game_hold_duty_w66(2, false, false, 380, 0) == 0);  /* non-gaming untouched */

    /* 7. 20,000-iteration randomized invariant fuzz */
    struct dada_therm_smooth_state_w66 fst = {{ 0 }};
    uint32_t ftier = 0u, fslew = 0u;
    for (uint32_t i = 0u; i < 20000u; i++) {{
        int prof = (int)(xrand() % 3u);
        int fan = (int)(xrand() % 101u);
        int32_t bdc = (int32_t)(xrand() % 650u) - 50;
        uint32_t up = xrand() % 300u;
        ftier = dada_batt_therm_tier_w66(&fst, true, prof, fan, bdc, up, ftier);
        assert(ftier <= DADA_THERM_W66_MAX_TIER);
        assert(dada_batt_therm_ios_lvl_w66(ftier) <= 3u);
        struct dada_batt_therm_caps fc;
        dada_batt_therm_caps_w66(ftier, prof, fan, (xrand() & 1u) != 0u, &fc);
        uint32_t sl = dada_therm_cap_slew_w66(&fslew, fc.gpu_max_idx != 0u, fc.gpu_max_idx,
            ftier >= 6u, 3u, 14u, NULL);
        assert(sl >= 3u && sl <= 14u);
        int pri = (int)(xrand() % 128u);
        int cpu = (int)(xrand() % 7u);
        bool fdark = (xrand() & 1u) != 0u;
        bool fburst = (xrand() & 1u) != 0u;
        int out_c = hakios_w69_filter_bg_prime_spill(cpu, pmask, pri, prof == 0 ? 0 : 1, true, fdark, fburst);
        int max_blk = (!fdark && fburst) ? 10 : 20;
        if (prof != 0 && pri <= max_blk && (cpu == 5 || cpu == 6)) {{
            assert(out_c == -1);
        }} else {{
            assert(out_c == cpu);
        }}
    }}

    printf("W66_ASAN_FUZZ_PASS\\n");
    return 0;
}}
"""
    for name, cc in find_compilers():
        run_c(cc, harness, ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"], f"asan-{name}", "W66_ASAN_FUZZ_PASS")
    print("[PASS] Gate 2: dual-compiler (clang+gcc) ASan+UBSan + 20k fuzz PASS")


def gate3_tsan(w66_cpu: str, w66_idle: str, w66_fan: str) -> None:
    clang = shutil.which("clang")
    if not clang:
        print("[SKIP] Gate 3: clang not found")
        return
    tsan_code = f"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#define DADA_BOOT_THERM_WINDOW_S_W25 45u
struct dada_batt_therm_caps {{
    uint32_t perf_max_khz;
    uint32_t prime_max_khz;
    uint32_t gpu_max_idx;
    uint32_t touch_cap;
}};
static inline uint32_t dada_cpu_dark_cap_lvl_w49(bool e, int m, int p, uint32_t d, bool dk,
    uint32_t c, uint32_t l, const uint32_t *k) {{ (void)e;(void)m;(void)p;(void)d;(void)dk;(void)l;(void)k; return c; }}

{w66_cpu}
{w66_idle}
{w66_fan}

static int g_smooth = 1;
static int g_bg_iso = 1;
static uint32_t g_tier = 0u;
static uint64_t g_bg_blk = 0ull;

static void *t_gov(void *arg) {{
    (void)arg;
    struct dada_therm_smooth_state_w66 st = {{ 0 }};
    uint32_t tier = 0u, slew = 0u;
    for (uint32_t i = 0; i < 15000u; i++) {{
        bool en = __atomic_load_n(&g_smooth, __ATOMIC_ACQUIRE) != 0;
        int32_t dc = 390 + (int32_t)((i * 7u) % 85u);
        tier = dada_batt_therm_tier_w66(&st, en, 2, 80, dc, 120u, tier);
        __atomic_store_n(&g_tier, tier, __ATOMIC_RELEASE);
        struct dada_batt_therm_caps c;
        dada_batt_therm_caps_w66(tier, 2, 80, true, &c);
        (void)dada_therm_cap_slew_w66(&slew, c.gpu_max_idx != 0u, c.gpu_max_idx, tier >= 6u, 3u, 14u, NULL);
    }}
    return NULL;
}}

static void *t_sched(void *arg) {{
    (void)arg;
    uint64_t pmask = (1ULL << 5) | (1ULL << 6);
    for (uint32_t i = 0; i < 15000u; i++) {{
        bool iso = __atomic_load_n(&g_bg_iso, __ATOMIC_ACQUIRE) != 0;
        int pri = (int)(i % 64u);
        int cpu = (int)(i % 7u);
        if (hakios_w66_filter_bg_prime_spill(cpu, pmask, pri, 1, iso) < 0) {{
            __atomic_add_fetch(&g_bg_blk, 1ull, __ATOMIC_RELAXED);
        }}
    }}
    return NULL;
}}

static void *t_sysctl(void *arg) {{
    (void)arg;
    for (uint32_t i = 0; i < 10000u; i++) {{
        __atomic_store_n(&g_smooth, (int)(i & 1u), __ATOMIC_RELEASE);
        __atomic_store_n(&g_bg_iso, (int)((i >> 1) & 1u), __ATOMIC_RELEASE);
        uint32_t t = __atomic_load_n(&g_tier, __ATOMIC_ACQUIRE);
        assert(t <= 6u);
        (void)fan_game_hold_duty_w66(2, false, true, 360 + (int)(t * 10u), 0);
    }}
    return NULL;
}}

int main(void) {{
    pthread_t a, b, c;
    assert(pthread_create(&a, NULL, t_gov, NULL) == 0);
    assert(pthread_create(&b, NULL, t_sched, NULL) == 0);
    assert(pthread_create(&c, NULL, t_sysctl, NULL) == 0);
    pthread_join(a, NULL);
    pthread_join(b, NULL);
    pthread_join(c, NULL);
    assert(__atomic_load_n(&g_bg_blk, __ATOMIC_RELAXED) > 0ull);
    printf("W66_TSAN_PASS\\n");
    return 0;
}}
"""
    run_c(clang, tsan_code, ["-fsanitize=thread", "-pthread"], "tsan", "W66_TSAN_PASS")
    print("[PASS] Gate 3: clang TSan 3-thread concurrency stress (0 data races) PASS")


def main() -> int:
    w49_cpu, w66_cpu, w66_idle, w66_fan = gate1_static()
    gate2_asan_fuzz(w49_cpu, w66_cpu, w66_idle, w66_fan)
    gate3_tsan(w66_cpu, w66_idle, w66_fan)
    print("ALL_WAVE66_THERM_BG_GATES_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
