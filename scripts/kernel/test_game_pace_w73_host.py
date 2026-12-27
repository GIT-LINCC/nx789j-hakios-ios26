#!/usr/bin/env python3
"""Host dual-compiler (Clang + GCC) ASan+UBSan+20k Fuzz + Clang TSan suite for Wave-73:
  1. Frame-paced 30/60/90/120 FPS GPU OPP gliding (dada_game_pace_detect_band_w73,
     dada_game_pace_update_w73, dada_game_pace_fast_release_w73) — cuts V^2*f waste on
     frame-capped 3D games (Wuthering Waves 60 FPS: 1100 -> 832 -> 734 -> 660 MHz SVS+)
     while leaving unlocked Geekbench 5/7 Compute (<25 FPS / gpu_burst_active) 100% at 1100 MHz.
  2. Frame-paced & thermal-aware DDR peak release (dada_ddr_target_ib_w73: 0x3fff -> 0x2000).
  3. Demand-scaled CPU GPU-feed floor (dada_cpu_burst_floor_khz_w73: demand * 1.35 headroom).
  4. Earlier smooth profile=1 thermal equilibrium curve (dada_batt_therm_tier_w73 /
     dada_batt_therm_caps_w73: 40.8..44.8 C equilibrium preventing 46.0 C -> 443 MHz cliffs,
     preserving profile=2 Gaming mode verbatim).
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


def gate1_static() -> tuple[str, str]:
    for p in (CPU_C, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
    py_compile.compile(str(SELF_PATH), doraise=True)

    cpu_s = CPU_C.read_text(encoding="utf-8")
    for tok in (
        "g_game_pace_w73",
        "nx789j_game_pace",
        "nx789j_game_pace_stats",
        "dada_game_pace_detect_band_w73",
        "dada_game_pace_fast_release_w73",
        "dada_game_pace_update_w73",
        "dada_ddr_target_ib_w73",
        "dada_cpu_burst_floor_khz_w73",
        "dada_batt_therm_tier_w73",
        "dada_batt_therm_caps_w73",
    ):
        assert tok in cpu_s, f"Missing {tok} in hakios_dada_cpu.c"

    w66_blk = between(
        cpu_s,
        "/* ---- Pure Wave-66 stock-aligned 6-tier smooth thermal envelope",
        "/* ---- End pure Wave-66 stock-aligned 6-tier smooth thermal envelope",
    )
    w73_blk = between(
        cpu_s,
        "/* ---- Pure Wave-73 frame-paced 30/60/90/120 FPS gaming efficiency governor",
        "/* ---- End pure Wave-73 frame-paced 30/60/90/120 FPS gaming efficiency governor",
    )
    assert_no_fp_tokens(w73_blk, "cpu w73")
    assert "PE_parse_boot_argn" not in strip_c_comments(w73_blk), "Zero new boot-args allowed in Wave-73"
    assert cpu_s.index("dada_game_pace_update_w73") < cpu_s.index("static uint32_t\ndada_gpu_next_level(")
    print("[PASS] Gate 1: static LF=0, FP_ARITH=0, 0 boot-args & Wave-73 contracts PASS")
    return w66_blk, w73_blk


def run_c(cc: str, code: str, flags: list[str], tag: str, marker: str) -> None:
    with tempfile.TemporaryDirectory(prefix=f"w73-{tag}-") as td:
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


def gate2_asan_fuzz(w66_blk: str, w73_blk: str) -> None:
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

static inline uint32_t dada_cpu_dark_cap_lvl_w49(bool e, int m, int p, uint32_t d, bool dk,
    uint32_t c, uint32_t l, const uint32_t *k) {{
    (void)e; (void)m; (void)p; (void)d; (void)dk; (void)l; (void)k; return c;
}}

{w66_blk}
{w73_blk}

static uint32_t rng_state = 0x73c0de19u;
static uint32_t xrand(void) {{
    uint32_t x = rng_state;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    return (rng_state = x);
}}

int main(void) {{
    /* 1. FPS band detection: 30/60/90/120 locked vs unlocked/Geekbench */
    assert(dada_game_pace_detect_band_w73(500000ull, 30ull, false, 0u) == 60u);
    assert(dada_game_pace_detect_band_w73(500000ull, 15ull, false, 0u) == 30u);
    assert(dada_game_pace_detect_band_w73(500000ull, 45ull, false, 0u) == 90u);
    assert(dada_game_pace_detect_band_w73(500000ull, 60ull, false, 0u) == 120u);
    /* Geekbench UI (~4 FPS) & unlocked 45 FPS or 76 FPS -> never paced! */
    assert(dada_game_pace_detect_band_w73(500000ull, 2ull, false, 0u) == 0u);
    assert(dada_game_pace_detect_band_w73(500000ull, 22ull, false, 0u) == 0u);
    assert(dada_game_pace_detect_band_w73(500000ull, 38ull, false, 0u) == 0u);
    assert(dada_game_pace_detect_band_w73(0ull, 30ull, false, 0u) == 0u);
    assert(dada_game_pace_detect_band_w73(800000ull, 48ull, false, 0u) == 0u);

    /* 2. Wuthering Waves 60 FPS glide: 1100 (14) -> 832 (10) -> 734 (9) -> 660 (8), immune to 18ms slow_120 */
    struct dada_game_pace_state_w73 st = {{ 0 }};
    bool rel = false;
    uint32_t cap = dada_game_pace_update_w73(&st, true, false, true, 500000ull, 30ull, 120000ull,
        500u, 520u, 3u, 14u, &rel);
    assert(cap == 10u && st.fps_band == 60u && !rel);
    /* 4 x 125 ms = 500 ms steady headroom -> steps 10 -> 9 (734 MHz SVS_L1) */
    for (int i = 0; i < 3; i++) {{
        cap = dada_game_pace_update_w73(&st, true, false, true, 125000ull, 8ull, 32000ull,
            520u, 540u, 3u, 14u, &rel);
        assert(cap == 10u && !rel);
    }}
    cap = dada_game_pace_update_w73(&st, true, false, true, 125000ull, 8ull, 32000ull,
        520u, 540u, 3u, 14u, &rel);
    assert(cap == 9u && !rel);
    /* Next 500 ms steady headroom -> steps 9 -> 8 (660 MHz SVS+ floor for 60 FPS) */
    for (int i = 0; i < 4; i++) {{
        cap = dada_game_pace_update_w73(&st, true, false, true, 125000ull, 8ull, 34000ull,
            580u, 600u, 3u, 14u, &rel);
    }}
    assert(cap == 8u);
    /* Sweet spot (68% busy, between 65% and 76%) holds 660 MHz cleanly with 0 oscillation */
    for (int i = 0; i < 8; i++) {{
        cap = dada_game_pace_update_w73(&st, true, false, true, 125000ull, 8ull, 40000ull,
            680u, 700u, 3u, 14u, &rel);
        assert(cap == 8u && !rel);
    }}
    /* Combat spike (gpu_ema=780) steps UP immediately 8 -> 9 */
    cap = dada_game_pace_update_w73(&st, true, false, true, 125000ull, 8ull, 45000ull,
        780u, 790u, 3u, 14u, &rel);
    assert(cap == 9u && rel);
    /* 20 ms fast spike guard (gpu_busy=890) releases immediately to 0 (unthrottled) */
    assert(dada_game_pace_fast_release_w73(&st, false, 890u, 700u));
    assert(st.cap_idx == 0u && st.fps_band == 0u);

    /* 3. 30 FPS cutscene -> 60 FPS gameplay instant upward release */
    cap = dada_game_pace_update_w73(&st, true, false, true, 500000ull, 15ull, 90000ull,
        450u, 450u, 3u, 14u, &rel);
    assert(cap == 9u && st.fps_band == 30u);
    cap = dada_game_pace_update_w73(&st, true, false, true, 125000ull, 8ull, 30000ull,
        500u, 500u, 3u, 14u, &rel);
    assert(cap == 0u && rel);

    /* 4. 120 FPS honors slow_120 strictly */
    cap = dada_game_pace_update_w73(&st, true, false, false, 500000ull, 60ull, 180000ull,
        500u, 500u, 3u, 14u, &rel);
    assert(cap == 11u && st.fps_band == 120u);
    cap = dada_game_pace_update_w73(&st, true, false, true, 125000ull, 15ull, 45000ull,
        500u, 500u, 3u, 14u, &rel);
    assert(cap == 0u && rel);

    /* 5. Geekbench Compute (gpu_burst_active=true) ALWAYS releases immediately */
    cap = dada_game_pace_update_w73(&st, true, false, false, 500000ull, 30ull, 100000ull,
        500u, 500u, 3u, 14u, &rel);
    assert(cap == 10u);
    cap = dada_game_pace_update_w73(&st, true, true, false, 125000ull, 8ull, 20000ull,
        500u, 500u, 3u, 14u, &rel);
    assert(cap == 0u && rel);

    /* 6. DDR 0x3fff peak relaxation: paced 60 FPS -> 0x2000; Geekbench burst -> 0x3fff; profile=2 -> 0x3fff */
    bool saved = false;
    assert(dada_ddr_target_ib_w73(0x3fffu, true, 1, false, false, 9u, 550u, 380, 0x2000u, &saved) == 0x2000u && saved);
    assert(dada_ddr_target_ib_w73(0x3fffu, true, 1, false, true, 0u, 800u, 350, 0x2000u, &saved) == 0x3fffu && !saved);
    assert(dada_ddr_target_ib_w73(0x3fffu, true, 1, false, false, 0u, 700u, 350, 0x2000u, &saved) == 0x3fffu && !saved);
    assert(dada_ddr_target_ib_w73(0x3fffu, true, 1, false, false, 0u, 700u, 430, 0x2000u, &saved) == 0x2000u && saved);
    assert(dada_ddr_target_ib_w73(0x3fffu, true, 2, false, false, 9u, 550u, 440, 0x2000u, &saved) == 0x3fffu && !saved);

    /* 7. CPU GPU-feed floor demand scaling (+35% headroom, min 1.56G Perf / 1.79G Prime) */
    assert(dada_cpu_burst_floor_khz_w73(2227200ull, true, 1, 0u, 1042000u, false, false, 9u, 390, &saved) == 1555200ull && saved);
    assert(dada_cpu_burst_floor_khz_w73(2880000ull, true, 1, 1u, 1642000u, false, false, 9u, 390, &saved) == 2216700ull && saved);
    /* Heavy CPU spike (2200 MHz demand * 1.35 = 2970 MHz > 2880) -> keeps full 2.88 GHz */
    assert(dada_cpu_burst_floor_khz_w73(2880000ull, true, 1, 1u, 2200000u, false, false, 9u, 390, &saved) == 2880000ull && !saved);
    /* Cool Geekbench (game_pace_cap=0, batt=34 C) -> keeps full 2.88 GHz */
    assert(dada_cpu_burst_floor_khz_w73(2880000ull, true, 1, 1u, 1200000u, false, false, 0u, 340, &saved) == 2880000ull && !saved);
    /* profile=2 Gaming mode -> keeps full 2.88 GHz */
    assert(dada_cpu_burst_floor_khz_w73(2880000ull, true, 2, 1u, 1200000u, false, false, 9u, 440, &saved) == 2880000ull && !saved);

    /* 8. Earlier smooth profile=1 thermal tiers (40.8..46.0 C) vs profile=2 w66 preservation */
    struct dada_therm_smooth_state_w66 tst = {{ 0 }};
    uint32_t tier = 0u;
    tier = dada_batt_therm_tier_w73(&tst, true, true, 1, 100, 408, 120u, tier);
    assert(tier == 0u);
    tier = dada_batt_therm_tier_w73(&tst, true, true, 1, 100, 408, 120u, tier);
    assert(tier == 1u);
    struct dada_batt_therm_caps bc;
    dada_batt_therm_caps_w73(1u, true, 1, 100, true, &bc);
    assert(bc.gpu_max_idx == 12u);
    dada_batt_therm_caps_w73(3u, true, 1, 100, true, &bc);
    assert(bc.gpu_max_idx == 9u); /* 734 MHz at 42.8 C */
    dada_batt_therm_caps_w73(4u, true, 1, 100, true, &bc);
    assert(bc.gpu_max_idx == 8u); /* 660 MHz at 43.8 C */
    dada_batt_therm_caps_w73(6u, true, 1, 100, true, &bc);
    assert(bc.gpu_max_idx == 5u && bc.perf_max_khz == 1363200u);
    /* profile=2 keeps exact w66 threshold (40.8 C stays T0 even after 2 samples) */
    struct dada_therm_smooth_state_w66 p2st = {{ 0 }};
    assert(dada_batt_therm_tier_w73(&p2st, true, true, 2, 100, 408, 120u, 0u) == 0u);
    assert(dada_batt_therm_tier_w73(&p2st, true, true, 2, 100, 408, 120u, 0u) == 0u);

    /* 9. 20,000-iteration fuzz across all Wave-73 helpers: monotonic bounds, zero UB/overflow */
    struct dada_game_pace_state_w73 fst = {{ 0 }};
    struct dada_therm_smooth_state_w66 ftst = {{ 0 }};
    uint32_t ftier = 0u;
    for (int i = 0; i < 20000; i++) {{
        uint64_t el = (xrand() % 800000u);
        uint64_t fr = (xrand() % 130u);
        uint64_t wt = (xrand() % 200000u);
        uint32_t gema = xrand() % 1001u;
        uint32_t gbusy = xrand() % 1001u;
        uint32_t glow = 1u + (xrand() % 4u);
        uint32_t gcap = glow + (xrand() % 11u);
        bool burst = (xrand() & 7u) == 0u;
        bool slow = (xrand() & 3u) == 0u;
        uint32_t c = dada_game_pace_update_w73(&fst, true, burst, slow, el, fr, wt, gema, gbusy, glow, gcap, &rel);
        assert(c == 0u || (c >= glow && c <= gcap));
        int prof = (int)(xrand() % 3u);
        int32_t bdc = -3000 + (int32_t)(xrand() % 4500u);
        uint32_t ib = dada_ddr_target_ib_w73(0x3fffu, true, prof, (xrand() & 7u) == 0u, burst, c, gema, bdc, 0x2000u, &saved);
        assert(ib == 0x2000u || ib == 0x3fffu);
        uint32_t dom = xrand() % 3u;
        uint32_t dem = xrand() % 4500000u;
        uint64_t cf = dada_cpu_burst_floor_khz_w73(2880000ull, true, prof, dom, dem, false, burst, c, bdc, &saved);
        assert(cf <= 2880000ull);
        ftier = dada_batt_therm_tier_w73(&ftst, true, true, prof, (int)(xrand() % 101u), bdc, xrand() % 300u, ftier);
        assert(ftier <= 6u);
        dada_batt_therm_caps_w73(ftier, true, prof, (int)(xrand() % 101u), (xrand() & 1u) != 0u, &bc);
        assert(bc.gpu_max_idx == 0u || (bc.gpu_max_idx >= 5u && bc.gpu_max_idx <= 13u));
    }}
    puts("W73_GAME_PACE_ASAN_FUZZ_PASS");
    return 0;
}}
"""
    for name, cc in find_compilers():
        run_c(cc, harness, ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"], f"asan-{name}", "W73_GAME_PACE_ASAN_FUZZ_PASS")
        print(f"[PASS] Gate 2 ({name} ASan+UBSan+20k Fuzz): PASS")


def gate3_tsan(w66_blk: str, w73_blk: str) -> None:
    clang = shutil.which("clang")
    assert clang, "clang required for TSan"
    harness = f"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#define DADA_BOOT_THERM_WINDOW_S_W25 45u
struct dada_batt_therm_caps {{ uint32_t perf_max_khz, prime_max_khz, gpu_max_idx, touch_cap; }};
static inline uint32_t dada_cpu_dark_cap_lvl_w49(bool e, int m, int p, uint32_t d, bool dk,
    uint32_t c, uint32_t l, const uint32_t *k) {{
    (void)e; (void)m; (void)p; (void)d; (void)dk; (void)l; (void)k; return c;
}}
{w66_blk}
{w73_blk}

static volatile int g_en = 1;
static volatile uint32_t g_cap = 0, g_band = 0;
static volatile uint64_t g_saved = 0;

static void *writer_fn(void *arg) {{
    (void)arg;
    struct dada_game_pace_state_w73 st = {{ 0 }};
    for (int i = 0; i < 40000; i++) {{
        bool en = __atomic_load_n(&g_en, __ATOMIC_ACQUIRE) != 0;
        bool rel = false, sv = false;
        uint32_t c = dada_game_pace_update_w73(&st, en, false, false, 125000ull, 8ull, 32000ull,
            520u, 520u, 3u, 14u, &rel);
        (void)dada_ddr_target_ib_w73(0x3fffu, en, 1, false, false, c, 520u, 420, 0x2000u, &sv);
        if (sv) __atomic_add_fetch(&g_saved, 1ull, __ATOMIC_RELAXED);
        __atomic_store_n(&g_cap, c, __ATOMIC_RELAXED);
        __atomic_store_n(&g_band, (uint32_t)st.fps_band, __ATOMIC_RELAXED);
    }}
    return NULL;
}}

static void *toggle_fn(void *arg) {{
    (void)arg;
    for (int i = 0; i < 20000; i++) {{
        __atomic_store_n(&g_en, (i & 1) ? 1 : 0, __ATOMIC_RELEASE);
    }}
    __atomic_store_n(&g_en, 1, __ATOMIC_RELEASE);
    return NULL;
}}

static void *reader_fn(void *arg) {{
    (void)arg;
    uint64_t acc = 0;
    for (int i = 0; i < 40000; i++) {{
        acc += __atomic_load_n(&g_cap, __ATOMIC_RELAXED) + __atomic_load_n(&g_band, __ATOMIC_RELAXED)
            + __atomic_load_n(&g_saved, __ATOMIC_RELAXED);
    }}
    assert(acc >= 0ull);
    return NULL;
}}

int main(void) {{
    pthread_t t1, t2, t3;
    pthread_create(&t1, NULL, writer_fn, NULL);
    pthread_create(&t2, NULL, toggle_fn, NULL);
    pthread_create(&t3, NULL, reader_fn, NULL);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    pthread_join(t3, NULL);
    puts("W73_GAME_PACE_TSAN_PASS");
    return 0;
}}
"""
    run_c(clang, harness, ["-fsanitize=thread", "-pthread"], "tsan", "W73_GAME_PACE_TSAN_PASS")
    print("[PASS] Gate 3 (clang 3-thread TSan): 0 data races PASS")


def main() -> int:
    w66_blk, w73_blk = gate1_static()
    gate2_asan_fuzz(w66_blk, w73_blk)
    gate3_tsan(w66_blk, w73_blk)
    print("TEST_GAME_PACE_W73_HOST_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
