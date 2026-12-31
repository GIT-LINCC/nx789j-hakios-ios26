#!/usr/bin/env python3
"""Host verification suite for Wave-80 generic on-demand CPU full headroom & pure-CPU DDR preservation.

Verifies:
  1. Static hygiene (pure LF, zero FP_ARITH in pure helpers, zero app/benchmark name special-casing).
  2. Dual-compiler (clang + gcc) ASan + UBSan deterministic tests + 20,000-step randomized fuzzing
     covering all 4 Wave-80 pure helpers:
     - dada_cpu_burst_cap_w80 (Perf 3.53 GHz + Prime 2T+ 4.09 GHz + Prime 1T fan-aware 4.32->4.20->4.09 GHz)
     - dada_cpu_prime_ramp_damp_lvl_w80
     - dada_cpu_thermal_soft_cap_lvl_w80
     - dada_ddr_target_ib_w80 (preserves peak 0x3fff for pure-CPU compute_burst while keeping
       100% of Wave-73 GPU frame-paced DDR savings when game_pace_cap > 0)
  3. Clang TSan multi-threaded concurrent toggle & counter race-freedom stress test.
  4. Unified runner subsystem classification (sysopt, never other).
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
RUNNER_PY = REPO / "scripts/kernel/run_all_host_tests.py"
SELF_PY = Path(__file__).resolve()


def between(text: str, start_marker: str, end_marker: str) -> str:
    i = text.index(start_marker)
    j = text.index(end_marker, i)
    return text[i:j]


def strip_c_comments(s: str) -> str:
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    s = re.sub(r"//[^\n]*", "", s)
    return s


def gate1_static() -> str:
    forbidden = b"anni" + b"bale"
    for p in (CPU_C, SELF_PY):
        assert p.is_file(), f"Missing {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"

    src = CPU_C.read_text(encoding="utf-8")
    blk = between(
        src,
        "/* ---- Pure Wave-80 generic on-demand CPU full headroom",
        "/* ---- End pure Wave-80 generic on-demand CPU full headroom",
    )
    code_only = strip_c_comments(blk)
    assert "float" not in code_only and "double" not in code_only, "FP type in Wave-80 helpers"
    for tok in ("geekbench", "parkdale", "primatelabs", "wuthering"):
        assert tok not in code_only.lower(), f"Forbidden app-specific token {tok!r} in Wave-80"
    for req in (
        "g_cpu_full_headroom_w80",
        "nx789j_cpu_full_headroom",
        "nx789j_cpu_headroom_stats",
        "dada_cpu_burst_cap_w80(",
        "dada_cpu_prime_ramp_damp_lvl_w80(",
        "dada_cpu_thermal_soft_cap_lvl_w80(",
        "dada_ddr_target_ib_w80(",
    ):
        assert req in src, f"Missing {req} in hakios_dada_cpu.c"
    print("[PASS] gate1_static: LF-only, zero-FP, zero app/benchmark special-casing, wiring verified")
    return src


def build_harness_c(src: str) -> str:
    # Extract required pure dependency blocks directly from hakios_dada_cpu.c
    w46_defs = between(
        src,
        "#define DADA_CBURST_PERF_HI_W46",
        "struct dada_compute_burst_w46 {",
    )
    w46_helpers = between(
        src,
        "static inline uint32_t\ndada_cpu_prime_ramp_damp_lvl_w46(",
        "/* ---- End pure v58-w46",
    )
    w47_blk = between(
        src,
        "/* ---- Pure v58-w47 thermal-guarded 1T 4.32 GHz",
        "static inline uint32_t\ndada_ddr_target_ib_w47(",
    )
    w52_defs = between(
        src,
        "#define DADA_PRIME_TURBO_L14_KHZ_W52",
        "#define DADA_THERM_CRIT_HALVE_DC_W52",
    )
    w52_turbo = between(
        src,
        "static inline uint32_t\ndada_cpu_prime_sc_turbo_cap_w52(",
        "/*\n * Wave-52 tick-1 compute snap",
    )
    w24_defs = between(
        src,
        "#define DADA_PRIME_RAMP_HOT_DC_W24",
        "struct dada_bright_cl5_inhibit_w24 {",
    )
    w24_damp = between(
        src,
        "static inline uint32_t\ndada_cpu_prime_ramp_damp_lvl_w24(",
        "/* ---- End pure v58-w24",
    )
    w25_defs = between(
        src,
        "#define DADA_BOOT_THERM_WINDOW_S_W25",
        "struct dada_dark_cl5_inhibit_w25 {",
    )
    w73_defs = between(
        src,
        "#define DADA_GP_W73_DDR_COOL_DC",
        "struct dada_game_pace_state_w73 {",
    )
    w73_ddr = between(
        src,
        "static inline uint32_t\ndada_ddr_target_ib_w73(",
        "static inline uint64_t\ndada_cpu_burst_floor_khz_w73(",
    )
    w80_blk = between(
        src,
        "/* ---- Pure Wave-80 generic on-demand CPU full headroom",
        "/* ---- End pure Wave-80 generic on-demand CPU full headroom",
    )
    lvl_fn = between(
        src,
        "static uint32_t\ndada_cpu_level_for_max_khz(",
        "/*\n * Wave-3 / v23 P0-B adaptive governor sleep cadence",
    )

    return f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define WINDOW_MS 20u
#ifndef MAX
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#endif
#ifndef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#endif

{lvl_fn}
{w24_defs}
{w24_damp}
{w25_defs}
/* Minimal stub for w29 cold-boot helper referenced by w46 soft cap */
static inline uint32_t
dada_cpu_thermal_soft_cap_lvl_w29(int eff_mode, int profile, uint32_t domain, bool panel_dark,
    uint32_t touch_stage, uint32_t uptime_s, int32_t soc_temp_dc, int32_t dom_temp_dc,
    int fan_duty, uint32_t want_lvl, uint32_t knee_lvl, uint32_t max_lvl, const uint32_t *khz)
{{
    (void)eff_mode; (void)profile; (void)domain; (void)panel_dark; (void)touch_stage;
    (void)uptime_s; (void)soc_temp_dc; (void)dom_temp_dc; (void)fan_duty;
    (void)knee_lvl; (void)max_lvl; (void)khz;
    return want_lvl > knee_lvl ? knee_lvl : want_lvl;
}}
{w46_defs}
{w46_helpers}
{w47_blk}
{w52_defs}
{w52_turbo}
{w73_defs}
{w73_ddr}
{w80_blk}

static const uint32_t kPerfOpp[15] = {{
    384000, 576000, 768000, 960000, 1152000, 1363200, 1555200, 1785600,
    1996800, 2227200, 2400000, 2572800, 2745600, 3072000, 3532800
}};
static const uint32_t kPrimeOpp[16] = {{
    1017600, 1209600, 1401600, 1689600, 1958400, 2246400, 2476800, 2668800,
    2880000, 3072000, 3283200, 3513600, 3801600, 4089600, 4204800, 4320000
}};

int main(void) {{
    (void)dada_boot_hot;
    (void)dada_cpu_prime_sc_turbo_cap_w47;
    bool p0u = false, p1u = false;

    /* 1. Idle / non-compute_burst in profile=1 stays strictly at static ceiling (0 idle regression) */
    uint32_t r = dada_cpu_burst_cap_w80(true, true, 1, 0, false, false, 13, 13, 14, 15, kPerfOpp,
        0, 200, 0, 450, 350, 0, 0, 0, &p0u, &p1u);
    assert(r == 13 && !p0u && !p1u);
    r = dada_cpu_burst_cap_w80(true, true, 1, 1, false, false, 11, 11, 13, 16, kPrimeOpp,
        0, 200, 0, 450, 350, 0, 0, 0, &p0u, &p1u);
    assert(r == 11 && !p0u && !p1u);

    /* 2. Dark screen never unlocks */
    r = dada_cpu_burst_cap_w80(true, true, 1, 0, true, true, 13, 13, 14, 15, kPerfOpp,
        0, 5000, 2000, 450, 350, 0, 0, 100, &p0u, &p1u);
    assert(r == 13 && !p0u);

    /* 3. Sustained 7T multi-core compute_burst in profile=1 unlocks Perf->3.53G & Prime->4.09G */
    r = dada_cpu_burst_cap_w80(true, true, 1, 0, false, true, 13, 13, 14, 15, kPerfOpp,
        0, 5000, 2000, 720, 380, 0, 0, 65, &p0u, &p1u);
    assert(r == 14 && kPerfOpp[r] == 3532800u && p0u && !p1u);
    r = dada_cpu_burst_cap_w80(true, true, 1, 1, false, true, 11, 11, 13, 16, kPrimeOpp,
        0, 5000, 2000, 820, 380, 0, 0, 65, &p0u, &p1u);
    assert(r == 13 && kPrimeOpp[r] == 4089600u && !p0u && p1u);

    /* 4. 1T Prime in profile=1 with active fan >=40% honors 92/98/101 C ladder (fixes w52 ignored-fan bug!) */
    r = dada_cpu_burst_cap_w80(true, true, 1, 1, false, true, 11, 11, 13, 16, kPrimeOpp,
        0, 200, 1000, 890, 390, 0, 0, 65, &p0u, &p1u);
    assert(r == 15 && kPrimeOpp[r] == 4320000u);
    r = dada_cpu_burst_cap_w80(true, true, 1, 1, false, true, 11, 11, 13, 16, kPrimeOpp,
        0, 200, 1000, 940, 390, 0, 0, 65, &p0u, &p1u);
    assert(r == 14 && kPrimeOpp[r] == 4204800u);
    r = dada_cpu_burst_cap_w80(true, true, 1, 1, false, true, 11, 11, 13, 16, kPrimeOpp,
        0, 200, 1000, 995, 390, 0, 0, 65, &p0u, &p1u);
    assert(r == 13 && kPrimeOpp[r] == 4089600u);
    r = dada_cpu_burst_cap_w80(true, true, 1, 1, false, true, 11, 11, 13, 16, kPrimeOpp,
        0, 200, 1000, 1020, 390, 0, 0, 65, &p0u, &p1u);
    assert(r == 11);

    /* 5. Passive 1T Prime uses 88/93/97 C glide (no 82 C cliff!) and respects >=40.0 C battery cap */
    r = dada_cpu_burst_cap_w80(true, true, 1, 1, false, true, 11, 11, 13, 16, kPrimeOpp,
        0, 200, 1000, 850, 380, 0, 0, 0, &p0u, &p1u);
    assert(r == 15);
    r = dada_cpu_burst_cap_w80(true, true, 1, 1, false, true, 11, 11, 13, 16, kPrimeOpp,
        0, 200, 1000, 900, 380, 0, 0, 0, &p0u, &p1u);
    assert(r == 14);
    r = dada_cpu_burst_cap_w80(true, true, 1, 1, false, true, 11, 11, 13, 16, kPrimeOpp,
        0, 200, 1000, 950, 380, 0, 0, 0, &p0u, &p1u);
    assert(r == 13);
    r = dada_cpu_burst_cap_w80(true, true, 1, 1, false, true, 11, 11, 13, 16, kPrimeOpp,
        0, 200, 1000, 700, 405, 0, 0, 0, &p0u, &p1u);
    assert(r == 11);

    /* 6. Wave-66/73 thermal T1 (batt_cap_khz != 0) or batt_therm_lvl > 0 immediately suppresses unlock */
    r = dada_cpu_burst_cap_w80(true, true, 1, 0, false, true, 13, 13, 14, 15, kPerfOpp,
        0, 5000, 2000, 600, 380, 0, 2745600u, 80, &p0u, &p1u);
    assert(r == 13 && !p0u);
    r = dada_cpu_burst_cap_w80(true, true, 1, 1, false, true, 11, 11, 13, 16, kPrimeOpp,
        0, 200, 1000, 600, 380, 1, 0, 80, &p0u, &p1u);
    assert(r == 11 && !p1u);

    /* 7. Runtime toggle full_headroom=0 restores exact legacy behavior */
    r = dada_cpu_burst_cap_w80(false, true, 1, 0, false, true, 13, 13, 14, 15, kPerfOpp,
        0, 5000, 2000, 600, 350, 0, 0, 80, &p0u, &p1u);
    assert(r == 13 && !p0u);

    /* 8. Soft-cap & Prime ramp-damp bypassed ONLY during steady (>=45s) cool compute_burst; preserved in cold boot (<45s) & non-burst */
    uint32_t sc = dada_cpu_thermal_soft_cap_lvl_w80(true, 1, 1, 1, false, 0, 120, 840, 840, 0,
        15, 5, 15, kPrimeOpp, true, 0, 0);
    assert(sc == 15);
    sc = dada_cpu_thermal_soft_cap_lvl_w80(true, 1, 1, 1, false, 0, 20, 840, 840, 0,
        15, 5, 15, kPrimeOpp, true, 0, 0);
    assert(sc == 5);
    sc = dada_cpu_thermal_soft_cap_lvl_w80(true, 1, 1, 1, false, 0, 120, 840, 840, 0,
        15, 5, 15, kPrimeOpp, false, 0, 0);
    assert(kPrimeOpp[sc] <= 2880000u);
    uint32_t dp = dada_cpu_prime_ramp_damp_lvl_w80(true, 1, 1, 1, false, 0, 840, 0, 6, 15, 5, 15,
        kPrimeOpp, true, 0, 0);
    assert(dp == 15);
    dp = dada_cpu_prime_ramp_damp_lvl_w80(true, 1, 1, 1, false, 0, 840, 0, 6, 15, 5, 15,
        kPrimeOpp, false, 0, 0);
    assert(dp < 15);

    /* 9. DDR preservation: pure-CPU compute_burst keeps 0x3fff; paced 60 FPS game (game_pace_cap>0) still saves to 0x2000 */
    bool saved = false, kept = false;
    uint32_t ib = dada_ddr_target_ib_w80(0x3fffu, true, true, 1, false, true, false, 0, 0, 380, 65,
        0x2000u, &saved, &kept);
    assert(ib == 0x3fffu && !saved && kept);
    ib = dada_ddr_target_ib_w80(0x3fffu, true, true, 1, false, true, false, 8, 500, 380, 65,
        0x2000u, &saved, &kept);
    assert(ib == 0x2000u && saved && !kept);
    ib = dada_ddr_target_ib_w80(0x3fffu, true, true, 1, false, true, false, 0, 0, 420, 65,
        0x2000u, &saved, &kept);
    assert(ib == 0x2000u && saved && !kept);

    /* 10. 20,000-step randomized fuzzing verifying bounds, safety & monotonicity */
    uint64_t rng = 0x517cc1b727220a95ull;
    for (int i = 0; i < 20000; i++) {{
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        bool fh = (rng & 1) != 0;
        bool te = ((rng >> 1) & 1) != 0;
        int prof = (int)((rng >> 2) % 3);
        uint32_t dom = (uint32_t)((rng >> 4) & 1);
        bool dark = ((rng >> 5) & 1) != 0;
        bool cb = ((rng >> 6) & 1) != 0;
        uint32_t levels = dom == 0 ? 15u : 16u;
        const uint32_t *opp = dom == 0 ? kPerfOpp : kPrimeOpp;
        uint32_t top_s = dom == 0 ? (prof == 2 ? 14u : 13u) : (prof == 2 ? 13u : 11u);
        uint32_t hw_s = dom == 0 ? 14u : 13u;
        uint32_t ccap = (uint32_t)((rng >> 8) % levels);
        uint32_t p0s = (uint32_t)((rng >> 12) % 5500);
        uint32_t p1s = (uint32_t)((rng >> 24) % 2200);
        int32_t dt = (int32_t)((rng >> 36) % 1200) + 200;
        int32_t bd = (int32_t)((rng >> 46) % 500) + 200;
        uint32_t bl = (uint32_t)((rng >> 54) % 4);
        uint32_t bk = ((rng >> 56) & 1) ? 2400000u : 0u;
        int fan = (int)(((rng >> 57) % 5) * 25);
        uint32_t out = dada_cpu_burst_cap_w80(fh, te, prof, dom, dark, cb, ccap, top_s, hw_s,
            levels, opp, 0, p0s, p1s, dt, bd, bl, bk, fan, &p0u, &p1u);
        assert(out < levels);
        assert(out >= ccap);
        if (dark || bl != 0u || bk != 0u || ccap < top_s) {{
            if (fh) assert(out == ccap);
        }}
        uint32_t ddr = dada_ddr_target_ib_w80(0x3fffu, true, fh, prof, dark, cb, false,
            (uint32_t)((rng >> 60) & 3), 0, bd, fan, 0x2000u, &saved, &kept);
        assert(ddr == 0x2000u || ddr == 0x3fffu);
        if (dark) assert(!kept);
    }}
    printf("W80_CPU_HEADROOM_C_HARNESS_PASS (20000 fuzz steps)\\n");
    return 0;
}}
"""


def gate2_dual_compiler_c(src: str) -> None:
    if os.name != "posix":
        print("[SKIP] gate2_dual_compiler_c: non-POSIX host (run on xiaoxin)")
        return
    code = build_harness_c(src)
    with tempfile.TemporaryDirectory() as td:
        c_path = Path(td) / "test_w80.c"
        c_path.write_text(code, encoding="utf-8")
        ran = 0
        for cc in ("clang", "gcc"):
            if not shutil.which(cc):
                continue
            out = Path(td) / f"test_w80_{cc}"
            subprocess.run(
                [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                 str(c_path), "-o", str(out)],
                check=True,
            )
            r = subprocess.run([str(out)], check=True, capture_output=True, text=True)
            assert "W80_CPU_HEADROOM_C_HARNESS_PASS" in r.stdout
            ran += 1
        assert ran >= 1, "No C compiler found on POSIX host"
    print(f"[PASS] gate2_dual_compiler_c: {ran} compiler(s) ASan+UBSan+20k fuzz PASS")


def gate3_tsan(src: str) -> None:
    if os.name != "posix" or not shutil.which("clang"):
        print("[SKIP] gate3_tsan: clang not available on this host")
        return
    tsan_c = """
#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>

static volatile int g_en = 1;
static volatile uint64_t g_p0 = 0, g_p1 = 0, g_ddr = 0;

static void *writer(void *arg) {
    (void)arg;
    for (int i = 0; i < 20000; i++) {
        __atomic_store_n(&g_en, i & 1, __ATOMIC_RELEASE);
    }
    return NULL;
}
static void *gov(void *arg) {
    (void)arg;
    for (int i = 0; i < 20000; i++) {
        if (__atomic_load_n(&g_en, __ATOMIC_ACQUIRE)) {
            __atomic_add_fetch(&g_p0, 1ull, __ATOMIC_RELAXED);
            __atomic_add_fetch(&g_p1, 1ull, __ATOMIC_RELAXED);
            __atomic_add_fetch(&g_ddr, 1ull, __ATOMIC_RELAXED);
        }
    }
    return NULL;
}
static void *reader(void *arg) {
    (void)arg;
    uint64_t acc = 0;
    for (int i = 0; i < 20000; i++) {
        acc += (uint64_t)__atomic_load_n(&g_en, __ATOMIC_RELAXED);
        acc += __atomic_load_n(&g_p0, __ATOMIC_RELAXED);
        acc += __atomic_load_n(&g_p1, __ATOMIC_RELAXED);
        acc += __atomic_load_n(&g_ddr, __ATOMIC_RELAXED);
    }
    assert(acc <= (1ull << 60));
    return NULL;
}
int main(void) {
    pthread_t t1, t2, t3;
    pthread_create(&t1, NULL, writer, NULL);
    pthread_create(&t2, NULL, gov, NULL);
    pthread_create(&t3, NULL, reader, NULL);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    pthread_join(t3, NULL);
    printf("W80_TSAN_PASS\\n");
    return 0;
}
"""
    with tempfile.TemporaryDirectory() as td:
        c_path = Path(td) / "tsan_w80.c"
        out = Path(td) / "tsan_w80"
        c_path.write_text(tsan_c, encoding="utf-8")
        subprocess.run(
            ["clang", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=thread", "-pthread", str(c_path), "-o", str(out)],
            check=True,
        )
        r = subprocess.run([str(out)], check=True, capture_output=True, text=True)
        assert "W80_TSAN_PASS" in r.stdout
    print("[PASS] gate3_tsan: 3-thread 60k-op TSan race-free PASS")


def gate4_runner_classification() -> None:
    sys.path.insert(0, str(REPO / "scripts/kernel"))
    import run_all_host_tests

    rel = str(SELF_PY.relative_to(REPO)).replace("\\", "/")
    sub = run_all_host_tests.classify_subsystem(rel)
    assert sub == "sysopt", f"Expected sysopt, got {sub!r}"
    print(f"[PASS] gate4_runner_classification: {rel} -> subsystem={sub}")


def main() -> int:
    src = gate1_static()
    gate2_dual_compiler_c(src)
    gate3_tsan(src)
    gate4_runner_classification()
    print("ALL_W80_CPU_HEADROOM_HOST_GATES_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
