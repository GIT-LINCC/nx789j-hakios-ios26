#!/usr/bin/env python3
"""Wave-64 Host ASan+UBSan+TSan & arm64e FP_ARITH=0 regression suite for P1-5:
AW86927 stock hardware parity (short-tap Boost 0xC8 / loop Bypass 0x48,
aw8692x_get_vbat 10-bit ADC decode + ram_vbat_comp 4500 mV bypass compensation,
calibrated lra_f0 = 169.3 Hz, stock CONTCFG/ANACFG alignment, and CoreHaptics
sharpness-aware wav 1/2/3 selection).
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INC = ROOT / "patches/xnu-12377/added/bsd/dev/redwood_haptic_stream.inc"
DRV = ROOT / "patches/xnu-12377/added/bsd/dev/redwood_haptic.c"

HARNESS = r"""
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

#include "redwood_haptic_stream.inc"

#define AW_PLAYCFG1             0x06
#define AW_PLAYCFG2             0x07
#define AW_PLAYCFG3             0x08
#define AW_PLAYCFG4             0x09
#define AW_WAVCFG1              0x0a
#define AW_WAVCFG2              0x0b
#define AW_WAVCFG9              0x12
#define HAPTIC_RINGOUT_GRACE_US 40000ull
#define HAPTIC_SM8750_MIN_TAP_GAIN 0x08u

__W64_EXTRACTED__

static int16_t pcm[48000];
static struct haptic_stream st;

static void fill_sine(int16_t *dst, uint32_t n, double hz, double amp) {
    for (uint32_t i = 0; i < n; i++) {
        double v = amp * 32767.0 * sin(2.0 * M_PI * hz * (double)i / (double)HAPTIC_AUDIO_RATE);
        long r = lrint(v);
        if (r > 32767) r = 32767;
        if (r < -32768) r = -32768;
        dst[i] = (int16_t)r;
    }
}

static void test_vbat_adc_and_comp(void) {
    /* 1. Exact stock aw8692x_get_vbat 10-bit ADC decode: mv = (code * 6075) >> 10, clamped [3000, 5500] */
    assert(haptic_aw8692x_vbat_from_regs(0x00u, 0x00u) == 0u);
    /* code = 0x2a0 (672) -> 672 * 6075 / 1024 = 3986 mV */
    assert(haptic_aw8692x_vbat_from_regs(0x02u, 0xa0u) == 3986u);
    /* High bits outside [1:0] in reg4f MUST be masked off */
    assert(haptic_aw8692x_vbat_from_regs(0xfau, 0xa0u) == 3986u);
    /* code = 0x26c (620) -> 3678 mV */
    assert(haptic_aw8692x_vbat_from_regs(0x02u, 0x6cu) == 3678u);
    /* code >= 0x3a0 -> clamp 5500 mV; very low non-zero code -> clamp 3000 mV */
    assert(haptic_aw8692x_vbat_from_regs(0x03u, 0xa0u) == 5500u);
    assert(haptic_aw8692x_vbat_from_regs(0x03u, 0xffu) == 5500u);
    assert(haptic_aw8692x_vbat_from_regs(0x00u, 0x6cu) == 3000u);

    /* 2. Stock PLAYCFG1 boost vs bypass: Boost 0xC8 ONLY on short taps (forever=false) on SM8750 */
    assert(haptic_w64_playcfg1_for(0x48u, true, false, 1u) == 0xc8u);
    assert(haptic_w64_playcfg1_for(0x48u, true, true,  1u) == 0x48u); /* LOOP ALWAYS Bypass! */
    assert(haptic_w64_playcfg1_for(0x48u, true, false, 0u) == 0x48u); /* boost=0 -> Bypass */
    assert(haptic_w64_playcfg1_for(0x47u, false, false, 1u) == 0x47u); /* non-SM8750 unchanged */

    /* 3. Stock ram_vbat_comp (4500 / vbat_mv) ONLY in Bypass, strictly <= top (0x80) */
    /* In Boost mode: NO extra VBAT gain bump (DC-DC already regulates Vout) */
    assert(haptic_w64_compensate_gain(0x40u, 0x80u, 3600u, true, 1u, 100u) == 0x40u);
    /* In Bypass mode @ 3600 mV: 0x40 (64) * 4500 / 3600 = 80 = 0x50 */
    assert(haptic_w64_compensate_gain(0x40u, 0x80u, 3600u, false, 1u, 100u) == 0x50u);
    /* In Bypass mode @ 3500 mV with high raw_gain=0x78: MUST clamp strictly at top=0x80 */
    assert(haptic_w64_compensate_gain(0x78u, 0x80u, 3500u, false, 1u, 100u) == 0x80u);
    /* In Bypass mode @ >= 4500 mV or vbat_comp=0: unchanged */
    assert(haptic_w64_compensate_gain(0x40u, 0x80u, 4500u, false, 1u, 100u) == 0x40u);
    assert(haptic_w64_compensate_gain(0x40u, 0x80u, 3600u, false, 0u, 100u) == 0x40u);
    /* User intensity scale 50..100% cleanly clamps and scales before VBAT comp */
    assert(haptic_w64_compensate_gain(0x40u, 0x80u, 4500u, true, 1u, 50u) == 0x20u);
    assert(haptic_w64_compensate_gain(0x40u, 0x80u, 4500u, true, 1u, 10u) == 0x20u);  /* clamped to 50% */
    assert(haptic_w64_compensate_gain(0x40u, 0x80u, 4500u, true, 1u, 200u) == 0x40u); /* clamped to 100% */
    printf("  [PASS] VBAT ADC decode, Boost(0xC8)/Bypass(0x48), ram_vbat_comp & ceiling<=0x80\n");
}

static void test_sharpness_corehaptics_mapping(void) {
    struct haptic_period_item it;

    /* Verify calibrated NX789J f0 = 169.3 Hz (5907 us) */
    haptic_stream_init(&st, true, 0x80u);
    assert(st.lra_f0_decihz == 1693u && st.lra_period_us == 5907u);

    /* Case 1: High-sharpness crisp key click (270 Hz, peak 12000) -> sharp_hz ~270 -> wav 3 (10.3 ms micro-tick) */
    haptic_stream_init(&st, true, 0x80u);
    memset(pcm, 0, 2400 * sizeof(int16_t));
    fill_sine(pcm + 120, 480, 270.0, 12000.0 / 32767.0);
    assert(haptic_stream_push_pcm(&st, pcm, 2400, 640u));
    assert(haptic_stream_take_one(&st, &it));
    assert(it.sharp_hz >= 260u && it.sharp_hz <= 280u);
    assert(haptic_stream_tap_waveform_sharp(it.strength, it.sharp_hz, true, 4u, 1u) == 3u);
    /* Legacy mode (0) would have forced wav 2 */
    assert(haptic_stream_tap_waveform_sharp(it.strength, it.sharp_hz, true, 4u, 0u) == 2u);

    /* Case 2: Strong high-sharpness rigid impact / weapon recoil (260 Hz, peak 24000) -> wav 2 (11.4 ms punchy snap, NOT sluggish 15.3 ms wav 1!) */
    haptic_stream_init(&st, true, 0x80u);
    memset(pcm, 0, 2400 * sizeof(int16_t));
    fill_sine(pcm + 120, 480, 260.0, 24000.0 / 32767.0);
    assert(haptic_stream_push_pcm(&st, pcm, 2400, 640u));
    assert(haptic_stream_take_one(&st, &it));
    assert(it.sharp_hz >= 250u && it.sharp_hz <= 270u);
    assert(haptic_stream_tap_waveform_sharp(it.strength, it.sharp_hz, true, 4u, 1u) == 2u);
    assert(haptic_stream_tap_waveform_sharp(it.strength, it.sharp_hz, true, 4u, 0u) == 1u);

    /* Case 3: Warm heavy long-press (161 Hz, peak 24000) -> sharp_hz ~161 -> wav 1 (15.3 ms full resonant thump) */
    haptic_stream_init(&st, true, 0x80u);
    memset(pcm, 0, 2400 * sizeof(int16_t));
    fill_sine(pcm + 120, 720, 161.0, 24000.0 / 32767.0);
    assert(haptic_stream_push_pcm(&st, pcm, 2400, 640u));
    assert(haptic_stream_take_one(&st, &it));
    assert(it.sharp_hz >= 155u && it.sharp_hz <= 168u);
    assert(haptic_stream_tap_waveform_sharp(it.strength, it.sharp_hz, true, 4u, 1u) == 1u);

    /* Case 4: Soft app-switcher swipe (56 Hz, peak 12590) -> wav 3 (light airy swipe preserved!) */
    haptic_stream_init(&st, true, 0x80u);
    memset(pcm, 0, 2400 * sizeof(int16_t));
    fill_sine(pcm + 120, 1286, 56.0, 12590.0 / 32767.0);
    assert(haptic_stream_push_pcm(&st, pcm, 2400, 640u));
    assert(haptic_stream_take_one(&st, &it));
    assert(it.sharp_hz <= 65u);
    assert(haptic_stream_tap_waveform_sharp(it.strength, it.sharp_hz, true, 4u, 1u) == 3u);

    /* Case 5: DC step jump from silence (no zero crossing) MUST NOT read as 400 Hz false sharp click */
    haptic_stream_init(&st, true, 0x80u);
    memset(pcm, 0, 1200 * sizeof(int16_t));
    for (uint32_t i = 100; i < 400; i++) pcm[i] = 16000;
    assert(haptic_stream_push_pcm(&st, pcm, 1200, 640u));
    assert(haptic_stream_take_one(&st, &it));
    assert(it.sharp_hz == 169u);

    /* Case 6: Attack lookahead propagates peak period's sharp_hz cleanly */
    haptic_stream_init(&st, true, 0x80u);
    memset(pcm, 0, 1200 * sizeof(int16_t));
    fill_sine(pcm, 300, 160.0, 2600.0 / 32767.0);       /* soft warm ramp */
    fill_sine(pcm + 300, 320, 265.0, 22000.0 / 32767.0); /* crisp rigid peak */
    assert(haptic_stream_push_pcm(&st, pcm, 900, 640u));
    assert(haptic_stream_take_one(&st, &it));
    haptic_coalesce_tap_attack(&st, &it);
    assert(it.sharp_hz >= 250u && it.sharp_hz <= 275u);
    assert(haptic_stream_tap_waveform_sharp(it.strength, it.sharp_hz, true, 4u, 1u) == 2u);

    /* Case 7: PLAYCFG1 register cache slot hits across repeated Boost/Bypass switches */
    struct haptic_reg_cache c;
    memset(&c, 0, sizeof(c));
    assert(haptic_cache_slot(AW_PLAYCFG1) == HCACHE_PLAYCFG1);
    assert(!haptic_cache_hit(&c, AW_PLAYCFG1, 0xc8u));
    haptic_cache_record(&c, AW_PLAYCFG1, 0xc8u);
    assert(haptic_cache_hit(&c, AW_PLAYCFG1, 0xc8u));
    assert(!haptic_cache_hit(&c, AW_PLAYCFG1, 0x48u));
    haptic_cache_record(&c, AW_PLAYCFG1, 0x48u);
    assert(haptic_cache_hit(&c, AW_PLAYCFG1, 0x48u));
    printf("  [PASS] CoreHaptics sharpness differentiation, DC guard, attack coalescing & PLAYCFG1 cache\n");
}

static void test_fuzz_20k(void) {
    uint32_t rng = 0x64a17e2du;
    for (int i = 0; i < 20000; i++) {
        rng = rng * 1664525u + 1013904223u;
        uint8_t r4f = (uint8_t)(rng >> 24);
        uint8_t r50 = (uint8_t)(rng >> 16);
        uint32_t mv = haptic_aw8692x_vbat_from_regs(r4f, r50);
        if ((((uint32_t)r4f & 3u) << 8 | r50) == 0u) {
            assert(mv == 0u);
        } else {
            assert(mv >= 3000u && mv <= 5500u);
        }
        uint8_t raw_g = (uint8_t)(rng & 0xffu);
        bool forever = (rng & 0x100u) != 0u;
        uint32_t bst_en = (rng >> 9) & 1u;
        uint32_t comp_en = (rng >> 10) & 1u;
        uint32_t scale = (rng >> 11) & 0xffu;
        uint8_t pcfg1 = haptic_w64_playcfg1_for(0x48u, true, forever, bst_en);
        if (forever) {
            assert((pcfg1 & 0x80u) == 0u);
        }
        uint8_t g = haptic_w64_compensate_gain(raw_g, 0x80u, mv, (pcfg1 & 0x80u) != 0u, comp_en, scale);
        assert(g >= 1u && g <= 0x80u);
        uint32_t str = (rng >> 12) & 0x7fffu;
        uint32_t shz = 40u + (rng % 361u);
        unsigned w = haptic_stream_tap_waveform_sharp(str, shz, true, 4u, (rng >> 15) & 1u);
        assert(w >= 1u && w <= 3u);
    }
    printf("  [PASS] 20,000-iteration fuzz over VBAT/Boost/Comp/Sharpness invariants\n");
}

int main(void) {
    test_vbat_adc_and_comp();
    test_sharpness_corehaptics_mapping();
    test_fuzz_20k();
    puts("TEST_HAPTIC_PARITY_W64_HOST_ALL_PASS");
    return 0;
}
"""

TSAN_HARNESS = r"""
#include <assert.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "redwood_haptic_stream.inc"

#define AW_PLAYCFG1             0x06
#define AW_PLAYCFG2             0x07
#define AW_PLAYCFG3             0x08
#define AW_PLAYCFG4             0x09
#define AW_WAVCFG1              0x0a
#define AW_WAVCFG2              0x0b
#define AW_WAVCFG9              0x12
#define HAPTIC_RINGOUT_GRACE_US 40000ull
#define HAPTIC_SM8750_MIN_TAP_GAIN 0x08u

__W64_EXTRACTED__

static pthread_mutex_t g_lck = PTHREAD_MUTEX_INITIALIZER;
static struct haptic_stream g_st;
static volatile uint32_t g_boost = 1u;
static volatile uint32_t g_vcomp = 1u;
static volatile uint32_t g_sharp = 1u;
static volatile uint32_t g_scale = 100u;
static volatile bool g_done = false;

static void *th_writer(void *arg) {
    (void)arg;
    int16_t sharp_click[256], warm_thump[256];
    for (int i = 0; i < 256; i++) {
        sharp_click[i] = (int16_t)lrint(18000.0 * sin(2.0 * M_PI * 260.0 * (double)i / 48000.0));
        warm_thump[i] = (int16_t)lrint(22000.0 * sin(2.0 * M_PI * 165.0 * (double)i / 48000.0));
    }
    for (int iter = 0; iter < 4000; iter++) {
        pthread_mutex_lock(&g_lck);
        haptic_stream_push_pcm(&g_st, (iter & 1) ? sharp_click : warm_thump, 256, 640u);
        pthread_mutex_unlock(&g_lck);
    }
    __atomic_store_n(&g_done, true, __ATOMIC_RELEASE);
    return NULL;
}

static void *th_tuner(void *arg) {
    (void)arg;
    for (uint32_t i = 0; i < 4000; i++) {
        __atomic_store_n(&g_boost, i & 1u, __ATOMIC_RELAXED);
        __atomic_store_n(&g_vcomp, (i >> 1) & 1u, __ATOMIC_RELAXED);
        __atomic_store_n(&g_sharp, (i >> 2) & 1u, __ATOMIC_RELAXED);
        __atomic_store_n(&g_scale, 50u + (i % 51u), __ATOMIC_RELAXED);
    }
    return NULL;
}

static void *th_server(void *arg) {
    (void)arg;
    struct haptic_reg_cache cache;
    memset(&cache, 0, sizeof(cache));
    uint32_t played = 0;
    while (!__atomic_load_n(&g_done, __ATOMIC_ACQUIRE)) {
        struct haptic_period_item it;
        bool got = false;
        pthread_mutex_lock(&g_lck);
        got = haptic_stream_take_one(&g_st, &it);
        if (got) {
            haptic_coalesce_tap_attack(&g_st, &it);
        }
        pthread_mutex_unlock(&g_lck);
        if (got) {
            uint32_t b = __atomic_load_n(&g_boost, __ATOMIC_RELAXED);
            uint32_t vc = __atomic_load_n(&g_vcomp, __ATOMIC_RELAXED);
            uint32_t sh = __atomic_load_n(&g_sharp, __ATOMIC_RELAXED);
            uint32_t sc = __atomic_load_n(&g_scale, __ATOMIC_RELAXED);
            bool loop = (it.age >= HAPTIC_STREAM_TRANSIENT);
            uint8_t pcfg1 = haptic_w64_playcfg1_for(0x48u, true, loop, b);
            uint8_t g = haptic_w64_compensate_gain(it.gain, 0x80u, 3750u, (pcfg1 & 0x80u) != 0u, vc, sc);
            unsigned w = loop ? 4u : haptic_stream_tap_waveform_sharp(it.strength, it.sharp_hz, true, 4u, sh);
            assert(w >= 1u && w <= 4u && g >= 1u && g <= 0x80u);
            if (!haptic_cache_hit(&cache, AW_PLAYCFG1, pcfg1)) {
                haptic_cache_record(&cache, AW_PLAYCFG1, pcfg1);
            }
            played++;
        }
    }
    assert(played > 0u);
    return NULL;
}

int main(void) {
    haptic_stream_init(&g_st, true, 0x80u);
    pthread_t t1, t2, t3;
    assert(pthread_create(&t1, NULL, th_writer, NULL) == 0);
    assert(pthread_create(&t2, NULL, th_tuner, NULL) == 0);
    assert(pthread_create(&t3, NULL, th_server, NULL) == 0);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    pthread_join(t3, NULL);
    puts("TEST_HAPTIC_PARITY_W64_TSAN_PASS");
    return 0;
}
"""


def _extract_block(src: str, start_marker: str, end_marker: str) -> str:
    i0 = src.index(start_marker)
    i1 = src.index(end_marker, i0)
    return src[i0:i1]


def main() -> int:
    assert INC.is_file() and DRV.is_file()
    raw_inc = INC.read_bytes()
    raw_drv = DRV.read_bytes()
    assert b"\r" not in raw_inc, "CR found in redwood_haptic_stream.inc"
    assert b"\r" not in raw_drv, "CR found in redwood_haptic.c"

    inc = raw_inc.decode("utf-8")
    drv = raw_drv.decode("utf-8")

    # Static stock-parity invariants
    for tok in (
        "HAPTIC_NX789J_F0_DECIDHZ        1693u",
        "HAPTIC_NX789J_PERIOD_US         5907u",
        "haptic_stream_tap_waveform_sharp(",
        "haptic_aw8692x_vbat_from_regs(",
        "haptic_w64_playcfg1_for(",
        "haptic_w64_compensate_gain(",
    ):
        assert tok in inc, f"missing {tok} in redwood_haptic_stream.inc"

    for tok in (
        "{ 0x1e, 0x26 }",
        "{ 0x20, 0x14 }",
        "{ 0x21, 0x00 }",
        "{ 0x4c, 0x00 }",
        "{ 0x52, 0x80 }",
        "{ 0x48, 0xa0 }",
        "HCACHE_PLAYCFG1",
        "haptic_sample_vbat_mv(",
        "nx789j_haptic_boost",
        "nx789j_haptic_vbat_comp",
        "nx789j_haptic_sharpness",
        "nx789j_haptic_gain_scale",
        "if (gain > top) {",
    ):
        assert tok in drv, f"missing {tok} in redwood_haptic.c"

    extracted = "\n".join([
        _extract_block(drv, "enum {\n\tHCACHE_PLAYCFG3", "static struct haptic_reg_cache reg_cache;"),
        _extract_block(drv, "static inline int\nhaptic_cache_slot(", "static void\ngive_up("),
        _extract_block(drv, "static inline bool\nhaptic_is_ringout_tail_drop(", "struct haptic_hist_entry {"),
    ])

    compilers = []
    seen = set()
    env_cc = os.environ.get("HOST_CC")
    cands = ([env_cc] if env_cc else []) + ["/usr/bin/clang", "/usr/bin/gcc", "clang", "gcc"]
    for cand in cands:
        path = cand if cand and cand.startswith("/") and os.path.isfile(cand) else (shutil.which(cand) if cand else None)
        if not path or "unixnu-linux" in path or "clang-bin" in path:
            continue
        rp = os.path.realpath(path)
        if rp not in seen:
            seen.add(rp)
            compilers.append(path)
    assert compilers, "no host C compiler found"

    with tempfile.TemporaryDirectory(prefix="w64_haptic_host_") as td:
        src = Path(td) / "test_w64_haptic.c"
        src.write_text(HARNESS.replace("__W64_EXTRACTED__", extracted), encoding="utf-8")
        for idx, cc in enumerate(compilers):
            exe = Path(td) / f"test_w64_haptic_{idx}"
            cmd = [
                cc, "-std=gnu11", "-O1", "-g",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                "-fno-omit-frame-pointer", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function",
                "-I", str(INC.parent), str(src), "-lm", "-o", str(exe),
            ]
            print("$", " ".join(cmd), flush=True)
            subprocess.run(cmd, check=True)
            subprocess.run([str(exe)], check=True)

        clang_cc = next((c for c in compilers if "clang" in Path(c).name), compilers[0])
        tsan_src = Path(td) / "test_w64_haptic_tsan.c"
        tsan_exe = Path(td) / "test_w64_haptic_tsan"
        tsan_src.write_text(TSAN_HARNESS.replace("__W64_EXTRACTED__", extracted), encoding="utf-8")
        tsan_cmd = [
            clang_cc, "-std=gnu11", "-O1", "-g",
            "-fsanitize=thread", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-I", str(INC.parent), str(tsan_src), "-lpthread", "-lm", "-o", str(tsan_exe),
        ]
        print("$", " ".join(tsan_cmd), flush=True)
        subprocess.run(tsan_cmd, check=True)
        subprocess.run([str(tsan_exe)], check=True)

    # Verify zero FP_ARITH / ___udivti3 in compiled arm64e object if kernel output exists
    obj_candidates = [
        Path("/root/hakios-nx789j-sysopt/build/xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/redwood_haptic.o"),
        Path("/root/hakios-nx789j-sysopt/build/xnu/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT_ARM64_BCM2837/redwood_haptic.o"),
    ]
    objdump_cands = [
        "/usr/bin/llvm-objdump-18",
        "/usr/bin/llvm-objdump",
        "/opt/unixnu-linux/CommandLineTools/usr/bin/llvm-objdump",
    ]
    llvm_objdump = next((p for p in objdump_cands if os.path.isfile(p)), None)
    for obj in obj_candidates:
        if obj.is_file() and llvm_objdump:
            out = subprocess.check_output([llvm_objdump, "-d", str(obj)], text=True, errors="replace")
            bad = [ln for ln in out.splitlines() if any(op in ln for op in ("fadd ", "fsub ", "fmul ", "fdiv ", "scvtf ", "ucvtf ", "fcvtzs ", "___udivti3"))]
            assert not bad, f"FP_ARITH or __udivti3 found in redwood_haptic.o: {bad[:5]}"
            print("  [PASS] arm64e redwood_haptic.o FP_ARITH=0 & 0 ___udivti3")
            break

    print("WAVE64_HAPTIC_PARITY_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
