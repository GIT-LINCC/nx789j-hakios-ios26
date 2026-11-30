#!/usr/bin/env python3
"""Host ASan+UBSan unit tests for Step 40 (trial-128):
AW86927 per-period first-difference peak linear strength mapping, off-resonance carrier
classification (<160 Hz past 6 periods), SILENT_BELOW=640 noise gate, multi-waveform tap
selection (wav 1/2/3/4), and hardware gain ceiling (<= 0x80).
"""
from __future__ import annotations

import os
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

#define TEST_THRESH 640u

static int16_t pcm[48000 * 2];
static struct haptic_stream st;

static void fill_sine(int16_t *dst, uint32_t n, double hz, double amp, uint32_t phase_idx) {
    for (uint32_t i = 0; i < n; i++) {
        double v = amp * 32767.0 * sin(2.0 * M_PI * hz * (double)(i + phase_idx) / (double)HAPTIC_AUDIO_RATE);
        long r = lrint(v);
        if (r > 32767) r = 32767;
        if (r < -32768) r = -32768;
        dst[i] = (int16_t)r;
    }
}

static uint32_t take_all(struct haptic_period_item *out, uint32_t cap) {
    uint32_t n = 0;
    while (n < cap && haptic_stream_take_one(&st, &out[n])) {
        n++;
    }
    return n;
}

static void test_silence_and_noise_gate(void) {
    struct haptic_period_item out[64];
    haptic_stream_init(&st, true, 0x80u);
    memset(pcm, 0, 4800 * sizeof(int16_t));
    assert(!haptic_stream_push_pcm(&st, pcm, 4800, TEST_THRESH));
    assert(take_all(out, 64) == 0 && st.low_noise_drops == 0 && !st.burst);

    /* DSP ring-out tail (peak=258 and peak=640) must be rejected completely */
    fill_sine(pcm, 4800, 167.2, 258.0 / 32767.0, 0);
    assert(!haptic_stream_push_pcm(&st, pcm, 4800, TEST_THRESH));
    assert(take_all(out, 64) == 0 && st.low_noise_drops == 1 && !st.burst);

    for (uint32_t i = 0; i < 1024; i++) pcm[i] = (i & 1) ? 640 : -640;
    assert(!haptic_stream_push_pcm(&st, pcm, 1024, TEST_THRESH));
    assert(take_all(out, 64) == 0 && st.low_noise_drops == 2 && !st.burst);
}

static void test_s2j_dynamic_range(void) {
    struct haptic_period_item out[64];
    uint32_t n;

    /* Real iOS 26 app-switcher soft swipe: 56 Hz, ~1.5 cycles (26.8 ms < 6 periods), peak 12590 -> strength ~4217 */
    haptic_stream_init(&st, true, 0x80u);
    memset(pcm, 0, 4800 * sizeof(int16_t));
    fill_sine(pcm + 240, 1286, 56.0, 12590.0 / 32767.0, 0);
    haptic_stream_push_pcm(&st, pcm, 4800, TEST_THRESH);
    n = take_all(out, 64);
    assert(n >= 4 && n <= 6);
    uint32_t swipe_str = 0;
    uint8_t swipe_gain = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (out[i].strength > swipe_str) swipe_str = out[i].strength;
        if (out[i].gain > swipe_gain) swipe_gain = out[i].gain;
        assert(out[i].gain >= 0x04u && out[i].gain <= 0x80u);
    }
    assert(swipe_str >= 3900u && swipe_str <= 4500u);
    assert(haptic_stream_tap_waveform(swipe_str, true, 4) == 3u);
    assert(swipe_gain >= 0x0eu && swipe_gain <= 0x13u);

    /* Real iOS 26 heavy long press: 161 Hz, peak 24355 -> strength ~23452 -> wav 1, strong gain */
    haptic_stream_init(&st, true, 0x80u);
    memset(pcm, 0, 4800 * sizeof(int16_t));
    fill_sine(pcm + 240, 900, 161.0, 24355.0 / 32767.0, 0);
    haptic_stream_push_pcm(&st, pcm, 4800, TEST_THRESH);
    n = take_all(out, 64);
    assert(n >= 2 && n <= 4);
    uint32_t press_str = 0;
    uint8_t press_gain = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (out[i].strength > press_str) press_str = out[i].strength;
        if (out[i].gain > press_gain) press_gain = out[i].gain;
    }
    assert(press_str >= 22500u && press_str <= 24355u);
    assert(haptic_stream_tap_waveform(press_str, true, 4) == 1u);
    assert(press_gain >= 0x58u && press_gain <= 0x62u);

    /* Ratio must separate soft swipe from heavy long press by >4x (old driver slammed both to 0x80!) */
    assert((uint32_t)swipe_gain * 4u < (uint32_t)press_gain);
    printf("  s2j swipe(56Hz,12590)->str=%u gain=0x%02x wav=%u | longpress(161Hz,24355)->str=%u gain=0x%02x wav=%u\n",
           swipe_str, swipe_gain, haptic_stream_tap_waveform(swipe_str, true, 4),
           press_str, press_gain, haptic_stream_tap_waveform(press_str, true, 4));
}

static void test_bounds_and_spike_guard(void) {
    struct haptic_period_item out[64];

    /* Above f0 (220 Hz, peak 10000): strength must NOT exceed peak 10000 */
    haptic_stream_init(&st, true, 0x80u);
    memset(pcm, 0, 4800 * sizeof(int16_t));
    fill_sine(pcm + 240, 600, 220.0, 10000.0 / 32767.0, 0);
    haptic_stream_push_pcm(&st, pcm, 4800, TEST_THRESH);
    uint32_t n = take_all(out, 64);
    assert(n >= 2);
    for (uint32_t i = 0; i < n; i++) {
        assert(out[i].strength <= 10000u && out[i].strength >= 9500u);
        assert(haptic_stream_tap_waveform(out[i].strength, true, 4) == 2u);
    }

    /* Sudden jump from silence to 4000 must stay <= 4000 (not read as full scale) */
    haptic_stream_init(&st, true, 0x80u);
    memset(pcm, 0, 2400 * sizeof(int16_t));
    for (uint32_t i = 100; i < 400; i++) pcm[i] = 4000;
    haptic_stream_push_pcm(&st, pcm, 2400, TEST_THRESH);
    n = take_all(out, 64);
    assert(n >= 1);
    for (uint32_t i = 0; i < n; i++) {
        assert(out[i].strength <= 4000u);
    }

    /* CoreHaptics Light / Medium / Strong monotonic ordering & waveform tiering */
    const double amps[3] = { 2596.0 / 32767.0, 6391.0 / 32767.0, 12417.0 / 32767.0 };
    const double hzs[3]  = { 200.0, 226.0, 193.0 };
    uint8_t gains[3] = { 0, 0, 0 };
    unsigned wavs[3] = { 0, 0, 0 };
    for (int k = 0; k < 3; k++) {
        haptic_stream_init(&st, true, 0x80u);
        memset(pcm, 0, 4800 * sizeof(int16_t));
        fill_sine(pcm + 240, 400, hzs[k], amps[k], 0);
        haptic_stream_push_pcm(&st, pcm, 4800, TEST_THRESH);
        n = take_all(out, 64);
        assert(n >= 1);
        gains[k] = out[0].gain;
        wavs[k] = haptic_stream_tap_waveform(out[0].strength, true, 4);
    }
    assert(gains[0] < gains[1] && gains[1] < gains[2] && gains[2] <= 0x80u);
    assert(wavs[0] == 3u && wavs[1] == 2u && wavs[2] == 2u);
    printf("  CoreHaptics L/M/S gains=0x%02x/0x%02x/0x%02x wavs=%u/%u/%u\n",
           gains[0], gains[1], gains[2], wavs[0], wavs[1], wavs[2]);
}

static void test_low_freq_and_charger_curve(void) {
    struct haptic_period_item out[HAPTIC_STREAM_RING];

    /* 44 Hz continuous: previous-period step carry prevents >16% dips across zero-crossing gaps */
    haptic_stream_init(&st, true, 0x80u);
    fill_sine(pcm, 48000 / 4, 44.0, 0.5, 0);
    haptic_stream_push_pcm(&st, pcm, 48000 / 4, TEST_THRESH);
    uint32_t n = take_all(out, HAPTIC_STREAM_RING);
    assert(n >= 38 && n <= 43);
    /* After period 6, drive_us is clamped at drive_max_us (8971 us) and off_res == 1 */
    assert(out[0].off_res == 0 && out[5].off_res == 0);
    for (uint32_t i = HAPTIC_STREAM_TRANSIENT; i < n; i++) {
        assert(out[i].off_res == 1 && out[i].drive_us == st.drive_max_us);
        assert(out[i].strength >= 5500u && out[i].strength <= 7200u);
        assert(out[i].gain >= 0x08u && out[i].gain <= 0x80u);
    }

    /* Upstream charger curve: 129 Hz, 400 ms envelope ramp (0 -> 1.0 -> 0) * 0.7 */
    static const double at[] = { 0, 0.025, 0.05, 0.075, 0.125, 0.25, 0.3, 0.35, 0.375, 0.4 };
    static const double lv[] = { 0, 0.316228, 0.774597, 1, 1, 0.707107, 0.632456, 0.5, 0.316228, 0 };
    haptic_stream_init(&st, true, 0x80u);
    memset(pcm, 0, sizeof(pcm));
    for (uint32_t i = 0; i < 48000 * 4 / 10; i++) {
        double t = (double)i / 48000.0, k = 0.0;
        for (int j = 0; j < 9; j++) {
            if (t <= at[j + 1]) {
                k = lv[j] + (lv[j + 1] - lv[j]) * (t - at[j]) / (at[j + 1] - at[j]);
                break;
            }
        }
        pcm[240 + i] = (int16_t)lrint(0.7 * k * 32767.0 * sin(2.0 * M_PI * 129.0 * (double)i / 48000.0));
    }
    haptic_stream_push_pcm(&st, pcm, 240 + 48000 * 4 / 10 + 2000, TEST_THRESH);
    n = take_all(out, HAPTIC_STREAM_RING);
    assert(n >= 63 && n <= 68 && !st.burst);
    uint8_t top_g = 0;
    uint32_t off_cnt = 0;
    for (uint32_t i = HAPTIC_STREAM_TRANSIENT; i < n; i++) {
        assert(out[i].off_res == 1);
        uint32_t hz = 1000000u / out[i].drive_us;
        assert(hz >= 127u && hz <= 132u);
        if (out[i].gain > top_g) top_g = out[i].gain;
        off_cnt++;
    }
    assert(top_g >= 0x54u && top_g <= 0x60u && off_cnt >= 55u);
    printf("  charger curve (129Hz): %u periods (%u off-res @ %uHz), top_gain=0x%02x\n",
           n, off_cnt, 1000000u / out[n - 1].drive_us, top_g);
}

static void test_chunks_overflow_end_pretend(void) {
    struct haptic_period_item whole[HAPTIC_STREAM_RING], pieces[HAPTIC_STREAM_RING];
    uint32_t total = 48000 / 5;

    fill_sine(pcm, total, 150.0, 0.6, 0);
    haptic_stream_init(&st, true, 0x80u);
    haptic_stream_push_pcm(&st, pcm, total, TEST_THRESH);
    uint32_t a = take_all(whole, HAPTIC_STREAM_RING);

    haptic_stream_init(&st, true, 0x80u);
    for (uint32_t done = 0; done < total; done += 7) {
        uint32_t n = total - done < 7 ? total - done : 7;
        haptic_stream_push_pcm(&st, pcm + done, n, TEST_THRESH);
    }
    uint32_t b = take_all(pieces, HAPTIC_STREAM_RING);
    assert(a == b && a >= 32 && a <= 35);
    assert(memcmp(whole, pieces, a * sizeof(whole[0])) == 0);

    /* Overflow + flush */
    haptic_stream_init(&st, true, 0x80u);
    fill_sine(pcm, 48000 * 2, 167.2, 0.4, 0);
    haptic_stream_push_pcm(&st, pcm, 48000 * 2, TEST_THRESH);
    assert(haptic_stream_queued(&st) == HAPTIC_STREAM_RING);
    assert(st.periods_dropped == st.periods_emitted - HAPTIC_STREAM_RING && st.periods_dropped > 50);
    haptic_stream_flush(&st);
    assert(haptic_stream_queued(&st) == 0 && !st.burst && st.last == 0);

    /* Writer stops mid-period: haptic_stream_end emits in-progress period */
    haptic_stream_init(&st, true, 0x80u);
    fill_sine(pcm, 48 * 3, 167.2, 0.7, 0);
    haptic_stream_push_pcm(&st, pcm, 48 * 3, TEST_THRESH);
    assert(st.burst && haptic_stream_queued(&st) == 0);
    haptic_stream_end(&st, TEST_THRESH);
    assert(!st.burst && take_all(whole, 16) == 1 && whole[0].gain >= 0x56u && whole[0].gain <= 0x5cu);

    /* RedMagic slider pretend tap + silence cancel */
    assert(haptic_stream_push_pretend(&st, 20000u, TEST_THRESH));
    assert(take_all(whole, 16) == 2 && whole[0].src == 'P' && whole[0].gain == 0x4eu);
    assert(!haptic_stream_push_pretend(&st, 0u, TEST_THRESH));
    assert(!st.burst && haptic_stream_queued(&st) == 0);
}

int main(void) {
    test_silence_and_noise_gate();
    test_s2j_dynamic_range();
    test_bounds_and_spike_guard();
    test_low_freq_and_charger_curve();
    test_chunks_overflow_end_pretend();
    puts("TEST_HAPTIC_T128_HOST_ALL_PASS");
    return 0;
}
"""


def main() -> int:
    assert INC.is_file(), f"missing {INC}"
    assert DRV.is_file(), f"missing {DRV}"
    drv = DRV.read_text(encoding="utf-8")
    assert '#include "redwood_haptic_stream.inc"' in drv
    assert "#define SILENT_BELOW            640" in drv
    assert "#define HAPTIC_MAX_MS           1000" in drv
    assert "assert_wait((event_t)&hstream, THREAD_INTERRUPTIBLE);" in drv
    assert "thread_wakeup((event_t)&hstream);" in drv
    assert "linear=1 last_str=%u" in drv
    assert "if (gain > top) {" in drv
    cc = os.environ.get("HOST_CC", "/usr/bin/clang")
    with tempfile.TemporaryDirectory(prefix="t128_haptic_host_") as td:
        src = Path(td) / "test_haptic_t128.c"
        exe = Path(td) / "test_haptic_t128"
        src.write_text(HARNESS, encoding="utf-8")
        cmd = [
            cc, "-std=gnu11", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
            "-fno-omit-frame-pointer", "-Wall", "-Wextra", "-Werror",
            "-I", str(INC.parent), str(src), "-lm", "-o", str(exe),
        ]
        print("$", " ".join(cmd), flush=True)
        subprocess.run(cmd, check=True)
        subprocess.run([str(exe)], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
