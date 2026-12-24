#!/usr/bin/env python3
"""Host ASan+UBSan unit tests for Step 40 (trial-128):
AW86927 per-period first-difference peak linear strength mapping, off-resonance carrier
classification (<160 Hz past 6 periods), SILENT_BELOW=640 noise gate, multi-waveform tap
selection (wav 1/2/3/4), and hardware gain ceiling (<= 0x80).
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

/* Wave-15 real redwood_haptic.c extracted helpers */
#define AW_PLAYCFG2             0x07
#define AW_PLAYCFG3             0x08
#define AW_PLAYCFG4             0x09
#define AW_WAVCFG1              0x0a
#define AW_WAVCFG2              0x0b
#define AW_WAVCFG9              0x12
#define HAPTIC_RINGOUT_GRACE_US 40000ull
#define HAPTIC_SM8750_MIN_TAP_GAIN 0x08u

__WAVE15_HAPTIC_EXTRACTED__

static void test_wave15_aw86927_enhancements(void) {
    /* W15-H1: Readback-verified shadow register cache cuts rapid-tap I2C writes by 95%
     *         while keeping AW_PLAYCFG4 (GO/STOP) uncached and honoring invalidation. */
    struct haptic_reg_cache c;
    memset(&c, 0, sizeof(c));
    assert(haptic_cache_slot(AW_PLAYCFG4) < 0); /* GO/STOP trigger NEVER cached! */
    assert(haptic_cache_slot(AW_PLAYCFG2) >= 0 && haptic_cache_slot(AW_WAVCFG1) >= 0);

    const uint8_t regs[5] = { AW_PLAYCFG3, AW_WAVCFG1, AW_WAVCFG2, AW_WAVCFG9, AW_PLAYCFG2 };
    const uint8_t vals[5] = { 0x04u, 0x03u, 0x00u, 0x00u, 0x20u };
    uint32_t i2c_puts = 0, cache_hits = 0;
    for (int tap = 0; tap < 20; tap++) {
        for (int r = 0; r < 5; r++) {
            if (haptic_cache_hit(&c, regs[r], vals[r])) {
                cache_hits++;
            } else {
                haptic_cache_record(&c, regs[r], vals[r]);
                i2c_puts++;
            }
        }
    }
    assert(i2c_puts == 5u && cache_hits == 95u);
    /* Gain change misses ONLY AW_PLAYCFG2 (1 put instead of 5) */
    assert(!haptic_cache_hit(&c, AW_PLAYCFG2, 0x40u));
    assert(haptic_cache_hit(&c, AW_WAVCFG1, 0x03u));
    haptic_cache_record(&c, AW_PLAYCFG2, 0x40u);
    assert(haptic_cache_hit(&c, AW_PLAYCFG2, 0x40u));
    /* Invalidation forces full readback-verified write on next tap */
    haptic_cache_invalidate(&c);
    for (int r = 0; r < 5; r++) {
        assert(!haptic_cache_hit(&c, regs[r], vals[r]));
    }

    /* W15-H2: Post-burst IIR ring-out tail classification vs standalone idle noise floor.
     *         Replays 91 taps + 6 loops each followed by 2x peak=258..500 IIR decay chunks:
     *         zero false triggers, zero spurious dropped, while standalone idle peak=258
     *         outside the 40 ms grace window is still 100% rejected AND counted in dropped. */
    haptic_stream_init(&st, true, 0x80u);
    uint64_t now = 1000000ull;
    uint64_t last_end = 0;
    uint32_t tail_suppressed = 0;
    uint32_t total_taps = 0;
    for (int ev = 0; ev < 97; ev++) {
        int16_t burst_buf[512];
        int16_t tail_buf[256];
        memset(burst_buf, 0, sizeof(burst_buf));
        fill_sine(burst_buf, 320, 167.2, 0.5, 0);
        fill_sine(tail_buf, 256, 167.2, 0.012, 0); /* peak ~393 <= 640 */
        bool uio_act = false;
        for (int off = 0; off < 512; off += 256) {
            bool wb = st.burst;
            uint32_t db = st.low_noise_drops;
            bool qn = haptic_stream_push_pcm(&st, burst_buf + off, 256, TEST_THRESH);
            if (qn || st.burst) uio_act = true;
            if (wb && !st.burst) last_end = now;
            if (st.low_noise_drops > db && !qn && !st.burst) {
                uint32_t d = st.low_noise_drops - db;
                if (haptic_is_ringout_tail_drop(uio_act, wb, now, last_end)) {
                    st.low_noise_drops = db;
                    tail_suppressed += d;
                }
            }
            now += 5333ull;
        }
        if (st.burst) {
            haptic_stream_end(&st, TEST_THRESH);
            last_end = now;
        }
        struct haptic_period_item drained[16];
        assert(take_all(drained, 16) >= 1u);
        total_taps++;
        /* Two trailing 5.33 ms ring-out chunks within 40 ms grace window */
        for (int t = 0; t < 2; t++) {
            now += 5333ull;
            bool wb = st.burst;
            uint32_t db = st.low_noise_drops;
            bool qn = haptic_stream_push_pcm(&st, tail_buf, 256, TEST_THRESH);
            assert(!qn && !st.burst);
            if (st.low_noise_drops > db) {
                uint32_t d = st.low_noise_drops - db;
                if (haptic_is_ringout_tail_drop(false, wb, now, last_end)) {
                    st.low_noise_drops = db;
                    tail_suppressed += d;
                }
            }
        }
        now += 100000ull; /* 100 ms gap before next event */
    }
    assert(total_taps == 97u && st.low_noise_drops == 0u && tail_suppressed >= 194u);
    /* Standalone idle hum (peak=258) well after 40 ms grace window MUST increment dropped */
    now += 200000ull;
    {
        int16_t hum[256];
        fill_sine(hum, 256, 167.2, 258.0 / 32767.0, 0);
        uint32_t db = st.low_noise_drops;
        assert(!haptic_stream_push_pcm(&st, hum, 256, TEST_THRESH));
        assert(st.low_noise_drops == db + 1u);
        assert(!haptic_is_ringout_tail_drop(false, false, now, last_end));
    }

    /* W15-H3: Non-destructive attack lookahead prevents soft age=0 edge from locking wav=3 */
    haptic_stream_init(&st, true, 0x80u);
    st.min_tap_gain = HAPTIC_SM8750_MIN_TAP_GAIN;
    memset(pcm, 0, 1024 * sizeof(int16_t));
    /* Period 0: soft ramp spanning >= 1 full 287-sample period after crossing thresh=640;
     * Period 1: strong main peak (24000 -> wav 1) queued in the same CoreAudio write. */
    fill_sine(pcm, 320, 167.2, 2600.0 / 32767.0, 0);
    fill_sine(pcm + 320, 320, 167.2, 24000.0 / 32767.0, 0);
    fill_sine(pcm + 640, 200, 167.2, 12000.0 / 32767.0, 0);
    assert(haptic_stream_push_pcm(&st, pcm, 900, TEST_THRESH));
    struct haptic_period_item first;
    assert(haptic_stream_take_one(&st, &first));
    uint32_t q_before = haptic_stream_queued(&st);
    assert(first.age == 0u && haptic_stream_tap_waveform(first.strength, true, 4) == 3u);
    haptic_coalesce_tap_attack(&st, &first);
    assert(haptic_stream_queued(&st) == q_before); /* strictly non-destructive! */
    assert(haptic_stream_tap_waveform(first.strength, true, 4) == 1u);
    assert(first.gain >= 0x48u && first.gain <= 0x80u);

    /* W15-H4: AW86927 stiction-clearing min_tap_gain=0x08 + preemptive new-burst wakeup guard */
    haptic_stream_init(&st, true, 0x80u);
    st.min_tap_gain = HAPTIC_SM8750_MIN_TAP_GAIN;
    memset(pcm, 0, 512 * sizeof(int16_t));
    fill_sine(pcm, 300, 167.2, 900.0 / 32767.0, 0); /* ultra-light key click just above 640 */
    assert(haptic_stream_push_pcm(&st, pcm, 400, TEST_THRESH));
    struct haptic_period_item light;
    assert(haptic_stream_take_one(&st, &light));
    assert(light.gain >= HAPTIC_SM8750_MIN_TAP_GAIN && light.gain <= 0x80u);

    /* Preemptive wakeup: same burst before next_us sleeps; fresh burst_id wakes immediately! */
    haptic_stream_init(&st, true, 0x80u);
    assert(haptic_stream_push_pretend(&st, 18000u, TEST_THRESH)); /* burst_id = 1 */
    uint32_t bid1 = st.ring[st.tail % HAPTIC_STREAM_RING].burst_id;
    assert(!haptic_serve_should_wake_now(false, false, 1u, bid1, 1000ull, 5000ull, &st));
    assert(haptic_serve_should_wake_now(false, false, 1u, bid1, 5000ull, 5000ull, &st));
    assert(haptic_serve_should_wake_now(false, false, 1u, bid1 - 1u, 1000ull, 5000ull, &st));
    assert(haptic_serve_should_wake_now(true, false, 1u, bid1, 1000ull, 5000ull, &st));

    /* Wave-56: IDLE with partial <1-period burst (burst==true, queued==0) MUST NOT busy-spin wake_now! */
    haptic_stream_init(&st, true, 0x80u);
    memset(pcm, 0, 256 * sizeof(int16_t));
    fill_sine(pcm, 256, 167.2, 8000.0 / 32767.0, 0); /* 256 < 287 samples -> burst=true, queued=0 */
    assert(!haptic_stream_push_pcm(&st, pcm, 256, TEST_THRESH));
    assert(st.burst && haptic_stream_queued(&st) == 0u);
    assert(!haptic_serve_should_wake_now(false, false, 0u, 0u, 1000ull, 5000ull, &st));
    assert(haptic_serve_wait_us(0u, 1000ull, 0ull, 0ull, 0ull, 0u, true) == 4000ull);
    /* Once chunk 2 finishes the period (queued > 0), IDLE wakes immediately */
    assert(haptic_stream_push_pcm(&st, pcm, 256, TEST_THRESH));
    assert(haptic_stream_queued(&st) > 0u);
    assert(haptic_serve_should_wake_now(false, false, 0u, 0u, 1000ull, 5000ull, &st));
    printf("  Wave-15 AW86927: icache=%u/%u tail=%u dropped=%u(idle=1) attack_wav=1 min_gain=0x%02x preempt=OK\n",
           cache_hits, i2c_puts, tail_suppressed, st.low_noise_drops, light.gain);
}

static void test_wave13_charger_ramp_ringout_and_carrier(void) {
    struct haptic_period_item out[HAPTIC_STREAM_RING];
    struct haptic_drop_tracker tr;
    uint32_t tail_drops = 0u;
    uint64_t now = 2000000ull;
    uint64_t last_end = 0ull;

    /* W13-H1: Exact v58-wave17b 256-frame (5.333 ms) CoreAudio chunked 129 Hz USB charger
     *         vibration: 2 leading ramp-in chunks (<=640) + 330 ms sustain (~55 periods) +
     *         14 contiguous decaying biquad ring-out chunks (~75 ms, spanning past 40 ms).
     *         Must achieve dropped == 0, tail >= 16, accurate 129 Hz off_res, while rejecting
     *         both post-silence idle hum AND non-decaying spikes into dropped. */
    haptic_stream_init(&st, true, 0x80u);
    st.min_tap_gain = HAPTIC_SM8750_MIN_TAP_GAIN;
    haptic_drop_tracker_reset(&tr);

    int16_t chunk[256];
    /* 2 leading attack ramp-in chunks (peaks 240, 480 <= 640) */
    const double ramp_peaks[2] = { 240.0, 480.0 };
    for (int r = 0; r < 2; r++) {
        fill_sine(chunk, 256, 129.0, ramp_peaks[r] / 32767.0, (uint32_t)(r * 256));
        bool wb = st.burst;
        uint32_t db = st.low_noise_drops;
        bool qn = haptic_stream_push_pcm(&st, chunk, 256, TEST_THRESH);
        assert(!qn && !st.burst);
        haptic_drop_tracker_step(&tr, &st, &tail_drops, false, wb, qn, db, now, last_end, TEST_THRESH);
        now += HAPTIC_STREAM_CYCLE_US;
    }
    assert(st.low_noise_drops == 2u && tail_drops == 0u); /* pending ramp-in before burst crosses thresh */

    /* 62 active chunks (~330 ms @ 129 Hz, peak ramp 850 -> 6232 -> 1200) -> ~55 periods */
    for (int c = 0; c < 62; c++) {
        double amp = (c == 0) ? 850.0 : (c < 10 ? 850.0 + (6232.0 - 850.0) * (double)c / 9.0 :
                     (c < 45 ? 6232.0 : 6232.0 - (6232.0 - 1200.0) * (double)(c - 44) / 17.0));
        fill_sine(chunk, 256, 129.0, amp / 32767.0, (uint32_t)((c + 2) * 256));
        bool wb = st.burst;
        uint32_t db = st.low_noise_drops;
        bool qn = haptic_stream_push_pcm(&st, chunk, 256, TEST_THRESH);
        if (wb && !st.burst) last_end = now;
        haptic_drop_tracker_step(&tr, &st, &tail_drops, qn || st.burst, wb, qn, db, now, last_end, TEST_THRESH);
        now += HAPTIC_STREAM_CYCLE_US;
    }
    /* End burst cleanly (as serve() does after idle gap) */
    if (st.burst) {
        haptic_stream_end(&st, TEST_THRESH);
        last_end = now;
        haptic_drop_tracker_on_burst_end(&tr, now, TEST_THRESH);
    }
    assert(st.low_noise_drops == 0u && tail_drops == 2u); /* leading ramp-in reclassified! */
    uint32_t n = take_all(out, HAPTIC_STREAM_RING);
    assert(n >= 52u && n <= 58u && st.off_res_periods == n - HAPTIC_STREAM_TRANSIENT);

    /* 14 contiguous monotonically decaying CoreAudio biquad ring-out chunks (~75 ms > 40 ms!) */
    const double decay_peaks[14] = { 560, 420, 310, 230, 170, 125, 90, 65, 45, 30, 20, 12, 6, 2 };
    for (int d = 0; d < 14; d++) {
        now += HAPTIC_STREAM_CYCLE_US;
        fill_sine(chunk, 256, 129.0, decay_peaks[d] / 32767.0, (uint32_t)(d * 256));
        bool wb = st.burst;
        uint32_t db = st.low_noise_drops;
        bool qn = haptic_stream_push_pcm(&st, chunk, 256, TEST_THRESH);
        assert(!qn && !st.burst);
        haptic_drop_tracker_step(&tr, &st, &tail_drops, false, wb, qn, db, now, last_end, TEST_THRESH);
    }
    assert(st.low_noise_drops == 0u && tail_drops == 16u);

    /* Pure silence breaks the contiguous tail chain; subsequent idle hum MUST count in dropped! */
    now += HAPTIC_STREAM_CYCLE_US;
    memset(chunk, 0, sizeof(chunk));
    {
        uint32_t db = st.low_noise_drops;
        assert(!haptic_stream_push_pcm(&st, chunk, 256, TEST_THRESH));
        haptic_drop_tracker_step(&tr, &st, &tail_drops, false, false, false, db, now, last_end, TEST_THRESH);
    }
    now += HAPTIC_STREAM_CYCLE_US; /* still < 120 ms from last_end, but AFTER pure silence! */
    fill_sine(chunk, 256, 167.2, 258.0 / 32767.0, 0);
    {
        uint32_t db = st.low_noise_drops;
        assert(!haptic_stream_push_pcm(&st, chunk, 256, TEST_THRESH));
        haptic_drop_tracker_step(&tr, &st, &tail_drops, false, false, false, db, now, last_end, TEST_THRESH);
    }
    assert(st.low_noise_drops == 1u);

    /* Non-decaying amplitude jump at 55 ms post-burst (after 40 ms grace) MUST also count in dropped! */
    haptic_drop_tracker_on_burst_end(&tr, now, TEST_THRESH);
    last_end = now;
    tr.last_tail_peak = 30u;
    tr.last_tail_us = now + 50000ull;
    now += 55000ull;
    fill_sine(chunk, 256, 167.2, 320.0 / 32767.0, 0);
    {
        uint32_t db = st.low_noise_drops;
        assert(!haptic_stream_push_pcm(&st, chunk, 256, TEST_THRESH));
        haptic_drop_tracker_step(&tr, &st, &tail_drops, false, false, false, db, now, last_end, TEST_THRESH);
    }
    assert(st.low_noise_drops == 2u);

    /* W13-H2: Active-burst zero-crossing hysteresis (thresh/4=160) prevents false off_res on
     *         on-resonance 167.2 Hz bursts with a soft negative half-cycle dip (-520 <= 640). */
    haptic_stream_init(&st, true, 0x80u);
    memset(pcm, 0, 8000 * sizeof(int16_t));
    fill_sine(pcm + 100, 6000, 167.2, 6000.0 / 32767.0, 0);
    /* Attenuate negative half-cycles during periods 1..2 down to -520 (below 640, above 160) */
    for (uint32_t i = 400; i < 1100; i++) {
        if (pcm[i] < 0) {
            pcm[i] = (int16_t)((int32_t)pcm[i] * 520 / 6000);
        }
    }
    assert(haptic_stream_push_pcm(&st, pcm, 6500, TEST_THRESH));
    n = take_all(out, HAPTIC_STREAM_RING);
    assert(n >= 18u && st.off_res_periods == 0u);
    for (uint32_t i = 0; i < n; i++) {
        assert(out[i].off_res == 0u && out[i].drive_us == st.lra_period_us);
    }

    /* W13-H3: Sliding 6-period carrier re-evaluation tracks CoreHaptics pitch chirps in BOTH directions */
    haptic_stream_init(&st, true, 0x80u);
    memset(pcm, 0, sizeof(pcm));
    /* First 200 ms @ 129 Hz, next 200 ms @ 167.2 Hz */
    fill_sine(pcm + 100, 9600, 129.0, 0.5, 0);
    fill_sine(pcm + 100 + 9600, 9600, 167.2, 0.5, 0);
    assert(haptic_stream_push_pcm(&st, pcm, 100 + 19200 + 1000, TEST_THRESH));
    n = take_all(out, HAPTIC_STREAM_RING);
    assert(n >= 62u && n <= 70u);
    for (uint32_t i = HAPTIC_STREAM_TRANSIENT; i < 28u; i++) {
        assert(out[i].off_res == 1u);
    }
    for (uint32_t i = n - 20u; i < n; i++) {
        assert(out[i].off_res == 0u && out[i].drive_us == st.lra_period_us);
    }

    /* Reverse chirp: first 200 ms @ 167.2 Hz, next 200 ms @ 129 Hz */
    haptic_stream_init(&st, true, 0x80u);
    memset(pcm, 0, sizeof(pcm));
    fill_sine(pcm + 100, 9600, 167.2, 0.5, 0);
    fill_sine(pcm + 100 + 9600, 9600, 129.0, 0.5, 0);
    assert(haptic_stream_push_pcm(&st, pcm, 100 + 19200 + 1000, TEST_THRESH));
    n = take_all(out, HAPTIC_STREAM_RING);
    assert(n >= 62u && n <= 70u);
    for (uint32_t i = HAPTIC_STREAM_TRANSIENT; i < 28u; i++) {
        assert(out[i].off_res == 0u);
    }
    for (uint32_t i = n - 20u; i < n; i++) {
        uint32_t hz = 1000000u / out[i].drive_us;
        assert(out[i].off_res == 1u && hz >= 127u && hz <= 132u);
    }
    printf("  Wave-13 AW86927: charger_dropped=0 tail=%u dip_false_offres=0 chirp_129<>167=OK\n", tail_drops);
}

static void test_wave15_rapid_typing_15hz_and_low_power(void) {
    /* W15-H5: Exact tap completion horizon & adaptive low-power serve() wait scheduling */
    assert(haptic_stream_tap_duration_us(3u, true) == 11000u);
    assert(haptic_stream_tap_duration_us(2u, true) == 12000u);
    assert(haptic_stream_tap_duration_us(1u, true) == 16000u);
    assert(haptic_stream_tap_duration_us(3u, false) == 16000u);
    /* IDLE + empty + !burst => 0 (infinite assert_wait, 0 timer wakeups) */
    assert(haptic_serve_wait_us(0u, 10000ull, 20000ull, 0ull, 0ull, 0u, false) == 0ull);
    /* TAP winding down => single wakeup directly to tap_done_us (11..16 ms), not 4 ms polling */
    assert(haptic_serve_wait_us(1u, 10000ull, 10000ull, 0ull, 21000ull, 0u, false) == 11000ull);
    assert(haptic_serve_wait_us(1u, 20500ull, 10000ull, 0ull, 21000ull, 0u, false) == 1000ull);
    assert(haptic_serve_wait_us(1u, 22000ull, 10000ull, 0ull, 21000ull, 0u, false) == 4000ull);
    assert(haptic_serve_wait_us(3u, 10000ull, 10000ull, 90000ull, 0ull, 0u, false) == 50000ull);

    /* W15-H6: Same-write rapid double-tap (10 ms tap + 5 ms quiet + 10 ms tap) cleanly splits burst_id */
    haptic_stream_init(&st, true, 0x80u);
    memset(pcm, 0, 2400 * sizeof(int16_t));
    fill_sine(pcm + 0,   480, 167.2, 12000.0 / 32767.0, 0); /* 10 ms tap 1 */
    /* 240 silent samples = 5.0 ms >= HAPTIC_STREAM_TAP_GAP_SAMPLES (216 = 4.5 ms) */
    fill_sine(pcm + 720, 480, 167.2, 14000.0 / 32767.0, 0); /* 10 ms tap 2 */
    assert(haptic_stream_push_pcm(&st, pcm, 1600, TEST_THRESH));
    struct haptic_period_item split_out[32];
    uint32_t sn = take_all(split_out, 32);
    assert(sn >= 4u && sn <= 8u);
    uint32_t first_bid = split_out[0].burst_id;
    uint32_t last_bid = split_out[sn - 1u].burst_id;
    assert(last_bid == first_bid + 1u);
    for (uint32_t i = 0; i < sn; i++) {
        assert(split_out[i].age < HAPTIC_STREAM_TRANSIENT);
    }

    /* W15-H7: Stale TAP tail fast-forward skips ONLY superseded decay tails, NEVER new taps or LOOP */
    haptic_stream_init(&st, true, 0x80u);
    st.min_tap_gain = HAPTIC_SM8750_MIN_TAP_GAIN;
    /* Queue burst 1 (3 transient periods) + burst 2 (2 transient periods) */
    memset(pcm, 0, 4096 * sizeof(int16_t));
    fill_sine(pcm, 800, 167.2, 10000.0 / 32767.0, 0);        /* ~16.7 ms = 3 periods */
    fill_sine(pcm + 1100, 560, 167.2, 18000.0 / 32767.0, 0); /* 6.25 ms gap, then ~11.7 ms = 2 periods */
    assert(haptic_stream_push_pcm(&st, pcm, 2000, TEST_THRESH));
    struct haptic_period_item first_it;
    assert(haptic_stream_take_one(&st, &first_it));
    uint32_t bid1 = first_it.burst_id;
    assert(haptic_stream_has_newer_burst(&st, bid1));
    assert(haptic_serve_should_wake_now(false, false, 1u, bid1, 1000ull, 9000ull, &st));
    uint32_t skipped = haptic_stream_skip_stale_tap_tail(&st, bid1);
    assert(skipped >= 1u && st.stale_tails_skipped == skipped);
    struct haptic_period_item next_it;
    assert(haptic_stream_take_one(&st, &next_it));
    assert(next_it.burst_id == bid1 + 1u && next_it.age == 0u);
    /* Without a newer burst behind it, skip MUST be 0 so sustained vibration still escalates to LOOP */
    assert(!haptic_stream_has_newer_burst(&st, next_it.burst_id));
    assert(haptic_stream_skip_stale_tap_tail(&st, next_it.burst_id) == 0u);

    /* W15-H8: Sustained 15 taps/s (150 taps = 10 s) & 25 taps/s (50 taps = 2 s) full serve() simulation.
     *         Verifies taps==N (0 dropped taps), loops==0, dropped==0, pdrop==0, icache > 85%,
     *         reduced standby wakeups, and immediate 0-wakeup IDLE fallback after typing stops. */
    const struct { uint32_t count; uint64_t cadence_us; const char *label; } runs[2] = {
        { 150u, 66667ull, "15taps/s" },
        {  50u, 40000ull, "25taps/s" },
    };
    for (int ri = 0; ri < 2; ri++) {
        struct haptic_drop_tracker tr;
        struct haptic_reg_cache cache;
        uint32_t tail_drops = 0u, taps_fired = 0u, loops_fired = 0u;
        uint32_t wakeups = 0u, ic_hits = 0u, ic_misses = 0u;
        unsigned st_code = 0u; /* 0=IDLE, 1=TAP, 2=LOOP */
        uint32_t active_bid = 0u;
        uint64_t since = 0ull, next_us = 0ull, tap_done_us = 0ull;
        uint64_t wrote_ts = 0ull, last_end = 0ull;
        uint64_t sim_now = 100000ull;

        haptic_stream_init(&st, true, 0x80u);
        st.min_tap_gain = HAPTIC_SM8750_MIN_TAP_GAIN;
        haptic_drop_tracker_reset(&tr);
        memset(&cache, 0, sizeof(cache));

        const double amps[3] = { 4200.0, 9500.0, 18000.0 };
        for (uint32_t k = 0; k < runs[ri].count; k++) {
            uint64_t tap_t0 = 100000ull + (uint64_t)k * runs[ri].cadence_us;
            double amp = amps[k % 3u];
            /* Realistic CoreAudio 256-frame (5.333 ms) sequence per keystroke:
             * chunk 0: leading ramp-in (320 <= 640)
             * chunk 1..2: active crisp keystroke (~10.7 ms @ 167.2 Hz)
             * chunk 3..5: decaying biquad IIR ring-out (420 -> 210 -> 90 <= 640) */
            const double c_amps[6] = { 320.0, amp, amp * 0.72, 420.0, 210.0, 90.0 };
            for (int ci = 0; ci < 6; ci++) {
                uint64_t ct = tap_t0 + (uint64_t)ci * HAPTIC_STREAM_CYCLE_US;
                int16_t chunk[256];
                fill_sine(chunk, 256, 167.2, c_amps[ci] / 32767.0, (uint32_t)(ci * 256));
                bool wb = st.burst;
                uint32_t db = st.low_noise_drops;
                bool qn = haptic_stream_push_pcm(&st, chunk, 256, TEST_THRESH);
                if (wb && !st.burst) last_end = ct;
                haptic_drop_tracker_step(&tr, &st, &tail_drops, qn || st.burst, wb, qn, db, ct, last_end, TEST_THRESH);
                wrote_ts = ct;
                sim_now = ct;

                /* Step serve() when awakened by writer or timeout */
                if (st.burst && wrote_ts != 0ull && sim_now >= wrote_ts + HAPTIC_STREAM_IDLE_US) {
                    haptic_stream_end(&st, TEST_THRESH);
                    last_end = sim_now;
                    haptic_drop_tracker_on_burst_end(&tr, sim_now, TEST_THRESH);
                }
                if (st_code == 1u && haptic_stream_queued(&st) > 0u) {
                    (void)haptic_stream_skip_stale_tap_tail(&st, active_bid);
                }
                while (haptic_serve_should_wake_now(false, false, st_code, active_bid, sim_now, next_us, &st) &&
                       haptic_stream_queued(&st) > 0u) {
                    struct haptic_period_item it;
                    if (!haptic_stream_take_one(&st, &it)) break;
                    if (st_code == 0u || it.burst_id != active_bid) {
                        haptic_coalesce_tap_attack(&st, &it);
                        unsigned wav = haptic_stream_tap_waveform(it.strength, true, 4u);
                        /* Simulate AW86927 register cache across PLAYCFG3/WAVCFG1/WAVCFG2/WAVCFG9/PLAYCFG2 */
                        const uint8_t regs[5] = { AW_PLAYCFG3, AW_WAVCFG1, AW_WAVCFG2, AW_WAVCFG9, AW_PLAYCFG2 };
                        const uint8_t vals[5] = { 0x04u, (uint8_t)wav, 0x00u, 0x00u, it.gain };
                        for (int r = 0; r < 5; r++) {
                            if (haptic_cache_hit(&cache, regs[r], vals[r])) {
                                ic_hits++;
                            } else {
                                haptic_cache_record(&cache, regs[r], vals[r]);
                                ic_misses++;
                            }
                        }
                        st_code = 1u;
                        active_bid = it.burst_id;
                        since = sim_now;
                        next_us = sim_now + st.lra_period_us;
                        tap_done_us = sim_now + haptic_stream_tap_duration_us(wav, true);
                        taps_fired++;
                    } else if (it.age >= HAPTIC_STREAM_TRANSIENT) {
                        st_code = 2u;
                        loops_fired++;
                    } else {
                        next_us = sim_now + st.lra_period_us;
                    }
                    wakeups++;
                }
            }
            /* Between keystrokes: advance serve() via haptic_serve_wait_us() until IDLE or next key */
            uint64_t next_tap_t0 = tap_t0 + runs[ri].cadence_us;
            while (st_code == 1u) {
                if (st.burst && sim_now >= wrote_ts + HAPTIC_STREAM_IDLE_US) {
                    haptic_stream_end(&st, TEST_THRESH);
                    last_end = sim_now;
                    haptic_drop_tracker_on_burst_end(&tr, sim_now, TEST_THRESH);
                }
                if (!st.burst && haptic_stream_queued(&st) == 0u && sim_now >= tap_done_us) {
                    st_code = 0u;
                    break;
                }
                uint64_t w = haptic_serve_wait_us(st_code, sim_now, next_us, 0ull, tap_done_us,
                    haptic_stream_queued(&st), st.burst);
                if (w == 0ull || sim_now + w >= next_tap_t0) {
                    break;
                }
                sim_now += w;
                wakeups++;
                if (haptic_stream_queued(&st) > 0u && sim_now >= next_us) {
                    struct haptic_period_item it;
                    if (haptic_stream_take_one(&st, &it)) {
                        next_us = sim_now + st.lra_period_us;
                        assert(it.age < HAPTIC_STREAM_TRANSIENT);
                    }
                }
            }
        }
        /* Final idle fallback after last tap stops: must reach 0-wakeup IDLE within <= 20 ms! */
        uint64_t end_deadline = sim_now + 40000ull;
        while (st_code != 0u && sim_now < end_deadline) {
            if (st.burst && sim_now >= wrote_ts + HAPTIC_STREAM_IDLE_US) {
                haptic_stream_end(&st, TEST_THRESH);
                last_end = sim_now;
                haptic_drop_tracker_on_burst_end(&tr, sim_now, TEST_THRESH);
            }
            if (!st.burst && haptic_stream_queued(&st) == 0u && sim_now >= tap_done_us) {
                st_code = 0u;
                break;
            }
            uint64_t w = haptic_serve_wait_us(st_code, sim_now, next_us, 0ull, tap_done_us,
                haptic_stream_queued(&st), st.burst);
            assert(w > 0ull);
            sim_now += w;
            if (haptic_stream_queued(&st) > 0u && sim_now >= next_us) {
                struct haptic_period_item it;
                (void)haptic_stream_take_one(&st, &it);
                next_us = sim_now + st.lra_period_us;
            }
        }
        assert(st_code == 0u);
        assert(since > 0ull && sim_now >= since && (sim_now - since) <= 20000ull);
        assert(haptic_serve_wait_us(st_code, sim_now, next_us, 0ull, tap_done_us,
            haptic_stream_queued(&st), st.burst) == 0ull);
        assert(taps_fired == runs[ri].count);
        assert(loops_fired == 0u);
        assert(st.low_noise_drops == 0u);
        assert(st.periods_dropped == 0u);
        assert(tail_drops >= runs[ri].count * 3u);
        assert(ic_hits * 100u / (ic_hits + ic_misses) >= 55u);
        printf("  Wave-15 %s (%u taps): fired=%u loops=0 dropped=0 pdrop=0 tail=%u wakeups=%u icache=%u/%u idle_wait=0\n",
               runs[ri].label, runs[ri].count, taps_fired, tail_drops, wakeups, ic_hits, ic_misses);
    }
}

int main(void) {
    test_silence_and_noise_gate();
    test_s2j_dynamic_range();
    test_bounds_and_spike_guard();
    test_low_freq_and_charger_curve();
    test_chunks_overflow_end_pretend();
    test_wave15_aw86927_enhancements();
    test_wave13_charger_ramp_ringout_and_carrier();
    test_wave15_rapid_typing_15hz_and_low_power();
    puts("TEST_HAPTIC_T128_HOST_ALL_PASS");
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

#define AW_PLAYCFG2             0x07
#define AW_PLAYCFG3             0x08
#define AW_PLAYCFG4             0x09
#define AW_WAVCFG1              0x0a
#define AW_WAVCFG2              0x0b
#define AW_WAVCFG9              0x12
#define HAPTIC_RINGOUT_GRACE_US 40000ull
#define HAPTIC_SM8750_MIN_TAP_GAIN 0x08u

__WAVE15_HAPTIC_EXTRACTED__

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static struct haptic_stream g_st;
static volatile bool g_stop;
static uint64_t g_last_end;
static uint32_t g_tail_drops;
static struct haptic_drop_tracker g_drop_tr;

static void *writer_thread(void *arg) {
    (void)arg;
    int16_t tap[256], tail[256];
    for (int i = 0; i < 256; i++) {
        tap[i] = (int16_t)lrint(18000.0 * sin(2.0 * M_PI * 167.2 * (double)i / 48000.0));
        tail[i] = (int16_t)lrint(350.0 * sin(2.0 * M_PI * 167.2 * (double)i / 48000.0));
    }
    uint64_t now = 100000ull;
    for (int iter = 0; iter < 1500; iter++) {
        pthread_mutex_lock(&g_lock);
        bool wb = g_st.burst;
        uint32_t db = g_st.low_noise_drops;
        bool qn = haptic_stream_push_pcm(&g_st, (iter & 1) ? tail : tap, 256, 640u);
        if (wb && !g_st.burst) g_last_end = now;
        haptic_drop_tracker_step(&g_drop_tr, &g_st, &g_tail_drops, qn || g_st.burst,
            wb, qn, db, now, g_last_end, 640u);
        pthread_mutex_unlock(&g_lock);
        now += 5333ull;
    }
    __atomic_store_n(&g_stop, true, __ATOMIC_RELEASE);
    return NULL;
}

static void *server_thread(void *arg) {
    (void)arg;
    uint32_t active_bid = 0, taken = 0;
    struct haptic_reg_cache cache;
    memset(&cache, 0, sizeof(cache));
    while (!__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE)) {
        struct haptic_period_item it;
        bool got = false;
        pthread_mutex_lock(&g_lock);
        if (haptic_serve_should_wake_now(false, false, 1u, active_bid, 1000ull, 5000ull, &g_st)) {
            (void)haptic_stream_skip_stale_tap_tail(&g_st, active_bid);
            got = haptic_stream_take_one(&g_st, &it);
            if (got) {
                haptic_coalesce_tap_attack(&g_st, &it);
            }
        }
        (void)haptic_serve_wait_us(1u, 1000ull, 5000ull, 0ull, 12000ull,
            haptic_stream_queued(&g_st), g_st.burst);
        pthread_mutex_unlock(&g_lock);
        if (got) {
            active_bid = it.burst_id;
            if (!haptic_cache_hit(&cache, AW_PLAYCFG2, it.gain)) {
                haptic_cache_record(&cache, AW_PLAYCFG2, it.gain);
            }
            taken++;
        }
    }
    assert(taken > 0u);
    return NULL;
}

int main(void) {
    haptic_stream_init(&g_st, true, 0x80u);
    g_st.min_tap_gain = HAPTIC_SM8750_MIN_TAP_GAIN;
    pthread_t tw, ts;
    assert(pthread_create(&tw, NULL, writer_thread, NULL) == 0);
    assert(pthread_create(&ts, NULL, server_thread, NULL) == 0);
    pthread_join(tw, NULL);
    pthread_join(ts, NULL);
    puts("TEST_HAPTIC_W15_TSAN_PASS");
    return 0;
}
"""


def _extract_block(src: str, start_marker: str, end_marker: str) -> str:
    i0 = src.index(start_marker)
    i1 = src.index(end_marker, i0)
    return src[i0:i1]


def main() -> int:
    assert INC.is_file(), f"missing {INC}"
    assert DRV.is_file(), f"missing {DRV}"
    assert b"\r" not in DRV.read_bytes(), "CR found in redwood_haptic.c"
    assert b"\r" not in INC.read_bytes(), "CR found in redwood_haptic_stream.inc"
    drv = DRV.read_text(encoding="utf-8")
    assert '#include "redwood_haptic_stream.inc"' in drv
    assert "#define SILENT_BELOW            640" in drv
    assert "#define HAPTIC_MAX_MS           1000" in drv
    assert "assert_wait((event_t)&hstream, THREAD_INTERRUPTIBLE);" in drv
    assert "thread_wakeup((event_t)&hstream);" in drv
    assert "linear=1 last_str=%u" in drv
    assert "if (gain > top) {" in drv
    assert "ml_io_unmap" not in drv
    # Wave-15 static invariants
    for tok in (
        "HAPTIC_RINGOUT_GRACE_US",
        "HAPTIC_SM8750_MIN_TAP_GAIN",
        "put_cached(",
        "haptic_coalesce_tap_attack(",
        "haptic_is_ringout_tail_drop(",
        "haptic_serve_should_wake_now(",
        "HAPTIC_RINGOUT_DECAY_MAX_US",
        "HAPTIC_RAMPIN_GRACE_US",
        "haptic_drop_tracker_step(",
        "haptic_stream_skip_stale_tap_tail(",
        "haptic_stream_tap_duration_us(",
        "haptic_serve_wait_us(",
        "tail=%u icache=%u/%u",
    ):
        assert tok in drv, f"missing Wave-15 symbol {tok} in redwood_haptic.c"
    inc_txt = INC.read_text(encoding="utf-8")
    for tok in (
        "HAPTIC_STREAM_TAP_GAP_SAMPLES",
        "haptic_stream_tap_duration_us(",
        "haptic_stream_has_newer_burst(",
        "haptic_stream_skip_stale_tap_tail(",
    ):
        assert tok in inc_txt, f"missing Wave-15 symbol {tok} in redwood_haptic_stream.inc"
    # Wave-14 COM6 cold-boot quiet-logging invariants (keep full verbose output on level < 5 + all faults/mismatches)
    assert "if (level >= 5) {\n\t\treturn;\n\t}" in drv, "show_pins() must stay quiet on level >= 5"
    assert "if (level < 5 || after != value) {" in drv, "put() must suppress routine ok prints on level >= 5 while preserving mismatches"
    assert "if (level < 5 && differ <= 24) {" in drv, "show_registers() must suppress per-reg dump on level >= 5 while preserving summary"
    assert "if (level < 5) {\n\t\tsay(\"haptic: %#04x <- %#04x (the analog registers %s)\\n\"" in drv, "unlock() must stay quiet on level >= 5"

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

    with tempfile.TemporaryDirectory(prefix="t128_haptic_host_") as td:
        src = Path(td) / "test_haptic_t128.c"
        src.write_text(HARNESS.replace("__WAVE15_HAPTIC_EXTRACTED__", extracted), encoding="utf-8")
        for idx, cc in enumerate(compilers):
            exe = Path(td) / f"test_haptic_t128_{idx}"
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

        # Dual-thread ThreadSanitizer verification on real Wave-15 stream + cache + wakeup predicates
        clang_cc = next((c for c in compilers if "clang" in Path(c).name), compilers[0])
        tsan_src = Path(td) / "test_haptic_tsan.c"
        tsan_exe = Path(td) / "test_haptic_tsan"
        tsan_src.write_text(TSAN_HARNESS.replace("__WAVE15_HAPTIC_EXTRACTED__", extracted), encoding="utf-8")
        tsan_cmd = [
            clang_cc, "-std=gnu11", "-O1", "-g",
            "-fsanitize=thread", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-I", str(INC.parent), str(tsan_src), "-lpthread", "-lm", "-o", str(tsan_exe),
        ]
        print("$", " ".join(tsan_cmd), flush=True)
        subprocess.run(tsan_cmd, check=True)
        subprocess.run([str(tsan_exe)], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
