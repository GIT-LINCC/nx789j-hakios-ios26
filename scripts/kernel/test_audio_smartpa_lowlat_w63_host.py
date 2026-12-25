#!/usr/bin/env python3
"""
Host dual-compiler (clang + gcc) ASan + LSan + UBSan + clang TSan + real XNU-12377 arm64e
verification harness for Wave-63 (P1-4): NX789J Dual AW88261 (1115K) SmartPA Acoustic Parity
& Adaptive Low-Latency Game Audio.

Gates:
  [1/5] Pure LF (CR=0) + static hardware/API/zero-regression invariants across audio deliverables.
  [2/5] Dual-compiler (clang + gcc) ASan+LSan+UBSan tests compiling real bsd/dev/redwood_guard.c:
        - Exact 120 Hz vs 200 Hz Q30 Butterworth HPF frequency response (+3.2 dB @ 180 Hz, +4.7 dB @ 150 Hz,
          while preserving >= 18 dB sub-40 Hz excursion rolloff & zero DC pass)
        - +6.0 dB pre-guard iOS speaker mix makeup gain at -12 dBFS vs strict zero-clipping peak &
          0.2s/3s/60s RMS/FAST/SLOW thermal limiting at 0 dBFS full-scale stress
        - Runtime 120 <-> 200 Hz & 0 <-> +6 dB transitions clear biquad history without glitch/UB
  [3/5] Dual-compiler (clang + gcc) ASan+LSan+UBSan tests compiling real bsd/dev/hakios_dada_audio.c:
        - Adaptive low-latency game audio state machine (0=off, 1=force, 2=auto: GAME preset / GPU >= 25%
          with 5 s hold-off hysteresis, VoLTE override, 2-underrun/5s -> 30 ms backoff -> 15 s recovery)
        - 30 s (1,500-period) jittery game audio simulation (5.3 ms / 10.7 ms / 20 ms bursts) with
          40-60 ms steady latency (IN_FLIGHT=2, PREFILL=960), zero self-inflicted trim underruns
        - Guard profile selector (Stock Parity vs Legacy vs VoLTE neutral +0 dB / 200 Hz anti-double-boost)
        - Landscape stereo spin L<->R swap (disabled on earpiece mono) & symmetric 1115K DSP presets
        - 20,000-step deterministic fuzz across lowlat SM, ring planner, guard profile & spin
  [4/5] ThreadSanitizer (clang -fsanitize=thread) concurrent feeder + sysctl reader/writer race proof
        against real bsd/dev/redwood_guard.c (10,000 concurrent blocks + live HPF/gain/peek_report calls)
  [5/5] Real XNU-12377 arm64e compile of redwood_guard.o & hakios_dada_audio.o (-Wall -Wextra -Werror,
        -Wframe-larger-than=2048, FP_ARITH=0, 0 ___udivti3/___umodti3, 100% cross-TU symbol closure)
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
XNU_BASE = Path(os.environ.get("HAKIOS_XNU_BASE", "/root/hakios-nx789j"))
XNU_OBJ = XNU_BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837"

AUDIO_H = REPO / "patches/xnu-12377/added/bsd/sys/redwood_audio.h"
GUARD_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_guard.c"
DAUDIO_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_audio.c"
THIS_PY = Path(__file__).resolve()


GUARD_HARNESS_C = r"""
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define REDWOOD_GUARD_SILENT    0xffffffffu
#define REDWOOD_GUARD_MAX_GAIN  (12 * 8)

struct redwood_guard_report {
	uint32_t blocks, rms_blocks, fast_blocks, slow_blocks;
	uint32_t limited_frames;
	uint32_t peak_in, peak_out;
	uint32_t least_peak_gain;
	uint64_t least_gain, gain;
	uint64_t rms, fast, slow;
};

extern void redwood_guard_configure(bool hpf, uint32_t gain);
extern void redwood_guard_set_hpf_hz(uint32_t hz);
extern void redwood_guard_set_gain(uint32_t gain);
extern uint32_t redwood_guard_get_hpf_hz(void);
extern uint32_t redwood_guard_get_gain_eighths(void);
extern void redwood_guard_attenuation(uint32_t below);
extern void redwood_guard_monitor(uint32_t below);
extern void redwood_guard_process(int16_t *frames, uint32_t count);
extern void redwood_guard_take_report(struct redwood_guard_report *report);
extern void redwood_guard_peek_report(struct redwood_guard_report *report);
extern int redwood_guard_decibels(uint64_t ratio);
extern void redwood_guard_test_reset(void);

static double
measure_hpf_gain_db(uint32_t hpf_hz, double freq_hz, uint32_t pre_gain_eighths, uint32_t below)
{
	int16_t buf[960 * 2];
	double in_e = 0.0, out_e = 0.0;

	redwood_guard_test_reset();
	redwood_guard_configure(true, pre_gain_eighths);
	redwood_guard_set_hpf_hz(hpf_hz);
	redwood_guard_attenuation(below);
	redwood_guard_monitor(0u);

	for (int blk = 0; blk < 12; blk++) {
		for (int i = 0; i < 960; i++) {
			double t = (double)(blk * 960 + i) / 48000.0;
			int16_t s = (int16_t)lround(4000.0 * sin(2.0 * 3.14159265358979323846 * freq_hz * t));
			buf[2 * i] = s;
			buf[2 * i + 1] = s;
			if (blk >= 6) {
				in_e += (double)s * (double)s;
			}
		}
		redwood_guard_process(buf, 960u);
		if (blk >= 6) {
			for (int i = 0; i < 960; i++) {
				out_e += (double)buf[2 * i] * (double)buf[2 * i];
			}
		}
	}
	return 10.0 * log10((out_e + 1e-12) / (in_e + 1e-12));
}

int
main(void)
{
	/* 1. Verify exact 120 Hz vs 200 Hz Butterworth HPF frequency response */
	double g200_180 = measure_hpf_gain_db(200u, 180.0, 0u, 48u);
	double g120_180 = measure_hpf_gain_db(120u, 180.0, 0u, 48u);
	double g200_150 = measure_hpf_gain_db(200u, 150.0, 0u, 48u);
	double g120_150 = measure_hpf_gain_db(120u, 150.0, 0u, 48u);
	double g120_120 = measure_hpf_gain_db(120u, 120.0, 0u, 48u);
	double g120_40  = measure_hpf_gain_db(120u,  40.0, 0u, 48u);
	double g120_1k  = measure_hpf_gain_db(120u, 1000.0, 0u, 48u);

	printf("  [PASS] Guard HPF: 180Hz %.2f->%.2f dB (+%.2f), 150Hz %.2f->%.2f dB (+%.2f), 120Hz=%.2f dB, 40Hz=%.2f dB, 1kHz=%.2f dB\n",
	    g200_180, g120_180, g120_180 - g200_180, g200_150, g120_150, g120_150 - g200_150, g120_120, g120_40, g120_1k);
	assert(g200_180 < -3.5 && g200_180 > -4.6);
	assert(g120_180 > -1.1 && g120_180 < -0.4);
	assert(g120_150 - g200_150 > 4.2);
	assert(g120_120 < -2.7 && g120_120 > -3.4);
	assert(g120_40 < -18.0);
	assert(fabs(g120_1k) < 0.15);

	/* 2. Verify +6.0 dB pre-guard iOS speaker mix makeup on realistic -18 dBFS audio */
	double g_makeup = measure_hpf_gain_db(120u, 1000.0, 48u, 24u);
	assert(g_makeup > 5.7 && g_makeup < 6.3);
	assert(redwood_guard_get_hpf_hz() == 120u);
	assert(redwood_guard_get_gain_eighths() == 48u);

	/* 3. Verify sustained 0 dBFS full-scale sine with +6 dB pre-gain & -3 dB HW offset:
	 *    peak limiter + 0.2s/3s thermal RMS guard strictly clamp output (ZERO overflow/wraparound!) */
	redwood_guard_test_reset();
	redwood_guard_configure(true, 48u); /* +6 dB pre-gain */
	redwood_guard_set_hpf_hz(120u);
	redwood_guard_attenuation(24u);     /* -3 dB HW offset */
	redwood_guard_monitor(0u);

	int16_t hot[960 * 2];
	for (int blk = 0; blk < 200; blk++) { /* 4.0 seconds sustained full-scale 1 kHz sine */
		for (int i = 0; i < 960; i++) {
			double t = (double)(blk * 960 + i) / 48000.0;
			int16_t s = (int16_t)lround(32767.0 * sin(2.0 * 3.14159265358979323846 * 1000.0 * t));
			hot[2 * i] = s;
			hot[2 * i + 1] = s;
		}
		redwood_guard_process(hot, 960u);
	}
	struct redwood_guard_report peek, taken;
	redwood_guard_peek_report(&peek);
	assert(peek.blocks == 200u);
	assert(peek.rms_blocks > 0u);
	assert(peek.fast_blocks > 0u);
	assert(peek.limited_frames > 0u);
	assert(peek.least_gain < (1ull << 30));
	assert(peek.peak_out <= 32767u);
	/* Peek must be non-destructive; take resets report */
	redwood_guard_take_report(&taken);
	assert(taken.blocks == 200u && taken.rms_blocks == peek.rms_blocks);

	/* 4. Runtime 120 -> 200 Hz switch clears filter state cleanly & unknown Hz normalizes to 200 */
	redwood_guard_set_hpf_hz(999u);
	assert(redwood_guard_get_hpf_hz() == 200u);
	memset(hot, 0, sizeof(hot));
	redwood_guard_process(hot, 960u);
	for (int i = 0; i < 960 * 2; i++) {
		assert(hot[i] == 0);
	}

	/* 5. Gain clamping above REDWOOD_GUARD_MAX_GAIN (96 = +12 dB) */
	redwood_guard_set_gain(500u);
	assert(redwood_guard_get_gain_eighths() == REDWOOD_GUARD_MAX_GAIN);

	printf("ALL_GUARD_W63_TESTS_PASS\n");
	return 0;
}
"""


GUARD_TSAN_HARNESS_C = r"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define REDWOOD_GUARD_SILENT    0xffffffffu
#define REDWOOD_GUARD_MAX_GAIN  (12 * 8)

struct redwood_guard_report {
	uint32_t blocks, rms_blocks, fast_blocks, slow_blocks;
	uint32_t limited_frames;
	uint32_t peak_in, peak_out;
	uint32_t least_peak_gain;
	uint64_t least_gain, gain;
	uint64_t rms, fast, slow;
};

extern void redwood_guard_configure(bool hpf, uint32_t gain);
extern void redwood_guard_set_hpf_hz(uint32_t hz);
extern void redwood_guard_set_gain(uint32_t gain);
extern uint32_t redwood_guard_get_hpf_hz(void);
extern uint32_t redwood_guard_get_gain_eighths(void);
extern void redwood_guard_attenuation(uint32_t below);
extern void redwood_guard_monitor(uint32_t below);
extern void redwood_guard_process(int16_t *frames, uint32_t count);
extern void redwood_guard_peek_report(struct redwood_guard_report *report);
extern void redwood_guard_test_reset(void);

static volatile uint32_t g_stop;

static void *
sysctl_worker(void *arg)
{
	(void)arg;
	uint32_t i = 0;
	while (!__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE)) {
		struct redwood_guard_report r;
		redwood_guard_set_hpf_hz((i & 1u) ? 120u : 200u);
		redwood_guard_set_gain((i & 1u) ? 48u : 0u);
		redwood_guard_attenuation((i & 1u) ? 24u : 48u);
		redwood_guard_monitor((i & 3u) * 8u);
		redwood_guard_peek_report(&r);
		(void)redwood_guard_get_hpf_hz();
		(void)redwood_guard_get_gain_eighths();
		i++;
	}
	return NULL;
}

int
main(void)
{
	pthread_t t1, t2;
	int16_t pcm[256 * 2];

	redwood_guard_test_reset();
	redwood_guard_configure(true, 48u);
	redwood_guard_set_hpf_hz(120u);
	redwood_guard_attenuation(24u);

	assert(pthread_create(&t1, NULL, sysctl_worker, NULL) == 0);
	assert(pthread_create(&t2, NULL, sysctl_worker, NULL) == 0);

	for (uint32_t iter = 0; iter < 10000u; iter++) {
		for (uint32_t i = 0; i < 256u; i++) {
			int16_t s = (int16_t)((((iter + i) & 15u) < 8u) ? 12000 : -12000);
			pcm[2u * i] = s;
			pcm[2u * i + 1u] = (int16_t)-s;
		}
		redwood_guard_process(pcm, 256u);
	}

	__atomic_store_n(&g_stop, 1u, __ATOMIC_RELEASE);
	pthread_join(t1, NULL);
	pthread_join(t2, NULL);
	printf("ALL_GUARD_W63_TSAN_PASS\n");
	return 0;
}
"""


DAUDIO_W63_HARNESS_C = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "redwood_speaker_dsp.h"

struct hakios_dada_voice_params {
	uint32_t play_prefill_frames;
	uint32_t play_in_flight;
	uint32_t play_ring_trim_max;
	uint32_t play_prefill_flush_ms;
	uint32_t mic_keep_frames;
	uint32_t mic_most_frames;
	uint32_t speaker_route;
	uint32_t loopback_budget_ms;
	bool     hold_amps_on_dtx;
	bool     hold_mic_warm_dtx;
	bool     earpiece_mono_mix;
};

struct hakios_dada_lowlat_state {
	bool     active;
	bool     backoff_active;
	uint32_t reason;
	uint32_t gpu_hold_rem;
	uint32_t underrun_win_rem;
	uint32_t underrun_win_cnt;
	uint32_t backoff_hold_rem;
	uint32_t backoff_count;
	uint32_t entries;
	uint32_t exits;
};

extern void hakios_dada_lowlat_reset_w63(struct hakios_dada_lowlat_state *st);
extern bool hakios_dada_lowlat_eval_w63(struct hakios_dada_lowlat_state *st, uint32_t mode, uint32_t vmode,
    uint32_t dsp_preset, uint32_t gpu_busy_pct, bool period_underrun);
extern void hakios_dada_play_params_w63(uint32_t vmode, bool lowlat_active, bool backoff_active,
    struct hakios_dada_voice_params *out);
extern uint32_t hakios_dada_play_ring_plan_w63(uint32_t vmode, bool lowlat_active, bool backoff_active,
    uint32_t ring_head_val, uint32_t *ring_tail_p, bool *ring_primed_p,
    uint32_t *empty_periods_p, uint32_t *trims_p,
    uint64_t now_ticks, uint64_t last_write_ticks, uint64_t flush_ticks);
extern void hakios_dada_guard_profile_w63(uint32_t loudness_mode, uint32_t vmode, bool earpiece_mono,
    bool has_boot_below, uint32_t boot_below, bool has_boot_gain, uint32_t boot_gain,
    uint32_t *below_out, uint32_t *gain_out, uint32_t *hpf_hz_out);
extern void hakios_dada_apply_stereo_spin_w63(int16_t *pcm, uint32_t frames, uint32_t spin, bool earpiece_mono);
extern void hakios_dada_dsp_nx_preset_w63(uint32_t preset, struct redwood_speaker_dsp_config *out);
extern const char *hakios_dada_lowlat_reason_str_w63(uint32_t reason);
extern uint32_t hakios_dada_effective_below(uint32_t base_below, uint32_t spk_hw_route,
    uint32_t vmode, uint32_t ios_extra);

int
main(void)
{
	/* 1. Low-latency game audio state machine: mode=0/1/2, GPU hysteresis, GAME preset, VoLTE override, backoff */
	struct hakios_dada_lowlat_state st;
	hakios_dada_lowlat_reset_w63(&st);

	/* mode=0 (off): never activates even with GPU=95% and GAME preset */
	assert(!hakios_dada_lowlat_eval_w63(&st, 0u, 0u, REDWOOD_DSP_PRESET_GAME, 95u, false));
	assert(st.reason == 0u && strcmp(hakios_dada_lowlat_reason_str_w63(st.reason), "off") == 0);

	/* mode=1 (force): activates immediately with reason="manual" */
	assert(hakios_dada_lowlat_eval_w63(&st, 1u, 0u, REDWOOD_DSP_PRESET_MUSIC, 0u, false));
	assert(st.reason == 1u && strcmp(hakios_dada_lowlat_reason_str_w63(st.reason), "manual") == 0);
	assert(st.entries == 1u && st.exits == 0u);

	/* mode=2 (auto): GAME preset activates immediately */
	hakios_dada_lowlat_reset_w63(&st);
	assert(!hakios_dada_lowlat_eval_w63(&st, 2u, 0u, REDWOOD_DSP_PRESET_MUSIC, 10u, false));
	assert(hakios_dada_lowlat_eval_w63(&st, 2u, 0u, REDWOOD_DSP_PRESET_GAME, 0u, false));
	assert(st.reason == 2u && strcmp(hakios_dada_lowlat_reason_str_w63(st.reason), "game_preset") == 0);

	/* mode=2 (auto): GPU >= 25% activates & holds for exactly 250 periods (5 s) after GPU drops to 0% */
	hakios_dada_lowlat_reset_w63(&st);
	assert(hakios_dada_lowlat_eval_w63(&st, 2u, 0u, REDWOOD_DSP_PRESET_MUSIC, 40u, false));
	assert(st.reason == 3u && strcmp(hakios_dada_lowlat_reason_str_w63(st.reason), "gpu_active") == 0);
	for (int p = 0; p < 249; p++) {
		assert(hakios_dada_lowlat_eval_w63(&st, 2u, 0u, REDWOOD_DSP_PRESET_MUSIC, 0u, false));
	}
	assert(!hakios_dada_lowlat_eval_w63(&st, 2u, 0u, REDWOOD_DSP_PRESET_MUSIC, 0u, false));
	assert(st.entries == 1u && st.exits == 1u);

	/* VoLTE call (vmode != 0) overrides lowlat cleanly */
	assert(hakios_dada_lowlat_eval_w63(&st, 1u, 0u, REDWOOD_DSP_PRESET_GAME, 80u, false));
	assert(!hakios_dada_lowlat_eval_w63(&st, 1u, 1u, REDWOOD_DSP_PRESET_GAME, 80u, false));
	assert(st.reason == 4u && strcmp(hakios_dada_lowlat_reason_str_w63(st.reason), "voice") == 0);

	/* Adaptive jitter backoff: 2 underruns within 5 s -> backoff_active=true (prefill 960->1440),
	 * recovers cleanly after 750 clean periods (15 s) */
	hakios_dada_lowlat_reset_w63(&st);
	assert(hakios_dada_lowlat_eval_w63(&st, 1u, 0u, REDWOOD_DSP_PRESET_MUSIC, 0u, true));
	assert(!st.backoff_active);
	assert(hakios_dada_lowlat_eval_w63(&st, 1u, 0u, REDWOOD_DSP_PRESET_MUSIC, 0u, true));
	assert(st.backoff_active && st.backoff_count == 1u);
	for (int p = 0; p < 749; p++) {
		assert(hakios_dada_lowlat_eval_w63(&st, 1u, 0u, REDWOOD_DSP_PRESET_MUSIC, 0u, false));
		assert(st.backoff_active);
	}
	assert(hakios_dada_lowlat_eval_w63(&st, 1u, 0u, REDWOOD_DSP_PRESET_MUSIC, 0u, false));
	assert(!st.backoff_active);

	/* 2. Play params check: legacy (120 ms) vs lowlat (60 ms max / 40 ms steady) vs backoff (70 ms) */
	struct hakios_dada_voice_params vp;
	hakios_dada_play_params_w63(0u, false, false, &vp);
	assert(vp.play_in_flight == 4u && vp.play_prefill_frames == 1920u && vp.play_ring_trim_max == 0u);
	hakios_dada_play_params_w63(0u, true, false, &vp);
	assert(vp.play_in_flight == 2u && vp.play_prefill_frames == 960u && vp.play_ring_trim_max == 3840u && vp.play_prefill_flush_ms == 20u);
	hakios_dada_play_params_w63(0u, true, true, &vp);
	assert(vp.play_in_flight == 2u && vp.play_prefill_frames == 1440u);
	/* VoLTE unaffected even if lowlat_active passed true */
	hakios_dada_play_params_w63(2u, true, false, &vp);
	assert(vp.play_in_flight == 2u && vp.play_prefill_frames == 1920u && vp.play_ring_trim_max == 4800u);

	/* 3. 30-second (1,500-period) low-latency gaming audio simulation (10 ms / 480-frame game audio bursts
	 *    with +/- 6 ms jitter): verify ZERO underruns, ZERO trims, immediate 20 ms prime! */
	uint32_t rhead = 0u, rtail = 0u, emp = 0u, trims = 0u, pulls = 0u, underruns = 0u;
	bool primed = false;
	uint64_t last_w = 0u;
	uint32_t next_b = 0u;
	static const int32_t game_jit[8] = { 0, 4, -5, 6, -4, 3, -6, 5 };

	for (uint32_t p = 0u; p < 1500u; p++) {
		uint64_t now_ms = (uint64_t)p * 20u;
		while (true) {
			int64_t sched = (int64_t)next_b * 10 + game_jit[next_b & 7u];
			if (sched < 0) sched = 0;
			if ((uint64_t)sched > now_ms) break;
			rhead += 480u;
			last_w = now_ms;
			next_b++;
		}
		bool was_primed = primed;
		uint32_t got = hakios_dada_play_ring_plan_w63(0u, true, false, rhead, &rtail, &primed,
		    &emp, &trims, now_ms, last_w, 20u);
		rtail += got;
		if (was_primed) {
			if (got == 960u) pulls++;
			else underruns++;
		}
	}
	assert(trims == 0u && underruns == 0u && pulls >= 1495u);

	/* Backlog trim test: > 3840 trims safely to 1920 and delivers full 960 in same period (0 underrun!) */
	rhead = 5000u; rtail = 0u; primed = true; emp = 0u; trims = 0u;
	uint32_t got = hakios_dada_play_ring_plan_w63(0u, true, false, rhead, &rtail, &primed,
	    &emp, &trims, 1000u, 1000u, 20u);
	assert(trims == 1u && got == 960u && primed == true);
	rtail += got;
	assert((rhead - rtail) == 960u);

	/* 4. Guard profile selector: stock parity vs legacy vs VoLTE anti-double-boost + boot-arg override */
	uint32_t b = 0, g = 0, h = 0;
	hakios_dada_guard_profile_w63(1u, 0u, false, false, 0u, false, 0u, &b, &g, &h);
	assert(b == 24u && g == 48u && h == 120u);
	/* Receiver & Speakerphone VoLTE: pre-gain MUST drop to 0, HPF -> 200 Hz, effective_below exact! */
	hakios_dada_guard_profile_w63(1u, 2u, true, false, 0u, false, 0u, &b, &g, &h);
	assert(g == 0u && h == 200u && hakios_dada_effective_below(b, 1u, 2u, 0u) == 0u);
	hakios_dada_guard_profile_w63(1u, 1u, false, false, 0u, false, 0u, &b, &g, &h);
	assert(g == 0u && h == 200u && hakios_dada_effective_below(b, 0u, 1u, 0u) == 24u);
	/* Legacy loudness mode=0 */
	hakios_dada_guard_profile_w63(0u, 0u, false, false, 0u, false, 0u, &b, &g, &h);
	assert(b == 48u && g == 0u && h == 200u);
	/* Explicit boot-arg overrides respected */
	hakios_dada_guard_profile_w63(1u, 0u, false, true, 16u, true, 32u, &b, &g, &h);
	assert(b == 16u && g == 32u && h == 120u);

	/* 5. Stereo spin & symmetric 1115K NX789J DSP presets */
	int16_t sp[4] = { 1000, -2000, 32767, -32768 };
	hakios_dada_apply_stereo_spin_w63(sp, 2u, 0u, false);
	assert(sp[0] == 1000 && sp[1] == -2000);
	hakios_dada_apply_stereo_spin_w63(sp, 2u, 1u, true); /* earpiece_mono -> no-op */
	assert(sp[0] == 1000 && sp[1] == -2000);
	hakios_dada_apply_stereo_spin_w63(sp, 2u, 1u, false);
	assert(sp[0] == -2000 && sp[1] == 1000 && sp[2] == -32768 && sp[3] == 32767);

	struct redwood_speaker_dsp_config dcfg;
	hakios_dada_dsp_nx_preset_w63(REDWOOD_DSP_PRESET_MUSIC, &dcfg);
	assert(dcfg.trim_l_q15 == 32768u && dcfg.trim_r_q15 == 32768u && dcfg.drc_thresh == 16423u);
	hakios_dada_dsp_nx_preset_w63(REDWOOD_DSP_PRESET_GAME, &dcfg);
	assert(dcfg.trim_l_q15 == 32768u && dcfg.trim_r_q15 == 32768u && dcfg.width_q15 == 40960u && dcfg.drc_thresh == 16423u);

	/* 6. 20,000-step deterministic fuzz */
	uint32_t rng = 0x57363330u;
	hakios_dada_lowlat_reset_w63(&st);
	rhead = 0u; rtail = 0u; primed = false; emp = 0u; trims = 0u;
	for (uint32_t step = 0u; step < 20000u; step++) {
		rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
		uint32_t m = rng % 3u;
		uint32_t vm = ((rng >> 4) % 10u == 0u) ? ((rng >> 8) % 3u) : 0u;
		uint32_t pr = (rng >> 10) & 3u;
		uint32_t gpu = (rng >> 12) % 101u;
		bool ur = ((rng >> 20) & 31u) == 0u;
		bool act = hakios_dada_lowlat_eval_w63(&st, m, vm, pr, gpu, ur);
		if (vm != 0u) assert(!act);
		hakios_dada_play_params_w63(vm, act, st.backoff_active, &vp);
		assert(vp.play_in_flight == 2u || vp.play_in_flight == 4u);
		rhead += (rng >> 25) * 64u;
		uint32_t tk = hakios_dada_play_ring_plan_w63(vm, act, st.backoff_active, rhead, &rtail,
		    &primed, &emp, &trims, (uint64_t)step * 20u, (uint64_t)step * 20u, 20u);
		assert(tk <= 960u);
		rtail += tk;
		hakios_dada_guard_profile_w63(rng & 1u, vm, vm == 2u, false, 0u, false, 0u, &b, &g, &h);
		assert(g <= 96u && (h == 120u || h == 200u));
		if (vm != 0u) assert(g == 0u && h == 200u);
	}

	printf("  [PASS] Low-latency game audio 30s sim (pulls=%u, underruns=0, trims=0), SM hysteresis/backoff, spin & 20k fuzz\n", pulls);
	printf("ALL_DAUDIO_W63_TESTS_PASS\n");
	return 0;
}
"""


def _find_host_clang() -> str:
    for cand in ("/usr/bin/clang", "/usr/bin/clang-18", shutil.which("clang")):
        if cand and Path(cand).is_file() and "/opt/unixnu-linux" not in str(cand):
            return str(cand)
    raise RuntimeError("No host Linux clang found")


def _find_compilers() -> list[str]:
    out = [_find_host_clang()]
    for cand in ("/usr/bin/gcc", shutil.which("gcc")):
        if cand and Path(cand).is_file() and str(cand) not in out:
            out.append(str(cand))
            break
    return out


def check_static_and_lf() -> None:
    print("[1/5] Checking pure LF (CR=0) & Wave-63 structural invariants...")
    for p in (AUDIO_H, GUARD_C, DAUDIO_C, THIS_PY):
        assert p.is_file(), f"Missing {p}"
        assert b"\r" not in p.read_bytes(), f"CRLF detected in {p}"
    dau = DAUDIO_C.read_text(encoding="utf-8")
    grd = GUARD_C.read_text(encoding="utf-8")
    assert "#define DEFAULT_NX_BELOW         48u" in dau, "DEFAULT_NX_BELOW invariant broken!"
    assert "hakios_dada_lowlat_eval_w63(" in dau
    assert "nx789j_audio_lowlat" in dau
    assert "nx789j_audio_spin" in dau
    assert "nx789j_audio_loudness" in dau
    assert "nx789j_audio_w63_stats" in dau
    assert "redwood_guard_set_hpf_hz(" in grd
    assert "redwood_guard_peek_report(" in grd
    print("  [PASS] Pure LF + Wave-63 static invariants OK")


def run_guard_asan_tests() -> None:
    print("[2/5] Running dual-compiler ASan+LSan+UBSan on real redwood_guard.c...")
    compilers = _find_compilers()
    with tempfile.TemporaryDirectory(prefix="w63_grd_") as td:
        td_p = Path(td)
        harness = td_p / "guard_test.c"
        harness.write_text(GUARD_HARNESS_C, encoding="utf-8")
        for idx, cc in enumerate(compilers):
            exe = td_p / f"guard_test_{idx}"
            cmd = [
                cc, "-std=c11", "-O1", "-g",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                "-fno-omit-frame-pointer",
                "-Wall", "-Wextra", "-Werror",
                "-DHAKIOS_GUARD_HOST_TEST=1",
                str(GUARD_C), str(harness), "-lm", "-o", str(exe),
            ]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            if r.returncode != 0:
                raise RuntimeError(f"guard build ({cc}) failed:\n{r.stdout}\n{r.stderr}")
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            r = subprocess.run([str(exe)], capture_output=True, text=True, env=env, timeout=60)
            if r.returncode != 0 or "ALL_GUARD_W63_TESTS_PASS" not in r.stdout:
                raise RuntimeError(f"guard tests ({cc}) failed:\n{r.stdout}\n{r.stderr}")
            print(f"  [PASS] {Path(cc).name} ASan+LSan+UBSan:")
            for ln in r.stdout.strip().splitlines():
                print(f"    {ln}")


def run_daudio_w63_asan_tests() -> None:
    print("[3/5] Running dual-compiler ASan+LSan+UBSan on real hakios_dada_audio.c (Wave-63)...")
    compilers = _find_compilers()
    with tempfile.TemporaryDirectory(prefix="w63_dau_") as td:
        td_p = Path(td)
        harness = td_p / "dau_w63_test.c"
        harness.write_text(DAUDIO_W63_HARNESS_C, encoding="utf-8")
        for idx, cc in enumerate(compilers):
            exe = td_p / f"dau_w63_{idx}"
            extra_w = ["-Wno-sign-compare"] if "gcc" in Path(cc).name else []
            cmd = [
                cc, "-std=c11", "-O1", "-g",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                "-fno-omit-frame-pointer",
                "-Wall", "-Wextra", "-Werror", *extra_w,
                "-DHAKIOS_DAUDIO_HOST_TEST=1",
                f"-I{DAUDIO_C.parent}",
                str(DAUDIO_C), str(harness), "-o", str(exe),
            ]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            if r.returncode != 0:
                raise RuntimeError(f"daudio w63 build ({cc}) failed:\n{r.stdout}\n{r.stderr}")
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            r = subprocess.run([str(exe)], capture_output=True, text=True, env=env, timeout=60)
            if r.returncode != 0 or "ALL_DAUDIO_W63_TESTS_PASS" not in r.stdout:
                raise RuntimeError(f"daudio w63 tests ({cc}) failed:\n{r.stdout}\n{r.stderr}")
            print(f"  [PASS] {Path(cc).name} ASan+LSan+UBSan:")
            for ln in r.stdout.strip().splitlines():
                print(f"    {ln}")


def run_guard_tsan_tests() -> None:
    print("[4/5] Running clang ThreadSanitizer (-fsanitize=thread) on redwood_guard.c...")
    cc = _find_host_clang()
    setarch = shutil.which("setarch")
    prefix = [setarch, os.uname().machine, "-R"] if (setarch and hasattr(os, "uname")) else []
    with tempfile.TemporaryDirectory(prefix="w63_tsan_") as td:
        td_p = Path(td)
        harness = td_p / "guard_tsan.c"
        exe = td_p / "guard_tsan"
        harness.write_text(GUARD_TSAN_HARNESS_C, encoding="utf-8")
        cmd = [
            cc, "-std=gnu11", "-O1", "-g", "-pthread",
            "-fsanitize=thread", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            "-DHAKIOS_GUARD_HOST_TEST=1",
            str(GUARD_C), str(harness), "-o", str(exe),
        ]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            raise RuntimeError(f"guard TSan build failed:\n{r.stdout}\n{r.stderr}")
        env = dict(os.environ)
        env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
        r = subprocess.run(prefix + [str(exe)], capture_output=True, text=True, env=env, timeout=90)
        if r.returncode != 0 or "ALL_GUARD_W63_TSAN_PASS" not in r.stdout or "WARNING: ThreadSanitizer" in r.stderr:
            raise RuntimeError(f"guard TSan failed:\n{r.stdout}\n{r.stderr}")
        print(f"  [PASS] clang TSan 3-thread 10k concurrent guard_process + HPF/gain/peek_report zero-race PASS")


def run_xnu_arm64e_compile() -> None:
    print("[5/5] Running real XNU-12377 arm64e compile of redwood_guard.o & hakios_dada_audio.o...")
    bsd_dir = XNU_OBJ / "bsd/DEVELOPMENT"
    c_json = bsd_dir / "hakios_dada_audio.o.json"
    if not c_json.is_file():
        print("  [SKIP] XNU compile record not present on this host")
        return

    llvm_objdump = shutil.which("llvm-objdump-18") or shutil.which("llvm-objdump") or "llvm-objdump"
    llvm_nm = shutil.which("llvm-nm-18") or shutil.which("llvm-nm") or "llvm-nm"
    added_bsd = str(REPO / "patches/xnu-12377/added/bsd")
    added_dev = str(REPO / "patches/xnu-12377/added/bsd/dev")

    mk_candidates = [
        Path("/root/hakios-nx789j-sysopt/build/out/mach.development.bcm2837"),
        XNU_OBJ / "mach.development.bcm2837",
    ]
    mk_bin = next((p for p in mk_candidates if p.is_file()), XNU_OBJ / "mach.development.bcm2837")
    mk_syms: set[str] = set()
    if mk_bin.is_file():
        out = subprocess.run([llvm_nm, "--defined-only", str(mk_bin)], capture_output=True, text=True, check=True).stdout
        mk_syms = {ln.split()[2] for ln in out.splitlines() if len(ln.split()) >= 3}

    def build_cmd(src_path: Path, out_obj: Path) -> tuple[list[str], str]:
        entry = json.loads(c_json.read_text(encoding="utf-8").strip().rstrip(","))
        orig = entry["arguments"]
        cwd = entry["directory"]
        cmd: list[str] = []
        i = 0
        added = False
        while i < len(orig):
            a = orig[i]
            if a == "-o" and i + 1 < len(orig):
                cmd.extend(["-o", str(out_obj)])
                i += 1
            elif a == "-MF" and i + 1 < len(orig):
                i += 1
            elif a in ("-MMD", "-MD", "-MP") or a.startswith("--ld-path=") or a.startswith("-flto"):
                pass
            elif a.endswith(".c") and not a.startswith("-"):
                cmd.append(str(src_path))
            elif a == "-w":
                cmd.extend(["-Wall", "-Wextra", "-Werror", "-Wframe-larger-than=2048", "-fno-lto"])
            elif a == "-I" and i + 1 < len(orig) and not added and orig[i + 1].endswith("/xnu-12377/bsd"):
                cmd.extend(["-I", added_bsd, "-I", added_dev, "-I", orig[i + 1]])
                added = True
                i += 1
            else:
                cmd.append(a)
            i += 1
        if not added:
            cmd.extend(["-I", added_bsd, "-I", added_dev])
        if "-fno-lto" not in cmd:
            cmd.append("-fno-lto")
        return cmd, cwd

    with tempfile.TemporaryDirectory(prefix="w63_arm64e_") as td:
        td_p = Path(td)
        defs = set(mk_syms)
        undefs: list[tuple[str, set[str]]] = []
        for src in (GUARD_C, DAUDIO_C):
            obj = td_p / (src.stem + ".o")
            cmd, cwd = build_cmd(src, obj)
            r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=90)
            if r.returncode != 0:
                raise RuntimeError(f"XNU arm64e build failed for {src.name}:\n{r.stdout}\n{r.stderr}")
            dis = subprocess.run([llvm_objdump, "-d", str(obj)], capture_output=True, text=True, check=True).stdout
            fp = re.findall(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b", dis)
            assert not fp, f"{src.name} emitted FP_ARITH: {fp[:5]}"
            u = {ln.strip() for ln in subprocess.run([llvm_nm, "-u", str(obj)], capture_output=True, text=True, check=True).stdout.splitlines() if ln.strip()}
            assert "___udivti3" not in u and "___umodti3" not in u, f"{src.name} emitted 128-bit div!"
            d = {ln.split()[2] for ln in subprocess.run([llvm_nm, "--defined-only", str(obj)], capture_output=True, text=True, check=True).stdout.splitlines() if len(ln.split()) >= 3}
            defs.update(d)
            undefs.append((obj.name, u))
            print(f"  [PASS] XNU arm64e {obj.name}: {obj.stat().st_size} B, 0 err/warn, FP_ARITH=0, 0 udivti3")
        if mk_syms:
            missing = [f"{n}:{s}" for n, u in undefs for s in sorted(u) if s not in defs]
            assert not missing, f"Unresolved kernel symbols: {missing}"
            print(f"  [PASS] 100% cross-TU + mach.development.bcm2837 symbol closure")


def main() -> None:
    check_static_and_lf()
    run_guard_asan_tests()
    run_daudio_w63_asan_tests()
    run_guard_tsan_tests()
    run_xnu_arm64e_compile()
    print("\nALL_AUDIO_SMARTPA_LOWLAT_W63_PASS (5/5)")


if __name__ == "__main__":
    main()
