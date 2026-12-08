#!/usr/bin/env python3
"""
Host ASan+LSan+UBSan & real XNU-12377 / iOS SDK arm64e regression suite for v22
Audio / ADSP Idle Wakeup Reduction + VoLTE Stutter / VPIO Timebase Fix + WCD9395 SWR Retry +
mring_lock Concurrency + HAL USB-C Poll Throttling.

Gates:
  [1/5] Pure LF (CR=0) + static hardware/concurrency/hotd 15-lib structural invariants.
  [2/5] ASan + LSan + UBSan host C tests compiling real hakios_dada_audio.c + redwood_adsp.c:
        - 30-second (1,500-period) jittery VoLTE call simulation (20 ms / 10 ms VPIO bursts +/- 18 ms jitter,
          mid-call route flip, DTX pause/resume): 0 trims, 0 active underruns
        - Extreme backlog trim safety (5500 -> 1920 >= 960, 0 trim-induced underrun)
        - Isolated partial drain re-arms ring_primed=false cleanly
        - hakios_dada_feeder_can_park() exhaustive 11-guard matrix
        - hakios_dada_amp_watcher_sleep_ms() idle (200 ms) vs active (5 ms) matrix
        - redwood_adsp_link_wait_us() sync-RPC (1 ms) / dark idle (50 ms) / bright idle (10 ms) /
          dark playback-only fallback (6 ms) matrix
  [3/5] ASan + LSan + UBSan host C tests compiling real userland/audio_plugin.c:
        - P2-2: 100 rapid GetZeroTimeStamp() calls (< 50 ms) trigger <= 2 access("/dev/redwood-usbaudio")
        - Advancing clock >= 100 ms refreshes USB-C state; StartIO/StopIO/SetPropertyData force 0 ms refresh
        - Aligned voice latencies (3360 out / 1440 in / 480 safety / 3360 receiver) & 480u normal mic lock
  [4/5] ASan + LSan + UBSan multithreaded mring_lock + mring_epoch concurrency stress test (2,000 resets)
  [5/5] Real XNU-12377 arm64e compile (redwood_adsp.o, hakios_dada_audio.o, redwood_audio.o:
        -Wall -Wextra -Werror -Wframe-larger-than=2048, FP_ARITH=0, 0 ___udivti3, 100% symbol closure)
        + real iOS arm64e SDK compile (userland/hotd.c & userland/audio_plugin.c)
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
XNU_BASE = Path(os.environ.get("HAKIOS_XNU_BASE", "/root/hakios-nx789j"))
XNU_OBJ = XNU_BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837"

DAUDIO_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_audio.c"
ADSP_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_adsp.c"
AUDIO_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_audio.c"
SPEAKER_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_speaker.c"
BT_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_bt.c"
PLUGIN_C = REPO / "userland/audio_plugin.c"
HOTD_C = REPO / "userland/hotd.c"
THIS_PY = Path(__file__).resolve()


DAUDIO_ADSP_HARNESS_C = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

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

extern void hakios_dada_voice_params_for(uint32_t mode, struct hakios_dada_voice_params *out);
extern uint32_t hakios_dada_play_ring_plan(uint32_t mode, uint32_t ring_head_val, uint32_t *ring_tail_p,
    bool *ring_primed_p, uint32_t *empty_periods_p, uint32_t *trims_p,
    uint64_t now_ticks, uint64_t last_write_ticks, uint64_t flush_ticks);
extern bool hakios_dada_feeder_can_park(bool idle_en, bool panel_off, bool amps_on,
    uint32_t vmode, uint32_t ring_avail, uint32_t mic_wants,
    bool depop_busy, uint32_t silent_periods,
    uint64_t now_ticks, uint64_t last_activity_ticks, uint64_t min_quiet_ticks);
extern uint32_t hakios_dada_amp_watcher_sleep_ms(bool amps_on, uint32_t vmode,
    bool route_pending, uint32_t depop_wait_ticks);
extern uint32_t hakios_dada_feeder_park_wait_ms(bool panel_off, bool local_amp_allowed);
extern bool hakios_dada_feeder_can_park_w21(bool idle_en, bool panel_off, bool amps_on,
    uint32_t vmode, uint32_t ring_avail, uint32_t mic_wants,
    bool depop_busy, uint32_t silent_periods,
    uint64_t now_ticks, uint64_t last_activity_ticks,
    uint64_t min_quiet_ticks, uint64_t bright_quiet_ticks,
    bool local_amp_allowed);
extern bool hakios_dada_feeder_send_retry_plan(uint32_t consecutive_fails, uint32_t *backoff_ms_out);
extern void hakios_dada_underrun_conceal(int16_t *pcm, uint32_t take, uint32_t period_frames);
extern void hakios_dada_underrun_recover_fadein(int16_t *pcm, uint32_t take);
extern uint32_t hakios_dada_mic_idle_wait_ms(void);
extern uint32_t redwood_adsp_link_wait_us(unsigned idle_loops, bool dark, uint32_t sync_waiters, bool only_play_done);
extern uint32_t redwood_adsp_link_wait_us_w21(uint32_t v26_us, unsigned idle_loops, bool dark,
    uint32_t sync_waiters, bool only_play_done);
extern bool redwood_adsp_rpmh_should_log_w21(bool done, uint32_t mode, const char *name, uint32_t *arc_logged);
extern bool redwood_adsp_console_should_log_w22(bool quiet_mode, bool aloud, const char *line);
extern bool redwood_adsp_battmgr_should_log_w22(unsigned round, bool good, bool state_changed, bool quiet_mode);
extern bool hakios_dada_should_log_runtime_event_w22(uint32_t count, bool is_error);
extern bool hakios_dada_dsp_can_bypass_idle_w23(uint32_t take, bool loud, bool amps_on,
    uint32_t vmode, uint32_t mic_wants, uint32_t depop_mode, bool local_ready,
    bool route_settled, uint32_t idle_silent_periods);
extern uint32_t hakios_dada_mic_idle_wait_ms_w23(bool hw_up, bool panel_off);
extern uint32_t hakios_dada_amp_watcher_sleep_ms_w23(bool amps_on, uint32_t vmode,
    bool route_pending, uint32_t depop_wait_ticks, bool local_amp_allowed,
    bool panel_off, bool feeder_parked);

static void
test_volte_ring_simulation(void)
{
	struct hakios_dada_voice_params vp;

	hakios_dada_voice_params_for(1u, &vp);
	assert(vp.play_prefill_frames == 1920u);
	assert(vp.play_in_flight == 2u);
	assert(vp.play_ring_trim_max == 4800u);
	assert(vp.play_prefill_flush_ms == 30u);
	assert(vp.mic_keep_frames == 960u);
	assert(vp.mic_most_frames == 2880u);
	assert(vp.loopback_budget_ms == 100u);

	/*
	 * 1. 30-second (1,500 x 20 ms period) jittery VoLTE call simulation:
	 *    CoreAudio VPIO writes 960 frames every 20 ms with heavy +/- 18 ms scheduling jitter,
	 *    mid-call Speaker (mode=1) <-> Receiver (mode=2) route switch, and a 3 s DTX pause/resume.
	 *    Verify ZERO self-inflicted trims and ZERO active-speech underruns!
	 */
	uint32_t ring_head = 0u, ring_tail = 0u, empty_p = 0u, trims = 0u;
	bool ring_primed = false;
	uint64_t last_write_ms = 0u;
	uint32_t active_underruns = 0u;
	uint32_t active_pulls = 0u;
	uint32_t next_burst_idx = 0u;

	/* Deterministic jitter pattern in ms: [-18, +18] ms around 20 ms VPIO cadence */
	static const int32_t jitter_ms[16] = {
		0, 12, -14, 18, -10, 6, -18, 15, -8, 10, -16, 14, -4, 17, -12, 8
	};

	for (uint32_t p = 0u; p < 1500u; p++) {
		uint64_t now_ms = (uint64_t)p * 20u;
		uint32_t mode = (p >= 400u && p < 900u) ? 2u : 1u;
		bool in_dtx_pause = (p >= 600u && p < 750u); /* 3.0 s DTX silence */

		if (p == 750u) {
			/* Resume speech cleanly at 15,000 ms after DTX pause */
			next_burst_idx = (uint32_t)(now_ms / 20u);
		}
		/* Deliver all scheduled VPIO 960-frame bursts due by now_ms */
		while (!in_dtx_pause) {
			int64_t sched = (int64_t)next_burst_idx * 20 + jitter_ms[next_burst_idx & 15u];
			if (sched < 0) {
				sched = 0;
			}
			if ((uint64_t)sched > now_ms) {
				break;
			}
			ring_head += 960u;
			last_write_ms = now_ms;
			next_burst_idx++;
		}

		bool was_primed = ring_primed;
		uint32_t got = hakios_dada_play_ring_plan(mode, ring_head, &ring_tail, &ring_primed,
		    &empty_p, &trims, now_ms, last_write_ms, vp.play_prefill_flush_ms);
		ring_tail += got;

		if (!in_dtx_pause && was_primed) {
			if (got == 960u) {
				active_pulls++;
			} else {
				active_underruns++;
			}
		}
	}
	assert(trims == 0u);
	assert(active_underruns == 0u);
	assert(active_pulls > 1300u);

	/* 1b. 10-second (500-period) VPIO 10 ms (480-frame) VoLTE cadence with +/- 9 ms jitter */
	ring_head = 0u; ring_tail = 0u; empty_p = 0u; trims = 0u;
	ring_primed = false; last_write_ms = 0u;
	uint32_t fast_underruns = 0u, fast_pulls = 0u, fast_idx = 0u;
	for (uint32_t p = 0u; p < 500u; p++) {
		uint64_t now_ms = (uint64_t)p * 20u;
		while (true) {
			int64_t sched = (int64_t)fast_idx * 10 + (jitter_ms[fast_idx & 15u] / 2);
			if (sched < 0) sched = 0;
			if ((uint64_t)sched > now_ms) break;
			ring_head += 480u;
			last_write_ms = now_ms;
			fast_idx++;
		}
		bool was_primed = ring_primed;
		uint32_t got = hakios_dada_play_ring_plan(1u, ring_head, &ring_tail, &ring_primed,
		    &empty_p, &trims, now_ms, last_write_ms, vp.play_prefill_flush_ms);
		ring_tail += got;
		if (was_primed) {
			if (got == 960u) fast_pulls++;
			else fast_underruns++;
		}
	}
	assert(trims == 0u && fast_underruns == 0u && fast_pulls > 490u);

	/*
	 * 2. Extreme backlog trim (> VOICE_RING_MOST = 4800):
	 *    Must drop to max(VOICE_RING_PREFILL, PERIOD_FRAMES) = 1920 and return full 960 frames
	 *    in the SAME period (ZERO trim-induced underrun!).
	 */
	ring_head = 5500u;
	ring_tail = 0u;
	ring_primed = true;
	empty_p = 0u;
	trims = 0u;
	uint32_t got = hakios_dada_play_ring_plan(1u, ring_head, &ring_tail, &ring_primed,
	    &empty_p, &trims, 1000u, 1000u, 30u);
	assert(trims == 1u);
	assert(ring_tail == 5500u - 1920u);
	assert(got == 960u);
	assert(ring_primed == true);
	ring_tail += got;
	assert((ring_head - ring_tail) == 960u);

	/*
	 * 3. Isolated partial drain (0 < avail < PERIOD_FRAMES):
	 *    Plays remaining 480 frames AND re-arms ring_primed=false so stream re-accumulates cleanly.
	 */
	ring_head = 10000u + 480u;
	ring_tail = 10000u;
	ring_primed = true;
	empty_p = 0u;
	got = hakios_dada_play_ring_plan(2u, ring_head, &ring_tail, &ring_primed,
	    &empty_p, &trims, 2000u, 2000u, 30u);
	assert(got == 480u);
	assert(ring_primed == false);
	ring_tail += got;
	/* Next arrival of 960 (< 1920) waits for full prefill before releasing */
	ring_head += 960u;
	got = hakios_dada_play_ring_plan(2u, ring_head, &ring_tail, &ring_primed,
	    &empty_p, &trims, 2010u, 2010u, 30u);
	assert(got == 0u && ring_primed == false);
	/* Reaching 1920 primes immediately */
	ring_head += 960u;
	got = hakios_dada_play_ring_plan(2u, ring_head, &ring_tail, &ring_primed,
	    &empty_p, &trims, 2020u, 2020u, 30u);
	assert(got == 960u && ring_primed == true);

	/*
	 * 4. Normal mode (mode=0) never trims even with 10,000 frames queued.
	 */
	ring_head = 10000u;
	ring_tail = 0u;
	ring_primed = true;
	trims = 0u;
	got = hakios_dada_play_ring_plan(0u, ring_head, &ring_tail, &ring_primed,
	    &empty_p, &trims, 3000u, 3000u, 40u);
	assert(trims == 0u && ring_tail == 0u && got == 960u);

	printf("[PASS] VoLTE 30 s jittery ring simulation (active_pulls=%u, trims=0, underruns=0) & trim/drain invariants\n",
	    active_pulls);
}

static void
test_feeder_and_amp_watcher_policies(void)
{
	/* All conditions satisfied -> park allowed */
	assert(hakios_dada_feeder_can_park(true, true, false, 0u, 0u, 0u, false, 250u, 10000u, 4000u, 5000u));
	/* Zero last_activity_ticks (never written yet) -> park allowed once silent_periods >= 250 */
	assert(hakios_dada_feeder_can_park(true, true, false, 0u, 0u, 0u, false, 250u, 10000u, 0u, 5000u));

	/* Each of the 11 safety guards individually blocks parking */
	assert(!hakios_dada_feeder_can_park(false, true,  false, 0u, 0u, 0u, false, 250u, 10000u, 4000u, 5000u)); /* dadaaudio_idle=0 */
	assert(!hakios_dada_feeder_can_park(true,  false, false, 0u, 0u, 0u, false, 250u, 10000u, 4000u, 5000u)); /* bright screen */
	assert(!hakios_dada_feeder_can_park(true,  true,  true,  0u, 0u, 0u, false, 250u, 10000u, 4000u, 5000u)); /* amps ON */
	assert(!hakios_dada_feeder_can_park(true,  true,  false, 1u, 0u, 0u, false, 250u, 10000u, 4000u, 5000u)); /* voice speaker */
	assert(!hakios_dada_feeder_can_park(true,  true,  false, 2u, 0u, 0u, false, 250u, 10000u, 4000u, 5000u)); /* voice earpiece */
	assert(!hakios_dada_feeder_can_park(true,  true,  false, 0u, 1u, 0u, false, 250u, 10000u, 4000u, 5000u)); /* ring non-empty */
	assert(!hakios_dada_feeder_can_park(true,  true,  false, 0u, 0u, 1u, false, 250u, 10000u, 4000u, 5000u)); /* mic open */
	assert(!hakios_dada_feeder_can_park(true,  true,  false, 0u, 0u, 0u, true,  250u, 10000u, 4000u, 5000u)); /* depop busy */
	assert(!hakios_dada_feeder_can_park(true,  true,  false, 0u, 0u, 0u, false, 249u, 10000u, 4000u, 5000u)); /* < 250 periods */
	assert(!hakios_dada_feeder_can_park(true,  true,  false, 0u, 0u, 0u, false, 250u, 8999u,  4000u, 5000u)); /* < 5 s quiet */
	assert(!hakios_dada_feeder_can_park(true,  true,  false, 0u, 0u, 0u, false, 250u, 3000u,  4000u, 5000u)); /* monotonic guard */

	/* AW88261 watcher adaptive sleep: 200 ms idle vs 5 ms active */
	assert(hakios_dada_amp_watcher_sleep_ms(false, 0u, false, 0u) == 200u);
	assert(hakios_dada_amp_watcher_sleep_ms(true,  0u, false, 0u) == 5u);
	assert(hakios_dada_amp_watcher_sleep_ms(false, 1u, false, 0u) == 5u);
	assert(hakios_dada_amp_watcher_sleep_ms(false, 2u, false, 0u) == 5u);
	assert(hakios_dada_amp_watcher_sleep_ms(false, 0u, true,  0u) == 5u);
	assert(hakios_dada_amp_watcher_sleep_ms(false, 0u, false, 1u) == 5u);

	/* Wave-18 parked feeder wake cadence: 1000 ms bright local vs 5000 ms dark or external BT/USB-C */
	assert(hakios_dada_feeder_park_wait_ms(false, true)  == 1000u);
	assert(hakios_dada_feeder_park_wait_ms(true,  true)  == 5000u);
	assert(hakios_dada_feeder_park_wait_ms(false, false) == 5000u);
	assert(hakios_dada_feeder_park_wait_ms(true,  false) == 5000u);

	printf("[PASS] Feeder screen-off park 11-guard matrix, Wave-18 5s park cadence & AW88261 watcher 200ms/5ms verified\n");
}

static void
test_adsp_link_wait_policy(void)
{
	/* Sync RPC waiter ALWAYS forces 1 ms even if dark + deep idle + play_only */
	assert(redwood_adsp_link_wait_us(0u,   true,  1u, true)  == 1000u);
	assert(redwood_adsp_link_wait_us(500u, true,  1u, true)  == 1000u);
	assert(redwood_adsp_link_wait_us(500u, false, 2u, false) == 1000u);

	/* Deep idle (>= 50 empty loops, e.g. feeder parked): 50 ms dark (20 Hz) / 10 ms bright (100 Hz) */
	assert(redwood_adsp_link_wait_us(50u,  true,  0u, false) == 50000u);
	assert(redwood_adsp_link_wait_us(100u, true,  0u, true)  == 50000u);
	assert(redwood_adsp_link_wait_us(50u,  false, 0u, false) == 10000u);
	assert(redwood_adsp_link_wait_us(100u, false, 0u, true)  == 10000u);

	/* Screen-off background playback fallback (only OP_WRITE_DONE): 6 ms (~167 Hz) */
	assert(redwood_adsp_link_wait_us(0u,  true,  0u, true)  == 1000u);
	assert(redwood_adsp_link_wait_us(1u,  true,  0u, true)  == 1000u);
	assert(redwood_adsp_link_wait_us(2u,  true,  0u, true)  == 6000u);
	assert(redwood_adsp_link_wait_us(49u, true,  0u, true)  == 6000u);

	/* Bright screen or non-playback traffic (QRTR/PMIC/FastRPC/mic) below 50 loops stays 1 ms */
	assert(redwood_adsp_link_wait_us(20u, false, 0u, true)  == 1000u);
	assert(redwood_adsp_link_wait_us(20u, true,  0u, false) == 1000u);
	assert(redwood_adsp_link_wait_us(49u, false, 0u, false) == 1000u);

	printf("[PASS] ADSP GLINK link_thread adaptive poll policy (1ms/6ms/10ms/50ms) verified\n");
}

static void
test_wave21_audio_adsp_and_rpmh(void)
{
	/* 1. Wave-21 ADSP bright audio-only link_thread convergence (1000 Hz -> 250 Hz, -75% wakeups) */
	assert(redwood_adsp_link_wait_us_w21(1000u, 0u,  false, 0u, true)  == 1000u); /* burst stays 1 ms */
	assert(redwood_adsp_link_wait_us_w21(1000u, 1u,  false, 0u, true)  == 1000u);
	assert(redwood_adsp_link_wait_us_w21(1000u, 2u,  false, 0u, true)  == 4000u); /* bright OP_WRITE_DONE -> 4 ms */
	assert(redwood_adsp_link_wait_us_w21(1000u, 49u, false, 0u, true)  == 4000u);
	assert(redwood_adsp_link_wait_us_w21(10000u, 50u, false, 0u, true) == 10000u); /* deep idle untouched */
	assert(redwood_adsp_link_wait_us_w21(1000u, 20u, false, 1u, true)  == 1000u); /* sync RPC waiter forces 1 ms */
	assert(redwood_adsp_link_wait_us_w21(1000u, 20u, false, 0u, false) == 1000u); /* QRTR/PMIC/mic stays 1 ms */
	assert(redwood_adsp_link_wait_us_w21(6000u, 20u, true,  0u, true)  == 6000u); /* dark screen v22/v26 untouched */

	/* 2. Wave-21 RPMh console quiet filter (collaborative #208/#209): replay v58-wave20/21 boot + shutdown */
	uint32_t arc_logged = 0u;
	uint32_t rpmh_boot_lines = 0u;
	static const char *const bcm_list[] = {
		"MC0", "SH0", "SH1", "SN0", "SN2", "SN4", "CN0", "ACV", "CE0", "IP0", "MM0", "MM1"
	};
	for (size_t i = 0; i < sizeof(bcm_list) / sizeof(bcm_list[0]); i++) {
		assert(!redwood_adsp_rpmh_should_log_w21(true,  0xffffffffu, bcm_list[i], &arc_logged));
		assert( redwood_adsp_rpmh_should_log_w21(false, 0xffffffffu, bcm_list[i], &arc_logged)); /* NOT DONE prints! */
	}
	/* Routine VRM regulator/clock writes (mode != 0xffffffffu): success quieted, failure ALWAYS logs */
	static const char *const reg_list[] = {
		"smpi7", "ldof3", "clka3", "smpf5", "clka1", "ldof2", "smpg3", "smpd4",
		"ldok6", "ldob14", "ldom1", "ldom3", "ldom5", "ldom7", "bobb1"
	};
	for (size_t i = 0; i < sizeof(reg_list) / sizeof(reg_list[0]); i++) {
		assert(!redwood_adsp_rpmh_should_log_w21(true,  0u, reg_list[i], &arc_logged));
		assert(!redwood_adsp_rpmh_should_log_w21(true,  7u, reg_list[i], &arc_logged));
		assert( redwood_adsp_rpmh_should_log_w21(false, 0u, reg_list[i], &arc_logged));
	}
	/* Routine ARC *.lvl writes (cx.lvl/mx.lvl/mss.lvl/mmcx.lvl/mxc.lvl/xo.lvl): first 2 only, failure ALWAYS logs */
	static const char *const arc_list[] = {
		"cx.lvl", "mx.lvl", "mss.lvl", "mmcx.lvl", "mxc.lvl", "xo.lvl"
	};
	for (int rep = 0; rep < 10; rep++) {
		for (size_t i = 0; i < sizeof(arc_list) / sizeof(arc_list[0]); i++) {
			if (redwood_adsp_rpmh_should_log_w21(true, 0xffffffffu, arc_list[i], &arc_logged)) {
				rpmh_boot_lines++;
			}
		}
	}
	assert(rpmh_boot_lines == 2u && arc_logged == 60u);
	assert(redwood_adsp_rpmh_should_log_w21(false, 0xffffffffu, "cx.lvl", &arc_logged));
	assert(redwood_adsp_rpmh_should_log_w21(false, 0xffffffffu, "mss.lvl", &arc_logged));
	assert(redwood_adsp_rpmh_should_log_w21(true,  0xffffffffu, "custom_probe", &arc_logged)); /* unknown stays visible */

	/* 3. Wave-21 partial-underrun anti-click concealment & recovery fade-in (pure fixed-point) */
	int16_t pcm[960 * 2];
	for (uint32_t i = 0; i < 960u * 2u; i++) {
		pcm[i] = 16000;
	}
	/* Full period (take == 960) MUST remain 100% untouched */
	hakios_dada_underrun_conceal(pcm, 960u, 960u);
	assert(pcm[0] == 16000 && pcm[959 * 2] == 16000);
	/* Empty period (take == 0) MUST zero-fill entire period cleanly */
	hakios_dada_underrun_conceal(pcm, 0u, 960u);
	assert(pcm[0] == 0 && pcm[959 * 2] == 0);

	/* Partial underrun with tail >= 16 (take=480): keeps all 480 valid frames bit-exact,
	 * then linearly ramps tail frames 480..543 from 16000 -> 0 and zeros 544..959! */
	for (uint32_t i = 0; i < 480u * 2u; i++) {
		pcm[i] = 16000;
	}
	memset(pcm + 480u * 2u, 0x55, 480u * 2u * sizeof(int16_t));
	hakios_dada_underrun_conceal(pcm, 480u, 960u);
	assert(pcm[0] == 16000 && pcm[479 * 2] == 16000); /* 100% lossless valid samples */
	assert(pcm[480 * 2] == 15750 && pcm[543 * 2] == 0);
	for (uint32_t f = 479u; f < 543u; f++) {
		int32_t step = (int32_t)pcm[f * 2u] - (int32_t)pcm[(f + 1u) * 2u];
		assert(step == 250); /* exact linear ramp 16000 / 64 = 250 per frame */
	}
	assert(pcm[544 * 2] == 0 && pcm[959 * 2] == 0);

	/* Tight-tail partial underrun (take=950, tail=10 < 16): fades last 32 valid frames (918..949) to 0 */
	for (uint32_t i = 0; i < 950u * 2u; i++) {
		pcm[i] = -12800;
	}
	hakios_dada_underrun_conceal(pcm, 950u, 960u);
	assert(pcm[917 * 2] == -12800);
	assert(pcm[918 * 2] == -12400 && pcm[949 * 2] == 0);
	assert(pcm[950 * 2] == 0 && pcm[959 * 2] == 0);

	/* Recovery fade-in over first 32 frames (0.67 ms): frame 0 = 0, monotone ramp, frame >= 32 untouched */
	for (uint32_t i = 0; i < 960u * 2u; i++) {
		pcm[i] = 16000;
	}
	hakios_dada_underrun_recover_fadein(pcm, 960u);
	assert(pcm[0] == 0 && pcm[1] == 0);
	assert(pcm[16 * 2] == 8000);
	assert(pcm[31 * 2] == 15500);
	assert(pcm[32 * 2] == 16000 && pcm[959 * 2] == 16000);

	/* 4. Wave-21 feeder GLINK/ADSP transient send retry backoff (10/20/40/80/160 ms, bounded at 5) */
	uint32_t bo = 0u;
	assert(!hakios_dada_feeder_send_retry_plan(0u, &bo) && bo == 0u);
	assert( hakios_dada_feeder_send_retry_plan(1u, &bo) && bo == 10u);
	assert( hakios_dada_feeder_send_retry_plan(2u, &bo) && bo == 20u);
	assert( hakios_dada_feeder_send_retry_plan(3u, &bo) && bo == 40u);
	assert( hakios_dada_feeder_send_retry_plan(4u, &bo) && bo == 80u);
	assert( hakios_dada_feeder_send_retry_plan(5u, &bo) && bo == 160u);
	assert(!hakios_dada_feeder_send_retry_plan(6u, &bo) && bo == 0u);

	/* 5. Wave-21 bright-idle feeder park (>= 500 silent periods / 10 s + all safety guards) & mic idle 5000 ms */
	assert(hakios_dada_feeder_can_park_w21(true, false, false, 0u, 0u, 0u, false, 500u, 20000u, 10000u, 5000u, 10000u, true));
	assert(hakios_dada_feeder_can_park_w21(true, false, false, 0u, 0u, 0u, false, 500u, 20000u, 0u,     5000u, 10000u, true));
	assert(!hakios_dada_feeder_can_park_w21(false, false, false, 0u, 0u, 0u, false, 500u, 20000u, 10000u, 5000u, 10000u, true)); /* idle=0 */
	assert(!hakios_dada_feeder_can_park_w21(true,  false, true,  0u, 0u, 0u, false, 500u, 20000u, 10000u, 5000u, 10000u, true)); /* amps on */
	assert(!hakios_dada_feeder_can_park_w21(true,  false, false, 1u, 0u, 0u, false, 500u, 20000u, 10000u, 5000u, 10000u, true)); /* voice */
	assert(!hakios_dada_feeder_can_park_w21(true,  false, false, 0u, 1u, 0u, false, 500u, 20000u, 10000u, 5000u, 10000u, true)); /* ring */
	assert(!hakios_dada_feeder_can_park_w21(true,  false, false, 0u, 0u, 1u, false, 500u, 20000u, 10000u, 5000u, 10000u, true)); /* mic */
	assert(!hakios_dada_feeder_can_park_w21(true,  false, false, 0u, 0u, 0u, true,  500u, 20000u, 10000u, 5000u, 10000u, true)); /* depop */
	assert(!hakios_dada_feeder_can_park_w21(true,  false, false, 0u, 0u, 0u, false, 499u, 20000u, 10000u, 5000u, 10000u, true)); /* <10s periods */
	assert(!hakios_dada_feeder_can_park_w21(true,  false, false, 0u, 0u, 0u, false, 500u, 19999u, 10000u, 5000u, 10000u, true)); /* <10s ticks */
	assert(!hakios_dada_feeder_can_park_w21(true,  false, false, 0u, 0u, 0u, false, 500u, 5000u,  10000u, 5000u, 10000u, true)); /* monotonic */
	/* Dark screen & external BT/USB-C preserve fast 5 s (250 period) park */
	assert(hakios_dada_feeder_can_park_w21(true, true,  false, 0u, 0u, 0u, false, 250u, 10000u, 5000u, 5000u, 10000u, true));
	assert(hakios_dada_feeder_can_park_w21(true, false, false, 0u, 0u, 0u, false, 250u, 10000u, 5000u, 5000u, 10000u, false));
	assert(hakios_dada_mic_idle_wait_ms() == 5000u);

	printf("[PASS] Wave-21 ADSP 4ms bright-play, RPMh quiet (60 ARC->2, BCM/reg->0, fail->100%%), underrun conceal/retry & bright-park/mic-5s verified\n");
}

static void
test_wave22_adsp_daudio_quiet_replay(void)
{
	/*
	 * 1. Replay representative routine lines from real v58-wave23e COM6 boot log
	 *    (94 adsp: lines total) through redwood_adsp_console_should_log_w22():
	 *    - quiet=true suppresses all routine narration while keeping milestones & every fault.
	 *    - quiet=false (adsp_step=N) passes 100% verbatim.
	 */
	static const char *const routine_adsp_lines[] = {
		"adsp: 1. the shared memory at 0x81d00000: version 0x000b0004 (11.4)\n",
		"adsp: 2. the command database at 0x81c60000: version 1, 219 entries\n",
		"adsp: 3. the audio DSP's memory: 0x9ee00000, 73506816 bytes\n",
		"adsp: 4. reading adsp.mdt and adsp.b00..b23 from the firmware partition\n",
		"adsp: 4. ELF check: 0 words of eight bytes differ\n",
		"adsp: 5. the power rails: voting cx.lvl, mx.lvl, lcx.lvl, lmx.lvl\n",
		"adsp: 6. the audio DSP's clocks are on\n",
		"adsp: 7. SCM PAS init_image(4): 0\n",
		"adsp: 8. SCM PAS mem_setup(4): 0\n",
		"adsp: 9. SCM PAS auth_and_reset(4): 0\n",
		"adsp: 10. waiting for the audio DSP's ready signal\n",
		"adsp: 11. the GLINK FIFO is mapped: tx 0x10000 rx 0x10000\n",
		"adsp: 11. opening channel pmic_glink_apps (id=1)\n",
		"adsp: 11. opening channel adsp_apps (id=2)\n",
		"adsp: 11. channel pmic_glink_apps open (remote=1)\n",
		"adsp: 11. channel adsp_apps open (remote=2)\n",
		"adsp: battmgr: notices asked for (opcode 4): 0\n",
		"adsp: battmgr: found PMIH010X CHGR at channel 12 (ppid 0x0126, read-only observer)\n",
		"adsp: battmgr: < a notice, opcode 0x80, 28 bytes (0x1 0x0 0x0)\n",
		"adsp: battmgr: < answer: type 1 opcode 0x30, 56 bytes: 0x0 0x0 0x0 0x0 0x0 0x0 0x0 0x0 0x0 0x0\n",
		"adsp: battmgr: DSP notice op=0x80 id=0x0 (notices=1 wakes=1), sampling now\n",
	};
	for (size_t i = 0; i < sizeof(routine_adsp_lines) / sizeof(routine_adsp_lines[0]); i++) {
		assert(!redwood_adsp_console_should_log_w22(true, false, routine_adsp_lines[i]));
		assert( redwood_adsp_console_should_log_w22(false, false, routine_adsp_lines[i]));
		assert( redwood_adsp_console_should_log_w22(true, true, routine_adsp_lines[i]));
	}

	/* Critical milestones & non-adsp prefixes ALWAYS pass even under quiet=true */
	assert(redwood_adsp_console_should_log_w22(true, false,
	    "adsp: THE AUDIO DSP SAYS IT IS UP (after 8 ms; status 0x20000100)\n"));
	assert(redwood_adsp_console_should_log_w22(true, true,
	    "adsp: THE AUDIO DSP IS UP AND LINKED (142 ms)\n"));
	assert(redwood_adsp_console_should_log_w22(true, true,
	    "adsp: the audio DSP is off: SCM PAS shutdown(4) = 0\n"));
	assert(redwood_adsp_console_should_log_w22(true, false,
	    "rpmh: cx.lvl (0x30000) -> 0x100: DONE\n"));
	assert(redwood_adsp_console_should_log_w22(true, false,
	    "mpss: crash reason (item 421): test\n"));
	assert(!redwood_adsp_console_should_log_w22(true, false, NULL));
	assert(!redwood_adsp_console_should_log_w22(true, false, ""));

	/* Strict fail-open: EVERY fault/error/timeout/crash/mismatch alert passes under quiet=true */
	static const char *const fault_adsp_lines[] = {
		"adsp: THE AUDIO DSP'S LAST WORDS: fatal err\n",
		"adsp: GIVEN UP waiting for ADSP\n",
		"adsp: NO ROOM IN OUR QUEUE for tx\n",
		"adsp: battmgr: NO ANSWER to all of capacity 0\n",
		"adsp: the DSP DOES NOT answer\n",
		"adsp: SCM PAS DID NOT accept metadata\n",
		"adsp: NOT A WORD from the audio DSP\n",
		"adsp: the audio DSP HAS NOT SAID ready\n",
		"adsp: the audio DSP is NOT STARTED\n",
		"adsp: adsp.mdt NOT FOUND\n",
		"adsp: channel pmic_glink_apps NOT OPEN\n",
		"adsp: no thread: the audio DSP is not brought up\n",
		"adsp: no partition for firmware\n",
		"adsp: SCM PAS auth_and_reset FAILED: -1\n",
		"adsp: GLINK ERROR status=0xdead\n",
		"adsp: IPCC handshake TIMEOUT after 2000 ms\n",
		"adsp: GPR wait TIMED OUT\n",
		"adsp: FIFO STUCK at head=0x100\n",
		"adsp: WRONG magic in header\n",
		"adsp: request REFUSED by DSP\n",
		"adsp: ABORT boot sequence\n",
		"adsp: CRASH detected in ADSP\n",
		"adsp: CORRUPT segment table\n",
		"adsp: WARN unexpected state\n",
		"adsp: SHUT DOWN failed\n",
		"adsp: cannot map shared memory\n",
		"adsp: unable to vote power rail\n",
		"adsp: hash mismatch on segment 4\n",
		"adsp: ELF check: 3 words of eight bytes differ\n",
	};
	for (size_t i = 0; i < sizeof(fault_adsp_lines) / sizeof(fault_adsp_lines[0]); i++) {
		assert(redwood_adsp_console_should_log_w22(true, false, fault_adsp_lines[i]));
	}

	/* 2. battmgr quiet summary gate: quiet=true prints round 0 once + ALL failures; verbose keeps old cadence */
	assert( redwood_adsp_battmgr_should_log_w22(0u,  true,  false, true));
	assert(!redwood_adsp_battmgr_should_log_w22(1u,  true,  false, true));
	assert(!redwood_adsp_battmgr_should_log_w22(2u,  true,  true,  true));
	assert(!redwood_adsp_battmgr_should_log_w22(12u, true,  false, true));
	assert( redwood_adsp_battmgr_should_log_w22(1u,  false, false, true));  /* failure ALWAYS logs */
	assert( redwood_adsp_battmgr_should_log_w22(50u, false, false, true));
	assert( redwood_adsp_battmgr_should_log_w22(0u,  true,  false, false)); /* verbose legacy cadence */
	assert( redwood_adsp_battmgr_should_log_w22(2u,  true,  false, false));
	assert(!redwood_adsp_battmgr_should_log_w22(3u,  true,  false, false));
	assert( redwood_adsp_battmgr_should_log_w22(3u,  true,  true,  false));
	assert( redwood_adsp_battmgr_should_log_w22(12u, true,  false, false));

	/* 3. daudio runtime event rate-limiter: routine once, errors always */
	assert( hakios_dada_should_log_runtime_event_w22(0u, false));
	assert(!hakios_dada_should_log_runtime_event_w22(1u, false));
	assert(!hakios_dada_should_log_runtime_event_w22(99u, false));
	assert( hakios_dada_should_log_runtime_event_w22(0u, true));
	assert( hakios_dada_should_log_runtime_event_w22(1u, true));
	assert( hakios_dada_should_log_runtime_event_w22(99u, true));

	printf("[PASS] Wave-22 ADSP/daudio COM6 quiet replay (21 routine->0, 29 faults+milestones->100%%, battmgr/daudio caps) verified\n");
}

static void
test_wave23_audio_idle_power_and_dsp_bypass(void)
{
	/* 1. Wave-23 silent DSP/guard/ref idle bypass exhaustive safety matrix:
	 *    depop_mode: 0=SILENT, 1=FADING_IN, 2=OPEN, 3=FADING_OUT */
	/* Settled local OPEN & settled external SILENT after >=4 silent periods with amps OFF -> bypass allowed */
	assert( hakios_dada_dsp_can_bypass_idle_w23(0u, false, false, 0u, 0u, 2u, true,  true, 4u));
	assert( hakios_dada_dsp_can_bypass_idle_w23(0u, false, false, 0u, 0u, 2u, true,  true, 50u));
	assert( hakios_dada_dsp_can_bypass_idle_w23(0u, false, false, 0u, 0u, 0u, false, true, 4u));

	/* Every active / transition / voice / mic / decay guard strictly blocks bypass */
	assert(!hakios_dada_dsp_can_bypass_idle_w23(1u, false, false, 0u, 0u, 2u, true,  true, 4u)); /* ring take > 0 */
	assert(!hakios_dada_dsp_can_bypass_idle_w23(0u, true,  false, 0u, 0u, 2u, true,  true, 4u)); /* loud */
	assert(!hakios_dada_dsp_can_bypass_idle_w23(0u, false, true,  0u, 0u, 2u, true,  true, 4u)); /* amps ON */
	assert(!hakios_dada_dsp_can_bypass_idle_w23(0u, false, false, 1u, 0u, 2u, true,  true, 4u)); /* VoLTE speaker */
	assert(!hakios_dada_dsp_can_bypass_idle_w23(0u, false, false, 2u, 0u, 2u, true,  true, 4u)); /* VoLTE earpiece */
	assert(!hakios_dada_dsp_can_bypass_idle_w23(0u, false, false, 0u, 1u, 2u, true,  true, 4u)); /* mic/AEC active */
	assert(!hakios_dada_dsp_can_bypass_idle_w23(0u, false, false, 0u, 0u, 2u, true,  false, 4u)); /* route pending */
	assert(!hakios_dada_dsp_can_bypass_idle_w23(0u, false, false, 0u, 0u, 2u, true,  true, 3u)); /* < 80 ms decay */
	assert(!hakios_dada_dsp_can_bypass_idle_w23(0u, false, false, 0u, 0u, 1u, true,  true, 4u)); /* FADING_IN */
	assert(!hakios_dada_dsp_can_bypass_idle_w23(0u, false, false, 0u, 0u, 3u, true,  true, 4u)); /* FADING_OUT */
	assert(!hakios_dada_dsp_can_bypass_idle_w23(0u, false, false, 0u, 0u, 0u, true,  true, 4u)); /* SILENT waiting fade-in */
	assert(!hakios_dada_dsp_can_bypass_idle_w23(0u, false, false, 0u, 0u, 2u, false, true, 4u)); /* OPEN waiting fade-out */

	/* 2. Wave-23 adaptive mic_ios_thread() idle sleep: 5s warm / 30s bright / 60s dark */
	assert(hakios_dada_mic_idle_wait_ms_w23(true,  false) == 5000u);
	assert(hakios_dada_mic_idle_wait_ms_w23(true,  true)  == 5000u);
	assert(hakios_dada_mic_idle_wait_ms_w23(false, false) == 30000u);
	assert(hakios_dada_mic_idle_wait_ms_w23(false, true)  == 60000u);

	/* 3. Wave-23 deep-idle AW88261 watcher sleep: 2500 ms when parked dark/external, 0 regression when active */
	assert(hakios_dada_amp_watcher_sleep_ms_w23(false, 0u, false, 0u, true,  true,  true)  == 2500u); /* dark parked */
	assert(hakios_dada_amp_watcher_sleep_ms_w23(false, 0u, false, 0u, false, false, true)  == 2500u); /* BT/USB-C parked */
	assert(hakios_dada_amp_watcher_sleep_ms_w23(false, 1u, false, 0u, false, false, true)  == 2500u); /* BT HFP parked */
	assert(hakios_dada_amp_watcher_sleep_ms_w23(false, 0u, false, 0u, true,  true,  false) == 1000u); /* dark pre-park */
	assert(hakios_dada_amp_watcher_sleep_ms_w23(false, 0u, false, 0u, false, false, false) == 1000u); /* ext pre-park */
	assert(hakios_dada_amp_watcher_sleep_ms_w23(false, 0u, false, 0u, true,  false, true)  == 200u);  /* bright parked */
	assert(hakios_dada_amp_watcher_sleep_ms_w23(true,  0u, false, 0u, true,  true,  true)  == 5u);    /* amps ON -> 5 ms */
	assert(hakios_dada_amp_watcher_sleep_ms_w23(false, 1u, false, 0u, true,  true,  true)  == 5u);    /* VoLTE local -> 5 ms */
	assert(hakios_dada_amp_watcher_sleep_ms_w23(false, 0u, true,  0u, false, true,  true)  == 5u);    /* route pending -> 5 ms */
	assert(hakios_dada_amp_watcher_sleep_ms_w23(false, 0u, false, 1u, false, true,  true)  == 5u);    /* depop wait -> 5 ms */

	printf("[PASS] Wave-23 silent DSP idle bypass (15 guards), mic 5s/30s/60s idle & watcher 2500ms deep-park verified\n");
}

int
main(void)
{
	test_volte_ring_simulation();
	test_feeder_and_amp_watcher_policies();
	test_adsp_link_wait_policy();
	test_wave21_audio_adsp_and_rpmh();
	test_wave22_adsp_daudio_quiet_replay();
	test_wave23_audio_idle_power_and_dsp_bypass();
	printf("ALL_DAUDIO_ADSP_IDLE_TESTS_PASS\n");
	return 0;
}
"""


PLUGIN_SHIM_H = r"""
#ifndef AUDIO_PLUGIN_HOST_SHIM_H
#define AUDIO_PLUGIN_HOST_SHIM_H

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#ifndef __unused
#define __unused __attribute__((unused))
#endif

typedef uint32_t UInt32;
typedef int32_t SInt32;
typedef uint64_t UInt64;
typedef float Float32;
typedef double Float64;
typedef uint8_t Boolean;
typedef int32_t OSStatus;
typedef int32_t HRESULT;
typedef uint32_t ULONG;
typedef void *LPVOID;

typedef const char *CFStringRef;
typedef const void *CFAllocatorRef;
typedef const void *CFDictionaryRef;
typedef const void *CFPropertyListRef;
typedef struct { uint8_t b[16]; } CFUUIDBytes;
typedef CFUUIDBytes REFIID;
typedef const CFUUIDBytes *CFUUIDRef;

#define CFSTR(s) (s)
#define kCFStringEncodingUTF8 0
#define S_OK 0
#define E_NOINTERFACE ((HRESULT)0x80004002)

static inline const char *CFStringGetCStringPtr(CFStringRef s, int enc) { (void)enc; return s; }
static inline void CFRetain(CFStringRef s) { (void)s; }
static inline void CFRelease(const void *p) { (void)p; }
static inline Boolean CFEqual(const void *a, const void *b) {
	if (a == b) return 1;
	if (!a || !b) return 0;
	return strcmp((const char *)a, (const char *)b) == 0;
}
static inline CFUUIDRef CFUUIDCreateFromUUIDBytes(CFAllocatorRef al, CFUUIDBytes b) {
	static CFUUIDBytes tmp; (void)al; tmp = b; return &tmp;
}
static inline CFUUIDRef CFUUIDGetConstantUUIDWithBytes(CFAllocatorRef al,
    uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3, uint8_t b4, uint8_t b5, uint8_t b6, uint8_t b7,
    uint8_t b8, uint8_t b9, uint8_t b10, uint8_t b11, uint8_t b12, uint8_t b13, uint8_t b14, uint8_t b15) {
	(void)al; (void)b0;(void)b1;(void)b2;(void)b3;(void)b4;(void)b5;(void)b6;(void)b7;
	(void)b8;(void)b9;(void)b10;(void)b11;(void)b12;(void)b13;(void)b14;(void)b15;
	static const CFUUIDBytes k = {{0}};
	return &k;
}
#define IUnknownUUID CFUUIDGetConstantUUIDWithBytes(NULL,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0)

typedef struct {
	Float64 mSampleRate;
	UInt32 mFormatID, mFormatFlags, mBytesPerPacket, mFramesPerPacket, mBytesPerFrame, mChannelsPerFrame, mBitsPerChannel, mReserved;
} AudioStreamBasicDescription;
typedef struct { Float64 mMinimum, mMaximum; } AudioValueRange;
typedef struct { Float64 mSampleTime; UInt64 mHostTime; Float64 mRateScalar; UInt64 mWordClockTime; UInt32 mFlags; } AudioTimeStamp;
enum {
	kAudioFormatLinearPCM = 'lpcm',
	kAudioFormatFlagIsSignedInteger = (1u << 2),
	kAudioFormatFlagIsPacked = (1u << 3),
};

typedef struct { uint32_t numer, denom; } mach_timebase_info_data_t;
extern void host_mach_timebase_info(mach_timebase_info_data_t *info);
extern UInt64 host_mach_absolute_time(void);
#define mach_timebase_info host_mach_timebase_info
#define mach_absolute_time host_mach_absolute_time

#define REDWOOD_AUDIO_DEVICE "/dev/redwood-audio"
#define REDWOOD_AUDIO_RATE 48000
#define REDWOOD_AUDIO_CHANNELS 2
#define REDWOOD_AUDIO_FRAME 4
struct redwood_audio_volume { uint32_t below; uint32_t muted; };
#define REDWOOD_AUDIO_SET_VOLUME _IOW('r', 1, struct redwood_audio_volume)

extern int host_open(const char *path, int flags);
extern int host_close(int fd);
extern ssize_t host_read(int fd, void *buf, size_t n);
extern ssize_t host_write(int fd, const void *buf, size_t n);
extern int host_ioctl(int fd, unsigned long req, ...);
extern int host_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen);
extern int host_access(const char *path, int mode);

#define open(p, f) host_open((p), (f))
#define close(fd) host_close((fd))
#define read(fd, b, n) host_read((fd), (b), (n))
#define write(fd, b, n) host_write((fd), (b), (n))
#define ioctl host_ioctl
#define sysctlbyname host_sysctlbyname
#define access(p, m) host_access((p), (m))

#endif
"""


PLUGIN_HARNESS_C = r"""
#include "audio_plugin_host_shim.h"
#include <assert.h>
#include <stdarg.h>

typedef UInt32 AudioObjectID;
typedef struct { UInt32 mSelector, mScope, mElement; } AudioObjectPropertyAddress;
typedef struct {
	UInt32 mClientID; pid_t mProcessID; Boolean mIsNativeEndian; CFStringRef mBundleID;
} AudioServerPlugInClientInfo;
typedef struct {
	UInt64 mIOCycleCounter; UInt32 mNominalIOBufferFrameSize;
	AudioTimeStamp mCurrentTime, mInputTime, mOutputTime;
	Float64 mMasterHostTicksPerFrame, mDeviceHostTicksPerFrame;
} AudioServerPlugInIOCycleInfo;
typedef struct AudioServerPlugInHostInterface AudioServerPlugInHostInterface;
typedef const AudioServerPlugInHostInterface *AudioServerPlugInHostRef;
struct AudioServerPlugInHostInterface {
	OSStatus (*PropertiesChanged)(AudioServerPlugInHostRef, AudioObjectID, UInt32, const AudioObjectPropertyAddress *);
	OSStatus (*CopyFromStorage)(AudioServerPlugInHostRef, CFStringRef, CFPropertyListRef *);
	OSStatus (*WriteToStorage)(AudioServerPlugInHostRef, CFStringRef, CFPropertyListRef);
	OSStatus (*DeleteFromStorage)(AudioServerPlugInHostRef, CFStringRef);
	OSStatus (*RequestDeviceConfigurationChange)(AudioServerPlugInHostRef, AudioObjectID, UInt64, void *);
};
typedef struct AudioServerPlugInDriverInterface AudioServerPlugInDriverInterface;
typedef AudioServerPlugInDriverInterface **AudioServerPlugInDriverRef;
struct AudioServerPlugInDriverInterface {
	void *_reserved;
	HRESULT (*QueryInterface)(void *, REFIID, LPVOID *);
	ULONG (*AddRef)(void *);
	ULONG (*Release)(void *);
	OSStatus (*Initialize)(AudioServerPlugInDriverRef, AudioServerPlugInHostRef);
	OSStatus (*CreateDevice)(AudioServerPlugInDriverRef, CFDictionaryRef, const AudioServerPlugInClientInfo *, AudioObjectID *);
	OSStatus (*DestroyDevice)(AudioServerPlugInDriverRef, AudioObjectID);
	OSStatus (*AddDeviceClient)(AudioServerPlugInDriverRef, AudioObjectID, const AudioServerPlugInClientInfo *);
	OSStatus (*RemoveDeviceClient)(AudioServerPlugInDriverRef, AudioObjectID, const AudioServerPlugInClientInfo *);
	OSStatus (*PerformDeviceConfigurationChange)(AudioServerPlugInDriverRef, AudioObjectID, UInt64, void *);
	OSStatus (*AbortDeviceConfigurationChange)(AudioServerPlugInDriverRef, AudioObjectID, UInt64, void *);
	Boolean (*HasProperty)(AudioServerPlugInDriverRef, AudioObjectID, pid_t, const AudioObjectPropertyAddress *);
	OSStatus (*IsPropertySettable)(AudioServerPlugInDriverRef, AudioObjectID, pid_t, const AudioObjectPropertyAddress *, Boolean *);
	OSStatus (*GetPropertyDataSize)(AudioServerPlugInDriverRef, AudioObjectID, pid_t, const AudioObjectPropertyAddress *, UInt32, const void *, UInt32 *);
	OSStatus (*GetPropertyData)(AudioServerPlugInDriverRef, AudioObjectID, pid_t, const AudioObjectPropertyAddress *, UInt32, const void *, UInt32, UInt32 *, void *);
	OSStatus (*SetPropertyData)(AudioServerPlugInDriverRef, AudioObjectID, pid_t, const AudioObjectPropertyAddress *, UInt32, const void *, UInt32, const void *);
	OSStatus (*StartIO)(AudioServerPlugInDriverRef, AudioObjectID, UInt32);
	OSStatus (*StopIO)(AudioServerPlugInDriverRef, AudioObjectID, UInt32);
	OSStatus (*GetZeroTimeStamp)(AudioServerPlugInDriverRef, AudioObjectID, UInt32, Float64 *, UInt64 *, UInt64 *);
	OSStatus (*WillDoIOOperation)(AudioServerPlugInDriverRef, AudioObjectID, UInt32, UInt32, Boolean *, Boolean *);
	OSStatus (*BeginIOOperation)(AudioServerPlugInDriverRef, AudioObjectID, UInt32, UInt32, UInt32, const AudioServerPlugInIOCycleInfo *);
	OSStatus (*DoIOOperation)(AudioServerPlugInDriverRef, AudioObjectID, AudioObjectID, UInt32, UInt32, UInt32, const AudioServerPlugInIOCycleInfo *, void *, void *);
	OSStatus (*EndIOOperation)(AudioServerPlugInDriverRef, AudioObjectID, UInt32, UInt32, UInt32, const AudioServerPlugInIOCycleInfo *);
};

extern AudioServerPlugInDriverRef redwood_audio_test_driver(void);
extern void redwood_audio_test_reset(void);
extern uint32_t redwood_audio_test_get_route(void);

#define REDWOOD_AUDIO_SET_VOICE_MODE _IOW('r', 5, uint32_t)
#define REDWOOD_AUDIO_SET_ROUTE      _IOW('r', 7, uint32_t)

enum {
	OBJ_PLUGIN = 1,
	OBJ_SPEAKER, OBJ_SPEAKER_OUT, OBJ_SPEAKER_IN,
	OBJ_HAWKING, OBJ_HAWKING_IN,
	OBJ_ACTUATOR, OBJ_ACTUATOR_OUT,
	OBJ_CODEC, OBJ_CODEC_IN,
	OBJ_SPEAKER_VOL,
	OBJ_CODEC_SRC,
	OBJ_SPEAKER_SRC,
	OBJ_RECEIVER, OBJ_RECEIVER_OUT, OBJ_RECEIVER_IN,
	OBJ_RECEIVER_VOL,
};

/* 19.2 MHz SM8750 timebase: 19,200 ticks = 1 ms, 1,920,000 ticks = 100 ms */
static uint64_t g_now_ticks = 10000000ULL;
static uint32_t g_usbc_access_calls = 0u;
static bool g_usbc_present = false;
static uint32_t g_kernel_route = 0u;
static uint32_t g_kernel_vmode = 0u;

void host_mach_timebase_info(mach_timebase_info_data_t *info) { info->numer = 625; info->denom = 12; }
UInt64 host_mach_absolute_time(void) { return g_now_ticks; }

int host_access(const char *path, int mode) {
	(void)mode;
	if (strcmp(path, "/dev/redwood-usbaudio") == 0) {
		g_usbc_access_calls++;
		return g_usbc_present ? 0 : -1;
	}
	return -1;
}

int host_open(const char *path, int flags) {
	(void)flags;
	if (strcmp(path, "/dev/redwood-audio") == 0) return 101;
	if (strcmp(path, "/dev/redwood-mic") == 0) return 102;
	errno = ENOENT;
	return -1;
}
int host_close(int fd) { (void)fd; return 0; }
ssize_t host_read(int fd, void *buf, size_t n) { (void)fd; memset(buf, 0, n); return (ssize_t)n; }
ssize_t host_write(int fd, const void *buf, size_t n) { (void)fd; (void)buf; return (ssize_t)n; }
int host_ioctl(int fd, unsigned long req, ...) {
	va_list ap;
	va_start(ap, req);
	void *arg = va_arg(ap, void *);
	va_end(ap);
	(void)fd;
	if (req == REDWOOD_AUDIO_SET_VOICE_MODE && arg != NULL) {
		g_kernel_vmode = *(const uint32_t *)arg;
		return 0;
	}
	if (req == REDWOOD_AUDIO_SET_ROUTE && arg != NULL) {
		g_kernel_route = *(const uint32_t *)arg;
		return 0;
	}
	return 0;
}
int host_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
	(void)name; (void)oldp; (void)oldlenp; (void)newp; (void)newlen;
	errno = ENOENT;
	return -1;
}

static OSStatus mock_props_changed(AudioServerPlugInHostRef h, AudioObjectID o, UInt32 n, const AudioObjectPropertyAddress *a) {
	(void)h; (void)o; (void)n; (void)a; return 0;
}
static const AudioServerPlugInHostInterface g_host_if = { mock_props_changed, NULL, NULL, NULL, NULL };

static UInt32 get_u32(AudioServerPlugInDriverRef drv, AudioObjectID obj, UInt32 sel, UInt32 scope) {
	AudioObjectPropertyAddress a = { sel, scope, 0 };
	UInt32 val = 0, sz = 0;
	assert((*drv)->GetPropertyData(drv, obj, 0, &a, 0, NULL, sizeof(val), &sz, &val) == 0);
	assert(sz == sizeof(val));
	return val;
}

int
main(void)
{
	AudioServerPlugInDriverRef drv = redwood_audio_test_driver();
	redwood_audio_test_reset();
	assert((*drv)->Initialize(drv, &g_host_if) == 0);

	/* Start Speaker IO -> forces 1 immediate access() poll */
	g_usbc_access_calls = 0u;
	assert((*drv)->StartIO(drv, OBJ_SPEAKER, 1) == 0);
	assert(g_usbc_access_calls == 1u);

	/* 100 rapid GetZeroTimeStamp() calls over 50 ms (step = 0.5 ms = 9600 ticks):
	 * P2-2 MUST throttle access("/dev/redwood-usbaudio") to 0 extra calls within 100 ms! */
	uint32_t before = g_usbc_access_calls;
	for (int i = 0; i < 100; i++) {
		Float64 st = 0.0;
		UInt64 ht = 0, seed = 0;
		g_now_ticks += 9600ULL; /* +0.5 ms */
		assert((*drv)->GetZeroTimeStamp(drv, OBJ_SPEAKER, 1, &st, &ht, &seed) == 0);
	}
	assert(g_usbc_access_calls - before == 0u);

	/* Advance 120 ms (> 100 ms throttle window) with USB-C plugged -> exactly +1 poll, route -> USBC (4) */
	g_usbc_present = true;
	g_now_ticks += 2304000ULL; /* +120 ms @ 19.2 MHz */
	{
		Float64 st = 0.0;
		UInt64 ht = 0, seed = 0;
		assert((*drv)->GetZeroTimeStamp(drv, OBJ_SPEAKER, 1, &st, &ht, &seed) == 0);
	}
	assert(g_usbc_access_calls == before + 1u);
	assert(redwood_audio_test_get_route() == 4u && g_kernel_route == 4u);

	/* Immediate unplug + StartIO(Codec) forces 0 ms refresh (even with 0 ticks elapsed!) */
	g_usbc_present = false;
	uint32_t pre_start = g_usbc_access_calls;
	assert((*drv)->StartIO(drv, OBJ_CODEC, 1) == 0);
	assert(g_usbc_access_calls == pre_start + 1u);
	assert(redwood_audio_test_get_route() == 0u && g_kernel_vmode == 1u);

	/* Verify v22 aligned voice latencies & normal mic latency lock */
	UInt32 out_lat = get_u32(drv, OBJ_SPEAKER, 'ltnc', 'outp') + get_u32(drv, OBJ_SPEAKER_OUT, 'ltnc', 'glob');
	UInt32 in_lat  = get_u32(drv, OBJ_CODEC,   'ltnc', 'inpt') + get_u32(drv, OBJ_CODEC_IN,    'ltnc', 'glob');
	UInt32 rcv_lat = get_u32(drv, OBJ_RECEIVER,'ltnc', 'outp') + get_u32(drv, OBJ_RECEIVER_OUT,'ltnc', 'glob');
	assert(out_lat == 3360u && in_lat == 1440u && rcv_lat == 3360u);
	assert(get_u32(drv, OBJ_SPEAKER, 'saft', 'outp') == 480u);
	assert(get_u32(drv, OBJ_CODEC,   'saft', 'inpt') == 480u);

	assert((*drv)->StopIO(drv, OBJ_CODEC, 1) == 0);
	assert((*drv)->StopIO(drv, OBJ_SPEAKER, 1) == 0);
	assert(get_u32(drv, OBJ_CODEC, 'ltnc', 'inpt') == 1920u);
	assert(get_u32(drv, OBJ_CODEC_IN, 'ltnc', 'glob') == 480u); /* LOCKED 480u normal A/V sync */

	redwood_audio_test_reset();
	printf("[PASS] HAL P2-2 USB-C access() throttling (100 calls -> 0 extra syscalls in 50ms, forced on StartIO/StopIO) & latencies\n");
	printf("ALL_PLUGIN_IDLE_TESTS_PASS\n");
	return 0;
}
"""


MRING_CONCURRENCY_C = r"""
#include <assert.h>
#include <pthread.h>
#include <sched.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MRING_FRAMES 16384u
#define CHUNK_FRAMES 256u

static pthread_mutex_t mring_lock = PTHREAD_MUTEX_INITIALIZER;
static int16_t mring[MRING_FRAMES * 2u];
static volatile uint64_t mring_write = 0;
static uint64_t mring_read = 0;
static uint64_t mring_skipped = 0;
static uint64_t mring_dry = 0;
static uint32_t mring_epoch = 1u;
static bool mring_primed = false;
static volatile bool g_stop = false;
static uint64_t g_good_reads = 0;
static uint64_t g_epoch_aborts = 0;

static void *
writer_resetter_thread(void *arg)
{
	(void)arg;
	for (uint32_t iter = 0; iter < 2000u; iter++) {
		/* Publish 4 periods of frames under normal ring write ordering */
		for (int p = 0; p < 4; p++) {
			uint64_t w = __atomic_load_n(&mring_write, __ATOMIC_RELAXED);
			for (uint32_t f = 0; f < 480u; f++) {
				uint32_t idx = (uint32_t)((w + f) % MRING_FRAMES);
				mring[idx] = (int16_t)((iter + f) & 0x7fffu);
			}
			__atomic_store_n(&mring_write, w + 480u, __ATOMIC_RELEASE);
			if ((p & 1) == 0) {
				sched_yield();
			}
		}
		/* Simulate mic_ios_thread() mode reset under mring_lock + bump mring_epoch */
		pthread_mutex_lock(&mring_lock);
		__atomic_store_n(&mring_write, 0ULL, __ATOMIC_RELEASE);
		mring_read = 0ULL;
		mring_primed = false;
		mring_epoch++;
		pthread_mutex_unlock(&mring_lock);
	}
	__atomic_store_n(&g_stop, true, __ATOMIC_RELEASE);
	return NULL;
}

static void *
reader_thread(void *arg)
{
	(void)arg;
	int16_t kbuf[CHUNK_FRAMES];
	while (!__atomic_load_n(&g_stop, __ATOMIC_ACQUIRE)) {
		uint64_t rpos = 0;
		uint32_t got = 0;
		uint32_t snap_epoch = 0;

		pthread_mutex_lock(&mring_lock);
		snap_epoch = mring_epoch;
		uint64_t w = __atomic_load_n(&mring_write, __ATOMIC_ACQUIRE);
		if (mring_read > w) {
			/* MUST NEVER happen under mring_lock + mring_epoch! */
			abort();
		}
		uint64_t avail = w - mring_read;
		if (!mring_primed && avail >= 960u) {
			mring_primed = true;
		}
		if (mring_primed && avail > 0u) {
			if (avail > 2880u) {
				mring_skipped += avail - 960u;
				mring_read = w - 960u;
				avail = 960u;
			}
			rpos = mring_read;
			got = (avail < CHUNK_FRAMES) ? (uint32_t)avail : CHUNK_FRAMES;
			for (uint32_t i = 0; i < got; i++) {
				kbuf[i] = mring[(rpos + i) % MRING_FRAMES];
			}
		} else {
			mring_dry++;
		}
		pthread_mutex_unlock(&mring_lock);

		/* Simulate uiomove() strictly OUTSIDE mring_lock (may block/preempt!) */
		if (got > 0u) {
			volatile int32_t sink = 0;
			for (uint32_t i = 0; i < got; i++) {
				sink += kbuf[i];
			}
			(void)sink;
			sched_yield();

			pthread_mutex_lock(&mring_lock);
			if (mring_epoch == snap_epoch) {
				mring_read = rpos + got;
				__atomic_add_fetch(&g_good_reads, 1ULL, __ATOMIC_RELAXED);
			} else {
				/* Reset happened while uiomove() was outside lock: do NOT clobber reset! */
				__atomic_add_fetch(&g_epoch_aborts, 1ULL, __ATOMIC_RELAXED);
			}
			pthread_mutex_unlock(&mring_lock);
		} else {
			sched_yield();
		}
	}
	return NULL;
}

int
main(void)
{
	pthread_t w, r1, r2;
	assert(pthread_create(&w, NULL, writer_resetter_thread, NULL) == 0);
	assert(pthread_create(&r1, NULL, reader_thread, NULL) == 0);
	assert(pthread_create(&r2, NULL, reader_thread, NULL) == 0);
	pthread_join(w, NULL);
	pthread_join(r1, NULL);
	pthread_join(r2, NULL);
	assert(mring_epoch == 2001u);
	assert(mring_read <= __atomic_load_n(&mring_write, __ATOMIC_ACQUIRE));
	printf("[PASS] mring_lock + mring_epoch 2000-reset concurrency stress (good_reads=%llu, epoch_aborts=%llu, 0 torn state)\n",
	    (unsigned long long)g_good_reads, (unsigned long long)g_epoch_aborts);
	printf("ALL_MRING_CONCURRENCY_PASS\n");
	return 0;
}
"""


def _find_clang() -> str:
    cc = shutil.which("clang-18") or shutil.which("clang") or shutil.which("gcc")
    assert cc is not None, "no host C compiler found"
    return cc


def check_pure_lf_and_invariants() -> None:
    print("[1/5] Checking pure LF (CR=0) & v22 audio/ADSP/hotd static invariants...")
    for p in (DAUDIO_C, ADSP_C, AUDIO_C, PLUGIN_C, HOTD_C, THIS_PY):
        assert p.is_file(), f"missing file: {p}"
        assert b"\r" not in p.read_bytes(), f"CR byte found in {p}"

    dau = DAUDIO_C.read_text(encoding="utf-8")
    adsp = ADSP_C.read_text(encoding="utf-8")
    aud = AUDIO_C.read_text(encoding="utf-8")
    plg = PLUGIN_C.read_text(encoding="utf-8")
    hotd = HOTD_C.read_text(encoding="utf-8")

    # 1. hotd.c: all 4 VoLTE/VPIO DSC libraries added to patch_audio_haptic_timebase()
    for lib in (
        "/System/Library/Frameworks/AudioToolbox.framework/libEmbeddedSystemAUs.dylib",
        "/System/Library/Frameworks/AudioToolbox.framework/libAudioDSP.dylib",
        "/System/Library/PrivateFrameworks/VoiceProcessor.framework/VoiceProcessor",
        "/usr/lib/libAudioDSPCore.dylib",
    ):
        assert lib in hotd, f"missing VoLTE/VPIO DSC library in hotd.c: {lib}"

    # 2. hakios_dada_audio.c: VoLTE ring geometry, feeder park, amp watcher 200ms, WCD9395 retry, mring_lock
    for tok in (
        "#define VOICE_RING_PREFILL      1920u",
        "#define VOICE_RING_MOST         4800u",
        "#define VOICE_PREFILL_FLUSH_MS  30u",
        "#define VOICE_MRING_KEEP        960u",
        "#define VOICE_MRING_MOST        2880u",
        "hakios_dada_play_ring_plan(",
        "hakios_dada_feeder_can_park(",
        "hakios_dada_amp_watcher_sleep_ms(",
        "wait_done_or_kick(",
        "feeder_can_park_now(",
        "dadaaudio_idle",
        "hakios_dada_audio_notify_volume(",
        "swr_drain_rd_fifo(",
        "swr_read_retry(",
        "LCK_SPIN_DECLARE(mring_lock",
        "mring_epoch",
        "parks=%u parked=%u",
        "hakios_dada_feeder_can_park_w21(",
        "hakios_dada_feeder_send_retry_plan(",
        "hakios_dada_underrun_conceal(",
        "hakios_dada_underrun_recover_fadein(",
        "hakios_dada_mic_idle_wait_ms(",
        "hakios_dada_should_log_runtime_event_w22(",
        "hakios_dada_dsp_can_bypass_idle_w23(",
        "hakios_dada_mic_idle_wait_ms_w23(",
        "hakios_dada_amp_watcher_sleep_ms_w23(",
        "ADSP audio graphs ready (48 kHz stereo;",
        "AW88261 amplifiers ON",
    ):
        assert tok in dau, f"missing {tok} in hakios_dada_audio.c"

    # Verify feeder() idle park NEVER sends OP_GRAPH_STOP (keeps MI2S BCLK alive for AW88261 PLL)
    park_fn_m = re.search(r"static void\nfeeder\(void\)\s*\{.*?\n\}", dau, flags=re.S)
    assert park_fn_m is not None, "feeder() not found"
    assert "OP_GRAPH_STOP" not in park_fn_m.group(0), "feeder() park MUST NOT send OP_GRAPH_STOP!"
    assert "hakios_dada_feeder_park_wait_ms(" in park_fn_m.group(0)

    # Wave-18: nx_amp_watcher_thread() must contain exactly ONE external-route depop gate (no volume swallow)
    watch_m = re.search(r"static void\nnx_amp_watcher_thread\(.*?\n\}", dau, flags=re.S)
    assert watch_m is not None, "nx_amp_watcher_thread() not found"
    assert watch_m.group(0).count("!rp.local_amp_allowed && hakios_dada_amp_watcher_should_wait_depop(") == 1, (
        "nx_amp_watcher_thread must have exactly one external-route depop wait gate"
    )

    # Verify uiomove() is strictly OUTSIDE mring_lock in mic_dev_read()
    mread_m = re.search(r"mic_dev_read\(.*?\n\}", dau, flags=re.S)
    assert mread_m is not None, "mic_dev_read() not found"
    mread_body = mread_m.group(0)
    idx_unlock = mread_body.index("lck_spin_unlock(&mring_lock);")
    idx_uio = mread_body.index("uiomove(")
    assert idx_unlock < idx_uio, "uiomove() must occur strictly AFTER lck_spin_unlock(&mring_lock)!"

    # 3. redwood_adsp.c: adaptive link_thread sleep, race-free wake, sync RPC waiters, only_play_done, Wave-18 log quiet
    for tok in (
        "redwood_adsp_link_wait_us(",
        "adsp_link_sleep_us(",
        "adsp_link_wake(",
        "apr_sync_waiters",
        "0x05001004u",
        "0x0400100au",
        "idle_loops = 0;",
        "glink.trace = 0;",
        "if (doorbell.said < 2)",
        "if (gpr_in <= 2)",
        "if (apr_in <= 2)",
        "THE AUDIO DSP SAYS IT IS UP",
        "NO ROOM IN OUR QUEUE",
        "NO ANSWER to all of",
        "THE AUDIO DSP'S LAST WORDS",
        "redwood_adsp_link_wait_us_w21(",
        "redwood_adsp_rpmh_should_log_w21(",
        "RPMH_ARC_LOG_FIRST_W21",
        "apr_answer_seq",
        "apr_wait_for_answer(",
        "thread_wakeup((event_t)&apr_answer);",
        "redwood_adsp_console_should_log_w22(",
        "redwood_adsp_battmgr_should_log_w22(",
        "quiet = true;",
        "adsp: battmgr: ready (",
    ):
        assert tok in adsp, f"missing {tok} in redwood_adsp.c"
    assert "glink.trace = 60;" not in adsp, "ADSP glink.trace=60 spam must stay suppressed"
    assert "while (!apr_answer.there && now_us()" not in adsp, "Wave-21: APR/GPR RPC wait must use event-driven apr_wait_for_answer()"

    # 4. redwood_audio.c: weak hook notify_volume called after unlocking audio_lock
    assert "hakios_dada_audio_notify_volume(" in aud
    assert "__attribute__((weak))" in aud

    # 5. audio_plugin.c: aligned voice latencies + P2-2 cached USB-C poll + normal 480u lock
    for tok in (
        "#define TIMESTAMP_PERIOD        1920",
        "#define LATENCY_MIC_STR_NORMAL  480u",
        "#define LATENCY_SPK_STR_VOICE   1920u",
        "#define LATENCY_MIC_DEV_VOICE   960u",
        "#define SAFETY_OFFSET_VOICE     480u",
        "usbc_audio_present_cached = usbc_audio_present();",
        "sync_voice_mode_locked(false);",
        "sync_voice_mode_locked(true);",
        "redwood_audio_ref_should_read_w22(",
        "redwood_audio_ts_catchup_w22(",
    ):
        assert tok in plg, f"missing {tok} in audio_plugin.c"

    # Ensure usbc_audio_present_cached is refreshed BEFORE sysctlbyname early return in poll_bt_audio_link_locked
    poll_m = re.search(r"poll_bt_audio_link_locked\(bool force\)\s*\{.*?\n\}", plg, flags=re.S)
    assert poll_m is not None
    poll_body = poll_m.group(0)
    assert poll_body.index("usbc_audio_present_cached = usbc_audio_present();") < poll_body.index("sysctlbyname(")

    for name, txt in (("hakios_dada_audio.c", dau), ("redwood_adsp.c", adsp), ("redwood_audio.c", aud), ("audio_plugin.c", plg), ("hotd.c", hotd)):
        assert "redwood_ufs_write" not in txt, f"{name}: forbidden UFS write!"

    print("  PASS: all 6 deliverables pure LF (CR=0) and all v22 safety/structural invariants verified")


def run_daudio_adsp_asan_tests() -> None:
    print("[2/5] Compiling & running hakios_dada_audio.c + redwood_adsp.c ASan+LSan+UBSan tests...")
    cc = _find_clang()
    with tempfile.TemporaryDirectory(prefix="v22_dau_adsp_") as td:
        td_p = Path(td)
        harness = td_p / "dau_adsp_test.c"
        exe = td_p / "dau_adsp_test"
        harness.write_text(DAUDIO_ADSP_HARNESS_C, encoding="utf-8")
        cmd = [
            cc, "-std=c11", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            "-DHAKIOS_DAUDIO_HOST_TEST=1",
            "-DHAKIOS_ADSP_LINK_HOST_TEST=1",
            str(DAUDIO_C), str(ADSP_C), str(harness), "-o", str(exe),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"daudio+adsp host build failed:\n{res.stdout}\n{res.stderr}")
        env = dict(os.environ)
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        res = subprocess.run([str(exe)], capture_output=True, text=True, env=env)
        if res.returncode != 0 or "ALL_DAUDIO_ADSP_IDLE_TESTS_PASS" not in res.stdout:
            raise RuntimeError(f"daudio+adsp host tests failed:\n{res.stdout}\n{res.stderr}")
        for ln in res.stdout.strip().splitlines():
            print(f"  {ln}")


def run_plugin_idle_asan_tests() -> None:
    print("[3/5] Compiling & running userland/audio_plugin.c P2-2 throttle & latency ASan+LSan+UBSan tests...")
    cc = _find_clang()
    with tempfile.TemporaryDirectory(prefix="v22_plg_idle_") as td:
        td_p = Path(td)
        (td_p / "audio_plugin_host_shim.h").write_text(PLUGIN_SHIM_H, encoding="utf-8")
        harness = td_p / "plg_idle_test.c"
        exe = td_p / "plg_idle_test"
        harness.write_text(PLUGIN_HARNESS_C, encoding="utf-8")
        cmd = [
            cc, "-std=gnu11", "-O1", "-g", "-pthread",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror", "-Wno-multichar",
            "-DHAKIOS_AUDIO_PLUGIN_HOST_TEST=1",
            f"-I{td_p}", str(PLUGIN_C), str(harness), "-lm", "-o", str(exe),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"plugin idle host build failed:\n{res.stdout}\n{res.stderr}")
        env = dict(os.environ)
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        res = subprocess.run([str(exe)], capture_output=True, text=True, env=env)
        if res.returncode != 0 or "ALL_PLUGIN_IDLE_TESTS_PASS" not in res.stdout:
            raise RuntimeError(f"plugin idle host tests failed:\n{res.stdout}\n{res.stderr}")
        for ln in res.stdout.strip().splitlines():
            print(f"  {ln}")


def run_mring_concurrency_asan_tests() -> None:
    print("[4/5] Compiling & running mring_lock + mring_epoch 2,000-reset multithreaded ASan+UBSan stress...")
    cc = _find_clang()
    with tempfile.TemporaryDirectory(prefix="v22_mring_") as td:
        td_p = Path(td)
        src = td_p / "mring_stress.c"
        exe = td_p / "mring_stress"
        src.write_text(MRING_CONCURRENCY_C, encoding="utf-8")
        cmd = [
            cc, "-std=gnu11", "-O1", "-g", "-pthread",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            str(src), "-o", str(exe),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"mring stress build failed:\n{res.stdout}\n{res.stderr}")
        env = dict(os.environ)
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        res = subprocess.run([str(exe)], capture_output=True, text=True, env=env)
        if res.returncode != 0 or "ALL_MRING_CONCURRENCY_PASS" not in res.stdout:
            raise RuntimeError(f"mring stress test failed:\n{res.stdout}\n{res.stderr}")
        for ln in res.stdout.strip().splitlines():
            print(f"  {ln}")


def run_xnu_and_ios_arm64e_compile() -> None:
    print("[5/5] Running real XNU-12377 arm64e (redwood_adsp/hakios_dada_audio/redwood_audio) & iOS SDK (hotd/audio_plugin) compiles...")
    bsd_dir = XNU_OBJ / "bsd/DEVELOPMENT"
    c_json = bsd_dir / "hakios_dada_audio.o.json"
    if not c_json.is_file():
        c_json = bsd_dir / "hakios_nx789j_modem.o.json"
    assert c_json.is_file(), f"XNU BSD compile record not found under {bsd_dir}"

    llvm_objdump = shutil.which("llvm-objdump-18") or shutil.which("llvm-objdump") or "llvm-objdump"
    llvm_nm = shutil.which("llvm-nm-18") or shutil.which("llvm-nm") or "llvm-nm"
    mk_bin = XNU_OBJ / "mach.development.bcm2837"
    mk_syms: set[str] = set()
    if mk_bin.is_file():
        nm_mk = subprocess.run([llvm_nm, "--defined-only", str(mk_bin)], capture_output=True, text=True, check=True).stdout
        for ln in nm_mk.splitlines():
            parts = ln.split()
            if len(parts) >= 3:
                mk_syms.add(parts[2])

    added_bsd = str(REPO / "patches/xnu-12377/added/bsd")
    added_dev = str(REPO / "patches/xnu-12377/added/bsd/dev")
    added_sys = str(REPO / "patches/xnu-12377/added/bsd/sys")

    def build_cmd(rec_path: Path, src_path: Path, out_obj: Path | None, syntax_only: bool) -> tuple[list[str], str]:
        entry = json.loads(rec_path.read_text(encoding="utf-8").strip().rstrip(","))
        orig_args = entry["arguments"]
        cwd = entry["directory"]
        cmd: list[str] = []
        i = 0
        added_inc = False
        while i < len(orig_args):
            a = orig_args[i]
            if a == "-o" and i + 1 < len(orig_args):
                if not syntax_only and out_obj is not None:
                    cmd.extend(["-o", str(out_obj)])
                i += 1
            elif a == "-c" and syntax_only:
                cmd.append("-fsyntax-only")
            elif a == "-MF" and i + 1 < len(orig_args):
                i += 1
            elif a in ("-MMD", "-MD", "-MP"):
                pass
            elif a.endswith(".c") and not a.startswith("-"):
                cmd.append(str(src_path))
            elif a.startswith("--ld-path=") or a.startswith("-flto"):
                pass
            elif a == "-w":
                cmd.extend(["-Wall", "-Wextra", "-Werror", "-Wframe-larger-than=2048", "-fno-lto"])
                if src_path.name == "redwood_adsp.c":
                    cmd.extend(["-Wno-missing-field-initializers", "-Wno-unused-but-set-global"])
            elif a == "-I" and i + 1 < len(orig_args) and not added_inc and orig_args[i + 1].endswith("/xnu-12377/bsd"):
                cmd.extend(["-I", added_bsd, "-I", added_dev, "-I", orig_args[i + 1]])
                added_inc = True
                i += 1
            else:
                cmd.append(a)
            i += 1
        if not added_inc:
            cmd.extend(["-I", added_bsd, "-I", added_dev])
        if "-fno-lto" not in cmd:
            cmd.append("-fno-lto")
        return cmd, cwd

    def defined_syms(obj: Path) -> set[str]:
        out = subprocess.run([llvm_nm, "--defined-only", str(obj)], capture_output=True, text=True, check=True).stdout
        return {ln.split()[2] for ln in out.splitlines() if len(ln.split()) >= 3}

    def undef_syms(obj: Path) -> set[str]:
        out = subprocess.run([llvm_nm, "-u", str(obj)], capture_output=True, text=True, check=True).stdout
        return {ln.strip() for ln in out.splitlines() if ln.strip()}

    targets = [
        (bsd_dir / "redwood_adsp.o.json" if (bsd_dir / "redwood_adsp.o.json").is_file() else c_json, ADSP_C),
        (c_json, DAUDIO_C),
        (bsd_dir / "redwood_audio.o.json" if (bsd_dir / "redwood_audio.o.json").is_file() else c_json, AUDIO_C),
        (bsd_dir / "redwood_speaker.o.json" if (bsd_dir / "redwood_speaker.o.json").is_file() else c_json, SPEAKER_C),
        (bsd_dir / "redwood_bt.o.json" if (bsd_dir / "redwood_bt.o.json").is_file() else c_json, BT_C),
    ]

    with tempfile.TemporaryDirectory(prefix="v22_arm64e_") as td:
        td_p = Path(td)
        all_defs: set[str] = set(mk_syms)
        obj_undefs: list[tuple[str, set[str]]] = []

        for rec, src in targets:
            obj = td_p / (src.stem + ".o")
            cmd_s, cwd_c = build_cmd(rec, src, None, syntax_only=True)
            rs = subprocess.run(cmd_s, cwd=cwd_c, capture_output=True, text=True)
            if rs.returncode != 0:
                raise RuntimeError(f"XNU -fsyntax-only failed for {src.name}:\n{rs.stdout}\n{rs.stderr}")
            cmd_c, cwd_c = build_cmd(rec, src, obj, syntax_only=False)
            rc = subprocess.run(cmd_c, cwd=cwd_c, capture_output=True, text=True)
            if rc.returncode != 0:
                raise RuntimeError(f"XNU -c failed for {src.name}:\n{rc.stdout}\n{rc.stderr}")
            assert obj.is_file() and obj.stat().st_size > 1024
            dis = subprocess.run([llvm_objdump, "-d", str(obj)], capture_output=True, text=True, check=True).stdout
            fp_hits = re.findall(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b", dis)
            assert not fp_hits, f"{src.name} emitted FP_ARITH insns: {fp_hits[:5]}"
            u = undef_syms(obj)
            assert "___udivti3" not in u and "___umodti3" not in u, f"{src.name} referenced 128-bit div helper!"
            all_defs.update(defined_syms(obj))
            obj_undefs.append((obj.name, u))
            print(f"  [PASS] XNU arm64e {obj.name}: {obj.stat().st_size} B, 0 err/warn, FP_ARITH=0, frame<=2048 B")

        if mk_syms:
            missing: list[str] = []
            for name, u in obj_undefs:
                for sym in sorted(u):
                    if sym not in all_defs:
                        missing.append(f"{name}:{sym}")
            assert not missing, f"unresolved kernel symbols: {missing}"
            total_u = sum(len(u) for _, u in obj_undefs)
            print(f"  [PASS] 100% 5-obj cross-TU + mach.development.bcm2837 symbol closure ({total_u}/{total_u} syms closed)")

        xnu_clang_candidates = [
            Path(shutil.which("xnu-clang")) if shutil.which("xnu-clang") else None,
            XNU_BASE / "host-bin/xnu-clang",
            Path("/root/hakios-nx789j/host-bin/xnu-clang"),
            Path("/opt/unixnu-linux/CommandLineTools/usr/bin/xnu-clang"),
        ]
        xnu_clang = next((p for p in xnu_clang_candidates if p is not None and p.is_file()), None)
        sdk_candidates = [
            XNU_BASE / "sdk/iPhoneOS.sdk",
            Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk"),
            Path("/opt/unixnu-linux/SDKs/iPhoneOS.sdk"),
        ]
        ios_sdk = next((p for p in sdk_candidates if p.is_dir()), None)
        assert xnu_clang is not None, "xnu-clang not found on build host"
        assert ios_sdk is not None, "iPhoneOS.sdk not found on build host"

        hotd_bin = td_p / "hotd"
        hotd_cmd = [
            str(xnu_clang), "-arch", "arm64e", "-isysroot", str(ios_sdk),
            "-Os", "-Wall", "-Wextra", "-Werror",
            f"-I{added_sys}",
            "-o", str(hotd_bin), str(HOTD_C),
        ]
        res = subprocess.run(hotd_cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"iOS arm64e hotd.c build failed:\n{res.stdout}\n{res.stderr}")
        assert hotd_bin.is_file() and hotd_bin.stat().st_size > 0
        h_dig = hashlib.sha256(hotd_bin.read_bytes()).hexdigest()[:16]
        print(f"  [PASS] iOS arm64e hotd binary: {hotd_bin.stat().st_size} B, 0 err/warn, sha256={h_dig}..")

        bundle = td_p / "RedwoodAudio"
        plg_cmd = [
            str(xnu_clang), "-arch", "arm64e", "-isysroot", str(ios_sdk),
            "-O1", "-bundle", "-Wall", "-Wextra", "-Werror", "-Wno-four-char-constants",
            f"-I{added_sys}", "-framework", "CoreFoundation",
            "-o", str(bundle), str(PLUGIN_C),
        ]
        res = subprocess.run(plg_cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"iOS arm64e audio_plugin.c build failed:\n{res.stdout}\n{res.stderr}")
        nsym = subprocess.run([llvm_nm, "-gU", str(bundle)], capture_output=True, text=True, check=True)
        assert "_RedwoodAudio_Create" in nsym.stdout
        p_dig = hashlib.sha256(bundle.read_bytes()).hexdigest()[:16]
        print(f"  [PASS] iOS arm64e RedwoodAudio bundle: {bundle.stat().st_size} B, 0 err/warn, sha256={p_dig}..")


def main() -> None:
    check_pure_lf_and_invariants()
    run_daudio_adsp_asan_tests()
    run_plugin_idle_asan_tests()
    run_mring_concurrency_asan_tests()
    run_xnu_and_ios_arm64e_compile()
    print("\nALL_V22_AUDIO_ADSP_IDLE_GATES_PASS (5/5)")


if __name__ == "__main__":
    main()
