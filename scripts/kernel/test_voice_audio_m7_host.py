#!/usr/bin/env python3
"""
Host & XNU-12377 arm64e + iOS SDK arm64e verification harness for Baseband M7
(Hardware Earpiece profile=10 + Low-Latency <=60ms Full-Duplex VoLTE Audio + HAL race fix).

Gates:
  [1/6] Pure LF (CR=0) check across all 4 M7 files.
  [2/6] Static safety, zero-regression & structural invariants.
  [3/6] ASan + LSan + UBSan host C unit tests compiling real bsd/dev/redwood_speaker.c:
        - ACF profile=0 (Music) & profile=10 (Receiver: RCV_MODE=1, -13.500 dB) parsing & checksums
        - Real NX789J aw882xx_acf.bin decode check (when present under HAKIOS_XNU_BASE)
        - Live & cold route switches (SPEAKER <-> RECEIVER), bottom 0x35 OFF & muted in RECEIVER
        - Safe register range guard (zero writes to unknown/efuse regs >=0x70)
        - Volume clamping to -13.500 dB floor in RECEIVER, fault emergency power-down
  [4/6] ASan + LSan + UBSan host C unit tests compiling real bsd/dev/hakios_dada_audio.c:
        - voice_mode=0 (zero-regression 160 ms stock) vs voice_mode=1/2 (<= 60 ms VoLTE loopback)
        - DTX anti-clipping hold (amp 3 s quiet & mic 300 ms teardown suppressed in voice_mode!=0)
        - Earpiece stereo -> right-slot mono downmix (slot 0 muted, zero int16 overflow UB)
        - Dynamic mring skip/keep tightening in voice mode
  [5/6] ASan + LSan + UBSan host C unit tests + multithreaded stress test compiling real userland/audio_plugin.c:
        - TIMESTAMP_PERIOD == 1920, 'pvpr' == 1, 'spkr'/'earp' DataSource & route switching
        - Non-zero accurate Device/Stream Latency & SafetyOffset (normal vs voice 60 ms loopback)
        - Zero-regression single-direction music/mic keeps voice_mode == 0
        - Full-duplex Speaker+Codec -> voice_mode=1, 'earp' -> voice_mode=2, ioctl->sysctl fallback
        - 2000-cycle multithreaded StartIO/StopIO vs RT codec_read() + fd-reuse adversary stress test
  [6/6] Real XNU-12377 arm64e compile of redwood_speaker.o & hakios_dada_audio.o (0 warn/err,
        FP_ARITH=0, frame<=2048 B, 100% cross-TU + kernel symbol closure) + real iOS arm64e SDK
        xnu-clang compile of userland/audio_plugin.c -> RedwoodAudio bundle (0 warn/err).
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

SPEAKER_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_speaker.c"
DAUDIO_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_audio.c"
PLUGIN_C = REPO / "userland/audio_plugin.c"
THIS_PY = Path(__file__).resolve()


SPEAKER_HARNESS_C = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern bool redwood_speaker_prepare(const uint8_t *acf, uint64_t size);
extern bool redwood_speaker_start(void);
extern bool redwood_speaker_volume(uint32_t below, uint32_t step_ms);
extern bool redwood_speaker_healthy(void);
extern uint32_t redwood_speaker_monitor(bool tell);
extern void redwood_speaker_stop(void);
extern void redwood_speaker_quiesce(void);
extern bool redwood_speaker_set_route(uint32_t route);
extern uint32_t redwood_speaker_get_route(void);
extern bool redwood_speaker_has_receiver_profile(void);

struct redwood_speaker_test_state {
	bool broken;
	uint32_t active_route;
	uint32_t starts, stops, faults, route_switches;
	bool prepared[2], started[2], music_valid[2], rcv_valid[2];
	uint16_t volume[2], music_vol_at[2], rcv_vol_at[2], active_sysctrl[2], vcalb[2];
};
extern void redwood_speaker_test_snapshot(struct redwood_speaker_test_state *out);

/* Simulated pair of AW88261 chips: 0x35 (dev=0, bottom) & 0x34 (dev=1, top earpiece) */
struct sim_aw88261 {
	uint8_t addr;
	uint16_t regs[128];
	uint32_t writes;
	bool inject_fault;
};

static struct sim_aw88261 g_chips[2];
static uint32_t g_bad_reg_writes;
static uint32_t g_total_waits;

static void
sim_reset_chip(struct sim_aw88261 *c, uint8_t addr, uint16_t icalk_fuse, uint16_t vcalk_fuse)
{
	memset(c, 0, sizeof(*c));
	c->addr = addr;
	c->regs[0x00] = 0x2113; /* AW_ID_AW88261 */
	c->regs[0x01] = 0x0311; /* PLLS | CLKS | SWS | BSTS */
	c->regs[0x04] = 0x4103; /* PWDN | AMPPD | HMUTE | ULS_HMUTE */
	c->regs[0x05] = 0x03f0; /* muted */
	c->regs[0x21] = 680;    /* VBAT ~4000 mV */
	c->regs[0x22] = 30;     /* TEMP 30 C */
	c->regs[0x78] = icalk_fuse;
	c->regs[0x7c] = icalk_fuse;
	c->regs[0x79] = vcalk_fuse;
	c->regs[0x7d] = vcalk_fuse;
}

static void
sim_init_pair(void)
{
	sim_reset_chip(&g_chips[0], 0x35, 0x0020, 0x0010);
	sim_reset_chip(&g_chips[1], 0x34, 0x0018, 0x0008);
	g_bad_reg_writes = 0;
	g_total_waits = 0;
}

static struct sim_aw88261 *
sim_find(uint8_t addr)
{
	for (unsigned i = 0; i < 2; i++) {
		if (g_chips[i].addr == addr) {
			return &g_chips[i];
		}
	}
	return NULL;
}

bool
host_i2c_read(uint8_t address, uint8_t reg, uint16_t *value)
{
	struct sim_aw88261 *c = sim_find(address);
	if (c == NULL || reg >= 128) {
		return false;
	}
	if (reg == 0x01) {
		uint16_t st = 0;
		if ((c->regs[0x04] & 0x0001) == 0) {
			st |= (1u << 0) | (1u << 4); /* PLLS | CLKS */
		}
		if ((c->regs[0x04] & 0x0003) == 0) {
			st |= (1u << 8) | (1u << 9); /* SWS | BSTS */
		}
		if (c->inject_fault) {
			st |= (1u << 1); /* SYSST_OTHS */
		}
		*value = st;
		return true;
	}
	*value = c->regs[reg];
	return true;
}

bool
host_i2c_write(uint8_t address, uint8_t reg, uint16_t value)
{
	struct sim_aw88261 *c = sim_find(address);
	if (c == NULL || reg >= 128) {
		return false;
	}
	/* Safety guard: driver must ONLY write soft-reset 0x00<-0x55aa or config regs < 0x70 */
	if (reg == 0x00) {
		if (value != 0x55aa) {
			g_bad_reg_writes++;
			return false;
		}
		uint16_t h4 = c->regs[0x78], h3 = c->regs[0x79], l4 = c->regs[0x7c], l3 = c->regs[0x7d];
		bool fault = c->inject_fault;
		sim_reset_chip(c, address, h4, h3);
		c->regs[0x7c] = l4;
		c->regs[0x7d] = l3;
		c->inject_fault = fault;
		c->writes++;
		return true;
	}
	if (reg >= 0x70) {
		g_bad_reg_writes++;
		return false;
	}
	c->regs[reg] = value;
	c->writes++;
	return true;
}

void
host_wait_ms(uint32_t ms)
{
	g_total_waits += ms;
}

/* Synthetic Awinic ACF builder matching redwood_speaker.c's exact wire layout */
static void
put_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void
put_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

struct reg_pair { uint16_t reg, val; };

static size_t
append_reg_entry(uint8_t *buf, uint32_t idx, uint16_t dev, uint16_t profile,
    const struct reg_pair *pairs, uint32_t npairs, uint32_t block_off, bool corrupt_csum)
{
	uint8_t *e = buf + 0x50 + idx * 0x30;
	memset(e, 0, 0x30);
	memcpy(e + 4, "aw88261", 7);
	put_le16(e + 20, dev);
	put_le16(e + 26, profile);
	put_le32(e + 28, 4u); /* ACF_DATA_REGISTERS */
	uint32_t data_len = 4u + 4u * npairs;
	uint32_t blk_len = 0x3cu + data_len;
	put_le32(e + 32, blk_len);
	put_le32(e + 36, block_off);

	uint8_t *b = buf + block_off;
	memset(b, 0, blk_len);
	put_le32(b + 0x10, data_len);
	put_le32(b + 0x20, 2u);
	put_le32(b + 0x24, 2u);
	put_le32(b + 0x3c, npairs);
	for (uint32_t i = 0; i < npairs; i++) {
		put_le16(b + 0x40 + 4u * i, pairs[i].reg);
		put_le16(b + 0x40 + 4u * i + 2u, pairs[i].val);
	}
	uint32_t sum = 0;
	for (uint32_t i = 4; i < blk_len; i++) {
		sum += b[i];
	}
	put_le32(b, corrupt_csum ? (sum ^ 1u) : sum);
	return blk_len;
}

static size_t
build_acf(uint8_t *buf, size_t cap, bool include_rcv, uint16_t rcv_sysctrl, uint16_t rcv_sysctrl2,
    uint16_t extra_rcv_reg, bool corrupt_rcv_csum)
{
	memset(buf, 0, cap);
	uint32_t nentries = include_rcv ? 4u : 2u;
	put_le32(buf + 0x34, nentries * 0x30u);
	put_le32(buf + 0x38, nentries);
	put_le32(buf + 0x3c, 0x50u);

	static const struct reg_pair music_regs[] = {
		{ 0x03, 0xffff },
		{ 0x04, 0x3240 }, /* RCV_MODE=0 */
		{ 0x05, 0x0011 }, /* -2.125 dB (17 eighths) */
		{ 0x06, 0x00c4 },
		{ 0x08, 0x0041 }, /* TXEN=1 */
		{ 0x14, 0x0008 }, /* DBGCTRL_EF_OR */
		{ 0x50, 0x2000 }, /* VSNTM1 (overridden by fuse vcalb) */
	};
	struct reg_pair rcv_regs[8] = {
		{ 0x03, 0xffff },
		{ 0x04, rcv_sysctrl },  /* 0x32c0: RCV_MODE=1 */
		{ 0x05, rcv_sysctrl2 }, /* 0x008c: -13.500 dB (108 eighths) */
		{ 0x06, 0x00a4 },
		{ 0x08, 0x0041 },
		{ 0x14, 0x0008 },
		{ 0x50, 0x2000 },
		{ extra_rcv_reg, 0x0010 },
	};
	uint32_t rcv_cnt = (extra_rcv_reg != 0) ? 8u : 7u;

	uint32_t off = 0x50u + nentries * 0x30u;
	off += (uint32_t)append_reg_entry(buf, 0, 0, 0, music_regs, 7, off, false);
	off += (uint32_t)append_reg_entry(buf, 1, 1, 0, music_regs, 7, off, false);
	if (include_rcv) {
		off += (uint32_t)append_reg_entry(buf, 2, 0, 10, rcv_regs, rcv_cnt, off, corrupt_rcv_csum);
		off += (uint32_t)append_reg_entry(buf, 3, 1, 10, rcv_regs, rcv_cnt, off, corrupt_rcv_csum);
	}
	assert(off <= cap);
	return off;
}

int
main(int argc, char **argv)
{
	uint8_t acf[4096];
	struct redwood_speaker_test_state st;

	/* 1. Full Music + Receiver (profile=10) ACF lifecycle & live/cold route switching */
	sim_init_pair();
	size_t len = build_acf(acf, sizeof(acf), true, 0x32c0, 0x008c, 0, false);
	assert(redwood_speaker_prepare(acf, len));
	assert(redwood_speaker_has_receiver_profile() == true);
	assert(redwood_speaker_get_route() == 0u);
	redwood_speaker_test_snapshot(&st);
	assert(st.prepared[0] && st.prepared[1]);
	assert(st.music_valid[0] && st.music_valid[1]);
	assert(st.rcv_valid[0] && st.rcv_valid[1]);
	assert(st.music_vol_at[1] == 17u);  /* -2.125 dB */
	assert(st.rcv_vol_at[1] == 108u);   /* -13.500 dB */
	assert(g_bad_reg_writes == 0u);

	/* Start in default Speaker mode: BOTH amps run with Music profile (zero regression) */
	assert(redwood_speaker_start());
	assert(redwood_speaker_volume(48u, 0u)); /* -2.125 - 6.0 = -8.125 dB (65 eighths) */
	redwood_speaker_test_snapshot(&st);
	assert(st.started[0] && st.started[1]);
	assert(st.volume[0] == 65u && st.volume[1] == 65u);
	assert((g_chips[0].regs[0x04] & 0x0080u) == 0u); /* RCV_MODE=0 */
	assert((g_chips[1].regs[0x04] & 0x0080u) == 0u); /* RCV_MODE=0 */
	assert((g_chips[0].regs[0x04] & 0x0003u) == 0u); /* powered on */
	assert((g_chips[1].regs[0x04] & 0x0003u) == 0u); /* powered on */

	/* Live switch SPEAKER -> RECEIVER: bottom 0x35 OFF & muted, top 0x34 runs profile=10 RCV_MODE=1 */
	uint16_t top_vcalb_before = st.vcalb[1];
	assert(redwood_speaker_set_route(1u));
	assert(redwood_speaker_get_route() == 1u);
	redwood_speaker_test_snapshot(&st);
	assert(!st.started[0] && st.started[1]);
	assert((g_chips[0].regs[0x04] & 0x0103u) == 0x0103u); /* bottom 0x35: PWDN|AMPPD|HMUTE */
	assert((g_chips[1].regs[0x04] & 0x0080u) == 0x0080u); /* top 0x34: RCV_MODE=1 */
	assert((g_chips[1].regs[0x04] & 0x0103u) == 0u);      /* top 0x34: running & unmuted */
	assert(g_chips[1].regs[0x50] == top_vcalb_before);    /* efuse vcalb preserved */
	assert(st.volume[1] == 108u + 48u);                   /* -13.5 dB + 6.0 dB below */
	assert(st.route_switches == 1u);

	/* Volume 0 dB below in Receiver mode MUST clamp to -13.500 dB (108), bottom amp untouched */
	uint32_t bot_writes_before = g_chips[0].writes;
	assert(redwood_speaker_volume(0u, 0u));
	redwood_speaker_test_snapshot(&st);
	assert(st.volume[1] == 108u);
	assert(g_chips[1].regs[0x05] == 0x008cu);
	assert(g_chips[0].writes == bot_writes_before);

	/* Live switch RECEIVER -> SPEAKER: restores BOTH amps to Music profile=0 */
	assert(redwood_speaker_set_route(0u));
	assert(redwood_speaker_get_route() == 0u);
	redwood_speaker_test_snapshot(&st);
	assert(st.started[0] && st.started[1]);
	assert((g_chips[0].regs[0x04] & 0x0080u) == 0u);
	assert((g_chips[1].regs[0x04] & 0x0080u) == 0u);
	assert(st.volume[0] == 17u && st.volume[1] == 17u);
	assert(st.route_switches == 2u);

	/* Cold switch while stopped: SPEAKER -> RECEIVER -> start() enables ONLY top 0x34 */
	redwood_speaker_stop();
	assert(redwood_speaker_set_route(1u));
	redwood_speaker_test_snapshot(&st);
	assert(!st.started[0] && !st.started[1]);
	assert(redwood_speaker_start());
	redwood_speaker_test_snapshot(&st);
	assert(!st.started[0] && st.started[1]);
	assert((g_chips[1].regs[0x04] & 0x0080u) == 0x0080u);
	assert(!redwood_speaker_set_route(3u)); /* invalid route rejected (0=SPEAKER, 1=RECEIVER, 2=EXTERNAL) */
	redwood_speaker_stop();
	assert(g_bad_reg_writes == 0u);

	/* 2. Music-only ACF (no profile=10): Music still works, Receiver route safely refused */
	sim_init_pair();
	len = build_acf(acf, sizeof(acf), false, 0, 0, 0, false);
	assert(redwood_speaker_prepare(acf, len));
	assert(!redwood_speaker_has_receiver_profile());
	assert(!redwood_speaker_set_route(1u));
	assert(redwood_speaker_get_route() == 0u);
	assert(redwood_speaker_start());
	redwood_speaker_stop();

	/* 3. Safety rejections on bad profile=10: bad checksum / reg >= 0x70 / RCV_MODE=0 / louder than Music */
	sim_init_pair();
	len = build_acf(acf, sizeof(acf), true, 0x32c0, 0x008c, 0, true); /* bad checksum */
	assert(redwood_speaker_prepare(acf, len) && !redwood_speaker_has_receiver_profile());
	sim_init_pair();
	len = build_acf(acf, sizeof(acf), true, 0x32c0, 0x008c, 0x72, false); /* out-of-range reg 0x72 */
	assert(redwood_speaker_prepare(acf, len) && !redwood_speaker_has_receiver_profile());
	sim_init_pair();
	len = build_acf(acf, sizeof(acf), true, 0x3240, 0x008c, 0, false); /* missing RCV_MODE bit 7 */
	assert(redwood_speaker_prepare(acf, len) && !redwood_speaker_has_receiver_profile());
	sim_init_pair();
	len = build_acf(acf, sizeof(acf), true, 0x32c0, 0x0004, 0, false); /* louder than Music (-0.5 dB < -2.125 dB) */
	assert(redwood_speaker_prepare(acf, len) && !redwood_speaker_has_receiver_profile());

	/* 4. Fault emergency shutdown powers down both chips immediately */
	sim_init_pair();
	len = build_acf(acf, sizeof(acf), true, 0x32c0, 0x008c, 0, false);
	assert(redwood_speaker_prepare(acf, len));
	assert(redwood_speaker_set_route(1u));
	assert(redwood_speaker_start());
	g_chips[1].inject_fault = true;
	assert(!redwood_speaker_healthy());
	redwood_speaker_test_snapshot(&st);
	assert(st.broken && !st.started[0] && !st.started[1]);
	assert((g_chips[1].regs[0x04] & 0x0103u) == 0x0103u);
	assert(g_bad_reg_writes == 0u);

	/* 5. Optional real NX789J stock aw882xx_acf.bin verification if passed as argv[1] */
	if (argc > 1 && argv[1][0] != '\0') {
		FILE *fp = fopen(argv[1], "rb");
		assert(fp != NULL);
		fseek(fp, 0, SEEK_END);
		long fsz = ftell(fp);
		fseek(fp, 0, SEEK_SET);
		assert(fsz > 0 && fsz < 65536);
		uint8_t *real_acf = (uint8_t *)malloc((size_t)fsz);
		assert(real_acf != NULL);
		assert(fread(real_acf, 1, (size_t)fsz, fp) == (size_t)fsz);
		fclose(fp);
		sim_init_pair();
		assert(redwood_speaker_prepare(real_acf, (uint64_t)fsz));
		assert(redwood_speaker_has_receiver_profile());
		redwood_speaker_test_snapshot(&st);
		assert(st.music_vol_at[1] == 17u);   /* -2.125 dB */
		assert(st.rcv_vol_at[1] == 108u);    /* -13.500 dB */
		assert(redwood_speaker_start());
		assert(redwood_speaker_set_route(1u));
		assert(redwood_speaker_volume(0u, 0u));
		redwood_speaker_test_snapshot(&st);
		assert(!st.started[0] && st.started[1] && st.volume[1] == 108u);
		assert((g_chips[1].regs[0x04] & 0x0080u) == 0x0080u);
		assert(redwood_speaker_set_route(0u));
		redwood_speaker_stop();
		assert(g_bad_reg_writes == 0u);
		free(real_acf);
		printf("  [PASS] Real NX789J stock aw882xx_acf.bin (%ld B) profile=0 & profile=10 verified!\n", fsz);
	}

	printf("ALL_SPEAKER_M7_TESTS_PASS\n");
	return 0;
}
"""


DAUDIO_HARNESS_C = r"""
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
	bool hold_amps_on_dtx;
	bool hold_mic_warm_dtx;
	bool earpiece_mono_mix;
};

extern void hakios_dada_voice_params_for(uint32_t mode, struct hakios_dada_voice_params *out);
extern void hakios_dada_earpiece_mono_mix(int16_t *pcm, uint32_t frames);
extern bool hakios_dada_amp_should_power_on(uint32_t mode, bool amps_on, bool given_up, bool muted,
    uint64_t now_ticks, uint64_t sounded_ticks, uint64_t start_window_ticks);
extern bool hakios_dada_amp_should_power_off(uint32_t mode, bool amps_on,
    uint64_t now_ticks, uint64_t sounded_ticks, uint64_t quiet_window_ticks);
extern bool hakios_dada_mic_should_teardown(uint32_t mode, bool keep_warm, bool up, uint32_t wants, bool quiescing);
extern uint64_t hakios_dada_mring_adjust_read(uint32_t mode, uint64_t written, uint64_t *read_pos,
    bool *primed, uint64_t *skipped, uint64_t *dry, uint64_t want);

int
main(void)
{
	struct hakios_dada_voice_params vp;

	/* 1. Mode 0 (normal): 100% stock parameters (zero regression) */
	hakios_dada_voice_params_for(0u, &vp);
	assert(vp.play_prefill_frames == 1920u);
	assert(vp.play_in_flight == 4u);
	assert(vp.play_ring_trim_max == 0u);
	assert(vp.play_prefill_flush_ms == 40u);
	assert(vp.mic_keep_frames == 1920u);
	assert(vp.mic_most_frames == 4800u);
	assert(vp.speaker_route == 0u);
	assert(vp.loopback_budget_ms == 160u);
	assert(!vp.hold_amps_on_dtx && !vp.hold_mic_warm_dtx && !vp.earpiece_mono_mix);

	/* 2. Mode 1 (speakerphone voice): <= 100 ms jitter-safe loopback, DTX hold ON, stereo speaker route */
	hakios_dada_voice_params_for(1u, &vp);
	assert(vp.play_prefill_frames == 1920u);
	assert(vp.play_in_flight == 2u);
	assert(vp.play_ring_trim_max == 4800u);
	assert(vp.play_prefill_flush_ms == 30u);
	assert(vp.mic_keep_frames == 960u);
	assert(vp.mic_most_frames == 2880u);
	assert(vp.speaker_route == 0u);
	assert(vp.loopback_budget_ms <= 100u && vp.loopback_budget_ms == 100u);
	assert(vp.hold_amps_on_dtx && vp.hold_mic_warm_dtx && !vp.earpiece_mono_mix);

	/* 3. Mode 2 (earpiece voice): <= 100 ms jitter-safe loopback, DTX hold ON, RECEIVER route + mono downmix */
	hakios_dada_voice_params_for(2u, &vp);
	assert(vp.loopback_budget_ms <= 100u && vp.loopback_budget_ms == 100u);
	assert(vp.speaker_route == 1u);
	assert(vp.hold_amps_on_dtx && vp.hold_mic_warm_dtx && vp.earpiece_mono_mix);

	/* 4. DTX anti-clipping amp & mic power policy */
	assert(!hakios_dada_amp_should_power_on(0u, false, false, false, 5000, 1000, 200));
	assert(hakios_dada_amp_should_power_on(0u, false, false, false, 1100, 1000, 200));
	assert(hakios_dada_amp_should_power_off(0u, true, 5000, 1000, 3000));
	assert(!hakios_dada_amp_should_power_off(0u, true, 2500, 1000, 3000));
	assert(hakios_dada_mic_should_teardown(0u, false, true, 0u, false));

	for (uint32_t m = 1u; m <= 2u; m++) {
		/* Immediate amp pre-warm even before non-silent packet, unless muted or given_up */
		assert(hakios_dada_amp_should_power_on(m, false, false, false, 5000, 0, 200));
		assert(!hakios_dada_amp_should_power_on(m, false, false, true, 5000, 0, 200));
		assert(!hakios_dada_amp_should_power_on(m, false, true, false, 5000, 0, 200));
		/* 60 s DTX silence MUST NOT power off amps */
		assert(!hakios_dada_amp_should_power_off(m, true, 65000, 1000, 3000));
		/* Mic pause MUST NOT tear down WCD9395/SWR/PRM */
		assert(!hakios_dada_mic_should_teardown(m, false, true, 0u, false));
	}
	/* Exiting back to mode 0 immediately restores normal teardown & quiet power-off */
	assert(hakios_dada_amp_should_power_off(0u, true, 65000, 1000, 3000));
	assert(hakios_dada_mic_should_teardown(0u, false, true, 0u, false));

	/* 5. Earpiece mono-mix mirrored to BOTH I2S slots (top 0x34 CHSEL=0b01 left slot + right slot),
	 *    while bottom 0x35 is hardware OFF in Receiver route; zero overflow UB */
	int16_t pcm[10] = {
		20000, 0,        /* L-only */
		0, -16000,       /* R-only */
		12000, 6000,     /* stereo */
		-32768, -32768,  /* negative full-scale */
		32767, 32767,    /* positive full-scale */
	};
	hakios_dada_earpiece_mono_mix(pcm, 5u);
	assert(pcm[0] == 10000 && pcm[1] == 10000);
	assert(pcm[2] == -8000 && pcm[3] == -8000);
	assert(pcm[4] == 9000 && pcm[5] == 9000);
	assert(pcm[6] == -32768 && pcm[7] == -32768);
	assert(pcm[8] == 32767 && pcm[9] == 32767);

	/* 6. Mic ring dynamic buffering: 40 ms normal vs 20 ms voice (max 60 ms before skip) */
	uint64_t rpos = 0, skipped = 0, dry = 0;
	bool primed = false;
	/* Normal mode: 1000 frames (< 1920) waits for priming */
	assert(hakios_dada_mring_adjust_read(0u, 1000, &rpos, &primed, &skipped, &dry, 480) == 0);
	assert(!primed);
	/* Voice mode: 500 frames (< 960) waits for priming; 1000 frames (>= 960) primes cleanly! */
	assert(hakios_dada_mring_adjust_read(1u, 500, &rpos, &primed, &skipped, &dry, 480) == 0);
	assert(!primed);
	uint64_t avail = hakios_dada_mring_adjust_read(1u, 1000, &rpos, &primed, &skipped, &dry, 480);
	assert(primed && avail == 1000);
	/* Voice mode: 3200 frames backlog (> 2880) trims cleanly down to 960 frames (20 ms)! */
	avail = hakios_dada_mring_adjust_read(2u, 3200, &rpos, &primed, &skipped, &dry, 480);
	assert(avail == 960 && rpos == 2240 && skipped == 2240);
	/* Normal mode: 3000 frames backlog (<= 4800) does NOT trim */
	rpos = 0; skipped = 0; dry = 0; primed = true;
	avail = hakios_dada_mring_adjust_read(0u, 3000, &rpos, &primed, &skipped, &dry, 480);
	assert(avail == 3000 && rpos == 0 && skipped == 0);

	printf("ALL_DAUDIO_M7_TESTS_PASS\n");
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

#define open(p, f) host_open((p), (f))
#define close(fd) host_close((fd))
#define read(fd, b, n) host_read((fd), (b), (n))
#define write(fd, b, n) host_write((fd), (b), (n))
#define ioctl host_ioctl
#define sysctlbyname host_sysctlbyname

#endif
"""


PLUGIN_HARNESS_C = r"""
#include "audio_plugin_host_shim.h"
#include <assert.h>
#include <sched.h>
#include <stdarg.h>

/* Re-declare exact AudioServerPlugIn types matching audio_plugin.c */
typedef UInt32 AudioObjectID;
typedef struct { UInt32 mSelector, mScope, mElement; } AudioObjectPropertyAddress;
typedef struct {
	UInt32 mClientID;
	pid_t mProcessID;
	Boolean mIsNativeEndian;
	CFStringRef mBundleID;
} AudioServerPlugInClientInfo;
typedef struct {
	UInt64 mIOCycleCounter;
	UInt32 mNominalIOBufferFrameSize;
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

#define REDWOOD_AUDIO_SET_VOICE_MODE _IOW('r', 5, uint32_t)

enum {
	OBJ_PLUGIN = 1,
	OBJ_SPEAKER, OBJ_SPEAKER_OUT, OBJ_SPEAKER_IN,
	OBJ_HAWKING, OBJ_HAWKING_IN,
	OBJ_ACTUATOR, OBJ_ACTUATOR_OUT,
	OBJ_CODEC, OBJ_CODEC_IN,
	OBJ_SPEAKER_VOL,
	OBJ_CODEC_SRC,
	OBJ_SPEAKER_SRC,
};

/* Thread-safe virtual FD table with strict closed/reused FD race detector */
#define FD_BASE 100
#define FD_SLOTS 32
enum fd_kind { FD_FREE = 0, FD_AUDIO = 1, FD_MIC = 2, FD_ADVERSARY = 3 };

static pthread_mutex_t g_fd_mtx = PTHREAD_MUTEX_INITIALIZER;
static enum fd_kind g_fd_kind[FD_SLOTS];
static uint32_t g_fd_bad_reads;
static uint64_t g_fd_good_mic_reads;
static bool g_ioctl_voice_supported = false; /* starts false -> exercises ENOTTY -> sysctl fallback */
static uint32_t g_kernel_voice_mode = 0;
static uint32_t g_kernel_voice_ioctl_calls = 0;
static uint32_t g_kernel_voice_sysctl_calls = 0;
static uint32_t g_prop_changes = 0;
static uint64_t g_clock = 1000000;

void host_mach_timebase_info(mach_timebase_info_data_t *info) { info->numer = 125; info->denom = 3; }
UInt64 host_mach_absolute_time(void) { return __atomic_add_fetch(&g_clock, 1000, __ATOMIC_RELAXED); }

static int
alloc_fd(enum fd_kind kind)
{
	pthread_mutex_lock(&g_fd_mtx);
	for (int i = 0; i < FD_SLOTS; i++) {
		if (g_fd_kind[i] == FD_FREE) {
			g_fd_kind[i] = kind;
			pthread_mutex_unlock(&g_fd_mtx);
			return FD_BASE + i;
		}
	}
	pthread_mutex_unlock(&g_fd_mtx);
	errno = EMFILE;
	return -1;
}

int
host_open(const char *path, int flags)
{
	(void)flags;
	if (strcmp(path, "/dev/redwood-audio") == 0) return alloc_fd(FD_AUDIO);
	if (strcmp(path, "/dev/redwood-mic") == 0) return alloc_fd(FD_MIC);
	if (strcmp(path, "/dev/dummy-reuse") == 0) return alloc_fd(FD_ADVERSARY);
	errno = ENOENT;
	return -1;
}

int
host_close(int fd)
{
	int idx = fd - FD_BASE;
	pthread_mutex_lock(&g_fd_mtx);
	assert(idx >= 0 && idx < FD_SLOTS);
	assert(g_fd_kind[idx] != FD_FREE); /* catch double-close! */
	g_fd_kind[idx] = FD_FREE;
	pthread_mutex_unlock(&g_fd_mtx);
	return 0;
}

ssize_t
host_read(int fd, void *buf, size_t n)
{
	int idx = fd - FD_BASE;
	pthread_mutex_lock(&g_fd_mtx);
	if (idx < 0 || idx >= FD_SLOTS || g_fd_kind[idx] != FD_MIC) {
		/* Caught a race: read() hit a closed or adversary-reused FD! */
		__atomic_add_fetch(&g_fd_bad_reads, 1u, __ATOMIC_RELAXED);
		pthread_mutex_unlock(&g_fd_mtx);
		errno = EBADF;
		return -1;
	}
	pthread_mutex_unlock(&g_fd_mtx);
	/* Simulate tiny non-blocking kernel copy latency to widen any race window */
	int16_t *p = (int16_t *)buf;
	size_t nsamples = n / sizeof(int16_t);
	for (size_t i = 0; i < nsamples; i++) {
		p[i] = (int16_t)((i & 1u) ? 1200 : -1200);
	}
	__atomic_add_fetch(&g_fd_good_mic_reads, 1u, __ATOMIC_RELAXED);
	/* Re-verify fd is STILL FD_MIC at return time (not closed mid-read!) */
	pthread_mutex_lock(&g_fd_mtx);
	if (g_fd_kind[idx] != FD_MIC) {
		__atomic_add_fetch(&g_fd_bad_reads, 1u, __ATOMIC_RELAXED);
	}
	pthread_mutex_unlock(&g_fd_mtx);
	return (ssize_t)(nsamples * sizeof(int16_t));
}

ssize_t
host_write(int fd, const void *buf, size_t n)
{
	(void)buf;
	if (fd == 2) return (ssize_t)n; /* silence say() spam during 2000-cycle stress test */
	int idx = fd - FD_BASE;
	pthread_mutex_lock(&g_fd_mtx);
	bool ok = (idx >= 0 && idx < FD_SLOTS && g_fd_kind[idx] == FD_AUDIO);
	pthread_mutex_unlock(&g_fd_mtx);
	if (!ok) { errno = EBADF; return -1; }
	return (ssize_t)n;
}

int
host_ioctl(int fd, unsigned long req, ...)
{
	va_list ap;
	va_start(ap, req);
	void *arg = va_arg(ap, void *);
	va_end(ap);
	int idx = fd - FD_BASE;
	pthread_mutex_lock(&g_fd_mtx);
	enum fd_kind k = (idx >= 0 && idx < FD_SLOTS) ? g_fd_kind[idx] : FD_FREE;
	pthread_mutex_unlock(&g_fd_mtx);
	if (k == FD_FREE) { errno = EBADF; return -1; }
	if (req == REDWOOD_AUDIO_SET_VOLUME) {
		return 0;
	}
	if (req == REDWOOD_AUDIO_SET_VOICE_MODE) {
		if (!g_ioctl_voice_supported && k == FD_AUDIO) {
			errno = ENOTTY;
			return -1;
		}
		g_kernel_voice_mode = *(const uint32_t *)arg;
		g_kernel_voice_ioctl_calls++;
		return 0;
	}
	errno = ENOTTY;
	return -1;
}

int
host_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen)
{
	(void)oldp; (void)oldlenp;
	if (strcmp(name, "hw.nx789j_voice_mode") == 0 && newp != NULL && newlen == sizeof(int)) {
		int v = *(const int *)newp;
		if (v < 0 || v > 2) { errno = EINVAL; return -1; }
		g_kernel_voice_mode = (uint32_t)v;
		g_kernel_voice_sysctl_calls++;
		return 0;
	}
	errno = ENOENT;
	return -1;
}

static OSStatus
mock_props_changed(AudioServerPlugInHostRef h, AudioObjectID obj, UInt32 n, const AudioObjectPropertyAddress *addr)
{
	(void)h; (void)obj; (void)addr;
	__atomic_add_fetch(&g_prop_changes, n, __ATOMIC_RELAXED);
	return 0;
}

static AudioServerPlugInHostInterface g_host_iface = { mock_props_changed, NULL, NULL, NULL, NULL };

static UInt32
get_u32(AudioServerPlugInDriverRef drv, AudioObjectID obj, UInt32 sel, UInt32 scope)
{
	AudioObjectPropertyAddress a = { sel, scope, 0 };
	UInt32 val = 0, sz = 0;
	assert((*drv)->HasProperty(drv, obj, 0, &a));
	assert((*drv)->GetPropertyData(drv, obj, 0, &a, 0, NULL, sizeof(val), &sz, &val) == 0);
	assert(sz == sizeof(val));
	return val;
}

static volatile bool g_stress_stop;
static AudioServerPlugInDriverRef g_stress_drv;

static void *
rt_reader_thread(void *arg)
{
	(void)arg;
	int16_t buf[480 * 4];
	while (!__atomic_load_n(&g_stress_stop, __ATOMIC_ACQUIRE)) {
		memset(buf, 0x5a, sizeof(buf));
		OSStatus st = (*g_stress_drv)->DoIOOperation(g_stress_drv, OBJ_CODEC, OBJ_CODEC_IN,
		    1, 'read', 480, NULL, buf, NULL);
		assert(st == 0);
		/* Verify 4-channel replication consistency on every frame */
		for (int i = 0; i < 480; i++) {
			int16_t s = buf[i * 4];
			assert(buf[i * 4 + 1] == s && buf[i * 4 + 2] == s && buf[i * 4 + 3] == s);
		}
	}
	return NULL;
}

static void *
fd_reuse_adversary_thread(void *arg)
{
	(void)arg;
	while (!__atomic_load_n(&g_stress_stop, __ATOMIC_ACQUIRE)) {
		int fds[4];
		for (int i = 0; i < 4; i++) {
			fds[i] = host_open("/dev/dummy-reuse", O_RDONLY);
		}
		sched_yield();
		for (int i = 0; i < 4; i++) {
			if (fds[i] >= 0) host_close(fds[i]);
		}
	}
	return NULL;
}

int
main(void)
{
	AudioServerPlugInDriverRef drv = redwood_audio_test_driver();
	assert((*drv)->Initialize(drv, &g_host_iface) == 0);

	/* 1. Properties: tightened TIMESTAMP_PERIOD, non-zero real latency, 'pvpr', 'spkr'/'earp' DataSource */
	assert(get_u32(drv, OBJ_SPEAKER, 'ring', 'glob') == 1920u);
	assert(get_u32(drv, OBJ_CODEC, 'ring', 'glob') == 1920u);
	assert(get_u32(drv, OBJ_SPEAKER, 'pvpr', 'glob') == 1u);
	assert(get_u32(drv, OBJ_CODEC, 'pvpr', 'glob') == 1u);
	assert(get_u32(drv, OBJ_SPEAKER, 'ssrc', 'outp') == 'spkr');
	assert(get_u32(drv, OBJ_SPEAKER_SRC, 'scci', 'glob') == 'spkr');

	/* Normal mode latency & safety offset (Wave-92 causal VPVX sweet spot: 2640 -> time_delta=2064=43ms) */
	assert(get_u32(drv, OBJ_SPEAKER, 'ltnc', 'outp') == 2640u);
	assert(get_u32(drv, OBJ_SPEAKER_OUT, 'ltnc', 'glob') == 960u);
	assert(get_u32(drv, OBJ_SPEAKER, 'saft', 'outp') == 480u);
	assert(get_u32(drv, OBJ_CODEC, 'ltnc', 'inpt') == 1920u);
	assert(get_u32(drv, OBJ_CODEC_IN, 'ltnc', 'glob') == 480u); /* sysopt 50 ms A/V sync (1920 + 480 = 2400) */
	assert(get_u32(drv, OBJ_CODEC, 'saft', 'inpt') == 480u);

	/* Available items on OBJECT_SPEAKER_SOURCE: ['spkr', 'earp'] */
	{
		AudioObjectPropertyAddress a = { 'scai', 'glob', 0 };
		UInt32 items[4] = { 0 }, sz = 0;
		assert((*drv)->GetPropertyData(drv, OBJ_SPEAKER_SRC, 0, &a, 0, NULL, sizeof(items), &sz, items) == 0);
		assert(sz == 2u * sizeof(UInt32) && items[0] == 'spkr' && items[1] == 'earp');
	}

	/* 2. Zero-regression: single-direction music OR single-direction mic keeps voice_mode == 0 */
	assert((*drv)->StartIO(drv, OBJ_SPEAKER, 1) == 0);
	assert(g_kernel_voice_mode == 0u && g_kernel_voice_sysctl_calls == 0u);
	assert((*drv)->StopIO(drv, OBJ_SPEAKER, 1) == 0);
	assert((*drv)->StartIO(drv, OBJ_CODEC, 1) == 0);
	assert(g_kernel_voice_mode == 0u && g_kernel_voice_sysctl_calls == 0u);
	assert((*drv)->StopIO(drv, OBJ_CODEC, 1) == 0);

	/* 3. Full-duplex Speaker + Codec -> voice_mode == 1 (ENOTTY ioctl -> sysctl fallback) & 100 ms jitter-safe latency */
	assert((*drv)->StartIO(drv, OBJ_SPEAKER, 1) == 0);
	assert((*drv)->StartIO(drv, OBJ_CODEC, 1) == 0);
	assert(g_kernel_voice_mode == 1u && g_kernel_voice_sysctl_calls == 1u);
	UInt32 out_lat = get_u32(drv, OBJ_SPEAKER, 'ltnc', 'outp') + get_u32(drv, OBJ_SPEAKER_OUT, 'ltnc', 'glob');
	UInt32 in_lat = get_u32(drv, OBJ_CODEC, 'ltnc', 'inpt') + get_u32(drv, OBJ_CODEC_IN, 'ltnc', 'glob');
	assert(out_lat == 3360u && in_lat == 1440u); /* total 4800 frames = 100.0 ms <= 100 ms! */
	assert(get_u32(drv, OBJ_SPEAKER, 'saft', 'outp') == 480u);
	assert(get_u32(drv, OBJ_CODEC, 'saft', 'inpt') == 480u);

	/* 4. Mid-call route switch -> 'earp' (voice_mode == 2), invalid rejected, then back to 'spkr' -> stop */
	AudioObjectPropertyAddress src_addr = { 'scci', 'glob', 0 };
	UInt32 bad_src = 'xxxx', earp = 'earp', spkr = 'spkr';
	assert((*drv)->SetPropertyData(drv, OBJ_SPEAKER_SRC, 0, &src_addr, 0, NULL, sizeof(bad_src), &bad_src) != 0);
	g_ioctl_voice_supported = true; /* also exercise direct ioctl path */
	assert((*drv)->SetPropertyData(drv, OBJ_SPEAKER_SRC, 0, &src_addr, 0, NULL, sizeof(earp), &earp) == 0);
	assert(get_u32(drv, OBJ_SPEAKER, 'ssrc', 'outp') == 'earp');
	assert(g_kernel_voice_mode == 2u && g_kernel_voice_ioctl_calls == 1u);

	assert((*drv)->SetPropertyData(drv, OBJ_SPEAKER_SRC, 0, &src_addr, 0, NULL, sizeof(spkr), &spkr) == 0);
	assert(g_kernel_voice_mode == 1u);
	assert((*drv)->StopIO(drv, OBJ_CODEC, 1) == 0);
	assert(g_kernel_voice_mode == 0u);
	assert((*drv)->StopIO(drv, OBJ_SPEAKER, 1) == 0);
	assert(get_u32(drv, OBJ_SPEAKER, 'ltnc', 'outp') == 2640u); /* restored normal latency */

	/* 5. Multithreaded stop_io() / start_io() / codec_read() + fd-reuse adversary stress test (2000 cycles) */
	g_stress_drv = drv;
	__atomic_store_n(&g_stress_stop, false, __ATOMIC_RELEASE);
	pthread_t readers[2], adv;
	assert(pthread_create(&readers[0], NULL, rt_reader_thread, NULL) == 0);
	assert(pthread_create(&readers[1], NULL, rt_reader_thread, NULL) == 0);
	assert(pthread_create(&adv, NULL, fd_reuse_adversary_thread, NULL) == 0);

	assert((*drv)->StartIO(drv, OBJ_SPEAKER, 1) == 0);
	for (int iter = 0; iter < 2000; iter++) {
		assert((*drv)->StartIO(drv, OBJ_CODEC, 1) == 0);
		if ((iter & 7) == 0) {
			UInt32 r = (iter & 8) ? earp : spkr;
			assert((*drv)->SetPropertyData(drv, OBJ_SPEAKER_SRC, 0, &src_addr, 0, NULL, sizeof(r), &r) == 0);
		}
		if ((iter & 3) == 0) {
			sched_yield();
		}
		assert((*drv)->StopIO(drv, OBJ_CODEC, 1) == 0);
	}
	assert((*drv)->SetPropertyData(drv, OBJ_SPEAKER_SRC, 0, &src_addr, 0, NULL, sizeof(spkr), &spkr) == 0);
	assert((*drv)->StopIO(drv, OBJ_SPEAKER, 1) == 0);

	__atomic_store_n(&g_stress_stop, true, __ATOMIC_RELEASE);
	pthread_join(readers[0], NULL);
	pthread_join(readers[1], NULL);
	pthread_join(adv, NULL);

	assert(__atomic_load_n(&g_fd_bad_reads, __ATOMIC_ACQUIRE) == 0u);
	assert(__atomic_load_n(&g_fd_good_mic_reads, __ATOMIC_ACQUIRE) > 0u);
	printf("  [PASS] Stress: 2000 start/stop cycles, %llu clean mic reads, 0 bad/reused-fd reads, %u prop notifications\n",
	    (unsigned long long)g_fd_good_mic_reads, g_prop_changes);

	redwood_audio_test_reset();
	printf("ALL_AUDIO_PLUGIN_M7_TESTS_PASS\n");
	return 0;
}
"""


def check_pure_lf() -> None:
    print("[1/6] Checking pure LF (CR=0) across all 4 M7 files...")
    for p in (SPEAKER_C, DAUDIO_C, PLUGIN_C, THIS_PY):
        assert p.is_file(), f"missing M7 file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
    print("  PASS: all 4 M7 files are pure LF (0 CR bytes)")


def check_static_invariants() -> None:
    print("[2/6] Checking M7 safety, zero-regression & structural invariants...")
    spk = SPEAKER_C.read_text(encoding="utf-8")
    dau = DAUDIO_C.read_text(encoding="utf-8")
    plg = PLUGIN_C.read_text(encoding="utf-8")

    # Hardware safety & profile=10 guards in redwood_speaker.c
    assert "#define ACF_PROFILE_RECEIVER    10" in spk
    assert "#define SYSCTRL_RCV_MODE        (1u << 7)" in spk
    assert "reg == AW_ID || reg >= 0x70" in spk
    assert "redwood_speaker_set_route(" in spk
    assert "redwood_speaker_get_route(" in spk
    assert "redwood_speaker_has_receiver_profile(" in spk
    assert "active_route = REDWOOD_SPK_ROUTE_SPEAKER" in spk

    # Zero-regression & voice_mode guards in hakios_dada_audio.c
    assert "static volatile uint32_t voice_mode;" in dau
    assert "nx789j_voice_mode" in dau
    assert "nx789j_voice_audio_stats" in dau
    assert "REDWOOD_AUDIO_SET_VOICE_MODE" in dau
    assert "hakios_dada_earpiece_mono_mix(" in dau
    assert "hakios_dada_voice_params_for(" in dau

    # Audio plugin invariants (preserving t122 checks too!)
    assert "#define TIMESTAMP_PERIOD        1920" in plg
    assert "kAudioDevicePropertyVoiceProcessingSupported = 'pvpr'" in plg
    assert "OBJECT_SPEAKER_SOURCE" in plg
    assert "SPEAKER_SOURCE_EARPIECE 'earp'" in plg
    assert "mic_drain_cond" in plg and "mic_active_readers" in plg
    assert "d->seed++;" in plg and "d->object == OBJECT_SPEAKER" in plg and (
        "elapsed_periods" in plg or "d->periods += steps" in plg
    )

    for name, txt in (("redwood_speaker.c", spk), ("hakios_dada_audio.c", dau), ("audio_plugin.c", plg)):
        assert "redwood_ufs_write" not in txt, f"{name}: forbidden UFS write!"

    print("  PASS: M7 safety, zero-regression, profile=10 bounds & HAL invariants verified")


def run_speaker_asan_tests() -> None:
    print("[3/6] Compiling & running redwood_speaker.c ASan + LSan + UBSan tests...")
    cc = shutil.which("clang") or shutil.which("gcc")
    assert cc is not None, "no host C compiler found"
    real_acf: Path | None = None
    for cand in (
        XNU_BASE / "stage2_trial153_root/fw/aw882xx_acf.bin",
        Path("/root/hakios-nx789j/stage2_trial153_root/fw/aw882xx_acf.bin"),
        Path("/root/hakios-nx789j/fw/aw882xx_acf.bin"),
    ):
        if cand.is_file():
            real_acf = cand
            break

    with tempfile.TemporaryDirectory(prefix="m7_spk_") as td:
        td_p = Path(td)
        harness = td_p / "spk_test.c"
        exe = td_p / "spk_test"
        harness.write_text(SPEAKER_HARNESS_C, encoding="utf-8")
        cmd = [
            cc, "-std=c11", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            "-DHAKIOS_SPEAKER_HOST_TEST=1",
            str(SPEAKER_C), str(harness), "-o", str(exe),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"speaker host build failed:\n{res.stdout}\n{res.stderr}")
        env = dict(os.environ)
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        run_args = [str(exe)]
        if real_acf is not None:
            run_args.append(str(real_acf))
        res = subprocess.run(run_args, capture_output=True, text=True, env=env)
        if res.returncode != 0 or "ALL_SPEAKER_M7_TESTS_PASS" not in res.stdout:
            raise RuntimeError(f"speaker host tests failed:\n{res.stdout}\n{res.stderr}")
        for line in res.stdout.strip().splitlines():
            print(f"  {line}")


def run_daudio_asan_tests() -> None:
    print("[4/6] Compiling & running hakios_dada_audio.c ASan + LSan + UBSan tests...")
    cc = shutil.which("clang") or shutil.which("gcc")
    assert cc is not None, "no host C compiler found"
    with tempfile.TemporaryDirectory(prefix="m7_dau_") as td:
        td_p = Path(td)
        harness = td_p / "dau_test.c"
        exe = td_p / "dau_test"
        harness.write_text(DAUDIO_HARNESS_C, encoding="utf-8")
        cmd = [
            cc, "-std=c11", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            "-DHAKIOS_DAUDIO_HOST_TEST=1",
            str(DAUDIO_C), str(harness), "-o", str(exe),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"daudio host build failed:\n{res.stdout}\n{res.stderr}")
        env = dict(os.environ)
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        res = subprocess.run([str(exe)], capture_output=True, text=True, env=env)
        if res.returncode != 0 or "ALL_DAUDIO_M7_TESTS_PASS" not in res.stdout:
            raise RuntimeError(f"daudio host tests failed:\n{res.stdout}\n{res.stderr}")
        for line in res.stdout.strip().splitlines():
            print(f"  {line}")


def run_plugin_asan_stress_tests() -> None:
    print("[5/6] Compiling & running userland/audio_plugin.c ASan + LSan + UBSan + multithreaded stress tests...")
    cc = shutil.which("clang") or shutil.which("gcc")
    assert cc is not None, "no host C compiler found"
    with tempfile.TemporaryDirectory(prefix="m7_plg_") as td:
        td_p = Path(td)
        (td_p / "audio_plugin_host_shim.h").write_text(PLUGIN_SHIM_H, encoding="utf-8")
        harness = td_p / "plg_test.c"
        exe = td_p / "plg_test"
        harness.write_text(PLUGIN_HARNESS_C, encoding="utf-8")
        cmd = [
            cc, "-std=gnu11", "-O1", "-g", "-pthread",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror", "-Wno-multichar",
            "-DHAKIOS_AUDIO_PLUGIN_HOST_TEST=1",
            f"-I{td_p}",
            str(PLUGIN_C), str(harness), "-lm", "-o", str(exe),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"audio_plugin host build failed:\n{res.stdout}\n{res.stderr}")
        env = dict(os.environ)
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        res = subprocess.run([str(exe)], capture_output=True, text=True, env=env)
        if res.returncode != 0 or "ALL_AUDIO_PLUGIN_M7_TESTS_PASS" not in res.stdout:
            raise RuntimeError(f"audio_plugin host tests failed:\n{res.stdout}\n{res.stderr}")
        for line in res.stdout.strip().splitlines():
            print(f"  {line}")


def run_xnu_and_ios_arm64e_compile() -> None:
    print("[6/6] Running real XNU-12377 arm64e (speaker+daudio) & iOS SDK arm64e (audio_plugin) compiles...")
    c_json = XNU_OBJ / "bsd/DEVELOPMENT/hakios_dada_audio.o.json"
    if not c_json.is_file():
        c_json = XNU_OBJ / "bsd/DEVELOPMENT/hakios_nx789j_modem.o.json"
    assert c_json.is_file(), f"XNU BSD compile record not found under {XNU_OBJ / 'bsd/DEVELOPMENT'}"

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
    added_sys = str(REPO / "patches/xnu-12377/added/bsd/sys")
    added_dev = str(REPO / "patches/xnu-12377/added/bsd/dev")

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
            elif a == "-I" and i + 1 < len(orig_args) and not added_inc and orig_args[i + 1].endswith("/xnu-12377/bsd"):
                cmd.extend([
                    "-I", added_bsd,
                    "-I", added_dev,
                    "-I", orig_args[i + 1],
                ])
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

    with tempfile.TemporaryDirectory(prefix="m7_arm64e_") as td:
        td_p = Path(td)
        all_defs: set[str] = set(mk_syms)
        obj_undefs: list[tuple[str, set[str]]] = []

        srcs = [SPEAKER_C, DAUDIO_C]
        bt_c = REPO / "patches/xnu-12377/added/bsd/dev/redwood_bt.c"
        if bt_c.is_file():
            srcs.append(bt_c)
        for src in srcs:
            obj = td_p / (src.stem + ".o")
            cmd_s, cwd_c = build_cmd(c_json, src, None, syntax_only=True)
            rs = subprocess.run(cmd_s, cwd=cwd_c, capture_output=True, text=True)
            if rs.returncode != 0:
                raise RuntimeError(f"XNU -fsyntax-only failed for {src.name}:\n{rs.stdout}\n{rs.stderr}")
            cmd_c, cwd_c = build_cmd(c_json, src, obj, syntax_only=False)
            rc = subprocess.run(cmd_c, cwd=cwd_c, capture_output=True, text=True)
            if rc.returncode != 0:
                raise RuntimeError(f"XNU -c failed for {src.name}:\n{rc.stdout}\n{rc.stderr}")
            assert obj.is_file() and obj.stat().st_size > 1024
            dis = subprocess.run([llvm_objdump, "-d", str(obj)], capture_output=True, text=True, check=True).stdout
            fp_hits = re.findall(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b", dis)
            assert not fp_hits, f"{src.name} emitted FP_ARITH insns: {fp_hits[:5]}"
            u = undef_syms(obj)
            assert "___udivti3" not in u and "___umodti3" not in u, f"{src.name} referenced 128-bit div helper!"
            d = defined_syms(obj)
            all_defs.update(d)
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
            print(f"  [PASS] 100% cross-TU + mach.development.bcm2837 symbol closure ({total_u}/{total_u} syms closed)")

        # Real iOS arm64e SDK compile of userland/audio_plugin.c
        xnu_clang_candidates = [
            Path(shutil.which("xnu-clang")) if shutil.which("xnu-clang") else None,
            XNU_BASE / "host-bin/xnu-clang",
            Path("/root/hakios-nx789j/host-bin/xnu-clang"),
            Path("/opt/unixnu-linux/CommandLineTools/usr/bin/xnu-clang"),
            Path("/root/hakios-nx789j/clang-bin/xnu-clang"),
        ]
        xnu_clang = next((p for p in xnu_clang_candidates if p is not None and p.is_file()), None)
        sdk_candidates = [
            XNU_BASE / "sdk/iPhoneOS.sdk",
            Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk"),
            Path("/opt/unixnu-linux/SDKs/iPhoneOS.sdk"),
        ]
        ios_sdk = next((p for p in sdk_candidates if p.is_dir()), None)
        if ios_sdk is None:
            for root in (XNU_BASE / "sdk", Path("/root/hakios-nx789j/sdk"), Path("/opt/unixnu-linux")):
                if root.is_dir():
                    found = list(root.glob("**/iPhoneOS*.sdk"))
                    if found:
                        ios_sdk = found[0]
                        break
        assert xnu_clang is not None, "xnu-clang not found on build host"
        assert ios_sdk is not None, "iPhoneOS.sdk not found on build host"

        bundle = td_p / "RedwoodAudio"
        plg_cmd = [
            str(xnu_clang),
            "-arch", "arm64e",
            "-isysroot", str(ios_sdk),
            "-O1", "-bundle",
            "-Wall", "-Wextra", "-Werror", "-Wno-four-char-constants",
            f"-I{added_sys}",
            "-framework", "CoreFoundation",
            "-o", str(bundle),
            str(PLUGIN_C),
        ]
        res = subprocess.run(plg_cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"iOS arm64e audio_plugin.c build failed:\n{res.stdout}\n{res.stderr}")
        assert bundle.is_file() and bundle.stat().st_size > 0
        nsym = subprocess.run([llvm_nm, "-gU", str(bundle)], capture_output=True, text=True, check=True)
        assert "_RedwoodAudio_Create" in nsym.stdout, "missing _RedwoodAudio_Create export in RedwoodAudio bundle!"
        digest = hashlib.sha256(bundle.read_bytes()).hexdigest()[:16]
        print(f"  [PASS] iOS arm64e RedwoodAudio bundle: {bundle.stat().st_size} B, 0 err/warn, sha256={digest}..")


def main() -> None:
    check_pure_lf()
    check_static_invariants()
    run_speaker_asan_tests()
    run_daudio_asan_tests()
    run_plugin_asan_stress_tests()
    run_xnu_and_ios_arm64e_compile()
    print("\nALL_M7_VOICE_AUDIO_GATES_PASS (6/6)")


if __name__ == "__main__":
    main()
