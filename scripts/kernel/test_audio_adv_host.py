#!/usr/bin/env python3
"""
Host & XNU-12377 arm64e + iOS SDK arm64e verification harness for P1 #1 (Full Bluetooth Stack)
& P1 #5 (Multi-Mic Stereo, Fixed-Point Voice AEC, 5-Way Dynamic Audio Routing, M7 Earpiece).

Gates:
  [1/7] Pure LF (CR=0) check across all P1 BT & Audio deliverables.
  [2/7] Static hardware safety, zero-regression & structural invariants.
  [3/7] ASan + LSan + UBSan host C unit tests compiling real bsd/dev/redwood_speaker.c:
        - ACF profile=0 (Music) & profile=10 (Receiver: RCV_MODE=1, -13.500 dB) + real aw882xx_acf.bin
        - Live & cold route switches (SPEAKER <-> RECEIVER <-> EXTERNAL), safe register < 0x70
        - External route (BT A2DP/HFP / USB-C) cleanly powers down both AW88261 amplifiers
  [4/7] ASan + LSan + UBSan host C unit tests compiling real bsd/dev/hakios_dada_audio.c:
        - M7 zero-regression voice params (<= 100 ms jitter-safe loopback, DTX amp/mic hold, earpiece mono-mix)
        - 5-way dynamic route arbitration (SPEAKER / RECEIVER / BT_A2DP / BT_HFP / USBC)
        - WCD9395 + SoundWire DP1 + TX Macro DEC0/DEC1 + AudioReach 1ch/2ch hardware plan (0xbc00 < 0xc000)
        - Pure fixed-point (FP_ARITH=0) 64-tap Q15 NLMS AEC convergence (ERLE >= 12.0 dB) + Geigel DTD freeze
        - Dual-mic primary-focused beamformer (Bottom 0.75 + Top 0.25) with saturation protection
  [5/7] ASan + LSan + UBSan host C unit tests + 2000-cycle multithreaded stress test compiling real
        userland/audio_plugin.c:
        - M7 properties ('ring'=1920, 'pvpr'=1, dynamic Latency/SafetyOffset, 'spkr'/'earp')
        - Multi-mic data source switching ('imic' Bottom / 'tmic' Top / 'ster' Stereo 2ch)
        - True 2ch stereo de-interleaving [L, R, L, R] on OBJECT_CODEC_INPUT
        - Aligned speaker playback reference loopback via REDWOOD_AUDIO_READ_REF on OBJECT_SPEAKER_INPUT
        - Deterministic 5-way route priority (BT_HFP > USBC > BT_A2DP > RECEIVER > SPEAKER)
        - 2000-cycle StartIO/StopIO vs RT codec_read() + fd-reuse adversary stress test (0 bad reads)
  [6/7] Real XNU-12377 arm64e 6-object compile & 100% symbol closure:
        - redwood_bt.o, hakios_dada_btsk.o, redwood_speaker.o, hakios_dada_audio.o, redwood_audio.o
          (+ RedwoodBT.cpo when C++ compile record is present)
        - All with -Wall -Wextra -Werror -Wframe-larger-than=2048, FP_ARITH=0, no 128-bit div helpers,
          100% cross-TU + mach.development.bcm2837 symbol closure
  [7/7] Real iOS arm64e SDK userland builds:
        - userland/audio_plugin.c -> RedwoodAudio bundle (_RedwoodAudio_Create exported, 0 warn/err)
        - userland/bluetool_nx789j.c -> bluetool arm64e binary (0 warn/err)
"""
from __future__ import annotations

import hashlib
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

BT_H = REPO / "patches/xnu-12377/added/bsd/dev/redwood_bt.h"
BT_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_bt.c"
BTSK_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_btsk.c"
BT_HOOK = REPO / "patches/xnu-12377/bt-hook-t111.patch"
BLUETOOL_C = REPO / "userland/bluetool_nx789j.c"
SELFTEST_C = REPO / "userland/btaudio_indoor_selftest.c"
VERIFY_PY = REPO / "scripts/host/verify_btaudio_indoor.py"
DSP_H = REPO / "patches/xnu-12377/added/bsd/dev/redwood_speaker_dsp.h"

AUDIO_H = REPO / "patches/xnu-12377/added/bsd/sys/redwood_audio.h"
AUDIO_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_audio.c"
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
extern uint32_t redwood_speaker_test_say_lines(void);
extern void redwood_speaker_test_reset_say_lines(void);
extern bool redwood_speaker_test_monitor_row_log(uint32_t verbose, uint16_t less);
extern bool redwood_speaker_test_lifecycle_log(uint32_t verbose, bool first_start);
extern bool redwood_speaker_test_monitor_log(uint32_t verbose, bool tell, uint32_t less, uint32_t last_less);

struct sim_aw88261 {
	uint8_t addr;
	uint16_t regs[128];
	uint32_t writes;
	bool inject_fault;
};

static struct sim_aw88261 g_chips[2];
static uint32_t g_bad_reg_writes;
static uint32_t g_total_waits;
static bool g_i2c_nack;

static void
sim_reset_chip(struct sim_aw88261 *c, uint8_t addr, uint16_t icalk_fuse, uint16_t vcalk_fuse)
{
	memset(c, 0, sizeof(*c));
	c->addr = addr;
	c->regs[0x00] = 0x2113;
	c->regs[0x01] = 0x0311;
	c->regs[0x04] = 0x4103;
	c->regs[0x05] = 0x03f0;
	c->regs[0x21] = 680;
	c->regs[0x22] = 30;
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
	g_i2c_nack = false;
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
	if (g_i2c_nack) {
		return false;
	}
	struct sim_aw88261 *c = sim_find(address);
	if (c == NULL || reg >= 128) {
		return false;
	}
	if (reg == 0x01) {
		uint16_t st = 0;
		if ((c->regs[0x04] & 0x0001) == 0) {
			st |= (1u << 0) | (1u << 4);
		}
		if ((c->regs[0x04] & 0x0003) == 0) {
			st |= (1u << 8) | (1u << 9);
		}
		if (c->inject_fault) {
			st |= (1u << 1);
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
	if (g_i2c_nack) {
		return false;
	}
	struct sim_aw88261 *c = sim_find(address);
	if (c == NULL || reg >= 128) {
		return false;
	}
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

static void put_le16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put_le32(uint8_t *p, uint32_t v) {
	p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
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
	put_le32(e + 28, 4u);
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
		{ 0x03, 0xffff }, { 0x04, 0x3240 }, { 0x05, 0x0011 },
		{ 0x06, 0x00c4 }, { 0x08, 0x0041 }, { 0x14, 0x0008 }, { 0x50, 0x2000 },
	};
	struct reg_pair rcv_regs[8] = {
		{ 0x03, 0xffff }, { 0x04, rcv_sysctrl }, { 0x05, rcv_sysctrl2 },
		{ 0x06, 0x00a4 }, { 0x08, 0x0041 }, { 0x14, 0x0008 }, { 0x50, 0x2000 },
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

	/* 1. Music + Receiver (profile=10) + External (BT/USB-C off) lifecycle */
	sim_init_pair();
	size_t len = build_acf(acf, sizeof(acf), true, 0x32c0, 0x008c, 0, false);
	assert(redwood_speaker_prepare(acf, len));
	assert(redwood_speaker_has_receiver_profile());
	assert(redwood_speaker_start());
	assert(redwood_speaker_volume(48u, 0u));
	redwood_speaker_test_snapshot(&st);
	assert(st.started[0] && st.started[1] && st.volume[0] == 65u && st.volume[1] == 65u);

	/* Live switch SPEAKER -> RECEIVER */
	assert(redwood_speaker_set_route(1u));
	redwood_speaker_test_snapshot(&st);
	assert(!st.started[0] && st.started[1]);
	assert((g_chips[0].regs[0x04] & 0x0103u) == 0x0103u);
	assert((g_chips[1].regs[0x04] & 0x0080u) == 0x0080u);
	assert(redwood_speaker_volume(0u, 0u));
	redwood_speaker_test_snapshot(&st);
	assert(st.volume[1] == 108u);

	/* Live switch RECEIVER -> EXTERNAL (BT A2DP/HFP or USB-C): BOTH amps MUST power down cleanly! */
	assert(redwood_speaker_set_route(2u));
	assert(redwood_speaker_get_route() == 2u);
	redwood_speaker_test_snapshot(&st);
	assert(!st.started[0] && !st.started[1]);
	assert((g_chips[0].regs[0x04] & 0x0103u) == 0x0103u);
	assert((g_chips[1].regs[0x04] & 0x0103u) == 0x0103u);
	/* Calling start() while in EXTERNAL route keeps both amps OFF safely */
	assert(redwood_speaker_start());
	redwood_speaker_test_snapshot(&st);
	assert(!st.started[0] && !st.started[1]);

	/* Invalid route (>2) rejected */
	assert(!redwood_speaker_set_route(3u));

	/* Switch EXTERNAL -> SPEAKER restores Music profile on both amps */
	assert(redwood_speaker_set_route(0u));
	assert(redwood_speaker_start());
	redwood_speaker_test_snapshot(&st);
	assert(st.started[0] && st.started[1]);
	redwood_speaker_stop();
	assert(g_bad_reg_writes == 0u);

	/* 2. Safety rejections on corrupted profile=10 */
	sim_init_pair();
	len = build_acf(acf, sizeof(acf), true, 0x32c0, 0x008c, 0, true);
	assert(redwood_speaker_prepare(acf, len) && !redwood_speaker_has_receiver_profile());
	sim_init_pair();
	len = build_acf(acf, sizeof(acf), true, 0x32c0, 0x008c, 0x72, false);
	assert(redwood_speaker_prepare(acf, len) && !redwood_speaker_has_receiver_profile());
	sim_init_pair();
	len = build_acf(acf, sizeof(acf), true, 0x3240, 0x008c, 0, false);
	assert(redwood_speaker_prepare(acf, len) && !redwood_speaker_has_receiver_profile());
	sim_init_pair();
	len = build_acf(acf, sizeof(acf), true, 0x32c0, 0x0004, 0, false);
	assert(redwood_speaker_prepare(acf, len) && !redwood_speaker_has_receiver_profile());

	/* 3. Optional real NX789J stock aw882xx_acf.bin verification */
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
		redwood_speaker_test_reset_say_lines();
		assert(redwood_speaker_prepare(real_acf, (uint64_t)fsz));
		assert(redwood_speaker_has_receiver_profile());
		redwood_speaker_test_snapshot(&st);
		assert(st.music_vol_at[1] == 17u && st.rcv_vol_at[1] == 108u);
		assert(redwood_speaker_start());
		for (int m = 0; m < 5; m++) {
			(void)redwood_speaker_monitor(true);
		}
		redwood_speaker_stop();
		assert(redwood_speaker_start());
		redwood_speaker_stop();
		uint32_t real_boot_lines = redwood_speaker_test_say_lines();
		assert(real_boot_lines <= 10u);
		assert(redwood_speaker_start());
		assert(redwood_speaker_set_route(1u));
		assert(redwood_speaker_set_route(2u));
		redwood_speaker_test_snapshot(&st);
		assert(!st.started[0] && !st.started[1]);
		assert(redwood_speaker_set_route(0u));
		redwood_speaker_stop();
		assert(g_bad_reg_writes == 0u);
		free(real_acf);
		printf("  [PASS] Real NX789J stock aw882xx_acf.bin (%ld B) profile=0/10, EXTERNAL & Wave-19 quiet log (%u lines <= 10) verified!\n",
		    fsz, real_boot_lines);
	}

	/* 4. Wave-11: 25,000-step deterministic AW88261 ACF parser / route / volume / I2C-fault fuzz */
	{
		uint32_t rng = 0x53504B31u;
		uint8_t fbuf[4096];
		uint32_t prep_ok = 0u, prep_bad = 0u, rsw_ok = 0u, faults_caught = 0u, vol_ok = 0u;
		sim_init_pair();
		size_t good_len = build_acf(acf, sizeof(acf), true, 0x32c0, 0x008c, 0, false);
		assert(redwood_speaker_prepare(acf, good_len));

		for (uint32_t step = 0u; step < 25000u; step++) {
			rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
			uint32_t op = rng % 16u;

			if (op == 0u) {
				/* ACF parser boundary & safety fuzz */
				uint32_t kind = (rng >> 4) % 7u;
				sim_init_pair();
				if (kind == 0u) {
					assert(redwood_speaker_prepare(acf, good_len));
					assert(redwood_speaker_has_receiver_profile());
					prep_ok++;
				} else if (kind == 1u) {
					size_t l = build_acf(fbuf, sizeof(fbuf), true, 0x32c0, 0x008c, 0, true);
					if (redwood_speaker_prepare(fbuf, l)) {
						assert(!redwood_speaker_has_receiver_profile());
					}
					prep_bad++;
				} else if (kind == 2u) {
					size_t l = build_acf(fbuf, sizeof(fbuf), true, 0x32c0, 0x008c, 0x72, false);
					if (redwood_speaker_prepare(fbuf, l)) {
						assert(!redwood_speaker_has_receiver_profile());
					}
					prep_bad++;
				} else if (kind == 3u) {
					size_t l = build_acf(fbuf, sizeof(fbuf), true, 0x3240, 0x008c, 0, false);
					if (redwood_speaker_prepare(fbuf, l)) {
						assert(!redwood_speaker_has_receiver_profile());
					}
					prep_bad++;
				} else if (kind == 4u) {
					size_t l = build_acf(fbuf, sizeof(fbuf), true, 0x32c0, 0x0004, 0, false);
					if (redwood_speaker_prepare(fbuf, l)) {
						assert(!redwood_speaker_has_receiver_profile());
					}
					prep_bad++;
				} else if (kind == 5u) {
					size_t trunc_l = (size_t)((rng >> 8) % 128u);
					(void)redwood_speaker_prepare(acf, trunc_l);
					prep_bad++;
				} else {
					size_t rlen = (size_t)((rng >> 8) % 512u);
					for (size_t i = 0; i < rlen; i++) {
						rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
						fbuf[i] = (uint8_t)(rng & 0xffu);
					}
					(void)redwood_speaker_prepare(fbuf, rlen);
					prep_bad++;
				}
				/* Restore clean baseline if a malformed ACF left chip unprepared */
				redwood_speaker_test_snapshot(&st);
				if (!st.prepared[0] || !st.prepared[1] || st.broken) {
					sim_init_pair();
					assert(redwood_speaker_prepare(acf, good_len));
				}
			} else if (op <= 4u) {
				uint32_t r = (rng >> 4) % 5u;
				bool ok = redwood_speaker_set_route(r);
				if (r > 2u) {
					assert(!ok);
				} else if (ok) {
					rsw_ok++;
				}
			} else if (op <= 7u) {
				if ((rng >> 4) & 1u) {
					(void)redwood_speaker_start();
				} else {
					redwood_speaker_stop();
				}
			} else if (op <= 11u) {
				uint32_t below = (rng >> 4) % 512u;
				uint32_t step_ms = ((rng >> 13) % 4u) * 5u;
				if (redwood_speaker_volume(below, step_ms)) {
					vol_ok++;
				}
			} else if (op <= 14u) {
				(void)redwood_speaker_monitor(false);
				(void)redwood_speaker_healthy();
			} else {
				/* Inject transient chip fault or I2C NACK, verify clean fail-closed shutdown & recover */
				bool use_nack = ((rng >> 4) & 1u) != 0u;
				if (use_nack) {
					g_i2c_nack = true;
					(void)redwood_speaker_monitor(false);
					(void)redwood_speaker_volume(24u, 0u);
					g_i2c_nack = false;
				} else {
					g_chips[(rng >> 5) & 1u].inject_fault = true;
					(void)redwood_speaker_monitor(false);
					(void)redwood_speaker_healthy();
					g_chips[0].inject_fault = false;
					g_chips[1].inject_fault = false;
				}
				redwood_speaker_test_snapshot(&st);
				if (st.broken) {
					assert(!st.started[0] && !st.started[1]);
					faults_caught++;
					sim_init_pair();
					assert(redwood_speaker_prepare(acf, good_len));
				}
			}

			/* Per-step hardware safety invariants */
			assert(g_bad_reg_writes == 0u);
			redwood_speaker_test_snapshot(&st);
			if (st.active_route == 2u) {
				assert(!st.started[0] && !st.started[1]);
			}
			if (st.active_route == 1u && st.started[1]) {
				assert(!st.started[0]);
				assert((g_chips[1].regs[0x04] & 0x0080u) == 0x0080u);
			}
		}
		redwood_speaker_stop();
		assert(g_bad_reg_writes == 0u && prep_ok >= 150u && prep_bad >= 800u && rsw_ok >= 1000u && faults_caught >= 200u);
		printf("  [PASS] Wave-11 25,000-step AW88261 Speaker ACF/Route/I2C-fault fuzz "
		    "(prep_ok=%u, prep_bad=%u, rsw=%u, vol=%u, faults_caught=%u, bad_reg_wr=0)\n",
		    prep_ok, prep_bad, rsw_ok, vol_ok, faults_caught);
	}

	/* 5. Wave-19: Quiet daily speaker log policy (48 -> <=10 lines, 0 runtime spam) & lockstep dual-amp stop */
	{
		/* Pure log policy truth tables */
		assert(!redwood_speaker_test_monitor_row_log(0u, 0u));
		assert(redwood_speaker_test_monitor_row_log(0u, 24u));
		assert(redwood_speaker_test_monitor_row_log(1u, 0u));
		assert(redwood_speaker_test_lifecycle_log(0u, true));
		assert(!redwood_speaker_test_lifecycle_log(0u, false));
		assert(redwood_speaker_test_lifecycle_log(1u, false));
		assert(!redwood_speaker_test_monitor_log(0u, true,  0u,  0u));
		assert(redwood_speaker_test_monitor_log(0u, false, 24u,  0u));
		assert(redwood_speaker_test_monitor_log(0u, false,  0u, 24u));
		assert(redwood_speaker_test_monitor_log(0u, true,  24u, 24u));
		assert(redwood_speaker_test_monitor_log(1u, true,   0u,  0u));

		/* Full prepare + 3x play/pause + 10x monitor(true) stays <= 10 lines (0 repeat spam!) */
		sim_init_pair();
		size_t qlen = build_acf(acf, sizeof(acf), true, 0x32c0, 0x008c, 0, false);
		redwood_speaker_test_reset_say_lines();
		assert(redwood_speaker_prepare(acf, qlen));
		assert(redwood_speaker_start());
		uint32_t after_first_start = redwood_speaker_test_say_lines();
		assert(after_first_start <= 10u);
		assert(redwood_speaker_volume(0u, 0u));
		for (int m = 0; m < 10; m++) {
			(void)redwood_speaker_monitor(true);
		}
		/* Lockstep dual-amp stop: <= 18 ms total wait (vs >= 32 ms sequential) & 0 extra log lines */
		uint32_t waits_before = g_total_waits;
		redwood_speaker_stop();
		uint32_t stop_waits_ms = g_total_waits - waits_before;
		assert(stop_waits_ms > 0u && stop_waits_ms <= 18u);
		assert(redwood_speaker_start());
		redwood_speaker_stop();
		assert(redwood_speaker_start());
		redwood_speaker_stop();
		assert(redwood_speaker_test_say_lines() == after_first_start);
		printf("  [PASS] Wave-19 quiet speaker log (%u lines, 0 repeat/monitor spam) & lockstep stop (%u ms <= 18 ms)\n",
		    after_first_start, stop_waits_ms);
	}

	printf("ALL_SPEAKER_ADV_TESTS_PASS\n");
	return 0;
}
"""


DAUDIO_HARNESS_C = r"""
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "redwood_speaker_dsp.h"

#define REDWOOD_AUDIO_ROUTE_SPEAKER     0u
#define REDWOOD_AUDIO_ROUTE_RECEIVER    1u
#define REDWOOD_AUDIO_ROUTE_BT_A2DP     2u
#define REDWOOD_AUDIO_ROUTE_BT_HFP      3u
#define REDWOOD_AUDIO_ROUTE_USBC        4u

#define REDWOOD_MIC_MODE_MONO           0u
#define REDWOOD_MIC_MODE_STEREO         1u
#define REDWOOD_MIC_MODE_DUAL_BEAM      2u

struct redwood_mic_config {
	uint32_t mode, channels, primary_amic, secondary_amic, aec_enable, reserved;
};
struct redwood_aec_config {
	uint32_t enable, hpf_enable, step_shift, dtd_thresh_q8;
};
struct hakios_dada_voice_params {
	uint32_t play_prefill_frames, play_in_flight, play_ring_trim_max, play_prefill_flush_ms;
	uint32_t mic_keep_frames, mic_most_frames, speaker_route, loopback_budget_ms;
	bool hold_amps_on_dtx, hold_mic_warm_dtx, earpiece_mono_mix;
};
struct hakios_dada_route_plan {
	uint32_t route, speaker_hw_route;
	bool local_amp_allowed, local_mic_allowed, earpiece_mono_mix, aec_recommended;
};
struct hakios_dada_mic_hw_plan {
	uint32_t channels, period_bytes, dma_end_offset;
	uint8_t primary_amic, secondary_amic, wcd_ch12_mux, wcd_hpf_mask;
	uint8_t wcd_ana_mode_val, wcd_dig_clk_mask, swr_dp1_ch_en;
	uint32_t txm_dec1_enable;
	uint32_t ar_ch_mask;
};
#define HAKIOS_AEC_TAPS 64u
struct hakios_dada_aec_state {
	int32_t w[HAKIOS_AEC_TAPS];
	int16_t x[HAKIOS_AEC_TAPS];
	uint32_t x_pos;
	int32_t hpf_x1, hpf_y1;
	uint32_t dtd_hold, dtd_triggers;
	uint64_t frames_processed, near_energy_acc, err_energy_acc;
	uint32_t div_guard_triggers, div_bad_streak, near_win_env, err_win_env;
};

extern void hakios_dada_voice_params_for(uint32_t mode, struct hakios_dada_voice_params *out);
extern void hakios_dada_earpiece_mono_mix(int16_t *pcm, uint32_t frames);
extern bool hakios_dada_amp_should_power_on(uint32_t mode, bool amps_on, bool given_up, bool muted,
    uint64_t now_ticks, uint64_t sounded_ticks, uint64_t start_window_ticks);
extern bool hakios_dada_amp_should_power_off(uint32_t mode, bool amps_on,
    uint64_t now_ticks, uint64_t sounded_ticks, uint64_t quiet_window_ticks);
extern bool hakios_dada_mic_should_teardown(uint32_t mode, bool keep_warm, bool up, uint32_t wants, bool quiescing);
extern uint32_t hakios_dada_mic_up_retry_plan(uint32_t consecutive_fails, uint32_t wants, bool quiescing,
    uint32_t *backoff_ms_out);
extern uint64_t hakios_dada_mring_adjust_read(uint32_t mode, uint64_t written, uint64_t *read_pos,
    bool *primed, uint64_t *skipped, uint64_t *dry, uint64_t want);
extern void hakios_dada_audio_plan_route(uint32_t route, uint32_t vmode, struct hakios_dada_route_plan *out);
extern void hakios_dada_mic_plan_hw(const struct redwood_mic_config *cfg, uint32_t adc_mode,
    struct hakios_dada_mic_hw_plan *out);
extern void hakios_dada_aec_reset(struct hakios_dada_aec_state *st);
extern void hakios_dada_aec_process(struct hakios_dada_aec_state *st, const struct redwood_aec_config *cfg,
    const int16_t *far_ref, int16_t *near_inout, uint32_t frames);
extern uint32_t hakios_dada_aec_erle_x10(const struct hakios_dada_aec_state *st);
extern void hakios_dada_mic_dual_beam_mix(const int16_t *stereo_in, int16_t *mono_out, uint32_t frames);
extern uint32_t hakios_dada_ref_ring_adjust(uint64_t written, uint64_t *cursor, uint32_t want);
extern uint32_t hakios_dada_effective_below(uint32_t base_below, uint32_t spk_hw_route, uint32_t vmode, uint32_t ios_extra);
extern void hakios_dada_mic_gains_for_mode(uint32_t vmode, uint32_t boot_gain, int32_t boot_vol,
    uint32_t voice_att_db, uint32_t *wcd_gain_out, int32_t *txm_vol_out);
extern bool hakios_dada_voice_dl_should_run(uint32_t vmode, uint32_t vdl_enable,
    uint32_t vdl_spk_enable, uint32_t dsp_preset);
extern void hakios_dada_speakerphone_bottom_mono(int16_t *pcm, uint32_t frames);
extern uint32_t hakios_dada_amp_watcher_sleep_ms_ex(bool amps_on, uint32_t vmode,
    bool route_pending, uint32_t depop_wait_ticks, bool local_amp_allowed, bool panel_off);
extern bool hakios_dada_feeder_can_park_ex(bool idle_en, bool panel_off, bool amps_on,
    uint32_t vmode, uint32_t ring_avail, uint32_t mic_wants,
    bool depop_busy, uint32_t silent_periods,
    uint64_t now_ticks, uint64_t last_activity_ticks, uint64_t min_quiet_ticks,
    bool local_amp_allowed);
extern bool hakios_dada_depop_local_ready(bool local_amp_allowed, bool has_nx_amp,
    uint32_t want_spk_route, uint32_t hw_spk_route);
extern bool hakios_dada_depop_local_ready_ex(bool local_amp_allowed, bool has_nx_amp,
    uint32_t want_spk_route, uint32_t hw_spk_route, bool amps_on, bool hold_amps_on_dtx);
extern uint32_t hakios_dada_depop_route_key(uint32_t resolved_route, uint32_t vmode);
extern void hakios_dada_depop_decode_key(uint32_t key, uint32_t *route_out, uint32_t *vmode_out);
extern bool hakios_dada_amp_watcher_should_wait_depop(bool amps_on, bool feeder_up,
    bool depop_silent, uint32_t depop_wait_ticks);
struct hakios_dada_adv_snapshot {
	uint32_t route, rchg, spk_route, mic_mode, mic_ch, mic_hw_ch;
	uint32_t primary_amic, secondary_amic, aec_enable, mic_aec_enable;
	uint64_t aec_frames;
	uint32_t aec_dtd, aec_erle_x10, ref_active;
	uint32_t bt_srv, bt_acl, bt_sco, bt_iso, bt_air;
};
struct hakios_dada_dsp_snapshot {
	struct redwood_speaker_dsp_config cfg;
	struct redwood_speaker_dsp_stats  stats;
	uint32_t depop_mode, depop_transitions, depop_silent;
	uint32_t vdl_enable, vdl_gain_rcv, vdl_gain_spk;
	struct redwood_voice_dl_stats     vdl_stats;
};
extern size_t hakios_dada_format_audio_adv_stats(const struct hakios_dada_adv_snapshot *s, char *buf, size_t cap);
extern size_t hakios_dada_format_audio_dsp_stats(const struct hakios_dada_dsp_snapshot *s, char *buf, size_t cap);

int
main(void)
{
	struct hakios_dada_voice_params vp;
	struct hakios_dada_route_plan rp;
	struct hakios_dada_mic_hw_plan mp;

	/* 1. M7 zero-regression voice parameters */
	hakios_dada_voice_params_for(0u, &vp);
	assert(vp.play_in_flight == 4u && vp.play_prefill_frames == 1920u && vp.loopback_budget_ms == 160u);
	hakios_dada_voice_params_for(1u, &vp);
	assert(vp.play_in_flight == 2u && vp.play_prefill_frames == 1920u && vp.play_ring_trim_max == 4800u &&
	    vp.mic_keep_frames == 960u && vp.loopback_budget_ms == 100u && vp.hold_amps_on_dtx && vp.hold_mic_warm_dtx);
	hakios_dada_voice_params_for(2u, &vp);
	assert(vp.speaker_route == 1u && vp.earpiece_mono_mix && vp.loopback_budget_ms == 100u);

	/* 1b. Earpiece mono-mix MUST mirror to BOTH I2S slots (top 0x34 uses CHSEL=0b01 left slot pcm[2*i]) */
	{
		int16_t epcm[6] = { 20000, 0, 0, -16000, -32768, -32768 };
		hakios_dada_earpiece_mono_mix(epcm, 3u);
		assert(epcm[0] == 10000 && epcm[1] == 10000);
		assert(epcm[2] == -8000 && epcm[3] == -8000);
		assert(epcm[4] == -32768 && epcm[5] == -32768);
	}

	/* 2. Unified 5-way dynamic audio route arbitration */
	hakios_dada_audio_plan_route(REDWOOD_AUDIO_ROUTE_SPEAKER, 0u, &rp);
	assert(rp.route == 0u && rp.speaker_hw_route == 0u && rp.local_amp_allowed && rp.local_mic_allowed && !rp.earpiece_mono_mix);
	/* M7 backward compatibility: SPEAKER route + VOICE_EARPIECE auto-promotes to RECEIVER */
	hakios_dada_audio_plan_route(REDWOOD_AUDIO_ROUTE_SPEAKER, 2u, &rp);
	assert(rp.route == 1u && rp.speaker_hw_route == 1u && rp.local_amp_allowed && rp.earpiece_mono_mix && rp.aec_recommended);
	/* BT A2DP: local amps OFF, local mic still allowed */
	hakios_dada_audio_plan_route(REDWOOD_AUDIO_ROUTE_BT_A2DP, 0u, &rp);
	assert(rp.speaker_hw_route == 2u && !rp.local_amp_allowed && rp.local_mic_allowed && !rp.aec_recommended);
	/* BT HFP: BOTH local amps & local mic OFF (BT headset owns call) */
	hakios_dada_audio_plan_route(REDWOOD_AUDIO_ROUTE_BT_HFP, 1u, &rp);
	assert(rp.speaker_hw_route == 2u && !rp.local_amp_allowed && !rp.local_mic_allowed);
	/* USB-C: local amps OFF, local mic allowed */
	hakios_dada_audio_plan_route(REDWOOD_AUDIO_ROUTE_USBC, 0u, &rp);
	assert(rp.speaker_hw_route == 2u && !rp.local_amp_allowed && rp.local_mic_allowed);

	/* 3. WCD9395 + SoundWire DP1 + TX Macro DEC0/DEC1 + AudioReach 1ch/2ch hardware plan */
	/* Default NULL/zero config MUST select NX789J calibrated primary AMIC3 (0x3127[2:0]=3) + secondary AMIC1 */
	hakios_dada_mic_plan_hw(NULL, 3u, &mp);
	assert(mp.channels == 1u && mp.primary_amic == 3u && mp.secondary_amic == 1u);
	assert(mp.wcd_ch12_mux == 0x03u && mp.wcd_hpf_mask == 0x40u && mp.wcd_ana_mode_val == 0x03u);
	assert(mp.wcd_dig_clk_mask == 0x10u && mp.swr_dp1_ch_en == 0x01u && mp.txm_dec1_enable == 0u && mp.ar_ch_mask == 0x01u);

	struct redwood_mic_config mc = { REDWOOD_MIC_MODE_MONO, 1u, 1u, 3u, 0u, 0u };
	hakios_dada_mic_plan_hw(&mc, 3u, &mp);
	assert(mp.channels == 1u && mp.period_bytes == 1920u && mp.dma_end_offset == 0x8000u + 4u * 1920u);
	assert(mp.dma_end_offset < 0xc000u);
	assert(mp.wcd_ch12_mux == 0x01u && mp.wcd_hpf_mask == 0x40u && mp.wcd_ana_mode_val == 0x03u);
	assert(mp.wcd_dig_clk_mask == 0x10u && mp.swr_dp1_ch_en == 0x01u && mp.txm_dec1_enable == 0u && mp.ar_ch_mask == 0x01u);

	/* Stereo Top (AMIC3) + Bottom (AMIC1) */
	mc.mode = REDWOOD_MIC_MODE_STEREO; mc.channels = 2u; mc.primary_amic = 3u; mc.secondary_amic = 1u;
	hakios_dada_mic_plan_hw(&mc, 3u, &mp);
	assert(mp.channels == 2u && mp.period_bytes == 3840u && mp.dma_end_offset == 0xbc00u);
	assert(mp.dma_end_offset < 0xc000u); /* 1024 B safety margin before CMD_OFFSET */
	assert(mp.wcd_ch12_mux == ((3u) | (1u << 3))); /* 0x0b: ADC1=AMIC3, ADC2=AMIC1 */
	assert(mp.wcd_hpf_mask == 0x60u && mp.wcd_ana_mode_val == 0x33u && mp.wcd_dig_clk_mask == 0x30u);
	assert(mp.swr_dp1_ch_en == 0x03u && mp.txm_dec1_enable == 1u && mp.ar_ch_mask == 0x03u);

	/* Explicit Stereo Bottom (AMIC1) + Top (AMIC3) still supported */
	mc.mode = REDWOOD_MIC_MODE_STEREO; mc.channels = 2u; mc.primary_amic = 1u; mc.secondary_amic = 3u;
	hakios_dada_mic_plan_hw(&mc, 3u, &mp);
	assert(mp.wcd_ch12_mux == ((1u) | (3u << 3))); /* 0x19: ADC1=AMIC1, ADC2=AMIC3 */

	/* Duplicate primary/secondary auto-repaired symmetrically (3/3->3/1, 1/1->1/3) */
	mc.mode = REDWOOD_MIC_MODE_DUAL_BEAM; mc.primary_amic = 3u; mc.secondary_amic = 3u;
	hakios_dada_mic_plan_hw(&mc, 3u, &mp);
	assert(mp.channels == 2u && mp.primary_amic == 3u && mp.secondary_amic == 1u);
	mc.primary_amic = 1u; mc.secondary_amic = 1u;
	hakios_dada_mic_plan_hw(&mc, 3u, &mp);
	assert(mp.channels == 2u && mp.primary_amic == 1u && mp.secondary_amic == 3u);

	/* 4. Pure fixed-point 64-tap Q15 NLMS AEC convergence (ERLE >= 12.0 dB) + Geigel DTD protection */
	struct hakios_dada_aec_state st;
	struct redwood_aec_config ac = { .enable = 1u, .hpf_enable = 0u, .step_shift = 2u, .dtd_thresh_q8 = 230u };
	hakios_dada_aec_reset(&st);

	/* Generate deterministic PRBS far-end excitation and synthetic 3-tap acoustic room echo */
	enum { N_TOTAL = 960 * 10 };
	static int16_t far_buf[N_TOTAL];
	static int16_t near_buf[N_TOTAL];
	uint32_t lfsr = 0xace1u;
	for (int i = 0; i < N_TOTAL; i++) {
		lfsr = (lfsr >> 1) ^ (-(int32_t)(lfsr & 1u) & 0xb400u);
		far_buf[i] = (int16_t)(((int32_t)(lfsr & 0x3fffu) - 8192));
	}
	for (int i = 0; i < N_TOTAL; i++) {
		int32_t e = 0;
		if (i >= 4)  e += (int32_t)far_buf[i - 4] / 2;
		if (i >= 12) e -= (int32_t)far_buf[i - 12] / 4;
		if (i >= 28) e += (int32_t)far_buf[i - 28] / 8;
		near_buf[i] = (int16_t)e;
	}
	/* Run first 6 frames to converge, then reset energy accumulators to measure steady-state ERLE */
	for (int f = 0; f < 6; f++) {
		hakios_dada_aec_process(&st, &ac, &far_buf[f * 960], &near_buf[f * 960], 960u);
	}
	st.near_energy_acc = 0;
	st.err_energy_acc = 0;
	for (int f = 6; f < 10; f++) {
		hakios_dada_aec_process(&st, &ac, &far_buf[f * 960], &near_buf[f * 960], 960u);
	}
	uint32_t erle_x10 = hakios_dada_aec_erle_x10(&st);
	printf("  [PASS] Fixed-point 64-tap Q15 NLMS AEC steady-state ERLE = %u.%u dB (target >= 12.0 dB)\n",
	    erle_x10 / 10u, erle_x10 % 10u);
	assert(erle_x10 >= 120u);

	/* Geigel double-talk test: inject strong near-end speech -> DTD triggers and weights freeze! */
	int32_t w_before[HAKIOS_AEC_TAPS];
	memcpy(w_before, st.w, sizeof(w_before));
	int16_t dt_near[256];
	for (int i = 0; i < 256; i++) {
		dt_near[i] = (int16_t)((i & 1) ? 24000 : -24000);
	}
	uint32_t dtd_before = st.dtd_triggers;
	hakios_dada_aec_process(&st, &ac, far_buf, dt_near, 256u);
	assert(st.dtd_triggers > dtd_before);
	assert(memcmp(w_before, st.w, sizeof(w_before)) == 0); /* converged weights preserved during double-talk! */

	/* 4b. Wave-6 AUD-2: 150 Hz HPF zero negative-DC limit cycle on silence after negative transient */
	{
		struct hakios_dada_aec_state hst;
		struct redwood_aec_config hac = { .enable = 1u, .hpf_enable = 1u, .step_shift = 3u, .dtd_thresh_q8 = 218u };
		hakios_dada_aec_reset(&hst);
		int16_t zref[960] = { 0 };
		int16_t neg_imp[960];
		for (int i = 0; i < 960; i++) neg_imp[i] = (i < 16) ? -12000 : 0;
		hakios_dada_aec_process(&hst, &hac, zref, neg_imp, 960u);
		int16_t sil[960] = { 0 };
		hakios_dada_aec_process(&hst, &hac, zref, sil, 960u);
		memset(sil, 0, sizeof(sil));
		hakios_dada_aec_process(&hst, &hac, zref, sil, 960u);
		assert(hst.hpf_y1 == 0);
		for (int i = 860; i < 960; i++) {
			assert(sil[i] == 0); /* ZERO -50 LSB DC floor bias! */
		}
	}

	/* 4c. Wave-6 AUD-1: Speaker reference ring lag strictly bounded <= 40 ms (2 periods) for VPIO/AEC */
	{
		uint64_t cur = 0ULL;
		/* 125 ms stale cursor (written=6000, cursor=0) snaps tightly to 20 ms behind DAC (written-960) */
		uint32_t got = hakios_dada_ref_ring_adjust(6000ULL, &cur, 480u);
		assert(cur == 6000ULL - 960ULL && got == 480u);
		/* Normal steady-state lag (1440 frames = 30 ms <= 40 ms) advances smoothly without snapping */
		cur = 6000ULL - 1440ULL;
		got = hakios_dada_ref_ring_adjust(6000ULL, &cur, 480u);
		assert(cur == 6000ULL - 1440ULL && got == 480u);
		/* Underflow/wrap guard: cursor > written recovers safely */
		cur = 9000ULL;
		got = hakios_dada_ref_ring_adjust(600ULL, &cur, 480u);
		assert(cur == 0ULL && got == 480u);
		printf("  [PASS] Wave-6 AEC HPF 0-DC-bias + ref-ring <=40ms lag cap verified\n");
	}

	/* 5. Dual-mic primary-focused beamformer (0.75 * Bottom + 0.25 * Top, zero overflow UB) */
	int16_t st_in[6] = { 8000, 4000, -32768, -32768, 32767, 32767 };
	int16_t bm_out[3] = { 0 };
	hakios_dada_mic_dual_beam_mix(st_in, bm_out, 3u);
	assert(bm_out[0] == 7000 && bm_out[1] == -32768 && bm_out[2] == 32767);

	/* 6. Wave-2 Dual AW88261 Fixed-Point 5-Band Q30 EQ frequency response verification */
	{
		static const double freqs[3] = { 350.0, 1200.0, 3600.0 };
		double music_db[3] = { 0.0, 0.0, 0.0 };
		struct redwood_speaker_dsp_state dsp;
		struct redwood_speaker_dsp_config cfg;

		/* BYPASS preset must be bit-exact passthrough */
		redwood_speaker_dsp_reset(&dsp, REDWOOD_DSP_PRESET_BYPASS);
		int16_t bp_in[16] = { 1234, -5678, 32767, -32768, 0, 1, -1, 16384, 500, -500, 100, -100, 42, -42, 777, -777 };
		int16_t bp_ref[16];
		memcpy(bp_ref, bp_in, sizeof(bp_in));
		redwood_speaker_dsp_process(&dsp, bp_in, 8u);
		assert(memcmp(bp_in, bp_ref, sizeof(bp_in)) == 0);

		for (int fi = 0; fi < 3; fi++) {
			redwood_speaker_dsp_reset(&dsp, REDWOOD_DSP_PRESET_MUSIC);
			redwood_speaker_dsp_default_config(REDWOOD_DSP_PRESET_MUSIC, &cfg);
			cfg.stereo_enable = 0u;
			cfg.drc_enable = 0u;
			redwood_speaker_dsp_set_config(&dsp, &cfg);

			double in_e = 0.0, out_e = 0.0;
			int16_t buf[960 * 2];
			for (int blk = 0; blk < 6; blk++) {
				for (int i = 0; i < 960; i++) {
					double t = (double)(blk * 960 + i) / 48000.0;
					int16_t s = (int16_t)lround(6000.0 * sin(2.0 * 3.14159265358979323846 * freqs[fi] * t));
					buf[2 * i] = s;
					buf[2 * i + 1] = s;
					if (blk >= 3) in_e += (double)s * (double)s;
				}
				redwood_speaker_dsp_process(&dsp, buf, 960u);
				if (blk >= 3) {
					for (int i = 0; i < 960; i++) {
						out_e += (double)buf[2 * i] * (double)buf[2 * i];
					}
				}
			}
			music_db[fi] = 10.0 * log10(out_e / in_e);
		}
		printf("  [PASS] Fixed-point 5-Band Q30 EQ (MUSIC): 350Hz=%+.2fdB, 1.2kHz=%+.2fdB, 3.6kHz=%+.2fdB\n",
		    music_db[0], music_db[1], music_db[2]);
		assert(music_db[0] > 1.2 && music_db[0] < 3.5);
		assert(music_db[1] < -1.0 && music_db[1] > -3.5);
		assert(music_db[2] > 1.0 && music_db[2] < 3.5);

		/* VOICE preset: attenuate 150 Hz rumble, boost 2.4 kHz vocal presence */
		double voice_150 = 0.0, voice_2400 = 0.0;
		for (int fi = 0; fi < 2; fi++) {
			double fhz = (fi == 0) ? 150.0 : 2400.0;
			redwood_speaker_dsp_reset(&dsp, REDWOOD_DSP_PRESET_VOICE);
			redwood_speaker_dsp_default_config(REDWOOD_DSP_PRESET_VOICE, &cfg);
			cfg.stereo_enable = 0u;
			cfg.drc_enable = 0u;
			redwood_speaker_dsp_set_config(&dsp, &cfg);
			double in_e = 0.0, out_e = 0.0;
			int16_t buf[960 * 2];
			for (int blk = 0; blk < 6; blk++) {
				for (int i = 0; i < 960; i++) {
					double t = (double)(blk * 960 + i) / 48000.0;
					int16_t s = (int16_t)lround(6000.0 * sin(2.0 * 3.14159265358979323846 * fhz * t));
					buf[2 * i] = s;
					buf[2 * i + 1] = s;
					if (blk >= 3) in_e += (double)s * (double)s;
				}
				redwood_speaker_dsp_process(&dsp, buf, 960u);
				if (blk >= 3) {
					for (int i = 0; i < 960; i++) {
						out_e += (double)buf[2 * i] * (double)buf[2 * i];
					}
				}
			}
			if (fi == 0) voice_150 = 10.0 * log10(out_e / in_e);
			else voice_2400 = 10.0 * log10(out_e / in_e);
		}
		printf("  [PASS] Fixed-point 5-Band Q30 EQ (VOICE): 150Hz=%+.2fdB, 2.4kHz=%+.2fdB\n",
		    voice_150, voice_2400);
		assert(voice_150 < -2.0 && voice_2400 > 1.5);
	}

	/* 7. Dual-AW88261 Stereo Field Balance: asymmetric L/R trim + M/S width + micro-delay align */
	{
		struct redwood_speaker_dsp_state dsp;
		struct redwood_speaker_dsp_config cfg;
		redwood_speaker_dsp_reset(&dsp, REDWOOD_DSP_PRESET_GAME);
		redwood_speaker_dsp_default_config(REDWOOD_DSP_PRESET_GAME, &cfg);
		cfg.eq_enable = 0u;
		cfg.drc_enable = 0u;
		cfg.stereo_enable = 1u;
		cfg.trim_l_q15 = REDWOOD_DSP_DEFAULT_TRIM_L; /* 30800 = -0.54 dB */
		cfg.trim_r_q15 = REDWOOD_DSP_DEFAULT_TRIM_R; /* 32768 =  0.00 dB */
		cfg.width_q15 = 40960u;                      /* 1.25x */
		cfg.delay_l = 0u;
		cfg.delay_r = 0u;
		redwood_speaker_dsp_set_config(&dsp, &cfg);

		/* Mono input: L gets trim_l (30800/32768), R gets 1.0x */
		int16_t mono_b[2] = { 10000, 10000 };
		redwood_speaker_dsp_process(&dsp, mono_b, 1u);
		assert(mono_b[0] >= 9395 && mono_b[0] <= 9405);
		assert(mono_b[1] == 10000);

		/* Pure anti-phase stereo input: M/S 1.25x widens R to -5000 and L to +5000*trim_l */
		int16_t wide_b[2] = { 4000, -4000 };
		redwood_speaker_dsp_process(&dsp, wide_b, 1u);
		assert(wide_b[1] == -5000);
		assert(wide_b[0] >= 4695 && wide_b[0] <= 4705);

		/* Micro-delay alignment: delay_l=3 delays L impulse by exact 3 samples while R stays at sample 0 */
		redwood_speaker_dsp_reset(&dsp, REDWOOD_DSP_PRESET_MUSIC);
		cfg.trim_l_q15 = 32768u; cfg.trim_r_q15 = 32768u; cfg.width_q15 = 32768u;
		cfg.delay_l = 3u; cfg.delay_r = 0u;
		redwood_speaker_dsp_set_config(&dsp, &cfg);
		int16_t imp[16];
		memset(imp, 0, sizeof(imp));
		imp[0] = 12000; imp[1] = 12000;
		redwood_speaker_dsp_process(&dsp, imp, 8u);
		assert(imp[1] == 12000 && imp[0] == 0 && imp[2] == 0 && imp[4] == 0 && imp[6] == 12000);

		/* Wave-6 AUD-3: Max micro-delay delay_l=8 MUST delay by exact 8 samples (no modulo-8 overwrite to 0!) */
		redwood_speaker_dsp_reset(&dsp, REDWOOD_DSP_PRESET_MUSIC);
		cfg.trim_l_q15 = 32768u; cfg.trim_r_q15 = 32768u; cfg.width_q15 = 32768u;
		cfg.delay_l = 8u; cfg.delay_r = 0u;
		redwood_speaker_dsp_set_config(&dsp, &cfg);
		int16_t imp8[32];
		memset(imp8, 0, sizeof(imp8));
		imp8[0] = 12000; imp8[1] = 12000;
		redwood_speaker_dsp_process(&dsp, imp8, 16u);
		assert(imp8[1] == 12000);
		for (int i = 0; i < 8; i++) {
			assert(imp8[2 * i] == 0);
		}
		assert(imp8[2 * 8] == 12000);
		/* Changing delay_l clears stale delay_buf samples cleanly */
		cfg.delay_l = 4u;
		redwood_speaker_dsp_set_config(&dsp, &cfg);
		int16_t zbuf[16];
		memset(zbuf, 0, sizeof(zbuf));
		redwood_speaker_dsp_process(&dsp, zbuf, 8u);
		for (int i = 0; i < 16; i++) {
			assert(zbuf[i] == 0);
		}
	}

	/* 8. Stereo-Linked Soft-Knee DRC + Zero-Clipping Peak Limiter under full-scale + EQ boost stress */
	{
		struct redwood_speaker_dsp_state dsp;
		redwood_speaker_dsp_reset(&dsp, REDWOOD_DSP_PRESET_MUSIC);
		int16_t hot[960 * 2];
		for (int blk = 0; blk < 6; blk++) {
			for (int i = 0; i < 960; i++) {
				if (blk == 0 && i < 64) {
					/* Hard square-wave transient at +-32767 */
					hot[2 * i] = (i & 1) ? 32767 : -32767;
					hot[2 * i + 1] = (i & 1) ? 32767 : -32767;
				} else if (blk == 5) {
					/* Asymmetric full-scale L with quiet R -> stereo-linked attenuation */
					hot[2 * i] = 32767;
					hot[2 * i + 1] = 8000;
				} else {
					/* Full-scale 350 Hz + 3.6 kHz sum hitting both positive MUSIC EQ peaks */
					double t = (double)(blk * 960 + i) / 48000.0;
					double v = 0.55 * sin(2.0 * 3.14159265358979323846 * 350.0 * t) +
					           0.55 * sin(2.0 * 3.14159265358979323846 * 3600.0 * t);
					if (v > 1.0) v = 1.0;
					if (v < -1.0) v = -1.0;
					int16_t s = (int16_t)lround(32767.0 * v);
					hot[2 * i] = s;
					hot[2 * i + 1] = s;
				}
			}
			redwood_speaker_dsp_process(&dsp, hot, 960u);
			for (int i = 0; i < 960 * 2; i++) {
				int32_t a = hot[i] < 0 ? -(int32_t)hot[i] : (int32_t)hot[i];
				assert(a <= (int32_t)REDWOOD_DSP_DEFAULT_CEILING);
			}
		}
		printf("  [PASS] Soft-knee DRC + Limiter: frames=%llu drc_f=%llu lim=%llu clip=%llu min_g=%u peak_out=%u (<=%u)\n",
		    (unsigned long long)dsp.stats.frames, (unsigned long long)dsp.stats.drc_active_frames,
		    (unsigned long long)dsp.stats.limiter_hits, (unsigned long long)dsp.stats.clipped_samples,
		    dsp.stats.min_gain_q15, dsp.stats.peak_out, REDWOOD_DSP_DEFAULT_CEILING);
		assert(dsp.stats.clipped_samples == 0u);
		assert(dsp.stats.peak_out <= REDWOOD_DSP_DEFAULT_CEILING);
		assert(dsp.stats.drc_active_frames > 0u);
		assert(dsp.stats.limiter_hits > 0u);
		assert(dsp.stats.min_gain_q15 < REDWOOD_DSP_Q15_ONE);
	}

	/* 9. 10 ms De-Pop Crossfade Ramp Engine: zero step click across SPEAKER -> BT_A2DP -> SPEAKER -> RECEIVER */
	{
		struct redwood_depop_ramp ramp;
		int16_t pbuf[960 * 2];
		int16_t prev_l = 20000;
		int32_t max_step = 0;

		redwood_depop_init(&ramp, REDWOOD_AUDIO_ROUTE_SPEAKER, true);
		/* Request hot switch SPEAKER -> BT_A2DP (external silence) */
		redwood_depop_request_route(&ramp, REDWOOD_AUDIO_ROUTE_BT_A2DP, false);
		for (int i = 0; i < 960; i++) { pbuf[2 * i] = 20000; pbuf[2 * i + 1] = 20000; }
		assert(redwood_depop_apply(&ramp, pbuf, 960u, false) == true);
		assert(redwood_depop_is_silent(&ramp) && ramp.active_route == REDWOOD_AUDIO_ROUTE_BT_A2DP);
		for (int i = 0; i < 960; i++) {
			int32_t d = (int32_t)pbuf[2 * i] - (int32_t)prev_l;
			if (d < 0) d = -d;
			if (d > max_step) max_step = d;
			prev_l = pbuf[2 * i];
		}
		/* Second half of 20 ms period MUST be strictly zero (clean hardware amp off window) */
		for (int i = 480; i < 960; i++) {
			assert(pbuf[2 * i] == 0 && pbuf[2 * i + 1] == 0);
		}
		/* Hot switch back BT_A2DP -> SPEAKER: smooth 10 ms fade-in */
		redwood_depop_request_route(&ramp, REDWOOD_AUDIO_ROUTE_SPEAKER, true);
		for (int i = 0; i < 960; i++) { pbuf[2 * i] = 20000; pbuf[2 * i + 1] = 20000; }
		(void)redwood_depop_apply(&ramp, pbuf, 960u, true);
		assert(ramp.mode == REDWOOD_DEPOP_OPEN && ramp.gain_q15 == REDWOOD_DSP_Q15_ONE);
		for (int i = 0; i < 960; i++) {
			int32_t d = (int32_t)pbuf[2 * i] - (int32_t)prev_l;
			if (d < 0) d = -d;
			if (d > max_step) max_step = d;
			prev_l = pbuf[2 * i];
		}
		printf("  [PASS] 10 ms De-Pop crossfade ramp: max adjacent sample delta=%d/32768 (<=64, transitions=%u)\n",
		    max_step, ramp.transitions);
		assert(max_step <= 64);
	}

	/* 10. VoLTE Downlink Volume Calibration (Receiver profile=10 + Speakerphone):
	 *     - Effective AW88261 hardware attenuation budget (zero regression on normal media!)
	 *     - Fixed-point voice downlink makeup gain + VOICE presence EQ + soft-knee DRC + 0-clip ceiling */
	{
		/* 10a. Hardware attenuation offset:
		 *  - Normal media (route=0, vmode=0): stays at 48 + extra (6.0 dB under Android Music)
		 *  - Receiver (route=1, vmode=2): drops Music's spurious 48 -> 0 + extra (+6.0 dB recovery,
		 *    matching Android stock profile=10 -13.5 dB ceiling), while preserving debug sound_below=720 -> 672
		 *  - Speakerphone (route=0, vmode=1): relaxes 48 -> 24 + extra (+3.0 dB recovery), honors <24 and >48 */
		assert(hakios_dada_effective_below(48u, 0u, 0u, 0u)   == 48u);
		assert(hakios_dada_effective_below(48u, 0u, 0u, 144u) == 192u);
		assert(hakios_dada_effective_below(48u, 1u, 2u, 0u)   == 0u);
		assert(hakios_dada_effective_below(48u, 1u, 2u, 144u) == 144u);
		assert(hakios_dada_effective_below(720u, 1u, 2u, 0u)  == 672u);
		assert(hakios_dada_effective_below(48u, 0u, 1u, 0u)   == 24u);
		assert(hakios_dada_effective_below(48u, 0u, 1u, 80u)  == 104u);
		assert(hakios_dada_effective_below(16u, 0u, 1u, 0u)   == 16u);
		assert(hakios_dada_effective_below(720u, 0u, 1u, 0u)  == 696u);

		/* 10b. Fixed-point Q15 gain table accuracy & +12 dB hard clamp */
		assert(redwood_voice_dl_gain_q15(0u) == 32768u);
		assert(redwood_voice_dl_gain_q15(48u) >= 65370u && redwood_voice_dl_gain_q15(48u) <= 65390u);
		assert(redwood_voice_dl_gain_q15(68u) >= 87170u && redwood_voice_dl_gain_q15(68u) <= 87210u);
		assert(redwood_voice_dl_gain_q15(96u) == redwood_voice_dl_gain_q15(200u));

		/* 10c. Realistic 10010 VoLTE speech RMS (peak ~2300 = -23 dBFS) & 35% peaks (11468 = -9.1 dBFS):
		 *      verify substantial positive vocal gain on BOTH Receiver and Speakerphone + mono symmetry! */
		struct redwood_voice_dl_state vdl;
		double rcv_1k_db = 0.0, spk_1k_db = 0.0, spk_2k4_db = 0.0, rcv_150_db = 0.0;
		for (int c = 0; c < 4; c++) {
			double fhz = (c == 2) ? 2400.0 : (c == 3) ? 150.0 : 1000.0;
			uint32_t vm = (c == 0 || c == 3) ? 2u : 1u;
			uint32_t g8 = (vm == 2u) ? REDWOOD_VOICE_DL_GAIN_RCV_DEFAULT : REDWOOD_VOICE_DL_GAIN_SPK_DEFAULT;
			double in_e = 0.0, out_e = 0.0;
			int16_t buf[960 * 2];

			redwood_voice_dl_reset(&vdl);
			for (int blk = 0; blk < 6; blk++) {
				for (int i = 0; i < 960; i++) {
					double t = (double)(blk * 960 + i) / 48000.0;
					int16_t s = (int16_t)lround(3000.0 * sin(2.0 * 3.14159265358979323846 * fhz * t));
					buf[2 * i] = s;
					buf[2 * i + 1] = s;
					if (blk >= 3) in_e += (double)s * (double)s;
				}
				redwood_voice_dl_process(&vdl, buf, 960u, vm, g8);
				if (vm == 2u) {
					for (int i = 0; i < 960; i++) {
						assert(buf[2 * i] == buf[2 * i + 1]); /* exact mono mirror preserved for top amp 0x34 */
					}
				}
				if (blk >= 3) {
					for (int i = 0; i < 960; i++) {
						out_e += (double)buf[2 * i] * (double)buf[2 * i];
					}
				}
			}
			double gdb = 10.0 * log10(out_e / in_e);
			if (c == 0) rcv_1k_db = gdb;
			else if (c == 1) spk_1k_db = gdb;
			else if (c == 2) spk_2k4_db = gdb;
			else rcv_150_db = gdb;
		}
		printf("  [PASS] VoLTE DL voice_dl: RCV 1kHz=%+.2fdB (150Hz=%+.2fdB), SPK 1kHz=%+.2fdB 2.4kHz=%+.2fdB\n",
		    rcv_1k_db, rcv_150_db, spk_1k_db, spk_2k4_db);
		assert(rcv_1k_db > 5.5 && rcv_1k_db < 8.5);
		assert(rcv_150_db < rcv_1k_db - 2.5); /* 260 Hz low-shelf cuts micro-earpiece rumble */
		assert(spk_1k_db > 8.0 && spk_1k_db < 11.0);
		assert(spk_2k4_db > spk_1k_db + 1.0); /* 2.4 kHz vocal intelligibility lift */

		/* 10d. Full-scale adversarial stress (+-32767 square + loud 2.4 kHz DTMF/ringback) on BOTH
		 *      Receiver & Speakerphone: STRICT zero clipping & exact ear/speaker ceiling enforcement! */
		for (int m = 0; m < 2; m++) {
			uint32_t vm = (m == 0) ? 2u : 1u;
			uint32_t g8 = (vm == 2u) ? REDWOOD_VOICE_DL_GAIN_RCV_DEFAULT : REDWOOD_VOICE_DL_GAIN_SPK_DEFAULT;
			uint32_t ceil_exp = (vm == 2u) ? REDWOOD_VOICE_DL_CEILING_RCV : REDWOOD_VOICE_DL_CEILING_SPK;
			int16_t hot[960 * 2];

			redwood_voice_dl_reset(&vdl);
			for (int blk = 0; blk < 5; blk++) {
				for (int i = 0; i < 960; i++) {
					int16_t s;
					if (blk == 0 && i < 64) {
						s = (i & 1) ? 32767 : -32767;
					} else {
						double t = (double)(blk * 960 + i) / 48000.0;
						s = (int16_t)lround(32767.0 * sin(2.0 * 3.14159265358979323846 * 2400.0 * t));
					}
					hot[2 * i] = s;
					hot[2 * i + 1] = s;
				}
				redwood_voice_dl_process(&vdl, hot, 960u, vm, g8);
				for (int i = 0; i < 960 * 2; i++) {
					int32_t a = hot[i] < 0 ? -(int32_t)hot[i] : (int32_t)hot[i];
					assert(a <= (int32_t)ceil_exp);
				}
			}
			assert(vdl.stats.clipped_samples == 0u);
			assert(vdl.stats.peak_out <= ceil_exp);
			assert(vdl.stats.drc_active_frames > 0u);
			assert(vdl.stats.limiter_hits > 0u);
		}
		/* Live mode transition (RECEIVER -> SPEAKER -> RECEIVER) cleanly resets filter history */
		redwood_voice_dl_reset(&vdl);
		int16_t tr[64 * 2];
		for (int i = 0; i < 64; i++) { tr[2 * i] = 11468; tr[2 * i + 1] = 11468; }
		redwood_voice_dl_process(&vdl, tr, 64u, 2u, REDWOOD_VOICE_DL_GAIN_RCV_DEFAULT);
		assert(vdl.last_vmode == 2u);
		redwood_voice_dl_process(&vdl, tr, 64u, 1u, REDWOOD_VOICE_DL_GAIN_SPK_DEFAULT);
		assert(vdl.last_vmode == 1u && vdl.stats.clipped_samples == 0u);
		printf("  [PASS] VoLTE DL safety ceiling (RCV<=%u, SPK<=%u, clip=0) & HW below budget verified\n",
		    REDWOOD_VOICE_DL_CEILING_RCV, REDWOOD_VOICE_DL_CEILING_SPK);

		/* Wave-90 FaceTime/VPIO voice mic gain calibration (-33 dB split analog+digital) & linear SPK DL gate */
		{
			uint32_t wg = 0u;
			int32_t tv = 0;

			/* NORMAL mode: 0 regression for Camera / Voice Memos (exact 14, +22 dB) */
			hakios_dada_mic_gains_for_mode(0u, 14u, 22, 33u, &wg, &tv);
			assert(wg == 14u && tv == 22);
			/* VOICE_SPEAKER & VOICE_EARPIECE default -33 dB: 10 analog steps (-15 dB -> 4) + -18 dB digital (+4 dB) */
			hakios_dada_mic_gains_for_mode(1u, 14u, 22, 33u, &wg, &tv);
			assert(wg == 4u && tv == 4);
			hakios_dada_mic_gains_for_mode(2u, 14u, 22, 33u, &wg, &tv);
			assert(wg == 4u && tv == 4);
			/* -30 dB override: 10 analog steps (-15 dB -> 4) + -15 dB digital (+7 dB) */
			hakios_dada_mic_gains_for_mode(1u, 14u, 22, 30u, &wg, &tv);
			assert(wg == 4u && tv == 7);
			/* 0 dB override preserves boot gain/vol */
			hakios_dada_mic_gains_for_mode(1u, 14u, 22, 0u, &wg, &tv);
			assert(wg == 14u && tv == 22);
			/* Low analog boot_gain clamps safely to even steps and pushes remainder to signed TXM vol */
			hakios_dada_mic_gains_for_mode(1u, 3u, 10, 33u, &wg, &tv);
			assert(wg == 1u && tv == -20);
			/* Extreme clamp bounds */
			hakios_dada_mic_gains_for_mode(1u, 99u, 99, 99u, &wg, &tv);
			assert(wg == 10u && tv == 7);

			/* Linear speakerphone downlink: default voice_dl_spk=0 bypasses SPK nonlinear DRC, keeps EARPIECE ON */
			assert(!hakios_dada_voice_dl_should_run(1u, 1u, 0u, REDWOOD_DSP_PRESET_VOICE));
			assert(hakios_dada_voice_dl_should_run(1u, 1u, 1u, REDWOOD_DSP_PRESET_VOICE));
			assert(hakios_dada_voice_dl_should_run(2u, 1u, 0u, REDWOOD_DSP_PRESET_VOICE));
			assert(!hakios_dada_voice_dl_should_run(2u, 0u, 1u, REDWOOD_DSP_PRESET_VOICE));
			assert(!hakios_dada_voice_dl_should_run(2u, 1u, 1u, REDWOOD_DSP_PRESET_BYPASS));
			assert(!hakios_dada_voice_dl_should_run(0u, 1u, 1u, REDWOOD_DSP_PRESET_VOICE));

			/* Wave-92 opposite-end speakerphone bottom-only mono routing (mutes top 0x34 L, drives bottom 0x35 R) */
			int16_t sp_pcm[4 * 2] = { 12000, 12000, 20000, 0, -32768, -32768, 32767, 32767 };
			hakios_dada_speakerphone_bottom_mono(NULL, 4u);
			hakios_dada_speakerphone_bottom_mono(sp_pcm, 0u);
			hakios_dada_speakerphone_bottom_mono(sp_pcm, 4u);
			assert(sp_pcm[0] == 0 && sp_pcm[1] == 12000);
			assert(sp_pcm[2] == 0 && sp_pcm[3] == 10000);
			assert(sp_pcm[4] == 0 && sp_pcm[5] == -32768);
			assert(sp_pcm[6] == 0 && sp_pcm[7] == 32767);
			printf("  [PASS] Wave-90/92 VPIO voice mic gain (-33dB), linear SPK DL & bottom-only mono (-18.5dB echo) verified\n");
		}

		/* Wave-7 C->Py real telemetry formatter E2E snapshot (converged AEC + zero-clip DSP/voice_dl) */
		struct hakios_dada_adv_snapshot adv_snap;
		struct hakios_dada_dsp_snapshot dsp_snap;
		char adv_buf[448], dsp_buf[480];
		memset(&adv_snap, 0, sizeof(adv_snap));
		adv_snap.route = REDWOOD_AUDIO_ROUTE_RECEIVER;
		adv_snap.rchg = 4u;
		adv_snap.spk_route = 1u;
		adv_snap.mic_mode = REDWOOD_MIC_MODE_DUAL_BEAM;
		adv_snap.mic_ch = 2u;
		adv_snap.mic_hw_ch = 2u;
		adv_snap.primary_amic = 3u;
		adv_snap.secondary_amic = 1u;
		adv_snap.aec_enable = 1u;
		adv_snap.mic_aec_enable = 1u;
		adv_snap.aec_frames = (st.frames_processed >= 25u) ? st.frames_processed : 40u;
		adv_snap.aec_dtd = st.dtd_triggers;
		adv_snap.aec_erle_x10 = erle_x10;
		adv_snap.ref_active = 1u;
		adv_snap.bt_srv = 1u;
		assert(hakios_dada_format_audio_adv_stats(&adv_snap, adv_buf, sizeof(adv_buf)) > 20u);
		memset(&dsp_snap, 0, sizeof(dsp_snap));
		redwood_speaker_dsp_default_config(REDWOOD_DSP_PRESET_VOICE, &dsp_snap.cfg);
		dsp_snap.stats.frames = 400u;
		dsp_snap.stats.min_gain_q15 = 30000u;
		dsp_snap.stats.peak_in = 16000u;
		dsp_snap.stats.peak_out = 15200u;
		dsp_snap.depop_transitions = 4u;
		dsp_snap.depop_silent = 1u;
		dsp_snap.vdl_enable = 1u;
		dsp_snap.vdl_gain_rcv = REDWOOD_VOICE_DL_GAIN_RCV_DEFAULT;
		dsp_snap.vdl_gain_spk = REDWOOD_VOICE_DL_GAIN_SPK_DEFAULT;
		dsp_snap.vdl_stats = vdl.stats;
		assert(hakios_dada_format_audio_dsp_stats(&dsp_snap, dsp_buf, sizeof(dsp_buf)) > 20u);
		printf("C2PY_AUDIO_ADV:%s\n", adv_buf);
		printf("C2PY_AUDIO_DSP:%s\n", dsp_buf);
	}

	/* 11. Wave-8: 50,000-step deterministic ASan+UBSan Audio/AEC/DSP/Ref-Ring/5-Way-Route fuzz */
	{
		uint32_t rng = 0x41554438u;
		uint64_t ref_wr = 4096ULL, ref_cur = 3136ULL;
		struct redwood_speaker_dsp_state fdsp;
		struct redwood_speaker_dsp_config fdcfg;
		struct hakios_dada_aec_state faec;
		redwood_speaker_dsp_reset(&fdsp, REDWOOD_DSP_PRESET_MUSIC);
		hakios_dada_aec_reset(&faec);
		uint32_t dsp_blocks = 0u, aec_blocks = 0u;

		for (uint32_t step = 0u; step < 50000u; step++) {
			rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;

			/* 11a. Ref-ring lag clamp & underflow guard (every step = 50,000x) */
			uint32_t adv_wr = (rng & 0x1fffu);
			ref_wr += adv_wr;
			if ((rng & 0x3fu) == 0u) {
				/* Inject cursor > written wrap/underflow edge */
				ref_cur = ref_wr + 1u + (rng & 0xffu);
			}
			uint32_t want = 1u + ((rng >> 13) % 960u);
			uint32_t got = hakios_dada_ref_ring_adjust(ref_wr, &ref_cur, want);
			assert(got <= want && ref_cur <= ref_wr);
			assert((ref_wr - ref_cur) <= 1920ULL);
			ref_cur += got;

			/* 11b. 5-way route arbitration + M7 voice params + effective_below (every step = 50,000x) */
			struct hakios_dada_route_plan frp;
			struct hakios_dada_voice_params fvp;
			uint32_t r_in = (rng >> 8) % 7u;
			uint32_t vm_in = (rng >> 11) & 3u;
			hakios_dada_audio_plan_route(r_in, vm_in, &frp);
			assert(frp.route <= 4u && frp.speaker_hw_route <= 2u);
			hakios_dada_voice_params_for(vm_in, &fvp);
			if (vm_in == 1u || vm_in == 2u) {
				assert(fvp.loopback_budget_ms == 100u);
			}
			uint32_t base_b = (rng >> 16) % 240u;
			uint32_t ios_ex = (rng >> 24) & 63u;
			uint32_t eff = hakios_dada_effective_below(base_b, frp.speaker_hw_route, vm_in, ios_ex);
			assert(eff <= base_b + ios_ex);

			/* 11c. Speaker DSP delay=0..8 + preset switching + full-scale stress (5,000 blocks) */
			if ((step % 10u) == 0u) {
				uint32_t pr = (rng >> 2) & 3u;
				redwood_speaker_dsp_default_config(pr, &fdcfg);
				fdcfg.delay_l = (rng >> 4) % 9u;
				fdcfg.delay_r = (rng >> 8) % 9u;
				redwood_speaker_dsp_set_config(&fdsp, &fdcfg);
				int16_t spcm[32];
				for (int i = 0; i < 32; i++) {
					rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
					spcm[i] = (i < 4) ? ((i & 1) ? 32767 : -32768) : (int16_t)(rng & 0xffffu);
				}
				redwood_speaker_dsp_process(&fdsp, spcm, 16u);
				assert(fdsp.cfg.delay_l <= REDWOOD_DSP_MAX_DELAY && fdsp.cfg.delay_r <= REDWOOD_DSP_MAX_DELAY);
				assert(fdsp.stats.frames == (uint64_t)(dsp_blocks + 1u) * 16u);
				assert(fdsp.stats.clipped_samples == 0u);
				if (fdsp.cfg.drc_enable != 0u) {
					for (int i = 0; i < 32; i++) {
						int32_t a = spcm[i] < 0 ? -(int32_t)spcm[i] : (int32_t)spcm[i];
						assert(a <= (int32_t)REDWOOD_DSP_DEFAULT_CEILING);
					}
				}
				dsp_blocks++;
			}

			/* 11d. Fixed-point Q15 NLMS AEC + 150 Hz HPF + Dual-Beam mix (5,000 blocks) */
			if ((step % 10u) == 5u) {
				struct redwood_aec_config fac;
				fac.enable = 1u;
				fac.hpf_enable = (rng & 1u);
				fac.step_shift = 1u + ((rng >> 1) % 5u);
				fac.dtd_thresh_q8 = 128u + ((rng >> 4) % 120u);
				int16_t far_b[32], near_b[32], stereo_b[64], mono_b[32];
				for (int i = 0; i < 32; i++) {
					rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
					far_b[i] = (int16_t)(rng & 0x7fffu) - 16384;
					near_b[i] = (int16_t)((rng >> 16) & 0xffffu);
					stereo_b[2 * i] = (i == 0) ? -32768 : far_b[i];
					stereo_b[2 * i + 1] = (i == 0) ? -32768 : near_b[i];
				}
				hakios_dada_mic_dual_beam_mix(stereo_b, mono_b, 32u);
				hakios_dada_aec_process(&faec, &fac, far_b, near_b, 32u);
				assert(faec.x_pos < HAKIOS_AEC_TAPS);
				assert(hakios_dada_aec_erle_x10(&faec) <= 900u);
				aec_blocks++;
			}
		}
		assert(dsp_blocks == 5000u && aec_blocks == 5000u);
		printf("  [PASS] Wave-8 50,000-step Audio ref-ring/route/DSP(%u)/AEC(%u) fuzz (ASan+UBSan clean)\n",
		    dsp_blocks, aec_blocks);
	}

	/* 12. Wave-14: Zero-pop AW88261 handshake, DSP/voice_dl history clear, BT/dark zero-idle parking,
	 *     & 10,000-step VoLTE+BT route-switching state machine fuzz */
	{
		/* 12a. hakios_dada_depop_local_ready(): holds depop at 0 while AW88261 watcher switches profile */
		assert(hakios_dada_depop_local_ready(false, true, 2u, 2u) == false);  /* External route -> muted */
		assert(hakios_dada_depop_local_ready(true,  true, 1u, 0u) == false);  /* Waiting for watcher SPEAKER->RECEIVER */
		assert(hakios_dada_depop_local_ready(true,  true, 1u, 1u) == true);   /* Watcher completed -> safe fade-in */
		assert(hakios_dada_depop_local_ready(true,  false, 1u, 0u) == true);  /* Non-AW88261 host -> ready */

		/* 12b. DSP & voice_dl zero-crossing history clear (zero stale impulse tail, preserves stats/cfg) */
		struct redwood_speaker_dsp_state cdsp;
		struct redwood_speaker_dsp_config ccfg;
		struct redwood_voice_dl_state cvdl;
		redwood_speaker_dsp_default_config(REDWOOD_DSP_PRESET_MUSIC, &ccfg);
		ccfg.delay_l = 8u;
		ccfg.delay_r = 8u;
		redwood_speaker_dsp_reset(&cdsp, REDWOOD_DSP_PRESET_MUSIC);
		redwood_speaker_dsp_set_config(&cdsp, &ccfg);
		redwood_voice_dl_reset(&cvdl);
		int16_t tone_p[128 * 2];
		for (int i = 0; i < 128; i++) {
			tone_p[2 * i] = 24000;
			tone_p[2 * i + 1] = -24000;
		}
		redwood_speaker_dsp_process(&cdsp, tone_p, 128u);
		redwood_voice_dl_process(&cvdl, tone_p, 128u, 1u, REDWOOD_VOICE_DL_GAIN_SPK_DEFAULT);
		uint64_t saved_dsp_frames = cdsp.stats.frames;
		uint64_t saved_vdl_frames = cvdl.stats.frames;
		assert(saved_dsp_frames == 128u && saved_vdl_frames == 128u && cdsp.env_q15 > 0u);
		redwood_speaker_dsp_clear_history(&cdsp);
		redwood_voice_dl_clear_history(&cvdl);
		assert(cdsp.stats.frames == saved_dsp_frames && cdsp.cfg.delay_l == 8u && cdsp.cfg.delay_r == 8u);
		assert(cdsp.env_q15 == 0u && cdsp.gain_q15 == REDWOOD_DSP_Q15_ONE && cdsp.delay_pos == 0u);
		assert(cvdl.stats.frames == saved_vdl_frames && cvdl.env_q15 == 0u && cvdl.gain_q15 == REDWOOD_DSP_Q15_ONE);
		int16_t zblk[64 * 2];
		memset(zblk, 0, sizeof(zblk));
		redwood_speaker_dsp_process(&cdsp, zblk, 64u);
		redwood_voice_dl_process(&cvdl, zblk, 64u, 2u, REDWOOD_VOICE_DL_GAIN_RCV_DEFAULT);
		for (int i = 0; i < 128; i++) {
			assert(zblk[i] == 0);
		}

		/* 12c. Zero-idle watcher (1 Hz during BT HFP / dark idle, 5 ms when route_pending or amps_on) */
		assert(hakios_dada_amp_watcher_sleep_ms_ex(false, 2u, false, 0u, false, false) == 1000u); /* BT HFP call */
		assert(hakios_dada_amp_watcher_sleep_ms_ex(false, 0u, false, 0u, false, false) == 1000u); /* BT A2DP */
		assert(hakios_dada_amp_watcher_sleep_ms_ex(false, 0u, false, 0u, true,  true)  == 1000u); /* Dark local idle */
		assert(hakios_dada_amp_watcher_sleep_ms_ex(false, 2u, true,  0u, false, false) == 5u);    /* Route switch pending! */
		assert(hakios_dada_amp_watcher_sleep_ms_ex(true,  2u, false, 0u, true,  false) == 5u);    /* Local amps active */
		assert(hakios_dada_amp_watcher_sleep_ms_ex(false, 0u, false, 0u, true,  false) == 200u);  /* Bright local idle */

		/* 12d. Bright-screen BT A2DP/HFP silent feeder parking after 0.5 s (25 periods) */
		assert(hakios_dada_feeder_can_park_ex(true, false, false, 2u, 0u, 0u, false, 25u, 500u, 490u, 1000u, false) == true);
		assert(hakios_dada_feeder_can_park_ex(true, false, false, 2u, 0u, 0u, true,  25u, 500u, 490u, 1000u, false) == false); /* depop busy */
		assert(hakios_dada_feeder_can_park_ex(true, false, false, 2u, 0u, 0u, false, 24u, 500u, 490u, 1000u, false) == false); /* < 0.5s */
		assert(hakios_dada_feeder_can_park_ex(true, false, false, 0u, 0u, 0u, false, 50u, 500u, 490u, 1000u, true)  == false); /* bright local */

		/* 12e. 10,000-step VoLTE+BT route-switch state machine fuzz with async watcher lag */
		struct redwood_depop_ramp sdep;
		struct redwood_speaker_dsp_state sdsp;
		struct redwood_voice_dl_state svdl;
		redwood_depop_init(&sdep, 0u, true);
		redwood_speaker_dsp_reset(&sdsp, REDWOOD_DSP_PRESET_VOICE);
		redwood_voice_dl_reset(&svdl);
		uint32_t hw_route = 0u, pending_lag = 0u, want_hw = 0u;
		uint32_t rng14 = 0x57313430u;
		uint32_t switch_clears = 0u, prev_tr = 0u;
		for (uint32_t step = 0u; step < 10000u; step++) {
			rng14 ^= rng14 << 13; rng14 ^= rng14 >> 17; rng14 ^= rng14 << 5;
			uint32_t r_req = (step % 7u == 0u) ? (rng14 % 5u) : want_hw;
			if (r_req > 4u) r_req = 0u;
			uint32_t vm = (rng14 >> 8) % 3u;
			struct hakios_dada_route_plan hrp;
			hakios_dada_audio_plan_route(r_req, vm, &hrp);
			if (hrp.speaker_hw_route != hw_route && pending_lag == 0u) {
				pending_lag = 1u + ((rng14 >> 12) & 3u); /* 1..4 periods async I2C watcher lag */
			}
			want_hw = r_req;
			bool local_rdy = hakios_dada_depop_local_ready(hrp.local_amp_allowed, true, hrp.speaker_hw_route, hw_route);
			if (hrp.speaker_hw_route != hw_route) {
				assert(!local_rdy);
			}
			redwood_depop_request_route(&sdep, hrp.speaker_hw_route, local_rdy);
			int16_t blk[64 * 2];
			for (int i = 0; i < 64; i++) {
				blk[2 * i] = 16000;
				blk[2 * i + 1] = -16000;
			}
			if (vm != 0u) {
				redwood_voice_dl_process(&svdl, blk, 64u, vm,
				    (vm == 2u) ? REDWOOD_VOICE_DL_GAIN_RCV_DEFAULT : REDWOOD_VOICE_DL_GAIN_SPK_DEFAULT);
			} else {
				redwood_speaker_dsp_process(&sdsp, blk, 64u);
			}
			bool sw = redwood_depop_apply(&sdep, blk, 64u, local_rdy);
			if (sw) {
				redwood_speaker_dsp_clear_history(&sdsp);
				redwood_voice_dl_clear_history(&svdl);
				switch_clears++;
			}
			assert(sdep.transitions >= prev_tr);
			prev_tr = sdep.transitions;
			assert(sdsp.stats.clipped_samples == 0u && svdl.stats.clipped_samples == 0u);
			if (pending_lag > 0u) {
				pending_lag--;
				if (pending_lag == 0u) {
					hw_route = hrp.speaker_hw_route;
				}
			}
		}
		assert(switch_clears > 200u);
		printf("  [PASS] Wave-14 10,000-step VoLTE+BT route-switch SM fuzz (clears=%u, depop_tr=%u, clip=0, ASan+UBSan clean)\n",
		    switch_clears, sdep.transitions);

		/* 12f. Wave-15 zero-pop external-route amp-off gate: waits up to 8 ticks (40 ms) for 10 ms fade-out */
		assert(hakios_dada_amp_watcher_should_wait_depop(true,  true,  false, 0u) == true);
		assert(hakios_dada_amp_watcher_should_wait_depop(true,  true,  false, 7u) == true);
		assert(hakios_dada_amp_watcher_should_wait_depop(true,  true,  false, 8u) == false); /* bounded 40 ms cap */
		assert(hakios_dada_amp_watcher_should_wait_depop(true,  true,  true,  0u) == false); /* already faded to 0 */
		assert(hakios_dada_amp_watcher_should_wait_depop(false, true,  false, 0u) == false); /* amps already OFF */
		assert(hakios_dada_amp_watcher_should_wait_depop(true,  false, false, 0u) == false); /* feeder not running */
		printf("  [PASS] Wave-15 zero-pop local->external amp-off de-pop gate verified\n");

		/* 12g. Wave-19 VoLTE <-> BT HFP/A2DP DSP-key crossfade & amp-ready zero-pop handshake */
		{
			uint32_t k_norm = hakios_dada_depop_route_key(REDWOOD_AUDIO_ROUTE_SPEAKER, 0u);
			uint32_t k_vspk = hakios_dada_depop_route_key(REDWOOD_AUDIO_ROUTE_SPEAKER, 1u);
			uint32_t k_vrcv = hakios_dada_depop_route_key(REDWOOD_AUDIO_ROUTE_RECEIVER, 2u);
			uint32_t k_a2dp = hakios_dada_depop_route_key(REDWOOD_AUDIO_ROUTE_BT_A2DP, 0u);
			uint32_t k_hfp  = hakios_dada_depop_route_key(REDWOOD_AUDIO_ROUTE_BT_HFP, 2u);
			assert(k_norm != k_vspk && k_vspk != k_vrcv && k_vrcv != k_a2dp && k_a2dp != k_hfp);
			uint32_t dec_r = 99u, dec_v = 99u;
			hakios_dada_depop_decode_key(k_vspk, &dec_r, &dec_v);
			assert(dec_r == REDWOOD_AUDIO_ROUTE_SPEAKER && dec_v == 1u);
			hakios_dada_depop_decode_key(k_vrcv, &dec_r, &dec_v);
			assert(dec_r == REDWOOD_AUDIO_ROUTE_RECEIVER && dec_v == 2u);

			/* VoLTE DTX hold waits for AW88261 amps_on=true before fade-in; normal media keeps immediate readiness */
			assert(hakios_dada_depop_local_ready_ex(true, true, 1u, 1u, false, true)  == false);
			assert(hakios_dada_depop_local_ready_ex(true, true, 1u, 1u, true,  true)  == true);
			assert(hakios_dada_depop_local_ready_ex(true, true, 0u, 0u, false, false) == true);
			assert(hakios_dada_depop_local_ready_ex(false, true, 2u, 2u, true, true)  == false);

			/* Multi-hop live 48 kHz PCM check: NORMAL -> VOICE_SPK -> RECEIVER -> BT_HFP -> RECEIVER (amps wait) */
			struct redwood_depop_ramp w19_r;
			redwood_depop_init(&w19_r, k_norm, true);
			struct { uint32_t route, vmode, hw_spk; bool amps_on; } hops[6] = {
				{ REDWOOD_AUDIO_ROUTE_SPEAKER,  1u, 0u, true  }, /* Music -> VoLTE Speakerphone (+8.5 dB DSP swap!) */
				{ REDWOOD_AUDIO_ROUTE_RECEIVER, 2u, 1u, true  }, /* Speakerphone -> Receiver */
				{ REDWOOD_AUDIO_ROUTE_BT_HFP,   2u, 2u, false }, /* Receiver -> BT HFP */
				{ REDWOOD_AUDIO_ROUTE_RECEIVER, 2u, 1u, false }, /* BT HFP -> Receiver while amp powering on (HOLD 0!) */
				{ REDWOOD_AUDIO_ROUTE_RECEIVER, 2u, 1u, true  }, /* Amp locked & unmuted -> smooth fade-in */
				{ REDWOOD_AUDIO_ROUTE_SPEAKER,  0u, 0u, true  }, /* Call end -> Normal Music */
			};
			int16_t prev_s = 20000;
			int32_t max_d = 0;
			for (int h = 0; h < 6; h++) {
				struct hakios_dada_route_plan hr;
				struct hakios_dada_voice_params hv;
				hakios_dada_audio_plan_route(hops[h].route, hops[h].vmode, &hr);
				hakios_dada_voice_params_for(hops[h].vmode, &hv);
				bool rdy = hakios_dada_depop_local_ready_ex(hr.local_amp_allowed, true,
				    hr.speaker_hw_route, hops[h].hw_spk, hops[h].amps_on, hv.hold_amps_on_dtx);
				uint32_t wkey = hakios_dada_depop_route_key(hr.route, hops[h].vmode);
				for (int p = 0; p < 2; p++) {
					int16_t buf[960 * 2];
					for (int i = 0; i < 960; i++) { buf[2 * i] = 20000; buf[2 * i + 1] = 20000; }
					redwood_depop_request_route(&w19_r, wkey, rdy);
					/* While fading out, active_route stays locked to outgoing key (never mid-fade DSP swap!) */
					if (w19_r.mode == REDWOOD_DEPOP_FADING_OUT && w19_r.pending_switch) {
						assert(w19_r.active_route != wkey);
					}
					(void)redwood_depop_apply(&w19_r, buf, 960u, rdy);
					if (h == 3) {
						/* While amp is still powering on after BT_HFP, output MUST stay exact 0 */
						assert(redwood_depop_is_silent(&w19_r));
						for (int i = 0; i < 960; i++) assert(buf[2 * i] == 0);
					}
					for (int i = 0; i < 960; i++) {
						int32_t d = (int32_t)buf[2 * i] - (int32_t)prev_s;
						if (d < 0) d = -d;
						if (d > max_d) max_d = d;
						prev_s = buf[2 * i];
					}
				}
			}
			assert(max_d <= 64);
			printf("  [PASS] Wave-19 6-hop VoLTE<->BT_HFP DSP-key & amp-ready zero-pop timeline: max_delta=%d/32768 (<=64)\n", max_d);
		}
	}

	/* 13. Wave-16: WCD9395 self-healing cold-start backoff + Q15 NLMS AEC DTD/low-energy/divergence guard */
	{
		/* 13a. hakios_dada_mic_up_retry_plan(): bounded 200ms -> 500ms -> passive wait (never kills mic thread) */
		uint32_t bms = 999u;
		assert(hakios_dada_mic_up_retry_plan(1u, 1u, false, &bms) == 1u && bms == 200u);
		assert(hakios_dada_mic_up_retry_plan(2u, 1u, false, &bms) == 1u && bms == 500u);
		assert(hakios_dada_mic_up_retry_plan(3u, 1u, false, &bms) == 2u && bms == 0u);
		assert(hakios_dada_mic_up_retry_plan(7u, 1u, false, &bms) == 2u && bms == 0u);
		assert(hakios_dada_mic_up_retry_plan(3u, 0u, false, &bms) == 0u && bms == 0u);
		assert(hakios_dada_mic_up_retry_plan(1u, 2u, true,  &bms) == 0u && bms == 0u);
		assert(hakios_dada_mic_up_retry_plan(1u, 1u, false, NULL) == 1u);

		/* 13b. Far-end silence DTD hold countdown (previously froze dtd_hold during quiet gaps) */
		struct hakios_dada_aec_state w16_st;
		struct redwood_aec_config w16_ac = { .enable = 1u, .hpf_enable = 0u, .step_shift = 2u, .dtd_thresh_q8 = 218u };
		hakios_dada_aec_reset(&w16_st);
		w16_st.dtd_hold = 480u;
		int16_t zfar[480], nsp[480];
		memset(zfar, 0, sizeof(zfar));
		for (int i = 0; i < 480; i++) nsp[i] = (int16_t)((i & 1) ? 4000 : -4000);
		hakios_dada_aec_process(&w16_st, &w16_ac, zfar, nsp, 480u);
		assert(w16_st.dtd_hold == 0u);

		/* 13c. Low far-end energy floor (< 65536): single-tap weak spike MUST NOT corrupt converged weights */
		hakios_dada_aec_reset(&w16_st);
		w16_st.w[4] = 16384; /* +0.50 Q15 */
		int32_t w_ref[HAKIOS_AEC_TAPS];
		memcpy(w_ref, w16_st.w, sizeof(w_ref));
		int16_t weak_far[128], burst_near[128];
		memset(weak_far, 0, sizeof(weak_far));
		for (int i = 0; i < 128; i++) {
			/* Single sparse 80-LSB spike -> energy = 6400 < 65536 even though far_peak = 80 > 64 */
			weak_far[i] = (i == 64) ? 80 : 0;
			burst_near[i] = 40;
		}
		hakios_dada_aec_process(&w16_st, &w16_ac, weak_far, burst_near, 128u);
		assert(memcmp(w_ref, w16_st.w, sizeof(w_ref)) == 0);

		/* 13d. Divergence guard: converged +0.5 echo path (default step_shift=3) has 0 false trips during
		 *      normal echo convergence, then sudden polarity inversion -> guard halves weights and
		 *      falls back cleanly to raw near-end PCM without howling/amplifying echo! */
		struct redwood_aec_config w16_def = { .enable = 1u, .hpf_enable = 0u, .step_shift = 3u, .dtd_thresh_q8 = 218u };
		hakios_dada_aec_reset(&w16_st);
		enum { W16_N = 960 * 6 };
		static int16_t w16_far[W16_N];
		static int16_t w16_near[W16_N];
		uint32_t w16_lfsr = 0xbeefu;
		for (int i = 0; i < W16_N; i++) {
			w16_lfsr = (w16_lfsr >> 1) ^ (-(int32_t)(w16_lfsr & 1u) & 0xb400u);
			w16_far[i] = (int16_t)(((int32_t)(w16_lfsr & 0x3fffu) - 8192));
			w16_near[i] = (i >= 4) ? (int16_t)(w16_far[i - 4] / 2) : 0;
		}
		for (int f = 0; f < 4; f++) {
			hakios_dada_aec_process(&w16_st, &w16_def, &w16_far[f * 960], &w16_near[f * 960], 960u);
		}
		assert(w16_st.w[4] > 12000 && w16_st.div_guard_triggers == 0u);
		int32_t w4_peak = w16_st.w[4];
		/* Sudden polarity inversion (acoustic path jump): y_hat = +0.5*x while d = -0.5*x -> |err| ~= 2*|d|! */
		int16_t jump_near[512], jump_orig[512];
		for (int i = 0; i < 512; i++) {
			int32_t idx = 4 * 960 + i;
			jump_orig[i] = (int16_t)(-(int32_t)w16_far[idx - 4] / 2);
			jump_near[i] = jump_orig[i];
		}
		hakios_dada_aec_process(&w16_st, &w16_def, &w16_far[4 * 960], jump_near, 512u);
		assert(w16_st.div_guard_triggers >= 1u);
		assert(w16_st.w[4] <= w4_peak / 2 + 1024); /* weights pulled back smoothly */
		/* After guard trips, tail samples fall back cleanly without runaway amplification */
		int32_t tail_max = 0, orig_max = 0;
		for (int i = 256; i < 512; i++) {
			int32_t a = jump_near[i] < 0 ? -jump_near[i] : jump_near[i];
			int32_t o = jump_orig[i] < 0 ? -jump_orig[i] : jump_orig[i];
			if (a > tail_max) tail_max = a;
			if (o > orig_max) orig_max = o;
		}
		assert(tail_max <= orig_max + (orig_max / 2) + 512);
		printf("  [PASS] Wave-16 WCD9395 retry planner + Q15 NLMS AEC divergence guard (div_trig=%u, w4 %d->%d) verified\n",
		    w16_st.div_guard_triggers, w4_peak, w16_st.w[4]);
	}

	printf("ALL_DAUDIO_ADV_TESTS_PASS\n");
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
#include <sched.h>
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
extern void redwood_audio_test_poll_bt(void);
extern void redwood_audio_test_set_kernel_aec(uint32_t enable);
extern uint32_t redwood_audio_test_get_route(void);
extern uint32_t redwood_audio_test_ramp_gain(void);
extern uint32_t redwood_audio_test_bt_poll_frames(bool acl_connected, bool bt_audio_active, bool debouncing);
extern double redwood_audio_test_pll_step(double *int_ppm, int64_t fill_frames, int64_t target_keep);
extern bool redwood_audio_test_ref_should_read_w22(int sink_fd, uint32_t want_open, uint32_t ramp_gain_q15);
extern void redwood_audio_test_ts_catchup_w22(UInt64 dt, UInt64 steps, Float64 eff_period, Float64 *frac_io, UInt64 *adv_i_out);
extern uint32_t redwood_audio_resolve_route(bool bt_hfp_active, bool bt_a2dp_active, bool usbc_connected, UInt32 spk_src);

struct redwood_mic_config {
	uint32_t mode, channels, primary_amic, secondary_amic, aec_enable, reserved;
};
#define REDWOOD_AUDIO_REF_MAX_FRAMES 480u
struct redwood_audio_ref_chunk {
	uint32_t frames_req, frames_got, route, active;
	int16_t samples[REDWOOD_AUDIO_REF_MAX_FRAMES];
};
#define REDWOOD_AUDIO_SET_VOICE_MODE _IOW('r', 5, uint32_t)
#define REDWOOD_AUDIO_SET_ROUTE      _IOW('r', 7, uint32_t)
#define REDWOOD_AUDIO_SET_MIC_CONFIG _IOW('r', 9, struct redwood_mic_config)
#define REDWOOD_AUDIO_READ_REF       _IOWR('r', 11, struct redwood_audio_ref_chunk)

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

#define FD_BASE 100
#define FD_SLOTS 32
enum fd_kind { FD_FREE = 0, FD_AUDIO = 1, FD_MIC = 2, FD_ADVERSARY = 3 };

static pthread_mutex_t g_fd_mtx = PTHREAD_MUTEX_INITIALIZER;
static enum fd_kind g_fd_kind[FD_SLOTS];
static uint32_t g_fd_bad_reads;
static uint64_t g_fd_good_mic_reads;
static bool g_ioctl_voice_supported = false;
static bool g_usbc_present = false;
static uint32_t g_kernel_voice_mode = 0;
static uint32_t g_kernel_route = 0;
static uint32_t g_kernel_voice_ioctl_calls = 0;
static uint32_t g_kernel_voice_sysctl_calls = 0;
static uint32_t g_kernel_vol_below = 0;
static uint32_t g_kernel_vol_muted = 0;
static uint32_t g_kernel_vol_calls = 0;
static struct redwood_mic_config g_kernel_mic_cfg = { 0, 1, 1, 3, 0, 0 };
static uint32_t g_kernel_mic_cfg_calls = 0;
static uint32_t g_ref_ioctl_calls = 0;
static uint32_t g_mic_open_seen_ch = 0;
static uint32_t g_mic_open_seen_cfg_calls = 0;
static bool g_fail_mic_cfg_ioctl = false;
static uint32_t g_prop_changes = 0;
static uint64_t g_clock = 1000000;
static char g_mock_bt_audio_link[256] = "";
static bool g_capture_audio_writes = false;
static int16_t g_audio_out_cap[4096 * 2];
static uint32_t g_audio_out_frames = 0;

void host_mach_timebase_info(mach_timebase_info_data_t *info) { info->numer = 125; info->denom = 3; }
UInt64 host_mach_absolute_time(void) { return __atomic_add_fetch(&g_clock, 1000, __ATOMIC_RELAXED); }

int host_access(const char *path, int mode) {
	(void)mode;
	if (strcmp(path, "/dev/redwood-usbaudio") == 0) return __atomic_load_n(&g_usbc_present, __ATOMIC_RELAXED) ? 0 : -1;
	return -1;
}

static int alloc_fd(enum fd_kind kind) {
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

int host_open(const char *path, int flags) {
	(void)flags;
	if (strcmp(path, "/dev/redwood-audio") == 0) return alloc_fd(FD_AUDIO);
	if (strcmp(path, "/dev/redwood-mic") == 0) {
		pthread_mutex_lock(&g_fd_mtx);
		g_mic_open_seen_ch = g_kernel_mic_cfg.channels;
		g_mic_open_seen_cfg_calls = g_kernel_mic_cfg_calls;
		pthread_mutex_unlock(&g_fd_mtx);
		return alloc_fd(FD_MIC);
	}
	if (strcmp(path, "/dev/dummy-reuse") == 0) return alloc_fd(FD_ADVERSARY);
	errno = ENOENT;
	return -1;
}

int host_close(int fd) {
	int idx = fd - FD_BASE;
	pthread_mutex_lock(&g_fd_mtx);
	assert(idx >= 0 && idx < FD_SLOTS && g_fd_kind[idx] != FD_FREE);
	g_fd_kind[idx] = FD_FREE;
	pthread_mutex_unlock(&g_fd_mtx);
	return 0;
}

ssize_t host_read(int fd, void *buf, size_t n) {
	int idx = fd - FD_BASE;
	pthread_mutex_lock(&g_fd_mtx);
	if (idx < 0 || idx >= FD_SLOTS || g_fd_kind[idx] != FD_MIC) {
		__atomic_add_fetch(&g_fd_bad_reads, 1u, __ATOMIC_RELAXED);
		pthread_mutex_unlock(&g_fd_mtx);
		errno = EBADF;
		return -1;
	}
	uint32_t ch = g_kernel_mic_cfg.channels;
	pthread_mutex_unlock(&g_fd_mtx);

	int16_t *p = (int16_t *)buf;
	size_t nsamples = n / sizeof(int16_t);
	if (ch == 2u) {
		for (size_t i = 0; i + 1 < nsamples; i += 2) {
			p[i] = 1000;      /* Bottom (L) */
			p[i + 1] = -2000; /* Top (R) */
		}
	} else {
		for (size_t i = 0; i < nsamples; i++) {
			p[i] = (int16_t)((i & 1u) ? 1200 : -1200);
		}
	}
	__atomic_add_fetch(&g_fd_good_mic_reads, 1u, __ATOMIC_RELAXED);
	pthread_mutex_lock(&g_fd_mtx);
	if (g_fd_kind[idx] != FD_MIC) {
		__atomic_add_fetch(&g_fd_bad_reads, 1u, __ATOMIC_RELAXED);
	}
	pthread_mutex_unlock(&g_fd_mtx);
	return (ssize_t)(nsamples * sizeof(int16_t));
}

ssize_t host_write(int fd, const void *buf, size_t n) {
	if (fd == 2) return (ssize_t)n;
	int idx = fd - FD_BASE;
	pthread_mutex_lock(&g_fd_mtx);
	bool ok = (idx >= 0 && idx < FD_SLOTS && g_fd_kind[idx] == FD_AUDIO);
	if (ok && g_capture_audio_writes && buf != NULL) {
		uint32_t f = (uint32_t)(n / (2u * sizeof(int16_t)));
		if (g_audio_out_frames + f <= 4096u) {
			memcpy(&g_audio_out_cap[g_audio_out_frames * 2u], buf, (size_t)f * 2u * sizeof(int16_t));
			g_audio_out_frames += f;
		}
	}
	pthread_mutex_unlock(&g_fd_mtx);
	if (!ok) { errno = EBADF; return -1; }
	return (ssize_t)n;
}

int host_ioctl(int fd, unsigned long req, ...) {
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
		const struct redwood_audio_volume *v = (const struct redwood_audio_volume *)arg;
		pthread_mutex_lock(&g_fd_mtx);
		g_kernel_vol_below = v->below;
		g_kernel_vol_muted = v->muted;
		g_kernel_vol_calls++;
		pthread_mutex_unlock(&g_fd_mtx);
		return 0;
	}
	if (req == REDWOOD_AUDIO_SET_VOICE_MODE) {
		pthread_mutex_lock(&g_fd_mtx);
		bool sup = g_ioctl_voice_supported;
		if (!sup && k == FD_AUDIO) {
			pthread_mutex_unlock(&g_fd_mtx);
			errno = ENOTTY;
			return -1;
		}
		g_kernel_voice_mode = *(const uint32_t *)arg;
		g_kernel_voice_ioctl_calls++;
		pthread_mutex_unlock(&g_fd_mtx);
		return 0;
	}
	if (req == REDWOOD_AUDIO_SET_ROUTE) {
		pthread_mutex_lock(&g_fd_mtx);
		g_kernel_route = *(const uint32_t *)arg;
		pthread_mutex_unlock(&g_fd_mtx);
		return 0;
	}
	if (req == REDWOOD_AUDIO_SET_MIC_CONFIG) {
		pthread_mutex_lock(&g_fd_mtx);
		if (g_fail_mic_cfg_ioctl) {
			pthread_mutex_unlock(&g_fd_mtx);
			errno = EIO;
			return -1;
		}
		g_kernel_mic_cfg = *(const struct redwood_mic_config *)arg;
		g_kernel_mic_cfg_calls++;
		pthread_mutex_unlock(&g_fd_mtx);
		return 0;
	}
	if (req == REDWOOD_AUDIO_READ_REF) {
		__atomic_fetch_add(&g_ref_ioctl_calls, 1u, __ATOMIC_RELAXED);
		struct redwood_audio_ref_chunk *c = (struct redwood_audio_ref_chunk *)arg;
		uint32_t req_f = c->frames_req > REDWOOD_AUDIO_REF_MAX_FRAMES ? REDWOOD_AUDIO_REF_MAX_FRAMES : c->frames_req;
		for (uint32_t i = 0; i < req_f; i++) {
			c->samples[i] = (i & 1u) ? -4444 : 3333;
		}
		c->frames_got = req_f;
		pthread_mutex_lock(&g_fd_mtx);
		c->route = g_kernel_route;
		pthread_mutex_unlock(&g_fd_mtx);
		c->active = 1u;
		return 0;
	}
	errno = ENOTTY;
	return -1;
}

int host_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
	if (strcmp(name, "hw.nx789j_bt_audio_link") == 0 && oldp != NULL && oldlenp != NULL) {
		pthread_mutex_lock(&g_fd_mtx);
		if (g_mock_bt_audio_link[0] == '\0') {
			pthread_mutex_unlock(&g_fd_mtx);
			errno = ENOENT;
			return -1;
		}
		size_t need = strlen(g_mock_bt_audio_link) + 1u;
		size_t copy = (*oldlenp < need) ? *oldlenp : need;
		memcpy(oldp, g_mock_bt_audio_link, copy);
		*oldlenp = copy;
		pthread_mutex_unlock(&g_fd_mtx);
		return 0;
	}
	if (strcmp(name, "hw.nx789j_voice_mode") == 0 && newp != NULL && newlen == sizeof(int)) {
		int v = *(const int *)newp;
		if (v < 0 || v > 2) { errno = EINVAL; return -1; }
		pthread_mutex_lock(&g_fd_mtx);
		g_kernel_voice_mode = (uint32_t)v;
		g_kernel_voice_sysctl_calls++;
		pthread_mutex_unlock(&g_fd_mtx);
		return 0;
	}
	if (strcmp(name, "hw.nx789j_audio_route") == 0 && newp != NULL && newlen == sizeof(int)) {
		pthread_mutex_lock(&g_fd_mtx);
		g_kernel_route = (uint32_t)(*(const int *)newp);
		pthread_mutex_unlock(&g_fd_mtx);
		return 0;
	}
	errno = ENOENT;
	return -1;
}

static OSStatus mock_props_changed(AudioServerPlugInHostRef h, AudioObjectID obj, UInt32 n, const AudioObjectPropertyAddress *addr) {
	(void)h; (void)obj; (void)addr;
	__atomic_add_fetch(&g_prop_changes, n, __ATOMIC_RELAXED);
	return 0;
}
static AudioServerPlugInHostInterface g_host_iface = { mock_props_changed, NULL, NULL, NULL, NULL };

static UInt32 get_u32(AudioServerPlugInDriverRef drv, AudioObjectID obj, UInt32 sel, UInt32 scope) {
	AudioObjectPropertyAddress a = { sel, scope, 0 };
	UInt32 val = 0, sz = 0;
	assert((*drv)->HasProperty(drv, obj, 0, &a));
	assert((*drv)->GetPropertyData(drv, obj, 0, &a, 0, NULL, sizeof(val), &sz, &val) == 0);
	assert(sz == sizeof(val));
	return val;
}

static volatile bool g_stress_stop;
static AudioServerPlugInDriverRef g_stress_drv;

static void *rt_reader_thread(void *arg) {
	(void)arg;
	int16_t buf[480 * 4];
	while (!__atomic_load_n(&g_stress_stop, __ATOMIC_ACQUIRE)) {
		memset(buf, 0x5a, sizeof(buf));
		OSStatus st = (*g_stress_drv)->DoIOOperation(g_stress_drv, OBJ_CODEC, OBJ_CODEC_IN,
		    1, 'read', 480, NULL, buf, NULL);
		assert(st == 0);
		for (int i = 0; i < 480; i++) {
			int16_t s = buf[i * 4];
			assert(buf[i * 4 + 1] == s && buf[i * 4 + 2] == s && buf[i * 4 + 3] == s);
		}
	}
	return NULL;
}

static void *fd_reuse_adversary_thread(void *arg) {
	(void)arg;
	while (!__atomic_load_n(&g_stress_stop, __ATOMIC_ACQUIRE)) {
		int fds[4];
		for (int i = 0; i < 4; i++) fds[i] = host_open("/dev/dummy-reuse", O_RDONLY);
		sched_yield();
		for (int i = 0; i < 4; i++) if (fds[i] >= 0) host_close(fds[i]);
	}
	return NULL;
}

/* Wave-12: 4-thread 30,000-op CoreAudio HAL ThreadSanitizer zero-race stress threads */
static AudioServerPlugInDriverRef g_tsan_drv;
static uint64_t g_tsan_ops[4];

static void *tsan_t0_lifecycle(void *arg) {
	(void)arg;
	uint32_t rng = 0x705A1001u;
	bool spk = false, rcv = false, cod = false;
	for (uint32_t i = 0; i < 7500u; i++) {
		rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
		uint32_t w = rng % 3u;
		if (w == 0u) {
			if (!spk) { assert((*g_tsan_drv)->StartIO(g_tsan_drv, OBJ_SPEAKER, 1) == 0); spk = true; }
			else      { assert((*g_tsan_drv)->StopIO(g_tsan_drv, OBJ_SPEAKER, 1) == 0); spk = false; }
		} else if (w == 1u) {
			if (!rcv) { assert((*g_tsan_drv)->StartIO(g_tsan_drv, OBJ_RECEIVER, 1) == 0); rcv = true; }
			else      { assert((*g_tsan_drv)->StopIO(g_tsan_drv, OBJ_RECEIVER, 1) == 0); rcv = false; }
		} else {
			if (!cod) { assert((*g_tsan_drv)->StartIO(g_tsan_drv, OBJ_CODEC, 1) == 0); cod = true; }
			else      { assert((*g_tsan_drv)->StopIO(g_tsan_drv, OBJ_CODEC, 1) == 0); cod = false; }
		}
		if ((i & 31u) == 0u) sched_yield();
	}
	if (cod) assert((*g_tsan_drv)->StopIO(g_tsan_drv, OBJ_CODEC, 1) == 0);
	if (rcv) assert((*g_tsan_drv)->StopIO(g_tsan_drv, OBJ_RECEIVER, 1) == 0);
	if (spk) assert((*g_tsan_drv)->StopIO(g_tsan_drv, OBJ_SPEAKER, 1) == 0);
	__atomic_store_n(&g_tsan_ops[0], 7500u, __ATOMIC_RELEASE);
	return NULL;
}

static void *tsan_t1_rt_io(void *arg) {
	(void)arg;
	uint32_t rng = 0x705A2002u;
	int16_t wr_buf[128 * 2];
	int16_t rd_buf[128 * 4];
	for (int k = 0; k < 128; k++) { wr_buf[2 * k] = 9000; wr_buf[2 * k + 1] = -9000; }
	for (uint32_t i = 0; i < 7500u; i++) {
		rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
		UInt32 nfr = 16u + (rng % 112u);
		uint32_t op = (rng >> 8) % 4u;
		if (op == 0u) {
			assert((*g_tsan_drv)->DoIOOperation(g_tsan_drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', nfr, NULL, wr_buf, NULL) == 0);
		} else if (op == 1u) {
			assert((*g_tsan_drv)->DoIOOperation(g_tsan_drv, OBJ_RECEIVER, OBJ_RECEIVER_OUT, 1, 'rite', nfr, NULL, wr_buf, NULL) == 0);
		} else if (op == 2u) {
			memset(rd_buf, 0, sizeof(rd_buf));
			assert((*g_tsan_drv)->DoIOOperation(g_tsan_drv, OBJ_CODEC, OBJ_CODEC_IN, 1, 'read', nfr, NULL, rd_buf, NULL) == 0);
		} else {
			Float64 zst = 0.0; UInt64 zht = 0, zsd = 0;
			AudioObjectID dev = ((rng >> 12) & 1u) ? OBJ_RECEIVER : OBJ_SPEAKER;
			__atomic_add_fetch(&g_clock, 3000000ULL, __ATOMIC_RELAXED);
			assert((*g_tsan_drv)->GetZeroTimeStamp(g_tsan_drv, dev, 1, &zst, &zht, &zsd) == 0);
		}
		assert(redwood_audio_test_ramp_gain() <= 32768u);
	}
	__atomic_store_n(&g_tsan_ops[1], 7500u, __ATOMIC_RELEASE);
	return NULL;
}

static void *tsan_t2_props(void *arg) {
	(void)arg;
	uint32_t rng = 0x705A3003u;
	AudioObjectPropertyAddress vol_a = { 'lcsv', 'glob', 0 };
	AudioObjectPropertyAddress db_a  = { 'lcdv', 'glob', 0 };
	AudioObjectPropertyAddress csrc_a = { 'scci', 'glob', 0 };
	AudioObjectPropertyAddress ssrc_a = { 'scci', 'glob', 0 };
	AudioObjectPropertyAddress run_a  = { 'goin', 'glob', 0 };
	AudioObjectPropertyAddress act_a  = { 'sact', 'glob', 0 };
	AudioObjectPropertyAddress unk_a  = { 'unkn', 'glob', 0 };
	static const UInt32 msrcs[3] = { 'imic', 'tmic', 'ster' };
	static const UInt32 ssrcs[2] = { 'spkr', 'earp' };
	for (uint32_t i = 0; i < 7500u; i++) {
		rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
		uint32_t op = rng % 6u;
		UInt32 sz = 0;
		if (op == 0u) {
			Float32 sc = (float)((rng >> 4) % 101u) / 100.0f;
			AudioObjectID vo = ((rng >> 12) & 1u) ? OBJ_RECEIVER_VOL : OBJ_SPEAKER_VOL;
			assert((*g_tsan_drv)->SetPropertyData(g_tsan_drv, vo, 0, &vol_a, 0, NULL, sizeof(sc), &sc) == 0);
		} else if (op == 1u) {
			Float32 out_v = 0.0f;
			AudioObjectID vo = ((rng >> 4) & 1u) ? OBJ_RECEIVER_VOL : OBJ_SPEAKER_VOL;
			AudioObjectPropertyAddress *pa = ((rng >> 5) & 1u) ? &db_a : &vol_a;
			assert((*g_tsan_drv)->GetPropertyData(g_tsan_drv, vo, 0, pa, 0, NULL, sizeof(out_v), &sz, &out_v) == 0);
		} else if (op == 2u) {
			UInt32 ms = msrcs[(rng >> 4) % 3u];
			assert((*g_tsan_drv)->SetPropertyData(g_tsan_drv, OBJ_CODEC_SRC, 0, &csrc_a, 0, NULL, sizeof(ms), &ms) == 0);
		} else if (op == 3u) {
			UInt32 ss = ssrcs[(rng >> 4) & 1u];
			assert((*g_tsan_drv)->SetPropertyData(g_tsan_drv, OBJ_SPEAKER_SRC, 0, &ssrc_a, 0, NULL, sizeof(ss), &ss) == 0);
		} else if (op == 4u) {
			UInt32 running = 0, active = 1;
			assert((*g_tsan_drv)->GetPropertyData(g_tsan_drv, OBJ_SPEAKER, 0, &run_a, 0, NULL, sizeof(running), &sz, &running) == 0);
			assert((*g_tsan_drv)->SetPropertyData(g_tsan_drv, OBJ_SPEAKER_OUT, 0, &act_a, 0, NULL, sizeof(active), &active) == 0);
			assert((*g_tsan_drv)->GetPropertyData(g_tsan_drv, OBJ_SPEAKER_OUT, 0, &act_a, 0, NULL, sizeof(active), &sz, &active) == 0);
		} else {
			assert(!(*g_tsan_drv)->HasProperty(g_tsan_drv, OBJ_SPEAKER, 0, &unk_a));
		}
	}
	__atomic_store_n(&g_tsan_ops[2], 7500u, __ATOMIC_RELEASE);
	return NULL;
}

static void *tsan_t3_bt_pll(void *arg) {
	(void)arg;
	uint32_t rng = 0x705A4004u;
	double ippm = 0.0;
	for (uint32_t i = 0; i < 7500u; i++) {
		rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
		uint32_t bk = rng % 4u;
		pthread_mutex_lock(&g_fd_mtx);
		if (bk == 0u) {
			snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
			    "srv=1 acl=1 sco=0 iso=0 a2dp=1 a2dp_codec=2 hfp_codec=0 hint=2 acl_tx=%u sco_tx=0 a2dp_tx=%u", i, i);
		} else if (bk == 1u) {
			snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
			    "srv=1 acl=1 sco=1 iso=0 a2dp=0 a2dp_codec=0 hfp_codec=2 hint=3 acl_tx=%u sco_tx=%u a2dp_tx=0", i, i);
		} else if (bk == 2u) {
			snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
			    "srv=0 acl=0 sco=0 iso=0 a2dp=0 a2dp_codec=0 hfp_codec=0 hint=0 acl_tx=0 sco_tx=0 a2dp_tx=0");
		} else {
			g_mock_bt_audio_link[0] = '\0';
		}
		pthread_mutex_unlock(&g_fd_mtx);
		__atomic_store_n(&g_usbc_present, ((rng >> 5) & 7u) == 0u, __ATOMIC_RELAXED);
		redwood_audio_test_poll_bt();
		redwood_audio_test_set_kernel_aec((rng >> 8) & 1u);
		assert(redwood_audio_test_get_route() <= 4u);
		double ppm = redwood_audio_test_pll_step(&ippm, (int64_t)((rng >> 10) % 32768u), 1920);
		assert(isfinite(ppm) && ppm >= -100.0 && ppm <= 100.0);
	}
	__atomic_store_n(&g_tsan_ops[3], 7500u, __ATOMIC_RELEASE);
	return NULL;
}

int
main(void)
{
	AudioServerPlugInDriverRef drv = redwood_audio_test_driver();
	assert((*drv)->Initialize(drv, &g_host_iface) == 0);

	/* 1. Route priority arbitration: BT_HFP > USBC > BT_A2DP > RECEIVER > SPEAKER */
	assert(redwood_audio_resolve_route(true,  true,  true,  'earp') == 3u); /* BT_HFP */
	assert(redwood_audio_resolve_route(false, true,  true,  'earp') == 4u); /* USBC */
	assert(redwood_audio_resolve_route(false, true,  false, 'earp') == 2u); /* BT_A2DP */
	assert(redwood_audio_resolve_route(false, false, false, 'earp') == 1u); /* RECEIVER */
	assert(redwood_audio_resolve_route(false, false, false, 'spkr') == 0u); /* SPEAKER */

	/* 2. M7 properties & multi-mic data sources ['imic', 'tmic', 'ster'] */
	assert(get_u32(drv, OBJ_SPEAKER, 'ring', 'glob') == 1920u);
	assert(get_u32(drv, OBJ_CODEC, 'pvpr', 'glob') == 1u);
	assert(get_u32(drv, OBJ_CODEC_SRC, 'scci', 'glob') == 'imic');
	{
		AudioObjectPropertyAddress a = { 'scai', 'glob', 0 };
		UInt32 items[4] = { 0 }, sz = 0;
		assert((*drv)->GetPropertyData(drv, OBJ_CODEC_SRC, 0, &a, 0, NULL, sizeof(items), &sz, items) == 0);
		assert(sz == 3u * sizeof(UInt32) && items[0] == 'imic' && items[1] == 'tmic' && items[2] == 'ster');
	}

	/* 3. Switch mic source -> 'tmic' (AMIC3 1ch) -> 'ster' (AMIC3+AMIC1 2ch true stereo) */
	AudioObjectPropertyAddress csrc = { 'scci', 'glob', 0 };
	UInt32 tmic = 'tmic', ster = 'ster', imic = 'imic', bad = 'xxxx';
	assert((*drv)->SetPropertyData(drv, OBJ_CODEC_SRC, 0, &csrc, 0, NULL, sizeof(bad), &bad) != 0);
	assert((*drv)->SetPropertyData(drv, OBJ_CODEC_SRC, 0, &csrc, 0, NULL, sizeof(tmic), &tmic) == 0);
	assert(g_kernel_mic_cfg.mode == 0u && g_kernel_mic_cfg.channels == 1u &&
	       g_kernel_mic_cfg.primary_amic == 3u && g_kernel_mic_cfg.secondary_amic == 1u);

	assert((*drv)->SetPropertyData(drv, OBJ_CODEC_SRC, 0, &csrc, 0, NULL, sizeof(ster), &ster) == 0);
	assert(get_u32(drv, OBJ_CODEC, 'ssrc', 'inpt') == 'ster');
	assert(g_kernel_mic_cfg.mode == 1u && g_kernel_mic_cfg.channels == 2u &&
	       g_kernel_mic_cfg.primary_amic == 3u && g_kernel_mic_cfg.secondary_amic == 1u);

	/* Verify true 2ch stereo de-interleaving [L, R, L, R] on OBJECT_CODEC_INPUT */
	assert((*drv)->StartIO(drv, OBJ_CODEC, 1) == 0);
	{
		int16_t sbuf[16 * 4];
		memset(sbuf, 0, sizeof(sbuf));
		assert((*drv)->DoIOOperation(drv, OBJ_CODEC, OBJ_CODEC_IN, 1, 'read', 16, NULL, sbuf, NULL) == 0);
		for (int i = 0; i < 16; i++) {
			assert(sbuf[i * 4 + 0] == 1000 && sbuf[i * 4 + 1] == -2000);
			assert(sbuf[i * 4 + 2] == 1000 && sbuf[i * 4 + 3] == -2000);
		}
	}
	assert((*drv)->StopIO(drv, OBJ_CODEC, 1) == 0);

	/* Verify aligned playback reference loopback via REDWOOD_AUDIO_READ_REF on OBJECT_SPEAKER_INPUT */
	{
		int16_t rbuf[512 * 2];
		memset(rbuf, 0, sizeof(rbuf));
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_IN, 1, 'read', 512, NULL, rbuf, NULL) == 0);
		for (int i = 0; i < 512; i++) {
			int16_t exp = ((i % 480) & 1) ? -4444 : 3333;
			assert(rbuf[i * 2] == exp && rbuf[i * 2 + 1] == exp);
		}
	}

	/* Restore 'imic' mono (primary_amic=0 defers to kernel NX789J AMIC3 / dadamic_amic= override) */
	assert((*drv)->SetPropertyData(drv, OBJ_CODEC_SRC, 0, &csrc, 0, NULL, sizeof(imic), &imic) == 0);
	assert(g_kernel_mic_cfg.mode == 0u && g_kernel_mic_cfg.channels == 1u &&
	       g_kernel_mic_cfg.primary_amic == 0u && g_kernel_mic_cfg.secondary_amic == 0u);

	/* 4. M7 full-duplex latency + earpiece route + ioctl/sysctl fallback (Plan C: kernel AEC default OFF) */
	assert((*drv)->StartIO(drv, OBJ_SPEAKER, 1) == 0);
	assert((*drv)->StartIO(drv, OBJ_CODEC, 1) == 0);
	assert(g_kernel_voice_mode == 1u && g_kernel_voice_sysctl_calls == 1u && g_kernel_mic_cfg.aec_enable == 0u);
	UInt32 out_lat = get_u32(drv, OBJ_SPEAKER, 'ltnc', 'outp') + get_u32(drv, OBJ_SPEAKER_OUT, 'ltnc', 'glob');
	UInt32 in_lat = get_u32(drv, OBJ_CODEC, 'ltnc', 'inpt') + get_u32(drv, OBJ_CODEC_IN, 'ltnc', 'glob');
	assert(out_lat == 3360u && in_lat == 1440u);

	AudioObjectPropertyAddress spk_src = { 'scci', 'glob', 0 };
	UInt32 earp = 'earp', spkr = 'spkr';
	g_ioctl_voice_supported = true;
	assert((*drv)->SetPropertyData(drv, OBJ_SPEAKER_SRC, 0, &spk_src, 0, NULL, sizeof(earp), &earp) == 0);
	assert(g_kernel_voice_mode == 2u && g_kernel_route == 1u && g_kernel_voice_ioctl_calls == 1u);
	assert((*drv)->SetPropertyData(drv, OBJ_SPEAKER_SRC, 0, &spk_src, 0, NULL, sizeof(spkr), &spkr) == 0);
	assert(g_kernel_route == 0u);
	assert((*drv)->StopIO(drv, OBJ_CODEC, 1) == 0);
	assert((*drv)->StopIO(drv, OBJ_SPEAKER, 1) == 0);

	/* 5. 2000-cycle multithreaded StartIO/StopIO vs RT codec_read() + fd-reuse adversary stress */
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
			assert((*drv)->SetPropertyData(drv, OBJ_SPEAKER_SRC, 0, &spk_src, 0, NULL, sizeof(r), &r) == 0);
		}
		if ((iter & 3) == 0) sched_yield();
		assert((*drv)->StopIO(drv, OBJ_CODEC, 1) == 0);
	}
	assert((*drv)->SetPropertyData(drv, OBJ_SPEAKER_SRC, 0, &spk_src, 0, NULL, sizeof(spkr), &spkr) == 0);
	assert((*drv)->StopIO(drv, OBJ_SPEAKER, 1) == 0);
	__atomic_store_n(&g_stress_stop, true, __ATOMIC_RELEASE);
	pthread_join(readers[0], NULL);
	pthread_join(readers[1], NULL);
	pthread_join(adv, NULL);

	assert(__atomic_load_n(&g_fd_bad_reads, __ATOMIC_ACQUIRE) == 0u);
	assert(__atomic_load_n(&g_fd_good_mic_reads, __ATOMIC_ACQUIRE) > 0u);
	printf("  [PASS] Stress: 2000 start/stop cycles, %llu clean mic reads, 0 bad/reused-fd reads, stereo+ref verified\n",
	    (unsigned long long)g_fd_good_mic_reads);

	/* 6. Wave-2: Glitch-free BT A2DP (SBC/AAC) <-> HFP (mSBC) <-> Speaker hot-switch & 10 ms de-pop ramp */
	{
		int16_t const_tone[480 * 2];
		for (int i = 0; i < 480; i++) {
			const_tone[2 * i] = 20000;
			const_tone[2 * i + 1] = 20000;
		}
		g_mock_bt_audio_link[0] = '\0';
		g_audio_out_frames = 0;
		g_capture_audio_writes = true;

		/* Start Speaker -> 480 samples fade-in + 480 samples steady full scale */
		assert((*drv)->StartIO(drv, OBJ_SPEAKER, 1) == 0);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		assert(redwood_audio_test_ramp_gain() == 32768u);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		assert(g_audio_out_cap[(480 + 10) * 2] == 20000);

		/* Hot-switch SPEAKER -> BT A2DP (SBC): must fade out smoothly to 0 in 480 samples, then stay 0 */
		snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
		    "srv=1 acl=1 sco=0 iso=0 a2dp=1 a2dp_codec=1 hfp_codec=0 hint=2 acl_tx=10 sco_tx=0 a2dp_tx=10");
		redwood_audio_test_poll_bt();
		assert(redwood_audio_test_get_route() == 2u && g_kernel_route == 2u);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		assert(redwood_audio_test_ramp_gain() == 0u);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		for (uint32_t i = 480u * 3u; i < 480u * 4u; i++) {
			assert(g_audio_out_cap[i * 2u] == 0 && g_audio_out_cap[i * 2u + 1u] == 0);
		}

		/* Upgrade BT A2DP -> BT HFP (mSBC): local output stays strictly silent */
		snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
		    "srv=1 acl=1 sco=1 iso=0 a2dp=1 a2dp_codec=1 hfp_codec=2 hint=3 acl_tx=20 sco_tx=5 a2dp_tx=10");
		redwood_audio_test_poll_bt();
		assert(redwood_audio_test_get_route() == 3u && g_kernel_route == 3u);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		for (uint32_t i = 480u * 4u; i < 480u * 5u; i++) {
			assert(g_audio_out_cap[i * 2u] == 0);
		}

		/* Return BT HFP -> BT A2DP (AAC) -> SPEAKER: smooth 10 ms fade-in back to 20000 */
		snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
		    "srv=1 acl=1 sco=0 iso=0 a2dp=1 a2dp_codec=2 hfp_codec=0 hint=2 acl_tx=30 sco_tx=5 a2dp_tx=20");
		redwood_audio_test_poll_bt();
		assert(redwood_audio_test_get_route() == 2u && g_kernel_route == 2u);

		snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
		    "srv=1 acl=0 sco=0 iso=0 a2dp=0 a2dp_codec=0 hfp_codec=0 hint=0 acl_tx=30 sco_tx=5 a2dp_tx=20");
		redwood_audio_test_poll_bt();
		assert(redwood_audio_test_get_route() == 0u && g_kernel_route == 0u);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		assert(redwood_audio_test_ramp_gain() == 32768u);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		assert(g_audio_out_cap[(480u * 6u + 10u) * 2u] == 20000);

		/* Verify ZERO pop across entire 3360-frame hot-switch timeline (max adjacent step <= 64) */
		int32_t max_delta = 0;
		for (uint32_t i = 1; i < g_audio_out_frames; i++) {
			int32_t d = (int32_t)g_audio_out_cap[i * 2u] - (int32_t)g_audio_out_cap[(i - 1u) * 2u];
			if (d < 0) d = -d;
			if (d > max_delta) max_delta = d;
		}
		printf("  [PASS] BT A2DP(SBC/AAC) <-> HFP(mSBC) <-> Speaker hot-switch: %u frames, max sample delta=%d/32768 (<=64)\n",
		    g_audio_out_frames, max_delta);
		assert(max_delta <= 64);

		g_capture_audio_writes = false;
		g_mock_bt_audio_link[0] = '\0';
		assert((*drv)->StopIO(drv, OBJ_SPEAKER, 1) == 0);

		/* 6c. Wave-14: Live SPEAKER <-> RECEIVER hot-switch smooth crossfade (ZERO 1-sample snap click!) */
		g_audio_out_frames = 0;
		g_capture_audio_writes = true;
		assert((*drv)->StartIO(drv, OBJ_SPEAKER, 1) == 0);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		assert(redwood_audio_test_ramp_gain() == 32768u);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		/* Hot-switch SPEAKER -> RECEIVER while streaming live tone: smooth 10ms fade-out -> 0 -> 10ms fade-in */
		assert((*drv)->SetPropertyData(drv, OBJ_SPEAKER_SRC, 0, &spk_src, 0, NULL, sizeof(earp), &earp) == 0);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		assert(redwood_audio_test_ramp_gain() < 1024u); /* hit exact 0 at sample 475, just beginning smooth fade-in */
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		assert(redwood_audio_test_ramp_gain() == 32768u);
		/* Hot-switch RECEIVER -> SPEAKER while streaming live tone: smooth crossfade again */
		assert((*drv)->SetPropertyData(drv, OBJ_SPEAKER_SRC, 0, &spk_src, 0, NULL, sizeof(spkr), &spkr) == 0);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		assert(redwood_audio_test_ramp_gain() < 1024u);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		assert(redwood_audio_test_ramp_gain() == 32768u);
		int32_t xfade_max_delta = 0;
		uint32_t zero_cross_hits = 0u;
		for (uint32_t i = 1u; i < g_audio_out_frames; i++) {
			int32_t d = (int32_t)g_audio_out_cap[i * 2u] - (int32_t)g_audio_out_cap[(i - 1u) * 2u];
			if (d < 0) d = -d;
			if (d > xfade_max_delta) xfade_max_delta = d;
			if (i >= 480u && g_audio_out_cap[i * 2u] == 0) zero_cross_hits++;
		}
		assert(xfade_max_delta <= 64 && zero_cross_hits >= 2u);
		printf("  [PASS] Wave-14 live SPEAKER<->RECEIVER crossfade: %u frames, max_delta=%d/32768 (<=64), zero_cross=%u\n",
		    g_audio_out_frames, xfade_max_delta, zero_cross_hits);
		g_capture_audio_writes = false;
		assert((*drv)->StopIO(drv, OBJ_SPEAKER, 1) == 0);

		/* 6d. Wave-15: Plan B live StartIO(OBJ_RECEIVER) / StopIO(OBJ_RECEIVER) while OBJ_SPEAKER streams
		 *     MUST perform smooth 10 ms crossfade (0 DC-step pop, max adjacent sample delta <= 64/32768)! */
		g_audio_out_frames = 0;
		g_capture_audio_writes = true;
		assert((*drv)->StartIO(drv, OBJ_SPEAKER, 1) == 0);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		assert(redwood_audio_test_ramp_gain() == 32768u);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		/* Hot-handoff Speaker -> Receiver (StartIO while Speaker still streaming) */
		assert((*drv)->StartIO(drv, OBJ_RECEIVER, 1) == 0);
		assert(g_kernel_route == 1u);
		assert((*drv)->DoIOOperation(drv, OBJ_RECEIVER, OBJ_RECEIVER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		assert(redwood_audio_test_ramp_gain() < 1024u); /* faded out smoothly to 0 before fading in */
		assert((*drv)->DoIOOperation(drv, OBJ_RECEIVER, OBJ_RECEIVER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		assert(redwood_audio_test_ramp_gain() == 32768u);
		/* Hot-handoff Receiver -> Speaker (StopIO while Speaker still streaming) */
		assert((*drv)->StopIO(drv, OBJ_RECEIVER, 1) == 0);
		assert(g_kernel_route == 0u);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		assert(redwood_audio_test_ramp_gain() < 1024u);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		assert(redwood_audio_test_ramp_gain() == 32768u);
		int32_t planb_max_delta = 0;
		uint32_t planb_zero_hits = 0u;
		for (uint32_t i = 1u; i < g_audio_out_frames; i++) {
			int32_t d = (int32_t)g_audio_out_cap[i * 2u] - (int32_t)g_audio_out_cap[(i - 1u) * 2u];
			if (d < 0) d = -d;
			if (d > planb_max_delta) planb_max_delta = d;
			if (i >= 480u && g_audio_out_cap[i * 2u] == 0) planb_zero_hits++;
		}
		assert(planb_max_delta <= 64 && planb_zero_hits >= 2u);
		printf("  [PASS] Wave-15 Plan B live StartIO/StopIO(RECEIVER) crossfade: %u frames, max_delta=%d/32768 (<=64), zero_cross=%u\n",
		    g_audio_out_frames, planb_max_delta, planb_zero_hits);
		g_capture_audio_writes = false;
		assert((*drv)->StopIO(drv, OBJ_SPEAKER, 1) == 0);

		/* 6b. Wave-6 AUD-5: Background GetZeroTimeStamp() 3-tick BT exit debounce (prevents 100ms flicker pops) */
		assert((*drv)->StartIO(drv, OBJ_SPEAKER, 1) == 0);
		Float64 z_st = 0.0;
		UInt64 z_ht = 0, z_sd = 0;
		snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
		    "srv=1 acl=1 sco=0 iso=0 a2dp=1 a2dp_codec=2 hfp_codec=0 hint=2 acl_tx=1 sco_tx=0 a2dp_tx=1");
		__atomic_add_fetch(&g_clock, 3000000ULL, __ATOMIC_RELAXED); /* > 100 ms @ 24 MHz */
		assert((*drv)->GetZeroTimeStamp(drv, OBJ_SPEAKER, 1, &z_st, &z_ht, &z_sd) == 0);
		assert(redwood_audio_test_get_route() == 2u); /* Immediate 0-tick entry into BT_A2DP */

		/* Brief 2-tick a2dp=0 flicker with srv=1 MUST stay on BT_A2DP (0 speaker pop!) */
		snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
		    "srv=1 acl=1 sco=0 iso=0 a2dp=0 a2dp_codec=0 hfp_codec=0 hint=0 acl_tx=2 sco_tx=0 a2dp_tx=1");
		__atomic_add_fetch(&g_clock, 3000000ULL, __ATOMIC_RELAXED);
		assert((*drv)->GetZeroTimeStamp(drv, OBJ_SPEAKER, 1, &z_st, &z_ht, &z_sd) == 0);
		assert(redwood_audio_test_get_route() == 2u);
		__atomic_add_fetch(&g_clock, 3000000ULL, __ATOMIC_RELAXED);
		assert((*drv)->GetZeroTimeStamp(drv, OBJ_SPEAKER, 1, &z_st, &z_ht, &z_sd) == 0);
		assert(redwood_audio_test_get_route() == 2u);

		/* 3rd consecutive drop exits smoothly to SPEAKER */
		__atomic_add_fetch(&g_clock, 3000000ULL, __ATOMIC_RELAXED);
		assert((*drv)->GetZeroTimeStamp(drv, OBJ_SPEAKER, 1, &z_st, &z_ht, &z_sd) == 0);
		assert(redwood_audio_test_get_route() == 0u);

		/* Controller down (srv=0) exits BT_HFP IMMEDIATELY without waiting 3 ticks */
		snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
		    "srv=1 acl=1 sco=1 iso=0 a2dp=0 a2dp_codec=0 hfp_codec=2 hint=3 acl_tx=3 sco_tx=3 a2dp_tx=1");
		__atomic_add_fetch(&g_clock, 3000000ULL, __ATOMIC_RELAXED);
		assert((*drv)->GetZeroTimeStamp(drv, OBJ_SPEAKER, 1, &z_st, &z_ht, &z_sd) == 0);
		assert(redwood_audio_test_get_route() == 3u);
		snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
		    "srv=0 acl=0 sco=0 iso=0 a2dp=0 a2dp_codec=0 hfp_codec=0 hint=0 acl_tx=3 sco_tx=3 a2dp_tx=1");
		__atomic_add_fetch(&g_clock, 3000000ULL, __ATOMIC_RELAXED);
		assert((*drv)->GetZeroTimeStamp(drv, OBJ_SPEAKER, 1, &z_st, &z_ht, &z_sd) == 0);
		assert(redwood_audio_test_get_route() == 0u);

		/* Wave-18 H4BC BT switch OFF (srv=1 but acl=0 sco=0 a2dp=0): exits BT_A2DP IMMEDIATELY (0-tick) */
		snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
		    "srv=1 acl=1 sco=0 iso=0 a2dp=1 a2dp_codec=2 hfp_codec=0 hint=2 acl_tx=4 sco_tx=3 a2dp_tx=2");
		__atomic_add_fetch(&g_clock, 3000000ULL, __ATOMIC_RELAXED);
		assert((*drv)->GetZeroTimeStamp(drv, OBJ_SPEAKER, 1, &z_st, &z_ht, &z_sd) == 0);
		assert(redwood_audio_test_get_route() == 2u);
		snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
		    "srv=1 acl=0 sco=0 iso=0 a2dp=0 a2dp_codec=0 hfp_codec=0 hint=0 acl_tx=4 sco_tx=3 a2dp_tx=2");
		__atomic_add_fetch(&g_clock, 3000000ULL, __ATOMIC_RELAXED);
		assert((*drv)->GetZeroTimeStamp(drv, OBJ_SPEAKER, 1, &z_st, &z_ht, &z_sd) == 0);
		assert(redwood_audio_test_get_route() == 0u);

		g_mock_bt_audio_link[0] = '\0';
		assert((*drv)->StopIO(drv, OBJ_SPEAKER, 1) == 0);
		printf("  [PASS] Wave-6/18 HAL background BT 3-tick exit debounce, srv=0 & H4BC acl=0 immediate recovery verified\n");

		/* 6e. Wave-19: Rapid mid-fade-out SPEAKER -> BT_HFP -> SPEAKER & -> RECEIVER bounce + fast pause/resume
		 *     MUST NEVER snap gain to 0 mid-ramp (0 DC-step pop, max adjacent sample delta <= 64/32768)! */
		g_audio_out_frames = 0;
		g_capture_audio_writes = true;
		assert((*drv)->StartIO(drv, OBJ_SPEAKER, 1) == 0);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		assert(redwood_audio_test_ramp_gain() == 32768u);
		/* Enter BT_HFP and advance ONLY 240 frames (5 ms mid-fade-out: g ~ 16384!) */
		snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
		    "srv=1 acl=1 sco=1 iso=0 a2dp=0 a2dp_codec=0 hfp_codec=2 hint=3 acl_tx=9 sco_tx=9 a2dp_tx=0");
		redwood_audio_test_poll_bt();
		assert(redwood_audio_test_get_route() == 3u);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 240, NULL, const_tone, NULL) == 0);
		uint32_t mid_g = redwood_audio_test_ramp_gain();
		assert(mid_g > 8000u && mid_g < 24000u);
		/* Rapid bounce back to SPEAKER mid-fade-out: must smoothly reverse up from mid_g (ZERO snap to 0!) */
		g_mock_bt_audio_link[0] = '\0';
		redwood_audio_test_poll_bt();
		assert(redwood_audio_test_get_route() == 0u);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		assert(redwood_audio_test_ramp_gain() == 32768u);
		/* Enter BT_HFP mid-fade-out again, then switch straight to RECEIVER mid-fade-out */
		snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
		    "srv=1 acl=1 sco=1 iso=0 a2dp=0 a2dp_codec=0 hfp_codec=2 hint=3 acl_tx=10 sco_tx=10 a2dp_tx=0");
		redwood_audio_test_poll_bt();
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 240, NULL, const_tone, NULL) == 0);
		g_mock_bt_audio_link[0] = '\0';
		assert((*drv)->SetPropertyData(drv, OBJ_SPEAKER_SRC, 0, &spk_src, 0, NULL, sizeof(earp), &earp) == 0);
		assert(redwood_audio_test_get_route() == 1u);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, const_tone, NULL) == 0);
		assert(redwood_audio_test_ramp_gain() == 32768u);
		int32_t w19_bounce_delta = 0;
		for (uint32_t i = 1u; i < g_audio_out_frames; i++) {
			int32_t d = (int32_t)g_audio_out_cap[i * 2u] - (int32_t)g_audio_out_cap[(i - 1u) * 2u];
			if (d < 0) d = -d;
			if (d > w19_bounce_delta) w19_bounce_delta = d;
		}
		assert(w19_bounce_delta <= 64);
		assert((*drv)->SetPropertyData(drv, OBJ_SPEAKER_SRC, 0, &spk_src, 0, NULL, sizeof(spkr), &spkr) == 0);
		g_capture_audio_writes = false;
		assert((*drv)->StopIO(drv, OBJ_SPEAKER, 1) == 0);
		printf("  [PASS] Wave-19 mid-fade-out SPEAKER<->BT_HFP<->RECEIVER bounce zero-pop: %u frames, max_delta=%d/32768 (<=64)\n",
		    g_audio_out_frames, w19_bounce_delta);

		/* 6f. Wave-20: Adaptive 40 ms BT reconnect poll cadence + cross-component kernel-route resync */
		assert(redwood_audio_test_bt_poll_frames(true, false, false) == 1920u);  /* ACL connected, awaiting A2DP/HFP */
		assert(redwood_audio_test_bt_poll_frames(false, true, true) == 1920u);   /* debouncing exit */
		assert(redwood_audio_test_bt_poll_frames(false, false, false) == 4800u); /* steady local idle = 100 ms */
		assert(redwood_audio_test_bt_poll_frames(true, true, false) == 4800u);   /* steady BT streaming = 100 ms */

		assert((*drv)->StartIO(drv, OBJ_SPEAKER, 1) == 0);
		/* Step 1: Headset ACL connects (a2dp=0) -> triggers 40 ms fast-poll window */
		snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
		    "srv=1 acl=1 sco=0 iso=0 a2dp=0 a2dp_codec=0 hfp_codec=0 hint=0 acl_tx=50 sco_tx=0 a2dp_tx=0");
		__atomic_add_fetch(&g_clock, 3000000ULL, __ATOMIC_RELAXED); /* > 100 ms */
		assert((*drv)->GetZeroTimeStamp(drv, OBJ_SPEAKER, 1, &z_st, &z_ht, &z_sd) == 0);
		assert(redwood_audio_test_get_route() == 0u);
		/* Step 2: Only 45 ms later (< 100 ms steady poll, > 40 ms fast-reconnect poll), A2DP starts -> caught immediately! */
		snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
		    "srv=1 acl=1 sco=0 iso=0 a2dp=1 a2dp_codec=2 hfp_codec=0 hint=2 acl_tx=55 sco_tx=0 a2dp_tx=5");
		__atomic_add_fetch(&g_clock, 1100000ULL, __ATOMIC_RELAXED); /* 45.8 ms @ 24 MHz */
		assert((*drv)->GetZeroTimeStamp(drv, OBJ_SPEAKER, 1, &z_st, &z_ht, &z_sd) == 0);
		assert(redwood_audio_test_get_route() == 2u && g_kernel_route == 2u);
		/* Step 3: Simulate external process resetting kernel route to 0 during rapid BT reset (acl_tx drops to 2) ->
		 * audio_plugin MUST idempotently resync g_kernel_route back to 2 (BT_A2DP) even though cached route==2! */
		pthread_mutex_lock(&g_fd_mtx);
		g_kernel_route = 0u;
		pthread_mutex_unlock(&g_fd_mtx);
		snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
		    "srv=1 acl=1 sco=0 iso=0 a2dp=1 a2dp_codec=2 hfp_codec=0 hint=2 acl_tx=2 sco_tx=0 a2dp_tx=1");
		__atomic_add_fetch(&g_clock, 3000000ULL, __ATOMIC_RELAXED);
		assert((*drv)->GetZeroTimeStamp(drv, OBJ_SPEAKER, 1, &z_st, &z_ht, &z_sd) == 0);
		assert(redwood_audio_test_get_route() == 2u && g_kernel_route == 2u);
		g_mock_bt_audio_link[0] = '\0';
		redwood_audio_test_poll_bt();
		assert((*drv)->StopIO(drv, OBJ_SPEAKER, 1) == 0);
		printf("  [PASS] Wave-20 HAL 40 ms fast-reconnect BT poll & rapid-reset kernel-route resync verified\n");
	}

	/* 7. Audit regression lock: LATENCY_MIC_STR_NORMAL == 480u (50 ms normal A/V sync),
	 *    +-100 ppm PI PLL bounds, external BT route AEC suppression, & non-48kHz rejection */
	{
		/* Normal mode Codec latency MUST be 1920 + 480 = 2400 frames (50 ms, never regress to 960u!) */
		UInt32 norm_mic_dev = get_u32(drv, OBJ_CODEC, 'ltnc', 'inpt');
		UInt32 norm_mic_str = get_u32(drv, OBJ_CODEC_IN, 'ltnc', 'glob');
		assert(norm_mic_dev == 1920u && norm_mic_str == 480u);

		/* PI PLL deadband (+-24), positive/negative servo, and +-100 ppm clamping */
		double ippm = 0.0;
		double t0 = redwood_audio_test_pll_step(&ippm, 1930, 1920);
		assert(ippm == 0.0 && t0 > 0.0 && t0 < 5.0);
		double tpos = redwood_audio_test_pll_step(&ippm, 1920 + 2000, 1920);
		assert(tpos == 100.0 && ippm > 0.0 && ippm <= 100.0);
		ippm = 0.0;
		double tneg = redwood_audio_test_pll_step(&ippm, 1920 - 2000, 1920);
		assert(tneg == -100.0 && ippm < 0.0 && ippm >= -100.0);

		/* Plan C (P1-1): Full-duplex local call keeps kernel 64-tap AEC OFF by default (VPIO owns AEC);
		 * opt-in enables kernel AEC on local voice routes and still suppresses it on external BT_HFP. */
		assert((*drv)->StartIO(drv, OBJ_SPEAKER, 1) == 0);
		assert((*drv)->StartIO(drv, OBJ_CODEC, 1) == 0);
		assert(g_kernel_mic_cfg.aec_enable == 0u);
		redwood_audio_test_set_kernel_aec(1u);
		assert(g_kernel_mic_cfg.aec_enable == 1u);
		snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
		    "srv=1 acl=1 sco=1 iso=0 a2dp=0 a2dp_codec=0 hfp_codec=2 hint=3 acl_tx=5 sco_tx=5 a2dp_tx=0");
		redwood_audio_test_poll_bt();
		assert(g_kernel_route == 3u && g_kernel_mic_cfg.aec_enable == 0u);
		g_mock_bt_audio_link[0] = '\0';
		redwood_audio_test_poll_bt();
		assert(g_kernel_route == 0u && g_kernel_mic_cfg.aec_enable == 1u);
		redwood_audio_test_set_kernel_aec(0u);
		assert(g_kernel_mic_cfg.aec_enable == 0u);
		assert((*drv)->StopIO(drv, OBJ_CODEC, 1) == 0);
		assert((*drv)->StopIO(drv, OBJ_SPEAKER, 1) == 0);

		/* Non-48kHz NominalSampleRate cleanly returns kAudioDeviceUnsupportedFormatError */
		AudioObjectPropertyAddress sr_addr = { 'nsrt', 'glob', 0 };
		Float64 bad_sr = 16000.0;
		assert((*drv)->SetPropertyData(drv, OBJ_SPEAKER, 0, &sr_addr, 0, NULL, sizeof(bad_sr), &bad_sr) == '!dat');
		printf("  [PASS] A/V sync 480u (50ms) lock, +-100ppm PI PLL, Plan C opt-in AEC gate & rate rejection verified\n");
	}

	/* 7b. Wave-22: External-route 0-ioctl speaker_ref_read() silence gate & ZeroTimeStamp sleep/wake clamp */
	{
		/* Pure speaker-ref gate matrix */
		assert(!redwood_audio_test_ref_should_read_w22(-1, 1u, 32768u)); /* no sink */
		assert( redwood_audio_test_ref_should_read_w22(5,  1u, 32768u)); /* local open */
		assert( redwood_audio_test_ref_should_read_w22(5,  0u, 16384u)); /* fading out to BT: still audible */
		assert(!redwood_audio_test_ref_should_read_w22(5,  0u, 0u));     /* external route silent: 0-ioctl! */

		/* End-to-end: BT_HFP fade-out -> DoIOOperation(OBJ_SPEAKER_IN) does ZERO ioctls & returns pure silence */
		assert((*drv)->StartIO(drv, OBJ_SPEAKER, 1) == 0);
		int16_t ref_buf[64 * 2];
		memset(ref_buf, 0x7f, sizeof(ref_buf));
		uint32_t ref_before = __atomic_load_n(&g_ref_ioctl_calls, __ATOMIC_RELAXED);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_IN, 1, 'read', 64, NULL, ref_buf, NULL) == 0);
		assert(__atomic_load_n(&g_ref_ioctl_calls, __ATOMIC_RELAXED) == ref_before + 1u);
		assert(ref_buf[0] == 3333 && ref_buf[1] == 3333);

		/* Switch to BT_HFP and pump 512 frames so local de-pop ramp reaches 0 */
		snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
		    "srv=1 acl=1 sco=1 iso=0 a2dp=0 a2dp_codec=0 hfp_codec=2 hint=3 acl_tx=9 sco_tx=9 a2dp_tx=0");
		redwood_audio_test_poll_bt();
		assert(redwood_audio_test_get_route() == 3u);
		int16_t spk_pcm[512 * 2];
		for (int i = 0; i < 512 * 2; i++) spk_pcm[i] = 10000;
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 512, NULL, spk_pcm, NULL) == 0);
		assert(redwood_audio_test_ramp_gain() == 0u);

		/* Now speaker_ref_read() MUST zero buffer with ZERO REDWOOD_AUDIO_READ_REF ioctls! */
		memset(ref_buf, 0x55, sizeof(ref_buf));
		ref_before = __atomic_load_n(&g_ref_ioctl_calls, __ATOMIC_RELAXED);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_IN, 1, 'read', 64, NULL, ref_buf, NULL) == 0);
		assert(__atomic_load_n(&g_ref_ioctl_calls, __ATOMIC_RELAXED) == ref_before);
		for (int i = 0; i < 64 * 2; i++) assert(ref_buf[i] == 0);

		/* Clear BT link -> back to local SPEAKER -> ref ioctl resumes */
		g_mock_bt_audio_link[0] = '\0';
		redwood_audio_test_poll_bt();
		assert(redwood_audio_test_get_route() == 0u);
		ref_before = __atomic_load_n(&g_ref_ioctl_calls, __ATOMIC_RELAXED);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_IN, 1, 'read', 64, NULL, ref_buf, NULL) == 0);
		assert(__atomic_load_n(&g_ref_ioctl_calls, __ATOMIC_RELAXED) == ref_before + 1u);
		assert(ref_buf[0] == 3333);

		/* Pure ZeroTimeStamp large-jump catch-up clamp: host_time <= now & frac in [0, 1) */
		{
			Float64 frac = 0.999999;
			UInt64 adv_i = 0;
			/* Exact boundary where (steps * eff_period + frac) > dt by 0.999999 ticks */
			redwood_audio_test_ts_catchup_w22(1000000ULL, 1000ULL, 1000.0, &frac, &adv_i);
			assert(adv_i == 1000000ULL && frac == 0.0);

			/* Multi-hour (4 h) sleep jump with fractional period */
			frac = 0.75;
			UInt64 dt4h = 4ULL * 3600ULL * 24000000ULL;
			Float64 eff = 960000.125;
			UInt64 steps4h = (UInt64)((Float64)dt4h / eff);
			redwood_audio_test_ts_catchup_w22(dt4h, steps4h, eff, &frac, &adv_i);
			assert(adv_i <= dt4h && frac >= 0.0 && frac < 1.0);

			/* Corrupted frac (< 0, >= 1, NaN) heals cleanly */
			frac = -0.5;
			redwood_audio_test_ts_catchup_w22(500000ULL, 10ULL, 40000.25, &frac, &adv_i);
			assert(adv_i == 400002ULL && frac >= 0.0 && frac < 1.0);
			frac = 1.75;
			redwood_audio_test_ts_catchup_w22(500000ULL, 10ULL, 40000.25, &frac, &adv_i);
			assert(adv_i == 400002ULL && frac >= 0.0 && frac < 1.0);
			frac = 0.0 / 0.0;
			redwood_audio_test_ts_catchup_w22(500000ULL, 10ULL, 40000.25, &frac, &adv_i);
			assert(adv_i == 400002ULL && frac >= 0.0 && frac < 1.0);
		}

		/* End-to-end 2-hour sleep/wake wall-clock jump via GetZeroTimeStamp: host_time <= now */
		{
			Float64 z_st0 = 0.0, z_st1 = 0.0;
			UInt64 z_ht0 = 0, z_ht1 = 0, z_sd0 = 0, z_sd1 = 0;
			assert((*drv)->GetZeroTimeStamp(drv, OBJ_SPEAKER, 1, &z_st0, &z_ht0, &z_sd0) == 0);
			__atomic_fetch_add(&g_clock, 7200ULL * 24000000ULL, __ATOMIC_RELAXED);
			assert((*drv)->GetZeroTimeStamp(drv, OBJ_SPEAKER, 1, &z_st1, &z_ht1, &z_sd1) == 0);
			UInt64 cur_now = __atomic_load_n(&g_clock, __ATOMIC_RELAXED);
			assert(z_ht1 >= z_ht0 && z_ht1 <= cur_now && z_st1 > z_st0);
		}
		assert((*drv)->StopIO(drv, OBJ_SPEAKER, 1) == 0);
		printf("  [PASS] Wave-22 external-route 0-ioctl speaker_ref silence gate & 2h/4h ZeroTimeStamp clamp verified\n");
	}

	/* 8. Plan B (P0-2): Dedicated VirtualAudio "Receiver" HAL device (Built-In Receiver safety,
	 *    mutual exclusion with Speaker, slot-1 mono mirroring, VPIO ref loopback & BT HFP handoff) */
	{
		/* Plugin device list exposes 5 devices incl. OBJ_RECEIVER; TranslateUIDToDevice("Receiver") matches */
		AudioObjectPropertyAddress dev_list_a = { 'dev#', 'glob', 0 };
		UInt32 devs[8] = { 0 }, sz = 0;
		assert((*drv)->GetPropertyData(drv, OBJ_PLUGIN, 0, &dev_list_a, 0, NULL, sizeof(devs), &sz, devs) == 0);
		assert(sz == 5u * sizeof(UInt32) && devs[4] == OBJ_RECEIVER);

		CFStringRef rcv_uid = CFSTR("Receiver");
		AudioObjectPropertyAddress uid_a = { 'uidd', 'glob', 0 };
		AudioObjectID resolved = 0;
		assert((*drv)->GetPropertyData(drv, OBJ_PLUGIN, 0, &uid_a, sizeof(rcv_uid), &rcv_uid, sizeof(resolved), &sz, &resolved) == 0);
		assert(resolved == OBJ_RECEIVER);

		/* Only Speaker may be default device; Receiver is explicit call-route only, supports 'pvpr'=1,
		 * exposes OBJ_RECEIVER_VOL, and MUST NOT advertise ('mute','outp',4) so Device_Receiver_Aspen
		 * takes the Built-In Receiver port creation branch cleanly. */
		assert(get_u32(drv, OBJ_SPEAKER,  'dflt', 'glob') == 1u);
		assert(get_u32(drv, OBJ_RECEIVER, 'dflt', 'glob') == 0u);
		assert(get_u32(drv, OBJ_RECEIVER, 'sflt', 'glob') == 0u);
		assert(get_u32(drv, OBJ_RECEIVER, 'pvpr', 'glob') == 1u);
		assert(get_u32(drv, OBJ_RECEIVER_VOL, 'stdv', 'glob') == OBJ_RECEIVER);
		/* VirtualAudio Device_Receiver_Aspen queries ('vdb#'/'vold', 'outp', 3) for Built-In Receiver ('prec'):
		 * OBJ_RECEIVER_VOL MUST report element=3 and [-36, 0] dB, while OBJ_SPEAKER_VOL stays element=0 [-48, 0] dB! */
		assert(get_u32(drv, OBJ_SPEAKER_VOL,  'cscp', 'glob') == 'outp');
		assert(get_u32(drv, OBJ_SPEAKER_VOL,  'celm', 'glob') == 0u);
		assert(get_u32(drv, OBJ_RECEIVER_VOL, 'cscp', 'glob') == 'outp');
		assert(get_u32(drv, OBJ_RECEIVER_VOL, 'celm', 'glob') == 3u);
		{
			AudioObjectPropertyAddress rng_a = { 'lcdr', 'glob', 0 };
			AudioValueRange spk_r = { 0, 0 }, rcv_r = { 0, 0 };
			assert((*drv)->GetPropertyData(drv, OBJ_SPEAKER_VOL, 0, &rng_a, 0, NULL, sizeof(spk_r), &sz, &spk_r) == 0);
			assert(sz == sizeof(spk_r) && fabs(spk_r.mMinimum - (-48.0)) < 1e-6 && fabs(spk_r.mMaximum) < 1e-6);
			assert((*drv)->GetPropertyData(drv, OBJ_RECEIVER_VOL, 0, &rng_a, 0, NULL, sizeof(rcv_r), &sz, &rcv_r) == 0);
			assert(sz == sizeof(rcv_r) && fabs(rcv_r.mMinimum - (-36.0)) < 1e-6 && fabs(rcv_r.mMaximum) < 1e-6);

			AudioObjectPropertyAddress s2db_a = { 'lcsd', 'glob', 0 };
			AudioObjectPropertyAddress db2s_a = { 'lcds', 'glob', 0 };
			Float32 cv = 0.5f;
			assert((*drv)->GetPropertyData(drv, OBJ_RECEIVER_VOL, 0, &s2db_a, 0, NULL, sizeof(cv), &sz, &cv) == 0);
			assert(fabsf(cv - (-18.0f)) < 1e-4f);
			assert((*drv)->GetPropertyData(drv, OBJ_RECEIVER_VOL, 0, &db2s_a, 0, NULL, sizeof(cv), &sz, &cv) == 0);
			assert(fabsf(cv - 0.5f) < 1e-4f);
		}
		{
			AudioObjectPropertyAddress mute4 = { 'mute', 'outp', 4 };
			assert(!(*drv)->HasProperty(drv, OBJ_RECEIVER, 0, &mute4));
		}
		UInt32 rcv_lat = get_u32(drv, OBJ_RECEIVER, 'ltnc', 'outp') + get_u32(drv, OBJ_RECEIVER_OUT, 'ltnc', 'glob');
		assert(rcv_lat == 3360u); /* 70 ms jitter-safe call output (matches 1920 prefill + 2x960 in-flight) */

		/* Independent Speaker vs Receiver volumes (reproduces exact call-entry sequence):
		 * 1) Quiet Speaker media volume (0.25 -> -36.0 dB, below=288) sets kernel while Speaker active.
		 * 2) VirtualAudio pre-sets Receiver volume (0.5 -> -18.0 dB, below=144) BEFORE StartIO(Receiver):
		 *    must NOT clobber Speaker's live volume or leak Speaker's -36 dB into Receiver! */
		AudioObjectPropertyAddress vol_a = { 'lcsv', 'glob', 0 };
		AudioObjectPropertyAddress voldb_a = { 'lcdv', 'glob', 0 };
		Float32 v_spk_quiet = 0.25f, v_half = 0.5f, v_full = 1.0f, v_read = 0.0f;
		assert((*drv)->SetPropertyData(drv, OBJ_SPEAKER_VOL, 0, &vol_a, 0, NULL, sizeof(v_spk_quiet), &v_spk_quiet) == 0);
		assert(g_kernel_vol_below == 288u && g_kernel_vol_muted == 0u);
		assert((*drv)->SetPropertyData(drv, OBJ_RECEIVER_VOL, 0, &vol_a, 0, NULL, sizeof(v_half), &v_half) == 0);
		assert((*drv)->GetPropertyData(drv, OBJ_RECEIVER_VOL, 0, &vol_a, 0, NULL, sizeof(v_read), &sz, &v_read) == 0);
		assert(fabsf(v_read - 0.5f) < 1e-4f);
		assert((*drv)->GetPropertyData(drv, OBJ_SPEAKER_VOL, 0, &vol_a, 0, NULL, sizeof(v_read), &sz, &v_read) == 0);
		assert(fabsf(v_read - 0.25f) < 1e-4f);
		assert(g_kernel_vol_below == 288u); /* Receiver idle -> Speaker live volume preserved */

		/* Receiver Tap Stream Input (OBJ_RECEIVER_IN) returns aligned VPIO reference loopback */
		{
			int16_t rbuf[128 * 2];
			memset(rbuf, 0, sizeof(rbuf));
			assert((*drv)->DoIOOperation(drv, OBJ_RECEIVER, OBJ_RECEIVER_IN, 1, 'read', 128, NULL, rbuf, NULL) == 0);
			for (int i = 0; i < 128; i++) {
				int16_t exp = (i & 1) ? -4444 : 3333;
				assert(rbuf[i * 2] == exp && rbuf[i * 2 + 1] == exp);
			}
		}

		/* Start Receiver + Codec: auto-switches to VOICE_EARPIECE (2) + ROUTE_RECEIVER (1), kernel AEC stays OFF (0),
		 * AND immediately pushes pre-set Receiver volume (-18.0 dB -> below=144) instead of Speaker's -36 dB (288)! */
		g_audio_out_frames = 0;
		g_capture_audio_writes = true;
		assert((*drv)->StartIO(drv, OBJ_RECEIVER, 1) == 0);
		assert((*drv)->StartIO(drv, OBJ_CODEC, 1) == 0);
		assert(g_kernel_voice_mode == 2u && g_kernel_route == 1u && g_kernel_mic_cfg.aec_enable == 0u);
		assert(g_kernel_vol_below == 144u && g_kernel_vol_muted == 0u);

		/* Live Vol+ during Receiver call via SetPropertyData('lcdv') updates kernel immediately;
		 * concurrent background Speaker volume edit does NOT overwrite active Receiver volume! */
		{
			Float32 db_up = -3.0f, db_max = 0.0f, v_spk_bg = 0.125f;
			assert((*drv)->SetPropertyData(drv, OBJ_RECEIVER_VOL, 0, &voldb_a, 0, NULL, sizeof(db_up), &db_up) == 0);
			assert(g_kernel_vol_below == 24u && g_kernel_vol_muted == 0u);
			assert((*drv)->SetPropertyData(drv, OBJ_RECEIVER_VOL, 0, &voldb_a, 0, NULL, sizeof(db_max), &db_max) == 0);
			assert(g_kernel_vol_below == 0u && g_kernel_vol_muted == 0u);
			assert((*drv)->SetPropertyData(drv, OBJ_SPEAKER_VOL, 0, &vol_a, 0, NULL, sizeof(v_spk_bg), &v_spk_bg) == 0);
			assert(g_kernel_vol_below == 0u); /* Receiver still owns kernel volume */
		}

		/* L-only voice PCM [16000, 0] MUST be mono-mirrored to [16000, 16000] so top amp 0x34 (slot 1) plays cleanly */
		int16_t l_only[480 * 2], spk_bad[480 * 2];
		for (int i = 0; i < 480; i++) {
			l_only[2 * i] = 16000;
			l_only[2 * i + 1] = 0;
			spk_bad[2 * i] = -30000;
			spk_bad[2 * i + 1] = -30000;
		}
		assert((*drv)->DoIOOperation(drv, OBJ_RECEIVER, OBJ_RECEIVER_OUT, 1, 'rite', 480, NULL, l_only, NULL) == 0);
		assert(redwood_audio_test_ramp_gain() == 32768u);
		assert((*drv)->DoIOOperation(drv, OBJ_RECEIVER, OBJ_RECEIVER_OUT, 1, 'rite', 480, NULL, l_only, NULL) == 0);
		assert(g_audio_out_frames == 960u);
		assert(g_audio_out_cap[(480u + 16u) * 2u] == 16000 && g_audio_out_cap[(480u + 16u) * 2u + 1u] == 16000);

		/* Mutual exclusion: overlapping StartIO(Speaker) + WriteMix while Receiver is active MUST be dropped
		 * and MUST NOT flip kernel route out of safe RECEIVER profile=10 */
		assert((*drv)->StartIO(drv, OBJ_SPEAKER, 1) == 0);
		assert(g_kernel_voice_mode == 2u && g_kernel_route == 1u);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, spk_bad, NULL) == 0);
		assert(g_audio_out_frames == 960u); /* dropped cleanly! */

		/* BT HFP takeover during Receiver call overrides route to BT_HFP (3), then restores RECEIVER (1) */
		snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
		    "srv=1 acl=1 sco=1 iso=0 a2dp=0 a2dp_codec=0 hfp_codec=2 hint=3 acl_tx=9 sco_tx=9 a2dp_tx=0");
		redwood_audio_test_poll_bt();
		assert(g_kernel_route == 3u && redwood_audio_test_get_route() == 3u);
		g_mock_bt_audio_link[0] = '\0';
		redwood_audio_test_poll_bt();
		assert(g_kernel_route == 1u && redwood_audio_test_get_route() == 1u);

		/* Handoff to speakerphone: StopIO(Receiver) while Speaker+Codec running switches smoothly to
		 * VOICE_SPEAKER (1) + SPEAKER (0) AND immediately restores Speaker's own volume (0.125 -> -42 dB = 336)! */
		assert((*drv)->StopIO(drv, OBJ_RECEIVER, 1) == 0);
		assert(g_kernel_voice_mode == 1u && g_kernel_route == 0u);
		assert(g_kernel_vol_below == 336u && g_kernel_vol_muted == 0u);
		assert((*drv)->SetPropertyData(drv, OBJ_SPEAKER_VOL, 0, &vol_a, 0, NULL, sizeof(v_full), &v_full) == 0);
		assert(g_kernel_vol_below == 0u);
		assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', 480, NULL, spk_bad, NULL) == 0);
		assert(g_audio_out_frames == 1440u && redwood_audio_test_ramp_gain() == 32768u);

		g_capture_audio_writes = false;
		assert((*drv)->StopIO(drv, OBJ_CODEC, 1) == 0);
		assert((*drv)->StopIO(drv, OBJ_SPEAKER, 1) == 0);
		assert(g_kernel_voice_mode == 0u && g_kernel_route == 0u);
		printf("  [PASS] Plan B dedicated Receiver HAL device: UID/mute4/dflt=0/slot1-mirror/mutex/BT-HFP/speakerphone handoff verified\n");
	}

	/* 9. Wave-11: 25,000-step deterministic CoreAudio HAL multi-route / BT 3-tick debounce /
	 *    Receiver mutex / volume / de-pop / PI PLL strict ASan+LSan+UBSan fuzz */
	{
		uint32_t rng = 0x48414C31u;
		uint32_t io_rd = 0u, io_wr = 0u, bt_polls = 0u, pll_steps = 0u, hfp_aec_zero = 0u;
		int16_t pcm_io[256 * 4];
		memset(pcm_io, 0, sizeof(pcm_io));
		for (int i = 0; i < 256; i++) {
			pcm_io[2 * i] = (int16_t)((i & 1) ? 12000 : -12000);
			pcm_io[2 * i + 1] = (int16_t)((i & 1) ? -6000 : 6000);
		}
		double ippm = 0.0;
		bool spk_on = false, rcv_on = false, cod_on = false;
		AudioObjectPropertyAddress csrc_a = { 'scci', 'glob', 0 };
		AudioObjectPropertyAddress ssrc_a = { 'scci', 'glob', 0 };
		AudioObjectPropertyAddress vol_a = { 'lcsv', 'glob', 0 };
		AudioObjectPropertyAddress db_a = { 'lcdv', 'glob', 0 };
		static const UInt32 mic_srcs[4] = { 'imic', 'tmic', 'ster', 'xxxx' };
		static const UInt32 spk_srcs[3] = { 'spkr', 'earp', 'xxxx' };
		g_capture_audio_writes = false;
		g_mock_bt_audio_link[0] = '\0';

		for (uint32_t step = 0u; step < 25000u; step++) {
			rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
			uint32_t op = rng % 10u;

			if (op == 0u) {
				/* Toggle Speaker / Receiver / Codec StartIO & StopIO */
				uint32_t which = (rng >> 4) % 3u;
				if (which == 0u) {
					if (!spk_on) { assert((*drv)->StartIO(drv, OBJ_SPEAKER, 1) == 0); spk_on = true; }
					else         { assert((*drv)->StopIO(drv, OBJ_SPEAKER, 1) == 0); spk_on = false; }
				} else if (which == 1u) {
					if (!rcv_on) { assert((*drv)->StartIO(drv, OBJ_RECEIVER, 1) == 0); rcv_on = true; }
					else         { assert((*drv)->StopIO(drv, OBJ_RECEIVER, 1) == 0); rcv_on = false; }
				} else {
					if (!cod_on) { assert((*drv)->StartIO(drv, OBJ_CODEC, 1) == 0); cod_on = true; }
					else         { assert((*drv)->StopIO(drv, OBJ_CODEC, 1) == 0); cod_on = false; }
				}
			} else if (op == 1u) {
				/* Mic & Speaker data source mutations (including invalid 4CC rejection) */
				UInt32 ms = mic_srcs[(rng >> 4) & 3u];
				OSStatus st_m = (*drv)->SetPropertyData(drv, OBJ_CODEC_SRC, 0, &csrc_a, 0, NULL, sizeof(ms), &ms);
				if (ms == 'xxxx') assert(st_m != 0); else assert(st_m == 0);
				UInt32 ss = spk_srcs[(rng >> 6) % 3u];
				OSStatus st_s = (*drv)->SetPropertyData(drv, OBJ_SPEAKER_SRC, 0, &ssrc_a, 0, NULL, sizeof(ss), &ss);
				if (ss == 'xxxx') assert(st_s != 0); else assert(st_s == 0);
			} else if (op == 2u) {
				/* Independent Speaker & Receiver scalar/dB volume fuzz (incl. OOB clamping) */
				AudioObjectID vobj = ((rng >> 4) & 1u) ? OBJ_RECEIVER_VOL : OBJ_SPEAKER_VOL;
				if ((rng >> 5) & 1u) {
					Float32 sc = -0.25f + (float)((rng >> 6) % 151u) / 100.0f;
					assert((*drv)->SetPropertyData(drv, vobj, 0, &vol_a, 0, NULL, sizeof(sc), &sc) == 0);
				} else {
					Float32 db = -60.0f + (float)((rng >> 6) % 67u);
					assert((*drv)->SetPropertyData(drv, vobj, 0, &db_a, 0, NULL, sizeof(db), &db) == 0);
				}
				assert(g_kernel_vol_below <= 512u);
			} else if (op <= 4u) {
				/* Live BT link state + background GetZeroTimeStamp() 3-tick debounce & Plan C AEC gate */
				uint32_t bkind = (rng >> 4) % 6u;
				if (bkind == 0u) {
					snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
					    "srv=1 acl=1 sco=0 iso=0 a2dp=1 a2dp_codec=2 hfp_codec=0 hint=2 acl_tx=%u sco_tx=0 a2dp_tx=%u",
					    step, step);
				} else if (bkind == 1u) {
					snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
					    "srv=1 acl=1 sco=1 iso=0 a2dp=0 a2dp_codec=0 hfp_codec=2 hint=3 acl_tx=%u sco_tx=%u a2dp_tx=0",
					    step, step);
				} else if (bkind == 2u) {
					snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
					    "srv=1 acl=1 sco=0 iso=0 a2dp=0 a2dp_codec=0 hfp_codec=0 hint=0 acl_tx=%u sco_tx=0 a2dp_tx=0",
					    step);
				} else if (bkind == 3u) {
					snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link),
					    "srv=0 acl=0 sco=0 iso=0 a2dp=0 a2dp_codec=0 hfp_codec=0 hint=0 acl_tx=0 sco_tx=0 a2dp_tx=0");
				} else if (bkind == 4u) {
					snprintf(g_mock_bt_audio_link, sizeof(g_mock_bt_audio_link), "garbage_bt_link_state=%u", rng);
				} else {
					g_mock_bt_audio_link[0] = '\0';
				}
				if ((rng >> 8) & 1u) {
					redwood_audio_test_set_kernel_aec((rng >> 9) & 1u);
				}
				if ((rng >> 10) & 1u) {
					redwood_audio_test_poll_bt();
				} else if (spk_on || rcv_on) {
					Float64 z_st = 0.0;
					UInt64 z_ht = 0, z_sd = 0;
					__atomic_add_fetch(&g_clock, 3000000ULL, __ATOMIC_RELAXED);
					AudioObjectID tobj = rcv_on ? OBJ_RECEIVER : OBJ_SPEAKER;
					assert((*drv)->GetZeroTimeStamp(drv, tobj, 1, &z_st, &z_ht, &z_sd) == 0);
				}
				bt_polls++;
				uint32_t rt = redwood_audio_test_get_route();
				assert(rt <= 4u);
				if (rt == 3u) {
					assert(g_kernel_mic_cfg.aec_enable == 0u);
					hfp_aec_zero++;
				}
			} else if (op <= 6u) {
				/* Real-time DoIOOperation write & read (de-pop ramp bounded <= 32768) */
				UInt32 nfr = 16u + ((rng >> 4) % 240u);
				if (rcv_on) {
					assert((*drv)->DoIOOperation(drv, OBJ_RECEIVER, OBJ_RECEIVER_OUT, 1, 'rite', nfr, NULL, pcm_io, NULL) == 0);
					io_wr++;
				} else if (spk_on) {
					assert((*drv)->DoIOOperation(drv, OBJ_SPEAKER, OBJ_SPEAKER_OUT, 1, 'rite', nfr, NULL, pcm_io, NULL) == 0);
					io_wr++;
				}
				assert(redwood_audio_test_ramp_gain() <= 32768u);
				if (cod_on) {
					int16_t rbuf[256 * 4];
					memset(rbuf, 0, sizeof(rbuf));
					assert((*drv)->DoIOOperation(drv, OBJ_CODEC, OBJ_CODEC_IN, 1, 'read', nfr, NULL, rbuf, NULL) == 0);
					io_rd++;
				}
			} else {
				/* PI PLL clock servo stability & strict +-100 ppm bounds */
				uint32_t fill = (rng >> 4) % 65536u;
				double ppm = redwood_audio_test_pll_step(&ippm, fill, 1920u);
				assert(isfinite(ppm) && ppm >= -100.0 && ppm <= 100.0);
				assert(isfinite(ippm) && ippm >= -100.0 && ippm <= 100.0);
				pll_steps++;
			}
		}

		/* Clean teardown back to idle SPEAKER */
		redwood_audio_test_set_kernel_aec(0u);
		g_mock_bt_audio_link[0] = '\0';
		redwood_audio_test_poll_bt();
		if (cod_on) assert((*drv)->StopIO(drv, OBJ_CODEC, 1) == 0);
		if (rcv_on) assert((*drv)->StopIO(drv, OBJ_RECEIVER, 1) == 0);
		if (spk_on) assert((*drv)->StopIO(drv, OBJ_SPEAKER, 1) == 0);
		assert(io_rd >= 500u && io_wr >= 1000u && bt_polls >= 4000u && pll_steps >= 6000u && hfp_aec_zero >= 200u);
		printf("  [PASS] Wave-11 25,000-step CoreAudio HAL multi-route/BT-debounce/PLL/de-pop fuzz "
		    "(io_rd=%u, io_wr=%u, bt_polls=%u, pll=%u, hfp_aec0=%u, 0 faults)\n",
		    io_rd, io_wr, bt_polls, pll_steps, hfp_aec_zero);
	}

	/* 9b. Wave-16: Pre-open stereo mic_config ordering + atomic codec_hw_channels guard on ioctl failure */
	{
		AudioObjectPropertyAddress csrc16 = { 'scci', 'glob', 0 };
		UInt32 imic16 = 'imic', ster16 = 'ster';
		assert((*drv)->SetPropertyData(drv, OBJ_CODEC_SRC, 0, &csrc16, 0, NULL, sizeof(imic16), &imic16) == 0);
		assert(g_kernel_mic_cfg.channels == 1u);

		/* Inject ioctl failure when switching to 'ster': codec_hw_channels MUST stay 1u (no 1ch/2ch desync!) */
		pthread_mutex_lock(&g_fd_mtx);
		g_fail_mic_cfg_ioctl = true;
		pthread_mutex_unlock(&g_fd_mtx);
		assert((*drv)->SetPropertyData(drv, OBJ_CODEC_SRC, 0, &csrc16, 0, NULL, sizeof(ster16), &ster16) == 0);
		assert(g_kernel_mic_cfg.channels == 1u);
		assert((*drv)->StartIO(drv, OBJ_CODEC, 1) == 0);
		{
			int16_t mbuf[16 * 4];
			memset(mbuf, 0, sizeof(mbuf));
			assert((*drv)->DoIOOperation(drv, OBJ_CODEC, OBJ_CODEC_IN, 1, 'read', 16, NULL, mbuf, NULL) == 0);
			for (int i = 0; i < 16; i++) {
				int16_t s = mbuf[i * 4];
				assert(mbuf[i * 4 + 1] == s && mbuf[i * 4 + 2] == s && mbuf[i * 4 + 3] == s);
			}
		}
		assert((*drv)->StopIO(drv, OBJ_CODEC, 1) == 0);

		/* Re-enable ioctl: cold StartIO(OBJ_CODEC) with 'ster' MUST push 2ch config BEFORE open(/dev/redwood-mic)! */
		pthread_mutex_lock(&g_fd_mtx);
		g_fail_mic_cfg_ioctl = false;
		uint32_t calls_before = g_kernel_mic_cfg_calls;
		pthread_mutex_unlock(&g_fd_mtx);
		assert((*drv)->StartIO(drv, OBJ_CODEC, 1) == 0);
		assert(g_mic_open_seen_cfg_calls >= calls_before + 1u && g_mic_open_seen_ch == 2u);
		{
			int16_t sbuf[16 * 4];
			memset(sbuf, 0, sizeof(sbuf));
			assert((*drv)->DoIOOperation(drv, OBJ_CODEC, OBJ_CODEC_IN, 1, 'read', 16, NULL, sbuf, NULL) == 0);
			for (int i = 0; i < 16; i++) {
				assert(sbuf[i * 4 + 0] == 1000 && sbuf[i * 4 + 1] == -2000);
				assert(sbuf[i * 4 + 2] == 1000 && sbuf[i * 4 + 3] == -2000);
			}
		}
		assert((*drv)->StopIO(drv, OBJ_CODEC, 1) == 0);
		assert((*drv)->SetPropertyData(drv, OBJ_CODEC_SRC, 0, &csrc16, 0, NULL, sizeof(imic16), &imic16) == 0);
		printf("  [PASS] Wave-16 HAL pre-open stereo mic_config ordering & failed-ioctl channel-stride rollback verified\n");
	}

	/* 10. Wave-12: 4-Thread 30,000-op Concurrent CoreAudio HAL Race-Freedom Stress (runs under ASan+UBSan & TSan) */
	{
		g_tsan_drv = drv;
		memset(g_tsan_ops, 0, sizeof(g_tsan_ops));
		pthread_mutex_lock(&g_fd_mtx);
		g_ioctl_voice_supported = true;
		g_capture_audio_writes = false;
		g_mock_bt_audio_link[0] = '\0';
		pthread_mutex_unlock(&g_fd_mtx);
		__atomic_store_n(&g_usbc_present, false, __ATOMIC_RELAXED);
		__atomic_store_n(&g_fd_bad_reads, 0u, __ATOMIC_RELEASE);

		pthread_t th[4];
		assert(pthread_create(&th[0], NULL, tsan_t0_lifecycle, NULL) == 0);
		assert(pthread_create(&th[1], NULL, tsan_t1_rt_io, NULL) == 0);
		assert(pthread_create(&th[2], NULL, tsan_t2_props, NULL) == 0);
		assert(pthread_create(&th[3], NULL, tsan_t3_bt_pll, NULL) == 0);
		for (int k = 0; k < 4; k++) assert(pthread_join(th[k], NULL) == 0);

		uint64_t tot_ops = 0;
		for (int k = 0; k < 4; k++) tot_ops += __atomic_load_n(&g_tsan_ops[k], __ATOMIC_ACQUIRE);
		assert(tot_ops == 30000ULL && __atomic_load_n(&g_fd_bad_reads, __ATOMIC_ACQUIRE) == 0u);
		__atomic_store_n(&g_usbc_present, false, __ATOMIC_RELAXED);
		pthread_mutex_lock(&g_fd_mtx);
		g_mock_bt_audio_link[0] = '\0';
		pthread_mutex_unlock(&g_fd_mtx);
		redwood_audio_test_set_kernel_aec(0u);
		redwood_audio_test_poll_bt();
		printf("  [PASS] Wave-12 4-Thread 30,000-op Concurrent CoreAudio HAL stress (ops=%llu, bad_reads=0, 0 races)\n",
		    (unsigned long long)tot_ops);
	}
	redwood_audio_test_reset();
	printf("ALL_AUDIO_PLUGIN_ADV_TESTS_PASS\n");
	return 0;
}
"""

TSAN_BTSK_SHIM_H = r"""
#ifndef BTSK_HOST_SHIM_H
#define BTSK_HOST_SHIM_H
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef __unused
#define __unused __attribute__((unused))
#endif

typedef int errno_t;
typedef int boolean_t;
typedef uint8_t uuid_t[16];
typedef char uuid_string_t[37];
typedef void *proc_t;
typedef void *nexus_controller_t;
typedef void *nexus_attr_t;
typedef void *kern_nexus_domain_provider_t;
typedef void *kern_nexus_provider_t;
typedef void *kern_nexus_t;
typedef void *kern_channel_t;
typedef void *kern_pbufpool_t;
typedef void *kern_channel_ring_t;
typedef void *kern_channel_slot_t;
typedef void *channel_slot_t;
typedef uint64_t kern_packet_t;
typedef void *kern_buflet_t;
typedef uint32_t nexus_port_t;
struct kern_slot_prop { uint32_t dummy; };

#define KERN_NEXUS_DOMAIN_PROVIDER_CURRENT_VERSION 1
#define KERN_NEXUS_CURRENT_VERSION 1
#define NEXUS_TYPE_KERNEL_PIPE 1
#define NXPIF_VIRTUAL_DEVICE 1
#define NEXUS_ATTR_ANONYMOUS 1
#define NEXUS_ATTR_SLOT_BUF_SIZE 2

struct kern_nexus_domain_provider_init {
	uint32_t nxdpi_version, nxdpi_flags;
	errno_t (*nxdpi_init)(kern_nexus_domain_provider_t);
	void (*nxdpi_fini)(kern_nexus_domain_provider_t);
};
struct kern_nexus_provider_init {
	uint32_t nxpi_version, nxpi_flags;
	errno_t (*nxpi_pre_connect)(kern_nexus_provider_t, proc_t, kern_nexus_t, nexus_port_t, kern_channel_t, void **);
	errno_t (*nxpi_connected)(kern_nexus_provider_t, kern_nexus_t, kern_channel_t);
	void (*nxpi_pre_disconnect)(kern_nexus_provider_t, kern_nexus_t, kern_channel_t);
	void (*nxpi_disconnected)(kern_nexus_provider_t, kern_nexus_t, kern_channel_t);
	errno_t (*nxpi_ring_init)(kern_nexus_provider_t, kern_nexus_t, kern_channel_t, kern_channel_ring_t, boolean_t, void **);
	void (*nxpi_ring_fini)(kern_nexus_provider_t, kern_nexus_t, kern_channel_ring_t);
	errno_t (*nxpi_slot_init)(kern_nexus_provider_t, kern_nexus_t, kern_channel_ring_t, channel_slot_t, uint32_t, struct kern_slot_prop **, void **);
	void (*nxpi_slot_fini)(kern_nexus_provider_t, kern_nexus_t, kern_channel_ring_t, channel_slot_t, uint32_t);
	errno_t (*nxpi_sync_tx)(kern_nexus_provider_t, kern_nexus_t, kern_channel_ring_t, uint32_t);
	errno_t (*nxpi_sync_rx)(kern_nexus_provider_t, kern_nexus_t, kern_channel_ring_t, uint32_t);
	void *nxpi_tx_doorbell;
};
struct kern_nexus_init {
	uint32_t nxi_version, nxi_flags;
	kern_pbufpool_t nxi_tx_pbufpool, nxi_rx_pbufpool;
};

static inline int uuid_is_null(const uuid_t u) {
	for (int i = 0; i < 16; i++) if (u[i]) return 0;
	return 1;
}
static inline void uuid_unparse_upper(const uuid_t u, uuid_string_t out) {
	(void)u; strcpy(out, "00000000-0000-0000-0000-000000000001");
}

extern errno_t kern_nexus_get_pbufpool(kern_nexus_t, kern_pbufpool_t *, kern_pbufpool_t *);
extern kern_channel_slot_t kern_channel_get_next_slot(kern_channel_ring_t, kern_channel_slot_t, void *);
extern kern_packet_t kern_channel_slot_get_packet(kern_channel_ring_t, kern_channel_slot_t);
extern kern_buflet_t kern_packet_get_next_buflet(kern_packet_t, kern_buflet_t);
extern uint8_t *kern_buflet_get_data_address(kern_buflet_t);
extern uint32_t kern_buflet_get_data_length(kern_buflet_t);
extern uint32_t kern_buflet_get_data_offset(kern_buflet_t);
extern errno_t kern_buflet_set_data_offset(kern_buflet_t, uint16_t);
extern errno_t kern_buflet_set_data_length(kern_buflet_t, uint16_t);
extern errno_t kern_packet_finalize(kern_packet_t);
extern errno_t kern_channel_slot_attach_packet(kern_channel_ring_t, kern_channel_slot_t, kern_packet_t);
extern void kern_channel_advance_slot(kern_channel_ring_t, kern_channel_slot_t);
extern errno_t kern_channel_reclaim(kern_channel_ring_t);
extern errno_t kern_pbufpool_alloc_nosleep(kern_pbufpool_t, uint32_t, kern_packet_t *);
extern void kern_pbufpool_free(kern_pbufpool_t, kern_packet_t);
extern void kern_channel_notify(kern_channel_ring_t, uint32_t);
extern void *kern_channel_get_context(const kern_channel_t);
extern errno_t kern_nexus_register_domain_provider(uint32_t, const uint8_t *, struct kern_nexus_domain_provider_init *, size_t, uuid_t *);
extern errno_t kern_nexus_controller_create(nexus_controller_t *);
extern errno_t kern_nexus_attr_create(nexus_attr_t *);
extern errno_t kern_nexus_attr_set(nexus_attr_t, uint32_t, uint64_t);
extern errno_t kern_nexus_controller_register_provider(nexus_controller_t, const uuid_t, const uint8_t *, struct kern_nexus_provider_init *, size_t, nexus_attr_t, uuid_t *);
extern errno_t kern_nexus_controller_read_provider_attr(nexus_controller_t, const uuid_t, nexus_attr_t);
extern errno_t kern_nexus_attr_get(nexus_attr_t, uint32_t, uint64_t *);
extern errno_t kern_nexus_controller_alloc_provider_instance(nexus_controller_t, const uuid_t, void *, void *, uuid_t *, struct kern_nexus_init *);
extern void kern_nexus_attr_destroy(nexus_attr_t);
#endif
"""

TSAN_BTSK_HARNESS_C = r"""
#include "btsk_host_shim.h"
#include <assert.h>
#include <pthread.h>
#include <sched.h>

extern void hakios_btsk_start(void);
extern bool hakios_btsk_uuid(uint8_t uuid[16]);
extern void hakios_btsk_kick(void);
extern uint32_t hakios_btsk_rx_slot_cap(uint64_t bufsz);

struct mock_pkt { uint8_t data[2064]; uint16_t off, len; bool in_use; };
static struct kern_nexus_provider_init g_prov;
static int g_pool_obj = 1, g_tx_ring_obj = 2, g_rx_ring_obj = 3;
static volatile uint32_t g_rx_ring_live = 0u;
struct mock_chan { void *ctx; };
static pthread_mutex_t g_pool_mtx = PTHREAD_MUTEX_INITIALIZER;
static struct mock_pkt g_rx_pool[8];
static struct mock_pkt g_tx_pkts[4];
static uint32_t g_pool_live = 0u;
static uint64_t g_tx_bytes = 0u, g_rx_bytes = 0u, g_kicks = 0u, g_lifecycle = 0u;
static uint32_t g_rx_gen = 1u;

void hakios_bt_put(const uint8_t *p, uint32_t n) { (void)p; (void)n; }
uint32_t hakios_bt_take(uint8_t *p, uint32_t most) { (void)p; (void)most; return 0u; }
bool redwood_bt_sk_active(void) { return true; }
void redwood_bt_sk_put(const uint8_t *p, uint32_t n) {
	assert(p != NULL && n > 0u && n <= 2060u);
	__atomic_fetch_add(&g_tx_bytes, n, __ATOMIC_RELAXED);
}
uint32_t redwood_bt_sk_take(uint8_t *p, uint32_t most) {
	assert(most > 0u && most <= 2060u);
	uint32_t seq = __atomic_fetch_add(&g_rx_gen, 1u, __ATOMIC_RELAXED);
	if ((seq & 3u) == 0u) return 0u;
	uint32_t len = 16u + (seq % 2045u);
	if (len > most) len = most;
	memset(p, (int)(seq & 0xffu), len);
	__atomic_fetch_add(&g_rx_bytes, len, __ATOMIC_RELAXED);
	return len;
}

errno_t kern_nexus_get_pbufpool(kern_nexus_t nx, kern_pbufpool_t *tx, kern_pbufpool_t *rx) {
	(void)nx; *tx = &g_pool_obj; *rx = &g_pool_obj; return 0;
}
kern_channel_slot_t kern_channel_get_next_slot(kern_channel_ring_t r, kern_channel_slot_t prev, void *prop) {
	(void)r; (void)prop;
	uintptr_t idx = (uintptr_t)prev;
	return (idx < 2u) ? (kern_channel_slot_t)(idx + 1u) : NULL;
}
kern_packet_t kern_channel_slot_get_packet(kern_channel_ring_t r, kern_channel_slot_t s) {
	uintptr_t idx = (uintptr_t)s;
	if (r == &g_tx_ring_obj && idx >= 1u && idx <= 4u) return (kern_packet_t)(uintptr_t)&g_tx_pkts[idx - 1u];
	return 0;
}
kern_buflet_t kern_packet_get_next_buflet(kern_packet_t ph, kern_buflet_t prev) {
	(void)prev; return (kern_buflet_t)(uintptr_t)ph;
}
uint8_t *kern_buflet_get_data_address(kern_buflet_t b) { return ((struct mock_pkt *)b)->data; }
uint32_t kern_buflet_get_data_length(kern_buflet_t b) { return ((struct mock_pkt *)b)->len; }
uint32_t kern_buflet_get_data_offset(kern_buflet_t b) { return ((struct mock_pkt *)b)->off; }
errno_t kern_buflet_set_data_offset(kern_buflet_t b, uint16_t off) { ((struct mock_pkt *)b)->off = off; return 0; }
errno_t kern_buflet_set_data_length(kern_buflet_t b, uint16_t len) { assert(len <= 2060u); ((struct mock_pkt *)b)->len = len; return 0; }
errno_t kern_packet_finalize(kern_packet_t ph) { (void)ph; return 0; }
errno_t kern_channel_slot_attach_packet(kern_channel_ring_t r, kern_channel_slot_t s, kern_packet_t ph) {
	(void)r; (void)s;
	/* Immediately return attached RX packet to pool (models consumer drain) */
	kern_pbufpool_free(&g_pool_obj, ph);
	return 0;
}
void kern_channel_advance_slot(kern_channel_ring_t r, kern_channel_slot_t s) { (void)r; (void)s; }
errno_t kern_channel_reclaim(kern_channel_ring_t r) { (void)r; return 0; }
errno_t kern_pbufpool_alloc_nosleep(kern_pbufpool_t pp, uint32_t cnt, kern_packet_t *out) {
	(void)pp; (void)cnt;
	pthread_mutex_lock(&g_pool_mtx);
	for (int i = 0; i < 8; i++) {
		if (!g_rx_pool[i].in_use) {
			g_rx_pool[i].in_use = true;
			g_pool_live++;
			*out = (kern_packet_t)(uintptr_t)&g_rx_pool[i];
			pthread_mutex_unlock(&g_pool_mtx);
			return 0;
		}
	}
	pthread_mutex_unlock(&g_pool_mtx);
	return 12;
}
void kern_pbufpool_free(kern_pbufpool_t pp, kern_packet_t ph) {
	(void)pp;
	struct mock_pkt *p = (struct mock_pkt *)(uintptr_t)ph;
	pthread_mutex_lock(&g_pool_mtx);
	assert(p->in_use && g_pool_live > 0u);
	p->in_use = false;
	g_pool_live--;
	pthread_mutex_unlock(&g_pool_mtx);
}
void kern_channel_notify(kern_channel_ring_t r, uint32_t fl) {
	(void)fl;
	assert(r == &g_rx_ring_obj);
	assert(__atomic_load_n(&g_rx_ring_live, __ATOMIC_ACQUIRE) == 1u);
	__atomic_fetch_add(&g_kicks, 1u, __ATOMIC_RELAXED);
}
void *kern_channel_get_context(const kern_channel_t ch) {
	return ch != NULL ? ((const struct mock_chan *)ch)->ctx : NULL;
}
errno_t kern_nexus_register_domain_provider(uint32_t t, const uint8_t *n, struct kern_nexus_domain_provider_init *i, size_t s, uuid_t *u) {
	(void)t; (void)n; (void)i; (void)s; memset(*u, 0x11, 16); return 0;
}
errno_t kern_nexus_controller_create(nexus_controller_t *c) { *c = &g_pool_obj; return 0; }
errno_t kern_nexus_attr_create(nexus_attr_t *a) { *a = &g_pool_obj; return 0; }
errno_t kern_nexus_attr_set(nexus_attr_t a, uint32_t k, uint64_t v) { (void)a; (void)k; (void)v; return 0; }
errno_t kern_nexus_controller_register_provider(nexus_controller_t c, const uuid_t d, const uint8_t *n, struct kern_nexus_provider_init *pi, size_t s, nexus_attr_t a, uuid_t *u) {
	(void)c; (void)d; (void)n; (void)s; (void)a; g_prov = *pi; memset(*u, 0x22, 16); return 0;
}
errno_t kern_nexus_controller_read_provider_attr(nexus_controller_t c, const uuid_t u, nexus_attr_t a) { (void)c; (void)u; (void)a; return 0; }
errno_t kern_nexus_attr_get(nexus_attr_t a, uint32_t k, uint64_t *v) { (void)a; (void)k; *v = 4096u; return 0; }
errno_t kern_nexus_controller_alloc_provider_instance(nexus_controller_t c, const uuid_t u, void *x, void *y, uuid_t *o, struct kern_nexus_init *ni) {
	(void)c; (void)u; (void)x; (void)y; (void)ni; memset(*o, 0x33, 16); return 0;
}
void kern_nexus_attr_destroy(nexus_attr_t a) { (void)a; }

static void *btsk_t0_lifecycle(void *arg) {
	(void)arg;
	void *rctx = NULL;
	for (uint32_t i = 0; i < 5000u; i++) {
		struct mock_chan ch = {0};
		assert(g_prov.nxpi_pre_connect(NULL, NULL, &g_pool_obj, 0, &ch, &ch.ctx) == 0);
		assert(g_prov.nxpi_ring_init(NULL, &g_pool_obj, &ch, &g_tx_ring_obj, 1, &rctx) == 0);
		__atomic_store_n(&g_rx_ring_live, 1u, __ATOMIC_RELEASE);
		assert(g_prov.nxpi_ring_init(NULL, &g_pool_obj, &ch, &g_rx_ring_obj, 0, &rctx) == 0);
		assert(g_prov.nxpi_connected(NULL, &g_pool_obj, &ch) == 0);
		if ((i & 7u) == 0u) sched_yield();
		g_prov.nxpi_pre_disconnect(NULL, &g_pool_obj, &ch);
		g_prov.nxpi_disconnected(NULL, &g_pool_obj, &ch);
		g_prov.nxpi_ring_fini(NULL, &g_pool_obj, &g_rx_ring_obj);
		__atomic_store_n(&g_rx_ring_live, 0u, __ATOMIC_RELEASE);
		g_prov.nxpi_ring_fini(NULL, &g_pool_obj, &g_tx_ring_obj);
		__atomic_fetch_add(&g_lifecycle, 1u, __ATOMIC_RELAXED);
	}
	return NULL;
}
static void *btsk_t1_tx(void *arg) {
	(void)arg;
	for (uint32_t i = 0; i < 5000u; i++) {
		assert(g_prov.nxpi_sync_tx(NULL, &g_pool_obj, &g_tx_ring_obj, 0) == 0);
	}
	return NULL;
}
static void *btsk_t2_rx(void *arg) {
	(void)arg;
	for (uint32_t i = 0; i < 5000u; i++) {
		assert(g_prov.nxpi_sync_rx(NULL, &g_pool_obj, &g_rx_ring_obj, 0) == 0);
	}
	return NULL;
}
static void *btsk_t3_irq_kick(void *arg) {
	(void)arg;
	uint8_t u[16];
	for (uint32_t i = 0; i < 5000u; i++) {
		hakios_btsk_kick();
		assert(hakios_btsk_uuid(u));
		assert(hakios_btsk_rx_slot_cap(4096u) == 2060u);
		if ((i & 15u) == 0u) sched_yield();
	}
	return NULL;
}

int main(void) {
	for (int i = 0; i < 4; i++) {
		g_tx_pkts[i].off = 0;
		g_tx_pkts[i].len = (uint16_t)(64u + i * 512u);
		memset(g_tx_pkts[i].data, 0xA5, g_tx_pkts[i].len);
	}
	hakios_btsk_start();
	pthread_t th[4];
	assert(pthread_create(&th[0], NULL, btsk_t0_lifecycle, NULL) == 0);
	assert(pthread_create(&th[1], NULL, btsk_t1_tx, NULL) == 0);
	assert(pthread_create(&th[2], NULL, btsk_t2_rx, NULL) == 0);
	assert(pthread_create(&th[3], NULL, btsk_t3_irq_kick, NULL) == 0);
	for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);
	assert(g_pool_live == 0u && g_lifecycle == 5000ULL && g_tx_bytes > 0ULL && g_rx_bytes > 0ULL);
	printf("  [PASS] Wave-12 4-Thread 20,000-op Skywalk hakios_dada_btsk.c TSan stress "
	    "(lifecycle=%llu, tx_B=%llu, rx_B=%llu, kicks=%llu, pool_live=0, 0 races)\n",
	    (unsigned long long)g_lifecycle, (unsigned long long)g_tx_bytes,
	    (unsigned long long)g_rx_bytes, (unsigned long long)g_kicks);
	printf("ALL_BTSK_TSAN_TESTS_PASS\n");
	return 0;
}
"""


def check_pure_lf() -> None:
    print("[1/7] Checking pure LF (CR=0) across all P1 BT & Audio files...")
    files = (BT_H, BT_C, BTSK_C, BT_HOOK, BLUETOOL_C, SELFTEST_C, VERIFY_PY, AUDIO_H, AUDIO_C, SPEAKER_C, DSP_H, DAUDIO_C, PLUGIN_C, THIS_PY)
    for p in files:
        assert p.is_file(), f"missing file: {p}"
        assert b"\r" not in p.read_bytes(), f"CR byte found in {p}"
    print(f"  PASS: all {len(files)} deliverables are pure LF (0 CR bytes)")


def check_static_invariants() -> None:
    print("[2/7] Checking P1 BT & Audio hardware safety, power-rail & structural invariants...")
    spk = SPEAKER_C.read_text(encoding="utf-8")
    dau = DAUDIO_C.read_text(encoding="utf-8")
    aud = AUDIO_C.read_text(encoding="utf-8")
    plg = PLUGIN_C.read_text(encoding="utf-8")
    hook = BT_HOOK.read_text(encoding="utf-8")
    btc = BT_C.read_text(encoding="utf-8")
    dsph = DSP_H.read_text(encoding="utf-8")

    # AW88261 hardware safety + M7 profile=10 + EXTERNAL off
    assert "#define ACF_PROFILE_RECEIVER    10" in spk
    assert "#define SYSCTRL_RCV_MODE        (1u << 7)" in spk
    assert "#define REDWOOD_SPK_ROUTE_EXTERNAL  2u" in spk
    assert "reg == AW_ID || reg >= 0x70" in spk

    # Wave-2 dual AW88261 fixed-point DSP + VoLTE DL voice conditioning + de-pop ordering (MUST precede redwood_guard_process)
    assert '#include "redwood_speaker_dsp.h"' in dau
    assert "redwood_speaker_dsp_process(" in dau
    assert "redwood_voice_dl_process(" in dau
    assert "hakios_dada_effective_below(" in dau
    assert "redwood_depop_apply(" in dau
    assert dau.index("redwood_speaker_dsp_process(") < dau.index("redwood_guard_process(")
    assert dau.index("redwood_voice_dl_process(") < dau.index("redwood_guard_process(")
    assert "nx789j_audio_dsp" in dau and "nx789j_audio_dsp_stats" in dau
    dsph_code = re.sub(r"/\*.*?\*/", "", dsph, flags=re.S)
    assert not re.search(r"\b(float|double)\b", dsph_code), "FP type found in redwood_speaker_dsp.h code"

    # Wave-2 BT A2DP/HFP live link telemetry & HAL hot-switch invariants
    assert "redwood_bt_inspect_acl_audio(" in btc
    assert "nx789j_bt_audio_link" in btc
    assert "hw.nx789j_bt_audio_link" in plg
    assert "speaker_write_with_depop(" in plg

    # WCD9395 + TX Macro + AudioReach + AEC + 5-way route invariants
    assert "#define HAKIOS_MIC_DEFAULT_PRIMARY_AMIC   3u" in dau
    assert 'hakios_rpmh_regulator("bobb1", nx ? 3296u : 0u, true, 0)' in dau
    assert "uint32_t gain = 14, mode = 3, rate = 0, vol = 22" in dau
    assert "wr(txm + 0x0404, (rd(txm + 0x0404) & ~0x60u) | (1u << 5));" in dau
    assert "wr(txm + 0x0480, (rd(txm + 0x0480) | 0x10u) & ~0x20u);" in dau
    assert 'hakios_rpmh_regulator("ldob15", 0, false' not in dau
    assert 'hakios_rpmh_regulator("ldoi2", 0, false' not in dau
    assert "MIC_STEREO_PERIOD" in dau
    assert "hakios_dada_aec_process(" in dau
    assert "hakios_dada_audio_plan_route(" in dau
    assert "hakios_dada_mic_plan_hw(" in dau
    assert "nx789j_voice_audio_stats" in dau
    assert "nx789j_audio_route" in dau
    assert "nx789j_audio_adv_stats" in dau
    assert "redwood_bt_get_audio_link(" in dau

    # Wave-14 zero-pop AW88261 handshake, DSP/voice_dl history clear, zero-idle parking & BT zero-polling invariants
    assert "redwood_speaker_dsp_clear_history(" in dsph and "redwood_speaker_dsp_clear_history(" in dau
    assert "redwood_voice_dl_clear_history(" in dsph and "redwood_voice_dl_clear_history(" in dau
    assert "hakios_dada_depop_local_ready(" in dau
    assert "hakios_dada_amp_watcher_should_wait_depop(" in dau
    assert "hakios_dada_feeder_can_park_ex(" in dau
    assert "hakios_dada_amp_watcher_sleep_ms_ex(" in dau
    assert "bt_pump_sleep_us_w14(" in btc
    assert "spk_ramp_crossfade" in plg

    # Wave-16 WCD9395 cold-start self-healing, event-driven idle grace, AEC divergence guard & HAL stereo pre-config
    assert "hakios_dada_mic_up_retry_plan(" in dau
    assert '"micgrace"' in dau and "ref_ring_resync_cursor(" in dau
    assert "HAKIOS_AEC_MIN_ENERGY" in dau and "div_guard_triggers" in dau
    assert "bool pre_pushed = mic_config_to_kernel_locked();" in plg

    # Wave-19 speaker quiet log helpers, lockstep dual-amp stop, VoLTE DSP-key crossfade & amp-ready zero-pop
    assert "speaker_monitor_row_log_enabled(" in spk
    assert "speaker_lifecycle_log_enabled(" in spk

    # Wave-90/92 VPIO voice mic gain calibration, linear speakerphone downlink & bottom-only mono isolation invariants
    assert "hakios_dada_mic_gains_for_mode(" in dau
    assert "hakios_dada_voice_dl_should_run(" in dau
    assert "hakios_dada_speakerphone_bottom_mono(" in dau
    assert "mic_sync_hw_gain_if_needed(" in dau
    assert "nx789j_mic_voice_att_db" in dau and "nx789j_voice_dl_spk" in dau and "nx789j_voice_spk_mono_bot" in dau
    assert "speaker_monitor_log_enabled(" in spk
    assert "show_pins_compact(" in spk
    assert "hakios_dada_depop_local_ready_ex(" in dau
    assert "hakios_dada_depop_route_key(" in dau
    assert "hakios_dada_depop_decode_key(" in dau

    # Wave-20 BT scan power/ADV dedup, H4 ring frame alignment, Skywalk lost-wakeup & HAL 40 ms reconnect poll
    btsk = BTSK_C.read_text(encoding="utf-8")
    assert "redwood_bt_rx_adv_admit(" in btc
    assert "redwood_bt_h4_ring_take_aligned(" in btc
    assert "bt_pump_sleep_us_w20(" in btc
    assert "btsk_kick_missed" in btsk
    assert "redwood_audio_bt_poll_frames(" in plg
    assert "bt_route_resync_needed" in plg

    # redwood_audio.c ioctl forwarding for 5..13
    for tok in (
        "REDWOOD_AUDIO_SET_VOICE_MODE", "REDWOOD_AUDIO_GET_VOICE_MODE",
        "REDWOOD_AUDIO_SET_ROUTE", "REDWOOD_AUDIO_GET_ROUTE",
        "REDWOOD_AUDIO_SET_MIC_CONFIG", "REDWOOD_AUDIO_GET_MIC_CONFIG",
        "REDWOOD_AUDIO_READ_REF",
        "REDWOOD_AUDIO_SET_AEC_CONFIG", "REDWOOD_AUDIO_GET_AEC_CONFIG",
        "REDWOOD_AUDIO_SET_DSP_CONFIG", "REDWOOD_AUDIO_GET_DSP_CONFIG",
    ):
        assert tok in aud, f"missing {tok} in redwood_audio.c"

    # CoreAudio HAL invariants (strictly lock LATENCY_MIC_STR_NORMAL = 480u + mic_fd_ioctl PLL + Plan B/C!)
    assert "#define TIMESTAMP_PERIOD        1920" in plg
    assert "#define LATENCY_MIC_STR_NORMAL  480u" in plg
    assert "REDWOOD_MIC_GET_CLOCK" in dau and "REDWOOD_MIC_GET_CLOCK" in plg
    assert "mic_fd_ioctl(REDWOOD_MIC_GET_CLOCK" in plg
    assert "MIC_SOURCE_STEREO       'ster'" in plg
    assert "REDWOOD_AUDIO_READ_REF" in plg
    assert "mic_drain_cond" in plg and "mic_active_readers" in plg
    assert 'CFSTR("Receiver")' in plg and "OBJECT_RECEIVER_VOLUME" in plg
    assert "#define RECEIVER_VOLUME_ELEMENT  3u" in plg
    assert "pcm[2 * i] = (int16_t)mix;" in dau
    assert "receiver_io_active" in plg and "kernel_aec_opt_in" in plg
    assert "WORD(d->object == OBJECT_SPEAKER);" in plg

    # BT kernel hook patch completeness (root cause of idle state if omitted during kernel build)
    for tok in ("redwood_bt_init()", "redwood_bt_stop()", "redwood_bt_quiesce()", "bsd/dev/redwood_bt.c\tstandard"):
        assert tok in hook, f"missing {tok} in bt-hook-t111.patch"

    for name, txt in (("redwood_speaker.c", spk), ("hakios_dada_audio.c", dau), ("redwood_audio.c", aud), ("audio_plugin.c", plg)):
        assert "redwood_ufs_write" not in txt, f"{name}: forbidden UFS write!"

    print("  PASS: all P1 BT & Audio hardware safety & structural invariants verified")


def _find_clang() -> str:
    cc = shutil.which("clang-18") or shutil.which("clang") or shutil.which("gcc")
    assert cc is not None, "no host C compiler found"
    return cc


def _find_host_compilers() -> list[str]:
    compilers: list[str] = []
    seen: set[str] = set()
    for cand in ("/usr/bin/clang-18", "clang-18", "/usr/bin/gcc", "gcc", "clang"):
        path = cand if cand.startswith("/") and os.path.isfile(cand) else shutil.which(cand)
        if not path or "unixnu-linux" in path or "clang-bin" in path:
            continue
        rp = os.path.realpath(path)
        if rp not in seen:
            seen.add(rp)
            compilers.append(path)
    assert compilers, "no host C compiler found"
    return compilers


def run_speaker_asan_tests() -> None:
    print("[3/7] Compiling & running redwood_speaker.c strict ASan+LSan+UBSan tests (dual-compiler)...")
    compilers = _find_host_compilers()
    real_acf: Path | None = None
    for cand in (
        XNU_BASE / "tmp_test/stage2_trial154_root/fw/aw882xx_acf.bin",
        XNU_BASE / "stage2_trial153_root/fw/aw882xx_acf.bin",
        Path("/root/hakios-nx789j/tmp_test/stage2_trial154_root/fw/aw882xx_acf.bin"),
        Path("/root/hakios-nx789j/fw/aw882xx_acf.bin"),
    ):
        if cand.is_file():
            real_acf = cand
            break

    with tempfile.TemporaryDirectory(prefix="p1_spk_") as td:
        td_p = Path(td)
        harness = td_p / "spk_test.c"
        harness.write_text(SPEAKER_HARNESS_C, encoding="utf-8")
        for idx, cc in enumerate(compilers):
            exe = td_p / f"spk_test_{idx}"
            extra_w = ["-Wno-sign-compare"] if "gcc" in Path(cc).name else []
            cmd = [
                cc, "-std=c11", "-O1", "-g",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                "-fno-omit-frame-pointer",
                "-Wall", "-Wextra", "-Werror", *extra_w,
                "-DHAKIOS_SPEAKER_HOST_TEST=1",
                str(SPEAKER_C), str(harness), "-o", str(exe),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            if res.returncode != 0:
                raise RuntimeError(f"speaker host build ({cc}) failed:\n{res.stdout}\n{res.stderr}")
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            run_args = [str(exe)] + ([str(real_acf)] if real_acf is not None else [])
            res = subprocess.run(run_args, capture_output=True, text=True, env=env, timeout=90)
            if res.returncode != 0 or "ALL_SPEAKER_ADV_TESTS_PASS" not in res.stdout:
                raise RuntimeError(f"speaker host tests ({cc}) failed:\n{res.stdout}\n{res.stderr}")
            print(f"  [PASS] Compiler {Path(cc).name} strict ASan+LSan+UBSan:")
            for line in res.stdout.strip().splitlines():
                print(f"    {line}")


def run_daudio_asan_tests() -> None:
    print("[4/7] Compiling & running hakios_dada_audio.c dual-compiler ASan + LSan + UBSan (Multi-Mic + AEC + 5-Way Route + Wave-14 SM)...")
    compilers = _find_host_compilers()
    with tempfile.TemporaryDirectory(prefix="p1_dau_") as td:
        td_p = Path(td)
        harness = td_p / "dau_test.c"
        harness.write_text(DAUDIO_HARNESS_C, encoding="utf-8")
        c2py_adv = ""
        c2py_dsp = ""
        for idx, cc in enumerate(compilers):
            exe = td_p / f"dau_test_{idx}"
            extra_w = ["-Wno-sign-compare"] if "gcc" in Path(cc).name else []
            cmd = [
                cc, "-std=c11", "-O1", "-g",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                "-fno-omit-frame-pointer",
                "-Wall", "-Wextra", "-Werror", *extra_w,
                "-DHAKIOS_DAUDIO_HOST_TEST=1",
                f"-I{DAUDIO_C.parent}",
                str(DAUDIO_C), str(harness), "-lm", "-o", str(exe),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            if res.returncode != 0:
                raise RuntimeError(f"daudio host build ({cc}) failed:\n{res.stdout}\n{res.stderr}")
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            res = subprocess.run([str(exe)], capture_output=True, text=True, env=env, timeout=90)
            if res.returncode != 0 or "ALL_DAUDIO_ADV_TESTS_PASS" not in res.stdout:
                raise RuntimeError(f"daudio host tests ({cc}) failed:\n{res.stdout}\n{res.stderr}")
            print(f"  [PASS] Compiler {Path(cc).name} strict ASan+LSan+UBSan:")
            for line in res.stdout.strip().splitlines():
                if line.startswith("C2PY_AUDIO_ADV:"):
                    c2py_adv = line[len("C2PY_AUDIO_ADV:"):]
                elif line.startswith("C2PY_AUDIO_DSP:"):
                    c2py_dsp = line[len("C2PY_AUDIO_DSP:"):]
                else:
                    print(f"    {line}")
        assert c2py_adv and c2py_dsp, "Missing C2PY_AUDIO_ADV / C2PY_AUDIO_DSP snapshots"

        # Wave-7 real C->Python E2E + full verify_bt_audio_iris_live.py offline CI + HTML/MD + XSS/PII gates
        verifier = REPO / "scripts/kernel/verify_bt_audio_iris_live.py"
        assert verifier.is_file(), f"Missing {verifier}"
        assert b"\r" not in verifier.read_bytes(), f"CRLF in {verifier}"
        bt_ready = (
            "state=ready mode=3 err=0 phase=ready "
            "bt_en(f=1,a=629,o=0,r41=0x02,on=1,up=1,dn=0,rt=0,brk=0) sw_ctrl=0 "
            "se14(map=1,fw=0x206,p=2,txd=48,rxd=48,baud=3200000,os=16,div=2,peri=1,fb=0) "
            "chip(ok=1,prod=0x21,soc=0x40210200,rom=0x200,patch=0x0,sv=0x2000200,rv=20,pq=1,bid=0x2a/1) "
            "fw(part=bluetooth_b,patch=gngbtfw20.mbn/165000B/675s/m3,nvm=gngbtnv20.b2a/3100B/13s,rf=86:0000/222:0/267:0:0000) "
            "hci(rst=1,ver=13,rev=0x2000,lmp=13,mfg=0x001d,sub=0x2) "
            "bdaddr=02:00:00:00:00:01(ok=1,def=0,drv=1) "
            "rx(tot=4096,lost=0,ibs=0) le(rep=0,dev=0) rssi(adv=-127/-127,inq=-127/-127) "
            "s3(en=1,srv=1,kctl=1/1,tx=64/2048B,rx=4096B,vsc=2,lp=1,sc=0/0,iq=0/0,se=3,"
            "adv=0,inq=0,h4=64/0,acl=0/0,sco=0/0,iso=0/0,hwe=0,p18=1,ref=0/0x0:0x0) "
            "aud(acl=0,sco=0,iso=0,am=0,cmd=0,rst=1,hid=0,nrdy=0,kw=0) shared_rails_touched=0"
        )
        bundle = {
            "hw.nx789j_bt_stats": bt_ready,
            "hw.nx789j_bt_audio_link": "srv=1 acl=0 sco=0 iso=0 a2dp=0 a2dp_codec=0 hfp_codec=0 hint=0 acl_tx=0 sco_tx=0 a2dp_tx=0",
            "hw.nx789j_audio_route": "1",
            "hw.nx789j_audio_adv_stats": c2py_adv,
            "hw.nx789j_audio_dsp_stats": c2py_dsp,
            "hw.nx789j_iris_diag": "fw=1 hw=0 active=0 enc_sess=0 enc_frames=0 enc_avg_us=0 enc_max_us=0 dec_sess=0 dec_frames=0 last_err=0 dec_avg_us=0 dec_max_us=0 rpmh_active=0 dma_live=0",
        }
        p_c2py = subprocess.run(
            [sys.executable, str(verifier), "--stdin", "--profile", "earpiece-call", "--json"],
            input=json.dumps(bundle), capture_output=True, text=True, check=False, timeout=60,
        )
        assert p_c2py.returncode == 0, f"Audio C->Py earpiece-call failed:\n{p_c2py.stdout}\n{p_c2py.stderr}"
        v_obj = json.loads(p_c2py.stdout)
        assert v_obj["verdict"] == "PASS" and v_obj["telemetry"]["audio_adv"]["aec_erle_x10"] >= 120

        # Run full offline CI fixtures + zero-CDN HTML5/MD + XSS escape + PII guard
        r_html = td_p / "w7_all.html"
        r_md = td_p / "w7_all.md"
        p_all = subprocess.run(
            [sys.executable, str(verifier), "--offline-fixture", "all", "--json", "--report-html", str(r_html), "--report-md", str(r_md)],
            capture_output=True, text=True, check=False, timeout=60,
        )
        assert p_all.returncode == 0, f"verifier --offline-fixture all failed:\n{p_all.stdout}\n{p_all.stderr}"
        o_all = json.loads(p_all.stdout)
        assert o_all["schema"] == "nx789j.btaudio_iris.verify.v1" and o_all["verdict"] == "PASS"
        html_raw = r_html.read_bytes()
        assert b"\r" not in html_raw and b"\r" not in r_md.read_bytes()
        html_txt = html_raw.decode("utf-8")
        assert "http://" not in html_txt and "https://" not in html_txt and "<script" not in html_txt.lower()

        s_html = td_p / "w7_series.html"
        s_md = td_p / "w7_series.md"
        p_ser = subprocess.run(
            [sys.executable, str(verifier), "--offline-fixture", "series-all", "--json", "--report-html", str(s_html), "--report-md", str(s_md)],
            capture_output=True, text=True, check=False, timeout=60,
        )
        assert p_ser.returncode == 0, f"verifier --offline-fixture series-all failed:\n{p_ser.stdout}\n{p_ser.stderr}"
        o_ser = json.loads(p_ser.stdout)
        assert o_ser["schema"] == "nx789j.btaudio_iris.series.v1" and o_ser["verdict"] == "PASS"
        assert b"\r" not in s_html.read_bytes() and b"\r" not in s_md.read_bytes()

        xss_html = td_p / "w7_xss.html"
        xss_bundle = dict(bundle)
        xss_bundle["hw.nx789j_bt_stats"] = "<script>alert(1)</script><img onerror=alert(2)>"
        p_xss = subprocess.run(
            [sys.executable, str(verifier), "--stdin", "--report-html", str(xss_html)],
            input=json.dumps(xss_bundle), capture_output=True, text=True, check=False, timeout=60,
        )
        assert p_xss.returncode == 1
        xss_txt = xss_html.read_text(encoding="utf-8")
        assert "<script>" not in xss_txt and "&lt;script&gt;alert(1)&lt;/script&gt;" in xss_txt

        pii_bundle = dict(bundle)
        pii_bundle["hw.nx789j_bt_stats"] = bt_ready + " imsi=460001234567890"
        p_pii = subprocess.run(
            [sys.executable, str(verifier), "--stdin", "--json"],
            input=json.dumps(pii_bundle), capture_output=True, text=True, check=False, timeout=60,
        )
        assert p_pii.returncode == 1 and json.loads(p_pii.stdout)["zero_pii_ok"] is False

        # Wave-8: COM6 serial-all replay audit + cross-wave `--compare BASE CUR` (PASS rc=0 & regression rc=2)
        sl_html = td_p / "w8_serial.html"
        sl_md = td_p / "w8_serial.md"
        p_sl = subprocess.run(
            [sys.executable, str(verifier), "--offline-fixture", "serial-all", "--json", "--report-html", str(sl_html), "--report-md", str(sl_md)],
            capture_output=True, text=True, check=False, timeout=60,
        )
        assert p_sl.returncode == 0, f"verifier --offline-fixture serial-all failed:\n{p_sl.stdout}\n{p_sl.stderr}"
        o_sl = json.loads(p_sl.stdout)
        assert o_sl["schema"] == "nx789j.btaudio_iris.serial.v1" and o_sl["verdict"] == "PASS"
        sl_html_raw = sl_html.read_bytes()
        assert b"\r" not in sl_html_raw and b"\r" not in sl_md.read_bytes()
        sl_txt = sl_html_raw.decode("utf-8")
        assert "COM6 Serial Boot Timeline" in sl_txt and "http://" not in sl_txt and "https://" not in sl_txt and "<script" not in sl_txt.lower()
        assert "02:78:9e:a9:ab:0a" not in sl_txt

        base_json = td_p / "w8_base.json"
        cur_bad_json = td_p / "w8_bad.json"
        diff_html = td_p / "w8_diff.html"
        diff_md = td_p / "w8_diff.md"
        base_json.write_text(p_c2py.stdout, encoding="utf-8")
        p_cmp_ok = subprocess.run(
            [sys.executable, str(verifier), "--compare", str(base_json), str(base_json), "--report-html", str(diff_html), "--report-md", str(diff_md)],
            capture_output=True, text=True, check=False, timeout=60,
        )
        assert p_cmp_ok.returncode == 0 and json.loads(p_cmp_ok.stdout)["schema"] == "nx789j.btaudio_iris.diff.v1"
        bad_v = json.loads(p_c2py.stdout)
        bad_v["shared_rails_touched"] = 1
        bad_v["telemetry"]["audio_adv"]["aec_erle_x10"] = 200
        cur_bad_json.write_text(json.dumps(bad_v, indent=2) + "\n", encoding="utf-8")
        p_cmp_bad = subprocess.run(
            [sys.executable, str(verifier), "--compare", str(base_json), str(cur_bad_json), "--report-html", str(diff_html), "--report-md", str(diff_md)],
            capture_output=True, text=True, check=False, timeout=60,
        )
        assert p_cmp_bad.returncode == 2, f"Expected --compare regression rc=2, got {p_cmp_bad.returncode}"
        o_diff = json.loads(p_cmp_bad.stdout)
        assert o_diff["verdict"] == "FAIL" and len(o_diff["regressions"]) >= 2
        assert b"\r" not in diff_html.read_bytes() and b"\r" not in diff_md.read_bytes()

        # Wave-11: multi-wave --offline-fixture trend-all + CLI --trend (PASS rc=0 / regression rc=2) + signed bundle
        tr_html = td_p / "w11_trend.html"
        tr_md = td_p / "w11_trend.md"
        tr_bdir = td_p / "w11_trend_bundle"
        p_tr = subprocess.run(
            [
                sys.executable, str(verifier), "--offline-fixture", "trend-all", "--json",
                "--report-html", str(tr_html), "--report-md", str(tr_md), "--export-bundle", str(tr_bdir),
            ],
            capture_output=True, text=True, check=False, timeout=60,
        )
        assert p_tr.returncode == 0, f"verifier --offline-fixture trend-all failed:\n{p_tr.stdout}\n{p_tr.stderr}"
        o_tr = json.loads(p_tr.stdout)
        assert o_tr["schema"] == "nx789j.btaudio_iris.trend.v1" and o_tr["verdict"] == "PASS" and o_tr["checks_failed"] == 0
        assert len(o_tr["negative_guards"]) == 6 and all(v == "CAUGHT" for v in o_tr["negative_guards"].values())
        tr_h_raw = tr_html.read_bytes()
        assert b"\r" not in tr_h_raw and b"\r" not in tr_md.read_bytes()
        tr_h_txt = tr_h_raw.decode("utf-8")
        assert "<svg" in tr_h_txt and "http://" not in tr_h_txt and "https://" not in tr_h_txt and "<script" not in tr_h_txt.lower()
        p_tr_ver = subprocess.run(
            [sys.executable, str(verifier), "--verify-bundle", str(tr_bdir), "--require-pass", "--json"],
            capture_output=True, text=True, check=False, timeout=60,
        )
        assert p_tr_ver.returncode == 0 and json.loads(p_tr_ver.stdout)["checks_passed"] == 7

        p_tr_cli_ok = subprocess.run(
            [sys.executable, str(verifier), "--trend", f"w7={base_json}", f"w8={base_json}"],
            capture_output=True, text=True, check=False, timeout=60,
        )
        assert p_tr_cli_ok.returncode == 0 and json.loads(p_tr_cli_ok.stdout)["verdict"] == "PASS"
        p_tr_cli_bad = subprocess.run(
            [sys.executable, str(verifier), "--trend", f"w7={base_json}", f"w8={cur_bad_json}"],
            capture_output=True, text=True, check=False, timeout=60,
        )
        assert p_tr_cli_bad.returncode == 2 and json.loads(p_tr_cli_bad.stdout)["verdict"] == "FAIL"

        # Wave-12: --trend-dir natural order + --report-csv + embedded signed trend.csv + 5-family bundle-all (41/0)
        assert (tr_bdir / "trend.csv").is_file() and b"\r" not in (tr_bdir / "trend.csv").read_bytes()
        tdir = td_p / "w12_trend_dir"
        tdir.mkdir()
        (tdir / "v58-wave10.json").write_text(p_c2py.stdout, encoding="utf-8")
        (tdir / "v58-wave6.json").write_text(p_c2py.stdout, encoding="utf-8")
        (tdir / "v58-wave7.json").write_text(p_c2py.stdout, encoding="utf-8")
        tr_csv = td_p / "w12_trend.csv"
        p_tdir = subprocess.run(
            [sys.executable, str(verifier), "--trend-dir", str(tdir), "--report-csv", str(tr_csv)],
            capture_output=True, text=True, check=False, timeout=60,
        )
        assert p_tdir.returncode == 0
        o_tdir = json.loads(p_tdir.stdout)
        assert o_tdir["waves"] == ["v58-wave6", "v58-wave7", "v58-wave10"]
        assert tr_csv.is_file() and b"\r" not in tr_csv.read_bytes()
        assert len(tr_csv.read_text(encoding="utf-8").strip().splitlines()) == 4
        p_tdir_bad = subprocess.run(
            [sys.executable, str(verifier), "--trend-dir", str(td_p / "missing_dir")],
            capture_output=True, text=True, check=False, timeout=60,
        )
        assert p_tdir_bad.returncode == 2
        p_ball = subprocess.run(
            [sys.executable, str(verifier), "--offline-fixture", "bundle-all", "--json"],
            capture_output=True, text=True, check=False, timeout=60,
        )
        assert p_ball.returncode == 0
        o_ball = json.loads(p_ball.stdout)
        assert o_ball["checks_passed"] == 41 and o_ball["checks_failed"] == 0
        # Wave-14: verify 5-hop VoLTE route-switch state machine offline fixture directly
        p_volte = subprocess.run(
            [sys.executable, str(verifier), "--offline-fixture", "series-volte-route-switch", "--json"],
            capture_output=True, text=True, check=False, timeout=60,
        )
        assert p_volte.returncode == 0, f"series-volte-route-switch failed:\n{p_volte.stdout}\n{p_volte.stderr}"
        o_volte = json.loads(p_volte.stdout)
        assert o_volte["verdict"] == "PASS" and o_volte["series_profile"] == "volte-route-switch" and o_volte["sample_count"] == 5
        print(
            f"  [PASS] Wave-7/8/11/12/14 real C->Py Audio/AEC/DSP E2E (ERLE={v_obj['telemetry']['audio_adv']['aec_erle_x10']/10.0:.1f}dB) "
            f"+ verifier all({o_all['checks_passed']}/0) + series-all({o_ser['checks_passed']}/0, volte-switch 5-hop PASS) "
            f"+ serial-all({o_sl['checks_passed']}/0) + bundle-all({o_ball['checks_passed']}/0) "
            f"+ trend-all({o_tr['checks_passed']}/0, 6/6 neg CAUGHT) + --trend-dir/--report-csv + signed trend.csv OK"
        )


def run_plugin_asan_stress_tests() -> None:
    print("[5/7] Compiling & running userland/audio_plugin.c + hakios_dada_btsk.c dual-compiler ASan+UBSan & 50k TSan...")
    compilers = _find_host_compilers()
    with tempfile.TemporaryDirectory(prefix="p1_plg_") as td:
        td_p = Path(td)
        (td_p / "audio_plugin_host_shim.h").write_text(PLUGIN_SHIM_H, encoding="utf-8")
        harness = td_p / "plg_test.c"
        harness.write_text(PLUGIN_HARNESS_C, encoding="utf-8")
        for idx, cc in enumerate(compilers):
            exe = td_p / f"plg_test_{idx}"
            extra_w = ["-Wno-sign-compare"] if "gcc" in Path(cc).name else []
            cmd = [
                cc, "-std=gnu11", "-O1", "-g", "-pthread",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                "-fno-omit-frame-pointer",
                "-Wall", "-Wextra", "-Werror", "-Wno-multichar", *extra_w,
                "-DHAKIOS_AUDIO_PLUGIN_HOST_TEST=1",
                f"-I{td_p}",
                str(PLUGIN_C), str(harness), "-lm", "-o", str(exe),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            if res.returncode != 0:
                raise RuntimeError(f"audio_plugin host build ({cc}) failed:\n{res.stdout}\n{res.stderr}")
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            res = subprocess.run([str(exe)], capture_output=True, text=True, env=env, timeout=90)
            if res.returncode != 0 or "ALL_AUDIO_PLUGIN_ADV_TESTS_PASS" not in res.stdout:
                raise RuntimeError(f"audio_plugin host tests ({cc}) failed:\n{res.stdout}\n{res.stderr}")
            print(f"  [PASS] Compiler {Path(cc).name} strict ASan+LSan+UBSan:")
            for line in res.stdout.strip().splitlines():
                print(f"    {line}")

        # Wave-12: ThreadSanitizer (-fsanitize=thread) 4-Thread 50,000-op zero-race proof (30k HAL + 20k Skywalk)
        tsan_cc = _find_clang()
        tsan_env = dict(os.environ)
        tsan_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
        setarch_bin = shutil.which("setarch")
        tsan_prefix = [setarch_bin, os.uname().machine, "-R"] if (setarch_bin and hasattr(os, "uname")) else []

        hal_tsan = td_p / "plg_tsan"
        cmd_hal_tsan = [
            tsan_cc, "-std=gnu11", "-O1", "-g", "-pthread",
            "-fsanitize=thread", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror", "-Wno-multichar",
            "-DHAKIOS_AUDIO_PLUGIN_HOST_TEST=1",
            f"-I{td_p}",
            str(PLUGIN_C), str(harness), "-lm", "-o", str(hal_tsan),
        ]
        res = subprocess.run(cmd_hal_tsan, capture_output=True, text=True, timeout=60)
        if res.returncode != 0:
            raise RuntimeError(f"audio_plugin TSan build failed:\n{res.stdout}\n{res.stderr}")
        res = subprocess.run(tsan_prefix + [str(hal_tsan)], capture_output=True, text=True, env=tsan_env, timeout=120)
        if res.returncode != 0 or "ALL_AUDIO_PLUGIN_ADV_TESTS_PASS" not in res.stdout or "WARNING: ThreadSanitizer" in res.stderr:
            raise RuntimeError(f"audio_plugin TSan failed:\n{res.stdout}\n{res.stderr}")
        print(f"  [PASS] ThreadSanitizer ({Path(tsan_cc).name} -fsanitize=thread) CoreAudio HAL 4-Thread 30k zero-race PASS")

        (td_p / "btsk_host_shim.h").write_text(TSAN_BTSK_SHIM_H, encoding="utf-8")
        btsk_src = td_p / "btsk_tsan.c"
        btsk_src.write_text(TSAN_BTSK_HARNESS_C, encoding="utf-8")
        btsk_tsan = td_p / "btsk_tsan"
        cmd_btsk_tsan = [
            tsan_cc, "-std=gnu11", "-O1", "-g", "-pthread",
            "-fsanitize=thread", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror", "-Wno-sign-compare",
            "-DHAKIOS_BTSK_HOST_TEST=1",
            f"-I{td_p}",
            str(BTSK_C), str(btsk_src), "-o", str(btsk_tsan),
        ]
        res = subprocess.run(cmd_btsk_tsan, capture_output=True, text=True, timeout=60)
        if res.returncode != 0:
            raise RuntimeError(f"btsk TSan build failed:\n{res.stdout}\n{res.stderr}")
        res = subprocess.run(tsan_prefix + [str(btsk_tsan)], capture_output=True, text=True, env=tsan_env, timeout=120)
        if res.returncode != 0 or "ALL_BTSK_TSAN_TESTS_PASS" not in res.stdout or "WARNING: ThreadSanitizer" in res.stderr:
            raise RuntimeError(f"btsk TSan failed:\n{res.stdout}\n{res.stderr}")
        for line in res.stdout.strip().splitlines():
            if line.strip().startswith("[PASS]") or "Wave-12" in line:
                print(f"  {line.strip()}")
        print(f"  [PASS] ThreadSanitizer ({Path(tsan_cc).name} -fsanitize=thread) Skywalk hakios_dada_btsk.c 4-Thread 20k zero-race PASS")


def run_xnu_arm64e_compile() -> None:
    print("[6/7] Running real XNU-12377 arm64e 6-object compile & 100% symbol closure...")
    bsd_dir = XNU_OBJ / "bsd/DEVELOPMENT"
    c_json = bsd_dir / "hakios_dada_audio.o.json"
    if not c_json.is_file():
        c_json = bsd_dir / "redwood_bt.o.json"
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

    c_targets = [
        (bsd_dir / "redwood_bt.o.json" if (bsd_dir / "redwood_bt.o.json").is_file() else c_json, BT_C),
        (bsd_dir / "hakios_dada_btsk.o.json" if (bsd_dir / "hakios_dada_btsk.o.json").is_file() else c_json, BTSK_C),
        (bsd_dir / "redwood_speaker.o.json" if (bsd_dir / "redwood_speaker.o.json").is_file() else c_json, SPEAKER_C),
        (c_json, DAUDIO_C),
        (c_json, AUDIO_C),
    ]

    with tempfile.TemporaryDirectory(prefix="p1_arm64e_") as td:
        td_p = Path(td)
        all_defs: set[str] = set(mk_syms)
        obj_undefs: list[tuple[str, set[str]]] = []

        for rec, src in c_targets:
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


def run_ios_arm64e_userland_compile() -> None:
    print("[7/7] Running real iOS arm64e SDK userland builds (RedwoodAudio bundle + bluetool binary)...")
    llvm_nm = shutil.which("llvm-nm-18") or shutil.which("llvm-nm") or "llvm-nm"
    added_sys = str(REPO / "patches/xnu-12377/added/bsd/sys")

    xnu_clang_candidates = [
        Path(shutil.which("xnu-clang")) if shutil.which("xnu-clang") else None,
        XNU_BASE / "host-bin/xnu-clang",
        Path("/root/hakios-nx789j/host-bin/xnu-clang"),
        Path("/opt/unixnu-linux/CommandLineTools/usr/bin/xnu-clang"),
    ]
    xnu_clang = next((p for p in xnu_clang_candidates if p is not None and p.is_file()), None)
    codesign_candidates = [
        Path(shutil.which("codesign")) if shutil.which("codesign") else None,
        Path("/opt/unixnu-linux/CommandLineTools/usr/bin/codesign"),
        XNU_BASE / "host-bin/codesign",
    ]
    codesign_bin = next((p for p in codesign_candidates if p is not None and p.is_file()), None)
    sdk_candidates = [
        XNU_BASE / "sdk/iPhoneOS.sdk",
        Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk"),
        Path("/opt/unixnu-linux/SDKs/iPhoneOS.sdk"),
    ]
    ios_sdk = next((p for p in sdk_candidates if p.is_dir()), None)
    assert xnu_clang is not None, "xnu-clang not found on build host"
    assert ios_sdk is not None, "iPhoneOS.sdk not found on build host"

    def sign_and_verify(path: Path) -> str:
        if codesign_bin is None:
            return "no-codesign"
        rs = subprocess.run([str(codesign_bin), "-f", "-s", "-", str(path)], capture_output=True, text=True)
        if rs.returncode != 0:
            raise RuntimeError(f"codesign -s - failed for {path.name}:\n{rs.stdout}\n{rs.stderr}")
        rv = subprocess.run([str(codesign_bin), "-v", str(path)], capture_output=True, text=True)
        if rv.returncode != 0:
            raise RuntimeError(f"codesign -v failed for {path.name}:\n{rv.stdout}\n{rv.stderr}")
        return "codesign -v PASS"

    with tempfile.TemporaryDirectory(prefix="p1_ios_usr_") as td:
        td_p = Path(td)
        # 1. RedwoodAudio.driver bundle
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
        assert "_RedwoodAudio_Create" in nsym.stdout, "missing _RedwoodAudio_Create export!"
        otool_bin = shutil.which("otool") or "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
        if Path(otool_bin).is_file():
            libs_plg = subprocess.run([otool_bin, "-L", str(bundle)], capture_output=True, text=True, check=True).stdout
            assert "PrivateFrameworks" not in libs_plg, f"RedwoodAudio links PrivateFrameworks:\n{libs_plg}"
        cs_plg = sign_and_verify(bundle)
        digest = hashlib.sha256(bundle.read_bytes()).hexdigest()[:16]
        print(f"  [PASS] iOS arm64e RedwoodAudio bundle: {bundle.stat().st_size} B, 0 err/warn, 0 PrivateFrameworks, {cs_plg}, sha256={digest}..")

        # 2. bluetool_nx789j executable
        bt_bin = td_p / "bluetool"
        bt_cmd = [
            str(xnu_clang), "-arch", "arm64e", "-isysroot", str(ios_sdk),
            "-Os", "-Wall", "-Wextra", "-Werror", "-fblocks",
            "-o", str(bt_bin), str(BLUETOOL_C),
        ]
        res = subprocess.run(bt_cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"iOS arm64e bluetool_nx789j.c build failed:\n{res.stdout}\n{res.stderr}")
        if Path(otool_bin).is_file():
            libs_bt = subprocess.run([otool_bin, "-L", str(bt_bin)], capture_output=True, text=True, check=True).stdout
            assert "PrivateFrameworks" not in libs_bt, f"bluetool links PrivateFrameworks:\n{libs_bt}"
        cs_bt = sign_and_verify(bt_bin)
        digest_bt = hashlib.sha256(bt_bin.read_bytes()).hexdigest()[:16]
        print(f"  [PASS] iOS arm64e bluetool binary: {bt_bin.stat().st_size} B, 0 err/warn, 0 PrivateFrameworks, {cs_bt}, sha256={digest_bt}..")

        # 3. btaudio_indoor_selftest executable (iOS arm64e + host ASan/UBSan unit check)
        st_bin = td_p / "btaudio_indoor_selftest"
        st_cmd = [
            str(xnu_clang), "-arch", "arm64e", "-isysroot", str(ios_sdk),
            "-Os", "-Wall", "-Wextra", "-Werror", f"-I{added_sys}",
            "-o", str(st_bin), str(SELFTEST_C),
        ]
        res = subprocess.run(st_cmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"iOS arm64e btaudio_indoor_selftest.c build failed:\n{res.stdout}\n{res.stderr}")
        cs_st = sign_and_verify(st_bin)
        digest_st = hashlib.sha256(st_bin.read_bytes()).hexdigest()[:16]
        print(f"  [PASS] iOS arm64e btaudio_indoor_selftest: {st_bin.stat().st_size} B, 0 err/warn, {cs_st}, sha256={digest_st}..")

        cc = _find_clang()
        host_st = td_p / "btaudio_indoor_selftest_host"
        hcmd = [
            cc, "-std=c11", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
            "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror", "-DBTAUDIO_SELFTEST_HOST_TEST=1",
            f"-I{added_sys}", str(SELFTEST_C), "-lm", "-o", str(host_st),
        ]
        res = subprocess.run(hcmd, capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"host btaudio_indoor_selftest build failed:\n{res.stdout}\n{res.stderr}")
        env = dict(os.environ)
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        res = subprocess.run([str(host_st)], capture_output=True, text=True, env=env)
        if res.returncode != 0 or "ALL_BTAUDIO_INDOOR_SELFTEST_UNIT_PASS" not in res.stdout:
            raise RuntimeError(f"host btaudio_indoor_selftest test failed:\n{res.stdout}\n{res.stderr}")
        print(f"  [PASS] {res.stdout.strip()} (ASan+LSan+UBSan clean)")


def main() -> None:
    check_pure_lf()
    check_static_invariants()
    run_speaker_asan_tests()
    run_daudio_asan_tests()
    run_plugin_asan_stress_tests()
    run_xnu_arm64e_compile()
    run_ios_arm64e_userland_compile()
    print("\nALL_P1_BT_AUDIO_GATES_PASS (7/7)")


if __name__ == "__main__":
    main()
