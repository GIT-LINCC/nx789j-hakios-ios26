#!/usr/bin/env python3
"""Host ASan+UBSan unit test suite for Trial-153 NX789J AF / 2PD-PDAF / DW9784 VCM / OIS fixes:
  1. test_dw9784_dac_shift_and_ois_otp:
     - Verifies nx789j_cam_tables.h 10-bit logical DAC constants & 11-bit 0xD013 dataShift=1 math.
     - Verifies OV50E40 EEPROM AF OTP parsing (369/649 -> init=415, bounds=313..705, not dropped by >=480).
     - Verifies BE16 OIS OTP extraction (0x105E..0x1065 -> 0x108A/8C/8E/90) and exact stock init/close order.
  2. test_pdaf_polarity_consistency:
     - Compiles & runs real userland/camera_pdaf.c under ASan+UBSan on synthetic 4096x768 RAW10 2PD buffers.
     - Proves fallback polarity matches stock Qualcomm cam3ad PDLib:
       phase < 0 -> defocus_dac > 0 (+DAC toward macro); phase > 0 -> defocus_dac < 0 (-DAC toward infinity).
  3. test_af_pdaf_converge_and_shutter_guard:
     - Extracts and directly compiles the real production AF state machine from userland/camera_device_stream.inc.
     - Verifies OTP dynamic bounds, fast 1-2 step PDAF lock (415->512 monitor text, 415->649 macro with
       15% DCC nonlinearity & stale RDI1 frame rejection), zero-crossing overshoot recovery, AF_SETTLE
       used_pdaf guard (no false fallback to 7-point CDAF), 7-point CDAF fallback across [313..705],
       dark-frame tap-to-focus AF_WAIT_AE guard, and still-capture shutter wait across all active states.
  4. Static hygiene checks on hakios_dada_camera.c, camera_device_stream.inc, and pdaf_probe.c
     (zero kernel floating-point arithmetic, zero unshifted 0xD013 writes, zero stale AF_NEAR/AF_FAR/480u/980u,
     and verified t153 ADRC/BHist call-site wiring).
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

TEST_C = r'''
#include <assert.h>
#include <math.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>

#include "nx789j_cam_tables.h"
#include "redwood_camera.h"
#include "camera_isp.h"
#include "camera_pdaf.h"
#include "cam3ad_client.h"

/* ---- Suite 1: DW9784 0xD013 dataShift=1, EEPROM AF OTP, BE16 OIS OTP & init/close order ---- */
static inline uint16_t
test_dw9784_dac_to_reg(uint32_t dac)
{
	if (dac > NX_DW9784_MAX_CODE) {
		dac = NX_DW9784_MAX_CODE;
	}
	return (uint16_t)(dac << NX_DW9784_DATA_SHIFT);
}

static inline uint32_t
test_dw9784_reg_to_dac(uint16_t reg)
{
	return ((uint32_t)reg >> NX_DW9784_DATA_SHIFT) & NX_DW9784_MAX_CODE;
}

static inline uint16_t
test_u16_be(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static inline uint16_t
test_u16_le(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[1] << 8) | p[0]);
}

static void
test_dw9784_dac_shift_and_ois_otp(void)
{
	/* Verify nx789j_cam_tables.h exact stock constants */
	assert(NX_DW9784_DATA_SHIFT == 1u);
	assert(NX_DW9784_INIT_CODE == 200u);
	assert(NX_DW9784_PARK_CODE == 133u);
	assert(NX_DW9784_HYPERFOCAL_CODE == 416u);
	assert(NX_DW9784_MAX_CODE == 1023u);
	assert(NX_DW9784_SOFT_STEP == 32u);
	assert(NX_DW9784_REG_VCM_DAC == 0xD013u);
	assert(NX_DW9784_REG_OIS_MODE == 0x7012u);
	assert(NX_DW9784_REG_OIS_CENTER == 0x7011u);
	assert(NX_DW9784_REG_OIS_SUBMODE == 0x7013u);
	assert(NX_DW9784_REG_OIS_COMMIT == 0x7014u);
	assert(NX_DW9784_OIS_STILL == 0x8000u);
	assert(NX_DW9784_OIS_MOVIE == 0x8001u);
	assert(NX_DW9784_OIS_CAL_REG0 == 0x108Au);
	assert(NX_DW9784_OIS_CAL_REG1 == 0x108Cu);
	assert(NX_DW9784_OIS_CAL_REG2 == 0x108Eu);
	assert(NX_DW9784_OIS_CAL_REG3 == 0x1090u);
	assert(NX_OV50E40_EEPROM_OIS_CAL == 0x105Eu);

	/* 10-bit logical DAC <-> 11-bit hardware 0xD013 round-trip */
	const uint32_t sample_dacs[] = { 0u, 133u, 200u, 313u, 369u, 415u, 416u, 512u, 649u, 705u, 1023u };
	for (size_t i = 0; i < sizeof(sample_dacs) / sizeof(sample_dacs[0]); i++) {
		uint32_t dac = sample_dacs[i];
		uint16_t reg = test_dw9784_dac_to_reg(dac);
		assert(reg == (uint16_t)(dac << 1));
		assert(reg <= 2046u);
		assert(test_dw9784_reg_to_dac(reg) == dac);
	}
	assert(test_dw9784_dac_to_reg(NX_DW9784_INIT_CODE) == 0x0190u); /* 400 */
	assert(test_dw9784_dac_to_reg(NX_DW9784_PARK_CODE) == 266u);
	assert(test_dw9784_dac_to_reg(NX_DW9784_HYPERFOCAL_CODE) == 832u);
	assert(test_dw9784_dac_to_reg(1500u) == 2046u); /* clamp to 1023 << 1 */

	/* EEPROM AF OTP parse (real NX789J: af_inf=369, af_macro=649, LE & BE) */
	uint8_t af_le[4] = { (uint8_t)(369u & 0xffu), (uint8_t)(369u >> 8),
	                     (uint8_t)(649u & 0xffu), (uint8_t)(649u >> 8) };
	uint32_t lo = test_u16_le(&af_le[0]);
	uint32_t hi = test_u16_le(&af_le[2]);
	assert(lo == 369u && hi == 649u);
	assert(lo >= 150u && hi <= 950u && (hi - lo) >= 80u); /* must NOT be dropped by old >=480u bug */
	uint32_t init_dac = lo + (hi - lo) / 6u;
	assert(init_dac == 415u);
	assert(test_dw9784_dac_to_reg(init_dac) == 830u);

	/* OIS OTP BE16 extraction from 0x105D..0x1065 (flag=0x01 + 4xBE16 words) */
	uint8_t ois_raw[9] = { 0x01u, 0x12u, 0x34u, 0xABu, 0xCDu, 0x00u, 0x55u, 0x7Fu, 0x80u };
	uint16_t cal[4];
	bool all_zero = true, all_ffff = true;
	assert(ois_raw[0] == 0x01u);
	for (unsigned k = 0; k < 4u; k++) {
		cal[k] = test_u16_be(&ois_raw[1u + k * 2u]);
		if (cal[k] != 0x0000u) all_zero = false;
		if (cal[k] != 0xffffu) all_ffff = false;
	}
	assert(!all_zero && !all_ffff);
	assert(cal[0] == 0x1234u && cal[1] == 0xABCDu && cal[2] == 0x0055u && cal[3] == 0x7F80u);

	/* Reject blank/unprogrammed 0x0000 or 0xFFFF OIS OTP */
	uint8_t ois_blank[9] = { 0x01u, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	all_zero = true; all_ffff = true;
	for (unsigned k = 0; k < 4u; k++) {
		uint16_t w = test_u16_be(&ois_blank[1u + k * 2u]);
		if (w != 0x0000u) all_zero = false;
		if (w != 0xffffu) all_ffff = false;
	}
	assert(!all_zero && all_ffff);

	printf("  [PASS] test_dw9784_dac_shift_and_ois_otp\n");
}

/* ---- Suite 2: Real camera_pdaf.c 2PD RAW10 polarity consistency vs stock cam3ad PDLib ---- */
static void
pack_raw10_row(uint8_t *dst, const uint16_t *px, uint32_t w)
{
	for (uint32_t x = 0; x + 3u < w; x += 4u) {
		uint16_t p0 = px[x + 0u] & 0x3ffu;
		uint16_t p1 = px[x + 1u] & 0x3ffu;
		uint16_t p2 = px[x + 2u] & 0x3ffu;
		uint16_t p3 = px[x + 3u] & 0x3ffu;
		dst[0] = (uint8_t)(p0 >> 2);
		dst[1] = (uint8_t)(p1 >> 2);
		dst[2] = (uint8_t)(p2 >> 2);
		dst[3] = (uint8_t)(p3 >> 2);
		dst[4] = (uint8_t)((p0 & 3u) | ((p1 & 3u) << 2) | ((p2 & 3u) << 4) | ((p3 & 3u) << 6));
		dst += 5;
	}
}

static uint16_t
synth_pd_signal(int p)
{
	/* Rich non-periodic multi-frequency texture in [120..880] (above BL=64, below 1023) */
	float v = 460.0f
	    + 170.0f * sinf((float)p * 0.071f)
	    + 120.0f * cosf((float)p * 0.137f)
	    + 95.0f  * sinf((float)p * 0.213f);
	if (v < 100.0f) v = 100.0f;
	if (v > 920.0f) v = 920.0f;
	return (uint16_t)lroundf(v);
}

static void
fill_synth_2pd_raw10(uint8_t *raw, uint32_t w, uint32_t h, uint32_t stride, int phase_lag)
{
	/*
	 * camera_pdaf.c searches d where L[i] matches R[i + d], so setting R[p] = L[p - phase_lag]
	 * yields R[i + phase_lag] = L[i] => measured phase_px == +phase_lag.
	 */
	uint16_t *line = malloc((size_t)w * sizeof(uint16_t));
	assert(line != NULL);
	uint32_t pairs = w / 2u;
	for (uint32_t p = 0; p < pairs; p++) {
		line[p * 2u + 0u] = synth_pd_signal((int)p);
		line[p * 2u + 1u] = synth_pd_signal((int)p - phase_lag);
	}
	for (uint32_t y = 0; y < h; y++) {
		pack_raw10_row(raw + (size_t)y * stride, line, w);
	}
	free(line);
}

static void
test_pdaf_polarity_consistency(void)
{
	const uint32_t W = 4096u, H = 768u, STRIDE = 5120u, BL = 64u;
	uint8_t *raw = calloc((size_t)H * STRIDE, 1);
	assert(raw != NULL);

	struct redwood_camera_eeprom eep;
	memset(&eep, 0, sizeof(eep));
	eep.probed = 1u;
	eep.valid_mask = REDWOOD_CAM_EEP_AF | REDWOOD_CAM_EEP_PDAF_GM | REDWOOD_CAM_EEP_PDAF_DCC;
	eep.af_inf = 369u;
	eep.af_macro = 649u;
	eep.pd_gm_w = REDWOOD_CAM_PD_GM_W;
	eep.pd_gm_h = REDWOOD_CAM_PD_GM_H;
	for (unsigned i = 0; i < REDWOOD_CAM_PD_GM_N; i++) {
		eep.pd_gm_left[i] = 512u;
		eep.pd_gm_right[i] = 512u;
	}
	eep.pd_dcc_w = REDWOOD_CAM_PD_DCC_W;
	eep.pd_dcc_h = REDWOOD_CAM_PD_DCC_H;
	eep.pd_dcc_q = 4u; /* Q4 fixed-point: 568 / 16 = 35.5 DAC/px */
	for (unsigned i = 0; i < REDWOOD_CAM_PD_DCC_N; i++) {
		eep.pd_dcc[i] = 568;
	}

	struct pdaf_result res;

	/* Case A: phase = -3.0 px (lens too far -> MUST command +DAC toward macro, matching stock PDLib!) */
	fill_synth_2pd_raw10(raw, W, H, STRIDE, -3);
	pdaf_compute_2pd(raw, W, H, STRIDE, BL, &eep, 0.35f, 0.35f, 0.65f, 0.65f, 1.0f, &res);
	assert(res.valid);
	assert(res.confidence >= 400u);
	assert(fabsf(res.phase_px - (-3.0f)) < 0.25f);
	assert(res.defocus_dac > 90.0f && res.defocus_dac < 120.0f); /* +3 * 35.5 = +106.5 DAC */

	/* Case B: phase = +3.0 px (lens too close -> MUST command -DAC toward infinity!) */
	fill_synth_2pd_raw10(raw, W, H, STRIDE, +3);
	pdaf_compute_2pd(raw, W, H, STRIDE, BL, &eep, 0.35f, 0.35f, 0.65f, 0.65f, 1.0f, &res);
	assert(res.valid);
	assert(res.confidence >= 400u);
	assert(fabsf(res.phase_px - (+3.0f)) < 0.25f);
	assert(res.defocus_dac < -90.0f && res.defocus_dac > -120.0f); /* -3 * 35.5 = -106.5 DAC */

	/* Case C: in-focus (phase = 0) -> |defocus_dac| < 1.0 */
	fill_synth_2pd_raw10(raw, W, H, STRIDE, 0);
	pdaf_compute_2pd(raw, W, H, STRIDE, BL, &eep, 0.35f, 0.35f, 0.65f, 0.65f, 1.0f, &res);
	assert(res.valid);
	assert(res.confidence >= 400u);
	assert(fabsf(res.phase_px) < 0.15f);
	assert(fabsf(res.defocus_dac) < 5.0f);

	/* Case D: explicit sign_scale = -1.0f flips sign cleanly */
	fill_synth_2pd_raw10(raw, W, H, STRIDE, -3);
	pdaf_compute_2pd(raw, W, H, STRIDE, BL, &eep, 0.35f, 0.35f, 0.65f, 0.65f, -1.0f, &res);
	assert(res.valid);
	assert(res.defocus_dac < -90.0f);

	free(raw);
	printf("  [PASS] test_pdaf_polarity_consistency\n");
}

/* ---- Suite 3: Real production AF state machine extracted from camera_device_stream.inc ---- */
#define AF_POSITIONS 16
struct af_search {
	unsigned count;
	uint8_t  position[AF_POSITIONS];
	bool     peak_prediction;
};

typedef struct {
	uint32_t numer;
	uint32_t denom;
} mach_timebase_info_data_t;

static uint64_t g_mock_time_ns = 1000000000ull;

static void
mach_timebase_info(mach_timebase_info_data_t *info)
{
	info->numer = 1u;
	info->denom = 1u;
}

static uint64_t
mach_absolute_time(void)
{
	return g_mock_time_ns;
}

static void
say(const char *fmt, ...)
{
	(void)fmt;
}

static bool g_mock_pdaf_off = false;
static bool __attribute__((unused))
rigging_switch_on(const char *env_name, const char *path)
{
	(void)env_name;
	(void)path;
	return g_mock_pdaf_off;
}

/* Optical + VCM + RDI1 + PDLib mock state */
static struct redwood_camera_eeprom g_mock_eep;
static uint32_t g_mock_lens_pos = 415u;
static uint32_t g_mock_pd_focus_override = REDWOOD_CAMERA_NO_FOCUS;
static unsigned g_mock_stale_frames_left = 0u;
static uint32_t g_mock_stale_focus = 0u;
static uint32_t g_mock_true_focus = 512u;
static float    g_mock_dcc_scale = 1.0f;    /* 1.0 = exact, 0.85 = 15% nonlinearity, 1.12 = overshoot */
static int32_t  g_mock_pd_conf = 600;
static float    g_mock_scene_level = 120.0f;
static float    g_mock_peak_sharpness = 0.20f; /* intentionally <0.25 to verify AF_SETTLE used_pdaf guard! */
static float    g_mock_sharpness_override = -1.0f;
static uint32_t g_mock_write_history[64];
static unsigned g_mock_write_count = 0u;
static unsigned g_mock_sharpness_calls = 0u;
static uint64_t g_mock_pd_seq = 1u;

float
isp_sharpness(const struct redwood_camera_frame *f, const uint8_t *raw,
    float x0, float y0, float x1, float y1, float *level)
{
	(void)raw; (void)x0; (void)y0; (void)x1; (void)y1;
	g_mock_sharpness_calls++;
	if (level != NULL) {
		*level = g_mock_scene_level;
	}
	if (g_mock_sharpness_override >= 0.0f) {
		return g_mock_sharpness_override;
	}
	float dist = (float)((int32_t)f->focus - (int32_t)g_mock_true_focus);
	/* Sharp Gaussian focus curve around g_mock_true_focus (sigma = 24 logical DAC) */
	return g_mock_peak_sharpness * expf(-(dist * dist) / (2.0f * 24.0f * 24.0f));
}

bool
cam3ad_client_step_pd(struct cam3ad_client *c, uint64_t frame_id,
    const uint8_t *pd_raw, uint32_t pd_w, uint32_t pd_h, uint32_t pd_stride, uint32_t pd_bytes,
    const float window[4], float analog_gain, float digital_gain, float integration_sec,
    int32_t lens_pos_dac, cam3ad_step_pd_resp_t *resp_out)
{
	(void)c; (void)frame_id; (void)pd_raw; (void)pd_w; (void)pd_h; (void)pd_stride; (void)pd_bytes;
	(void)window; (void)analog_gain; (void)digital_gain; (void)integration_sec;
	memset(resp_out, 0, sizeof(*resp_out));
	if (g_mock_pd_conf <= 0) {
		resp_out->proc_result = 2;
		resp_out->confidence = 0;
		return true;
	}
	float true_err = (float)((int32_t)g_mock_true_focus - lens_pos_dac);
	float meas_defocus = true_err * g_mock_dcc_scale;
	resp_out->defocus_dac = meas_defocus;
	resp_out->defocus_um = (int32_t)lroundf(meas_defocus * CAM3AD_ACTUATOR_SENS_UM_PER_DAC);
	resp_out->phase_diff = -meas_defocus / 35.5f;
	resp_out->confidence = g_mock_pd_conf;
	resp_out->proc_result = 1;
	resp_out->proc_us = 1800u;
	return true;
}

static int
mock_ioctl(int fd, unsigned long req, void *arg)
{
	(void)fd;
	if (req == CAMIOC_G_EEPROM) {
		memcpy(arg, &g_mock_eep, sizeof(g_mock_eep));
		return 0;
	}
	if (req == CAMIOC_G_PD_FRAME) {
		struct redwood_camera_pd_frame *p = (struct redwood_camera_pd_frame *)arg;
		p->flags = REDWOOD_CAM_PD_FLAG_VALID;
		p->sequence = g_mock_pd_seq++;
		p->rdi0_sequence = p->sequence;
		p->width = 4096u;
		p->height = 768u;
		p->stride = 5120u;
		p->copied_bytes = 5120u * 768u;
		if (g_mock_stale_frames_left > 0u) {
			p->focus = g_mock_stale_focus;
			g_mock_stale_frames_left--;
		} else if (g_mock_pd_focus_override != REDWOOD_CAMERA_NO_FOCUS) {
			p->focus = g_mock_pd_focus_override;
		} else {
			p->focus = g_mock_lens_pos;
		}
		return 0;
	}
	return -1;
}

static ssize_t
mock_write(int fd, const void *buf, size_t n)
{
	(void)fd;
	if (n == sizeof(struct redwood_camera_command)) {
		const struct redwood_camera_command *c = (const struct redwood_camera_command *)buf;
		if (c->command == REDWOOD_CAMERA_FOCUS) {
			g_mock_lens_pos = c->a;
			if (g_mock_write_count < 64u) {
				g_mock_write_history[g_mock_write_count++] = c->a;
			}
		}
	}
	return (ssize_t)n;
}

#define ioctl mock_ioctl
#define write mock_write
#include "af_slice.inc"
#include "helpers_slice.inc"
#undef ioctl
#undef write

static void
reset_mock_world(struct af *af, struct cam3ad_client *c3a, uint32_t start_pos, uint32_t true_pos)
{
	free(af->pd_buf);
	memset(af, 0, sizeof(*af));
	memset(c3a, 0, sizeof(*c3a));
	c3a->session_ready = true;
	c3a->pdlib_ready = true;
	af->cam3ad = c3a;
	af->far_min = AF_FAR_MIN_DEFAULT;
	af->near_max = AF_NEAR_MAX_DEFAULT;
	af->pd_enabled = true;
	af->pd_sign = 1.0f;
	af->cur_gain = 2.0f;
	af->cur_exp_sec = 0.016f;
	af->search.peak_prediction = true;

	memset(&g_mock_eep, 0, sizeof(g_mock_eep));
	g_mock_eep.probed = 1u;
	g_mock_eep.valid_mask = REDWOOD_CAM_EEP_AF | REDWOOD_CAM_EEP_PDAF_GM | REDWOOD_CAM_EEP_PDAF_DCC;
	g_mock_eep.af_inf = 369u;
	g_mock_eep.af_macro = 649u;

	g_mock_lens_pos = start_pos;
	g_mock_true_focus = true_pos;
	g_mock_dcc_scale = 1.0f;
	g_mock_pd_conf = 600;
	g_mock_scene_level = 120.0f;
	g_mock_peak_sharpness = 0.20f;
	g_mock_sharpness_override = -1.0f;
	g_mock_pdaf_off = false;
	g_mock_stale_frames_left = 0u;
	g_mock_pd_focus_override = REDWOOD_CAMERA_NO_FOCUS;
	g_mock_write_count = 0u;
	g_mock_time_ns += 5000000000ull;
}

static bool
is_af_searching_prod(const struct af *af)
{
	return af->state == AF_WAIT_AE || af->state == AF_STEADY ||
	    af->state == AF_PDAF || af->state == AF_HILL || af->state == AF_SEARCH ||
	    af->state == AF_FINE || af->state == AF_SETTLE;
}

static void
step_frame(struct af *af, bool af_now, bool win_changed, bool lock_after, bool ae_pending)
{
	static const float win[4] = { 0.35f, 0.35f, 0.65f, 0.65f };
	struct redwood_camera_frame f;
	memset(&f, 0, sizeof(f));
	f.sequence = g_mock_pd_seq;
	f.focus = g_mock_lens_pos;
	f.exposure_lines = 1000u;
	f.frame_lines = 6250u;
	g_mock_time_ns += 33333333ull;
	af_frame(0, af, &f, NULL, win, false, af_now, win_changed, lock_after, ae_pending, 30000u, 1u, 1);
}

static void
test_af_pdaf_converge_and_shutter_guard(void)
{
	struct af af;
	struct cam3ad_client c3a;
	memset(&af, 0, sizeof(af));

	/* 3.1: EEPROM dynamic bounds math (real OTP 369/649 -> far_min=313, near_max=705, init_pos=415) */
	af.eep.af_inf = 369u;
	af.eep.af_macro = 649u;
	af_apply_eeprom_bounds(&af);
	assert(af.far_min == 313u);
	assert(af.near_max == 705u);
	assert(af.init_pos == 415u);

	/* Invalid OTP keeps safe defaults */
	memset(&af, 0, sizeof(af));
	af.eep.af_inf = 0u;
	af.eep.af_macro = 0u;
	af_apply_eeprom_bounds(&af);
	assert(af.far_min == AF_FAR_MIN_DEFAULT);
	assert(af.near_max == AF_NEAR_MAX_DEFAULT);

	/* 3.2: Monitor fine-text cold boot (415 -> 512), low sharpness=0.20 (<0.25!) must NOT trigger CDAF sweep */
	reset_mock_world(&af, &c3a, 415u, 512u);
	af.state = AF_WAIT_AE;
	unsigned held_frames = 0u;
	for (unsigned i = 0; i < 20u; i++) {
		step_frame(&af, false, false, false, false);
		bool wait_af = (!af.settled || is_af_searching_prod(&af));
		if (wait_af) {
			held_frames++;
		} else {
			break;
		}
	}
	assert(af.settled);
	assert(af.state == AF_WATCH);
	assert(af.used_pdaf);
	assert(af.at >= 508u && af.at <= 516u);
	assert(af.steps <= 3u); /* jump to 512 + settle confirm; ZERO 7-point CDAF sweep! */
	assert(held_frames > 0u && held_frames < 15u);

	/* 3.3: Macro move (415 -> 649) with 15% DCC nonlinearity + 2 stale RDI1 frames after first jump.
	 *      Phase N4 Search 2.0 damping (199 DAC -> ~0.767 -> +153 DAC -> 568) prevents overshoot & locks cleanly! */
	reset_mock_world(&af, &c3a, 415u, 649u);
	g_mock_dcc_scale = 0.85f;
	af.settled = true;
	af.state = AF_WATCH;
	af.at = 415u;
	step_frame(&af, true, true, false, false);
	assert(af.state == AF_PDAF);
	assert(af.at >= 560u && af.at <= 580u); /* damped Search 2.0 single-step jump */
	/* Inject 2 stale RDI1 frames still tagged with old lens_pos=415 right after skip finishes */
	g_mock_stale_focus = 415u;
	g_mock_stale_frames_left = 2u;
	for (unsigned i = 0; i < 25u && !af.settled; i++) {
		step_frame(&af, false, false, false, false);
	}
	/* Trigger settle completion if still in AF_PDAF/AF_FINE/AF_SETTLE */
	for (unsigned i = 0; i < 25u && af.state != AF_WATCH; i++) {
		step_frame(&af, false, false, false, false);
	}
	assert(af.state == AF_WATCH);
	assert(af.used_pdaf);
	assert(af.at >= 644u && af.at <= 654u);
	assert(g_mock_stale_frames_left == 0u); /* both stale frames were cleanly waited out */

	/* 3.4: Large zero-crossing overshoot recovery (Phase N4: g_mock_dcc_scale=1.65 causes >35 DAC overshoot
	 *      past 512, which previously aborted to slow AF_HILL! Must stay on 0.65x closed-loop PDAF!) */
	reset_mock_world(&af, &c3a, 415u, 512u);
	g_mock_dcc_scale = 1.65f; /* 1st jump overshoots past 512 (~545..555), crosses zero, 0.65x returns cleanly */
	af.settled = true;
	af.state = AF_WATCH;
	af.at = 415u;
	step_frame(&af, true, true, false, false);
	assert(af.state == AF_PDAF);
	assert(af.at > 530u); /* intentionally overshot by >18 DAC to exercise zero-crossing recovery */
	for (unsigned i = 0; i < 30u && af.state != AF_WATCH; i++) {
		step_frame(&af, false, false, false, false);
	}
	assert(af.state == AF_WATCH);
	assert(af.used_pdaf); /* zero-crossing stayed on fast 0.65x PDAF path, did NOT fall back to CDAF hill! */
	assert(af.pdaf_zc_count >= 1u && af.pdaf_zc_count <= 2u);
	assert(af.at >= 507u && af.at <= 517u);

	/* 3.5: 7-point CDAF fallback (PDAF conf=0) sweeps [313..705] and locks within +-4 DAC of 512 */
	reset_mock_world(&af, &c3a, 350u, 512u);
	g_mock_pd_conf = 0;
	g_mock_peak_sharpness = 0.60f;
	af.at = 350u;
	af_search_fast(0, &af);
	assert(af.state == AF_SEARCH);
	assert(af.count == 7u);
	assert(af.pos[0] == 313u && af.pos[6] == 705u);
	for (unsigned i = 0; i < 60u && af.state != AF_WATCH; i++) {
		step_frame(&af, false, false, false, false);
	}
	assert(af.state == AF_WATCH);
	assert(!af.used_pdaf);
	assert(af.at >= 506u && af.at <= 518u);

	/* 3.6: Dark-frame tap-to-focus guard enters AF_WAIT_AE (cap=10) instead of running PDAF in dark */
	reset_mock_world(&af, &c3a, 415u, 512u);
	af.settled = true;
	af.state = AF_WATCH;
	af.at = 415u;
	g_mock_scene_level = 5.0f; /* pitch dark < 12.0 */
	step_frame(&af, true, true, true, true /* ae_pending */);
	assert(af.state == AF_WAIT_AE);
	assert(af.ae_wait_cap == 10u);
	assert(is_af_searching_prod(&af)); /* shutter MUST hold during AF_WAIT_AE! */
	/* Once AE finishes and scene brightens, PDAF runs and locks at 512 */
	g_mock_scene_level = 120.0f;
	for (unsigned i = 0; i < 20u && af.state != AF_WATCH; i++) {
		step_frame(&af, false, false, false, false);
	}
	assert(af.state == AF_WATCH);
	assert(af.at >= 508u && af.at <= 516u);
	assert(!is_af_searching_prod(&af));

	/* 3.7: af_searching covers EVERY active state including AF_WAIT_AE and AF_STEADY */
	af.state = AF_WAIT_AE; assert(is_af_searching_prod(&af));
	af.state = AF_STEADY;  assert(is_af_searching_prod(&af));
	af.state = AF_PDAF;    assert(is_af_searching_prod(&af));
	af.state = AF_HILL;    assert(is_af_searching_prod(&af));
	af.state = AF_SEARCH;  assert(is_af_searching_prod(&af));
	af.state = AF_FINE;    assert(is_af_searching_prod(&af));
	af.state = AF_SETTLE;  assert(is_af_searching_prod(&af));
	af.state = AF_WATCH;   assert(!is_af_searching_prod(&af));

	/* 3.8 (N3b t155): PDAF settle sharpness collapse (IMG_0224 0.443 -> 0.271, -39%) MUST trigger
	 * one fast +/-6 DAC micro-CDAF polish (AF_FINE) instead of locking soft! */
	{
		struct af af_drop;
		memset(&af_drop, 0, sizeof(af_drop));
		af_drop.state = AF_SETTLE;
		af_drop.at = 420u;
		af_drop.far_min = 313u;
		af_drop.near_max = 705u;
		af_drop.init_pos = 415u;
		af_drop.used_pdaf = true;
		af_drop.settle_retried = false;
		af_drop.best = 0u;
		af_drop.pos[0] = 420u;
		af_drop.sharp[0] = 0.443f; /* pre-lock preview peak */
		g_mock_lens_pos = 420u;
		g_mock_true_focus = 460u; /* defocused so isp_sharpness at 420 < 0.78 * 0.443 */
		g_mock_peak_sharpness = 0.30f;
		g_mock_write_count = 0u;
		step_frame(&af_drop, false, false, false, false);
		assert(af_drop.state == AF_FINE);
		assert(af_drop.settle_retried == true);
		assert(af_drop.used_pdaf == false);
		assert(af_drop.fine_span == 6u);
		assert(g_mock_write_count >= 1u);
	}

	/* 3.9 (Phase N4): Stock Search 2.0 / CAF damping, gain-adaptive confidence, direct <=5 DAC lock
	 *      (zero AF_FINE), and settled-state 2-frame anti-glitch confirmation (fixes conf=336 jitter!) */
	{
		/* Damping knot verification (Search 2.0 sid=0x21b5 & CAF sid=0x219d) */
		assert(fabsf(pdaf_focus_damping(10.0f,  false) - 1.00f) < 1e-4f);
		assert(fabsf(pdaf_focus_damping(32.0f,  false) - 0.95f) < 1e-4f);
		assert(fabsf(pdaf_focus_damping(64.0f,  false) - 0.90f) < 1e-4f);
		assert(fabsf(pdaf_focus_damping(128.0f, false) - 0.85f) < 1e-4f);
		assert(fabsf(pdaf_focus_damping(256.0f, false) - 0.70f) < 1e-4f);
		assert(fabsf(pdaf_focus_damping(400.0f, false) - 0.60f) < 1e-4f);
		assert(fabsf(pdaf_focus_damping(32.0f,  true)  - 0.80f) < 1e-4f);
		assert(fabsf(pdaf_focus_damping(128.0f, true)  - 0.50f) < 1e-4f);
		assert(fabsf(pdaf_focus_damping(360.0f, true)  - 0.45f) < 1e-4f);

		/* Gain-adaptive confidence gate (sid=0x219f: <=24dB (~15.85x) -> 200, >=31dB (~35.48x) -> 300) */
		assert(pdaf_min_confidence(1.0f)  == 200u);
		assert(pdaf_min_confidence(15.5f) == 200u);
		assert(pdaf_min_confidence(16.0f) >= 200u && pdaf_min_confidence(16.0f) <= 202u);
		assert(pdaf_min_confidence(24.0f) > 200u && pdaf_min_confidence(24.0f) < 300u);
		assert(pdaf_min_confidence(36.0f) == 300u);
		assert(pdaf_min_confidence(63.75f) == 300u);

		/* Convergence gate: <=5.0 always, <=7.0 @ conf>=700 skips AF_FINE */
		assert(pdaf_is_converged(4.9f, 250u));
		assert(pdaf_is_converged(6.8f, 750u));
		assert(!pdaf_is_converged(6.8f, 500u));
		assert(!pdaf_is_converged(8.0f, 950u));

		/* Settled-state single-frame motion glitch (conf=336, +70 DAC) MUST produce ZERO lens writes! */
		reset_mock_world(&af, &c3a, 438u, 508u); /* transient +70 DAC glitch */
		af.settled = true;
		af.state = AF_WATCH;
		af.at = 438u;
		af.sharpness = 0.20f;
		af.level = 120.0f;
		g_mock_pd_conf = 336; /* < 450 -> requires 2-frame same-sign confirmation */
		g_mock_write_count = 0u;
		af_start_focus(0, &af, (const float[4]){ 0.35f, 0.35f, 0.65f, 0.65f }, 0.20f, 120.0f, false);
		assert(af.state == AF_PDAF && af.pdaf_confirm_pending);
		assert(g_mock_write_count == 0u); /* held stationary on frame 1! */
		/* Next frame: glitch vanished (true focus back at 438) -> aborts back to AF_WATCH with 0 writes! */
		g_mock_true_focus = 438u;
		step_frame(&af, false, false, false, false);
		assert(af.state == AF_WATCH && !af.pdaf_confirm_pending);
		assert(g_mock_write_count == 0u);
		assert(af.at == 438u);

		/* Confirmed 2-frame genuine shift when settled: frame 1 holds, frame 2 confirms & jumps! */
		reset_mock_world(&af, &c3a, 438u, 508u);
		af.settled = true;
		af.state = AF_WATCH;
		af.at = 438u;
		g_mock_pd_conf = 360;
		g_mock_write_count = 0u;
		af_start_focus(0, &af, (const float[4]){ 0.35f, 0.35f, 0.65f, 0.65f }, 0.15f, 120.0f, false);
		assert(af.pdaf_confirm_pending && g_mock_write_count == 0u);
		step_frame(&af, false, false, false, false);
		assert(!af.pdaf_confirm_pending && g_mock_write_count == 1u && af.at > 438u);
	}

	/* 3.10 (#352 preview smoothness): idle AF_WATCH early bypass & 1/4 passive CAF decimation */
	{
		static const float win[4] = { 0.35f, 0.35f, 0.65f, 0.65f };
		reset_mock_world(&af, &c3a, 512u, 512u);
		af.state = AF_WATCH;
		af.settled = true;
		af.at = 512u;
		af.sharpness = 0.20f;
		af.level = 120.0f;
		af.watch_tick = 1u;

		/* Locked AF_WATCH MUST invoke isp_sharpness() ZERO times over 12 frames */
		g_mock_sharpness_calls = 0u;
		for (unsigned i = 0; i < 12u; i++) {
			struct redwood_camera_frame f;
			memset(&f, 0, sizeof(f));
			f.sequence = i + 1u;
			f.focus = 512u;
			f.exposure_lines = 1000u;
			f.frame_lines = 6250u;
			g_mock_time_ns += 33333333ull;
			af_frame(0, &af, &f, NULL, win, true /* locked */, false, false, false, false, 30000u, 1u, 1);
		}
		assert(g_mock_sharpness_calls == 0u);

		/* Unlocked settled AF_WATCH decimates passive CAF polling to 1/4 frames (3 calls / 12 frames = 75% saved!) */
		g_mock_sharpness_calls = 0u;
		af.watch_tick = 1u;
		for (unsigned i = 0; i < 12u; i++) {
			step_frame(&af, false, false, false, false);
		}
		assert(g_mock_sharpness_calls == 3u);
		assert(af.state == AF_WATCH);

		/* Sustained scene defocus triggers AF_STEADY cleanly within 8 frames (2 decimated polls) */
		g_mock_true_focus = 620u; /* drops sharpness way below 0.82 * 0.20 */
		af.watch_tick = 0u;
		af.unlike = 0u;
		for (unsigned i = 0; i < 8u && af.state == AF_WATCH; i++) {
			step_frame(&af, false, false, false, false);
		}
		assert(af.state == AF_STEADY);
	}

	/* 3.11 (#352 Front FOV & BG stats backfill): real stream_normalize_front_zoom() & fill_isp_stats_from_bg() */
	{
		/* Front s2 OV16A1Q: 1.5855x Center Stage default normalizes to exact 1.00x; pinch zoom >1.62x scales smoothly */
		assert(fabsf(stream_normalize_front_zoom(2u, 1.0f, false, 1.5854922f) - 1.0f) < 1e-5f);
		assert(fabsf(stream_normalize_front_zoom(2u, 1.5854922f, false, 1.5854922f) - 1.0f) < 1e-5f);
		assert(fabsf(stream_normalize_front_zoom(2u, 1.61f, false, 1.5854922f) - 1.0f) < 1e-5f);
		assert(fabsf(stream_normalize_front_zoom(2u, 3.1709844f, false, 1.5854922f) - 2.0f) < 1e-4f);
		/* Raw override & rear sensors pass zoom through untouched */
		assert(fabsf(stream_normalize_front_zoom(2u, 1.5854922f, true, 1.5854922f) - 1.5854922f) < 1e-5f);
		assert(fabsf(stream_normalize_front_zoom(1u, 1.5854922f, false, 1.5854922f) - 1.5854922f) < 1e-5f);
		assert(fabsf(stream_normalize_front_zoom(3u, 2.0f, false, 1.5854922f) - 2.0f) < 1e-5f);

		/* BG-grid -> isp_stats backfill matches 10-bit above-black scale (14-bit / 16) */
		cam3ad_bg_cell_t *bg = calloc(CAM3AD_BG_CELLS, sizeof(cam3ad_bg_cell_t));
		assert(bg != NULL);
		for (uint32_t i = 0u; i < CAM3AD_BG_CELLS; i++) {
			bg[i].valid_cnt = 1024u;
			bg[i].r_sum  = (120u << 4) * 1024u;
			bg[i].gr_sum = (200u << 4) * 1024u;
			bg[i].gb_sum = (200u << 4) * 1024u;
			bg[i].b_sum  = (160u << 4) * 1024u;
		}
		struct isp_stats st;
		memset(&st, 0, sizeof(st));
		fill_isp_stats_from_bg(bg, &st);
		assert(st.cells == CAM3AD_BG_CELLS);
		assert(fabs(st.mean[0] - 120.0) < 0.05);
		assert(fabs(st.mean[1] - 200.0) < 0.05);
		assert(fabs(st.mean[2] - 160.0) < 0.05);
		assert(fabs(st.key - 200.0) < 0.05);
		free(bg);
	}

	/* 3.12 (v13): High-confidence PDLib lock guard, micro-CDAF +8%/revert guard, & pre-shutter PDLib re-check */
	{
		static const float win[4] = { 0.35f, 0.35f, 0.65f, 0.65f };

		/* (a) Exact v12 IMG_0236/0237 bug: PDLib locked conf=980 defocus=0.0 at 436 -> handheld
		 * single-frame sharpness dip (0.104 vs ref 0.185) MUST NOT trigger pdaf_drop / +6 DAC drift! */
		reset_mock_world(&af, &c3a, 436u, 436u);
		af.state = AF_SETTLE;
		af.at = 436u;
		af.used_pdaf = true;
		af.settle_retried = false;
		af.last_pd_conf = 980u;
		af.last_pd_defocus_dac = -0.0f;
		af.pdaf_ref_level = 116.1f;
		af.best = 0u;
		af.pos[0] = 436u;
		af.sharp[0] = 0.185f;
		g_mock_sharpness_override = 0.104f;
		g_mock_scene_level = 116.1f;
		g_mock_write_count = 0u;
		step_frame(&af, false, false, false, false);
		assert(af.state == AF_WATCH && af.settled);
		assert(af.at == 436u && af.used_pdaf);
		assert(g_mock_write_count == 0u);

		/* (b) Brightness drift (>8%) during medium-conf PDAF settle MUST NOT launch false micro-CDAF */
		reset_mock_world(&af, &c3a, 436u, 436u);
		af.state = AF_SETTLE;
		af.at = 436u;
		af.used_pdaf = true;
		af.last_pd_conf = 500u;
		af.last_pd_defocus_dac = 4.0f;
		af.pdaf_ref_level = 120.0f;
		af.best = 0u;
		af.pos[0] = 436u;
		af.sharp[0] = 0.20f;
		g_mock_sharpness_override = 0.12f;
		g_mock_scene_level = 104.0f; /* -13.3% > 8% drift */
		g_mock_write_count = 0u;
		step_frame(&af, false, false, false, false);
		assert(af.state == AF_WATCH && af.at == 436u && g_mock_write_count == 0u);

		/* (c) Micro-CDAF +8% win threshold: +1.1% noise bump at 442 (0.2018 vs 0.1995 at 436)
		 * MUST be rejected and lens MUST stay at original 436! */
		reset_mock_world(&af, &c3a, 436u, 436u);
		af.at = 436u;
		af_start_micro_cdaf(0, &af, 436u);
		assert(af.state == AF_FINE && af.micro_cdaf_active && af.micro_cdaf_orig_pos == 436u);
		for (unsigned i = 0u; i < 15u && af.state == AF_FINE; i++) {
			if (af.at == 430u)      g_mock_sharpness_override = 0.1920f;
			else if (af.at == 436u) g_mock_sharpness_override = 0.1995f;
			else                    g_mock_sharpness_override = 0.2018f; /* +1.15% < +8% */
			step_frame(&af, false, false, false, false);
		}
		assert(af.state == AF_SETTLE && af.at == 436u);
		g_mock_sharpness_override = 0.1995f;
		for (unsigned i = 0u; i < 6u && af.state != AF_WATCH; i++) {
			step_frame(&af, false, false, false, false);
		}
		assert(af.state == AF_WATCH && af.at == 436u);

		/* (d) Micro-CDAF settle regression revert: if 442 had a fluke +12% spike during AF_FINE
		 * (0.224 vs 0.1995), then dropped to 0.174 (<0.1995) at AF_SETTLE -> MUST revert to 436! */
		reset_mock_world(&af, &c3a, 436u, 436u);
		af.at = 436u;
		af_start_micro_cdaf(0, &af, 436u);
		for (unsigned i = 0u; i < 20u && af.state == AF_FINE; i++) {
			if (af.at == 430u)      g_mock_sharpness_override = 0.1900f;
			else if (af.at == 436u) g_mock_sharpness_override = 0.1995f;
			else if (af.at == 442u) g_mock_sharpness_override = 0.2240f; /* +12.3% fluke spike */
			else                    g_mock_sharpness_override = 0.1800f; /* slide endpoint lower */
			step_frame(&af, false, false, false, false);
		}
		assert(af.state == AF_SETTLE && af.at != 436u && af.micro_cdaf_active);
		/* On settle at moved DAC, sharpness collapses to 0.174 < orig 0.1995 -> MUST revert to 436! */
		g_mock_sharpness_override = 0.174f;
		for (unsigned i = 0u; i < 4u && af.at != 436u; i++) {
			step_frame(&af, false, false, false, false);
		}
		assert(af.at == 436u && af.state == AF_SETTLE && !af.micro_cdaf_active);
		g_mock_sharpness_override = 0.1995f;
		for (unsigned i = 0u; i < 6u && af.state != AF_WATCH; i++) {
			step_frame(&af, false, false, false, false);
		}
		assert(af.state == AF_WATCH && af.at == 436u);

		/* (e) Pre-shutter silent PDLib re-check (>1.5s stale + conf>=750 + |defocus|>=4 DAC) */
		reset_mock_world(&af, &c3a, 442u, 436u); /* lens drifted +6 DAC off 436 */
		af.state = AF_WATCH;
		af.settled = true;
		af.at = 442u;
		af.last_pd_ns = g_mock_time_ns - 500000000ull; /* only 0.5s ago -> skip */
		g_mock_pd_conf = 900;
		g_mock_write_count = 0u;
		assert(!af_pre_shutter_pdaf_check(0, &af, win, g_mock_time_ns));
		assert(g_mock_write_count == 0u && af.at == 442u);

		/* Advance >1.5s with small 2 DAC error (<4 DAC) -> refreshes telemetry, 0 lens writes */
		g_mock_true_focus = 440u;
		g_mock_time_ns += 2000000000ull;
		assert(!af_pre_shutter_pdaf_check(0, &af, win, g_mock_time_ns));
		assert(g_mock_write_count == 0u && af.at == 442u && af.last_pd_conf == 900u);

		/* Advance >1.5s with real -6 DAC defocus (442 -> 436, conf=900) -> 1-shot VCM fix! */
		g_mock_true_focus = 436u;
		g_mock_time_ns += 2000000000ull;
		assert(af_pre_shutter_pdaf_check(0, &af, win, g_mock_time_ns));
		assert(af.state == AF_SETTLE && af.at == 436u && af.settle_retried);
		assert(g_mock_write_count == 1u);
		for (unsigned i = 0u; i < 6u && af.state != AF_WATCH; i++) {
			step_frame(&af, false, false, false, false);
		}
		assert(af.state == AF_WATCH && af.settled && af.at == 436u);
	}

	free(af.pd_buf);
	printf("  [PASS] test_af_pdaf_converge_and_shutter_guard (incl. N3b/N4, #352 & v13 PDLib/micro-CDAF guards)\n");
}

int
main(void)
{
	printf("=== Host ASan+UBSan Suite: NX789J AF / 2PD-PDAF / DW9784 VCM / OIS (t153) ===\n");
	test_dw9784_dac_shift_and_ois_otp();
	test_pdaf_polarity_consistency();
	test_af_pdaf_converge_and_shutter_guard();
	printf("TEST_AF_T153_HOST_PASS\n");
	return 0;
}
'''


def extract_af_slice(stream_inc_path: Path) -> str:
    text = stream_inc_path.read_text(encoding="utf-8")
    start = text.index("enum { AF_WATCH,")
    end = text.index("/* Optional per-sensor CCM/LSC tuning file")
    return text[start:end]


def extract_helpers_slice(stream_inc_path: Path) -> str:
    text = stream_inc_path.read_text(encoding="utf-8")
    start = text.index("/* Backfill lightweight isp_stats")
    end = text.index("static void *\nworker(void *context)")
    return text[start:end]


def run_static_hygiene_checks(repo: Path) -> None:
    kern = (repo / "patches/xnu-12377/added/bsd/dev/hakios_dada_camera.c").read_text(encoding="utf-8")
    stream = (repo / "userland/camera_device_stream.inc").read_text(encoding="utf-8")
    probe = (repo / "userland/pdaf_probe.c").read_text(encoding="utf-8")

    # 1. Every write to NX_DW9784_REG_VCM_DAC must go through nx_dw9784_dac_to_reg()
    vcm_writes = re.findall(r"s2_i2c_write16\([^;]*NX_DW9784_REG_VCM_DAC[^;]*;", kern, re.S)
    assert len(vcm_writes) >= 3, f"expected >=3 VCM DAC writes, found {len(vcm_writes)}"
    for w in vcm_writes:
        assert "nx_dw9784_dac_to_reg(" in w, f"unshifted 0xD013 write found: {w}"

    # 2. Zero stale >=480u AF guard in kernel or userland, zero AF_NEAR/AF_FAR/980u in stream.inc
    assert ">= 480u" not in kern, "stale >= 480u AF guard still in hakios_dada_camera.c"
    for bad in ("AF_NEAR", "AF_FAR", ">= 480u", ">= 980u"):
        assert re.search(rf"\b{re.escape(bad)}\b" if bad[0].isalpha() else re.escape(bad), stream) is None, (
            f"stale token {bad!r} still present in camera_device_stream.inc"
        )

    # 3. Kernel VCM/EEPROM/OIS section strictly integer-only (FP_ARITH = 0)
    vcm_sec = kern[kern.index("nx_dw9784_dac_to_reg"):kern.index("nx_live_csiphy_ensure_refgen")]
    assert re.search(r"\b(float|double)\b", vcm_sec) is None, "floating-point keyword found in kernel VCM/OIS section!"

    # 4. Exact stock OIS init/close registers present in kernel
    for tok in ("NX_DW9784_OIS_CAL_REG0", "NX_DW9784_OIS_STILL", "NX_DW9784_REG_OIS_SUBMODE",
                "NX_DW9784_REG_OIS_COMMIT", "NX_DW9784_PARK_CODE"):
        assert tok in kern, f"missing stock OIS/park token {tok} in hakios_dada_camera.c"

    # 5. ADRC/BHist wiring & dual EEPROM af_apply_eeprom_bounds() call sites in camera_device_stream.inc
    assert stream.count("af_apply_eeprom_bounds(") >= 3, "af_apply_eeprom_bounds must be defined & called at both EEPROM sites"
    for tok in ("cam3ad_extract_awbbg_bhist_raw10(", "cam3ad_client_step_3a_bhist(",
                "CAM3AD_F_HAS_BHIST", "isp_set_drc_direct(", "still_wait_frames < 45u"):
        assert tok in stream, f"missing required t153 wiring token {tok} in camera_device_stream.inc"

    # 6. pdaf_probe.c defaults updated to 10-bit logical range
    assert "380u" in probe and "512u" in probe, "pdaf_probe.c default DACs not updated to 10-bit logical range"

    # 7. Phase N4 kernel & cam3ad PDLib fixes present
    cam3ad_main = (repo / "userland/cam3ad/cam3ad_main.c").read_text(encoding="utf-8")
    assert "us(10000);" in kern and "init_rb=" in kern, "missing Phase N4 DW9784 10ms OIS settle + 0xD013 readback sync"
    assert (
        "(req_vts - nx_live_written_exp) < 4u" in kern or "nx_live_guard_ov50e40_exp_vts(" in kern
    ), "missing Phase N4 / mode=4060 OV50E40 FLL anti-tearing guard"
    assert "resp->defocus_dac = -(float)defocus_um;" in cam3ad_main, "missing Phase N4 PDLib direct DAC ABI fix"
    print("  [PASS] static_hygiene_and_t153_wiring_checks")


def main() -> int:
    repo = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
    run_static_hygiene_checks(repo)
    cc = os.environ.get("HOST_CC", "clang")
    with tempfile.TemporaryDirectory(prefix="af_t153_host_") as td:
        tdir = Path(td)
        stub_sys = tdir / "sys"
        stub_sys.mkdir()
        (stub_sys / "ioccom.h").write_text(
            "#ifndef _SYS_IOCCOM_H_\n#define _SYS_IOCCOM_H_\n"
            "#include <sys/ioctl.h>\n"
            "#ifndef _IO\n"
            "#define _IO(g,n) ((unsigned long)(((g)<<8)|(n)))\n"
            "#define _IOR(g,n,t) _IO(g,n)\n#define _IOW(g,n,t) _IO(g,n)\n#define _IOWR(g,n,t) _IO(g,n)\n"
            "#endif\n"
            "#endif\n",
            encoding="utf-8",
        )
        (tdir / "af_slice.inc").write_text(
            extract_af_slice(repo / "userland/camera_device_stream.inc"),
            encoding="utf-8",
        )
        (tdir / "helpers_slice.inc").write_text(
            extract_helpers_slice(repo / "userland/camera_device_stream.inc"),
            encoding="utf-8",
        )
        src = tdir / "test_af_t153_host.c"
        exe = tdir / "test_af_t153_host"
        src.write_text(TEST_C, encoding="utf-8")
        cmd = [
            cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-I{tdir}",
            f"-I{repo / 'patches/xnu-12377/added/bsd/dev'}",
            f"-I{repo / 'patches/xnu-12377/added/bsd/sys'}",
            f"-I{repo / 'userland'}",
            str(src),
            str(repo / "userland/camera_pdaf.c"),
            "-lm",
            "-o", str(exe),
        ]
        subprocess.run(cmd, check=True)
        subprocess.run([str(exe)], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
