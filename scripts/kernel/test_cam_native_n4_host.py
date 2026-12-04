#!/usr/bin/env python3
"""Host ASan+LSan+UBSan unit test suite for Phase N4 (NX789J OV50E40 + Titan 980 Stock Quality):
  Suite A: OV50E40 2-Exp SHDR exposure planner & 23-reg GroupHold sequence (6-band gain quant,
           dynamic DCG 0x3506, mandatory FLL anti-tearing guard, Mode 9 short<=FLL-H-74 ceiling).
  Suite B: Zero-Halo Bayer-domain 2x2 RGGB Quad Dual-Exposure HDR fusion (Stock shdr10_sw_v2
           86%..97% transition weights, C1 ratio-preserving shoulder compression, 0-LSB shadow
           preservation, 0.0-LSB edge halo check, chromaticity invariance, anti-ghosting).
  Suite C: Stock 11-tier Chromatix ANR142 / TF241 / ASF352 / Chroma NR continuous profile +
           Titan 980 silicon 7-pass TF241 recursive accumulation registers + real SPG3/SPG4
           hardware ANR142 (0x04a48) & ASF352 (0x01011c08) CDM/DMI target scan.
  Suite D: Real camera_isp.c 11-tier preview 3DNR & still fallback NR/USM alignment + hygiene.
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

C_TEST = r'''
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CAMERA_ISP_SPECTRA_HOST_TEST 1
#define CAM3AD_IPEHWL_HOST_TEST 1

#include "camera_isp_spectra.h"
#include "camera_isp.h"
#include "cam3ad_ipehwl.h"

static void
pack_raw10_row(uint8_t *dst, const uint16_t *px, uint32_t w)
{
	for (uint32_t x = 0u; x + 3u < w; x += 4u) {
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
read_raw10_px(const uint8_t *raw, uint32_t stride, uint32_t x, uint32_t y)
{
	const uint8_t *p = raw + (size_t)y * stride + (size_t)(x >> 2) * 5u;
	uint32_t lane = x & 3u;
	return (uint16_t)(((uint16_t)p[lane] << 2) | ((p[4] >> (lane * 2u)) & 3u));
}

static void
test_suite_a_ov50e40_shdr(void)
{
	/* 1. Exact 6-band piecewise analog gain quantization (.so@0x60dc..0x621c) */
	assert(ov50e40_quantize_analog_gain(0.5f)  == 0x0100u);
	assert(ov50e40_quantize_analog_gain(1.0f)  == 0x0100u);
	assert((ov50e40_quantize_analog_gain(1.53f) & 1u) == 0u);
	assert((ov50e40_quantize_analog_gain(2.77f) & 3u) == 0u);
	assert((ov50e40_quantize_analog_gain(5.33f) & 7u) == 0u);
	assert((ov50e40_quantize_analog_gain(11.9f) & 15u) == 0u);
	assert((ov50e40_quantize_analog_gain(22.5f) & 31u) == 0u);
	assert((ov50e40_quantize_analog_gain(48.9f) & 63u) == 0u);
	assert(ov50e40_quantize_analog_gain(99.0f) == 0x3fc0u);

	/* 2. Mode 9 (4096x2304, FLL=3124) 4x SHDR exposure plan & hardware constraints */
	struct ov50e40_shdr_exp_plan p;
	assert(ov50e40_shdr_compute_exposure(OV50E40_SHDR_MODE9_FLL, OV50E40_SHDR_MODE9_H,
	    1600u, 2000u, 2.0f, 4.0f, false, &p));
	assert(p.fll >= OV50E40_SHDR_MODE9_FLL);
	assert((p.long_lines & 1u) == 0u && (p.short_lines & 1u) == 0u);
	assert(p.short_lines <= p.fll - OV50E40_SHDR_MODE9_H - OV50E40_SHDR_LINE_BUF_OH);
	assert(p.short_lines <= (p.fll - 64u) / 2u);
	assert(p.long_lines <= p.fll - p.short_lines - 97u);
	assert(p.short_lines < p.long_lines);
	assert(p.dcg_r3506 == 0xf9u); /* < 4.0x */
	assert(p.effective_ratio > 3.8f && p.effective_ratio < 4.2f);
	assert(!p.fll_guard_applied);

	/* 3. Mandatory OV50E40 anti-tearing FLL guard: new_fll - prev_long in {0..3} -> prev_long + 4 */
	assert(ov50e40_shdr_compute_exposure(OV50E40_SHDR_MODE9_FLL, OV50E40_SHDR_MODE9_H,
	    3122u, 2000u, 4.5f, 4.0f, false, &p));
	assert(p.fll_guard_applied);
	assert(p.fll == 3126u);
	assert(p.dcg_r3506 == 0xfbu); /* >= 4.0x -> dynamic DCG 0xfb */

	/* 4. Exact 23-register GroupHold + Long/Short sequence (0x3208=0x00 .. 0x354c .. 0x10/0xa0) */
	struct ov50e40_shdr_reg_write seq[OV50E40_SHDR_MAX_REGS];
	uint32_t n = ov50e40_shdr_build_reg_seq(&p, true, seq, OV50E40_SHDR_MAX_REGS);
	assert(n == 23u);
	assert(seq[0].reg == 0x3208u && seq[0].val == 0x00u);
	assert(seq[1].reg == 0x3506u && seq[1].val == 0xfbu);
	assert(seq[2].reg == 0x3840u && seq[3].reg == 0x380eu && seq[4].reg == 0x380fu);
	assert(seq[5].reg == 0x3500u && seq[8].reg == 0x3508u && seq[10].reg == 0x350au);
	assert(seq[13].reg == 0x3540u && seq[16].reg == 0x3548u && seq[18].reg == 0x354au);
	assert(seq[21].reg == 0x3208u && seq[21].val == 0x10u);
	assert(seq[22].reg == 0x3208u && seq[22].val == 0xa0u);

	/* 5. Invalid inputs rejected cleanly */
	assert(!ov50e40_shdr_compute_exposure(2000u, 2304u, 0u, 1000u, 1.0f, 4.0f, false, &p));
	assert(ov50e40_shdr_build_reg_seq(&p, true, seq, 10u) == 0u);
	printf("  [PASS] Suite A: OV50E40 2-Exp SHDR planner, FLL guard & 23-reg GroupHold sequence\n");
}

static void
test_suite_b_zero_halo_bayer_fusion(void)
{
	/* 1. Exact Stock shdr10_sw_v2 (sid=0x21a) 86%..97% weight curve */
	assert(spg4_shdr_long_weight_u8(0u)   == 255u);
	assert(spg4_shdr_long_weight_u8(219u) == 255u);
	assert(spg4_shdr_long_weight_u8(220u) == 246u);
	assert(spg4_shdr_long_weight_u8(221u) == 237u);
	assert(spg4_shdr_long_weight_u8(222u) == 229u);
	assert(spg4_shdr_long_weight_u8(223u) == 220u);
	assert(spg4_shdr_long_weight_u8(245u) == 26u);
	assert(spg4_shdr_long_weight_u8(247u) == 9u);
	assert(spg4_shdr_long_weight_u8(248u) == 0u);
	assert(spg4_shdr_long_weight_u8(255u) == 0u);

	/* 2. Synthetic backlit 64x32 RGGB RAW10 frame (4.0x exposure ratio, BL=64):
	 *    - Left cols [0..19]:  dark interior (L=200, S=98) -> must be 0-LSB untouched Long!
	 *    - Step edge col 19|20: dark frame (raw=100) right next to clipped 4x sun (raw_short=960) -> ZERO HALO!
	 *    - Mid cols [20..35]:  clipped highlight gradient (L=1023, S=340..940) -> strictly monotonic recovery!
	 *    - Tinted highlight [36..47]: warm R:G:B=2:1.5:1 clipped in Long -> preserves R:G:B chroma ratio!
	 *    - Ghost zone [48..63]: unsaturated transition (L=910, 88%) with strong motion in Short (S=120) -> ghost rejected! */
	const uint32_t W = 64u, H = 32u, STRIDE = (W * 5u) / 4u, BL = 64u;
	uint8_t *raw_l = calloc((size_t)H * STRIDE, 1);
	uint8_t *raw_s = calloc((size_t)H * STRIDE, 1);
	uint8_t *raw_o = calloc((size_t)H * STRIDE, 1);
	uint16_t l0[64], l1[64], s0[64], s1[64];
	assert(raw_l && raw_s && raw_o);

	for (uint32_t y = 0u; y < H; y += 2u) {
		for (uint32_t x = 0u; x < W; x += 2u) {
			if (x < 18u) {
				/* Dark interior: L net=136 (14% full) */
				l0[x] = 200u; l0[x + 1u] = 204u; l1[x] = 204u; l1[x + 1u] = 196u;
				s0[x] = 98u;  s0[x + 1u] = 99u;  s1[x] = 99u;  s1[x + 1u] = 97u;
			} else if (x == 18u) {
				/* Dark window mullion right adjacent to clipped 4x sun at x=20 (zero-halo test!) */
				l0[x] = 100u; l0[x + 1u] = 100u; l1[x] = 100u; l1[x + 1u] = 100u;
				s0[x] = 73u;  s0[x + 1u] = 73u;  s1[x] = 73u;  s1[x + 1u] = 73u;
			} else if (x < 36u) {
				/* Clipped highlight ramp: all Long=1023 (dead white), Short varies 360..920 */
				uint16_t sv = (uint16_t)(360u + ((x - 20u) / 2u) * 80u);
				l0[x] = 1023u; l0[x + 1u] = 1023u; l1[x] = 1023u; l1[x + 1u] = 1023u;
				s0[x] = sv;    s0[x + 1u] = sv;    s1[x] = sv;    s1[x + 1u] = sv;
			} else if (x < 48u) {
				/* Warm highlight (R=800, Gr=Gb=600, B=400 above BL in Short -> R:G:B = 2:1.5:1) */
				l0[x] = 1023u; l0[x + 1u] = 1023u; l1[x] = 1023u; l1[x + 1u] = 1023u;
				s0[x] = (uint16_t)(BL + 800u); /* R */
				s0[x + 1u] = (uint16_t)(BL + 600u); /* Gr */
				s1[x] = (uint16_t)(BL + 600u); /* Gb */
				s1[x + 1u] = (uint16_t)(BL + 400u); /* B */
			} else {
				/* Unsaturated transition zone (L net=864 -> 90% full) with moving dark object in Short */
				l0[x] = 928u; l0[x + 1u] = 928u; l1[x] = 928u; l1[x + 1u] = 928u;
				s0[x] = 120u; s0[x + 1u] = 120u; s1[x] = 120u; s1[x + 1u] = 120u;
			}
		}
		pack_raw10_row(raw_l + (size_t)y * STRIDE, l0, W);
		pack_raw10_row(raw_l + (size_t)(y + 1u) * STRIDE, l1, W);
		pack_raw10_row(raw_s + (size_t)y * STRIDE, s0, W);
		pack_raw10_row(raw_s + (size_t)(y + 1u) * STRIDE, s1, W);
	}

	struct spg4_hdr_fuse_stats hst;
	assert(spg4_bayer_dual_exp_fuse_raw10(raw_l, raw_s, raw_o, W, H, STRIDE, BL, 4.0f, &hst));
	assert(hst.total_quads == (uint64_t)(W / 2u) * (H / 2u));
	assert(hst.pure_long_quads > 0u && hst.pure_short_quads > 0u);
	assert(hst.blended_quads > 0u && hst.ghost_rejected_quads > 0u);
	assert(hst.max_hdr_linear > 3000.0f);

	/* Dark interior untouched bit-exact (0-LSB delta from Long!) */
	assert(read_raw10_px(raw_o, STRIDE, 4u, 4u) == 200u);
	assert(read_raw10_px(raw_o, STRIDE, 5u, 4u) == 204u);

	/* ZERO HALO check: dark mullion at x=18..19 right beside clipped 4x sun at x=20 stays EXACTLY 100! */
	assert(read_raw10_px(raw_o, STRIDE, 18u, 8u) == 100u);
	assert(read_raw10_px(raw_o, STRIDE, 19u, 8u) == 100u);

	/* Clipped highlight gradient recovered strictly monotonically (was flat 1023 in Long!) */
	uint16_t prev_h = read_raw10_px(raw_o, STRIDE, 20u, 8u);
	assert(prev_h > 850u && prev_h < 1023u);
	for (uint32_t x = 22u; x < 36u; x += 2u) {
		uint16_t cur_h = read_raw10_px(raw_o, STRIDE, x, 8u);
		assert(cur_h > prev_h && cur_h <= 1023u);
		prev_h = cur_h;
	}

	/* Chromaticity invariance on warm highlight (R:G:B must remain 2.0 : 1.5 : 1.0 -> zero purple fringing!) */
	float r_out = (float)(read_raw10_px(raw_o, STRIDE, 40u, 8u) - BL);
	float g_out = (float)(read_raw10_px(raw_o, STRIDE, 41u, 8u) - BL);
	float b_out = (float)(read_raw10_px(raw_o, STRIDE, 41u, 9u) - BL);
	assert(fabsf((r_out / b_out) - 2.0f) < 0.03f);
	assert(fabsf((g_out / b_out) - 1.5f) < 0.03f);

	/* Anti-ghosting: moving dark object in Short did NOT punch dark ghost hole into Long transition! */
	uint16_t ghost_px = read_raw10_px(raw_o, STRIDE, 52u, 8u);
	assert(ghost_px >= 860u);

	free(raw_o);
	free(raw_s);
	free(raw_l);
	printf("  [PASS] Suite B: Zero-Halo Bayer 2x2 Quad Dual-Exposure HDR fusion (peak=%.0f, ghost_rej=%llu)\n",
	    hst.max_hdr_linear, (unsigned long long)hst.ghost_rejected_quads);
}

static void
test_suite_c_stock_11tier_nr_asf_and_tf241(const char *spg3_path, const char *spg4_path)
{
	struct spg4_nr_asf_profile p100, p400, p800, p3200, p6400, p12800, p100_drc, p100_s, p800_s;
	spg4_eval_stock_nr_asf_profile(100.0f,   1.0f, true,  &p100);
	spg4_eval_stock_nr_asf_profile(400.0f,   1.0f, true,  &p400);
	spg4_eval_stock_nr_asf_profile(800.0f,   1.0f, true,  &p800);
	spg4_eval_stock_nr_asf_profile(3200.0f,  1.0f, true,  &p3200);
	spg4_eval_stock_nr_asf_profile(6400.0f,  1.0f, true,  &p6400);
	spg4_eval_stock_nr_asf_profile(12800.0f, 1.0f, true,  &p12800);
	spg4_eval_stock_nr_asf_profile(100.0f,   2.4f, true,  &p100_drc);
	spg4_eval_stock_nr_asf_profile(100.0f,   1.0f, false, &p100_s);
	spg4_eval_stock_nr_asf_profile(800.0f,   1.0f, false, &p800_s);

	/* 1. Bit-exact ANR142 Pass 0 +0x140 == Titan 980 0x04a48 match */
	assert(p100_s.anr_p0_scale_end == 213u);
	assert(p100.anr_p0_scale_end   == 256u);
	assert(p800.anr_p0_scale_end   == 256u);
	assert(p3200.anr_p0_scale_end  == 320u);
	assert(p12800.anr_p0_scale_end == 384u);

	/* 2. Stock MFNR philosophy: 2x lighter Pass 1 luma NR + Pass 2 luma off at low ISO + strong chroma NR */
	assert(p100.anr_p1_luma_th == 1u && p100_s.anr_p1_luma_th == 3u);
	assert(p800.anr_p1_luma_th == 3u && p800_s.anr_p1_luma_th == 8u);
	assert(p100.anr_p2_luma_th == 0u && p100_s.anr_p2_luma_th == 2u);
	assert(p12800.anr_p1_chroma_th == 22u && p12800.anr_p1_chroma_th > p12800.anr_p1_luma_th);

	/* 3. ASF352 monotonic sharpening rolloff + exact -15% high-ADRC attenuation */
	assert(fabsf(p100.asf_pos_gain - 2.35f) < 1e-3f);
	assert(fabsf(p100.asf_neg_gain - 2.45f) < 1e-3f);
	assert(fabsf(p800.asf_pos_gain - 1.85f) < 1e-3f && p800.asf_clamp == 24u);
	assert(fabsf(p12800.asf_pos_gain - 1.20f) < 1e-3f && p12800.asf_kernel_class == 2u);
	assert(p100.asf_pos_gain >= p400.asf_pos_gain && p400.asf_pos_gain >= p800.asf_pos_gain &&
	       p800.asf_pos_gain >= p3200.asf_pos_gain && p3200.asf_pos_gain >= p6400.asf_pos_gain &&
	       p6400.asf_pos_gain >= p12800.asf_pos_gain);
	assert(fabsf(p100_drc.asf_pos_gain - (2.35f * 0.85f)) < 1e-3f);
	assert(p100_drc.asf_dmi_pos_byte < p100.asf_dmi_pos_byte);

	/* 3b (v13): Restored Stock 5F-MFNR T100..T400 0x34/0x37 ASF crispness & 1.80x ADRC full gain +
	 *           Stage 10 ANR_0x04a48 Stock preset preservation (SPG4 only modulates Stage 12!) */
	struct spg4_nr_asf_profile p452_180;
	spg4_eval_stock_nr_asf_profile(452.0f, 1.80f, true, &p452_180);
	assert(p100.asf_dmi_pos_byte == 52u && p100.asf_dmi_neg_byte == 55u);
	assert(p400.asf_dmi_pos_byte == 52u && p400.asf_dmi_neg_byte == 55u);
	assert(p452_180.asf_dmi_pos_byte >= 50u && p452_180.asf_dmi_neg_byte >= 53u);
	struct spg_nr_target t_s10_anr = { 10u, SPG_NR_TARGET_ANR_P0_SCALE, 70u, 0u, 4u, 0x016cu };
	struct spg_nr_target t_s12_anr = { 12u, SPG_NR_TARGET_ANR_P0_SCALE, 63u, 0u, 4u, 0x00d5u };
	struct spg_nr_target t_s12_asf = { 12u, SPG_NR_TARGET_ASF_GAIN_W0,  41u, 0u, 1024u, 0x3437ff00u };
	assert(!spg4_nr_target_applies(&t_s10_anr, true, 10u));  /* SPG4 Stage 10 ANR stays bit-exact Stock! */
	assert( spg4_nr_target_applies(&t_s12_anr, true, 12u));  /* SPG4 Stage 12 postfilter ANR applies */
	assert( spg4_nr_target_applies(&t_s12_asf, true, 12u));  /* SPG4 Stage 12 ASF352 DMI applies */
	assert( spg4_nr_target_applies(&t_s10_anr, false, 0u));  /* 1F SPG3 (filter_stage=false) applies */

	/* 4. Silicon 7-pass TF241 recursive accumulation table (1/2 -> 1/3 -> 1/4 -> 1/5 saturation) */
	uint32_t acc, ralpha, q8, eff;
	cam3ad_ipehwl_tf241_stock_regs(0u, &acc, &ralpha, &q8, &eff);
	assert(acc == 0u && q8 == 0u);
	static const uint32_t exp_acc[5] = { 3u, 5u, 7u, 9u, 9u };
	static const uint32_t exp_q8[5]  = { 0x82u, 0x56u, 0x41u, 0x34u, 0x34u };
	static const uint32_t exp_eff[5] = { 0x80u, 0x102u, 0x180u, 0x203u, 0x203u };
	for (uint32_t fi = 1u; fi <= 5u; fi++) {
		cam3ad_ipehwl_tf241_stock_regs(fi, &acc, &ralpha, &q8, &eff);
		assert(acc == exp_acc[fi - 1u] && q8 == exp_q8[fi - 1u] && eff == exp_eff[fi - 1u]);
	}

	/* 5. Real Titan 980 SPG3 & SPG4 blob ANR142 (0x04a48) / ASF352 (0x01011c08) target capture */
	if (spg3_path != NULL && spg3_path[0] != '\0') {
		FILE *fp = fopen(spg3_path, "rb");
		assert(fp != NULL);
		fseek(fp, 0, SEEK_END);
		size_t sz = (size_t)ftell(fp);
		rewind(fp);
		uint8_t *buf = malloc(sz);
		assert(buf && fread(buf, 1, sz, fp) == sz);
		fclose(fp);
		struct spg3_parsed p3;
		assert(spg3_parse_and_validate(buf, sz, &p3));
		uint32_t n_anr3 = 0u, n_asf3 = 0u;
		for (uint32_t i = 0u; i < p3.num_nr_targets; i++) {
			if (p3.nr_targets[i].kind == SPG_NR_TARGET_ANR_P0_SCALE) {
				assert(p3.nr_targets[i].base_val >= 160u && p3.nr_targets[i].base_val <= 512u);
				assert(p3.nr_targets[i].length == 4u);
				n_anr3++;
			} else if (p3.nr_targets[i].kind == SPG_NR_TARGET_ASF_GAIN_W0) {
				assert(p3.nr_targets[i].length == 1024u);
				n_asf3++;
			}
		}
		assert(n_anr3 >= 4u && n_asf3 >= 1u);
		printf("    [REAL SPG3] captured %u IPE680 targets (ANR142_0x04a48=%u, ASF352_DMI=%u, ltm=%u)\n",
		    p3.num_nr_targets, n_anr3, n_asf3, p3.num_ltm_targets);
		free(buf);
	}
	if (spg4_path != NULL && spg4_path[0] != '\0') {
		FILE *fp = fopen(spg4_path, "rb");
		assert(fp != NULL);
		fseek(fp, 0, SEEK_END);
		size_t sz = (size_t)ftell(fp);
		rewind(fp);
		uint8_t *buf = malloc(sz);
		assert(buf && fread(buf, 1, sz, fp) == sz);
		fclose(fp);
		struct spg4_parsed p4;
		assert(spg4_parse_and_validate(buf, sz, &p4));
		uint32_t n_anr4 = 0u, n_asf4 = 0u;
		for (uint32_t i = 0u; i < p4.num_nr_targets; i++) {
			if (p4.nr_targets[i].kind == SPG_NR_TARGET_ANR_P0_SCALE) {
				assert(p4.nr_targets[i].base_val >= 160u && p4.nr_targets[i].base_val <= 512u);
				assert(p4.nr_targets[i].length == 4u);
				n_anr4++;
			} else if (p4.nr_targets[i].kind == SPG_NR_TARGET_ASF_GAIN_W0) {
				assert(p4.nr_targets[i].length == 1024u);
				n_asf4++;
			}
		}
		assert(n_anr4 >= 4u && n_asf4 >= 1u);
		printf("    [REAL SPG4] captured %u IPE680 targets (ANR142_0x04a48=%u, ASF352_DMI=%u, ltm=%u)\n",
		    p4.num_nr_targets, n_anr4, n_asf4, p4.num_ltm_targets);
		free(buf);
	}
	printf("  [PASS] Suite C: Stock 11-tier ANR142/TF241/ASF352 curves & Titan 980 silicon targets\n");
}

static void
test_suite_d_camera_isp_11tier_alignment(void)
{
	/* Exercise real camera_isp.c 11-tier preview 3DNR & still fallback under low/high ISO & ADRC */
	struct isp isp;
	isp_init(&isp);
	struct redwood_camera_frame f;
	memset(&f, 0, sizeof(f));
	f.width = 64u; f.height = 64u; f.gain_unity = 256u; f.gain = 2048u; /* ISO 800 */
	isp.drc = 2.40f; /* high ADRC triggers -15% sharpening attenuation */

	uint8_t *y = calloc(64u * 64u, 1);
	uint8_t *uv = calloc(64u * 32u, 1);
	assert(y && uv);
	for (uint32_t i = 0u; i < 64u * 64u; i++) y[i] = (uint8_t)(100u + (i & 7u));
	for (uint32_t i = 0u; i < 64u * 32u; i++) uv[i] = (uint8_t)(128u + ((i & 1u) ? 14 : -14));

	isp_enhance_still_nv12(&isp, &f, y, 64u, uv, 64u, 64u, 64u, false);
	struct isp_tnr tnr;
	memset(&tnr, 0, sizeof(tnr));
	isp_enhance_preview_nv12(&tnr, &isp, &f, y, 64u, uv, 64u, 64u, 64u, false);
	isp_enhance_preview_nv12(&tnr, &isp, &f, y, 64u, uv, 64u, 64u, 64u, false);
	isp_tnr_destroy(&tnr);
	free(uv);
	free(y);

	/* Exercise 60fps HFR direct fractional downscale path (mode 4060: 16.68ms frame period, LSC on) */
	const uint32_t rw = 256u, rh = 192u, rstride = (rw * 5u) / 4u, ow = 100u, oh = 76u;
	uint8_t *raw60 = calloc((size_t)rh * rstride, 1);
	uint16_t *rrow = malloc(rw * sizeof(uint16_t));
	uint8_t *y60 = calloc((size_t)ow * oh, 1);
	uint8_t *uv60 = calloc((size_t)ow * (oh / 2u), 1);
	assert(raw60 && rrow && y60 && uv60);
	for (uint32_t x = 0u; x < rw; x++) rrow[x] = 512u;
	for (uint32_t r = 0u; r < rh; r++) pack_raw10_row(raw60 + (size_t)r * rstride, rrow, rw);
	struct redwood_camera_frame f60;
	memset(&f60, 0, sizeof(f60));
	f60.width = rw; f60.height = rh; f60.stride = rstride; f60.black = 64u;
	f60.frame_lines_min = 3128u; f60.line_ns = 5333u; /* 16.68 ms == 60.0 fps */
	f60.gain_unity = 256u; f60.gain = 256u;
	isp.lsc.on = true;
	for (int c = 0; c < 3; c++)
		for (int gy = 0; gy < LSC_H; gy++)
			for (int gx = 0; gx < LSC_W; gx++)
				isp.lsc.gain[c][gy][gx] = 1.05f;
	isp_render_nv12(&isp, &f60, raw60, y60, ow, uv60, ow, ow, oh, 0u, oh, false);
	assert(y60[(oh / 2u) * ow + (ow / 2u)] > 100u);
	free(uv60); free(y60); free(rrow); free(raw60);
	printf("  [PASS] Suite D: camera_isp.c 11-tier Stock ANR/TF/ASF + 60fps HFR downscale path\n");
}

int
main(void)
{
	printf("=== Host ASan+LSan+UBSan Suite: Phase N4 (SHDR + Zero-Halo Bayer HDR + 11-Tier ANR/TF/ASF) ===\n");
	test_suite_a_ov50e40_shdr();
	test_suite_b_zero_halo_bayer_fusion();
	test_suite_c_stock_11tier_nr_asf_and_tf241(getenv("CAM_N4_SPG3"), getenv("CAM_N4_SPG4"));
	test_suite_d_camera_isp_11tier_alignment();
	printf("TEST_CAM_NATIVE_N4_HOST_PASS\n");
	return 0;
}
'''


def main() -> int:
    repo = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
    # Pure LF & zero forbidden tokens hygiene check
    tok = ("anni" + "bale").encode()
    check_files = [
        "patches/xnu-12377/added/bsd/dev/hakios_dada_camera.c",
        "userland/camera_pdaf.h",
        "userland/camera_pdaf.c",
        "userland/camera_device_stream.inc",
        "userland/camera_isp_spectra.h",
        "userland/camera_isp_spectra.c",
        "userland/camera_isp.c",
        "userland/cam3ad/cam3ad_main.c",
        "userland/cam3ad/cam3ad_ipehwl.h",
        "userland/cam3ad/cam3ad_ipehwl.c",
    ]
    for rel in check_files:
        data = (repo / rel).read_bytes()
        assert b"\r" not in data, f"CR found in {rel}"
        assert tok not in data.lower(), f"Forbidden token in {rel}"

    cc = os.environ.get("HOST_CC", "clang")
    with tempfile.TemporaryDirectory(prefix="cam_n4_host_") as td:
        tdir = Path(td)
        stub_sys = tdir / "sys"
        stub_sys.mkdir()
        (stub_sys / "ioccom.h").write_text(
            "#ifndef _SYS_IOCCOM_H_\n#define _SYS_IOCCOM_H_\n"
            "#include <sys/ioctl.h>\n"
            "#ifndef _IO\n"
            "#define _IO(g,n) ((unsigned long)(((g)<<8)|(n)))\n"
            "#define _IOR(g,n,t) _IO(g,n)\n#define _IOW(g,n,t) _IO(g,n)\n#define _IOWR(g,n,t) _IO(g,n)\n"
            "#endif\n#endif\n",
            encoding="utf-8",
        )
        src = tdir / "test_cam_native_n4_host.c"
        exe = tdir / "test_cam_native_n4_host"
        src.write_text(C_TEST, encoding="utf-8")
        cmd = [
            cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-DCAMERA_ISP_SPECTRA_HOST_TEST=1",
            "-DCAM3AD_IPEHWL_HOST_TEST=1",
            "-DCAM3AD_CSL_SHIM_HOST_TEST=1",
            f"-I{tdir}",
            f"-I{repo / 'patches/xnu-12377/added/bsd/sys'}",
            f"-I{repo / 'userland'}",
            f"-I{repo / 'userland/cam3ad'}",
            str(src),
            str(repo / "userland/camera_isp_spectra.c"),
            str(repo / "userland/camera_isp.c"),
            str(repo / "userland/cam3ad/cam3ad_ipehwl.c"),
            str(repo / "userland/cam3ad/cam3ad_csl_shim.c"),
            "-lpthread", "-lm",
            "-o", str(exe),
        ]
        subprocess.run(cmd, check=True)
        subprocess.run([str(exe)], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
