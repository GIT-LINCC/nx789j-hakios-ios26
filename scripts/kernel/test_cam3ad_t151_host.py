#!/usr/bin/env python3
"""Host ASan+UBSan unit test suite for cam3ad IPC, N0 mc_tfe980 bit-exact AWBBG/AECBG/BHIST +
4x17x13 FrontEndLSC extraction, OV50E40 stock AEC exposure quantization, V5073 cc14 2D CCM,
and N1a libhwliqinterface2.so ABI / IEEE-754 binary128 (fp128) llroundl / trigger packer."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

TEST_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "cam3ad_client.h"
#include "cam3ad/bionic_cxa_guard.h"
#include "cam3ad/cam3ad_ccm.h"
#include "cam3ad/cam3ad_hwliq.h"
#include "camera_isp.h"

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

static void
test_awbbg_rggb_and_saturation(void)
{
	const uint32_t W = 4096u, H = 3072u, STRIDE = 5120u, BL = 64u;
	uint8_t *raw = calloc((size_t)H * STRIDE, 1);
	uint16_t *line0 = malloc(W * sizeof(uint16_t));
	uint16_t *line1 = malloc(W * sizeof(uint16_t));
	assert(raw && line0 && line1);

	/* Fill left half (cx 0..31) with clean RGGB (R=264, Gr=464, Gb=464, B=314 -> above BL: 200, 400, 400, 250).
	 * Fill right half (cx 32..63) with saturated R=1020 so every quad counts into sat_cnt! */
	for (uint32_t x = 0; x < W; x += 2u) {
		if (x < W / 2u) {
			line0[x + 0u] = 264u; line0[x + 1u] = 464u;
			line1[x + 0u] = 464u; line1[x + 1u] = 314u;
		} else {
			line0[x + 0u] = 1020u; line0[x + 1u] = 500u;
			line1[x + 0u] = 500u;  line1[x + 1u] = 500u;
		}
	}
	for (uint32_t y = 0; y < H; y += 2u) {
		pack_raw10_row(raw + (size_t)y * STRIDE, line0, W);
		pack_raw10_row(raw + (size_t)(y + 1u) * STRIDE, line1, W);
	}

	cam3ad_bg_cell_t grid[CAM3AD_BG_CELLS];
	cam3ad_extract_awbbg_raw10(raw, W, H, STRIDE, 0u /* RGGB */, BL, grid);

	/* Check left half cell (cy=24, cx=10) */
	const cam3ad_bg_cell_t *cl = &grid[24u * 64u + 10u];
	assert(cl->valid_cnt == 1024u);
	assert(cl->sat_cnt == 0u);
	assert(cl->r_sum  == (200u << 4) * 1024u);
	assert(cl->gr_sum == (400u << 4) * 1024u);
	assert(cl->gb_sum == (400u << 4) * 1024u);
	assert(cl->b_sum  == (250u << 4) * 1024u);

	/* Check right half saturated cell (cy=24, cx=40) */
	const cam3ad_bg_cell_t *cr = &grid[24u * 64u + 40u];
	assert(cr->valid_cnt == 0u);
	assert(cr->sat_cnt == 1024u);
	assert(cr->r_sum == 0u && cr->gr_sum == 0u);

	/* Check BGGR bayer mapping swaps R and B cleanly */
	cam3ad_extract_awbbg_raw10(raw, W, H, STRIDE, 3u /* BGGR */, BL, grid);
	assert(grid[24u * 64u + 10u].b_sum == (200u << 4) * 1024u);
	assert(grid[24u * 64u + 10u].r_sum == (250u << 4) * 1024u);

	/* Check black-level clamping (values < BL clamp to 0 without unsigned underflow) */
	memset(raw, 0, (size_t)H * STRIDE);
	cam3ad_extract_awbbg_raw10(raw, W, H, STRIDE, 0u, BL, grid);
	assert(grid[0].valid_cnt == 1024u);
	assert(grid[0].r_sum == 0u && grid[0].b_sum == 0u && grid[0].gr_sum == 0u && grid[0].gb_sum == 0u);

	free(line1);
	free(line0);
	free(raw);
	printf("  [PASS] cam3ad_extract_awbbg_raw10 (RGGB/BGGR/14-bit/sat/black-clamp/1024-quads)\n");
}

static void
test_bhist_extraction_and_remap(void)
{
	const uint32_t W = 4096u, H = 3072u, STRIDE = 5120u, BL = 64u;
	uint8_t *raw = calloc((size_t)H * STRIDE, 1);
	uint16_t *line0 = malloc(W * sizeof(uint16_t));
	uint16_t *line1 = malloc(W * sizeof(uint16_t));
	assert(raw && line0 && line1);

	/* Left half: clean RGGB (R=264, G=464, B=314); Right half: saturated R=1020, G=500, B=500.
	 * AWBBG excludes right half into sat_cnt, whereas BhistY MUST bin BOTH halves using true
	 * unstretched mc_tfe980 14-bit >> 4 (ZERO +6.67% 1023/959 stretch)! */
	for (uint32_t x = 0; x < W; x += 2u) {
		if (x < W / 2u) {
			line0[x + 0u] = 264u; line0[x + 1u] = 464u;
			line1[x + 0u] = 464u; line1[x + 1u] = 314u;
		} else {
			line0[x + 0u] = 1020u; line0[x + 1u] = 500u;
			line1[x + 0u] = 500u;  line1[x + 1u] = 500u;
		}
	}
	for (uint32_t y = 0; y < H; y += 2u) {
		pack_raw10_row(raw + (size_t)y * STRIDE, line0, W);
		pack_raw10_row(raw + (size_t)(y + 1u) * STRIDE, line1, W);
	}

	cam3ad_bg_cell_t grid_a[CAM3AD_BG_CELLS], grid_b[CAM3AD_BG_CELLS];
	uint32_t bhist[CAM3AD_BHIST_BINS];
	cam3ad_extract_awbbg_raw10(raw, W, H, STRIDE, 0u, BL, grid_a);
	cam3ad_extract_awbbg_bhist_raw10(raw, W, H, STRIDE, 0u, BL, grid_b, bhist);
	assert(memcmp(grid_a, grid_b, sizeof(grid_a)) == 0);

	/* Unstretched 14-bit mc_tfe980 exact bins with Stock 4-ROI spatial weights (1/2/4/5):
	 *   Left:  r14=3200, g14=6400, b14=4000 -> y14=(5*3200+9*6400+2*4000+8)>>4 = 5100 -> bin = 5100>>4 = 318
	 *   Right: r14=15296, g14=6976, b14=6976 -> y14=(5*15296+9*6976+2*6976+8)>>4 = 9576 -> bin = 9576>>4 = 598
	 *   Left & right halves are symmetric across X -> equal weighted sums! */
	uint64_t total = 0ULL;
	for (uint32_t i = 0; i < CAM3AD_BHIST_BINS; i++) total += bhist[i];
	assert(bhist[318] > 0u && bhist[318] == bhist[598]);
	assert((uint64_t)bhist[318] + (uint64_t)bhist[598] == total);
	assert(total > (uint64_t)CAM3AD_BG_CELLS * 1024ULL); /* weighted > 1x uniform */

	/* Verify 4-ROI concentric center weight == 5x outer corner weight (Stock 1.0 vs 0.2)! */
	memset(raw, 0, (size_t)H * STRIDE);
	for (uint32_t y = 0u; y < H; y += 2u) {
		memset(line0, 0, W * sizeof(uint16_t));
		memset(line1, 0, W * sizeof(uint16_t));
		if (y < 64u) {
			/* Outer corner cell (cx=0, cy=0 -> ROI0 weight=1): midtone value 264 -> bin 200 */
			for (uint32_t x = 0u; x < 64u; x++) { line0[x] = 264u; line1[x] = 264u; }
		} else if (y >= 24u * 64u && y < 25u * 64u) {
			/* Center cell (cx=32, cy=24 -> ROI3 weight=5): value 564 -> bin 500 */
			for (uint32_t x = 32u * 64u; x < 33u * 64u; x++) { line0[x] = 564u; line1[x] = 564u; }
		}
		pack_raw10_row(raw + (size_t)y * STRIDE, line0, W);
		pack_raw10_row(raw + (size_t)(y + 1u) * STRIDE, line1, W);
	}
	cam3ad_extract_awbbg_bhist_raw10(raw, W, H, STRIDE, 0u, BL, NULL, bhist);
	assert(bhist[200] == 1024u * 1u);
	assert(bhist[500] == 1024u * 5u);

	/* Full-white (1023 all channels, BL=64): pre-LSC c14=15344 -> exact bin 959 (NO +6.67% stretch!) */
	for (uint32_t x = 0; x < W; x++) { line0[x] = 1023u; line1[x] = 1023u; }
	for (uint32_t y = 0; y < H; y += 2u) {
		pack_raw10_row(raw + (size_t)y * STRIDE, line0, W);
		pack_raw10_row(raw + (size_t)(y + 1u) * STRIDE, line1, W);
	}
	cam3ad_extract_awbbg_bhist_raw10(raw, W, H, STRIDE, 0u, BL, grid_b, bhist);
	assert(grid_b[0].valid_cnt == 0u && grid_b[0].sat_cnt == 1024u);
	assert(bhist[959] == total && bhist[1023] == 0u);

	/* Fix 3: Even with 3.28x corner FrontEndLSC (3360 Q10), pre-LSC BhistY MUST NOT inflate into bin 1023! */
	cam3ad_lsc_table_t lsc_boost;
	for (uint32_t c = 0u; c < CAM3AD_LSC_CHANNELS; c++) {
		for (uint32_t ly = 0u; ly < CAM3AD_LSC_GRID_H; ly++) {
			for (uint32_t lx = 0u; lx < CAM3AD_LSC_GRID_W; lx++) {
				lsc_boost.gain[c][ly][lx] = 3360u;
			}
		}
	}
	lsc_boost.valid = true;
	cam3ad_extract_awbbg_bhist_lsc_raw10(raw, W, H, STRIDE, 0u, BL, &lsc_boost, NULL, NULL, bhist);
	assert(bhist[959] == total && bhist[1023] == 0u);

	/* All-black (<= BL) MUST clamp cleanly to bin 0 without underflow */
	memset(raw, 0, (size_t)H * STRIDE);
	cam3ad_extract_awbbg_bhist_raw10(raw, W, H, STRIDE, 0u, BL, NULL, bhist);
	assert(bhist[0] == total);

	/* Test total_scale photometric remapping (brighten + clip, darken, identity, in-place, NaN/neg) */
	uint32_t src_h[CAM3AD_BHIST_BINS] = { 0 };
	uint32_t dst_h[CAM3AD_BHIST_BINS] = { 0 };
	src_h[0] = 100u;
	src_h[40] = 500u;
	src_h[600] = 300u;
	src_h[1023] = 200u;

	cam3ad_remap_bhist_y(src_h, dst_h, 2.0f);
	assert(dst_h[0] == 100u);
	assert(dst_h[80] == 500u);
	assert(dst_h[1023] == 500u); /* 600*2->1023 merged with 1023*2->1023 */
	uint64_t rsum = 0ULL;
	for (uint32_t i = 0; i < CAM3AD_BHIST_BINS; i++) rsum += dst_h[i];
	assert(rsum == 1100ULL);

	cam3ad_remap_bhist_y(src_h, dst_h, 0.5f);
	assert(dst_h[0] == 100u);
	assert(dst_h[20] == 500u);
	assert(dst_h[300] == 300u);
	assert(dst_h[512] == 200u);

	/* In-place + identity + adversarial scales (NaN, <=0, huge) */
	memcpy(dst_h, src_h, sizeof(src_h));
	cam3ad_remap_bhist_y(dst_h, dst_h, 1.005f);
	assert(memcmp(dst_h, src_h, sizeof(src_h)) == 0);
	cam3ad_remap_bhist_y(src_h, dst_h, NAN);
	assert(memcmp(dst_h, src_h, sizeof(src_h)) == 0);
	cam3ad_remap_bhist_y(src_h, dst_h, -2.0f);
	assert(memcmp(dst_h, src_h, sizeof(src_h)) == 0);
	cam3ad_remap_bhist_y(src_h, dst_h, 0.0f);
	assert(memcmp(dst_h, src_h, sizeof(src_h)) == 0);

	free(line1);
	free(line0);
	free(raw);
	printf("  [PASS] cam3ad_extract_awbbg_bhist_raw10 + cam3ad_remap_bhist_y (unstretched mc_tfe980 14b>>4)\n");
}

static void
test_mc_tfe980_n0_lsc_and_dual_threshold(void)
{
	/* 1. Test OV50E40 4x17x13 EEPROM LSC parser (shading orientation, gain orientation, invalid cases) */
	uint8_t eep[CAM3AD_OV50E40_LSC_MIN_BYTES];
	memset(eep, 0, sizeof(eep));
	eep[CAM3AD_OV50E40_LSC_FLAG_OFF] = 0x01u;

	/* Synthetic Stock OV50E40 gain-orientation EEPROM (BE u16: center=1044 Q10 matching SPG3_P5, corner=3072 = 3.0x) */
	for (uint32_t ly = 0u; ly < CAM3AD_LSC_GRID_H; ly++) {
		double dy = ((double)ly - 6.0) / 6.0;
		for (uint32_t lx = 0u; lx < CAM3AD_LSC_GRID_W; lx++) {
			double dx = ((double)lx - 8.0) / 8.0;
			double r2 = dx * dx + dy * dy; /* 0 at center, 2 at corners */
			uint16_t g = (uint16_t)(1044.0 + 1014.0 * r2 + 0.5); /* 1044 center, 3072 corners */
			uint8_t *mp = eep + CAM3AD_OV50E40_LSC_DATA_OFF + (ly * CAM3AD_LSC_GRID_W + lx) * 8u;
			for (uint32_t c = 0u; c < 4u; c++) {
				mp[c * 2u + 0u] = (uint8_t)(g >> 8);
				mp[c * 2u + 1u] = (uint8_t)(g & 0xffu);
			}
		}
	}
	uint32_t csum = 0u;
	for (uint32_t i = 0u; i < CAM3AD_OV50E40_LSC_DATA_LEN; i++) {
		csum += eep[CAM3AD_OV50E40_LSC_DATA_OFF + i];
	}
	eep[CAM3AD_OV50E40_LSC_CKSUM_OFF] = (uint8_t)(csum & 0xffu);

	cam3ad_lsc_table_t lsc;
	assert(cam3ad_lsc_parse_ov50e40_eeprom(eep, sizeof(eep), &lsc));
	assert(lsc.valid);
	assert(lsc.gain[0][6][8] == 1044u);
	assert(lsc.gain[0][0][0] == 3072u);
	assert(lsc.gain[3][12][16] == 3072u);

	/* Shading-orientation EEPROM (center=1000, corner=333 -> inverted gain 3.0x = 3075 Q10) */
	uint8_t eep_sh[CAM3AD_OV50E40_LSC_MIN_BYTES];
	memset(eep_sh, 0, sizeof(eep_sh));
	eep_sh[CAM3AD_OV50E40_LSC_FLAG_OFF] = 0x01u;
	for (uint32_t ly = 0u; ly < CAM3AD_LSC_GRID_H; ly++) {
		double dy = ((double)ly - 6.0) / 6.0;
		for (uint32_t lx = 0u; lx < CAM3AD_LSC_GRID_W; lx++) {
			double dx = ((double)lx - 8.0) / 8.0;
			double r2 = dx * dx + dy * dy;
			uint16_t v = (uint16_t)(1000.0 / (1.0 + r2) + 0.5); /* 1000 center, 333 corners */
			uint8_t *mp = eep_sh + CAM3AD_OV50E40_LSC_DATA_OFF + (ly * CAM3AD_LSC_GRID_W + lx) * 8u;
			for (uint32_t c = 0u; c < 4u; c++) {
				mp[c * 2u + 0u] = (uint8_t)(v >> 8);
				mp[c * 2u + 1u] = (uint8_t)(v & 0xffu);
			}
		}
	}
	csum = 0u;
	for (uint32_t i = 0u; i < CAM3AD_OV50E40_LSC_DATA_LEN; i++) csum += eep_sh[CAM3AD_OV50E40_LSC_DATA_OFF + i];
	eep_sh[CAM3AD_OV50E40_LSC_CKSUM_OFF] = (uint8_t)(csum & 0xffu);

	cam3ad_lsc_table_t lsc_sh;
	assert(cam3ad_lsc_parse_ov50e40_eeprom(eep_sh, sizeof(eep_sh), &lsc_sh));
	assert(lsc_sh.gain[0][6][8] == 1024u);
	assert(lsc_sh.gain[0][0][0] >= 3060u && lsc_sh.gain[0][0][0] <= 3090u);

	/* Corrupt flag / checksum / truncated / NULL rejected cleanly */
	cam3ad_lsc_table_t bad;
	assert(!cam3ad_lsc_parse_ov50e40_eeprom(NULL, sizeof(eep), &bad));
	assert(!cam3ad_lsc_parse_ov50e40_eeprom(eep, CAM3AD_OV50E40_LSC_MIN_BYTES - 1u, &bad));
	eep[CAM3AD_OV50E40_LSC_CKSUM_OFF] ^= 0x55u;
	assert(!cam3ad_lsc_parse_ov50e40_eeprom(eep, sizeof(eep), &bad));
	eep[CAM3AD_OV50E40_LSC_CKSUM_OFF] ^= 0x55u;
	eep[CAM3AD_OV50E40_LSC_FLAG_OFF] = 0x00u;
	assert(!cam3ad_lsc_parse_ov50e40_eeprom(eep, sizeof(eep), &bad));
	eep[CAM3AD_OV50E40_LSC_FLAG_OFF] = 0x01u;

	/* 2. Monitor + dark desk scene verifying AWB_BG (15423) vs AEC_BG (15999) strict separation!
	 *    Center monitor patch: raw=1023 -> post-BLC=15344 -> post-center-LSC(1.037x)=15913:
	 *      - AWB_BG (CH_GainThr=15423): EXCLUDED (valid_cnt=0, sat_cnt=1024)
	 *      - AEC_BG (CGTh=15999):       INCLUDED (valid_cnt=1024, sat_cnt=0) -> ZERO -4.12 EV collapse!
	 *    Surrounding dark desk: raw=110 -> post-BLC=736, corner LSC boosts ~3.0x -> ~2200! */
	const uint32_t W = 4096u, H = 3072u, STRIDE = 5120u, BL = 64u;
	uint8_t *raw = calloc((size_t)H * STRIDE, 1);
	uint16_t *line0 = malloc(W * sizeof(uint16_t));
	uint16_t *line1 = malloc(W * sizeof(uint16_t));
	assert(raw && line0 && line1);

	/* Center 8x6 BG cells (cx 28..35, cy 21..26 -> near optical center where LSC=1.037x..1.05x) = bright monitor raw=1023 */
	const uint32_t mx0 = 28u * 64u, mx1 = 36u * 64u;
	const uint32_t my0 = 21u * 64u, my1 = 27u * 64u;
	for (uint32_t y = 0u; y < H; y += 2u) {
		bool in_my = (y >= my0 && y < my1);
		for (uint32_t x = 0u; x < W; x++) {
			uint16_t v = (in_my && x >= mx0 && x < mx1) ? 1023u : 110u;
			line0[x] = v;
			line1[x] = v;
		}
		pack_raw10_row(raw + (size_t)y * STRIDE, line0, W);
		pack_raw10_row(raw + (size_t)(y + 1u) * STRIDE, line1, W);
	}

	cam3ad_bg_cell_t awb_g[CAM3AD_BG_CELLS];
	cam3ad_bg_cell_t aec_g[CAM3AD_BG_CELLS];
	uint32_t bhist[CAM3AD_BHIST_BINS];
	cam3ad_extract_awbbg_bhist_lsc_raw10(raw, W, H, STRIDE, 0u, BL, &lsc, awb_g, aec_g, bhist);

	/* Center monitor cell (cy=24, cx=32): LSC ~ 1044..1055/1024 -> c14 ~ 15644..15808 (strictly in [15423..15999)!) */
	const cam3ad_bg_cell_t *awb_ctr = &awb_g[24u * 64u + 32u];
	const cam3ad_bg_cell_t *aec_ctr = &aec_g[24u * 64u + 32u];
	assert(awb_ctr->valid_cnt == 0u && awb_ctr->sat_cnt == 1024u);
	assert(aec_ctr->valid_cnt == 1024u && aec_ctr->sat_cnt == 0u);
	double aec_ctr_mean = (double)aec_ctr->gr_sum / (double)aec_ctr->valid_cnt;
	assert(aec_ctr_mean >= 15600.0 && aec_ctr_mean <= 15900.0);

	/* Corner dark desk cell (cy=0, cx=0): raw=110 -> blc=736, LSC corner ~ 2.95x -> ~2170 vs center ~763 */
	const cam3ad_bg_cell_t *corner = &aec_g[0];
	const cam3ad_bg_cell_t *near_ctr_desk = &aec_g[24u * 64u + 26u];
	double corner_mean = (double)corner->gr_sum / (double)corner->valid_cnt;
	double desk_ctr_mean = (double)near_ctr_desk->gr_sum / (double)near_ctr_desk->valid_cnt;
	assert(corner_mean > desk_ctr_mean * 2.5);

	/* Compare full-frame post-LSC AEC_BG & pre-LSC 4-ROI BhistY mean luminance against exact float ref */
	double ref_aec_sum = 0.0, ref_bhist_sum = 0.0;
	uint64_t ref_bhist_w = 0ULL, ref_aec_valid = 0ULL;
	for (uint32_t y = 0u; y < H; y += 4u) {
		double fy = (double)y * 12.0 / (double)(H - 1u);
		uint32_t iy0 = (uint32_t)fy; if (iy0 >= 12u) iy0 = 11u;
		double wy = fy - (double)iy0;
		bool in_my = (y >= my0 && y < my1);
		for (uint32_t x = 0u; x < W; x += 2u) {
			double fx = (double)x * 16.0 / (double)(W - 1u);
			uint32_t ix0 = (uint32_t)fx; if (ix0 >= 16u) ix0 = 15u;
			double wx = fx - (double)ix0;
			double g00 = lsc.gain[0][iy0][ix0], g10 = lsc.gain[0][iy0][ix0 + 1u];
			double g01 = lsc.gain[0][iy0 + 1u][ix0], g11 = lsc.gain[0][iy0 + 1u][ix0 + 1u];
			double g = ((g00 * (1.0 - wx) + g10 * wx) * (1.0 - wy) +
			            (g01 * (1.0 - wx) + g11 * wx) * wy) / 1024.0;
			double raw_v = (in_my && x >= mx0 && x < mx1) ? 1023.0 : 110.0;
			double c14_raw = (raw_v - (double)BL) * 16.0;
			uint32_t cx_mid = (x & ~63u) + 31u;
			uint32_t rw = 1u;
			if (cx_mid * 10u >= W * 3u && cx_mid * 10u < W * 7u && y * 10u >= H * 3u && y * 10u < H * 7u) rw = 5u;
			else if (cx_mid * 10u >= W * 2u && cx_mid * 10u < W * 8u && y * 10u >= H * 2u && y * 10u < H * 8u) rw = 4u;
			else if (cx_mid * 10u >= W * 1u && cx_mid * 10u < W * 9u && y * 10u >= H * 1u && y * 10u < H * 9u) rw = 2u;
			ref_bhist_sum += floor(c14_raw / 16.0) * (double)rw;
			ref_bhist_w += rw;
			double c14 = floor(c14_raw * g + 0.5);
			if (c14 > 16383.0) c14 = 16383.0;
			if (c14 < 15999.0) {
				ref_aec_sum += c14;
				ref_aec_valid++;
			}
		}
	}
	uint64_t ext_aec_sum = 0ULL, ext_aec_cnt = 0ULL;
	for (uint32_t i = 0u; i < CAM3AD_BG_CELLS; i++) {
		ext_aec_sum += aec_g[i].gr_sum;
		ext_aec_cnt += aec_g[i].valid_cnt;
	}
	double ext_aec_mean = (double)ext_aec_sum / (double)ext_aec_cnt;
	double ref_aec_mean = ref_aec_sum / (double)ref_aec_valid;
	double aec_rel_err = fabs(ext_aec_mean - ref_aec_mean) / ref_aec_mean;
	assert(aec_rel_err < 0.001); /* < 0.1% vs mc_tfe980 float reference! */

	double ext_bhist_sum = 0.0;
	uint64_t ext_bhist_cnt = 0ULL;
	for (uint32_t b = 0u; b < CAM3AD_BHIST_BINS; b++) {
		ext_bhist_sum += (double)b * (double)bhist[b];
		ext_bhist_cnt += bhist[b];
	}
	double ext_bhist_mean = ext_bhist_sum / (double)ext_bhist_cnt;
	double ref_bhist_mean = ref_bhist_sum / (double)ref_bhist_w;
	double bhist_rel_err = fabs(ext_bhist_mean - ref_bhist_mean) / ref_bhist_mean;
	assert(bhist_rel_err < 0.002); /* < 0.2% vs pre-LSC 4-ROI spatial BHIST float reference! */

	/* Fix 4: Verify silicon-exact SPG4 Stage 0 OV50E40 OFE_LSC table (R/G=1.0462, B/G=0.9802) */
	cam3ad_lsc_table_t ofe_hw;
	memset(&ofe_hw, 0, sizeof(ofe_hw));
	cam3ad_lsc_init_ov50e40_ofe_hw(&ofe_hw);
	assert(ofe_hw.valid);
	assert(ofe_hw.gain[0][6][8] == 1062u && ofe_hw.gain[1][6][8] == 1036u &&
	       ofe_hw.gain[2][6][8] == 1036u && ofe_hw.gain[3][6][8] == 1026u);
	double sr = 0.0, sg = 0.0, sb = 0.0;
	for (uint32_t ly = 0u; ly < CAM3AD_LSC_GRID_H; ly++) {
		for (uint32_t lx = 0u; lx < CAM3AD_LSC_GRID_W; lx++) {
			assert(ofe_hw.gain[1][ly][lx] == ofe_hw.gain[2][ly][lx]);
			sr += ofe_hw.gain[0][ly][lx];
			sg += ofe_hw.gain[1][ly][lx];
			sb += ofe_hw.gain[3][ly][lx];
		}
	}
	double rg = sr / sg, bg = sb / sg;
	assert(rg > 1.044 && rg < 1.048);
	assert(bg > 0.978 && bg < 0.983);

	free(line1);
	free(line0);
	free(raw);
	printf("  [PASS] N0+Fix3/4 mc_tfe980 (OFE_HW LSC R/G=%.4f B/G=%.4f + pre-LSC 4-ROI BHIST err=%.4f%% aec=%.4f%%)\n",
	    rg, bg, bhist_rel_err * 100.0, aec_rel_err * 100.0);
}

static void
double_to_fp128(double d, uint64_t *lo_out, uint64_t *hi_out)
{
	uint64_t bits = 0ULL;
	memcpy(&bits, &d, 8);
	uint64_t sign = (bits >> 63) & 1ULL;
	uint32_t exp = (uint32_t)((bits >> 52) & 0x7ffULL);
	uint64_t frac = bits & 0x000fffffffffffffULL;

	if (exp == 0u) {
		*lo_out = 0ULL;
		*hi_out = sign << 63;
		return;
	}
	if (exp == 0x7ffu) {
		*lo_out = 0ULL;
		*hi_out = (sign << 63) | (0x7fffULL << 48) | (frac ? (1ULL << 47) : 0ULL);
		return;
	}
	uint64_t qexp = (uint64_t)(exp - 1023u + 16383u);
	/* 52-bit double frac -> top 48 bits go into hi[47:0], low 4 bits go into lo[63:60] */
	*hi_out = (sign << 63) | (qexp << 48) | (frac >> 4);
	*lo_out = (frac & 0xfULL) << 60;
}

static void
test_hwliq_abi_fp128_and_triggers(void)
{
	assert(cam3ad_hwliq_verify_abi_layout());

	/* Exact IEEE-754 binary128 (fp128) llroundl verification across rounding & shift boundaries */
	static const struct { double in; long long expect; } fp_cases[] = {
		{  0.0,            0LL },
		{ -0.0,            0LL },
		{  0.4999999,      0LL },
		{ -0.4999999,      0LL },
		{  0.5,            1LL },
		{ -0.5,           -1LL },
		{  0.5000001,      1LL },
		{ -0.5000001,     -1LL },
		{  1.5,            2LL },
		{ -1.5,           -2LL },
		{  2.5,            3LL },
		{ -2.5,           -3LL },
		{  12345.49,   12345LL },
		{  12345.5,    12346LL },
		{ -12345.5,   -12346LL },
		{  1000000000.5,  1000000001LL },
		{ -1000000000.5, -1000000001LL },
		/* Exact exp==48 (k==64, s==0 boundary) and exp==50 (k==62 < 64 branch) */
		{  281474976710656.0,  281474976710656LL }, /* 2^48 */
		{ -281474976710656.0, -281474976710656LL },
		{  1125899906842624.0,  1125899906842624LL }, /* 2^50 */
		{ -1125899906842624.0, -1125899906842624LL },
	};
	for (size_t i = 0; i < sizeof(fp_cases) / sizeof(fp_cases[0]); i++) {
		uint64_t lo = 0ULL, hi = 0ULL;
		double_to_fp128(fp_cases[i].in, &lo, &hi);
		long long got = cam3ad_fp128_llround(lo, hi);
		assert(got == fp_cases[i].expect);
	}

	/* Direct binary128 bit-level test for 2^48 + 0.5 (tests exact k==64, s==0, m_lo bit 63 == 1!) */
	uint64_t hi_48 = ((uint64_t)(16383 + 48) << 48);
	uint64_t lo_half = (1ULL << 63);
	assert(cam3ad_fp128_llround(lo_half, hi_48) == ((1LL << 48) + 1LL));
	assert(cam3ad_fp128_llround(lo_half, hi_48 | (1ULL << 63)) == -((1LL << 48) + 1LL));

	/* Direct binary128 bit-level test for 2^50 + 0.5 (tests k==62 < 64, m_lo bit 61 == 1!) */
	uint64_t hi_50 = ((uint64_t)(16383 + 50) << 48);
	uint64_t lo_50_half = (1ULL << 61);
	assert(cam3ad_fp128_llround(lo_50_half, hi_50) == ((1LL << 50) + 1LL));
	assert(cam3ad_fp128_llround(lo_50_half, hi_50 | (1ULL << 63)) == -((1LL << 50) + 1LL));

	/* Subnormal, NaN, +/-Inf, overflow */
	assert(cam3ad_fp128_llround(1ULL, 0ULL) == 0LL); /* subnormal */
	assert(cam3ad_fp128_llround(0ULL, (0x7fffULL << 48) | 1ULL) == 0LL); /* NaN */
	assert(cam3ad_fp128_llround(0ULL, (0x7fffULL << 48)) == LLONG_MAX); /* +Inf */
	assert(cam3ad_fp128_llround(0ULL, (1ULL << 63) | (0x7fffULL << 48)) == LLONG_MIN); /* -Inf */
	assert(cam3ad_fp128_llround(0ULL, ((uint64_t)(16383 + 80) << 48)) == LLONG_MAX);
	assert(cam3ad_fp128_llround(0ULL, (1ULL << 63) | ((uint64_t)(16383 + 80) << 48)) == LLONG_MIN);

	/* Trigger packer tests (indoor, flash, NaN fallback) */
	float master[CAM3AD_HWLIQ_NUM_TRIGGERS];
	uint64_t mask[2];
	cam3ad_hwliq_eval_in_t tin = {
		.lux_index = 347.1f, .gain = 4.5f, .drc_gain = 1.25f, .cct = 5000.0f,
		.led_sensitivity = 0.0f, .total_scale_ratio = 1.0f, .led_idx = 0u,
		.img_w = 4096u, .img_h = 3072u, .flash_on = false,
	};
	cam3ad_hwliq_pack_triggers(&tin, master, mask);
	assert(fabsf(master[CAM3AD_TRIG_LUX_IDX] - 347.1f) < 1e-4f);
	assert(fabsf(master[CAM3AD_TRIG_GAIN] - 4.5f) < 1e-4f);
	assert(fabsf(master[CAM3AD_TRIG_EFFECTIVE_GAIN] - (4.5f * 1.25f)) < 1e-4f);
	assert(fabsf(master[CAM3AD_TRIG_DRC_GAIN] - 1.25f) < 1e-4f);
	assert(fabsf(master[CAM3AD_TRIG_CCT] - 5000.0f) < 1e-4f);
	assert(fabsf(master[CAM3AD_TRIG_LED_IDX]) < 1e-6f);
	assert((mask[0] & (1ULL << CAM3AD_TRIG_LUX_IDX)) != 0ULL);
	assert((mask[0] & (1ULL << CAM3AD_TRIG_CCT)) != 0ULL);

	tin.flash_on = true;
	tin.led_idx = 1u;
	tin.led_sensitivity = 2.0f;
	cam3ad_hwliq_pack_triggers(&tin, master, mask);
	assert(fabsf(master[CAM3AD_TRIG_LED_IDX] - 1.0f) < 1e-5f);
	assert(fabsf(master[CAM3AD_TRIG_LED_SENSITIVITY] - 2.0f) < 1e-5f);

	tin.lux_index = NAN; tin.gain = NAN; tin.drc_gain = -5.0f; tin.cct = NAN;
	cam3ad_hwliq_pack_triggers(&tin, master, mask);
	assert(isfinite(master[CAM3AD_TRIG_LUX_IDX]) && fabsf(master[CAM3AD_TRIG_LUX_IDX] - 250.0f) < 1e-4f);
	assert(isfinite(master[CAM3AD_TRIG_GAIN]) && fabsf(master[CAM3AD_TRIG_GAIN] - 1.0f) < 1e-4f);
	assert(isfinite(master[CAM3AD_TRIG_DRC_GAIN]) && fabsf(master[CAM3AD_TRIG_DRC_GAIN] - 1.0f) < 1e-4f);
	assert(isfinite(master[CAM3AD_TRIG_CCT]) && fabsf(master[CAM3AD_TRIG_CCT] - 5000.0f) < 1e-4f);

	/* Binary-verified 7-module pAuxBuf / InterpAuxDesc / buffer sizing coverage (fixes #151 far=0x30) */
	static const struct {
		uint32_t slot;
		int      mod_id;
		uint32_t in_sz;
		uint32_t out_sz;
		uint32_t chrom_off;
		uint32_t aux_off;
		uint32_t stride;
		bool     out_in_in;
	} exp_mods[CAM3AD_HWLIQ_SLOT_COUNT] = {
		{ CAM3AD_HWLIQ_SLOT_CC141,    CAM3AD_IQ2_MOD_CC141,    0x1b0u, 0x0e8u, 0x008u, 0x068u, 0x0104u, false },
		{ CAM3AD_HWLIQ_SLOT_CC131,    CAM3AD_IQ2_MOD_CC131,    0x068u, 0x01cu, 0x008u, 0x048u, 0x0030u, false },
		{ CAM3AD_HWLIQ_SLOT_SWTMC201, CAM3AD_IQ2_MOD_SWTMC201, 0x078u, 0x1800u,0x000u, 0x060u, 0x017cu, true  },
		{ CAM3AD_HWLIQ_SLOT_LTM203,   CAM3AD_IQ2_MOD_LTM203,   0x6d8u, 0x3d20u,0x418u, 0x6c0u, 0x042cu, false },
		{ CAM3AD_HWLIQ_SLOT_GTM133,   CAM3AD_IQ2_MOD_GTM133,   0x070u, 0x0d0cu,0x008u, 0x060u, 0x0418u, false },
		{ CAM3AD_HWLIQ_SLOT_ANR142,   CAM3AD_IQ2_MOD_ANR142,   0x1f8u, 0x0010u,0x008u, 0x1e8u, 0x2164u, false },
		{ CAM3AD_HWLIQ_SLOT_ASF352,   CAM3AD_IQ2_MOD_ASF352,   0x0b8u, 0x1410u,0x008u, 0x0a8u, 0x0abcu, false },
	};
	for (uint32_t i = 0u; i < CAM3AD_HWLIQ_SLOT_COUNT; i++) {
		cam3ad_hwliq_slot_layout_t lay;
		assert(cam3ad_hwliq_get_slot_layout(i, &lay));
		assert(lay.slot_idx == (int)exp_mods[i].slot);
		assert(lay.mod_id == exp_mods[i].mod_id);
		assert(lay.in_size == exp_mods[i].in_sz);
		assert(lay.out_size == exp_mods[i].out_sz);
		assert(lay.chromatix_off == exp_mods[i].chrom_off);
		assert(lay.aux_off == exp_mods[i].aux_off);
		assert(lay.interp_stride == exp_mods[i].stride);
		assert(lay.out_in_input == exp_mods[i].out_in_in);

		cam3ad_iq2_query_out_t q = {
			.scratchSize = 5u * lay.interp_stride,
			.numLevels   = 24u, /* numAuxNodes */
			.numTriggers = 4u,  /* numInterpLevels */
			.auxSize     = 24u * 0x48u,
			.trigMask    = { 0ULL, 0ULL },
		};
		uint32_t aux_bytes = cam3ad_hwliq_calc_aux_bytes(&q, 0u);
		uint32_t itp_bytes = cam3ad_hwliq_calc_interp_bytes(i, &q, 0u);
		assert(aux_bytes >= 24u * 0x48u && (aux_bytes & 15u) == 0u);
		assert(itp_bytes >= 6u * lay.interp_stride && (itp_bytes & 15u) == 0u);

		uint8_t *in_b = calloc(1, lay.in_size);
		uint8_t *aux_b = calloc(1, aux_bytes);
		assert(in_b != NULL && aux_b != NULL);
		assert(cam3ad_hwliq_fill_aux_desc(i, in_b, lay.in_size, aux_b, &q));
		uintptr_t got_ptr = 0;
		uint32_t got_nodes = 0u, got_lvls = 0u;
		memcpy(&got_ptr,   in_b + lay.aux_off + 0x00u, sizeof(got_ptr));
		memcpy(&got_nodes, in_b + lay.aux_off + 0x08u, 4);
		memcpy(&got_lvls,  in_b + lay.aux_off + 0x0cu, 4);
		assert(got_ptr == (uintptr_t)aux_b);
		assert(got_nodes == 24u && got_lvls == 4u);

		/* Negative bounds / NULL guards */
		assert(!cam3ad_hwliq_fill_aux_desc(i, in_b, lay.aux_off + 15u, aux_b, &q));
		assert(!cam3ad_hwliq_fill_aux_desc(i, in_b, lay.in_size, NULL, &q));
		free(aux_b);
		free(in_b);
	}
	cam3ad_hwliq_slot_layout_t dummy_lay;
	assert(!cam3ad_hwliq_get_slot_layout(CAM3AD_HWLIQ_SLOT_COUNT, &dummy_lay));
	assert(!cam3ad_hwliq_fill_aux_desc(CAM3AD_HWLIQ_SLOT_COUNT, (uint8_t *)&dummy_lay, sizeof(dummy_lay), &dummy_lay, NULL));

	/* N3b (t155): verify binary-verified SWTMC201 -> LTM203 input/handoff packers (fixes ms=0,0 / fdiv-by-0) */
	{
		uint8_t sw_in[0x78];
		memset(sw_in, 0, sizeof(sw_in));
		cam3ad_hwliq_prepare_swtmc_in(sw_in, sizeof(sw_in), 2.40f, 1.50f);
		float got_drc = 0.0f, got_db = 0.0f, got_sr = 0.0f;
		memcpy(&got_drc, sw_in + 0x08u, 4u);
		memcpy(&got_db,  sw_in + 0x14u, 4u);
		memcpy(&got_sr,  sw_in + 0x34u, 4u);
		assert(fabsf(got_drc - 2.40f) < 1e-5f);
		assert(fabsf(got_db  - 1.50f) < 1e-5f);
		assert(fabsf(got_sr  - 1.00f) < 1e-5f);

		/* Invalid/NaN/sub-unity inputs clamped cleanly to 1.0f (never 0.0f!) */
		cam3ad_hwliq_prepare_swtmc_in(sw_in, sizeof(sw_in), 0.0f, NAN);
		memcpy(&got_drc, sw_in + 0x08u, 4u);
		memcpy(&got_db,  sw_in + 0x14u, 4u);
		assert(fabsf(got_drc - 1.0f) < 1e-5f && fabsf(got_db - 1.0f) < 1e-5f);

		/* LTM203 handoff: simulate exact RedMagic 10 Pro tmc20_sw_v2[0] (GTM=0.20, LTM1=0.80, LTM2=0.00):
		 *   - writes +0x10 = 1
		 *   - LTM1 (+0x54/+0x70/+0x100) holds the REAL 80%-ADRC curve (ky > kx) + 60B spline
		 *   - LTM2 (+0x8c/+0xa8/+0x13c) holds an IDENTITY (y == x) curve + zero spline!
		 * ltm203_ipe_v2[0] (rsvd+0x154 = 2) reads LTM2 -> prepare_ltm_in MUST mirror LTM1 (knees + spline)
		 * into LTM2 AND upgrade +0x10 from 1 -> 3! */
		uint8_t ltm_in[0x6d8];
		uint8_t tmc_out[0x1800];
		memset(ltm_in, 0, sizeof(ltm_in));
		memset(tmc_out, 0, sizeof(tmc_out));
		static const float kx[7] = { 0.0f, 0.08f, 0.20f, 0.40f, 0.65f, 0.85f, 1.0f };
		static const float ky[7] = { 0.0f, 0.16f, 0.34f, 0.56f, 0.78f, 0.92f, 1.0f };
		float sp1[15];
		for (int si = 0; si < 15; si++) sp1[si] = 0.125f * (float)(si + 1);
		uint32_t init_mask = 1u;
		memcpy(tmc_out + 0x10u,  &init_mask, 4u);
		memcpy(tmc_out + 0x54u,  kx,  sizeof(kx));
		memcpy(tmc_out + 0x70u,  ky,  sizeof(ky));
		memcpy(tmc_out + 0x100u, sp1, sizeof(sp1));
		/* Identity LTM2 (y == x, zero spline) */
		memcpy(tmc_out + 0x8cu,  kx,  sizeof(kx));
		memcpy(tmc_out + 0xa8u,  kx,  sizeof(kx));
		assert(cam3ad_hwliq_prepare_ltm_in(ltm_in, sizeof(ltm_in), tmc_out, sizeof(tmc_out), 2.40f, 4096u, 3072u));

		uintptr_t wired_p = 0;
		uint32_t np = 0u, w0 = 0u, h0 = 0u, b8 = 1u, ups = 0u, tmc_mask = 0u;
		float fb_den = 0.0f, fb_num = 0.0f, tmc_drc = 0.0f;
		memcpy(&wired_p,  ltm_in + 0x550u, sizeof(wired_p));
		memcpy(&np,       ltm_in + 0x57cu, 4u);
		memcpy(&ups,      ltm_in + 0x588u, 4u);
		memcpy(&w0,       ltm_in + 0x420u, 4u);
		memcpy(&h0,       ltm_in + 0x430u, 4u);
		memcpy(&fb_den,   ltm_in + 0x6b0u, 4u);
		memcpy(&fb_num,   ltm_in + 0x6b4u, 4u);
		memcpy(&b8,       ltm_in + 0x6b8u, 4u);
		memcpy(&tmc_mask, tmc_out + 0x10u, 4u);
		memcpy(&tmc_drc,  tmc_out + 0x14u, 4u);
		assert(wired_p == (uintptr_t)tmc_out);
		assert(np == 1u && ups == 1u && w0 == 4096u && h0 == 3072u && ltm_in[0x58cu] == 0x80u);
		assert(fabsf(fb_den - 1.0f) < 1e-5f && fabsf(fb_num - 2.40f) < 1e-5f && b8 == 0u);
		assert((tmc_mask & 0x3u) == 0x3u && fabsf(tmc_drc - 2.40f) < 1e-5f);
		/* Verify LTM1 knees + 60B spline were mirrored bit-exact into LTM2 */
		assert(memcmp(tmc_out + 0x8cu,  kx,  sizeof(kx))  == 0);
		assert(memcmp(tmc_out + 0xa8u,  ky,  sizeof(ky))  == 0);
		assert(memcmp(tmc_out + 0x13cu, sp1, sizeof(sp1)) == 0);

		/* Symmetric case: tmc20_sw_v2[5..9] (LTM2 active, LTM1 identity) must mirror LTM2 -> LTM1 */
		memset(tmc_out, 0, sizeof(tmc_out));
		memset(ltm_in, 0, sizeof(ltm_in));
		uint32_t m2 = 2u;
		memcpy(tmc_out + 0x10u,  &m2, 4u);
		memcpy(tmc_out + 0x54u,  kx,  sizeof(kx));
		memcpy(tmc_out + 0x70u,  kx,  sizeof(kx));
		memcpy(tmc_out + 0x8cu,  kx,  sizeof(kx));
		memcpy(tmc_out + 0xa8u,  ky,  sizeof(ky));
		memcpy(tmc_out + 0x13cu, sp1, sizeof(sp1));
		assert(cam3ad_hwliq_prepare_ltm_in(ltm_in, sizeof(ltm_in), tmc_out, sizeof(tmc_out), 2.00f, 4096u, 3072u));
		memcpy(&tmc_mask, tmc_out + 0x10u, 4u);
		assert(tmc_mask == 0x3u);
		assert(memcmp(tmc_out + 0x70u,  ky,  sizeof(ky))  == 0);
		assert(memcmp(tmc_out + 0x100u, sp1, sizeof(sp1)) == 0);

		/* Identity-only LTM1 with zero LTM2 must NOT forge bit 1 (no active curve to mirror) */
		memset(tmc_out, 0, sizeof(tmc_out));
		memset(ltm_in, 0, sizeof(ltm_in));
		memcpy(tmc_out + 0x54u, kx, sizeof(kx));
		memcpy(tmc_out + 0x70u, kx, sizeof(kx));
		assert(cam3ad_hwliq_prepare_ltm_in(ltm_in, sizeof(ltm_in), tmc_out, sizeof(tmc_out), 1.00f, 4096u, 3072u));
		memcpy(&tmc_mask, tmc_out + 0x10u, 4u);
		assert(tmc_mask == 0x1u);

		/* All-zero or NaN TMC knee points must NOT wire pOutTmc (safe fallback to non-zero 0x6b0/0x6b4) */
		memset(tmc_out, 0, sizeof(tmc_out));
		memset(ltm_in, 0, sizeof(ltm_in));
		assert(!cam3ad_hwliq_prepare_ltm_in(ltm_in, sizeof(ltm_in), tmc_out, sizeof(tmc_out), 1.80f, 4096u, 3072u));
		memcpy(&wired_p, ltm_in + 0x550u, sizeof(wired_p));
		assert(wired_p == 0);
	}

	printf("  [PASS] N1a/N3b cam3ad_hwliq (ABI + 7-mod pAuxBuf + fp128 + EFFECTIVE_GAIN + SWTMC201->LTM203 handoff)\n");
}

static void
test_bhist_slot_abi_and_drc_direct(void)
{
	/* Verify Stock Qualcomm AECAlgoInputBayerHist 112-byte (0x70) slot layout & IPC compatibility */
	assert(sizeof(cam3ad_aec_bhist_slot_t) == 112u);
	assert(sizeof(cam3ad_aec_bhist_slot_t[4]) == 0x1c0u);
	assert(offsetof(cam3ad_aec_bhist_slot_t, channelCount) == 0x00u);
	assert(offsetof(cam3ad_aec_bhist_slot_t, pChannelData) == 0x08u);
	assert(offsetof(cam3ad_aec_bhist_slot_t, channelColor) == 0x40u);
	assert(offsetof(cam3ad_aec_bhist_slot_t, binCount)     == 0x5cu);
	assert(offsetof(cam3ad_aec_bhist_slot_t, isSkipStats)  == 0x60u);
	assert(offsetof(cam3ad_aec_bhist_slot_t, isEven)       == 0x64u);
	assert(offsetof(cam3ad_aec_bhist_slot_t, exposureType) == 0x68u);
	assert(CAM3AD_STEP_3A_REQ_V1_BYTES == 61472u);
	assert(CAM3AD_STEP_3A_REQ_V2_BYTES == 65568u);
	assert(sizeof(cam3ad_step_3a_req_t) == 127008u);
	assert(CAM3AD_F_HAS_BHIST == (1u << 3));
	assert(CAM3AD_F_HAS_AEC_GRID == (1u << 4));

	/* Verify isp_set_drc_direct: zero EMA lag, [1.0, 3.0] clamp, 0.002f deadband, NaN/NULL guard */
	struct isp isp;
	isp_init(&isp);
	assert(fabsf(isp.drc - 1.0f) < 1e-6f);
	uint8_t mid_1x = isp.gamma[512];

	/* Direct jump to 1.80x in a single step (unlike isp_set_drc which lags at 1.20x) */
	isp_set_drc_direct(&isp, 1.80f);
	assert(fabsf(isp.drc - 1.80f) < 1e-6f);
	assert(isp.gamma[512] > mid_1x);

	/* Deadband <= 0.002f ignores micro-jitter; > 0.002f updates immediately */
	isp_set_drc_direct(&isp, 1.8015f);
	assert(fabsf(isp.drc - 1.80f) < 1e-6f);
	isp_set_drc_direct(&isp, 1.803f);
	assert(fabsf(isp.drc - 1.803f) < 1e-6f);

	/* Clamp [1.0f, 3.0f] and NaN/Inf/NULL safety */
	isp_set_drc_direct(&isp, 4.2f);
	assert(fabsf(isp.drc - 3.0f) < 1e-6f);
	isp_set_drc_direct(&isp, 0.5f);
	assert(fabsf(isp.drc - 1.0f) < 1e-6f);
	isp_set_drc_direct(&isp, 2.40f);
	assert(fabsf(isp.drc - 2.40f) < 1e-6f);
	isp_set_drc_direct(&isp, NAN);
	isp_set_drc_direct(&isp, INFINITY);
	isp_set_drc_direct(NULL, 1.5f);
	assert(fabsf(isp.drc - 2.40f) < 1e-6f);

	/* Confirm legacy isp_set_drc still preserves EMA behavior & 2.5f ceiling */
	isp_init(&isp);
	isp_set_drc(&isp, 1.80f);
	assert(fabsf(isp.drc - 1.20f) < 1e-4f);

	printf("  [PASS] aec_bhist_slot_t (112B ABI) + isp_set_drc_direct (no-EMA/0.002-deadband/clamp-3.0)\n");
}

static void
test_exposure_quantization(void)
{
	struct redwood_camera_frame f;
	memset(&f, 0, sizeof(f));
	f.sensor = 1u;
	f.line_ns = 5333u;
	f.frame_lines_min = 6250u;
	f.frame_lines_max = 65534u;
	f.margin = 16u;
	f.gain_unity = 256u;
	f.gain_max = 16320u; /* 63.75x */
	f.exposure_lines = 3125u;
	f.gain = 768u;
	f.frame_lines = 6250u;

	uint32_t lines = 0, gain = 0, vts = 0;
	float dg = 0.0f;

	/* 1. Standard 30fps indoor exposure: 33.0ms @ 4.0x */
	bool chg = cam3ad_quantize_exposure(33000000ULL, 4.0f, 1.0f, &f, 0u, &lines, &gain, &vts, &dg);
	assert(chg == true);
	assert(lines == 6188u); /* 33000000 / 5333 = 6187.89 */
	assert(gain == 1024u);
	assert(vts == 0u); /* <= fast (6234), stays 30fps */
	assert(fabsf(dg - 1.0f) < 1e-4f);

	/* 2. Low-light 20fps extension (50ms @ 18.256x, matching Stock Android camx_r1_filtered.log) */
	chg = cam3ad_quantize_exposure(50000000ULL, 18.256f, 1.0f, &f, 0u, &lines, &gain, &vts, &dg);
	assert(chg == true);
	assert(lines == 9359u); /* def_longest=9375, -margin 16 = 9359 */
	assert(vts == 9375u);   /* 20.00 fps exact! */
	assert(gain >= 4670u && gain <= 4690u);
	assert(fabsf(dg - 1.0f) < 1e-4f);

	/* 3. HFR 60fps lock (max_frame_lines = frame_lines_min): excess shutter converts to analog gain */
	f.line_ns = 3160u;
	f.frame_lines_min = 5274u;
	f.frame_lines = 5274u;
	chg = cam3ad_quantize_exposure(33000000ULL, 2.0f, 1.0f, &f, f.frame_lines_min, &lines, &gain, &vts, &dg);
	assert(chg == true);
	assert(lines == 5258u); /* clamped to 5274 - 16 */
	assert(vts == 0u);      /* VTS locked at 60fps! */
	assert(gain > 1000u && gain < 1040u); /* ~3.97x gain preserves total EV! */

	/* 4. Deadband hysteresis: <=1.5% delta at current lines/gain returns false */
	f.exposure_lines = lines;
	f.gain = gain;
	uint64_t same_ns = (uint64_t)lines * f.line_ns;
	float same_g = (float)gain / (float)f.gain_unity;
	chg = cam3ad_quantize_exposure(same_ns, same_g * 1.005f, 1.0f, &f, f.frame_lines_min, &lines, &gain, &vts, &dg);
	assert(chg == false);

	/* 5. Extreme dark: Rear Wide (sensor=1) analog caps at 63.75x, digital caps at 1.25x */
	chg = cam3ad_quantize_exposure(50000000ULL, 100.0f, 2.0f, &f, f.frame_lines_min, &lines, &gain, &vts, &dg);
	assert(chg == true);
	assert(gain == f.gain_max);
	assert(fabsf(dg - 1.25f) < 1e-4f);

	/* 6. Front UDC OV16A1Q (sensor=2): 15.5x analog + up to 4.0x ISP digital (Stock ISO 6400) + 15fps VTS=7840 */
	struct redwood_camera_frame ff;
	memset(&ff, 0, sizeof(ff));
	ff.sensor = 2u;
	ff.line_ns = 8522u;
	ff.frame_lines_min = 3920u;
	ff.frame_lines_max = 65534u;
	ff.margin = 16u;
	ff.gain_unity = 256u;
	ff.gain_max = 3968u; /* 15.50x */
	ff.exposure_lines = 3904u;
	ff.gain = 3968u;
	ff.frame_lines = 3920u;

	chg = cam3ad_quantize_exposure(66600000ULL, 15.5f, 3.5f, &ff, ff.frame_lines_min * 2u, &lines, &gain, &vts, &dg);
	assert(chg == true);
	assert(lines >= 7810u && lines <= 7824u);
	assert(vts == lines + ff.margin);
	assert(gain == ff.gain_max);
	assert(fabsf(dg - 3.5f) < 1e-3f);

	chg = cam3ad_quantize_exposure(66600000ULL, 80.0f, 1.0f, &ff, ff.frame_lines_min * 2u, &lines, &gain, &vts, &dg);
	assert(gain == ff.gain_max);
	assert(fabsf(dg - 4.0f) < 1e-4f);

	printf("  [PASS] cam3ad_quantize_exposure (30fps/20fps/HFR-lock/hysteresis/digital-cap/front-udc-iso6400)\n");
}

static uint32_t
enc_s12_q7_test(float v)
{
	long q = lrintf(v * 128.0f);
	if (q < -2048L) q = -2048L;
	if (q > 2047L) q = 2047L;
	return (uint32_t)(q & 0xFFFL);
}

static void
test_cc14_tuned_parser_and_eval(const char *tuned_path)
{
	cam3ad_cc14_table_t tbl;
	uint8_t junk[300] = { 0 };
	assert(!cam3ad_cc14_parse_blob(NULL, 0, &tbl));
	assert(!cam3ad_cc14_parse_blob(junk, sizeof(junk), &tbl));

	if (tuned_path == NULL || tuned_path[0] == '\0') {
		printf("  [SKIP] cam3ad_cc14_load_file (no CAM3AD_TUNED_BIN)\n");
		return;
	}
	assert(cam3ad_cc14_load_file(tuned_path, &tbl));
	assert(tbl.loaded && tbl.num_lights == 3u && tbl.total_mats == 12u && tbl.has_flash);

	/* 1. Verify exact 0-LSB hardware Q7 match vs Stock RedMagic App seq=769 at (Lux=347.1, CCT=5000K) */
	float ccm[9] = { 0 };
	assert(cam3ad_cc14_eval(&tbl, 347.1f, 5000.0f, false, ccm));
	uint32_t r15768 = (enc_s12_q7_test(ccm[7]) << 16) | enc_s12_q7_test(ccm[4]);
	uint32_t r1576c = enc_s12_q7_test(ccm[1]);
	uint32_t r15770 = (enc_s12_q7_test(ccm[8]) << 16) | enc_s12_q7_test(ccm[5]);
	uint32_t r15774 = enc_s12_q7_test(ccm[2]);
	uint32_t r15778 = (enc_s12_q7_test(ccm[6]) << 16) | enc_s12_q7_test(ccm[3]);
	uint32_t r1577c = enc_s12_q7_test(ccm[0]);
	assert(r15768 == 0x0f84009bu && r1576c == 0x00000f64u);
	assert(r15770 == 0x00f40ff1u && r15774 == 0x0000000cu);
	assert(r15778 == 0x00070ff5u && r1577c == 0x00000110u);

	/* 2. Verify all 5 indoor CCT nodes (including 4000K) + Lux midpoint blend + Flash branch + row-sum == 1.0 */
	float c4k[9] = { 0 }, cfl[9] = { 0 };
	assert(cam3ad_cc14_eval(&tbl, 300.0f, 4000.0f, false, c4k));
	assert(fabsf(c4k[0] - 1.975f) < 0.01f && fabsf(c4k[2] - 0.248f) < 0.01f);
	assert(cam3ad_cc14_eval(&tbl, 300.0f, 5000.0f, true, cfl));
	assert(fabsf(cfl[0] - 1.983f) < 0.01f && fabsf(cfl[8] - 1.650f) < 0.01f);

	static const float lux_pts[5] = { 50.0f, 200.0f, 300.0f, 400.0f, 700.0f };
	static const float cct_pts[6] = { 2200.0f, 3000.0f, 4000.0f, 5000.0f, 6500.0f, 9000.0f };
	for (int li = 0; li < 5; li++) {
		for (int ci = 0; ci < 6; ci++) {
			float m[9];
			assert(cam3ad_cc14_eval(&tbl, lux_pts[li], cct_pts[ci], false, m));
			for (int r = 0; r < 3; r++) {
				float s = m[r * 3 + 0] + m[r * 3 + 1] + m[r * 3 + 2];
				assert(fabsf(s - 1.0f) < 1e-4f);
			}
			assert(m[0] > 1.5f && m[4] > 0.85f && m[8] > 1.4f);
		}
	}
	float mnan[9];
	assert(cam3ad_cc14_eval(&tbl, NAN, NAN, false, mnan));

	/* 3. Verify truncated tuned blob is rejected cleanly under ASan */
	FILE *fp = fopen(tuned_path, "rb");
	assert(fp != NULL);
	uint8_t partial[4096];
	size_t nr = fread(partial, 1, sizeof(partial), fp);
	fclose(fp);
	assert(nr == sizeof(partial));
	assert(!cam3ad_cc14_parse_blob(partial, nr, &tbl));

	printf("  [PASS] cam3ad_cc14 (real V5073 tuned bin, 3 lux x 12 mats, 0-LSB seq=769 match, 2D sweep)\n");
}

struct cxa_test_ctx {
	uint64_t guard;
	int      init_count;
	int      ready_val;
	int      abort_first;
	int32_t  tids[8];
	pthread_barrier_t bar;
};

static void *
cxa_worker(void *arg)
{
	struct cxa_test_ctx *ctx = (struct cxa_test_ctx *)arg;
	int32_t my_tid = bionic_cxa_gettid_impl();
	assert(my_tid > 0);
	assert(bionic_cxa_gettid_impl() == my_tid);
	/* Record unique TID for caller cross-check */
	int slot = __atomic_fetch_add(&ctx->ready_val, 1, __ATOMIC_RELAXED);
	if (slot >= 0 && slot < 8) {
		ctx->tids[slot] = my_tid;
	}
	pthread_barrier_wait(&ctx->bar);

	bool rec = false;
	if (bionic_cxa_guard_acquire_impl(&ctx->guard, &rec) == 1) {
		assert(!rec);
		struct timespec ts = { 0, 3000000L }; /* 3ms: force all 7 peer threads into cond_wait! */
		nanosleep(&ts, NULL);
		if (__atomic_exchange_n(&ctx->abort_first, 0, __ATOMIC_ACQ_REL) == 1) {
			bionic_cxa_guard_abort_impl(&ctx->guard);
			/* After abort, re-enter so either we or a woken peer completes init cleanly */
			if (bionic_cxa_guard_acquire_impl(&ctx->guard, &rec) == 1) {
				assert(!rec);
				__atomic_fetch_add(&ctx->init_count, 1, __ATOMIC_RELAXED);
				bionic_cxa_guard_release_impl(&ctx->guard);
			}
		} else {
			__atomic_fetch_add(&ctx->init_count, 1, __ATOMIC_RELAXED);
			bionic_cxa_guard_release_impl(&ctx->guard);
		}
	}
	assert(!rec);
	assert((((uint8_t *)&ctx->guard)[0] & 1u) == 1u);
	return NULL;
}

static void
test_v12_cxa_guard_autofps_and_warmstart(void)
{
	/* 1. Multi-threaded 8-pthread __cxa_guard_acquire/release/abort contention + unique gettid */
	for (int round = 0; round < 2; round++) {
		struct cxa_test_ctx ctx;
		memset(&ctx, 0, sizeof(ctx));
		ctx.abort_first = (round == 1) ? 1 : 0;
		assert(pthread_barrier_init(&ctx.bar, NULL, 8) == 0);
		pthread_t th[8];
		for (int i = 0; i < 8; i++) {
			assert(pthread_create(&th[i], NULL, cxa_worker, &ctx) == 0);
		}
		for (int i = 0; i < 8; i++) {
			assert(pthread_join(th[i], NULL) == 0);
		}
		pthread_barrier_destroy(&ctx.bar);
		assert(ctx.init_count == 1);
		for (int i = 0; i < 8; i++) {
			assert(ctx.tids[i] > 0);
			for (int j = i + 1; j < 8; j++) {
				assert(ctx.tids[i] != ctx.tids[j]);
			}
		}
	}
	/* Genuine same-thread recursion is still detected accurately */
	uint64_t rec_guard = 0ULL;
	bool rec_flag = false;
	assert(bionic_cxa_guard_acquire_impl(&rec_guard, &rec_flag) == 1 && !rec_flag);
	assert(bionic_cxa_guard_acquire_impl(&rec_guard, &rec_flag) == -1 && rec_flag);
	bionic_cxa_guard_abort_impl(&rec_guard);
	assert(bionic_cxa_guard_acquire_impl(&rec_guard, &rec_flag) == 1 && !rec_flag);
	bionic_cxa_guard_release_impl(&rec_guard);
	assert(bionic_cxa_guard_acquire_impl(&rec_guard, &rec_flag) == 0 && !rec_flag);

	/* 2. Smart Auto-FPS (mode 4060: 60fps daylight <-> 30fps indoor lowlight with hysteresis + EV remap) */
	cam3ad_autofps_state_t afps;
	memset(&afps, 0, sizeof(afps));
	const uint32_t fll60 = 3128u, lns = 5333u;
	/* Daylight 60fps stays 60fps */
	for (int i = 0; i < 10; i++) {
		assert(!cam3ad_autofps_update(&afps, true, 8000000ULL, 1.0f, fll60, lns, false));
		assert(!cam3ad_autofps_update(&afps, true, 16580000ULL, 2.5f, fll60, lns, false));
	}
	/* Indoor low-light (ET=16.58ms, G=6.75x): enters on tick 4 (or immediately on cold Frame 1) */
	assert(!cam3ad_autofps_update(&afps, true, 16580000ULL, 6.75f, fll60, lns, false));
	assert(!cam3ad_autofps_update(&afps, true, 16580000ULL, 6.75f, fll60, lns, false));
	assert(!cam3ad_autofps_update(&afps, true, 16580000ULL, 6.75f, fll60, lns, false));
	assert(cam3ad_autofps_update(&afps, true, 16580000ULL, 6.75f, fll60, lns, false));
	/* Hysteresis band (EV = 16.58ms * 2.8x = 33.25ms * 1.4x) MUST stay in 30fps without flicker */
	for (int i = 0; i < 20; i++) {
		assert(cam3ad_autofps_update(&afps, true, 33160000ULL, 1.40f, fll60, lns, false));
	}
	/* Bright recovery (EV < 16.58ms * 2.20x): requires 12 sustained ticks before returning to 60fps */
	for (int i = 0; i < 11; i++) {
		assert(cam3ad_autofps_update(&afps, true, 16580000ULL, 1.80f, fll60, lns, false));
	}
	assert(!cam3ad_autofps_update(&afps, true, 16580000ULL, 1.80f, fll60, lns, false));
	/* Immediate cold-start indoor entry */
	assert(cam3ad_autofps_update(&afps, true, 16580000ULL, 6.75f, fll60, lns, true));
	/* Disabled (locked HFR video) forces 60fps */
	assert(!cam3ad_autofps_update(&afps, false, 16580000ULL, 6.75f, fll60, lns, true));

	/* EV-preserving exposure remap (16.58ms * 6.75x -> ~33.28ms * ~3.36x = T400!) */
	struct redwood_camera_frame f4060;
	memset(&f4060, 0, sizeof(f4060));
	f4060.sensor = 1u;
	f4060.line_ns = lns;
	f4060.frame_lines_min = fll60;
	f4060.frame_lines_max = 65534u;
	f4060.margin = 16u;
	f4060.gain_unity = 256u;
	f4060.gain_max = 16320u;
	f4060.exposure_lines = 3112u;
	f4060.gain = 1728u;
	f4060.frame_lines = fll60;

	uint64_t r_exp = 16580000ULL;
	float r_gain = 6.75f;
	double orig_ev = (double)r_exp * (double)r_gain;
	assert(cam3ad_autofps_remap_exposure(true, &f4060, fll60 * 2u, &r_exp, &r_gain));
	assert(r_exp >= 33000000ULL && r_exp <= 33300000ULL);
	assert(r_gain >= 3.30f && r_gain <= 3.45f); /* halved into T400! */
	assert(fabs((double)r_exp * (double)r_gain - orig_ev) / orig_ev < 0.001);

	/* Quantize 30fps -> 60fps VTS contraction MUST return true so sensor actually returns to 60fps! */
	f4060.exposure_lines = 3112u;
	f4060.gain = 512u;
	f4060.frame_lines = fll60 * 2u; /* currently 30fps VTS=6256 */
	uint32_t ql = 0u, qg = 0u, qv = 0u;
	float qd = 0.0f;
	assert(cam3ad_quantize_exposure((uint64_t)3112u * lns, 2.0f, 1.0f, &f4060, fll60, &ql, &qg, &qv, &qd));
	assert(qv == 0u); /* kernel restores fll_min=3128 (60fps) */

	/* 2b. Front UDC OV16A1Q Smart Auto-FPS (30fps bright <-> 15fps dim with hysteresis + EV remap + dg<=4x) */
	cam3ad_autofps_state_t fafps;
	memset(&fafps, 0, sizeof(fafps));
	const uint32_t fll_f30 = 3920u, lns_f = 8522u;
	const uint64_t f30_max_ns = (uint64_t)(fll_f30 - 16u) * (uint64_t)lns_f; /* 33.27ms */
	/* Bright / normal room stays 30fps */
	for (int i = 0; i < 10; i++) {
		assert(!cam3ad_autofps_front_update(&fafps, true, 15000000ULL, 4.0f, fll_f30, lns_f, false));
		assert(!cam3ad_autofps_front_update(&fafps, true, f30_max_ns, 10.0f, fll_f30, lns_f, false));
	}
	/* Dim room (ET=33.27ms, tot_g=46.5x): enters 15fps on tick 3 */
	assert(!cam3ad_autofps_front_update(&fafps, true, f30_max_ns, 46.5f, fll_f30, lns_f, false));
	assert(!cam3ad_autofps_front_update(&fafps, true, f30_max_ns, 46.5f, fll_f30, lns_f, false));
	assert(cam3ad_autofps_front_update(&fafps, true, f30_max_ns, 46.5f, fll_f30, lns_f, false));
	/* Hysteresis band (EV = 66.54ms * 5.0x = 33.27ms * 10.0x, between 8x and 12x) stays 15fps */
	for (int i = 0; i < 20; i++) {
		assert(cam3ad_autofps_front_update(&fafps, true, f30_max_ns * 2ULL, 5.0f, fll_f30, lns_f, false));
	}
	/* Bright recovery (EV = 33.27ms * 6.0x < 33.27ms * 8.0x): exits after 12 sustained ticks */
	for (int i = 0; i < 11; i++) {
		assert(cam3ad_autofps_front_update(&fafps, true, f30_max_ns, 6.0f, fll_f30, lns_f, false));
	}
	assert(!cam3ad_autofps_front_update(&fafps, true, f30_max_ns, 6.0f, fll_f30, lns_f, false));
	/* Immediate cold-start dim entry + disabled video-recording reset */
	assert(cam3ad_autofps_front_update(&fafps, true, f30_max_ns, 46.5f, fll_f30, lns_f, true));
	assert(!cam3ad_autofps_front_update(&fafps, false, f30_max_ns, 46.5f, fll_f30, lns_f, true));

	/* EV-preserving front remap: 33.27ms * (15.5 * 3.0 = 46.5x) -> 66.54ms * 23.25x -> ana=15.5x, dg=1.50x */
	struct redwood_camera_frame ff2;
	memset(&ff2, 0, sizeof(ff2));
	ff2.sensor = 2u;
	ff2.line_ns = lns_f;
	ff2.frame_lines_min = fll_f30;
	ff2.frame_lines_max = 65534u;
	ff2.margin = 16u;
	ff2.gain_unity = 256u;
	ff2.gain_max = 3968u;
	ff2.exposure_lines = 3904u;
	ff2.gain = 3968u;
	ff2.frame_lines = fll_f30;
	uint64_t fr_exp = f30_max_ns;
	float fr_tot_g = 46.5f;
	double fr_orig_ev = (double)fr_exp * (double)fr_tot_g;
	assert(cam3ad_autofps_remap_exposure(true, &ff2, fll_f30 * 2u, &fr_exp, &fr_tot_g));
	assert(fabs((double)fr_exp * (double)fr_tot_g - fr_orig_ev) / fr_orig_ev < 0.002);
	assert(cam3ad_quantize_exposure(fr_exp, fr_tot_g, 1.0f, &ff2, fll_f30 * 2u, &ql, &qg, &qv, &qd));
	assert(ql >= 7800u && ql <= 7824u && qv == ql + 16u);
	assert(qg == 3968u && fabsf(qd - 1.50f) < 0.03f);

	/* 3. Warm-start exposure conversion (same mode + cross-mode EV preservation) */
	uint32_t wl = 0u, wg = 0u, wv = 0u;
	assert(cam3ad_warm_convert_exposure(33250000ULL, 3.375f, 33363248ULL,
	    5333u, 3128u, 65534u, 6256u, 16u, 256u, 16320u, &wl, &wg, &wv));
	assert(wl >= 6230u && wl <= 6240u && wv == 6256u);
	assert(wg >= 860u && wg <= 870u);

	/* Cross-mode: 33.25ms@3.375x -> locked 4K60 (line_ns=3160, fll_min=5274) preserves EV via 2x gain */
	assert(cam3ad_warm_convert_exposure(33250000ULL, 3.375f, 33363248ULL,
	    3160u, 5274u, 65534u, 5274u, 16u, 256u, 16320u, &wl, &wg, &wv));
	assert(wl == 5258u && wv == 5274u);
	double ev_in = 33250000.0 * 3.375;
	double ev_out = (double)wl * 3160.0 * ((double)wg / 256.0);
	assert(fabs(ev_out - ev_in) / ev_in < 0.005);
	assert(!cam3ad_warm_convert_exposure(0ULL, 1.0f, 0ULL, 5333u, 3128u, 65534u, 6256u, 16u, 256u, 16320u, &wl, &wg, &wv));

	/* 4. Preview tone WYSIWYG cap at 1.80f (raw isp.drc telemetry preserved at 2.40f) */
	struct isp isp18, isp24;
	isp_init(&isp18);
	isp_init(&isp24);
	isp_set_drc_direct(&isp18, 1.80f);
	isp_set_drc_direct(&isp24, 2.40f);
	assert(fabsf(isp24.drc - 2.40f) < 1e-6f);
	assert(memcmp(isp18.gamma, isp24.gamma, sizeof(isp18.gamma)) == 0);

	printf("  [PASS] v12 __cxa_guard (8-thread contention+abort+recursion) + Auto-FPS + warm-start + WYSIWYG tone\n");
}

int
main(int argc, char **argv)
{
	printf("=== Host ASan+UBSan Suite: cam3ad N0 mc_tfe980 Stats + N1a HWLIQ + 3A Client ===\n");
	assert(sizeof(cam3ad_bg_cell_t) == 20u);
	assert(sizeof(cam3ad_msg_hdr_t) == 16u);
	test_awbbg_rggb_and_saturation();
	test_bhist_extraction_and_remap();
	test_mc_tfe980_n0_lsc_and_dual_threshold();
	test_bhist_slot_abi_and_drc_direct();
	test_exposure_quantization();
	test_hwliq_abi_fp128_and_triggers();
	test_v12_cxa_guard_autofps_and_warmstart();
	test_cc14_tuned_parser_and_eval(argc >= 2 ? argv[1] : "");
	printf("TEST_CAM3AD_T151_HOST_PASS\n");
	return 0;
}
'''


def main() -> int:
    repo = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
    cc = os.environ.get("HOST_CC", "clang")
    with tempfile.TemporaryDirectory(prefix="cam3ad_host_") as td:
        stub_sys = Path(td) / "sys"
        stub_sys.mkdir()
        (stub_sys / "ioccom.h").write_text(
            "#ifndef _SYS_IOCCOM_H_\n#define _SYS_IOCCOM_H_\n"
            "#define _IO(g,n) ((unsigned long)(((g)<<8)|(n)))\n"
            "#define _IOR(g,n,t) _IO(g,n)\n#define _IOW(g,n,t) _IO(g,n)\n#define _IOWR(g,n,t) _IO(g,n)\n"
            "#endif\n",
            encoding="utf-8",
        )
        src = Path(td) / "test_cam3ad_host.c"
        exe = Path(td) / "test_cam3ad_host"
        src.write_text(TEST_C, encoding="utf-8")
        cmd = [
            cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-DCAM3AD_HWLIQ_HOST_TEST",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-I{td}",
            f"-I{repo / 'patches/xnu-12377/added/bsd/sys'}",
            f"-I{repo / 'userland'}",
            str(src),
            str(repo / "userland/cam3ad_client.c"),
            str(repo / "userland/cam3ad/cam3ad_ccm.c"),
            str(repo / "userland/cam3ad/cam3ad_hwliq.c"),
            str(repo / "userland/camera_isp.c"),
            "-lpthread",
            "-lm",
            "-o", str(exe),
        ]
        subprocess.run(cmd, check=True)
        run_args = [str(exe)]
        tuned_bin = os.environ.get("CAM3AD_TUNED_BIN", "")
        if tuned_bin:
            run_args.append(tuned_bin)
        subprocess.run(run_args, check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
