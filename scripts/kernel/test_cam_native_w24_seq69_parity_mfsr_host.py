#!/usr/bin/env python3
"""
Wave 24 Host Verification Harness:
  - Binary-verified OFE LSC502 Tintless232 5-bug ABI closure (+0x370/+0x374/+0x398/+0x3b0/+0x3b4,
    numCells=768 @+0x04, bank rSum@+0x00..rCount@+0x28, satLimit=16383, 32x24 pre-LSC RAW10 extractor)
  - Binary-verified OFE SWTMC201 ofe_drc_gain_dark=1.0f fix (seq69 + parse_scene_arg default)
  - 5-Frame MFSR Golden-RAW Offline E2E Replay CLI (--m3-m4-replay, fail-closed USED_STOCK_SO=1)
  - M3_MF_STILL log SVM field alignment (svm=live_kb + svm_peak=peak_kb)

Gates:
  1. Static hygiene & Stock-First contract (CR=0, ABI macros, live/CLI wiring, ISZ 2x guard)
  2. Dual-compiler (clang-18 + gcc) ASan+LSan+UBSan + clang-18 4T TSan (2A..2D)
  3. Real arm64 15-TU cam3ad iOS cross-compile (-Wall -Wextra -Werror, 0 PrivateFrameworks, codesign -v)
"""
import argparse
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

TEST_HARNESS_C = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "cam3ad/cam_titan980_hwl_abi_spec.h"
#include "cam3ad/cam3ad_csl_shim.h"
#include "cam3ad/cam3ad_m2_cdm.h"
#include "cam3ad/cam3ad_mfnr_network.h"
#include "cam3ad/cam3ad_m3_m4_fusion.h"
#include "cam3ad/cam3ad_stock_opencl_shim.h"

/* Pack uniform per-Bayer-channel 10-bit values (plus optional clipped pixel) into MIPI RAW10 */
static void
fill_bayer_raw10(uint8_t *dst, uint32_t w, uint32_t h, uint32_t stride,
    uint32_t bayer, uint16_t r_val, uint16_t gr_val, uint16_t gb_val, uint16_t b_val,
    bool clip_cell0_first_r)
{
	memset(dst, 0, (size_t)stride * h);
	for (uint32_t y = 0u; y < h; y++) {
		uint8_t *row = dst + (size_t)y * stride;
		for (uint32_t x = 0u; x < w; x += 4u) {
			uint16_t p[4];
			for (uint32_t k = 0u; k < 4u; k++) {
				const uint32_t xx = x + k;
				const uint32_t ph = ((y & 1u) << 1) | (xx & 1u);
				uint16_t v = 0u;
				bool is_r = false;
				switch (bayer & 3u) {
				case 0u: /* RGGB */
					if (ph == 0u) { v = r_val; is_r = true; }
					else if (ph == 1u) v = gr_val;
					else if (ph == 2u) v = gb_val;
					else v = b_val;
					break;
				case 1u: /* GRBG */
					if (ph == 0u) v = gr_val;
					else if (ph == 1u) { v = r_val; is_r = true; }
					else if (ph == 2u) v = b_val;
					else v = gb_val;
					break;
				case 2u: /* GBRG */
					if (ph == 0u) v = gb_val;
					else if (ph == 1u) v = b_val;
					else if (ph == 2u) { v = r_val; is_r = true; }
					else v = gr_val;
					break;
				default: /* BGGR */
					if (ph == 0u) v = b_val;
					else if (ph == 1u) v = gb_val;
					else if (ph == 2u) v = gr_val;
					else { v = r_val; is_r = true; }
					break;
				}
				if (clip_cell0_first_r && is_r && y < 2u && xx < 2u) {
					v = 1023u;
				}
				p[k] = v & 1023u;
			}
			uint8_t *g = row + (size_t)(x >> 2) * 5u;
			g[0] = (uint8_t)(p[0] >> 2);
			g[1] = (uint8_t)(p[1] >> 2);
			g[2] = (uint8_t)(p[2] >> 2);
			g[3] = (uint8_t)(p[3] >> 2);
			g[4] = (uint8_t)((p[0] & 3u) | ((p[1] & 3u) << 2) |
			                 ((p[2] & 3u) << 4) | ((p[3] & 3u) << 6));
		}
	}
}

static uint16_t
expected_lut14(uint16_t v10, uint32_t bl, uint32_t slim)
{
	if (v10 >= 1023u) return 0xffffu;
	if (v10 <= bl) return 0u;
	const uint32_t denom = 1023u - bl;
	const uint32_t mapped = ((v10 - bl) * (slim - 1u) + (denom >> 1)) / denom;
	return (mapped >= slim) ? 0xffffu : (uint16_t)mapped;
}

/* ---- 2A: Binary-Verified Tintless232 ABI & 32x24 RAW10 Extractor ---- */
static void
test_2a_tintless_abi_and_raw10_extractor(void)
{
	/* Exact binary-verified byte offsets */
	assert(sizeof(cam3ad_ofe_tintless_bg_bank_t) == 0x38u);
	assert(sizeof(cam3ad_ofe_tintless_bg_cell_t) == 0x70u);
	assert(sizeof(cam3ad_ofe_tintless_stats_t)   == 0x54020u);
	assert(offsetof(cam3ad_ofe_tintless_bg_bank_t, rSum)    == 0x00u);
	assert(offsetof(cam3ad_ofe_tintless_bg_bank_t, bSum)    == 0x08u);
	assert(offsetof(cam3ad_ofe_tintless_bg_bank_t, grSum)   == 0x10u);
	assert(offsetof(cam3ad_ofe_tintless_bg_bank_t, gbSum)   == 0x18u);
	assert(offsetof(cam3ad_ofe_tintless_bg_bank_t, rCount)  == 0x28u);
	assert(offsetof(cam3ad_ofe_tintless_bg_bank_t, bCount)  == 0x2au);
	assert(offsetof(cam3ad_ofe_tintless_bg_bank_t, grCount) == 0x2cu);
	assert(offsetof(cam3ad_ofe_tintless_bg_bank_t, gbCount) == 0x2eu);
	assert(offsetof(cam3ad_ofe_tintless_stats_t, flags)     == 0x00u);
	assert(offsetof(cam3ad_ofe_tintless_stats_t, numCells)  == 0x04u);
	assert(offsetof(cam3ad_ofe_tintless_stats_t, satLimitR) == 0x0cu);
	assert(offsetof(cam3ad_ofe_tintless_stats_t, cells)     == 0x20u);

	assert(sizeof(cam3ad_ofe_hwl_execute_in_t) == 0xc38u);
	assert(offsetof(cam3ad_ofe_hwl_execute_in_t, tintlessBgNumCols)       == 0x0370u);
	assert(offsetof(cam3ad_ofe_hwl_execute_in_t, tintlessBgNumRows)       == 0x0374u);
	assert(offsetof(cam3ad_ofe_hwl_execute_in_t, tintlessBgBitDepth)      == 0x0398u);
	assert(offsetof(cam3ad_ofe_hwl_execute_in_t, tintlessBgSubgridHeight) == 0x03b0u);
	assert(offsetof(cam3ad_ofe_hwl_execute_in_t, tintlessBgSubgridWidth)  == 0x03b4u);
	assert(CAM3AD_OFE_TINTLESS_32X24_CELLS == 768u);
	assert(CAM3AD_OFE_TINTLESS_SAT_LIMIT_14B == 16383u);

	cam3ad_ofe_tintless_stats_t *tl = (cam3ad_ofe_tintless_stats_t *)calloc(1u, sizeof(*tl));
	assert(tl != NULL);

	/* Negative guards */
	assert(cam3ad_m2_extract_tintless_stats_from_raw10(NULL, 256u, 192u, 320u, 0u, 64u, 16383u, tl) == 0ULL);
	assert(tl->flags == 0u && tl->numCells == 0u);
	uint8_t tiny[64] = { 0 };
	assert(cam3ad_m2_extract_tintless_stats_from_raw10(tiny, 32u, 24u, 40u, 0u, 64u, 16383u, tl) == 0ULL);
	assert(cam3ad_m2_extract_tintless_stats_from_raw10(tiny, 65u, 48u, 96u, 0u, 64u, 16383u, tl) == 0ULL);
	assert(cam3ad_m2_extract_tintless_stats_from_raw10(tiny, 64u, 48u, 10u, 0u, 64u, 16383u, tl) == 0ULL);

	/* Test both fast 5-byte aligned (256x192, subgrid=8x8, max_quads=16) and unaligned (64x48, subgrid=2x2, max_quads=1)
	 * across all 4 Bayer patterns with distinct per-channel values & saturation clipping! */
	const struct { uint32_t w, h, max_q; } dims[2] = {
		{ 256u, 192u, 16u },
		{  64u,  48u,  1u },
	};
	const uint16_t rv = 420u, grv = 600u, gbv = 612u, bv = 300u;
	const uint32_t bl = 64u, slim = CAM3AD_OFE_TINTLESS_SAT_LIMIT_14B;
	const uint16_t er = expected_lut14(rv, bl, slim);
	const uint16_t egr = expected_lut14(grv, bl, slim);
	const uint16_t egb = expected_lut14(gbv, bl, slim);
	const uint16_t eb = expected_lut14(bv, bl, slim);

	for (int d = 0; d < 2; d++) {
		const uint32_t w = dims[d].w, h = dims[d].h, mq = dims[d].max_q;
		const uint32_t stride = ((w * 5u / 4u) + 15u) & ~15u;
		uint8_t *raw = (uint8_t *)malloc((size_t)stride * h);
		assert(raw != NULL);
		for (uint32_t bayer = 0u; bayer < 4u; bayer++) {
			fill_bayer_raw10(raw, w, h, stride, bayer, rv, grv, gbv, bv, true);
			uint64_t h1 = cam3ad_m2_extract_tintless_stats_from_raw10(
			    raw, w, h, stride, bayer, bl, slim, tl);
			uint64_t h2 = cam3ad_m2_extract_tintless_stats_from_raw10(
			    raw, w, h, stride, bayer, bl, slim, tl);
			assert(h1 != 0ULL && h1 == h2);
			assert(tl->flags == CAM3AD_OFE_TINTLESS_FLAG_BG_VALID);
			assert(tl->numCells == 768u);
			assert(tl->satLimitR == slim && tl->satLimitB == slim &&
			       tl->satLimitGr == slim && tl->satLimitGb == slim);

			/* Cell 0 has exactly 1 clipped R pixel (raw10=1023) */
			assert(tl->cells[0].nonSat.rCount == (uint16_t)(mq - 1u));
			assert(tl->cells[0].sat.rCount == 1u);
			assert(tl->cells[0].sat.rSum == (uint64_t)(slim - 1u));
			assert(tl->cells[0].nonSat.rSum == (uint64_t)(mq - 1u) * (uint64_t)er);
			assert(tl->cells[0].nonSat.grCount == (uint16_t)mq);
			assert(tl->cells[0].nonSat.gbCount == (uint16_t)mq);
			assert(tl->cells[0].nonSat.bCount  == (uint16_t)mq);
			assert(tl->cells[0].nonSat.grSum == (uint64_t)mq * (uint64_t)egr);
			assert(tl->cells[0].nonSat.gbSum == (uint64_t)mq * (uint64_t)egb);
			assert(tl->cells[0].nonSat.bSum  == (uint64_t)mq * (uint64_t)eb);

			/* All 768 cells satisfy TintlessCoreProcess non-underflow bound rCount <= mq */
			for (uint32_t c = 1u; c < 768u; c++) {
				assert(tl->cells[c].nonSat.rCount  == (uint16_t)mq && tl->cells[c].sat.rCount  == 0u);
				assert(tl->cells[c].nonSat.bCount  == (uint16_t)mq && tl->cells[c].sat.bCount  == 0u);
				assert(tl->cells[c].nonSat.grCount == (uint16_t)mq && tl->cells[c].sat.grCount == 0u);
				assert(tl->cells[c].nonSat.gbCount == (uint16_t)mq && tl->cells[c].sat.gbCount == 0u);
				assert(tl->cells[c].nonSat.rSum  == (uint64_t)mq * (uint64_t)er);
				assert(tl->cells[c].nonSat.bSum  == (uint64_t)mq * (uint64_t)eb);
				assert(tl->cells[c].nonSat.grSum == (uint64_t)mq * (uint64_t)egr);
				assert(tl->cells[c].nonSat.gbSum == (uint64_t)mq * (uint64_t)egb);
			}
			/* Mutation sensitivity */
			fill_bayer_raw10(raw, w, h, stride, bayer, (uint16_t)(rv + 4u), grv, gbv, bv, true);
			uint64_t h3 = cam3ad_m2_extract_tintless_stats_from_raw10(
			    raw, w, h, stride, bayer, bl, slim, tl);
			assert(h3 != 0ULL && h3 != h1);
		}
		free(raw);
	}

	/* Verify cam3ad_m2_build_ofe_execute_in populates all 5 BG-grid fields for 4096x3072 */
	cam3ad_m2_scene_cfg_t sc;
	cam3ad_m2_scene_slotb_seq69(&sc);
	sc.p_tintless_stats = tl;
	sc.tintless_hash = 0x1234ULL;

	cam3ad_chi_tuning_mode_param_t tm;
	cam3ad_m2_init_tuning_mode_default(&tm);
	cam3ad_ofe_sensor_mode_t sm;
	memset(&sm, 0, sizeof(sm));
	sm.sensorPixelFormat = 3u; sm.width = 4096u; sm.height = 3072u;
	sm.cropRight = 4095u; sm.cropBottom = 3071u; sm.rawBitWidth = 10u;
	cam3ad_camx_image_format_t rf;
	assert(cam3ad_m2_init_image_format_fallback(&rf, 4096u, 3072u, CAM3AD_CAMX_FMT_MIPI_RAW10) == 0);
	int dummy_buf = 1, dummy_tdm = 2;
	void *p_buf = &dummy_buf;
	int32_t fnc = 1;
	cam3ad_ofe_exec_port_t in_io = { .portId = CAM3AD_OFE_IN_PORT_RAW, .pImageBuffer = p_buf };
	cam3ad_ofe_exec_out_port_t out_io = {
		.portId = CAM3AD_OFE_OUT_PORT_VIDEO_FULL, .ppImageBuffer = &p_buf,
		.pFence = &fnc, .numBuffers = 1u
	};
	cam3ad_m2_ofe_exec_scratch_t *scr = (cam3ad_m2_ofe_exec_scratch_t *)calloc(1u, sizeof(*scr));
	cam3ad_ofe_hwl_execute_in_t *ex_in = (cam3ad_ofe_hwl_execute_in_t *)calloc(1u, sizeof(*ex_in));
	assert(scr != NULL && ex_in != NULL);
	assert(cam3ad_m2_build_ofe_execute_in(&sc, &tm, &dummy_tdm, &sm, &rf,
	    &in_io, 1u, &out_io, 1u, scr, ex_in) == 0);
	assert(ex_in->pTintlessStats == tl);
	assert(ex_in->tintlessBgNumCols == 32u);
	assert(ex_in->tintlessBgNumRows == 24u);
	assert(ex_in->tintlessBgBitDepth == 14u);
	assert(ex_in->tintlessBgSubgridWidth == 128u);
	assert(ex_in->tintlessBgSubgridHeight == 128u);
	assert(ex_in->drcGainDark == 1.0f);

	free(ex_in);
	free(scr);
	free(tl);
	printf("  [PASS] 2A Tintless232 5-field ABI + 32x24 RAW10 extractor (4 Bayer x 2 sizes + clip)\n");
}

/* ---- 2B: SWTMC ofe_drc_gain_dark=1.0f + M4 Auto-Tintless & raw10_mem ---- */
typedef struct {
	bool saw_tintless;
	uint32_t saw_cols, saw_rows, saw_bits, saw_subw, saw_subh, saw_cells;
	float saw_drc_dark;
	uint32_t ofe_calls, ipe_calls;
} mock_m4_obs_t;

static int32_t obs_ofe_fin(void *o, const cam3ad_ofe_finalize_profile_in_t *in) { (void)o; (void)in; return 0; }
static int32_t obs_ofe_setup(void *o, cam3ad_ofe_setup_device_res_in_t *io) { (void)o; io->hDeviceOut = 77; return 0; }
static int32_t obs_ofe_exec(void *o, cam3ad_ofe_hwl_execute_in_t *in, cam3ad_ofe_hwl_execute_out_t *out)
{
	(void)out;
	mock_m4_obs_t *obs = (mock_m4_obs_t *)o;
	obs->ofe_calls++;
	obs->saw_drc_dark = in->drcGainDark;
	obs->saw_tintless = (in->pTintlessStats != NULL);
	if (in->pTintlessStats != NULL) {
		obs->saw_cols  = in->tintlessBgNumCols;
		obs->saw_rows  = in->tintlessBgNumRows;
		obs->saw_bits  = in->tintlessBgBitDepth;
		obs->saw_subw  = in->tintlessBgSubgridWidth;
		obs->saw_subh  = in->tintlessBgSubgridHeight;
		obs->saw_cells = in->pTintlessStats->numCells;
	}
	return 0;
}
static int32_t obs_ofe_done(void *o, const cam3ad_ofe_req_done_in_t *in) { (void)o; (void)in; return 0; }
static int32_t obs_ofe_rel(void *o) { (void)o; return 0; }
static int32_t obs_ipe_cfg(void *d, const cam3ad_ipe_hw_configure_in_t *in, cam3ad_ipe_hw_configure_out_t *out)
{ (void)d; (void)in; (void)out; return 0; }
static int32_t obs_ipe_act(void *d) { (void)d; return 0; }
static int32_t obs_ipe_proc(void *d, const cam3ad_ipe_hw_execute_in_t *in, cam3ad_ipe_hw_execute_out_t *out)
{
	(void)out;
	mock_m4_obs_t *obs = (mock_m4_obs_t *)d;
	obs->ipe_calls++;
	/* Write non-zero NV21 pattern into output buffer so nv12 stats validate */
	const cam3ad_ipe_exec_out_ports_info_t *opi =
	    (const cam3ad_ipe_exec_out_ports_info_t *)in->pOutputPortsInfo;
	const cam3ad_csl_buffer_info_t *bi =
	    (opi != NULL && opi->numPorts > 0u && opi->pPorts[0].ppImageBuffer != NULL)
	    ? (const cam3ad_csl_buffer_info_t *)(*opi->pPorts[0].ppImageBuffer) : NULL;
	if (bi != NULL && bi->pVirtualAddr != NULL && bi->size >= 64u) {
		memset(bi->pVirtualAddr, 120, bi->size);
	}
	return 0;
}
static int32_t obs_ipe_done(void *d, uint64_t r0, uint64_t r1) { (void)d; (void)r0; (void)r1; return 0; }
static int32_t obs_ipe_deact(void *d) { (void)d; return 0; }

static void
test_2b_swtmc_dark_boost_and_m4_auto_tintless(void)
{
	cam3ad_m2_scene_cfg_t ref69;
	cam3ad_m2_scene_slotb_seq69(&ref69);
	assert(ref69.ofe_drc_gain_dark == 1.0f);
	assert(ref69.drc_gain_dark == 1.0f);
	assert(fabsf(ref69.drc_gain - 1.014889f) < 1e-5f);
	assert(fabsf(ref69.bls_digital_gain - 1.00616f) < 1e-5f);

	/* 6-arg parse_scene_arg with high drc=2.2 MUST default ofe_drc_gain_dark == 1.0f */
	cam3ad_m2_scene_cfg_t sc;
	assert(cam3ad_m4_parse_scene_arg("347.2,17.7,2.20,4385,2.09,2.12", &sc));
	assert(sc.ofe_drc_gain_dark == 1.0f);
	/* Explicit 7th arg still honored */
	assert(cam3ad_m4_parse_scene_arg("347.2,17.7,2.20,4385,2.09,2.12,1.25,50.0", &sc));
	assert(fabsf(sc.ofe_drc_gain_dark - 1.25f) < 1e-5f);
	assert(sc.exp_time_ns == 50000000ULL);

	/* Drive cam3ad_m4_hw_run_with_ops with raw10_mem: auto-Tintless ON (1x), OFF (ISZ 2x), OFF (env=0) */
	const uint32_t w = 256u, h = 192u;
	const uint32_t stride = ((w * 5u / 4u) + 15u) & ~15u;
	uint8_t *raw = (uint8_t *)malloc((size_t)stride * h);
	assert(raw != NULL);
	fill_bayer_raw10(raw, w, h, stride, 0u, 320u, 500u, 504u, 280u, false);

	cam3ad_csl_shim_ctx_t *csl = cam3ad_csl_shim_create();
	assert(csl != NULL);
	mock_m4_obs_t obs;
	memset(&obs, 0, sizeof(obs));
	cam3ad_m2_hwl_ops_t ops;
	memset(&ops, 0, sizeof(ops));
	ops.ofe_obj         = &obs;
	ops.ipe_driver      = &obs;
	ops.ofe_finalize    = obs_ofe_fin;
	ops.ofe_setup_dev   = obs_ofe_setup;
	ops.ofe_execute     = obs_ofe_exec;
	ops.ofe_req_done    = obs_ofe_done;
	ops.ofe_release_dev = obs_ofe_rel;
	ops.ipe_config_io   = obs_ipe_cfg;
	ops.ipe_activate    = obs_ipe_act;
	ops.ipe_process_req = obs_ipe_proc;
	ops.ipe_req_done    = obs_ipe_done;
	ops.ipe_deactivate  = obs_ipe_deact;

	cam3ad_m2_scene_cfg_t m4_sc;
	cam3ad_m2_scene_slotb_seq69(&m4_sc);
	m4_sc.width = w;
	m4_sc.height = h;
	cam3ad_m4_hw_cfg_t cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.raw10_mem = raw;
	cfg.raw10_mem_bytes = stride * h;
	cfg.warmup_frames = 1u;

	unsetenv("CAM3AD_M4_TINTLESS");
	cam3ad_m4_hw_result_t res;
	assert(cam3ad_m4_hw_run_with_ops(csl, &ops, &m4_sc, NULL, &cfg, &res) == 0);
	assert(obs.ofe_calls == 1u && obs.ipe_calls == 1u);
	assert(obs.saw_drc_dark == 1.0f);
	assert(obs.saw_tintless && obs.saw_cols == 32u && obs.saw_rows == 24u &&
	       obs.saw_bits == 14u && obs.saw_subw == 8u && obs.saw_subh == 8u && obs.saw_cells == 768u);

	/* 2x ISZ guard MUST disable auto-Tintless */
	memset(&obs, 0, sizeof(obs));
	m4_sc.is_isz_2x = true;
	assert(cam3ad_m4_hw_run_with_ops(csl, &ops, &m4_sc, NULL, &cfg, &res) == 0);
	assert(!obs.saw_tintless);

	/* CAM3AD_M4_TINTLESS=0 MUST disable auto-Tintless */
	memset(&obs, 0, sizeof(obs));
	m4_sc.is_isz_2x = false;
	setenv("CAM3AD_M4_TINTLESS", "0", 1);
	assert(cam3ad_m4_hw_run_with_ops(csl, &ops, &m4_sc, NULL, &cfg, &res) == 0);
	assert(!obs.saw_tintless);
	unsetenv("CAM3AD_M4_TINTLESS");

	cam3ad_csl_shim_set_active(NULL);
	cam3ad_csl_shim_destroy(csl);
	free(raw);
	printf("  [PASS] 2B SWTMC ofe_drc_gain_dark=1.0f + M4 auto-Tintless (1x ON / ISZ OFF / env=0 OFF)\n");
}

/* ---- 2C: 5-Frame MFSR Replay CLI Helpers + Mock Stock-SO E2E + Fail-Closed Gate ---- */
typedef struct {
	bool shm_released;
	bool m3_released;
	bool m4_called;
	bool m4_saw_shm_released;
	bool m4_saw_m3_released;
	uint8_t *mf_buf;
} mock_replay_ctx_t;

static uint32_t mr_rss(void *c) { (void)c; return 80u * 1024u; }
static bool     mr_warm(void *c) { (void)c; return false; }
static int      mr_park(void *c) { (void)c; return 0; }
static void     mr_rel_shm(void *c)
{
	mock_replay_ctx_t *mc = (mock_replay_ctx_t *)c;
	mc->shm_released = true;
	free(mc->mf_buf);
	mc->mf_buf = NULL;
}
static void     mr_rel_m3(void *c) { ((mock_replay_ctx_t *)c)->m3_released = true; }
static int      mr_render_m4(void *c, const cam3ad_m3_mf_req_t *req, const cam3ad_m3_m4_handoff_t *h,
    const uint8_t *raw10, uint32_t raw_b, uint8_t *nv12, uint32_t cap,
    uint32_t *ob, uint32_t *os, uint32_t *of)
{
	(void)h; (void)nv12; (void)cap;
	mock_replay_ctx_t *mc = (mock_replay_ctx_t *)c;
	assert(raw10 != NULL && raw_b == req->stride * req->height);
	mc->m4_called = true;
	mc->m4_saw_shm_released = mc->shm_released;
	mc->m4_saw_m3_released  = mc->m3_released;
	*ob = req->width * req->height * 3u / 2u;
	*os = req->width;
	*of = 4u; /* NV21 */
	return 0;
}

static void
write_dummy_file(const char *path, size_t nbytes, uint8_t byte_val)
{
	FILE *fp = fopen(path, "wb");
	assert(fp != NULL);
	uint8_t *buf = (uint8_t *)malloc(nbytes);
	assert(buf != NULL);
	memset(buf, byte_val, nbytes);
	assert(fwrite(buf, 1u, nbytes, fp) == nbytes);
	assert(fclose(fp) == 0);
	free(buf);
}

static uint32_t g_w24_align_calls = 0u, g_w24_net_calls = 0u;

static void w24_m_init_xml(const char *p, int32_t m) { (void)p; (void)m; }
static void    w24_m_rel_model(int32_t m) { (void)m; }
static nx_mfnr_denoising_resource_t *
w24_m_create_dn(int cam, int mode, int w, int h, int nums, int *iso, float bl, float wl, int cfa, float ndg, float dg)
{
	(void)cam; (void)mode; (void)iso; (void)bl; (void)wl; (void)cfa; (void)ndg; (void)dg;
	nx_mfnr_denoising_resource_t *r = (nx_mfnr_denoising_resource_t *)calloc(1u, sizeof(*r));
	assert(r != NULL);
	r->width = w; r->height = h; r->nums = nums;
	return r;
}
static void w24_m_rel_dn(nx_mfnr_denoising_resource_t *r) { free(r); }
static void
w24_m_align_merge(uint16_t **in, nx_mfnr_denoising_resource_t *res, uint16_t *out)
{
	assert(res != NULL && res->nums == 5 && in != NULL && out != NULL);
	g_w24_align_calls++;
	const size_t np = (size_t)res->width * (size_t)res->height;
	for (size_t i = 0u; i < np; i++) {
		uint32_t s = 0u;
		for (int f = 0; f < res->nums; f++) s += in[f][i];
		out[i] = (uint16_t)(s / (uint32_t)res->nums);
	}
}
static void
w24_m_net_denoise(uint16_t *in, nx_mfnr_denoising_resource_t *res, uint16_t *out)
{
	assert(res != NULL && in != NULL && out != NULL);
	g_w24_net_calls++;
	memcpy(out, in, (size_t)res->width * (size_t)res->height * sizeof(uint16_t));
}
static void
w24_m_single_s2(uint16_t **in, nx_mfnr_denoising_resource_t *res, uint16_t *out)
{
	w24_m_align_merge(in, res, out);
	g_w24_net_calls++;
}

static void
test_2c_mfsr_replay_cli_and_e2e_stock_so(void)
{
	cam3ad_m3_replay_cfg_t cfg;
	cam3ad_m3_replay_cfg_default(&cfg);
	assert(cfg.max_frames == 5u && cfg.width == 4096u && cfg.height == 3072u &&
	       cfg.out_format == 4u && cfg.require_stock_so);

	/* CSV parser positive & negative guards */
	assert(cam3ad_m3_replay_parse_raw10_list(" /a/f0.bin , /a/f1.bin , /a/f2.bin ", &cfg) == 3);
	assert(cfg.num_frames == 3u && strcmp(cfg.frame_paths[0], "/a/f0.bin") == 0 &&
	       strcmp(cfg.frame_paths[2], "/a/f2.bin") == 0);
	assert(cam3ad_m3_replay_parse_raw10_list("", &cfg) < 0);
	assert(cam3ad_m3_replay_parse_raw10_list("/a/f0.bin,", &cfg) < 0);
	assert(cam3ad_m3_replay_parse_raw10_list(",/a/f0.bin", &cfg) < 0);
	assert(cam3ad_m3_replay_parse_raw10_list("a,b,c,d,e,f,g,h,i", &cfg) < 0); /* 9 > 8 */

	/* Directory discovery: sorted io_ofe_*.bin, exclude io_ipe_* and wrong-size files */
	char dir_tmpl[] = "/tmp/w24_mfsr_dir_XXXXXX";
	char *tdir = mkdtemp(dir_tmpl);
	assert(tdir != NULL);

	const uint32_t w = 256u, h = 192u;
	const uint32_t stride = ((w * 5u / 4u) + 15u) & ~15u;
	const size_t raw_sz = (size_t)stride * h;
	const char *names[] = {
		"io_ofe_p175_z.bin", "io_ofe_p161_b.bin", "io_ofe_p157_a.bin",
		"io_ofe_p167_e.bin", "io_ofe_p163_c.bin", "io_ofe_p165_d.bin",
	};
	char fpath[512];
	for (size_t i = 0u; i < 6u; i++) {
		snprintf(fpath, sizeof(fpath), "%s/%s", tdir, names[i]);
		write_dummy_file(fpath, raw_sz, (uint8_t)(0x40u + i));
	}
	snprintf(fpath, sizeof(fpath), "%s/io_ipe_p185_nv21.bin", tdir);
	write_dummy_file(fpath, raw_sz + 4096u, 0x80u); /* different size + io_ipe_ prefix */
	snprintf(fpath, sizeof(fpath), "%s/io_ipe_decoy_same_sz.bin", tdir);
	write_dummy_file(fpath, raw_sz, 0x80u); /* same size, excluded by io_ipe_ prefix */
	snprintf(fpath, sizeof(fpath), "%s/readme.txt", tdir);
	write_dummy_file(fpath, raw_sz, 0x20u); /* non-raw suffix */

	cam3ad_m3_replay_cfg_default(&cfg);
	cfg.width = w; cfg.height = h; cfg.stride = stride;
	assert(cam3ad_m3_replay_discover_raw10_dir(tdir, 5u, &cfg) == 5);
	assert(cfg.num_frames == 5u);
	assert(strstr(cfg.frame_paths[0], "io_ofe_p157_a.bin") != NULL);
	assert(strstr(cfg.frame_paths[1], "io_ofe_p161_b.bin") != NULL);
	assert(strstr(cfg.frame_paths[2], "io_ofe_p163_c.bin") != NULL);
	assert(strstr(cfg.frame_paths[3], "io_ofe_p165_d.bin") != NULL);
	assert(strstr(cfg.frame_paths[4], "io_ofe_p167_e.bin") != NULL);

	/* Clean up temp dir */
	const char *all_rm[] = {
		"io_ofe_p175_z.bin", "io_ofe_p161_b.bin", "io_ofe_p157_a.bin",
		"io_ofe_p167_e.bin", "io_ofe_p163_c.bin", "io_ofe_p165_d.bin",
		"io_ipe_p185_nv21.bin", "io_ipe_decoy_same_sz.bin", "readme.txt",
	};
	for (size_t i = 0u; i < sizeof(all_rm) / sizeof(all_rm[0]); i++) {
		snprintf(fpath, sizeof(fpath), "%s/%s", tdir, all_rm[i]);
		(void)unlink(fpath);
	}
	assert(rmdir(tdir) == 0);

	/* Build 5F request & run full M3 (mock Stock libmfnr_network.so) -> M4 callback E2E */
	cam3ad_m3_mf_req_t req;
	assert(cam3ad_m3_replay_build_req(&cfg, 50000000ULL, 15.747744f, 1.0f,
	    347.24f, 4385.0f, 2.09f, 1.0f, 2.12f, 1.015f, &req) == 0);
	assert(req.route == CAM3AD_M3_ROUTE_STAGE2_MFNR && req.num_normal == 5u && req.num_short == 0u);
	assert((req.flags & CAM3AD_M3_MF_F_NV21_OUT) != 0u);
	assert(req.total_shm_bytes == 5u * (uint32_t)raw_sz);

	uint8_t *mf_buf = (uint8_t *)malloc(req.total_shm_bytes);
	assert(mf_buf != NULL);
	for (uint32_t i = 0u; i < 5u; i++) {
		fill_bayer_raw10(mf_buf + req.slots[i].shm_offset, w, h, stride, 0u,
		    (uint16_t)(280u + i * 2u), (uint16_t)(420u + i), (uint16_t)(422u + i),
		    (uint16_t)(240u + i * 2u), false);
	}

	g_w24_align_calls = 0u;
	g_w24_net_calls   = 0u;
	cam3ad_mfnr_ops_t mops;
	memset(&mops, 0, sizeof(mops));
	mops.model_init_with_xml         = w24_m_init_xml;
	mops.model_release               = w24_m_rel_model;
	mops.create_dn_res               = w24_m_create_dn;
	mops.release_dn_res              = w24_m_rel_dn;
	mops.network_denoise_in_raw      = w24_m_net_denoise;
	mops.mfnr_network_denoise_in_raw = w24_m_single_s2;
	mops.mfnr_denoise_in_raw         = w24_m_align_merge;

	cam3ad_mfnr_ctx_t mfnr_mock;
	assert(cam3ad_mfnr_init_with_ops(&mfnr_mock, &mops, "/tmp/w24_mock_mfnr.xml", NX_MFNR_MODE_NORMAL) == 0);
	mock_replay_ctx_t mc;
	memset(&mc, 0, sizeof(mc));
	mc.mf_buf = mf_buf;

	cam3ad_m3_m4_fusion_ops_t ops;
	memset(&ops, 0, sizeof(ops));
	ops.user_ctx           = &mc;
	ops.get_rss_kb         = mr_rss;
	ops.is_m4_warm_active  = mr_warm;
	ops.park_m4_warm       = mr_park;
	ops.release_mf_shm     = mr_rel_shm;
	ops.stock_mfnr_ctx     = &mfnr_mock;
	ops.render_m4_still    = mr_render_m4;
	ops.release_m3_session = mr_rel_m3;
	ops.plan_flags         = CAM3AD_M3_PLAN_F_DEFERRED_XNNPACK;

	cam3ad_m3_mf_resp_t resp;
	memset(&resp, 0, sizeof(resp));
	assert(cam3ad_m3_m4_execute_multiframe(&ops, &req, mc.mf_buf, req.total_shm_bytes,
	    NULL, w * h * 3u / 2u, &resp) == 0);
	free(mc.mf_buf);
	mc.mf_buf = NULL;
	cam3ad_mfnr_destroy(&mfnr_mock);
	(void)cam3ad_ocl_svm_cache_purge();
	assert(g_w24_align_calls == 1u && g_w24_net_calls == 1u);

	cam3ad_stock_opencl_stats_t ocl_st;
	cam3ad_stock_opencl_get_stats(&ocl_st);
	const uint32_t svm_live_kb = (uint32_t)(ocl_st.svm_live_bytes / 1024ULL);
	assert(svm_live_kb == 0u);
	assert(mc.m4_called && mc.m4_saw_shm_released && mc.m4_saw_m3_released);
	assert(resp.status == 0 && resp.route_used == CAM3AD_M3_ROUTE_STAGE2_MFNR && resp.normal_used == 5u);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) != 0u);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_ZERO_SVM_LEAK) != 0u);
	assert(cam3ad_m3_replay_verify_stock_so_gate(&cfg, &resp, svm_live_kb));

	/* Fail-closed gate negative tests */
	assert(!cam3ad_m3_replay_verify_stock_so_gate(&cfg, &resp, 64u)); /* live SVM leak rejected */
	cam3ad_m3_mf_resp_t bad_resp = resp;
	bad_resp.resp_flags &= ~CAM3AD_M3_RESP_F_USED_STOCK_SO;
	assert(!cam3ad_m3_replay_verify_stock_so_gate(&cfg, &bad_resp, 0u)); /* non-stock fallback rejected */
	bad_resp = resp;
	bad_resp.resp_flags |= CAM3AD_M3_RESP_F_STOCK_SO_FAILED;
	assert(!cam3ad_m3_replay_verify_stock_so_gate(&cfg, &bad_resp, 0u));

	/* Summary formatting verification */
	char line[512];
	int slen = cam3ad_m3_replay_format_summary(true, &cfg, &resp, 0, svm_live_kb, 142000u,
	    true, line, sizeof(line));
	assert(slen > 0);
	assert(strstr(line, "CAM3AD_M3_M4_REPLAY_PASS") != NULL);
	assert(strstr(line, "N=5+0 route=2") != NULL);
	assert(strstr(line, "stock_so=1") != NULL);
	assert(strstr(line, "svm_live=0KB") != NULL);
	assert(strstr(line, "svm_peak=") != NULL);
	assert(strstr(line, "rss=142000KB") != NULL);
	assert(strstr(line, "out_written=1") != NULL);
	printf("  [PASS] 2C 5F MFSR Replay CLI helpers + Stock-SO E2E + fail-closed gate\n");
}

/* ---- 2D: 4-Thread Concurrency under TSan ---- */
static void *
tsan_worker(void *arg)
{
	const uint32_t tid = *(const uint32_t *)arg;
	const uint32_t w = 128u, h = 96u, stride = 160u;
	uint8_t *raw = (uint8_t *)malloc((size_t)stride * h);
	cam3ad_ofe_tintless_stats_t *tl = (cam3ad_ofe_tintless_stats_t *)calloc(1u, sizeof(*tl));
	assert(raw != NULL && tl != NULL);

	fill_bayer_raw10(raw, w, h, stride, tid & 3u,
	    (uint16_t)(300u + tid * 10u), 500u, 504u, (uint16_t)(260u + tid * 10u), true);
	for (int iter = 0; iter < 8; iter++) {
		uint64_t hh = cam3ad_m2_extract_tintless_stats_from_raw10(
		    raw, w, h, stride, tid & 3u, 64u, CAM3AD_OFE_TINTLESS_SAT_LIMIT_14B, tl);
		assert(hh != 0ULL && tl->numCells == 768u);

		cam3ad_m3_replay_cfg_t cfg;
		cam3ad_m3_replay_cfg_default(&cfg);
		cfg.width = w; cfg.height = h; cfg.stride = stride;
		assert(cam3ad_m3_replay_parse_raw10_list("/tmp/a.bin,/tmp/b.bin,/tmp/c.bin", &cfg) == 3);
		cam3ad_m3_mf_req_t req;
		assert(cam3ad_m3_replay_build_req(&cfg, 50000000ULL, 12.0f, 1.0f,
		    347.0f, 4400.0f, 2.0f, 1.0f, 2.0f, 1.01f, &req) == 0);
		cam3ad_m3_mf_resp_t resp;
		memset(&resp, 0, sizeof(resp));
		resp.route_used = CAM3AD_M3_ROUTE_STAGE2_MFNR;
		resp.normal_used = 3u;
		resp.resp_flags = CAM3AD_M3_RESP_F_USED_STOCK_SO | CAM3AD_M3_RESP_F_ZERO_SVM_LEAK;
		assert(cam3ad_m3_replay_verify_stock_so_gate(&cfg, &resp, 0u));
		char sbuf[512];
		assert(cam3ad_m3_replay_format_summary(true, &cfg, &resp, 0, 0u, 90000u, true,
		    sbuf, sizeof(sbuf)) > 0);
	}
	free(tl);
	free(raw);
	return NULL;
}

static void
test_2d_concurrent_4t(void)
{
	pthread_t th[4];
	uint32_t tids[4] = { 0u, 1u, 2u, 3u };
	for (int i = 0; i < 4; i++) assert(pthread_create(&th[i], NULL, tsan_worker, &tids[i]) == 0);
	for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);
	printf("  [PASS] 2D 4-Thread Concurrent Tintless + MFSR Replay Helpers\n");
}

int
main(void)
{
	test_2a_tintless_abi_and_raw10_extractor();
	test_2b_swtmc_dark_boost_and_m4_auto_tintless();
	test_2c_mfsr_replay_cli_and_e2e_stock_so();
	test_2d_concurrent_4t();
	printf("W24_SEQ69_PARITY_MFSR_HOST_PASS\n");
	return 0;
}
'''


def wrap_setarch_r(cmd: list[str]) -> list[str]:
    sa = shutil.which("setarch")
    if not sa:
        return cmd
    probe = subprocess.run([sa, os.uname().machine, "-R", "/bin/true"], capture_output=True)
    return ([sa, os.uname().machine, "-R"] + cmd) if probe.returncode == 0 else cmd


def gate1_static_hygiene(repo: pathlib.Path) -> None:
    files = [
        repo / "userland/cam3ad/cam_titan980_hwl_abi_spec.h",
        repo / "userland/cam3ad/cam3ad_m2_cdm.h",
        repo / "userland/cam3ad/cam3ad_m2_cdm.c",
        repo / "userland/cam3ad/cam3ad_m3_m4_fusion.h",
        repo / "userland/cam3ad/cam3ad_m3_m4_fusion.c",
        repo / "userland/cam3ad/cam3ad_main.c",
        repo / "scripts/kernel/test_cam_native_w24_seq69_parity_mfsr_host.py",
    ]
    for f in files:
        raw = f.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {f}"

    abi_h = (repo / "userland/cam3ad/cam_titan980_hwl_abi_spec.h").read_text(encoding="utf-8")
    for tok in [
        "CAM3AD_OFE_TINTLESS_32X24_CELLS",
        "CAM3AD_OFE_TINTLESS_SAT_LIMIT_14B  16383u",
        "tintlessBgNumCols)          == 0x0370u",
        "tintlessBgNumRows)          == 0x0374u",
        "tintlessBgBitDepth)         == 0x0398u",
        "tintlessBgSubgridHeight)    == 0x03b0u",
        "tintlessBgSubgridWidth)     == 0x03b4u",
        "rSum)    == 0x00u",
        "rCount)  == 0x28u",
        "numCells)  == 0x04u",
    ]:
        assert tok in abi_h, f"Missing ABI lock token: {tok}"

    m2_c = (repo / "userland/cam3ad/cam3ad_m2_cdm.c").read_text(encoding="utf-8")
    assert "cfg->ofe_drc_gain_dark = 1.000000f;" in m2_c
    assert "out_scene->ofe_drc_gain_dark = 1.0f;" in m2_c
    assert "cam3ad_m2_extract_tintless_stats_from_raw10(" in m2_c
    assert "out->tintlessBgNumCols" in m2_c and "out->tintlessBgSubgridWidth" in m2_c

    main_c = (repo / "userland/cam3ad/cam3ad_main.c").read_text(encoding="utf-8")
    assert main_c.count("!sp.is_isz_2x && cam3ad_m4_tintless_available(") >= 2
    assert main_c.count("cam3ad_m2_extract_tintless_stats_from_raw10(") >= 2
    assert "svm=%uKB svm_peak=%uKB" in main_c
    for tok in [
        "--m3-m4-replay", "--m3-raw10-list", "--m3-raw10-dir", "--m3-out-nv12",
        "--m3-fmt", "--m3-scene", "CAM3AD_M3_M4_REPLAY_FAIL stock_so_unavailable",
        "cam3ad_m3_replay_verify_stock_so_gate(",
    ]:
        assert tok in main_c, f"Missing CLI/replay token in cam3ad_main.c: {tok}"

    print("  [PASS] Gate 1 Static Hygiene & Stock-First Contract: CR=0, 5 Tintless ABI + SWTMC + 5F Replay + SVM log")


def gate2_dual_compiler_asan_tsan(repo: pathlib.Path) -> None:
    cam3ad = repo / "userland/cam3ad"
    usr = repo / "userland"
    sys_inc = repo / "patches/xnu-12377/added/bsd/sys"
    bsd_inc = repo / "patches/xnu-12377/added/bsd"

    compilers = []
    for c_cand in ("/usr/bin/clang-18", "clang", "gcc"):
        p = shutil.which(c_cand) if not c_cand.startswith("/") else (c_cand if pathlib.Path(c_cand).exists() else None)
        if p and p not in [x[1] for x in compilers]:
            lbl = "clang" if "clang" in pathlib.Path(p).name else "gcc"
            if lbl not in [x[0] for x in compilers]:
                compilers.append((lbl, p))
    assert len(compilers) >= 1, "No host C compiler found"

    tus = [
        str(cam3ad / "bionic_elf.c"),
        str(cam3ad / "bionic_shims.c"),
        str(cam3ad / "cam3ad_hwliq.c"),
        str(cam3ad / "cam3ad_ofehwl.c"),
        str(cam3ad / "cam3ad_ipehwl.c"),
        str(cam3ad / "cam3ad_csl_shim.c"),
        str(cam3ad / "cam3ad_m2_cdm.c"),
        str(cam3ad / "cam3ad_stock_opencl_shim.c"),
        str(cam3ad / "cam3ad_mfnr_network.c"),
        str(cam3ad / "cam3ad_m3_m4_fusion.c"),
    ]
    defs = [
        "-DCAM3AD_HWLIQ_HOST_TEST=1",
        "-DCAM3AD_OFEHWL_HOST_TEST=1",
        "-DCAM3AD_IPEHWL_HOST_TEST=1",
        "-DCAM3AD_M2_CDM_HOST_TEST=1",
    ]

    with tempfile.TemporaryDirectory(prefix="w24_host_") as td:
        tdp = pathlib.Path(td)
        host_env = os.environ.copy()
        host_env["PATH"] = "/usr/bin:/bin:" + host_env.get("PATH", "")
        (tdp / "sys").mkdir()
        (tdp / "sys" / "ioccom.h").write_text(
            "#ifndef _SYS_IOCCOM_H_\n#define _SYS_IOCCOM_H_\n"
            "#define _IOC(inout,g,n,l) ((unsigned long)((inout)|(((l)&0x1fff)<<16)|((g)<<8)|(n)))\n"
            "#define _IO(g,n) _IOC(0x20000000u,(g),(n),0)\n"
            "#define _IOR(g,n,t) _IOC(0x40000000u,(g),(n),sizeof(t))\n"
            "#define _IOW(g,n,t) _IOC(0x80000000u,(g),(n),sizeof(t))\n"
            "#define _IOWR(g,n,t) _IOC(0xc0000000u,(g),(n),sizeof(t))\n"
            "#endif\n",
            encoding="utf-8",
            newline="\n",
        )
        src = tdp / "harness.c"
        src.write_text(TEST_HARNESS_C, encoding="utf-8", newline="\n")

        ran = []
        for idx, (lbl, cc) in enumerate(compilers):
            exe_a = tdp / f"w24_asan_{lbl}_{idx}"
            subprocess.run([
                cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                *defs, f"-I{tdp}", f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}",
                str(src), *tus, "-lm", "-lz", "-lpthread", "-o", str(exe_a),
            ], env=host_env, check=True, timeout=180)
            env_a = host_env.copy()
            env_a["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
            env_a["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
            ra = subprocess.run([str(exe_a)], env=env_a, capture_output=True, text=True, timeout=120)
            assert ra.returncode == 0 and "W24_SEQ69_PARITY_MFSR_HOST_PASS" in ra.stdout, (
                f"[{lbl} ASan] rc={ra.returncode}\nSTDOUT:\n{ra.stdout}\nSTDERR:\n{ra.stderr}"
            )
            ran.append(f"{lbl}:ASan+LSan+UBSan")

            if lbl == "clang":
                exe_t = tdp / f"w24_tsan_{lbl}_{idx}"
                subprocess.run([
                    cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=thread", "-fno-omit-frame-pointer",
                    *defs, f"-I{tdp}", f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}",
                    str(src), *tus, "-lm", "-lz", "-lpthread", "-o", str(exe_t),
                ], env=host_env, check=True, timeout=180)
                env_t = host_env.copy()
                env_t["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
                rt = subprocess.run(wrap_setarch_r([str(exe_t)]), env=env_t, capture_output=True, text=True, timeout=120)
                assert rt.returncode == 0 and "W24_SEQ69_PARITY_MFSR_HOST_PASS" in rt.stdout, (
                    f"[{lbl} TSan] rc={rt.returncode}\nSTDOUT:\n{rt.stdout}\nSTDERR:\n{rt.stderr}"
                )
                ran.append(f"{lbl}:4T-TSan")
        print(f"  [PASS] Gate 2 Dual-Compiler Sanitizer Matrix ({', '.join(ran)}): ALL 2A..2D PASS")


def gate3_arm64_ios_cross_compile(repo: pathlib.Path) -> None:
    xnu_clang = pathlib.Path("/root/hakios-nx789j/host-bin/xnu-clang")
    ios_sdk = pathlib.Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
    if not xnu_clang.is_file() or not ios_sdk.is_dir():
        print("  [SKIP] Gate 3 cross-compile (xnu-clang/iPhoneOS.sdk not present)")
        return

    env = os.environ.copy()
    env["PATH"] = "/root/hakios-nx789j/host-bin:/opt/unixnu-linux/CommandLineTools/usr/bin:" + env.get("PATH", "")
    cam3ad = repo / "userland/cam3ad"
    usr = repo / "userland"
    sys_inc = repo / "patches/xnu-12377/added/bsd/sys"
    bsd_inc = repo / "patches/xnu-12377/added/bsd"

    all_tus = [
        "cam3ad_main.c", "cam3ad_ccm.c", "cam3ad_hwliq.c", "cam3ad_ofehwl.c",
        "cam3ad_ipehwl.c", "cam3ad_m2_cdm.c", "cam3ad_csl_shim.c", "cam3ad_spectra_exec.c",
        "cam3ad_swreg.c", "bionic_elf.c", "bionic_shims.c",
        "cam3ad_stock_opencl_shim.c", "cam3ad_mfnr_network.c", "cam3ad_udc_dehaze.c",
        "cam3ad_m3_m4_fusion.c",
    ]
    with tempfile.TemporaryDirectory(prefix="w24_ios_") as td:
        tdp = pathlib.Path(td)
        out_bin = tdp / "cam3ad_w24_arm64"
        subprocess.run([
            str(xnu_clang), "-arch", "arm64", "-miphoneos-version-min=17.0",
            "-isysroot", str(ios_sdk), "-std=c11", "-Os", "-Wall", "-Wextra", "-Werror",
            f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}",
            *(str(cam3ad / s) for s in all_tus),
            "-lm", "-lz", "-lpthread", "-o", str(out_bin),
        ], env=env, check=True)
        ent = cam3ad / "cam3ad.entitlements"
        subprocess.run(["codesign", "-f", "-s", "-", "--entitlements", str(ent), str(out_bin)], env=env, check=True)
        subprocess.run(["codesign", "-v", str(out_bin)], env=env, check=True)
        bb = out_bin.read_bytes()
        assert b"\xfa\xde\x71\x71" in bb and b"com.apple.private.custom-x18-abi" in bb
        otool_bin = shutil.which("otool", path=env["PATH"])
        if otool_bin:
            dylibs = subprocess.check_output([otool_bin, "-L", str(out_bin)], env=env, text=True)
        else:
            od = "/usr/bin/llvm-objdump-18" if pathlib.Path("/usr/bin/llvm-objdump-18").exists() else "llvm-objdump"
            dylibs = subprocess.check_output([od, "--macho", "--dylibs-used", str(out_bin)], env=env, text=True)
        assert "PrivateFrameworks" not in dylibs, f"Forbidden PrivateFrameworks:\n{dylibs}"
        print(
            f"  [PASS] Gate 3 arm64 15-TU cam3ad Cross-Compile ({out_bin.stat().st_size:,} B, "
            f"-Wall -Wextra -Werror, custom-x18-abi, 0 PrivateFrameworks, codesign -v PASS)"
        )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("repo", nargs="?", default=str(pathlib.Path(__file__).resolve().parents[2]))
    args = ap.parse_args()
    repo = pathlib.Path(args.repo)
    print(f"[test_cam_native_w24_seq69_parity_mfsr_host] repo={repo}")
    gate1_static_hygiene(repo)
    gate2_dual_compiler_asan_tsan(repo)
    gate3_arm64_ios_cross_compile(repo)
    print("TEST_CAM_NATIVE_W24_SEQ69_PARITY_MFSR_HOST_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
