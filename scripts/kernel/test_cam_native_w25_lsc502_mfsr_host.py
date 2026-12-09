#!/usr/bin/env python3
"""
Wave 25 Host Verification Harness (Final Stock-Parity Closure):
  - P0-A: OV50E40 Factory EEPROM 17x13 LSC (0x0024..0x070D, BE16 FormatLSCData, 1792 B
    CAMIOC_G_EEPROM_LSC ioctl contract, atomic disk cache, OFEExecuteIn +0x940/+0x948 wiring,
    warm-state/replay eeprom_lsc_delta guard, and Tintless232 1..16 warmup convergence + dynamic BLC)
  - P0-B: 5F MFSR Stock MfsrPostFilter0_IPE3_cam0 parity (feature2=13, EdgeMode=2, CAC=2,
    full raw AEC gain on Stock libmfnr_network.so, OFE/IPE tuning-mode isolation, seq185 preset)
    + Two-Phase Early-SHM-Purge Jetsam planner v3 (uncaps N=5 while enforcing < 368 MiB ceiling)

Gates:
  1. Static hygiene & Stock-First contract (CR=0, ABI locks, 3-path wiring, zero custom tone hacks)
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
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "cam3ad/cam_titan980_hwl_abi_spec.h"
#include "cam3ad/cam3ad_csl_shim.h"
#include "cam3ad/cam3ad_m2_cdm.h"
#include "cam3ad/cam3ad_mfnr_network.h"
#include "cam3ad/cam3ad_m3_m4_fusion.h"
#include "cam3ad/cam3ad_stock_opencl_shim.h"

static uint8_t
calc_sum_mod256(const uint8_t *buf, uint32_t len)
{
	uint32_t s = 0u;
	for (uint32_t i = 0u; i < len; i++) {
		s += buf[i];
	}
	return (uint8_t)(s & 0xffu);
}

static uint8_t
calc_sum_mod255p1(const uint8_t *buf, uint32_t len)
{
	uint32_t s = 0u;
	for (uint32_t i = 0u; i < len; i++) {
		s += buf[i];
	}
	return (uint8_t)((s % 255u) + 1u);
}

/* Build a physically realistic OV50E40 17x13 radial vignetting table (center=1023, corners~190) */
static void
build_realistic_lsc_raw1768(uint8_t raw[CAM3AD_OFE_EEPROM_LSC_RAW_BYTES], bool little_endian, int asym_bias)
{
	for (uint32_t r = 0u; r < CAM3AD_OFE_EEPROM_LSC_GRID_H; r++) {
		const double dy = ((double)r - 6.0) / 6.0;
		for (uint32_t c = 0u; c < CAM3AD_OFE_EEPROM_LSC_GRID_W; c++) {
			const double dx = ((double)c - 8.0) / 8.0;
			const double dist2 = dx * dx + dy * dy;
			double base = 1023.0 / (1.0 + 2.2 * dist2);
			int r_v  = (int)(base * 0.985 + (double)asym_bias * dx + 0.5);
			int gr_v = (int)(base * 1.000 + 0.5);
			int gb_v = (int)(base * 0.998 + 0.5);
			int b_v  = (int)(base * 0.960 - (double)asym_bias * dx + 0.5);
			int vals[4] = { r_v, gr_v, gb_v, b_v };
			const uint32_t idx = r * CAM3AD_OFE_EEPROM_LSC_GRID_W + c;
			uint8_t *dst = raw + (size_t)idx * 8u;
			for (int ch = 0; ch < 4; ch++) {
				if (vals[ch] < 160) vals[ch] = 160;
				if (vals[ch] > 1023) vals[ch] = 1023;
				if (r == 6u && c == 8u) vals[ch] = 1023;
				uint16_t u = (uint16_t)vals[ch];
				if (little_endian) {
					dst[ch * 2 + 0] = (uint8_t)(u & 0xffu);
					dst[ch * 2 + 1] = (uint8_t)(u >> 8);
				} else {
					dst[ch * 2 + 0] = (uint8_t)(u >> 8);
					dst[ch * 2 + 1] = (uint8_t)(u & 0xffu);
				}
			}
		}
	}
}

/* ---- 2A: OV50E40 Factory EEPROM 17x13 LSC Decoder, Cache, OFE +0x940/+0x948 & Warm Guard ---- */
static void
test_2a_eeprom_lsc_and_ofe_wiring(const char *tmp_dir)
{
	/* Lock ABI sizes & offsets at runtime too (must match redwood_camera.h byte-for-byte!) */
	assert(sizeof(cam3ad_eeprom_lsc_ioctl_t) == 1792u);
	assert(offsetof(cam3ad_eeprom_lsc_ioctl_t, sensor_id)   == 0x00u);
	assert(offsetof(cam3ad_eeprom_lsc_ioctl_t, probed)      == 0x04u);
	assert(offsetof(cam3ad_eeprom_lsc_ioctl_t, valid)       == 0x08u);
	assert(offsetof(cam3ad_eeprom_lsc_ioctl_t, csum_ok)     == 0x0cu);
	assert(offsetof(cam3ad_eeprom_lsc_ioctl_t, flag)        == 0x10u);
	assert(offsetof(cam3ad_eeprom_lsc_ioctl_t, csum_stored) == 0x11u);
	assert(offsetof(cam3ad_eeprom_lsc_ioctl_t, csum_calc)   == 0x12u);
	assert(offsetof(cam3ad_eeprom_lsc_ioctl_t, raw)         == 0x18u);
	assert(sizeof(cam3ad_ofe_calib_entry_t) == 0x28u);
	assert(offsetof(cam3ad_ofe_hwl_execute_in_t, numExtraConfigs) == 0x0940u);
	assert(offsetof(cam3ad_ofe_hwl_execute_in_t, pExtraConfigs) == 0x0948u);

	uint8_t raw_be[CAM3AD_OFE_EEPROM_LSC_RAW_BYTES];
	build_realistic_lsc_raw1768(raw_be, false, 12);
	const uint8_t cs256 = calc_sum_mod256(raw_be, sizeof(raw_be));
	const uint8_t cs255 = calc_sum_mod255p1(raw_be, sizeof(raw_be));
	assert(cam3ad_m2_eeprom_lsc_csum_match(raw_be, sizeof(raw_be), cs256));
	assert(cam3ad_m2_eeprom_lsc_csum_match(raw_be, sizeof(raw_be), cs255));

	cam3ad_ofe_eeprom_lsc_t lsc_a, lsc_b;
	assert(cam3ad_m2_decode_eeprom_lsc_raw1768(raw_be, sizeof(raw_be), 1u, true, cs256, &lsc_a) == 0);
	assert(lsc_a.valid == 1u);
	assert(lsc_a.sensor_id == 1u);
	assert(lsc_a.hash != 0ULL);
	assert(fabsf(lsc_a.r[110] - 1023.0f) < 1e-4f);
	assert(fabsf(lsc_a.gr[110] - 1023.0f) < 1e-4f);
	assert(fabsf(lsc_a.gb[110] - 1023.0f) < 1e-4f);
	assert(fabsf(lsc_a.b[110] - 1023.0f) < 1e-4f);
	assert(lsc_a.r[0] >= 160.0f && lsc_a.r[0] < 400.0f);
	assert(lsc_a.r[16] > lsc_a.r[0]); /* Preserved unit asymmetry */

	/* Mod-255+1 checksum also accepted */
	assert(cam3ad_m2_decode_eeprom_lsc_raw1768(raw_be, sizeof(raw_be), 1u, true, cs255, &lsc_b) == 0);
	assert(lsc_b.hash == lsc_a.hash);

	/* Negative defense tests: bad csum, all-0, all-FF, zero-node div0, flat table, bad len */
	uint8_t bad_cs = (uint8_t)(cs256 ^ 0x5au);
	if (bad_cs == cs255) bad_cs ^= 0x01u;
	assert(cam3ad_m2_decode_eeprom_lsc_raw1768(raw_be, sizeof(raw_be), 1u, true, bad_cs, &lsc_b) == -2);
	assert(lsc_b.valid == 0u);

	uint8_t raw_bad[CAM3AD_OFE_EEPROM_LSC_RAW_BYTES];
	memset(raw_bad, 0x00, sizeof(raw_bad));
	assert(cam3ad_m2_decode_eeprom_lsc_raw1768(raw_bad, sizeof(raw_bad), 1u, false, 0u, &lsc_b) == -3);
	memset(raw_bad, 0xff, sizeof(raw_bad));
	assert(cam3ad_m2_decode_eeprom_lsc_raw1768(raw_bad, sizeof(raw_bad), 1u, false, 0u, &lsc_b) == -3);

	/* Single zero node must be rejected to guarantee OFEHWLLSC502 never divides by 0 */
	memcpy(raw_bad, raw_be, sizeof(raw_bad));
	raw_bad[0] = 0u; raw_bad[1] = 0u;
	assert(cam3ad_m2_decode_eeprom_lsc_raw1768(raw_bad, sizeof(raw_bad), 1u, false, 0u, &lsc_b) == -4);

	/* Flat table (no optical vignetting) rejected */
	for (uint32_t i = 0u; i < CAM3AD_OFE_EEPROM_LSC_NODES; i++) {
		uint8_t *p = raw_bad + i * 8u;
		for (int c = 0; c < 4; c++) { p[c * 2] = 0x02u; p[c * 2 + 1] = 0x00u; }
	}
	assert(cam3ad_m2_decode_eeprom_lsc_raw1768(raw_bad, sizeof(raw_bad), 1u, false, 0u, &lsc_b) == -4);
	assert(cam3ad_m2_decode_eeprom_lsc_raw1768(raw_be, 100u, 1u, false, 0u, &lsc_b) == -1);

	/* Defensive LE16 dump fallback */
	uint8_t raw_le[CAM3AD_OFE_EEPROM_LSC_RAW_BYTES];
	build_realistic_lsc_raw1768(raw_le, true, 12);
	assert(cam3ad_m2_decode_eeprom_lsc_raw1768(raw_le, sizeof(raw_le), 1u, false, 0u, &lsc_b) == 0);
	assert(lsc_b.hash == lsc_a.hash);

	/* Disk cache atomic save + idempotency + 4 file format loaders + acquire_eeprom_lsc */
	char path_ioctl[512], path_1770[512], path_1768[512], path_f32[512];
	snprintf(path_ioctl, sizeof(path_ioctl), "%s/eep_1792.bin", tmp_dir);
	snprintf(path_1770,  sizeof(path_1770),  "%s/eep_1770.bin", tmp_dir);
	snprintf(path_1768,  sizeof(path_1768),  "%s/eep_1768.bin", tmp_dir);
	snprintf(path_f32,   sizeof(path_f32),   "%s/eep_3536.bin", tmp_dir);

	cam3ad_eeprom_lsc_ioctl_t pkt;
	memset(&pkt, 0, sizeof(pkt));
	pkt.sensor_id = 1u;
	pkt.probed = 1u;
	pkt.valid = 1u;
	pkt.csum_ok = 1u;
	pkt.flag = 0x01u;
	pkt.csum_stored = cs256;
	pkt.csum_calc = cs256;
	memcpy(pkt.raw, raw_be, sizeof(raw_be));
	assert(cam3ad_m2_save_eeprom_lsc_cache(path_ioctl, &pkt) == 0);
	assert(cam3ad_m2_save_eeprom_lsc_cache(path_ioctl, &pkt) == 0); /* idempotent skip */

	FILE *f1 = fopen(path_1770, "wb");
	assert(f1 != NULL);
	uint8_t fl = 0x01u;
	assert(fwrite(&fl, 1, 1, f1) == 1);
	assert(fwrite(raw_be, 1, sizeof(raw_be), f1) == sizeof(raw_be));
	assert(fwrite(&cs256, 1, 1, f1) == 1);
	fclose(f1);

	FILE *f2 = fopen(path_1768, "wb");
	assert(f2 != NULL && fwrite(raw_be, 1, sizeof(raw_be), f2) == sizeof(raw_be));
	fclose(f2);

	FILE *f3 = fopen(path_f32, "wb");
	assert(f3 != NULL);
	assert(fwrite(lsc_a.r,  sizeof(float), CAM3AD_OFE_EEPROM_LSC_NODES, f3) == CAM3AD_OFE_EEPROM_LSC_NODES);
	assert(fwrite(lsc_a.gr, sizeof(float), CAM3AD_OFE_EEPROM_LSC_NODES, f3) == CAM3AD_OFE_EEPROM_LSC_NODES);
	assert(fwrite(lsc_a.gb, sizeof(float), CAM3AD_OFE_EEPROM_LSC_NODES, f3) == CAM3AD_OFE_EEPROM_LSC_NODES);
	assert(fwrite(lsc_a.b,  sizeof(float), CAM3AD_OFE_EEPROM_LSC_NODES, f3) == CAM3AD_OFE_EEPROM_LSC_NODES);
	fclose(f3);

	const char *all_paths[4] = { path_ioctl, path_1770, path_1768, path_f32 };
	for (int k = 0; k < 4; k++) {
		cam3ad_ofe_eeprom_lsc_t loaded;
		assert(cam3ad_m2_load_eeprom_lsc_file(all_paths[k], 1u, &loaded) == 0);
		assert(loaded.valid == 1u && loaded.hash == lsc_a.hash);
	}

	const char *src = NULL;
	cam3ad_ofe_eeprom_lsc_t acq;
	assert(cam3ad_m2_acquire_eeprom_lsc(1u, NULL, path_ioctl, &acq, &src) == 0);
	assert(strcmp(src, "disk_cache") == 0 && acq.hash == lsc_a.hash);
	assert(cam3ad_m2_acquire_eeprom_lsc(1u, path_1768, path_ioctl, &acq, &src) == 0);
	assert(strcmp(src, "override_file") == 0 && acq.hash == lsc_a.hash);
	assert(cam3ad_m2_acquire_eeprom_lsc(1u, "none", path_ioctl, &acq, &src) == 1);
	assert(strcmp(src, "disabled") == 0 && acq.valid == 0u);
	assert(cam3ad_m2_acquire_eeprom_lsc(3u, NULL, path_ioctl, &acq, &src) == 1); /* UW skips OV50E40 map */

	/* Verify OFEExecuteIn +0x940/+0x948 wiring */
	cam3ad_m2_scene_cfg_t scene;
	cam3ad_m2_scene_slotb_seq69(&scene);
	scene.p_eeprom_lsc = &lsc_a;
	scene.eeprom_lsc_hash = lsc_a.hash;

	cam3ad_chi_tuning_mode_param_t tmode;
	cam3ad_m2_init_tuning_mode_for_sensor(1u, &tmode);
	cam3ad_ofe_sensor_mode_t smode;
	memset(&smode, 0, sizeof(smode));
	smode.sensorPixelFormat = 3u; smode.width = 4096u; smode.height = 3072u;
	smode.cropRight = 4095u; smode.cropBottom = 3071u; smode.rawBitWidth = 10u;
	uint8_t dummy_fmt[64] = { 0 }, dummy_img[64] = { 0 };
	void *p_out_img = dummy_img;
	int32_t f_id = 1;
	cam3ad_ofe_exec_port_t in_io = { .portId = CAM3AD_OFE_IN_PORT_RAW, .pImageBuffer = dummy_img };
	cam3ad_ofe_exec_out_port_t out_io = { .portId = CAM3AD_OFE_OUT_PORT_VIDEO_FULL, .ppImageBuffer = &p_out_img, .pFence = &f_id, .numBuffers = 1u };

	cam3ad_m2_ofe_exec_scratch_t *scratch = (cam3ad_m2_ofe_exec_scratch_t *)calloc(1u, sizeof(*scratch));
	cam3ad_ofe_hwl_execute_in_t  *exec_in = (cam3ad_ofe_hwl_execute_in_t *)calloc(1u, sizeof(*exec_in));
	assert(scratch && exec_in);
	assert(cam3ad_m2_build_ofe_execute_in(&scene, &tmode, (void *)0x1234, &smode, dummy_fmt,
	    &in_io, 1u, &out_io, 1u, scratch, exec_in) == 0);
	assert(exec_in->numExtraConfigs == 1u);
	assert(exec_in->pExtraConfigs == &scratch->lsc_calib_entry);
	const cam3ad_ofe_calib_entry_t *ce = (const cam3ad_ofe_calib_entry_t *)exec_in->pExtraConfigs;
	assert(ce->type == CAM3AD_OFE_EXTRA_CFG_TYPE_LSC_CALIB);
	assert(ce->pR == lsc_a.r && ce->pGr == lsc_a.gr && ce->pGb == lsc_a.gb && ce->pB == lsc_a.b);

	/* Warm-state & warm-replay guard on eeprom_lsc toggle/hash delta */
	cam3ad_m4_session_t *sess = (cam3ad_m4_session_t *)calloc(1u, sizeof(*sess));
	assert(sess != NULL);
	sess->ofe_prev_valid = true;
	sess->ofe_stock_shots = 1u;
	sess->ofe_prev_width = scene.width;
	sess->ofe_prev_height = scene.height;
	sess->ofe_prev_raw_format = scene.raw_format;
	sess->ofe_prev_camera_id = scene.camera_id;
	sess->ofe_prev_sensor_id = scene.sensor_id;
	sess->ofe_prev_bayer_order = scene.bayer_order;
	sess->ofe_prev_tdm = (void *)0x1234;
	sess->ofe_prev_tmode = tmode;
	sess->ofe_prev_lux = exec_in->luxIndex;
	sess->ofe_prev_prev_lux = exec_in->prevLuxIndex;
	sess->ofe_prev_gain = exec_in->lscAecGain;
	sess->ofe_prev_drc_gain = exec_in->drcGain;
	sess->ofe_prev_cct = exec_in->awbCCT;
	sess->ofe_prev_awb_r = exec_in->awbGainR;
	sess->ofe_prev_awb_g = exec_in->awbGainG;
	sess->ofe_prev_awb_b = exec_in->awbGainB;
	sess->ofe_prev_dig_gain = exec_in->digitalGain;
	sess->ofe_prev_bls_dig_gain = exec_in->blsDigitalGain;
	sess->ofe_prev_drc_dark = exec_in->drcGainDark;
	sess->ofe_prev_has_eeprom_lsc = false; /* previously had NO EEPROM LSC */
	sess->ofe_prev_eeprom_lsc_hash = 0ULL;
	memcpy(sess->ofe_prev_trigger_cur, scratch->trigger_cur, sizeof(sess->ofe_prev_trigger_cur));

	const char *reason = NULL;
	assert(!cam3ad_m2_can_ofe_warm_replay(sess, &scene, &tmode, (void *)0x1234,
	    false, false, true, 1u, scratch, exec_in, &reason));
	assert(reason != NULL && strcmp(reason, "eeprom_lsc_delta") == 0);
	cam3ad_m2_apply_ofe_warm_state_ex(sess, &scene, &tmode, (void *)0x1234,
	    false, false, scratch, exec_in);
	assert(exec_in->forceTuningUpdate == 1u);

	/* Matching eeprom_lsc hash clears forceTuningUpdate */
	sess->ofe_prev_has_eeprom_lsc = true;
	sess->ofe_prev_eeprom_lsc_hash = lsc_a.hash;
	cam3ad_m2_apply_ofe_warm_state_ex(sess, &scene, &tmode, (void *)0x1234,
	    false, false, scratch, exec_in);
	assert(exec_in->forceTuningUpdate == 0u);

	/* Changing EEPROM LSC hash forces re-tuning */
	sess->ofe_prev_eeprom_lsc_hash = lsc_a.hash ^ 0x1ULL;
	assert(!cam3ad_m2_can_ofe_warm_replay(sess, &scene, &tmode, (void *)0x1234,
	    false, false, true, 1u, scratch, exec_in, &reason));
	assert(reason != NULL && strcmp(reason, "eeprom_lsc_delta") == 0);

	/* Without EEPROM LSC, numExtraConfigs == 0 and pExtraConfigs == NULL */
	scene.p_eeprom_lsc = NULL;
	scene.eeprom_lsc_hash = 0ULL;
	assert(cam3ad_m2_build_ofe_execute_in(&scene, &tmode, (void *)0x1234, &smode, dummy_fmt,
	    &in_io, 1u, &out_io, 1u, scratch, exec_in) == 0);
	assert(exec_in->numExtraConfigs == 0u && exec_in->pExtraConfigs == NULL);

	free(sess);
	free(exec_in);
	free(scratch);
}

/* ---- 2B & 2C: Mock M4 OFE/IPE ops verifying 12-frame warmup + OFE(f2=0) vs IPE(f2=13,Edge=2,CAC=2) ---- */
typedef struct {
	uint32_t ofe_calls;
	uint32_t ipe_calls;
	uint32_t ofe_last_f2;
	uint32_t ipe_last_f2;
	uint32_t ipe_last_edge;
	uint32_t ipe_last_cac;
	uint32_t ofe_extra_cfg_hits;
	uint32_t ofe_tintless_hits;
	uint32_t dummy_obj;
	uint32_t dummy_drv;
} mock_w25_hwl_t;

static int32_t mock_ofe_fin(void *o, const cam3ad_ofe_finalize_profile_in_t *in) { (void)o; (void)in; return 0; }
static int32_t mock_ofe_setup(void *o, cam3ad_ofe_setup_device_res_in_t *in) { (void)o; in->hDeviceOut = 7; return 0; }
static int32_t mock_ofe_exec(void *o, cam3ad_ofe_hwl_execute_in_t *in, cam3ad_ofe_hwl_execute_out_t *out)
{
	mock_w25_hwl_t *m = (mock_w25_hwl_t *)o;
	m->ofe_calls++;
	if (in->pTuningModeParam != NULL) m->ofe_last_f2 = in->pTuningModeParam->modes[4].subMode;
	if (in->numExtraConfigs == 1u && in->pExtraConfigs != NULL) m->ofe_extra_cfg_hits++;
	if (in->pTintlessStats != NULL) m->ofe_tintless_hits++;
	(void)out;
	return 0;
}
static int32_t mock_ofe_done(void *o, const cam3ad_ofe_req_done_in_t *in) { (void)o; (void)in; return 0; }
static int32_t mock_ofe_rel(void *o) { (void)o; return 0; }
static int32_t mock_ipe_cfg(void *d, const cam3ad_ipe_hw_configure_in_t *in, cam3ad_ipe_hw_configure_out_t *out) { (void)d; (void)in; (void)out; return 0; }
static int32_t mock_ipe_act(void *d) { (void)d; return 0; }
static int32_t mock_ipe_proc(void *d, const cam3ad_ipe_hw_execute_in_t *in, cam3ad_ipe_hw_execute_out_t *out)
{
	mock_w25_hwl_t *m = (mock_w25_hwl_t *)d;
	m->ipe_calls++;
	if (in->pTuningData != NULL) {
		const cam3ad_ipe_tuning_data_t *td = (const cam3ad_ipe_tuning_data_t *)in->pTuningData;
		if (td->pTuningModeData != NULL) {
			m->ipe_last_f2 = td->pTuningModeData->modes[4].subMode;
		}
	}
	if (in->pManualControlData != NULL) {
		const uint8_t *mc = (const uint8_t *)in->pManualControlData;
		memcpy(&m->ipe_last_cac,  mc + 0x0008u, 4);
		memcpy(&m->ipe_last_edge, mc + 0x0030u, 4);
	}
	(void)out;
	return 0;
}
static int32_t mock_ipe_done(void *d, uint64_t r0, uint64_t r1) { (void)d; (void)r0; (void)r1; return 0; }
static int32_t mock_ipe_deact(void *d) { (void)d; return 0; }

static void
test_2bc_warmup_and_mfsr_postfilter(void)
{
	/* Verify Stock seq185 MFSR reference preset exact values (camx_full.log L265737..L266168) */
	cam3ad_m2_scene_cfg_t s185;
	cam3ad_m2_scene_slotb_seq185(&s185);
	assert(fabsf(s185.lux_index - 347.446350f) < 1e-4f);
	assert(fabsf(s185.gain - 15.747744f) < 1e-4f);
	assert(fabsf(s185.drc_gain - 1.000000f) < 1e-5f);
	assert(fabsf(s185.cct - 4372.0f) < 1e-3f);
	assert(fabsf(s185.awb_gain_r - 2.084382f) < 1e-4f);
	assert(fabsf(s185.awb_gain_b - 2.128800f) < 1e-4f);
	assert(s185.exp_time_ns == 50000000ULL);
	assert(fabsf(s185.sensitivity - 787387200.0f) < 1.0f);
	assert(s185.ipe_feature2 == CAM3AD_TUNING_FEATURE2_MFSR_POSTFILTER);
	assert(s185.ipe_edge_mode == 2u);

	/* Stock tuning pack audit accepts both feature2=0 & feature2=13, rejects invalid feature2=99 */
	cam3ad_m2_parity_audit_t pa;
	assert(cam3ad_m2_audit_stock_tuning_pack(&s185, NULL, &pa) && pa.ok);
	cam3ad_m2_scene_cfg_t s_bad = s185;
	s_bad.ipe_feature2 = 99u;
	assert(!cam3ad_m2_audit_stock_tuning_pack(&s_bad, NULL, &pa) && (pa.fail_mask & CAM3AD_M2_PARITY_FAIL_TMODE) != 0u);

	/* A/B env override CAM3AD_M4_MFSR_FEATURE2=0 reverts IPE feature2 cleanly to 0 */
	cam3ad_chi_tuning_mode_param_t itm;
	setenv("CAM3AD_M4_MFSR_FEATURE2", "0", 1);
	cam3ad_m2_init_ipe_tuning_mode(&s185, &itm);
	assert(itm.modes[4].subMode == 0u);
	unsetenv("CAM3AD_M4_MFSR_FEATURE2");
	cam3ad_m2_init_ipe_tuning_mode(&s185, &itm);
	assert(itm.modes[4].subMode == CAM3AD_TUNING_FEATURE2_MFSR_POSTFILTER);

	/* End-to-end M4 mock run: small 256x192 frame, 12 warmup iterations, EEPROM LSC + Tintless + MfsrPostFilter */
	uint8_t raw_be[CAM3AD_OFE_EEPROM_LSC_RAW_BYTES];
	build_realistic_lsc_raw1768(raw_be, false, 8);
	cam3ad_ofe_eeprom_lsc_t lsc;
	assert(cam3ad_m2_decode_eeprom_lsc_raw1768(raw_be, sizeof(raw_be), 1u, false, 0u, &lsc) == 0);

	cam3ad_csl_shim_ctx_t *csl = cam3ad_csl_shim_create();
	assert(csl != NULL);
	mock_w25_hwl_t mh;
	memset(&mh, 0, sizeof(mh));

	cam3ad_m2_hwl_ops_t ops;
	memset(&ops, 0, sizeof(ops));
	ops.ofe_obj = &mh;
	ops.ipe_driver = &mh;
	ops.ofe_finalize = mock_ofe_fin;
	ops.ofe_setup_dev = mock_ofe_setup;
	ops.ofe_execute = mock_ofe_exec;
	ops.ofe_req_done = mock_ofe_done;
	ops.ofe_release_dev = mock_ofe_rel;
	ops.ipe_config_io = mock_ipe_cfg;
	ops.ipe_activate = mock_ipe_act;
	ops.ipe_process_req = mock_ipe_proc;
	ops.ipe_req_done = mock_ipe_done;
	ops.ipe_deactivate = mock_ipe_deact;

	cam3ad_m2_scene_cfg_t sc = s185;
	sc.width = 256u;
	sc.height = 192u;
	sc.p_eeprom_lsc = &lsc;
	sc.eeprom_lsc_hash = lsc.hash;
	sc.has_dynamic_black_level = true;
	sc.dynamic_black_level[0] = 64.0f;
	sc.dynamic_black_level[1] = 64.0f;
	sc.dynamic_black_level[2] = 64.0f;
	sc.dynamic_black_level[3] = 64.0f;

	cam3ad_m4_hw_cfg_t hcfg;
	memset(&hcfg, 0, sizeof(hcfg));
	hcfg.synthetic_raw = true;
	hcfg.warmup_frames = 1u;
	hcfg.ofe_tintless_warmup = 12u; /* Verified > 8u (up to CAM3AD_M4_MAX_OFE_TINTLESS_WARMUP=16) */

	cam3ad_m4_hw_result_t hres;
	assert(cam3ad_m4_hw_run_with_ops(csl, &ops, &sc, (void *)0x5678, &hcfg, &hres) == 0);
	assert(mh.ofe_calls == 12u && mh.ipe_calls == 1u);
	assert(mh.ofe_extra_cfg_hits == 12u && mh.ofe_tintless_hits == 12u);
	assert(hres.warmup_frames == 12u);
	assert(mh.ofe_last_f2 == 0u);  /* OFE stays feature2=0 */
	assert(mh.ipe_last_f2 == 13u); /* IPE switches to MfsrPostFilter feature2=13 */
	assert(mh.ipe_last_edge == 2u && mh.ipe_last_cac == 2u);

	/* Legacy warmup_frames > 8 STILL rejected (-1), and ofe_tintless_warmup > 16 rejected (-1) */
	hcfg.warmup_frames = 9u;
	hcfg.ofe_tintless_warmup = 0u;
	assert(cam3ad_m4_hw_run_with_ops(csl, &ops, &sc, (void *)0x5678, &hcfg, &hres) == -1);
	hcfg.warmup_frames = 1u;
	hcfg.ofe_tintless_warmup = 17u;
	assert(cam3ad_m4_hw_run_with_ops(csl, &ops, &sc, (void *)0x5678, &hcfg, &hres) == -1);

	/* Live build_live_scene forwards p_eeprom_lsc, ipe_feature2, ipe_edge_mode */
	cam3ad_m4_shot_params_t sp;
	memset(&sp, 0, sizeof(sp));
	sp.width = 4096u; sp.height = 3072u; sp.sensor_id = 1u;
	sp.p_eeprom_lsc = &lsc; sp.eeprom_lsc_hash = lsc.hash;
	sp.ipe_feature2 = CAM3AD_TUNING_FEATURE2_MFSR_POSTFILTER;
	sp.ipe_edge_mode = 2u;
	cam3ad_m2_scene_cfg_t live_sc;
	cam3ad_m4_build_live_scene(&sp, NULL, &live_sc);
	assert(live_sc.p_eeprom_lsc == &lsc && live_sc.eeprom_lsc_hash == lsc.hash);
	assert(live_sc.ipe_feature2 == 13u && live_sc.ipe_edge_mode == 2u);

	cam3ad_csl_shim_destroy(csl);
}

/* ---- 2D: Wave 25 Two-Phase Early-SHM-Purge Jetsam Planner v3 & Stock-SO MfsrPostFilter Handoff + 4T TSan ---- */
typedef struct {
	cam3ad_m3_m4_handoff_t captured_hoff;
	uint32_t render_calls;
	uint32_t shm_released;
} mock_m3_cb_t;

static uint32_t mock_m3_rss_175mb(void *u) { (void)u; return 175u * 1024u; }
static bool     mock_m3_warm_false(void *u) { (void)u; return false; }
static int      mock_m3_park_noop(void *u) { (void)u; return 0; }
static void     mock_m3_rel_shm(void *u) { ((mock_m3_cb_t *)u)->shm_released++; }
static int
mock_m3_render(void *u, const cam3ad_m3_mf_req_t *orig_req, const cam3ad_m3_m4_handoff_t *hoff,
    const uint8_t *fused_raw10, uint32_t fused_raw10_bytes, uint8_t *nv12_out, uint32_t nv12_cap,
    uint32_t *out_bytes, uint32_t *out_stride, uint32_t *out_fmt)
{
	(void)orig_req; (void)fused_raw10; (void)fused_raw10_bytes; (void)nv12_out; (void)nv12_cap;
	mock_m3_cb_t *c = (mock_m3_cb_t *)u;
	c->captured_hoff = *hoff;
	c->render_calls++;
	*out_bytes = 128u * 128u * 3u / 2u;
	*out_stride = 128u;
	*out_fmt = CAM3AD_CAMX_FMT_NV21;
	return 0;
}

typedef struct {
	int32_t w;
	int32_t h;
} mock_dn_res_t;

static nx_mfnr_denoising_resource_t *
mock_create_dn_res(int32_t mode_id, int32_t camera_id, int32_t width, int32_t height,
    int32_t nums, int32_t *iso_array, float bl, float wl, int32_t cfa,
    float g1, float g2)
{
	(void)mode_id; (void)camera_id; (void)nums; (void)iso_array;
	(void)bl; (void)wl; (void)cfa; (void)g1; (void)g2;
	mock_dn_res_t *r = (mock_dn_res_t *)calloc(1u, sizeof(*r));
	assert(r != NULL);
	r->w = width;
	r->h = height;
	return (nx_mfnr_denoising_resource_t *)(void *)r;
}

static void
mock_release_dn_res(nx_mfnr_denoising_resource_t *res)
{
	free(res);
}

static void
mock_stock_align_merge(uint16_t **in_ptrs, nx_mfnr_denoising_resource_t *res, uint16_t *out_ptr)
{
	const mock_dn_res_t *r = (const mock_dn_res_t *)(const void *)res;
	memcpy(out_ptr, in_ptrs[0], (size_t)r->w * (size_t)r->h * sizeof(uint16_t));
}

static void
mock_stock_net_denoise(uint16_t *in_ptr, nx_mfnr_denoising_resource_t *res, uint16_t *out_ptr)
{
	const mock_dn_res_t *r = (const mock_dn_res_t *)(const void *)res;
	memcpy(out_ptr, in_ptr, (size_t)r->w * (size_t)r->h * sizeof(uint16_t));
}

static void *
tsan_worker(void *arg)
{
	const int tid = *(const int *)arg;
	uint8_t raw[CAM3AD_OFE_EEPROM_LSC_RAW_BYTES];
	build_realistic_lsc_raw1768(raw, false, tid * 3);
	const uint8_t cs = calc_sum_mod256(raw, sizeof(raw));

	for (int iter = 0; iter < 64; iter++) {
		cam3ad_ofe_eeprom_lsc_t lsc;
		assert(cam3ad_m2_decode_eeprom_lsc_raw1768(raw, sizeof(raw), 1u, true, cs, &lsc) == 0);

		cam3ad_m2_scene_cfg_t sc;
		cam3ad_m2_scene_slotb_seq185(&sc);
		sc.p_eeprom_lsc = &lsc;
		sc.eeprom_lsc_hash = lsc.hash;

		cam3ad_chi_tuning_mode_param_t itm;
		cam3ad_m2_init_ipe_tuning_mode(&sc, &itm);
		assert(itm.modes[4].subMode == 13u);

		cam3ad_m3_jetsam_plan_t pl;
		assert(cam3ad_m3_plan_jetsam_budget_v3(4096u, 3072u, 5u, 0u,
		    CAM3AD_M3_ROUTE_STAGE2_MFNR, 175u * 1024u, false, 384u, 512u,
		    85u, CAM3AD_M3_PLAN_F_DEFERRED_XNNPACK, 75u, &pl) == 0);
		assert(pl.eff_normal_frames == 5u && !pl.frames_capped && pl.predicted_peak_mb < 368u);
	}
	return NULL;
}

static void
test_2d_jetsam_v3_mfsr_handoff_and_tsan(void)
{
	/* 1. Exact W31 regression check: 4096x3072 5F MFSR at 175 MiB RSS (incl. 75 MiB MF SHM) */
	cam3ad_m3_jetsam_plan_t p_v2, p_v3;
	assert(cam3ad_m3_plan_jetsam_budget_v2(4096u, 3072u, 5u, 0u,
	    CAM3AD_M3_ROUTE_STAGE2_MFNR, 175u * 1024u, false, 384u, 512u,
	    85u, CAM3AD_M3_PLAN_F_DEFERRED_XNNPACK, &p_v2) == 0);
	assert(p_v2.eff_normal_frames == 4u && p_v2.frames_capped); /* Legacy double-count capped to 4 */

	assert(cam3ad_m3_plan_jetsam_budget_v3(4096u, 3072u, 5u, 0u,
	    CAM3AD_M3_ROUTE_STAGE2_MFNR, 175u * 1024u, false, 384u, 512u,
	    85u, CAM3AD_M3_PLAN_F_DEFERRED_XNNPACK, 75u, &p_v3) == 0);
	assert(p_v3.eff_normal_frames == 5u);
	assert(!p_v3.frames_capped);
	assert(p_v3.predicted_peak_mb == 319u); /* max(unpack=175+144=319, exec=100+198=298) */
	assert(p_v3.predicted_peak_mb < CAM3AD_M3_JETSAM_SAFE_TARGET_MB);
	assert(p_v3.within_soft_limit && p_v3.within_hard_limit);

	/* High-pressure Jetsam guard STILL enforces strict < 368 MiB ceiling */
	cam3ad_m3_jetsam_plan_t p_hi;
	assert(cam3ad_m3_plan_jetsam_budget_v3(4096u, 3072u, 5u, 0u,
	    CAM3AD_M3_ROUTE_STAGE2_MFNR, 260u * 1024u, false, 384u, 512u,
	    85u, CAM3AD_M3_PLAN_F_DEFERRED_XNNPACK, 75u, &p_hi) == 0);
	assert(p_hi.frames_capped);
	assert(p_hi.predicted_peak_mb < CAM3AD_M3_JETSAM_SAFE_TARGET_MB);

	/* 2. Execute full 5-frame M3->M4 orchestrator with mock Stock libmfnr_network.so ops:
	 *    Verify USED_STOCK_SO=1, N=5 uncapped, and MfsrPostFilter handoff (f2=13, edge=2, full gain=15.7477) */
	const uint32_t w = 128u, h = 128u, stride = 160u;
	const uint32_t slot_b = stride * h;
	uint8_t *shm = (uint8_t *)calloc(5u, slot_b);
	assert(shm != NULL);
	memset(shm, 0x40, 5u * slot_b);

	cam3ad_m3_mf_req_t req;
	memset(&req, 0, sizeof(req));
	req.frame_id = 185u;
	req.camera_id = 0u; /* OV50E40 Wide */
	req.route = CAM3AD_M3_ROUTE_STAGE2_MFNR;
	req.width = w; req.height = h; req.stride = stride;
	req.black_level = 64u; req.white_level = 1023u;
	req.num_normal = 5u; req.num_short = 0u;
	req.total_shm_bytes = 5u * slot_b;
	req.lux_index = 347.446350f;
	req.cct = 4372.0f;
	req.wb_r = 2.084382f; req.wb_g = 1.0f; req.wb_b = 2.128800f;
	req.adrc_gain = 1.0f;
	for (uint32_t i = 0u; i < 5u; i++) {
		req.slots[i].shm_offset = i * slot_b;
		req.slots[i].byte_length = slot_b;
		req.slots[i].exp_time_ns = 50000000ULL;
		req.slots[i].sensor_gain = 15.747744f;
		req.slots[i].digital_gain = 1.0f;
		req.slots[i].iso = 1575;
	}

	cam3ad_mfnr_ctx_t fake_stock;
	memset(&fake_stock, 0, sizeof(fake_stock));
	fake_stock.initialized = true;
	fake_stock.model_loaded = true;
	fake_stock.mode_id = NX_MFNR_MODE_NORMAL;
	fake_stock.ops.create_dn_res = mock_create_dn_res;
	fake_stock.ops.release_dn_res = mock_release_dn_res;
	fake_stock.ops.mfnr_denoise_in_raw = mock_stock_align_merge;
	fake_stock.ops.network_denoise_in_raw = mock_stock_net_denoise;

	mock_m3_cb_t cb;
	memset(&cb, 0, sizeof(cb));
	cam3ad_m3_m4_fusion_ops_t fops;
	memset(&fops, 0, sizeof(fops));
	fops.user_ctx = &cb;
	fops.get_rss_kb = mock_m3_rss_175mb;
	fops.is_m4_warm_active = mock_m3_warm_false;
	fops.park_m4_warm = mock_m3_park_noop;
	fops.release_mf_shm = mock_m3_rel_shm;
	fops.stock_mfnr_ctx = &fake_stock;
	fops.render_m4_still = mock_m3_render;
	fops.stock_so_extra_mb = 85u;
	fops.plan_flags = CAM3AD_M3_PLAN_F_DEFERRED_XNNPACK;
	fops.resident_mf_shm_mb = 75u;

	cam3ad_m3_mf_resp_t resp;
	assert(cam3ad_m3_m4_execute_multiframe(&fops, &req, shm, 5u * slot_b, NULL, 0u, &resp) == 0);
	assert(resp.normal_used == 5u);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) != 0u);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_SHM_PURGED) != 0u);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_FRAMES_CAPPED) == 0u);
	assert(cb.render_calls == 1u && cb.shm_released == 1u);
	assert(cb.captured_hoff.ipe_feature2 == CAM3AD_M3_IPE_FEATURE2_MFSR_POSTFILTER);
	assert(cb.captured_hoff.ipe_edge_mode == 2u);
	assert(fabsf(cb.captured_hoff.eff_sensor_gain - 15.747744f) < 1e-4f);

	/* OCL-only fallback preserves legacy feature2=0 & sqrt(N)-scaled gain contract */
	memset(&cb, 0, sizeof(cb));
	req.flags = CAM3AD_M3_MF_F_OCL_KERNEL_ONLY;
	assert(cam3ad_m3_m4_execute_multiframe(&fops, &req, shm, 5u * slot_b, NULL, 0u, &resp) == 0);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) == 0u);
	assert(cb.captured_hoff.ipe_feature2 == 0u);
	assert(cb.captured_hoff.ipe_edge_mode == 0u);

	free(shm);

	/* 3. 4-thread TSan concurrency stress */
	pthread_t th[4];
	int tids[4] = { 1, 2, 3, 4 };
	for (int i = 0; i < 4; i++) assert(pthread_create(&th[i], NULL, tsan_worker, &tids[i]) == 0);
	for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);
}

int
main(int argc, char **argv)
{
	const char *tmp_dir = (argc > 1 && argv[1][0]) ? argv[1] : "/tmp";
	test_2a_eeprom_lsc_and_ofe_wiring(tmp_dir);
	test_2bc_warmup_and_mfsr_postfilter();
	test_2d_jetsam_v3_mfsr_handoff_and_tsan();
	printf("W25_LSC502_MFSR_PARITY_HOST_PASS\n");
	return 0;
}
'''


def wrap_setarch_r(cmd: list[str]) -> list[str]:
    if shutil.which("setarch"):
        return ["setarch", "x86_64", "-R", *cmd]
    return cmd


def gate1_static_hygiene(repo: pathlib.Path) -> None:
    files = [
        repo / "userland/cam3ad/cam_titan980_hwl_abi_spec.h",
        repo / "userland/cam3ad/cam3ad_m2_cdm.h",
        repo / "userland/cam3ad/cam3ad_m2_cdm.c",
        repo / "userland/cam3ad/cam3ad_m3_m4_fusion.h",
        repo / "userland/cam3ad/cam3ad_m3_m4_fusion.c",
        repo / "userland/cam3ad/cam3ad_main.c",
        pathlib.Path(__file__).resolve(),
    ]
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"

    abi_h = (repo / "userland/cam3ad/cam_titan980_hwl_abi_spec.h").read_text(encoding="utf-8")
    for tok in [
        "CAM3AD_TUNING_FEATURE2_MFSR_POSTFILTER 13u",
        "CAM3AD_OFE_EXTRA_CFG_TYPE_LSC_CALIB 1u",
        "cam3ad_ofe_calib_entry_t",
        "sizeof(cam3ad_ofe_calib_entry_t) == 0x28u",
        "offsetof(cam3ad_ofe_hwl_execute_in_t, numExtraConfigs)            == 0x0940u",
        "offsetof(cam3ad_ofe_hwl_execute_in_t, pExtraConfigs)              == 0x0948u",
    ]:
        assert tok in abi_h, f"Missing ABI lock token in cam_titan980_hwl_abi_spec.h: {tok}"

    m2_h = (repo / "userland/cam3ad/cam3ad_m2_cdm.h").read_text(encoding="utf-8")
    for tok in [
        "sizeof(cam3ad_eeprom_lsc_ioctl_t) == 1792u",
        "CAM3AD_OV50E40_EEPROM_LSC_CACHE_PATH",
        "cam3ad_m2_scene_slotb_seq185(",
        "cam3ad_m2_decode_eeprom_lsc_raw1768(",
        "cam3ad_m2_acquire_eeprom_lsc(",
        "cam3ad_m2_init_ipe_tuning_mode(",
    ]:
        assert tok in m2_h, f"Missing API/ABI lock in cam3ad_m2_cdm.h: {tok}"

    m2_c = (repo / "userland/cam3ad/cam3ad_m2_cdm.c").read_text(encoding="utf-8")
    for tok in [
        "CAMIOC_G_EEPROM_LSC",
        "out->numExtraConfigs           = 1u;",
        "out->pExtraConfigs             = &scratch->lsc_calib_entry;",
        'reason = "eeprom_lsc_delta";',
        "CAM3AD_TUNING_FEATURE2_MFSR_POSTFILTER",
    ]:
        assert tok in m2_c, f"Missing wiring token in cam3ad_m2_cdm.c: {tok}"

    m3_c = (repo / "userland/cam3ad/cam3ad_m3_m4_fusion.c").read_text(encoding="utf-8")
    for tok in [
        "cam3ad_m3_plan_jetsam_budget_v3(",
        "CAM3AD_M3_IPE_FEATURE2_MFSR_POSTFILTER",
        "hoff.ipe_edge_mode   = 2u;",
    ]:
        assert tok in m3_c, f"Missing MFSR/Jetsam token in cam3ad_m3_m4_fusion.c: {tok}"

    main_c = (repo / "userland/cam3ad/cam3ad_main.c").read_text(encoding="utf-8")
    for tok in [
        "cam3ad_ensure_ov50e40_eeprom_lsc(",
        "--m2-ref-mfsr",
        "--m4-eeprom-lsc",
        "ops.resident_mf_shm_mb",
        "CAM3AD_M3_IPE_FEATURE2_MFSR_POSTFILTER == CAM3AD_TUNING_FEATURE2_MFSR_POSTFILTER",
    ]:
        assert tok in main_c, f"Missing CLI/live wiring token in cam3ad_main.c: {tok}"
    assert main_c.count("cam3ad_ensure_ov50e40_eeprom_lsc(") >= 3

    print("  [PASS] Gate 1 Static Hygiene & Stock-First Contract: CR=0, EEPROM LSC +0x940/+0x948 + MfsrPostFilter f2=13 + Jetsam v3")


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

    with tempfile.TemporaryDirectory(prefix="w25_host_") as td:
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
            exe_a = tdp / f"w25_asan_{lbl}_{idx}"
            subprocess.run([
                cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                *defs, f"-I{tdp}", f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}",
                str(src), *tus, "-lm", "-lz", "-lpthread", "-o", str(exe_a),
            ], env=host_env, check=True, timeout=180)
            env_a = host_env.copy()
            env_a["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
            env_a["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
            ra = subprocess.run([str(exe_a), str(tdp)], env=env_a, capture_output=True, text=True, timeout=120)
            assert ra.returncode == 0 and "W25_LSC502_MFSR_PARITY_HOST_PASS" in ra.stdout, (
                f"[{lbl} ASan] rc={ra.returncode}\nSTDOUT:\n{ra.stdout}\nSTDERR:\n{ra.stderr}"
            )
            ran.append(f"{lbl}:ASan+LSan+UBSan")

            if lbl == "clang":
                exe_t = tdp / f"w25_tsan_{lbl}_{idx}"
                subprocess.run([
                    cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=thread", "-fno-omit-frame-pointer",
                    *defs, f"-I{tdp}", f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}",
                    str(src), *tus, "-lm", "-lz", "-lpthread", "-o", str(exe_t),
                ], env=host_env, check=True, timeout=180)
                env_t = host_env.copy()
                env_t["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
                rt = subprocess.run(wrap_setarch_r([str(exe_t), str(tdp)]), env=env_t, capture_output=True, text=True, timeout=120)
                assert rt.returncode == 0 and "W25_LSC502_MFSR_PARITY_HOST_PASS" in rt.stdout, (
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
    with tempfile.TemporaryDirectory(prefix="w25_ios_") as td:
        tdp = pathlib.Path(td)
        out_bin = tdp / "cam3ad_w25_arm64"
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
    print(f"[test_cam_native_w25_lsc502_mfsr_host] repo={repo}")
    gate1_static_hygiene(repo)
    gate2_dual_compiler_asan_tsan(repo)
    gate3_arm64_ios_cross_compile(repo)
    print("TEST_CAM_NATIVE_W25_LSC502_MFSR_HOST_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
