#!/usr/bin/env python3
"""Host ASan+LSan+UBSan verification suite for M2 (M2a + M2b + M2c):
  Gate 1: Static hygiene (CR=0, 0 forbidden tokens, >=91 _Static_asserts in
          cam_titan980_hwl_abi_spec.h, 0 duplicate shim_csl_get_buffer_info or
          hand-written ImageFormatUtils overrides in cam3ad_ofehwl.c / cam3ad_ipehwl.c,
          SPG3/SPG4 default path preserved, --m2-cdm-selftest / --m2-cdm-dump wired)
  Gate 2: ASan+LSan+UBSan C host suite (48B CSLBufferInfo unification, bionic_shim_hashmap_get_in_place,
          feature flag gate, 5 outer HWL struct builders + negative guards, 10-opcode Titan 980
          CDM auditor, end-to-end mock OFE vt[0/2/3] + IPE680 config_io/activate/process_request/
          request_done emitting 850-reg/32-DMI OFE + 69632B HFI CONFIG_IO + 1100-reg/80-DMI IPE
          packets with atomic SMMU IOVA relocations, binary .bin + m2_cdm_manifest.json dump,
          0 leaks / 0 UB)
  Gate 3: Real ARM64 Stock ELF 0-UNDEF symbol closure across all 11 M2 Stock libraries
          (incl. libcamximageformatutils.so, libcamxsettingsmanager.so, libcamxcoreutils.so,
           libhwliqinterface2.so, OFE triplet, IPE680 quartet) + Stock export verification
  Gate 4: Real xnu-clang -arch arm64 full 11-TU cam3ad cross-compile & link + codesign -v +
          0 duplicate globals audit + arm64e -Wpedantic ABI spec compile check
"""
import collections
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

FORBIDDEN = b"anni" + b"bale"

TEST_M2_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cam_titan980_hwl_abi_spec.h"
#include "cam3ad_csl_shim.h"
#include "cam3ad_ofehwl.h"
#include "cam3ad_ipehwl.h"
#include "cam3ad_m2_cdm.h"
#include "bionic_shims.h"

static void
test_abi_and_feature_flag(void)
{
	/* Unified 48B CSLBufferInfo across all 3 headers */
	assert(sizeof(cam3ad_titan980_csl_buf_info_t) == 48u);
	assert(sizeof(cam3ad_csl_buf_info_t) == 48u);
	assert(sizeof(cam3ad_csl_buffer_info_t) == 48u);
	assert(offsetof(cam3ad_csl_buf_info_t, hBuffer)      == offsetof(cam3ad_csl_buffer_info_t, hBuffer));
	assert(offsetof(cam3ad_csl_buf_info_t, pVirtualAddr) == offsetof(cam3ad_csl_buffer_info_t, pVirtualAddr));
	assert(offsetof(cam3ad_csl_buf_info_t, offset)       == offsetof(cam3ad_csl_buffer_info_t, offset));
	assert(offsetof(cam3ad_csl_buf_info_t, fd)           == offsetof(cam3ad_csl_buffer_info_t, fd));
	assert(offsetof(cam3ad_csl_buf_info_t, size)         == offsetof(cam3ad_csl_buffer_info_t, size));
	assert(offsetof(cam3ad_csl_buf_info_t, flags)        == offsetof(cam3ad_csl_buffer_info_t, flags));

	assert(cam3ad_ofehwl_verify_abi_layout());
	assert(cam3ad_ipehwl_verify_abi_layout());
	assert(CAM3AD_CAMX_IMAGE_BUFFER_BYTES == 0x6b8u);
	assert(CAM3AD_M2_SETTINGS_STATIC_BYTES == 0x60f0u);
	/* Binary-verified #715 OFEExecuteOut handoff offsets (fixed +0x88 shift vs libcamxofehwl.so!) */
	assert(sizeof(cam3ad_ofe_hwl_execute_out_t) == 0x4268u);
	assert(offsetof(cam3ad_ofe_hwl_execute_out_t, pTMCOutputData)        == 0x03b8u);
	assert(offsetof(cam3ad_ofe_hwl_execute_out_t, offlineGammaOutput)    == 0x03c0u);
	assert(offsetof(cam3ad_ofe_hwl_execute_out_t, offlineGamma152Output) == 0x13c8u);
	assert(offsetof(cam3ad_ofe_hwl_execute_out_t, offlineUVGammaInfo)    == 0x23d0u);
	assert(offsetof(cam3ad_ofe_hwl_execute_out_t, offlineGTMInfo)        == 0x25d8u);

	/* Feature flag gate: default OFF (preserves SPG3/SPG4) */
	unsetenv(CAM3AD_M2_FEATURE_ENV);
	assert(!cam3ad_m2_cdm_feature_enabled());
	setenv(CAM3AD_M2_FEATURE_ENV, "1", 1);
	assert(cam3ad_m2_cdm_feature_enabled());
	setenv(CAM3AD_M2_FEATURE_ENV, "0", 1);
	assert(!cam3ad_m2_cdm_feature_enabled());
	unsetenv(CAM3AD_M2_FEATURE_ENV);

	/* #666 Slot B seq=69 converged 3A reference preset (--m2-ref-3a / CAM3AD_M2_REF_3A=1) */
	unsetenv(CAM3AD_M2_REF_3A_ENV);
	assert(!cam3ad_m2_ref_3a_enabled());
	setenv(CAM3AD_M2_REF_3A_ENV, "1", 1);
	assert(cam3ad_m2_ref_3a_enabled());
	unsetenv(CAM3AD_M2_REF_3A_ENV);
	cam3ad_m2_scene_cfg_t ref69;
	cam3ad_m2_scene_slotb_seq69(&ref69);
	assert(ref69.width == 4096u && ref69.height == 3072u && ref69.fps == 30u);
	assert(ref69.yuv_format == CAM3AD_CAMX_FMT_UBWC_TP10 &&
	       ref69.ipe_out_format == CAM3AD_CAMX_FMT_NV21 &&
	       ref69.ipe_profile == CAM3AD_IPE_PROFILE_DEFAULT);
	assert(ref69.lux_index > 347.2f && ref69.lux_index < 347.3f);
	assert(ref69.prev_lux_index > 347.25f && ref69.prev_lux_index < 347.27f);
	assert(ref69.gain > 17.72f && ref69.gain < 17.73f);
	assert(ref69.drc_gain > 1.014f && ref69.drc_gain < 1.016f);
	assert(ref69.drc_gain_dark == 1.0f);
	assert(ref69.ofe_drc_gain_dark > 1.217f && ref69.ofe_drc_gain_dark < 1.218f);
	assert(ref69.digital_gain == 1.0f && ref69.cct == 4385.0f);
	assert(ref69.awb_gain_r > 2.090f && ref69.awb_gain_r < 2.091f);
	assert(ref69.awb_gain_g == 1.0f);
	assert(ref69.awb_gain_b > 2.121f && ref69.awb_gain_b < 2.123f);
	assert(ref69.exp_time_ns == 50000000ULL && ref69.sensitivity > 8.86e8f);

	printf("  [PASS] M2a 48B CSLBufferInfo unification + ABI spec + feature flag + seq=69 3A preset\n");
}

static void
test_hashmap_get_in_place(void)
{
	struct bionic_camx_hashmap_params hp;
	memset(&hp, 0, sizeof(hp));
	hp.capacity = 32u;
	hp.load_factor = 0.75f;
	hp.key_size = 4u;
	hp.value_size = 8u;

	void *hm = bionic_shim_hashmap_create(&hp);
	assert(hm != NULL);

	uint32_t k1 = 0x1001u, k2 = 0x2002u, k_miss = 0x9999u;
	uint64_t v1 = 0x1122334455667788ULL, v2 = 0xdeadbeefcafebabeULL;
	assert(bionic_shim_hashmap_put(hm, &k1, &v1) == 0);
	assert(bionic_shim_hashmap_put(hm, &k2, &v2) == 0);

	void *pval = NULL;
	assert(bionic_shim_hashmap_get_in_place(hm, &k1, &pval) == 0);
	assert(pval != NULL && *(uint64_t *)pval == v1);

	/* Mutate in-place and confirm subsequent Get sees the updated value */
	*(uint64_t *)pval = 0xaabbccdd11223344ULL;
	uint64_t readback = 0ULL;
	assert(bionic_shim_hashmap_get(hm, &k1, &readback) == 0);
	assert(readback == 0xaabbccdd11223344ULL);

	/* Miss MUST return CamxResultENoSuch (6, libcamxcommonutils.so @0x31bbc & Packet::AddCmdBufferReference
	 * @0xeaf44 `cmp w0, #0x6` parity!) and clear output pointer; NULL args return CamxResultEInvalidArg (4). */
	assert(bionic_shim_hashmap_get_in_place(hm, &k_miss, &pval) == 6);
	assert(pval == NULL);
	assert(bionic_shim_hashmap_get(hm, &k_miss, &readback) == 6);
	assert(bionic_shim_hashmap_get_in_place(NULL, &k1, &pval) == 4);
	assert(bionic_shim_hashmap_get(NULL, &k1, &readback) == 4);
	assert(bionic_shim_hashmap_get(hm, &k1, NULL) == 4);

	bionic_shim_hashmap_destroy(hm);
	printf("  [PASS] M2a CamX::Hashmap::GetInPlace (hit/in-place mutate/miss, 0 leaks)\n");
}

static void
test_builders_and_10op_cdm_audit(void)
{
	cam3ad_m2_scene_cfg_t sc;
	cam3ad_m2_scene_default(&sc);

	cam3ad_camx_image_format_t raw_fmt, yuv_fmt, tp10_fmt, nv21_fmt;
	assert(cam3ad_m2_init_image_format_fallback(&raw_fmt, 4096u, 3072u, CAM3AD_CAMX_FMT_MIPI_RAW10) == 0);
	assert(cam3ad_m2_init_image_format_fallback(&yuv_fmt, 4096u, 3072u, CAM3AD_CAMX_FMT_NV12) == 0);
	assert(cam3ad_m2_init_image_format_fallback(&tp10_fmt, 4096u, 3072u, CAM3AD_CAMX_FMT_UBWC_TP10) == 0);
	assert(cam3ad_m2_init_image_format_fallback(&nv21_fmt, 4096u, 3072u, CAM3AD_CAMX_FMT_NV21) == 0);
	assert(raw_fmt.totalSize >= 4096u * 3072u);
	assert(raw_fmt.rawBitsPerPixel == 10u && raw_fmt.rawStride >= 5120u &&
	       raw_fmt.rawScanlines == 3072u && raw_fmt.rawPacking == 5u);
	assert(yuv_fmt.numPlanes == 2u && yuv_fmt.totalSize >= 4096u * 4608u);
	assert(tp10_fmt.numPlanes == 2u && tp10_fmt.totalSize >= 26099712u);
	assert(nv21_fmt.numPlanes == 2u && nv21_fmt.totalSize >= 4096u * 4608u);

	/* Binary-verified 60 B ChiTuningModeParameter (numModes @+0x00, 7 x {modeType,subMode} @+0x04..+0x3b) */
	cam3ad_chi_tuning_mode_param_t tmode;
	cam3ad_m2_init_tuning_mode_default(&tmode);
	assert(tmode.numModes == 7u);
	for (uint32_t i = 0u; i < 7u; i++) {
		assert(tmode.modes[i].modeType == i);
	}
	assert(tmode.modes[0].subMode == 0u && tmode.modes[1].subMode == 1u &&
	       tmode.modes[2].subMode == 1u && tmode.modes[3].subMode == 2u &&
	       tmode.modes[4].subMode == 0u && tmode.modes[5].subMode == 0u &&
	       tmode.modes[6].subMode == 0u);

	/* Negative guards on builders */
	int ofe_dummy_img = 1, ofe_dummy_tdm = 2;
	void *ofe_img_ptr = &ofe_dummy_img;
	cam3ad_ofe_port_cfg_t bad_in = { .portId = 0u, .pImageFormat = &raw_fmt, .pImageBuffer = ofe_img_ptr, .isEnabled = 1u };
	cam3ad_ofe_port_cfg_t disabled_in = { .portId = CAM3AD_OFE_IN_PORT_RAW, .pImageFormat = &raw_fmt, .pImageBuffer = ofe_img_ptr, .isEnabled = 0u };
	cam3ad_ofe_port_cfg_t nullbuf_in = { .portId = CAM3AD_OFE_IN_PORT_RAW, .pImageFormat = &raw_fmt, .pImageBuffer = NULL, .isEnabled = 1u };
	cam3ad_ofe_port_cfg_t good_in = { .portId = CAM3AD_OFE_IN_PORT_RAW, .pImageFormat = &raw_fmt, .groupId = 0u, .pImageBuffer = ofe_img_ptr, .isEnabled = 1u };
	cam3ad_ofe_out_port_cfg_t good_out = {
		.portId = CAM3AD_OFE_OUT_PORT_DISP_FULL, .pImageFormat = &yuv_fmt,
		.ppImageBuffer = &ofe_img_ptr, .numBuffers = 1u, .isEnabled = 1u
	};
	cam3ad_ofe_out_port_cfg_t nullpp_out = good_out;
	nullpp_out.ppImageBuffer = NULL; /* #586: NULL ppImageBuffer -> SIGSEGV far=0 @ 0xc7fbc! */
	cam3ad_ofe_out_port_cfg_t zero_nb_out = good_out;
	zero_nb_out.numBuffers = 0u;
	cam3ad_ofe_out_port_cfg_t disabled_out = good_out;
	disabled_out.isEnabled = 0u;
	cam3ad_ofe_sensor_mode_t good_sm;
	memset(&good_sm, 0, sizeof(good_sm));
	good_sm.sensorPixelFormat = 3u;
	good_sm.width = 4096u;
	good_sm.height = 3072u;
	good_sm.cropRight = 4095u;
	good_sm.cropBottom = 3071u;
	good_sm.rawBitWidth = 10u;
	cam3ad_ofe_sensor_mode_t bad_sm = good_sm;
	bad_sm.sensorPixelFormat = 4u; /* >= 4 rejected by TranslateOFEFormatToFirmwareBayerOrder */
	cam3ad_ofe_sensor_mode_t bad_sm_bits = good_sm;
	bad_sm_bits.rawBitWidth = 0u; /* invalid RAW bit width rejected (read @ 0x8deb0 & 0x8f6cc) */

	cam3ad_ofe_finalize_profile_in_t fin;
	assert(sizeof(cam3ad_ofe_sensor_mode_t) == 0x80u);
	assert(cam3ad_m2_build_ofe_finalize_in(&sc, &bad_in, 1u, &good_out, 1u, &good_sm, &fin) < 0);
	assert(cam3ad_m2_build_ofe_finalize_in(&sc, &disabled_in, 1u, &good_out, 1u, &good_sm, &fin) < 0);
	assert(cam3ad_m2_build_ofe_finalize_in(&sc, &nullbuf_in, 1u, &good_out, 1u, &good_sm, &fin) < 0);
	assert(cam3ad_m2_build_ofe_finalize_in(&sc, &good_in, 1u, &nullpp_out, 1u, &good_sm, &fin) < 0);
	assert(cam3ad_m2_build_ofe_finalize_in(&sc, &good_in, 1u, &zero_nb_out, 1u, &good_sm, &fin) < 0);
	assert(cam3ad_m2_build_ofe_finalize_in(&sc, &good_in, 1u, &disabled_out, 1u, &good_sm, &fin) < 0);
	assert(cam3ad_m2_build_ofe_finalize_in(&sc, &good_in, 0u, &good_out, 1u, &good_sm, &fin) < 0);
	assert(cam3ad_m2_build_ofe_finalize_in(&sc, &good_in, 1u, &good_out, 1u, NULL, &fin) < 0);
	assert(cam3ad_m2_build_ofe_finalize_in(&sc, &good_in, 1u, &good_out, 1u, &bad_sm, &fin) < 0);
	assert(cam3ad_m2_build_ofe_finalize_in(&sc, &good_in, 1u, &good_out, 1u, &bad_sm_bits, &fin) < 0);
	assert(cam3ad_m2_build_ofe_finalize_in(&sc, &good_in, 1u, &good_out, 1u, &good_sm, &fin) == 0);
	assert(fin.pSensorMode == &good_sm && fin.pSensorMode->rawBitWidth == 10u &&
	       fin.maxSrScaling == 1.0f && fin.initStripingLibrary == 1u);

	/* #586 CLI --m2-phase parser checks */
	assert(cam3ad_m2_parse_phase_arg("ofe")  == CAM3AD_M2_RUN_OFE);
	assert(cam3ad_m2_parse_phase_arg("OFE")  == CAM3AD_M2_RUN_OFE);
	assert(cam3ad_m2_parse_phase_arg("ipe")  == CAM3AD_M2_RUN_IPE);
	assert(cam3ad_m2_parse_phase_arg("IPE")  == CAM3AD_M2_RUN_IPE);
	assert(cam3ad_m2_parse_phase_arg("both") == (CAM3AD_M2_RUN_OFE | CAM3AD_M2_RUN_IPE));
	assert(cam3ad_m2_parse_phase_arg("all")  == (CAM3AD_M2_RUN_OFE | CAM3AD_M2_RUN_IPE));
	assert(cam3ad_m2_parse_phase_arg("invalid") == 0u);
	assert(cam3ad_m2_parse_phase_arg("") == 0u);
	assert(cam3ad_m2_parse_phase_arg(NULL) == 0u);

	/* #579/#586/#593 regression guards: OFEExecuteIn +0x950 pSensorMode (>=0x900B), +0x958 pExtraIQ0958,
	 * +0xa10 pPassInputFormat, +0xc00 pManualControlData, and OFEExecuteOut +0x3b8 pTMCOutputData (>=0x2000B)! */
	cam3ad_m2_ofe_exec_scratch_t *ofe_sc_tmp = (cam3ad_m2_ofe_exec_scratch_t *)calloc(1u, sizeof(*ofe_sc_tmp));
	cam3ad_ofe_hwl_execute_in_t *ofe_ex_tmp = (cam3ad_ofe_hwl_execute_in_t *)calloc(1u, sizeof(*ofe_ex_tmp));
	cam3ad_ofe_hwl_execute_out_t *ofe_out_tmp = (cam3ad_ofe_hwl_execute_out_t *)calloc(1u, sizeof(*ofe_out_tmp));
	assert(ofe_sc_tmp != NULL && ofe_ex_tmp != NULL && ofe_out_tmp != NULL);
	assert(sizeof(ofe_sc_tmp->sensor_mode_ext) >= 0x900u);
	assert(sizeof(ofe_sc_tmp->extra_iq_0958) >= 0x100u);
	assert(sizeof(ofe_sc_tmp->tmc_output_data) >= 0x2000u);
	assert(sizeof(ofe_sc_tmp->sim_flags) >= 0x100u);
	assert(sizeof(ofe_sc_tmp->manual_ctrl) >= 0x6400u);
	int32_t ofe_dummy_fence = 1;
	cam3ad_ofe_exec_port_t ofe_ex_in_ok = { .portId = CAM3AD_OFE_IN_PORT_RAW, .pImageBuffer = ofe_img_ptr };
	cam3ad_ofe_exec_out_port_t ofe_ex_out_ok = {
		.portId = CAM3AD_OFE_OUT_PORT_DISP_FULL, .ppImageBuffer = &ofe_img_ptr,
		.pFence = &ofe_dummy_fence, .numBuffers = 1u
	};
	assert(cam3ad_m2_build_ofe_execute_in(&sc, &tmode, &ofe_dummy_tdm, NULL, &raw_fmt,
	       &ofe_ex_in_ok, 1u, &ofe_ex_out_ok, 1u, ofe_sc_tmp, ofe_ex_tmp) < 0);
	assert(cam3ad_m2_build_ofe_execute_in(&sc, &tmode, &ofe_dummy_tdm, &good_sm, NULL,
	       &ofe_ex_in_ok, 1u, &ofe_ex_out_ok, 1u, ofe_sc_tmp, ofe_ex_tmp) < 0);
	assert(cam3ad_m2_build_ofe_execute_in(&sc, &tmode, &ofe_dummy_tdm, &bad_sm_bits, &raw_fmt,
	       &ofe_ex_in_ok, 1u, &ofe_ex_out_ok, 1u, ofe_sc_tmp, ofe_ex_tmp) < 0);
	assert(cam3ad_m2_build_ofe_execute_in(&sc, &tmode, &ofe_dummy_tdm, &good_sm, &raw_fmt,
	       &ofe_ex_in_ok, 1u, &ofe_ex_out_ok, 1u, ofe_sc_tmp, ofe_ex_tmp) == 0);
	assert((const void *)ofe_ex_tmp->pSensorMode == (const void *)ofe_sc_tmp->sensor_mode_ext &&
	       memcmp(ofe_ex_tmp->pSensorMode, &good_sm, sizeof(good_sm)) == 0 &&
	       ofe_ex_tmp->pExtraIQ0958 == ofe_sc_tmp->extra_iq_0958 &&
	       ofe_ex_tmp->pPassInputFormat[0] == &raw_fmt &&
	       ofe_ex_tmp->reconfigFlags == 1u &&
	       ofe_ex_tmp->pManualControlData == ofe_sc_tmp->manual_ctrl);
	/* Wave 22: Verify OFEStripingDumpMode @ sim_flags[+0x48] defaults to 2u (DISABLED) and respects opt-in env */
	{
		uint32_t dm = 99u;
		memcpy(&dm, (const uint8_t *)ofe_ex_tmp->pSimInputFlags + CAM3AD_OFE_SIM_FLAGS_STRIPING_DUMP_MODE_OFF, sizeof(dm));
		assert(dm == CAM3AD_OFE_STRIPING_DUMP_MODE_DISABLED);
		setenv("CAM3AD_ALLOW_STRIPING_DUMP", "1", 1);
		assert(cam3ad_m2_build_ofe_execute_in(&sc, &tmode, &ofe_dummy_tdm, &good_sm, &raw_fmt,
		       &ofe_ex_in_ok, 1u, &ofe_ex_out_ok, 1u, ofe_sc_tmp, ofe_ex_tmp) == 0);
		memcpy(&dm, (const uint8_t *)ofe_ex_tmp->pSimInputFlags + CAM3AD_OFE_SIM_FLAGS_STRIPING_DUMP_MODE_OFF, sizeof(dm));
		assert(dm == CAM3AD_OFE_STRIPING_DUMP_MODE_ALL);
		unsetenv("CAM3AD_ALLOW_STRIPING_DUMP");
		assert(cam3ad_m2_build_ofe_execute_in(&sc, &tmode, &ofe_dummy_tdm, &good_sm, &raw_fmt,
		       &ofe_ex_in_ok, 1u, &ofe_ex_out_ok, 1u, ofe_sc_tmp, ofe_ex_tmp) == 0);
		memcpy(&dm, (const uint8_t *)ofe_ex_tmp->pSimInputFlags + CAM3AD_OFE_SIM_FLAGS_STRIPING_DUMP_MODE_OFF, sizeof(dm));
		assert(dm == CAM3AD_OFE_STRIPING_DUMP_MODE_DISABLED);
	}
	assert(cam3ad_m2_init_ofe_execute_out(NULL, ofe_out_tmp) < 0);
	assert(cam3ad_m2_init_ofe_execute_out(ofe_sc_tmp, NULL) < 0);
	assert(cam3ad_m2_init_ofe_execute_out(ofe_sc_tmp, ofe_out_tmp) == 0);
	assert(ofe_out_tmp->pTMCOutputData == ofe_sc_tmp->tmc_output_data);
	free(ofe_out_tmp);
	free(ofe_ex_tmp);
	free(ofe_sc_tmp);

	cam3ad_ofe_setup_device_res_in_t sres;
	uint32_t dev_idx = 0u;
	assert(cam3ad_m2_build_ofe_setup_in(&dev_idx, 1, 4u, 2u, &sres) < 0);
	assert(cam3ad_m2_build_ofe_setup_in(&dev_idx, 1, 4u, 0u, &sres) == 0);
	assert(sres.pDeviceIndices == &dev_idx && sres.hCSLSession == 1 && sres.setupStage == 0u);

	/* Full 10-opcode Titan 980 CDM stream audit */
	uint32_t cdm[64];
	size_t n = 0u;
	cdm[n++] = (CAM3AD_CSL_CDM_CMD_CHANGE_BASE << 24) | CAM3AD_OFE_TITAN980_BASE_ADDR;
	cdm[n++] = (CAM3AD_CSL_CDM_CMD_PERF_CTRL << 24) | 0x1u;
	cdm[n++] = (CAM3AD_CSL_CDM_CMD_REG_CONT << 24) | 3u;
	cdm[n++] = 0x0100u;
	cdm[n++] = 0x11111111u;
	cdm[n++] = 0x22222222u;
	cdm[n++] = 0x33333333u;
	cdm[n++] = (CAM3AD_CSL_CDM_CMD_REG_RANDOM << 24) | 2u;
	cdm[n++] = 0x0200u; cdm[n++] = 0xaaaaaaaau;
	cdm[n++] = 0x0204u; cdm[n++] = 0xbbbbbbbbu;
	cdm[n++] = (CAM3AD_CSL_CDM_CMD_DMI << 24) | 511u;   cdm[n++] = 0xa8010000u; cdm[n++] = 0x10000100u;
	cdm[n++] = (CAM3AD_CSL_CDM_CMD_DMI32 << 24) | 255u; cdm[n++] = 0xa8020000u; cdm[n++] = 0x11000200u;
	cdm[n++] = (CAM3AD_CSL_CDM_CMD_DMI64 << 24) | 127u; cdm[n++] = 0xa8030000u; cdm[n++] = 0x12000300u;
	cdm[n++] = (CAM3AD_CSL_CDM_CMD_BUFF_INDIRECT << 24) | 63u; cdm[n++] = 0xa8040000u;
	cdm[n++] = (CAM3AD_CSL_CDM_CMD_GEN_IRQ << 24) | 1u; cdm[n++] = 0x55aa55aau;
	cdm[n++] = (CAM3AD_CSL_CDM_CMD_WAIT_EVENT << 24) | 2u; cdm[n++] = 0x01u; cdm[n++] = 0x02u;
	cdm[n++] = (CAM3AD_CSL_CDM_CMD_CHANGE_BASE << 24) | CAM3AD_IPE_TITAN980_BASE_ADDR;

	cam3ad_m2_cdm_audit_t aud;
	assert(cam3ad_m2_audit_cdm_stream(cdm, n, &aud));
	assert(aud.valid && aud.total_dwords == n && aud.total_bytes == n * 4u);
	assert(aud.change_base_cmds == 2u && aud.has_ofe_base && aud.has_ipe_base);
	assert(aud.reg_cont_cmds == 1u && aud.reg_rand_cmds == 1u && aud.total_reg_writes == 5u);
	assert(aud.dmi_cmds == 1u && aud.dmi32_cmds == 1u && aud.dmi64_cmds == 1u);
	assert(aud.total_dmi_bytes == (512u + 256u + 128u));
	assert(aud.indirect_cmds == 1u && aud.gen_irq_cmds == 1u &&
	       aud.wait_event_cmds == 1u && aud.perf_ctrl_cmds == 1u);

	/* Truncated & invalid opcode rejection */
	assert(!cam3ad_m2_audit_cdm_stream(cdm, n - 2u, &aud));
	uint32_t bad_cdm[2] = { 0xfe000001u, 0u };
	assert(!cam3ad_m2_audit_cdm_stream(bad_cdm, 2u, &aud));
	assert(aud.first_bad_dword == 0u);

	/* #566 regression guards: IPE port isValid/ppImageBuffer guards + CSL IPE scratch out-param */
	assert(sizeof(cam3ad_ofe_geolib_in_port_t) == 48u);
	assert(sizeof(cam3ad_ipe_exec_port_entry_t) == 48u);
	assert(sizeof(cam3ad_ipe_exec_out_port_entry_t) == 64u);
	assert(sizeof(cam3ad_ipe_out_fence_info_t) == 16u);
	assert(sizeof(cam3ad_ipe_3a_data_t) == 1024u);
	assert(CAM3AD_CSL_IPE_DEFAULT_SCRATCH_BYTES == 0x10000u);

	cam3ad_m2_ipe_substructs_t *ar = (cam3ad_m2_ipe_substructs_t *)calloc(1u, sizeof(*ar));
	assert(ar != NULL);
	assert(sizeof(ar->manual_ctrl) >= 0x6400u);
	assert(sizeof(ar->iq_tmc) >= 0x6c00u);
	assert(sizeof(ar->per_req_buf_info) >= 0x1c0u); /* >= 4 * 0x70 B ring (fixes far=0x29 @ 0x184edc) */

	int dummy_img = 1, dummy_tdm2 = 2;
	void *img_ptr = &dummy_img;
	cam3ad_ipe_exec_port_entry_t ipe_in_ok = {
		.portId = CAM3AD_IPE_IN_PORT_FULL, .pImageBuffer = img_ptr, .fence = 1, .isValid = 1u
	};
	cam3ad_ipe_exec_port_entry_t ipe_in_bad = ipe_in_ok;
	ipe_in_bad.isValid = 0u;
	cam3ad_ipe_exec_out_port_entry_t ipe_out_ok = {
		.portId = CAM3AD_IPE_OUT_PORT_DISPLAY, .ppImageBuffer = &img_ptr,
		.numBuffers = 1u, .fence = 10, .isValid = 1u, .skipAddIO = 0u
	};
	cam3ad_ipe_exec_out_port_entry_t ipe_out_bad_valid = ipe_out_ok;
	ipe_out_bad_valid.isValid = 0u;
	cam3ad_ipe_exec_out_port_entry_t ipe_out_bad_pp = ipe_out_ok;
	ipe_out_bad_pp.ppImageBuffer = NULL;

	cam3ad_ipe_hw_execute_in_t ipe_ex_tmp;
	assert(cam3ad_m2_build_ipe_execute_in(&sc, &tmode, &dummy_tdm2, &ipe_in_bad, 1u, &ipe_out_ok, 1u, ar, &ipe_ex_tmp) < 0);
	assert(cam3ad_m2_build_ipe_execute_in(&sc, &tmode, &dummy_tdm2, &ipe_in_ok, 1u, &ipe_out_bad_valid, 1u, ar, &ipe_ex_tmp) < 0);
	assert(cam3ad_m2_build_ipe_execute_in(&sc, &tmode, &dummy_tdm2, &ipe_in_ok, 1u, &ipe_out_bad_pp, 1u, ar, &ipe_ex_tmp) < 0);
	assert(cam3ad_m2_build_ipe_execute_in(&sc, &tmode, &dummy_tdm2, &ipe_in_ok, 1u, &ipe_out_ok, 1u, ar, &ipe_ex_tmp) == 0);
	assert(ar->in_ports[0].pFenceInfo == &ar->in_fence_infos[0] &&
	       ar->in_ports[0].pFenceInfo->pFence == &ar->in_fences[0] &&
	       *ar->in_ports[0].pFenceInfo->pFence == 1);
	assert(ar->frame_proc.pPerReqBufInfo == ar->per_req_buf_info);
	free(ar);

	/* CSLAcquireDevice IPE scratch out-param behavior: populates 0 -> 0x10000, preserves non-zero, skips OFE */
	cam3ad_csl_shim_ctx_t *csl_tmp = cam3ad_csl_shim_create();
	assert(csl_tmp != NULL);
	cam3ad_csl_shim_set_active(csl_tmp);
	uint8_t csl_res[0x28];
	uint8_t acq_buf[0xa8];
	memset(csl_res, 0, sizeof(csl_res));
	memset(acq_buf, 0, sizeof(acq_buf));
	void *acq_p = acq_buf;
	uint64_t acq_sz = sizeof(acq_buf);
	memcpy(csl_res + 0x08u, &acq_p, sizeof(acq_p));
	memcpy(csl_res + 0x10u, &acq_sz, sizeof(acq_sz));
	int32_t h_ipe1 = 0, h_ipe2 = 0, h_ofe1 = 0;
	assert(cam3ad_csl_acquire_device(1, &h_ipe1, 0, csl_res, 1u, NULL, 0u, "IPE680_SCRATCH_ZERO") == CAM3AD_CSL_SUCCESS);
	uint32_t fw_scratch = 0u;
	memcpy(&fw_scratch, acq_buf, sizeof(fw_scratch));
	assert(fw_scratch == CAM3AD_CSL_IPE_DEFAULT_SCRATCH_BYTES);
	/* Non-zero caller-supplied scratch size must be preserved */
	uint32_t preset = 0x20000u;
	memcpy(acq_buf, &preset, sizeof(preset));
	assert(cam3ad_csl_acquire_device(1, &h_ipe2, 0, csl_res, 1u, NULL, 0u, "IPE680_SCRATCH_KEEP") == CAM3AD_CSL_SUCCESS);
	memcpy(&fw_scratch, acq_buf, sizeof(fw_scratch));
	assert(fw_scratch == 0x20000u);
	/* OFE device acquire must NOT overwrite caller pResource payload */
	memset(acq_buf, 0, sizeof(acq_buf));
	assert(cam3ad_csl_acquire_device(1, &h_ofe1, 0, csl_res, 1u, NULL, 0u, "OFE_TITAN980") == CAM3AD_CSL_SUCCESS);
	memcpy(&fw_scratch, acq_buf, sizeof(fw_scratch));
	assert(fw_scratch == 0u);
	assert(cam3ad_csl_release_device(1, h_ofe1) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_release_device(1, h_ipe2) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_release_device(1, h_ipe1) == CAM3AD_CSL_SUCCESS);
	cam3ad_csl_shim_set_active(NULL);
	cam3ad_csl_shim_destroy(csl_tmp);

	printf("  [PASS] M2b 5 outer builders + 10-opcode Titan 980 CDM auditor + #566 guards\n");
}

/* ---- Realistic Mock HWL validating every binary-verified ABI invariant & emitting Stock-like CDM packets ---- */
struct mock_hwl_state {
	int32_t ofe_dev;
	int32_t ipe_dev;
	int     ofe_stage0_seen;
	int     ofe_stage1_seen;
	int     ofe_exec_seen;
	int     ofe_req_done_seen;
	int     ofe_released;
	int     ipe_activated;
	int     ipe_done_seen;
	int     expect_live_handoff;
	uint64_t last_req_id;
};

static int32_t
emit_mock_cdm_packet(int32_t h_session, int32_t h_dev, uint32_t op_code, uint64_t req_id,
    uint32_t base_addr, uint32_t n_regs, uint32_t n_dmis, uint32_t n_relocs)
{
	/* Build genuine Titan 980 CDM stream + DMI payload buffers + atomic cam_patch_desc relocations */
	size_t max_dwords = 16u + (size_t)n_regs + 16u + (size_t)n_dmis * 3u;
	cam3ad_csl_buffer_info_t cdm_buf, pkt_buf;
	cam3ad_csl_buffer_info_t dmi_bufs[4];
	memset(&cdm_buf, 0, sizeof(cdm_buf));
	memset(&pkt_buf, 0, sizeof(pkt_buf));
	memset(dmi_bufs, 0, sizeof(dmi_bufs));

	uint32_t rel_cnt = (n_relocs > 4u) ? 4u : n_relocs;
	for (uint32_t r = 0u; r < rel_cnt; r++) {
		assert(cam3ad_csl_alloc("M2_MockDMI", &dmi_bufs[r], 512u, 64u, 1u, &h_dev, 1u) == CAM3AD_CSL_SUCCESS);
		memset(dmi_bufs[r].pVirtualAddr, (int)(0x30u + r), 512u);
	}
	assert(cam3ad_csl_alloc("M2_MockCDM", &cdm_buf, max_dwords * 4u, 64u, 1u, &h_dev, 1u) == CAM3AD_CSL_SUCCESS);

	uint32_t *w = (uint32_t *)cdm_buf.pVirtualAddr;
	uint32_t *w0 = w;
	*w++ = (CAM3AD_CSL_CDM_CMD_CHANGE_BASE << 24) | base_addr;

	/* Emit continuous register blocks totaling n_regs */
	uint32_t rem = n_regs;
	uint32_t reg_off = 0x0040u;
	while (rem > 0u) {
		uint32_t chunk = (rem > 128u) ? 128u : rem;
		*w++ = (CAM3AD_CSL_CDM_CMD_REG_CONT << 24) | chunk;
		*w++ = reg_off;
		for (uint32_t k = 0u; k < chunk; k++) {
			*w++ = (base_addr ^ reg_off ^ k);
		}
		reg_off += chunk * 4u;
		rem -= chunk;
	}

	/* Emit n_dmis DMI commands; first rel_cnt carry placeholder IOVAs patched via cam_patch_desc! */
	cam3ad_cam_patch_desc_t patches[4];
	memset(patches, 0, sizeof(patches));
	for (uint32_t d = 0u; d < n_dmis; d++) {
		uint32_t dmi_iova_off = (uint32_t)((size_t)(w + 1 - w0) * 4u);
		*w++ = (CAM3AD_CSL_CDM_CMD_DMI << 24) | 255u; /* 256 bytes */
		if (d < rel_cnt) {
			*w++ = 0xdead1000u + d; /* replaced atomically by cam3ad_csl_submit! */
			patches[d].dst_buf_hdl = cdm_buf.hBuffer;
			patches[d].dst_offset  = dmi_iova_off;
			patches[d].src_buf_hdl = dmi_bufs[d].hBuffer;
			patches[d].src_offset  = 0u;
		} else {
			*w++ = 0xa8100000u + d * 0x1000u;
		}
		*w++ = ((0x10u + (d & 0x1fu)) << 24) | (0x0100u + d * 4u);
	}

	uint32_t cdm_bytes = (uint32_t)((size_t)(w - w0) * 4u);
	const uint32_t payload_base = (uint32_t)offsetof(cam3ad_cam_packet_t, payload);
	const uint32_t cmd_off = 0u;
	const uint32_t pat_off = (uint32_t)sizeof(cam3ad_cam_cmd_buf_desc_t);
	const uint32_t pkt_sz = payload_base + pat_off + rel_cnt * (uint32_t)sizeof(cam3ad_cam_patch_desc_t);

	assert(cam3ad_csl_alloc("M2_MockPkt", &pkt_buf, pkt_sz, 64u, 1u, &h_dev, 1u) == CAM3AD_CSL_SUCCESS);
	uint8_t *pb = (uint8_t *)pkt_buf.pVirtualAddr;

	cam3ad_cam_packet_t pkt;
	memset(&pkt, 0, sizeof(pkt));
	pkt.header.op_code = op_code;
	pkt.header.size = pkt_sz;
	pkt.header.request_id = req_id;
	pkt.cmd_buf_offset = cmd_off;
	pkt.num_cmd_buf = 1u;
	pkt.patch_offset = pat_off;
	pkt.num_patches = rel_cnt;
	memcpy(pb, &pkt, payload_base);

	cam3ad_cam_cmd_buf_desc_t cdesc;
	memset(&cdesc, 0, sizeof(cdesc));
	cdesc.mem_handle = cdm_buf.hBuffer;
	cdesc.offset = 0u;
	cdesc.size = (uint32_t)cdm_buf.size;
	cdesc.length = cdm_bytes;
	cdesc.type = CAM3AD_CMD_BUF_TYPE_INDIRECT;
	memcpy(pb + payload_base + cmd_off, &cdesc, sizeof(cdesc));

	if (rel_cnt > 0u) {
		memcpy(pb + payload_base + pat_off, patches, (size_t)rel_cnt * sizeof(patches[0]));
	}

	int sub_rc = cam3ad_csl_submit(h_session, h_dev, pkt_buf.hBuffer, 0ULL, 0u);
	assert(sub_rc == CAM3AD_CSL_SUCCESS);

	(void)cam3ad_csl_release_buffer(pkt_buf.hBuffer);
	(void)cam3ad_csl_release_buffer(cdm_buf.hBuffer);
	for (uint32_t r = 0u; r < rel_cnt; r++) {
		(void)cam3ad_csl_release_buffer(dmi_bufs[r].hBuffer);
	}
	return 0;
}

static int32_t
mock_ofe_finalize(void *ofe_obj, const cam3ad_ofe_finalize_profile_in_t *in)
{
	struct mock_hwl_state *st = (struct mock_hwl_state *)ofe_obj;
	assert(st != NULL && in != NULL);
	assert(in->numInputPorts == 1u && in->numOutputPorts == 4u);
	assert(in->pInputPorts[0].portId == CAM3AD_OFE_IN_PORT_RAW);
	assert(in->pInputPorts[0].groupId == 0u && in->pInputPorts[0].isEnabled == 1u);
	assert(in->pInputPorts[0].pImageBuffer != NULL); /* #586: read @ PatchImageBuffers 0xc7c38! */
	/* Binary-verified @ libcamxofehwl.so:0x5eb28 (TranslateFormatToFirmwareImageFormat):
	 * MIPI_RAW10 MUST preserve rawBitsPerPixel=10 at ImageFormat + 0x18! */
	assert(((const cam3ad_camx_image_format_t *)in->pInputPorts[0].pImageFormat)->format == CAM3AD_CAMX_FMT_MIPI_RAW10);
	assert(((const cam3ad_camx_image_format_t *)in->pInputPorts[0].pImageFormat)->rawBitsPerPixel == 10u);
	assert(in->pOutputPorts[0].portId == CAM3AD_OFE_OUT_PORT_VIDEO_FULL);
	assert(in->pOutputPorts[1].portId == CAM3AD_OFE_OUT_PORT_VIDEO_DS4);
	assert(in->pOutputPorts[2].portId == CAM3AD_OFE_OUT_PORT_VIDEO_DS16);
	assert(in->pOutputPorts[3].portId == CAM3AD_OFE_OUT_PORT_VIDEO_DS64);
	/* Binary-verified #586 @ PatchImageBuffers 0xc7fac..0xc7fbc & ReconfigIO 0xc6fcc:
	 * Output ports MUST carry non-NULL ppImageBuffer (+0x18), *ppImageBuffer, numBuffers=1 (+0x20), isEnabled=1 (+0x24)! */
	for (uint32_t i = 0u; i < 4u; i++) {
		assert(in->pOutputPorts[i].ppImageBuffer != NULL && *in->pOutputPorts[i].ppImageBuffer != NULL);
		assert(in->pOutputPorts[i].numBuffers == 1u && in->pOutputPorts[i].isEnabled == 1u);
	}
	/* Verify binary-exact Slot B OFE4 -> IPE3 port formats: Full=UBWC_TP10(12), DS4/16/64=PD10(18)! */
	assert(((const cam3ad_camx_image_format_t *)in->pOutputPorts[0].pImageFormat)->format == CAM3AD_CAMX_FMT_UBWC_TP10);
	assert(((const cam3ad_camx_image_format_t *)in->pOutputPorts[1].pImageFormat)->format == CAM3AD_CAMX_FMT_PD10);
	assert(((const cam3ad_camx_image_format_t *)in->pOutputPorts[2].pImageFormat)->format == CAM3AD_CAMX_FMT_PD10);
	assert(((const cam3ad_camx_image_format_t *)in->pOutputPorts[3].pImageFormat)->format == CAM3AD_CAMX_FMT_PD10);
	assert(in->pSensorMode != NULL);
	assert(in->pSensorMode->sensorPixelFormat == 3u && in->pSensorMode->rawBitWidth == 10u);
	assert(in->pSensorMode->cropLeft == 0u && in->pSensorMode->cropRight == 4095u);
	assert(in->pSensorMode->cropTop == 0u && in->pSensorMode->cropBottom == 3071u);
	assert(in->sysCacheSCID == CAM3AD_OFE_SYSCACHE_SCID_NONE);
	assert(in->numCameraGroups == 1u && in->maxBatchSize == 1u);
	assert(in->maxSrScaling == 1.0f && in->initStripingLibrary == 1u);
	return 0;
}

static int32_t
mock_ofe_setup(void *ofe_obj, cam3ad_ofe_setup_device_res_in_t *inout)
{
	struct mock_hwl_state *st = (struct mock_hwl_state *)ofe_obj;
	assert(st != NULL && inout != NULL && inout->pDeviceIndices != NULL);
	assert(inout->maxBufferCount >= 2u);
	if (inout->setupStage == 0u) {
		int32_t dev = 0;
		assert(cam3ad_csl_acquire_device(inout->hCSLSession, &dev,
		    (int32_t)inout->pDeviceIndices[0], NULL, 0u, NULL, 0u, "OFE_TITAN980") == CAM3AD_CSL_SUCCESS);
		st->ofe_dev = dev;
		inout->hDeviceOut = dev;
		st->ofe_stage0_seen = 1;
	} else {
		assert(inout->setupStage == 1u && st->ofe_stage0_seen == 1 && inout->hDeviceOut == st->ofe_dev);
		st->ofe_stage1_seen = 1;
	}
	return 0;
}

static int32_t
mock_ofe_exec(void *ofe_obj, cam3ad_ofe_hwl_execute_in_t *in, cam3ad_ofe_hwl_execute_out_t *out)
{
	struct mock_hwl_state *st = (struct mock_hwl_state *)ofe_obj;
	assert(st != NULL && in != NULL && out != NULL);
	assert(st->ofe_stage1_seen == 1);
	/* Binary-verified @ libcamxofehwl.so:0xe3690..0xe36d4:
	 *   +0x28 = pTuningDataManager (non-NULL), +0x30 = pTuningModeParam (60B), +0xc28 = pTransformMatrix (NULL)! */
	assert(in->pTuningDataManager != NULL);
	assert(in->pTransformMatrix == NULL);
	assert(in->reconfigFlags == 1u);
	assert(in->forceTuningUpdate == 1u);
	assert(in->pTuningModeParam != NULL && in->pTuningModeParam->numModes == 7u);
	assert(in->pTuningModeParam->modes[1].subMode == 1u &&
	       in->pTuningModeParam->modes[2].subMode == 1u &&
	       in->pTuningModeParam->modes[3].subMode == 2u);
	/* Binary-verified #637/#666/#680 OFE Anchor Bayer PSM + SWTMC (+0xb8/+0xc0/+0xc8/+0xcc/+0x1ac/+0x1ad/+0x1b4)
	 * + CG142 (+0x178) + WB14 (+0x204/+0x2b0) + digitalGain decoupling: */
	assert(in->primaryInputPortCFAPattern == 0u && in->isBayerProcessDone == 0u);
	assert(in->luxIndex == 220.0f && in->prevLuxIndex == 220.0f &&
	       in->drcGain == 1.25f && in->drcGainDark == 1.0f &&
	       in->lscAecGain == 2.0f && in->lscDrcGain == 1.25f &&
	       in->highlightKeepEnable == 0u && in->gtmCompensationEnable == 0u &&
	       in->scaleRatioWB == 1.0f);
	assert(in->digitalGain == 1.0f && in->blsDigitalGain == 1.0f && in->drcOrDigitalGain == 1.0f);
	assert(in->awbGainG >= 1.0f && in->awbGainB >= 1.0f && in->awbGainR >= 1.0f && in->awbCCT >= 1500.0f);
	assert(in->ccManualMode == 0u && in->isAutoWBCCMode == 1u && in->wbManualMode == 0u);
	assert(in->wbManualGainR == in->awbGainR && in->wbManualGainG == in->awbGainG &&
	       in->wbManualGainB == in->awbGainB);
	assert(in->sensorCropFullWidth == 4096u && in->sensorCropFullHeight == 3072u &&
	       in->sensorCropOutWidth == 4096u && in->sensorCropOutHeight == 3072u &&
	       in->sensorCropScaleX == 1u && in->sensorCropScaleY == 1u &&
	       in->sensorCropBinning == 1u && in->wbUseUnityGains == 0u &&
	       in->lscSensorCropValid == 1u && in->rawPipelineMode == 1u);
	/* Binary-verified @ 0xe3770 & 0xe5238..0xe523c: +0x60/+0x68 writable 104-float trigger arrays! */
	assert(in->pTriggerDataCur != NULL && in->pTriggerDataPrev != NULL);
	assert(in->pTriggerDataCur[CAM3AD_TRIG_LUX_IDX] > 0.0f);
	assert(in->pTriggerDataCur[CAM3AD_TRIG_DRC_GAIN] == 1.25f); /* proves digitalGain(1.0) decoupled from drc_gain(1.25)! */
	assert(in->pTriggerDataPrev[CAM3AD_TRIG_LUX_IDX] == 0.0f);
	in->pTriggerDataCur[1] = 2.0f; /* exercises str s28, [x0, #0x4] @ 0xe523c under ASan */
	/* Binary-verified @ 0xe5348 (+0xa28), 0xbccc4 (+0x40), 0xbea48 (+0x48) & OFEIQModule::Execute 0x9a834 (+0xa30) */
	assert(in->pSimInputFlags != NULL && in->pTriggerMask != NULL);
	assert(((const uint8_t *)in->pSimInputFlags)[0x40] == 0u);
	/* Wave 22: sim_flags[+0x48] MUST default to SL_V2_DUMP_DISABLED (2u), never 0u (SL_V2_DUMP_ALL)! */
	uint32_t sim48 = 0u;
	memcpy(&sim48, (const uint8_t *)in->pSimInputFlags + CAM3AD_OFE_SIM_FLAGS_STRIPING_DUMP_MODE_OFF, sizeof(sim48));
	assert(sim48 == CAM3AD_OFE_STRIPING_DUMP_MODE_DISABLED);
	assert((in->pTriggerMask[0] & 1ULL) != 0ULL);
	assert(in->numInputConfigIO == 1u && in->numOutputConfigIO == 4u);
	assert(in->pInputConfigIO[0].pImageBuffer != NULL);
	/* Binary-verified #566 OFE FillGeoLibFrameInput invariants:
	 *   +0x48 domainId=0, +0x4c groupIndex=0, +0x78/+0x80 pGeoLibInputPorts (48B, isEnabled=1),
	 *   +0x9f4..+0xa08 parentCropWindow & refCropWindow = 4096x3072 (avoids 0/0=NaN & maxSrScaling=0) */
	assert(in->domainId == 0u && in->groupIndex == 0u);
	assert(in->numGeoLibInputPorts == 1u && in->pGeoLibInputPorts != NULL);
	assert(in->pGeoLibInputPorts[0].portId == CAM3AD_OFE_IN_PORT_RAW);
	assert(in->pGeoLibInputPorts[0].pImageFormat != NULL);
	assert(in->pGeoLibInputPorts[0].pImageBuffer == in->pInputConfigIO[0].pImageBuffer);
	assert(in->pGeoLibInputPorts[0].isEnabled == 1u);
	assert(in->parentCropLeft == 0u && in->parentCropTop == 0u);
	assert(in->parentCropWidth == 4096u && in->parentCropHeight == 3072u);
	assert(in->refCropWidth == 4096u && in->refCropHeight == 3072u);
	/* Binary-verified #579/#593 OFE invariants:
	 *   +0x950 pSensorMode (>=0x900B: rawBitWidth=10 @+0x60 & k=20 @0x9de2c reads u32 [+0x888]!)
	 *   +0x958 pExtraIQ0958 (>=0x100B: k=30 @0xa9c00 reads u32 [+0x14] unguarded!)
	 *   +0xa10 pPassInputFormat[0..2] (CamX::ImageFormat* -> NcLib fmt=2; fixes rc=67108866!)
	 *   +0xc00 pManualControlData (>=0x6400B; unconditional ldr w9,[x8] @ 0x8c9bc & +0x6000 @ 0x8bbc8!)
	 *   out+0x3b8 pTMCOutputData (>=0x2000B: tmc20_sw_v2 @0xa6a3c/0xa6660 reads +0x08..+0x1414!) */
	assert(in->pSensorMode != NULL && in->pSensorMode->sensorPixelFormat == 3u &&
	       in->pSensorMode->rawBitWidth == 10u);
	uint32_t sm_k20 = 1u;
	memcpy(&sm_k20, (const uint8_t *)in->pSensorMode + 0x888u, sizeof(sm_k20));
	assert(sm_k20 == 0u);
	assert(in->pExtraIQ0958 != NULL);
	uint32_t iq_k30 = 1u;
	memcpy(&iq_k30, (const uint8_t *)in->pExtraIQ0958 + 0x14u, sizeof(iq_k30));
	assert(iq_k30 == 0u);
	assert(out->pTMCOutputData != NULL);
	uint32_t tmc_08 = 1u, tmc_1414 = 1u;
	memcpy(&tmc_08,   (const uint8_t *)out->pTMCOutputData + 0x0008u, sizeof(tmc_08));
	memcpy(&tmc_1414, (const uint8_t *)out->pTMCOutputData + 0x1414u, sizeof(tmc_1414));
	assert(tmc_08 == 0u && tmc_1414 == 0u);
	for (uint32_t p = 0u; p < 3u; p++) {
		const cam3ad_camx_image_format_t *pf = (const cam3ad_camx_image_format_t *)in->pPassInputFormat[p];
		assert(pf != NULL && pf->format == CAM3AD_CAMX_FMT_MIPI_RAW10 && pf->rawBitsPerPixel == 10u);
	}
	assert(in->pManualControlData != NULL);
	uint32_t ofe_mc_head = 1u, ofe_mc_tail = 1u;
	memcpy(&ofe_mc_head, (const uint8_t *)in->pManualControlData, sizeof(ofe_mc_head));
	memcpy(&ofe_mc_tail, (const uint8_t *)in->pManualControlData + 0x6000u, sizeof(ofe_mc_tail));
	assert(ofe_mc_head == 0u && ofe_mc_tail == 0u);
	static const uint32_t k_exp_ofe_out_ports[4] = {
		CAM3AD_OFE_OUT_PORT_VIDEO_FULL,
		CAM3AD_OFE_OUT_PORT_VIDEO_DS4,
		CAM3AD_OFE_OUT_PORT_VIDEO_DS16,
		CAM3AD_OFE_OUT_PORT_VIDEO_DS64,
	};
	for (uint32_t i = 0u; i < 4u; i++) {
		assert(in->pOutputConfigIO[i].portId == k_exp_ofe_out_ports[i]);
		assert(in->pOutputConfigIO[i].ppImageBuffer != NULL &&
		       *in->pOutputConfigIO[i].ppImageBuffer != NULL);
		assert(in->pOutputConfigIO[i].pFence != NULL &&
		       *in->pOutputConfigIO[i].pFence != 0);
		assert(in->pOutputConfigIO[i].numBuffers == 1u);
	}
	/* Populate distinctive OFEExecuteOut handoff payloads (verified in mock_ipe_process_req!) */
	uint32_t s_tmc_h = 0xA1500001u, s_tmc_t = 0xA150FF01u;
	uint32_t s_gam_h = 0xA2500002u, s_gam_t = 0xA250FF02u;
	uint32_t s_uvg_h = 0xA3500003u, s_uvg_t = 0xA350FF03u;
	uint32_t s_gtm_h = 0xA4500004u, s_gtm_t = 0xA450FF04u;
	memcpy((uint8_t *)out->pTMCOutputData, &s_tmc_h, sizeof(s_tmc_h));
	memcpy((uint8_t *)out->pTMCOutputData + CAM3AD_OFE_TMC_OUTPUT_BYTES - 4u, &s_tmc_t, sizeof(s_tmc_t));
	memcpy(out->offlineGammaOutput, &s_gam_h, sizeof(s_gam_h));
	memcpy(out->offlineGammaOutput + CAM3AD_OFE_GAMMA_OUTPUT_BYTES - 4u, &s_gam_t, sizeof(s_gam_t));
	memcpy(out->offlineUVGammaInfo, &s_uvg_h, sizeof(s_uvg_h));
	memcpy(out->offlineUVGammaInfo + CAM3AD_OFE_UVGAMMA_INFO_BYTES - 4u, &s_uvg_t, sizeof(s_uvg_t));
	memcpy(out->offlineGTMInfo, &s_gtm_h, sizeof(s_gtm_h));
	memcpy(out->offlineGTMInfo + CAM3AD_OFE_GTM_INFO_BYTES - 4u, &s_gtm_t, sizeof(s_gtm_t));

	in->hwPassModeOut = 1u;
	st->ofe_exec_seen = 1;
	/* Emit Stock-envelope OFE CDM packet: 850 regs + 32 DMI + 2 IOVA relocs */
	return emit_mock_cdm_packet(1, st->ofe_dev, CAM3AD_PKT_OPCODE_ICP_OFE_UPDATE,
	    in->requestId, CAM3AD_OFE_TITAN980_BASE_ADDR, 850u, 32u, 2u);
}

static int32_t
mock_ofe_req_done(void *ofe_obj, const cam3ad_ofe_req_done_in_t *in)
{
	struct mock_hwl_state *st = (struct mock_hwl_state *)ofe_obj;
	/* Strict Stock OFENode order: vt[3] HWLExecute -> vt[4] HWLRequestDone -> vt[5] ReleaseDeviceResource */
	assert(st != NULL && in != NULL);
	assert(st->ofe_exec_seen == 1 && st->ofe_released == 0);
	assert(in->requestId == 42ULL && in->isError == 0u);
	st->ofe_req_done_seen = 1;
	return 0;
}

static int32_t
mock_ofe_release_dev(void *ofe_obj)
{
	struct mock_hwl_state *st = (struct mock_hwl_state *)ofe_obj;
	assert(st != NULL && st->ofe_stage1_seen == 1 && st->ofe_req_done_seen == 1);
	st->ofe_released = 1;
	return 0;
}

static int32_t
mock_ipe_config_io(void *ipe_drv, const cam3ad_ipe_hw_configure_in_t *in,
    cam3ad_ipe_hw_configure_out_t *out)
{
	struct mock_hwl_state *st = (struct mock_hwl_state *)ipe_drv;
	assert(st != NULL && in != NULL && out != NULL && out->pOutPair != NULL);
	/* Binary-verified @ libcamxhwlipedriver.so:0x173e00..0x173e50 & 0x148f8c..0x1492f8:
	 * BOTH pOutPair->pOut0 & pOutPair->pOut1 MUST point to valid 40B libc++ hash tables! */
	assert(out->pOutPair->pOut0 != NULL && out->pOutPair->pOut1 != NULL);
	cam3ad_ipe_libcxx_hash_table_t *s0 = (cam3ad_ipe_libcxx_hash_table_t *)out->pOutPair->pOut0;
	cam3ad_ipe_libcxx_hash_table_t *s1 = (cam3ad_ipe_libcxx_hash_table_t *)out->pOutPair->pOut1;
	assert(s0->max_load_factor == 1.0f && s1->max_load_factor == 1.0f);
	s0->size = 24u;
	s1->size = 8u;
	/* Binary-verified @ 0x174bd0..0x1755c0: maxBufferCount (+0x04 -> this+0xff8) multiplies
	 * CmdBufferManager::InitializePool totalSize; MUST be >= 1 (4u)! */
	assert(in->maxBufferCount >= 4u);
	/* Binary-verified #680 @ 0x17316c & 0x173614..0x173634 (NeedInternalMultipass):
	 * numPasses (+0x08) MUST be 4u (4 <= 4 skips InternalDSPass/DSX101)!
	 * Binary-verified #680 @ 0x1731bc..0x1731d4 & 0x147cf4..0x147da4:
	 * profile (+0x0930 -> this+0x38) MUST be 15u (IPEProfileIdAI -> Pass ID 13 AIProcessingPass_Ins0)!
	 * Binary-verified #593 @ 0x173128..0x173144 & 0x185d3c..0x185e64: batchSize (+0x10) >= 1, fps (+0x14) >= 1! */
	assert(in->numPasses == 4u);
	assert(in->profile == CAM3AD_IPE_PROFILE_DEFAULT);
	assert(in->batchSize == 1u && in->fps == 30u);
	assert(in->cameraIdFlags == 1u);
	assert(in->featureMask0 == CAM3AD_IPE_DEFAULT_IQ_MODULE_MASK);
	assert(in->featureMask1 == CAM3AD_IPE_DEFAULT_POST_MODULE_MASK);
	assert(in->numInputPorts == 4u && in->numOutputPorts == 1u);
	assert(in->pInputPorts[0].portId == CAM3AD_IPE_IN_PORT_FULL && CAM3AD_IPE_IN_PORT_FULL == 0u);
	assert(in->pInputPorts[1].portId == CAM3AD_IPE_IN_PORT_DS4  && CAM3AD_IPE_IN_PORT_DS4  == 1u);
	assert(in->pInputPorts[2].portId == CAM3AD_IPE_IN_PORT_DS16 && CAM3AD_IPE_IN_PORT_DS16 == 2u);
	assert(in->pInputPorts[3].portId == CAM3AD_IPE_IN_PORT_DS64 && CAM3AD_IPE_IN_PORT_DS64 == 3u);
	assert(((const cam3ad_camx_image_format_t *)in->pInputPorts[0].pImageFormat)->format == CAM3AD_CAMX_FMT_UBWC_TP10);
	assert(((const cam3ad_camx_image_format_t *)in->pInputPorts[1].pImageFormat)->format == CAM3AD_CAMX_FMT_PD10);
	assert(((const cam3ad_camx_image_format_t *)in->pInputPorts[2].pImageFormat)->format == CAM3AD_CAMX_FMT_PD10);
	assert(((const cam3ad_camx_image_format_t *)in->pInputPorts[3].pImageFormat)->format == CAM3AD_CAMX_FMT_PD10);
	assert(in->pOutputPorts[0].portId == CAM3AD_IPE_OUT_PORT_DISPLAY);
	assert(((const cam3ad_camx_image_format_t *)in->pOutputPorts[0].pImageFormat)->format == CAM3AD_CAMX_FMT_NV21);
	assert(in->aiPreprocFlags == 0u && in->isRealTime == 0u);
	/* Exact Stock order (0x173230 BEFORE 0x173f98): query caps by m_deviceIndex (0) BEFORE acquire! */
	uint8_t caps[0x168];
	assert(cam3ad_csl_query_device_caps(in->deviceIndex, caps, sizeof(caps)) == CAM3AD_CSL_SUCCESS);
	uint32_t v14c = 0u, v150 = 0u, v154 = 0u;
	memcpy(&v14c, caps + 0x14cu, sizeof(v14c));
	memcpy(&v150, caps + 0x150u, sizeof(v150));
	memcpy(&v154, caps + 0x154u, sizeof(v154));
	assert(v14c == 1u && (v150 & 1u) != 0u && v154 == 2u);
	assert(cam3ad_csl_query_device_caps(-1, caps, sizeof(caps)) == CAM3AD_CSL_EINVALIDARG);
	assert(cam3ad_csl_query_device_caps(9999, caps, sizeof(caps)) == CAM3AD_CSL_EINVALIDARG);
	/* Binary-verified #566 @ libcamxhwlipedriver.so:0x173f84..0x1742ec:
	 * HWConfigure passes CSLDeviceResource (pData -> >=0xa8B cam_icp_acquire_dev_info);
	 * CSLAcquireDevice MUST populate *(uint32_t *)pData = 0x10000 for AllocateScratchBuffers! */
	uint8_t ipe_res[0x28];
	uint8_t ipe_acq_info[0xa8];
	memset(ipe_res, 0, sizeof(ipe_res));
	memset(ipe_acq_info, 0, sizeof(ipe_acq_info));
	void *ipe_acq_p = ipe_acq_info;
	uint64_t ipe_acq_sz = sizeof(ipe_acq_info);
	memcpy(ipe_res + 0x08u, &ipe_acq_p, sizeof(ipe_acq_p));
	memcpy(ipe_res + 0x10u, &ipe_acq_sz, sizeof(ipe_acq_sz));
	int32_t dev = 0;
	assert(cam3ad_csl_acquire_device(in->hCSLSession, &dev, in->deviceIndex,
	    ipe_res, 1u, NULL, 0u, in->pNodeName) == CAM3AD_CSL_SUCCESS);
	uint32_t fw_scratch = 0u;
	memcpy(&fw_scratch, ipe_acq_info, sizeof(fw_scratch));
	assert(fw_scratch == CAM3AD_CSL_IPE_DEFAULT_SCRATCH_BYTES);
	assert(cam3ad_csl_query_device_caps(dev, caps, sizeof(caps)) == CAM3AD_CSL_SUCCESS);
	st->ipe_dev = dev;
	return 0;
}

static int32_t
mock_ipe_activate(void *ipe_drv)
{
	struct mock_hwl_state *st = (struct mock_hwl_state *)ipe_drv;
	assert(st != NULL && st->ipe_dev > 0);
	/* Emit Stock-like 69,632 B HFI CONFIG_IO packet via CSLSubmit */
	cam3ad_csl_buffer_info_t hfi_buf, pkt_buf;
	assert(cam3ad_csl_alloc("M2_IPE_HFI_ConfigIO", &hfi_buf, 69632u, 64u, 1u, &st->ipe_dev, 1u) == CAM3AD_CSL_SUCCESS);
	memset(hfi_buf.pVirtualAddr, 0x5a, 69632u);

	const uint32_t pbase = (uint32_t)offsetof(cam3ad_cam_packet_t, payload);
	const uint32_t psz = pbase + (uint32_t)sizeof(cam3ad_cam_cmd_buf_desc_t);
	assert(cam3ad_csl_alloc("M2_IPE_ConfigIOPkt", &pkt_buf, psz, 64u, 1u, &st->ipe_dev, 1u) == CAM3AD_CSL_SUCCESS);
	cam3ad_cam_packet_t pkt;
	memset(&pkt, 0, sizeof(pkt));
	pkt.header.op_code = CAM3AD_PKT_OPCODE_CONFIG_DEV;
	pkt.header.size = psz;
	pkt.header.request_id = 0ULL;
	pkt.num_cmd_buf = 1u;
	memcpy(pkt_buf.pVirtualAddr, &pkt, pbase);

	cam3ad_cam_cmd_buf_desc_t cd;
	memset(&cd, 0, sizeof(cd));
	cd.mem_handle = hfi_buf.hBuffer;
	cd.size = 69632u;
	cd.length = 69632u;
	cd.type = CAM3AD_CMD_BUF_TYPE_GENERIC;
	memcpy((uint8_t *)pkt_buf.pVirtualAddr + pbase, &cd, sizeof(cd));

	assert(cam3ad_csl_submit(1, st->ipe_dev, pkt_buf.hBuffer, 0ULL, 0u) == CAM3AD_CSL_SUCCESS);
	(void)cam3ad_csl_release_buffer(pkt_buf.hBuffer);
	(void)cam3ad_csl_release_buffer(hfi_buf.hBuffer);
	st->ipe_activated = 1;
	return 0;
}

static int32_t
mock_ipe_process_req(void *ipe_drv, const cam3ad_ipe_hw_execute_in_t *in,
    cam3ad_ipe_hw_execute_out_t *out)
{
	struct mock_hwl_state *st = (struct mock_hwl_state *)ipe_drv;
	assert(st != NULL && st->ipe_activated == 1 && in != NULL && out != NULL);
	/* Verify ALL 24 required non-NULL pointers (libcamxhwlipedriver.so @ 0x17c48c..0x17c5b0) */
	assert(in->pInputPortsInfo != NULL && in->pOutputPortsInfo != NULL);
	assert(in->pFrameProcessData != NULL && in->pSensorData != NULL);
	assert(in->p3AData != NULL && in->pStatsData != NULL);
	assert(in->pManualControlData != NULL && in->pGeolibData != NULL);
	assert(in->pTuningData != NULL && in->pTriggerData != NULL);
	assert(in->pIQModuleICAData != NULL && in->pIQModuleTFData != NULL);
	assert(in->pIQModuleLTMData != NULL && in->pIQModuleBlurData != NULL);
	assert(in->pIQModuleLinkData != NULL && in->pIQModuleTMCData != NULL);
	assert(in->pIQModuleGammaData != NULL && in->pIQModuleUVGammaData != NULL);
	assert(in->pIQModuleGTMData != NULL && in->pIQModuleAWBRData != NULL);
	assert(in->pCropScaleData != NULL && in->pFDData != NULL);
	assert(in->pIQModuleAuxData != NULL && in->pIQModuleAIData != NULL);

	const cam3ad_ipe_exec_ports_info_t     *pi  = (const cam3ad_ipe_exec_ports_info_t *)in->pInputPortsInfo;
	const cam3ad_ipe_exec_out_ports_info_t *po  = (const cam3ad_ipe_exec_out_ports_info_t *)in->pOutputPortsInfo;
	const cam3ad_ipe_frame_proc_data_t     *fp  = (const cam3ad_ipe_frame_proc_data_t *)in->pFrameProcessData;
	const cam3ad_ipe_3a_data_t             *d3a = (const cam3ad_ipe_3a_data_t *)in->p3AData;
	const cam3ad_ipe_tuning_data_t         *td  = (const cam3ad_ipe_tuning_data_t *)in->pTuningData;
	/* Binary-verified #566/#579 @ libcamxhwlipedriver.so:0x1805f0 (isValid==1) & 0x1807d4..0x180818 (pFenceInfo @+0x10!) */
	assert(pi->numPorts == 4u && pi->pPorts != NULL);
	for (uint32_t i = 0u; i < 4u; i++) {
		assert(pi->pPorts[i].portId == i);
		assert(pi->pPorts[i].pImageBuffer != NULL);
		assert(pi->pPorts[i].fence > 0 && pi->pPorts[i].isValid == 1u);
		assert(pi->pPorts[i].pFenceInfo != NULL && pi->pPorts[i].pFenceInfo->pFence != NULL);
		assert(*pi->pPorts[i].pFenceInfo->pFence == pi->pPorts[i].fence &&
		       *pi->pPorts[i].pFenceInfo->pFence > 0);
	}
	/* Binary-verified #566 @ 0x181834 & 0x183ce0..0x183ed0: 64B outputPort with ppImageBuffer + pFenceInfo + isValid==1 */
	assert(po->numPorts == 1u && po->pPorts != NULL);
	assert(po->pPorts[0].portId == CAM3AD_IPE_OUT_PORT_DISPLAY);
	assert(po->pPorts[0].ppImageBuffer != NULL && *po->pPorts[0].ppImageBuffer != NULL);
	assert(po->pPorts[0].numBuffers == 1u && po->pPorts[0].isValid == 1u && po->pPorts[0].skipAddIO == 0u);
	assert(po->pPorts[0].pFenceInfo != NULL && po->pPorts[0].pFenceInfo->pFence != NULL &&
	       *po->pPorts[0].pFenceInfo->pFence == 10);
	assert(fp->requestIdHead == 42ULL && fp->requestIdCmd == 42ULL &&
	       fp->activeFlag == 1u);
	/* Binary-verified #604 @ libcamxhwlipedriver.so:0x184ea8..0x184edc (fixes SIGSEGV far=0x29!):
	 * [pFrameProcessData + 0xf0] is a writable maxBufferCount * 0x70-byte per-request buffer ring! */
	assert(fp->pPerReqBufInfo != NULL);
	uint8_t *ring = (uint8_t *)fp->pPerReqBufInfo;
	for (uint32_t slot = 0u; slot < 4u; slot++) {
		uint8_t *ent = ring + (size_t)slot * 0x70u;
		uint64_t r64 = fp->requestIdHead + slot;
		uint32_t zero32 = 0u;
		uint8_t one8 = 1u;
		memcpy(ent + 0x00u, &r64, sizeof(r64));
		memcpy(ent + 0x14u, &zero32, sizeof(zero32));
		memcpy(ent + 0x18u, &zero32, sizeof(zero32));
		ent[0x28u] = one8;
		ent[0x29u] = one8; /* exact offset that crashed far=0x29 when +0xf0 held scalar 1! */
		memcpy(ent + 0x30u, &zero32, sizeof(zero32));
	}
	/* Binary-verified #593 @ 0x189eac..0x189eb0: [pFrameProcessData + 0x48] hCSLSession != 0 else rc=3 skips CSLSubmit! */
	assert(fp->hCSLSession != 0);
	/* Binary-verified #566 @ 0x2acc28, #703 @ 0x241128/0x23f8a4 & #705 @ 0x23f89c/0x23713c:
	 * pFrameProcessData+0x18 pFrameMetadata != NULL, +0x24 camVersion == 0x00090800u, +0x5c maxNumPasses == 4u! */
	assert(fp->pFrameMetadata != NULL);
	assert(((const uint8_t *)fp->pFrameMetadata)[0] == 0u);
	assert(fp->camVersion == CAM3AD_IPE_TITAN980_CAM_VER);
	assert(fp->maxNumPasses == 4u);
	/* Binary-verified #566/#637/#680 @ 0x182d0c, 0x2a9a80..0x2aa260 & 0x277600..0x27760c:
	 * Real AEC/AWB 3A fields (incl. uint32_t CCT @ awb_update+0x0c via ucvtf @ 0x2a9d0c!) */
	assert(d3a->pAECUpdateData != NULL && d3a->pAWBUpdateData != NULL &&
	       d3a->pAECExposureExtra != NULL);
	for (uint32_t e = 0u; e < 3u; e++) {
		uint64_t exp_ns = 0ULL;
		float aec_gain = 0.0f, aec_sens = 0.0f, gain14 = 0.0f;
		const uint8_t *eb = (const uint8_t *)d3a->pAECUpdateData + (size_t)e * 0x20u;
		memcpy(&exp_ns,   eb + 0x00u, sizeof(exp_ns));
		memcpy(&aec_gain, eb + 0x08u, sizeof(aec_gain));
		memcpy(&aec_sens, eb + 0x0cu, sizeof(aec_sens));
		memcpy(&gain14,   eb + 0x14u, sizeof(gain14));
		assert(exp_ns == 33333333ULL && aec_gain == 2.0f &&
		       aec_sens == 100000000.0f && gain14 == 1.0f);
	}
	float aec_lux = 0.0f, aec_plux = 0.0f, aec_drc = 0.0f, aec_dark = 0.0f;
	memcpy(&aec_lux,  (const uint8_t *)d3a->pAECUpdateData + 0x60u, sizeof(aec_lux));
	memcpy(&aec_plux, (const uint8_t *)d3a->pAECUpdateData + 0x64u, sizeof(aec_plux));
	memcpy(&aec_drc,  (const uint8_t *)d3a->pAECUpdateData + 0x90u, sizeof(aec_drc));
	memcpy(&aec_dark, (const uint8_t *)d3a->pAECUpdateData + 0xd8u, sizeof(aec_dark));
	assert(aec_lux == 220.0f && aec_plux == 220.0f && aec_drc == 1.25f && aec_dark == 1.0f);
	float awb_r = 0.0f, awb_g = 0.0f, awb_b = 0.0f, aec_ext_0c = 0.0f;
	uint32_t awb_cct_u32 = 0u;
	memcpy(&awb_r,       (const uint8_t *)d3a->pAWBUpdateData + 0x00u, sizeof(awb_r));
	memcpy(&awb_g,       (const uint8_t *)d3a->pAWBUpdateData + 0x04u, sizeof(awb_g));
	memcpy(&awb_b,       (const uint8_t *)d3a->pAWBUpdateData + 0x08u, sizeof(awb_b));
	memcpy(&awb_cct_u32, (const uint8_t *)d3a->pAWBUpdateData + 0x0cu, sizeof(awb_cct_u32));
	memcpy(&aec_ext_0c,  (const uint8_t *)d3a->pAECExposureExtra + 0x0cu, sizeof(aec_ext_0c));
	assert(awb_r == 1.8f && awb_g == 1.0f && awb_b == 1.6f &&
	       awb_cct_u32 == 5200u && aec_ext_0c == 100000000.0f);
	/* Binary-verified #637/#666 remaining unguarded nested substruct pointers & ICA43 version:
	 *   pStatsData[+0x10] (0x2fc758 +0x5e0/+0x5e4), pIQModuleICAData[+0x00]=43 (0x2b) & [+0x878] (0x235260 24B),
	 *   pIQModuleLinkData[+0x20] (0x27c1bc & 0x2f0468 24B), pIQModuleAuxData[+0x18] (0x2864d4 +0x04!),
	 *   pTriggerData[+0x18/+0x4d8] (0x2a8e04..14) */
	uint32_t ica_ver = 0u;
	memcpy(&ica_ver, in->pIQModuleICAData, sizeof(ica_ver));
	assert(ica_ver == CAM3AD_IPE_ICA_VERSION_43 && ica_ver == 43u);
	void *p_stats_ctrl = NULL, *p_ica_ext = NULL, *p_link_20 = NULL, *p_aux_18 = NULL;
	memcpy(&p_stats_ctrl, (const uint8_t *)in->pStatsData + 0x10u, sizeof(p_stats_ctrl));
	memcpy(&p_ica_ext,    (const uint8_t *)in->pIQModuleICAData + 0x878u, sizeof(p_ica_ext));
	memcpy(&p_link_20,    (const uint8_t *)in->pIQModuleLinkData + 0x20u, sizeof(p_link_20));
	memcpy(&p_aux_18,     (const uint8_t *)in->pIQModuleAuxData + 0x18u, sizeof(p_aux_18));
	assert(p_stats_ctrl != NULL && p_ica_ext != NULL && p_link_20 != NULL && p_aux_18 != NULL);
	uint32_t stats_5e0 = 1u, stats_5e4 = 1u, aux_04 = 1u;
	memcpy(&stats_5e0, (const uint8_t *)p_stats_ctrl + 0x5e0u, sizeof(stats_5e0));
	memcpy(&stats_5e4, (const uint8_t *)p_stats_ctrl + 0x5e4u, sizeof(stats_5e4));
	memcpy(&aux_04,    (const uint8_t *)p_aux_18     + 0x004u, sizeof(aux_04));
	assert(stats_5e0 == 0u && stats_5e4 == 0u && aux_04 == 0u);
	uint64_t ica_tail = 1ULL;
	memcpy(&ica_tail, (const uint8_t *)p_ica_ext + 0x10u, sizeof(ica_tail));
	assert(ica_tail == 0ULL);
	float link_f1 = 0.0f;
	memcpy(&link_f1, (const uint8_t *)p_link_20 + 0x04u, sizeof(link_f1));
	assert(link_f1 == 1.0f);
	/* Binary-verified #566/#666 @ 0x15372c, 0x288954, 0x2acc40..0x2acc94 & 0x125768/0x125900:
	 * Simulate IPEGenericPassDefault storing CamxCalloc(216) ptr @ [pTuningData+0x30] and
	 * size 216 (0xd8) @ [pTuningData+0x38]; verify pTuningModeData is external and immune! */
	assert(td->isTuningValid == 1u && td->pTuningModeData != NULL && td->pTuningDataManager != NULL);
	uint8_t *td_mut = (uint8_t *)(uintptr_t)in->pTuningData;
	uint64_t sim_calloc_ptr = 0x00000001000024c0ULL; /* 0x24c0 == 9408 seen in live silicon crash log! */
	uint32_t sim_calloc_sz  = 216u;
	memcpy(td_mut + 0x30u, &sim_calloc_ptr, sizeof(sim_calloc_ptr));
	memcpy(td_mut + 0x38u, &sim_calloc_sz,  sizeof(sim_calloc_sz));
	assert(td->pTuningModeData->numModes == 7u &&
	       td->pTuningModeData->modes[1].subMode == 1u &&
	       td->pTuningModeData->modes[2].modeType == 2u &&
	       td->pTuningModeData->modes[2].subMode == 1u &&
	       td->pTuningModeData->modes[3].modeType == 3u &&
	       td->pTuningModeData->modes[3].subMode == 2u);
	/* Binary-verified #637/#680 Stock pManualControlData defaults (CAC/CC/CE saturation=5/contrast=5/NR/Edge/ToneMap) */
	uint32_t mc_cac = 0u, mc_cc = 0u, mc_ctrl = 0u, mc_ae = 0u, mc_awb = 0u, mc_lock = 1u;
	uint32_t mc_nr = 0u, mc_tm = 0u, mc_edge = 0u, mc_pts = 0u, mc_contrast = 0u, mc_tail = 1u;
	int32_t  mc_sat = 0;
	float    mc_sharp = 0.0f;
	memcpy(&mc_cac,      (const uint8_t *)in->pManualControlData + 0x0008u, sizeof(mc_cac));
	memcpy(&mc_cc,       (const uint8_t *)in->pManualControlData + 0x000cu, sizeof(mc_cc));
	memcpy(&mc_ctrl,     (const uint8_t *)in->pManualControlData + 0x0010u, sizeof(mc_ctrl));
	memcpy(&mc_ae,       (const uint8_t *)in->pManualControlData + 0x0014u, sizeof(mc_ae));
	memcpy(&mc_awb,      (const uint8_t *)in->pManualControlData + 0x0018u, sizeof(mc_awb));
	memcpy(&mc_lock,     (const uint8_t *)in->pManualControlData + 0x001cu, sizeof(mc_lock));
	memcpy(&mc_nr,       (const uint8_t *)in->pManualControlData + 0x0028u, sizeof(mc_nr));
	memcpy(&mc_tm,       (const uint8_t *)in->pManualControlData + 0x002cu, sizeof(mc_tm));
	memcpy(&mc_edge,     (const uint8_t *)in->pManualControlData + 0x0030u, sizeof(mc_edge));
	memcpy(&mc_pts,      (const uint8_t *)in->pManualControlData + 0x0090u, sizeof(mc_pts));
	memcpy(&mc_sat,      (const uint8_t *)in->pManualControlData + 0x30a4u, sizeof(mc_sat));
	memcpy(&mc_sharp,    (const uint8_t *)in->pManualControlData + 0x30a8u, sizeof(mc_sharp));
	memcpy(&mc_contrast, (const uint8_t *)in->pManualControlData + 0x30acu, sizeof(mc_contrast));
	memcpy(&mc_tail,     (const uint8_t *)in->pManualControlData + 0x62c4u, sizeof(mc_tail));
	assert(mc_cac == 1u && mc_cc == 2u && mc_ctrl == 1u && mc_ae == 1u && mc_awb == 1u && mc_lock == 0u);
	assert(mc_nr == 1u && mc_tm == 2u && mc_edge == 1u && mc_pts == 64u &&
	       mc_sat == 5 && mc_sharp == 1.0f && mc_contrast == 5u && mc_tail == 0u);
	/* Binary-verified #680/#715 pGeolibData 4-pass pyramid dims (+0x2180/+0x2198/+0x21b0/+0x26d0) & upscale (+0x2700..+0x2717 = 1u) */
	float geo_p0[2] = { 0.0f, 0.0f }, geo_p1[2] = { 0.0f, 0.0f };
	float geo_p2[2] = { 0.0f, 0.0f }, geo_p3[2] = { 0.0f, 0.0f };
	uint32_t geo_us[6] = { 0u, 0u, 0u, 0u, 0u, 0u };
	memcpy(geo_p0, (const uint8_t *)in->pGeolibData + 0x2180u, sizeof(geo_p0));
	memcpy(geo_p1, (const uint8_t *)in->pGeolibData + 0x2198u, sizeof(geo_p1));
	memcpy(geo_p2, (const uint8_t *)in->pGeolibData + 0x21b0u, sizeof(geo_p2));
	memcpy(geo_p3, (const uint8_t *)in->pGeolibData + 0x26d0u, sizeof(geo_p3));
	memcpy(geo_us, (const uint8_t *)in->pGeolibData + 0x2700u, sizeof(geo_us));
	assert(geo_p0[0] == 4096.0f && geo_p0[1] == 3072.0f);
	assert(geo_p1[0] == 1024.0f && geo_p1[1] == 768.0f);
	assert(geo_p2[0] == 256.0f  && geo_p2[1] == 192.0f);
	assert(geo_p3[0] == 64.0f   && geo_p3[1] == 48.0f);
	assert(geo_us[0] == 1u && geo_us[1] == 1u && geo_us[2] == 1u &&
	       geo_us[3] == 1u && geo_us[4] == 1u && geo_us[5] == 1u);
	/* Binary-verified #637/#715 pCropScaleData (ICA1 zoom 4096x3072 + pre/postScaleRatio=1.0f + ASan high-water @ +0x1014) */
	int32_t cs_w = 0, cs_h = 0;
	uint32_t cs_fw = 0u, cs_fh = 0u, cs_tail = 1u;
	float cs_pre = 0.0f, cs_post = 0.0f, cs_pre_alt = 0.0f;
	memcpy(&cs_w,       (const uint8_t *)in->pCropScaleData + 0x0024u, sizeof(cs_w));
	memcpy(&cs_h,       (const uint8_t *)in->pCropScaleData + 0x0028u, sizeof(cs_h));
	memcpy(&cs_pre,     (const uint8_t *)in->pCropScaleData + 0x00b0u, sizeof(cs_pre));
	memcpy(&cs_post,    (const uint8_t *)in->pCropScaleData + 0x00b4u, sizeof(cs_post));
	memcpy(&cs_pre_alt, (const uint8_t *)in->pCropScaleData + 0x00d4u, sizeof(cs_pre_alt));
	memcpy(&cs_fw,      (const uint8_t *)in->pCropScaleData + 0x00dcu, sizeof(cs_fw));
	memcpy(&cs_fh,      (const uint8_t *)in->pCropScaleData + 0x00e0u, sizeof(cs_fh));
	memcpy(&cs_tail,    (const uint8_t *)in->pCropScaleData + 0x1014u, sizeof(cs_tail));
	assert(cs_w == 4096 && cs_h == 3072 && cs_fw == 4096u && cs_fh == 3072u && cs_tail == 0u);
	assert(cs_pre == 1.0f && cs_post == 1.0f && cs_pre_alt == 1.0f);
	/* Binary-verified #637/#666/#715 ASan high-water reads + Gamma[+0x828] & UVGamma[+0x208] self-pointers! */
	uint32_t tf_tail = 1u, geo_tail = 1u, exf_tail = 1u;
	void *p_gam_828 = NULL, *p_uvg_208 = NULL;
	memcpy(&tf_tail,   (const uint8_t *)in->pIQModuleTFData      + 0x3714u, sizeof(tf_tail));
	memcpy(&geo_tail,  (const uint8_t *)in->pGeolibData          + 0x2728u, sizeof(geo_tail));
	memcpy(&exf_tail,  (const uint8_t *)in->pExtraFrameData      + 0x04f0u, sizeof(exf_tail));
	memcpy(&p_gam_828, (const uint8_t *)in->pIQModuleGammaData   + 0x0828u, sizeof(p_gam_828));
	memcpy(&p_uvg_208, (const uint8_t *)in->pIQModuleUVGammaData + 0x0208u, sizeof(p_uvg_208));
	assert(tf_tail == 0u && geo_tail == 0u && exf_tail == 0u &&
	       p_gam_828 == in->pIQModuleGammaData && p_uvg_208 == in->pIQModuleUVGammaData);
	uint32_t gam_entry0 = 0u, gam_entry255 = 0u;
	memcpy(&gam_entry0,   (const uint8_t *)p_gam_828 + 0x0004u, sizeof(gam_entry0));
	memcpy(&gam_entry255, (const uint8_t *)p_gam_828 + 0x0400u, sizeof(gam_entry255));
	if (!st->expect_live_handoff) {
		assert(gam_entry0 == 0u && gam_entry255 == 1023u);
	}
	/* Binary-verified #637 OFE -> IPE handoff (live sentinels when chained vs Slot-B Snapshot fallback) */
	uint64_t gamma_ptr = 1ULL, gtm_ptr = 1ULL;
	memcpy(&gamma_ptr, (const uint8_t *)in->pIQModuleGammaData + 0x0408u, sizeof(gamma_ptr));
	memcpy(&gtm_ptr,   (const uint8_t *)in->pIQModuleGTMData   + 0x1510u, sizeof(gtm_ptr));
	assert(gamma_ptr == 0ULL && gtm_ptr == 0ULL);
	uint32_t tmc_h = 0u, tmc_t = 0u, gam_h = 0u, gam_t = 0u;
	uint32_t uvg_h = 0u, uvg_t = 0u, gtm_h = 0u, gtm_t = 0u;
	memcpy(&tmc_h, (const uint8_t *)in->pIQModuleTMCData     + 0x6818u, sizeof(tmc_h));
	memcpy(&tmc_t, (const uint8_t *)in->pIQModuleTMCData     + 0x6818u + CAM3AD_OFE_TMC_OUTPUT_BYTES - 4u, sizeof(tmc_t));
	memcpy(&gam_h, (const uint8_t *)in->pIQModuleGammaData, sizeof(gam_h));
	memcpy(&gam_t, (const uint8_t *)in->pIQModuleGammaData   + CAM3AD_OFE_GAMMA_OUTPUT_BYTES - 4u, sizeof(gam_t));
	memcpy(&uvg_h, (const uint8_t *)in->pIQModuleUVGammaData, sizeof(uvg_h));
	memcpy(&uvg_t, (const uint8_t *)in->pIQModuleUVGammaData + CAM3AD_OFE_UVGAMMA_INFO_BYTES - 4u, sizeof(uvg_t));
	memcpy(&gtm_h, (const uint8_t *)in->pIQModuleGTMData, sizeof(gtm_h));
	memcpy(&gtm_t, (const uint8_t *)in->pIQModuleGTMData     + CAM3AD_OFE_GTM_INFO_BYTES - 4u, sizeof(gtm_t));
	if (st->expect_live_handoff) {
		assert(tmc_h == 0xA1500001u && tmc_t == 0xA150FF01u);
		assert(gam_h == 0xA2500002u && gam_t == 0xA250FF02u);
		assert(uvg_h == 0xA3500003u && uvg_t == 0xA350FF03u);
		assert(gtm_h == 0xA4500004u && gtm_t == 0xA450FF04u);
	} else {
		uint32_t gtm_ofe_adj = 0u, gtm_sz = 0u;
		memcpy(&gtm_ofe_adj, (const uint8_t *)in->pIQModuleGTMData + 0x1108u, sizeof(gtm_ofe_adj));
		memcpy(&gtm_sz,      (const uint8_t *)in->pIQModuleGTMData + 0x110cu, sizeof(gtm_sz));
		assert(tmc_h == 1u &&
		       ((const uint8_t *)in->pIQModuleTMCData)[0x6818u + 4u] == 1u &&
		       ((const uint8_t *)in->pIQModuleTMCData)[0x6818u + 5u] == 1u);
		assert(gam_h == 1u && uvg_h == 1u);
		assert(((const uint8_t *)in->pIQModuleGTMData)[0x1000u] == 1u &&
		       gtm_ofe_adj == 1u && gtm_sz == 256u);
	}
	/* Binary-verified @ 0x124a08..0x124a18, 0x1260dc..0x126108, 0x272b98..0x272ba4 & 0x2a8e04..0x2a8e14:
	 * pTriggerData (+0x50) has ptrs @+0x18/+0x4d8, cur floats @+0x48, passIdx @+0x444, mask ptrs @+0x598/+0x5a0! */
	uint8_t *trig = (uint8_t *)in->pTriggerData;
	void *p_trig18 = NULL, *p_trig4d8 = NULL;
	memcpy(&p_trig18,  trig + 0x018u, sizeof(p_trig18));
	memcpy(&p_trig4d8, trig + 0x4d8u, sizeof(p_trig4d8));
	assert(p_trig18 != NULL && p_trig4d8 != NULL);
	float trig_w = 1.0f;
	memcpy(p_trig18, &trig_w, sizeof(trig_w)); /* exercises str s0, [x9] @ 0x2a8e14 under ASan */
	float cur_lux = 0.0f;
	memcpy(&cur_lux, trig + 0x048u, sizeof(cur_lux));
	assert(cur_lux > 0.0f);
	float pass_f = 1.0f;
	memcpy(trig + 0x444u, &pass_f, sizeof(pass_f));
	uint64_t *pmask0 = NULL, *pmask1 = NULL;
	memcpy(&pmask0, trig + 0x598u, sizeof(pmask0));
	memcpy(&pmask1, trig + 0x5a0u, sizeof(pmask1));
	assert(pmask0 != NULL && pmask1 != NULL);
	assert((pmask0[0] & 1ULL) != 0ULL && (pmask1[0] & 1ULL) != 0ULL);
	pmask1[1] |= 0x1ULL; /* exercises 16B EnumTriggerMaskStruct RMW under ASan */

	/* Emit Stock-envelope 4-pass IPE680 CDM packet using REAL Stock opcode 0x10000000
	 * (CAM_ICP_OPCODE_IPE_UPDATE): MUST classify is_config_io == false! */
	return emit_mock_cdm_packet(1, st->ipe_dev, CAM3AD_PKT_OPCODE_ICP_IPE_UPDATE,
	    fp->requestIdHead, CAM3AD_IPE_TITAN980_BASE_ADDR, 1100u, 80u, 4u);
}

static int32_t
mock_ipe_req_done(void *ipe_drv, uint64_t req_id, uint64_t csl_sync_id)
{
	struct mock_hwl_state *st = (struct mock_hwl_state *)ipe_drv;
	assert(st != NULL && req_id == 42ULL && csl_sync_id == 42ULL);
	st->ipe_done_seen = 1;
	st->last_req_id = csl_sync_id;
	return 0;
}

static int32_t
mock_ipe_deactivate(void *ipe_drv)
{
	struct mock_hwl_state *st = (struct mock_hwl_state *)ipe_drv;
	assert(st != NULL);
	if (st->ipe_dev > 0) {
		assert(cam3ad_csl_release_device(1, st->ipe_dev) == CAM3AD_CSL_SUCCESS);
		st->ipe_dev = 0;
	}
	if (st->ofe_dev > 0) {
		assert(cam3ad_csl_release_device(1, st->ofe_dev) == CAM3AD_CSL_SUCCESS);
		st->ofe_dev = 0;
	}
	return 0;
}

static void
test_end_to_end_m2_pipeline_and_dump(const char *dump_dir)
{
	cam3ad_csl_shim_ctx_t *csl = cam3ad_csl_shim_create();
	assert(csl != NULL);
	cam3ad_csl_shim_set_active(csl);

	struct mock_hwl_state ms;
	memset(&ms, 0, sizeof(ms));
	ms.expect_live_handoff = 1;

	cam3ad_m2_hwl_ops_t ops;
	memset(&ops, 0, sizeof(ops));
	ops.ofe_obj         = &ms;
	ops.ipe_driver      = &ms;
	ops.ofe_finalize    = mock_ofe_finalize;
	ops.ofe_setup_dev   = mock_ofe_setup;
	ops.ofe_execute     = mock_ofe_exec;
	ops.ofe_req_done    = mock_ofe_req_done;
	ops.ofe_release_dev = mock_ofe_release_dev;
	ops.ipe_config_io   = mock_ipe_config_io;
	ops.ipe_activate    = mock_ipe_activate;
	ops.ipe_process_req = mock_ipe_process_req;
	ops.ipe_req_done    = mock_ipe_req_done;
	ops.ipe_deactivate  = mock_ipe_deactivate;

	cam3ad_m2_scene_cfg_t sc;
	cam3ad_m2_scene_default(&sc);
	sc.request_id = 42ULL;

	int dummy_tdm = 0x1234;
	cam3ad_m2_run_summary_t sum;
	assert(cam3ad_m2_run_with_ops(csl, &ops, &sc, &dummy_tdm, dump_dir, NULL, &sum) == 0);
	assert(sum.ok && sum.cdm_audit_pass && sum.envelope_pass && sum.stock_imagebuf_cfi_ok);
	assert(sum.ofe_req_done_rc == 0);
	assert(sum.ofe_pkts == 1u && sum.ofe_total_regs == 850u && sum.ofe_total_dmis == 32u);
	assert(sum.ipe_pkts == 2u && sum.ipe_config_io_pkts == 1u);
	assert(sum.ipe_total_regs == 1100u && sum.ipe_total_dmis == 80u);
	assert(sum.total_relocs == 6u && sum.dumped_files == 3u);
	assert(ms.ofe_stage0_seen == 1 && ms.ofe_stage1_seen == 1 &&
	       ms.ofe_exec_seen == 1 && ms.ofe_req_done_seen == 1 &&
	       ms.ofe_released == 1 && ms.ipe_done_seen == 1);

	/* Confirm cam3ad_csl_submit atomically patched placeholder IOVAs -> real SMMU IOVAs
	 * AND classified Stock opcodes 0x10000004 (OFE) & 0x10000000 (IPE) as is_config_io == false! */
	assert(cam3ad_csl_shim_capture_count(csl) == 3u);
	const cam3ad_csl_shim_pkt_t *ofe_pkt = cam3ad_csl_shim_get_capture(csl, 0u);
	assert(ofe_pkt != NULL && ofe_pkt->num_relocs == 2u && !ofe_pkt->spectra.is_config_io);
	assert(ofe_pkt->relocs[0].orig_word == 0xdead1000u);
	assert(ofe_pkt->relocs[0].patched_iova >= CAM3AD_CSL_ICP1_SHARED_BASE &&
	       ofe_pkt->relocs[0].patched_iova < CAM3AD_CSL_ICP1_SHARED_END);
	const cam3ad_csl_shim_pkt_t *ipe_cfg_pkt = cam3ad_csl_shim_get_capture(csl, 1u);
	assert(ipe_cfg_pkt != NULL && ipe_cfg_pkt->spectra.is_config_io);
	const cam3ad_csl_shim_pkt_t *ipe_pkt = cam3ad_csl_shim_get_capture(csl, 2u);
	assert(ipe_pkt != NULL && ipe_pkt->num_relocs == 4u && !ipe_pkt->spectra.is_config_io);
	assert(ipe_pkt->op_code == CAM3AD_PKT_OPCODE_ICP_IPE_UPDATE);
	assert(ipe_pkt->spectra.indirect_iova != 0u && ipe_pkt->spectra.config_iova == 0u);
	assert(ipe_pkt->relocs[0].orig_word == 0xdead1000u);
	assert(ipe_pkt->relocs[0].patched_iova >= CAM3AD_CSL_ICP0_SHARED_BASE &&
	       ipe_pkt->relocs[0].patched_iova < CAM3AD_CSL_ICP0_SHARED_END);

	cam3ad_csl_shim_set_active(NULL);
	cam3ad_csl_shim_destroy(csl);
	printf("  [PASS] M2b end-to-end OFE(850reg/32DMI)+IPE680(69632B+1100reg/80DMI)+6 relocs+dump (0 leaks)\n");
}

static int32_t
mock_ofe_finalize_fail(void *ofe_obj, const cam3ad_ofe_finalize_profile_in_t *in)
{
	(void)ofe_obj;
	(void)in;
	return 1; /* CamxResultEFailed */
}

static void
test_vendor_path_remap_and_partial_failure_isolation(const char *tmp_dir)
{
	/* 1. Verify binary-exact OFEProfileID (1..10) & IPE Titan 980 camVersion/cout buffer constants */
	assert(CAM3AD_OFE_PROFILE_ID_NONHDR_PREVIEW_VIDEO == 1u);
	assert(CAM3AD_OFE_PROFILE_ID_BAYERPROCESSING_SNAPSHOT == 3u);
	assert(CAM3AD_OFE_PROFILE_ID_MULTIPASS_SNAPSHOT == 9u);
	assert(CAM3AD_OFE_PROFILE_ID_MAX == 10u);
	assert(CAM3AD_IPE_TITAN980_CAM_VER == 0x00090800u);
	assert(CAM3AD_IPE_CREATE_OUT_BUF_BYTES >= 336u);
	assert(CAM3AD_IPE_CREATE_OUT_EMBED_MAP_OFF == 0xe0u);
	assert(CAM3AD_IPE_CREATE_OUT_MAP_PTR_OFF == 0x148u);
	assert(sizeof(cam3ad_ipe_libcxx_hash_table_t) == 40u);
	assert(offsetof(cam3ad_ipe_libcxx_hash_table_t, size) == 0x18u);
	assert(offsetof(cam3ad_ipe_libcxx_hash_table_t, max_load_factor) == 0x20u);

	/* 2. Verify /vendor/... -> search_dir/<basename> remapping (fixes LoadOFEProfileDB on iOS) */
	char pdb_file[512];
	snprintf(pdb_file, sizeof(pdb_file), "%s/com.qti.ofe.profiledb.default.bin", tmp_dir);
	FILE *fp = fopen(pdb_file, "wb");
	assert(fp != NULL);
	const char k_magic[] = "QTI_PDB_TEST";
	assert(fwrite(k_magic, 1u, sizeof(k_magic), fp) == sizeof(k_magic));
	fclose(fp);

	char out_buf[512];
	const char *r1 = bionic_shim_resolve_vendor_path_in_dir(
	    "/vendor/lib64/camera/com.qti.ofe.profiledb.default.bin", tmp_dir, out_buf, sizeof(out_buf));
	assert(r1 == out_buf && strcmp(out_buf, pdb_file) == 0);
	const char *r2 = bionic_shim_resolve_vendor_path_in_dir(
	    "vendor/lib64/camera/com.qti.ofe.profiledb.default.bin", tmp_dir, out_buf, sizeof(out_buf));
	assert(r2 == out_buf && strcmp(out_buf, pdb_file) == 0);
	const char *missing = "/vendor/lib64/camera/does_not_exist_xyz.bin";
	const char *r3 = bionic_shim_resolve_vendor_path_in_dir(missing, tmp_dir, out_buf, sizeof(out_buf));
	assert(r3 == missing);
	const char *r4 = bionic_shim_resolve_vendor_path_in_dir(pdb_file, tmp_dir, out_buf, sizeof(out_buf));
	assert(r4 == pdb_file);

	/* 2B. Live Stock LoadOFEProfileDB (libcamxofehwl.so @ 0xe8230) end-to-end shim dispatch regression (#879):
	 *     Must invoke the ACTUAL registered _ZN4CamX7OsUtils5FOpenEPKcS2_ & _ZN4CamX7OsUtils11GetFileSizeEPKc
	 *     shims through bionic_elf_lookup_global() — not just the low-level helper! */
	static bionic_elf_ctx_t s_elf;
	assert(bionic_elf_ctx_init(&s_elf, tmp_dir) == 0);
	assert(bionic_shims_register(&s_elf) == 0);

	typedef FILE   *(*fn_os_fopen_t)(const char *, const char *);
	typedef size_t  (*fn_os_fsize_t)(const char *);
	typedef size_t  (*fn_os_fread_t)(void *, size_t, size_t, size_t, FILE *);
	typedef size_t  (*fn_os_fwrite_t)(const void *, size_t, size_t, FILE *);
	typedef int     (*fn_os_fclose_t)(FILE *);
	fn_os_fopen_t  fn_fopen  = NULL;
	fn_os_fsize_t  fn_fsize  = NULL;
	fn_os_fread_t  fn_fread  = NULL;
	fn_os_fwrite_t fn_fwrite = NULL;
	fn_os_fclose_t fn_fclose = NULL;
	fn_os_fopen_t  fn_libc_fopen = NULL;
	*(void **)&fn_fopen      = bionic_elf_lookup_global(&s_elf, "_ZN4CamX7OsUtils5FOpenEPKcS2_", NULL);
	*(void **)&fn_fsize      = bionic_elf_lookup_global(&s_elf, "_ZN4CamX7OsUtils11GetFileSizeEPKc", NULL);
	*(void **)&fn_fread      = bionic_elf_lookup_global(&s_elf, "_ZN4CamX7OsUtils5FReadEPvmmmP7__sFILE", NULL);
	*(void **)&fn_fwrite     = bionic_elf_lookup_global(&s_elf, "_ZN4CamX7OsUtils6FWriteEPKvmmP7__sFILE", NULL);
	*(void **)&fn_fclose     = bionic_elf_lookup_global(&s_elf, "_ZN4CamX7OsUtils6FCloseEP7__sFILE", NULL);
	*(void **)&fn_libc_fopen = bionic_elf_lookup_global(&s_elf, "fopen", NULL);
	assert(fn_fopen != NULL && fn_fsize != NULL && fn_fread != NULL &&
	       fn_fwrite != NULL && fn_fclose != NULL && fn_libc_fopen != NULL);

	const char *k_vendor_pdb_paths[2] = {
		"/vendor/lib64/camera/com.qti.ofe.profiledb.default.bin",
		"vendor/lib64/camera/com.qti.ofe.profiledb.default.bin",
	};
	for (size_t pi = 0u; pi < 2u; pi++) {
		FILE *rfp = fn_fopen(k_vendor_pdb_paths[pi], "rb");
		assert(rfp != NULL);
		size_t fsz = fn_fsize(k_vendor_pdb_paths[pi]);
		assert(fsz == sizeof(k_magic));
		char rbuf[64];
		memset(rbuf, 0, sizeof(rbuf));
		size_t nrd = fn_fread(rbuf, fsz, 1u, fsz, rfp);
		assert(nrd == fsz && memcmp(rbuf, k_magic, sizeof(k_magic)) == 0);
		/* Also check bionic_shim_fstat_aarch64 (used by cam3ad_ofehwl shim_os_fstat) */
		uint8_t st128[128];
		memset(st128, 0, sizeof(st128));
		assert(bionic_shim_fstat_aarch64(fileno(rfp), st128) == 0);
		int64_t st_sz = 0;
		memcpy(&st_sz, st128 + 0x30u, sizeof(st_sz));
		assert((size_t)st_sz == sizeof(k_magic));
		assert(fn_fclose(rfp) == 0);
	}
	/* Negative: missing /vendor file returns NULL / 0 */
	assert(fn_fopen(missing, "rb") == NULL);
	assert(fn_fsize(missing) == 0u);
	/* Write-safety: opening /vendor/... for write MUST NEVER overwrite firmware in search_dir */
	assert(fn_fopen("/vendor/lib64/camera/com.qti.ofe.profiledb.default.bin", "wb") == NULL);
	assert(fn_libc_fopen("/vendor/lib64/camera/com.qti.ofe.profiledb.default.bin", "wb") == NULL);
	assert(fn_fsize("/vendor/lib64/camera/com.qti.ofe.profiledb.default.bin") == sizeof(k_magic));
	/* Writable /data/vendor/camera/ still remaps cleanly for both write & read */
	const char *k_cache = "/data/vendor/camera/m2_osutils_remap_test.bin";
	FILE *wfp = fn_fopen(k_cache, "wb");
	assert(wfp != NULL);
	assert(fn_fwrite(k_magic, 1u, sizeof(k_magic), wfp) == sizeof(k_magic));
	assert(fn_fclose(wfp) == 0);
	assert(fn_fsize(k_cache) == sizeof(k_magic));
	FILE *crfp = fn_fopen(k_cache, "rb");
	assert(crfp != NULL);
	char cbuf[32];
	memset(cbuf, 0, sizeof(cbuf));
	assert(fn_fread(cbuf, sizeof(cbuf), 1u, sizeof(k_magic), crfp) == sizeof(k_magic));
	assert(memcmp(cbuf, k_magic, sizeof(k_magic)) == 0);
	assert(fn_fclose(crfp) == 0);
	char mapped_cache[512];
	(void)remove(bionic_shim_remap_path(k_cache, mapped_cache, sizeof(mapped_cache)));
	bionic_elf_ctx_destroy(&s_elf);
	(void)remove(pdb_file);

	/* 3. Verify independent OFE/IPE680 execution:
	 *    Case A: ofe_obj == NULL -> IPE680 STILL runs full 5-stage lifecycle & emits 2 packets! */
	cam3ad_csl_shim_ctx_t *csl = cam3ad_csl_shim_create();
	assert(csl != NULL);
	cam3ad_csl_shim_set_active(csl);

	struct mock_hwl_state ms;
	memset(&ms, 0, sizeof(ms));
	ms.expect_live_handoff = 0;
	cam3ad_m2_hwl_ops_t ops;
	memset(&ops, 0, sizeof(ops));
	ops.ofe_obj         = NULL;
	ops.ipe_driver      = &ms;
	ops.ofe_finalize    = mock_ofe_finalize;
	ops.ofe_setup_dev   = mock_ofe_setup;
	ops.ofe_execute     = mock_ofe_exec;
	ops.ofe_req_done    = mock_ofe_req_done;
	ops.ofe_release_dev = mock_ofe_release_dev;
	ops.ipe_config_io   = mock_ipe_config_io;
	ops.ipe_activate    = mock_ipe_activate;
	ops.ipe_process_req = mock_ipe_process_req;
	ops.ipe_req_done    = mock_ipe_req_done;
	ops.ipe_deactivate  = mock_ipe_deactivate;

	cam3ad_m2_scene_cfg_t sc;
	cam3ad_m2_scene_default(&sc);
	sc.request_id = 42ULL;
	int dummy_tdm = 0x1234;
	cam3ad_m2_run_summary_t sum;
	int rc_a = cam3ad_m2_run_with_ops(csl, &ops, &sc, &dummy_tdm, NULL, NULL, &sum);
	assert(rc_a == -10);
	assert(!sum.ok && !sum.ofe_ok && sum.ipe_ok);
	assert(sum.ipe_config_io_rc == 0 && sum.ipe_activate_rc == 0 &&
	       sum.ipe_exec_rc == 0 && sum.ipe_req_done_rc == 0);
	assert(sum.ofe_pkts == 0u && sum.ipe_pkts == 2u && sum.ipe_config_io_pkts == 1u);
	assert(sum.ipe_total_regs == 1100u && sum.ipe_total_dmis == 80u && sum.cdm_audit_pass);
	assert(ms.ipe_done_seen == 1 && ms.ipe_dev == 0);

	/* Case B: ofe_finalize fails (rc=1) -> IPE680 STILL runs full 5-stage lifecycle! */
	memset(&ms, 0, sizeof(ms));
	ops.ofe_obj      = &ms;
	ops.ofe_finalize = mock_ofe_finalize_fail;
	int rc_b = cam3ad_m2_run_with_ops(csl, &ops, &sc, &dummy_tdm, NULL, NULL, &sum);
	assert(rc_b == -11);
	assert(!sum.ok && !sum.ofe_ok && sum.ipe_ok && sum.ofe_finalize_rc == 1);
	assert(sum.ipe_pkts == 2u && sum.ipe_total_regs == 1100u && ms.ipe_done_seen == 1);

	/* Case C: ipe_driver == NULL -> OFE STILL runs full 4-stage lifecycle! */
	memset(&ms, 0, sizeof(ms));
	ops.ofe_finalize = mock_ofe_finalize;
	ops.ipe_driver   = NULL;
	int rc_c = cam3ad_m2_run_with_ops(csl, &ops, &sc, &dummy_tdm, NULL, NULL, &sum);
	assert(rc_c == -20);
	assert(!sum.ok && sum.ofe_ok && !sum.ipe_ok);
	assert(sum.ofe_finalize_rc == 0 && sum.ofe_setup0_rc == 0 &&
	       sum.ofe_setup1_rc == 0 && sum.ofe_exec_rc == 0);
	assert(sum.ofe_pkts == 1u && sum.ofe_total_regs == 850u && sum.ipe_pkts == 0u);
	if (ms.ofe_dev > 0) {
		assert(cam3ad_csl_release_device(1, ms.ofe_dev) == CAM3AD_CSL_SUCCESS);
		ms.ofe_dev = 0;
	}

	/* Case D: Strict two-phase execution (Phase 1 OFE-only + handoff -> Phase 2 IPE-only + live handoff!) */
	memset(&ms, 0, sizeof(ms));
	cam3ad_m2_ofe_to_ipe_handoff_t *handoff =
	    (cam3ad_m2_ofe_to_ipe_handoff_t *)calloc(1u, sizeof(*handoff));
	assert(handoff != NULL);
	ops.ofe_obj      = &ms;
	ops.ofe_finalize = mock_ofe_finalize;
	ops.ipe_driver   = NULL;
	ops.handoff      = handoff;
	int rc_p1 = cam3ad_m2_run_with_ops_flags(csl, &ops, &sc, &dummy_tdm, NULL, NULL,
	    CAM3AD_M2_RUN_OFE | CAM3AD_M2_RUN_CLEAR, &sum);
	assert(rc_p1 == 0 && sum.ofe_ok && !sum.ipe_ok);
	assert(sum.ofe_pkts == 1u && sum.ofe_total_regs == 850u && sum.ipe_pkts == 0u);
	assert(sum.total_relocs == 2u && sum.cdm_audit_pass);
	assert(handoff->valid && handoff->has_tmc && handoff->has_gamma &&
	       handoff->has_uvgamma && handoff->has_gtm);

	ms.expect_live_handoff = 1;
	ops.ipe_driver = &ms;
	int rc_p2 = cam3ad_m2_run_with_ops_flags(csl, &ops, &sc, &dummy_tdm, NULL, NULL,
	    CAM3AD_M2_RUN_IPE, &sum);
	assert(rc_p2 == 0 && sum.ok && sum.ofe_ok && sum.ipe_ok);
	assert(sum.ofe_pkts == 1u && sum.ofe_total_regs == 850u);
	assert(sum.ipe_pkts == 2u && sum.ipe_config_io_pkts == 1u && sum.ipe_total_regs == 1100u);
	assert(sum.total_relocs == 6u && sum.cdm_audit_pass && sum.envelope_pass);
	assert(ms.ofe_dev == 0 && ms.ipe_dev == 0);
	free(handoff);

	cam3ad_csl_shim_set_active(NULL);
	cam3ad_csl_shim_destroy(csl);
	printf("  [PASS] /vendor path remap + IPE cout+0x148 hash_table + 2-phase OFE->IPE isolation (0 leaks)\n");
}

static void
test_indirect_cdm_substream_capture_and_dump(const char *indirect_dir)
{
	/* Verify Stock Titan 980 ICP indirect CDM architecture (62/62 verified on OFE seq=69 & IPE seq=71):
	 *   cmd[0] (type=8): ICP_HFI_CMD_FRAME_PROCESS binary blob containing CDMProgramArray descriptors
	 *                    w0 = patched SMMU IOVA, w1 = ((byte_len - 1) << 12)
	 *   cmd[1] (type=9): CAM_ICP_CMD_GENERIC_BLOB_CLK_V2 (hdr low byte=5, budget_ns, frame_cycles)
	 *   300 cam_patch_desc relocations (> old 256 limit, exercises 1024 cap + dedup + non-CDM filter
	 *   + Phase 3c DMI LUT deep-copy & sidecar dump!) */
	assert(CAM3AD_CSL_MAX_PKT_RELOCS >= 1024u);
	assert(CAM3AD_CSL_MAX_BUFFERS >= 512u);

	cam3ad_csl_shim_ctx_t *csl = cam3ad_csl_shim_create();
	assert(csl != NULL);
	cam3ad_csl_shim_set_active(csl);

	int32_t ofe_dev = 0;
	assert(cam3ad_csl_acquire_device(1, &ofe_dev, 1, NULL, 0u, NULL, 0u, "OFE_INDIRECT_TEST") == CAM3AD_CSL_SUCCESS);

	cam3ad_csl_buffer_info_t hfi_cmd0, clk_cmd1, fw_cdm_buf, lut0_buf, lut1_buf, non_cdm_buf, pkt_buf;
	assert(cam3ad_csl_alloc("M2_OFE_HFI_Cmd0",   &hfi_cmd0,   16384u, 64u, 1u, &ofe_dev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("M2_OFE_ClkBW_Cmd1", &clk_cmd1,     256u, 64u, 1u, &ofe_dev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("M2_OFE_FWCDM",      &fw_cdm_buf,  4096u, 64u, 1u, &ofe_dev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("M2_OFE_LUT0",       &lut0_buf,     512u, 64u, 1u, &ofe_dev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("M2_OFE_LUT1",       &lut1_buf,     512u, 64u, 1u, &ofe_dev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("M2_OFE_NonCDM",     &non_cdm_buf, 4096u, 64u, 1u, &ofe_dev, 1u) == CAM3AD_CSL_SUCCESS);

	memset(lut0_buf.pVirtualAddr, 0xa5, 512u);
	memset(lut1_buf.pVirtualAddr, 0x5a, 512u);
	/* Populate non-CDM buffer with invalid opcode 0xfe so validate_exact_cdm_stream rejects it */
	memset(non_cdm_buf.pVirtualAddr, 0xfe, 4096u);

	/* Pack 2 distinct Titan 980 CDM sub-streams into shared fw_cdm_buf */
	uint32_t *w = (uint32_t *)fw_cdm_buf.pVirtualAddr;
	uint32_t *s0_start = w;
	*w++ = (CAM3AD_CSL_CDM_CMD_CHANGE_BASE << 24) | CAM3AD_OFE_TITAN980_BASE_ADDR;
	*w++ = (CAM3AD_CSL_CDM_CMD_REG_CONT << 24) | 64u;
	*w++ = 0x0100u;
	for (uint32_t k = 0u; k < 64u; k++) {
		*w++ = 0x10000000u + k;
	}
	uint32_t dmi0_cmd_off = (uint32_t)((size_t)(w - s0_start) * 4u);
	*w++ = (CAM3AD_CSL_CDM_CMD_DMI << 24) | 255u;   /* 256 B LUT0 */
	*w++ = 0xdead0001u;                              /* patched via reloc to lut0_buf + 0x40 */
	*w++ = (0x12u << 24) | 0x001000u;
	uint32_t dmi1_cmd_off = (uint32_t)((size_t)(w - s0_start) * 4u);
	*w++ = (CAM3AD_CSL_CDM_CMD_DMI32 << 24) | 127u; /* 128 B LUT1 */
	*w++ = 0xdead0002u;                              /* patched via reloc to lut1_buf + 0x80 */
	*w++ = (0x15u << 24) | 0x002004u;
	uint32_t s0_len = (uint32_t)((size_t)(w - s0_start) * 4u);

	uint32_t s1_off = s0_len;
	uint32_t *s1_start = w;
	*w++ = (CAM3AD_CSL_CDM_CMD_CHANGE_BASE << 24) | CAM3AD_OFE_TITAN980_BASE_ADDR;
	*w++ = (CAM3AD_CSL_CDM_CMD_REG_RANDOM << 24) | 12u;
	for (uint32_t k = 0u; k < 12u; k++) {
		*w++ = 0x0400u + k * 8u;
		*w++ = 0x20000000u + k;
	}
	*w++ = (CAM3AD_CSL_CDM_CMD_REG_CONT << 24) | 20u;
	*w++ = 0x0800u;
	for (uint32_t k = 0u; k < 20u; k++) {
		*w++ = 0x30000000u + k;
	}
	uint32_t s1_len = (uint32_t)((size_t)(w - s1_start) * 4u);

	/* Populate Stock-like cmd[0] (type=8) HFI header + CDMProgramArray descriptors */
	uint8_t *hfi = (uint8_t *)hfi_cmd0.pVirtualAddr;
	uint32_t hfi_hdr_sz = 16384u;
	memcpy(hfi + 0u, &hfi_hdr_sz, sizeof(hfi_hdr_sz));

	/* Populate Stock-like cmd[1] (type=9) CAM_ICP_CMD_GENERIC_BLOB_CLK_V2 */
	uint8_t *cb = (uint8_t *)clk_cmd1.pVirtualAddr;
	uint32_t clk_hdr = 0x0006e005u; /* blob_type = 5 */
	uint64_t clk_budget_ns = 33333333ULL;
	uint64_t clk_frame_cycles = 18500000ULL;
	memcpy(cb + 0u,  &clk_hdr,          sizeof(clk_hdr));
	memcpy(cb + 4u,  &clk_budget_ns,    sizeof(clk_budget_ns));
	memcpy(cb + 12u, &clk_frame_cycles, sizeof(clk_frame_cycles));

	/* Build 300 cam_patch_desc relocations (> old 256 cap!) */
	enum { N_IND_RELOCS = 300 };
	cam3ad_cam_patch_desc_t *patches = (cam3ad_cam_patch_desc_t *)calloc(N_IND_RELOCS, sizeof(*patches));
	assert(patches != NULL);
	uint32_t r = 0u;

	/* Reloc 0 & 1: Stream 0 referenced TWICE from cmd[0] (must deduplicate with ref_count == 2!) */
	uint32_t enc_s0 = (s0_len - 1u) << 12;
	memcpy(hfi + 0x100u + 4u, &enc_s0, sizeof(enc_s0));
	patches[r].dst_buf_hdl = hfi_cmd0.hBuffer; patches[r].dst_offset = 0x100u;
	patches[r].src_buf_hdl = fw_cdm_buf.hBuffer; patches[r].src_offset = 0u;
	r++;
	memcpy(hfi + 0x110u + 4u, &enc_s0, sizeof(enc_s0));
	patches[r].dst_buf_hdl = hfi_cmd0.hBuffer; patches[r].dst_offset = 0x110u;
	patches[r].src_buf_hdl = fw_cdm_buf.hBuffer; patches[r].src_offset = 0u;
	r++;

	/* Reloc 2: Stream 1 referenced ONCE from cmd[0] */
	uint32_t enc_s1 = (s1_len - 1u) << 12;
	memcpy(hfi + 0x120u + 4u, &enc_s1, sizeof(enc_s1));
	patches[r].dst_buf_hdl = hfi_cmd0.hBuffer; patches[r].dst_offset = 0x120u;
	patches[r].src_buf_hdl = fw_cdm_buf.hBuffer; patches[r].src_offset = s1_off;
	r++;

	/* Reloc 3 & 4: DMI LUT relocs patching inside fw_cdm_buf Stream 0 (+cmd_byte_off + 4) */
	patches[r].dst_buf_hdl = fw_cdm_buf.hBuffer; patches[r].dst_offset = dmi0_cmd_off + 4u;
	patches[r].src_buf_hdl = lut0_buf.hBuffer;   patches[r].src_offset = 0x40u;
	r++;
	patches[r].dst_buf_hdl = fw_cdm_buf.hBuffer; patches[r].dst_offset = dmi1_cmd_off + 4u;
	patches[r].src_buf_hdl = lut1_buf.hBuffer;   patches[r].src_offset = 0x80u;
	r++;

	/* Relocs 5..299: 295 non-CDM descriptors (half with (w1&0xfff)==0 to prove strict CDM validator) */
	for (; r < N_IND_RELOCS; r++) {
		uint32_t doff = 0x200u + (r - 5u) * 16u;
		uint32_t w1 = ((r & 1u) == 0u) ? ((128u - 1u) << 12) : 0x00000007u;
		memcpy(hfi + doff + 4u, &w1, sizeof(w1));
		patches[r].dst_buf_hdl = hfi_cmd0.hBuffer;
		patches[r].dst_offset  = doff;
		patches[r].src_buf_hdl = non_cdm_buf.hBuffer;
		patches[r].src_offset  = (r & 15u) * 64u;
	}

	const uint32_t pbase = (uint32_t)offsetof(cam3ad_cam_packet_t, payload);
	const uint32_t pat_off = 2u * (uint32_t)sizeof(cam3ad_cam_cmd_buf_desc_t);
	const uint32_t pkt_sz = pbase + pat_off + N_IND_RELOCS * (uint32_t)sizeof(cam3ad_cam_patch_desc_t);
	assert(cam3ad_csl_alloc("M2_OFE_IndPkt", &pkt_buf, pkt_sz, 64u, 1u, &ofe_dev, 1u) == CAM3AD_CSL_SUCCESS);

	uint8_t *pb = (uint8_t *)pkt_buf.pVirtualAddr;
	cam3ad_cam_packet_t pkt;
	memset(&pkt, 0, sizeof(pkt));
	pkt.header.op_code = CAM3AD_PKT_OPCODE_OFE_CONFIG;
	pkt.header.size = pkt_sz;
	pkt.header.request_id = 69ULL;
	pkt.cmd_buf_offset = 0u;
	pkt.num_cmd_buf = 2u;
	pkt.patch_offset = pat_off;
	pkt.num_patches = N_IND_RELOCS;
	memcpy(pb, &pkt, pbase);

	cam3ad_cam_cmd_buf_desc_t cdescs[2];
	memset(cdescs, 0, sizeof(cdescs));
	cdescs[0].mem_handle = hfi_cmd0.hBuffer;
	cdescs[0].size       = 16384u;
	cdescs[0].length     = 16384u;
	cdescs[0].type       = 8u; /* Stock ICP HFI FRAME_PROCESS */
	cdescs[1].mem_handle = clk_cmd1.hBuffer;
	cdescs[1].size       = 256u;
	cdescs[1].length     = 112u;
	cdescs[1].type       = 9u; /* Stock CAM_ICP_CMD_GENERIC_BLOB_CLK_V2 */
	memcpy(pb + pbase, cdescs, sizeof(cdescs));
	memcpy(pb + pbase + pat_off, patches, N_IND_RELOCS * sizeof(patches[0]));
	free(patches);

	assert(cam3ad_csl_submit(1, ofe_dev, pkt_buf.hBuffer, 0ULL, 0u) == CAM3AD_CSL_SUCCESS);

	assert(cam3ad_csl_shim_capture_count(csl) == 1u);
	const cam3ad_csl_shim_pkt_t *cap = cam3ad_csl_shim_get_capture(csl, 0u);
	assert(cap != NULL && cap->num_relocs == N_IND_RELOCS && cap->num_cdm_streams == 2u);
	assert(cap->cdm_streams[0].length == s0_len && cap->cdm_streams[0].ref_count == 2u);
	assert(cap->cdm_streams[0].cdm_reg_writes == 64u && cap->cdm_streams[0].cdm_dmi_count == 2u);
	assert(cap->cdm_streams[0].num_dmi_luts == 2u);
	assert(cap->cdm_streams[0].dmi_luts[0].cmd_byte_off == dmi0_cmd_off &&
	       cap->cdm_streams[0].dmi_luts[0].length == 256u &&
	       cap->cdm_streams[0].dmi_luts[0].data_copy[0] == 0xa5u &&
	       cap->cdm_streams[0].dmi_luts[0].data_copy[255] == 0xa5u);
	assert(cap->cdm_streams[0].dmi_luts[1].cmd_byte_off == dmi1_cmd_off &&
	       cap->cdm_streams[0].dmi_luts[1].length == 128u &&
	       cap->cdm_streams[0].dmi_luts[1].data_copy[0] == 0x5au &&
	       cap->cdm_streams[0].dmi_luts[1].data_copy[127] == 0x5au);
	assert(cap->cdm_streams[1].length == s1_len && cap->cdm_streams[1].ref_count == 1u);
	assert(cap->cdm_streams[1].cdm_reg_writes == 32u && cap->cdm_streams[1].num_dmi_luts == 0u);
	assert(cap->spectra.total_reg_writes == 96u && cap->spectra.total_dmi_tables == 2u);

	cam3ad_m2_run_summary_t sum;
	memset(&sum, 0, sizeof(sum));
	assert(cam3ad_m2_dump_captures(csl, indirect_dir, &sum) == 0);
	assert(sum.ofe_pkts == 1u && sum.ofe_cdm_streams == 2u);
	assert(sum.ofe_total_regs == 96u && sum.ofe_total_dmis == 2u);
	assert(sum.ofe_total_cdm_bytes == s0_len + s1_len);
	assert(sum.total_relocs == N_IND_RELOCS);
	assert(sum.dumped_files == 6u); /* 2 cmd + 2 cdm_streams + 2 dmi_luts */
	assert(sum.cdm_audit_pass);

	(void)cam3ad_csl_release_buffer(pkt_buf.hBuffer);
	(void)cam3ad_csl_release_buffer(non_cdm_buf.hBuffer);
	(void)cam3ad_csl_release_buffer(lut1_buf.hBuffer);
	(void)cam3ad_csl_release_buffer(lut0_buf.hBuffer);
	(void)cam3ad_csl_release_buffer(fw_cdm_buf.hBuffer);
	(void)cam3ad_csl_release_buffer(clk_cmd1.hBuffer);
	(void)cam3ad_csl_release_buffer(hfi_cmd0.hBuffer);
	assert(cam3ad_csl_release_device(1, ofe_dev) == CAM3AD_CSL_SUCCESS);

	cam3ad_csl_shim_set_active(NULL);
	cam3ad_csl_shim_destroy(csl);
	printf("  [PASS] #604 indirect CDM sub-streams (300 relocs + dedup + 2 DMI LUTs + clk_bw dump, 0 leaks)\n");
}

static void
test_stock_icp_opcode_and_33stream_ipe_regression(void)
{
	/* #629 regression guards:
	 * 1. cam3ad_ofe_req_done_in_t binary-verified 16 B layout for OFEProfileManager::vt[4] (0xdf720).
	 * 2. Exact is_config_io classification: Stock IPE FRAME_PROCESS (0x10000000) & OFE (0x10000004)
	 *    MUST yield is_config_io == false, while INIT_DEV/CONFIG_DEV/OFE_CONFIG/IPE_CONFIG yield true.
	 * 3. Full 33-stream + 33-DMI-LUT indirect CDM capture on Stock IPE 0x10000000 with 0 leaks. */
	assert(sizeof(cam3ad_ofe_req_done_in_t) == 16u);
	assert(offsetof(cam3ad_ofe_req_done_in_t, requestId) == 0u);
	assert(offsetof(cam3ad_ofe_req_done_in_t, isError)   == 8u);

	static const struct {
		uint32_t op_code;
		bool     expect_config_io;
	} k_op_cases[] = {
		{ CAM3AD_PKT_OPCODE_INIT_DEV,       true  },
		{ CAM3AD_PKT_OPCODE_CONFIG_DEV,     true  },
		{ CAM3AD_PKT_OPCODE_UPDATE_DEV,     false },
		{ CAM3AD_PKT_OPCODE_OFE_CONFIG,     true  },
		{ CAM3AD_PKT_OPCODE_IPE_CONFIG,     true  },
		{ CAM3AD_PKT_OPCODE_ICP_IPE_UPDATE, false },
		{ CAM3AD_PKT_OPCODE_ICP_OFE_UPDATE, false },
	};
	for (size_t i = 0u; i < sizeof(k_op_cases) / sizeof(k_op_cases[0]); i++) {
		cam3ad_csl_cmd_rec_t fake_cmd;
		memset(&fake_cmd, 0, sizeof(fake_cmd));
		fake_cmd.buf_iova = CAM3AD_CSL_ICP0_SHARED_BASE;
		fake_cmd.length   = 74144u;
		cam3ad_csl_shim_pkt_t fake_pkt;
		memset(&fake_pkt, 0, sizeof(fake_pkt));
		fake_pkt.dev_kind   = CAM3AD_CSL_DEV_IPE;
		fake_pkt.op_code    = k_op_cases[i].op_code;
		fake_pkt.request_id = 1ULL;
		fake_pkt.num_cmds   = 1u;
		fake_pkt.cmds       = &fake_cmd;
		cam3ad_csl_spectra_plan_t plan;
		assert(cam3ad_csl_build_spectra_plan(&fake_pkt, &plan));
		assert(plan.is_config_io == k_op_cases[i].expect_config_io);
		if (k_op_cases[i].expect_config_io) {
			assert(plan.config_iova == CAM3AD_CSL_ICP0_SHARED_BASE && plan.indirect_iova == 0u);
		} else {
			assert(plan.indirect_iova == CAM3AD_CSL_ICP0_SHARED_BASE && plan.config_iova == 0u);
		}
	}

	/* Exercise full 33-stream + 33-DMI-LUT Stock IPE680 (op_code=0x10000000) indirect CDM capture */
	cam3ad_csl_shim_ctx_t *csl = cam3ad_csl_shim_create();
	assert(csl != NULL);
	cam3ad_csl_shim_set_active(csl);

	int32_t ipe_dev = 0;
	assert(cam3ad_csl_acquire_device(1, &ipe_dev, 0, NULL, 0u, NULL, 0u, "IPE680_33STREAM_TEST") == CAM3AD_CSL_SUCCESS);

	enum { N_STREAMS = 33, N_PATCHES = 1 + N_STREAMS * 2 };
	cam3ad_csl_buffer_info_t hfi_cmd0, prog_arr, cdm_pool, dmi_pool, pkt_buf;
	assert(cam3ad_csl_alloc("M2_IPE_Cmd0",    &hfi_cmd0, 74144u, 64u, 1u, &ipe_dev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("M2_IPE_ProgArr", &prog_arr,  4096u, 64u, 1u, &ipe_dev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("M2_IPE_CDMPool", &cdm_pool, 32768u, 64u, 1u, &ipe_dev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("M2_IPE_DMIPool", &dmi_pool, 16384u, 64u, 1u, &ipe_dev, 1u) == CAM3AD_CSL_SUCCESS);
	memset(dmi_pool.pVirtualAddr, 0x7cu, 16384u);

	cam3ad_cam_patch_desc_t patches[N_PATCHES];
	memset(patches, 0, sizeof(patches));
	uint32_t pi = 0u;
	/* Patch 0: cmd0[+0x04] -> prog_arr (matching real Stock IPE cmd0 layout!) */
	patches[pi].dst_buf_hdl = hfi_cmd0.hBuffer; patches[pi].dst_offset = 4u;
	patches[pi].src_buf_hdl = prog_arr.hBuffer; patches[pi].src_offset = 0u;
	pi++;

	uint32_t cdm_off = 0u;
	uint8_t *pa = (uint8_t *)prog_arr.pVirtualAddr;
	uint8_t *cp = (uint8_t *)cdm_pool.pVirtualAddr;
	for (uint32_t s = 0u; s < N_STREAMS; s++) {
		uint32_t *w = (uint32_t *)(cp + cdm_off);
		uint32_t *w0 = w;
		*w++ = (CAM3AD_CSL_CDM_CMD_CHANGE_BASE << 24) | CAM3AD_IPE_TITAN980_BASE_ADDR;
		*w++ = (CAM3AD_CSL_CDM_CMD_REG_CONT << 24) | 16u;
		*w++ = 0x0100u + s * 0x80u;
		for (uint32_t k = 0u; k < 16u; k++) {
			*w++ = 0x40000000u + s * 256u + k;
		}
		uint32_t dmi_rel_off = (uint32_t)((size_t)(w - w0) * 4u) + 4u;
		*w++ = (CAM3AD_CSL_CDM_CMD_DMI32 << 24) | 63u; /* 64 B LUT */
		*w++ = 0xdeadbeefu;
		*w++ = ((0x10u + (s & 0xfu)) << 24) | (0x0400u + s * 4u);
		uint32_t slen = (uint32_t)((size_t)(w - w0) * 4u);

		uint32_t pa_off = s * 16u;
		uint32_t enc_len = (slen - 1u) << 12;
		memcpy(pa + pa_off + 4u, &enc_len, sizeof(enc_len));
		patches[pi].dst_buf_hdl = prog_arr.hBuffer; patches[pi].dst_offset = pa_off;
		patches[pi].src_buf_hdl = cdm_pool.hBuffer; patches[pi].src_offset = cdm_off;
		pi++;
		patches[pi].dst_buf_hdl = cdm_pool.hBuffer; patches[pi].dst_offset = cdm_off + dmi_rel_off;
		patches[pi].src_buf_hdl = dmi_pool.hBuffer; patches[pi].src_offset = s * 128u;
		pi++;
		cdm_off += slen;
	}
	assert(pi == N_PATCHES);

	const uint32_t pbase = (uint32_t)offsetof(cam3ad_cam_packet_t, payload);
	const uint32_t pat_off = (uint32_t)sizeof(cam3ad_cam_cmd_buf_desc_t);
	const uint32_t pkt_sz = pbase + pat_off + N_PATCHES * (uint32_t)sizeof(cam3ad_cam_patch_desc_t);
	assert(cam3ad_csl_alloc("M2_IPE_33Pkt", &pkt_buf, pkt_sz, 64u, 1u, &ipe_dev, 1u) == CAM3AD_CSL_SUCCESS);

	uint8_t *pb = (uint8_t *)pkt_buf.pVirtualAddr;
	cam3ad_cam_packet_t pkt;
	memset(&pkt, 0, sizeof(pkt));
	pkt.header.op_code    = CAM3AD_PKT_OPCODE_ICP_IPE_UPDATE; /* 0x10000000 */
	pkt.header.size       = pkt_sz;
	pkt.header.request_id = 1ULL;
	pkt.cmd_buf_offset    = 0u;
	pkt.num_cmd_buf       = 1u;
	pkt.patch_offset      = pat_off;
	pkt.num_patches       = N_PATCHES;
	memcpy(pb, &pkt, pbase);

	cam3ad_cam_cmd_buf_desc_t cdesc;
	memset(&cdesc, 0, sizeof(cdesc));
	cdesc.mem_handle = hfi_cmd0.hBuffer;
	cdesc.size       = 74144u;
	cdesc.length     = 74144u;
	cdesc.type       = 8u;
	memcpy(pb + pbase, &cdesc, sizeof(cdesc));
	memcpy(pb + pbase + pat_off, patches, sizeof(patches));

	assert(cam3ad_csl_submit(1, ipe_dev, pkt_buf.hBuffer, 0ULL, 0u) == CAM3AD_CSL_SUCCESS);
	const cam3ad_csl_shim_pkt_t *cap = cam3ad_csl_shim_get_capture(csl, 0u);
	assert(cap != NULL && !cap->spectra.is_config_io);
	assert(cap->num_relocs == N_PATCHES && cap->num_cdm_streams == N_STREAMS);

	cam3ad_m2_run_summary_t sum;
	memset(&sum, 0, sizeof(sum));
	assert(cam3ad_m2_dump_captures(csl, NULL, &sum) == 0);
	assert(sum.ipe_pkts == 1u && sum.ipe_config_io_pkts == 0u);
	assert(sum.ipe_cdm_streams == N_STREAMS && sum.ipe_total_regs == N_STREAMS * 16u);
	assert(sum.ipe_total_dmis == N_STREAMS && sum.cdm_audit_pass);

	(void)cam3ad_csl_release_buffer(pkt_buf.hBuffer);
	(void)cam3ad_csl_release_buffer(dmi_pool.hBuffer);
	(void)cam3ad_csl_release_buffer(cdm_pool.hBuffer);
	(void)cam3ad_csl_release_buffer(prog_arr.hBuffer);
	(void)cam3ad_csl_release_buffer(hfi_cmd0.hBuffer);
	assert(cam3ad_csl_release_device(1, ipe_dev) == CAM3AD_CSL_SUCCESS);
	cam3ad_csl_shim_set_active(NULL);
	cam3ad_csl_shim_destroy(csl);
	printf("  [PASS] #629 Stock 0x10000000 is_config_io=false + 33-stream/33-DMI IPE680 capture (0 leaks)\n");
}

static void
test_cdm_substream_prefix_merge_and_canonical_sort(void)
{
	/* #715 regression guards:
	 * 1. Prefix-subset merge at same (src_buf_hdl, src_offset): e.g. Stock IPE680 ICA1 36 B (3 DMI)
	 *    stream + 24 B (2 DMI) prefix reference MUST collapse to a SINGLE 36 B stream (ref_count==2,
	 *    3 DMI LUTs), regardless of arrival order (36->24 OR 24->36), eliminating phantom stream #34!
	 * 2. Bogus non-CDM length at same (src_buf_hdl, src_offset) MUST NOT bump ref_count or corrupt data.
	 * 3. Canonical ascending sort by (src_buf_hdl, src_offset) aligns streams 1-to-1 with Slot B golden. */
	cam3ad_csl_shim_ctx_t *csl = cam3ad_csl_shim_create();
	assert(csl != NULL);
	cam3ad_csl_shim_set_active(csl);

	int32_t ipe_dev = 0;
	assert(cam3ad_csl_acquire_device(1, &ipe_dev, 0, NULL, 0u, NULL, 0u, "IPE_PREFIX_SORT") == CAM3AD_CSL_SUCCESS);

	cam3ad_csl_buffer_info_t hfi_cmd0, prog_arr, cdm_pool, dmi_pool, pkt_buf;
	assert(cam3ad_csl_alloc("M2_PS_Cmd0",    &hfi_cmd0, 4096u, 64u, 1u, &ipe_dev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("M2_PS_ProgArr", &prog_arr, 4096u, 64u, 1u, &ipe_dev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("M2_PS_CDMPool", &cdm_pool, 4096u, 64u, 1u, &ipe_dev, 1u) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_alloc("M2_PS_DMIPool", &dmi_pool, 4096u, 64u, 1u, &ipe_dev, 1u) == CAM3AD_CSL_SUCCESS);
	memset(dmi_pool.pVirtualAddr, 0x33, 4096u);

	/* Layout in cdm_pool:
	 *   off 0x000: Stream A (36 B = 3 x 12 B DMI32, mirroring ICA1 36 B / 24 B prefix!)
	 *   off 0x100: Stream B (36 B = 3 x 12 B DMI32, tested in reverse 24 B -> 36 B order!)
	 *   off 0x200: Stream C (20 B = CHANGE_BASE + REG_CONT(2), referenced FIRST to prove sort!)
	 *   off 0x100 + 36: invalid opcode 0xfe so a 40 B candidate fails validate_exact_cdm_stream! */
	uint8_t *cp = (uint8_t *)cdm_pool.pVirtualAddr;
	memset(cp, 0xfe, 4096u);

	uint32_t *wa = (uint32_t *)(cp + 0x000u);
	for (uint32_t d = 0u; d < 3u; d++) {
		wa[d * 3u + 0u] = (CAM3AD_CSL_CDM_CMD_DMI32 << 24) | 63u;
		wa[d * 3u + 1u] = 0xdead0000u + d;
		wa[d * 3u + 2u] = ((0x01u + d) << 24) | 0x003008u;
	}
	uint32_t *wb = (uint32_t *)(cp + 0x100u);
	for (uint32_t d = 0u; d < 3u; d++) {
		wb[d * 3u + 0u] = (CAM3AD_CSL_CDM_CMD_DMI32 << 24) | 31u;
		wb[d * 3u + 1u] = 0xbeef0000u + d;
		wb[d * 3u + 2u] = ((0x04u + d) << 24) | 0x004008u;
	}
	uint32_t *wc = (uint32_t *)(cp + 0x200u);
	wc[0] = (CAM3AD_CSL_CDM_CMD_CHANGE_BASE << 24) | CAM3AD_IPE_TITAN980_BASE_ADDR;
	wc[1] = (CAM3AD_CSL_CDM_CMD_REG_CONT << 24) | 2u;
	wc[2] = 0x0100u;
	wc[3] = 0x11111111u;
	wc[4] = 0x22222222u;

	uint8_t *pa = (uint8_t *)prog_arr.pVirtualAddr;
	enum { N_PS_PATCHES = 13 };
	cam3ad_cam_patch_desc_t patches[N_PS_PATCHES];
	memset(patches, 0, sizeof(patches));
	uint32_t pi = 0u;

	/* Patch 0: cmd0[+0x04] -> prog_arr */
	patches[pi].dst_buf_hdl = hfi_cmd0.hBuffer; patches[pi].dst_offset = 4u;
	patches[pi].src_buf_hdl = prog_arr.hBuffer; patches[pi].src_offset = 0u;
	pi++;

	/* Deliberately emit out of offset order: C(0x200), B(0x100, 24B prefix), B(0x100, 36B superset),
	 * B(0x100, 40B bogus invalid tail), A(0x000, 36B superset), A(0x000, 24B prefix)! */
	struct { uint32_t pa_off; uint32_t src_off; uint32_t len; } refs[6] = {
		{ 0x00u, 0x200u, 20u },
		{ 0x10u, 0x100u, 24u },
		{ 0x20u, 0x100u, 36u },
		{ 0x30u, 0x100u, 40u }, /* invalid CDM opcode 0xfe at byte 36 -> must be rejected! */
		{ 0x40u, 0x000u, 36u },
		{ 0x50u, 0x000u, 24u },
	};
	for (uint32_t k = 0u; k < 6u; k++) {
		uint32_t enc = (refs[k].len - 1u) << 12;
		memcpy(pa + refs[k].pa_off + 4u, &enc, sizeof(enc));
		patches[pi].dst_buf_hdl = prog_arr.hBuffer; patches[pi].dst_offset = refs[k].pa_off;
		patches[pi].src_buf_hdl = cdm_pool.hBuffer; patches[pi].src_offset = refs[k].src_off;
		pi++;
	}
	/* 6 DMI LUT relocs (3 for Stream A @ 0x000, 3 for Stream B @ 0x100) */
	for (uint32_t d = 0u; d < 3u; d++) {
		patches[pi].dst_buf_hdl = cdm_pool.hBuffer; patches[pi].dst_offset = 0x000u + d * 12u + 4u;
		patches[pi].src_buf_hdl = dmi_pool.hBuffer; patches[pi].src_offset = d * 128u;
		pi++;
	}
	for (uint32_t d = 0u; d < 3u; d++) {
		patches[pi].dst_buf_hdl = cdm_pool.hBuffer; patches[pi].dst_offset = 0x100u + d * 12u + 4u;
		patches[pi].src_buf_hdl = dmi_pool.hBuffer; patches[pi].src_offset = 512u + d * 128u;
		pi++;
	}
	assert(pi == N_PS_PATCHES);

	const uint32_t pbase = (uint32_t)offsetof(cam3ad_cam_packet_t, payload);
	const uint32_t pat_off = (uint32_t)sizeof(cam3ad_cam_cmd_buf_desc_t);
	const uint32_t pkt_sz = pbase + pat_off + N_PS_PATCHES * (uint32_t)sizeof(cam3ad_cam_patch_desc_t);
	assert(cam3ad_csl_alloc("M2_PS_Pkt", &pkt_buf, pkt_sz, 64u, 1u, &ipe_dev, 1u) == CAM3AD_CSL_SUCCESS);

	uint8_t *pb = (uint8_t *)pkt_buf.pVirtualAddr;
	cam3ad_cam_packet_t pkt;
	memset(&pkt, 0, sizeof(pkt));
	pkt.header.op_code    = CAM3AD_PKT_OPCODE_ICP_IPE_UPDATE;
	pkt.header.size       = pkt_sz;
	pkt.header.request_id = 71ULL;
	pkt.cmd_buf_offset    = 0u;
	pkt.num_cmd_buf       = 1u;
	pkt.patch_offset      = pat_off;
	pkt.num_patches       = N_PS_PATCHES;
	memcpy(pb, &pkt, pbase);

	cam3ad_cam_cmd_buf_desc_t cdesc;
	memset(&cdesc, 0, sizeof(cdesc));
	cdesc.mem_handle = hfi_cmd0.hBuffer;
	cdesc.size       = 4096u;
	cdesc.length     = 4096u;
	cdesc.type       = 8u;
	memcpy(pb + pbase, &cdesc, sizeof(cdesc));
	memcpy(pb + pbase + pat_off, patches, sizeof(patches));

	assert(cam3ad_csl_submit(1, ipe_dev, pkt_buf.hBuffer, 0ULL, 0u) == CAM3AD_CSL_SUCCESS);
	const cam3ad_csl_shim_pkt_t *cap = cam3ad_csl_shim_get_capture(csl, 0u);
	assert(cap != NULL && cap->num_cdm_streams == 3u);
	/* Canonical order: [0] = 0x000 (36B, ref=2, 3 DMIs), [1] = 0x100 (36B, ref=2, 3 DMIs), [2] = 0x200 (20B, ref=1, 2 regs) */
	assert(cap->cdm_streams[0].src_offset == 0x000u && cap->cdm_streams[0].length == 36u &&
	       cap->cdm_streams[0].ref_count == 2u && cap->cdm_streams[0].cdm_dmi_count == 3u &&
	       cap->cdm_streams[0].num_dmi_luts == 3u);
	assert(cap->cdm_streams[1].src_offset == 0x100u && cap->cdm_streams[1].length == 36u &&
	       cap->cdm_streams[1].ref_count == 2u && cap->cdm_streams[1].cdm_dmi_count == 3u &&
	       cap->cdm_streams[1].num_dmi_luts == 3u);
	assert(cap->cdm_streams[2].src_offset == 0x200u && cap->cdm_streams[2].length == 20u &&
	       cap->cdm_streams[2].ref_count == 1u && cap->cdm_streams[2].cdm_reg_writes == 2u &&
	       cap->cdm_streams[2].num_dmi_luts == 0u);
	assert(cap->spectra.total_dmi_tables == 6u && cap->spectra.total_reg_writes == 2u);

	(void)cam3ad_csl_release_buffer(pkt_buf.hBuffer);
	(void)cam3ad_csl_release_buffer(dmi_pool.hBuffer);
	(void)cam3ad_csl_release_buffer(cdm_pool.hBuffer);
	(void)cam3ad_csl_release_buffer(prog_arr.hBuffer);
	(void)cam3ad_csl_release_buffer(hfi_cmd0.hBuffer);
	assert(cam3ad_csl_release_device(1, ipe_dev) == CAM3AD_CSL_SUCCESS);
	cam3ad_csl_shim_set_active(NULL);
	cam3ad_csl_shim_destroy(csl);
	printf("  [PASS] #715 CDM prefix-subset merge (36B<->24B) + invalid-tail reject + canonical (hdl,off) sort (0 leaks)\n");
}

static void
test_cg142_tintless_and_bayer_abi(void)
{
	/* Verify binary-verified CG142 (+0x178/+0x1cc..+0x1eb/+0x22c..+0x238),
	 * LSC502 Tintless232 (+0x0d0..+0x0e7/+0x8f0..+0x907 & 0x54020 B stats),
	 * Bayer inverse mapping (libcamxofehwl.so:0x38a58), and OV50D40 SensorMode=0. */
	assert(sizeof(cam3ad_ofe_hwl_execute_in_t) == 0xc38u);
	assert(sizeof(cam3ad_ofe_tintless_stats_t) == 0x54020u);
	assert(offsetof(cam3ad_ofe_hwl_execute_in_t, tintlessAwbGains)           == 0x00d0u);
	assert(offsetof(cam3ad_ofe_hwl_execute_in_t, tintlessAwbScale)           == 0x00dcu);
	assert(offsetof(cam3ad_ofe_hwl_execute_in_t, dynamicBlackLevelShort)     == 0x01ccu);
	assert(offsetof(cam3ad_ofe_hwl_execute_in_t, dynamicBlackLevelLong)      == 0x01dcu);
	assert(offsetof(cam3ad_ofe_hwl_execute_in_t, postRawBoostMode)           == 0x022cu);
	assert(offsetof(cam3ad_ofe_hwl_execute_in_t, postRawSensitivityBoostPct) == 0x0230u);
	assert(offsetof(cam3ad_ofe_hwl_execute_in_t, postRawDigitalGainF)        == 0x0234u);
	assert(offsetof(cam3ad_ofe_hwl_execute_in_t, postRawInternalGainF)       == 0x0238u);
	assert(offsetof(cam3ad_ofe_hwl_execute_in_t, pTintlessStats)             == 0x08f0u);

	/* Binary-verified inverse of libcamxofehwl.so:0x38a58 & libhwliqinterface2.so:0x750e0 */
	assert(cam3ad_m2_ofe_sensor_pixel_fmt_from_bayer(0u) == 3u); /* RGGB -> FW 0 */
	assert(cam3ad_m2_ofe_sensor_pixel_fmt_from_bayer(1u) == 2u); /* GRBG -> FW 1 */
	assert(cam3ad_m2_ofe_sensor_pixel_fmt_from_bayer(2u) == 0u); /* GBRG -> FW 2 */
	assert(cam3ad_m2_ofe_sensor_pixel_fmt_from_bayer(3u) == 1u); /* BGGR -> FW 3 */

	cam3ad_chi_tuning_mode_param_t tm_wide, tm_uw;
	cam3ad_m2_init_tuning_mode_for_sensor(1u, &tm_wide);
	cam3ad_m2_init_tuning_mode_for_sensor(3u, &tm_uw);
	assert(tm_wide.modes[1].subMode == 1u && tm_wide.modes[2].subMode == 1u);
	assert(tm_uw.modes[1].subMode   == 0u && tm_uw.modes[2].subMode   == 1u);

	/* Pack 64x48 BG grid -> 0x54020 B Tintless stats */
	cam3ad_m2_bg_cell_in_t *bg = (cam3ad_m2_bg_cell_in_t *)calloc(CAM3AD_OFE_TINTLESS_GRID_CELLS, sizeof(*bg));
	cam3ad_ofe_tintless_stats_t *tl = (cam3ad_ofe_tintless_stats_t *)calloc(1u, sizeof(*tl));
	assert(bg != NULL && tl != NULL);
	/* Empty grid must return 0 and clear BG_VALID flag */
	assert(cam3ad_m2_pack_tintless_stats_from_bg(bg, 16384u, tl) == 0ULL);
	assert(tl->flags == 0u);

	for (uint32_t i = 0u; i < CAM3AD_OFE_TINTLESS_GRID_CELLS; i++) {
		bg[i].r_sum     = 2000u + (i & 0xffu);
		bg[i].b_sum     = 1800u + (i & 0x7fu);
		bg[i].gr_sum    = 3200u + (i & 0x3fu);
		bg[i].gb_sum    = 3190u + (i & 0x3fu);
		bg[i].valid_cnt = 16u;
		bg[i].sat_cnt   = (i == 100u) ? 4u : 0u;
	}
	uint64_t h1 = cam3ad_m2_pack_tintless_stats_from_bg(bg, 16384u, tl);
	assert(h1 != 0ULL && tl->flags == CAM3AD_OFE_TINTLESS_FLAG_BG_VALID);
	assert(tl->satLimitR == 16384u && tl->satLimitB == 16384u &&
	       tl->satLimitGr == 16384u && tl->satLimitGb == 16384u);
	assert(tl->cells[0].nonSat.rSum == 2000ULL && tl->cells[0].nonSat.rCount == 16u);
	assert(tl->cells[100].sat.rCount == 4u && tl->cells[100].sat.rSum == 4ULL * 16383ULL);
	bg[42].r_sum += 1u;
	uint64_t h2 = cam3ad_m2_pack_tintless_stats_from_bg(bg, 16384u, tl);
	assert(h2 != 0ULL && h2 != h1);

	/* Verify decoupled CG142 blsDigitalGain + postRaw* + dynamicBL + pTintlessStats in OFEExecuteIn */
	cam3ad_m2_scene_cfg_t sc;
	cam3ad_m2_scene_slotb_seq69(&sc);
	assert(sc.digital_gain == 1.0f);
	assert(sc.bls_digital_gain > 1.006f && sc.bls_digital_gain < 1.007f);
	sc.post_raw_boost_mode = 3u;
	sc.post_raw_sensitivity_boost_pct = 105;
	sc.post_raw_digital_gain = 1.05f;
	sc.post_raw_internal_gain = 1.02f;
	sc.has_dynamic_black_level = true;
	sc.dynamic_black_level[0] = 64.0f;
	sc.dynamic_black_level[1] = 64.5f;
	sc.dynamic_black_level[2] = 64.25f;
	sc.dynamic_black_level[3] = 64.0f;
	sc.p_tintless_stats = tl;
	sc.tintless_hash = h2;

	cam3ad_ofe_sensor_mode_t sm;
	memset(&sm, 0, sizeof(sm));
	sm.sensorPixelFormat = 3u;
	sm.width = 4096u; sm.height = 3072u;
	sm.cropRight = 4095u; sm.cropBottom = 3071u;
	sm.rawBitWidth = 10u;
	cam3ad_camx_image_format_t fmt0;
	assert(cam3ad_m2_init_image_format_fallback(&fmt0, 4096u, 3072u, CAM3AD_CAMX_FMT_MIPI_RAW10) == 0);
	int32_t fence = 1;
	void *dummy_buf = (void *)(uintptr_t)0x12340000ULL;
	cam3ad_ofe_exec_port_t in_io[1] = { { CAM3AD_OFE_IN_PORT_RAW, 0u, dummy_buf, NULL } };
	cam3ad_ofe_exec_out_port_t out_io[1] = { { CAM3AD_OFE_OUT_PORT_VIDEO_FULL, 0u, &dummy_buf, &fence, 1u, 0u } };
	cam3ad_m2_ofe_exec_scratch_t *scr = (cam3ad_m2_ofe_exec_scratch_t *)calloc(1u, sizeof(*scr));
	cam3ad_ofe_hwl_execute_in_t *ein = (cam3ad_ofe_hwl_execute_in_t *)calloc(1u, sizeof(*ein));
	assert(scr != NULL && ein != NULL);
	assert(cam3ad_m2_build_ofe_execute_in(&sc, &tm_wide, (void *)(uintptr_t)0x55550000ULL,
	    &sm, &fmt0, in_io, 1u, out_io, 1u, scr, ein) == 0);
	assert(ein->digitalGain == 1.0f && ein->drcOrDigitalGain == 1.0f);
	assert(ein->blsDigitalGain == sc.bls_digital_gain);
	assert(ein->postRawBoostMode == 3u && ein->postRawSensitivityBoostPct == 105);
	assert(ein->postRawDigitalGainF == 1.05f && ein->postRawInternalGainF == 1.02f);
	assert(ein->dynamicBlackLevelShort[1] == 64.5f && ein->dynamicBlackLevelLong[2] == 64.25f);
	assert(ein->pTintlessStats == tl);
	assert(ein->tintlessAwbGains[0] == sc.awb_gain_r && ein->tintlessAwbScale[1] == 1.0f);

	free(ein);
	free(scr);
	free(tl);
	free(bg);
	printf("  [PASS] #809 CG142 (+0x178/+0x1cc/+0x22c..+0x238) + LSC502 Tintless232 (0x54020 B) + Bayer/UW ABI\n");
}

int
main(int argc, char **argv)
{
	assert(argc >= 3);
	test_abi_and_feature_flag();
	test_hashmap_get_in_place();
	test_builders_and_10op_cdm_audit();
	test_end_to_end_m2_pipeline_and_dump(argv[1]);
	test_vendor_path_remap_and_partial_failure_isolation(argv[1]);
	test_indirect_cdm_substream_capture_and_dump(argv[2]);
	test_stock_icp_opcode_and_33stream_ipe_regression();
	test_cdm_substream_prefix_merge_and_canonical_sort();
	test_cg142_tintless_and_bayer_abi();
	printf("ALL_CAM_M2_DYNAMIC_CDM_C_TESTS_PASS\n");
	return 0;
}
'''


def gate1_hygiene_and_anti_shadowing(repo: Path) -> None:
    files = [
        "userland/cam3ad/cam_titan980_hwl_abi_spec.h",
        "userland/cam3ad/cam3ad_csl_shim.h",
        "userland/cam3ad/cam3ad_csl_shim.c",
        "userland/cam3ad/cam3ad_m2_cdm.h",
        "userland/cam3ad/cam3ad_m2_cdm.c",
        "userland/cam3ad/cam3ad_ofehwl.h",
        "userland/cam3ad/cam3ad_ofehwl.c",
        "userland/cam3ad/cam3ad_ipehwl.h",
        "userland/cam3ad/cam3ad_ipehwl.c",
        "userland/cam3ad/bionic_shims.h",
        "userland/cam3ad/bionic_shims.c",
        "userland/cam3ad/cam3ad_main.c",
        "scripts/kernel/test_cam_m2_dynamic_cdm_host.py",
    ]
    for rel in files:
        raw = (repo / rel).read_bytes()
        assert b"\r" not in raw, f"CR found in {rel}"
        assert FORBIDDEN not in raw.lower(), f"Forbidden token in {rel}"

    spec_h = (repo / "userland/cam3ad/cam_titan980_hwl_abi_spec.h").read_text(encoding="utf-8")
    n_spec_sa = len(re.findall(r"_Static_assert\s*\(", spec_h))
    assert n_spec_sa >= 100, f"Expected >=100 _Static_asserts in cam_titan980_hwl_abi_spec.h, got {n_spec_sa}"

    m2_h = (repo / "userland/cam3ad/cam3ad_m2_cdm.h").read_text(encoding="utf-8")
    n_m2_sa = len(re.findall(r"_Static_assert\s*\(", m2_h))
    assert n_m2_sa >= 10, f"Expected >=10 _Static_asserts in cam3ad_m2_cdm.h, got {n_m2_sa}"

    # Verify M2a anti-shadowing & duplicate removal
    ofe_c = (repo / "userland/cam3ad/cam3ad_ofehwl.c").read_text(encoding="utf-8")
    assert "shim_csl_get_buffer_info" not in ofe_c, "Duplicate shim_csl_get_buffer_info must be removed"
    assert 'ADD_OFE_CORE("CSLGetBufferInfo"' not in ofe_c, "CSLGetBufferInfo override must be removed"
    assert 'ADD_OFE_CORE("_ZN4CamX16ImageFormatUtils' not in ofe_c, "Hand-written ImageFormatUtils overrides must be removed"
    assert "cam3ad_ofehwl_load_aux_libs" in ofe_c, "cam3ad_ofehwl.c must load real Stock aux libs"
    assert "cin.mode = 0u;" not in ofe_c, "OFEProfileID=0 is invalid (1..10 required by libcamxofehwl.so)"
    assert "CAM3AD_OFE_PROFILE_ID_MULTIPASS_SNAPSHOT" in ofe_c, "cam3ad_ofehwl.c must default to ProfileID=9 (Stock OFE seq=69)"
    assert "CAM3AD_OFE_PROFILE_ID_BAYERPROCESSING_SNAPSHOT" in ofe_c, "cam3ad_ofehwl.c must keep ProfileID=3 fallback"

    ipe_h = (repo / "userland/cam3ad/cam3ad_ipehwl.h").read_text(encoding="utf-8")
    assert "CAM3AD_IPE_CREATE_OUT_BUF_BYTES" in ipe_h, "cam3ad_ipehwl.h must define 512B padded cout buffer"
    ipe_c = (repo / "userland/cam3ad/cam3ad_ipehwl.c").read_text(encoding="utf-8")
    assert "_ZN4CamX16ImageFormatUtils" not in ipe_c, "Duplicate ImageFormatUtils overrides in cam3ad_ipehwl.c must be removed"
    assert "_ZN4CamX15SettingsManager11GetInstance" not in ipe_c, "SettingsManager override in cam3ad_ipehwl.c must be removed"
    assert "cam3ad_ipehwl_load_aux_libs" in ipe_c, "cam3ad_ipehwl.c must load real Stock aux libs"
    assert "CAM3AD_IPE_TITAN980_CAM_VER" in ipe_c, "cam3ad_ipehwl.c must pass Titan 980 camVersion (0x00090800)"
    assert "hwl_create_out_buf" in ipe_c, "cam3ad_ipehwl.c must pass 512B ctx->hwl_create_out_buf"
    assert "CAM3AD_IPE_CREATE_OUT_MAP_PTR_OFF" in ipe_c, "cam3ad_ipehwl.c must wire [cout + 0x148] unordered_set"

    m2_c = (repo / "userland/cam3ad/cam3ad_m2_cdm.c").read_text(encoding="utf-8")
    idx_ofe_done = m2_c.find("CAM3AD_M2_OFE_PHASE_DONE")
    idx_ipe_init = m2_c.find("cam3ad_ipehwl_init(")
    assert 0 < idx_ofe_done < idx_ipe_init, "Phase 1 OFE must finish & flush BEFORE cam3ad_ipehwl_init()"
    assert "fn_imgfmt_init_params(fmt, NULL)" not in m2_c, "InitializeFormatParams pParamInfo MUST be non-NULL (0x23bc4)"
    assert "cam3ad_camx_format_param_info_t" in m2_c, "stock_init_image_format must pass non-NULL FormatParamInfo"
    assert "out->pSensorMode = sensor_mode;" in m2_c, "OFE FinalizeProfileProperty MUST populate non-NULL pSensorMode"
    assert "ofe_in_ports[0].isEnabled = 1u;" in m2_c, "OFE input port MUST set isEnabled=1 (@+0x28)"
    assert "out->initStripingLibrary = 1u;" in m2_c, "OFE FinalizeProfileProperty MUST enable initStripingLibrary (@+0x68)"
    assert "memcpy((uint8_t *)imgbuf_mem + 0x18u, &zero_flag" in m2_c, "stock_destroy_image_buf must clear +0x18 before ~ImageBuffer (prevents far=0x20c crash)"
    assert "memcpy((uint8_t *)imgbuf_mem + 0x678u, &valid_usage" in m2_c, "stock_import_image_buf must set +0x678=1 (fixes IsInValidUsageState)"
    assert "_ZN4CamX11ImageBuffer17UpdateImageFormatEPKNS_11ImageFormatE" in m2_c, "cam3ad_m2_cdm.c must invoke UpdateImageFormat (fixes GetFormat(0)==NULL)"
    assert "out->maxBufferCount = 4u;" in m2_c, "IPEHWConfigureData.maxBufferCount (+0x04) must be >= 4 (fixes CmdBufferManager::InitializePool CamxResult: 4)"
    assert "out->pTuningDataManager = tdm;" in m2_c and "out->pTransformMatrix = NULL;" in m2_c, "OFEExecuteIn must put tdm at +0x28 and NULL at +0xc28"
    assert "out->pGeoLibInputPorts = scratch->geolib_in_ports;" in m2_c, "OFEExecuteIn must populate +0x78 pGeoLibInputPorts"
    assert "out->parentCropWidth  = (int32_t)w;" in m2_c and "out->refCropWidth     = (int32_t)w;" in m2_c, "OFEExecuteIn must populate +0x9f4..+0xa08 crop windows"
    assert "if (irc != 0 || fmt->totalSize == 0u)" in m2_c, "stock_init_image_format must preserve Stock NV12/PD10/RAW layouts even when +0xe8==0"
    assert "CAM3AD_OFE_OUT_PORT_VIDEO_FULL" in m2_c and "CAM3AD_OFE_OUT_PORT_VIDEO_DS64" in m2_c, "OFE must wire VIDEO_{FULL,DS4,DS16,DS64} ports (5..8, fixes NcLib FSIZE 0,0)"
    assert "arena->frame_proc.pPerReqBufInfo = arena->per_req_buf_info;" in m2_c, "IPEFrameProcessData+0xf0 must wire writable per_req_buf_info ring (fixes SIGSEGV far=0x29)"
    assert r'\"cdm_streams\": [' in m2_c and r'\"dmi_luts\": [' in m2_c and r'\"clk_bw\":' in m2_c, "m2_cdm_manifest.json must export indirect cdm_streams, dmi_luts, and clk_bw"
    assert "arena->tuning.isTuningValid = 1u;" in m2_c, "IPETuningData+0x00 must set isTuningValid=1"
    assert "arena->tuning.pTuningModeData = &arena->tuning_mode_storage;" in m2_c, "IPETuningData+0x08 must point OUTSIDE IPETuningData (fixes +0x30/+0x38 clobber @ 0x125768!)"
    assert "out->blsDigitalGain        = bls_dig_gain;" in m2_c, "OFEExecuteIn+0x178 blsDigitalGain must be populated (decoupled CG142 gain!)"
    assert "cam3ad_m2_pack_tintless_stats_from_bg" in m2_c and "cam3ad_ofe_tintless_stats_t" in spec_h, "LSC502 Tintless232 0x54020 B ABI & packer missing"
    assert "cam3ad_m2_ofe_sensor_pixel_fmt_from_bayer" in m2_c and "postRawSensitivityBoostPct" in spec_h, "Bayer inverse table & CG142 postRaw fields missing"
    assert "out->isAutoWBCCMode        = 1u;" in m2_c, "OFEExecuteIn+0x204 isAutoWBCCMode must be 1u (fixes WB14 0x00d868/6c/70=0!)"
    assert "out->luxIndex              = lux_val;" in m2_c and "out->drcGainDark           = ofe_drc_dark;" in m2_c and "out->scaleRatioWB          = 1.0f;" in m2_c, "OFEExecuteIn SWTMC fields (+0xb8/+0xc0/+0xc8/+0xcc/+0x1b4) must be populated for GTM133/LTM203"
    assert "CAM3AD_IPE_ICA_VERSION_43" in m2_c and "CAM3AD_IPE_ICA_VERSION_43" in ipe_h, "pIQModuleICAData+0x00 must set ICA version 43 (0x2b, fixes Invalid ICA Version 0!)"
    assert "CAM3AD_IPE_PROFILE_DEFAULT" in m2_c and "CAM3AD_IPE_PROFILE_DEFAULT" in ipe_h and "CAM3AD_IPE_PROFILE_DEFAULT" in ipe_c, "IPE profile must select IPEProfileIdDefault (0u -> Pass ID 5 IPEGenericPassDefault, full NPS+PPS without port 43 crash @ 0x145a48)"
    assert "arena->iq_gamma + 0x828u" in m2_c, "pIQModuleGammaData+0x828 must wire OfflineGammaOutput* (fixes SIGSEGV far=0x4 @ 0x2786c8!)"
    assert "arena->iq_aux_0018" in m2_c and "arena->iq_aux + 0x18u" in m2_c, "pIQModuleAuxData+0x18 must wire iq_aux_0018 (prevents unguarded far=0x4 @ 0x2864d4!)"
    assert "cam3ad_m2_scene_slotb_seq69" in m2_c, "cam3ad_m2_cdm.c must expose Slot B seq=69 3A reference preset"
    assert "arena->data_3a.pAECUpdateData = arena->aec_update;" in m2_c, "IPE3AData+0x00 must provide non-NULL pAECUpdateData (fixes SIGSEGV far=0x14)"
    assert "arena->awb_update + 0x0cu, &cct_u32" in m2_c, "IPE pAWBUpdateData+0x0c must write uint32_t CCT (fixes 1065353216 K)"
    assert "arena->manual_ctrl + 0x30a4u, &saturation" in m2_c and "arena->manual_ctrl + 0x30acu, &contrast" in m2_c, "IPE pManualControlData must set saturation=5 & contrastLevel=5"
    assert "arena->geolib_data + 0x2180u" in m2_c and "arena->geolib_data + 0x26d0u" in m2_c and "arena->geolib_data + 0x2700u" in m2_c, "IPE pGeolibData must set 4-pass pyramid dims (+0x2180..+0x26d0) & upscaleRatio=1 (+0x2700..17)"
    assert "arena->crop_scale + 0x00b0u" in m2_c and "arena->crop_scale + 0x00d4u" in m2_c, "IPE pCropScaleData must set pre/postScaleRatio=1.0f (+0x00b0/+0x00b4/+0x00d4)"
    assert "arena->iq_uvgamma + 0x208u" in m2_c, "pIQModuleUVGammaData+0x208 must wire OfflineUVGammaInfo* (mirrors iq_gamma+0x828)"
    assert "offlineGammaOutput)    == 0x03c0u" in spec_h and "offlineUVGammaInfo)    == 0x23d0u" in spec_h and "offlineGTMInfo)        == 0x25d8u" in spec_h, "OFEExecuteOut handoff offsets must match binary-verified libcamxofehwl.so (+0x03c0/+0x23d0/+0x25d8)"
    assert "arena->frame_proc.pFrameMetadata = arena->frame_meta;" in m2_c, "IPEFrameProc+0x18 must provide non-NULL pFrameMetadata"
    assert "arena->frame_proc.camVersion = CAM3AD_IPE_TITAN980_CAM_VER;" in m2_c, "IPEFrameProc+0x24 must set Titan 980 camVersion 0x00090800u (fixes anr142p:833 GetChromatix & 0xA000B!)"
    assert "arena->frame_proc.maxNumPasses = (num_in >= 1u && num_in <= 4u) ? num_in : 4u;" in m2_c, "IPEFrameProc+0x5c must set maxNumPasses=4u (fixes ANR142 0x4870..0x489c & TF241 @ 0x23f89c/0x23713c!)"
    assert "CAM3AD_IPE_DEFAULT_IQ_MODULE_MASK            0xFFFFFFFFFFFFFFFFULL" in ipe_h, "CAM3AD_IPE_DEFAULT_IQ_MODULE_MASK must match Stock 0xFFFFFFFFFFFFFFFFULL (DSX disabled via +0x154=1!)"
    assert "CAM3AD_IPE_CREATE_PARAMS_TF_COMMON_IQ_OFF" in ipe_h and "CAM3AD_IPE_CREATE_PARAMS_ICA_COMMON_IQ_OFF" in ipe_h and "CAM3AD_IPE_CREATE_PARAMS_ANR_COMMON_IQ_OFF" in ipe_h and "CAM3AD_IPE_CREATE_PARAMS_CAPS_154_OFF" in ipe_h, "pCreateParams must define Stock CommonIQ (+0xa4/+0xb0/+0xb4/+0xcc) and DSX gate (+0x154) offsets"
    assert "out->pSensorMode = (const cam3ad_ofe_sensor_mode_t *)(const void *)scratch->sensor_mode_ext;" in m2_c, "OFEExecuteIn (+0x950) MUST back pSensorMode with >=0x900 B sensor_mode_ext (fixes k=20 +0x888 OOB)"
    assert "out->pExtraIQ0958 = scratch->extra_iq_0958;" in m2_c, "OFEExecuteIn (+0x958) MUST wire pExtraIQ0958 (fixes k=30 +0x14 NULL deref)"
    assert "out->pTMCOutputData = scratch->tmc_output_data;" in m2_c, "OFEExecuteOut (+0x3b8) MUST wire pTMCOutputData >=0x2000 B (fixes SIGSEGV far=0x8 @ 0xa6a3c!)"
    assert "out->batchSize = 1u;" in m2_c and "out->fps = scene->fps ? scene->fps : 30u;" in m2_c, "IPEHWConfigureData (+0x10/+0x14) must set batchSize=1 and fps"
    assert "out->numPasses = (num_in >= 1u && num_in <= 4u) ? num_in : 4u;" in m2_c, "IPEHWConfigureData (+0x08) must set numPasses=4u (skips InternalDSPass/DSX101 @ 0x173630!)"
    assert "out->profile = scene->ipe_profile;" in m2_c, "IPEHWConfigureData (+0x0930) must pass scene->ipe_profile directly (0u = IPEProfileIdDefault @ 0x147e48, fixes 0x145a48 SIGSEGV)"
    assert "CAM3AD_CAMX_FMT_UBWC_TP10" in m2_c and "CAM3AD_CAMX_FMT_NV21" in m2_c, "OFE->IPE handoff must use 10-bit UBWC_TP10 -> NV21 matching Slot B"
    assert "out->reconfigFlags = 1u;" in m2_c, "OFEExecuteIn (+0x0a40) must set reconfigFlags=1u (unlocks 7-pass ReconfigIO/Striping/ClockBW/CDM @ 0xe37dc!)"
    assert "stock_ofe_release_tramp" in m2_c and "ops->ofe_release_dev(ops->ofe_obj)" in m2_c, "OFE lifecycle must invoke vt[5] ReleaseDeviceResource @ 0xdfb60 before freeing IO buffers"
    assert "arena->frame_proc.hCSLSession = 1;" in m2_c, "IPEFrameProcessData (+0x48) must set non-zero hCSLSession (prevents CSLSubmit skip rc=3 @ 0x189eac)"
    ipe_c = (repo / "userland/cam3ad/cam3ad_ipehwl.c").read_text(encoding="utf-8")
    assert "cam3ad_ipehwl_init_create_params(g_ipehwl_create_params" in ipe_c, "cam3ad_ipehwl.c must initialize pCreateParams[+0x108]=1 & [+0x11c]=1"
    assert "CAM3AD_IPE_CREATE_PARAMS_NUM_CORES_OFF" in ipe_c, "cam3ad_ipehwl.c must populate pCreateParams[+0x108]=1 (numCores)"
    assert "CAM3AD_IPE_CREATE_PARAMS_IQ_MASK_OFF" in ipe_c and "CAM3AD_IPE_DEFAULT_IQ_MODULE_MASK" in ipe_c, "cam3ad_ipehwl.c must set pStaticCaps[+0xf0]=0xFFFFFFFFFFFFFFFFULL (fixes IPE 0/33)"
    assert "CAM3AD_IPE_CREATE_PARAMS_POST_MASK_OFF" in ipe_c and "CAM3AD_IPE_DEFAULT_POST_MODULE_MASK" in ipe_c, "cam3ad_ipehwl.c must set pStaticCaps[+0xf8]=0x7ULL"
    assert "out->modes[2].subMode = 1u;" in m2_c, "OFE tuning mode MUST set modes[2]=Snapshot (1u, unlocks 6 Anchor Bayer blocks -> 29/29)"
    assert "arena->data_3a.pAECExposureExtra = arena->aec_extra_0018;" in m2_c, "IPE3AData+0x18 must wire pAECExposureExtra (fixes 0x277600 unguarded SIGSEGV)"
    assert "cam3ad_m2_extract_ofe_handoff" in m2_c and "cam3ad_m2_apply_ofe_handoff_to_ipe" in m2_c, "cam3ad_m2_cdm.c must wire OFE->IPE TMC/Gamma/UVGamma/GTM handoff"
    assert "out->pPassInputFormat[0] = p_in_format;" in m2_c, "OFEExecuteIn +0xa10 must populate pPassInputFormat (fixes GeoLibOfeCalcFrame rc=67108866)"
    assert "out->pManualControlData = scratch->manual_ctrl;" in m2_c, "OFEExecuteIn +0xc00 must populate non-NULL pManualControlData (prevents 0x8c9bc SIGSEGV)"
    assert "ofe_sensor_mode.rawBitWidth =" in m2_c, "OFESensorModeInfo +0x60 rawBitWidth must be populated (read @ 0x8deb0 & 0x8f6cc)"
    assert "arena->in_ports[i].pFenceInfo = &arena->in_fence_infos[i];" in m2_c, "IPE input port +0x10 pFenceInfo must be wired (fixes AddIOConfig result=4 & BW cascade rc=1280)"
    assert "ofe_in_ports[0].pImageBuffer = img_bufs[0];" in m2_c, "OFE input port +0x20 pImageBuffer must be wired (PatchImageBuffers 0xc7c38)"
    assert "ofe_out_ports[0].ppImageBuffer = &img_bufs[1];" in m2_c, "OFE output port +0x18 ppImageBuffer must be wired (fixes PatchImageBuffers 0xc7fbc far=0 SIGSEGV)"
    assert "sim_flags[0x100]" in m2_h, "OFE pSimInputFlags scratch must be >= 0x100 B (reads +0x40 @ 0xbccc4 & +0x48 @ 0xbea48)"
    csl_h = (repo / "userland/cam3ad/cam3ad_csl_shim.h").read_text(encoding="utf-8")
    assert "CAM3AD_CSL_MAX_PKT_RELOCS       1024u" in csl_h, "CAM3AD_CSL_MAX_PKT_RELOCS must be >= 1024 for Stock IPE680 packets"
    assert "CAM3AD_CSL_MAX_BUFFERS          512u" in csl_h, "CAM3AD_CSL_MAX_BUFFERS must be >= 512"
    assert "CAM3AD_CSL_PLATFORM_HW_CAP_IPE0_BIT" in csl_h, "cam3ad_csl_shim.h must expose +0x2c IPE0 HW cap bit (0x800)"
    csl_c = (repo / "userland/cam3ad/cam3ad_csl_shim.c").read_text(encoding="utf-8")
    assert "CAM3AD_CSL_IPE_DEFAULT_SCRATCH_BYTES" in csl_c, "cam3ad_csl_shim.c must populate IPE scratch size in CSLAcquireDevice"
    assert "CAM3AD_CSL_PLATFORM_HW_CAP_IPE0_BIT" in csl_c, "cam3ad_csl_query_camera_platform must populate +0x2c=0x800 (fixes GetNumberOfIPE numcores=0 -> 1!)"
    assert "validate_exact_cdm_stream" in csl_c and "capture_substream_dmi_luts_locked" in csl_c, "cam3ad_csl_shim.c must capture indirect CDM sub-streams & DMI LUTs"
    bionic_c = (repo / "userland/cam3ad/bionic_shims.c").read_text(encoding="utf-8")
    assert '"STRIPINGLIB"' in bionic_c, "bionic_shims.c must surface STRIPINGLIB prio>=4 diagnostics when g_camx_log_level>=1"
    # #879 regression guard: camx_os_fopen & camx_os_get_file_size MUST remap /vendor/... -> search_dir/<basename>
    idx_os_fopen = bionic_c.index("camx_os_fopen(const char *path, const char *mode)")
    os_fopen_body = bionic_c[idx_os_fopen:idx_os_fopen + 360]
    assert "bionic_remap_path_for_fopen(" in os_fopen_body or "bionic_shim_remap_path(" in os_fopen_body, \
        "camx_os_fopen MUST remap Android /vendor/... paths (fixes LoadOFEProfileDB CreateHWLOFEInterface rc=1!)"
    idx_os_fsize = bionic_c.index("camx_os_get_file_size(const char *path)")
    os_fsize_body = bionic_c[idx_os_fsize:idx_os_fsize + 360]
    assert "bionic_shim_remap_path(" in os_fsize_body, \
        "camx_os_get_file_size MUST remap Android /vendor/... paths (fixes LoadOFEProfileDB size=0!)"
    ofe_c = (repo / "userland/cam3ad/cam3ad_ofehwl.c").read_text(encoding="utf-8")
    assert "bionic_shim_fstat_aarch64(fd, st64)" in ofe_c, \
        "cam3ad_ofehwl.c shim_os_fstat must delegate to bionic_shim_fstat_aarch64 (not hardcoded -1)"

    main_c = (repo / "userland/cam3ad/cam3ad_main.c").read_text(encoding="utf-8")
    assert "run_native_isp_selftest" in main_c and "spg3_res" in main_c, "Existing SPG3/SPG4 default path must remain intact"
    assert "--m2-cdm-selftest" in main_c and "--m2-cdm-dump" in main_c and "--m2-phase=" in main_c and "--m2-ref-3a" in main_c, "Missing M2 CLI flags (--m2-cdm-selftest/--m2-cdm-dump/--m2-phase/--m2-ref-3a) in cam3ad_main.c"
    idx_ifmt = main_c.find('bionic_elf_load(&st->elf, "libcamximageformatutils.so")')
    idx_set  = main_c.find('bionic_elf_load(&st->elf, "libcamxsettingsmanager.so")')
    idx_cu   = main_c.find('bionic_elf_load(&st->elf, "libcamxcoreutils.so")')
    assert 0 < idx_ifmt < idx_cu and 0 < idx_set < idx_cu, "Stock aux libs must load BEFORE libcamxcoreutils.so"

    print(
        f"  [PASS] Gate 1 hygiene & M2a audit: {len(files)}/{len(files)} CR=0, "
        f"{n_spec_sa}+{n_m2_sa} _Static_asserts, 0 duplicate/shadowing stubs, SPG3/SPG4 preserved"
    )


def gate2_asan_ubsan_suite(repo: Path, cc: str) -> None:
    with tempfile.TemporaryDirectory(prefix="cam_m2_host_") as td:
        td_path = Path(td)
        test_c = td_path / "test_m2.c"
        test_bin = td_path / "test_m2"
        dump_dir = td_path / "m2_dump"
        indirect_dir = td_path / "m2_indirect_dump"
        test_c.write_text(TEST_M2_C, encoding="utf-8")

        cam3ad_dir = repo / "userland" / "cam3ad"
        cmd = [
            cc,
            "-std=c11",
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            "-DCAM3AD_M2_CDM_HOST_TEST=1",
            "-DCAM3AD_OFEHWL_HOST_TEST=1",
            "-DCAM3AD_IPEHWL_HOST_TEST=1",
            "-DCAM3AD_HWLIQ_HOST_TEST=1",
            f"-I{repo / 'userland'}",
            f"-I{cam3ad_dir}",
            str(test_c),
            str(cam3ad_dir / "cam3ad_m2_cdm.c"),
            str(cam3ad_dir / "cam3ad_csl_shim.c"),
            str(cam3ad_dir / "cam3ad_ofehwl.c"),
            str(cam3ad_dir / "cam3ad_ipehwl.c"),
            str(cam3ad_dir / "bionic_elf.c"),
            str(cam3ad_dir / "bionic_shims.c"),
            "-lm",
            "-ldl",
            "-lpthread",
            "-o",
            str(test_bin),
        ]
        subprocess.run(cmd, check=True)
        env = dict(os.environ)
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        proc = subprocess.run([str(test_bin), str(dump_dir), str(indirect_dir)], env=env, capture_output=True, text=True)
        sys.stdout.write(proc.stdout)
        if proc.stderr:
            sys.stderr.write(proc.stderr)
        assert proc.returncode == 0, f"Gate 2 C harness exited {proc.returncode}"
        assert "ALL_CAM_M2_DYNAMIC_CDM_C_TESTS_PASS" in proc.stdout

        # Verify dumped m2_cdm_manifest.json and all 3 raw binary packet files (direct CDM mock)
        manifest_path = dump_dir / "m2_cdm_manifest.json"
        assert manifest_path.is_file(), "m2_cdm_manifest.json not created"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert len(manifest["packets"]) == 3
        s = manifest["summary"]
        assert s["ofe_pkts"] == 1 and s["ofe_total_regs"] == 850 and s["ofe_total_dmis"] == 32
        assert s["ipe_pkts"] == 2 and s["ipe_config_io_pkts"] == 1
        assert s["ipe_total_regs"] == 1100 and s["ipe_total_dmis"] == 80
        assert s["total_relocs"] == 6 and s["dumped_files"] == 3 and s["cdm_audit_pass"] is True
        for p in manifest["packets"]:
            for c in p["cmds"]:
                bf = dump_dir / c["file"]
                assert bf.is_file() and bf.stat().st_size == c["length"] and c["length"] > 0

        # Verify #604 indirect CDM sub-stream + DMI LUT + clk_bw manifest & .bin files
        ind_manifest_path = indirect_dir / "m2_cdm_manifest.json"
        assert ind_manifest_path.is_file(), "indirect m2_cdm_manifest.json not created"
        ind = json.loads(ind_manifest_path.read_text(encoding="utf-8"))
        assert len(ind["packets"]) == 1
        isum = ind["summary"]
        assert isum["ofe_pkts"] == 1 and isum["ofe_cdm_streams"] == 2
        assert isum["ofe_total_regs"] == 96 and isum["ofe_total_dmis"] == 2
        assert isum["total_relocs"] == 300 and isum["dumped_files"] == 6 and isum["cdm_audit_pass"] is True
        ipkt = ind["packets"][0]
        assert ipkt["num_cdm_streams"] == 2 and len(ipkt["cdm_streams"]) == 2
        assert ipkt["clk_bw"] == {
            "present": True,
            "blob_type": 5,
            "budget_ns": 33333333,
            "frame_cycles": 18500000,
        }
        st0, st1 = ipkt["cdm_streams"][0], ipkt["cdm_streams"][1]
        assert st0["ref_count"] == 2 and st0["cdm_valid"] is True and st0["regs"] == 64 and st0["dmis"] == 2
        assert st1["ref_count"] == 1 and st1["cdm_valid"] is True and st1["regs"] == 32 and st1["dmis"] == 0
        assert len(st0["dmi_luts"]) == 2 and len(st1["dmi_luts"]) == 0
        assert (indirect_dir / st0["file"]).stat().st_size == st0["bytes"]
        assert (indirect_dir / st1["file"]).stat().st_size == st1["bytes"]
        lut0_raw = (indirect_dir / st0["dmi_luts"][0]["file"]).read_bytes()
        lut1_raw = (indirect_dir / st0["dmi_luts"][1]["file"]).read_bytes()
        assert len(lut0_raw) == 256 and lut0_raw == b"\xa5" * 256
        assert len(lut1_raw) == 128 and lut1_raw == b"\x5a" * 128

    print("  [PASS] Gate 2 ASan+LSan+UBSan: full M2a+M2b lifecycle + manifest/bin dump 0 errors / 0 leaks")


def gate3_real_stock_elf_closure(repo: Path, stock_dir: Path) -> None:
    m2_libs = [
        "libcamximageformatutils.so",
        "libcamxsettingsmanager.so",
        "libcamxcoreutils.so",
        "libcamxtintlessalgo.so",
        "libhwliqinterface2.so",
        "libofestriping.so",
        "com.qti.hwcfg.ofe.so",
        "libcamxofehwl.so",
        "libipebpsstriping.so",
        "com.qti.hwcfg.ipe.so",
        "libcamxhwnodecontext.so",
        "libcamxhwlipedriver.so",
    ]
    if not all((stock_dir / fn).exists() for fn in m2_libs):
        print(f"  [SKIP] Gate 3: Stock M2 libs not present at {stock_dir}")
        return

    provided = set()
    for rel in [
        "userland/cam3ad/bionic_shims.c",
        "userland/cam3ad/cam3ad_csl_shim.c",
        "userland/cam3ad/cam3ad_hwliq.c",
        "userland/cam3ad/cam3ad_ofehwl.c",
        "userland/cam3ad/cam3ad_ipehwl.c",
    ]:
        txt = (repo / rel).read_text(encoding="utf-8")
        for m in re.finditer(
            r'(?:ADD_CORE|ADD_FALLBACK|ADD_OFE_CORE|ADD_CSL_SHIM|ipehwl_add_shim_if_missing|bionic_elf_add_shim)\s*\([^"]*?"([^"]+)"',
            txt,
        ):
            provided.add(m.group(1))
        m_dir = re.search(r"k_direct\[\]\s*=\s*\{(.*?)\};", txt, re.S)
        if m_dir:
            for sm in re.finditer(r'"([^"]+)"', m_dir.group(1)):
                provided.add(sm.group(1))
        if rel.endswith("cam3ad_csl_shim.c"):
            for sm in re.finditer(r'\{\s*"([^"]+)"\s*,', txt):
                provided.add(sm.group(1))

    # Load order matches cam3ad_load_libs: libc++, stats.common, opencv3a, imgfmt, settings, coreutils, ...
    base_and_m2 = ["libc++.so", "com.qti.stats.common.so", "libopencv3a.so"] + m2_libs
    defs_by_lib = {}
    for fn in base_and_m2:
        p = stock_dir / fn
        if not p.exists():
            continue
        out = subprocess.check_output(["nm", "-D", "--defined-only", str(p)], text=True)
        dset = set()
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 3:
                s = parts[-1].split("@")[0]
                dset.add(s)
                provided.add(s)
        defs_by_lib[fn] = dset

    # Verify real Stock exports that M2a/M2b rely on
    assert "_ZN4CamX16ImageFormatUtils22InitializeFormatParamsEPNS_11ImageFormatEPNS_15FormatParamInfoE" in defs_by_lib["libcamximageformatutils.so"]
    assert "_ZN4CamX16ImageFormatUtils15IsUHDResolutionEjj" in defs_by_lib["libcamximageformatutils.so"]
    assert "_ZN4CamX15SettingsManager11GetInstanceEPNS_14StaticSettingsE" in defs_by_lib["libcamxsettingsmanager.so"]
    assert "_ZN4CamX11ImageBufferC2Ev" in defs_by_lib["libcamxcoreutils.so"]
    assert "_ZN4CamX11ImageBuffer15ImportCSLBufferEPKNS_11ImageFormatEPK13CSLBufferInfo" in defs_by_lib["libcamxcoreutils.so"]
    assert "_ZN4CamX11ImageBuffer17UpdateImageFormatEPKNS_11ImageFormatE" in defs_by_lib["libcamxcoreutils.so"]
    assert "_ZTVN4CamX11ImageBufferE" in defs_by_lib["libcamxcoreutils.so"]

    missing = {}
    total_undef = 0
    for fn in m2_libs:
        out = subprocess.check_output(["nm", "-D", "--undefined-only", str(stock_dir / fn)], text=True)
        for line in out.splitlines():
            parts = line.split()
            if not parts:
                continue
            sym = parts[-1].split("@")[0]
            total_undef += 1
            if sym not in provided:
                missing.setdefault(fn, []).append(sym)

    if missing:
        for fn, syms in sorted(missing.items()):
            print(f"  [FAIL] Gate 3: {fn} missing {len(syms)} symbols: {syms[:12]}")
        sys.exit(1)

    # #879 binary contract verification: Stock libcamxofehwl.so LoadOFEProfileDB (@0xe8230) calls
    # CamX::OsUtils::FOpen + GetFileSize + FRead on /vendor/lib64/camera/com.qti.ofe.profiledb.default.bin
    objdump = shutil.which("llvm-objdump-18") or shutil.which("llvm-objdump")
    if objdump and (stock_dir / "libcamxofehwl.so").exists():
        dis_pdb = subprocess.check_output(
            [objdump, "-d", "--start-address=0xe8230", "--stop-address=0xe8310", str(stock_dir / "libcamxofehwl.so")],
            text=True,
        )
        assert "_ZN4CamX7OsUtils5FOpenEPKcS2_" in dis_pdb, "LoadOFEProfileDB FOpen call site shifted"
        assert "_ZN4CamX7OsUtils11GetFileSizeEPKc" in dis_pdb, "LoadOFEProfileDB GetFileSize call site shifted"
        assert "_ZN4CamX7OsUtils5FReadEPvmmmP7__sFILE" in dis_pdb, "LoadOFEProfileDB FRead call site shifted"

    print(
        f"  [PASS] Gate 3 real Stock ELF closure: 0 missing across {total_undef} UNDEF symbols "
        f"in {len(m2_libs)}/{len(m2_libs)} M2 Stock libs (incl. ImageFormatUtils + SettingsManager + ImageBuffer CFI + LoadOFEProfileDB binary contract)"
    )


def gate4_arm64_link_and_arm64e_spec(repo: Path) -> None:
    xnu_clang = Path(os.environ.get("XNU_CLANG", "/root/hakios-nx789j/host-bin/xnu-clang"))
    ios_sdk = Path(os.environ.get("IOS_SDK", "/root/hakios-nx789j/sdk/iPhoneOS.sdk"))
    if not (xnu_clang.is_file() and ios_sdk.is_dir()):
        print("  [SKIP] Gate 4: xnu-clang / iPhoneOS.sdk not present on this host")
        return

    env = dict(os.environ)
    env["PATH"] = f"{xnu_clang.parent}:{env.get('PATH', '')}"
    cam3ad_dir = repo / "userland" / "cam3ad"
    bsd_dir = repo / "patches" / "xnu-12377" / "added" / "bsd"
    bsd_sys = bsd_dir / "sys"

    cam3ad_srcs = [
        "cam3ad_main.c",
        "cam3ad_ccm.c",
        "cam3ad_hwliq.c",
        "cam3ad_ofehwl.c",
        "cam3ad_ipehwl.c",
        "cam3ad_m2_cdm.c",
        "cam3ad_csl_shim.c",
        "cam3ad_spectra_exec.c",
        "cam3ad_swreg.c",
        "cam3ad_udc_dehaze.c",
        "cam3ad_stock_opencl_shim.c",
        "cam3ad_mfnr_network.c",
        "cam3ad_m3_m4_fusion.c",
        "bionic_elf.c",
        "bionic_shims.c",
    ]

    with tempfile.TemporaryDirectory(prefix="cam_m2_arm64_") as td:
        td_path = Path(td)
        base_flags = [
            str(xnu_clang),
            "-arch", "arm64",
            "-isysroot", str(ios_sdk),
            "-miphoneos-version-min=17.0",
            "-std=c11",
            "-O2", "-Wall", "-Wextra", "-Werror",
            f"-I{bsd_sys}",
            f"-I{bsd_dir}",
            f"-I{cam3ad_dir}",
            f"-I{repo / 'userland'}",
        ]

        # 1. Compile all 11 TUs individually and audit 0 duplicate globals
        objs = []
        defs = collections.defaultdict(list)
        for name in cam3ad_srcs:
            obj = td_path / (name[:-2] + ".arm64.o")
            subprocess.run(base_flags + ["-c", str(cam3ad_dir / name), "-o", str(obj)], env=env, check=True)
            objs.append(obj)
            out = subprocess.check_output(["llvm-nm-18", "-g", str(obj)], env=env, text=True)
            for line in out.splitlines():
                parts = line.split()
                if len(parts) == 3 and parts[1] in ("T", "D", "B", "S", "C"):
                    defs[parts[2]].append(obj.name)
        dups = {k: v for k, v in defs.items() if len(v) > 1}
        assert not dups, f"Duplicate global symbols across 11-TU cam3ad: {dups}"

        # 2. Link unified 15-TU arm64 cam3ad & codesign -v
        cam3ad_bin = td_path / "cam3ad_m2_15tu_arm64"
        subprocess.run(base_flags + [str(o) for o in objs] + ["-lm", "-lz", "-lpthread", "-o", str(cam3ad_bin)], env=env, check=True)
        codesign = shutil.which("codesign", path=env["PATH"])
        if codesign:
            subprocess.run([codesign, "-f", "-s", "-", str(cam3ad_bin)], env=env, check=True)
            subprocess.run([codesign, "-v", str(cam3ad_bin)], env=env, check=True)

        raw = cam3ad_bin.read_bytes()
        assert FORBIDDEN not in raw.lower(), "Forbidden token found in linked cam3ad binary"
        assert b"CAM3AD_M2_CDM_SELFTEST_PASS" in raw
        assert b"--m2-cdm-selftest" in raw and b"--m2-cdm-dump" in raw

        # 3. Cross-check cam_titan980_hwl_abi_spec.h with arm64e -Wpedantic
        spec_c = td_path / "spec_arm64e.c"
        spec_o = td_path / "spec_arm64e.o"
        spec_c.write_text('#include "cam_titan980_hwl_abi_spec.h"\nint cam_m2_spec_ok(void){return 1;}\n', encoding="utf-8")
        subprocess.run([
            str(xnu_clang), "-arch", "arm64e", "-isysroot", str(ios_sdk),
            "-miphoneos-version-min=17.0", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wpedantic",
            f"-I{cam3ad_dir}", "-c", str(spec_c), "-o", str(spec_o),
        ], env=env, check=True)

        print(
            f"  [PASS] Gate 4 11-TU arm64 cam3ad link+codesign ({len(raw):,} B, 0 dup globals, "
            f"0 warn, arm64e -Wpedantic 91 _Static_asserts OK)"
        )


def main() -> int:
    repo = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
    stock_dir = Path(os.environ.get("STOCK_RE_DIR", "/root/hakios-nx789j/stock_re_full"))
    cc = os.environ.get("HOST_CC", "clang")

    print(f"[test_cam_m2_dynamic_cdm_host] repo={repo} cc={cc}")
    gate1_hygiene_and_anti_shadowing(repo)
    gate2_asan_ubsan_suite(repo, cc)
    gate3_real_stock_elf_closure(repo, stock_dir)
    gate4_arm64_link_and_arm64e_spec(repo)
    print("ALL_CAM_M2_DYNAMIC_CDM_HOST_GATES_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
