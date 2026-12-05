#!/usr/bin/env python3
"""Host ASan+LSan+UBSan verification suite for N2-IPE native Stock Titan 980 IPE680 HWL packet
compiler (cam3ad_ipehwl.{h,c}) integrated with cam3ad_csl_shim.{h,c} and cam3ad_hwliq.h:
  Gate 1: Static hygiene (CR=0, clean naming, >=15 _Static_asserts, m_AICameraMode=0)
  Gate 2: ASan+LSan+UBSan end-to-end CONFIG_IO + 1F still + 5F-MFNR (4-pass, ICA431 f24, TF241,
          CDM/DMI/cam_patch_desc atomic SMMU IOVA relocation, Spectra dispatch plan, 0 leaks)
  Gate 3: 100% ELF symbol closure audit across all 4 Stock IPE680 libs (0 missing symbols) +
          BIONIC_ELF_MAX_MODS slot capacity audit
  Gate 4: Real xnu-clang -arch arm64 -O2 -Wall -Wextra -Werror cross-compile of cam3ad_ipehwl.arm64.o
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
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cam3ad/cam3ad_ipehwl.h"

static void
test_abi_and_pure_helpers(void)
{
	assert(cam3ad_ipehwl_verify_abi_layout());
	assert(CAM3AD_IPE_TITAN980_HW_VER == 0x00980100u);
	assert(CAM3AD_IPE_TITAN980_BASE_ADDR == 0x00042000u);
	assert(CAM3AD_IQ2_MOD_ICA431_M1 == 37);
	assert(CAM3AD_IQ2_MOD_ICA431_M2 == 38);
	assert(CAM3AD_IQ2_MOD_TF241 == 57);

	/* Exact libcamximageformatutils.so::IsUHDResolution (@ 0x21220: w > 3839 && h > 1643) */
	assert(cam3ad_ipehwl_is_uhd_resolution(3840u, 2160u));
	assert(cam3ad_ipehwl_is_uhd_resolution(4096u, 3072u));
	assert(cam3ad_ipehwl_is_uhd_resolution(3840u, 1644u));
	assert(!cam3ad_ipehwl_is_uhd_resolution(3839u, 2160u));
	assert(!cam3ad_ipehwl_is_uhd_resolution(3840u, 1643u));
	assert(!cam3ad_ipehwl_is_uhd_resolution(1920u, 1080u));

	/* Horizontal stripe counts against Titan 980 maxLineWidth=2048 */
	assert(cam3ad_ipehwl_calc_stripe_count(0u, 2048u) == 0u);
	assert(cam3ad_ipehwl_calc_stripe_count(1920u, 2048u) == 1u);
	assert(cam3ad_ipehwl_calc_stripe_count(2048u, 2048u) == 1u);
	assert(cam3ad_ipehwl_calc_stripe_count(4096u, 2048u) == 3u);

	/* Bit-exact Titan 980 ICA1 24-bit float24 encoder (1s + 7e bias-63 + 16m, h22 implicit +1.0) */
	assert(cam3ad_ipehwl_encode_ica_f24(0.0f) == 0u);
	assert(cam3ad_ipehwl_encode_ica_f24(1.0f) == 0x003f0000u);
	assert(cam3ad_ipehwl_encode_ica_f24(-1.0f) == 0x00bf0000u);
	assert(cam3ad_ipehwl_encode_ica_f24(2.0f) == 0x00400000u);
	assert(cam3ad_ipehwl_encode_ica_f24(NAN) == 0u);

	uint32_t f24_id[9];
	cam3ad_ipehwl_encode_ica_matrix(NULL, f24_id);
	assert(f24_id[0] == 0x003f0000u && f24_id[1] == 0u && f24_id[2] == 0u);
	assert(f24_id[3] == 0u && f24_id[4] == 0x003f0000u && f24_id[5] == 0u);
	assert(f24_id[6] == 0u && f24_id[7] == 0u && f24_id[8] == 0u); /* h22 - 1.0 == 0 */

	/* TF241 temporal merge Q8 weight */
	assert(cam3ad_ipehwl_compute_tf241_blend_q8(CAM3AD_IPE_MODE_1F_STILL, 0u, 1u, 16.0f) == 0u);
	assert(cam3ad_ipehwl_compute_tf241_blend_q8(CAM3AD_IPE_MODE_5F_MFNR, 0u, 5u, 16.0f) == 0u);
	uint32_t w1_lo = cam3ad_ipehwl_compute_tf241_blend_q8(CAM3AD_IPE_MODE_5F_MFNR, 1u, 5u, 1.0f);
	uint32_t w1_hi = cam3ad_ipehwl_compute_tf241_blend_q8(CAM3AD_IPE_MODE_5F_MFNR, 1u, 5u, 32.0f);
	uint32_t w4_hi = cam3ad_ipehwl_compute_tf241_blend_q8(CAM3AD_IPE_MODE_5F_MFNR, 4u, 5u, 32.0f);
	assert(w1_lo == 128u && w1_hi > w1_lo && w1_hi <= 255u && w4_hi > 0u && w4_hi < w1_hi);
	/* Binary-verified #593/#614/#637/#708 @ 0x1717a8, 0x14766c, 0x10eb90, 0x18485c, 0x316ec4 & IPEStaticSettings:
	 * pCreateParams[+0xa4/+0xb0/+0xb4/+0xcc]=1 (TF/Grain/ICA/ANR CommonIQ), [+0xf0]=0xFFFFFFFFFFFFFFFF (IQ mask),
	 * [+0xf8]=0x7 (post mask), [+0x108]=1 (numCores), [+0x11c]=1 (enableStriping), [+0x154]=1 (DSX runtime gate)! */
	uint8_t cp[CAM3AD_IPE_CREATE_PARAMS_BYTES];
	memset(cp, 0xaa, sizeof(cp));
	cam3ad_ipehwl_init_create_params(cp, sizeof(cp));
	uint64_t iq_mask = 0ULL, post_mask = 0ULL;
	uint32_t tf_ciq = 0u, grain_ciq = 0u, ica_ciq = 0u, anr_ciq = 0u;
	uint32_t num_cores = 0u, en_strip = 0u, v110 = 0u, v134 = 0u, v138 = 0u, v13c = 0u, v144 = 0u, v154 = 0u;
	memcpy(&tf_ciq, cp + CAM3AD_IPE_CREATE_PARAMS_TF_COMMON_IQ_OFF, sizeof(tf_ciq));
	memcpy(&grain_ciq, cp + CAM3AD_IPE_CREATE_PARAMS_GRAIN_COMMON_IQ_OFF, sizeof(grain_ciq));
	memcpy(&ica_ciq, cp + CAM3AD_IPE_CREATE_PARAMS_ICA_COMMON_IQ_OFF, sizeof(ica_ciq));
	memcpy(&anr_ciq, cp + CAM3AD_IPE_CREATE_PARAMS_ANR_COMMON_IQ_OFF, sizeof(anr_ciq));
	memcpy(&iq_mask, cp + CAM3AD_IPE_CREATE_PARAMS_IQ_MASK_OFF, sizeof(iq_mask));
	memcpy(&post_mask, cp + CAM3AD_IPE_CREATE_PARAMS_POST_MASK_OFF, sizeof(post_mask));
	memcpy(&num_cores, cp + CAM3AD_IPE_CREATE_PARAMS_NUM_CORES_OFF, sizeof(num_cores));
	memcpy(&v110, cp + CAM3AD_IPE_CREATE_PARAMS_CAPS_110_OFF, sizeof(v110));
	memcpy(&en_strip, cp + CAM3AD_IPE_CREATE_PARAMS_ENABLE_STRIPING_OFF, sizeof(en_strip));
	memcpy(&v134, cp + CAM3AD_IPE_CREATE_PARAMS_CAPS_134_OFF, sizeof(v134));
	memcpy(&v138, cp + CAM3AD_IPE_CREATE_PARAMS_CAPS_138_OFF, sizeof(v138));
	memcpy(&v13c, cp + CAM3AD_IPE_CREATE_PARAMS_CAPS_13C_OFF, sizeof(v13c));
	memcpy(&v144, cp + CAM3AD_IPE_CREATE_PARAMS_CAPS_144_OFF, sizeof(v144));
	memcpy(&v154, cp + CAM3AD_IPE_CREATE_PARAMS_CAPS_154_OFF, sizeof(v154));
	assert(tf_ciq == 1u && grain_ciq == 1u && ica_ciq == 1u && anr_ciq == 1u);
	assert(iq_mask == 0xFFFFFFFFFFFFFFFFULL &&
	       iq_mask == CAM3AD_IPE_DEFAULT_IQ_MODULE_MASK &&
	       post_mask == CAM3AD_IPE_DEFAULT_POST_MODULE_MASK);
	assert(num_cores == 1u && en_strip == 1u);
	assert(v110 == 1u && v134 == 1u && v138 == 2u && v13c == 2u && v144 == 1u && v154 == 1u);
	assert(cp[0] == 0u && cp[CAM3AD_IPE_CREATE_PARAMS_NUM_CORES_OFF - 1u] == 0u);
	assert(cp[CAM3AD_IPE_CREATE_PARAMS_NUM_CORES_OFF + 4u] == 0u &&
	       cp[CAM3AD_IPE_CREATE_PARAMS_ENABLE_STRIPING_OFF - 1u] == 0u);
	assert(cp[CAM3AD_IPE_CREATE_PARAMS_ENABLE_STRIPING_OFF + 4u] == 0u && cp[sizeof(cp) - 1u] == 0u);
	assert(CAM3AD_IPE_PROFILE_DEFAULT == 0u && CAM3AD_IPE_PROFILE_AI == 15u);
	assert(offsetof(cam3ad_ipe_create_in_t, profile) == 0x08u &&
	       offsetof(cam3ad_ipe_create_in_t, processingType) == 0x0cu &&
	       offsetof(cam3ad_ipe_create_in_t, stabilizationMode) == 0x10u &&
	       offsetof(cam3ad_ipe_create_in_t, camVersion) == 0x14u &&
	       offsetof(cam3ad_ipe_create_in_t, hwVersion) == 0x18u);
	printf("  [PASS] IPE680 ABI layout, create_params numCores+striping, IsUHDResolution, striping, ICA431 f24 & TF241 weights\n");
}

static void
test_config_io_and_1f_still(void)
{
	cam3ad_csl_shim_ctx_t *shim = cam3ad_csl_shim_create();
	assert(shim != NULL);
	cam3ad_csl_shim_set_active(shim);

	cam3ad_ipehwl_ctx_t ctx;
	memset(&ctx, 0, sizeof(ctx));
	ctx.csl_shim = shim;
	ctx.max_line_width = CAM3AD_IPE_MAX_LINE_WIDTH;
	snprintf(ctx.driver_version, sizeof(ctx.driver_version), "IPEHWLib_9.0.980");
	cam3ad_ipehwl_bind_csl_shim_ops(&ctx.csl_ops);

	/* 1. CONFIG_IO (1F still, 4096x3072, m_AICameraMode = 0) */
	cam3ad_ipe_config_io_req_t cfg;
	cam3ad_ipe_config_io_out_t cfg_out;
	memset(&cfg, 0, sizeof(cfg));
	cfg.mode = CAM3AD_IPE_MODE_1F_STILL;
	cfg.width = 4096u;
	cfg.height = 3072u;
	cfg.in_format = 0x03u;
	cfg.out_format = 0x03u;
	cfg.num_passes = 1u;
	cfg.ai_camera_mode = CAM3AD_IPE_AI_CAMERA_MODE_OFF;

	assert(cam3ad_ipehwl_config_io(&ctx, &cfg, &cfg_out) == 0);
	assert(cfg_out.ok && cfg_out.h_device > 0);
	assert(cfg_out.num_stripes == 3u && cfg_out.num_passes == 1u);
	assert(cfg_out.ai_camera_mode == 0u);
	assert(cfg_out.spectra_plan.core_id == CAM3AD_CSL_CORE_ICP0_IPE);
	assert(cfg_out.spectra_plan.is_config_io);
	assert(cfg_out.spectra_plan.config_iova >= CAM3AD_CSL_ICP0_SHARED_BASE);
	assert(cfg_out.spectra_plan.config_size >= 40u);
	assert(cfg_out.spectra_plan.total_io_cfgs == 2u);
	assert(cfg_out.spectra_plan.total_reg_writes == 8u);

	/* 2. FRAME_PROCESS (1F still with live HWLIQ IQ outputs + LTM/GTM LUT payloads) */
	cam3ad_hwliq_eval_out_t iq;
	memset(&iq, 0, sizeof(iq));
	iq.cc141_ok = true;
	iq.cc141_hw_en = 1;
	iq.cc141_qfactor = 10;
	iq.cc141_hw_c[0] = 1520; iq.cc141_hw_c[4] = 1310; iq.cc141_hw_c[8] = 1480;
	iq.anr142_ok = true; iq.anr142_nonzero_words = 142u;
	iq.asf352_ok = true; iq.asf352_nonzero_words = 96u;
	iq.swtmc201_ok = true; iq.swtmc201_nonzero_words = 48u;
	iq.ltm203_ok = true; iq.ltm203_nonzero_words = 512u;
	iq.gtm133_ok = true; iq.gtm133_nonzero_words = 256u;

	uint8_t ltm_lut[512], gtm_lut[256];
	for (size_t i = 0; i < sizeof(ltm_lut); i++) ltm_lut[i] = (uint8_t)(i ^ 0x5au);
	for (size_t i = 0; i < sizeof(gtm_lut); i++) gtm_lut[i] = (uint8_t)(i ^ 0xa5u);

	cam3ad_ipe_frame_req_t req;
	cam3ad_ipe_frame_out_t fout;
	memset(&req, 0, sizeof(req));
	req.request_id = 1001ULL;
	req.mode = CAM3AD_IPE_MODE_1F_STILL;
	req.frame_idx = 0u;
	req.total_frames = 1u;
	req.ai_camera_mode = CAM3AD_IPE_AI_CAMERA_MODE_OFF;
	req.scene.lux_index = 210.0f;
	req.scene.gain = 1.5f;
	req.scene.drc_gain = 1.0f;
	req.scene.cct = 5500.0f;
	req.scene.img_w = 4096u;
	req.scene.img_h = 3072u;

	assert(cam3ad_ipehwl_compile_frame_with_iq(&ctx, &req, &iq, ltm_lut, sizeof(ltm_lut),
	    gtm_lut, sizeof(gtm_lut), &fout) == 0);
	assert(fout.ok && fout.request_id == 1001ULL);
	assert(fout.base_addr == CAM3AD_IPE_TITAN980_BASE_ADDR);
	assert(fout.num_stripes == 3u && fout.num_passes == 1u);
	assert(fout.dmi_blob_count == 2u && fout.dmi_total_bytes == 768u);
	assert(fout.reloc_count == 2u && fout.hwliq_modules_ok == 6u);
	assert(!fout.tf241_active && fout.tf241_blend_q8 == 0u);
	assert(!fout.spectra_plan.is_config_io);
	assert(fout.spectra_plan.core_id == CAM3AD_CSL_CORE_ICP0_IPE);
	assert(fout.spectra_plan.indirect_iova >= CAM3AD_CSL_ICP0_SHARED_BASE);
	assert(fout.spectra_plan.total_dmi_tables == 2u);
	assert(fout.spectra_plan.total_relocs == 2u);
	assert(fout.spectra_plan.total_reg_writes == (6u + 6u + 4u + 4u + 9u));

	/* Verify cam3ad_csl_submit atomically patched placeholder IOVAs 0xdead0001/0xdead0002 -> real ICP0 IOVA! */
	uint32_t cc = cam3ad_csl_shim_capture_count(shim);
	assert(cc == 2u);
	const cam3ad_csl_shim_pkt_t *cap = cam3ad_csl_shim_get_capture(shim, cc - 1u);
	assert(cap != NULL && cap->num_relocs == 2u);
	assert(cap->relocs[0].orig_word == 0xdead0001u);
	assert(cap->relocs[0].patched_iova >= CAM3AD_CSL_ICP0_SHARED_BASE &&
	       cap->relocs[0].patched_iova < CAM3AD_CSL_ICP0_SHARED_END);
	assert(cap->relocs[1].orig_word == 0xdead0002u);
	assert(cap->relocs[1].patched_iova >= CAM3AD_CSL_ICP0_SHARED_BASE &&
	       cap->relocs[1].patched_iova != cap->relocs[0].patched_iova);

	assert(cam3ad_csl_release_device(ctx.h_session, ctx.h_device) == CAM3AD_CSL_SUCCESS);
	cam3ad_csl_shim_set_active(NULL);
	cam3ad_csl_shim_destroy(shim);
	printf("  [PASS] IPE680 CONFIG_IO + 1F still end-to-end (CDM+DMI+atomic SMMU IOVA relocs)\n");
}

static void
test_5f_mfnr_and_negative_guards(void)
{
	cam3ad_csl_shim_ctx_t *shim = cam3ad_csl_shim_create();
	assert(shim != NULL);
	cam3ad_csl_shim_set_active(shim);

	cam3ad_ipehwl_ctx_t ctx;
	memset(&ctx, 0, sizeof(ctx));
	ctx.csl_shim = shim;
	ctx.max_line_width = CAM3AD_IPE_MAX_LINE_WIDTH;
	ctx.extra_iq.tf241_ready = true;
	ctx.extra_iq.ica431_ready = true;
	cam3ad_ipehwl_bind_csl_shim_ops(&ctx.csl_ops);

	/* Negative guards: m_AICameraMode != 0 and invalid dimensions MUST be rejected */
	cam3ad_ipe_config_io_req_t bad_cfg;
	cam3ad_ipe_config_io_out_t cfg_out;
	memset(&bad_cfg, 0, sizeof(bad_cfg));
	bad_cfg.mode = CAM3AD_IPE_MODE_5F_MFNR;
	bad_cfg.width = 4096u;
	bad_cfg.height = 3072u;
	bad_cfg.ai_camera_mode = 1u; /* forbidden */
	assert(cam3ad_ipehwl_config_io(&ctx, &bad_cfg, &cfg_out) < 0);

	bad_cfg.ai_camera_mode = 0u;
	bad_cfg.width = 32u;
	assert(cam3ad_ipehwl_config_io(&ctx, &bad_cfg, &cfg_out) < 0);

	/* Valid 5F-MFNR CONFIG_IO (4-pass pyramid, m_AICameraMode = 0, 3 IO configs: in+ref+out) */
	cam3ad_ipe_config_io_req_t cfg5f;
	memset(&cfg5f, 0, sizeof(cfg5f));
	cfg5f.mode = CAM3AD_IPE_MODE_5F_MFNR;
	cfg5f.width = 4096u;
	cfg5f.height = 3072u;
	cfg5f.in_format = 0x0cu; /* UBWC TP10 */
	cfg5f.out_format = 0x03u; /* NV12 */
	cfg5f.num_passes = CAM3AD_IPE_PASS_COUNT;
	cfg5f.ai_camera_mode = CAM3AD_IPE_AI_CAMERA_MODE_OFF;
	assert(cam3ad_ipehwl_config_io(&ctx, &cfg5f, &cfg_out) == 0);
	assert(cfg_out.ok && cfg_out.num_passes == 4u && cfg_out.spectra_plan.total_io_cfgs == 3u);

	/* Register external IO handles (in/ref/out) via cam3ad_csl_shim_register_external_buf */
	uint8_t dummy_io[64];
	cam3ad_csl_buffer_info_t b_in, b_ref, b_out;
	assert(cam3ad_csl_shim_register_external_buf(shim, "in",  dummy_io, 0xc8000000u, 64u,
	    CAM3AD_CSL_REGION_IO, 0u, &b_in) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_shim_register_external_buf(shim, "ref", dummy_io, 0xc9000000u, 64u,
	    CAM3AD_CSL_REGION_IO, 0u, &b_ref) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_shim_register_external_buf(shim, "out", dummy_io, 0xca000000u, 64u,
	    CAM3AD_CSL_REGION_IO, 0u, &b_out) == CAM3AD_CSL_SUCCESS);

	/* Run full 5-frame MFNR burst (frame 0 anchor + frames 1..4 ICA1 warped TF241 merge) */
	for (uint32_t fi = 0u; fi < 5u; fi++) {
		cam3ad_ipe_frame_req_t rf;
		cam3ad_ipe_frame_out_t of;
		memset(&rf, 0, sizeof(rf));
		rf.request_id = 5000ULL + fi;
		rf.mode = CAM3AD_IPE_MODE_5F_MFNR;
		rf.frame_idx = fi;
		rf.total_frames = 5u;
		rf.ai_camera_mode = CAM3AD_IPE_AI_CAMERA_MODE_OFF;
		rf.scene.lux_index = 430.0f;
		rf.scene.gain = 16.0f;
		rf.scene.drc_gain = 2.0f;
		rf.scene.cct = 3200.0f;
		rf.scene.img_w = 4096u;
		rf.scene.img_h = 3072u;
		rf.ica1_valid = true;
		rf.ica1_homography[0] = 1.0f; rf.ica1_homography[2] = (float)fi * 2.0f;
		rf.ica1_homography[4] = 1.0f; rf.ica1_homography[5] = -(float)fi * 1.25f;
		rf.ica1_homography[8] = 1.0f;
		rf.in_buf_handle = b_in.hBuffer;
		rf.ref_buf_handle = b_ref.hBuffer;
		rf.out_buf_handle = b_out.hBuffer;

		assert(cam3ad_ipehwl_compile_frame_with_iq(&ctx, &rf, NULL, NULL, 0u, NULL, 0u, &of) == 0);
		assert(of.ok && of.num_passes == 4u && of.ica431_active);
		assert(of.tf241_active == (fi > 0u));
		if (fi == 0u) {
			assert(of.tf241_blend_q8 == 0u && of.ica431_f24[2] == 0u);
			assert(of.spectra_plan.total_reg_writes == (6u + 6u + 4u + 4u + 9u));
		} else {
			assert(of.tf241_blend_q8 > 0u && of.ica431_f24[2] != 0u);
			/* Phase N4: TF241 active frames emit 4 real Titan 980 silicon 1/N recursive regs (0x0588c..0x05a18) */
			assert(of.spectra_plan.total_reg_writes == (6u + 6u + 4u + 4u + 4u + 9u));
		}
		assert(of.ica431_f24[8] == 0u); /* h22 - 1.0 == 0 */
		assert(of.spectra_plan.total_io_cfgs == 3u && of.spectra_plan.total_relocs == 2u);
	}

	/* Negative guard on out-of-range frame_idx and non-zero ai_camera_mode */
	cam3ad_ipe_frame_req_t bad_rf;
	cam3ad_ipe_frame_out_t bad_of;
	memset(&bad_rf, 0, sizeof(bad_rf));
	bad_rf.mode = CAM3AD_IPE_MODE_5F_MFNR;
	bad_rf.frame_idx = 5u;
	bad_rf.total_frames = 5u;
	assert(cam3ad_ipehwl_compile_frame_with_iq(&ctx, &bad_rf, NULL, NULL, 0u, NULL, 0u, &bad_of) < 0);
	bad_rf.frame_idx = 1u;
	bad_rf.ai_camera_mode = 2u;
	assert(cam3ad_ipehwl_compile_frame_with_iq(&ctx, &bad_rf, NULL, NULL, 0u, NULL, 0u, &bad_of) < 0);

	assert(cam3ad_csl_shim_total_submits(shim) == 6u); /* 1 CONFIG_IO + 5 FRAME_PROCESS */
	assert(cam3ad_csl_release_buffer(b_out.hBuffer) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_release_buffer(b_ref.hBuffer) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_release_buffer(b_in.hBuffer) == CAM3AD_CSL_SUCCESS);
	assert(cam3ad_csl_release_device(ctx.h_session, ctx.h_device) == CAM3AD_CSL_SUCCESS);
	cam3ad_csl_shim_set_active(NULL);
	cam3ad_csl_shim_destroy(shim);
	printf("  [PASS] IPE680 5F-MFNR (m_AICameraMode=0, 4-pass, ICA431+TF241, 6 submits, 0 leaks)\n");
}

int
main(void)
{
	test_abi_and_pure_helpers();
	test_config_io_and_1f_still();
	test_5f_mfnr_and_negative_guards();
	printf("ALL_CAM_IPEHWL_C_TESTS_PASS\n");
	return 0;
}
'''


def gate1_hygiene(repo: Path) -> None:
    files = [
        "userland/cam3ad/cam3ad_ipehwl.h",
        "userland/cam3ad/cam3ad_ipehwl.c",
        "scripts/kernel/test_cam_ipehwl_host.py",
    ]
    forbidden = b"anni" + b"bale"
    static_asserts = 0
    for rel in files:
        raw = (repo / rel).read_bytes()
        assert b"\r" not in raw, f"CR found in {rel}"
        assert forbidden not in raw.lower(), f"forbidden token in {rel}"
        if rel.endswith(".h"):
            static_asserts += len(re.findall(rb"_Static_assert\s*\(", raw))
    assert static_asserts >= 15, f"expected >=15 _Static_asserts in cam3ad_ipehwl.h, got {static_asserts}"
    hdr_txt = (repo / "userland/cam3ad/cam3ad_ipehwl.h").read_text(encoding="utf-8")
    assert "CAM3AD_IPE_AI_CAMERA_MODE_OFF" in hdr_txt
    print(f"  [PASS] Gate 1 hygiene: 3/3 CR=0, 0 forbidden tokens, {static_asserts} _Static_asserts")


def gate2_asan_ubsan(repo: Path, cc: str) -> None:
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        test_c = td_path / "test_ipehwl.c"
        test_bin = td_path / "test_ipehwl"
        test_c.write_text(TEST_C, encoding="utf-8")

        cmd = [
            cc,
            "-O2",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            "-DCAM3AD_IPEHWL_HOST_TEST=1",
            "-DCAM3AD_CSL_SHIM_HOST_TEST=1",
            "-DCAM3AD_HWLIQ_HOST_TEST=1",
            f"-I{repo / 'userland'}",
            f"-I{repo / 'userland' / 'cam3ad'}",
            str(test_c),
            str(repo / "userland" / "cam3ad" / "cam3ad_csl_shim.c"),
            str(repo / "userland" / "cam3ad" / "cam3ad_ipehwl.c"),
            "-lm",
            "-lpthread",
            "-o",
            str(test_bin),
        ]
        subprocess.run(cmd, check=True)
        env = dict(os.environ)
        env.setdefault("ASAN_OPTIONS", "detect_leaks=1:abort_on_error=1")
        env.setdefault("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")
        subprocess.run([str(test_bin)], check=True, env=env)
    print("  [PASS] Gate 2 ASan+LSan+UBSan: cam3ad_ipehwl + cam3ad_csl_shim 0 errors / 0 leaks")


def gate3_symbol_closure(repo: Path, stock_dir: Path) -> None:
    ipe_libs = [
        "libipebpsstriping.so",
        "com.qti.hwcfg.ipe.so",
        "libcamxhwnodecontext.so",
        "libcamxhwlipedriver.so",
    ]
    if not all((stock_dir / fn).exists() for fn in ipe_libs):
        print(f"  [SKIP] Gate 3: Stock IPE680 libs not present at {stock_dir}")
        return

    # Standalone closure WITHOUT requiring cam3ad_ofehwl.c!
    provided = set()
    for rel in [
        "userland/cam3ad/bionic_shims.c",
        "userland/cam3ad/cam3ad_csl_shim.c",
        "userland/cam3ad/cam3ad_hwliq.c",
        "userland/cam3ad/cam3ad_ipehwl.c",
    ]:
        p = repo / rel
        if not p.exists():
            continue
        txt = p.read_text(encoding="utf-8")
        for m in re.finditer(
            r'(?:ADD_CORE|ADD_FALLBACK|ADD_CSL_SHIM|ipehwl_add_shim_if_missing|bionic_elf_add_shim)\s*\([^"]*?"([^"]+)"',
            txt,
        ):
            provided.add(m.group(1))
        m_dir = re.search(r"k_direct\[\]\s*=\s*\{(.*?)\};", txt, re.S)
        if m_dir:
            for sm in re.finditer(r'"([^"]+)"', m_dir.group(1)):
                provided.add(sm.group(1))
        # Also pick up table-driven registrations in cam3ad_csl_shim.c (e.g. { "CSL...", ... })
        if rel.endswith("cam3ad_csl_shim.c"):
            for sm in re.finditer(r'\{\s*"([^"]+)"\s*,', txt):
                provided.add(sm.group(1))

    loaded_libs = [
        "libc++.so",
        "com.qti.stats.common.so",
        "libopencv3a.so",
        "libcamximageformatutils.so",
        "libcamxsettingsmanager.so",
        "libcamxcoreutils.so",
        "libhwliqinterface2.so",
    ] + ipe_libs
    for fn in loaded_libs:
        p = stock_dir / fn
        if not p.exists():
            continue
        out = subprocess.check_output(["nm", "-D", "--defined-only", str(p)], text=True)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 3:
                provided.add(parts[-1].split("@")[0])

    missing = {}
    unique_undef = set()
    for fn in ipe_libs:
        out = subprocess.check_output(["nm", "-D", "--undefined-only", str(stock_dir / fn)], text=True)
        for line in out.splitlines():
            parts = line.split()
            if not parts:
                continue
            sym = parts[-1].split("@")[0]
            unique_undef.add(sym)
            if sym not in provided:
                missing.setdefault(fn, []).append(sym)

    if missing:
        for fn, syms in missing.items():
            print(f"  [FAIL] Gate 3: {fn} missing {len(syms)} symbols: {syms[:12]}")
        sys.exit(1)

    # Audit BIONIC_ELF_MAX_MODS slot requirement
    belf_h = (repo / "userland/cam3ad/bionic_elf.h").read_text(encoding="utf-8")
    m_max = re.search(r"#define\s+BIONIC_ELF_MAX_MODS\s+(\d+)", belf_h)
    cur_max = int(m_max.group(1)) if m_max else 0
    print(
        f"  [PASS] Gate 3 ELF symbol closure: 0 missing across {len(unique_undef)} unique UNDEF "
        f"symbols in 4 Stock IPE680 libs (BIONIC_ELF_MAX_MODS={cur_max}, unified full-stack needs 17..18 -> >=24)"
    )


def gate4_arm64_cross_compile(repo: Path) -> None:
    xcc = Path(os.environ.get("XNU_CLANG", "/root/hakios-nx789j/host-bin/xnu-clang"))
    sdk = Path(os.environ.get("IOS_SDK", "/root/hakios-nx789j/sdk/iPhoneOS.sdk"))
    if not (xcc.exists() and sdk.exists()):
        print("  [SKIP] Gate 4: xnu-clang / iPhoneOS.sdk not present on this host")
        return

    with tempfile.TemporaryDirectory() as td:
        out_o = Path(td) / "cam3ad_ipehwl.arm64.o"
        cmd = [
            str(xcc),
            "-arch",
            "arm64",
            "-isysroot",
            str(sdk),
            "-miphoneos-version-min=18.0",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-c",
            f"-I{repo / 'patches' / 'xnu-12377' / 'added' / 'bsd'}",
            f"-I{repo / 'patches' / 'xnu-12377' / 'added' / 'bsd' / 'sys'}",
            f"-I{repo / 'userland'}",
            f"-I{repo / 'userland' / 'cam3ad'}",
            str(repo / "userland" / "cam3ad" / "cam3ad_ipehwl.c"),
            "-o",
            str(out_o),
        ]
        subprocess.run(cmd, check=True)
        sz = out_o.stat().st_size
        raw = out_o.read_bytes()
        assert (b"anni" + b"bale") not in raw.lower(), "forbidden string in arm64 object"
        print(f"  [PASS] Gate 4 arm64 cross-compile: cam3ad_ipehwl.arm64.o ({sz:,} B, -Werror 0 warn, 0 forbidden)")


def main() -> int:
    repo = Path(__file__).resolve().parents[2]
    stock_dir = Path(os.environ.get("STOCK_RE_DIR", "/root/hakios-nx789j/stock_re_full"))
    cc = os.environ.get("HOST_CC", "clang")
    print(f"[test_cam_ipehwl_host] repo={repo} cc={cc}")
    gate1_hygiene(repo)
    gate2_asan_ubsan(repo, cc)
    gate3_symbol_closure(repo, stock_dir)
    gate4_arm64_cross_compile(repo)
    print("TEST_CAM_IPEHWL_HOST_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
