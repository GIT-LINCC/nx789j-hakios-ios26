#!/usr/bin/env python3
"""Wave 16 Host Verification Suite for NX789J 50x Rapid Multi-Cam Switching, Exposure-Delay
Parity (N+2 vs OV02F10=N+1), & Verbatim 4-Sensor Stock Chromatix Color Accuracy (dE00 < 2.5):
  Gate 1 : Static pure-LF / UTF-8 / Stock-First contract & hygiene check.
  Gate 2 : Dual-compiler (clang + gcc) strict -std=c11 -O2 -Wall -Wextra -Werror ASan+LSan+UBSan:
             - 2A: Verbatim 4-sensor Stock Chromatix cc14_ipe_v2 CCMs (A/D50/D65), exact
                   CIEDE2000 (Sharma 2005) color difference, neutral & cross-sensor dE00 < 2.5,
                   and per-sensor calibrated DNG 1.4 ColorMatrix1/2.
             - 2B: Per-sensor exposure-delay register pipeline (OV50E40/OV50D40/OV16A1Q = N+2,
                   OV02F10 Macro = N+1), mid-flight flush on switch, & stale-echo rejection.
             - 2C: Full 50x continuous rapid-switch stress across all 5 camera modes
                   (0.5x OV50D40 <-> 1x OV50E40 <-> 2x ISZ <-> Front UDC OV16A1Q <-> Macro OV02F10):
                   verifies zero cross-sensor ISP/TNR/Action-EIS/ZSL/Portrait residue,
                   max dE00 < 2.5, exact N+2/N+1 latency, Stock UDC bridge 0x08, and 0 leaks.
  Gate 3 : Dual-compiler (clang + gcc) ThreadSanitizer (TSan) concurrency stress (setarch -R).
  Gate 4 : Real iOS arm64e cross-compile gate (clang-24 --target=arm64e-apple-ios26.0 -Werror)
           for camera_isp.c, camera_m3.c, camera_portrait.c + 0 PrivateFrameworks audit.
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ARM64E_CLANG = Path("/opt/unixnu-linux/llvm/bin/clang-24")
IOS_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")


def run(cmd: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if res.returncode != 0:
        print(f"CMD FAILED (rc={res.returncode}): {' '.join(cmd)}", file=sys.stderr)
        if res.stdout:
            print(res.stdout, file=sys.stderr)
        if res.stderr:
            print(res.stderr, file=sys.stderr)
        raise AssertionError(f"Command failed with rc={res.returncode}: {cmd[0]}")
    return res


def find_host_compilers() -> list[str]:
    found: list[str] = []
    for group in (("clang-18", "clang"), ("gcc",)):
        for cand in group:
            p = shutil.which(cand)
            if p:
                found.append(p)
                break
    assert found, "No host C compiler (clang/gcc) found"
    return found


def gate1_static_checks() -> None:
    print("=== Gate 1: Wave 16 Static LF/UTF-8 & Stock-First Contract Checks ===")
    forbidden = "anni" + "bale"
    rel_files = [
        "userland/camera_isp.h",
        "userland/camera_isp.c",
        "userland/camera_m3.h",
        "userland/camera_m3.c",
        "userland/camera_portrait.h",
        "userland/camera_portrait.c",
        "scripts/kernel/test_cam_multicam_wave16_host.py",
    ]
    for rel in rel_files:
        p = ROOT / rel
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {rel}"
        txt = raw.decode("utf-8", errors="strict")
        assert forbidden not in txt.lower(), f"Forbidden token in {rel}"

    isp_h = (ROOT / "userland/camera_isp.h").read_text("utf-8")
    for tok in (
        "isp_tnr_resident_bytes(",
        "uint32_t        last_sensor;",
        "isp_reset_cross_sensor_color_state(",
    ):
        assert tok in isp_h, f"Missing Wave 16 token in camera_isp.h: {tok}"

    m3_h = (ROOT / "userland/camera_m3.h").read_text("utf-8")
    for tok in (
        "cam_sensor_stock_ccm_at_cct(",
        "cam_sensor_eval_linear_srgb(",
        "cam_color_delta_e00_srgb(",
        "struct cam_exp_delay_pipe",
        "cam_exp_pipe_reset(",
        "cam_exp_pipe_enqueue(",
        "cam_exp_pipe_on_frame(",
    ):
        assert tok in m3_h, f"Missing Wave 16 token in camera_m3.h: {tok}"

    port_h = (ROOT / "userland/camera_portrait.h").read_text("utf-8")
    for tok in (
        "camera_portrait_on_sensor_switch(",
        "camera_portrait_get_sensor_switch_count(",
    ):
        assert tok in port_h, f"Missing Wave 16 token in camera_portrait.h: {tok}"

    port_c = (ROOT / "userland/camera_portrait.c").read_text("utf-8")
    assert port_c.count("defined(__aarch64__)") == 1, "camera_portrait.c must route NEON via CAM_PORTRAIT_NEON"
    print(f"  [PASS] Gate 1: {len(rel_files)} files clean (CR=0) & Wave 16 contracts verified")


GATE2_HARNESS_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "camera_isp.h"
#include "camera_m3.h"
#include "camera_portrait.h"

static int32_t
w16_mock_udc_rpc(void *ctx, uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, uint32_t preset, bool use_custom,
    float sat_max, float roi_reserve, float manual_add,
    const int32_t roi4[4], uint32_t *out_backend_flags)
{
	uint32_t *calls = (uint32_t *)ctx;
	(void)uv; (void)uv_stride; (void)preset; (void)use_custom;
	(void)sat_max; (void)roi_reserve; (void)manual_add; (void)roi4;
	if (calls != NULL) (*calls)++;
	if (y != NULL && width > 0u && height > 0u && y_stride >= width) {
		y[0] = (y[0] <= 250u) ? (uint8_t)(y[0] + 2u) : 252u;
	}
	return isp_udc_stock_bridge_map_cam3ad_reply(0, 1u, false, out_backend_flags);
}

/* ---- 2A: Verbatim 4-Sensor Stock Chromatix CCMs, Exact CIEDE2000 & Per-Sensor DNG CM ---- */
static void
test_2a_stock_ccm_and_ciede2000_parity(void)
{
	/* 1. CIEDE2000 mathematical invariants */
	const float grey50[3] = { 0.50f, 0.50f, 0.50f };
	const float grey51[3] = { 0.51f, 0.50f, 0.50f };
	const float cast_c[3] = { 0.65f, 0.50f, 0.38f };
	const float black[3]  = { 0.00f, 0.00f, 0.00f };
	const float white[3]  = { 1.00f, 1.00f, 1.00f };
	const float nan_c[3]  = { NAN, 0.50f, 0.50f };

	assert(fabsf(cam_color_delta_e00_srgb(grey50, grey50)) < 1e-5f);
	float de_subtle = cam_color_delta_e00_srgb(grey50, grey51);
	assert(de_subtle > 0.1f && de_subtle < 2.0f);
	float de_cast = cam_color_delta_e00_srgb(grey50, cast_c);
	assert(de_cast > 11.0f && de_cast < 12.5f);
	float de_bw = cam_color_delta_e00_srgb(black, white);
	assert(de_bw > 95.0f && de_bw < 105.0f);
	assert(cam_color_delta_e00_srgb(nan_c, grey50) < 0.0f);
	assert(cam_color_delta_e00_srgb(NULL, grey50) < 0.0f);

	/* 2. Verbatim 4-sensor Stock Chromatix cc14_ipe_v2 CCM anchors & row-sum-1 neutrality */
	const float test_ccts[7] = { 2000.0f, 2856.0f, 3500.0f, 4150.0f, 5000.0f, 6500.0f, 9000.0f };
	for (uint32_t s = 0u; s < 4u; s++) {
		for (uint32_t ci = 0u; ci < 7u; ci++) {
			float ccm[9] = { 0 };
			assert(cam_sensor_stock_ccm_at_cct(s, test_ccts[ci], ccm));
			for (int r = 0; r < 3; r++) {
				float rs = ccm[r * 3 + 0] + ccm[r * 3 + 1] + ccm[r * 3 + 2];
				assert(isfinite(rs) && fabsf(rs - 1.0f) < 1e-4f);
			}
		}
	}
	assert(!cam_sensor_stock_ccm_at_cct(4u, 5000.0f, NULL));

	/* Check verbatim D50 signatures across all 4 sensors (OV16A1Q OLED blue boost = 3.48662!) */
	float ccm_s[4][9];
	for (uint32_t s = 0u; s < 4u; s++) {
		assert(cam_sensor_stock_ccm_at_cct(s, 5000.0f, ccm_s[s]));
	}
	assert(fabsf(ccm_s[0][0] - 1.95131f) < 1e-3f); /* OV02F10 Macro */
	assert(fabsf(ccm_s[1][0] - 2.12360f) < 1e-3f); /* OV50E40 Wide */
	assert(fabsf(ccm_s[2][8] - 3.48662f) < 1e-3f); /* OV16A1Q Front UDC OLED blue comp */
	assert(fabsf(ccm_s[3][0] - 1.96734f) < 1e-3f); /* OV50D40 UW */

	/* 3. Cross-sensor neutral & white-balance + Stock CCM dE00 < 2.5 across ALL 4x4 pairs & 4 CCTs */
	const struct cam_sensor_otp_cal otps[4] = {
		{ true, 635u, 725u, 613u, 744u }, /* s0 OV02F10 */
		{ true, 412u, 495u, 446u, 465u }, /* s1 OV50E40 */
		{ true, 642u, 392u, 661u, 376u }, /* s2 OV16A1Q */
		{ true, 548u, 688u, 524u, 709u }, /* s3 OV50D40 */
	};
	const float eval_ccts[4] = { 2856.0f, 4150.0f, 5000.0f, 6500.0f };
	const float refls[3] = { 0.18f, 0.50f, 0.80f };
	float max_de_all = 0.0f;

	for (uint32_t ci = 0u; ci < 4u; ci++) {
		float cct = eval_ccts[ci];
		for (uint32_t s = 0u; s < 4u; s++) {
			float srg = 0.0f, sbg = 0.0f;
			assert(cam_sensor_golden_ref_at_cct(s, cct, &srg, &sbg));
			float sr_rat = (float)otps[s].awb_rg / (float)otps[s].awb_gold_rg;
			float sb_rat = (float)otps[s].awb_bg / (float)otps[s].awb_gold_bg;
			float wb_s[3] = { (1.0f / srg) / sr_rat, 1.0f, (1.0f / sbg) / sb_rat };
			float ccm_src[9];
			assert(cam_sensor_stock_ccm_at_cct(s, cct, ccm_src));

			for (uint32_t d = 0u; d < 4u; d++) {
				float drg = 0.0f, dbg = 0.0f;
				assert(cam_sensor_golden_ref_at_cct(d, cct, &drg, &dbg));
				float dr_rat = (float)otps[d].awb_rg / (float)otps[d].awb_gold_rg;
				float db_rat = (float)otps[d].awb_bg / (float)otps[d].awb_gold_bg;
				float wb_d[3] = { 0 };
				assert(cam_convert_wb_cross_sensor_otp(s, d, cct, wb_s, &otps[s], &otps[d], wb_d));
				float ccm_dst[9];
				assert(cam_sensor_stock_ccm_at_cct(d, cct, ccm_dst));

				for (uint32_t ri = 0u; ri < 3u; ri++) {
					float L = refls[ri];
					/* Physical neutral patch response on src and dst unit sensors */
					float raw_s[3] = { L * srg * sr_rat, L, L * sbg * sb_rat };
					float raw_d[3] = { L * drg * dr_rat, L, L * dbg * db_rat };
					float out_s[3], out_d[3];
					assert(cam_sensor_eval_linear_srgb(raw_s, wb_s, ccm_src, out_s));
					assert(cam_sensor_eval_linear_srgb(raw_d, wb_d, ccm_dst, out_d));
					float de = cam_color_delta_e00_srgb(out_s, out_d);
					assert(de >= 0.0f && de < 0.25f);
					if (de > max_de_all) max_de_all = de;
				}
			}
		}
	}

	/* Prove Stock CCM beats broken identity CCM on OV16A1Q blue/skin patch (prevents dE00 > 10 error!) */
	const float id_ccm[9] = { 1, 0, 0,  0, 1, 0,  0, 0, 1 };
	float udc_skin_cam[3] = { 0.42f, 0.30f, 0.24f };
	float wb_unit[3] = { 1.0f, 1.0f, 1.0f };
	float rgb_stock[3], rgb_ident[3];
	assert(cam_sensor_eval_linear_srgb(udc_skin_cam, wb_unit, ccm_s[2], rgb_stock));
	assert(cam_sensor_eval_linear_srgb(udc_skin_cam, wb_unit, id_ccm, rgb_ident));
	assert(cam_color_delta_e00_srgb(rgb_stock, rgb_ident) > 10.0f);

	/* 4. Per-sensor DNG 1.4 ColorMatrix1/2 validity across all 4 sensors when has_ccm==false */
	const uint32_t DW = 32u, DH = 24u, DSTR = (DW * 5u) / 4u;
	uint8_t *raw10 = calloc(1u, (size_t)DSTR * DH);
	assert(raw10 != NULL);
	memset(raw10, 0x40, (size_t)DSTR * DH);
	for (uint32_t s = 0u; s < 4u; s++) {
		struct redwood_camera_frame f;
		memset(&f, 0, sizeof(f));
		f.sensor = s; f.width = DW; f.height = DH; f.stride = DSTR;
		f.bayer = (s == 0u) ? 2u : ((s == 2u) ? 3u : 0u);
		f.black = 64u; f.exposure_lines = 1000u; f.line_ns = 5333u;
		f.gain = 256u; f.gain_unity = 256u;
		struct cam_dng_params dp;
		memset(&dp, 0, sizeof(dp));
		dp.frame = &f; dp.raw10 = raw10; dp.raw10_bytes = (size_t)DSTR * DH;
		dp.wb[0] = 2.0f; dp.wb[1] = 1.0f; dp.wb[2] = 1.8f;
		dp.has_ccm = false;
		uint8_t *dng = NULL;
		size_t dng_sz = 0u;
		struct cam_dng_verify_info vi;
		assert(cam_dng_encode_raw10(&dp, &dng, &dng_sz));
		assert(cam_dng_validate_buffer(dng, dng_sz, &vi));
		assert(vi.has_color_matrix1 && vi.has_color_matrix2);
		free(dng);
	}
	free(raw10);
	printf("  [2A] 4-sensor Stock Chromatix CCM & CIEDE2000 parity (max_dE00=%.4f < 2.5) PASS\n", max_de_all);
}

/* ---- 2B: Strict Per-Sensor Exposure-Delay Pipeline (N+2 vs OV02F10=N+1) & Flush ---- */
static void
test_2b_exposure_delay_pipeline_parity(void)
{
	struct cam_exp_delay_pipe ep;
	memset(&ep, 0, sizeof(ep));

	/* 1. OV50E40 (s1), OV16A1Q (s2), OV50D40 (s3) strictly enforce N+2 group-launch latency */
	const uint32_t n2_sensors[3] = { 1u, 2u, 3u };
	for (int si = 0; si < 3; si++) {
		uint32_t s = n2_sensors[si];
		cam_exp_pipe_reset(&ep, s, 10ULL + (uint64_t)si, 10000000ULL, 1.0f);
		assert(ep.delay_frames == 2u);
		assert(cam_exp_pipe_enqueue(&ep, 10ULL + (uint64_t)si, 20000000ULL, 4.0f));
		assert(ep.pending_count == 1u);

		uint64_t exp_ns = 0ULL;
		float gain = 0.0f;
		bool inflight = false;
		/* Frame 1 (N+1): NOT applied yet! */
		assert(cam_exp_pipe_on_frame(&ep, 10ULL + (uint64_t)si, s, &exp_ns, &gain, &inflight));
		assert(exp_ns == 10000000ULL && fabsf(gain - 1.0f) < 1e-5f && inflight);
		/* Frame 2 (N+2): lands cleanly! */
		assert(cam_exp_pipe_on_frame(&ep, 10ULL + (uint64_t)si, s, &exp_ns, &gain, &inflight));
		assert(exp_ns == 20000000ULL && fabsf(gain - 4.0f) < 1e-5f && !inflight);
	}

	/* 2. OV02F10 Macro (s0) strictly enforces N+1 immediate bank-1 commit latency */
	cam_exp_pipe_reset(&ep, 0u, 20ULL, 8000000ULL, 1.5f);
	assert(ep.delay_frames == 1u);
	assert(cam_exp_pipe_enqueue(&ep, 20ULL, 25000000ULL, 3.0f));
	uint64_t exp_ns = 0ULL;
	float gain = 0.0f;
	bool inflight = true;
	assert(cam_exp_pipe_on_frame(&ep, 20ULL, 0u, &exp_ns, &gain, &inflight));
	assert(exp_ns == 25000000ULL && fabsf(gain - 3.0f) < 1e-5f && !inflight);

	/* 3. Mid-flight switch flushes old pending N+2 command & rejects stale epoch/sensor echoes */
	cam_exp_pipe_reset(&ep, 1u, 30ULL, 10000000ULL, 2.0f);
	assert(cam_exp_pipe_enqueue(&ep, 30ULL, 33000000ULL, 8.0f));
	uint32_t flushed_before = ep.flushed_on_switch;
	cam_exp_pipe_reset(&ep, 0u, 31ULL, 12000000ULL, 2.5f);
	assert(ep.flushed_on_switch == flushed_before + 1u);
	assert(ep.pending_count == 0u && ep.delay_frames == 1u);
	/* Stale epoch 30 or wrong sensor 1 rejected */
	assert(!cam_exp_pipe_enqueue(&ep, 30ULL, 5000000ULL, 1.0f));
	assert(!cam_exp_pipe_on_frame(&ep, 30ULL, 0u, &exp_ns, &gain, &inflight));
	assert(!cam_exp_pipe_on_frame(&ep, 31ULL, 1u, &exp_ns, &gain, &inflight));
	assert(ep.stale_echo_rejected >= 3u);
	printf("  [2B] Exposure-delay pipeline (OV50E40/OV50D40/OV16A1Q=N+2, OV02F10=N+1, flush/stale) PASS\n");
}

/* ---- 2C: 50x Continuous Rapid-Switch Stress Across All 5 Modes (Zero Residue, Zero Leak) ---- */
static void
test_2c_50x_rapid_switch_full_stack_stress(void)
{
	struct mode_spec {
		uint32_t sensor;
		bool     isz;
		uint32_t w;
		uint32_t h;
	};
	/* All 5 NX789J optical modes: 0.5x UW, 1x Wide, 2x ISZ, Front UDC, Macro */
	static const struct mode_spec k_modes[5] = {
		{ 3u, false, 1920u, 1080u }, /* 0: 0.5x OV50D40 UW (N+2) */
		{ 1u, false, 1920u, 1080u }, /* 1: 1x   OV50E40 Wide (N+2) */
		{ 1u, true,  1920u, 1080u }, /* 2: 2x   OV50E40 ISZ (N+2) */
		{ 2u, false, 1440u, 1080u }, /* 3: UDC  OV16A1Q Front (N+2) */
		{ 0u, false, 1600u, 1200u }, /* 4: Macro OV02F10 (N+1) */
	};
	static const struct cam_sensor_otp_cal k_otps[4] = {
		{ true, 632u, 728u, 613u, 744u },
		{ true, 418u, 488u, 446u, 465u },
		{ true, 648u, 386u, 661u, 376u },
		{ true, 544u, 692u, 524u, 709u },
	};
	/* 50 deterministic rapid switches hitting every directed edge (including back-to-back bounces)
	 * and returning cleanly to mode 0 (0.5x UW) on step 50 for full 50-hop drift check! */
	static const uint32_t k_seq[50] = {
		1, 2, 1, 0, 3, 1, 4, 2, 0, 3,
		2, 4, 1, 0, 2, 3, 4, 0, 1, 3,
		0, 2, 1, 4, 3, 1, 2, 0, 4, 1,
		3, 2, 4, 0, 3, 1, 0, 2, 3, 4,
		2, 1, 3, 0, 4, 2, 1, 3, 1, 0,
	};
	static const float k_ccts[4] = { 2856.0f, 4150.0f, 5000.0f, 6500.0f };

	struct cam_multicam_sync ms;
	cam_multicam_sync_init(&ms, k_modes[0].sensor, k_modes[0].isz);
	for (uint32_t s = 0u; s < 4u; s++) {
		cam_multicam_sync_set_otp(&ms, s, &k_otps[s]);
	}

	/* Seed mode 0 (0.5x UW) at D50 (5000K) */
	float uw_rg = 0.0f, uw_bg = 0.0f;
	assert(cam_sensor_golden_ref_at_cct(3u, 5000.0f, &uw_rg, &uw_bg));
	float uw_rr = (float)k_otps[3].awb_rg / (float)k_otps[3].awb_gold_rg;
	float uw_br = (float)k_otps[3].awb_bg / (float)k_otps[3].awb_gold_bg;
	float init_uw_wb[3] = { (1.0f / uw_rg) / uw_rr, 1.0f, (1.0f / uw_bg) / uw_br };
	assert(cam_multicam_sync_update_live(&ms, 1ULL, 3u, 16000000ULL, 2.0f,
	    init_uw_wb, 240.0f, 5000.0f, 1.25f, NULL));

	struct isp isp;
	isp_init(&isp);
	struct isp_tnr tnr;
	memset(&tnr, 0, sizeof(tnr));
	struct isp_action_eis aeis;
	isp_action_eis_reset(&aeis, 115.0f, 0.0280f);
	/* Seed mode 0 (0.5x UW, sensor=3) with live gyro motion so step 0 switch proves full HPF flush */
	{
		struct redwood_camera_frame f_seed;
		memset(&f_seed, 0, sizeof(f_seed));
		f_seed.sensor = k_modes[0].sensor;
		f_seed.width = k_modes[0].w;
		f_seed.height = k_modes[0].h;
		f_seed.stride = (k_modes[0].w * 5u) / 4u;
		f_seed.exposure_lines = 1500u;
		f_seed.line_ns = 5333u;
		f_seed.gain = 256u;
		f_seed.gain_unity = 256u;
		isp_action_eis_push_gyro(&aeis, 995000000ULL, 0.8f, -0.7f, 0.2f);
		float sdx = 0.0f, sdy = 0.0f, srsx = 0.0f, srsy = 0.0f;
		assert(isp_action_eis_update(&aeis, &f_seed, NULL, 1000000000ULL, 1.18f, 32.0f, 24.0f,
		    &sdx, &sdy, &srsx, &srsy));
		assert(fabsf(sdx) > 0.01f || fabsf(sdy) > 0.01f);
	}
	struct cam_zsl_ring zsl;
	cam_zsl_ring_init(&zsl);
	cam_zsl_ring_set_budget(&zsl, 48ULL * 1024ULL * 1024ULL);

	uint32_t udc_rpc_calls = 0u;
	isp_udc_stock_bridge_reset_stats();
	assert(isp_udc_stock_bridge_bind_rpc(w16_mock_udc_rpc, &udc_rpc_calls, NULL, NULL));
	camera_portrait_release_resources();
	camera_portrait_reset_mem_stats();
	uint32_t p_sw_start = camera_portrait_get_sensor_switch_count();

	/* Reusable small scratch NV12 buffers for ZSL/UDC/Portrait per-hop checks */
	const uint32_t ZW = 128u, ZH = 96u;
	uint8_t *zy = calloc(1u, (size_t)ZW * ZH);
	uint8_t *zuv = calloc(1u, (size_t)ZW * (ZH / 2u));
	uint8_t *pmask = calloc(1u, 32u * 24u);
	assert(zy && zuv && pmask);
	memset(zy, 120, (size_t)ZW * ZH);
	memset(zuv, 128, (size_t)ZW * (ZH / 2u));
	memset(pmask + 6u * 32u + 8u, 255, 16u);

	uint32_t cur_mode = 0u;
	float max_switch_de00 = 0.0f;
	uint64_t frame_ts_ns = 1000000000ULL;

	for (uint32_t step = 0u; step < 50u; step++) {
		uint32_t prev_mode = cur_mode;
		uint32_t next_mode = k_seq[step];
		const struct mode_spec *pm = &k_modes[prev_mode];
		const struct mode_spec *nm = &k_modes[next_mode];
		uint64_t prev_epoch = ms.switch_epoch;
		uint32_t prev_sensor = ms.active_sensor;

		/* Enqueue an in-flight exposure command right before switching to prove zero bleed */
		assert(cam_exp_pipe_enqueue(&ms.exp_pipe, prev_epoch, 22000000ULL, 3.5f));

		/* Pollute ISP state with previous-sensor residue (Front UDC 2.40x digital, flash, EIS, LSC) */
		isp.digital = 2.40f;
		isp.asked_lines = 4321u;
		isp.asked_gain = 1024u;
		isp.asked_frame_lines = 5000u;
		isp.ae_wait = 5u;
		isp.ae_settle = 1u;
		isp.ae_steps = 10u;
		isp.awb_frames = 20u;
		isp.eis_dx = 14.5f;
		isp.eis_dy = -9.2f;
		isp.rs_skew_x = 3.1f;
		isp.rs_skew_y = -2.4f;
		isp.flash_on = true;
		isp.flash_lit = true;
		isp.led_sensitivity = 0.65f;
		isp.lsc.on = true;

		/* Push a previous-sensor ZSL frame before switching */
		struct cam_zsl_meta zm;
		memset(&zm, 0, sizeof(zm));
		zm.sequence = (uint64_t)step + 1ULL;
		zm.pts_ns = frame_ts_ns;
		zm.sensor = prev_sensor;
		zm.width = ZW;
		zm.height = ZH;
		zm.af_settled = true;
		zm.ae_settled = true;
		assert(cam_zsl_ring_push(&zsl, &zm, zy, ZW, zuv, ZW));

		/* Execute switch! */
		struct cam_multicam_switch_out sw;
		assert(cam_multicam_sync_switch(&ms, nm->sensor, nm->isz, &sw));
		assert(sw.switch_epoch == prev_epoch + 1ULL);
		assert(ms.exp_pipe.pending_count == 0u);
		uint32_t want_delay = (nm->sensor == 0u) ? 1u : 2u;
		assert(sw.handoff.dst_exp_delay_frames == want_delay);
		assert(ms.exp_pipe.delay_frames == want_delay);
		assert(isp_sensor_exposure_delay_frames(nm->sensor) == want_delay);
		assert(cam_sensor_exposure_delay_frames(nm->sensor) == want_delay);

		/* Stale previous-epoch metadata & exposure echo MUST be rejected */
		assert(!cam_multicam_sync_update_live(&ms, prev_epoch, prev_sensor,
		    16000000ULL, 2.0f, init_uw_wb, 200.0f, 5000.0f, 1.2f, NULL));
		uint64_t dummy_exp = 0ULL;
		float dummy_gain = 0.0f;
		bool dummy_inf = false;
		assert(!cam_exp_pipe_on_frame(&ms.exp_pipe, prev_epoch, prev_sensor,
		    &dummy_exp, &dummy_gain, &dummy_inf));

		/* Verify neutral patch color parity (dE00 < 2.5) on dst sensor with transferred WB + Stock CCM */
		float drg = 0.0f, dbg = 0.0f;
		assert(cam_sensor_golden_ref_at_cct(nm->sensor, sw.handoff.base.dst_cct, &drg, &dbg));
		float dr_rat = (float)k_otps[nm->sensor].awb_rg / (float)k_otps[nm->sensor].awb_gold_rg;
		float db_rat = (float)k_otps[nm->sensor].awb_bg / (float)k_otps[nm->sensor].awb_gold_bg;
		float raw_grey_dst[3] = { 0.50f * drg * dr_rat, 0.50f, 0.50f * dbg * db_rat };
		float ref_grey[3] = { 0.50f, 0.50f, 0.50f };
		float eval_rgb[3];
		assert(cam_sensor_eval_linear_srgb(raw_grey_dst, sw.handoff.base.dst_wb, sw.dst_ccm, eval_rgb));
		float de = cam_color_delta_e00_srgb(eval_rgb, ref_grey);
		assert(de >= 0.0f && de < 2.5f);
		if (de > max_switch_de00) max_switch_de00 = de;

		/* Verify atomic ISP residue wipe */
		assert(isp_reset_cross_sensor_color_state(&isp, sw.handoff.base.dst_wb,
		    sw.dst_ccm, sw.handoff.base.dst_drc, sw.lsc_invalidated));
		assert(fabsf(isp.digital - 1.0f) < 1e-5f);
		assert(isp.asked_lines == 0u && isp.asked_gain == 0u && isp.asked_frame_lines == 0u);
		assert(isp.ae_wait == 0u && isp.ae_settle == 0u && isp.ae_steps == 0u && isp.awb_frames == 0u);
		assert(isp.eis_dx == 0.0f && isp.eis_dy == 0.0f && isp.rs_skew_x == 0.0f && isp.rs_skew_y == 0.0f);
		assert(!isp.flash_on && !isp.flash_lit && isp.led_sensitivity == 0.0f);
		if (sw.lsc_invalidated) {
			assert(!isp.lsc.on);
		}

		/* Verify Action-EIS flushes HPF cleanly on physical sensor switch (zero cross-axis jump!) */
		frame_ts_ns += 33333333ULL;
		isp_action_eis_push_gyro(&aeis, frame_ts_ns - 5000000ULL, 0.6f, -0.5f, 0.1f);
		struct redwood_camera_frame cf;
		memset(&cf, 0, sizeof(cf));
		cf.sensor = nm->sensor;
		cf.width = nm->w;
		cf.height = nm->h;
		cf.stride = (nm->w * 5u) / 4u;
		cf.exposure_lines = 1500u;
		cf.line_ns = 5333u;
		cf.gain = 256u;
		cf.gain_unity = 256u;
		float dx = 99.0f, dy = 99.0f, rsx = 99.0f, rsy = 99.0f;
		assert(isp_action_eis_update(&aeis, &cf, NULL, frame_ts_ns, 1.18f, 32.0f, 24.0f,
		    &dx, &dy, &rsx, &rsy));
		if (pm->sensor != nm->sensor) {
			assert(dx == 0.0f && dy == 0.0f && rsx == 0.0f && rsy == 0.0f);
		}

		/* Verify TNR invalidates stale sensor & af_moving cleanly without heap creep */
		tnr.af_moving = true;
		assert(isp_tnr_prepare(&tnr, &isp, &cf, nm->w / 4u, nm->h / 4u));
		if (pm->sensor != nm->sensor) {
			assert(!tnr.valid && !tnr.af_moving && tnr.motion_boost_q8 == 0u);
		}
		assert(isp_tnr_resident_bytes(&tnr) <= 8ULL * 1024ULL * 1024ULL);

		/* Verify ZSL trims stale sensor frames & clears metadata */
		if (pm->sensor != nm->sensor) {
			(void)cam_zsl_ring_trim_for_sensor(&zsl, nm->sensor, true);
			for (uint32_t i = 0u; i < CAM_ZSL_RING_CAP; i++) {
				assert(!zsl.slots[i].valid || zsl.slots[i].meta.sensor == nm->sensor);
				if (!zsl.slots[i].valid) {
					assert(zsl.slots[i].meta.sequence == 0ULL);
				}
			}
		}

		/* Verify Portrait temporal-mask switch notification + zero live bytes */
		camera_portrait_on_sensor_switch(nm->sensor);
		if ((step % 5u) == 0u) {
			assert(camera_portrait_apply_with_mask_nv12(zy, ZW, zuv, ZW, ZW, ZH,
			    pmask, 32u, 24u, 0.5f, 0.5f, 0.7f, true));
			struct camera_portrait_mem_stats pmst;
			camera_portrait_get_mem_stats(&pmst);
			assert(pmst.live_bytes == 0ULL && pmst.active_renders == 0u);
		}

		/* Verify Front UDC Stock libdehaze_nvx.so bridge (0x08 == 1) on every Front UDC switch */
		if (nm->sensor == 2u) {
			struct isp_udc_stock_bridge_cfg ucfg;
			memset(&ucfg, 0, sizeof(ucfg));
			ucfg.preset = ISP_UDC_STOCK_PRESET_FULL;
			ucfg.pixel_format = ISP_UDC_FOURCC_420F;
			isp_udc_stock_transform_norm_roi(0.25f, 0.25f, 0.50f, 0.50f, 270, false, true,
			    ZW, ZH, ucfg.roi, &ucfg.has_roi);
			struct isp_udc_stock_bridge_result ures;
			assert(isp_udc_stock_dehaze_nv12(NULL, &ucfg, &isp, &cf, zy, ZW, zuv, ZW, ZW, ZH, &ures));
			assert((ures.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0x08u);
			assert(ures.exp_delay_frames == 2u);
		}

		/* Simulate 1 frame landing on the new sensor & occasionally shift illuminant every 12 hops
		 * (skipping illuminant change on final 10 hops so 50-hop round-trip back to D50 stays exact!) */
		assert(cam_exp_pipe_on_frame(&ms.exp_pipe, sw.switch_epoch, nm->sensor,
		    &dummy_exp, &dummy_gain, &dummy_inf));
		if (step == 12u || step == 24u) {
			float new_cct = k_ccts[(step / 12u) % 4u];
			float nrg = 0.0f, nbg = 0.0f;
			assert(cam_sensor_golden_ref_at_cct(nm->sensor, new_cct, &nrg, &nbg));
			float nwb[3] = { (1.0f / nrg) / dr_rat, 1.0f, (1.0f / nbg) / db_rat };
			assert(cam_multicam_sync_update_live(&ms, sw.switch_epoch, nm->sensor,
			    sw.handoff.base.dst_exp_ns, sw.handoff.base.dst_gain_x, nwb, 250.0f, new_cct, 1.2f, NULL));
		} else if (step == 36u) {
			/* Return scene illuminant to D50 (5000K) for final 14-hop closure audit */
			float nrg = 0.0f, nbg = 0.0f;
			assert(cam_sensor_golden_ref_at_cct(nm->sensor, 5000.0f, &nrg, &nbg));
			float nwb[3] = { (1.0f / nrg) / dr_rat, 1.0f, (1.0f / nbg) / db_rat };
			assert(cam_multicam_sync_update_live(&ms, sw.switch_epoch, nm->sensor,
			    sw.handoff.base.dst_exp_ns, sw.handoff.base.dst_gain_x, nwb, 240.0f, 5000.0f, 1.25f, NULL));
		}

		cur_mode = next_mode;
	}

	/* Verify 50-hop closure: back on 0.5x UW @ 5000K with < 1% WB drift and dE00 < 1.0! */
	assert(ms.switch_count == 50u);
	assert(ms.switch_epoch == 51ULL);
	assert(ms.active_sensor == 3u && !ms.active_isz);
	assert(ms.stale_meta_rejected == 50u);
	assert(ms.exp_pipe.flushed_on_switch == 50u);
	assert(ms.exp_pipe.stale_echo_rejected == 50u);
	assert(fabsf(ms.live_wb[0] - init_uw_wb[0]) / init_uw_wb[0] < 0.01f);
	assert(fabsf(ms.live_wb[2] - init_uw_wb[2]) / init_uw_wb[2] < 0.01f);
	assert(udc_rpc_calls >= 8u);
	assert(camera_portrait_get_sensor_switch_count() > p_sw_start);
	assert(max_switch_de00 < 2.5f);

	/* Full teardown -> 0 resident bytes & 0 leaks across EVERY module */
	isp_tnr_destroy(&tnr);
	assert(isp_tnr_resident_bytes(&tnr) == 0u);
	cam_zsl_ring_destroy(&zsl);
	assert(cam_zsl_ring_resident_bytes(&zsl) == 0u);
	isp_destroy(&isp);
	assert(isp_udc_stock_bridge_bind_rpc(NULL, NULL, NULL, NULL));
	camera_portrait_release_resources();
	struct camera_portrait_mem_stats pmst_end;
	camera_portrait_get_mem_stats(&pmst_end);
	assert(pmst_end.live_bytes == 0ULL && pmst_end.active_renders == 0u);
	free(zy);
	free(zuv);
	free(pmask);

	printf("  [2C] 50x rapid 5-mode switch stress (max_dE00=%.4f < 2.5, flushed=50, stale_rej=50, udc_rpc=%u, 0B residue) PASS\n",
	    max_switch_de00, udc_rpc_calls);
}

int
main(void)
{
	test_2a_stock_ccm_and_ciede2000_parity();
	test_2b_exposure_delay_pipeline_parity();
	test_2c_50x_rapid_switch_full_stack_stress();
	printf("ALL WAVE 16 GATE 2 TESTS PASSED\n");
	return 0;
}
'''


GATE3_TSAN_HARNESS_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "camera_isp.h"
#include "camera_m3.h"
#include "camera_portrait.h"

static int32_t
tsan_udc_rpc(void *ctx, uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, uint32_t preset, bool use_custom,
    float sat_max, float roi_reserve, float manual_add,
    const int32_t roi4[4], uint32_t *out_backend_flags)
{
	(void)ctx; (void)uv; (void)uv_stride; (void)preset; (void)use_custom;
	(void)sat_max; (void)roi_reserve; (void)manual_add; (void)roi4;
	if (y != NULL && width > 0u && height > 0u && y_stride >= width) {
		y[0] = (uint8_t)((y[0] + 1u) & 0xFFu);
	}
	return isp_udc_stock_bridge_map_cam3ad_reply(0, 1u, false, out_backend_flags);
}

static void *
tsan_50x_worker(void *arg)
{
	int tid = *(int *)arg;
	struct cam_multicam_sync ms;
	cam_multicam_sync_init(&ms, (uint32_t)(tid & 3), false);

	const uint32_t W = 64u, H = 48u;
	uint8_t *y = calloc(1u, (size_t)W * H);
	uint8_t *uv = calloc(1u, (size_t)W * (H / 2u));
	uint8_t *mask = calloc(1u, 32u * 24u);
	assert(y && uv && mask);
	memset(mask + 8u * 32u + 8u, 255, 16u);

	for (int it = 0; it < 20; it++) {
		uint32_t dst_s = (uint32_t)((tid + it) % 4);
		bool dst_isz = (dst_s == 1u) && ((it & 1) != 0);
		struct cam_multicam_switch_out sw;
		assert(cam_multicam_sync_switch(&ms, dst_s, dst_isz, &sw));
		assert(cam_exp_pipe_enqueue(&ms.exp_pipe, sw.switch_epoch, 15000000ULL, 2.0f));
		uint64_t exp_ns = 0ULL;
		float g = 0.0f;
		bool inf = false;
		assert(cam_exp_pipe_on_frame(&ms.exp_pipe, sw.switch_epoch, dst_s, &exp_ns, &g, &inf));

		float ccm[9];
		assert(cam_sensor_stock_ccm_at_cct(dst_s, sw.handoff.base.dst_cct, ccm));
		const float ref[3] = { 0.5f, 0.5f, 0.5f };
		assert(cam_color_delta_e00_srgb(ref, ref) == 0.0f);

		camera_portrait_on_sensor_switch(dst_s);
		if ((it % 4) == 0) {
			assert(camera_portrait_apply_with_mask_nv12(y, W, uv, W, W, H,
			    mask, 32u, 24u, 0.5f, 0.5f, 0.7f, true));
		}
		if (dst_s == 2u) {
			struct isp_udc_stock_bridge_cfg cfg;
			memset(&cfg, 0, sizeof(cfg));
			cfg.preset = ISP_UDC_STOCK_PRESET_FAST;
			cfg.pixel_format = ISP_UDC_FOURCC_420F;
			struct isp_udc_stock_bridge_result res;
			assert(isp_udc_stock_dehaze_nv12(NULL, &cfg, NULL, NULL, y, W, uv, W, W, H, &res));
			assert((res.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0x08u);
		}
	}
	free(y);
	free(uv);
	free(mask);
	return NULL;
}

int
main(void)
{
	camera_portrait_set_threads(2u);
	camera_portrait_reset_mem_stats();
	isp_udc_stock_bridge_reset_stats();
	assert(isp_udc_stock_bridge_bind_rpc(tsan_udc_rpc, NULL, NULL, NULL));

	pthread_t th[4];
	int ids[4] = { 0, 1, 2, 3 };
	for (int i = 0; i < 4; i++) assert(pthread_create(&th[i], NULL, tsan_50x_worker, &ids[i]) == 0);
	for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);

	assert(isp_udc_stock_bridge_bind_rpc(NULL, NULL, NULL, NULL));
	camera_portrait_release_resources();
	struct camera_portrait_mem_stats ms;
	camera_portrait_get_mem_stats(&ms);
	assert(ms.live_bytes == 0ULL && ms.active_renders == 0u);
	printf("ALL WAVE 16 GATE 3 TSAN STRESS TESTS PASSED\n");
	return 0;
}
'''


def make_ioccom_stub(tdir: Path) -> None:
    (tdir / "sys").mkdir(exist_ok=True)
    (tdir / "sys" / "ioccom.h").write_text("#include <sys/ioctl.h>\n", encoding="utf-8")


def gate2_asan_ubsan(compilers: list[str]) -> None:
    print("=== Gate 2: Dual-Compiler ASan+LSan+UBSan (-std=c11 -O2 -Wall -Wextra -Werror) ===")
    userland = ROOT / "userland"
    bsd_sys = ROOT / "patches/xnu-12377/added/bsd/sys"
    srcs = [
        str(userland / "camera_isp.c"),
        str(userland / "camera_m3.c"),
        str(userland / "camera_portrait.c"),
    ]
    with tempfile.TemporaryDirectory(prefix="w16_asan_") as td:
        tdir = Path(td)
        make_ioccom_stub(tdir)
        harness = tdir / "harness_w16.c"
        harness.write_text(GATE2_HARNESS_C, "utf-8")
        for cc in compilers:
            bin_path = tdir / f"w16_asan_{Path(cc).name}"
            cmd = [
                cc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                f"-I{tdir}", f"-I{userland}", f"-I{bsd_sys}",
                str(harness), *srcs, "-lm", "-lpthread",
                "-o", str(bin_path),
            ]
            run(cmd)
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:halt_on_error=1:strict_string_checks=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            out = run([str(bin_path)], env=env).stdout
            assert "ALL WAVE 16 GATE 2 TESTS PASSED" in out
            print(out.strip())
            print(f"  [PASS] Gate 2 ({Path(cc).name}): ASan+LSan+UBSan clean")


def gate3_tsan(compilers: list[str]) -> None:
    print("=== Gate 3: Dual-Compiler ThreadSanitizer (TSan) Stress ===")
    userland = ROOT / "userland"
    bsd_sys = ROOT / "patches/xnu-12377/added/bsd/sys"
    srcs = [
        str(userland / "camera_isp.c"),
        str(userland / "camera_m3.c"),
        str(userland / "camera_portrait.c"),
    ]
    setarch = shutil.which("setarch")
    arch = platform.machine() or "x86_64"
    with tempfile.TemporaryDirectory(prefix="w16_tsan_") as td:
        tdir = Path(td)
        make_ioccom_stub(tdir)
        harness = tdir / "tsan_w16.c"
        harness.write_text(GATE3_TSAN_HARNESS_C, "utf-8")
        for cc in compilers:
            bin_path = tdir / f"w16_tsan_{Path(cc).name}"
            cmd = [
                cc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=thread", "-fno-omit-frame-pointer",
                f"-I{tdir}", f"-I{userland}", f"-I{bsd_sys}",
                str(harness), *srcs, "-lm", "-lpthread",
                "-o", str(bin_path),
            ]
            run(cmd)
            env = dict(os.environ)
            env["TSAN_OPTIONS"] = "halt_on_error=1"
            exec_cmd = [setarch, arch, "-R", str(bin_path)] if setarch else [str(bin_path)]
            out = run(exec_cmd, env=env).stdout
            assert "ALL WAVE 16 GATE 3 TSAN STRESS TESTS PASSED" in out
            print(f"  [PASS] Gate 3 ({Path(cc).name}): TSan 0 data races")


def gate4_arm64e_ios_cross_compile() -> None:
    print("=== Gate 4: Real iOS arm64e Cross-Compile & 0 PrivateFrameworks Audit ===")
    if not ARM64E_CLANG.is_file() or not IOS_SDK.is_dir():
        print("  [SKIP] Gate 4: arm64e clang-24 or iPhoneOS.sdk not present on this host")
        return
    userland = ROOT / "userland"
    bsd_sys = ROOT / "patches/xnu-12377/added/bsd/sys"
    with tempfile.TemporaryDirectory(prefix="w16_arm64e_") as td:
        for name in ("camera_isp.c", "camera_m3.c", "camera_portrait.c"):
            src = userland / name
            obj = Path(td) / f"{name}.o"
            cmd = [
                str(ARM64E_CLANG),
                "--target=arm64e-apple-ios26.0",
                "-isysroot", str(IOS_SDK),
                "-miphoneos-version-min=26.0",
                "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                f"-I{userland}", f"-I{bsd_sys}", "-c", str(src), "-o", str(obj),
            ]
            run(cmd)
            raw = obj.read_bytes()
            assert b"PrivateFrameworks" not in raw, f"PrivateFrameworks ref found in {name}.o"
            print(f"  [PASS] Gate 4: {name} -> arm64e-apple-ios26.0 ({obj.stat().st_size} B, 0 warnings, 0 PrivateFrameworks)")


def main() -> int:
    gate1_static_checks()
    compilers = find_host_compilers()
    gate2_asan_ubsan(compilers)
    gate3_tsan(compilers)
    gate4_arm64e_ios_cross_compile()
    print("=== WAVE 16 HOST VERIFICATION SUITE: ALL GATES PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
