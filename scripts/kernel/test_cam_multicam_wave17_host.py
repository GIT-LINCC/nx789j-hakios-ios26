#!/usr/bin/env python3
"""
NX789J Wave 17 Multi-Cam Display P3 / High-Contrast White-Text / 3-Frame Smooth Convergence /
Burst Memory Peak Guard Host Verification Suite.

Covers (strictly obeying docs/cam_eval/CAMERA_STOCK_PARITY_RULES.md Stock-First rules):
  Gate 1: Static LF/UTF-8 hygiene, Wave 17 API contracts, Stock-First & NEON macro guards.
  Gate 2: Dual-compiler (clang-18 & gcc) -std=c11 -O2 -Wall -Wextra -Werror ASan+LSan+UBSan:
    - 2A: 4-sensor Display P3 / sRGB / BT.2020 / DNG 1.4 ColorMatrix1&2 matrix consistency
          (max_dE00 < 0.10 << 2.5), live RAW10 -> NV12 P3 render & P010 zero double-gamut check.
    - 2B: High-contrast white-text zero-clipping fidelity (dead_white_pct < 0.5%, crisp stroke
          contrast, neutral highlight chroma) & low-light warm-switch highlight protection.
    - 2C: First-3-frame smooth anti-flash AE/AWB convergence across all 5 optical modes
          (0.5x UW <-> 1x Wide <-> 2x ISZ <-> Front UDC <-> Macro), strict N+2 vs N+1 AE gating.
    - 2D: 24-frame rapid multi-cam burst + 12MP Portrait + ZSL zero-realloc-spike + TNR + DNG +
          UDC Stock bridge (0x08 == 1) memory peak guard (< 96 MiB << 368 MiB Jetsam, 0 B leak).
  Gate 3: Dual-compiler 4-thread ThreadSanitizer (TSan, setarch -R) stress: 0 data races.
  Gate 4: Real iOS arm64e-apple-ios26.0 cross-compile (-Wall -Wextra -Werror, 0 PrivateFrameworks).
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ARM64E_CLANG = Path("/opt/unixnu-linux/llvm/bin/clang-24")
IOS_SDK = Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")


def run(cmd: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(cmd, text=True, capture_output=True, env=env)
    if res.returncode != 0:
        print(f"CMD FAILED (rc={res.returncode}): {' '.join(cmd)}")
        if res.stdout:
            print(res.stdout)
        if res.stderr:
            print(res.stderr)
        raise AssertionError(f"Command failed with rc={res.returncode}: {cmd[0]}")
    return res


def find_host_compilers() -> list[str]:
    out: list[str] = []
    for cand in ("clang-18", "clang", "gcc"):
        p = shutil.which(cand)
        if p:
            real = os.path.realpath(p)
            if real not in [os.path.realpath(x) for x in out]:
                out.append(cand)
    assert out, "No host C compiler found"
    return out


def gate1_static_checks() -> None:
    print("=== Gate 1: Wave 17 Static LF/UTF-8 & Stock-First Contract Checks ===")
    forbidden = "anni" + "bale"
    rel_files = [
        "userland/camera_isp.h",
        "userland/camera_isp.c",
        "userland/camera_m3.h",
        "userland/camera_m3.c",
        "userland/camera_portrait.h",
        "userland/camera_portrait.c",
        "scripts/kernel/test_cam_multicam_wave17_host.py",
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
        "ISP_GAMUT_DISPLAY_P3",
        "isp_set_output_gamut(",
        "isp_get_output_gamut(",
        "isp_compose_gamut_ccm(",
        "isp_arm_warm_switch_converge(",
        "isp_eval_white_text_fidelity_nv12(",
        "warm_ae_frames",
        "warm_awb_frames",
    ):
        assert tok in isp_h, f"Missing Wave 17 token in camera_isp.h: {tok}"

    m3_h = (ROOT / "userland/camera_m3.h").read_text("utf-8")
    for tok in (
        "CAM_CS_DISPLAY_P3",
        "cam_sensor_stock_ccm_for_space(",
        "cam_color_convert_linear_gamut(",
        "cam_sensor_eval_linear_gamut_safe(",
        "cam_color_eval_dng_cm_to_srgb(",
        "CAM_BURST_JETSAM_CEILING_BYTES",
        "cam_burst_mem_guard_init(",
        "cam_burst_mem_guard_try_acquire(",
        "cam_multicam_converge_step(",
        "color_matrix1[9]",
        "color_matrix2[9]",
        "is_display_p3",
    ):
        assert tok in m3_h, f"Missing Wave 17 token in camera_m3.h: {tok}"

    port_h = (ROOT / "userland/camera_portrait.h").read_text("utf-8")
    for tok in (
        "CAM_PORTRAIT_DEFAULT_MEM_BUDGET_BYTES",
        "camera_portrait_set_mem_budget(",
        "camera_portrait_get_mem_budget(",
    ):
        assert tok in port_h, f"Missing Wave 17 token in camera_portrait.h: {tok}"

    port_c = (ROOT / "userland/camera_portrait.c").read_text("utf-8")
    assert port_c.count("defined(__aarch64__)") == 1, "camera_portrait.c must route NEON via CAM_PORTRAIT_NEON"
    print(f"  [PASS] Gate 1: {len(rel_files)} files clean (CR=0) & Wave 17 contracts verified")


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

static void
pack_raw10_row_u16(const uint16_t *src, uint32_t width, uint8_t *dst)
{
	for (uint32_t x = 0u; x < width; x += 4u) {
		uint16_t p0 = src[x + 0u] & 0x3FFu;
		uint16_t p1 = src[x + 1u] & 0x3FFu;
		uint16_t p2 = src[x + 2u] & 0x3FFu;
		uint16_t p3 = src[x + 3u] & 0x3FFu;
		uint8_t *g = dst + (x / 4u) * 5u;
		g[0] = (uint8_t)(p0 >> 2);
		g[1] = (uint8_t)(p1 >> 2);
		g[2] = (uint8_t)(p2 >> 2);
		g[3] = (uint8_t)(p3 >> 2);
		g[4] = (uint8_t)((p0 & 3u) | ((p1 & 3u) << 2) | ((p2 & 3u) << 4) | ((p3 & 3u) << 6));
	}
}

static void
fill_raw10_uniform_rgb(uint8_t *raw10, uint32_t w, uint32_t h, uint32_t stride,
    uint32_t bayer, uint16_t rv, uint16_t gv, uint16_t bv)
{
	uint16_t *row_u16 = (uint16_t *)malloc((size_t)w * sizeof(uint16_t));
	assert(row_u16 != NULL);
	for (uint32_t y = 0u; y < h; y++) {
		for (uint32_t x = 0u; x < w; x++) {
			uint32_t idx = ((y & 1u) << 1) | (x & 1u);
			uint16_t val = gv;
			switch (bayer & 3u) {
			case 0u: val = (idx == 0u) ? rv : (idx == 3u ? bv : gv); break; /* RGGB */
			case 1u: val = (idx == 1u) ? rv : (idx == 2u ? bv : gv); break; /* GRBG */
			case 2u: val = (idx == 2u) ? rv : (idx == 1u ? bv : gv); break; /* GBRG */
			default: val = (idx == 3u) ? rv : (idx == 0u ? bv : gv); break; /* BGGR */
			}
			row_u16[x] = val;
		}
		pack_raw10_row_u16(row_u16, w, raw10 + (size_t)y * stride);
	}
	free(row_u16);
}

static int32_t
w17_mock_udc_rpc(void *ctx, uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, uint32_t preset, bool use_custom,
    float sat_max, float roi_reserve, float manual_add,
    const int32_t roi4[4], uint32_t *out_backend_flags)
{
	uint32_t *calls = (uint32_t *)ctx;
	(void)uv; (void)uv_stride; (void)preset; (void)use_custom;
	(void)sat_max; (void)roi_reserve; (void)manual_add; (void)roi4;
	if (calls != NULL) (*calls)++;
	if (y != NULL && width > 0u && height > 0u && y_stride >= width) {
		y[0] = (y[0] <= 250u) ? (uint8_t)(y[0] + 1u) : 251u;
	}
	return isp_udc_stock_bridge_map_cam3ad_reply(0, 1u, false, out_backend_flags);
}

/* ---- 2A: 4-Sensor Display P3 / sRGB / BT.2020 / DNG 1.4 Color Matrix Consistency ---- */
static void
test_2a_display_p3_srgb_2020_dng_consistency(void)
{
	const float ccts[3] = { 2856.0f, 5000.0f, 6500.0f };
	const float patches[4][3] = {
		{ 0.50f, 0.50f, 0.50f }, /* neutral 50% gray */
		{ 0.62f, 0.44f, 0.34f }, /* warm skin tone */
		{ 0.30f, 0.55f, 0.28f }, /* foliage green */
		{ 0.25f, 0.35f, 0.62f }, /* sky blue */
	};
	float max_p3_de = 0.0f, max_2020_de = 0.0f, max_dng_de = 0.0f;

	for (uint32_t s = 0u; s < 4u; s++) {
		for (uint32_t ci = 0u; ci < 3u; ci++) {
			float cct = ccts[ci];
			float ccm_srgb[9], ccm_p3[9], ccm_2020[9], ccm_isp_p3[9], ccm_isp_2020[9];
			assert(cam_sensor_stock_ccm_for_space(s, cct, CAM_CS_SRGB, ccm_srgb));
			assert(cam_sensor_stock_ccm_for_space(s, cct, CAM_CS_DISPLAY_P3, ccm_p3));
			assert(cam_sensor_stock_ccm_for_space(s, cct, CAM_CS_BT2020_HLG, ccm_2020));
			assert(isp_compose_gamut_ccm(ccm_srgb, ISP_GAMUT_DISPLAY_P3, ccm_isp_p3));
			assert(isp_compose_gamut_ccm(ccm_srgb, ISP_GAMUT_BT2020, ccm_isp_2020));

			/* Exact camera_isp <-> camera_m3 matrix agreement & row-sum-1 white preservation */
			for (int i = 0; i < 9; i++) {
				assert(fabsf(ccm_p3[i] - ccm_isp_p3[i]) < 1e-4f);
				assert(fabsf(ccm_2020[i] - ccm_isp_2020[i]) < 1e-4f);
			}
			for (int r = 0; r < 3; r++) {
				float rs_p3 = ccm_p3[r * 3 + 0] + ccm_p3[r * 3 + 1] + ccm_p3[r * 3 + 2];
				float rs_20 = ccm_2020[r * 3 + 0] + ccm_2020[r * 3 + 1] + ccm_2020[r * 3 + 2];
				assert(fabsf(rs_p3 - 1.0f) < 1e-4f);
				assert(fabsf(rs_20 - 1.0f) < 1e-4f);
			}

			/* Round-trip CamRGB -> Display P3 -> sRGB and CamRGB -> BT.2020 -> sRGB == CamRGB -> sRGB */
			float wb_unit[3] = { 1.0f, 1.0f, 1.0f };
			for (int pi = 0; pi < 4; pi++) {
				float rgb_s[3], rgb_p3[3], rgb_20[3], back_p3[3], back_20[3];
				assert(cam_sensor_eval_linear_srgb(patches[pi], wb_unit, ccm_srgb, rgb_s));
				assert(cam_sensor_eval_linear_srgb(patches[pi], wb_unit, ccm_p3, rgb_p3));
				assert(cam_sensor_eval_linear_srgb(patches[pi], wb_unit, ccm_2020, rgb_20));
				/* Only compare unclipped interior patches for exact algebraic round-trip */
				if (rgb_s[0] > 0.02f && rgb_s[1] > 0.02f && rgb_s[2] > 0.02f &&
				    rgb_s[0] < 0.98f && rgb_s[1] < 0.98f && rgb_s[2] < 0.98f) {
					assert(cam_color_convert_linear_gamut(rgb_p3, CAM_CS_DISPLAY_P3, CAM_CS_SRGB, back_p3));
					assert(cam_color_convert_linear_gamut(rgb_20, CAM_CS_BT2020_HLG, CAM_CS_SRGB, back_20));
					float de_p3 = cam_color_delta_e00_srgb(rgb_s, back_p3);
					float de_20 = cam_color_delta_e00_srgb(rgb_s, back_20);
					assert(de_p3 >= 0.0f && de_p3 < 0.05f);
					assert(de_20 >= 0.0f && de_20 < 0.05f);
					if (de_p3 > max_p3_de) max_p3_de = de_p3;
					if (de_20 > max_2020_de) max_2020_de = de_20;
				}
			}
		}
	}

	/* Prove untagged sRGB mis-displayed as P3 violates CAMERA_STOCK_PARITY_RULES.md (dE00 = 3.18 > 2.5) */
	const float sat_red_srgb[3] = { 0.85f, 0.12f, 0.10f };
	float sat_red_p3[3] = { 0 };
	assert(cam_color_convert_linear_gamut(sat_red_srgb, CAM_CS_SRGB, CAM_CS_DISPLAY_P3, sat_red_p3));
	assert(sat_red_p3[0] < sat_red_srgb[0] && sat_red_p3[1] > sat_red_srgb[1]);
	assert(cam_color_delta_e00_srgb(sat_red_srgb, sat_red_p3) > 2.5f);

	/* Live end-to-end RAW10 -> NV12 (sRGB vs Display P3) + P010 HLG zero double-conversion check */
	const uint32_t W = 64u, H = 48u, STR = (W * 5u) / 4u;
	uint8_t *raw_gray = (uint8_t *)calloc(1u, (size_t)STR * H);
	uint8_t *raw_red  = (uint8_t *)calloc(1u, (size_t)STR * H);
	uint8_t *y_s = (uint8_t *)calloc(1u, (size_t)W * H);
	uint8_t *uv_s = (uint8_t *)calloc(1u, (size_t)W * (H / 2u));
	uint8_t *y_p3 = (uint8_t *)calloc(1u, (size_t)W * H);
	uint8_t *uv_p3 = (uint8_t *)calloc(1u, (size_t)W * (H / 2u));
	uint16_t *p10_y1 = (uint16_t *)calloc(1u, (size_t)W * H * sizeof(uint16_t));
	uint16_t *p10_uv1 = (uint16_t *)calloc(1u, (size_t)W * (H / 2u) * sizeof(uint16_t));
	uint16_t *p10_y2 = (uint16_t *)calloc(1u, (size_t)W * H * sizeof(uint16_t));
	uint16_t *p10_uv2 = (uint16_t *)calloc(1u, (size_t)W * (H / 2u) * sizeof(uint16_t));
	assert(raw_gray && raw_red && y_s && uv_s && y_p3 && uv_p3 && p10_y1 && p10_uv1 && p10_y2 && p10_uv2);

	struct redwood_camera_frame f;
	memset(&f, 0, sizeof(f));
	f.sensor = 1u; f.width = W; f.height = H; f.stride = STR; f.bayer = 0u;
	f.black = 64u; f.exposure_lines = 1200u; f.line_ns = 5333u; f.gain = 256u; f.gain_unity = 256u;
	fill_raw10_uniform_rgb(raw_gray, W, H, STR, 0u, 364u, 364u, 364u);
	fill_raw10_uniform_rgb(raw_red,  W, H, STR, 0u, 520u, 220u, 180u);

	struct isp isp;
	isp_init(&isp);
	float ccm1[9];
	assert(cam_sensor_stock_ccm_at_cct(1u, 6500.0f, ccm1));
	isp_set_ccm(&isp, ccm1);
	isp.wb[0] = 1.0f; isp.wb[1] = 1.0f; isp.wb[2] = 1.0f;

	/* Neutral gray renders neutral in both sRGB & Display P3 */
	isp_set_output_gamut(&isp, ISP_GAMUT_SRGB);
	assert(isp_get_output_gamut(&isp) == ISP_GAMUT_SRGB);
	isp_render_nv12(&isp, &f, raw_gray, y_s, W, uv_s, W, W, H, 0u, H, false);
	isp_set_output_gamut(&isp, ISP_GAMUT_DISPLAY_P3);
	assert(isp_get_output_gamut(&isp) == ISP_GAMUT_DISPLAY_P3);
	isp_render_nv12(&isp, &f, raw_gray, y_p3, W, uv_p3, W, W, H, 0u, H, false);
	assert(abs((int)y_s[W * 10u + 10u] - (int)y_p3[W * 10u + 10u]) <= 1);
	assert(abs((int)uv_p3[W * 5u + 10u] - 128) <= 1);
	assert(abs((int)uv_p3[W * 5u + 11u] - 128) <= 1);

	/* Saturated red shifts Cr inward in Display P3 (wider gamut -> lower encoded Cr for same physical red) */
	isp_set_output_gamut(&isp, ISP_GAMUT_SRGB);
	isp_render_nv12(&isp, &f, raw_red, y_s, W, uv_s, W, W, H, 0u, H, false);
	isp_set_output_gamut(&isp, ISP_GAMUT_DISPLAY_P3);
	isp_render_nv12(&isp, &f, raw_red, y_p3, W, uv_p3, W, W, H, 0u, H, false);
	assert(uv_p3[W * 5u + 11u] < uv_s[W * 5u + 11u]);

	/* 10-bit P010 BT.2020 HLG MUST be bit-exact regardless of isp.output_gamut (no P3 double-transform!) */
	isp_set_output_gamut(&isp, ISP_GAMUT_SRGB);
	isp_render_p010(&isp, &f, raw_red, p10_y1, (size_t)W * 2u, p10_uv1, (size_t)W * 2u, W, H, 0u, H, true, ISP_HDR_BT2020_HLG);
	isp_set_output_gamut(&isp, ISP_GAMUT_DISPLAY_P3);
	isp_render_p010(&isp, &f, raw_red, p10_y2, (size_t)W * 2u, p10_uv2, (size_t)W * 2u, W, H, 0u, H, true, ISP_HDR_BT2020_HLG);
	assert(memcmp(p10_y1, p10_y2, (size_t)W * H * sizeof(uint16_t)) == 0);
	assert(memcmp(p10_uv1, p10_uv2, (size_t)W * (H / 2u) * sizeof(uint16_t)) == 0);

	/* 4-sensor DNG 1.4 ColorMatrix1 (2856K) & ColorMatrix2 (6500K) decoded consistency (< 0.10 dE00!) */
	for (uint32_t s = 0u; s < 4u; s++) {
		f.sensor = s;
		f.bayer = (s == 0u) ? 2u : ((s == 2u) ? 3u : 0u);
		struct cam_dng_params dp;
		memset(&dp, 0, sizeof(dp));
		dp.frame = &f; dp.raw10 = raw_gray; dp.raw10_bytes = (size_t)STR * H;
		dp.wb[0] = 1.85f; dp.wb[1] = 1.0f; dp.wb[2] = 1.65f;
		dp.has_ccm = false;

		uint8_t *dng = NULL;
		size_t dng_sz = 0u;
		struct cam_dng_verify_info vi;
		assert(cam_dng_encode_raw10(&dp, &dng, &dng_sz));
		assert(cam_dng_validate_buffer(dng, dng_sz, &vi));
		assert(vi.has_color_matrix1 && vi.has_color_matrix2);

		float ccm_a[9], ccm_d65[9];
		assert(cam_sensor_stock_ccm_at_cct(s, 2856.0f, ccm_a));
		assert(cam_sensor_stock_ccm_at_cct(s, 6500.0f, ccm_d65));
		float wb_u[3] = { 1.0f, 1.0f, 1.0f };
		float ref_a[3], got_a[3], ref_d65[3], got_d65[3];
		assert(cam_sensor_eval_linear_srgb(patches[1], wb_u, ccm_a, ref_a));
		assert(cam_color_eval_dng_cm_to_srgb(vi.color_matrix1, patches[1], wb_u, got_a));
		assert(cam_sensor_eval_linear_srgb(patches[1], wb_u, ccm_d65, ref_d65));
		assert(cam_color_eval_dng_cm_to_srgb(vi.color_matrix2, patches[1], wb_u, got_d65));
		float de1 = cam_color_delta_e00_srgb(ref_a, got_a);
		float de2 = cam_color_delta_e00_srgb(ref_d65, got_d65);
		assert(de1 >= 0.0f && de1 < 0.10f);
		assert(de2 >= 0.0f && de2 < 0.10f);
		if (de1 > max_dng_de) max_dng_de = de1;
		if (de2 > max_dng_de) max_dng_de = de2;
		free(dng);
	}

	/* Video/HEIF planner recognizes Display P3 (color_space=1) vs BT.2020 HDR (color_space=2/3) */
	struct cam_video_hdr_eis_cfg vcfg;
	struct cam_video_hdr_eis_plan vplan;
	memset(&vcfg, 0, sizeof(vcfg));
	vcfg.sensor = 1u; vcfg.width = 3840u; vcfg.height = 2160u; vcfg.target_fps = 30u;
	vcfg.pixel_format = 0x34323066u; /* '420f' */
	vcfg.color_space = CAM_CS_DISPLAY_P3;
	assert(cam_video_hdr_eis_plan_step(NULL, &vcfg, 1000000ULL, &vplan));
	assert(vplan.is_display_p3 && vplan.require_p3_ccm && !vplan.is_hdr_bt2020);
	vcfg.pixel_format = 0x78343230u; /* 'x420' */
	vcfg.color_space = CAM_CS_BT2020_HLG;
	assert(cam_video_hdr_eis_plan_step(NULL, &vcfg, 2000000ULL, &vplan));
	assert(!vplan.is_display_p3 && vplan.is_hdr_bt2020);

	isp_destroy(&isp);
	free(raw_gray); free(raw_red); free(y_s); free(uv_s); free(y_p3); free(uv_p3);
	free(p10_y1); free(p10_uv1); free(p10_y2); free(p10_uv2);
	printf("  [2A] 4-sensor Display P3/sRGB/BT.2020/DNG matrix parity (p3_dE=%.4f, 2020_dE=%.4f, dng_dE=%.4f < 0.10) PASS\n",
	    max_p3_de, max_2020_de, max_dng_de);
}

/* ---- 2B: High-Contrast White-Text Zero-Clipping Fidelity & Low-Light Guard ---- */
static void
test_2b_white_text_zero_clipping_and_low_light(void)
{
	/* 1. Highlight-chromaticity-preserving evaluator: zero yellow/magenta clip hue shift */
	const float id[9] = { 1,0,0, 0,1,0, 0,0,1 };
	const float wb_u[3] = { 1.0f, 1.0f, 1.0f };
	const float hi_neut[3] = { 1.50f, 1.50f, 1.50f };
	const float hi_warm[3] = { 1.40f, 1.00f, 0.70f };
	float out_n[3], out_w[3];
	assert(cam_sensor_eval_linear_gamut_safe(hi_neut, wb_u, id, out_n));
	assert(fabsf(out_n[0] - 1.0f) < 1e-5f && fabsf(out_n[1] - 1.0f) < 1e-5f && fabsf(out_n[2] - 1.0f) < 1e-5f);
	assert(cam_sensor_eval_linear_gamut_safe(hi_warm, wb_u, id, out_w));
	assert(fabsf(out_w[0] - 1.0f) < 1e-5f);
	assert(fabsf(out_w[1] / out_w[0] - (1.00f / 1.40f)) < 1e-4f);
	assert(fabsf(out_w[2] / out_w[0] - (0.70f / 1.40f)) < 1e-4f);

	/* 2. Synthetic high-contrast white monitor text on dark background across all 4 sensors in P3 & sRGB */
	const uint32_t W = 128u, H = 96u, STR = (W * 5u) / 4u;
	uint8_t *raw = (uint8_t *)calloc(1u, (size_t)STR * H);
	uint16_t *row_u16 = (uint16_t *)malloc((size_t)W * sizeof(uint16_t));
	uint8_t *y = (uint8_t *)calloc(1u, (size_t)W * H);
	uint8_t *uv = (uint8_t *)calloc(1u, (size_t)W * (H / 2u));
	assert(raw && row_u16 && y && uv);

	float max_dead_pct = 0.0f, min_contrast = 1.0f, max_cerr = 0.0f;
	for (uint32_t s = 0u; s < 4u; s++) {
		/* Build crisp 6px white text bars (~7% area) on dark screen (10-bit code 92 bg, 680 text -> unclipped!) */
		for (uint32_t r = 0u; r < H; r++) {
			for (uint32_t c = 0u; c < W; c++) {
				bool stroke = (r >= 20u && r < 80u && c >= 16u && c < 112u) &&
				    ((r % 20u) < 6u && ((c / 16u) & 1u) == 0u);
				row_u16[c] = stroke ? 680u : 92u;
			}
			pack_raw10_row_u16(row_u16, W, raw + (size_t)r * STR);
		}
		struct redwood_camera_frame f;
		memset(&f, 0, sizeof(f));
		f.sensor = s; f.width = W; f.height = H; f.stride = STR;
		f.bayer = (s == 0u) ? 2u : ((s == 2u) ? 3u : 0u);
		f.black = 64u; f.exposure_lines = 1200u; f.line_ns = 5333u; f.gain = 512u; f.gain_unity = 256u;

		for (int g = 0; g < 2; g++) {
			struct isp isp;
			isp_init(&isp);
			float ccm[9];
			assert(cam_sensor_stock_ccm_at_cct(s, 6500.0f, ccm));
			isp_set_ccm(&isp, ccm);
			isp_set_drc_direct(&isp, 1.35f);
			isp_set_output_gamut(&isp, g == 0 ? ISP_GAMUT_SRGB : ISP_GAMUT_DISPLAY_P3);
			isp_render_still_nv12(&isp, &f, raw, y, W, uv, W, W, H, 0u, H, false);
			struct isp_white_text_metrics m_raw;
			assert(isp_eval_white_text_fidelity_nv12(y, W, uv, W, W, H, false, &m_raw));
			assert(m_raw.dead_white_pct < 0.5f && m_raw.max_hi_chroma_err <= 1.0f);

			isp_enhance_still_nv12(&isp, &f, y, W, uv, W, W, H, false);
			struct isp_white_text_metrics m;
			assert(isp_eval_white_text_fidelity_nv12(y, W, uv, W, W, H, false, &m));
			assert(m.dead_white_pct < 0.5f);
			assert(m.stroke_contrast >= 0.70f);
			if (m.dead_white_pct > max_dead_pct) max_dead_pct = m.dead_white_pct;
			if (m.stroke_contrast < min_contrast) min_contrast = m.stroke_contrast;
			if (m_raw.max_hi_chroma_err > max_cerr) max_cerr = m_raw.max_hi_chroma_err;
			isp_destroy(&isp);
		}
	}

	/* 3. Low-light dark background + bright white text under warm-switch isp_ae(): ZERO clip blowout! */
	struct isp isp_ll;
	isp_init(&isp_ll);
	float wb_init[3] = { 1.85f, 1.0f, 1.65f };
	float ccm_uw[9];
	assert(cam_sensor_stock_ccm_at_cct(3u, 5000.0f, ccm_uw));
	assert(isp_reset_cross_sensor_color_state(&isp_ll, wb_init, ccm_uw, 1.30f, true));
	assert(isp_ll.warm_ae_frames == 3u && isp_ll.warm_awb_frames == 3u);

	struct redwood_camera_frame f_ll;
	memset(&f_ll, 0, sizeof(f_ll));
	f_ll.sensor = 3u; f_ll.width = 1920u; f_ll.height = 1080u; f_ll.black = 64u;
	f_ll.exposure_lines = 1000u; f_ll.line_ns = 5333u; f_ll.gain = 512u; f_ll.gain_unity = 256u;
	f_ll.gain_max = 16384u; f_ll.frame_lines_min = 2400u; f_ll.frame_lines_max = 4800u; f_ll.margin = 16u;

	struct isp_stats st_ll;
	memset(&st_ll, 0, sizeof(st_ll));
	st_ll.key = 18.0;     /* very dark ambient background */
	st_ll.bright = 860.0; /* crisp white text right near 90% of white=959 */
	struct redwood_camera_command cmd;
	bool issued = isp_ae(&isp_ll, &f_ll, &st_ll, &cmd);
	if (issued) {
		double old_ev = (double)f_ll.exposure_lines * (double)f_ll.gain / (double)f_ll.gain_unity;
		double new_ev = (double)cmd.a * (double)cmd.b / (double)f_ll.gain_unity * (double)isp_ll.digital;
		double step_ratio = new_ev / old_ev;
		/* Must NOT blow white text (860 * step_ratio <= 0.94 * 959 = 901.5 -> step_ratio <= 1.05!) */
		assert(st_ll.bright * step_ratio <= 0.95 * (1023.0 - 64.0));
	}
	assert(isp_ll.warm_ae_frames == 2u);
	isp_destroy(&isp_ll);

	free(raw); free(row_u16); free(y); free(uv);
	printf("  [2B] White-text zero-clipping & low-light guard (dead=%.3f%% < 0.5%%, contrast=%.3f, hi_cerr=%.1f) PASS\n",
	    max_dead_pct, min_contrast, max_cerr);
}

/* ---- 2C: First-3-Frame Smooth Anti-Flash AE/AWB Convergence Across All 5 Optical Modes ---- */
static void
test_2c_first_3_frame_smooth_convergence(void)
{
	/* 1. Direct isp_ae() + isp_awb() after isp_reset_cross_sensor_color_state(): zero frame-0 snap flash */
	struct isp isp;
	isp_init(&isp);
	float wb_warm[3] = { 2.00f, 1.0f, 1.50f };
	float ccm_w[9];
	assert(cam_sensor_stock_ccm_at_cct(1u, 5000.0f, ccm_w));
	assert(isp_reset_cross_sensor_color_state(&isp, wb_warm, ccm_w, 1.25f, true));
	assert(isp.warm_ae_frames == 3u && isp.warm_awb_frames == 3u);

	/* Huge illuminant jump (target WB = [1.20, 1.0, 2.80]): MUST smoothly ramp over frames 0..2, NOT snap! */
	struct isp_stats s_jump;
	memset(&s_jump, 0, sizeof(s_jump));
	s_jump.cells = 1000u;
	s_jump.grey_cells = 800u;
	s_jump.grey[0] = 1.0 / 1.20;
	s_jump.grey[1] = 1.0 / 2.80;
	s_jump.key = 18.0;    /* 4x too dark -> cold_ae would slam 4.5x, warm_ae MUST clamp <= 1.46x! */
	s_jump.bright = 120.0;

	float prev_r = isp.wb[0], prev_b = isp.wb[2];
	const float max_wb_pct[3] = { 15.2f, 20.0f, 25.0f };
	for (int fr = 0; fr < 3; fr++) {
		isp_awb(&isp, &s_jump);
		float pct_r = fabsf(isp.wb[0] - prev_r) / prev_r * 100.0f;
		float pct_b = fabsf(isp.wb[2] - prev_b) / prev_b * 100.0f;
		assert(pct_r <= max_wb_pct[fr] && pct_b <= max_wb_pct[fr]);
		/* Strictly monotonic toward target (r decreasing toward 1.20, b increasing toward 2.80) */
		assert(isp.wb[0] < prev_r && isp.wb[0] >= 1.20f);
		assert(isp.wb[2] > prev_b && isp.wb[2] <= 2.80f);
		prev_r = isp.wb[0];
		prev_b = isp.wb[2];
	}
	assert(isp.warm_awb_frames == 0u);

	/* Warm AE 3-frame monotonic ramp without overshoot or flash */
	struct redwood_camera_frame f;
	memset(&f, 0, sizeof(f));
	f.sensor = 1u; f.width = 1920u; f.height = 1080u; f.black = 64u;
	f.exposure_lines = 400u; f.line_ns = 5333u; f.gain = 256u; f.gain_unity = 256u;
	f.gain_max = 16384u; f.frame_lines_min = 2400u; f.frame_lines_max = 4800u; f.margin = 16u;
	const double max_ev_step[3] = { 0.56, 0.76, 0.96 };
	for (int fr = 0; fr < 3; fr++) {
		struct redwood_camera_command cmd;
		assert(isp_ae(&isp, &f, &s_jump, &cmd));
		double old_ev = (double)f.exposure_lines * (double)f.gain / (double)f.gain_unity;
		double new_ev = (double)cmd.a * (double)cmd.b / (double)f.gain_unity;
		double step_ev = log2(new_ev / old_ev);
		assert(step_ev > 0.10 && step_ev <= max_ev_step[fr]);
		/* Simulate kernel echo + settle */
		f.exposure_lines = cmd.a;
		f.gain = cmd.b;
		isp.ae_wait = 0u;
		isp.ae_settle = 0u;
	}
	assert(isp.warm_ae_frames == 0u);
	isp_destroy(&isp);

	/* 2. Full 5-mode cam_multicam_converge_step() + N+2/N+1 exp_pipe gating */
	const struct { uint32_t sensor; bool isz; uint32_t delay; } modes[5] = {
		{ 3u, false, 2u }, /* 0.5x UW */
		{ 1u, false, 2u }, /* 1x Wide */
		{ 1u, true,  2u }, /* 2x ISZ */
		{ 2u, false, 2u }, /* Front UDC */
		{ 0u, false, 1u }, /* Macro OV02F10 (N+1) */
	};
	struct cam_multicam_sync ms;
	cam_multicam_sync_init(&ms, 3u, false);
	float max_ev_seen = 0.0f, max_wb_seen = 0.0f;

	for (uint32_t m = 0u; m < 5u; m++) {
		uint32_t dst = (m + 1u) % 5u;
		uint64_t old_epoch = ms.switch_epoch;
		struct cam_multicam_switch_out sw;
		assert(cam_multicam_sync_switch(&ms, modes[dst].sensor, modes[dst].isz, &sw));
		assert(!ms.converge.converged && ms.converge.settle_frames_done == 0u);

		/* Stale previous-epoch convergence call rejected */
		float dummy_ev = 0.0f, dummy_wb[3] = { 0 };
		bool dummy_gated = false;
		assert(!cam_multicam_converge_step(&ms, old_epoch, modes[m].sensor, 1.0f,
		    sw.handoff.base.dst_wb, 0.5f, &dummy_ev, dummy_wb, &dummy_gated));

		/* Simulate +2.2 EV dark-to-bright transition with 35% WB shift + N+2/N+1 register latency */
		float rem_ev = 2.2f;
		float target_wb[3] = { sw.handoff.base.dst_wb[0] * 1.35f, 1.0f, sw.handoff.base.dst_wb[2] * 0.75f };
		uint32_t gated_cnt = 0u, settled_steps = 0u;
		for (int tick = 0; tick < 12 && !ms.converge.converged; tick++) {
			float ev_d = 0.0f, wb_out[3] = { 0 };
			bool gated = false;
			assert(cam_multicam_converge_step(&ms, sw.switch_epoch, modes[dst].sensor,
			    rem_ev, target_wb, 0.40f, &ev_d, wb_out, &gated));
			if (gated) {
				assert(ev_d == 0.0f);
				gated_cnt++;
			} else {
				settled_steps++;
				assert(ev_d >= 0.0f && ev_d <= 0.96f);
				rem_ev -= ev_d;
				if (fabsf(ev_d) > max_ev_seen) max_ev_seen = fabsf(ev_d);
				/* Enqueue resulting exposure write -> enforces N+2 (or N+1 for Macro)! */
				assert(cam_exp_pipe_enqueue(&ms.exp_pipe, sw.switch_epoch, 14000000ULL, 2.0f));
			}
			uint64_t e_ns = 0ULL; float g_x = 0.0f; bool inflight = false;
			assert(cam_exp_pipe_on_frame(&ms.exp_pipe, sw.switch_epoch, modes[dst].sensor,
			    &e_ns, &g_x, &inflight));
		}
		assert(ms.converge.converged && settled_steps == 3u);
		/* N+2 sensors MUST gate AE >= 2 ticks while command is in-flight; OV02F10 (N+1) gates 0 ticks! */
		if (modes[dst].delay == 2u) {
			assert(gated_cnt >= 2u);
		} else {
			assert(gated_cnt == 0u);
		}
		if (ms.converge.max_wb_step_pct > max_wb_seen) {
			max_wb_seen = ms.converge.max_wb_step_pct;
		}
		assert(rem_ev < 0.85f && rem_ev >= 0.0f); /* monotonic, zero overshoot */
	}
	printf("  [2C] First-3-frame smooth 5-mode convergence (max_ev=%.2f EV, max_wb=%.1f%%, pre_delay_skips=%u) PASS\n",
	    max_ev_seen, max_wb_seen, ms.converge.pre_delay_skips);
}

/* ---- 2D: Rapid Burst Memory Peak Guard (< 96 MiB << 368 MiB Jetsam & 0 B Leaks) ---- */
static void
test_2d_burst_memory_peak_guard(void)
{
	struct cam_zsl_ring zsl;
	cam_zsl_ring_init(&zsl);
	const size_t zsl_cap = 48ULL * 1024ULL * 1024ULL;
	cam_zsl_ring_set_budget(&zsl, zsl_cap);

	struct cam_burst_mem_guard guard;
	cam_burst_mem_guard_init(&guard, CAM_BURST_DEFAULT_USERLAND_BUDGET_BYTES);
	assert(guard.budget_bytes == 96ULL * 1024ULL * 1024ULL);

	/* Over-budget acquire rejected cleanly */
	assert(!cam_burst_mem_guard_try_acquire(&guard, 128ULL * 1024ULL * 1024ULL));
	assert(guard.budget_rejects == 1u && guard.live_bytes == 0ULL);

	/* Portrait lock-free budget enforcement: tight 2 MiB budget rejects 12MP cleanly with 0 live bytes! */
	camera_portrait_release_resources();
	camera_portrait_reset_mem_stats();
	const uint32_t PW = 4096u, PH = 3072u; /* 12MP = 18 MiB NV12 */
	uint8_t *big_y = (uint8_t *)malloc((size_t)PW * PH);
	uint8_t *big_uv = (uint8_t *)malloc((size_t)PW * (PH / 2u));
	uint8_t *pmask = (uint8_t *)calloc(1u, 128u * 96u);
	assert(big_y && big_uv && pmask);
	memset(big_y, 110, (size_t)PW * PH);
	memset(big_uv, 128, (size_t)PW * (PH / 2u));
	for (uint32_t r = 20u; r < 76u; r++) {
		for (uint32_t c = 36u; c < 92u; c++) pmask[r * 128u + c] = 255u;
	}

	camera_portrait_set_mem_budget(2ULL * 1024ULL * 1024ULL);
	assert(camera_portrait_get_mem_budget() == 2ULL * 1024ULL * 1024ULL);
	assert(!camera_portrait_apply_with_mask_nv12(big_y, PW, big_uv, PW, PW, PH,
	    pmask, 128u, 96u, 0.5f, 0.5f, 0.8f, true));
	struct camera_portrait_mem_stats pmst;
	camera_portrait_get_mem_stats(&pmst);
	assert(pmst.live_bytes == 0ULL && pmst.active_renders == 0u && pmst.oom_fallbacks >= 1u);

	/* Restore default 64 MiB portrait budget for rapid burst */
	camera_portrait_set_mem_budget(0ULL);
	assert(camera_portrait_get_mem_budget() == CAM_PORTRAIT_DEFAULT_MEM_BUDGET_BYTES);
	camera_portrait_reset_mem_stats();

	struct isp isp;
	isp_init(&isp);
	struct isp_tnr tnr;
	memset(&tnr, 0, sizeof(tnr));
	uint32_t udc_calls = 0u;
	isp_udc_stock_bridge_reset_stats();
	assert(isp_udc_stock_bridge_bind_rpc(w17_mock_udc_rpc, &udc_calls, NULL, NULL));

	/* 24-frame rapid mixed-resolution burst (1080p -> 12MP -> 1440x1080 UDC -> 12MP -> Macro) */
	const struct { uint32_t sensor; uint32_t w; uint32_t h; } burst_modes[4] = {
		{ 3u, 1920u, 1080u }, /* 3.0 MiB */
		{ 1u, 4096u, 3072u }, /* 18.0 MiB (triggers zero-realloc-spike free+malloc growth!) */
		{ 2u, 1440u, 1080u }, /* 2.2 MiB Front UDC */
		{ 0u, 1600u, 1200u }, /* 2.7 MiB Macro */
	};
	uint64_t peak_total = 0ULL;
	for (uint32_t seq = 1u; seq <= 24u; seq++) {
		uint32_t mi = (seq - 1u) % 4u;
		uint32_t s = burst_modes[mi].sensor;
		uint32_t bw = burst_modes[mi].w;
		uint32_t bh = burst_modes[mi].h;

		struct cam_zsl_meta zm;
		memset(&zm, 0, sizeof(zm));
		zm.sequence = seq;
		zm.pts_ns = (uint64_t)seq * 33333333ULL;
		zm.sensor = s;
		zm.width = bw;
		zm.height = bh;
		zm.af_settled = true;
		zm.ae_settled = true;
		zm.af_sharpness = 0.85f;
		assert(cam_zsl_ring_push(&zsl, &zm, big_y, bw, big_uv, bw));
		assert(cam_zsl_ring_resident_bytes(&zsl) <= zsl_cap);

		struct redwood_camera_frame cf;
		memset(&cf, 0, sizeof(cf));
		cf.sensor = s; cf.width = bw; cf.height = bh;
		cf.exposure_lines = 1200u; cf.line_ns = 5333u; cf.gain = 256u; cf.gain_unity = 256u;
		assert(isp_tnr_prepare(&tnr, &isp, &cf, (bw > 1920u ? 1920u : bw), (bh > 1080u ? 1080u : bh)));

		/* Acquire burst staging slice (e.g. 24 MiB DNG/MFNR staging) */
		uint64_t stage_bytes = (bw >= 4096u) ? (24ULL * 1024ULL * 1024ULL) : (4ULL * 1024ULL * 1024ULL);
		assert(cam_burst_mem_guard_try_acquire(&guard, stage_bytes));

		if (s == 2u) {
			struct isp_udc_stock_bridge_cfg ucfg;
			memset(&ucfg, 0, sizeof(ucfg));
			ucfg.preset = ISP_UDC_STOCK_PRESET_FAST;
			ucfg.pixel_format = ISP_UDC_FOURCC_420F;
			struct isp_udc_stock_bridge_result ures;
			assert(isp_udc_stock_dehaze_nv12(NULL, &ucfg, &isp, &cf, big_y, bw, big_uv, bw, bw, bh, &ures));
			assert((ures.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0x08u);
		}
		if (seq == 2u || seq == 18u) {
			/* 12MP Portrait shot during active burst */
			camera_portrait_on_sensor_switch(s);
			assert(camera_portrait_apply_with_mask_nv12(big_y, PW, big_uv, PW, PW, PH,
			    pmask, 128u, 96u, 0.5f, 0.5f, 0.8f, true));
		}

		camera_portrait_get_mem_stats(&pmst);
		uint64_t total_res = cam_burst_mem_guard_total_resident(&zsl,
		    isp_tnr_resident_bytes(&tnr), pmst.live_bytes, &guard);
		assert(total_res + pmst.peak_bytes < CAM_BURST_DEFAULT_USERLAND_BUDGET_BYTES);
		assert(total_res + pmst.peak_bytes < CAM_BURST_JETSAM_CEILING_BYTES);
		if (total_res > peak_total) peak_total = total_res;

		cam_burst_mem_guard_release(&guard, stage_bytes);
	}

	assert(udc_calls == 6u);
	assert(guard.live_bytes == 0ULL && guard.acquire_ok == 24u);

	/* Full teardown -> 0 B resident & 0 leaks across EVERY module */
	isp_tnr_destroy(&tnr);
	cam_zsl_ring_destroy(&zsl);
	isp_destroy(&isp);
	assert(isp_udc_stock_bridge_bind_rpc(NULL, NULL, NULL, NULL));
	camera_portrait_release_resources();
	camera_portrait_get_mem_stats(&pmst);
	assert(pmst.live_bytes == 0ULL && pmst.active_renders == 0u && pmst.alloc_calls == pmst.free_calls);
	assert(cam_burst_mem_guard_total_resident(&zsl, isp_tnr_resident_bytes(&tnr), pmst.live_bytes, &guard) == 0ULL);

	free(big_y); free(big_uv); free(pmask);
	printf("  [2D] 24-frame burst memory peak guard (peak_res=%.2f MiB, portrait_12MP_peak=%.2f MiB << 368 MiB, 0B leak) PASS\n",
	    (double)peak_total / (1024.0 * 1024.0), (double)pmst.peak_bytes / (1024.0 * 1024.0));
}

int
main(void)
{
	test_2a_display_p3_srgb_2020_dng_consistency();
	test_2b_white_text_zero_clipping_and_low_light();
	test_2c_first_3_frame_smooth_convergence();
	test_2d_burst_memory_peak_guard();
	printf("ALL WAVE 17 GATE 2 TESTS PASSED\n");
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
tsan17_udc_rpc(void *ctx, uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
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
tsan17_worker(void *arg)
{
	int tid = *(int *)arg;
	struct cam_multicam_sync ms;
	cam_multicam_sync_init(&ms, (uint32_t)(tid & 3), false);
	struct cam_burst_mem_guard guard;
	cam_burst_mem_guard_init(&guard, CAM_BURST_DEFAULT_USERLAND_BUDGET_BYTES);
	struct isp isp;
	isp_init(&isp);

	const uint32_t W = 64u, H = 48u;
	uint8_t *y = (uint8_t *)calloc(1u, (size_t)W * H);
	uint8_t *uv = (uint8_t *)calloc(1u, (size_t)W * (H / 2u));
	uint8_t *mask = (uint8_t *)calloc(1u, 32u * 24u);
	assert(y && uv && mask);
	memset(y, 120, (size_t)W * H);
	memset(uv, 128, (size_t)W * (H / 2u));
	memset(mask + 6u * 32u + 8u, 255, 16u);

	for (int it = 0; it < 20; it++) {
		uint32_t dst_s = (uint32_t)((tid + it) % 4);
		bool dst_isz = (dst_s == 1u) && ((it & 1) != 0);
		struct cam_multicam_switch_out sw;
		assert(cam_multicam_sync_switch(&ms, dst_s, dst_isz, &sw));

		float ccm_p3[9], ccm_srgb[9];
		assert(cam_sensor_stock_ccm_for_space(dst_s, sw.handoff.base.dst_cct, CAM_CS_DISPLAY_P3, ccm_p3));
		assert(cam_sensor_stock_ccm_for_space(dst_s, sw.handoff.base.dst_cct, CAM_CS_SRGB, ccm_srgb));
		isp_set_output_gamut(&isp, (it & 1) ? ISP_GAMUT_DISPLAY_P3 : ISP_GAMUT_SRGB);
		assert(isp_reset_cross_sensor_color_state(&isp, sw.handoff.base.dst_wb, ccm_srgb, 1.25f, true));

		float ev_d = 0.0f, wb_out[3] = { 0 };
		bool gated = false;
		assert(cam_multicam_converge_step(&ms, sw.switch_epoch, dst_s, 0.8f,
		    sw.handoff.base.dst_wb, 0.45f, &ev_d, wb_out, &gated));

		struct isp_white_text_metrics tm;
		assert(isp_eval_white_text_fidelity_nv12(y, W, uv, W, W, H, false, &tm));

		assert(cam_burst_mem_guard_try_acquire(&guard, 4ULL * 1024ULL * 1024ULL));
		camera_portrait_on_sensor_switch(dst_s);
		if ((it % 4) == 0) {
			/* Concurrent portrait renders sharing lock-free atomic budget */
			(void)camera_portrait_apply_with_mask_nv12(y, W, uv, W, W, H,
			    mask, 32u, 24u, 0.5f, 0.5f, 0.7f, true);
		}
		if (dst_s == 2u) {
			struct isp_udc_stock_bridge_cfg cfg;
			memset(&cfg, 0, sizeof(cfg));
			cfg.preset = ISP_UDC_STOCK_PRESET_FAST;
			cfg.pixel_format = ISP_UDC_FOURCC_420F;
			struct isp_udc_stock_bridge_result res;
			assert(isp_udc_stock_dehaze_nv12(NULL, &cfg, &isp, NULL, y, W, uv, W, W, H, &res));
			assert((res.flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0x08u);
		}
		cam_burst_mem_guard_release(&guard, 4ULL * 1024ULL * 1024ULL);
	}
	assert(guard.live_bytes == 0ULL);
	isp_destroy(&isp);
	free(y); free(uv); free(mask);
	return NULL;
}

int
main(void)
{
	camera_portrait_set_threads(2u);
	camera_portrait_set_mem_budget(CAM_PORTRAIT_DEFAULT_MEM_BUDGET_BYTES);
	camera_portrait_reset_mem_stats();
	isp_udc_stock_bridge_reset_stats();
	assert(isp_udc_stock_bridge_bind_rpc(tsan17_udc_rpc, NULL, NULL, NULL));

	pthread_t th[4];
	int ids[4] = { 0, 1, 2, 3 };
	for (int i = 0; i < 4; i++) assert(pthread_create(&th[i], NULL, tsan17_worker, &ids[i]) == 0);
	for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);

	assert(isp_udc_stock_bridge_bind_rpc(NULL, NULL, NULL, NULL));
	camera_portrait_release_resources();
	struct camera_portrait_mem_stats ms;
	camera_portrait_get_mem_stats(&ms);
	assert(ms.live_bytes == 0ULL && ms.active_renders == 0u);
	printf("ALL WAVE 17 GATE 3 TSAN STRESS TESTS PASSED\n");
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
    with tempfile.TemporaryDirectory(prefix="w17_asan_") as td:
        tdir = Path(td)
        make_ioccom_stub(tdir)
        harness = tdir / "harness_w17.c"
        harness.write_text(GATE2_HARNESS_C, "utf-8")
        for cc in compilers:
            bin_path = tdir / f"w17_asan_{Path(cc).name}"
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
            assert "ALL WAVE 17 GATE 2 TESTS PASSED" in out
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
    with tempfile.TemporaryDirectory(prefix="w17_tsan_") as td:
        tdir = Path(td)
        make_ioccom_stub(tdir)
        harness = tdir / "tsan_w17.c"
        harness.write_text(GATE3_TSAN_HARNESS_C, "utf-8")
        for cc in compilers:
            bin_path = tdir / f"w17_tsan_{Path(cc).name}"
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
            assert "ALL WAVE 17 GATE 3 TSAN STRESS TESTS PASSED" in out
            print(f"  [PASS] Gate 3 ({Path(cc).name}): TSan 0 data races")


def gate4_arm64e_ios_cross_compile() -> None:
    print("=== Gate 4: Real iOS arm64e Cross-Compile & 0 PrivateFrameworks Audit ===")
    if not ARM64E_CLANG.is_file() or not IOS_SDK.is_dir():
        print("  [SKIP] Gate 4: arm64e clang-24 or iPhoneOS.sdk not present on this host")
        return
    userland = ROOT / "userland"
    bsd_sys = ROOT / "patches/xnu-12377/added/bsd/sys"
    with tempfile.TemporaryDirectory(prefix="w17_arm64e_") as td:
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
    print("=== WAVE 17 HOST VERIFICATION SUITE: ALL GATES PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
