#!/usr/bin/env python3
"""
NX789J Wave 21 Camera Stock-Parity Closure Host Suite:
  1. End-to-End Display P3 (P3_D65) Still & Preview Color Pipeline (CIE 1931 D65 colorimetric exactness)
  2. Complete 23G90 CMCapture EXIF Metadata Propagation (top-level kFigCaptureStreamMetadata_* + Stream Props)
  3. cam3ad Multi-Sensor Session Guard (eliminates false s2/s3 tuning unavailable blacklisting during still renders)

Strictly obeys docs/cam_eval/CAMERA_STOCK_PARITY_RULES.md Stock-First rules:
  - Pure CIE 1931 D65 colorimetric gamut transform ONLY (zero custom C tone curves / quality hacks)
  - Stock libdehaze_nvx.so & Spectra Titan 980 M4/M3+M4 receive native sRGB NV12 before P3 conversion
  - Dual-compiler (clang-18 + gcc) -std=c11 -O2 -Wall -Wextra -Werror ASan+LSan+UBSan + 4T TSan
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ISP_H = ROOT / "userland/camera_isp.h"
ISP_C = ROOT / "userland/camera_isp.c"
ISP_GPU_C = ROOT / "userland/camera_isp_gpu.c"
DEV_C = ROOT / "userland/camera_device.c"
STREAM_INC = ROOT / "userland/camera_device_stream.inc"
INJECT_C = ROOT / "userland/inject_torch26.c"


def extract_block(src: str, begin_marker: str, end_marker: str) -> str:
    i = src.find(begin_marker)
    j = src.find(end_marker)
    assert i >= 0 and j > i, f"Missing marker block {begin_marker} .. {end_marker}"
    return src[i : j + len(end_marker)]


def gate1_static_and_contracts() -> tuple[str, str, str, str]:
    print("=== Gate 1: Wave 21 Static Hygiene, Display P3, 23G90 EXIF & cam3ad Guard Contracts ===")
    forbidden = "anni" + "bale"
    for p in (ISP_H, ISP_C, ISP_GPU_C, DEV_C, STREAM_INC, INJECT_C, Path(__file__)):
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        txt = raw.decode("utf-8", errors="strict")
        assert forbidden not in txt.lower(), f"Forbidden token in {p}"

    isp_h = ISP_H.read_text(encoding="utf-8")
    isp_c = ISP_C.read_text(encoding="utf-8")
    gpu_c = ISP_GPU_C.read_text(encoding="utf-8")
    dev_c = DEV_C.read_text(encoding="utf-8")
    stream_inc = STREAM_INC.read_text(encoding="utf-8")
    inj_c = INJECT_C.read_text(encoding="utf-8")

    # 1. Exact 23G90 CMCaptureCore EXIF top-level symbol names (verified via nm -u on 23G90 CMCapture)
    for sym in (
        "kFigCaptureStreamMetadata_FocalLength",
        "kFigCaptureStreamMetadata_FocalLenIn35mmFilm",
        "kFigCaptureStreamMetadata_Fnumber",
        "kFigCaptureStreamMetadata_ISOSpeedRating",
        "kFigCaptureStreamMetadata_ISOBase",
        "kFigCaptureStreamMetadata_BrightnessValue",
        "kFigCaptureStreamMetadata_DigitalZoomRatio",
    ):
        assert f'"{sym}"' in dev_c, f"Missing verified 23G90 EXIF symbol in camera_device.c: {sym}"
    # Guard against common casing/plurality typos that silently fail dlsym() on iOS 26!
    assert '"kFigCaptureStreamMetadata_FNumber"' not in dev_c, "Typo: 23G90 uses lowercase Fnumber"
    assert '"kFigCaptureStreamMetadata_ISOSpeedRatings"' not in dev_c, "Typo: 23G90 uses singular ISOSpeedRating"

    # 2. Stream ReadOnly optical properties queried by -[BWFigVideoCaptureStream initWithCaptureStream:]
    for tok in (
        '{ "FocalLength", "Number", "ReadOnly" }',
        '{ "LensFNumber", "Number", "ReadOnly" }',
        'key_is(key, "FocalLength")',
        'key_is(key, "LensFNumber")',
        "cam_stream_lens_specs(",
    ):
        assert tok in dev_c, f"Missing ReadOnly lens property contract in camera_device.c: {tok}"

    # 3. Display P3 (P3_D65) negotiation contracts in camera_device.c & inject_torch26.c
    for tok in (
        "colour_attachments_p3(void)",
        "colour_attachments_p3_video_info(void)",
        "colour_attachments_p3_video(void)",
        "colour_attachments_video_info(void)",
        "kCVImageBufferColorPrimaries_P3_D65",
        "cs_sdr_cached = CFArrayCreate(NULL, (const void **)cs_arr, 2, &kCFTypeArrayCallBacks);",
        "bool            color_space_explicit;",
        "s->color_space_explicit = true;",
    ):
        assert tok in dev_c, f"Missing Display P3 negotiation contract in camera_device.c: {tok}"

    # Ensure colour_attachments_p3() uses exact 3-key +[BWVideoFormat pixelBufferAttachmentsForColorSpaceProperties:3]
    p3_fn_idx = dev_c.index("colour_attachments_p3(void)")
    p3_fn_end = dev_c.index("colour_attachments_p3_video_info(void)", p3_fn_idx)
    p3_fn_body = dev_c[p3_fn_idx:p3_fn_end]
    for tok in (
        "kCVImageBufferColorPrimaries_P3_D65",
        "kCVImageBufferYCbCrMatrix_ITU_R_601_4",
        "kCVImageBufferTransferFunction_ITU_R_709_2",
    ):
        assert tok in p3_fn_body, f"colour_attachments_p3() missing 23G90 key: {tok}"

    torch_cs_blk = extract_block(inj_c, "/* REDWOOD_TORCH_W21_CS_BEGIN */", "/* REDWOOD_TORCH_W21_CS_END */")
    assert "rw_clamp_source_color_space(cs, hdr10_video_enabled(), fmt8 != nil)" in inj_c
    assert "cs = rw_clamp_source_color_space(cs, hdr10_video_enabled(), false);" in inj_c

    # 4. Colorimetric P3 pixel conversion in camera_isp.{h,c} & camera_isp_gpu.c
    assert "isp_convert_nv12_srgb_to_p3_slice(" in isp_h
    assert "isp_convert_nv12_srgb_to_p3(" in isp_h
    assert "isp_convert_nv12_srgb_to_p3_slice(" in isp_c
    assert "kSrgbToDisplayP3[0][0]" in isp_c
    assert "isp->output_gamut == ISP_GAMUT_DISPLAY_P3" in gpu_c
    assert "0.8224620f, 0.1775380f, 0.0000000f" in gpu_c

    # 5. camera_device_stream.inc wiring & zero legacy one-strike blacklist
    w8_blk = extract_block(stream_inc, "/* REDWOOD_STREAM_W8_HDR_SLOMO_BEGIN */", "/* REDWOOD_STREAM_W8_HDR_SLOMO_END */")
    w21_exif_blk = extract_block(stream_inc, "/* REDWOOD_STREAM_W21_EXIF_P3_BEGIN */", "/* REDWOOD_STREAM_W21_EXIF_P3_END */")
    w21_guard_blk = extract_block(stream_inc, "/* REDWOOD_STREAM_W21_CAM3AD_POLICY_BEGIN */", "/* REDWOOD_STREAM_W21_CAM3AD_POLICY_END */")
    assert "cam3ad_failed_sensor" not in stream_inc, "Legacy one-strike cam3ad_failed_sensor must be removed!"
    for tok in (
        "CAM_COLOR_TAG_P3_D65_FULL",
        "CAM_COLOR_TAG_P3_D65_VIDEO",
        "colour_attachments_for_tag(",
        "isp_set_output_gamut(&render_isp, (f->sensor == 2u) ? ISP_GAMUT_SRGB : target_gamut);",
        "isp_gpu_render_nv12(&render_isp,",
        "(used_spectra || f->sensor == 2u)",
        "isp_convert_nv12_srgb_to_p3_slice(",
        "j->color_space = cam_resolve_still_color_space(",
        "REDWOOD_STILL_SRGB",
        "cam3ad_guard_should_hold_for_still(&cam3ad_guard,",
        "cam3ad_guard_on_reset_ok(&cam3ad_guard,",
        "cam3ad_guard_on_reset_fail(&cam3ad_guard,",
        "cam3ad_guard_should_preserve_3a_during_reconnect(&cam3ad_guard,",
        "MD_OPT_FOCAL_LENGTH",
        "MD_OPT_FOCAL_LEN_35MM",
        "MD_OPT_FNUMBER",
        "MD_OPT_ISO_SPEED",
        "MD_OPT_BRIGHTNESS",
    ):
        assert tok in stream_inc, f"Missing Wave 21 wiring in camera_device_stream.inc: {tok}"

    print("  [PASS] Gate 1: All Wave 21 static hygiene, P3, 23G90 EXIF & cam3ad guard contracts verified")
    return w8_blk, w21_exif_blk, w21_guard_blk, torch_cs_blk


C_HARNESS_HEAD = r"""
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
#include "camera_isp_gpu.h"
"""

C_HARNESS_TAIL = r"""
/* Exact inverse of kSrgbToDisplayP3 (Display P3 linear -> sRGB linear, CIE 1931 D65) */
static const double kP3ToSrgb[3][3] = {
	{  1.2249401762805588, -0.2249401762805588,  0.0000000000000000 },
	{ -0.0420569547096885,  1.0420569547096885,  0.0000000000000000 },
	{ -0.0196375545903344, -0.0786360455506323,  1.0982736001409667 },
};

static double srgb_eotf(double u)
{
	if (u <= 0.0) return 0.0;
	if (u >= 1.0) return 1.0;
	return (u <= 0.04045) ? (u / 12.92) : pow((u + 0.055) / 1.055, 2.4);
}

static double srgb_oetf(double l)
{
	if (l <= 0.0) return 0.0;
	if (l >= 1.0) return 1.0;
	return (l <= 0.0031308) ? (12.92 * l) : (1.055 * pow(l, 1.0 / 2.4) - 0.055);
}

static uint8_t clamp_u8_d(double v, double lo, double hi)
{
	if (v < lo) v = lo;
	if (v > hi) v = hi;
	return (uint8_t)lround(v);
}

static void encode_nv12_solid(uint8_t *y, size_t ys, uint8_t *uv, size_t uvs,
    uint32_t w, uint32_t h, uint8_t r, uint8_t g, uint8_t b, bool video_range)
{
	uint8_t yv, cbv, crv;
	if (!video_range) {
		yv  = clamp_u8_d(0.299 * r + 0.587 * g + 0.114 * b, 0.0, 255.0);
		cbv = clamp_u8_d(128.0 - 0.168736 * r - 0.331264 * g + 0.5 * b, 0.0, 255.0);
		crv = clamp_u8_d(128.0 + 0.5 * r - 0.418688 * g - 0.081312 * b, 0.0, 255.0);
	} else {
		yv  = clamp_u8_d(16.0 + (219.0 / 255.0) * (0.2126 * r + 0.7152 * g + 0.0722 * b), 16.0, 235.0);
		cbv = clamp_u8_d(128.0 + (224.0 / 255.0) * (-0.114572 * r - 0.385428 * g + 0.5 * b), 16.0, 240.0);
		crv = clamp_u8_d(128.0 + (224.0 / 255.0) * ( 0.5 * r - 0.454153 * g - 0.045847 * b), 16.0, 240.0);
	}
	for (uint32_t row = 0u; row < h; row++) {
		memset(y + (size_t)row * ys, yv, w);
	}
	for (uint32_t row = 0u; row < h / 2u; row++) {
		uint8_t *p = uv + (size_t)row * uvs;
		for (uint32_t col = 0u; col < w; col += 2u) {
			p[col] = cbv;
			p[col + 1u] = crv;
		}
	}
}

static void decode_nv12_px(uint8_t yv, uint8_t cbv, uint8_t crv, bool video_range,
    double *r_out, double *g_out, double *b_out)
{
	double cb = (double)cbv - 128.0;
	double cr = (double)crv - 128.0;
	double r, g, b;
	if (!video_range) {
		double yf = (double)yv;
		r = yf + 1.402 * cr;
		g = yf - 0.344136 * cb - 0.714136 * cr;
		b = yf + 1.772 * cb;
	} else {
		double yf = ((double)yv - 16.0) * (255.0 / 219.0);
		r = yf + (255.0 / 224.0) * 1.5748 * cr;
		g = yf - (255.0 / 224.0) * (0.187324 * cb + 0.468124 * cr);
		b = yf + (255.0 / 224.0) * 1.8556 * cb;
	}
	if (r < 0.0) r = 0.0; else if (r > 255.0) r = 255.0;
	if (g < 0.0) g = 0.0; else if (g > 255.0) g = 255.0;
	if (b < 0.0) b = 0.0; else if (b > 255.0) b = 255.0;
	*r_out = r; *g_out = g; *b_out = b;
}

static void test_2a_p3_nv12_colorimetry(void)
{
	/* Bounds & invalid-argument rejection */
	uint8_t dummy_y[64], dummy_uv[32];
	memset(dummy_y, 128, sizeof(dummy_y));
	memset(dummy_uv, 128, sizeof(dummy_uv));
	assert(!isp_convert_nv12_srgb_to_p3_slice(NULL, 8, dummy_uv, 8, 8, 8, 0, 8, false));
	assert(!isp_convert_nv12_srgb_to_p3_slice(dummy_y, 8, NULL, 8, 8, 8, 0, 8, false));
	assert(!isp_convert_nv12_srgb_to_p3_slice(dummy_y, 8, dummy_uv, 8, 7, 8, 0, 8, false));
	assert(!isp_convert_nv12_srgb_to_p3_slice(dummy_y, 8, dummy_uv, 8, 8, 7, 0, 6, false));
	assert(!isp_convert_nv12_srgb_to_p3_slice(dummy_y, 6, dummy_uv, 8, 8, 8, 0, 8, false));
	assert(!isp_convert_nv12_srgb_to_p3_slice(dummy_y, 8, dummy_uv, 6, 8, 8, 0, 8, false));
	assert(!isp_convert_nv12_srgb_to_p3_slice(dummy_y, 8, dummy_uv, 8, 8, 8, 4, 4, false));
	assert(!isp_convert_nv12_srgb_to_p3_slice(dummy_y, 8, dummy_uv, 8, 8, 8, 1, 8, false));
	assert(!isp_convert_nv12_srgb_to_p3_slice(dummy_y, 8, dummy_uv, 8, 8, 8, 0, 10, false));
	assert(!isp_convert_nv12_srgb_to_p3_slice(dummy_y, 16386, dummy_uv, 16386, 16386, 4, 0, 4, false));

	const uint32_t w = 32u, h = 16u;
	const size_t ys = 128u, uvs = 128u; /* 128-byte aligned IOSurface stride */
	uint8_t *y = calloc(h, ys);
	uint8_t *uv = calloc(h / 2u, uvs);
	assert(y != NULL && uv != NULL);

	/* 1. Neutral grays MUST be bit-exact identity in both full-range and video-range */
	const uint8_t grays[] = { 0, 16, 42, 100, 128, 180, 235, 255 };
	for (int vr = 0; vr <= 1; vr++) {
		for (size_t gi = 0; gi < sizeof(grays); gi++) {
			uint8_t gval = grays[gi];
			for (uint32_t r = 0u; r < h; r++) memset(y + r * ys, gval, w);
			for (uint32_t r = 0u; r < h / 2u; r++) memset(uv + r * uvs, 128, w);
			assert(isp_convert_nv12_srgb_to_p3(y, ys, uv, uvs, w, h, vr != 0));
			for (uint32_t r = 0u; r < h; r++) {
				for (uint32_t c = 0u; c < w; c++) {
					assert(y[r * ys + c] == gval);
				}
			}
			for (uint32_t r = 0u; r < h / 2u; r++) {
				for (uint32_t c = 0u; c < w; c++) {
					assert(uv[r * uvs + c] == 128u);
				}
			}
		}
	}

	/* 2. Exact CIE 1931 D65 colorimetric roundtrip (sRGB -> P3 NV12 -> inverse P3->sRGB) */
	const uint8_t colors[][3] = {
		{ 255,   0,   0 }, /* sRGB pure red */
		{   0, 255,   0 }, /* sRGB pure green */
		{   0,   0, 255 }, /* sRGB pure blue */
		{ 255, 255,   0 }, /* yellow */
		{   0, 255, 255 }, /* cyan */
		{ 255,   0, 255 }, /* magenta */
		{ 194, 150, 130 }, /* Macbeth light skin */
		{  87, 108,  67 }, /* Macbeth foliage */
		{  98, 122, 157 }, /* Macbeth blue sky */
		{ 214, 126,  44 }, /* Macbeth orange */
	};
	double max_p3_err_full = 0.0, max_p3_err_vid = 0.0;
	double max_lin_err = 0.0, max_macbeth_srgb_err = 0.0;
	const double kS2P[3][3] = {
		{ 0.8224620, 0.1775380, 0.0000000 },
		{ 0.0331942, 0.9668058, 0.0000000 },
		{ 0.0170826, 0.0723974, 0.9105200 },
	};
	for (int vr = 0; vr <= 1; vr++) {
		for (size_t ci = 0; ci < sizeof(colors) / sizeof(colors[0]); ci++) {
			uint8_t sr = colors[ci][0], sg = colors[ci][1], sb = colors[ci][2];
			encode_nv12_solid(y, ys, uv, uvs, w, h, sr, sg, sb, vr != 0);
			assert(isp_convert_nv12_srgb_to_p3(y, ys, uv, uvs, w, h, vr != 0));

			/* Decode Display P3 RGB and compare against exact analytical CIE 1931 D65 P3 reference */
			double pr, pg, pb;
			decode_nv12_px(y[0], uv[0], uv[1], vr != 0, &pr, &pg, &pb);
			double elr = srgb_eotf((double)sr / 255.0);
			double elg = srgb_eotf((double)sg / 255.0);
			double elb = srgb_eotf((double)sb / 255.0);
			double ref_pr = srgb_oetf(kS2P[0][0]*elr + kS2P[0][1]*elg + kS2P[0][2]*elb) * 255.0;
			double ref_pg = srgb_oetf(kS2P[1][0]*elr + kS2P[1][1]*elg + kS2P[1][2]*elb) * 255.0;
			double ref_pb = srgb_oetf(kS2P[2][0]*elr + kS2P[2][1]*elg + kS2P[2][2]*elb) * 255.0;
			double p3_err = fmax(fabs(pr - ref_pr), fmax(fabs(pg - ref_pg), fabs(pb - ref_pb)));
			if (vr == 0) {
				if (p3_err > max_p3_err_full) max_p3_err_full = p3_err;
				assert(p3_err <= 2.5);
			} else {
				if (p3_err > max_p3_err_vid) max_p3_err_vid = p3_err;
				assert(p3_err <= 3.0);
			}
			if (ci == 0) {
				/* sRGB pure red (255,0,0) in Display P3 MUST map near ~(234, 51, 35) — never (255,0,0)! */
				assert(pr >= 228.0 && pr <= 240.0);
				assert(pg >= 45.0 && pg <= 58.0);
				assert(pb >= 28.0 && pb <= 42.0);
			}
			/* Invert P3 -> sRGB linear and confirm zero colorimetric drift */
			double plr = srgb_eotf(pr / 255.0);
			double plg = srgb_eotf(pg / 255.0);
			double plb = srgb_eotf(pb / 255.0);
			double slr = kP3ToSrgb[0][0] * plr + kP3ToSrgb[0][1] * plg + kP3ToSrgb[0][2] * plb;
			double slg = kP3ToSrgb[1][0] * plr + kP3ToSrgb[1][1] * plg + kP3ToSrgb[1][2] * plb;
			double slb = kP3ToSrgb[2][0] * plr + kP3ToSrgb[2][1] * plg + kP3ToSrgb[2][2] * plb;
			double lin_e = fmax(fabs(slr - elr), fmax(fabs(slg - elg), fabs(slb - elb)));
			if (lin_e > max_lin_err) max_lin_err = lin_e;
			assert(lin_e <= 0.025);
			if (ci >= 6) {
				double rr = srgb_oetf(slr) * 255.0;
				double rg = srgb_oetf(slg) * 255.0;
				double rb = srgb_oetf(slb) * 255.0;
				double mb_e = fmax(fabs(rr - (double)sr), fmax(fabs(rg - (double)sg), fabs(rb - (double)sb)));
				if (mb_e > max_macbeth_srgb_err) max_macbeth_srgb_err = mb_e;
				assert(mb_e <= 3.0);
			}
		}
	}

	/* 3. Multi-slice bit-exact equivalence against full-frame conversion */
	const uint32_t sw = 64u, sh = 48u;
	uint8_t *y_a = calloc(sh, ys), *uv_a = calloc(sh / 2u, uvs);
	uint8_t *y_b = calloc(sh, ys), *uv_b = calloc(sh / 2u, uvs);
	assert(y_a && uv_a && y_b && uv_b);
	for (uint32_t r = 0u; r < sh; r++) {
		for (uint32_t c = 0u; c < sw; c++) {
			y_a[r * ys + c] = (uint8_t)((r * 5u + c * 3u) & 255u);
		}
	}
	for (uint32_t r = 0u; r < sh / 2u; r++) {
		for (uint32_t c = 0u; c < sw; c += 2u) {
			uv_a[r * uvs + c]      = (uint8_t)(48u + ((r * 7u + c) & 127u));
			uv_a[r * uvs + c + 1u] = (uint8_t)(64u + ((r * 11u + c * 3u) & 127u));
		}
	}
	memcpy(y_b, y_a, (size_t)sh * ys);
	memcpy(uv_b, uv_a, (size_t)(sh / 2u) * uvs);
	assert(isp_convert_nv12_srgb_to_p3(y_a, ys, uv_a, uvs, sw, sh, false));
	for (uint32_t s = 0u; s < 4u; s++) {
		assert(isp_convert_nv12_srgb_to_p3_slice(y_b, ys, uv_b, uvs, sw, sh, s * 12u, (s + 1u) * 12u, false));
	}
	assert(memcmp(y_a, y_b, (size_t)sh * ys) == 0);
	assert(memcmp(uv_a, uv_b, (size_t)(sh / 2u) * uvs) == 0);
	free(y_a); free(uv_a); free(y_b); free(uv_b);
	free(y); free(uv);
	printf("PASS 2A: Display P3 NV12 colorimetry (neutral=0 LSB, p3_full_err=%.2f, p3_vid_err=%.2f, lin_err=%.4f, macbeth_err=%.2f/255, 4-slice exact)\n",
	    max_p3_err_full, max_p3_err_vid, max_lin_err, max_macbeth_srgb_err);
}

static void test_2b_gpu_gamut_parity(void)
{
	struct isp isp;
	isp_init(&isp);
	isp.wb[0] = 1.65f; isp.wb[1] = 1.00f; isp.wb[2] = 1.82f;
	isp.digital = 1.25f;
	const float ccm[9] = {
		 1.45f, -0.35f, -0.10f,
		-0.15f,  1.30f, -0.15f,
		 0.05f, -0.45f,  1.40f,
	};
	isp_set_ccm(&isp, ccm);

	struct redwood_camera_frame f;
	memset(&f, 0, sizeof(f));
	f.width = 4096u; f.height = 3072u; f.stride = 5120u;
	f.black = 64u; f.bayer = 0u; f.gain = 256u; f.gain_unity = 256u;

	struct isp_gpu_params p_srgb, p_p3, p_2020;
	isp_set_output_gamut(&isp, ISP_GAMUT_SRGB);
	assert(isp_gpu_fill_params(&p_srgb, &isp, &f, 4096u, 3072u, 4096u, 4096u, false, true));

	isp_set_output_gamut(&isp, ISP_GAMUT_DISPLAY_P3);
	assert(isp_gpu_fill_params(&p_p3, &isp, &f, 4096u, 3072u, 4096u, 4096u, false, true));

	isp_set_output_gamut(&isp, ISP_GAMUT_BT2020);
	assert(isp_gpu_fill_params(&p_2020, &isp, &f, 4096u, 3072u, 4096u, 4096u, true, true));

	const float kP3[3][3] = {
		{ 0.8224620f, 0.1775380f, 0.0000000f },
		{ 0.0331942f, 0.9668058f, 0.0000000f },
		{ 0.0170826f, 0.0723974f, 0.9105200f },
	};
	for (int j = 0; j < 3; j++) {
		float e0 = kP3[0][0] * p_srgb.m0[j] + kP3[0][1] * p_srgb.m1[j] + kP3[0][2] * p_srgb.m2[j];
		float e1 = kP3[1][0] * p_srgb.m0[j] + kP3[1][1] * p_srgb.m1[j] + kP3[1][2] * p_srgb.m2[j];
		float e2 = kP3[2][0] * p_srgb.m0[j] + kP3[2][1] * p_srgb.m1[j] + kP3[2][2] * p_srgb.m2[j];
		assert(fabsf(p_p3.m0[j] - e0) < 1e-6f);
		assert(fabsf(p_p3.m1[j] - e1) < 1e-6f);
		assert(fabsf(p_p3.m2[j] - e2) < 1e-6f);
	}
	/* Neutral sensor input (1/wb_r, 1/wb_g, 1/wb_b) MUST stay neutral in P3 AND BT.2020 */
	float in_n[3] = { 1.0f / isp.wb[0], 1.0f, 1.0f / isp.wb[2] };
	float r_p3 = p_p3.m0[0]*in_n[0] + p_p3.m0[1]*in_n[1] + p_p3.m0[2]*in_n[2];
	float g_p3 = p_p3.m1[0]*in_n[0] + p_p3.m1[1]*in_n[1] + p_p3.m1[2]*in_n[2];
	float b_p3 = p_p3.m2[0]*in_n[0] + p_p3.m2[1]*in_n[1] + p_p3.m2[2]*in_n[2];
	assert(fabsf(r_p3 - g_p3) < 1e-5f && fabsf(g_p3 - b_p3) < 1e-5f);

	float r_20 = p_2020.m0[0]*in_n[0] + p_2020.m0[1]*in_n[1] + p_2020.m0[2]*in_n[2];
	float g_20 = p_2020.m1[0]*in_n[0] + p_2020.m1[1]*in_n[1] + p_2020.m1[2]*in_n[2];
	float b_20 = p_2020.m2[0]*in_n[0] + p_2020.m2[1]*in_n[1] + p_2020.m2[2]*in_n[2];
	assert(fabsf(r_20 - g_20) < 1e-5f && fabsf(g_20 - b_20) < 1e-5f);
	printf("PASS 2B: Adreno 830 GPU isp_gpu_fill_params exact P3_D65 & BT.2020 gamut composition\n");
}

static void test_2c_colorspace_and_tags(void)
{
	/* inject_torch26 source ColorSpace clamp */
	assert(rw_clamp_source_color_space(0, false, false) == 0);
	assert(rw_clamp_source_color_space(0, false, true)  == 0);
	assert(rw_clamp_source_color_space(1, false, false) == 1);
	assert(rw_clamp_source_color_space(1, false, true)  == 1); /* CRITICAL: P3_D65 preserved after 10->8bit coerce! */
	assert(rw_clamp_source_color_space(2, false, true)  == 1); /* HDR HLG steps down to P3_D65, not sRGB */
	assert(rw_clamp_source_color_space(3, false, true)  == 1);
	assert(rw_clamp_source_color_space(-5, false, false) == 0);
	assert(rw_clamp_source_color_space(2, true, false)  == 2);
	assert(rw_clamp_source_color_space(3, true, false)  == 3);

	const uint32_t pf_420f = 0x34323066u, pf_420v = 0x34323076u;
	const uint32_t pf_x420 = 0x78343230u, pf_xf20 = 0x78663230u, pf_bgra = 0x42475241u;

	/* Still ColorSpace resolver */
	assert(cam_resolve_still_color_space(1, true,  pf_420f, false) == 1);
	assert(cam_resolve_still_color_space(0, false, pf_420f, false) == 1); /* unset -> P3_D65 wide color default */
	assert(cam_resolve_still_color_space(0, true,  pf_420f, false) == 0); /* explicit sRGB respected */
	assert(cam_resolve_still_color_space(1, true,  pf_420f, true)  == 0); /* REDWOOD_STILL_SRGB kill-switch */
	assert(cam_resolve_still_color_space(1, true,  pf_bgra, false) == 0); /* BGRA stays BT.709 */
	assert(cam_resolve_still_color_space(2, true,  pf_420f, false) == 1); /* 8-bit still on HDR stream -> P3_D65 */
	assert(cam_resolve_still_color_space(2, true,  pf_x420, false) == 2); /* 10-bit HLG preserved */

	/* Color tag mode selection */
	assert(cam_select_color_tag_mode(pf_420f, 1, false) == CAM_COLOR_TAG_P3_D65_FULL);
	assert(strcmp(cam_color_tag_name(CAM_COLOR_TAG_P3_D65_FULL), "P3_FULL") == 0);
	assert(cam_select_color_tag_mode(pf_420v, 1, false) == CAM_COLOR_TAG_P3_D65_VIDEO);
	assert(strcmp(cam_color_tag_name(CAM_COLOR_TAG_P3_D65_VIDEO), "P3_VID") == 0);
	assert(cam_select_color_tag_mode(pf_xf20, 1, false) == CAM_COLOR_TAG_P3_D65_FULL);
	assert(cam_select_color_tag_mode(pf_x420, 1, false) == CAM_COLOR_TAG_P3_D65_VIDEO);
	/* Legacy invariants unchanged */
	assert(cam_select_color_tag_mode(pf_420f, 0, false) == CAM_COLOR_TAG_SRGB_601_FULL);
	assert(cam_select_color_tag_mode(pf_420v, 0, false) == CAM_COLOR_TAG_BT709_VIDEO);
	assert(cam_select_color_tag_mode(pf_x420, 2, true)  == CAM_COLOR_TAG_BT2020_HLG);
	assert(cam_select_color_tag_mode(pf_x420, 3, true)  == CAM_COLOR_TAG_BT2020_PQ);
	assert(cam_select_color_tag_mode(pf_bgra, 1, false) == CAM_COLOR_TAG_BGRA_709);

	enum isp_color_gamut g = ISP_GAMUT_SRGB;
	assert(isp_hdr_mode_for_color_space(1, false, &g) == ISP_HDR_SDR_709 && g == ISP_GAMUT_DISPLAY_P3);
	assert(isp_hdr_mode_for_color_space(0, false, &g) == ISP_HDR_SDR_709 && g == ISP_GAMUT_SRGB);

	/* Verify P3_FULL & P3_VID format cleanly in HFR/HDR pacing telemetry */
	struct cam_hfr_hdr_pacing_monitor mon;
	cam_pacing_mon_init(&mon, 4096u, 3072u, 30u, CAM_COLOR_TAG_P3_D65_FULL);
	assert(cam_pacing_report_cadence(30u) == 150u);
	cam_pacing_mon_step(&mon, 1ULL, 1000000000ULL, 33333333ULL, 4096u, 3072u, 30u,
	    CAM_COLOR_TAG_P3_D65_FULL, false, 0ULL, true);
	cam_pacing_mon_step(&mon, 2ULL, 1033333333ULL, 33333333ULL, 4096u, 3072u, 30u,
	    CAM_COLOR_TAG_P3_D65_VIDEO, false, 0ULL, true);
	char mbuf[256];
	assert(cam_pacing_mon_format(&mon, mbuf, sizeof(mbuf)) > 0);
	assert(strstr(mbuf, "ctag=P3_VID") != NULL);
	printf("PASS 2C: Source ColorSpace clamp, still P3 resolver & color tag mode verified\n");
}

static void test_2d_exif_optics_iso_bv(void)
{
	struct cam_exif_optics opt;
	/* s1 1x Wide (eval_iq 1x range 19..36) */
	cam_compute_exif_optics(1u, false, 1.0f, &opt);
	assert(fabs(opt.focal_length_mm - 5.43) < 1e-6);
	assert(fabs(opt.f_number - 1.88) < 1e-6);
	assert(opt.focal_len_35mm == 24 && opt.base_iso == 100 && fabs(opt.digital_zoom_ratio - 1.0) < 1e-6);

	/* s1 2x ISZ (eval_iq 2x range >=40) */
	cam_compute_exif_optics(1u, true, 2.0f, &opt);
	assert(fabs(opt.focal_length_mm - 5.43) < 1e-6);
	assert(opt.focal_len_35mm == 48 && fabs(opt.digital_zoom_ratio - 1.0) < 1e-6);

	/* s1 2x ISZ even if reported zoom lagged at 1.0 */
	cam_compute_exif_optics(1u, true, 1.0f, &opt);
	assert(opt.focal_len_35mm == 48 && fabs(opt.digital_zoom_ratio - 1.0) < 1e-6);

	/* s1 4x zoom over 2x ISZ */
	cam_compute_exif_optics(1u, true, 4.0f, &opt);
	assert(opt.focal_len_35mm == 96 && fabs(opt.digital_zoom_ratio - 2.0) < 1e-6);

	/* s3 0.5x UW (eval_iq 0.5x range <=18.5) */
	cam_compute_exif_optics(3u, false, 1.0f, &opt);
	assert(fabs(opt.focal_length_mm - 2.09) < 1e-6 && fabs(opt.f_number - 2.20) < 1e-6);
	assert(opt.focal_len_35mm == 14 && opt.base_iso == 100);

	/* s2 Front UDC (eval_iq front range 18..35) */
	cam_compute_exif_optics(2u, false, 1.0f, &opt);
	assert(fabs(opt.focal_length_mm - 3.22) < 1e-6 && fabs(opt.f_number - 2.00) < 1e-6);
	assert(opt.focal_len_35mm == 26 && opt.base_iso == 100);

	/* s0 Macro */
	cam_compute_exif_optics(0u, false, 1.0f, &opt);
	assert(fabs(opt.focal_length_mm - 1.69) < 1e-6 && fabs(opt.f_number - 2.40) < 1e-6);
	assert(opt.focal_len_35mm == 28);

	/* NaN / extreme zoom safety */
	cam_compute_exif_optics(1u, false, NAN, &opt);
	assert(opt.focal_len_35mm == 24 && fabs(opt.digital_zoom_ratio - 1.0) < 1e-6);
	cam_compute_exif_optics(1u, false, 999.0f, &opt);
	assert(opt.focal_len_35mm >= 24 && opt.focal_len_35mm <= 600);
	cam_compute_exif_optics(99u, false, 1.0f, NULL); /* NULL safe */

	/* EXIF ISO */
	assert(cam_compute_exif_iso(1.0f, 1.0f, 100) == 100);
	assert(cam_compute_exif_iso(2.5f, 1.2f, 100) == 300);
	assert(cam_compute_exif_iso(NAN, -1.0f, 0) == 100);
	assert(cam_compute_exif_iso(0.01f, 1.0f, 100) == 25);
	assert(cam_compute_exif_iso(1000.0f, 100.0f, 100) == 102400);

	/* EXIF APEX BrightnessValue */
	double bv_day = cam_compute_exif_brightness_value(0.001, 1.88, 100);
	double bv_ind = cam_compute_exif_brightness_value(1.0 / 30.0, 1.88, 100);
	double bv_dim = cam_compute_exif_brightness_value(1.0 / 30.0, 1.88, 800);
	assert(bv_day > 6.5 && bv_day < 7.2);
	assert(bv_ind > 1.5 && bv_ind < 2.0);
	assert(bv_dim > -1.5 && bv_dim < -1.0);
	assert(cam_compute_exif_brightness_value(0.0, 1.88, 100) == 0.0);
	assert(cam_compute_exif_brightness_value(NAN, 1.88, 100) == 0.0);
	assert(cam_compute_exif_brightness_value(0.03, 1.88, 0) == 0.0);
	printf("PASS 2D: NX789J EXIF optics (14/24/48/26/28mm), ISO & APEX Bv (day=%.2f ind=%.2f dim=%.2f) verified\n",
	    bv_day, bv_ind, bv_dim);
}

static void test_2e_cam3ad_guard_replay_and_fuzz(void)
{
	struct cam3ad_sensor_guard g;
	cam3ad_guard_init(&g);

	/* 1. Exact replay of live_m3_burst s3 & s2 still capture contention */
	uint64_t t = 10000000000ULL;
	cam3ad_guard_on_reset_ok(&g, 3u, t);
	assert(!cam3ad_guard_is_blocked(&g, 3u));
	/* Still M4 holds cam3ad for 350 ms */
	for (int f = 0; f < 10; f++) {
		t += 33000000ULL;
		assert(cam3ad_guard_should_hold_for_still(&g, 3u, true, t));
	}
	/* Still finishes; 150 ms grace tail holds 4 frames (~132 ms), then resumes at 165 ms */
	t += 50000000ULL;
	assert(cam3ad_guard_should_hold_for_still(&g, 3u, false, t));
	t += 120000000ULL; /* total 170 ms > 150 ms grace */
	assert(!cam3ad_guard_should_hold_for_still(&g, 3u, false, t));

	/* 2. Even if an unexpected timeout + 2s cooldown occurs on s2/s3, NEVER blacklist! */
	cam3ad_guard_on_reset_ok(&g, 2u, t);
	for (int i = 0; i < 60; i++) {
		t += 33000000ULL;
		assert(!cam3ad_guard_on_reset_fail(&g, 2u, true));
		assert(!cam3ad_guard_is_blocked(&g, 2u));
	}
	/* Sticky had_active_session[2] also protects against a spurious non-transient failure */
	for (int i = 0; i < 10; i++) {
		assert(!cam3ad_guard_on_reset_fail(&g, 2u, false));
		assert(!cam3ad_guard_is_blocked(&g, 2u));
	}
	/* Preserve Stock 3A during <=3.0s reconnect window, expire after >3.0s */
	assert(cam3ad_guard_should_preserve_3a_during_reconnect(&g, 2u, g.last_active_ns[2] + 2000000000ULL));
	assert(!cam3ad_guard_should_preserve_3a_during_reconnect(&g, 2u, g.last_active_ns[2] + 3500000000ULL));

	/* 3. Never-active sensor (s0) with genuine daemon rejections requires 3 consecutive strikes */
	assert(!cam3ad_guard_on_reset_fail(&g, 0u, true));  /* transient doesn't count */
	assert(!cam3ad_guard_on_reset_fail(&g, 0u, false)); /* strike 1 */
	assert(!cam3ad_guard_is_blocked(&g, 0u));
	assert(!cam3ad_guard_on_reset_fail(&g, 0u, false)); /* strike 2 */
	assert(!cam3ad_guard_is_blocked(&g, 0u));
	assert(cam3ad_guard_on_reset_fail(&g, 0u, false));  /* strike 3 -> newly blocked (log once!) */
	assert(cam3ad_guard_is_blocked(&g, 0u));
	assert(!cam3ad_guard_on_reset_fail(&g, 0u, false)); /* already blocked -> no duplicate log */

	/* Lens switch clears block so next activation probes cleanly */
	cam3ad_guard_on_sensor_switch(&g, 0u);
	assert(!cam3ad_guard_is_blocked(&g, 0u));

	/* Main sensor s1 NEVER blocks */
	for (int i = 0; i < 20; i++) {
		assert(!cam3ad_guard_on_reset_fail(&g, 1u, false));
		assert(!cam3ad_guard_is_blocked(&g, 1u));
	}

	/* 4. 20,000-step randomized fuzz across all 4 sensors */
	uint64_t rng = 0x21c0ffee98765432ULL;
	struct cam3ad_sensor_guard fg;
	cam3ad_guard_init(&fg);
	uint64_t fnow = 1000000000ULL;
	for (uint32_t step = 0u; step < 20000u; step++) {
		rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
		uint32_t s = (uint32_t)(rng & 3u);
		uint32_t op = (uint32_t)((rng >> 4) & 7u);
		fnow += 10000000ULL + ((rng >> 8) & 0x7ffffffULL);
		if (op == 0u) {
			cam3ad_guard_on_sensor_switch(&fg, s);
			assert(!cam3ad_guard_is_blocked(&fg, s));
		} else if (op == 1u) {
			cam3ad_guard_on_reset_ok(&fg, s, fnow);
			assert(!cam3ad_guard_is_blocked(&fg, s));
		} else if (op == 2u) {
			cam3ad_guard_on_step_ok(&fg, s, fnow);
		} else if (op == 3u) {
			(void)cam3ad_guard_should_hold_for_still(&fg, s, (rng & 0x100u) != 0u, fnow);
		} else if (op == 4u) {
			bool tr = (rng & 0x200u) != 0u;
			bool became_blocked = cam3ad_guard_on_reset_fail(&fg, s, tr);
			if (s == 1u || tr || fg.had_active_session[s]) {
				assert(!became_blocked);
			}
		} else {
			(void)cam3ad_guard_should_preserve_3a_during_reconnect(&fg, s, fnow);
		}
		assert(!cam3ad_guard_is_blocked(&fg, 1u));
	}
	printf("PASS 2E: cam3ad_sensor_guard s2/s3 live replay + 3-strike policy + 20k fuzz (holds=%u skips=%u)\n",
	    g.still_holds, g.transient_skips);
}

struct tsan_slice_arg {
	uint8_t *y;
	size_t   ys;
	uint8_t *uv;
	size_t   uvs;
	uint32_t w;
	uint32_t h;
	uint32_t first_row;
	uint32_t end_row;
	uint32_t tid;
};

static void *tsan_worker(void *p)
{
	struct tsan_slice_arg *a = (struct tsan_slice_arg *)p;
	for (int iter = 0; iter < 8; iter++) {
		assert(isp_convert_nv12_srgb_to_p3_slice(a->y, a->ys, a->uv, a->uvs,
		    a->w, a->h, a->first_row, a->end_row, (iter & 1) != 0));
	}
	struct isp isp;
	isp_init(&isp);
	isp_set_output_gamut(&isp, (a->tid & 1u) ? ISP_GAMUT_DISPLAY_P3 : ISP_GAMUT_BT2020);
	struct redwood_camera_frame f;
	memset(&f, 0, sizeof(f));
	f.width = 4096u; f.height = 3072u; f.stride = 5120u; f.black = 64u; f.gain = 256u; f.gain_unity = 256u;
	struct isp_gpu_params gp;
	for (int i = 0; i < 200; i++) {
		assert(isp_gpu_fill_params(&gp, &isp, &f, 1920u, 1080u, 1920u, 1920u, false, true));
		struct cam_exif_optics opt;
		cam_compute_exif_optics(a->tid & 3u, (i & 1) != 0, 1.0f + 0.25f * (float)(i & 7), &opt);
		assert(opt.focal_len_35mm >= 14);
	}
	return NULL;
}

static void test_2f_tsan_4thread_stress(void)
{
	const uint32_t w = 256u, h = 128u;
	const size_t ys = 256u, uvs = 256u;
	uint8_t *y = calloc(h, ys);
	uint8_t *uv = calloc(h / 2u, uvs);
	assert(y != NULL && uv != NULL);
	for (uint32_t r = 0u; r < h; r++) {
		for (uint32_t c = 0u; c < w; c++) y[r * ys + c] = (uint8_t)((r + c) & 255u);
	}
	for (uint32_t r = 0u; r < h / 2u; r++) {
		for (uint32_t c = 0u; c < w; c += 2u) {
			uv[r * uvs + c] = 96u;
			uv[r * uvs + c + 1u] = 176u;
		}
	}
	pthread_t th[4];
	struct tsan_slice_arg args[4];
	for (uint32_t i = 0u; i < 4u; i++) {
		args[i] = (struct tsan_slice_arg){
			y, ys, uv, uvs, w, h, i * 32u, (i + 1u) * 32u, i
		};
		assert(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0);
	}
	for (uint32_t i = 0u; i < 4u; i++) {
		assert(pthread_join(th[i], NULL) == 0);
	}
	free(y);
	free(uv);
	printf("PASS 2F: 4-thread concurrent P3 NV12 slice + GPU params + EXIF TSan stress\n");
}

int main(void)
{
	/* Run 4-thread TSan stress FIRST so all 4 threads race cold-start atomic LUT init! */
	test_2f_tsan_4thread_stress();
	test_2a_p3_nv12_colorimetry();
	test_2b_gpu_gamut_parity();
	test_2c_colorspace_and_tags();
	test_2d_exif_optics_iso_bv();
	test_2e_cam3ad_guard_replay_and_fuzz();
	printf("GATE2_CAM_MULTICAM_W21_ALL_PASS\n");
	return 0;
}
"""


def find_compilers() -> list[str]:
    found: list[str] = []
    for cand in ("clang-18", "clang"):
        p = shutil.which(cand)
        if p:
            found.append(p)
            break
    g = shutil.which("gcc")
    if g:
        found.append(g)
    assert found, "No host C compiler (clang/gcc) found"
    return found


def gate2_dual_compiler_sanitizers(w8_blk: str, w21_exif_blk: str, w21_guard_blk: str, torch_cs_blk: str) -> None:
    compilers = find_compilers()
    print(f"=== Gate 2: Dual-Compiler ASan+LSan+UBSan & TSan ({', '.join(Path(c).name for c in compilers)}) ===")
    asan_env = os.environ.copy()
    asan_env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:strict_string_checks=1"
    asan_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    tsan_env = os.environ.copy()
    tsan_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"

    inc_userland = str(ROOT / "userland")
    inc_uapi = str(ROOT / "patches/xnu-12377/added/bsd/sys")

    with tempfile.TemporaryDirectory(prefix="cam_w21_host_") as td:
        tdir = Path(td)
        (tdir / "sys").mkdir(exist_ok=True)
        (tdir / "sys" / "ioccom.h").write_text("#include <sys/ioctl.h>\n", encoding="utf-8", newline="\n")
        src_c = tdir / "test_cam_multicam_w21.c"
        src_c.write_text(
            "\n".join((C_HARNESS_HEAD, w8_blk, w21_exif_blk, w21_guard_blk, torch_cs_blk, C_HARNESS_TAIL)),
            encoding="utf-8",
            newline="\n",
        )

        for idx, cc in enumerate(compilers):
            tag = Path(cc).name
            common_flags = [
                "-std=c11", "-O2", "-g",
                "-DISP_GPU_HOST_TEST", "-DCAM_ISP_FORCE_SCALAR",
                f"-I{tdir}", f"-I{inc_userland}", f"-I{inc_uapi}",
                "-fno-omit-frame-pointer", "-Wall", "-Wextra", "-Werror",
            ]
            sources = [str(src_c), str(ISP_C), str(ISP_GPU_C)]

            bin_asan = tdir / f"w21_asan_{idx}"
            subprocess.run(
                [cc, *common_flags, "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                 *sources, "-lpthread", "-lm", "-o", str(bin_asan)],
                check=True,
            )
            res = subprocess.run([str(bin_asan)], capture_output=True, text=True, env=asan_env)
            assert res.returncode == 0 and "GATE2_CAM_MULTICAM_W21_ALL_PASS" in res.stdout, (
                f"[{tag} ASan+UBSan] rc={res.returncode}\n{res.stdout}\n{res.stderr}"
            )
            print(f"  [{tag} ASan+UBSan]")
            for ln in res.stdout.strip().splitlines():
                print(f"    {ln}")

            bin_tsan = tdir / f"w21_tsan_{idx}"
            subprocess.run(
                [cc, *common_flags, "-fsanitize=thread", *sources, "-lpthread", "-lm", "-o", str(bin_tsan)],
                check=True,
            )
            setarch_bin = shutil.which("setarch")
            tsan_cmd = [setarch_bin, os.uname().machine, "-R", str(bin_tsan)] if setarch_bin else [str(bin_tsan)]
            res_t = subprocess.run(tsan_cmd, capture_output=True, text=True, env=tsan_env)
            assert res_t.returncode == 0 and "GATE2_CAM_MULTICAM_W21_ALL_PASS" in res_t.stdout, (
                f"[{tag} TSan] rc={res_t.returncode}\n{res_t.stdout}\n{res_t.stderr}"
            )
            print(f"  [{tag} TSan] PASS (0 data races)")

    print(f"  [PASS] Gate 2: {len(compilers)}/{len(compilers)} compiler(s) ASan+LSan+UBSan + TSan PASS")


def main() -> int:
    w8_blk, w21_exif_blk, w21_guard_blk, torch_cs_blk = gate1_static_and_contracts()
    gate2_dual_compiler_sanitizers(w8_blk, w21_exif_blk, w21_guard_blk, torch_cs_blk)
    print("ALL_CAM_MULTICAM_WAVE21_GATES_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
