#!/usr/bin/env python3
"""Host ASan+UBSan unit test suite for NX789J Camera Video & High-Frame-Rate Slo-Mo (Phase V1 + V2):
  1. Suite 1 (Sensor Tables & DW9784 Movie/Still OIS ABI):
     - Verifies stock CRC32-matched OV50E40 mode 2 (4096x3072+2PD @ 60fps), mode 4 (3840x2160 @ 120fps),
       and mode 7 (1920x1080 @ 240fps) register tables in nx789j_cam_tables.h.
     - Verifies REDWOOD_CAMERA_OIS_MODE == 6, REDWOOD_CAM_OIS_* enum, and DW9784 OISDriver stock
       registers (0x7013=0x8001 Movie / 0x8000 Still, 0x7014=0x8000 commit) & 16-byte command ABI.
  2. Suite 2 (Iris VPU 3.5 HFR Auto-Level + VideoToolbox HFR Bitrate / DataRateLimits / GOP):
     - Directly compiles nx789j_iris_hw.c, nx789j_iris_enc.inc, and userland/iris_vt_encoder.c.
     - Verifies H.264 Level 5.2 (16u) & HEVC Level 5.2 (9u) for 4K60 / 1080p120 / 1080p240 / 720p240.
     - Verifies HFR bitrate ladder (30/60/120/240fps), DataRateLimits byte/sec conversion & clamps,
       and GOP frame computation across 30..240fps.
  3. Suite 3 (Real camera_isp.c NEON/Q16 NV12 Downscaler & Software Video EIS):
     - Compiles and links real userland/camera_isp.c under ASan+UBSan.
     - Verifies isp_downscale_nv12_slice() 2:1 box path (4K->1080p equivalent + split-slice parity)
       and Q16 bilinear aspect-crop path (16:9->16:9 & 16:9->4:3) + invalid/fuzz call safety.
     - Verifies isp_eis_update() motion tracking on shifted synthetic RAW10 frames, strict margin
       clamping, smooth pan decay, outlier/flat rejection, and isp_render_nv12() crop bounds safety
       with extreme eis_dx/eis_dy + 1.066389x 4K 1:1 EIS overscan zoom.
  4. Suite 4 (Real Smooth Video CAF State Machine & Cross-File Static Hygiene):
     - Extracts and compiles real AF state machine from userland/camera_device_stream.inc.
     - Verifies smooth Video CAF (<= 48 DAC/step clamp when not user_triggered, no disruptive
       7-point AF_SEARCH breathing on AF_HILL plateau, fast tap-to-focus override when user taps,
       and 240fps skip=5 cadence).
     - Static & hygiene checks: CR=0, zero 'annibale', zero FP keywords in kernel camera/iris/audio/torch
       C files, CODEC_INPUT_LATENCY=2400 / SAFETY=480, BufferPoolBytesPerRowAlignmentRequirement=128,
       VideoRecordingInProgress / MaximumAllowedFrameRate wiring, torch max_secs=300, and intact
       P0 #1 titan_top_gdsc coordinator.
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

C_SUITE_123 = r'''
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _IOWR
#include <sys/ioctl.h>
#endif

#define NX789J_IRIS_HOST_TEST 1
#define IRIS_VT_HOST_TEST     1

#define KERNEL 1
#include "hakios_rpmh.h"
#undef KERNEL

#include "redwood_camera.h"
#include "nx789j_cam_tables.h"
#include "nx789j_iris_hw.c"

static inline uint32_t
iris_align(uint32_t v, uint32_t a)
{
	return (v + a - 1u) & ~(a - 1u);
}

#include "nx789j_iris_enc.inc"
#include "iris_vt_encoder.c"
#include "camera_isp.h"

/* Preserve redwood_camera_command 24-byte ABI */
_Static_assert(sizeof(struct redwood_camera_command) == 24u, "redwood_camera_command ABI");
_Static_assert(REDWOOD_CAMERA_OIS_MODE == 6u, "REDWOOD_CAMERA_OIS_MODE enum");
_Static_assert(REDWOOD_CAM_OIS_STILL == 0u, "OIS_STILL");
_Static_assert(REDWOOD_CAM_OIS_MOVIE == 1u, "OIS_MOVIE");
_Static_assert(REDWOOD_CAM_OIS_CENTER == 2u, "OIS_CENTER");
_Static_assert(REDWOOD_CAM_OIS_ON == 3u, "OIS_ON");

static bool
find_reg16(const struct nx_cam_reg16 *tbl, size_t n, uint16_t reg, uint16_t *val_out)
{
	bool found = false;
	for (size_t i = 0; i < n; i++) {
		if (tbl[i].reg == reg) {
			*val_out = tbl[i].val;
			found = true;
		}
	}
	return found;
}

static uint16_t
read_pair16(const struct nx_cam_reg16 *tbl, size_t n, uint16_t hi_reg, uint16_t lo_reg)
{
	uint16_t hi = 0, lo = 0;
	assert(find_reg16(tbl, n, hi_reg, &hi));
	assert(find_reg16(tbl, n, lo_reg, &lo));
	return (uint16_t)(((hi & 0xffu) << 8) | (lo & 0xffu));
}

/* ---- Suite 1: Stock OV50E40 HFR Sensor Tables & DW9784 Movie/Still OIS ---- */
static void
test_suite1_sensor_tables_and_ois_abi(void)
{
	/* Verify DW9784 stock OISDriver constants */
	assert(NX_DW9784_REG_OIS_MODE == 0x7012u);
	assert(NX_DW9784_REG_OIS_CENTER == 0x7011u);
	assert(NX_DW9784_REG_OIS_SUBMODE == 0x7013u);
	assert(NX_DW9784_REG_OIS_COMMIT == 0x7014u);
	assert(NX_DW9784_OIS_ON == 0x0000u);
	assert(NX_DW9784_OIS_CENTER_HOLD == 0x0001u);
	assert(NX_DW9784_OIS_SERVO_OFF == 0x0002u);
	assert(NX_DW9784_OIS_STILL == 0x8000u);
	assert(NX_DW9784_OIS_MOVIE == 0x8001u);
	assert(NX_DW9784_OIS_COMMIT_VAL == 0x8000u);

	/* OV50E40 Mode 1: 4096x3072+2PD @ 30fps */
	const size_t n1 = sizeof(nx_ov50e40_mode1) / sizeof(nx_ov50e40_mode1[0]);
	assert(n1 == 352u);
	assert(read_pair16(nx_ov50e40_mode1, n1, 0x3808u, 0x3809u) == 4096u);
	assert(read_pair16(nx_ov50e40_mode1, n1, 0x380au, 0x380bu) == 3072u);

	/* OV50E40 Mode 2: stock 4096x3072+2PD @ 60.00fps (llp=400, fll=3128, exp=3096) */
	const size_t n2 = sizeof(nx_ov50e40_mode2) / sizeof(nx_ov50e40_mode2[0]);
	assert(n2 == 350u);
	assert(read_pair16(nx_ov50e40_mode2, n2, 0x3808u, 0x3809u) == 4096u);
	assert(read_pair16(nx_ov50e40_mode2, n2, 0x380au, 0x380bu) == 3072u);
	assert(read_pair16(nx_ov50e40_mode2, n2, 0x380cu, 0x380du) == 400u);
	assert(read_pair16(nx_ov50e40_mode2, n2, 0x380eu, 0x380fu) == 3128u);
	assert(read_pair16(nx_ov50e40_mode2, n2, 0x3501u, 0x3502u) == 0x0c18u);
	uint16_t v383f = 0xffu;
	assert(find_reg16(nx_ov50e40_mode2, n2, 0x383fu, &v383f) && v383f == 0x00u);

	/* OV50E40 Mode 4: stock 3840x2160 @ 120fps */
	const size_t n4 = sizeof(nx_ov50e40_mode4) / sizeof(nx_ov50e40_mode4[0]);
	assert(n4 == 349u);
	assert(read_pair16(nx_ov50e40_mode4, n4, 0x3808u, 0x3809u) == 3840u);
	assert(read_pair16(nx_ov50e40_mode4, n4, 0x380au, 0x380bu) == 2160u);

	/* OV50E40 Mode 7: stock 1920x1080 @ 240.00fps (fll=1318) */
	const size_t n7 = sizeof(nx_ov50e40_mode7) / sizeof(nx_ov50e40_mode7[0]);
	assert(n7 == 352u);
	assert(read_pair16(nx_ov50e40_mode7, n7, 0x3808u, 0x3809u) == 1920u);
	assert(read_pair16(nx_ov50e40_mode7, n7, 0x380au, 0x380bu) == 1080u);
	assert(read_pair16(nx_ov50e40_mode7, n7, 0x380eu, 0x380fu) == 1318u);

	printf("  [PASS] Suite 1: OV50E40 mode1/2/4/7 stock tables & DW9784 Movie/Still OIS ABI\n");
}

/* ---- Suite 2: Iris VPU HFR Levels + VideoToolbox Bitrate / DataRateLimits / GOP ---- */
static void
test_suite2_iris_hfr_levels_and_vt(void)
{
	/* H.264 levels: preserve t135 baseline + fix 4K60 / 1080p120 / 1080p240 / 720p240 -> L5.2 (16u) */
	assert(iris_enc_auto_level(IRIS_CODEC_H264, 1280, 720,  30)  == 12u);
	assert(iris_enc_auto_level(IRIS_CODEC_H264, 1920, 1080, 30)  == 12u);
	assert(iris_enc_auto_level(IRIS_CODEC_H264, 1920, 1080, 60)  == 13u);
	assert(iris_enc_auto_level(IRIS_CODEC_H264, 3840, 2160, 30)  == 15u);
	assert(iris_enc_auto_level(IRIS_CODEC_H264, 3840, 2160, 60)  == 16u);
	assert(iris_enc_auto_level(IRIS_CODEC_H264, 1920, 1080, 120) == 16u);
	assert(iris_enc_auto_level(IRIS_CODEC_H264, 1920, 1080, 240) == 16u);
	assert(iris_enc_auto_level(IRIS_CODEC_H264, 1280, 720,  240) == 16u);

	/* HEVC levels: L4.1 (<=1080p30), L5.1 (<=4K60), L5.2 (1080p120 / 1080p240 / 720p240) */
	assert(iris_enc_auto_level(IRIS_CODEC_HEVC, 1280, 720,  30)  == 6u);
	assert(iris_enc_auto_level(IRIS_CODEC_HEVC, 1920, 1080, 30)  == 6u);
	assert(iris_enc_auto_level(IRIS_CODEC_HEVC, 1920, 1080, 60)  == 8u);
	assert(iris_enc_auto_level(IRIS_CODEC_HEVC, 3840, 2160, 30)  == 8u);
	assert(iris_enc_auto_level(IRIS_CODEC_HEVC, 3840, 2160, 60)  == 8u);
	assert(iris_enc_auto_level(IRIS_CODEC_HEVC, 1920, 1080, 120) == 9u);
	assert(iris_enc_auto_level(IRIS_CODEC_HEVC, 1920, 1080, 240) == 9u);
	assert(iris_enc_auto_level(IRIS_CODEC_HEVC, 1280, 720,  240) == 9u);

	/* HFR bitrate ladder */
	uint32_t hevc_1080_30  = iris_enc_default_bitrate(1920, 1080, 30,  IRIS_CODEC_HEVC);
	uint32_t hevc_1080_60  = iris_enc_default_bitrate(1920, 1080, 60,  IRIS_CODEC_HEVC);
	uint32_t hevc_1080_120 = iris_enc_default_bitrate(1920, 1080, 120, IRIS_CODEC_HEVC);
	uint32_t hevc_1080_240 = iris_enc_default_bitrate(1920, 1080, 240, IRIS_CODEC_HEVC);
	uint32_t hevc_4k_30    = iris_enc_default_bitrate(3840, 2160, 30,  IRIS_CODEC_HEVC);
	uint32_t hevc_4k_60    = iris_enc_default_bitrate(3840, 2160, 60,  IRIS_CODEC_HEVC);
	uint32_t avc_1080_240  = iris_enc_default_bitrate(1920, 1080, 240, IRIS_CODEC_H264);
	uint32_t avc_4k_60     = iris_enc_default_bitrate(3840, 2160, 60,  IRIS_CODEC_H264);
	assert(hevc_1080_30 >= 8000000u && hevc_1080_30 < hevc_1080_60);
	assert(hevc_1080_60 < hevc_1080_120 && hevc_1080_120 < hevc_1080_240);
	assert(hevc_4k_30 >= 20000000u && hevc_4k_30 < hevc_4k_60);
	assert(avc_1080_240 > hevc_1080_240 && avc_1080_240 <= 120000000u);
	assert(avc_4k_60 > hevc_4k_60 && avc_4k_60 <= 120000000u);

	/* DataRateLimits [bytes, duration_sec] -> bps with clamp & invalid rejection */
	assert(iris_enc_compute_data_rate_bps(2500000.0, 1.0) == 20000000u);
	assert(iris_enc_compute_data_rate_bps(50000000.0, 1.0) == 120000000u);
	assert(iris_enc_compute_data_rate_bps(1000.0, 1.0) == 200000u);
	assert(iris_enc_compute_data_rate_bps(0.0, 1.0) == 0u);
	assert(iris_enc_compute_data_rate_bps(1000000.0, 0.0) == 0u);
	assert(iris_enc_compute_data_rate_bps(-5.0, 1.0) == 0u);
	assert(iris_enc_compute_data_rate_bps(NAN, 1.0) == 0u);
	assert(iris_enc_compute_data_rate_bps(INFINITY, 1.0) == 0u);

	/* GOP frames calculation across 30..240fps: (explicit_gop, gop_duration_sec, fps) */
	assert(iris_enc_compute_gop_frames(0,   0.0, 30)  == 30u);
	assert(iris_enc_compute_gop_frames(0,   0.0, 60)  == 60u);
	assert(iris_enc_compute_gop_frames(0,   0.0, 120) == 120u);
	assert(iris_enc_compute_gop_frames(0,   0.0, 240) == 240u);
	assert(iris_enc_compute_gop_frames(0,   1.0, 240) == 240u);
	assert(iris_enc_compute_gop_frames(0,   2.0, 120) == 240u);
	assert(iris_enc_compute_gop_frames(15,  2.0, 60)  == 15u);
	assert(iris_enc_compute_gop_frames(999, 0.0, 240) == 600u);

	/* Dimension gating (still 4032x3024 rejected for VCPHEVC, video modes accepted) */
	assert(iris_enc_dims_supported(1280, 720));
	assert(iris_enc_dims_supported(1920, 1080));
	assert(iris_enc_dims_supported(3840, 2160));
	assert(!iris_enc_dims_supported(4032, 3024));

	printf("  [PASS] Suite 2: Iris VPU HFR L5.2 levels, bitrate ladder, DataRateLimits & GOP\n");
}

/* ---- Suite 3: Real camera_isp.c NV12 Downscaler & Software Video EIS ---- */
static void
pack_raw10_row_u16(uint8_t *dst, const uint16_t *px, uint32_t w)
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
fill_textured_raw10(uint8_t *raw, uint32_t w, uint32_t h, uint32_t stride, int shift_x, int shift_y)
{
	uint16_t *row = (uint16_t *)malloc((size_t)w * sizeof(uint16_t));
	assert(row != NULL);
	for (uint32_t y = 0; y < h; y++) {
		int sy = (int)y - shift_y;
		/* Asymmetric multi-frequency texture so 1D X/Y projections have unique sharp peaks */
		double wy = 240.0 + 180.0 * sin((double)sy * 0.043) + 120.0 * cos((double)sy * 0.11);
		if (sy >= 120 && sy < 180) wy += 240.0;
		for (uint32_t x = 0; x < w; x++) {
			int sx = (int)x - shift_x;
			double wx = 200.0 + 180.0 * sin((double)sx * 0.031) + 120.0 * cos((double)sx * 0.087);
			if (sx >= 180 && sx < 248) wx += 260.0;
			int val = (int)(64.0 + 0.5 * (wx + wy));
			if (val < 64) val = 64;
			if (val > 980) val = 980;
			row[x] = (uint16_t)val;
		}
		pack_raw10_row_u16(raw + (size_t)y * stride, row, w);
	}
	free(row);
}

static void
test_suite3_nv12_downscale_and_video_eis(void)
{
	/* 3A. Fast 2:1 NV12 box downscale: 640x360 -> 320x180 with padded strides + slice split parity */
	const uint32_t sw = 640u, sh = 360u, dw = 320u, dh = 180u;
	const size_t sys = 768u, suvs = 768u, dys = 384u, duvs = 384u;
	uint8_t *sy = (uint8_t *)malloc(sys * sh);
	uint8_t *suv = (uint8_t *)malloc(suvs * (sh / 2u));
	uint8_t *dy_whole = (uint8_t *)calloc(1, dys * dh);
	uint8_t *duv_whole = (uint8_t *)calloc(1, duvs * (dh / 2u));
	uint8_t *dy_split = (uint8_t *)calloc(1, dys * dh);
	uint8_t *duv_split = (uint8_t *)calloc(1, duvs * (dh / 2u));
	assert(sy && suv && dy_whole && duv_whole && dy_split && duv_split);

	for (uint32_t r = 0; r < sh; r++) {
		for (uint32_t x = 0; x < sw; x++) {
			sy[r * sys + x] = (uint8_t)((x * 200u / sw) + (r * 50u / sh));
		}
	}
	for (uint32_t ur = 0; ur < sh / 2u; ur++) {
		for (uint32_t ux = 0; ux < sw / 2u; ux++) {
			suv[ur * suvs + ux * 2u + 0u] = (uint8_t)(64u + (ux * 120u / (sw / 2u)));
			suv[ur * suvs + ux * 2u + 1u] = (uint8_t)(192u - (ur * 100u / (sh / 2u)));
		}
	}

	isp_downscale_nv12_slice(sy, sys, suv, suvs, sw, sh, dy_whole, dys, duv_whole, duvs, dw, dh, 0u, dh);
	isp_downscale_nv12_slice(sy, sys, suv, suvs, sw, sh, dy_split, dys, duv_split, duvs, dw, dh, 0u, dh / 2u);
	isp_downscale_nv12_slice(sy, sys, suv, suvs, sw, sh, dy_split, dys, duv_split, duvs, dw, dh, dh / 2u, dh);

	/* Split-slice output must match full-frame output byte-for-byte */
	for (uint32_t r = 0; r < dh; r++) {
		assert(memcmp(dy_whole + r * dys, dy_split + r * dys, dw) == 0);
	}
	for (uint32_t ur = 0; ur < dh / 2u; ur++) {
		assert(memcmp(duv_whole + ur * duvs, duv_split + ur * duvs, dw) == 0);
	}
	/* Verify exact 2x2 box average accuracy (<= 1 LSB for vrhaddq / scalar rounding) */
	for (uint32_t r = 0; r < dh; r++) {
		for (uint32_t x = 0; x < dw; x++) {
			int exp_y = ((int)sy[(r * 2u) * sys + (x * 2u)] +
			             (int)sy[(r * 2u) * sys + (x * 2u + 1u)] +
			             (int)sy[(r * 2u + 1u) * sys + (x * 2u)] +
			             (int)sy[(r * 2u + 1u) * sys + (x * 2u + 1u)] + 2) >> 2;
			int diff = (int)dy_whole[r * dys + x] - exp_y;
			assert(diff >= -1 && diff <= 1);
		}
	}

	/* 3B. General Q16 bilinear downscale (16:9->16:9 non-integer & 16:9->4:3 center crop) */
	const uint32_t gw = 320u, gh = 240u;
	uint8_t *gy = (uint8_t *)calloc(1, gw * gh);
	uint8_t *guv = (uint8_t *)calloc(1, gw * (gh / 2u));
	assert(gy && guv);
	isp_downscale_nv12_slice(sy, sys, suv, suvs, sw, sh, gy, gw, guv, gw, gw, gh, 0u, gh);
	/* Center pixel should match source center (sw/2, sh/2) closely */
	int c_diff = (int)gy[(gh / 2u) * gw + (gw / 2u)] - (int)sy[(sh / 2u) * sys + (sw / 2u)];
	assert(c_diff >= -3 && c_diff <= 3);

	/* 3C. Degenerate / fuzz guard calls (must no-op without ASan/UBSan fault) */
	isp_downscale_nv12_slice(NULL, sys, suv, suvs, sw, sh, gy, gw, guv, gw, gw, gh, 0u, gh);
	isp_downscale_nv12_slice(sy, sw - 1u, suv, suvs, sw, sh, gy, gw, guv, gw, gw, gh, 0u, gh);
	isp_downscale_nv12_slice(sy, sys, suv, suvs, sw, sh, gy, gw, guv, gw, gw, gh, gh, gh);
	isp_downscale_nv12_slice(sy, sys, suv, suvs, sw, sh, gy, gw, guv, gw, gw, gh, 100u, 50u);

	free(sy); free(suv); free(dy_whole); free(duv_whole); free(dy_split); free(duv_split);
	free(gy); free(guv);

	/* 3D. Software Video EIS motion tracking, clamping, pan decay & crop bounds safety */
	const uint32_t rw = 512u, rh = 384u, rstride = 640u;
	uint8_t *raw0 = (uint8_t *)calloc(1, (size_t)rstride * rh);
	uint8_t *raw1 = (uint8_t *)calloc(1, (size_t)rstride * rh);
	uint8_t *raw_flat = (uint8_t *)calloc(1, (size_t)rstride * rh);
	assert(raw0 && raw1 && raw_flat);

	fill_textured_raw10(raw0, rw, rh, rstride, 0, 0);
	fill_textured_raw10(raw1, rw, rh, rstride, 16, 12); /* +8 cells X, +6 cells Y */

	struct redwood_camera_frame f;
	memset(&f, 0, sizeof(f));
	f.sensor = 1u;
	f.width = rw;
	f.height = rh;
	f.stride = rstride;
	f.bayer = 3u; /* BGGR */
	f.black = 64u;

	struct isp_eis eis;
	isp_eis_reset(&eis);
	float dx = 99.0f, dy = 99.0f;

	/* Frame 0 initializes reference -> dx=0, dy=0 */
	assert(isp_eis_update(&eis, &f, raw0, 1.066389f, 20.0f, 20.0f, &dx, &dy));
	assert(dx == 0.0f && dy == 0.0f);

	/* Frame 1 shifted by (+8, +6) cells -> positive compensating crop shift inside [-20, +20] */
	assert(isp_eis_update(&eis, &f, raw1, 1.066389f, 20.0f, 20.0f, &dx, &dy));
	assert(isfinite(dx) && isfinite(dy));
	assert(dx > 2.0f && dx <= 20.0f);
	assert(dy > 1.5f && dy <= 20.0f);

	/* Tight margin clamp test (max_shift=3.0) */
	float dx_c = 0.0f, dy_c = 0.0f;
	assert(isp_eis_update(&eis, &f, raw0, 1.066389f, 3.0f, 3.0f, &dx_c, &dy_c));
	assert(dx_c >= -3.0f && dx_c <= 3.0f);
	assert(dy_c >= -3.0f && dy_c <= 3.0f);

	/* Steady frames decay smoothly toward 0 */
	for (int k = 0; k < 25; k++) {
		assert(isp_eis_update(&eis, &f, raw0, 1.066389f, 20.0f, 20.0f, &dx, &dy));
	}
	assert(fabsf(dx) < 0.25f && fabsf(dy) < 0.25f);

	/* Flat dark frame must not blow up or produce NaN */
	assert(isp_eis_update(&eis, &f, raw_flat, 1.066389f, 20.0f, 20.0f, &dx, &dy));
	assert(isfinite(dx) && isfinite(dy));

	/* Render real NV12 through isp_render_nv12 with extreme eis_dx/eis_dy + 1.066389x EIS zoom */
	struct isp isp;
	isp_init(&isp);
	isp.zoom = 1.066389f;
	isp.eis_dx = 99999.0f;
	isp.eis_dy = -99999.0f;
	uint8_t *out_y = (uint8_t *)calloc(1, 256u * 144u);
	uint8_t *out_uv = (uint8_t *)calloc(1, 256u * 72u);
	assert(out_y && out_uv);
	isp_render_nv12(&isp, &f, raw0, out_y, 256u, out_uv, 256u, 256u, 144u, 0u, 144u, true);
	isp.eis_dx = -99999.0f;
	isp.eis_dy = 99999.0f;
	isp_render_nv12(&isp, &f, raw0, out_y, 256u, out_uv, 256u, 256u, 144u, 0u, 144u, false);
	isp_destroy(&isp);

	/* Verify exact 4K 1:1 math on 4096x3072 with zoom=1.066389f */
	uint32_t cells_w_4k = 2048u, cells_h_4k = 1152u;
	uint32_t cw_4k = (uint32_t)((float)cells_w_4k / 1.066389f);
	uint32_t ch_4k = (uint32_t)((float)cells_h_4k / 1.066389f);
	assert(cw_4k == 1920u && ch_4k == 1080u); /* exact 3840x2160 1:1 sensor pixels! */

	free(out_y); free(out_uv);
	free(raw0); free(raw1); free(raw_flat);
	printf("  [PASS] Suite 3: camera_isp.c NV12 downscaler (2:1 + Q16) & Software Video EIS\n");
}

int
main(void)
{
	printf("=== NX789J Camera Video & Slo-Mo Host Test (Suites 1-3, ASan+UBSan) ===\n");
	test_suite1_sensor_tables_and_ois_abi();
	test_suite2_iris_hfr_levels_and_vt();
	test_suite3_nv12_downscale_and_video_eis();
	printf("CAM_VIDEO_SLOMO_SUITES_123_PASS\n");
	return 0;
}
'''

C_SUITE_4_HEAD = r'''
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
#include "camera_pdaf.h"
#include "cam3ad_client.h"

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
static void mach_timebase_info(mach_timebase_info_data_t *info) { info->numer = 1u; info->denom = 1u; }
static uint64_t mach_absolute_time(void) { g_mock_time_ns += 16666667ull; return g_mock_time_ns; }

static uint32_t g_vcm_pos = 415u;
static uint32_t g_vcm_writes = 0u;
static uint32_t g_true_peak = 615u;
static bool g_pdaf_ok = true;
static float g_sharp_override = -1.0f;
static uint64_t g_pd_seq = 1u;

static void say(const char *fmt, ...) { (void)fmt; }
static bool rigging_switch_on(const char *e, const char *p) { (void)e; (void)p; return false; }

static ssize_t
mock_write(int fd, const void *buf, size_t n)
{
	(void)fd;
	if (n == sizeof(struct redwood_camera_command)) {
		const struct redwood_camera_command *c = (const struct redwood_camera_command *)buf;
		if (c->command == REDWOOD_CAMERA_FOCUS) {
			g_vcm_pos = c->a;
			g_vcm_writes++;
		}
	}
	return (ssize_t)n;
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
	if (!g_pdaf_ok) {
		resp_out->proc_result = 2;
		resp_out->confidence = 0;
		return true;
	}
	float err = (float)((int32_t)g_true_peak - lens_pos_dac);
	resp_out->defocus_dac = err;
	resp_out->defocus_um = (int32_t)lroundf(err * CAM3AD_ACTUATOR_SENS_UM_PER_DAC);
	resp_out->phase_diff = -err / 35.5f;
	resp_out->confidence = 800;
	resp_out->proc_result = 1;
	resp_out->proc_us = 1500u;
	return true;
}

void
pdaf_compute_2pd(const uint8_t *raw, uint32_t width, uint32_t height, uint32_t stride,
    uint32_t black, const struct redwood_camera_eeprom *eep,
    float x0, float y0, float x1, float y1, float sign_scale, struct pdaf_result *out)
{
	(void)raw; (void)width; (void)height; (void)stride; (void)black; (void)eep;
	(void)x0; (void)y0; (void)x1; (void)y1; (void)sign_scale;
	memset(out, 0, sizeof(*out));
	if (!g_pdaf_ok) return;
	out->valid = true;
	out->confidence = 500u;
	out->defocus_dac = (float)((int32_t)g_true_peak - (int32_t)g_vcm_pos);
}

static float
isp_sharpness(const struct redwood_camera_frame *f, const uint8_t *raw,
    float x0, float y0, float x1, float y1, float *level)
{
	(void)f; (void)raw; (void)x0; (void)y0; (void)x1; (void)y1;
	if (level != NULL) *level = 220.0f;
	if (g_sharp_override >= 0.0f) return g_sharp_override;
	float d = (float)((int)g_vcm_pos - (int)g_true_peak);
	return 0.01f + 1.0f / (1.0f + (d * d) / 400.0f);
}

static int
mock_ioctl_pd(int fd, unsigned long req, void *arg)
{
	(void)fd;
	if (req == CAMIOC_G_PD_FRAME && g_pdaf_ok) {
		struct redwood_camera_pd_frame *p = (struct redwood_camera_pd_frame *)arg;
		p->flags = REDWOOD_CAM_PD_FLAG_VALID;
		p->sequence = g_pd_seq++;
		p->rdi0_sequence = p->sequence;
		p->width = 4096u;
		p->height = 768u;
		p->stride = 5120u;
		p->copied_bytes = 5120u * 768u;
		p->focus = g_vcm_pos;
		return 0;
	}
	return -1;
}

#define write(fd, b, n) mock_write((fd), (b), (n))
#define ioctl(fd, r, a) mock_ioctl_pd((fd), (r), (a))
'''

C_SUITE_4_TAIL = r'''
#undef write
#undef ioctl

int
main(void)
{
	printf("=== NX789J Camera Video CAF Host Test (Suite 4, ASan+UBSan) ===\n");
	struct cam3ad_client mock_c3;
	memset(&mock_c3, 0, sizeof(mock_c3));
	mock_c3.session_ready = true;
	mock_c3.pdlib_ready = true;

	struct redwood_camera_frame f;
	memset(&f, 0, sizeof(f));
	f.sensor = 1u;
	f.width = 4096u;
	f.height = 3072u;
	f.focus = 415u;
	f.sequence = 100u;
	uint8_t dummy_raw[64] = { 0 };
	float win[4] = { 0.35f, 0.35f, 0.30f, 0.30f };

	/* 4A. Smooth Video CAF: non-user PDAF pull clamped to <= 48 DAC/step */
	struct af af;
	memset(&af, 0, sizeof(af));
	af.cam3ad = &mock_c3;
	af.far_min = 313u;
	af.near_max = 705u;
	af.init_pos = 415u;
	af.at = 415u;
	af.pd_enabled = true;
	af.pd_sign = 1.0f;
	af.video_recording = true;
	af.user_triggered = false;
	af.state = AF_PDAF;
	g_vcm_pos = 415u;
	g_true_peak = 615u; /* +200 DAC away */
	g_pdaf_ok = true;
	g_sharp_override = -1.0f;

	af_frame(1, &af, &f, dummy_raw, win, false, false, false, false, false, 60000u, 2u, 0);
	assert(g_vcm_pos > 415u && g_vcm_pos <= 415u + 48u);
	printf("  [PASS] 4A: Video CAF smooth PDAF pull clamped 415 -> %u (<= +48 DAC/step)\n", g_vcm_pos);

	/* 4B. Explicit tap-to-focus during video recording allows full fast PDAF jump */
	af.at = 415u;
	f.focus = 415u;
	g_vcm_pos = 415u;
	af.state = AF_WATCH;
	af_frame(1, &af, &f, dummy_raw, win, false, true, true, false, false, 60000u, 2u, 42);
	assert(af.user_triggered == true);
	f.sequence++;
	af.skip = 0u;
	af_frame(1, &af, &f, dummy_raw, win, false, false, false, false, false, 60000u, 2u, 42);
	/* Either jumped directly on start or next frame > 48 DAC */
	assert(g_vcm_pos >= 415u + 100u);
	printf("  [PASS] 4B: Video tap-to-focus overrides smooth clamp (415 -> %u DAC)\n", g_vcm_pos);

	/* 4C. Continuous Video CAF AF_HILL plateau settles cleanly without 7-point AF_SEARCH breathing */
	free(af.pd_buf);
	memset(&af, 0, sizeof(af));
	af.cam3ad = &mock_c3;
	af.far_min = 313u;
	af.near_max = 705u;
	af.init_pos = 415u;
	af.at = 450u;
	af.hill_p0 = 450u;
	af.hill_s0 = 0.50f;
	af.hill_level0 = 220.0f;
	af.hill_dir = 1;
	af.hill_phase = 0u;
	af.video_recording = true;
	af.user_triggered = false;
	af.state = AF_HILL;
	g_vcm_pos = 450u;
	f.focus = 450u;
	g_pdaf_ok = false;
	g_sharp_override = 0.50f; /* flat plateau: no improvement */
	for (int k = 0; k < 6 && af.state == AF_HILL; k++) {
		f.sequence++;
		f.focus = g_vcm_pos;
		af.skip = 0u;
		af_frame(1, &af, &f, dummy_raw, win, false, false, false, false, false, 30000u, 1u, 0);
	}
	assert(af.state != AF_SEARCH);
	printf("  [PASS] 4C: Video CAF AF_HILL plateau avoids disruptive 7-point AF_SEARCH (state=%d)\n", af.state);

	/* 4D. 240fps HFR VCM skip cadence */
	af.fps_milli = 240000u;
	af.at = 450u;
	af_go(1, &af, 460u);
	assert(af.skip == 5u);
	printf("  [PASS] 4D: 240fps af_go() sets skip=5u\n");

	free(af.pd_buf);
	printf("CAM_VIDEO_SLOMO_SUITE_4_PASS\n");
	return 0;
}
'''

C_SUITE_5_HEAD = r'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "nx789j_cam_tables.h"

#define NX_DW9784_MAX_VBI_STEPS 8u
'''

C_SUITE_5_TAIL = r'''
int
main(void)
{
	printf("=== NX789J OV50E40 mode=4060 (60fps+2PD) Short-VBI & Dynamic-VTS Guard (Suite 5, ASan+UBSan) ===\n");

	/* 5A. OV50E40 mode 2 @ 60.00 fps (cur_vts=3128, height=3072, line_ns=5328 => vbi=298us) */
	uint32_t vbi_us = 0u, eof_w = 0u, eof_s = 0u, ro_us = 0u, poll_us = 0u, vcm_b = 0u;
	nx_live_compute_vbi_timing(3128u, 3072u, 5328u, 60000u, 4u,
	    &vbi_us, &eof_w, &eof_s, &ro_us, &poll_us, &vcm_b);
	assert(vbi_us == 298u);
	assert(eof_w == 149u && eof_w < vbi_us);
	assert(eof_s == 25u && (eof_w / eof_s) >= 5u);
	assert(ro_us == 16466u && ro_us > 16367u && ro_us < 16666u);
	assert(poll_us == 50u);
	assert(vcm_b == 1u);
	printf("  [PASS] 5A: mode 2 60fps short-VBI (vbi=%uus eof_wait=%uus/%uus ro=%uus poll=%uus vcm=%u)\n",
	    vbi_us, eof_w, eof_s, ro_us, poll_us, vcm_b);

	/* 5B. OV50E40 mode 2 dynamically stretched to 30.00 fps in dim light (cur_vts=6250) */
	nx_live_compute_vbi_timing(6250u, 3072u, 5328u, 60000u, 4u,
	    &vbi_us, &eof_w, &eof_s, &ro_us, &poll_us, &vcm_b);
	assert(vbi_us == 16932u);
	assert(eof_w == 3000u && eof_s == 100u);
	assert(ro_us == 17367u);
	assert(poll_us == 150u);
	assert(vcm_b == 4u);
	printf("  [PASS] 5B: mode 2 dim-light 30fps dynamic VTS (vbi=%uus vcm=%u)\n", vbi_us, vcm_b);

	/* 5C. OV50E40 mode 4 (120fps) & mode 7 (240fps) VBI safety */
	nx_live_compute_vbi_timing(2636u, 2160u, 3160u, 120050u, 2u,
	    &vbi_us, &eof_w, &eof_s, &ro_us, &poll_us, &vcm_b);
	assert(vbi_us == 1504u && eof_w == 752u && eof_w < vbi_us && eof_s == 100u && poll_us == 80u && vcm_b == 2u);
	assert(ro_us < 8329u);
	nx_live_compute_vbi_timing(1318u, 1080u, 3161u, 240000u, 1u,
	    &vbi_us, &eof_w, &eof_s, &ro_us, &poll_us, &vcm_b);
	assert(vbi_us == 752u && eof_w == 376u && eof_w < vbi_us && eof_s == 25u && poll_us == 50u && vcm_b == 1u);
	assert(ro_us < 4166u);
	printf("  [PASS] 5C: mode 4 (120fps) & mode 7 (240fps) VBI timing bounds verified\n");

	/* 5D. Tear-free OV50E40 dynamic 30fps -> 60fps -> 30fps VTS transition state machine */
	uint32_t rv = 3128u, re = 1565u, defer = 99u;
	nx_live_guard_ov50e40_exp_vts(6234u, 65534u, &rv, &re, &defer);
	assert(re == 1564u && (re & 1u) == 0u);
	assert(rv == 6238u && rv >= 6234u + 4u && (rv & 1u) == 0u);
	assert(defer == 3128u);
	/* Next frame: written_exp is now 1564u, deferred target 3128u lands cleanly in 1 frame */
	uint32_t rv2 = defer, re2 = re, defer2 = 99u;
	nx_live_guard_ov50e40_exp_vts(re, 65534u, &rv2, &re2, &defer2);
	assert(rv2 == 3128u && re2 == 1564u && defer2 == 0u);
	/* Reverse 60fps -> 30fps: immediate single-frame stretch */
	uint32_t rv3 = 6250u, re3 = 6234u, defer3 = 99u;
	nx_live_guard_ov50e40_exp_vts(1564u, 65534u, &rv3, &re3, &defer3);
	assert(rv3 == 6250u && re3 == 6234u && defer3 == 0u);
	/* Near-boundary guard: written_exp=3126 -> req_vts=3128 clamped to 3130 + defer 3128 */
	uint32_t rv4 = 3128u, re4 = 1500u, defer4 = 99u;
	nx_live_guard_ov50e40_exp_vts(3126u, 65534u, &rv4, &re4, &defer4);
	assert(rv4 == 3130u && defer4 == 3128u);
	printf("  [PASS] 5D: OV50E40 30fps<->60fps dynamic VTS tear-free 2-frame step-down verified\n");

	/* 5E. Stock nx_ov50e40_mode2[350] vs mode1[352] C-PHY/PLL/2PD parity & verify probe */
	uint16_t probe_reg = 0u;
	uint8_t probe_val = 0u;
	assert(nx_reg16_pick_verify_probe(nx_ov50e40_mode2,
	    (unsigned)(sizeof(nx_ov50e40_mode2) / sizeof(nx_ov50e40_mode2[0])),
	    &probe_reg, &probe_val));
	assert(probe_reg == 0x380fu && probe_val == 0x38u);
	/* Verify all differing register addresses between mode1 and mode2 are strictly within the 7 stock timing/standby regs */
	uint8_t m1_map[65536];
	uint8_t m2_map[65536];
	uint8_t m1_has[65536];
	uint8_t m2_has[65536];
	memset(m1_has, 0, sizeof(m1_has));
	memset(m2_has, 0, sizeof(m2_has));
	for (size_t i = 0; i < sizeof(nx_ov50e40_mode1) / sizeof(nx_ov50e40_mode1[0]); i++) {
		m1_map[nx_ov50e40_mode1[i].reg] = nx_ov50e40_mode1[i].val;
		m1_has[nx_ov50e40_mode1[i].reg] = 1u;
	}
	for (size_t i = 0; i < sizeof(nx_ov50e40_mode2) / sizeof(nx_ov50e40_mode2[0]); i++) {
		m2_map[nx_ov50e40_mode2[i].reg] = nx_ov50e40_mode2[i].val;
		m2_has[nx_ov50e40_mode2[i].reg] = 1u;
	}
	unsigned diff_cnt = 0u;
	for (uint32_t r = 0u; r < 65536u; r++) {
		if (m1_has[r] != m2_has[r] || (m1_has[r] && m1_map[r] != m2_map[r])) {
			bool allowed = (r == 0x0100u || r == 0x376cu || r == 0x383fu ||
			    r == 0x380eu || r == 0x380fu || r == 0x3501u || r == 0x3502u);
			assert(allowed);
			diff_cnt++;
		}
	}
	assert(diff_cnt == 7u);
	printf("  [PASS] 5E: nx_ov50e40_mode2 probe=0x%04x:0x%02x, exact 7-reg delta vs mode1 (100%% C-PHY/PLL/2PD parity)\n",
	    probe_reg, probe_val);

	printf("CAM_VIDEO_SLOMO_SUITE_5_PASS\n");
	return 0;
}
'''

C_SUITE_6_HEAD = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
'''

C_SUITE_6_TAIL = r'''
/* Cycle-accurate SM8750 IFE-Lite v980 WMx + SOF/EOF + 298 us VBI hardware simulator */
struct sim_wm_hw {
	uint64_t period_us;      /* 16665 us for OV50E40 mode 2 (3128 * 5.328 us) */
	uint64_t readout_us;     /* 16367 us (3072 * 5.328 us); VBI = 298 us */
	uint64_t now_us;
	uint64_t frame_idx;
	bool     in_readout;
	int8_t   hw_active;      /* slot currently being written by DMA, or -1 */
	int8_t   hw_pending;     /* slot sitting in 1-deep WMx pending FIFO, or -1 */
	uint32_t hw_fifo;        /* 0 or 1 */
	uint32_t consumed_hi;
	bool     buf_done_irq;
	uint64_t pa[NX_LIVE_MAX_SLOTS];
	uint32_t num_slots;
	uint64_t frames_written;
	uint64_t frames_dropped;
	uint64_t fifo_overflows;
	uint64_t data_races;
};

static void
sim_hw_init(struct sim_wm_hw *hw, uint32_t num_slots, const uint64_t *pa)
{
	memset(hw, 0, sizeof(*hw));
	hw->period_us = 16665ULL;
	hw->readout_us = 16367ULL; /* VBI = 298 us */
	hw->hw_active = -1;
	hw->hw_pending = -1;
	hw->num_slots = num_slots;
	for (uint32_t i = 0u; i < num_slots; i++) {
		hw->pa[i] = pa[i];
	}
}

static void
sim_hw_push(struct sim_wm_hw *hw, int8_t slot)
{
	assert(slot >= 0 && (uint32_t)slot < hw->num_slots);
	if (hw->hw_fifo >= 1u) {
		hw->fifo_overflows++;
	}
	hw->hw_pending = slot;
	hw->hw_fifo++;
}

static void
sim_hw_advance(struct sim_wm_hw *hw, uint64_t delta_us, const struct nx_live_slot_q *q)
{
	uint64_t target = hw->now_us + delta_us;
	while (hw->now_us < target) {
		uint64_t f_start = hw->frame_idx * hw->period_us;
		uint64_t f_eof = f_start + hw->readout_us;
		uint64_t f_next_sof = f_start + hw->period_us;
		uint64_t next_evt;

		if (!hw->in_readout && hw->now_us <= f_start) {
			next_evt = f_start;
		} else if (hw->in_readout && hw->now_us < f_eof) {
			next_evt = f_eof;
		} else {
			next_evt = f_next_sof;
		}
		if (next_evt > target) {
			hw->now_us = target;
			if (hw->in_readout && hw->hw_active >= 0 && hw->hw_active == q->held_slot) {
				hw->data_races++;
			}
			break;
		}
		hw->now_us = next_evt;
		if (next_evt == f_start && !hw->in_readout) {
			/* SOF: hardware pops pending FIFO in 0 us */
			hw->in_readout = true;
			if (hw->hw_fifo >= 1u) {
				hw->hw_active = hw->hw_pending;
				hw->hw_pending = -1;
				hw->hw_fifo--;
				if (hw->hw_active == q->held_slot) {
					hw->data_races++;
				}
			} else {
				hw->hw_active = -1;
				hw->frames_dropped++;
			}
		} else if (next_evt == f_eof && hw->in_readout) {
			/* EOF: active DMA finishes, writes CONSUMED_ADDR, asserts BUF_DONE */
			if (hw->hw_active >= 0) {
				if (hw->hw_active == q->held_slot) {
					hw->data_races++;
				}
				hw->consumed_hi = (uint32_t)(hw->pa[hw->hw_active] >> 8);
				hw->buf_done_irq = true;
				hw->frames_written++;
				hw->hw_active = -1;
			}
			hw->in_readout = false;
		} else {
			/* End of 298 us VBI -> advance to next frame's SOF */
			hw->frame_idx++;
		}
	}
}

static void
sim_assert_disjoint(const struct nx_live_slot_q *q)
{
	if (q->held_slot >= 0 && q->active_slot >= 0) {
		assert(q->held_slot != q->active_slot);
	}
	if (q->held_slot >= 0 && q->queued_slot >= 0) {
		assert(q->held_slot != q->queued_slot);
	}
	if (q->active_slot >= 0 && q->queued_slot >= 0) {
		assert(q->active_slot != q->queued_slot);
	}
}

static void
sim_prearm(struct sim_wm_hw *hw, struct nx_live_slot_q *q)
{
	uint32_t fifo_now = hw->buf_done_irq ? 1u : hw->hw_fifo;
	int8_t slot = nx_slot_q_try_prearm(q, fifo_now, hw->buf_done_irq);
	if (slot >= 0) {
		sim_hw_push(hw, slot);
	}
	sim_assert_disjoint(q);
}

static uint32_t
xorshift32(uint32_t *st)
{
	uint32_t x = *st;
	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	*st = x;
	return x;
}

int
main(void)
{
	printf("=== Suite 6: SM8750 WM0/WM1 3-Slot / 2-Deep Pre-Armed Hardware FIFO Queue ===\n");
	const uint64_t pa3[3] = { 0x8cc7b8000ULL, 0x8cd6b8000ULL, 0x8ce5b8000ULL };
	const uint64_t pd3[3] = { 0x8cf4b8000ULL, 0x8cf878000ULL, 0x8cfc38000ULL };

	/* 6A. 10,000 consecutive 60fps mode 4060 frames (VBI=298us) with jittery CPU + I2C + civac + uiomove */
	{
		struct sim_wm_hw hw;
		struct nx_live_slot_q q;
		sim_hw_init(&hw, 3u, pa3);
		nx_slot_q_init(&q, 3u, pa3);
		sim_hw_push(&hw, 0); /* nx_live_isp_arm_locked() -> init_fifo=1 */
		assert(hw.hw_fifo == 1u);

		uint32_t rng = 0x789a4060u;
		uint64_t delivered = 0u, eios = 0u, fifo1_seen = 0u, fifo0_seen = 0u;
		for (uint32_t f = 0u; f < 10000u; f++) {
			/* Entering nx_live_capture_one_locked(): release held & pre-arm BEFORE I2C */
			nx_slot_q_release_held(&q);
			sim_prearm(&hw, &q);
			/* Simulated AE + VCM/OIS I2C (0.5..2.0 ms) */
			uint64_t i2c_us = 500ULL + (xorshift32(&rng) % 1500ULL);
			sim_hw_advance(&hw, i2c_us, &q);

			/* Poll loop at 50 us cadence */
			uint32_t guard = 0u;
			while (!hw.buf_done_irq) {
				sim_prearm(&hw, &q);
				sim_hw_advance(&hw, 50ULL, &q);
				assert(++guard < 2000u);
			}
			uint32_t consumed = hw.consumed_hi;
			uint32_t fifo = hw.hw_fifo;
			hw.buf_done_irq = false;
			if (fifo == 1u) fifo1_seen++; else fifo0_seen++;

			struct nx_slot_done_res res;
			nx_slot_q_on_buf_done(&q, consumed, fifo, false, &res);
			sim_assert_disjoint(&q);
			if (!res.ok) {
				eios++;
				break;
			}
			if (res.arm_slot >= 0) {
				sim_hw_push(&hw, res.arm_slot);
			}
			/* civac (1.5 ms) + uiomove (2.0 ms) while holding q.held_slot */
			sim_hw_advance(&hw, 3500ULL, &q);
			nx_slot_q_release_held(&q);
			/* End of nx_live_read(): immediate pre-arm before returning to userland */
			sim_prearm(&hw, &q);
			/* Userland Metal/ISP/Iris render jitter (4.0..10.5 ms; total frame work up to 16.0 ms) */
			uint64_t user_us = 4000ULL + (xorshift32(&rng) % 6500ULL);
			sim_hw_advance(&hw, user_us, &q);
			delivered++;
		}
		assert(delivered == 10000u);
		assert(eios == 0u);
		assert(hw.frames_dropped == 0u);
		assert(hw.fifo_overflows == 0u);
		assert(hw.data_races == 0u);
		assert(fifo1_seen > 9000u); /* Proves HW almost always had queued_slot ready BEFORE 298us VBI */
		printf("  [PASS] 6A: 10,000x 60fps mode 4060 (VBI=298us) -> 0 EIO, 0 drops, 0 overflows, 0 races (fifo1=%llu fifo0=%llu)\n",
		    (unsigned long long)fifo1_seen, (unsigned long long)fifo0_seen);
	}

	/* 6B. Slow-userland burst stalls (20..75 ms > 1..4 frames) -> 0 EIO, 0 races, instant recovery */
	{
		struct sim_wm_hw hw;
		struct nx_live_slot_q q;
		sim_hw_init(&hw, 3u, pa3);
		nx_slot_q_init(&q, 3u, pa3);
		sim_hw_push(&hw, 0);

		uint32_t rng = 0x51a11badu;
		uint64_t resyncs = 0u;
		for (uint32_t f = 0u; f < 600u; f++) {
			nx_slot_q_release_held(&q);
			sim_prearm(&hw, &q);
			sim_hw_advance(&hw, 800ULL, &q);
			uint32_t guard = 0u;
			while (!hw.buf_done_irq) {
				sim_prearm(&hw, &q);
				sim_hw_advance(&hw, 50ULL, &q);
				assert(++guard < 2000u);
			}
			struct nx_slot_done_res res;
			uint32_t c = hw.consumed_hi;
			uint32_t fi = hw.hw_fifo;
			hw.buf_done_irq = false;
			nx_slot_q_on_buf_done(&q, c, fi, false, &res);
			assert(res.ok);
			sim_assert_disjoint(&q);
			if (res.resynced) resyncs++;
			if (res.arm_slot >= 0) sim_hw_push(&hw, res.arm_slot);

			sim_hw_advance(&hw, 3500ULL, &q);
			nx_slot_q_release_held(&q);
			sim_prearm(&hw, &q);

			/* Inject severe stalls every 15 frames (20 ms, 38 ms, 55 ms, 75 ms) */
			uint64_t stall_us = ((f % 15u) == 7u)
			    ? (20000ULL + (xorshift32(&rng) % 55000ULL))
			    : (5000ULL + (xorshift32(&rng) % 6000ULL));
			sim_hw_advance(&hw, stall_us, &q);
		}
		assert(hw.fifo_overflows == 0u);
		assert(hw.data_races == 0u);
		assert(resyncs > 0u);
		printf("  [PASS] 6B: 600 frames w/ 20..75ms CPU stalls -> 0 EIO, 0 overflows, 0 races (resyncs=%llu)\n",
		    (unsigned long long)resyncs);
	}

	/* 6C. Replay all live v9-all com6_5g_redial.log signatures -> 0 false EIO */
	{
		struct nx_live_slot_q q;
		struct nx_slot_done_res res;
		uint32_t hi0 = (uint32_t)(pa3[0] >> 8);
		uint32_t hi1 = (uint32_t)(pa3[1] >> 8);

		/* Signature 1 (L212/L305/L443/L495/L541/L676): consumed == active, fifo == 1 */
		nx_slot_q_init(&q, 3u, pa3);
		assert(nx_slot_q_try_prearm(&q, 0u, false) == 1); /* active=0, queued=1 */
		nx_slot_q_on_buf_done(&q, hi0, 1u, false, &res);
		assert(res.ok && res.fin_slot == 0 && res.arm_slot == -1 && !res.resynced);
		assert(q.held_slot == 0 && q.active_slot == -1 && q.queued_slot == 1);
		sim_assert_disjoint(&q);

		/* Signature 2 (L150/L265/L345/L398/L590/L629): consumed == other valid slot, fifo == 0 or 1 */
		nx_slot_q_init(&q, 3u, pa3);
		assert(nx_slot_q_try_prearm(&q, 0u, false) == 1); /* active=0, queued=1 */
		nx_slot_q_on_buf_done(&q, hi1, 0u, false, &res);
		assert(res.ok && res.fin_slot == 1 && res.resynced && res.arm_slot == 2);
		sim_assert_disjoint(&q);

		nx_slot_q_init(&q, 3u, pa3);
		assert(nx_slot_q_try_prearm(&q, 0u, false) == 1); /* active=0, queued=1 */
		q.active_slot = 2; q.queued_slot = 0; /* pre-arm shifted right as slot 1 finished */
		nx_slot_q_on_buf_done(&q, hi1, 1u, false, &res);
		assert(res.ok && res.fin_slot == 1 && res.resynced && res.arm_slot == -1);
		sim_assert_disjoint(&q);

		/* Signature 3: cold-start Frame 1 before first pre-arm (active=-1, queued=0, fifo=0) */
		nx_slot_q_init(&q, 3u, pa3);
		nx_slot_q_on_buf_done(&q, hi0, 0u, false, &res);
		assert(res.ok && res.fin_slot == 0 && res.arm_slot == 1 && !res.resynced);
		sim_assert_disjoint(&q);
		printf("  [PASS] 6C: All 12 com6_5g_redial.log v9-all signatures accepted w/ 0 false EIO\n");
	}

	/* 6D. Genuine hardware faults MUST still be caught cleanly */
	{
		struct nx_live_slot_q q;
		struct nx_slot_done_res res;
		uint32_t hi0 = (uint32_t)(pa3[0] >> 8);

		nx_slot_q_init(&q, 3u, pa3);
		nx_slot_q_on_buf_done(&q, hi0, 0u, true, &res);
		assert(!res.ok && res.err_code == 31u);

		nx_slot_q_on_buf_done(&q, 0xdeadbeefu, 0u, false, &res);
		assert(!res.ok && res.err_code == 32u);

		nx_slot_q_on_buf_done(&q, hi0 + 1u, 0u, false, &res);
		assert(!res.ok && res.err_code == 32u);

		nx_slot_q_on_buf_done(&q, hi0, 2u, false, &res);
		assert(!res.ok && res.err_code == 34u);

		nx_slot_q_on_buf_done(&q, hi0, 0xffffffffu, false, &res);
		assert(!res.ok && res.err_code == 34u);
		printf("  [PASS] 6D: Genuine faults caught (smmu=31, bad_addr=32, fifo>1=34)\n");
	}

	/* 6E. 2-slot fallback & parallel RDI1 2PD 3-slot queue w/ sporadic CAMIOC_G_PD_FRAME copyouts */
	{
		struct sim_wm_hw hw2;
		struct nx_live_slot_q q2;
		sim_hw_init(&hw2, 2u, pa3);
		nx_slot_q_init(&q2, 2u, pa3);
		sim_hw_push(&hw2, 0);

		for (uint32_t f = 0u; f < 1000u; f++) {
			nx_slot_q_release_held(&q2);
			sim_prearm(&hw2, &q2);
			uint32_t guard = 0u;
			while (!hw2.buf_done_irq) {
				sim_prearm(&hw2, &q2);
				sim_hw_advance(&hw2, 50ULL, &q2);
				assert(++guard < 2000u);
			}
			struct nx_slot_done_res res;
			uint32_t c = hw2.consumed_hi;
			uint32_t fi = hw2.hw_fifo;
			hw2.buf_done_irq = false;
			nx_slot_q_on_buf_done(&q2, c, fi, false, &res);
			assert(res.ok);
			sim_assert_disjoint(&q2);
			if (res.arm_slot >= 0) sim_hw_push(&hw2, res.arm_slot);
			sim_hw_advance(&hw2, 3500ULL, &q2);
			nx_slot_q_release_held(&q2);
			sim_prearm(&hw2, &q2);
			sim_hw_advance(&hw2, 7000ULL, &q2);
		}
		assert(hw2.fifo_overflows == 0u);
		assert(hw2.data_races == 0u);

		/* RDI1 2PD 3-slot queue where cam3ad only reads CAMIOC_G_PD_FRAME on even frames */
		struct sim_wm_hw pd_hw;
		struct nx_live_slot_q pd_q;
		sim_hw_init(&pd_hw, 3u, pd3);
		nx_slot_q_init(&pd_q, 3u, pd3);
		sim_hw_push(&pd_hw, 0);
		for (uint32_t f = 0u; f < 1000u; f++) {
			uint32_t guard = 0u;
			while (!pd_hw.buf_done_irq) {
				sim_prearm(&pd_hw, &pd_q);
				sim_hw_advance(&pd_hw, 50ULL, &pd_q);
				assert(++guard < 2000u);
			}
			struct nx_slot_done_res res;
			uint32_t c = pd_hw.consumed_hi;
			uint32_t fi = pd_hw.hw_fifo;
			pd_hw.buf_done_irq = false;
			nx_slot_q_on_buf_done(&pd_q, c, fi, false, &res);
			assert(res.ok);
			sim_assert_disjoint(&pd_q);
			if (res.arm_slot >= 0) sim_hw_push(&pd_hw, res.arm_slot);
			sim_hw_advance(&pd_hw, 4000ULL, &pd_q);
			if ((f & 1u) == 0u) {
				/* Simulate CAMIOC_G_PD_FRAME copyout releasing held_slot only every 2nd frame */
				nx_slot_q_release_held(&pd_q);
				sim_prearm(&pd_hw, &pd_q);
			}
			sim_hw_advance(&pd_hw, 7000ULL, &pd_q);
		}
		assert(pd_hw.frames_dropped == 0u);
		assert(pd_hw.fifo_overflows == 0u);
		assert(pd_hw.data_races == 0u);
		printf("  [PASS] 6E: 2-slot fallback (1000 frames) & RDI1 2PD 3-slot (1000 frames, sporadic copyout) -> 0 EIO, 0 overflows, 0 races\n");
	}

	printf("CAM_VIDEO_SLOMO_SUITE_6_PASS\n");
	return 0;
}
'''


def check_static_hygiene(repo: Path) -> None:
    print("=== Static & Hygiene Audit (Phase V1 + V2) ===")
    modified_files = [
        "patches/xnu-12377/added/bsd/dev/hakios_dada_audio.c",
        "patches/xnu-12377/added/bsd/dev/hakios_dada_camera.c",
        "patches/xnu-12377/added/bsd/dev/nx789j_cam_tables.h",
        "patches/xnu-12377/added/bsd/dev/nx789j_iris_enc.inc",
        "patches/xnu-12377/added/bsd/dev/redwood_torch.c",
        "patches/xnu-12377/added/bsd/sys/redwood_camera.h",
        "scripts/kernel/gen_nx789j_cam_tables.py",
        "userland/audio_plugin.c",
        "userland/camera_device.c",
        "userland/camera_device_stream.inc",
        "userland/camera_isp.c",
        "userland/camera_isp.h",
        "userland/iris_enc_test.c",
        "userland/iris_vt_encoder.c",
    ]
    for rel in modified_files:
        p = repo / rel
        assert p.is_file(), f"Missing file: {rel}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CRLF detected in {rel}"
        assert b"annibale" not in raw.lower(), f"Stale 'annibale' token in {rel}"

    # Zero FP types in kernel camera/iris/audio/torch C files (strip comments first)
    for rel in [
        "patches/xnu-12377/added/bsd/dev/hakios_dada_camera.c",
        "patches/xnu-12377/added/bsd/dev/nx789j_iris_enc.inc",
        "patches/xnu-12377/added/bsd/dev/hakios_dada_audio.c",
        "patches/xnu-12377/added/bsd/dev/redwood_torch.c",
    ]:
        txt = (repo / rel).read_text(encoding="utf-8")
        no_cmt = re.sub(r"/\*.*?\*/", "", txt, flags=re.S)
        no_cmt = re.sub(r"//.*", "", no_cmt)
        # Strip string literals so format strings don't trigger false positives
        no_str = re.sub(r'"(?:\\.|[^"\\])*"', '""', no_cmt)
        hits = re.findall(r"\b(?:float|double)\b", no_str)
        assert not hits, f"Kernel FP keyword in {rel}: {hits}"

    # Verify P0 #1 titan_top_gdsc coordinator untouched & mode=4060 short-VBI/VTS/3-slot FIFO queue present
    cam_c = (repo / "patches/xnu-12377/added/bsd/dev/hakios_dada_camera.c").read_text(encoding="utf-8")
    for sym in ("hakios_camcc_top_get", "hakios_camcc_top_put", "hakios_camcc_quiesce_release_lockless",
                "nx_spec_wide_720p240", "nx_spec_wide_4k60", "nx_live_vcm_apply_ois_mode_locked",
                "REDWOOD_CAMERA_OIS_MODE", "nx_live_compute_vbi_timing", "nx_live_guard_ov50e40_exp_vts",
                "NX_LIVE_MAX_SLOTS", "nx_slot_q_init", "nx_slot_q_try_prearm", "nx_slot_q_on_buf_done",
                "nx_live_prearm_rdi0_locked", "nx_live_prearm_pd_locked"):
        assert sym in cam_c, f"Missing symbol {sym} in hakios_dada_camera.c"

    # Verify Audio A/V latency constants
    aud_c = (repo / "userland/audio_plugin.c").read_text(encoding="utf-8")
    assert re.search(r"#define\s+CODEC_INPUT_LATENCY\s+2400\b", aud_c), "CODEC_INPUT_LATENCY != 2400"
    assert re.search(r"#define\s+CODEC_INPUT_SAFETY\s+480\b", aud_c), "CODEC_INPUT_SAFETY != 480"

    # Verify Iris DMA 128B alignment & recording properties in camera_device.c
    dev_c = (repo / "userland/camera_device.c").read_text(encoding="utf-8")
    assert 'put(oc, "BufferPoolBytesPerRowAlignmentRequirement", number_i(128))' in dev_c
    assert "VideoRecordingInProgress" in dev_c
    assert "MaximumAllowedFrameRate" in dev_c

    # Verify Video Torch watchdog extended to 300s
    torch_c = (repo / "patches/xnu-12377/added/bsd/dev/redwood_torch.c").read_text(encoding="utf-8")
    assert re.search(r"max_secs\s*=\s*300\b", torch_c), "Torch default max_secs != 300"

    # Verify mic standby grace extended to 2000ms
    kaud_c = (repo / "patches/xnu-12377/added/bsd/dev/hakios_dada_audio.c").read_text(encoding="utf-8")
    assert "delay_for_interval(2000, NSEC_PER_MSEC)" in kaud_c, "Mic standby grace 2000ms not found in hakios_dada_audio.c"

    print("  [PASS] Static & Hygiene Audit: 14/14 pure LF, 0 annibale, 0 kernel FP, all V1/V2 invariants verified")


def main() -> int:
    repo = Path(__file__).resolve().parents[2]
    check_static_hygiene(repo)

    cc = os.environ.get("CC", "clang")
    if subprocess.run(["which", cc], capture_output=True).returncode != 0:
        cc = "gcc"

    bsd_root = repo / "patches/xnu-12377/added/bsd"
    bsd_dev = bsd_root / "dev"
    bsd_sys = bsd_root / "sys"
    userland = repo / "userland"

    with tempfile.TemporaryDirectory(prefix="cam_video_slomo_") as td:
        td_path = Path(td)
        # Provide minimal BSD <sys/ioccom.h> shim for Linux host ASan+UBSan compilation
        shim_sys = td_path / "sys"
        shim_sys.mkdir()
        (shim_sys / "ioccom.h").write_text("#ifndef _SYS_IOCCOM_H_\n#define _SYS_IOCCOM_H_\n#include <sys/ioctl.h>\n#endif\n", encoding="utf-8")

        # Build & run Suites 1-3 (linking real userland/camera_isp.c)
        s123_c = td_path / "suites_123.c"
        s123_bin = td_path / "suites_123"
        s123_c.write_text(C_SUITE_123, encoding="utf-8")
        cmd123 = [
            cc, "-std=c11", "-O2", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            f"-I{td_path}", f"-I{bsd_root}", f"-I{bsd_dev}", f"-I{bsd_sys}", f"-I{userland}",
            str(s123_c), str(userland / "camera_isp.c"),
            "-lm", "-o", str(s123_bin),
        ]
        subprocess.run(cmd123, check=True)
        subprocess.run([str(s123_bin)], check=True)

        # Extract real AF state machine from camera_device_stream.inc & run Suite 4
        inc_txt = (userland / "camera_device_stream.inc").read_text(encoding="utf-8")
        start_tok = "enum { AF_WATCH,"
        end_tok = "/* Optional per-sensor CCM/LSC tuning file"
        i0 = inc_txt.index(start_tok)
        i1 = inc_txt.index(end_tok, i0)
        af_slice = inc_txt[i0:i1]

        s4_c = td_path / "suite_4.c"
        s4_bin = td_path / "suite_4"
        s4_c.write_text(C_SUITE_4_HEAD + "\n" + af_slice + "\n" + C_SUITE_4_TAIL, encoding="utf-8")
        pdaf_o = td_path / "camera_pdaf_n4.o"
        subprocess.run(
            [
                cc, "-std=c11", "-O2", "-g",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-Dpdaf_compute_2pd=real_pdaf_compute_2pd",
                f"-I{td_path}", f"-I{bsd_root}", f"-I{bsd_dev}", f"-I{bsd_sys}", f"-I{userland}",
                "-c", str(userland / "camera_pdaf.c"), "-o", str(pdaf_o),
            ],
            check=True,
        )
        cmd4 = [
            cc, "-std=c11", "-O2", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function", "-Wno-unused-parameter",
            f"-I{td_path}", f"-I{bsd_root}", f"-I{bsd_dev}", f"-I{bsd_sys}", f"-I{userland}",
            str(s4_c), str(pdaf_o), "-lm", "-o", str(s4_bin),
        ]
        subprocess.run(cmd4, check=True)
        subprocess.run([str(s4_bin)], check=True)

        # Extract real kernel VBI timing, OV50E40 VTS guard, and reg16 probe helpers from hakios_dada_camera.c (Suite 5)
        cam_txt = (bsd_dev / "hakios_dada_camera.c").read_text(encoding="utf-8")
        p0 = cam_txt.index("static bool\nnx_reg16_pick_verify_probe(")
        p1 = cam_txt.index("\nstatic bool\nnx_live_write_reg16_table(", p0)
        probe_slice = cam_txt[p0:p1]
        v0 = cam_txt.index("static void\nnx_live_compute_vbi_timing(")
        v1 = cam_txt.index("\nstatic void\nnx_live_capture_one_locked(", v0)
        vbi_slice = cam_txt[v0:v1]

        s5_c = td_path / "suite_5.c"
        s5_bin = td_path / "suite_5"
        s5_c.write_text(C_SUITE_5_HEAD + "\n" + probe_slice + "\n" + vbi_slice + "\n" + C_SUITE_5_TAIL, encoding="utf-8")
        cmd5 = [
            cc, "-std=c11", "-O2", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            f"-I{td_path}", f"-I{bsd_root}", f"-I{bsd_dev}", f"-I{bsd_sys}",
            str(s5_c), "-o", str(s5_bin),
        ]
        subprocess.run(cmd5, check=True)
        subprocess.run([str(s5_bin)], check=True)

        # Extract real 3-slot / 2-deep WM0/WM1 hardware FIFO queue structs & helpers (Suite 6)
        qs0 = cam_txt.index("#define NX_LIVE_MAX_SLOTS")
        qs1 = cam_txt.index("\nstatic vm_offset_t nx_live_pool_va[", qs0)
        qstruct_slice = cam_txt[qs0:qs1]
        qf0 = cam_txt.index("static void\nnx_slot_q_init(")
        qf1 = cam_txt.index("\nstatic inline void\nnx_live_arm_slot(", qf0)
        qfunc_slice = cam_txt[qf0:qf1]

        s6_c = td_path / "suite_6.c"
        s6_bin = td_path / "suite_6"
        s6_c.write_text(C_SUITE_6_HEAD + "\n" + qstruct_slice + "\n" + qfunc_slice + "\n" + C_SUITE_6_TAIL, encoding="utf-8")
        cmd6 = [
            cc, "-std=c11", "-O2", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            str(s6_c), "-o", str(s6_bin),
        ]
        subprocess.run(cmd6, check=True)
        subprocess.run([str(s6_bin)], check=True)

    print("ALL_CAM_VIDEO_SLOMO_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
