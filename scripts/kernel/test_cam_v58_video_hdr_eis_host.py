#!/usr/bin/env python3
"""Host ASan+LSan+UBSan accuracy/benchmark + arm64e PAC00 cross-compile gate for
NX789J Camera Track C3 (v58):
  - Native 10-bit P010 ('x420'/'xf20') zero-allocation NEON EIS crop/translation
    and per-row rolling-shutter skew compensation (userland/camera_m3.{h,c})
  - Native 16-bit P010 visual optical-flow gyro tracker (fixes NV12-on-P010 bug)
  - 4K30 / 4K60 / 10-bit P010 HDR10/HLG frame-pacing & DW9784 OIS_MOVIE coordinator
  - camera_avtest.m 4K30 / 4K60 / P010 HDR10/HLG + Iris HEVCH9 HW encode self-test
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
USERLAND = ROOT / "userland"
RO_BASE = Path("/root/hakios-nx789j")
IOS_SDK = RO_BASE / "sdk/iPhoneOS.sdk"
VK_INC = RO_BASE / "mesa-t135/include"


def run_static_gates() -> None:
    files = [
        USERLAND / "camera_m3.h",
        USERLAND / "camera_m3.c",
        USERLAND / "camera_avtest.m",
        USERLAND / "camera_device_stream.inc",
        ROOT / "scripts/kernel/test_cam_v58_video_hdr_eis_host.py",
    ]
    forbidden = "anni" + "bale"
    for p in files:
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p} (must be pure LF)"
        txt = raw.decode("utf-8", errors="strict")
        assert forbidden not in txt.lower(), f"Forbidden legacy token in {p}"

    m3_c = (USERLAND / "camera_m3.c").read_text(encoding="utf-8")
    sec6_idx = m3_c.find("6. Native 10-bit P010")
    assert sec6_idx > 0, "Missing Section 6 P010 EIS implementation in camera_m3.c"
    sec6_src = m3_c[sec6_idx:]
    for alloc_tok in ("malloc(", "calloc(", "realloc("):
        assert alloc_tok not in sec6_src, f"Zero-allocation violation: {alloc_tok} found in P010 EIS section"
    for neon_tok in ("vld2q_u16", "vld4q_u16", "vmull_u16", "vmlal_u16", "vrshrn_n_u32"):
        assert neon_tok in sec6_src, f"Missing ARM64 NEON intrinsic {neon_tok} in P010 EIS section"

    stream_src = (USERLAND / "camera_device_stream.inc").read_text(encoding="utf-8")
    assert "cam_p010_downscale_slice" in stream_src, "Missing cam_p010_downscale_slice wiring"
    assert "REDWOOD_P010_EIS_OFF" in stream_src, "Missing REDWOOD_P010_EIS_OFF kill-switch"
    assert "cam_gyro_tracker_update_p010" in stream_src, "Missing P010 gyro tracker wiring"
    assert "want_zsl && is_nv12_8" in stream_src, "Missing 8-bit NV12 guard on ZSL push"
    assert "want_pano && is_nv12_8" in stream_src, "Missing 8-bit NV12 guard on Panorama feed"

    avtest_src = (USERLAND / "camera_avtest.m").read_text(encoding="utf-8")
    for marker in (
        "--record-4k30",
        "--record-4k60",
        "--record-p010-hdr",
        "--codec",
        "--hdr",
        "--eis",
        "--out",
        "--movie-out",
        "HEVC_Main10_AutoLevel",
        "UsingHardwareAcceleratedVideoEncoder",
        "CAM_AVTEST_RESULT",
        "kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange",
        "AVCaptureColorSpace_HLG_BT2020",
    ):
        assert marker in avtest_src, f"Missing marker {marker} in camera_avtest.m"

    print("[PASS] Gate 1: Static/LF/hygiene + zero-alloc P010 NEON + stream wiring + avtest markers")


HARNESS_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "camera_m3.h"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static double
now_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6;
}

static inline uint16_t
pack_p010(int v10)
{
	if (v10 < 0) v10 = 0;
	if (v10 > 1023) v10 = 1023;
	return (uint16_t)((uint32_t)v10 << 6);
}

static void
check_p010_low6_zero(const uint16_t *buf, size_t count, const char *tag)
{
	for (size_t i = 0; i < count; i++) {
		if ((buf[i] & 0x3Fu) != 0u) {
			fprintf(stderr, "FAIL: %s dirty low6 bits at idx=%zu val=0x%04x\n",
			    tag, i, (unsigned)buf[i]);
			abort();
		}
	}
}

/* ---- Test 2.1: Lossless Identity & Even-Aligned Crop Copy ---- */
static void
test_p010_identity_and_crop(void)
{
	const uint32_t SW = 320u, SH = 180u;
	uint16_t *sy = calloc((size_t)SW * SH, sizeof(uint16_t));
	uint16_t *suv = calloc((size_t)SW * (SH / 2u), sizeof(uint16_t));
	uint16_t *dy = calloc((size_t)SW * SH, sizeof(uint16_t));
	uint16_t *duv = calloc((size_t)SW * (SH / 2u), sizeof(uint16_t));
	assert(sy && suv && dy && duv);

	/* Deliberately inject dirty low 6 bits into input to verify 0xFFC0 hygiene */
	for (uint32_t r = 0; r < SH; r++) {
		for (uint32_t c = 0; c < SW; c++) {
			uint16_t v = pack_p010((int)((r * 3u + c * 2u) % 940u + 64u));
			sy[(size_t)r * SW + c] = (uint16_t)(v | (uint16_t)((r + c) & 0x3Fu));
		}
	}
	for (uint32_t ur = 0; ur < SH / 2u; ur++) {
		for (uint32_t cx = 0; cx < SW / 2u; cx++) {
			suv[(size_t)ur * SW + cx * 2u + 0u] = (uint16_t)(pack_p010((int)(320u + (cx % 380u))) | 0x2Au);
			suv[(size_t)ur * SW + cx * 2u + 1u] = (uint16_t)(pack_p010((int)(700u - (ur % 300u))) | 0x15u);
		}
	}

	struct cam_p010_eis_warp w;
	assert(cam_p010_eis_compute_warp(SW, SH, SW, SH, 1.0f, 0.0f, 0.0f, 0.0f, 0.0f, &w));
	assert(w.kind == CAM_P010_WARP_IDENTITY);
	assert(w.int_x0 == 0u && w.int_y0 == 0u);
	assert(cam_p010_eis_apply_frame(&w, sy, SW * 2u, suv, SW * 2u, dy, SW * 2u, duv, SW * 2u));

	check_p010_low6_zero(dy, (size_t)SW * SH, "identity_y");
	check_p010_low6_zero(duv, (size_t)SW * (SH / 2u), "identity_uv");
	for (size_t i = 0; i < (size_t)SW * SH; i++) {
		assert(dy[i] == (uint16_t)(sy[i] & 0xFFC0u));
	}
	for (size_t i = 0; i < (size_t)SW * (SH / 2u); i++) {
		assert(duv[i] == (uint16_t)(suv[i] & 0xFFC0u));
	}

	/* Even-aligned integer EIS crop (320x180 -> 256x144 with dx=+8, dy=-6) */
	const uint32_t DW = 256u, DH = 144u;
	assert(cam_p010_eis_compute_warp(SW, SH, DW, DH, (float)SW / (float)DW, 8.0f, -6.0f, 0.0f, 0.0f, &w));
	assert(w.kind == CAM_P010_WARP_IDENTITY);
	assert(w.int_x0 == 40u && w.int_y0 == 12u);
	assert(cam_p010_eis_apply_frame(&w, sy, SW * 2u, suv, SW * 2u, dy, DW * 2u, duv, DW * 2u));
	for (uint32_t r = 0; r < DH; r++) {
		for (uint32_t c = 0; c < DW; c++) {
			assert(dy[(size_t)r * DW + c] == (uint16_t)(sy[(size_t)(r + 12u) * SW + (c + 40u)] & 0xFFC0u));
		}
	}

	free(sy); free(suv); free(dy); free(duv);
	printf("[PASS] Test 2.1: P010 lossless IDENTITY & even-aligned crop (0 LSB err, low-6 hygiene=0)\n");
}

/* ---- Test 2.2: Sub-pixel Translation Accuracy (PSNR >= 50 dB) & Neutral Chroma Integrity ---- */
static void
test_p010_subpixel_shift_accuracy(void)
{
	const uint32_t SW = 400u, SH = 240u;
	const uint32_t DW = 320u, DH = 192u;
	/* Exact 1:1 pixel pitch crop with 40px X margin and 24px Y margin -> SHIFT1X fast path */
	const float z = (float)SW / (float)DW;
	const float dx = 7.375f, dy_shift = -4.625f;

	uint16_t *sy = calloc((size_t)SW * SH, sizeof(uint16_t));
	uint16_t *suv = calloc((size_t)SW * (SH / 2u), sizeof(uint16_t));
	uint16_t *dy = calloc((size_t)DW * DH, sizeof(uint16_t));
	uint16_t *duv = calloc((size_t)DW * (DH / 2u), sizeof(uint16_t));
	assert(sy && suv && dy && duv);

	/* Smooth 10-bit BT.2020 HLG gradient (64..940) + constant neutral chroma 512<<6 (0x8000) */
	for (uint32_t r = 0; r < SH; r++) {
		for (uint32_t c = 0; c < SW; c++) {
			double v = 500.0 + 300.0 * sin((double)c * 0.03) * cos((double)r * 0.025)
			         + 100.0 * ((double)c / (double)SW);
			sy[(size_t)r * SW + c] = pack_p010((int)llround(v));
		}
	}
	for (size_t i = 0; i < (size_t)SW * (SH / 2u); i++) {
		suv[i] = 0x8000u; /* exact neutral 512 << 6 */
	}

	struct cam_p010_eis_warp w;
	assert(cam_p010_eis_compute_warp(SW, SH, DW, DH, z, dx, dy_shift, 0.0f, 0.0f, &w));
	assert(w.kind == CAM_P010_WARP_SHIFT1X);
	assert(!w.clamped);
	assert(cam_p010_eis_apply_frame(&w, sy, SW * 2u, suv, SW * 2u, dy, DW * 2u, duv, DW * 2u));

	check_p010_low6_zero(dy, (size_t)DW * DH, "shift1x_y");
	check_p010_low6_zero(duv, (size_t)DW * (DH / 2u), "shift1x_uv");

	/* Verify neutral chroma has ZERO drift and ZERO Cb/Cr bleed */
	for (size_t i = 0; i < (size_t)DW * (DH / 2u); i++) {
		assert(duv[i] == 0x8000u);
	}

	/* Verify analytical 10-bit PSNR >= 55 dB & max error <= 2 LSB */
	double mse = 0.0;
	int max_err = 0;
	for (uint32_t r = 0; r < DH; r++) {
		for (uint32_t c = 0; c < DW; c++) {
			double sx = (double)w.x0_px + (double)c * (double)w.step_x_px;
			double syc = (double)w.y0_px + (double)r * (double)w.step_y_px;
			double truth = 500.0 + 300.0 * sin(sx * 0.03) * cos(syc * 0.025)
			             + 100.0 * (sx / (double)SW);
			double got = (double)(dy[(size_t)r * DW + c] >> 6);
			double err = fabs(got - truth);
			if ((int)ceil(err) > max_err) max_err = (int)ceil(err);
			mse += err * err;
		}
	}
	mse /= (double)((size_t)DW * DH);
	double psnr = (mse > 1e-12) ? (10.0 * log10((1023.0 * 1023.0) / mse)) : 99.9;
	assert(psnr >= 55.0);
	assert(max_err <= 2);

	/* Verify non-trivial distinct Cb/Cr ramps have zero Cb<->Cr cross-bleed */
	for (uint32_t ur = 0; ur < SH / 2u; ur++) {
		for (uint32_t cx = 0; cx < SW / 2u; cx++) {
			suv[(size_t)ur * SW + cx * 2u + 0u] = pack_p010(256); /* constant Cb=256 */
			suv[(size_t)ur * SW + cx * 2u + 1u] = pack_p010(768); /* constant Cr=768 */
		}
	}
	assert(cam_p010_eis_apply_frame(&w, sy, SW * 2u, suv, SW * 2u, dy, DW * 2u, duv, DW * 2u));
	for (uint32_t ur = 0; ur < DH / 2u; ur++) {
		for (uint32_t cx = 0; cx < DW / 2u; cx++) {
			assert((duv[(size_t)ur * DW + cx * 2u + 0u] >> 6) == 256u);
			assert((duv[(size_t)ur * DW + cx * 2u + 1u] >> 6) == 768u);
		}
	}

	free(sy); free(suv); free(dy); free(duv);
	printf("[PASS] Test 2.2: P010 sub-pixel SHIFT1X accuracy PSNR=%.2f dB max_err=%d/1023 (0 Cb/Cr bleed)\n",
	    psnr, max_err);
}

/* ---- Test 2.3: Rolling-Shutter Skew Geometric Straightening + Slice-Parallel Bit Parity ---- */
static void
test_p010_rolling_shutter_straightening(void)
{
	const uint32_t W = 640u, H = 360u;
	uint16_t *sy = calloc((size_t)W * H, sizeof(uint16_t));
	uint16_t *suv = calloc((size_t)W * (H / 2u), sizeof(uint16_t));
	uint16_t *dy_full = calloc((size_t)W * H, sizeof(uint16_t));
	uint16_t *duv_full = calloc((size_t)W * (H / 2u), sizeof(uint16_t));
	uint16_t *dy_sl = calloc((size_t)W * H, sizeof(uint16_t));
	uint16_t *duv_sl = calloc((size_t)W * (H / 2u), sizeof(uint16_t));
	assert(sy && suv && dy_full && duv_full && dy_sl && duv_sl);

	/* Synthetic rolling-shutter jello: vertical white bar skewed by +24 px from top to bottom */
	const double skew_px = 24.0;
	const double bar_cx = (double)W * 0.5;
	for (uint32_t r = 0; r < H; r++) {
		double t = ((double)r + 0.5) / (double)H - 0.5;
		/* Account for 1.18x zoom scaling so bar maps to exact destination vertical center */
		double bar_x = bar_cx + t * skew_px;
		for (uint32_t c = 0; c < W; c++) {
			double d = fabs((double)c - bar_x);
			double v = (d < 4.0) ? 900.0 : (d < 8.0 ? (900.0 - (d - 4.0) * 190.0) : 140.0);
			sy[(size_t)r * W + c] = pack_p010((int)llround(v));
		}
	}
	for (size_t i = 0; i < (size_t)W * (H / 2u); i++) {
		suv[i] = 0x8000u;
	}

	struct cam_p010_eis_warp w;
	/* Action Mode 1.18x zoom + rs_skew_x_px=+24.0 cancels the +24 px rolling-shutter tilt */
	assert(cam_p010_eis_compute_warp(W, H, W, H, 1.18f, 0.0f, 0.0f, (float)skew_px, 0.0f, &w));
	assert(w.kind == CAM_P010_WARP_BILINEAR);
	assert(!w.clamped);
	assert(cam_p010_eis_apply_frame(&w, sy, W * 2u, suv, W * 2u, dy_full, W * 2u, duv_full, W * 2u));

	/* Verify 4-slice concurrent decomposition is bit-identical to full-frame execution */
	for (uint32_t s = 0; s < 4u; s++) {
		uint32_t r0 = (s * H / 4u) & ~1u;
		uint32_t r1 = (s == 3u) ? H : (((s + 1u) * H / 4u) & ~1u);
		assert(cam_p010_eis_apply_slice(&w, sy, W * 2u, suv, W * 2u,
		    dy_sl, W * 2u, duv_sl, W * 2u, r0, r1));
	}
	assert(memcmp(dy_full, dy_sl, (size_t)W * H * sizeof(uint16_t)) == 0);
	assert(memcmp(duv_full, duv_sl, (size_t)W * (H / 2u) * sizeof(uint16_t)) == 0);

	/* Measure bar X-centroid at top (r=20), mid (r=180), bottom (r=340) */
	uint32_t probe_rows[3] = { 20u, H / 2u, H - 20u };
	double centroids[3];
	for (int k = 0; k < 3; k++) {
		uint32_t r = probe_rows[k];
		double wsum = 0.0, xsum = 0.0;
		for (uint32_t c = 0; c < W; c++) {
			double v = (double)(dy_full[(size_t)r * W + c] >> 6) - 140.0;
			if (v > 50.0) {
				wsum += v;
				xsum += v * (double)c;
			}
		}
		assert(wsum > 100.0);
		centroids[k] = xsum / wsum;
	}
	double tilt_err = fabs(centroids[2] - centroids[0]);
	assert(tilt_err < 0.50);

	free(sy); free(suv); free(dy_full); free(duv_full); free(dy_sl); free(duv_sl);
	printf("[PASS] Test 2.3: P010 Action-EIS 1.18x + RS skew straightening err=%.3f px (4-slice bit-exact)\n",
	    tilt_err);
}

/* ---- Test 2.4: 4K P010 -> 1080p BOX2X Accuracy + 4K Throughput Benchmark ---- */
static void
test_p010_4k_box2x_and_benchmark(void)
{
	const uint32_t W4K = 3840u, H4K = 2160u;
	const uint32_t W1080 = 1920u, H1080 = 1080u;
	uint16_t *sy = malloc((size_t)W4K * H4K * sizeof(uint16_t));
	uint16_t *suv = malloc((size_t)W4K * (H4K / 2u) * sizeof(uint16_t));
	uint16_t *dy_1080 = malloc((size_t)W1080 * H1080 * sizeof(uint16_t));
	uint16_t *duv_1080 = malloc((size_t)W1080 * (H1080 / 2u) * sizeof(uint16_t));
	uint16_t *dy_4k = malloc((size_t)W4K * H4K * sizeof(uint16_t));
	uint16_t *duv_4k = malloc((size_t)W4K * (H4K / 2u) * sizeof(uint16_t));
	assert(sy && suv && dy_1080 && duv_1080 && dy_4k && duv_4k);

	for (uint32_t r = 0; r < H4K; r++) {
		uint16_t *row = sy + (size_t)r * W4K;
		uint16_t base = (uint16_t)((r & 255u) + 128u);
		for (uint32_t c = 0; c < W4K; c++) {
			row[c] = pack_p010((int)(base + (c & 127u)));
		}
	}
	for (uint32_t ur = 0; ur < H4K / 2u; ur++) {
		uint16_t *row = suv + (size_t)ur * W4K;
		for (uint32_t cx = 0; cx < W4K / 2u; cx++) {
			row[cx * 2u + 0u] = pack_p010(400 + (int)(cx & 63u));
			row[cx * 2u + 1u] = pack_p010(600 - (int)(ur & 63u));
		}
	}

	/* Exact 4K -> 1080p BOX2X accuracy check */
	double t0 = now_ms();
	assert(cam_p010_downscale_slice(sy, W4K * 2u, suv, W4K * 2u, W4K, H4K,
	    dy_1080, W1080 * 2u, duv_1080, W1080 * 2u, W1080, H1080, 0u, H1080));
	double box_ms = now_ms() - t0;

	/* Spot-verify exact 2x2 average on Y and UV */
	for (uint32_t r = 0; r < H1080; r += 37u) {
		for (uint32_t c = 0; c < W1080; c += 53u) {
			uint32_t s = (uint32_t)(sy[(size_t)(r * 2u) * W4K + c * 2u] >> 6)
			           + (uint32_t)(sy[(size_t)(r * 2u) * W4K + c * 2u + 1u] >> 6)
			           + (uint32_t)(sy[(size_t)(r * 2u + 1u) * W4K + c * 2u] >> 6)
			           + (uint32_t)(sy[(size_t)(r * 2u + 1u) * W4K + c * 2u + 1u] >> 6);
			uint16_t exp = (uint16_t)(((s + 2u) >> 2) << 6);
			assert(dy_1080[(size_t)r * W1080 + c] == exp);
		}
	}
	for (uint32_t ur = 0; ur < H1080 / 2u; ur += 29u) {
		for (uint32_t cx = 0; cx < W1080 / 2u; cx += 41u) {
			uint32_t sc = cx * 4u;
			uint32_t su = (uint32_t)(suv[(size_t)(ur * 2u) * W4K + sc] >> 6)
			            + (uint32_t)(suv[(size_t)(ur * 2u) * W4K + sc + 2u] >> 6)
			            + (uint32_t)(suv[(size_t)(ur * 2u + 1u) * W4K + sc] >> 6)
			            + (uint32_t)(suv[(size_t)(ur * 2u + 1u) * W4K + sc + 2u] >> 6);
			uint32_t sv = (uint32_t)(suv[(size_t)(ur * 2u) * W4K + sc + 1u] >> 6)
			            + (uint32_t)(suv[(size_t)(ur * 2u) * W4K + sc + 3u] >> 6)
			            + (uint32_t)(suv[(size_t)(ur * 2u + 1u) * W4K + sc + 1u] >> 6)
			            + (uint32_t)(suv[(size_t)(ur * 2u + 1u) * W4K + sc + 3u] >> 6);
			assert(duv_1080[(size_t)ur * W1080 + cx * 2u + 0u] == (uint16_t)(((su + 2u) >> 2) << 6));
			assert(duv_1080[(size_t)ur * W1080 + cx * 2u + 1u] == (uint16_t)(((sv + 2u) >> 2) << 6));
		}
	}

	/* 4K SHIFT1X EIS+RS warp benchmark (single-thread host ASan) */
	struct cam_p010_eis_warp w4k;
	assert(cam_p010_eis_compute_warp(W4K, H4K, W4K, H4K, 1.066389f, 18.5f, -11.25f, 14.0f, -3.5f, &w4k));
	assert(w4k.kind == CAM_P010_WARP_BILINEAR);
	double t1 = now_ms();
	assert(cam_p010_eis_apply_frame(&w4k, sy, W4K * 2u, suv, W4K * 2u, dy_4k, W4K * 2u, duv_4k, W4K * 2u));
	double warp_ms = now_ms() - t1;
	assert((dy_4k[0] & 0x3Fu) == 0u && (duv_4k[0] & 0x3Fu) == 0u);

	free(sy); free(suv); free(dy_1080); free(duv_1080); free(dy_4k); free(duv_4k);
	printf("[PASS] Test 2.4: 4K P010->1080p BOX2X bit-exact (%.2f ms host/ASan) + 4K EIS+RS (%.2f ms host/ASan)\n",
	    box_ms, warp_ms);
}

/* ---- Test 2.5: P010 vs NV12 Visual Gyro Optical-Flow Tracker Parity ---- */
static void
test_p010_gyro_tracker_parity(void)
{
	const uint32_t W = 320u, H = 240u;
	uint8_t *nv0 = calloc((size_t)W * H, 1);
	uint8_t *nv1 = calloc((size_t)W * H, 1);
	uint16_t *p0 = calloc((size_t)W * H, sizeof(uint16_t));
	uint16_t *p1 = calloc((size_t)W * H, sizeof(uint16_t));
	assert(nv0 && nv1 && p0 && p1);

	for (uint32_t r = 0; r < H; r++) {
		for (uint32_t c = 0; c < W; c++) {
			double v0 = 128.0 + 70.0 * sin((double)c * 0.09) + 30.0 * cos((double)r * 0.08);
			double v1 = 128.0 + 70.0 * sin((double)(c + 12u) * 0.09) + 30.0 * cos((double)r * 0.08);
			int i0 = (int)llround(v0 < 0 ? 0 : (v0 > 255 ? 255 : v0));
			int i1 = (int)llround(v1 < 0 ? 0 : (v1 > 255 ? 255 : v1));
			nv0[(size_t)r * W + c] = (uint8_t)i0;
			nv1[(size_t)r * W + c] = (uint8_t)i1;
			/* Equivalent 10-bit P010 representation: i8 * 4 << 6 */
			p0[(size_t)r * W + c] = pack_p010(i0 * 4);
			p1[(size_t)r * W + c] = pack_p010(i1 * 4);
		}
	}

	struct cam_gyro_tracker g_nv, g_p10;
	cam_gyro_tracker_init(&g_nv);
	cam_gyro_tracker_init(&g_p10);
	struct cam_gyro_sample snv, sp10;

	cam_gyro_tracker_update_nv12(&g_nv, 1000000000ULL, nv0, W, W, H, 69.0f, &snv);
	cam_gyro_tracker_update_nv12(&g_nv, 1033333333ULL, nv1, W, W, H, 69.0f, &snv);

	cam_gyro_tracker_update_p010(&g_p10, 1000000000ULL, p0, W * 2u, W, H, 69.0f, &sp10);
	cam_gyro_tracker_update_p010(&g_p10, 1033333333ULL, p1, W * 2u, W, H, 69.0f, &sp10);

	assert(sp10.wy_rad_s > 1.10f && sp10.wy_rad_s < 2.00f);
	float p10_vis_wy = sp10.wy_rad_s;
	float rel_diff = fabsf(p10_vis_wy - snv.wy_rad_s) / (fabsf(snv.wy_rad_s) + 1e-6f);
	assert(rel_diff < 0.02f);

	/* Verify IMU freshness priority on P010 path */
	cam_gyro_tracker_feed_imu(&g_p10, 2000000000ULL, -0.12f, 0.77f, 0.03f);
	cam_gyro_tracker_update_p010(&g_p10, 2016666667ULL, p1, W * 2u, W, H, 69.0f, &sp10);
	assert(sp10.from_imu && fabsf(sp10.wy_rad_s - 0.77f) < 1e-5f);

	free(nv0); free(nv1); free(p0); free(p1);
	printf("[PASS] Test 2.5: P010 vs NV12 gyro tracker parity (nv12=%.4f p010=%.4f diff=%.2f%%)\n",
	    snv.wy_rad_s, p10_vis_wy, rel_diff * 100.0f);
}

/* ---- Test 2.6: 4K60 / P010 HDR10/HLG Frame Pacing, PTS Guard & OIS_MOVIE Coordinator ---- */
static void
test_video_hdr_eis_coordinator(void)
{
	struct cam_video_hdr_eis_tracker tr;
	cam_video_hdr_eis_tracker_init(&tr);

	struct cam_video_hdr_eis_cfg cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.sensor = 1u;
	cfg.width = 3840u;
	cfg.height = 2160u;
	cfg.target_fps = 60u;
	cfg.pixel_format = 0x78343230u; /* 'x420' P010 */
	cfg.color_space = 2;            /* HLG BT.2020 */
	cfg.stab_mode = 3;              /* Action / CinematicExtended */
	cfg.video_recording = true;

	struct cam_video_hdr_eis_plan pl;
	uint64_t t_ns = 1000000000ULL;
	for (int i = 0; i < 60; i++) {
		assert(cam_video_hdr_eis_plan_step(&tr, &cfg, t_ns, &pl));
		assert(pl.is_p010 && pl.is_hdr_bt2020);
		assert(pl.want_ois_movie);
		assert(pl.want_p010_eis && pl.want_action_rs);
		assert(pl.require_hevc_main10);
		assert(fabsf(pl.min_eis_zoom - 1.18f) < 1e-4f);
		assert(fabsf(pl.readout_sec - 0.01637f) < 1e-5f);
		assert(pl.max_budget_us == 6500u);
		assert(pl.pts_monotonic_ok && pl.est_dropped_frames == 0u);
		t_ns += 16666667ULL;
	}
	assert(tr.frames == 60ULL && tr.p010_frames == 60ULL && tr.eis_active_frames == 60ULL);
	assert(tr.pts_backwards == 0ULL && tr.est_drops == 0ULL);

	/* Inject a backwards PTS and a 2-frame drop gap to verify detector */
	assert(cam_video_hdr_eis_plan_step(&tr, &cfg, t_ns - 50000000ULL, &pl));
	assert(!pl.pts_monotonic_ok && tr.pts_backwards == 1ULL);
	assert(cam_video_hdr_eis_plan_step(&tr, &cfg, t_ns + 33333334ULL, &pl));
	assert(pl.pts_monotonic_ok && pl.est_dropped_frames == 2u && tr.est_drops == 2ULL);

	/* Kill-switches & stop recording */
	cfg.ois_movie_off = true;
	cfg.p010_eis_off = true;
	assert(cam_video_hdr_eis_plan_step(&tr, &cfg, t_ns + 50000000ULL, &pl));
	assert(!pl.want_ois_movie && !pl.want_p010_eis && fabsf(pl.min_eis_zoom - 1.0f) < 1e-5f);

	/* 120fps Slo-Mo disables heavy P010 EIS and keeps 4.5 ms HFR budget */
	cfg.ois_movie_off = false;
	cfg.p010_eis_off = false;
	cfg.target_fps = 120u;
	assert(cam_video_hdr_eis_plan_step(&tr, &cfg, t_ns + 58333333ULL, &pl));
	assert(!pl.want_p010_eis && pl.max_budget_us == 4500u && pl.want_ois_movie);

	/* Stop recording returns DW9784 OIS to STILL */
	cfg.video_recording = false;
	assert(cam_video_hdr_eis_plan_step(&tr, &cfg, t_ns + 66666666ULL, &pl));
	assert(!pl.want_ois_movie && !pl.want_p010_eis);

	printf("[PASS] Test 2.6: 4K60/P010 HDR coordinator (OIS_MOVIE, EIS, PTS guard, kill-switches)\n");
}

/* ---- Test 2.7: Negative & Boundary Safety Guards (Zero ASan OOB / Zero UB) ---- */
static void
test_boundary_guards(void)
{
	struct cam_p010_eis_warp w;
	assert(!cam_p010_eis_compute_warp(0, 1080, 1920, 1080, 1.0f, 0, 0, 0, 0, &w));
	assert(!cam_p010_eis_compute_warp(1921, 1080, 1920, 1080, 1.0f, 0, 0, 0, 0, &w));
	assert(!cam_p010_eis_compute_warp(1920, 1080, 1920, 1081, 1.0f, 0, 0, 0, 0, &w));
	assert(!cam_p010_eis_compute_warp(1920, 1080, 1920, 1080, 1.0f, 0, 0, 0, 0, NULL));

	/* Extreme shift + skew + NaN/Inf safely clamped inside tiny 32x32 frame */
	uint16_t sy[32 * 32], suv[32 * 16], dy[32 * 32], duv[32 * 16];
	for (int i = 0; i < 32 * 32; i++) sy[i] = pack_p010(512);
	for (int i = 0; i < 32 * 16; i++) suv[i] = 0x8000u;

	assert(cam_p010_eis_compute_warp(32, 32, 32, 32, 1.25f, 9999.0f, -9999.0f, 500.0f, -500.0f, &w));
	assert(w.clamped);
	assert(cam_p010_eis_apply_frame(&w, sy, 64, suv, 64, dy, 64, duv, 64));
	/* Reject odd byte stride & undersized stride & NULL pointers */
	assert(!cam_p010_eis_apply_frame(&w, sy, 63, suv, 64, dy, 64, duv, 64));
	assert(!cam_p010_eis_apply_frame(&w, sy, 32, suv, 64, dy, 64, duv, 64));
	assert(!cam_p010_eis_apply_frame(&w, NULL, 64, suv, 64, dy, 64, duv, 64));

	/* NaN/Inf inputs sanitize cleanly to 1.0x / 0 shift */
	assert(cam_p010_eis_compute_warp(32, 32, 32, 32, NAN, INFINITY, -INFINITY, NAN, INFINITY, &w));
	assert(w.kind == CAM_P010_WARP_IDENTITY);
	assert(cam_p010_eis_apply_frame(&w, sy, 64, suv, 64, dy, 64, duv, 64));

	/* NULL / undersized gyro tracker calls do not crash */
	struct cam_gyro_tracker gt;
	cam_gyro_tracker_init(&gt);
	struct cam_gyro_sample gs;
	cam_gyro_tracker_update_p010(NULL, 100ULL, sy, 64, 32, 32, 69.0f, &gs);
	cam_gyro_tracker_update_p010(&gt, 100ULL, NULL, 64, 32, 32, 69.0f, &gs);
	cam_gyro_tracker_update_p010(&gt, 200ULL, sy, 63, 32, 32, 69.0f, &gs);

	printf("[PASS] Test 2.7: Negative & boundary safety guards (0 OOB, 0 UB, 0 leaks)\n");
}

int
main(void)
{
	test_p010_identity_and_crop();
	test_p010_subpixel_shift_accuracy();
	test_p010_rolling_shutter_straightening();
	test_p010_4k_box2x_and_benchmark();
	test_p010_gyro_tracker_parity();
	test_video_hdr_eis_coordinator();
	test_boundary_guards();
	printf("V58_P010_EIS_HOST_ALL_PASS\n");
	return 0;
}
'''


def run_host_asan_suite() -> None:
    cc = None
    for cand in ("/usr/bin/clang", "/usr/bin/gcc", "/usr/bin/cc"):
        if Path(cand).is_file():
            cc = cand
            break
    if cc is None:
        cc = shutil.which("clang") or shutil.which("gcc")
    assert cc is not None, "Neither clang nor gcc found on host"
    with tempfile.TemporaryDirectory(prefix="v58_p010_eis_") as td:
        tdp = Path(td)
        (tdp / "sys").mkdir(exist_ok=True)
        (tdp / "sys" / "ioccom.h").write_text("#include <sys/ioctl.h>\n", encoding="utf-8")
        harness = tdp / "harness.c"
        out_bin = tdp / "harness_bin"
        harness.write_text(HARNESS_C, encoding="utf-8")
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
            f"-I{tdp}",
            f"-I{ROOT / 'patches/xnu-12377/added/bsd/sys'}",
            f"-I{USERLAND}",
            str(USERLAND / "camera_m3.c"),
            str(harness),
            "-lm",
            "-o",
            str(out_bin),
        ]
        subprocess.run(cmd, check=True)
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:strict_string_checks=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        res = subprocess.run([str(out_bin)], env=env, capture_output=True, text=True)
        if res.stdout:
            print(res.stdout.strip())
        if res.stderr:
            print(res.stderr.strip(), file=sys.stderr)
        assert res.returncode == 0, f"Host ASan/UBSan harness failed with rc={res.returncode}"
        assert "V58_P010_EIS_HOST_ALL_PASS" in res.stdout


def run_arm64e_cross_gates() -> None:
    xnu_clang = shutil.which("xnu-clang") or "/opt/unixnu-linux/CommandLineTools/usr/bin/xnu-clang"
    codesign = str(RO_BASE / "host-bin/codesign")
    nm_bin = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
    otool_bin = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
    if not (Path(xnu_clang).exists() and IOS_SDK.exists() and Path(codesign).exists()):
        print("[SKIP] Gate 3: iOS arm64e cross-toolchain not present in this environment")
        return

    env = os.environ.copy()
    env["PATH"] = f"{RO_BASE / 'host-bin'}:/opt/unixnu-linux/CommandLineTools/usr/bin:{env.get('PATH', '')}"
    sys_inc = ROOT / "patches/xnu-12377/added/bsd/sys"
    dev_inc = ROOT / "patches/xnu-12377/added/bsd/dev"
    forbidden = "anni" + "bale"

    with tempfile.TemporaryDirectory(prefix="v58_arm64e_") as td:
        tdp = Path(td)

        # 3A: Emit arm64e assembly for camera_m3.c and prove ARM64 NEON vector instructions emitted
        m3_asm = tdp / "camera_m3.s"
        subprocess.run(
            [
                xnu_clang, "-arch", "arm64e",
                "-isysroot", str(IOS_SDK), "-miphoneos-version-min=17.0",
                "-O2", "-Wall", "-Wextra", "-Werror",
                f"-I{sys_inc}", f"-I{USERLAND}",
                "-S", str(USERLAND / "camera_m3.c"),
                "-o", str(m3_asm),
            ],
            env=env, check=True,
        )
        dis = m3_asm.read_text(encoding="utf-8", errors="ignore")
        neon_hits = re.findall(r"^\s*(ld2|ld4|st2|umull|umlal|rshrn|ushr|shl)\b", dis, re.M)
        assert len(neon_hits) >= 20, f"Expected >=20 ARM64 NEON insns in camera_m3.s, got {len(neon_hits)}"
        print(f"  [3A] arm64e camera_m3.s NEON verification PASS ({len(neon_hits)} vector insns emitted)")

        # 3B: Build 3-TU libredwood-vt.dylib + 10-TU arm64e PAC00 libredwood-torch26.dylib
        stub_c = tdp / "cmcapture_stub.c"
        stub_dylib = tdp / "CMCapture.dylib"
        stub_c.write_text("int FigCapturePreloadShaders(void) { return 0; }\n", encoding="utf-8")
        subprocess.run(
            [
                xnu_clang, "-arch", "arm64e",
                "-isysroot", str(IOS_SDK), "-miphoneos-version-min=17.0",
                "-dynamiclib",
                "-install_name", "/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture",
                "-o", str(stub_dylib), str(stub_c),
            ],
            env=env, check=True,
        )

        vt_out = tdp / "libredwood-vt.dylib"
        subprocess.run(
            [
                xnu_clang, "-arch", "arm64e",
                "-isysroot", str(IOS_SDK), "-miphoneos-version-min=17.0",
                "-Os", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
                "-DIRIS_VT_PLUGIN_BUILD",
                "-install_name", "/redwood/lib/libredwood-vt.dylib",
                f"-I{sys_inc}", f"-I{USERLAND}",
                "-framework", "CoreFoundation", "-framework", "CoreMedia",
                "-framework", "CoreVideo", "-framework", "VideoToolbox", "-lm",
                str(USERLAND / "iris_vt_plugin.c"),
                str(USERLAND / "iris_vt_decoder.c"),
                str(USERLAND / "iris_vt_encoder.c"),
                "-o", str(vt_out),
            ],
            env=env, check=True,
        )

        torch_out = tdp / "libredwood-torch26.dylib"
        subprocess.run(
            [
                xnu_clang, "-arch", "arm64e",
                "-isysroot", str(IOS_SDK), "-miphoneos-version-min=17.0",
                "-Os", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
                "-install_name", "/redwood/lib/libredwood-torch26.dylib",
                f"-I{sys_inc}", f"-I{dev_inc}", f"-I{USERLAND}", f"-I{VK_INC}",
                "-framework", "CoreFoundation", "-framework", "CoreMedia",
                "-framework", "CoreVideo", "-framework", "IOSurface",
                "-framework", "Metal", "-framework", "VideoToolbox",
                "-lobjc", "-lz", "-lm", "-lMobileGestalt",
                str(USERLAND / "inject_torch26.c"),
                str(USERLAND / "camera_device.c"),
                str(USERLAND / "camera_m3.c"),
                str(USERLAND / "camera_isp.c"),
                str(USERLAND / "camera_isp_gpu.c"),
                str(USERLAND / "camera_isp_spectra.c"),
                str(USERLAND / "camera_pdaf.c"),
                str(USERLAND / "cam3ad_client.c"),
                str(vt_out),
                str(stub_dylib),
                "-o", str(torch_out),
            ],
            env=env, check=True,
        )
        subprocess.run([codesign, "-f", "-s", "-", str(torch_out)], env=env, check=True)
        subprocess.run([codesign, "-v", str(torch_out)], env=env, check=True)
        f_torch = subprocess.run(["file", str(torch_out)], capture_output=True, text=True, check=True).stdout
        assert "arm64e (caps: PAC00)" in f_torch, f"Unexpected arch: {f_torch}"
        syms = subprocess.run([nm_bin, "-gU", str(torch_out)], env=env, capture_output=True, text=True, check=True).stdout
        for need in (
            "_cam_gyro_tracker_update_p010",
            "_cam_p010_eis_compute_warp",
            "_cam_p010_eis_apply_slice",
            "_cam_p010_eis_apply_frame",
            "_cam_p010_downscale_slice",
            "_cam_video_hdr_eis_tracker_init",
            "_cam_video_hdr_eis_plan_step",
        ):
            assert need in syms, f"Missing exported symbol {need} in libredwood-torch26.dylib"
        assert forbidden.encode() not in torch_out.read_bytes().lower()
        print(f"  [3B] 10-TU arm64e PAC00 libredwood-torch26.dylib = {torch_out.stat().st_size} B (codesign -v PASS)")

        # 3C: Build camera_avtest (exact build_camera_stage4.py 4-framework invocation, zero extra link dep!)
        avtest_out = tdp / "camera_avtest"
        ent = USERLAND / "camera_avtest.entitlements"
        subprocess.run(
            [
                xnu_clang, "-arch", "arm64e",
                "-isysroot", str(IOS_SDK), "-miphoneos-version-min=17.0",
                "-Os", "-fobjc-arc", "-Wall", "-Wextra", "-Werror",
                "-framework", "Foundation",
                "-framework", "AVFoundation",
                "-framework", "CoreMedia",
                "-framework", "CoreVideo",
                "-o", str(avtest_out),
                str(USERLAND / "camera_avtest.m"),
            ],
            env=env, check=True,
        )
        subprocess.run([codesign, "-f", "-s", "-", "--entitlements", str(ent), str(avtest_out)], env=env, check=True)
        subprocess.run([codesign, "-v", str(avtest_out)], env=env, check=True)
        f_av = subprocess.run(["file", str(avtest_out)], capture_output=True, text=True, check=True).stdout
        assert "arm64e (caps: PAC00)" in f_av, f"Unexpected arch: {f_av}"
        av_raw = avtest_out.read_bytes()
        assert forbidden.encode() not in av_raw.lower()
        for tok in (b"--record-4k60", b"--record-p010-hdr", b"HEVC_Main10_AutoLevel", b"CAM_AVTEST_RESULT"):
            assert tok in av_raw, f"Missing string {tok!r} in compiled camera_avtest"
        print(f"  [3C] arm64e PAC00 camera_avtest = {avtest_out.stat().st_size} B (codesign -v + entitlements PASS)")

    print("[PASS] Gate 3: Full arm64e PAC00 NEON + libredwood-torch26.dylib + camera_avtest cross-compile PASS")


def main() -> None:
    run_static_gates()
    run_host_asan_suite()
    run_arm64e_cross_gates()
    print("ALL_CAM_V58_VIDEO_HDR_EIS_GATES_PASS")


if __name__ == "__main__":
    main()
