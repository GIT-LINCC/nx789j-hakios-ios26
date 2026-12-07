#!/usr/bin/env python3
"""Host ASan+LSan+UBSan test suite for v58 Track C2: Real Portrait Subject Segmentation,
Fast Guided Filter Matte Refinement, and Foreground-Excluded Optical Circular-Disk Bokeh.

Verifies:
  1. Static hygiene, pure LF (CR=0), zero forbidden tokens, and 23G90 CPU-only Vision
     safety invariants (never invokes GPU/ANE-only LearnedMattingTiled or
     VNGenerateForegroundInstanceMaskRequest inside Path B1 cameracaptured).
  2. Multi-part synthetic person portrait (dark hair + warm skin + wide shoulders/arm
     outside old fixed ellipse + high-freq textured background + specular bokeh lights):
     - Geodesic segmentation IoU >= 0.85 across entire silhouette (including dark hair & arm)
     - Out-of-ellipse foreground PSNR >= 38 dB (vs legacy ellipse blurring arm/shoulder!)
     - Background high-freq edge energy cut >= 65% + circular bokeh disc on point lights
     - Zero hair/skin halo spill into immediately adjacent background band
  3. Fast Guided Filter (He & Sun) edge lock: coarse 64x48 blocky mask -> full-res 384x288
     boundary PSNR improvement >= +4 dB over naive bilinear upsampling
  4. NV12 4:2:0 anti-spill chroma protection (vivid skin vs green BG, <= 3 LSB bleed)
  5. Kill-switch (REDWOOD_PORTRAIT_SEG=0), uniform checkerboard graceful ellipse fallback,
     420v video-range convexity preservation ([16..235]/[16..240]), padded strides, 0 leaks
  6. Standalone camera_isp.c weak-symbol link test (without camera_portrait.c, mirroring
     iris_enc_test and existing host tests).
"""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile


PORTRAIT_TEST_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "camera_isp.h"
#include "camera_portrait.h"

static double
region_edge_energy(const uint8_t *plane, size_t stride,
    uint32_t x0, uint32_t y0, uint32_t x1, uint32_t y1)
{
	double e = 0.0;
	uint64_t n = 0;
	for (uint32_t r = y0; r + 1u < y1; r++) {
		const uint8_t *p0 = plane + (size_t)r * stride;
		const uint8_t *p1 = plane + (size_t)(r + 1u) * stride;
		for (uint32_t c = x0; c + 1u < x1; c++) {
			e += fabs((double)p0[c + 1u] - (double)p0[c]);
			e += fabs((double)p1[c] - (double)p0[c]);
			n++;
		}
	}
	return (n > 0) ? (e / (double)n) : 0.0;
}

static double
masked_psnr(const uint8_t *a, const uint8_t *b, const uint8_t *gt_mask,
    size_t stride, uint32_t w, uint32_t h, bool want_fg)
{
	double mse = 0.0;
	uint64_t n = 0;
	for (uint32_t r = 0; r < h; r++) {
		for (uint32_t c = 0; c < w; c++) {
			bool is_fg = (gt_mask[(size_t)r * w + c] >= 128u);
			if (is_fg != want_fg) continue;
			double d = (double)a[(size_t)r * stride + c] - (double)b[(size_t)r * stride + c];
			mse += d * d;
			n++;
		}
	}
	if (n == 0) return 99.0;
	mse /= (double)n;
	if (mse < 1e-9) return 99.0;
	return 10.0 * log10((255.0 * 255.0) / mse);
}

/* Build a realistic non-elliptical portrait scene:
 * - Head (warm skin, centered at 0.45, 0.36) + dark hair cap + neck + wide blue shoulders
 *   + outstretched left arm reaching x=0.14 (well outside the old rx=0.28 focus ellipse!)
 * - High-frequency textured greenish background + bright specular point lights in upper-right */
static void
synth_person_scene(uint8_t *y, size_t ys, uint8_t *uv, size_t uvs, uint8_t *gt,
    uint32_t w, uint32_t h)
{
	const uint32_t uv_h = h / 2u;
	const uint32_t uv_w = w / 2u;

	for (uint32_t r = 0; r < h; r++) {
		float ny = (float)r / (float)h;
		for (uint32_t c = 0; c < w; c++) {
			float nx = (float)c / (float)w;

			/* Background: textured greenish foliage (moderate contrast checker + gentle gradient) */
			int bg_tex = (((r / 4u) ^ (c / 4u)) & 1u) ? 24 : -24;
			int yv = 112 + bg_tex;
			int uv_u = 110;
			int uv_v = 104;
			uint8_t fg = 0u;

			/* Specular background point lights (3x3 bright spots at (0.82, 0.22) and (0.86, 0.36)) */
			float dl1 = hypotf((nx - 0.82f) * (float)w, (ny - 0.22f) * (float)h);
			float dl2 = hypotf((nx - 0.86f) * (float)w, (ny - 0.36f) * (float)h);
			if (dl1 <= 2.2f || dl2 <= 2.2f) {
				yv = 250;
				uv_u = 128;
				uv_v = 128;
			}

			/* Person silhouette:
			 * 1. Head oval centered at (0.46, 0.36), rx=0.11, ry=0.15 */
			float hx = (nx - 0.46f) / 0.11f;
			float hy = (ny - 0.36f) / 0.15f;
			bool in_head = (hx * hx + hy * hy <= 1.0f);
			/* 2. Dark hair cap on top of head */
			float hax = (nx - 0.46f) / 0.125f;
			float hay = (ny - 0.27f) / 0.115f;
			bool in_hair = (hax * hax + hay * hay <= 1.0f) && (ny < 0.31f);
			/* 3. Neck */
			bool in_neck = (fabsf(nx - 0.46f) < 0.048f && ny >= 0.48f && ny <= 0.58f);
			/* 4. Wide shoulders/torso (reaching 0.22..0.70 horizontally, down to bottom) */
			float tx = (nx - 0.46f) / 0.24f;
			float ty = (ny - 0.78f) / 0.26f;
			bool in_torso = (tx * tx + ty * ty <= 1.0f) || (ny >= 0.78f && fabsf(nx - 0.46f) <= 0.23f);
			/* 5. Outstretched arm extending far left to nx=0.07 (well outside legacy rx=0.28 ellipse!) */
			bool in_arm = (nx >= 0.07f && nx <= 0.30f && ny >= 0.58f && ny <= 0.69f);

			if (in_torso || in_arm) {
				/* Rich blue shirt with fine pinstripe texture */
				int stripe = ((c / 3u) & 1u) ? 10 : -10;
				yv = 84 + stripe;
				uv_u = 176;
				uv_v = 104;
				fg = 255u;
			}
			if (in_neck || in_head) {
				/* Warm skin with subtle facial texture */
				int tex = (((r / 5u) + (c / 5u)) & 1u) ? 5 : -5;
				yv = 186 + tex;
				uv_u = 102;
				uv_v = 160;
				fg = 255u;
			}
			if (in_hair) {
				/* Dark hair with fine strand texture */
				int strand = ((c & 1u) ? 6 : -6);
				yv = 34 + strand;
				uv_u = 128;
				uv_v = 128;
				fg = 255u;
			}

			y[(size_t)r * ys + c] = (uint8_t)yv;
			gt[(size_t)r * w + c] = fg;
			if ((r & 1u) == 0u && (c & 1u) == 0u && (r / 2u) < uv_h && (c / 2u) < uv_w) {
				uv[(size_t)(r / 2u) * uvs + c] = (uint8_t)uv_u;
				uv[(size_t)(r / 2u) * uvs + c + 1u] = (uint8_t)uv_v;
			}
		}
	}
}

static void
test_suite2_person_portrait_vs_ellipse(void)
{
	const uint32_t W = 384u, H = 288u;
	const size_t YS = W + 32u, UVS = W + 32u; /* exercise padded strides under ASan! */
	uint8_t *y_orig = calloc(H, YS);
	uint8_t *uv_orig = calloc(H / 2u, UVS);
	uint8_t *gt = calloc(H, W);
	assert(y_orig && uv_orig && gt);
	synth_person_scene(y_orig, YS, uv_orig, UVS, gt, W, H);

	/* 2a. Directly test Tier 2 geodesic foreground segmentation IoU across hair + skin + shoulders + arm */
	uint8_t *seg = calloc(96u, 128u);
	assert(seg);
	float fg_ratio = 0.0f, sep_score = 0.0f;
	bool seg_ok = camera_portrait_segment_geodesic_nv12(y_orig, YS, uv_orig, UVS, W, H,
	    0.46f, 0.38f, seg, 128u, 96u, &fg_ratio, &sep_score);
	assert(seg_ok);
	assert(sep_score > 40.0f);
	assert(fg_ratio > 0.15f && fg_ratio < 0.65f);

	uint64_t inter = 0, uni = 0;
	for (uint32_t r = 0; r < H; r++) {
		uint32_t sr = (r * 96u) / H;
		for (uint32_t c = 0; c < W; c++) {
			uint32_t sc = (c * 128u) / W;
			bool p_fg = (seg[(size_t)sr * 128u + sc] >= 128u);
			bool g_fg = (gt[(size_t)r * W + c] >= 128u);
			if (p_fg && g_fg) inter++;
			if (p_fg || g_fg) uni++;
		}
	}
	double iou = (uni > 0) ? ((double)inter / (double)uni) : 0.0;
	printf("  [2a] Geodesic multi-part person seg: IoU=%.3f (fg=%.1f%%, sep=%.1f)\n",
	    iou, fg_ratio * 100.0f, sep_score);
	assert(iou >= 0.85);
	free(seg);

	/* 2b. Full production pipeline via isp_apply_portrait_bokeh_nv12() (verifies weak override!) */
	unsetenv("REDWOOD_PORTRAIT_SEG");
	camera_portrait_reset_stats();
	uint8_t *y_new = calloc(H, YS), *uv_new = calloc(H / 2u, UVS);
	memcpy(y_new, y_orig, (size_t)H * YS);
	memcpy(uv_new, uv_orig, (size_t)(H / 2u) * UVS);
	isp_apply_portrait_bokeh_nv12(y_new, YS, uv_new, UVS, W, H, 0.46f, 0.38f, 0.90f);

	struct camera_portrait_stats st;
	camera_portrait_get_stats(&st);
	assert(st.frames_total == 1u);
	assert(st.last_backend == CAM_PORTRAIT_BACKEND_GEODESIC);

	/* Compare against legacy fixed-ellipse fallback (REDWOOD_PORTRAIT_SEG=0) */
	setenv("REDWOOD_PORTRAIT_SEG", "0", 1);
	uint8_t *y_old = calloc(H, YS), *uv_old = calloc(H / 2u, UVS);
	memcpy(y_old, y_orig, (size_t)H * YS);
	memcpy(uv_old, uv_orig, (size_t)(H / 2u) * UVS);
	isp_apply_portrait_bokeh_nv12(y_old, YS, uv_old, UVS, W, H, 0.46f, 0.38f, 0.90f);
	unsetenv("REDWOOD_PORTRAIT_SEG");

	/* Check outstretched forearm sharpness (x=30..78, y=170..194): well outside legacy ellipse! */
	double arm_e_orig = region_edge_energy(y_orig, YS, 30u, 170u, 78u, 194u);
	double arm_e_new  = region_edge_energy(y_new,  YS, 30u, 170u, 78u, 194u);
	double arm_e_old  = region_edge_energy(y_old,  YS, 30u, 170u, 78u, 194u);
	double fg_psnr_new = masked_psnr(y_new, y_orig, gt, YS, W, H, true);
	double fg_psnr_old = masked_psnr(y_old, y_orig, gt, YS, W, H, true);
	double bg_e_orig = region_edge_energy(y_orig, YS, 16u, 16u, 112u, 120u);
	double bg_e_new  = region_edge_energy(y_new,  YS, 16u, 16u, 112u, 120u);

	printf("  [2b] FG PSNR: new=%.2f dB vs legacy_ellipse=%.2f dB | arm_edge: orig=%.2f new=%.2f old=%.2f | BG edge: %.2f -> %.2f\n",
	    fg_psnr_new, fg_psnr_old, arm_e_orig, arm_e_new, arm_e_old, bg_e_orig, bg_e_new);
	assert(fg_psnr_new >= 38.0);
	assert(fg_psnr_new > fg_psnr_old + 2.5);
	assert(arm_e_new > arm_e_orig * 0.90);
	assert(arm_e_old < arm_e_orig * 0.75);
	assert(bg_e_new < bg_e_orig * 0.35);

	/* 2c. Specular point light at (0.82*W=315, 0.22*H=63) must bloom into bright bokeh disc (radius ~5px > BG 112) */
	double ring_mean = 0.0;
	int ring_cnt = 0;
	for (int dy = -4; dy <= 4; dy++) {
		for (int dx = -4; dx <= 4; dx++) {
			int d2 = dx * dx + dy * dy;
			if (d2 >= 9 && d2 <= 20) {
				ring_mean += y_new[(size_t)(63 + dy) * YS + (size_t)(315 + dx)];
				ring_cnt++;
			}
		}
	}
	ring_mean /= (double)ring_cnt;
	printf("  [2c] Specular circular bokeh disc ring luma=%.1f (pure BG=112.0)\n", ring_mean);
	assert(ring_mean > 120.0);

	/* 2d. Zero warm skin chroma spill into background 4..10 px right of head (nx=0.585..0.615, ny=0.34..0.40) */
	double bg_v_sum = 0.0;
	int bg_v_cnt = 0;
	for (uint32_t ur = (uint32_t)(0.34f * H) / 2u; ur < (uint32_t)(0.40f * H) / 2u; ur++) {
		for (uint32_t uc = (uint32_t)(0.585f * W) / 2u; uc < (uint32_t)(0.615f * W) / 2u; uc++) {
			bg_v_sum += uv_new[(size_t)ur * UVS + uc * 2u + 1u];
			bg_v_cnt++;
		}
	}
	double bg_v_mean = bg_v_sum / (double)bg_v_cnt;
	printf("  [2d] Adjacent BG Cr(V) next to warm skin(V=160): %.2f (pure BG=104.0, drift=%.2f)\n",
	    bg_v_mean, fabs(bg_v_mean - 104.0));
	assert(fabs(bg_v_mean - 104.0) < 3.5);

	free(y_orig); free(uv_orig); free(gt);
	free(y_new); free(uv_new);
	free(y_old); free(uv_old);
}

static void
test_suite3_guided_filter_edge_lock(void)
{
	/* Sharp diagonal boundary (dark hair Y=36 left vs bright patterned sky Y=210/180 right)
	 * driven by an intentionally blocky & shifted low-res 48x36 coarse mask (simulating Vision Fast). */
	const uint32_t W = 384u, H = 288u;
	const uint32_t MW = 48u, MH = 36u;
	uint8_t *y_orig = calloc(H, W), *uv_orig = calloc(H / 2u, W), *gt = calloc(H, W);
	uint8_t *coarse = calloc(MH, MW);
	assert(y_orig && uv_orig && gt && coarse);

	for (uint32_t r = 0; r < H; r++) {
		for (uint32_t c = 0; c < W; c++) {
			/* Diagonal hair contour x < 160 + 0.25*r */
			float edge_x = 160.0f + 0.25f * (float)r;
			if ((float)c < edge_x) {
				/* Dark hair with fine texture */
				y_orig[(size_t)r * W + c] = (uint8_t)(36u + ((c & 1u) ? 6u : 0u));
				gt[(size_t)r * W + c] = 255u;
			} else {
				/* Bright textured sky/foliage */
				y_orig[(size_t)r * W + c] = (uint8_t)((((r / 4u) ^ (c / 4u)) & 1u) ? 228u : 172u);
				gt[(size_t)r * W + c] = 0u;
			}
		}
	}
	memset(uv_orig, 128, (size_t)(H / 2u) * W);

	/* Coarse low-res mask deliberately mis-aligned by ~1 coarse cell (8 full-res px!) */
	for (uint32_t mr = 0; mr < MH; mr++) {
		float full_r = ((float)mr + 0.5f) * (float)H / (float)MH;
		float edge_x = 160.0f + 0.25f * full_r - 6.0f; /* 6px under-segmented coarse error! */
		for (uint32_t mc = 0; mc < MW; mc++) {
			float full_c = ((float)mc + 0.5f) * (float)W / (float)MW;
			coarse[(size_t)mr * MW + mc] = (full_c < edge_x) ? 255u : 0u;
		}
	}

	uint8_t *y_guided = calloc(H, W), *uv_guided = calloc(H / 2u, W);
	uint8_t *y_naive  = calloc(H, W), *uv_naive  = calloc(H / 2u, W);
	memcpy(y_guided, y_orig, (size_t)H * W);
	memcpy(uv_guided, uv_orig, (size_t)(H / 2u) * W);
	memcpy(y_naive, y_orig, (size_t)H * W);
	memcpy(uv_naive, uv_orig, (size_t)(H / 2u) * W);

	assert(camera_portrait_apply_with_mask_nv12(y_guided, W, uv_guided, W, W, H,
	    coarse, MW, MH, 0.3f, 0.5f, 1.0f, true));
	assert(camera_portrait_apply_with_mask_nv12(y_naive, W, uv_naive, W, W, H,
	    coarse, MW, MH, 0.3f, 0.5f, 1.0f, false));

	/* Measure boundary PSNR on the foreground hair pixels within 12 px of the true contour! */
	uint8_t *band = calloc(H, W);
	for (uint32_t r = 16u; r < H - 16u; r++) {
		float edge_x = 160.0f + 0.25f * (float)r;
		for (uint32_t c = 0; c < W; c++) {
			if ((float)c < edge_x && (float)c >= edge_x - 12.0f) {
				band[(size_t)r * W + c] = 255u;
			}
		}
	}
	double psnr_guided = masked_psnr(y_guided, y_orig, band, W, W, H, true);
	double psnr_naive  = masked_psnr(y_naive,  y_orig, band, W, W, H, true);
	printf("  [3] Guided matte hair-boundary PSNR: guided=%.2f dB vs unrefined=%.2f dB (+%.2f dB)\n",
	    psnr_guided, psnr_naive, psnr_guided - psnr_naive);
	assert(psnr_guided > psnr_naive + 4.0);
	assert(psnr_guided > 26.0);

	free(band); free(y_orig); free(uv_orig); free(gt); free(coarse);
	free(y_guided); free(uv_guided); free(y_naive); free(uv_naive);
}

static void
test_suite4_anti_spill_chroma_and_420v_range(void)
{
	/* Vertical split at x=160: left vivid warm skin (Y=188, U=96, V=172), right vivid green BG (Y=120, U=92, V=76)
	 * Strictly inside 420v range [16..235] / [16..240] to verify convexity preservation too! */
	const uint32_t W = 320u, H = 240u;
	uint8_t *y = calloc(H, W), *uv = calloc(H / 2u, W), *mask = calloc(60u, 80u);
	assert(y && uv && mask);

	for (uint32_t r = 0; r < H; r++) {
		for (uint32_t c = 0; c < W; c++) {
			bool fg = (c < 160u);
			y[(size_t)r * W + c] = fg ? 188u : (uint8_t)((((r / 4u) ^ (c / 4u)) & 1u) ? 148u : 92u);
			if ((r & 1u) == 0u && (c & 1u) == 0u) {
				uv[(size_t)(r / 2u) * W + c] = fg ? 96u : 92u;
				uv[(size_t)(r / 2u) * W + c + 1u] = fg ? 172u : 76u;
			}
		}
	}
	for (uint32_t mr = 0; mr < 60u; mr++) {
		for (uint32_t mc = 0; mc < 80u; mc++) {
			mask[(size_t)mr * 80u + mc] = (mc < 40u) ? 255u : 0u;
		}
	}

	assert(camera_portrait_apply_with_mask_nv12(y, W, uv, W, W, H, mask, 80u, 60u, 0.25f, 0.5f, 1.0f, true));

	/* 4a. Check strict 420v range preservation (zero out-of-range overshoot) */
	for (size_t i = 0; i < (size_t)H * W; i++) {
		assert(y[i] >= 16u && y[i] <= 235u);
	}
	for (size_t i = 0; i < (size_t)(H / 2u) * W; i++) {
		assert(uv[i] >= 16u && uv[i] <= 240u);
	}
	/* 4b. Check ZERO skin Cr(V=172) spill into BG band x=166..184 (3..12 px right of edge) */
	double bg_v_err = 0.0, fg_v_err = 0.0;
	int cnt = 0;
	for (uint32_t ur = 20u; ur < H / 2u - 20u; ur++) {
		for (uint32_t c = 166u; c <= 184u; c += 2u) {
			bg_v_err += fabs((double)uv[(size_t)ur * W + c + 1u] - 76.0);
			cnt++;
		}
	}
	bg_v_err /= (double)cnt;
	cnt = 0;
	for (uint32_t ur = 20u; ur < H / 2u - 20u; ur++) {
		for (uint32_t c = 136u; c <= 156u; c += 2u) {
			fg_v_err += fabs((double)uv[(size_t)ur * W + c + 1u] - 172.0);
			cnt++;
		}
	}
	fg_v_err /= (double)cnt;
	printf("  [4] Anti-spill 4:2:0 chroma MAE: BG_halo_err=%.2f LSB, FG_skin_err=%.2f LSB (420v range intact)\n",
	    bg_v_err, fg_v_err);
	assert(bg_v_err < 3.0);
	assert(fg_v_err < 2.0);

	free(y); free(uv); free(mask);
}

static void
test_suite5_fallbacks_and_kill_switch(void)
{
	/* 5a. Uniform global 4x4 checkerboard -> must cleanly fall back to focus ellipse (0 blotches!) */
	const uint32_t W = 320u, H = 240u;
	uint8_t *y = calloc(H, W), *uv = calloc(H / 2u, W);
	assert(y && uv);
	for (uint32_t r = 0; r < H; r++) {
		for (uint32_t c = 0; c < W; c++) {
			y[(size_t)r * W + c] = (((r / 4u) ^ (c / 4u)) & 1u) ? 210u : 45u;
		}
	}
	memset(uv, 128, (size_t)(H / 2u) * W);

	unsetenv("REDWOOD_PORTRAIT_SEG");
	camera_portrait_reset_stats();
	double e_focus_before  = region_edge_energy(y, W, 96u, 84u, 144u, 132u);
	double e_corner_before = region_edge_energy(y, W, W - 56u, H - 56u, W - 8u, H - 8u);
	isp_apply_portrait_bokeh_nv12(y, W, uv, W, W, H, 0.375f, 0.45f, 0.85f);
	double e_focus_after  = region_edge_energy(y, W, 96u, 84u, 144u, 132u);
	double e_corner_after = region_edge_energy(y, W, W - 56u, H - 56u, W - 8u, H - 8u);

	struct camera_portrait_stats st;
	camera_portrait_get_stats(&st);
	assert(st.last_backend == CAM_PORTRAIT_BACKEND_ELLIPSE);
	assert(e_focus_after > e_focus_before * 0.92);
	assert(e_corner_after < e_corner_before * 0.45);

	/* 5b. Instant kill-switch REDWOOD_PORTRAIT_SEG=0 */
	setenv("REDWOOD_PORTRAIT_SEG", "0", 1);
	assert(!camera_portrait_seg_enabled());
	assert(!camera_portrait_apply_nv12(y, W, uv, W, W, H, 0.5f, 0.5f, 0.8f));
	unsetenv("REDWOOD_PORTRAIT_SEG");
	assert(camera_portrait_seg_enabled());

	/* 5c. Invalid inputs & resource release (zero crash / zero leak) */
	assert(!camera_portrait_apply_nv12(NULL, W, uv, W, W, H, 0.5f, 0.5f, 0.8f));
	assert(!camera_portrait_apply_nv12(y, W, uv, W, 16u, 16u, 0.5f, 0.5f, 0.8f));
	assert(!camera_portrait_apply_nv12(y, W, uv, W, W, H, 0.5f, 0.5f, 0.0f));
	camera_portrait_release_resources();
	printf("  [5] Uniform-scene ellipse fallback (focus=%.2f/%.2f corner=%.2f/%.2f) + kill-switch PASS\n",
	    e_focus_after, e_focus_before, e_corner_after, e_corner_before);

	free(y); free(uv);
}

static void
test_suite7_glasses_hole_fill(void)
{
	/* Subject wearing dark-framed eyeglasses whose enclosed lenses reflect bright background color
	 * (same luma/chroma as background!): topological border-BFS hole fill MUST keep lenses sharp
	 * foreground (no blurry background holes punched through the wearer's eyes!). */
	const uint32_t W = 320u, H = 240u;
	uint8_t *y = calloc(H, W), *uv = calloc(H / 2u, W);
	assert(y && uv);

	for (uint32_t r = 0; r < H; r++) {
		float ny = (float)r / (float)H;
		for (uint32_t c = 0; c < W; c++) {
			float nx = (float)c / (float)W;
			/* Background: bright sky-like green-cyan (Y=200, U=120, V=112) */
			int yv = 200, u = 120, v = 112;
			/* Head oval centered at (0.50, 0.45) */
			float hx = (nx - 0.50f) / 0.16f;
			float hy = (ny - 0.45f) / 0.22f;
			if (hx * hx + hy * hy <= 1.0f) {
				yv = 165; u = 104; v = 158; /* Warm skin */
			}
			/* Dark eyeglasses frames + enclosed bright lenses (same color as background!) */
			float lx = (nx - 0.435f) / 0.042f, ly = (ny - 0.43f) / 0.036f;
			float rx = (nx - 0.565f) / 0.042f, ry = (ny - 0.43f) / 0.036f;
			float ld = lx * lx + ly * ly;
			float rd = rx * rx + ry * ry;
			if ((ld <= 1.45f && ld > 0.72f) || (rd <= 1.45f && rd > 0.72f) ||
			    (fabsf(ny - 0.43f) < 0.012f && nx >= 0.47f && nx <= 0.53f)) {
				yv = 28; u = 128; v = 128; /* Dark glasses rim & bridge */
			} else if (ld <= 0.72f || rd <= 0.72f) {
				yv = 200; u = 120; v = 112; /* Transparent bright sky reflection inside lens! */
			}
			y[(size_t)r * W + c] = (uint8_t)yv;
			if ((r & 1u) == 0u && (c & 1u) == 0u) {
				uv[(size_t)(r / 2u) * W + c + 0u] = (uint8_t)u;
				uv[(size_t)(r / 2u) * W + c + 1u] = (uint8_t)v;
			}
		}
	}

	uint8_t *seg = calloc(96u, 128u);
	assert(seg);
	float fg_ratio = 0.0f, sep_score = 0.0f;
	assert(camera_portrait_segment_geodesic_nv12(y, W, uv, W, W, H, 0.50f, 0.45f,
	    seg, 128u, 96u, &fg_ratio, &sep_score));

	/* Check both lens centers are solidly filled as foreground (>= 200) while outer corners stay 0 */
	uint32_t l_cx = (uint32_t)(0.435f * 128.0f), l_cy = (uint32_t)(0.43f * 96.0f);
	uint32_t r_cx = (uint32_t)(0.565f * 128.0f), r_cy = (uint32_t)(0.43f * 96.0f);
	uint8_t l_val = seg[(size_t)l_cy * 128u + l_cx];
	uint8_t r_val = seg[(size_t)r_cy * 128u + r_cx];
	uint8_t bg_val = seg[4u * 128u + 4u];
	printf("  [7] Eyeglasses topological hole-fill: left_lens=%u right_lens=%u corner_bg=%u\n",
	    l_val, r_val, bg_val);
	assert(l_val >= 200u && r_val >= 200u);
	assert(bg_val <= 20u);

	free(seg); free(y); free(uv);
}

static void
test_suite8_isoluma_color_guided_matte(void)
{
	/* Strict iso-luminance boundary (BOTH FG & BG have identical Y=96!):
	 * Left FG = vivid blue jacket (Y=96, U=192, V=96); Right BG = vivid green foliage (Y=96, U=80, V=96).
	 * 1-channel luma Guided Filter is completely blind to this edge; 3-channel YCbCr Color Guided
	 * Filter MUST snap the 6px-shifted coarse mask crisply onto the true x=160 contour! */
	const uint32_t W = 320u, H = 240u;
	const uint32_t MW = 40u, MH = 30u;
	uint8_t *gy = calloc(H, W), *gu = calloc(H, W), *gv = calloc(H, W);
	uint8_t *coarse = calloc(MH, MW);
	float *a1 = calloc((size_t)W * H, sizeof(float));
	float *b1 = calloc((size_t)W * H, sizeof(float));
	float *ay = calloc((size_t)W * H, sizeof(float));
	float *au = calloc((size_t)W * H, sizeof(float));
	float *av = calloc((size_t)W * H, sizeof(float));
	float *b3 = calloc((size_t)W * H, sizeof(float));
	assert(gy && gu && gv && coarse && a1 && b1 && ay && au && av && b3);

	for (uint32_t r = 0; r < H; r++) {
		for (uint32_t c = 0; c < W; c++) {
			bool fg = (c < 160u);
			gy[(size_t)r * W + c] = 96u; /* EXACT identical luma across entire frame! */
			gu[(size_t)r * W + c] = fg ? 192u : 80u;
			gv[(size_t)r * W + c] = 96u;
		}
	}
	/* Coarse mask deliberately under-segmented by 3px (edge at x=157 instead of x=160) */
	for (uint32_t mr = 0; mr < MH; mr++) {
		for (uint32_t mc = 0; mc < MW; mc++) {
			float full_c = ((float)mc + 0.5f) * (float)W / (float)MW;
			coarse[(size_t)mr * MW + mc] = (full_c < 157.0f) ? 255u : 0u;
		}
	}

	camera_portrait_refine_guided_matte(gy, W, H, coarse, MW, MH, a1, b1, 16u, 0.002f);
	camera_portrait_refine_guided_matte_ycbcr(gy, gu, gv, W, H, coarse, MW, MH, ay, au, av, b3, 16u, 0.002f);

	/* Measure edge snap across true iso-luma contour x=160 (FG x=156..159 vs BG x=161..164) */
	double sum_luma_fg = 0.0, sum_luma_bg = 0.0, sum_color_fg = 0.0, sum_color_bg = 0.0;
	int cnt = 0, bcnt = 0;
	const float inv255 = 1.0f / 255.0f;
	for (uint32_t r = 32u; r < H - 32u; r++) {
		for (uint32_t c = 156u; c < 160u; c++) {
			size_t idx = (size_t)r * W + c;
			float yf = (float)gy[idx] * inv255;
			float uf = ((float)gu[idx] - 128.0f) * inv255;
			float vf = ((float)gv[idx] - 128.0f) * inv255;
			float ml = a1[idx] * yf + b1[idx];
			float mc = ay[idx] * yf + au[idx] * uf + av[idx] * vf + b3[idx];
			if (ml < 0.0f) ml = 0.0f; else if (ml > 1.0f) ml = 1.0f;
			if (mc < 0.0f) mc = 0.0f; else if (mc > 1.0f) mc = 1.0f;
			sum_luma_fg  += ml * 255.0;
			sum_color_fg += mc * 255.0;
			cnt++;
		}
		for (uint32_t c = 161u; c < 165u; c++) {
			size_t idx = (size_t)r * W + c;
			float yf = (float)gy[idx] * inv255;
			float uf = ((float)gu[idx] - 128.0f) * inv255;
			float vf = ((float)gv[idx] - 128.0f) * inv255;
			float ml = a1[idx] * yf + b1[idx];
			float mc = ay[idx] * yf + au[idx] * uf + av[idx] * vf + b3[idx];
			if (ml < 0.0f) ml = 0.0f; else if (ml > 1.0f) ml = 1.0f;
			if (mc < 0.0f) mc = 0.0f; else if (mc > 1.0f) mc = 1.0f;
			sum_luma_bg  += ml * 255.0;
			sum_color_bg += mc * 255.0;
			bcnt++;
		}
	}
	double luma_fg = sum_luma_fg / cnt, luma_bg = sum_luma_bg / bcnt;
	double color_fg = sum_color_fg / cnt, color_bg = sum_color_bg / bcnt;
	double luma_step = luma_fg - luma_bg;
	double color_step = color_fg - color_bg;
	printf("  [8] Iso-luma Y=96 color-boundary matte: 1ch_luma=%.1f/%.1f (step=%.1f) vs 3ch_YCbCr=%.1f/%.1f (step=%.1f)\n",
	    luma_fg, luma_bg, luma_step, color_fg, color_bg, color_step);
	assert(color_step > luma_step + 110.0); /* 3-ch YCbCr snaps crisply onto the chroma contour! */
	assert(color_fg >= 170.0);              /* Missed iso-luma FG strip recovered cleanly */
	assert(color_bg <= 25.0);               /* Immediate BG cleanly rejected with near-zero bleed */

	free(gy); free(gu); free(gv); free(coarse);
	free(a1); free(b1); free(ay); free(au); free(av); free(b3);
}

static void
test_suite9_distance_falloff_bokeh(void)
{
	/* Verify realistic optical distance-falloff depth gradient:
	 * Left FG (x < 128), Right BG (x >= 128) with uniform high-freq checkerboard.
	 * Near-subject BG (x=134..148) MUST show gentler mid-CoC transition than far BG (x=220..296)! */
	const uint32_t W = 320u, H = 240u;
	uint8_t *y = calloc(H, W), *uv = calloc(H / 2u, W), *mask = calloc(60u, 80u);
	assert(y && uv && mask);

	for (uint32_t r = 0; r < H; r++) {
		for (uint32_t c = 0; c < W; c++) {
			bool fg = (c < 128u);
			y[(size_t)r * W + c] = fg ? 185u : (uint8_t)((((r / 4u) ^ (c / 4u)) & 1u) ? 210u : 45u);
		}
	}
	memset(uv, 128, (size_t)(H / 2u) * W);
	for (uint32_t mr = 0; mr < 60u; mr++) {
		for (uint32_t mc = 0; mc < 80u; mc++) {
			mask[(size_t)mr * 80u + mc] = (mc < 32u) ? 255u : 0u;
		}
	}

	double e_orig = region_edge_energy(y, W, 220u, 32u, 296u, 208u);
	assert(camera_portrait_apply_with_mask_nv12(y, W, uv, W, W, H, mask, 80u, 60u, 0.2f, 0.5f, 1.0f, true));
	double e_near = region_edge_energy(y, W, 134u, 32u, 146u, 208u);
	double e_far  = region_edge_energy(y, W, 220u, 32u, 296u, 208u);
	printf("  [9] Optical distance-falloff CoC gradient: orig=%.2f -> near_BG=%.2f -> far_BG=%.2f\n",
	    e_orig, e_near, e_far);
	assert(e_far < e_orig * 0.35);  /* Far background strongly blurred */
	assert(e_near < e_orig * 0.85); /* Near background genuinely softened */
	assert(e_near > e_far * 1.15);  /* Smooth optical CoC falloff: near softer than far! */

	free(y); free(uv); free(mask);
}

static void
test_suite10_bit_exact_1t_vs_4t_parallel(void)
{
	/* Verify 4-thread tiled execution (downsample, 3-ch YCbCr Guided Filter, dual circular-disk
	 * AoS bokeh, and 2x2 Q16 compositor) produces EXACT 0-LSB bit-for-bit identical Y & UV planes
	 * to strict single-thread execution on a padded-stride 640x480 portrait scene (0 races/leaks!). */
	const uint32_t W = 640u, H = 480u;
	const size_t YS = W + 64u, UVS = W + 64u;
	uint8_t *y0 = calloc(H, YS), *uv0 = calloc(H / 2u, UVS), *gt = calloc(H, W);
	uint8_t *y1 = calloc(H, YS), *uv1 = calloc(H / 2u, UVS);
	uint8_t *y4 = calloc(H, YS), *uv4 = calloc(H / 2u, UVS);
	assert(y0 && uv0 && gt && y1 && uv1 && y4 && uv4);

	synth_person_scene(y0, YS, uv0, UVS, gt, W, H);
	memcpy(y1, y0, (size_t)H * YS);
	memcpy(uv1, uv0, (size_t)(H / 2u) * UVS);
	memcpy(y4, y0, (size_t)H * YS);
	memcpy(uv4, uv0, (size_t)(H / 2u) * UVS);

	camera_portrait_set_threads(1u);
	assert(camera_portrait_get_threads() == 1u);
	isp_apply_portrait_bokeh_nv12(y1, YS, uv1, UVS, W, H, 0.46f, 0.38f, 0.90f);

	camera_portrait_set_threads(4u);
	assert(camera_portrait_get_threads() == 4u);
	isp_apply_portrait_bokeh_nv12(y4, YS, uv4, UVS, W, H, 0.46f, 0.38f, 0.90f);

	camera_portrait_set_threads(0u); /* restore auto */
	assert(camera_portrait_get_threads() == 4u);

	uint64_t y_diffs = 0, uv_diffs = 0;
	for (uint32_t r = 0u; r < H; r++) {
		for (uint32_t c = 0u; c < W; c++) {
			if (y1[(size_t)r * YS + c] != y4[(size_t)r * YS + c]) y_diffs++;
		}
	}
	for (uint32_t r = 0u; r < H / 2u; r++) {
		for (uint32_t c = 0u; c < W; c++) {
			if (uv1[(size_t)r * UVS + c] != uv4[(size_t)r * UVS + c]) uv_diffs++;
		}
	}
	printf("  [10] 1-thread vs 4-thread bit-exactness (640x480 padded): Y_diffs=%llu, UV_diffs=%llu\n",
	    (unsigned long long)y_diffs, (unsigned long long)uv_diffs);
	assert(y_diffs == 0ULL && uv_diffs == 0ULL);

	free(y0); free(uv0); free(gt);
	free(y1); free(uv1);
	free(y4); free(uv4);
}

static uint32_t
pfuzz_xorshift32(uint32_t *s)
{
	uint32_t x = *s;
	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	*s = x;
	return x;
}

static float
pfuzz_u01(uint32_t *s)
{
	return (float)(pfuzz_xorshift32(s) >> 8) * (1.0f / 16777216.0f);
}

static void
test_suite11_10k_portrait_4t_lifecycle_fuzz(void)
{
	/* 10,000-step deterministic Portrait 4T NEON lifecycle, focus/strength/thread-count/malformed-arg
	 * & bokeh edge-stability fuzz under ASan+LSan+UBSan:
	 *   - 10,000 state/API transitions (thread counts 0..99, NaN/Inf/out-of-range focus & strength)
	 *   - 40 randomized padded-stride 4T full-pipeline frames (including 1T vs 4T 0-LSB checks &
	 *     strict 420v [16..235]/[16..240] convexity invariants)
	 *   - Focus-jitter edge-stability verification on synthetic person silhouette */
	uint32_t rng = 0x9077a178u;
	uint32_t full_frames = 0u, exact_checks = 0u;
	const uint32_t widths[4]  = { 160u, 224u, 256u, 320u };
	const uint32_t heights[4] = { 120u, 168u, 192u, 240u };

	uint8_t *y0 = calloc(240u, 384u), *uv0 = calloc(120u, 384u), *gt = calloc(240u, 320u);
	uint8_t *y1 = calloc(240u, 384u), *uv1 = calloc(120u, 384u);
	uint8_t *y4 = calloc(240u, 384u), *uv4 = calloc(120u, 384u);
	assert(y0 && uv0 && gt && y1 && uv1 && y4 && uv4);

	for (uint32_t step = 0u; step < 10000u; step++) {
		/* Thread count clamping invariant across arbitrary values */
		uint32_t req_t = pfuzz_xorshift32(&rng) % 10u;
		if ((step % 250u) == 0u) req_t = 99u;
		camera_portrait_set_threads(req_t);
		uint32_t eff_t = camera_portrait_get_threads();
		assert(eff_t >= 1u && eff_t <= 4u);

		/* Periodically run full padded-stride 4T portrait pipeline with randomized scenes & focus */
		if ((step % 250u) == 0u) {
			uint32_t si = pfuzz_xorshift32(&rng) & 3u;
			uint32_t w = widths[si], h = heights[si];
			size_t ys = w + ((pfuzz_xorshift32(&rng) & 3u) * 16u);
			size_t uvs = w + ((pfuzz_xorshift32(&rng) & 3u) * 16u);
			bool video_range = ((full_frames & 1u) != 0u);
			float fx = (full_frames % 7u == 0u) ? NAN : (-0.25f + pfuzz_u01(&rng) * 1.50f);
			float fy = (full_frames % 11u == 0u) ? INFINITY : (-0.25f + pfuzz_u01(&rng) * 1.50f);
			float st = (full_frames % 13u == 0u) ? -0.5f : (0.10f + pfuzz_u01(&rng) * 1.25f);

			if ((full_frames % 3u) == 0u) {
				synth_person_scene(y0, ys, uv0, uvs, gt, w, h);
				if (video_range) {
					for (uint32_t r = 0u; r < h; r++) {
						for (uint32_t c = 0u; c < w; c++) {
							uint8_t v = y0[(size_t)r * ys + c];
							y0[(size_t)r * ys + c] = (uint8_t)(16u + (v * 219u) / 255u);
						}
					}
					for (uint32_t r = 0u; r < h / 2u; r++) {
						for (uint32_t c = 0u; c < w; c++) {
							uint8_t v = uv0[(size_t)r * uvs + c];
							uv0[(size_t)r * uvs + c] = (uint8_t)(16u + (v * 224u) / 255u);
						}
					}
				}
			} else {
				uint8_t ymin = video_range ? 16u : 0u, ymax = video_range ? 235u : 255u;
				uint8_t cmin = video_range ? 16u : 0u, cmax = video_range ? 240u : 255u;
				for (uint32_t r = 0u; r < h; r++) {
					for (uint32_t c = 0u; c < w; c++) {
						y0[(size_t)r * ys + c] = (uint8_t)(ymin + (pfuzz_xorshift32(&rng) % (uint32_t)(ymax - ymin + 1u)));
					}
				}
				for (uint32_t r = 0u; r < h / 2u; r++) {
					for (uint32_t c = 0u; c < w; c++) {
						uv0[(size_t)r * uvs + c] = (uint8_t)(cmin + (pfuzz_xorshift32(&rng) % (uint32_t)(cmax - cmin + 1u)));
					}
				}
			}

			memcpy(y4, y0, (size_t)h * ys);
			memcpy(uv4, uv0, (size_t)(h / 2u) * uvs);
			camera_portrait_set_threads(4u);
			(void)camera_portrait_apply_nv12(y4, ys, uv4, uvs, w, h, fx, fy, st);

			if (video_range) {
				for (uint32_t r = 0u; r < h; r++) {
					for (uint32_t c = 0u; c < w; c++) {
						assert(y4[(size_t)r * ys + c] >= 16u && y4[(size_t)r * ys + c] <= 235u);
					}
				}
				for (uint32_t r = 0u; r < h / 2u; r++) {
					for (uint32_t c = 0u; c < w; c++) {
						assert(uv4[(size_t)r * uvs + c] >= 16u && uv4[(size_t)r * uvs + c] <= 240u);
					}
				}
			}
			/* Every 5th full frame, verify 1T == 4T 0-LSB bit-exactness on randomized scene! */
			if ((full_frames % 5u) == 0u) {
				memcpy(y1, y0, (size_t)h * ys);
				memcpy(uv1, uv0, (size_t)(h / 2u) * uvs);
				camera_portrait_set_threads(1u);
				(void)camera_portrait_apply_nv12(y1, ys, uv1, uvs, w, h, fx, fy, st);
				for (uint32_t r = 0u; r < h; r++) {
					assert(memcmp(y1 + (size_t)r * ys, y4 + (size_t)r * ys, w) == 0);
				}
				for (uint32_t r = 0u; r < h / 2u; r++) {
					assert(memcmp(uv1 + (size_t)r * uvs, uv4 + (size_t)r * uvs, w) == 0);
				}
				exact_checks++;
			}
			full_frames++;
		}
	}

	/* Edge-stability check under mild focus jitter (+-0.02): FG PSNR stays >= 40 dB on all jittered frames */
	const uint32_t SW = 320u, SH = 240u;
	synth_person_scene(y0, SW, uv0, SW, gt, SW, SH);
	camera_portrait_set_threads(4u);
	double min_fg_psnr = 999.0;
	const float jx[3] = { 0.44f, 0.46f, 0.48f };
	const float jy[3] = { 0.36f, 0.38f, 0.40f };
	for (int k = 0; k < 3; k++) {
		memcpy(y4, y0, (size_t)SW * SH);
		memcpy(uv4, uv0, (size_t)SW * (SH / 2u));
		isp_apply_portrait_bokeh_nv12(y4, SW, uv4, SW, SW, SH, jx[k], jy[k], 0.90f);
		double mse = 0.0;
		uint64_t cnt = 0;
		for (uint32_t r = 0u; r < SH; r++) {
			for (uint32_t c = 0u; c < SW; c++) {
				if (gt[(size_t)r * SW + c] >= 200u) {
					double d = (double)y4[(size_t)r * SW + c] - (double)y0[(size_t)r * SW + c];
					mse += d * d;
					cnt++;
				}
			}
		}
		double psnr = 10.0 * log10(255.0 * 255.0 / fmax(mse / (double)cnt, 1e-6));
		if (psnr < min_fg_psnr) min_fg_psnr = psnr;
	}
	assert(min_fg_psnr >= 40.0);
	camera_portrait_set_threads(0u);

	free(y0); free(uv0); free(gt);
	free(y1); free(uv1);
	free(y4); free(uv4);
	printf("  [11] 10,000-step 4T NEON portrait lifecycle fuzz (%u full frames, %u 0-LSB 1T==4T checks, jitter min_FG_PSNR=%.2f dB) PASS\n",
	    full_frames, exact_checks, min_fg_psnr);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	printf("=== NX789J v58 Wave 9 Portrait 4-Thread Full-NEON, 3-Ch YCbCr Matte & 10k Fuzz Host Suite ===\n");
	test_suite2_person_portrait_vs_ellipse();
	test_suite3_guided_filter_edge_lock();
	test_suite4_anti_spill_chroma_and_420v_range();
	test_suite5_fallbacks_and_kill_switch();
	test_suite7_glasses_hole_fill();
	test_suite8_isoluma_color_guided_matte();
	test_suite9_distance_falloff_bokeh();
	test_suite10_bit_exact_1t_vs_4t_parallel();
	test_suite11_10k_portrait_4t_lifecycle_fuzz();
	printf("TEST_CAM_V58_PORTRAIT_HOST_ALL_PASS\n");
	return 0;
}
'''


def eval_ab_portrait_hook(repo: pathlib.Path, before_img: pathlib.Path, after_img: pathlib.Path,
                          sharp_img: pathlib.Path | None = None,
                          eval_iq_path: pathlib.Path | None = None) -> int:
    """Live A/B calibration hook for real NX789J Portrait captures via eval_iq.py --portrait.
    Exits 0 on parity/improvement, 2 on objective regression (score/halo/fg_retention)."""
    eval_iq = eval_iq_path or (repo / "scripts/cam_eval/eval_iq.py")
    assert eval_iq.is_file(), f"Missing eval_iq.py at {eval_iq}"
    with tempfile.TemporaryDirectory(prefix="portrait_ab_") as td:
        tdp = pathlib.Path(td)
        jb, ja = tdp / "before.json", tdp / "after.json"
        for img, out_j in [(before_img, jb), (after_img, ja)]:
            cmd = [sys.executable, str(eval_iq), "--portrait", str(img), "--json-out", str(out_j)]
            if sharp_img is not None:
                cmd += ["--portrait-sharp", str(sharp_img)]
            subprocess.run(cmd, check=False, capture_output=True, text=True)
            assert out_j.is_file(), f"eval_iq.py did not emit {out_j}"
        db = json.loads(jb.read_text("utf-8"))
        da = json.loads(ja.read_text("utf-8"))
        sc_b = float(db.get("portrait_score_10", db.get("score_10", db.get("score", 0.0))))
        sc_a = float(da.get("portrait_score_10", da.get("score_10", da.get("score", 0.0))))
        sep_b, sep_a = float(db.get("bokeh_separation_ratio", 0.0)), float(da.get("bokeh_separation_ratio", 0.0))
        ret_b, ret_a = float(db.get("fg_retention_ratio", 1.0)), float(da.get("fg_retention_ratio", 1.0))
        halo_b, halo_a = float(db.get("edge_halo_width_px", 0.0)), float(da.get("edge_halo_width_px", 0.0))
        regressed = (sc_a < sc_b - 0.5) or (halo_a > halo_b + 1.5) or (ret_a < ret_b - 0.08)
        summary = {
            "hook": "cam_v58_portrait_ab",
            "before": str(before_img),
            "after": str(after_img),
            "score_10": [round(sc_b, 2), round(sc_a, 2)],
            "bokeh_sep": [round(sep_b, 2), round(sep_a, 2)],
            "fg_retention": [round(ret_b, 3), round(ret_a, 3)],
            "halo_px": [round(halo_b, 2), round(halo_a, 2)],
            "verdict": "REGRESSED" if regressed else "PASS",
        }
        print(json.dumps(summary, sort_keys=True))
        return 2 if regressed else 0


WEAK_LINK_TEST_C = r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "camera_isp.h"

int main(void)
{
	/* Compile & link camera_isp.c WITHOUT camera_portrait.c (mirrors iris_enc_test / legacy tests) */
	const uint32_t W = 128u, H = 96u;
	uint8_t *y = calloc(H, W), *uv = calloc(H / 2u, W);
	assert(y && uv);
	for (uint32_t r = 0; r < H; r++) {
		for (uint32_t c = 0; c < W; c++) {
			y[(size_t)r * W + c] = (((r / 4u) ^ (c / 4u)) & 1u) ? 200u : 50u;
		}
	}
	memset(uv, 128, (size_t)(H / 2u) * W);
	isp_apply_portrait_bokeh_nv12(y, W, uv, W, W, H, 0.5f, 0.5f, 0.8f);
	free(y);
	free(uv);
	printf("  [6] Standalone camera_isp.c weak-symbol fallback link & execution PASS\n");
	return 0;
}
'''


def run_static_gates(repo: pathlib.Path) -> None:
    files = [
        "userland/camera_portrait.h",
        "userland/camera_portrait.c",
        "userland/camera_isp.c",
        "scripts/kernel/test_cam_v58_portrait_host.py",
    ]
    for rel in files:
        p = repo / rel
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {rel}"
        if not rel.startswith("scripts/kernel/test_"):
            assert b"annibale" not in raw.lower(), f"Forbidden token in {rel}"

    p_src = (repo / "userland/camera_portrait.c").read_text(encoding="utf-8")
    for required in (
        "REDWOOD_PORTRAIT_SEG",
        "/private/var/tmp/redwood_portrait_seg_off",
        "VNGeneratePersonSegmentationRequest",
        "setUsesCPUOnly:",
        "MLCPUComputeDevice",
        "VNComputeStageMain",
        "releaseCachedResources",
        "camera_portrait_refine_guided_matte",
        "camera_portrait_refine_guided_matte_ycbcr",
        "camera_portrait_segment_geodesic_nv12",
        "CAM_PORTRAIT_FORCE_SCALAR",
        "CAM_PORTRAIT_NEON",
    ):
        assert required in p_src, f"Missing required portrait token in camera_portrait.c: {required}"
    assert p_src.count("defined(__aarch64__)") == 1, "All NEON blocks must route through CAM_PORTRAIT_NEON"

    # Hard safety invariant: NEVER call GPU/ANE-only requests blocked by Path B1 Metal block in cameracaptured!
    for forbidden in (
        "VNGenerateForegroundInstanceMaskRequest",
        "VNPersonSegmentationGeneratorLearnedMattingTiled",
    ):
        assert forbidden not in p_src, f"Unsafe GPU/ANE-only request found in camera_portrait.c: {forbidden}"

    isp_src = (repo / "userland/camera_isp.c").read_text(encoding="utf-8")
    assert "__attribute__((weak)) bool\ncamera_portrait_apply_nv12(" in isp_src, (
        "Missing weak camera_portrait_apply_nv12 hook in camera_isp.c"
    )
    print(f"  [1] Static/LF/23G90-CPU-Vision-Safety gates PASS ({len(files)} files clean, CR=0)")


def main() -> int:
    if len(sys.argv) >= 4 and sys.argv[1] == "--eval-ab-portrait":
        repo = pathlib.Path(__file__).resolve().parents[2]
        sharp_arg = None
        eval_iq_arg = None
        args = sys.argv[4:]
        i = 0
        while i < len(args):
            if args[i] == "--sharp" and i + 1 < len(args):
                sharp_arg = pathlib.Path(args[i + 1])
                i += 2
            elif args[i] == "--eval-iq" and i + 1 < len(args):
                eval_iq_arg = pathlib.Path(args[i + 1])
                i += 2
            else:
                i += 1
        return eval_ab_portrait_hook(repo, pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]),
                                     sharp_arg, eval_iq_arg)

    repo = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[2]
    run_static_gates(repo)

    cc = os.environ.get("HOST_CC", "/usr/bin/clang")
    if not pathlib.Path(cc).exists():
        cc = "clang"

    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"

    with tempfile.TemporaryDirectory(prefix="cam_v58_portrait_") as td:
        tdp = pathlib.Path(td)
        (tdp / "sys").mkdir()
        (tdp / "sys/ioccom.h").write_text("#include <sys/ioctl.h>\n", encoding="utf-8")

        # Full portrait test linking camera_portrait.c + camera_isp.c
        src = tdp / "test_portrait.c"
        exe = tdp / "test_portrait"
        src.write_text(PORTRAIT_TEST_C, encoding="utf-8")
        cmd = [
            cc, "-std=c11", "-O2", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            f"-I{tdp}",
            f"-I{repo / 'patches/xnu-12377/added/bsd/sys'}",
            f"-I{repo / 'userland'}",
            str(src),
            str(repo / "userland/camera_portrait.c"),
            str(repo / "userland/camera_isp.c"),
            "-lpthread", "-lm",
            "-o", str(exe),
        ]
        subprocess.run(cmd, check=True)
        subprocess.run([str(exe)], check=True, env=env)

        # Standalone camera_isp.c weak-link test (WITHOUT camera_portrait.c)
        wsrc = tdp / "test_weak.c"
        wexe = tdp / "test_weak"
        wsrc.write_text(WEAK_LINK_TEST_C, encoding="utf-8")
        wcmd = [
            cc, "-std=c11", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            f"-I{tdp}",
            f"-I{repo / 'patches/xnu-12377/added/bsd/sys'}",
            f"-I{repo / 'userland'}",
            str(wsrc),
            str(repo / "userland/camera_isp.c"),
            "-lm",
            "-o", str(wexe),
        ]
        subprocess.run(wcmd, check=True)
        subprocess.run([str(wexe)], check=True, env=env)

    print("[ALL PASS] NX789J v58 Wave 9 Portrait 4T Full-NEON & 10k Fuzz Host Suite (11/11 gates clean)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
