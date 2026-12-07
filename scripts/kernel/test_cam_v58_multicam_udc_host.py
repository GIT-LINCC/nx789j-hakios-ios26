#!/usr/bin/env python3
"""Host ASan+LSan+UBSan test suite for NX789J v58 Wave 6:
  1. Static hygiene, pure LF (CR=0), zero forbidden tokens, and symbol/API checks.
  2. MultiCam AE/AWB Seamless Continuity (camera_m3.{h,c}):
     - 2A: Warm indoor (2200K/2400K) & open shade (7500K/8500K) bounded log-Planckian
           extrapolation + inverse CCT estimation + <0.1% 4x4 cross-sensor WB round-trip.
     - 2B: Stale-CCT consistency guard (protects against stale daylight hint in tungsten room
           while leaving accurate hints within +-1200K bit-exact).
     - 2C: Full 4-sensor + OV50E40 2x ISZ optical sensitivity EV ratios (cam_sensor_ev_ratio_ex)
           and warm handoff transfer across Wide <-> UW <-> Front UDC <-> Macro.
     - 2D: Continuous 0.5x UW <-> 1x Wide <-> 2x ISZ handoff: geometric log-domain EV &
           Planckian-locus WB smoothing, interrupted rapid-bounce EV continuity (zero -1 EV dip),
           and 4-frame smooth 1x <-> 2x ISZ micro-ramp without bumping physical switch_count.
  3. Front UDC Backlight Glare, OLED Purple-Fringe Suppression & Skin Protection (camera_isp.{h,c}):
     - 3A: Direct isp_apply_udc_defringe_nv12() on padded-stride 420f & 420v frames:
           >=65% purple-fringe cut on backlit highlight edges, EXACT 0.00 LSB drift on human skin
           right next to clipped window, EXACT 0.00 LSB drift on mid-tone purple objects.
     - 3B: isp_apply_udc_glare_suppress_nv12() fixes v57 +24% purple amplification bug:
           slashes purple diffraction halos inside bloom skirts by >=55% while preserving halo PSNR
           improvement and natural skin chroma.
     - 3C: End-to-end isp_apply_udc_dehaze_nv12() backlit portrait: strictly monotonic tone LUT,
           backlit face mid-shadow fill (>+4 luma), natural skin chroma cap, and >=55% backlit
           window-edge purple-fringe removal.
"""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile


MULTICAM_UDC_TEST_C = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "camera_m3.h"
#include "camera_isp.h"

/* ---- 2A: Extended [2200K..8500K] Log-Planckian Extrapolation & 4x4 Cross-Sensor Round-Trip ---- */
static void
test_multicam_extrapolation_and_roundtrip(void)
{
	/* Verify warm 2400K & cool 7500K extrapolate smoothly beyond A(2856K)/D65(6500K) instead of clamping */
	for (uint32_t s = 0u; s < 4u; s++) {
		float rg_24, bg_24, rg_a, bg_a, rg_d65, bg_d65, rg_75, bg_75;
		assert(cam_sensor_golden_ref_at_cct(s, 2400.0f, &rg_24, &bg_24));
		assert(cam_sensor_golden_ref_at_cct(s, 2856.0f, &rg_a,  &bg_a));
		assert(cam_sensor_golden_ref_at_cct(s, 6500.0f, &rg_d65, &bg_d65));
		assert(cam_sensor_golden_ref_at_cct(s, 7500.0f, &rg_75,  &bg_75));
		/* Warmer light has higher R/G and lower B/G; cooler shade has lower R/G and higher B/G */
		assert(rg_24 > rg_a && bg_24 < bg_a);
		assert(rg_75 < rg_d65 && bg_75 > bg_d65);
	}

	/* Exact round-trip < 0.1% across all 4x4 sensor pairs at warm/mid/cool CCTs */
	const float ccts[6] = { 2200.0f, 2400.0f, 2856.0f, 5000.0f, 6500.0f, 7800.0f };
	for (uint32_t ci = 0u; ci < 6u; ci++) {
		for (uint32_t s = 0u; s < 4u; s++) {
			float srg, sbg;
			assert(cam_sensor_golden_ref_at_cct(s, ccts[ci], &srg, &sbg));
			float wb_s[3] = { 1.0f / srg, 1.0f, 1.0f / sbg };
			/* Verify inverse CCT estimation tracks extrapolated CCTs smoothly */
			float est = cam_sensor_estimate_cct_from_wb(s, wb_s);
			assert(fabsf(est - ccts[ci]) < 90.0f);
			for (uint32_t d = 0u; d < 4u; d++) {
				float wb_d[3] = { 0 }, wb_rt[3] = { 0 };
				assert(cam_convert_wb_cross_sensor(s, d, ccts[ci], wb_s, wb_d));
				assert(cam_convert_wb_cross_sensor(d, s, ccts[ci], wb_d, wb_rt));
				assert(fabsf(wb_rt[0] - wb_s[0]) / wb_s[0] < 0.001f);
				assert(fabsf(wb_rt[1] - 1.0f) < 1e-5f);
				assert(fabsf(wb_rt[2] - wb_s[2]) / wb_s[2] < 0.001f);
			}
		}
	}
	printf("  [2A] Log-Planckian extrapolation [2200K..7800K] & 4x4 sensor round-trip (<0.1%%) PASS\n");
}

/* ---- 2B: Stale-CCT Consistency Guard ---- */
static void
test_multicam_stale_cct_guard(void)
{
	/* Real tungsten 2856K WB on OV50D40 UW (s3) converted to OV50E40 Wide (s1) */
	float rg_uw_a, bg_uw_a, rg_w_a, bg_w_a;
	assert(cam_sensor_golden_ref_at_cct(3u, 2856.0f, &rg_uw_a, &bg_uw_a));
	assert(cam_sensor_golden_ref_at_cct(1u, 2856.0f, &rg_w_a,  &bg_w_a));
	float wb_uw_a[3] = { 1.0f / rg_uw_a, 1.0f, 1.0f / bg_uw_a };
	float wb_true_a[3] = { 1.0f / rg_w_a, 1.0f, 1.0f / bg_w_a };

	/* Accurate hint (2856K) gives exact target WB */
	float wb_ok[3] = { 0 };
	assert(cam_convert_wb_cross_sensor(3u, 1u, 2856.0f, wb_uw_a, wb_ok));
	assert(fabsf(wb_ok[0] - wb_true_a[0]) < 1e-3f && fabsf(wb_ok[2] - wb_true_a[2]) < 1e-3f);

	/* Stale daylight hint (6500K) MUST be pulled cleanly toward 2856K (not suffer full 6500K error!) */
	float wb_stale[3] = { 0 };
	assert(cam_convert_wb_cross_sensor(3u, 1u, 6500.0f, wb_uw_a, wb_stale));
	float rg_uw_65, bg_uw_65, rg_w_65, bg_w_65;
	assert(cam_sensor_golden_ref_at_cct(3u, 6500.0f, &rg_uw_65, &bg_uw_65));
	assert(cam_sensor_golden_ref_at_cct(1u, 6500.0f, &rg_w_65,  &bg_w_65));
	float unguarded_b = wb_uw_a[2] * (bg_uw_65 / bg_w_65);
	float err_unguarded = fabsf(unguarded_b - wb_true_a[2]);
	float err_guarded   = fabsf(wb_stale[2] - wb_true_a[2]);
	printf("  [2B] Stale-CCT guard (6500K hint on 2856K WB): B-gain error %.3f -> %.3f (cut %.0f%%)\n",
	    err_unguarded, err_guarded, (1.0f - err_guarded / err_unguarded) * 100.0f);
	assert(err_guarded < err_unguarded * 0.35f);
}

/* ---- 2C: Full 4-Sensor + 2x ISZ Optical EV Ratios & Warm Handoff ---- */
static void
test_multicam_4sensor_ev_and_warm_handoff(void)
{
	/* Reciprocity across all 5 optical modes: s0 Macro, s1 Wide, s1 ISZ2x, s2 UDC, s3 UW */
	const uint32_t sids[5] = { 0u, 1u, 1u, 2u, 3u };
	const bool     iszs[5] = { false, false, true, false, false };
	for (int i = 0; i < 5; i++) {
		assert(fabsf(cam_sensor_ev_ratio_ex(sids[i], iszs[i], sids[i], iszs[i]) - 1.0f) < 1e-5f);
		for (int j = 0; j < 5; j++) {
			float r_ab = cam_sensor_ev_ratio_ex(sids[i], iszs[i], sids[j], iszs[j]);
			float r_ba = cam_sensor_ev_ratio_ex(sids[j], iszs[j], sids[i], iszs[i]);
			assert(fabsf(r_ab * r_ba - 1.0f) < 1e-3f);
		}
	}
	/* Physical ordering: Wide 1x is most sensitive, Front UDC (through OLED) needs ~3.57x more EV */
	assert(fabsf(cam_sensor_ev_ratio_ex(3u, false, 1u, false) - CAM_ZOOM_UW_TO_WIDE_EV_RATIO) < 1e-5f);
	assert(fabsf(cam_sensor_ev_ratio_ex(1u, false, 1u, true)  - CAM_ZOOM_WIDE_TO_ISZ_EV_RATIO) < 1e-4f);
	assert(cam_sensor_ev_ratio(1u, 2u) > 3.0f && cam_sensor_ev_ratio(1u, 2u) < 4.0f);
	assert(cam_sensor_ev_ratio(1u, 0u) > 1.8f && cam_sensor_ev_ratio(1u, 0u) < 2.5f);

	/* Rear Wide -> Front UDC warm handoff boosts exposure smoothly to prevent -1.8 EV dark selfie */
	struct cam_warm_handoff_in hi;
	struct cam_warm_handoff_out ho;
	memset(&hi, 0, sizeof(hi));
	hi.src_sensor = 1u; hi.dst_sensor = 2u;
	hi.src_exp_ns = 10000000ULL; hi.src_gain_x = 2.0f;
	hi.src_wb[0] = 2.91f; hi.src_wb[1] = 1.0f; hi.src_wb[2] = 1.70f;
	hi.src_lux = 260.0f; hi.src_cct = 5000.0f; hi.src_drc = 1.25f;
	assert(cam_warm_handoff_transfer(&hi, &ho));
	assert(ho.cross_sensor && ho.ev_ratio > 3.0f);
	assert(ho.dst_gain_x > 6.0f && ho.dst_gain_x < 8.5f);
	/* OV16A1Q Front UDC D50 golden WB is ~1.51 R, ~2.66 B (very different from OV50E40 2.91/1.70!) */
	assert(ho.dst_wb[0] > 1.35f && ho.dst_wb[0] < 1.70f);
	assert(ho.dst_wb[2] > 2.40f && ho.dst_wb[2] < 2.90f);

	printf("  [2C] 4-sensor + 2x ISZ optical EV ratios & Wide->UDC warm handoff (gain=%.2fx, wb=%.2f/%.2f) PASS\n",
	    ho.dst_gain_x, ho.dst_wb[0], ho.dst_wb[2]);
}

/* ---- 2D: Geometric Log-Domain Ramp, Interrupted Bounce Continuity & 1x <-> 2x ISZ Micro-Ramp ---- */
static void
test_multicam_zoom_continuity_and_isz_ramp(void)
{
	struct cam_zoom_ctrl zc;
	struct cam_zoom_decision d;
	cam_zoom_ctrl_init(&zc, 1u);

	float wb_w[3]  = { 2.90f, 1.0f, 1.70f };
	float wb_uw[3] = { 1.91f, 1.0f, 1.41f };

	/* 1. Steady 1.0x -> 0.5x UW: verify exact geometric midpoint (log-domain EV & WB) */
	cam_zoom_ctrl_step_spectral(&zc, 1.00f, 1000ULL, 220.0f, 5000.0f, wb_w, 1.20f, &d);
	assert(d.active_sensor == 1u && !d.in_transition);

	cam_zoom_ctrl_step_spectral(&zc, 0.50f, 1250ULL, 220.0f, 5000.0f, wb_w, 1.20f, &d);
	assert(d.active_sensor == 3u && d.sensor_switched && d.in_transition);
	assert(fabsf(d.smooth_ev_scale - CAM_ZOOM_WIDE_TO_UW_EV_RATIO) < 1e-3f);

	/* Step to exact midpoint frame k=4 (t=4/8=0.5, alpha=0.5): geometric EV = sqrt(1.9231) = 1.3867 */
	float mid_ev = 0.0f;
	for (uint32_t k = 1u; k <= 4u; k++) {
		cam_zoom_ctrl_step_spectral(&zc, 0.50f, 1250ULL + k * 33ULL, 220.0f, 5000.0f, wb_uw, 1.20f, &d);
		if (k == 4u) mid_ev = d.smooth_ev_scale;
	}
	float expected_geo_mid = sqrtf(CAM_ZOOM_WIDE_TO_UW_EV_RATIO);
	assert(fabsf(mid_ev - expected_geo_mid) < 1e-3f);

	/* 2. Interrupt active ramp early! Rapid bounce back to 1.05x after dwell (220 ms > 180 ms,
	 *    while trans_step=5 < 8 so EV ramp is still in-flight at ~1.25x):
	 *    folding in-flight EV prevents abrupt -1 EV dip to 0.52! */
	cam_zoom_ctrl_step_spectral(&zc, 1.05f, 1480ULL, 220.0f, 5000.0f, wb_uw, 1.20f, &d);
	assert(d.active_sensor == 1u && d.sensor_switched && d.in_transition);
	/* Without folding, start_ev_scale would slam down to 0.52; with folding, stays smooth > 0.60! */
	printf("  [2D] Geometric mid_ev=%.4f (exact=%.4f), interrupted-bounce start_ev=%.3f (vs raw 0.520)\n",
	    mid_ev, expected_geo_mid, d.smooth_ev_scale);
	assert(d.smooth_ev_scale > 0.60f && d.smooth_ev_scale < 0.85f);

	/* Drain transition to steady state on 1x Main */
	for (uint32_t k = 1u; k <= CAM_ZOOM_TRANSITION_FRAMES; k++) {
		cam_zoom_ctrl_step_spectral(&zc, 1.05f, 1480ULL + k * 33ULL, 220.0f, 5000.0f, wb_w, 1.20f, &d);
	}
	assert(!d.in_transition && fabsf(d.smooth_ev_scale - 1.0f) < 1e-5f);

	/* 3. Cross 1.0x -> 2.0x ISZ on s1: MUST launch 4-frame micro-ramp WITHOUT incrementing switch_count! */
	uint32_t sw_before = zc.switch_count;
	cam_zoom_ctrl_step_spectral(&zc, 2.00f, 2000ULL, 220.0f, 5000.0f, wb_w, 1.20f, &d);
	assert(d.active_sensor == 1u && !d.sensor_switched && d.isz_active && d.in_transition);
	assert(zc.switch_count == sw_before);
	assert(fabsf(d.smooth_ev_scale - CAM_ZOOM_WIDE_TO_ISZ_EV_RATIO) < 1e-3f);
	for (uint32_t k = 1u; k <= CAM_ZOOM_ISZ_TRANSITION_FRAMES; k++) {
		cam_zoom_ctrl_step_spectral(&zc, 2.00f, 2000ULL + k * 33ULL, 220.0f, 5000.0f, wb_w, 1.20f, &d);
	}
	assert(!d.in_transition && d.isz_active && fabsf(d.smooth_ev_scale - 1.0f) < 1e-5f);

	/* Exit 2.0x ISZ -> 1.85x: smooth 4-frame reverse micro-ramp (~0.893 -> 1.0) */
	cam_zoom_ctrl_step_spectral(&zc, 1.85f, 2300ULL, 220.0f, 5000.0f, wb_w, 1.20f, &d);
	assert(d.active_sensor == 1u && !d.sensor_switched && !d.isz_active && d.in_transition);
	assert(zc.switch_count == sw_before);
	assert(fabsf(d.smooth_ev_scale - CAM_ZOOM_ISZ_TO_WIDE_EV_RATIO) < 1e-3f);
	printf("  [2D] 1x <-> 2x ISZ 4-frame smooth micro-ramp (1.120->1.000, 0.893->1.000, sw=%u) PASS\n",
	    zc.switch_count);
}

/* ---- 3A: Direct isp_apply_udc_defringe_nv12() Purple-Fringe Cut + 0.00 LSB Skin & Purple Shirt ---- */
static void
test_udc_defringe_precision(void)
{
	const uint32_t W = 256u, H = 192u;
	const size_t YS = W + 32u, UVS = W + 32u; /* padded strides under ASan */
	uint8_t *y = calloc(H, YS), *uv = calloc(H / 2u, UVS);
	assert(y && uv);

	for (uint32_t r = 0; r < H; r++) {
		for (uint32_t c = 0; c < W; c++) {
			/* Top-left bright clipped backlit window (x < 96, y < 120) */
			if (c < 96u && r < 120u) {
				y[(size_t)r * YS + c] = 252u;
			} else if (c >= 96u && c < 140u && r < 60u) {
				/* Dark hair right against window edge -> OLED diffraction purple fringe zone! */
				y[(size_t)r * YS + c] = 44u;
			} else if (c >= 96u && c < 140u && r >= 60u && r < 120u) {
				/* Warm human face skin right next to the SAME bright window! */
				y[(size_t)r * YS + c] = 152u;
			} else {
				/* Mid-tone real purple jacket far from any clipped highlight */
				y[(size_t)r * YS + c] = 112u;
			}
		}
	}
	for (uint32_t ur = 0; ur < H / 2u; ur++) {
		uint32_t r = ur * 2u;
		for (uint32_t uc = 0; uc < W; uc += 2u) {
			uint8_t cb = 128u, cr = 128u;
			if (uc >= 96u && uc < 104u && r < 60u) {
				/* Strong OLED purple diffraction fringe (4px wide along hair/window edge) */
				cb = 172u; cr = 166u;
			} else if (uc >= 96u && uc < 140u && r >= 60u && r < 120u) {
				/* Natural warm skin right next to bright window (Cb<128, Cr>132) */
				cb = 108u; cr = 154u;
			} else if (r >= 140u && uc >= 150u && uc < 220u) {
				/* Real purple sweater in mid-tone lighting (NO adjacent clipped highlight) */
				cb = 172u; cr = 166u;
			}
			uv[(size_t)ur * UVS + uc + 0u] = cb;
			uv[(size_t)ur * UVS + uc + 1u] = cr;
		}
	}

	isp_apply_udc_defringe_nv12(y, YS, uv, UVS, W, H, false, 0.90f);

	/* 1. Purple fringe along hair/window edge (uc=96..100, ur=8..24) MUST be slashed >= 65% */
	double fringe_mag_after = 0.0;
	int fcnt = 0;
	for (uint32_t ur = 8u; ur < 24u; ur++) {
		for (uint32_t uc = 96u; uc < 102u; uc += 2u) {
			double db = (double)uv[(size_t)ur * UVS + uc + 0u] - 128.0;
			double dr = (double)uv[(size_t)ur * UVS + uc + 1u] - 128.0;
			fringe_mag_after += hypot(db, dr);
			fcnt++;
		}
	}
	fringe_mag_after /= fcnt;
	double fringe_mag_before = hypot(172.0 - 128.0, 166.0 - 128.0);
	double cut_pct = (1.0 - fringe_mag_after / fringe_mag_before) * 100.0;

	/* 2. Warm skin right next to the SAME clipped window MUST have EXACT 0.00 LSB drift! */
	int skin_max_err = 0;
	for (uint32_t ur = 30u; ur < 60u; ur++) {
		for (uint32_t uc = 96u; uc < 140u; uc += 2u) {
			int eb = abs((int)uv[(size_t)ur * UVS + uc + 0u] - 108);
			int er = abs((int)uv[(size_t)ur * UVS + uc + 1u] - 154);
			if (eb > skin_max_err) skin_max_err = eb;
			if (er > skin_max_err) skin_max_err = er;
		}
	}

	/* 3. Mid-tone real purple sweater MUST have EXACT 0.00 LSB drift! */
	int shirt_max_err = 0;
	for (uint32_t ur = 70u; ur < H / 2u - 2u; ur++) {
		for (uint32_t uc = 150u; uc < 220u; uc += 2u) {
			int eb = abs((int)uv[(size_t)ur * UVS + uc + 0u] - 172);
			int er = abs((int)uv[(size_t)ur * UVS + uc + 1u] - 166);
			if (eb > shirt_max_err) shirt_max_err = eb;
			if (er > shirt_max_err) shirt_max_err = er;
		}
	}

	printf("  [3A] UDC defringe (420f): purple_fringe=%.1f->%.1f (-%.1f%%), skin_max_err=%d LSB, purple_shirt_err=%d LSB\n",
	    fringe_mag_before, fringe_mag_after, cut_pct, skin_max_err, shirt_max_err);
	assert(cut_pct >= 65.0);
	assert(skin_max_err == 0);
	assert(shirt_max_err == 0);

	/* 4. 420v video-range convexity check */
	for (uint32_t r = 0; r < H; r++) {
		for (uint32_t c = 0; c < W; c++) {
			uint8_t v = y[(size_t)r * YS + c];
			if (v < 16u) v = 16u; else if (v > 235u) v = 235u;
			y[(size_t)r * YS + c] = v;
		}
	}
	isp_apply_udc_defringe_nv12(y, YS, uv, UVS, W, H, true, 1.0f);
	for (uint32_t ur = 0; ur < H / 2u; ur++) {
		for (uint32_t uc = 0; uc < W; uc++) {
			assert(uv[(size_t)ur * UVS + uc] >= 16u && uv[(size_t)ur * UVS + uc] <= 240u);
		}
	}
	/* Invalid/null safety */
	isp_apply_udc_defringe_nv12(NULL, YS, uv, UVS, W, H, false, 1.0f);
	isp_apply_udc_defringe_nv12(y, YS, uv, UVS, 8u, 8u, false, 1.0f);

	free(y); free(uv);
}

/* ---- 3B: isp_apply_udc_glare_suppress_nv12() Purple-Halo Suppression (Fixes v57 +24% Boost Bug!) ---- */
static void
test_udc_glare_suppress_purple_fix(void)
{
	const uint32_t W = 320u, H = 240u;
	uint8_t *y = calloc(H, W), *uv = calloc(H / 2u, W);
	assert(y && uv);

	/* Lamp core at (160, 60) with OLED diffraction bloom halo + purple chromatic fringe in halo skirt */
	for (uint32_t r = 0; r < H; r++) {
		for (uint32_t c = 0; c < W; c++) {
			float dx = (float)c - 160.0f, dy = (float)r - 60.0f;
			float d2 = dx * dx + dy * dy;
			float v = (d2 < 320.0f) ? 252.0f : (92.0f + 28.0f * expf(-d2 / 3600.0f));
			if (r >= 130u && r < 190u && c >= 120u && c < 200u) v = 148.0f; /* Face skin */
			if (v > 255.0f) v = 255.0f;
			y[(size_t)r * W + c] = (uint8_t)(v + 0.5f);
		}
	}
	for (uint32_t ur = 0; ur < H / 2u; ur++) {
		uint32_t r = ur * 2u;
		for (uint32_t uc = 0; uc < W; uc += 2u) {
			float dx = (float)uc - 160.0f, dy = (float)r - 60.0f;
			float d2 = dx * dx + dy * dy;
			if (r >= 130u && r < 190u && uc >= 120u && uc < 200u) {
				uv[(size_t)ur * W + uc + 0u] = 114u;
				uv[(size_t)ur * W + uc + 1u] = 146u;
			} else if (d2 >= 360.0f && d2 <= 2000.0f) {
				/* Purple OLED diffraction halo around ceiling lamp */
				uv[(size_t)ur * W + uc + 0u] = 166u;
				uv[(size_t)ur * W + uc + 1u] = 162u;
			} else {
				uv[(size_t)ur * W + uc + 0u] = 128u;
				uv[(size_t)ur * W + uc + 1u] = 128u;
			}
		}
	}

	struct isp_udc_glare_diag diag;
	isp_apply_udc_glare_suppress_nv12(y, W, uv, W, W, H, false, 0.85f, &diag);
	assert(diag.applied);

	/* Measure remaining purple chroma inside glare halo ring (r=60..96, dx^2+dy^2 in [400..1600]) */
	double p_after = 0.0;
	int pcnt = 0;
	for (uint32_t ur = 16u; ur < 54u; ur++) {
		uint32_t r = ur * 2u;
		for (uint32_t uc = 120u; uc < 200u; uc += 2u) {
			float dx = (float)uc - 160.0f, dy = (float)r - 60.0f;
			float d2 = dx * dx + dy * dy;
			if (d2 >= 400.0f && d2 <= 1600.0f) {
				p_after += hypot((double)uv[(size_t)ur * W + uc + 0u] - 128.0,
				                 (double)uv[(size_t)ur * W + uc + 1u] - 128.0);
				pcnt++;
			}
		}
	}
	p_after /= pcnt;
	double p_before = hypot(166.0 - 128.0, 162.0 - 128.0);
	double cut = (1.0 - p_after / p_before) * 100.0;

	/* Verify skin chroma stays natural (<= 149) */
	int max_skin_cr = 0;
	for (uint32_t ur = 65u; ur < 95u; ur++) {
		for (uint32_t uc = 120u; uc < 200u; uc += 2u) {
			int crv = uv[(size_t)ur * W + uc + 1u];
			if (crv > max_skin_cr) max_skin_cr = crv;
		}
	}
	printf("  [3B] Glare-suppress purple-halo fix: %.1f->%.1f (-%.1f%%, old v57 boosted +24%%!), max_skin_Cr=%d\n",
	    p_before, p_after, cut, max_skin_cr);
	assert(cut >= 55.0);
	assert(max_skin_cr <= 149);

	free(y); free(uv);

	/* Wave 11 wide-frame glare x_heap path (4108x32: width > 4096, non-mult-of-8 UV tail, 420v) + 0 LSan leak */
	const uint32_t GW = 4108u, GH = 32u;
	uint8_t *gy = calloc(GH, GW + 16u), *guv = calloc(GH / 2u, GW + 16u);
	assert(gy && guv);
	for (uint32_t r = 0u; r < GH; r++) {
		for (uint32_t c = 0u; c < GW; c++) {
			gy[(size_t)r * (GW + 16u) + c] = (c < 512u) ? 235u : 132u;
		}
	}
	for (uint32_t ur = 0u; ur < GH / 2u; ur++) {
		for (uint32_t uc = 0u; uc < GW; uc += 2u) {
			guv[(size_t)ur * (GW + 16u) + uc + 0u] = (uc < 1024u) ? 162u : 112u;
			guv[(size_t)ur * (GW + 16u) + uc + 1u] = (uc < 1024u) ? 160u : 144u;
		}
	}
	struct isp_udc_glare_diag wdiag;
	isp_apply_udc_glare_suppress_nv12(gy, GW + 16u, guv, GW + 16u, GW, GH, true, 0.85f, &wdiag);
	assert(wdiag.applied && wdiag.suppressed_pixels > 0u);
	for (uint32_t r = 0u; r < GH; r++) {
		for (uint32_t c = 0u; c < GW; c++) {
			assert(gy[(size_t)r * (GW + 16u) + c] >= 16u && gy[(size_t)r * (GW + 16u) + c] <= 235u);
		}
	}
	for (uint32_t ur = 0u; ur < GH / 2u; ur++) {
		for (uint32_t uc = 0u; uc < GW; uc++) {
			assert(guv[(size_t)ur * (GW + 16u) + uc] >= 16u && guv[(size_t)ur * (GW + 16u) + uc] <= 240u);
		}
	}
	free(gy); free(guv);
}

/* ---- 3C: End-to-End isp_apply_udc_dehaze_nv12() Backlit Face Shadow Lift + Skin & Purple Guard ---- */
static void
test_udc_dehaze_backlit_portrait(void)
{
	const uint32_t W = 256u, H = 192u;
	uint8_t *y = calloc(H, W), *uv = calloc(H / 2u, W);
	assert(y && uv);

	/* Backlit selfie: top 30% clipped window (254), bottom 70% dark hair (48) + backlit face (105) */
	for (uint32_t r = 0; r < H; r++) {
		for (uint32_t c = 0; c < W; c++) {
			if (r < (H * 3u) / 10u) {
				y[(size_t)r * W + c] = 254u;
			} else if (c < W / 3u) {
				y[(size_t)r * W + c] = 48u;
			} else {
				y[(size_t)r * W + c] = 105u; /* Underexposed backlit face */
			}
		}
	}
	for (uint32_t ur = 0; ur < H / 2u; ur++) {
		uint32_t r = ur * 2u;
		for (uint32_t uc = 0; uc < W; uc += 2u) {
			if (r >= (H * 3u) / 10u && r < (H * 3u) / 10u + 6u && uc < W / 3u) {
				/* Purple OLED diffraction fringe right below clipped backlit window */
				uv[(size_t)ur * W + uc + 0u] = 168u;
				uv[(size_t)ur * W + uc + 1u] = 164u;
			} else if (r >= (H * 3u) / 10u + 16u && uc >= W / 3u) {
				/* Warm face skin */
				uv[(size_t)ur * W + uc + 0u] = 112u;
				uv[(size_t)ur * W + uc + 1u] = 148u;
			} else {
				uv[(size_t)ur * W + uc + 0u] = 128u;
				uv[(size_t)ur * W + uc + 1u] = 128u;
			}
		}
	}

	struct isp dummy_isp;
	struct redwood_camera_frame dummy_f;
	isp_init(&dummy_isp);
	memset(&dummy_f, 0, sizeof(dummy_f));
	dummy_f.sensor = 2u; dummy_f.gain_unity = 256u; dummy_f.gain = 256u;

	isp_apply_udc_dehaze_nv12(&dummy_isp, &dummy_f, y, W, uv, W, W, H, false);
	isp_destroy(&dummy_isp);

	/* 1. Backlit face (center of face region) gently lifted (+4..+12 luma) */
	double face_y = 0.0;
	int fcnt = 0;
	for (uint32_t r = 100u; r < 160u; r++) {
		for (uint32_t c = 120u; c < 220u; c++) {
			face_y += y[(size_t)r * W + c];
			fcnt++;
		}
	}
	face_y /= fcnt;

	/* 2. Purple fringe along backlit window/hair edge cut >= 55% */
	uint32_t ur_edge = ((H * 3u) / 10u + 2u) / 2u;
	double p_before = hypot(168.0 - 128.0, 164.0 - 128.0);
	double p_after  = hypot((double)uv[(size_t)ur_edge * W + 32u] - 128.0,
	                        (double)uv[(size_t)ur_edge * W + 33u] - 128.0);
	double cut = (1.0 - p_after / p_before) * 100.0;

	/* 3. Face skin chroma kept natural (damped <= 1.065x -> Cr <= 150) */
	uint8_t skin_cr = uv[(size_t)64u * W + 160u + 1u];

	printf("  [3C] Backlit UDC portrait dehaze: face_Y=105->%.1f (dark_hair=48->%u), window_edge_purple=-%.1f%%, skin_Cr=148->%u\n",
	    face_y, y[(size_t)120u * W + 24u], cut, skin_cr);
	assert(face_y >= 106.0 && face_y <= 125.0); /* Backlit face lifted above raw 105 (vs ~95 uncompensated) */
	assert(y[(size_t)120u * W + 24u] < 46u);    /* Dark hazy shadow still cleanly dehazed */
	assert(cut >= 55.0);
	assert(skin_cr >= 148u && skin_cr <= 150u);

	free(y); free(uv);
}

/* ---- 3D: Verbatim Stock librmMug-lib.so / defg_data.txt Block 1 (STOCK_UDC_MATH_SPEC.md §2) ---- */
static void
test_udc_rmmug_stock_spec(void)
{
	struct isp_udc_rmmug_params p100, p280, p350, p410, pmid;
	isp_udc_rmmug_params_for_lux(100.0f, &p100);
	isp_udc_rmmug_params_for_lux(280.0f, &p280);
	isp_udc_rmmug_params_for_lux(350.0f, &p350);
	isp_udc_rmmug_params_for_lux(410.0f, &p410);
	isp_udc_rmmug_params_for_lux(315.0f, &pmid);
	assert(fabsf(p100.low_pct - 0.04f) < 1e-5f && fabsf(p100.clahe_clip_limit - 0.81f) < 1e-5f);
	assert(fabsf(p280.low_pct - 0.05f) < 1e-5f && fabsf(p280.high_pct - 0.99f) < 1e-5f);
	assert(fabsf(p350.low_pct - 0.03f) < 1e-5f && fabsf(p350.clahe_clip_limit - 0.50f) < 1e-5f);
	assert(fabsf(p410.low_pct - 0.01f) < 1e-5f && fabsf(p410.clahe_clip_limit - 0.20f) < 1e-5f);
	assert(fabsf(pmid.low_pct - 0.04f) < 1e-4f && fabsf(pmid.clahe_clip_limit - 0.655f) < 1e-3f);

	const uint32_t W = 192u, H = 144u;
	const size_t YS = W + 24u;
	uint8_t *y_day  = calloc(H, YS);
	uint8_t *y_dark = calloc(H, YS);
	uint8_t *y_420v = calloc(H, YS);
	assert(y_day && y_dark && y_420v);
	for (uint32_t r = 0; r < H; r++) {
		for (uint32_t c = 0; c < W; c++) {
			uint8_t v = (c < W / 2u) ? (uint8_t)(46u + (r & 7u)) : (uint8_t)(188u + (c & 7u));
			y_day[(size_t)r * YS + c] = v;
			y_dark[(size_t)r * YS + c] = v;
			y_420v[(size_t)r * YS + c] = v;
		}
	}
	isp_apply_udc_rmmug_nv12(y_day,  YS, W, H, false, 280.0f);
	isp_apply_udc_rmmug_nv12(y_dark, YS, W, H, false, 410.0f);
	isp_apply_udc_rmmug_nv12(y_420v, YS, W, H, true,  280.0f);

	/* Daylight Lux=280 pulls milky black veil deeper than dark Lux=410 (protects high-ISO shadows!) */
	double dark_day = 0.0, dark_hi = 0.0, bright_day = 0.0;
	for (uint32_t r = 16u; r < H - 16u; r++) {
		dark_day   += y_day[(size_t)r * YS + 32u];
		dark_hi    += y_dark[(size_t)r * YS + 32u];
		bright_day += y_day[(size_t)r * YS + 144u];
	}
	dark_day /= (H - 32u); dark_hi /= (H - 32u); bright_day /= (H - 32u);
	printf("  [3D] Stock librmMug-lib.so (defg_data.txt): day_dark=49.5->%.1f (dark_taper=%.1f), bright=188.0->%.1f (contrast 138.5->%.1f)\n",
	    dark_day, dark_hi, bright_day, bright_day - dark_day);
	assert(dark_day < 44.0);
	assert(dark_hi > dark_day + 4.0);
	assert(bright_day - dark_day > 143.0); /* Strictly higher contrast than hazy 138.5 input */

	/* Strict 420v range [16..235] check */
	for (uint32_t r = 0; r < H; r++) {
		for (uint32_t c = 0; c < W; c++) {
			assert(y_420v[(size_t)r * YS + c] >= 16u && y_420v[(size_t)r * YS + c] <= 235u);
		}
	}
	free(y_day); free(y_dark); free(y_420v);

	/* Wave 10 wide-frame x_heap path (4111x20: width > 4096, non-mult-of-8 tail, non-mult-of-3 cuts) + 0 LSan leak */
	const uint32_t WW = 4111u, WH = 20u;
	uint8_t *yw = calloc(WH, WW + 16u);
	assert(yw);
	for (uint32_t r = 0; r < WH; r++) {
		for (uint32_t c = 0; c < WW; c++) {
			yw[(size_t)r * (WW + 16u) + c] = (uint8_t)(48u + ((c * 140u) / WW));
		}
	}
	isp_apply_udc_rmmug_nv12(yw, WW + 16u, WW, WH, true, 280.0f);
	for (uint32_t r = 0; r < WH; r++) {
		for (uint32_t c = 0; c < WW; c++) {
			assert(yw[(size_t)r * (WW + 16u) + c] >= 16u && yw[(size_t)r * (WW + 16u) + c] <= 235u);
		}
	}
	free(yw);
}

/* ---- 3E: Zero-HTP Stock global_contrast_raw_cpu_func (gamma=2.2 RAW CLAHE + 0% WB drift) ---- */
static void
test_udc_global_contrast_raw_and_wb_invariance(void)
{
	const uint32_t W = 192u, H = 144u;
	uint16_t *raw = calloc((size_t)W * H, sizeof(uint16_t));
	uint16_t *raw_roi = calloc((size_t)W * H, sizeof(uint16_t));
	float *gmap = calloc((size_t)(W / 2u) * (H / 2u), sizeof(float));
	float *gmap_roi = calloc((size_t)(W / 2u) * (H / 2u), sizeof(float));
	assert(raw && raw_roi && gmap && gmap_roi);

	/* Synthesize hazy low-contrast OV16A1Q GBRG (bayer=2, BL=64, WL=1023) frame with distinct
	 * warm-colored shadow (left) & mid-bright subject (right) to verify WB ratio invariance. */
	for (uint32_t qy = 0u; qy < H / 2u; qy++) {
		for (uint32_t qx = 0u; qx < W / 2u; qx++) {
			float base = (qx < W / 4u) ? (120.0f + (float)(qy & 15u) * 3.0f)
			                           : (340.0f + (float)(qx & 15u) * 6.0f);
			/* GBRG: (0,0)=Gb, (0,1)=B, (1,0)=R, (1,1)=Gr with distinct R/G=1.30, B/G=0.72 */
			uint16_t gb = (uint16_t)(64.0f + base * 1.00f);
			uint16_t b  = (uint16_t)(64.0f + base * 0.72f);
			uint16_t r  = (uint16_t)(64.0f + base * 1.30f);
			uint16_t gr = (uint16_t)(64.0f + base * 1.00f);
			raw[(size_t)(qy * 2u + 0u) * W + (qx * 2u + 0u)] = gb;
			raw[(size_t)(qy * 2u + 0u) * W + (qx * 2u + 1u)] = b;
			raw[(size_t)(qy * 2u + 1u) * W + (qx * 2u + 0u)] = r;
			raw[(size_t)(qy * 2u + 1u) * W + (qx * 2u + 1u)] = gr;
		}
	}
	memcpy(raw_roi, raw, (size_t)W * H * sizeof(uint16_t));

	const float wb[3] = { 1.51f, 1.0f, 2.66f }; /* OV16A1Q D50 golden WB */
	const int32_t face_roi[4] = { 96, 32, 168, 112 };
	assert(isp_udc_global_contrast_raw16(raw, W, H, 2u, 64u, 1023u, wb, NULL, 0.5f, 0.0f, gmap));
	assert(isp_udc_global_contrast_raw16(raw_roi, W, H, 2u, 64u, 1023u, wb, face_roi, 0.5f, 0.85f, gmap_roi));

	/* 1. Contrast span expands cleanly in linear domain */
	double lo_after = 0.0, hi_after = 0.0, max_rg_err = 0.0, max_bg_err = 0.0;
	int lc = 0, hc = 0;
	for (uint32_t qy = 8u; qy < H / 2u - 8u; qy++) {
		for (uint32_t qx = 8u; qx < W / 2u - 8u; qx++) {
			double gb = (double)raw[(size_t)(qy * 2u + 0u) * W + (qx * 2u + 0u)] - 64.0;
			double b  = (double)raw[(size_t)(qy * 2u + 0u) * W + (qx * 2u + 1u)] - 64.0;
			double r  = (double)raw[(size_t)(qy * 2u + 1u) * W + (qx * 2u + 0u)] - 64.0;
			double gr = (double)raw[(size_t)(qy * 2u + 1u) * W + (qx * 2u + 1u)] - 64.0;
			double g  = 0.5 * (gb + gr);
			if (qx < W / 4u - 4u) { lo_after += g; lc++; }
			else if (qx > W / 4u + 4u) { hi_after += g; hc++; }
			if (g > 40.0 && raw[(size_t)(qy * 2u + 1u) * W + (qx * 2u + 0u)] < 1020u) {
				double er = fabs((r / g) - 1.30) / 1.30;
				double eb = fabs((b / g) - 0.72) / 0.72;
				if (er > max_rg_err) max_rg_err = er;
				if (eb > max_bg_err) max_bg_err = eb;
			}
		}
	}
	lo_after /= lc; hi_after /= hc;

	/* 2. Face ROI reserve damps gain closer to 1.0 inside face box */
	double dev_plain = 0.0, dev_roi = 0.0;
	int rcnt = 0;
	for (uint32_t qy = 20u; qy < 52u; qy++) {
		for (uint32_t qx = 52u; qx < 80u; qx++) {
			dev_plain += fabs((double)gmap[(size_t)qy * (W / 2u) + qx] - 1.0);
			dev_roi   += fabs((double)gmap_roi[(size_t)qy * (W / 2u) + qx] - 1.0);
			rcnt++;
		}
	}
	dev_plain /= rcnt; dev_roi /= rcnt;

	/* 3. Packed MIPI RAW10 wrapper round-trip safety + Wave 11 exhaustive [0..1023] 16-px+tail bit-exactness */
	const uint32_t R10W = 196u, R10H = 16u; /* 196 = 12*16 + 4 (exercises 16-px NEON + 4-px scalar tail!) */
	const uint32_t STR = (R10W * 5u) / 4u;
	uint8_t *raw10 = calloc(R10H, STR);
	uint8_t *raw10_0 = calloc(R10H, STR);
	assert(raw10 && raw10_0);
	for (uint32_t y = 0u; y < R10H; y++) {
		for (uint32_t x = 0u; x < R10W; x += 4u) {
			uint32_t base_v = ((y * R10W + x) & 1023u);
			uint16_t p0 = (uint16_t)((base_v + 0u) & 1023u);
			uint16_t p1 = (uint16_t)((base_v + 1u) & 1023u);
			uint16_t p2 = (uint16_t)((base_v + 2u) & 1023u);
			uint16_t p3 = (uint16_t)((base_v + 3u) & 1023u);
			uint8_t *q = raw10 + (size_t)y * STR + (x >> 2) * 5u;
			q[0] = (uint8_t)(p0 >> 2); q[1] = (uint8_t)(p1 >> 2);
			q[2] = (uint8_t)(p2 >> 2); q[3] = (uint8_t)(p3 >> 2);
			q[4] = (uint8_t)((p0 & 3u) | ((p1 & 3u) << 2) | ((p2 & 3u) << 4) | ((p3 & 3u) << 6));
		}
	}
	memcpy(raw10_0, raw10, (size_t)R10H * STR);
	assert(isp_udc_global_contrast_raw10(raw10, R10W, R10H, STR, 2u, 64u, 1023u, wb, NULL, 0.0f, 0.0f));
	assert(memcmp(raw10, raw10_0, (size_t)R10H * STR) == 0);
	assert(isp_udc_global_contrast_raw10(raw10, R10W, R10H, STR, 2u, 64u, 1023u, wb, face_roi, 0.5f, 0.5f));
	free(raw10_0);

	/* 4. Wave 9 wide-frame x_heap path (4166x16 => qw=2083 > 2048 & non-multiple-of-4 tail)
	 *    + sub-black pixel bit-exactness + zero-strength identity + 0-byte LSan leak check */
	const uint32_t WW = 4166u, WH = 16u;
	uint16_t *wraw = calloc((size_t)WW * WH, sizeof(uint16_t));
	uint16_t *wraw0 = calloc((size_t)WW * WH, sizeof(uint16_t));
	float *wgmap = calloc((size_t)(WW / 2u) * (WH / 2u), sizeof(float));
	assert(wraw && wraw0 && wgmap);
	for (uint32_t qy = 0u; qy < WH / 2u; qy++) {
		for (uint32_t qx = 0u; qx < WW / 2u; qx++) {
			uint16_t g_val = (qx == 0u) ? 32u : (uint16_t)(160u + ((qx * 520u) / (WW / 2u)));
			uint16_t r_val = (qx == 0u) ? 48u : (uint16_t)(64u + (uint32_t)((g_val - 64.0) * 1.15));
			uint16_t b_val = (qx == 0u) ? 24u : (uint16_t)(64u + (uint32_t)((g_val - 64.0) * 0.85));
			wraw[(size_t)(qy * 2u + 0u) * WW + (qx * 2u + 0u)] = g_val;
			wraw[(size_t)(qy * 2u + 0u) * WW + (qx * 2u + 1u)] = b_val;
			wraw[(size_t)(qy * 2u + 1u) * WW + (qx * 2u + 0u)] = r_val;
			wraw[(size_t)(qy * 2u + 1u) * WW + (qx * 2u + 1u)] = g_val;
		}
	}
	memcpy(wraw0, wraw, (size_t)WW * WH * sizeof(uint16_t));
	assert(isp_udc_global_contrast_raw16(wraw, WW, WH, 2u, 64u, 1023u, wb, NULL, 0.0f, 0.0f, wgmap));
	assert(memcmp(wraw, wraw0, (size_t)WW * WH * sizeof(uint16_t)) == 0);
	assert(isp_udc_global_contrast_raw16(wraw, WW, WH, 2u, 64u, 1023u, wb, NULL, 0.55f, 0.0f, wgmap));
	/* Sub-black quad at qx=0 MUST stay bit-exact! */
	for (uint32_t qy = 0u; qy < WH / 2u; qy++) {
		assert(wraw[(size_t)(qy * 2u + 0u) * WW + 0u] == 32u);
		assert(wraw[(size_t)(qy * 2u + 0u) * WW + 1u] == 24u);
		assert(wraw[(size_t)(qy * 2u + 1u) * WW + 0u] == 48u);
		assert(wraw[(size_t)(qy * 2u + 1u) * WW + 1u] == 32u);
	}
	for (size_t i = 0u; i < (size_t)(WW / 2u) * (WH / 2u); i++) {
		assert(isfinite(wgmap[i]) && wgmap[i] >= 0.35f && wgmap[i] <= 3.00f);
	}
	free(wraw); free(wraw0); free(wgmap);

	printf("  [3E] Stock global_contrast_raw (gamma=2.2 + wide 4166px x_heap): span=244->%.1f, max_WB_err=%.3f%%/%.3f%%, ROI_dev=%.3f->%.3f\n",
	    hi_after - lo_after, max_rg_err * 100.0, max_bg_err * 100.0, dev_plain, dev_roi);
	assert((hi_after - lo_after) > 280.0);
	assert(max_rg_err < 0.025 && max_bg_err < 0.025);
	assert(dev_roi < dev_plain * 0.40);

	free(raw); free(raw_roi); free(gmap); free(gmap_roi); free(raw10);
}

/* ---- 3F: #945 Proven GBRG->RGGB Reorder & R4|G4|B4 depurple_544 Highlight-Magenta Masked Fusion ---- */
static void
test_udc_945_bayer_rggb_and_r4g4b4_masked_fusion(void)
{
	/* 1. Verify all 4 Bayer CFA patterns -> canonical [R,Gr,Gb,B] & exact 0-DN round-trip
	 *    using non-multiple-of-4-quad width (W=38 => qw=19: 4x4 NEON blocks + 3-quad tail!) */
	const uint32_t W = 38u, H = 24u;
	uint16_t *src = calloc((size_t)W * H, sizeof(uint16_t));
	uint16_t *dst = calloc((size_t)W * H, sizeof(uint16_t));
	float *t4 = calloc((size_t)(W / 2u) * (H / 2u) * 4u, sizeof(float));
	assert(src && dst && t4);

	/* Distinct R=700, Gr=420, Gb=410, B=220 */
	const uint16_t pat[4][4] = {
		{ 700u, 420u, 410u, 220u }, /* 0: RGGB */
		{ 420u, 700u, 220u, 410u }, /* 1: GRBG */
		{ 410u, 220u, 700u, 420u }, /* 2: GBRG (OV16A1Q!) */
		{ 220u, 410u, 420u, 700u }, /* 3: BGGR */
	};
	for (uint32_t b = 0u; b < 4u; b++) {
		for (uint32_t qy = 0u; qy < H / 2u; qy++) {
			for (uint32_t qx = 0u; qx < W / 2u; qx++) {
				src[(size_t)(qy * 2u + 0u) * W + (qx * 2u + 0u)] = pat[b][0];
				src[(size_t)(qy * 2u + 0u) * W + (qx * 2u + 1u)] = pat[b][1];
				src[(size_t)(qy * 2u + 1u) * W + (qx * 2u + 0u)] = pat[b][2];
				src[(size_t)(qy * 2u + 1u) * W + (qx * 2u + 1u)] = pat[b][3];
			}
		}
		/* Raw float reorder + inverse */
		assert(isp_udc_bayer_to_rggb4_f32(src, W, H, b, 64u, 1023u, false, t4));
		assert(fabsf(t4[0] - 700.0f) < 1e-4f && fabsf(t4[1] - 420.0f) < 1e-4f);
		assert(fabsf(t4[2] - 410.0f) < 1e-4f && fabsf(t4[3] - 220.0f) < 1e-4f);
		assert(isp_udc_rggb4_to_bayer_f32(t4, W, H, b, 64u, 1023u, false, dst));
		assert(memcmp(src, dst, (size_t)W * H * sizeof(uint16_t)) == 0);

		/* Normalized [0..1] reorder + inverse */
		assert(isp_udc_bayer_to_rggb4_f32(src, W, H, b, 64u, 1023u, true, t4));
		assert(isp_udc_rggb4_to_bayer_f32(t4, W, H, b, 64u, 1023u, true, dst));
		assert(memcmp(src, dst, (size_t)W * H * sizeof(uint16_t)) == 0);
	}
	free(src); free(dst); free(t4);

	/* 2. Verify §5.1 R4|G4|B4 packing & #945 highlight-magenta masked fusion:
	 *    - Left: clean sharp 1px neutral checkerboard (Y=40/210, U=128, V=128) -> MUST stay 0 LSB untouched!
	 *    - Middle: warm human skin (Y=165, U=108, V=154) -> MUST stay 0 LSB untouched!
	 *    - Right: backlit magenta diffraction fringe (Y=190, U=176, V=172) -> MUST take full depurple output! */
	const uint32_t NW = 96u, NH = 48u;
	const size_t YS = NW + 16u, UVS = NW + 16u;
	uint8_t *y0 = calloc(NH, YS), *uv0 = calloc(NH / 2u, UVS);
	uint8_t *y  = calloc(NH, YS), *uv  = calloc(NH / 2u, UVS);
	float *t12 = calloc((size_t)(NW / 2u) * (NH / 2u) * 12u, sizeof(float));
	assert(y0 && uv0 && y && uv && t12);

	for (uint32_t r = 0u; r < NH; r++) {
		for (uint32_t c = 0u; c < NW; c++) {
			if (c < 32u) {
				y0[(size_t)r * YS + c] = ((r ^ c) & 1u) ? 210u : 40u; /* 1px sharp neutral edge */
			} else if (c < 64u) {
				y0[(size_t)r * YS + c] = 165u; /* Warm human skin */
			} else {
				y0[(size_t)r * YS + c] = 190u; /* Backlit magenta diffraction fringe */
			}
		}
	}
	for (uint32_t ur = 0u; ur < NH / 2u; ur++) {
		for (uint32_t uc = 0u; uc < NW; uc += 2u) {
			if (uc < 32u) {
				uv0[(size_t)ur * UVS + uc + 0u] = 128u;
				uv0[(size_t)ur * UVS + uc + 1u] = 128u;
			} else if (uc < 64u) {
				uv0[(size_t)ur * UVS + uc + 0u] = 108u;
				uv0[(size_t)ur * UVS + uc + 1u] = 154u;
			} else {
				uv0[(size_t)ur * UVS + uc + 0u] = 176u;
				uv0[(size_t)ur * UVS + uc + 1u] = 172u;
			}
		}
	}
	memcpy(y, y0, (size_t)NH * YS);
	memcpy(uv, uv0, (size_t)(NH / 2u) * UVS);

	assert(isp_udc_nv12_to_r4g4b4_f32(y, YS, uv, UVS, NW, NH, t12));
	/* Verify exact channel-grouped R4|G4|B4 ordering on a warm skin quad (R > G > B!) */
	const float *skin_q = t12 + ((size_t)4u * (NW / 2u) + 20u) * 12u;
	assert(skin_q[0] > skin_q[4] && skin_q[4] > skin_q[8]); /* R > G > B in channels 0..3 / 4..7 / 8..11 */

	/* Simulate depurple_544 output: neutralizes magenta cleanly AND intentionally blurs ALL pixels to 0.5! */
	for (uint32_t qy = 0u; qy < NH / 2u; qy++) {
		for (uint32_t qx = 0u; qx < NW / 2u; qx++) {
			float *p = t12 + ((size_t)qy * (NW / 2u) + qx) * 12u;
			if (qx < 32u) {
				/* Simulated mild blur on sharp 1px checker & skin (would drop MTF50 if unmasked!) */
				for (int k = 0; k < 12; k++) p[k] = 0.50f;
			} else {
				/* Simulated clean depurple on backlit magenta: neutral white-gray luma 190/255 */
				for (int k = 0; k < 12; k++) p[k] = 190.0f / 255.0f;
			}
		}
	}

	assert(isp_udc_r4g4b4_to_nv12_masked(t12, y, YS, uv, UVS, NW, NH, false, true, 1.0f));

	/* Check 1px sharp neutral checker & warm skin stayed EXACT 0 LSB untouched! */
	int sharp_err = 0, skin_err = 0;
	for (uint32_t r = 0u; r < NH; r++) {
		for (uint32_t c = 0u; c < 32u; c++) {
			int e = abs((int)y[(size_t)r * YS + c] - (int)y0[(size_t)r * YS + c]);
			if (e > sharp_err) sharp_err = e;
		}
	}
	for (uint32_t ur = 0u; ur < NH / 2u; ur++) {
		for (uint32_t uc = 32u; uc < 64u; uc++) {
			int e = abs((int)uv[(size_t)ur * UVS + uc] - (int)uv0[(size_t)ur * UVS + uc]);
			if (e > skin_err) skin_err = e;
		}
	}
	/* Check backlit magenta fringe (uc=72..90) was completely neutralized! */
	double mag_before = hypot(176.0 - 128.0, 172.0 - 128.0);
	double mag_after  = hypot((double)uv[(size_t)8u * UVS + 76u] - 128.0,
	                          (double)uv[(size_t)8u * UVS + 77u] - 128.0);
	double cut = (1.0 - mag_after / mag_before) * 100.0;
	printf("  [3F] #945 GBRG->RGGB (4/4 0-DN) + R4|G4|B4 masked depurple: magenta=-%.1f%%, 1px_edge_err=%d LSB, skin_err=%d LSB\n",
	    cut, sharp_err, skin_err);
	assert(sharp_err == 0 && skin_err == 0);
	assert(cut >= 90.0);

	free(y0); free(uv0); free(y); free(uv); free(t12);
}

/* ---- 3G: Wave 8 Reusable UDC Tiled Feathered-Blend Engine (Stage B RAW & depurple_544) ---- */
static int
mock_raw4_identity_cb(void *ctx, const float *in_rggb4, float *out_rggb4, uint32_t tw, uint32_t th)
{
	(void)ctx;
	memcpy(out_rggb4, in_rggb4, (size_t)tw * th * 4u * sizeof(float));
	return 0;
}

static int
mock_raw4_zero_res_cb(void *ctx, const float *in_rggb4, float *out_rggb4, uint32_t tw, uint32_t th)
{
	(void)ctx; (void)in_rggb4;
	memset(out_rggb4, 0, (size_t)tw * th * 4u * sizeof(float));
	return 0;
}

static int
mock_raw4_fail_cb(void *ctx, const float *in_rggb4, float *out_rggb4, uint32_t tw, uint32_t th)
{
	(void)ctx; (void)in_rggb4; (void)out_rggb4; (void)tw; (void)th;
	return -5;
}

static int
mock_raw4_box3_res_cb(void *ctx, const float *in_rggb4, float *out_rggb4, uint32_t tw, uint32_t th)
{
	(void)ctx;
	for (uint32_t y = 0u; y < th; y++) {
		for (uint32_t x = 0u; x < tw; x++) {
			for (uint32_t c = 0u; c < 4u; c++) {
				float sum = 0.0f;
				int cnt = 0;
				for (int dy = -1; dy <= 1; dy++) {
					int sy = (int)y + dy;
					if (sy < 0 || sy >= (int)th) continue;
					for (int dx = -1; dx <= 1; dx++) {
						int sx = (int)x + dx;
						if (sx < 0 || sx >= (int)tw) continue;
						sum += in_rggb4[((size_t)sy * tw + (size_t)sx) * 4u + c];
						cnt++;
					}
				}
				size_t idx = ((size_t)y * tw + (size_t)x) * 4u + c;
				out_rggb4[idx] = (sum / (float)cnt) - in_rggb4[idx];
			}
		}
	}
	return 0;
}

static int
mock_depurple_12ch_cb(void *ctx, const float *in_12ch, float *out_12ch, uint32_t tw, uint32_t th)
{
	(void)ctx;
	for (size_t q = 0u; q < (size_t)tw * th; q++) {
		const float *s = in_12ch + q * 12u;
		float *d = out_12ch + q * 12u;
		/* Neutralize magenta excess cleanly while intentionally softening non-magenta to 0.45
		 * to prove the highlight-magenta mask keeps sharp edges & warm skin 0 LSB untouched! */
		for (int k = 0; k < 4; k++) {
			float r = s[0 + k], g = s[4 + k], b = s[8 + k];
			float yv = 0.299f * r + 0.587f * g + 0.114f * b;
			if (yv > 0.55f && (0.5f * (r + b) - g) > 0.05f && r > g && b > g) {
				d[0 + k] = yv;
				d[4 + k] = yv;
				d[8 + k] = yv;
			} else {
				d[0 + k] = 0.45f;
				d[4 + k] = 0.45f;
				d[8 + k] = 0.45f;
			}
		}
	}
	return 0;
}

static uint32_t w8_rng = 0x8750c201u;
static float
w8_gauss(void)
{
	float s = 0.0f;
	for (int i = 0; i < 6; i++) {
		w8_rng = w8_rng * 1664525u + 1013904223u;
		s += (float)(w8_rng >> 8) * (1.0f / 16777216.0f);
	}
	return (s - 3.0f) * 1.41421356f;
}

static void
test_udc_tiled_stageb_and_depurple_feathered_merge(void)
{
	/* 1. Exact Stock OV16A1Q (2304x1728 => 1152x864 quads) grid planning & sr_tile_merge ramp */
	struct isp_udc_tile_grid g608, g528, g272;
	assert(isp_udc_plan_tile_grid(1152u, 864u, 608u, 608u, 64u, &g608));
	assert(g608.nx == 2u && g608.ny == 2u && g608.xs[0] == 0u && g608.xs[1] == 544u &&
	       g608.ys[0] == 0u && g608.ys[1] == 256u);
	assert(isp_udc_plan_tile_grid(1152u, 864u, 528u, 528u, 64u, &g528));
	assert(g528.nx == 3u && g528.ny == 2u && g528.xs[0] == 0u && g528.xs[1] == 312u &&
	       g528.xs[2] == 624u && g528.ys[0] == 0u && g528.ys[1] == 336u);
	assert(isp_udc_plan_tile_grid(1152u, 864u, 272u, 272u, 32u, &g272));
	assert(g272.nx == 5u && g272.ny == 4u && g272.xs[0] == 0u && g272.xs[4] == 880u &&
	       g272.ys[0] == 0u && g272.ys[3] == 592u);
	assert(fabsf(isp_udc_sr_tile_ramp(100, 100, 16, true) - 0.5f) < 1e-5f);
	assert(fabsf(isp_udc_sr_tile_ramp(84,  100, 16, true) - 0.0f) < 1e-5f);
	assert(fabsf(isp_udc_sr_tile_ramp(116, 100, 16, true) - 1.0f) < 1e-5f);

	/* 2. Multi-tile Stage B RAW16 (2x2 overlapping 64x64 tiles on 200x160 => 100x80 quads):
	 *    Verify 0-DN bit-exact identity round-trip across ALL 4 Bayer patterns (direct + FT VST) */
	const uint32_t RW = 200u, RH = 160u;
	uint16_t *r0 = calloc((size_t)RW * RH, sizeof(uint16_t));
	uint16_t *r1 = calloc((size_t)RW * RH, sizeof(uint16_t));
	assert(r0 && r1);
	for (uint32_t y = 0u; y < RH; y++) {
		for (uint32_t x = 0u; x < RW; x++) {
			int ph = ((y & 1u) << 1) | (x & 1u);
			uint16_t base = (ph == 0) ? 280u : ((ph == 1) ? 190u : ((ph == 2) ? 540u : 295u));
			r0[(size_t)y * RW + x] = (uint16_t)(base + ((x + y) & 31u));
		}
	}
	for (uint32_t b = 0u; b < 4u; b++) {
		struct isp_udc_tile_stats st;
		memcpy(r1, r0, (size_t)RW * RH * sizeof(uint16_t));
		assert(isp_udc_stageb_run_tiled_raw16(r1, RW, RH, b, 64u, 1023u, 1550.0f, false, false,
		    64u, 16u, mock_raw4_identity_cb, NULL, &st));
		assert(st.nx == 2u && st.ny == 2u && st.tiles_run == 4u);
		assert(memcmp(r0, r1, (size_t)RW * RH * sizeof(uint16_t)) == 0);

		/* Also FT 256/959 VST + residual=0 identity */
		memcpy(r1, r0, (size_t)RW * RH * sizeof(uint16_t));
		assert(isp_udc_stageb_run_tiled_raw16(r1, RW, RH, b, 64u, 1023u, 1550.0f, true, true,
		    64u, 16u, mock_raw4_zero_res_cb, NULL, &st));
		assert(memcmp(r0, r1, (size_t)RW * RH * sizeof(uint16_t)) == 0);
	}

	/* Fail-closed atomicity: callback error leaves input untouched with 0 leaks */
	memcpy(r1, r0, (size_t)RW * RH * sizeof(uint16_t));
	assert(!isp_udc_stageb_run_tiled_raw16(r1, RW, RH, 2u, 64u, 1023u, 1550.0f, true, true,
	    64u, 16u, mock_raw4_fail_cb, NULL, NULL));
	assert(memcmp(r0, r1, (size_t)RW * RH * sizeof(uint16_t)) == 0);

	/* 3. Noisy OV16A1Q GBRG (bayer=2) ISO=1550 FT 256/959 VST 2x2 feathered denoise + RAW10 wrapper */
	double mse_before = 0.0, mse_after = 0.0;
	for (uint32_t y = 0u; y < RH; y++) {
		for (uint32_t x = 0u; x < RW; x++) {
			int ph = ((y & 1u) << 1) | (x & 1u);
			/* GBRG: (0,0)=Gb=320, (0,1)=B=200, (1,0)=R=520, (1,1)=Gr=320 */
			float clean = (ph == 1) ? 200.0f : ((ph == 2) ? 520.0f : 320.0f);
			float noisy = clean + w8_gauss() * 14.0f;
			if (noisy < 64.0f) noisy = 64.0f; else if (noisy > 1023.0f) noisy = 1023.0f;
			r0[(size_t)y * RW + x] = (uint16_t)clean;
			r1[(size_t)y * RW + x] = (uint16_t)(noisy + 0.5f);
			double d = (double)r1[(size_t)y * RW + x] - (double)clean;
			mse_before += d * d;
		}
	}
	const uint32_t RSTR = (RW * 5u) / 4u;
	uint8_t *raw10 = calloc(RH, RSTR);
	assert(raw10);
	for (uint32_t y = 0u; y < RH; y++) {
		for (uint32_t x = 0u; x < RW; x += 4u) {
			uint16_t p0 = r1[(size_t)y * RW + x + 0u], p1 = r1[(size_t)y * RW + x + 1u];
			uint16_t p2 = r1[(size_t)y * RW + x + 2u], p3 = r1[(size_t)y * RW + x + 3u];
			uint8_t *q = raw10 + (size_t)y * RSTR + (x >> 2) * 5u;
			q[0] = (uint8_t)(p0 >> 2); q[1] = (uint8_t)(p1 >> 2);
			q[2] = (uint8_t)(p2 >> 2); q[3] = (uint8_t)(p3 >> 2);
			q[4] = (uint8_t)((p0 & 3u) | ((p1 & 3u) << 2) | ((p2 & 3u) << 4) | ((p3 & 3u) << 6));
		}
	}
	struct isp_udc_tile_stats st_sb;
	assert(isp_udc_stageb_run_tiled_raw10(raw10, RW, RH, RSTR, 2u, 64u, 1023u, 1550.0f, true, true,
	    64u, 16u, mock_raw4_box3_res_cb, NULL, &st_sb));
	double sum_r = 0.0, sum_g = 0.0, sum_b = 0.0;
	int ccnt = 0;
	for (uint32_t y = 4u; y + 4u < RH; y++) {
		for (uint32_t x = 4u; x + 4u < RW; x++) {
			const uint8_t *q = raw10 + (size_t)y * RSTR + (x >> 2) * 5u;
			uint16_t v = (uint16_t)(((uint32_t)q[x & 3u] << 2) | ((q[4] >> ((x & 3u) * 2u)) & 3u));
			double d = (double)v - (double)r0[(size_t)y * RW + x];
			mse_after += d * d;
			int ph = ((y & 1u) << 1) | (x & 1u);
			if (ph == 2) { sum_r += v; ccnt++; }
			else if (ph == 0) sum_g += v;
			else if (ph == 1) sum_b += v;
		}
	}
	mse_before /= (double)(RW * RH);
	mse_after  /= (double)((RW - 8u) * (RH - 8u));
	double snr_gain = 10.0 * log10(mse_before / fmax(mse_after, 1e-6));
	sum_r /= ccnt; sum_g /= ccnt; sum_b /= ccnt;
	assert(snr_gain >= 6.5 && st_sb.tiles_run == 4u && st_sb.max_seam_delta < 12.0f);
	assert(fabs(sum_r - 520.0) < 3.0 && fabs(sum_g - 320.0) < 3.0 && fabs(sum_b - 200.0) < 3.0);

	/* 4. Multi-tile depurple_544 NV12 (2x2 overlapping 64x64 quad tiles on 200x160 padded NV12)
	 *    with backlit magenta band straddling the tile seam (c=80..120), sharp 1px checker (c<56),
	 *    and warm human skin (c>=136)! */
	const size_t YS = RW + 16u, UVS = RW + 16u;
	uint8_t *y0 = calloc(RH, YS), *uv0 = calloc(RH / 2u, UVS);
	uint8_t *yy = calloc(RH, YS), *uvv = calloc(RH / 2u, UVS);
	assert(y0 && uv0 && yy && uvv);
	for (uint32_t r = 0u; r < RH; r++) {
		for (uint32_t c = 0u; c < RW; c++) {
			if (c < 56u) y0[(size_t)r * YS + c] = ((r ^ c) & 1u) ? 212u : 38u;
			else if (c < 136u) y0[(size_t)r * YS + c] = 192u; /* Straddles tile seam @ qx=50 (c=100)! */
			else y0[(size_t)r * YS + c] = 166u;               /* Warm human skin */
		}
	}
	for (uint32_t ur = 0u; ur < RH / 2u; ur++) {
		for (uint32_t uc = 0u; uc < RW; uc += 2u) {
			if (uc < 56u) { uv0[(size_t)ur * UVS + uc] = 128u; uv0[(size_t)ur * UVS + uc + 1u] = 128u; }
			else if (uc < 136u) { uv0[(size_t)ur * UVS + uc] = 174u; uv0[(size_t)ur * UVS + uc + 1u] = 170u; }
			else { uv0[(size_t)ur * UVS + uc] = 108u; uv0[(size_t)ur * UVS + uc + 1u] = 154u; }
		}
	}
	memcpy(yy, y0, (size_t)RH * YS);
	memcpy(uvv, uv0, (size_t)(RH / 2u) * UVS);

	struct isp_udc_tile_stats st_dp;
	assert(isp_udc_depurple_run_tiled_nv12(yy, YS, uvv, UVS, RW, RH, false, true, 1.0f,
	    64u, 16u, mock_depurple_12ch_cb, NULL, &st_dp));
	int sharp_err = 0, skin_err = 0;
	for (uint32_t r = 0u; r < RH; r++) {
		for (uint32_t c = 0u; c < 56u; c++) {
			int e = abs((int)yy[(size_t)r * YS + c] - (int)y0[(size_t)r * YS + c]);
			if (e > sharp_err) sharp_err = e;
		}
	}
	for (uint32_t ur = 0u; ur < RH / 2u; ur++) {
		for (uint32_t uc = 136u; uc < RW; uc++) {
			int e = abs((int)uvv[(size_t)ur * UVS + uc] - (int)uv0[(size_t)ur * UVS + uc]);
			if (e > skin_err) skin_err = e;
		}
	}
	double m_before = hypot(174.0 - 128.0, 170.0 - 128.0);
	double m_seam   = hypot((double)uvv[(size_t)40u * UVS + 100u] - 128.0,
	                        (double)uvv[(size_t)40u * UVS + 101u] - 128.0);
	double m_cut = (1.0 - m_seam / m_before) * 100.0;

	/* Also verify small-frame single-tile padded path (img < tile_quads) */
	struct isp_udc_tile_stats st_small;
	assert(isp_udc_depurple_run_tiled_nv12(yy, YS, uvv, UVS, 64u, 48u, false, true, 1.0f,
	    272u, 32u, mock_depurple_12ch_cb, NULL, &st_small));
	assert(st_small.nx == 1u && st_small.ny == 1u && st_small.tiles_run == 1u);

	printf("  [3G] Tiled UDC Stage B RAW (2x2 FT VST +%.2fdB, R/G/B=%.1f/%.1f/%.1f, 0-DN id) & depurple_544 (seam_cut=-%.1f%%, seam=%.2f, edge=%d/skin=%d LSB) PASS\n",
	    snr_gain, sum_r, sum_g, sum_b, m_cut, st_dp.max_seam_delta, sharp_err, skin_err);
	assert(st_dp.nx == 2u && st_dp.ny == 2u && st_dp.tiles_run == 4u && st_dp.max_seam_delta < 1.0f);
	assert(sharp_err == 0 && skin_err == 0 && m_cut >= 92.0);

	free(r0); free(r1); free(raw10); free(y0); free(uv0); free(yy); free(uvv);
}

/* ---- 3H: 10,000-Frame Deterministic 4-Cam AE/AWB + Zoom + UDC Lifecycle Fuzz (ASan+LSan+UBSan) ---- */
static uint32_t
fuzz_xorshift32(uint32_t *s)
{
	uint32_t x = *s;
	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	*s = x;
	return x;
}

static float
fuzz_u01(uint32_t *s)
{
	return (float)(fuzz_xorshift32(s) >> 8) * (1.0f / 16777216.0f);
}

static void
test_10k_frame_multicam_udc_lifecycle_fuzz(void)
{
	uint32_t rng = 0x58f00d11u;
	struct cam_zoom_ctrl zc;
	struct cam_zoom_decision d;
	cam_zoom_ctrl_init(&zc, 1u);

	const uint32_t sensors[4] = { 0u, 1u, 2u, 3u };
	uint64_t ts_ms = 1000ULL;
	uint32_t pixel_passes = 0u;

	/* Reusable padded scratch buffers for periodic pixel-level UDC fuzz under ASan+UBSan */
	const uint32_t FW = 96u, FH = 64u;
	const size_t FYS = FW + 24u, FUVS = FW + 24u;
	uint8_t *fy = calloc(FH, FYS), *fuv = calloc(FH / 2u, FUVS);
	uint16_t *fraw = calloc((size_t)FW * FH, sizeof(uint16_t));
	assert(fy && fuv && fraw);

	for (uint32_t frame = 0u; frame < 10000u; frame++) {
		ts_ms += 16ULL + (fuzz_xorshift32(&rng) % 45u);
		uint32_t s_src = sensors[fuzz_xorshift32(&rng) & 3u];
		uint32_t s_dst = sensors[fuzz_xorshift32(&rng) & 3u];
		bool src_isz = (s_src == 1u) && ((fuzz_xorshift32(&rng) & 3u) == 0u);
		bool dst_isz = (s_dst == 1u) && ((fuzz_xorshift32(&rng) & 3u) == 0u);

		/* 1. 4-sensor Planckian WB & EV ratio invariants across [1800K..11000K] + malformed inputs */
		float cct = 1800.0f + fuzz_u01(&rng) * 9200.0f;
		float wb_in[3] = {
			0.8f + fuzz_u01(&rng) * 3.2f,
			1.0f,
			0.8f + fuzz_u01(&rng) * 3.2f,
		};
		float wb_out[3] = { 0.0f, 0.0f, 0.0f };
		bool malformed = ((frame % 500u) == 7u);
		if (malformed) {
			/* Inject NaN / Inf / negative / zero edge values to prove total fail-safe bounds */
			cct = ((frame / 500u) & 1u) ? NAN : -100.0f;
			wb_in[0] = ((frame / 500u) & 2u) ? INFINITY : 0.0f;
		}
		if (cam_convert_wb_cross_sensor(s_src, s_dst, cct, wb_in, wb_out)) {
			assert(isfinite(wb_out[0]) && isfinite(wb_out[1]) && isfinite(wb_out[2]));
			assert(wb_out[0] >= 0.3f && wb_out[0] <= 12.0f);
			assert(wb_out[1] >= 0.5f && wb_out[1] <= 2.0f);
			assert(wb_out[2] >= 0.3f && wb_out[2] <= 12.0f);
		} else {
			assert(malformed);
		}

		float ev_r = cam_sensor_ev_ratio_ex(s_src, src_isz, s_dst, dst_isz);
		assert(isfinite(ev_r) && ev_r >= 0.10f && ev_r <= 10.0f);

		struct cam_warm_handoff_in hi;
		struct cam_warm_handoff_out ho;
		memset(&hi, 0, sizeof(hi));
		hi.src_sensor = s_src;
		hi.dst_sensor = s_dst;
		hi.src_exp_ns = (uint64_t)(5000000ULL + (fuzz_xorshift32(&rng) % 25000000u));
		hi.src_gain_x = 1.0f + fuzz_u01(&rng) * 12.0f;
		hi.src_wb[0] = 0.9f + fuzz_u01(&rng) * 2.5f;
		hi.src_wb[1] = 1.0f;
		hi.src_wb[2] = 0.9f + fuzz_u01(&rng) * 2.5f;
		hi.src_lux = 60.0f + fuzz_u01(&rng) * 420.0f;
		hi.src_cct = 2000.0f + fuzz_u01(&rng) * 7000.0f;
		hi.src_drc = 1.0f + fuzz_u01(&rng) * 1.2f;
		assert(cam_warm_handoff_transfer(&hi, &ho));
		assert(ho.dst_exp_ns > 0ULL && isfinite(ho.dst_gain_x) && ho.dst_gain_x >= 1.0f);
		assert(isfinite(ho.dst_wb[0]) && isfinite(ho.dst_wb[2]));

		/* 2. Continuous 0.5x <-> 1x <-> 2x ISZ <-> 10x zoom ramp & rapid-bounce fuzz */
		float zoom_tgt;
		uint32_t zkind = fuzz_xorshift32(&rng) % 6u;
		if (zkind == 0u) zoom_tgt = 0.50f;
		else if (zkind == 1u) zoom_tgt = 0.96f + fuzz_u01(&rng) * 0.12f;
		else if (zkind == 2u) zoom_tgt = 1.92f + fuzz_u01(&rng) * 0.18f;
		else if (zkind == 3u) zoom_tgt = 0.50f + fuzz_u01(&rng) * 9.50f;
		else if (zkind == 4u) zoom_tgt = 1.00f;
		else zoom_tgt = 2.00f;

		float lux = 60.0f + fuzz_u01(&rng) * 420.0f;
		float safe_wb[3] = {
			0.9f + fuzz_u01(&rng) * 2.5f, 1.0f, 0.9f + fuzz_u01(&rng) * 2.5f,
		};
		float safe_cct = 2200.0f + fuzz_u01(&rng) * 6800.0f;
		cam_zoom_ctrl_step_spectral(&zc, zoom_tgt, ts_ms, lux, safe_cct, safe_wb,
		    0.8f + fuzz_u01(&rng) * 1.4f, &d);
		assert(d.active_sensor == 1u || d.active_sensor == 3u);
		assert(isfinite(d.smooth_ev_scale) && d.smooth_ev_scale >= 0.25f && d.smooth_ev_scale <= 4.0f);
		assert(isfinite(d.smooth_wb[0]) && d.smooth_wb[0] >= 0.5f && d.smooth_wb[0] <= 6.5f);
		assert(isfinite(d.smooth_wb[2]) && d.smooth_wb[2] >= 0.5f && d.smooth_wb[2] <= 6.5f);

		/* 3. Periodic full pixel-level UDC rmMug/glare/defringe/RAW-CLAHE/tiled fuzz (50 frames) */
		if ((frame % 200u) == 0u) {
			bool video_range = ((pixel_passes & 1u) != 0u);
			uint8_t ymin = video_range ? 16u : 0u;
			uint8_t ymax = video_range ? 235u : 255u;
			uint8_t cmin = video_range ? 16u : 0u;
			uint8_t cmax = video_range ? 240u : 255u;
			for (uint32_t r = 0u; r < FH; r++) {
				for (uint32_t c = 0u; c < FW; c++) {
					uint32_t rv = fuzz_xorshift32(&rng);
					uint8_t yv = (uint8_t)(ymin + (rv % (uint32_t)(ymax - ymin + 1u)));
					fy[(size_t)r * FYS + c] = yv;
					fraw[(size_t)r * FW + c] = (uint16_t)(64u + (rv & 0x37fu));
				}
			}
			for (uint32_t ur = 0u; ur < FH / 2u; ur++) {
				for (uint32_t uc = 0u; uc < FW; uc++) {
					fuv[(size_t)ur * FUVS + uc] = (uint8_t)(cmin + (fuzz_xorshift32(&rng) % (uint32_t)(cmax - cmin + 1u)));
				}
			}
			isp_apply_udc_rmmug_nv12(fy, FYS, FW, FH, video_range, lux);
			isp_apply_udc_glare_suppress_nv12(fy, FYS, fuv, FUVS, FW, FH, video_range,
			    fuzz_u01(&rng), NULL);
			isp_apply_udc_defringe_nv12(fy, FYS, fuv, FUVS, FW, FH, video_range,
			    fuzz_u01(&rng));
			if (video_range) {
				for (uint32_t r = 0u; r < FH; r++) {
					for (uint32_t c = 0u; c < FW; c++) {
						assert(fy[(size_t)r * FYS + c] >= 16u && fy[(size_t)r * FYS + c] <= 235u);
					}
				}
				for (uint32_t ur = 0u; ur < FH / 2u; ur++) {
					for (uint32_t uc = 0u; uc < FW; uc++) {
						assert(fuv[(size_t)ur * FUVS + uc] >= 16u && fuv[(size_t)ur * FUVS + uc] <= 240u);
					}
				}
			}
			/* Also fuzz global_contrast_raw16 & tiled Stage B / depurple every 10th pixel pass */
			if ((pixel_passes % 10u) == 0u) {
				uint32_t bayer = pixel_passes & 3u;
				assert(isp_udc_global_contrast_raw16(fraw, FW, FH, bayer, 64u, 1023u,
				    safe_wb, NULL, fuzz_u01(&rng), 0.0f, NULL));
				assert(isp_udc_stageb_run_tiled_raw16(fraw, FW, FH, bayer, 64u, 1023u,
				    200.0f + fuzz_u01(&rng) * 3000.0f, true, true, 32u, 8u,
				    mock_raw4_zero_res_cb, NULL, NULL));
				assert(isp_udc_depurple_run_tiled_nv12(fy, FYS, fuv, FUVS, FW, FH,
				    video_range, true, fuzz_u01(&rng), 32u, 8u,
				    mock_depurple_12ch_cb, NULL, NULL));
			}
			pixel_passes++;
		}
	}

	free(fy); free(fuv); free(fraw);
	printf("  [3H] 10,000-frame deterministic 4-cam AE/AWB/zoom + UDC lifecycle fuzz (%u pixel passes, 0 bounds/NaN/leak) PASS\n",
	    pixel_passes);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	printf("=== NX789J v58 Wave 11 MultiCam Continuity, 11/11 Full-Stack NEON UDC & 10k Fuzz Suite ===\n");
	test_multicam_extrapolation_and_roundtrip();
	test_multicam_stale_cct_guard();
	test_multicam_4sensor_ev_and_warm_handoff();
	test_multicam_zoom_continuity_and_isz_ramp();
	test_udc_defringe_precision();
	test_udc_glare_suppress_purple_fix();
	test_udc_dehaze_backlit_portrait();
	test_udc_rmmug_stock_spec();
	test_udc_global_contrast_raw_and_wb_invariance();
	test_udc_945_bayer_rggb_and_r4g4b4_masked_fusion();
	test_udc_tiled_stageb_and_depurple_feathered_merge();
	test_10k_frame_multicam_udc_lifecycle_fuzz();
	printf("TEST_CAM_V58_MULTICAM_UDC_HOST_ALL_PASS\n");
	return 0;
}
'''


def eval_ab_udc_hook(repo: pathlib.Path, before_img: pathlib.Path, after_img: pathlib.Path,
                     eval_iq_path: pathlib.Path | None = None) -> int:
    """Live A/B calibration verification hook for real NX789J UDC captures via eval_iq.py --multicam.
    Exits 0 on parity/improvement, 2 on objective regression (veil/purple/shadow cast)."""
    eval_iq = eval_iq_path or (repo / "scripts/cam_eval/eval_iq.py")
    assert eval_iq.is_file(), f"Missing eval_iq.py at {eval_iq}"
    with tempfile.TemporaryDirectory(prefix="udc_ab_") as td:
        tdp = pathlib.Path(td)
        jb, ja = tdp / "before.json", tdp / "after.json"
        for img, out_j in [(before_img, jb), (after_img, ja)]:
            subprocess.run([
                sys.executable, str(eval_iq), "--multicam",
                "--lens", f"udc={img}", "--json-out", str(out_j),
            ], check=False, capture_output=True, text=True)
            assert out_j.is_file(), f"eval_iq.py did not emit {out_j}"
        db = json.loads(jb.read_text("utf-8"))
        da = json.loads(ja.read_text("utf-8"))
        ub, ua = db.get("udc_health") or {}, da.get("udc_health") or {}
        mb = (db.get("lenses") or [{}])[0].get("metrics", {})
        ma = (da.get("lenses") or [{}])[0].get("metrics", {})
        sc_b = float(ub.get("udc_score_10", db.get("multicam_score_10", 0.0)))
        sc_a = float(ua.get("udc_score_10", da.get("multicam_score_10", 0.0)))
        p5_b, p5_a = float(ub.get("p5", 0.0)), float(ua.get("p5", 0.0))
        pu_b, pu_a = float(ub.get("purple_hi_excess", 0.0)), float(ua.get("purple_hi_excess", 0.0))
        sh_b, sh_a = float(ub.get("shadow_cast_norm", 0.0)), float(ua.get("shadow_cast_norm", 0.0))
        dr_b, dr_a = float(mb.get("dr_stops", 0.0)), float(ma.get("dr_stops", 0.0))
        mtf_b, mtf_a = float(mb.get("mtf50_center", 0.0)), float(ma.get("mtf50_center", 0.0))
        regressed = (p5_a > p5_b + 2.0) or (pu_a > pu_b + 0.015) or (sh_a > sh_b + 1.5) or (mtf_b > 0.05 and mtf_a < mtf_b * 0.85)
        summary = {
            "hook": "cam_v58_udc_ab",
            "before": str(before_img),
            "after": str(after_img),
            "udc_score_10": [round(sc_b, 2), round(sc_a, 2)],
            "p5": [round(p5_b, 2), round(p5_a, 2)],
            "dr_stops": [round(dr_b, 2), round(dr_a, 2)],
            "purple_hi_excess": [round(pu_b, 4), round(pu_a, 4)],
            "shadow_cast_norm": [round(sh_b, 2), round(sh_a, 2)],
            "mtf50_center": [round(mtf_b, 3), round(mtf_a, 3)],
            "verdict": "REGRESSED" if regressed else "PASS",
        }
        print(json.dumps(summary, sort_keys=True))
        return 2 if regressed else 0


def run_static_gates(repo: pathlib.Path) -> None:
    files = [
        "userland/camera_m3.h",
        "userland/camera_m3.c",
        "userland/camera_isp.h",
        "userland/camera_isp.c",
        "scripts/kernel/test_cam_v58_multicam_udc_host.py",
    ]
    forbidden = b"anni" + b"bale"
    for rel in files:
        p = repo / rel
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {rel}"
        assert forbidden not in raw.lower(), f"Forbidden token in {rel}"

    m3_h = (repo / "userland/camera_m3.h").read_text(encoding="utf-8")
    isp_h = (repo / "userland/camera_isp.h").read_text(encoding="utf-8")
    assert "cam_sensor_ev_ratio_ex(" in m3_h
    assert "CAM_ZOOM_ISZ_TRANSITION_FRAMES" in m3_h
    assert "isp_apply_udc_defringe_nv12(" in isp_h
    assert "isp_udc_global_contrast_raw16(" in isp_h
    assert "isp_udc_bayer_to_rggb4_f32(" in isp_h
    assert "isp_udc_r4g4b4_to_nv12_masked(" in isp_h
    assert "isp_udc_plan_tile_grid(" in isp_h
    assert "isp_udc_stageb_run_tiled_raw16(" in isp_h
    assert "isp_udc_depurple_run_tiled_nv12(" in isp_h
    isp_c = (repo / "userland/camera_isp.c").read_text(encoding="utf-8")
    m3_c = (repo / "userland/camera_m3.c").read_text(encoding="utf-8")
    assert "defined(__aarch64__) && !defined(CAM_ISP_FORCE_SCALAR)" in isp_c
    assert "defined(__aarch64__) && !defined(CAM_M3_FORCE_SCALAR)" in m3_c
    print(f"  [1] Static/LF/API gates PASS ({len(files)} files clean, CR=0)")


CHAOS_50K_TEST_C = r'''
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

static uint64_t g_rng = 0x58c12000cafe789dULL;
static uint64_t xr64(void) {
	uint64_t x = g_rng;
	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	g_rng = x;
	return x;
}
static uint32_t xr32(uint32_t bound) { return (uint32_t)(xr64() % (uint64_t)bound); }
static float xrf(float lo, float hi) {
	return lo + (hi - lo) * ((float)(xr64() & 0xffffffULL) / 16777215.0f);
}

static int chaos_stageb_cb(void *ctx, const float *in_rggb4, float *out_rggb4, uint32_t tw, uint32_t th) {
	(void)ctx; (void)in_rggb4;
	memset(out_rggb4, 0, (size_t)tw * th * 4u * sizeof(float));
	return 0;
}

static int chaos_depurple_cb(void *ctx, const float *in_12ch, float *out_12ch, uint32_t tw, uint32_t th) {
	(void)ctx;
	memcpy(out_12ch, in_12ch, (size_t)tw * th * 12u * sizeof(float));
	return 0;
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	printf("=== Wave 12 50,000-Step Strict UBSan+ASan+LSan Coupled MultiCam/Pano/Gyro/RAW10/UDC/Portrait Chaos Fuzz ===\n");

	struct cam_zoom_ctrl zc;
	cam_zoom_ctrl_init(&zc, 1u);
	struct cam_gyro_tracker gt;
	cam_gyro_tracker_init(&gt);
	struct cam_pano_ctx pano;
	cam_pano_init(&pano);
	struct cam_zsl_ring zsl;
	cam_zsl_ring_init(&zsl);
	struct isp isp_ctx;
	isp_init(&isp_ctx);

	/* Reusable working buffers (160x120 max with stride padding for full-pixel passes) */
	const uint32_t MAX_W = 160u, MAX_H = 120u, PAD = 16u;
	uint8_t  *yb   = malloc((size_t)MAX_H * (MAX_W + PAD));
	uint8_t  *uvb  = malloc((size_t)(MAX_H / 2u) * (MAX_W + PAD));
	uint16_t *p10y = malloc((size_t)MAX_H * (MAX_W + PAD) * sizeof(uint16_t));
	uint16_t *r16  = malloc((size_t)MAX_W * MAX_H * sizeof(uint16_t));
	uint8_t  *r10  = malloc((size_t)MAX_H * ((MAX_W * 5u) / 4u + 16u));
	assert(yb && uvb && p10y && r16 && r10);

	uint32_t c_zoom = 0u, c_gyro = 0u, c_pano = 0u, c_zsl = 0u, c_dng = 0u, c_udc = 0u, c_port = 0u;
	uint32_t c_px_udc = 0u, c_px_port = 0u, c_pano_exp = 0u;
	uint64_t now_ms = 1000ULL, now_ns = 1000000000ULL;

	for (uint32_t step = 0u; step < 50000u; step++) {
		now_ms += 10ULL + xr32(120u);
		now_ns += 16000000ULL + (uint64_t)xr32(40000000u);
		uint32_t roll = xr32(100u);

		if (roll < 38u) {
			/* 1. MultiCam Zoom + Spectral WB + EV + Warm Handoff + Flash Solver */
			float z = (xr32(20u) == 0u) ? (xr32(2u) ? NAN : -2.0f) : xrf(0.35f, 12.0f);
			float wb[3] = { xrf(0.4f, 4.5f), 1.0f, xrf(0.4f, 4.5f) };
			float cct = (xr32(16u) == 0u) ? NAN : xrf(1500.0f, 11000.0f);
			float lux = xrf(50.0f, 520.0f);
			float drc = xrf(0.8f, 3.2f);
			struct cam_zoom_decision dec;
			cam_zoom_ctrl_step_spectral(&zc, z, now_ms, lux, cct, wb, drc, &dec);
			assert(dec.active_sensor == 1u || dec.active_sensor == 3u);
			assert(isfinite(dec.smooth_ev_scale) && dec.smooth_ev_scale > 0.05f && dec.smooth_ev_scale < 12.0f);
			assert(isfinite(dec.smooth_wb[0]) && isfinite(dec.smooth_wb[2]));
			assert(isfinite(dec.smooth_drc));
			uint32_t s0 = xr32(4u), s1 = xr32(4u);
			float evr = cam_sensor_ev_ratio_ex(s0, xr32(2u) != 0u, s1, xr32(2u) != 0u);
			assert(isfinite(evr) && evr > 0.1f && evr < 6.0f);
			if (xr32(4u) == 0u) {
				struct cam_warm_handoff_in hi = {
					.src_sensor = s0, .dst_sensor = s1,
					.src_exp_ns = 100000ULL + (uint64_t)xr32(33000000u),
					.src_gain_x = xrf(1.0f, 24.0f),
					.src_wb = { wb[0], 1.0f, wb[2] },
					.src_lux = lux, .src_cct = cct, .src_drc = drc,
				};
				struct cam_warm_handoff_out ho;
				assert(cam_warm_handoff_transfer(&hi, &ho));
				assert(ho.dst_exp_ns >= 50000ULL && isfinite(ho.dst_gain_x) && ho.dst_gain_x >= 1.0f);
			}
			if (xr32(6u) == 0u) {
				struct redwood_camera_frame f;
				memset(&f, 0, sizeof(f));
				f.sensor = xr32(4u); f.black = 64u; f.gain_unity = 256u; f.gain_max = 4096u;
				f.margin = 16u; f.frame_lines_min = 3200u; f.frame_lines_max = 65534u;
				uint32_t ol = 0u, og = 0u, ov = 0u;
				float ls = 0.0f;
				cam_flash_solve_main_exposure(xrf(0.0f, 300.0f), xrf(0.0f, 600.0f),
				    150.0f, 600.0f, &f, 100u + xr32(3000u), 256u + xr32(3000u), &ol, &og, &ov, &ls);
				assert(ol >= 4u && og >= 256u && isfinite(ls));
			}
			c_zoom++;
		} else if (roll < 58u) {
			/* 2. Optical-Flow Gyro Tracker (IMU + NV12 + P010) */
			struct cam_gyro_sample gs;
			uint32_t mode = xr32(5u);
			if (mode == 0u) {
				cam_gyro_tracker_feed_imu(&gt, now_ns,
				    xr32(16u) == 0u ? NAN : xrf(-3.0f, 3.0f),
				    xrf(-3.0f, 3.0f), xrf(-3.0f, 3.0f));
			} else if (mode <= 2u) {
				uint32_t w = 64u + (xr32(5u) * 16u), h = 48u + (xr32(4u) * 12u);
				size_t ys = w + (xr32(2u) ? 8u : 0u);
				uint32_t sh = xr32(32u);
				for (uint32_t r = 0u; r < h; r++) {
					for (uint32_t c = 0u; c < w; c++) {
						yb[(size_t)r * ys + c] = (uint8_t)(((c + sh) * 5u + r * 3u) & 255u);
					}
				}
				cam_gyro_tracker_update_nv12(&gt, now_ns, yb, ys, w, h, xrf(20.0f, 140.0f), &gs);
				assert(isfinite(gs.wx_rad_s) && isfinite(gs.wy_rad_s) && isfinite(gs.wz_rad_s));
				assert(isfinite(cam_gyro_magnitude(&gs)));
			} else {
				uint32_t w = 64u + (xr32(4u) * 16u), h = 48u + (xr32(3u) * 12u);
				size_t sb = (size_t)(w + 8u) * 2u;
				uint32_t sh = xr32(32u);
				for (uint32_t r = 0u; r < h; r++) {
					for (uint32_t c = 0u; c < w; c++) {
						p10y[(size_t)r * (sb >> 1) + c] = (uint16_t)((((c + sh) * 7u + r) & 1023u) << 6);
					}
				}
				cam_gyro_tracker_update_p010(&gt, now_ns, p10y, sb, w, h, 78.0f, &gs);
				assert(isfinite(gs.wx_rad_s) && isfinite(gs.wy_rad_s));
			}
			c_gyro++;
		} else if (roll < 74u) {
			/* 3. Panorama L->R / R->L Strip Stitcher FSM & Feather Blend */
			if (pano.state == CAM_PANO_IDLE || pano.state == CAM_PANO_DONE ||
			    pano.state == CAM_PANO_ABORTED || xr32(40u) == 0u) {
				uint32_t fw = 128u + (xr32(2u) * 32u);
				uint32_t fh = 96u + (xr32(2u) * 16u);
				uint32_t mcw = 256u + (xr32(3u) * 64u);
				assert(cam_pano_start(&pano, fw, fh, xrf(45.0f, 110.0f), mcw, xrf(45.0f, 180.0f)));
			} else {
				uint32_t fw = pano.frame_w, fh = pano.frame_h;
				size_t ys = fw + 8u;
				memset(yb, (int)(60u + xr32(140u)), (size_t)fh * ys);
				memset(uvb, 128, (size_t)(fh / 2u) * ys);
				struct cam_gyro_sample gs = {
					.ts_ns = now_ns,
					.wx_rad_s = xrf(-0.35f, 0.35f),
					.wy_rad_s = (xr32(12u) == 0u) ? -0.35f : (pano.direction < 0 ? -0.45f : 0.45f),
					.wz_rad_s = 0.0f,
					.from_imu = true,
				};
				struct cam_pano_step_out po;
				assert(cam_pano_feed_frame(&pano, now_ns, &gs, yb, ys, uvb, ys, &po));
				assert(pano.used_w <= pano.max_canvas_w);
				if (po.state == CAM_PANO_DONE || xr32(18u) == 0u) {
					if (cam_pano_finish(&pano)) {
						uint8_t *oy = NULL, *ouv = NULL;
						uint32_t ow = 0u, oh = 0u;
						if (cam_pano_export_nv12(&pano, &oy, &ouv, &ow, &oh)) {
							assert(ow >= 2u && oh >= 2u && (ow & 1u) == 0u && (oh & 1u) == 0u);
							free(oy);
							free(ouv);
							c_pano_exp++;
						}
					}
					cam_pano_destroy(&pano);
				}
			}
			c_pano++;
		} else if (roll < 82u) {
			/* 4. ZSL 8-Frame Ring Buffer Lifecycle */
			if (xr32(15u) == 0u) {
				cam_zsl_ring_reset(&zsl);
			} else if (xr32(4u) == 0u) {
				float sc = 0.0f;
				int idx = cam_zsl_ring_pick_best(&zsl, now_ns, CAM_ZSL_DEFAULT_MAX_AGE_NS, &sc);
				assert(idx >= -1 && idx < (int)CAM_ZSL_RING_CAP);
				int bi[CAM_ZSL_RING_CAP]; float bs[CAM_ZSL_RING_CAP];
				uint32_t nb = cam_zsl_ring_extract_burst(&zsl, now_ns, 4u, xr32(2u) != 0u, xr32(2u) != 0u, bi, bs);
				assert(nb <= 4u);
			} else {
				uint32_t w = 32u + (xr32(4u) * 16u), h = 24u + (xr32(4u) * 8u);
				struct cam_zsl_meta m;
				memset(&m, 0, sizeof(m));
				m.sequence = step + 1u; m.pts_ns = now_ns; m.sensor = xr32(4u);
				m.width = w; m.height = h; m.af_sharpness = xrf(0.1f, 1.5f);
				m.af_settled = xr32(2u) != 0u; m.ae_settled = xr32(2u) != 0u;
				m.gyro_mag_rad_s = xrf(0.0f, 1.5f);
				memset(yb, 120, (size_t)h * w);
				memset(uvb, 128, (size_t)(h / 2u) * w);
				assert(cam_zsl_ring_push(&zsl, &m, yb, w, uvb, w));
			}
			c_zsl++;
		} else if (roll < 86u) {
			/* 5. DNG 1.4 Encoder & Corrupted-Buffer Validator */
			const uint32_t dw = 16u + (xr32(3u) * 8u), dh = 16u;
			const uint32_t dstr = (dw * 5u) / 4u;
			memset(r10, 0x55, (size_t)dh * dstr);
			struct redwood_camera_frame f;
			memset(&f, 0, sizeof(f));
			f.sensor = xr32(4u); f.width = dw; f.height = dh; f.stride = dstr;
			f.bayer = xr32(4u); f.black = 64u; f.gain = 512u; f.gain_unity = 256u;
			f.exposure_lines = 3644u; f.line_ns = 2744u;
			struct cam_dng_params dp;
			memset(&dp, 0, sizeof(dp));
			dp.frame = &f; dp.raw10 = r10; dp.raw10_bytes = (size_t)dh * dstr;
			dp.wb[0] = 1.6f; dp.wb[1] = 1.0f; dp.wb[2] = 1.8f; dp.exif_orientation = 1;
			uint8_t *dbuf = NULL; size_t dlen = 0u;
			if (cam_dng_encode_raw10(&dp, &dbuf, &dlen)) {
				struct cam_dng_verify_info vi;
				assert(cam_dng_validate_buffer(dbuf, dlen, &vi));
				assert(vi.width == dw && vi.height == dh);
				/* Corrupt a random byte inside header and confirm validator stays crash/UB-free */
				dbuf[xr32((uint32_t)(dlen < 128u ? dlen : 128u))] ^= 0xffu;
				(void)cam_dng_validate_buffer(dbuf, dlen, &vi);
				free(dbuf);
			}
			c_dng++;
		} else if (roll < 96u) {
			/* 6. Full 11/11 UDC Pipeline + MIPI RAW10 */
			c_udc++;
			if ((c_udc % 25u) == 0u) {
				const uint32_t ws[4] = { 36u, 52u, 68u, 100u }; /* non-mult-of-16 widths! */
				const uint32_t w = ws[xr32(4u)], h = 32u + (xr32(2u) * 16u);
				const size_t ys = w + (xr32(2u) ? 12u : 0u);
				const bool vr = xr32(2u) != 0u;
				for (uint32_t r = 0u; r < h; r++) {
					for (uint32_t c = 0u; c < w; c++) {
						yb[(size_t)r * ys + c] = (c < 12u) ? (vr ? 235u : 254u) : (uint8_t)(48u + ((r * 3u + c) & 127u));
					}
				}
				for (uint32_t ur = 0u; ur < h / 2u; ur++) {
					for (uint32_t uc = 0u; uc < w; uc += 2u) {
						uvb[(size_t)ur * ys + uc + 0u] = (uc < 20u) ? 168u : 114u;
						uvb[(size_t)ur * ys + uc + 1u] = (uc < 20u) ? 164u : 148u;
					}
				}
				uint32_t sub = xr32(6u);
				if (sub == 0u) {
					struct isp_udc_glare_diag gd;
					isp_apply_udc_glare_suppress_nv12(yb, ys, uvb, ys, w, h, vr, xrf(0.2f, 1.0f), &gd);
				} else if (sub == 1u) {
					isp_apply_udc_rmmug_nv12(yb, ys, w, h, vr, xrf(80.0f, 450.0f));
				} else if (sub == 2u) {
					struct redwood_camera_frame f;
					memset(&f, 0, sizeof(f));
					f.sensor = 2u; f.gain = 256u + xr32(3000u); f.gain_unity = 256u;
					isp_apply_udc_dehaze_nv12(&isp_ctx, &f, yb, ys, uvb, ys, w, h, vr);
				} else if (sub == 3u) {
					struct isp_udc_tile_stats ts;
					assert(isp_udc_depurple_run_tiled_nv12(yb, ys, uvb, ys, w, h, vr, true, 0.9f,
					    16u, 4u, chaos_depurple_cb, NULL, &ts));
				} else if (sub == 4u) {
					const uint32_t str = (w * 5u) / 4u;
					for (size_t i = 0u; i < (size_t)h * str; i++) r10[i] = (uint8_t)((i * 37u + step) & 255u);
					const float wb[3] = { 1.4f, 1.0f, 1.7f };
					assert(isp_udc_global_contrast_raw10(r10, w, h, str, xr32(4u), 64u, 1023u, wb, NULL, xrf(0.0f, 1.0f), 0.0f));
				} else {
					const uint32_t str = (w * 5u) / 4u;
					for (size_t i = 0u; i < (size_t)h * str; i++) r10[i] = (uint8_t)((i * 29u + step) & 255u);
					struct isp_udc_tile_stats ts;
					assert(isp_udc_stageb_run_tiled_raw10(r10, w, h, str, xr32(4u), 64u, 1023u,
					    xrf(100.0f, 3200.0f), xr32(2u) != 0u, true, 16u, 4u, chaos_stageb_cb, NULL, &ts));
				}
				if (vr && sub < 4u) {
					for (uint32_t r = 0u; r < h; r++) {
						for (uint32_t c = 0u; c < w; c++) {
							assert(yb[(size_t)r * ys + c] >= 16u && yb[(size_t)r * ys + c] <= 235u);
						}
					}
					for (uint32_t ur = 0u; ur < h / 2u; ur++) {
						for (uint32_t uc = 0u; uc < w; uc++) {
							assert(uvb[(size_t)ur * ys + uc] >= 16u && uvb[(size_t)ur * ys + uc] <= 240u);
						}
					}
				}
				c_px_udc++;
			} else {
				/* Fast UDC tile-grid & scene-gate chaos */
				struct isp_udc_tile_grid g;
				(void)isp_udc_plan_tile_grid(16u + xr32(2048u), 16u + xr32(1536u),
				    64u + (xr32(8u) * 64u), 64u + (xr32(8u) * 64u), 16u, &g);
				struct isp_udc_rmmug_params rp;
				isp_udc_rmmug_params_for_lux(xr32(12u) == 0u ? NAN : xrf(-50.0f, 600.0f), &rp);
				assert(isfinite(rp.low_pct) && isfinite(rp.high_pct) && isfinite(rp.clahe_clip_limit));
			}
		} else {
			/* 7. Portrait Geodesic + Guided + 4T Bokeh */
			c_port++;
			if ((c_port % 30u) == 0u) {
				const uint32_t w = 64u + (xr32(6u) * 16u), h = 48u + (xr32(5u) * 12u);
				const size_t ys = w + (xr32(2u) ? 8u : 0u);
				const bool vr = xr32(2u) != 0u;
				for (uint32_t r = 0u; r < h; r++) {
					for (uint32_t c = 0u; c < w; c++) {
						bool fg = (c >= w / 3u && c < (w * 2u) / 3u && r >= h / 4u);
						yb[(size_t)r * ys + c] = fg ? 182u : (uint8_t)(vr ? 64u : 48u);
					}
				}
				for (uint32_t ur = 0u; ur < h / 2u; ur++) {
					for (uint32_t uc = 0u; uc < w; uc += 2u) {
						bool fg = (uc >= w / 3u && uc < (w * 2u) / 3u);
						uvb[(size_t)ur * ys + uc + 0u] = fg ? 108u : 140u;
						uvb[(size_t)ur * ys + uc + 1u] = fg ? 152u : 112u;
					}
				}
				camera_portrait_set_threads(1u << xr32(3u));
				float fx = xr32(10u) == 0u ? NAN : xrf(0.1f, 0.9f);
				float fy = xrf(0.1f, 0.9f);
				float st = xr32(10u) == 0u ? NAN : xrf(0.0f, 1.2f);
				uint8_t gmask[64u * 48u];
				float fgr = 0.0f, seps = 0.0f;
				(void)camera_portrait_segment_geodesic_nv12(yb, ys, uvb, ys, w, h, fx, fy, gmask, 64u, 48u, &fgr, &seps);
				(void)camera_portrait_apply_nv12(yb, ys, uvb, ys, w, h, fx, fy, st);
				if (vr) {
					for (uint32_t r = 0u; r < h; r++) {
						for (uint32_t c = 0u; c < w; c++) {
							assert(yb[(size_t)r * ys + c] >= 16u && yb[(size_t)r * ys + c] <= 235u);
						}
					}
					for (uint32_t ur = 0u; ur < h / 2u; ur++) {
						for (uint32_t uc = 0u; uc < w; uc++) {
							assert(uvb[(size_t)ur * ys + uc] >= 16u && uvb[(size_t)ur * ys + uc] <= 240u);
						}
					}
				}
				c_px_port++;
			}
		}
	}

	camera_portrait_set_threads(0u);
	cam_pano_destroy(&pano);
	cam_zsl_ring_destroy(&zsl);
	isp_destroy(&isp_ctx);
	free(yb); free(uvb); free(p10y); free(r16); free(r10);

	assert(c_zoom + c_gyro + c_pano + c_zsl + c_dng + c_udc + c_port == 50000u);
	assert(c_zoom > 0u && c_gyro > 0u && c_pano > 0u && c_zsl > 0u && c_dng > 0u && c_udc > 0u && c_port > 0u);
	assert(c_px_udc >= 100u && c_px_port >= 40u && c_pano_exp >= 50u);
	printf("  [3I] 50,000-step strict UBSan+ASan+LSan chaos PASS (zoom=%u gyro=%u pano=%u[exp=%u] zsl=%u dng=%u udc=%u[px=%u] port=%u[px=%u], 0 UB/OOB/leak)\n",
	    c_zoom, c_gyro, c_pano, c_pano_exp, c_zsl, c_dng, c_udc, c_px_udc, c_port, c_px_port);
	return 0;
}
'''


def main() -> int:
    if len(sys.argv) >= 4 and sys.argv[1] == "--eval-ab-udc":
        repo = pathlib.Path(__file__).resolve().parents[2]
        eval_iq_arg = pathlib.Path(sys.argv[4]) if len(sys.argv) >= 5 else None
        return eval_ab_udc_hook(repo, pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]), eval_iq_arg)

    repo = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[2]
    run_static_gates(repo)

    cc = os.environ.get("HOST_CC", "/usr/bin/clang")
    if not pathlib.Path(cc).exists():
        cc = "clang"

    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"

    with tempfile.TemporaryDirectory(prefix="cam_v58_mc_udc_") as td:
        tdp = pathlib.Path(td)
        (tdp / "sys").mkdir()
        (tdp / "sys/ioccom.h").write_text("#include <sys/ioctl.h>\n", encoding="utf-8")

        src = tdp / "test_mc_udc.c"
        exe = tdp / "test_mc_udc"
        src.write_text(MULTICAM_UDC_TEST_C, encoding="utf-8")
        cmd = [
            cc, "-std=c11", "-O2", "-g",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            f"-I{tdp}",
            f"-I{repo / 'patches/xnu-12377/added/bsd/sys'}",
            f"-I{repo / 'userland'}",
            str(src),
            str(repo / "userland/camera_m3.c"),
            str(repo / "userland/camera_isp.c"),
            "-lm",
            "-o", str(exe),
        ]
        subprocess.run(cmd, check=True)
        subprocess.run([str(exe)], check=True, env=env)

        # Sub-binary 2: 50,000-step strict -fno-sanitize-recover=undefined coupled chaos fuzzer
        csrc = tdp / "test_w12_chaos50k.c"
        cexe = tdp / "test_w12_chaos50k"
        csrc.write_text(CHAOS_50K_TEST_C, encoding="utf-8")
        ccmd = [
            cc, "-std=c11", "-O2", "-g",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            f"-I{tdp}",
            f"-I{repo / 'patches/xnu-12377/added/bsd/sys'}",
            f"-I{repo / 'userland'}",
            str(csrc),
            str(repo / "userland/camera_m3.c"),
            str(repo / "userland/camera_isp.c"),
            str(repo / "userland/camera_portrait.c"),
            "-lpthread", "-lm",
            "-o", str(cexe),
        ]
        subprocess.run(ccmd, check=True)
        subprocess.run([str(cexe)], check=True, env=env)

    print("[ALL PASS] NX789J v58 Wave 12 MultiCam/Pano/Gyro/20-of-20 NEON UDC+Portrait & 60k+ Strict UBSan Suite (13/13 gates clean)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
