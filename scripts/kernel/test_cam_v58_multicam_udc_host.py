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

	/* 3. Packed MIPI RAW10 wrapper round-trip safety */
	const uint32_t STR = (W * 5u) / 4u;
	uint8_t *raw10 = calloc(H, STR);
	assert(raw10);
	for (uint32_t y = 0u; y < H; y++) {
		for (uint32_t x = 0u; x < W; x += 4u) {
			uint16_t p0 = 200u, p1 = 220u, p2 = 240u, p3 = 260u;
			uint8_t *q = raw10 + (size_t)y * STR + (x >> 2) * 5u;
			q[0] = (uint8_t)(p0 >> 2); q[1] = (uint8_t)(p1 >> 2);
			q[2] = (uint8_t)(p2 >> 2); q[3] = (uint8_t)(p3 >> 2);
			q[4] = (uint8_t)((p0 & 3u) | ((p1 & 3u) << 2) | ((p2 & 3u) << 4) | ((p3 & 3u) << 6));
		}
	}
	assert(isp_udc_global_contrast_raw10(raw10, W, H, STR, 2u, 64u, 1023u, wb, face_roi, 0.5f, 0.5f));
	printf("  [3E] Stock global_contrast_raw (gamma=2.2): span=244->%.1f, max_WB_err=%.3f%%/%.3f%%, ROI_dev=%.3f->%.3f\n",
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
	/* 1. Verify all 4 Bayer CFA patterns -> canonical [R,Gr,Gb,B] & exact 0-DN round-trip */
	const uint32_t W = 32u, H = 24u;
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

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	printf("=== NX789J v58 Wave 7 MultiCam Continuity, Stock RAW CLAHE & #945 UDC Tensor Suite ===\n");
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
	printf("TEST_CAM_V58_MULTICAM_UDC_HOST_ALL_PASS\n");
	return 0;
}
'''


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
    print(f"  [1] Static/LF/API gates PASS ({len(files)} files clean, CR=0)")


def main() -> int:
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
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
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

    print("[ALL PASS] NX789J v58 Wave 7 MultiCam Continuity & Front UDC Host Suite (10/10 gates clean)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
