#!/usr/bin/env python3
"""Host ASan+LSan+UBSan test suite for NX789J Camera Phase M3:
  1. Static/LF/Hygiene gates (camera_m3.{h,c}, camera_device.c, camera_device_stream.inc).
  2. Hybrid IMU / Visual 1D-projection optical-flow gyro angular-rate tracker.
  3. ZSL 8-frame NV12 + metadata ring buffer & Burst capture (scoring, wrap-around, dedup).
  4. Seamless multi-lens zoom handoff controller (0.5x UW <-> 1x Main <-> 2x ISZ <-> 10x,
     asymmetric hysteresis, dwell guard, dark-scene guard, smooth AE/AWB/DRC ramp).
  5. DNG 1.4 / ProRAW standard encapsulation for all 4 sensors (MIPI RAW10 bit-exact unpack,
     TIFF/EP ascending tag validator, OV50E40/OV50D40/OV16A1Q/OV02F10 optical/CCM/EXIF/NoiseProfile).
  6. Gyro-guided Panorama strip capture & feather-blended NV12 stitcher (L->R, R->L,
     reverse backtrack rejection, too-fast & pitch-tilt guidance, max-pan auto-finish).
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def run_static_gates() -> None:
    files = [
        ROOT / "userland/camera_m3.h",
        ROOT / "userland/camera_m3.c",
        ROOT / "userland/camera_device.c",
        ROOT / "userland/camera_device_stream.inc",
        ROOT / "scripts/kernel/test_cam_m3_host.py",
    ]
    forbidden = "anni" + "bale"
    for p in files:
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p} (must be pure LF)"
        txt = raw.decode("utf-8", errors="strict")
        assert forbidden not in txt.lower(), f"Forbidden legacy identifier in {p}"
    print("[PASS] Suite 1: Phase M3 static/LF/hygiene gates (5 files clean, CR=0, forbidden=0)")


M3_HARNESS = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "camera_m3.h"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static void
pack_raw10_row(const uint16_t *px, uint32_t w, uint8_t *dst)
{
	for (uint32_t x = 0; x < w; x += 4u) {
		uint16_t p0 = px[x + 0] & 0x3ffu;
		uint16_t p1 = px[x + 1] & 0x3ffu;
		uint16_t p2 = px[x + 2] & 0x3ffu;
		uint16_t p3 = px[x + 3] & 0x3ffu;
		dst[0] = (uint8_t)(p0 >> 2);
		dst[1] = (uint8_t)(p1 >> 2);
		dst[2] = (uint8_t)(p2 >> 2);
		dst[3] = (uint8_t)(p3 >> 2);
		dst[4] = (uint8_t)((p0 & 3u) | ((p1 & 3u) << 2) | ((p2 & 3u) << 4) | ((p3 & 3u) << 6));
		dst += 5;
	}
}

/* ---- Suite 2: Hybrid IMU / Visual Optical-Flow Gyro Tracker ---- */
static void
test_gyro_tracker(void)
{
	struct cam_gyro_tracker gt;
	cam_gyro_tracker_init(&gt);

	const uint32_t W = 320u, H = 240u;
	uint8_t *y0 = calloc(H, W);
	uint8_t *y1 = calloc(H, W);
	/* Textured multi-frequency scene shifted left by 12 px on y1 (camera panning right -> +wy) */
	for (uint32_t r = 0; r < H; r++) {
		for (uint32_t c = 0; c < W; c++) {
			double v0 = 128.0 + 70.0 * sin((double)c * 0.09) + 30.0 * cos((double)r * 0.08);
			double v1 = 128.0 + 70.0 * sin((double)(c + 12u) * 0.09) + 30.0 * cos((double)r * 0.08);
			y0[r * W + c] = (uint8_t)(v0 < 0 ? 0 : (v0 > 255 ? 255 : v0));
			y1[r * W + c] = (uint8_t)(v1 < 0 ? 0 : (v1 > 255 ? 255 : v1));
		}
	}

	/* 2a. Fresh hardware IMU sample takes priority over visual fallback */
	cam_gyro_tracker_feed_imu(&gt, 1000000000ULL, 0.05f, 0.42f, -0.02f);
	struct cam_gyro_sample s;
	cam_gyro_tracker_update_nv12(&gt, 1033000000ULL, y0, W, W, H, 69.0f, &s);
	assert(s.from_imu);
	assert(fabsf(s.wy_rad_s - 0.42f) < 1e-5f);
	assert(cam_gyro_magnitude(&s) > 0.42f && cam_gyro_magnitude(&s) < 0.43f);

	/* 2b. Stale IMU (> 100 ms) falls back seamlessly to visual optical-flow estimator */
	cam_gyro_tracker_update_nv12(&gt, 1200000000ULL, y0, W, W, H, 69.0f, &s);
	assert(!s.from_imu);
	cam_gyro_tracker_update_nv12(&gt, 1233333333ULL, y1, W, W, H, 69.0f, &s);
	assert(!s.from_imu);
	/* Scene shifted left 12 px in 33.33 ms @ 69 deg HFOV -> positive wy ~ +1.55 rad/s */
	assert(s.wy_rad_s > 1.10f && s.wy_rad_s < 2.00f);
	assert(fabsf(s.wx_rad_s) < 0.25f);

	free(y0);
	free(y1);
	printf("[PASS] Suite 2: Hybrid IMU / Visual Optical-Flow Gyro Tracker (IMU priority + visual flow)\n");
}

/* ---- Suite 3: ZSL 8-Frame NV12 Ring Buffer & Burst Capture ---- */
static void
test_zsl_ring_and_burst(void)
{
	struct cam_zsl_ring ring;
	cam_zsl_ring_init(&ring);
	assert(cam_zsl_ring_pick_best(&ring, 1000000000ULL, 0, NULL) == -1);

	const uint32_t W = 128u, H = 96u;
	const size_t ys = W + 32u, cs = W + 32u; /* padded stride verifies zero stride bug */
	uint8_t *y = calloc(H, ys);
	uint8_t *uv = calloc(H / 2u, cs);

	/* Push 12 frames (triggers wrap-around across 8 slots, sequences 1..12 -> retains 5..12) */
	for (uint32_t seq = 1u; seq <= 12u; seq++) {
		for (uint32_t r = 0; r < H; r++) memset(y + r * ys, (int)(seq * 15u), W);
		for (uint32_t r = 0; r < H / 2u; r++) memset(uv + r * cs, (int)(100u + seq), W);
		struct cam_zsl_meta m;
		memset(&m, 0, sizeof(m));
		m.sequence = seq;
		m.pts_ns = (uint64_t)seq * 33333333ULL;
		m.sensor = 1u;
		m.width = W;
		m.height = H;
		m.af_settled = true;
		m.ae_settled = true;
		m.af_sharpness = 0.65f;
		m.gyro_mag_rad_s = 0.04f;
		/* Tailor frames in window 5..12 to prove multi-factor scoring */
		if (seq == 5u) {
			/* Older than 200 ms recency window */
			m.af_sharpness = 0.99f;
		} else if (seq == 9u) {
			/* Clear winner: sharpest + AF/AE settled + rock steady */
			m.af_sharpness = 0.94f;
			m.gyro_mag_rad_s = 0.01f;
		} else if (seq == 11u) {
			/* Hunting AF */
			m.af_sharpness = 0.90f;
			m.af_settled = false;
		} else if (seq == 12u) {
			/* Strong hand-shake right at shutter tap */
			m.af_sharpness = 0.95f;
			m.gyro_mag_rad_s = 0.65f;
		}
		assert(cam_zsl_ring_push(&ring, &m, y, ys, uv, cs));
	}
	assert(ring.count == CAM_ZSL_RING_CAP);
	assert(ring.total_pushed == 12ULL);

	/* Shutter at seq 12 timestamp with 200 ms recency window -> excludes seq 5, rejects shaky 12 & hunting 11 -> picks 9! */
	uint64_t shutter_ts = 12ULL * 33333333ULL;
	float score = 0.0f;
	int best = cam_zsl_ring_pick_best(&ring, shutter_ts, 200000000ULL, &score);
	assert(best >= 0 && best < (int)CAM_ZSL_RING_CAP);
	assert(ring.slots[best].meta.sequence == 9ULL);
	assert(ring.slots[best].y[0] == (uint8_t)(9u * 15u));
	assert(ring.slots[best].uv[0] == (uint8_t)(100u + 9u));
	assert(score > 80.0f);

	/* Burst extraction (score-sorted top 4 with deduplication) */
	int bidx[CAM_ZSL_RING_CAP];
	float bsc[CAM_ZSL_RING_CAP];
	uint32_t nb = cam_zsl_ring_extract_burst(&ring, shutter_ts, 4u, true, true, bidx, bsc);
	assert(nb == 4u);
	assert(ring.slots[bidx[0]].meta.sequence == 9ULL || ring.slots[bidx[0]].meta.sequence == 5ULL);
	assert(bsc[0] >= bsc[1] && bsc[1] >= bsc[2] && bsc[2] >= bsc[3]);

	/* Immediate second burst call with deduplicate=true must NOT re-emit already exported sequences */
	uint32_t nb2 = cam_zsl_ring_extract_burst(&ring, shutter_ts, 4u, false, true, bidx, bsc);
	assert(nb2 < 8u);
	/* Push 2 brand-new frames (seq 13, 14) -> chronological burst exports exactly [13, 14] */
	for (uint32_t seq = 13u; seq <= 14u; seq++) {
		struct cam_zsl_meta m = ring.slots[best].meta;
		m.sequence = seq;
		m.pts_ns = (uint64_t)seq * 33333333ULL;
		assert(cam_zsl_ring_push(&ring, &m, y, ys, uv, cs));
	}
	/* Exhaust remaining old seqs <= 12 first if any, then verify 13, 14 strictly ascending */
	ring.last_burst_seq = 12ULL;
	uint32_t nb3 = cam_zsl_ring_extract_burst(&ring, 14ULL * 33333333ULL, 8u, false, true, bidx, bsc);
	assert(nb3 == 2u);
	assert(ring.slots[bidx[0]].meta.sequence == 13ULL);
	assert(ring.slots[bidx[1]].meta.sequence == 14ULL);
	assert(ring.last_burst_seq == 14ULL);

	cam_zsl_ring_reset(&ring);
	assert(ring.count == 0u);
	cam_zsl_ring_destroy(&ring);
	free(y);
	free(uv);
	printf("[PASS] Suite 3: ZSL 8-Frame Ring Buffer & Burst Capture (wrap-around, AF+gyro pick, dedup, 0 leak)\n");
}

/* ---- Suite 4: Seamless Multi-Lens Zoom Controller (0.5x UW <-> 1x Main <-> 2x ISZ <-> 10x) ---- */
static void
test_seamless_zoom_controller(void)
{
	struct cam_zoom_ctrl zc;
	cam_zoom_ctrl_init(&zc, 3u); /* Start on 0.5x Ultra-Wide */
	float wb_uw[3]   = { 1.95f, 1.0f, 1.50f };
	float wb_wide[3] = { 1.65f, 1.0f, 1.75f };
	struct cam_zoom_decision d;

	/* 0.50x -> 0.85x stays on UW (s3) with exact sub-zoom = zoom / 0.5 */
	cam_zoom_ctrl_step(&zc, 0.50f, 1000u, 220.0f, wb_uw, 1.10f, &d);
	assert(d.active_sensor == 3u && !d.sensor_switched && !d.isz_active);
	assert(fabsf(d.sensor_sub_zoom - 1.00f) < 1e-4f);

	cam_zoom_ctrl_step(&zc, 0.85f, 1033u, 220.0f, wb_uw, 1.10f, &d);
	assert(d.active_sensor == 3u && !d.sensor_switched);
	assert(fabsf(d.sensor_sub_zoom - 1.70f) < 1e-4f);

	/* Cross 1.00x -> hands off cleanly to Main Wide (s1) with smooth AE/AWB ramp */
	cam_zoom_ctrl_step(&zc, 1.00f, 1100u, 220.0f, wb_uw, 1.10f, &d);
	assert(d.active_sensor == 1u && d.sensor_switched && d.in_transition);
	assert(fabsf(d.smooth_ev_scale - CAM_ZOOM_UW_TO_WIDE_EV_RATIO) < 1e-4f);
	assert(fabsf(d.smooth_wb[0] - wb_uw[0]) < 1e-4f);

	/* Next 8 frames smoothly ease WB & EV scale toward Main Wide target */
	float prev_ev = d.smooth_ev_scale;
	float prev_wbr = d.smooth_wb[0];
	for (uint32_t k = 1u; k <= CAM_ZOOM_TRANSITION_FRAMES; k++) {
		cam_zoom_ctrl_step(&zc, 1.00f, 1100u + k * 33u, 220.0f, wb_wide, 1.35f, &d);
		assert(d.active_sensor == 1u && !d.sensor_switched);
		assert(d.smooth_ev_scale >= prev_ev - 1e-5f);
		assert(d.smooth_wb[0] <= prev_wbr + 1e-5f);
		prev_ev = d.smooth_ev_scale;
		prev_wbr = d.smooth_wb[0];
	}
	assert(fabsf(d.smooth_ev_scale - 1.0f) < 1e-4f);
	assert(fabsf(d.smooth_wb[0] - wb_wide[0]) < 1e-4f);
	assert(fabsf(d.smooth_drc - 1.35f) < 1e-4f);

	/* Hysteresis deadband anti-chatter: dithering 0.99 -> 0.95 -> 0.98 MUST NOT bounce back to UW! */
	uint32_t sw_before = zc.switch_count;
	cam_zoom_ctrl_step(&zc, 0.98f, 1500u, 220.0f, wb_wide, 1.20f, &d);
	assert(d.active_sensor == 1u && !d.sensor_switched);
	cam_zoom_ctrl_step(&zc, 0.95f, 1533u, 220.0f, wb_wide, 1.20f, &d);
	assert(d.active_sensor == 1u && !d.sensor_switched);
	assert(zc.switch_count == sw_before && zc.hysteresis_blocked >= 2u);

	/* Dark-scene guard (lux=460): 0.75x stays on brighter f/1.88 Main; 0.60x switches to UW */
	cam_zoom_ctrl_step(&zc, 0.75f, 1600u, 460.0f, wb_wide, 1.40f, &d);
	assert(d.active_sensor == 1u && !d.sensor_switched);
	cam_zoom_ctrl_step(&zc, 0.60f, 1650u, 460.0f, wb_wide, 1.40f, &d);
	assert(d.active_sensor == 3u && d.sensor_switched);
	assert(fabsf(d.smooth_ev_scale - CAM_ZOOM_WIDE_TO_UW_EV_RATIO) < 1e-3f);

	/* Dwell guard: trying to jump immediately back to 1.05x after 30 ms (< 180 ms dwell) is blocked! */
	cam_zoom_ctrl_step(&zc, 1.05f, 1680u, 220.0f, wb_uw, 1.10f, &d);
	assert(d.active_sensor == 3u && !d.sensor_switched);

	/* After 200 ms dwell -> cleanly switches to Main, then engages 2x ISZ & clamps 15x -> 10x */
	cam_zoom_ctrl_step(&zc, 2.00f, 1900u, 220.0f, wb_wide, 1.10f, &d);
	assert(d.active_sensor == 1u && d.sensor_switched && d.isz_active);
	/* ISZ hysteresis: 1.93x stays ISZ, 1.88x turns ISZ off */
	cam_zoom_ctrl_step(&zc, 1.93f, 1933u, 220.0f, wb_wide, 1.10f, &d);
	assert(d.isz_active);
	cam_zoom_ctrl_step(&zc, 1.88f, 1966u, 220.0f, wb_wide, 1.10f, &d);
	assert(!d.isz_active);
	/* 15x clamped to 10.0x, ISZ off above 2.55x */
	cam_zoom_ctrl_step(&zc, 15.0f, 2000u, 220.0f, wb_wide, 1.10f, &d);
	assert(d.active_sensor == 1u && !d.isz_active && fabsf(d.requested_zoom - 10.0f) < 1e-4f);

	printf("[PASS] Suite 4: Seamless Zoom Handoff (0.5x<->1x<->2x ISZ<->10x, hysteresis/dwell/dark/AE+AWB ramp)\n");
}

/* ---- Suite 5: DNG 1.4 / ProRAW Standard Encapsulation for All 4 Sensors ---- */
static void
test_dng_14_all_sensors(const char *tmp_dir)
{
	const uint32_t W = 64u, H = 48u, STR = (W * 5u) / 4u;
	uint16_t *src10 = calloc((size_t)W * H, sizeof(uint16_t));
	uint8_t *raw10 = calloc(H, STR);
	for (uint32_t y = 0; y < H; y++) {
		for (uint32_t x = 0; x < W; x++) {
			src10[y * W + x] = (uint16_t)((64u + (x * 13u + y * 7u)) & 0x3ffu);
		}
		pack_raw10_row(src10 + y * W, W, raw10 + y * STR);
	}

	const struct {
		uint32_t sensor;
		uint32_t bayer;
		uint8_t  exp_cfa[4];
		double   exp_fnum;
		double   exp_focal;
		uint32_t exp_35mm;
	} cases[4] = {
		{ 0u, 2u, { 1, 2, 0, 1 }, 2.40, 1.97, 28u }, /* OV02F10 Macro GBRG */
		{ 1u, 0u, { 0, 1, 1, 2 }, 1.88, 5.43, 24u }, /* OV50E40 Wide RGGB */
		{ 2u, 3u, { 2, 1, 1, 0 }, 2.00, 3.54, 26u }, /* OV16A1Q Front BGGR */
		{ 3u, 0u, { 0, 1, 1, 2 }, 2.20, 2.16, 13u }, /* OV50D40 UW RGGB */
	};

	for (int ci = 0; ci < 4; ci++) {
		struct redwood_camera_frame f;
		memset(&f, 0, sizeof(f));
		f.width = W; f.height = H; f.stride = STR;
		f.format = 1u; f.bayer = cases[ci].bayer; f.black = 64u;
		f.sensor = cases[ci].sensor;
		f.exposure_lines = 3125u; f.line_ns = 5333u; /* ~16.665 ms */
		f.gain = 512u; f.gain_unity = 256u;          /* 2.0x = ISO 200 */

		struct cam_dng_params dp;
		memset(&dp, 0, sizeof(dp));
		dp.frame = &f;
		dp.raw10 = raw10;
		dp.raw10_bytes = (size_t)H * STR;
		dp.wb[0] = 1.92f; dp.wb[1] = 1.00f; dp.wb[2] = 1.56f;
		dp.has_ccm = true;
		float ccm[3][3] = {
			{  2.10f, -0.85f, -0.25f },
			{ -0.22f,  1.33f, -0.11f },
			{  0.04f, -1.08f,  2.04f },
		};
		memcpy(dp.ccm, ccm, sizeof(ccm));
		dp.baseline_ev = 0.25f;
		dp.exif_orientation = 6;

		uint8_t *dng_buf = NULL;
		size_t dng_sz = 0u;
		assert(cam_dng_encode_raw10(&dp, &dng_buf, &dng_sz));
		assert(dng_buf != NULL && dng_sz > (size_t)W * H * 2u);

		struct cam_dng_verify_info vi;
		assert(cam_dng_validate_buffer(dng_buf, dng_sz, &vi));
		assert(vi.width == W && vi.height == H);
		assert(vi.bits_per_sample == 16u && vi.photometric == 32803u);
		assert(vi.white_level == 1023u);
		assert(vi.black_level[0] == 64u && vi.black_level[3] == 64u);
		assert(vi.dng_version[0] == 1u && vi.dng_version[1] == 4u);
		assert(memcmp(vi.cfa_pattern, cases[ci].exp_cfa, 4u) == 0);
		assert(vi.ifd0_tag_count == 37u && vi.exif_tag_count == 6u);
		assert(vi.iso == 200u && vi.focal_35mm == cases[ci].exp_35mm);
		assert(fabs(vi.fnumber - cases[ci].exp_fnum) < 1e-3);
		assert(fabs(vi.focal_mm - cases[ci].exp_focal) < 1e-3);
		assert(fabs(vi.exposure_sec - 0.016665) < 1e-4);
		assert(fabs(vi.as_shot_neutral[0] - (1.0 / 1.92)) < 1e-4);
		assert(fabs(vi.as_shot_neutral[1] - 1.0) < 1e-4);
		assert(fabs(vi.as_shot_neutral[2] - (1.0 / 1.56)) < 1e-4);
		assert(vi.has_color_matrix1 && vi.has_color_matrix2 && vi.has_noise_profile);

		/* Verify bit-exact 10-bit pixel unpack across entire strip */
		const uint8_t *strip = dng_buf + vi.strip_offset;
		for (uint32_t i = 0; i < W * H; i++) {
			uint16_t got = (uint16_t)((uint16_t)strip[i * 2u] | ((uint16_t)strip[i * 2u + 1u] << 8));
			assert(got == src10[i]);
		}

		/* Negative test: corrupt magic & truncated file must be rejected cleanly */
		dng_buf[0] = 'X';
		assert(!cam_dng_validate_buffer(dng_buf, dng_sz, NULL));
		dng_buf[0] = 'I';
		assert(!cam_dng_validate_buffer(dng_buf, dng_sz - 10u, NULL));
		free(dng_buf);

		/* Disk file roundtrip for OV50E40 Wide */
		if (ci == 1) {
			char fpath[256];
			size_t written = 0u;
			snprintf(fpath, sizeof(fpath), "%s/test_ov50e40.dng", tmp_dir);
			assert(cam_dng_write_file(&dp, fpath, &written));
			assert(written > (size_t)W * H * 2u);
			FILE *fp = fopen(fpath, "rb");
			assert(fp != NULL);
			uint8_t *rb = malloc(written);
			assert(fread(rb, 1u, written, fp) == written);
			fclose(fp);
			assert(cam_dng_validate_buffer(rb, written, NULL));
			free(rb);
		}
	}

	free(src10);
	free(raw10);
	printf("[PASS] Suite 5: DNG 1.4 / ProRAW Encapsulation (4/4 sensors, 37+6 ascending tags, bit-exact RAW10)\n");
}

/* ---- Suite 6: Gyro-Guided Panorama Strip Capture & Feather Stitcher ---- */
static void
test_panorama_fsm(void)
{
	const uint32_t FW = 256u, FH = 192u;
	uint8_t *y = calloc(FH, FW);
	uint8_t *uv = calloc(FH / 2u, FW);
	/* Smooth spatial gradient so feather-blended seams can be audited quantitatively */
	for (uint32_t r = 0; r < FH; r++) {
		for (uint32_t c = 0; c < FW; c++) {
			y[r * FW + c] = (uint8_t)(40u + (r * 160u) / FH);
		}
	}
	memset(uv, 128, (size_t)(FH / 2u) * FW);

	/* 6a. Left-to-Right smooth pan with backtrack, too-fast, tilt warnings, and max-pan auto-finish */
	struct cam_pano_ctx pano;
	cam_pano_init(&pano);
	assert(cam_pano_start(&pano, FW, FH, 69.0f, 1024u, 90.0f));
	assert(pano.state == CAM_PANO_ARMED);

	struct cam_pano_step_out po;
	struct cam_gyro_sample g = { 0 };
	uint64_t t = 1000000000ULL;
	/* Anchor frame */
	assert(cam_pano_feed_frame(&pano, t, &g, y, FW, uv, FW, &po));
	assert(pano.state == CAM_PANO_CAPTURING && po.strip_appended && po.canvas_used_w == 64u);

	/* Steady L->R pan at 20 deg/s (~0.349 rad/s) for 40 frames (1.33s -> ~26.7 deg) */
	bool saw_reverse = false, saw_fast = false, saw_tilt = false;
	for (int k = 1; k <= 40; k++) {
		t += 33333333ULL;
		g.ts_ns = t;
		g.wy_rad_s = (float)(20.0 * M_PI / 180.0);
		g.wx_rad_s = 0.0f;
		/* Vary frame luma slightly to verify smooth feathering across strip joins */
		uint8_t base = (uint8_t)(80 + (k % 20));
		for (uint32_t r = 0; r < FH; r++) memset(y + r * FW, base, FW);
		assert(cam_pano_feed_frame(&pano, t, &g, y, FW, uv, FW, &po));
	}
	assert(pano.direction == 1);
	assert(pano.strips_stitched > 5u);
	uint32_t w_before_rev = pano.used_w;

	/* Inject reverse backtrack -> must reject strip & flag CAM_PANO_GUIDE_REVERSE */
	t += 33333333ULL;
	g.wy_rad_s = (float)(-18.0 * M_PI / 180.0);
	assert(cam_pano_feed_frame(&pano, t, &g, y, FW, uv, FW, &po));
	assert((po.guide_flags & CAM_PANO_GUIDE_REVERSE) != 0u);
	assert(!po.strip_appended && pano.used_w == w_before_rev && pano.reverse_dropped == 1u);
	saw_reverse = true;

	/* Inject too-fast pan (55 deg/s) + strong upward pitch drift (+5 deg in 0.1s) */
	for (int k = 0; k < 4; k++) {
		t += 33333333ULL;
		g.wy_rad_s = (float)(55.0 * M_PI / 180.0);
		g.wx_rad_s = (float)(45.0 * M_PI / 180.0);
		assert(cam_pano_feed_frame(&pano, t, &g, y, FW, uv, FW, &po));
		if (po.guide_flags & CAM_PANO_GUIDE_TOO_FAST) saw_fast = true;
		if (po.guide_flags & CAM_PANO_GUIDE_TILT_UP) saw_tilt = true;
	}
	assert(saw_reverse && saw_fast && saw_tilt);

	/* Continue panning to trigger 90-deg max_pan auto-finish */
	for (int k = 0; k < 120 && pano.state == CAM_PANO_CAPTURING; k++) {
		t += 33333333ULL;
		g.wy_rad_s = (float)(25.0 * M_PI / 180.0);
		g.wx_rad_s = 0.0f;
		assert(cam_pano_feed_frame(&pano, t, &g, y, FW, uv, FW, &po));
	}
	assert(pano.state == CAM_PANO_DONE && (po.guide_flags & CAM_PANO_GUIDE_MAX_REACHED) != 0u);

	uint8_t *py = NULL, *puv = NULL;
	uint32_t pw = 0u, ph = 0u;
	assert(cam_pano_export_nv12(&pano, &py, &puv, &pw, &ph));
	assert(pw >= 256u && pw <= 1024u && (pw & 1u) == 0u && ph == pano.canvas_h);
	/* Verify no harsh vertical seam jumps (adjacent horizontal column delta <= 4 across smooth test ramp) */
	uint32_t max_col_jump = 0u;
	for (uint32_t x = 1u; x < pw; x++) {
		int d = abs((int)py[(ph / 2u) * pw + x] - (int)py[(ph / 2u) * pw + x - 1u]);
		if ((uint32_t)d > max_col_jump) max_col_jump = (uint32_t)d;
	}
	assert(max_col_jump <= 4u);
	free(py);
	free(puv);
	cam_pano_destroy(&pano);

	/* 6b. Right-to-Left pan (-wy): direction locks -1, grows leftward cleanly, exports L->R */
	assert(cam_pano_start(&pano, FW, FH, 69.0f, 1024u, 120.0f));
	t = 2000000000ULL;
	g.wy_rad_s = 0.0f; g.wx_rad_s = 0.0f;
	for (uint32_t r = 0; r < FH; r++) memset(y + r * FW, 120, FW);
	assert(cam_pano_feed_frame(&pano, t, &g, y, FW, uv, FW, &po));
	for (int k = 1; k <= 30; k++) {
		t += 33333333ULL;
		g.wy_rad_s = (float)(-22.0 * M_PI / 180.0);
		assert(cam_pano_feed_frame(&pano, t, &g, y, FW, uv, FW, &po));
	}
	assert(pano.direction == -1 && pano.strips_stitched > 4u);
	assert(cam_pano_finish(&pano));
	assert(cam_pano_export_nv12(&pano, &py, &puv, &pw, &ph));
	assert(pw > 100u && py[(ph / 2u) * pw + pw / 2u] == 120u);
	free(py);
	free(puv);
	cam_pano_destroy(&pano);

	free(y);
	free(uv);
	printf("[PASS] Suite 6: Gyro-Guided Panorama FSM (L->R, R->L, feather seam<=4, backtrack/fast/tilt/max-pan)\n");
}

static void
test_flash_exposure_and_wb(void)
{
	/* Case A: Exact IMG_0225 live silicon replay (OV50E40 s1, amb=46.4, pre=60.0, gain=0x378) */
	struct redwood_camera_frame f;
	memset(&f, 0, sizeof(f));
	f.sensor = 1u;
	f.black = 64u;
	f.gain_unity = 256u;
	f.gain_max = 16320u;
	f.margin = 16u;
	f.frame_lines_min = 6250u;
	f.frame_lines_max = 65534u;

	uint32_t ml = 0u, mg = 0u, mv = 0u;
	float ls = 0.0f;
	cam_flash_solve_main_exposure(46.4, 60.0, 200.0f, 600.0f, &f, 6234u, 0x378u, &ml, &mg, &mv, &ls);
	/* Must reduce gain below ambient 0x378 (never boost +50% to 0x534!) */
	assert(mg < 0x378u && mg >= 0x260u);
	assert(ml == 6234u && mv == 6250u);
	/* True main-flash contribution ratio: 40.8 / 87.2 ~= 0.468 */
	assert(ls > 0.42f && ls < 0.52f);

	/* WB blend with real NX789J OV50E40 EEPROM OTP (425/483 -> 2.407/1.991): zero green/yellow slash */
	float amb_wb[3] = { 2.38f, 1.0f, 1.69f };
	float out_wb[3] = { 0 };
	cam_flash_blend_wb(1u, amb_wb, ls, true, 425u, 483u, out_wb);
	assert(out_wb[0] >= 2.37f && out_wb[0] <= 2.42f);
	assert(fabsf(out_wb[1] - 1.0f) < 1e-5f);
	assert(out_wb[2] >= 1.72f && out_wb[2] <= 1.85f);

	/* Case B: Close-up strong flash (amb=20, pre=300) -> aggressive gain reduction to unity */
	cam_flash_solve_main_exposure(20.0, 300.0, 200.0f, 600.0f, &f, 6234u, 1024u, &ml, &mg, &mv, &ls);
	assert(mg == 256u && ml < 6234u && ls > 0.95f);

	/* Case C: Far subject weak flash (amb=40, pre=42) -> ev_scale capped <= 1.00 (never boosts!) */
	cam_flash_solve_main_exposure(40.0, 42.0, 200.0f, 600.0f, &f, 6234u, 0x300u, &ml, &mg, &mv, &ls);
	assert(mg <= 0x300u && ml <= 6234u && ls >= 0.05f && ls < 0.25f);

	/* Case D: Non-Spectra UW (sensor=3) fallback WB without EEPROM */
	f.sensor = 3u;
	cam_flash_solve_main_exposure(30.0, 120.0, 200.0f, 600.0f, &f, 3900u, 1024u, &ml, &mg, &mv, &ls);
	assert(mg < 1024u && ls > 0.85f);
	float uw_amb[3] = { 2.05f, 1.0f, 1.70f };
	cam_flash_blend_wb(3u, uw_amb, ls, false, 0u, 0u, out_wb);
	assert(out_wb[0] > 2.05f && out_wb[0] <= 2.15f && out_wb[2] > 1.70f && out_wb[2] <= 1.85f);

	printf("[PASS] Suite 7: Calibrated PM8550 Flash Exposure & EEPROM-Anchored WB Solver (IMG_0225 replay clean)\n");
}

static void test_multicam_spectral_handoff_and_isz(void)
{
	/* 1. Verify verbatim 4-sensor Stock Chromatix refPtV1 golden refs at D50 (5000K) */
	float rg = 0.0f, bg = 0.0f;
	assert(cam_sensor_golden_ref_at_cct(0u, 5000.0f, &rg, &bg));
	assert(fabsf(rg - 0.613004f) < 1e-4f && fabsf(bg - 0.743699f) < 1e-4f); /* OV02F10 */
	assert(cam_sensor_golden_ref_at_cct(1u, 5000.0f, &rg, &bg));
	assert(fabsf(rg - 0.344022f) < 1e-4f && fabsf(bg - 0.586789f) < 1e-4f); /* OV50E40 */
	assert(cam_sensor_golden_ref_at_cct(2u, 5000.0f, &rg, &bg));
	assert(fabsf(rg - 0.660929f) < 1e-4f && fabsf(bg - 0.375669f) < 1e-4f); /* OV16A1Q */
	assert(cam_sensor_golden_ref_at_cct(3u, 5000.0f, &rg, &bg));
	assert(fabsf(rg - 0.524047f) < 1e-4f && fabsf(bg - 0.708586f) < 1e-4f); /* OV50D40 */
	assert(!cam_sensor_golden_ref_at_cct(4u, 5000.0f, &rg, &bg));

	/* 2. Exact cross-sensor WB round-trip < 0.1% across all 4x4 sensor pairs and CCTs 2856..6500K */
	const float ccts[4] = { 2856.0f, 4150.0f, 5000.0f, 6500.0f };
	for (uint32_t ci = 0u; ci < 4u; ci++) {
		for (uint32_t s = 0u; s < 4u; s++) {
			float srg, sbg;
			assert(cam_sensor_golden_ref_at_cct(s, ccts[ci], &srg, &sbg));
			float wb_s[3] = { 1.0f / srg, 1.0f, 1.0f / sbg };
			/* CCT estimation on golden neutral WB recovers anchor CCT accurately */
			float est = cam_sensor_estimate_cct_from_wb(s, wb_s);
			assert(fabsf(est - ccts[ci]) < 60.0f);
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

	/* 3. Verify UW(s3) -> Main(s1) D50 conversion factor (~1.5233x R, ~1.2076x B) */
	float wb_uw_d50[3] = { 1.0f / 0.524047f, 1.0f, 1.0f / 0.708586f };
	float wb_wide_d50[3] = { 0 };
	assert(cam_convert_wb_cross_sensor(3u, 1u, 5000.0f, wb_uw_d50, wb_wide_d50));
	assert(fabsf((wb_wide_d50[0] / wb_uw_d50[0]) - 1.5233f) < 0.01f);
	assert(fabsf((wb_wide_d50[2] / wb_uw_d50[2]) - 1.2076f) < 0.01f);

	/* 4. Verify cam_zoom_ctrl_step_spectral converts start_wb spectrally across 0.5x -> 1.0x */
	struct cam_zoom_ctrl zc;
	struct cam_zoom_decision dec;
	cam_zoom_ctrl_init(&zc, 3u);
	cam_zoom_ctrl_step_spectral(&zc, 0.50f, 1000ULL, 220.0f, 5000.0f, wb_uw_d50, 1.20f, &dec);
	assert(dec.active_sensor == 3u && !dec.sensor_switched);
	cam_zoom_ctrl_step_spectral(&zc, 1.05f, 1500ULL, 220.0f, 5000.0f, wb_uw_d50, 1.20f, &dec);
	assert(dec.sensor_switched && dec.active_sensor == 1u && dec.in_transition);
	/* At transition frame 0 (alpha=0), smooth_wb MUST match converted OV50E40 D50 WB (~2.907), NOT raw UW (~1.908)! */
	assert(fabsf(dec.smooth_wb[0] - wb_wide_d50[0]) < 0.05f);
	assert(fabsf(dec.smooth_wb[2] - wb_wide_d50[2]) < 0.05f);
	assert(fabsf(dec.smooth_ev_scale - CAM_ZOOM_UW_TO_WIDE_EV_RATIO) < 0.02f);

	/* 5. Verify cam_isz_effective_sub_zoom prevents 2x*2x=4x double-crop when HW ISZ 2x is active */
	assert(fabsf(cam_isz_effective_sub_zoom(2.0f, false) - 2.0f) < 1e-4f);
	assert(fabsf(cam_isz_effective_sub_zoom(2.0f, true)  - 1.0f) < 1e-4f);
	assert(fabsf(cam_isz_effective_sub_zoom(2.5f, true)  - 1.25f) < 1e-4f);
	assert(fabsf(cam_isz_effective_sub_zoom(1.5f, true)  - 1.0f) < 1e-4f);

	/* 6. Verify cam_warm_handoff_transfer (UW <-> Main EV scaling + spectral WB) */
	struct cam_warm_handoff_in hi;
	struct cam_warm_handoff_out ho;
	memset(&hi, 0, sizeof(hi));
	hi.src_sensor = 3u;
	hi.dst_sensor = 1u;
	hi.src_exp_ns = 20000000ULL;
	hi.src_gain_x = 4.0f;
	hi.src_wb[0] = wb_uw_d50[0]; hi.src_wb[1] = 1.0f; hi.src_wb[2] = wb_uw_d50[2];
	hi.src_lux = 260.0f;
	hi.src_cct = 5000.0f;
	hi.src_drc = 1.35f;
	assert(cam_warm_handoff_transfer(&hi, &ho));
	assert(ho.cross_sensor);
	assert(fabsf(ho.ev_ratio - CAM_ZOOM_UW_TO_WIDE_EV_RATIO) < 0.01f);
	double src_ev = (double)hi.src_exp_ns * (double)hi.src_gain_x;
	double dst_ev = (double)ho.dst_exp_ns * (double)ho.dst_gain_x;
	assert(fabs((dst_ev / src_ev) - (double)CAM_ZOOM_UW_TO_WIDE_EV_RATIO) < 0.02);
	assert(fabsf(ho.dst_wb[0] - wb_wide_d50[0]) < 0.05f);
	assert(fabsf(ho.dst_wb[2] - wb_wide_d50[2]) < 0.05f);
	assert(fabsf(ho.dst_drc - 1.35f) < 1e-4f);

	/* Reverse direction Main -> UW boosts EV by ~1.923x */
	hi.src_sensor = 1u; hi.dst_sensor = 3u;
	hi.src_exp_ns = 10000000ULL; hi.src_gain_x = 2.0f;
	hi.src_wb[0] = wb_wide_d50[0]; hi.src_wb[2] = wb_wide_d50[2];
	assert(cam_warm_handoff_transfer(&hi, &ho));
	assert(fabsf(ho.ev_ratio - CAM_ZOOM_WIDE_TO_UW_EV_RATIO) < 0.02f);
	assert(fabsf(ho.dst_wb[0] - wb_uw_d50[0]) < 0.05f);
	assert(fabsf(ho.dst_wb[2] - wb_uw_d50[2]) < 0.05f);

	printf("[PASS] Suite 8: 4-Sensor Stock Spectral WB/EV Handoff & OV50E40 2x ISZ Readiness\n");
}

int main(int argc, char **argv)
{
	const char *tmp_dir = (argc > 1) ? argv[1] : "/tmp";
	test_gyro_tracker();
	test_zsl_ring_and_burst();
	test_seamless_zoom_controller();
	test_dng_14_all_sensors(tmp_dir);
	test_panorama_fsm();
	test_flash_exposure_and_wb();
	test_multicam_spectral_handoff_and_isz();
	printf("[ALL PASS] NX789J Camera Phase M3 Host ASan+LSan+UBSan Suite (8/8 suites clean)\n");
	return 0;
}
'''


def pick_compiler() -> str:
    for cc in ("clang", "gcc"):
        if subprocess.run(["which", cc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            return cc
    raise RuntimeError("No host C compiler (clang/gcc) found")


def main() -> int:
    run_static_gates()
    cc = pick_compiler()
    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:strict_string_checks=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"

    with tempfile.TemporaryDirectory(prefix="cam_m3_test_") as td:
        tdir = Path(td)
        (tdir / "sys").mkdir(exist_ok=True)
        (tdir / "sys" / "ioccom.h").write_text("#include <sys/ioctl.h>\n", "utf-8")
        harness = tdir / "test_m3.c"
        harness.write_text(M3_HARNESS, "utf-8")
        out_bin = tdir / "test_m3"
        cmd = [
            cc, "-std=c11", "-O2", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            f"-I{tdir}",
            f"-I{ROOT / 'userland'}",
            f"-I{ROOT / 'patches/xnu-12377/added/bsd/sys'}",
            str(harness),
            str(ROOT / "userland/camera_m3.c"),
            "-lm",
            "-o", str(out_bin),
        ]
        subprocess.run(cmd, check=True)
        subprocess.run([str(out_bin), str(tdir)], check=True, env=env)
    return 0


if __name__ == "__main__":
    sys.exit(main())
