#!/usr/bin/env python3
"""
NX789J Wave 18 Multi-Cam Video Recording Zoom (0.5x UW <-> 1x Wide <-> 2x ISZ)
EIS Continuity / HDR BT.2020 & Display P3 Color / Zero Highlight Blowout /
Zero HDR Jitter & <= 2 ms A/V Sync Host Verification Suite.

Covers (strictly obeying docs/cam_eval/CAMERA_STOCK_PARITY_RULES.md Stock-First rules):
  Gate 1: Static LF/UTF-8 hygiene, Wave 18 API contracts, Stock-First & forbidden-token audit.
  Gate 2: Dual/Triple-compiler -std=c11 -O2 -Wall -Wextra -Werror ASan+LSan+UBSan:
    - 2A: 4K60 HLG BT.2020, 4K30 PQ BT.2020, and 1080p60 Display P3 continuous multi-cam zoom
          recording (0.5x UW <-> 1x Wide <-> 2x ISZ, 360 frames/profile, +/-1.4 ms IRQ jitter,
          per-sensor seq resets, stale old-sensor & OOO timestamp injection):
          proves hdr_jitter_max == 0.00 ms (0 ns) and av_drift_max <= 2.0 ms across cuts,
          plus adversarial +/-6 ms spike hard-clamp <= 2.0 ms.
    - 2B: Live 10-bit P010 (HLG_BT2020 / PQ_BT2020 / Display P3) & 8-bit NV12 (Display P3)
          multi-lens rendering + native P010 EIS warp + highlight audit:
          proves dead_white_pct == 0.0% (< 0.5%), neutral 10-bit highlight chroma (<= 1.0 LSB),
          proportional pixel10 roll-in on over-driven highlights, and < 0.05 dE00 gamut continuity.
    - 2C: Action-EIS lens optical reconfiguration (115.0 deg/14.04 ms UW <-> 69.4 deg/16.37 ms
          Wide <-> 38.6 deg/16.37 ms 2x ISZ), calibrated UW readout policy fix (0.01404 s),
          Frame-0 clean zero shift/skew, and smooth 3-frame ramp-in (0.35 -> 0.70 -> 1.00).
    - 2D: High-contrast 1x Wide -> 0.5x UW (+1.21 EV) & OTP cross-lens AE/AWB convergence
          with N+2 exp_pipe gating, zero highlight blowout (bright * ev <= 0.92), and
          negative/NULL/NaN/Inf boundary safety (0 OOB, 0 UB, 0 leaks).
  Gate 3: Multi-compiler 4-thread ThreadSanitizer (TSan, setarch -R) stress: 0 data races.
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
    print("=== Gate 1: Wave 18 Static LF/UTF-8 & Multi-Cam Video Contract Checks ===")
    forbidden = "anni" + "bale"
    rel_files = [
        "userland/camera_isp.h",
        "userland/camera_isp.c",
        "userland/camera_m3.h",
        "userland/camera_m3.c",
        "userland/camera_portrait.h",
        "userland/camera_portrait.c",
        "scripts/kernel/test_cam_multicam_wave18_host.py",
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
        "isp_hdr_mode_for_color_space(",
        "struct isp_p010_highlight_metrics",
        "isp_eval_p010_highlight_fidelity(",
        "isp_lens_calibrated_optics(",
        "isp_action_eis_reconfigure_lens(",
        "isp_av_sync_on_sensor_switch(",
        "switch_ramp_step",
        "lens_reconfig_count",
        "seq_reanchor",
        "stale_ooo_drops",
    ):
        assert tok in isp_h, f"Missing Wave 18 token in camera_isp.h: {tok}"

    m3_h = (ROOT / "userland/camera_m3.h").read_text("utf-8")
    for tok in (
        "CAM_VIDEO_ZOOM_MAX_AV_DRIFT_NS",
        "CAM_VIDEO_ZOOM_HI_CEILING",
        "CAM_VIDEO_ZOOM_SENSOR_AUTO",
        "struct cam_video_zoom_frame_in",
        "struct cam_video_zoom_frame_out",
        "struct cam_video_multicam_zoom",
        "cam_video_multicam_zoom_init(",
        "cam_video_multicam_zoom_set_otp(",
        "cam_video_multicam_zoom_step(",
        "hdr_jitter_max_ns",
        "sensor_switches",
    ):
        assert tok in m3_h, f"Missing Wave 18 token in camera_m3.h: {tok}"

    print("  [PASS] Gate 1: Pure LF, UTF-8, Stock-First & Wave 18 API contracts verified")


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

static void
pack_raw10_row(uint8_t *dst, const uint16_t *src, uint32_t w)
{
	for (uint32_t x = 0; x < w; x += 4u) {
		uint16_t p0 = src[x + 0u] & 0x3FFu;
		uint16_t p1 = src[x + 1u] & 0x3FFu;
		uint16_t p2 = src[x + 2u] & 0x3FFu;
		uint16_t p3 = src[x + 3u] & 0x3FFu;
		dst[0] = (uint8_t)(p0 >> 2);
		dst[1] = (uint8_t)(p1 >> 2);
		dst[2] = (uint8_t)(p2 >> 2);
		dst[3] = (uint8_t)(p3 >> 2);
		dst[4] = (uint8_t)((p0 & 3u) | ((p1 & 3u) << 2) | ((p2 & 3u) << 4) | ((p3 & 3u) << 6));
		dst += 5u;
	}
}

static uint32_t
sensor_bayer_for_id(uint32_t sensor)
{
	/* OV50E40 (s1) = BGGR (3), OV50D40 UW (s3) = RGGB (0), OV16A1Q UDC (s2) = GBRG (2) */
	if (sensor == 1u) return 3u;
	if (sensor == 3u) return 0u;
	if (sensor == 2u) return 2u;
	return 0u;
}

static void
synth_high_contrast_raw10(uint8_t *raw10, uint32_t w, uint32_t h, uint32_t stride,
    uint32_t bayer, uint32_t black, const float wb[3], float bg_lin, float hi_lin)
{
	/* Build a crisp high-contrast synthetic Bayer frame: dark background + bright neutral
	 * interior text/signboard blocks (16x16 blocks so interior 2x2 quads have >= 1px margin). */
	uint16_t *row_u16 = (uint16_t *)malloc((size_t)w * sizeof(uint16_t));
	assert(row_u16 != NULL);
	float span = (float)(1023u - black);
	float inv_wb[3] = {
		1.0f / (wb[0] > 0.25f ? wb[0] : 1.0f),
		1.0f,
		1.0f / (wb[2] > 0.25f ? wb[2] : 1.0f),
	};
	for (uint32_t y = 0; y < h; y++) {
		for (uint32_t x = 0; x < w; x++) {
			bool in_hi = (y >= h / 4u && y < (3u * h) / 4u) &&
			             (((x >= w / 6u && x < w / 3u)) || ((x >= (2u * w) / 3u && x < (5u * w) / 6u)));
			float lin = in_hi ? hi_lin : bg_lin;
			uint32_t c_idx;
			/* Bayer: 0=RGGB, 1=GRBG, 2=GBRG, 3=BGGR */
			uint32_t par = ((y & 1u) << 1) | (x & 1u);
			if (bayer == 0u) {
				c_idx = (par == 0u) ? 0u : (par == 3u ? 2u : 1u);
			} else if (bayer == 1u) {
				c_idx = (par == 1u) ? 0u : (par == 2u ? 2u : 1u);
			} else if (bayer == 2u) {
				c_idx = (par == 2u) ? 0u : (par == 1u ? 2u : 1u);
			} else {
				c_idx = (par == 3u) ? 0u : (par == 0u ? 2u : 1u);
			}
			float raw_f = (float)black + lin * inv_wb[c_idx] * span;
			if (raw_f < (float)black) raw_f = (float)black;
			if (raw_f > 1023.0f) raw_f = 1023.0f;
			row_u16[x] = (uint16_t)(raw_f + 0.5f);
		}
		pack_raw10_row(raw10 + (size_t)y * stride, row_u16, w);
	}
	free(row_u16);
}

/* ---- Test 2A: 4K60 HLG / 4K30 PQ / 1080p60 P3 Video Zoom Pacing & <= 2 ms A/V Sync ---- */
static void
test_2a_video_zoom_pacing_4k30_4k60_1080p60(void)
{
	struct profile {
		const char *name;
		uint32_t    w;
		uint32_t    h;
		uint32_t    fps;
		uint32_t    fourcc;
		int         cs;
		int         stab;
	};
	static const struct profile profs[3] = {
		{ "4K60-HLG-BT2020", 3840u, 2160u, 60u, 0x78343230u, CAM_CS_BT2020_HLG, 3 },
		{ "4K30-PQ-BT2020",  3840u, 2160u, 30u, 0x78343230u, CAM_CS_BT2020_PQ,  2 },
		{ "1080p60-P3",      1920u, 1080u, 60u, 0x34323076u, CAM_CS_DISPLAY_P3, 1 },
	};

	uint64_t global_hdr_jit_max = 0ULL;
	uint64_t global_av_drift_max = 0ULL;

	for (int p = 0; p < 3; p++) {
		const struct profile *pr = &profs[p];
		struct cam_video_multicam_zoom vz;
		cam_video_multicam_zoom_init(&vz, 1u, pr->fps, pr->cs);

		/* Load distinct factory EEPROM OTP per lens (OV50E40 Wide & OV50D40 UW) */
		struct cam_sensor_otp_cal otp_wide = { true, 512u, 520u, 500u, 510u };
		struct cam_sensor_otp_cal otp_uw   = { true, 495u, 515u, 510u, 505u };
		cam_video_multicam_zoom_set_otp(&vz, 1u, &otp_wide);
		cam_video_multicam_zoom_set_otp(&vz, 3u, &otp_uw);

		struct isp_av_sync av;
		uint64_t nom_ns = (1000000000ULL + pr->fps / 2ULL) / pr->fps;
		isp_av_sync_reset(&av, nom_ns, 2000000LL);

		uint64_t base_ns = 10000000000ULL;
		uint64_t prev_paced = 0ULL;
		uint64_t prev_av_pts = 0ULL;
		uint64_t sensor_seq = 0ULL;
		uint32_t expected_ramp_frames_left = 0u;
		uint32_t prev_active_sensor = 1u;
		bool prev_active_isz = false;

		for (uint32_t i = 0; i < 360u; i++) {
			/* Continuous zoom trajectory traversing 1x -> 0.5x UW -> 1x -> 2x ISZ -> 3x -> 1x -> 0.5x -> 1x
			 * spaced >= 45 frames (>= 750 ms at 60fps, >= 1500 ms at 30fps) so dwell guard passes cleanly */
			float req_zoom = 1.0f;
			if (i < 45u)       req_zoom = 1.0f;
			else if (i < 95u)  req_zoom = 0.5f;
			else if (i < 145u) req_zoom = 1.0f;
			else if (i < 195u) req_zoom = 2.0f;
			else if (i < 245u) req_zoom = 3.0f;
			else if (i < 295u) req_zoom = 0.5f;
			else               req_zoom = 1.0f;

			uint64_t ideal_ns = base_ns +
			    ((uint64_t)i / pr->fps) * 1000000000ULL +
			    (((uint64_t)i % pr->fps) * 1000000000ULL + pr->fps / 2ULL) / pr->fps;
			/* Realistic +/-1.4 ms hardware SOF IRQ jitter (strictly inside +/-2.0 ms lock window) */
			int64_t irq_jit = (i == 0u) ? 0LL : (int64_t)(sin((double)i * 1.37) * 1400000.0);
			uint64_t raw_ns = (uint64_t)((int64_t)ideal_ns + irq_jit);

			/* Simulate per-sensor hardware seq reset on cross-sensor transitions */
			bool will_be_uw = (req_zoom <= 0.55f);
			uint32_t cur_s = will_be_uw ? 3u : 1u;
			if (i > 0u && cur_s != prev_active_sensor) {
				sensor_seq = 1ULL;
			} else {
				sensor_seq++;
			}

			struct cam_video_zoom_frame_in fin;
			memset(&fin, 0, sizeof(fin));
			fin.raw_pts_ns = raw_ns;
			fin.sensor_seq = sensor_seq;
			fin.frame_sensor = cur_s;
			fin.width = pr->w;
			fin.height = pr->h;
			fin.pixel_format = pr->fourcc;
			fin.stab_mode = pr->stab;
			fin.requested_zoom = req_zoom;
			fin.measured_lux = 220.0f;
			fin.measured_cct = 5200.0f;
			fin.measured_ev_err_stops = (i % 15u == 0u) ? 0.35f : 0.05f;
			fin.measured_bright_frac = 0.72f;
			fin.measured_wb[0] = (cur_s == 3u) ? 2.12f : 2.35f;
			fin.measured_wb[1] = 1.0f;
			fin.measured_wb[2] = (cur_s == 3u) ? 1.84f : 1.94f;
			fin.measured_drc = 1.15f;
			fin.eis_req_dx_px = 12.0f;
			fin.eis_req_dy_px = -8.0f;
			fin.eis_req_rs_x_px = 4.0f;
			fin.eis_req_rs_y_px = -2.0f;

			struct cam_video_zoom_frame_out fout;
			assert(cam_video_multicam_zoom_step(&vz, &fin, &fout));
			assert(!fout.frame_dropped_stale);
			assert(fout.active_sensor == cur_s);
			assert(fout.color_space == pr->cs);

			if (i > 0u) {
				assert(fout.paced_pts_ns > prev_paced);
			}
			prev_paced = fout.paced_pts_ns;

			/* Zero HDR jitter & <= 2.0 ms A/V drift on EVERY frame including lens cuts */
			assert(fout.hdr_jitter_ns == 0ULL);
			int64_t abs_d = (fout.av_drift_ns >= 0LL) ? fout.av_drift_ns : -fout.av_drift_ns;
			assert(abs_d <= 2000000LL);

			/* Verify calibrated optics & DW9784 OIS_MOVIE parity per lens */
			if (fout.active_sensor == 3u) {
				assert(fabsf(fout.lens_fov_deg - 115.0f) < 1e-3f);
				assert(fabsf(fout.lens_readout_sec - 0.01404f) < 1e-5f);
				assert(!fout.hdr_plan.want_ois_movie);
			} else if (fout.isz_active) {
				assert(fabsf(fout.lens_fov_deg - 38.6f) < 1e-3f);
				assert(fabsf(fout.lens_readout_sec - 0.01637f) < 1e-5f);
				assert(fout.hdr_plan.want_ois_movie);
			} else {
				assert(fabsf(fout.lens_fov_deg - 69.4f) < 1e-3f);
				assert(fabsf(fout.lens_readout_sec - 0.01637f) < 1e-5f);
				assert(fout.hdr_plan.want_ois_movie);
			}

			/* Verify color-space & P010 HDR flags match profile */
			if (pr->cs == CAM_CS_BT2020_HLG || pr->cs == CAM_CS_BT2020_PQ) {
				assert(fout.hdr_plan.is_p010 && fout.hdr_plan.is_hdr_bt2020 && fout.hdr_plan.require_hevc_main10);
			} else {
				assert(!fout.hdr_plan.is_p010 && fout.hdr_plan.is_display_p3 && fout.hdr_plan.require_p3_ccm);
			}

			/* Verify target-space CCM stays strictly row-sum == 1.0 */
			for (int r = 0; r < 3; r++) {
				float rsum = fout.ccm_space[r * 3 + 0] + fout.ccm_space[r * 3 + 1] + fout.ccm_space[r * 3 + 2];
				assert(isfinite(rsum) && fabsf(rsum - 1.0f) < 1e-3f);
			}

			/* Verify EIS post-switch ramp-in: Frame 0 = 0.00 -> 0.35 -> 0.70 -> 1.00 */
			if (fout.lens_switched) {
				assert(fabsf(fout.eis_ramp_gain) < 1e-6f);
				assert(fabsf(fout.eis_dx_px) < 1e-6f && fabsf(fout.eis_dy_px) < 1e-6f);
				assert(fabsf(fout.eis_rs_x_px) < 1e-6f && fabsf(fout.eis_rs_y_px) < 1e-6f);
				expected_ramp_frames_left = 2u;
			} else if (expected_ramp_frames_left == 2u) {
				assert(fabsf(fout.eis_ramp_gain - 0.35f) < 1e-5f);
				expected_ramp_frames_left = 1u;
			} else if (expected_ramp_frames_left == 1u) {
				assert(fabsf(fout.eis_ramp_gain - 0.70f) < 1e-5f);
				expected_ramp_frames_left = 0u;
			} else {
				assert(fabsf(fout.eis_ramp_gain - 1.0f) < 1e-5f);
			}

			/* Drive camera_isp.c isp_av_sync_on_sensor_switch + isp_av_sync_step in lockstep */
			if (fout.cross_sensor_switch) {
				isp_av_sync_on_sensor_switch(&av, fout.active_sensor, nom_ns);
			}
			uint64_t av_pts = isp_av_sync_step(&av, raw_ns, sensor_seq, nom_ns);
			if (i > 0u) {
				assert(av_pts > prev_av_pts);
			}
			prev_av_pts = av_pts;
			assert(av.max_abs_drift_ns <= 2000000ULL);
			assert(av.drop_count == 0ULL && av.resync_count == 0ULL);

			/* Inject stale old-sensor frame & non-monotonic OOO timestamp right after a cut */
			if (fout.cross_sensor_switch) {
				struct cam_video_zoom_frame_in stale_s = fin;
				stale_s.raw_pts_ns = raw_ns + 500000ULL; /* later wall clock but OLD sensor */
				stale_s.frame_sensor = prev_active_sensor;
				struct cam_video_zoom_frame_out stale_out;
				assert(cam_video_multicam_zoom_step(&vz, &stale_s, &stale_out));
				assert(stale_out.frame_dropped_stale);
				assert(stale_out.paced_pts_ns == prev_paced);

				struct cam_video_zoom_frame_in stale_t = fin;
				stale_t.raw_pts_ns = raw_ns - 500000ULL; /* backwards timestamp */
				stale_t.frame_sensor = CAM_VIDEO_ZOOM_SENSOR_AUTO;
				assert(cam_video_multicam_zoom_step(&vz, &stale_t, &stale_out));
				assert(stale_out.frame_dropped_stale);
				assert(stale_out.paced_pts_ns == prev_paced);

				/* Also verify isp_av_sync_step rejects backwards raw_ns without retrograding last_raw_ns */
				uint64_t saved_raw = av.last_raw_ns;
				uint64_t ooo_pts = isp_av_sync_step(&av, raw_ns - 500000ULL, sensor_seq, nom_ns);
				assert(ooo_pts > prev_av_pts);
				prev_av_pts = ooo_pts;
				assert(av.last_raw_ns == saved_raw);
			}

			prev_active_sensor = fout.active_sensor;
			prev_active_isz = fout.isz_active;
			(void)prev_active_isz;
		}

		assert(vz.frames_emitted == 360ULL);
		assert(vz.lens_switches >= 6u && vz.cross_sensor_switches >= 4u);
		assert(vz.hdr_tr.sensor_switches == vz.cross_sensor_switches);
		assert(vz.hdr_tr.pts_backwards == 0ULL && vz.hdr_tr.est_drops == 0ULL);
		assert(vz.hdr_jitter_max_ns == 0ULL);
		assert(vz.hdr_tr.hdr_jitter_max_ns == 0ULL);
		assert(vz.max_abs_drift_ns <= 2000000ULL);
		assert(vz.stale_ooo_drops >= 8ULL);
		assert(av.switch_count == vz.cross_sensor_switches);
		assert(av.stale_ooo_drops >= 4ULL);
		assert(av.max_abs_drift_ns <= 2000000ULL);

		if (vz.hdr_jitter_max_ns > global_hdr_jit_max) global_hdr_jit_max = vz.hdr_jitter_max_ns;
		if (vz.max_abs_drift_ns > global_av_drift_max) global_av_drift_max = vz.max_abs_drift_ns;
		if (av.max_abs_drift_ns > global_av_drift_max) global_av_drift_max = av.max_abs_drift_ns;
	}

	/* Adversarial +/-6.0 ms IRQ spike stress: prove hard <= 2.0 ms clamp & strict monotonicity */
	struct cam_video_multicam_zoom vz_adv;
	cam_video_multicam_zoom_init(&vz_adv, 1u, 60u, CAM_CS_BT2020_HLG);
	uint64_t prev_p = 0ULL;
	uint64_t t_adv = 50000000000ULL;
	for (uint32_t i = 0; i < 60u; i++) {
		int64_t spike = (i == 15u) ? 6000000LL : ((i == 30u) ? -5500000LL : 0LL);
		uint64_t r_ns = (uint64_t)((int64_t)(t_adv + (uint64_t)i * 16666667ULL) + spike);
		struct cam_video_zoom_frame_in fin;
		memset(&fin, 0, sizeof(fin));
		fin.raw_pts_ns = r_ns;
		fin.sensor_seq = i + 1ULL;
		fin.frame_sensor = CAM_VIDEO_ZOOM_SENSOR_AUTO;
		fin.width = 3840u;
		fin.height = 2160u;
		fin.pixel_format = 0x78343230u;
		fin.stab_mode = 3;
		fin.requested_zoom = (i >= 20u && i < 40u) ? 0.5f : 1.0f;
		fin.measured_lux = 200.0f;
		fin.measured_cct = 5000.0f;
		fin.measured_wb[0] = 2.2f; fin.measured_wb[1] = 1.0f; fin.measured_wb[2] = 1.9f;
		fin.measured_drc = 1.0f;
		struct cam_video_zoom_frame_out fout;
		assert(cam_video_multicam_zoom_step(&vz_adv, &fin, &fout));
		assert(!fout.frame_dropped_stale);
		if (i > 0u) assert(fout.paced_pts_ns > prev_p);
		prev_p = fout.paced_pts_ns;
		int64_t ad = (fout.av_drift_ns >= 0LL) ? fout.av_drift_ns : -fout.av_drift_ns;
		assert(ad <= 2000000LL);
	}
	assert(vz_adv.max_abs_drift_ns <= 2000000ULL && vz_adv.pts_reanchors >= 2ULL);

	printf("  [2A] 4K60 HLG / 4K30 PQ / 1080p60 P3 video zoom pacing (hdr_jitter_max=%.2f ms, av_drift_max=%.3f ms <= 2.0 ms) PASS\n",
	    (double)global_hdr_jit_max / 1e6, (double)global_av_drift_max / 1e6);
}

/* ---- Test 2B: HDR BT.2020 P010 & Display P3 Live Render, Zero Blowout & Gamut Parity ---- */
static void
test_2b_hdr_p010_and_p3_color_and_zero_blowout(void)
{
	/* 1. Canonical ColorSpace -> (isp_hdr_mode, isp_color_gamut) pairing */
	enum isp_color_gamut g = ISP_GAMUT_SRGB;
	assert(isp_hdr_mode_for_color_space(CAM_CS_SRGB, false, &g) == ISP_HDR_SDR_709 && g == ISP_GAMUT_SRGB);
	assert(isp_hdr_mode_for_color_space(CAM_CS_DISPLAY_P3, false, &g) == ISP_HDR_SDR_709 && g == ISP_GAMUT_DISPLAY_P3);
	assert(isp_hdr_mode_for_color_space(CAM_CS_DISPLAY_P3, true, &g) == ISP_HDR_SDR_709 && g == ISP_GAMUT_DISPLAY_P3);
	assert(isp_hdr_mode_for_color_space(CAM_CS_BT2020_HLG, true, &g) == ISP_HDR_BT2020_HLG && g == ISP_GAMUT_BT2020);
	assert(isp_hdr_mode_for_color_space(CAM_CS_BT2020_PQ, true, &g) == ISP_HDR_BT2020_PQ && g == ISP_GAMUT_BT2020);
	/* Non-P010 8-bit fallback for HLG/PQ safely resolves to SDR_709 */
	assert(isp_hdr_mode_for_color_space(CAM_CS_BT2020_HLG, false, &g) == ISP_HDR_SDR_709 && g == ISP_GAMUT_SRGB);

	/* 2. Cross-lens gamut matrix consistency across 0.5x UW (s3), 1x Wide (s1), 2x ISZ (s1) */
	static const uint32_t video_sensors[2] = { 3u, 1u };
	static const float test_ccts[3] = { 2856.0f, 5000.0f, 6500.0f };
	/* Realistic Macbeth-like in-gamut sensor patches (strictly inside [0.10..0.85] in sRGB/P3/BT.2020) */
	static const float patches[5][3] = {
		{ 0.40f, 0.40f, 0.40f }, /* neutral D50 grey */
		{ 0.50f, 0.42f, 0.36f }, /* warm skin tone */
		{ 0.52f, 0.34f, 0.30f }, /* terracotta red */
		{ 0.36f, 0.42f, 0.52f }, /* sky blue */
		{ 0.38f, 0.46f, 0.36f }, /* foliage green */
	};
	float max_gamut_de00 = 0.0f;
	for (int si = 0; si < 2; si++) {
		uint32_t s = video_sensors[si];
		for (int ci = 0; ci < 3; ci++) {
			float cct = test_ccts[ci];
			float ccm_srgb[9], ccm_p3[9], ccm_2020[9];
			assert(cam_sensor_stock_ccm_for_space(s, cct, CAM_CS_SRGB, ccm_srgb));
			assert(cam_sensor_stock_ccm_for_space(s, cct, CAM_CS_DISPLAY_P3, ccm_p3));
			assert(cam_sensor_stock_ccm_for_space(s, cct, CAM_CS_BT2020_HLG, ccm_2020));

			/* Verify exact parity between camera_m3 cam_sensor_stock_ccm_for_space and camera_isp isp_compose_gamut_ccm */
			float isp_p3[9], isp_2020[9];
			assert(isp_compose_gamut_ccm(ccm_srgb, ISP_GAMUT_DISPLAY_P3, isp_p3));
			assert(isp_compose_gamut_ccm(ccm_srgb, ISP_GAMUT_BT2020, isp_2020));
			for (int k = 0; k < 9; k++) {
				assert(fabsf(isp_p3[k] - ccm_p3[k]) < 1e-4f);
				assert(fabsf(isp_2020[k] - ccm_2020[k]) < 1e-4f);
			}

			float wb1[3] = { 1.0f, 1.0f, 1.0f };
			for (int pi = 0; pi < 5; pi++) {
				float rgb_s[3], rgb_p3[3], rgb_20[3], back_p3[3], back_20[3];
				assert(cam_sensor_eval_linear_gamut_safe(patches[pi], wb1, ccm_srgb, rgb_s));
				assert(cam_sensor_eval_linear_gamut_safe(patches[pi], wb1, ccm_p3, rgb_p3));
				assert(cam_sensor_eval_linear_gamut_safe(patches[pi], wb1, ccm_2020, rgb_20));
				assert(cam_color_convert_linear_gamut(rgb_p3, CAM_CS_DISPLAY_P3, CAM_CS_SRGB, back_p3));
				assert(cam_color_convert_linear_gamut(rgb_20, CAM_CS_BT2020_HLG, CAM_CS_SRGB, back_20));
				float de_p3 = cam_color_delta_e00_srgb(rgb_s, back_p3);
				float de_20 = cam_color_delta_e00_srgb(rgb_s, back_20);
				if (de_p3 > max_gamut_de00) max_gamut_de00 = de_p3;
				if (de_20 > max_gamut_de00) max_gamut_de00 = de_20;
				assert(de_p3 < 0.05f && de_20 < 0.05f);
			}
		}
	}

	/* 3. Live RAW10 -> 10-bit P010 (HLG / PQ / P3) & NV12 (P3) render + P010 EIS warp + highlight fidelity */
	const uint32_t W = 128u, H = 96u;
	const uint32_t RAW_STRIDE = (W * 5u) / 4u;
	uint8_t *raw10 = (uint8_t *)calloc(1u, (size_t)RAW_STRIDE * H);
	uint16_t *p010_y = (uint16_t *)calloc(1u, (size_t)W * H * sizeof(uint16_t));
	uint16_t *p010_uv = (uint16_t *)calloc(1u, (size_t)W * (H / 2u) * sizeof(uint16_t));
	uint16_t *eis_y = (uint16_t *)calloc(1u, (size_t)W * H * sizeof(uint16_t));
	uint16_t *eis_uv = (uint16_t *)calloc(1u, (size_t)W * (H / 2u) * sizeof(uint16_t));
	uint8_t *nv12_y = (uint8_t *)calloc(1u, (size_t)W * H);
	uint8_t *nv12_uv = (uint8_t *)calloc(1u, (size_t)W * (H / 2u));
	assert(raw10 && p010_y && p010_uv && eis_y && eis_uv && nv12_y && nv12_uv);

	struct isp isp;
	isp_init(&isp);
	float max_dead_pct = 0.0f;
	float max_chroma_err10 = 0.0f;

	for (int si = 0; si < 2; si++) {
		uint32_t s = video_sensors[si];
		float wb[3] = { (s == 3u) ? 2.15f : 2.38f, 1.0f, (s == 3u) ? 1.85f : 1.95f };
		float ccm_srgb[9];
		assert(cam_sensor_stock_ccm_at_cct(s, 5000.0f, ccm_srgb));

		struct redwood_camera_frame f;
		memset(&f, 0, sizeof(f));
		f.sensor = s;
		f.width = W;
		f.height = H;
		f.stride = RAW_STRIDE;
		f.bayer = sensor_bayer_for_id(s);
		f.black = 64u;
		f.gain = 0x100u;

		/* High-contrast scene: 0.01 dark background (10 nit in PQ), 0.85 bright white highlights */
		synth_high_contrast_raw10(raw10, W, H, RAW_STRIDE, f.bayer, f.black, wb, 0.01f, 0.85f);

		/* Render HLG BT.2020 & PQ BT.2020 10-bit P010 + native P010 EIS warp */
		const int p010_spaces[3] = { CAM_CS_BT2020_HLG, CAM_CS_BT2020_PQ, CAM_CS_DISPLAY_P3 };
		for (int m = 0; m < 3; m++) {
			enum isp_color_gamut gam = ISP_GAMUT_SRGB;
			enum isp_hdr_mode hmode = isp_hdr_mode_for_color_space(p010_spaces[m], true, &gam);
			isp_set_output_gamut(&isp, gam);
			assert(isp_reset_cross_sensor_color_state(&isp, wb, ccm_srgb, 1.0f, true));
			isp_render_p010(&isp, &f, raw10, p010_y, (size_t)W * 2u, p010_uv, (size_t)W * 2u,
			    W, H, 0u, H, true, hmode);

			struct isp_p010_highlight_metrics hm;
			assert(isp_eval_p010_highlight_fidelity(p010_y, (size_t)W * 2u,
			    p010_uv, (size_t)W * 2u, W, H, true, &hm));
			assert(hm.dead_white_pct == 0.0f);
			assert(hm.contrast >= 0.35f);
			assert(hm.max_hi_chroma_err10 <= 2.0f); /* <= 0.5 of an 8-bit LSB (< 0.2% of 10-bit range) */
			if (hm.dead_white_pct > max_dead_pct) max_dead_pct = hm.dead_white_pct;
			if (hm.max_hi_chroma_err10 > max_chroma_err10) max_chroma_err10 = hm.max_hi_chroma_err10;

			/* Run native P010 EIS sub-pixel + RS warp and verify zero blowout & LSB6 == 0 */
			struct cam_p010_eis_warp warp;
			assert(cam_p010_eis_compute_warp(W, H, W, H, 1.12f, 2.25f, -1.5f, 0.8f, -0.4f, &warp));
			assert(cam_p010_eis_apply_frame(&warp, p010_y, (size_t)W * 2u, p010_uv, (size_t)W * 2u,
			    eis_y, (size_t)W * 2u, eis_uv, (size_t)W * 2u));
			for (uint32_t px = 0; px < W * H; px++) {
				assert((eis_y[px] & 0x3Fu) == 0u);
			}
			struct isp_p010_highlight_metrics hm_eis;
			assert(isp_eval_p010_highlight_fidelity(eis_y, (size_t)W * 2u,
			    eis_uv, (size_t)W * 2u, W, H, true, &hm_eis));
			if (hm_eis.dead_white_pct != 0.0f || hm_eis.max_hi_chroma_err10 > 2.0f) {
				fprintf(stderr, "EIS P010 audit failed: sensor=%u mode=%d dead=%.4f max_y10=%u cerr10=%.2f\n",
				    s, m, hm_eis.dead_white_pct, hm_eis.max_y10, hm_eis.max_hi_chroma_err10);
			}
			assert(hm_eis.dead_white_pct == 0.0f && hm_eis.max_hi_chroma_err10 <= 2.0f);
		}

		/* Render 8-bit Display P3 NV12 & verify white-text fidelity */
		isp_set_output_gamut(&isp, ISP_GAMUT_DISPLAY_P3);
		assert(isp_reset_cross_sensor_color_state(&isp, wb, ccm_srgb, 1.0f, true));
		isp_render_nv12(&isp, &f, raw10, nv12_y, W, nv12_uv, W, W, H, 0u, H, true);
		struct isp_white_text_metrics wtm;
		assert(isp_eval_white_text_fidelity_nv12(nv12_y, W, nv12_uv, W, W, H, true, &wtm));
		assert(wtm.dead_white_pct == 0.0f && wtm.max_hi_chroma_err <= 1.0f);
	}

	/* 4. Over-driven pixel10 highlight roll-in chromaticity test (verify zero magenta/yellow cast) */
	struct redwood_camera_frame fov;
	memset(&fov, 0, sizeof(fov));
	fov.sensor = 1u;
	fov.width = W;
	fov.height = H;
	fov.stride = RAW_STRIDE;
	fov.bayer = sensor_bayer_for_id(1u);
	fov.black = 64u;
	fov.gain = 0x100u;
	float wb_hot[3] = { 2.4f, 1.0f, 1.9f };
	float ccm_hot[9];
	assert(cam_sensor_stock_ccm_at_cct(1u, 5000.0f, ccm_hot));
	/* Construct warm bright neutral highlight driven to 1.6x linear via WB+CCM */
	synth_high_contrast_raw10(raw10, W, H, RAW_STRIDE, fov.bayer, fov.black, wb_hot, 0.05f, 0.99f);
	isp_set_output_gamut(&isp, ISP_GAMUT_BT2020);
	assert(isp_reset_cross_sensor_color_state(&isp, wb_hot, ccm_hot, 1.8f, true));
	isp_render_p010(&isp, &fov, raw10, p010_y, (size_t)W * 2u, p010_uv, (size_t)W * 2u,
	    W, H, 0u, H, true, ISP_HDR_BT2020_HLG);
	struct isp_p010_highlight_metrics hm_hot;
	assert(isp_eval_p010_highlight_fidelity(p010_y, (size_t)W * 2u,
	    p010_uv, (size_t)W * 2u, W, H, true, &hm_hot));
	/* Proportional roll-in preserves exact neutral highlight chroma (<= 1.0 LSB in 10-bit!) */
	assert(hm_hot.max_hi_chroma_err10 <= 1.0f);

	isp_destroy(&isp);
	free(raw10); free(p010_y); free(p010_uv); free(eis_y); free(eis_uv); free(nv12_y); free(nv12_uv);
	printf("  [2B] HDR P010 (HLG/PQ) & Display P3 render + EIS warp (gamut_dE=%.4f, dead=%.2f%%, hi_chroma10=%.2f LSB) PASS\n",
	    max_gamut_de00, max_dead_pct, max_chroma_err10);
}

/* ---- Test 2C: Action-EIS Optical Lens Reconfiguration & Smooth Ramp-In ---- */
static void
test_2c_action_eis_lens_reconfig_continuity(void)
{
	/* 1. Verify exact NX789J calibrated lens optics table */
	float fov = 0.0f, ro = 0.0f;
	isp_lens_calibrated_optics(3u, false, &fov, &ro);
	assert(fabsf(fov - 115.0f) < 1e-4f && fabsf(ro - 0.01404f) < 1e-5f);
	isp_lens_calibrated_optics(1u, false, &fov, &ro);
	assert(fabsf(fov - 69.4f) < 1e-4f && fabsf(ro - 0.01637f) < 1e-5f);
	isp_lens_calibrated_optics(1u, true, &fov, &ro);
	assert(fabsf(fov - 38.6f) < 1e-4f && fabsf(ro - 0.01637f) < 1e-5f);
	isp_lens_calibrated_optics(2u, false, &fov, &ro);
	assert(fabsf(fov - 78.0f) < 1e-4f && fabsf(ro - 0.0280f) < 1e-5f);
	isp_lens_calibrated_optics(0u, false, &fov, &ro);
	assert(fabsf(fov - 72.0f) < 1e-4f && fabsf(ro - 0.0280f) < 1e-5f);

	/* 2. Verify fixed isp_eis_policy_for_sensor for OV50D40 UW (s3) == 0.01404 s (not 0.0280 s!) */
	struct isp_eis_policy pol;
	assert(isp_eis_policy_for_sensor(3u, 3840u, 2160u, 60000u, false, 0, true, 3, false, &pol));
	assert(pol.eligible && pol.want_action && fabsf(pol.default_readout_sec - 0.01404f) < 1e-5f);
	assert(isp_eis_policy_for_sensor(1u, 3840u, 2160u, 60000u, false, 0, true, 3, false, &pol));
	assert(pol.eligible && pol.want_action && fabsf(pol.default_readout_sec - 0.01637f) < 1e-5f);

	/* 3. Drive isp_action_eis_update with continuous SSC gyro across 1x Wide -> 0.5x UW -> 2x ISZ */
	struct isp_action_eis ae;
	isp_action_eis_reset(&ae, 69.4f, 0.01637f);

	const uint32_t W = 128u, H = 96u, STRIDE = (W * 5u) / 4u;
	uint8_t *raw10 = (uint8_t *)calloc(1u, (size_t)STRIDE * H);
	assert(raw10 != NULL);

	struct redwood_camera_frame f;
	memset(&f, 0, sizeof(f));
	f.width = W;
	f.height = H;
	f.stride = STRIDE;
	f.black = 64u;

	uint64_t t_ns = 1000000000ULL;
	float dx = 0.0f, dy = 0.0f, rsx = 0.0f, rsy = 0.0f;

	/* Phase 1: 10 frames on 1x Wide (s1) with handheld oscillation */
	f.sensor = 1u;
	f.bayer = 3u;
	for (int i = 0; i < 10; i++) {
		uint64_t next_t = t_ns + 16666667ULL;
		for (int g = 1; g <= 4; g++) {
			uint64_t gt = t_ns + (uint64_t)g * 4000000ULL;
			isp_action_eis_push_gyro(&ae, gt, 0.55f * sinf((float)i * 0.9f), -0.40f * cosf((float)i * 0.9f), 0.0f);
		}
		t_ns = next_t;
		assert(isp_action_eis_update(&ae, &f, raw10, t_ns, 1.18f, 16.0f, 12.0f, &dx, &dy, &rsx, &rsy));
		assert(isfinite(dx) && isfinite(dy) && isfinite(rsx) && isfinite(rsy));
		assert(fabsf(dx) <= 16.001f && fabsf(dy) <= 12.001f);
	}
	assert(fabsf(ae.fov_deg - 69.4f) < 1e-3f && fabsf(ae.readout_sec - 0.01637f) < 1e-5f);

	/* Phase 2: Cross-sensor switch to 0.5x UW (s3) -> automatic optical reconfig + Frame 0 zero output */
	f.sensor = 3u;
	f.bayer = 0u;
	for (int i = 0; i < 6; i++) {
		uint64_t next_t = t_ns + 16666667ULL;
		for (int g = 1; g <= 4; g++) {
			uint64_t gt = t_ns + (uint64_t)g * 4000000ULL;
			isp_action_eis_push_gyro(&ae, gt, 0.65f, -0.45f, 0.0f);
		}
		t_ns = next_t;
		assert(isp_action_eis_update(&ae, &f, raw10, t_ns, 1.18f, 16.0f, 12.0f, &dx, &dy, &rsx, &rsy));
		assert(fabsf(ae.fov_deg - 115.0f) < 1e-3f);
		assert(fabsf(ae.readout_sec - 0.01404f) < 1e-5f);
		if (i == 0) {
			/* Cut frame 0 MUST emit exact 0 shift/skew so there is zero optical pop */
			assert(fabsf(dx) < 1e-6f && fabsf(dy) < 1e-6f);
			assert(fabsf(rsx) < 1e-6f && fabsf(rsy) < 1e-6f);
		} else {
			assert(fabsf(dx) <= 16.001f && fabsf(dy) <= 12.001f);
		}
	}
	assert(ae.lens_reconfig_count >= 1u);

	/* Phase 3: Explicit same-sensor 1x -> 2x ISZ optical reconfig -> fov drops 69.4 -> 38.6 deg */
	isp_action_eis_reconfigure_lens(&ae, 1u, true);
	assert(fabsf(ae.fov_deg - 38.6f) < 1e-3f && fabsf(ae.readout_sec - 0.01637f) < 1e-5f);
	assert(ae.last_isz && ae.switch_ramp_step == 1u);
	f.sensor = 1u;
	f.bayer = 3u;
	for (int i = 0; i < 5; i++) {
		uint64_t next_t = t_ns + 16666667ULL;
		for (int g = 1; g <= 4; g++) {
			uint64_t gt = t_ns + (uint64_t)g * 4000000ULL;
			isp_action_eis_push_gyro(&ae, gt, 0.50f, -0.35f, 0.0f);
		}
		t_ns = next_t;
		assert(isp_action_eis_update(&ae, &f, raw10, t_ns, 1.18f, 16.0f, 12.0f, &dx, &dy, &rsx, &rsy));
		assert(isfinite(dx) && isfinite(dy) && isfinite(rsx) && isfinite(rsy));
		assert(fabsf(dx) <= 16.001f && fabsf(dy) <= 12.001f);
	}
	assert(ae.switch_ramp_step == 0u); /* ramp completed back to steady 1.0x */

	free(raw10);
	printf("  [2C] Action-EIS lens optical reconfig (115.0/14.04ms <-> 69.4/16.37ms <-> 38.6/16.37ms, reconfigs=%u) PASS\n",
	    ae.lens_reconfig_count);
}

/* ---- Test 2D: Cross-Lens Zero-Blowout AE/AWB Guard, N+2 Gating & Boundary Guards ---- */
static void
test_2d_cross_lens_ae_awb_zero_blowout_and_n2_gate(void)
{
	struct cam_video_multicam_zoom vz;
	cam_video_multicam_zoom_init(&vz, 1u, 60u, CAM_CS_BT2020_HLG);

	uint64_t t_ns = 20000000000ULL;
	/* Warm up 5 frames on 1x Wide in a high-contrast scene (bright highlights at 0.86) */
	for (uint32_t i = 0; i < 5u; i++) {
		struct cam_video_zoom_frame_in fin;
		memset(&fin, 0, sizeof(fin));
		fin.raw_pts_ns = t_ns + (uint64_t)i * 16666667ULL;
		fin.sensor_seq = i + 1ULL;
		fin.frame_sensor = 1u;
		fin.width = 3840u; fin.height = 2160u;
		fin.pixel_format = 0x78343230u;
		fin.stab_mode = 3;
		fin.requested_zoom = 1.0f;
		fin.measured_lux = 180.0f;
		fin.measured_cct = 5000.0f;
		fin.measured_ev_err_stops = 0.0f;
		fin.measured_bright_frac = 0.86f;
		fin.measured_wb[0] = 2.38f; fin.measured_wb[1] = 1.0f; fin.measured_wb[2] = 1.95f;
		fin.measured_drc = 1.10f;
		struct cam_video_zoom_frame_out fout;
		assert(cam_video_multicam_zoom_step(&vz, &fin, &fout));
		assert(!fout.frame_dropped_stale);
		assert(fin.measured_bright_frac * fout.effective_ev_scale <= CAM_VIDEO_ZOOM_HI_CEILING + 1e-4f);
	}

	/* Now cut 1x Wide -> 0.5x UW with hot highlight (0.86) + positive AE err (+1.21 EV) */
	uint32_t clamped_frames = 0u;
	uint32_t gated_frames = 0u;
	float prev_wb_r = 0.0f;
	for (uint32_t i = 5u; i < 20u; i++) {
		struct cam_video_zoom_frame_in fin;
		memset(&fin, 0, sizeof(fin));
		fin.raw_pts_ns = t_ns + (uint64_t)i * 16666667ULL;
		fin.sensor_seq = (i - 5u) + 1ULL;
		fin.frame_sensor = 3u;
		fin.width = 3840u; fin.height = 2160u;
		fin.pixel_format = 0x78343230u;
		fin.stab_mode = 3;
		fin.requested_zoom = 0.5f;
		fin.measured_lux = 180.0f;
		fin.measured_cct = 5000.0f;
		fin.measured_ev_err_stops = 1.21f; /* simulates 1x -> 0.5x target jump */
		fin.measured_bright_frac = (i == 5u) ? 0.96f : 0.86f;
		fin.measured_wb[0] = 2.15f; fin.measured_wb[1] = 1.0f; fin.measured_wb[2] = 1.85f;
		fin.measured_drc = 1.10f;

		struct cam_video_zoom_frame_out fout;
		assert(cam_video_multicam_zoom_step(&vz, &fin, &fout));
		assert(!fout.frame_dropped_stale);
		assert(fout.active_sensor == 3u);
		if (fout.highlight_clamped) clamped_frames++;
		if (fout.ae_gated) gated_frames++;

		/* Strict zero-blowout invariant: highlight * effective_ev_scale <= 0.9201 */
		assert(fin.measured_bright_frac * fout.effective_ev_scale <= CAM_VIDEO_ZOOM_HI_CEILING + 1e-4f);
		/* Strict zero-blowout AE command invariant: highlight * 2^ae_delta <= 0.9201 */
		assert(fin.measured_bright_frac * powf(2.0f, fout.ae_ev_delta_stops) <=
		    ((fin.measured_bright_frac >= CAM_VIDEO_ZOOM_HI_CEILING) ? fin.measured_bright_frac + 1e-4f
		                                                             : CAM_VIDEO_ZOOM_HI_CEILING + 1e-4f));
		if (i == 5u) {
			assert(fout.cross_sensor_switch && fout.lsc_invalidated);
			assert(fout.highlight_clamped && fout.ae_ev_delta_stops <= 1e-6f);
			prev_wb_r = fout.effective_wb[0];
		} else {
			/* Smooth WB step without snap flash */
			float step_pct = fabsf(fout.effective_wb[0] - prev_wb_r) / prev_wb_r * 100.0f;
			assert(step_pct <= 25.0f);
			prev_wb_r = fout.effective_wb[0];
		}
	}
	assert(clamped_frames >= 3u && vz.highlight_clamp_count >= 3u);
	assert(gated_frames >= 2u); /* OV50D40 N+2 exp_pipe actively gated in-flight AE commands */

	/* Boundary / NULL / NaN / Inf safety guards */
	struct cam_video_zoom_frame_in bad;
	struct cam_video_zoom_frame_out bout;
	memset(&bad, 0, sizeof(bad));
	assert(!cam_video_multicam_zoom_step(NULL, &bad, &bout));
	assert(!cam_video_multicam_zoom_step(&vz, NULL, &bout));
	assert(!cam_video_multicam_zoom_step(&vz, &bad, NULL));
	assert(!cam_video_multicam_zoom_step(&vz, &bad, &bout)); /* raw_pts_ns == 0 rejected */

	bad.raw_pts_ns = t_ns + 30ULL * 16666667ULL;
	bad.sensor_seq = 99ULL;
	bad.frame_sensor = CAM_VIDEO_ZOOM_SENSOR_AUTO;
	bad.width = 1920u; bad.height = 1080u;
	bad.pixel_format = 0x78343230u;
	bad.stab_mode = 3;
	bad.requested_zoom = NAN;
	bad.measured_lux = INFINITY;
	bad.measured_cct = NAN;
	bad.measured_ev_err_stops = INFINITY;
	bad.measured_bright_frac = NAN;
	bad.measured_wb[0] = NAN; bad.measured_wb[1] = NAN; bad.measured_wb[2] = INFINITY;
	bad.measured_drc = NAN;
	bad.eis_req_dx_px = NAN; bad.eis_req_dy_px = INFINITY;
	bad.eis_req_rs_x_px = -INFINITY; bad.eis_req_rs_y_px = NAN;
	assert(cam_video_multicam_zoom_step(&vz, &bad, &bout));
	assert(isfinite(bout.effective_ev_scale) && isfinite(bout.effective_wb[0]) &&
	    isfinite(bout.effective_wb[2]) && isfinite(bout.eis_dx_px) && isfinite(bout.eis_rs_y_px));

	struct isp_p010_highlight_metrics dummy_hm;
	assert(!isp_eval_p010_highlight_fidelity(NULL, 64u, NULL, 64u, 32u, 32u, true, &dummy_hm));
	assert(!isp_eval_p010_highlight_fidelity((const uint16_t *)&dummy_hm, 63u,
	    (const uint16_t *)&dummy_hm, 64u, 32u, 32u, true, &dummy_hm));

	printf("  [2D] 1x->0.5x zero-blowout guard (clamped=%u, N+2_gated=%u, 0 NaN/OOB/leak) PASS\n",
	    clamped_frames, gated_frames);
}

int
main(void)
{
	test_2a_video_zoom_pacing_4k30_4k60_1080p60();
	test_2b_hdr_p010_and_p3_color_and_zero_blowout();
	test_2c_action_eis_lens_reconfig_continuity();
	test_2d_cross_lens_ae_awb_zero_blowout_and_n2_gate();
	printf("ALL WAVE 18 GATE 2 TESTS PASSED\n");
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

static void *
tsan18_worker(void *arg)
{
	int tid = *(int *)arg;
	struct cam_video_multicam_zoom vz;
	cam_video_multicam_zoom_init(&vz, (tid & 1) ? 3u : 1u, (tid & 2) ? 30u : 60u,
	    (tid % 3 == 0) ? CAM_CS_BT2020_HLG : ((tid % 3 == 1) ? CAM_CS_BT2020_PQ : CAM_CS_DISPLAY_P3));

	struct isp_av_sync av;
	uint64_t nom = (tid & 2) ? 33333333ULL : 16666667ULL;
	isp_av_sync_reset(&av, nom, 2000000LL);

	struct isp_action_eis ae;
	isp_action_eis_reset(&ae, 69.4f, 0.01637f);

	struct isp isp;
	isp_init(&isp);

	const uint32_t W = 96u, H = 64u, STRIDE = (W * 5u) / 4u;
	uint8_t *raw10 = (uint8_t *)calloc(1u, (size_t)STRIDE * H);
	uint16_t *py = (uint16_t *)calloc(1u, (size_t)W * H * sizeof(uint16_t));
	uint16_t *puv = (uint16_t *)calloc(1u, (size_t)W * (H / 2u) * sizeof(uint16_t));
	uint16_t *dy = (uint16_t *)calloc(1u, (size_t)W * H * sizeof(uint16_t));
	uint16_t *duv = (uint16_t *)calloc(1u, (size_t)W * (H / 2u) * sizeof(uint16_t));
	assert(raw10 && py && puv && dy && duv);
	memset(raw10, 0x60, (size_t)STRIDE * H);

	struct redwood_camera_frame f;
	memset(&f, 0, sizeof(f));
	f.width = W; f.height = H; f.stride = STRIDE; f.black = 64u; f.gain = 0x100u;

	uint64_t base = 30000000000ULL + (uint64_t)tid * 1000000000ULL;
	for (uint32_t i = 0; i < 80u; i++) {
		uint64_t r_ns = base + (uint64_t)i * nom;
		struct cam_video_zoom_frame_in fin;
		memset(&fin, 0, sizeof(fin));
		fin.raw_pts_ns = r_ns;
		fin.sensor_seq = i + 1ULL;
		fin.frame_sensor = CAM_VIDEO_ZOOM_SENSOR_AUTO;
		fin.width = 3840u; fin.height = 2160u;
		fin.pixel_format = (tid % 3 == 2) ? 0x34323076u : 0x78343230u;
		fin.stab_mode = 3;
		fin.requested_zoom = (i < 25u) ? 1.0f : ((i < 55u) ? 0.5f : 2.0f);
		fin.measured_lux = 220.0f;
		fin.measured_cct = 5200.0f;
		fin.measured_bright_frac = 0.78f;
		fin.measured_wb[0] = 2.25f; fin.measured_wb[1] = 1.0f; fin.measured_wb[2] = 1.90f;
		fin.measured_drc = 1.05f;
		fin.eis_req_dx_px = 4.0f; fin.eis_req_dy_px = -3.0f;

		struct cam_video_zoom_frame_out fout;
		assert(cam_video_multicam_zoom_step(&vz, &fin, &fout));
		assert(!fout.frame_dropped_stale && fout.hdr_jitter_ns == 0ULL);

		if (fout.cross_sensor_switch) {
			isp_av_sync_on_sensor_switch(&av, fout.active_sensor, nom);
		}
		(void)isp_av_sync_step(&av, r_ns, i + 1ULL, nom);

		isp_action_eis_push_gyro(&ae, r_ns, 0.35f, -0.25f, 0.0f);
		f.sensor = fout.active_sensor;
		f.bayer = (f.sensor == 1u) ? 3u : 0u;
		float dx = 0.0f, dy_o = 0.0f, rsx = 0.0f, rsy = 0.0f;
		assert(isp_action_eis_update(&ae, &f, raw10, r_ns, 1.18f, 8.0f, 6.0f, &dx, &dy_o, &rsx, &rsy));

		if ((i % 10u) == 0u) {
			enum isp_color_gamut gam = ISP_GAMUT_SRGB;
			enum isp_hdr_mode hm = isp_hdr_mode_for_color_space(vz.color_space, true, &gam);
			isp_set_output_gamut(&isp, gam);
			float srgb_ccm[9];
			assert(cam_sensor_stock_ccm_at_cct(f.sensor, 5200.0f, srgb_ccm));
			assert(isp_reset_cross_sensor_color_state(&isp, fout.effective_wb, srgb_ccm, 1.0f, true));
			isp_render_p010(&isp, &f, raw10, py, (size_t)W * 2u, puv, (size_t)W * 2u,
			    W, H, 0u, H, true, hm);
			struct cam_p010_eis_warp warp;
			assert(cam_p010_eis_compute_warp(W, H, W, H, 1.10f, 1.0f, -1.0f, 0.5f, 0.0f, &warp));
			assert(cam_p010_eis_apply_frame(&warp, py, (size_t)W * 2u, puv, (size_t)W * 2u,
			    dy, (size_t)W * 2u, duv, (size_t)W * 2u));
			struct isp_p010_highlight_metrics hmet;
			assert(isp_eval_p010_highlight_fidelity(dy, (size_t)W * 2u, duv, (size_t)W * 2u,
			    W, H, true, &hmet));
		}
	}
	assert(vz.hdr_jitter_max_ns == 0ULL && vz.max_abs_drift_ns <= 2000000ULL);
	assert(av.max_abs_drift_ns <= 2000000ULL);

	isp_destroy(&isp);
	free(raw10); free(py); free(puv); free(dy); free(duv);
	return NULL;
}

int
main(void)
{
	pthread_t th[4];
	int ids[4] = { 0, 1, 2, 3 };
	for (int i = 0; i < 4; i++) assert(pthread_create(&th[i], NULL, tsan18_worker, &ids[i]) == 0);
	for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);
	printf("ALL WAVE 18 GATE 3 TSAN STRESS TESTS PASSED\n");
	return 0;
}
'''


def make_ioccom_stub(tdir: Path) -> None:
    (tdir / "sys").mkdir(exist_ok=True)
    (tdir / "sys" / "ioccom.h").write_text("#include <sys/ioctl.h>\n", encoding="utf-8")


def gate2_asan_ubsan(compilers: list[str]) -> None:
    print("=== Gate 2: Multi-Compiler ASan+LSan+UBSan (-std=c11 -O2 -Wall -Wextra -Werror) ===")
    userland = ROOT / "userland"
    bsd_sys = ROOT / "patches/xnu-12377/added/bsd/sys"
    srcs = [
        str(userland / "camera_isp.c"),
        str(userland / "camera_m3.c"),
    ]
    with tempfile.TemporaryDirectory(prefix="w18_asan_") as td:
        tdir = Path(td)
        make_ioccom_stub(tdir)
        harness = tdir / "harness_w18.c"
        harness.write_text(GATE2_HARNESS_C, "utf-8")
        for cc in compilers:
            bin_path = tdir / f"w18_asan_{Path(cc).name}"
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
            assert "ALL WAVE 18 GATE 2 TESTS PASSED" in out
            print(out.strip())
            print(f"  [PASS] Gate 2 ({Path(cc).name}): ASan+LSan+UBSan clean")


def gate3_tsan(compilers: list[str]) -> None:
    print("=== Gate 3: Multi-Compiler ThreadSanitizer (TSan) Stress ===")
    userland = ROOT / "userland"
    bsd_sys = ROOT / "patches/xnu-12377/added/bsd/sys"
    srcs = [
        str(userland / "camera_isp.c"),
        str(userland / "camera_m3.c"),
    ]
    setarch = shutil.which("setarch")
    arch = platform.machine() or "x86_64"
    with tempfile.TemporaryDirectory(prefix="w18_tsan_") as td:
        tdir = Path(td)
        make_ioccom_stub(tdir)
        harness = tdir / "tsan_w18.c"
        harness.write_text(GATE3_TSAN_HARNESS_C, "utf-8")
        for cc in compilers:
            bin_path = tdir / f"w18_tsan_{Path(cc).name}"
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
            assert "ALL WAVE 18 GATE 3 TSAN STRESS TESTS PASSED" in out
            print(f"  [PASS] Gate 3 ({Path(cc).name}): TSan 0 data races")


def gate4_arm64e_ios_cross_compile() -> None:
    print("=== Gate 4: Real iOS arm64e Cross-Compile & 0 PrivateFrameworks Audit ===")
    if not ARM64E_CLANG.is_file() or not IOS_SDK.is_dir():
        print("  [SKIP] Gate 4: arm64e clang-24 or iPhoneOS.sdk not present on this host")
        return
    userland = ROOT / "userland"
    bsd_sys = ROOT / "patches/xnu-12377/added/bsd/sys"
    with tempfile.TemporaryDirectory(prefix="w18_arm64e_") as td:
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
    print("=== WAVE 18 HOST VERIFICATION SUITE: ALL GATES PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
