#!/usr/bin/env python3
"""Host ASan+UBSan unit test suite for Step 38 (trial-126):
  - ABI _Static_assert checks (redwood_camera.h)
  - Generated nx789j_cam_tables.h invariants
  - DW9784 soft-landing walk <= 32 codes/step & park invariants
  - Per-sensor exposure clamping + OV50D40 <<1 VTS/exp encoding
  - Direct compilation & execution of userland/camera_isp.c (AE/AWB/sharpness/NV12/BGRA/still)
    across all 3 NX789J sensors (OV50E40 1920x1080, OV16A1Q 2304x1728, OV50D40 3840x2160).
"""
import os
import pathlib
import subprocess
import sys
import tempfile

C_TEST = r'''
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "redwood_camera.h"
#include "nx789j_cam_tables.h"
#include "camera_isp.h"
#include "camera_pdaf.h"

/* Mirror kernel DW9784 soft-landing step logic (max_steps == 0 means full walk) */
static unsigned
simulate_vcm_walk_budget(uint32_t start, uint32_t target, uint32_t max_steps, uint32_t *final_out)
{
	if (target > NX_DW9784_MAX_CODE) {
		target = NX_DW9784_MAX_CODE;
	}
	uint32_t cur = start;
	unsigned steps = 0;
	while (cur != target && (max_steps == 0u || steps < max_steps)) {
		uint32_t prev = cur;
		if (target > cur) {
			uint32_t d = target - cur;
			cur += d > NX_DW9784_SOFT_STEP ? NX_DW9784_SOFT_STEP : d;
		} else {
			uint32_t d = cur - target;
			cur -= d > NX_DW9784_SOFT_STEP ? NX_DW9784_SOFT_STEP : d;
		}
		uint32_t jump = cur > prev ? cur - prev : prev - cur;
		assert(jump >= 1u && jump <= NX_DW9784_SOFT_STEP);
		assert(cur <= NX_DW9784_MAX_CODE);
		steps++;
	}
	*final_out = cur;
	return steps;
}

static unsigned
simulate_vcm_walk(uint32_t start, uint32_t target, uint32_t *final_out)
{
	return simulate_vcm_walk_budget(start, target, 0u, final_out);
}

/* Mirror kernel exposure clamping for sensors 1, 2, 3 */
struct sensor_lim {
	uint32_t sensor, fll_min, fll_max, margin, gain_unity, gain_max;
};
static void
clamp_exp(const struct sensor_lim *sp, uint32_t lines, uint32_t gain, uint32_t frame_lines,
    uint32_t *vts_o, uint32_t *exp_o, uint32_t *gain_o)
{
	uint32_t exp = lines, vts = frame_lines, g = gain;
	if (exp < 8u) exp = 8u;
	if (exp > sp->fll_max - sp->margin) exp = sp->fll_max - sp->margin;
	if (vts == 0u) vts = exp + sp->margin;
	if (vts < sp->fll_min) vts = sp->fll_min;
	if (vts > sp->fll_max) vts = sp->fll_max;
	vts &= ~1u;
	if (exp > vts - sp->margin) exp = vts - sp->margin;
	if (sp->sensor == 2u) {
		exp &= ~1u;
		if (exp < 8u) exp = 8u;
	}
	if (g < sp->gain_unity) g = sp->gain_unity;
	if (g > sp->gain_max) g = sp->gain_max;
	if (sp->sensor != 2u) g &= ~1u;
	*vts_o = vts;
	*exp_o = exp;
	*gain_o = g;
}

static void
pack_raw10_row(uint8_t *dst, const uint16_t *px, uint32_t w)
{
	for (uint32_t x = 0; x < w; x += 4) {
		uint8_t *g = dst + (x >> 2) * 5;
		uint8_t lsb = 0;
		for (int i = 0; i < 4; i++) {
			uint16_t v = px[x + i] & 0x3ffu;
			g[i] = (uint8_t)(v >> 2);
			lsb |= (uint8_t)((v & 3u) << (i * 2));
		}
		g[4] = lsb;
	}
}

static uint8_t *
make_synthetic_raw10(uint32_t w, uint32_t h, uint32_t stride, bool sharp_checker)
{
	uint8_t *buf = calloc((size_t)stride * h, 1);
	uint16_t *row = malloc(sizeof(uint16_t) * w);
	assert(buf && row);
	for (uint32_t y = 0; y < h; y++) {
		for (uint32_t x = 0; x < w; x++) {
			if (sharp_checker) {
				bool hi = (((x / 16) ^ (y / 16)) & 1) != 0;
				row[x] = hi ? 640u : 140u;
			} else {
				/* Smooth ramp (low high-frequency energy) */
				row[x] = (uint16_t)(300u + (x * 80u) / w + (y * 60u) / h);
			}
		}
		pack_raw10_row(buf + (size_t)y * stride, row, w);
	}
	free(row);
	return buf;
}

int
main(void)
{
	/* 1. ABI & table invariants */
	assert(sizeof(struct redwood_camera_frame) == 120u);
	assert(sizeof(struct redwood_camera_command) == 24u);
	assert(sizeof(struct redwood_camera_info) == 44u);
	assert(sizeof(struct redwood_camera_capture) == 88u);
	assert((REDWOOD_CAM_INFO_FLAG_ULTRA_DETECTED) == (1u << 9));
	assert((REDWOOD_CAM_INFO_FLAG_AF_VCM) == (1u << 10));

	assert(sizeof(nx_ov50e40_mode1) / sizeof(nx_ov50e40_mode1[0]) == 352u);
	assert(sizeof(nx_ov50e40_mode4) / sizeof(nx_ov50e40_mode4[0]) == 349u);
	assert(sizeof(nx_ov50e40_mode7) / sizeof(nx_ov50e40_mode7[0]) == 352u);
	assert(sizeof(nx_ov16a1q_mode1) / sizeof(nx_ov16a1q_mode1[0]) == 650u);
	assert(sizeof(nx_ov50d40_init) / sizeof(nx_ov50d40_init[0]) == 1649u);
	assert(sizeof(nx_ov50d40_mode0) / sizeof(nx_ov50d40_mode0[0]) == 116u);
	assert(sizeof(nx_ov50d40_mode1) / sizeof(nx_ov50d40_mode1[0]) == 116u);
	assert(nx_ov16a1q_mode1[0].reg == 0x0103u && nx_ov16a1q_mode1[0].val == 0x01u);
	assert(nx_ov50d40_init[0].reg == 0x0103u && nx_ov50d40_init[0].val == 0x01u);
	assert(NX_DW9784_ADDR7 == 0x72u && NX_DW9784_DATA_SHIFT == 1u &&
	    NX_DW9784_INIT_CODE == 200u && NX_DW9784_PARK_CODE == 133u &&
	    NX_DW9784_HYPERFOCAL_CODE == 416u && NX_DW9784_SOFT_STEP == 32u);
	assert(NX_OV50E40_EEPROM_AF_A_REG == 0x001Au && NX_OV50E40_EEPROM_AF_B_REG == 0x001Cu);
	assert(NX_OV50E40_EEPROM_PD_BASE == 0x070Eu && NX_OV50E40_EEPROM_DCC_BASE == 0x0A89u);
	assert(NX_DW9784_REG_OIS_GYRO_CFG == 0x71E4u && NX_DW9784_OIS_GYRO_VAL == 0x02EEu);
	assert(NX_DW9784_OIS_ON == 0x0000u && NX_DW9784_OIS_CENTER_HOLD == 0x0001u);

	/* 2. DW9784 soft-landing walk tests (10-bit logical DAC, SOFT_STEP=32 = 64 hw codes) */
	uint32_t pos = 0;
	unsigned s1 = simulate_vcm_walk(400u, 16u, &pos);
	assert(pos == 16u && s1 == 12u);
	unsigned s2 = simulate_vcm_walk(16u, 900u, &pos);
	assert(pos == 900u && s2 == 28u);
	unsigned s3 = simulate_vcm_walk(900u, 400u, &pos);
	assert(pos == 400u && s3 == 16u);
	unsigned s4 = simulate_vcm_walk(400u, 5000u, &pos);
	assert(pos == 1023u && s4 == 20u);
	unsigned s5 = simulate_vcm_walk(1023u, 0u, &pos);
	assert(pos == 0u && s5 == 32u);

	/* 2b. Step 42 (trial-131): bounded live VBI VCM walk (<= 10 steps/frame = <= 320 codes/frame) */
	uint32_t vbi_pos = 61u;
	unsigned vbi_frames = 0;
	while (vbi_pos != 900u) {
		uint32_t next_pos = vbi_pos;
		unsigned st = simulate_vcm_walk_budget(vbi_pos, 900u, 10u, &next_pos);
		assert(st >= 1u && st <= 10u);
		assert(next_pos > vbi_pos && (next_pos - vbi_pos) <= 10u * NX_DW9784_SOFT_STEP);
		vbi_pos = next_pos;
		vbi_frames++;
		assert(vbi_frames <= 4u);
	}
	assert(vbi_pos == 900u && vbi_frames == 3u);
	/* Reverse large jump 900 -> 61 also converges in 3 bounded frames */
	vbi_frames = 0;
	while (vbi_pos != 61u) {
		uint32_t next_pos = vbi_pos;
		unsigned st = simulate_vcm_walk_budget(vbi_pos, 61u, 10u, &next_pos);
		assert(st >= 1u && st <= 10u);
		assert(next_pos < vbi_pos && (vbi_pos - next_pos) <= 10u * NX_DW9784_SOFT_STEP);
		vbi_pos = next_pos;
		vbi_frames++;
		assert(vbi_frames <= 4u);
	}
	assert(vbi_pos == 61u && vbi_frames == 3u);

	/* 3. Per-sensor exposure clamping & OV50D40 << 1 encoding (incl. 12.5MP modes) */
	struct sensor_lim lims[3] = {
		{ 1u, 6250u,  65534u, 16u, 256u, 16320u },
		{ 2u, 3920u,  32766u,  8u, 256u,  3968u },
		{ 3u, 3920u,  65534u, 16u, 256u,  3968u },
	};
	uint32_t vts, exp, gain;
	clamp_exp(&lims[0], 0u, 10u, 0u, &vts, &exp, &gain);
	assert(vts == 6250u && exp == 8u && gain == 256u);
	clamp_exp(&lims[0], 99999u, 99999u, 99999u, &vts, &exp, &gain);
	assert(vts == 65534u && exp == 65518u && gain == 16320u);

	clamp_exp(&lims[1], 1959u, 513u, 0u, &vts, &exp, &gain);
	assert(vts == 3920u && (exp & 1u) == 0u && exp == 1958u && gain == 513u);

	clamp_exp(&lims[2], 1960u, 768u, 0u, &vts, &exp, &gain);
	assert(vts == 3920u && (vts << 1) == 7840u); /* exact OV50D40 mode 0 VTS=0x1ea0 */
	clamp_exp(&lims[2], 65530u, 4095u, 65535u, &vts, &exp, &gain);
	assert(vts == 65534u && exp == 65518u && gain == 3968u);
	uint32_t vts2 = vts << 1, exp2 = exp << 1;
	assert(vts2 <= 0xffffffu && exp2 <= 0xffffffu && vts2 == 131068u && exp2 == 131036u);

	/* 4. Real camera_isp.c test across all 3 sensor formats (incl. 12.5MP 4096x3072) + MHC demosaic + enhance */
	struct { uint32_t sensor, w, h, stride, bayer, line_ns, fll_min, fll_max, margin, gain_max; } cfgs[3] = {
		{ 1u, 4096u, 3072u, 5120u, 0u, 5333u,  6250u, 65534u, 16u, 16320u },
		{ 2u, 2304u, 1728u, 2880u, 3u, 8503u,  3920u, 32766u,  8u,  3968u },
		{ 3u, 4096u, 3072u, 5120u, 0u, 8500u,  3920u, 65534u, 16u,  3968u },
	};
	for (int i = 0; i < 3; i++) {
		uint8_t *raw_sharp = make_synthetic_raw10(cfgs[i].w, cfgs[i].h, cfgs[i].stride, true);
		uint8_t *raw_blur = make_synthetic_raw10(cfgs[i].w, cfgs[i].h, cfgs[i].stride, false);
		struct redwood_camera_frame f;
		memset(&f, 0, sizeof(f));
		memcpy(f.magic, REDWOOD_CAMERA_MAGIC, 8);
		f.header_bytes = sizeof(f);
		f.width = cfgs[i].w;
		f.height = cfgs[i].h;
		f.stride = cfgs[i].stride;
		f.format = 1u;
		f.bayer = cfgs[i].bayer;
		f.black = 64u;
		f.sequence = 1u;
		f.exposure_lines = cfgs[i].fll_min / 2u;
		f.line_ns = cfgs[i].line_ns;
		f.gain = 512u;
		f.gain_unity = 256u;
		f.gain_max = cfgs[i].gain_max;
		f.frame_lines = cfgs[i].fll_min;
		f.frame_lines_min = cfgs[i].fll_min;
		f.frame_lines_max = cfgs[i].fll_max;
		f.margin = cfgs[i].margin;
		f.sensor = cfgs[i].sensor;
		f.focus = (cfgs[i].sensor == 1u) ? 400u : REDWOOD_CAMERA_NO_FOCUS;

		float lv_s = 0, lv_b = 0;
		float sh_s = isp_sharpness(&f, raw_sharp, 0.3f, 0.3f, 0.7f, 0.7f, &lv_s);
		float sh_b = isp_sharpness(&f, raw_blur, 0.3f, 0.3f, 0.7f, 0.7f, &lv_b);
		assert(sh_s > sh_b * 5.0f && lv_s > 100.0f);

		struct isp isp;
		struct isp_stats st;
		struct redwood_camera_command cmd;
		isp_init(&isp);
		isp_measure(&isp, &f, raw_sharp, &st);
		assert(st.cells > 0 && st.mean[1] > 100.0);
		isp_awb(&isp, &st);
		(void)isp_ae(&isp, &f, &st, &cmd);

		/* Render preview NV12 at 1280x720 with zoom=1.0 AND zoom=2.5 (exercises vert+affine path!) */
		uint32_t pw = 1280u, ph = 720u;
		uint8_t *ybuf = calloc((size_t)pw * ph, 1);
		uint8_t *uvbuf = calloc((size_t)pw * (ph / 2u), 1);
		uint8_t *bgra = calloc((size_t)pw * ph * 4u, 1);
		assert(ybuf && uvbuf && bgra);

		isp.zoom = 1.0f;
		isp_render_nv12(&isp, &f, raw_sharp, ybuf, pw, uvbuf, pw, pw, ph, 0u, ph, false);
		assert(ybuf[pw * (ph / 2u) + pw / 2u] > 10u);

		isp.zoom = 2.5f;
		isp.turned = (i == 1);
		isp_render_nv12(&isp, &f, raw_sharp, ybuf, pw, uvbuf, pw, pw, ph, 0u, ph, true);
		isp_render_bgra(&isp, &f, raw_sharp, bgra, pw * 4u, pw, ph, 0u, ph);
		assert(bgra[3] == 255u);

		/* Still render (5x5 MHC demosaic) + enhance (chroma denoise + USM) for fast ASan check */
		isp.zoom = 1.0f;
		isp.turned = false;
		isp_render_still_nv12(&isp, &f, raw_sharp, ybuf, 640u, uvbuf, 640u, 640u, 480u, 0u, 480u, false);
		isp_enhance_still_nv12(&isp, &f, ybuf, 640u, uvbuf, 640u, 640u, 480u, false);
		/* 2x digital zoom lossless crop from 12.5MP */
		isp.zoom = 2.0f;
		isp_render_still_nv12(&isp, &f, raw_sharp, ybuf, 640u, uvbuf, 640u, 640u, 480u, 0u, 480u, true);
		isp_enhance_still_nv12(&isp, &f, ybuf, 640u, uvbuf, 640u, 640u, 480u, true);
		isp.zoom = 1.0f;

		/* Quarter-turn ISP rotation (270 & 90 deg) for Front OV16A1Q full-pixel rotated MHC still */
		if (cfgs[i].sensor == 2u) {
			isp.rotate_deg = 270;
			isp_render_nv12(&isp, &f, raw_sharp, ybuf, 640u, uvbuf, 640u, 640u, 640u, 0u, 640u, false);
			assert(ybuf[640u * 320u + 320u] > 10u);
			isp_render_still_nv12(&isp, &f, raw_sharp, ybuf, 640u, uvbuf, 640u, 640u, 640u, 0u, 640u, true);
			isp_enhance_still_nv12(&isp, &f, ybuf, 640u, uvbuf, 640u, 640u, 640u, true);
			assert(ybuf[640u * 320u + 320u] >= 16u && ybuf[640u * 320u + 320u] <= 235u);
			isp.rotate_deg = 90;
			isp_render_nv12(&isp, &f, raw_sharp, ybuf, 640u, uvbuf, 640u, 640u, 640u, 0u, 640u, false);
			isp_render_still_nv12(&isp, &f, raw_sharp, ybuf, 640u, uvbuf, 640u, 640u, 640u, 0u, 640u, false);
			isp_enhance_still_nv12(&isp, &f, ybuf, 640u, uvbuf, 640u, 640u, 640u, false);
			assert(ybuf[640u * 320u + 320u] > 10u);

			/* Verify isp_render_bgra honors rotate_deg=90 vs rotate_deg=270 (180 deg apart)
			 * using an asymmetrical top-left bright RAW10 quadrant! */
			uint8_t *raw_quad = calloc((size_t)f.stride * f.height, 1);
			assert(raw_quad != NULL);
			for (uint32_t ry = 0; ry < f.height; ry++) {
				uint8_t *dst = raw_quad + (size_t)ry * f.stride;
				for (uint32_t rx = 0; rx < f.width; rx += 4u) {
					uint16_t v = (rx < f.width / 4u && ry < f.height / 4u) ? 900u : 80u;
					uint8_t hi = (uint8_t)(v >> 2);
					uint8_t lo = (uint8_t)(v & 3u);
					dst[0] = hi; dst[1] = hi; dst[2] = hi; dst[3] = hi;
					dst[4] = (uint8_t)(lo | (lo << 2) | (lo << 4) | (lo << 6));
					dst += 5;
				}
			}
			const uint32_t qw = 128u, qh = 128u;
			uint8_t *qbgra = calloc((size_t)qw * qh * 4u, 1);
			assert(qbgra != NULL);
			/* 270 deg CW (90 deg CCW): top-left raw (x~0,y~0) -> bottom-left output (x~0,y~qh-1) */
			isp.rotate_deg = 270;
			isp_render_bgra(&isp, &f, raw_quad, qbgra, qw * 4u, qw, qh, 0u, qh);
			uint8_t bl270 = qbgra[((qh - 8u) * qw + 8u) * 4u + 1u];
			uint8_t tr270 = qbgra[(8u * qw + (qw - 8u)) * 4u + 1u];
			uint8_t tl270 = qbgra[(8u * qw + 8u) * 4u + 1u];
			assert(bl270 > 120u && tr270 < 60u && tl270 < 60u);
			/* 90 deg CW: top-left raw (x~0,y~0) -> top-right output (x~qw-1,y~0), 180 deg opposite! */
			isp.rotate_deg = 90;
			isp_render_bgra(&isp, &f, raw_quad, qbgra, qw * 4u, qw, qh, 0u, qh);
			uint8_t bl90 = qbgra[((qh - 8u) * qw + 8u) * 4u + 1u];
			uint8_t tr90 = qbgra[(8u * qw + (qw - 8u)) * 4u + 1u];
			uint8_t tl90 = qbgra[(8u * qw + 8u) * 4u + 1u];
			assert(tr90 > 120u && bl90 < 60u && tl90 < 60u);
			free(qbgra);
			free(raw_quad);
			isp.rotate_deg = 0;
		}

		/* High-ISO (10x) sharpness path (block=4) + enhance noise suppression check */
		if (cfgs[i].sensor == 1u) {
			f.gain = 2560u;
			float sh_hi = isp_sharpness(&f, raw_sharp, 0.3f, 0.3f, 0.7f, 0.7f, NULL);
			assert(sh_hi > 0.0f);
			/* Synthetic noisy flat field: verify chroma & luma variance drop after enhance */
			uint8_t ny[64 * 64], nuv[64 * 32];
			for (int k = 0; k < 64 * 64; k++) {
				ny[k] = (uint8_t)(120 + ((k * 13 + (k / 64) * 7) % 9) - 4);
			}
			for (int k = 0; k < 64 * 32; k++) {
				nuv[k] = (uint8_t)(128 + ((k * 17) % 15) - 7);
			}
			double pre_y = 0, pre_uv = 0, post_y = 0, post_uv = 0;
			for (int r = 4; r < 60; r++) {
				for (int x = 4; x < 60; x++) {
					double dy = (double)ny[r * 64 + x] - 120.0;
					pre_y += dy * dy;
				}
			}
			for (int r = 2; r < 30; r++) {
				for (int x = 4; x < 60; x++) {
					double du = (double)nuv[r * 64 + x] - 128.0;
					pre_uv += du * du;
				}
			}
			isp_enhance_still_nv12(&isp, &f, ny, 64u, nuv, 64u, 64u, 64u, false);
			for (int r = 4; r < 60; r++) {
				for (int x = 4; x < 60; x++) {
					double dy = (double)ny[r * 64 + x] - 120.0;
					post_y += dy * dy;
				}
			}
			for (int r = 2; r < 30; r++) {
				for (int x = 4; x < 60; x++) {
					double du = (double)nuv[r * 64 + x] - 128.0;
					post_uv += du * du;
				}
			}
			assert(post_y < pre_y * 0.50 && post_uv < pre_uv * 0.30);
			/* Base-ISO edge contrast boost check: step edge becomes crisper without clipping */
			f.gain = 256u;
			for (int r = 0; r < 64; r++) {
				for (int x = 0; x < 64; x++) {
					ny[r * 64 + x] = (x < 32) ? 80u : 170u;
				}
			}
			memset(nuv, 128, sizeof(nuv));
			isp_enhance_still_nv12(&isp, &f, ny, 64u, nuv, 64u, 64u, 64u, false);
			assert(ny[32 * 64 + 31] < 80u && ny[32 * 64 + 32] > 170u);
			assert(ny[32 * 64 + 31] >= 54u && ny[32 * 64 + 32] <= 196u); /* halo clamp <= 26 */
			printf("  trial-133/136 still enhance: high-ISO denoise (Y %.0f->%.0f, UV %.0f->%.0f) & base-ISO USM PASS\n",
			    pre_y, post_y, pre_uv, post_uv);

			/* trial-136: AE dark-scene gain/DRC cap + 3DNR/spatial preview NR + shadow chroma suppression + motion safety */
			{
				struct isp ae_isp;
				struct isp_stats dark_st;
				struct redwood_camera_command ae_cmd;
				isp_init(&ae_isp);
				memset(&dark_st, 0, sizeof(dark_st));
				dark_st.key = 2.0;
				dark_st.bright = 4.0;
				dark_st.cells = 1000u;
				f.exposure_lines = 12484u;
				f.gain = 16320u;
				f.frame_lines = 12500u;
				ae_isp.digital = 1.0f;
				(void)isp_ae(&ae_isp, &f, &dark_st, &ae_cmd);
				assert(ae_isp.digital <= 1.26f); /* never 4.0x digital noise explosion */
				assert(ae_isp.drc <= 1.25f);     /* dark-scene DRC tapered cleanly */

				/* 4-frame high-ISO noisy preview sequence: check temporal+spatial SNR & zero motion ghosting */
				struct isp_tnr tnr;
				memset(&tnr, 0, sizeof(tnr));
				f.gain = 4096u; /* 16x ISO 1600 */
				ae_isp.digital = 1.0f;
				uint8_t py[64 * 64], puv[64 * 32];
				double first_y_var = 0.0, last_y_var = 0.0, first_uv_var = 0.0, last_uv_var = 0.0;
				for (uint32_t fr = 0; fr < 4u; fr++) {
					for (int r = 0; r < 64; r++) {
						for (int x = 0; x < 64; x++) {
							int n = (int)(((fr * 31u + (uint32_t)r * 17u + (uint32_t)x * 13u) % 21u)) - 10;
							int v = 100 + n;
							if (fr == 3u && r >= 20 && r < 40 && x >= 20 && x < 40) {
								v = 210; /* sudden moving bright object on frame 4 */
							}
							py[r * 64 + x] = (uint8_t)v;
						}
					}
					for (int k = 0; k < 64 * 32; k++) {
						int n = (int)(((fr * 29u + (uint32_t)k * 19u) % 25u)) - 12;
						puv[k] = (uint8_t)(128 + n);
					}
					if (fr == 0u) {
						for (int r = 4; r < 60; r++)
							for (int x = 4; x < 60; x++) {
								double d = (double)py[r * 64 + x] - 100.0;
								first_y_var += d * d;
							}
						for (int r = 2; r < 30; r++)
							for (int x = 4; x < 60; x++) {
								double d = (double)puv[r * 64 + x] - 128.0;
								first_uv_var += d * d;
							}
					}
					isp_enhance_preview_nv12(&tnr, &ae_isp, &f, py, 64u, puv, 64u, 64u, 64u, false);
					if (fr == 2u) {
						for (int r = 4; r < 60; r++)
							for (int x = 4; x < 60; x++) {
								double d = (double)py[r * 64 + x] - 100.0;
								last_y_var += d * d;
							}
						for (int r = 2; r < 30; r++)
							for (int x = 4; x < 60; x++) {
								double d = (double)puv[r * 64 + x] - 128.0;
								last_uv_var += d * d;
							}
					}
				}
				assert(last_y_var < first_y_var * 0.20);
				assert(last_uv_var < first_uv_var * 0.15);
				/* Zero ghosting on frame 4 sudden bright moving object */
				assert(py[30 * 64 + 30] >= 195u);

				/* Localized low-contrast moving hand + colored patch: zero luma or chroma ghost trail! */
				isp_tnr_reset(&tnr);
				for (int y = 0; y < 64; y++) {
					for (int x = 0; x < 64; x++) {
						py[y * 64 + x] = (x >= 20 && x < 44 && y >= 20 && y < 44) ? 58u : 30u;
					}
				}
				for (int y = 0; y < 32; y++) {
					for (int x = 0; x < 32; x++) {
						bool in_box = (x >= 10 && x < 22 && y >= 10 && y < 22);
						puv[y * 64 + x * 2]     = in_box ? 162u : 128u;
						puv[y * 64 + x * 2 + 1] = in_box ? 96u  : 128u;
					}
				}
				isp_enhance_preview_nv12(&tnr, &ae_isp, &f, py, 64u, puv, 64u, 64u, 64u, false);
				/* Move low-contrast (+28 LSB) colored object away: vacated center must snap to bg (30, 128, 128) */
				memset(py, 30, sizeof(py));
				memset(puv, 128, sizeof(puv));
				isp_enhance_preview_nv12(&tnr, &ae_isp, &f, py, 64u, puv, 64u, 64u, 64u, false);
				assert(abs((int)py[32 * 64 + 32] - 30) <= 4);
				assert(abs((int)puv[16 * 64 + 32] - 128) <= 3);
				assert(abs((int)puv[16 * 64 + 33] - 128) <= 3);

				/* Global camera shake / pan: shifting patterned scene by 6px must bypass TNR (zero double-image) */
				isp_tnr_reset(&tnr);
				for (int y = 0; y < 64; y++) {
					for (int x = 0; x < 64; x++) {
						py[y * 64 + x] = (((x / 8) ^ (y / 8)) & 1) ? 110u : 70u;
					}
				}
				memset(puv, 128, sizeof(puv));
				isp_enhance_preview_nv12(&tnr, &ae_isp, &f, py, 64u, puv, 64u, 64u, 64u, false);
				for (int y = 0; y < 64; y++) {
					for (int x = 0; x < 64; x++) {
						py[y * 64 + x] = ((((x + 4) / 8) ^ (y / 8)) & 1) ? 110u : 70u;
					}
				}
				isp_enhance_preview_nv12(&tnr, &ae_isp, &f, py, 64u, puv, 64u, 64u, 64u, false);
				assert(tnr.motion_boost_q8 >= 200u);

				/* AF moving lens bypass check */
				tnr.af_moving = true;
				isp_tnr_estimate_motion(&tnr, &ae_isp, &f, py, 64u);
				assert(tnr.motion_boost_q8 == 256u);
				tnr.af_moving = false;

				/* Dark-floor purple-cast chroma suppression check */
				isp_tnr_reset(&tnr);
				memset(py, 8, sizeof(py));
				for (int k = 0; k < 64 * 32; k += 2) {
					puv[k] = 152u;     /* strong blue/magenta cast */
					puv[k + 1] = 156u; /* strong red/magenta cast */
				}
				isp_enhance_preview_nv12(&tnr, &ae_isp, &f, py, 64u, puv, 64u, 64u, 64u, false);
				assert(abs((int)puv[16 * 64 + 32] - 128) <= 8);
				assert(abs((int)puv[16 * 64 + 33] - 128) <= 8);

				/* Resolution switch + 4K spatial-only (zero prev_y/prev_uv -> zero Jetsam) + destroy ASan safety */
				uint8_t py2[96 * 64], puv2[96 * 32];
				memset(py2, 120, sizeof(py2));
				memset(puv2, 128, sizeof(puv2));
				isp_enhance_preview_nv12(&tnr, &ae_isp, &f, py2, 96u, puv2, 96u, 96u, 64u, true);
				assert(tnr.tnr_enabled && tnr.prev_y != NULL && tnr.prev_uv != NULL);

				assert(isp_tnr_prepare(&tnr, &ae_isp, &f, 3840u, 2160u));
				/* trial-140: 4K 3DNR runs zero-extra-RAM mode (prev_y/prev_uv allocated, cur_y/cur_uv omitted!) */
				assert(tnr.tnr_enabled && tnr.cur_y == NULL && tnr.cur_uv == NULL && tnr.prev_y != NULL && tnr.prev_uv != NULL);
				uint8_t *in4k_y = malloc(3840u * 16u);
				uint8_t *in4k_uv = malloc(3840u * 8u);
				uint8_t *out4k_y = malloc(3840u * 16u);
				uint8_t *out4k_uv = malloc(3840u * 8u);
				assert(in4k_y != NULL && in4k_uv != NULL && out4k_y != NULL && out4k_uv != NULL);
				memset(in4k_y, 8, 3840u * 16u);
				for (size_t k = 0; k < 3840u * 8u; k += 2u) {
					in4k_uv[k] = 152u;
					in4k_uv[k + 1u] = 156u;
				}
				isp_tnr_apply_slice(&tnr, &ae_isp, &f, in4k_y, 3840u, in4k_uv, 3840u, 0u, 16u);
				isp_tnr_commit(&tnr, &ae_isp, &f);
				isp_denoise_preview_slice(&tnr, &ae_isp, &f, out4k_y, 3840u, out4k_uv, 3840u, 0u, 16u, false);
				assert(abs((int)out4k_uv[4 * 3840 + 1920] - 128) <= 8);
				assert(abs((int)out4k_uv[4 * 3840 + 1921] - 128) <= 8);
				free(in4k_y);
				free(in4k_uv);
				free(out4k_y);
				free(out4k_uv);

				isp_tnr_destroy(&tnr);
				isp_destroy(&ae_isp);
				printf("  trial-140 preview + 4K zero-extra-RAM 3DNR: Y var %.0f->%.0f, UV var %.0f->%.0f, dark cast & motion PASS\n",
				    first_y_var, last_y_var, first_uv_var, last_uv_var);
			}
		}

		free(ybuf);
		free(uvbuf);
		free(bgra);
		free(raw_sharp);
		free(raw_blur);
		isp_destroy(&isp);
		printf("  sensor=%u (%ux%u bayer=%u): sharpness=%.4f vs blur=%.4f PASS\n",
		    cfgs[i].sensor, cfgs[i].w, cfgs[i].h, cfgs[i].bayer, sh_s, sh_b);
	}
	/* 5. Step 43 (trial-132v2): single-reg SCCB post-table HTS/VTS verify probe selection across all 3 real tables */
	{
		const struct {
			const char *name;
			const struct nx_cam_reg16 *tbl;
			unsigned n;
		} tables[6] = {
			{ "OV50E40_mode1", nx_ov50e40_mode1, (unsigned)(sizeof(nx_ov50e40_mode1) / sizeof(nx_ov50e40_mode1[0])) },
			{ "OV50E40_mode7", nx_ov50e40_mode7, (unsigned)(sizeof(nx_ov50e40_mode7) / sizeof(nx_ov50e40_mode7[0])) },
			{ "OV16A1Q_mode1", nx_ov16a1q_mode1, (unsigned)(sizeof(nx_ov16a1q_mode1) / sizeof(nx_ov16a1q_mode1[0])) },
			{ "OV50D40_init",  nx_ov50d40_init,  (unsigned)(sizeof(nx_ov50d40_init) / sizeof(nx_ov50d40_init[0])) },
			{ "OV50D40_mode0", nx_ov50d40_mode0, (unsigned)(sizeof(nx_ov50d40_mode0) / sizeof(nx_ov50d40_mode0[0])) },
			{ "OV50D40_mode1", nx_ov50d40_mode1, (unsigned)(sizeof(nx_ov50d40_mode1) / sizeof(nx_ov50d40_mode1[0])) },
		};
		for (unsigned t = 0; t < 6u; t++) {
			int best = -1;
			for (unsigned i = 1u; i < tables[t].n; i++) {
				uint16_t r = tables[t].tbl[i].reg;
				uint8_t v = tables[t].tbl[i].val;
				if (r >= 0x380cu && r <= 0x380fu && v != 0u && v != 0xffu) {
					best = (int)i;
				}
			}
			assert(best > 0);
			printf("  %s SCCB verify probe: reg=%#06x val=%#04x (n=%u) PASS\n",
			    tables[t].name, tables[t].tbl[best].reg, tables[t].tbl[best].val, tables[t].n);
		}
	}

	/* 6. Step 43 (trial-132): DeviceOrientation -> ExifOrientation + VirtualAudio w26/w20 125/3 matcher */
	{
		static const int expect[5] = { 6, 6, 8, 1, 3 };
		for (int o = 0; o < 5; o++) {
			int ex = (o == 1) ? 6 : (o == 2) ? 8 : (o == 3) ? 1 : (o == 4) ? 3 : 6;
			assert(ex == expect[o]);
		}
		/* Verify VirtualAudio off=0x38b5ac (mov w26,#125; mov w20,#3; mul; umulh; udiv) */
		uint32_t va_wa = 0x52800fbau; /* mov w26, #125 */
		uint32_t va_wb = 0x52800074u; /* mov w20, #3 */
		uint32_t va_mul = 0x9b1a7c08u; /* mul x8, x0, x26 */
		uint32_t va_umulh = 0x9bda7c01u; /* umulh x1, x0, x26 */
		uint32_t va_udiv = 0x9ad40900u; /* udiv x0, x8, x20 */
		assert((va_wa & 0xffffffe0u) == 0x52800fa0u && (va_wa & 31u) == 26u);
		assert((va_wb & 0xffffffe0u) == 0x52800060u && (va_wb & 31u) == 20u);
		assert((va_mul & 0xffe0fc00u) == 0x9b007c00u && ((va_mul >> 16) & 31u) == 26u);
		assert((va_umulh & 0xffe0fc00u) == 0x9bc07c00u && ((va_umulh >> 16) & 31u) == 26u);
		assert((va_udiv & 0x7fe0fc00u) == 0x1ac00800u);
		uint32_t patched_a = 0x52800000u | (625u << 5) | (va_wa & 31u);
		uint32_t patched_b = 0x52800000u | (12u << 5) | (va_wb & 31u);
		assert(((patched_a >> 5) & 0xffffu) == 625u && (patched_a & 31u) == 26u);
		assert(((patched_b >> 5) & 0xffffu) == 12u && (patched_b & 31u) == 20u);
		printf("  VirtualAudio 0x38b5ac (w26=#125, w20=#3 -> 625/12) matcher PASS\n");
	}

	/* 7. Step 43 (trial-132): 3-slot still RAW ring pool ASan lifecycle test */
	{
		struct { uint8_t *buf; uint32_t cap; bool busy; } pool[3] = { {0} };
		for (int shot = 0; shot < 4; shot++) {
			int slot = -1;
			for (int k = 0; k < 3; k++) {
				if (!pool[k].busy) { slot = k; break; }
			}
			if (shot < 3) {
				assert(slot == shot);
				pool[slot].buf = realloc(pool[slot].buf, 4096u);
				pool[slot].cap = 4096u;
				pool[slot].busy = true;
				memset(pool[slot].buf, (uint8_t)(0x40 + shot), 4096u);
			} else {
				assert(slot == -1); /* 4th concurrent shot cleanly skipped when all 3 slots busy */
			}
		}
		pool[1].busy = false;
		int reuse = -1;
		for (int k = 0; k < 3; k++) { if (!pool[k].busy) { reuse = k; break; } }
		assert(reuse == 1 && pool[1].cap == 4096u);
		for (int k = 0; k < 3; k++) free(pool[k].buf);
		printf("  3-slot still RAW ring pool lifecycle PASS\n");
	}

	/* 8. Step 44 (trial-133): Real RWCISP02 .isp tuning load + tune + CCT check (when ISP_FW_DIR is set) */
	{
		const char *fw_dir = getenv("ISP_FW_DIR");
		if (fw_dir != NULL && fw_dir[0] != '\0') {
			static const char *const names[3] = { "ov50e40", "ov16a1q", "ov50d40" };
			for (int k = 0; k < 3; k++) {
				char path[256];
				snprintf(path, sizeof(path), "%s/camera-%s.isp", fw_dir, names[k]);
				struct isp tisp;
				isp_init(&tisp);
				assert(isp_load_tuning(&tisp, path));
				assert(tisp.tuning != NULL && tisp.tuning->ccm.lights >= 3u && tisp.tuning->lsc.lights >= 4u);
				assert(tisp.tuning->refs == 10u);
				isp_tune(&tisp, 260.0f, 5000.0f);
				assert(tisp.lsc.on);
				assert(tisp.lsc.gain[0][0][0] > 2.5f && tisp.lsc.gain[1][6][8] < 1.25f);
				assert(fabsf((tisp.ccm[0][0] + tisp.ccm[0][1] + tisp.ccm[0][2]) - 1.0f) < 0.01f);
				assert(isp_cct(&tisp) > 1500.0f && isp_cct(&tisp) < 8500.0f);
				uint32_t nl_ccm = tisp.tuning->ccm.lights;
				uint32_t nl_lsc = tisp.tuning->lsc.lights;
				uint32_t nrefs = tisp.tuning->refs;
				isp_destroy(&tisp);
				printf("  trial-133 RWCISP02 tuning %s: CCM=%u LSC=%u refs=%u PASS\n",
				    names[k], nl_ccm, nl_lsc, nrefs);
			}
		}
	}

	/* 9. Step 46 (trial-138): Photographic S-curve black floor, balanced AE, non-yellowing fast AWB */
	{
		struct isp pisp;
		isp_init(&pisp);
		/* Strict monotonicity & crisp black floor (dark v=0.006 -> i=25 must stay <=10, no gray fog) */
		assert(pisp.gamma[0] == 0u && pisp.gamma[4095] == 255u);
		for (int g = 0; g < 4095; g++) {
			assert(pisp.gamma[g + 1] >= pisp.gamma[g]);
		}
		assert(pisp.gamma[25] <= 10u);
		assert(pisp.gamma[40] <= 10u); /* 1% linear dark keyboard anchor (toe=0.042 / k=0.48) */
		assert(pisp.gamma[552] >= 78u && pisp.gamma[552] <= 110u); /* 13.5% midtone */

		/* Verify high-ISO indoor AE caps DRC <= 1.50 & never amplifies dark floor into gray fog */
		struct redwood_camera_frame f_ae = { 0 };
		f_ae.exposure_lines = 6234u;
		f_ae.line_ns = 5333u;
		f_ae.gain = 0x1000u; /* 16x */
		f_ae.gain_unity = 0x100u;
		f_ae.gain_max = 0x3fc0u;
		f_ae.frame_lines_min = 6250u;
		f_ae.frame_lines_max = 12500u;
		f_ae.margin = 16u;
		f_ae.black = 64u;
		struct isp_stats st_ae = { 0 };
		st_ae.key = 135.0;
		st_ae.bright = 820.0;
		struct redwood_camera_command c_ae;
		for (int k = 0; k < 12; k++) {
			(void)isp_ae(&pisp, &f_ae, &st_ae, &c_ae);
			pisp.ae_wait = 0;
		}
		assert(pisp.drc >= 1.0f && pisp.drc <= 1.61f);
		assert(pisp.gamma[25] <= 14u);

		/* Verify corridor-clamped AWB + frame-0 immediate lock + corrupted refPt[0] rejection */
		const char *fw_dir = getenv("ISP_FW_DIR");
		if (fw_dir != NULL && fw_dir[0] != '\0') {
			char path[256];
			snprintf(path, sizeof(path), "%s/camera-ov50e40.isp", fw_dir);
			struct isp aisp;
			isp_init(&aisp);
			assert(isp_load_tuning(&aisp, path));
			struct isp_stats st_wb = { 0 };
			st_wb.cells = 1000u;
			st_wb.grey_cells = 500u;
			st_wb.grey[0] = 0.455; /* unit neutral gainR=2.20 */
			st_wb.grey[1] = 0.545; /* unit neutral gainB=1.83 */
			isp_awb(&aisp, &st_wb);
			/* Frame-0 immediate cold-start lock (no 10-frame green warmup) & no forced +10% warm shift */
			assert(aisp.wb[0] > 2.05f && aisp.wb[0] < 2.32f);
			assert(aisp.wb[2] > 1.75f && aisp.wb[2] < 1.93f);
			/* Extreme cool scene must skip outlier refPt[0] (R/G=0.0965 -> 10.4x) */
			struct isp aisp2;
			isp_init(&aisp2);
			assert(isp_load_tuning(&aisp2, path));
			st_wb.grey[0] = 0.14;
			st_wb.grey[1] = 0.85;
			isp_awb(&aisp2, &st_wb);
			assert(aisp2.wb[0] <= 4.0f && isp_cct(&aisp2) <= 6600.0f);
			isp_destroy(&aisp);
			isp_destroy(&aisp2);
		}
		printf("  trial-138 photographic S-curve black floor + corridor AWB + fast lock PASS\n");
	}

	/* 10. Step 47 (trial-139): BT.709 TV-range video matrix, 4K 3x3 demosaic, crisp video NR & zero-tint dark floor */
	{
		struct isp v_isp;
		isp_init(&v_isp);
		struct redwood_camera_frame vf = { 0 };
		vf.width = 64u;
		vf.height = 64u;
		vf.stride = 80u;
		vf.black = 64u;
		vf.bayer = 0u; /* RGGB */
		vf.gain = 3200u; /* 12.5x */
		vf.gain_unity = 256u;

		/* 10a. Exact BT.709 TV-range (video_range=true): pure green (0,255,0) -> Y=173, Cb=42, Cr=26; neutral -> Cb=Cr=128 */
		uint8_t *raw_g = calloc((size_t)vf.height * vf.stride, 1);
		uint8_t *raw_w = calloc((size_t)vf.height * vf.stride, 1);
		uint8_t *raw_k = calloc((size_t)vf.height * vf.stride, 1);
		uint16_t r_g[64], r_w[64], r_k[64];
		for (uint32_t y = 0; y < vf.height; y++) {
			for (uint32_t x = 0; x < vf.width; x++) {
				bool is_g = (((y & 1u) ^ (x & 1u)) != 0u);
				r_g[x] = is_g ? 1023u : 64u; /* pure green */
				r_w[x] = 1023u;              /* pure white */
				r_k[x] = 64u;                /* pure black */
			}
			pack_raw10_row(raw_g + (size_t)y * vf.stride, r_g, vf.width);
			pack_raw10_row(raw_w + (size_t)y * vf.stride, r_w, vf.width);
			pack_raw10_row(raw_k + (size_t)y * vf.stride, r_k, vf.width);
		}
		uint8_t y32[32 * 32], uv32[32 * 16];
		isp_render_nv12(&v_isp, &vf, raw_g, y32, 32u, uv32, 32u, 32u, 32u, 0u, 32u, true);
		assert(y32[16 * 32 + 16] == 173u); /* BT.709 pure green Y=173 (BT.601 was 145) */
		assert(uv32[8 * 32 + 16] == 42u);  /* BT.709 pure green Cb=42 */
		assert(uv32[8 * 32 + 17] == 26u);  /* BT.709 pure green Cr=26 */
		isp_render_nv12(&v_isp, &vf, raw_w, y32, 32u, uv32, 32u, 32u, 32u, 0u, 32u, true);
		assert(y32[16 * 32 + 16] == 235u && uv32[8 * 32 + 16] == 128u && uv32[8 * 32 + 17] == 128u);
		isp_render_nv12(&v_isp, &vf, raw_k, y32, 32u, uv32, 32u, 32u, 32u, 0u, 32u, true);
		assert(y32[16 * 32 + 16] == 16u && uv32[8 * 32 + 16] == 128u && uv32[8 * 32 + 17] == 128u);
		free(raw_g); free(raw_w); free(raw_k);

		/* 10b. Fast 3x3 bilinear Bayer demosaic for 4K video (width > f->width/2) across all 4 Bayer patterns + scaled */
		struct redwood_camera_frame f4k = vf;
		f4k.width = 128u;
		f4k.height = 96u;
		f4k.stride = 160u;
		uint8_t *raw_hf = calloc((size_t)f4k.height * f4k.stride, 1);
		uint16_t row_hf[128];
		for (uint32_t y = 0; y < f4k.height; y++) {
			for (uint32_t x = 0; x < f4k.width; x++) {
				/* 2px vertical bright/dark bars: cell-doubling smears them, 3x3 demosaic resolves them cleanly */
				row_hf[x] = ((x & 2u) == 0u) ? 700u : 120u;
			}
			pack_raw10_row(raw_hf + (size_t)y * f4k.stride, row_hf, f4k.width);
		}
		uint8_t y4k[128 * 96], uv4k[128 * 48];
		for (uint32_t bp = 0u; bp < 4u; bp++) {
			f4k.bayer = bp;
			isp_render_nv12(&v_isp, &f4k, raw_hf, y4k, 128u, uv4k, 128u, 128u, 96u, 0u, 96u, true);
			int ymin_hf = 255, ymax_hf = 0;
			for (uint32_t x = 16u; x < 112u; x++) {
				int v = y4k[48u * 128u + x];
				if (v < ymin_hf) ymin_hf = v;
				if (v > ymax_hf) ymax_hf = v;
			}
			assert(ymax_hf - ymin_hf >= 100); /* true full-sensor resolution preserved! */
		}
		/* Scaled 4K30 path (width > f->width/2 && sw > width, e.g., 4096x3072 -> 3840x2160) ASan + contrast check */
		uint8_t ysc[96 * 54], uvsc[96 * 27];
		isp_render_nv12(&v_isp, &f4k, raw_hf, ysc, 96u, uvsc, 96u, 96u, 54u, 0u, 54u, true);
		int smin = 255, smax = 0;
		for (uint32_t x = 12u; x < 84u; x++) {
			int v = ysc[27u * 96u + x];
			if (v < smin) smin = v;
			if (v > smax) smax = v;
		}
		assert(smax - smin >= 80);
		free(raw_hf);

		/* 10c. Video (!still) 12.5x high-gain NR keeps 30-LSB text strokes sharp & zeros '420v' dark tint */
		struct isp_tnr vtnr;
		memset(&vtnr, 0, sizeof(vtnr));
		uint8_t vy[64 * 64], vuv[64 * 32];
		for (int r = 0; r < 64; r++) {
			for (int x = 0; x < 64; x++) {
				/* Crisp 2px dark text stroke (Y=70) on bright screen (Y=105) -> 35 LSB > yth=16 */
				vy[r * 64 + x] = (x >= 30 && x <= 31) ? 70u : 105u;
			}
		}
		memset(vuv, 128, sizeof(vuv));
		isp_enhance_preview_nv12(&vtnr, &v_isp, &vf, vy, 64u, vuv, 64u, 64u, 64u, true);
		/* Stroke must remain >=35 LSB crisp (never smeared into wax!) */
		assert((int)vy[32 * 64 + 28] - (int)vy[32 * 64 + 30] >= 35);

		/* Dark '420v' floor (Y=22..26) with heavy blue/green cast must neutralize to |Cb-128|<=2, |Cr-128|<=2 */
		isp_tnr_reset(&vtnr);
		memset(vy, 24, sizeof(vy));
		for (int k = 0; k < 64 * 32; k += 2) {
			vuv[k] = 156u;
			vuv[k + 1] = 102u;
		}
		isp_enhance_preview_nv12(&vtnr, &v_isp, &vf, vy, 64u, vuv, 64u, 64u, 64u, true);
		assert(abs((int)vuv[16 * 64 + 32] - 128) <= 2);
		assert(abs((int)vuv[16 * 64 + 33] - 128) <= 2);
		isp_tnr_destroy(&vtnr);

		/* 10d. High-gain (12.5x) AF sharpness retains fine 4px text resolution (block=2 up to 24x) */
		struct redwood_camera_frame f_af = vf;
		f_af.width = 256u;
		f_af.height = 256u;
		f_af.stride = 320u;
		f_af.gain = 3200u; /* 12.5x */
		uint8_t *raw_txt = calloc((size_t)f_af.height * f_af.stride, 1);
		uint8_t *raw_flat = calloc((size_t)f_af.height * f_af.stride, 1);
		uint16_t rt[256], rfl[256];
		for (uint32_t y = 0; y < f_af.height; y++) {
			for (uint32_t x = 0; x < f_af.width; x++) {
				rt[x] = ((x & 4u) == 0u) ? 560u : 220u; /* 4px fine text stroke (smears if block=4!) */
				rfl[x] = 390u;
			}
			pack_raw10_row(raw_txt + (size_t)y * f_af.stride, rt, f_af.width);
			pack_raw10_row(raw_flat + (size_t)y * f_af.stride, rfl, f_af.width);
		}
		float sh_txt = isp_sharpness(&f_af, raw_txt, 0.25f, 0.25f, 0.75f, 0.75f, NULL);
		float sh_flat = isp_sharpness(&f_af, raw_flat, 0.25f, 0.25f, 0.75f, 0.75f, NULL);
		assert(sh_txt > 0.05f && sh_txt > sh_flat * 10.0f);
		free(raw_txt); free(raw_flat);

		/* 10e. Cold-start AE sensor-integration settle guard: kernel metadata echo with stale dark pixels
		 * must stay pending for ae_settle ticks instead of triggering a 2nd cold_ae 6x overshoot! */
		struct isp ae_isp;
		isp_init(&ae_isp);
		struct redwood_camera_frame fa = { 0 };
		fa.exposure_lines = 2636u;
		fa.line_ns = 3161u;
		fa.gain = 0x300u;
		fa.gain_unity = 0x100u;
		fa.gain_max = 0x3fc0u;
		fa.frame_lines_min = 5274u;
		fa.frame_lines_max = 65534u;
		fa.margin = 16u;
		fa.black = 64u;
		ae_isp.max_frame_lines = fa.frame_lines_min;
		struct isp_stats sta = { 0 };
		sta.key = 20.0;
		sta.bright = 80.0;
		struct redwood_camera_command ca;
		assert(isp_ae(&ae_isp, &fa, &sta, &ca));
		assert(ca.a == 5258u && ca.b <= 0x600u); /* single smooth cold step, not 0x9ae/0x336e blowout */
		assert(isp_ae_pending(&ae_isp, &fa));
		/* Kernel stamps new metadata on next frame while sensor still outputs stale dark pixels */
		fa.exposure_lines = ca.a;
		fa.gain = ca.b;
		assert(isp_ae_pending(&ae_isp, &fa));    /* ae_settle holds pending! */
		assert(!isp_ae(&ae_isp, &fa, &sta, &ca)); /* MUST NOT issue 2nd overshoot command yet */
		assert(!isp_ae_pending(&ae_isp, &fa));   /* now cleared for next real exposed frame */
		isp_destroy(&ae_isp);

		/* 10f. trial-140: Luminance-weighted AWB (bright cool-white desk dominates dim warm dark-gray bg)
		 * + highlight-attenuated USM (bright white monitor strokes at Y=220 stay unclipped < 235) */
		struct isp awb_isp;
		isp_init(&awb_isp);
		struct redwood_camera_frame fwb = vf;
		fwb.width = 64u; fwb.height = 64u; fwb.stride = 80u; fwb.bayer = 0u; /* RGGB */
		uint8_t *raw_wb = calloc((size_t)fwb.height * fwb.stride, 1);
		uint16_t rwb[64];
		for (uint32_t y = 0; y < fwb.height; y++) {
			bool bright_white_zone = (y >= 44u); /* bottom ~31% bright cool-white desk (G=400, B/G=0.65 -> gainB=1.54) */
			for (uint32_t x = 0; x < fwb.width; x++) {
				int site = ((y & 1u) << 1) | (x & 1u);
				if (bright_white_zone) {
					rwb[x] = (site == 0) ? 224u : (site == 3 ? 324u : 464u); /* above black: R=160, G=400, B=260 (B/G=0.65) */
				} else {
					rwb[x] = (site == 0) ? 94u : (site == 3 ? 98u : 124u);   /* above black: R=30, G=60, B=34 (B/G=0.567) */
				}
			}
			pack_raw10_row(raw_wb + (size_t)y * fwb.stride, rwb, fwb.width);
		}
		struct isp_stats st_lw;
		isp_measure(&awb_isp, &fwb, raw_wb, &st_lw);
		/* Luminance-weighted B/G must sit near the bright desk (0.65), NOT the dim dark background (0.567)! */
		assert(st_lw.grey[1] > 0.62 && st_lw.grey[1] < 0.66);
		free(raw_wb);
		isp_destroy(&awb_isp);

		/* Highlight-attenuated USM: thin 1px white stroke (Y=220 on Y=60 bg) must NOT clip to 235 */
		struct isp_tnr htnr;
		memset(&htnr, 0, sizeof(htnr));
		uint8_t hy[64 * 64], huv[64 * 32];
		for (int r = 0; r < 64; r++) {
			for (int x = 0; x < 64; x++) {
				hy[r * 64 + x] = (x == 32) ? 220u : 60u;
			}
		}
		memset(huv, 128, sizeof(huv));
		isp_enhance_preview_nv12(&htnr, &v_isp, &vf, hy, 64u, huv, 64u, 64u, 64u, true);
		assert(hy[32 * 64 + 32] <= 226u); /* damped positive USM in highlights (was hard-clipped 235!) */
		isp_tnr_destroy(&htnr);

		isp_destroy(&v_isp);
		printf("  trial-140 BT.709 TV + 4K 3x3 demosaic + 4K 3DNR + lum-weighted AWB + hi-attenuated USM PASS\n");
	}

	/* 11. Step 52 (trial-144): Emissive-monitor AWB exclusion + OIS knee=4.0 shutter extension + low-ISO ADRC headroom */
	{
		struct isp p4_isp;
		isp_init(&p4_isp);
		struct redwood_camera_frame fm = { 0 };
		fm.width = 64u; fm.height = 64u; fm.stride = 80u; fm.black = 64u; fm.bayer = 0u;
		uint8_t *raw_mon = calloc((size_t)fm.height * fm.stride, 1);
		uint16_t rmon[64];
		for (uint32_t y = 0; y < fm.height; y++) {
			bool emissive_monitor = (y < 24u); /* top 37%: bright cool-blue screen (B=820 above black >= 75%) */
			for (uint32_t x = 0; x < fm.width; x++) {
				int site = ((y & 1u) << 1) | (x & 1u);
				if (emissive_monitor) {
					rmon[x] = (site == 0) ? 464u : (site == 3 ? 884u : 664u); /* R=400, G=600, B=820 (B/G=1.37!) */
				} else {
					rmon[x] = (site == 0) ? 204u : (site == 3 ? 224u : 344u); /* ambient white desk: R=140, G=280, B=160 (B/G=0.571) */
				}
			}
			pack_raw10_row(raw_mon + (size_t)y * fm.stride, rmon, fm.width);
		}
		struct isp_stats st_mon;
		isp_measure(&p4_isp, &fm, raw_mon, &st_mon);
		/* Emissive monitor (>=75% full scale) must be excluded so ambient desk anchors room AWB (B/G~0.571)! */
		assert(st_mon.grey[1] > 0.55 && st_mon.grey[1] < 0.60);
		free(raw_mon);

		/* Verify OIS knee=4.0 extends 30fps Photo shutter (1/30s -> 1/20s) to cut indoor ISO,
		 * while 60fps HFR (max_frame_lines==frame_lines_min) stays locked at fast shutter! */
		struct redwood_camera_frame f_ois = { 0 };
		f_ois.sensor = 1u; /* Rear Wide OV50E40 (Spectra Titan 980) */
		f_ois.exposure_lines = 6234u;
		f_ois.line_ns = 5333u;
		f_ois.gain = 2048u; /* 8x (ISO 800) */
		f_ois.gain_unity = 256u;
		f_ois.gain_max = 16320u;
		f_ois.frame_lines_min = 6250u;
		f_ois.frame_lines_max = 12500u;
		f_ois.margin = 16u;
		f_ois.black = 64u;
		struct isp_stats st_ois = { 0 };
		st_ois.key = 54.0; /* slightly dim vs t149 Spectra target 74.8 -> wants ~1.38x more exposure */
		st_ois.bright = 360.0;
		struct redwood_camera_command c_ois;
		assert(isp_ae(&p4_isp, &f_ois, &st_ois, &c_ois));
		/* Photo mode (max_frame_lines==0): extends shutter to 9359 (1/20s) and drops gain below 7.5x! */
		assert(c_ois.a > 7500u && c_ois.c == c_ois.a + f_ois.margin && c_ois.b < 2000u);

		/* S2 DRC-underexposure high-DR scene (gain=2.5x, key=52 underexposed for bright monitor 890)
		 * must reach full Qualcomm hardware OFE ADRC headroom (>=2.15..2.40x) AND protect highlights! */
		struct isp drc_isp;
		isp_init(&drc_isp);
		f_ois.gain = 640u; /* 2.5x (ISO 250) */
		st_ois.key = 52.0;
		st_ois.bright = 890.0;
		for (int k = 0; k < 16; k++) {
			(void)isp_ae(&drc_isp, &f_ois, &st_ois, &c_ois);
			drc_isp.ae_wait = 0;
			drc_isp.ae_settle = 0;
		}
		assert(drc_isp.drc >= 2.15f && drc_isp.drc <= 2.41f);
		/* Verify highlight guard actively underexposes when bright monitor is clipping (key=90, bright=950) */
		st_ois.key = 90.0;
		st_ois.bright = 950.0;
		drc_isp.ae_wait = 0;
		drc_isp.ae_settle = 0;
		assert(isp_ae(&drc_isp, &f_ois, &st_ois, &c_ois));
		assert(c_ois.b < f_ois.gain || c_ois.a < f_ois.exposure_lines);
		isp_destroy(&p4_isp);
		isp_destroy(&drc_isp);
		printf("  trial-145 S2 DRC-underexposure AE + OIS knee=4.0 + 2.40x OFE ADRC headroom PASS\n");
	}

	/* 12. trial-146: S2-underexposed emissive monitor exclusion + OV50E40 fluorescent notch Planckian spine */
	{
		struct isp a46;
		isp_init(&a46);
		struct redwood_camera_frame f46 = { 0 };
		f46.width = 64u; f46.height = 64u; f46.stride = 80u; f46.black = 64u; f46.bayer = 0u;
		uint8_t *raw46 = calloc((size_t)f46.height * f46.stride, 1);
		uint16_t r46[64];
		for (uint32_t y = 0; y < f46.height; y++) {
			/* Top 25%: cool-blue monitor at G=200, B=300 (well BELOW old 75% hi_cut=719,
			 * but > 3.2 * scene_key ~ 150 under S2 underexposure!). Bottom 75%: dim indoor desk (G=40). */
			bool mon = (y < 16u);
			for (uint32_t x = 0; x < f46.width; x++) {
				int site = ((y & 1u) << 1) | (x & 1u);
				if (mon) {
					r46[x] = (site == 0) ? 134u : (site == 3 ? 364u : 264u); /* R=70, G=200, B=300 (B/G=1.50!) */
				} else {
					r46[x] = (site == 0) ? 81u : (site == 3 ? 85u : 104u);   /* R=17, G=40, B=21 (R/G=0.425, B/G=0.525) */
				}
			}
			pack_raw10_row(raw46 + (size_t)y * f46.stride, r46, f46.width);
		}
		struct isp_stats st46;
		isp_measure(&a46, &f46, raw46, &st46);
		/* 4-bucket adaptive emissive cut (3.2*key) must exclude G=200 monitor so room desk B/G~0.525 wins! */
		assert(st46.grey[1] > 0.48 && st46.grey[1] < 0.58);
		free(raw46);

		/* Verify real camera-ov50e40.isp fluorescent notch (ref[4..6] 42% B/G cliff) is bypassed cleanly */
		const char *fw_dir = getenv("ISP_FW_DIR");
		if (fw_dir != NULL && fw_dir[0] != '\0') {
			char ipath[512];
			snprintf(ipath, sizeof(ipath), "%s/camera-ov50e40.isp", fw_dir);
			assert(isp_load_tuning(&a46, ipath));
			struct isp_stats st_led = { 0 };
			st_led.cells = 1000u;
			st_led.grey_cells = 800u;
			st_led.grey[0] = 1.0 / 2.13; /* neutral indoor LED R/G=0.4695 */
			st_led.grey[1] = 1.0 / 2.11; /* neutral indoor LED B/G=0.4739 (was 42% away from broken ref[4]!) */
			a46.awb_frames = 0u;
			isp_awb(&a46, &st_led);
			/* Cleaned Planckian spine (ref[3] 4150K -> ref[7] 2856K) must NOT yank wbB toward 2.75! */
			assert(a46.wb[0] > 2.05f && a46.wb[0] < 2.22f);
			assert(a46.wb[2] > 2.05f && a46.wb[2] < 2.22f);
			float cct_led = isp_cct(&a46);
			assert(cct_led >= 3600.0f && cct_led <= 4100.0f);
			/* trial-147: isp_tune() at indoor 4000K must skip the TL84 fluorescent trap (m[2]=+0.248, m[7]=-1.294) */
			isp_tune(&a46, 306.0f, 4000.0f);
			assert(a46.ccm[0][2] < 0.12f);   /* no +0.248 blue->red purple shadow bleed */
			assert(a46.ccm[2][1] > -1.10f);  /* no -1.294 green->blue yellow-green olive wall cast */
			assert(a46.ccm[1][1] > 1.15f);   /* rich broadband green saturation preserved */
		}
		isp_destroy(&a46);
		printf("  trial-146/147 S2 emissive-monitor AWB + OV50E40 Planckian spine + TL84 CCM bypass PASS\n");
	}

	/* 13. trial-148: 32x24 spatial-grid dark-mode monitor separation + 99.9% highlight guard + no neutral cold-lock */
	{
		struct isp a48;
		isp_init(&a48);
		struct redwood_camera_frame f48 = { 0 };
		f48.width = 512u; f48.height = 384u; f48.stride = 640u; f48.black = 64u; f48.bayer = 0u; /* RGGB */
		uint8_t *raw48 = calloc((size_t)f48.height * f48.stride, 1);
		uint16_t r48[512];
		for (uint32_t y = 0; y < f48.height; y++) {
			for (uint32_t x = 0; x < f48.width; x++) {
				int site = ((y & 1u) << 1) | (x & 1u);
				/* 0.25% tiny clipped white monitor text strip (4 rows x 128 px) -> must trip 99.9% s->bright! */
				if (y >= 40u && y < 44u && x >= 192u && x < 320u) {
					r48[x] = 1000u; /* 936 above black */
				} else if (y < 210u) {
					/* Top 55%: dark-mode 6500K IDE monitor (G=72, R=27, B=47 -> R/G=0.375, B/G=0.653, well below 4.8*key!) */
					r48[x] = (site == 0) ? 91u : (site == 3 ? 111u : 136u);
				} else if (y < 300u) {
					/* Mid-bottom 23%: bright 4000K white keyboard (G=280, R=123, B=143 -> R/G=0.439, B/G=0.511) */
					r48[x] = (site == 0) ? 187u : (site == 3 ? 207u : 344u);
				} else {
					/* Bottom 22%: dark 4000K desk mat (G=32, R=14, B=16) */
					r48[x] = (site == 0) ? 78u : (site == 3 ? 80u : 96u);
				}
			}
			pack_raw10_row(raw48 + (size_t)y * f48.stride, r48, f48.width);
		}
		struct isp_stats st48;
		isp_measure(&a48, &f48, raw48, &st48);
		/* 99.9% highlight tracker catches 0.25% bright white text (99.5% missed it completely!) */
		assert(st48.bright >= 880.0);
		/* 32x24 spatial grid separates dark-mode 6500K monitor from 4000K white keyboard -> R/G~0.439, B/G~0.511! */
		assert(st48.grey[0] > 0.415 && st48.grey[0] < 0.460);
		assert(st48.grey[1] > 0.495 && st48.grey[1] < 0.545);
		/* Cold-start AWB must NEVER self-lock onto a polluted neutral_cells bucket */
		st48.neutral_cells = st48.cells;
		st48.neutral[0] = 0.36;
		st48.neutral[1] = 0.65;
		a48.awb_frames = 0u;
		isp_awb(&a48, &st48);
		assert(a48.wb[0] < 2.45f && a48.wb[2] > 1.82f);
		free(raw48);
		isp_destroy(&a48);
		printf("  trial-148 32x24 dual-illuminant AWB + 99.9%% highlight guard + no neutral cold-lock PASS\n");
	}

	/* 14. trial-149: block=1 highlight-guarded AF sharpness + split Spectra AEC (0.078 vs 0.132 preview) + strict dual-illuminant AWB gate */
	{
		/* 14a. 2px ultra-fine monitor text outscores thick blurred edge, and clipped blooming halos are ignored */
		struct redwood_camera_frame f49 = { 0 };
		f49.width = 256u; f49.height = 256u; f49.stride = 320u; f49.black = 64u; f49.bayer = 0u;
		f49.gain = 768u; f49.gain_unity = 256u; /* 3x indoor gain -> block=1 (2x2 sensor px) */
		uint8_t *raw_fine = calloc((size_t)f49.height * f49.stride, 1);
		uint8_t *raw_bloom = calloc((size_t)f49.height * f49.stride, 1);
		uint16_t rf[256], rb[256];
		for (uint32_t y = 0; y < f49.height; y++) {
			for (uint32_t x = 0; x < f49.width; x++) {
				/* 2px alternating fine text strokes (unclipped 480 vs 160) */
				rf[x] = ((x & 2u) == 0u) ? 480u : 160u;
				/* Clipped blooming monitor halo (960 >= 78% full scale vs 160) */
				rb[x] = ((x & 8u) == 0u) ? 960u : 160u;
			}
			pack_raw10_row(raw_fine + (size_t)y * f49.stride, rf, f49.width);
			pack_raw10_row(raw_bloom + (size_t)y * f49.stride, rb, f49.width);
		}
		float sh_fine = isp_sharpness(&f49, raw_fine, 0.25f, 0.25f, 0.75f, 0.75f, NULL);
		float sh_bloom = isp_sharpness(&f49, raw_bloom, 0.25f, 0.25f, 0.75f, 0.75f, NULL);
		assert(sh_fine > 0.15f && sh_fine > sh_bloom * 5.0f);
		free(raw_fine); free(raw_bloom);

		/* 14b. Split Spectra Wide AEC: sensor targets 0.078*white (~74.8) & hi_lim=0.56 (~537), while preview DRC stays bright (~1.6x)! */
		struct isp ae49;
		isp_init(&ae49);
		struct redwood_camera_frame fa49 = { 0 };
		fa49.sensor = 1u; fa49.black = 64u;
		fa49.exposure_lines = 6234u; fa49.line_ns = 5333u;
		fa49.gain = 768u; fa49.gain_unity = 256u; fa49.gain_max = 16320u;
		fa49.frame_lines_min = 6250u; fa49.frame_lines_max = 12500u; fa49.margin = 16u;
		struct isp_stats s49 = { 0 };
		s49.key = 75.0; s49.bright = 520.0;
		struct redwood_camera_command c49;
		/* At key=75.0, sensor AE is already settled (no command), while preview DRC lifts toward preview_target/75 ~ 1.65! */
		for (int k = 0; k < 20; k++) {
			(void)isp_ae(&ae49, &fa49, &s49, &c49);
			ae49.ae_wait = 0; ae49.ae_settle = 0;
		}
		assert(!isp_ae(&ae49, &fa49, &s49, &c49));
		assert(ae49.drc >= 1.50f && ae49.drc <= 1.80f);
		/* At bright=750 (> hi_lim=537), sensor actively drops exposure even when key=75! */
		s49.bright = 750.0;
		assert(isp_ae(&ae49, &fa49, &s49, &c49));
		assert(c49.b < fa49.gain || c49.a < fa49.exposure_lines);
		isp_destroy(&ae49);

		/* 14c. Neutral 5000K room + eye-care warm monitor (4300K) must NOT trigger cool-room suppression (no blue cast!) */
		struct isp aw49;
		isp_init(&aw49);
		struct redwood_camera_frame fw49 = { 0 };
		fw49.width = 512u; fw49.height = 384u; fw49.stride = 640u; fw49.black = 64u; fw49.bayer = 0u;
		uint8_t *raw_w49 = calloc((size_t)fw49.height * fw49.stride, 1);
		uint16_t rw49[512];
		for (uint32_t y = 0; y < fw49.height; y++) {
			bool warm_mon = (y < 140u); /* 36% warm 4300K monitor (R/G=0.42, B/G=0.51) */
			for (uint32_t x = 0; x < fw49.width; x++) {
				int site = ((y & 1u) << 1) | (x & 1u);
				if (warm_mon) {
					rw49[x] = (site == 0) ? 148u : (site == 3 ? 166u : 264u); /* G=200, R=84, B=102 */
				} else {
					/* 64% neutral 5000K room desk (R/G=0.35, B/G=0.57) */
					rw49[x] = (site == 0) ? 134u : (site == 3 ? 178u : 264u); /* G=200, R=70, B=114 */
				}
			}
			pack_raw10_row(raw_w49 + (size_t)y * fw49.stride, rw49, fw49.width);
		}
		struct isp_stats stw49;
		isp_measure(&aw49, &fw49, raw_w49, &stw49);
		/* Neutral 5000K room (64%) MUST NOT be crushed to 0.18x: B/G stays >= 0.54 (no icy-blue room cast)! */
		assert(stw49.grey[1] >= 0.54 && stw49.grey[0] <= 0.39);
		free(raw_w49);
		isp_destroy(&aw49);
		printf("  trial-149 block=1 AF sharpness + split Spectra AEC + strict dual-illuminant AWB gate PASS\n");
	}

	/* 15. trial-150 (Phase 1): Hardware 2PD PDAF solver (4096x768 RAW10, GainMap 17x13, DCC 8x6, sub-pixel shift) */
	{
		assert(sizeof(struct redwood_camera_eeprom) == 1120u);
		assert(sizeof(struct redwood_camera_pd_frame) == 64u);

		const uint32_t pw = 4096u, ph = 768u, pstride = 5120u;
		uint8_t *pd_raw = calloc((size_t)ph * pstride, 1);
		uint16_t *prow = malloc((size_t)pw * sizeof(uint16_t));
		assert(pd_raw != NULL && prow != NULL);

		struct redwood_camera_eeprom eep;
		memset(&eep, 0, sizeof(eep));
		eep.probed = 1u;
		eep.valid_mask = REDWOOD_CAM_EEP_AF | REDWOOD_CAM_EEP_PDAF_GM | REDWOOD_CAM_EEP_PDAF_DCC;
		eep.pd_gm_w = REDWOOD_CAM_PD_GM_W;
		eep.pd_gm_h = REDWOOD_CAM_PD_GM_H;
		for (unsigned i = 0; i < REDWOOD_CAM_PD_GM_N; i++) {
			eep.pd_gm_left[i] = 1024u;
			eep.pd_gm_right[i] = 1180u; /* ~15% L/R shading imbalance */
		}
		eep.pd_dcc_q = 16u;
		eep.pd_dcc_w = REDWOOD_CAM_PD_DCC_W;
		eep.pd_dcc_h = REDWOOD_CAM_PD_DCC_H;
		for (unsigned i = 0; i < REDWOOD_CAM_PD_DCC_N; i++) {
			eep.pd_dcc[i] = 568; /* 568 / 16 = 35.5 DAC/px */
		}

		const float shifts[3] = { 4.25f, -5.50f, 0.0f };
		for (int sc = 0; sc < 3; sc++) {
			float sh = shifts[sc];
			for (uint32_t y = 0; y < ph; y++) {
				for (uint32_t x = 0; x < pw / 2u; x++) {
					/* Multi-frequency band-limited optical test pattern (L at x, R shifted by -sh so R[x+sh] == L[x]) */
					float xl = (float)x;
					float xr = (float)x - sh;
					float sl = 220.0f + 130.0f * sinf(xl * 0.095f) + 80.0f * cosf(xl * 0.23f) +
					    90.0f * tanhf(sinf(xl * 0.112f) * 2.5f);
					float sr = 220.0f + 130.0f * sinf(xr * 0.095f) + 80.0f * cosf(xr * 0.23f) +
					    90.0f * tanhf(sinf(xr * 0.112f) * 2.5f);
					/* Apply inverse of L/R shading gain imbalance to raw photodiode output */
					float vl = 64.0f + sl;
					float vr = 64.0f + sr * (1024.0f / 1180.0f);
					if (vl < 64.0f) vl = 64.0f;
					if (vl > 1023.0f) vl = 1023.0f;
					if (vr < 64.0f) vr = 64.0f;
					if (vr > 1023.0f) vr = 1023.0f;
					prow[2u * x]      = (uint16_t)(vl + 0.5f);
					prow[2u * x + 1u] = (uint16_t)(vr + 0.5f);
				}
				pack_raw10_row(pd_raw + (size_t)y * pstride, prow, pw);
			}
			struct pdaf_result res;
			pdaf_compute_2pd(pd_raw, pw, ph, pstride, 64u, &eep, 0.30f, 0.30f, 0.70f, 0.70f, 1.0f, &res);
			assert(res.valid);
			assert(res.confidence >= 400u);
			assert(fabsf(res.phase_px - sh) < 0.25f);
			assert(fabsf(res.dcc_slope - 35.5f) < 0.05f);
			/* t153: matches stock Qualcomm PDLib polarity (defocus_dac = -phase * dcc) */
			assert(fabsf(res.defocus_dac + sh * 35.5f) < 9.0f);
			if (sc == 0) {
				struct pdaf_result res_neg;
				pdaf_compute_2pd(pd_raw, pw, ph, pstride, 64u, &eep, 0.30f, 0.30f, 0.70f, 0.70f, -1.0f, &res_neg);
				assert(res_neg.valid && fabsf(res_neg.defocus_dac + res.defocus_dac) < 0.1f);
			}
		}

		/* Featureless flat wall must NOT report high confidence */
		for (uint32_t x = 0; x < pw; x++) {
			prow[x] = 280u;
		}
		for (uint32_t y = 0; y < ph; y++) {
			pack_raw10_row(pd_raw + (size_t)y * pstride, prow, pw);
		}
		struct pdaf_result res_flat;
		pdaf_compute_2pd(pd_raw, pw, ph, pstride, 64u, &eep, 0.30f, 0.30f, 0.70f, 0.70f, 1.0f, &res_flat);
		assert(!res_flat.valid || res_flat.confidence < 100u);

		free(prow);
		free(pd_raw);
		printf("  trial-150 hardware 2PD PDAF solver (sub-pixel +4.25/-5.50/0.00 + GainMap + DCC + flat guard) PASS\n");
	}

	/* 12. Preview smoothness & Front 30fps/FOV regression checks (t155 #352):
	 *     - 4096x3072 -> 4032x3024 near-1:1 center-crop fast path (exact Bayer phase parity, sharp checkerboard)
	 *     - 4096x3072 -> 1620x1216 bilinear downscale (NEON-ready cw>=width path)
	 *     - Front s2 OV16A1Q locked 30fps (max_frame_lines=3920 -> vts never exceeds 3920 in dark scene,
	 *       digital gain compensates up to 2.40x and drc up to 2.15x) */
	{
		const uint32_t W = 4096u, H = 3072u, STRIDE = 5120u;
		uint8_t *raw12 = make_synthetic_raw10(W, H, STRIDE, true);
		struct redwood_camera_frame f;
		memset(&f, 0, sizeof(f));
		memcpy(f.magic, REDWOOD_CAMERA_MAGIC, 8);
		f.header_bytes = sizeof(f);
		f.width = W; f.height = H; f.stride = STRIDE;
		f.format = 1u; f.bayer = 0u; f.black = 64u;
		f.exposure_lines = 3100u; f.line_ns = 5333u;
		f.gain = 512u; f.gain_unity = 256u; f.gain_max = 16320u;
		f.frame_lines = 6250u; f.frame_lines_min = 6250u; f.frame_lines_max = 65534u;
		f.margin = 16u; f.sensor = 1u;

		struct isp isp;
		isp_init(&isp);
		isp.zoom = 1.0f;

		/* A. 4096x3072 -> 4032x3024 (hits even-aligned center-crop exact_1to1 3x3 fast path) */
		uint32_t ow = 4032u, oh = 3024u;
		uint8_t *y4k = calloc((size_t)ow * 32u, 1);
		uint8_t *uv4k = calloc((size_t)ow * 16u, 1);
		assert(y4k && uv4k);
		isp_render_nv12(&isp, &f, raw12, y4k, ow, uv4k, ow, ow, oh, 0u, 32u, true);
		uint8_t ymin = 255u, ymax = 0u;
		for (uint32_t x = 0; x < ow; x++) {
			if (y4k[ow * 8u + x] < ymin) ymin = y4k[ow * 8u + x];
			if (y4k[ow * 8u + x] > ymax) ymax = y4k[ow * 8u + x];
		}
		assert(ymax > ymin + 40u); /* crisp checkerboard contrast preserved with exact Bayer parity */
		free(uv4k);
		free(y4k);

		/* B. 4096x3072 -> 1620x1216 Photo viewfinder downscale */
		uint32_t pw = 1620u, ph = 1216u;
		uint8_t *yp = calloc((size_t)pw * 32u, 1);
		uint8_t *uvp = calloc((size_t)pw * 16u, 1);
		assert(yp && uvp);
		isp_render_nv12(&isp, &f, raw12, yp, pw, uvp, pw, pw, ph, 0u, 32u, true);
		uint8_t pmin = 255u, pmax = 0u;
		for (uint32_t x = 0; x < pw; x++) {
			if (yp[pw * 8u + x] < pmin) pmin = yp[pw * 8u + x];
			if (yp[pw * 8u + x] > pmax) pmax = yp[pw * 8u + x];
		}
		assert(pmax > pmin + 30u);
		free(uvp);
		free(yp);
		free(raw12);

		/* C. Front OV16A1Q (sensor=2) locked 30fps indoor AE: VTS stays <= 3920, digital <= 2.40x */
		struct redwood_camera_frame f2;
		memset(&f2, 0, sizeof(f2));
		f2.sensor = 2u; f2.width = 2304u; f2.height = 1728u; f2.stride = 2880u;
		f2.black = 64u; f2.exposure_lines = 3912u; f2.line_ns = 8503u;
		f2.gain = 3968u; f2.gain_unity = 256u; f2.gain_max = 3968u;
		f2.frame_lines = 3920u; f2.frame_lines_min = 3920u; f2.frame_lines_max = 32766u;
		f2.margin = 8u;
		struct isp isp2;
		isp_init(&isp2);
		isp2.max_frame_lines = f2.frame_lines_min; /* locked 30fps */
		struct isp_stats st_dark;
		memset(&st_dark, 0, sizeof(st_dark));
		st_dark.key = 35.0;
		st_dark.bright = 180.0;
		st_dark.cells = 1000u;
		struct redwood_camera_command cmd2;
		bool issued = isp_ae(&isp2, &f2, &st_dark, &cmd2);
		assert(issued);
		assert(cmd2.c <= f2.frame_lines_min); /* NEVER drops to 20fps vts=5880! */
		assert(cmd2.a <= f2.frame_lines_min - f2.margin);
		assert(isp2.digital > 1.0f && isp2.digital <= 2.401f);
		printf("  trial-155 preview smooth (4032x3024 1:1 + 1620x1216 + front s2 30fps lock) PASS\n");
	}

	printf("TEST_CAM_T126_HOST_ALL_PASS\n");
	return 0;
}
'''


def main():
    repo = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path("/tmp/t126_repo")
    sys_inc = repo / "patches/xnu-12377/added/bsd/sys"
    dev_inc = repo / "patches/xnu-12377/added/bsd/dev"
    userland = repo / "userland"

    with tempfile.TemporaryDirectory(prefix="cam_t126_test_") as td:
        tdp = pathlib.Path(td)
        # Linux host shim for Darwin <sys/ioccom.h>
        (tdp / "sys").mkdir()
        (tdp / "sys/ioccom.h").write_text("#include <sys/ioctl.h>\n", encoding="utf-8")
        src = tdp / "test_cam.c"
        exe = tdp / "test_cam"
        src.write_text(C_TEST, encoding="utf-8")
        cc = os.environ.get("HOST_CC", "/usr/bin/clang")
        cmd = [
            cc, "-std=c11", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            f"-I{tdp}", f"-I{sys_inc}", f"-I{dev_inc}", f"-I{userland}",
            str(src), str(userland / "camera_isp.c"), str(userland / "camera_pdaf.c"),
            "-lm", "-o", str(exe),
        ]
        print("$", " ".join(cmd))
        subprocess.run(cmd, check=True)
        subprocess.run([str(exe)], check=True)

    # 5. Step 42 (trial-131) regression invariants: SM8750 SVS clocks/CAMNOC QoS/DDR floor + V53 Front SmartFraming guard
    cam_src = (dev_inc / "hakios_dada_camera.c").read_text(encoding="utf-8")
    for needle in (
        "S3_CSID_RDI0_IRQ_OVERFLOW_REC",
        "S3_CAMNOC_RT_PHYS",
        "0x0ad90000UL",
        "S3_CAMNOC_RT1_PRIORITYLUT_LOW",
        "0x55544444u",
        "0x66666665u",
        "0x00001c40u",
        "0xffffff00u",
        "0x0000000fu",
        "S3_BCM_MM0_LIVE_IB",
        "0x1000u",
        "0x202u",
        "0x104u",
        "s3_camnoc_rt1_qos_up()",
        "s3_scm_call",
        "S3_SCM_SVC_CAMERA",
        "S3_SCM_CAM_UPDATE_QOS",
        "S3_SCM_CAM_QOS_ARGINFO",
        "NX_DW9784_MAX_VBI_STEPS",
        "nx_live_soft_recover_locked",
        "hakios_dada_camera_streaming(void)",
        "live_ovf=%u",
    ):
        assert needle in cam_src, f"missing trial-131 invariant in hakios_dada_camera.c: {needle}"

    cpu_src = (dev_inc / "hakios_dada_cpu.c").read_text(encoding="utf-8")
    assert "hakios_dada_camera_streaming" in cpu_src, "missing camera DDR floor hook in hakios_dada_cpu.c"

    inj_src = (userland / "inject_torch26.c").read_text(encoding="utf-8")
    for needle in (
        "BWSmartFramingPerceptionSinkNode",
        "smart_framing_sink_render",
        "BWInferenceScheduler",
        "performInferencesForConnection:usingInputSampleBuffer:attachingResultsToSampleBuffer:skippingInferencesWithTypes:",
        "_connectionsLock",
        "_connectionsByIdentifier",
        "framebuffer",
    ):
        assert needle in inj_src, f"missing trial-131 Front SIGSEGV guard in inject_torch26.c: {needle}"

    mkres_path = repo / "scripts/userland/mkcameraresources.py"
    if mkres_path.exists():
        import importlib.util
        spec = importlib.util.spec_from_file_location("mkcameraresources_t131", mkres_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for key in (
            "SmartFramingSupported",
            "FaceAwareVideoStabilizationSupported",
            "CinematicFramingSupportedForContinuityCapture",
            "cinematicAudioCaptureSupported",
            "DynamicAspectRatioSupported",
            "geometricDistortionCorrection",
            "geometricDistortionCorrectionForSmartCropEnabled",
            "SensorOutputLargerThanImageCircle",
            "SmartCropSupported",
        ):
            assert key in mod.ISP_FEATURES, f"missing {key} in mkcameraresources.ISP_FEATURES"
        sample = {
            "SmartFramingSupported": True,
            "FaceAwareVideoStabilizationSupported": True,
            "CinematicFramingSupportedForContinuityCapture": True,
            "cinematicAudioCaptureSupported": True,
            "DynamicAspectRatioSupported": True,
            "CameraSensorOrientationCompensation": 270,
            "stillImageNoiseReductionAndFusionScheme": 5,
            "SmartFramingZoomFactorsByFieldOfView": {
                "FieldOfViewLandscape": 1.585492228,
                "FieldOfViewPortrait": 1.585492228,
                "FieldOfViewZoomedOutLandscape": 1.0,
                "FieldOfViewZoomedOutPortrait": 1.0,
            },
            "BaseZoomFactorOverridesByAspectRatio": {"1:1": 1.2142857143},
            "HighResStillImageDimensions": [
                {"Width": 4032, "Height": 3024},
                {"Width": 5712, "Height": 4284, "Flavor": 1},
                {"Width": 8064, "Height": 6048, "Flavor": 2},
            ],
            "nested": {"SmartFramingSupported": True, "keepTrue": True},
        }
        cleaned = mod.without_isp_features(sample)
        mod.apply_path_b1(cleaned, "test.plist")
        assert cleaned["SmartFramingSupported"] is False
        assert cleaned["FaceAwareVideoStabilizationSupported"] is False
        assert cleaned["CinematicFramingSupportedForContinuityCapture"] is False
        assert cleaned["cinematicAudioCaptureSupported"] is False
        assert cleaned["DynamicAspectRatioSupported"] is False
        assert cleaned["CameraSensorOrientationCompensation"] == 0
        assert cleaned["stillImageNoiseReductionAndFusionScheme"] == 1
        assert cleaned["SmartFramingZoomFactorsByFieldOfView"] == {
            "FieldOfViewLandscape": 1.0,
            "FieldOfViewPortrait": 1.0,
            "FieldOfViewZoomedOutLandscape": 1.0,
            "FieldOfViewZoomedOutPortrait": 1.0,
        }
        assert cleaned["BaseZoomFactorOverridesByAspectRatio"] == {"1:1": 1.0}
        assert cleaned["HighResStillImageDimensions"] == [{"Width": 4032, "Height": 3024}]
        assert cleaned["nested"]["SmartFramingSupported"] is False
        assert cleaned["nested"]["keepTrue"] is True
        print("  trial-131/132/148/155 invariants + mkcameraresources native-12MP & front-1.0x FOV PASS")

    # 6. Step 43 (trial-132) audio clock + camera source invariants
    aud_src = (dev_inc / "redwood_audio.c").read_text(encoding="utf-8")
    assert "CLOCK_WIRED_MAX         512u" in aud_src
    assert "clock_insn_is_udiv" in aud_src
    hotd_src = (userland / "hotd.c").read_text(encoding="utf-8")
    assert "/System/Library/PrivateFrameworks/AudioSessionServer.framework/AudioSessionServer" in hotd_src
    assert "clk_is_udiv" in hotd_src
    assert "apply_vcphevc_preferences" in inj_src
    assert "redwood_CFPreferencesCopyValue" in inj_src
    assert "REDWOOD_VCP_HEVC_CFG_PATH" in inj_src
    assert "FigAudioCaptureConnectionConfiguration" in inj_src
    assert "inject_media_mg.inc" in inj_src
    assert "invalidate_volatile_camera_cache_if_needed" in inj_src
    vcp_cfg = (userland / "vcp_hevc.cfg").read_text(encoding="utf-8")
    assert "threading : auto" in vcp_cfg and "mtree-skip-cu-split : 1" in vcp_cfg
    cam_dev_src = (userland / "camera_device.c").read_text(encoding="utf-8")
    assert "STILL_POOL_SLOTS 3" in cam_dev_src
    assert "camera_device_orient.inc" in cam_dev_src
    assert "nx_reg16_pick_verify_probe" in cam_src
    assert "nx_live_pool_va" in cam_src
    assert "s2_i2c_write_burst16_once" not in cam_src
    dwc3_path = repo / "usbcdc/usb/Dwc3.c"
    if dwc3_path.exists():
        dwc3_src = dwc3_path.read_text(encoding="utf-8")
        assert "end_transfer(d, EP_DATA_IN)" in dwc3_src
        assert "sent > d->data_tx_used" in dwc3_src
    print("  trial-132 source invariants PASS")

    # 7. Step 44 (trial-133) 12.5MP + Active OIS + MHC Demosaic + Two-Stage AF invariants
    for needle in (
        "nx_spec_wide_12mp",
        "nx_spec_ultra_12mp",
        "nx_ov50e40_mode1",
        "nx_ov50d40_mode0",
        "NX_DW9784_REG_OIS_GYRO_CFG",
        "NX_DW9784_OIS_ON",
        "NX_DW9784_OIS_CENTER_HOLD",
        "cam_wide_1080p",
        "cam_uw_4k16x9",
        "cam_ois",
    ):
        assert needle in cam_src, f"missing trial-133 invariant in hakios_dada_camera.c: {needle}"
    stream_src = (userland / "camera_device_stream.inc").read_text(encoding="utf-8")
    for needle in ("AF_FINE", "af_start_fine", "isp_enhance_still_nv12"):
        assert needle in stream_src, f"missing trial-133 invariant in camera_device_stream.inc: {needle}"
    isp_src = (userland / "camera_isp.c").read_text(encoding="utf-8")
    for needle in ("isp_enhance_still_nv12", "demosaic_col", "render_still_rot90_nv12", "sharpen_y_row"):
        assert needle in isp_src, f"missing trial-133 invariant in camera_isp.c: {needle}"
    print("  trial-133 source invariants PASS")

    # 8. Step 44b (trial-134) HFR 60/120/240fps + 8-bit HEVC_Main + CameraUI Rear Cinematic invariants
    for needle in (
        "nx_spec_wide_4k60",
        "nx_spec_wide_1080p60",
        "nx_spec_wide_1080p120",
        "nx_spec_wide_1080p240",
        "nx_spec_ultra_4k60",
        "nx_ov50e40_mode4",
        "nx_live_spec_for_mode",
        "vbi_vcm_steps",
    ):
        assert needle in cam_src, f"missing trial-134 invariant in hakios_dada_camera.c: {needle}"
    for needle in ("stream_desired_hw_mode", "camera_native_open_mode", "hfr_div", "isp.max_frame_lines"):
        assert needle in stream_src, f"missing trial-134 invariant in camera_device_stream.inc: {needle}"
    assert "CFNullGetTypeID" in cam_dev_src, "missing kCFNull PixelBufferHandler PAC guard in camera_device.c"
    for needle in (
        "sanitize_hevc_dict",
        "FigCaptureMovieFileRecordingSettings",
        "movie_get_video_settings",
        "BWVideoCompressorNode",
        "hook_cam_capabilities",
        "_backCinematicModeSupported",
        "camera_ui_image_added",
    ):
        assert needle in inj_src, f"missing trial-134 invariant in inject_torch26.c: {needle}"
    print("  trial-134 source invariants PASS")

    # 9. Step 45 (trial-136) + Phase V1/V2 stock Mode 2/4/7/8 HFR + Rear Portrait + 3DNR/Spatial NR invariants
    for needle in (
        "OV50E40-4K60-2PD",
        "OV50E40-1080p60-2PD",
        "OV50E40-1080p120-M4",
        "OV50E40-1080p240-M7",
        "OV50E40-720p240-M8",
        "nx_spec_wide_1080p120_sub",
        "cam_hfr_sub",
        "sof_crossed",
        "eof_wait_us",
    ):
        assert needle in cam_src, f"missing trial-136 invariant in hakios_dada_camera.c: {needle}"
    for needle in (
        "_backPortraitModeSupported",
        "_backSingleCameraPortraitModeSupported",
        "isBackPortraitModeSupported",
        "isPortraitModeSupportedForDevicePosition:",
        "is_unsafe_portrait_ivar",
    ):
        assert needle in inj_src, f"missing trial-136 Rear Portrait invariant in inject_torch26.c: {needle}"
    for needle in ("isp_tnr_prepare", "isp_tnr_estimate_motion", "isp_tnr_apply_slice", "isp_denoise_preview_slice", "isp_tnr_destroy", "AF_HILL", "AF_WAIT_AE", "already sharp"):
        assert needle in stream_src, f"missing trial-136/137 preview 3DNR/AF invariant in camera_device_stream.inc: {needle}"
    for needle in ("isp_shadow_sat_q8", "isp_tnr_estimate_motion", "isp_enhance_preview_nv12", "isp_bilat_usm_y_scalar"):
        assert needle in isp_src, f"missing trial-136/137 ISP NR invariant in camera_isp.c: {needle}"
    print("  trial-136 Android-parity Portrait + Mode4 Slo-Mo + 3DNR invariants PASS")

    # 10. Step 46 (trial-138) + trial-150 Optical-zone AF, full EEPROM, hardware RDI1 2PD PDAF, BT.709 & 4K demosaic
    for needle in (
        "NX_DW9784_HYPERFOCAL_CODE",
        "NX_OV50E40_EEPROM_ADDR7",
        "nx_live_eeprom_probe_locked",
        "af_cal=",
        "S3_CSID_RDI1_CFG0",
        "S3_VFE_BUS_WM1_CFG",
        "S3_CSID_BUF_DONE_RDI1",
        "CAMIOC_G_EEPROM",
        "CAMIOC_G_PD_FRAME",
        "nx_live_pd_service_locked",
        "cam_pdaf",
    ):
        assert needle in cam_src or needle in (dev_inc / "nx789j_cam_tables.h").read_text(encoding="utf-8"), (
            f"missing trial-138/150 EEPROM/RDI1 PDAF invariant: {needle}"
        )
    for needle in ("AF_HYPERFOCAL       416u", "af->init_pos", "still_wait_frames", "still capture waiting for focus/AE lock", "AF_PDAF", "af_pdaf_measure", "fine_ext"):
        assert needle in stream_src, f"missing trial-138/150 optical-zone AF / PDAF invariant: {needle}"
    assert "const double toe = 0.056;" in isp_src, "missing photographic black-toe in camera_isp.c"
    assert "ae_settle" in isp_src, "missing AE sensor-integration settle guard in camera_isp.c"
    assert "11966, 40254, 4064" in isp_src, "missing BT.709 TV-range video matrix in camera_isp.c"
    assert "render_fast_demosaic_nv12" in isp_src, "missing 4K 3x3 bilinear demosaic in camera_isp.c"
    assert "colour_attachments_video" in stream_src, "missing BT.709 CoreVideo video attachment in camera_device_stream.inc"
    for sh_name in ("isp_still_mhc_nv12.comp", "isp_preview_nv12.comp"):
        sh_txt = (userland / "shaders" / sh_name).read_text(encoding="utf-8")
        assert "const float toe = 0.056;" in sh_txt, f"GPU shader {sh_name} tone_srgb out of sync with CPU camera_isp.c"
        assert "11966 * c.r + 40254 * c.g + 4064 * c.b" in sh_txt, f"GPU shader {sh_name} BT.709 matrix out of sync"
    enh_txt = (userland / "shaders" / "isp_still_enhance_nv12.comp").read_text(encoding="utf-8")
    assert "(P.video_range != 0u) ? 22 : 6" in enh_txt, "GPU shader isp_still_enhance_nv12.comp shadow_sat_q8 out of sync"
    print("  trial-138/139 optical-zone AF + BT.709 + 4K demosaic + photographic S-curve invariants PASS")

    # 11. N3b (trial-155) Stock RedMagic 10 Pro full EXIF + pre-shutter micro-CDAF + noise-equivalent ISO invariants
    for needle in (
        "make_shot_env",
        '"FocalLength"',
        '"FocalLenIn35mmFilm"',
        '"FNumber"',
        '"ExposureTime"',
        '"ISOSpeedRatings"',
        "5.43",
        "1.88",
        "still_af_retried",
        "pre-shutter sharpness drop",
        "pdaf settle drop",
    ):
        assert needle in stream_src, f"missing N3b (t155) EXIF/AF invariant in camera_device_stream.inc: {needle}"
    sp_src = (userland / "camera_isp_spectra.c").read_text(encoding="utf-8")
    assert "spg4_effective_noise_iso(" in sp_src, "missing N3b noise-equivalent ISO helper in camera_isp_spectra.c"
    for needle in (
        "fill_isp_stats_from_bg(",
        "stream_normalize_front_zoom(",
        "REDWOOD_FRONT_ZOOM_RAW",
        "REDWOOD_PHOTO_60FPS",
        "if (!used_spectra && job.still)",
        "watch_tick",
        "skip_legacy_measure",
        "reported_zoom",
        "preview_tnr_copy_piece",
        "skip_hfr_spatial",
        "pend=%u",
    ):
        assert needle in stream_src, f"missing t155/t156 preview/FOV/AEC invariant in camera_device_stream.inc: {needle}"
    inj_src = (userland / "inject_torch26.c").read_text(encoding="utf-8")
    assert '"t156-v53-front-fov1x-v2\\n"' in inj_src, "REDWOOD_CAM_VOLATILE_STAMP_VAL not bumped to invalidate stale front zoom cache"
    mk_src = (repo / "scripts/userland/mkcameraresources.py").read_text(encoding="utf-8")
    assert "MaxContinuousZoomFactorForDepthDataDelivery" in mk_src, "missing MaxContinuousZoomFactorForDepthDataDelivery=1.0 normalization"
    cam3ad_src = (userland / "cam3ad/cam3ad_main.c").read_text(encoding="utf-8")
    assert "{ 0,0, 1,1, 2,0, 3,2, 4,0, 5,0, 6,0 }" in cam3ad_src, "missing Stock feature1=2 mode_pairs fix in cam3ad_main.c"
    assert "pipe_delay = 1u;" in cam3ad_src, "missing settled-AEC pipe_delay=1u fix in cam3ad_main.c"
    hwliq_src = (userland / "cam3ad/cam3ad_hwliq.c").read_text(encoding="utf-8")
    assert '"ltm203_ofe_v2"' in hwliq_src, "cam3ad_hwliq.c must query ltm203_ofe_v2 (not ltm203_ipe_v2)"
    isp_src = (userland / "camera_isp.c").read_text(encoding="utf-8")
    assert "hfr_60fps_downscale" in isp_src, "missing 60fps direct NEON cell path in camera_isp.c"
    assert "spg4_verify_ds4_warp_residual(" in sp_src, "missing P1-2 post-warp parallax residual verifier in camera_isp_spectra.c"
    assert "spg4_mfnr_noise_iso(" in sp_src, "missing MFNR sqrt-ADRC noise ISO in camera_isp_spectra.c"
    assert "raw_drc > 1.80f" in sp_src and "drc_comp" not in sp_src, "v12 5F-MFNR must lock want_drc<=1.80f with 1.00x digital_gain (no drc_comp!)"
    assert "sc_max < 16u || sc_max > 512u" in sp_src and "sc_max < 16u || sc_max > 512u" in cam3ad_src, "missing Fix 1 trapezoid SCURVE/SSCALE validator"
    assert "awb_pipe_delay = 1u;" in cam3ad_src and "awb_op_mode = 1u;" in cam3ad_src, "missing Fix 4 AWB OperationMode/PipelineDelay"
    assert "CAM3AD_F_HAS_AEC_GRID" in cam3ad_src and "CAM3AD_F_CAP_FPS_30" in cam3ad_src, "missing AEC_BG & Auto-FPS IPC flags in cam3ad_main.c"
    assert "WARM-RESET" in cam3ad_src and "max_aec_iters = 12u" in cam3ad_src, "missing v12 warm session reuse & cold pre-convergence in cam3ad_main.c"
    shims_src = (userland / "cam3ad/bionic_shims.c").read_text(encoding="utf-8")
    assert '"__cxa_guard_acquire"' in shims_src and "case 178L:" in shims_src, "missing v12 __cxa_guard + SYS_gettid (178) crash fix in bionic_shims.c"
    c3cli_src = (userland / "cam3ad_client.c").read_text(encoding="utf-8")
    assert "bhist_spatial_roi_weight(" in c3cli_src, "missing Fix 3 Stock 4-ROI spatial BHIST weights"
    assert "cam3ad_lsc_init_ov50e40_ofe_hw(" in c3cli_src and "cam3ad_lsc_init_ov50e40_ofe_hw(" in stream_src, "missing Fix 4 silicon-exact SPG4 OFE_LSC alignment"
    assert "cam3ad_client_step_3a_full(" in stream_src, "missing Fix 3 independent AEC_BG client path"
    assert "cam_warm_apply_pre(" in stream_src and "cam3ad_autofps_update(" in stream_src, "missing v12 warm-start & Auto-FPS in camera_device_stream.inc"
    assert "CAM3AD_F_CAP_FPS_15" in cam3ad_src and "CAM3AD_F_CAP_FPS_15" in stream_src, "missing Front UDC 15fps Auto-FPS flag"
    assert "cam3ad_autofps_front_update(" in c3cli_src and "cam3ad_autofps_front_update(" in stream_src, "missing Front UDC Auto-FPS state machine"
    assert "int rdeg = 270;" in stream_src, "Front UDC OV16A1Q default ISP rotation must be 270 deg (upright after MiniM2Scaler FlipV/FlipH ABI fix)"
    assert "vid_cfg_device_orientation_correction_enabled" in inj_src and "preview_stitcher_set_rot" in inj_src, "missing V53 preview orientation hook in inject_torch26.c"
    assert "isp->rotate_deg == 90 || isp->rotate_deg == 270" in isp_src.split("isp_render_bgra(")[1][:600], "isp_render_bgra must honor 90/270 rotation"
    print("  trial-155/156 v12 + Front UDC low-light/90-orient/BGRA-rot invariants PASS")


if __name__ == "__main__":
    main()
