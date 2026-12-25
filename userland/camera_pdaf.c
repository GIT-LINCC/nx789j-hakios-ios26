// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Hardware 2PD (Dual-Photodiode) PDAF solver for NX789J OV50E40 (4096x768 MIPI RAW10, RDI1/WM1).
 * Uses factory OV50E40 EEPROM 17x13 Left/Right GainMap normalization + 8x6 DCC slope lookup.
 */
#include "camera_pdaf.h"

#include <math.h>
#include <stddef.h>
#include <string.h>

#define PDAF_MAX_LAG            16
#define PDAF_NUM_LAGS           (2 * PDAF_MAX_LAG + 1)
#define PDAF_MAX_PAIR_W         2048u
#define PDAF_DEFAULT_DCC_SLOPE  33.9f /* Verified NX789J OV50E40 8x6 Q4 EEPROM global mean (33.9 DAC/px) */

static float
pdaf_sample_grid_u16(const uint16_t *grid, uint32_t gw, uint32_t gh, float u, float v)
{
	if (grid == NULL || gw < 2u || gh < 2u) {
		return 1.0f;
	}
	float fx = u * (float)(gw - 1u);
	float fy = v * (float)(gh - 1u);
	if (fx < 0.0f) fx = 0.0f;
	if (fy < 0.0f) fy = 0.0f;
	if (fx > (float)(gw - 1u)) fx = (float)(gw - 1u);
	if (fy > (float)(gh - 1u)) fy = (float)(gh - 1u);
	uint32_t x0 = (uint32_t)fx;
	uint32_t y0 = (uint32_t)fy;
	uint32_t x1 = (x0 + 1u < gw) ? (x0 + 1u) : x0;
	uint32_t y1 = (y0 + 1u < gh) ? (y0 + 1u) : y0;
	float tx = fx - (float)x0;
	float ty = fy - (float)y0;
	float v00 = (float)grid[y0 * gw + x0];
	float v10 = (float)grid[y0 * gw + x1];
	float v01 = (float)grid[y1 * gw + x0];
	float v11 = (float)grid[y1 * gw + x1];
	float top = v00 + (v10 - v00) * tx;
	float bot = v01 + (v11 - v01) * tx;
	return top + (bot - top) * ty;
}

static float
pdaf_lookup_dcc(const struct redwood_camera_eeprom *eep, float cx, float cy)
{
	if (eep == NULL || (eep->valid_mask & REDWOOD_CAM_EEP_PDAF_DCC) == 0u) {
		return PDAF_DEFAULT_DCC_SLOPE;
	}
	uint32_t gw = REDWOOD_CAM_PD_DCC_W;
	uint32_t gh = REDWOOD_CAM_PD_DCC_H;
	float fx = cx * (float)(gw - 1u);
	float fy = cy * (float)(gh - 1u);
	if (fx < 0.0f) fx = 0.0f;
	if (fy < 0.0f) fy = 0.0f;
	if (fx > (float)(gw - 1u)) fx = (float)(gw - 1u);
	if (fy > (float)(gh - 1u)) fy = (float)(gh - 1u);
	uint32_t x0 = (uint32_t)fx;
	uint32_t y0 = (uint32_t)fy;
	uint32_t x1 = (x0 + 1u < gw) ? (x0 + 1u) : x0;
	uint32_t y1 = (y0 + 1u < gh) ? (y0 + 1u) : y0;
	float tx = fx - (float)x0;
	float ty = fy - (float)y0;
	float v00 = (float)eep->pd_dcc[y0 * gw + x0];
	float v10 = (float)eep->pd_dcc[y0 * gw + x1];
	float v01 = (float)eep->pd_dcc[y1 * gw + x0];
	float v11 = (float)eep->pd_dcc[y1 * gw + x1];
	float raw = (v00 + (v10 - v00) * tx) * (1.0f - ty) + (v01 + (v11 - v01) * tx) * ty;

	/* QTI DCC Q-format scaling: OV50E40 EEPROM stores shift exponent q=4 (1<<4 = 16);
	 * also accept direct power-of-2 Q-factors (16..1024) used by other modules. */
	float div = 16.0f;
	if (eep->pd_dcc_q >= 1u && eep->pd_dcc_q <= 12u) {
		div = (float)(1u << eep->pd_dcc_q);
	} else if (eep->pd_dcc_q == 16u || eep->pd_dcc_q == 32u || eep->pd_dcc_q == 64u ||
	    eep->pd_dcc_q == 128u || eep->pd_dcc_q == 256u || eep->pd_dcc_q == 1024u) {
		div = (float)eep->pd_dcc_q;
	}
	float slope = raw / div;
	if (!isfinite(slope) || fabsf(slope) < 6.0f || fabsf(slope) > 160.0f) {
		/* Try unscaled Q4 fallback when pd_dcc_q carries knot count instead of Q-factor */
		slope = raw / 16.0f;
		if (!isfinite(slope) || fabsf(slope) < 6.0f || fabsf(slope) > 160.0f) {
			return PDAF_DEFAULT_DCC_SLOPE;
		}
	}
	return slope;
}

static inline void
pdaf_unpack_raw10_4(const uint8_t *p, uint16_t out[4])
{
	uint8_t b4 = p[4];
	out[0] = (uint16_t)(((uint16_t)p[0] << 2) | (b4 & 0x03u));
	out[1] = (uint16_t)(((uint16_t)p[1] << 2) | ((b4 >> 2) & 0x03u));
	out[2] = (uint16_t)(((uint16_t)p[2] << 2) | ((b4 >> 4) & 0x03u));
	out[3] = (uint16_t)(((uint16_t)p[3] << 2) | ((b4 >> 6) & 0x03u));
}

void
pdaf_compute_2pd(const uint8_t *raw_pd, uint32_t width, uint32_t height, uint32_t stride,
    uint32_t black, const struct redwood_camera_eeprom *eep,
    float x0, float y0, float x1, float y1, float sign_scale, struct pdaf_result *out)
{
	if (out == NULL) {
		return;
	}
	memset(out, 0, sizeof(*out));
	if (raw_pd == NULL || width < 128u || height < 32u || (width & 3u) != 0u ||
	    stride < (width * 5u) / 4u) {
		return;
	}

	uint32_t pair_w = width / 2u;
	if (pair_w > PDAF_MAX_PAIR_W) {
		pair_w = PDAF_MAX_PAIR_W;
	}

	if (!isfinite(x0) || !isfinite(y0) || !isfinite(x1) || !isfinite(y1) || x1 <= x0 || y1 <= y0) {
		x0 = 0.30f; y0 = 0.30f; x1 = 0.70f; y1 = 0.70f;
	}
	if (x0 < 0.05f) x0 = 0.05f;
	if (y0 < 0.05f) y0 = 0.05f;
	if (x1 > 0.95f) x1 = 0.95f;
	if (y1 > 0.95f) y1 = 0.95f;
	if (x1 - x0 < 0.16f) {
		float cx = 0.5f * (x0 + x1);
		x0 = fmaxf(0.05f, cx - 0.08f);
		x1 = fminf(0.95f, cx + 0.08f);
	}
	if (y1 - y0 < 0.16f) {
		float cy = 0.5f * (y0 + y1);
		y0 = fmaxf(0.05f, cy - 0.08f);
		y1 = fminf(0.95f, cy + 0.08f);
	}

	/* Align px0/px1 to even 2PD pairs (each 5 bytes of RAW10 = 4 pixels = 2 L/R pairs) */
	uint32_t px0 = ((uint32_t)(x0 * (float)pair_w)) & ~1u;
	uint32_t px1 = ((uint32_t)(x1 * (float)pair_w) + 1u) & ~1u;
	uint32_t guard = (uint32_t)(PDAF_MAX_LAG + 2);
	if (px0 < guard) px0 = (guard + 1u) & ~1u;
	if (px1 + guard > pair_w) px1 = (pair_w - guard) & ~1u;
	if (px1 <= px0 + 32u) {
		return;
	}
	uint32_t rx0 = (px0 - guard) & ~1u;
	uint32_t rx1 = (px1 + guard + 1u) & ~1u;
	if (rx1 > pair_w) rx1 = pair_w & ~1u;
	uint32_t rw = rx1 - rx0;
	if (rw > PDAF_MAX_PAIR_W || rw <= 2u * guard + 16u) {
		return;
	}

	uint32_t py0 = (uint32_t)(y0 * (float)height);
	uint32_t py1 = (uint32_t)(y1 * (float)height);
	if (py1 > height) py1 = height;
	if (py1 <= py0 + 8u) {
		return;
	}

	bool use_gm = (eep != NULL && (eep->valid_mask & REDWOOD_CAM_EEP_PDAF_GM) != 0u &&
	    eep->pd_gm_w == REDWOOD_CAM_PD_GM_W && eep->pd_gm_h == REDWOOD_CAM_PD_GM_H);
	float gm_l_ref = 1.0f;
	if (use_gm) {
		uint32_t cidx = (REDWOOD_CAM_PD_GM_H / 2u) * REDWOOD_CAM_PD_GM_W + (REDWOOD_CAM_PD_GM_W / 2u);
		gm_l_ref = eep->pd_gm_left[cidx] > 16u ? (float)eep->pd_gm_left[cidx] : 1.0f;
	}

	float l_buf[PDAF_MAX_PAIR_W];
	float r_buf[PDAF_MAX_PAIR_W];
	float l_sm[PDAF_MAX_PAIR_W];
	float r_sm[PDAF_MAX_PAIR_W];
	double sad[PDAF_NUM_LAGS];
	memset(sad, 0, sizeof(sad));

	double sum_l_all = 0.0, sum_r_all = 0.0, sum_grad = 0.0;
	uint64_t total_px = 0, used_px = 0;

	/* Vertical 4-row binning improves SNR by 2x and runs in <0.5ms on Oryon */
	const uint32_t vbin = 4u;
	for (uint32_t y = py0; y + vbin <= py1; y += vbin) {
		float v_norm = ((float)y + 2.0f) / (float)height;
		memset(l_buf, 0, (size_t)rw * sizeof(float));
		memset(r_buf, 0, (size_t)rw * sizeof(float));

		for (uint32_t dy = 0u; dy < vbin; dy++) {
			const uint8_t *row = raw_pd + (size_t)(y + dy) * stride;
			for (uint32_t px = rx0; px + 1u < rx1; px += 2u) {
				uint16_t p4[4];
				pdaf_unpack_raw10_4(row + (size_t)(px >> 1) * 5u, p4);
				uint32_t idx = px - rx0;
				l_buf[idx]      += (p4[0] > black) ? (float)(p4[0] - black) : 0.0f;
				r_buf[idx]      += (p4[1] > black) ? (float)(p4[1] - black) : 0.0f;
				l_buf[idx + 1u] += (p4[2] > black) ? (float)(p4[2] - black) : 0.0f;
				r_buf[idx + 1u] += (p4[3] > black) ? (float)(p4[3] - black) : 0.0f;
			}
		}

		float inv_v = 1.0f / (float)vbin;
		double row_ml = 0.0, row_mr = 0.0;
		float wl = 1.0f, wr = 1.0f;
		for (uint32_t i = 0u; i < rw; i++) {
			float lv = l_buf[i] * inv_v;
			float rv = r_buf[i] * inv_v;
			if (use_gm) {
				if ((i & 7u) == 0u) {
					float u_norm = (float)(rx0 + i) / (float)pair_w;
					float gl = pdaf_sample_grid_u16(eep->pd_gm_left, REDWOOD_CAM_PD_GM_W, REDWOOD_CAM_PD_GM_H, u_norm, v_norm);
					float gr = pdaf_sample_grid_u16(eep->pd_gm_right, REDWOOD_CAM_PD_GM_W, REDWOOD_CAM_PD_GM_H, u_norm, v_norm);
					wl = (gl > 16.0f) ? (gl / gm_l_ref) : 1.0f;
					wr = (gr > 16.0f) ? (gr / gm_l_ref) : 1.0f;
					if (wl < 0.4f) wl = 0.4f;
					if (wl > 2.5f) wl = 2.5f;
					if (wr < 0.4f) wr = 0.4f;
					if (wr > 2.5f) wr = 2.5f;
				}
				lv *= wl;
				rv *= wr;
			}
			l_buf[i] = lv;
			r_buf[i] = rv;
			row_ml += lv;
			row_mr += rv;
		}
		float ml = (float)(row_ml / (double)rw);
		float mr = (float)(row_mr / (double)rw);
		sum_l_all += row_ml;
		sum_r_all += row_mr;
		total_px += rw;

		/* Gain-ratio equalize R to L within each super-row & apply [1,2,1]/4 horizontal denoising */
		float ratio = (mr > 4.0f && ml > 4.0f) ? (ml / mr) : 1.0f;
		if (ratio < 0.65f) ratio = 0.65f;
		if (ratio > 1.55f) ratio = 1.55f;
		l_sm[0] = l_buf[0] - ml;
		r_sm[0] = r_buf[0] * ratio - ml;
		l_sm[rw - 1u] = l_buf[rw - 1u] - ml;
		r_sm[rw - 1u] = r_buf[rw - 1u] * ratio - ml;
		for (uint32_t i = 1u; i + 1u < rw; i++) {
			l_sm[i] = 0.25f * (l_buf[i - 1u] + 2.0f * l_buf[i] + l_buf[i + 1u]) - ml;
			r_sm[i] = 0.25f * (r_buf[i - 1u] + 2.0f * r_buf[i] + r_buf[i + 1u]) * ratio - ml;
		}

		uint32_t i0 = px0 - rx0;
		uint32_t i1 = px1 - rx0;
		for (uint32_t i = i0; i < i1; i++) {
			float g = fabsf(l_sm[i + 1u] - l_sm[i - 1u]);
			sum_grad += g;
			/* Focus correlation on textured edges while retaining weak-contrast scenes via 2.0 floor */
			if (g < 2.0f) {
				continue;
			}
			float lv = l_sm[i];
			used_px++;
			for (int d = -PDAF_MAX_LAG; d <= PDAF_MAX_LAG; d++) {
				float diff = lv - r_sm[(int)i + d];
				sad[d + PDAF_MAX_LAG] += (double)(diff * diff);
			}
		}
	}

	if (total_px == 0) {
		return;
	}
	out->mean_l = (float)(sum_l_all / (double)total_px);
	out->mean_r = (float)(sum_r_all / (double)total_px);
	out->samples = (uint32_t)(used_px > UINT32_MAX ? UINT32_MAX : used_px);
	if (used_px < 128) {
		return;
	}

	int best_k = 0;
	double min_s = sad[0], sum_s = 0.0;
	for (int k = 0; k < PDAF_NUM_LAGS; k++) {
		double v = sad[k] / (double)used_px;
		sad[k] = v;
		sum_s += v;
		if (v < min_s) {
			min_s = v;
			best_k = k;
		}
	}
	double avg_s = sum_s / (double)PDAF_NUM_LAGS;
	double phase = (double)(best_k - PDAF_MAX_LAG);
	double curv = 0.0;
	if (best_k > 0 && best_k + 1 < PDAF_NUM_LAGS) {
		double sm = sad[best_k - 1];
		double s0 = sad[best_k];
		double sp = sad[best_k + 1];
		double denom = sm - 2.0 * s0 + sp;
		if (denom > 1e-6) {
			double delta = 0.5 * (sm - sp) / denom;
			if (delta < -0.5) delta = -0.5;
			if (delta > 0.5) delta = 0.5;
			phase += delta;
			curv = denom / (avg_s > 1e-3 ? avg_s : 1e-3);
		}
	}

	double rms_min = sqrt(min_s > 0.0 ? min_s : 0.0);
	double rms_avg = sqrt(avg_s > 0.0 ? avg_s : 0.0);
	double valley = (rms_avg > 1e-3) ? ((rms_avg - rms_min) / rms_avg) : 0.0;
	if (valley < 0.0) valley = 0.0;
	double grad_mean = sum_grad / (double)total_px;
	double snr = grad_mean / 10.0;
	if (snr > 1.0) snr = 1.0;
	double c_curv = curv * 4.0 + 0.35;
	if (c_curv > 1.0) c_curv = 1.0;
	/* Boundary lag gets reduced confidence because true peak may lie beyond +-16 px */
	double edge_pen = (best_k == 0 || best_k == PDAF_NUM_LAGS - 1) ? 0.55 : 1.0;
	double conf_f = 1000.0 * valley * 2.2 * snr * c_curv * edge_pen;
	if (conf_f < 0.0) conf_f = 0.0;
	if (conf_f > 1000.0) conf_f = 1000.0;

	float cx = 0.5f * (x0 + x1);
	float cy = 0.5f * (y0 + y1);
	float dcc = pdaf_lookup_dcc(eep, cx, cy);
	float sgn = (sign_scale < 0.0f) ? -1.0f : 1.0f;
	/* Match stock Qualcomm PDLib polarity: negative phase = lens too far, needs +DAC toward macro. */
	float defocus = -(float)phase * dcc * sgn;
	if (defocus < -420.0f) defocus = -420.0f;
	if (defocus > 420.0f) defocus = 420.0f;

	out->phase_px = (float)phase;
	out->dcc_slope = dcc * sgn;
	out->defocus_dac = defocus;
	out->confidence = (uint32_t)(conf_f + 0.5);
	out->sad_min = (float)rms_min;
	out->sad_avg = (float)rms_avg;
	out->valid = true;
}

static float
pdaf_interp_knots(float x, const float *kx, const float *ky, size_t n)
{
	if (!isfinite(x) || n == 0u) {
		return 1.0f;
	}
	if (x <= kx[0]) {
		return ky[0];
	}
	for (size_t i = 1u; i < n; i++) {
		if (x <= kx[i]) {
			float span = kx[i] - kx[i - 1u];
			float t = (span > 1e-6f) ? ((x - kx[i - 1u]) / span) : 0.0f;
			return ky[i - 1u] + (ky[i] - ky[i - 1u]) * t;
		}
	}
	return ky[n - 1u];
}

float
pdaf_focus_damping(float abs_defocus_dac, bool caf_mode)
{
	/* Stock RedMagic 10 Pro com.zte.tuned.zte_ov50e40_aston.bin PDAF idx=143:
	 *   Search 2.0 (Tap / triggered jump, +0x344 sid=0x21b5) vs CAF Monitor (+0x20 sid=0x219d). */
	static const float k_s2_x[6]  = { 16.0f, 32.0f, 64.0f, 128.0f, 256.0f, 399.0f };
	static const float k_s2_y[6]  = { 1.00f, 0.95f, 0.90f,  0.85f,  0.70f,  0.60f };
	static const float k_caf_x[5] = { 16.0f, 32.0f, 96.0f, 128.0f, 352.0f };
	static const float k_caf_y[5] = { 1.00f, 0.80f, 0.70f,  0.50f,  0.45f };
	float a = (isfinite(abs_defocus_dac) && abs_defocus_dac > 0.0f) ? abs_defocus_dac : 0.0f;
	if (caf_mode) {
		return pdaf_interp_knots(a, k_caf_x, k_caf_y, 5u);
	}
	return pdaf_interp_knots(a, k_s2_x, k_s2_y, 6u);
}

uint32_t
pdaf_min_confidence(float analog_gain)
{
	/* Stock PDAF@+0x30 (sid=0x219f): gain <= 24 dB (16x) -> conf >= 200; >= 31 dB (~35.5x) -> conf >= 300 */
	float g = (isfinite(analog_gain) && analog_gain >= 1.0f) ? analog_gain : 1.0f;
	float db = 20.0f * log10f(g);
	if (db <= 24.0f) {
		return 200u;
	}
	if (db >= 31.0f) {
		return 300u;
	}
	float t = (db - 24.0f) / 7.0f;
	return 200u + (uint32_t)lroundf(t * 100.0f);
}

bool
pdaf_is_converged(float abs_defocus_dac, uint32_t confidence)
{
	if (!isfinite(abs_defocus_dac)) {
		return false;
	}
	float a = fabsf(abs_defocus_dac);
	return (a <= 5.0f) || (a <= 7.0f && confidence >= 700u);
}

float
pdaf_compute_step_dac(float defocus_dac, uint32_t confidence, float analog_gain,
    bool caf_mode, bool zero_crossed)
{
	if (!isfinite(defocus_dac)) {
		return 0.0f;
	}
	uint32_t min_conf = pdaf_min_confidence(analog_gain);
	if (confidence < min_conf) {
		return 0.0f;
	}
	float abs_d = fabsf(defocus_dac);
	float damp = pdaf_focus_damping(abs_d, caf_mode);
	if (zero_crossed) {
		damp *= 0.65f; /* Stock reverse overshoot recovery damping (eliminates CDAF hill fallback) */
	}
	float step = defocus_dac * damp;
	if (step < -420.0f) step = -420.0f;
	if (step > 420.0f)  step = 420.0f;
	return step;
}

bool
pdaf_needs_glitch_confirm(bool settled, bool explicit_tap, uint32_t confidence,
    float abs_defocus_dac)
{
	if (!settled || explicit_tap) {
		return false;
	}
	if (!isfinite(abs_defocus_dac)) {
		return true;
	}
	/* Stock PDLib@+0x1c defocus_confidence_th = 450: require 2 consecutive same-sign frames when
	 * already locked and receiving either sub-450 confidence or a large >40 DAC handheld glitch. */
	return (confidence < 450u) || (fabsf(abs_defocus_dac) > 40.0f);
}
