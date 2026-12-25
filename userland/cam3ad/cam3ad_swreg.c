// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * cam3ad_swreg.c — Native Stock Qualcomm libswregistrationalgo.so Multi-Frame Registration (N2).
 *
 * Wraps RedMagic 10 Pro Android 15 libswregistrationalgo.so (`register_mf` v1.4.0) with:
 *   1. 6 safe zlib stubs closing 166/166 undefs of libswregistrationalgo.so (zero -lz link dep).
 *   2. Lucky-imaging weighted gradient + Laplacian anchor selection over 8-bit/16-bit luma bursts.
 *   3. Exact centered-origin config builder & validator preventing stock's mutual-exclusion error.
 *   4. Analytical centered homography rescaling (DS4/input -> full-res ICA1 coordinates).
 *   5. 4-layer confidence/singularity/shake/parallax rejection gate with safe Identity fallback.
 *   6. Bit-exact Qualcomm SM8750 Titan 980 ICA1 float24 hardware matrix encoding.
 */
#include "cam3ad_swreg.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void
set_identity_h(double h[9])
{
	h[0] = 1.0; h[1] = 0.0; h[2] = 0.0;
	h[3] = 0.0; h[4] = 1.0; h[5] = 0.0;
	h[6] = 0.0; h[7] = 0.0; h[8] = 1.0;
}

void
cam3ad_swreg_policy_default(cam3ad_swreg_policy_t *pol)
{
	if (pol == NULL) {
		return;
	}
	pol->min_confidence = 160;
	pol->min_det = 0.85f;
	pol->max_det = 1.18f;
	pol->max_corner_disp_px = 16.0f;
	pol->max_corner_disp_frac = 0.015f;
	pol->max_persp_dev = 0.08f;
	pol->select_sharpest = true;
}

void
cam3ad_swreg_make_centered_cfg(uint32_t reg_w, uint32_t reg_h, cam3ad_swreg_cfg_t *out_cfg)
{
	if (out_cfg == NULL) {
		return;
	}
	/*
	 * Binary-verified libswregistrationalgo.so constraint (VA 0x30593):
	 *   "Error: cannot move origin and resize simultaneously"
	 * Setting origin = (w/2, h/2) REQUIRES resize_width = 0, resize_height = 0,
	 * resize_factor_x = 1.0, resize_factor_y = 1.0.
	 */
	memset(out_cfg, 0, sizeof(*out_cfg));
	out_cfg->resize_width = 0u;
	out_cfg->resize_height = 0u;
	out_cfg->origin_x = reg_w / 2u;
	out_cfg->origin_y = reg_h / 2u;
	out_cfg->resize_factor_x = 1.0;
	out_cfg->resize_factor_y = 1.0;
}

bool
cam3ad_swreg_cfg_is_valid(const cam3ad_swreg_cfg_t *cfg)
{
	if (cfg == NULL) {
		return false;
	}
	if (!isfinite(cfg->resize_factor_x) || !isfinite(cfg->resize_factor_y) ||
	    cfg->resize_factor_x <= 0.0 || cfg->resize_factor_y <= 0.0) {
		return false;
	}
	bool moves_origin = (cfg->origin_x != 0u || cfg->origin_y != 0u);
	bool resizes = (cfg->resize_width != 0u || cfg->resize_height != 0u ||
	    fabs(cfg->resize_factor_x - 1.0) > 1e-9 ||
	    fabs(cfg->resize_factor_y - 1.0) > 1e-9);
	if (moves_origin && resizes) {
		return false;
	}
	return true;
}

static inline int
sample_luma_8b(const cam3ad_swreg_frame_t *f, uint32_t x, uint32_t y)
{
	const uint8_t *base = (const uint8_t *)f->data;
	uint32_t stride = (f->stride > 0u) ? f->stride : (f->is_16bit ? f->width * 2u : f->width);
	if (!f->is_16bit) {
		return (int)base[(size_t)y * stride + x];
	}
	uint16_t v16 = 0u;
	memcpy(&v16, base + (size_t)y * stride + (size_t)x * 2u, sizeof(v16));
	uint32_t sh = (f->bit_depth > 8u && f->bit_depth <= 16u) ? (f->bit_depth - 8u) : 0u;
	return (int)((v16 >> sh) & 0xffu);
}

static bool
frame_is_valid(const cam3ad_swreg_frame_t *f)
{
	if (f == NULL || f->data == NULL || f->width < 8u || f->height < 8u) {
		return false;
	}
	if (f->format == 1u) {
		uint32_t stride = (f->stride > 0u) ? f->stride : (f->width * 4u);
		if (stride < f->width * 4u) {
			return false;
		}
	} else if (f->stride > 0u) {
		uint32_t min_stride = f->is_16bit ? (f->width * 2u) : f->width;
		if (f->stride < min_stride) {
			return false;
		}
	}
	return true;
}

uint32_t
cam3ad_swreg_select_anchor(const cam3ad_swreg_frame_t *frames, uint32_t num_frames,
    float *scores_out)
{
	if (frames == NULL || num_frames == 0u) {
		return 0u;
	}
	uint32_t best_idx = 0u;
	float best_score = -1.0f;

	for (uint32_t i = 0u; i < num_frames; i++) {
		const cam3ad_swreg_frame_t *f = &frames[i];
		float score = 0.0f;
		if (frame_is_valid(f) && f->format == 0u) {
			uint32_t w = f->width;
			uint32_t h = f->height;
			uint32_t x0 = w / 8u;
			uint32_t x1 = w - x0;
			uint32_t y0 = h / 8u;
			uint32_t y1 = h - y0;
			if (x0 < 1u) x0 = 1u;
			if (y0 < 1u) y0 = 1u;
			if (x1 > w - 1u) x1 = w - 1u;
			if (y1 > h - 1u) y1 = h - 1u;

			uint32_t cx0 = w / 4u;
			uint32_t cx1 = w - cx0;
			uint32_t cy0 = h / 4u;
			uint32_t cy1 = h - cy0;

			/* Subsample step keeps anchor scoring < 0.2 ms even on 1024x768 DS4 luma. */
			uint32_t step = (w >= 512u) ? 2u : 1u;
			double energy = 0.0;
			double weight = 0.0;

			for (uint32_t y = y0; y < y1; y += step) {
				bool in_cy = (y >= cy0 && y < cy1);
				for (uint32_t x = x0; x < x1; x += step) {
					int c = sample_luma_8b(f, x, y);
					int l = sample_luma_8b(f, x - 1u, y);
					int r = sample_luma_8b(f, x + 1u, y);
					int u = sample_luma_8b(f, x, y - 1u);
					int d = sample_luma_8b(f, x, y + 1u);
					int gx = r - l;
					int gy = d - u;
					int lap = 4 * c - l - r - u - d;
					double wt = (in_cy && x >= cx0 && x < cx1) ? 4.0 : 1.0;
					energy += wt * (double)(gx * gx + gy * gy + (lap * lap) / 4);
					weight += wt;
				}
			}
			score = (weight > 0.0) ? (float)(energy / weight) : 0.0f;
		}
		if (scores_out != NULL) {
			scores_out[i] = score;
		}
		if (score > best_score) {
			best_score = score;
			best_idx = i;
		}
	}
	return best_idx;
}

bool
cam3ad_swreg_rescale_centered_h(const float h_src[9], uint32_t src_w, uint32_t src_h,
    uint32_t dst_w, uint32_t dst_h, double h_dst[9])
{
	if (h_src == NULL || h_dst == NULL || src_w == 0u || src_h == 0u ||
	    dst_w == 0u || dst_h == 0u) {
		return false;
	}
	for (int k = 0; k < 9; k++) {
		if (!isfinite(h_src[k])) {
			return false;
		}
	}
	double h22 = (double)h_src[8];
	if (fabs(h22) < 1e-3) {
		return false;
	}
	double inv_h22 = 1.0 / h22;
	double h[9];
	for (int k = 0; k < 9; k++) {
		h[k] = (double)h_src[k] * inv_h22;
	}
	/*
	 * Similarity transform S * H * S^{-1} for centered coordinate scaling S = diag(sx, sy, 1):
	 *   x_dst = sx * x_src,  y_dst = sy * y_src
	 */
	double sx = (double)dst_w / (double)src_w;
	double sy = (double)dst_h / (double)src_h;
	h_dst[0] = h[0];
	h_dst[1] = h[1] * (sx / sy);
	h_dst[2] = h[2] * sx;
	h_dst[3] = h[3] * (sy / sx);
	h_dst[4] = h[4];
	h_dst[5] = h[5] * sy;
	h_dst[6] = h[6] / sx;
	h_dst[7] = h[7] / sy;
	h_dst[8] = 1.0;
	return true;
}

uint32_t
cam3ad_swreg_validate_homography(const double h_full[9], uint32_t full_w, uint32_t full_h,
    int32_t confidence, const cam3ad_swreg_policy_t *pol,
    float *out_max_disp_px, float *out_det, float *out_persp_dev)
{
	cam3ad_swreg_policy_t def_pol;
	if (pol == NULL) {
		cam3ad_swreg_policy_default(&def_pol);
		pol = &def_pol;
	}
	if (out_max_disp_px != NULL) *out_max_disp_px = 0.0f;
	if (out_det != NULL)         *out_det = 0.0f;
	if (out_persp_dev != NULL)   *out_persp_dev = 0.0f;

	if (h_full == NULL || full_w == 0u || full_h == 0u) {
		return CAM3AD_SWREG_REJ_INVALID_INPUT;
	}

	uint32_t rej = CAM3AD_SWREG_REJ_NONE;
	if (confidence < pol->min_confidence) {
		rej |= CAM3AD_SWREG_REJ_LOW_CONF;
	}
	for (int k = 0; k < 9; k++) {
		if (!isfinite(h_full[k])) {
			return rej | CAM3AD_SWREG_REJ_NON_FINITE;
		}
	}
	if (fabs(h_full[8]) < 1e-3) {
		return rej | CAM3AD_SWREG_REJ_NON_FINITE;
	}

	double inv8 = 1.0 / h_full[8];
	double h[9];
	for (int k = 0; k < 9; k++) {
		h[k] = h_full[k] * inv8;
	}

	/* Gate 2: Normalized 2x2 linear determinant (rejects singular, flipped, or zoomed warps). */
	double det = h[0] * h[4] - h[1] * h[3];
	if (out_det != NULL) {
		*out_det = (float)det;
	}
	if (!isfinite(det) || det < (double)pol->min_det || det > (double)pol->max_det) {
		rej |= CAM3AD_SWREG_REJ_BAD_DET;
	}

	/* Gate 3 & 4: Evaluate centered corners (+-W/2, +-H/2) for perspective tilt & max shift. */
	double hw = 0.5 * (double)full_w;
	double hh = 0.5 * (double)full_h;
	double max_persp = fabs(h[6]) * hw + fabs(h[7]) * hh;
	if (out_persp_dev != NULL) {
		*out_persp_dev = (float)max_persp;
	}
	if (!isfinite(max_persp) || max_persp > (double)pol->max_persp_dev) {
		rej |= CAM3AD_SWREG_REJ_EXCESS_PERSP;
	}

	double diag = hypot((double)full_w, (double)full_h);
	double disp_limit = (pol->max_corner_disp_px > 0.0f)
	    ? (double)pol->max_corner_disp_px
	    : ((double)pol->max_corner_disp_frac * diag);

	static const double k_sx[4] = { -1.0,  1.0, -1.0,  1.0 };
	static const double k_sy[4] = { -1.0, -1.0,  1.0,  1.0 };
	double max_disp = 0.0;
	for (int c = 0; c < 4; c++) {
		double cx = k_sx[c] * hw;
		double cy = k_sy[c] * hh;
		double denom = h[6] * cx + h[7] * cy + 1.0;
		if (!isfinite(denom) || denom <= 0.5) {
			rej |= CAM3AD_SWREG_REJ_EXCESS_PERSP;
			max_disp = disp_limit + 1.0;
			continue;
		}
		double wx = (h[0] * cx + h[1] * cy + h[2]) / denom;
		double wy = (h[3] * cx + h[4] * cy + h[5]) / denom;
		double d = hypot(wx - cx, wy - cy);
		if (d > max_disp) {
			max_disp = d;
		}
	}
	if (out_max_disp_px != NULL) {
		*out_max_disp_px = (float)max_disp;
	}
	if (!isfinite(max_disp) || max_disp > disp_limit) {
		rej |= CAM3AD_SWREG_REJ_EXCESS_SHAKE;
	}
	return rej;
}

uint32_t
cam3ad_swreg_encode_ica1_f24(double val)
{
	/*
	 * Bit-exact match to SM8750 Titan 980 IPE680 ICA1 (DMI 0x01004008) 24-bit float24:
	 *   bits[23:18] = 6-bit signed exponent e in [-32, +31]
	 *   bits[17:0]  = 18-bit signed mantissa m in [-131072, +131071]
	 *   value       = (m / 2^17) * 2^e   (1.0 -> 0x050000, 0.0 -> 0x000000)
	 */
	if (!isfinite(val) || fabs(val) < 1.1641532182693481e-10) {
		return 0u;
	}
	int e = 0;
	double frac = frexp(val, &e);
	long m = lrint(frac * 131072.0);
	if (m == 131072L) {
		m = 65536L;
		e++;
	} else if (m == -131072L) {
		m = -65536L;
		e++;
	}
	if (e < -32) {
		return 0u;
	}
	if (e > 31) {
		e = 31;
		m = (val > 0.0) ? 131071L : -131071L;
	}
	uint32_t eu = (uint32_t)(e & 0x3F);
	uint32_t mu = (uint32_t)(m & 0x3FFFFL);
	return (eu << 18) | mu;
}

double
cam3ad_swreg_decode_ica1_f24(uint32_t word)
{
	word &= 0xFFFFFFu;
	if (word == 0u) {
		return 0.0;
	}
	int32_t e = (int32_t)((word >> 18) & 0x3Fu);
	if (e >= 32) {
		e -= 64;
	}
	int32_t m = (int32_t)(word & 0x3FFFFu);
	if (m >= 131072) {
		m -= 262144;
	}
	return ldexp((double)m / 131072.0, e);
}

void
cam3ad_swreg_encode_ica1_hw(const double h_full[9], uint32_t out_hw[9])
{
	if (h_full == NULL || out_hw == NULL) {
		return;
	}
	double inv8 = (isfinite(h_full[8]) && fabs(h_full[8]) >= 1e-3) ? (1.0 / h_full[8]) : 1.0;
	double n[9];
	for (int k = 0; k < 9; k++) {
		n[k] = h_full[k] * inv8;
	}
	/*
	 * Titan 980 IPE680 ICA1 2.0x half-pixel centered coordinate grid (matching camera_isp_spectra.c):
	 *   - Linear terms h00, h01, h10, h11: 1.0x
	 *   - Translation terms h02, h12:      2.0x full-res pixels
	 *   - Perspective terms h20, h21:      0.5x full-res 1/px
	 *   - h22: hardware adds implicit +1.0, so standard H[8]=1.0 encodes as 0.0 (0x000000)
	 */
	double hw[9] = {
		n[0],       n[1],       n[2] * 2.0,
		n[3],       n[4],       n[5] * 2.0,
		n[6] * 0.5, n[7] * 0.5, n[8] - 1.0,
	};
	for (int k = 0; k < 9; k++) {
		out_hw[k] = cam3ad_swreg_encode_ica1_f24(hw[k]);
	}
}

void
cam3ad_swreg_init_with_fn(cam3ad_swreg_ctx_t *ctx, cam3ad_swreg_register_mf_fn fn_reg)
{
	if (ctx == NULL) {
		return;
	}
	memset(ctx, 0, sizeof(*ctx));
	ctx->fn_register_mf = fn_reg;
	ctx->ready = (fn_reg != NULL);
}

int
cam3ad_swreg_align_pair(const cam3ad_swreg_ctx_t *ctx,
    const cam3ad_swreg_frame_t *anchor, const cam3ad_swreg_frame_t *ref,
    uint32_t full_w, uint32_t full_h, const cam3ad_swreg_policy_t *pol,
    cam3ad_swreg_frame_res_t *out_res)
{
	if (out_res == NULL) {
		return -1;
	}
	memset(out_res, 0, sizeof(*out_res));
	set_identity_h(out_res->h_full);
	cam3ad_swreg_encode_ica1_hw(out_res->h_full, out_res->ica1_hw);

	if (ctx == NULL || !ctx->ready || ctx->fn_register_mf == NULL ||
	    !frame_is_valid(anchor) || !frame_is_valid(ref) ||
	    anchor->width != ref->width || anchor->height != ref->height) {
		out_res->reject_flags = CAM3AD_SWREG_REJ_INVALID_INPUT;
		return -1;
	}
	if (full_w == 0u) full_w = anchor->width;
	if (full_h == 0u) full_h = anchor->height;

	cam3ad_swreg_cfg_t cfg;
	cam3ad_swreg_make_centered_cfg(anchor->width, anchor->height, &cfg);
	if (!cam3ad_swreg_cfg_is_valid(&cfg)) {
		out_res->reject_flags = CAM3AD_SWREG_REJ_INVALID_INPUT;
		return -1;
	}

	float h_raw[9] = { 1.0f, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, 0.0f, 1.0f };
	int32_t conf = 0;
	int rc = ctx->fn_register_mf(anchor, ref, &cfg, h_raw, &conf);
	memcpy(out_res->h_raw, h_raw, sizeof(h_raw));
	out_res->confidence = conf;

	if (rc != 0) {
		out_res->accepted = false;
		out_res->reject_flags = CAM3AD_SWREG_REJ_CALL_FAILED;
		return 0;
	}

	double h_full[9];
	if (!cam3ad_swreg_rescale_centered_h(h_raw, anchor->width, anchor->height,
	    full_w, full_h, h_full)) {
		out_res->accepted = false;
		out_res->reject_flags = CAM3AD_SWREG_REJ_NON_FINITE;
		return 0;
	}

	uint32_t rej = cam3ad_swreg_validate_homography(h_full, full_w, full_h, conf, pol,
	    &out_res->max_corner_disp_px, &out_res->det_2x2, &out_res->persp_dev);
	out_res->reject_flags = rej;
	if (rej == CAM3AD_SWREG_REJ_NONE) {
		out_res->accepted = true;
		memcpy(out_res->h_full, h_full, sizeof(h_full));
		cam3ad_swreg_encode_ica1_hw(out_res->h_full, out_res->ica1_hw);
	} else {
		/* Rejected frame safely falls back to identity so caller replaces it with anchor. */
		out_res->accepted = false;
		set_identity_h(out_res->h_full);
		cam3ad_swreg_encode_ica1_hw(out_res->h_full, out_res->ica1_hw);
	}
	return 0;
}

int
cam3ad_swreg_align_burst(const cam3ad_swreg_ctx_t *ctx,
    const cam3ad_swreg_frame_t *frames, uint32_t num_frames,
    uint32_t full_w, uint32_t full_h, const cam3ad_swreg_policy_t *pol,
    cam3ad_swreg_burst_res_t *out_burst)
{
	if (ctx == NULL || !ctx->ready || frames == NULL || out_burst == NULL ||
	    num_frames == 0u || num_frames > CAM3AD_SWREG_MAX_FRAMES) {
		return -1;
	}
	cam3ad_swreg_policy_t def_pol;
	if (pol == NULL) {
		cam3ad_swreg_policy_default(&def_pol);
		pol = &def_pol;
	}

	memset(out_burst, 0, sizeof(*out_burst));
	out_burst->num_frames = num_frames;
	out_burst->full_width = (full_w > 0u) ? full_w : frames[0].width;
	out_burst->full_height = (full_h > 0u) ? full_h : frames[0].height;

	float scores[CAM3AD_SWREG_MAX_FRAMES];
	memset(scores, 0, sizeof(scores));
	uint32_t anchor_idx = 0u;
	if (pol->select_sharpest) {
		anchor_idx = cam3ad_swreg_select_anchor(frames, num_frames, scores);
	} else {
		(void)cam3ad_swreg_select_anchor(frames, num_frames, scores);
	}
	out_burst->anchor_index = anchor_idx;

	const cam3ad_swreg_frame_t *anchor = &frames[anchor_idx];
	for (uint32_t i = 0u; i < num_frames; i++) {
		cam3ad_swreg_frame_res_t *res = &out_burst->frames[i];
		if (i == anchor_idx) {
			memset(res, 0, sizeof(*res));
			res->src_index = i;
			res->is_anchor = true;
			res->accepted = true;
			res->reject_flags = CAM3AD_SWREG_REJ_NONE;
			res->confidence = CAM3AD_SWREG_STOCK_CONF_PASS;
			res->sharpness_score = scores[i];
			res->det_2x2 = 1.0f;
			res->h_raw[0] = 1.0f; res->h_raw[4] = 1.0f; res->h_raw[8] = 1.0f;
			set_identity_h(res->h_full);
			cam3ad_swreg_encode_ica1_hw(res->h_full, res->ica1_hw);
			out_burst->accepted_count++;
		} else {
			(void)cam3ad_swreg_align_pair(ctx, anchor, &frames[i],
			    out_burst->full_width, out_burst->full_height, pol, res);
			res->src_index = i;
			res->is_anchor = false;
			res->sharpness_score = scores[i];
			if (res->accepted) {
				out_burst->accepted_count++;
			} else {
				out_burst->rejected_count++;
			}
		}
	}
	return 0;
}

/* ---- Production arm64 Bionic ELF Loader Integration (libswregistrationalgo.so) ---- */
#ifndef CAM3AD_SWREG_HOST_TEST
/*
 * Embedded OpenCV FileStorage inside libswregistrationalgo.so references 6 zlib gz* symbols
 * (never called during register_mf image registration). Safe non-crashing stubs close 166/166
 * undefs with zero -lz runtime link dependency.
 */
static void *cam3ad_gzopen_stub(const char *path, const char *mode) { (void)path; (void)mode; return NULL; }
static int   cam3ad_gzclose_stub(void *file) { (void)file; return -1; }
static int   cam3ad_gzeof_stub(void *file) { (void)file; return 1; }
static char *cam3ad_gzgets_stub(void *file, char *buf, int len) { (void)file; (void)buf; (void)len; return NULL; }
static int   cam3ad_gzputs_stub(void *file, const char *s) { (void)file; (void)s; return -1; }
static int   cam3ad_gzrewind_stub(void *file) { (void)file; return -1; }

int
cam3ad_swreg_register_shims(bionic_elf_ctx_t *elf)
{
	if (elf == NULL) {
		return -1;
	}
	static const struct {
		const char *name;
		void       *addr;
	} k_zlib_shims[] = {
		{ "gzopen",   (void *)cam3ad_gzopen_stub },
		{ "gzclose",  (void *)cam3ad_gzclose_stub },
		{ "gzeof",    (void *)cam3ad_gzeof_stub },
		{ "gzgets",   (void *)cam3ad_gzgets_stub },
		{ "gzputs",   (void *)cam3ad_gzputs_stub },
		{ "gzrewind", (void *)cam3ad_gzrewind_stub },
	};
	const size_t n = sizeof(k_zlib_shims) / sizeof(k_zlib_shims[0]);
	for (size_t i = 0; i < n; i++) {
		if (bionic_elf_add_shim(elf, k_zlib_shims[i].name, k_zlib_shims[i].addr,
		    BIONIC_SHIM_FALLBACK) != 0) {
			return -1;
		}
	}
	return (int)n;
}

int
cam3ad_swreg_init(cam3ad_swreg_ctx_t *ctx, bionic_elf_ctx_t *elf,
    const char *lib_dir, bool try_fastcv)
{
	if (ctx == NULL || elf == NULL) {
		return -1;
	}
	memset(ctx, 0, sizeof(*ctx));
	if (cam3ad_swreg_register_shims(elf) < 0) {
		return -2;
	}

	char path[512];
	if (lib_dir != NULL && lib_dir[0] != '\0') {
		snprintf(path, sizeof(path), "%s/libswregistrationalgo.so", lib_dir);
	} else {
		snprintf(path, sizeof(path), "libswregistrationalgo.so");
	}

	ctx->swreg_mod = bionic_elf_load(elf, path);
	if (ctx->swreg_mod == NULL) {
		return -3;
	}

	ctx->fn_register_mf = (cam3ad_swreg_register_mf_fn)bionic_elf_sym(ctx->swreg_mod, "register_mf");
	ctx->fn_print_version = (cam3ad_swreg_print_ver_fn)bionic_elf_sym(ctx->swreg_mod, "print_registration_version");
	if (ctx->fn_register_mf == NULL) {
		return -4;
	}

	/* Optional FastCV NEON library probe (libswregistrationalgo.so is 100% self-contained without it). */
	if (try_fastcv) {
		if (lib_dir != NULL && lib_dir[0] != '\0') {
			snprintf(path, sizeof(path), "%s/libfastcvopt.so", lib_dir);
		} else {
			snprintf(path, sizeof(path), "libfastcvopt.so");
		}
		ctx->fastcv_mod = bionic_elf_find_mod(elf, "libfastcvopt.so");
		if (ctx->fastcv_mod == NULL) {
			ctx->fastcv_mod = bionic_elf_load(elf, path);
		}
		ctx->fastcv_loaded = (ctx->fastcv_mod != NULL);
	}

	ctx->ready = true;
	return 0;
}

void
cam3ad_swreg_destroy(cam3ad_swreg_ctx_t *ctx)
{
	if (ctx == NULL) {
		return;
	}
	/* Loaded bionic_elf modules are owned and unmapped by bionic_elf_ctx_destroy(). */
	memset(ctx, 0, sizeof(*ctx));
}
#endif /* !CAM3AD_SWREG_HOST_TEST */
