// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * cam3ad_stock_opencl_hdr_kernels.inc — Exact CPU/ARM64-NEON implementations of all 27 remaining
 * RawHDR / BrightHDR / Deghost / Demosaic / ToneMap / Pyramid / BRISK OpenCL-C kernels extracted
 * verbatim from Stock NX789J libmfnr_network.so::___assets_ns_raw_bin.
 *
 * Included by cam3ad_stock_opencl_shim.c (shares ocl_* helpers, pure C11 + optional ARM64 NEON).
 */

/* Reflect-1001 extrapolation used exclusively by bilateral_filter.cl:
 * clamp(min(((maxV)-1)*2 - (x) + 1, max((x), -(x) - 1)), 0, (maxV)-1) */
static inline int
ocl_extrapolate_1001(int x, int max_v)
{
	if (max_v <= 1) return 0;
	int neg = -x - 1;
	int mx = (x > neg) ? x : neg;
	int mir = (max_v - 1) * 2 - x + 1;
	int m = (mir < mx) ? mir : mx;
	return ocl_clamp_i(m, 0, max_v - 1);
}

static inline float
ocl_clamp_f(float x, float lo, float hi)
{
	if (x < lo) return lo;
	if (x > hi) return hi;
	return x;
}

static inline uint8_t
ocl_convert_uchar_sat_rte(float v)
{
	if (!(v > 0.0f)) return 0u;
	if (v >= 255.0f) return 255u;
	long r = lrintf(v);
	if (r <= 0L) return 0u;
	if (r >= 255L) return 255u;
	return (uint8_t)r;
}

/* UB-free arithmetic right shift by 5 + low 5-bit remainder (matches OpenCL int >> 5 & 31) */
static inline void
ocl_fixed5_split(int v, int *out_q, int *out_rem)
{
	int q = (v >= 0) ? (v >> 5) : -(((-v) + 31) >> 5);
	*out_q = q;
	*out_rem = v - (q * 32);
}

/* [06/32] bilateral_filter */
void
cam3ad_ocl_kernel_bilateral_filter(
    const uint16_t *src_buffer, int width, int height,
    float sigma_range, float sigma_domain, int filter_radius,
    float begin_v, float end_v, const float *domain_weight,
    uint16_t *dst_buffer, size_t global_x, size_t global_y)
{
	(void)sigma_domain;
	if (src_buffer == NULL || domain_weight == NULL || dst_buffer == NULL ||
	    width <= 0 || height <= 0 || filter_radius < 2) {
		return;
	}
	const int ksize = filter_radius * 2 + 1;
	const int lim_x = (global_x > 0u && (int)global_x < width) ? (int)global_x : width;
	const int lim_y = (global_y > 0u && (int)global_y < height) ? (int)global_y : height;

	for (int y = 0; y < lim_y; y++) {
		for (int x = 0; x < lim_x; x++) {
			const int center_idx = y * width + x;
			const float cen_pixel = (float)src_buffer[center_idx] / 65535.0f;
			if (cen_pixel < begin_v || cen_pixel > end_v) {
				dst_buffer[center_idx] = src_buffer[center_idx];
			} else {
				float sum = 0.0f;
				float norm_coeff = 0.0f;
				for (int yy = -filter_radius; yy <= filter_radius; yy++) {
					const int sy = (y + yy >= 0 && y + yy < height) ? (y + yy) : ocl_extrapolate_1001(y + yy, height);
					const uint16_t *row = src_buffer + (size_t)sy * (size_t)width;
					const float *wrow = domain_weight + (size_t)(yy + filter_radius) * (size_t)ksize;
					for (int xx = -2; xx <= 2; xx++) {
						const int sx = (x + xx >= 0 && x + xx < width) ? (x + xx) : ocl_extrapolate_1001(x + xx, width);
						const float cur_pixel = (float)row[sx] / 65535.0f;
						const float d = fabsf(cur_pixel - cen_pixel) / sigma_range;
						const float w = wrow[xx + filter_radius] * expf(-0.5f * powf(d, 2.0f));
						norm_coeff += w;
						sum += w * cur_pixel;
					}
				}
				sum /= norm_coeff;
				dst_buffer[center_idx] = (uint16_t)ocl_min_f(65535.0f * sum + 0.5f, 65535.0f);
			}
		}
	}
}

/* [07/32] cal_ghost_mask */
typedef struct {
	const uint16_t *under_max_gray;
	const uint16_t *normal_max_gray;
	const uint8_t  *weight;
	const uint16_t *normal;
	uint8_t        *mask_ghost;
	int             width, dw, dh, lim_x;
	float           bl, inv_wb, inv_hdr;
} ocl_ghost_mask_ctx_t;

static void
ocl_ghost_mask_strip(int y0, int y1, void *vctx)
{
	const ocl_ghost_mask_ctx_t *p = (const ocl_ghost_mask_ctx_t *)vctx;
	const uint16_t *under_max_gray = p->under_max_gray;
	const uint16_t *normal_max_gray = p->normal_max_gray;
	const uint8_t *weight = p->weight;
	const uint16_t *normal = p->normal;
	uint8_t *mask_ghost = p->mask_ghost;
	const int width = p->width, dw = p->dw, dh = p->dh, lim_x = p->lim_x;
	const float bl = p->bl, inv_wb = p->inv_wb, inv_hdr = p->inv_hdr;
	/* 0.99f * 65535.0f = 64879.65f -> (float)u16 > thr_99 iff u16 > 64879u */
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	const uint16x8_t v_thr_u16 = vdupq_n_u16(64879u);
	const uint8x8_t  v_w250    = vdup_n_u8(250u);
	const uint8x8_t  v_255     = vdup_n_u8(255u);
#endif

	for (int dy = y0; dy < y1; dy++) {
		const int row = dy * dw;
		int dx = 0;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
		for (; dx + 8 <= lim_x; dx += 8) {
			const int base = row + dx;
			const uint16x8_t vnl = vld1q_u16(normal_max_gray + base);
			const uint8x8_t  vw  = vld1_u8(weight + base);
			const uint8x8_t  hit = vand_u8(vmovn_u16(vcgtq_u16(vnl, v_thr_u16)), vcgt_u8(vw, v_w250));
			if (__builtin_expect(vmaxv_u8(hit) == 0u, 1)) {
				vst1_u8(mask_ghost + base, v_255);
				continue;
			}
			for (int k = 0; k < 8; k++) {
				const int ddx = dx + k;
				const int dpos = row + ddx;
				uint8_t out_v = 255u;
				if (normal_max_gray[dpos] > 64879u && weight[dpos] > 250u) {
					const float normal_light = (float)normal_max_gray[dpos];
					const float under_gray = (float)under_max_gray[dpos];
					const float normal_gray = normal_light * inv_hdr;
					if (normal_gray * 0.95f > under_gray) {
						float normal_avg = 0.0f;
						for (int j = -1; j <= 1; j++) {
							const int dyy = ocl_clamp_i(dy + j, 0, dh - 1);
							for (int i = -1; i <= 1; i++) {
								const int dxx = ocl_clamp_i(ddx + i, 0, dw - 1);
								normal_avg += (float)normal_max_gray[dyy * dw + dxx];
							}
						}
						normal_avg *= (1.0f / 9.0f);
						const float n00 = ((float)normal[(dy * 2) * width + ddx * 2] - bl) * inv_wb;
						const float n01 = ((float)normal[(dy * 2) * width + ddx * 2 + 1] - bl) * inv_wb;
						const float n10 = ((float)normal[(dy * 2 + 1) * width + ddx * 2] - bl) * inv_wb;
						const float n11 = ((float)normal[(dy * 2 + 1) * width + ddx * 2 + 1] - bl) * inv_wb;
						const float n_max = ocl_max_f(ocl_max_f(n00, n01), ocl_max_f(n10, n11));
						if (fabsf(normal_avg - normal_light) < 16.0f && n_max > 0.93f) {
							out_v = 0u;
						}
					}
				}
				mask_ghost[dpos] = out_v;
			}
		}
#endif
		for (; dx < lim_x; dx++) {
			const int dpos = row + dx;
			uint8_t out_v = 255u;
			if (__builtin_expect(normal_max_gray[dpos] > 64879u && weight[dpos] > 250u, 0)) {
				const float normal_light = (float)normal_max_gray[dpos];
				const float under_gray = (float)under_max_gray[dpos];
				const float normal_gray = normal_light * inv_hdr;
				if (normal_gray * 0.95f > under_gray) {
					float normal_avg = 0.0f;
					for (int j = -1; j <= 1; j++) {
						const int dyy = ocl_clamp_i(dy + j, 0, dh - 1);
						for (int i = -1; i <= 1; i++) {
							const int dxx = ocl_clamp_i(dx + i, 0, dw - 1);
							normal_avg += (float)normal_max_gray[dyy * dw + dxx];
						}
					}
					normal_avg *= (1.0f / 9.0f);
					const float n00 = ((float)normal[(dy * 2) * width + dx * 2] - bl) * inv_wb;
					const float n01 = ((float)normal[(dy * 2) * width + dx * 2 + 1] - bl) * inv_wb;
					const float n10 = ((float)normal[(dy * 2 + 1) * width + dx * 2] - bl) * inv_wb;
					const float n11 = ((float)normal[(dy * 2 + 1) * width + dx * 2 + 1] - bl) * inv_wb;
					const float n_max = ocl_max_f(ocl_max_f(n00, n01), ocl_max_f(n10, n11));
					if (fabsf(normal_avg - normal_light) < 16.0f && n_max > 0.93f) {
						out_v = 0u;
					}
				}
			}
			mask_ghost[dpos] = out_v;
		}
	}
}

void
cam3ad_ocl_kernel_cal_ghost_mask(
    const uint16_t *under_max_gray, const uint16_t *normal_max_gray,
    const uint8_t *weight, const uint16_t *normal,
    float bl, float wl, int width, int height, float hdr_gain,
    uint8_t *mask_ghost, size_t global_x, size_t global_y)
{
	if (under_max_gray == NULL || normal_max_gray == NULL || weight == NULL ||
	    normal == NULL || mask_ghost == NULL || width < 2 || height < 2) {
		return;
	}
	const int dw = width >> 1;
	const int dh = height >> 1;
	const int lim_x = (global_x > 0u && (int)global_x < dw) ? (int)global_x : dw;
	const int lim_y = (global_y > 0u && (int)global_y < dh) ? (int)global_y : dh;
	ocl_ghost_mask_ctx_t ctx = {
		under_max_gray, normal_max_gray, weight, normal, mask_ghost,
		width, dw, dh, lim_x, bl, 1.0f / (wl - bl), 1.0f / hdr_gain
	};
	ocl_parallel_for_rows(lim_y, 128, ocl_ghost_mask_strip, &ctx);
}

/* [08/32] cal_init_surround_merge_weight */
typedef struct {
	const uint16_t *under_max_gray;
	const uint16_t *normal_max_gray;
	uint8_t        *weight;
	int             width, lim_x;
	float           hdr_gain;
} ocl_surround_w_ctx_t;

static void
ocl_surround_w_strip(int y0, int y1, void *vctx)
{
	const ocl_surround_w_ctx_t *p = (const ocl_surround_w_ctx_t *)vctx;
	const uint16_t *under_max_gray = p->under_max_gray;
	const uint16_t *normal_max_gray = p->normal_max_gray;
	uint8_t *weight = p->weight;
	const int width = p->width, lim_x = p->lim_x;
	const float hdr_gain = p->hdr_gain;
	const float inv_hdr = 1.0f / hdr_gain;
	const float max_val = 65535.0f;
	const float thr_99 = 0.99f * max_val;
	const float thr_999 = 0.999f * max_val;
	const float inv_span = 255.0f / (0.009f * max_val);
	/* 0.99^2.2 * 65535 = 64099.4 -> below 64000 gamma_normal < 0.99*max_val is strictly true */
	for (int dy = y0; dy < y1; dy++) {
		const int row = dy * width;
		for (int dx = 0; dx < lim_x; dx++) {
			const int pos = row + dx;
			const uint16_t nl_u16 = normal_max_gray[pos];
			if (nl_u16 < 64000u) {
				weight[pos] = 255u;
				continue;
			}
			const float normal_light = (float)nl_u16;
			const float normal_gray = normal_light * inv_hdr;
			const float gamma_normal = ocl_fast_gamma_pow(normal_light * REC_MAX_F) * max_val;
			const float under_gray = (float)under_max_gray[pos];

			if (gamma_normal < thr_99 || normal_gray * 0.5f > under_gray ||
			    (gamma_normal >= thr_99 && normal_gray * 0.95f > under_gray) ||
			    (normal_gray < thr_99 * inv_hdr && normal_gray < 0.9f * under_gray)) {
				weight[pos] = 255u;
			} else if (gamma_normal < thr_999) {
				weight[pos] = (uint8_t)ocl_min_f((thr_999 - gamma_normal) * inv_span + 0.5f, 255.0f);
			} else {
				weight[pos] = 0u;
			}
		}
	}
}

void
cam3ad_ocl_kernel_cal_init_surround_merge_weight(
    const uint16_t *under_max_gray, const uint16_t *normal_max_gray,
    int width, int height, float hdr_gain,
    uint8_t *weight, size_t global_x, size_t global_y)
{
	if (under_max_gray == NULL || normal_max_gray == NULL || weight == NULL ||
	    width <= 0 || height <= 0) {
		return;
	}
	ocl_ensure_math_luts();
	const int lim_x = (global_x > 0u && (int)global_x < width) ? (int)global_x : width;
	const int lim_y = (global_y > 0u && (int)global_y < height) ? (int)global_y : height;
	ocl_surround_w_ctx_t ctx = { under_max_gray, normal_max_gray, weight, width, lim_x, hdr_gain };
	ocl_parallel_for_rows(lim_y, 128, ocl_surround_w_strip, &ctx);
}

/* [09/32] cal_max_gray */
typedef struct {
	const uint16_t *in;
	uint16_t       *in_max_gray;
	int             half_width, lim_x;
	float           black_level, s0, s1, s2, s3;
	bool            is_unity_u16;
	const uint16_t *lut0, *lut1, *lut2, *lut3;
} ocl_max_gray_ctx_t;

static void
ocl_max_gray_strip(int y0, int y1, void *vctx)
{
	const ocl_max_gray_ctx_t *p = (const ocl_max_gray_ctx_t *)vctx;
	const uint16_t *in = p->in;
	uint16_t *in_max_gray = p->in_max_gray;
	const int half_width = p->half_width, lim_x = p->lim_x;
	const float bl = p->black_level, s0 = p->s0, s1 = p->s1, s2 = p->s2, s3 = p->s3;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	const float32x4_t vbl = vdupq_n_f32(bl);
	const float32x4_t vs0 = vdupq_n_f32(s0);
	const float32x4_t vs1 = vdupq_n_f32(s1);
	const float32x4_t vs2 = vdupq_n_f32(s2);
	const float32x4_t vs3 = vdupq_n_f32(s3);
	const float32x4_t vzero = vdupq_n_f32(0.0f);
	const float32x4_t vmax16 = vdupq_n_f32(65535.0f);
#endif

	for (int dy = y0; dy < y1; dy++) {
		const uint16_t *r0 = in + (size_t)(dy * 4) * (size_t)half_width;
		const uint16_t *r1 = in + (size_t)(dy * 2 + 1) * (size_t)half_width * 2u;
		uint16_t *dst = in_max_gray + (size_t)dy * (size_t)half_width;
		int dx = 0;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
		for (; dx + 4 <= lim_x; dx += 4) {
			uint16x4x2_t d0 = vld2_u16(r0 + (size_t)dx * 2u);
			uint16x4x2_t d1 = vld2_u16(r1 + (size_t)dx * 2u);
			float32x4_t c0 = vmulq_f32(vsubq_f32(vcvtq_f32_u32(vmovl_u16(d0.val[0])), vbl), vs0);
			float32x4_t c1 = vmulq_f32(vsubq_f32(vcvtq_f32_u32(vmovl_u16(d0.val[1])), vbl), vs1);
			float32x4_t c2 = vmulq_f32(vsubq_f32(vcvtq_f32_u32(vmovl_u16(d1.val[0])), vbl), vs2);
			float32x4_t c3 = vmulq_f32(vsubq_f32(vcvtq_f32_u32(vmovl_u16(d1.val[1])), vbl), vs3);
			float32x4_t mx = vmaxq_f32(vmaxq_f32(c0, c1), vmaxq_f32(c2, c3));
			mx = vminq_f32(vmaxq_f32(mx, vzero), vmax16);
			uint16x4_t out4 = vqmovn_u32(vcvtnq_u32_f32(mx));
			vst1_u16(dst + dx, out4);
		}
#else
		if (p->is_unity_u16) {
			for (; dx < lim_x; dx++) {
				const uint16_t a = ocl_max_u16(r0[dx * 2], r0[dx * 2 + 1]);
				const uint16_t b = ocl_max_u16(r1[dx * 2], r1[dx * 2 + 1]);
				dst[dx] = ocl_max_u16(a, b);
			}
			continue;
		}
		if (p->lut0 != NULL) {
			const uint16_t *l0 = p->lut0, *l1 = p->lut1, *l2 = p->lut2, *l3 = p->lut3;
			for (; dx < lim_x; dx++) {
				const uint16_t v0 = r0[dx * 2], v1 = r0[dx * 2 + 1];
				const uint16_t v2 = r1[dx * 2], v3 = r1[dx * 2 + 1];
				if (__builtin_expect((v0 | v1 | v2 | v3) < 1024u, 1)) {
					dst[dx] = ocl_max_u16(ocl_max_u16(l0[v0], l1[v1]), ocl_max_u16(l2[v2], l3[v3]));
				} else {
					const float c0 = ((float)v0 - bl) * s0;
					const float c1 = ((float)v1 - bl) * s1;
					const float c2 = ((float)v2 - bl) * s2;
					const float c3 = ((float)v3 - bl) * s3;
					dst[dx] = ocl_convert_ushort_sat_rte(ocl_max_f(ocl_max_f(c0, c1), ocl_max_f(c2, c3)));
				}
			}
			continue;
		}
#endif
		for (; dx < lim_x; dx++) {
			const float c0 = ((float)r0[dx * 2]     - bl) * s0;
			const float c1 = ((float)r0[dx * 2 + 1] - bl) * s1;
			const float c2 = ((float)r1[dx * 2]     - bl) * s2;
			const float c3 = ((float)r1[dx * 2 + 1] - bl) * s3;
			const float mx = ocl_max_f(ocl_max_f(c0, c1), ocl_max_f(c2, c3));
			dst[dx] = ocl_convert_ushort_sat_rte(mx);
		}
	}
}

void
cam3ad_ocl_kernel_cal_max_gray(
    const uint16_t *in, const float *wb,
    int half_width, int half_height, float black_level, float factor,
    uint16_t *in_max_gray, size_t global_x, size_t global_y)
{
	if (in == NULL || wb == NULL || in_max_gray == NULL || half_width <= 0 || half_height <= 0) {
		return;
	}
	const int lim_x = (global_x > 0u && (int)global_x < half_width) ? (int)global_x : half_width;
	const int lim_y = (global_y > 0u && (int)global_y < half_height) ? (int)global_y : half_height;
	const float f65535 = factor * 65535.0f;
	const float s0 = f65535 * wb[0], s1 = f65535 * wb[1], s2 = f65535 * wb[2], s3 = f65535 * wb[3];
	const bool unity_u16 = (black_level == 0.0f && s0 == 1.0f && s1 == 1.0f && s2 == 1.0f && s3 == 1.0f);
	uint16_t lut[4][1024];
	const uint16_t *l0 = NULL, *l1 = NULL, *l2 = NULL, *l3 = NULL;
#if !(defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR))
	if (!unity_u16 && lim_x * lim_y >= 65536) {
		for (int v = 0; v < 1024; v++) {
			const float fv = (float)v - black_level;
			lut[0][v] = ocl_convert_ushort_sat_rte(fv * s0);
			lut[1][v] = ocl_convert_ushort_sat_rte(fv * s1);
			lut[2][v] = ocl_convert_ushort_sat_rte(fv * s2);
			lut[3][v] = ocl_convert_ushort_sat_rte(fv * s3);
		}
		l0 = lut[0]; l1 = lut[1]; l2 = lut[2]; l3 = lut[3];
	}
#else
	(void)lut;
#endif
	ocl_max_gray_ctx_t ctx = {
		in, in_max_gray, half_width, lim_x, black_level, s0, s1, s2, s3,
		unity_u16, l0, l1, l2, l3
	};
	ocl_parallel_for_rows(lim_y, 128, ocl_max_gray_strip, &ctx);
}

/* [10/32] cal_mismatch_mask */
typedef struct {
	const uint16_t *under_wb_aligned;
	const uint16_t *normal;
	uint8_t        *mask_mismatch;
	int             width, dw, lim_x;
	float           bl, inv_hdr, s0, s1, s2, s3;
} ocl_mismatch_ctx_t;

static void
ocl_mismatch_strip(int y0, int y1, void *vctx)
{
	const ocl_mismatch_ctx_t *p = (const ocl_mismatch_ctx_t *)vctx;
	const uint16_t *under_wb_aligned = p->under_wb_aligned;
	const uint16_t *normal = p->normal;
	uint8_t *mask_mismatch = p->mask_mismatch;
	const int width = p->width, dw = p->dw, lim_x = p->lim_x;
	const float bl = p->bl, inv_hdr = p->inv_hdr;
	const float s0 = p->s0, s1 = p->s1, s2 = p->s2, s3 = p->s3;
	const float thr_99 = 0.99f * 65535.0f;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	const float32x4_t v_qtr   = vdupq_n_f32(0.25f);
	const float32x4_t v_bl    = vdupq_n_f32(bl);
	const float32x4_t v_s0    = vdupq_n_f32(s0);
	const float32x4_t v_s1    = vdupq_n_f32(s1);
	const float32x4_t v_s2    = vdupq_n_f32(s2);
	const float32x4_t v_s3    = vdupq_n_f32(s3);
	const float32x4_t v_zero  = vdupq_n_f32(0.0f);
	const float32x4_t v_one   = vdupq_n_f32(1.0f);
	const float32x4_t v_65535 = vdupq_n_f32(65535.0f);
	const float32x4_t v_ihdr  = vdupq_n_f32(inv_hdr);
	const float32x4_t v_thr99 = vdupq_n_f32(thr_99);
	const float32x4_t v_095   = vdupq_n_f32(0.95f);
	const uint32x4_t  v_u1    = vdupq_n_u32(1u);
#endif

	for (int dy = y0; dy < y1; dy++) {
		const int y = dy * 4;
		const uint16_t *nr0 = normal + (size_t)y * (size_t)width;
		const uint16_t *nr1 = nr0 + (size_t)width;
		const uint16_t *nr2 = nr1 + (size_t)width;
		const uint16_t *nr3 = nr2 + (size_t)width;
		const uint16_t *ur0 = under_wb_aligned + (size_t)y * (size_t)width;
		const uint16_t *ur1 = ur0 + (size_t)width;
		const uint16_t *ur2 = ur1 + (size_t)width;
		const uint16_t *ur3 = ur2 + (size_t)width;
		uint8_t *dst = mask_mismatch + (size_t)dy * (size_t)dw;
		int dx = 0;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
		for (; dx + 4 <= lim_x; dx += 4) {
			const int x = dx * 4;
			const uint16x4x4_t na0 = vld4_u16(nr0 + x);
			const uint16x4x4_t na2 = vld4_u16(nr2 + x);
			const uint16x4x4_t na1 = vld4_u16(nr1 + x);
			const uint16x4x4_t na3 = vld4_u16(nr3 + x);
			uint32x4_t ns00 = vaddw_u16(vaddw_u16(vaddl_u16(na0.val[0], na0.val[2]), na2.val[0]), na2.val[2]);
			uint32x4_t ns01 = vaddw_u16(vaddw_u16(vaddl_u16(na0.val[1], na0.val[3]), na2.val[1]), na2.val[3]);
			uint32x4_t ns10 = vaddw_u16(vaddw_u16(vaddl_u16(na1.val[0], na1.val[2]), na3.val[0]), na3.val[2]);
			uint32x4_t ns11 = vaddw_u16(vaddw_u16(vaddl_u16(na1.val[1], na1.val[3]), na3.val[1]), na3.val[3]);
			float32x4_t n00 = vmulq_f32(vsubq_f32(vmulq_f32(vcvtq_f32_u32(ns00), v_qtr), v_bl), v_s0);
			float32x4_t n01 = vmulq_f32(vsubq_f32(vmulq_f32(vcvtq_f32_u32(ns01), v_qtr), v_bl), v_s1);
			float32x4_t n10 = vmulq_f32(vsubq_f32(vmulq_f32(vcvtq_f32_u32(ns10), v_qtr), v_bl), v_s2);
			float32x4_t n11 = vmulq_f32(vsubq_f32(vmulq_f32(vcvtq_f32_u32(ns11), v_qtr), v_bl), v_s3);
			float32x4_t nmx = vmaxq_f32(vmaxq_f32(n00, n01), vmaxq_f32(n10, n11));
			float32x4_t nlight = vmulq_f32(vminq_f32(vmaxq_f32(nmx, v_zero), v_one), v_65535);
			uint32x4_t  nhi = vcgtq_f32(nlight, v_thr99);
			if (__builtin_expect(vmaxvq_u32(nhi) == 0u, 1)) {
				const uint32_t ones4 = 0x01010101u;
				memcpy(dst + dx, &ones4, 4u);
				continue;
			}
			float32x4_t ngray  = vmulq_f32(nlight, v_ihdr);

			const uint16x4x4_t ua0 = vld4_u16(ur0 + x);
			const uint16x4x4_t ua2 = vld4_u16(ur2 + x);
			const uint16x4x4_t ua1 = vld4_u16(ur1 + x);
			const uint16x4x4_t ua3 = vld4_u16(ur3 + x);
			uint32x4_t us00 = vaddw_u16(vaddw_u16(vaddl_u16(ua0.val[0], ua0.val[2]), ua2.val[0]), ua2.val[2]);
			uint32x4_t us01 = vaddw_u16(vaddw_u16(vaddl_u16(ua0.val[1], ua0.val[3]), ua2.val[1]), ua2.val[3]);
			uint32x4_t us10 = vaddw_u16(vaddw_u16(vaddl_u16(ua1.val[0], ua1.val[2]), ua3.val[0]), ua3.val[2]);
			uint32x4_t us11 = vaddw_u16(vaddw_u16(vaddl_u16(ua1.val[1], ua1.val[3]), ua3.val[1]), ua3.val[3]);
			float32x4_t u00 = vmulq_f32(vcvtq_f32_u32(us00), v_qtr);
			float32x4_t u01 = vmulq_f32(vcvtq_f32_u32(us01), v_qtr);
			float32x4_t u10 = vmulq_f32(vcvtq_f32_u32(us10), v_qtr);
			float32x4_t u11 = vmulq_f32(vcvtq_f32_u32(us11), v_qtr);
			float32x4_t umx = vmaxq_f32(vmaxq_f32(u00, u01), vmaxq_f32(u10, u11));
			float32x4_t ugray = vminq_f32(vmaxq_f32(umx, v_zero), v_65535);

			uint32x4_t cond  = vandq_u32(nhi, vcgtq_f32(vmulq_f32(ngray, v_095), ugray));
			uint32x4_t out32 = vbicq_u32(v_u1, cond);
			uint16x4_t out16 = vmovn_u32(out32);
			uint8x8_t  out8  = vmovn_u16(vcombine_u16(out16, out16));
			uint32_t   w4    = vget_lane_u32(vreinterpret_u32_u8(out8), 0);
			memcpy(dst + dx, &w4, 4u);
		}
#endif
		for (; dx < lim_x; dx++) {
			const int x = dx * 4;
			const float n00 = ((float)((uint32_t)nr0[x]     + nr0[x + 2] + nr2[x]     + nr2[x + 2]) * 0.25f - bl) * s0;
			const float n01 = ((float)((uint32_t)nr0[x + 1] + nr0[x + 3] + nr2[x + 1] + nr2[x + 3]) * 0.25f - bl) * s1;
			const float n10 = ((float)((uint32_t)nr1[x]     + nr1[x + 2] + nr3[x]     + nr3[x + 2]) * 0.25f - bl) * s2;
			const float n11 = ((float)((uint32_t)nr1[x + 1] + nr1[x + 3] + nr3[x + 1] + nr3[x + 3]) * 0.25f - bl) * s3;
			const float normal_light = ocl_clamp_f(ocl_max_f(ocl_max_f(n00, n01), ocl_max_f(n10, n11)), 0.0f, 1.0f) * 65535.0f;
			if (__builtin_expect(normal_light <= thr_99, 1)) {
				dst[dx] = 1u;
				continue;
			}
			const float normal_gray = normal_light * inv_hdr;

			const float u00 = (float)((uint32_t)ur0[x]     + ur0[x + 2] + ur2[x]     + ur2[x + 2]) * 0.25f;
			const float u01 = (float)((uint32_t)ur0[x + 1] + ur0[x + 3] + ur2[x + 1] + ur2[x + 3]) * 0.25f;
			const float u10 = (float)((uint32_t)ur1[x]     + ur1[x + 2] + ur3[x]     + ur3[x + 2]) * 0.25f;
			const float u11 = (float)((uint32_t)ur1[x + 1] + ur1[x + 3] + ur3[x + 1] + ur3[x + 3]) * 0.25f;
			const float under_gray = ocl_clamp_f(ocl_max_f(ocl_max_f(u00, u01), ocl_max_f(u10, u11)), 0.0f, 65535.0f);

			dst[dx] = (normal_gray * 0.95f > under_gray) ? 0u : 1u;
		}
	}
}

void
cam3ad_ocl_kernel_cal_mismatch_mask(
    const uint16_t *under_wb_aligned, const uint16_t *normal, const float *wb,
    float black_level, float white_level, int width, int height,
    float hdr_gain, uint8_t *mask_mismatch, size_t global_x, size_t global_y)
{
	if (under_wb_aligned == NULL || normal == NULL || wb == NULL || mask_mismatch == NULL ||
	    width < 4 || height < 4) {
		return;
	}
	const int dw = width / 4;
	const int dh = height / 4;
	const int lim_x = (global_x > 0u && (int)global_x < dw) ? (int)global_x : dw;
	const int lim_y = (global_y > 0u && (int)global_y < dh) ? (int)global_y : dh;
	const float inv_wb = 1.0f / (white_level - black_level);
	ocl_mismatch_ctx_t ctx = {
		under_wb_aligned, normal, mask_mismatch, width, dw, lim_x, black_level,
		1.0f / hdr_gain, wb[0] * inv_wb, wb[1] * inv_wb, wb[2] * inv_wb, wb[3] * inv_wb
	};
	ocl_parallel_for_rows(lim_y, 64, ocl_mismatch_strip, &ctx);
}

/* [11/32] demosaic_g_LED */
void
cam3ad_ocl_kernel_demosaic_g_LED(
    const uint16_t *input, int width, int height, int cfa, float hdr_gain,
    uint16_t *output, size_t global_x, size_t global_y)
{
	if (input == NULL || output == NULL || width < 4 || height < 4) return;
	const int w2 = width >> 1;
	const int h2 = height >> 1;
	const int lim_x = (global_x > 0u && (int)global_x < w2) ? (int)global_x : w2;
	const int lim_y = (global_y > 0u && (int)global_y < h2) ? (int)global_y : h2;
	const float thresh = 0.95f * 65535.0f / hdr_gain;

	for (int dy = 0; dy < lim_y; dy++) {
		const int y_2 = ((dy * 2 - 2) < 0) ? -(dy * 2 - 2) : (dy * 2 - 2);
		const int y_1 = ((dy * 2 - 1) < 0) ? -(dy * 2 - 1) : (dy * 2 - 1);
		const int y0  = dy * 2;
		const int y1  = dy * 2 + 1;
		const int y2  = ((dy * 2 + 2) >= height) ? ((height - 1) * 2 - (dy * 2 + 2)) : (dy * 2 + 2);
		const int y3  = ((dy * 2 + 3) >= height) ? ((height - 1) * 2 - (dy * 2 + 3)) : (dy * 2 + 3);
		for (int dx = 0; dx < lim_x; dx++) {
			const int x_2 = ((dx * 2 - 2) < 0) ? -(dx * 2 - 2) : (dx * 2 - 2);
			const int x_1 = ((dx * 2 - 1) < 0) ? -(dx * 2 - 1) : (dx * 2 - 1);
			const int x0  = dx * 2;
			const int x1  = dx * 2 + 1;
			const int x2  = ((dx * 2 + 2) >= width) ? ((width - 1) * 2 - (dx * 2 + 2)) : (dx * 2 + 2);
			const int x3  = ((dx * 2 + 3) >= width) ? ((width - 1) * 2 - (dx * 2 + 3)) : (dx * 2 + 3);

			const int d00 = (int)input[x0 + width * y0];
			const int d10 = (int)input[x1 + width * y0];
			const int d01 = (int)input[x0 + width * y1];
			const int d11 = (int)input[x1 + width * y1];
			const int max_data = ocl_max_i(ocl_max_i(d00, d10), ocl_max_i(d01, d11));

			if (cfa == 0 || cfa == 3) {
				const int g10 = d10, g01 = d01;
				const int g0_1 = (int)input[x0 + width * y_1];
				const int g_10 = (int)input[x_1 + width * y0];
				const int g12  = (int)input[x1 + width * y2];
				const int g21  = (int)input[x2 + width * y1];
				float ig00, ig11;
				if ((float)max_data > thresh) {
					const int d2h00 = (int)input[x2 + width * y0] + (int)input[x_2 + width * y0] - 2 * d00;
					const int d2v00 = (int)input[x0 + width * y2] + (int)input[x0 + width * y_2] - 2 * d00;
					const float dh00 = (float)(abs(g10 - g_10) + abs(d2h00)) * 0.5f;
					const float dv00 = (float)(abs(g01 - g0_1) + abs(d2v00)) * 0.5f;
					const float wh00 = 1.0f / (1.0f + expf(0.05f * (dh00 - dv00)));
					ig00 = wh00 * ((float)(g10 + g_10) * 0.5f - (float)d2h00 * 0.25f) +
					       (1.0f - wh00) * ((float)(g01 + g0_1) * 0.5f - (float)d2v00 * 0.25f);

					const int d2h11 = (int)input[x3 + width * y1] + (int)input[x_1 + width * y1] - 2 * d11;
					const int d2v11 = (int)input[x1 + width * y3] + (int)input[x1 + width * y_1] - 2 * d11;
					const float dh11 = (float)(abs(g21 - g01) + abs(d2h11)) * 0.5f;
					const float dv11 = (float)(abs(g12 - g10) + abs(d2v11)) * 0.5f;
					const float wh11 = 1.0f / (1.0f + expf(0.05f * (dh11 - dv11)));
					ig11 = wh11 * ((float)(g21 + g01) * 0.5f - (float)d2h11 * 0.25f) +
					       (1.0f - wh11) * ((float)(g12 + g10) * 0.5f - (float)d2v11 * 0.25f);
				} else {
					ig00 = (float)(g01 + g10 + g0_1 + g_10) / 4.0f;
					ig11 = (float)(g01 + g10 + g12 + g21) / 4.0f;
				}
				output[x0 + y0 * width] = ocl_convert_ushort_sat_rte(ig00);
				output[x1 + y0 * width] = (uint16_t)g10;
				output[x0 + y1 * width] = (uint16_t)g01;
				output[x1 + y1 * width] = ocl_convert_ushort_sat_rte(ig11);
			} else {
				const int g00 = d00, g11 = d11;
				const int g20  = (int)input[x2 + width * y0];
				const int g1_1 = (int)input[x1 + width * y_1];
				const int g_11 = (int)input[x_1 + width * y1];
				const int g02  = (int)input[x0 + width * y2];
				float ig10, ig01;
				if ((float)max_data > thresh) {
					const int d2h10 = (int)input[x3 + width * y0] + (int)input[x_1 + width * y0] - 2 * d10;
					const int d2v10 = (int)input[x1 + width * y2] + (int)input[x1 + width * y_2] - 2 * d10;
					const float dh10 = (float)(abs(g00 - g20) + abs(d2h10)) * 0.5f;
					const float dv10 = (float)(abs(g11 - g1_1) + abs(d2v10)) * 0.5f;
					const float wh10 = 1.0f / (1.0f + expf(0.05f * (dh10 - dv10)));
					ig10 = wh10 * ((float)(g00 + g20) * 0.5f - (float)d2h10 * 0.25f) +
					       (1.0f - wh10) * ((float)(g11 + g1_1) * 0.5f - (float)d2v10 * 0.25f);

					const int d2h01 = (int)input[x2 + width * y1] + (int)input[x_2 + width * y1] - 2 * d01;
					const int d2v01 = (int)input[x0 + width * y3] + (int)input[x0 + width * y_1] - 2 * d01;
					const float dh01 = (float)(abs(g_11 - g11) + abs(d2h01)) * 0.5f;
					const float dv01 = (float)(abs(g02 - g00) + abs(d2v01)) * 0.5f;
					const float wh01 = 1.0f / (1.0f + expf(0.05f * (dh01 - dv01)));
					ig01 = wh01 * ((float)(g_11 + g11) * 0.5f - (float)d2h01 * 0.25f) +
					       (1.0f - wh01) * ((float)(g02 + g00) * 0.5f - (float)d2v01 * 0.25f);
				} else {
					ig10 = (float)(g00 + g20 + g11 + g1_1) / 4.0f;
					ig01 = (float)(g02 + g00 + g11 + g_11) / 4.0f;
				}
				output[x0 + y0 * width] = (uint16_t)g00;
				output[x1 + y0 * width] = ocl_convert_ushort_sat_rte(ig10);
				output[x0 + y1 * width] = ocl_convert_ushort_sat_rte(ig01);
				output[x1 + y1 * width] = (uint16_t)g11;
			}
		}
	}
}

/* [12/32] demosaic_rb_s0 */
void
cam3ad_ocl_kernel_demosaic_rb_s0(
    const uint16_t *input, const uint16_t *g_in,
    int width, int height, int cfa, float hdr_gain,
    uint16_t *output_r, uint16_t *output_b, size_t global_x, size_t global_y)
{
	if (input == NULL || g_in == NULL || output_r == NULL || output_b == NULL || width < 4 || height < 4) return;
	const int nx = (width >> 1) + 1;
	const int ny = (height >> 1) + 1;
	const int lim_x = (global_x > 0u && (int)global_x < nx) ? (int)global_x : nx;
	const int lim_y = (global_y > 0u && (int)global_y < ny) ? (int)global_y : ny;
	const float thresh = 0.95f * 65535.0f / hdr_gain;

	for (int dy = 0; dy < lim_y; dy++) {
		const int ly = dy * 2 - (cfa >> 1);
		const int y_2 = ocl_extrapolate(ly - 2, height);
		const int y_1 = ocl_extrapolate(ly - 1, height);
		const int y0  = ocl_extrapolate(ly, height);
		const int y1  = ocl_extrapolate(ly + 1, height);
		const int y2  = ocl_extrapolate(ly + 2, height);
		const int y3  = ocl_extrapolate(ly + 3, height);
		for (int dx = 0; dx < lim_x; dx++) {
			const int lx = dx * 2 - (cfa & 1);
			const int x_2 = ocl_extrapolate(lx - 2, width);
			const int x_1 = ocl_extrapolate(lx - 1, width);
			const int x0  = ocl_extrapolate(lx, width);
			const int x1  = ocl_extrapolate(lx + 1, width);
			const int x2  = ocl_extrapolate(lx + 2, width);
			const int x3  = ocl_extrapolate(lx + 3, width);

			const int in00   = (int)input[x0 + width * y0];
			const int in11   = (int)input[x1 + width * y1];
			const int in01   = (int)input[x0 + width * y1];
			const int in10   = (int)input[x1 + width * y0];
			const int in_1_1 = (int)input[x_1 + width * y_1];
			const int in1_1  = (int)input[x1 + width * y_1];
			const int in_11  = (int)input[x_1 + width * y1];
			const int in02   = (int)input[x0 + width * y2];
			const int in20   = (int)input[x2 + width * y0];
			const int in22   = (int)input[x2 + width * y2];
			const int max_data = ocl_max_i(ocl_max_i(in00, in11), ocl_max_i(in01, in10));
			float out00, out11;

			if ((float)max_data > thresh) {
				const float v00[2]   = { (float)in00, (float)in11 };
				const float v22[2]   = { (float)in22, (float)input[x3 + width * y3] };
				const float v_2_2[2] = { (float)input[x_2 + width * y_2], (float)in_1_1 };
				const float v2_2[2]  = { (float)input[x2 + width * y_2], (float)input[x3 + width * y_1] };
				const float v_22[2]  = { (float)input[x_2 + width * y2], (float)input[x_1 + width * y3] };
				const float v11[2]   = { (float)in11, (float)in22 };
				const float v_1_1[2] = { (float)in_1_1, (float)in00 };
				const float v1_1[2]  = { (float)in1_1, (float)in20 };
				const float v_11[2]  = { (float)in_11, (float)in02 };

				const int g00   = (int)g_in[x0 + y0 * width];
				const int g11   = (int)g_in[x1 + y1 * width];
				const int g_1_1 = (int)g_in[x_1 + width * y_1];
				const int g1_1  = (int)g_in[x1 + width * y_1];
				const int g_11  = (int)g_in[x_1 + width * y1];
				const int g02   = (int)g_in[x0 + width * y2];
				const int g20   = (int)g_in[x2 + width * y0];
				const int g22   = (int)g_in[x2 + width * y2];

				const float vg00[2]   = { (float)g00, (float)g11 };
				const float vg22[2]   = { (float)g22, (float)g_in[x3 + width * y3] };
				const float vg_2_2[2] = { (float)g_in[x_2 + width * y_2], (float)g_1_1 };
				const float vg2_2[2]  = { (float)g_in[x2 + width * y_2], (float)g_in[x3 + width * y_1] };
				const float vg_22[2]  = { (float)g_in[x_2 + width * y2], (float)g_in[x_1 + width * y3] };
				const float vg11[2]   = { (float)g11, (float)g22 };
				const float vg_1_1[2] = { (float)g_1_1, (float)g00 };
				const float vg1_1[2]  = { (float)g1_1, (float)g20 };
				const float vg_11[2]  = { (float)g_11, (float)g02 };

				float interp[2];
				for (int c = 0; c < 2; c++) {
					const float d2d = v22[c] + v_2_2[c] - 2.0f * v00[c];
					const float d2a = v2_2[c] + v_22[c] - 2.0f * v00[c];
					const float dd = (fabsf(v11[c] - v_1_1[c]) + fabsf(d2d)) * 0.35355339f;
					const float da = (fabsf(v1_1[c] - v_11[c]) + fabsf(d2a)) * 0.35355339f;
					const float wd = 1.0f / (1.0f + expf(0.05f * (dd - da)));
					const float gd = ((vg11[c] - v11[c]) + (vg_1_1[c] - v_1_1[c])) * 0.5f;
					const float ga = ((vg_11[c] - v_11[c]) + (vg1_1[c] - v1_1[c])) * 0.5f;
					const float h00 = vg00[c] - v00[c];
					const float gd2 = ((vg22[c] - v22[c]) + (vg_2_2[c] - v_2_2[c]) - 2.0f * h00) * 0.125f;
					const float ga2 = ((vg_22[c] - v_22[c]) + (vg2_2[c] - v2_2[c]) - 2.0f * h00) * 0.125f;
					interp[c] = vg00[c] - (wd * (gd - gd2) + (1.0f - wd) * (ga - ga2));
				}
				out00 = interp[0];
				out11 = interp[1];
			} else {
				out00 = (float)(in11 + in_1_1 + in1_1 + in_11) / 4.0f;
				out11 = (float)(in00 + in02 + in20 + in22) / 4.0f;
			}
			output_r[x0 + y0 * width] = (uint16_t)in00;
			output_r[x1 + y1 * width] = ocl_convert_ushort_sat_rte(out11);
			output_b[x0 + y0 * width] = ocl_convert_ushort_sat_rte(out00);
			output_b[x1 + y1 * width] = (uint16_t)in11;
		}
	}
}

/* [13/32] demosaic_rb_s1 */
void
cam3ad_ocl_kernel_demosaic_rb_s1(
    const uint16_t *input, const uint16_t *g_in,
    int width, int height, int cfa, float hdr_gain,
    uint16_t *output_r, uint16_t *output_b, size_t global_x, size_t global_y)
{
	(void)input; (void)hdr_gain;
	if (g_in == NULL || output_r == NULL || output_b == NULL || width < 4 || height < 4) return;
	const size_t nbytes = (size_t)width * (size_t)height * sizeof(uint16_t);
	uint16_t *snap_r = (uint16_t *)malloc(nbytes);
	uint16_t *snap_b = (uint16_t *)malloc(nbytes);
	const uint16_t *sr = output_r;
	const uint16_t *sb = output_b;
	if (snap_r != NULL && snap_b != NULL) {
		memcpy(snap_r, output_r, nbytes);
		memcpy(snap_b, output_b, nbytes);
		sr = snap_r;
		sb = snap_b;
	}

	const int nx = (width >> 1) + 1;
	const int ny = (height >> 1) + 1;
	const int lim_x = (global_x > 0u && (int)global_x < nx) ? (int)global_x : nx;
	const int lim_y = (global_y > 0u && (int)global_y < ny) ? (int)global_y : ny;

	for (int dy = 0; dy < lim_y; dy++) {
		const int ly = dy * 2 - (cfa >> 1);
		const int y_1 = ocl_extrapolate(ly - 1, height);
		const int y0  = ocl_extrapolate(ly, height);
		const int y1  = ocl_extrapolate(ly + 1, height);
		const int y2  = ocl_extrapolate(ly + 2, height);
		for (int dx = 0; dx < lim_x; dx++) {
			const int lx = dx * 2 - (cfa % 2);
			const int x_1 = ocl_extrapolate(lx - 1, width);
			const int x0  = ocl_extrapolate(lx, width);
			const int x1  = ocl_extrapolate(lx + 1, width);
			const int x2  = ocl_extrapolate(lx + 2, width);

			const int g10  = (int)g_in[x1 + width * y0];
			const int g01  = (int)g_in[x0 + width * y1];
			const int g00  = (int)g_in[x0 + width * y0];
			const int g1_1 = (int)g_in[x1 + width * y_1];
			const int g20  = (int)g_in[x2 + width * y0];
			const int g11  = (int)g_in[x1 + width * y1];
			const int g_11 = (int)g_in[x_1 + width * y1];
			const int g02  = (int)g_in[x0 + width * y2];

			const int r00  = (int)sr[x0 + width * y0];
			const int r1_1 = (int)sr[x1 + width * y_1];
			const int r20  = (int)sr[x2 + width * y0];
			const int r11  = (int)sr[x1 + width * y1];
			const int r_11 = (int)sr[x_1 + width * y1];
			const int r02  = (int)sr[x0 + width * y2];

			const int b00  = (int)sb[x0 + width * y0];
			const int b1_1 = (int)sb[x1 + width * y_1];
			const int b20  = (int)sb[x2 + width * y0];
			const int b11  = (int)sb[x1 + width * y1];
			const int b_11 = (int)sb[x_1 + width * y1];
			const int b02  = (int)sb[x0 + width * y2];

			output_r[x1 + y0 * width] = ocl_convert_ushort_sat_rte((float)(r00 + r1_1 + r20 + r11 - g00 - g1_1 - g20 - g11) * 0.25f + (float)g10);
			output_r[x0 + y1 * width] = ocl_convert_ushort_sat_rte((float)(r00 + r_11 + r02 + r11 - g00 - g_11 - g02 - g11) * 0.25f + (float)g01);
			output_b[x1 + y0 * width] = ocl_convert_ushort_sat_rte((float)(b00 + b1_1 + b20 + b11 - g00 - g1_1 - g20 - g11) * 0.25f + (float)g10);
			output_b[x0 + y1 * width] = ocl_convert_ushort_sat_rte((float)(b00 + b_11 + b02 + b11 - g00 - g_11 - g02 - g11) * 0.25f + (float)g01);
		}
	}
	free(snap_r);
	free(snap_b);
}

/* [14/32] gauss_blur_5_landscape (exact Stock .cl incl. sum8 formula) */
void
cam3ad_ocl_kernel_gauss_blur_5_landscape(
    const uint16_t *input, int width, int height, int vec12_width,
    uint16_t *output, size_t global_x, size_t global_y)
{
	if (input == NULL || output == NULL || width < 16 || height <= 0 || vec12_width <= 0) return;
	const int lim_x = (global_x > 0u && (int)global_x < vec12_width) ? (int)global_x : vec12_width;
	const int lim_y = (global_y > 0u && (int)global_y < height) ? (int)global_y : height;

	for (int dy = 0; dy < lim_y; dy++) {
		const uint16_t *in_row = input + (size_t)dy * (size_t)width;
		uint16_t *out_row = output + (size_t)dy * (size_t)width;
		for (int dx = 0; dx < lim_x; dx++) {
			const int tx = ocl_min_i(dx * 12, width - 16);
			int d[16];
			for (int k = 0; k < 16; k++) d[k] = (int)in_row[tx + k];

			int sums[12];
			sums[0]  = d[0]  + d[4]  + (d[1]  + d[3])  * 4 + d[2]  * 6;
			sums[1]  = d[1]  + d[5]  + (d[2]  + d[4])  * 4 + d[3]  * 6;
			sums[2]  = d[2]  + d[6]  + (d[3]  + d[5])  * 4 + d[4]  * 6;
			sums[3]  = d[3]  + d[7]  + (d[4]  + d[6])  * 4 + d[5]  * 6;
			sums[4]  = d[4]  + d[8]  + (d[5]  + d[7])  * 4 + d[6]  * 6;
			sums[5]  = d[5]  + d[9]  + (d[6]  + d[8])  * 4 + d[7]  * 6;
			/* Exact Stock .cl line 16: (data.s7 + data.s8) * 4 + data.s8 * 6 */
			sums[6]  = d[6]  + d[10] + (d[7]  + d[8])  * 4 + d[8]  * 6;
			sums[7]  = d[7]  + d[11] + (d[8]  + d[10]) * 4 + d[9]  * 6;
			sums[8]  = d[8]  + d[12] + (d[9]  + d[11]) * 4 + d[10] * 6;
			sums[9]  = d[9]  + d[13] + (d[10] + d[12]) * 4 + d[11] * 6;
			sums[10] = d[10] + d[14] + (d[11] + d[13]) * 4 + d[12] * 6;
			sums[11] = d[11] + d[15] + (d[12] + d[14]) * 4 + d[13] * 6;

			for (int k = 0; k < 12; k++) {
				out_row[tx + 2 + k] = ocl_convert_ushort_sat_rte((float)sums[k] * 0.0625f);
			}
			if (tx == 0) {
				out_row[0] = ocl_convert_ushort_sat_rte((float)(d[0] * 6 + (d[1] * 4 + d[2]) * 2) * 0.0625f);
				out_row[1] = ocl_convert_ushort_sat_rte((float)((d[0] + d[2]) * 4 + d[1] * 7 + d[3]) * 0.0625f);
			}
			if (tx == width - 16) {
				out_row[tx + 15] = ocl_convert_ushort_sat_rte((float)(d[15] * 6 + (d[14] * 4 + d[13]) * 2) * 0.0625f);
				out_row[tx + 14] = ocl_convert_ushort_sat_rte((float)((d[15] + d[13]) * 4 + d[14] * 7 + d[12]) * 0.0625f);
			}
		}
	}
}

/* [15/32] gauss_blur_5_portrait */
void
cam3ad_ocl_kernel_gauss_blur_5_portrait(
    const uint16_t *input, int width, int height, int vec16_width,
    uint16_t *output, size_t global_x, size_t global_y)
{
	if (input == NULL || output == NULL || width < 16 || height <= 0 || vec16_width <= 0) return;
	const int lim_x = (global_x > 0u && (int)global_x < vec16_width) ? (int)global_x : vec16_width;
	const int lim_y = (global_y > 0u && (int)global_y < height) ? (int)global_y : height;

	for (int dy = 0; dy < lim_y; dy++) {
		const uint16_t *r_2 = input + (size_t)ocl_clamp_i(dy - 2, 0, height - 1) * (size_t)width;
		const uint16_t *r_1 = input + (size_t)ocl_clamp_i(dy - 1, 0, height - 1) * (size_t)width;
		const uint16_t *r0  = input + (size_t)dy * (size_t)width;
		const uint16_t *r1  = input + (size_t)ocl_clamp_i(dy + 1, 0, height - 1) * (size_t)width;
		const uint16_t *r2  = input + (size_t)ocl_clamp_i(dy + 2, 0, height - 1) * (size_t)width;
		uint16_t *out_row = output + (size_t)dy * (size_t)width;
		for (int dx = 0; dx < lim_x; dx++) {
			const int tx = ocl_min_i(dx * 16, width - 16);
			for (int k = 0; k < 16; k++) {
				int s = (int)r_2[tx + k] + (int)r2[tx + k] +
				        ((int)r_1[tx + k] + (int)r1[tx + k]) * 4 + (int)r0[tx + k] * 6;
				out_row[tx + k] = ocl_convert_ushort_sat_rte((float)s * 0.0625f);
			}
		}
	}
}

/* [16/32] gauss_down_5 (separable 5x5 4-channel u16 -> f32 downsample, mathematically identical to __local tile) */
typedef struct {
	const uint16_t *src;
	float          *dst;
	int             src_width, src_height, dst_width;
} ocl_gdown_u16_ctx_t;

static void
ocl_gdown_u16_strip(int y0, int y1, void *vctx)
{
	const ocl_gdown_u16_ctx_t *p = (const ocl_gdown_u16_ctx_t *)vctx;
	const uint16_t *src = p->src;
	float *dst = p->dst;
	const int src_width = p->src_width, src_height = p->src_height, dst_width = p->dst_width;
	const int dx_in_end = (src_width >= 4) ? ((src_width - 3) / 2 + 1) : 0;
	const int dx_hi = (dx_in_end < dst_width) ? dx_in_end : dst_width;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	const float32x4_t v_4    = vdupq_n_f32(4.0f);
	const float32x4_t v_6    = vdupq_n_f32(6.0f);
	const float32x4_t v_16th = vdupq_n_f32(0.0625f);
	const uint32x4_t  v_u6   = vdupq_n_u32(6u);
#endif

	for (int dy = y0; dy < y1; dy++) {
		const uint16_t *rows[5];
		for (int j = 0; j < 5; j++) {
			const int y = dy * 2 + j - 2;
			const int ly = (y >= 0 && y < src_height) ? y : ocl_extrapolate(y, src_height);
			rows[j] = src + (size_t)ly * (size_t)src_width * 4u;
		}
		float *out_row = dst + (size_t)dy * (size_t)dst_width * 4u;
		for (int dx = 0; dx < dst_width; dx++) {
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
			float32x4_t hv[5];
			if (__builtin_expect(dx >= 1 && dx < dx_hi, 1)) {
				const size_t base = (size_t)(dx * 2 - 2) * 4u;
				for (int j = 0; j < 5; j++) {
					const uint16_t *rp = rows[j] + base;
					const uint16x4_t p0 = vld1_u16(rp + 0);
					const uint16x4_t p1 = vld1_u16(rp + 4);
					const uint16x4_t p2 = vld1_u16(rp + 8);
					const uint16x4_t p3 = vld1_u16(rp + 12);
					const uint16x4_t p4 = vld1_u16(rp + 16);
					uint32x4_t s = vaddq_u32(vaddl_u16(p0, p4), vshlq_n_u32(vaddl_u16(p1, p3), 2));
					s = vmlaq_u32(s, vmovl_u16(p2), v_u6);
					hv[j] = vmulq_f32(vcvtq_f32_u32(s), v_16th);
				}
			} else {
				int lx[5];
				for (int i = 0; i < 5; i++) {
					const int x = dx * 2 + i - 2;
					lx[i] = (x >= 0 && x < src_width) ? x : ocl_extrapolate(x, src_width);
				}
				for (int j = 0; j < 5; j++) {
					const uint16_t *row = rows[j];
					const uint16x4_t p0 = vld1_u16(row + (size_t)lx[0] * 4u);
					const uint16x4_t p1 = vld1_u16(row + (size_t)lx[1] * 4u);
					const uint16x4_t p2 = vld1_u16(row + (size_t)lx[2] * 4u);
					const uint16x4_t p3 = vld1_u16(row + (size_t)lx[3] * 4u);
					const uint16x4_t p4 = vld1_u16(row + (size_t)lx[4] * 4u);
					uint32x4_t s = vaddq_u32(vaddl_u16(p0, p4), vshlq_n_u32(vaddl_u16(p1, p3), 2));
					s = vmlaq_u32(s, vmovl_u16(p2), v_u6);
					hv[j] = vmulq_f32(vcvtq_f32_u32(s), v_16th);
				}
			}
			float32x4_t vout = vaddq_f32(vaddq_f32(hv[0], hv[4]), vmulq_f32(vaddq_f32(hv[1], hv[3]), v_4));
			vout = vmulq_f32(vaddq_f32(vout, vmulq_f32(hv[2], v_6)), v_16th);
			vst1q_f32(out_row + (size_t)dx * 4u, vout);
#else
			float h_blur[5][4];
			if (__builtin_expect(dx >= 1 && dx < dx_hi, 1)) {
				const size_t base = (size_t)(dx * 2 - 2) * 4u;
				for (int j = 0; j < 5; j++) {
					const uint16_t *rp = rows[j] + base;
					for (int c = 0; c < 4; c++) {
						const uint32_t s = (uint32_t)rp[c] + (uint32_t)rp[16 + c]
						                 + ((uint32_t)rp[4 + c] + (uint32_t)rp[12 + c]) * 4u
						                 + (uint32_t)rp[8 + c] * 6u;
						h_blur[j][c] = (float)s * 0.0625f;
					}
				}
			} else {
				int lx[5];
				for (int i = 0; i < 5; i++) {
					const int x = dx * 2 + i - 2;
					lx[i] = (x >= 0 && x < src_width) ? x : ocl_extrapolate(x, src_width);
				}
				for (int j = 0; j < 5; j++) {
					const uint16_t *row = rows[j];
					for (int c = 0; c < 4; c++) {
						const uint32_t s = (uint32_t)row[(size_t)lx[0] * 4u + (size_t)c]
						                 + (uint32_t)row[(size_t)lx[4] * 4u + (size_t)c]
						                 + ((uint32_t)row[(size_t)lx[1] * 4u + (size_t)c]
						                    + (uint32_t)row[(size_t)lx[3] * 4u + (size_t)c]) * 4u
						                 + (uint32_t)row[(size_t)lx[2] * 4u + (size_t)c] * 6u;
						h_blur[j][c] = (float)s * 0.0625f;
					}
				}
			}
			float *out4 = out_row + (size_t)dx * 4u;
			for (int c = 0; c < 4; c++) {
				out4[c] = (h_blur[0][c] + h_blur[4][c] + (h_blur[1][c] + h_blur[3][c]) * 4.0f + h_blur[2][c] * 6.0f) * 0.0625f;
			}
#endif
		}
	}
}

void
cam3ad_ocl_kernel_gauss_down_5(
    const uint16_t *src, int src_width, int src_height,
    float *dst, int dst_width, int dst_height)
{
	if (src == NULL || dst == NULL || src_width <= 0 || src_height <= 0 || dst_width <= 0 || dst_height <= 0) return;
	ocl_gdown_u16_ctx_t ctx = { src, dst, src_width, src_height, dst_width };
	ocl_parallel_for_rows(dst_height, 64, ocl_gdown_u16_strip, &ctx);
}

/* [17/32] gauss_down_5_f32 (parallel row strips, 0-LSB bit-exact) */
typedef struct {
	const float *src;
	float       *dst;
	int          src_width, src_height, dst_width;
} ocl_gdown_f32_ctx_t;

static void
ocl_gdown_f32_strip(int y0, int y1, void *vctx)
{
	const ocl_gdown_f32_ctx_t *p = (const ocl_gdown_f32_ctx_t *)vctx;
	const float *src = p->src;
	float *dst = p->dst;
	const int src_width = p->src_width, src_height = p->src_height, dst_width = p->dst_width;
	const int dx_in_end = (src_width >= 4) ? ((src_width - 3) / 2 + 1) : 0;
	const int dx_hi = (dx_in_end < dst_width) ? dx_in_end : dst_width;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	const float32x4_t v_4    = vdupq_n_f32(4.0f);
	const float32x4_t v_6    = vdupq_n_f32(6.0f);
	const float32x4_t v_16th = vdupq_n_f32(0.0625f);
#endif

	for (int dy = y0; dy < y1; dy++) {
		const float *rows[5];
		for (int j = 0; j < 5; j++) {
			const int y = dy * 2 + j - 2;
			const int ly = (y >= 0 && y < src_height) ? y : ocl_extrapolate(y, src_height);
			rows[j] = src + (size_t)ly * (size_t)src_width * 4u;
		}
		float *out_row = dst + (size_t)dy * (size_t)dst_width * 4u;
		for (int dx = 0; dx < dst_width; dx++) {
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
			float32x4_t hv[5];
			if (__builtin_expect(dx >= 1 && dx < dx_hi, 1)) {
				const size_t base = (size_t)(dx * 2 - 2) * 4u;
				for (int j = 0; j < 5; j++) {
					const float *rp = rows[j] + base;
					const float32x4_t p0 = vld1q_f32(rp + 0);
					const float32x4_t p1 = vld1q_f32(rp + 4);
					const float32x4_t p2 = vld1q_f32(rp + 8);
					const float32x4_t p3 = vld1q_f32(rp + 12);
					const float32x4_t p4 = vld1q_f32(rp + 16);
					float32x4_t s = vaddq_f32(vaddq_f32(p0, p4), vmulq_f32(vaddq_f32(p1, p3), v_4));
					hv[j] = vmulq_f32(vaddq_f32(s, vmulq_f32(p2, v_6)), v_16th);
				}
			} else {
				int lx[5];
				for (int i = 0; i < 5; i++) {
					const int x = dx * 2 + i - 2;
					lx[i] = (x >= 0 && x < src_width) ? x : ocl_extrapolate(x, src_width);
				}
				for (int j = 0; j < 5; j++) {
					const float *row = rows[j];
					const float32x4_t p0 = vld1q_f32(row + (size_t)lx[0] * 4u);
					const float32x4_t p1 = vld1q_f32(row + (size_t)lx[1] * 4u);
					const float32x4_t p2 = vld1q_f32(row + (size_t)lx[2] * 4u);
					const float32x4_t p3 = vld1q_f32(row + (size_t)lx[3] * 4u);
					const float32x4_t p4 = vld1q_f32(row + (size_t)lx[4] * 4u);
					float32x4_t s = vaddq_f32(vaddq_f32(p0, p4), vmulq_f32(vaddq_f32(p1, p3), v_4));
					hv[j] = vmulq_f32(vaddq_f32(s, vmulq_f32(p2, v_6)), v_16th);
				}
			}
			float32x4_t vout = vaddq_f32(vaddq_f32(hv[0], hv[4]), vmulq_f32(vaddq_f32(hv[1], hv[3]), v_4));
			vout = vmulq_f32(vaddq_f32(vout, vmulq_f32(hv[2], v_6)), v_16th);
			vst1q_f32(out_row + (size_t)dx * 4u, vout);
#else
			float h_blur[5][4];
			if (__builtin_expect(dx >= 1 && dx < dx_hi, 1)) {
				const size_t base = (size_t)(dx * 2 - 2) * 4u;
				for (int j = 0; j < 5; j++) {
					const float *rp = rows[j] + base;
					for (int c = 0; c < 4; c++) {
						h_blur[j][c] = (rp[c] + rp[16 + c]
						              + (rp[4 + c] + rp[12 + c]) * 4.0f
						              + rp[8 + c] * 6.0f) * 0.0625f;
					}
				}
			} else {
				int lx[5];
				for (int i = 0; i < 5; i++) {
					const int x = dx * 2 + i - 2;
					lx[i] = (x >= 0 && x < src_width) ? x : ocl_extrapolate(x, src_width);
				}
				for (int j = 0; j < 5; j++) {
					const float *row = rows[j];
					for (int c = 0; c < 4; c++) {
						const float d_2 = row[(size_t)lx[0] * 4u + (size_t)c];
						const float d_1 = row[(size_t)lx[1] * 4u + (size_t)c];
						const float d0  = row[(size_t)lx[2] * 4u + (size_t)c];
						const float d1  = row[(size_t)lx[3] * 4u + (size_t)c];
						const float d2  = row[(size_t)lx[4] * 4u + (size_t)c];
						h_blur[j][c] = (d_2 + d2 + (d_1 + d1) * 4.0f + d0 * 6.0f) * 0.0625f;
					}
				}
			}
			float *out4 = out_row + (size_t)dx * 4u;
			for (int c = 0; c < 4; c++) {
				out4[c] = (h_blur[0][c] + h_blur[4][c] + (h_blur[1][c] + h_blur[3][c]) * 4.0f + h_blur[2][c] * 6.0f) * 0.0625f;
			}
#endif
		}
	}
}

void
cam3ad_ocl_kernel_gauss_down_5_f32(
    const float *src, int src_width, int src_height,
    float *dst, int dst_width, int dst_height)
{
	if (src == NULL || dst == NULL || src_width <= 0 || src_height <= 0 || dst_width <= 0 || dst_height <= 0) return;
	ocl_gdown_f32_ctx_t ctx = { src, dst, src_width, src_height, dst_width };
	ocl_parallel_for_rows(dst_height, 32, ocl_gdown_f32_strip, &ctx);
}

/* [18/32] gen_merge_inputs (in-place updates `in` with gamma4.x and emits 4-channel u16 `out`) */
typedef struct {
	float         *in;
	const uint8_t *mask;
	uint16_t      *out;
	int            width, lim_x;
	float          gain0, gain1, gain2, gain_i;
} ocl_gen_merge_ctx_t;

static void
ocl_gen_merge_strip(int y0, int y1, void *vctx)
{
	const ocl_gen_merge_ctx_t *p = (const ocl_gen_merge_ctx_t *)vctx;
	float *in = p->in;
	const uint8_t *mask = p->mask;
	uint16_t *out = p->out;
	const int width = p->width, lim_x = p->lim_x;
	const float k0 = p->gain0 * REC_MAX_F;
	const float ki = p->gain_i * REC_MAX_F;
	const float k1 = p->gain1 * REC_MAX_F;
	const float k2 = p->gain2 * REC_MAX_F;
	const float rec_mask_max = 0.003921568627451f;

#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	const float32x4_t v_k0    = vdupq_n_f32(k0);
	const float32x4_t v_ki    = vdupq_n_f32(ki);
	const float32x4_t v_k1    = vdupq_n_f32(k1);
	const float32x4_t v_k2    = vdupq_n_f32(k2);
	const float32x4_t v_rmask = vdupq_n_f32(rec_mask_max);
	const float32x4_t v_one   = vdupq_n_f32(1.0f);
	const float32x4_t v_z     = vdupq_n_f32(0.0f);
	const float32x4_t v_65535 = vdupq_n_f32(65535.0f);

	for (int iy = y0; iy < y1; iy++) {
		const int row = iy * width;
		int ix = 0;
		for (; ix + 4 <= lim_x; ix += 4) {
			const int pos = row + ix;
			const float32x4_t vd = vld1q_f32(in + pos);
			float a0[4], ai[4], a1[4], a2[4];
			vst1q_f32(a0, vmulq_f32(vd, v_k0));
			vst1q_f32(ai, vmulq_f32(vd, v_ki));
			vst1q_f32(a1, vmulq_f32(vd, v_k1));
			vst1q_f32(a2, vmulq_f32(vd, v_k2));
			float b0[4], bi[4], b1[4], b2[4];
			for (int k = 0; k < 4; k++) {
				b0[k] = ocl_fast_gamma_pow(a0[k]);
				bi[k] = ocl_fast_gamma_pow(ai[k]);
				b1[k] = ocl_fast_gamma_pow(a1[k]);
				b2[k] = ocl_fast_gamma_pow(a2[k]);
			}
			const float32x4_t g0 = vmulq_f32(vld1q_f32(b0), v_65535);
			const float32x4_t gi = vmulq_f32(vld1q_f32(bi), v_65535);
			const float32x4_t g1 = vmulq_f32(vld1q_f32(b1), v_65535);
			const float32x4_t g2 = vmulq_f32(vld1q_f32(b2), v_65535);
			vst1q_f32(in + pos, g0);

			const uint8_t m0 = mask[pos], m1 = mask[pos + 1], m2 = mask[pos + 2], m3 = mask[pos + 3];
			float32x4_t g0_blend;
			if (__builtin_expect((m0 & m1 & m2 & m3) == 255u, 1)) {
				g0_blend = g0;
			} else {
				const uint32_t m4[4] = { m0, m1, m2, m3 };
				const float32x4_t vw = vmulq_f32(vcvtq_f32_u32(vld1q_u32(m4)), v_rmask);
				g0_blend = vaddq_f32(vmulq_f32(g0, vw), vmulq_f32(g1, vsubq_f32(v_one, vw)));
			}

			uint16x4x4_t ov;
			ov.val[0] = vmovn_u32(vcvtnq_u32_f32(vminq_f32(vmaxq_f32(g0_blend, v_z), v_65535)));
			ov.val[1] = vmovn_u32(vcvtnq_u32_f32(vminq_f32(vmaxq_f32(gi,       v_z), v_65535)));
			ov.val[2] = vmovn_u32(vcvtnq_u32_f32(vminq_f32(vmaxq_f32(g1,       v_z), v_65535)));
			ov.val[3] = vmovn_u32(vcvtnq_u32_f32(vminq_f32(vmaxq_f32(g2,       v_z), v_65535)));
			vst4_u16(out + (size_t)pos * 4u, ov);
		}
		for (; ix < lim_x; ix++) {
			const int pos = row + ix;
			const float data = in[pos];
			uint16_t *dst = out + (size_t)pos * 4u;
			if (__builtin_expect(data <= 0.0f, 0)) {
				in[pos] = 0.0f;
				dst[0] = 0u; dst[1] = 0u; dst[2] = 0u; dst[3] = 0u;
				continue;
			}
			const float g0 = ocl_fast_gamma_pow(data * k0) * 65535.0f;
			const float gi = ocl_fast_gamma_pow(data * ki) * 65535.0f;
			const float g1 = ocl_fast_gamma_pow(data * k1) * 65535.0f;
			const float g2 = ocl_fast_gamma_pow(data * k2) * 65535.0f;
			in[pos] = g0;
			const uint8_t mv = mask[pos];
			float g0_blend = g0;
			if (__builtin_expect(mv != 255u, 0)) {
				const float w = (float)mv * rec_mask_max;
				g0_blend = g0 * w + g1 * (1.0f - w);
			}
			dst[0] = ocl_convert_ushort_sat_rte(g0_blend);
			dst[1] = ocl_convert_ushort_sat_rte(gi);
			dst[2] = ocl_convert_ushort_sat_rte(g1);
			dst[3] = ocl_convert_ushort_sat_rte(g2);
		}
	}
#else
	for (int iy = y0; iy < y1; iy++) {
		const int row = iy * width;
		for (int ix = 0; ix < lim_x; ix++) {
			const int pos = row + ix;
			const float data = in[pos];
			uint16_t *dst = out + (size_t)pos * 4u;
			if (__builtin_expect(data <= 0.0f, 0)) {
				in[pos] = 0.0f;
				dst[0] = 0u; dst[1] = 0u; dst[2] = 0u; dst[3] = 0u;
				continue;
			}
			const float g0 = ocl_fast_gamma_pow(data * k0) * 65535.0f;
			const float gi = ocl_fast_gamma_pow(data * ki) * 65535.0f;
			const float g1 = ocl_fast_gamma_pow(data * k1) * 65535.0f;
			const float g2 = ocl_fast_gamma_pow(data * k2) * 65535.0f;
			in[pos] = g0;
			const uint8_t mv = mask[pos];
			float g0_blend = g0;
			if (__builtin_expect(mv != 255u, 0)) {
				const float w = (float)mv * rec_mask_max;
				g0_blend = g0 * w + g1 * (1.0f - w);
			}
			dst[0] = ocl_convert_ushort_sat_rte(g0_blend);
			dst[1] = ocl_convert_ushort_sat_rte(gi);
			dst[2] = ocl_convert_ushort_sat_rte(g1);
			dst[3] = ocl_convert_ushort_sat_rte(g2);
		}
	}
#endif
}

void
cam3ad_ocl_kernel_gen_merge_inputs(
    float *in, const uint8_t *mask, int width, int height,
    float gain0, float gain1, float gain2, float gain_i,
    uint16_t *out, size_t global_x, size_t global_y)
{
	if (in == NULL || mask == NULL || out == NULL || width <= 0 || height <= 0) return;
	ocl_ensure_math_luts();
	const int lim_x = (global_x > 0u && (int)global_x < width) ? (int)global_x : width;
	const int lim_y = (global_y > 0u && (int)global_y < height) ? (int)global_y : height;
	ocl_gen_merge_ctx_t ctx = { in, mask, out, width, lim_x, gain0, gain1, gain2, gain_i };
	ocl_parallel_for_rows(lim_y, 128, ocl_gen_merge_strip, &ctx);
}

/* [19/32] ghost_fix (parallel row strips, 0-LSB bit-exact) */
typedef struct {
	const uint8_t *src;
	uint8_t       *output;
	int            width, height, lim_x, radius, in_threshold;
} ocl_ghost_fix_ctx_t;

static void
ocl_ghost_fix_strip(int y0, int y1, void *vctx)
{
	const ocl_ghost_fix_ctx_t *p = (const ocl_ghost_fix_ctx_t *)vctx;
	const uint8_t *src = p->src;
	uint8_t *output = p->output;
	const int width = p->width, height = p->height, lim_x = p->lim_x;
	const int radius = p->radius, in_threshold = p->in_threshold;

	for (int dy = y0; dy < y1; dy++) {
		const bool y_inner = (dy >= radius && (dy + radius) < height);
		for (int dx = 0; dx < lim_x; dx++) {
			const int pos = dy * width + dx;
			const uint8_t cur = src[pos];
			if (cur < 1u) {
				int sum = 0;
				if (y_inner && dx >= radius && (dx + radius) < width) {
					for (int j = -radius; j <= radius; j++) {
						const uint8_t *row = src + (size_t)(dy + j) * (size_t)width;
						for (int i = -radius; i <= radius; i++) {
							sum += (int)row[dx + i];
						}
					}
				} else {
					for (int j = -radius; j <= radius; j++) {
						const int y = ocl_extrapolate(dy + j, height);
						const uint8_t *row = src + (size_t)y * (size_t)width;
						for (int i = -radius; i <= radius; i++) {
							const int x = ocl_extrapolate(dx + i, width);
							sum += (int)row[x];
						}
					}
				}
				output[pos] = (sum >= in_threshold) ? 1u : 0u;
			} else {
				output[pos] = cur;
			}
		}
	}
}

void
cam3ad_ocl_kernel_ghost_fix(
    const uint8_t *input, int width, int height, int size, int threshold,
    uint8_t *output, size_t global_x, size_t global_y)
{
	if (input == NULL || output == NULL || width <= 0 || height <= 0 || size <= 0) return;
	const int radius = size / 2;
	const int in_threshold = size * size - threshold;
	const int lim_x = (global_x > 0u && (int)global_x < width) ? (int)global_x : width;
	const int lim_y = (global_y > 0u && (int)global_y < height) ? (int)global_y : height;

	uint8_t *snap = NULL;
	const uint8_t *src = input;
	if (output == input) {
		snap = (uint8_t *)malloc((size_t)width * (size_t)height);
		if (snap != NULL) {
			memcpy(snap, input, (size_t)width * (size_t)height);
			src = snap;
		}
	}

	ocl_ghost_fix_ctx_t ctx = { src, output, width, height, lim_x, radius, in_threshold };
	if (src != output) {
		ocl_parallel_for_rows(lim_y, 64, ocl_ghost_fix_strip, &ctx);
	} else {
		ocl_ghost_fix_strip(0, lim_y, &ctx);
	}
	free(snap);
}

/* [20/32] h_transform */
void
cam3ad_ocl_kernel_h_transform(
    const uint16_t *g, const uint16_t *r, const uint16_t *b,
    const float *H, int width, int height, float h_down_ratio, int cfa,
    uint16_t *output, size_t global_x, size_t global_y)
{
	if (g == NULL || r == NULL || b == NULL || H == NULL || output == NULL || width < 2 || height < 2) return;
	const int lim_x = (global_x > 0u && (int)global_x < width) ? (int)global_x : width;
	const int lim_y = (global_y > 0u && (int)global_y < height) ? (int)global_y : height;
	const float inv_tab = 0.03125f;

	for (int cy = 0; cy < lim_y; cy++) {
		for (int cx = 0; cx < lim_x; cx++) {
			const float X0 = H[0] * (float)cx * h_down_ratio + H[1] * (float)cy * h_down_ratio + H[2];
			const float Y0 = H[3] * (float)cx * h_down_ratio + H[4] * (float)cy * h_down_ratio + H[5];
			float W = H[6] * (float)cx * h_down_ratio + H[7] * (float)cy * h_down_ratio + H[8];
			W = (W != 0.0f) ? (32.0f / (W * h_down_ratio)) : 0.0f;
			const int X = (int)roundf(X0 * W);
			const int Y = (int)roundf(Y0 * W);
			int sx, sy, ax, ay;
			ocl_fixed5_split(X, &sx, &ax);
			ocl_fixed5_split(Y, &sy, &ay);

			const int x  = ocl_clamp_i(sx, 0, width - 2);
			const int y  = ocl_clamp_i(sy, 0, height - 1);
			const int y1 = ocl_clamp_i(sy + 1, 0, height - 1);

			const float tabx  = inv_tab * (float)ax;
			const float taby  = inv_tab * (float)ay;
			const float tabx2 = 1.0f - tabx;
			const float taby2 = 1.0f - taby;

			const int color = ((cx + (cfa & 1)) & 1) + ((cy + (cfa >> 1)) & 1) * 2;
			const uint16_t *plane = (color == 0) ? r : ((color == 3) ? b : g);
			const uint16_t d0x = plane[y * width + x];
			const uint16_t d0y = plane[y * width + x + 1];
			const uint16_t d1x = plane[y1 * width + x];
			const uint16_t d1y = plane[y1 * width + x + 1];
			const float res = (float)d0x * tabx2 * taby2 + (float)d0y * tabx * taby2 +
			                  (float)d1x * tabx2 * taby  + (float)d1y * tabx * taby;
			output[cy * width + cx] = ocl_convert_ushort_sat_rte(res);
		}
	}
}

/* [21/32] hdr_merge */
typedef struct {
	const uint16_t *normal;
	const uint16_t *under_aligned;
	const uint8_t  *weight0;
	const float    *wb;
	float          *output;
	int             width, lim_x;
	float           hdr_gain, out_bl, out_wl, factor;
} ocl_hdr_merge_ctx_t;

static void
ocl_hdr_merge_strip(int y0, int y1, void *vctx)
{
	const ocl_hdr_merge_ctx_t *p = (const ocl_hdr_merge_ctx_t *)vctx;
	const uint16_t *normal = p->normal;
	const uint16_t *under_aligned = p->under_aligned;
	const uint8_t *weight0 = p->weight0;
	const float *wb = p->wb;
	float *output = p->output;
	const int width = p->width, lim_x = p->lim_x;
	const float hdr_gain = p->hdr_gain, out_bl = p->out_bl, out_wl = p->out_wl, factor = p->factor;
	const float inv_hdr = 1.0f / hdr_gain;

	const float wl93           = out_wl * 0.93f;
	const float wb0 = wb[0], wb1 = wb[1], wb2 = wb[2], wb3 = wb[3];
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	const float32x4_t v_bl     = vdupq_n_f32(out_bl);
	const float32x4_t v_wl     = vdupq_n_f32(out_wl);
	const float32x4_t v_invh   = vdupq_n_f32(inv_hdr);
	const float32x4_t v_fac    = vdupq_n_f32(factor);
	const float32x4_t v_65535  = vdupq_n_f32(65535.0f);
	const float32x4_t v_one    = vdupq_n_f32(1.0f);
	const float32x4_t v_inv255 = vdupq_n_f32(1.0f / 255.0f);
	const float32x4_t v_wb0    = vdupq_n_f32(wb0);
	const float32x4_t v_wb1    = vdupq_n_f32(wb1);
	const float32x4_t v_wb2    = vdupq_n_f32(wb2);
	const float32x4_t v_wb3    = vdupq_n_f32(wb3);
#endif

	for (int dy = y0; dy < y1; dy++) {
		const uint8_t  *wrow = weight0       + (size_t)dy * (size_t)(width / 2);
		const uint16_t *nr0  = normal        + (size_t)(dy * 2)     * (size_t)width;
		const uint16_t *nr1  = normal        + (size_t)(dy * 2 + 1) * (size_t)width;
		const uint16_t *ur0  = under_aligned + (size_t)(dy * 2)     * (size_t)width;
		const uint16_t *ur1  = under_aligned + (size_t)(dy * 2 + 1) * (size_t)width;
		float          *or0  = output        + (size_t)(dy * 2)     * (size_t)width;
		float          *or1  = output        + (size_t)(dy * 2 + 1) * (size_t)width;
		int dx = 0;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)

		for (; dx + 4 <= lim_x; ) {
			const uint8_t w0b = wrow[dx], w1b = wrow[dx + 1], w2b = wrow[dx + 2], w3b = wrow[dx + 3];
			if (w0b == 255u && w1b == 255u && w2b == 255u && w3b == 255u) {
				const uint16x4x2_t n0 = vld2_u16(nr0 + dx * 2);
				const uint16x4x2_t n1 = vld2_u16(nr1 + dx * 2);
				const uint16x4_t qmax = vmax_u16(vmax_u16(n0.val[0], n0.val[1]),
				                                 vmax_u16(n1.val[0], n1.val[1]));
				if ((float)vmaxv_u16(qmax) < wl93) {
					float32x4x2_t o0, o1;
					o0.val[0] = vaddq_f32(vmulq_f32(vsubq_f32(vcvtq_f32_u32(vmovl_u16(n0.val[0])), v_bl), v_invh), v_bl);
					o0.val[1] = vaddq_f32(vmulq_f32(vsubq_f32(vcvtq_f32_u32(vmovl_u16(n0.val[1])), v_bl), v_invh), v_bl);
					o1.val[0] = vaddq_f32(vmulq_f32(vsubq_f32(vcvtq_f32_u32(vmovl_u16(n1.val[0])), v_bl), v_invh), v_bl);
					o1.val[1] = vaddq_f32(vmulq_f32(vsubq_f32(vcvtq_f32_u32(vmovl_u16(n1.val[1])), v_bl), v_invh), v_bl);
					vst2q_f32(or0 + dx * 2, o0);
					vst2q_f32(or1 + dx * 2, o1);
					dx += 4;
					continue;
				}
			} else if (w0b < 255u && w1b < 255u && w2b < 255u && w3b < 255u) {
				const uint32_t wu[4] = { w0b, w1b, w2b, w3b };
				const float32x4_t vw   = vmulq_f32(vcvtq_f32_u32(vld1q_u32(wu)), v_inv255);
				const float32x4_t v1mw = vsubq_f32(v_one, vw);
				const uint16x4x2_t n0  = vld2_u16(nr0 + dx * 2);
				const uint16x4x2_t n1  = vld2_u16(nr1 + dx * 2);
				const uint16x4x2_t u0  = vld2_u16(ur0 + dx * 2);
				const uint16x4x2_t u1  = vld2_u16(ur1 + dx * 2);
				float32x4x2_t o0, o1;

				float32x4_t nv0 = vmulq_f32(vminq_f32(vmulq_f32(vmulq_f32(vsubq_f32(vcvtq_f32_u32(vmovl_u16(n0.val[0])), v_bl), v_wb0), v_fac), v_65535), v_invh);
				float32x4_t mv0 = vaddq_f32(vmulq_f32(nv0, vw), vmulq_f32(vcvtq_f32_u32(vmovl_u16(u0.val[0])), v1mw));
				o0.val[0] = vminq_f32(vaddq_f32(vdivq_f32(vdivq_f32(mv0, v_wb0), v_fac), v_bl), v_wl);

				float32x4_t nv1 = vmulq_f32(vminq_f32(vmulq_f32(vmulq_f32(vsubq_f32(vcvtq_f32_u32(vmovl_u16(n0.val[1])), v_bl), v_wb1), v_fac), v_65535), v_invh);
				float32x4_t mv1 = vaddq_f32(vmulq_f32(nv1, vw), vmulq_f32(vcvtq_f32_u32(vmovl_u16(u0.val[1])), v1mw));
				o0.val[1] = vminq_f32(vaddq_f32(vdivq_f32(vdivq_f32(mv1, v_wb1), v_fac), v_bl), v_wl);

				float32x4_t nv2 = vmulq_f32(vminq_f32(vmulq_f32(vmulq_f32(vsubq_f32(vcvtq_f32_u32(vmovl_u16(n1.val[0])), v_bl), v_wb2), v_fac), v_65535), v_invh);
				float32x4_t mv2 = vaddq_f32(vmulq_f32(nv2, vw), vmulq_f32(vcvtq_f32_u32(vmovl_u16(u1.val[0])), v1mw));
				o1.val[0] = vminq_f32(vaddq_f32(vdivq_f32(vdivq_f32(mv2, v_wb2), v_fac), v_bl), v_wl);

				float32x4_t nv3 = vmulq_f32(vminq_f32(vmulq_f32(vmulq_f32(vsubq_f32(vcvtq_f32_u32(vmovl_u16(n1.val[1])), v_bl), v_wb3), v_fac), v_65535), v_invh);
				float32x4_t mv3 = vaddq_f32(vmulq_f32(nv3, vw), vmulq_f32(vcvtq_f32_u32(vmovl_u16(u1.val[1])), v1mw));
				o1.val[1] = vminq_f32(vaddq_f32(vdivq_f32(vdivq_f32(mv3, v_wb3), v_fac), v_bl), v_wl);

				vst2q_f32(or0 + dx * 2, o0);
				vst2q_f32(or1 + dx * 2, o1);
				dx += 4;
				continue;
			}
			/* Mixed 4-quad group: execute 4 exact scalar quads */
			for (int q = 0; q < 4; q++, dx++) {
				const float weight = (float)wrow[dx] * (1.0f / 255.0f);
				const int pos[4] = {
					dy * 2 * width + dx * 2,
					dy * 2 * width + dx * 2 + 1,
					(dy * 2 + 1) * width + dx * 2,
					(dy * 2 + 1) * width + dx * 2 + 1,
				};
				if (fabsf(weight - 1.0f) < 0.000001f) {
					const float n_max = ocl_max_f(
					    ocl_max_f((float)normal[pos[0]], (float)normal[pos[1]]),
					    ocl_max_f((float)normal[pos[2]], (float)normal[pos[3]]));
					if (n_max < out_wl * 0.93f) {
						for (int c = 0; c < 4; c++) {
							output[pos[c]] = ((float)normal[pos[c]] - out_bl) * inv_hdr + out_bl;
						}
					} else {
						for (int c = 0; c < 4; c++) {
							const float nv = ocl_min_f(((float)normal[pos[c]] - out_bl) * wb[c] * factor, 65535.0f);
							output[pos[c]] = ocl_min_f(nv / (hdr_gain * wb[c] * factor) + out_bl, out_wl);
						}
					}
				} else {
					for (int c = 0; c < 4; c++) {
						const float nv = ocl_min_f(((float)normal[pos[c]] - out_bl) * wb[c] * factor, 65535.0f) * inv_hdr;
						const float mv = nv * weight + (float)under_aligned[pos[c]] * (1.0f - weight);
						output[pos[c]] = ocl_min_f((mv / wb[c]) / factor + out_bl, out_wl);
					}
				}
			}
		}
#endif
		for (; dx < lim_x; dx++) {
			const uint8_t wb_val = wrow[dx];
			const size_t x0 = (size_t)dx * 2u;
			const uint16_t n0 = nr0[x0], n1 = nr0[x0 + 1u], n2 = nr1[x0], n3 = nr1[x0 + 1u];
			if (__builtin_expect(wb_val == 255u, 1)) {
				const uint16_t qmax = ocl_max_u16(ocl_max_u16(n0, n1), ocl_max_u16(n2, n3));
				if (__builtin_expect((float)qmax < wl93, 1)) {
					or0[x0]      = ((float)n0 - out_bl) * inv_hdr + out_bl;
					or0[x0 + 1u] = ((float)n1 - out_bl) * inv_hdr + out_bl;
					or1[x0]      = ((float)n2 - out_bl) * inv_hdr + out_bl;
					or1[x0 + 1u] = ((float)n3 - out_bl) * inv_hdr + out_bl;
				} else {
					const float nv0 = ocl_min_f(((float)n0 - out_bl) * wb0 * factor, 65535.0f);
					const float nv1 = ocl_min_f(((float)n1 - out_bl) * wb1 * factor, 65535.0f);
					const float nv2 = ocl_min_f(((float)n2 - out_bl) * wb2 * factor, 65535.0f);
					const float nv3 = ocl_min_f(((float)n3 - out_bl) * wb3 * factor, 65535.0f);
					or0[x0]      = ocl_min_f(nv0 / (hdr_gain * wb0 * factor) + out_bl, out_wl);
					or0[x0 + 1u] = ocl_min_f(nv1 / (hdr_gain * wb1 * factor) + out_bl, out_wl);
					or1[x0]      = ocl_min_f(nv2 / (hdr_gain * wb2 * factor) + out_bl, out_wl);
					or1[x0 + 1u] = ocl_min_f(nv3 / (hdr_gain * wb3 * factor) + out_bl, out_wl);
				}
			} else {
				const float weight = (float)wb_val * (1.0f / 255.0f);
				const float w_inv  = 1.0f - weight;
				const float nv0 = ocl_min_f(((float)n0 - out_bl) * wb0 * factor, 65535.0f) * inv_hdr;
				const float nv1 = ocl_min_f(((float)n1 - out_bl) * wb1 * factor, 65535.0f) * inv_hdr;
				const float nv2 = ocl_min_f(((float)n2 - out_bl) * wb2 * factor, 65535.0f) * inv_hdr;
				const float nv3 = ocl_min_f(((float)n3 - out_bl) * wb3 * factor, 65535.0f) * inv_hdr;
				or0[x0]      = ocl_min_f(((nv0 * weight + (float)ur0[x0]      * w_inv) / wb0) / factor + out_bl, out_wl);
				or0[x0 + 1u] = ocl_min_f(((nv1 * weight + (float)ur0[x0 + 1u] * w_inv) / wb1) / factor + out_bl, out_wl);
				or1[x0]      = ocl_min_f(((nv2 * weight + (float)ur1[x0]      * w_inv) / wb2) / factor + out_bl, out_wl);
				or1[x0 + 1u] = ocl_min_f(((nv3 * weight + (float)ur1[x0 + 1u] * w_inv) / wb3) / factor + out_bl, out_wl);
			}
		}
	}
}

void
cam3ad_ocl_kernel_hdr_merge(
    const uint16_t *normal, const uint16_t *under_aligned, const uint8_t *weight0,
    const float *wb, float hdr_gain, int width, int height,
    float out_bl, float out_wl, float *output, size_t global_x, size_t global_y)
{
	if (normal == NULL || under_aligned == NULL || weight0 == NULL || wb == NULL || output == NULL ||
	    width < 2 || height < 2) {
		return;
	}
	const int w2 = width / 2;
	const int h2 = height / 2;
	const int lim_x = (global_x > 0u && (int)global_x < w2) ? (int)global_x : w2;
	const int lim_y = (global_y > 0u && (int)global_y < h2) ? (int)global_y : h2;
	const float factor = 65535.0f / (out_wl - out_bl);
	ocl_hdr_merge_ctx_t ctx = { normal, under_aligned, weight0, wb, output, width, lim_x, hdr_gain, out_bl, out_wl, factor };
	ocl_parallel_for_rows(lim_y, 128, ocl_hdr_merge_strip, &ctx);
}

/* [22/32] KnnMatchSingle (512-bit BRISK Hamming top-2 matcher, NEON vcntq_u8 accelerated on ARM64) */
void
cam3ad_ocl_kernel_knn_match_single(
    const uint8_t *query, const uint8_t *train,
    int32_t *best_train_idx, float *best_distance,
    int query_rows, int train_rows, size_t global_x)
{
	if (query == NULL || train == NULL || best_train_idx == NULL || best_distance == NULL ||
	    query_rows <= 0 || train_rows < 0) {
		return;
	}
	const int lim_q = (global_x > 0u && (int)global_x < query_rows) ? (int)global_x : query_rows;
	const float max_float = 3.40282e+38f;

	for (int qi = 0; qi < lim_q; qi++) {
		const uint8_t *qptr = query + (size_t)qi * 64u;
		float best_d1 = max_float;
		float best_d2 = max_float;
		int32_t best_i1 = -1;
		int32_t best_i2 = -1;

#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
		uint8x16_t q0 = vld1q_u8(qptr + 0);
		uint8x16_t q1 = vld1q_u8(qptr + 16);
		uint8x16_t q2 = vld1q_u8(qptr + 32);
		uint8x16_t q3 = vld1q_u8(qptr + 48);
#else
		uint64_t qw[8];
		memcpy(qw, qptr, 64u);
#endif
		for (int ti = 0; ti < train_rows; ti++) {
			const uint8_t *tptr = train + (size_t)ti * 64u;
			uint32_t dist;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
			uint8x16_t c0 = vcntq_u8(veorq_u8(q0, vld1q_u8(tptr + 0)));
			uint8x16_t c1 = vcntq_u8(veorq_u8(q1, vld1q_u8(tptr + 16)));
			uint8x16_t c2 = vcntq_u8(veorq_u8(q2, vld1q_u8(tptr + 32)));
			uint8x16_t c3 = vcntq_u8(veorq_u8(q3, vld1q_u8(tptr + 48)));
			uint8x16_t sum = vaddq_u8(vaddq_u8(c0, c1), vaddq_u8(c2, c3));
			dist = (uint32_t)vaddlvq_u8(sum);
#else
			uint64_t tw[8];
			memcpy(tw, tptr, 64u);
			dist = 0u;
			for (int k = 0; k < 8; k++) {
				dist += (uint32_t)__builtin_popcountll(qw[k] ^ tw[k]);
			}
#endif
			const float fd = (float)dist;
			if (fd < best_d1) {
				best_d2 = best_d1;
				best_i2 = best_i1;
				best_d1 = fd;
				best_i1 = ti;
			} else if (fd < best_d2) {
				best_d2 = fd;
				best_i2 = ti;
			}
		}
		best_train_idx[qi * 2 + 0] = best_i1;
		best_train_idx[qi * 2 + 1] = best_i2;
		best_distance[qi * 2 + 0] = best_d1;
		best_distance[qi * 2 + 1] = best_d2;
	}
}

/* [23/32] low_deghost_merge (parallel row strips, 0-LSB bit-exact) */
typedef struct {
	uint16_t       *ref_low;
	const uint16_t *alt_low;
	const uint8_t  *ghost_mask;
	const float    *H;
	const float    *wb;
	float           black_level, w_minus_b;
	int             width, w2, h2, lim_x;
} ocl_low_deghost_ctx_t;

static void
ocl_low_deghost_merge_strip(int y0, int y1, void *vctx)
{
	const ocl_low_deghost_ctx_t *p = (const ocl_low_deghost_ctx_t *)vctx;
	uint16_t *ref_low = p->ref_low;
	const uint16_t *alt_low = p->alt_low;
	const uint8_t *ghost_mask = p->ghost_mask;
	const float *H = p->H;
	const float *wb = p->wb;
	const float black_level = p->black_level, w_minus_b = p->w_minus_b;
	const int width = p->width, w2 = p->w2, h2 = p->h2, lim_x = p->lim_x;
	const float down_sample = 0.5f;
	const bool is_identity_h =
	    (H[0] == 1.0f && H[1] == 0.0f && H[2] == 0.0f &&
	     H[3] == 0.0f && H[4] == 1.0f && H[5] == 0.0f &&
	     H[6] == 0.0f && H[7] == 0.0f && H[8] == 1.0f);

	if (is_identity_h) {
		const float wb0 = wb[0], wb1 = wb[1], wb2 = wb[2], wb3 = wb[3];
		const float inv_wmb = 1.0f / w_minus_b;
		for (int dy = y0; dy < y1; dy++) {
			const uint8_t *gm_row = ghost_mask + (size_t)(dy >> 1) * (size_t)(width >> 2);
			uint16_t *rrow0 = ref_low + (size_t)(dy * 2)     * (size_t)width;
			uint16_t *rrow1 = ref_low + (size_t)(dy * 2 + 1) * (size_t)width;
			const uint16_t *arow0 = alt_low + (size_t)(dy * 2)     * (size_t)width;
			const uint16_t *arow1 = alt_low + (size_t)(dy * 2 + 1) * (size_t)width;
			for (int dx = 0; dx < lim_x; dx++) {
				const uint8_t gmv = gm_row[dx >> 1];
				if (gmv == 255u) continue; /* ref_low_weight == 1.0f -> 0-LSB exact no-op */
				const float ref_low_weight = (float)gmv / 255.0f;
				const float alt_w = 1.0f - ref_low_weight;
				const int x0 = dx * 2;
				const float au0 = ocl_clamp_f(65535.0f * ((float)arow0[x0]     - black_level) * inv_wmb * wb0, 1.0f, 65535.0f);
				const float au1 = ocl_clamp_f(65535.0f * ((float)arow0[x0 + 1] - black_level) * inv_wmb * wb1, 1.0f, 65535.0f);
				const float au2 = ocl_clamp_f(65535.0f * ((float)arow1[x0]     - black_level) * inv_wmb * wb2, 1.0f, 65535.0f);
				const float au3 = ocl_clamp_f(65535.0f * ((float)arow1[x0 + 1] - black_level) * inv_wmb * wb3, 1.0f, 65535.0f);
				rrow0[x0]     = (uint16_t)((float)rrow0[x0]     * ref_low_weight + au0 * alt_w);
				rrow0[x0 + 1] = (uint16_t)((float)rrow0[x0 + 1] * ref_low_weight + au1 * alt_w);
				rrow1[x0]     = (uint16_t)((float)rrow1[x0]     * ref_low_weight + au2 * alt_w);
				rrow1[x0 + 1] = (uint16_t)((float)rrow1[x0 + 1] * ref_low_weight + au3 * alt_w);
			}
		}
		return;
	}

	for (int dy = y0; dy < y1; dy++) {
		const uint8_t *gm_row = ghost_mask + (size_t)(dy / 2) * (size_t)(width / 4);
		for (int dx = 0; dx < lim_x; dx++) {
			const uint8_t gmv = gm_row[dx / 2];
			if (gmv == 255u) continue;
			const float ref_low_weight = (float)gmv / 255.0f;

			const float X0 = H[0] * (float)dx * down_sample + H[1] * (float)dy * down_sample + H[2];
			const float Y0 = H[3] * (float)dx * down_sample + H[4] * (float)dy * down_sample + H[5];
			float W = H[6] * (float)dx * down_sample + H[7] * (float)dy * down_sample + H[8];
			W = (W != 0.0f) ? (32.0f / (W * down_sample)) : 0.0f;
			const int X = (int)roundf(X0 * W);
			const int Y = (int)roundf(Y0 * W);
			int sx, sy, ax, ay;
			ocl_fixed5_split(X, &sx, &ax);
			ocl_fixed5_split(Y, &sy, &ay);

			const int x  = 2 * ((sx >= 0 && sx < w2) ? sx : ocl_extrapolate(sx, w2));
			const int x1 = 2 * (((sx + 1) >= 0 && (sx + 1) < w2) ? (sx + 1) : ocl_extrapolate(sx + 1, w2));
			const int y  = 2 * ((sy >= 0 && sy < h2) ? sy : ocl_extrapolate(sy, h2));
			const int y1_p = 2 * (((sy + 1) >= 0 && (sy + 1) < h2) ? (sy + 1) : ocl_extrapolate(sy + 1, h2));

			const float tabx  = (1.0f / 32.0f) * (float)ax;
			const float taby  = (1.0f / 32.0f) * (float)ay;
			const float tabx2 = 1.0f - tabx;
			const float taby2 = 1.0f - taby;

			const float w00 = tabx2 * taby2;
			const float w01 = tabx  * taby2;
			const float w10 = tabx2 * taby;
			const float w11 = tabx  * taby;

			const int qy[4] = { 0, 0, 1, 1 };
			const int qx[4] = { 0, 1, 0, 1 };
			for (int c = 0; c < 4; c++) {
				const int oy = qy[c], ox = qx[c];
				const float val = (float)alt_low[(y    + oy) * width + (x  + ox)] * w00 +
				                  (float)alt_low[(y    + oy) * width + (x1 + ox)] * w01 +
				                  (float)alt_low[(y1_p + oy) * width + (x  + ox)] * w10 +
				                  (float)alt_low[(y1_p + oy) * width + (x1 + ox)] * w11;
				const float au = ocl_clamp_f(65535.0f * (val - black_level) / w_minus_b * wb[c], 1.0f, 65535.0f);
				const int rpos = (dy * 2 + oy) * width + (dx * 2 + ox);
				ref_low[rpos] = (uint16_t)((float)ref_low[rpos] * ref_low_weight + au * (1.0f - ref_low_weight));
			}
		}
	}
}

void
cam3ad_ocl_kernel_low_deghost_merge(
    uint16_t *ref_low, const uint16_t *alt_low, const uint16_t *normal,
    const uint8_t *ghost_mask, const float *H, const float *wb,
    float hdr_gain, float black_level, float white_level,
    int width, int height, size_t global_x, size_t global_y)
{
	(void)normal; (void)hdr_gain;
	if (ref_low == NULL || alt_low == NULL || ghost_mask == NULL || H == NULL || wb == NULL ||
	    width < 4 || height < 4) {
		return;
	}
	const int w2 = width / 2;
	const int h2 = height / 2;
	const int lim_x = (global_x > 0u && (int)global_x < w2) ? (int)global_x : w2;
	const int lim_y = (global_y > 0u && (int)global_y < h2) ? (int)global_y : h2;
	const float w_minus_b = white_level - black_level;

	ocl_low_deghost_ctx_t ctx = {
		ref_low, alt_low, ghost_mask, H, wb,
		black_level, w_minus_b, width, w2, h2, lim_x
	};
	ocl_parallel_for_rows(lim_y, 64, ocl_low_deghost_merge_strip, &ctx);
}

/* [24/32] mean_blur_5_landscape (exact 0-LSB integer div5 + parallel strips) */
static inline uint8_t
ocl_div5_u8_exact(uint32_t s)
{
	/* Exact across all s in [0, 1275]: s*0.2 never hits .5 tie, so ((s+2)*52429)>>18 == lrintf(s*0.2f). */
	return (uint8_t)(((s + 2u) * 52429u) >> 18);
}

typedef struct {
	const uint8_t *input;
	uint8_t       *output;
	int            width, height, lim_x;
} ocl_mean_blur_ctx_t;

static void
ocl_mean_blur_5_land_strip(int y0, int y1, void *vctx)
{
	const ocl_mean_blur_ctx_t *p = (const ocl_mean_blur_ctx_t *)vctx;
	const uint8_t *input = p->input;
	uint8_t *output = p->output;
	const int width = p->width, lim_x = p->lim_x;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	/* Exact div5 across all s in [0..1275]: sqdmulh((s+2), 6554) == ((s+2)*13108)>>16 == lrintf(s*0.2f) */
	const uint16x8_t v_two  = vdupq_n_u16(2u);
	const int16x8_t  v_div5 = vdupq_n_s16(6554);
#endif

	for (int dy = y0; dy < y1; dy++) {
		const uint8_t *in_row = input + (size_t)dy * (size_t)width;
		uint8_t *out_row = output + (size_t)dy * (size_t)width;
		for (int dx = 0; dx < lim_x; dx++) {
			const int tx = ocl_min_i(dx * 12, width - 16);
			const uint8_t *d = in_row + tx;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
			const uint8x16_t v0 = vld1q_u8(d);
			const uint8x16_t v1 = vextq_u8(v0, v0, 1);
			const uint8x16_t v2 = vextq_u8(v0, v0, 2);
			const uint8x16_t v3 = vextq_u8(v0, v0, 3);
			const uint8x16_t v4 = vextq_u8(v0, v0, 4);
			uint16x8_t slo = vaddl_u8(vget_low_u8(v0), vget_low_u8(v1));
			slo = vaddw_u8(slo, vget_low_u8(v2));
			slo = vaddw_u8(slo, vget_low_u8(v3));
			slo = vaddw_u8(slo, vget_low_u8(v4));
			slo = vaddq_u16(slo, v_two);
			uint8x8_t qlo = vmovn_u16(vreinterpretq_u16_s16(vqdmulhq_s16(vreinterpretq_s16_u16(slo), v_div5)));

			uint16x8_t shi = vaddl_u8(vget_high_u8(v0), vget_high_u8(v1));
			shi = vaddw_u8(shi, vget_high_u8(v2));
			shi = vaddw_u8(shi, vget_high_u8(v3));
			shi = vaddw_u8(shi, vget_high_u8(v4));
			shi = vaddq_u16(shi, v_two);
			uint8x8_t qhi = vmovn_u16(vreinterpretq_u16_s16(vqdmulhq_s16(vreinterpretq_s16_u16(shi), v_div5)));

			vst1_u8(out_row + tx + 2, qlo);
			uint32_t tail4 = vget_lane_u32(vreinterpret_u32_u8(qhi), 0);
			memcpy(out_row + tx + 10, &tail4, 4u);
#else
			uint32_t s = (uint32_t)d[0] + (uint32_t)d[1] + (uint32_t)d[2] + (uint32_t)d[3] + (uint32_t)d[4];
			out_row[tx + 2] = ocl_div5_u8_exact(s);
			for (int k = 1; k < 12; k++) {
				s = s - (uint32_t)d[k - 1] + (uint32_t)d[k + 4];
				out_row[tx + 2 + k] = ocl_div5_u8_exact(s);
			}
#endif
			if (tx == 0) {
				out_row[0] = ocl_div5_u8_exact((uint32_t)d[0] + ((uint32_t)d[1] + (uint32_t)d[2]) * 2u);
				out_row[1] = ocl_div5_u8_exact((uint32_t)d[0] + (uint32_t)d[1] * 2u + (uint32_t)d[2] + (uint32_t)d[3]);
			}
			if (tx == width - 16) {
				out_row[tx + 15] = ocl_div5_u8_exact((uint32_t)d[15] + ((uint32_t)d[14] + (uint32_t)d[13]) * 2u);
				out_row[tx + 14] = ocl_div5_u8_exact((uint32_t)d[15] + (uint32_t)d[14] * 2u + (uint32_t)d[13] + (uint32_t)d[12]);
			}
		}
	}
}

void
cam3ad_ocl_kernel_mean_blur_5_landscape(
    const uint8_t *input, int width, int height, int vec12_width,
    uint8_t *output, size_t global_x, size_t global_y)
{
	if (input == NULL || output == NULL || width < 16 || height <= 0 || vec12_width <= 0) return;
	const int lim_x = (global_x > 0u && (int)global_x < vec12_width) ? (int)global_x : vec12_width;
	const int lim_y = (global_y > 0u && (int)global_y < height) ? (int)global_y : height;
	ocl_mean_blur_ctx_t ctx = { input, output, width, height, lim_x };
	ocl_parallel_for_rows(lim_y, 128, ocl_mean_blur_5_land_strip, &ctx);
}

/* [25/32] mean_blur_5_portrait (exact 0-LSB integer div5 + ARM64 NEON + parallel strips) */
static void
ocl_mean_blur_5_port_strip(int y0, int y1, void *vctx)
{
	const ocl_mean_blur_ctx_t *p = (const ocl_mean_blur_ctx_t *)vctx;
	const uint8_t *input = p->input;
	uint8_t *output = p->output;
	const int width = p->width, height = p->height, lim_x = p->lim_x;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	const uint16x8_t v_two  = vdupq_n_u16(2u);
	const int16x8_t  v_div5 = vdupq_n_s16(6554);
#endif

	for (int dy = y0; dy < y1; dy++) {
		const uint8_t *r_2 = input + (size_t)ocl_clamp_i(dy - 2, 0, height - 1) * (size_t)width;
		const uint8_t *r_1 = input + (size_t)ocl_clamp_i(dy - 1, 0, height - 1) * (size_t)width;
		const uint8_t *r0  = input + (size_t)dy * (size_t)width;
		const uint8_t *r1  = input + (size_t)ocl_clamp_i(dy + 1, 0, height - 1) * (size_t)width;
		const uint8_t *r2  = input + (size_t)ocl_clamp_i(dy + 2, 0, height - 1) * (size_t)width;
		uint8_t *out_row = output + (size_t)dy * (size_t)width;
		for (int dx = 0; dx < lim_x; dx++) {
			const int tx = ocl_min_i(dx * 16, width - 16);
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
			const uint8x16_t vm2 = vld1q_u8(r_2 + tx);
			const uint8x16_t vm1 = vld1q_u8(r_1 + tx);
			const uint8x16_t v0  = vld1q_u8(r0  + tx);
			const uint8x16_t vp1 = vld1q_u8(r1  + tx);
			const uint8x16_t vp2 = vld1q_u8(r2  + tx);
			uint16x8_t slo = vaddl_u8(vget_low_u8(vm2), vget_low_u8(vp2));
			slo = vaddw_u8(slo, vget_low_u8(vm1));
			slo = vaddw_u8(slo, vget_low_u8(vp1));
			slo = vaddw_u8(slo, vget_low_u8(v0));
			slo = vaddq_u16(slo, v_two);
			uint8x8_t qlo = vmovn_u16(vreinterpretq_u16_s16(vqdmulhq_s16(vreinterpretq_s16_u16(slo), v_div5)));

			uint16x8_t shi = vaddl_u8(vget_high_u8(vm2), vget_high_u8(vp2));
			shi = vaddw_u8(shi, vget_high_u8(vm1));
			shi = vaddw_u8(shi, vget_high_u8(vp1));
			shi = vaddw_u8(shi, vget_high_u8(v0));
			shi = vaddq_u16(shi, v_two);
			uint8x8_t qhi = vmovn_u16(vreinterpretq_u16_s16(vqdmulhq_s16(vreinterpretq_s16_u16(shi), v_div5)));

			vst1q_u8(out_row + tx, vcombine_u8(qlo, qhi));
#else
			for (int k = 0; k < 16; k++) {
				uint32_t s = (uint32_t)r_2[tx + k] + (uint32_t)r2[tx + k] +
				             (uint32_t)r_1[tx + k] + (uint32_t)r1[tx + k] + (uint32_t)r0[tx + k];
				out_row[tx + k] = ocl_div5_u8_exact(s);
			}
#endif
		}
	}
}

void
cam3ad_ocl_kernel_mean_blur_5_portrait(
    const uint8_t *input, int width, int height, int vec16_width,
    uint8_t *output, size_t global_x, size_t global_y)
{
	if (input == NULL || output == NULL || width < 16 || height <= 0 || vec16_width <= 0) return;
	const int lim_x = (global_x > 0u && (int)global_x < vec16_width) ? (int)global_x : vec16_width;
	const int lim_y = (global_y > 0u && (int)global_y < height) ? (int)global_y : height;
	ocl_mean_blur_ctx_t ctx = { input, output, width, height, lim_x };
	ocl_parallel_for_rows(lim_y, 128, ocl_mean_blur_5_port_strip, &ctx);
}

/* Shared Laplacian pyramid upsample & exposure-fusion helper for merge_laplace & merge_laplace_u16 */
typedef struct {
	const float    *merged_pre;
	const float    *pyr_pre;
	const float    *pyr_cur_f32;
	const uint16_t *pyr_cur_u16;
	float          *merged_out;
	int             pre_width, pre_height, cur_width, lim_x;
	float           weight_centralize;
} ocl_merge_lap_ctx_t;

static inline float
ocl_merge_laplace_finish_px(const float cur[4], const float pyr_up[4], float merged_up,
                            float wc_k, bool has_central_gate)
{
	if (has_central_gate && cur[2] < 56100.0f) {
		return merged_up + (cur[2] - pyr_up[2]);
	}
	const float d0 = cur[0] * REC_MAX_F - 0.5f;
	const float d1 = cur[1] * REC_MAX_F - 0.5f;
	const float d2 = cur[2] * REC_MAX_F - 0.5f;
	const float d3 = cur[3] * REC_MAX_F - 0.5f;
	const float w0 = ocl_fast_neg_exp(wc_k * (d0 * d0));
	const float w1 = ocl_fast_neg_exp(wc_k * (d1 * d1));
	const float w2 = ocl_fast_neg_exp(wc_k * (d2 * d2));
	const float w3 = ocl_fast_neg_exp(wc_k * (d3 * d3));
	const float sum_w = (w0 + w1) + (w2 + w3);
	const float sum_wd = ((cur[0] - pyr_up[0]) * w0 + (cur[1] - pyr_up[1]) * w1)
	                   + ((cur[2] - pyr_up[2]) * w2 + (cur[3] - pyr_up[3]) * w3);
	return merged_up + sum_wd * (1.0f / sum_w);
}

#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
static inline float
ocl_merge_laplace_finish_neon(float32x4_t v_cur, float32x4_t v_pu, float merged_up,
                              float32x4_t v_wck, float32x4_t v_rec, float32x4_t v_half,
                              bool has_central_gate)
{
	if (has_central_gate && vgetq_lane_f32(v_cur, 2) < 56100.0f) {
		return merged_up + (vgetq_lane_f32(v_cur, 2) - vgetq_lane_f32(v_pu, 2));
	}
	const float32x4_t vd = vsubq_f32(vmulq_f32(v_cur, v_rec), v_half);
	const float32x4_t vu = vmulq_f32(v_wck, vmulq_f32(vd, vd));
	float u4[4], w4[4];
	vst1q_f32(u4, vu);
	w4[0] = ocl_fast_neg_exp(u4[0]);
	w4[1] = ocl_fast_neg_exp(u4[1]);
	w4[2] = ocl_fast_neg_exp(u4[2]);
	w4[3] = ocl_fast_neg_exp(u4[3]);
	const float32x4_t vw = vld1q_f32(w4);
	const float sum_w = vaddvq_f32(vw);
	const float sum_wd = vaddvq_f32(vmulq_f32(vsubq_f32(v_cur, v_pu), vw));
	return merged_up + sum_wd * (1.0f / sum_w);
}
#endif

static void
ocl_merge_laplace_f32_strip(int y0, int y1, void *vctx)
{
	const ocl_merge_lap_ctx_t *p = (const ocl_merge_lap_ctx_t *)vctx;
	const float *merged_pre = p->merged_pre;
	const float *pyr_pre = p->pyr_pre;
	const float *pyr_cur_f32 = p->pyr_cur_f32;
	float *merged_out = p->merged_out;
	const int pre_width = p->pre_width, pre_height = p->pre_height;
	const int cur_width = p->cur_width, lim_x = p->lim_x;
	const float wc_k = p->weight_centralize * 12.5f;
	const bool has_cg = (p->weight_centralize > 1.01f);
	const int xh_end = (pre_width - 1 < (lim_x - 1) / 2) ? (pre_width - 1) : ((lim_x - 1) / 2);

#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	const float32x4_t v_4    = vdupq_n_f32(4.0f);
	const float32x4_t v_6    = vdupq_n_f32(6.0f);
	const float32x4_t v_64th = vdupq_n_f32(0.015625f);
	const float32x4_t v_16th = vdupq_n_f32(0.0625f);
	const float32x4_t v_wck  = vdupq_n_f32(wc_k);
	const float32x4_t v_rec  = vdupq_n_f32(REC_MAX_F);
	const float32x4_t v_half = vdupq_n_f32(0.5f);
#endif

	for (int y = y0; y < y1; y++) {
		const int y_odd = y & 1;
		const size_t row_pos = (size_t)y * (size_t)cur_width;
		const float *mp0, *mp1, *mp2 = NULL;
		const float *pp0, *pp1, *pp2 = NULL;
		if (!y_odd) {
			const int ry0 = ocl_extrapolate(y / 2 - 1, pre_height);
			const int ry1 = ocl_extrapolate(y / 2,     pre_height);
			const int ry2 = ocl_extrapolate(y / 2 + 1, pre_height);
			mp0 = merged_pre + (size_t)ry0 * (size_t)pre_width;
			mp1 = merged_pre + (size_t)ry1 * (size_t)pre_width;
			mp2 = merged_pre + (size_t)ry2 * (size_t)pre_width;
			pp0 = pyr_pre    + (size_t)ry0 * (size_t)pre_width * 4u;
			pp1 = pyr_pre    + (size_t)ry1 * (size_t)pre_width * 4u;
			pp2 = pyr_pre    + (size_t)ry2 * (size_t)pre_width * 4u;
		} else {
			const int ry0 = ocl_extrapolate((y - 1) / 2, pre_height);
			const int ry1 = ocl_extrapolate((y + 1) / 2, pre_height);
			mp0 = merged_pre + (size_t)ry0 * (size_t)pre_width;
			mp1 = merged_pre + (size_t)ry1 * (size_t)pre_width;
			pp0 = pyr_pre    + (size_t)ry0 * (size_t)pre_width * 4u;
			pp1 = pyr_pre    + (size_t)ry1 * (size_t)pre_width * 4u;
		}

#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
		#define OCL_MLAP_VBLEND_N(col, vp_out, vm_out) do { \
			const size_t _c4 = (size_t)(col) * 4u; \
			if (!y_odd) { \
				(vp_out) = vaddq_f32(vaddq_f32(vld1q_f32(pp0 + _c4), vld1q_f32(pp2 + _c4)), \
				                     vmulq_f32(vld1q_f32(pp1 + _c4), v_6)); \
				(vm_out) = mp0[(col)] + mp2[(col)] + mp1[(col)] * 6.0f; \
			} else { \
				(vp_out) = vmulq_f32(vaddq_f32(vld1q_f32(pp0 + _c4), vld1q_f32(pp1 + _c4)), v_4); \
				(vm_out) = (mp0[(col)] + mp1[(col)]) * 4.0f; \
			} \
		} while (0)

		int x_done = 0;
		if (xh_end >= 2 && pre_width >= 3) {
			float32x4_t vp_m1, vp_0, vp_1;
			float vm_m1, vm_0, vm_1;
			OCL_MLAP_VBLEND_N(ocl_extrapolate(-1, pre_width), vp_m1, vm_m1);
			OCL_MLAP_VBLEND_N(0, vp_0, vm_0);
			OCL_MLAP_VBLEND_N(1, vp_1, vm_1);
			{
				const float32x4_t pu = vmulq_f32(vaddq_f32(vaddq_f32(vp_m1, vp_1), vmulq_f32(vp_0, v_6)), v_64th);
				const float mu = (vm_m1 + vm_1 + vm_0 * 6.0f) * 0.015625f;
				merged_out[row_pos] = ocl_merge_laplace_finish_neon(
				    vld1q_f32(pyr_cur_f32 + row_pos * 4u), pu, mu, v_wck, v_rec, v_half, has_cg);
			}
			{
				const float32x4_t pu = vmulq_f32(vaddq_f32(vp_0, vp_1), v_16th);
				const float mu = (vm_0 + vm_1) * 0.0625f;
				merged_out[row_pos + 1u] = ocl_merge_laplace_finish_neon(
				    vld1q_f32(pyr_cur_f32 + (row_pos + 1u) * 4u), pu, mu, v_wck, v_rec, v_half, has_cg);
			}
			float32x4_t vp_prev = vp_0, vp_cur = vp_1;
			float vm_prev = vm_0, vm_cur = vm_1;
			for (int xh = 1; xh < xh_end; xh++) {
				float32x4_t vp_next;
				float vm_next;
				OCL_MLAP_VBLEND_N(xh + 1, vp_next, vm_next);
				const size_t pos_e = row_pos + (size_t)(xh * 2);
				const float32x4_t pu_e = vmulq_f32(vaddq_f32(vaddq_f32(vp_prev, vp_next), vmulq_f32(vp_cur, v_6)), v_64th);
				const float mu_e = (vm_prev + vm_next + vm_cur * 6.0f) * 0.015625f;
				merged_out[pos_e] = ocl_merge_laplace_finish_neon(
				    vld1q_f32(pyr_cur_f32 + pos_e * 4u), pu_e, mu_e, v_wck, v_rec, v_half, has_cg);

				const float32x4_t pu_o = vmulq_f32(vaddq_f32(vp_cur, vp_next), v_16th);
				const float mu_o = (vm_cur + vm_next) * 0.0625f;
				merged_out[pos_e + 1u] = ocl_merge_laplace_finish_neon(
				    vld1q_f32(pyr_cur_f32 + (pos_e + 1u) * 4u), pu_o, mu_o, v_wck, v_rec, v_half, has_cg);

				vp_prev = vp_cur; vp_cur = vp_next;
				vm_prev = vm_cur; vm_cur = vm_next;
			}
			x_done = xh_end * 2;
		}
		for (int x = x_done; x < lim_x; x++) {
			float32x4_t pu;
			float mu;
			if ((x & 1) == 0) {
				const int xh = x >> 1;
				float32x4_t va, vb, vc;
				float ma, mb, mc;
				OCL_MLAP_VBLEND_N(ocl_extrapolate(xh - 1, pre_width), va, ma);
				OCL_MLAP_VBLEND_N(ocl_min_i(xh, pre_width - 1),       vb, mb);
				OCL_MLAP_VBLEND_N(ocl_extrapolate(xh + 1, pre_width), vc, mc);
				pu = vmulq_f32(vaddq_f32(vaddq_f32(va, vc), vmulq_f32(vb, v_6)), v_64th);
				mu = (ma + mc + mb * 6.0f) * 0.015625f;
			} else {
				const int xh = (x - 1) >> 1;
				float32x4_t va, vb;
				float ma, mb;
				OCL_MLAP_VBLEND_N(ocl_extrapolate(xh,     pre_width), va, ma);
				OCL_MLAP_VBLEND_N(ocl_extrapolate(xh + 1, pre_width), vb, mb);
				pu = vmulq_f32(vaddq_f32(va, vb), v_16th);
				mu = (ma + mb) * 0.0625f;
			}
			const size_t pos = row_pos + (size_t)x;
			merged_out[pos] = ocl_merge_laplace_finish_neon(
			    vld1q_f32(pyr_cur_f32 + pos * 4u), pu, mu, v_wck, v_rec, v_half, has_cg);
		}
		#undef OCL_MLAP_VBLEND_N
#else
		#define OCL_MLAP_VBLEND(col, vp_out, vm_out) do { \
			const size_t _c4 = (size_t)(col) * 4u; \
			if (!y_odd) { \
				(vp_out)[0] = pp0[_c4 + 0] + pp2[_c4 + 0] + pp1[_c4 + 0] * 6.0f; \
				(vp_out)[1] = pp0[_c4 + 1] + pp2[_c4 + 1] + pp1[_c4 + 1] * 6.0f; \
				(vp_out)[2] = pp0[_c4 + 2] + pp2[_c4 + 2] + pp1[_c4 + 2] * 6.0f; \
				(vp_out)[3] = pp0[_c4 + 3] + pp2[_c4 + 3] + pp1[_c4 + 3] * 6.0f; \
				(vm_out)    = mp0[(col)]   + mp2[(col)]   + mp1[(col)]   * 6.0f; \
			} else { \
				(vp_out)[0] = (pp0[_c4 + 0] + pp1[_c4 + 0]) * 4.0f; \
				(vp_out)[1] = (pp0[_c4 + 1] + pp1[_c4 + 1]) * 4.0f; \
				(vp_out)[2] = (pp0[_c4 + 2] + pp1[_c4 + 2]) * 4.0f; \
				(vp_out)[3] = (pp0[_c4 + 3] + pp1[_c4 + 3]) * 4.0f; \
				(vm_out)    = (mp0[(col)]   + mp1[(col)])   * 4.0f; \
			} \
		} while (0)

		int x_done = 0;
		if (xh_end >= 2 && pre_width >= 3) {
			float vp_m1[4], vp_0[4], vp_1[4], vm_m1, vm_0, vm_1;
			OCL_MLAP_VBLEND(ocl_extrapolate(-1, pre_width), vp_m1, vm_m1);
			OCL_MLAP_VBLEND(0, vp_0, vm_0);
			OCL_MLAP_VBLEND(1, vp_1, vm_1);
			{
				float pu[4];
				for (int c = 0; c < 4; c++) pu[c] = (vp_m1[c] + vp_1[c] + vp_0[c] * 6.0f) * 0.015625f;
				float mu = (vm_m1 + vm_1 + vm_0 * 6.0f) * 0.015625f;
				merged_out[row_pos] = ocl_merge_laplace_finish_px(pyr_cur_f32 + row_pos * 4u, pu, mu, wc_k, has_cg);
			}
			{
				float pu[4];
				for (int c = 0; c < 4; c++) pu[c] = (vp_0[c] + vp_1[c]) * 0.0625f;
				float mu = (vm_0 + vm_1) * 0.0625f;
				merged_out[row_pos + 1u] = ocl_merge_laplace_finish_px(pyr_cur_f32 + (row_pos + 1u) * 4u, pu, mu, wc_k, has_cg);
			}
			float vp_prev[4] = { vp_0[0], vp_0[1], vp_0[2], vp_0[3] };
			float vm_prev    = vm_0;
			float vp_cur[4]  = { vp_1[0], vp_1[1], vp_1[2], vp_1[3] };
			float vm_cur     = vm_1;
			for (int xh = 1; xh < xh_end; xh++) {
				float vp_next[4], vm_next;
				OCL_MLAP_VBLEND(xh + 1, vp_next, vm_next);
				const size_t pos_e = row_pos + (size_t)(xh * 2);
				float pu[4];
				for (int c = 0; c < 4; c++) pu[c] = (vp_prev[c] + vp_next[c] + vp_cur[c] * 6.0f) * 0.015625f;
				float mu_e = (vm_prev + vm_next + vm_cur * 6.0f) * 0.015625f;
				merged_out[pos_e] = ocl_merge_laplace_finish_px(pyr_cur_f32 + pos_e * 4u, pu, mu_e, wc_k, has_cg);

				for (int c = 0; c < 4; c++) pu[c] = (vp_cur[c] + vp_next[c]) * 0.0625f;
				float mu_o = (vm_cur + vm_next) * 0.0625f;
				merged_out[pos_e + 1u] = ocl_merge_laplace_finish_px(pyr_cur_f32 + (pos_e + 1u) * 4u, pu, mu_o, wc_k, has_cg);

				for (int c = 0; c < 4; c++) { vp_prev[c] = vp_cur[c]; vp_cur[c] = vp_next[c]; }
				vm_prev = vm_cur;
				vm_cur  = vm_next;
			}
			x_done = xh_end * 2;
		}
		for (int x = x_done; x < lim_x; x++) {
			float pu[4], mu;
			if ((x & 1) == 0) {
				const int xh = x >> 1;
				float va[4], vb[4], vc[4], ma, mb, mc;
				OCL_MLAP_VBLEND(ocl_extrapolate(xh - 1, pre_width), va, ma);
				OCL_MLAP_VBLEND(ocl_min_i(xh, pre_width - 1),       vb, mb);
				OCL_MLAP_VBLEND(ocl_extrapolate(xh + 1, pre_width), vc, mc);
				for (int c = 0; c < 4; c++) pu[c] = (va[c] + vc[c] + vb[c] * 6.0f) * 0.015625f;
				mu = (ma + mc + mb * 6.0f) * 0.015625f;
			} else {
				const int xh = (x - 1) >> 1;
				float va[4], vb[4], ma, mb;
				OCL_MLAP_VBLEND(ocl_extrapolate(xh,     pre_width), va, ma);
				OCL_MLAP_VBLEND(ocl_extrapolate(xh + 1, pre_width), vb, mb);
				for (int c = 0; c < 4; c++) pu[c] = (va[c] + vb[c]) * 0.0625f;
				mu = (ma + mb) * 0.0625f;
			}
			const size_t pos = row_pos + (size_t)x;
			merged_out[pos] = ocl_merge_laplace_finish_px(pyr_cur_f32 + pos * 4u, pu, mu, wc_k, has_cg);
		}
		#undef OCL_MLAP_VBLEND
#endif
	}
}

static void
ocl_merge_laplace_u16_strip(int y0, int y1, void *vctx)
{
	const ocl_merge_lap_ctx_t *p = (const ocl_merge_lap_ctx_t *)vctx;
	const float *merged_pre = p->merged_pre;
	const float *pyr_pre = p->pyr_pre;
	const uint16_t *pyr_cur_u16 = p->pyr_cur_u16;
	float *merged_out = p->merged_out;
	const int pre_width = p->pre_width, pre_height = p->pre_height;
	const int cur_width = p->cur_width, lim_x = p->lim_x;
	const float wc_k = p->weight_centralize * 12.5f;
	const bool has_cg = (p->weight_centralize > 1.01f);
	const int xh_end = (pre_width - 1 < (lim_x - 1) / 2) ? (pre_width - 1) : ((lim_x - 1) / 2);

#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	const float32x4_t v_4    = vdupq_n_f32(4.0f);
	const float32x4_t v_6    = vdupq_n_f32(6.0f);
	const float32x4_t v_64th = vdupq_n_f32(0.015625f);
	const float32x4_t v_16th = vdupq_n_f32(0.0625f);
	const float32x4_t v_wck  = vdupq_n_f32(wc_k);
	const float32x4_t v_rec  = vdupq_n_f32(REC_MAX_F);
	const float32x4_t v_half = vdupq_n_f32(0.5f);
#endif

	for (int y = y0; y < y1; y++) {
		const int y_odd = y & 1;
		const size_t row_pos = (size_t)y * (size_t)cur_width;
		const float *mp0, *mp1, *mp2 = NULL;
		const float *pp0, *pp1, *pp2 = NULL;
		if (!y_odd) {
			const int ry0 = ocl_extrapolate(y / 2 - 1, pre_height);
			const int ry1 = ocl_extrapolate(y / 2,     pre_height);
			const int ry2 = ocl_extrapolate(y / 2 + 1, pre_height);
			mp0 = merged_pre + (size_t)ry0 * (size_t)pre_width;
			mp1 = merged_pre + (size_t)ry1 * (size_t)pre_width;
			mp2 = merged_pre + (size_t)ry2 * (size_t)pre_width;
			pp0 = pyr_pre    + (size_t)ry0 * (size_t)pre_width * 4u;
			pp1 = pyr_pre    + (size_t)ry1 * (size_t)pre_width * 4u;
			pp2 = pyr_pre    + (size_t)ry2 * (size_t)pre_width * 4u;
		} else {
			const int ry0 = ocl_extrapolate((y - 1) / 2, pre_height);
			const int ry1 = ocl_extrapolate((y + 1) / 2, pre_height);
			mp0 = merged_pre + (size_t)ry0 * (size_t)pre_width;
			mp1 = merged_pre + (size_t)ry1 * (size_t)pre_width;
			pp0 = pyr_pre    + (size_t)ry0 * (size_t)pre_width * 4u;
			pp1 = pyr_pre    + (size_t)ry1 * (size_t)pre_width * 4u;
		}

#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
		#define OCL_MLAP_VBLEND_U(col, vp_out, vm_out) do { \
			const size_t _c4 = (size_t)(col) * 4u; \
			if (!y_odd) { \
				(vp_out) = vaddq_f32(vaddq_f32(vld1q_f32(pp0 + _c4), vld1q_f32(pp2 + _c4)), \
				                     vmulq_f32(vld1q_f32(pp1 + _c4), v_6)); \
				(vm_out) = mp0[(col)] + mp2[(col)] + mp1[(col)] * 6.0f; \
			} else { \
				(vp_out) = vmulq_f32(vaddq_f32(vld1q_f32(pp0 + _c4), vld1q_f32(pp1 + _c4)), v_4); \
				(vm_out) = (mp0[(col)] + mp1[(col)]) * 4.0f; \
			} \
		} while (0)

		int x_done = 0;
		if (xh_end >= 2 && pre_width >= 3) {
			float32x4_t vp_m1, vp_0, vp_1;
			float vm_m1, vm_0, vm_1;
			OCL_MLAP_VBLEND_U(ocl_extrapolate(-1, pre_width), vp_m1, vm_m1);
			OCL_MLAP_VBLEND_U(0, vp_0, vm_0);
			OCL_MLAP_VBLEND_U(1, vp_1, vm_1);
			{
				const float32x4_t pu = vmulq_f32(vaddq_f32(vaddq_f32(vp_m1, vp_1), vmulq_f32(vp_0, v_6)), v_64th);
				const float mu = (vm_m1 + vm_1 + vm_0 * 6.0f) * 0.015625f;
				const float32x4_t vc = vcvtq_f32_u32(vmovl_u16(vld1_u16(pyr_cur_u16 + row_pos * 4u)));
				merged_out[row_pos] = ocl_merge_laplace_finish_neon(vc, pu, mu, v_wck, v_rec, v_half, has_cg);
			}
			{
				const float32x4_t pu = vmulq_f32(vaddq_f32(vp_0, vp_1), v_16th);
				const float mu = (vm_0 + vm_1) * 0.0625f;
				const float32x4_t vc = vcvtq_f32_u32(vmovl_u16(vld1_u16(pyr_cur_u16 + (row_pos + 1u) * 4u)));
				merged_out[row_pos + 1u] = ocl_merge_laplace_finish_neon(vc, pu, mu, v_wck, v_rec, v_half, has_cg);
			}
			float32x4_t vp_prev = vp_0, vp_cur = vp_1;
			float vm_prev = vm_0, vm_cur = vm_1;
			for (int xh = 1; xh < xh_end; xh++) {
				float32x4_t vp_next;
				float vm_next;
				OCL_MLAP_VBLEND_U(xh + 1, vp_next, vm_next);
				const size_t pos_e = row_pos + (size_t)(xh * 2);
				const uint16x8_t v2 = vld1q_u16(pyr_cur_u16 + pos_e * 4u);
				const float32x4_t pu_e = vmulq_f32(vaddq_f32(vaddq_f32(vp_prev, vp_next), vmulq_f32(vp_cur, v_6)), v_64th);
				const float mu_e = (vm_prev + vm_next + vm_cur * 6.0f) * 0.015625f;
				merged_out[pos_e] = ocl_merge_laplace_finish_neon(
				    vcvtq_f32_u32(vmovl_u16(vget_low_u16(v2))), pu_e, mu_e, v_wck, v_rec, v_half, has_cg);

				const float32x4_t pu_o = vmulq_f32(vaddq_f32(vp_cur, vp_next), v_16th);
				const float mu_o = (vm_cur + vm_next) * 0.0625f;
				merged_out[pos_e + 1u] = ocl_merge_laplace_finish_neon(
				    vcvtq_f32_u32(vmovl_u16(vget_high_u16(v2))), pu_o, mu_o, v_wck, v_rec, v_half, has_cg);

				vp_prev = vp_cur; vp_cur = vp_next;
				vm_prev = vm_cur; vm_cur = vm_next;
			}
			x_done = xh_end * 2;
		}
		for (int x = x_done; x < lim_x; x++) {
			float32x4_t pu;
			float mu;
			if ((x & 1) == 0) {
				const int xh = x >> 1;
				float32x4_t va, vb, vc;
				float ma, mb, mc;
				OCL_MLAP_VBLEND_U(ocl_extrapolate(xh - 1, pre_width), va, ma);
				OCL_MLAP_VBLEND_U(ocl_min_i(xh, pre_width - 1),       vb, mb);
				OCL_MLAP_VBLEND_U(ocl_extrapolate(xh + 1, pre_width), vc, mc);
				pu = vmulq_f32(vaddq_f32(vaddq_f32(va, vc), vmulq_f32(vb, v_6)), v_64th);
				mu = (ma + mc + mb * 6.0f) * 0.015625f;
			} else {
				const int xh = (x - 1) >> 1;
				float32x4_t va, vb;
				float ma, mb;
				OCL_MLAP_VBLEND_U(ocl_extrapolate(xh,     pre_width), va, ma);
				OCL_MLAP_VBLEND_U(ocl_extrapolate(xh + 1, pre_width), vb, mb);
				pu = vmulq_f32(vaddq_f32(va, vb), v_16th);
				mu = (ma + mb) * 0.0625f;
			}
			const size_t pos = row_pos + (size_t)x;
			const float32x4_t vc = vcvtq_f32_u32(vmovl_u16(vld1_u16(pyr_cur_u16 + pos * 4u)));
			merged_out[pos] = ocl_merge_laplace_finish_neon(vc, pu, mu, v_wck, v_rec, v_half, has_cg);
		}
		#undef OCL_MLAP_VBLEND_U
#else
		#define OCL_MLAP_VBLEND(col, vp_out, vm_out) do { \
			const size_t _c4 = (size_t)(col) * 4u; \
			if (!y_odd) { \
				(vp_out)[0] = pp0[_c4 + 0] + pp2[_c4 + 0] + pp1[_c4 + 0] * 6.0f; \
				(vp_out)[1] = pp0[_c4 + 1] + pp2[_c4 + 1] + pp1[_c4 + 1] * 6.0f; \
				(vp_out)[2] = pp0[_c4 + 2] + pp2[_c4 + 2] + pp1[_c4 + 2] * 6.0f; \
				(vp_out)[3] = pp0[_c4 + 3] + pp2[_c4 + 3] + pp1[_c4 + 3] * 6.0f; \
				(vm_out)    = mp0[(col)]   + mp2[(col)]   + mp1[(col)]   * 6.0f; \
			} else { \
				(vp_out)[0] = (pp0[_c4 + 0] + pp1[_c4 + 0]) * 4.0f; \
				(vp_out)[1] = (pp0[_c4 + 1] + pp1[_c4 + 1]) * 4.0f; \
				(vp_out)[2] = (pp0[_c4 + 2] + pp1[_c4 + 2]) * 4.0f; \
				(vp_out)[3] = (pp0[_c4 + 3] + pp1[_c4 + 3]) * 4.0f; \
				(vm_out)    = (mp0[(col)]   + mp1[(col)])   * 4.0f; \
			} \
		} while (0)

		int x_done = 0;
		if (xh_end >= 2 && pre_width >= 3) {
			float vp_m1[4], vp_0[4], vp_1[4], vm_m1, vm_0, vm_1;
			OCL_MLAP_VBLEND(ocl_extrapolate(-1, pre_width), vp_m1, vm_m1);
			OCL_MLAP_VBLEND(0, vp_0, vm_0);
			OCL_MLAP_VBLEND(1, vp_1, vm_1);
			{
				const uint16_t *cp = pyr_cur_u16 + row_pos * 4u;
				const float cur[4] = { (float)cp[0], (float)cp[1], (float)cp[2], (float)cp[3] };
				float pu[4];
				for (int c = 0; c < 4; c++) pu[c] = (vp_m1[c] + vp_1[c] + vp_0[c] * 6.0f) * 0.015625f;
				float mu = (vm_m1 + vm_1 + vm_0 * 6.0f) * 0.015625f;
				merged_out[row_pos] = ocl_merge_laplace_finish_px(cur, pu, mu, wc_k, has_cg);
			}
			{
				const uint16_t *cp = pyr_cur_u16 + (row_pos + 1u) * 4u;
				const float cur[4] = { (float)cp[0], (float)cp[1], (float)cp[2], (float)cp[3] };
				float pu[4];
				for (int c = 0; c < 4; c++) pu[c] = (vp_0[c] + vp_1[c]) * 0.0625f;
				float mu = (vm_0 + vm_1) * 0.0625f;
				merged_out[row_pos + 1u] = ocl_merge_laplace_finish_px(cur, pu, mu, wc_k, has_cg);
			}
			float vp_prev[4] = { vp_0[0], vp_0[1], vp_0[2], vp_0[3] };
			float vm_prev    = vm_0;
			float vp_cur[4]  = { vp_1[0], vp_1[1], vp_1[2], vp_1[3] };
			float vm_cur     = vm_1;
			for (int xh = 1; xh < xh_end; xh++) {
				float vp_next[4], vm_next;
				OCL_MLAP_VBLEND(xh + 1, vp_next, vm_next);
				const size_t pos_e = row_pos + (size_t)(xh * 2);
				const uint16_t *cp = pyr_cur_u16 + pos_e * 4u;
				const float cur_e[4] = { (float)cp[0], (float)cp[1], (float)cp[2], (float)cp[3] };
				const float cur_o[4] = { (float)cp[4], (float)cp[5], (float)cp[6], (float)cp[7] };
				float pu[4];
				for (int c = 0; c < 4; c++) pu[c] = (vp_prev[c] + vp_next[c] + vp_cur[c] * 6.0f) * 0.015625f;
				float mu_e = (vm_prev + vm_next + vm_cur * 6.0f) * 0.015625f;
				merged_out[pos_e] = ocl_merge_laplace_finish_px(cur_e, pu, mu_e, wc_k, has_cg);

				for (int c = 0; c < 4; c++) pu[c] = (vp_cur[c] + vp_next[c]) * 0.0625f;
				float mu_o = (vm_cur + vm_next) * 0.0625f;
				merged_out[pos_e + 1u] = ocl_merge_laplace_finish_px(cur_o, pu, mu_o, wc_k, has_cg);

				for (int c = 0; c < 4; c++) { vp_prev[c] = vp_cur[c]; vp_cur[c] = vp_next[c]; }
				vm_prev = vm_cur;
				vm_cur  = vm_next;
			}
			x_done = xh_end * 2;
		}
		for (int x = x_done; x < lim_x; x++) {
			float pu[4], mu;
			if ((x & 1) == 0) {
				const int xh = x >> 1;
				float va[4], vb[4], vc[4], ma, mb, mc;
				OCL_MLAP_VBLEND(ocl_extrapolate(xh - 1, pre_width), va, ma);
				OCL_MLAP_VBLEND(ocl_min_i(xh, pre_width - 1),       vb, mb);
				OCL_MLAP_VBLEND(ocl_extrapolate(xh + 1, pre_width), vc, mc);
				for (int c = 0; c < 4; c++) pu[c] = (va[c] + vc[c] + vb[c] * 6.0f) * 0.015625f;
				mu = (ma + mc + mb * 6.0f) * 0.015625f;
			} else {
				const int xh = (x - 1) >> 1;
				float va[4], vb[4], ma, mb;
				OCL_MLAP_VBLEND(ocl_extrapolate(xh,     pre_width), va, ma);
				OCL_MLAP_VBLEND(ocl_extrapolate(xh + 1, pre_width), vb, mb);
				for (int c = 0; c < 4; c++) pu[c] = (va[c] + vb[c]) * 0.0625f;
				mu = (ma + mb) * 0.0625f;
			}
			const size_t pos = row_pos + (size_t)x;
			const uint16_t *cp = pyr_cur_u16 + pos * 4u;
			const float cur[4] = { (float)cp[0], (float)cp[1], (float)cp[2], (float)cp[3] };
			merged_out[pos] = ocl_merge_laplace_finish_px(cur, pu, mu, wc_k, has_cg);
		}
		#undef OCL_MLAP_VBLEND
#endif
	}
}

static void
ocl_merge_laplace_common(
    const float *merged_pre, const float *pyr_pre,
    const float *pyr_cur_f32, const uint16_t *pyr_cur_u16,
    int pre_width, int pre_height, int cur_width, int cur_height,
    float weight_centralize, float *merged_out,
    size_t global_x, size_t global_y)
{
	if (merged_pre == NULL || pyr_pre == NULL || (pyr_cur_f32 == NULL && pyr_cur_u16 == NULL) ||
	    merged_out == NULL || pre_width <= 0 || pre_height <= 0 || cur_width <= 0 || cur_height <= 0) {
		return;
	}
	ocl_ensure_math_luts();
	const int lim_x = (global_x > 0u && (int)global_x < cur_width) ? (int)global_x : cur_width;
	const int lim_y = (global_y > 0u && (int)global_y < cur_height) ? (int)global_y : cur_height;
	ocl_merge_lap_ctx_t ctx = {
		merged_pre, pyr_pre, pyr_cur_f32, pyr_cur_u16, merged_out,
		pre_width, pre_height, cur_width, lim_x, weight_centralize
	};
	ocl_parallel_for_rows(lim_y, 32,
	    (pyr_cur_f32 != NULL) ? ocl_merge_laplace_f32_strip : ocl_merge_laplace_u16_strip, &ctx);
}

/* [26/32] merge_laplace */
void
cam3ad_ocl_kernel_merge_laplace(
    const float *merged_pre, const float *pyr_pre, const float *pyr_cur,
    int pre_width, int pre_height, int cur_width, int cur_height,
    float weight_centralize, float *merged_out, size_t global_x, size_t global_y)
{
	ocl_merge_laplace_common(merged_pre, pyr_pre, pyr_cur, NULL,
	    pre_width, pre_height, cur_width, cur_height, weight_centralize, merged_out, global_x, global_y);
}

/* [27/32] merge_laplace_u16 */
void
cam3ad_ocl_kernel_merge_laplace_u16(
    const float *merged_pre, const float *pyr_pre, const uint16_t *pyr_cur,
    int pre_width, int pre_height, int cur_width, int cur_height,
    float weight_centralize, float *merged_out, size_t global_x, size_t global_y)
{
	ocl_merge_laplace_common(merged_pre, pyr_pre, NULL, pyr_cur,
	    pre_width, pre_height, cur_width, cur_height, weight_centralize, merged_out, global_x, global_y);
}

/* [28/32] raw_to_wb */
typedef struct {
	const uint16_t *input;
	const float    *wb;
	uint16_t       *output;
	int             width, lim_x;
	float           black_level, factor;
	const uint16_t *lut[4];
} ocl_raw_to_wb_ctx_t;

static void
ocl_raw_to_wb_strip(int y0, int y1, void *vctx)
{
	const ocl_raw_to_wb_ctx_t *p = (const ocl_raw_to_wb_ctx_t *)vctx;
	const uint16_t *input = p->input;
	const float *wb = p->wb;
	uint16_t *output = p->output;
	const int width = p->width, lim_x = p->lim_x;
	const float black_level = p->black_level, factor = p->factor;

#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	const float32x4_t v_bl = vdupq_n_f32(black_level);
	const float32x4_t v_z  = vdupq_n_f32(0.0f);
	const float32x4_t v_hi = vdupq_n_f32(65535.0f);
	for (int dy = y0; dy < y1; dy++) {
		const float32x4_t v_s0 = vdupq_n_f32(wb[(dy & 1) * 2 + 0] * factor);
		const float32x4_t v_s1 = vdupq_n_f32(wb[(dy & 1) * 2 + 1] * factor);
		const uint16_t *in_row = input + (size_t)dy * (size_t)width;
		uint16_t *out_row = output + (size_t)dy * (size_t)width;
		for (int dx = 0; dx < lim_x; dx++) {
			const int px = ocl_clamp_i(dx * 8, 0, width - 8);
			const uint16x4x2_t iv = vld2_u16(in_row + px);
			float32x4_t e = vmulq_f32(v_s0, vsubq_f32(vcvtq_f32_u32(vmovl_u16(iv.val[0])), v_bl));
			float32x4_t o = vmulq_f32(v_s1, vsubq_f32(vcvtq_f32_u32(vmovl_u16(iv.val[1])), v_bl));
			e = vminq_f32(vmaxq_f32(e, v_z), v_hi);
			o = vminq_f32(vmaxq_f32(o, v_z), v_hi);
			uint16x4x2_t ov;
			ov.val[0] = vmovn_u32(vcvtnq_u32_f32(e));
			ov.val[1] = vmovn_u32(vcvtnq_u32_f32(o));
			vst2_u16(out_row + px, ov);
		}
	}
#else
	for (int dy = y0; dy < y1; dy++) {
		const int ch_base = (dy & 1) * 2;
		const float s0 = wb[ch_base + 0] * factor;
		const float s1 = wb[ch_base + 1] * factor;
		const uint16_t *l0 = p->lut[ch_base + 0];
		const uint16_t *l1 = p->lut[ch_base + 1];
		const uint16_t *in_row = input + (size_t)dy * (size_t)width;
		uint16_t *out_row = output + (size_t)dy * (size_t)width;
		if (l0 != NULL && l1 != NULL) {
			for (int dx = 0; dx < lim_x; dx++) {
				const int px = ocl_clamp_i(dx * 8, 0, width - 8);
				for (int k = 0; k < 8; k += 2) {
					const uint16_t v0 = in_row[px + k + 0];
					const uint16_t v1 = in_row[px + k + 1];
					out_row[px + k + 0] = __builtin_expect(v0 < 1024u, 1)
					    ? l0[v0] : ocl_convert_ushort_sat_rte(s0 * ((float)v0 - black_level));
					out_row[px + k + 1] = __builtin_expect(v1 < 1024u, 1)
					    ? l1[v1] : ocl_convert_ushort_sat_rte(s1 * ((float)v1 - black_level));
				}
			}
		} else {
			for (int dx = 0; dx < lim_x; dx++) {
				const int px = ocl_clamp_i(dx * 8, 0, width - 8);
				for (int k = 0; k < 8; k += 2) {
					out_row[px + k + 0] = ocl_convert_ushort_sat_rte(s0 * ((float)in_row[px + k + 0] - black_level));
					out_row[px + k + 1] = ocl_convert_ushort_sat_rte(s1 * ((float)in_row[px + k + 1] - black_level));
				}
			}
		}
	}
#endif
}

void
cam3ad_ocl_kernel_raw_to_wb(
    const uint16_t *input, float black_level, float white_level,
    int width, int height, float factor, const float *wb,
    uint16_t *output, size_t global_x, size_t global_y)
{
	(void)white_level;
	if (input == NULL || wb == NULL || output == NULL || width < 8 || height <= 0) return;
	const int w_8 = (width + 7) >> 3;
	const int lim_x = (global_x > 0u && (int)global_x < w_8) ? (int)global_x : w_8;
	const int lim_y = (global_y > 0u && (int)global_y < height) ? (int)global_y : height;
	uint16_t lut[4][1024];
	ocl_raw_to_wb_ctx_t ctx = { input, wb, output, width, lim_x, black_level, factor, { NULL, NULL, NULL, NULL } };
#if !(defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR))
	if (lim_x * lim_y >= 16384) {
		for (int c = 0; c < 4; c++) {
			const float sc = wb[c] * factor;
			for (int v = 0; v < 1024; v++) {
				lut[c][v] = ocl_convert_ushort_sat_rte(sc * ((float)v - black_level));
			}
			ctx.lut[c] = lut[c];
		}
	}
#else
	(void)lut;
#endif
	ocl_parallel_for_rows(lim_y, 256, ocl_raw_to_wb_strip, &ctx);
}

/* [29/32] tm_ratio */
typedef struct {
	const float *tm_in;
	const float *tm_out;
	uint16_t    *ratio;
	int          tm_w, tm_h, out_w, lim_x;
	float        inv_isp_gain, inv_max_gain, max_r, min_value;
} ocl_tm_ratio_ctx_t;

static inline uint16_t
ocl_tm_ratio_eval_px(float up_in, float up_out, float min_value, float inv_isp,
                     float inv_max_g, float max_r, uint16_t ratio_one)
{
	const float denom = (up_in > min_value) ? up_in : min_value;
	if (up_out <= denom && inv_isp == 1.0f) {
		return ratio_one;
	}
	const float ratio_init = (up_out > denom) ? ((up_out / denom) * inv_isp) : inv_isp;
	if (ratio_init >= max_r) {
		return 65535u;
	}
	if (ratio_init == 1.0f) {
		return ratio_one;
	}
	if (ratio_init < 1.0f) {
		const float p22 = (ratio_init > 0.0f) ? powf(ratio_init, 2.2f) : 0.0f;
		return ocl_convert_ushort_sat_rte(ocl_min_f(p22 * inv_max_g, 1.0f) * 65535.0f);
	}
	const float p22 = ratio_init * ratio_init * ocl_fast_pow02(ratio_init);
	return ocl_convert_ushort_sat_rte(ocl_min_f(p22 * inv_max_g, 1.0f) * 65535.0f);
}

#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
static inline __attribute__((always_inline)) uint16x4_t
ocl_tm_ratio_eval4_neon(float32x4_t up_in, float32x4_t up_out,
                        float32x4_t v_min_v, float32x4_t v_inv_isp,
                        float32x4_t v_inv_max_g, float32x4_t v_max_r,
                        float32x4_t v_one, float32x4_t v_zero, float32x4_t v_65535,
                        float inv_isp, float max_r, uint16x4_t v_ratio_one, uint16x4_t v_u16_max)
{
	const float32x4_t denom = vmaxq_f32(up_in, v_min_v);
	const uint32x4_t  gt    = vcgtq_f32(up_out, denom);
	if (inv_isp == 1.0f && vmaxvq_u32(gt) == 0u) {
		return v_ratio_one;
	}
	const float32x4_t r_div = vmulq_f32(vdivq_f32(up_out, denom), v_inv_isp);
	const float32x4_t ratio_init = vbslq_f32(gt, r_div, v_inv_isp);
	const uint32x4_t  ge_max = vcgeq_f32(ratio_init, v_max_r);
	const uint32x4_t  lt_one = vcltq_f32(ratio_init, v_one);
	float r4[4];
	vst1q_f32(r4, ratio_init);
	float32x4_t vp22;
	if (__builtin_expect(vmaxvq_u32(lt_one) == 0u, 1)) {
		float p02[4];
		for (int k = 0; k < 4; k++) {
			p02[k] = (r4[k] >= max_r || r4[k] <= 1.0f) ? 1.0f : ocl_fast_pow02(r4[k]);
		}
		vp22 = vmulq_f32(vmulq_f32(ratio_init, ratio_init), vld1q_f32(p02));
	} else {
		float p22[4];
		for (int k = 0; k < 4; k++) {
			const float ri = r4[k];
			if (ri >= max_r) p22[k] = 0.0f;
			else if (ri == 1.0f) p22[k] = 1.0f;
			else if (ri < 1.0f) p22[k] = (ri > 0.0f) ? powf(ri, 2.2f) : 0.0f;
			else p22[k] = ri * ri * ocl_fast_pow02(ri);
		}
		vp22 = vld1q_f32(p22);
	}
	const float32x4_t vs = vmulq_f32(vminq_f32(vmaxq_f32(vmulq_f32(vp22, v_inv_max_g), v_zero), v_one), v_65535);
	uint16x4_t out4 = vmovn_u32(vcvtnq_u32_f32(vs));
	out4 = vbsl_u16(vmovn_u32(ge_max), v_u16_max, out4);
	return out4;
}
#endif

static void
ocl_tm_ratio_strip(int y0, int y1, void *vctx)
{
	const ocl_tm_ratio_ctx_t *p = (const ocl_tm_ratio_ctx_t *)vctx;
	const float *tm_in = p->tm_in;
	const float *tm_out = p->tm_out;
	uint16_t *ratio = p->ratio;
	const int tm_w = p->tm_w, tm_h = p->tm_h, out_w = p->out_w, lim_x = p->lim_x;
	const float inv_isp = p->inv_isp_gain, inv_max_g = p->inv_max_gain;
	const float max_r = p->max_r, min_value = p->min_value;
	const uint16_t ratio_one = ocl_convert_ushort_sat_rte(ocl_min_f(inv_max_g, 1.0f) * 65535.0f);
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	const float32x4_t v_075       = vdupq_n_f32(0.75f);
	const float32x4_t v_025       = vdupq_n_f32(0.25f);
	const float32x4_t v_min_v     = vdupq_n_f32(min_value);
	const float32x4_t v_inv_isp   = vdupq_n_f32(inv_isp);
	const float32x4_t v_inv_max_g = vdupq_n_f32(inv_max_g);
	const float32x4_t v_max_r     = vdupq_n_f32(max_r);
	const float32x4_t v_one       = vdupq_n_f32(1.0f);
	const float32x4_t v_zero      = vdupq_n_f32(0.0f);
	const float32x4_t v_65535     = vdupq_n_f32(65535.0f);
	const uint16x4_t  v_ratio_one = vdup_n_u16(ratio_one);
	const uint16x4_t  v_u16_max   = vdup_n_u16(65535u);
#endif

	for (int dy = y0; dy < y1; ) {
		/* Pair two consecutive interior rows (dy = 2*wy + 1, dy + 1 = 2*wy + 2) sharing identical
		 * (wy, wy+1) source rows with exact dyadic vertical weights (0.75/0.25 and 0.25/0.75):
		 * cuts 24 MiB tm_in/tm_out read traffic in half with 0-LSB bit-exactness! */
		if (lim_x >= 4 && lim_x <= out_w && (dy & 1) == 1 && (dy + 1) < y1) {
			const int wy = (dy - 1) >> 1;
			if (wy >= 0 && wy < tm_h - 1) {
				const float *in_r0  = tm_in  + (size_t)wy * (size_t)tm_w;
				const float *in_r1  = in_r0  + (size_t)tm_w;
				const float *out_r0 = tm_out + (size_t)wy * (size_t)tm_w;
				const float *out_r1 = out_r0 + (size_t)tm_w;
				uint16_t *dst0 = ratio + (size_t)dy       * (size_t)out_w;
				uint16_t *dst1 = ratio + (size_t)(dy + 1) * (size_t)out_w;

				float ai0 = 0.75f * in_r0[0]  + 0.25f * in_r1[0];
				float ao0 = 0.75f * out_r0[0] + 0.25f * out_r1[0];
				float ai1 = 0.75f * in_r0[1]  + 0.25f * in_r1[1];
				float ao1 = 0.75f * out_r0[1] + 0.25f * out_r1[1];
				float bi0 = 0.25f * in_r0[0]  + 0.75f * in_r1[0];
				float bo0 = 0.25f * out_r0[0] + 0.75f * out_r1[0];
				float bi1 = 0.25f * in_r0[1]  + 0.75f * in_r1[1];
				float bo1 = 0.25f * out_r0[1] + 0.75f * out_r1[1];

				dst0[0] = ocl_tm_ratio_eval_px(1.25f * ai0 - 0.25f * ai1, 1.25f * ao0 - 0.25f * ao1,
				                               min_value, inv_isp, inv_max_g, max_r, ratio_one);
				dst1[0] = ocl_tm_ratio_eval_px(1.25f * bi0 - 0.25f * bi1, 1.25f * bo0 - 0.25f * bo1,
				                               min_value, inv_isp, inv_max_g, max_r, ratio_one);

				int dx = 1;
				int wx = 0;
				const int lim_pair = (lim_x < out_w) ? (lim_x - 1) : (out_w - 1);
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
				for (; wx + 4 < tm_w && dx + 7 < lim_pair; wx += 4, dx += 8) {
					const float32x4_t i0a = vld1q_f32(in_r0  + wx);
					const float32x4_t i1a = vld1q_f32(in_r1  + wx);
					const float32x4_t i0b = vld1q_f32(in_r0  + wx + 1);
					const float32x4_t i1b = vld1q_f32(in_r1  + wx + 1);
					const float32x4_t o0a = vld1q_f32(out_r0 + wx);
					const float32x4_t o1a = vld1q_f32(out_r1 + wx);
					const float32x4_t o0b = vld1q_f32(out_r0 + wx + 1);
					const float32x4_t o1b = vld1q_f32(out_r1 + wx + 1);

					const float32x4_t vai0 = vaddq_f32(vmulq_f32(v_075, i0a), vmulq_f32(v_025, i1a));
					const float32x4_t vai1 = vaddq_f32(vmulq_f32(v_075, i0b), vmulq_f32(v_025, i1b));
					const float32x4_t vao0 = vaddq_f32(vmulq_f32(v_075, o0a), vmulq_f32(v_025, o1a));
					const float32x4_t vao1 = vaddq_f32(vmulq_f32(v_075, o0b), vmulq_f32(v_025, o1b));

					uint16x4x2_t pa;
					pa.val[0] = ocl_tm_ratio_eval4_neon(
					    vaddq_f32(vmulq_f32(v_075, vai0), vmulq_f32(v_025, vai1)),
					    vaddq_f32(vmulq_f32(v_075, vao0), vmulq_f32(v_025, vao1)),
					    v_min_v, v_inv_isp, v_inv_max_g, v_max_r, v_one, v_zero, v_65535,
					    inv_isp, max_r, v_ratio_one, v_u16_max);
					pa.val[1] = ocl_tm_ratio_eval4_neon(
					    vaddq_f32(vmulq_f32(v_025, vai0), vmulq_f32(v_075, vai1)),
					    vaddq_f32(vmulq_f32(v_025, vao0), vmulq_f32(v_075, vao1)),
					    v_min_v, v_inv_isp, v_inv_max_g, v_max_r, v_one, v_zero, v_65535,
					    inv_isp, max_r, v_ratio_one, v_u16_max);
					vst2_u16(dst0 + dx, pa);

					const float32x4_t vbi0 = vaddq_f32(vmulq_f32(v_025, i0a), vmulq_f32(v_075, i1a));
					const float32x4_t vbi1 = vaddq_f32(vmulq_f32(v_025, i0b), vmulq_f32(v_075, i1b));
					const float32x4_t vbo0 = vaddq_f32(vmulq_f32(v_025, o0a), vmulq_f32(v_075, o1a));
					const float32x4_t vbo1 = vaddq_f32(vmulq_f32(v_025, o0b), vmulq_f32(v_075, o1b));

					uint16x4x2_t pb;
					pb.val[0] = ocl_tm_ratio_eval4_neon(
					    vaddq_f32(vmulq_f32(v_075, vbi0), vmulq_f32(v_025, vbi1)),
					    vaddq_f32(vmulq_f32(v_075, vbo0), vmulq_f32(v_025, vbo1)),
					    v_min_v, v_inv_isp, v_inv_max_g, v_max_r, v_one, v_zero, v_65535,
					    inv_isp, max_r, v_ratio_one, v_u16_max);
					pb.val[1] = ocl_tm_ratio_eval4_neon(
					    vaddq_f32(vmulq_f32(v_025, vbi0), vmulq_f32(v_075, vbi1)),
					    vaddq_f32(vmulq_f32(v_025, vbo0), vmulq_f32(v_075, vbo1)),
					    v_min_v, v_inv_isp, v_inv_max_g, v_max_r, v_one, v_zero, v_65535,
					    inv_isp, max_r, v_ratio_one, v_u16_max);
					vst2_u16(dst1 + dx, pb);
				}
				if (wx > 0 && wx < tm_w - 1) {
					ai1 = 0.75f * in_r0[wx]  + 0.25f * in_r1[wx];
					ao1 = 0.75f * out_r0[wx] + 0.25f * out_r1[wx];
					bi1 = 0.25f * in_r0[wx]  + 0.75f * in_r1[wx];
					bo1 = 0.25f * out_r0[wx] + 0.75f * out_r1[wx];
				}
#endif
				for (; wx < tm_w - 1 && dx + 1 < lim_pair; wx++) {
					if (wx > 0) {
						ai0 = ai1; ao0 = ao1; bi0 = bi1; bo0 = bo1;
						const float ir0 = in_r0[wx + 1],  ir1 = in_r1[wx + 1];
						const float or0 = out_r0[wx + 1], or1 = out_r1[wx + 1];
						ai1 = 0.75f * ir0 + 0.25f * ir1;
						ao1 = 0.75f * or0 + 0.25f * or1;
						bi1 = 0.25f * ir0 + 0.75f * ir1;
						bo1 = 0.25f * or0 + 0.75f * or1;
					}
					dst0[dx]     = ocl_tm_ratio_eval_px(0.75f * ai0 + 0.25f * ai1, 0.75f * ao0 + 0.25f * ao1,
					                                    min_value, inv_isp, inv_max_g, max_r, ratio_one);
					dst0[dx + 1] = ocl_tm_ratio_eval_px(0.25f * ai0 + 0.75f * ai1, 0.25f * ao0 + 0.75f * ao1,
					                                    min_value, inv_isp, inv_max_g, max_r, ratio_one);
					dst1[dx]     = ocl_tm_ratio_eval_px(0.75f * bi0 + 0.25f * bi1, 0.75f * bo0 + 0.25f * bo1,
					                                    min_value, inv_isp, inv_max_g, max_r, ratio_one);
					dst1[dx + 1] = ocl_tm_ratio_eval_px(0.25f * bi0 + 0.75f * bi1, 0.25f * bo0 + 0.75f * bo1,
					                                    min_value, inv_isp, inv_max_g, max_r, ratio_one);
					dx += 2;
				}
				for (; dx < lim_x; dx++) {
					const float tm_x = (float)dx * 0.5f - 0.25f;
					const int wx_0 = ocl_clamp_i((int)tm_x, 0, tm_w - 2);
					const float fwx_0 = tm_x - (float)wx_0;
					const float fwx_1 = 1.0f - fwx_0;
					const float a0i = 0.75f * in_r0[wx_0]      + 0.25f * in_r1[wx_0];
					const float a1i = 0.75f * in_r0[wx_0 + 1]  + 0.25f * in_r1[wx_0 + 1];
					const float a0o = 0.75f * out_r0[wx_0]     + 0.25f * out_r1[wx_0];
					const float a1o = 0.75f * out_r0[wx_0 + 1] + 0.25f * out_r1[wx_0 + 1];
					const float b0i = 0.25f * in_r0[wx_0]      + 0.75f * in_r1[wx_0];
					const float b1i = 0.25f * in_r0[wx_0 + 1]  + 0.75f * in_r1[wx_0 + 1];
					const float b0o = 0.25f * out_r0[wx_0]     + 0.75f * out_r1[wx_0];
					const float b1o = 0.25f * out_r0[wx_0 + 1] + 0.75f * out_r1[wx_0 + 1];
					dst0[dx] = ocl_tm_ratio_eval_px(fwx_1 * a0i + fwx_0 * a1i, fwx_1 * a0o + fwx_0 * a1o,
					                                min_value, inv_isp, inv_max_g, max_r, ratio_one);
					dst1[dx] = ocl_tm_ratio_eval_px(fwx_1 * b0i + fwx_0 * b1i, fwx_1 * b0o + fwx_0 * b1o,
					                                min_value, inv_isp, inv_max_g, max_r, ratio_one);
				}
				dy += 2;
				continue;
			}
		}

		const float tm_y = (float)dy * 0.5f - 0.25f;
		const int wy_0 = ocl_clamp_i((int)tm_y, 0, tm_h - 2);
		const float fwy_0 = tm_y - (float)wy_0;
		const float fwy_1 = 1.0f - fwy_0;
		const float *in_r0  = tm_in  + (size_t)wy_0 * (size_t)tm_w;
		const float *in_r1  = in_r0  + (size_t)tm_w;
		const float *out_r0 = tm_out + (size_t)wy_0 * (size_t)tm_w;
		const float *out_r1 = out_r0 + (size_t)tm_w;
		uint16_t *dst_row = ratio + (size_t)dy * (size_t)out_w;

		if (lim_x >= 4 && lim_x <= out_w) {
			/* Precompute vertical blend at col 0 & col 1, then slide 2 output pixels per input col */
			float vi0 = fwy_1 * in_r0[0]  + fwy_0 * in_r1[0];
			float vo0 = fwy_1 * out_r0[0] + fwy_0 * out_r1[0];
			float vi1 = fwy_1 * in_r0[1]  + fwy_0 * in_r1[1];
			float vo1 = fwy_1 * out_r0[1] + fwy_0 * out_r1[1];

			/* dx = 0: tm_x = -0.25 -> wx_0 = 0, fwx_0 = -0.25, fwx_1 = 1.25 */
			dst_row[0] = ocl_tm_ratio_eval_px(1.25f * vi0 - 0.25f * vi1, 1.25f * vo0 - 0.25f * vo1,
			                                  min_value, inv_isp, inv_max_g, max_r, ratio_one);

			int dx = 1;
			const int lim_pair = (lim_x < out_w) ? (lim_x - 1) : (out_w - 1);
			for (int wx = 0; wx < tm_w - 1 && dx + 1 < lim_pair; wx++) {
				if (wx > 0) {
					vi0 = vi1;
					vo0 = vo1;
					vi1 = fwy_1 * in_r0[wx + 1]  + fwy_0 * in_r1[wx + 1];
					vo1 = fwy_1 * out_r0[wx + 1] + fwy_0 * out_r1[wx + 1];
				}
				dst_row[dx]     = ocl_tm_ratio_eval_px(0.75f * vi0 + 0.25f * vi1, 0.75f * vo0 + 0.25f * vo1,
				                                       min_value, inv_isp, inv_max_g, max_r, ratio_one);
				dst_row[dx + 1] = ocl_tm_ratio_eval_px(0.25f * vi0 + 0.75f * vi1, 0.25f * vo0 + 0.75f * vo1,
				                                       min_value, inv_isp, inv_max_g, max_r, ratio_one);
				dx += 2;
			}
			for (; dx < lim_x; dx++) {
				const float tm_x = (float)dx * 0.5f - 0.25f;
				const int wx_0 = ocl_clamp_i((int)tm_x, 0, tm_w - 2);
				const float fwx_0 = tm_x - (float)wx_0;
				const float fwx_1 = 1.0f - fwx_0;
				const float c0i = fwy_1 * in_r0[wx_0]      + fwy_0 * in_r1[wx_0];
				const float c1i = fwy_1 * in_r0[wx_0 + 1]  + fwy_0 * in_r1[wx_0 + 1];
				const float c0o = fwy_1 * out_r0[wx_0]     + fwy_0 * out_r1[wx_0];
				const float c1o = fwy_1 * out_r0[wx_0 + 1] + fwy_0 * out_r1[wx_0 + 1];
				dst_row[dx] = ocl_tm_ratio_eval_px(fwx_1 * c0i + fwx_0 * c1i, fwx_1 * c0o + fwx_0 * c1o,
				                                   min_value, inv_isp, inv_max_g, max_r, ratio_one);
			}
		} else {
			for (int dx = 0; dx < lim_x; dx++) {
				const float tm_x = (float)dx * 0.5f - 0.25f;
				const int wx_0 = ocl_clamp_i((int)tm_x, 0, tm_w - 2);
				const float fwx_0 = tm_x - (float)wx_0;
				const float fwx_1 = 1.0f - fwx_0;
				const float c0i = fwy_1 * in_r0[wx_0]      + fwy_0 * in_r1[wx_0];
				const float c1i = fwy_1 * in_r0[wx_0 + 1]  + fwy_0 * in_r1[wx_0 + 1];
				const float c0o = fwy_1 * out_r0[wx_0]     + fwy_0 * out_r1[wx_0];
				const float c1o = fwy_1 * out_r0[wx_0 + 1] + fwy_0 * out_r1[wx_0 + 1];
				dst_row[dx] = ocl_tm_ratio_eval_px(fwx_1 * c0i + fwx_0 * c1i, fwx_1 * c0o + fwx_0 * c1o,
				                                   min_value, inv_isp, inv_max_g, max_r, ratio_one);
			}
		}
		dy++;
	}
}

void
cam3ad_ocl_kernel_tm_ratio(
    const float *tm_in, const float *tm_out, int tm_w, int tm_h,
    float gain0, float isp_gain, float max_gain, float min_value,
    uint16_t *ratio, size_t global_x, size_t global_y)
{
	(void)gain0;
	if (tm_in == NULL || tm_out == NULL || ratio == NULL || tm_w < 2 || tm_h < 2) return;
	ocl_ensure_math_luts();
	const int out_w = tm_w * 2;
	const int out_h = tm_h * 2;
	const int lim_x = (global_x > 0u && (int)global_x < out_w) ? (int)global_x : out_w;
	const int lim_y = (global_y > 0u && (int)global_y < out_h) ? (int)global_y : out_h;
	const float inv_isp = (isp_gain > 1e-6f) ? (1.0f / isp_gain) : 1.0f;
	const float inv_max_g = (max_gain > 1e-6f) ? (1.0f / max_gain) : 1.0f;
	const float max_r = (max_gain > 0.0f) ? powf(max_gain, 1.0f / 2.2f) : 1.0f;
	ocl_tm_ratio_ctx_t ctx = { tm_in, tm_out, ratio, tm_w, tm_h, out_w, lim_x, inv_isp, inv_max_g, max_r, min_value };
	ocl_parallel_for_rows(lim_y, 256, ocl_tm_ratio_strip, &ctx);
}

/* Shared helper for tone_map_raw_preprocess & tone_map_raw_preprocess_u16 */
typedef struct {
	const float    *in_f32;
	const uint16_t *in_u16;
	const float    *ls_map;
	const float    *wb;
	float          *output;
	int             cfa, width, height, w2, lim_x, ls_w, ls_h, is_need_lsc;
	float           bl, inv_wb;
} ocl_tm_pre_ctx_t;

static void
ocl_tm_pre_strip(int y0, int y1, void *vctx)
{
	const ocl_tm_pre_ctx_t *p = (const ocl_tm_pre_ctx_t *)vctx;
	const float *in_f32 = p->in_f32;
	const uint16_t *in_u16 = p->in_u16;
	const float *ls_map = p->ls_map;
	const float *wb = p->wb;
	float *output = p->output;
	const int width = p->width, height = p->height, w2 = p->w2, lim_x = p->lim_x;
	const int ls_w = p->ls_w, ls_h = p->ls_h, is_need_lsc = p->is_need_lsc;
	const float bl = p->bl, inv_wb = p->inv_wb;
	static const int perm[4][4] = {
		{ 0, 1, 2, 3 }, /* cfa 0: RGGB */
		{ 1, 0, 3, 2 }, /* cfa 1: GRBG */
		{ 2, 3, 0, 1 }, /* cfa 2: GBRG */
		{ 3, 2, 1, 0 }, /* cfa 3: BGGR */
	};
	const int ci = (p->cfa >= 0 && p->cfa <= 2) ? p->cfa : 3;
	const int p0 = perm[ci][0], p1 = perm[ci][1], p2 = perm[ci][2], p3 = perm[ci][3];
	const float s0 = wb[0] * inv_wb, s1 = wb[1] * inv_wb, s2 = wb[2] * inv_wb, s3 = wb[3] * inv_wb;

	if (!is_need_lsc && in_f32 != NULL) {
		/* Zero-branch fast path for HDR Stage 3 (no LSC, f32 input; 0-LSB ARM64 NEON + portable!) */
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
		const float32x4_t v_bl    = vdupq_n_f32(bl);
		const float32x4_t v_s0    = vdupq_n_f32(s0);
		const float32x4_t v_s1    = vdupq_n_f32(s1);
		const float32x4_t v_s2    = vdupq_n_f32(s2);
		const float32x4_t v_s3    = vdupq_n_f32(s3);
		const float32x4_t v_z     = vdupq_n_f32(0.0f);
		const float32x4_t v_eps   = vdupq_n_f32(0.000001f);
		const float32x4_t v_one   = vdupq_n_f32(1.0f);
		const float32x4_t v_half  = vdupq_n_f32(0.5f);
		const float32x4_t v_third = vdupq_n_f32(0.333333f);
		const float32x4_t v_06    = vdupq_n_f32(0.6f);
		const float32x4_t v_65535 = vdupq_n_f32(65535.0f);
		const float32x4_t v_c00   = vdupq_n_f32( 1.696336f);
		const float32x4_t v_c01   = vdupq_n_f32( 0.640615f);
		const float32x4_t v_c02   = vdupq_n_f32( 0.055722f);
		const float32x4_t v_c10   = vdupq_n_f32(-0.380870f);
		const float32x4_t v_c11   = vdupq_n_f32( 1.731415f);
		const float32x4_t v_c12   = vdupq_n_f32( 0.350545f);
		const float32x4_t v_c20   = vdupq_n_f32(-0.051131f);
		const float32x4_t v_c21   = vdupq_n_f32( 0.701524f);
		const float32x4_t v_c22   = vdupq_n_f32( 1.752656f);
#endif
		for (int iy = y0; iy < y1; iy++) {
			float *out_row = output + (size_t)iy * (size_t)w2;
			const float *r0p = in_f32 + (size_t)(iy * 2) * (size_t)width;
			const float *r1p = r0p + (size_t)width;
			int ix = 0;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
			for (; ix + 4 <= lim_x; ix += 4) {
				const float32x4x2_t a0 = vld2q_f32(r0p + (size_t)(ix * 2));
				const float32x4x2_t a1 = vld2q_f32(r1p + (size_t)(ix * 2));
				float32x4_t iwb[4];
				iwb[0] = vmulq_f32(vsubq_f32(a0.val[0], v_bl), v_s0);
				iwb[1] = vmulq_f32(vsubq_f32(a0.val[1], v_bl), v_s1);
				iwb[2] = vmulq_f32(vsubq_f32(a1.val[0], v_bl), v_s2);
				iwb[3] = vmulq_f32(vsubq_f32(a1.val[1], v_bl), v_s3);
				const float32x4_t il0 = vminq_f32(vmaxq_f32(iwb[p0], v_z), v_one);
				const float32x4_t il1 = vminq_f32(vmaxq_f32(iwb[p1], v_z), v_one);
				const float32x4_t il2 = vminq_f32(vmaxq_f32(iwb[p2], v_z), v_one);
				const float32x4_t il3 = vminq_f32(vmaxq_f32(iwb[p3], v_z), v_one);

				const float32x4_t g        = vmulq_f32(v_half, vaddq_f32(il1, il2));
				const float32x4_t gray     = vmulq_f32(vaddq_f32(vaddq_f32(il0, g), il3), v_third);
				const float32x4_t gray_max = vmaxq_f32(vmaxq_f32(il0, il1), vmaxq_f32(il2, il3));
				const float32x4_t r_raw    = vsubq_f32(vsubq_f32(vmulq_f32(v_c00, il0), vmulq_f32(v_c01, g)), vmulq_f32(v_c02, il3));
				const float32x4_t g_raw    = vsubq_f32(vaddq_f32(vmulq_f32(v_c10, il0), vmulq_f32(v_c11, g)), vmulq_f32(v_c12, il3));
				const float32x4_t b_raw    = vaddq_f32(vsubq_f32(vmulq_f32(v_c20, il0), vmulq_f32(v_c21, g)), vmulq_f32(v_c22, il3));
				const float32x4_t r_ccm    = vminq_f32(vmaxq_f32(r_raw, v_eps), v_one);
				const float32x4_t g_ccm    = vminq_f32(vmaxq_f32(g_raw, v_eps), v_one);
				const float32x4_t b_ccm    = vminq_f32(vmaxq_f32(b_raw, v_eps), v_one);
				const float32x4_t vmax     = vmaxq_f32(vmaxq_f32(r_ccm, g_ccm), b_ccm);
				const float32x4_t vmin     = vminq_f32(vminq_f32(r_ccm, g_ccm), b_ccm);
				float rat[4], gp[4];
				vst1q_f32(rat, vdivq_f32(vmin, vmax));
				gp[0] = ocl_fast_gamma_pow(rat[0]);
				gp[1] = ocl_fast_gamma_pow(rat[1]);
				gp[2] = ocl_fast_gamma_pow(rat[2]);
				gp[3] = ocl_fast_gamma_pow(rat[3]);
				const float32x4_t sat      = vsubq_f32(v_one, vld1q_f32(gp));
				const float32x4_t weight   = vmulq_f32(sat, v_06);
				const float32x4_t res_gray = vaddq_f32(vmulq_f32(gray_max, weight),
				                                       vmulq_f32(gray, vsubq_f32(v_one, weight)));
				vst1q_f32(out_row + ix, vmulq_f32(vminq_f32(vmaxq_f32(res_gray, v_z), v_one), v_65535));
			}
#endif
			for (; ix < lim_x; ix++) {
				const size_t x0 = (size_t)(ix * 2);
				const float iwb[4] = {
					(r0p[x0]      - bl) * s0,
					(r0p[x0 + 1u] - bl) * s1,
					(r1p[x0]      - bl) * s2,
					(r1p[x0 + 1u] - bl) * s3,
				};
				const float il0 = ocl_clamp_f(iwb[p0], 0.0f, 1.0f);
				const float il1 = ocl_clamp_f(iwb[p1], 0.0f, 1.0f);
				const float il2 = ocl_clamp_f(iwb[p2], 0.0f, 1.0f);
				const float il3 = ocl_clamp_f(iwb[p3], 0.0f, 1.0f);

				const float g = 0.5f * (il1 + il2);
				const float gray = (il0 + g + il3) * 0.333333f;
				const float gray_max = ocl_max_f(ocl_max_f(il0, il1), ocl_max_f(il2, il3));
				const float r_ccm = ocl_clamp_f( 1.696336f * il0 - 0.640615f * g - 0.055722f * il3, 0.000001f, 1.0f);
				const float g_ccm = ocl_clamp_f(-0.380870f * il0 + 1.731415f * g - 0.350545f * il3, 0.000001f, 1.0f);
				const float b_ccm = ocl_clamp_f(-0.051131f * il0 - 0.701524f * g + 1.752656f * il3, 0.000001f, 1.0f);
				const float vmax = ocl_max_f(ocl_max_f(r_ccm, g_ccm), b_ccm);
				const float vmin = ocl_min_f(ocl_min_f(r_ccm, g_ccm), b_ccm);
				const float sat = 1.0f - ocl_fast_gamma_pow(vmin / vmax);
				const float weight = sat * 0.6f;
				const float res_gray = gray_max * weight + gray * (1.0f - weight);
				out_row[ix] = ocl_clamp_f(res_gray, 0.0f, 1.0f) * 65535.0f;
			}
		}
		return;
	}

	for (int iy = y0; iy < y1; iy++) {
		const float ls_y = is_need_lsc ? ((float)iy * ((float)ls_h - 1.0f) / ((float)height * 0.5f - 1.0f)) : 0.0f;
		const int wy_0 = is_need_lsc ? ocl_clamp_i((int)ls_y, 0, ls_h - 1) : 0;
		const int wy_1 = is_need_lsc ? ocl_min_i((int)ls_y + 1, ls_h - 1) : 0;
		const float fwy_0 = ls_y - (float)wy_0;
		const float fwy_1 = 1.0f - fwy_0;
		float *out_row = output + (size_t)iy * (size_t)w2;
		const size_t r0 = (size_t)(iy * 2) * (size_t)width;
		const size_t r1 = r0 + (size_t)width;

		for (int ix = 0; ix < lim_x; ix++) {
			float lsm[4] = { 1.0f, 1.0f, 1.0f, 1.0f };
			if (is_need_lsc) {
				const float ls_x = (float)ix * ((float)ls_w - 1.0f) / ((float)width * 0.5f - 1.0f);
				const int wx_0 = ocl_clamp_i((int)ls_x, 0, ls_w - 1);
				const int wx_1 = ocl_min_i((int)ls_x + 1, ls_w - 1);
				const float fwx_0 = ls_x - (float)wx_0;
				const float fwx_1 = 1.0f - fwx_0;
				const float *m00 = ls_map + (size_t)(wy_0 * ls_w + wx_0) * 4u;
				const float *m01 = ls_map + (size_t)(wy_0 * ls_w + wx_1) * 4u;
				const float *m10 = ls_map + (size_t)(wy_1 * ls_w + wx_0) * 4u;
				const float *m11 = ls_map + (size_t)(wy_1 * ls_w + wx_1) * 4u;
				for (int c = 0; c < 4; c++) {
					lsm[c] = fwx_1 * fwy_1 * m00[c] + fwx_0 * fwy_1 * m01[c] +
					         fwx_1 * fwy_0 * m10[c] + fwx_0 * fwy_0 * m11[c];
				}
			}

			const size_t x0 = (size_t)(ix * 2);
			float iwb[4];
			if (in_f32 != NULL) {
				iwb[0] = (in_f32[r0 + x0]      - bl) * s0;
				iwb[1] = (in_f32[r0 + x0 + 1u] - bl) * s1;
				iwb[2] = (in_f32[r1 + x0]      - bl) * s2;
				iwb[3] = (in_f32[r1 + x0 + 1u] - bl) * s3;
			} else {
				iwb[0] = ((float)in_u16[r0 + x0]      - bl) * s0;
				iwb[1] = ((float)in_u16[r0 + x0 + 1u] - bl) * s1;
				iwb[2] = ((float)in_u16[r1 + x0]      - bl) * s2;
				iwb[3] = ((float)in_u16[r1 + x0 + 1u] - bl) * s3;
			}

			const float il0 = ocl_clamp_f(iwb[p0] * lsm[0], 0.0f, 1.0f);
			const float il1 = ocl_clamp_f(iwb[p1] * lsm[1], 0.0f, 1.0f);
			const float il2 = ocl_clamp_f(iwb[p2] * lsm[2], 0.0f, 1.0f);
			const float il3 = ocl_clamp_f(iwb[p3] * lsm[3], 0.0f, 1.0f);

			const float g = 0.5f * (il1 + il2);
			const float gray = (il0 + g + il3) * 0.333333f;
			const float gray_max = ocl_max_f(ocl_max_f(il0, il1), ocl_max_f(il2, il3));
			const float r_ccm = ocl_clamp_f( 1.696336f * il0 - 0.640615f * g - 0.055722f * il3, 0.000001f, 1.0f);
			const float g_ccm = ocl_clamp_f(-0.380870f * il0 + 1.731415f * g - 0.350545f * il3, 0.000001f, 1.0f);
			const float b_ccm = ocl_clamp_f(-0.051131f * il0 - 0.701524f * g + 1.752656f * il3, 0.000001f, 1.0f);
			const float vmax = ocl_max_f(ocl_max_f(r_ccm, g_ccm), b_ccm);
			const float vmin = ocl_min_f(ocl_min_f(r_ccm, g_ccm), b_ccm);
			const float sat = 1.0f - ocl_fast_gamma_pow(vmin / vmax);
			const float weight = sat * 0.6f;
			const float res_gray = gray_max * weight + gray * (1.0f - weight);
			out_row[ix] = ocl_clamp_f(res_gray, 0.0f, 1.0f) * 65535.0f;
		}
	}
}

static void
ocl_tone_map_raw_preprocess_common(
    const float *in_f32, const uint16_t *in_u16, const float *ls_map,
    const float *wb, int cfa, int width, int height,
    int ls_w, int ls_h, float bl, float wl, float *output,
    size_t global_x, size_t global_y)
{
	if ((in_f32 == NULL && in_u16 == NULL) || wb == NULL || output == NULL || width < 2 || height < 2) return;
	ocl_ensure_math_luts();
	const int w2 = width >> 1;
	const int h2 = height >> 1;
	const int lim_x = (global_x > 0u && (int)global_x < w2) ? (int)global_x : w2;
	const int lim_y = (global_y > 0u && (int)global_y < h2) ? (int)global_y : h2;
	const float inv_wb = 1.0f / (wl - bl);
	const int is_need_lsc = (ls_w >= 2 && ls_h >= 2 && ls_map != NULL) ? 1 : 0;
	ocl_tm_pre_ctx_t ctx = {
		in_f32, in_u16, ls_map, wb, output,
		cfa, width, height, w2, lim_x, ls_w, ls_h, is_need_lsc, bl, inv_wb
	};
	ocl_parallel_for_rows(lim_y, 128, ocl_tm_pre_strip, &ctx);
}

/* [30/32] tone_map_raw_preprocess */
void
cam3ad_ocl_kernel_tone_map_raw_preprocess(
    const float *input, const float *ls_map, const float *wb,
    int cfa, int width, int height, int ls_w, int ls_h,
    float bl, float wl, float *output, size_t global_x, size_t global_y)
{
	ocl_tone_map_raw_preprocess_common(input, NULL, ls_map, wb, cfa, width, height, ls_w, ls_h, bl, wl, output, global_x, global_y);
}

/* [31/32] tone_map_raw_preprocess_u16 */
void
cam3ad_ocl_kernel_tone_map_raw_preprocess_u16(
    const uint16_t *input, const float *ls_map, const float *wb,
    int cfa, int width, int height, int ls_w, int ls_h,
    float bl, float wl, float *output, size_t global_x, size_t global_y)
{
	ocl_tone_map_raw_preprocess_common(NULL, input, ls_map, wb, cfa, width, height, ls_w, ls_h, bl, wl, output, global_x, global_y);
}

/* [32/32] tri_interpolated (3D bilateral-grid trilinear affine tone curve interpolation) */
void
cam3ad_ocl_kernel_tri_interpolated(
    float *high_res_in, const float *line, float gain_in,
    int grid_w, int grid_h, int grid_z,
    int high_res_w, int high_res_h,
    float r_sigma, float s_sigma, float upsample_factor,
    float *high_res_out, size_t global_x, size_t global_y)
{
	if (high_res_in == NULL || line == NULL || high_res_out == NULL ||
	    grid_w < 2 || grid_h < 2 || grid_z < 2 || high_res_w <= 0 || high_res_h <= 0) {
		return;
	}
	const int lim_x = (global_x > 0u && (int)global_x < high_res_w) ? (int)global_x : high_res_w;
	const int lim_y = (global_y > 0u && (int)global_y < high_res_h) ? (int)global_y : high_res_h;
	const float gamma_exp = 1.0f / 2.2f;
	const float big_sigma = s_sigma * upsample_factor;
	const float z_max = roundf(1.0f / r_sigma);
	const int stride_y = grid_w * 2;
	const int stride_z = grid_w * grid_h * 2;

	for (int py = 0; py < lim_y; py++) {
		const float yf_raw = (float)py / big_sigma;
		int yi = (int)floorf(yf_raw);
		const float yf = yf_raw - (float)yi;
		yi = ocl_clamp_i(yi, 0, grid_h - 2);

		for (int px = 0; px < lim_x; px++) {
			const int offset = py * high_res_w + px;
			const float luma = powf(high_res_in[offset] * gain_in / 65535.0f, gamma_exp);

			const float xf_raw = (float)px / big_sigma;
			int xi = (int)floorf(xf_raw);
			const float xf = xf_raw - (float)xi;
			xi = ocl_clamp_i(xi, 0, grid_w - 2);

			const float zv = luma * z_max;
			int zi = (int)floorf(zv);
			const float zf = zv - (float)zi;
			zi = ocl_clamp_i(zi, 0, grid_z - 2);

			const float *l000 = line + xi * 2 + yi * stride_y + zi * stride_z;
			const float *l010 = line + xi * 2 + (yi + 1) * stride_y + zi * stride_z;
			const float *l100 = line + (xi + 1) * 2 + yi * stride_y + zi * stride_z;
			const float *l110 = line + (xi + 1) * 2 + (yi + 1) * stride_y + zi * stride_z;

			const float *l001 = line + xi * 2 + yi * stride_y + (zi + 1) * stride_z;
			const float *l011 = line + xi * 2 + (yi + 1) * stride_y + (zi + 1) * stride_z;
			const float *l101 = line + (xi + 1) * 2 + yi * stride_y + (zi + 1) * stride_z;
			const float *l111 = line + (xi + 1) * 2 + (yi + 1) * stride_y + (zi + 1) * stride_z;

			float interp[2];
			for (int c = 0; c < 2; c++) {
				const float i00 = l000[c] + (l010[c] - l000[c]) * yf;
				const float i10 = l100[c] + (l110[c] - l100[c]) * yf;
				const float i01 = l001[c] + (l011[c] - l001[c]) * yf;
				const float i11 = l101[c] + (l111[c] - l101[c]) * yf;
				const float iz0 = i00 + (i10 - i00) * xf;
				const float iz1 = i01 + (i11 - i01) * xf;
				interp[c] = iz0 + (iz1 - iz0) * zf;
			}

			high_res_in[offset]  = ocl_clamp_f(luma * 65535.0f, 0.0f, 65535.0f);
			high_res_out[offset] = ocl_clamp_f((luma * interp[0] + interp[1]) * 65535.0f, 0.0f, 65535.0f);
		}
	}
}
