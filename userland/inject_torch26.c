// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * libredwood-torch26.dylib: iOS 26 (23G90 / V53 / iPhone18,1) cameracaptured & deferredmediad bridge
 * for NX789J (SM8750):
 *
 *   1. Camera (/dev/redwood-camera): supplies redwood_camera_device_create (camera_device.c) to
 *      BWFigCaptureDeviceVendor so AVFoundation / Camera.app discover the Back Wide OV50E40 camera,
 *      stream live NV12 preview frames, and capture still photos (HEIC via VCPHEVC software encoder
 *      or JPEG) with Path B1 CPU-only GNR passthrough (stillImageNoiseReductionAndFusionScheme=1).
 *   2. Flashlight (/dev/redwood-torch):
 *      - When /dev/redwood-camera is present: BWFigCaptureDeviceVendor serves the Back Camera stream
 *        whose ReadWrite "TorchLevel" property directly controls /dev/redwood-torch without powering
 *        on the camera sensor.
 *      - When /dev/redwood-camera is absent (e.g. cam=0): 100% preserves the verified 23G90
 *        RedwoodFlashlightVendor26 (6 iOS 26 selectors) + RedwoodFlashlightStream26 (4 selectors)
 *        fallback matched against FigFlashlight's exact 3 unslid code regions.
 *   3. Stability, Metal & compression alignment (Path B1):
 *      - Leaves Metal enabled inside cameracaptured by default (matching upstream iola1999@ed1b53d6,
 *        opt-out via boot-arg mediamtl=0) because 23G90 FigCapturePreviewSinkPipeline unconditionally
 *        requires +[FigMetalContext metalDevice] + newCommandQueue before connecting _previewOutput
 *        (returning 0 with an unwired pipeline when nil, which leaves [_previewOutput videoFormat]==nil
 *        and triggers NSInternalInconsistencyException in allocateOrReuseBufferPoolsFromSourceNode:).
 *      - Still skips FigCapturePreloadShaders() at cameracaptured startup (unless campreload=1) so
 *        idle boot and flashlight use zero GPU buffers/shaders.
 *      - Aligns CMCapture's 4 hardcoded V53 compression capability flags to 0 when CoreVideo has
 *        no compressed pixel format descriptions ('&xf2').
 *      - Registers Apple's software HEVC encoder (VCPHEVC.videocodec) with VideoToolbox for 'hvc1'.
 *      - Neutralizes VIS stabilization, mic-absent 'nope' errors, portrait shader prewarm, >1 still
 *        quality prioritization (no multi-frame SIS bracket), and BWGNRNode Metal dependency.
 *      - Accelerates BWPixelTransferNode 420f/420v -> BGRA (0/90/180/270 deg + flipH/flipV) via a
 *        lock-free cache-tiled 8x8 ARM64 NEON transpose kernel, avoiding VideoToolbox Metal/vImage
 *        stalls and BWGraph stop-timeout hangs (R3.1a).
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(__aarch64__) || defined(__ARM_NEON)
#include <arm_neon.h>
#endif

/* ============================================================================
 * R3.1a: Lock-Free Cache-Tiled ARM64 NEON 420f/420v -> BGRA Rotated Converter
 * (Portable C11 core shared identically with host ASan+LSan+UBSan unit tests)
 * ============================================================================ */

#define RW_PXFER_PF_420F 0x34323066u /* '420f' */
#define RW_PXFER_PF_420V 0x34323076u /* '420v' */
#define RW_PXFER_PF_BGRA 0x42475241u /* 'BGRA' */

enum rw_pxfer_matrix {
	RW_PXFER_MATRIX_BT601 = 0,
	RW_PXFER_MATRIX_BT709 = 1,
};

struct rw_pxfer_color_coeffs {
	int16_t cy;    /* Q8 luma scale: 256 (full) or 298 (video) */
	int16_t y_off; /* 0 (full) or 16 (video) */
	int16_t crv;   /* Q8 Cr -> R */
	int16_t cgu;   /* Q8 Cb -> G */
	int16_t cgv;   /* Q8 Cr -> G */
	int16_t cbu;   /* Q8 Cb -> B */
};

struct rw_pxfer_node_state {
	uint32_t src_pf;
	uint32_t dst_pf;
	uint32_t src_w;
	uint32_t src_h;
	uint32_t dst_w;
	uint32_t dst_h;
	int      rot_deg;
	int      crop_mode;
	bool     flip_h;
	bool     flip_v;
	bool     has_emit_sem;
	bool     expects_markers;
	bool     doc_enabled;
	bool     upright_exif;
	bool     iris_vis_meta;
	bool     gen_histogram;
	bool     applies_pcr;
	bool     has_custom_crop;
	bool     disabled_killswitch;
	double   crop_x;
	double   crop_y;
	double   crop_w;
	double   crop_h;
};

struct rw_pxfer_job;

static inline bool
rw_pxfer_finite_d(double v)
{
	return (v == v) && (v >= -1e9) && (v <= 1e9);
}

static inline bool
rw_pxfer_is_nv12(uint32_t pf)
{
	return pf == RW_PXFER_PF_420F || pf == RW_PXFER_PF_420V;
}

static inline int
rw_pxfer_norm_rot(int deg)
{
	int r = deg % 360;
	if (r < 0) r += 360;
	return r;
}

static inline struct rw_pxfer_color_coeffs
rw_pxfer_coeffs_for(uint32_t src_pf, enum rw_pxfer_matrix mat)
{
	bool video_range = (src_pf == RW_PXFER_PF_420V);
	if (mat == RW_PXFER_MATRIX_BT709) {
		if (video_range) {
			struct rw_pxfer_color_coeffs c = { 298, 16, 459, -55, -136, 541 };
			return c;
		}
		struct rw_pxfer_color_coeffs c = { 256, 0, 403, -48, -120, 475 };
		return c;
	}
	if (video_range) {
		struct rw_pxfer_color_coeffs c = { 298, 16, 409, -100, -208, 516 };
		return c;
	}
	struct rw_pxfer_color_coeffs c = { 256, 0, 359, -88, -183, 454 };
	return c;
}

bool rw_pxfer_can_fastpath(const struct rw_pxfer_node_state *st);
bool rw_pxfer_can_fastpath_v2(const struct rw_pxfer_node_state *st);
void rw_pxfer_run_piece(void *ctx, size_t idx);
bool rw_pxfer_nv12_to_bgra_prepare(struct rw_pxfer_job *job,
    const uint8_t *src_y, size_t src_ys, const uint8_t *src_uv, size_t src_uvs,
    uint32_t src_w, uint32_t src_h, uint32_t src_pf, enum rw_pxfer_matrix mat,
    uint8_t *dst_bgra, size_t dst_stride, uint32_t dst_w, uint32_t dst_h,
    int rot_deg, bool flip_h, bool flip_v, int crop_mode, uint32_t pieces);
bool rw_pxfer_nv12_to_bgra(
    const uint8_t *src_y, size_t src_ys, const uint8_t *src_uv, size_t src_uvs,
    uint32_t src_w, uint32_t src_h, uint32_t src_pf, enum rw_pxfer_matrix mat,
    uint8_t *dst_bgra, size_t dst_stride, uint32_t dst_w, uint32_t dst_h,
    int rot_deg, bool flip_h, bool flip_v, int crop_mode, uint32_t pieces);
bool rw_pxfer_prepare_ex(struct rw_pxfer_job *job,
    const uint8_t *src_y, size_t src_ys, const uint8_t *src_uv, size_t src_uvs,
    uint32_t src_w, uint32_t src_h, uint32_t src_pf, enum rw_pxfer_matrix mat,
    uint8_t *dst_p0, size_t dst_s0, uint8_t *dst_p1, size_t dst_s1,
    uint32_t dst_w, uint32_t dst_h, uint32_t dst_pf,
    int rot_deg, bool flip_h, bool flip_v, int crop_mode,
    bool has_custom_crop, double crop_x, double crop_y, double crop_w, double crop_h,
    uint32_t pieces);
bool rw_pxfer_nv12_to_nv12(
    const uint8_t *src_y, size_t src_ys, const uint8_t *src_uv, size_t src_uvs,
    uint32_t src_w, uint32_t src_h, uint32_t src_pf,
    uint8_t *dst_y, size_t dst_ys, uint8_t *dst_uv, size_t dst_uvs,
    uint32_t dst_w, uint32_t dst_h, uint32_t dst_pf,
    int rot_deg, bool flip_h, bool flip_v, int crop_mode,
    bool has_custom_crop, double crop_x, double crop_y, double crop_w, double crop_h,
    uint32_t pieces);

bool
rw_pxfer_can_fastpath(const struct rw_pxfer_node_state *st)
{
	if (st == NULL || st->disabled_killswitch) {
		return false;
	}
	if (!rw_pxfer_is_nv12(st->src_pf)) {
		return false;
	}
	if (st->dst_pf != RW_PXFER_PF_BGRA) {
		return false;
	}
	if (st->src_w < 2u || st->src_h < 2u || (st->src_w & 1u) != 0u || (st->src_h & 1u) != 0u ||
	    st->dst_w < 2u || st->dst_h < 2u) {
		return false;
	}
	int r = rw_pxfer_norm_rot(st->rot_deg);
	if (r != 0 && r != 90 && r != 180 && r != 270) {
		return false;
	}
	if (st->crop_mode < 0 || st->crop_mode > 1) {
		return false;
	}
	if (st->has_emit_sem || st->expects_markers || st->doc_enabled ||
	    st->upright_exif || st->iris_vis_meta || st->gen_histogram ||
	    st->applies_pcr || st->has_custom_crop) {
		return false;
	}
	return true;
}

/*
 * Wave 6 expanded decision gate covering BOTH:
 *   1. 420f/420v -> BGRA (QR scanners: Hiddify, Alipay, WeChat)
 *   2. 420f/420v -> 420f/420v when rotation / mirror / scaling / range-convert / pixel crop is active
 *      (3rd-party video calls: WeChat, Telegram, front<->rear switch, portrait/landscape)
 * Zero-transform NV12 passthrough and 10-bit P010 ('x420') still bypass in <50 ns to stock CMCapture.
 */
bool
rw_pxfer_can_fastpath_v2(const struct rw_pxfer_node_state *st)
{
	if (st == NULL || st->disabled_killswitch) {
		return false;
	}
	if (!rw_pxfer_is_nv12(st->src_pf)) {
		return false;
	}
	bool dst_bgra = (st->dst_pf == RW_PXFER_PF_BGRA);
	bool dst_nv12 = rw_pxfer_is_nv12(st->dst_pf);
	if (!dst_bgra && !dst_nv12) {
		return false;
	}
	if (st->src_w < 2u || st->src_h < 2u || (st->src_w & 1u) != 0u || (st->src_h & 1u) != 0u ||
	    st->dst_w < 2u || st->dst_h < 2u) {
		return false;
	}
	if (dst_nv12 && ((st->dst_w & 1u) != 0u || (st->dst_h & 1u) != 0u)) {
		return false;
	}
	int r = rw_pxfer_norm_rot(st->rot_deg);
	if (r != 0 && r != 90 && r != 180 && r != 270) {
		return false;
	}
	if (st->crop_mode < 0 || st->crop_mode > 1) {
		return false;
	}
	if (st->has_emit_sem || st->expects_markers || st->doc_enabled ||
	    st->upright_exif || st->iris_vis_meta || st->gen_histogram ||
	    st->applies_pcr) {
		return false;
	}
	if (st->has_custom_crop) {
		/* Binary-verified 23G90 _liveInputCropRect is pixel-space CGRect used in crop_mode==0 */
		if (st->crop_mode != 0 ||
		    !rw_pxfer_finite_d(st->crop_x) || !rw_pxfer_finite_d(st->crop_y) ||
		    !rw_pxfer_finite_d(st->crop_w) || !rw_pxfer_finite_d(st->crop_h) ||
		    st->crop_w < 2.0 || st->crop_h < 2.0) {
			return false;
		}
	}
	/* Preserve zero-copy stock passthrough when NV12 input & output require no work at all */
	if (dst_nv12 && st->src_pf == st->dst_pf &&
	    st->src_w == st->dst_w && st->src_h == st->dst_h &&
	    r == 0 && !st->flip_h && !st->flip_v && !st->has_custom_crop) {
		return false;
	}
	return true;
}

static inline int32_t
rw_pxfer_asr8(int32_t v)
{
	return (v >= 0) ? (v >> 8) : -(((-v) + 255) >> 8);
}

static inline uint32_t
rw_yuv_to_bgra_px(uint8_t yv, uint8_t uv, uint8_t vv, const struct rw_pxfer_color_coeffs *c)
{
	int32_t y = ((int32_t)yv - (int32_t)c->y_off) * (int32_t)c->cy;
	int32_t u = (int32_t)uv - 128;
	int32_t v = (int32_t)vv - 128;
	int32_t r = rw_pxfer_asr8(y + v * (int32_t)c->crv + 128);
	int32_t g = rw_pxfer_asr8(y + u * (int32_t)c->cgu + v * (int32_t)c->cgv + 128);
	int32_t b = rw_pxfer_asr8(y + u * (int32_t)c->cbu + 128);
	if (r < 0) r = 0; else if (r > 255) r = 255;
	if (g < 0) g = 0; else if (g > 255) g = 255;
	if (b < 0) b = 0; else if (b > 255) b = 255;
	return (uint32_t)b | ((uint32_t)g << 8) | ((uint32_t)r << 16) | 0xFF000000u;
}

#if defined(__aarch64__) || defined(__ARM_NEON)
static inline void
rw_neon_nv12_row8_to_bgra(const uint8_t *yp, const uint8_t *uvp,
    const struct rw_pxfer_color_coeffs *c, uint32_t out8[8])
{
	int16x4_t v_cy  = vdup_n_s16(c->cy);
	int16x4_t v_crv = vdup_n_s16(c->crv);
	int16x4_t v_cgu = vdup_n_s16(c->cgu);
	int16x4_t v_cgv = vdup_n_s16(c->cgv);
	int16x4_t v_cbu = vdup_n_s16(c->cbu);

	int16x8_t vy = vsubq_s16(vreinterpretq_s16_u16(vmovl_u8(vld1_u8(yp))),
	    vdupq_n_s16(c->y_off));
	uint8x8_t vuv = vld1_u8(uvp);
	uint8x8_t vu_half = vuzp1_u8(vuv, vuv);
	uint8x8_t vv_half = vuzp2_u8(vuv, vuv);
	uint8x8_t vu8 = vzip1_u8(vu_half, vu_half);
	uint8x8_t vv8 = vzip1_u8(vv_half, vv_half);
	int16x8_t vu = vsubq_s16(vreinterpretq_s16_u16(vmovl_u8(vu8)), vdupq_n_s16(128));
	int16x8_t vv = vsubq_s16(vreinterpretq_s16_u16(vmovl_u8(vv8)), vdupq_n_s16(128));

	int32x4_t y_lo = vmull_s16(vget_low_s16(vy), v_cy);
	int32x4_t y_hi = vmull_s16(vget_high_s16(vy), v_cy);

	int16x4_t r_lo = vrshrn_n_s32(vmlal_s16(y_lo, vget_low_s16(vv), v_crv), 8);
	int16x4_t r_hi = vrshrn_n_s32(vmlal_s16(y_hi, vget_high_s16(vv), v_crv), 8);
	int16x4_t g_lo = vrshrn_n_s32(vmlal_s16(vmlal_s16(y_lo, vget_low_s16(vu), v_cgu),
	    vget_low_s16(vv), v_cgv), 8);
	int16x4_t g_hi = vrshrn_n_s32(vmlal_s16(vmlal_s16(y_hi, vget_high_s16(vu), v_cgu),
	    vget_high_s16(vv), v_cgv), 8);
	int16x4_t b_lo = vrshrn_n_s32(vmlal_s16(y_lo, vget_low_s16(vu), v_cbu), 8);
	int16x4_t b_hi = vrshrn_n_s32(vmlal_s16(y_hi, vget_high_s16(vu), v_cbu), 8);

	uint8x8x4_t bgra;
	bgra.val[0] = vqmovun_s16(vcombine_s16(b_lo, b_hi));
	bgra.val[1] = vqmovun_s16(vcombine_s16(g_lo, g_hi));
	bgra.val[2] = vqmovun_s16(vcombine_s16(r_lo, r_hi));
	bgra.val[3] = vdup_n_u8(255u);
	vst4_u8((uint8_t *)out8, bgra);
}

static inline void
rw_neon_transpose_4x4_u32(uint32x4_t *r0, uint32x4_t *r1, uint32x4_t *r2, uint32x4_t *r3)
{
	uint32x4_t t0 = vtrn1q_u32(*r0, *r1);
	uint32x4_t t1 = vtrn2q_u32(*r0, *r1);
	uint32x4_t t2 = vtrn1q_u32(*r2, *r3);
	uint32x4_t t3 = vtrn2q_u32(*r2, *r3);
	*r0 = vreinterpretq_u32_u64(vtrn1q_u64(vreinterpretq_u64_u32(t0), vreinterpretq_u64_u32(t2)));
	*r1 = vreinterpretq_u32_u64(vtrn1q_u64(vreinterpretq_u64_u32(t1), vreinterpretq_u64_u32(t3)));
	*r2 = vreinterpretq_u32_u64(vtrn2q_u64(vreinterpretq_u64_u32(t0), vreinterpretq_u64_u32(t2)));
	*r3 = vreinterpretq_u32_u64(vtrn2q_u64(vreinterpretq_u64_u32(t1), vreinterpretq_u64_u32(t3)));
}

static inline void
rw_neon_store_rev8_u32(uint32_t *dst, const uint32_t src[8])
{
	uint32x4_t lo = vld1q_u32(src);
	uint32x4_t hi = vld1q_u32(src + 4);
	lo = vrev64q_u32(lo);
	lo = vextq_u32(lo, lo, 2);
	hi = vrev64q_u32(hi);
	hi = vextq_u32(hi, hi, 2);
	vst1q_u32(dst, hi);
	vst1q_u32(dst + 4, lo);
}
#endif

static void
rw_pxfer_nv12_to_bgra_1to1_0_180_slice(
    const uint8_t *src_y, size_t src_ys, const uint8_t *src_uv, size_t src_uvs,
    uint32_t src_w, uint32_t src_h,
    uint8_t *dst_bgra, size_t dst_stride,
    const struct rw_pxfer_color_coeffs *c,
    bool eff_fh, bool eff_fv, uint32_t sy_start, uint32_t sy_end)
{
	for (uint32_t sy = sy_start; sy < sy_end; sy++) {
		const uint8_t *yp = src_y + (size_t)sy * src_ys;
		const uint8_t *uvp = src_uv + (size_t)(sy >> 1) * src_uvs;
		uint32_t dy = eff_fv ? (src_h - 1u - sy) : sy;
		uint32_t *dp = (uint32_t *)(dst_bgra + (size_t)dy * dst_stride);
		uint32_t sx = 0u;
#if defined(__aarch64__) || defined(__ARM_NEON)
		if (!eff_fh) {
			for (; sx + 8u <= src_w; sx += 8u) {
				rw_neon_nv12_row8_to_bgra(yp + sx, uvp + (sx & ~1u), c, dp + sx);
			}
		} else {
			for (; sx + 8u <= src_w; sx += 8u) {
				uint32_t tmp[8];
				rw_neon_nv12_row8_to_bgra(yp + sx, uvp + (sx & ~1u), c, tmp);
				rw_neon_store_rev8_u32(dp + (src_w - sx - 8u), tmp);
			}
		}
#endif
		for (; sx < src_w; sx++) {
			uint32_t uvi = sx & ~1u;
			uint32_t px = rw_yuv_to_bgra_px(yp[sx], uvp[uvi], uvp[uvi + 1u], c);
			dp[eff_fh ? (src_w - 1u - sx) : sx] = px;
		}
	}
}

static void
rw_pxfer_nv12_to_bgra_1to1_90_270_slice(
    const uint8_t *src_y, size_t src_ys, const uint8_t *src_uv, size_t src_uvs,
    uint32_t src_w, uint32_t src_h,
    uint8_t *dst_bgra, size_t dst_stride,
    const struct rw_pxfer_color_coeffs *c,
    bool eff_fh, bool eff_fv, uint32_t sx_start, uint32_t sx_end)
{
	/* Cache-tiled 8x8 transpose: disjoint sx stripes write disjoint contiguous dst rows */
	uint32_t sx_vec_end = ((sx_start & 1u) == 0u && sx_end >= sx_start)
	    ? (sx_start + ((sx_end - sx_start) & ~7u))
	    : sx_start;
	uint32_t sy_vec_end = src_h & ~7u;

	for (uint32_t sx = sx_start; sx < sx_vec_end; sx += 8u) {
		for (uint32_t sy = 0u; sy < sy_vec_end; sy += 8u) {
			uint32_t tile[8][8];
			for (uint32_t k = 0u; k < 8u; k++) {
				uint32_t sr = eff_fh ? (sy + k) : (sy + 7u - k);
				const uint8_t *yp = src_y + (size_t)sr * src_ys + sx;
				const uint8_t *uvp = src_uv + (size_t)(sr >> 1) * src_uvs + sx;
#if defined(__aarch64__) || defined(__ARM_NEON)
				rw_neon_nv12_row8_to_bgra(yp, uvp, c, tile[k]);
#else
				for (uint32_t i = 0u; i < 8u; i++) {
					uint32_t uvi = i & ~1u;
					tile[k][i] = rw_yuv_to_bgra_px(yp[i], uvp[uvi], uvp[uvi + 1u], c);
				}
#endif
			}
			uint32_t dst_x0 = eff_fh ? sy : (src_h - sy - 8u);
#if defined(__aarch64__) || defined(__ARM_NEON)
			/* 8x8 in-register NEON transpose = four 4x4 quadrants */
			uint32x4_t a0 = vld1q_u32(tile[0]), a1 = vld1q_u32(tile[1]);
			uint32x4_t a2 = vld1q_u32(tile[2]), a3 = vld1q_u32(tile[3]);
			uint32x4_t b0 = vld1q_u32(tile[4]), b1 = vld1q_u32(tile[5]);
			uint32x4_t b2 = vld1q_u32(tile[6]), b3 = vld1q_u32(tile[7]);
			rw_neon_transpose_4x4_u32(&a0, &a1, &a2, &a3);
			rw_neon_transpose_4x4_u32(&b0, &b1, &b2, &b3);

			uint32x4_t c0 = vld1q_u32(tile[0] + 4), c1 = vld1q_u32(tile[1] + 4);
			uint32x4_t c2 = vld1q_u32(tile[2] + 4), c3 = vld1q_u32(tile[3] + 4);
			uint32x4_t d0 = vld1q_u32(tile[4] + 4), d1 = vld1q_u32(tile[5] + 4);
			uint32x4_t d2 = vld1q_u32(tile[6] + 4), d3 = vld1q_u32(tile[7] + 4);
			rw_neon_transpose_4x4_u32(&c0, &c1, &c2, &c3);
			rw_neon_transpose_4x4_u32(&d0, &d1, &d2, &d3);

			uint32x4_t rows_lo[8] = { a0, a1, a2, a3, c0, c1, c2, c3 };
			uint32x4_t rows_hi[8] = { b0, b1, b2, b3, d0, d1, d2, d3 };
			for (uint32_t i = 0u; i < 8u; i++) {
				uint32_t dy = eff_fv ? (src_w - 1u - (sx + i)) : (sx + i);
				uint32_t *dp = (uint32_t *)(dst_bgra + (size_t)dy * dst_stride) + dst_x0;
				vst1q_u32(dp, rows_lo[i]);
				vst1q_u32(dp + 4, rows_hi[i]);
			}
#else
			for (uint32_t i = 0u; i < 8u; i++) {
				uint32_t dy = eff_fv ? (src_w - 1u - (sx + i)) : (sx + i);
				uint32_t *dp = (uint32_t *)(dst_bgra + (size_t)dy * dst_stride) + dst_x0;
				for (uint32_t k = 0u; k < 8u; k++) {
					dp[k] = tile[k][i];
				}
			}
#endif
		}
		/* Bottom remainder strip when src_h is not a multiple of 8 */
		for (uint32_t sy = sy_vec_end; sy < src_h; sy++) {
			const uint8_t *yp = src_y + (size_t)sy * src_ys + sx;
			const uint8_t *uvp = src_uv + (size_t)(sy >> 1) * src_uvs + sx;
			uint32_t dx = eff_fh ? sy : (src_h - 1u - sy);
			for (uint32_t i = 0u; i < 8u; i++) {
				uint32_t uvi = i & ~1u;
				uint32_t dy = eff_fv ? (src_w - 1u - (sx + i)) : (sx + i);
				uint32_t *dp = (uint32_t *)(dst_bgra + (size_t)dy * dst_stride);
				dp[dx] = rw_yuv_to_bgra_px(yp[i], uvp[uvi], uvp[uvi + 1u], c);
			}
		}
	}

	/* Right remainder columns when sx_end is not a multiple of 8 */
	for (uint32_t sx = sx_vec_end; sx < sx_end; sx++) {
		uint32_t dy = eff_fv ? (src_w - 1u - sx) : sx;
		uint32_t *dp = (uint32_t *)(dst_bgra + (size_t)dy * dst_stride);
		uint32_t uvi = sx & ~1u;
		for (uint32_t sy = 0u; sy < src_h; sy++) {
			uint32_t dx = eff_fh ? sy : (src_h - 1u - sy);
			uint8_t yv = src_y[(size_t)sy * src_ys + sx];
			const uint8_t *uvr = src_uv + (size_t)(sy >> 1) * src_uvs;
			dp[dx] = rw_yuv_to_bgra_px(yv, uvr[uvi], uvr[uvi + 1u], c);
		}
	}
}

static void
rw_pxfer_resolve_crop_rect(uint32_t src_w, uint32_t src_h, uint32_t dst_w, uint32_t dst_h,
    int rot, int crop_mode, bool has_custom_crop, double rx, double ry, double rw, double rh,
    uint32_t *out_cx, uint32_t *out_cy, uint32_t *out_cw, uint32_t *out_ch)
{
	uint32_t cx = 0u, cy = 0u, cw = src_w, ch = src_h;
	if (has_custom_crop && crop_mode == 0 &&
	    rw_pxfer_finite_d(rx) && rw_pxfer_finite_d(ry) &&
	    rw_pxfer_finite_d(rw) && rw_pxfer_finite_d(rh) &&
	    rw >= 2.0 && rh >= 2.0) {
		double x0 = rx < 0.0 ? 0.0 : rx;
		double y0 = ry < 0.0 ? 0.0 : ry;
		double x1 = rx + rw;
		double y1 = ry + rh;
		if (x1 > (double)src_w) x1 = (double)src_w;
		if (y1 > (double)src_h) y1 = (double)src_h;
		if (x1 > x0 + 1.5 && y1 > y0 + 1.5) {
			uint32_t ix0 = ((uint32_t)(x0 + 0.5)) & ~1u;
			uint32_t iy0 = ((uint32_t)(y0 + 0.5)) & ~1u;
			uint32_t iw = ((uint32_t)((x1 - x0) + 0.5)) & ~1u;
			uint32_t ih = ((uint32_t)((y1 - y0) + 0.5)) & ~1u;
			if (iw < 2u) iw = 2u;
			if (ih < 2u) ih = 2u;
			if (ix0 + iw > src_w) {
				if (iw > src_w) { ix0 = 0u; iw = src_w & ~1u; }
				else { ix0 = (src_w - iw) & ~1u; }
			}
			if (iy0 + ih > src_h) {
				if (ih > src_h) { iy0 = 0u; ih = src_h & ~1u; }
				else { iy0 = (src_h - ih) & ~1u; }
			}
			if (iw >= 2u && ih >= 2u) {
				cx = ix0; cy = iy0; cw = iw; ch = ih;
			}
		}
	} else if (crop_mode == 1) {
		bool swapped = (rot == 90 || rot == 270);
		uint32_t eff_dw = swapped ? dst_h : dst_w;
		uint32_t eff_dh = swapped ? dst_w : dst_h;
		uint64_t lhs = (uint64_t)src_w * (uint64_t)eff_dh;
		uint64_t rhs = (uint64_t)eff_dw * (uint64_t)src_h;
		if (lhs > rhs) {
			cw = (uint32_t)((rhs + (uint64_t)eff_dh / 2u) / (uint64_t)eff_dh);
			cw &= ~1u;
			if (cw < 2u) cw = 2u;
			if (cw > src_w) cw = src_w;
			cx = ((src_w - cw) >> 1) & ~1u;
		} else if (rhs > lhs) {
			ch = (uint32_t)((lhs + (uint64_t)eff_dw / 2u) / (uint64_t)eff_dw);
			ch &= ~1u;
			if (ch < 2u) ch = 2u;
			if (ch > src_h) ch = src_h;
			cy = ((src_h - ch) >> 1) & ~1u;
		}
	}
	*out_cx = cx;
	*out_cy = cy;
	*out_cw = cw;
	*out_ch = ch;
}

static void
rw_pxfer_nv12_to_bgra_scaled_slice(
    const uint8_t *src_y, size_t src_ys, const uint8_t *src_uv, size_t src_uvs,
    uint32_t src_w, uint32_t src_h,
    uint32_t crop_x, uint32_t crop_y, uint32_t crop_w, uint32_t crop_h,
    uint8_t *dst_bgra, size_t dst_stride, uint32_t dst_w, uint32_t dst_h,
    const struct rw_pxfer_color_coeffs *c,
    int rot_deg, bool flip_h, bool flip_v,
    uint32_t dy_start, uint32_t dy_end)
{
	int rot = rw_pxfer_norm_rot(rot_deg);
	bool swapped = (rot == 90 || rot == 270);
	uint32_t eff_dw = swapped ? dst_h : dst_w;
	uint32_t eff_dh = swapped ? dst_w : dst_h;

	for (uint32_t dy = dy_start; dy < dy_end; dy++) {
		uint32_t edy = flip_v ? (dst_h - 1u - dy) : dy;
		uint32_t *dp = (uint32_t *)(dst_bgra + (size_t)dy * dst_stride);
		for (uint32_t dx = 0u; dx < dst_w; dx++) {
			uint32_t edx = flip_h ? (dst_w - 1u - dx) : dx;
			uint32_t ux, uy;
			if (rot == 0) {
				ux = edx;
				uy = edy;
			} else if (rot == 90) {
				ux = edy;
				uy = dst_w - 1u - edx;
			} else if (rot == 180) {
				ux = dst_w - 1u - edx;
				uy = dst_h - 1u - edy;
			} else {
				ux = dst_h - 1u - edy;
				uy = edx;
			}
			uint32_t sx = crop_x + (uint32_t)(((uint64_t)ux * crop_w + (eff_dw >> 1)) / eff_dw);
			uint32_t sy = crop_y + (uint32_t)(((uint64_t)uy * crop_h + (eff_dh >> 1)) / eff_dh);
			if (sx >= src_w) sx = src_w - 1u;
			if (sy >= src_h) sy = src_h - 1u;
			uint8_t yv = src_y[(size_t)sy * src_ys + sx];
			const uint8_t *uvr = src_uv + (size_t)(sy >> 1) * src_uvs;
			uint32_t uvi = sx & ~1u;
			dp[dx] = rw_yuv_to_bgra_px(yv, uvr[uvi], uvr[uvi + 1u], c);
		}
	}
}

/* ---- Wave 6: Native Lock-Free Cache-Tiled ARM64 NEON 420f/420v -> 420f/420v Engine ---- */

enum rw_nv12_range_op {
	RW_NV12_RANGE_COPY = 0, /* 420f->420f or 420v->420v (lossless) */
	RW_NV12_RANGE_F2V  = 1, /* 420f (0..255) -> 420v (Y:16..235, UV:16..240) */
	RW_NV12_RANGE_V2F  = 2, /* 420v -> 420f (0..255) */
};

static inline uint8_t
rw_nv12_map_y(uint8_t v, enum rw_nv12_range_op op)
{
	if (op == RW_NV12_RANGE_COPY) return v;
	if (op == RW_NV12_RANGE_F2V) {
		return (uint8_t)(((uint32_t)v * 219u + 128u) >> 8) + 16u;
	}
	int32_t s = rw_pxfer_asr8(((int32_t)v - 16) * 298 + 128);
	if (s < 0) s = 0; else if (s > 255) s = 255;
	return (uint8_t)s;
}

static inline uint8_t
rw_nv12_map_c(uint8_t v, enum rw_nv12_range_op op)
{
	if (op == RW_NV12_RANGE_COPY) return v;
	if (op == RW_NV12_RANGE_F2V) {
		int32_t s = rw_pxfer_asr8(((int32_t)v - 128) * 224 + 128) + 128;
		if (s < 16) s = 16; else if (s > 240) s = 240;
		return (uint8_t)s;
	}
	int32_t s = rw_pxfer_asr8(((int32_t)v - 128) * 292 + 128) + 128;
	if (s < 0) s = 0; else if (s > 255) s = 255;
	return (uint8_t)s;
}

static inline uint16_t
rw_pxfer_ld16(const uint8_t *p)
{
	uint16_t v;
	memcpy(&v, p, sizeof(v));
	return v;
}

static inline void
rw_pxfer_st16(uint8_t *p, uint16_t v)
{
	memcpy(p, &v, sizeof(v));
}

static inline uint16_t
rw_nv12_map_uv_pair(uint16_t pair, enum rw_nv12_range_op op)
{
	if (op == RW_NV12_RANGE_COPY) return pair;
	uint8_t u = rw_nv12_map_c((uint8_t)(pair & 0xFFu), op);
	uint8_t v = rw_nv12_map_c((uint8_t)(pair >> 8), op);
	return (uint16_t)u | ((uint16_t)v << 8);
}

#if defined(__aarch64__) || defined(__ARM_NEON)
static inline uint8x8_t
rw_neon_map_y8(uint8x8_t v, enum rw_nv12_range_op op)
{
	if (op == RW_NV12_RANGE_COPY) return v;
	if (op == RW_NV12_RANGE_F2V) {
		uint16x8_t m = vmull_u8(v, vdup_n_u8(219u));
		return vadd_u8(vrshrn_n_u16(m, 8), vdup_n_u8(16u));
	}
	int16x8_t d = vsubq_s16(vreinterpretq_s16_u16(vmovl_u8(v)), vdupq_n_s16(16));
	int16x4_t lo = vrshrn_n_s32(vmull_s16(vget_low_s16(d), vdup_n_s16(298)), 8);
	int16x4_t hi = vrshrn_n_s32(vmull_s16(vget_high_s16(d), vdup_n_s16(298)), 8);
	return vqmovun_s16(vcombine_s16(lo, hi));
}

static inline uint16x8_t
rw_neon_map_uv8(uint16x8_t v, enum rw_nv12_range_op op)
{
	if (op == RW_NV12_RANGE_COPY) return v;
	uint8x16_t b = vreinterpretq_u8_u16(v);
	int16x8_t d0 = vsubq_s16(vreinterpretq_s16_u16(vmovl_u8(vget_low_u8(b))), vdupq_n_s16(128));
	int16x8_t d1 = vsubq_s16(vreinterpretq_s16_u16(vmovl_u8(vget_high_u8(b))), vdupq_n_s16(128));
	int16x4_t k = vdup_n_s16(op == RW_NV12_RANGE_F2V ? 224 : 292);
	int16x8_t r0 = vaddq_s16(vcombine_s16(
	    vrshrn_n_s32(vmull_s16(vget_low_s16(d0), k), 8),
	    vrshrn_n_s32(vmull_s16(vget_high_s16(d0), k), 8)), vdupq_n_s16(128));
	int16x8_t r1 = vaddq_s16(vcombine_s16(
	    vrshrn_n_s32(vmull_s16(vget_low_s16(d1), k), 8),
	    vrshrn_n_s32(vmull_s16(vget_high_s16(d1), k), 8)), vdupq_n_s16(128));
	uint8x8_t o0 = vqmovun_s16(r0);
	uint8x8_t o1 = vqmovun_s16(r1);
	if (op == RW_NV12_RANGE_F2V) {
		o0 = vmin_u8(vmax_u8(o0, vdup_n_u8(16u)), vdup_n_u8(240u));
		o1 = vmin_u8(vmax_u8(o1, vdup_n_u8(16u)), vdup_n_u8(240u));
	}
	return vreinterpretq_u16_u8(vcombine_u8(o0, o1));
}

static inline void
rw_neon_transpose_8x8_u8(uint8x8_t r[8])
{
	uint8x8_t a0 = vtrn1_u8(r[0], r[1]), a1 = vtrn2_u8(r[0], r[1]);
	uint8x8_t a2 = vtrn1_u8(r[2], r[3]), a3 = vtrn2_u8(r[2], r[3]);
	uint8x8_t a4 = vtrn1_u8(r[4], r[5]), a5 = vtrn2_u8(r[4], r[5]);
	uint8x8_t a6 = vtrn1_u8(r[6], r[7]), a7 = vtrn2_u8(r[6], r[7]);

	uint16x4_t b0 = vtrn1_u16(vreinterpret_u16_u8(a0), vreinterpret_u16_u8(a2));
	uint16x4_t b2 = vtrn2_u16(vreinterpret_u16_u8(a0), vreinterpret_u16_u8(a2));
	uint16x4_t b1 = vtrn1_u16(vreinterpret_u16_u8(a1), vreinterpret_u16_u8(a3));
	uint16x4_t b3 = vtrn2_u16(vreinterpret_u16_u8(a1), vreinterpret_u16_u8(a3));
	uint16x4_t b4 = vtrn1_u16(vreinterpret_u16_u8(a4), vreinterpret_u16_u8(a6));
	uint16x4_t b6 = vtrn2_u16(vreinterpret_u16_u8(a4), vreinterpret_u16_u8(a6));
	uint16x4_t b5 = vtrn1_u16(vreinterpret_u16_u8(a5), vreinterpret_u16_u8(a7));
	uint16x4_t b7 = vtrn2_u16(vreinterpret_u16_u8(a5), vreinterpret_u16_u8(a7));

	r[0] = vreinterpret_u8_u32(vtrn1_u32(vreinterpret_u32_u16(b0), vreinterpret_u32_u16(b4)));
	r[1] = vreinterpret_u8_u32(vtrn1_u32(vreinterpret_u32_u16(b1), vreinterpret_u32_u16(b5)));
	r[2] = vreinterpret_u8_u32(vtrn1_u32(vreinterpret_u32_u16(b2), vreinterpret_u32_u16(b6)));
	r[3] = vreinterpret_u8_u32(vtrn1_u32(vreinterpret_u32_u16(b3), vreinterpret_u32_u16(b7)));
	r[4] = vreinterpret_u8_u32(vtrn2_u32(vreinterpret_u32_u16(b0), vreinterpret_u32_u16(b4)));
	r[5] = vreinterpret_u8_u32(vtrn2_u32(vreinterpret_u32_u16(b1), vreinterpret_u32_u16(b5)));
	r[6] = vreinterpret_u8_u32(vtrn2_u32(vreinterpret_u32_u16(b2), vreinterpret_u32_u16(b6)));
	r[7] = vreinterpret_u8_u32(vtrn2_u32(vreinterpret_u32_u16(b3), vreinterpret_u32_u16(b7)));
}

static inline void
rw_neon_transpose_8x8_u16(uint16x8_t r[8])
{
	uint16x8_t a0 = vtrn1q_u16(r[0], r[1]), a1 = vtrn2q_u16(r[0], r[1]);
	uint16x8_t a2 = vtrn1q_u16(r[2], r[3]), a3 = vtrn2q_u16(r[2], r[3]);
	uint16x8_t a4 = vtrn1q_u16(r[4], r[5]), a5 = vtrn2q_u16(r[4], r[5]);
	uint16x8_t a6 = vtrn1q_u16(r[6], r[7]), a7 = vtrn2q_u16(r[6], r[7]);

	uint32x4_t b0 = vtrn1q_u32(vreinterpretq_u32_u16(a0), vreinterpretq_u32_u16(a2));
	uint32x4_t b2 = vtrn2q_u32(vreinterpretq_u32_u16(a0), vreinterpretq_u32_u16(a2));
	uint32x4_t b1 = vtrn1q_u32(vreinterpretq_u32_u16(a1), vreinterpretq_u32_u16(a3));
	uint32x4_t b3 = vtrn2q_u32(vreinterpretq_u32_u16(a1), vreinterpretq_u32_u16(a3));
	uint32x4_t b4 = vtrn1q_u32(vreinterpretq_u32_u16(a4), vreinterpretq_u32_u16(a6));
	uint32x4_t b6 = vtrn2q_u32(vreinterpretq_u32_u16(a4), vreinterpretq_u32_u16(a6));
	uint32x4_t b5 = vtrn1q_u32(vreinterpretq_u32_u16(a5), vreinterpretq_u32_u16(a7));
	uint32x4_t b7 = vtrn2q_u32(vreinterpretq_u32_u16(a5), vreinterpretq_u32_u16(a7));

	r[0] = vreinterpretq_u16_u64(vtrn1q_u64(vreinterpretq_u64_u32(b0), vreinterpretq_u64_u32(b4)));
	r[1] = vreinterpretq_u16_u64(vtrn1q_u64(vreinterpretq_u64_u32(b1), vreinterpretq_u64_u32(b5)));
	r[2] = vreinterpretq_u16_u64(vtrn1q_u64(vreinterpretq_u64_u32(b2), vreinterpretq_u64_u32(b6)));
	r[3] = vreinterpretq_u16_u64(vtrn1q_u64(vreinterpretq_u64_u32(b3), vreinterpretq_u64_u32(b7)));
	r[4] = vreinterpretq_u16_u64(vtrn2q_u64(vreinterpretq_u64_u32(b0), vreinterpretq_u64_u32(b4)));
	r[5] = vreinterpretq_u16_u64(vtrn2q_u64(vreinterpretq_u64_u32(b1), vreinterpretq_u64_u32(b5)));
	r[6] = vreinterpretq_u16_u64(vtrn2q_u64(vreinterpretq_u64_u32(b2), vreinterpretq_u64_u32(b6)));
	r[7] = vreinterpretq_u16_u64(vtrn2q_u64(vreinterpretq_u64_u32(b3), vreinterpretq_u64_u32(b7)));
}
#endif

static void
rw_pxfer_nv12_to_nv12_1to1_0_180_slice(
    const uint8_t *src_y, size_t src_ys, const uint8_t *src_uv, size_t src_uvs,
    uint32_t w, uint32_t h,
    uint8_t *dst_y, size_t dst_ys, uint8_t *dst_uv, size_t dst_uvs,
    enum rw_nv12_range_op rop, bool eff_fh, bool eff_fv,
    uint32_t sy_start, uint32_t sy_end)
{
	/* Y plane */
	for (uint32_t sy = sy_start; sy < sy_end; sy++) {
		const uint8_t *sp = src_y + (size_t)sy * src_ys;
		uint32_t dy = eff_fv ? (h - 1u - sy) : sy;
		uint8_t *dp = dst_y + (size_t)dy * dst_ys;
		if (!eff_fh && rop == RW_NV12_RANGE_COPY) {
			memcpy(dp, sp, w);
			continue;
		}
		uint32_t sx = 0u;
#if defined(__aarch64__) || defined(__ARM_NEON)
		if (!eff_fh) {
			for (; sx + 8u <= w; sx += 8u) {
				vst1_u8(dp + sx, rw_neon_map_y8(vld1_u8(sp + sx), rop));
			}
		} else {
			for (; sx + 8u <= w; sx += 8u) {
				uint8x8_t v = rw_neon_map_y8(vld1_u8(sp + sx), rop);
				vst1_u8(dp + (w - sx - 8u), vrev64_u8(v));
			}
		}
#endif
		for (; sx < w; sx++) {
			dp[eff_fh ? (w - 1u - sx) : sx] = rw_nv12_map_y(sp[sx], rop);
		}
	}

	/* UV plane (atomic 16-bit CbCr pairs; sy_start/sy_end are guaranteed even; byte-safe for odd strides) */
	uint32_t uvw = w >> 1;
	uint32_t uvh = h >> 1;
	uint32_t uy0 = sy_start >> 1;
	uint32_t uy1 = sy_end >> 1;
	for (uint32_t uy = uy0; uy < uy1; uy++) {
		const uint8_t *sp = src_uv + (size_t)uy * src_uvs;
		uint32_t duy = eff_fv ? (uvh - 1u - uy) : uy;
		uint8_t *dp = dst_uv + (size_t)duy * dst_uvs;
		if (!eff_fh && rop == RW_NV12_RANGE_COPY) {
			memcpy(dp, sp, (size_t)uvw * 2u);
			continue;
		}
		uint32_t ux = 0u;
#if defined(__aarch64__) || defined(__ARM_NEON)
		if (!eff_fh) {
			for (; ux + 8u <= uvw; ux += 8u) {
				uint16x8_t v = vreinterpretq_u16_u8(vld1q_u8(sp + (size_t)ux * 2u));
				vst1q_u8(dp + (size_t)ux * 2u, vreinterpretq_u8_u16(rw_neon_map_uv8(v, rop)));
			}
		} else {
			for (; ux + 8u <= uvw; ux += 8u) {
				uint16x8_t v = rw_neon_map_uv8(
				    vreinterpretq_u16_u8(vld1q_u8(sp + (size_t)ux * 2u)), rop);
				uint16x8_t rev = vrev64q_u16(v);
				rev = vextq_u16(rev, rev, 4);
				vst1q_u8(dp + (size_t)(uvw - ux - 8u) * 2u, vreinterpretq_u8_u16(rev));
			}
		}
#endif
		for (; ux < uvw; ux++) {
			uint32_t dx = eff_fh ? (uvw - 1u - ux) : ux;
			rw_pxfer_st16(dp + (size_t)dx * 2u,
			    rw_nv12_map_uv_pair(rw_pxfer_ld16(sp + (size_t)ux * 2u), rop));
		}
	}
}

static void
rw_pxfer_nv12_to_nv12_1to1_90_270_slice(
    const uint8_t *src_y, size_t src_ys, const uint8_t *src_uv, size_t src_uvs,
    uint32_t w, uint32_t h,
    uint8_t *dst_y, size_t dst_ys, uint8_t *dst_uv, size_t dst_uvs,
    enum rw_nv12_range_op rop, bool eff_fh, bool eff_fv,
    uint32_t sx_start, uint32_t sx_end)
{
	/* Y plane: 8x8 cache-tiled NEON transpose -> contiguous 8B burst writes to dst_y */
	uint32_t sx_vec_end = (sx_end >= sx_start) ? (sx_start + ((sx_end - sx_start) & ~7u)) : sx_start;
	uint32_t sy_vec_end = h & ~7u;

	for (uint32_t sx = sx_start; sx < sx_vec_end; sx += 8u) {
		for (uint32_t sy = 0u; sy < sy_vec_end; sy += 8u) {
			uint32_t dst_x0 = eff_fh ? sy : (h - sy - 8u);
#if defined(__aarch64__) || defined(__ARM_NEON)
			uint8x8_t r[8];
			for (uint32_t k = 0u; k < 8u; k++) {
				uint32_t sr = eff_fh ? (sy + k) : (sy + 7u - k);
				r[k] = rw_neon_map_y8(vld1_u8(src_y + (size_t)sr * src_ys + sx), rop);
			}
			rw_neon_transpose_8x8_u8(r);
			for (uint32_t i = 0u; i < 8u; i++) {
				uint32_t dy = eff_fv ? (w - 1u - (sx + i)) : (sx + i);
				vst1_u8(dst_y + (size_t)dy * dst_ys + dst_x0, r[i]);
			}
#else
			uint8_t tile[8][8];
			for (uint32_t k = 0u; k < 8u; k++) {
				uint32_t sr = eff_fh ? (sy + k) : (sy + 7u - k);
				const uint8_t *yp = src_y + (size_t)sr * src_ys + sx;
				for (uint32_t i = 0u; i < 8u; i++) {
					tile[k][i] = rw_nv12_map_y(yp[i], rop);
				}
			}
			for (uint32_t i = 0u; i < 8u; i++) {
				uint32_t dy = eff_fv ? (w - 1u - (sx + i)) : (sx + i);
				uint8_t *dp = dst_y + (size_t)dy * dst_ys + dst_x0;
				for (uint32_t k = 0u; k < 8u; k++) {
					dp[k] = tile[k][i];
				}
			}
#endif
		}
		for (uint32_t sy = sy_vec_end; sy < h; sy++) {
			const uint8_t *yp = src_y + (size_t)sy * src_ys + sx;
			uint32_t dx = eff_fh ? sy : (h - 1u - sy);
			for (uint32_t i = 0u; i < 8u; i++) {
				uint32_t dy = eff_fv ? (w - 1u - (sx + i)) : (sx + i);
				dst_y[(size_t)dy * dst_ys + dx] = rw_nv12_map_y(yp[i], rop);
			}
		}
	}
	for (uint32_t sx = sx_vec_end; sx < sx_end; sx++) {
		uint32_t dy = eff_fv ? (w - 1u - sx) : sx;
		uint8_t *dp = dst_y + (size_t)dy * dst_ys;
		for (uint32_t sy = 0u; sy < h; sy++) {
			uint32_t dx = eff_fh ? sy : (h - 1u - sy);
			dp[dx] = rw_nv12_map_y(src_y[(size_t)sy * src_ys + sx], rop);
		}
	}

	/* UV plane: 8x8 cache-tiled NEON 16-bit (Cb,Cr) transpose -> contiguous 16B burst writes */
	uint32_t uvw = w >> 1;
	uint32_t uvh = h >> 1;
	uint32_t ux_start = sx_start >> 1;
	uint32_t ux_end = sx_end >> 1;
	uint32_t ux_vec_end = (ux_end >= ux_start) ? (ux_start + ((ux_end - ux_start) & ~7u)) : ux_start;
	uint32_t uy_vec_end = uvh & ~7u;

	for (uint32_t ux = ux_start; ux < ux_vec_end; ux += 8u) {
		for (uint32_t uy = 0u; uy < uy_vec_end; uy += 8u) {
			uint32_t dux0 = eff_fh ? uy : (uvh - uy - 8u);
#if defined(__aarch64__) || defined(__ARM_NEON)
			uint16x8_t r[8];
			for (uint32_t k = 0u; k < 8u; k++) {
				uint32_t sr = eff_fh ? (uy + k) : (uy + 7u - k);
				const uint8_t *uvp = src_uv + (size_t)sr * src_uvs + (size_t)ux * 2u;
				r[k] = rw_neon_map_uv8(vreinterpretq_u16_u8(vld1q_u8(uvp)), rop);
			}
			rw_neon_transpose_8x8_u16(r);
			for (uint32_t i = 0u; i < 8u; i++) {
				uint32_t duy = eff_fv ? (uvw - 1u - (ux + i)) : (ux + i);
				uint8_t *dp = dst_uv + (size_t)duy * dst_uvs + (size_t)dux0 * 2u;
				vst1q_u8(dp, vreinterpretq_u8_u16(r[i]));
			}
#else
			uint16_t tile[8][8];
			for (uint32_t k = 0u; k < 8u; k++) {
				uint32_t sr = eff_fh ? (uy + k) : (uy + 7u - k);
				const uint8_t *uvp = src_uv + (size_t)sr * src_uvs + (size_t)ux * 2u;
				for (uint32_t i = 0u; i < 8u; i++) {
					tile[k][i] = rw_nv12_map_uv_pair(rw_pxfer_ld16(uvp + (size_t)i * 2u), rop);
				}
			}
			for (uint32_t i = 0u; i < 8u; i++) {
				uint32_t duy = eff_fv ? (uvw - 1u - (ux + i)) : (ux + i);
				uint8_t *dp = dst_uv + (size_t)duy * dst_uvs + (size_t)dux0 * 2u;
				for (uint32_t k = 0u; k < 8u; k++) {
					rw_pxfer_st16(dp + (size_t)k * 2u, tile[k][i]);
				}
			}
#endif
		}
		for (uint32_t uy = uy_vec_end; uy < uvh; uy++) {
			const uint8_t *uvp = src_uv + (size_t)uy * src_uvs + (size_t)ux * 2u;
			uint32_t dux = eff_fh ? uy : (uvh - 1u - uy);
			for (uint32_t i = 0u; i < 8u; i++) {
				uint32_t duy = eff_fv ? (uvw - 1u - (ux + i)) : (ux + i);
				uint8_t *dp = dst_uv + (size_t)duy * dst_uvs;
				rw_pxfer_st16(dp + (size_t)dux * 2u,
				    rw_nv12_map_uv_pair(rw_pxfer_ld16(uvp + (size_t)i * 2u), rop));
			}
		}
	}
	for (uint32_t ux = ux_vec_end; ux < ux_end; ux++) {
		uint32_t duy = eff_fv ? (uvw - 1u - ux) : ux;
		uint8_t *dp = dst_uv + (size_t)duy * dst_uvs;
		for (uint32_t uy = 0u; uy < uvh; uy++) {
			uint32_t dux = eff_fh ? uy : (uvh - 1u - uy);
			const uint8_t *uvp = src_uv + (size_t)uy * src_uvs;
			rw_pxfer_st16(dp + (size_t)dux * 2u,
			    rw_nv12_map_uv_pair(rw_pxfer_ld16(uvp + (size_t)ux * 2u), rop));
		}
	}
}

static void
rw_pxfer_nv12_to_nv12_scaled_slice(
    const uint8_t *src_y, size_t src_ys, const uint8_t *src_uv, size_t src_uvs,
    uint32_t src_w, uint32_t src_h,
    uint32_t crop_x, uint32_t crop_y, uint32_t crop_w, uint32_t crop_h,
    uint8_t *dst_y, size_t dst_ys, uint8_t *dst_uv, size_t dst_uvs,
    uint32_t dst_w, uint32_t dst_h,
    enum rw_nv12_range_op rop, int rot_deg, bool flip_h, bool flip_v,
    uint32_t dy_start, uint32_t dy_end)
{
	int rot = rw_pxfer_norm_rot(rot_deg);
	bool swapped = (rot == 90 || rot == 270);
	uint32_t eff_dw = swapped ? dst_h : dst_w;
	uint32_t eff_dh = swapped ? dst_w : dst_h;

	/* Y plane */
	for (uint32_t dy = dy_start; dy < dy_end; dy++) {
		uint32_t edy = flip_v ? (dst_h - 1u - dy) : dy;
		uint8_t *dp = dst_y + (size_t)dy * dst_ys;
		for (uint32_t dx = 0u; dx < dst_w; dx++) {
			uint32_t edx = flip_h ? (dst_w - 1u - dx) : dx;
			uint32_t ux, uy;
			if (rot == 0) {
				ux = edx; uy = edy;
			} else if (rot == 90) {
				ux = edy; uy = dst_w - 1u - edx;
			} else if (rot == 180) {
				ux = dst_w - 1u - edx; uy = dst_h - 1u - edy;
			} else {
				ux = dst_h - 1u - edy; uy = edx;
			}
			uint32_t sx = crop_x + (uint32_t)(((uint64_t)ux * crop_w + (eff_dw >> 1)) / eff_dw);
			uint32_t sy = crop_y + (uint32_t)(((uint64_t)uy * crop_h + (eff_dh >> 1)) / eff_dh);
			if (sx >= src_w) sx = src_w - 1u;
			if (sy >= src_h) sy = src_h - 1u;
			dp[dx] = rw_nv12_map_y(src_y[(size_t)sy * src_ys + sx], rop);
		}
	}

	/* UV plane (half-resolution atomic 16-bit pairs; dy_start/dy_end are guaranteed even) */
	uint32_t duvw = dst_w >> 1;
	uint32_t duvh = dst_h >> 1;
	uint32_t suvw = src_w >> 1;
	uint32_t suvh = src_h >> 1;
	uint32_t ucx = crop_x >> 1;
	uint32_t ucy = crop_y >> 1;
	uint32_t ucw = crop_w >> 1;
	uint32_t uch = crop_h >> 1;
	uint32_t eff_duvw = swapped ? duvh : duvw;
	uint32_t eff_duvh = swapped ? duvw : duvh;

	for (uint32_t duy = dy_start >> 1; duy < (dy_end >> 1); duy++) {
		uint32_t edy = flip_v ? (duvh - 1u - duy) : duy;
		uint8_t *dp = dst_uv + (size_t)duy * dst_uvs;
		for (uint32_t dux = 0u; dux < duvw; dux++) {
			uint32_t edx = flip_h ? (duvw - 1u - dux) : dux;
			uint32_t ux, uy;
			if (rot == 0) {
				ux = edx; uy = edy;
			} else if (rot == 90) {
				ux = edy; uy = duvw - 1u - edx;
			} else if (rot == 180) {
				ux = duvw - 1u - edx; uy = duvh - 1u - edy;
			} else {
				ux = duvh - 1u - edy; uy = edx;
			}
			uint32_t sx = ucx + (uint32_t)(((uint64_t)ux * ucw + (eff_duvw >> 1)) / eff_duvw);
			uint32_t sy = ucy + (uint32_t)(((uint64_t)uy * uch + (eff_duvh >> 1)) / eff_duvh);
			if (sx >= suvw) sx = suvw - 1u;
			if (sy >= suvh) sy = suvh - 1u;
			const uint8_t *uvr = src_uv + (size_t)sy * src_uvs;
			rw_pxfer_st16(dp + (size_t)dux * 2u,
			    rw_nv12_map_uv_pair(rw_pxfer_ld16(uvr + (size_t)sx * 2u), rop));
		}
	}
}

struct rw_pxfer_job {
	const uint8_t               *src_y;
	size_t                       src_ys;
	const uint8_t               *src_uv;
	size_t                       src_uvs;
	uint32_t                     src_w;
	uint32_t                     src_h;
	uint32_t                     crop_x;
	uint32_t                     crop_y;
	uint32_t                     crop_w;
	uint32_t                     crop_h;
	uint8_t                     *dst_p0;   /* BGRA or NV12 Y */
	size_t                       dst_s0;
	uint8_t                     *dst_p1;   /* NULL (BGRA) or NV12 UV */
	size_t                       dst_s1;
	uint32_t                     dst_w;
	uint32_t                     dst_h;
	uint32_t                     dst_pf;
	enum rw_nv12_range_op        nv12_rop;
	struct rw_pxfer_color_coeffs coeffs;
	int                          rot_deg;
	bool                         flip_h;
	bool                         flip_v;
	int                          crop_mode;
	bool                         is_1to1;
	uint32_t                     pieces;
};

void
rw_pxfer_run_piece(void *ctx, size_t idx)
{
	const struct rw_pxfer_job *j = (const struct rw_pxfer_job *)ctx;
	uint32_t pieces = j->pieces > 0u ? j->pieces : 1u;
	uint32_t i = (uint32_t)idx;
	if (i >= pieces) {
		return;
	}
	int rot = rw_pxfer_norm_rot(j->rot_deg);
	const uint8_t *cy_src = j->src_y + (size_t)j->crop_y * j->src_ys + j->crop_x;
	const uint8_t *cuv_src = j->src_uv + (size_t)(j->crop_y >> 1) * j->src_uvs + j->crop_x;

	if (j->dst_pf == RW_PXFER_PF_BGRA) {
		if (j->is_1to1) {
			if (rot == 0 || rot == 180) {
				bool eff_fh = (rot == 180) ? !j->flip_h : j->flip_h;
				bool eff_fv = (rot == 180) ? !j->flip_v : j->flip_v;
				uint32_t chunk = ((j->crop_h + pieces - 1u) / pieces + 7u) & ~7u;
				uint32_t s0 = i * chunk;
				if (s0 >= j->crop_h) return;
				uint32_t s1 = (i + 1u == pieces || s0 + chunk > j->crop_h) ? j->crop_h : (s0 + chunk);
				rw_pxfer_nv12_to_bgra_1to1_0_180_slice(cy_src, j->src_ys, cuv_src, j->src_uvs,
				    j->crop_w, j->crop_h, j->dst_p0, j->dst_s0, &j->coeffs, eff_fh, eff_fv, s0, s1);
			} else {
				bool eff_fh = (rot == 270) ? !j->flip_h : j->flip_h;
				bool eff_fv = (rot == 270) ? !j->flip_v : j->flip_v;
				uint32_t chunk = ((j->crop_w + pieces - 1u) / pieces + 7u) & ~7u;
				uint32_t s0 = i * chunk;
				if (s0 >= j->crop_w) return;
				uint32_t s1 = (i + 1u == pieces || s0 + chunk > j->crop_w) ? j->crop_w : (s0 + chunk);
				rw_pxfer_nv12_to_bgra_1to1_90_270_slice(cy_src, j->src_ys, cuv_src, j->src_uvs,
				    j->crop_w, j->crop_h, j->dst_p0, j->dst_s0, &j->coeffs, eff_fh, eff_fv, s0, s1);
			}
			return;
		}
		uint32_t chunk = (j->dst_h + pieces - 1u) / pieces;
		uint32_t d0 = i * chunk;
		if (d0 >= j->dst_h) return;
		uint32_t d1 = (i + 1u == pieces || d0 + chunk > j->dst_h) ? j->dst_h : (d0 + chunk);
		rw_pxfer_nv12_to_bgra_scaled_slice(j->src_y, j->src_ys, j->src_uv, j->src_uvs,
		    j->src_w, j->src_h, j->crop_x, j->crop_y, j->crop_w, j->crop_h,
		    j->dst_p0, j->dst_s0, j->dst_w, j->dst_h,
		    &j->coeffs, rot, j->flip_h, j->flip_v, d0, d1);
		return;
	}

	/* NV12 -> NV12 (420f/420v) */
	if (j->is_1to1) {
		if (rot == 0 || rot == 180) {
			bool eff_fh = (rot == 180) ? !j->flip_h : j->flip_h;
			bool eff_fv = (rot == 180) ? !j->flip_v : j->flip_v;
			uint32_t chunk = ((j->crop_h + pieces - 1u) / pieces + 7u) & ~7u;
			uint32_t s0 = i * chunk;
			if (s0 >= j->crop_h) return;
			uint32_t s1 = (i + 1u == pieces || s0 + chunk > j->crop_h) ? j->crop_h : (s0 + chunk);
			rw_pxfer_nv12_to_nv12_1to1_0_180_slice(cy_src, j->src_ys, cuv_src, j->src_uvs,
			    j->crop_w, j->crop_h, j->dst_p0, j->dst_s0, j->dst_p1, j->dst_s1,
			    j->nv12_rop, eff_fh, eff_fv, s0, s1);
		} else {
			bool eff_fh = (rot == 270) ? !j->flip_h : j->flip_h;
			bool eff_fv = (rot == 270) ? !j->flip_v : j->flip_v;
			/* Align sx stripe to 16 so UV (sx>>1) aligns to 8 for disjoint NEON tiles */
			uint32_t chunk = ((j->crop_w + pieces - 1u) / pieces + 15u) & ~15u;
			uint32_t s0 = i * chunk;
			if (s0 >= j->crop_w) return;
			uint32_t s1 = (i + 1u == pieces || s0 + chunk > j->crop_w) ? j->crop_w : (s0 + chunk);
			rw_pxfer_nv12_to_nv12_1to1_90_270_slice(cy_src, j->src_ys, cuv_src, j->src_uvs,
			    j->crop_w, j->crop_h, j->dst_p0, j->dst_s0, j->dst_p1, j->dst_s1,
			    j->nv12_rop, eff_fh, eff_fv, s0, s1);
		}
		return;
	}
	uint32_t chunk = ((j->dst_h + pieces - 1u) / pieces + 1u) & ~1u;
	uint32_t d0 = i * chunk;
	if (d0 >= j->dst_h) return;
	uint32_t d1 = (i + 1u == pieces || d0 + chunk > j->dst_h) ? j->dst_h : (d0 + chunk);
	rw_pxfer_nv12_to_nv12_scaled_slice(j->src_y, j->src_ys, j->src_uv, j->src_uvs,
	    j->src_w, j->src_h, j->crop_x, j->crop_y, j->crop_w, j->crop_h,
	    j->dst_p0, j->dst_s0, j->dst_p1, j->dst_s1, j->dst_w, j->dst_h,
	    j->nv12_rop, rot, j->flip_h, j->flip_v, d0, d1);
}

bool
rw_pxfer_prepare_ex(struct rw_pxfer_job *job,
    const uint8_t *src_y, size_t src_ys, const uint8_t *src_uv, size_t src_uvs,
    uint32_t src_w, uint32_t src_h, uint32_t src_pf, enum rw_pxfer_matrix mat,
    uint8_t *dst_p0, size_t dst_s0, uint8_t *dst_p1, size_t dst_s1,
    uint32_t dst_w, uint32_t dst_h, uint32_t dst_pf,
    int rot_deg, bool flip_h, bool flip_v, int crop_mode,
    bool has_custom_crop, double crop_x, double crop_y, double crop_w, double crop_h,
    uint32_t pieces)
{
	if (job == NULL || src_y == NULL || src_uv == NULL || dst_p0 == NULL) {
		return false;
	}
	if (!rw_pxfer_is_nv12(src_pf)) {
		return false;
	}
	bool dst_bgra = (dst_pf == RW_PXFER_PF_BGRA);
	bool dst_nv12 = rw_pxfer_is_nv12(dst_pf);
	if (!dst_bgra && !dst_nv12) {
		return false;
	}
	if (src_w < 2u || src_h < 2u || (src_w & 1u) != 0u || (src_h & 1u) != 0u ||
	    dst_w < 2u || dst_h < 2u) {
		return false;
	}
	if (dst_nv12 && (dst_p1 == NULL || (dst_w & 1u) != 0u || (dst_h & 1u) != 0u)) {
		return false;
	}
	if (src_ys < (size_t)src_w || src_uvs < (size_t)src_w) {
		return false;
	}
	if (dst_bgra) {
		if (dst_s0 < (size_t)dst_w * 4u) return false;
	} else {
		if (dst_s0 < (size_t)dst_w || dst_s1 < (size_t)dst_w) return false;
	}
	int rot = rw_pxfer_norm_rot(rot_deg);
	if (rot != 0 && rot != 90 && rot != 180 && rot != 270) {
		return false;
	}
	if (crop_mode < 0 || crop_mode > 1) {
		return false;
	}

	uint32_t cx = 0u, cy = 0u, cw = src_w, ch = src_h;
	rw_pxfer_resolve_crop_rect(src_w, src_h, dst_w, dst_h, rot, crop_mode,
	    has_custom_crop, crop_x, crop_y, crop_w, crop_h, &cx, &cy, &cw, &ch);
	bool swapped = (rot == 90 || rot == 270);
	bool is_1to1 = swapped ? (cw == dst_h && ch == dst_w) : (cw == dst_w && ch == dst_h);

	memset(job, 0, sizeof(*job));
	job->src_y = src_y;
	job->src_ys = src_ys;
	job->src_uv = src_uv;
	job->src_uvs = src_uvs;
	job->src_w = src_w;
	job->src_h = src_h;
	job->crop_x = cx;
	job->crop_y = cy;
	job->crop_w = cw;
	job->crop_h = ch;
	job->dst_p0 = dst_p0;
	job->dst_s0 = dst_s0;
	job->dst_p1 = dst_p1;
	job->dst_s1 = dst_s1;
	job->dst_w = dst_w;
	job->dst_h = dst_h;
	job->dst_pf = dst_pf;
	if (dst_nv12) {
		if (src_pf == dst_pf) job->nv12_rop = RW_NV12_RANGE_COPY;
		else if (src_pf == RW_PXFER_PF_420F) job->nv12_rop = RW_NV12_RANGE_F2V;
		else job->nv12_rop = RW_NV12_RANGE_V2F;
	} else {
		job->coeffs = rw_pxfer_coeffs_for(src_pf, mat);
	}
	job->rot_deg = rot;
	job->flip_h = flip_h;
	job->flip_v = flip_v;
	job->crop_mode = crop_mode;
	job->is_1to1 = is_1to1;
	job->pieces = pieces > 0u ? pieces : 1u;
	return true;
}

bool
rw_pxfer_nv12_to_bgra_prepare(struct rw_pxfer_job *job,
    const uint8_t *src_y, size_t src_ys, const uint8_t *src_uv, size_t src_uvs,
    uint32_t src_w, uint32_t src_h, uint32_t src_pf, enum rw_pxfer_matrix mat,
    uint8_t *dst_bgra, size_t dst_stride, uint32_t dst_w, uint32_t dst_h,
    int rot_deg, bool flip_h, bool flip_v, int crop_mode, uint32_t pieces)
{
	return rw_pxfer_prepare_ex(job, src_y, src_ys, src_uv, src_uvs,
	    src_w, src_h, src_pf, mat, dst_bgra, dst_stride, NULL, 0u,
	    dst_w, dst_h, RW_PXFER_PF_BGRA, rot_deg, flip_h, flip_v, crop_mode,
	    false, 0.0, 0.0, 0.0, 0.0, pieces);
}

bool
rw_pxfer_nv12_to_bgra(
    const uint8_t *src_y, size_t src_ys, const uint8_t *src_uv, size_t src_uvs,
    uint32_t src_w, uint32_t src_h, uint32_t src_pf, enum rw_pxfer_matrix mat,
    uint8_t *dst_bgra, size_t dst_stride, uint32_t dst_w, uint32_t dst_h,
    int rot_deg, bool flip_h, bool flip_v, int crop_mode, uint32_t pieces)
{
	struct rw_pxfer_job job;
	if (!rw_pxfer_nv12_to_bgra_prepare(&job, src_y, src_ys, src_uv, src_uvs,
	    src_w, src_h, src_pf, mat, dst_bgra, dst_stride, dst_w, dst_h,
	    rot_deg, flip_h, flip_v, crop_mode, pieces)) {
		return false;
	}
	for (uint32_t i = 0u; i < job.pieces; i++) {
		rw_pxfer_run_piece(&job, i);
	}
	return true;
}

bool
rw_pxfer_nv12_to_nv12(
    const uint8_t *src_y, size_t src_ys, const uint8_t *src_uv, size_t src_uvs,
    uint32_t src_w, uint32_t src_h, uint32_t src_pf,
    uint8_t *dst_y, size_t dst_ys, uint8_t *dst_uv, size_t dst_uvs,
    uint32_t dst_w, uint32_t dst_h, uint32_t dst_pf,
    int rot_deg, bool flip_h, bool flip_v, int crop_mode,
    bool has_custom_crop, double crop_x, double crop_y, double crop_w, double crop_h,
    uint32_t pieces)
{
	struct rw_pxfer_job job;
	if (!rw_pxfer_prepare_ex(&job, src_y, src_ys, src_uv, src_uvs,
	    src_w, src_h, src_pf, RW_PXFER_MATRIX_BT709,
	    dst_y, dst_ys, dst_uv, dst_uvs, dst_w, dst_h, dst_pf,
	    rot_deg, flip_h, flip_v, crop_mode,
	    has_custom_crop, crop_x, crop_y, crop_w, crop_h, pieces)) {
		return false;
	}
	for (uint32_t i = 0u; i < job.pieces; i++) {
		rw_pxfer_run_piece(&job, i);
	}
	return true;
}

/* ============================================================================
 * Wave 10: 23G90 CMCapture ISPHardwareCharacteristics Alignment (ARKit -11872)
 *
 * Root cause (disassembly-verified on 23G90 AVFCapture + CMCapture):
 *   loader.c reports chip-id=0x8015 (A11 / H10 -> platformID=4). In CMCapture's
 *   _fcp_reconfigurePlatformWithOverride(4, 5), the 36-byte global
 *   ISPHardwareCharacteristics struct (9 x uint32_t) is zeroed and NOT populated
 *   for platformID <= 4. For every format with MultiCamSupported=YES (Wave 7's
 *   3 ARKit 60fps binned formats), _csu_createSourceFormatDictFromDeviceFormat
 *   divides sensor pixel rate by (fe_ppc * fe_clk1 * 1e6) == 0 -> HardwareCost=+Inf
 *   and ISPPowerConsumption=(+Inf * 0.0f) == NaN. AVCaptureMultiCamSession then
 *   computes hardwareCost=+Inf > 1.0 and fails -[AVCaptureSession _buildAndRunGraph:]
 *   with AVFoundationErrorDomain Code=-11872 (overcost).
 *
 * Fix: populate ONLY the zeroed 36-byte ISPHardwareCharacteristics struct with
 *   exact V53 (iPhone18,1 / platformID=12) values from 23G90 CMCapture, leaving
 *   platformID=4, FigCapturePlatformSupportsExclaves()=0, and all 4 compression
 *   flags=0 completely untouched.
 * ============================================================================ */
/* REDWOOD_ISP_CHARS_W10_CORE_BEGIN */
struct rw_isp_hw_chars {
	uint32_t fe_ppc;        /* front-end pixels/clock (V53: 4) */
	uint32_t fe_clk0_mhz;   /* front-end clock tier 0 (V53: 360) */
	uint32_t fe_clk1_mhz;   /* front-end clock tier 1 used by HardwareCost (V53: 475) */
	uint32_t fe_clk2_mhz;   /* front-end clock tier 2 (V53: 600) */
	uint32_t be_ppc;        /* back-end pixels/clock (V53: 4) */
	uint32_t be_clk0_mhz;   /* back-end clock tier 0 (V53: 356) */
	uint32_t be_clk1_mhz;   /* back-end clock tier 1 used by HardwareCost (V53: 475) */
	uint32_t be_clk2_mhz;   /* back-end clock tier 2 (V53: 600) */
	uint32_t max_power_mw;  /* ISP max power budget in mW (V53: 800) */
};

_Static_assert(sizeof(struct rw_isp_hw_chars) == 36u, "rw_isp_hw_chars must match 23G90 CMCapture 36-byte struct");

static const struct rw_isp_hw_chars RW_V53_ISP_HW_CHARS __attribute__((unused)) = {
	4u, 360u, 475u, 600u,
	4u, 356u, 475u, 600u,
	800u,
};

static inline bool __attribute__((unused))
rw_isp_hw_chars_is_zero(const struct rw_isp_hw_chars *c)
{
	if (c == NULL) {
		return false;
	}
	return c->fe_ppc == 0u && c->fe_clk0_mhz == 0u && c->fe_clk1_mhz == 0u && c->fe_clk2_mhz == 0u &&
	    c->be_ppc == 0u && c->be_clk0_mhz == 0u && c->be_clk1_mhz == 0u && c->be_clk2_mhz == 0u &&
	    c->max_power_mw == 0u;
}

static inline bool __attribute__((unused))
rw_arm64_decode_uncond_branch(uintptr_t pc, uint32_t insn, uintptr_t *target_out)
{
	if (target_out == NULL || (insn & 0xfc000000u) != 0x14000000u) {
		return false;
	}
	uint64_t u26 = (uint64_t)(insn & 0x03ffffffu);
	if ((u26 & (1ull << 25)) != 0ull) {
		u26 |= ~0x03ffffffull;
	}
	uint64_t delta = u26 << 2;
	if ((u26 & (1ull << 63)) == 0ull) {
		if ((uint64_t)pc > UINT64_MAX - delta) {
			return false;
		}
	} else {
		uint64_t neg = 0ull - delta;
		if ((uint64_t)pc < neg) {
			return false;
		}
	}
	*target_out = (uintptr_t)((uint64_t)pc + delta);
	return true;
}

static inline bool __attribute__((unused))
rw_arm64_decode_adrp_page(uintptr_t pc, uint32_t i_adrp, uint32_t expected_rd, uintptr_t *page_out)
{
	if (page_out == NULL || (i_adrp & 0x9f00001fu) != (0x90000000u | (expected_rd & 0x1fu))) {
		return false;
	}
	uint64_t u21 = (uint64_t)((((i_adrp >> 5) & 0x7ffffu) << 2) | ((i_adrp >> 29) & 0x3u));
	if ((u21 & (1ull << 20)) != 0ull) {
		u21 |= ~0x1fffffull;
	}
	uint64_t delta = u21 << 12;
	uint64_t base_page = (uint64_t)(pc & ~(uintptr_t)0xfffu);
	if ((u21 & (1ull << 63)) == 0ull) {
		if (base_page > UINT64_MAX - delta) {
			return false;
		}
	} else {
		uint64_t neg = 0ull - delta;
		if (base_page < neg) {
			return false;
		}
	}
	*page_out = (uintptr_t)(base_page + delta);
	return true;
}

/* Decode `adrp x8, page; ldr w0, [x8, #imm12*4]; ret` (23G90 _FigCapturePlatformIdentifier + 0x10). */
static inline bool __attribute__((unused))
rw_arm64_decode_fcp_id_addr(uintptr_t fn_pc, const uint32_t *insns, size_t n_insns,
    uintptr_t *page_out, uintptr_t *id_addr_out)
{
	if (insns == NULL || n_insns < 7u || page_out == NULL || id_addr_out == NULL) {
		return false;
	}
	if ((uint64_t)fn_pc > UINT64_MAX - 0x10ull) {
		return false;
	}
	/* +0x10 (insns[4..6]): adrp x8, page; ldr w0, [x8, #imm12*4]; ret */
	uintptr_t page = 0;
	if (!rw_arm64_decode_adrp_page((uintptr_t)((uint64_t)fn_pc + 0x10ull), insns[4], 8u, &page)) {
		return false;
	}
	uint32_t i_ldr = insns[5];
	uint32_t i_ret = insns[6];
	if ((i_ldr & 0xffc003ffu) != 0xb9400100u || i_ret != 0xd65f03c0u) {
		return false;
	}
	uint64_t off = (uint64_t)((i_ldr >> 10) & 0xfffu) * 4ull;
	if ((uint64_t)page > UINT64_MAX - off) {
		return false;
	}
	*page_out = page;
	*id_addr_out = (uintptr_t)((uint64_t)page + off);
	return true;
}

/* Follow _FigCapturePlatformReconfigure tail `b _fcp_reconfigurePlatformWithOverride`. */
static inline bool __attribute__((unused))
rw_arm64_find_fcp_reconf_target(uintptr_t reconf_pc, const uint32_t *insns, size_t n_insns,
    uintptr_t *target_out)
{
	if (insns == NULL || target_out == NULL) {
		return false;
	}
	size_t limit = n_insns < 24u ? n_insns : 24u;
	if ((uint64_t)reconf_pc > UINT64_MAX - (uint64_t)limit * 4ull) {
		return false;
	}
	for (size_t i = 0; i < limit; i++) {
		uintptr_t tgt = 0;
		if (rw_arm64_decode_uncond_branch((uintptr_t)((uint64_t)reconf_pc + (uint64_t)i * 4ull), insns[i], &tgt)) {
			/* Skip short intra-function backward branch at the cold stub (+0x50). */
			if (tgt < reconf_pc || tgt >= (uintptr_t)((uint64_t)reconf_pc + (uint64_t)limit * 4ull)) {
				*target_out = tgt;
				return true;
			}
		}
	}
	return false;
}

/* Locate the 36-byte ISPHardwareCharacteristics global zeroed in _fcp_reconfigurePlatformWithOverride:
 *   adrp x8, page; add x8, x8, #imm12; movi.2d v0, #0; stp q0, q0, [x8]; str wzr, [x8, #0x20]
 * Cross-checked against FigCapturePlatformIdentifier's __MergedGlobals BSS page. */
static inline bool __attribute__((unused))
rw_arm64_find_fcp_isp_chars_addr(uintptr_t override_pc, const uint32_t *insns, size_t n_insns,
    uintptr_t expected_page, uintptr_t plat_id_addr, uintptr_t *chars_addr_out)
{
	if (insns == NULL || n_insns < 5u || chars_addr_out == NULL) {
		return false;
	}
	size_t limit = n_insns < 48u ? n_insns : 48u;
	if ((uint64_t)override_pc > UINT64_MAX - (uint64_t)limit * 4ull) {
		return false;
	}
	for (size_t i = 0; i + 4u < limit; i++) {
		uintptr_t page = 0;
		if (!rw_arm64_decode_adrp_page((uintptr_t)((uint64_t)override_pc + (uint64_t)i * 4ull), insns[i], 8u, &page)) {
			continue;
		}
		uint32_t i_add = insns[i + 1u];
		uint32_t i_movi = insns[i + 2u];
		uint32_t i_stp = insns[i + 3u];
		uint32_t i_str = insns[i + 4u];
		/* add x8, x8, #imm12 (sh=0): 0x91000108 mask 0xffc003ff */
		if ((i_add & 0xffc003ffu) != 0x91000108u) {
			continue;
		}
		if (i_movi != 0x6f00e400u || i_stp != 0xad000100u || i_str != 0xb900211fu) {
			continue;
		}
		uint64_t off = (uint64_t)((i_add >> 10) & 0xfffu);
		if ((uint64_t)page > UINT64_MAX - off || (uint64_t)page + off > UINT64_MAX - sizeof(struct rw_isp_hw_chars)) {
			return false;
		}
		uintptr_t addr = (uintptr_t)((uint64_t)page + off);
		if (expected_page != 0u && page != expected_page) {
			return false;
		}
		if (plat_id_addr != 0u && (addr == plat_id_addr ||
		    (addr < plat_id_addr && addr + sizeof(struct rw_isp_hw_chars) > plat_id_addr))) {
			return false;
		}
		*chars_addr_out = addr;
		return true;
	}
	return false;
}

/* Exact 1:1 mirror of 23G90 _csu_createSourceFormatDictFromDeviceFormat (0x1aeb939f4..0x1aeb93a68).
 * Uses explicit IEEE-754 +Inf when fe_rate/be_rate == 0 (matching ARM64 fdiv by 0.0f without UBSan trap)
 * and overflow-safe double rate/pixel products (exact for all real ISP/sensor rates <= 2^53). */
static inline float __attribute__((unused))
rw_isp_hw_chars_compute_hardware_cost(const struct rw_isp_hw_chars *c,
    uint32_t crop_w, uint32_t crop_h, uint32_t h_bin, uint32_t max_fps)
{
	if (c == NULL || max_fps == 0u) {
		return __builtin_inff();
	}
	uint32_t hb = h_bin > 0u ? h_bin : 1u;
	double fe_rate = (double)c->fe_ppc * (double)c->fe_clk1_mhz * 1000000.0;
	double be_rate = (double)c->be_ppc * (double)c->be_clk1_mhz * 1000000.0;
	if (!(fe_rate > 0.0) || !(be_rate > 0.0)) {
		return __builtin_inff();
	}
	double fe_px = (double)crop_w * (double)crop_h * (double)max_fps;
	double be_px = (double)(crop_w / hb) * (double)crop_h * (double)max_fps;
	float s0 = (float)(fe_px / fe_rate);
	float s1 = (float)(be_px / be_rate);
	float s9 = s0 > s1 ? s0 : s1;
	return s9 / (float)max_fps;
}

/* Exact 1:1 mirror of 23G90 ISPPowerConsumption tail (0x1aeb93b1c..0x1aeb93b34). */
static inline float __attribute__((unused))
rw_isp_hw_chars_compute_isp_power(const struct rw_isp_hw_chars *c,
    uint32_t crop_w, uint32_t crop_h, uint32_t h_bin, uint32_t max_fps, float bw_power_mw)
{
	float hw_per_fps = rw_isp_hw_chars_compute_hardware_cost(c, crop_w, crop_h, h_bin, max_fps);
	if (c == NULL || max_fps == 0u) {
		return __builtin_nanf("");
	}
	float s9 = hw_per_fps * (float)max_fps;
	float max_pwr = (float)c->max_power_mw;
	return (s9 * max_pwr + bw_power_mw) / (float)max_fps;
}
/* REDWOOD_ISP_CHARS_W10_CORE_END */

#ifndef REDWOOD_PXFER_HOST_TEST

#include <CoreFoundation/CoreFoundation.h>
#include <CoreMedia/CoreMedia.h>
#include <CoreVideo/CoreVideo.h>
#include <IOSurface/IOSurfaceRef.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach_time.h>
#include <math.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <os/lock.h>
#include <pthread.h>
#include <ptrauth.h>
#include <stdarg.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>

#define STRIP_FN(p) ((uintptr_t)ptrauth_strip((void *)(p), ptrauth_key_function_pointer))

/* REDWOOD_LOG_W14_CORE_BEGIN */
/*
 * Wave 14 Bounded Log Rotation & Rate-Limit State Machine (portable C11, zero heap allocations):
 * Keeps /tmp/cameracaptured.log strictly <= cap_bytes (256 KiB) without ever going permanently
 * blind after filling once:
 *   - Seeds byte counter from initial fstat(fd).st_size on process start/restart.
 *   - On overflow of a regular file with >= min_rotate_ns (60 s) elapsed since previous rotation,
 *     signals RW_LOG_ROTATE_AND_WRITE (caller ftruncate(fd, 0) + lseek(fd, 0, SEEK_SET) + 1-line
 *     rotation banner + current line).
 *   - During burst cooldown (< 60 s) or on non-regular fds, throttles cleanly and tracks dropped
 *     lines/bytes so the next rotation banner reports exact drop telemetry.
 */
#define REDWOOD_LOG_CAP_BYTES              (256u * 1024u)
#define REDWOOD_LOG_ROTATE_MIN_INTERVAL_NS 60000000000ULL /* 60 s */

enum rw_log_action {
	RW_LOG_WRITE            = 0,
	RW_LOG_ROTATE_AND_WRITE = 1,
	RW_LOG_DROP_THROTTLED   = 2,
};

struct rw_log_budget {
	size_t   cap_bytes;
	uint64_t min_rotate_ns;
	size_t   cur_bytes;
	uint64_t last_rotate_ns;
	uint64_t rotations;
	uint64_t dropped_lines;
	uint64_t dropped_bytes;
	bool     is_regular_file;
	bool     have_rotated;
};

static void
rw_log_budget_init(struct rw_log_budget *b, size_t cap_bytes, uint64_t min_rotate_ns,
    size_t initial_size, bool is_regular_file)
{
	if (b == NULL) {
		return;
	}
	memset(b, 0, sizeof(*b));
	b->cap_bytes = cap_bytes > 0u ? cap_bytes : REDWOOD_LOG_CAP_BYTES;
	b->min_rotate_ns = min_rotate_ns;
	b->cur_bytes = initial_size;
	b->is_regular_file = is_regular_file;
}

static enum rw_log_action
rw_log_budget_decide(struct rw_log_budget *b, size_t len, uint64_t now_ns,
    uint64_t *dropped_lines_out, uint64_t *dropped_bytes_out, uint64_t *gen_out)
{
	if (b == NULL || len == 0u) {
		return RW_LOG_DROP_THROTTLED;
	}
	if (len > b->cap_bytes) {
		b->dropped_lines++;
		b->dropped_bytes += len;
		return RW_LOG_DROP_THROTTLED;
	}
	if (b->cur_bytes <= b->cap_bytes && len <= b->cap_bytes - b->cur_bytes) {
		b->cur_bytes += len;
		return RW_LOG_WRITE;
	}
	bool cooldown_ok = !b->have_rotated ||
	    (now_ns >= b->last_rotate_ns && (now_ns - b->last_rotate_ns) >= b->min_rotate_ns);
	if (b->is_regular_file && cooldown_ok) {
		if (dropped_lines_out != NULL) *dropped_lines_out = b->dropped_lines;
		if (dropped_bytes_out != NULL) *dropped_bytes_out = b->dropped_bytes;
		b->rotations++;
		if (gen_out != NULL) *gen_out = b->rotations;
		b->dropped_lines = 0ULL;
		b->dropped_bytes = 0ULL;
		b->cur_bytes = len;
		b->last_rotate_ns = now_ns;
		b->have_rotated = true;
		return RW_LOG_ROTATE_AND_WRITE;
	}
	b->dropped_lines++;
	b->dropped_bytes += len;
	return RW_LOG_DROP_THROTTLED;
}

static void
rw_log_budget_account_banner(struct rw_log_budget *b, size_t banner_len)
{
	if (b == NULL) {
		return;
	}
	if (b->cur_bytes <= b->cap_bytes && banner_len <= b->cap_bytes - b->cur_bytes) {
		b->cur_bytes += banner_len;
	} else {
		b->cur_bytes = b->cap_bytes;
	}
}
/* REDWOOD_LOG_W14_CORE_END */

/* REDWOOD_TORCH_W16_RECOVERY_BEGIN */
/*
 * Wave 16 Deterministic Torch Thermal-Throttle & Rapid-Teardown/Reentry Recovery FSM
 * (portable C11, zero heap allocations, host dual-compiler ASan+UBSan+TSan testable):
 *   - Monotonic generation counter ensures a stale in-flight ON write can never resurrect the
 *     flashlight after a concurrent teardown/OFF (fl_take_back or rapid toggle).
 *   - Thermal/hardware faults trigger exponential cooldown (2s->5s->15s->30s), mark
 *     need_off_reset=true (syncs kernel redwood_torch.c waiting_for_off before next ON), and
 *     soft-cap the first recovery ON to 500/1000 before restoring full 1000/1000 brightness.
 *   - OFF (level == 0) and teardown ALWAYS bypass thermal cooldown immediately.
 *   - EBADF/EPIPE/ENXIO faults trigger deterministic fd close+reopen on the next attempt.
 */
#define RW_TORCH_W16_MAX_LEVEL        1000u
#define RW_TORCH_W16_THERMAL_SOFT_CAP 500u

enum rw_torch_op_kind {
	RW_TORCH_OP_DENY_COOLDOWN    = 0,
	RW_TORCH_OP_WRITE            = 1,
	RW_TORCH_OP_RESET_THEN_WRITE = 2,
};

struct rw_torch_fsm {
	uint32_t applied_level;
	uint64_t generation;
	uint32_t fault_streak;
	uint64_t cooldown_until_ns;
	bool     thermal_throttled;
	bool     need_off_reset;
	uint64_t suppressed_on;
	uint64_t reentry_aborts;
	uint64_t recoveries;
};

struct rw_torch_plan {
	enum rw_torch_op_kind kind;
	uint64_t              op_gen;
	uint32_t              target_level;
};

static void
rw_torch_fsm_init(struct rw_torch_fsm *f)
{
	if (f != NULL) {
		memset(f, 0, sizeof(*f));
	}
}

static bool
rw_torch_sanitize_float_level(float raw, uint32_t *thousandths_out)
{
	if (thousandths_out != NULL) {
		*thousandths_out = 0u;
	}
	if (!isfinite(raw)) {
		return false;
	}
	float clamped = raw < 0.0f ? 0.0f : (raw > 1.0f ? 1.0f : raw);
	uint32_t val = (uint32_t)(clamped * 1000.0f + 0.5f);
	if (val > RW_TORCH_W16_MAX_LEVEL) {
		val = RW_TORCH_W16_MAX_LEVEL;
	}
	if (thousandths_out != NULL) {
		*thousandths_out = val;
	}
	return true;
}

static void
rw_torch_fsm_begin(struct rw_torch_fsm *f, uint32_t req_level, bool is_teardown,
    uint64_t now_ns, struct rw_torch_plan *plan_out)
{
	if (plan_out != NULL) {
		memset(plan_out, 0, sizeof(*plan_out));
	}
	if (f == NULL || plan_out == NULL) {
		return;
	}
	uint32_t lvl = req_level > RW_TORCH_W16_MAX_LEVEL ? RW_TORCH_W16_MAX_LEVEL : req_level;
	if (is_teardown || lvl == 0u) {
		/* Unconditional OFF/teardown bypasses thermal cooldown & invalidates any older ON op. */
		f->generation++;
		f->need_off_reset = false;
		plan_out->kind = RW_TORCH_OP_WRITE;
		plan_out->op_gen = f->generation;
		plan_out->target_level = 0u;
		return;
	}
	if (f->cooldown_until_ns != 0ULL && now_ns < f->cooldown_until_ns) {
		f->suppressed_on++;
		plan_out->kind = RW_TORCH_OP_DENY_COOLDOWN;
		plan_out->op_gen = f->generation;
		plan_out->target_level = 0u;
		return;
	}
	f->generation++;
	uint32_t eff = lvl;
	if (f->thermal_throttled && eff > RW_TORCH_W16_THERMAL_SOFT_CAP) {
		eff = RW_TORCH_W16_THERMAL_SOFT_CAP;
	}
	plan_out->kind = f->need_off_reset ? RW_TORCH_OP_RESET_THEN_WRITE : RW_TORCH_OP_WRITE;
	plan_out->op_gen = f->generation;
	plan_out->target_level = eff;
}

static bool
rw_torch_fsm_commit(struct rw_torch_fsm *f, uint64_t op_gen, uint32_t target_level,
    bool io_ok, int err_code, uint64_t now_ns, bool *reopen_fd_out, bool *need_quiesce_off_out)
{
	static const uint64_t backoff_ns[4] = {
		2000000000ULL, 5000000000ULL, 15000000000ULL, 30000000000ULL
	};
	if (reopen_fd_out != NULL) *reopen_fd_out = false;
	if (need_quiesce_off_out != NULL) *need_quiesce_off_out = false;
	if (f == NULL) {
		return false;
	}
	if (!io_ok && (err_code == EBADF || err_code == EPIPE || err_code == ENXIO)) {
		if (reopen_fd_out != NULL) {
			*reopen_fd_out = true;
		}
	}
	/* Reentry / rapid-teardown guard: a newer generation superseded this op while in flight. */
	if (op_gen != f->generation) {
		f->reentry_aborts++;
		if (io_ok && target_level > 0u && f->applied_level == 0u) {
			if (need_quiesce_off_out != NULL) {
				*need_quiesce_off_out = true;
			}
		}
		return false;
	}
	if (io_ok) {
		f->applied_level = target_level;
		if (target_level == 0u) {
			f->need_off_reset = false;
		} else {
			if (f->fault_streak > 0u || f->thermal_throttled) {
				f->recoveries++;
			}
			f->fault_streak = 0u;
			f->cooldown_until_ns = 0ULL;
			f->thermal_throttled = false;
			f->need_off_reset = false;
		}
		return true;
	}
	if (target_level > 0u) {
		uint32_t idx = f->fault_streak > 3u ? 3u : f->fault_streak;
		if (f->fault_streak < UINT32_MAX) {
			f->fault_streak++;
		}
		uint64_t dur = backoff_ns[idx];
		f->cooldown_until_ns = (now_ns <= UINT64_MAX - dur) ? (now_ns + dur) : UINT64_MAX;
		f->thermal_throttled = true;
		f->need_off_reset = true;
		f->applied_level = 0u;
	}
	return false;
}
/* REDWOOD_TORCH_W16_RECOVERY_END */

static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
static struct rw_log_budget g_log_budget;
static bool g_log_budget_inited;
static int g_log_file_fd = -2; /* -2 uninitialized, -1 unavailable/unused, >=0 fallback file */
static int g_log_reg_fd = -1;  /* regular file fd eligible for bounded ftruncate rotation */

void redwood_media_log_line(const char *buf, size_t len);

void
redwood_media_log_line(const char *buf, size_t len)
{
	if (buf == NULL || len == 0) {
		return;
	}
	pthread_mutex_lock(&g_log_lock);
	if (g_log_file_fd == -2) {
		struct stat st;
		size_t init_sz = 0u;
		const char *prog = getprogname();
		g_log_reg_fd = -1;
		if (prog != NULL && strcmp(prog, "Camera") == 0) {
			const char *td = getenv("TMPDIR");
			if (td != NULL && td[0] != '\0') {
				char p[256];
				snprintf(p, sizeof(p), "%s/redwood_camui.log", td);
				g_log_file_fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
				if (g_log_file_fd >= 0 && fstat(g_log_file_fd, &st) == 0 && S_ISREG(st.st_mode)) {
					g_log_reg_fd = g_log_file_fd;
					init_sz = st.st_size > 0 ? (size_t)st.st_size : 0u;
				}
			} else {
				g_log_file_fd = -1;
			}
		} else if (fstat(2, &st) == 0 && S_ISREG(st.st_mode)) {
			/* launchd StandardErrorPath already points fd 2 at /tmp/cameracaptured.log */
			g_log_file_fd = -1;
			g_log_reg_fd = 2;
			init_sz = st.st_size > 0 ? (size_t)st.st_size : 0u;
		} else {
			g_log_file_fd = open("/tmp/cameracaptured.log", O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
			if (g_log_file_fd >= 0 && fstat(g_log_file_fd, &st) == 0 && S_ISREG(st.st_mode)) {
				g_log_reg_fd = g_log_file_fd;
				init_sz = st.st_size > 0 ? (size_t)st.st_size : 0u;
			}
		}
		rw_log_budget_init(&g_log_budget, REDWOOD_LOG_CAP_BYTES,
		    REDWOOD_LOG_ROTATE_MIN_INTERVAL_NS, init_sz, g_log_reg_fd >= 0);
		g_log_budget_inited = true;
	}
	if (!g_log_budget_inited) {
		rw_log_budget_init(&g_log_budget, REDWOOD_LOG_CAP_BYTES,
		    REDWOOD_LOG_ROTATE_MIN_INTERVAL_NS, 0u, g_log_reg_fd >= 0);
		g_log_budget_inited = true;
	}
	uint64_t now_ns = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
	uint64_t drop_lines = 0ULL, drop_bytes = 0ULL, gen = 0ULL;
	enum rw_log_action act = rw_log_budget_decide(&g_log_budget, len, now_ns,
	    &drop_lines, &drop_bytes, &gen);
	if (act == RW_LOG_DROP_THROTTLED) {
		pthread_mutex_unlock(&g_log_lock);
		return;
	}
	if (act == RW_LOG_ROTATE_AND_WRITE) {
		if (g_log_reg_fd >= 0 && ftruncate(g_log_reg_fd, 0) == 0) {
			(void)lseek(g_log_reg_fd, 0, SEEK_SET);
			char banner[128];
			int bn = snprintf(banner, sizeof(banner),
			    "redwood: log: rotated gen=%llu (cap=%uB dropped=%llu lines/%lluB)\n",
			    (unsigned long long)gen, (unsigned)REDWOOD_LOG_CAP_BYTES,
			    (unsigned long long)drop_lines, (unsigned long long)drop_bytes);
			if (bn > 0) {
				size_t blen = (size_t)(bn >= (int)sizeof(banner) ? (int)sizeof(banner) - 1 : bn);
				(void)write(2, banner, blen);
				if (g_log_file_fd >= 0) {
					(void)write(g_log_file_fd, banner, blen);
				}
				rw_log_budget_account_banner(&g_log_budget, blen);
			}
		} else {
			/* ftruncate unsupported on this fd: fall back cleanly to hard byte cap */
			g_log_budget.is_regular_file = false;
			g_log_budget.cur_bytes = g_log_budget.cap_bytes;
			pthread_mutex_unlock(&g_log_lock);
			return;
		}
	}
	(void)write(2, buf, len);
	if (g_log_file_fd >= 0) {
		(void)write(g_log_file_fd, buf, len);
	}
	pthread_mutex_unlock(&g_log_lock);
}

static void
say(const char *format, ...)
{
	char line[320];
	va_list ap;
	int n;

	va_start(ap, format);
	n = vsnprintf(line, sizeof(line), format, ap);
	va_end(ap);
	if (n > (int)sizeof(line) - 1) {
		n = (int)sizeof(line) - 1;
	}
	if (n > 0) {
		redwood_media_log_line(line, (size_t)n);
	}
}

#define DYLD_INTERPOSE(_replacement, _replacee) \
	__attribute__((used)) static struct { const void *replacement; const void *replacee; } \
	_interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = { \
		(const void *)(unsigned long)&_replacement, \
		(const void *)(unsigned long)&_replacee \
	};

#include "inject_media_mg.inc"

#define REDWOOD_VCP_HEVC_CFG_PATH "/redwood/lib/vcp_hevc.cfg"

/*
 * VCPHEVC.videocodec reads com.apple.VideoProcessing preferences via CFStringGetCStringPtr(),
 * which returns NULL on arm64e NSTaggedPointerString (including XPC-deserialized short keys like
 * "config", "threading", "max-threads"). Interpose com.apple.VideoProcessing reads in-process
 * and return a single static compile-time CFSTR("config") -> CFSTR("/redwood/lib/vcp_hevc.cfg")
 * pair (both non-tagged, world-readable inside cameracaptured's sandbox -> 3.7x faster, ~31 fps).
 */
static int g_vcp_cfg_state; /* 0=unknown, 1=present, -1=absent */

static CFDictionaryRef
redwood_vcp_prefs_dict(void)
{
	static CFDictionaryRef cached;
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

	pthread_mutex_lock(&lock);
	if (__atomic_load_n(&g_vcp_cfg_state, __ATOMIC_RELAXED) == 0) {
		if (access(REDWOOD_VCP_HEVC_CFG_PATH, R_OK) == 0) {
			const void *k = CFSTR("config");
			const void *v = CFSTR(REDWOOD_VCP_HEVC_CFG_PATH);

			cached = CFDictionaryCreate(kCFAllocatorDefault, &k, &v, 1,
			    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
			__atomic_store_n(&g_vcp_cfg_state, (cached != NULL) ? 1 : -1, __ATOMIC_RELEASE);
			if (cached != NULL) {
				say("redwood: media: VCPHEVC config active (%s)\n", REDWOOD_VCP_HEVC_CFG_PATH);
			}
		} else {
			__atomic_store_n(&g_vcp_cfg_state, -1, __ATOMIC_RELEASE);
		}
	}
	CFDictionaryRef out = cached != NULL ? (CFDictionaryRef)CFRetain(cached) : NULL;
	pthread_mutex_unlock(&lock);
	return out;
}

static bool
redwood_vcp_cfg_available(void)
{
	int st = __atomic_load_n(&g_vcp_cfg_state, __ATOMIC_ACQUIRE);
	if (st == 0) {
		CFDictionaryRef d = redwood_vcp_prefs_dict();
		if (d != NULL) {
			CFRelease(d);
			return true;
		}
		return false;
	}
	return st > 0;
}

static bool
is_vcp_domain(CFStringRef applicationID)
{
	return applicationID != NULL && CFEqual(applicationID, CFSTR("com.apple.VideoProcessing"));
}

static CFDictionaryRef
redwood_CFPreferencesCopyMultiple(CFArrayRef keysToFetch, CFStringRef applicationID,
    CFStringRef userName, CFStringRef hostName)
{
	if (is_vcp_domain(applicationID)) {
		CFDictionaryRef d = redwood_vcp_prefs_dict();
		if (d != NULL) {
			return d;
		}
	}
	return CFPreferencesCopyMultiple(keysToFetch, applicationID, userName, hostName);
}

static CFArrayRef
redwood_CFPreferencesCopyKeyList(CFStringRef applicationID, CFStringRef userName, CFStringRef hostName)
{
	if (is_vcp_domain(applicationID)) {
		CFDictionaryRef d = redwood_vcp_prefs_dict();
		if (d != NULL) {
			const void *k = CFSTR("config");
			CFRelease(d);
			return CFArrayCreate(kCFAllocatorDefault, &k, 1, &kCFTypeArrayCallBacks);
		}
	}
	return CFPreferencesCopyKeyList(applicationID, userName, hostName);
}

static CFPropertyListRef
redwood_CFPreferencesCopyAppValue(CFStringRef key, CFStringRef applicationID)
{
	if (is_vcp_domain(applicationID) && key != NULL && CFEqual(key, CFSTR("config")) &&
	    redwood_vcp_cfg_available()) {
		return CFRetain(CFSTR(REDWOOD_VCP_HEVC_CFG_PATH));
	}
	return CFPreferencesCopyAppValue(key, applicationID);
}

static CFPropertyListRef
redwood_CFPreferencesCopyValue(CFStringRef key, CFStringRef applicationID,
    CFStringRef userName, CFStringRef hostName)
{
	if (is_vcp_domain(applicationID) && key != NULL && CFEqual(key, CFSTR("config")) &&
	    redwood_vcp_cfg_available()) {
		return CFRetain(CFSTR(REDWOOD_VCP_HEVC_CFG_PATH));
	}
	return CFPreferencesCopyValue(key, applicationID, userName, hostName);
}

DYLD_INTERPOSE(redwood_CFPreferencesCopyMultiple, CFPreferencesCopyMultiple)
DYLD_INTERPOSE(redwood_CFPreferencesCopyKeyList, CFPreferencesCopyKeyList)
DYLD_INTERPOSE(redwood_CFPreferencesCopyAppValue, CFPreferencesCopyAppValue)
DYLD_INTERPOSE(redwood_CFPreferencesCopyValue, CFPreferencesCopyValue)

extern bool _os_feature_enabled_impl(const char *domain, const char *feature);
extern id MTLCreateSystemDefaultDevice(void);
extern int FigCapturePreloadShaders(void);
extern OSStatus redwood_camera_device_create(CFAllocatorRef allocator, CFDictionaryRef options, void **out);
extern OSStatus VTSessionSetProperty(CFTypeRef session, CFStringRef propertyKey, CFTypeRef propertyValue);
extern OSStatus VTSessionSetProperties(CFTypeRef session, CFDictionaryRef propertyDictionary);
extern void nx789j_vt_register_decoders(void);
extern void nx789j_vt_register_encoders(void);

__attribute__((visibility("default")))
void
nx789j_register_iris_video_decoders(void)
{
	nx789j_vt_register_decoders();
}

__attribute__((visibility("default")))
void
nx789j_register_iris_video_encoders(void)
{
	nx789j_vt_register_encoders();
}

static bool metal_left_alone;
static bool preload_shaders_allowed;

static bool
in_cameracaptured(void)
{
	const char *name = getprogname();

	return name != NULL && strcmp(name, "cameracaptured") == 0;
}

/*
 * Camera input is already coerced to 8-bit SDR ('420v', sRGB/BT.709), yet V53 movie
 * settings still pass HEVC_Main10_AutoLevel to VideoToolbox. Downgrading Main10 -> Main
 * inside cameracaptured keeps SDR recordings 8-bit ('420v'), accelerating software
 * VCPHEVC encoding and cutting Photos playback/thumbnail IOSurface memory in half.
 */
static bool hdr10_video_enabled(void);

static bool
is_hevc_main10_value(CFTypeRef val)
{
	return val != NULL && CFGetTypeID(val) == CFStringGetTypeID() &&
	    CFStringHasPrefix((CFStringRef)val, CFSTR("HEVC_Main10"));
}

static OSStatus
redwood_VTSessionSetProperty(CFTypeRef session, CFStringRef propertyKey, CFTypeRef propertyValue)
{
	if (in_cameracaptured() && !hdr10_video_enabled() && propertyKey != NULL &&
	    CFEqual(propertyKey, CFSTR("ProfileLevel")) && is_hevc_main10_value(propertyValue)) {
		static unsigned log_cnt;
		if (log_cnt++ < 8) {
			say("redwood: media: coerced VT ProfileLevel HEVC_Main10 -> HEVC_Main_AutoLevel (8-bit SDR)\n");
		}
		propertyValue = CFSTR("HEVC_Main_AutoLevel");
	}
	return VTSessionSetProperty(session, propertyKey, propertyValue);
}

static OSStatus
redwood_VTSessionSetProperties(CFTypeRef session, CFDictionaryRef propertyDictionary)
{
	if (in_cameracaptured() && !hdr10_video_enabled() && propertyDictionary != NULL) {
		CFTypeRef pv = CFDictionaryGetValue(propertyDictionary, CFSTR("ProfileLevel"));
		if (is_hevc_main10_value(pv)) {
			CFMutableDictionaryRef m = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, propertyDictionary);
			if (m != NULL) {
				static unsigned log_cnt;
				if (log_cnt++ < 8) {
					say("redwood: media: coerced VT Properties ProfileLevel HEVC_Main10 -> HEVC_Main_AutoLevel (8-bit SDR)\n");
				}
				CFDictionarySetValue(m, CFSTR("ProfileLevel"), CFSTR("HEVC_Main_AutoLevel"));
				OSStatus st = VTSessionSetProperties(session, m);
				CFRelease(m);
				return st;
			}
		}
	}
	return VTSessionSetProperties(session, propertyDictionary);
}
DYLD_INTERPOSE(redwood_VTSessionSetProperty, VTSessionSetProperty)
DYLD_INTERPOSE(redwood_VTSessionSetProperties, VTSessionSetProperties)

static int
my_FigCapturePreloadShaders(void)
{
	if (!preload_shaders_allowed && in_cameracaptured()) {
		say("torch26: skipped FigCapturePreloadShaders()\n");
		return 0;
	}
	return FigCapturePreloadShaders();
}
DYLD_INTERPOSE(my_FigCapturePreloadShaders, FigCapturePreloadShaders)

static bool
my_os_feature_enabled_impl(const char *domain, const char *feature)
{
	if (domain != NULL && feature != NULL &&
	    strcmp(domain, "CameraCapture") == 0 && strcmp(feature, "cameracaptured") == 0) {
		return true;
	}
	return _os_feature_enabled_impl(domain, feature);
}
DYLD_INTERPOSE(my_os_feature_enabled_impl, _os_feature_enabled_impl)

static id
my_MTLCreateSystemDefaultDevice(void)
{
	if (!metal_left_alone && in_cameracaptured()) {
		return NULL;
	}
	return MTLCreateSystemDefaultDevice();
}
DYLD_INTERPOSE(my_MTLCreateSystemDefaultDevice, MTLCreateSystemDefaultDevice)

static void *
my_dlopen(const char *path, int mode)
{
	if (!metal_left_alone && in_cameracaptured() && path != NULL && strstr(path, "RedwoodMetal") != NULL) {
		static bool said;
		if (!said) {
			said = true;
			say("redwood: media: blocked dlopen(%s) in cameracaptured (Path B1; mediamtl=1 to allow)\n", path);
		}
		return NULL;
	}
	return dlopen(path, mode);
}
DYLD_INTERPOSE(my_dlopen, dlopen)

static bool
boot_arg(const char *needle)
{
	char args[1024] = { 0 };
	size_t len = sizeof(args) - 1;

	if (sysctlbyname("kern.bootargs", args, &len, NULL, 0) != 0) {
		return false;
	}
	return strstr(args, needle) != NULL;
}

/* ---- Flashlight fallback (exact verified 23G90 CMCapture.framework addresses & selectors) ---------- */

#define FIG_FLASHLIGHT_CREATE_UNSLID 0x1aead35e4UL

static const struct { uintptr_t from, to; } flashlight_code[] = {
	{ 0x1ae9849e0UL, 0x1ae984c00UL }, /* flashlight_videoDeviceAvailabilityListener_block_invoke */
	{ 0x1ae986080UL, 0x1ae986240UL }, /* flashlight_teardownDevice */
	{ 0x1aead3c00UL, 0x1aead4650UL }, /* flashlight_IsAvailable / _setupDevice / _createDeviceAndStream */
};

static int torch_fd = -1;
static pthread_mutex_t g_torch_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_torch_io_lock = PTHREAD_MUTEX_INITIALIZER;
static struct rw_torch_fsm g_torch_fsm;
static bool g_torch_fsm_inited;
static bool camera_present;
static uintptr_t cm_slide;
static bool cm_slide_known;
static Class vendor_class, device_class, stream_class;
static IMP original_shared_vendor;
static IMP original_shared_vendor_with_func;
static unsigned torch_said;

static uint64_t
torch_now_ns(void)
{
	static mach_timebase_info_data_t tb;
	static dispatch_once_t once;

	dispatch_once(&once, ^{
		mach_timebase_info(&tb);
		if (tb.denom == 0u) {
			tb.numer = 1u;
			tb.denom = 1u;
		}
	});
	uint64_t t = mach_absolute_time();
	return (t / (uint64_t)tb.denom) * (uint64_t)tb.numer +
	    ((t % (uint64_t)tb.denom) * (uint64_t)tb.numer) / (uint64_t)tb.denom;
}

static void
resolve_cm_slide(void)
{
	static dispatch_once_t once;

	dispatch_once(&once, ^{
		void *sym = dlsym(RTLD_DEFAULT, "FigFlashlightCreate");
		if (sym != NULL) {
			uintptr_t addr = STRIP_FN(sym);
			cm_slide = addr - FIG_FLASHLIGHT_CREATE_UNSLID;
			__atomic_store_n(&cm_slide_known, true, __ATOMIC_RELEASE);
			say("torch26: CMCapture slide=%#lx (FigFlashlightCreate=%#lx)\n",
			    (unsigned long)cm_slide, (unsigned long)addr);
		}
	});
}

static int
flashlight_apply(uint32_t level, bool is_teardown)
{
	uint64_t now_ns = torch_now_ns();
	struct rw_torch_plan plan;

	pthread_mutex_lock(&g_torch_lock);
	if (!g_torch_fsm_inited) {
		rw_torch_fsm_init(&g_torch_fsm);
		g_torch_fsm_inited = true;
	}
	rw_torch_fsm_begin(&g_torch_fsm, level, is_teardown, now_ns, &plan);
	pthread_mutex_unlock(&g_torch_lock);

	if (plan.kind == RW_TORCH_OP_DENY_COOLDOWN) {
		return -12783; /* ERR_NOT_AVAILABLE during thermal cooldown */
	}

	bool io_ok = false;
	int io_err = 0;
	pthread_mutex_lock(&g_torch_io_lock);
	if (torch_fd < 0) {
		torch_fd = open("/dev/redwood-torch", O_WRONLY | O_CLOEXEC);
	}
	if (torch_fd < 0) {
		io_err = errno;
	} else {
		if (plan.kind == RW_TORCH_OP_RESET_THEN_WRITE) {
			uint32_t zero_lvl = 0u;
			(void)write(torch_fd, &zero_lvl, sizeof(zero_lvl));
		}
		uint32_t wr_lvl = plan.target_level;
		ssize_t written = write(torch_fd, &wr_lvl, sizeof(wr_lvl));
		if (written == (ssize_t)sizeof(wr_lvl)) {
			io_ok = true;
		} else {
			io_err = errno != 0 ? errno : EIO;
		}
	}

	bool reopen_fd = false;
	bool need_quiesce_off = false;
	uint64_t done_ns = torch_now_ns();
	pthread_mutex_lock(&g_torch_lock);
	(void)rw_torch_fsm_commit(&g_torch_fsm, plan.op_gen, plan.target_level,
	    io_ok, io_err, done_ns, &reopen_fd, &need_quiesce_off);
	pthread_mutex_unlock(&g_torch_lock);

	if (need_quiesce_off && torch_fd >= 0) {
		uint32_t off_lvl = 0u;
		(void)write(torch_fd, &off_lvl, sizeof(off_lvl));
	}
	if (reopen_fd && torch_fd >= 0) {
		close(torch_fd);
		torch_fd = -1;
	}
	pthread_mutex_unlock(&g_torch_io_lock);

	unsigned prev_said = __atomic_load_n(&torch_said, __ATOMIC_RELAXED);
	if (!io_ok || prev_said < 60u) {
		(void)__atomic_fetch_add(&torch_said, 1u, __ATOMIC_RELAXED);
		say("torch26: flashlight level %u/1000%s%s\n", plan.target_level,
		    io_ok ? "" : " (write FAILED)",
		    need_quiesce_off ? " [reentry-quiesced]" : "");
	}
	return io_ok ? 0 : -12783;
}

/* +[BWFigCaptureDeviceVendor sharedCaptureDeviceVendorWithDefaultDeviceCreateFunction:] */
static id
shared_vendor_with_func(id self, SEL selector, void *func)
{
	bool present = __atomic_load_n(&camera_present, __ATOMIC_ACQUIRE);
	if (!present && access("/dev/redwood-camera", F_OK) == 0) {
		__atomic_store_n(&camera_present, true, __ATOMIC_RELEASE);
		present = true;
		say("redwood: media: camera device node appeared (/dev/redwood-camera)\n");
	}
	if (func == NULL && present) {
		static bool said_supply;
		func = (void *)redwood_camera_device_create;
		if (!__atomic_exchange_n(&said_supply, true, __ATOMIC_ACQ_REL)) {
			say("redwood: media: supplying redwood_camera_device_create to sharedCaptureDeviceVendor\n");
		}
	}
	return ((id (*)(id, SEL, void *))original_shared_vendor_with_func)(self, selector, func);
}

/* +[BWFigCaptureDeviceVendor sharedCaptureDeviceVendor] */
static id
shared_vendor(id self, SEL selector)
{
	void *ra = ptrauth_strip(__builtin_return_address(0), ptrauth_key_return_address);
	static id ours, camera_vendor;
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

	bool present = __atomic_load_n(&camera_present, __ATOMIC_ACQUIRE);
	if (!present && access("/dev/redwood-camera", F_OK) == 0) {
		__atomic_store_n(&camera_present, true, __ATOMIC_RELEASE);
		present = true;
		say("redwood: media: camera device node appeared (/dev/redwood-camera)\n");
	}
	if (present && original_shared_vendor_with_func != NULL) {
		return shared_vendor_with_func(self,
		    sel_registerName("sharedCaptureDeviceVendorWithDefaultDeviceCreateFunction:"),
		    (void *)redwood_camera_device_create);
	}

	id vendor = original_shared_vendor ? ((id (*)(id, SEL))original_shared_vendor)(self, selector) : NULL;
	if (vendor != NULL) {
		return vendor;
	}
	if (present) {
		pthread_mutex_lock(&lock);
		if (camera_vendor == NULL) {
			Class vcls = objc_getClass("BWFigCaptureDeviceVendor");
			id made = ((id (*)(Class, SEL))objc_msgSend)(vcls, sel_registerName("alloc"));

			if (class_getInstanceMethod(vcls, sel_registerName("initWithDeviceCreateFunction:")) != NULL) {
				camera_vendor = ((id (*)(id, SEL, void *))objc_msgSend)(made,
				    sel_registerName("initWithDeviceCreateFunction:"),
				    (void *)redwood_camera_device_create);
			} else if (class_getInstanceMethod(vcls,
			    sel_registerName("initWithDefaultDeviceCreateFunction:cmioExtensionDeviceCreateFunction:")) != NULL) {
				camera_vendor = ((id (*)(id, SEL, void *, void *))objc_msgSend)(made,
				    sel_registerName("initWithDefaultDeviceCreateFunction:cmioExtensionDeviceCreateFunction:"),
				    (void *)redwood_camera_device_create, NULL);
			}
			say("redwood: media: camera device vendor %s\n",
			    camera_vendor != NULL ? "created (camera_device.c)" : "FAILED");
		}
		pthread_mutex_unlock(&lock);
		return camera_vendor;
	}

	/* Camera absent: exact 23G90 FigFlashlight fallback */
	pthread_mutex_lock(&g_torch_io_lock);
	if (torch_fd < 0) {
		torch_fd = open("/dev/redwood-torch", O_WRONLY | O_CLOEXEC);
	}
	int cur_torch_fd = torch_fd;
	pthread_mutex_unlock(&g_torch_io_lock);
	if (cur_torch_fd < 0 || vendor_class == NULL) {
		return NULL;
	}
	resolve_cm_slide();
	if (!__atomic_load_n(&cm_slide_known, __ATOMIC_ACQUIRE)) {
		return NULL;
	}
	uintptr_t caller = (uintptr_t)ra - cm_slide;
	for (size_t i = 0; i < sizeof(flashlight_code) / sizeof(flashlight_code[0]); i++) {
		if (caller >= flashlight_code[i].from && caller < flashlight_code[i].to) {
			pthread_mutex_lock(&lock);
			if (ours == NULL) {
				ours = class_createInstance(vendor_class, 0);
				say("torch26: FigFlashlight caller %#lx -> returning RedwoodFlashlightVendor26\n",
				    (unsigned long)caller);
			}
			id ret = ours;
			pthread_mutex_unlock(&lock);
			return ret;
		}
	}
	return NULL;
}

static BOOL
fl_is_avail(__unused id self, __unused SEL selector, id device)
{
	return device == NULL || object_getClass(device) == device_class;
}

static int
fl_register_client(__unused id self, __unused SEL selector, __unused int pid, __unused id desc,
    __unused int priority, __unused BOOL steal, __unused BOOL share, __unused int client_type, __unused id handler)
{
	return 1;
}

static void
fl_unregister_client(__unused id self, __unused SEL selector, __unused int client)
{
}

static id
fl_copy_device(__unused id self, __unused SEL selector, __unused int client, __unused BOOL inform, int *error)
{
	if (error != NULL) {
		*error = 0;
	}
	return class_createInstance(device_class, 0);
}

static id
fl_copy_stream_noctrl(__unused id self, __unused SEL selector, id device, __unused int position,
    __unused int dev_type, int *error)
{
	if (error != NULL) {
		*error = 0;
	}
	return (device != NULL && object_getClass(device) == device_class) ? class_createInstance(stream_class, 0) : NULL;
}

static void
fl_take_back(__unused id self, __unused SEL selector, __unused id device, __unused int client,
    __unused BOOL inform, __unused BOOL immediate)
{
	(void)flashlight_apply(0u, true);
}

static id
fl_stream_props(__unused id self, __unused SEL selector)
{
	static CFDictionaryRef empty;
	static dispatch_once_t once;

	dispatch_once(&once, ^{
		empty = CFDictionaryCreate(NULL, NULL, NULL, 0, &kCFTypeDictionaryKeyCallBacks,
		    &kCFTypeDictionaryValueCallBacks);
	});
	return (id)empty;
}

static id
fl_stream_get_prop(__unused id self, __unused SEL selector, id key, int *error)
{
	if (error != NULL) {
		*error = 0;
	}
	if (key != NULL && CFGetTypeID((CFTypeRef)key) == CFStringGetTypeID() &&
	    CFEqual((CFTypeRef)key, CFSTR("TorchLevel"))) {
		uint32_t lvl = 0u;
		pthread_mutex_lock(&g_torch_lock);
		if (g_torch_fsm_inited) {
			lvl = g_torch_fsm.applied_level;
		}
		pthread_mutex_unlock(&g_torch_lock);
		double d = (double)lvl / 1000.0;
		return (id)CFNumberCreate(NULL, kCFNumberDoubleType, &d);
	}
	return NULL;
}

static int
fl_stream_set_prop(__unused id self, __unused SEL selector, id key, id value)
{
	float level = 0.0f;

	if (key != NULL && CFGetTypeID((CFTypeRef)key) == CFStringGetTypeID() &&
	    CFEqual((CFTypeRef)key, CFSTR("TorchLevel"))) {
		if (value != NULL && CFGetTypeID((CFTypeRef)value) == CFNumberGetTypeID()) {
			CFNumberGetValue((CFNumberRef)value, kCFNumberFloatType, &level);
		}
		uint32_t thousandths = 0u;
		if (!rw_torch_sanitize_float_level(level, &thousandths)) {
			return -12780; /* ERR_PARAM for NaN / Inf */
		}
		return flashlight_apply(thousandths, thousandths == 0u);
	}
	return 0;
}

/* ---- CMCapture pipeline hooks (FigPulseGenerator, Metal Path B1, VIS, audio, GNR, diagnostics) ----- */

/*
 * On 23G90 (V53), cameracaptured carries com.apple.private.master-sync-generator.user-access, so
 * +[FigPulseGenerator isSupported] returns YES and -[FigPulseGenerator init] calls AppleMSG
 * _MSGCreate(1, 0) -> MSGController::MSGController(), which throws an uncaught C++ exception
 * ("Failed to Instantiate MSGController") and aborts when AppleMSGKext is absent.
 */
static BOOL
pulse_gen_is_supported(__unused id self, __unused SEL selector)
{
	return NO;
}

static id
pulse_gen_shared_instance(__unused id self, __unused SEL selector)
{
	return nil;
}

static id
pulse_gen_init(id self, __unused SEL selector)
{
	if (self != nil) {
		((void (*)(id, SEL))objc_msgSend)(self, sel_registerName("release"));
	}
	return nil;
}

/*
 * Block RedwoodMetal.bundle before Metal.framework ever dlopens it inside cameracaptured (Path B1).
 * Because dyld add_image fires before libobjc registers classes from a dynamically loaded bundle,
 * intercepting NSBundle (+bundleWithPath:, -loadAndReturnError:, -principalClass) plus dlopen
 * stops RedwoodMetal / Turnip / metal2vulkan-room from loading at all (unless mediamtl=1).
 */
static IMP original_bundle_with_path;
static IMP original_bundle_load_err;
static IMP original_bundle_principal;

static bool
nsstr_has_redwood_metal(id obj)
{
	char buf[256];

	if (obj == nil || CFGetTypeID((CFTypeRef)obj) != CFStringGetTypeID()) {
		return false;
	}
	return CFStringGetCString((CFStringRef)obj, buf, sizeof(buf), kCFStringEncodingUTF8) &&
	    strstr(buf, "RedwoodMetal") != NULL;
}

static bool
bundle_is_redwood_metal(id bundle)
{
	if (bundle == nil) {
		return false;
	}
	id path = ((id (*)(id, SEL))objc_msgSend)(bundle, sel_registerName("bundlePath"));
	return nsstr_has_redwood_metal(path);
}

static id
hook_bundle_with_path(id self, SEL selector, id path)
{
	if (!metal_left_alone && in_cameracaptured() && nsstr_has_redwood_metal(path)) {
		static bool said;
		if (!said) {
			said = true;
			say("redwood: media: blocked +[NSBundle bundleWithPath:RedwoodMetal] in cameracaptured (Path B1)\n");
		}
		return nil;
	}
	return ((id (*)(id, SEL, id))original_bundle_with_path)(self, selector, path);
}

static BOOL
hook_bundle_load_err(id self, SEL selector, id *error)
{
	if (!metal_left_alone && in_cameracaptured() && bundle_is_redwood_metal(self)) {
		static bool said;
		if (!said) {
			said = true;
			say("redwood: media: blocked -[NSBundle loadAndReturnError:] for RedwoodMetal in cameracaptured (Path B1)\n");
		}
		if (error != NULL) {
			*error = nil;
		}
		return NO;
	}
	return ((BOOL (*)(id, SEL, id *))original_bundle_load_err)(self, selector, error);
}

static Class
hook_bundle_principal(id self, SEL selector)
{
	if (!metal_left_alone && in_cameracaptured() && bundle_is_redwood_metal(self)) {
		static bool said;
		if (!said) {
			said = true;
			say("redwood: media: blocked -[NSBundle principalClass] for RedwoodMetal in cameracaptured (Path B1)\n");
		}
		return Nil;
	}
	return ((Class (*)(id, SEL))original_bundle_principal)(self, selector);
}

static id
deny_metal_device_init(id self, __unused SEL selector, __unused uint32_t port)
{
	static bool said;

	if (!said) {
		said = true;
		say("redwood: media: suppressed NativeAdrenoMetalDevice in cameracaptured (Path B1; mediamtl=1 to allow)\n");
	}
	if (self != nil) {
		((void (*)(id, SEL))objc_msgSend)(self, sel_registerName("release"));
	}
	return nil;
}

static void
noop_prewarm(__unused id self, __unused SEL selector, __unused int version, __unused BOOL styles)
{
}

static int
video_stabilization_method(__unused id self, __unused SEL selector)
{
	return 0;
}

static int
video_stabilization_type(__unused id self, __unused SEL selector)
{
	return 0;
}

/*
 * On V53 (iPhone18,1) without SmartFraming/BWCinematicFramingNode, FigCaptureCameraRequires180DegreesRotation
 * returns 0 while AVCaptureConnection still advertises videoDeviceOrientationCorrectionSupported=YES.
 * When Camera.app enables deviceOrientationCorrectionEnabled=YES on its front preview connection,
 * FigVideoCaptureConnectionConfiguration::_transformWithSourceDimensions: subtracts 180 (0 -> -180)
 * unnormalized, causing BWPreviewStitcherNode's VTRotation lookup to fail (0 deg pixels) while
 * AVCaptureVideoPreviewLayer rotates the preview CALayer by +180 deg — splitting live viewfinder
 * 180 deg away from saved stills, recorded video, and 3rd-party SDKs (WeChat).
 * Suppressing deviceOrientationCorrectionEnabled -> NO inside cameracaptured keeps preview and
 * output transforms strictly aligned (0 deg) on upright HAL pixels (REDWOOD_FRONT_ISP_ROT=270).
 */
static IMP original_vid_cfg_doc;
static IMP original_preview_stitcher_set_rot;

static bool
vid_cfg_keep_doc_override(void)
{
	const char *env = getenv("REDWOOD_KEEP_DOC");
	if (env != NULL && env[0] != '\0' && env[0] != '0') {
		return true;
	}
	return access("/private/var/tmp/redwood_keep_doc", F_OK) == 0;
}

static BOOL
vid_cfg_device_orientation_correction_enabled(id self, SEL selector)
{
	BOOL orig = NO;
	if (original_vid_cfg_doc != NULL) {
		orig = ((BOOL (*)(id, SEL))original_vid_cfg_doc)(self, selector);
	}
	if (orig && in_cameracaptured() && !vid_cfg_keep_doc_override()) {
		static uint32_t suppressed_logged = 0u;
		if (__atomic_exchange_n(&suppressed_logged, 1u, __ATOMIC_RELAXED) == 0u) {
			say("redwood: media: suppressed FigVideoCaptureConnectionConfiguration deviceOrientationCorrectionEnabled=1 -> 0 (prevents V53 -180deg preview flip)\n");
		}
		return NO;
	}
	return orig;
}

static void
preview_stitcher_set_rot(id self, SEL selector, int degrees)
{
	if (original_preview_stitcher_set_rot != NULL) {
		((void (*)(id, SEL, int))original_preview_stitcher_set_rot)(self, selector, degrees);
	}
	if (in_cameracaptured()) {
		static int last_deg = 9999;
		static uint32_t log_cnt = 0u;
		int prev = __atomic_exchange_n(&last_deg, degrees, __ATOMIC_RELAXED);
		uint32_t n = __atomic_fetch_add(&log_cnt, 1u, __ATOMIC_RELAXED);
		if (n < 8u || prev != degrees) {
			say("redwood: media: BWPreviewStitcherNode setRotationDegrees:%d\n", degrees);
		}
	}
}

#define ERROR_NO_SUCH_THING 1852797029 /* 'nope' */

static IMP original_audio_source_start;

static BOOL
audio_source_start(id self, SEL selector, id *error)
{
	BOOL started = ((BOOL (*)(id, SEL, id *))original_audio_source_start)(self, selector, error);
	id made = error != NULL ? *error : NULL;
	static bool said;

	if (started || made == NULL || ((long (*)(id, SEL))objc_msgSend)(made, sel_registerName("code")) != ERROR_NO_SUCH_THING) {
		return started;
	}
	*error = NULL;
	if (!said) {
		said = true;
		say("redwood: media: no capture audio HAL ('nope'): continuing camera graph without mic\n");
	}
	return YES;
}

/*
 * Clamp FigAudioCaptureConnectionConfiguration audioCaptureMode away from Cinematic (>=2),
 * which requests 6-channel Spatial Audio Mix + E5RT/ANE AudioRemixSessionManager.
 * Mode 1 (Stereo) / 0 (Mono) records clean synced AAC from RedwoodAudio's 4-ch Codec input.
 */
static IMP original_audio_cfg_set_mode;
static IMP original_audio_cfg_get_mode;

static void
audio_cfg_set_mode(id self, SEL selector, int mode)
{
	static unsigned log_cnt;

	if (mode >= 2) {
		if (log_cnt < 8) {
			log_cnt++;
			say("redwood: media: clamping audioCaptureMode %d -> 1 (Stereo; no ANE Cinematic Audio Mix)\n", mode);
		}
		mode = 1;
	}
	((void (*)(id, SEL, int))original_audio_cfg_set_mode)(self, selector, mode);
}

static int
audio_cfg_get_mode(id self, SEL selector)
{
	int mode = ((int (*)(id, SEL))original_audio_cfg_get_mode)(self, selector);

	return mode >= 2 ? 1 : mode;
}

static IMP original_quality_prioritization;

static int
quality_prioritization(id self, SEL selector)
{
	int asked = ((int (*)(id, SEL))original_quality_prioritization)(self, selector);
	static bool said;

	if (asked > 1 && !said) {
		said = true;
		say("redwood: media: clamping still qualityPrioritization %d -> 1 (speed / single-frame)\n", asked);
	}
	return asked > 1 ? 1 : asked;
}

/*
 * Path B1: legacy FigSampleBufferProcessor nodes (BWGNRNode, BWHDRNode, BWSISNode) rely on
 * GNR/HDR/SIS VideoProcessors bundles absent on 23G90 (V53). BWHDRNode::_setupSampleBufferProcessor
 * (CMCapture+0x4fa420) dereferences CMBaseObjectGetVTable(NULL)->baseClass (SIGSEGV far=8) during
 * background deferredPrepare. Skip _setupSampleBufferProcessor by calling only BWNode's super
 * prepareForCurrentConfigurationToBecomeLive, and pass still buffers straight downstream.
 */
static void
sbp_node_prepare(id self, SEL selector)
{
	Class super_cls = self != nil ? class_getSuperclass(object_getClass(self)) : Nil;
	IMP super_imp = NULL;
	static unsigned log_cnt;

	while (super_cls != Nil) {
		Method m = class_getInstanceMethod(super_cls, selector);
		IMP cand = m != NULL ? method_getImplementation(m) : NULL;
		if (cand != NULL && cand != (IMP)sbp_node_prepare) {
			super_imp = cand;
			break;
		}
		super_cls = class_getSuperclass(super_cls);
	}
	if (log_cnt < 12) {
		log_cnt++;
		say("redwood: media: -[%s prepareForCurrentConfigurationToBecomeLive] super-only (Path B1)\n",
		    self != nil ? object_getClassName(self) : "nil");
	}
	if (super_imp != NULL) {
		((void (*)(id, SEL))super_imp)(self, selector);
	}
}

static void
sbp_node_render(id self, __unused SEL selector, void *sample_buffer, __unused id input)
{
	id output = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("output"));
	static unsigned log_cnt;

	if (log_cnt < 8) {
		log_cnt++;
		say("redwood: media: %s passthrough active (Path B1)\n",
		    self != nil ? object_getClassName(self) : "nil");
	}
	if (output != nil) {
		((void (*)(id, SEL, void *))objc_msgSend)(output, sel_registerName("emitSampleBuffer:"), sample_buffer);
	}
}

/*
 * On V53 (iPhone18,1), the front camera instantiates BWSmartFramingPerceptionSinkNode for
 * Center Stage ANE gaze/face framing. Without ANE/Espresso, BWInferenceScheduler leaves the
 * connection's BWInferenceSchedulerFramebuffer == nil, and performInferencesForConnection:...
 * then dereferences [NULL + 0xc] (failedJobStatus, SIGSEGV far=0xc at CMCapture+0x1aee3d2ec).
 * Neutralize the ANE sink node AND guard BWInferenceScheduler against any nil framebuffer.
 */
static void
smart_framing_sink_render(id self, __unused SEL selector, __unused void *sample_buffer, __unused id input)
{
	static bool said;

	if (!said) {
		said = true;
		say("redwood: media: %s render skipped (no ANE SmartFraming)\n",
		    self != nil ? object_getClassName(self) : "nil");
	}
}

static IMP original_inference_perform;

static int
inference_perform(id self, SEL selector, uint64_t conn_id,
    CMSampleBufferRef input_sb, CMSampleBufferRef attach_sb, id skip_types)
{
	if (self != nil) {
		Class cls = object_getClass(self);
		Ivar lock_iv = class_getInstanceVariable(cls, "_connectionsLock");
		Ivar map_iv = class_getInstanceVariable(cls, "_connectionsByIdentifier");
		if (lock_iv != NULL && map_iv != NULL) {
			os_unfair_lock_t lock = (os_unfair_lock_t)((char *)(void *)self + ivar_getOffset(lock_iv));
			id map = *(id *)((char *)(void *)self + ivar_getOffset(map_iv));
			id fb = nil;

			os_unfair_lock_lock(lock);
			if (map != nil) {
				id conn = ((id (*)(id, SEL, id))objc_msgSend)(map,
				    sel_registerName("objectForKey:"), (id)(uintptr_t)conn_id);
				if (conn != nil) {
					fb = ((id (*)(id, SEL))objc_msgSend)(conn, sel_registerName("framebuffer"));
				}
			}
			os_unfair_lock_unlock(lock);

			if (fb == nil) {
				static unsigned skip_cnt;
				if (skip_cnt < 8) {
					skip_cnt++;
					say("redwood: media: skipping BWInferenceScheduler performInferences "
					    "(conn=%llu framebuffer=nil; avoids SIGSEGV far=0xc)\n",
					    (unsigned long long)conn_id);
				}
				return 0;
			}
		}
	}
	return ((int (*)(id, SEL, uint64_t, CMSampleBufferRef, CMSampleBufferRef, id))original_inference_perform)(
	    self, selector, conn_id, input_sb, attach_sb, skip_types);
}

static bool
is_node(id node, const char *name)
{
	return node != nil && strcmp(object_getClassName(node), name) == 0;
}

static void
time_photo_encoder(id output, CMSampleBufferRef sample_buffer)
{
	CVImageBufferRef image = CMSampleBufferGetImageBuffer(sample_buffer);
	CMBlockBufferRef block = CMSampleBufferGetDataBuffer(sample_buffer);
	id node = ((id (*)(id, SEL))objc_msgSend)(output, sel_registerName("node"));
	static uint64_t began;
	static mach_timebase_info_data_t timebase;
	static dispatch_once_t tb_once;

	if (is_node(node, "BWPhotoEncoderNode")) {
		uint64_t t0 = __atomic_exchange_n(&began, 0ULL, __ATOMIC_ACQ_REL);
		if (t0 != 0ULL) {
			dispatch_once(&tb_once, ^{
				mach_timebase_info(&timebase);
				if (timebase.denom == 0u) {
					timebase.numer = 1u;
					timebase.denom = 1u;
				}
			});
			uint64_t now_t = mach_absolute_time();
			uint64_t dt_t = now_t >= t0 ? (now_t - t0) : 0ULL;
			uint64_t dt_ns = (dt_t / timebase.denom) * timebase.numer +
			    ((dt_t % timebase.denom) * timebase.numer) / timebase.denom;
			size_t blk_len = block != NULL ? CMBlockBufferGetDataLength(block) : 0;
			size_t w = image != NULL ? CVPixelBufferGetWidth(image) : 0;
			size_t h = image != NULL ? CVPixelBufferGetHeight(image) : 0;
			say("redwood: media: photo (%zux%zu, block=%zu B) encoded in %.0f ms\n",
			    w, h, blk_len, (double)dt_ns / 1e6);
		}
		return;
	}
	if (image == NULL || CVPixelBufferGetWidth(image) < 1000) {
		return;
	}
	id connection = ((id (*)(id, SEL))objc_msgSend)(output, sel_registerName("connection"));
	id input = connection != nil ? ((id (*)(id, SEL))objc_msgSend)(connection, sel_registerName("input")) : nil;
	if (input != nil && is_node(((id (*)(id, SEL))objc_msgSend)(input, sel_registerName("node")), "BWPhotoEncoderNode")) {
		__atomic_store_n(&began, mach_absolute_time(), __ATOMIC_RELEASE);
	}
}

static IMP original_emit_sample_buffer;
static IMP original_emit_node_error;
static IMP original_ms_configure;
static IMP original_ms_allocate_pools;
static IMP original_ms_prepare;
static IMP original_ms_start;
static IMP original_graph_commit;
static IMP original_graph_start;

static BOOL
graph_commit(id self, SEL selector, int64_t config_id, id *error)
{
	BOOL ok = ((BOOL (*)(id, SEL, int64_t, id *))original_graph_commit)(self, selector, config_id, error);
	static unsigned log_cnt;
	unsigned cur = __atomic_load_n(&log_cnt, __ATOMIC_RELAXED);
	if (!ok || cur < 8u) {
		__atomic_fetch_add(&log_cnt, 1u, __ATOMIC_RELAXED);
		id err = (error != NULL) ? *error : nil;
		long code = 0;
		const char *desc = "nil";
		char buf[160] = "nil";
		if (err != nil) {
			code = ((long (*)(id, SEL))objc_msgSend)(err, sel_registerName("code"));
			CFStringRef d = CFCopyDescription((CFTypeRef)err);
			if (d != NULL) {
				if (CFStringGetCString(d, buf, sizeof(buf), kCFStringEncodingUTF8)) {
					desc = buf;
				}
				CFRelease(d);
			}
		}
		say("redwood: media: -[BWGraph commitConfigurationWithID:%lld error:] -> %d code=%ld err=%s\n",
		    (long long)config_id, (int)ok, code, desc);
	}
	return ok;
}

static BOOL
graph_start(id self, SEL selector, id *error)
{
	BOOL ok = ((BOOL (*)(id, SEL, id *))original_graph_start)(self, selector, error);
	static unsigned log_cnt;
	unsigned cur = __atomic_load_n(&log_cnt, __ATOMIC_RELAXED);
	if (!ok || cur < 16u) {
		__atomic_fetch_add(&log_cnt, 1u, __ATOMIC_RELAXED);
		id err = (error != NULL) ? *error : nil;
		long code = 0;
		const char *desc = "nil";
		char buf[160] = "nil";
		if (err != nil) {
			code = ((long (*)(id, SEL))objc_msgSend)(err, sel_registerName("code"));
			CFStringRef d = CFCopyDescription((CFTypeRef)err);
			if (d != NULL) {
				if (CFStringGetCString(d, buf, sizeof(buf), kCFStringEncodingUTF8)) {
					desc = buf;
				}
				CFRelease(d);
			}
		}
		say("redwood: media: -[BWGraph start:] -> %d code=%ld err=%s\n", (int)ok, code, desc);
	}
	return ok;
}

static int
ms_configure(id self, SEL selector, id *error)
{
	int err = ((int (*)(id, SEL, id *))original_ms_configure)(self, selector, error);
	static unsigned log_cnt;
	if (err != 0 || __atomic_fetch_add(&log_cnt, 1u, __ATOMIC_RELAXED) < 16u) {
		say("redwood: media: -[BWMultiStreamCameraSourceNode configure:] -> %d\n", err);
	}
	return err;
}

static int
pf_ch(uint32_t pf, unsigned shift)
{
	unsigned c = (pf >> shift) & 0xffu;
	return (c >= 0x20u && c <= 0x7eu) ? (int)c : '.';
}

static int
ms_allocate_pools(id self, SEL selector, id node)
{
	static unsigned log_cnt;
	if (self != nil && __atomic_fetch_add(&log_cnt, 1u, __ATOMIC_RELAXED) < 8u) {
		id pout = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("previewOutput"));
		id pconn = pout != nil ? ((id (*)(id, SEL))objc_msgSend)(pout, sel_registerName("connection")) : nil;
		id vfmt = pout != nil ? ((id (*)(id, SEL))objc_msgSend)(pout, sel_registerName("videoFormat")) : nil;
		uint32_t pf = vfmt != nil ? ((uint32_t (*)(id, SEL))objc_msgSend)(vfmt, sel_registerName("pixelFormat")) : 0;
		unsigned long pw = vfmt != nil ? ((unsigned long (*)(id, SEL))objc_msgSend)(vfmt, sel_registerName("width")) : 0;
		unsigned long ph = vfmt != nil ? ((unsigned long (*)(id, SEL))objc_msgSend)(vfmt, sel_registerName("height")) : 0;
		say("redwood: media: ms_allocate_pools previewOut=%p conn=%p fmt=0x%08x (%c%c%c%c %lux%lu)\n",
		    (void *)pout, (void *)pconn, pf,
		    pf_ch(pf, 24), pf_ch(pf, 16), pf_ch(pf, 8), pf_ch(pf, 0), pw, ph);
	}
	int err = ((int (*)(id, SEL, id))original_ms_allocate_pools)(self, selector, node);
	static unsigned res_cnt;
	if (err != 0 || __atomic_fetch_add(&res_cnt, 1u, __ATOMIC_RELAXED) < 16u) {
		say("redwood: media: -[BWMultiStreamCameraSourceNode allocateOrReuseBufferPoolsFromSourceNode:] -> %d\n", err);
	}
	return err;
}

static void
ms_prepare(id self, SEL selector)
{
	static unsigned log_cnt;
	bool verbose = __atomic_fetch_add(&log_cnt, 1u, __ATOMIC_RELAXED) < 16u;
	if (verbose) {
		say("redwood: media: -[BWMultiStreamCameraSourceNode prepareForCurrentConfigurationToBecomeLive] begin\n");
	}
	((void (*)(id, SEL))original_ms_prepare)(self, selector);
	if (verbose) {
		say("redwood: media: -[BWMultiStreamCameraSourceNode prepareForCurrentConfigurationToBecomeLive] done\n");
	}
}

static BOOL
ms_start(id self, SEL selector, id *error)
{
	BOOL ok = ((BOOL (*)(id, SEL, id *))original_ms_start)(self, selector, error);
	static unsigned log_cnt;
	if (!ok || __atomic_fetch_add(&log_cnt, 1u, __ATOMIC_RELAXED) < 16u) {
		say("redwood: media: -[BWMultiStreamCameraSourceNode start:] -> %d\n", (int)ok);
	}
	return ok;
}

static void
emit_sample_buffer(id self, SEL selector, CMSampleBufferRef sample_buffer)
{
	static bool said_null;
	static unsigned emit_trace_count;
	static unsigned preview_trace_count;

	if (sample_buffer == NULL) {
		if (!__atomic_exchange_n(&said_null, true, __ATOMIC_ACQ_REL)) {
			say("redwood: media: dropping NULL sample buffer (silent audio source)\n");
		}
		return;
	}
	id node = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("node"));
	BOOL still = is_node(node, "BWStillImageCoordinatorNode") ||
	    is_node(node, "BWPhotonicEngineNode") || is_node(node, "BWPhotoEncoderNode");
	BOOL preview_src = NO;
	unsigned preview_seq = 0;
	if (is_node(node, "BWMultiStreamCameraSourceNode")) {
		preview_seq = __atomic_add_fetch(&preview_trace_count, 1u, __ATOMIC_RELAXED);
		preview_src = (preview_seq <= 3u || preview_seq == 15u || preview_seq == 45u);
	}
	unsigned still_seq = 0u;
	bool trace_still = false;
	if (still && __atomic_load_n(&emit_trace_count, __ATOMIC_RELAXED) < 32u) {
		still_seq = __atomic_add_fetch(&emit_trace_count, 1u, __ATOMIC_RELAXED);
		trace_still = (still_seq <= 32u);
	}
	if (trace_still || preview_src) {
		unsigned seq = trace_still ? still_seq : preview_seq;
		CVImageBufferRef img = CMSampleBufferGetImageBuffer(sample_buffer);
		CMBlockBufferRef bb = CMSampleBufferGetDataBuffer(sample_buffer);
		unsigned surf = 0, lum = 0;
		int lum_ok = -1;
		IOSurfaceRef sf = img != NULL ? CVPixelBufferGetIOSurface(img) : NULL;

		if (sf != NULL) {
			surf = IOSurfaceGetID(sf);
		}
		if (img != NULL && CVPixelBufferLockBaseAddress(img, kCVPixelBufferLock_ReadOnly) == kCVReturnSuccess) {
			size_t w = CVPixelBufferGetWidth(img), h = CVPixelBufferGetHeight(img);
			uint32_t fmt = CVPixelBufferGetPixelFormatType(img);
			const uint8_t *base = NULL;
			size_t stride = 0;

			if (fmt == kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange ||
			    fmt == kCVPixelFormatType_420YpCbCr8BiPlanarFullRange) {
				base = (const uint8_t *)CVPixelBufferGetBaseAddressOfPlane(img, 0);
				stride = CVPixelBufferGetBytesPerRowOfPlane(img, 0);
				if (base != NULL && w >= 16 && h >= 16 && stride >= w) {
					size_t sx = w / 16, sy = h / 16;
					for (unsigned i = 0; i < 64; i++) {
						size_t x = (w / 4) + (i % 8) * sx;
						size_t y = (h / 4) + (i / 8) * sy;
						lum += base[y * stride + x];
					}
					lum /= 64;
					lum_ok = 1;
				}
			}
			CVPixelBufferUnlockBaseAddress(img, kCVPixelBufferLock_ReadOnly);
		}
		say("redwood: media: emit %s img=%zux%zu blk=%zu lum=%d:%u surf=%u seq=%u\n",
		    object_getClassName(node),
		    img != NULL ? CVPixelBufferGetWidth(img) : 0,
		    img != NULL ? CVPixelBufferGetHeight(img) : 0,
		    bb != NULL ? CMBlockBufferGetDataLength(bb) : 0,
		    lum_ok, lum, surf, seq);
	}
	time_photo_encoder(self, sample_buffer);
	((void (*)(id, SEL, CMSampleBufferRef))original_emit_sample_buffer)(self, selector, sample_buffer);
}

static void
emit_node_error(id self, SEL selector, id nodeError)
{
	static unsigned err_trace_count;

	if (err_trace_count < 32) {
		err_trace_count++;
		id node = ((id (*)(id, SEL))objc_msgSend)(self, sel_registerName("node"));
		int code = 0;
		if (nodeError != nil &&
		    ((BOOL (*)(id, SEL, SEL))objc_msgSend)(nodeError, sel_registerName("respondsToSelector:"),
		        sel_registerName("errorCode"))) {
			code = ((int (*)(id, SEL))objc_msgSend)(nodeError, sel_registerName("errorCode"));
		}
		say("redwood: media: emitNodeError node=%s code=%d\n",
		    node != nil ? object_getClassName(node) : "nil", code);
	}
	if (original_emit_node_error != NULL) {
		((void (*)(id, SEL, id))original_emit_node_error)(self, selector, nodeError);
	}
}

/* Register SM8750 Iris VPU v3.5 hardware H.265/H.264 video encoders (userland/iris_vt_encoder.c). */
/* Encoder registration forwarded via libredwood-vt.dylib (nx789j_register_iris_video_encoders) */

/* Register Apple's software HEVC encoder in VCPHEVC.videocodec with VideoToolbox for HEIC still encoding. */
static void
register_hevc_encoder(void)
{
	void *codec = dlopen("/System/Library/VideoCodecs/VCPHEVC.videocodec", RTLD_NOW | RTLD_LOCAL);
	void *vt = dlopen("/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox", RTLD_NOW | RTLD_GLOBAL);
	void *create = codec != NULL ? dlsym(codec, "HEVCVideoEncoder_CreateInstance") : NULL;
	int (*reg_fn)(uint32_t, CFDictionaryRef, void *) = vt != NULL ? dlsym(vt, "VTRegisterVideoEncoderWithInfo") : NULL;
	CFStringRef *id_key = vt != NULL ? dlsym(vt, "kVTVideoEncoderList_EncoderID") : NULL;
	CFStringRef *name_key = vt != NULL ? dlsym(vt, "kVTVideoEncoderList_EncoderName") : NULL;
	CFStringRef *hw_key = vt != NULL ? dlsym(vt, "kVTVideoEncoderList_IsHardwareAccelerated") : NULL;

	if (create == NULL || reg_fn == NULL || id_key == NULL || name_key == NULL || hw_key == NULL) {
		say("redwood: media: software HEVC encoder unavailable (%s)\n",
		    codec == NULL ? "no VCPHEVC.videocodec" :
		    create == NULL ? "no HEVCVideoEncoder_CreateInstance" : "no VTRegisterVideoEncoderWithInfo");
		return;
	}
	const void *keys[] = { *id_key, *name_key, *hw_key };
	const void *values[] = { CFSTR("com.apple.videotoolbox.videoencoder.hevc.vcp"),
		CFSTR("HEVC (VCPHEVC, software)"), kCFBooleanFalse };
	CFDictionaryRef info = CFDictionaryCreate(NULL, keys, values, 3,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	int status = reg_fn('hvc1', info, create);

	CFRelease(info);
	say("redwood: media: VCPHEVC software HEVC encoder registered for 'hvc1' (%d)\n", status);
}

/* Clear CMCapture's 4 hardcoded compression flags when CoreVideo has no compressed pixel formats ('&xf2'). */
static int
clear_cmcapture_compression_flag(const char *sym)
{
	typedef uint8_t (*cap_fn_t)(void);
	void *raw = dlsym(RTLD_DEFAULT, sym);
	if (raw == NULL) {
		return -1;
	}
	cap_fn_t fn = (cap_fn_t)raw;
	if (fn() == 0) {
		return 0;
	}
	uintptr_t pc = STRIP_FN(raw) + 0x10u;
	const uint32_t *insns = (const uint32_t *)pc;
	uint32_t i_adrp = insns[0];
	uint32_t i_ldrb = insns[1];
	uint32_t i_ret = insns[2];

	if ((i_adrp & 0x9f00001fu) != 0x90000008u ||
	    (i_ldrb & 0xffc003ffu) != 0x39400100u ||
	    i_ret != 0xd65f03c0u) {
		return -2;
	}
	int64_t imm21 = (int64_t)(((i_adrp >> 5) & 0x7ffffu) << 2 | ((i_adrp >> 29) & 0x3u));
	imm21 = (imm21 << 43) >> 43;
	uint32_t imm12 = (i_ldrb >> 10) & 0xfffu;
	uintptr_t addr = (pc & ~(uintptr_t)0xfffu) + (uintptr_t)((uint64_t)imm21 << 12) + imm12;
	*(volatile uint8_t *)addr = 0;
	return fn() == 0 ? 1 : -3;
}

static void
align_cmcapture_compression_caps(void)
{
	CFDictionaryRef d10 = CVPixelFormatDescriptionCreateWithPixelFormatType(
	    kCFAllocatorDefault, 0x26786632u /* '&xf2' */);
	if (d10 != NULL) {
		CFRelease(d10);
		return;
	}
	int r_univ = clear_cmcapture_compression_flag("FigCapturePlatformSupportsUniversalCompression");
	int r_lossy = clear_cmcapture_compression_flag("FigCapturePlatformSupportsUniversalLossyCompression");
	int r_h16 = clear_cmcapture_compression_flag("FigCapturePlatformSupportsHTPC16x8Compression");
	int r_h32 = clear_cmcapture_compression_flag("FigCapturePlatformSupportsHTPC32x4Compression");
	say("redwood: media: aligned CMCapture compression caps (univ=%d lossy=%d htpc16=%d htpc32=%d)\n",
	    r_univ, r_lossy, r_h16, r_h32);
}

/*
 * Wave 10: populate CMCapture's zeroed 36-byte ISPHardwareCharacteristics BSS struct when
 * platformID <= 4 (chip-id=0x8015 / H10) so MultiCamSupported ARKit formats compute a real
 * finite HardwareCost (~0.00160/fps -> 0.096 <= 1.0) instead of +Inf (AVFoundationErrorDomain -11872),
 * while leaving platformID=4, FigCapturePlatformSupportsExclaves()=0, and compression flags=0 intact.
 */
static void
align_cmcapture_isp_hw_characteristics(void)
{
	typedef int (*plat_id_fn_t)(void);
	typedef uint8_t (*exclaves_fn_t)(void);
	void *raw_id = dlsym(RTLD_DEFAULT, "FigCapturePlatformIdentifier");
	void *raw_reconf = dlsym(RTLD_DEFAULT, "FigCapturePlatformReconfigure");
	if (raw_id == NULL || raw_reconf == NULL) {
		say("redwood: media: ISP hw chars align skipped (symbols missing id=%p reconf=%p)\n",
		    raw_id, raw_reconf);
		return;
	}
	plat_id_fn_t id_fn = (plat_id_fn_t)raw_id;
	int plat = id_fn(); /* forces ___fcp_identifyPlatform_block_invoke dispatch_once to complete */
	if (plat > 4) {
		say("redwood: media: CMCapture ISP hw chars already native (plat=%d)\n", plat);
		return;
	}
	uintptr_t id_pc = STRIP_FN(raw_id);
	uintptr_t reconf_pc = STRIP_FN(raw_reconf);
	uintptr_t expected_page = 0, plat_id_addr = 0, override_pc = 0, chars_addr = 0;

	if (!rw_arm64_decode_fcp_id_addr(id_pc, (const uint32_t *)id_pc, 8u, &expected_page, &plat_id_addr)) {
		say("redwood: media: ISP hw chars align aborted (id opcode mismatch)\n");
		return;
	}
	if (!rw_arm64_find_fcp_reconf_target(reconf_pc, (const uint32_t *)reconf_pc, 24u, &override_pc)) {
		say("redwood: media: ISP hw chars align aborted (reconf branch not found)\n");
		return;
	}
	if (!rw_arm64_find_fcp_isp_chars_addr(override_pc, (const uint32_t *)override_pc, 48u,
	    expected_page, plat_id_addr, &chars_addr)) {
		say("redwood: media: ISP hw chars align aborted (zero-init signature mismatch)\n");
		return;
	}
	struct rw_isp_hw_chars *dst = (struct rw_isp_hw_chars *)chars_addr;
	if (!rw_isp_hw_chars_is_zero(dst)) {
		say("redwood: media: CMCapture ISP hw chars non-zero (plat=%d fe=%ux%uMHz)\n",
		    plat, dst->fe_ppc, dst->fe_clk1_mhz);
		return;
	}
	*dst = RW_V53_ISP_HW_CHARS;
	int plat_after = id_fn();
	exclaves_fn_t ex_fn = (exclaves_fn_t)dlsym(RTLD_DEFAULT, "FigCapturePlatformSupportsExclaves");
	int exclaves = ex_fn != NULL ? (int)ex_fn() : -1;
	say("redwood: media: aligned CMCapture ISP hw characteristics "
	    "(plat=%d fe=%ux%uMHz be=%ux%uMHz pwr=%umW exclaves=%d)\n",
	    plat_after, dst->fe_ppc, dst->fe_clk1_mhz, dst->be_ppc, dst->be_clk1_mhz,
	    dst->max_power_mw, exclaves);
}

struct method_spec {
	const char *selector;
	const char *types;
	IMP imp;
};

static Class
make_class(const char *name, const struct method_spec *methods, size_t count)
{
	Class cls = objc_allocateClassPair(objc_getClass("NSObject"), name, 0);

	for (size_t i = 0; i < count; i++) {
		class_addMethod(cls, sel_registerName(methods[i].selector), methods[i].imp, methods[i].types);
	}
	objc_registerClassPair(cls);
	return cls;
}

static void
register_flashlight_classes(void)
{
	static const struct method_spec vendor_methods[] = {
		{ "isActiveDefaultDeviceAvailableToFlashlight:", "B@:@", (IMP)fl_is_avail },
		{ "registerClientWithPID:clientDescription:clientPriority:canStealFromClientsWithSamePriority:"
		  "deviceSharingWithOtherClientsAllowed:clientType:deviceAvailabilityChangedHandler:",
		  "i@:i@iBBi@", (IMP)fl_register_client },
		{ "unregisterClient:", "v@:i", (IMP)fl_unregister_client },
		{ "copyDeviceForClient:informClientWhenDeviceAvailableAgain:error:", "@@:iB^i", (IMP)fl_copy_device },
		{ "copyStreamWithoutControlFromDevice:position:deviceType:error:", "@@:@ii^i", (IMP)fl_copy_stream_noctrl },
		{ "takeBackDevice:forClient:informClientWhenDeviceAvailableAgain:prefersDeviceInvalidatedImmediately:",
		  "v@:@iBB", (IMP)fl_take_back },
	};
	static const struct method_spec stream_methods[] = {
		{ "supportedProperties", "@@:", (IMP)fl_stream_props },
		{ "setProperty:value:", "i@:@@", (IMP)fl_stream_set_prop },
		{ "getProperty:error:", "@@:@^i", (IMP)fl_stream_get_prop },
		{ "getPropertyIfSupported:error:", "@@:@^i", (IMP)fl_stream_get_prop },
	};

	vendor_class = make_class("RedwoodFlashlightVendor26", vendor_methods, sizeof(vendor_methods) / sizeof(vendor_methods[0]));
	device_class = make_class("RedwoodFlashlightDevice26", NULL, 0);
	stream_class = make_class("RedwoodFlashlightStream26", stream_methods, sizeof(stream_methods) / sizeof(stream_methods[0]));
}

/*
 * Coerce 10-bit video formats ('x420'/'x422'/'xf20'/'p420'/'p422') and HDR color spaces
 * (>=2, HLG_BT2020/AppleLog) to 8-bit SDR ('420v', sRGB=0) on FigCaptureSourceConfiguration
 * inside cameracaptured before BWGraph builds nodes:
 *   - On 23G90 (V53 / iPhone18,1), Camera.app defaults Video/Slo-Mo to 10-bit HDR ('x420',
 *     ColorSpace=2). BWPreviewStitcherNode then picks packed 10-bit 'p420' and invokes
 *     VTRotationCeleste, which requires VideoToolbox.framework/default.metallib (2.4 MB, not
 *     packed in vendor_boot) and fails every frame with kVTPixelRotationNotSupportedErr (-12914).
 *   - Coercing here preserves all 67 AVCaptureDeviceFormats for Camera.app mode matching (so
 *     Video keeps native 16:9 1920x1080 single-scaler format 24 instead of falling back to
 *     Photo's 4032x3024 dual-scaler format), eliminates CPU 10-bit shift work, and routes
 *     clean 8-bit NV12 ('420v' -> '420f') through BWPreviewStitcherNode with zero errors.
 */
static IMP original_src_cfg_init_xpc;
static IMP original_src_cfg_set_req_fmt;
static IMP original_src_cfg_set_cs;

static bool
hdr10_video_enabled(void)
{
	const char *env = getenv("REDWOOD_HDR10_VIDEO");
	if (env != NULL && env[0] != '\0') {
		return atoi(env) != 0;
	}
	/* 500 ms monotonic TTL avoids per-frame VFS access() storm on 60/120/240fps pipelines. */
	static uint64_t checked_ns;
	static int cached_val;
	uint64_t now_ns = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
	uint64_t last_ns = __atomic_load_n(&checked_ns, __ATOMIC_ACQUIRE);
	if (last_ns != 0ULL && now_ns >= last_ns && (now_ns - last_ns) < 500000000ULL) {
		return __atomic_load_n(&cached_val, __ATOMIC_RELAXED) != 0;
	}
	int val = (access("/private/var/tmp/redwood_hdr10_video", F_OK) == 0) ? 1 : 0;
	__atomic_store_n(&cached_val, val, __ATOMIC_RELAXED);
	__atomic_store_n(&checked_ns, now_ns != 0ULL ? now_ns : 1ULL, __ATOMIC_RELEASE);
	return val != 0;
}

static bool
is_ten_bit_pixel_format(uint32_t pf)
{
	return pf == 0x78343230u /* 'x420' */ ||
	    pf == 0x78343232u /* 'x422' */ ||
	    pf == 0x78663230u /* 'xf20' */ ||
	    pf == 0x70343230u /* 'p420' */ ||
	    pf == 0x70343232u /* 'p422' */;
}

static id
coerce_source_format_to_8bit(id fmt)
{
	if (fmt == nil) {
		return nil;
	}
	SEL fmt_sel = sel_registerName("format");
	SEL copy_sel = sel_registerName("copyWithNewPixelFormat:");
	if (!((BOOL (*)(id, SEL, SEL))objc_msgSend)(fmt, sel_registerName("respondsToSelector:"), fmt_sel) ||
	    !((BOOL (*)(id, SEL, SEL))objc_msgSend)(fmt, sel_registerName("respondsToSelector:"), copy_sel)) {
		return nil;
	}
	uint32_t pf = ((uint32_t (*)(id, SEL))objc_msgSend)(fmt, fmt_sel);
	if (!is_ten_bit_pixel_format(pf)) {
		return nil;
	}
	if (hdr10_video_enabled()) {
		/* Native 10-bit HDR10/HLG P010 ('x420'/'xf20') passes straight to Iris HEVC Main10;
		 * rewrite only packed 10-bit ('p420'/'p422') or 4:2:2 ('x422') -> planar 'x420' P010. */
		if (pf == 0x78343230u /* 'x420' */ || pf == 0x78663230u /* 'xf20' */) {
			return nil;
		}
		id fmt10 = ((id (*)(id, SEL, uint32_t))objc_msgSend)(fmt, copy_sel, 0x78343230u /* 'x420' */);
		if (fmt10 != nil) {
			static unsigned log10_cnt;
			if (log10_cnt < 16) {
				log10_cnt++;
				say("redwood: media: normalized 10-bit HDR format '%c%c%c%c' -> 'x420' (P010)\n",
				    pf_ch(pf, 24), pf_ch(pf, 16), pf_ch(pf, 8), pf_ch(pf, 0));
			}
		}
		return fmt10;
	}
	id fmt8 = ((id (*)(id, SEL, uint32_t))objc_msgSend)(fmt, copy_sel, 0x34323076u /* '420v' */);
	if (fmt8 != nil) {
		static unsigned log_cnt;
		if (log_cnt < 16) {
			log_cnt++;
			say("redwood: media: coerced 10-bit source format '%c%c%c%c' -> '420v' (8-bit SDR)\n",
			    pf_ch(pf, 24), pf_ch(pf, 16), pf_ch(pf, 8), pf_ch(pf, 0));
		}
	}
	return fmt8;
}

/* REDWOOD_TORCH_W21_CS_BEGIN */
/*
 * Wave 21 Display P3 (P3_D65) Source ColorSpace Clamp Policy (pure C11, host-testable):
 *   - ColorSpace 0 = sRGB/BT.709, 1 = Display P3 (P3_D65), 2 = HLG_BT2020, 3 = PQ_BT2020.
 *   - When 10-bit HDR10/HLG video is enabled, preserve all requested ColorSpaces [0..3].
 *   - In 8-bit SDR mode, preserve both sRGB (0) AND Display P3 (1) (even when a 10-bit format
 *     was coerced to 8-bit 420v/420f!), and step down 10-bit-only BT.2020 HDR (cs >= 2) to
 *     Display P3 (1) instead of clipping wide-color captures down to sRGB (0).
 */
static inline int
rw_clamp_source_color_space(int cs, bool hdr10_enabled, bool coerced_10bit_to_8bit)
{
	(void)coerced_10bit_to_8bit;
	if (cs < 0) {
		return 0;
	}
	if (hdr10_enabled) {
		return cs <= 3 ? cs : 2;
	}
	if (cs >= 2) {
		return 1; /* 8-bit wide-color Display P3 (P3_D65) */
	}
	return cs; /* preserve explicit 0 (sRGB) and 1 (P3_D65) */
}
/* REDWOOD_TORCH_W21_CS_END */

static id
src_cfg_init_xpc(id self, SEL selector, id xpc)
{
	id obj = ((id (*)(id, SEL, id))original_src_cfg_init_xpc)(self, selector, xpc);
	if (obj == nil) {
		return nil;
	}
	id req = ((id (*)(id, SEL))objc_msgSend)(obj, sel_registerName("requiredFormat"));
	id fmt8 = coerce_source_format_to_8bit(req);
	if (fmt8 != nil) {
		if (original_src_cfg_set_req_fmt != NULL) {
			((void (*)(id, SEL, id))original_src_cfg_set_req_fmt)(obj, sel_registerName("setRequiredFormat:"), fmt8);
		} else {
			((void (*)(id, SEL, id))objc_msgSend)(obj, sel_registerName("setRequiredFormat:"), fmt8);
		}
		CFRelease((CFTypeRef)fmt8);
	}
	int cs = ((int (*)(id, SEL))objc_msgSend)(obj, sel_registerName("colorSpace"));
	int clamped_cs = rw_clamp_source_color_space(cs, hdr10_video_enabled(), fmt8 != nil);
	if (clamped_cs != cs) {
		static unsigned cs_log;
		if (cs_log < 16) {
			cs_log++;
			say("redwood: media: clamped source colorSpace %d -> %d (%s)\n", cs, clamped_cs,
			    clamped_cs == 1 ? "P3_D65" : "sRGB");
		}
		if (original_src_cfg_set_cs != NULL) {
			((void (*)(id, SEL, int))original_src_cfg_set_cs)(obj, sel_registerName("setColorSpace:"), clamped_cs);
		} else {
			((void (*)(id, SEL, int))objc_msgSend)(obj, sel_registerName("setColorSpace:"), clamped_cs);
		}
	}
	return obj;
}

static void
src_cfg_set_req_fmt(id self, SEL selector, id fmt)
{
	id fmt8 = coerce_source_format_to_8bit(fmt);
	if (fmt8 != nil) {
		((void (*)(id, SEL, id))original_src_cfg_set_req_fmt)(self, selector, fmt8);
		CFRelease((CFTypeRef)fmt8);
		return;
	}
	((void (*)(id, SEL, id))original_src_cfg_set_req_fmt)(self, selector, fmt);
}

static void
src_cfg_set_cs(id self, SEL selector, int cs)
{
	cs = rw_clamp_source_color_space(cs, hdr10_video_enabled(), false);
	((void (*)(id, SEL, int))original_src_cfg_set_cs)(self, selector, cs);
}

/*
 * Stage B (trial-134): True 8-bit HEVC_Main fast recording inside cameracaptured.
 * DYLD_INTERPOSE(VTSessionSetProperty) does not intercept direct calls inside the iOS 26
 * dyld shared cache (CMCapture -> VideoToolbox). Sanitizing the ObjC videoSettings /
 * compressionSettings dictionaries before VTCompressionSessionCreate forces VCPHEVC onto
 * 8-bit HEVC_Main_AutoLevel + BT.709 SDR (profile_idc=1, bits=8), cutting encode time ~2.5x.
 * When REDWOOD_HDR10_VIDEO=1 is active, preserves HEVC_Main10 + BT.2020 HLG/PQ for Iris Main10.
 */
static CFMutableDictionaryRef
sanitize_hevc_dict(CFDictionaryRef src, bool *changed_out)
{
	if (hdr10_video_enabled()) {
		if (changed_out != NULL) {
			*changed_out = false;
		}
		return NULL;
	}
	if (src == NULL || CFGetTypeID(src) != CFDictionaryGetTypeID()) {
		return NULL;
	}
	CFIndex n = CFDictionaryGetCount(src);
	if (n <= 0) {
		return NULL;
	}
	const void **keys = calloc((size_t)n, sizeof(void *));
	const void **vals = calloc((size_t)n, sizeof(void *));
	if (keys == NULL || vals == NULL) {
		free(keys);
		free(vals);
		return NULL;
	}
	CFDictionaryGetKeysAndValues(src, keys, vals);
	CFMutableDictionaryRef mut = NULL;
	bool changed = false;

	for (CFIndex i = 0; i < n; i++) {
		CFTypeRef k = keys[i], v = vals[i];
		if (k == NULL || CFGetTypeID(k) != CFStringGetTypeID()) {
			continue;
		}
		CFStringRef ks = (CFStringRef)k;
		if (v != NULL && CFGetTypeID(v) == CFDictionaryGetTypeID()) {
			bool sub_changed = false;
			CFMutableDictionaryRef sub = sanitize_hevc_dict((CFDictionaryRef)v, &sub_changed);
			if (sub != NULL && sub_changed) {
				if (mut == NULL) {
					mut = CFDictionaryCreateMutableCopy(NULL, 0, src);
				}
				if (mut != NULL) {
					CFDictionarySetValue(mut, ks, sub);
					changed = true;
				}
				CFRelease(sub);
			} else if (sub != NULL) {
				CFRelease(sub);
			}
			continue;
		}
		if (CFEqual(ks, CFSTR("HDRMetadataInsertionMode")) ||
		    CFEqual(ks, CFSTR("PreserveDynamicHDRMetadata"))) {
			if (mut == NULL) {
				mut = CFDictionaryCreateMutableCopy(NULL, 0, src);
			}
			if (mut != NULL) {
				CFDictionaryRemoveValue(mut, ks);
				changed = true;
			}
			continue;
		}
		if (v == NULL || CFGetTypeID(v) != CFStringGetTypeID()) {
			continue;
		}
		CFStringRef vs = (CFStringRef)v;
		CFStringRef repl = NULL;
		if (CFEqual(ks, CFSTR("ProfileLevel")) && CFStringHasPrefix(vs, CFSTR("HEVC_Main10"))) {
			repl = CFSTR("HEVC_Main_AutoLevel");
		} else if ((CFEqual(ks, CFSTR("ColorPrimaries")) || CFEqual(ks, CFSTR("YCbCrMatrix"))) &&
		    CFEqual(vs, CFSTR("ITU_R_2020"))) {
			repl = CFSTR("ITU_R_709_2");
		} else if (CFEqual(ks, CFSTR("TransferFunction")) &&
		    (CFEqual(vs, CFSTR("ITU_R_2100_HLG")) || CFEqual(vs, CFSTR("SMPTE_ST_2084_PQ")))) {
			repl = CFSTR("ITU_R_709_2");
		}
		if (repl != NULL) {
			if (mut == NULL) {
				mut = CFDictionaryCreateMutableCopy(NULL, 0, src);
			}
			if (mut != NULL) {
				CFDictionarySetValue(mut, ks, repl);
				changed = true;
			}
		}
	}
	free(keys);
	free(vals);
	if (changed_out != NULL) {
		*changed_out = changed;
	}
	if (!changed && mut != NULL) {
		CFRelease(mut);
		return NULL;
	}
	return mut;
}

static IMP original_movie_set_vs;
static IMP original_movie_get_vs;
static IMP original_comp_prepare;

static bool
dict_has_hdr_tag(CFDictionaryRef src)
{
	if (src == NULL || CFGetTypeID(src) != CFDictionaryGetTypeID()) {
		return false;
	}
	CFIndex n = CFDictionaryGetCount(src);
	if (n <= 0 || n > 64) {
		return false;
	}
	const void *keys[64], *vals[64];
	CFDictionaryGetKeysAndValues(src, keys, vals);
	for (CFIndex i = 0; i < n; i++) {
		CFTypeRef v = vals[i];
		if (v == NULL) continue;
		if (CFGetTypeID(v) == CFDictionaryGetTypeID()) {
			if (dict_has_hdr_tag((CFDictionaryRef)v)) return true;
		} else if (CFGetTypeID(v) == CFStringGetTypeID()) {
			CFStringRef vs = (CFStringRef)v;
			if (CFStringHasPrefix(vs, CFSTR("HEVC_Main10")) ||
			    CFEqual(vs, CFSTR("ITU_R_2020")) ||
			    CFEqual(vs, CFSTR("ITU_R_2100_HLG")) ||
			    CFEqual(vs, CFSTR("SMPTE_ST_2084_PQ"))) {
				return true;
			}
		}
	}
	return false;
}

static void
movie_set_video_settings(id self, SEL selector, id vs)
{
	bool changed = false;
	CFMutableDictionaryRef clean = sanitize_hevc_dict((CFDictionaryRef)vs, &changed);

	if (hdr10_video_enabled() && dict_has_hdr_tag((CFDictionaryRef)vs)) {
		static unsigned hdr_log;
		if (hdr_log < 8) {
			hdr_log++;
			say("redwood: media: preserved 10-bit HDR10/HLG MovieFileRecordingSettings (BT.2020 HLG/PQ)\n");
		}
	}
	if (clean != NULL && changed) {
		static unsigned log_cnt;
		if (log_cnt < 16) {
			log_cnt++;
			say("redwood: media: coerced MovieFileRecordingSettings setVideoSettings HEVC_Main10 -> HEVC_Main_AutoLevel (8-bit SDR)\n");
		}
		((void (*)(id, SEL, id))original_movie_set_vs)(self, selector, (id)clean);
		CFRelease(clean);
		return;
	}
	if (clean != NULL) {
		CFRelease(clean);
	}
	((void (*)(id, SEL, id))original_movie_set_vs)(self, selector, vs);
}

static id
movie_get_video_settings(id self, SEL selector)
{
	id vs = ((id (*)(id, SEL))original_movie_get_vs)(self, selector);
	if (vs == nil) {
		return nil;
	}
	bool changed = false;
	CFMutableDictionaryRef clean = sanitize_hevc_dict((CFDictionaryRef)vs, &changed);
	if (clean != NULL && changed) {
		static unsigned get_log;
		if (get_log < 16) {
			get_log++;
			say("redwood: media: coerced MovieFileRecordingSettings videoSettings HEVC_Main10 -> HEVC_Main_AutoLevel (8-bit SDR)\n");
		}
		if (original_movie_set_vs != NULL) {
			((void (*)(id, SEL, id))original_movie_set_vs)(self, sel_registerName("setVideoSettings:"), (id)clean);
		}
		CFRelease(clean);
		return ((id (*)(id, SEL))original_movie_get_vs)(self, selector);
	}
	if (clean != NULL) {
		CFRelease(clean);
	}
	return vs;
}

static void
comp_node_prepare(id self, SEL selector)
{
	Ivar iv = class_getInstanceVariable(object_getClass(self), "_compressionSettings");
	if (iv != NULL) {
		ptrdiff_t off = ivar_getOffset(iv);
		id *slot = (id *)((char *)self + off);
		id cur = *slot;
		if (cur != nil && CFGetTypeID((CFTypeRef)cur) == CFDictionaryGetTypeID()) {
			bool changed = false;
			CFMutableDictionaryRef clean = sanitize_hevc_dict((CFDictionaryRef)cur, &changed);
			if (clean != NULL && changed) {
				static unsigned c_log;
				if (c_log < 16) {
					c_log++;
					say("redwood: media: coerced BWVideoCompressorNode _compressionSettings HEVC_Main10 -> HEVC_Main_AutoLevel (8-bit SDR)\n");
				}
				CFDictionaryRef imm = CFDictionaryCreateCopy(NULL, clean);
				CFRelease(clean);
				if (imm != NULL) {
					*slot = (id)imm;
					CFRelease((CFTypeRef)cur);
				}
			} else if (clean != NULL) {
				CFRelease(clean);
			}
		}
	}
	if (original_comp_prepare != NULL) {
		((void (*)(id, SEL))original_comp_prepare)(self, selector);
	}
}

/*
 * Stage B (trial-134): Lightweight Camera.app (CameraUI) capability alignment.
 * Only active when loaded into Camera.app (via /redwood/etc/inject.conf):
 *   1. Keeps Back camera selected when switching into Cinematic mode (_backCinematicModeSupported=1)
 *      so Rear -> Cinematic never forces a jump to the Front camera.
 *   2. Advertises Back 4K60, 1080p120, 1080p240 & Slo-Mo backed by OV50E40 mode4/mode7.
 *   Note: Leave _HDR10BitVideoSupported untouched in CameraUI so Camera.app selects native 16:9
 *   1920x1080 single-scaler video formats (instead of falling back to the 12.2MP 4032x3024 unified
 *   Photo/Video graph); cameracaptured coerces pixel format ('x420'->'420v') and encoder settings
 *   (HEVC_Main10 -> HEVC_Main_AutoLevel 8-bit SDR) transparently.
 */
static IMP original_cam_caps;
static IMP original_portrait_for_pos;
static IMP original_supported_mode_dev;
static bool cam_ui_caps_done;

static bool
str_contains_ci(const char *hay, const char *needle)
{
	if (hay == NULL || needle == NULL || needle[0] == '\0') {
		return false;
	}
	for (const char *h = hay; *h != '\0'; h++) {
		const char *a = h, *b = needle;
		while (*a != '\0' && *b != '\0') {
			char ca = (*a >= 'A' && *a <= 'Z') ? (char)(*a + 32) : *a;
			char cb = (*b >= 'A' && *b <= 'Z') ? (char)(*b + 32) : *b;
			if (ca != cb) {
				break;
			}
			a++;
			b++;
		}
		if (*b == '\0') {
			return true;
		}
	}
	return false;
}

static bool
is_unsafe_portrait_ivar(const char *name)
{
	static const char *const deny[] = {
		"Dual", "Triple", "Quadra", "Telephoto", "SuperWide", "UltraWide",
		"LiDAR", "TrueDepth", "Pearl", "Stereo", "Spatial", "SmartFraming",
		"Macro", "Depth", "Zoom", "Split", "Matte", "AutoMacro",
	};
	for (size_t i = 0; i < sizeof(deny) / sizeof(deny[0]); i++) {
		if (str_contains_ci(name, deny[i])) {
			return true;
		}
	}
	return false;
}

static bool
cam_ret_true(__unused id self, __unused SEL _cmd)
{
	return true;
}

static bool
hook_portrait_for_pos(id self, SEL _cmd, long pos)
{
	if (pos == 0) {
		return true;
	}
	return original_portrait_for_pos != NULL ?
	    ((bool (*)(id, SEL, long))original_portrait_for_pos)(self, _cmd, pos) : false;
}

static bool
hook_supported_mode_dev(id self, SEL _cmd, long mode, long dev)
{
	if (mode == 6 && dev == 0) {
		return true;
	}
	return original_supported_mode_dev != NULL ?
	    ((bool (*)(id, SEL, long, long))original_supported_mode_dev)(self, _cmd, mode, dev) : false;
}

static void
set_bool_ivar(id obj, const char *ivar_name, bool value)
{
	Ivar iv = class_getInstanceVariable(object_getClass(obj), ivar_name);
	if (iv != NULL) {
		*(uint8_t *)((char *)obj + ivar_getOffset(iv)) = value ? 1u : 0u;
	}
}

static int
get_bool_ivar(id obj, const char *ivar_name)
{
	Ivar iv = class_getInstanceVariable(object_getClass(obj), ivar_name);
	return iv != NULL ? (int)(*(uint8_t *)((char *)obj + ivar_getOffset(iv))) : -1;
}

static id
hook_cam_capabilities(id cls, SEL selector)
{
	id caps = ((id (*)(id, SEL))original_cam_caps)(cls, selector);
	static bool patched;
	if (caps != nil && !patched) {
		patched = true;
		Class cap_cls = object_getClass(caps);
		int b_cin = get_bool_ivar(caps, "_backCinematicModeSupported");
		int f_cin = get_bool_ivar(caps, "_frontCinematicModeSupported");
		int b4k60 = get_bool_ivar(caps, "_back4k60VideoSupported");
		int b120 = get_bool_ivar(caps, "_back1080p120Supported");
		int b240 = get_bool_ivar(caps, "_back1080p240Supported");
		int b_port = get_bool_ivar(caps, "_backPortraitModeSupported");
		int f_port = get_bool_ivar(caps, "_frontPortraitModeSupported");
		int b_sc_port = get_bool_ivar(caps, "_backSingleCameraPortraitModeSupported");
		int f_sc_port = get_bool_ivar(caps, "_frontSingleCameraPortraitModeSupported");

		set_bool_ivar(caps, "_backCinematicModeSupported", true);
		set_bool_ivar(caps, "_back4k60VideoSupported", true);
		set_bool_ivar(caps, "_back1080p120Supported", true);
		set_bool_ivar(caps, "_back1080p240Supported", true);
		set_bool_ivar(caps, "_backSlomoSupported", true);
		set_bool_ivar(caps, "_backPortraitModeSupported", true);
		set_bool_ivar(caps, "_backSingleCameraPortraitModeSupported", true);
		set_bool_ivar(caps, "_portraitModeSupported", true);

		/* Mirror any safe Front single-camera Portrait capability ivars onto Back */
		unsigned int icnt = 0;
		Ivar *ivars = class_copyIvarList(cap_cls, &icnt);
		unsigned int mirrored = 0;
		if (ivars != NULL) {
			for (unsigned int i = 0; i < icnt; i++) {
				const char *nm = ivar_getName(ivars[i]);
				const char *tp = ivar_getTypeEncoding(ivars[i]);
				if (nm == NULL || tp == NULL || (tp[0] != 'B' && tp[0] != 'c')) {
					continue;
				}
				uint8_t val = *(uint8_t *)((char *)caps + ivar_getOffset(ivars[i]));
				if (str_contains_ci(nm, "portrait") || str_contains_ci(nm, "singlecamera")) {
					say("redwood: camera-ui: ivar %s=%u\n", nm, (unsigned)val);
				}
				if (val != 0 && strncmp(nm, "_front", 6) == 0 &&
				    str_contains_ci(nm, "portrait") && !is_unsafe_portrait_ivar(nm)) {
					char back_nm[128];
					int n = snprintf(back_nm, sizeof(back_nm), "_back%s", nm + 6);
					if (n > 0 && (size_t)n < sizeof(back_nm)) {
						Ivar biv = class_getInstanceVariable(cap_cls, back_nm);
						if (biv != NULL) {
							const char *btp = ivar_getTypeEncoding(biv);
							if (btp != NULL && (btp[0] == 'B' || btp[0] == 'c')) {
								uint8_t *bp = (uint8_t *)((char *)caps + ivar_getOffset(biv));
								if (*bp == 0) {
									*bp = 1u;
									mirrored++;
									say("redwood: camera-ui: mirrored %s=1 -> %s=1\n", nm, back_nm);
								}
							}
						}
					}
				}
			}
			free(ivars);
		}

		/* Method-level safeguards so Rear Portrait never falls back to Front */
		int m_bport = -1, m_fport = -1, m_pos0 = -1, m_pos1 = -1, m_m6b = -1, m_m6f = -1;
		SEL s_bport = sel_registerName("isBackPortraitModeSupported");
		Method mm_bport = class_getInstanceMethod(cap_cls, s_bport);
		if (mm_bport != NULL) {
			IMP imp = method_getImplementation(mm_bport);
			m_bport = ((bool (*)(id, SEL))imp)(caps, s_bport) ? 1 : 0;
			if (m_bport == 0) {
				method_setImplementation(mm_bport, (IMP)cam_ret_true);
				m_bport = 2;
			}
		}
		SEL s_bsc = sel_registerName("isBackSingleCameraPortraitModeSupported");
		Method mm_bsc = class_getInstanceMethod(cap_cls, s_bsc);
		if (mm_bsc != NULL) {
			IMP imp = method_getImplementation(mm_bsc);
			if (!((bool (*)(id, SEL))imp)(caps, s_bsc)) {
				method_setImplementation(mm_bsc, (IMP)cam_ret_true);
			}
		}
		SEL s_fport = sel_registerName("isFrontPortraitModeSupported");
		Method mm_fport = class_getInstanceMethod(cap_cls, s_fport);
		if (mm_fport != NULL) {
			IMP imp = method_getImplementation(mm_fport);
			m_fport = ((bool (*)(id, SEL))imp)(caps, s_fport) ? 1 : 0;
		}
		SEL s_pos = sel_registerName("isPortraitModeSupportedForDevicePosition:");
		Method mm_pos = class_getInstanceMethod(cap_cls, s_pos);
		if (mm_pos != NULL) {
			IMP imp = method_getImplementation(mm_pos);
			m_pos0 = ((bool (*)(id, SEL, long))imp)(caps, s_pos, 0) ? 1 : 0;
			m_pos1 = ((bool (*)(id, SEL, long))imp)(caps, s_pos, 1) ? 1 : 0;
			if (m_pos0 == 0 && m_pos1 == 1) {
				original_portrait_for_pos = imp;
				method_setImplementation(mm_pos, (IMP)hook_portrait_for_pos);
				m_pos0 = 2;
			}
		}
		SEL s_mdev = sel_registerName("isSupportedMode:withDevice:");
		Method mm_mdev = class_getInstanceMethod(cap_cls, s_mdev);
		if (mm_mdev != NULL) {
			IMP imp = method_getImplementation(mm_mdev);
			m_m6b = ((bool (*)(id, SEL, long, long))imp)(caps, s_mdev, 6, 0) ? 1 : 0;
			m_m6f = ((bool (*)(id, SEL, long, long))imp)(caps, s_mdev, 6, 1) ? 1 : 0;
			if (m_m6b == 0 && m_m6f == 1) {
				original_supported_mode_dev = imp;
				method_setImplementation(mm_mdev, (IMP)hook_supported_mode_dev);
				m_m6b = 2;
			}
		}

		say("redwood: camera-ui: CAMCaptureCapabilities patched (before: backCin=%d frontCin=%d 4k60=%d 120=%d 240=%d backPort=%d/%d frontPort=%d/%d mirrored=%u; methods: bPort=%d fPort=%d pos0/1=%d/%d m6=%d/%d)\n",
		    b_cin, f_cin, b4k60, b120, b240, b_port, b_sc_port, f_port, f_sc_port,
		    mirrored, m_bport, m_fport, m_pos0, m_pos1, m_m6b, m_m6f);
	}
	return caps;
}

static void
camera_ui_image_added(__unused const struct mach_header *header, __unused intptr_t slide)
{
	if (!__atomic_load_n(&cam_ui_caps_done, __ATOMIC_ACQUIRE)) {
		Class cls = objc_getClass("CAMCaptureCapabilities");
		if (cls != NULL) {
			SEL sel = sel_registerName("capabilities");
			Method m = class_getClassMethod(cls, sel);
			if (m != NULL) {
				original_cam_caps = method_getImplementation(m);
				method_setImplementation(m, (IMP)hook_cam_capabilities);
				__atomic_store_n(&cam_ui_caps_done, true, __ATOMIC_RELEASE);
				say("redwood: camera-ui: hooked +[CAMCaptureCapabilities capabilities]\n");
			}
		}
	}
}

/*
 * R3.1a: Lock-free BWPixelTransferNode 420f/420v -> BGRA NEON fast path inside cameracaptured.
 * Eliminates VideoToolbox 2-pass uncached IOSurface vImage/Metal stalls and BWGraph stop-timeout
 * hangs (SIGTRAP / -11819 / 0x8BADF00D) for QR scanners (e.g. Hiddify mobile_scanner BGRA R:90)
 * while passing all Camera.app non-BGRA paths straight through in <50 ns.
 */
static IMP original_pxfer_render;
static IMP original_pxfer_eod;

typedef OSStatus (*fn_BWCMSampleBufferCreateCopyWithNewPixelBuffer)(
    CMSampleBufferRef src_sbuf, CVPixelBufferRef new_pb,
    CFTypeRef *io_fmt_desc, CMSampleBufferRef *out_sbuf);

struct rw_cgrect {
	double x, y, w, h;
};

struct rw_pxfer_ivars {
	bool      ready;
	ptrdiff_t off_output;
	ptrdiff_t off_fmt_desc;
	ptrdiff_t off_emit_sem;
	ptrdiff_t off_make_live;
	ptrdiff_t off_live_rot;
	ptrdiff_t off_live_fh;
	ptrdiff_t off_live_fv;
	ptrdiff_t off_live_crop_mode;
	ptrdiff_t off_have_live_crop;
	ptrdiff_t off_live_crop_rect;
	ptrdiff_t off_live_markers;
	ptrdiff_t off_live_doc;
	ptrdiff_t off_live_upright;
	ptrdiff_t off_live_iris_vis;
	ptrdiff_t off_gen_hist;
	ptrdiff_t off_applies_pcr;
	ptrdiff_t off_first_proc;
	bool      rot_is_int32;
	bool      crop_is_int32;
	bool      crop_rect_ok;
	fn_BWCMSampleBufferCreateCopyWithNewPixelBuffer copy_with_new_pb;
};

static struct rw_pxfer_ivars g_pxfer_iv;
static pthread_once_t g_pxfer_iv_once = PTHREAD_ONCE_INIT;
static uint64_t g_pxfer_fast_frames;
static uint64_t g_pxfer_bgra_frames;
static uint64_t g_pxfer_nv12_frames;
static uint64_t g_pxfer_fast_us_sum;
static uint64_t g_pxfer_fast_us_max;
static uint64_t g_pxfer_pool_empty;
static uint64_t g_pxfer_intr_remapped;
static uint64_t g_pxfer_p010_hdr_tagged;

static ptrdiff_t
pxfer_find_ivar(Class cls, const char *name, char *type0_out)
{
	Ivar iv = class_getInstanceVariable(cls, name);
	if (iv == NULL) {
		if (type0_out != NULL) *type0_out = '\0';
		return -1;
	}
	if (type0_out != NULL) {
		const char *tp = ivar_getTypeEncoding(iv);
		*type0_out = (tp != NULL) ? tp[0] : '\0';
	}
	return ivar_getOffset(iv);
}

static void
pxfer_init_ivars_once(void)
{
	Class cls = objc_getClass("BWPixelTransferNode");
	if (cls == NULL) {
		return;
	}
	char rot_t = '\0', crop_t = '\0', crect_t = '\0';
	g_pxfer_iv.off_output         = pxfer_find_ivar(cls, "_output", NULL);
	g_pxfer_iv.off_fmt_desc       = pxfer_find_ivar(cls, "_outputFormatDescription", NULL);
	g_pxfer_iv.off_emit_sem       = pxfer_find_ivar(cls, "_emitSampleBufferSemaphore", NULL);
	g_pxfer_iv.off_make_live      = pxfer_find_ivar(cls, "_makeCurrentConfigurationLiveOnNextRenderCallback", NULL);
	g_pxfer_iv.off_live_rot       = pxfer_find_ivar(cls, "_liveRotationDegrees", &rot_t);
	g_pxfer_iv.off_live_fh        = pxfer_find_ivar(cls, "_liveFlipHorizontal", NULL);
	g_pxfer_iv.off_live_fv        = pxfer_find_ivar(cls, "_liveFlipVertical", NULL);
	g_pxfer_iv.off_live_crop_mode = pxfer_find_ivar(cls, "_liveCropMode", &crop_t);
	g_pxfer_iv.off_have_live_crop = pxfer_find_ivar(cls, "_haveLiveInputCropRect", NULL);
	g_pxfer_iv.off_live_crop_rect = pxfer_find_ivar(cls, "_liveInputCropRect", &crect_t);
	g_pxfer_iv.off_live_markers   = pxfer_find_ivar(cls, "_liveExpectsMarkerBuffers", NULL);
	g_pxfer_iv.off_live_doc       = pxfer_find_ivar(cls, "_liveDeviceOrientationCorrectionEnabled", NULL);
	g_pxfer_iv.off_live_upright   = pxfer_find_ivar(cls, "_liveAppliesUprightExifOrientationTransformToInput", NULL);
	g_pxfer_iv.off_live_iris_vis  = pxfer_find_ivar(cls, "_liveUpdatesSampleBufferMetadataForIrisVIS", NULL);
	g_pxfer_iv.off_gen_hist       = pxfer_find_ivar(cls, "_generatesHistogram", NULL);
	g_pxfer_iv.off_applies_pcr    = pxfer_find_ivar(cls, "_appliesPrimaryCaptureRect", NULL);
	g_pxfer_iv.off_first_proc     = pxfer_find_ivar(cls, "_firstFrameProcessed", NULL);
	g_pxfer_iv.rot_is_int32       = (rot_t == 'i' || rot_t == 'I');
	g_pxfer_iv.crop_is_int32      = (crop_t == 'i' || crop_t == 'I');
	g_pxfer_iv.crop_rect_ok       = (g_pxfer_iv.off_live_crop_rect >= 0 && crect_t == '{');
	g_pxfer_iv.copy_with_new_pb   = (fn_BWCMSampleBufferCreateCopyWithNewPixelBuffer)
	    dlsym(RTLD_DEFAULT, "BWCMSampleBufferCreateCopyWithNewPixelBuffer");

	g_pxfer_iv.ready = (g_pxfer_iv.off_output >= 0 && g_pxfer_iv.off_fmt_desc >= 0 &&
	    g_pxfer_iv.off_live_rot >= 0 && g_pxfer_iv.rot_is_int32 &&
	    g_pxfer_iv.off_live_crop_mode >= 0 && g_pxfer_iv.crop_is_int32 &&
	    g_pxfer_iv.copy_with_new_pb != NULL);
}

static inline bool
pxfer_read_bool_ivar(id self, ptrdiff_t off, bool fallback)
{
	if (off < 0) return fallback;
	return (*(const uint8_t *)((const char *)self + off)) != 0u;
}

static bool
pxfer_neon_disabled(void)
{
	const char *env = getenv("REDWOOD_PXFER_NEON_OFF");
	if (env != NULL && env[0] != '\0' && strcmp(env, "0") != 0) {
		return true;
	}
	static uint64_t checked_ns;
	static int cached_val;
	uint64_t now_ns = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
	uint64_t last_ns = __atomic_load_n(&checked_ns, __ATOMIC_ACQUIRE);
	if (last_ns != 0ULL && now_ns >= last_ns && (now_ns - last_ns) < 500000000ULL) {
		return __atomic_load_n(&cached_val, __ATOMIC_RELAXED) != 0;
	}
	int val = (access("/private/var/tmp/redwood_pxfer_neon_off", F_OK) == 0) ? 1 : 0;
	__atomic_store_n(&cached_val, val, __ATOMIC_RELAXED);
	__atomic_store_n(&checked_ns, now_ns != 0ULL ? now_ns : 1ULL, __ATOMIC_RELEASE);
	return val != 0;
}

/* REDWOOD_PXFER_W8_HDR_INTR_BEGIN */
/*
 * Wave 8 Geometric 48-byte Apple matrix_float3x3 Intrinsics Remapper for BWPixelTransferNode
 * (portable C11, zero heap allocations, host ASan+LSan+UBSan testable).
 * Remaps source camera intrinsics across exact pixel crop + scale + 0/90/180/270 rotation + flipH/V.
 */
static int
rw_pxfer_w8_norm_rot(int rot_deg)
{
	int r = rot_deg % 360;
	if (r < 0) r += 360;
	if (r == 90 || r == 180 || r == 270) return r;
	return 0;
}

static bool
rw_pxfer_remap_intrinsics_48b(const uint8_t src48[48],
    uint32_t crop_x, uint32_t crop_y, uint32_t crop_w, uint32_t crop_h,
    uint32_t dst_w, uint32_t dst_h, int rot_deg, bool flip_h, bool flip_v,
    uint8_t dst48[48])
{
	if (src48 == NULL || dst48 == NULL ||
	    crop_w == 0u || crop_h == 0u || dst_w == 0u || dst_h == 0u) {
		return false;
	}
	float fx = 0.0f, fy = 0.0f, ox = 0.0f, oy = 0.0f, m22 = 0.0f;
	memcpy(&fx,  src48 +  0, sizeof(float));
	memcpy(&fy,  src48 + 20, sizeof(float));
	memcpy(&ox,  src48 + 32, sizeof(float));
	memcpy(&oy,  src48 + 36, sizeof(float));
	memcpy(&m22, src48 + 40, sizeof(float));
	if (!isfinite(fx) || !isfinite(fy) || !isfinite(ox) || !isfinite(oy) || !isfinite(m22) ||
	    fx <= 1.0f || fy <= 1.0f || fabsf(m22 - 1.0f) > 0.05f) {
		return false;
	}
	int rot = rw_pxfer_w8_norm_rot(rot_deg);
	bool swap = (rot == 90 || rot == 270);
	double eff_dw = swap ? (double)dst_h : (double)dst_w;
	double eff_dh = swap ? (double)dst_w : (double)dst_h;
	double sx = eff_dw / (double)crop_w;
	double sy = eff_dh / (double)crop_h;

	double fx_s = (double)fx * sx;
	double fy_s = (double)fy * sy;
	double ox_s = ((double)ox - (double)crop_x) * sx;
	double oy_s = ((double)oy - (double)crop_y) * sy;

	double out_fx = fx_s, out_fy = fy_s, out_ox = ox_s, out_oy = oy_s;
	if (rot == 90) {
		out_fx = fy_s;
		out_fy = fx_s;
		out_ox = (double)dst_w - oy_s;
		out_oy = ox_s;
	} else if (rot == 180) {
		out_ox = (double)dst_w - ox_s;
		out_oy = (double)dst_h - oy_s;
	} else if (rot == 270) {
		out_fx = fy_s;
		out_fy = fx_s;
		out_ox = oy_s;
		out_oy = (double)dst_h - ox_s;
	}
	if (flip_h) {
		out_ox = (double)dst_w - out_ox;
	}
	if (flip_v) {
		out_oy = (double)dst_h - out_oy;
	}
	float r_fx = (float)out_fx, r_fy = (float)out_fy;
	float r_ox = (float)out_ox, r_oy = (float)out_oy;
	float one = 1.0f;
	if (!isfinite(r_fx) || !isfinite(r_fy) || !isfinite(r_ox) || !isfinite(r_oy) ||
	    r_fx <= 1.0f || r_fy <= 1.0f) {
		return false;
	}
	memset(dst48, 0, 48u);
	memcpy(dst48 +  0, &r_fx, sizeof(float));
	memcpy(dst48 + 20, &r_fy, sizeof(float));
	memcpy(dst48 + 32, &r_ox, sizeof(float));
	memcpy(dst48 + 36, &r_oy, sizeof(float));
	memcpy(dst48 + 40, &one,  sizeof(float));
	return true;
}
/* REDWOOD_PXFER_W8_HDR_INTR_END */

static void
pxfer_ensure_p010_hdr_attachments(CVPixelBufferRef src_pb)
{
	if (src_pb == NULL || !hdr10_video_enabled()) {
		return;
	}
	CFTypeRef cur_cp = CVBufferCopyAttachment(src_pb, kCVImageBufferColorPrimariesKey, NULL);
	CFTypeRef cur_ym = CVBufferCopyAttachment(src_pb, kCVImageBufferYCbCrMatrixKey, NULL);
	CFTypeRef cur_tf = CVBufferCopyAttachment(src_pb, kCVImageBufferTransferFunctionKey, NULL);
	bool has_2020 = (cur_cp != NULL && CFGetTypeID(cur_cp) == CFStringGetTypeID() &&
	    CFEqual(cur_cp, kCVImageBufferColorPrimaries_ITU_R_2020));
	bool has_ym_2020 = (cur_ym != NULL && CFGetTypeID(cur_ym) == CFStringGetTypeID() &&
	    CFEqual(cur_ym, kCVImageBufferYCbCrMatrix_ITU_R_2020));
	bool has_hdr_tf = (cur_tf != NULL && CFGetTypeID(cur_tf) == CFStringGetTypeID() &&
	    (CFEqual(cur_tf, kCVImageBufferTransferFunction_ITU_R_2100_HLG) ||
	     CFEqual(cur_tf, kCVImageBufferTransferFunction_SMPTE_ST_2084_PQ)));
	if (!has_2020) {
		CVBufferSetAttachment(src_pb, kCVImageBufferColorPrimariesKey,
		    kCVImageBufferColorPrimaries_ITU_R_2020, kCVAttachmentMode_ShouldPropagate);
	}
	if (!has_ym_2020) {
		CVBufferSetAttachment(src_pb, kCVImageBufferYCbCrMatrixKey,
		    kCVImageBufferYCbCrMatrix_ITU_R_2020, kCVAttachmentMode_ShouldPropagate);
	}
	if (!has_hdr_tf) {
		CVBufferSetAttachment(src_pb, kCVImageBufferTransferFunctionKey,
		    kCVImageBufferTransferFunction_ITU_R_2100_HLG, kCVAttachmentMode_ShouldPropagate);
	}
	CVBufferSetAttachment(src_pb, kCVImageBufferChromaLocationTopFieldKey,
	    kCVImageBufferChromaLocation_Left, kCVAttachmentMode_ShouldPropagate);
	CVBufferSetAttachment(src_pb, kCVImageBufferChromaLocationBottomFieldKey,
	    kCVImageBufferChromaLocation_Left, kCVAttachmentMode_ShouldPropagate);
	if (cur_cp != NULL) CFRelease(cur_cp);
	if (cur_ym != NULL) CFRelease(cur_ym);
	if (cur_tf != NULL) CFRelease(cur_tf);
	(void)__atomic_add_fetch(&g_pxfer_p010_hdr_tagged, 1ULL, __ATOMIC_RELAXED);
}

static enum rw_pxfer_matrix
pxfer_detect_matrix(CVPixelBufferRef src_pb, uint32_t src_pf)
{
	CFTypeRef mat = CVBufferCopyAttachment(src_pb, kCVImageBufferYCbCrMatrixKey, NULL);
	if (mat != NULL) {
		bool is_601 = (CFGetTypeID(mat) == CFStringGetTypeID() &&
		    CFStringFind((CFStringRef)mat, CFSTR("601"), 0).location != kCFNotFound);
		bool is_709 = (CFGetTypeID(mat) == CFStringGetTypeID() &&
		    CFStringFind((CFStringRef)mat, CFSTR("709"), 0).location != kCFNotFound);
		CFRelease(mat);
		if (is_601) return RW_PXFER_MATRIX_BT601;
		if (is_709) return RW_PXFER_MATRIX_BT709;
	}
	return (src_pf == RW_PXFER_PF_420F) ? RW_PXFER_MATRIX_BT601 : RW_PXFER_MATRIX_BT709;
}

static void
pxfer_node_render(id self, SEL selector, CMSampleBufferRef sbuf, id input)
{
	if (!in_cameracaptured() || sbuf == NULL || pxfer_neon_disabled()) {
		((void (*)(id, SEL, CMSampleBufferRef, id))original_pxfer_render)(self, selector, sbuf, input);
		return;
	}

	CVPixelBufferRef src_pb = CMSampleBufferGetImageBuffer(sbuf);
	if (src_pb == NULL) {
		((void (*)(id, SEL, CMSampleBufferRef, id))original_pxfer_render)(self, selector, sbuf, input);
		return;
	}
	uint32_t src_pf = (uint32_t)CVPixelBufferGetPixelFormatType(src_pb);
	if (!rw_pxfer_is_nv12(src_pf)) {
		if (src_pf == 0x78343230u /* 'x420' */ || src_pf == 0x78663230u /* 'xf20' */) {
			pxfer_ensure_p010_hdr_attachments(src_pb);
		}
		((void (*)(id, SEL, CMSampleBufferRef, id))original_pxfer_render)(self, selector, sbuf, input);
		return;
	}

	pthread_once(&g_pxfer_iv_once, pxfer_init_ivars_once);
	if (!g_pxfer_iv.ready) {
		((void (*)(id, SEL, CMSampleBufferRef, id))original_pxfer_render)(self, selector, sbuf, input);
		return;
	}

	/* Ensure pending configuration is made live before reading _live* ivars */
	if (pxfer_read_bool_ivar(self, g_pxfer_iv.off_make_live, false)) {
		((void (*)(id, SEL))objc_msgSend)(self, sel_registerName("_makeCurrentConfigurationLive"));
		if (g_pxfer_iv.off_make_live >= 0) {
			*(uint8_t *)((char *)self + g_pxfer_iv.off_make_live) = 0u;
		}
	}

	id out_node = *(id *)((char *)self + g_pxfer_iv.off_output);
	if (out_node == nil) {
		((void (*)(id, SEL, CMSampleBufferRef, id))original_pxfer_render)(self, selector, sbuf, input);
		return;
	}

	/* Fast O(1) filter: accept BGRA and 420f/420v; bypass P010 ('x420') & zero-op passthrough in <50 ns */
	id live_fmt = ((id (*)(id, SEL))objc_msgSend)(out_node, sel_registerName("liveFormat"));
	if (live_fmt == nil) {
		((void (*)(id, SEL, CMSampleBufferRef, id))original_pxfer_render)(self, selector, sbuf, input);
		return;
	}
	uint32_t dst_pf = ((uint32_t (*)(id, SEL))objc_msgSend)(live_fmt, sel_registerName("pixelFormat"));
	if (dst_pf != RW_PXFER_PF_BGRA && !rw_pxfer_is_nv12(dst_pf)) {
		((void (*)(id, SEL, CMSampleBufferRef, id))original_pxfer_render)(self, selector, sbuf, input);
		return;
	}

	struct rw_pxfer_node_state st;
	memset(&st, 0, sizeof(st));
	st.src_pf          = src_pf;
	st.dst_pf          = dst_pf;
	st.src_w           = (uint32_t)CVPixelBufferGetWidth(src_pb);
	st.src_h           = (uint32_t)CVPixelBufferGetHeight(src_pb);
	st.dst_w           = (uint32_t)((unsigned long (*)(id, SEL))objc_msgSend)(live_fmt, sel_registerName("width"));
	st.dst_h           = (uint32_t)((unsigned long (*)(id, SEL))objc_msgSend)(live_fmt, sel_registerName("height"));
	st.rot_deg         = *(const int32_t *)((const char *)self + g_pxfer_iv.off_live_rot);
	st.crop_mode       = *(const int32_t *)((const char *)self + g_pxfer_iv.off_live_crop_mode);
	st.flip_h          = pxfer_read_bool_ivar(self, g_pxfer_iv.off_live_fh, false);
	st.flip_v          = pxfer_read_bool_ivar(self, g_pxfer_iv.off_live_fv, false);
	st.has_emit_sem    = (g_pxfer_iv.off_emit_sem >= 0 &&
	                      *(void **)((char *)self + g_pxfer_iv.off_emit_sem) != NULL);
	st.expects_markers = pxfer_read_bool_ivar(self, g_pxfer_iv.off_live_markers, false);
	st.doc_enabled     = pxfer_read_bool_ivar(self, g_pxfer_iv.off_live_doc, false);
	st.upright_exif    = pxfer_read_bool_ivar(self, g_pxfer_iv.off_live_upright, false);
	st.iris_vis_meta   = pxfer_read_bool_ivar(self, g_pxfer_iv.off_live_iris_vis, false);
	st.gen_histogram   = pxfer_read_bool_ivar(self, g_pxfer_iv.off_gen_hist, false);
	st.applies_pcr     = pxfer_read_bool_ivar(self, g_pxfer_iv.off_applies_pcr, false);
	st.has_custom_crop = pxfer_read_bool_ivar(self, g_pxfer_iv.off_have_live_crop, false);
	if (st.has_custom_crop && g_pxfer_iv.crop_rect_ok) {
		struct rw_cgrect cr;
		memcpy(&cr, (const char *)self + g_pxfer_iv.off_live_crop_rect, sizeof(cr));
		st.crop_x = cr.x;
		st.crop_y = cr.y;
		st.crop_w = cr.w;
		st.crop_h = cr.h;
	}
	if (!rw_pxfer_can_fastpath_v2(&st) || CVPixelBufferGetPlaneCount(src_pb) < 2) {
		((void (*)(id, SEL, CMSampleBufferRef, id))original_pxfer_render)(self, selector, sbuf, input);
		return;
	}

	id pool = ((id (*)(id, SEL))objc_msgSend)(out_node, sel_registerName("livePixelBufferPool"));
	if (pool == nil) {
		((void (*)(id, SEL, CMSampleBufferRef, id))original_pxfer_render)(self, selector, sbuf, input);
		return;
	}
	CVPixelBufferRef dst_pb = ((CVPixelBufferRef (*)(id, SEL))objc_msgSend)(pool, sel_registerName("newPixelBuffer"));
	if (dst_pb == NULL) {
		/* Pool exhausted under downstream backpressure: drop frame cleanly instead of
		 * falling back to original VideoToolbox (which would spin up VT sessions). */
		uint64_t pe = __atomic_add_fetch(&g_pxfer_pool_empty, 1ULL, __ATOMIC_RELAXED);
		if (pe == 1ULL || (pe % 100ULL) == 0ULL) {
			say("redwood: media: pxfer-neon pool empty #%llu (dropping frame cleanly)\n",
			    (unsigned long long)pe);
		}
		return;
	}
	uint32_t actual_pf = (uint32_t)CVPixelBufferGetPixelFormatType(dst_pb);
	bool dst_bgra = (actual_pf == RW_PXFER_PF_BGRA);
	bool dst_nv12 = rw_pxfer_is_nv12(actual_pf);
	if ((!dst_bgra && !dst_nv12) || (dst_nv12 && CVPixelBufferGetPlaneCount(dst_pb) < 2)) {
		CFRelease(dst_pb);
		((void (*)(id, SEL, CMSampleBufferRef, id))original_pxfer_render)(self, selector, sbuf, input);
		return;
	}

	uint32_t actual_dw = (uint32_t)CVPixelBufferGetWidth(dst_pb);
	uint32_t actual_dh = (uint32_t)CVPixelBufferGetHeight(dst_pb);
	enum rw_pxfer_matrix mat = pxfer_detect_matrix(src_pb, src_pf);

	uint64_t t0 = mach_absolute_time();
	bool ok = false;
	uint32_t j_cx = 0u, j_cy = 0u, j_cw = st.src_w, j_ch = st.src_h;
	if (CVPixelBufferLockBaseAddress(src_pb, kCVPixelBufferLock_ReadOnly) == kCVReturnSuccess) {
		if (CVPixelBufferLockBaseAddress(dst_pb, 0) == kCVReturnSuccess) {
			const uint8_t *sy  = (const uint8_t *)CVPixelBufferGetBaseAddressOfPlane(src_pb, 0);
			const uint8_t *suv = (const uint8_t *)CVPixelBufferGetBaseAddressOfPlane(src_pb, 1);
			size_t sys  = CVPixelBufferGetBytesPerRowOfPlane(src_pb, 0);
			size_t suvs = CVPixelBufferGetBytesPerRowOfPlane(src_pb, 1);
			uint8_t *dp0 = dst_bgra ? (uint8_t *)CVPixelBufferGetBaseAddress(dst_pb)
			                        : (uint8_t *)CVPixelBufferGetBaseAddressOfPlane(dst_pb, 0);
			size_t ds0   = dst_bgra ? CVPixelBufferGetBytesPerRow(dst_pb)
			                        : CVPixelBufferGetBytesPerRowOfPlane(dst_pb, 0);
			uint8_t *dp1 = dst_bgra ? NULL : (uint8_t *)CVPixelBufferGetBaseAddressOfPlane(dst_pb, 1);
			size_t ds1   = dst_bgra ? 0u : CVPixelBufferGetBytesPerRowOfPlane(dst_pb, 1);
			uint32_t pieces = ((uint64_t)st.src_w * (uint64_t)st.src_h >= 512ULL * 512ULL) ? 4u : 1u;

			struct rw_pxfer_job job;
			if (rw_pxfer_prepare_ex(&job, sy, sys, suv, suvs,
			    st.src_w, st.src_h, src_pf, mat, dp0, ds0, dp1, ds1,
			    actual_dw, actual_dh, actual_pf,
			    st.rot_deg, st.flip_h, st.flip_v, st.crop_mode,
			    st.has_custom_crop, st.crop_x, st.crop_y, st.crop_w, st.crop_h, pieces)) {
				j_cx = job.crop_x;
				j_cy = job.crop_y;
				j_cw = job.crop_w;
				j_ch = job.crop_h;
				if (job.pieces > 1u) {
					dispatch_apply_f(job.pieces,
					    dispatch_get_global_queue(QOS_CLASS_USER_INTERACTIVE, 0),
					    &job, rw_pxfer_run_piece);
				} else {
					rw_pxfer_run_piece(&job, 0u);
				}
				ok = true;
			}
			CVPixelBufferUnlockBaseAddress(dst_pb, 0);
		}
		CVPixelBufferUnlockBaseAddress(src_pb, kCVPixelBufferLock_ReadOnly);
	}

	if (!ok) {
		CFRelease(dst_pb);
		((void (*)(id, SEL, CMSampleBufferRef, id))original_pxfer_render)(self, selector, sbuf, input);
		return;
	}

	/* Set accurate color attachments BEFORE creating the output sample buffer so cached
	 * _outputFormatDescription inherits exact RGB or YCbCr/HDR color metadata on frame 1. */
	CFTypeRef src_cp = CVBufferCopyAttachment(src_pb, kCVImageBufferColorPrimariesKey, NULL);
	CFTypeRef src_tf = CVBufferCopyAttachment(src_pb, kCVImageBufferTransferFunctionKey, NULL);
	CFTypeRef use_cp = (src_cp != NULL && CFGetTypeID(src_cp) == CFStringGetTypeID())
	    ? src_cp : (CFTypeRef)kCVImageBufferColorPrimaries_ITU_R_709_2;
	CFTypeRef use_tf = (src_tf != NULL && CFGetTypeID(src_tf) == CFStringGetTypeID())
	    ? src_tf : (CFTypeRef)kCVImageBufferTransferFunction_ITU_R_709_2;
	if (dst_bgra) {
		CVBufferRemoveAttachment(dst_pb, kCVImageBufferYCbCrMatrixKey);
		CVBufferRemoveAttachment(dst_pb, kCVImageBufferChromaLocationTopFieldKey);
		CVBufferRemoveAttachment(dst_pb, kCVImageBufferChromaLocationBottomFieldKey);
	} else {
		CVBufferSetAttachment(dst_pb, kCVImageBufferYCbCrMatrixKey,
		    mat == RW_PXFER_MATRIX_BT601 ? kCVImageBufferYCbCrMatrix_ITU_R_601_4
		                                 : kCVImageBufferYCbCrMatrix_ITU_R_709_2,
		    kCVAttachmentMode_ShouldPropagate);
		CVBufferSetAttachment(dst_pb, kCVImageBufferChromaLocationTopFieldKey,
		    kCVImageBufferChromaLocation_Left, kCVAttachmentMode_ShouldPropagate);
		CVBufferSetAttachment(dst_pb, kCVImageBufferChromaLocationBottomFieldKey,
		    kCVImageBufferChromaLocation_Left, kCVAttachmentMode_ShouldPropagate);
	}
	CVBufferSetAttachment(dst_pb, kCVImageBufferColorPrimariesKey,
	    use_cp, kCVAttachmentMode_ShouldPropagate);
	CVBufferSetAttachment(dst_pb, kCVImageBufferTransferFunctionKey,
	    use_tf, kCVAttachmentMode_ShouldPropagate);
	if (src_cp != NULL) CFRelease(src_cp);
	if (src_tf != NULL) CFRelease(src_tf);

	/* Propagate & geometrically remap 48-byte CameraIntrinsicMatrix across crop/scale/rot/flip */
	CFDataRef remapped_intr = NULL;
	if (kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix != NULL) {
		CFTypeRef src_intr = CMGetAttachment(sbuf, kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix, NULL);
		bool release_src_intr = false;
		if (src_intr == NULL) {
			src_intr = CVBufferCopyAttachment(src_pb, kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix, NULL);
			release_src_intr = (src_intr != NULL);
		}
		if (src_intr != NULL && CFGetTypeID(src_intr) == CFDataGetTypeID() &&
		    CFDataGetLength((CFDataRef)src_intr) == 48) {
			uint8_t dst48[48];
			if (rw_pxfer_remap_intrinsics_48b(CFDataGetBytePtr((CFDataRef)src_intr),
			    j_cx, j_cy, j_cw, j_ch, actual_dw, actual_dh,
			    st.rot_deg, st.flip_h, st.flip_v, dst48)) {
				remapped_intr = CFDataCreate(NULL, dst48, 48);
				if (remapped_intr != NULL) {
					CVBufferSetAttachment(dst_pb, kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix,
					    remapped_intr, kCVAttachmentMode_ShouldPropagate);
				}
			}
		}
		if (release_src_intr && src_intr != NULL) {
			CFRelease(src_intr);
		}
	}

	/* Invalidate cached _outputFormatDescription whenever dimensions or subtype change
	 * (front<->rear hot-switch or portrait<->landscape orientation flip). */
	CFTypeRef *fmt_slot = (CFTypeRef *)((char *)self + g_pxfer_iv.off_fmt_desc);
	if (*fmt_slot != NULL) {
		CMFormatDescriptionRef cur_fd = (CMFormatDescriptionRef)*fmt_slot;
		CMVideoDimensions cur_dim = CMVideoFormatDescriptionGetDimensions(cur_fd);
		uint32_t cur_sub = (uint32_t)CMFormatDescriptionGetMediaSubType(cur_fd);
		if (cur_sub != actual_pf || cur_dim.width != (int32_t)actual_dw ||
		    cur_dim.height != (int32_t)actual_dh) {
			CFRelease(*fmt_slot);
			*fmt_slot = NULL;
		}
	}

	CMSampleBufferRef out_sbuf = NULL;
	OSStatus cpy_rc = g_pxfer_iv.copy_with_new_pb(sbuf, dst_pb, fmt_slot, &out_sbuf);
	if (cpy_rc != 0 || out_sbuf == NULL) {
		if (remapped_intr != NULL) CFRelease(remapped_intr);
		if (out_sbuf != NULL) CFRelease(out_sbuf);
		CFRelease(dst_pb);
		((void (*)(id, SEL, CMSampleBufferRef, id))original_pxfer_render)(self, selector, sbuf, input);
		return;
	}
	if (remapped_intr != NULL) {
		CMSetAttachment(out_sbuf, kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix,
		    remapped_intr, kCMAttachmentMode_ShouldPropagate);
		CFRelease(remapped_intr);
		(void)__atomic_add_fetch(&g_pxfer_intr_remapped, 1ULL, __ATOMIC_RELAXED);
	}

	SEL upd_meta = sel_registerName("_updateMetadataForOutputSampleBuffer:destinationRect:");
	if (((BOOL (*)(id, SEL, SEL))objc_msgSend)(self, sel_registerName("respondsToSelector:"), upd_meta)) {
		struct rw_cgrect dr = { 0.0, 0.0, (double)actual_dw, (double)actual_dh };
		((void (*)(id, SEL, CMSampleBufferRef, struct rw_cgrect))objc_msgSend)(self, upd_meta, out_sbuf, dr);
	}
	if (g_pxfer_iv.off_first_proc >= 0) {
		*(uint8_t *)((char *)self + g_pxfer_iv.off_first_proc) = 1u;
	}

	static mach_timebase_info_data_t px_tb;
	static dispatch_once_t px_tb_once;
	dispatch_once(&px_tb_once, ^{
		mach_timebase_info(&px_tb);
		if (px_tb.denom == 0u) {
			px_tb.numer = 1u;
			px_tb.denom = 1u;
		}
	});
	uint64_t dt_t = mach_absolute_time() - t0;
	uint64_t dt_us = ((dt_t / px_tb.denom) * px_tb.numer +
	    ((dt_t % px_tb.denom) * px_tb.numer) / px_tb.denom) / 1000ULL;
	uint64_t n = __atomic_add_fetch(&g_pxfer_fast_frames, 1ULL, __ATOMIC_RELAXED);
	if (dst_bgra) {
		(void)__atomic_add_fetch(&g_pxfer_bgra_frames, 1ULL, __ATOMIC_RELAXED);
	} else {
		(void)__atomic_add_fetch(&g_pxfer_nv12_frames, 1ULL, __ATOMIC_RELAXED);
	}
	uint64_t sum = __atomic_add_fetch(&g_pxfer_fast_us_sum, dt_us, __ATOMIC_RELAXED);
	uint64_t prev_max = __atomic_load_n(&g_pxfer_fast_us_max, __ATOMIC_RELAXED);
	while (dt_us > prev_max &&
	    !__atomic_compare_exchange_n(&g_pxfer_fast_us_max, &prev_max, dt_us, false,
	        __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
	}
	if (n == 1ULL || (n % 300ULL) == 0ULL) {
		say("redwood: media: pxfer-neon #%llu %ux%u '%c%c%c%c' -> %ux%u '%c%c%c%c' R:%d fh=%d fv=%d crop=%d cur=%.2fms avg=%.2fms max=%.2fms\n",
		    (unsigned long long)n, st.src_w, st.src_h,
		    pf_ch(src_pf, 24), pf_ch(src_pf, 16), pf_ch(src_pf, 8), pf_ch(src_pf, 0),
		    actual_dw, actual_dh,
		    pf_ch(actual_pf, 24), pf_ch(actual_pf, 16), pf_ch(actual_pf, 8), pf_ch(actual_pf, 0),
		    rw_pxfer_norm_rot(st.rot_deg), st.flip_h ? 1 : 0, st.flip_v ? 1 : 0,
		    st.has_custom_crop ? 1 : 0,
		    (double)dt_us / 1000.0, (double)sum / (double)n / 1000.0,
		    (double)__atomic_load_n(&g_pxfer_fast_us_max, __ATOMIC_RELAXED) / 1000.0);
	}

	((void (*)(id, SEL, CMSampleBufferRef))objc_msgSend)(out_node, sel_registerName("emitSampleBuffer:"), out_sbuf);
	CFRelease(dst_pb);
	CFRelease(out_sbuf);
}

static void
pxfer_node_eod(id self, SEL selector, long long cfg_id, id input)
{
	if (in_cameracaptured()) {
		uint64_t n = __atomic_exchange_n(&g_pxfer_fast_frames, 0ULL, __ATOMIC_RELAXED);
		uint64_t nb = __atomic_exchange_n(&g_pxfer_bgra_frames, 0ULL, __ATOMIC_RELAXED);
		uint64_t nn = __atomic_exchange_n(&g_pxfer_nv12_frames, 0ULL, __ATOMIC_RELAXED);
		uint64_t pe = __atomic_exchange_n(&g_pxfer_pool_empty, 0ULL, __ATOMIC_RELAXED);
		uint64_t ir = __atomic_exchange_n(&g_pxfer_intr_remapped, 0ULL, __ATOMIC_RELAXED);
		uint64_t ph = __atomic_exchange_n(&g_pxfer_p010_hdr_tagged, 0ULL, __ATOMIC_RELAXED);
		if (n > 0ULL || pe > 0ULL || ph > 0ULL) {
			uint64_t sum = __atomic_exchange_n(&g_pxfer_fast_us_sum, 0ULL, __ATOMIC_RELAXED);
			uint64_t mx  = __atomic_exchange_n(&g_pxfer_fast_us_max, 0ULL, __ATOMIC_RELAXED);
			double avg = (n > 0ULL) ? ((double)sum / (double)n / 1000.0) : 0.0;
			say("redwood: media: pxfer-neon stop clean (cfg=%lld frames=%llu bgra=%llu nv12=%llu avg=%.2fms max=%.2fms pool_empty=%llu intr_remap=%llu p010_hdr=%llu)\n",
			    cfg_id, (unsigned long long)n, (unsigned long long)nb, (unsigned long long)nn,
			    avg, (double)mx / 1000.0, (unsigned long long)pe, (unsigned long long)ir,
			    (unsigned long long)ph);
		}
	}
	((void (*)(id, SEL, long long, id))original_pxfer_eod)(self, selector, cfg_id, input);
	/* Drop any cached _outputFormatDescription across session teardown/hot-switch so
	 * 3rd-party front<->rear restarts never inherit stale dimensions or color aspects. */
	if (in_cameracaptured() && g_pxfer_iv.ready && g_pxfer_iv.off_fmt_desc >= 0) {
		CFTypeRef *fmt_slot = (CFTypeRef *)((char *)self + g_pxfer_iv.off_fmt_desc);
		if (*fmt_slot != NULL) {
			CFRelease(*fmt_slot);
			*fmt_slot = NULL;
		}
	}
}

static struct replacement {
	const char *class_name;
	const char *selector;
	IMP replacement;
	IMP *original;
	bool instance;
	bool done;
} replacements[] = {
	{ "NSBundle", "bundleWithPath:",
	  (IMP)hook_bundle_with_path, &original_bundle_with_path, false, false },
	{ "NSBundle", "loadAndReturnError:",
	  (IMP)hook_bundle_load_err, &original_bundle_load_err, true, false },
	{ "NSBundle", "principalClass",
	  (IMP)hook_bundle_principal, &original_bundle_principal, true, false },
	{ "FigPulseGenerator", "isSupported",
	  (IMP)pulse_gen_is_supported, NULL, false, false },
	{ "FigPulseGenerator", "sharedInstance",
	  (IMP)pulse_gen_shared_instance, NULL, false, false },
	{ "FigPulseGenerator", "init",
	  (IMP)pulse_gen_init, NULL, true, false },
	{ "BWGraph", "commitConfigurationWithID:error:",
	  (IMP)graph_commit, &original_graph_commit, true, false },
	{ "BWGraph", "start:",
	  (IMP)graph_start, &original_graph_start, true, false },
	{ "BWCoreImageFilterRenderer", "prewarmPortraitFilterVersion:semanticStyleFilters:",
	  (IMP)noop_prewarm, NULL, false, false },
	{ "BWFigCaptureDeviceVendor", "sharedCaptureDeviceVendorWithDefaultDeviceCreateFunction:",
	  (IMP)shared_vendor_with_func, &original_shared_vendor_with_func, false, false },
	{ "BWFigCaptureDeviceVendor", "sharedCaptureDeviceVendor",
	  (IMP)shared_vendor, &original_shared_vendor, false, false },
	{ "BWAudioSourceNode", "start:",
	  (IMP)audio_source_start, &original_audio_source_start, true, false },
	{ "FigAudioCaptureConnectionConfiguration", "setAudioCaptureMode:",
	  (IMP)audio_cfg_set_mode, &original_audio_cfg_set_mode, true, false },
	{ "FigAudioCaptureConnectionConfiguration", "audioCaptureMode",
	  (IMP)audio_cfg_get_mode, &original_audio_cfg_get_mode, true, false },
	{ "BWAudioRemixAnalysisMetadataNode", "prepareForCurrentConfigurationToBecomeLive",
	  (IMP)sbp_node_prepare, NULL, true, false },
	{ "BWAudioRemixAnalysisMetadataNode", "renderSampleBuffer:forInput:",
	  (IMP)sbp_node_render, NULL, true, false },
	{ "FigVideoCaptureConnectionConfiguration", "videoStabilizationMethod",
	  (IMP)video_stabilization_method, NULL, true, false },
	{ "FigVideoCaptureConnectionConfiguration", "videoStabilizationType",
	  (IMP)video_stabilization_type, NULL, true, false },
	{ "FigVideoCaptureConnectionConfiguration", "deviceOrientationCorrectionEnabled",
	  (IMP)vid_cfg_device_orientation_correction_enabled, &original_vid_cfg_doc, true, false },
	{ "BWPreviewStitcherNode", "setRotationDegrees:",
	  (IMP)preview_stitcher_set_rot, &original_preview_stitcher_set_rot, true, false },
	{ "FigCaptureStillImageSettings", "qualityPrioritization",
	  (IMP)quality_prioritization, &original_quality_prioritization, true, false },
	{ "BWGNRNode", "prepareForCurrentConfigurationToBecomeLive",
	  (IMP)sbp_node_prepare, NULL, true, false },
	{ "BWGNRNode", "renderSampleBuffer:forInput:",
	  (IMP)sbp_node_render, NULL, true, false },
	{ "BWHDRNode", "prepareForCurrentConfigurationToBecomeLive",
	  (IMP)sbp_node_prepare, NULL, true, false },
	{ "BWHDRNode", "renderSampleBuffer:forInput:",
	  (IMP)sbp_node_render, NULL, true, false },
	{ "BWSISNode", "prepareForCurrentConfigurationToBecomeLive",
	  (IMP)sbp_node_prepare, NULL, true, false },
	{ "BWSISNode", "renderSampleBuffer:forInput:",
	  (IMP)sbp_node_render, NULL, true, false },
	{ "BWSmartFramingPerceptionSinkNode", "prepareForCurrentConfigurationToBecomeLive",
	  (IMP)sbp_node_prepare, NULL, true, false },
	{ "BWSmartFramingPerceptionSinkNode", "renderSampleBuffer:forInput:",
	  (IMP)smart_framing_sink_render, NULL, true, false },
	{ "BWInferenceScheduler",
	  "performInferencesForConnection:usingInputSampleBuffer:attachingResultsToSampleBuffer:skippingInferencesWithTypes:",
	  (IMP)inference_perform, &original_inference_perform, true, false },
	{ "BWNodeOutput", "emitSampleBuffer:",
	  (IMP)emit_sample_buffer, &original_emit_sample_buffer, true, false },
	{ "BWNodeOutput", "emitNodeError:",
	  (IMP)emit_node_error, &original_emit_node_error, true, false },
	{ "BWMultiStreamCameraSourceNode", "configure:",
	  (IMP)ms_configure, &original_ms_configure, true, false },
	{ "BWMultiStreamCameraSourceNode", "allocateOrReuseBufferPoolsFromSourceNode:",
	  (IMP)ms_allocate_pools, &original_ms_allocate_pools, true, false },
	{ "BWMultiStreamCameraSourceNode", "prepareForCurrentConfigurationToBecomeLive",
	  (IMP)ms_prepare, &original_ms_prepare, true, false },
	{ "FigCaptureSourceConfiguration", "initWithXPCEncoding:",
	  (IMP)src_cfg_init_xpc, &original_src_cfg_init_xpc, true, false },
	{ "FigCaptureSourceConfiguration", "setRequiredFormat:",
	  (IMP)src_cfg_set_req_fmt, &original_src_cfg_set_req_fmt, true, false },
	{ "FigCaptureSourceConfiguration", "setColorSpace:",
	  (IMP)src_cfg_set_cs, &original_src_cfg_set_cs, true, false },
	{ "FigCaptureMovieFileRecordingSettings", "setVideoSettings:",
	  (IMP)movie_set_video_settings, &original_movie_set_vs, true, false },
	{ "FigCaptureMovieFileRecordingSettings", "videoSettings",
	  (IMP)movie_get_video_settings, &original_movie_get_vs, true, false },
	{ "BWVideoCompressorNode", "prepareForCurrentConfigurationToBecomeLive",
	  (IMP)comp_node_prepare, &original_comp_prepare, true, false },
	{ "BWMultiStreamCameraSourceNode", "start:",
	  (IMP)ms_start, &original_ms_start, true, false },
	{ "BWPixelTransferNode", "renderSampleBuffer:forInput:",
	  (IMP)pxfer_node_render, &original_pxfer_render, true, false },
	{ "BWPixelTransferNode", "didReachEndOfDataForConfigurationID:input:",
	  (IMP)pxfer_node_eod, &original_pxfer_eod, true, false },
};

static bool metal_init_hooked;

/* REDWOOD_INJECT_HOOK_SUMMARY_BEGIN */
/*
 * Wave 20 pure-C host-testable startup ObjC hook summary & O(1) dyld callback fast-skip.
 * Converges ~32 per-selector `redwood: media: hooked ...` lines on cameracaptured/mediaserverd
 * cold boot into 1 concise summary line (preserving full per-selector logging when
 * REDWOOD_MEDIA_VERBOSE=1 and emitting 1 compact delta line if any lazy framework loads later).
 */
struct rw_media_hook_summary {
	uint32_t total;
	uint32_t installed;
	uint32_t metal_needed;
	uint32_t metal_denied;
	uint32_t in_init;
	uint32_t init_emitted;
	uint32_t late_batches;
	uint32_t verbose;
};

static inline void
rw_media_hook_summary_init(struct rw_media_hook_summary *s, uint32_t total,
    bool metal_needed, bool verbose)
{
	if (s == NULL) {
		return;
	}
	__atomic_store_n(&s->total, total, __ATOMIC_RELAXED);
	__atomic_store_n(&s->installed, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&s->metal_needed, metal_needed ? 1u : 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&s->metal_denied, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&s->in_init, 1u, __ATOMIC_RELEASE);
	__atomic_store_n(&s->init_emitted, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&s->late_batches, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&s->verbose, verbose ? 1u : 0u, __ATOMIC_RELAXED);
}

static inline bool
rw_media_hook_summary_all_done(const struct rw_media_hook_summary *s)
{
	if (s == NULL) {
		return false;
	}
	uint32_t tot = __atomic_load_n(&s->total, __ATOMIC_RELAXED);
	uint32_t ins = __atomic_load_n(&s->installed, __ATOMIC_ACQUIRE);
	uint32_t mneed = __atomic_load_n(&s->metal_needed, __ATOMIC_RELAXED);
	uint32_t mden = __atomic_load_n(&s->metal_denied, __ATOMIC_ACQUIRE);
	return (tot > 0u && ins >= tot) && (mneed == 0u || mden != 0u);
}

static inline bool
rw_media_hook_summary_on_batch(struct rw_media_hook_summary *s, uint32_t newly_installed,
    bool newly_metal_denied, uint32_t *total_installed_out, uint32_t *metal_denied_out)
{
	if (s == NULL) {
		return false;
	}
	uint32_t ins = (newly_installed > 0u)
	    ? __atomic_add_fetch(&s->installed, newly_installed, __ATOMIC_ACQ_REL)
	    : __atomic_load_n(&s->installed, __ATOMIC_ACQUIRE);
	if (newly_metal_denied) {
		__atomic_store_n(&s->metal_denied, 1u, __ATOMIC_RELEASE);
	}
	uint32_t mden = __atomic_load_n(&s->metal_denied, __ATOMIC_ACQUIRE);
	if (total_installed_out != NULL) {
		*total_installed_out = ins;
	}
	if (metal_denied_out != NULL) {
		*metal_denied_out = mden;
	}
	if (newly_installed == 0u && !newly_metal_denied) {
		return false;
	}
	if (__atomic_load_n(&s->verbose, __ATOMIC_RELAXED) != 0u) {
		return false;
	}
	if (__atomic_load_n(&s->in_init, __ATOMIC_ACQUIRE) != 0u) {
		return false;
	}
	(void)__atomic_add_fetch(&s->late_batches, 1u, __ATOMIC_RELAXED);
	return true;
}

static inline bool
rw_media_hook_summary_finish_init(struct rw_media_hook_summary *s, uint32_t *installed_out,
    uint32_t *total_out, uint32_t *metal_denied_out)
{
	if (s == NULL) {
		return false;
	}
	__atomic_store_n(&s->in_init, 0u, __ATOMIC_RELEASE);
	uint32_t ins = __atomic_load_n(&s->installed, __ATOMIC_ACQUIRE);
	uint32_t tot = __atomic_load_n(&s->total, __ATOMIC_RELAXED);
	uint32_t mden = __atomic_load_n(&s->metal_denied, __ATOMIC_ACQUIRE);
	if (installed_out != NULL) {
		*installed_out = ins;
	}
	if (total_out != NULL) {
		*total_out = tot;
	}
	if (metal_denied_out != NULL) {
		*metal_denied_out = mden;
	}
	if (__atomic_load_n(&s->verbose, __ATOMIC_RELAXED) != 0u) {
		return false;
	}
	if (ins == 0u && mden == 0u) {
		return false;
	}
	uint32_t prev = 0u;
	if (!__atomic_compare_exchange_n(&s->init_emitted, &prev, 1u, false,
	    __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
		return false;
	}
	return true;
}
/* REDWOOD_INJECT_HOOK_SUMMARY_END */

static struct rw_media_hook_summary g_hook_summary;

static void
image_added(__unused const struct mach_header *header, __unused intptr_t image_slide)
{
	if (__atomic_load_n(&cm_slide_known, __ATOMIC_ACQUIRE) &&
	    rw_media_hook_summary_all_done(&g_hook_summary)) {
		return;
	}
	resolve_cm_slide();

	bool verbose = (__atomic_load_n(&g_hook_summary.verbose, __ATOMIC_RELAXED) != 0u);
	bool metal_added = false;
	uint32_t newly_hooked = 0u;

	if (!metal_init_hooked && !metal_left_alone && in_cameracaptured()) {
		Class mcls = objc_getClass("NativeAdrenoMetalDevice");
		if (mcls != NULL) {
			Method m = class_getInstanceMethod(mcls, sel_registerName("initWithAcceleratorPort:"));
			if (m != NULL) {
				method_setImplementation(m, (IMP)deny_metal_device_init);
				metal_init_hooked = true;
				metal_added = true;
				if (verbose) {
					say("redwood: media: hooked -[NativeAdrenoMetalDevice initWithAcceleratorPort:] -> nil (Path B1)\n");
				}
			}
		}
	}

	for (size_t i = 0; i < sizeof(replacements) / sizeof(replacements[0]); i++) {
		struct replacement *r = &replacements[i];
		if (r->done) {
			continue;
		}
		Class cls = objc_getClass(r->class_name);
		if (cls == NULL) {
			continue;
		}
		SEL sel = sel_registerName(r->selector);
		Class target_cls = r->instance ? cls : object_getClass((id)cls);
		Method m = r->instance ? class_getInstanceMethod(cls, sel) :
		    class_getClassMethod(cls, sel);
		IMP orig = m != NULL ? method_getImplementation(m) : NULL;
		if (orig == NULL) {
			continue;
		}
		r->done = true;
		if (r->original != NULL) {
			*r->original = orig;
		}
		/* Use class_addMethod first so hooking a subclass that inherits a method (e.g.
		 * BWAudioRemixAnalysisMetadataNode -> BWNode) never overwrites the superclass IMP. */
		if (!class_addMethod(target_cls, sel, r->replacement, method_getTypeEncoding(m))) {
			method_setImplementation(m, r->replacement);
		}
		newly_hooked++;
		if (verbose) {
			say("redwood: media: hooked %c[%s %s]\n", r->instance ? '-' : '+', r->class_name, r->selector);
		}
	}

	uint32_t total_ins = 0u, mden = 0u;
	if (rw_media_hook_summary_on_batch(&g_hook_summary, newly_hooked, metal_added, &total_ins, &mden)) {
		say("redwood: media: hooked +%u late ObjC selectors (total=%u/%u, metal_deny=%u)\n",
		    newly_hooked, total_ins, (unsigned)(sizeof(replacements) / sizeof(replacements[0])), mden);
	}
}

#define REDWOOD_CAM_VOLATILE_STAMP_PATH "/private/var/mobile/Library/Preferences/.redwood_v53_cam_stamp"
/* Keep legacy t156 token defined for t126 host invariant compatibility; active stamp bumped for
 * Wave 10 so cameracaptured purges cached +Inf HardwareCost formats and rebuilds finite V53
 * ARKit MultiCamSupported costs after align_cmcapture_isp_hw_characteristics(). */
#define REDWOOD_CAM_VOLATILE_STAMP_VAL        "t156-v53-front-fov1x-v2\n"
#define REDWOOD_CAM_VOLATILE_STAMP_ACTIVE_VAL "v58-w10-arkit-overcost-v1\n"

/*
 * Clear any stale com.apple.VideoProcessing short-string plist keys (VCPHEVC reads our static
 * non-tagged CFSTR("config") -> /redwood/lib/vcp_hevc.cfg via DYLD_INTERPOSE above), and disable
 * wirelessdisplay overhead in com.apple.coremedia.
 */
static void
apply_vcphevc_preferences(void)
{
	int32_t zero = 0;
	CFNumberRef z = CFNumberCreate(NULL, kCFNumberSInt32Type, &zero);

	if (z != NULL) {
		CFPreferencesSetAppValue(CFSTR("wirelessdisplay_max_count"), z, CFSTR("com.apple.coremedia"));
		CFRelease(z);
	}
	CFPreferencesAppSynchronize(CFSTR("com.apple.coremedia"));
}

/*
 * Only invalidate com.apple.cameracapture.volatile when our V53 resource stamp changes (or is
 * missing), avoiding a ~1.6 s CaptureSourceInfo repopulation stall on every cold Camera launch.
 */
static void
invalidate_volatile_camera_cache_if_needed(void)
{
	char cur[64] = { 0 };
	bool match = false;
	int fd = open(REDWOOD_CAM_VOLATILE_STAMP_PATH, O_RDONLY);

	if (fd >= 0) {
		ssize_t n = read(fd, cur, sizeof(cur) - 1);
		close(fd);
		if (n > 0 && strcmp(cur, REDWOOD_CAM_VOLATILE_STAMP_ACTIVE_VAL) == 0) {
			match = true;
		}
	}
	if (match) {
		say("redwood: media: reusing cached com.apple.cameracapture.volatile (stamp matched)\n");
		return;
	}
	unlink("/private/var/mobile/Library/Preferences/com.apple.cameracapture.volatile.plist");
	unlink("/private/var/root/Library/Preferences/com.apple.cameracapture.volatile.plist");
	unlink("/private/var/preferences/com.apple.cameracapture.volatile.plist");
	CFPreferencesSetValue(CFSTR("CaptureSourceInfo"), NULL, CFSTR("com.apple.cameracapture.volatile"),
	    kCFPreferencesCurrentUser, kCFPreferencesCurrentHost);
	CFPreferencesSynchronize(CFSTR("com.apple.cameracapture.volatile"),
	    kCFPreferencesCurrentUser, kCFPreferencesCurrentHost);
	fd = open(REDWOOD_CAM_VOLATILE_STAMP_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd >= 0) {
		(void)write(fd, REDWOOD_CAM_VOLATILE_STAMP_ACTIVE_VAL, strlen(REDWOOD_CAM_VOLATILE_STAMP_ACTIVE_VAL));
		close(fd);
	}
	say("redwood: media: refreshed com.apple.cameracapture.volatile for %s", REDWOOD_CAM_VOLATILE_STAMP_ACTIVE_VAL);
}

__attribute__((constructor))
static void
redwood_torch26_init(void)
{
	const char *name = getprogname();

	if (name != NULL && strcmp(name, "Camera") == 0) {
		_dyld_register_func_for_add_image(camera_ui_image_added);
		say("redwood: camera-ui: loaded in Camera (pid %d)\n", getpid());
		return;
	}
	if (name != NULL && strcmp(name, "com.apple.WebKit.GPU") == 0) {
		nx789j_register_iris_video_decoders();
		say("redwood: media: iris HW decoders registered in WebKit.GPU (pid %d)\n", getpid());
		return;
	}
	if (name == NULL || (strcmp(name, "cameracaptured") != 0 &&
	    strcmp(name, "mediaserverd") != 0 &&
	    strcmp(name, "deferredmediad") != 0 &&
	    strcmp(name, "videocodecd") != 0)) {
		return;
	}
	apply_vcphevc_preferences();
	if (strcmp(name, "videocodecd") == 0) {
		register_hevc_encoder();
		nx789j_register_iris_video_encoders();
		nx789j_register_iris_video_decoders();
		say("redwood: media: loaded in videocodecd (pid %d)\n", getpid());
		return;
	}
	if (strcmp(name, "deferredmediad") == 0) {
		register_hevc_encoder();
		nx789j_register_iris_video_encoders();
		nx789j_register_iris_video_decoders();
		(void)dlopen("/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture", RTLD_LAZY | RTLD_GLOBAL);
		align_cmcapture_compression_caps();
		align_cmcapture_isp_hw_characteristics();
		say("redwood: media: loaded in deferredmediad (pid %d)\n", getpid());
		return;
	}

	metal_left_alone = !boot_arg("mediamtl=0");
	preload_shaders_allowed = boot_arg("campreload=1");
	camera_present = access("/dev/redwood-camera", F_OK) == 0;
	/* When /dev/redwood-camera is present, camera_device.c opens /dev/redwood-torch lazily;
	 * fallback flashlight_apply() also opens on demand so idle daemons hold zero torch fds. */
	torch_fd = camera_present ? -1 : open("/dev/redwood-torch", O_WRONLY | O_CLOEXEC);
	register_flashlight_classes();
	{
		const char *mv = getenv("REDWOOD_MEDIA_VERBOSE");
		bool media_verbose = (mv != NULL && mv[0] != '\0' && strcmp(mv, "0") != 0);
		rw_media_hook_summary_init(&g_hook_summary,
		    (uint32_t)(sizeof(replacements) / sizeof(replacements[0])),
		    (!metal_left_alone && in_cameracaptured()), media_verbose);
	}
	_dyld_register_func_for_add_image(image_added);

	if (camera_present) {
		register_hevc_encoder();
		nx789j_register_iris_video_encoders();
	}
	nx789j_register_iris_video_decoders();
	if (strcmp(name, "cameracaptured") == 0) {
		invalidate_volatile_camera_cache_if_needed();
		const char *fn = getenv("REDWOOD_FIG_NOTES");
		bool want_notes = (fn != NULL && fn[0] != '\0' && strcmp(fn, "0") != 0) ||
		    access("/private/var/tmp/fig_notes", F_OK) == 0;
		CFPreferencesSetAppValue(CFSTR("fig_notes"), want_notes ? CFSTR("stderr") : NULL,
		    CFSTR("com.apple.coremedia"));
		CFPreferencesAppSynchronize(CFSTR("com.apple.coremedia"));
		(void)dlopen("/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture", RTLD_LAZY | RTLD_GLOBAL);
		align_cmcapture_compression_caps();
		align_cmcapture_isp_hw_characteristics();
		/* Wave 14: do not spawn the 10 Hz front-rotation polling thread when no override exists
		 * (eliminates 864,000 idle open() wakeups/day in cameracaptured). */
		if (REDWOOD_FRONT_CAM_ROTATION_DEFAULT >= 0 ||
		    getenv(FRONT_CAM_ROTATION_ENV) != NULL ||
		    access(FRONT_CAM_ROTATION_PATH, F_OK) == 0) {
			front_cam_rotation_watch_start();
		}
	}
	{
		uint32_t ins = 0u, tot = 0u, mden = 0u;
		if (rw_media_hook_summary_finish_init(&g_hook_summary, &ins, &tot, &mden)) {
			say("redwood: media: hooked %u/%u ObjC selectors (metal_deny=%u)\n", ins, tot, mden);
		}
	}
	Dl_info dl_self = { 0 };
	(void)dladdr((const void *)STRIP_FN(&redwood_torch26_init), &dl_self);
	say("redwood: media: loaded in %s (pid %d, base=%p, camera=%d, torch_fd=%d, mediamtl=%d, preload=%d)\n",
	    name, getpid(), dl_self.dli_fbase, camera_present ? 1 : 0, torch_fd,
	    metal_left_alone ? 1 : 0, preload_shaders_allowed ? 1 : 0);
}

#endif /* !REDWOOD_PXFER_HOST_TEST */
