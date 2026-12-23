/*
 * Biplanar 8-bit ('420v'/'420f') and 10-bit ('x420'/'xf20') YUV overlay scanout and
 * single-pass cached-row multi-layer premultiplied srcOver compositing for
 * MiniIOMobileFramebuffer. Pure integer arithmetic (FP_ARITH=0); zero WC reads and zero
 * bzero()/DC ZVA on device-mapped panel memory. Included by MiniIOMobileFramebuffer.cpp
 * and by the host ASan+UBSan test (MINI_FB_YUV_HOST_TEST).
 */

#ifndef _MINI_FRAMEBUFFER_YUV_H
#define _MINI_FRAMEBUFFER_YUV_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#ifndef FOURCC
#define FOURCC(a, b, c, d) ((uint32_t)(a) << 24 | (uint32_t)(b) << 16 | (uint32_t)(c) << 8 | (uint32_t)(d))
#endif

static inline int32_t
fbClampU8(int32_t v)
{
	return v < 0 ? 0 : (v > 255 ? 255 : v);
}

static inline bool
fbIsBiplanarYuv420(uint32_t pixelFormat, uint32_t planeCount, bool * outWide, bool * outFull)
{
	if (planeCount != 2u) {
		return false;
	}
	switch (pixelFormat) {
	case FOURCC('4', '2', '0', 'v'):
		if (outWide) *outWide = false;
		if (outFull) *outFull = false;
		return true;
	case FOURCC('4', '2', '0', 'f'):
		if (outWide) *outWide = false;
		if (outFull) *outFull = true;
		return true;
	case FOURCC('x', '4', '2', '0'):
		if (outWide) *outWide = true;
		if (outFull) *outFull = false;
		return true;
	case FOURCC('x', 'f', '2', '0'):
		if (outWide) *outWide = true;
		if (outFull) *outFull = true;
		return true;
	default:
		return false;
	}
}

/*
 * Convert one 8-bit YCbCr sample to opaque BGRA8888.
 * matrix uses Apple/CICP IOSurfaceYCbCrMatrix values: 1 = BT.709, 9/10 = BT.2020, 0/5/6 = BT.601.
 */
static inline uint32_t
fbYuvToBgra(uint8_t y8, uint8_t cb8, uint8_t cr8, bool fullRange, uint32_t matrix)
{
	int32_t cb = (int32_t) cb8 - 128;
	int32_t cr = (int32_t) cr8 - 128;
	int32_t r, g, b;

	if (fullRange) {
		int32_t y = (int32_t) y8;
		if (matrix == 1u) {
			r = fbClampU8(y + ((403 * cr + 128) >> 8));
			g = fbClampU8(y - ((48 * cb + 120 * cr + 128) >> 8));
			b = fbClampU8(y + ((475 * cb + 128) >> 8));
		} else if (matrix == 9u || matrix == 10u) {
			r = fbClampU8(y + ((378 * cr + 128) >> 8));
			g = fbClampU8(y - ((42 * cb + 146 * cr + 128) >> 8));
			b = fbClampU8(y + ((482 * cb + 128) >> 8));
		} else {
			r = fbClampU8(y + ((359 * cr + 128) >> 8));
			g = fbClampU8(y - ((88 * cb + 183 * cr + 128) >> 8));
			b = fbClampU8(y + ((454 * cb + 128) >> 8));
		}
	} else {
		int32_t yy = 298 * ((int32_t) y8 - 16);
		if (matrix == 1u) {
			r = fbClampU8((yy + 459 * cr + 128) >> 8);
			g = fbClampU8((yy - 55 * cb - 136 * cr + 128) >> 8);
			b = fbClampU8((yy + 541 * cb + 128) >> 8);
		} else if (matrix == 9u || matrix == 10u) {
			r = fbClampU8((yy + 430 * cr + 128) >> 8);
			g = fbClampU8((yy - 48 * cb - 166 * cr + 128) >> 8);
			b = fbClampU8((yy + 548 * cb + 128) >> 8);
		} else {
			r = fbClampU8((yy + 409 * cr + 128) >> 8);
			g = fbClampU8((yy - 100 * cb - 208 * cr + 128) >> 8);
			b = fbClampU8((yy + 516 * cb + 128) >> 8);
		}
	}
	return (uint32_t) b | ((uint32_t) g << 8) | ((uint32_t) r << 16) | 0xff000000u;
}

/* Exact round(product / 255) for two 8-bit factors. The shift form keeps
 * the vectorized kernel path integer-only, including its constants. */
static inline uint32_t
fbRoundAlphaProduct(uint32_t product)
{
	uint32_t biased = product + 128u;
	return (biased + (biased >> 8)) >> 8;
}

/* Premultiplied srcOver: out = clamp255(src + dst * (255 - srcA) / 255), BGRA8888 little-endian. */
static inline uint32_t
fbBlendPremulSrcOver(uint32_t dst, uint32_t src)
{
	uint32_t sa = src >> 24;
	if (src == 0u) {
		return dst;
	}
	if (sa == 255u) {
		return src;
	}
	uint32_t inv = 255u - sa;
	uint32_t sb = src & 0xffu, sg = (src >> 8) & 0xffu, sr = (src >> 16) & 0xffu;
	uint32_t db = dst & 0xffu, dg = (dst >> 8) & 0xffu, dr = (dst >> 16) & 0xffu, da = dst >> 24;
	uint32_t ob = sb + fbRoundAlphaProduct(db * inv);
	uint32_t og = sg + fbRoundAlphaProduct(dg * inv);
	uint32_t or_ = sr + fbRoundAlphaProduct(dr * inv);
	uint32_t oa = sa + fbRoundAlphaProduct(da * inv);
	if (ob > 255u) ob = 255u;
	if (og > 255u) og = 255u;
	if (or_ > 255u) or_ = 255u;
	if (oa > 255u) oa = 255u;
	return ob | (og << 8) | (or_ << 16) | (oa << 24);
}

struct fb_yuv420_plane_view {
	const uint8_t * yBase;
	const uint8_t * uvBase;
	uint32_t        yW, yH, yBPR;
	uint32_t        uvW, uvH, uvBPR;
	bool            wide;      /* true for 10-bit MSB-aligned in 16-bit ('x420'/'xf20') */
	bool            fullRange;
	uint32_t        matrix;
};

struct fb_comp_layer {
	bool            active;
	bool            isYuv;
	bool            isL10r;
	struct fb_yuv420_plane_view yuv;
	const uint8_t * bgraBase;
	uint32_t        bgraW, bgraH, bgraBPR;
	int32_t         sx, sy, sw, sh;
	int32_t         px0, py0, px1, py1;
	int32_t         cx0, cy0, cx1, cy1;
};

static bool
fbPrepareRect(uint32_t srcW, uint32_t srcH, uint32_t dstW, uint32_t dstH,
    int32_t sx, int32_t sy, int32_t sw, int32_t sh,
    int32_t px0, int32_t py0, int32_t px1, int32_t py1,
    struct fb_comp_layer * out)
{
	if (srcW == 0 || srcH == 0 || dstW == 0 || dstH == 0) {
		return false;
	}
	if (sw <= 0 || sh <= 0) {
		sx = sy = 0;
		sw = (int32_t) srcW;
		sh = (int32_t) srcH;
	}
	if (sx < 0 || sy < 0 || (uint32_t) sx >= srcW || (uint32_t) sy >= srcH) {
		return false;
	}
	if ((uint64_t) (uint32_t) sx + (uint64_t) (uint32_t) sw > srcW) {
		sw = (int32_t) (srcW - (uint32_t) sx);
	}
	if ((uint64_t) (uint32_t) sy + (uint64_t) (uint32_t) sh > srcH) {
		sh = (int32_t) (srcH - (uint32_t) sy);
	}
	if (sw <= 0 || sh <= 0 || px1 <= px0 || py1 <= py0) {
		return false;
	}
	int32_t cx0 = px0 < 0 ? 0 : px0;
	int32_t cy0 = py0 < 0 ? 0 : py0;
	int32_t cx1 = (uint32_t) px1 > dstW ? (int32_t) dstW : px1;
	int32_t cy1 = (uint32_t) py1 > dstH ? (int32_t) dstH : py1;
	if (cx1 <= cx0 || cy1 <= cy0) {
		return false;
	}
	out->sx = sx; out->sy = sy; out->sw = sw; out->sh = sh;
	out->px0 = px0; out->py0 = py0; out->px1 = px1; out->py1 = py1;
	out->cx0 = cx0; out->cy0 = cy0; out->cx1 = cx1; out->cy1 = cy1;
	return true;
}

static inline bool
fbIsLayerUnscaledBgra(const struct fb_comp_layer * L)
{
	if (L->isYuv || L->isL10r) {
		return false;
	}
	int64_t dw = (int64_t) L->px1 - L->px0;
	int64_t dh = (int64_t) L->py1 - L->py0;
	return dw == (int64_t) L->sw && dh == (int64_t) L->sh;
}

/* Stream one 1:1 unscaled BGRA row directly to device/WC panel memory with aligned 64-bit stores
 * (zero rowBuf round-trip, zero sdiv, zero DC ZVA; maps 0x00000000 -> 0xff000000 for bit-exact parity). */
static inline void
fbStreamSingleUnscaledBgraRow(uint8_t * dstRow, const uint32_t * src, uint32_t dstW)
{
	if ((((uintptr_t) dstRow) & 7u) == 0u) {
		volatile uint64_t * out64 = (volatile uint64_t *) dstRow;
		uint32_t pairs = dstW / 2u;

		for (uint32_t i = 0; i < pairs; i++) {
			uint32_t p0 = src[i * 2u];
			uint32_t p1 = src[i * 2u + 1u];
			if (p0 == 0u) {
				p0 = 0xff000000u;
			}
			if (p1 == 0u) {
				p1 = 0xff000000u;
			}
			out64[i] = (uint64_t) p0 | ((uint64_t) p1 << 32);
		}
		if ((dstW & 1u) != 0u) {
			uint32_t p = src[dstW - 1u];
			((volatile uint32_t *) dstRow)[dstW - 1u] = (p == 0u) ? 0xff000000u : p;
		}
	} else {
		volatile uint32_t * out32 = (volatile uint32_t *) dstRow;
		for (uint32_t x = 0; x < dstW; x++) {
			uint32_t p = src[x];
			out32[x] = (p == 0u) ? 0xff000000u : p;
		}
	}
}

/* ---- Pure v58-w34 integer YUV420 fixed-point coefficients & zero-sdiv row converters (FP_ARITH=0) ---- */
struct fb_yuv_coeffs_w34 {
	int32_t cRV;
	int32_t cGU;
	int32_t cGV;
	int32_t cBU;
	bool    fullRange;
};

static inline void
fbYuvLoadCoeffs(bool fullRange, uint32_t matrix, struct fb_yuv_coeffs_w34 * out)
{
	out->fullRange = fullRange;
	if (fullRange) {
		if (matrix == 1u) {
			out->cRV = 403; out->cGU = 48; out->cGV = 120; out->cBU = 475;
		} else if (matrix == 9u || matrix == 10u) {
			out->cRV = 378; out->cGU = 42; out->cGV = 146; out->cBU = 482;
		} else {
			out->cRV = 359; out->cGU = 88; out->cGV = 183; out->cBU = 454;
		}
	} else {
		if (matrix == 1u) {
			out->cRV = 459; out->cGU = 55; out->cGV = 136; out->cBU = 541;
		} else if (matrix == 9u || matrix == 10u) {
			out->cRV = 430; out->cGU = 48; out->cGV = 166; out->cBU = 548;
		} else {
			out->cRV = 409; out->cGU = 100; out->cGV = 208; out->cBU = 516;
		}
	}
}

static inline void
fbYuvChromaOffsets(const struct fb_yuv_coeffs_w34 * c, uint8_t cb8, uint8_t cr8,
    int32_t * outR, int32_t * outG, int32_t * outB)
{
	int32_t cb = (int32_t) cb8 - 128;
	int32_t cr = (int32_t) cr8 - 128;

	if (c->fullRange) {
		*outR = (c->cRV * cr + 128) >> 8;
		*outG = (c->cGU * cb + c->cGV * cr + 128) >> 8;
		*outB = (c->cBU * cb + 128) >> 8;
	} else {
		*outR = c->cRV * cr + 128;
		*outG = -(c->cGU * cb) - (c->cGV * cr) + 128;
		*outB = c->cBU * cb + 128;
	}
}

static inline uint32_t
fbYuvPackFull(uint8_t y8, int32_t dR, int32_t dG, int32_t dB)
{
	int32_t y = (int32_t) y8;
	int32_t r = fbClampU8(y + dR);
	int32_t g = fbClampU8(y - dG);
	int32_t b = fbClampU8(y + dB);
	return (uint32_t) b | ((uint32_t) g << 8) | ((uint32_t) r << 16) | 0xff000000u;
}

static inline uint32_t
fbYuvPackVideo(uint8_t y8, int32_t cR, int32_t cG, int32_t cB)
{
	int32_t yy = 298 * ((int32_t) y8 - 16);
	int32_t r = fbClampU8((yy + cR) >> 8);
	int32_t g = fbClampU8((yy + cG) >> 8);
	int32_t b = fbClampU8((yy + cB) >> 8);
	return (uint32_t) b | ((uint32_t) g << 8) | ((uint32_t) r << 16) | 0xff000000u;
}

static inline bool
fbIsLayerUnscaledYuv8(const struct fb_comp_layer * L)
{
	if (!L->isYuv || L->yuv.wide) {
		return false;
	}
	int64_t dw = (int64_t) L->px1 - L->px0;
	int64_t dh = (int64_t) L->py1 - L->py0;
	return dw == (int64_t) L->sw && dh == (int64_t) L->sh;
}

/* Convert clipped YUV420 span [cx0, cx1) of scanline y into dst[0..(cx1-cx0)-1] with zero per-pixel sdiv.
 * Bit-exact parity with fbYuvToBgra + (sx + (x - px0) * sw / dw) across 420f/420v/x420/xf20 & BT.601/709/2020. */
static void
fbConvertYuvRowToBuf(uint32_t * dst, int32_t y, const struct fb_comp_layer * L)
{
	const struct fb_yuv420_plane_view * v = &L->yuv;
	if (L->cx1 <= L->cx0 || v->yW == 0u || v->yH == 0u || v->uvW == 0u || v->uvH == 0u) {
		return;
	}
	uint32_t n = (uint32_t) (L->cx1 - L->cx0);
	struct fb_yuv_coeffs_w34 coeffs;

	fbYuvLoadCoeffs(v->fullRange, v->matrix, &coeffs);

	/* Fast path: 1:1 unscaled 8-bit 420f/420v with 2-pixel chroma-pair reuse (0 sdiv per row & per pixel). */
	if (fbIsLayerUnscaledYuv8(L)) {
		int64_t sy64 = (int64_t) L->sy + ((int64_t) y - L->py0);
		int64_t sx64 = (int64_t) L->sx + ((int64_t) L->cx0 - L->px0);
		if (sy64 >= 0 && (uint64_t) sy64 < v->yH && (((uint64_t) sy64) >> 1) < v->uvH &&
		    sx64 >= 0 && (uint64_t) sx64 + n <= v->yW &&
		    ((((uint64_t) sx64 + n - 1u) >> 1) < v->uvW)) {
			uint32_t sx0 = (uint32_t) sx64;
			const uint8_t * yPtr = v->yBase + (size_t) sy64 * v->yBPR + sx0;
			const uint8_t * uvPtr = v->uvBase + (size_t) ((uint32_t) sy64 >> 1) * v->uvBPR;
			uint32_t k = 0u;
			int32_t oR, oG, oB;

			if (coeffs.fullRange) {
				if ((sx0 & 1u) != 0u) {
					uint32_t uvIdx = (sx0 >> 1) * 2u;
					fbYuvChromaOffsets(&coeffs, uvPtr[uvIdx], uvPtr[uvIdx + 1u], &oR, &oG, &oB);
					dst[0] = fbYuvPackFull(yPtr[0], oR, oG, oB);
					k = 1u;
					sx0++;
				}
				const uint8_t * uvPair = uvPtr + (sx0 >> 1) * 2u;
				for (; k + 1u < n; k += 2u, uvPair += 2) {
					fbYuvChromaOffsets(&coeffs, uvPair[0], uvPair[1], &oR, &oG, &oB);
					dst[k] = fbYuvPackFull(yPtr[k], oR, oG, oB);
					dst[k + 1u] = fbYuvPackFull(yPtr[k + 1u], oR, oG, oB);
				}
				if (k < n) {
					fbYuvChromaOffsets(&coeffs, uvPair[0], uvPair[1], &oR, &oG, &oB);
					dst[k] = fbYuvPackFull(yPtr[k], oR, oG, oB);
				}
			} else {
				if ((sx0 & 1u) != 0u) {
					uint32_t uvIdx = (sx0 >> 1) * 2u;
					fbYuvChromaOffsets(&coeffs, uvPtr[uvIdx], uvPtr[uvIdx + 1u], &oR, &oG, &oB);
					dst[0] = fbYuvPackVideo(yPtr[0], oR, oG, oB);
					k = 1u;
					sx0++;
				}
				const uint8_t * uvPair = uvPtr + (sx0 >> 1) * 2u;
				for (; k + 1u < n; k += 2u, uvPair += 2) {
					fbYuvChromaOffsets(&coeffs, uvPair[0], uvPair[1], &oR, &oG, &oB);
					dst[k] = fbYuvPackVideo(yPtr[k], oR, oG, oB);
					dst[k + 1u] = fbYuvPackVideo(yPtr[k + 1u], oR, oG, oB);
				}
				if (k < n) {
					fbYuvChromaOffsets(&coeffs, uvPair[0], uvPair[1], &oR, &oG, &oB);
					dst[k] = fbYuvPackVideo(yPtr[k], oR, oG, oB);
				}
			}
			return;
		}
	}

	/* Exact Bresenham rational DDA path (0 sdiv per pixel, cached uvCol chroma, handles scaling & 10-bit x420/xf20). */
	int64_t dw = (int64_t) L->px1 - L->px0;
	int64_t dh = (int64_t) L->py1 - L->py0;
	uint32_t syRow = (uint32_t) (L->sy + (int64_t) (y - L->py0) * L->sh / dh);
	if (syRow >= v->yH) syRow = v->yH - 1u;
	uint32_t uvRow = syRow >> 1;
	if (uvRow >= v->uvH) uvRow = v->uvH - 1u;
	const uint8_t * yPtr = v->yBase + (size_t) syRow * v->yBPR;
	const uint8_t * uvPtr = v->uvBase + (size_t) uvRow * v->uvBPR;

	int64_t num0 = (int64_t) (L->cx0 - L->px0) * (int64_t) L->sw;
	int64_t sxCur = (int64_t) L->sx + num0 / dw;
	int64_t err = num0 % dw;
	int64_t stepQ = (int64_t) L->sw / dw;
	int64_t stepR = (int64_t) L->sw % dw;
	uint32_t lastUvCol = UINT32_MAX;
	int32_t oR = 0, oG = 0, oB = 0;

	if (v->wide) {
		const uint16_t * y16 = (const uint16_t *) yPtr;
		const uint16_t * uv16 = (const uint16_t *) uvPtr;
		if (coeffs.fullRange) {
			for (uint32_t k = 0u; k < n; k++) {
				uint32_t sxCol = (sxCur >= (int64_t) v->yW) ? (v->yW - 1u) : (uint32_t) sxCur;
				uint32_t uvCol = sxCol >> 1;
				if (uvCol >= v->uvW) uvCol = v->uvW - 1u;
				if (uvCol != lastUvCol) {
					lastUvCol = uvCol;
					fbYuvChromaOffsets(&coeffs, (uint8_t) (uv16[uvCol * 2u] >> 8),
					    (uint8_t) (uv16[uvCol * 2u + 1u] >> 8), &oR, &oG, &oB);
				}
				dst[k] = fbYuvPackFull((uint8_t) (y16[sxCol] >> 8), oR, oG, oB);
				sxCur += stepQ;
				err += stepR;
				if (err >= dw) {
					err -= dw;
					sxCur++;
				}
			}
		} else {
			for (uint32_t k = 0u; k < n; k++) {
				uint32_t sxCol = (sxCur >= (int64_t) v->yW) ? (v->yW - 1u) : (uint32_t) sxCur;
				uint32_t uvCol = sxCol >> 1;
				if (uvCol >= v->uvW) uvCol = v->uvW - 1u;
				if (uvCol != lastUvCol) {
					lastUvCol = uvCol;
					fbYuvChromaOffsets(&coeffs, (uint8_t) (uv16[uvCol * 2u] >> 8),
					    (uint8_t) (uv16[uvCol * 2u + 1u] >> 8), &oR, &oG, &oB);
				}
				dst[k] = fbYuvPackVideo((uint8_t) (y16[sxCol] >> 8), oR, oG, oB);
				sxCur += stepQ;
				err += stepR;
				if (err >= dw) {
					err -= dw;
					sxCur++;
				}
			}
		}
	} else if (coeffs.fullRange) {
		for (uint32_t k = 0u; k < n; k++) {
			uint32_t sxCol = (sxCur >= (int64_t) v->yW) ? (v->yW - 1u) : (uint32_t) sxCur;
			uint32_t uvCol = sxCol >> 1;
			if (uvCol >= v->uvW) uvCol = v->uvW - 1u;
			if (uvCol != lastUvCol) {
				lastUvCol = uvCol;
				fbYuvChromaOffsets(&coeffs, uvPtr[uvCol * 2u], uvPtr[uvCol * 2u + 1u], &oR, &oG, &oB);
			}
			dst[k] = fbYuvPackFull(yPtr[sxCol], oR, oG, oB);
			sxCur += stepQ;
			err += stepR;
			if (err >= dw) {
				err -= dw;
				sxCur++;
			}
		}
	} else {
		for (uint32_t k = 0u; k < n; k++) {
			uint32_t sxCol = (sxCur >= (int64_t) v->yW) ? (v->yW - 1u) : (uint32_t) sxCur;
			uint32_t uvCol = sxCol >> 1;
			if (uvCol >= v->uvW) uvCol = v->uvW - 1u;
			if (uvCol != lastUvCol) {
				lastUvCol = uvCol;
				fbYuvChromaOffsets(&coeffs, uvPtr[uvCol * 2u], uvPtr[uvCol * 2u + 1u], &oR, &oG, &oB);
			}
			dst[k] = fbYuvPackVideo(yPtr[sxCol], oR, oG, oB);
			sxCur += stepQ;
			err += stepR;
			if (err >= dw) {
				err -= dw;
				sxCur++;
			}
		}
	}
}

/* Stream one full-width 1:1 unscaled 8-bit 420f/420v row directly to panel memory with aligned 64-bit stores
 * (zero rowBuf round-trip, zero black prefill, zero sdiv, zero DC ZVA). Returns false if caller should fall
 * back to fbConvertYuvRowToBuf + fbStreamRowToPanel (e.g. scaled/10-bit/odd-sx/unaligned host buffer). */
static inline bool
fbStreamSingleUnscaledYuv8Row(uint8_t * dstRow, uint32_t dstW, int32_t y, const struct fb_comp_layer * L)
{
	const struct fb_yuv420_plane_view * v = &L->yuv;
	if (dstW == 0u || !fbIsLayerUnscaledYuv8(L) || L->cx0 != 0 || L->cx1 != (int32_t) dstW ||
	    (((uintptr_t) dstRow) & 7u) != 0u) {
		return false;
	}
	int64_t sy64 = (int64_t) L->sy + ((int64_t) y - L->py0);
	int64_t sx64 = (int64_t) L->sx - (int64_t) L->px0;
	if (sy64 < 0 || (uint64_t) sy64 >= v->yH || (((uint64_t) sy64) >> 1) >= v->uvH ||
	    sx64 < 0 || (sx64 & 1) != 0 || (uint64_t) sx64 + dstW > v->yW ||
	    ((((uint64_t) sx64 + dstW - 1u) >> 1) >= v->uvW)) {
		return false;
	}
	struct fb_yuv_coeffs_w34 coeffs;
	fbYuvLoadCoeffs(v->fullRange, v->matrix, &coeffs);
	const uint8_t * yPtr = v->yBase + (size_t) sy64 * v->yBPR + (uint32_t) sx64;
	const uint8_t * uvPtr = v->uvBase + (size_t) ((uint32_t) sy64 >> 1) * v->uvBPR + ((uint32_t) sx64 >> 1) * 2u;
	volatile uint64_t * out64 = (volatile uint64_t *) dstRow;
	uint32_t pairs = dstW / 2u;
	int32_t oR, oG, oB;

	if (coeffs.fullRange) {
		for (uint32_t i = 0u; i < pairs; i++) {
			fbYuvChromaOffsets(&coeffs, uvPtr[i * 2u], uvPtr[i * 2u + 1u], &oR, &oG, &oB);
			uint32_t p0 = fbYuvPackFull(yPtr[i * 2u], oR, oG, oB);
			uint32_t p1 = fbYuvPackFull(yPtr[i * 2u + 1u], oR, oG, oB);
			out64[i] = (uint64_t) p0 | ((uint64_t) p1 << 32);
		}
		if ((dstW & 1u) != 0u) {
			fbYuvChromaOffsets(&coeffs, uvPtr[pairs * 2u], uvPtr[pairs * 2u + 1u], &oR, &oG, &oB);
			((volatile uint32_t *) dstRow)[dstW - 1u] = fbYuvPackFull(yPtr[dstW - 1u], oR, oG, oB);
		}
	} else {
		for (uint32_t i = 0u; i < pairs; i++) {
			fbYuvChromaOffsets(&coeffs, uvPtr[i * 2u], uvPtr[i * 2u + 1u], &oR, &oG, &oB);
			uint32_t p0 = fbYuvPackVideo(yPtr[i * 2u], oR, oG, oB);
			uint32_t p1 = fbYuvPackVideo(yPtr[i * 2u + 1u], oR, oG, oB);
			out64[i] = (uint64_t) p0 | ((uint64_t) p1 << 32);
		}
		if ((dstW & 1u) != 0u) {
			fbYuvChromaOffsets(&coeffs, uvPtr[pairs * 2u], uvPtr[pairs * 2u + 1u], &oR, &oG, &oB);
			((volatile uint32_t *) dstRow)[dstW - 1u] = fbYuvPackVideo(yPtr[dstW - 1u], oR, oG, oB);
		}
	}
	return true;
}
/* ---- End pure v58-w34 integer YUV420 fixed-point row converters -------------------------------------- */

/* Composite one full scanline y into cached rowBuf[0..dstW-1] from back-to-front layers[0..count-1]. */
static void
fbCompositeRow(uint32_t * rowBuf, uint32_t dstW, int32_t y,
    const struct fb_comp_layer * layers, unsigned count)
{
	/* Skip initial black pre-fill when the first active layer on this row covers [0, dstW) opaquely. */
	bool skipPrefill = false;
	for (unsigned i = 0; i < count; i++) {
		const struct fb_comp_layer * L = &layers[i];
		if (!L->active || y < L->cy0 || y >= L->cy1) {
			continue;
		}
		if (L->isYuv && L->cx0 == 0 && L->cx1 == (int32_t) dstW) {
			skipPrefill = true;
		} else if (fbIsLayerUnscaledBgra(L) && L->cx0 == 0 && L->cx1 == (int32_t) dstW) {
			int64_t sy64 = (int64_t) L->sy + ((int64_t) y - L->py0);
			int64_t sx64 = (int64_t) L->sx + ((int64_t) L->cx0 - L->px0);
			if (sy64 >= 0 && (uint64_t) sy64 < L->bgraH &&
			    sx64 >= 0 && (uint64_t) sx64 + dstW <= L->bgraW) {
				skipPrefill = true;
			}
		}
		break;
	}
	if (!skipPrefill) {
		for (uint32_t x = 0; x < dstW; x++) {
			rowBuf[x] = 0xff000000u;
		}
	}
	bool hasPixel = false;
	for (unsigned i = 0; i < count; i++) {
		const struct fb_comp_layer * L = &layers[i];
		if (!L->active || y < L->cy0 || y >= L->cy1) {
			continue;
		}
		int64_t dw = (int64_t) L->px1 - L->px0;
		int64_t dh = (int64_t) L->py1 - L->py0;
		if (L->isYuv) {
			fbConvertYuvRowToBuf(rowBuf + L->cx0, y, L);
			hasPixel = true;
		} else if (fbIsLayerUnscaledBgra(L)) {
			/* 1:1 unscaled BGRA fast path: zero per-pixel 64-bit sdiv, bit-exact parity with generic path. */
			int64_t sy64 = (int64_t) L->sy + ((int64_t) y - L->py0);
			int64_t sx64 = (int64_t) L->sx + ((int64_t) L->cx0 - L->px0);
			uint32_t n = (uint32_t) (L->cx1 - L->cx0);
			if (sy64 >= 0 && (uint64_t) sy64 < L->bgraH &&
			    sx64 >= 0 && (uint64_t) sx64 + n <= L->bgraW) {
				const uint32_t * src = (const uint32_t *) (L->bgraBase + (size_t) sy64 * L->bgraBPR) + (uint32_t) sx64;
				uint32_t * dst = rowBuf + L->cx0;

				if (!hasPixel) {
					if (skipPrefill && L->cx0 == 0 && L->cx1 == (int32_t) dstW) {
						for (uint32_t k = 0; k < n; k++) {
							uint32_t sp = src[k];
							dst[k] = (sp == 0u) ? 0xff000000u : sp;
						}
					} else {
						for (uint32_t k = 0; k < n; k++) {
							uint32_t sp = src[k];
							if (sp != 0u) {
								dst[k] = sp;
							}
						}
					}
				} else {
					for (uint32_t k = 0; k < n; k++) {
						uint32_t sp = src[k];
						if (sp == 0u) {
							continue;
						}
						uint32_t sa = sp >> 24;
						dst[k] = (sa == 255u) ? sp : fbBlendPremulSrcOver(dst[k], sp);
					}
				}
				hasPixel = true;
				continue;
			}
			/* Defensive zero-sdiv DDA fallback if layer struct was manually constructed with out-of-range coords. */
			uint32_t syRow = (uint32_t) (L->sy + (int64_t) (y - L->py0) * L->sh / dh);
			if (syRow >= L->bgraH) syRow = L->bgraH - 1u;
			const uint32_t * from = (const uint32_t *) (L->bgraBase + (size_t) syRow * L->bgraBPR);
			int64_t num0 = (int64_t) (L->cx0 - L->px0) * (int64_t) L->sw;
			int64_t sxCur = (int64_t) L->sx + num0 / dw;
			int64_t err = num0 % dw;
			int64_t stepQ = (int64_t) L->sw / dw;
			int64_t stepR = (int64_t) L->sw % dw;
			for (int32_t x = L->cx0; x < L->cx1; x++) {
				uint32_t sxCol = (sxCur >= (int64_t) L->bgraW) ? (L->bgraW - 1u) : (uint32_t) sxCur;
				uint32_t sp = from[sxCol];
				if (sp != 0u) {
					uint32_t sa = sp >> 24;
					rowBuf[x] = (!hasPixel || sa == 255u) ? sp : fbBlendPremulSrcOver(rowBuf[x], sp);
				}
				sxCur += stepQ;
				err += stepR;
				if (err >= dw) {
					err -= dw;
					sxCur++;
				}
			}
			hasPixel = true;
		} else {
			/* Scaled BGRA / l10r: exact Bresenham rational DDA (0 per-pixel sdiv, bit-exact). */
			uint32_t syRow = (uint32_t) (L->sy + (int64_t) (y - L->py0) * L->sh / dh);
			if (syRow >= L->bgraH) syRow = L->bgraH - 1u;
			const uint32_t * from = (const uint32_t *) (L->bgraBase + (size_t) syRow * L->bgraBPR);
			int64_t num0 = (int64_t) (L->cx0 - L->px0) * (int64_t) L->sw;
			int64_t sxCur = (int64_t) L->sx + num0 / dw;
			int64_t err = num0 % dw;
			int64_t stepQ = (int64_t) L->sw / dw;
			int64_t stepR = (int64_t) L->sw % dw;
			for (int32_t x = L->cx0; x < L->cx1; x++) {
				uint32_t sxCol = (sxCur >= (int64_t) L->bgraW) ? (L->bgraW - 1u) : (uint32_t) sxCur;
				uint32_t sp = from[sxCol];
				if (L->isL10r) {
					uint32_t b = ((sp & 0x3ffu) * 255u + 511u) / 1023u;
					uint32_t g = (((sp >> 10) & 0x3ffu) * 255u + 511u) / 1023u;
					uint32_t r = (((sp >> 20) & 0x3ffu) * 255u + 511u) / 1023u;
					uint32_t a = ((sp >> 30) & 0x3u) * 85u;
					sp = b | (g << 8) | (r << 16) | (a << 24);
				}
				if (sp != 0u) {
					uint32_t sa = sp >> 24;
					rowBuf[x] = (!hasPixel || sa == 255u) ? sp : fbBlendPremulSrcOver(rowBuf[x], sp);
				}
				sxCur += stepQ;
				err += stepR;
				if (err >= dw) {
					err -= dw;
					sxCur++;
				}
			}
			hasPixel = true;
		}
	}
}

/* Stream cached BGRA row to device/WC panel memory with aligned 64-bit stores (zero DC ZVA). */
static inline void
fbStreamRowToPanel(uint8_t * dstRow, const uint32_t * rowBuf, uint32_t dstW)
{
	if ((((uintptr_t) dstRow) & 7u) == 0u && (((uintptr_t) rowBuf) & 7u) == 0u) {
		volatile uint64_t * out64 = (volatile uint64_t *) dstRow;
		const uint64_t * in64 = (const uint64_t *) rowBuf;
		uint32_t pairs = dstW / 2u;

		for (uint32_t i = 0; i < pairs; i++) {
			out64[i] = in64[i];
		}
		if ((dstW & 1u) != 0) {
			((volatile uint32_t *) dstRow)[dstW - 1u] = rowBuf[dstW - 1u];
		}
	} else {
		volatile uint32_t * out32 = (volatile uint32_t *) dstRow;
		for (uint32_t x = 0; x < dstW; x++) {
			out32[x] = rowBuf[x];
		}
	}
}

/* Composite panel scanline range [y0, y1) — supports multi-threaded helper striping and single-covering-row fast path. */
static void
fbCompositeLayersRange(uint8_t * dstBase, uint32_t dstW, uint32_t y0, uint32_t y1, uint32_t dstRowBytes,
    uint32_t * rowBuf, const struct fb_comp_layer * layers, unsigned count)
{
	for (uint32_t y = y0; y < y1; y++) {
		int32_t yi = (int32_t) y;
		unsigned activeOnRow = 0u;
		unsigned singleIdx = 0u;

		for (unsigned i = 0; i < count; i++) {
			if (layers[i].active && yi >= layers[i].cy0 && yi < layers[i].cy1) {
				activeOnRow++;
				singleIdx = i;
			}
		}
		if (activeOnRow == 1u) {
			const struct fb_comp_layer * L = &layers[singleIdx];
			if (L->isYuv && L->cx0 == 0 && L->cx1 == (int32_t) dstW) {
				uint8_t * dstRow = dstBase + (size_t) y * dstRowBytes;
				if (fbStreamSingleUnscaledYuv8Row(dstRow, dstW, yi, L)) {
					continue;
				}
				fbConvertYuvRowToBuf(rowBuf, yi, L);
				fbStreamRowToPanel(dstRow, rowBuf, dstW);
				continue;
			}
			if (fbIsLayerUnscaledBgra(L) && L->cx0 == 0 && L->cx1 == (int32_t) dstW) {
				int64_t sy64 = (int64_t) L->sy + ((int64_t) yi - L->py0);
				int64_t sx64 = (int64_t) L->sx + ((int64_t) L->cx0 - L->px0);
				if (sy64 >= 0 && (uint64_t) sy64 < L->bgraH &&
				    sx64 >= 0 && (uint64_t) sx64 + dstW <= L->bgraW) {
					const uint32_t * src = (const uint32_t *) (L->bgraBase + (size_t) sy64 * L->bgraBPR) + (uint32_t) sx64;
					fbStreamSingleUnscaledBgraRow(dstBase + (size_t) y * dstRowBytes, src, dstW);
					continue;
				}
			}
		}
		fbCompositeRow(rowBuf, dstW, yi, layers, count);
		fbStreamRowToPanel(dstBase + (size_t) y * dstRowBytes, rowBuf, dstW);
	}
}

/* Load-balanced 16-row interleaved tiling across stripeCount threads (eliminates 1-thread hotspot
 * when a 16:9 video, PiP window, or map overlay occupies only one vertical band of the 2688 px panel). */
#define FB_COMP_STRIPE_ROWS_W34 16u
static inline void
fbCompositeLayersStripe(uint8_t * dstBase, uint32_t dstW, uint32_t dstH, uint32_t dstRowBytes,
    uint32_t * rowBuf, const struct fb_comp_layer * layers, unsigned count,
    uint32_t stripeIdx, uint32_t stripeCount)
{
	if (dstBase == NULL || rowBuf == NULL || dstW == 0u || dstH == 0u ||
	    dstRowBytes < dstW * 4u || layers == NULL || count == 0u ||
	    stripeCount == 0u || stripeIdx >= stripeCount) {
		return;
	}
	uint32_t step = stripeCount * FB_COMP_STRIPE_ROWS_W34;
	for (uint32_t y0 = stripeIdx * FB_COMP_STRIPE_ROWS_W34; y0 < dstH; y0 += step) {
		uint32_t y1 = y0 + FB_COMP_STRIPE_ROWS_W34;
		if (y1 > dstH) {
			y1 = dstH;
		}
		fbCompositeLayersRange(dstBase, dstW, y0, y1, dstRowBytes, rowBuf, layers, count);
	}
}

/* Host-testable full-frame entry point for multi-layer YUV + BGRA compositing. */
static bool
fbCompositeLayersFrame(uint8_t * dstBase, uint32_t dstW, uint32_t dstH, uint32_t dstRowBytes,
    uint32_t * rowBuf, const struct fb_comp_layer * layers, unsigned count)
{
	if (dstBase == NULL || rowBuf == NULL || dstW == 0 || dstH == 0 ||
	    dstRowBytes < dstW * 4u || layers == NULL || count == 0) {
		return false;
	}
	fbCompositeLayersRange(dstBase, dstW, 0u, dstH, dstRowBytes, rowBuf, layers, count);
	return true;
}

#ifndef MINI_FB_YUV_HOST_TEST

static inline uint32_t
fbSurfaceYCbCrMatrix(const MiniIOSurface * s)
{
	if (s == NULL || s->kbase == NULL) {
		return 0;
	}
	/* iOS 26 (23G90) bulk attachments live at shared+0x34; CICP YCbCr matrix byte is at shared+0x6e. */
	return ((const uint8_t *) s->shared())[0x6e];
}

static bool
fbValidateYuv420Surface(const MiniIOSurface * s, struct fb_yuv420_plane_view * out)
{
	bool wide = false, full = false;
	if (s == NULL || s->kpixels == NULL ||
	    !fbIsBiplanarYuv420(s->info.pixelFormat, s->info.planeCount, &wide, &full)) {
		return false;
	}
	const struct minisurf_plane * p0 = &s->planes[0];
	const struct minisurf_plane * p1 = &s->planes[1];
	uint32_t expectYBPE = wide ? 2u : 1u;
	uint32_t expectUVBPE = wide ? 4u : 2u;
	uint32_t yW = p0->width ? p0->width : s->info.width;
	uint32_t yH = p0->height ? p0->height : s->info.height;
	uint32_t yBPR = p0->bytesPerRow ? p0->bytesPerRow : s->info.bytesPerRow;
	uint32_t yBPE = p0->bytesPerElement ? p0->bytesPerElement : expectYBPE;
	uint32_t uvW = p1->width;
	uint32_t uvH = p1->height;
	uint32_t uvBPR = p1->bytesPerRow;
	uint32_t uvBPE = p1->bytesPerElement ? p1->bytesPerElement : expectUVBPE;

	if (p0->elementWidth > 1u || p0->elementHeight > 1u ||
	    p1->elementWidth > 1u || p1->elementHeight > 1u) {
		return false;
	}
	if (yW == 0 || yH == 0 || uvW == 0 || uvH == 0 ||
	    yBPE != expectYBPE || uvBPE != expectUVBPE ||
	    yBPR < (uint64_t) yW * yBPE || uvBPR < (uint64_t) uvW * uvBPE) {
		return false;
	}
	if (wide && (((p0->offset & 1u) != 0) || ((p1->offset & 1u) != 0) ||
	    ((yBPR & 1u) != 0) || ((uvBPR & 1u) != 0))) {
		return false;
	}
	uint64_t yEnd = (uint64_t) p0->offset + (uint64_t) (yH - 1u) * yBPR + (uint64_t) yW * yBPE;
	uint64_t uvEnd = (uint64_t) p1->offset + (uint64_t) (uvH - 1u) * uvBPR + (uint64_t) uvW * uvBPE;
	if (yEnd > s->info.allocSize || uvEnd > s->info.allocSize) {
		return false;
	}
	out->yBase = s->kpixels + p0->offset;
	out->uvBase = s->kpixels + p1->offset;
	out->yW = yW;
	out->yH = yH;
	out->yBPR = yBPR;
	out->uvW = uvW;
	out->uvH = uvH;
	out->uvBPR = uvBPR;
	out->wide = wide;
	out->fullRange = full;
	out->matrix = fbSurfaceYCbCrMatrix(s);
	return true;
}

/*
 * Render all non-scanout swaps: single 32-bit BGRA layer keeps the fast drawLayer() path;
 * multi-layer swaps or biplanar YUV ('420v'/'420f'/'x420'/'xf20') video overlays composite
 * back-to-front (3 -> 0) into cached fCompRow and stream aligned 64-bit writes to fBase.
 */
void
IOMobileFramebuffer::showLayers(const uint8_t * swap, MiniIOSurface ** surfaces, uint32_t set,
    bool report, uint32_t * layersOut, MiniIOSurface ** recordedOut)
{
	uint32_t layers = 0;
	unsigned activeCount = 0;
	int singleIdx = -1;
	static uint32_t sPlanarLogs;

	for (unsigned layer = 0; layer < SWAP_LAYERS; layer++) {
		uint32_t sid = swapWord(swap, SWAP_SURFACE(layer));
		if (sid != 0) {
			layers |= 1u << layer;
			activeCount++;
			singleIdx = (int) layer;
		} else {
			bzero(&fFlushed[layer], sizeof(fFlushed[layer]));
		}
		for (unsigned i = 0; layer == 0 && sid != 0 && i < 8; i++) {
			if (fStatSurfaces[i] == 0 || fStatSurfaces[i] == sid) {
				fStatSurfaces[i] = sid;
				break;
			}
		}
	}
	*layersOut = layers;

	if (layers == 0) {
		bzero(fFlushed, sizeof(fFlushed));
		if ((set & 0xfu) && fGraphics) {
			for (uint32_t y = 0; y < fPanelHeight; y++) {
				volatile uint64_t * row = (volatile uint64_t *) (fBase + (size_t) y * fRowBytes);
				for (uint32_t x = 0; x < fPanelWidth / 2; x++) {
					row[x] = 0;
				}
				if ((fPanelWidth & 1u) != 0u) {
					((volatile uint32_t *) (fBase + (size_t) y * fRowBytes))[fPanelWidth - 1u] = 0;
				}
			}
		}
		return;
	}

	/* Fast path: single 32-bit BGRA layer uses existing multi-threaded drawLayer(). */
	if (activeCount == 1u && singleIdx >= 0 && surfaces[singleIdx] != NULL &&
	    surfaces[singleIdx]->info.bytesPerElement == 4 && surfaces[singleIdx]->info.planeCount == 0 &&
	    surfaces[singleIdx]->info.pixelFormat != FOURCC('l', '1', '0', 'r')) {
		MiniIOSurface * s = surfaces[singleIdx];
		int32_t src[4], dst[4];
		memcpy(src, swap + SWAP_SOURCE((unsigned) singleIdx), sizeof(src));
		memcpy(dst, swap + SWAP_DEST((unsigned) singleIdx), sizeof(dst));
		if (report) {
			IOLog("MiniIOMobileFramebuffer: swap %u layer %d: surface %u (%ux%u '%c%c%c%c') "
			    "from %d,%d %dx%d to %d,%d %dx%d, layers set 0x%x\n", swapWord(swap, SWAP_ID), singleIdx, s->sid,
			    s->info.width, s->info.height,
			    (int)(s->info.pixelFormat >> 24 & 0xff), (int)(s->info.pixelFormat >> 16 & 0xff),
			    (int)(s->info.pixelFormat >> 8 & 0xff), (int)(s->info.pixelFormat & 0xff),
			    src[0], src[1], src[2], src[3], dst[0], dst[1], dst[2], dst[3], set);
		}
		uint32_t d = __atomic_load_n(&s->drawn, __ATOMIC_ACQUIRE);
		if (d != 0u) {
			uint32_t d0 = __atomic_load_n(&s->drawnOn[0], __ATOMIC_ACQUIRE);
			uint32_t d1 = __atomic_load_n(&s->drawnOn[1], __ATOMIC_ACQUIRE);
			if (fb_should_flush_layer_w33(fFlushed[singleIdx].sid, fFlushed[singleIdx].drawn,
			    fFlushed[singleIdx].drawnOn[0], fFlushed[singleIdx].drawnOn[1], s->sid, d, d0, d1)) {
				MiniIOSurfaceFlushPixels(s);
				if ((fLayerDrawnOkMask & (1u << (unsigned) singleIdx)) != 0u) {
					fFlushed[singleIdx].sid = s->sid;
					fFlushed[singleIdx].drawn = d;
					fFlushed[singleIdx].drawnOn[0] = d0;
					fFlushed[singleIdx].drawnOn[1] = d1;
				}
			}
		}
		if (!fGraphics) {
			fGraphics = true;
			PE_initialize_console(NULL, kPEGraphicsMode);
		}
		drawLayer(s, src, dst);
		*recordedOut = s;
		return;
	}

	/* Multi-layer or YUV overlay path: collect layers back-to-front (3 -> 0). */
	struct fb_comp_layer comp[SWAP_LAYERS];
	unsigned ncomp = 0;
	bzero(comp, sizeof(comp));

	for (int layer = SWAP_LAYERS - 1; layer >= 0; layer--) {
		uint32_t sid = swapWord(swap, SWAP_SURFACE((unsigned) layer));
		if (sid == 0) {
			bzero(&fFlushed[layer], sizeof(fFlushed[layer]));
			continue;
		}
		MiniIOSurface * s = surfaces[layer];
		int32_t src[4], dst[4];
		memcpy(src, swap + SWAP_SOURCE((unsigned) layer), sizeof(src));
		memcpy(dst, swap + SWAP_DEST((unsigned) layer), sizeof(dst));
		if (report) {
			IOLog("MiniIOMobileFramebuffer: swap %u layer %d: surface %u%s (%ux%u '%c%c%c%c') "
			    "from %d,%d %dx%d to %d,%d %dx%d, layers set 0x%x\n", swapWord(swap, SWAP_ID), layer, sid,
			    s ? "" : " MISSING", s ? s->info.width : 0, s ? s->info.height : 0,
			    s ? (int)(s->info.pixelFormat >> 24 & 0xff) : '?', s ? (int)(s->info.pixelFormat >> 16 & 0xff) : '?',
			    s ? (int)(s->info.pixelFormat >> 8 & 0xff) : '?', s ? (int)(s->info.pixelFormat & 0xff) : '?',
			    src[0], src[1], src[2], src[3], dst[0], dst[1], dst[2], dst[3], set);
		}
		if (s == NULL) {
			continue;
		}
		int32_t dx = dst[0], dy = dst[1], dw = dst[2], dh = dst[3];
		if (dw <= 0 || dh <= 0) {
			dx = dy = 0;
			dw = (int32_t) fWidth;
			dh = (int32_t) fHeight;
		}
		int32_t px0 = (int32_t) ((int64_t) dx * fPanelWidth / fWidth);
		int32_t py0 = (int32_t) ((int64_t) dy * fPanelHeight / fHeight);
		int32_t px1 = (int32_t) ((int64_t) (dx + dw) * fPanelWidth / fWidth);
		int32_t py1 = (int32_t) ((int64_t) (dy + dh) * fPanelHeight / fHeight);

		struct fb_comp_layer * L = &comp[ncomp];
		if (fbValidateYuv420Surface(s, &L->yuv)) {
			uint32_t d = __atomic_load_n(&s->drawn, __ATOMIC_ACQUIRE);
			if (d != 0u) {
				uint32_t d0 = __atomic_load_n(&s->drawnOn[0], __ATOMIC_ACQUIRE);
				uint32_t d1 = __atomic_load_n(&s->drawnOn[1], __ATOMIC_ACQUIRE);
				if (fb_should_flush_layer_w33(fFlushed[layer].sid, fFlushed[layer].drawn,
				    fFlushed[layer].drawnOn[0], fFlushed[layer].drawnOn[1], s->sid, d, d0, d1)) {
					MiniIOSurfaceFlushPixels(s);
					if ((fLayerDrawnOkMask & (1u << (unsigned) layer)) != 0u) {
						fFlushed[layer].sid = s->sid;
						fFlushed[layer].drawn = d;
						fFlushed[layer].drawnOn[0] = d0;
						fFlushed[layer].drawnOn[1] = d1;
					}
				}
			}
			if (fbPrepareRect(L->yuv.yW, L->yuv.yH, fPanelWidth, fPanelHeight,
			    src[0], src[1], src[2], src[3], px0, py0, px1, py1, L)) {
				L->active = true;
				L->isYuv = true;
				if (sPlanarLogs < 8u || layers != fLayersShown) {
					sPlanarLogs++;
					IOLog("MiniIOMobileFramebuffer: planar layer %d surface %u '%c%c%c%c' %ux%u wide=%d "
					    "src=%d,%d+%dx%d dst=%d,%d+%dx%d yBPR=%u uvBPR=%u ycbcr=%u layers=0x%x\n",
					    layer, sid,
					    (int)(s->info.pixelFormat >> 24 & 0xff), (int)(s->info.pixelFormat >> 16 & 0xff),
					    (int)(s->info.pixelFormat >> 8 & 0xff), (int)(s->info.pixelFormat & 0xff),
					    s->info.width, s->info.height, L->yuv.wide ? 1 : 0,
					    src[0], src[1], src[2], src[3], dst[0], dst[1], dst[2], dst[3],
					    L->yuv.yBPR, L->yuv.uvBPR, L->yuv.matrix, layers);
				}
				ncomp++;
			}
		} else if (s->info.bytesPerElement == 4 && s->info.planeCount == 0 && s->kpixels != NULL) {
			uint64_t srcEnd = (uint64_t) s->info.offset +
			    (uint64_t) (s->info.height > 0 ? s->info.height - 1u : 0u) * s->info.bytesPerRow +
			    (uint64_t) s->info.width * 4u;
			if (s->info.width != 0 && s->info.height != 0 && srcEnd <= s->info.allocSize) {
				uint32_t d = __atomic_load_n(&s->drawn, __ATOMIC_ACQUIRE);
				if (d != 0u) {
					uint32_t d0 = __atomic_load_n(&s->drawnOn[0], __ATOMIC_ACQUIRE);
					uint32_t d1 = __atomic_load_n(&s->drawnOn[1], __ATOMIC_ACQUIRE);
					if (fb_should_flush_layer_w33(fFlushed[layer].sid, fFlushed[layer].drawn,
					    fFlushed[layer].drawnOn[0], fFlushed[layer].drawnOn[1], s->sid, d, d0, d1)) {
						MiniIOSurfaceFlushPixels(s);
						if ((fLayerDrawnOkMask & (1u << (unsigned) layer)) != 0u) {
							fFlushed[layer].sid = s->sid;
							fFlushed[layer].drawn = d;
							fFlushed[layer].drawnOn[0] = d0;
							fFlushed[layer].drawnOn[1] = d1;
						}
					}
				}
				if (fbPrepareRect(s->info.width, s->info.height, fPanelWidth, fPanelHeight,
				    src[0], src[1], src[2], src[3], px0, py0, px1, py1, L)) {
					L->active = true;
					L->isYuv = false;
					L->isL10r = (s->info.pixelFormat == FOURCC('l', '1', '0', 'r'));
					L->bgraBase = s->pixels();
					L->bgraW = s->info.width;
					L->bgraH = s->info.height;
					L->bgraBPR = s->info.bytesPerRow;
					ncomp++;
					if (layer == 0) {
						*recordedOut = s;
					}
				}
			}
		}
	}

	if (ncomp == 0 || fCompRow == NULL) {
		return;
	}
	if (!fGraphics) {
		fGraphics = true;
		PE_initialize_console(NULL, kPEGraphicsMode);
	}
	bool mtComp = (fThreads > 1 && fHelpersStarted + 1 >= fThreads);
	for (unsigned i = 0; mtComp && i + 1 < fThreads; i++) {
		if (i >= 7u || fHelperCompRow[i] == NULL) {
			mtComp = false;
		}
	}
	if (!mtComp) {
		fbCompositeLayersFrame(fBase, fPanelWidth, fPanelHeight, fRowBytes, fCompRow, comp, ncomp);
	} else {
		RowJob cjob;

		bzero(&cjob, sizeof(cjob));
		cjob.scanout_mode = 3u;
		cjob.comp_layers = comp;
		cjob.comp_count = ncomp;
		IOLockLock(fHelperLock);
		fHelperJob = &cjob;
		fHelpersBusy = fThreads - 1;
		fHelperGeneration++;
		IOLockWakeup(fHelperLock, &fHelperGeneration, false);
		IOLockUnlock(fHelperLock);
		compositeRows(&cjob, 0u, fThreads, fCompRow);
		IOLockLock(fHelperLock);
		while (fHelpersBusy != 0) {
			IOLockSleep(fHelperLock, &fHelpersBusy, THREAD_UNINT);
		}
		IOLockUnlock(fHelperLock);
	}
}

#endif /* !MINI_FB_YUV_HOST_TEST */
#endif /* _MINI_FRAMEBUFFER_YUV_H */
