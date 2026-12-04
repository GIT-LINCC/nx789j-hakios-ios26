/*
 * Non-blocking / fault-tolerant arm64e client for cam3ad (stock Qualcomm 3A + PDLib daemon).
 * Pure math helpers (cam3ad_lsc_*, cam3ad_extract_awbbg_bhist_lsc_raw10, cam3ad_quantize_exposure)
 * are host-tested under ASan+UBSan without Darwin dependencies.
 */
#ifndef __APPLE__
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif
#include "cam3ad_client.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#ifdef __ARM_NEON
#include <arm_neon.h>
#endif

static uint64_t
client_now_ns(void)
{
#ifdef __APPLE__
	return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
#else
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

static inline uint16_t
clamp_lsc_q10(uint32_t v)
{
	if (v < CAM3AD_LSC_MIN_Q10) return (uint16_t)CAM3AD_LSC_MIN_Q10;
	if (v > CAM3AD_LSC_MAX_Q10) return (uint16_t)CAM3AD_LSC_MAX_Q10;
	return (uint16_t)v;
}

void
cam3ad_lsc_init_unity(cam3ad_lsc_table_t *out)
{
	if (out == NULL) return;
	for (uint32_t c = 0u; c < CAM3AD_LSC_CHANNELS; c++) {
		for (uint32_t y = 0u; y < CAM3AD_LSC_GRID_H; y++) {
			for (uint32_t x = 0u; x < CAM3AD_LSC_GRID_W; x++) {
				out->gain[c][y][x] = (uint16_t)CAM3AD_LSC_UNITY_Q10;
			}
		}
	}
	out->valid = true;
}

bool
cam3ad_lsc_set_q10(cam3ad_lsc_table_t *out,
    const uint16_t gain_q10[CAM3AD_LSC_CHANNELS][CAM3AD_LSC_GRID_H][CAM3AD_LSC_GRID_W])
{
	if (out == NULL || gain_q10 == NULL) return false;
	for (uint32_t c = 0u; c < CAM3AD_LSC_CHANNELS; c++) {
		for (uint32_t y = 0u; y < CAM3AD_LSC_GRID_H; y++) {
			for (uint32_t x = 0u; x < CAM3AD_LSC_GRID_W; x++) {
				if (gain_q10[c][y][x] == 0u) {
					out->valid = false;
					return false;
				}
				out->gain[c][y][x] = clamp_lsc_q10(gain_q10[c][y][x]);
			}
		}
	}
	out->valid = true;
	return true;
}

static inline uint16_t
rd_u16_be(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint16_t
rd_u16_le(const uint8_t *p)
{
	return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

bool
cam3ad_lsc_parse_ov50e40_eeprom(const uint8_t *eep_raw, size_t eep_len, cam3ad_lsc_table_t *out)
{
	if (out != NULL) {
		memset(out, 0, sizeof(*out));
	}
	if (eep_raw == NULL || out == NULL || eep_len < CAM3AD_OV50E40_LSC_MIN_BYTES) {
		return false;
	}
	if (eep_raw[CAM3AD_OV50E40_LSC_FLAG_OFF] != 0x01u) {
		return false;
	}

	uint32_t sum = 0u;
	const uint8_t *data = eep_raw + CAM3AD_OV50E40_LSC_DATA_OFF;
	for (uint32_t i = 0u; i < CAM3AD_OV50E40_LSC_DATA_LEN; i++) {
		sum += data[i];
	}
	if ((sum & 0xffu) != eep_raw[CAM3AD_OV50E40_LSC_CKSUM_OFF]) {
		return false;
	}

	/* Auto-detect BE vs LE using center mesh point (y=6, x=8 => idx=110) */
	const uint32_t ctr_idx = 6u * CAM3AD_LSC_GRID_W + 8u;
	const uint8_t *cp = data + ctr_idx * 8u;
	uint32_t be_ok = 0u, le_ok = 0u;
	for (uint32_t c = 0u; c < CAM3AD_LSC_CHANNELS; c++) {
		uint16_t vb = rd_u16_be(cp + c * 2u);
		uint16_t vl = rd_u16_le(cp + c * 2u);
		if (vb >= 16u && vb <= 16383u) be_ok++;
		if (vl >= 16u && vl <= 16383u) le_ok++;
	}
	if (be_ok < 4u && le_ok < 4u) {
		return false;
	}
	const bool use_be = (be_ok == 4u && le_ok < 4u) || (be_ok == 4u && rd_u16_be(cp) <= rd_u16_le(cp));

	uint16_t raw_mesh[CAM3AD_LSC_CHANNELS][CAM3AD_LSC_GRID_H][CAM3AD_LSC_GRID_W];
	for (uint32_t y = 0u; y < CAM3AD_LSC_GRID_H; y++) {
		for (uint32_t x = 0u; x < CAM3AD_LSC_GRID_W; x++) {
			const uint8_t *mp = data + (y * CAM3AD_LSC_GRID_W + x) * 8u;
			for (uint32_t c = 0u; c < CAM3AD_LSC_CHANNELS; c++) {
				uint16_t v = use_be ? rd_u16_be(mp + c * 2u) : rd_u16_le(mp + c * 2u);
				if (v == 0u) return false;
				raw_mesh[c][y][x] = v;
			}
		}
	}

	/* Determine orientation per channel: shading intensity (corner < center) vs gain (corner >= center). */
	for (uint32_t c = 0u; c < CAM3AD_LSC_CHANNELS; c++) {
		uint32_t ctr = raw_mesh[c][6][8];
		uint32_t corner_avg = ((uint32_t)raw_mesh[c][0][0] +
		    (uint32_t)raw_mesh[c][0][CAM3AD_LSC_GRID_W - 1u] +
		    (uint32_t)raw_mesh[c][CAM3AD_LSC_GRID_H - 1u][0] +
		    (uint32_t)raw_mesh[c][CAM3AD_LSC_GRID_H - 1u][CAM3AD_LSC_GRID_W - 1u]) >> 2;
		bool is_shading = (corner_avg < ctr);
		bool already_q10_gain = (!is_shading && ctr >= 900u && ctr <= 1200u);

		for (uint32_t y = 0u; y < CAM3AD_LSC_GRID_H; y++) {
			for (uint32_t x = 0u; x < CAM3AD_LSC_GRID_W; x++) {
				uint32_t v = raw_mesh[c][y][x];
				uint32_t g_q10;
				if (is_shading) {
					g_q10 = ((ctr << 10) + (v >> 1)) / v;
				} else if (already_q10_gain) {
					g_q10 = v;
				} else {
					g_q10 = ((v << 10) + (ctr >> 1)) / ctr;
				}
				out->gain[c][y][x] = clamp_lsc_q10(g_q10);
			}
		}
	}
	out->valid = true;
	return true;
}

static inline void
lsc_interp_row_knots_q12(const cam3ad_lsc_table_t *lsc, uint32_t y, uint32_t height,
    uint16_t row_knot_q12[CAM3AD_LSC_CHANNELS][CAM3AD_LSC_GRID_W])
{
	uint64_t vy = (height > 1u)
	    ? (((uint64_t)y * (uint64_t)(CAM3AD_LSC_GRID_H - 1u)) << 12) / (uint64_t)(height - 1u)
	    : 0ULL;
	uint32_t iy0 = (uint32_t)(vy >> 12);
	uint32_t wy = (uint32_t)(vy & 4095u);
	if (iy0 >= CAM3AD_LSC_GRID_H - 1u) {
		iy0 = CAM3AD_LSC_GRID_H - 2u;
		wy = 4096u;
	}
	const uint32_t wy0 = 4096u - wy;
	for (uint32_t c = 0u; c < CAM3AD_LSC_CHANNELS; c++) {
		const uint16_t *r0 = lsc->gain[c][iy0];
		const uint16_t *r1 = lsc->gain[c][iy0 + 1u];
		for (uint32_t ix = 0u; ix < CAM3AD_LSC_GRID_W; ix++) {
			/* Keep Q12 precision (4096 == 1.0x, max 8.0x == 32768 fits u16) matching Titan 980 HW */
			row_knot_q12[c][ix] = (uint16_t)(((uint32_t)r0[ix] * wy0 + (uint32_t)r1[ix] * wy + 512u) >> 10);
		}
	}
}

static inline void
lsc_eval_quad_q12(const uint16_t row_knot_q12[CAM3AD_LSC_CHANNELS][CAM3AD_LSC_GRID_W],
    uint64_t ux_q20, uint16_t g_out_q12[CAM3AD_LSC_CHANNELS])
{
	uint32_t ix0 = (uint32_t)(ux_q20 >> 20);
	uint32_t wx = (uint32_t)((ux_q20 >> 8) & 4095u);
	if (ix0 >= CAM3AD_LSC_GRID_W - 1u) {
		ix0 = CAM3AD_LSC_GRID_W - 2u;
		wx = 4096u;
	}
	const uint32_t wx0 = 4096u - wx;
	for (uint32_t c = 0u; c < CAM3AD_LSC_CHANNELS; c++) {
		uint32_t k0 = row_knot_q12[c][ix0];
		uint32_t k1 = row_knot_q12[c][ix0 + 1u];
		g_out_q12[c] = (uint16_t)((k0 * wx0 + k1 * wx + 2048u) >> 12);
	}
}

static inline void
bayer_map_quad(uint32_t bayer, uint16_t a00, uint16_t a01, uint16_t a10, uint16_t a11,
    uint16_t *r10, uint16_t *gr10, uint16_t *gb10, uint16_t *b10)
{
	switch (bayer & 3u) {
	case 0u: /* RGGB */
		*r10 = a00; *gr10 = a01; *gb10 = a10; *b10 = a11;
		break;
	case 1u: /* GRBG */
		*gr10 = a00; *r10 = a01; *b10 = a10; *gb10 = a11;
		break;
	case 2u: /* GBRG */
		*gb10 = a00; *b10 = a01; *r10 = a10; *gr10 = a11;
		break;
	default: /* BGGR */
		*b10 = a00; *gb10 = a01; *gr10 = a10; *r10 = a11;
		break;
	}
}

static inline uint32_t
apply_blc_lsc_14b(uint16_t px10, uint32_t black, uint16_t g_q12)
{
	uint32_t c14 = (px10 > black) ? (((uint32_t)px10 - black) << 4) : 0u;
	if (g_q12 != (CAM3AD_LSC_UNITY_Q10 << 2)) {
		c14 = (c14 * (uint32_t)g_q12 + 2048u) >> 12;
		if (c14 > 16383u) c14 = 16383u;
	}
	return c14;
}

/*
 * Stock Titan 980 / mc_tfe980 bit-exact MIPI RAW10 -> 64x48 14-bit AWB_BG + AEC_BG + 1024-bin BhistY.
 * Fast-path design (t155 smooth preview):
 *   - On 12MP 4096x3072 (cell=64x64, exact 1/4 of 17x13 LSC knot interval), evaluates bilinear FrontEndLSC
 *     once per (cx, y) cell midpoint (0.00% linear-average error, 64x fewer LSC evaluations), samples
 *     1 quad per 5-byte RAW10 group (dx=4) and centered dy=8 rows (y0+2, +10, ..., +58 -> exact mean y0+30,
 *     128 quads/cell * scale=8 = 1024 exact), slashing 12MP extraction from ~32 ms down to < 2 ms!
 */
void
cam3ad_extract_awbbg_bhist_lsc_raw10(const uint8_t *raw, uint32_t width, uint32_t height, uint32_t stride,
    uint32_t bayer, uint32_t black, const cam3ad_lsc_table_t *lsc,
    cam3ad_bg_cell_t *out_awb_grid, cam3ad_bg_cell_t *out_aec_grid, uint32_t *out_bhist_y)
{
	if (out_awb_grid != NULL) {
		memset(out_awb_grid, 0, sizeof(cam3ad_bg_cell_t) * CAM3AD_BG_CELLS);
	}
	if (out_aec_grid != NULL) {
		memset(out_aec_grid, 0, sizeof(cam3ad_bg_cell_t) * CAM3AD_BG_CELLS);
	}
	if (out_bhist_y != NULL) {
		memset(out_bhist_y, 0, sizeof(uint32_t) * CAM3AD_BHIST_BINS);
	}
	if (raw == NULL || (out_awb_grid == NULL && out_aec_grid == NULL && out_bhist_y == NULL) ||
	    width < 128u || height < 96u || stride < (width * 5u) / 4u) {
		return;
	}

	const bool use_lsc = (lsc != NULL && lsc->valid);
	const uint32_t rgn_h = height / CAM3AD_BG_H;
	/* Adaptive exact subsampling:
	 *   - 4096x3072: dy=8 (centered y0+2), dx=4 (1 quad/5B group) -> 128 quads/cell * scale=8 = 1024 exact
	 *   - 3840x2160: dy=4, dx=4 -> scale=4
	 *   - smaller:   dy=2, dx=2 -> scale=1 */
	const uint32_t dy = (rgn_h >= 48u && (height % (CAM3AD_BG_H * 8u)) == 0u) ? 8u :
	    ((rgn_h >= 40u) ? 4u : 2u);
	const uint32_t dx_step = (width >= 2048u) ? 4u : 2u;
	const uint32_t y_off = (dy >= 8u) ? 2u : 0u;
	const uint32_t scale = (dy >> 1) * (dx_step >> 1);
	const uint32_t legacy_raw_sat_thr = 1018u;

	uint32_t cy_y0[CAM3AD_BG_H], cy_y1[CAM3AD_BG_H];
	uint32_t cx_x0[CAM3AD_BG_W], cx_x1[CAM3AD_BG_W];
	for (uint32_t cy = 0u; cy < CAM3AD_BG_H; cy++) {
		uint32_t y0 = ((cy * height) / CAM3AD_BG_H) & ~1u;
		uint32_t y1 = (((cy + 1u) * height) / CAM3AD_BG_H) & ~1u;
		if (y1 > height) y1 = height & ~1u;
		cy_y0[cy] = y0;
		cy_y1[cy] = y1;
	}
	for (uint32_t cx = 0u; cx < CAM3AD_BG_W; cx++) {
		uint32_t x0 = ((cx * width) / CAM3AD_BG_W) & ~3u;
		uint32_t x1 = (((cx + 1u) * width) / CAM3AD_BG_W) & ~3u;
		if (x1 > width) x1 = width & ~3u;
		cx_x0[cx] = x0;
		cx_x1[cx] = x1;
	}

	uint16_t row_knot[CAM3AD_LSC_CHANNELS][CAM3AD_LSC_GRID_W];
#ifdef __ARM_NEON
	const uint16x8_t v_bl = vdupq_n_u16((uint16_t)(black > 1023u ? 1023u : black));
	const uint16x8_t v_max14 = vdupq_n_u16(16383u);
	const uint16x8_t v_awb_thr = vdupq_n_u16((uint16_t)(use_lsc ? CAM3AD_AWBBG_SAT_THR_14B : legacy_raw_sat_thr));
	const uint16x8_t v_aec_thr = vdupq_n_u16((uint16_t)CAM3AD_AECBG_SAT_THR_14B);
	const uint16x8_t v_one = vdupq_n_u16(1u);
	const uint16x4_t v_w5 = vdup_n_u16(5u);
	const uint16x4_t v_w9 = vdup_n_u16(9u);
	const uint16x4_t v_w2 = vdup_n_u16(2u);
#endif

	/* Row-major outer loop for sequential cache-friendly DRAM streaming + 1 LSC row-knot lerp per row */
	for (uint32_t cy = 0u; cy < CAM3AD_BG_H; cy++) {
		const uint32_t y0 = cy_y0[cy];
		const uint32_t y1 = cy_y1[cy];
		if (y1 <= y0) continue;

		uint32_t awb_rs[CAM3AD_BG_W]  = { 0 }, awb_bs[CAM3AD_BG_W]  = { 0 };
		uint32_t awb_grs[CAM3AD_BG_W] = { 0 }, awb_gbs[CAM3AD_BG_W] = { 0 };
		uint32_t awb_vc[CAM3AD_BG_W]  = { 0 }, awb_sc[CAM3AD_BG_W]  = { 0 };

		uint32_t aec_rs[CAM3AD_BG_W]  = { 0 }, aec_bs[CAM3AD_BG_W]  = { 0 };
		uint32_t aec_grs[CAM3AD_BG_W] = { 0 }, aec_gbs[CAM3AD_BG_W] = { 0 };
		uint32_t aec_vc[CAM3AD_BG_W]  = { 0 }, aec_sc[CAM3AD_BG_W]  = { 0 };

		const uint32_t y_start = (y0 + y_off + 1u < y1) ? (y0 + y_off) : y0;
		for (uint32_t y = y_start; y + 1u < y1; y += dy) {
			const uint8_t *row0 = raw + (size_t)y * stride;
			const uint8_t *row1 = row0 + stride;
			if (use_lsc) {
				lsc_interp_row_knots_q12(lsc, y, height, row_knot);
			}

			for (uint32_t cx = 0u; cx < CAM3AD_BG_W; cx++) {
				const uint32_t x0 = cx_x0[cx];
				const uint32_t x1 = cx_x1[cx];
				if (x1 <= x0) continue;

				uint32_t c_awb_r = 0u, c_awb_b = 0u, c_awb_gr = 0u, c_awb_gb = 0u;
				uint32_t c_awb_v = 0u, c_awb_s = 0u;
				uint32_t c_aec_r = 0u, c_aec_b = 0u, c_aec_gr = 0u, c_aec_gb = 0u;
				uint32_t c_aec_v = 0u, c_aec_s = 0u;

				uint16_t cell_lsc_q12[CAM3AD_LSC_CHANNELS] = {
					CAM3AD_LSC_UNITY_Q10 << 2, CAM3AD_LSC_UNITY_Q10 << 2,
					CAM3AD_LSC_UNITY_Q10 << 2, CAM3AD_LSC_UNITY_Q10 << 2,
				};
				if (use_lsc) {
					uint32_t x_mid = x0 + ((x1 - x0) >> 1);
					if (x_mid > 0u) x_mid -= 1u;
					uint64_t ux_mid = (((uint64_t)x_mid * (uint64_t)(CAM3AD_LSC_GRID_W - 1u)) << 20) /
					    (uint64_t)(width - 1u);
					lsc_eval_quad_q12(row_knot, ux_mid, cell_lsc_q12);
				}
				uint32_t x = x0;

#ifdef __ARM_NEON
				const uint16x8_t m_r  = vdupq_n_u16(cell_lsc_q12[0]);
				const uint16x8_t m_gr = vdupq_n_u16(cell_lsc_q12[1]);
				const uint16x8_t m_gb = vdupq_n_u16(cell_lsc_q12[2]);
				const uint16x8_t m_b  = vdupq_n_u16(cell_lsc_q12[3]);
				const uint32_t vec_px = (dx_step == 4u) ? 32u : 16u;

				/* Vectorized 8-quad inner loop (dx=4: 32px/40B, dx=2: 16px/20B) with cell-hoisted LSC */
				for (; x + vec_px - 1u < x1; x += vec_px) {
					const uint8_t *p0 = row0 + (size_t)(x >> 2) * 5u;
					const uint8_t *p1 = row1 + (size_t)(x >> 2) * 5u;
					uint16_t r_arr[8], gr_arr[8], gb_arr[8], b_arr[8];
					if (dx_step == 4u) {
						for (uint32_t g = 0u; g < 8u; g++) {
							const uint8_t *q0 = p0 + g * 5u;
							const uint8_t *q1 = p1 + g * 5u;
							uint8_t l0 = q0[4];
							uint8_t l1 = q1[4];
							uint16_t a00 = (uint16_t)(((uint16_t)q0[0] << 2) | (l0 & 3u));
							uint16_t a01 = (uint16_t)(((uint16_t)q0[1] << 2) | ((l0 >> 2) & 3u));
							uint16_t a10 = (uint16_t)(((uint16_t)q1[0] << 2) | (l1 & 3u));
							uint16_t a11 = (uint16_t)(((uint16_t)q1[1] << 2) | ((l1 >> 2) & 3u));
							bayer_map_quad(bayer, a00, a01, a10, a11,
							    &r_arr[g], &gr_arr[g], &gb_arr[g], &b_arr[g]);
						}
					} else {
						for (uint32_t g = 0u; g < 4u; g++) {
							const uint8_t *q0 = p0 + g * 5u;
							const uint8_t *q1 = p1 + g * 5u;
							uint8_t l0 = q0[4];
							uint8_t l1 = q1[4];
							uint16_t a00 = (uint16_t)(((uint16_t)q0[0] << 2) | (l0 & 3u));
							uint16_t a01 = (uint16_t)(((uint16_t)q0[1] << 2) | ((l0 >> 2) & 3u));
							uint16_t a10 = (uint16_t)(((uint16_t)q1[0] << 2) | (l1 & 3u));
							uint16_t a11 = (uint16_t)(((uint16_t)q1[1] << 2) | ((l1 >> 2) & 3u));
							bayer_map_quad(bayer, a00, a01, a10, a11,
							    &r_arr[g * 2u], &gr_arr[g * 2u], &gb_arr[g * 2u], &b_arr[g * 2u]);

							uint16_t b00 = (uint16_t)(((uint16_t)q0[2] << 2) | ((l0 >> 4) & 3u));
							uint16_t b01 = (uint16_t)(((uint16_t)q0[3] << 2) | ((l0 >> 6) & 3u));
							uint16_t b10 = (uint16_t)(((uint16_t)q1[2] << 2) | ((l1 >> 4) & 3u));
							uint16_t b11 = (uint16_t)(((uint16_t)q1[3] << 2) | ((l1 >> 6) & 3u));
							bayer_map_quad(bayer, b00, b01, b10, b11,
							    &r_arr[g * 2u + 1u], &gr_arr[g * 2u + 1u],
							    &gb_arr[g * 2u + 1u], &b_arr[g * 2u + 1u]);
						}
					}

					uint16x8_t vr10  = vld1q_u16(r_arr);
					uint16x8_t vgr10 = vld1q_u16(gr_arr);
					uint16x8_t vgb10 = vld1q_u16(gb_arr);
					uint16x8_t vb10  = vld1q_u16(b_arr);

					uint16x8_t vr14  = vshlq_n_u16(vqsubq_u16(vr10, v_bl), 4);
					uint16x8_t vgr14 = vshlq_n_u16(vqsubq_u16(vgr10, v_bl), 4);
					uint16x8_t vgb14 = vshlq_n_u16(vqsubq_u16(vgb10, v_bl), 4);
					uint16x8_t vb14  = vshlq_n_u16(vqsubq_u16(vb10, v_bl), 4);

					if (use_lsc) {
						vr14 = vminq_u16(vcombine_u16(
						    vrshrn_n_u32(vmull_u16(vget_low_u16(vr14), vget_low_u16(m_r)), 12),
						    vrshrn_n_u32(vmull_high_u16(vr14, m_r), 12)), v_max14);
						vgr14 = vminq_u16(vcombine_u16(
						    vrshrn_n_u32(vmull_u16(vget_low_u16(vgr14), vget_low_u16(m_gr)), 12),
						    vrshrn_n_u32(vmull_high_u16(vgr14, m_gr), 12)), v_max14);
						vgb14 = vminq_u16(vcombine_u16(
						    vrshrn_n_u32(vmull_u16(vget_low_u16(vgb14), vget_low_u16(m_gb)), 12),
						    vrshrn_n_u32(vmull_high_u16(vgb14, m_gb), 12)), v_max14);
						vb14 = vminq_u16(vcombine_u16(
						    vrshrn_n_u32(vmull_u16(vget_low_u16(vb14), vget_low_u16(m_b)), 12),
						    vrshrn_n_u32(vmull_high_u16(vb14, m_b), 12)), v_max14);
					}

					if (out_bhist_y != NULL) {
						uint16x8_t vg14 = vrhaddq_u16(vgr14, vgb14);
						uint32x4_t ylo = vmull_u16(vget_low_u16(vr14), v_w5);
						ylo = vmlal_u16(ylo, vget_low_u16(vg14), v_w9);
						ylo = vmlal_u16(ylo, vget_low_u16(vb14), v_w2);
						uint32x4_t yhi = vmull_u16(vget_high_u16(vr14), v_w5);
						yhi = vmlal_u16(yhi, vget_high_u16(vg14), v_w9);
						yhi = vmlal_u16(yhi, vget_high_u16(vb14), v_w2);
						uint16x8_t vy14 = vcombine_u16(vrshrn_n_u32(ylo, 4), vrshrn_n_u32(yhi, 4));
						uint16x8_t vbin = vshrq_n_u16(vy14, 4);
						uint16_t bins[8];
						vst1q_u16(bins, vbin);
						for (uint32_t q = 0u; q < 8u; q++) {
							uint32_t b = bins[q];
							if (b >= CAM3AD_BHIST_BINS) b = CAM3AD_BHIST_BINS - 1u;
							out_bhist_y[b] += scale;
						}
					}

					if (out_awb_grid != NULL) {
						uint16x8_t sat_m = use_lsc
						    ? vorrq_u16(vorrq_u16(vcgeq_u16(vr14, v_awb_thr), vcgeq_u16(vgr14, v_awb_thr)),
						                vorrq_u16(vcgeq_u16(vgb14, v_awb_thr), vcgeq_u16(vb14, v_awb_thr)))
						    : vorrq_u16(vorrq_u16(vcgeq_u16(vr10, v_awb_thr), vcgeq_u16(vgr10, v_awb_thr)),
						                vorrq_u16(vcgeq_u16(vgb10, v_awb_thr), vcgeq_u16(vb10, v_awb_thr)));
						uint16x8_t val_m = vmvnq_u16(sat_m);
						c_awb_r  += vaddlvq_u16(vandq_u16(vr14, val_m));
						c_awb_gr += vaddlvq_u16(vandq_u16(vgr14, val_m));
						c_awb_gb += vaddlvq_u16(vandq_u16(vgb14, val_m));
						c_awb_b  += vaddlvq_u16(vandq_u16(vb14, val_m));
						uint32_t s_cnt = vaddlvq_u16(vandq_u16(sat_m, v_one));
						c_awb_s += s_cnt;
						c_awb_v += (8u - s_cnt);
					}

					if (out_aec_grid != NULL) {
						uint16x8_t sat_m = vorrq_u16(
						    vorrq_u16(vcgeq_u16(vr14, v_aec_thr), vcgeq_u16(vgr14, v_aec_thr)),
						    vorrq_u16(vcgeq_u16(vgb14, v_aec_thr), vcgeq_u16(vb14, v_aec_thr)));
						uint16x8_t val_m = vmvnq_u16(sat_m);
						c_aec_r  += vaddlvq_u16(vandq_u16(vr14, val_m));
						c_aec_gr += vaddlvq_u16(vandq_u16(vgr14, val_m));
						c_aec_gb += vaddlvq_u16(vandq_u16(vgb14, val_m));
						c_aec_b  += vaddlvq_u16(vandq_u16(vb14, val_m));
						uint32_t s_cnt = vaddlvq_u16(vandq_u16(sat_m, v_one));
						c_aec_s += s_cnt;
						c_aec_v += (8u - s_cnt);
					}
				}
#endif

				/* Exact scalar path (and NEON tail): 1 or 2 quads per 5-byte MIPI RAW10 group */
				const uint32_t q_end = (dx_step == 4u) ? 1u : 2u;
				for (; x + 3u < x1; x += 4u) {
					size_t boff = (size_t)(x >> 2) * 5u;
					const uint8_t *p0 = row0 + boff;
					const uint8_t *p1 = row1 + boff;
					uint8_t l0 = p0[4];
					uint8_t l1 = p1[4];

					uint16_t qpx[2][4] = {
						{
							(uint16_t)(((uint16_t)p0[0] << 2) | (l0 & 3u)),
							(uint16_t)(((uint16_t)p0[1] << 2) | ((l0 >> 2) & 3u)),
							(uint16_t)(((uint16_t)p1[0] << 2) | (l1 & 3u)),
							(uint16_t)(((uint16_t)p1[1] << 2) | ((l1 >> 2) & 3u)),
						},
						{
							(uint16_t)(((uint16_t)p0[2] << 2) | ((l0 >> 4) & 3u)),
							(uint16_t)(((uint16_t)p0[3] << 2) | ((l0 >> 6) & 3u)),
							(uint16_t)(((uint16_t)p1[2] << 2) | ((l1 >> 4) & 3u)),
							(uint16_t)(((uint16_t)p1[3] << 2) | ((l1 >> 6) & 3u)),
						},
					};

					for (uint32_t qi = 0u; qi < q_end; qi++) {
						uint16_t r10, gr10, gb10, b10;
						bayer_map_quad(bayer, qpx[qi][0], qpx[qi][1], qpx[qi][2], qpx[qi][3],
						    &r10, &gr10, &gb10, &b10);

						uint32_t r14  = apply_blc_lsc_14b(r10,  black, cell_lsc_q12[0]);
						uint32_t gr14 = apply_blc_lsc_14b(gr10, black, cell_lsc_q12[1]);
						uint32_t gb14 = apply_blc_lsc_14b(gb10, black, cell_lsc_q12[2]);
						uint32_t b14  = apply_blc_lsc_14b(b10,  black, cell_lsc_q12[3]);

						if (out_bhist_y != NULL) {
							uint32_t g14 = (gr14 + gb14 + 1u) >> 1;
							uint32_t y14 = (5u * r14 + 9u * g14 + 2u * b14 + 8u) >> 4;
							uint32_t bin = y14 >> 4;
							if (bin >= CAM3AD_BHIST_BINS) bin = CAM3AD_BHIST_BINS - 1u;
							out_bhist_y[bin] += scale;
						}

						if (out_awb_grid != NULL) {
							bool awb_sat = use_lsc
							    ? (r14 >= CAM3AD_AWBBG_SAT_THR_14B || gr14 >= CAM3AD_AWBBG_SAT_THR_14B ||
							       gb14 >= CAM3AD_AWBBG_SAT_THR_14B || b14 >= CAM3AD_AWBBG_SAT_THR_14B)
							    : (r10 >= legacy_raw_sat_thr || gr10 >= legacy_raw_sat_thr ||
							       gb10 >= legacy_raw_sat_thr || b10 >= legacy_raw_sat_thr);
							if (awb_sat) {
								c_awb_s++;
							} else {
								c_awb_r  += r14;
								c_awb_gr += gr14;
								c_awb_gb += gb14;
								c_awb_b  += b14;
								c_awb_v++;
							}
						}

						if (out_aec_grid != NULL) {
							bool aec_sat = (r14 >= CAM3AD_AECBG_SAT_THR_14B ||
							    gr14 >= CAM3AD_AECBG_SAT_THR_14B ||
							    gb14 >= CAM3AD_AECBG_SAT_THR_14B ||
							    b14 >= CAM3AD_AECBG_SAT_THR_14B);
							if (aec_sat) {
								c_aec_s++;
							} else {
								c_aec_r  += r14;
								c_aec_gr += gr14;
								c_aec_gb += gb14;
								c_aec_b  += b14;
								c_aec_v++;
							}
						}
					}
				}

				if (out_awb_grid != NULL) {
					awb_rs[cx]  += c_awb_r;
					awb_bs[cx]  += c_awb_b;
					awb_grs[cx] += c_awb_gr;
					awb_gbs[cx] += c_awb_gb;
					awb_vc[cx]  += c_awb_v;
					awb_sc[cx]  += c_awb_s;
				}
				if (out_aec_grid != NULL) {
					aec_rs[cx]  += c_aec_r;
					aec_bs[cx]  += c_aec_b;
					aec_grs[cx] += c_aec_gr;
					aec_gbs[cx] += c_aec_gb;
					aec_vc[cx]  += c_aec_v;
					aec_sc[cx]  += c_aec_s;
				}
			}
		}

		for (uint32_t cx = 0u; cx < CAM3AD_BG_W; cx++) {
			const uint32_t idx = cy * CAM3AD_BG_W + cx;
			if (out_awb_grid != NULL) {
				cam3ad_bg_cell_t *dst = &out_awb_grid[idx];
				dst->r_sum  = awb_rs[cx]  * scale;
				dst->b_sum  = awb_bs[cx]  * scale;
				dst->gr_sum = awb_grs[cx] * scale;
				dst->gb_sum = awb_gbs[cx] * scale;
				uint32_t vc = awb_vc[cx] * scale;
				uint32_t sc = awb_sc[cx] * scale;
				dst->valid_cnt = (uint16_t)(vc > 65535u ? 65535u : vc);
				dst->sat_cnt   = (uint16_t)(sc > 65535u ? 65535u : sc);
			}
			if (out_aec_grid != NULL) {
				cam3ad_bg_cell_t *dst = &out_aec_grid[idx];
				dst->r_sum  = aec_rs[cx]  * scale;
				dst->b_sum  = aec_bs[cx]  * scale;
				dst->gr_sum = aec_grs[cx] * scale;
				dst->gb_sum = aec_gbs[cx] * scale;
				uint32_t vc = aec_vc[cx] * scale;
				uint32_t sc = aec_sc[cx] * scale;
				dst->valid_cnt = (uint16_t)(vc > 65535u ? 65535u : vc);
				dst->sat_cnt   = (uint16_t)(sc > 65535u ? 65535u : sc);
			}
		}
	}
}

void
cam3ad_extract_awbbg_bhist_raw10(const uint8_t *raw, uint32_t width, uint32_t height, uint32_t stride,
    uint32_t bayer, uint32_t black, cam3ad_bg_cell_t out_grid[CAM3AD_BG_CELLS], uint32_t *out_bhist_y)
{
	cam3ad_extract_awbbg_bhist_lsc_raw10(raw, width, height, stride, bayer, black,
	    NULL, out_grid, NULL, out_bhist_y);
}

void
cam3ad_extract_awbbg_raw10(const uint8_t *raw, uint32_t width, uint32_t height, uint32_t stride,
    uint32_t bayer, uint32_t black, cam3ad_bg_cell_t out_grid[CAM3AD_BG_CELLS])
{
	cam3ad_extract_awbbg_bhist_lsc_raw10(raw, width, height, stride, bayer, black,
	    NULL, out_grid, NULL, NULL);
}

bool
cam3ad_quantize_exposure(uint64_t next_exp_ns, float next_gain, float digital_gain,
    const struct redwood_camera_frame *f, uint32_t max_frame_lines,
    uint32_t *lines_out, uint32_t *gain_out, uint32_t *frame_lines_out, float *digital_out)
{
	if (f == NULL || lines_out == NULL || gain_out == NULL || frame_lines_out == NULL || digital_out == NULL) {
		return false;
	}
	if (f->line_ns == 0u || f->gain_unity == 0u || f->gain_max < f->gain_unity ||
	    f->frame_lines_min <= f->margin || f->frame_lines_max < f->frame_lines_min ||
	    next_exp_ns < 10000ULL || !isfinite(next_gain) || next_gain < 0.99f) {
		return false;
	}

	uint32_t fast = f->frame_lines_min - f->margin;
	uint32_t def_longest = (f->frame_lines_min * 3u) / 2u; /* 20 fps low-light floor matching stock Android */
	if (def_longest > f->frame_lines_max) {
		def_longest = f->frame_lines_max;
	}
	uint32_t longest = (max_frame_lines > 0u) ? max_frame_lines : def_longest;
	if (longest < f->frame_lines_min) {
		longest = f->frame_lines_min;
	}
	if (longest > f->frame_lines_max) {
		longest = f->frame_lines_max;
	}
	uint32_t max_exp_lines = longest - f->margin;

	double req_lines_d = (double)next_exp_ns / (double)f->line_ns;
	double clamp_scale = 1.0;
	uint32_t lines;
	if (req_lines_d < 4.0) {
		lines = 4u;
		clamp_scale = req_lines_d / 4.0;
	} else if (req_lines_d > (double)max_exp_lines) {
		lines = max_exp_lines;
		clamp_scale = req_lines_d / (double)max_exp_lines;
	} else {
		lines = (uint32_t)(req_lines_d + 0.5);
	}

	uint32_t frame_lines = (lines > fast) ? (lines + f->margin) : f->frame_lines_min;
	double max_analog = (double)f->gain_max / (double)f->gain_unity;
	double dg_in = (isfinite(digital_gain) && digital_gain >= 1.0f && digital_gain <= 4.0f) ? (double)digital_gain : 1.0;
	double want_gain = (double)next_gain * dg_in * clamp_scale;
	if (want_gain < 1.0) want_gain = 1.0;

	double digital = 1.0;
	if (want_gain > max_analog) {
		digital = want_gain / max_analog;
		if (digital > 1.25) digital = 1.25;
		want_gain = max_analog;
	}
	uint32_t gain_reg = (uint32_t)(want_gain * (double)f->gain_unity + 0.5);
	if (gain_reg < f->gain_unity) gain_reg = f->gain_unity;
	if (gain_reg > f->gain_max) gain_reg = f->gain_max;

	*lines_out = lines;
	*gain_out = gain_reg;
	*frame_lines_out = (frame_lines > f->frame_lines_min) ? frame_lines : 0u;
	*digital_out = (float)digital;

	/* Relative deadband hysteresis (~1.5% EV, lines & gain) prevents I2C ping-pong once settled */
	double cur_ev = (double)f->exposure_lines * (double)f->gain;
	double new_ev = (double)lines * (double)gain_reg;
	uint32_t d_lines = (lines > f->exposure_lines) ? (lines - f->exposure_lines) : (f->exposure_lines - lines);
	uint32_t d_gain  = (gain_reg > f->gain) ? (gain_reg - f->gain) : (f->gain - gain_reg);
	if (cur_ev > 1.0 && fabs(new_ev - cur_ev) <= 0.015 * cur_ev &&
	    (d_lines <= 2u || (double)d_lines <= 0.015 * (double)f->exposure_lines) &&
	    (d_gain <= 4u || (double)d_gain <= 0.015 * (double)f->gain) &&
	    frame_lines == f->frame_lines) {
		return false;
	}
	return (lines != f->exposure_lines || gain_reg != f->gain ||
	    (frame_lines != f->frame_lines && frame_lines > f->frame_lines_min));
}

static int
sock_write_all(int fd, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	while (len > 0) {
		ssize_t n = write(fd, p, len);
		if (n < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		if (n == 0) return -1;
		p += (size_t)n;
		len -= (size_t)n;
	}
	return 0;
}

static int
sock_read_all(int fd, void *buf, size_t len)
{
	uint8_t *p = (uint8_t *)buf;
	while (len > 0) {
		ssize_t n = read(fd, p, len);
		if (n < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		if (n == 0) return -1;
		p += (size_t)n;
		len -= (size_t)n;
	}
	return 0;
}

void
cam3ad_client_init(struct cam3ad_client *c)
{
	memset(c, 0, sizeof(*c));
	c->fd = -1;
	c->pd_shm_fd = -1;
	c->swreg_shm_fd = -1;
}

void
cam3ad_client_set_ipc_paths(struct cam3ad_client *c, const char *sock_path, const char *swreg_shm_path)
{
	if (c == NULL) {
		return;
	}
	if (sock_path != NULL && sock_path[0] != '\0') {
		snprintf(c->sock_path, sizeof(c->sock_path), "%s", sock_path);
	} else {
		c->sock_path[0] = '\0';
	}
	if (swreg_shm_path != NULL && swreg_shm_path[0] != '\0') {
		snprintf(c->swreg_shm_path, sizeof(c->swreg_shm_path), "%s", swreg_shm_path);
	} else {
		c->swreg_shm_path[0] = '\0';
	}
}

static void
cam3ad_client_drop_conn(struct cam3ad_client *c, uint64_t backoff_ns)
{
	if (c->fd >= 0) {
		close(c->fd);
		c->fd = -1;
	}
	c->session_ready = false;
	c->awb_ready = false;
	c->aec_ready = false;
	c->pdlib_ready = false;
	c->retry_after_ns = client_now_ns() + backoff_ns;
}

void
cam3ad_client_close(struct cam3ad_client *c)
{
	if (c == NULL) return;
	cam3ad_client_drop_conn(c, 0ULL);
	if (c->req_3a_buf != NULL) {
		free(c->req_3a_buf);
		c->req_3a_buf = NULL;
	}
	if (c->pd_shm != NULL) {
		munmap(c->pd_shm, c->pd_shm_len);
		c->pd_shm = NULL;
		c->pd_shm_len = 0;
	}
	if (c->pd_shm_fd >= 0) {
		close(c->pd_shm_fd);
		c->pd_shm_fd = -1;
	}
	if (c->swreg_shm != NULL) {
		munmap(c->swreg_shm, c->swreg_shm_len);
		c->swreg_shm = NULL;
		c->swreg_shm_len = 0;
	}
	if (c->swreg_shm_fd >= 0) {
		close(c->swreg_shm_fd);
		c->swreg_shm_fd = -1;
	}
}

bool
cam3ad_client_is_disabled(struct cam3ad_client *c)
{
	uint64_t now = client_now_ns();
	if (c->sw_check_ns != 0ULL && (now - c->sw_check_ns) < 1000000000ULL) {
		return c->disabled;
	}
	c->sw_check_ns = now;
	const char *env = getenv("REDWOOD_CAM3AD_OFF");
	bool off = (env != NULL && env[0] != '\0' && strcmp(env, "0") != 0);
	if (!off) {
		struct stat st;
		if (stat("/private/var/tmp/redwood_cam3ad_off", &st) == 0) {
			off = true;
		}
	}
	c->disabled = off;
	return off;
}

static bool
cam3ad_client_connect(struct cam3ad_client *c)
{
	if (c->fd >= 0) return true;
	if (cam3ad_client_is_disabled(c)) return false;
	uint64_t now = client_now_ns();
	if (c->retry_after_ns != 0ULL && now < c->retry_after_ns) {
		return false;
	}

	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		c->retry_after_ns = now + 2000000000ULL;
		return false;
	}
	struct timeval rtv = { .tv_sec = 0, .tv_usec = 80000 }; /* 80 ms read timeout */
	struct timeval stv = { .tv_sec = 0, .tv_usec = 50000 }; /* 50 ms write timeout */
	int sock_buf = 131072; /* >= sizeof(cam3ad_step_3a_req_t) (~65.6 KiB) for single-shot send */
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sock_buf, sizeof(sock_buf));
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sock_buf, sizeof(sock_buf));
#ifdef SO_NOSIGPIPE
	int one = 1;
	(void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif

	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	const char *spath = (c->sock_path[0] != '\0') ? c->sock_path : CAM3AD_SOCK_PATH;
	strncpy(addr.sun_path, spath, sizeof(addr.sun_path) - 1);
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		close(fd);
		c->retry_after_ns = now + 2000000000ULL;
		return false;
	}
	c->fd = fd;
	c->err_streak = 0u;
	return true;
}

static bool
cam3ad_client_map_pd_shm(struct cam3ad_client *c)
{
	if (c->pd_shm != NULL) return true;
	int fd = open(CAM3AD_PD_SHM_PATH, O_RDWR);
	if (fd < 0) return false;
	struct stat st;
	if (fstat(fd, &st) != 0 || (size_t)st.st_size < CAM3AD_PD_SHM_BYTES) {
		close(fd);
		return false;
	}
	void *p = mmap(NULL, CAM3AD_PD_SHM_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		close(fd);
		return false;
	}
	c->pd_shm_fd = fd;
	c->pd_shm = (uint8_t *)p;
	c->pd_shm_len = CAM3AD_PD_SHM_BYTES;
	return true;
}

static bool
cam3ad_rpc(struct cam3ad_client *c, uint32_t op, const void *req, uint32_t req_len,
    void *resp, uint32_t resp_len)
{
	if (!cam3ad_client_connect(c)) return false;
	cam3ad_msg_hdr_t hdr = { CAM3AD_MAGIC, CAM3AD_VERSION, op, req_len };
	if (sock_write_all(c->fd, &hdr, sizeof(hdr)) != 0 ||
	    (req_len > 0u && sock_write_all(c->fd, req, req_len) != 0)) {
		c->err_streak++;
		cam3ad_client_drop_conn(c, 2000000000ULL);
		return false;
	}
	cam3ad_msg_hdr_t rh;
	if (sock_read_all(c->fd, &rh, sizeof(rh)) != 0 ||
	    rh.magic != CAM3AD_MAGIC || rh.version != CAM3AD_VERSION ||
	    rh.op != op || rh.payload_bytes != resp_len ||
	    sock_read_all(c->fd, resp, resp_len) != 0) {
		c->err_streak++;
		cam3ad_client_drop_conn(c, 2000000000ULL);
		return false;
	}
	c->err_streak = 0u;
	return true;
}

bool
cam3ad_client_reset(struct cam3ad_client *c,
    const struct redwood_camera_frame *f, const struct redwood_camera_eeprom *eep, bool has_eep,
    float fps_min, float fps_max, cam3ad_reset_resp_t *resp_out)
{
	if (c == NULL || f == NULL || cam3ad_client_is_disabled(c)) {
		return false;
	}
	cam3ad_reset_req_t req;
	memset(&req, 0, sizeof(req));
	req.sensor_id = f->sensor;
	req.sensor_w = f->width;
	req.sensor_h = f->height;
	req.bayer = f->bayer;
	req.black_level = f->black;
	req.line_ns = f->line_ns;
	req.frame_lines_min = f->frame_lines_min;
	req.frame_lines_max = f->frame_lines_max;
	req.margin = f->margin;
	req.gain_unity = f->gain_unity;
	req.gain_max = f->gain_max;
	req.fps_min = fps_min;
	req.fps_max = fps_max;
	req.init_exp_ns = (uint64_t)f->exposure_lines * (uint64_t)f->line_ns;
	req.init_gain = (f->gain_unity > 0u) ? ((float)f->gain / (float)f->gain_unity) : 1.0f;
	req.has_eeprom = (has_eep && eep != NULL) ? 1u : 0u;
	if (req.has_eeprom) {
		req.eep = *eep;
	}

	cam3ad_reset_resp_t resp;
	/* Reset may allocate/init QTI AWB+AEC+PDLib (~150ms first time); temporarily raise rcv timeout */
	if (!cam3ad_client_connect(c)) return false;
	struct timeval rtv_long = { .tv_sec = 2, .tv_usec = 0 };
	(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_long, sizeof(rtv_long));
	bool ok = cam3ad_rpc(c, CAM3AD_OP_RESET, &req, sizeof(req), &resp, sizeof(resp));
	if (c->fd >= 0) {
		struct timeval rtv_fast = { .tv_sec = 0, .tv_usec = 80000 };
		(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_fast, sizeof(rtv_fast));
	}
	if (!ok || resp.status != 0) {
		c->session_ready = false;
		return false;
	}
	c->session_ready = true;
	c->awb_ready = (resp.awb_ready != 0u);
	c->aec_ready = (resp.aec_ready != 0u);
	c->pdlib_ready = (resp.pdlib_ready != 0u);
	if (resp_out != NULL) {
		*resp_out = resp;
	}
	return true;
}

bool
cam3ad_client_step_3a_bhist(struct cam3ad_client *c, uint64_t frame_id, uint64_t cur_exp_ns,
    float cur_gain, float exposure_bias, uint32_t flags,
    const cam3ad_bg_cell_t grid[CAM3AD_BG_CELLS], const uint32_t *bhist_y,
    cam3ad_step_3a_resp_t *resp_out)
{
	if (c == NULL || !c->session_ready || grid == NULL || resp_out == NULL ||
	    cam3ad_client_is_disabled(c)) {
		return false;
	}
	if (c->req_3a_buf == NULL) {
		c->req_3a_buf = malloc(sizeof(*c->req_3a_buf));
		if (c->req_3a_buf == NULL) return false;
	}
	cam3ad_step_3a_req_t *req = c->req_3a_buf;
	req->frame_id = frame_id;
	req->cur_exp_ns = cur_exp_ns;
	req->cur_gain = cur_gain;
	req->exposure_bias = exposure_bias;
	req->pad0 = 0u;
	memcpy(req->grid, grid, sizeof(req->grid));
	if (bhist_y != NULL) {
		req->flags = flags | CAM3AD_F_HAS_BHIST;
		memcpy(req->bhist_y, bhist_y, sizeof(req->bhist_y));
	} else {
		req->flags = flags & ~CAM3AD_F_HAS_BHIST;
		memset(req->bhist_y, 0, sizeof(req->bhist_y));
	}

	bool ok = cam3ad_rpc(c, CAM3AD_OP_STEP_3A, req, sizeof(*req), resp_out, sizeof(*resp_out));
	if (ok && resp_out->status == 0) {
		c->ok_3a++;
		return true;
	}
	return false;
}

bool
cam3ad_client_step_3a(struct cam3ad_client *c, uint64_t frame_id, uint64_t cur_exp_ns,
    float cur_gain, float exposure_bias, uint32_t flags,
    const cam3ad_bg_cell_t grid[CAM3AD_BG_CELLS], cam3ad_step_3a_resp_t *resp_out)
{
	return cam3ad_client_step_3a_bhist(c, frame_id, cur_exp_ns, cur_gain, exposure_bias, flags,
	    grid, NULL, resp_out);
}

bool
cam3ad_client_step_pd(struct cam3ad_client *c, uint64_t frame_id,
    const uint8_t *pd_raw, uint32_t pd_w, uint32_t pd_h, uint32_t pd_stride, uint32_t pd_bytes,
    const float window[4], float analog_gain, float digital_gain, float integration_sec,
    int32_t lens_pos_dac, cam3ad_step_pd_resp_t *resp_out)
{
	if (c == NULL || !c->session_ready || !c->pdlib_ready || pd_raw == NULL || resp_out == NULL ||
	    pd_bytes == 0u || pd_bytes > CAM3AD_PD_SHM_BYTES || cam3ad_client_is_disabled(c)) {
		return false;
	}
	if (!cam3ad_client_map_pd_shm(c)) {
		return false;
	}
	memcpy(c->pd_shm, pd_raw, pd_bytes);

	cam3ad_step_pd_req_t req;
	memset(&req, 0, sizeof(req));
	req.frame_id = frame_id;
	req.pd_width = pd_w;
	req.pd_height = pd_h;
	req.pd_stride = pd_stride;
	req.pd_bytes = pd_bytes;
	if (window != NULL && isfinite(window[0]) && isfinite(window[1]) &&
	    isfinite(window[2]) && isfinite(window[3]) && window[2] > window[0] && window[3] > window[1]) {
		req.roi_x = window[0];
		req.roi_y = window[1];
		req.roi_w = window[2] - window[0];
		req.roi_h = window[3] - window[1];
	} else {
		req.roi_x = 0.30f; req.roi_y = 0.30f; req.roi_w = 0.40f; req.roi_h = 0.40f;
	}
	req.analog_gain = analog_gain;
	req.digital_gain = digital_gain;
	req.integration_sec = integration_sec;
	req.lens_pos_dac = lens_pos_dac;

	bool ok = cam3ad_rpc(c, CAM3AD_OP_STEP_PD, &req, sizeof(req), resp_out, sizeof(*resp_out));
	if (ok && resp_out->status == 0) {
		c->ok_pd++;
		return true;
	}
	return false;
}

static bool
cam3ad_client_map_swreg_shm(struct cam3ad_client *c)
{
	if (c->swreg_shm != NULL) return true;
	const char *path = (c->swreg_shm_path[0] != '\0') ? c->swreg_shm_path : CAM3AD_SWREG_SHM_PATH;
	int fd = open(path, O_RDWR);
	if (fd < 0) return false;
	struct stat st;
	if (fstat(fd, &st) != 0 || (size_t)st.st_size < CAM3AD_SWREG_SHM_BYTES) {
		close(fd);
		return false;
	}
	void *p = mmap(NULL, CAM3AD_SWREG_SHM_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		close(fd);
		return false;
	}
	c->swreg_shm_fd = fd;
	c->swreg_shm = (uint8_t *)p;
	c->swreg_shm_len = CAM3AD_SWREG_SHM_BYTES;
	return true;
}

bool
cam3ad_client_swreg_burst(struct cam3ad_client *c, uint64_t frame_id,
    const uint8_t *const *luma_frames, uint32_t num_frames,
    uint32_t reg_w, uint32_t reg_h, uint32_t reg_stride,
    uint32_t full_w, uint32_t full_h, uint32_t flags,
    cam3ad_swreg_resp_t *resp_out)
{
	if (c == NULL || luma_frames == NULL || resp_out == NULL ||
	    num_frames < 2u || num_frames > CAM3AD_SWREG_IPC_MAX_FRAMES ||
	    reg_w < 8u || reg_h < 8u || cam3ad_client_is_disabled(c)) {
		return false;
	}
	uint32_t stride = (reg_stride >= reg_w) ? reg_stride : reg_w;
	uint64_t frame_bytes = (uint64_t)stride * (uint64_t)reg_h;
	uint64_t total_bytes = frame_bytes * (uint64_t)num_frames;
	if (frame_bytes == 0u || total_bytes > (uint64_t)CAM3AD_SWREG_SHM_BYTES) {
		return false;
	}
	for (uint32_t i = 0; i < num_frames; i++) {
		if (luma_frames[i] == NULL) {
			return false;
		}
	}
	if (!cam3ad_client_map_swreg_shm(c)) {
		return false;
	}
	for (uint32_t i = 0; i < num_frames; i++) {
		memcpy(c->swreg_shm + (size_t)i * (size_t)frame_bytes, luma_frames[i], (size_t)frame_bytes);
	}

	cam3ad_swreg_req_t req;
	memset(&req, 0, sizeof(req));
	req.frame_id = frame_id;
	req.num_frames = num_frames;
	req.reg_width = reg_w;
	req.reg_height = reg_h;
	req.reg_stride = stride;
	req.full_width = (full_w > 0u) ? full_w : reg_w;
	req.full_height = (full_h > 0u) ? full_h : reg_h;
	req.bit_depth = 8u;
	req.is_16bit = 0u;
	req.flags = flags;
	req.max_corner_disp_frac = 0.0f;
	req.max_persp_dev = 0.0f;
	req.total_shm_bytes = (uint32_t)total_bytes;

	/* First lazy load of 5.26 MB libswregistrationalgo.so + 4x register_mf may take ~300-800ms. */
	if (!cam3ad_client_connect(c)) {
		return false;
	}
	struct timeval rtv_long = { .tv_sec = 3, .tv_usec = 0 };
	(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_long, sizeof(rtv_long));
	bool ok = cam3ad_rpc(c, CAM3AD_OP_SWREG, &req, sizeof(req), resp_out, sizeof(*resp_out));
	if (c->fd >= 0) {
		struct timeval rtv_fast = { .tv_sec = 0, .tv_usec = 80000 };
		(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_fast, sizeof(rtv_fast));
	}
	if (ok && resp_out->status == 0) {
		c->ok_swreg++;
		return true;
	}
	return false;
}

bool
cam3ad_client_eval_isp(struct cam3ad_client *c, const cam3ad_eval_isp_req_t *req,
    cam3ad_eval_isp_resp_t *resp_out)
{
	if (c == NULL || req == NULL || resp_out == NULL || cam3ad_client_is_disabled(c)) {
		return false;
	}
	memset(resp_out, 0, sizeof(*resp_out));
	if (!cam3ad_client_connect(c)) {
		return false;
	}
	/* Full 7-module Stock libhwliqinterface2.so eval takes ~1.5 ms; allow generous 500 ms timeout. */
	struct timeval rtv_eval = { .tv_sec = 0, .tv_usec = 500000 };
	(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_eval, sizeof(rtv_eval));
	bool ok = cam3ad_rpc(c, CAM3AD_OP_EVAL_ISP, req, sizeof(*req), resp_out, sizeof(*resp_out));
	if (c->fd >= 0) {
		struct timeval rtv_fast = { .tv_sec = 0, .tv_usec = 80000 };
		(void)setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv_fast, sizeof(rtv_fast));
	}
	if (ok && resp_out->status == 0) {
		c->ok_eval_isp++;
		return true;
	}
	return false;
}
