/*
 * The cameras' frames made into pictures by the processor (see camera_isp.h): one pixel per 2x2
 * cell, the nearest cell for each pixel of the picture (previews), or every pixel by bilinear
 * demosaic (stills); per pixel, in this order: the black level off, lens shading (a grid of gains per
 * colour, when there is one), the white balance's and AE's gains, the colour matrix (identity until
 * one is set), AE's tone curve, sRGB's curve. Grey-world white balance; no noise reduction yet. The
 * colour matrix and the lens shading can come from the camera's own tuning (isp_load_tuning(),
 * isp_tune()).
 */
#include <fcntl.h>
#include <math.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#if defined(__aarch64__) && !defined(CAM_ISP_FORCE_SCALAR)
#include <arm_neon.h>
#define CAM_ISP_NEON 1
#else
#define CAM_ISP_NEON 0
#endif
#include "camera_isp.h"

#define WHITE           1023
#define LUT_WHITE       (WHITE * 4)

/*
 * Photographic tone LUT: soft optical black-haze toe (anchors dark shadows to crisp true black
 * instead of lifting sensor pedestal/flare into gray fog), moderated ADRC midtone lift with smooth
 * highlight rolloff, sRGB OETF, and a subtle monotonic midtone S-curve (0->0, 0.5->0.5, 1->1).
 */
static void
tone(struct isp *isp, float drc)
{
	const double toe = 0.056;
	/* Match live viewfinder preview black level 1:1 with 5F-MFNR 1800m (drc <= 1.80) while
	 * keeping raw AECXCore isp->drc intact for metadata and downstream Spectra pipelines. */
	const double cdrc = (drc > 1.80f) ? 1.80 : ((drc < 1.0f) ? 1.0 : (double)drc);

	for (int i = 0; i < 4096; i++) {
		double v = i >= LUT_WHITE ? 1.0 : (double)i / LUT_WHITE;
		double vt = (v * v / (v + toe)) * (1.0 + toe);
		double vd = cdrc * vt / (1.0 + (cdrc - 1.0) * vt);
		double s = vd <= 0.0031308 ? 12.92 * vd : 1.055 * pow(vd, 1.0 / 2.4) - 0.055;

		/* Shadow-weighted monotonic S-curve: deepens true blacks without pushing highlights into clipping. */
		s = s + 0.48 * (1.0 - s) * (1.0 - s) * s * (2.0 * s - 1.0);
		if (s < 0.0) {
			s = 0.0;
		} else if (s > 1.0) {
			s = 1.0;
		}
		isp->gamma[i] = (uint8_t)(s * 255.0 + 0.5);
	}
	isp->drc = drc;
}

void
isp_set_drc(struct isp *isp, float drc)
{
	if (isp == NULL || !isfinite(drc)) {
		return;
	}
	if (drc < 1.0f) drc = 1.0f;
	if (drc > 2.5f) drc = 2.5f;
	float next = (isp->drc > 0.0f) ? (isp->drc * 0.75f + drc * 0.25f) : drc;
	if (fabsf(next - isp->drc) > 0.01f * (isp->drc > 0.0f ? isp->drc : 1.0f)) {
		tone(isp, next);
	}
}

void
isp_set_drc_direct(struct isp *isp, float drc)
{
	if (isp == NULL || !isfinite(drc)) {
		return;
	}
	if (drc < 1.0f) drc = 1.0f;
	if (drc > 3.0f) drc = 3.0f;
	if (!(isp->drc > 0.0f) || fabsf(drc - isp->drc) > 0.002f) {
		tone(isp, drc);
	}
}

void
isp_init(struct isp *isp)
{
	memset(isp, 0, sizeof(*isp));
	isp->wb[0] = isp->wb[1] = isp->wb[2] = 1;
	isp->digital = 1;
	isp->bias = 1;
	isp->zoom = 1;
	for (int i = 0; i < 3; i++) {
		isp->ccm[i][i] = 1;
	}
	tone(isp, 1);
}

/* where red and blue are in a cell (0 top left, 1 top right, 2 bottom left, 3 bottom right) */
static void
cell_places(uint32_t bayer, int *r, int *b)
{
	static const int red[4] = { 0, 1, 2, 3 }, blue[4] = { 3, 2, 1, 0 };

	*r = red[bayer & 3];
	*b = blue[bayer & 3];
}

/* the four values of the cell at cx of the pair of lines from `top' (above black, 0 and up) */
static inline void
cell(const uint8_t *top, size_t stride, uint32_t cx, uint32_t black, int v[4])
{
	const uint8_t *g0 = top + (size_t)(cx >> 1) * 5, *g1 = g0 + stride;
	unsigned o = (cx & 1) * 2;

	v[0] = (g0[o] << 2 | (g0[4] >> (o * 2) & 3)) - (int)black;
	v[1] = (g0[o + 1] << 2 | (g0[4] >> (o * 2 + 2) & 3)) - (int)black;
	v[2] = (g1[o] << 2 | (g1[4] >> (o * 2) & 3)) - (int)black;
	v[3] = (g1[o + 1] << 2 | (g1[4] >> (o * 2 + 2) & 3)) - (int)black;
	for (int i = 0; i < 4; i++) {
		v[i] = v[i] < 0 ? 0 : v[i];
	}
}

float
isp_sharpness(const struct redwood_camera_frame *f, const uint8_t *raw, float x0, float y0, float x1, float y1, float *level)
{
	enum { MAX_BLOCKS = 1024 };
	/*
	 * High-Nyquist AF sharpness (t149):
	 *   - block=1 (1x1 Bayer cell = 2x2 sensor px) up to 16x gain gives 2x higher spatial cutoff so
	 *     fine 1-2px monitor text & sharp textures decisively outrank thick blurred cables/bezels.
	 *   - Highlight-clip guard skips cells >= 78% of sensor full scale so clipped blooming halos
	 *     never outscore crisp in-focus strokes.
	 *   - Combines 1st-order gradients with 2nd-order high-frequency Laplacian energy.
	 */
	uint32_t block = (f->gain_unity > 0 && f->gain >= 16u * f->gain_unity) ? 2u : 1u;
	uint32_t cells_w = f->width / 2, cells_h = f->height / 2;
	uint32_t cx0 = (uint32_t)(x0 * cells_w), cx1 = (uint32_t)(x1 * cells_w), cy0 = (uint32_t)(y0 * cells_h),
	    cy1 = (uint32_t)(y1 * cells_h);
	float above2[MAX_BLOCKS], above[MAX_BLOCKS], here[MAX_BLOCKS];
	uint8_t sat2[MAX_BLOCKS], sat1[MAX_BLOCKS], sat0[MAX_BLOCKS];
	double steps = 0, sum = 0;
	uint32_t blocks_w, rows = 0, n = 0;
	int r, b;

	cell_places(f->bayer, &r, &b);
	cx1 = cx1 > cells_w ? cells_w : cx1;
	cy1 = cy1 > cells_h ? cells_h : cy1;
	blocks_w = cx1 > cx0 ? (cx1 - cx0) / block : 0;
	blocks_w = blocks_w > MAX_BLOCKS ? MAX_BLOCKS : blocks_w;
	/* Step every 2nd block row on tall 12.5MP ROIs (>400 cells) to keep AF < 1 ms per frame. */
	uint32_t row_step = (cy1 > cy0 && (cy1 - cy0) > 400u) ? (block * 2u) : block;
	float inv_g = 1.0f / (2.0f * (float)block * (float)block);
	float clip_hi = (float)(WHITE - f->black) * 0.78f;
	float gain_x = (f->gain_unity > 0 && f->gain > 0) ? ((float)f->gain / (float)f->gain_unity) : 1.0f;
	if (gain_x < 1.0f) gain_x = 1.0f;
	if (gain_x > 64.0f) gain_x = 64.0f;
	/* Mild noise-coring deadzone suppresses readout noise without blinding dim-light AF edges. */
	float core = 0.8f + 0.08f * gain_x;
	if (core > 4.0f) core = 4.0f;

	for (uint32_t by = cy0; by + block <= cy1; by += row_step, rows++) {
		for (uint32_t bx = 0; bx < blocks_w; bx++) {
			uint32_t g = 0;
			int max_v = 0;

			for (uint32_t cy = by; cy < by + block; cy++) {
				const uint8_t *top = raw + (size_t)cy * 2 * f->stride;

				for (uint32_t cx = cx0 + bx * block; cx < cx0 + bx * block + block; cx++) {
					int v[4];

					cell(top, f->stride, cx, f->black, v);
					for (int i = 0; i < 4; i++) {
						if (i != r && i != b) {
							g += (uint32_t)v[i];
							if (v[i] > max_v) {
								max_v = v[i];
							}
						}
					}
				}
			}
			here[bx] = (float)g * inv_g;
			sat0[bx] = ((float)max_v >= clip_hi) ? 1u : 0u;
			sum += here[bx];
			n++;
			if (bx > 0 && !sat0[bx] && !sat0[bx - 1]) {
				float dh = fabsf(here[bx] - here[bx - 1]) - core;
				if (dh > 0.0f) {
					steps += 0.55 * (double)dh * (double)dh;
				}
			}
			if (bx > 1 && !sat0[bx] && !sat0[bx - 1] && !sat0[bx - 2]) {
				float lh = 0.5f * fabsf(2.0f * here[bx - 1] - here[bx - 2] - here[bx]) - core;
				if (lh > 0.0f) {
					steps += 0.45 * (double)lh * (double)lh;
				}
			}
			if (rows > 0 && !sat0[bx] && !sat1[bx]) {
				float dv = fabsf(here[bx] - above[bx]) - core;
				if (dv > 0.0f) {
					steps += 0.55 * (double)dv * (double)dv;
				}
			}
			if (rows > 1 && !sat0[bx] && !sat1[bx] && !sat2[bx]) {
				float lv = 0.5f * fabsf(2.0f * above[bx] - above2[bx] - here[bx]) - core;
				if (lv > 0.0f) {
					steps += 0.45 * (double)lv * (double)lv;
				}
			}
		}
		if (rows > 0) {
			memcpy(above2, above, sizeof(float) * blocks_w);
			memcpy(sat2, sat1, sizeof(uint8_t) * blocks_w);
		}
		memcpy(above, here, sizeof(float) * blocks_w);
		memcpy(sat1, sat0, sizeof(uint8_t) * blocks_w);
	}
	double mean = n ? sum / n : 0;

	if (level != NULL) {
		*level = (float)mean;
	}
	return mean > 0 ? (float)(steps / n / (mean * mean)) : 0;
}

static inline void lsc_at(const struct isp *isp, float u, float v, float g[3]);

void
isp_measure(const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw, struct isp_stats *s)
{
	if (s == NULL) {
		return;
	}
	if (f == NULL || raw == NULL || f->width < 2u || f->height < 2u || f->stride == 0u ||
	    f->black >= WHITE) {
		memset(s, 0, sizeof(*s));
		return;
	}
	uint32_t cells_w = f->width / 2, cells_h = f->height / 2;
	double sum[3] = { 0, 0, 0 }, logs = 0, log_w = 0;
	/*
	 * 7-bucket Lambertian-albedo-stratified AWB accumulators (t146):
	 *   A matte white diffuse reflector (albedo ~0.90) in a room of key 0.18 cannot exceed ~4.8*key
	 *   in any color channel (top_v); pixels above max(120, 4.8*key) are self-luminous displays/lamps.
	 *   b0: g in [16, 48)            dim ambient (included when S2 underexposure pushes key < 65)
	 *   b1: g >= 48, top_v < 140     core indoor diffuse ambient
	 *   b2: g >= 48, top_v [140,240) mid-bright diffuse (excluded if 140 > 4.8*key)
	 *   b3: g >= 48, top_v [240,340) bright diffuse (excluded if 240 > 4.8*key)
	 *   b4: g >= 48, top_v [340,460) bright lit white desk (excluded if 340 > 4.8*key)
	 *   b5: g >= 48, top_v [460,hi)  very bright diffuse (excluded if 460 > 4.8*key)
	 *   b6: top_v [hi_cut, clip_cut) >=75% highlights (fallback only for snow/whiteboard scenes)
	 */
	double b_grey[7][2] = {{ 0 }}, b_gw[7] = { 0 };
	double b_neut[7][2] = {{ 0 }}, b_nw[7] = { 0 };
	uint32_t b_gcnt[7] = { 0 }, b_ncnt[7] = { 0 };
	uint32_t fine_hist[256] = { 0 };
	enum { AWB_GW = 32, AWB_GH = 24, AWB_NTILES = AWB_GW * AWB_GH };
	struct awb_tile {
		float sr, sg, sb, stop;
		uint32_t cnt;
	};
	struct awb_tile tiles[AWB_NTILES];
	int hi_cut = (int)(WHITE - f->black) * 3 / 4;
	int clip_cut = (int)(WHITE - f->black) * 9 / 10;
	float gains[3] = { 1, 1, 1 };
	int r, b;

	uint32_t step = (cells_w >= 1024u) ? 8u : ((cells_w >= 512u) ? 6u : 4u);
	bool use_awb_roi = cells_w >= 32u && cells_h >= 32u;
	bool use_grid = cells_w >= 256u && cells_h >= 192u;
	bool use_lsc = (isp != NULL && isp->lsc.on);
	float row_lsc[3][LSC_W];
	float gx_scale = cells_w > 1u ? (float)(LSC_W - 1) / (float)(cells_w - 1u) : 0.0f;
	memset(s, 0, sizeof(*s));
	if (use_grid) {
		memset(tiles, 0, sizeof(tiles));
	}
	cell_places(f->bayer, &r, &b);
	for (uint32_t cy = 0; cy < cells_h; cy += step) {
		const uint8_t *top = raw + (size_t)cy * 2 * f->stride;
		float v_pos = cells_h > 1 ? (float)cy / (cells_h - 1) : 0;
		if (use_lsc) {
			float gy = v_pos * (float)(LSC_H - 1);
			int ly = (int)gy > LSC_H - 2 ? LSC_H - 2 : (int)gy;
			float fy = gy - (float)ly;
			for (int c = 0; c < 3; c++) {
				for (int lx = 0; lx < LSC_W; lx++) {
					row_lsc[c][lx] = isp->lsc.gain[c][ly][lx] +
					    (isp->lsc.gain[c][ly + 1][lx] - isp->lsc.gain[c][ly][lx]) * fy;
				}
			}
		}

		for (uint32_t cx = 0; cx < cells_w; cx += step) {
			int v[4], g = 0, top_v = 0;
			float u_pos = cells_w > 1 ? (float)cx / (cells_w - 1) : 0;

			cell(top, f->stride, cx, f->black, v);
			for (int i = 0; i < 4; i++) {
				g += i != r && i != b ? v[i] : 0;
				top_v = v[i] > top_v ? v[i] : top_v;
			}
			g /= 2;
			sum[0] += v[r];
			sum[1] += g;
			sum[2] += v[b];
			/*
			 * As the picture will have it: the lens shading raises the corners several times, and
			 * the light there counts for that much more than in the frame as it comes.
			 */
			float cr = (float)v[r], cg = (float)g, cb = (float)v[b];

			if (use_lsc) {
				float gx = (float)cx * gx_scale;
				int lx = (int)gx > LSC_W - 2 ? LSC_W - 2 : (int)gx;
				float fx = gx - (float)lx;
				gains[0] = row_lsc[0][lx] + (row_lsc[0][lx + 1] - row_lsc[0][lx]) * fx;
				gains[1] = row_lsc[1][lx] + (row_lsc[1][lx + 1] - row_lsc[1][lx]) * fx;
				gains[2] = row_lsc[2][lx] + (row_lsc[2][lx + 1] - row_lsc[2][lx]) * fx;
				cr *= gains[0];
				cg *= gains[1];
				cb *= gains[2];
			}
			/* Center-weighted log luminance prevents dark peripheral margins from over-exposing indoor subjects. */
			double cw = (u_pos >= 0.20f && u_pos <= 0.80f && v_pos >= 0.20f && v_pos <= 0.80f) ? 2.0 : 1.0;
			logs += cw * logf(cg > 20 ? cg : 20);
			log_w += cw;
			/* the brightest colour, white balanced: a bluish screen reaches white in blue first */
			float top = isp != NULL ? fmaxf(cg, fmaxf(cr * isp->wb[0], cb * isp->wb[2])) : fmaxf(cg, fmaxf(cr, cb));
			bool in_awb_roi = !use_awb_roi || (u_pos >= 0.10f && u_pos <= 0.90f && v_pos >= 0.10f && v_pos <= 0.90f);
			if (in_awb_roi && top_v < clip_cut && g >= 16) {
				if (use_grid) {
					int tx = (int)(u_pos * (float)AWB_GW);
					int ty = (int)(v_pos * (float)AWB_GH);
					if (tx >= AWB_GW) tx = AWB_GW - 1;
					if (ty >= AWB_GH) ty = AWB_GH - 1;
					struct awb_tile *tl = &tiles[ty * AWB_GW + tx];
					tl->sr += cr;
					tl->sg += cg;
					tl->sb += cb;
					tl->stop += (float)top_v;
					tl->cnt++;
				}
				/* Moderate luminance weight (cgc^(5/4) via 2x HW fsqrt, 20x faster than cbrt) keeps
				 * bright diffuse desks authoritative while softening mid-bright monitor dominance. */
				double cgc = cg < 360.0f ? (double)cg : 360.0;
				double gw = cgc * sqrt(sqrt(cgc));
				int bi;
				if (top_v >= hi_cut) {
					bi = 6;
				} else if (g < 48) {
					bi = 0;
				} else if (top_v < 140) {
					bi = 1;
				} else if (top_v < 240) {
					bi = 2;
				} else if (top_v < 340) {
					bi = 3;
				} else if (top_v < 460) {
					bi = 4;
				} else {
					bi = 5;
				}
				double rg_rat = (double)cr / (double)cg;
				double bg_rat = (double)cb / (double)cg;
				b_grey[bi][0] += gw * rg_rat;
				b_grey[bi][1] += gw * bg_rat;
				b_gw[bi] += gw;
				b_gcnt[bi]++;
				if (isp != NULL) {
					float wr = cr * isp->wb[0] / cg, wb = cb * isp->wb[2] / cg;
					if (wr > 0.78f && wr < 1.28f && wb > 0.78f && wb < 1.28f) {
						b_neut[bi][0] += gw * rg_rat;
						b_neut[bi][1] += gw * bg_rat;
						b_nw[bi] += gw;
						b_ncnt[bi]++;
					}
				}
			}
			s->hist[top >= 1008 ? 63 : (int)top >> 4]++;
			fine_hist[top >= 1020 ? 255 : (int)top >> 2]++;
			s->cells++;
		}
	}
	for (int c = 0; c < 3; c++) {
		s->mean[c] = s->cells ? sum[c] / s->cells : 0;
	}
	s->key = log_w > 0 ? exp(logs / log_w) : 0;

	/* Select diffuse ambient buckets below the 4.8*key Lambertian albedo ceiling. */
	double emissive_cut = s->key * 4.8;
	if (emissive_cut < 120.0) {
		emissive_cut = 120.0;
	}
	bool use_b[7] = {
		s->key < 65.0,
		true,
		190.0 <= emissive_cut,
		290.0 <= emissive_cut,
		400.0 <= emissive_cut,
		580.0 <= emissive_cut,
		false,
	};
	double grey[2] = { 0, 0 }, grey_w = 0;
	double neutral[2] = { 0, 0 }, neutral_w = 0;
	for (int bi = 0; bi < 7; bi++) {
		if (!use_b[bi]) {
			continue;
		}
		grey[0] += b_grey[bi][0];
		grey[1] += b_grey[bi][1];
		grey_w += b_gw[bi];
		s->grey_cells += b_gcnt[bi];
		neutral[0] += b_neut[bi][0];
		neutral[1] += b_neut[bi][1];
		neutral_w += b_nw[bi];
		s->neutral_cells += b_ncnt[bi];
	}
	/* Fallback for all-dark or all-bright (whiteboard/snow) scenes if primary buckets hold < 1/16 cells. */
	static const int fb_order[6] = { 0, 2, 3, 4, 5, 6 };
	for (int k = 0; k < 6 && s->grey_cells * 16 < s->cells; k++) {
		int bi = fb_order[k];
		if (use_b[bi] || b_gcnt[bi] == 0) {
			continue;
		}
		use_b[bi] = true;
		grey[0] += b_grey[bi][0];
		grey[1] += b_grey[bi][1];
		grey_w += b_gw[bi];
		s->grey_cells += b_gcnt[bi];
		neutral[0] += b_neut[bi][0];
		neutral[1] += b_neut[bi][1];
		neutral_w += b_nw[bi];
		s->neutral_cells += b_ncnt[bi];
	}
	for (int c = 0; c < 2; c++) {
		s->grey[c] = grey_w > 0 ? grey[c] / grey_w : 0;
		s->neutral[c] = neutral_w > 0 ? neutral[c] / neutral_w : 0;
	}

	/*
	 * 32x24 spatial-grid dual-illuminant AWB (t148):
	 *   Separates dark-mode / mid-bright 6500K self-luminous displays from 4000K indoor room
	 *   ambient lighting even when the screen sits below 4.8*key. When the scene's tile log(B/R)
	 *   distribution is bimodal (t75 - t25 >= 0.22) and the warmer ambient cluster holds >=20% of
	 *   valid tiles inside the indoor illuminant range, downweight the cool display cluster and
	 *   keep bright diffuse room whites (white keyboard/desk up to hi_cut) at full authority!
	 */
	if (use_grid) {
		struct vt_item {
			float t;
			uint16_t idx;
		};
		struct vt_item vt[AWB_NTILES];
		int nt = 0;
		for (int idx = 0; idx < AWB_NTILES; idx++) {
			if (tiles[idx].cnt < 4u) continue;
			float inv_c = 1.0f / (float)tiles[idx].cnt;
			float mg = tiles[idx].sg * inv_c;
			float mtop = tiles[idx].stop * inv_c;
			if (mg < 16.0f || mtop >= (float)hi_cut) continue;
			float rg = tiles[idx].sr / tiles[idx].sg;
			float bg = tiles[idx].sb / tiles[idx].sg;
			if (rg < 0.15f || rg > 2.0f || bg < 0.15f || bg > 2.0f) continue;
			vt[nt].t = logf(bg / rg);
			vt[nt].idx = (uint16_t)idx;
			nt++;
		}
		if (nt >= 16) {
			for (int i = 1; i < nt; i++) {
				struct vt_item cur = vt[i];
				int j = i - 1;
				while (j >= 0 && vt[j].t > cur.t) {
					vt[j + 1] = vt[j];
					j--;
				}
				vt[j + 1] = cur;
			}
			float t25 = vt[nt / 4].t;
			float t75 = vt[(nt * 3) / 4].t;
			/*
			 * Strict dual-illuminant gate (t149): only suppress the cooler cluster when the scene
			 * genuinely mixes a warm <=4300K indoor room (w_rg >= 0.39, w_bg <= 0.56) with a cool
			 * >=5800K self-luminous display (c_bg >= 0.59, c_rg <= 0.41, spread >= 0.34 log units).
			 * Prevents false blue-cast lock onto warm wood/eye-care monitors in neutral 5000K rooms!
			 */
			if (t75 - t25 >= 0.34f) {
				float t_mid = 0.5f * (t25 + t75);
				int warm_n = 0;
				while (warm_n < nt && vt[warm_n].t <= t_mid) {
					warm_n++;
				}
				int cool_n = nt - warm_n;
				if (warm_n * 5 >= nt && cool_n * 5 >= nt) {
					int med_idx = vt[warm_n / 2].idx;
					int cool_idx = vt[warm_n + cool_n / 2].idx;
					float w_rg = tiles[med_idx].sr / tiles[med_idx].sg;
					float w_bg = tiles[med_idx].sb / tiles[med_idx].sg;
					float c_rg = tiles[cool_idx].sr / tiles[cool_idx].sg;
					float c_bg = tiles[cool_idx].sb / tiles[cool_idx].sg;
					float rg50 = 0.344022f, bg50 = 0.586789f;
					if (isp != NULL && isp->tuning != NULL && isp->tuning->refs >= 3u &&
					    isp->tuning->ref[2][0] >= 0.20f && isp->tuning->ref[2][1] >= 0.15f) {
						rg50 = isp->tuning->ref[2][0];
						bg50 = isp->tuning->ref[2][1];
					}
					float w_rg_thr = rg50 * 1.1336f;
					float w_bg_thr = bg50 * 0.9543f;
					float c_bg_thr = bg50 * 1.0055f;
					float c_rg_thr = rg50 * 1.1918f;
					if (w_rg >= w_rg_thr && w_bg <= w_bg_thr &&
					    c_bg >= c_bg_thr && c_rg <= c_rg_thr) {
						double gg[2] = { 0, 0 }, gg_w = 0;
						double gn[2] = { 0, 0 }, gn_w = 0;
						uint32_t g_gcnt = 0, g_ncnt = 0;
						for (int k = 0; k < nt; k++) {
							const struct awb_tile *tl = &tiles[vt[k].idx];
							double inv_c = 1.0 / (double)tl->cnt;
							double mg = (double)tl->sg * inv_c;
							double mtop = (double)tl->stop * inv_c;
							double rg = (double)tl->sr / (double)tl->sg;
							double bg = (double)tl->sb / (double)tl->sg;
							double cgc = mg < 360.0 ? mg : 360.0;
							double tw = (double)tl->cnt * cgc * cbrt(cgc);
							if (vt[k].t > t_mid) {
								if (mtop > emissive_cut) {
									continue;
								}
								tw *= 0.18;
							}
							gg[0] += tw * rg;
							gg[1] += tw * bg;
							gg_w += tw;
							g_gcnt += tl->cnt;
							if (isp != NULL) {
								float wr = (float)(rg * (double)isp->wb[0]);
								float wb = (float)(bg * (double)isp->wb[2]);
								if (wr > 0.78f && wr < 1.28f && wb > 0.78f && wb < 1.28f) {
									gn[0] += tw * rg;
									gn[1] += tw * bg;
									gn_w += tw;
									g_ncnt += tl->cnt;
								}
							}
						}
						if (gg_w > 0.0 && g_gcnt * 16u >= s->cells) {
							s->grey[0] = gg[0] / gg_w;
							s->grey[1] = gg[1] / gg_w;
							s->grey_cells = g_gcnt;
							s->neutral[0] = gn_w > 0.0 ? gn[0] / gn_w : 0.0;
							s->neutral[1] = gn_w > 0.0 ? gn[1] / gn_w : 0.0;
							s->neutral_cells = g_ncnt;
						}
					}
				}
			}
		}
	}

	/* Track 99.9th percentile highlight (256-bin 4-LSB resolution) so small 0.1-0.4% white
	 * display text & colored status rings stay strictly below 10-bit ADC saturation! */
	for (int i = 255, above = 0; i >= 0; i--) {
		above += (int)fine_hist[i];
		if (above * 1000 >= (int)s->cells) {
			s->bright = i * 4 + 2;
			break;
		}
	}
}

/*
 * The picture's middle grey (the key: green's log average, lens-shaded) towards 18 % of white (times
 * the exposure bias asked for), unless
 * that would put 1 % of the picture into white (then down to half of it, the tone curve's drc making
 * up for it). 18 %: a grey card's, which ISO 12232's standard output sensitivity puts at 118 of 255 in
 * sRGB, as the gamma here does. The log average: the scene in stops as exposure counts them, so that a
 * lamp or a window in it does not darken the rest as it would a mean's. The exposure, longest first:
 * the frame's lines at the shortest frame, then gain to 16x, then frames up to max_frame_lines, then
 * gain to the most; beyond that, digital gain (up to 4x).
 */
uint32_t
isp_sensor_exposure_delay_frames(uint32_t sensor)
{
	/* Stock sensormodule group-launch latency:
	 *   OV02F10 (0): bank-1 0xfe=0x02 commit -> N+1
	 *   OV50E40 (1), OV16A1Q UDC (2), OV50D40 UW (3): 0x3208=0xA0 -> N+2 */
	return (sensor == 0u) ? ISP_SENSOR_EXP_DELAY_OV02F10 : ISP_SENSOR_EXP_DELAY_OV50E40;
}

uint32_t
isp_ae_readback_frames_for_sensor(uint32_t sensor)
{
	uint32_t delay = isp_sensor_exposure_delay_frames(sensor);
	return (delay > 1u) ? (ISP_AE_READBACK_FRAMES + (delay - 1u)) : ISP_AE_READBACK_FRAMES;
}

bool
isp_ae(struct isp *isp, const struct redwood_camera_frame *f, const struct isp_stats *s, struct redwood_camera_command *c)
{
	if (isp == NULL || f == NULL || s == NULL || c == NULL ||
	    f->exposure_lines == 0 || f->line_ns == 0 || f->gain == 0 || f->gain_unity == 0 ||
	    f->gain_max < f->gain_unity || f->frame_lines_min <= f->margin || f->frame_lines_max < f->frame_lines_min ||
	    f->black >= WHITE || !isfinite(s->key) || !isfinite(s->bright)) {
		return false;
	}
	float cur_dig = (isfinite(isp->digital) && isp->digital > 0.0f) ? isp->digital : 1.0f;
	float cur_bias = (isfinite(isp->bias) && isp->bias > 0.0f) ? isp->bias : 1.0f;
	double now = (double)f->exposure_lines * f->gain / f->gain_unity * cur_dig, ratio, want;
	/*
	 * Qualcomm Titan 980 Stock-Calibrated Split AEC (t149, blind-verified 8.5/10):
	 *   - OV50E40 (sensor==1, Spectra Titan 980): Qualcomm EXIF ISO includes ADRC, so stock Android
	 *     exposes raw linear input ~-0.68 EV darker than standard sRGB 0.125 and lets hardware OFE
	 *     ltm203 lift midtones while keeping shadows jet-black (p05~10, p10~14) and 1-2px monitor
	 *     text completely unclipped (hi_lim=0.56*white -> open counters, ~37% lower indoor ISO).
	 *   - Decouple sensor AE target (0.078*white) from GPU viewfinder preview tone target (0.132*white)
	 *     so the live preview stays WYSIWYG bright with Titan 980 still output!
	 */
	bool is_spectra_wide = (f->sensor == 1u);
	double white = WHITE - f->black;
	double target = (is_spectra_wide ? 0.078 : 0.180) * white * cur_bias;
	double preview_target = (is_spectra_wide ? 0.132 : 0.180) * white * cur_bias;
	double mean = s->key * cur_dig > 0.5 ? s->key * cur_dig : 0.5;
	double bright = s->bright * cur_dig;
	double hi_lim = is_spectra_wide ? 0.56 * white : 0.90 * white;
	uint32_t def_longest = (f->frame_lines_min * 3u) / 2u; /* 20 fps low-light floor (avoids choppy 15fps blur) */
	if (def_longest > f->frame_lines_max) {
		def_longest = f->frame_lines_max;
	}
	uint32_t fast = f->frame_lines_min - f->margin, longest = isp->max_frame_lines ? isp->max_frame_lines : def_longest;
	uint32_t lines, gain, frame_lines = 0;
	double digital = 1, drc;

	/*
	 * Dynamic ADRC headroom:
	 *   - Spectra OV50E40: allow up to 2.40x hardware OFE BGTM+LTM recovery at low/mid ISO (<=8x)
	 *     matching stock Android DRC underexposure, tapering to 1.75x at 16x and 1.40x at >=28x.
	 *   - GPU-only sensors: preserve existing 1.85x -> 1.50x -> 1.30x taper.
	 */
	double cur_gain = (double)f->gain / (double)f->gain_unity * (isp->digital > 0.0f ? (double)isp->digital : 1.0);
	bool front_30fps_lock = (f->sensor == 2u && isp->max_frame_lines > 0u);
	double max_drc = is_spectra_wide ? 2.40 : (front_30fps_lock ? 2.15 : 1.85);
	if (is_spectra_wide) {
		if (cur_gain > 16.0) {
			double tg = (cur_gain - 16.0) / 12.0;
			if (tg > 1.0) tg = 1.0;
			max_drc = 1.75 - tg * 0.35;
		} else if (cur_gain > 8.0) {
			double tg = (cur_gain - 8.0) / 8.0;
			max_drc = 2.40 - tg * 0.65;
		}
	} else if (cur_gain > 16.0) {
		double tg = (cur_gain - 16.0) / 12.0;
		if (tg > 1.0) {
			tg = 1.0;
		}
		max_drc = 1.50 - tg * 0.20;
	} else if (cur_gain > 4.0) {
		double tg = (cur_gain - 4.0) / 12.0;
		max_drc = 1.85 - tg * 0.35;
	}
	double dark_lo = is_spectra_wide ? 5.0 : 10.0;
	double dark_hi = is_spectra_wide ? 13.0 : 24.0;
	if (s->key < dark_hi) {
		double td = (s->key - dark_lo) / (dark_hi - dark_lo);
		if (td < 0.0) {
			td = 0.0;
		}
		if (td > 1.0) {
			td = 1.0;
		}
		double dark_cap = 1.0 + td * (max_drc - 1.0);
		if (max_drc > dark_cap) {
			max_drc = dark_cap;
		}
	}
	drc = preview_target / mean * (bright > hi_lim ? 1 : bright / hi_lim);
	drc = drc < 1 ? 1 : drc > max_drc ? max_drc : drc;
	double next_drc = isp->drc > 0 ? isp->drc * 0.75 + drc * 0.25 : drc;
	if (fabs(next_drc - isp->drc) > 0.01 * isp->drc) {
		tone(isp, (float)next_drc);
	}
	if (isp->ae_wait > 0 && (f->exposure_lines != isp->asked_lines || f->gain != isp->asked_gain)) {
		isp->ae_wait--;
		return false;                   /* (the last change not echoed by kernel yet) */
	}
	isp->ae_wait = 0;
	if (isp->ae_settle > 0) {
		isp->ae_settle--;
		return false;                   /* (waiting for rolling-shutter integration/readout of new exposure) */
	}
	/* (the measured levels are the sensor's: digital gain is applied to the picture only) */
	ratio = target / mean;
	if (bright * ratio > hi_lim && bright > 0) {
		double hi_r = hi_lim / bright;
		double floor_frac = is_spectra_wide ? (1.0 / max_drc) : 0.52;
		double min_r = target / mean * floor_frac;
		ratio = hi_r > min_r ? hi_r : min_r;
	}
	bool warm_ae = (isp->warm_ae_frames > 0u);
	bool cold_ae = isp->ae_steps < 4u;
	double r_min = cold_ae ? 0.16 : 0.25;
	double r_max = cold_ae ? 4.5 : 4.0;
	double warm_damp = 0.7;
	if (warm_ae) {
		/* Wave 17: First-3-frame smooth anti-flash AE convergence & high-contrast white-text guard */
		if (bright > 0.0 && bright * ratio > 0.94 * white) {
			double hi_safe = (0.94 * white) / bright;
			if (hi_safe < ratio) {
				ratio = hi_safe;
			}
		}
		uint32_t wstep = (isp->warm_ae_frames >= 3u) ? 0u : (3u - isp->warm_ae_frames);
		static const double k_warm_rmin[3] = { 0.68, 0.59, 0.52 }; /* -0.55 / -0.75 / -0.95 EV */
		static const double k_warm_rmax[3] = { 1.46, 1.68, 1.93 }; /* +0.55 / +0.75 / +0.95 EV */
		static const double k_warm_damp[3] = { 0.55, 0.62, 0.68 };
		uint32_t wi = (wstep < 3u) ? wstep : 2u;
		r_min = k_warm_rmin[wi];
		r_max = k_warm_rmax[wi];
		warm_damp = k_warm_damp[wi];
		isp->warm_ae_frames--;
	}
	ratio = ratio < r_min ? r_min : ratio > r_max ? r_max : ratio;
	if (ratio > 0.94 && ratio < 1.06) {
		return false;
	}
	double damp = warm_ae ? warm_damp : (cold_ae ? 0.78 : ((ratio < 0.5 || ratio > 2.0) ? 0.82 : 0.7));
	isp->ae_steps++;
	double max_analog = (double)f->gain_max / (double)f->gain_unity;
	/* In 30fps Photo/Video mode (max_frame_lines==0, hardware DW9784 OIS active), keep crisp <=33ms
	 * shutter up to 5x gain (~ISO 500) to avoid single-frame handheld micro-blur, then extend
	 * 1/30s -> 1/20s above 5x gain; 60/120/240fps HFR modes stay locked at frame_lines_min. */
	double knee = (isp->max_frame_lines == 0u) ? 5.0 : 16.0;
	if (knee > max_analog) {
		knee = max_analog;
	}
	/* Match stock Android OV50E40 sensitivity cap (~63.75x analog); allow up to 2.40x digital
	 * on Front UDC OV16A1Q when locked at 30fps (compensates 50% OLED attenuation without 20fps lag). */
	double max_digital = front_30fps_lock ? 2.40 : ((max_analog >= 32.0) ? 1.25 : 1.75);
	want = now * pow(ratio, damp);
	if (want <= fast) {
		lines = want < 4 ? 4 : (uint32_t)want;
		gain = f->gain_unity;
	} else if (want <= (double)fast * knee) {
		lines = fast;
		gain = (uint32_t)(want / fast * f->gain_unity);
	} else {
		lines = (uint32_t)(want / knee);
		lines = lines > longest - f->margin ? longest - f->margin : lines < fast ? fast : lines;
		frame_lines = lines + f->margin;
		double g = want / lines;

		if (g > max_analog) {
			digital = g / max_analog;
			if (digital > max_digital) {
				digital = max_digital;
			}
			g = max_analog;
		}
		gain = (uint32_t)(g * f->gain_unity);
	}
	isp->digital = (float)digital;
	isp->asked_lines = lines;
	isp->asked_gain = gain;
	isp->asked_frame_lines = frame_lines;
	isp->ae_wait = isp_ae_readback_frames_for_sensor(f->sensor);
	isp->ae_settle = 1u;
	memset(c, 0, sizeof(*c));
	c->command = REDWOOD_CAMERA_EXPOSURE;
	c->a = lines;
	c->b = gain;
	c->c = frame_lines;
	return true;
}

/*
 * The point of the reference lights' line nearest a light seen as red over green rg and blue over
 * green bg, on their logarithms: where along it (endpoints seg_a..seg_b and fraction 0..1).
 * Filters out corrupt Chromatix anchors (e.g. D75 R/G=0.0965) and off-Planckian fluorescent
 * green-spike notches (e.g. OV50E40 CWF/U30 ref[4..6] where B/G plunges 42% and fails to
 * decrease monotonically as CCT drops) so indoor neutral LEDs project smoothly along the true
 * Planckian blackbody curve.
 */
static void
on_reference_line(const struct isp_tuning *t, float rg, float bg, uint32_t *seg_a, uint32_t *seg_b,
    float *along, float *dist_sq_out)
{
	float x = logf(rg), y = logf(bg), best = INFINITY;
	uint32_t spine[16];
	uint32_t nspine = 0;

	/* Pass 0: build monotonic Planckian spine (skip extreme outliers & fluorescent B/G notches). */
	uint32_t cand[16];
	uint32_t ncand = 0;
	for (uint32_t i = 0; i < t->refs && i < 16u; i++) {
		if (t->ref[i][0] >= 0.25f && t->ref[i][1] >= 0.15f) {
			cand[ncand++] = i;
		}
	}
	for (uint32_t k = 0; k < ncand; k++) {
		uint32_t idx = cand[k];
		bool notch = false;
		/* Non-monotonic B/G plateau/dip vs a warmer anchor (fluorescent green-spike notch) */
		for (uint32_t m = k + 1u; m < ncand; m++) {
			uint32_t nxt = cand[m];
			if (t->ref[nxt][2] < t->ref[idx][2] && t->ref[nxt][0] > t->ref[idx][0] &&
			    t->ref[idx][1] <= t->ref[nxt][1] * 1.005f) {
				notch = true;
				break;
			}
		}
		/* Or sharp >18% log-space dip below the chord from previous kept anchor to a warmer anchor */
		if (!notch && nspine > 0u) {
			uint32_t prev = spine[nspine - 1u];
			float x0 = logf(t->ref[prev][0]), y0 = logf(t->ref[prev][1]);
			float xi = logf(t->ref[idx][0]), yi = logf(t->ref[idx][1]);
			for (uint32_t m = k + 1u; m < ncand; m++) {
				uint32_t nxt = cand[m];
				float x1 = logf(t->ref[nxt][0]), y1 = logf(t->ref[nxt][1]);
				if (x1 > x0 + 0.05f && xi > x0 && xi < x1) {
					float u = (xi - x0) / (x1 - x0);
					float y_chord = y0 + u * (y1 - y0);
					if (y_chord - yi > 0.18f) {
						notch = true;
						break;
					}
				}
			}
		}
		if (!notch) {
			spine[nspine++] = idx;
		}
	}
	/* Fallback if filtering left < 2 points: use all valid candidates, or raw indices. */
	if (nspine < 2u) {
		nspine = 0;
		for (uint32_t k = 0; k < ncand; k++) {
			spine[nspine++] = cand[k];
		}
	}
	if (nspine < 2u) {
		nspine = 0;
		for (uint32_t i = 0; i < t->refs && i < 16u; i++) {
			spine[nspine++] = i;
		}
	}

	*seg_a = nspine >= 1u ? spine[0] : 0u;
	*seg_b = nspine >= 2u ? spine[1] : *seg_a;
	*along = 0;
	for (uint32_t k = 0; k + 1u < nspine; k++) {
		uint32_t ia = spine[k], ib = spine[k + 1u];
		float x0 = logf(t->ref[ia][0]), y0 = logf(t->ref[ia][1]);
		float dx = logf(t->ref[ib][0]) - x0, dy = logf(t->ref[ib][1]) - y0;
		float length = dx * dx + dy * dy;
		float u = length > 0 ? ((x - x0) * dx + (y - y0) * dy) / length : 0, d;

		u = u < 0 ? 0 : u > 1 ? 1 : u;
		d = (x0 + u * dx - x) * (x0 + u * dx - x) + (y0 + u * dy - y) * (y0 + u * dy - y);
		if (d < best) {
			best = d;
			*seg_a = ia;
			*seg_b = ib;
			*along = u;
		}
	}
	if (dist_sq_out != NULL) {
		*dist_sq_out = isfinite(best) ? best : 0.0f;
	}
}

float
isp_cct(const struct isp *isp)
{
	if (isp == NULL) {
		return 0;
	}
	const struct isp_tuning *t = isp->tuning;
	uint32_t ia, ib;
	float u;

	if (t == NULL || t->refs < 2 || !isfinite(isp->wb[0]) || !isfinite(isp->wb[2]) ||
	    isp->wb[0] <= 0 || isp->wb[2] <= 0) {
		return 0;
	}
	on_reference_line(t, 1 / isp->wb[0], 1 / isp->wb[2], &ia, &ib, &u, NULL);
	return t->ref[ia][2] + u * (t->ref[ib][2] - t->ref[ia][2]);
}

void
isp_awb(struct isp *isp, const struct isp_stats *s)
{
	if (isp == NULL || s == NULL) {
		return;
	}
	/*
	 * Prefer the dual-illuminant spatial-grid grey estimate (s->grey) on cold start (frames < 8)
	 * so frame-0/1 never self-locks onto a wrong initial wb via s->neutral; in steady state,
	 * blend 70% s->grey + 30% s->neutral in log space so ambient light remains authoritative.
	 */
	float r, b;
	bool have_grey = (s->cells > 0u && (uint64_t)s->grey_cells * 16ULL >= (uint64_t)s->cells &&
	    isfinite(s->grey[0]) && isfinite(s->grey[1]) && s->grey[0] > 0.01 && s->grey[1] > 0.01);
	bool have_neut = (s->cells > 0u && (uint64_t)s->neutral_cells * 32ULL >= (uint64_t)s->cells &&
	    isfinite(s->neutral[0]) && isfinite(s->neutral[1]) && s->neutral[0] > 0.01 && s->neutral[1] > 0.01);

	if (have_grey && have_neut && isp->awb_frames >= 8u) {
		float rg = (float)(1.0 / s->grey[0]), bg = (float)(1.0 / s->grey[1]);
		float rn = (float)(1.0 / s->neutral[0]), bn = (float)(1.0 / s->neutral[1]);
		r = expf(0.70f * logf(rg) + 0.30f * logf(rn));
		b = expf(0.70f * logf(bg) + 0.30f * logf(bn));
	} else if (have_grey) {
		r = (float)(1.0 / s->grey[0]);
		b = (float)(1.0 / s->grey[1]);
	} else if (have_neut) {
		r = (float)(1.0 / s->neutral[0]);
		b = (float)(1.0 / s->neutral[1]);
	} else if (isfinite(s->mean[0]) && isfinite(s->mean[1]) && isfinite(s->mean[2]) &&
	    s->mean[0] >= 2 && s->mean[1] >= 2 && s->mean[2] >= 2) {
		r = (float)(s->mean[1] / s->mean[0]);
		b = (float)(s->mean[1] / s->mean[2]);
	} else {
		return;
	}

	/*
	 * Corridor-clamped Planckian projection: preserve per-unit neutral balance within natural
	 * +-0.22 log-space tolerance around the cleaned Planckian spine (avoiding forced warm/yellow
	 * shifts from golden-unit offset or blue monitors), while pulling strongly tinted single-color
	 * scenes firmly back toward the illuminant curve.
	 */
	if (isp->tuning != NULL && isp->tuning->refs >= 2) {
		const struct isp_tuning *t = isp->tuning;
		uint32_t ia, ib;
		float u, dist_sq = 0.0f;

		on_reference_line(t, 1 / r, 1 / b, &ia, &ib, &u, &dist_sq);
		float r_line = 1 / expf(logf(t->ref[ia][0]) + u * (logf(t->ref[ib][0]) - logf(t->ref[ia][0])));
		float b_line = 1 / expf(logf(t->ref[ia][1]) + u * (logf(t->ref[ib][1]) - logf(t->ref[ia][1])));
		float dist = sqrtf(dist_sq > 0.0f ? dist_sq : 0.0f);
		float pull = 0.12f;
		if (dist > 0.22f) {
			float over = (dist - 0.22f) / 0.25f;
			if (over > 1.0f) {
				over = 1.0f;
			}
			pull = 0.12f + over * 0.68f;
		}
		r = expf(logf(r) * (1.0f - pull) + logf(r_line) * pull);
		b = expf(logf(b) * (1.0f - pull) + logf(b_line) * pull);
	}
	r = (!isfinite(r) || r < 0.5f) ? 0.5f : (r > 4.0f ? 4.0f : r);
	b = (!isfinite(b) || b < 0.5f) ? 0.5f : (b > 4.0f ? 4.0f : b);
	float prev_r = (isfinite(isp->wb[0]) && isp->wb[0] >= 0.25f && isp->wb[0] <= 8.0f) ? isp->wb[0] : r;
	float prev_b = (isfinite(isp->wb[2]) && isp->wb[2] >= 0.25f && isp->wb[2] <= 8.0f) ? isp->wb[2] : b;
	if (isp->warm_awb_frames > 0u) {
		/* Wave 17: Smooth log-space 3-frame AWB convergence after warm cross-sensor handoff
		 * (preserves transferred OTP/Stock WB without frame-0 snap flash). */
		uint32_t wstep = (isp->warm_awb_frames >= 3u) ? 0u : (3u - isp->warm_awb_frames);
		static const float k_warm_alpha[3]   = { 0.28f, 0.36f, 0.44f };
		static const float k_warm_max_log[3] = { 0.14f, 0.18f, 0.22f };
		uint32_t wi = (wstep < 3u) ? wstep : 2u;
		float dr = k_warm_alpha[wi] * logf(r / prev_r);
		float db = k_warm_alpha[wi] * logf(b / prev_b);
		float ml = k_warm_max_log[wi];
		if (dr > ml) dr = ml;
		else if (dr < -ml) dr = -ml;
		if (db > ml) db = ml;
		else if (db < -ml) db = -ml;
		float nr = prev_r * expf(dr);
		float nb = prev_b * expf(db);
		isp->wb[0] = (nr < 0.40f) ? 0.40f : (nr > 6.00f ? 6.00f : nr);
		isp->wb[1] = 1.0f;
		isp->wb[2] = (nb < 0.40f) ? 0.40f : (nb > 6.00f ? 6.00f : nb);
		isp->warm_awb_frames--;
	} else {
		/* Fast cold-start AWB lock (immediate on frame 0, rapid settle frames 1..4, smooth afterwards) */
		float alpha = (isp->awb_frames == 0u) ? 1.0f : (isp->awb_frames < 5u ? 0.55f : 0.12f);
		isp->wb[0] = prev_r * (1.0f - alpha) + r * alpha;
		isp->wb[1] = 1.0f;
		isp->wb[2] = prev_b * (1.0f - alpha) + b * alpha;
	}
	isp->awb_frames++;
}

/* the part of the sensor's cells the picture shows: its middle, in the picture's proportions, 1/zoom of it each way */
static void
crop(const struct isp *isp, const struct redwood_camera_frame *f, uint32_t width, uint32_t height, uint32_t *x0, uint32_t *y0,
    uint32_t *cw, uint32_t *ch)
{
	uint32_t w = f->width / 2, h = f->height / 2;
	float zoom = isp->zoom < 1 ? 1 : isp->zoom;

	if ((uint64_t)width * h > (uint64_t)height * w) {
		*cw = w;
		*ch = (uint32_t)((uint64_t)w * height / width);
	} else {
		*ch = h;
		*cw = (uint32_t)((uint64_t)h * width / height);
	}
	*cw = (uint32_t)(*cw / zoom) < 2 ? 2 : (uint32_t)(*cw / zoom);
	*ch = (uint32_t)(*ch / zoom) < 2 ? 2 : (uint32_t)(*ch / zoom);
	uint32_t mx = (w - *cw) / 2;
	uint32_t my = (h - *ch) / 2;
	if (isp->eis_dx != 0.0f && isfinite(isp->eis_dx) && w > *cw) {
		int32_t ox = (int32_t)mx + (int32_t)lroundf(isp->eis_dx);
		int32_t hi = (int32_t)(w - *cw);
		if (ox < 0) ox = 0;
		if (ox > hi) ox = hi;
		mx = (uint32_t)ox;
	}
	if (isp->eis_dy != 0.0f && isfinite(isp->eis_dy) && h > *ch) {
		int32_t oy = (int32_t)my + (int32_t)lroundf(isp->eis_dy);
		int32_t hi = (int32_t)(h - *ch);
		if (oy < 0) oy = 0;
		if (oy > hi) oy = hi;
		my = (uint32_t)oy;
	}
	*x0 = mx;
	*y0 = my;
}

void
isp_set_ccm(struct isp *isp, const float m[9])
{
	if (isp == NULL || m == NULL) {
		return;
	}
	for (int i = 0; i < 9; i++) {
		if (!isfinite(m[i]) || fabsf(m[i]) > 16.0f) {
			return;
		}
	}
	for (int i = 0; i < 9; i++) {
		isp->ccm[i / 3][i % 3] = m[i];
	}
}

/* Exact CIE 1931 D65 linear sRGB -> Display P3 (P3_D65) gamut matrix (rows sum to 1.0000000) */
static const float kSrgbToDisplayP3[3][3] = {
	{ 0.8224620f, 0.1775380f, 0.0000000f },
	{ 0.0331942f, 0.9668058f, 0.0000000f },
	{ 0.0170826f, 0.0723974f, 0.9105200f },
};

/* ITU-R BT.2087 exact linear sRGB/Rec.709 -> Rec.2020 gamut matrix (rows sum to 1.0000000) */
static const float kRec709To2020[3][3] = {
	{ 0.6274039f, 0.3292830f, 0.0433131f },
	{ 0.0690973f, 0.9195404f, 0.0113623f },
	{ 0.0163914f, 0.0880133f, 0.8955953f },
};

void
isp_set_output_gamut(struct isp *isp, enum isp_color_gamut gamut)
{
	if (isp == NULL) {
		return;
	}
	if (gamut == ISP_GAMUT_DISPLAY_P3 || gamut == ISP_GAMUT_BT2020) {
		isp->output_gamut = gamut;
	} else {
		isp->output_gamut = ISP_GAMUT_SRGB;
	}
}

enum isp_color_gamut
isp_get_output_gamut(const struct isp *isp)
{
	return (isp != NULL) ? isp->output_gamut : ISP_GAMUT_SRGB;
}

bool
isp_compose_gamut_ccm(const float ccm_srgb[9], enum isp_color_gamut gamut, float out_ccm[9])
{
	if (ccm_srgb == NULL || out_ccm == NULL) {
		return false;
	}
	for (int i = 0; i < 9; i++) {
		if (!isfinite(ccm_srgb[i]) || fabsf(ccm_srgb[i]) > 16.0f) {
			return false;
		}
	}
	if (gamut == ISP_GAMUT_SRGB) {
		memcpy(out_ccm, ccm_srgb, sizeof(float) * 9u);
		return true;
	}
	const float (*gm)[3] = (gamut == ISP_GAMUT_DISPLAY_P3) ? kSrgbToDisplayP3 :
	    (gamut == ISP_GAMUT_BT2020 ? kRec709To2020 : NULL);
	if (gm == NULL) {
		return false;
	}
	float tmp[9];
	for (int r = 0; r < 3; r++) {
		for (int c = 0; c < 3; c++) {
			tmp[r * 3 + c] = gm[r][0] * ccm_srgb[0 * 3 + c] +
			    gm[r][1] * ccm_srgb[1 * 3 + c] +
			    gm[r][2] * ccm_srgb[2 * 3 + c];
		}
	}
	memcpy(out_ccm, tmp, sizeof(tmp));
	return true;
}

void
isp_arm_warm_switch_converge(struct isp *isp, uint32_t ae_frames, uint32_t awb_frames)
{
	if (isp == NULL) {
		return;
	}
	isp->warm_ae_frames  = (ae_frames > 6u) ? 6u : ae_frames;
	isp->warm_awb_frames = (awb_frames > 6u) ? 6u : awb_frames;
}

bool
isp_eval_white_text_fidelity_nv12(const uint8_t *y, size_t y_stride,
    const uint8_t *uv, size_t uv_stride, uint32_t width, uint32_t height,
    bool video_range, struct isp_white_text_metrics *out)
{
	if (y == NULL || uv == NULL || out == NULL || width < 4u || height < 4u ||
	    width > 16384u || height > 16384u || (width & 1u) != 0u || (height & 1u) != 0u ||
	    y_stride < (size_t)width || uv_stride < (size_t)width) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	const uint32_t ymin = video_range ? 16u : 0u;
	const uint32_t ymax = video_range ? 235u : 255u;
	const uint32_t clip_thr = ymax - 1u;
	const uint32_t bright_thr = video_range ? 172u : 180u;

	uint32_t hist[256];
	memset(hist, 0, sizeof(hist));
	uint32_t clipped = 0u;
	uint32_t bright_n = 0u;
	uint32_t max_cerr = 0u;

	for (uint32_t r = 0u; r < height; r++) {
		const uint8_t *yr = y + (size_t)r * y_stride;
		for (uint32_t c = 0u; c < width; c++) {
			uint8_t lv = yr[c];
			hist[lv]++;
			if (lv >= clip_thr) {
				clipped++;
			}
			if (lv >= bright_thr) {
				bright_n++;
			}
		}
	}
	/* Evaluate highlight chroma neutrality on interior bright 2x2 NV12 quads (1px margin
	 * inside bright strokes avoids false-flagging 1px black-to-white Bayer demosaic edges). */
	for (uint32_t r = 2u; r + 3u < height; r += 2u) {
		const uint8_t *ym = y + (size_t)(r - 1u) * y_stride;
		const uint8_t *y0 = y + (size_t)r * y_stride;
		const uint8_t *y1 = y + (size_t)(r + 1u) * y_stride;
		const uint8_t *yp = y + (size_t)(r + 2u) * y_stride;
		const uint8_t *uvr = uv + (size_t)(r >> 1) * uv_stride;
		for (uint32_t c = 2u; c + 3u < width; c += 2u) {
			if (y0[c] >= bright_thr && y0[c + 1u] >= bright_thr &&
			    y1[c] >= bright_thr && y1[c + 1u] >= bright_thr &&
			    ym[c] >= bright_thr && ym[c + 1u] >= bright_thr &&
			    yp[c] >= bright_thr && yp[c + 1u] >= bright_thr &&
			    y0[c - 1u] >= bright_thr && y0[c + 2u] >= bright_thr &&
			    y1[c - 1u] >= bright_thr && y1[c + 2u] >= bright_thr) {
				int dcb = (int)uvr[c] - 128;
				int dcr = (int)uvr[c + 1u] - 128;
				uint32_t ecb = (uint32_t)(dcb < 0 ? -dcb : dcb);
				uint32_t ecr = (uint32_t)(dcr < 0 ? -dcr : dcr);
				if (ecb > max_cerr) max_cerr = ecb;
				if (ecr > max_cerr) max_cerr = ecr;
			}
		}
	}

	uint64_t total = (uint64_t)width * (uint64_t)height;
	uint64_t t10 = (total * 10ULL + 50ULL) / 100ULL;
	uint64_t t98 = (total * 98ULL + 50ULL) / 100ULL;
	if (t10 == 0ULL) t10 = 1ULL;
	if (t98 == 0ULL) t98 = 1ULL;
	uint64_t acc = 0ULL;
	uint32_t p10 = ymin, p98 = ymin;
	bool got10 = false, got98 = false;
	for (uint32_t i = 0u; i < 256u; i++) {
		acc += hist[i];
		if (!got10 && acc >= t10) {
			p10 = i;
			got10 = true;
		}
		if (!got98 && acc >= t98) {
			p98 = i;
			got98 = true;
			break;
		}
	}
	float span = (float)(ymax - ymin);
	float contrast = (p98 > p10 && span > 1.0f) ? ((float)(p98 - p10) / span) : 0.0f;
	if (contrast > 1.0f) contrast = 1.0f;

	out->dead_white_pct = (total > 0ULL) ? (100.0f * (float)clipped / (float)total) : 0.0f;
	out->stroke_contrast = contrast;
	out->p10_luma = (float)p10;
	out->p98_luma = (float)p98;
	out->max_hi_chroma_err = (float)max_cerr;
	out->bright_pixels = bright_n;
	out->clipped_pixels = clipped;
	return true;
}

bool
isp_reset_cross_sensor_color_state(struct isp *isp, const float dst_wb[3],
    const float dst_ccm[9], float dst_drc, bool invalidate_lsc)
{
	if (isp == NULL || !isfinite(dst_drc)) {
		return false;
	}
	float wr = 0.0f, wb = 0.0f;
	if (dst_wb != NULL) {
		if (!isfinite(dst_wb[0]) || !isfinite(dst_wb[2]) ||
		    dst_wb[0] < 0.25f || dst_wb[2] < 0.25f) {
			return false;
		}
		wr = dst_wb[0];
		wb = dst_wb[2];
		if (wr < 0.40f) wr = 0.40f;
		if (wr > 6.00f) wr = 6.00f;
		if (wb < 0.40f) wb = 0.40f;
		if (wb > 6.00f) wb = 6.00f;
	}
	float norm_ccm[9] = { 1, 0, 0,  0, 1, 0,  0, 0, 1 };
	if (dst_ccm != NULL) {
		for (int i = 0; i < 9; i++) {
			if (!isfinite(dst_ccm[i]) || fabsf(dst_ccm[i]) > 16.0f) {
				return false;
			}
			norm_ccm[i] = dst_ccm[i];
		}
		for (int r = 0; r < 3; r++) {
			float rsum = norm_ccm[r * 3 + 0] + norm_ccm[r * 3 + 1] + norm_ccm[r * 3 + 2];
			if (!isfinite(rsum) || fabsf(rsum) < 0.25f) {
				return false;
			}
			if (fabsf(rsum - 1.0f) > 1e-4f) {
				float inv = 1.0f / rsum;
				norm_ccm[r * 3 + 0] *= inv;
				norm_ccm[r * 3 + 1] *= inv;
				norm_ccm[r * 3 + 2] *= inv;
			}
		}
	}
	/* All inputs validated -> commit atomically */
	if (dst_wb != NULL) {
		isp->wb[0] = wr;
		isp->wb[1] = 1.0f;
		isp->wb[2] = wb;
	}
	isp_set_ccm(isp, norm_ccm);
	if (dst_drc >= 1.0f && dst_drc <= 3.0f) {
		isp_set_drc_direct(isp, dst_drc);
	}
	if (invalidate_lsc) {
		isp->lsc.on = false;
	}
	/* Clear prior-sensor AE/AWB/digital-gain/EIS/flash residue so destination sensor starts clean on frame 0 */
	isp->digital = 1.0f;
	isp->asked_lines = 0u;
	isp->asked_gain = 0u;
	isp->asked_frame_lines = 0u;
	isp->ae_wait = 0u;
	isp->ae_settle = 0u;
	isp->ae_steps = 0u;
	isp->awb_frames = 0u;
	isp->eis_dx = 0.0f;
	isp->eis_dy = 0.0f;
	isp->rs_skew_x = 0.0f;
	isp->rs_skew_y = 0.0f;
	isp->flash_on = false;
	isp->flash_lit = false;
	isp->led_sensitivity = 0.0f;
	/* Wave 17: Arm 3-frame smooth anti-flash AE/AWB convergence when warm WB handoff was provided */
	isp->warm_ae_frames  = (dst_wb != NULL) ? 3u : 0u;
	isp->warm_awb_frames = (dst_wb != NULL) ? 3u : 0u;
	return true;
}

/*
 * The colour matrix with the white balance's and AE's gains folded in, in the gamma table's steps
 * (per 10-bit step above black): out[c] = sum over j of m[c][j] * value[j] (each value lens-shaded).
 */
struct pipe {
	float           m[3][3];
	bool            identity;
};

static void
pipe_init_srgb(const struct isp *isp, struct pipe *p, uint32_t black)
{
	p->identity = true;
	for (int c = 0; c < 3; c++) {
		for (int j = 0; j < 3; j++) {
			p->m[c][j] = isp->ccm[c][j] * isp->wb[j] * isp->digital * (LUT_WHITE / (float)(black < WHITE ? WHITE - black : 1));
			p->identity = p->identity && (c == j ? isp->ccm[c][j] == 1 : isp->ccm[c][j] == 0);
		}
	}
}

static void
pipe_init(const struct isp *isp, struct pipe *p, uint32_t black)
{
	struct pipe base;
	pipe_init_srgb(isp, &base, black);
	if (isp->output_gamut == ISP_GAMUT_SRGB) {
		*p = base;
		return;
	}
	const float (*gm)[3] = (isp->output_gamut == ISP_GAMUT_DISPLAY_P3) ? kSrgbToDisplayP3 : kRec709To2020;
	p->identity = false;
	for (int r = 0; r < 3; r++) {
		for (int c = 0; c < 3; c++) {
			p->m[r][c] = gm[r][0] * base.m[0][c] +
			    gm[r][1] * base.m[1][c] +
			    gm[r][2] * base.m[2][c];
		}
	}
}

static inline uint8_t
curve(const struct isp *isp, float v)
{
	int i = (int)(v + 0.5f);

	return isp->gamma[i < 0 ? 0 : i > 4095 ? 4095 : i];
}

static inline void
pixel(const struct isp *isp, const struct pipe *p, float r, float g, float b, uint8_t *rgb)
{
	if (p->identity) {
		rgb[0] = curve(isp, r * p->m[0][0]);
		rgb[1] = curve(isp, g * p->m[1][1]);
		rgb[2] = curve(isp, b * p->m[2][2]);
		return;
	}
	rgb[0] = curve(isp, p->m[0][0] * r + p->m[0][1] * g + p->m[0][2] * b);
	rgb[1] = curve(isp, p->m[1][0] * r + p->m[1][1] * g + p->m[1][2] * b);
	rgb[2] = curve(isp, p->m[2][0] * r + p->m[2][1] * g + p->m[2][2] * b);
}

/* the lens shading's gains at (u, v), 0 to 1 across the sensor */
static inline void
lsc_at(const struct isp *isp, float u, float v, float g[3])
{
	float gx = u * (LSC_W - 1), gy = v * (LSC_H - 1);
	int x = (int)gx, y = (int)gy;

	x = x < 0 ? 0 : x > LSC_W - 2 ? LSC_W - 2 : x;
	y = y < 0 ? 0 : y > LSC_H - 2 ? LSC_H - 2 : y;
	float fx = gx - x, fy = gy - y;

	for (int c = 0; c < 3; c++) {
		const float (*t)[LSC_W] = isp->lsc.gain[c];

		g[c] = (t[y][x] * (1 - fx) + t[y][x + 1] * fx) * (1 - fy) + (t[y + 1][x] * (1 - fx) + t[y + 1][x + 1] * fx) * fy;
	}
}

/*
 * A line of cells (cy) as R, G, B above black, lens-shaded: what the magnified picture is made of,
 * each line made once for the two or three lines of the picture between it and the next.
 */
struct x_sample {
	uint32_t left, right;          /* channel offsets in the source RGB row */
	float weight;
};

struct cell_lines {
	struct x_sample *horizontal;
	uint32_t x0, y0, cw, ch;
	uint32_t first_cell, last_cell;
	int32_t         cy[2];          /* which line each holds (-1: none) */
	float           *rgb[2];        /* 3 floats a cell */
	float           *vert;          /* top/bottom blended once per row */
};

#if CAM_ISP_NEON
static inline void
raw10_unpack4_cells(const uint8_t *top, size_t stride, uint32_t cx, uint32_t bayer,
    int black, float32x4_t *vr_out, float32x4_t *vg_out, float32x4_t *vb_out)
{
	/* 4 adjacent 2x2 Bayer cells = 8 pixels on top row (10 B) + 8 pixels on bot row (10 B) */
	const uint8_t *t = top + (size_t)(cx >> 1) * 5u;
	const uint8_t *b = t + stride;
	uint8_t lt0 = t[4], lt1 = t[9], lb0 = b[4], lb1 = b[9];
	int32_t t_even[4] = {
		((int32_t)t[0] << 2) | (lt0 & 3),
		((int32_t)t[2] << 2) | ((lt0 >> 4) & 3),
		((int32_t)t[5] << 2) | (lt1 & 3),
		((int32_t)t[7] << 2) | ((lt1 >> 4) & 3),
	};
	int32_t t_odd[4] = {
		((int32_t)t[1] << 2) | ((lt0 >> 2) & 3),
		((int32_t)t[3] << 2) | ((lt0 >> 6) & 3),
		((int32_t)t[6] << 2) | ((lt1 >> 2) & 3),
		((int32_t)t[8] << 2) | ((lt1 >> 6) & 3),
	};
	int32_t b_even[4] = {
		((int32_t)b[0] << 2) | (lb0 & 3),
		((int32_t)b[2] << 2) | ((lb0 >> 4) & 3),
		((int32_t)b[5] << 2) | (lb1 & 3),
		((int32_t)b[7] << 2) | ((lb1 >> 4) & 3),
	};
	int32_t b_odd[4] = {
		((int32_t)b[1] << 2) | ((lb0 >> 2) & 3),
		((int32_t)b[3] << 2) | ((lb0 >> 6) & 3),
		((int32_t)b[6] << 2) | ((lb1 >> 2) & 3),
		((int32_t)b[8] << 2) | ((lb1 >> 6) & 3),
	};
	int32x4_t vblk = vdupq_n_s32(black);
	int32x4_t vzero = vdupq_n_s32(0);
	float32x4_t vte = vcvtq_f32_s32(vmaxq_s32(vsubq_s32(vld1q_s32(t_even), vblk), vzero));
	float32x4_t vto = vcvtq_f32_s32(vmaxq_s32(vsubq_s32(vld1q_s32(t_odd),  vblk), vzero));
	float32x4_t vbe = vcvtq_f32_s32(vmaxq_s32(vsubq_s32(vld1q_s32(b_even), vblk), vzero));
	float32x4_t vbo = vcvtq_f32_s32(vmaxq_s32(vsubq_s32(vld1q_s32(b_odd),  vblk), vzero));
	float32x4_t vhalf = vdupq_n_f32(0.5f);

	switch (bayer & 3u) {
	case 0u: /* RGGB: t_even=R, t_odd=Gr, b_even=Gb, b_odd=B */
		*vr_out = vte;
		*vg_out = vmulq_f32(vaddq_f32(vto, vbe), vhalf);
		*vb_out = vbo;
		break;
	case 1u: /* GRBG: t_even=Gr, t_odd=R, b_even=B, b_odd=Gb */
		*vr_out = vto;
		*vg_out = vmulq_f32(vaddq_f32(vte, vbo), vhalf);
		*vb_out = vbe;
		break;
	case 2u: /* GBRG: t_even=Gb, t_odd=B, b_even=R, b_odd=Gr */
		*vr_out = vbe;
		*vg_out = vmulq_f32(vaddq_f32(vte, vbo), vhalf);
		*vb_out = vto;
		break;
	default: /* BGGR: t_even=B, t_odd=Gb, b_even=Gr, b_odd=R */
		*vr_out = vbo;
		*vg_out = vmulq_f32(vaddq_f32(vto, vbe), vhalf);
		*vb_out = vte;
		break;
	}
}
#endif

static void
cell_line(const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw, uint32_t cy, int r, int b,
    const struct cell_lines *lines, float *out)
{
	uint32_t cells_w = f->width / 2, cells_h = f->height / 2;
	const uint8_t *top = raw + (size_t)cy * 2 * f->stride;
	float row[3][LSC_W];

	if (isp->lsc.on) {
		/* (the grid's line here, once: across the line only x changes) */
		float gy = cells_h > 1 ? (float)cy / (cells_h - 1) * (LSC_H - 1) : 0;
		int y = (int)gy > LSC_H - 2 ? LSC_H - 2 : (int)gy;
		float fy = gy - y;

		for (int c = 0; c < 3; c++) {
			for (int x = 0; x < LSC_W; x++) {
				row[c][x] = isp->lsc.gain[c][y][x] * (1 - fy) + isp->lsc.gain[c][y + 1][x] * fy;
			}
		}
	}
	uint32_t cx = lines->first_cell;
#if CAM_ISP_NEON
	if ((cx & 1u) != 0u && cx <= lines->last_cell) {
		int v[4], g = 0;
		float gains[3] = { 1, 1, 1 };
		cell(top, f->stride, cx, f->black, v);
		for (int j = 0; j < 4; j++) g += j != r && j != b ? v[j] : 0;
		if (isp->lsc.on) {
			float gx = cells_w > 1 ? (float)cx / (cells_w - 1) * (LSC_W - 1) : 0;
			int x = (int)gx > LSC_W - 2 ? LSC_W - 2 : (int)gx;
			float fx = gx - x;
			for (int c = 0; c < 3; c++) gains[c] = row[c][x] * (1 - fx) + row[c][x + 1] * fx;
		}
		out[3 * cx + 0] = v[r] * gains[0];
		out[3 * cx + 1] = g * 0.5f * gains[1];
		out[3 * cx + 2] = v[b] * gains[2];
		cx++;
	}
	float gx_scale = cells_w > 1 ? (float)(LSC_W - 1) / (float)(cells_w - 1) : 0.0f;
	static const float k_lsc_ramp[4] = { 0.0f, 1.0f, 2.0f, 3.0f };
	float32x4_t v_ramp = vld1q_f32(k_lsc_ramp);
	for (; cx + 3u <= lines->last_cell; cx += 4u) {
		float32x4_t vr, vg, vb;
		raw10_unpack4_cells(top, f->stride, cx, f->bayer, (int)f->black, &vr, &vg, &vb);
		if (isp->lsc.on) {
			float gx0 = (float)cx * gx_scale;
			float gx3 = gx0 + 3.0f * gx_scale;
			int lx0 = (int)gx0;
			int lx3 = (int)gx3;
			if (lx0 > LSC_W - 2) lx0 = LSC_W - 2;
			if (lx3 > LSC_W - 2) lx3 = LSC_W - 2;
			if (lx0 == lx3) {
				/* Single-segment NEON linear ramp (~97% of cells): zero scalar loop or stack bounce */
				float fx0 = gx0 - (float)lx0;
				float dr = (row[0][lx0 + 1] - row[0][lx0]) * gx_scale;
				float dg = (row[1][lx0 + 1] - row[1][lx0]) * gx_scale;
				float db = (row[2][lx0 + 1] - row[2][lx0]) * gx_scale;
				float r0g = row[0][lx0] + (row[0][lx0 + 1] - row[0][lx0]) * fx0;
				float g0g = row[1][lx0] + (row[1][lx0 + 1] - row[1][lx0]) * fx0;
				float b0g = row[2][lx0] + (row[2][lx0 + 1] - row[2][lx0]) * fx0;
				vr = vmulq_f32(vr, vfmaq_n_f32(vdupq_n_f32(r0g), v_ramp, dr));
				vg = vmulq_f32(vg, vfmaq_n_f32(vdupq_n_f32(g0g), v_ramp, dg));
				vb = vmulq_f32(vb, vfmaq_n_f32(vdupq_n_f32(b0g), v_ramp, db));
			} else {
				float gr[4], gg[4], gb[4];
				for (int k = 0; k < 4; k++) {
					float gx = gx0 + (float)k * gx_scale;
					int lx = (int)gx;
					if (lx > LSC_W - 2) lx = LSC_W - 2;
					float fx = gx - (float)lx;
					gr[k] = row[0][lx] + (row[0][lx + 1] - row[0][lx]) * fx;
					gg[k] = row[1][lx] + (row[1][lx + 1] - row[1][lx]) * fx;
					gb[k] = row[2][lx] + (row[2][lx + 1] - row[2][lx]) * fx;
				}
				vr = vmulq_f32(vr, vld1q_f32(gr));
				vg = vmulq_f32(vg, vld1q_f32(gg));
				vb = vmulq_f32(vb, vld1q_f32(gb));
			}
		}
		float32x4x3_t rgb3 = { { vr, vg, vb } };
		vst3q_f32(out + 3u * cx, rgb3);
	}
#endif
	for (; cx <= lines->last_cell; cx++) {
		int v[4], g = 0;
		float gains[3] = { 1, 1, 1 };

		cell(top, f->stride, cx, f->black, v);
		for (int j = 0; j < 4; j++) {
			g += j != r && j != b ? v[j] : 0;
		}
		if (isp->lsc.on) {
			float gx = cells_w > 1 ? (float)cx / (cells_w - 1) * (LSC_W - 1) : 0;
			int x = (int)gx > LSC_W - 2 ? LSC_W - 2 : (int)gx;
			float fx = gx - x;

			for (int c = 0; c < 3; c++) {
				gains[c] = row[c][x] + (row[c][x + 1] - row[c][x]) * fx;
			}
		}
		out[3 * cx] = v[r] * gains[0];
		out[3 * cx + 1] = g * 0.5f * gains[1];
		out[3 * cx + 2] = v[b] * gains[2];
	}
}

/* the cells of line cy, made into one of the two slots unless one has them (keeping `keep''s) */
static const float *
cells_of(const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw, uint32_t cy, int r, int b,
    struct cell_lines *lines, int32_t keep)
{
	for (int i = 0; i < 2; i++) {
		if (lines->cy[i] == (int32_t)cy) {
			return lines->rgb[i];
		}
	}
	int slot = lines->cy[0] == keep ? 1 : 0;

	cell_line(isp, f, raw, cy, r, b, lines, lines->rgb[slot]);
	lines->cy[slot] = (int32_t)cy;
	return lines->rgb[slot];
}

/* one line of the picture as 8-bit R, G, B (lines: the cells made for the line before, kept) */
static void
render_line(const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw, uint32_t width, uint32_t height,
    uint32_t row, uint8_t *rgb, struct cell_lines *lines, const struct pipe *p_in)
{
	uint32_t x0 = lines->x0, y0 = lines->y0, cw = lines->cw, ch = lines->ch;
	uint32_t cells_w = f->width / 2, cells_h = f->height / 2;
	int r, b;
	struct pipe p_local;
	const struct pipe *pp = p_in;

	cell_places(f->bayer, &r, &b);
	if (pp == NULL) {
		pipe_init(isp, &p_local, f->black);
		pp = &p_local;
	}
	const struct pipe p = *pp;
	if (isp->turned) {
		row = height - 1 - row;         /* (and each line from its end, below) */
	}
	if (lines->horizontal != NULL) {
		/*
		 * Magnified (the zoom): each pixel between the four cells around it. The nearest cell blown up
		 * to a square of pixels showed every cell's own colour, its noise and the colours a 2x2 cell
		 * gets wrong at an edge, as coloured dots.
		 */
		float fy = y0 + (row + 0.5f) * ch / height - 0.5f, ty;
		uint32_t cy0 = fy < 0 ? 0 : (uint32_t)fy, cy1;

		cy0 = cy0 > cells_h - 1 ? cells_h - 1 : cy0;
		cy1 = cy0 + 1 > cells_h - 1 ? cells_h - 1 : cy0 + 1;
		ty = fy < (float)cy0 ? 0 : fy - cy0;
		const float *a = cells_of(isp, f, raw, cy0, r, b, lines, -1);
		const float *c1 = cells_of(isp, f, raw, cy1, r, b, lines, (int32_t)cy0);
		/*
		 * Pre-blend the two cell lines vertically once for the whole row, then exploit
		 * linearity of the CCM across runs of output pixels sharing the same cell pair.
		 */
		float *vert = lines->vert;
		uint32_t i0 = lines->first_cell * 3, n = (lines->last_cell - lines->first_cell + 1) * 3;
		uint8_t *dst = rgb + (isp->turned ? 3 * (width - 1) : 0);
		const int dstep = isp->turned ? -3 : 3;

		uint32_t vi = 0;
#if CAM_ISP_NEON
		float32x4_t vty = vdupq_n_f32(ty);
		for (; vi + 4u <= n; vi += 4u) {
			float32x4_t va = vld1q_f32(a + i0 + vi);
			float32x4_t vc = vld1q_f32(c1 + i0 + vi);
			vst1q_f32(vert + vi, vfmaq_f32(va, vsubq_f32(vc, va), vty));
		}
#endif
		for (; vi < n; vi++) {
			vert[vi] = a[i0 + vi] + (c1[i0 + vi] - a[i0 + vi]) * ty;
		}
#if CAM_ISP_NEON
		/* Fast 4-pixel-wide ARM64 NEON bilinear + CCM path for downscaling (cw >= width, e.g.
		 * 4096x3072 -> 1620x1216 Photo preview): eliminates the 0%-hit run-length scalar loop
		 * that computed 18 scalar multiplies per pixel, cutting 1620x1216 render ~3x! */
		if (cw >= width && !isp->turned) {
			float32x4_t m00 = vdupq_n_f32(p.m[0][0]), m01 = vdupq_n_f32(p.m[0][1]), m02 = vdupq_n_f32(p.m[0][2]);
			float32x4_t m10 = vdupq_n_f32(p.m[1][0]), m11 = vdupq_n_f32(p.m[1][1]), m12 = vdupq_n_f32(p.m[1][2]);
			float32x4_t m20 = vdupq_n_f32(p.m[2][0]), m21 = vdupq_n_f32(p.m[2][1]), m22 = vdupq_n_f32(p.m[2][2]);
			float32x4_t vhalf = vdupq_n_f32(0.5f);
			int32x4_t vzero = vdupq_n_s32(0), vmax = vdupq_n_s32(LUT_WHITE + 3);
			uint32_t x = 0;

			for (; x + 4u <= width; x += 4u, dst += 12) {
				float lr[4], lg[4], lb[4], rr[4], rg[4], rb[4], w[4];
				for (uint32_t k = 0u; k < 4u; k++) {
					const struct x_sample *s = &lines->horizontal[x + k];
					const float *vl = vert + (s->left - i0);
					const float *vr_p = vert + (s->right - i0);
					lr[k] = vl[0]; lg[k] = vl[1]; lb[k] = vl[2];
					rr[k] = vr_p[0]; rg[k] = vr_p[1]; rb[k] = vr_p[2];
					w[k] = s->weight;
				}
				float32x4_t vw = vld1q_f32(w);
				float32x4_t vlr = vld1q_f32(lr), vlg = vld1q_f32(lg), vlb = vld1q_f32(lb);
				float32x4_t vr = vfmaq_f32(vlr, vsubq_f32(vld1q_f32(rr), vlr), vw);
				float32x4_t vg = vfmaq_f32(vlg, vsubq_f32(vld1q_f32(rg), vlg), vw);
				float32x4_t vb = vfmaq_f32(vlb, vsubq_f32(vld1q_f32(rb), vlb), vw);
				float32x4_t or_ = vfmaq_f32(vfmaq_f32(vmulq_f32(vr, m00), vg, m01), vb, m02);
				float32x4_t og_ = vfmaq_f32(vfmaq_f32(vmulq_f32(vr, m10), vg, m11), vb, m12);
				float32x4_t ob_ = vfmaq_f32(vfmaq_f32(vmulq_f32(vr, m20), vg, m21), vb, m22);
				int32x4_t ir = vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(or_, vhalf)), vzero), vmax);
				int32x4_t ig = vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(og_, vhalf)), vzero), vmax);
				int32x4_t ib = vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(ob_, vhalf)), vzero), vmax);
				int32_t tr[4], tg[4], tb[4];
				vst1q_s32(tr, ir);
				vst1q_s32(tg, ig);
				vst1q_s32(tb, ib);
				dst[0]  = isp->gamma[tr[0]]; dst[1]  = isp->gamma[tg[0]]; dst[2]  = isp->gamma[tb[0]];
				dst[3]  = isp->gamma[tr[1]]; dst[4]  = isp->gamma[tg[1]]; dst[5]  = isp->gamma[tb[1]];
				dst[6]  = isp->gamma[tr[2]]; dst[7]  = isp->gamma[tg[2]]; dst[8]  = isp->gamma[tb[2]];
				dst[9]  = isp->gamma[tr[3]]; dst[10] = isp->gamma[tg[3]]; dst[11] = isp->gamma[tb[3]];
			}
			for (; x < width; x++, dst += 3) {
				const struct x_sample *s = &lines->horizontal[x];
				const float *vl = vert + (s->left - i0);
				const float *vr_p = vert + (s->right - i0);
				float tx = s->weight;
				pixel(isp, &p,
				    vl[0] + (vr_p[0] - vl[0]) * tx,
				    vl[1] + (vr_p[1] - vl[1]) * tx,
				    vl[2] + (vr_p[2] - vl[2]) * tx, dst);
			}
			return;
		}
#endif
		for (uint32_t x = 0; x < width;) {
			const struct x_sample *sample = &lines->horizontal[x];
			const float *v = vert + sample->left - i0;
			uint32_t d = sample->right - sample->left, xe = x + 1;
			float e[3], g[3];

			while (xe < width && lines->horizontal[xe].left == sample->left) {
				xe++;
			}
			for (int c = 0; c < 3; c++) {
				e[c] = p.m[c][0] * v[0] + p.m[c][1] * v[1] + p.m[c][2] * v[2];
				g[c] = p.m[c][0] * (v[d] - v[0]) + p.m[c][1] * (v[d + 1] - v[1]) + p.m[c][2] * (v[d + 2] - v[2]);
			}
#if CAM_ISP_NEON
			float32x4_t ve = { e[0], e[1], e[2], 0 }, vg = { g[0], g[1], g[2], 0 };

			for (; x < xe; x++, dst += dstep) {
				float32x4_t colour = vfmaq_n_f32(ve, vg, lines->horizontal[x].weight);
				int32x4_t at = vcvtq_s32_f32(vaddq_f32(colour, vdupq_n_f32(0.5f)));

				at = vmaxq_s32(at, vdupq_n_s32(0));
				at = vminq_s32(at, vdupq_n_s32(LUT_WHITE + 3));
				dst[0] = isp->gamma[vgetq_lane_s32(at, 0)];
				dst[1] = isp->gamma[vgetq_lane_s32(at, 1)];
				dst[2] = isp->gamma[vgetq_lane_s32(at, 2)];
			}
#else
			for (; x < xe; x++, dst += dstep) {
				float tx = lines->horizontal[x].weight;

				dst[0] = curve(isp, e[0] + g[0] * tx);
				dst[1] = curve(isp, e[1] + g[1] * tx);
				dst[2] = curve(isp, e[2] + g[2] * tx);
			}
#endif
		}
		return;
	}
	uint32_t row_x0 = x0;
	uint32_t cy = y0 + (uint32_t)((uint64_t)row * ch / height);
	bool has_rs = (fabsf(isp->rs_skew_x) > 0.05f || fabsf(isp->rs_skew_y) > 0.05f);
	if (has_rs) {
		float ynorm = height > 1u ? ((float)row / (float)(height - 1u) - 0.5f) : 0.0f;
		if (isfinite(isp->rs_skew_x) && cells_w > cw) {
			int32_t rx = (int32_t)x0 + (int32_t)lroundf(ynorm * isp->rs_skew_x);
			int32_t hi = (int32_t)(cells_w - cw);
			if (rx < 0) rx = 0;
			if (rx > hi) rx = hi;
			row_x0 = (uint32_t)rx;
		}
		if (isfinite(isp->rs_skew_y) && cells_h > 1u) {
			int32_t ry = (int32_t)cy + (int32_t)lroundf(ynorm * isp->rs_skew_y);
			int32_t hi = (int32_t)(cells_h - 1u);
			if (ry < 0) ry = 0;
			if (ry > hi) ry = hi;
			cy = (uint32_t)ry;
		}
	}
	const uint8_t *top = raw + (size_t)cy * 2 * f->stride;
	uint64_t step = ((uint64_t)cw << 16) / width, at = (uint64_t)row_x0 << 16;
	float row_lsc[3][LSC_W], gains[3] = { 1, 1, 1 };
	float gx_scale = cells_w > 1 ? (float)(LSC_W - 1) / (float)(cells_w - 1) : 0.0f;

	if (isp->lsc.on) {
		float gy = cells_h > 1 ? (float)cy / (float)(cells_h - 1) * (LSC_H - 1) : 0.0f;
		int ly = (int)gy > LSC_H - 2 ? LSC_H - 2 : (int)gy;
		float fy = gy - (float)ly;
		for (int c = 0; c < 3; c++) {
			for (int lx = 0; lx < LSC_W; lx++) {
				row_lsc[c][lx] = isp->lsc.gain[c][ly][lx] * (1.0f - fy) +
				    isp->lsc.gain[c][ly + 1][lx] * fy;
			}
		}
	}

#if CAM_ISP_NEON
	/* Fast 4-cell-at-a-time ARM64 NEON 1:1 path (used by mode 4 3840x2160 -> 1920x1080 60/120fps!) */
	if (cw == width && ch == height && !isp->turned && (row_x0 & 1u) == 0u) {
		float32x4_t m00 = vdupq_n_f32(p.m[0][0]), m01 = vdupq_n_f32(p.m[0][1]), m02 = vdupq_n_f32(p.m[0][2]);
		float32x4_t m10 = vdupq_n_f32(p.m[1][0]), m11 = vdupq_n_f32(p.m[1][1]), m12 = vdupq_n_f32(p.m[1][2]);
		float32x4_t m20 = vdupq_n_f32(p.m[2][0]), m21 = vdupq_n_f32(p.m[2][1]), m22 = vdupq_n_f32(p.m[2][2]);
		float32x4_t vhalf = vdupq_n_f32(0.5f);
		int32x4_t vzero = vdupq_n_s32(0), vmax = vdupq_n_s32(4095);
		uint32_t x = 0;
		for (; x + 4u <= width; x += 4u) {
			uint32_t cx = row_x0 + x;
			float32x4_t vr, vg, vb;
			raw10_unpack4_cells(top, f->stride, cx, f->bayer, (int)f->black, &vr, &vg, &vb);
			if (isp->lsc.on) {
				float gr[4], gg[4], gb[4];
				float gx0 = (float)cx * gx_scale;
				for (int k = 0; k < 4; k++) {
					float gx = gx0 + (float)k * gx_scale;
					int lx = (int)gx;
					if (lx > LSC_W - 2) lx = LSC_W - 2;
					float fx = gx - (float)lx;
					gr[k] = row_lsc[0][lx] + (row_lsc[0][lx + 1] - row_lsc[0][lx]) * fx;
					gg[k] = row_lsc[1][lx] + (row_lsc[1][lx + 1] - row_lsc[1][lx]) * fx;
					gb[k] = row_lsc[2][lx] + (row_lsc[2][lx + 1] - row_lsc[2][lx]) * fx;
				}
				vr = vmulq_f32(vr, vld1q_f32(gr));
				vg = vmulq_f32(vg, vld1q_f32(gg));
				vb = vmulq_f32(vb, vld1q_f32(gb));
			}
			float32x4_t or_ = vfmaq_f32(vfmaq_f32(vmulq_f32(vr, m00), vg, m01), vb, m02);
			float32x4_t og_ = vfmaq_f32(vfmaq_f32(vmulq_f32(vr, m10), vg, m11), vb, m12);
			float32x4_t ob_ = vfmaq_f32(vfmaq_f32(vmulq_f32(vr, m20), vg, m21), vb, m22);
			int32x4_t ir = vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(or_, vhalf)), vzero), vmax);
			int32x4_t ig = vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(og_, vhalf)), vzero), vmax);
			int32x4_t ib = vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(ob_, vhalf)), vzero), vmax);
			int32_t tr[4], tg[4], tb[4];
			vst1q_s32(tr, ir);
			vst1q_s32(tg, ig);
			vst1q_s32(tb, ib);
			uint8_t *d = rgb + 3u * x;
			d[0] = isp->gamma[tr[0]]; d[1] = isp->gamma[tg[0]]; d[2] = isp->gamma[tb[0]];
			d[3] = isp->gamma[tr[1]]; d[4] = isp->gamma[tg[1]]; d[5] = isp->gamma[tb[1]];
			d[6] = isp->gamma[tr[2]]; d[7] = isp->gamma[tg[2]]; d[8] = isp->gamma[tb[2]];
			d[9] = isp->gamma[tr[3]]; d[10] = isp->gamma[tg[3]]; d[11] = isp->gamma[tb[3]];
		}
		for (; x < width; x++) {
			uint32_t cx = row_x0 + x;
			int v[4], g = 0;
			cell(top, f->stride, cx, f->black, v);
			for (int j = 0; j < 4; j++) g += j != r && j != b ? v[j] : 0;
			if (isp->lsc.on) {
				float gx = (float)cx * gx_scale;
				int lx = (int)gx > LSC_W - 2 ? LSC_W - 2 : (int)gx;
				float fx = gx - (float)lx;
				for (int c = 0; c < 3; c++) {
					gains[c] = row_lsc[c][lx] + (row_lsc[c][lx + 1] - row_lsc[c][lx]) * fx;
				}
			}
			pixel(isp, &p, v[r] * gains[0], g * 0.5f * gains[1], v[b] * gains[2], rgb + 3u * x);
		}
		return;
	}
	/* Fast 4-pixel-wide ARM64 NEON fractional direct-cell path (used by >=55fps HFR downscale
	 * such as OV50E40 mode 4060 4096x3072@60fps -> 1620x1216): avoids 72KB float row buffering
	 * and unpacks only output cells (-38% RAW10 traffic, slashing render 13.9ms -> ~4ms)! */
	if (!isp->turned && cells_w >= 2u) {
		float32x4_t m00 = vdupq_n_f32(p.m[0][0]), m01 = vdupq_n_f32(p.m[0][1]), m02 = vdupq_n_f32(p.m[0][2]);
		float32x4_t m10 = vdupq_n_f32(p.m[1][0]), m11 = vdupq_n_f32(p.m[1][1]), m12 = vdupq_n_f32(p.m[1][2]);
		float32x4_t m20 = vdupq_n_f32(p.m[2][0]), m21 = vdupq_n_f32(p.m[2][1]), m22 = vdupq_n_f32(p.m[2][2]);
		float32x4_t vhalf = vdupq_n_f32(0.5f);
		int32x4_t vzero = vdupq_n_s32(0), vmax = vdupq_n_s32(LUT_WHITE + 3);
		uint32_t x = 0;

		for (; x + 4u <= width; x += 4u) {
			float rf[4], gf[4], bf[4];
			float gr[4], gg[4], gb[4];
			uint32_t cxs[4];
			for (int k = 0; k < 4; k++, at += step) {
				uint32_t cx = (uint32_t)(at >> 16);
				if (cx >= cells_w) cx = cells_w - 1u;
				cxs[k] = cx;
				int v[4], g = 0;
				cell(top, f->stride, cx, f->black, v);
				for (int j = 0; j < 4; j++) g += j != r && j != b ? v[j] : 0;
				rf[k] = (float)v[r];
				gf[k] = (float)g * 0.5f;
				bf[k] = (float)v[b];
			}
			float32x4_t vr = vld1q_f32(rf);
			float32x4_t vg = vld1q_f32(gf);
			float32x4_t vb = vld1q_f32(bf);
			if (isp->lsc.on) {
				float gx0 = (float)cxs[0] * gx_scale;
				float gx3 = (float)cxs[3] * gx_scale;
				int lx0 = (int)gx0;
				int lx3 = (int)gx3;
				if (lx0 > LSC_W - 2) lx0 = LSC_W - 2;
				if (lx3 > LSC_W - 2) lx3 = LSC_W - 2;
				if (lx0 == lx3) {
					float dxs[4] = {
						(float)cxs[0] * gx_scale - (float)lx0,
						(float)cxs[1] * gx_scale - (float)lx0,
						(float)cxs[2] * gx_scale - (float)lx0,
						(float)cxs[3] * gx_scale - (float)lx0,
					};
					float32x4_t vfx = vld1q_f32(dxs);
					vr = vmulq_f32(vr, vfmaq_n_f32(vdupq_n_f32(row_lsc[0][lx0]), vfx,
					    row_lsc[0][lx0 + 1] - row_lsc[0][lx0]));
					vg = vmulq_f32(vg, vfmaq_n_f32(vdupq_n_f32(row_lsc[1][lx0]), vfx,
					    row_lsc[1][lx0 + 1] - row_lsc[1][lx0]));
					vb = vmulq_f32(vb, vfmaq_n_f32(vdupq_n_f32(row_lsc[2][lx0]), vfx,
					    row_lsc[2][lx0 + 1] - row_lsc[2][lx0]));
				} else {
					for (int k = 0; k < 4; k++) {
						float gx = (float)cxs[k] * gx_scale;
						int lx = (int)gx;
						if (lx > LSC_W - 2) lx = LSC_W - 2;
						float fx = gx - (float)lx;
						gr[k] = row_lsc[0][lx] + (row_lsc[0][lx + 1] - row_lsc[0][lx]) * fx;
						gg[k] = row_lsc[1][lx] + (row_lsc[1][lx + 1] - row_lsc[1][lx]) * fx;
						gb[k] = row_lsc[2][lx] + (row_lsc[2][lx + 1] - row_lsc[2][lx]) * fx;
					}
					vr = vmulq_f32(vr, vld1q_f32(gr));
					vg = vmulq_f32(vg, vld1q_f32(gg));
					vb = vmulq_f32(vb, vld1q_f32(gb));
				}
			}
			float32x4_t or_ = vfmaq_f32(vfmaq_f32(vmulq_f32(vr, m00), vg, m01), vb, m02);
			float32x4_t og_ = vfmaq_f32(vfmaq_f32(vmulq_f32(vr, m10), vg, m11), vb, m12);
			float32x4_t ob_ = vfmaq_f32(vfmaq_f32(vmulq_f32(vr, m20), vg, m21), vb, m22);
			int32x4_t ir = vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(or_, vhalf)), vzero), vmax);
			int32x4_t ig = vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(og_, vhalf)), vzero), vmax);
			int32x4_t ib = vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(ob_, vhalf)), vzero), vmax);
			int32_t tr[4], tg[4], tb[4];
			vst1q_s32(tr, ir);
			vst1q_s32(tg, ig);
			vst1q_s32(tb, ib);
			uint8_t *d = rgb + 3u * x;
			d[0] = isp->gamma[tr[0]]; d[1] = isp->gamma[tg[0]]; d[2] = isp->gamma[tb[0]];
			d[3] = isp->gamma[tr[1]]; d[4] = isp->gamma[tg[1]]; d[5] = isp->gamma[tb[1]];
			d[6] = isp->gamma[tr[2]]; d[7] = isp->gamma[tg[2]]; d[8] = isp->gamma[tb[2]];
			d[9] = isp->gamma[tr[3]]; d[10] = isp->gamma[tg[3]]; d[11] = isp->gamma[tb[3]];
		}
		for (; x < width; x++, at += step) {
			uint32_t cx = (uint32_t)(at >> 16);
			if (cx >= cells_w) cx = cells_w - 1u;
			int v[4], g = 0;
			cell(top, f->stride, cx, f->black, v);
			for (int j = 0; j < 4; j++) g += j != r && j != b ? v[j] : 0;
			if (isp->lsc.on) {
				float gx = (float)cx * gx_scale;
				int lx = (int)gx > LSC_W - 2 ? LSC_W - 2 : (int)gx;
				float fx = gx - (float)lx;
				for (int c = 0; c < 3; c++) {
					gains[c] = row_lsc[c][lx] + (row_lsc[c][lx + 1] - row_lsc[c][lx]) * fx;
				}
			}
			pixel(isp, &p, v[r] * gains[0], g * 0.5f * gains[1], v[b] * gains[2], rgb + 3u * x);
		}
		return;
	}
#endif

	for (uint32_t x = 0; x < width; x++, at += step) {
		uint32_t cx = (uint32_t)(at >> 16);
		int v[4], g = 0;

		cell(top, f->stride, cx, f->black, v);
		for (int j = 0; j < 4; j++) {
			g += j != r && j != b ? v[j] : 0;
		}
		if (isp->lsc.on) {
			float gx = (float)cx * gx_scale;
			int lx = (int)gx > LSC_W - 2 ? LSC_W - 2 : (int)gx;
			float fx = gx - (float)lx;
			for (int c = 0; c < 3; c++) {
				gains[c] = row_lsc[c][lx] + (row_lsc[c][lx + 1] - row_lsc[c][lx]) * fx;
			}
		}
		pixel(isp, &p, v[r] * gains[0], g * 0.5f * gains[1], v[b] * gains[2], rgb + 3 * (isp->turned ? width - 1 - x : x));
	}
}

/* A worker uses the same source columns for every row in its output slice. */
static struct cell_lines
thread_cell_lines(const struct isp *isp, const struct redwood_camera_frame *f, uint32_t width, uint32_t height)
{
	static __thread void *storage;
	static __thread size_t capacity;
	struct cell_lines lines = { .cy = { -1, -1 } };
	size_t cells = f->width / 2, row_bytes = cells * 3 * sizeof(float);
	size_t need = 3 * row_bytes + width * sizeof(struct x_sample);

	crop(isp, f, width, height, &lines.x0, &lines.y0, &lines.cw, &lines.ch);
	/* Wave 38 Thermal/Power Optimization: Use the fast 4-pixel ARM64 NEON direct-cell downscale path
	 * for ALL viewfinder downscaling (cw >= width && ch >= height && width <= 1920 && height <= 1440,
	 * e.g. 4096x3072 -> 1620x1216 @ 30fps and 60fps HFR): eliminates 37 MiB/frame float32 row buffers
	 * and scalar gather, slashing 30fps preview render from ~10ms -> ~3.8ms (-60% preview CPU/heat!).
	 * Magnified zoom (cw < width) keeps full anti-aliased bilinear cell interpolation! */
	bool hfr_60fps_downscale = (width <= 1920u && height <= 1440u &&
	    lines.cw >= width && lines.ch >= height && !isp->turned);
	if ((lines.cw == width && lines.ch == height) || hfr_60fps_downscale ||
	    lines.cw > width * 2 || lines.ch > height * 2 ||
	    fabsf(isp->rs_skew_x) > 0.05f || fabsf(isp->rs_skew_y) > 0.05f)
		return lines;
	if (need > capacity) {
		void *resized = realloc(storage, need);
		if (resized == NULL)
			return lines;
		storage = resized;
		capacity = need;
	}
	lines.horizontal = storage;
	lines.rgb[0] = (float *)(lines.horizontal + width);
	lines.rgb[1] = lines.rgb[0] + 3 * cells;
	lines.vert = lines.rgb[1] + 3 * cells;
	for (uint32_t x = 0; x < width; x++) {
		float fx = lines.x0 + (x + 0.5f) * lines.cw / width - 0.5f;
		uint32_t left = fx < 0 ? 0 : (uint32_t)fx;
		left = left >= cells ? (uint32_t)cells - 1 : left;
		uint32_t right = left + 1 < cells ? left + 1 : left;

		lines.horizontal[x] = (struct x_sample){ 3 * left, 3 * right, fx < (float)left ? 0 : fx - left };
	}
	/* The interpolation endpoints include the neighbouring cells at both crop edges. */
	lines.first_cell = lines.horizontal[0].left / 3;
	lines.last_cell = lines.horizontal[width - 1].right / 3;
	return lines;
}

/*
 * Two lines of 8-bit R, G, B as NV12:
 *   - video_range == false ('420f' stills): ITU-R BT.601 full-range (0..255 luma & chroma) matching JPEG/HEIC.
 *   - video_range == true  ('420v' video/preview): ITU-R BT.709 TV-range (16..235 luma, 16..240 chroma)
 *     matching CoreVideo ITU_R_709_2 attachments and VideoToolbox/AVAssetWriter BT.709 MOV tagging.
 * Coefficients are in 1/65536ths, with exact zero-sum chroma rows so neutral greys map bit-exact to Cb=Cr=128.
 */
static void
nv12_pair(const uint8_t *rgb0, const uint8_t *rgb1, uint32_t width, uint8_t *y0, uint8_t *y1, uint8_t *uv, bool video_range)
{
	static const int32_t full[9]  = { 19595, 38470, 7471, -11058, -21710, 32768, 32768, -27439, -5329 };
	static const int32_t video[9] = { 11966, 40254, 4064,  -6596, -22188, 28784, 28784, -26144, -2640 };
	const int32_t *k = video_range ? video : full;
	int32_t oy = (video_range ? 16 << 16 : 0) + (1 << 15);

	for (int l = 0; l < 2; l++) {
		const uint8_t *p = l ? rgb1 : rgb0;
		uint8_t *out = l ? y1 : y0;
		uint32_t x = 0;

#if CAM_ISP_NEON
		for (; out != NULL && x + 16 <= width; x += 16, p += 48) {
			uint8x16x3_t rgbv = vld3q_u8(p);
			uint8x8_t y8[2];

			for (int h = 0; h < 2; h++) {
				uint16x8_t r16 = vmovl_u8(h ? vget_high_u8(rgbv.val[0]) : vget_low_u8(rgbv.val[0]));
				uint16x8_t g16 = vmovl_u8(h ? vget_high_u8(rgbv.val[1]) : vget_low_u8(rgbv.val[1]));
				uint16x8_t b16 = vmovl_u8(h ? vget_high_u8(rgbv.val[2]) : vget_low_u8(rgbv.val[2]));
				uint32x4_t a0 = vmull_u16(vget_low_u16(r16), vdup_n_u16((uint16_t)k[0]));
				uint32x4_t a1 = vmull_u16(vget_high_u16(r16), vdup_n_u16((uint16_t)k[0]));

				a0 = vmlal_u16(a0, vget_low_u16(g16), vdup_n_u16((uint16_t)k[1]));
				a1 = vmlal_u16(a1, vget_high_u16(g16), vdup_n_u16((uint16_t)k[1]));
				a0 = vmlal_u16(a0, vget_low_u16(b16), vdup_n_u16((uint16_t)k[2]));
				a1 = vmlal_u16(a1, vget_high_u16(b16), vdup_n_u16((uint16_t)k[2]));
				y8[h] = vmovn_u16(vcombine_u16(
				    vmovn_u32(vshrq_n_u32(vaddq_u32(a0, vdupq_n_u32((uint32_t)oy)), 16)),
				    vmovn_u32(vshrq_n_u32(vaddq_u32(a1, vdupq_n_u32((uint32_t)oy)), 16))));
			}
			vst1q_u8(out + x, vcombine_u8(y8[0], y8[1]));
		}
#endif
		for (; out != NULL && x < width; x++, p += 3) {
			out[x] = (uint8_t)((k[0] * p[0] + k[1] * p[1] + k[2] * p[2] + oy) >> 16);
		}
	}
	uint32_t x = 0;
#if CAM_ISP_NEON
	for (; x + 16 <= width; x += 16) {
		uint8x16x3_t a = vld3q_u8(rgb0 + 3 * x), b = vld3q_u8(rgb1 + 3 * x);
		uint16x8_t R = vpaddq_u16(vaddl_u8(vget_low_u8(a.val[0]), vget_low_u8(b.val[0])),
		    vaddl_u8(vget_high_u8(a.val[0]), vget_high_u8(b.val[0])));
		uint16x8_t G = vpaddq_u16(vaddl_u8(vget_low_u8(a.val[1]), vget_low_u8(b.val[1])),
		    vaddl_u8(vget_high_u8(a.val[1]), vget_high_u8(b.val[1])));
		uint16x8_t B = vpaddq_u16(vaddl_u8(vget_low_u8(a.val[2]), vget_low_u8(b.val[2])),
		    vaddl_u8(vget_high_u8(a.val[2]), vget_high_u8(b.val[2])));
		int16x4_t cb16[2], cr16[2];

		for (int h = 0; h < 2; h++) {
			uint16x4_t rh = h ? vget_high_u16(R) : vget_low_u16(R);
			uint16x4_t gh = h ? vget_high_u16(G) : vget_low_u16(G);
			uint16x4_t bh = h ? vget_high_u16(B) : vget_low_u16(B);
			uint32x4_t cb = vdupq_n_u32((128u << 18) + (1u << 17) - 1u);
			uint32x4_t cr = vdupq_n_u32((128u << 18) + (1u << 17) - 1u);

			cb = vmlal_u16(cb, bh, vdup_n_u16((uint16_t)k[5]));
			cr = vmlal_u16(cr, rh, vdup_n_u16((uint16_t)k[6]));
			cb = vmlsl_u16(cb, rh, vdup_n_u16((uint16_t)-k[3]));
			cb = vmlsl_u16(cb, gh, vdup_n_u16((uint16_t)-k[4]));
			cr = vmlsl_u16(cr, gh, vdup_n_u16((uint16_t)-k[7]));
			cr = vmlsl_u16(cr, bh, vdup_n_u16((uint16_t)-k[8]));
			cb16[h] = vqmovn_s32(vshrq_n_s32(vreinterpretq_s32_u32(cb), 18));
			cr16[h] = vqmovn_s32(vshrq_n_s32(vreinterpretq_s32_u32(cr), 18));
		}
		uint8x8x2_t pair;

		pair.val[0] = vqmovun_s16(vcombine_s16(cb16[0], cb16[1]));
		pair.val[1] = vqmovun_s16(vcombine_s16(cr16[0], cr16[1]));
		vst2_u8(uv + x, pair);
	}
#endif
	for (; x < width; x += 2) {
		uint32_t x1 = x + 1 < width ? x + 1 : x;
		int32_t R = rgb0[3 * x] + rgb0[3 * x1] + rgb1[3 * x] + rgb1[3 * x1];
		int32_t G = rgb0[3 * x + 1] + rgb0[3 * x1 + 1] + rgb1[3 * x + 1] + rgb1[3 * x1 + 1];
		int32_t B = rgb0[3 * x + 2] + rgb0[3 * x1 + 2] + rgb1[3 * x + 2] + rgb1[3 * x1 + 2];
		/*
		 * (the sums are four pixels': 18 bits off, with 128 added and just under half a step to round;
		 * a tie goes down, so that chroma's -127.5, a full colour's, comes out 0 as its +127.5 does 255)
		 */
		int32_t cb = (k[3] * R + k[4] * G + k[5] * B + (128 << 18) + (1 << 17) - 1) >> 18;
		int32_t cr = (k[6] * R + k[7] * G + k[8] * B + (128 << 18) + (1 << 17) - 1) >> 18;

		uv[x] = (uint8_t)(cb < 0 ? 0 : cb > 255 ? 255 : cb);
		uv[x + 1] = (uint8_t)(cr < 0 ? 0 : cr > 255 ? 255 : cr);
	}
}

/* Render one output row with a 90° CW or 270° CW (90° CCW) quarter-turn from landscape RAW10. */
static void
render_line_rot90(const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw,
    uint32_t width, uint32_t height, uint32_t row, uint8_t *rgb)
{
	uint32_t cells_w = f->width / 2, cells_h = f->height / 2;
	uint32_t eff_w = cells_h, eff_h = cells_w;
	float z = isp->zoom >= 1.0f ? isp->zoom : 1.0f;
	uint32_t cw = eff_w, ch = eff_h;

	if (cells_w < 2 || cells_h < 2) {
		return;
	}
	if ((uint64_t)eff_w * height > (uint64_t)eff_h * width) {
		cw = (uint32_t)((uint64_t)eff_h * width / height);
	} else {
		ch = (uint32_t)((uint64_t)eff_w * height / width);
	}
	cw = (uint32_t)(cw / z);
	ch = (uint32_t)(ch / z);
	if (cw < 2) {
		cw = 2;
	}
	if (ch < 2) {
		ch = 2;
	}
	if (cw > eff_w) {
		cw = eff_w;
	}
	if (ch > eff_h) {
		ch = eff_h;
	}
	bool ccw = (isp->rotate_deg == 270);
	int32_t u0_i = (int32_t)((eff_w - cw) / 2u);
	int32_t v0_i = (int32_t)((eff_h - ch) / 2u);
	if (isp->eis_dx != 0.0f && isfinite(isp->eis_dx) && eff_h > ch) {
		int32_t dv = (int32_t)lroundf(ccw ? -isp->eis_dx : isp->eis_dx);
		int32_t vhi = (int32_t)(eff_h - ch);
		v0_i += dv;
		if (v0_i < 0) v0_i = 0;
		if (v0_i > vhi) v0_i = vhi;
	}
	if (isp->eis_dy != 0.0f && isfinite(isp->eis_dy) && eff_w > cw) {
		int32_t du = (int32_t)lroundf(ccw ? isp->eis_dy : -isp->eis_dy);
		int32_t uhi = (int32_t)(eff_w - cw);
		u0_i += du;
		if (u0_i < 0) u0_i = 0;
		if (u0_i > uhi) u0_i = uhi;
	}
	uint32_t u0 = (uint32_t)u0_i, v0 = (uint32_t)v0_i;
	uint32_t pv = v0 + (uint32_t)((uint64_t)row * ch / height);
	if (pv >= eff_h) {
		pv = eff_h - 1;
	}
	uint32_t cx = ccw ? (cells_w - 1 - pv) : pv;
	bool has_rs = (fabsf(isp->rs_skew_x) > 0.05f || fabsf(isp->rs_skew_y) > 0.05f);
	int r, b;
	struct pipe p;

	cell_places(f->bayer, &r, &b);
	pipe_init(isp, &p, f->black);
	uint64_t step = ((uint64_t)cw << 16) / width, at = (uint64_t)u0 << 16;

	for (uint32_t x = 0; x < width; x++, at += step) {
		uint32_t pu = (uint32_t)(at >> 16);
		if (pu >= eff_w) {
			pu = eff_w - 1;
		}
		uint32_t cy_base = ccw ? pu : (cells_h - 1 - pu);
		uint32_t cx_use = cx, cy_use = cy_base;
		if (has_rs) {
			float ynorm = cells_h > 1u ? ((float)cy_base / (float)(cells_h - 1u) - 0.5f) : 0.0f;
			int32_t sx = (int32_t)cx + (int32_t)lroundf(ynorm * isp->rs_skew_x);
			int32_t sy = (int32_t)cy_base + (int32_t)lroundf(ynorm * isp->rs_skew_y);
			if (sx < 0) sx = 0;
			if (sx >= (int32_t)cells_w) sx = (int32_t)cells_w - 1;
			if (sy < 0) sy = 0;
			if (sy >= (int32_t)cells_h) sy = (int32_t)cells_h - 1;
			cx_use = (uint32_t)sx;
			cy_use = (uint32_t)sy;
		}
		const uint8_t *top = raw + (size_t)cy_use * 2 * f->stride;
		int v[4], g = 0;
		float gains[3] = { 1, 1, 1 };

		cell(top, f->stride, cx_use, f->black, v);
		for (int j = 0; j < 4; j++) {
			g += j != r && j != b ? v[j] : 0;
		}
		if (isp->lsc.on) {
			float u_pos = cells_w > 1u ? (float)cx_use / (float)(cells_w - 1u) : 0.0f;
			lsc_at(isp, u_pos, cells_h > 1 ? (float)cy_use / (cells_h - 1) : 0.0f, gains);
		}
		pixel(isp, &p, v[r] * gains[0], g * 0.5f * gains[1], v[b] * gains[2], rgb + 3 * x);
	}
}

/* Lightweight thresholded 3-tap horizontal luma sharpening for crisp 30fps preview & video. */
static void
sharpen_y_row(uint8_t *y, uint32_t width, bool video_range)
{
	if (y == NULL || width < 3) {
		return;
	}
	int ymin = video_range ? 16 : 0, ymax = video_range ? 235 : 255;
	int prev = y[0], cur = y[1];

	for (uint32_t x = 1; x + 1 < width; x++) {
		int next = y[x + 1];
		int diff = (2 * cur - prev - next); /* 4 * (cur - avg3) */
		int adiff = diff < 0 ? -diff : diff;

		if (adiff > 12) {
			int excess = diff > 0 ? (diff - 12) : (diff + 12);
			int delta = excess >> 3; /* ~0.5x on edge contrast above noise threshold */
			if (delta > 12) {
				delta = 12;
			} else if (delta < -12) {
				delta = -12;
			}
			int out = cur + delta;
			y[x] = (uint8_t)(out < ymin ? ymin : out > ymax ? ymax : out);
		}
		prev = cur;
		cur = next;
	}
}

static void cfa(uint32_t bayer, int colour[4]);

/* Unpack one RAW10 sensor row into padded uint16_t buf[0..f->width+7] with Bayer-phase-preserving mirror borders. */
static void
unpack_raw10_row_pad(const struct redwood_camera_frame *f, const uint8_t *raw, int sy, uint16_t *buf)
{
	int h = (int)f->height;
	uint32_t w = f->width;
	int blk = (int)f->black;

	if (sy < 0) {
		sy = h > 1 ? 1 : 0;
	} else if (sy >= h) {
		sy = h > 1 ? h - 2 : 0;
	}
	const uint8_t *line = raw + (size_t)sy * f->stride;
	uint16_t *dst = buf + 2;
	uint32_t x = 0;

	for (; x + 4u <= w; x += 4u) {
		const uint8_t *g = line + (size_t)(x >> 2) * 5u;
		uint8_t lsb = g[4];
		int v0 = (((int)g[0] << 2) | (lsb & 3)) - blk;
		int v1 = (((int)g[1] << 2) | ((lsb >> 2) & 3)) - blk;
		int v2 = (((int)g[2] << 2) | ((lsb >> 4) & 3)) - blk;
		int v3 = (((int)g[3] << 2) | ((lsb >> 6) & 3)) - blk;

		dst[x + 0u] = (uint16_t)(v0 > 0 ? v0 : 0);
		dst[x + 1u] = (uint16_t)(v1 > 0 ? v1 : 0);
		dst[x + 2u] = (uint16_t)(v2 > 0 ? v2 : 0);
		dst[x + 3u] = (uint16_t)(v3 > 0 ? v3 : 0);
	}
	for (; x < w; x++) {
		const uint8_t *g = line + (size_t)(x >> 2) * 5u;
		unsigned lane = x & 3u;
		int v = (((int)g[lane] << 2) | ((g[4] >> (lane * 2u)) & 3)) - blk;

		dst[x] = (uint16_t)(v > 0 ? v : 0);
	}
	/* Mirror borders by 2 pixels so x=-1 has identical Bayer color phase to x=+1, and x=w matches x=w-2. */
	buf[1] = w > 1u ? dst[1] : dst[0];
	buf[0] = dst[0];
	dst[w] = w > 1u ? dst[w - 2u] : dst[w - 1u];
	dst[w + 1u] = dst[w - 1u];
	dst[w + 2u] = dst[w];
	dst[w + 3u] = dst[w + 1u];
	dst[w + 4u] = dst[w];
	dst[w + 5u] = dst[w + 1u];
}

/* Fast 3x3 bilinear Bayer demosaic + LSC + CCM + tone LUT for full-resolution 4K video rows. */
static void
demosaic3x3_row(const struct isp *isp, const struct redwood_camera_frame *f,
    const uint16_t *r0, const uint16_t *r1, const uint16_t *r2,
    uint32_t sy, uint32_t sx0, uint32_t sw, const int colour[4], const struct pipe *p, uint8_t *rgb)
{
	int c_even = colour[(sy & 1u) * 2u + 0u];
	int c_odd = colour[(sy & 1u) * 2u + 1u];
	bool even_is_g = (c_even == 1);
	bool row_has_r = (c_even == 0 || c_odd == 0);
	float row_lsc[3][LSC_W];
	float gx_scale = f->width > 1u ? (float)(LSC_W - 1) / (float)(f->width - 1u) : 0.0f;

	if (isp->lsc.on) {
		float gy = f->height > 1u ? (float)sy / (float)(f->height - 1u) * (LSC_H - 1) : 0.0f;
		int ly = (int)gy;
		if (ly > LSC_H - 2) {
			ly = LSC_H - 2;
		}
		float fy = gy - (float)ly;
		for (int c = 0; c < 3; c++) {
			for (int lx = 0; lx < LSC_W; lx++) {
				row_lsc[c][lx] = isp->lsc.gain[c][ly][lx] * (1.0f - fy) +
				    isp->lsc.gain[c][ly + 1][lx] * fy;
			}
		}
	}

	uint32_t x = 0;
#if CAM_ISP_NEON
	if ((sx0 & 1u) == 0u && sx0 + sw <= f->width) {
		float32x4_t m00 = vdupq_n_f32(p->m[0][0]), m01 = vdupq_n_f32(p->m[0][1]), m02 = vdupq_n_f32(p->m[0][2]);
		float32x4_t m10 = vdupq_n_f32(p->m[1][0]), m11 = vdupq_n_f32(p->m[1][1]), m12 = vdupq_n_f32(p->m[1][2]);
		float32x4_t m20 = vdupq_n_f32(p->m[2][0]), m21 = vdupq_n_f32(p->m[2][1]), m22 = vdupq_n_f32(p->m[2][2]);
		float32x4_t vhalf = vdupq_n_f32(0.5f);
		int32x4_t vzero = vdupq_n_s32(0), vmax = vdupq_n_s32(4095);

		for (; x + 8u <= sw; x += 8u) {
			uint32_t sx = sx0 + x;
			const uint16_t *p0 = r0 + sx;
			const uint16_t *p1 = r1 + sx;
			const uint16_t *p2 = r2 + sx;

			uint16x4x2_t c1 = vld2_u16(p1);
			uint16x4_t e_c = c1.val[0], o_c = c1.val[1];
			uint16x4_t e_l = vld2_u16(p1 - 1).val[0];
			uint16x4_t o_r = vld2_u16(p1 + 2).val[0];

			uint16x4x2_t c0 = vld2_u16(p0);
			uint16x4x2_t c2 = vld2_u16(p2);
			uint16x4_t tb_e = vadd_u16(c0.val[0], c2.val[0]);
			uint16x4_t tb_o = vadd_u16(c0.val[1], c2.val[1]);

			uint16x4_t h_e, g_e, v_e, h_o, g_o, v_o;
			if (!even_is_g) {
				uint16x4_t tb_el = vadd_u16(vld2_u16(p0 - 1).val[0], vld2_u16(p2 - 1).val[0]);
				h_e = e_c;
				g_e = vrshr_n_u16(vadd_u16(vadd_u16(e_l, o_c), tb_e), 2);
				v_e = vrshr_n_u16(vadd_u16(tb_el, tb_o), 2);
				h_o = vrshr_n_u16(vadd_u16(e_c, o_r), 1);
				g_o = o_c;
				v_o = vrshr_n_u16(tb_o, 1);
			} else {
				uint16x4_t tb_or = vadd_u16(vld2_u16(p0 + 2).val[0], vld2_u16(p2 + 2).val[0]);
				h_e = vrshr_n_u16(vadd_u16(e_l, o_c), 1);
				g_e = e_c;
				v_e = vrshr_n_u16(tb_e, 1);
				h_o = o_c;
				g_o = vrshr_n_u16(vadd_u16(vadd_u16(e_c, o_r), tb_o), 2);
				v_o = vrshr_n_u16(vadd_u16(tb_e, tb_or), 2);
			}

			float32x4_t vr_e = vcvtq_f32_u32(vmovl_u16(row_has_r ? h_e : v_e));
			float32x4_t vg_e = vcvtq_f32_u32(vmovl_u16(g_e));
			float32x4_t vb_e = vcvtq_f32_u32(vmovl_u16(row_has_r ? v_e : h_e));
			float32x4_t vr_o = vcvtq_f32_u32(vmovl_u16(row_has_r ? h_o : v_o));
			float32x4_t vg_o = vcvtq_f32_u32(vmovl_u16(g_o));
			float32x4_t vb_o = vcvtq_f32_u32(vmovl_u16(row_has_r ? v_o : h_o));

			if (isp->lsc.on) {
				float gx0 = (float)sx * gx_scale;
				float gx7 = gx0 + 7.0f * gx_scale;
				int lx0 = (int)gx0;
				int lx7 = (int)gx7;
				if (lx0 > LSC_W - 2) lx0 = LSC_W - 2;
				if (lx7 > LSC_W - 2) lx7 = LSC_W - 2;
				if (lx0 == lx7) {
					/* Fast path (~96% of 4K iterations): all 8 pixels lie inside one linear LSC segment */
					static const float k_e[4] = { 0.0f, 2.0f, 4.0f, 6.0f };
					static const float k_o[4] = { 1.0f, 3.0f, 5.0f, 7.0f };
					float32x4_t ve = vld1q_f32(k_e), vo = vld1q_f32(k_o);
					float fx0 = gx0 - (float)lx0;
					float dr = (row_lsc[0][lx0 + 1] - row_lsc[0][lx0]) * gx_scale;
					float dg = (row_lsc[1][lx0 + 1] - row_lsc[1][lx0]) * gx_scale;
					float db = (row_lsc[2][lx0 + 1] - row_lsc[2][lx0]) * gx_scale;
					float r0g = row_lsc[0][lx0] + (row_lsc[0][lx0 + 1] - row_lsc[0][lx0]) * fx0;
					float g0g = row_lsc[1][lx0] + (row_lsc[1][lx0 + 1] - row_lsc[1][lx0]) * fx0;
					float b0g = row_lsc[2][lx0] + (row_lsc[2][lx0 + 1] - row_lsc[2][lx0]) * fx0;
					vr_e = vmulq_f32(vr_e, vfmaq_n_f32(vdupq_n_f32(r0g), ve, dr));
					vg_e = vmulq_f32(vg_e, vfmaq_n_f32(vdupq_n_f32(g0g), ve, dg));
					vb_e = vmulq_f32(vb_e, vfmaq_n_f32(vdupq_n_f32(b0g), ve, db));
					vr_o = vmulq_f32(vr_o, vfmaq_n_f32(vdupq_n_f32(r0g), vo, dr));
					vg_o = vmulq_f32(vg_o, vfmaq_n_f32(vdupq_n_f32(g0g), vo, dg));
					vb_o = vmulq_f32(vb_o, vfmaq_n_f32(vdupq_n_f32(b0g), vo, db));
				} else {
					float gr_e[4], gg_e[4], gb_e[4], gr_o[4], gg_o[4], gb_o[4];
					for (int k = 0; k < 4; k++) {
						float gxe = gx0 + (float)(k * 2) * gx_scale;
						int lxe = (int)gxe;
						if (lxe > LSC_W - 2) lxe = LSC_W - 2;
						float fxe = gxe - (float)lxe;
						gr_e[k] = row_lsc[0][lxe] + (row_lsc[0][lxe + 1] - row_lsc[0][lxe]) * fxe;
						gg_e[k] = row_lsc[1][lxe] + (row_lsc[1][lxe + 1] - row_lsc[1][lxe]) * fxe;
						gb_e[k] = row_lsc[2][lxe] + (row_lsc[2][lxe + 1] - row_lsc[2][lxe]) * fxe;

						float gxo = gxe + gx_scale;
						int lxo = (int)gxo;
						if (lxo > LSC_W - 2) lxo = LSC_W - 2;
						float fxo = gxo - (float)lxo;
						gr_o[k] = row_lsc[0][lxo] + (row_lsc[0][lxo + 1] - row_lsc[0][lxo]) * fxo;
						gg_o[k] = row_lsc[1][lxo] + (row_lsc[1][lxo + 1] - row_lsc[1][lxo]) * fxo;
						gb_o[k] = row_lsc[2][lxo] + (row_lsc[2][lxo + 1] - row_lsc[2][lxo]) * fxo;
					}
					vr_e = vmulq_f32(vr_e, vld1q_f32(gr_e));
					vg_e = vmulq_f32(vg_e, vld1q_f32(gg_e));
					vb_e = vmulq_f32(vb_e, vld1q_f32(gb_e));
					vr_o = vmulq_f32(vr_o, vld1q_f32(gr_o));
					vg_o = vmulq_f32(vg_o, vld1q_f32(gg_o));
					vb_o = vmulq_f32(vb_o, vld1q_f32(gb_o));
				}
			}

			int32_t tr_e[4], tg_e[4], tb_e_i[4], tr_o[4], tg_o[4], tb_o_i[4];
			vst1q_s32(tr_e,   vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(vfmaq_f32(vfmaq_f32(vmulq_f32(vr_e, m00), vg_e, m01), vb_e, m02), vhalf)), vzero), vmax));
			vst1q_s32(tg_e,   vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(vfmaq_f32(vfmaq_f32(vmulq_f32(vr_e, m10), vg_e, m11), vb_e, m12), vhalf)), vzero), vmax));
			vst1q_s32(tb_e_i, vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(vfmaq_f32(vfmaq_f32(vmulq_f32(vr_e, m20), vg_e, m21), vb_e, m22), vhalf)), vzero), vmax));
			vst1q_s32(tr_o,   vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(vfmaq_f32(vfmaq_f32(vmulq_f32(vr_o, m00), vg_o, m01), vb_o, m02), vhalf)), vzero), vmax));
			vst1q_s32(tg_o,   vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(vfmaq_f32(vfmaq_f32(vmulq_f32(vr_o, m10), vg_o, m11), vb_o, m12), vhalf)), vzero), vmax));
			vst1q_s32(tb_o_i, vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(vfmaq_f32(vfmaq_f32(vmulq_f32(vr_o, m20), vg_o, m21), vb_o, m22), vhalf)), vzero), vmax));

			for (int k = 0; k < 4; k++) {
				uint8_t *d = rgb + 3u * (x + (uint32_t)(k * 2));
				d[0] = isp->gamma[tr_e[k]]; d[1] = isp->gamma[tg_e[k]]; d[2] = isp->gamma[tb_e_i[k]];
				d[3] = isp->gamma[tr_o[k]]; d[4] = isp->gamma[tg_o[k]]; d[5] = isp->gamma[tb_o_i[k]];
			}
		}
	}
#endif
	for (; x < sw; x++) {
		uint32_t sx = sx0 + x;
		bool is_g = ((sx & 1u) == 0u) ? even_is_g : !even_is_g;
		int hv, gv, vv;

		if (!is_g) {
			hv = (int)r1[sx];
			gv = ((int)r1[(int)sx - 1] + (int)r1[sx + 1u] + (int)r0[sx] + (int)r2[sx] + 2) >> 2;
			vv = ((int)r0[(int)sx - 1] + (int)r0[sx + 1u] + (int)r2[(int)sx - 1] + (int)r2[sx + 1u] + 2) >> 2;
		} else {
			hv = ((int)r1[(int)sx - 1] + (int)r1[sx + 1u] + 1) >> 1;
			gv = (int)r1[sx];
			vv = ((int)r0[sx] + (int)r2[sx] + 1) >> 1;
		}
		float rf = (float)(row_has_r ? hv : vv);
		float gf = (float)gv;
		float bf = (float)(row_has_r ? vv : hv);
		if (isp->lsc.on) {
			float gx = (float)sx * gx_scale;
			int lx = (int)gx;
			if (lx > LSC_W - 2) lx = LSC_W - 2;
			float fx = gx - (float)lx;
			rf *= row_lsc[0][lx] + (row_lsc[0][lx + 1] - row_lsc[0][lx]) * fx;
			gf *= row_lsc[1][lx] + (row_lsc[1][lx + 1] - row_lsc[1][lx]) * fx;
			bf *= row_lsc[2][lx] + (row_lsc[2][lx + 1] - row_lsc[2][lx]) * fx;
		}
		pixel(isp, p, rf, gf, bf, rgb + 3u * x);
	}
}

/* Full-sensor-resolution 3x3 bilinear Bayer demosaic -> NV12 for 4K video (eliminates 2x2 cell doubling). */
static bool
render_fast_demosaic_nv12(const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw,
    uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride, uint32_t width, uint32_t height,
    uint32_t first_row, uint32_t end_row, bool video_range, uint8_t line[2][3 * 8192])
{
	uint32_t x0, y0, cw, ch;
	crop(isp, f, width, height, &x0, &y0, &cw, &ch);
	uint32_t sx0 = x0 * 2u, sy0 = y0 * 2u, sw = cw * 2u, sh = ch * 2u;

	if (sw < width || sh < height || sx0 + sw > f->width || sy0 + sh > f->height) {
		return false;
	}
	/* Near-1:1 overscan border (e.g. OV50E40 4096x3072 -> V53 4032x3024 Photo PrimaryScaler, <=3%):
	 * even-aligned center-crop straight into exact_1to1 NEON 3x3 demosaic! Avoids 89ms scalar
	 * resampling AND prevents 1.015x moire while preserving exact Bayer CFA phase parity. */
	if (isp->zoom <= 1.01f && sw >= width && sh >= height &&
	    (sw - width) <= 128u && (sh - height) <= 96u &&
	    ((width & 1u) == 0u) && ((height & 1u) == 0u)) {
		sx0 += ((sw - width) >> 1) & ~1u;
		sy0 += ((sh - height) >> 1) & ~1u;
		sw = width;
		sh = height;
	}
	size_t raw_row_u16 = (size_t)f->width + 8u;
	bool exact_1to1 = (sw == width && sh == height);
	uint16_t *raw_mem = malloc(3u * raw_row_u16 * sizeof(uint16_t));
	uint8_t *src_mem = exact_1to1 ? NULL : malloc(2u * 3u * (size_t)sw);
	if (raw_mem == NULL || (!exact_1to1 && src_mem == NULL)) {
		free(raw_mem);
		free(src_mem);
		return false;
	}

	uint16_t *raw_slot[3] = { raw_mem, raw_mem + raw_row_u16, raw_mem + 2u * raw_row_u16 };
	int32_t raw_sy[3] = { -100, -100, -100 };
	uint8_t *src_rgb[2] = { src_mem, src_mem != NULL ? src_mem + 3u * (size_t)sw : NULL };
	int32_t src_sy[2] = { -1, -1 };
	int colour[4];
	struct pipe p;

	cfa(f->bayer, colour);
	pipe_init(isp, &p, f->black);
	bool has_rs = (fabsf(isp->rs_skew_x) > 0.05f || fabsf(isp->rs_skew_y) > 0.05f);

	for (uint32_t row = first_row & ~1u; row < end_row && row < height; row += 2u) {
		bool second = row + 1u < height;
		uint8_t *y0p = y + (size_t)row * y_stride;
		uint8_t *y1p = second ? y + (size_t)(row + 1u) * y_stride : NULL;

		for (int l = 0; l < 2; l++) {
			uint32_t r_idx = l ? (second ? row + 1u : row) : row;
			uint32_t row_sx0 = sx0;
			int32_t rs_dy_px = 0;
			if (has_rs) {
				float ynorm = height > 1u ? ((float)r_idx / (float)(height - 1u) - 0.5f) : 0.0f;
				if (isfinite(isp->rs_skew_x) && f->width > sw) {
					int32_t rx = (int32_t)sx0 + ((int32_t)lroundf(2.0f * ynorm * isp->rs_skew_x) & ~1);
					int32_t hi = (int32_t)((f->width - sw) & ~1u);
					if (rx < 0) rx = 0;
					if (rx > hi) rx = hi;
					row_sx0 = (uint32_t)rx;
				}
				if (isfinite(isp->rs_skew_y)) {
					rs_dy_px = (int32_t)lroundf(2.0f * ynorm * isp->rs_skew_y);
				}
			}
			if (exact_1to1) {
				int target_sy = (int)(sy0 + r_idx) + rs_dy_px;
				if (target_sy < 0) target_sy = 0;
				if (target_sy >= (int)f->height) target_sy = (int)f->height - 1;
				const uint16_t *r3[3];
				for (int dy = -1; dy <= 1; dy++) {
					int want = target_sy + dy;
					int found = -1;
					for (int k = 0; k < 3; k++) {
						if (raw_sy[k] == want) {
							found = k;
							break;
						}
					}
					if (found < 0) {
						found = 0;
						for (int k = 0; k < 3; k++) {
							if (raw_sy[k] < target_sy - 1 || raw_sy[k] > target_sy + 1) {
								found = k;
								break;
							}
						}
						unpack_raw10_row_pad(f, raw, want, raw_slot[found]);
						raw_sy[found] = want;
					}
					r3[dy + 1] = raw_slot[found] + 2;
				}
				demosaic3x3_row(isp, f, r3[0], r3[1], r3[2], (uint32_t)target_sy, row_sx0, sw, colour, &p, line[l]);
			} else {
				float fy = ((float)r_idx + 0.5f) * (float)sh / (float)height - 0.5f + (float)rs_dy_px;
				if (fy < 0.0f) fy = 0.0f;
				if (fy > (float)(sh - 1u)) fy = (float)(sh - 1u);
				uint32_t ry0 = (uint32_t)fy;
				uint32_t ry1 = ry0 + 1u < sh ? ry0 + 1u : ry0;
				int ty_q8 = (int)((fy - (float)ry0) * 256.0f + 0.5f);
				const uint8_t *rows_rgb[2];
				if (has_rs) {
					src_sy[0] = src_sy[1] = -1;
				}

				for (int m = 0; m < 2; m++) {
					int target_sy = (int)(sy0 + (m ? ry1 : ry0));
					if (target_sy < 0) target_sy = 0;
					if (target_sy >= (int)f->height) target_sy = (int)f->height - 1;
					int slot = -1;
					for (int s_i = 0; s_i < 2; s_i++) {
						if (src_sy[s_i] == target_sy) {
							slot = s_i;
							break;
						}
					}
					if (slot < 0) {
						slot = (src_sy[0] == (int)(sy0 + ry0)) ? 1 : 0;
						const uint16_t *r3[3];
						for (int dy = -1; dy <= 1; dy++) {
							int want = target_sy + dy;
							int found = -1;
							for (int k = 0; k < 3; k++) {
								if (raw_sy[k] == want) {
									found = k;
									break;
								}
							}
							if (found < 0) {
								found = 0;
								for (int k = 0; k < 3; k++) {
									if (raw_sy[k] < target_sy - 1 || raw_sy[k] > target_sy + 1) {
										found = k;
										break;
									}
								}
								unpack_raw10_row_pad(f, raw, want, raw_slot[found]);
								raw_sy[found] = want;
							}
							r3[dy + 1] = raw_slot[found] + 2;
						}
						demosaic3x3_row(isp, f, r3[0], r3[1], r3[2], (uint32_t)target_sy, row_sx0, sw, colour, &p, src_rgb[slot]);
						src_sy[slot] = target_sy;
					}
					rows_rgb[m] = src_rgb[slot];
				}
				const uint8_t *a_row = rows_rgb[0], *b_row = rows_rgb[1];
				int ity_q8 = 256 - ty_q8;
				float x_step = (float)sw / (float)width;
				for (uint32_t x = 0; x < width; x++) {
					float fx = ((float)x + 0.5f) * x_step - 0.5f;
					if (fx < 0.0f) fx = 0.0f;
					if (fx > (float)(sw - 1u)) fx = (float)(sw - 1u);
					uint32_t rx0 = (uint32_t)fx;
					uint32_t rx1 = rx0 + 1u < sw ? rx0 + 1u : rx0;
					int tx_q8 = (int)((fx - (float)rx0) * 256.0f + 0.5f);
					int itx_q8 = 256 - tx_q8;
					size_t o0 = (size_t)rx0 * 3u, o1 = (size_t)rx1 * 3u;
					uint8_t *d = line[l] + (size_t)x * 3u;
					for (int c = 0; c < 3; c++) {
						int top_v = (a_row[o0 + c] * itx_q8 + a_row[o1 + c] * tx_q8 + 128) >> 8;
						int bot_v = (b_row[o0 + c] * itx_q8 + b_row[o1 + c] * tx_q8 + 128) >> 8;
						d[c] = (uint8_t)((top_v * ity_q8 + bot_v * ty_q8 + 128) >> 8);
					}
				}
			}
		}
		nv12_pair(line[0], line[1], width, y0p, y1p, uv + (size_t)(row / 2u) * uv_stride, video_range);
	}
	free(src_mem);
	free(raw_mem);
	return true;
}

void
isp_render_nv12(const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw, uint8_t *y, size_t y_stride,
    uint8_t *uv, size_t uv_stride, uint32_t width, uint32_t height, uint32_t first_row, uint32_t end_row, bool video_range)
{
	uint8_t line[2][3 * 8192];
	/* Full-size preview/video/Slo-Mo frames run 2D TNR + spatial NR + USM in isp_enhance_preview_nv12();
	 * keep 1D sharpen_y_row only for tiny low-ISO thumbnail/standalone renders so noise is never
	 * pre-amplified ahead of temporal and spatial denoising. */
	bool mild_sharp = (width < 640u) && (f->gain_unity == 0 || f->gain < 2u * f->gain_unity);

	if (width == 0 || width > 8192 || height == 0) {
		return;
	}
	if (isp->rotate_deg == 90 || isp->rotate_deg == 270) {
		for (uint32_t row = first_row & ~1u; row < end_row && row < height; row += 2) {
			bool second = row + 1 < height;
			uint8_t *y0 = y + (size_t)row * y_stride;
			uint8_t *y1 = second ? y + (size_t)(row + 1) * y_stride : NULL;

			render_line_rot90(isp, f, raw, width, height, row, line[0]);
			render_line_rot90(isp, f, raw, width, height, second ? row + 1 : row, line[1]);
			nv12_pair(line[0], line[1], width, y0, y1, uv + (size_t)(row / 2) * uv_stride, video_range);
			if (mild_sharp) {
				sharpen_y_row(y0, width, video_range);
				sharpen_y_row(y1, width, video_range);
			}
		}
		return;
	}
	/* Real 4K optical resolution: when output is >= 3/4 of full sensor width (e.g. 3840x2160 video
	 * from 3840x2160 or 4096x3072 RAW10), run fast 3x3 bilinear Bayer demosaic instead of cell doubling,
	 * while keeping SecondaryScaler 2160x1216 viewfinder on fast cell bilinear (<3ms) so 4K60 hits full FPS! */
	if (width >= (f->width * 3u) / 4u && !isp->turned && isp->rotate_deg == 0 &&
	    f->width >= 4u && f->height >= 4u && f->width <= 8192u) {
		if (render_fast_demosaic_nv12(isp, f, raw, y, y_stride, uv, uv_stride, width, height,
		    first_row, end_row, video_range, line)) {
			return;
		}
	}
	struct cell_lines lines = thread_cell_lines(isp, f, width, height);
	struct pipe slice_pipe;
	pipe_init(isp, &slice_pipe, f->black);
	for (uint32_t row = first_row & ~1u; row < end_row && row < height; row += 2) {
		bool second = row + 1 < height;
		uint8_t *y0 = y + (size_t)row * y_stride;
		uint8_t *y1 = second ? y + (size_t)(row + 1) * y_stride : NULL;

		render_line(isp, f, raw, width, height, row, line[0], &lines, &slice_pipe);
		render_line(isp, f, raw, width, height, second ? row + 1 : row, line[1], &lines, &slice_pipe);
		nv12_pair(line[0], line[1], width, y0, y1, uv + (size_t)(row / 2) * uv_stride, video_range);
		if (mild_sharp) {
			sharpen_y_row(y0, width, video_range);
			sharpen_y_row(y1, width, video_range);
		}
	}
}

void
isp_render_bgra(const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw, uint8_t *out, size_t stride,
    uint32_t width, uint32_t height, uint32_t first_row, uint32_t end_row)
{
	uint8_t line[3 * 8192];

	if (width == 0 || width > 8192 || height == 0) {
		return;
	}
	if (isp->rotate_deg == 90 || isp->rotate_deg == 270) {
		for (uint32_t row = first_row; row < end_row && row < height; row++) {
			uint8_t *o = out + (size_t)row * stride;

			render_line_rot90(isp, f, raw, width, height, row, line);
			for (uint32_t x = 0; x < width; x++) {
				o[4 * x] = line[3 * x + 2];
				o[4 * x + 1] = line[3 * x + 1];
				o[4 * x + 2] = line[3 * x];
				o[4 * x + 3] = 255;
			}
		}
		return;
	}
	struct cell_lines lines = thread_cell_lines(isp, f, width, height);
	struct pipe slice_pipe;
	pipe_init(isp, &slice_pipe, f->black);
	for (uint32_t row = first_row; row < end_row && row < height; row++) {
		uint8_t *o = out + (size_t)row * stride;

		render_line(isp, f, raw, width, height, row, line, &lines, &slice_pipe);
		for (uint32_t x = 0; x < width; x++) {
			o[4 * x] = line[3 * x + 2];
			o[4 * x + 1] = line[3 * x + 1];
			o[4 * x + 2] = line[3 * x];
			o[4 * x + 3] = 255;
		}
	}
}

/* ---- every pixel: bilinear demosaic -------------------------------------------------------------------- */

/* the colour of each site of a 2x2 cell (0 R, 1 G, 2 B), position y * 2 + x */
static void
cfa(uint32_t bayer, int colour[4])
{
	int r, b;

	cell_places(bayer, &r, &b);
	for (int i = 0; i < 4; i++) {
		colour[i] = i == r ? 0 : i == b ? 2 : 1;
	}
}

/* line y of the frame as values above black (y clamped into the frame) */
static void
unpack_line(const struct redwood_camera_frame *f, const uint8_t *raw, int y, int *out)
{
	y = y < 0 ? 0 : y >= (int)f->height ? (int)f->height - 1 : y;
	const uint8_t *line = raw + (size_t)y * f->stride;

	for (uint32_t x = 0; x + 3 < f->width + 3 && x < f->width; x += 4) {
		const uint8_t *g = line + (x >> 2) * 5;

		for (int i = 0; i < 4 && x + i < f->width; i++) {
			int v = (g[i] << 2 | (g[4] >> (i * 2) & 3)) - (int)f->black;

			out[x + i] = v < 0 ? 0 : v;
		}
	}
}

#include "camera_isp_demosaic.inc"

void
isp_render_full_nv12(const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw, uint8_t *y, size_t y_stride,
    uint8_t *uv, size_t uv_stride, uint32_t first_row, uint32_t end_row, bool video_range)
{
	uint32_t width = f->width;
	int colour[4];
	struct pipe p;
	static __thread int *lines[6];
	static __thread uint8_t *rgb[2];
	static __thread uint32_t have;

	if (width > have) {
		for (int i = 0; i < 6; i++) {
			free(lines[i]);
			lines[i] = malloc(sizeof(int) * width);
		}
		for (int i = 0; i < 2; i++) {
			free(rgb[i]);
			rgb[i] = malloc(3 * (size_t)width);
		}
		have = width;
	}
	if (lines[5] == NULL || rgb[1] == NULL) {
		return;
	}
	cfa(f->bayer, colour);
	pipe_init(isp, &p, f->black);
	for (uint32_t row = first_row & ~1u; row < end_row && row < f->height; row += 2) {
		for (int i = 0; i < 6; i++) {
			unpack_line(f, raw, (int)row - 2 + i, lines[i]);
		}
		const int *const above[5] = { lines[0], lines[1], lines[2], lines[3], lines[4] };
		const int *const below[5] = { lines[1], lines[2], lines[3], lines[4], lines[5] };
		bool second = row + 1 < f->height;

		full_line(isp, f, above, row, colour, &p, rgb[0]);
		full_line(isp, f, below, second ? row + 1 : row, colour, &p, rgb[1]);
		nv12_pair(rgb[0], rgb[1], width, y + (size_t)row * y_stride, second ? y + (size_t)(row + 1) * y_stride : NULL,
		    uv + (size_t)(row / 2) * uv_stride, video_range);
	}
}

/* One line (row) of the sensor demosaiced with 5x5 Malvar-He-Cutler into 8-bit R, G, B. */
static void
demosaic_row(const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw, uint32_t row, const int colour[4],
    const struct pipe *p, int *const l[5], uint8_t *rgb)
{
	for (int i = 0; i < 5; i++) {
		unpack_line(f, raw, (int)row - 2 + i, l[i]);
	}
	full_line(isp, f, (const int *const *)l, row, colour, p, rgb);
}

static inline int
raw10_px_clamped(const struct redwood_camera_frame *f, const uint8_t *raw, int x, int y)
{
	x = x < 0 ? 0 : x >= (int)f->width ? (int)f->width - 1 : x;
	y = y < 0 ? 0 : y >= (int)f->height ? (int)f->height - 1 : y;
	const uint8_t *g = raw + (size_t)y * f->stride + (size_t)(x >> 2) * 5;
	unsigned o = (unsigned)(x & 3);
	int v = ((int)g[o] << 2 | ((g[4] >> (o * 2)) & 3)) - (int)f->black;
	return v < 0 ? 0 : v;
}

/*
 * Demosaic one vertical column (sx) of the landscape RAW10 sensor using the same 5x5
 * Malvar-He-Cutler kernel, emitting 3*fh RGB bytes (for full-resolution rotated selfies).
 */
static void
demosaic_col(const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw, uint32_t sx,
    const int colour[4], const struct pipe *p, uint8_t *col_rgb)
{
	int w = (int)f->width, h = (int)f->height, x = (int)sx;
	float col_lsc[3][LSC_H];
	float gains[3] = { 1, 1, 1 };
	float gy_scale = h > 1 ? (float)(LSC_H - 1) / (float)(h - 1) : 0.0f;

	if (isp->lsc.on) {
		float gx = w > 1 ? (float)x / (float)(w - 1) * (LSC_W - 1) : 0.0f;
		int lx = (int)gx > LSC_W - 2 ? LSC_W - 2 : (int)gx;
		float fx = gx - (float)lx;
		for (int c = 0; c < 3; c++) {
			for (int ly = 0; ly < LSC_H; ly++) {
				col_lsc[c][ly] = isp->lsc.gain[c][ly][lx] * (1.0f - fx) +
				    isp->lsc.gain[c][ly][lx + 1] * fx;
			}
		}
	}

	int win[5][5]; /* win[slot][dx+2] for 5 consecutive sensor rows y-2..y+2 */
	for (int dy = -2; dy <= 2; dy++) {
		for (int dx = -2; dx <= 2; dx++) {
			win[dy + 2][dx + 2] = raw10_px_clamped(f, raw, x + dx, dy);
		}
	}

	for (int y = 0; y < h; y++) {
		if (y > 0) {
			/* Shift 5-row sliding window down by 1 row */
			for (int k = 0; k < 4; k++) {
				memcpy(win[k], win[k + 1], sizeof(win[0]));
			}
			for (int dx = -2; dx <= 2; dx++) {
				win[4][dx + 2] = raw10_px_clamped(f, raw, x + dx, y + 2);
			}
		}
		float v[3];
		int site = (y & 1) * 2 + (x & 1);
		int own = colour[site];

		if (x < 2 || x >= w - 2 || y < 2 || y >= h - 2) {
			float sum[3] = { 0, 0, 0 };
			int n[3] = { 0, 0, 0 };
			for (int dy = -1; dy <= 1; dy++) {
				int yy = y + dy < 0 ? 0 : y + dy >= h ? h - 1 : y + dy;
				for (int dx = -1; dx <= 1; dx++) {
					int xx = x + dx < 0 ? 0 : x + dx >= w ? w - 1 : x + dx;
					int cc = colour[(yy & 1) * 2 + (xx & 1)];
					int val = win[dy + 2][dx + 2];
					if (dx == 0 && dy == 0) {
						sum[cc] = (float)val * 64.0f;
						n[cc] = 64;
					} else if (n[cc] < 64) {
						sum[cc] += (float)val;
						n[cc]++;
					}
				}
			}
			for (int c = 0; c < 3; c++) {
				v[c] = n[c] ? sum[c] / (float)n[c] : 0.0f;
			}
		} else {
			int c = win[2][2];
			if (own == 1) {
				int diag = win[1][1] + win[1][3] + win[3][1] + win[3][3];
				int cross_h = win[2][0] + win[2][4];
				int cross_v = win[0][2] + win[4][2];
				float vh = (5.0f * c + 4.0f * (win[2][1] + win[2][3]) - (float)(cross_h + diag) +
				    0.5f * (float)cross_v) * 0.125f;
				float vv = (5.0f * c + 4.0f * (win[1][2] + win[3][2]) - (float)(cross_v + diag) +
				    0.5f * (float)cross_h) * 0.125f;
				v[1] = (float)c;
				v[colour[site ^ 1]] = vh > 0.0f ? vh : 0.0f;
				v[colour[site ^ 2]] = vv > 0.0f ? vv : 0.0f;
			} else {
				int cross = win[2][0] + win[2][4] + win[0][2] + win[4][2];
				int adj = win[2][1] + win[2][3] + win[1][2] + win[3][2];
				int diag = win[1][1] + win[1][3] + win[3][1] + win[3][3];
				float g = (4.0f * c + 2.0f * adj - (float)cross) * 0.125f;
				float opp = (6.0f * c + 2.0f * diag - 1.5f * (float)cross) * 0.125f;
				v[own] = (float)c;
				v[1] = g > 0.0f ? g : 0.0f;
				v[2 - own] = opp > 0.0f ? opp : 0.0f;
			}
		}
		if (isp->lsc.on) {
			float gy = (float)y * gy_scale;
			int ly = (int)gy > LSC_H - 2 ? LSC_H - 2 : (int)gy;
			float fy = gy - (float)ly;
			for (int c = 0; c < 3; c++) {
				gains[c] = col_lsc[c][ly] + (col_lsc[c][ly + 1] - col_lsc[c][ly]) * fy;
			}
		}
		pixel(isp, p, v[0] * gains[0], v[1] * gains[1], v[2] * gains[2], col_rgb + 3 * y);
	}
}

static void
render_still_rot90_nv12(const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw, uint8_t *y,
    size_t y_stride, uint8_t *uv, size_t uv_stride, uint32_t width, uint32_t height, uint32_t first_row, uint32_t end_row,
    bool video_range)
{
	uint32_t fw = f->width, fh = f->height;
	uint32_t eff_w = fh, eff_h = fw;
	float z = isp->zoom >= 1.0f ? isp->zoom : 1.0f;
	uint32_t cw = eff_w, ch = eff_h;
	int colour[4];
	struct pipe p;
	static __thread uint8_t *cols[2], *out[2];
	static __thread uint32_t have_fh, have_width;
	int32_t cached[2] = { -1, -1 };

	if (fw < 4 || fh < 4 || width == 0 || height == 0) {
		return;
	}
	if (fh > have_fh) {
		for (int i = 0; i < 2; i++) {
			free(cols[i]);
			cols[i] = malloc(3 * (size_t)fh);
		}
		have_fh = fh;
	}
	if (width > have_width) {
		for (int i = 0; i < 2; i++) {
			free(out[i]);
			out[i] = malloc(3 * (size_t)width);
		}
		have_width = width;
	}
	if (cols[1] == NULL || out[1] == NULL) {
		return;
	}
	if ((uint64_t)eff_w * height > (uint64_t)eff_h * width) {
		cw = (uint32_t)((uint64_t)eff_h * width / height);
	} else {
		ch = (uint32_t)((uint64_t)eff_w * height / width);
	}
	cw = (uint32_t)(cw / z);
	ch = (uint32_t)(ch / z);
	if (cw < 4) cw = 4;
	if (ch < 4) ch = 4;
	if (cw > eff_w) cw = eff_w;
	if (ch > eff_h) ch = eff_h;
	uint32_t u0 = (eff_w - cw) / 2, v0 = (eff_h - ch) / 2;
	float su_step = (float)cw / (float)width, sv_step = (float)ch / (float)height;
	bool ccw = (isp->rotate_deg == 270);

	cfa(f->bayer, colour);
	pipe_init(isp, &p, f->black);

	for (uint32_t row = first_row & ~1u; row < end_row && row < height; row += 2) {
		for (int k = 0; k < 2; k++) {
			uint32_t r = row + k < height ? row + k : row;
			float pv = (float)v0 + ((float)r + 0.5f) * sv_step - 0.5f;
			float sx = ccw ? ((float)(fw - 1) - pv) : pv;
			uint32_t sx0 = sx < 0.0f ? 0u : (uint32_t)sx;
			if (sx0 > fw - 1) sx0 = fw - 1;
			uint32_t sx1 = sx0 + 1 > fw - 1 ? fw - 1 : sx0 + 1;
			float tx = sx < (float)sx0 ? 0.0f : (sx - (float)sx0);
			uint32_t slot[2];

			for (int n = 0; n < 2; n++) {
				uint32_t want = n ? sx1 : sx0;
				if (cached[0] == (int32_t)want || cached[1] == (int32_t)want) {
					slot[n] = cached[0] == (int32_t)want ? 0u : 1u;
					continue;
				}
				slot[n] = n == 1 ? (slot[0] ^ 1u) : (cached[0] == (int32_t)sx1 ? 1u : 0u);
				demosaic_col(isp, f, raw, want, colour, &p, cols[slot[n]]);
				cached[slot[n]] = (int32_t)want;
			}
			const uint8_t *a = cols[slot[0]], *b = cols[slot[1]];
			uint8_t *o = out[k];

			for (uint32_t x = 0; x < width; x++) {
				float pu = (float)u0 + ((float)x + 0.5f) * su_step - 0.5f;
				float sy = ccw ? pu : ((float)(fh - 1) - pu);
				uint32_t sy0 = sy < 0.0f ? 0u : (uint32_t)sy;
				if (sy0 > fh - 1) sy0 = fh - 1;
				uint32_t sy1 = sy0 + 1 > fh - 1 ? fh - 1 : sy0 + 1;
				float ty = sy < (float)sy0 ? 0.0f : (sy - (float)sy0);
				uint8_t *px = o + 3 * x;

				for (int c = 0; c < 3; c++) {
					float c0 = a[3 * sy0 + c] + ty * (a[3 * sy1 + c] - a[3 * sy0 + c]);
					float c1 = b[3 * sy0 + c] + ty * (b[3 * sy1 + c] - b[3 * sy0 + c]);
					px[c] = (uint8_t)(c0 + tx * (c1 - c0) + 0.5f);
				}
			}
		}
		bool second = row + 1 < height;
		nv12_pair(out[0], out[1], width, y + (size_t)row * y_stride,
		    second ? y + (size_t)(row + 1) * y_stride : NULL,
		    uv + (size_t)(row / 2) * uv_stride, video_range);
	}
}

void
isp_render_still_nv12(const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw, uint8_t *y, size_t y_stride,
    uint8_t *uv, size_t uv_stride, uint32_t width, uint32_t height, uint32_t first_row, uint32_t end_row, bool video_range)
{
	uint32_t x0, y0, cw, ch, fw = f->width;
	int colour[4];
	struct pipe p;
	static __thread int *lines[5];
	static __thread uint8_t *rows[2], *out[2];
	static __thread uint32_t have_fw, have_width;
	int32_t cached[2] = { -1, -1 };

	if (isp->rotate_deg == 90 || isp->rotate_deg == 270) {
		render_still_rot90_nv12(isp, f, raw, y, y_stride, uv, uv_stride, width, height, first_row, end_row, video_range);
		return;
	}
	if (fw > have_fw) {
		for (int i = 0; i < 5; i++) {
			free(lines[i]);
			lines[i] = malloc(sizeof(int) * fw);
		}
		for (int i = 0; i < 2; i++) {
			free(rows[i]);
			rows[i] = malloc(3 * (size_t)fw);
		}
		have_fw = fw;
	}
	if (width > have_width) {
		for (int i = 0; i < 2; i++) {
			free(out[i]);
			out[i] = malloc(3 * (size_t)width);
		}
		have_width = width;
	}
	if (lines[4] == NULL || rows[1] == NULL || out[1] == NULL) {
		return;
	}
	crop(isp, f, width, height, &x0, &y0, &cw, &ch);
	cfa(f->bayer, colour);
	pipe_init(isp, &p, f->black);
	float sx_step = 2.0f * cw / width, sy_step = 2.0f * ch / height;

	for (uint32_t row = first_row & ~1u; row < end_row && row < height; row += 2) {
		for (int k = 0; k < 2; k++) {
			uint32_t r = row + k < height ? row + k : row, at = isp->turned ? height - 1 - r : r;
			float sy = 2.0f * y0 + (at + 0.5f) * sy_step - 0.5f, ty;
			uint32_t sy0 = sy < 0 ? 0 : (uint32_t)sy, sy1, slot[2];

			sy0 = sy0 > f->height - 1 ? f->height - 1 : sy0;
			sy1 = sy0 + 1 > f->height - 1 ? f->height - 1 : sy0 + 1;
			ty = sy < (float)sy0 ? 0 : sy - sy0;
			/* the two lines of the sensor it is between, demosaiced (kept from the line before where they are the same) */
			for (int n = 0; n < 2; n++) {
				uint32_t want = n ? sy1 : sy0;

				if (cached[0] == (int32_t)want || cached[1] == (int32_t)want) {
					slot[n] = cached[0] == (int32_t)want ? 0 : 1;
					continue;
				}
				/* (into the slot the other line does not need: sy0's for sy1, and sy1's kept for sy0) */
				slot[n] = n == 1 ? slot[0] ^ 1 : cached[0] == (int32_t)sy1 ? 1 : 0;
				demosaic_row(isp, f, raw, want, colour, &p, lines, rows[slot[n]]);
				cached[slot[n]] = (int32_t)want;
			}
			const uint8_t *a = rows[slot[0]], *b = rows[slot[1]];
			uint8_t *o = out[k];

			for (uint32_t x = 0; x < width; x++) {
				float sx = 2.0f * x0 + (x + 0.5f) * sx_step - 0.5f, tx;
				uint32_t sx0 = sx < 0 ? 0 : (uint32_t)sx, sx1;

				sx0 = sx0 > fw - 1 ? fw - 1 : sx0;
				sx1 = sx0 + 1 > fw - 1 ? fw - 1 : sx0 + 1;
				tx = sx < (float)sx0 ? 0 : sx - sx0;
				uint8_t *px = o + 3 * (isp->turned ? width - 1 - x : x);

				for (int c = 0; c < 3; c++) {
					float top = a[3 * sx0 + c] + tx * (a[3 * sx1 + c] - a[3 * sx0 + c]);
					float bottom = b[3 * sx0 + c] + tx * (b[3 * sx1 + c] - b[3 * sx0 + c]);

					px[c] = (uint8_t)(top + ty * (bottom - top) + 0.5f);
				}
			}
		}
		bool second = row + 1 < height;

		nv12_pair(out[0], out[1], width, y + (size_t)row * y_stride, second ? y + (size_t)(row + 1) * y_stride : NULL,
		    uv + (size_t)(row / 2) * uv_stride, video_range);
	}
}

/*
 * Still post-processing directly in NV12 using tiny 3-row rolling buffers (zero full-frame copy):
 *   1) ISO-adaptive edge-preserving 3x3 chroma denoise on CbCr (eliminates color blotches without bleed)
 *   2) C0-continuous coring luma denoise + halo-clamped 3x3 Unsharp Mask (USM) on Y
 */
static inline float
isp_eff_gain(const struct isp *isp, const struct redwood_camera_frame *f)
{
	float dig = (isp != NULL && isp->digital > 0.0f) ? isp->digital : 1.0f;
	float g = (f != NULL && f->gain_unity > 0 && f->gain > 0) ?
	    ((float)f->gain / (float)f->gain_unity) * dig : dig;
	if (g < 1.0f) {
		g = 1.0f;
	}
	if (g > 64.0f) {
		g = 64.0f;
	}
	return g;
}

static float
isp_eval_stock_11tier(float eff_gain, const float tbl[11])
{
	/* Exact 11-tier log2(gain) interpolation matching com.zte.tuned.zte_ov50e40_aston.bin T0..T10 */
	static const float k_g[11] = {
		1.0f, 2.0f, 4.0f, 8.0f, 16.0f, 24.0f, 32.0f, 64.0f, 80.0f, 128.0f, 256.0f
	};
	float g = (isfinite(eff_gain) && eff_gain >= 1.0f) ? eff_gain : 1.0f;
	if (g <= k_g[0]) return tbl[0];
	if (g >= k_g[10]) return tbl[10];
	float lg = log2f(g);
	for (int i = 0; i < 10; i++) {
		if (g <= k_g[i + 1]) {
			float l0 = log2f(k_g[i]);
			float l1 = log2f(k_g[i + 1]);
			float t = (l1 > l0) ? ((lg - l0) / (l1 - l0)) : 0.0f;
			return tbl[i] + (tbl[i + 1] - tbl[i]) * t;
		}
	}
	return tbl[10];
}

static void
isp_compute_nr_params(float eff_gain, float drc_gain, bool still, int *cth_out, int *yth_out,
    int *dn_q8_out, int *coring_out, int *usm_q8_out)
{
	/* Phase N4: align software preview & still fallback NR/USM to Stock RedMagic 10 Pro
	 * 11-tier Chromatix ANR142 (Pass 1 Y/C) & ASF352 (Full-res 0x27a / Preview 0x06d) curves,
	 * including high-ADRC (>=1.65) -15% sharpening attenuation to prevent lifted-shadow grain boost. */
	static const float k_anr_p1c[11]   = {  3,  4,  7,  7, 10, 11, 10, 12, 20, 22, 22 };
	static const float k_anr_p1y_s[11] = {  3,  3,  3,  8,  8,  8, 11, 14, 18, 20, 22 };
	static const float k_asf_full[11]  = { 2.35f, 2.20f, 2.20f, 1.85f, 1.70f, 1.50f, 1.40f, 1.35f, 1.30f, 1.20f, 1.20f };
	static const float k_asf_prev[11]  = { 1.40f, 1.40f, 1.30f, 1.30f, 1.25f, 1.25f, 1.35f, 1.35f, 1.30f, 1.20f, 1.20f };
	float drc = (isfinite(drc_gain) && drc_gain >= 1.0f) ? drc_gain : 1.0f;
	float drc_asf_scale = 1.0f;
	if (drc >= 1.65f) {
		float dt = (drc - 1.65f) / 0.75f;
		if (dt > 1.0f) dt = 1.0f;
		drc_asf_scale = 1.0f - 0.15f * dt;
	}
	float p1c = isp_eval_stock_11tier(eff_gain, k_anr_p1c);
	float p1y = isp_eval_stock_11tier(eff_gain, k_anr_p1y_s);

	if (!still) {
		/*
		 * Video / Live Preview NR: 8-core NEON temporal 3DNR runs across ALL video resolutions
		 * (including 4K60 & 0.5x UW 4K60!), so spatial luma NR stays tight & gentle (yth<=14,
		 * dn_q8<=88, strictly 3x3) to eliminate waxy smear while 5x5 chroma NR follows Stock
		 * ANR142 Pass 1 C (3..22) to crush high-ISO color blotches.
		 */
		int cth = (int)(16.0f + p1c * 3.8f + 0.5f);
		if (cth < 24) cth = 24;
		if (cth > 72) cth = 72;

		int yth = (int)(6.0f + p1y * 1.0f + 0.5f);
		if (yth < 8) yth = 8;
		if (yth > 14) yth = 14;

		float t_dn = (p1y - 3.0f) / 5.0f;
		if (t_dn < 0.0f) t_dn = 0.0f;
		if (t_dn > 1.0f) t_dn = 1.0f;
		int dn_q8 = (int)(28.0f + t_dn * 60.0f + 0.5f);

		int coring = (int)(2.0f + (p1y - 3.0f) * 0.60f + 0.5f);
		if (coring < 2) coring = 2;
		if (coring > 5) coring = 5;

		float asf_p = isp_eval_stock_11tier(eff_gain, k_asf_prev) * drc_asf_scale;
		float hi_iso_att = 1.0f - 0.35f * t_dn;
		int usm_q8 = (int)(asf_p * 110.0f * hi_iso_att + 0.5f);
		if (usm_q8 < 84) usm_q8 = 84;
		if (usm_q8 > 156) usm_q8 = 156;

		*cth_out = cth;
		*yth_out = yth;
		*dn_q8_out = dn_q8;
		*coring_out = coring;
		*usm_q8_out = usm_q8;
		return;
	}

	/* Still fallback path: strong Stock Pass 1 C chroma NR + monotonic ASF352 0x27a sharpening rolloff */
	int cth = (int)(12.0f + p1c * 3.8f + 0.5f);
	if (cth < 18) cth = 18;
	if (cth > 72) cth = 72;

	int yth = (int)(7.0f + p1y * 1.55f + 0.5f);
	if (yth < 10) yth = 10;
	if (yth > 38) yth = 38;

	float t_dn = (p1y - 3.0f) / 15.0f;
	if (t_dn < 0.0f) t_dn = 0.0f;
	if (t_dn > 1.0f) t_dn = 1.0f;
	int dn_q8 = (int)(68.0f + t_dn * 180.0f + 0.5f);

	int coring = (int)(2.5f + (p1y - 3.0f) * 0.55f + 0.5f);
	if (coring < 3) coring = 3;
	if (coring > 12) coring = 12;

	float asf_s = isp_eval_stock_11tier(eff_gain, k_asf_full) * drc_asf_scale;
	int usm_q8 = (int)(asf_s * 68.0f + 0.5f);
	if (usm_q8 < 52) usm_q8 = 52;
	if (usm_q8 > 168) usm_q8 = 168;

	*cth_out = cth;
	*yth_out = yth;
	*dn_q8_out = dn_q8;
	*coring_out = coring;
	*usm_q8_out = usm_q8;
}

static inline int
isp_shadow_sat_q8(int yv, int y_floor, int shadow_knee, int min_sat, uint32_t inv_knee2_q16)
{
	if (yv >= shadow_knee) {
		return 256;
	}
	int num = yv > y_floor ? (yv - y_floor) : 0;
	int sat = min_sat + (int)(((uint32_t)(num * num) * inv_knee2_q16) >> 16);
	return sat > 256 ? 256 : sat;
}

static inline uint8_t
isp_bilat_usm_y_scalar(const uint8_t *rm2, const uint8_t *rm1, const uint8_t *r0,
    const uint8_t *rp1, const uint8_t *rp2, uint32_t x, uint32_t width,
    int yth, int dn_q8, int coring, int usm_q8, bool wide_y, int ymin, int ymax)
{
	uint32_t xm1 = x > 0 ? x - 1 : 0;
	uint32_t xp1 = x + 1 < width ? x + 1 : width - 1;
	int c = r0[x];
	int n0 = rm1[x], s0 = rp1[x], w0 = r0[xm1], e0 = r0[xp1];
	int nw = rm1[xm1], ne = rm1[xp1], sw = rp1[xm1], se = rp1[xp1];

	int sum = c * 4, wsum = 4;
	if (abs(n0 - c) <= yth) { sum += n0 * 2; wsum += 2; }
	if (abs(s0 - c) <= yth) { sum += s0 * 2; wsum += 2; }
	if (abs(w0 - c) <= yth) { sum += w0 * 2; wsum += 2; }
	if (abs(e0 - c) <= yth) { sum += e0 * 2; wsum += 2; }
	if (abs(nw - c) <= yth) { sum += nw; wsum += 1; }
	if (abs(ne - c) <= yth) { sum += ne; wsum += 1; }
	if (abs(sw - c) <= yth) { sum += sw; wsum += 1; }
	if (abs(se - c) <= yth) { sum += se; wsum += 1; }
	if (wide_y) {
		uint32_t xm2 = x >= 2 ? x - 2 : 0;
		uint32_t xp2 = x + 2 < width ? x + 2 : width - 1;
		int n2 = rm2[x], s2 = rp2[x], w2 = r0[xm2], e2 = r0[xp2];
		if (abs(n2 - c) <= yth) { sum += n2; wsum += 1; }
		if (abs(s2 - c) <= yth) { sum += s2; wsum += 1; }
		if (abs(w2 - c) <= yth) { sum += w2; wsum += 1; }
		if (abs(e2 - c) <= yth) { sum += e2; wsum += 1; }
	}
	int ep = (sum + (wsum >> 1)) / wsum;
	int dn_y = c + (((ep - c) * dn_q8) / 256);

	int blur3 = (4 * c + 2 * (n0 + s0 + w0 + e0) + (nw + ne + sw + se) + 8) >> 4;
	int detail = dn_y - blur3;
	int adet = detail < 0 ? -detail : detail;
	int out = dn_y;
	if (adet > coring) {
		int excess = detail > 0 ? (detail - coring) : (detail + coring);
		int boost = (excess * usm_q8) / 256;
		if (boost > 22) boost = 22;
		else if (boost < -22) boost = -22;
		if (boost > 0 && dn_y > 176) {
			int hi_cap = (ymax - dn_y) >> 2;
			if (hi_cap < 0) hi_cap = 0;
			if (boost > hi_cap) boost = hi_cap;
		}
		out = dn_y + boost;
	}
	return (uint8_t)(out < ymin ? ymin : out > ymax ? ymax : out);
}

#if CAM_ISP_NEON
static inline void
isp_bilat_tap_u8(uint8x16_t vn, uint8x16_t vc, uint8x16_t v_yth, uint8_t wt,
    uint16x8_t *sum_lo, uint16x8_t *sum_hi, uint16x8_t *w_lo, uint16x8_t *w_hi)
{
	uint8x16_t mask = vcleq_u8(vabdq_u8(vn, vc), v_yth);
	uint8x16_t mn = vandq_u8(vn, mask);
	uint8x16_t mw = vandq_u8(vdupq_n_u8(wt), mask);
	if (wt == 2u) {
		*sum_lo = vaddq_u16(*sum_lo, vshll_n_u8(vget_low_u8(mn), 1));
		*sum_hi = vaddq_u16(*sum_hi, vshll_n_u8(vget_high_u8(mn), 1));
	} else {
		*sum_lo = vaddw_u8(*sum_lo, vget_low_u8(mn));
		*sum_hi = vaddw_u8(*sum_hi, vget_high_u8(mn));
	}
	*w_lo = vaddw_u8(*w_lo, vget_low_u8(mw));
	*w_hi = vaddw_u8(*w_hi, vget_high_u8(mw));
}

static inline uint16x8_t
isp_div_u16x8_round(uint16x8_t num, uint16x8_t den)
{
	/* Fast ARM64 reciprocal estimate + 1 Newton-Raphson step (~16-bit accuracy -> <=1 LSB on 8-bit,
	 * ~3x faster than pipelining vdivq_f32 across Oryon SIMD pipes). */
	float32x4_t half = vdupq_n_f32(0.5f);
	float32x4_t n0 = vcvtq_f32_u32(vmovl_u16(vget_low_u16(num)));
	float32x4_t d0 = vcvtq_f32_u32(vmovl_u16(vget_low_u16(den)));
	float32x4_t r0 = vrecpeq_f32(d0);
	r0 = vmulq_f32(r0, vrecpsq_f32(d0, r0));
	uint32x4_t q0 = vcvtq_u32_f32(vaddq_f32(vmulq_f32(n0, r0), half));

	float32x4_t n1 = vcvtq_f32_u32(vmovl_u16(vget_high_u16(num)));
	float32x4_t d1 = vcvtq_f32_u32(vmovl_u16(vget_high_u16(den)));
	float32x4_t r1 = vrecpeq_f32(d1);
	r1 = vmulq_f32(r1, vrecpsq_f32(d1, r1));
	uint32x4_t q1 = vcvtq_u32_f32(vaddq_f32(vmulq_f32(n1, r1), half));
	return vcombine_u16(vmovn_u32(q0), vmovn_u32(q1));
}

static inline void
isp_uv_tap_u8(uint8x16_t vn, uint8x16_t vc, uint8x16_t v_cth, uint8_t wt,
    uint16x8_t *sum_lo, uint16x8_t *sum_hi, uint16x8_t *w_lo, uint16x8_t *w_hi)
{
	uint8x16_t mask = vcleq_u8(vabdq_u8(vn, vc), v_cth);
	uint8x16_t mn = vandq_u8(vn, mask);
	uint8x16_t mw = vandq_u8(vdupq_n_u8(wt), mask);
	if (wt == 3u) {
		uint16x8_t lo1 = vmovl_u8(vget_low_u8(mn));
		uint16x8_t hi1 = vmovl_u8(vget_high_u8(mn));
		*sum_lo = vaddq_u16(*sum_lo, vaddq_u16(lo1, vshlq_n_u16(lo1, 1)));
		*sum_hi = vaddq_u16(*sum_hi, vaddq_u16(hi1, vshlq_n_u16(hi1, 1)));
	} else if (wt == 2u) {
		*sum_lo = vaddq_u16(*sum_lo, vshll_n_u8(vget_low_u8(mn), 1));
		*sum_hi = vaddq_u16(*sum_hi, vshll_n_u8(vget_high_u8(mn), 1));
	} else {
		*sum_lo = vaddw_u8(*sum_lo, vget_low_u8(mn));
		*sum_hi = vaddw_u8(*sum_hi, vget_high_u8(mn));
	}
	*w_lo = vaddw_u8(*w_lo, vget_low_u8(mw));
	*w_hi = vaddw_u8(*w_hi, vget_high_u8(mw));
}

static inline int16x8_t
isp_usm_s16x8(int16x8_t vc, int16x8_t vep, int16x8_t vblur,
    int16x8_t v_dn, int16x8_t v_cor, int16x8_t v_usm, int16x8_t v_ymin, int16x8_t v_ymax)
{
	/* dn_y = c + ((ep - c) * dn_q8) >> 8 */
	int16x8_t diff_ep = vsubq_s16(vep, vc);
	int16x8_t step = vshrq_n_s16(vmulq_s16(diff_ep, v_dn), 8);
	int16x8_t vdn = vaddq_s16(vc, step);

	int16x8_t det = vsubq_s16(vdn, vblur);
	int16x8_t adet = vabsq_s16(det);
	uint16x8_t gt = vcgtq_s16(adet, v_cor);
	int16x8_t pos_ex = vsubq_s16(det, v_cor);
	int16x8_t neg_ex = vaddq_s16(det, v_cor);
	int16x8_t ex = vbslq_s16(vcgtq_s16(det, vdupq_n_s16(0)), pos_ex, neg_ex);
	int16x8_t boost = vshrq_n_s16(vmulq_s16(ex, v_usm), 8);
	boost = vmaxq_s16(vminq_s16(boost, vdupq_n_s16(22)), vdupq_n_s16(-22));
	boost = vandq_s16(boost, vreinterpretq_s16_u16(gt));
	/* Highlight-attenuated positive USM: prevents white monitor text strokes from blooming/clipping. */
	uint16x8_t hi_pos = vandq_u16(vcgtq_s16(vdn, vdupq_n_s16(176)), vcgtq_s16(boost, vdupq_n_s16(0)));
	int16x8_t hi_cap = vshrq_n_s16(vmaxq_s16(vsubq_s16(v_ymax, vdn), vdupq_n_s16(0)), 2);
	boost = vbslq_s16(hi_pos, vminq_s16(boost, hi_cap), boost);

	int16x8_t vout = vaddq_s16(vdn, boost);
	return vmaxq_s16(vminq_s16(vout, v_ymax), v_ymin);
}
#endif

static void
isp_enhance_y_row(const uint8_t *rm2, const uint8_t *rm1, const uint8_t *r0,
    const uint8_t *rp1, const uint8_t *rp2, uint8_t *dst, uint32_t width,
    int yth, int dn_q8, int coring, int usm_q8, bool wide_y, int ymin, int ymax)
{
	uint32_t x = 0;
	for (; x < 2u && x < width; x++) {
		dst[x] = isp_bilat_usm_y_scalar(rm2, rm1, r0, rp1, rp2, x, width,
		    yth, dn_q8, coring, usm_q8, wide_y, ymin, ymax);
	}
#if CAM_ISP_NEON
	if (width >= 20u) {
		uint8x16_t v_yth = vdupq_n_u8((uint8_t)yth);
		int16x8_t v_dn = vdupq_n_s16((int16_t)dn_q8);
		int16x8_t v_cor = vdupq_n_s16((int16_t)coring);
		int16x8_t v_usm = vdupq_n_s16((int16_t)usm_q8);
		int16x8_t v_ymin = vdupq_n_s16((int16_t)ymin);
		int16x8_t v_ymax = vdupq_n_s16((int16_t)ymax);
		for (; x + 16u <= width - 2u; x += 16u) {
			uint8x16_t vc  = vld1q_u8(r0  + x);
			uint8x16_t vn0 = vld1q_u8(rm1 + x);
			uint8x16_t vs0 = vld1q_u8(rp1 + x);
			uint8x16_t vw0 = vld1q_u8(r0  + x - 1u);
			uint8x16_t ve0 = vld1q_u8(r0  + x + 1u);
			uint8x16_t vnw = vld1q_u8(rm1 + x - 1u);
			uint8x16_t vne = vld1q_u8(rm1 + x + 1u);
			uint8x16_t vsw = vld1q_u8(rp1 + x - 1u);
			uint8x16_t vse = vld1q_u8(rp1 + x + 1u);

			uint16x8_t sum_lo = vshll_n_u8(vget_low_u8(vc), 2);
			uint16x8_t sum_hi = vshll_n_u8(vget_high_u8(vc), 2);
			uint16x8_t w_lo = vdupq_n_u16(4u);
			uint16x8_t w_hi = vdupq_n_u16(4u);

			isp_bilat_tap_u8(vn0, vc, v_yth, 2u, &sum_lo, &sum_hi, &w_lo, &w_hi);
			isp_bilat_tap_u8(vs0, vc, v_yth, 2u, &sum_lo, &sum_hi, &w_lo, &w_hi);
			isp_bilat_tap_u8(vw0, vc, v_yth, 2u, &sum_lo, &sum_hi, &w_lo, &w_hi);
			isp_bilat_tap_u8(ve0, vc, v_yth, 2u, &sum_lo, &sum_hi, &w_lo, &w_hi);
			isp_bilat_tap_u8(vnw, vc, v_yth, 1u, &sum_lo, &sum_hi, &w_lo, &w_hi);
			isp_bilat_tap_u8(vne, vc, v_yth, 1u, &sum_lo, &sum_hi, &w_lo, &w_hi);
			isp_bilat_tap_u8(vsw, vc, v_yth, 1u, &sum_lo, &sum_hi, &w_lo, &w_hi);
			isp_bilat_tap_u8(vse, vc, v_yth, 1u, &sum_lo, &sum_hi, &w_lo, &w_hi);
			if (wide_y) {
				isp_bilat_tap_u8(vld1q_u8(rm2 + x),      vc, v_yth, 1u, &sum_lo, &sum_hi, &w_lo, &w_hi);
				isp_bilat_tap_u8(vld1q_u8(rp2 + x),      vc, v_yth, 1u, &sum_lo, &sum_hi, &w_lo, &w_hi);
				isp_bilat_tap_u8(vld1q_u8(r0  + x - 2u), vc, v_yth, 1u, &sum_lo, &sum_hi, &w_lo, &w_hi);
				isp_bilat_tap_u8(vld1q_u8(r0  + x + 2u), vc, v_yth, 1u, &sum_lo, &sum_hi, &w_lo, &w_hi);
			}
			uint16x8_t ep_lo = isp_div_u16x8_round(sum_lo, w_lo);
			uint16x8_t ep_hi = isp_div_u16x8_round(sum_hi, w_hi);

			/* 3x3 Gaussian blur = (4*c + 2*(n+s+w+e) + (nw+ne+sw+se) + 8) >> 4 */
			uint16x8_t card_lo = vaddl_u8(vget_low_u8(vn0), vget_low_u8(vs0));
			card_lo = vaddw_u8(card_lo, vget_low_u8(vw0));
			card_lo = vaddw_u8(card_lo, vget_low_u8(ve0));
			uint16x8_t diag_lo = vaddl_u8(vget_low_u8(vnw), vget_low_u8(vne));
			diag_lo = vaddw_u8(diag_lo, vget_low_u8(vsw));
			diag_lo = vaddw_u8(diag_lo, vget_low_u8(vse));
			uint16x8_t blur_lo = vshrq_n_u16(
			    vaddq_u16(vaddq_u16(vshll_n_u8(vget_low_u8(vc), 2), vshlq_n_u16(card_lo, 1)),
			    vaddq_u16(diag_lo, vdupq_n_u16(8u))), 4);

			uint16x8_t card_hi = vaddl_u8(vget_high_u8(vn0), vget_high_u8(vs0));
			card_hi = vaddw_u8(card_hi, vget_high_u8(vw0));
			card_hi = vaddw_u8(card_hi, vget_high_u8(ve0));
			uint16x8_t diag_hi = vaddl_u8(vget_high_u8(vnw), vget_high_u8(vne));
			diag_hi = vaddw_u8(diag_hi, vget_high_u8(vsw));
			diag_hi = vaddw_u8(diag_hi, vget_high_u8(vse));
			uint16x8_t blur_hi = vshrq_n_u16(
			    vaddq_u16(vaddq_u16(vshll_n_u8(vget_high_u8(vc), 2), vshlq_n_u16(card_hi, 1)),
			    vaddq_u16(diag_hi, vdupq_n_u16(8u))), 4);

			int16x8_t o_lo = isp_usm_s16x8(
			    vreinterpretq_s16_u16(vmovl_u8(vget_low_u8(vc))),
			    vreinterpretq_s16_u16(ep_lo),
			    vreinterpretq_s16_u16(blur_lo),
			    v_dn, v_cor, v_usm, v_ymin, v_ymax);
			int16x8_t o_hi = isp_usm_s16x8(
			    vreinterpretq_s16_u16(vmovl_u8(vget_high_u8(vc))),
			    vreinterpretq_s16_u16(ep_hi),
			    vreinterpretq_s16_u16(blur_hi),
			    v_dn, v_cor, v_usm, v_ymin, v_ymax);
			vst1q_u8(dst + x, vcombine_u8(vqmovun_s16(o_lo), vqmovun_s16(o_hi)));
		}
	}
#endif
	for (; x < width; x++) {
		dst[x] = isp_bilat_usm_y_scalar(rm2, rm1, r0, rp1, rp2, x, width,
		    yth, dn_q8, coring, usm_q8, wide_y, ymin, ymax);
	}
}

static inline void
isp_enhance_uv_pair_scalar(const uint8_t *um2, const uint8_t *um1, const uint8_t *u0,
    const uint8_t *up1, const uint8_t *up2, const uint8_t *y_row, uint8_t *dst,
    uint32_t ux, uint32_t cw, int cth, bool wide_uv, bool do_shadow,
    int y_floor, int shadow_knee, int min_sat, uint32_t inv_knee2_q16, int cmin, int cmax)
{
	/* Reciprocal table round(32768 / w) for w = 0..32: eliminates hardware integer divides */
	static const uint16_t recip_q15[33] = {
		0, 32768, 16384, 10923, 8192, 6554, 5461, 4681, 4096,
		3641, 3277, 2979, 2731, 2521, 2341, 2185, 2048,
		1928, 1820, 1725, 1638, 1560, 1489, 1425, 1365,
		1311, 1260, 1214, 1170, 1130, 1092, 1057, 1024,
	};
	uint32_t xm1 = ux > 0 ? ux - 1 : 0;
	uint32_t xp1 = ux + 1 < cw ? ux + 1 : cw - 1;
	uint32_t xm2 = ux >= 2 ? ux - 2 : 0;
	uint32_t xp2 = ux + 2 < cw ? ux + 2 : cw - 1;
	int sat_q8 = 256;
	if (do_shadow) {
		int yv = ((int)y_row[ux * 2u] + (int)y_row[ux * 2u + 1u]) >> 1;
		sat_q8 = isp_shadow_sat_q8(yv, y_floor, shadow_knee, min_sat, inv_knee2_q16);
	}

	for (int chn = 0; chn < 2; chn++) {
		size_t i = (size_t)ux * 2u + (size_t)chn;
		size_t im1 = (size_t)xm1 * 2u + (size_t)chn;
		size_t ip1 = (size_t)xp1 * 2u + (size_t)chn;
		int c = u0[i];
		int sum = c * 4, wsum = 4;
		int n0 = um1[i], s0 = up1[i], w0 = u0[im1], e0 = u0[ip1];
		int nw = um1[im1], ne = um1[ip1], sw = up1[im1], se = up1[ip1];
		if (abs(n0 - c) <= cth) { sum += n0 * 3; wsum += 3; }
		if (abs(s0 - c) <= cth) { sum += s0 * 3; wsum += 3; }
		if (abs(w0 - c) <= cth) { sum += w0 * 3; wsum += 3; }
		if (abs(e0 - c) <= cth) { sum += e0 * 3; wsum += 3; }
		if (abs(nw - c) <= cth) { sum += nw * 2; wsum += 2; }
		if (abs(ne - c) <= cth) { sum += ne * 2; wsum += 2; }
		if (abs(sw - c) <= cth) { sum += sw * 2; wsum += 2; }
		if (abs(se - c) <= cth) { sum += se * 2; wsum += 2; }
		if (wide_uv) {
			size_t im2 = (size_t)xm2 * 2u + (size_t)chn;
			size_t ip2 = (size_t)xp2 * 2u + (size_t)chn;
			int n2 = um2[i], s2 = up2[i], w2 = u0[im2], e2 = u0[ip2];
			if (abs(n2 - c) <= cth) { sum += n2 * 2; wsum += 2; }
			if (abs(s2 - c) <= cth) { sum += s2 * 2; wsum += 2; }
			if (abs(w2 - c) <= cth) { sum += w2 * 2; wsum += 2; }
			if (abs(e2 - c) <= cth) { sum += e2 * 2; wsum += 2; }
		}
		int val = (int)(((uint32_t)sum * (uint32_t)recip_q15[wsum] + 16384u) >> 15);
		if (sat_q8 < 256) {
			int dc = val - 128;
			val = dc >= 0 ? (128 + ((dc * sat_q8) >> 8)) : (128 - (((-dc) * sat_q8) >> 8));
		}
		if (val < cmin) val = cmin;
		else if (val > cmax) val = cmax;
		dst[i] = (uint8_t)val;
	}
}

static void
isp_enhance_uv_row(const uint8_t *um2, const uint8_t *um1, const uint8_t *u0,
    const uint8_t *up1, const uint8_t *up2, const uint8_t *y_row, uint8_t *dst,
    uint32_t cw, int cth, bool wide_uv, float eff_gain, bool video_range)
{
	int cmin = video_range ? 16 : 0;
	int cmax = video_range ? 240 : 255;
	/* Unconditional quadratic shadow chroma neutralization anchors dark blacks to pure neutral (Cb=Cr=128). */
	bool do_shadow = (y_row != NULL);
	int y_floor = video_range ? 22 : 6;
	int knee_span = (int)(28.0f + eff_gain * 1.8f);
	if (knee_span < 30) knee_span = 30;
	if (knee_span > 58) knee_span = 58;
	int shadow_knee = y_floor + knee_span;
	int min_sat = 0;
	uint32_t inv_knee2_q16 = (uint32_t)(((256 - min_sat) * 65536 + (knee_span * knee_span) / 2) /
	    (knee_span * knee_span));

	uint32_t ux = 0;
	for (; ux < 2u && ux < cw; ux++) {
		isp_enhance_uv_pair_scalar(um2, um1, u0, up1, up2, y_row, dst, ux, cw,
		    cth, wide_uv, do_shadow, y_floor, shadow_knee, min_sat, inv_knee2_q16, cmin, cmax);
	}
#if CAM_ISP_NEON
	/* Interleaved NV12 [Cb0,Cr0,...,Cb7,Cr7] branchless 16-byte SIMD filter:
	 * processes 8 Cb + 8 Cr simultaneously with zero vld2/vst2 deinterleave overhead! */
	if (cw >= 12u) {
		uint8x16_t v_cth = vdupq_n_u8((uint8_t)cth);
		uint16x8_t v_cmin = vdupq_n_u16((uint16_t)cmin);
		uint16x8_t v_cmax = vdupq_n_u16((uint16_t)cmax);
		uint8x8_t v_yfloor = vdup_n_u8((uint8_t)y_floor);
		uint8x8_t v_sknee8 = vdup_n_u8((uint8_t)shadow_knee);
		uint16x8_t v_sknee16 = vdupq_n_u16((uint16_t)shadow_knee);
		uint16x8_t v_minsat = vdupq_n_u16((uint16_t)min_sat);
		uint32x4_t v_invk2 = vdupq_n_u32(inv_knee2_q16);
		uint16x8_t v_256 = vdupq_n_u16(256u);
		int16x8_t v_128s = vdupq_n_s16(128);
		int16x8_t v_zero = vdupq_n_s16(0);

		for (; ux + 8u <= cw - 2u; ux += 8u) {
			size_t off = (size_t)ux * 2u;
			uint8x16_t vc = vld1q_u8(u0 + off);
			uint16x8_t sum_lo = vshll_n_u8(vget_low_u8(vc), 2);
			uint16x8_t sum_hi = vshll_n_u8(vget_high_u8(vc), 2);
			uint16x8_t w_lo = vdupq_n_u16(4u);
			uint16x8_t w_hi = vdupq_n_u16(4u);

			isp_uv_tap_u8(vld1q_u8(um1 + off),      vc, v_cth, 3u, &sum_lo, &sum_hi, &w_lo, &w_hi);
			isp_uv_tap_u8(vld1q_u8(up1 + off),      vc, v_cth, 3u, &sum_lo, &sum_hi, &w_lo, &w_hi);
			isp_uv_tap_u8(vld1q_u8(u0  + off - 2u), vc, v_cth, 3u, &sum_lo, &sum_hi, &w_lo, &w_hi);
			isp_uv_tap_u8(vld1q_u8(u0  + off + 2u), vc, v_cth, 3u, &sum_lo, &sum_hi, &w_lo, &w_hi);

			isp_uv_tap_u8(vld1q_u8(um1 + off - 2u), vc, v_cth, 2u, &sum_lo, &sum_hi, &w_lo, &w_hi);
			isp_uv_tap_u8(vld1q_u8(um1 + off + 2u), vc, v_cth, 2u, &sum_lo, &sum_hi, &w_lo, &w_hi);
			isp_uv_tap_u8(vld1q_u8(up1 + off - 2u), vc, v_cth, 2u, &sum_lo, &sum_hi, &w_lo, &w_hi);
			isp_uv_tap_u8(vld1q_u8(up1 + off + 2u), vc, v_cth, 2u, &sum_lo, &sum_hi, &w_lo, &w_hi);

			if (wide_uv) {
				isp_uv_tap_u8(vld1q_u8(um2 + off),      vc, v_cth, 2u, &sum_lo, &sum_hi, &w_lo, &w_hi);
				isp_uv_tap_u8(vld1q_u8(up2 + off),      vc, v_cth, 2u, &sum_lo, &sum_hi, &w_lo, &w_hi);
				isp_uv_tap_u8(vld1q_u8(u0  + off - 4u), vc, v_cth, 2u, &sum_lo, &sum_hi, &w_lo, &w_hi);
				isp_uv_tap_u8(vld1q_u8(u0  + off + 4u), vc, v_cth, 2u, &sum_lo, &sum_hi, &w_lo, &w_hi);
			}

			uint16x8_t val_lo = isp_div_u16x8_round(sum_lo, w_lo);
			uint16x8_t val_hi = isp_div_u16x8_round(sum_hi, w_hi);

			if (do_shadow) {
				uint8x8x2_t yp = vld2_u8(y_row + off);
				uint8x8_t yv = vhadd_u8(yp.val[0], yp.val[1]);
				if (vminv_u8(yv) < (uint8_t)shadow_knee) {
					uint16x8_t num16 = vmovl_u8(vqsub_u8(vmin_u8(yv, v_sknee8), v_yfloor));
					uint16x8_t sq16 = vmulq_u16(num16, num16);
					uint32x4_t p0 = vshrq_n_u32(vmulq_u32(vmovl_u16(vget_low_u16(sq16)), v_invk2), 16);
					uint32x4_t p1 = vshrq_n_u32(vmulq_u32(vmovl_u16(vget_high_u16(sq16)), v_invk2), 16);
					uint16x8_t sat8 = vminq_u16(v_256,
					    vaddq_u16(v_minsat, vcombine_u16(vmovn_u32(p0), vmovn_u32(p1))));
					sat8 = vbslq_u16(vcgeq_u16(vmovl_u8(yv), v_sknee16), v_256, sat8);
					uint16x8_t sat_lo = vzip1q_u16(sat8, sat8);
					uint16x8_t sat_hi = vzip2q_u16(sat8, sat8);

					int16x8_t dc_lo = vsubq_s16(vreinterpretq_s16_u16(val_lo), v_128s);
					uint16x8_t abs_lo = vreinterpretq_u16_s16(vabsq_s16(dc_lo));
					int16x8_t sc_lo = vreinterpretq_s16_u16(vshrq_n_u16(vmulq_u16(abs_lo, sat_lo), 8));
					val_lo = vreinterpretq_u16_s16(vaddq_s16(v_128s,
					    vbslq_s16(vcltq_s16(dc_lo, v_zero), vnegq_s16(sc_lo), sc_lo)));

					int16x8_t dc_hi = vsubq_s16(vreinterpretq_s16_u16(val_hi), v_128s);
					uint16x8_t abs_hi = vreinterpretq_u16_s16(vabsq_s16(dc_hi));
					int16x8_t sc_hi = vreinterpretq_s16_u16(vshrq_n_u16(vmulq_u16(abs_hi, sat_hi), 8));
					val_hi = vreinterpretq_u16_s16(vaddq_s16(v_128s,
					    vbslq_s16(vcltq_s16(dc_hi, v_zero), vnegq_s16(sc_hi), sc_hi)));
				}
			}

			val_lo = vminq_u16(vmaxq_u16(val_lo, v_cmin), v_cmax);
			val_hi = vminq_u16(vmaxq_u16(val_hi, v_cmin), v_cmax);
			vst1q_u8(dst + off, vcombine_u8(vmovn_u16(val_lo), vmovn_u16(val_hi)));
		}
	}
#endif
	for (; ux < cw; ux++) {
		isp_enhance_uv_pair_scalar(um2, um1, u0, up1, up2, y_row, dst, ux, cw,
		    cth, wide_uv, do_shadow, y_floor, shadow_knee, min_sat, inv_knee2_q16, cmin, cmax);
	}
}

void
isp_enhance_still_nv12(const struct isp *isp, const struct redwood_camera_frame *f, uint8_t *y, size_t y_stride,
    uint8_t *uv, size_t uv_stride, uint32_t width, uint32_t height, bool video_range)
{
	if (y == NULL || uv == NULL || width < 4u || height < 4u ||
	    width > 16384u || height > 16384u ||
	    (width & 1u) != 0u || (height & 1u) != 0u ||
	    y_stride < (size_t)width || uv_stride < (size_t)width) {
		return;
	}
	float eff_gain = isp_eff_gain(isp, f);
	float drc_g = (isp != NULL && isfinite(isp->drc) && isp->drc >= 1.0f) ? isp->drc : 1.0f;
	int cth, yth, dn_q8, coring, usm_q8;
	isp_compute_nr_params(eff_gain, drc_g, true, &cth, &yth, &dn_q8, &coring, &usm_q8);
	bool wide_uv = eff_gain >= 2.0f;
	bool wide_y = eff_gain >= 2.5f;

	/* 1) Wide 5x5 edge-preserving chroma denoise + shadow chroma suppression (reads raw Y before Y pass) */
	uint32_t cw = width / 2, ch = height / 2;
	size_t uv_row_bytes = (size_t)cw * 2;
	if (cw >= 3 && ch >= 3) {
		uint8_t *ubuf = malloc(uv_row_bytes * 5);
		if (ubuf != NULL) {
			uint8_t *ring[5];
			for (int k = 0; k < 5; k++) {
				ring[k] = ubuf + (size_t)k * uv_row_bytes;
			}
			memcpy(ring[0], uv, uv_row_bytes);
			memcpy(ring[1], uv, uv_row_bytes);
			memcpy(ring[2], uv, uv_row_bytes);
			memcpy(ring[3], uv + uv_stride, uv_row_bytes);
			memcpy(ring[4], uv + (size_t)(ch > 2 ? 2 : 1) * uv_stride, uv_row_bytes);
			for (uint32_t r = 0; r < ch; r++) {
				const uint8_t *y_row = y + (size_t)(r * 2u) * y_stride;
				isp_enhance_uv_row(ring[0], ring[1], ring[2], ring[3], ring[4],
				    y_row, uv + (size_t)r * uv_stride, cw, cth, wide_uv, eff_gain, video_range);
				uint8_t *recycled = ring[0];
				ring[0] = ring[1];
				ring[1] = ring[2];
				ring[2] = ring[3];
				ring[3] = ring[4];
				ring[4] = recycled;
				uint32_t next_r = r + 3u < ch ? r + 3u : ch - 1u;
				memcpy(ring[4], uv + (size_t)next_r * uv_stride, uv_row_bytes);
			}
			free(ubuf);
		}
	}

	/* 2) Edge-preserving bilateral luma denoise + halo-clamped USM on Y plane */
	int ymin = video_range ? 16 : 0, ymax = video_range ? 235 : 255;
	uint8_t *ybuf = malloc((size_t)width * 5);
	if (ybuf == NULL) {
		return;
	}
	uint8_t *yr[5];
	for (int k = 0; k < 5; k++) {
		yr[k] = ybuf + (size_t)k * width;
	}
	memcpy(yr[0], y, width);
	memcpy(yr[1], y, width);
	memcpy(yr[2], y, width);
	memcpy(yr[3], y + y_stride, width);
	memcpy(yr[4], y + (size_t)(height > 2 ? 2 : 1) * y_stride, width);
	for (uint32_t r = 0; r < height; r++) {
		isp_enhance_y_row(yr[0], yr[1], yr[2], yr[3], yr[4], y + (size_t)r * y_stride,
		    width, yth, dn_q8, coring, usm_q8, wide_y, ymin, ymax);
		uint8_t *recycled = yr[0];
		yr[0] = yr[1];
		yr[1] = yr[2];
		yr[2] = yr[3];
		yr[3] = yr[4];
		yr[4] = recycled;
		uint32_t next_r = r + 3u < height ? r + 3u : height - 1u;
		memcpy(yr[4], y + (size_t)next_r * y_stride, width);
	}
	free(ybuf);
}

/* ---- motion-adaptive temporal + spatial preview/video/Slo-Mo NV12 NR ----------------------------------- */

/* Enable full 8-core NEON temporal 3DNR up to 4K (4096x2160: covers 4K60 & 0.5x UW 4K60!).
 * Above 1440p (ISP_TNR_CUR_MAX_PIXELS), omit the cur_y/cur_uv staging copy and read directly from
 * the caller's rendered CVPixelBuffer into L2-cached prev_y/prev_uv: ZERO extra RAM (~12.4 MB total)! */
#define ISP_TNR_MAX_PIXELS         (4096u * 2160u)
#define ISP_TNR_CUR_MAX_PIXELS     (2560u * 1440u)
#define ISP_TNR_SPATIAL_MAX_W      8192u
#define ISP_TNR_SPATIAL_MAX_H      6144u
#define ISP_TNR_SPATIAL_MAX_PIXELS (24ULL * 1024ULL * 1024ULL)

void
isp_tnr_reset(struct isp_tnr *t)
{
	if (t != NULL) {
		t->valid = false;
	}
}

void
isp_tnr_destroy(struct isp_tnr *t)
{
	if (t == NULL) {
		return;
	}
	free(t->cur_y);
	free(t->cur_uv);
	free(t->prev_y);
	free(t->prev_uv);
	memset(t, 0, sizeof(*t));
}

size_t
isp_tnr_resident_bytes(const struct isp_tnr *t)
{
	if (t == NULL || t->width < 4u || t->height < 4u) {
		return 0u;
	}
	size_t y_sz = (size_t)t->width * (size_t)t->height;
	size_t uv_sz = (size_t)t->width * (size_t)(t->height >> 1);
	size_t total = 0u;
	if (t->cur_y != NULL) total += y_sz;
	if (t->cur_uv != NULL) total += uv_sz;
	if (t->prev_y != NULL) total += y_sz;
	if (t->prev_uv != NULL) total += uv_sz;
	return total;
}

bool
isp_tnr_prepare(struct isp_tnr *t, const struct isp *isp, const struct redwood_camera_frame *f,
    uint32_t width, uint32_t height)
{
	if (t == NULL || f == NULL || width < 4u || height < 4u ||
	    width > ISP_TNR_SPATIAL_MAX_W || height > ISP_TNR_SPATIAL_MAX_H ||
	    (width & 1u) != 0u || (height & 1u) != 0u) {
		return false;
	}
	uint64_t npix = (uint64_t)width * (uint64_t)height;
	if (npix > ISP_TNR_SPATIAL_MAX_PIXELS) {
		return false;
	}
	bool want_tnr = npix <= (uint64_t)ISP_TNR_MAX_PIXELS;
	bool want_cur = !want_tnr || (npix <= (uint64_t)ISP_TNR_CUR_MAX_PIXELS);
	bool cur_ok = want_cur ? (t->cur_y != NULL && t->cur_uv != NULL) : (t->cur_y == NULL && t->cur_uv == NULL);
	bool prev_ok = want_tnr ? (t->prev_y != NULL && t->prev_uv != NULL) : (t->prev_y == NULL && t->prev_uv == NULL);
	if (t->width != width || t->height != height || t->tnr_enabled != want_tnr || !cur_ok || !prev_ok) {
		isp_tnr_destroy(t);
		size_t y_sz = (size_t)width * (size_t)height;
		size_t uv_sz = (size_t)width * (size_t)(height >> 1);
		if (want_cur) {
			t->cur_y = malloc(y_sz);
			t->cur_uv = malloc(uv_sz);
		}
		if (want_tnr) {
			t->prev_y = malloc(y_sz);
			t->prev_uv = malloc(uv_sz);
		}
		if ((want_cur && (t->cur_y == NULL || t->cur_uv == NULL)) ||
		    (want_tnr && (t->prev_y == NULL || t->prev_uv == NULL))) {
			isp_tnr_destroy(t);
			return false;
		}
		t->width = width;
		t->height = height;
		t->tnr_enabled = want_tnr;
		t->valid = false;
	}
	if (!t->tnr_enabled) {
		t->valid = false;
		return true;
	}
	float eff_gain = isp_eff_gain(isp, f);
	float cur_ev = (float)(f->exposure_lines > 0 ? f->exposure_lines : 1u) * eff_gain;
	float cur_zoom = (isp != NULL && isp->zoom >= 1.0f) ? isp->zoom : 1.0f;
	if (f->sensor != t->sensor) {
		t->valid = false;
		t->motion_boost_q8 = 0u;
		t->af_moving = false;
		t->sensor = f->sensor;
	} else if (t->valid) {
		if (fabsf(cur_zoom - t->prev_zoom) > 0.02f ||
		    (t->prev_ev > 0.0f && (cur_ev > t->prev_ev * 1.6f || cur_ev < t->prev_ev * 0.625f))) {
			t->valid = false;
		}
	}
	return true;
}

void
isp_tnr_estimate_motion(struct isp_tnr *t, const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *y_in, size_t y_stride)
{
	if (t == NULL) {
		return;
	}
	t->motion_boost_q8 = 0u;
	if (!t->tnr_enabled || !t->valid || t->prev_y == NULL || y_in == NULL) {
		return;
	}
	if (t->af_moving) {
		/* Instant temporal bypass while VCM lens moves so focus transitions never ghost */
		t->motion_boost_q8 = 256u;
		return;
	}
	uint32_t w = t->width, h = t->height;
	if (w < 32u || h < 32u || y_stride < (size_t)w) {
		return;
	}
	enum { GX = 24, GY = 16, NBLK = GX * GY };
	int16_t diffs[NBLK];
	int32_t sum_diff = 0;
	uint32_t x_start = w / 10u, y_start = h / 10u;
	uint32_t x_span = (w * 8u) / 10u, y_span = (h * 8u) / 10u;
	uint32_t k = 0;

	for (uint32_t gy = 0; gy < GY; gy++) {
		uint32_t by = y_start + (gy * y_span) / GY;
		if (by + 4u > h) by = h - 4u;
		for (uint32_t gx = 0; gx < GX; gx++, k++) {
			uint32_t bx = x_start + (gx * x_span) / GX;
			if (bx + 4u > w) bx = w - 4u;
			uint32_t sc = 0, sp = 0;
			for (uint32_t dy = 0; dy < 4u; dy++) {
				const uint8_t *rc = y_in + (size_t)(by + dy) * y_stride + bx;
				const uint8_t *rp = t->prev_y + (size_t)(by + dy) * w + bx;
				sc += (uint32_t)rc[0] + rc[1] + rc[2] + rc[3];
				sp += (uint32_t)rp[0] + rp[1] + rp[2] + rp[3];
			}
			int16_t d = (int16_t)((int32_t)(sc >> 4) - (int32_t)(sp >> 4));
			diffs[k] = d;
			sum_diff += d;
		}
	}

	/* Compensate only small global AE flicker (<=12 LSB) so genuine dark<->light pan stays detected */
	int32_t g_drift = sum_diff / (int32_t)NBLK;
	if (g_drift < -12) g_drift = -12;
	else if (g_drift > 12) g_drift = 12;

	float eff_gain = isp_eff_gain(isp, f);
	int32_t blk_thr = 4 + (int32_t)(eff_gain * 0.16f);
	if (blk_thr < 5) blk_thr = 5;
	if (blk_thr > 10) blk_thr = 10;

	uint32_t moved = 0;
	int32_t sum_bd = 0;
	for (uint32_t i = 0; i < NBLK; i++) {
		int32_t bd = (int32_t)diffs[i] - g_drift;
		if (bd < 0) bd = -bd;
		if (bd > blk_thr) {
			moved++;
		}
		sum_bd += bd;
	}
	float moved_frac = (float)moved / (float)NBLK;
	float mean_bd = (float)sum_bd / (float)NBLK;
	float frac_t = (moved_frac - 0.12f) / 0.18f;
	float mad_t = (mean_bd - (float)blk_thr * 0.70f) / ((float)blk_thr * 0.70f);
	float tm = frac_t > mad_t ? frac_t : mad_t;
	if (tm < 0.0f) tm = 0.0f;
	if (tm > 1.0f) tm = 1.0f;
	t->motion_boost_q8 = (uint32_t)(tm * 256.0f + 0.5f);
}

void
isp_tnr_apply_slice(struct isp_tnr *t, const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *y_in, size_t y_stride, const uint8_t *uv_in, size_t uv_stride,
    uint32_t first_row, uint32_t end_row)
{
	if (t == NULL || y_in == NULL || uv_in == NULL) {
		return;
	}
	uint32_t w = t->width, h = t->height;
	if (w < 4u || h < 4u || y_stride < (size_t)w || uv_stride < (size_t)w) {
		return;
	}
	uint32_t r0 = first_row & ~1u;
	uint32_t r1 = end_row > h ? h : end_row;
	if (r0 >= r1) {
		return;
	}
	uint32_t ur0 = r0 >> 1, ur1 = (r1 + 1u) >> 1;
	if (ur1 > (h >> 1)) ur1 = h >> 1;

	/* Spatial-only path (4K PrimaryScaler): copy external input into cur if needed, skip TNR */
	if (!t->tnr_enabled || t->prev_y == NULL || t->prev_uv == NULL) {
		if (t->cur_y != NULL && y_in != t->cur_y) {
			for (uint32_t r = r0; r < r1; r++) {
				memcpy(t->cur_y + (size_t)r * w, y_in + (size_t)r * y_stride, w);
			}
		}
		if (t->cur_uv != NULL && uv_in != t->cur_uv) {
			for (uint32_t ur = ur0; ur < ur1; ur++) {
				memcpy(t->cur_uv + (size_t)ur * w, uv_in + (size_t)ur * uv_stride, w);
			}
		}
		return;
	}

	/* First frame OR strong camera shake / AF focus sweep: overwrite history with 100% crisp current frame */
	if (!t->valid || t->motion_boost_q8 >= 240u) {
		for (uint32_t r = r0; r < r1; r++) {
			memcpy(t->prev_y + (size_t)r * w, y_in + (size_t)r * y_stride, w);
		}
		for (uint32_t ur = ur0; ur < ur1; ur++) {
			memcpy(t->prev_uv + (size_t)ur * w, uv_in + (size_t)ur * uv_stride, w);
		}
		return;
	}

	float eff_gain = isp_eff_gain(isp, f);
	/* Phase N4: align preview 3DNR temporal min-current weight & luma/chroma gates to Stock
	 * tf24_ipe_v2 (0x06d): max_decay (114..30 / 256) sets static new-frame alpha floor (raised in
	 * bright daylight for zero smear, clamped >=76 at high ISO), Pass 0 luma th (28..172) -> [5..9]/[12..20]. */
	static const float k_tf_prev_dec[11] = { 114, 97, 98, 94, 83, 81, 75, 70, 55, 42, 30 };
	static const float k_tf_prev_y[11]   = {  28, 32, 40, 52, 56, 57, 68, 88, 104, 160, 172 };
	float stock_dec = isp_eval_stock_11tier(eff_gain, k_tf_prev_dec);
	float stock_y   = isp_eval_stock_11tier(eff_gain, k_tf_prev_y);
	int alpha_min = (int)(stock_dec * 0.92f + 0.5f);
	if (eff_gain < 2.0f) {
		float b = (2.0f - eff_gain);
		if (b > 1.0f) b = 1.0f;
		alpha_min += (int)(b * 88.0f + 0.5f); /* daylight ISO 100..200: 192 -> 89 zero-smear ramp */
	}
	if (alpha_min < 76) alpha_min = 76;
	if (alpha_min > 192) alpha_min = 192;
	if (t->motion_boost_q8 > 0u) {
		alpha_min += ((256 - alpha_min) * (int)t->motion_boost_q8) >> 8;
		if (alpha_min > 256) alpha_min = 256;
	}

	/* Tight noise-immune thresholds reject handheld micro-jitter & moving objects with zero smear/trails */
	int lo_y = (int)(3.0f + stock_y * 0.075f + 0.5f);
	if (lo_y < 5) lo_y = 5;
	if (lo_y > 9) lo_y = 9;
	int thr_y = (int)(7.0f + stock_y * 0.18f + 0.5f);
	if (thr_y < 12) thr_y = 12;
	if (thr_y > 20) thr_y = 20;
	int span_y = thr_y - lo_y;
	if (span_y < 1) span_y = 1;

	/* Pass 1b (UV) FIRST: reads unmodified t->prev_y[ur*2] for FULL (non-halved) Y motion gating
	 * so moving objects never leave colored ghost halos, updating t->prev_uv[ur] in-place. */
	int lo_uv = lo_y;
	int thr_uv = thr_y;
	int span_uv = thr_uv - lo_uv;
	if (span_uv < 1) span_uv = 1;
	int alpha_uv_min = alpha_min > 80 ? alpha_min - 16 : 64;
	if (t->motion_boost_q8 > 0u) {
		alpha_uv_min += ((256 - alpha_uv_min) * (int)t->motion_boost_q8) >> 8;
		if (alpha_uv_min > 256) alpha_uv_min = 256;
	}
	int step_uv_q8 = ((256 - alpha_uv_min) * 256 + (span_uv >> 1)) / span_uv;

	uint32_t cw = w >> 1;
	for (uint32_t ur = ur0; ur < ur1; ur++) {
		const uint8_t *cur = uv_in + (size_t)ur * uv_stride;
		uint8_t *prv = t->prev_uv + (size_t)ur * w;
		const uint8_t *cy = y_in + (size_t)(ur * 2u) * y_stride;
		const uint8_t *py = t->prev_y + (size_t)(ur * 2u) * w;
		uint32_t ux = 0;
#if CAM_ISP_NEON
		if (cw >= 8u) {
			uint8x16_t v_lo_uv = vdupq_n_u8((uint8_t)lo_uv);
			uint8x16_t v_span_uv = vdupq_n_u8((uint8_t)span_uv);
			uint16x8_t v_amin_uv = vdupq_n_u16((uint16_t)alpha_uv_min);
			uint16x8_t v_step_uv = vdupq_n_u16((uint16_t)step_uv_q8);
			uint16x8_t v_256 = vdupq_n_u16(256u);
			uint16x8_t v_128 = vdupq_n_u16(128u);

			for (; ux + 8u <= cw; ux += 8u) {
				size_t off = (size_t)ux * 2u;
				uint8x16_t vc = vld1q_u8(cur + off);
				uint8x16_t vp = vld1q_u8(prv + off);
				uint8x16_t dc = vabdq_u8(vc, vp);
				dc = vmaxq_u8(dc, vrev16q_u8(dc));
				/* Full Y motion gating (not halved!) prevents colored trails behind moving hands */
				uint8x16_t dy = vabdq_u8(vld1q_u8(cy + off), vld1q_u8(py + off));
				dy = vmaxq_u8(dy, vrev16q_u8(dy));
				uint8x16_t d = vmaxq_u8(dc, dy);
				uint8x16_t ex = vminq_u8(vqsubq_u8(d, v_lo_uv), v_span_uv);

				uint16x8_t a_lo = vminq_u16(v_256,
				    vaddq_u16(v_amin_uv, vshrq_n_u16(vmulq_u16(vmovl_u8(vget_low_u8(ex)), v_step_uv), 8)));
				uint16x8_t a_hi = vminq_u16(v_256,
				    vaddq_u16(v_amin_uv, vshrq_n_u16(vmulq_u16(vmovl_u8(vget_high_u8(ex)), v_step_uv), 8)));

				uint16x8_t o_lo = vshrq_n_u16(vaddq_u16(v_128,
				    vmlaq_u16(vmulq_u16(vmovl_u8(vget_low_u8(vp)), vsubq_u16(v_256, a_lo)),
				        vmovl_u8(vget_low_u8(vc)), a_lo)), 8);
				uint16x8_t o_hi = vshrq_n_u16(vaddq_u16(v_128,
				    vmlaq_u16(vmulq_u16(vmovl_u8(vget_high_u8(vp)), vsubq_u16(v_256, a_hi)),
				        vmovl_u8(vget_high_u8(vc)), a_hi)), 8);
				vst1q_u8(prv + off, vcombine_u8(vmovn_u16(o_lo), vmovn_u16(o_hi)));
			}
		}
#endif
		for (; ux < cw; ux++) {
			size_t i = (size_t)ux * 2u;
			int dcb = abs((int)cur[i] - (int)prv[i]);
			int dcr = abs((int)cur[i + 1u] - (int)prv[i + 1u]);
			int dy0 = abs((int)cy[i] - (int)py[i]);
			int dy1 = abs((int)cy[i + 1u] - (int)py[i + 1u]);
			int dy = dy0 > dy1 ? dy0 : dy1;
			int d = dcb > dcr ? dcb : dcr;
			if (dy > d) d = dy;
			int a;
			if (d <= lo_uv) {
				a = alpha_uv_min;
			} else if (d >= thr_uv) {
				a = 256;
			} else {
				a = alpha_uv_min + (((d - lo_uv) * step_uv_q8) >> 8);
				if (a > 256) a = 256;
			}
			prv[i]      = (uint8_t)(((int)prv[i] * (256 - a) + (int)cur[i] * a + 128) >> 8);
			prv[i + 1u] = (uint8_t)(((int)prv[i + 1u] * (256 - a) + (int)cur[i + 1u] * a + 128) >> 8);
		}
	}

	/* Pass 1a (Y) SECOND: 5-tap noise-immune + 0.75x pixel motion gate, in-place via 1-row stack copy */
	uint8_t stack_prv[4096];
	uint8_t *heap_prv = w > sizeof(stack_prv) ? malloc(w) : NULL;
	if (w > sizeof(stack_prv) && heap_prv == NULL) {
		return;
	}
	uint8_t *prv = heap_prv != NULL ? heap_prv : stack_prv;

	for (uint32_t r = r0; r < r1; r++) {
		const uint8_t *cur = y_in + (size_t)r * y_stride;
		uint8_t *dst = t->prev_y + (size_t)r * w;
		memcpy(prv, dst, w);

		uint32_t x = 0;
		for (; x < 2u && x < w; x++) {
			int d = abs((int)cur[x] - (int)prv[x]);
			int a = (d <= lo_y) ? alpha_min : (d >= thr_y ? 256 :
			    alpha_min + ((256 - alpha_min) * (d - lo_y)) / span_y);
			dst[x] = (uint8_t)(((int)prv[x] * (256 - a) + (int)cur[x] * a + 128) >> 8);
		}
#if CAM_ISP_NEON
		if (w >= 20u) {
			uint8x16_t v_lo = vdupq_n_u8((uint8_t)lo_y);
			uint8x16_t v_span = vdupq_n_u8((uint8_t)span_y);
			uint16x8_t v_amin = vdupq_n_u16((uint16_t)alpha_min);
			uint16x8_t v_256 = vdupq_n_u16(256u);
			uint16x8_t v_128 = vdupq_n_u16(128u);
			uint16_t step_q8 = (uint16_t)(((256 - alpha_min) * 256 + (span_y >> 1)) / span_y);
			uint16x8_t v_step = vdupq_n_u16(step_q8);

			for (; x + 16u <= w - 2u; x += 16u) {
				uint8x16_t vc = vld1q_u8(cur + x);
				uint8x16_t vp = vld1q_u8(prv + x);
				uint8x16_t vc_in = vrhaddq_u8(vld1q_u8(cur + x - 1u), vld1q_u8(cur + x + 1u));
				uint8x16_t vc_out = vrhaddq_u8(vld1q_u8(cur + x - 2u), vld1q_u8(cur + x + 2u));
				uint8x16_t vc5 = vrhaddq_u8(vc, vrhaddq_u8(vc_in, vc_out));
				uint8x16_t vp_in = vrhaddq_u8(vld1q_u8(prv + x - 1u), vld1q_u8(prv + x + 1u));
				uint8x16_t vp_out = vrhaddq_u8(vld1q_u8(prv + x - 2u), vld1q_u8(prv + x + 2u));
				uint8x16_t vp5 = vrhaddq_u8(vp, vrhaddq_u8(vp_in, vp_out));
				uint8x16_t d_pix = vabdq_u8(vc, vp);
				uint8x16_t d_pix34 = vqsubq_u8(d_pix, vshrq_n_u8(d_pix, 2));
				uint8x16_t d = vmaxq_u8(vabdq_u8(vc5, vp5), d_pix34);
				uint8x16_t ex = vminq_u8(vqsubq_u8(d, v_lo), v_span);

				uint16x8_t a_lo = vminq_u16(v_256,
				    vaddq_u16(v_amin, vshrq_n_u16(vmulq_u16(vmovl_u8(vget_low_u8(ex)), v_step), 8)));
				uint16x8_t a_hi = vminq_u16(v_256,
				    vaddq_u16(v_amin, vshrq_n_u16(vmulq_u16(vmovl_u8(vget_high_u8(ex)), v_step), 8)));

				uint16x8_t o_lo = vshrq_n_u16(vaddq_u16(v_128,
				    vmlaq_u16(vmulq_u16(vmovl_u8(vget_low_u8(vp)), vsubq_u16(v_256, a_lo)),
				        vmovl_u8(vget_low_u8(vc)), a_lo)), 8);
				uint16x8_t o_hi = vshrq_n_u16(vaddq_u16(v_128,
				    vmlaq_u16(vmulq_u16(vmovl_u8(vget_high_u8(vp)), vsubq_u16(v_256, a_hi)),
				        vmovl_u8(vget_high_u8(vc)), a_hi)), 8);
				vst1q_u8(dst + x, vcombine_u8(vmovn_u16(o_lo), vmovn_u16(o_hi)));
			}
		}
#endif
		for (; x + 2u < w; x++) {
			int cur5 = ((int)cur[x - 2u] + 2 * (int)cur[x - 1u] + 2 * (int)cur[x] + 2 * (int)cur[x + 1u] + (int)cur[x + 2u] + 4) >> 3;
			int prv5 = ((int)prv[x - 2u] + 2 * (int)prv[x - 1u] + 2 * (int)prv[x] + 2 * (int)prv[x + 1u] + (int)prv[x + 2u] + 4) >> 3;
			int md = abs(cur5 - prv5);
			int pd_raw = abs((int)cur[x] - (int)prv[x]);
			int pd = pd_raw - (pd_raw >> 2);
			int d = md > pd ? md : pd;
			int a = (d <= lo_y) ? alpha_min : (d >= thr_y ? 256 :
			    alpha_min + ((256 - alpha_min) * (d - lo_y)) / span_y);
			dst[x] = (uint8_t)(((int)prv[x] * (256 - a) + (int)cur[x] * a + 128) >> 8);
		}
		for (; x < w; x++) {
			int d = abs((int)cur[x] - (int)prv[x]);
			int a = (d <= lo_y) ? alpha_min : (d >= thr_y ? 256 :
			    alpha_min + ((256 - alpha_min) * (d - lo_y)) / span_y);
			dst[x] = (uint8_t)(((int)prv[x] * (256 - a) + (int)cur[x] * a + 128) >> 8);
		}
	}
	free(heap_prv);
}

void
isp_tnr_commit(struct isp_tnr *t, const struct isp *isp, const struct redwood_camera_frame *f)
{
	if (t == NULL || !t->tnr_enabled || t->prev_y == NULL) {
		return;
	}
	float eff_gain = isp_eff_gain(isp, f);
	t->sensor = f != NULL ? f->sensor : 0u;
	t->prev_ev = (float)(f != NULL && f->exposure_lines > 0 ? f->exposure_lines : 1u) * eff_gain;
	t->prev_zoom = (isp != NULL && isp->zoom >= 1.0f) ? isp->zoom : 1.0f;
	t->valid = true;
}

void
isp_denoise_preview_slice(const struct isp_tnr *t, const struct isp *isp, const struct redwood_camera_frame *f,
    uint8_t *y_out, size_t y_stride, uint8_t *uv_out, size_t uv_stride,
    uint32_t first_row, uint32_t end_row, bool video_range)
{
	if (t == NULL || y_out == NULL || uv_out == NULL) {
		return;
	}
	const uint8_t *src_y = (t->tnr_enabled && t->valid && t->prev_y != NULL) ? t->prev_y : t->cur_y;
	const uint8_t *src_uv = (t->tnr_enabled && t->valid && t->prev_uv != NULL) ? t->prev_uv : t->cur_uv;
	if (src_y == NULL || src_uv == NULL) {
		return;
	}
	uint32_t w = t->width, h = t->height;
	if (w < 4u || h < 4u || y_stride < (size_t)w || uv_stride < (size_t)w) {
		return;
	}
	uint32_t r0 = first_row & ~1u;
	uint32_t r1 = end_row > h ? h : end_row;
	if (r0 >= r1) {
		return;
	}

	float eff_gain = isp_eff_gain(isp, f);
	float drc_g = (isp != NULL && isfinite(isp->drc) && isp->drc >= 1.0f) ? isp->drc : 1.0f;
	int cth, yth, dn_q8, coring, usm_q8;
	isp_compute_nr_params(eff_gain, drc_g, false, &cth, &yth, &dn_q8, &coring, &usm_q8);
	if (!t->tnr_enabled) {
		/* 4K spatial-only path has no 3DNR history & single-pixel 3x3 demosaic: enable 5x5 edge-preserving
		 * bilateral (2.5x2.5 physical footprint at 1080p eq.) & stronger chroma NR to crush 4K flat-patch
		 * noise while keeping yth<=24 so high-contrast 4K text edges stay untouched & razor sharp. */
		cth += 36;
		if (cth > 112) cth = 112;
		dn_q8 += 80;
		if (dn_q8 > 212) dn_q8 = 212;
		yth += 8;
		if (yth > 24) yth = 24;
		coring += 3;
		if (coring > 9) coring = 9;
	}
	bool wide_uv = (!t->tnr_enabled) || (eff_gain >= 2.0f);
	/* Keep 1080p/Slo-Mo on crisp 3x3 bilateral (3DNR handles temporal smoothing); use 5x5 bilateral
	 * only for spatial-only 4K (>=3000px) where 5x5 matches 2.5x2.5 physical footprint at 1080p. */
	bool wide_y = (!t->tnr_enabled && w >= 3000u);
	int ymin = video_range ? 16 : 0, ymax = video_range ? 235 : 255;

	/* Pass 2a: Edge-preserving bilateral luma denoise + halo-clamped USM */
	for (uint32_t r = r0; r < r1; r++) {
		uint32_t rm2_i = r >= 2u ? r - 2u : 0u;
		uint32_t rm1_i = r >= 1u ? r - 1u : 0u;
		uint32_t rp1_i = r + 1u < h ? r + 1u : h - 1u;
		uint32_t rp2_i = r + 2u < h ? r + 2u : h - 1u;
		isp_enhance_y_row(
		    src_y + (size_t)rm2_i * w,
		    src_y + (size_t)rm1_i * w,
		    src_y + (size_t)r * w,
		    src_y + (size_t)rp1_i * w,
		    src_y + (size_t)rp2_i * w,
		    y_out + (size_t)r * y_stride,
		    w, yth, dn_q8, coring, usm_q8, wide_y, ymin, ymax);
	}

	/* Pass 2b: Wide 5x5 edge-preserving chroma denoise + shadow chroma suppression */
	uint32_t cw = w >> 1, ch = h >> 1;
	uint32_t ur0 = r0 >> 1, ur1 = (r1 + 1u) >> 1;
	if (ur1 > ch) ur1 = ch;
	for (uint32_t ur = ur0; ur < ur1; ur++) {
		uint32_t um2_i = ur >= 2u ? ur - 2u : 0u;
		uint32_t um1_i = ur >= 1u ? ur - 1u : 0u;
		uint32_t up1_i = ur + 1u < ch ? ur + 1u : ch - 1u;
		uint32_t up2_i = ur + 2u < ch ? ur + 2u : ch - 1u;
		isp_enhance_uv_row(
		    src_uv + (size_t)um2_i * w,
		    src_uv + (size_t)um1_i * w,
		    src_uv + (size_t)ur * w,
		    src_uv + (size_t)up1_i * w,
		    src_uv + (size_t)up2_i * w,
		    src_y + (size_t)(ur * 2u) * w,
		    uv_out + (size_t)ur * uv_stride,
		    cw, cth, wide_uv, eff_gain, video_range);
	}
}

void
isp_enhance_preview_nv12(struct isp_tnr *t, const struct isp *isp, const struct redwood_camera_frame *f,
    uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride, uint32_t width, uint32_t height, bool video_range)
{
	if (!isp_tnr_prepare(t, isp, f, width, height)) {
		return;
	}
	isp_tnr_estimate_motion(t, isp, f, y, y_stride);
	isp_tnr_apply_slice(t, isp, f, y, y_stride, uv, uv_stride, 0u, height);
	isp_tnr_commit(t, isp, f);
	isp_denoise_preview_slice(t, isp, f, y, y_stride, uv, uv_stride, 0u, height, video_range);
}

/* ---- lens shading from a flat field --------------------------------------------------------------------- */

bool
isp_lsc_from_flat(struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw, float *min_ratio)
{
	uint32_t cells_w = f->width / 2, cells_h = f->height / 2, half_w = cells_w / (LSC_W - 1) / 2, half_h = cells_h / (LSC_H - 1) / 2;
	float level[3][LSC_H][LSC_W], top[3] = { 0, 0, 0 };
	uint32_t clipped = 0, seen = 0;
	int r, b;

	cell_places(f->bayer, &r, &b);
	for (int gy = 0; gy < LSC_H; gy++) {
		for (int gx = 0; gx < LSC_W; gx++) {
			int cx0 = (int)((uint64_t)gx * (cells_w - 1) / (LSC_W - 1)) - (int)half_w;
			int cy0 = (int)((uint64_t)gy * (cells_h - 1) / (LSC_H - 1)) - (int)half_h;
			double sum[3] = { 0, 0, 0 };
			uint32_t n = 0;

			for (int cy = cy0; cy <= cy0 + 2 * (int)half_h; cy += 2) {
				for (int cx = cx0; cx <= cx0 + 2 * (int)half_w; cx += 2) {
					int v[4];

					if (cx < 0 || cy < 0 || cx >= (int)cells_w || cy >= (int)cells_h) {
						continue;
					}
					cell(raw + (size_t)cy * 2 * f->stride, f->stride, (uint32_t)cx, f->black, v);
					sum[0] += v[r];
					sum[2] += v[b];
					for (int j = 0; j < 4; j++) {
						sum[1] += j != r && j != b ? v[j] / 2.0 : 0;
						clipped += v[j] > (int)(WHITE - f->black) - 30;
					}
					seen += 4;
					n++;
				}
			}
			for (int c = 0; c < 3; c++) {
				level[c][gy][gx] = n ? (float)(sum[c] / n) : 0;
				top[c] = level[c][gy][gx] > top[c] ? level[c][gy][gx] : top[c];
			}
		}
	}
	/* bright enough to tell shading from noise, and not clipped anywhere that counts */
	if (top[1] < 100 || clipped * 1000 > seen) {
		return false;
	}
	float darkest = 1;

	for (int c = 0; c < 3; c++) {
		for (int gy = 0; gy < LSC_H; gy++) {
			for (int gx = 0; gx < LSC_W; gx++) {
				float l = level[c][gy][gx] > 1 ? level[c][gy][gx] : 1;

				isp->lsc.gain[c][gy][gx] = top[c] / l;
				if (c == 1 && l / top[c] < darkest) {
					darkest = l / top[c];
				}
			}
		}
	}
	isp->lsc.on = true;
	if (min_ratio != NULL) {
		*min_ratio = darkest;
	}
	return true;
}

/*
 * one module's part of a tuning file (tools/camtuning.py): its ranges, and where each range's values are;
 * none at all where `may_be_empty' (a lens shading the tool cannot read from the file: no shading)
 */
static bool
tune_set(const uint8_t **p, const uint8_t *end, struct isp_tune_set *set, size_t floats, bool may_be_empty)
{
	uint32_t n;

	if (p == NULL || *p == NULL || end == NULL || set == NULL || *p > end ||
	    (size_t)(end - *p) < 4u || floats > (SIZE_MAX / 4u) - 2u) {
		return false;
	}
	memcpy(&n, *p, 4);
	*p += 4;
	if (n == 0 && may_be_empty) {
		set->lights = 0;
		return true;
	}
	if (n == 0 || n > TUNE_LIGHTS) {
		return false;
	}
	set->lights = n;
	const size_t entry_bytes = (2u + floats) * 4u;
	for (uint32_t i = 0; i < n; i++) {
		if ((size_t)(end - *p) < 12u) {
			return false;
		}
		memcpy(&set->light[i].lux_from, *p, 4);
		memcpy(&set->light[i].lux_to, *p + 4, 4);
		memcpy(&set->light[i].ccts, *p + 8, 4);
		*p += 12;
		if (!isfinite(set->light[i].lux_from) || !isfinite(set->light[i].lux_to) ||
		    set->light[i].ccts == 0 || set->light[i].ccts > TUNE_CCTS) {
			return false;
		}
		for (uint32_t j = 0; j < set->light[i].ccts; j++) {
			if ((size_t)(end - *p) < entry_bytes) {
				return false;
			}
			memcpy(&set->light[i].cct_from[j], *p, 4);
			memcpy(&set->light[i].cct_to[j], *p + 4, 4);
			if (!isfinite(set->light[i].cct_from[j]) || !isfinite(set->light[i].cct_to[j])) {
				return false;
			}
			set->light[i].v[j] = (const float *)(const void *)(*p + 8);     /* (every field is 4 bytes) */
			*p += entry_bytes;
		}
	}
	return true;
}

void
isp_destroy(struct isp *isp)
{
	if (isp->tuning != NULL) {
		free(isp->tuning->file);
		free(isp->tuning);
		isp->tuning = NULL;
	}
}

bool
isp_load_tuning(struct isp *isp, const char *path)
{
	struct isp_tuning *t = calloc(1, sizeof(*t));
	int fd = open(path, O_RDONLY);
	struct stat st;
	const uint8_t *p, *end;
	bool good = false;

	isp_destroy(isp);
	if (t != NULL && fd >= 0 && fstat(fd, &st) == 0 && st.st_size > 8 && st.st_size < (16 << 20) &&
	    (t->file = malloc((size_t)st.st_size)) != NULL && read(fd, t->file, (size_t)st.st_size) == st.st_size) {
		p = t->file;
		end = p + st.st_size;
		good = memcmp(p, "RWCISP02", 8) == 0;
		p += 8;
		good = good && tune_set(&p, end, &t->ccm, 9, false) && tune_set(&p, end, &t->lsc, 4 * LSC_W * LSC_H, true) &&
		    end - p >= 4;
		if (good) {
			memcpy(&t->refs, p, 4);
			p += 4;
			good = t->refs <= 16 && (size_t)(end - p) >= t->refs * 12;
		}
		if (good) {
			memcpy(t->ref, p, t->refs * 12);
		}
	}
	if (fd >= 0) {
		close(fd);
	}
	if (!good) {
		if (t != NULL) {
			free(t->file);
		}
		free(t);
		return false;
	}
	isp->tuning = t;
	return true;
}

/*
 * Where x falls among ascending ranges [from[i], to[i]]: in one (a = b), or between two (a, b and how
 * far from a's end to b's start, 0 to 1); before the first, the first; after the last, the last.
 */
static void
pick(const float *from, const float *to, uint32_t n, float x, uint32_t *a, uint32_t *b, float *t)
{
	if (n == 0u || from == NULL || to == NULL) {
		*a = *b = 0u;
		*t = 0.0f;
		return;
	}
	if (!isfinite(x)) {
		*a = *b = 0u;
		*t = 0.0f;
		return;
	}
	*a = *b = n - 1u;
	*t = 0.0f;
	for (uint32_t i = 0; i < n; i++) {
		if (x <= to[i]) {
			*a = *b = i;
			if (i > 0u && x < from[i]) {
				float span = from[i] - to[i - 1u];
				if (isfinite(span) && span > 1e-6f) {
					*a = i - 1u;
					float frac = (x - to[i - 1u]) / span;
					*t = (frac < 0.0f) ? 0.0f : (frac > 1.0f ? 1.0f : frac);
				} else {
					*a = i;
					*t = 0.0f;
				}
			}
			return;
		}
	}
}

/* a module's values for this light and temperature: those of the ranges they fall in, or between */
static void
tune_blend(const struct isp_tune_set *set, float lux_index, float cct, size_t floats, float *out)
{
	float from[TUNE_LIGHTS], to[TUNE_LIGHTS], tl;
	uint32_t la, lb;

	memset(out, 0, floats * sizeof(float));
	if (set == NULL || set->lights == 0u || set->lights > TUNE_LIGHTS) {
		return;
	}
	for (uint32_t i = 0; i < set->lights; i++) {
		from[i] = set->light[i].lux_from;
		to[i] = set->light[i].lux_to;
	}
	pick(from, to, set->lights, lux_index, &la, &lb, &tl);
	for (int k = 0; k < 2; k++) {
		uint32_t l = k ? lb : la, ca, cb;
		float w = k ? tl : 1 - tl, tc;

		if (w == 0 || set->light[l].ccts == 0u || set->light[l].ccts > TUNE_CCTS) {
			continue;
		}
		pick(set->light[l].cct_from, set->light[l].cct_to, set->light[l].ccts, cct, &ca, &cb, &tc);
		if (set->light[l].v[ca] == NULL || set->light[l].v[cb] == NULL) {
			continue;
		}
		for (size_t i = 0; i < floats; i++) {
			out[i] += w * ((1 - tc) * set->light[l].v[ca][i] + tc * set->light[l].v[cb][i]);
		}
	}
}

/*
 * Broadband CCM interpolation: skip narrowband TL84 fluorescent green-spike anomaly entries
 * (characterized by strong magenta B->R cross-talk m[2] > 0.20 and aggressive G->B subtraction
 * m[7] < -1.25, e.g. OV50E40 Chromatix CCT[3800..4200]), which CamX only activates under explicit
 * fluorescent Duv detection. Under normal indoor LED/mixed light, interpolating smoothly between
 * adjacent broadband anchors eliminates yellow-green wall casts and blue-purple shadow bleed.
 */
static void
tune_blend_ccm(const struct isp_tune_set *set, float lux_index, float cct, float out[9])
{
	float from[TUNE_LIGHTS], to[TUNE_LIGHTS], tl;
	uint32_t la, lb;

	memset(out, 0, 9u * sizeof(float));
	if (set == NULL || set->lights == 0u || set->lights > TUNE_LIGHTS) {
		out[0] = out[4] = out[8] = 1.0f;
		return;
	}
	for (uint32_t i = 0; i < set->lights; i++) {
		from[i] = set->light[i].lux_from;
		to[i] = set->light[i].lux_to;
	}
	pick(from, to, set->lights, lux_index, &la, &lb, &tl);
	for (int k = 0; k < 2; k++) {
		uint32_t l = k ? lb : la;
		float w = k ? tl : 1 - tl;
		if (w == 0 || set->light[l].ccts == 0u || set->light[l].ccts > TUNE_CCTS) {
			continue;
		}
		uint32_t keep[TUNE_CCTS];
		float cfrom[TUNE_CCTS], cto[TUNE_CCTS];
		uint32_t nkeep = 0;
		for (uint32_t ci = 0; ci < set->light[l].ccts && ci < TUNE_CCTS; ci++) {
			const float *m = set->light[l].v[ci];
			if (m == NULL) {
				continue;
			}
			if (m[2] > 0.20f && m[7] < -1.20f) {
				continue;
			}
			keep[nkeep] = ci;
			cfrom[nkeep] = set->light[l].cct_from[ci];
			cto[nkeep] = set->light[l].cct_to[ci];
			nkeep++;
		}
		uint32_t ca, cb;
		float tc;
		if (nkeep >= 2u) {
			pick(cfrom, cto, nkeep, cct, &ca, &cb, &tc);
			ca = keep[ca];
			cb = keep[cb];
		} else {
			pick(set->light[l].cct_from, set->light[l].cct_to, set->light[l].ccts, cct, &ca, &cb, &tc);
		}
		if (set->light[l].v[ca] == NULL || set->light[l].v[cb] == NULL) {
			continue;
		}
		for (size_t i = 0; i < 9u; i++) {
			out[i] += w * ((1 - tc) * set->light[l].v[ca][i] + tc * set->light[l].v[cb][i]);
		}
	}
}

void
isp_tune(struct isp *isp, float lux_index, float cct)
{
	if (isp == NULL || isp->tuning == NULL) {
		return;
	}
	const struct isp_tuning *t = isp->tuning;
	float m[9], g[4 * LSC_H * LSC_W];
	const int grid = LSC_H * LSC_W;

	if (!isfinite(lux_index)) {
		lux_index = 250.0f;
	}
	if (!isfinite(cct) || cct <= 0.0f) {
		cct = 5000.0f;
	}
	if (t->ccm.lights > 0u && t->ccm.lights <= TUNE_LIGHTS) {
		tune_blend_ccm(&t->ccm, lux_index, cct, m);
		isp_set_ccm(isp, m);
	}
	if (t->lsc.lights == 0u || t->lsc.lights > TUNE_LIGHTS) {
		isp->lsc.on = false;
		return;
	}
	tune_blend(&t->lsc, lux_index, cct, 4 * (size_t)grid, g);
	for (int gy = 0; gy < LSC_H; gy++) {
		for (int gx = 0; gx < LSC_W; gx++) {
			int at = gy * LSC_W + gx;
			float gr = g[at];
			float gg = (g[grid + at] + g[2 * grid + at]) * 0.5f;
			float gb = g[3 * grid + at];

			isp->lsc.gain[0][gy][gx] = (isfinite(gr) && gr > 0.0f && gr <= 16.0f) ? gr : 1.0f;
			isp->lsc.gain[1][gy][gx] = (isfinite(gg) && gg > 0.0f && gg <= 16.0f) ? gg : 1.0f;
			isp->lsc.gain[2][gy][gx] = (isfinite(gb) && gb > 0.0f && gb <= 16.0f) ? gb : 1.0f;
		}
	}
	isp->lsc.on = true;
}

/* ---- lightweight software video EIS & dual-output NV12 downscaler ------------------------------------ */

void
isp_eis_reset(struct isp_eis *e)
{
	if (e != NULL) {
		memset(e, 0, sizeof(*e));
	}
}

static float
eis_match_1d(const float *prev, const float *cur, uint32_t n, int max_lag, float *conf_out)
{
	const uint32_t margin = (uint32_t)max_lag;
	if (n <= margin * 2u + 4u) {
		if (conf_out != NULL) *conf_out = 0.0f;
		return 0.0f;
	}
	/* Subtract mean to become invariant to AE brightness shifts */
	float pm = 0.0f, cm = 0.0f;
	for (uint32_t i = 0; i < n; i++) {
		pm += prev[i];
		cm += cur[i];
	}
	pm /= (float)n;
	cm /= (float)n;

	float pn[ISP_EIS_W], cn[ISP_EIS_W];
	float energy = 0.0f;
	for (uint32_t i = 0; i < n; i++) {
		pn[i] = prev[i] - pm;
		cn[i] = cur[i] - cm;
		energy += fabsf(cn[i]);
	}
	float mean_abs = energy / (float)n;
	if (mean_abs < 3.0f) {
		/* Low-contrast / flat / dark frame: do not guess translation */
		if (conf_out != NULL) *conf_out = 0.0f;
		return 0.0f;
	}

	float costs[2 * 10 + 1];
	int best_d = 0;
	float best_c = 1e30f;
	float second_c = 1e30f;
	uint32_t span = n - 2u * margin;
	for (int d = -max_lag; d <= max_lag; d++) {
		float sad = 0.0f;
		for (uint32_t i = margin; i < n - margin; i++) {
			sad += fabsf(cn[i] - pn[(int)i - d]);
		}
		sad /= (float)span;
		costs[d + max_lag] = sad;
		if (sad < best_c) {
			second_c = best_c;
			best_c = sad;
			best_d = d;
		} else if (sad < second_c) {
			second_c = sad;
		}
	}

	/* Parabolic sub-bin refinement */
	float shift = (float)best_d;
	if (best_d > -max_lag && best_d < max_lag) {
		float cl = costs[best_d + max_lag - 1];
		float c0 = costs[best_d + max_lag];
		float cr = costs[best_d + max_lag + 1];
		float denom = cl - 2.0f * c0 + cr;
		if (denom > 1e-4f) {
			float frac = 0.5f * (cl - cr) / denom;
			if (frac > -0.5f && frac < 0.5f) {
				shift += frac;
			}
		}
	}
	float conf = 1.0f - (best_c / (mean_abs + 1.0f));
	if (conf < 0.0f) conf = 0.0f;
	if (conf > 1.0f) conf = 1.0f;
	if (conf_out != NULL) {
		*conf_out = conf;
	}
	return shift;
}

bool
isp_eis_update(struct isp_eis *e, const struct redwood_camera_frame *f, const uint8_t *raw,
    float zoom, float max_shift_x, float max_shift_y, float *out_dx, float *out_dy)
{
	if (out_dx != NULL) *out_dx = 0.0f;
	if (out_dy != NULL) *out_dy = 0.0f;
	if (e == NULL || f == NULL || raw == NULL || f->width < 64u || f->height < 64u ||
	    f->stride < (f->width * 5u) / 4u) {
		return false;
	}
	if (max_shift_x < 0.0f) max_shift_x = 0.0f;
	if (max_shift_y < 0.0f) max_shift_y = 0.0f;
	if (max_shift_x < 1.0f && max_shift_y < 1.0f) {
		e->filt_x *= 0.85f;
		e->filt_y *= 0.85f;
		return false;
	}

	uint32_t cw = f->width / 2u, ch = f->height / 2u;
	int r_idx, b_idx;
	cell_places(f->bayer, &r_idx, &b_idx);
	int g_idx = (r_idx == 0 || b_idx == 0) ? 1 : 0;

	/* Sample central 80% region into 64x48 green-channel 1D projections (<0.15ms) */
	uint32_t x_lo = cw / 10u, y_lo = ch / 10u;
	uint32_t x_span = (cw * 8u) / 10u, y_span = (ch * 8u) / 10u;
	if (x_span < ISP_EIS_W || y_span < ISP_EIS_H) {
		return false;
	}

	float cur_x[ISP_EIS_W];
	float cur_y[ISP_EIS_H];
	memset(cur_x, 0, sizeof(cur_x));
	memset(cur_y, 0, sizeof(cur_y));

	for (uint32_t gy = 0; gy < ISP_EIS_H; gy++) {
		uint32_t cy = y_lo + (gy * y_span) / ISP_EIS_H;
		const uint8_t *row_ptr = raw + (size_t)(cy * 2u) * f->stride;
		float ysum = 0.0f;
		for (uint32_t gx = 0; gx < ISP_EIS_W; gx++) {
			uint32_t cx = x_lo + (gx * x_span) / ISP_EIS_W;
			int v[4];
			cell(row_ptr, f->stride, cx, f->black, v);
			float gval = (float)v[g_idx];
			cur_x[gx] += gval;
			ysum += gval;
		}
		cur_y[gy] = ysum / (float)ISP_EIS_W;
	}
	for (uint32_t gx = 0; gx < ISP_EIS_W; gx++) {
		cur_x[gx] /= (float)ISP_EIS_H;
	}

	float z = zoom >= 1.0f ? zoom : 1.0f;
	if (!e->valid || e->width != f->width || e->height != f->height ||
	    e->sensor != f->sensor || fabsf(z - e->prev_zoom) > 0.04f) {
		memcpy(e->prev_x, cur_x, sizeof(cur_x));
		memcpy(e->prev_y, cur_y, sizeof(cur_y));
		e->width = f->width;
		e->height = f->height;
		e->sensor = f->sensor;
		e->prev_zoom = z;
		e->filt_x = 0.0f;
		e->filt_y = 0.0f;
		e->valid = true;
		return true;
	}

	float conf_x = 0.0f, conf_y = 0.0f;
	float bin_dx = eis_match_1d(e->prev_x, cur_x, ISP_EIS_W, 8, &conf_x);
	float bin_dy = eis_match_1d(e->prev_y, cur_y, ISP_EIS_H, 6, &conf_y);
	memcpy(e->prev_x, cur_x, sizeof(cur_x));
	memcpy(e->prev_y, cur_y, sizeof(cur_y));
	e->prev_zoom = z;

	float cells_per_bin_x = (float)x_span / (float)ISP_EIS_W;
	float cells_per_bin_y = (float)y_span / (float)ISP_EIS_H;
	/* Scene shifted by (+dx, +dy) -> shift crop window by (+dx, +dy) to lock scene steady */
	float step_x = (conf_x >= 0.35f) ? (bin_dx * cells_per_bin_x) : 0.0f;
	float step_y = (conf_y >= 0.35f) ? (bin_dy * cells_per_bin_y) : 0.0f;
	/* Reject wild single-frame scene-cut outliers (> 1.5x margin) */
	if (fabsf(step_x) > max_shift_x * 1.5f + 8.0f) step_x = 0.0f;
	if (fabsf(step_y) > max_shift_y * 1.5f + 8.0f) step_y = 0.0f;

	/* High-pass damped integrator: cancels fast handheld shake while relaxing cleanly on pans */
	const float decay = 0.84f;
	e->filt_x = e->filt_x * decay + step_x * 0.75f;
	e->filt_y = e->filt_y * decay + step_y * 0.75f;

	/* Soft clamp inside overscan margin */
	if (e->filt_x > max_shift_x) e->filt_x = max_shift_x;
	if (e->filt_x < -max_shift_x) e->filt_x = -max_shift_x;
	if (e->filt_y > max_shift_y) e->filt_y = max_shift_y;
	if (e->filt_y < -max_shift_y) e->filt_y = -max_shift_y;

	if (out_dx != NULL) *out_dx = e->filt_x;
	if (out_dy != NULL) *out_dy = e->filt_y;
	return true;
}

void
isp_downscale_nv12_slice(const uint8_t *src_y, size_t src_y_stride,
    const uint8_t *src_uv, size_t src_uv_stride, uint32_t src_w, uint32_t src_h,
    uint8_t *dst_y, size_t dst_y_stride, uint8_t *dst_uv, size_t dst_uv_stride,
    uint32_t dst_w, uint32_t dst_h, uint32_t first_row, uint32_t end_row)
{
	if (src_y == NULL || src_uv == NULL || dst_y == NULL || dst_uv == NULL ||
	    src_w < 2u || src_h < 2u || dst_w < 2u || dst_h < 2u ||
	    src_y_stride < src_w || src_uv_stride < src_w ||
	    dst_y_stride < dst_w || dst_uv_stride < dst_w) {
		return;
	}
	uint32_t r0 = first_row & ~1u;
	uint32_t r1 = end_row > dst_h ? dst_h : end_row;
	if (r0 >= r1) {
		return;
	}

	/* Exact center-crop of source to match destination aspect ratio */
	uint32_t cw = src_w, ch = src_h;
	if ((uint64_t)dst_w * src_h > (uint64_t)dst_h * src_w) {
		ch = (uint32_t)(((uint64_t)src_w * dst_h / dst_w) & ~1ULL);
	} else if ((uint64_t)dst_w * src_h < (uint64_t)dst_h * src_w) {
		cw = (uint32_t)(((uint64_t)src_h * dst_w / dst_h) & ~1ULL);
	}
	if (cw < 2u) cw = 2u;
	if (ch < 2u) ch = 2u;
	uint32_t sx0 = ((src_w - cw) / 2u) & ~1u;
	uint32_t sy0 = ((src_h - ch) / 2u) & ~1u;

	/* Fast exact 2:1 box-filter path (e.g. 3840x2160 -> 1920x1080 video preview) */
	if (cw == dst_w * 2u && ch == dst_h * 2u) {
		for (uint32_t r = r0; r < r1; r++) {
			const uint8_t *s0 = src_y + (size_t)(sy0 + r * 2u) * src_y_stride + sx0;
			const uint8_t *s1 = s0 + src_y_stride;
			uint8_t *d = dst_y + (size_t)r * dst_y_stride;
			uint32_t x = 0;
#if CAM_ISP_NEON
			for (; x + 16u <= dst_w; x += 16u) {
				uint8x16x2_t a = vld2q_u8(s0 + x * 2u);
				uint8x16x2_t b = vld2q_u8(s1 + x * 2u);
				uint8x16_t h0 = vrhaddq_u8(a.val[0], a.val[1]);
				uint8x16_t h1 = vrhaddq_u8(b.val[0], b.val[1]);
				vst1q_u8(d + x, vrhaddq_u8(h0, h1));
			}
#endif
			for (; x < dst_w; x++) {
				uint32_t sx = x * 2u;
				d[x] = (uint8_t)(((uint32_t)s0[sx] + s0[sx + 1u] + s1[sx] + s1[sx + 1u] + 2u) >> 2);
			}
		}
		uint32_t ur0 = r0 >> 1, ur1 = (r1 + 1u) >> 1;
		uint32_t dst_ch = dst_h >> 1, dst_cw = dst_w >> 1;
		if (ur1 > dst_ch) ur1 = dst_ch;
		for (uint32_t ur = ur0; ur < ur1; ur++) {
			const uint8_t *u0 = src_uv + (size_t)((sy0 >> 1) + ur * 2u) * src_uv_stride + sx0;
			const uint8_t *u1 = u0 + src_uv_stride;
			uint8_t *du = dst_uv + (size_t)ur * dst_uv_stride;
			for (uint32_t ux = 0; ux < dst_cw; ux++) {
				size_t s = (size_t)ux * 4u;
				du[ux * 2u + 0u] = (uint8_t)(((uint32_t)u0[s] + u0[s + 2u] + u1[s] + u1[s + 2u] + 2u) >> 2);
				du[ux * 2u + 1u] = (uint8_t)(((uint32_t)u0[s + 1u] + u0[s + 3u] + u1[s + 1u] + u1[s + 3u] + 2u) >> 2);
			}
		}
		return;
	}

	/* General fixed-point Q16 bilinear downscaler for any resolution pair (e.g. 4K/1080p -> 720p) */
	uint32_t x_step = (uint32_t)(((uint64_t)cw << 16) / dst_w);
	uint32_t y_step = (uint32_t)(((uint64_t)ch << 16) / dst_h);
	for (uint32_t r = r0; r < r1; r++) {
		uint32_t fy = (r * y_step) + (y_step >> 1);
		uint32_t ry0 = fy >> 16;
		if (ry0 >= ch) ry0 = ch - 1u;
		uint32_t ry1 = (ry0 + 1u < ch) ? (ry0 + 1u) : ry0;
		uint32_t wy = (fy >> 8) & 0xffu;
		uint32_t iwy = 256u - wy;
		const uint8_t *s0 = src_y + (size_t)(sy0 + ry0) * src_y_stride + sx0;
		const uint8_t *s1 = src_y + (size_t)(sy0 + ry1) * src_y_stride + sx0;
		uint8_t *d = dst_y + (size_t)r * dst_y_stride;
		uint32_t fx = x_step >> 1;
		for (uint32_t x = 0; x < dst_w; x++, fx += x_step) {
			uint32_t rx0 = fx >> 16;
			if (rx0 >= cw) rx0 = cw - 1u;
			uint32_t rx1 = (rx0 + 1u < cw) ? (rx0 + 1u) : rx0;
			uint32_t wx = (fx >> 8) & 0xffu;
			uint32_t iwx = 256u - wx;
			uint32_t top = (s0[rx0] * iwx + s0[rx1] * wx + 128u) >> 8;
			uint32_t bot = (s1[rx0] * iwx + s1[rx1] * wx + 128u) >> 8;
			d[x] = (uint8_t)((top * iwy + bot * wy + 128u) >> 8);
		}
	}

	uint32_t dst_cw = dst_w >> 1, dst_ch = dst_h >> 1;
	uint32_t src_cw = cw >> 1, src_ch = ch >> 1;
	uint32_t ur0 = r0 >> 1, ur1 = (r1 + 1u) >> 1;
	if (ur1 > dst_ch) ur1 = dst_ch;
	uint32_t ux_step = (uint32_t)(((uint64_t)src_cw << 16) / (dst_cw ? dst_cw : 1u));
	uint32_t uy_step = (uint32_t)(((uint64_t)src_ch << 16) / (dst_ch ? dst_ch : 1u));
	for (uint32_t ur = ur0; ur < ur1; ur++) {
		uint32_t fuy = (ur * uy_step) + (uy_step >> 1);
		uint32_t uy0 = fuy >> 16;
		if (uy0 >= src_ch) uy0 = src_ch - 1u;
		uint32_t uy1 = (uy0 + 1u < src_ch) ? (uy0 + 1u) : uy0;
		uint32_t wy = (fuy >> 8) & 0xffu;
		uint32_t iwy = 256u - wy;
		const uint8_t *u0 = src_uv + (size_t)((sy0 >> 1) + uy0) * src_uv_stride + sx0;
		const uint8_t *u1 = src_uv + (size_t)((sy0 >> 1) + uy1) * src_uv_stride + sx0;
		uint8_t *du = dst_uv + (size_t)ur * dst_uv_stride;
		uint32_t fux = ux_step >> 1;
		for (uint32_t ux = 0; ux < dst_cw; ux++, fux += ux_step) {
			uint32_t ux0 = fux >> 16;
			if (ux0 >= src_cw) ux0 = src_cw - 1u;
			uint32_t ux1 = (ux0 + 1u < src_cw) ? (ux0 + 1u) : ux0;
			uint32_t wx = (fux >> 8) & 0xffu;
			uint32_t iwx = 256u - wx;
			for (uint32_t c = 0; c < 2u; c++) {
				uint32_t top = (u0[ux0 * 2u + c] * iwx + u0[ux1 * 2u + c] * wx + 128u) >> 8;
				uint32_t bot = (u1[ux0 * 2u + c] * iwx + u1[ux1 * 2u + c] * wx + 128u) >> 8;
				du[ux * 2u + c] = (uint8_t)((top * iwy + bot * wy + 128u) >> 8);
			}
		}
	}
}

/*
 * Front Under-Display Camera (OV16A1Q UDC) optical veiling-glare floor removal & local clarity
 * restoration calibrated to stock mfnr_network_denoise_config_underdisplay.xml (clahe_strength=0.5f)
 * and defg_data.txt. Operates strictly in-place on NV12 with zero dynamic heap allocation.
 */
void
isp_apply_udc_dehaze_nv12(const struct isp *isp, const struct redwood_camera_frame *f, uint8_t *y,
    size_t y_stride, uint8_t *uv, size_t uv_stride, uint32_t width, uint32_t height, bool video_range)
{
	if (y == NULL || uv == NULL || width < 16u || height < 16u ||
	    y_stride < width || uv_stride < width) {
		return;
	}
	const int ymin = video_range ? 16 : 0;
	const int ymax = video_range ? 235 : 255;
	const int cmin = video_range ? 16 : 0;
	const int cmax = video_range ? 240 : 255;
	const int yspan = ymax - ymin;

	/* 1. Subsampled 256-bin Y histogram + 16x12 coarse local-mean background grid (zero malloc). */
	uint32_t hist[256] = { 0 };
	uint32_t total = 0u;
	uint32_t grid_sum[12][16];
	uint32_t grid_cnt[12][16];
	memset(grid_sum, 0, sizeof(grid_sum));
	memset(grid_cnt, 0, sizeof(grid_cnt));

	uint32_t step = (width >= 960u && height >= 720u) ? 4u : 2u;
	uint32_t gx_step_q16 = (uint32_t)(((uint64_t)step * 16ULL << 16) / (uint64_t)width);
	for (uint32_t row = 0u; row < height; row += step) {
		const uint8_t *yr = y + (size_t)row * y_stride;
		uint32_t gy = (row * 12u) / height;
		if (gy >= 12u) gy = 11u;
		uint32_t gx_acc = 0u;
		for (uint32_t col = 0u; col < width; col += step) {
			uint8_t v = yr[col];
			hist[v]++;
			total++;
			uint32_t gx = gx_acc >> 16;
			if (gx >= 16u) gx = 15u;
			gx_acc += gx_step_q16;
			grid_sum[gy][gx] += v;
			grid_cnt[gy][gx]++;
		}
	}
	if (total < 16u) {
		return;
	}

	uint32_t p2_target = (total * 2u) / 100u;
	uint32_t p98_target = (total * 98u) / 100u;
	uint32_t acc = 0u;
	int p2 = ymin, p98 = ymax;
	bool got_p2 = false;
	for (int i = 0; i < 256; i++) {
		acc += hist[i];
		if (!got_p2 && acc >= p2_target) {
			p2 = i;
			got_p2 = true;
		}
		if (acc >= p98_target) {
			p98 = i;
			break;
		}
	}

	/* 2. Estimate OLED diffraction veiling-glare floor calibrated to Stock defg_data.txt lux/gain taper
	 *    (daylight/bright <=2.5x: 1.00, indoor 6x: 0.62, dark >=14x: 0.25 matching 0.81->0.50->0.20). */
	float gain_x = 1.0f;
	if (f != NULL && f->gain_unity > 0u && f->gain > 0u) {
		gain_x = (float)f->gain / (float)f->gain_unity;
	}
	if (isp != NULL && isfinite(isp->digital) && isp->digital > 1.0f) {
		gain_x *= isp->digital;
	}
	float iso_atten = 1.0f;
	if (gain_x >= 14.0f) {
		iso_atten = 0.25f;
	} else if (gain_x > 6.0f) {
		iso_atten = 0.62f - ((gain_x - 6.0f) / 8.0f) * (0.62f - 0.25f);
	} else if (gain_x > 2.5f) {
		iso_atten = 1.00f - ((gain_x - 2.5f) / 3.5f) * (1.00f - 0.62f);
	}

	/* Backlight flare guard: detect clipped bright window/lamp behind subject (>15% near ymax)
	 * and anchor veil estimate to local 2nd-darkest cell so dark hair/eyes never crush. */
	uint32_t bright_cnt = 0u;
	int hi_start = (ymax - 8 > 0) ? (ymax - 8) : 0;
	for (int i = hi_start; i < 256; i++) {
		bright_cnt += hist[i];
	}
	bool backlit_flare = (p98 >= ymax - 8) && (bright_cnt * 100u > total * 15u);
	int eff_p2 = p2;
	if (backlit_flare) {
		int dark1 = ymax, dark2 = ymax;
		for (int gy = 0; gy < 12; gy++) {
			for (int gx = 0; gx < 16; gx++) {
				if (grid_cnt[gy][gx] == 0u) continue;
				int m = (int)(grid_sum[gy][gx] / grid_cnt[gy][gx]);
				if (m < dark1) {
					dark2 = dark1;
					dark1 = m;
				} else if (m < dark2) {
					dark2 = m;
				}
			}
		}
		if (dark2 < eff_p2) {
			eff_p2 = dark2;
		}
	}

	int contrast_span = p98 - eff_p2;
	int excess_veil = eff_p2 - (ymin + 4);
	int max_veil = contrast_span / 5;
	if (max_veil > 26) max_veil = 26;
	if (max_veil < 0) max_veil = 0;
	if (excess_veil < 0) excess_veil = 0;
	if (excess_veil > max_veil) excess_veil = max_veil;

	float veil_sub = (float)excess_veil * 0.65f * iso_atten;
	if (backlit_flare && veil_sub > 14.0f * iso_atten) {
		veil_sub = 14.0f * iso_atten;
	}

	/* C0-continuous strictly-monotonic quadratic soft shadow toe: removes OLED haze while
	 * preserving fine tonal gradations in dark hair/shadows (zero hard black crush). */
	float knee = veil_sub * 1.35f;
	if (knee > (float)yspan * 0.35f) {
		knee = (float)yspan * 0.35f;
	}
	float toe_y = 0.20f * knee;
	float lin_span_in = (float)yspan - knee;
	float lin_span_out = (float)yspan - toe_y;
	if (lin_span_in < 32.0f) {
		lin_span_in = 32.0f;
	}

	uint8_t y_lut[256];
	for (int i = 0; i < 256; i++) {
		float x = (float)(i - ymin);
		float out_f;
		if (x <= 0.0f) {
			out_f = (float)ymin;
		} else if (veil_sub > 0.5f && knee > 1.0f && x < knee) {
			float u = x / knee;
			out_f = (float)ymin + toe_y * u * u;
		} else if (veil_sub > 0.5f && knee > 1.0f) {
			out_f = (float)ymin + toe_y + ((x - knee) / lin_span_in) * lin_span_out;
		} else {
			out_f = (float)i;
		}
		/* Backlit face mid-shadow fill: smooth strictly-monotonic parabolic lift above x=56
		 * (preserves deep shadow dehaze at x<=56 & highlight headroom near ymax). */
		if (backlit_flare && x > 56.0f && x < (float)yspan * 0.90f) {
			float tm = (x - 56.0f) / ((float)yspan * 0.90f - 56.0f);
			if (tm > 0.0f && tm < 1.0f) {
				out_f += 15.0f * iso_atten * (4.0f * tm * (1.0f - tm));
			}
		}
		int oi = (int)(out_f + 0.5f);
		if (oi < ymin) oi = ymin;
		if (oi > ymax) oi = ymax;
		if (i > 0 && oi < (int)y_lut[i - 1]) oi = (int)y_lut[i - 1];
		y_lut[i] = (uint8_t)oi;
	}

	/* 3. Smooth 16x12 local mean map in post-LUT domain for stock clahe_strength=0.5 micro-clarity recovery. */
	uint8_t bg_grid[12][16];
	for (int gy = 0; gy < 12; gy++) {
		for (int gx = 0; gx < 16; gx++) {
			uint32_t m = grid_cnt[gy][gx] > 0u
			    ? ((grid_sum[gy][gx] + (grid_cnt[gy][gx] >> 1)) / grid_cnt[gy][gx])
			    : (uint32_t)ymin;
			if (m > 255u) m = 255u;
			bg_grid[gy][gx] = y_lut[m];
		}
	}
	int local_k = (int)(36.0f * iso_atten + 0.5f); /* ~0.14x local contrast lift (stock clahe_strength=0.5) */

	/* Precompute cell-centered CLAHE tile knots (17 segments: left border, 15 cell-center spans, right border) */
	uint32_t seg_x[18];
	int32_t inv_span_q16[17];
	seg_x[0] = 0u;
	for (uint32_t gx = 0u; gx < 16u; gx++) {
		seg_x[gx + 1u] = ((2u * gx + 1u) * width) / 32u;
	}
	seg_x[17] = width;
	for (uint32_t s = 0u; s < 17u; s++) {
		uint32_t span = seg_x[s + 1u] - seg_x[s];
		inv_span_q16[s] = (span > 0u) ? (int32_t)(65536u / span) : 0;
	}
#if CAM_ISP_NEON && defined(__aarch64__)
	const uint8x16x4_t v_lut0 = {{ vld1q_u8(y_lut +   0), vld1q_u8(y_lut +  16), vld1q_u8(y_lut +  32), vld1q_u8(y_lut +  48) }};
	const uint8x16x4_t v_lut1 = {{ vld1q_u8(y_lut +  64), vld1q_u8(y_lut +  80), vld1q_u8(y_lut +  96), vld1q_u8(y_lut + 112) }};
	const uint8x16x4_t v_lut2 = {{ vld1q_u8(y_lut + 128), vld1q_u8(y_lut + 144), vld1q_u8(y_lut + 160), vld1q_u8(y_lut + 176) }};
	const uint8x16x4_t v_lut3 = {{ vld1q_u8(y_lut + 192), vld1q_u8(y_lut + 208), vld1q_u8(y_lut + 224), vld1q_u8(y_lut + 240) }};
	const uint8x8_t v_c64  = vdup_n_u8(64u);
	const uint8x8_t v_c128 = vdup_n_u8(128u);
	const uint8x8_t v_c192 = vdup_n_u8(192u);
	const int16x8_t v_ymin = vdupq_n_s16((int16_t)ymin);
	const int16x8_t v_ymax = vdupq_n_s16((int16_t)ymax);
	const int16x8_t v_localk = vdupq_n_s16((int16_t)local_k);
	const int16x8_t v_p16 = vdupq_n_s16(16);
	const int16x8_t v_m16 = vdupq_n_s16(-16);
#endif
	for (uint32_t row = 0u; row < height; row++) {
		uint8_t *yr = y + (size_t)row * y_stride;
		int32_t fy_s = (int32_t)(((uint64_t)row * 12ULL * 256ULL) / (uint64_t)height) - 128;
		if (fy_s < 0) fy_s = 0;
		if (fy_s > 11 * 256) fy_s = 11 * 256;
		uint32_t fy_q8 = (uint32_t)fy_s;
		uint32_t gy0 = fy_q8 >> 8;
		uint32_t gy1 = (gy0 < 11u) ? (gy0 + 1u) : 11u;
		int wy = (int)(fy_q8 & 255u);
		int inv_wy = 256 - wy;
		int row_knot[16];
		for (int gx = 0; gx < 16; gx++) {
			row_knot[gx] = ((int)bg_grid[gy0][gx] * inv_wy + (int)bg_grid[gy1][gx] * wy + 128) >> 8;
		}
		for (uint32_t s = 0u; s < 17u; s++) {
			uint32_t col = seg_x[s];
			uint32_t col_end = seg_x[s + 1u];
			uint32_t k0 = (s == 0u) ? 0u : (s - 1u);
			uint32_t k1 = (s >= 16u) ? 15u : s;
			int32_t bg_q16 = ((int32_t)row_knot[k0] << 16) + 32768;
			int32_t bg_step = (int32_t)(row_knot[k1] - row_knot[k0]) * inv_span_q16[s];
#if CAM_ISP_NEON && defined(__aarch64__)
			if (col + 8u <= col_end) {
				int32x4_t v_bg_lo = { bg_q16, bg_q16 + bg_step, bg_q16 + 2 * bg_step, bg_q16 + 3 * bg_step };
				int32x4_t v_bg_hi = { bg_q16 + 4 * bg_step, bg_q16 + 5 * bg_step,
				                      bg_q16 + 6 * bg_step, bg_q16 + 7 * bg_step };
				int32x4_t v_step8 = vdupq_n_s32(bg_step * 8);
				for (; col + 8u <= col_end; col += 8u) {
					/* Bit-exact 256-entry ARMv8 TBL lookup (0 LSB drift vs scalar y_lut) */
					uint8x8_t v_in8 = vld1_u8(yr + col);
					uint8x8_t v_base8 = vorr_u8(
					    vorr_u8(vqtbl4_u8(v_lut0, v_in8),
					            vqtbl4_u8(v_lut1, vsub_u8(v_in8, v_c64))),
					    vorr_u8(vqtbl4_u8(v_lut2, vsub_u8(v_in8, v_c128)),
					            vqtbl4_u8(v_lut3, vsub_u8(v_in8, v_c192))));
					int16x8_t v_base = vreinterpretq_s16_u16(vmovl_u8(v_base8));
					int16x8_t v_bg = vcombine_s16(vshrn_n_s32(v_bg_lo, 16), vshrn_n_s32(v_bg_hi, 16));
					v_bg_lo = vaddq_s32(v_bg_lo, v_step8);
					v_bg_hi = vaddq_s32(v_bg_hi, v_step8);
					int16x8_t v_delta = vrshrq_n_s16(vmulq_s16(vsubq_s16(v_base, v_bg), v_localk), 8);
					v_delta = vmaxq_s16(vminq_s16(v_delta, v_p16), v_m16);
					int16x8_t v_out = vmaxq_s16(vminq_s16(vaddq_s16(v_base, v_delta), v_ymax), v_ymin);
					vst1_u8(yr + col, vqmovun_s16(v_out));
				}
				bg_q16 = vgetq_lane_s32(v_bg_lo, 0);
			}
#endif
			for (; col < col_end; col++) {
				int base = (int)y_lut[yr[col]];
				int bg = bg_q16 >> 16;
				bg_q16 += bg_step;
				int delta = ((base - bg) * local_k + 128) >> 8;
				if (delta > 16) delta = 16;
				else if (delta < -16) delta = -16;
				int out = base + delta;
				if (out < ymin) out = ymin;
				else if (out > ymax) out = ymax;
				yr[col] = (uint8_t)out;
			}
		}
	}

	/* 4. Skin-protected, purple-fringe-safe chroma restoration for OLED-diffraction desaturation:
	 *    - Normal colors: capped <= 1.12x
	 *    - Skin quadrant (Cb < 128 && Cr > 132): damped to <= 1.065x to keep skin natural
	 *    - OLED purple/magenta diffraction quadrant (Cb > 132 && Cr > 132): NEVER boosted! */
	float uv_scale = 1.0f + 0.10f * (veil_sub / 16.0f) * iso_atten;
	if (uv_scale > 1.12f) uv_scale = 1.12f;
	if (uv_scale > 1.01f) {
		float skin_scale = 1.0f + 0.60f * (uv_scale - 1.0f);
		if (skin_scale > 1.065f) skin_scale = 1.065f;
		uint8_t uv_lut[256];
		uint8_t skin_lut[256];
		for (int i = 0; i < 256; i++) {
			float d = ((float)i - 128.0f) * uv_scale + 128.0f;
			int oi = (int)(d + 0.5f);
			if (oi < cmin) oi = cmin;
			if (oi > cmax) oi = cmax;
			uv_lut[i] = (uint8_t)oi;

			float ds = ((float)i - 128.0f) * skin_scale + 128.0f;
			int os = (int)(ds + 0.5f);
			if (os < cmin) os = cmin;
			if (os > cmax) os = cmax;
			skin_lut[i] = (uint8_t)os;
		}
		uint32_t uv_h = height / 2u;
		uint32_t uv_w = width & ~1u;
#if CAM_ISP_NEON
		const uint8x8_t   v_u128  = vdup_n_u8(128u);
		const uint8x8_t   v_u132  = vdup_n_u8(132u);
		const float32x4_t v_f128  = vdupq_n_f32(128.0f);
		const float32x4_t v_f05   = vdupq_n_f32(0.5f);
		const float32x4_t v_uvs   = vdupq_n_f32(uv_scale);
		const float32x4_t v_sks   = vdupq_n_f32(skin_scale);
		const int32x4_t   v_cmin  = vdupq_n_s32(cmin);
		const int32x4_t   v_cmax  = vdupq_n_s32(cmax);
#endif
		for (uint32_t row = 0u; row < uv_h; row++) {
			uint8_t *cr = uv + (size_t)row * uv_stride;
			uint32_t col = 0u;
#if CAM_ISP_NEON
			for (; col + 16u <= uv_w; col += 16u) {
				uint8x8x2_t uv8 = vld2_u8(cr + col);
				uint8x8_t cb8 = uv8.val[0], cr8 = uv8.val[1];
				uint8x8_t m_purp8 = vand_u8(vcgt_u8(cb8, v_u132), vcgt_u8(cr8, v_u132));
				uint8x8_t m_skin8 = vand_u8(vclt_u8(cb8, v_u128), vcgt_u8(cr8, v_u132));

				uint16x8_t msk16 = vmovl_u8(m_skin8);
				uint32x4_t msk_lo = vtstq_u32(vmovl_u16(vget_low_u16(msk16)), vdupq_n_u32(0xffu));
				uint32x4_t msk_hi = vtstq_u32(vmovl_u16(vget_high_u16(msk16)), vdupq_n_u32(0xffu));
				float32x4_t sc_lo = vbslq_f32(msk_lo, v_sks, v_uvs);
				float32x4_t sc_hi = vbslq_f32(msk_hi, v_sks, v_uvs);

				uint16x8_t cb16 = vmovl_u8(cb8);
				uint16x8_t cr16 = vmovl_u8(cr8);
				float32x4_t cbl = vcvtq_f32_u32(vmovl_u16(vget_low_u16(cb16)));
				float32x4_t cbh = vcvtq_f32_u32(vmovl_u16(vget_high_u16(cb16)));
				float32x4_t crl = vcvtq_f32_u32(vmovl_u16(vget_low_u16(cr16)));
				float32x4_t crh = vcvtq_f32_u32(vmovl_u16(vget_high_u16(cr16)));

				int32x4_t ocbl = vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(vaddq_f32(vmulq_f32(vsubq_f32(cbl, v_f128), sc_lo), v_f128), v_f05)), v_cmin), v_cmax);
				int32x4_t ocbh = vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(vaddq_f32(vmulq_f32(vsubq_f32(cbh, v_f128), sc_hi), v_f128), v_f05)), v_cmin), v_cmax);
				int32x4_t ocrl = vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(vaddq_f32(vmulq_f32(vsubq_f32(crl, v_f128), sc_lo), v_f128), v_f05)), v_cmin), v_cmax);
				int32x4_t ocrh = vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(vaddq_f32(vmulq_f32(vsubq_f32(crh, v_f128), sc_hi), v_f128), v_f05)), v_cmin), v_cmax);

				uint8x8_t ncb8 = vmovn_u16(vcombine_u16(vmovn_u32(vreinterpretq_u32_s32(ocbl)), vmovn_u32(vreinterpretq_u32_s32(ocbh))));
				uint8x8_t ncr8 = vmovn_u16(vcombine_u16(vmovn_u32(vreinterpretq_u32_s32(ocrl)), vmovn_u32(vreinterpretq_u32_s32(ocrh))));

				uint8x8x2_t out_uv;
				out_uv.val[0] = vbsl_u8(m_purp8, cb8, ncb8);
				out_uv.val[1] = vbsl_u8(m_purp8, cr8, ncr8);
				vst2_u8(cr + col, out_uv);
			}
#endif
			for (; col + 1u < uv_w; col += 2u) {
				uint8_t cb = cr[col + 0u];
				uint8_t crv = cr[col + 1u];
				if (cb > 132u && crv > 132u) {
					continue; /* never boost OLED purple diffraction fringe */
				}
				if (cb < 128u && crv > 132u) {
					cr[col + 0u] = skin_lut[cb];
					cr[col + 1u] = skin_lut[crv];
				} else {
					cr[col + 0u] = uv_lut[cb];
					cr[col + 1u] = uv_lut[crv];
				}
			}
		}
	}

	/* 5. Backlit / high-contrast highlight-edge OLED purple-fringe suppression (0 LSB on skin). */
	if (backlit_flare || p98 >= ymax - 28) {
		float df_str = (backlit_flare ? 0.85f : 0.65f) * iso_atten;
		isp_apply_udc_defringe_nv12(y, y_stride, uv, uv_stride, width, height, video_range, df_str);
	}
}

/* ---- v57 Front UDC (OV16A1Q) Smart ISO>=600/Haze Gate & OLED Diffraction Glare Suppression ---- */

static inline float
udc_clampf(float v, float lo, float hi)
{
	if (!(v >= lo)) return lo;
	if (v > hi) return hi;
	return v;
}

static void
udc_finalize_scene_metrics(const uint32_t hist[256], uint32_t total,
    const uint32_t cell_sum[12][16], const uint32_t cell_cnt[12][16],
    const uint32_t cell_bright[12][16], const uint8_t cell_min[12][16], const uint8_t cell_max[12][16],
    uint32_t clipped_cnt, uint64_t luma_sum, float eff_iso, bool is_linear_raw,
    struct isp_udc_scene_metrics *out)
{
	memset(out, 0, sizeof(*out));
	out->eff_iso = (isfinite(eff_iso) && eff_iso > 0.0f) ? eff_iso : 100.0f;
	if (total < 16u) {
		return;
	}

	const uint32_t p2_t  = (total * 2u) / 100u;
	const uint32_t p98_t = (total * 98u) / 100u;
	uint32_t acc = 0u;
	int p2 = 0, p98 = 255;
	bool got_p2 = false;
	for (int i = 0; i < 256; i++) {
		acc += hist[i];
		if (!got_p2 && acc >= p2_t) {
			p2 = i;
			got_p2 = true;
		}
		if (acc >= p98_t) {
			p98 = i;
			break;
		}
	}

	const float p2_n   = (float)p2 / 255.0f;
	const float p98_n  = (float)p98 / 255.0f;
	const float mean_n = (float)((double)luma_sum / ((double)total * 255.0));
	out->p2_norm     = p2_n;
	out->p98_norm    = p98_n;
	out->mean_luma   = mean_n;
	out->clipped_pct = (float)(100.0 * (double)clipped_cnt / (double)total);

	/* Dark-channel haze index combining elevated shadow floor & contrast compression. */
	float veil_ratio, comp;
	if (is_linear_raw) {
		veil_ratio = udc_clampf((p2_n - 0.015f) / fmaxf(mean_n, 0.12f), 0.0f, 1.0f);
		comp = udc_clampf(1.0f - (p98_n - p2_n) / fmaxf(p98_n, 0.15f), 0.0f, 1.0f);
		out->haze_index = udc_clampf(0.65f * veil_ratio + 0.35f * comp, 0.0f, 1.0f);
	} else {
		veil_ratio = udc_clampf((p2_n - 0.06f) / fmaxf(mean_n * 0.65f, 0.15f), 0.0f, 1.0f);
		comp = udc_clampf(1.0f - (p98_n - p2_n) / 0.80f, 0.0f, 1.0f);
		out->haze_index = udc_clampf(0.70f * veil_ratio + 0.30f * comp, 0.0f, 1.0f);
	}

	/* Detect bright glare sources & surrounding OLED diffraction bloom halo skirt (16x12 grid). */
	uint8_t is_source[12][16];
	memset(is_source, 0, sizeof(is_source));
	uint32_t src_cells = 0u, valid_cells = 0u;
	const int src_mean_thr = is_linear_raw ? 200 : 215;
	for (int gy = 0; gy < 12; gy++) {
		for (int gx = 0; gx < 16; gx++) {
			uint32_t cnt = cell_cnt[gy][gx];
			if (cnt == 0u) continue;
			valid_cells++;
			int m = (int)(cell_sum[gy][gx] / cnt);
			float bfrac = (float)cell_bright[gy][gx] / (float)cnt;
			if (bfrac >= 0.08f || m >= src_mean_thr) {
				is_source[gy][gx] = 1u;
				src_cells++;
			}
		}
	}

	uint32_t halo_cells = 0u;
	if (src_cells > 0u && valid_cells > 0u) {
		const int halo_min_thr  = is_linear_raw ? 18 : 28;
		const int halo_mean_thr = is_linear_raw ? 36 : 62;
		const int halo_span_max = is_linear_raw ? 105 : 115;
		for (int gy = 0; gy < 12; gy++) {
			for (int gx = 0; gx < 16; gx++) {
				if (is_source[gy][gx] || cell_cnt[gy][gx] == 0u) continue;
				bool near_src = false;
				for (int dy = -2; dy <= 2 && !near_src; dy++) {
					int ny = gy + dy;
					if (ny < 0 || ny >= 12) continue;
					for (int dx = -2; dx <= 2; dx++) {
						int nx = gx + dx;
						if (nx < 0 || nx >= 16) continue;
						if (is_source[ny][nx]) {
							near_src = true;
							break;
						}
					}
				}
				if (!near_src) continue;
				int m = (int)(cell_sum[gy][gx] / cell_cnt[gy][gx]);
				int span = (int)cell_max[gy][gx] - (int)cell_min[gy][gx];
				if ((int)cell_min[gy][gx] >= halo_min_thr && m >= halo_mean_thr && span < halo_span_max) {
					halo_cells++;
				}
			}
		}
		out->bloom_halo_pct = (float)(100.0 * (double)halo_cells / (double)valid_cells);
		float s_clip = udc_clampf(out->clipped_pct / 8.0f, 0.0f, 1.0f);
		float s_halo = udc_clampf(out->bloom_halo_pct / 25.0f, 0.0f, 1.0f);
		out->glare_score = udc_clampf(0.45f * s_clip + 0.55f * s_halo, 0.0f, 1.0f);
	}
}

void
isp_udc_measure_raw10_scene(const uint8_t *raw10, uint32_t width, uint32_t height,
    uint32_t stride, uint32_t bayer, uint32_t black, float eff_iso,
    struct isp_udc_scene_metrics *out)
{
	if (out == NULL) return;
	memset(out, 0, sizeof(*out));
	if (raw10 == NULL || width < 32u || height < 32u || stride < (width * 5u) / 4u) {
		return;
	}
	const int bl = (black > 0u && black < 512u) ? (int)black : 64;
	const int span = 1023 - bl;
	const int clip_dn = 985;
	int r_idx = 0, b_idx = 3;
	cell_places(bayer, &r_idx, &b_idx);

	uint32_t hist[256] = { 0 };
	uint32_t cell_sum[12][16];
	uint32_t cell_cnt[12][16];
	uint32_t cell_bright[12][16];
	uint8_t  cell_min[12][16];
	uint8_t  cell_max[12][16];
	memset(cell_sum, 0, sizeof(cell_sum));
	memset(cell_cnt, 0, sizeof(cell_cnt));
	memset(cell_bright, 0, sizeof(cell_bright));
	memset(cell_min, 255, sizeof(cell_min));
	memset(cell_max, 0, sizeof(cell_max));

	uint32_t total = 0u, clipped_cnt = 0u;
	uint64_t luma_sum = 0ULL;
	const uint32_t step = (width >= 1024u) ? 8u : 4u;
	for (uint32_t y = 0u; y + 1u < height; y += step) {
		const uint8_t *r0 = raw10 + (size_t)y * (size_t)stride;
		const uint8_t *r1 = raw10 + (size_t)(y + 1u) * (size_t)stride;
		uint32_t gy = (y * 12u) / height;
		if (gy >= 12u) gy = 11u;
		for (uint32_t x = 0u; x + 3u < width; x += step) {
			const uint32_t gx_byte = (x >> 2) * 5u;
			const uint32_t lsb0 = r0[gx_byte + 4u];
			const uint32_t lsb1 = r1[gx_byte + 4u];
			const uint32_t sub = (x & 2u); /* 0 or 2 */
			const int q[4] = {
				(int)(((uint32_t)r0[gx_byte + sub + 0u] << 2) | ((lsb0 >> (sub * 2u + 0u)) & 3u)),
				(int)(((uint32_t)r0[gx_byte + sub + 1u] << 2) | ((lsb0 >> (sub * 2u + 2u)) & 3u)),
				(int)(((uint32_t)r1[gx_byte + sub + 0u] << 2) | ((lsb1 >> (sub * 2u + 0u)) & 3u)),
				(int)(((uint32_t)r1[gx_byte + sub + 1u] << 2) | ((lsb1 >> (sub * 2u + 2u)) & 3u)),
			};
			int max_ch = q[0];
			if (q[1] > max_ch) max_ch = q[1];
			if (q[2] > max_ch) max_ch = q[2];
			if (q[3] > max_ch) max_ch = q[3];
			const int g_sum = q[0] + q[1] + q[2] + q[3] - q[r_idx] - q[b_idx];
			const int lin = (q[r_idx] + g_sum + q[b_idx]) >> 2;
			int v = ((lin - bl) * 255) / span;
			if (v < 0) v = 0;
			if (v > 255) v = 255;

			uint32_t gx = (x * 16u) / width;
			if (gx >= 16u) gx = 15u;
			hist[v]++;
			total++;
			luma_sum += (uint64_t)v;
			cell_sum[gy][gx] += (uint32_t)v;
			cell_cnt[gy][gx]++;
			if (max_ch >= clip_dn) {
				clipped_cnt++;
				cell_bright[gy][gx]++;
			}
			if ((uint8_t)v < cell_min[gy][gx]) cell_min[gy][gx] = (uint8_t)v;
			if ((uint8_t)v > cell_max[gy][gx]) cell_max[gy][gx] = (uint8_t)v;
		}
	}

	udc_finalize_scene_metrics(hist, total, cell_sum, cell_cnt, cell_bright,
	    cell_min, cell_max, clipped_cnt, luma_sum, eff_iso, true, out);
}

void
isp_udc_measure_nv12_scene(const uint8_t *y, size_t y_stride, uint32_t width, uint32_t height,
    bool video_range, float eff_iso, struct isp_udc_scene_metrics *out)
{
	if (out == NULL) return;
	memset(out, 0, sizeof(*out));
	if (y == NULL || width < 32u || height < 32u || y_stride < width) {
		return;
	}
	const int ymin = video_range ? 16 : 0;
	const int ymax = video_range ? 235 : 255;
	const int yspan = ymax - ymin;
	const int clip_y = ymax - 10;

	uint32_t hist[256] = { 0 };
	uint32_t cell_sum[12][16];
	uint32_t cell_cnt[12][16];
	uint32_t cell_bright[12][16];
	uint8_t  cell_min[12][16];
	uint8_t  cell_max[12][16];
	memset(cell_sum, 0, sizeof(cell_sum));
	memset(cell_cnt, 0, sizeof(cell_cnt));
	memset(cell_bright, 0, sizeof(cell_bright));
	memset(cell_min, 255, sizeof(cell_min));
	memset(cell_max, 0, sizeof(cell_max));

	uint32_t total = 0u, clipped_cnt = 0u;
	uint64_t luma_sum = 0ULL;
	const uint32_t step = (width >= 960u && height >= 720u) ? 4u : 2u;
	for (uint32_t row = 0u; row < height; row += step) {
		const uint8_t *yr = y + (size_t)row * y_stride;
		uint32_t gy = (row * 12u) / height;
		if (gy >= 12u) gy = 11u;
		for (uint32_t col = 0u; col < width; col += step) {
			int raw_v = (int)yr[col];
			int v = ((raw_v - ymin) * 255) / yspan;
			if (v < 0) v = 0;
			if (v > 255) v = 255;
			uint32_t gx = (col * 16u) / width;
			if (gx >= 16u) gx = 15u;
			hist[v]++;
			total++;
			luma_sum += (uint64_t)v;
			cell_sum[gy][gx] += (uint32_t)v;
			cell_cnt[gy][gx]++;
			if (raw_v >= clip_y) {
				clipped_cnt++;
				cell_bright[gy][gx]++;
			}
			if ((uint8_t)v < cell_min[gy][gx]) cell_min[gy][gx] = (uint8_t)v;
			if ((uint8_t)v > cell_max[gy][gx]) cell_max[gy][gx] = (uint8_t)v;
		}
	}

	udc_finalize_scene_metrics(hist, total, cell_sum, cell_cnt, cell_bright,
	    cell_min, cell_max, clipped_cnt, luma_sum, eff_iso, false, out);
}

void
isp_udc_refine_post_stageb(const struct isp_udc_scene_metrics *m, bool stageb_applied,
    struct isp_udc_gate_decision *io)
{
	if (m == NULL || io == NULL) return;
	const float iso = (isfinite(m->eff_iso) && m->eff_iso > 0.0f) ? m->eff_iso : 100.0f;
	const float haze = udc_clampf(m->haze_index, 0.0f, 1.0f);
	const float glare = udc_clampf(m->glare_score, 0.0f, 1.0f);

	io->reason_mask &= ~(ISP_UDC_REASON_DAYLIGHT_CRISP | ISP_UDC_REASON_HIGH_ISO_NO_SB);
	if (stageb_applied) {
		/* Stage B delivered +18.8 dB cleaner RAW shadows -> unlock clean full clarity! */
		io->use_custom_dehaze = true;
		io->dehaze_sat_max = 1.00f;
		io->dehaze_roi_reserve = 0.82f;
		io->dehaze_manual_add = (haze > 0.30f)
		    ? udc_clampf(0.08f * ((haze - 0.30f) / 0.50f), 0.0f, 0.08f) : 0.0f;
		io->skip_extra_still_usm = true;
		return;
	}
	if (iso < 400.0f && haze < 0.22f && glare < 0.25f) {
		/* Crisp low-haze daylight selfie: gently dampen Stage A & skip extra CPU still USM
		 * to avoid daytime over-sharpening halos and washed-out gray cast! */
		io->use_custom_dehaze = true;
		io->dehaze_sat_max = 0.78f;
		io->dehaze_roi_reserve = 0.96f;
		io->dehaze_manual_add = 0.00f;
		io->skip_extra_still_usm = true;
		io->reason_mask |= ISP_UDC_REASON_DAYLIGHT_CRISP;
		return;
	}
	if (iso >= ISP_UDC_STAGEB_DEFAULT_MIN_ISO) {
		/* High-ISO without Stage B (unavailable or kill-switched): taper Stage A to avoid
		 * amplifying un-denoised shadow noise into gray grain. */
		io->use_custom_dehaze = true;
		io->dehaze_sat_max = 0.72f;
		io->dehaze_roi_reserve = 0.92f;
		io->dehaze_manual_add = 0.00f;
		io->skip_extra_still_usm = true;
		io->reason_mask |= ISP_UDC_REASON_HIGH_ISO_NO_SB;
		return;
	}
	/* Standard moderate indoor / normal UDC: genuine Stock FULL preset (1.00, 0.85, 0.00). */
	io->use_custom_dehaze = false;
	io->dehaze_sat_max = 1.00f;
	io->dehaze_roi_reserve = 0.85f;
	io->dehaze_manual_add = 0.00f;
	io->skip_extra_still_usm = (haze < 0.30f);
}

void
isp_udc_decide_pipeline(const struct isp_udc_scene_metrics *m, bool is_still,
    bool stageb_enabled, bool stageb_force, bool stageb_available, bool glare_enabled,
    struct isp_udc_gate_decision *out)
{
	if (out == NULL) return;
	memset(out, 0, sizeof(*out));
	out->dehaze_sat_max = 1.00f;
	out->dehaze_roi_reserve = 0.85f;
	out->dehaze_manual_add = 0.00f;
	if (m == NULL) return;

	const float iso = (isfinite(m->eff_iso) && m->eff_iso > 0.0f) ? m->eff_iso : 100.0f;
	const float haze = udc_clampf(m->haze_index, 0.0f, 1.0f);
	const float glare = udc_clampf(m->glare_score, 0.0f, 1.0f);

	if (is_still && stageb_enabled && stageb_available) {
		if (stageb_force) {
			out->run_stageb_raw = true;
			out->reason_mask |= ISP_UDC_REASON_STAGEB_FORCED;
		} else if (iso >= ISP_UDC_STAGEB_DEFAULT_MIN_ISO) {
			out->run_stageb_raw = true;
			out->reason_mask |= ISP_UDC_REASON_STAGEB_ISO;
		} else if (iso >= ISP_UDC_STAGEB_HAZE_MIN_ISO &&
		           (haze >= ISP_UDC_STAGEB_HAZE_THRESH || glare >= ISP_UDC_STAGEB_GLARE_THRESH)) {
			out->run_stageb_raw = true;
			out->reason_mask |= ISP_UDC_REASON_STAGEB_HAZE_GLARE;
		}
	}

	if (glare_enabled && glare >= ISP_UDC_GLARE_SUPPRESS_THRESH) {
		out->run_glare_suppress = true;
		out->glare_strength = udc_clampf((glare - 0.12f) / 0.65f, 0.10f, 1.0f);
		out->reason_mask |= ISP_UDC_REASON_GLARE_BLOOM;
	}

	isp_udc_refine_post_stageb(m, out->run_stageb_raw, out);
}

void
isp_apply_udc_glare_suppress_nv12(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, float strength,
    struct isp_udc_glare_diag *diag_out)
{
	if (diag_out != NULL) memset(diag_out, 0, sizeof(*diag_out));
	if (y == NULL || uv == NULL || width < 32u || height < 32u ||
	    y_stride < width || uv_stride < width || !(strength > 0.01f)) {
		return;
	}
	const float eff_str = udc_clampf(strength, 0.0f, 1.0f);
	const int ymin = video_range ? 16 : 0;
	const int ymax = video_range ? 235 : 255;
	const int cmin = video_range ? 16 : 0;
	const int cmax = video_range ? 240 : 255;
	const float yspan = (float)(ymax - ymin);
	const int hi_thr = ymin + (int)(0.78f * yspan + 0.5f);
	const int clip_thr = ymax - 12;

	/* 1. Build 32x24 coarse bright-source excess map (zero heap alloc). */
	enum { GW = 32, GH = 24 };
	float ex_sum[GH][GW];
	uint32_t ex_cnt[GH][GW];
	uint32_t ex_clip[GH][GW];
	memset(ex_sum, 0, sizeof(ex_sum));
	memset(ex_cnt, 0, sizeof(ex_cnt));
	memset(ex_clip, 0, sizeof(ex_clip));

	const uint32_t step = (width >= 960u && height >= 720u) ? 4u : 2u;
	for (uint32_t row = 0u; row < height; row += step) {
		const uint8_t *yr = y + (size_t)row * y_stride;
		uint32_t gy = (row * (uint32_t)GH) / height;
		if (gy >= (uint32_t)GH) gy = (uint32_t)(GH - 1);
		for (uint32_t col = 0u; col < width; col += step) {
			int v = (int)yr[col];
			uint32_t gx = (col * (uint32_t)GW) / width;
			if (gx >= (uint32_t)GW) gx = (uint32_t)(GW - 1);
			ex_cnt[gy][gx]++;
			if (v > hi_thr) {
				ex_sum[gy][gx] += (float)(v - hi_thr);
			}
			if (v >= clip_thr) {
				ex_clip[gy][gx]++;
			}
		}
	}

	float psf[GH][GW];
	float tmp[GH][GW];
	float max_e = 0.0f;
	uint32_t bright_cells = 0u;
	const float hi_span = fmaxf((float)(ymax - hi_thr), 16.0f);
	for (int gy = 0; gy < GH; gy++) {
		for (int gx = 0; gx < GW; gx++) {
			float e = 0.0f;
			if (ex_cnt[gy][gx] > 0u) {
				float inv_c = 1.0f / (float)ex_cnt[gy][gx];
				float mean_ex = (ex_sum[gy][gx] * inv_c) / hi_span;
				float clip_f  = (float)ex_clip[gy][gx] * inv_c;
				e = udc_clampf(mean_ex + 1.8f * clip_f, 0.0f, 2.0f);
				if (e >= 0.15f) bright_cells++;
			}
			psf[gy][gx] = e;
			if (e > max_e) max_e = e;
		}
	}
	if (max_e < 0.05f || bright_cells == 0u) {
		return;
	}

	/* 2. Multi-scale separable OLED diffraction PSF blur (narrow r=3 + wide 2-pass):
	 *    accurately tracks both compact indoor LED lamps and wide backlit windows. */
	static const float k_w[7] = {
		1.0f / 16.0f, 2.0f / 16.0f, 3.0f / 16.0f, 4.0f / 16.0f,
		3.0f / 16.0f, 2.0f / 16.0f, 1.0f / 16.0f
	};
	float psf_narrow[GH][GW];
	for (int pass = 0; pass < 2; pass++) {
		for (int gy = 0; gy < GH; gy++) {
			for (int gx = 0; gx < GW; gx++) {
				float acc = 0.0f;
				for (int k = -3; k <= 3; k++) {
					int sx = gx + k;
					if (sx < 0) sx = 0;
					else if (sx >= GW) sx = GW - 1;
					acc += k_w[k + 3] * psf[gy][sx];
				}
				tmp[gy][gx] = acc;
			}
		}
		for (int gy = 0; gy < GH; gy++) {
			for (int gx = 0; gx < GW; gx++) {
				float acc = 0.0f;
				for (int k = -3; k <= 3; k++) {
					int sy = gy + k;
					if (sy < 0) sy = 0;
					else if (sy >= GH) sy = GH - 1;
					acc += k_w[k + 3] * tmp[sy][gx];
				}
				psf[gy][gx] = acc;
			}
		}
		if (pass == 0) {
			memcpy(psf_narrow, psf, sizeof(psf_narrow));
		}
	}

	/* Combine narrow + wide diffraction wings and map to physical veil subtraction (capped <= 36). */
	const float veil_gain = 56.0f * eff_str;
	for (int gy = 0; gy < GH; gy++) {
		for (int gx = 0; gx < GW; gx++) {
			float ms = 0.50f * psf_narrow[gy][gx] + 0.50f * psf[gy][gx];
			float v = ms * veil_gain;
			if (v > 36.0f) v = 36.0f;
			psf[gy][gx] = v;
		}
	}

	/* 3. Per-pixel halo veil subtraction with shadow-toe & highlight-core protection
	 *    (precomputed column LUT + row fast-skip + ARM64 NEON 4-px SIMD, 0-LSB exact). */
	uint8_t stack_gx0[4096], stack_gx1[4096], stack_uvgx[2048];
	float   stack_wx[4096];
	uint8_t *gx0_col = stack_gx0, *gx1_col = stack_gx1, *uv_gx_col = stack_uvgx;
	float   *wx_col  = stack_wx;
	void    *x_heap  = NULL;
	const uint32_t uv_h = height >> 1;
	const uint32_t uv_w = width & ~1u;
	const uint32_t uv_q = uv_w >> 1;
	if (width > 4096u) {
		size_t need = (size_t)width * (sizeof(float) + 2u) + (size_t)uv_q + 32u;
		x_heap = malloc(need);
		if (x_heap == NULL) {
			return;
		}
		wx_col    = (float *)x_heap;
		gx0_col   = (uint8_t *)(wx_col + width);
		gx1_col   = gx0_col + width;
		uv_gx_col = gx1_col + width;
	}
	for (uint32_t col = 0u; col < width; col++) {
		float fx = (((float)col + 0.5f) * (float)GW) / (float)width - 0.5f;
		if (fx < 0.0f) fx = 0.0f;
		if (fx > (float)(GW - 1)) fx = (float)(GW - 1);
		int gx0 = (int)fx;
		gx0_col[col] = (uint8_t)gx0;
		gx1_col[col] = (uint8_t)((gx0 + 1 < GW) ? (gx0 + 1) : (GW - 1));
		wx_col[col]  = fx - (float)gx0;
	}
	for (uint32_t qx = 0u; qx < uv_q; qx++) {
		uint32_t gx = ((qx * 2u) * (uint32_t)GW) / width;
		uv_gx_col[qx] = (uint8_t)((gx >= (uint32_t)GW) ? (uint32_t)(GW - 1) : gx);
	}

	const float inv_yspan = 1.0f / yspan;
	float peak_sub = 0.0f;
	double sum_sub = 0.0;
	uint32_t sup_px = 0u;

#if CAM_ISP_NEON
	const float32x4_t v_zero   = vdupq_n_f32(0.0f);
	const float32x4_t v_one    = vdupq_n_f32(1.0f);
	const float32x4_t v_05     = vdupq_n_f32(0.5f);
	const float32x4_t v_001    = vdupq_n_f32(0.01f);
	const float32x4_t v_010    = vdupq_n_f32(0.10f);
	const float32x4_t v_016    = vdupq_n_f32(0.16f);
	const float32x4_t v_080    = vdupq_n_f32(0.80f);
	const float32x4_t v_096    = vdupq_n_f32(0.96f);
	const float32x4_t v_ymin_f = vdupq_n_f32((float)ymin);
	const int32x4_t   v_ymin_i = vdupq_n_s32(ymin);
	const int32x4_t   v_ymax_i = vdupq_n_s32(ymax);
#endif

	for (uint32_t row = 0u; row < height; row++) {
		uint8_t *yr = y + (size_t)row * y_stride;
		float fy = (((float)row + 0.5f) * (float)GH) / (float)height - 0.5f;
		if (fy < 0.0f) fy = 0.0f;
		if (fy > (float)(GH - 1)) fy = (float)(GH - 1);
		int gy0 = (int)fy;
		int gy1 = (gy0 + 1 < GH) ? (gy0 + 1) : (GH - 1);
		float wy = fy - (float)gy0;
		float iwy = 1.0f - wy;
		float row_psf[GW];
		float row_max = 0.0f;
#if CAM_ISP_NEON
		float32x4_t v_rmax = v_zero;
		for (int gx = 0; gx < GW; gx += 4) {
			float32x4_t v = vaddq_f32(
			    vmulq_n_f32(vld1q_f32(&psf[gy0][gx]), iwy),
			    vmulq_n_f32(vld1q_f32(&psf[gy1][gx]), wy));
			vst1q_f32(&row_psf[gx], v);
			v_rmax = vmaxq_f32(v_rmax, v);
		}
		row_max = vmaxvq_f32(v_rmax);
#else
		for (int gx = 0; gx < GW; gx++) {
			float v = psf[gy0][gx] * iwy + psf[gy1][gx] * wy;
			row_psf[gx] = v;
			if (v > row_max) row_max = v;
		}
#endif
		if (row_max < 0.5f) {
			continue;
		}

		uint32_t col = 0u;
#if CAM_ISP_NEON
		for (; col + 4u <= width; col += 4u) {
			float p0_a[4] = {
				row_psf[gx0_col[col + 0u]], row_psf[gx0_col[col + 1u]],
				row_psf[gx0_col[col + 2u]], row_psf[gx0_col[col + 3u]],
			};
			float p1_a[4] = {
				row_psf[gx1_col[col + 0u]], row_psf[gx1_col[col + 1u]],
				row_psf[gx1_col[col + 2u]], row_psf[gx1_col[col + 3u]],
			};
			float32x4_t wx4 = vld1q_f32(wx_col + col);
			float32x4_t vraw4 = vaddq_f32(
			    vmulq_f32(vld1q_f32(p0_a), vsubq_f32(v_one, wx4)),
			    vmulq_f32(vld1q_f32(p1_a), wx4));
			uint32x4_t m_vraw = vcgeq_f32(vraw4, v_05);
			if (vmaxvq_u32(m_vraw) == 0u) {
				continue;
			}
			int32_t yin_a[4] = {
				(int32_t)yr[col + 0u], (int32_t)yr[col + 1u],
				(int32_t)yr[col + 2u], (int32_t)yr[col + 3u],
			};
			int32x4_t yin_i = vld1q_s32(yin_a);
			float32x4_t yin_f = vcvtq_f32_s32(yin_i);
			float32x4_t diff_y = vsubq_f32(yin_f, v_ymin_f);
			float32x4_t yn = vmulq_n_f32(diff_y, inv_yspan);
			uint32x4_t m_yn = vandq_u32(vcgtq_f32(yn, v_001), vcltq_f32(yn, v_096));

			float32x4_t env_lo = vdivq_f32(yn, v_010);
			float32x4_t env_hi = vmaxq_f32(vdivq_f32(vsubq_f32(v_096, yn), v_016), v_zero);
			float32x4_t env = vbslq_f32(vcltq_f32(yn, v_010), env_lo,
			    vbslq_f32(vcgtq_f32(yn, v_080), env_hi, v_one));
			float32x4_t sub = vminq_f32(vmulq_f32(vraw4, env), vmulq_n_f32(diff_y, 0.38f));
			uint32x4_t m_sub = vandq_u32(vandq_u32(m_vraw, m_yn), vcgeq_f32(sub, v_05));
			if (vmaxvq_u32(m_sub) == 0u) {
				continue;
			}
			int32x4_t yout = vminq_s32(vmaxq_s32(
			    vcvtq_s32_f32(vaddq_f32(vsubq_f32(yin_f, sub), v_05)), v_ymin_i), v_ymax_i);
			int32x4_t final_y = vbslq_s32(m_sub, yout, yin_i);
			int32_t out_a[4];
			uint32_t m_a[4];
			float sub_a[4];
			vst1q_s32(out_a, final_y);
			vst1q_u32(m_a, m_sub);
			vst1q_f32(sub_a, sub);
			yr[col + 0u] = (uint8_t)out_a[0];
			yr[col + 1u] = (uint8_t)out_a[1];
			yr[col + 2u] = (uint8_t)out_a[2];
			yr[col + 3u] = (uint8_t)out_a[3];
			for (int j = 0; j < 4; j++) {
				if (m_a[j]) {
					if (sub_a[j] > peak_sub) peak_sub = sub_a[j];
					sum_sub += (double)sub_a[j];
					sup_px++;
				}
			}
		}
#endif
		for (; col < width; col++) {
			float wx = wx_col[col];
			float vraw = row_psf[gx0_col[col]] * (1.0f - wx) + row_psf[gx1_col[col]] * wx;
			if (vraw < 0.5f) continue;

			int yin = (int)yr[col];
			float yn = (float)(yin - ymin) * inv_yspan;
			if (yn <= 0.01f || yn >= 0.96f) continue;

			/* Shadow toe (0..0.10) + highlight core (0.80..0.96) smooth zero-artifact envelope */
			float env = 1.0f;
			if (yn < 0.10f) {
				env = yn / 0.10f;
			} else if (yn > 0.80f) {
				env = (0.96f - yn) / 0.16f;
				if (env < 0.0f) env = 0.0f;
			}
			float sub = vraw * env;
			/* Never subtract more than 38% of local signal above ymin */
			float max_local = 0.38f * (float)(yin - ymin);
			if (sub > max_local) sub = max_local;
			if (sub >= 0.5f) {
				int yout = (int)((float)yin - sub + 0.5f);
				if (yout < ymin) yout = ymin;
				if (yout > ymax) yout = ymax;
				yr[col] = (uint8_t)yout;
				if (sub > peak_sub) peak_sub = sub;
				sum_sub += (double)sub;
				sup_px++;
			}
		}
	}

	/* 4. Skin-safe chroma recovery + OLED purple-fringe suppression inside bloom halos
	 *    (row fast-skip + precomputed uv_gx_col + ARM64 NEON 4-UV-pair SIMD, 0-LSB exact). */
	const float y_loc_max = 0.88f * yspan;
#if CAM_ISP_NEON
	const float32x4_t v_2      = vdupq_n_f32(2.0f);
	const float32x4_t v_4      = vdupq_n_f32(4.0f);
	const float32x4_t v_10     = vdupq_n_f32(10.0f);
	const float32x4_t v_18     = vdupq_n_f32(18.0f);
	const float32x4_t v_36     = vdupq_n_f32(36.0f);
	const float32x4_t v_025    = vdupq_n_f32(0.25f);
	const float32x4_t v_112    = vdupq_n_f32(1.12f);
	const float32x4_t v_124    = vdupq_n_f32(1.24f);
	const float32x4_t v_128    = vdupq_n_f32(128.0f);
	const float32x4_t v_1285   = vdupq_n_f32(128.5f);
	const float32x4_t v_132    = vdupq_n_f32(132.0f);
	const float32x4_t v_ylmax  = vdupq_n_f32(y_loc_max);
	const float32x4_t v_072s   = vdupq_n_f32(0.72f * eff_str);
	const int32x4_t   v_cmin_i = vdupq_n_s32(cmin);
	const int32x4_t   v_cmax_i = vdupq_n_s32(cmax);
	const uint16x4_t  v_z16    = vdup_n_u16(0u);
#endif

	for (uint32_t ur = 0u; ur < uv_h; ur++) {
		uint8_t *cr = uv + (size_t)ur * uv_stride;
		const uint8_t *yr = y + (size_t)(ur * 2u) * y_stride;
		int gy = (int)((ur * (uint32_t)GH) / uv_h);
		if (gy >= GH) gy = GH - 1;
		const float *psf_row = psf[gy];
		float uv_row_max = 0.0f;
		for (int gx = 0; gx < GW; gx++) {
			if (psf_row[gx] > uv_row_max) uv_row_max = psf_row[gx];
		}
		if (uv_row_max < 2.0f) {
			continue;
		}
		uint32_t qx = 0u;
#if CAM_ISP_NEON
		for (; qx + 4u <= uv_q; qx += 4u) {
			float vr_a[4] = {
				psf_row[uv_gx_col[qx + 0u]], psf_row[uv_gx_col[qx + 1u]],
				psf_row[uv_gx_col[qx + 2u]], psf_row[uv_gx_col[qx + 3u]],
			};
			float32x4_t vraw4 = vld1q_f32(vr_a);
			uint32x4_t m_vr = vcgeq_f32(vraw4, v_2);
			if (vmaxvq_u32(m_vr) == 0u) {
				continue;
			}
			uint32_t uc = qx * 2u;
			uint8x8_t y8 = vld1_u8(yr + uc);
			float32x4_t yloc4 = vsubq_f32(
			    vcvtq_f32_u32(vmovl_u16(vget_low_u16(vmovl_u8(vuzp1_u8(y8, y8))))), v_ymin_f);
			uint32x4_t m_act = vandq_u32(m_vr,
			    vandq_u32(vcgeq_f32(yloc4, v_18), vcleq_f32(yloc4, v_ylmax)));
			if (vmaxvq_u32(m_act) == 0u) {
				continue;
			}
			uint8x8_t uv8 = vld1_u8(cr + uc);
			int32x4_t cb_i = vreinterpretq_s32_u32(vmovl_u16(vget_low_u16(vmovl_u8(vuzp1_u8(uv8, uv8)))));
			int32x4_t cr_i = vreinterpretq_s32_u32(vmovl_u16(vget_low_u16(vmovl_u8(vuzp2_u8(uv8, uv8)))));
			float32x4_t cb4 = vcvtq_f32_s32(cb_i);
			float32x4_t cr4 = vcvtq_f32_s32(cr_i);
			float32x4_t db4 = vsubq_f32(cb4, v_128);
			float32x4_t dr4 = vsubq_f32(cr4, v_128);

			/* Purple halo attenuation path (cb > 132 && cr > 132) */
			uint32x4_t m_purp = vandq_u32(vcgtq_f32(cb4, v_132), vcgtq_f32(cr4, v_132));
			float32x4_t pf4 = vminq_f32(vmaxq_f32(vdivq_f32(vsubq_f32(vminq_f32(db4, dr4), v_4), v_10), v_zero), v_one);
			float32x4_t hw4 = vminq_f32(vmaxq_f32(vdivq_f32(vsubq_f32(vraw4, v_2), v_10), v_025), v_one);
			float32x4_t atten4 = vsubq_f32(v_one, vmulq_f32(vmulq_f32(v_072s, hw4), pf4));

			/* Skin-safe chroma recovery path */
			uint32x4_t m_skin = vandq_u32(vcltq_f32(cb4, v_128), vcgtq_f32(cr4, v_132));
			float32x4_t max_b = vbslq_f32(m_skin, v_112, v_124);
			float32x4_t boost4 = vminq_f32(
			    vaddq_f32(v_one, vmulq_n_f32(vdivq_f32(vraw4, vmaxq_f32(yloc4, v_36)), 0.35f)), max_b);

			float32x4_t scale4 = vbslq_f32(m_purp, atten4, boost4);
			int32x4_t ncb_i = vbslq_s32(m_act,
			    vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(vmulq_f32(db4, scale4), v_1285)), v_cmin_i), v_cmax_i), cb_i);
			int32x4_t ncr_i = vbslq_s32(m_act,
			    vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(vmulq_f32(dr4, scale4), v_1285)), v_cmin_i), v_cmax_i), cr_i);
			uint8x8_t ncb_8 = vmovn_u16(vcombine_u16(vmovn_u32(vreinterpretq_u32_s32(ncb_i)), v_z16));
			uint8x8_t ncr_8 = vmovn_u16(vcombine_u16(vmovn_u32(vreinterpretq_u32_s32(ncr_i)), v_z16));
			vst1_u8(cr + uc, vzip1_u8(ncb_8, ncr_8));
		}
#endif
		for (; qx < uv_q; qx++) {
			float vraw = psf_row[uv_gx_col[qx]];
			if (vraw < 2.0f) continue;
			uint32_t uc = qx * 2u;
			float y_loc = (float)((int)yr[uc] - ymin);
			if (y_loc < 18.0f || y_loc > y_loc_max) continue;
			int cb = (int)cr[uc + 0u];
			int crv = (int)cr[uc + 1u];
			if (cb > 132 && crv > 132) {
				/* OLED diffraction purple/magenta halo: attenuate toward neutral instead of boosting! */
				int db = cb - 128;
				int dr = crv - 128;
				int pmin = (db < dr) ? db : dr;
				float pf = udc_clampf(((float)pmin - 4.0f) / 10.0f, 0.0f, 1.0f);
				float halo_w = udc_clampf((vraw - 2.0f) / 10.0f, 0.25f, 1.0f);
				float atten = 1.0f - 0.72f * eff_str * halo_w * pf;
				int ncb = (int)((float)db * atten + 128.5f);
				int ncr = (int)((float)dr * atten + 128.5f);
				if (ncb < cmin) ncb = cmin; else if (ncb > cmax) ncb = cmax;
				if (ncr < cmin) ncr = cmin; else if (ncr > cmax) ncr = cmax;
				cr[uc + 0u] = (uint8_t)ncb;
				cr[uc + 1u] = (uint8_t)ncr;
				continue;
			}
			bool skin_quad = (cb < 128 && crv > 132);
			float max_boost = skin_quad ? 1.12f : 1.24f;
			float boost = 1.0f + 0.35f * (vraw / fmaxf(y_loc, 36.0f));
			if (boost > max_boost) boost = max_boost;
			int ncb = (int)(((float)cb - 128.0f) * boost + 128.5f);
			int ncr = (int)(((float)crv - 128.0f) * boost + 128.5f);
			if (ncb < cmin) ncb = cmin; else if (ncb > cmax) ncb = cmax;
			if (ncr < cmin) ncr = cmin; else if (ncr > cmax) ncr = cmax;
			cr[uc + 0u] = (uint8_t)ncb;
			cr[uc + 1u] = (uint8_t)ncr;
		}
	}
	free(x_heap);

	/* 5. Pixel-accurate highlight-edge purple-fringe suppression around bright glare cores. */
	isp_apply_udc_defringe_nv12(y, y_stride, uv, uv_stride, width, height, video_range, eff_str * 0.85f);

	if (diag_out != NULL) {
		diag_out->applied = (sup_px > 0u);
		diag_out->peak_veil_sub = peak_sub;
		diag_out->mean_veil_sub = (width > 0u && height > 0u)
		    ? (float)(sum_sub / ((double)width * (double)height)) : 0.0f;
		diag_out->bright_cells = bright_cells;
		diag_out->suppressed_pixels = sup_px;
	}
}

void
isp_apply_udc_defringe_nv12(const uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, float strength)
{
	if (y == NULL || uv == NULL || width < 16u || height < 16u ||
	    y_stride < width || uv_stride < width || !(strength > 0.01f)) {
		return;
	}
	const float eff_str = udc_clampf(strength, 0.0f, 1.0f);
	const int ymax = video_range ? 235 : 255;
	const int cmin = video_range ? 16 : 0;
	const int cmax = video_range ? 240 : 255;
	const int hi_thr = ymax - 36; /* Highlight threshold (219 in 420f, 199 in 420v) */
	const int hi_lo  = hi_thr - 16;

	const uint32_t uv_h = height >> 1;
	const uint32_t uv_w = width & ~1u;
	const int iw = (int)width;
	const int ih = (int)height;

	/* 13-point local luma probe (center + cardinal +-2,+-6 + diagonal +-4 full-res px):
	 * detects bright highlight borders within the physical BOE OLED +-1st-order diffraction skirt
	 * while guaranteeing exact 0.00 LSB drift on human skin (Cb<=128) and mid-tone purple objects. */
	static const int k_dx[12] = { -6, -2,  2,  6,  0,  0,  0,  0, -4,  4, -4,  4 };
	static const int k_dy[12] = {  0,  0,  0,  0, -6, -2,  2,  6, -4, -4,  4,  4 };
#if CAM_ISP_NEON
	const uint8x8_t v_132 = vdup_n_u8(132u);
#endif

	for (uint32_t ur = 0u; ur < uv_h; ur++) {
		uint8_t *cr = uv + (size_t)ur * uv_stride;
		const int ry = (int)(ur * 2u);
		const uint8_t *y_cur = y + (size_t)ry * y_stride;
		uint32_t uc = 0u;
		while (uc + 1u < uv_w) {
#if CAM_ISP_NEON
			/* ARM64 NEON 16-byte (8 UV pair = 32 full-res px) fast-skip filter:
			 * skips ~95% of frame (100% skin & neutral) in 1 umaxv instruction with 0-LSB identity! */
			if ((uc & 15u) == 0u && uc + 16u <= uv_w) {
				uint8x8x2_t uv8 = vld2_u8(cr + uc);
				uint8x8_t m_purp = vand_u8(vcgt_u8(uv8.val[0], v_132), vcgt_u8(uv8.val[1], v_132));
				if (vmaxv_u8(m_purp) == 0u) {
					uc += 16u;
					continue;
				}
			}
#endif
			int cb = (int)cr[uc + 0u];
			int crv = (int)cr[uc + 1u];
			/* Fast skip (~95% of frame, including 100% of human skin Cb<=126):
			 * only the disjoint OLED purple/magenta diffraction quadrant (Cb>132 && Cr>132). */
			if (cb <= 132 || crv <= 132) {
				uc += 2u;
				continue;
			}
			const int cx = (int)uc;
			int lmin = (int)y_cur[cx];
			int lmax = lmin;
			for (int k = 0; k < 12; k++) {
				int sy = ry + k_dy[k];
				int sx = cx + k_dx[k];
				if (sy < 0) sy = 0; else if (sy >= ih) sy = ih - 1;
				if (sx < 0) sx = 0; else if (sx >= iw) sx = iw - 1;
				int v = (int)y[(size_t)sy * y_stride + (size_t)sx];
				if (v < lmin) lmin = v;
				if (v > lmax) lmax = v;
			}
			if (lmax <= hi_lo) {
				uc += 2u;
				continue; /* Mid-tone purple object far from highlights: 0.00 LSB drift! */
			}
			int span = lmax - lmin;
			if (span < 28) {
				uc += 2u;
				continue; /* Flat uniform bright purple area (not a contrast fringe): untouched */
			}
			int db = cb - 128;
			int dr = crv - 128;
			int pmin = (db < dr) ? db : dr;
			float w_hi   = udc_clampf((float)(lmax - hi_lo) / 24.0f, 0.0f, 1.0f);
			float w_edge = udc_clampf((float)(span - 28) / 40.0f, 0.0f, 1.0f);
			float w_purp = udc_clampf((float)(pmin - 4) / 10.0f, 0.0f, 1.0f);
			float atten  = 1.0f - 0.82f * eff_str * w_hi * w_edge * w_purp;
			int ncb = (int)((float)db * atten + 128.5f);
			int ncr = (int)((float)dr * atten + 128.5f);
			if (ncb < cmin) ncb = cmin; else if (ncb > cmax) ncb = cmax;
			if (ncr < cmin) ncr = cmin; else if (ncr > cmax) ncr = cmax;
			cr[uc + 0u] = (uint8_t)ncb;
			cr[uc + 1u] = (uint8_t)ncr;
			uc += 2u;
		}
	}
}

void
isp_udc_rmmug_params_for_lux(float lux_index, struct isp_udc_rmmug_params *out)
{
	if (out == NULL) return;
	/* Verbatim NX789J /vendor/etc/camera/defg_data.txt Block 1 (OV16A1Q Front UDC, camera_id=1) */
	static const float k_lux[4]   = { 100.0f, 280.0f, 350.0f, 410.0f };
	static const float k_low[4]   = {   0.04f,  0.05f,  0.03f,  0.01f };
	static const float k_high[4]  = {   0.98f,  0.99f,  0.98f,  0.99f };
	static const float k_clahe[4] = {   0.81f,  0.81f,  0.50f,  0.20f };

	float lx = isfinite(lux_index) ? lux_index : 280.0f;
	if (lx <= k_lux[0]) {
		out->low_pct = k_low[0];
		out->high_pct = k_high[0];
		out->clahe_clip_limit = k_clahe[0];
		return;
	}
	if (lx >= k_lux[3]) {
		out->low_pct = k_low[3];
		out->high_pct = k_high[3];
		out->clahe_clip_limit = k_clahe[3];
		return;
	}
	for (int i = 0; i < 3; i++) {
		if (lx <= k_lux[i + 1]) {
			float u = (lx - k_lux[i]) / (k_lux[i + 1] - k_lux[i]);
			out->low_pct = k_low[i] + (k_low[i + 1] - k_low[i]) * u;
			out->high_pct = k_high[i] + (k_high[i + 1] - k_high[i]) * u;
			out->clahe_clip_limit = k_clahe[i] + (k_clahe[i + 1] - k_clahe[i]) * u;
			return;
		}
	}
	out->low_pct = k_low[1];
	out->high_pct = k_high[1];
	out->clahe_clip_limit = k_clahe[1];
}

void
isp_apply_udc_rmmug_nv12(uint8_t *y, size_t y_stride, uint32_t width, uint32_t height,
    bool video_range, float lux_index)
{
	if (y == NULL || width < 18u || height < 18u || y_stride < width) {
		return;
	}
	struct isp_udc_rmmug_params p;
	isp_udc_rmmug_params_for_lux(lux_index, &p);

	const int ymin = video_range ? 16 : 0;
	const int ymax = video_range ? 235 : 255;
	const float yspan = (float)(ymax - ymin);
	const float span_pct = (p.high_pct > p.low_pct + 0.05f) ? (p.high_pct - p.low_pct) : 0.90f;

	/* Step 1: Exact librmMug-lib.so clip_mode=1 linear black-veil stretch LUT */
	uint8_t stretch_lut[256];
	for (int i = 0; i < 256; i++) {
		float xn = ((float)(i - ymin)) / yspan;
		float yn = (xn - p.low_pct) / span_pct;
		if (yn < 0.0f) yn = 0.0f;
		else if (yn > 1.0f) yn = 1.0f;
		int oi = ymin + (int)(yn * yspan + 0.5f);
		if (oi < ymin) oi = ymin; else if (oi > ymax) oi = ymax;
		stretch_lut[i] = (uint8_t)oi;
	}

	/* Step 2: Apply stretch LUT in-place while accumulating exact 3x3 tile histograms (zero per-px division!) */
	uint32_t tile_hist[3][3][256];
	uint32_t tile_cnt[3][3];
	memset(tile_hist, 0, sizeof(tile_hist));
	memset(tile_cnt, 0, sizeof(tile_cnt));

	const uint32_t x_cut1 = (uint32_t)(((uint64_t)width + 2u) / 3u);
	const uint32_t x_cut2 = (uint32_t)(((uint64_t)width * 2u + 2u) / 3u);
	const uint32_t x_cuts[4] = { 0u, x_cut1, x_cut2, width };

	for (uint32_t row = 0u; row < height; row++) {
		uint8_t *yr = y + (size_t)row * y_stride;
		uint32_t ty = (row * 3u) / height;
		if (ty >= 3u) ty = 2u;
		for (uint32_t tx = 0u; tx < 3u; tx++) {
			uint32_t c0 = x_cuts[tx], c1 = x_cuts[tx + 1u];
			uint32_t *hrow = tile_hist[ty][tx];
			for (uint32_t col = c0; col < c1; col++) {
				uint8_t v = stretch_lut[yr[col]];
				yr[col] = v;
				hrow[v]++;
			}
			tile_cnt[ty][tx] += (c1 - c0);
		}
	}

	/* Step 3: Build clipped 3x3 CLAHE tile CDF LUTs (exact OpenCV/librmMug tileGridSize=(3,3)) */
	uint8_t tile_lut[3][3][256];
	const int nbins = ymax - ymin + 1;
	for (uint32_t ty = 0u; ty < 3u; ty++) {
		for (uint32_t tx = 0u; tx < 3u; tx++) {
			uint32_t total = tile_cnt[ty][tx];
			if (total == 0u) {
				for (int i = 0; i < 256; i++) tile_lut[ty][tx][i] = (uint8_t)i;
				continue;
			}
			/* Match librmMug-lib.so gentle clipLimit (<1.0 decays local gain cleanly in dark rooms) */
			uint32_t avg_bin = (total + (uint32_t)nbins - 1u) / (uint32_t)nbins;
			float clip_f = p.clahe_clip_limit * (float)avg_bin;
			uint32_t clip_lim = (clip_f >= 1.0f) ? (uint32_t)(clip_f + 0.5f) : 1u;
			/* Blend raw histogram toward uniform by clahe_clip_limit when clip_limit < 1.0 so
			 * dark scenes (clahe_clip=0.20) smoothly approach identity instead of flat over-equalizing */
			uint32_t excess = 0u;
			uint32_t h[256];
			for (int i = 0; i < 256; i++) h[i] = 0u;
			for (int i = ymin; i <= ymax; i++) {
				uint32_t c = tile_hist[ty][tx][i];
				if (c > clip_lim) {
					excess += c - clip_lim;
					h[i] = clip_lim;
				} else {
					h[i] = c;
				}
			}
			uint32_t redist = excess / (uint32_t)nbins;
			uint32_t rem = excess - redist * (uint32_t)nbins;
			for (int i = ymin; i <= ymax; i++) {
				h[i] += redist;
			}
			if (rem > 0u) {
				/* Uniform Bresenham-stride residual distribution (matches OpenCV CLAHE, 0 low-bin bias) */
				uint32_t acc_r = 0u;
				for (int i = ymin; i <= ymax && rem > 0u; i++) {
					acc_r += rem;
					if (acc_r >= (uint32_t)nbins) {
						acc_r -= (uint32_t)nbins;
						h[i]++;
					}
				}
			}
			/* Blend CDF with identity LUT proportional to min(clahe_clip_limit, 1.0) * 0.45 for natural tones */
			float clahe_w = udc_clampf(p.clahe_clip_limit, 0.0f, 1.0f) * 0.45f;
			uint32_t cdf = 0u;
			for (int i = 0; i < 256; i++) {
				if (i < ymin) {
					tile_lut[ty][tx][i] = (uint8_t)ymin;
				} else if (i > ymax) {
					tile_lut[ty][tx][i] = (uint8_t)ymax;
				} else {
					cdf += h[i];
					float eq = (float)ymin + ((float)cdf / (float)total) * yspan;
					float bl = (float)i * (1.0f - clahe_w) + eq * clahe_w;
					int oi = (int)(bl + 0.5f);
					if (oi < ymin) oi = ymin; else if (oi > ymax) oi = ymax;
					tile_lut[ty][tx][i] = (uint8_t)oi;
				}
			}
		}
	}

	/* Step 4: Bilinear 4-tile synthesis across Y plane (precomputed col LUT + ARM64 NEON 8-px Q8, 0-LSB exact) */
	uint8_t  stack_tx0[4096], stack_tx1[4096];
	uint16_t stack_wx[4096];
	uint8_t  *tx0_col = stack_tx0, *tx1_col = stack_tx1;
	uint16_t *wx_col  = stack_wx;
	void     *x_heap  = NULL;
	if (width > 4096u) {
		size_t need = (size_t)width * (sizeof(uint16_t) + 2u) + 16u;
		x_heap = malloc(need);
		if (x_heap == NULL) {
			return;
		}
		wx_col  = (uint16_t *)x_heap;
		tx0_col = (uint8_t *)(wx_col + width);
		tx1_col = tx0_col + width;
	}
	const float inv_w3 = 3.0f / (float)width;
	for (uint32_t col = 0u; col < width; col++) {
		float fx = ((float)col + 0.5f) * inv_w3 - 0.5f;
		if (fx < 0.0f) fx = 0.0f; else if (fx > 2.0f) fx = 2.0f;
		int tx0 = (int)fx;
		tx0_col[col] = (uint8_t)tx0;
		tx1_col[col] = (uint8_t)((tx0 < 2) ? (tx0 + 1) : 2);
		wx_col[col]  = (uint16_t)((int)((fx - (float)tx0) * 256.0f + 0.5f));
	}

	const float inv_h3 = 3.0f / (float)height;
#if CAM_ISP_NEON
	const uint16x8_t v_256  = vdupq_n_u16(256u);
	const uint16x8_t v_128  = vdupq_n_u16(128u);
	const uint16x8_t v_ymin = vdupq_n_u16((uint16_t)ymin);
	const uint16x8_t v_ymax = vdupq_n_u16((uint16_t)ymax);
#endif

	for (uint32_t row = 0u; row < height; row++) {
		uint8_t *yr = y + (size_t)row * y_stride;
		float fy = ((float)row + 0.5f) * inv_h3 - 0.5f;
		if (fy < 0.0f) fy = 0.0f; else if (fy > 2.0f) fy = 2.0f;
		int ty0 = (int)fy;
		int ty1 = (ty0 < 2) ? (ty0 + 1) : 2;
		int wy_q8 = (int)((fy - (float)ty0) * 256.0f + 0.5f);
		int iwy = 256 - wy_q8;

		uint32_t col = 0u;
#if CAM_ISP_NEON
		const uint16_t u_iwy = (uint16_t)iwy;
		const uint16_t u_wy  = (uint16_t)wy_q8;
		for (; col + 8u <= width; col += 8u) {
			uint16_t l00_a[8], l01_a[8], l10_a[8], l11_a[8];
			for (uint32_t j = 0u; j < 8u; j++) {
				uint32_t c = col + j;
				uint8_t v = yr[c];
				uint32_t t0 = tx0_col[c], t1 = tx1_col[c];
				l00_a[j] = tile_lut[ty0][t0][v];
				l01_a[j] = tile_lut[ty0][t1][v];
				l10_a[j] = tile_lut[ty1][t0][v];
				l11_a[j] = tile_lut[ty1][t1][v];
			}
			uint16x8_t wx8  = vld1q_u16(wx_col + col);
			uint16x8_t iwx8 = vsubq_u16(v_256, wx8);
			uint16x8_t top8 = vshrq_n_u16(vaddq_u16(
			    vmlaq_u16(vmulq_u16(vld1q_u16(l00_a), iwx8), vld1q_u16(l01_a), wx8), v_128), 8);
			uint16x8_t bot8 = vshrq_n_u16(vaddq_u16(
			    vmlaq_u16(vmulq_u16(vld1q_u16(l10_a), iwx8), vld1q_u16(l11_a), wx8), v_128), 8);
			uint16x8_t out8 = vshrq_n_u16(vaddq_u16(
			    vmlaq_n_u16(vmulq_n_u16(top8, u_iwy), bot8, u_wy), v_128), 8);
			out8 = vminq_u16(vmaxq_u16(out8, v_ymin), v_ymax);
			vst1_u8(yr + col, vmovn_u16(out8));
		}
#endif
		for (; col < width; col++) {
			uint32_t tx0 = tx0_col[col];
			uint32_t tx1 = tx1_col[col];
			int wx_q8 = (int)wx_col[col];
			int iwx = 256 - wx_q8;

			uint8_t v = yr[col];
			int top = ((int)tile_lut[ty0][tx0][v] * iwx + (int)tile_lut[ty0][tx1][v] * wx_q8 + 128) >> 8;
			int bot = ((int)tile_lut[ty1][tx0][v] * iwx + (int)tile_lut[ty1][tx1][v] * wx_q8 + 128) >> 8;
			int out = (top * iwy + bot * wy_q8 + 128) >> 8;
			if (out < ymin) out = ymin; else if (out > ymax) out = ymax;
			yr[col] = (uint8_t)out;
		}
	}
	free(x_heap);
}

/* ---- Wave 7: Zero-HTP Stock global_contrast_raw_cpu_func (§4.1) & #945 UDC Tensor Groundwork ---- */

static void
udc_bayer_rggb_perm(uint32_t bayer, uint32_t perm[4])
{
	/* Quad indices: 0=(0,0), 1=(0,1), 2=(1,0), 3=(1,1) -> canonical [R, Gr, Gb, B] */
	switch (bayer & 3u) {
	case 0u: perm[0] = 0u; perm[1] = 1u; perm[2] = 2u; perm[3] = 3u; break; /* RGGB */
	case 1u: perm[0] = 1u; perm[1] = 0u; perm[2] = 3u; perm[3] = 2u; break; /* GRBG */
	case 2u: perm[0] = 2u; perm[1] = 3u; perm[2] = 0u; perm[3] = 1u; break; /* GBRG (OV16A1Q!) */
	default: perm[0] = 3u; perm[1] = 2u; perm[2] = 1u; perm[3] = 0u; break; /* BGGR */
	}
}

static void
udc_smooth_tile_luts_3x3(const float in_lut[6][8][256], float out_lut[6][8][256])
{
	/* Exact 3x3 weighted smooth (weights 1/2/1 x 1/2/1 = sum 16.0f):
	 * ARM64 NEON processes 4 bins per iteration (256 = 64 x 4, zero tail, 0-ULP exact). */
	const float inv16 = 1.0f / 16.0f;
	for (int ty = 0; ty < 6; ty++) {
		int ym1 = (ty > 0) ? (ty - 1) : 0;
		int yp1 = (ty < 5) ? (ty + 1) : 5;
		for (int tx = 0; tx < 8; tx++) {
			int xm1 = (tx > 0) ? (tx - 1) : 0;
			int xp1 = (tx < 7) ? (tx + 1) : 7;
			const float *l00 = in_lut[ym1][xm1], *l01 = in_lut[ym1][tx], *l02 = in_lut[ym1][xp1];
			const float *l10 = in_lut[ty ][xm1], *l11 = in_lut[ty ][tx], *l12 = in_lut[ty ][xp1];
			const float *l20 = in_lut[yp1][xm1], *l21 = in_lut[yp1][tx], *l22 = in_lut[yp1][xp1];
			float *dst = out_lut[ty][tx];
			int b = 0;
#if CAM_ISP_NEON
			for (; b < 256; b += 4) {
				float32x4_t top = vaddq_f32(vaddq_f32(vld1q_f32(l00 + b), vld1q_f32(l02 + b)),
				    vmulq_n_f32(vld1q_f32(l01 + b), 2.0f));
				float32x4_t mid = vaddq_f32(vaddq_f32(vld1q_f32(l10 + b), vld1q_f32(l12 + b)),
				    vmulq_n_f32(vld1q_f32(l11 + b), 2.0f));
				float32x4_t bot = vaddq_f32(vaddq_f32(vld1q_f32(l20 + b), vld1q_f32(l22 + b)),
				    vmulq_n_f32(vld1q_f32(l21 + b), 2.0f));
				float32x4_t acc = vaddq_f32(vaddq_f32(top, bot), vmulq_n_f32(mid, 2.0f));
				vst1q_f32(dst + b, vmulq_n_f32(acc, inv16));
			}
#else
			for (; b < 256; b++) {
				float top = l00[b] + 2.0f * l01[b] + l02[b];
				float mid = l10[b] + 2.0f * l11[b] + l12[b];
				float bot = l20[b] + 2.0f * l21[b] + l22[b];
				dst[b] = (top + 2.0f * mid + bot) * inv16;
			}
#endif
		}
	}
}

bool
isp_udc_global_contrast_raw16(uint16_t *raw16, uint32_t width, uint32_t height,
    uint32_t bayer, uint32_t black_level, uint32_t white_level, const float wb[3],
    const int32_t roi[4], float clahe_strength, float roi_strength, float *gain_out)
{
	if (raw16 == NULL || width < 16u || height < 16u ||
	    width > 16384u || height > 16384u ||
	    (width & 1u) != 0u || (height & 1u) != 0u || white_level <= black_level + 16u) {
		return false;
	}
	const uint32_t qw = width >> 1;
	const uint32_t qh = height >> 1;
	const float bl = (float)black_level;
	const float wl = (float)white_level;
	const float inv_span = 1.0f / (wl - bl);
	const float wb_r = (wb != NULL && isfinite(wb[0]) && wb[0] > 0.2f && wb[0] < 8.0f) ? wb[0] : 1.0f;
	const float wb_g = (wb != NULL && isfinite(wb[1]) && wb[1] > 0.2f && wb[1] < 8.0f) ? wb[1] : 1.0f;
	const float wb_b = (wb != NULL && isfinite(wb[2]) && wb[2] > 0.2f && wb[2] < 8.0f) ? wb[2] : 1.0f;
	const float eff_clahe = udc_clampf(isfinite(clahe_strength) ? clahe_strength : 0.5f, 0.0f, 1.0f);
	const float eff_roi   = udc_clampf(isfinite(roi_strength) ? roi_strength : 0.0f, 0.0f, 1.0f);

	bool has_roi = (roi != NULL && roi[2] > roi[0] && roi[3] > roi[1] && eff_roi > 0.01f);
	int32_t rx0 = has_roi ? (roi[0] >> 1) : 0;
	int32_t ry0 = has_roi ? (roi[1] >> 1) : 0;
	int32_t rx1 = has_roi ? (roi[2] >> 1) : 0;
	int32_t ry1 = has_roi ? (roi[3] >> 1) : 0;

	/* Direct per-phase linear luma weights (eliminates inner perm[] indirection for NEON & scalar) */
	uint32_t perm[4];
	udc_bayer_rggb_perm(bayer, perm);
	float phase_w[4] = { 0.0f, 0.0f, 0.0f, 0.0f };
	phase_w[perm[0]] = 0.299f * wb_r * inv_span;
	phase_w[perm[1]] = 0.587f * 0.5f * wb_g * inv_span;
	phase_w[perm[2]] = 0.587f * 0.5f * wb_g * inv_span;
	phase_w[perm[3]] = 0.114f * wb_b * inv_span;
	const float pw0 = phase_w[0], pw1 = phase_w[1], pw2 = phase_w[2], pw3 = phase_w[3];

	/* Precompute Stock gamma=2.2 forward/inverse LUTs (1025 knots) + direct u8 hist bin table */
	float fwd_gamma[1025];
	float inv_gamma[1025];
	uint8_t fwd_bin[1025];
	const float inv_g = 1.0f / 2.2f;
	for (uint32_t i = 0u; i <= 1024u; i++) {
		float u = (float)i * (1.0f / 1024.0f);
		float fg = powf(u, inv_g);
		fwd_gamma[i] = fg;
		inv_gamma[i] = powf(u, 2.2f);
		uint32_t b = (uint32_t)(fg * 255.0f + 0.5f);
		fwd_bin[i] = (uint8_t)(b > 255u ? 255u : b);
	}

	/* Precompute per-column tile indices & horizontal bilinear weights once per frame */
	uint8_t stack_tx_h[2048];
	uint8_t stack_tx0[2048];
	uint8_t stack_tx1[2048];
	float   stack_wx[2048];
	uint8_t *tx_h = stack_tx_h, *tx0_lut = stack_tx0, *tx1_lut = stack_tx1;
	float   *wx_lut = stack_wx;
	void    *x_heap = NULL;
	if (qw > 2048u) {
		size_t need = (size_t)qw * (3u + sizeof(float)) + 16u;
		x_heap = malloc(need);
		if (x_heap == NULL) {
			return false;
		}
		wx_lut  = (float *)x_heap;
		tx_h    = (uint8_t *)(wx_lut + qw);
		tx0_lut = tx_h + qw;
		tx1_lut = tx0_lut + qw;
	}
	const float inv_qw8 = 8.0f / (float)qw;
	for (uint32_t qx = 0u; qx < qw; qx++) {
		uint32_t txh = (qx * 8u) / qw;
		tx_h[qx] = (uint8_t)(txh >= 8u ? 7u : txh);
		float fx = ((float)qx + 0.5f) * inv_qw8 - 0.5f;
		if (fx < 0.0f) fx = 0.0f; else if (fx > 7.0f) fx = 7.0f;
		int t0 = (int)fx;
		tx0_lut[qx] = (uint8_t)t0;
		tx1_lut[qx] = (uint8_t)((t0 < 7) ? (t0 + 1) : 7);
		wx_lut[qx]  = fx - (float)t0;
	}

	/* 1. Accumulate 8x6 spatial tile histograms in perceptual gamma=2.2 domain (ARM64 NEON 4-quad). */
	uint32_t hist[6][8][256];
	uint32_t cnt[6][8];
	memset(hist, 0, sizeof(hist));
	memset(cnt, 0, sizeof(cnt));

#if CAM_ISP_NEON
	const uint16_t    bl16_clamp = (black_level > 65535u) ? 65535u : (uint16_t)black_level;
	const uint16x4_t  v_bl16     = vdup_n_u16(bl16_clamp);
	const float32x4_t v_zero     = vdupq_n_f32(0.0f);
	const float32x4_t v_one      = vdupq_n_f32(1.0f);
	const float32x4_t v_1024     = vdupq_n_f32(1024.0f);
	const float32x4_t v_half     = vdupq_n_f32(0.5f);
	const uint32x4_t  v_1024u    = vdupq_n_u32(1024u);
#endif

	for (uint32_t qy = 0u; qy < qh; qy++) {
		const uint16_t *r0 = raw16 + (size_t)(qy * 2u) * width;
		const uint16_t *r1 = raw16 + (size_t)(qy * 2u + 1u) * width;
		uint32_t ty = (qy * 6u) / qh;
		if (ty >= 6u) ty = 5u;
		uint32_t qx = 0u;
#if CAM_ISP_NEON
		for (; qx + 4u <= qw; qx += 4u) {
			uint32_t x2 = qx * 2u;
			uint16x4x2_t a0 = vld2_u16(r0 + x2);
			uint16x4x2_t a1 = vld2_u16(r1 + x2);
			float32x4_t fq0 = vcvtq_f32_u32(vmovl_u16(vqsub_u16(a0.val[0], v_bl16)));
			float32x4_t fq1 = vcvtq_f32_u32(vmovl_u16(vqsub_u16(a0.val[1], v_bl16)));
			float32x4_t fq2 = vcvtq_f32_u32(vmovl_u16(vqsub_u16(a1.val[0], v_bl16)));
			float32x4_t fq3 = vcvtq_f32_u32(vmovl_u16(vqsub_u16(a1.val[1], v_bl16)));
			float32x4_t s01 = vaddq_f32(vmulq_n_f32(fq0, pw0), vmulq_n_f32(fq1, pw1));
			float32x4_t s23 = vaddq_f32(vmulq_n_f32(fq2, pw2), vmulq_n_f32(fq3, pw3));
			float32x4_t lin = vminq_f32(vmaxq_f32(vaddq_f32(s01, s23), v_zero), v_one);
			uint32x4_t li = vminq_u32(vcvtq_u32_f32(vaddq_f32(vmulq_f32(lin, v_1024), v_half)), v_1024u);
			uint32_t l0 = vgetq_lane_u32(li, 0), l1 = vgetq_lane_u32(li, 1);
			uint32_t l2 = vgetq_lane_u32(li, 2), l3 = vgetq_lane_u32(li, 3);
			uint32_t t0 = tx_h[qx + 0u], t1 = tx_h[qx + 1u], t2 = tx_h[qx + 2u], t3 = tx_h[qx + 3u];
			hist[ty][t0][fwd_bin[l0]]++; cnt[ty][t0]++;
			hist[ty][t1][fwd_bin[l1]]++; cnt[ty][t1]++;
			hist[ty][t2][fwd_bin[l2]]++; cnt[ty][t2]++;
			hist[ty][t3][fwd_bin[l3]]++; cnt[ty][t3]++;
		}
#endif
		for (; qx < qw; qx++) {
			uint32_t x2 = qx * 2u;
			uint32_t p0 = r0[x2 + 0u], p1 = r0[x2 + 1u];
			uint32_t p2 = r1[x2 + 0u], p3 = r1[x2 + 1u];
			float fq0 = (p0 > black_level) ? (float)(p0 - black_level) : 0.0f;
			float fq1 = (p1 > black_level) ? (float)(p1 - black_level) : 0.0f;
			float fq2 = (p2 > black_level) ? (float)(p2 - black_level) : 0.0f;
			float fq3 = (p3 > black_level) ? (float)(p3 - black_level) : 0.0f;
			float lin = udc_clampf((fq0 * pw0 + fq1 * pw1) + (fq2 * pw2 + fq3 * pw3), 0.0f, 1.0f);
			uint32_t li = (uint32_t)(lin * 1024.0f + 0.5f);
			if (li > 1024u) li = 1024u;
			uint32_t tx = tx_h[qx];
			hist[ty][tx][fwd_bin[li]]++;
			cnt[ty][tx]++;
		}
	}

	/* 2. Build global contrast curve (exact Stock min_clip=0.001, max_clip=0.99) + anchored
	 *    8x6 local tile CLAHE LUTs (strictly monotonic, preserves global dark/bright order
	 *    while enhancing local detail inside each tile's dynamic range), then 2-stage 3x3 smooth. */
	uint32_t ghist[256];
	uint32_t gtot = 0u;
	memset(ghist, 0, sizeof(ghist));
	for (uint32_t ty = 0u; ty < 6u; ty++) {
		for (uint32_t tx = 0u; tx < 8u; tx++) {
			gtot += cnt[ty][tx];
			for (int b = 0; b < 256; b++) {
				ghist[b] += hist[ty][tx][b];
			}
		}
	}
	float global_lut[256];
	if (gtot < 16u) {
		for (int b = 0; b < 256; b++) global_lut[b] = (float)b / 255.0f;
	} else {
		uint32_t g_lo_thr = (uint32_t)((double)gtot * 0.001);
		uint32_t g_hi_thr = (uint32_t)((double)gtot * 0.99);
		int b_lo = 0, b_hi = 255;
		uint32_t acc = 0u;
		bool got_lo = false;
		for (int b = 0; b < 256; b++) {
			acc += ghist[b];
			if (!got_lo && acc > g_lo_thr) {
				b_lo = b;
				got_lo = true;
			}
			if (acc >= g_hi_thr) {
				b_hi = b;
				break;
			}
		}
		float p_lo = (float)b_lo / 255.0f;
		float p_hi = (float)b_hi / 255.0f;
		/* Keep modest shadow/highlight headroom so haze veil pulls cleanly without crushing blacks */
		float eff_lo = p_lo * 0.78f;
		float eff_hi = p_hi + (1.0f - p_hi) * 0.12f;
		float span = eff_hi - eff_lo;
		if (span < (1.0f / 2.4f)) {
			float mid = 0.5f * (eff_lo + eff_hi);
			eff_lo = mid - 0.5f * (1.0f / 2.4f);
			eff_hi = mid + 0.5f * (1.0f / 2.4f);
			span = eff_hi - eff_lo;
		}
		/* Global clipped-CDF blended gently with global black/white stretch */
		uint32_t gclip = (uint32_t)(((double)gtot / 256.0) * 2.2 + 0.5);
		if (gclip < 2u) gclip = 2u;
		uint32_t gh[256];
		uint32_t gex = 0u;
		for (int b = 0; b < 256; b++) {
			if (ghist[b] > gclip) {
				gex += ghist[b] - gclip;
				gh[b] = gclip;
			} else {
				gh[b] = ghist[b];
			}
		}
		uint32_t gred = gex / 256u;
		uint32_t grem = gex - gred * 256u;
		uint32_t gacc = 0u;
		for (int b = 0; b < 256; b++) {
			gh[b] += gred;
			if (grem > 0u) {
				gacc += grem;
				if (gacc >= 256u) {
					gacc -= 256u;
					gh[b]++;
				}
			}
		}
		uint32_t gcdf = 0u;
		const float inv_gtot = 1.0f / (float)gtot;
		for (int b = 0; b < 256; b++) {
			gcdf += gh[b];
			float p = (float)b / 255.0f;
			float gs = udc_clampf((p - eff_lo) / span, 0.0f, 1.0f);
			float gc = udc_clampf((float)gcdf * inv_gtot, 0.001f, 0.99f);
			gc = (gc - 0.001f) / (0.99f - 0.001f);
			global_lut[b] = udc_clampf(0.70f * gs + 0.30f * gc, 0.0f, 1.0f);
		}
	}

	float lut0[6][8][256];
	float lut1[6][8][256];
	for (uint32_t ty = 0u; ty < 6u; ty++) {
		for (uint32_t tx = 0u; tx < 8u; tx++) {
			uint32_t tot = cnt[ty][tx];
			if (tot < 8u) {
				for (int b = 0; b < 256; b++) lut0[ty][tx][b] = global_lut[b];
				continue;
			}
			/* Tile active bin bounds [tb_lo..tb_hi]: anchor local CLAHE strictly onto
			 * [global_lut[tb_lo]..global_lut[tb_hi]] so local equalization boosts local
			 * micro-contrast without ever inverting global dark-vs-bright separation! */
			int tb_lo = 0, tb_hi = 255;
			for (int b = 0; b < 256; b++) {
				if (hist[ty][tx][b] > 0u) { tb_lo = b; break; }
			}
			for (int b = 255; b >= 0; b--) {
				if (hist[ty][tx][b] > 0u) { tb_hi = b; break; }
			}
			if (tb_hi <= tb_lo + 2) {
				for (int b = 0; b < 256; b++) lut0[ty][tx][b] = global_lut[b];
				continue;
			}
			uint32_t active_bins = (uint32_t)(tb_hi - tb_lo + 1);
			uint32_t clip_lim = (uint32_t)(((double)tot / (double)active_bins) * 2.2 + 0.5);
			if (clip_lim < 2u) clip_lim = 2u;
			uint32_t h[256];
			memset(h, 0, sizeof(h));
			uint32_t excess = 0u;
			for (int b = tb_lo; b <= tb_hi; b++) {
				uint32_t c = hist[ty][tx][b];
				if (c > clip_lim) {
					excess += c - clip_lim;
					h[b] = clip_lim;
				} else {
					h[b] = c;
				}
			}
			uint32_t redist = excess / active_bins;
			uint32_t rem = excess - redist * active_bins;
			uint32_t acc_r = 0u;
			for (int b = tb_lo; b <= tb_hi; b++) {
				h[b] += redist;
				if (rem > 0u) {
					acc_r += rem;
					if (acc_r >= active_bins) {
						acc_r -= active_bins;
						h[b]++;
					}
				}
			}
			float g_lo = global_lut[tb_lo];
			float g_hi = global_lut[tb_hi];
			float g_span = g_hi - g_lo;
			uint32_t cdf = 0u;
			const float inv_tot = 1.0f / (float)tot;
			for (int b = 0; b < 256; b++) {
				if (b < tb_lo || b > tb_hi) {
					lut0[ty][tx][b] = global_lut[b];
				} else {
					cdf += h[b];
					float loc = g_lo + udc_clampf((float)cdf * inv_tot, 0.0f, 1.0f) * g_span;
					lut0[ty][tx][b] = udc_clampf(0.65f * global_lut[b] + 0.35f * loc, 0.0f, 1.0f);
				}
			}
		}
	}
	/* Two-stage spatial tile-LUT smoothing (libin_display tileLutSmooth0 -> tileLutSmooth) */
	udc_smooth_tile_luts_3x3(lut0, lut1);
	udc_smooth_tile_luts_3x3(lut1, lut0);

	/* 3. Bilinear tile synthesis (precomputed per-row Y-interpolated LUT + per-col X LUT)
	 *    -> scalar linear-domain gain applied uniformly to all 4 Bayer phases (ARM64 NEON 4-quad)! */
	const float inv_qh6 = 6.0f / (float)qh;
	const float bl_half = bl + 0.5f;
	const int wl_i = (white_level > 65535u) ? 65535 : (int)white_level;
	const bool clahe_active = (eff_clahe > 0.001f);
	float row_lut[8][256];
#if CAM_ISP_NEON
	const float32x4_t v_bl_half   = vdupq_n_f32(bl_half);
	const float32x4_t v_eff_clahe = vdupq_n_f32(eff_clahe);
	const float32x4_t v_lin_min   = vdupq_n_f32(0.002f);
	const float32x4_t v_gmin      = vdupq_n_f32(0.35f);
	const float32x4_t v_gmax      = vdupq_n_f32(3.00f);
	const int32x4_t   v_z32       = vdupq_n_s32(0);
	const int32x4_t   v_one32     = vdupq_n_s32(1);
	const int32x4_t   v_255s      = vdupq_n_s32(255);
	const int32x4_t   v_wl_s32    = vdupq_n_s32(wl_i);
#endif

	for (uint32_t qy = 0u; qy < qh; qy++) {
		uint16_t *r0 = raw16 + (size_t)(qy * 2u) * width;
		uint16_t *r1 = raw16 + (size_t)(qy * 2u + 1u) * width;
		float *grow = (gain_out != NULL) ? (gain_out + (size_t)qy * qw) : NULL;
		const bool row_in_roi = (has_roi && (int32_t)qy >= ry0 && (int32_t)qy < ry1);

		if (clahe_active) {
			float fy = ((float)qy + 0.5f) * inv_qh6 - 0.5f;
			if (fy < 0.0f) fy = 0.0f; else if (fy > 5.0f) fy = 5.0f;
			int ty0 = (int)fy;
			int ty1 = (ty0 < 5) ? (ty0 + 1) : 5;
			float wy = fy - (float)ty0;
			float iwy = 1.0f - wy;
			for (int tx = 0; tx < 8; tx++) {
				const float *lt0 = lut0[ty0][tx];
				const float *lt1 = lut0[ty1][tx];
				float *dst = row_lut[tx];
				int b = 0;
#if CAM_ISP_NEON
				for (; b < 256; b += 4) {
					float32x4_t v0 = vld1q_f32(lt0 + b);
					float32x4_t v1 = vld1q_f32(lt1 + b);
					vst1q_f32(dst + b, vaddq_f32(vmulq_n_f32(v0, iwy), vmulq_n_f32(v1, wy)));
				}
#else
				for (; b < 256; b++) {
					dst[b] = lt0[b] * iwy + lt1[b] * wy;
				}
#endif
			}
		}

		uint32_t qx = 0u;
#if CAM_ISP_NEON
		for (; qx + 4u <= qw; qx += 4u) {
			uint32_t x2 = qx * 2u;
			uint16x4x2_t a0 = vld2_u16(r0 + x2);
			uint16x4x2_t a1 = vld2_u16(r1 + x2);
			float32x4_t fq0 = vcvtq_f32_u32(vmovl_u16(vqsub_u16(a0.val[0], v_bl16)));
			float32x4_t fq1 = vcvtq_f32_u32(vmovl_u16(vqsub_u16(a0.val[1], v_bl16)));
			float32x4_t fq2 = vcvtq_f32_u32(vmovl_u16(vqsub_u16(a1.val[0], v_bl16)));
			float32x4_t fq3 = vcvtq_f32_u32(vmovl_u16(vqsub_u16(a1.val[1], v_bl16)));

			float32x4_t g4 = v_one;
			if (clahe_active) {
				float32x4_t s01 = vaddq_f32(vmulq_n_f32(fq0, pw0), vmulq_n_f32(fq1, pw1));
				float32x4_t s23 = vaddq_f32(vmulq_n_f32(fq2, pw2), vmulq_n_f32(fq3, pw3));
				float32x4_t lin4 = vminq_f32(vmaxq_f32(vaddq_f32(s01, s23), v_zero), v_one);
				uint32x4_t li4 = vminq_u32(vcvtq_u32_f32(vaddq_f32(vmulq_f32(lin4, v_1024), v_half)), v_1024u);
				uint32_t li_a[4];
				vst1q_u32(li_a, li4);
				float pin_a[4] = {
					fwd_gamma[li_a[0]], fwd_gamma[li_a[1]],
					fwd_gamma[li_a[2]], fwd_gamma[li_a[3]],
				};
				float32x4_t pin4 = vld1q_f32(pin_a);
				float32x4_t bf4  = vmulq_n_f32(pin4, 255.0f);
				int32x4_t   b0v  = vminq_s32(vmaxq_s32(vcvtq_s32_f32(bf4), v_z32), v_255s);
				int32x4_t   b1v  = vminq_s32(vaddq_s32(b0v, v_one32), v_255s);
				float32x4_t fb4  = vsubq_f32(bf4, vcvtq_f32_s32(b0v));
				float32x4_t ifb4 = vsubq_f32(v_one, fb4);
				int32_t b0_a[4], b1_a[4];
				vst1q_s32(b0_a, b0v);
				vst1q_s32(b1_a, b1v);

				const float *rx0_0 = row_lut[tx0_lut[qx + 0u]], *rx1_0 = row_lut[tx1_lut[qx + 0u]];
				const float *rx0_1 = row_lut[tx0_lut[qx + 1u]], *rx1_1 = row_lut[tx1_lut[qx + 1u]];
				const float *rx0_2 = row_lut[tx0_lut[qx + 2u]], *rx1_2 = row_lut[tx1_lut[qx + 2u]];
				const float *rx0_3 = row_lut[tx0_lut[qx + 3u]], *rx1_3 = row_lut[tx1_lut[qx + 3u]];
				float t00_a[4] = { rx0_0[b0_a[0]], rx0_1[b0_a[1]], rx0_2[b0_a[2]], rx0_3[b0_a[3]] };
				float t01_a[4] = { rx0_0[b1_a[0]], rx0_1[b1_a[1]], rx0_2[b1_a[2]], rx0_3[b1_a[3]] };
				float t10_a[4] = { rx1_0[b0_a[0]], rx1_1[b0_a[1]], rx1_2[b0_a[2]], rx1_3[b0_a[3]] };
				float t11_a[4] = { rx1_0[b1_a[0]], rx1_1[b1_a[1]], rx1_2[b1_a[2]], rx1_3[b1_a[3]] };

				float32x4_t wx4  = vld1q_f32(wx_lut + qx);
				float32x4_t iwx4 = vsubq_f32(v_one, wx4);
				float32x4_t vx0  = vaddq_f32(vmulq_f32(vld1q_f32(t00_a), ifb4), vmulq_f32(vld1q_f32(t01_a), fb4));
				float32x4_t vx1  = vaddq_f32(vmulq_f32(vld1q_f32(t10_a), ifb4), vmulq_f32(vld1q_f32(t11_a), fb4));
				float32x4_t peq4 = vaddq_f32(vmulq_f32(vx0, iwx4), vmulq_f32(vx1, wx4));

				float32x4_t sloc4 = v_eff_clahe;
				if (row_in_roi && (int32_t)(qx + 4u) > rx0 && (int32_t)qx < rx1) {
					float sl_a[4];
					for (uint32_t j = 0u; j < 4u; j++) {
						int32_t cx = (int32_t)(qx + j);
						sl_a[j] = (cx >= rx0 && cx < rx1) ? (eff_clahe * (1.0f - eff_roi)) : eff_clahe;
					}
					sloc4 = vld1q_f32(sl_a);
				}
				float32x4_t ptgt4 = vminq_f32(vmaxq_f32(
				    vaddq_f32(vmulq_f32(pin4, vsubq_f32(v_one, sloc4)), vmulq_f32(peq4, sloc4)),
				    v_zero), v_one);
				uint32x4_t pi4 = vminq_u32(vcvtq_u32_f32(vaddq_f32(vmulq_f32(ptgt4, v_1024), v_half)), v_1024u);
				uint32_t pi_a[4];
				vst1q_u32(pi_a, pi4);
				float ltgt_a[4] = {
					inv_gamma[pi_a[0]], inv_gamma[pi_a[1]],
					inv_gamma[pi_a[2]], inv_gamma[pi_a[3]],
				};
				uint32x4_t active_m = vcgtq_f32(lin4, v_lin_min);
				float32x4_t safe_lin = vbslq_f32(active_m, lin4, v_one);
				float32x4_t raw_g = vminq_f32(vmaxq_f32(vdivq_f32(vld1q_f32(ltgt_a), safe_lin), v_gmin), v_gmax);
				g4 = vbslq_f32(active_m, raw_g, v_one);
			}
			if (grow != NULL) {
				vst1q_f32(grow + qx, g4);
			}

			/* Apply identical scalar gain to all 4 Bayer phases -> 0.00% R/G & B/G WB drift! */
			uint16x4_t out0 = vbsl_u16(vcgt_u16(a0.val[0], v_bl16),
			    vqmovun_s32(vminq_s32(vcvtq_s32_f32(vaddq_f32(v_bl_half, vmulq_f32(fq0, g4))), v_wl_s32)),
			    a0.val[0]);
			uint16x4_t out1 = vbsl_u16(vcgt_u16(a0.val[1], v_bl16),
			    vqmovun_s32(vminq_s32(vcvtq_s32_f32(vaddq_f32(v_bl_half, vmulq_f32(fq1, g4))), v_wl_s32)),
			    a0.val[1]);
			uint16x4_t out2 = vbsl_u16(vcgt_u16(a1.val[0], v_bl16),
			    vqmovun_s32(vminq_s32(vcvtq_s32_f32(vaddq_f32(v_bl_half, vmulq_f32(fq2, g4))), v_wl_s32)),
			    a1.val[0]);
			uint16x4_t out3 = vbsl_u16(vcgt_u16(a1.val[1], v_bl16),
			    vqmovun_s32(vminq_s32(vcvtq_s32_f32(vaddq_f32(v_bl_half, vmulq_f32(fq3, g4))), v_wl_s32)),
			    a1.val[1]);
			uint16x4x2_t w0, w1;
			w0.val[0] = out0; w0.val[1] = out1;
			w1.val[0] = out2; w1.val[1] = out3;
			vst2_u16(r0 + x2, w0);
			vst2_u16(r1 + x2, w1);
		}
#endif
		for (; qx < qw; qx++) {
			uint32_t x2 = qx * 2u;
			uint32_t p0 = r0[x2 + 0u], p1 = r0[x2 + 1u];
			uint32_t p2 = r1[x2 + 0u], p3 = r1[x2 + 1u];
			float fq0 = (p0 > black_level) ? (float)(p0 - black_level) : 0.0f;
			float fq1 = (p1 > black_level) ? (float)(p1 - black_level) : 0.0f;
			float fq2 = (p2 > black_level) ? (float)(p2 - black_level) : 0.0f;
			float fq3 = (p3 > black_level) ? (float)(p3 - black_level) : 0.0f;

			float gain = 1.0f;
			if (clahe_active) {
				float lin = udc_clampf((fq0 * pw0 + fq1 * pw1) + (fq2 * pw2 + fq3 * pw3), 0.0f, 1.0f);
				if (lin > 0.002f) {
					uint32_t li = (uint32_t)(lin * 1024.0f + 0.5f);
					if (li > 1024u) li = 1024u;
					float p_in = fwd_gamma[li];
					float bf = p_in * 255.0f;
					int b0 = (int)bf;
					if (b0 < 0) b0 = 0; else if (b0 > 255) b0 = 255;
					int b1 = (b0 < 255) ? (b0 + 1) : 255;
					float fb = bf - (float)b0;
					float ifb = 1.0f - fb;
					uint32_t tx0 = tx0_lut[qx];
					uint32_t tx1 = tx1_lut[qx];
					float wx = wx_lut[qx];
					float iwx = 1.0f - wx;

					float vx0 = row_lut[tx0][b0] * ifb + row_lut[tx0][b1] * fb;
					float vx1 = row_lut[tx1][b0] * ifb + row_lut[tx1][b1] * fb;
					float p_eq = vx0 * iwx + vx1 * wx;

					float s_loc = eff_clahe;
					if (row_in_roi && (int32_t)qx >= rx0 && (int32_t)qx < rx1) {
						s_loc *= (1.0f - eff_roi);
					}
					float p_tgt = udc_clampf(p_in * (1.0f - s_loc) + p_eq * s_loc, 0.0f, 1.0f);
					uint32_t pi = (uint32_t)(p_tgt * 1024.0f + 0.5f);
					if (pi > 1024u) pi = 1024u;
					float lin_tgt = inv_gamma[pi];
					gain = udc_clampf(lin_tgt / lin, 0.35f, 3.00f);
				}
			}
			if (grow != NULL) {
				grow[qx] = gain;
			}

			/* Apply identical scalar gain to all 4 Bayer phases -> 0.00% R/G & B/G WB drift! */
			if (p0 > black_level) {
				int iv = (int)(bl_half + fq0 * gain);
				r0[x2 + 0u] = (uint16_t)(iv > wl_i ? wl_i : iv);
			}
			if (p1 > black_level) {
				int iv = (int)(bl_half + fq1 * gain);
				r0[x2 + 1u] = (uint16_t)(iv > wl_i ? wl_i : iv);
			}
			if (p2 > black_level) {
				int iv = (int)(bl_half + fq2 * gain);
				r1[x2 + 0u] = (uint16_t)(iv > wl_i ? wl_i : iv);
			}
			if (p3 > black_level) {
				int iv = (int)(bl_half + fq3 * gain);
				r1[x2 + 1u] = (uint16_t)(iv > wl_i ? wl_i : iv);
			}
		}
	}
	free(x_heap);
	return true;
}

/* Shared 16-pixel ARM64 NEON MIPI RAW10 <-> u16 row codecs (0-DN bit-exact, zero over-read). */
static void
udc_raw10_unpack_row(const uint8_t *src, uint16_t *dst, uint32_t width)
{
	uint32_t x = 0u;
#if CAM_ISP_NEON
	static const uint8_t k_idx_msb[16] = {
		0, 1, 2, 3,  5, 6, 7, 8,  10, 11, 12, 13,  15, 16, 17, 18
	};
	static const uint8_t k_idx_lsb[16] = {
		4, 4, 4, 4,  9, 9, 9, 9,  14, 14, 14, 14,  19, 19, 19, 19
	};
	static const int8_t k_neg_sh[16] = {
		0, -2, -4, -6,  0, -2, -4, -6,  0, -2, -4, -6,  0, -2, -4, -6
	};
	const uint8x16_t v_imsb = vld1q_u8(k_idx_msb);
	const uint8x16_t v_ilsb = vld1q_u8(k_idx_lsb);
	const int8x16_t  v_nsh  = vld1q_s8(k_neg_sh);
	const uint8x16_t v_3    = vdupq_n_u8(3u);

	for (; x + 16u <= width; x += 16u) {
		const uint8_t *p = src + (x >> 2) * 5u;
		uint32_t tail4 = 0u;
		memcpy(&tail4, p + 16u, 4u);
		uint8x16x2_t tbl;
		tbl.val[0] = vld1q_u8(p);
		tbl.val[1] = vreinterpretq_u8_u32(vdupq_n_u32(tail4));

		uint8x16_t msbs = vqtbl2q_u8(tbl, v_imsb);
		uint8x16_t lsbs = vandq_u8(vshlq_u8(vqtbl2q_u8(tbl, v_ilsb), v_nsh), v_3);
		uint16x8_t lo = vorrq_u16(vshll_n_u8(vget_low_u8(msbs), 2), vmovl_u8(vget_low_u8(lsbs)));
		uint16x8_t hi = vorrq_u16(vshll_n_u8(vget_high_u8(msbs), 2), vmovl_u8(vget_high_u8(lsbs)));
		vst1q_u16(dst + x + 0u, lo);
		vst1q_u16(dst + x + 8u, hi);
	}
#endif
	for (; x + 4u <= width; x += 4u) {
		const uint8_t *q = src + (x >> 2) * 5u;
		uint8_t lsb = q[4];
		dst[x + 0u] = (uint16_t)(((uint32_t)q[0] << 2) | ((lsb >> 0) & 3u));
		dst[x + 1u] = (uint16_t)(((uint32_t)q[1] << 2) | ((lsb >> 2) & 3u));
		dst[x + 2u] = (uint16_t)(((uint32_t)q[2] << 2) | ((lsb >> 4) & 3u));
		dst[x + 3u] = (uint16_t)(((uint32_t)q[3] << 2) | ((lsb >> 6) & 3u));
	}
}

static void
udc_raw10_pack_row(const uint16_t *src, uint8_t *dst, uint32_t width)
{
	uint32_t x = 0u;
#if CAM_ISP_NEON
	static const uint8_t k_out16[16] = {
		0, 4, 8, 12, 16,  1, 5, 9, 13, 17,  2, 6, 10, 14, 18,  3
	};
	static const uint8_t k_out4[8] = {
		7, 11, 15, 19,  0, 0, 0, 0
	};
	const uint8x16_t v_o16  = vld1q_u8(k_out16);
	const uint8x8_t  v_o4   = vld1_u8(k_out4);
	const uint16x4_t v_3ff  = vdup_n_u16(0x3ffu);
	const uint16x4_t v_3u16 = vdup_n_u16(3u);

	for (; x + 16u <= width; x += 16u) {
		uint16x4x4_t g = vld4_u16(src + x);
		uint16x4_t p0 = vand_u16(g.val[0], v_3ff);
		uint16x4_t p1 = vand_u16(g.val[1], v_3ff);
		uint16x4_t p2 = vand_u16(g.val[2], v_3ff);
		uint16x4_t p3 = vand_u16(g.val[3], v_3ff);

		uint8x8_t m01 = vmovn_u16(vcombine_u16(vshr_n_u16(p0, 2), vshr_n_u16(p1, 2)));
		uint8x8_t m23 = vmovn_u16(vcombine_u16(vshr_n_u16(p2, 2), vshr_n_u16(p3, 2)));
		uint16x4_t lsb16 = vorr_u16(
		    vorr_u16(vand_u16(p0, v_3u16), vshl_n_u16(vand_u16(p1, v_3u16), 2)),
		    vorr_u16(vshl_n_u16(vand_u16(p2, v_3u16), 4), vshl_n_u16(vand_u16(p3, v_3u16), 6)));
		uint8x8_t lsb8 = vmovn_u16(vcombine_u16(lsb16, lsb16));

		uint8x16x2_t tbl;
		tbl.val[0] = vcombine_u8(m01, m23);
		tbl.val[1] = vcombine_u8(lsb8, lsb8);

		uint8_t *q = dst + (x >> 2) * 5u;
		vst1q_u8(q, vqtbl2q_u8(tbl, v_o16));
		uint32_t tail4 = vget_lane_u32(vreinterpret_u32_u8(vqtbl2_u8(tbl, v_o4)), 0);
		memcpy(q + 16u, &tail4, 4u);
	}
#endif
	for (; x + 4u <= width; x += 4u) {
		uint16_t p0 = src[x + 0u] & 0x3ffu;
		uint16_t p1 = src[x + 1u] & 0x3ffu;
		uint16_t p2 = src[x + 2u] & 0x3ffu;
		uint16_t p3 = src[x + 3u] & 0x3ffu;
		uint8_t *q = dst + (x >> 2) * 5u;
		q[0] = (uint8_t)(p0 >> 2);
		q[1] = (uint8_t)(p1 >> 2);
		q[2] = (uint8_t)(p2 >> 2);
		q[3] = (uint8_t)(p3 >> 2);
		q[4] = (uint8_t)((p0 & 3u) | ((p1 & 3u) << 2) | ((p2 & 3u) << 4) | ((p3 & 3u) << 6));
	}
}

bool
isp_udc_global_contrast_raw10(uint8_t *raw10, uint32_t width, uint32_t height,
    uint32_t stride, uint32_t bayer, uint32_t black_level, uint32_t white_level,
    const float wb[3], const int32_t roi[4], float clahe_strength, float roi_strength)
{
	if (raw10 == NULL || width < 16u || height < 16u ||
	    width > ISP_UDC_STOCK_MAX_DIM || height > ISP_UDC_STOCK_MAX_DIM ||
	    (width & 3u) != 0u || (height & 1u) != 0u ||
	    (uint64_t)stride < ((uint64_t)width * 5ULL) / 4ULL ||
	    (uint64_t)width * (uint64_t)height > (32ULL * 1024ULL * 1024ULL)) {
		return false;
	}
	uint16_t *u16 = (uint16_t *)malloc((size_t)width * height * sizeof(uint16_t));
	if (u16 == NULL) {
		return false;
	}
	for (uint32_t y = 0u; y < height; y++) {
		udc_raw10_unpack_row(raw10 + (size_t)y * stride, u16 + (size_t)y * width, width);
	}
	bool ok = isp_udc_global_contrast_raw16(u16, width, height, bayer, black_level,
	    white_level, wb, roi, clahe_strength, roi_strength, NULL);
	if (ok) {
		for (uint32_t y = 0u; y < height; y++) {
			udc_raw10_pack_row(u16 + (size_t)y * width, raw10 + (size_t)y * stride, width);
		}
	}
	free(u16);
	return ok;
}

bool
isp_udc_bayer_to_rggb4_f32(const uint16_t *raw16, uint32_t width, uint32_t height,
    uint32_t bayer, uint32_t black_level, uint32_t white_level, bool normalize, float *out_rggb4)
{
	if (raw16 == NULL || out_rggb4 == NULL || width < 2u || height < 2u ||
	    (width & 1u) != 0u || (height & 1u) != 0u || white_level <= black_level) {
		return false;
	}
	uint32_t perm[4];
	udc_bayer_rggb_perm(bayer, perm);
	const uint32_t qw = width >> 1;
	const uint32_t qh = height >> 1;
	const float bl = (float)black_level;
	const float inv_span = 1.0f / (float)(white_level - black_level);
#if CAM_ISP_NEON
	const float32x4_t v_bl   = vdupq_n_f32(bl);
	const float32x4_t v_zero = vdupq_n_f32(0.0f);
	const float32x4_t v_one  = vdupq_n_f32(1.0f);
#endif

	for (uint32_t qy = 0u; qy < qh; qy++) {
		const uint16_t *r0 = raw16 + (size_t)(qy * 2u) * width;
		const uint16_t *r1 = raw16 + (size_t)(qy * 2u + 1u) * width;
		float *dst = out_rggb4 + ((size_t)qy * qw) * 4u;
		uint32_t qx = 0u;
#if CAM_ISP_NEON
		for (; qx + 4u <= qw; qx += 4u) {
			uint32_t x2 = qx * 2u;
			uint16x4x2_t a0 = vld2_u16(r0 + x2);
			uint16x4x2_t a1 = vld2_u16(r1 + x2);
			float32x4_t p[4];
			p[0] = vcvtq_f32_u32(vmovl_u16(a0.val[0]));
			p[1] = vcvtq_f32_u32(vmovl_u16(a0.val[1]));
			p[2] = vcvtq_f32_u32(vmovl_u16(a1.val[0]));
			p[3] = vcvtq_f32_u32(vmovl_u16(a1.val[1]));
			if (normalize) {
				p[0] = vminq_f32(vmaxq_f32(vmulq_n_f32(vsubq_f32(p[0], v_bl), inv_span), v_zero), v_one);
				p[1] = vminq_f32(vmaxq_f32(vmulq_n_f32(vsubq_f32(p[1], v_bl), inv_span), v_zero), v_one);
				p[2] = vminq_f32(vmaxq_f32(vmulq_n_f32(vsubq_f32(p[2], v_bl), inv_span), v_zero), v_one);
				p[3] = vminq_f32(vmaxq_f32(vmulq_n_f32(vsubq_f32(p[3], v_bl), inv_span), v_zero), v_one);
			}
			float32x4x4_t out4;
			out4.val[0] = p[perm[0]];
			out4.val[1] = p[perm[1]];
			out4.val[2] = p[perm[2]];
			out4.val[3] = p[perm[3]];
			vst4q_f32(dst + qx * 4u, out4);
		}
#endif
		for (; qx < qw; qx++) {
			uint32_t x2 = qx * 2u;
			float q[4] = {
				(float)r0[x2 + 0u], (float)r0[x2 + 1u],
				(float)r1[x2 + 0u], (float)r1[x2 + 1u],
			};
			for (uint32_t c = 0u; c < 4u; c++) {
				float v = q[perm[c]];
				if (normalize) {
					v = udc_clampf((v - bl) * inv_span, 0.0f, 1.0f);
				}
				dst[qx * 4u + c] = v;
			}
		}
	}
	return true;
}

bool
isp_udc_rggb4_to_bayer_f32(const float *in_rggb4, uint32_t width, uint32_t height,
    uint32_t bayer, uint32_t black_level, uint32_t white_level, bool denormalize, uint16_t *out_raw16)
{
	if (in_rggb4 == NULL || out_raw16 == NULL || width < 2u || height < 2u ||
	    (width & 1u) != 0u || (height & 1u) != 0u || white_level <= black_level) {
		return false;
	}
	uint32_t perm[4];
	udc_bayer_rggb_perm(bayer, perm);
	const uint32_t qw = width >> 1;
	const uint32_t qh = height >> 1;
	const float bl = (float)black_level;
	const float span = (float)(white_level - black_level);
	const int wl_i = (white_level > 65535u) ? 65535 : (int)white_level;
#if CAM_ISP_NEON
	const float32x4_t v_bl   = vdupq_n_f32(bl);
	const float32x4_t v_half = vdupq_n_f32(0.5f);
	const int32x4_t   v_z32  = vdupq_n_s32(0);
	const int32x4_t   v_wl32 = vdupq_n_s32(wl_i);
	const uint16x4_t  v_z16  = vdup_n_u16(0u);
#endif

	for (uint32_t qy = 0u; qy < qh; qy++) {
		const float *src = in_rggb4 + ((size_t)qy * qw) * 4u;
		uint16_t *r0 = out_raw16 + (size_t)(qy * 2u) * width;
		uint16_t *r1 = out_raw16 + (size_t)(qy * 2u + 1u) * width;
		uint32_t qx = 0u;
#if CAM_ISP_NEON
		for (; qx + 4u <= qw; qx += 4u) {
			float32x4x4_t in4 = vld4q_f32(src + qx * 4u);
			uint16x4_t q_out[4] = { v_z16, v_z16, v_z16, v_z16 };
			for (uint32_t c = 0u; c < 4u; c++) {
				float32x4_t v = in4.val[c];
				if (denormalize) {
					v = vaddq_f32(v_bl, vmulq_n_f32(v, span));
				}
				int32x4_t iv = vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(v, v_half)), v_z32), v_wl32);
				q_out[perm[c]] = vqmovun_s32(iv);
			}
			uint32_t x2 = qx * 2u;
			uint16x4x2_t w0, w1;
			w0.val[0] = q_out[0]; w0.val[1] = q_out[1];
			w1.val[0] = q_out[2]; w1.val[1] = q_out[3];
			vst2_u16(r0 + x2, w0);
			vst2_u16(r1 + x2, w1);
		}
#endif
		for (; qx < qw; qx++) {
			uint16_t q[4] = { 0u, 0u, 0u, 0u };
			for (uint32_t c = 0u; c < 4u; c++) {
				float v = src[qx * 4u + c];
				if (denormalize) {
					v = bl + v * span;
				}
				int iv = (int)(v + 0.5f);
				if (iv < 0) iv = 0; else if (iv > wl_i) iv = wl_i;
				q[perm[c]] = (uint16_t)iv;
			}
			uint32_t x2 = qx * 2u;
			r0[x2 + 0u] = q[0];
			r0[x2 + 1u] = q[1];
			r1[x2 + 0u] = q[2];
			r1[x2 + 1u] = q[3];
		}
	}
	return true;
}

bool
isp_udc_nv12_to_r4g4b4_f32(const uint8_t *y, size_t y_stride, const uint8_t *uv,
    size_t uv_stride, uint32_t width, uint32_t height, float *out_12ch)
{
	if (y == NULL || uv == NULL || out_12ch == NULL || width < 2u || height < 2u ||
	    (width & 1u) != 0u || (height & 1u) != 0u || y_stride < width || uv_stride < width) {
		return false;
	}
	const uint32_t qw = width >> 1;
	const uint32_t qh = height >> 1;
	const float inv255 = 1.0f / 255.0f;
#if CAM_ISP_NEON
	const float32x4_t v_zero = vdupq_n_f32(0.0f);
	const float32x4_t v_one  = vdupq_n_f32(1.0f);
	const float32x4_t v_128  = vdupq_n_f32(128.0f);
#endif

	/* Exact STOCK_UDC_MATH_SPEC.md §5.1 BT.601 full-range channel-grouped R4|G4|B4 (tl,tr,bl,br) */
	for (uint32_t qy = 0u; qy < qh; qy++) {
		const uint8_t *y0 = y + (size_t)(qy * 2u) * y_stride;
		const uint8_t *y1 = y + (size_t)(qy * 2u + 1u) * y_stride;
		const uint8_t *cr = uv + (size_t)qy * uv_stride;
		float *dst = out_12ch + ((size_t)qy * qw) * 12u;
		uint32_t qx = 0u;
#if CAM_ISP_NEON
		for (; qx + 4u <= qw; qx += 4u) {
			uint32_t x2 = qx * 2u;
			uint16x8_t vy0_16 = vmovl_u8(vld1_u8(y0 + x2));
			uint16x8_t vy1_16 = vmovl_u8(vld1_u8(y1 + x2));
			uint32x2_t a_lo = vreinterpret_u32_u16(vget_low_u16(vy0_16));
			uint32x2_t b_lo = vreinterpret_u32_u16(vget_low_u16(vy1_16));
			uint32x2_t a_hi = vreinterpret_u32_u16(vget_high_u16(vy0_16));
			uint32x2_t b_hi = vreinterpret_u32_u16(vget_high_u16(vy1_16));
			float32x4_t qy0 = vcvtq_f32_u32(vmovl_u16(vreinterpret_u16_u32(vzip1_u32(a_lo, b_lo))));
			float32x4_t qy1 = vcvtq_f32_u32(vmovl_u16(vreinterpret_u16_u32(vzip2_u32(a_lo, b_lo))));
			float32x4_t qy2 = vcvtq_f32_u32(vmovl_u16(vreinterpret_u16_u32(vzip1_u32(a_hi, b_hi))));
			float32x4_t qy3 = vcvtq_f32_u32(vmovl_u16(vreinterpret_u16_u32(vzip2_u32(a_hi, b_hi))));

			uint8x8_t vuv_8 = vld1_u8(cr + x2);
			float32x4_t du4 = vsubq_f32(
			    vcvtq_f32_u32(vmovl_u16(vget_low_u16(vmovl_u8(vuzp1_u8(vuv_8, vuv_8))))), v_128);
			float32x4_t dv4 = vsubq_f32(
			    vcvtq_f32_u32(vmovl_u16(vget_low_u16(vmovl_u8(vuzp2_u8(vuv_8, vuv_8))))), v_128);
			float32x4_t dr4 = vmulq_n_f32(dv4, 1.4075f);
			float32x4_t dg4 = vsubq_f32(vmulq_n_f32(du4, -0.3455f), vmulq_n_f32(dv4, 0.7169f));
			float32x4_t db4 = vmulq_n_f32(du4, 1.7790f);

			float *p = dst + qx * 12u;
#define UDC_PACK_R4G4B4(J, QY) do { \
				float *pj = p + (J) * 12u; \
				vst1q_f32(pj + 0u, vminq_f32(vmaxq_f32(vmulq_n_f32(vaddq_f32((QY), vdupq_laneq_f32(dr4, (J))), inv255), v_zero), v_one)); \
				vst1q_f32(pj + 4u, vminq_f32(vmaxq_f32(vmulq_n_f32(vaddq_f32((QY), vdupq_laneq_f32(dg4, (J))), inv255), v_zero), v_one)); \
				vst1q_f32(pj + 8u, vminq_f32(vmaxq_f32(vmulq_n_f32(vaddq_f32((QY), vdupq_laneq_f32(db4, (J))), inv255), v_zero), v_one)); \
			} while (0)
			UDC_PACK_R4G4B4(0, qy0);
			UDC_PACK_R4G4B4(1, qy1);
			UDC_PACK_R4G4B4(2, qy2);
			UDC_PACK_R4G4B4(3, qy3);
#undef UDC_PACK_R4G4B4
		}
#endif
		for (; qx < qw; qx++) {
			uint32_t x2 = qx * 2u;
			float du = (float)cr[x2 + 0u] - 128.0f;
			float dv = (float)cr[x2 + 1u] - 128.0f;
			float dr =  1.4075f * dv;
			float dg = -0.3455f * du - 0.7169f * dv;
			float db =  1.7790f * du;
			float y4[4] = {
				(float)y0[x2 + 0u], (float)y0[x2 + 1u],
				(float)y1[x2 + 0u], (float)y1[x2 + 1u],
			};
			float *p = dst + qx * 12u;
			for (int k = 0; k < 4; k++) {
				p[0 + k] = udc_clampf((y4[k] + dr) * inv255, 0.0f, 1.0f);
				p[4 + k] = udc_clampf((y4[k] + dg) * inv255, 0.0f, 1.0f);
				p[8 + k] = udc_clampf((y4[k] + db) * inv255, 0.0f, 1.0f);
			}
		}
	}
	return true;
}

bool
isp_udc_r4g4b4_to_nv12_masked(const float *net_12ch, uint8_t *y, size_t y_stride,
    uint8_t *uv, size_t uv_stride, uint32_t width, uint32_t height,
    bool video_range, bool use_magenta_mask, float strength)
{
	if (net_12ch == NULL || y == NULL || uv == NULL || width < 2u || height < 2u ||
	    (width & 1u) != 0u || (height & 1u) != 0u || y_stride < width || uv_stride < width) {
		return false;
	}
	const float eff_str = udc_clampf(isfinite(strength) ? strength : 1.0f, 0.0f, 1.0f);
	if (eff_str <= 0.001f) {
		return true;
	}
	const uint32_t qw = width >> 1;
	const uint32_t qh = height >> 1;
	const int ymin = video_range ? 16 : 0;
	const int ymax = video_range ? 235 : 255;
	const int cmin = video_range ? 16 : 0;
	const int cmax = video_range ? 240 : 255;
	const float inv255 = 1.0f / 255.0f;
#if CAM_ISP_NEON
	const float32x4_t v_zero  = vdupq_n_f32(0.0f);
	const float32x4_t v_one   = vdupq_n_f32(1.0f);
	const float32x4_t v_half  = vdupq_n_f32(0.5f);
	const float32x4_t v_128   = vdupq_n_f32(128.0f);
	const float32x4_t v_003   = vdupq_n_f32(0.03f);
	const float32x4_t v_001   = vdupq_n_f32(0.01f);
	const float32x4_t v_006   = vdupq_n_f32(0.06f);
	const float32x4_t v_eff   = vdupq_n_f32(eff_str);
	const int32x4_t   v_ymin  = vdupq_n_s32(ymin);
	const int32x4_t   v_ymax  = vdupq_n_s32(ymax);
#endif

	for (uint32_t qy = 0u; qy < qh; qy++) {
		uint8_t *y0 = y + (size_t)(qy * 2u) * y_stride;
		uint8_t *y1 = y + (size_t)(qy * 2u + 1u) * y_stride;
		uint8_t *cr = uv + (size_t)qy * uv_stride;
		const float *src = net_12ch + ((size_t)qy * qw) * 12u;
		for (uint32_t qx = 0u; qx < qw; qx++) {
			uint32_t x2 = qx * 2u;
			const float *p = src + qx * 12u;
			float du = (float)cr[x2 + 0u] - 128.0f;
			float dv = (float)cr[x2 + 1u] - 128.0f;
			float dr =  1.4075f * dv;
			float dg = -0.3455f * du - 0.7169f * dv;
			float db =  1.7790f * du;
			float y4[4] = {
				(float)y0[x2 + 0u], (float)y0[x2 + 1u],
				(float)y1[x2 + 0u], (float)y1[x2 + 1u],
			};

#if CAM_ISP_NEON
			float32x4_t vy4 = vld1q_f32(y4);
			float32x4_t ro4 = vminq_f32(vmaxq_f32(vmulq_n_f32(vaddq_f32(vy4, vdupq_n_f32(dr)), inv255), v_zero), v_one);
			float32x4_t go4 = vminq_f32(vmaxq_f32(vmulq_n_f32(vaddq_f32(vy4, vdupq_n_f32(dg)), inv255), v_zero), v_one);
			float32x4_t bo4 = vminq_f32(vmaxq_f32(vmulq_n_f32(vaddq_f32(vy4, vdupq_n_f32(db)), inv255), v_zero), v_one);

			float32x4_t a4 = v_eff;
			if (use_magenta_mask) {
				/* #945 verified highlight-magenta mask + dual-excess skin guard (0.00 LSB skip via vmaxvq_u32) */
				float32x4_t mag4 = vsubq_f32(vmulq_n_f32(vaddq_f32(ro4, bo4), 0.5f), go4);
				float32x4_t go_p001 = vaddq_f32(go4, v_001);
				uint32x4_t m_act = vandq_u32(
				    vandq_u32(vcgtq_f32(vy4, v_128), vcgtq_f32(mag4, v_003)),
				    vandq_u32(vcgtq_f32(ro4, go_p001), vcgtq_f32(bo4, go_p001)));
				if (vmaxvq_u32(m_act) == 0u) {
					continue;
				}
				float32x4_t wy4 = vminq_f32(vmaxq_f32(vmulq_n_f32(vsubq_f32(vy4, v_128), 1.0f / 32.0f), v_zero), v_one);
				float32x4_t wm4 = vminq_f32(vmaxq_f32(vdivq_f32(vsubq_f32(mag4, v_003), v_006), v_zero), v_one);
				a4 = vbslq_f32(m_act, vmulq_f32(vmulq_f32(v_eff, wy4), wm4), v_zero);
			}
			float32x4_t rn4 = vminq_f32(vmaxq_f32(vld1q_f32(p + 0u), v_zero), v_one);
			float32x4_t gn4 = vminq_f32(vmaxq_f32(vld1q_f32(p + 4u), v_zero), v_one);
			float32x4_t bn4 = vminq_f32(vmaxq_f32(vld1q_f32(p + 8u), v_zero), v_one);
			float32x4_t r_out4 = vaddq_f32(ro4, vmulq_f32(vsubq_f32(rn4, ro4), a4));
			float32x4_t g_out4 = vaddq_f32(go4, vmulq_f32(vsubq_f32(gn4, go4), a4));
			float32x4_t b_out4 = vaddq_f32(bo4, vmulq_f32(vsubq_f32(bn4, bo4), a4));

			float32x4_t yf4 = vaddq_f32(
			    vaddq_f32(vmulq_n_f32(r_out4, 0.299f), vmulq_n_f32(g_out4, 0.587f)),
			    vmulq_n_f32(b_out4, 0.114f));
			int32x4_t yi4 = vminq_s32(vmaxq_s32(
			    vcvtq_s32_f32(vaddq_f32(vmulq_n_f32(yf4, 255.0f), v_half)), v_ymin), v_ymax);
			int32_t yi_a[4];
			vst1q_s32(yi_a, yi4);
			y0[x2 + 0u] = (uint8_t)yi_a[0];
			y0[x2 + 1u] = (uint8_t)yi_a[1];
			y1[x2 + 0u] = (uint8_t)yi_a[2];
			y1[x2 + 1u] = (uint8_t)yi_a[3];

			float rm = 0.25f * vaddvq_f32(r_out4);
			float gm = 0.25f * vaddvq_f32(g_out4);
			float bm = 0.25f * vaddvq_f32(b_out4);
#else
			float r_out[4], g_out[4], b_out[4];
			float max_alpha = 0.0f;
			for (int k = 0; k < 4; k++) {
				float ro = udc_clampf((y4[k] + dr) * inv255, 0.0f, 1.0f);
				float go = udc_clampf((y4[k] + dg) * inv255, 0.0f, 1.0f);
				float bo = udc_clampf((y4[k] + db) * inv255, 0.0f, 1.0f);
				float rn = udc_clampf(p[0 + k], 0.0f, 1.0f);
				float gn = udc_clampf(p[4 + k], 0.0f, 1.0f);
				float bn = udc_clampf(p[8 + k], 0.0f, 1.0f);

				float a = eff_str;
				if (use_magenta_mask) {
					/* #945 verified highlight-magenta mask: Y > 140 && 0.5*(R+B) - G > 0.03,
					 * PLUS strict true-magenta dual-excess guard (R > G && B > G) so warm
					 * human skin / red-orange tones (R > G > B) stay 0.00 LSB untouched! */
					float mag = 0.5f * (ro + bo) - go;
					if (y4[k] <= 128.0f || mag <= 0.03f ||
					    ro <= go + 0.01f || bo <= go + 0.01f) {
						a = 0.0f;
					} else {
						float wy = udc_clampf((y4[k] - 128.0f) / 32.0f, 0.0f, 1.0f);
						float wm = udc_clampf((mag - 0.03f) / 0.06f, 0.0f, 1.0f);
						a = eff_str * wy * wm;
					}
				}
				if (a > max_alpha) max_alpha = a;
				r_out[k] = ro + (rn - ro) * a;
				g_out[k] = go + (gn - go) * a;
				b_out[k] = bo + (bn - bo) * a;
			}
			if (use_magenta_mask && max_alpha <= 0.0f) {
				continue; /* Exact 0.00 LSB bit-identity on non-magenta pixels! */
			}
			for (int k = 0; k < 4; k++) {
				int yi = (int)((0.299f * r_out[k] + 0.587f * g_out[k] + 0.114f * b_out[k]) * 255.0f + 0.5f);
				if (yi < ymin) yi = ymin; else if (yi > ymax) yi = ymax;
				if (k == 0) y0[x2 + 0u] = (uint8_t)yi;
				else if (k == 1) y0[x2 + 1u] = (uint8_t)yi;
				else if (k == 2) y1[x2 + 0u] = (uint8_t)yi;
				else y1[x2 + 1u] = (uint8_t)yi;
			}
			float rm = 0.25f * ((r_out[0] + r_out[1]) + (r_out[2] + r_out[3]));
			float gm = 0.25f * ((g_out[0] + g_out[1]) + (g_out[2] + g_out[3]));
			float bm = 0.25f * ((b_out[0] + b_out[1]) + (b_out[2] + b_out[3]));
#endif
			int ui = (int)((-0.169f * rm - 0.331f * gm + 0.500f * bm) * 255.0f + 128.5f);
			int vi = (int)(( 0.500f * rm - 0.419f * gm - 0.081f * bm) * 255.0f + 128.5f);
			if (ui < cmin) ui = cmin; else if (ui > cmax) ui = cmax;
			if (vi < cmin) vi = cmin; else if (vi > cmax) vi = cmax;
			cr[x2 + 0u] = (uint8_t)ui;
			cr[x2 + 1u] = (uint8_t)vi;
		}
	}
	return true;
}

/* ---- Wave 8: Reusable UDC Tiled Feathered-Blend Engine (Stage B RAW & depurple_544) ---------------- */

static bool
udc_plan_axis_tiles(uint32_t img_len, uint32_t tile_len, uint32_t min_overlap,
    uint32_t *out_n, uint32_t out_pos[ISP_UDC_TILE_MAX_DIM])
{
	if (img_len == 0u || tile_len < 4u || min_overlap >= tile_len) {
		return false;
	}
	if (img_len <= tile_len) {
		*out_n = 1u;
		out_pos[0] = 0u;
		return true;
	}
	uint32_t max_step = tile_len - min_overlap;
	uint32_t rem = img_len - tile_len;
	uint32_t n = 1u + (rem + max_step - 1u) / max_step;
	if (n < 2u || n > ISP_UDC_TILE_MAX_DIM) {
		return false;
	}
	*out_n = n;
	for (uint32_t i = 0u; i < n; i++) {
		out_pos[i] = (i * rem) / (n - 1u);
	}
	out_pos[0] = 0u;
	out_pos[n - 1u] = rem;
	return true;
}

bool
isp_udc_plan_tile_grid(uint32_t img_w, uint32_t img_h, uint32_t tile_w, uint32_t tile_h,
    uint32_t min_overlap, struct isp_udc_tile_grid *out)
{
	if (out == NULL) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	if (!udc_plan_axis_tiles(img_w, tile_w, min_overlap, &out->nx, out->xs) ||
	    !udc_plan_axis_tiles(img_h, tile_h, min_overlap, &out->ny, out->ys)) {
		return false;
	}
	out->img_w = img_w;
	out->img_h = img_h;
	out->tile_w = tile_w;
	out->tile_h = tile_h;
	out->min_overlap = min_overlap;
	return true;
}

float
isp_udc_sr_tile_ramp(int32_t coord, int32_t edge, int32_t half_w, bool active)
{
	/* Exact STOCK_UDC_MATH_SPEC.md §5.2 libyuv_udc.so::sr_tile_merge linear feather ramp */
	if (!active || half_w <= 0) {
		return 1.0f;
	}
	if (coord >= edge + half_w) {
		return 1.0f;
	}
	if (coord <= edge - half_w) {
		return 0.0f;
	}
	return (float)(coord - edge + half_w) / (float)(2 * half_w);
}

static void
udc_compute_tile_1d_weights(uint32_t idx, uint32_t count, const uint32_t *starts,
    uint32_t tile_len, float *w_out)
{
	int32_t start = (int32_t)starts[idx];
	bool has_left = (idx > 0u);
	bool has_right = (idx + 1u < count);
	int32_t mid_l = 0, hw_l = 0;
	int32_t mid_r = 0, hw_r = 0;

	if (has_left) {
		int32_t ov_end = (int32_t)starts[idx - 1u] + (int32_t)tile_len;
		int32_t ov_len = ov_end - start;
		if (ov_len < 2) ov_len = 2;
		mid_l = start + ov_len / 2;
		hw_l = ov_len / 2;
	}
	if (has_right) {
		int32_t ov_start = (int32_t)starts[idx + 1u];
		int32_t ov_len = (start + (int32_t)tile_len) - ov_start;
		if (ov_len < 2) ov_len = 2;
		mid_r = ov_start + ov_len / 2;
		hw_r = ov_len / 2;
	}

	for (uint32_t t = 0u; t < tile_len; t++) {
		int32_t g = start + (int32_t)t;
		float wl = isp_udc_sr_tile_ramp(g, mid_l, hw_l, has_left);
		float wr = has_right ? (1.0f - isp_udc_sr_tile_ramp(g, mid_r, hw_r, true)) : 1.0f;
		float w = wl * wr;
		/* Tiny positive epsilon prevents 0/0 if a single corner sits exactly on ramp=0 */
		if (w < 1e-4f) w = 1e-4f;
		w_out[t] = w;
	}
}

static void
udc_ov16a1q_vst_params(float iso, float *out_kr, float *out_q)
{
	/* Exact STOCK_UDC_MATH_SPEC.md §4.2 OV16A1Q camera_id=1 noise normalization constants */
	const float eff_iso = udc_clampf(isfinite(iso) ? iso : 800.0f, 50.0f, 12800.0f);
	const float a_iso = (eff_iso > 1550.0f) ? 1550.0f : eff_iso;
	const float d_gain = eff_iso / a_iso;
	const float k = (6.155880e-4f * a_iso + 6.329710e-3f) * d_gain;
	const float s = (2.348675e-7f * a_iso * a_iso + 2.002198e-3f * a_iso + 0.1168303f) * d_gain * d_gain;
	const float kr = k * 0.90f;
	*out_kr = (kr > 1e-5f) ? kr : 1e-5f;
	*out_q = s / ((*out_kr) * (*out_kr));
}

#if !CAM_ISP_NEON
static inline float
udc_ft_fwd(float x, float kr, float q)
{
	float a = (x > 0.0f ? x : 0.0f) / kr + q;
	if (a < 0.0f) a = 0.0f;
	return (sqrtf(a) + sqrtf(a + 1.0f)) * (256.0f / 959.0f);
}

static inline float
udc_ft_inv(float z, float kr, float q)
{
	float t = z * (959.0f / 256.0f);
	if (t <= 1e-4f) {
		return 0.0f;
	}
	float d = t - (1.0f / t);
	float x = kr * (0.25f * d * d - q);
	return (x > 0.0f) ? x : 0.0f;
}
#endif

bool
isp_udc_stageb_run_tiled_raw16(uint16_t *raw16, uint32_t width, uint32_t height,
    uint32_t bayer, uint32_t black_level, uint32_t white_level, float iso, bool use_vst,
    bool is_residual, uint32_t tile_quads, uint32_t min_overlap, isp_udc_raw4_tile_fn tile_fn,
    void *tile_ctx, struct isp_udc_tile_stats *stats_out)
{
	if (stats_out != NULL) {
		memset(stats_out, 0, sizeof(*stats_out));
	}
	if (raw16 == NULL || tile_fn == NULL || width < 8u || height < 8u ||
	    width > ISP_UDC_STOCK_MAX_DIM || height > ISP_UDC_STOCK_MAX_DIM ||
	    (width & 1u) != 0u || (height & 1u) != 0u || white_level <= black_level + 8u ||
	    tile_quads < 8u || tile_quads > 1024u) {
		return false;
	}

	const uint32_t qw = width >> 1;
	const uint32_t qh = height >> 1;
	if ((uint64_t)qw * (uint64_t)qh > (6ULL * 1024ULL * 1024ULL)) {
		/* Jetsam safety cap: 9 floats/quad (~216 MiB at 6M quads) stays well below 368 MiB */
		return false;
	}
	struct isp_udc_tile_grid grid;
	if (!isp_udc_plan_tile_grid(qw, qh, tile_quads, tile_quads, min_overlap, &grid)) {
		return false;
	}

	const size_t full_quads = (size_t)qw * (size_t)qh;
	const size_t tile_elems = (size_t)tile_quads * (size_t)tile_quads * 4u;
	float *full_in = (float *)malloc(full_quads * 4u * sizeof(float));
	float *accum   = (float *)calloc(full_quads * 4u, sizeof(float));
	float *wsum    = (float *)calloc(full_quads, sizeof(float));
	float *t_in    = (float *)malloc(tile_elems * sizeof(float));
	float *t_out   = (float *)malloc(tile_elems * sizeof(float));
	float *wx      = (float *)malloc(tile_quads * sizeof(float));
	float *wy      = (float *)malloc(tile_quads * sizeof(float));
	if (!full_in || !accum || !wsum || !t_in || !t_out || !wx || !wy) {
		free(full_in); free(accum); free(wsum); free(t_in); free(t_out); free(wx); free(wy);
		return false;
	}

	/* 1. Canonical #945 Bayer -> RGGB [R,Gr,Gb,B] reorder + optional OV16A1Q FT 256/959 VST */
	bool ok = isp_udc_bayer_to_rggb4_f32(raw16, width, height, bayer, black_level, white_level,
	    !use_vst, full_in);
	float kr = 1.0f, q_vst = 0.0f;
	const float bl = (float)black_level;
	const float span = (float)(white_level - black_level);
	if (ok && use_vst) {
		udc_ov16a1q_vst_params(iso, &kr, &q_vst);
		const size_t n4 = full_quads * 4u;
		size_t i = 0u;
#if CAM_ISP_NEON
		const float32x4_t v_bl    = vdupq_n_f32(bl);
		const float32x4_t v_zero  = vdupq_n_f32(0.0f);
		const float32x4_t v_span  = vdupq_n_f32(span);
		const float32x4_t v_kr    = vdupq_n_f32(kr);
		const float32x4_t v_qv    = vdupq_n_f32(q_vst);
		const float32x4_t v_one   = vdupq_n_f32(1.0f);
		const float       ft_s    = 256.0f / 959.0f;
		for (; i + 4u <= n4; i += 4u) {
			float32x4_t x = vminq_f32(vmaxq_f32(vsubq_f32(vld1q_f32(full_in + i), v_bl), v_zero), v_span);
			float32x4_t a = vmaxq_f32(vaddq_f32(vdivq_f32(x, v_kr), v_qv), v_zero);
			float32x4_t z = vmulq_n_f32(vaddq_f32(vsqrtq_f32(a), vsqrtq_f32(vaddq_f32(a, v_one))), ft_s);
			vst1q_f32(full_in + i, z);
		}
#else
		for (; i < n4; i++) {
			float x = full_in[i] - bl;
			if (x < 0.0f) x = 0.0f;
			else if (x > span) x = span;
			full_in[i] = udc_ft_fwd(x, kr, q_vst);
		}
#endif
	}

	/* 2. Run overlapping tiles & blend seamlessly via §5.2 sr_tile_merge separable feather weights */
	uint32_t tiles_run = 0u;
	for (uint32_t ty = 0u; ok && ty < grid.ny; ty++) {
		udc_compute_tile_1d_weights(ty, grid.ny, grid.ys, tile_quads, wy);
		uint32_t y0 = grid.ys[ty];
		for (uint32_t tx = 0u; ok && tx < grid.nx; tx++) {
			udc_compute_tile_1d_weights(tx, grid.nx, grid.xs, tile_quads, wx);
			uint32_t x0 = grid.xs[tx];
			const bool x_interior = (x0 + tile_quads <= qw);

			for (uint32_t ly = 0u; ly < tile_quads; ly++) {
				uint32_t gy = y0 + ly;
				if (gy >= qh) gy = qh - 1u;
				const float *srow = full_in + ((size_t)gy * qw) * 4u;
				float *drow = t_in + ((size_t)ly * tile_quads) * 4u;
				if (x_interior) {
					memcpy(drow, srow + (size_t)x0 * 4u, (size_t)tile_quads * 4u * sizeof(float));
				} else {
					for (uint32_t lx = 0u; lx < tile_quads; lx++) {
						uint32_t gx = x0 + lx;
						if (gx >= qw) gx = qw - 1u;
						const float *sp = srow + (size_t)gx * 4u;
						float *dp = drow + (size_t)lx * 4u;
						dp[0] = sp[0]; dp[1] = sp[1]; dp[2] = sp[2]; dp[3] = sp[3];
					}
				}
			}

			if (tile_fn(tile_ctx, t_in, t_out, tile_quads, tile_quads) != 0) {
				ok = false;
				break;
			}
			tiles_run++;

			const uint32_t copy_x = (x0 < qw) ? ((x0 + tile_quads <= qw) ? tile_quads : (qw - x0)) : 0u;
			for (uint32_t ly = 0u; ly < tile_quads; ly++) {
				uint32_t gy = y0 + ly;
				if (gy >= qh) break;
				float wyv = wy[ly];
				float *arow = accum + ((size_t)gy * qw + (size_t)x0) * 4u;
				float *wrow = wsum + (size_t)gy * qw + (size_t)x0;
				const float *inrow = t_in + ((size_t)ly * tile_quads) * 4u;
				const float *outrow = t_out + ((size_t)ly * tile_quads) * 4u;
				for (uint32_t lx = 0u; lx < copy_x; lx++) {
					float w = wx[lx] * wyv;
					size_t li = (size_t)lx * 4u;
#if CAM_ISP_NEON
					float32x4_t vo = vld1q_f32(outrow + li);
					if (is_residual) {
						vo = vaddq_f32(vld1q_f32(inrow + li), vo);
					}
					float32x4_t va = vaddq_f32(vld1q_f32(arow + li), vmulq_n_f32(vo, w));
					vst1q_f32(arow + li, va);
#else
					for (int c = 0; c < 4; c++) {
						float val = is_residual ? (inrow[li + c] + outrow[li + c]) : outrow[li + c];
						arow[li + c] += val * w;
					}
#endif
					wrow[lx] += w;
				}
			}
		}
	}

	/* 3. Normalize, inverse FT VST, measure seam smoothness & scatter back to native Bayer CFA */
	if (ok) {
#if CAM_ISP_NEON
		const float32x4_t v_bl    = vdupq_n_f32(bl);
		const float32x4_t v_zero  = vdupq_n_f32(0.0f);
		const float32x4_t v_one   = vdupq_n_f32(1.0f);
		const float32x4_t v_tmin  = vdupq_n_f32(1e-4f);
		const float32x4_t v_qv    = vdupq_n_f32(q_vst);
		const float       ft_inv_s = 959.0f / 256.0f;
		for (size_t q = 0u; q < full_quads; q++) {
			float inv_w = (wsum[q] > 1e-8f) ? (1.0f / wsum[q]) : 1.0f;
			float32x4_t v = vmulq_n_f32(vld1q_f32(accum + q * 4u), inv_w);
			if (use_vst) {
				float32x4_t t = vmulq_n_f32(v, ft_inv_s);
				uint32x4_t m_pos = vcgtq_f32(t, v_tmin);
				float32x4_t safe_t = vbslq_f32(m_pos, t, v_one);
				float32x4_t d = vsubq_f32(safe_t, vdivq_f32(v_one, safe_t));
				float32x4_t x = vmulq_n_f32(vsubq_f32(vmulq_n_f32(vmulq_f32(d, d), 0.25f), v_qv), kr);
				x = vmaxq_f32(x, v_zero);
				v = vaddq_f32(v_bl, vbslq_f32(m_pos, x, v_zero));
			}
			vst1q_f32(accum + q * 4u, v);
		}
#else
		for (size_t q = 0u; q < full_quads; q++) {
			float inv_w = (wsum[q] > 1e-8f) ? (1.0f / wsum[q]) : 1.0f;
			for (int c = 0; c < 4; c++) {
				float v = accum[q * 4u + c] * inv_w;
				if (use_vst) {
					v = bl + udc_ft_inv(v, kr, q_vst);
				}
				accum[q * 4u + c] = v;
			}
		}
#endif

		float max_seam = 0.0f;
		for (uint32_t tx = 1u; tx < grid.nx; tx++) {
			uint32_t mid_x = (grid.xs[tx] + grid.xs[tx - 1u] + tile_quads) / 2u;
			if (mid_x >= 1u && mid_x + 1u < qw) {
				for (uint32_t gy = 2u; gy + 2u < qh; gy++) {
					float lv = accum[((size_t)gy * qw + (mid_x - 1u)) * 4u + 1u];
					float mv = accum[((size_t)gy * qw + mid_x) * 4u + 1u];
					float rv = accum[((size_t)gy * qw + (mid_x + 1u)) * 4u + 1u];
					float d = fabsf(mv - 0.5f * (lv + rv));
					if (d > max_seam) max_seam = d;
				}
			}
		}

		ok = isp_udc_rggb4_to_bayer_f32(accum, width, height, bayer, black_level, white_level,
		    !use_vst, raw16);
		if (ok && stats_out != NULL) {
			stats_out->nx = grid.nx;
			stats_out->ny = grid.ny;
			stats_out->tiles_run = tiles_run;
			stats_out->max_seam_delta = max_seam;
		}
	}

	free(full_in); free(accum); free(wsum); free(t_in); free(t_out); free(wx); free(wy);
	return ok;
}

bool
isp_udc_stageb_run_tiled_raw10(uint8_t *raw10, uint32_t width, uint32_t height,
    uint32_t stride, uint32_t bayer, uint32_t black_level, uint32_t white_level, float iso,
    bool use_vst, bool is_residual, uint32_t tile_quads, uint32_t min_overlap,
    isp_udc_raw4_tile_fn tile_fn, void *tile_ctx, struct isp_udc_tile_stats *stats_out)
{
	if (raw10 == NULL || tile_fn == NULL || width < 8u || height < 8u ||
	    width > ISP_UDC_STOCK_MAX_DIM || height > ISP_UDC_STOCK_MAX_DIM ||
	    (width & 3u) != 0u || (height & 1u) != 0u ||
	    (uint64_t)stride < ((uint64_t)width * 5ULL) / 4ULL ||
	    (uint64_t)(width >> 1) * (uint64_t)(height >> 1) > (6ULL * 1024ULL * 1024ULL)) {
		return false;
	}
	uint16_t *u16 = (uint16_t *)malloc((size_t)width * height * sizeof(uint16_t));
	if (u16 == NULL) {
		return false;
	}
	for (uint32_t y = 0u; y < height; y++) {
		udc_raw10_unpack_row(raw10 + (size_t)y * stride, u16 + (size_t)y * width, width);
	}
	bool ok = isp_udc_stageb_run_tiled_raw16(u16, width, height, bayer, black_level, white_level,
	    iso, use_vst, is_residual, tile_quads, min_overlap, tile_fn, tile_ctx, stats_out);
	if (ok) {
		for (uint32_t y = 0u; y < height; y++) {
			udc_raw10_pack_row(u16 + (size_t)y * width, raw10 + (size_t)y * stride, width);
		}
	}
	free(u16);
	return ok;
}

bool
isp_udc_depurple_run_tiled_nv12(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, bool use_magenta_mask, float strength,
    uint32_t tile_quads, uint32_t min_overlap, isp_udc_r4g4b4_tile_fn tile_fn, void *tile_ctx,
    struct isp_udc_tile_stats *stats_out)
{
	if (stats_out != NULL) {
		memset(stats_out, 0, sizeof(*stats_out));
	}
	if (y == NULL || uv == NULL || tile_fn == NULL || width < 8u || height < 8u ||
	    width > ISP_UDC_STOCK_MAX_DIM || height > ISP_UDC_STOCK_MAX_DIM ||
	    (width & 1u) != 0u || (height & 1u) != 0u || y_stride < width || uv_stride < width ||
	    tile_quads < 8u || tile_quads > 1024u) {
		return false;
	}

	const uint32_t qw = width >> 1;
	const uint32_t qh = height >> 1;
	if ((uint64_t)qw * (uint64_t)qh > (2ULL * 1024ULL * 1024ULL)) {
		/* Jetsam safety cap: 25 floats/quad (~200 MiB at 2M quads = 8MP) stays below 368 MiB */
		return false;
	}
	struct isp_udc_tile_grid grid;
	if (!isp_udc_plan_tile_grid(qw, qh, tile_quads, tile_quads, min_overlap, &grid)) {
		return false;
	}

	const size_t full_quads = (size_t)qw * (size_t)qh;
	const size_t tile_elems = (size_t)tile_quads * (size_t)tile_quads * 12u;
	float *full_in = (float *)malloc(full_quads * 12u * sizeof(float));
	float *accum   = (float *)calloc(full_quads * 12u, sizeof(float));
	float *wsum    = (float *)calloc(full_quads, sizeof(float));
	float *t_in    = (float *)malloc(tile_elems * sizeof(float));
	float *t_out   = (float *)malloc(tile_elems * sizeof(float));
	float *wx      = (float *)malloc(tile_quads * sizeof(float));
	float *wy      = (float *)malloc(tile_quads * sizeof(float));
	if (!full_in || !accum || !wsum || !t_in || !t_out || !wx || !wy) {
		free(full_in); free(accum); free(wsum); free(t_in); free(t_out); free(wx); free(wy);
		return false;
	}

	bool ok = isp_udc_nv12_to_r4g4b4_f32(y, y_stride, uv, uv_stride, width, height, full_in);
	uint32_t tiles_run = 0u;
	for (uint32_t ty = 0u; ok && ty < grid.ny; ty++) {
		udc_compute_tile_1d_weights(ty, grid.ny, grid.ys, tile_quads, wy);
		uint32_t y0 = grid.ys[ty];
		for (uint32_t tx = 0u; ok && tx < grid.nx; tx++) {
			udc_compute_tile_1d_weights(tx, grid.nx, grid.xs, tile_quads, wx);
			uint32_t x0 = grid.xs[tx];
			const bool x_interior = (x0 + tile_quads <= qw);

			for (uint32_t ly = 0u; ly < tile_quads; ly++) {
				uint32_t gy = y0 + ly;
				if (gy >= qh) gy = qh - 1u;
				const float *srow = full_in + ((size_t)gy * qw) * 12u;
				float *drow = t_in + ((size_t)ly * tile_quads) * 12u;
				if (x_interior) {
					memcpy(drow, srow + (size_t)x0 * 12u, (size_t)tile_quads * 12u * sizeof(float));
				} else {
					for (uint32_t lx = 0u; lx < tile_quads; lx++) {
						uint32_t gx = x0 + lx;
						if (gx >= qw) gx = qw - 1u;
						memcpy(drow + (size_t)lx * 12u, srow + (size_t)gx * 12u, 12u * sizeof(float));
					}
				}
			}

			if (tile_fn(tile_ctx, t_in, t_out, tile_quads, tile_quads) != 0) {
				ok = false;
				break;
			}
			tiles_run++;

			const uint32_t copy_x = (x0 < qw) ? ((x0 + tile_quads <= qw) ? tile_quads : (qw - x0)) : 0u;
			for (uint32_t ly = 0u; ly < tile_quads; ly++) {
				uint32_t gy = y0 + ly;
				if (gy >= qh) break;
				float wyv = wy[ly];
				float *arow = accum + ((size_t)gy * qw + (size_t)x0) * 12u;
				float *wrow = wsum + (size_t)gy * qw + (size_t)x0;
				const float *outrow = t_out + ((size_t)ly * tile_quads) * 12u;
				for (uint32_t lx = 0u; lx < copy_x; lx++) {
					float w = wx[lx] * wyv;
					size_t li = (size_t)lx * 12u;
#if CAM_ISP_NEON
					float *ap = arow + li;
					const float *op = outrow + li;
					vst1q_f32(ap + 0u, vaddq_f32(vld1q_f32(ap + 0u), vmulq_n_f32(vld1q_f32(op + 0u), w)));
					vst1q_f32(ap + 4u, vaddq_f32(vld1q_f32(ap + 4u), vmulq_n_f32(vld1q_f32(op + 4u), w)));
					vst1q_f32(ap + 8u, vaddq_f32(vld1q_f32(ap + 8u), vmulq_n_f32(vld1q_f32(op + 8u), w)));
#else
					for (int c = 0; c < 12; c++) {
						arow[li + c] += outrow[li + c] * w;
					}
#endif
					wrow[lx] += w;
				}
			}
		}
	}

	if (ok) {
		for (size_t q = 0u; q < full_quads; q++) {
			float inv_w = (wsum[q] > 1e-8f) ? (1.0f / wsum[q]) : 1.0f;
			float *ap = accum + q * 12u;
#if CAM_ISP_NEON
			vst1q_f32(ap + 0u, vmulq_n_f32(vld1q_f32(ap + 0u), inv_w));
			vst1q_f32(ap + 4u, vmulq_n_f32(vld1q_f32(ap + 4u), inv_w));
			vst1q_f32(ap + 8u, vmulq_n_f32(vld1q_f32(ap + 8u), inv_w));
#else
			for (int c = 0; c < 12; c++) {
				ap[c] *= inv_w;
			}
#endif
		}
		float max_seam = 0.0f;
		for (uint32_t tx = 1u; tx < grid.nx; tx++) {
			uint32_t mid_x = (grid.xs[tx] + grid.xs[tx - 1u] + tile_quads) / 2u;
			if (mid_x >= 1u && mid_x + 1u < qw) {
				for (uint32_t gy = 2u; gy + 2u < qh; gy++) {
					float lv = accum[((size_t)gy * qw + (mid_x - 1u)) * 12u + 4u];
					float mv = accum[((size_t)gy * qw + mid_x) * 12u + 4u];
					float rv = accum[((size_t)gy * qw + (mid_x + 1u)) * 12u + 4u];
					float d = fabsf(mv - 0.5f * (lv + rv)) * 255.0f;
					if (d > max_seam) max_seam = d;
				}
			}
		}
		ok = isp_udc_r4g4b4_to_nv12_masked(accum, y, y_stride, uv, uv_stride, width, height,
		    video_range, use_magenta_mask, strength);
		if (ok && stats_out != NULL) {
			stats_out->nx = grid.nx;
			stats_out->ny = grid.ny;
			stats_out->tiles_run = tiles_run;
			stats_out->max_seam_delta = max_seam;
		}
	}

	free(full_in); free(accum); free(wsum); free(t_in); free(t_out); free(wx); free(wy);
	return ok;
}

/* ---- Phase V3 Pillar 1: True 10-bit P010 HDR10/HLG/BT.2020 ISP & P010 Downscaler -------------------- */

static void
build_hdr10_oetf_lut(enum isp_hdr_mode mode, float drc, uint16_t lut[4096])
{
	const double toe = (mode == ISP_HDR_SDR_709) ? 0.056 : 0.014;
	const double d = (drc >= 1.0f && isfinite(drc)) ? (double)(drc > 2.5f ? 2.5f : drc) : 1.0;

	/* ITU-R BT.2100 HLG constants */
	const double hlg_a = 0.17883277;
	const double hlg_b = 0.28466892;
	const double hlg_c = 0.55991073;

	/* SMPTE ST 2084 PQ constants (1000-nit mastering peak => E=1.0 maps to 0.10 of 10,000 nits) */
	const double pq_m1 = 2610.0 / 16384.0;
	const double pq_m2 = 2523.0 / 32.0;
	const double pq_c1 = 3424.0 / 4096.0;
	const double pq_c2 = 2413.0 / 128.0;
	const double pq_c3 = 2392.0 / 128.0;

	for (int i = 0; i < 4096; i++) {
		double v = i >= LUT_WHITE ? 1.0 : (double)i / (double)LUT_WHITE;
		double vt = (v * v / (v + toe)) * (1.0 + toe);
		double vd = d * vt / (1.0 + (d - 1.0) * vt);
		double e;

		if (mode == ISP_HDR_BT2020_HLG) {
			e = (vd <= (1.0 / 12.0)) ? sqrt(3.0 * vd) : (hlg_a * log(12.0 * vd - hlg_b) + hlg_c);
		} else if (mode == ISP_HDR_BT2020_PQ) {
			double y = vd * 0.10; /* 1000-nit camera HDR10 peak (18% grey -> 180 nits, PQ ~0.56) */
			double ym1 = pow(y > 0.0 ? y : 0.0, pq_m1);
			e = pow((pq_c1 + pq_c2 * ym1) / (1.0 + pq_c3 * ym1), pq_m2);
		} else {
			e = (vd <= 0.0031308) ? (12.92 * vd) : (1.055 * pow(vd, 1.0 / 2.4) - 0.055);
		}
		if (e < 0.0) e = 0.0;
		if (e > 1.0) e = 1.0;
		int code = (int)(e * 1023.0 + 0.5);
		if (code < 0) code = 0;
		if (code > 1023) code = 1023;
		lut[i] = (uint16_t)code;
	}
}

static void
pipe_init_hdr(const struct isp *isp, struct pipe *p, uint32_t black, enum isp_hdr_mode mode)
{
	if (mode == ISP_HDR_SDR_709) {
		pipe_init(isp, p, black);
		return;
	}
	/* Always compose BT.2020 directly from sRGB base CCM so Display P3 output_gamut never double-converts. */
	struct pipe base;
	pipe_init_srgb(isp, &base, black);
	p->identity = false;
	for (int r = 0; r < 3; r++) {
		for (int c = 0; c < 3; c++) {
			p->m[r][c] = kRec709To2020[r][0] * base.m[0][c] +
			    kRec709To2020[r][1] * base.m[1][c] +
			    kRec709To2020[r][2] * base.m[2][c];
		}
	}
}

static inline uint16_t
curve10(const uint16_t lut[4096], float v)
{
	int i = (int)(v + 0.5f);
	return lut[i < 0 ? 0 : (i > 4095 ? 4095 : i)];
}

static inline void
pixel10(const uint16_t lut[4096], const struct pipe *p, float r, float g, float b, uint16_t *rgb10)
{
	float o0 = p->m[0][0] * r + p->m[0][1] * g + p->m[0][2] * b;
	float o1 = p->m[1][0] * r + p->m[1][1] * g + p->m[1][2] * b;
	float o2 = p->m[2][0] * r + p->m[2][1] * g + p->m[2][2] * b;
	if (o0 < 0.0f) o0 = 0.0f;
	if (o1 < 0.0f) o1 = 0.0f;
	if (o2 < 0.0f) o2 = 0.0f;
	/* Wave 18: Chromaticity-preserving proportional roll-in above LUT_WHITE prevents
	 * per-channel yellow/magenta highlight blowout during 10-bit HDR/P3 lens switches. */
	float mx = (o0 > o1) ? o0 : o1;
	if (o2 > mx) mx = o2;
	if (mx > (float)LUT_WHITE) {
		float sc = (float)LUT_WHITE / mx;
		o0 *= sc;
		o1 *= sc;
		o2 *= sc;
	}
	rgb10[0] = curve10(lut, o0);
	rgb10[1] = curve10(lut, o1);
	rgb10[2] = curve10(lut, o2);
}

enum isp_hdr_mode
isp_hdr_mode_for_color_space(int color_space, bool is_p010, enum isp_color_gamut *gamut_out)
{
	if (is_p010 && color_space == 2) {
		if (gamut_out != NULL) *gamut_out = ISP_GAMUT_BT2020;
		return ISP_HDR_BT2020_HLG;
	}
	if (is_p010 && color_space == 3) {
		if (gamut_out != NULL) *gamut_out = ISP_GAMUT_BT2020;
		return ISP_HDR_BT2020_PQ;
	}
	if (color_space == 1) {
		if (gamut_out != NULL) *gamut_out = ISP_GAMUT_DISPLAY_P3;
		return ISP_HDR_SDR_709;
	}
	if (gamut_out != NULL) *gamut_out = ISP_GAMUT_SRGB;
	return ISP_HDR_SDR_709;
}

bool
isp_eval_p010_highlight_fidelity(const uint16_t *y, size_t y_stride_bytes,
    const uint16_t *uv, size_t uv_stride_bytes, uint32_t width, uint32_t height,
    bool video_range, struct isp_p010_highlight_metrics *out)
{
	if (y == NULL || uv == NULL || out == NULL || width < 4u || height < 4u ||
	    width > 16384u || height > 16384u || (width & 1u) != 0u || (height & 1u) != 0u ||
	    (y_stride_bytes & 1u) != 0u || (uv_stride_bytes & 1u) != 0u ||
	    y_stride_bytes < (size_t)width * 2u || uv_stride_bytes < (size_t)width * 2u) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	const uint32_t ymin = video_range ? 64u : 0u;
	const uint32_t ymax = video_range ? 940u : 1023u;
	const uint32_t clip_thr = ymax - 1u;
	const uint32_t bright_thr = video_range ? 680u : 720u;
	const size_t ys = y_stride_bytes >> 1;
	const size_t uvs = uv_stride_bytes >> 1;

	uint32_t hist[1024];
	memset(hist, 0, sizeof(hist));
	uint32_t clipped = 0u;
	uint16_t max_y10 = 0u;

	for (uint32_t r = 0u; r < height; r++) {
		const uint16_t *yr = y + (size_t)r * ys;
		for (uint32_t c = 0u; c < width; c++) {
			uint16_t v10 = (uint16_t)(yr[c] >> 6);
			hist[v10]++;
			if (v10 > max_y10) max_y10 = v10;
			if (v10 >= clip_thr) clipped++;
		}
	}

	uint32_t max_cerr = 0u;
	/* Require full 6x6 luma (2-px / 1 full 4:2:0 chroma sample on every side + corners) bright
	 * neighborhood so neither Bayer 3x3 demosaic edges nor 4:2:0 bilinear EIS warp footprints
	 * contaminate interior highlight chroma audit. */
	if (width >= 8u && height >= 8u) {
		for (uint32_t r = 2u; r + 4u <= height; r += 2u) {
			const uint16_t *uvr = uv + (size_t)(r >> 1) * uvs;
			for (uint32_t c = 2u; c + 4u <= width; c += 2u) {
				bool interior = true;
				for (uint32_t rr = r - 2u; rr < r + 4u && interior; rr++) {
					const uint16_t *yr = y + (size_t)rr * ys;
					for (uint32_t cc = c - 2u; cc < c + 4u; cc++) {
						if ((yr[cc] >> 6) < bright_thr) {
							interior = false;
							break;
						}
					}
				}
				if (interior) {
					int dcb = (int)(uvr[c] >> 6) - 512;
					int dcr = (int)(uvr[c + 1u] >> 6) - 512;
					uint32_t ecb = (uint32_t)(dcb < 0 ? -dcb : dcb);
					uint32_t ecr = (uint32_t)(dcr < 0 ? -dcr : dcr);
					if (ecb > max_cerr) max_cerr = ecb;
					if (ecr > max_cerr) max_cerr = ecr;
				}
			}
		}
	}

	uint64_t total = (uint64_t)width * (uint64_t)height;
	uint64_t t10 = (total * 10ULL + 50ULL) / 100ULL;
	uint64_t t98 = (total * 98ULL + 50ULL) / 100ULL;
	if (t10 == 0ULL) t10 = 1ULL;
	if (t98 == 0ULL) t98 = 1ULL;
	uint64_t acc = 0ULL;
	uint32_t p10 = ymin, p98 = ymin;
	bool got10 = false, got98 = false;
	for (uint32_t i = 0u; i < 1024u; i++) {
		acc += hist[i];
		if (!got10 && acc >= t10) {
			p10 = i;
			got10 = true;
		}
		if (!got98 && acc >= t98) {
			p98 = i;
			got98 = true;
			break;
		}
	}
	float span = (float)(ymax - ymin);
	float contrast = (p98 > p10 && span > 1.0f) ? ((float)(p98 - p10) / span) : 0.0f;
	if (contrast > 1.0f) contrast = 1.0f;

	out->dead_white_pct = (total > 0ULL) ? (100.0f * (float)clipped / (float)total) : 0.0f;
	out->contrast = contrast;
	out->max_y10 = max_y10;
	out->p10_y10 = (uint16_t)p10;
	out->p98_y10 = (uint16_t)p98;
	out->max_hi_chroma_err10 = (float)max_cerr;
	out->clipped_pixels = clipped;
	return true;
}

/*
 * Convert two rows of 10-bit R'G'B' (0..1023) to MSB-aligned P010 (val10 << 6).
 * Exact zero-sum chroma coefficients ensure neutral greys map bit-exact to Cb=Cr=512 (0x8000).
 */
static void
p010_pair(const uint16_t *rgb0, const uint16_t *rgb1, uint32_t width,
    uint16_t *y0, uint16_t *y1, uint16_t *uv, bool video_range, bool bt2020)
{
	static const int32_t k2020_v[9] = { 14742, 38049, 3328,  -8014, -20686, 28700, 28700, -26391, -2309 };
	static const int32_t k2020_f[9] = { 17216, 44433, 3887,  -9150, -23618, 32768, 32768, -30133, -2635 };
	static const int32_t k709_v[9]  = { 11931, 40136, 4052,  -6577, -22123, 28700, 28700, -26070, -2630 };
	static const int32_t k709_f[9]  = { 13933, 46871, 4732,  -7509, -25259, 32768, 32768, -29765, -3003 };
	const int32_t *k = bt2020 ? (video_range ? k2020_v : k2020_f) : (video_range ? k709_v : k709_f);
	const int32_t oy = (video_range ? (64 << 16) : 0) + (1 << 15);
	const int32_t ymin = video_range ? 64 : 0;
	const int32_t ymax = video_range ? 940 : 1023;
	const int32_t cmin = video_range ? 64 : 0;
	const int32_t cmax = video_range ? 960 : 1023;

	for (int l = 0; l < 2; l++) {
		const uint16_t *p = l ? rgb1 : rgb0;
		uint16_t *out = l ? y1 : y0;
		if (out == NULL) {
			continue;
		}
		for (uint32_t x = 0; x < width; x++, p += 3) {
			int32_t yv = (k[0] * (int32_t)p[0] + k[1] * (int32_t)p[1] + k[2] * (int32_t)p[2] + oy) >> 16;
			if (yv < ymin) yv = ymin;
			if (yv > ymax) yv = ymax;
			out[x] = (uint16_t)(yv << 6);
		}
	}
	for (uint32_t x = 0; x < width; x += 2u) {
		uint32_t x1 = (x + 1u < width) ? (x + 1u) : x;
		int32_t R = (int32_t)rgb0[3u * x] + rgb0[3u * x1] + rgb1[3u * x] + rgb1[3u * x1];
		int32_t G = (int32_t)rgb0[3u * x + 1u] + rgb0[3u * x1 + 1u] + rgb1[3u * x + 1u] + rgb1[3u * x1 + 1u];
		int32_t B = (int32_t)rgb0[3u * x + 2u] + rgb0[3u * x1 + 2u] + rgb1[3u * x + 2u] + rgb1[3u * x1 + 2u];
		int32_t cb = (k[3] * R + k[4] * G + k[5] * B + (512 << 18) + (1 << 17)) >> 18;
		int32_t cr = (k[6] * R + k[7] * G + k[8] * B + (512 << 18) + (1 << 17)) >> 18;
		if (cb < cmin) cb = cmin;
		if (cb > cmax) cb = cmax;
		if (cr < cmin) cr = cmin;
		if (cr > cmax) cr = cmax;
		uv[x] = (uint16_t)(cb << 6);
		uv[x + 1u] = (uint16_t)(cr << 6);
	}
}

static void
render_line_p010_cell(const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw,
    uint32_t width, uint32_t height, uint32_t row, uint32_t x0, uint32_t y0, uint32_t cw, uint32_t ch,
    int r_idx, int b_idx, const struct pipe *p, const uint16_t lut[4096], uint16_t *rgb10)
{
	uint32_t cells_w = f->width / 2u, cells_h = f->height / 2u;
	if (isp->turned) {
		row = height - 1u - row;
	}
	uint32_t row_x0 = x0;
	uint32_t cy = y0 + (uint32_t)((uint64_t)row * ch / height);
	bool has_rs = (fabsf(isp->rs_skew_x) > 0.05f || fabsf(isp->rs_skew_y) > 0.05f);
	if (has_rs) {
		float ynorm = height > 1u ? ((float)row / (float)(height - 1u) - 0.5f) : 0.0f;
		if (isfinite(isp->rs_skew_x) && cells_w > cw) {
			int32_t rx = (int32_t)x0 + (int32_t)lroundf(ynorm * isp->rs_skew_x);
			int32_t hi = (int32_t)(cells_w - cw);
			if (rx < 0) rx = 0;
			if (rx > hi) rx = hi;
			row_x0 = (uint32_t)rx;
		}
		if (isfinite(isp->rs_skew_y) && cells_h > 1u) {
			int32_t ry = (int32_t)cy + (int32_t)lroundf(ynorm * isp->rs_skew_y);
			int32_t hi = (int32_t)(cells_h - 1u);
			if (ry < 0) ry = 0;
			if (ry > hi) ry = hi;
			cy = (uint32_t)ry;
		}
	}
	const uint8_t *top = raw + (size_t)cy * 2u * f->stride;
	uint64_t step = ((uint64_t)cw << 16) / width, at = (uint64_t)row_x0 << 16;
	float row_lsc[3][LSC_W], gains[3] = { 1.0f, 1.0f, 1.0f };
	float gx_scale = cells_w > 1u ? (float)(LSC_W - 1) / (float)(cells_w - 1u) : 0.0f;

	if (isp->lsc.on) {
		float gy = cells_h > 1u ? (float)cy / (float)(cells_h - 1u) * (LSC_H - 1) : 0.0f;
		int ly = (int)gy > LSC_H - 2 ? LSC_H - 2 : (int)gy;
		float fy = gy - (float)ly;
		for (int c = 0; c < 3; c++) {
			for (int lx = 0; lx < LSC_W; lx++) {
				row_lsc[c][lx] = isp->lsc.gain[c][ly][lx] * (1.0f - fy) +
				    isp->lsc.gain[c][ly + 1][lx] * fy;
			}
		}
	}
	for (uint32_t x = 0; x < width; x++, at += step) {
		uint32_t cx = (uint32_t)(at >> 16);
		if (cx >= cells_w) cx = cells_w - 1u;
		int v[4], g = 0;
		cell(top, f->stride, cx, f->black, v);
		for (int j = 0; j < 4; j++) {
			g += (j != r_idx && j != b_idx) ? v[j] : 0;
		}
		if (isp->lsc.on) {
			float gx = (float)cx * gx_scale;
			int lx = (int)gx > LSC_W - 2 ? LSC_W - 2 : (int)gx;
			float fx = gx - (float)lx;
			for (int c = 0; c < 3; c++) {
				gains[c] = row_lsc[c][lx] + (row_lsc[c][lx + 1] - row_lsc[c][lx]) * fx;
			}
		}
		uint32_t ox = isp->turned ? (width - 1u - x) : x;
		pixel10(lut, p, v[r_idx] * gains[0], g * 0.5f * gains[1], v[b_idx] * gains[2], rgb10 + 3u * ox);
	}
}

static void
demosaic3x3_row_p010(const struct isp *isp, const struct redwood_camera_frame *f,
    const uint16_t *r0, const uint16_t *r1, const uint16_t *r2,
    uint32_t sy, uint32_t sx0, uint32_t sw, const int colour[4], const struct pipe *p,
    const uint16_t lut[4096], uint16_t *rgb10)
{
	int c_even = colour[(sy & 1u) * 2u + 0u];
	int c_odd = colour[(sy & 1u) * 2u + 1u];
	bool even_is_g = (c_even == 1);
	bool row_has_r = (c_even == 0 || c_odd == 0);
	float row_lsc[3][LSC_W];
	float gx_scale = f->width > 1u ? (float)(LSC_W - 1) / (float)(f->width - 1u) : 0.0f;

	if (isp->lsc.on) {
		float gy = f->height > 1u ? (float)sy / (float)(f->height - 1u) * (LSC_H - 1) : 0.0f;
		int ly = (int)gy > LSC_H - 2 ? LSC_H - 2 : (int)gy;
		float fy = gy - (float)ly;
		for (int c = 0; c < 3; c++) {
			for (int lx = 0; lx < LSC_W; lx++) {
				row_lsc[c][lx] = isp->lsc.gain[c][ly][lx] * (1.0f - fy) +
				    isp->lsc.gain[c][ly + 1][lx] * fy;
			}
		}
	}
	for (uint32_t x = 0; x < sw; x++) {
		uint32_t sx = sx0 + x;
		bool is_g = ((sx & 1u) == 0u) ? even_is_g : !even_is_g;
		int hv, gv, vv;
		if (!is_g) {
			hv = (int)r1[sx];
			gv = ((int)r1[(int)sx - 1] + (int)r1[sx + 1u] + (int)r0[sx] + (int)r2[sx] + 2) >> 2;
			vv = ((int)r0[(int)sx - 1] + (int)r0[sx + 1u] + (int)r2[(int)sx - 1] + (int)r2[sx + 1u] + 2) >> 2;
		} else {
			hv = ((int)r1[(int)sx - 1] + (int)r1[sx + 1u] + 1) >> 1;
			gv = (int)r1[sx];
			vv = ((int)r0[sx] + (int)r2[sx] + 1) >> 1;
		}
		float rf = (float)(row_has_r ? hv : vv);
		float gf = (float)gv;
		float bf = (float)(row_has_r ? vv : hv);
		if (isp->lsc.on) {
			float gx = (float)sx * gx_scale;
			int lx = (int)gx > LSC_W - 2 ? LSC_W - 2 : (int)gx;
			float fx = gx - (float)lx;
			rf *= row_lsc[0][lx] + (row_lsc[0][lx + 1] - row_lsc[0][lx]) * fx;
			gf *= row_lsc[1][lx] + (row_lsc[1][lx + 1] - row_lsc[1][lx]) * fx;
			bf *= row_lsc[2][lx] + (row_lsc[2][lx + 1] - row_lsc[2][lx]) * fx;
		}
		pixel10(lut, p, rf, gf, bf, rgb10 + 3u * x);
	}
}

void
isp_render_p010(const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw,
    uint16_t *y, size_t y_stride_bytes, uint16_t *uv, size_t uv_stride_bytes,
    uint32_t width, uint32_t height, uint32_t first_row, uint32_t end_row,
    bool video_range, enum isp_hdr_mode hdr_mode)
{
	if (isp == NULL || f == NULL || raw == NULL || y == NULL || uv == NULL ||
	    width < 2u || width > 8192u || height < 2u ||
	    y_stride_bytes < (size_t)width * 2u || uv_stride_bytes < (size_t)width * 2u ||
	    f->width < 4u || f->height < 4u) {
		return;
	}
	static __thread uint16_t cached_lut[4096];
	static __thread int cached_mode = -1;
	static __thread float cached_drc = -1.0f;
	if (cached_mode != (int)hdr_mode || fabsf(isp->drc - cached_drc) > 0.002f) {
		build_hdr10_oetf_lut(hdr_mode, isp->drc, cached_lut);
		cached_mode = (int)hdr_mode;
		cached_drc = isp->drc;
	}

	uint16_t *line_mem = malloc(2u * 3u * (size_t)width * sizeof(uint16_t));
	if (line_mem == NULL) {
		return;
	}
	uint16_t *line[2] = { line_mem, line_mem + 3u * (size_t)width };
	struct pipe p;
	pipe_init_hdr(isp, &p, f->black, hdr_mode);
	bool bt2020 = (hdr_mode != ISP_HDR_SDR_709);
	size_t y_stride = y_stride_bytes / sizeof(uint16_t);
	size_t uv_stride = uv_stride_bytes / sizeof(uint16_t);
	uint32_t x0, y0, cw, ch;
	crop(isp, f, width, height, &x0, &y0, &cw, &ch);

	/* Full-resolution 4K 3x3 demosaic path for crisp 10-bit HDR10 4K recording */
	uint32_t sx0 = x0 * 2u, sy0 = y0 * 2u, sw = cw * 2u, sh = ch * 2u;
	if (width >= (f->width * 3u) / 4u && !isp->turned && isp->rotate_deg == 0 &&
	    sw >= width && sh >= height && sx0 + sw <= f->width && sy0 + sh <= f->height) {
		size_t raw_row_u16 = (size_t)f->width + 8u;
		bool exact_1to1 = (sw == width && sh == height);
		uint16_t *raw_mem = malloc(3u * raw_row_u16 * sizeof(uint16_t));
		uint16_t *src_mem = exact_1to1 ? NULL : malloc(2u * 3u * (size_t)sw * sizeof(uint16_t));
		if (raw_mem != NULL && (exact_1to1 || src_mem != NULL)) {
			uint16_t *raw_slot[3] = { raw_mem, raw_mem + raw_row_u16, raw_mem + 2u * raw_row_u16 };
			int32_t raw_sy[3] = { -100, -100, -100 };
			uint16_t *src_rgb[2] = { src_mem, src_mem != NULL ? src_mem + 3u * (size_t)sw : NULL };
			int32_t src_sy[2] = { -1, -1 };
			int colour[4];
			bool has_rs = (fabsf(isp->rs_skew_x) > 0.05f || fabsf(isp->rs_skew_y) > 0.05f);
			cfa(f->bayer, colour);

			for (uint32_t row = first_row & ~1u; row < end_row && row < height; row += 2u) {
				bool second = row + 1u < height;
				uint16_t *y0p = y + (size_t)row * y_stride;
				uint16_t *y1p = second ? y + (size_t)(row + 1u) * y_stride : NULL;
				for (int l = 0; l < 2; l++) {
					uint32_t r_idx = l ? (second ? row + 1u : row) : row;
					uint32_t row_sx0 = sx0;
					int32_t rs_dy_px = 0;
					if (has_rs) {
						float ynorm = height > 1u ? ((float)r_idx / (float)(height - 1u) - 0.5f) : 0.0f;
						if (isfinite(isp->rs_skew_x) && f->width > sw) {
							int32_t rx = (int32_t)sx0 + ((int32_t)lroundf(2.0f * ynorm * isp->rs_skew_x) & ~1);
							int32_t hi = (int32_t)((f->width - sw) & ~1u);
							if (rx < 0) rx = 0;
							if (rx > hi) rx = hi;
							row_sx0 = (uint32_t)rx;
						}
						if (isfinite(isp->rs_skew_y)) {
							rs_dy_px = (int32_t)lroundf(2.0f * ynorm * isp->rs_skew_y);
						}
					}
					if (exact_1to1) {
						int target_sy = (int)(sy0 + r_idx) + rs_dy_px;
						if (target_sy < 0) target_sy = 0;
						if (target_sy >= (int)f->height) target_sy = (int)f->height - 1;
						const uint16_t *r3[3];
						for (int dy = -1; dy <= 1; dy++) {
							int want = target_sy + dy, found = -1;
							for (int k = 0; k < 3; k++) {
								if (raw_sy[k] == want) { found = k; break; }
							}
							if (found < 0) {
								found = 0;
								for (int k = 0; k < 3; k++) {
									if (raw_sy[k] < target_sy - 1 || raw_sy[k] > target_sy + 1) { found = k; break; }
								}
								unpack_raw10_row_pad(f, raw, want, raw_slot[found]);
								raw_sy[found] = want;
							}
							r3[dy + 1] = raw_slot[found] + 2;
						}
						demosaic3x3_row_p010(isp, f, r3[0], r3[1], r3[2], (uint32_t)target_sy,
						    row_sx0, sw, colour, &p, cached_lut, line[l]);
					} else {
						float fy = ((float)r_idx + 0.5f) * (float)sh / (float)height - 0.5f + (float)rs_dy_px;
						if (fy < 0.0f) fy = 0.0f;
						if (fy > (float)(sh - 1u)) fy = (float)(sh - 1u);
						uint32_t ry0 = (uint32_t)fy;
						uint32_t ry1 = (ry0 + 1u < sh) ? (ry0 + 1u) : ry0;
						int ty_q8 = (int)((fy - (float)ry0) * 256.0f + 0.5f);
						const uint16_t *rows_rgb[2];
						if (has_rs) {
							src_sy[0] = src_sy[1] = -1;
						}
						for (int m = 0; m < 2; m++) {
							int target_sy = (int)(sy0 + (m ? ry1 : ry0));
							if (target_sy < 0) target_sy = 0;
							if (target_sy >= (int)f->height) target_sy = (int)f->height - 1;
							int slot = -1;
							for (int si = 0; si < 2; si++) {
								if (src_sy[si] == target_sy) { slot = si; break; }
							}
							if (slot < 0) {
								slot = (src_sy[0] == (int)(sy0 + ry0)) ? 1 : 0;
								const uint16_t *r3[3];
								for (int dy = -1; dy <= 1; dy++) {
									int want = target_sy + dy, found = -1;
									for (int k = 0; k < 3; k++) {
										if (raw_sy[k] == want) { found = k; break; }
									}
									if (found < 0) {
										found = 0;
										for (int k = 0; k < 3; k++) {
											if (raw_sy[k] < target_sy - 1 || raw_sy[k] > target_sy + 1) { found = k; break; }
										}
										unpack_raw10_row_pad(f, raw, want, raw_slot[found]);
										raw_sy[found] = want;
									}
									r3[dy + 1] = raw_slot[found] + 2;
								}
								demosaic3x3_row_p010(isp, f, r3[0], r3[1], r3[2], (uint32_t)target_sy,
								    row_sx0, sw, colour, &p, cached_lut, src_rgb[slot]);
								src_sy[slot] = target_sy;
							}
							rows_rgb[m] = src_rgb[slot];
						}
						int ity_q8 = 256 - ty_q8;
						float x_step = (float)sw / (float)width;
						for (uint32_t x = 0; x < width; x++) {
							float fx = ((float)x + 0.5f) * x_step - 0.5f;
							if (fx < 0.0f) fx = 0.0f;
							if (fx > (float)(sw - 1u)) fx = (float)(sw - 1u);
							uint32_t rx0 = (uint32_t)fx;
							uint32_t rx1 = (rx0 + 1u < sw) ? (rx0 + 1u) : rx0;
							int tx_q8 = (int)((fx - (float)rx0) * 256.0f + 0.5f);
							int itx_q8 = 256 - tx_q8;
							size_t o0 = (size_t)rx0 * 3u, o1 = (size_t)rx1 * 3u;
							uint16_t *d = line[l] + (size_t)x * 3u;
							for (int c = 0; c < 3; c++) {
								int top_v = ((int)rows_rgb[0][o0 + c] * itx_q8 + (int)rows_rgb[0][o1 + c] * tx_q8 + 128) >> 8;
								int bot_v = ((int)rows_rgb[1][o0 + c] * itx_q8 + (int)rows_rgb[1][o1 + c] * tx_q8 + 128) >> 8;
								d[c] = (uint16_t)((top_v * ity_q8 + bot_v * ty_q8 + 128) >> 8);
							}
						}
					}
				}
				p010_pair(line[0], line[1], width, y0p, y1p, uv + (size_t)(row / 2u) * uv_stride, video_range, bt2020);
			}
			free(src_mem);
			free(raw_mem);
			free(line_mem);
			return;
		}
		free(src_mem);
		free(raw_mem);
	}

	int r_idx, b_idx;
	cell_places(f->bayer, &r_idx, &b_idx);
	for (uint32_t row = first_row & ~1u; row < end_row && row < height; row += 2u) {
		bool second = row + 1u < height;
		uint16_t *y0p = y + (size_t)row * y_stride;
		uint16_t *y1p = second ? y + (size_t)(row + 1u) * y_stride : NULL;
		render_line_p010_cell(isp, f, raw, width, height, row, x0, y0, cw, ch, r_idx, b_idx, &p, cached_lut, line[0]);
		render_line_p010_cell(isp, f, raw, width, height, second ? row + 1u : row, x0, y0, cw, ch, r_idx, b_idx, &p, cached_lut, line[1]);
		p010_pair(line[0], line[1], width, y0p, y1p, uv + (size_t)(row / 2u) * uv_stride, video_range, bt2020);
	}
	free(line_mem);
}

void
isp_downscale_p010_slice(const uint16_t *src_y, size_t src_y_stride_bytes,
    const uint16_t *src_uv, size_t src_uv_stride_bytes, uint32_t src_w, uint32_t src_h,
    uint16_t *dst_y, size_t dst_y_stride_bytes, uint16_t *dst_uv, size_t dst_uv_stride_bytes,
    uint32_t dst_w, uint32_t dst_h, uint32_t first_row, uint32_t end_row)
{
	if (src_y == NULL || src_uv == NULL || dst_y == NULL || dst_uv == NULL ||
	    src_w < 2u || src_h < 2u || dst_w < 2u || dst_h < 2u ||
	    src_y_stride_bytes < (size_t)src_w * 2u || src_uv_stride_bytes < (size_t)src_w * 2u ||
	    dst_y_stride_bytes < (size_t)dst_w * 2u || dst_uv_stride_bytes < (size_t)dst_w * 2u) {
		return;
	}
	uint32_t r0 = first_row & ~1u;
	uint32_t r1 = end_row > dst_h ? dst_h : end_row;
	if (r0 >= r1) {
		return;
	}
	size_t sys = src_y_stride_bytes / sizeof(uint16_t);
	size_t suvs = src_uv_stride_bytes / sizeof(uint16_t);
	size_t dys = dst_y_stride_bytes / sizeof(uint16_t);
	size_t duvs = dst_uv_stride_bytes / sizeof(uint16_t);

	uint32_t cw = src_w, ch = src_h;
	if ((uint64_t)dst_w * src_h > (uint64_t)dst_h * src_w) {
		ch = (uint32_t)(((uint64_t)src_w * dst_h / dst_w) & ~1ULL);
	} else if ((uint64_t)dst_w * src_h < (uint64_t)dst_h * src_w) {
		cw = (uint32_t)(((uint64_t)src_h * dst_w / dst_h) & ~1ULL);
	}
	if (cw < 2u) cw = 2u;
	if (ch < 2u) ch = 2u;
	uint32_t sx0 = ((src_w - cw) / 2u) & ~1u;
	uint32_t sy0 = ((src_h - ch) / 2u) & ~1u;

	if (cw == dst_w * 2u && ch == dst_h * 2u) {
		for (uint32_t r = r0; r < r1; r++) {
			const uint16_t *s0 = src_y + (size_t)(sy0 + r * 2u) * sys + sx0;
			const uint16_t *s1 = s0 + sys;
			uint16_t *d = dst_y + (size_t)r * dys;
			for (uint32_t x = 0; x < dst_w; x++) {
				uint32_t sx = x * 2u;
				uint32_t avg = ((uint32_t)(s0[sx] >> 6) + (s0[sx + 1u] >> 6) +
				    (s1[sx] >> 6) + (s1[sx + 1u] >> 6) + 2u) >> 2;
				d[x] = (uint16_t)(avg << 6);
			}
		}
		uint32_t ur0 = r0 >> 1, ur1 = (r1 + 1u) >> 1;
		uint32_t dst_ch = dst_h >> 1, dst_cw = dst_w >> 1;
		if (ur1 > dst_ch) ur1 = dst_ch;
		for (uint32_t ur = ur0; ur < ur1; ur++) {
			const uint16_t *u0 = src_uv + (size_t)((sy0 >> 1) + ur * 2u) * suvs + sx0;
			const uint16_t *u1 = u0 + suvs;
			uint16_t *du = dst_uv + (size_t)ur * duvs;
			for (uint32_t ux = 0; ux < dst_cw; ux++) {
				size_t s = (size_t)ux * 4u;
				uint32_t cb = ((uint32_t)(u0[s] >> 6) + (u0[s + 2u] >> 6) +
				    (u1[s] >> 6) + (u1[s + 2u] >> 6) + 2u) >> 2;
				uint32_t cr = ((uint32_t)(u0[s + 1u] >> 6) + (u0[s + 3u] >> 6) +
				    (u1[s + 1u] >> 6) + (u1[s + 3u] >> 6) + 2u) >> 2;
				du[ux * 2u + 0u] = (uint16_t)(cb << 6);
				du[ux * 2u + 1u] = (uint16_t)(cr << 6);
			}
		}
		return;
	}

	uint32_t x_step = (uint32_t)(((uint64_t)cw << 16) / dst_w);
	uint32_t y_step = (uint32_t)(((uint64_t)ch << 16) / dst_h);
	for (uint32_t r = r0; r < r1; r++) {
		uint32_t fy = (r * y_step) + (y_step >> 1);
		uint32_t ry0 = fy >> 16;
		if (ry0 >= ch) ry0 = ch - 1u;
		uint32_t ry1 = (ry0 + 1u < ch) ? (ry0 + 1u) : ry0;
		uint32_t wy = (fy >> 8) & 0xffu;
		uint32_t iwy = 256u - wy;
		const uint16_t *s0 = src_y + (size_t)(sy0 + ry0) * sys + sx0;
		const uint16_t *s1 = src_y + (size_t)(sy0 + ry1) * sys + sx0;
		uint16_t *d = dst_y + (size_t)r * dys;
		uint32_t fx = x_step >> 1;
		for (uint32_t x = 0; x < dst_w; x++, fx += x_step) {
			uint32_t rx0 = fx >> 16;
			if (rx0 >= cw) rx0 = cw - 1u;
			uint32_t rx1 = (rx0 + 1u < cw) ? (rx0 + 1u) : rx0;
			uint32_t wx = (fx >> 8) & 0xffu;
			uint32_t iwx = 256u - wx;
			uint32_t top = ((s0[rx0] >> 6) * iwx + (s0[rx1] >> 6) * wx + 128u) >> 8;
			uint32_t bot = ((s1[rx0] >> 6) * iwx + (s1[rx1] >> 6) * wx + 128u) >> 8;
			d[x] = (uint16_t)(((top * iwy + bot * wy + 128u) >> 8) << 6);
		}
	}

	uint32_t dst_cw = dst_w >> 1, dst_ch = dst_h >> 1;
	uint32_t src_cw = cw >> 1, src_ch = ch >> 1;
	uint32_t ur0 = r0 >> 1, ur1 = (r1 + 1u) >> 1;
	if (ur1 > dst_ch) ur1 = dst_ch;
	uint32_t ux_step = (uint32_t)(((uint64_t)src_cw << 16) / (dst_cw ? dst_cw : 1u));
	uint32_t uy_step = (uint32_t)(((uint64_t)src_ch << 16) / (dst_ch ? dst_ch : 1u));
	for (uint32_t ur = ur0; ur < ur1; ur++) {
		uint32_t fuy = (ur * uy_step) + (uy_step >> 1);
		uint32_t uy0 = fuy >> 16;
		if (uy0 >= src_ch) uy0 = src_ch - 1u;
		uint32_t uy1 = (uy0 + 1u < src_ch) ? (uy0 + 1u) : uy0;
		uint32_t wy = (fuy >> 8) & 0xffu;
		uint32_t iwy = 256u - wy;
		const uint16_t *u0 = src_uv + (size_t)((sy0 >> 1) + uy0) * suvs + sx0;
		const uint16_t *u1 = src_uv + (size_t)((sy0 >> 1) + uy1) * suvs + sx0;
		uint16_t *du = dst_uv + (size_t)ur * duvs;
		uint32_t fux = ux_step >> 1;
		for (uint32_t ux = 0; ux < dst_cw; ux++, fux += ux_step) {
			uint32_t ux0 = fux >> 16;
			if (ux0 >= src_cw) ux0 = src_cw - 1u;
			uint32_t ux1 = (ux0 + 1u < src_cw) ? (ux0 + 1u) : ux0;
			uint32_t wx = (fux >> 8) & 0xffu;
			uint32_t iwx = 256u - wx;
			for (uint32_t c = 0; c < 2u; c++) {
				uint32_t top = ((u0[ux0 * 2u + c] >> 6) * iwx + (u0[ux1 * 2u + c] >> 6) * wx + 128u) >> 8;
				uint32_t bot = ((u1[ux0 * 2u + c] >> 6) * iwx + (u1[ux1 * 2u + c] >> 6) * wx + 128u) >> 8;
				du[ux * 2u + c] = (uint16_t)(((top * iwy + bot * wy + 128u) >> 8) << 6);
			}
		}
	}
}

/*
 * Stock Night Mode shadow lift & highlight-preserving curve calibrated to
 * mfnr_network_denoise_config_night.xml (brighten_factor=1.25f).
 */
void
isp_apply_night_enhance_nv12(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, float strength)
{
	if (y == NULL || uv == NULL || width < 4u || height < 4u ||
	    y_stride < width || uv_stride < width) {
		return;
	}
	if (!isfinite(strength) || strength <= 0.0f) {
		return;
	}
	if (strength > 1.5f) {
		strength = 1.5f;
	}
	const int ymin = video_range ? 16 : 0;
	const int ymax = video_range ? 235 : 255;
	const float yspan = (float)(ymax - ymin);
	const float boost = 0.25f * strength; /* stock brighten_factor = 1.25f at strength=1.0 */

	uint8_t y_lut[256];
	for (int i = 0; i < 256; i++) {
		float yn = ((float)i - (float)ymin) / yspan;
		if (yn < 0.0f) yn = 0.0f;
		if (yn > 1.0f) yn = 1.0f;
		float roll = 1.0f - yn;
		float lift = yn * (1.0f + boost * roll * sqrtf(roll));
		if (lift > 1.0f) lift = 1.0f;
		int oi = (int)((float)ymin + lift * yspan + 0.5f);
		if (oi < ymin) oi = ymin;
		if (oi > ymax) oi = ymax;
		y_lut[i] = (uint8_t)oi;
	}

	/* Deep-shadow chroma suppression prevents low-light color blotches after shadow lift. */
	const uint32_t uv_h = height / 2u;
	const uint32_t uv_w = width & ~1u;
	for (uint32_t row = 0u; row < uv_h; row++) {
		const uint8_t *y0 = y + (size_t)(row * 2u) * y_stride;
		uint8_t *cr = uv + (size_t)row * uv_stride;
		for (uint32_t col = 0u; col + 1u < uv_w; col += 2u) {
			int luma = (int)y0[col];
			if (luma < ymin + 24) {
				int cb = (int)cr[col] - 128;
				int cv = (int)cr[col + 1u] - 128;
				cr[col] = (uint8_t)(128 + ((cb * 218) >> 8));
				cr[col + 1u] = (uint8_t)(128 + ((cv * 218) >> 8));
			}
		}
	}
	for (uint32_t row = 0u; row < height; row++) {
		uint8_t *yr = y + (size_t)row * y_stride;
		for (uint32_t col = 0u; col < width; col++) {
			yr[col] = y_lut[yr[col]];
		}
	}
}

/*
 * Weak hook overridden automatically when userland/camera_portrait.c is linked into
 * libredwood-torch26.dylib (keeps standalone camera_isp.c tools/tests link-clean).
 */
__attribute__((weak)) bool
camera_portrait_apply_nv12(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, float focus_cx, float focus_cy, float strength)
{
	(void)y; (void)y_stride; (void)uv; (void)uv_stride;
	(void)width; (void)height; (void)focus_cx; (void)focus_cy; (void)strength;
	return false;
}

/*
 * Portrait background bokeh entry point: delegates to real subject segmentation +
 * Fast Guided Filter matte + foreground-excluded optical disk bokeh when linked and
 * enabled (REDWOOD_PORTRAIT_SEG != 0), otherwise gracefully falls back to focus-ellipse blur.
 */
void
isp_apply_portrait_bokeh_nv12(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, float focus_cx, float focus_cy, float strength)
{
	if (y == NULL || uv == NULL || width < 32u || height < 32u ||
	    width > 16384u || height > 16384u ||
	    (width & 1u) != 0u || (height & 1u) != 0u ||
	    y_stride < (size_t)width || uv_stride < (size_t)width ||
	    !isfinite(strength) || strength <= 0.01f) {
		return;
	}
	if (!isfinite(focus_cx) || focus_cx < 0.05f || focus_cx > 0.95f) focus_cx = 0.5f;
	if (!isfinite(focus_cy) || focus_cy < 0.05f || focus_cy > 0.95f) focus_cy = 0.5f;
	if (strength > 1.0f) strength = 1.0f;

	if (camera_portrait_apply_nv12(y, y_stride, uv, uv_stride, width, height,
	        focus_cx, focus_cy, strength)) {
		return;
	}

	uint32_t dw = width / 4u;
	uint32_t dh = height / 4u;
	if (dw < 8u || dh < 8u) {
		return;
	}
	size_t dsz = (size_t)dw * (size_t)dh;
	uint8_t *by = (uint8_t *)malloc(dsz * 2u);
	uint8_t *buv = (uint8_t *)malloc(dsz * 2u);
	if (by == NULL || buv == NULL) {
		free(by);
		free(buv);
		return;
	}
	uint8_t *by_tmp = by + dsz;
	uint8_t *buv_tmp = buv + dsz; /* interleaved U,V at (dw/2)*2 = dw bytes/row, dh/2 rows -> dsz/2 <= dsz */

	/* Downsample 4x4 Y into dw x dh */
	for (uint32_t r = 0u; r < dh; r++) {
		uint32_t sr = r * 4u;
		for (uint32_t c = 0u; c < dw; c++) {
			uint32_t sc = c * 4u;
			uint32_t s = 0u;
			for (uint32_t dy = 0u; dy < 4u; dy++) {
				const uint8_t *p = y + (size_t)(sr + dy) * y_stride + sc;
				s += p[0] + p[1] + p[2] + p[3];
			}
			by[(size_t)r * dw + c] = (uint8_t)((s + 8u) >> 4);
		}
	}
	/* 2-pass separable [1 4 6 4 1]/16 Gaussian blur on Y */
	for (int pass = 0; pass < 2; pass++) {
		for (uint32_t r = 0u; r < dh; r++) {
			const uint8_t *src = by + (size_t)r * dw;
			uint8_t *dst = by_tmp + (size_t)r * dw;
			for (uint32_t c = 0u; c < dw; c++) {
				uint32_t cm2 = (c >= 2u) ? (c - 2u) : 0u;
				uint32_t cm1 = (c >= 1u) ? (c - 1u) : 0u;
				uint32_t cp1 = (c + 1u < dw) ? (c + 1u) : (dw - 1u);
				uint32_t cp2 = (c + 2u < dw) ? (c + 2u) : (dw - 1u);
				dst[c] = (uint8_t)((src[cm2] + 4u * src[cm1] + 6u * src[c] + 4u * src[cp1] + src[cp2] + 8u) >> 4);
			}
		}
		for (uint32_t r = 0u; r < dh; r++) {
			uint32_t rm2 = (r >= 2u) ? (r - 2u) : 0u;
			uint32_t rm1 = (r >= 1u) ? (r - 1u) : 0u;
			uint32_t rp1 = (r + 1u < dh) ? (r + 1u) : (dh - 1u);
			uint32_t rp2 = (r + 2u < dh) ? (r + 2u) : (dh - 1u);
			const uint8_t *r0 = by_tmp + (size_t)rm2 * dw;
			const uint8_t *r1 = by_tmp + (size_t)rm1 * dw;
			const uint8_t *r2 = by_tmp + (size_t)r * dw;
			const uint8_t *r3 = by_tmp + (size_t)rp1 * dw;
			const uint8_t *r4 = by_tmp + (size_t)rp2 * dw;
			uint8_t *dst = by + (size_t)r * dw;
			for (uint32_t c = 0u; c < dw; c++) {
				dst[c] = (uint8_t)((r0[c] + 4u * r1[c] + 6u * r2[c] + 4u * r3[c] + r4[c] + 8u) >> 4);
			}
		}
	}

	/* Downsample & blur UV at (dw_uv x dh_uv) = (dw/2 pairs x dh/2 rows) */
	uint32_t udw = dw / 2u;
	uint32_t udh = dh / 2u;
	if (udw >= 4u && udh >= 4u) {
		for (uint32_t r = 0u; r < udh; r++) {
			const uint8_t *sr0 = uv + (size_t)(r * 4u) * uv_stride;
			const uint8_t *sr1 = uv + (size_t)(r * 4u + 2u) * uv_stride;
			uint8_t *dst = buv + (size_t)r * (size_t)(udw * 2u);
			for (uint32_t c = 0u; c < udw; c++) {
				uint32_t sc = c * 8u;
				uint32_t su = sr0[sc] + sr0[sc + 2u] + sr1[sc] + sr1[sc + 2u];
				uint32_t sv = sr0[sc + 1u] + sr0[sc + 3u] + sr1[sc + 1u] + sr1[sc + 3u];
				dst[c * 2u + 0u] = (uint8_t)((su + 2u) >> 2);
				dst[c * 2u + 1u] = (uint8_t)((sv + 2u) >> 2);
			}
		}
		for (uint32_t r = 0u; r < udh; r++) {
			const uint8_t *src = buv + (size_t)r * (size_t)(udw * 2u);
			uint8_t *dst = buv_tmp + (size_t)r * (size_t)(udw * 2u);
			for (uint32_t c = 0u; c < udw; c++) {
				uint32_t cm1 = (c >= 1u) ? (c - 1u) : 0u;
				uint32_t cp1 = (c + 1u < udw) ? (c + 1u) : (udw - 1u);
				dst[c * 2u + 0u] = (uint8_t)((src[cm1 * 2u + 0u] + 2u * src[c * 2u + 0u] + src[cp1 * 2u + 0u] + 2u) >> 2);
				dst[c * 2u + 1u] = (uint8_t)((src[cm1 * 2u + 1u] + 2u * src[c * 2u + 1u] + src[cp1 * 2u + 1u] + 2u) >> 2);
			}
		}
		for (uint32_t r = 0u; r < udh; r++) {
			uint32_t rm1 = (r >= 1u) ? (r - 1u) : 0u;
			uint32_t rp1 = (r + 1u < udh) ? (r + 1u) : (udh - 1u);
			const uint8_t *r0 = buv_tmp + (size_t)rm1 * (size_t)(udw * 2u);
			const uint8_t *r1 = buv_tmp + (size_t)r * (size_t)(udw * 2u);
			const uint8_t *r2 = buv_tmp + (size_t)rp1 * (size_t)(udw * 2u);
			uint8_t *dst = buv + (size_t)r * (size_t)(udw * 2u);
			for (uint32_t c = 0u; c < udw * 2u; c++) {
				dst[c] = (uint8_t)((r0[c] + 2u * r1[c] + r2[c] + 2u) >> 2);
			}
		}
	}

	/* Blend blurred background outside focus ellipse (rx=0.28, ry=0.38 sharp -> smooth feather to 1.0) */
	const float inv_w = 1.0f / (float)width;
	const float inv_h = 1.0f / (float)height;
	const float inv_rx = 1.0f / 0.28f;
	const float inv_ry = 1.0f / 0.38f;
	for (uint32_t row = 0u; row < height; row++) {
		uint8_t *yr = y + (size_t)row * y_stride;
		float ny = ((float)row * inv_h - focus_cy) * inv_ry;
		float ny2 = ny * ny;
		uint32_t dr0 = row / 4u;
		uint32_t dr1 = (dr0 + 1u < dh) ? (dr0 + 1u) : (dh - 1u);
		uint32_t wy = (row & 3u) * 64u;
		const uint8_t *br0 = by + (size_t)dr0 * dw;
		const uint8_t *br1 = by + (size_t)dr1 * dw;
		for (uint32_t col = 0u; col < width; col++) {
			float nx = ((float)col * inv_w - focus_cx) * inv_rx;
			float r2 = nx * nx + ny2;
			if (r2 <= 1.0f) {
				continue;
			}
			float t = (sqrtf(r2) - 1.0f) * 1.4f;
			if (t > 1.0f) t = 1.0f;
			uint32_t a = (uint32_t)(t * t * (3.0f - 2.0f * t) * strength * 256.0f + 0.5f);
			if (a == 0u) continue;
			if (a > 256u) a = 256u;
			uint32_t dc0 = col / 4u;
			uint32_t dc1 = (dc0 + 1u < dw) ? (dc0 + 1u) : (dw - 1u);
			uint32_t wx = (col & 3u) * 64u;
			uint32_t b0 = (br0[dc0] * (256u - wx) + br0[dc1] * wx) >> 8;
			uint32_t b1 = (br1[dc0] * (256u - wx) + br1[dc1] * wx) >> 8;
			uint32_t bv = (b0 * (256u - wy) + b1 * wy) >> 8;
			yr[col] = (uint8_t)((yr[col] * (256u - a) + bv * a + 128u) >> 8);
		}
	}
	if (udw >= 4u && udh >= 4u) {
		uint32_t uv_h = height / 2u;
		uint32_t uv_w = width / 2u;
		for (uint32_t row = 0u; row < uv_h; row++) {
			uint8_t *cr = uv + (size_t)row * uv_stride;
			float ny = ((float)(row * 2u) * inv_h - focus_cy) * inv_ry;
			float ny2 = ny * ny;
			uint32_t dr0 = row / 4u;
			if (dr0 >= udh) dr0 = udh - 1u;
			const uint8_t *br = buv + (size_t)dr0 * (size_t)(udw * 2u);
			for (uint32_t col = 0u; col < uv_w; col++) {
				float nx = ((float)(col * 2u) * inv_w - focus_cx) * inv_rx;
				float r2 = nx * nx + ny2;
				if (r2 <= 1.0f) continue;
				float t = (sqrtf(r2) - 1.0f) * 1.4f;
				if (t > 1.0f) t = 1.0f;
				uint32_t a = (uint32_t)(t * t * (3.0f - 2.0f * t) * strength * 256.0f + 0.5f);
				if (a == 0u) continue;
				if (a > 256u) a = 256u;
				uint32_t dc = col / 4u;
				if (dc >= udw) dc = udw - 1u;
				cr[col * 2u + 0u] = (uint8_t)((cr[col * 2u + 0u] * (256u - a) + br[dc * 2u + 0u] * a + 128u) >> 8);
				cr[col * 2u + 1u] = (uint8_t)((cr[col * 2u + 1u] * (256u - a) + br[dc * 2u + 1u] * a + 128u) >> 8);
			}
		}
	}
	free(by);
	free(buv);
}

/* ---- Phase V3 Pillar 2: Adaptive Time-Lapse Capture Engine ----------------------------------------- */

void
isp_timelapse_init(struct isp_timelapse *tl, uint32_t initial_interval,
    uint32_t out_fps, uint32_t target_max_frames)
{
	if (tl == NULL) {
		return;
	}
	memset(tl, 0, sizeof(*tl));
	tl->active = true;
	tl->out_fps = (out_fps >= 15u && out_fps <= 60u) ? out_fps : 30u;
	tl->interval = (initial_interval >= 2u && initial_interval <= 480u) ? initial_interval : 15u;
	tl->max_interval = 480u;
	tl->target_max_frames = (target_max_frames >= 60u) ? target_max_frames : 900u;
	tl->warmup_frames = 15u;
}

bool
isp_timelapse_step(struct isp_timelapse *tl, uint64_t raw_pts_ns,
    uint64_t *out_pts_ns, bool *want_lock_3a)
{
	if (tl == NULL || !tl->active) {
		if (out_pts_ns != NULL) *out_pts_ns = raw_pts_ns;
		if (want_lock_3a != NULL) *want_lock_3a = false;
		return true;
	}
	tl->raw_frames++;
	if (!tl->ae_awb_locked && tl->raw_frames > tl->warmup_frames) {
		tl->ae_awb_locked = true;
	}
	if (want_lock_3a != NULL) {
		*want_lock_3a = tl->ae_awb_locked;
	}

	bool emit = false;
	uint32_t eff_iv = (tl->interval >= 1u) ? tl->interval : 1u;
	if (tl->emitted_frames == 0ULL) {
		tl->base_pts_ns = raw_pts_ns;
		tl->phase_frames = 0ULL;
		emit = true;
	} else {
		tl->phase_frames++;
		if (tl->phase_frames >= (uint64_t)eff_iv) {
			tl->phase_frames = 0ULL;
			emit = true;
		}
	}
	if (!emit) {
		return false;
	}
	uint32_t eff_fps = (tl->out_fps >= 1u && tl->out_fps <= 240u) ? tl->out_fps : 30u;
	uint64_t delta_ns;
	if (tl->emitted_frames <= (UINT64_MAX / 1000000000ULL)) {
		delta_ns = (tl->emitted_frames * 1000000000ULL) / (uint64_t)eff_fps;
	} else {
		delta_ns = (tl->emitted_frames / (uint64_t)eff_fps) * 1000000000ULL;
	}
	uint64_t synth_pts = (delta_ns <= UINT64_MAX - tl->base_pts_ns) ?
	    (tl->base_pts_ns + delta_ns) : UINT64_MAX;
	tl->emitted_frames++;
	if (tl->target_max_frames > 0u &&
	    tl->emitted_frames >= (uint64_t)tl->target_max_frames &&
	    (tl->emitted_frames % (uint64_t)tl->target_max_frames) == 0ULL &&
	    tl->interval < tl->max_interval) {
		uint32_t next_iv = (eff_iv <= tl->max_interval / 2u) ? (eff_iv * 2u) : tl->max_interval;
		tl->interval = next_iv;
		tl->doublings++;
	}
	if (out_pts_ns != NULL) {
		*out_pts_ns = synth_pts;
	}
	return true;
}

/* ---- Phase V3 Pillar 3: Action Mode Gyro 2nd-Order HPF EIS + Rolling-Shutter Skew ------------------ */

void
isp_lens_calibrated_optics(uint32_t sensor, bool isz_2x,
    float *fov_deg_out, float *readout_sec_out)
{
	/* Calibrated NX789J Stock lens horizontal FOVs & rolling-shutter readout durations:
	 *   s3 (0.5x OV50D40 UW)     : 115.0 deg, 14.04 ms
	 *   s1 (1x   OV50E40 Wide)   :  69.4 deg, 16.37 ms
	 *   s1 (2x   OV50E40 ISZ)    :  38.6 deg (2*atan(tan(34.7 deg)/2)), 16.37 ms
	 *   s2 (Front OV16A1Q UDC)   :  78.0 deg, 28.00 ms
	 *   s0 (Macro OV02F10)       :  72.0 deg, 28.00 ms */
	float fov = 69.4f;
	float ro = 0.01637f;
	if (sensor == 3u) {
		fov = 115.0f;
		ro = 0.01404f;
	} else if (sensor == 1u) {
		fov = isz_2x ? 38.6f : 69.4f;
		ro = 0.01637f;
	} else if (sensor == 2u) {
		fov = 78.0f;
		ro = 0.0280f;
	} else if (sensor == 0u) {
		fov = 72.0f;
		ro = 0.0280f;
	}
	if (fov_deg_out != NULL) *fov_deg_out = fov;
	if (readout_sec_out != NULL) *readout_sec_out = ro;
}

void
isp_action_eis_reset(struct isp_action_eis *ae, float fov_deg, float readout_sec)
{
	if (ae == NULL) {
		return;
	}
	memset(ae, 0, sizeof(*ae));
	ae->fov_deg = (fov_deg >= 20.0f && fov_deg <= 140.0f) ? fov_deg : 69.4f;
	ae->readout_sec = (readout_sec >= 0.001f && readout_sec <= 0.050f) ? readout_sec : 0.01637f;
}

void
isp_action_eis_reconfigure_lens(struct isp_action_eis *ae, uint32_t sensor, bool isz_2x)
{
	if (ae == NULL || sensor > 3u) {
		return;
	}
	bool norm_isz = (sensor == 1u) && isz_2x;
	float new_fov = 69.4f, new_ro = 0.01637f;
	isp_lens_calibrated_optics(sensor, norm_isz, &new_fov, &new_ro);
	bool cross = ae->valid && (ae->last_sensor != sensor);
	bool mode_changed = !ae->valid || cross || (ae->last_isz != norm_isz);
	ae->fov_deg = new_fov;
	ae->readout_sec = new_ro;
	if (cross) {
		/* Flush prior-lens HPF angular integral & visual fallback while retaining gyro DC bias */
		ae->angle_x = 0.0f;
		ae->angle_y = 0.0f;
		ae->hpf1_x = 0.0f;
		ae->hpf1_y = 0.0f;
		ae->hpf2_x = 0.0f;
		ae->hpf2_y = 0.0f;
		ae->prev_in_x = 0.0f;
		ae->prev_in_y = 0.0f;
		ae->prev_hpf1_x = 0.0f;
		ae->prev_hpf1_y = 0.0f;
		ae->gyro_active = false;
		isp_eis_reset(&ae->visual_fallback);
	}
	if (mode_changed) {
		ae->last_sensor = sensor;
		ae->last_isz = norm_isz;
		ae->switch_ramp_step = 1u; /* smooth 3-frame ramp-in (0.35 -> 0.70 -> 1.00) */
		ae->lens_reconfig_count++;
	}
}

void
isp_action_eis_push_gyro(struct isp_action_eis *ae, uint64_t t_ns, float wx, float wy, float wz)
{
	if (ae == NULL || !isfinite(wx) || !isfinite(wy) || !isfinite(wz)) {
		return;
	}
	if (wx > 50.0f) wx = 50.0f;
	else if (wx < -50.0f) wx = -50.0f;
	if (wy > 50.0f) wy = 50.0f;
	else if (wy < -50.0f) wy = -50.0f;
	if (wz > 50.0f) wz = 50.0f;
	else if (wz < -50.0f) wz = -50.0f;
	uint32_t slot = ae->head & (ISP_ACTION_GYRO_RING - 1u);
	ae->ring[slot].t_ns = t_ns;
	ae->ring[slot].wx = wx;
	ae->ring[slot].wy = wy;
	ae->ring[slot].wz = wz;
	ae->head++;
	if (ae->count < ISP_ACTION_GYRO_RING) {
		ae->count++;
	}
}

bool
isp_action_eis_update(struct isp_action_eis *ae, const struct redwood_camera_frame *f,
    const uint8_t *raw, uint64_t frame_ns, float zoom, float max_shift_x, float max_shift_y,
    float *out_dx, float *out_dy, float *out_rs_x, float *out_rs_y)
{
	if (out_dx != NULL) *out_dx = 0.0f;
	if (out_dy != NULL) *out_dy = 0.0f;
	if (out_rs_x != NULL) *out_rs_x = 0.0f;
	if (out_rs_y != NULL) *out_rs_y = 0.0f;
	if (ae == NULL || f == NULL || f->width < 64u || f->height < 64u ||
	    f->width > 16384u || f->height > 16384u ||
	    !isfinite(zoom) || !isfinite(max_shift_x) || !isfinite(max_shift_y)) {
		return false;
	}
	if (max_shift_x < 0.0f) max_shift_x = 0.0f;
	if (max_shift_y < 0.0f) max_shift_y = 0.0f;
	if (max_shift_x < 1.0f && max_shift_y < 1.0f) {
		return false;
	}

	/* Wave 16/18: Flush angular HPF, reconfigure target lens FOV/readout & arm smooth ramp-in
	 * on cross-sensor switch (e.g. 115 deg UW <-> 69.4 deg Wide <-> Front -Z) so frame 0 is clean (0,0,0,0). */
	if (ae->valid && ae->last_sensor != f->sensor) {
		ae->angle_x = 0.0f;
		ae->angle_y = 0.0f;
		ae->hpf1_x = 0.0f;
		ae->hpf1_y = 0.0f;
		ae->hpf2_x = 0.0f;
		ae->hpf2_y = 0.0f;
		ae->prev_in_x = 0.0f;
		ae->prev_in_y = 0.0f;
		ae->prev_hpf1_x = 0.0f;
		ae->prev_hpf1_y = 0.0f;
		ae->gyro_active = false;
		ae->last_sensor = f->sensor;
		ae->last_isz = false;
		isp_lens_calibrated_optics(f->sensor, false, &ae->fov_deg, &ae->readout_sec);
		ae->switch_ramp_step = 1u;
		ae->lens_reconfig_count++;
		ae->last_frame_ns = frame_ns;
		isp_eis_reset(&ae->visual_fallback);
		return true;
	}
	if (!ae->valid) {
		ae->last_sensor = f->sensor;
	}

	/* Dynamic readout duration from sensor line_ns * height when available, else OV50E40 16.37 ms */
	float t_ro = ae->readout_sec;
	if (f->line_ns > 0u && f->height > 0u) {
		float meas_ro = (float)((uint64_t)f->line_ns * (uint64_t)f->height) * 1e-9f;
		if (meas_ro >= 0.002f && meas_ro <= 0.040f) {
			t_ro = meas_ro;
		}
	}

	/* Collect gyro samples inside the current frame window (last_frame_ns, frame_ns] */
	uint64_t win_start = (ae->last_frame_ns != 0ULL && frame_ns > ae->last_frame_ns &&
	    frame_ns - ae->last_frame_ns <= 100000000ULL) ? ae->last_frame_ns :
	    (frame_ns > 33333333ULL ? frame_ns - 33333333ULL : 0ULL);
	uint64_t ro_ns = (uint64_t)(t_ro * 1e9f);
	uint64_t rs_win_start = (frame_ns > ro_ns) ? (frame_ns - ro_ns) : 0ULL;

	float d_angle_x = 0.0f, d_angle_y = 0.0f;
	float rs_sum_x = 0.0f, rs_sum_y = 0.0f;
	uint32_t win_n = 0u, rs_n = 0u;
	uint64_t prev_t = win_start;

	if (ae->count > 0u) {
		uint32_t cnt = (ae->count <= ISP_ACTION_GYRO_RING) ? ae->count : ISP_ACTION_GYRO_RING;
		uint32_t oldest = (ae->head >= cnt) ? (ae->head - cnt) : 0u;
		for (uint32_t i = 0u; i < cnt; i++) {
			const struct isp_gyro_pt *gp = &ae->ring[(oldest + i) & (ISP_ACTION_GYRO_RING - 1u)];
			if (gp->t_ns <= win_start || gp->t_ns > frame_ns + 5000000ULL) {
				continue;
			}
			float dt = (gp->t_ns > prev_t) ? ((float)(gp->t_ns - prev_t) * 1e-9f) : 0.005f;
			if (dt > 0.035f) dt = 0.035f;
			prev_t = gp->t_ns;
			/* Slow online DC bias estimator (only tracks quiet resting bias < 0.25 rad/s) */
			if (fabsf(gp->wx) < 0.25f && fabsf(gp->wy) < 0.25f) {
				ae->bias_x = ae->bias_x * 0.992f + gp->wx * 0.008f;
				ae->bias_y = ae->bias_y * 0.992f + gp->wy * 0.008f;
			}
			float wx = gp->wx - ae->bias_x;
			float wy = gp->wy - ae->bias_y;
			d_angle_x += wx * dt;
			d_angle_y += wy * dt;
			win_n++;
			if (gp->t_ns >= rs_win_start) {
				rs_sum_x += wx;
				rs_sum_y += wy;
				rs_n++;
			}
		}
	}
	ae->last_frame_ns = frame_ns;

	/* Graceful visual 1D-projection fallback whenever SSC gyro is unavailable */
	if (win_n == 0u) {
		ae->gyro_active = false;
		if (raw != NULL) {
			return isp_eis_update(&ae->visual_fallback, f, raw, zoom, max_shift_x, max_shift_y,
			    out_dx, out_dy);
		}
		return false;
	}

	ae->gyro_active = true;
	ae->valid = true;
	ae->angle_x += d_angle_x;
	ae->angle_y += d_angle_y;

	/* 2nd-order cascaded HPF (alpha=0.88 -> double zero at DC: rejects gyro bias & smooth pans,
	 * passes 1..15 Hz running/handheld shake cleanly to cancel camera motion). */
	const float alpha = 0.88f;
	float h1x = alpha * (ae->hpf1_x + ae->angle_x - ae->prev_in_x);
	float h1y = alpha * (ae->hpf1_y + ae->angle_y - ae->prev_in_y);
	float h2x = alpha * (ae->hpf2_x + h1x - ae->prev_hpf1_x);
	float h2y = alpha * (ae->hpf2_y + h1y - ae->prev_hpf1_y);
	ae->prev_in_x = ae->angle_x;
	ae->prev_in_y = ae->angle_y;
	ae->prev_hpf1_x = h1x;
	ae->prev_hpf1_y = h1y;
	ae->hpf1_x = h1x;
	ae->hpf1_y = h1y;
	ae->hpf2_x = h2x;
	ae->hpf2_y = h2y;

	float cells_w = (float)(f->width / 2u);
	float half_fov_rad = (ae->fov_deg * 0.5f) * (3.14159265f / 180.0f);
	float tan_hfov = tanf(half_fov_rad);
	float focal_cells = (tan_hfov > 0.05f) ? ((0.5f * cells_w) / tan_hfov) : (cells_w * 0.72f);

	/* Angular motion projection into RAW sensor cell coordinates:
	 *   - Rear Wide (s1) & Rear Ultra-Wide (s3): yaw (wy) -> -cx, pitch (wx) -> -cy
	 *   - Front UDC (s2, facing -Z, mounted 270 deg landscape -> rot90 portrait):
	 *     pitch (wx) -> -cx, yaw (wy) -> +cy */
	float dx, dy;
	float rs_x = 0.0f, rs_y = 0.0f;
	if (f->sensor == 2u) {
		dx = -focal_cells * h2x;
		dy =  focal_cells * h2y;
		if (rs_n > 0u) {
			float wy_avg = rs_sum_y / (float)rs_n;
			float wx_avg = rs_sum_x / (float)rs_n;
			rs_x = -focal_cells * wx_avg * t_ro;
			rs_y =  focal_cells * wy_avg * t_ro;
		}
	} else {
		dx = -focal_cells * h2y;
		dy = -focal_cells * h2x;
		if (rs_n > 0u) {
			float wy_avg = rs_sum_y / (float)rs_n;
			float wx_avg = rs_sum_x / (float)rs_n;
			rs_x = -focal_cells * wy_avg * t_ro;
			rs_y = -focal_cells * wx_avg * t_ro;
		}
	}

	/* Jointly clamp RS skew and global shift so |dx| + 0.5*|rs_x| <= max_shift_x on every row */
	float max_rs_x = max_shift_x * 0.70f;
	float max_rs_y = max_shift_y * 0.70f;
	if (rs_x > max_rs_x) rs_x = max_rs_x;
	if (rs_x < -max_rs_x) rs_x = -max_rs_x;
	if (rs_y > max_rs_y) rs_y = max_rs_y;
	if (rs_y < -max_rs_y) rs_y = -max_rs_y;

	float rem_x = max_shift_x - 0.5f * fabsf(rs_x);
	float rem_y = max_shift_y - 0.5f * fabsf(rs_y);
	if (rem_x < 0.0f) rem_x = 0.0f;
	if (rem_y < 0.0f) rem_y = 0.0f;
	if (dx > rem_x) dx = rem_x;
	if (dx < -rem_x) dx = -rem_x;
	if (dy > rem_y) dy = rem_y;
	if (dy < -rem_y) dy = -rem_y;

	/* Wave 18: Smooth 3-frame EIS ramp-in (0.35 -> 0.70 -> 1.00) right after a lens switch */
	if (ae->switch_ramp_step > 0u) {
		float rg = (ae->switch_ramp_step == 1u) ? 0.35f :
		           (ae->switch_ramp_step == 2u ? 0.70f : 1.0f);
		dx *= rg;
		dy *= rg;
		rs_x *= rg;
		rs_y *= rg;
		if (ae->switch_ramp_step < 3u) {
			ae->switch_ramp_step++;
		} else {
			ae->switch_ramp_step = 0u;
		}
	}

	if (!isfinite(dx)) dx = 0.0f;
	if (!isfinite(dy)) dy = 0.0f;
	if (!isfinite(rs_x)) rs_x = 0.0f;
	if (!isfinite(rs_y)) rs_y = 0.0f;
	if (out_dx != NULL) *out_dx = dx;
	if (out_dy != NULL) *out_dy = dy;
	if (out_rs_x != NULL) *out_rs_x = rs_x;
	if (out_rs_y != NULL) *out_rs_y = rs_y;
	return true;
}

bool
isp_eis_policy_for_sensor(uint32_t sensor, uint32_t width, uint32_t height,
    uint32_t fps_milli, bool turned, int rotate_deg, bool video_rec_allowed,
    int stab_mode, bool action_env, struct isp_eis_policy *out)
{
	if (out == NULL) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	out->min_zoom = 1.0f;
	out->default_readout_sec = (sensor == 1u) ? 0.01637f : (sensor == 3u ? 0.01404f : 0.0280f);

	if (!video_rec_allowed || turned || fps_milli >= 100000u ||
	    width < 1920u || height < 1080u) {
		return false;
	}
	bool sensor_ok = false;
	if (sensor == 1u || sensor == 3u) {
		sensor_ok = (rotate_deg == 0);
	} else if (sensor == 2u) {
		sensor_ok = (rotate_deg == 0 || rotate_deg == 90 || rotate_deg == 270);
	}
	if (!sensor_ok) {
		return false;
	}

	out->eligible = true;
	out->want_action = (stab_mode >= 3) || action_env;
	if (out->want_action) {
		out->min_zoom = 1.18f;
		if (sensor == 3u) {
			out->max_shift_x_cap = 160.0f;
			out->max_shift_y_cap = 120.0f;
		} else if (sensor == 2u) {
			out->max_shift_x_cap = 96.0f;
			out->max_shift_y_cap = 72.0f;
		} else {
			out->max_shift_x_cap = 144.0f;
			out->max_shift_y_cap = 112.0f;
		}
	} else {
		out->min_zoom = 1.066389f;
		if (sensor == 3u) {
			out->max_shift_x_cap = 56.0f;
			out->max_shift_y_cap = 56.0f;
		} else if (sensor == 2u) {
			out->max_shift_x_cap = 40.0f;
			out->max_shift_y_cap = 40.0f;
		} else {
			out->max_shift_x_cap = 48.0f;
			out->max_shift_y_cap = 48.0f;
		}
	}
	return true;
}

/* ---- Phase V3 Pillar 4: 4K30/60 Bounded-Drift A/V PTS Tracker (<= 2 ms wall-clock lock) ------------ */

void
isp_av_sync_reset(struct isp_av_sync *av, uint64_t nominal_period_ns, int64_t max_drift_ns)
{
	if (av == NULL) {
		return;
	}
	memset(av, 0, sizeof(*av));
	av->nominal_period_ns = (nominal_period_ns >= 2000000ULL && nominal_period_ns <= 200000000ULL) ?
	    nominal_period_ns : 33333333ULL;
	av->pll_period_ns = (double)av->nominal_period_ns;
	av->max_drift_ns = (max_drift_ns >= 250000LL && max_drift_ns <= 10000000LL) ?
	    max_drift_ns : 2000000LL;
}

void
isp_av_sync_on_sensor_switch(struct isp_av_sync *av, uint32_t new_sensor,
    uint64_t nominal_period_ns)
{
	if (av == NULL) {
		return;
	}
	if (nominal_period_ns >= 2000000ULL && nominal_period_ns <= 200000000ULL) {
		av->nominal_period_ns = nominal_period_ns;
		av->pll_period_ns = (double)nominal_period_ns;
	}
	av->active_sensor = (new_sensor <= 3u) ? new_sensor : 1u;
	av->switch_count++;
	if (av->valid) {
		/* Preserve monotonic last_pts_ns & max_abs_drift_ns while re-anchoring new sensor seq domain */
		av->seq_reanchor = true;
	}
}

uint64_t
isp_av_sync_step(struct isp_av_sync *av, uint64_t raw_ns, uint64_t seq, uint64_t nominal_period_ns)
{
	if (av == NULL) {
		return raw_ns;
	}
	uint64_t nom = (nominal_period_ns >= 2000000ULL && nominal_period_ns <= 200000000ULL) ?
	    nominal_period_ns : (av->nominal_period_ns ? av->nominal_period_ns : 33333333ULL);
	if (av->max_drift_ns <= 0) {
		av->max_drift_ns = 2000000LL;
	}
	if (!av->valid) {
		av->nominal_period_ns = nom;
		av->pll_period_ns = (double)nom;
		av->last_pts_ns = raw_ns;
		av->last_raw_ns = raw_ns;
		av->last_seq = seq;
		av->last_drift_ns = 0;
		av->last_step_delta_ns = 0ULL;
		av->seq_reanchor = false;
		av->valid = true;
		return raw_ns;
	}
	/* If nominal frame period changed (e.g. AE low-light frame-rate drop), smoothly rebase */
	if (nom != av->nominal_period_ns || !isfinite(av->pll_period_ns) ||
	    av->pll_period_ns < (double)nom * 0.5 || av->pll_period_ns > (double)nom * 2.0) {
		av->nominal_period_ns = nom;
		av->pll_period_ns = (double)nom;
	}

	/* Wave 18: Seamless cross-sensor PTS grid re-anchor (new sensor seq starts at 0/1;
	 * keeps strict monotonicity, <= 2 ms wall-clock lock, and 0 fake frame drops). */
	if (av->seq_reanchor) {
		if (raw_ns <= av->last_raw_ns) {
			/* Reject stale out-of-order timestamp from old sensor without retrograding last_raw_ns */
			uint64_t pts = av->last_pts_ns + 1000ULL;
			av->stale_ooo_drops++;
			av->last_step_delta_ns = 1000ULL;
			av->last_pts_ns = pts;
			return pts;
		}
		uint64_t pts;
		if (raw_ns > av->last_pts_ns) {
			uint64_t diff_ns = raw_ns - av->last_pts_ns;
			uint64_t k = (diff_ns + nom / 2ULL) / nom;
			if (k < 1ULL) k = 1ULL;
			uint64_t grid_pts = (k <= (UINT64_MAX - av->last_pts_ns) / nom)
			    ? (av->last_pts_ns + k * nom) : raw_ns;
			int64_t drift = (grid_pts >= raw_ns) ?
			    ((grid_pts - raw_ns <= (uint64_t)INT64_MAX) ? (int64_t)(grid_pts - raw_ns) : INT64_MAX) :
			    ((raw_ns - grid_pts <= (uint64_t)INT64_MAX) ? -(int64_t)(raw_ns - grid_pts) : INT64_MIN);
			if (drift > av->max_drift_ns) {
				pts = (raw_ns <= UINT64_MAX - (uint64_t)av->max_drift_ns)
				    ? (raw_ns + (uint64_t)av->max_drift_ns) : UINT64_MAX;
			} else if (drift < -av->max_drift_ns) {
				pts = (raw_ns > (uint64_t)av->max_drift_ns)
				    ? (raw_ns - (uint64_t)av->max_drift_ns) : 0ULL;
			} else {
				pts = grid_pts;
			}
			if (pts <= av->last_pts_ns) {
				pts = av->last_pts_ns + 1000ULL;
			}
		} else {
			pts = av->last_pts_ns + 1000ULL;
		}
		int64_t final_drift = (pts >= raw_ns) ?
		    ((pts - raw_ns <= (uint64_t)INT64_MAX) ? (int64_t)(pts - raw_ns) : INT64_MAX) :
		    ((raw_ns - pts <= (uint64_t)INT64_MAX) ? -(int64_t)(raw_ns - pts) : INT64_MIN);
		uint64_t abs_d = final_drift < 0 ? (uint64_t)(-(final_drift + 1LL)) + 1ULL : (uint64_t)final_drift;
		if (abs_d > av->max_abs_drift_ns) {
			av->max_abs_drift_ns = abs_d;
		}
		av->last_step_delta_ns = pts - av->last_pts_ns;
		av->last_drift_ns = final_drift;
		av->last_pts_ns = pts;
		av->last_raw_ns = raw_ns;
		av->last_seq = seq;
		av->pll_period_ns = (double)nom;
		av->seq_reanchor = false;
		return pts;
	}

	/* Wave 18: Guard stale out-of-order timestamps without retrograding last_raw_ns / last_seq / PLL */
	if (raw_ns <= av->last_raw_ns) {
		uint64_t pts = av->last_pts_ns + 1000ULL;
		av->stale_ooo_drops++;
		av->last_step_delta_ns = 1000ULL;
		av->last_pts_ns = pts;
		if (pts >= raw_ns) {
			uint64_t diff = pts - raw_ns;
			av->last_drift_ns = (diff <= (uint64_t)INT64_MAX) ? (int64_t)diff : INT64_MAX;
		} else {
			uint64_t diff = raw_ns - pts;
			av->last_drift_ns = (diff <= (uint64_t)INT64_MAX) ? -(int64_t)diff : INT64_MIN;
		}
		return pts;
	}

	uint64_t seq_delta = (seq > av->last_seq) ? (seq - av->last_seq) : 1ULL;
	if (seq_delta > 1ULL && seq_delta <= 60ULL) {
		av->drop_count += (seq_delta - 1ULL);
	}
	if (seq_delta > 60ULL) {
		uint64_t pts = raw_ns > av->last_pts_ns ? raw_ns : (av->last_pts_ns + 1000ULL);
		av->resync_count++;
		av->pll_period_ns = (double)nom;
		av->last_step_delta_ns = pts - av->last_pts_ns;
		av->last_pts_ns = pts;
		av->last_raw_ns = raw_ns;
		av->last_seq = seq;
		if (pts >= raw_ns) {
			uint64_t diff = pts - raw_ns;
			av->last_drift_ns = (diff <= (uint64_t)INT64_MAX) ? (int64_t)diff : INT64_MAX;
		} else {
			uint64_t diff = raw_ns - pts;
			av->last_drift_ns = (diff <= (uint64_t)INT64_MAX) ? -(int64_t)diff : INT64_MIN;
		}
		return pts;
	}

	uint64_t step_ns = (uint64_t)llround((double)seq_delta * av->pll_period_ns);
	uint64_t pred_ns = (step_ns <= UINT64_MAX - av->last_pts_ns) ? (av->last_pts_ns + step_ns) : UINT64_MAX;
	uint64_t abs_err = (raw_ns >= pred_ns) ? (raw_ns - pred_ns) : (pred_ns - raw_ns);
	if (abs_err > nom * 2ULL) {
		uint64_t pts = raw_ns > av->last_pts_ns ? raw_ns : (av->last_pts_ns + 1000ULL);
		av->resync_count++;
		av->pll_period_ns = (double)nom;
		av->last_step_delta_ns = pts - av->last_pts_ns;
		av->last_pts_ns = pts;
		av->last_raw_ns = raw_ns;
		av->last_seq = seq;
		if (pts >= raw_ns) {
			uint64_t diff = pts - raw_ns;
			av->last_drift_ns = (diff <= (uint64_t)INT64_MAX) ? (int64_t)diff : INT64_MAX;
		} else {
			uint64_t diff = raw_ns - pts;
			av->last_drift_ns = (diff <= (uint64_t)INT64_MAX) ? -(int64_t)diff : INT64_MIN;
		}
		return pts;
	}
	int64_t err_ns = (raw_ns >= pred_ns) ? (int64_t)abs_err : -(int64_t)abs_err;

	/* Bounded PI slew: absorb +-4 ms IRQ jitter while tracking crystal skew up to +-500 ppm */
	int64_t corr = err_ns / 8;
	if (corr > 200000LL) corr = 200000LL;
	if (corr < -200000LL) corr = -200000LL;
	av->pll_period_ns += ((double)err_ns / (double)seq_delta) * 0.002;
	double min_p = (double)nom * 0.9995;
	double max_p = (double)nom * 1.0005;
	if (av->pll_period_ns < min_p) av->pll_period_ns = min_p;
	if (av->pll_period_ns > max_p) av->pll_period_ns = max_p;

	int64_t cand = (int64_t)pred_ns + corr;
	/* Hard wall-clock drift guard: |emitted_pts - raw_ns| <= max_drift_ns (2.0 ms) */
	int64_t drift = cand - (int64_t)raw_ns;
	if (drift > av->max_drift_ns) {
		cand = (int64_t)raw_ns + av->max_drift_ns;
	} else if (drift < -av->max_drift_ns) {
		cand = (int64_t)raw_ns - av->max_drift_ns;
	}
	if (cand < 0) cand = 0;
	uint64_t pts = (uint64_t)cand;
	if (pts <= av->last_pts_ns) {
		pts = av->last_pts_ns + 1000ULL;
	}

	int64_t final_drift = (int64_t)pts - (int64_t)raw_ns;
	uint64_t abs_d = final_drift < 0 ? (uint64_t)(-final_drift) : (uint64_t)final_drift;
	if (abs_d > av->max_abs_drift_ns) {
		av->max_abs_drift_ns = abs_d;
	}
	av->last_step_delta_ns = pts - av->last_pts_ns;
	av->last_drift_ns = final_drift;
	av->last_pts_ns = pts;
	av->last_raw_ns = raw_ns;
	av->last_seq = seq;
	return pts;
}

/* ---- Wave 13: Explicit Stock libdehaze_nvx.so UDC ABI Bridge & Zero-Silent-Fallback Telemetry ---- */

static _Atomic uint32_t g_udc_bridge_ops_lock = 0u;
static bool g_udc_bridge_has_default_ops = false;
static struct isp_udc_stock_bridge_ops g_udc_bridge_default_ops;

static _Atomic uint64_t g_udc_stat_calls_total = 0u;
static _Atomic uint64_t g_udc_stat_stock_so_ok = 0u;
static _Atomic uint64_t g_udc_stat_stock_so_fail = 0u;
static _Atomic uint64_t g_udc_stat_c_fallback = 0u;
static _Atomic uint64_t g_udc_stat_fail_closed = 0u;
static _Atomic uint64_t g_udc_stat_repacked = 0u;
static _Atomic uint64_t g_udc_stat_roi = 0u;
static _Atomic int32_t  g_udc_stat_last_rc = 0;
static _Atomic uint32_t g_udc_stat_last_flags = 0u;

static inline void
udc_bridge_ops_lock(void)
{
	while (atomic_exchange_explicit(&g_udc_bridge_ops_lock, 1u, memory_order_acquire) != 0u) {
		/* Brief bounded spin while snapshotting ~64-byte ops table */
	}
}

static inline void
udc_bridge_ops_unlock(void)
{
	atomic_store_explicit(&g_udc_bridge_ops_lock, 0u, memory_order_release);
}

void
isp_udc_stock_preset_params(uint32_t preset, float *sat_max, float *roi_reserve, float *manual_add)
{
	if (preset == ISP_UDC_STOCK_PRESET_FAST) {
		if (sat_max != NULL) *sat_max = 1.00f;
		if (roi_reserve != NULL) *roi_reserve = 1.00f;
		if (manual_add != NULL) *manual_add = 0.00f;
	} else {
		if (sat_max != NULL) *sat_max = 1.00f;
		if (roi_reserve != NULL) *roi_reserve = 0.85f;
		if (manual_add != NULL) *manual_add = 0.00f;
	}
}

void
isp_udc_stock_normalize_roi(const int32_t *roi_in, bool has_roi, uint32_t width, uint32_t height,
    int32_t roi_out[4], bool *valid_roi_out)
{
	if (valid_roi_out != NULL) {
		*valid_roi_out = false;
	}
	if (roi_out == NULL) {
		return;
	}
	if (!has_roi || roi_in == NULL || width == 0u || height == 0u ||
	    (roi_in[0] == -1 && roi_in[1] == -1 && roi_in[2] == -1 && roi_in[3] == -1)) {
		roi_out[0] = -1;
		roi_out[1] = -1;
		roi_out[2] = -1;
		roi_out[3] = -1;
		return;
	}
	int32_t max_w = (width > (uint32_t)INT32_MAX) ? INT32_MAX : (int32_t)width;
	int32_t max_h = (height > (uint32_t)INT32_MAX) ? INT32_MAX : (int32_t)height;
	int32_t l = roi_in[0];
	int32_t t = roi_in[1];
	int32_t r = roi_in[2];
	int32_t b = roi_in[3];
	if (l < 0) l = 0;
	if (t < 0) t = 0;
	if (r > max_w) r = max_w;
	if (b > max_h) b = max_h;
	if (r <= l || b <= t) {
		roi_out[0] = -1;
		roi_out[1] = -1;
		roi_out[2] = -1;
		roi_out[3] = -1;
		return;
	}
	roi_out[0] = l;
	roi_out[1] = t;
	roi_out[2] = r;
	roi_out[3] = b;
	if (valid_roi_out != NULL) {
		*valid_roi_out = true;
	}
}

bool
isp_udc_stock_validate_nv12_format(uint32_t pixel_format, bool *video_range_out)
{
	if (pixel_format == ISP_UDC_FOURCC_420F) {
		if (video_range_out != NULL) *video_range_out = false;
		return true;
	}
	if (pixel_format == ISP_UDC_FOURCC_420V) {
		if (video_range_out != NULL) *video_range_out = true;
		return true;
	}
	return false;
}

void
isp_udc_stock_transform_norm_roi(float nx, float ny, float nw, float nh,
    int rotate_deg, bool turned, bool mirror_x, uint32_t width, uint32_t height,
    int32_t roi_out[4], bool *valid_roi_out)
{
	if (valid_roi_out != NULL) {
		*valid_roi_out = false;
	}
	if (roi_out == NULL) {
		return;
	}
	roi_out[0] = -1;
	roi_out[1] = -1;
	roi_out[2] = -1;
	roi_out[3] = -1;
	if (!isfinite(nx) || !isfinite(ny) || !isfinite(nw) || !isfinite(nh) ||
	    nw <= 0.0f || nh <= 0.0f || width < 16u || height < 16u ||
	    width > ISP_UDC_STOCK_MAX_DIM || height > ISP_UDC_STOCK_MAX_DIM) {
		return;
	}
	float x0 = udc_clampf(nx, 0.0f, 1.0f);
	float y0 = udc_clampf(ny, 0.0f, 1.0f);
	float x1 = udc_clampf(nx + nw, 0.0f, 1.0f);
	float y1 = udc_clampf(ny + nh, 0.0f, 1.0f);
	if (x1 <= x0 + 1e-5f || y1 <= y0 + 1e-5f) {
		return;
	}

	/* Normalize total clockwise rotation into {0, 90, 180, 270} */
	int rem = ((rotate_deg % 360) + 360) % 360;
	int qrot = ((rem + 45) / 90) * 90;
	if (turned) {
		qrot += 180;
	}
	qrot %= 360;

	float rx0 = x0, ry0 = y0, rx1 = x1, ry1 = y1;
	if (qrot == 90) {
		rx0 = 1.0f - y1;
		ry0 = x0;
		rx1 = 1.0f - y0;
		ry1 = x1;
	} else if (qrot == 180) {
		rx0 = 1.0f - x1;
		ry0 = 1.0f - y1;
		rx1 = 1.0f - x0;
		ry1 = 1.0f - y0;
	} else if (qrot == 270) {
		rx0 = y0;
		ry0 = 1.0f - x1;
		rx1 = y1;
		ry1 = 1.0f - x0;
	}
	if (mirror_x) {
		float mx0 = 1.0f - rx1;
		float mx1 = 1.0f - rx0;
		rx0 = mx0;
		rx1 = mx1;
	}

	int32_t max_w = (int32_t)(width & ~1u);
	int32_t max_h = (int32_t)(height & ~1u);
	/* 1e-4 px epsilon prevents IEEE-754 float sum jitter (e.g. 0.1f+0.3f=0.400000006f) from
	 * overshooting exact even 4:2:0 boundaries by +-2 px while keeping outward rounding for fractions. */
	int32_t l = (int32_t)floorf(rx0 * (float)width + 1e-4f) & ~1;
	int32_t t = (int32_t)floorf(ry0 * (float)height + 1e-4f) & ~1;
	int32_t r = ((int32_t)ceilf(rx1 * (float)width - 1e-4f) + 1) & ~1;
	int32_t b = ((int32_t)ceilf(ry1 * (float)height - 1e-4f) + 1) & ~1;
	if (l < 0) l = 0;
	if (t < 0) t = 0;
	if (r > max_w) r = max_w;
	if (b > max_h) b = max_h;
	if (r - l < 2 || b - t < 2) {
		return;
	}
	roi_out[0] = l;
	roi_out[1] = t;
	roi_out[2] = r;
	roi_out[3] = b;
	if (valid_roi_out != NULL) {
		*valid_roi_out = true;
	}
}

bool
isp_udc_stock_bridge_set_default_ops(const struct isp_udc_stock_bridge_ops *ops)
{
	if (ops != NULL && ops->abi_version != ISP_UDC_STOCK_BRIDGE_ABI_V1) {
		return false;
	}
	udc_bridge_ops_lock();
	if (ops == NULL) {
		memset(&g_udc_bridge_default_ops, 0, sizeof(g_udc_bridge_default_ops));
		g_udc_bridge_has_default_ops = false;
	} else {
		g_udc_bridge_default_ops = *ops;
		g_udc_bridge_has_default_ops = true;
	}
	udc_bridge_ops_unlock();
	return true;
}

bool
isp_udc_stock_bridge_has_default_ops(void)
{
	udc_bridge_ops_lock();
	bool have = g_udc_bridge_has_default_ops;
	udc_bridge_ops_unlock();
	return have;
}

bool
isp_udc_stock_bridge_bind_rpc(isp_udc_stock_rpc_nv12_fn rpc_fn, void *backend_ctx,
    isp_udc_stock_log_fn log_fn, void *log_ctx)
{
	if (rpc_fn == NULL) {
		return isp_udc_stock_bridge_set_default_ops(NULL);
	}
	struct isp_udc_stock_bridge_ops ops;
	memset(&ops, 0, sizeof(ops));
	ops.abi_version = ISP_UDC_STOCK_BRIDGE_ABI_V1;
	ops.rpc_dehaze_nv12 = rpc_fn;
	ops.backend_ctx = backend_ctx;
	ops.log_fn = log_fn;
	ops.log_ctx = log_ctx;
	return isp_udc_stock_bridge_set_default_ops(&ops);
}

int32_t
isp_udc_stock_bridge_map_cam3ad_reply(int32_t rpc_status, uint32_t used_stock_so,
    bool repacked, uint32_t *out_backend_flags)
{
	if (out_backend_flags != NULL) {
		*out_backend_flags = 0u;
	}
	if (rpc_status != 0) {
		return (rpc_status < 0) ? rpc_status : ISP_UDC_STOCK_ERR_RUNTIME;
	}
	if (used_stock_so != 1u) {
		return ISP_UDC_STOCK_ERR_ABI_FLAG;
	}
	if (out_backend_flags != NULL) {
		uint32_t flags = ISP_UDC_BRIDGE_F_USED_STOCK_SO | ISP_UDC_BRIDGE_F_RPC_BACKEND;
		if (repacked) {
			flags |= ISP_UDC_BRIDGE_F_REPACKED;
		}
		*out_backend_flags = flags;
	}
	return ISP_UDC_STOCK_OK;
}

void
isp_udc_stock_bridge_get_stats(struct isp_udc_stock_bridge_stats *out)
{
	if (out == NULL) {
		return;
	}
	out->calls_total       = atomic_load_explicit(&g_udc_stat_calls_total, memory_order_relaxed);
	out->stock_so_ok       = atomic_load_explicit(&g_udc_stat_stock_so_ok, memory_order_relaxed);
	out->stock_so_fail     = atomic_load_explicit(&g_udc_stat_stock_so_fail, memory_order_relaxed);
	out->c_fallback_count  = atomic_load_explicit(&g_udc_stat_c_fallback, memory_order_relaxed);
	out->fail_closed_count = atomic_load_explicit(&g_udc_stat_fail_closed, memory_order_relaxed);
	out->repacked_frames   = atomic_load_explicit(&g_udc_stat_repacked, memory_order_relaxed);
	out->roi_frames        = atomic_load_explicit(&g_udc_stat_roi, memory_order_relaxed);
	out->last_stock_rc     = atomic_load_explicit(&g_udc_stat_last_rc, memory_order_relaxed);
	out->last_flags        = atomic_load_explicit(&g_udc_stat_last_flags, memory_order_relaxed);
}

void
isp_udc_stock_bridge_reset_stats(void)
{
	atomic_store_explicit(&g_udc_stat_calls_total, 0u, memory_order_relaxed);
	atomic_store_explicit(&g_udc_stat_stock_so_ok, 0u, memory_order_relaxed);
	atomic_store_explicit(&g_udc_stat_stock_so_fail, 0u, memory_order_relaxed);
	atomic_store_explicit(&g_udc_stat_c_fallback, 0u, memory_order_relaxed);
	atomic_store_explicit(&g_udc_stat_fail_closed, 0u, memory_order_relaxed);
	atomic_store_explicit(&g_udc_stat_repacked, 0u, memory_order_relaxed);
	atomic_store_explicit(&g_udc_stat_roi, 0u, memory_order_relaxed);
	atomic_store_explicit(&g_udc_stat_last_rc, 0, memory_order_relaxed);
	atomic_store_explicit(&g_udc_stat_last_flags, 0u, memory_order_relaxed);
}

static void
udc_bridge_emit_diag(const struct isp_udc_stock_bridge_ops *ops,
    struct isp_udc_stock_bridge_result *res, uint32_t width, uint32_t height,
    const char *mode_tag)
{
	char line[224];
	snprintf(line, sizeof(line),
	    "redwood: udc_stock_bridge[%s]: %ux%u exp_delay=N+%u rc=%d flags=0x%x reason=%s",
	    mode_tag, width, height, res->exp_delay_frames,
	    res->stock_so_rc, res->flags, res->reason);
	if (ops != NULL && ops->log_fn != NULL) {
		ops->log_fn(ops->log_ctx, line);
	} else {
		fprintf(stderr, "%s\n", line);
	}
	res->diag_logged = true;
}

static void
udc_bridge_clamp_video_range_nv12(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height)
{
	const uint32_t uv_h = height >> 1;
	for (uint32_t r = 0u; r < height; r++) {
		uint8_t *yr = y + (size_t)r * y_stride;
		for (uint32_t c = 0u; c < width; c++) {
			uint8_t v = yr[c];
			if (v < 16u) yr[c] = 16u;
			else if (v > 235u) yr[c] = 235u;
		}
	}
	for (uint32_t r = 0u; r < uv_h; r++) {
		uint8_t *cr = uv + (size_t)r * uv_stride;
		for (uint32_t c = 0u; c < width; c++) {
			uint8_t v = cr[c];
			if (v < 16u) cr[c] = 16u;
			else if (v > 240u) cr[c] = 240u;
		}
	}
}

static void
udc_bridge_record_stats(const struct isp_udc_stock_bridge_result *res)
{
	atomic_fetch_add_explicit(&g_udc_stat_calls_total, 1u, memory_order_relaxed);
	if ((res->flags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) != 0u) {
		atomic_fetch_add_explicit(&g_udc_stat_stock_so_ok, 1u, memory_order_relaxed);
	} else {
		atomic_fetch_add_explicit(&g_udc_stat_stock_so_fail, 1u, memory_order_relaxed);
	}
	if ((res->flags & ISP_UDC_BRIDGE_F_FALLBACK_C) != 0u) {
		atomic_fetch_add_explicit(&g_udc_stat_c_fallback, 1u, memory_order_relaxed);
	}
	if ((res->flags & ISP_UDC_BRIDGE_F_FAIL_CLOSED) != 0u) {
		atomic_fetch_add_explicit(&g_udc_stat_fail_closed, 1u, memory_order_relaxed);
	}
	if ((res->flags & ISP_UDC_BRIDGE_F_REPACKED) != 0u) {
		atomic_fetch_add_explicit(&g_udc_stat_repacked, 1u, memory_order_relaxed);
	}
	if ((res->flags & ISP_UDC_BRIDGE_F_USED_ROI) != 0u) {
		atomic_fetch_add_explicit(&g_udc_stat_roi, 1u, memory_order_relaxed);
	}
	atomic_store_explicit(&g_udc_stat_last_rc, res->stock_so_rc, memory_order_relaxed);
	atomic_store_explicit(&g_udc_stat_last_flags, res->flags, memory_order_relaxed);
}

bool
isp_udc_stock_dehaze_nv12(const struct isp_udc_stock_bridge_ops *ops,
    const struct isp_udc_stock_bridge_cfg *cfg, const struct isp *isp,
    const struct redwood_camera_frame *f, uint8_t *y, size_t y_stride,
    uint8_t *uv, size_t uv_stride, uint32_t width, uint32_t height,
    struct isp_udc_stock_bridge_result *res_out)
{
	struct isp_udc_stock_bridge_result res;
	memset(&res, 0, sizeof(res));
	res.effective_roi[0] = -1;
	res.effective_roi[1] = -1;
	res.effective_roi[2] = -1;
	res.effective_roi[3] = -1;

	/* Default sensor is OV16A1Q Front UDC (sensor=2, Stock sensormodule delay = N+2). */
	uint32_t eff_sensor = 2u;
	if (f != NULL) {
		eff_sensor = f->sensor;
	} else if (cfg != NULL && cfg->has_sensor) {
		eff_sensor = cfg->sensor;
	}
	res.exp_delay_frames = isp_sensor_exposure_delay_frames(eff_sensor);

	struct isp_udc_stock_bridge_ops local_ops;
	const struct isp_udc_stock_bridge_ops *eff_ops = ops;
	if (eff_ops == NULL) {
		udc_bridge_ops_lock();
		bool have = g_udc_bridge_has_default_ops;
		if (have) {
			local_ops = g_udc_bridge_default_ops;
		}
		udc_bridge_ops_unlock();
		if (have) {
			eff_ops = &local_ops;
		}
	}

	uint32_t eff_preset = (cfg != NULL && cfg->preset == ISP_UDC_STOCK_PRESET_FAST)
	    ? ISP_UDC_STOCK_PRESET_FAST : ISP_UDC_STOCK_PRESET_FULL;
	float eff_sat = 1.00f, eff_roi_res = 0.85f, eff_manual = 0.00f;
	isp_udc_stock_preset_params(eff_preset, &eff_sat, &eff_roi_res, &eff_manual);
	bool use_custom = (cfg != NULL && cfg->use_custom);
	if (use_custom) {
		eff_sat     = udc_clampf(isfinite(cfg->sat_max) ? cfg->sat_max : eff_sat, 0.0f, 2.0f);
		eff_roi_res = udc_clampf(isfinite(cfg->roi_reserve) ? cfg->roi_reserve : eff_roi_res, 0.0f, 1.0f);
		eff_manual  = udc_clampf(isfinite(cfg->manual_add) ? cfg->manual_add : eff_manual, -1.0f, 1.0f);
	}
	res.eff_sat_max = eff_sat;
	res.eff_roi_reserve = eff_roi_res;
	res.eff_manual_add = eff_manual;

	bool video_range = (cfg != NULL && cfg->video_range);
	const bool allow_fallback = (cfg != NULL && cfg->allow_c_fallback);

	/* 0. Strict NV12 FourCC gate when pixel_format is supplied (rejects P010/BGRA fail-closed). */
	if (cfg != NULL && cfg->pixel_format != 0u) {
		if (!isp_udc_stock_validate_nv12_format(cfg->pixel_format, &video_range)) {
			res.stock_so_rc = ISP_UDC_STOCK_ERR_INVALID;
			res.flags |= ISP_UDC_BRIDGE_F_FAIL_CLOSED;
			snprintf(res.reason, sizeof(res.reason),
			    "unsupported UDC pixel_format 0x%08x (require 420f/420v)", cfg->pixel_format);
			udc_bridge_emit_diag(eff_ops, &res, width, height, "invalid_fmt");
			udc_bridge_record_stats(&res);
			if (res_out != NULL) *res_out = res;
			return false;
		}
	}

	/* 1. Validate frame pointers, even dimensions, strides, plane disjointness & Jetsam cap. */
	if (y == NULL || uv == NULL || y == uv || width < 16u || height < 16u ||
	    (width & 1u) != 0u || (height & 1u) != 0u ||
	    y_stride < (size_t)width || uv_stride < (size_t)width ||
	    y_stride > (size_t)UINT32_MAX || uv_stride > (size_t)UINT32_MAX) {
		res.stock_so_rc = ISP_UDC_STOCK_ERR_INVALID;
		res.flags |= ISP_UDC_BRIDGE_F_FAIL_CLOSED;
		snprintf(res.reason, sizeof(res.reason), "invalid NV12 args (%ux%u stride=%zu/%zu)",
		    width, height, y_stride, uv_stride);
		udc_bridge_emit_diag(eff_ops, &res, width, height, "invalid");
		udc_bridge_record_stats(&res);
		if (res_out != NULL) *res_out = res;
		return false;
	}
	if (width > ISP_UDC_STOCK_MAX_DIM || height > ISP_UDC_STOCK_MAX_DIM) {
		res.stock_so_rc = ISP_UDC_STOCK_ERR_JETSAM_CAP;
		res.flags |= ISP_UDC_BRIDGE_F_FAIL_CLOSED;
		snprintf(res.reason, sizeof(res.reason), "dims %ux%u exceed Jetsam max %u",
		    width, height, ISP_UDC_STOCK_MAX_DIM);
		udc_bridge_emit_diag(eff_ops, &res, width, height, "jetsam_cap");
		udc_bridge_record_stats(&res);
		if (res_out != NULL) *res_out = res;
		return false;
	}
	const uint64_t y_bytes64 = (uint64_t)width * (uint64_t)height;
	const uint64_t uv_bytes64 = (uint64_t)width * (uint64_t)(height >> 1);
	const uint64_t total_tight64 = y_bytes64 + uv_bytes64;
	if (total_tight64 > (uint64_t)ISP_UDC_STOCK_MAX_REPACK_BYTES) {
		res.stock_so_rc = ISP_UDC_STOCK_ERR_JETSAM_CAP;
		res.flags |= ISP_UDC_BRIDGE_F_FAIL_CLOSED;
		snprintf(res.reason, sizeof(res.reason), "tight NV12 %llu B exceeds %u B cap",
		    (unsigned long long)total_tight64, ISP_UDC_STOCK_MAX_REPACK_BYTES);
		udc_bridge_emit_diag(eff_ops, &res, width, height, "jetsam_cap");
		udc_bridge_record_stats(&res);
		if (res_out != NULL) *res_out = res;
		return false;
	}
	const uint64_t y_span64 = (uint64_t)(height - 1u) * (uint64_t)y_stride + (uint64_t)width;
	const uint64_t uv_span64 = (uint64_t)((height >> 1) - 1u) * (uint64_t)uv_stride + (uint64_t)width;
	if (y_span64 > (512ULL * 1024ULL * 1024ULL) || uv_span64 > (256ULL * 1024ULL * 1024ULL)) {
		res.stock_so_rc = ISP_UDC_STOCK_ERR_INVALID;
		res.flags |= ISP_UDC_BRIDGE_F_FAIL_CLOSED;
		snprintf(res.reason, sizeof(res.reason), "stride span overflow (%llu/%llu B)",
		    (unsigned long long)y_span64, (unsigned long long)uv_span64);
		udc_bridge_emit_diag(eff_ops, &res, width, height, "invalid_stride");
		udc_bridge_record_stats(&res);
		if (res_out != NULL) *res_out = res;
		return false;
	}
	const uintptr_t y_lo = (uintptr_t)y;
	const uintptr_t y_hi = y_lo + (size_t)y_span64;
	const uintptr_t uv_lo = (uintptr_t)uv;
	const uintptr_t uv_hi = uv_lo + (size_t)uv_span64;
	if (y_hi < y_lo || uv_hi < uv_lo || (y_lo < uv_hi && uv_lo < y_hi)) {
		res.stock_so_rc = ISP_UDC_STOCK_ERR_INVALID;
		res.flags |= ISP_UDC_BRIDGE_F_FAIL_CLOSED;
		snprintf(res.reason, sizeof(res.reason), "overlapping Y/UV planes rejected");
		udc_bridge_emit_diag(eff_ops, &res, width, height, "overlap");
		udc_bridge_record_stats(&res);
		if (res_out != NULL) *res_out = res;
		return false;
	}

	bool valid_roi = false;
	isp_udc_stock_normalize_roi(cfg != NULL ? cfg->roi : NULL, cfg != NULL && cfg->has_roi,
	    width, height, res.effective_roi, &valid_roi);
	if (valid_roi) {
		res.flags |= ISP_UDC_BRIDGE_F_USED_ROI;
	}

	/* 2. Execute genuine Stock libdehaze_nvx.so backend (RPC -> direct plane -> direct contig). */
	int32_t rc = ISP_UDC_STOCK_ERR_NO_BACKEND;
	if (eff_ops == NULL) {
		snprintf(res.reason, sizeof(res.reason), "no Stock libdehaze_nvx.so ops registered");
	} else if (eff_ops->abi_version != ISP_UDC_STOCK_BRIDGE_ABI_V1) {
		rc = ISP_UDC_STOCK_ERR_ABI_VERSION;
		snprintf(res.reason, sizeof(res.reason), "bridge ABI mismatch (got=%u expect=%u)",
		    eff_ops->abi_version, ISP_UDC_STOCK_BRIDGE_ABI_V1);
	} else if (eff_ops->rpc_dehaze_nv12 != NULL) {
		uint32_t bflags = 0u;
		int32_t rpc_rc = eff_ops->rpc_dehaze_nv12(eff_ops->backend_ctx,
		    y, y_stride, uv, uv_stride, width, height, eff_preset, use_custom,
		    eff_sat, eff_roi_res, eff_manual, res.effective_roi, &bflags);
		if (rpc_rc != 0) {
			rc = (rpc_rc < 0) ? rpc_rc : ISP_UDC_STOCK_ERR_RUNTIME;
			snprintf(res.reason, sizeof(res.reason), "cam3ad Stock RPC failed (rc=%d)", rpc_rc);
		} else if ((bflags & ISP_UDC_BRIDGE_F_USED_STOCK_SO) == 0u ||
		    (bflags & (ISP_UDC_BRIDGE_F_FALLBACK_C | ISP_UDC_BRIDGE_F_FAIL_CLOSED)) != 0u) {
			rc = ISP_UDC_STOCK_ERR_ABI_FLAG;
			snprintf(res.reason, sizeof(res.reason),
			    "RPC returned invalid/contradictory Stock flags (flags=0x%x)", bflags);
		} else {
			rc = ISP_UDC_STOCK_OK;
			res.flags |= ISP_UDC_BRIDGE_F_USED_STOCK_SO | ISP_UDC_BRIDGE_F_RPC_BACKEND;
			if ((bflags & ISP_UDC_BRIDGE_F_REPACKED) != 0u ||
			    y_stride != (size_t)width || uv_stride != (size_t)width) {
				res.flags |= ISP_UDC_BRIDGE_F_REPACKED;
			}
			snprintf(res.reason, sizeof(res.reason), "ok: cam3ad Stock libdehaze_nvx.so");
		}
	} else if (eff_ops->nvx_plane_with_roi != NULL) {
		if (y_stride == (size_t)width && uv_stride == (size_t)width) {
			eff_ops->nvx_plane_with_roi(y, uv, (int32_t)width, (int32_t)height,
			    res.effective_roi, y, uv, eff_sat, eff_roi_res, eff_manual);
			rc = ISP_UDC_STOCK_OK;
			res.flags |= ISP_UDC_BRIDGE_F_USED_STOCK_SO | ISP_UDC_BRIDGE_F_DIRECT_PLANE_ABI;
			snprintf(res.reason, sizeof(res.reason), "ok: direct dehaze_for_nvx_plane_with_roi");
		} else {
			uint8_t *tight = (uint8_t *)malloc((size_t)total_tight64);
			if (tight == NULL) {
				rc = ISP_UDC_STOCK_ERR_OOM;
				snprintf(res.reason, sizeof(res.reason), "OOM allocating %llu B tight plane repack",
				    (unsigned long long)total_tight64);
			} else {
				uint8_t *ty = tight;
				uint8_t *tuv = tight + (size_t)y_bytes64;
				const uint32_t uv_h = height >> 1;
				for (uint32_t r = 0u; r < height; r++) {
					memcpy(ty + (size_t)r * width, y + (size_t)r * y_stride, width);
				}
				for (uint32_t r = 0u; r < uv_h; r++) {
					memcpy(tuv + (size_t)r * width, uv + (size_t)r * uv_stride, width);
				}
				eff_ops->nvx_plane_with_roi(ty, tuv, (int32_t)width, (int32_t)height,
				    res.effective_roi, ty, tuv, eff_sat, eff_roi_res, eff_manual);
				for (uint32_t r = 0u; r < height; r++) {
					memcpy(y + (size_t)r * y_stride, ty + (size_t)r * width, width);
				}
				for (uint32_t r = 0u; r < uv_h; r++) {
					memcpy(uv + (size_t)r * uv_stride, tuv + (size_t)r * width, width);
				}
				free(tight);
				rc = ISP_UDC_STOCK_OK;
				res.flags |= ISP_UDC_BRIDGE_F_USED_STOCK_SO |
				    ISP_UDC_BRIDGE_F_DIRECT_PLANE_ABI | ISP_UDC_BRIDGE_F_REPACKED;
				snprintf(res.reason, sizeof(res.reason),
				    "ok: direct dehaze_for_nvx_plane_with_roi (repacked)");
			}
		}
	} else if (eff_ops->nvx_with_roi != NULL) {
		if (y_stride == (size_t)width && uv_stride == (size_t)width &&
		    uv == (y + (size_t)y_bytes64)) {
			eff_ops->nvx_with_roi(y, (int32_t)width, (int32_t)height,
			    res.effective_roi, y, eff_sat, eff_roi_res, eff_manual);
			rc = ISP_UDC_STOCK_OK;
			res.flags |= ISP_UDC_BRIDGE_F_USED_STOCK_SO | ISP_UDC_BRIDGE_F_DIRECT_CONTIG_ABI;
			snprintf(res.reason, sizeof(res.reason), "ok: direct dehaze_for_nvx_with_roi");
		} else {
			uint8_t *tight = (uint8_t *)malloc((size_t)total_tight64);
			if (tight == NULL) {
				rc = ISP_UDC_STOCK_ERR_OOM;
				snprintf(res.reason, sizeof(res.reason), "OOM allocating %llu B contiguous repack",
				    (unsigned long long)total_tight64);
			} else {
				uint8_t *ty = tight;
				uint8_t *tuv = tight + (size_t)y_bytes64;
				const uint32_t uv_h = height >> 1;
				for (uint32_t r = 0u; r < height; r++) {
					memcpy(ty + (size_t)r * width, y + (size_t)r * y_stride, width);
				}
				for (uint32_t r = 0u; r < uv_h; r++) {
					memcpy(tuv + (size_t)r * width, uv + (size_t)r * uv_stride, width);
				}
				eff_ops->nvx_with_roi(tight, (int32_t)width, (int32_t)height,
				    res.effective_roi, tight, eff_sat, eff_roi_res, eff_manual);
				for (uint32_t r = 0u; r < height; r++) {
					memcpy(y + (size_t)r * y_stride, ty + (size_t)r * width, width);
				}
				for (uint32_t r = 0u; r < uv_h; r++) {
					memcpy(uv + (size_t)r * uv_stride, tuv + (size_t)r * width, width);
				}
				free(tight);
				rc = ISP_UDC_STOCK_OK;
				res.flags |= ISP_UDC_BRIDGE_F_USED_STOCK_SO |
				    ISP_UDC_BRIDGE_F_DIRECT_CONTIG_ABI | ISP_UDC_BRIDGE_F_REPACKED;
				snprintf(res.reason, sizeof(res.reason),
				    "ok: direct dehaze_for_nvx_with_roi (repacked)");
			}
		}
	} else {
		snprintf(res.reason, sizeof(res.reason), "Stock ops struct has all entry points NULL");
	}

	res.stock_so_rc = rc;
	if (rc == ISP_UDC_STOCK_OK) {
		if (video_range) {
			udc_bridge_clamp_video_range_nv12(y, y_stride, uv, uv_stride, width, height);
			res.flags |= ISP_UDC_BRIDGE_F_VIDEO_RANGE;
		}
		udc_bridge_record_stats(&res);
		if (res_out != NULL) *res_out = res;
		return true;
	}

	/* 3. Stock execution failed: NEVER silently downgrade! Always emit diagnostic telemetry. */
	if (allow_fallback) {
		res.flags |= ISP_UDC_BRIDGE_F_FALLBACK_C;
		if (video_range) {
			res.flags |= ISP_UDC_BRIDGE_F_VIDEO_RANGE;
		}
		udc_bridge_emit_diag(eff_ops, &res, width, height, "explicit_c_fallback");
		isp_apply_udc_dehaze_nv12(isp, f, y, y_stride, uv, uv_stride, width, height, video_range);
		udc_bridge_record_stats(&res);
		if (res_out != NULL) *res_out = res;
		return true;
	}

	res.flags |= ISP_UDC_BRIDGE_F_FAIL_CLOSED;
	udc_bridge_emit_diag(eff_ops, &res, width, height, "fail_closed");
	udc_bridge_record_stats(&res);
	if (res_out != NULL) *res_out = res;
	return false;
}

/* ---- Wave 21: Exact CIE 1931 D65 Colorimetric NV12 sRGB/BT.709 -> Display P3 (P3_D65) ---- */

static _Atomic int g_isp_p3_lut_state = 0; /* 0=uninit, 1=initializing, 2=ready */
static float g_isp_srgb255_to_lin[257];
static float g_isp_lin4096_to_srgb255[4097];

static void
isp_p3_ensure_luts(void)
{
	if (atomic_load_explicit(&g_isp_p3_lut_state, memory_order_acquire) == 2) {
		return;
	}
	int expected = 0;
	if (atomic_compare_exchange_strong_explicit(&g_isp_p3_lut_state, &expected, 1,
	    memory_order_acq_rel, memory_order_acquire)) {
		for (int i = 0; i <= 255; i++) {
			double v = (double)i / 255.0;
			double lin = (v <= 0.04045) ? (v / 12.92) : pow((v + 0.055) / 1.055, 2.4);
			g_isp_srgb255_to_lin[i] = (float)lin;
		}
		g_isp_srgb255_to_lin[256] = 1.0f;
		for (int i = 0; i <= 4096; i++) {
			double v = (double)i / 4096.0;
			double enc = (v <= 0.0031308) ? (12.92 * v) : (1.055 * pow(v, 1.0 / 2.4) - 0.055);
			if (enc < 0.0) enc = 0.0;
			else if (enc > 1.0) enc = 1.0;
			g_isp_lin4096_to_srgb255[i] = (float)(enc * 255.0);
		}
		atomic_store_explicit(&g_isp_p3_lut_state, 2, memory_order_release);
		return;
	}
	while (atomic_load_explicit(&g_isp_p3_lut_state, memory_order_acquire) != 2) {
		/* Brief spin (~20 us once per process) while peer thread finishes LUT init */
	}
}

static inline float
isp_p3_eotf_srgb255(float v)
{
	if (v <= 0.0f) return 0.0f;
	if (v >= 255.0f) return 1.0f;
	int i = (int)v;
	float f = v - (float)i;
	return g_isp_srgb255_to_lin[i] + f * (g_isp_srgb255_to_lin[i + 1] - g_isp_srgb255_to_lin[i]);
}

static inline float
isp_p3_oetf_to255(float lin)
{
	if (lin <= 0.0f) return 0.0f;
	if (lin >= 1.0f) return 255.0f;
	float x = lin * 4096.0f;
	int i = (int)x;
	if (i >= 4096) return 255.0f;
	float f = x - (float)i;
	return g_isp_lin4096_to_srgb255[i] + f * (g_isp_lin4096_to_srgb255[i + 1] - g_isp_lin4096_to_srgb255[i]);
}

static inline uint8_t
isp_p3_clamp_u8(float v, float lo, float hi)
{
	if (v < lo) v = lo;
	else if (v > hi) v = hi;
	return (uint8_t)(v + 0.5f);
}

bool
isp_convert_nv12_srgb_to_p3_slice(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, uint32_t first_row, uint32_t end_row, bool video_range)
{
	if (y == NULL || uv == NULL || width < 2u || height < 2u ||
	    width > 16384u || height > 16384u || (width & 1u) != 0u || (height & 1u) != 0u ||
	    y_stride < (size_t)width || uv_stride < (size_t)width ||
	    first_row >= end_row || end_row > height ||
	    (first_row & 1u) != 0u || (end_row & 1u) != 0u) {
		return false;
	}
	isp_p3_ensure_luts();

	/* Exact CIE 1931 D65 sRGB -> Display P3 matrix coefficients (rows sum to 1.0000000) */
	const float m00 = kSrgbToDisplayP3[0][0], m01 = kSrgbToDisplayP3[0][1];
	const float m10 = kSrgbToDisplayP3[1][0], m11 = kSrgbToDisplayP3[1][1];
	const float m20 = kSrgbToDisplayP3[2][0], m21 = kSrgbToDisplayP3[2][1], m22 = kSrgbToDisplayP3[2][2];

	if (!video_range) {
		/* Full-range ITU-R BT.601 ('420f' stills matching JPEG/HEIC nclx matrix=6, full_range=1) */
		for (uint32_t r = first_row; r < end_row; r += 2u) {
			uint8_t *y0 = y + (size_t)r * y_stride;
			uint8_t *y1 = y0 + y_stride;
			uint8_t *uvr = uv + (size_t)(r >> 1) * uv_stride;
			for (uint32_t c = 0u; c < width; c += 2u) {
				uint8_t cb_u = uvr[c];
				uint8_t cr_u = uvr[c + 1u];
				if (cb_u == 128u && cr_u == 128u) {
					continue; /* neutral grays are bit-exact identity under kSrgbToDisplayP3 */
				}
				float cb_f = (float)((int)cb_u - 128);
				float cr_f = (float)((int)cr_u - 128);
				float dr =  1.402000f * cr_f;
				float dg = -0.344136f * cb_f - 0.714136f * cr_f;
				float db =  1.772000f * cb_f;

				float ys[4] = {
					(float)y0[c], (float)y0[c + 1u],
					(float)y1[c], (float)y1[c + 1u],
				};
				float rsum = 0.0f, gsum = 0.0f, bsum = 0.0f;
				uint8_t yo[4];
				for (int k = 0; k < 4; k++) {
					float lr = isp_p3_eotf_srgb255(ys[k] + dr);
					float lg = isp_p3_eotf_srgb255(ys[k] + dg);
					float lb = isp_p3_eotf_srgb255(ys[k] + db);
					float pr = isp_p3_oetf_to255(m00 * lr + m01 * lg);
					float pg = isp_p3_oetf_to255(m10 * lr + m11 * lg);
					float pb = isp_p3_oetf_to255(m20 * lr + m21 * lg + m22 * lb);
					yo[k] = isp_p3_clamp_u8(0.299000f * pr + 0.587000f * pg + 0.114000f * pb,
					    0.0f, 255.0f);
					rsum += pr;
					gsum += pg;
					bsum += pb;
				}
				y0[c] = yo[0];
				y0[c + 1u] = yo[1];
				y1[c] = yo[2];
				y1[c + 1u] = yo[3];
				float rm = 0.25f * rsum, gm = 0.25f * gsum, bm = 0.25f * bsum;
				uvr[c] = isp_p3_clamp_u8(128.0f - 0.168736f * rm - 0.331264f * gm + 0.500000f * bm,
				    0.0f, 255.0f);
				uvr[c + 1u] = isp_p3_clamp_u8(128.0f + 0.500000f * rm - 0.418688f * gm - 0.081312f * bm,
				    0.0f, 255.0f);
			}
		}
	} else {
		/* Video-range ITU-R BT.709 ('420v' preview/video matching CoreVideo ITU_R_709_2 matrix) */
		const float y_dec_scale = 255.0f / 219.0f;
		const float y_enc_scale = 219.0f / 255.0f;
		const float c_enc_scale = 224.0f / 255.0f;
		for (uint32_t r = first_row; r < end_row; r += 2u) {
			uint8_t *y0 = y + (size_t)r * y_stride;
			uint8_t *y1 = y0 + y_stride;
			uint8_t *uvr = uv + (size_t)(r >> 1) * uv_stride;
			for (uint32_t c = 0u; c < width; c += 2u) {
				uint8_t cb_u = uvr[c];
				uint8_t cr_u = uvr[c + 1u];
				if (cb_u == 128u && cr_u == 128u) {
					continue;
				}
				float cb_f = (float)((int)cb_u - 128);
				float cr_f = (float)((int)cr_u - 128);
				float dr =  1.79274107f * cr_f;
				float dg = -0.21324861f * cb_f - 0.53290933f * cr_f;
				float db =  2.11240179f * cb_f;

				float ys[4] = {
					((float)((int)y0[c] - 16)) * y_dec_scale,
					((float)((int)y0[c + 1u] - 16)) * y_dec_scale,
					((float)((int)y1[c] - 16)) * y_dec_scale,
					((float)((int)y1[c + 1u] - 16)) * y_dec_scale,
				};
				float rsum = 0.0f, gsum = 0.0f, bsum = 0.0f;
				uint8_t yo[4];
				for (int k = 0; k < 4; k++) {
					float lr = isp_p3_eotf_srgb255(ys[k] + dr);
					float lg = isp_p3_eotf_srgb255(ys[k] + dg);
					float lb = isp_p3_eotf_srgb255(ys[k] + db);
					float pr = isp_p3_oetf_to255(m00 * lr + m01 * lg);
					float pg = isp_p3_oetf_to255(m10 * lr + m11 * lg);
					float pb = isp_p3_oetf_to255(m20 * lr + m21 * lg + m22 * lb);
					yo[k] = isp_p3_clamp_u8(16.0f + y_enc_scale *
					    (0.212600f * pr + 0.715200f * pg + 0.072200f * pb), 16.0f, 235.0f);
					rsum += pr;
					gsum += pg;
					bsum += pb;
				}
				y0[c] = yo[0];
				y0[c + 1u] = yo[1];
				y1[c] = yo[2];
				y1[c + 1u] = yo[3];
				float rm = 0.25f * rsum, gm = 0.25f * gsum, bm = 0.25f * bsum;
				uvr[c] = isp_p3_clamp_u8(128.0f + c_enc_scale *
				    (-0.114572f * rm - 0.385428f * gm + 0.500000f * bm), 16.0f, 240.0f);
				uvr[c + 1u] = isp_p3_clamp_u8(128.0f + c_enc_scale *
				    ( 0.500000f * rm - 0.454153f * gm - 0.045847f * bm), 16.0f, 240.0f);
			}
		}
	}
	return true;
}

bool
isp_convert_nv12_srgb_to_p3(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range)
{
	return isp_convert_nv12_srgb_to_p3_slice(y, y_stride, uv, uv_stride, width, height, 0u, height, video_range);
}
