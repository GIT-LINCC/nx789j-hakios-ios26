// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Malvar-He-Cutler (MHC) 5x5 gradient-corrected edge-aware Bayer demosaic.
 * Uses a 5-row sliding window l[0..4] (y-2 .. y+2) for interior pixels and
 * clamped 3x3 border_rgb (l[1..3]) for the 2-pixel image perimeter.
 */

/* Clamping repeats some sites at the four borders, changing their weights. */
static void
border_rgb(const int *const l[3], int x, int y, int w, int height, const int colour[4], float v[3])
{
	float sum[3] = { 0, 0, 0 };
	int n[3] = { 0, 0, 0 };

	/* each colour: its own value where the site has it, else the mean of its sites in the clamped 3x3 window */
	for (int dy = -1; dy <= 1; dy++) {
		const int *line = l[dy + 1];
		int yy = (int)y + dy;

		yy = yy < 0 ? 0 : yy >= height ? height - 1 : yy;
		for (int dx = -1; dx <= 1; dx++) {
			int xx = x + dx < 0 ? 0 : x + dx >= w ? w - 1 : x + dx;
			int c = colour[(yy & 1) * 2 + (xx & 1)];

			if (dx == 0 && dy == 0) {
				sum[c] = (float)line[xx] * 64;          /* (its own value wins over the neighbours') */
				n[c] = 64;
			} else if (n[c] < 64) {
				sum[c] += (float)line[xx];
				n[c]++;
			}
		}
	}
	for (int c = 0; c < 3; c++) {
		v[c] = n[c] ? sum[c] / n[c] : 0;
	}
}

/*
 * Malvar-He-Cutler 5x5 demosaic for one sensor row y (l[0..4] = rows y-2..y+2),
 * with row-preinterpolated 17x13 LSC gains, CCM+WB+AE pipe, and sRGB gamma LUT.
 */
static void
full_line(const struct isp *isp, const struct redwood_camera_frame *f, const int *const l[5], uint32_t y, const int colour[4],
    const struct pipe *p, uint8_t *rgb)
{
	int w = (int)f->width;
	int h = (int)f->height;
	float row_lsc[3][LSC_W];
	float gains[3] = { 1, 1, 1 };
	const int *r0 = l[0], *r1 = l[1], *r2 = l[2], *r3 = l[3], *r4 = l[4];
	const int *const l3[3] = { r1, r2, r3 };
	const float gx_scale = w > 1 ? (float)(LSC_W - 1) / (float)(w - 1) : 0.0f;

	if (isp->lsc.on) {
		float gy = h > 1 ? (float)y / (float)(h - 1) * (LSC_H - 1) : 0.0f;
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

	for (int x = 0; x < w; x++) {
		float v[3];
		int site = (int)(y & 1) * 2 + (x & 1);
		int own = colour[site];

		if (x < 2 || x >= w - 2 || (int)y < 2 || (int)y >= h - 2) {
			border_rgb(l3, x, (int)y, w, h, colour, v);
		} else {
			int c = r2[x];

			if (own == 1) {
				int diag = r1[x - 1] + r1[x + 1] + r3[x - 1] + r3[x + 1];
				int cross_h = r2[x - 2] + r2[x + 2];
				int cross_v = r0[x] + r4[x];
				float vh = (5.0f * c + 4.0f * (r2[x - 1] + r2[x + 1]) - (float)(cross_h + diag) +
				    0.5f * (float)cross_v) * 0.125f;
				float vv = (5.0f * c + 4.0f * (r1[x] + r3[x]) - (float)(cross_v + diag) +
				    0.5f * (float)cross_h) * 0.125f;

				v[1] = (float)c;
				v[colour[site ^ 1]] = vh > 0.0f ? vh : 0.0f;
				v[colour[site ^ 2]] = vv > 0.0f ? vv : 0.0f;
			} else {
				int cross = r2[x - 2] + r2[x + 2] + r0[x] + r4[x];
				int adj = r2[x - 1] + r2[x + 1] + r1[x] + r3[x];
				int diag = r1[x - 1] + r1[x + 1] + r3[x - 1] + r3[x + 1];
				float g = (4.0f * c + 2.0f * adj - (float)cross) * 0.125f;
				float opp = (6.0f * c + 2.0f * diag - 1.5f * (float)cross) * 0.125f;

				v[own] = (float)c;
				v[1] = g > 0.0f ? g : 0.0f;
				v[2 - own] = opp > 0.0f ? opp : 0.0f;
			}
		}
		if (isp->lsc.on) {
			float gx = (float)x * gx_scale;
			int lx = (int)gx;
			if (lx > LSC_W - 2) {
				lx = LSC_W - 2;
			}
			float fx = gx - (float)lx;
			for (int c = 0; c < 3; c++) {
				gains[c] = row_lsc[c][lx] + (row_lsc[c][lx + 1] - row_lsc[c][lx]) * fx;
			}
		}
		pixel(isp, p, v[0] * gains[0], v[1] * gains[1], v[2] * gains[2], rgb + 3 * x);
	}
}
