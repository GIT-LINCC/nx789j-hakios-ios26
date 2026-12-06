/*
 * redwood_bio_ui_geom.h -- Pure-C11 geometry, color, and caption rules for
 * NX789J foreground biometric confirmation overlay (zero UIKit dependency).
 *
 * Shared by userland/inject_bio26.m and host ASan+UBSan unit tests.
 */
#ifndef REDWOOD_BIO_UI_GEOM_H
#define REDWOOD_BIO_UI_GEOM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define RW_BIO_UI_TAG            0x52574650L
#define RW_BIO_UI_DEFAULT_CX_PX  608.0
#define RW_BIO_UI_DEFAULT_CY_PX  2024.0
#define RW_BIO_UI_DEFAULT_R_PX   120.0

enum rw_bio_ui_state {
	RW_BIO_UI_WAITING = 0,
	RW_BIO_UI_VERIFIED = 1,
	RW_BIO_UI_DENIED = 2,
};

struct rw_bio_rect_d {
	double x;
	double y;
	double w;
	double h;
};

struct rw_bio_rgba_d {
	double r;
	double g;
	double b;
	double a;
};

struct rw_bio_overlay_layout {
	bool show_ring;
	struct rw_bio_rect_d outer_ring;
	struct rw_bio_rect_d inner_ring;
	struct rw_bio_rect_d pill;
	double outer_corner_r;
	double inner_corner_r;
	double pill_corner_r;
};

static inline double
rw_bio_clamp_d(double v, double lo, double hi)
{
	if (hi < lo) return lo;
	if (v < lo) return lo;
	if (v > hi) return hi;
	return v;
}

static inline void
rw_bio_compute_overlay_layout(double screen_w_pt, double screen_h_pt, double scale,
    double ufp_cx_px, double ufp_cy_px, double ufp_r_px, bool has_ufp_ring,
    struct rw_bio_overlay_layout *out)
{
	if (out == NULL) return;
	if (scale < 1.0 || scale > 6.0) scale = 3.0;
	if (screen_w_pt < 120.0) screen_w_pt = 405.333;
	if (screen_h_pt < 120.0) screen_h_pt = 896.0;

	out->show_ring = has_ufp_ring;
	if (!has_ufp_ring) {
		double pw = rw_bio_clamp_d(204.0, 100.0, screen_w_pt - 24.0);
		double ph = 36.0;
		double px = (screen_w_pt - pw) * 0.5;
		double py = rw_bio_clamp_d(66.0, 12.0, screen_h_pt - ph - 12.0);
		out->outer_ring.x = 0.0;
		out->outer_ring.y = 0.0;
		out->outer_ring.w = 0.0;
		out->outer_ring.h = 0.0;
		out->inner_ring = out->outer_ring;
		out->outer_corner_r = 0.0;
		out->inner_corner_r = 0.0;
		out->pill.x = px;
		out->pill.y = py;
		out->pill.w = pw;
		out->pill.h = ph;
		out->pill_corner_r = ph * 0.5;
		return;
	}

	double cx = 0.0;
	double cy = 0.0;
	double outer_r = 42.0;
	if (screen_h_pt >= screen_w_pt) {
		double r_pt = (ufp_r_px > 0.0 ? ufp_r_px : RW_BIO_UI_DEFAULT_R_PX) / scale;
		outer_r = rw_bio_clamp_d(r_pt + 2.0, 24.0, 56.0);
		cx = (ufp_cx_px > 0.0 ? ufp_cx_px : RW_BIO_UI_DEFAULT_CX_PX) / scale;
		cy = (ufp_cy_px > 0.0 ? ufp_cy_px : RW_BIO_UI_DEFAULT_CY_PX) / scale;
	} else {
		outer_r = 36.0;
		cx = screen_w_pt * 0.5;
		cy = screen_h_pt * 0.72;
	}

	double max_r = (screen_w_pt * 0.5) - 12.0;
	if (outer_r > max_r && max_r >= 16.0) outer_r = max_r;
	cx = rw_bio_clamp_d(cx, outer_r + 12.0, screen_w_pt - outer_r - 12.0);
	cy = rw_bio_clamp_d(cy, outer_r + 56.0, screen_h_pt - outer_r - 12.0);

	double inner_r = outer_r * 0.64;
	out->outer_ring.x = cx - outer_r;
	out->outer_ring.y = cy - outer_r;
	out->outer_ring.w = outer_r * 2.0;
	out->outer_ring.h = outer_r * 2.0;
	out->outer_corner_r = outer_r;

	out->inner_ring.x = cx - inner_r;
	out->inner_ring.y = cy - inner_r;
	out->inner_ring.w = inner_r * 2.0;
	out->inner_ring.h = inner_r * 2.0;
	out->inner_corner_r = inner_r;

	double pw = rw_bio_clamp_d(188.0, 100.0, screen_w_pt - 24.0);
	double ph = 30.0;
	double px = rw_bio_clamp_d(cx - pw * 0.5, 12.0, screen_w_pt - pw - 12.0);
	double py = rw_bio_clamp_d(cy - outer_r - 14.0 - ph, 12.0, screen_h_pt - ph - 12.0);
	out->pill.x = px;
	out->pill.y = py;
	out->pill.w = pw;
	out->pill.h = ph;
	out->pill_corner_r = ph * 0.5;
}

static inline struct rw_bio_rgba_d
rw_bio_state_accent_rgba(enum rw_bio_ui_state st)
{
	struct rw_bio_rgba_d c;
	if (st == RW_BIO_UI_VERIFIED) {
		c.r = 0.19; c.g = 0.82; c.b = 0.35; c.a = 0.96; /* Emerald green */
	} else if (st == RW_BIO_UI_DENIED) {
		c.r = 1.00; c.g = 0.27; c.b = 0.23; c.a = 0.96; /* Coral red */
	} else {
		c.r = 0.22; c.g = 0.85; c.b = 1.00; c.a = 0.96; /* Optical cyan */
	}
	return c;
}

static inline const char *
rw_bio_state_caption_utf8(int mode_kind, enum rw_bio_ui_state st)
{
	if (st == RW_BIO_UI_VERIFIED) {
		return "验证通过";
	}
	if (st == RW_BIO_UI_DENIED) {
		return "验证未通过";
	}
	if (mode_kind == 1) {
		return "正在识别本地人脸…";
	}
	if (mode_kind == 3) {
		return "人脸或按压屏下指纹";
	}
	return "请按压屏下指纹";
}

/*
 * Parse a raw HTTP/1.x response buffer from loopback sapd (/sign).
 * Returns true if a complete header terminator ("\r\n\r\n") and numeric 3-digit
 * status code were parsed without out-of-bounds access.
 */
static inline bool
rw_bio_parse_http_sig_resp(const uint8_t *buf, size_t len, int *status_out, size_t *body_len_out)
{
	if (status_out != NULL) *status_out = 0;
	if (body_len_out != NULL) *body_len_out = 0u;
	if (buf == NULL || len < 16u) return false;
	if (!(buf[0] == 'H' && buf[1] == 'T' && buf[2] == 'T' && buf[3] == 'P' && buf[4] == '/')) {
		return false;
	}

	size_t sp = 0u;
	while (sp < len && sp < 16u && buf[sp] != ' ') sp++;
	if (sp + 4u > len || buf[sp] != ' ') return false;
	uint8_t d0 = buf[sp + 1u], d1 = buf[sp + 2u], d2 = buf[sp + 3u];
	if (d0 < '0' || d0 > '9' || d1 < '0' || d1 > '9' || d2 < '0' || d2 > '9') return false;
	int code = (int)(d0 - '0') * 100 + (int)(d1 - '0') * 10 + (int)(d2 - '0');

	size_t hdr_end = 0u;
	bool found = false;
	for (size_t i = sp + 4u; i + 3u < len; i++) {
		if (buf[i] == '\r' && buf[i + 1u] == '\n' && buf[i + 2u] == '\r' && buf[i + 3u] == '\n') {
			hdr_end = i + 4u;
			found = true;
			break;
		}
	}
	if (!found) return false;

	if (status_out != NULL) *status_out = code;
	if (body_len_out != NULL) *body_len_out = len - hdr_end;
	return true;
}

#endif /* REDWOOD_BIO_UI_GEOM_H */
