/*
 * Non-blocking / fault-tolerant arm64e client for cam3ad (stock Qualcomm 3A + PDLib daemon).
 * Pure math helpers (cam3ad_extract_awbbg_raw10, cam3ad_quantize_exposure) are host-tested
 * under ASan+UBSan without Darwin dependencies.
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
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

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

/*
 * Single-pass MIPI RAW10 -> Spectra 880 64x48 14-bit AWBBG + 1024-bin uniform BhistY extractor.
 * Hardware AWBBG runs post-black-level subtraction (bl=64) in 14-bit (10-bit << 4)
 * and excludes saturated Bayer quads (any channel >= 1018) into sat_cnt.
 * Hardware IFE BHIST bins EVERY sampled quad (including >= 1018 saturated pixels!) using Stock
 * Titan 980 YStatsWeights = (0.3125, 0.5625, 0.1250) = (5R + 9G + 2B + 8) >> 4 on black-level-
 * normalized [0..1023] so AECXCore ShortSatPrevHighPCTLLuma/LongDarkPrevLowPCTLLuma drive ADRC.
 */
void
cam3ad_extract_awbbg_bhist_raw10(const uint8_t *raw, uint32_t width, uint32_t height, uint32_t stride,
    uint32_t bayer, uint32_t black, cam3ad_bg_cell_t out_grid[CAM3AD_BG_CELLS], uint32_t *out_bhist_y)
{
	if (out_grid != NULL) {
		memset(out_grid, 0, sizeof(cam3ad_bg_cell_t) * CAM3AD_BG_CELLS);
	}
	if (out_bhist_y != NULL) {
		memset(out_bhist_y, 0, sizeof(uint32_t) * CAM3AD_BHIST_BINS);
	}
	if (raw == NULL || (out_grid == NULL && out_bhist_y == NULL) ||
	    width < 128u || height < 96u || stride < (width * 5u) / 4u) {
		return;
	}

	uint16_t norm10[1024];
	if (out_bhist_y != NULL) {
		const uint32_t bl = (black < 1023u) ? black : 1022u;
		const uint32_t denom = 1023u - bl;
		const uint32_t half = denom >> 1;
		for (uint32_t v = 0u; v < 1024u; v++) {
			uint32_t n = (v > bl) ? (((v - bl) * 1023u + half) / denom) : 0u;
			norm10[v] = (uint16_t)(n > 1023u ? 1023u : n);
		}
	}

	const uint32_t rgn_w = width / CAM3AD_BG_W;
	const uint32_t rgn_h = height / CAM3AD_BG_H;
	/* Subsample 4096x3072 at dx=8, dy=4 (128 quads/cell -> x8 scale = 1024 quads/cell, <0.5ms on Oryon) */
	const uint32_t dx = (rgn_w >= 48u) ? 8u : 4u;
	const uint32_t dy = (rgn_h >= 48u) ? 4u : 2u;
	const uint32_t scale = (dx >> 1) * (dy >> 1);
	const uint32_t sat_thr = 1018u;

	for (uint32_t cy = 0; cy < CAM3AD_BG_H; cy++) {
		uint32_t y0 = ((cy * height) / CAM3AD_BG_H) & ~1u;
		uint32_t y1 = (((cy + 1u) * height) / CAM3AD_BG_H) & ~1u;
		if (y1 > height) y1 = height & ~1u;
		if (y1 <= y0) continue;

		for (uint32_t cx = 0; cx < CAM3AD_BG_W; cx++) {
			uint32_t x0 = ((cx * width) / CAM3AD_BG_W) & ~3u;
			uint32_t x1 = (((cx + 1u) * width) / CAM3AD_BG_W) & ~3u;
			if (x1 > width) x1 = width & ~3u;
			if (x1 <= x0) continue;

			uint32_t rs = 0u, bs = 0u, grs = 0u, gbs = 0u;
			uint32_t vcnt = 0u, scnt = 0u;

			for (uint32_t y = y0; y + 1u < y1; y += dy) {
				const uint8_t *row0 = raw + (size_t)y * stride;
				const uint8_t *row1 = row0 + stride;
				for (uint32_t x = x0; x + 1u < x1; x += dx) {
					size_t boff = (size_t)(x >> 2) * 5u;
					const uint8_t *p0 = row0 + boff;
					const uint8_t *p1 = row1 + boff;
					uint8_t l0 = p0[4];
					uint8_t l1 = p1[4];
					uint32_t a00 = ((uint32_t)p0[0] << 2) | (l0 & 3u);
					uint32_t a01 = ((uint32_t)p0[1] << 2) | ((l0 >> 2) & 3u);
					uint32_t a10 = ((uint32_t)p1[0] << 2) | (l1 & 3u);
					uint32_t a11 = ((uint32_t)p1[1] << 2) | ((l1 >> 2) & 3u);

					uint32_t r10, gr10, gb10, b10;
					switch (bayer & 3u) {
					case 0u: /* RGGB */
						r10 = a00; gr10 = a01; gb10 = a10; b10 = a11;
						break;
					case 1u: /* GRBG */
						gr10 = a00; r10 = a01; b10 = a10; gb10 = a11;
						break;
					case 2u: /* GBRG */
						gb10 = a00; b10 = a01; r10 = a10; gr10 = a11;
						break;
					default: /* BGGR */
						b10 = a00; gb10 = a01; gr10 = a10; r10 = a11;
						break;
					}

					if (out_bhist_y != NULL) {
						uint32_t rn = norm10[r10 & 1023u];
						uint32_t gn = ((uint32_t)norm10[gr10 & 1023u] +
						    (uint32_t)norm10[gb10 & 1023u] + 1u) >> 1;
						uint32_t bn = norm10[b10 & 1023u];
						uint32_t y10 = (5u * rn + 9u * gn + 2u * bn + 8u) >> 4;
						if (y10 > 1023u) y10 = 1023u;
						out_bhist_y[y10] += scale;
					}

					if (out_grid != NULL) {
						if (r10 >= sat_thr || gr10 >= sat_thr || gb10 >= sat_thr || b10 >= sat_thr) {
							scnt++;
						} else {
							uint32_t r  = (r10  > black) ? ((r10  - black) << 4) : 0u;
							uint32_t gr = (gr10 > black) ? ((gr10 - black) << 4) : 0u;
							uint32_t gb = (gb10 > black) ? ((gb10 - black) << 4) : 0u;
							uint32_t b  = (b10  > black) ? ((b10  - black) << 4) : 0u;
							rs  += r;
							grs += gr;
							gbs += gb;
							bs  += b;
							vcnt++;
						}
					}
				}
			}

			if (out_grid != NULL) {
				cam3ad_bg_cell_t *dst = &out_grid[cy * CAM3AD_BG_W + cx];
				dst->r_sum  = rs  * scale;
				dst->b_sum  = bs  * scale;
				dst->gr_sum = grs * scale;
				dst->gb_sum = gbs * scale;
				uint32_t vc = vcnt * scale;
				uint32_t sc = scnt * scale;
				dst->valid_cnt = (uint16_t)(vc > 65535u ? 65535u : vc);
				dst->sat_cnt   = (uint16_t)(sc > 65535u ? 65535u : sc);
			}
		}
	}
}

void
cam3ad_extract_awbbg_raw10(const uint8_t *raw, uint32_t width, uint32_t height, uint32_t stride,
    uint32_t bayer, uint32_t black, cam3ad_bg_cell_t out_grid[CAM3AD_BG_CELLS])
{
	cam3ad_extract_awbbg_bhist_raw10(raw, width, height, stride, bayer, black, out_grid, NULL);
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
	strncpy(addr.sun_path, CAM3AD_SOCK_PATH, sizeof(addr.sun_path) - 1);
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
