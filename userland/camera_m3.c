// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * NX789J (SM8750 / RedMagic 10 Pro) iOS 26.6.2 Camera Phase M3 implementation:
 *   - Hybrid IMU / visual optical-flow gyro angular-rate tracker
 *   - ZSL 8-frame NV12 + metadata ring buffer & Burst capture selector
 *   - Seamless multi-lens zoom handoff controller (0.5x UW <-> 1x Main <-> 2x ISZ <-> 10x)
 *   - Standard DNG 1.4 / ProRAW encoder & structural binary validator
 *   - Gyro-guided Panorama strip capture & feather-blended NV12 stitcher
 */
#include "camera_m3.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__aarch64__) && !defined(CAM_M3_FORCE_SCALAR)
#include <arm_neon.h>
#define CAM_M3_NEON 1
#else
#define CAM_M3_NEON 0
#endif

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

static inline float
m3_clampf(float v, float lo, float hi)
{
	if (!isfinite(v)) return lo;
	return v < lo ? lo : (v > hi ? hi : v);
}

static inline int32_t
m3_clampi(int32_t v, int32_t lo, int32_t hi)
{
	return v < lo ? lo : (v > hi ? hi : v);
}

/* ============================================================================
 * 1. Hybrid Gyro / Visual Optical-Flow Angular Rate Estimator
 * ============================================================================ */

void
cam_gyro_tracker_init(struct cam_gyro_tracker *gt)
{
	if (gt == NULL) return;
	memset(gt, 0, sizeof(*gt));
}

void
cam_gyro_tracker_feed_imu(struct cam_gyro_tracker *gt, uint64_t ts_ns,
    float wx_rad_s, float wy_rad_s, float wz_rad_s)
{
	if (gt == NULL) return;
	gt->last_imu_ns = ts_ns;
	gt->latest.ts_ns = ts_ns;
	gt->latest.wx_rad_s = isfinite(wx_rad_s) ? wx_rad_s : 0.0f;
	gt->latest.wy_rad_s = isfinite(wy_rad_s) ? wy_rad_s : 0.0f;
	gt->latest.wz_rad_s = isfinite(wz_rad_s) ? wz_rad_s : 0.0f;
	gt->latest.from_imu = true;
}

static float
m3_match_1d_shift(const float *prev, const float *cur, uint32_t n, int max_shift)
{
	const int margin = max_shift + 2;
	if ((int)n <= 2 * margin + 4) {
		return 0.0f;
	}
	float sad[32];
	int range = 2 * max_shift + 1;
	if (range > 32) {
		max_shift = 15;
		range = 31;
	}
	int best_i = max_shift;
	float best_s = 1e30f;
	const int end_x = (int)n - margin;
	const int cnt = end_x - margin;
	for (int s = -max_shift; s <= max_shift; s++) {
		float acc = 0.0f;
		int x = margin;
#if CAM_M3_NEON
		float32x4_t v_acc = vdupq_n_f32(0.0f);
		for (; x + 4 <= end_x; x += 4) {
			float32x4_t vc = vld1q_f32(cur + x + s);
			float32x4_t vp = vld1q_f32(prev + x);
			v_acc = vaddq_f32(v_acc, vabdq_f32(vc, vp));
		}
		acc = vaddvq_f32(v_acc);
#endif
		for (; x < end_x; x++) {
			acc += fabsf(cur[x + s] - prev[x]);
		}
		float v = cnt > 0 ? (acc / (float)cnt) : 1e30f;
		sad[s + max_shift] = v;
		if (v < best_s) {
			best_s = v;
			best_i = s + max_shift;
		}
	}
	float shift = (float)(best_i - max_shift);
	if (best_i > 0 && best_i + 1 < range) {
		float a = sad[best_i - 1], b = sad[best_i], c = sad[best_i + 1];
		float den = a - 2.0f * b + c;
		if (den > 1e-4f) {
			float frac = 0.5f * (a - c) / den;
			shift += m3_clampf(frac, -0.5f, 0.5f);
		}
	}
	return shift;
}

static void
cam_gyro_tracker_finish_ds(struct cam_gyro_tracker *gt, uint64_t ts_ns,
    const uint8_t cur_ds[CAM_GYRO_DS_W * CAM_GYRO_DS_H], bool sampled,
    uint32_t width, uint32_t height, float hfov_deg, struct cam_gyro_sample *out)
{
	/* Prefer real hardware IMU gyro whenever a fresh sample arrived within 100 ms */
	if (gt->last_imu_ns != 0ULL && ts_ns >= gt->last_imu_ns &&
	    (ts_ns - gt->last_imu_ns) <= 100000000ULL) {
		if (sampled) {
			memcpy(gt->prev_luma, cur_ds, CAM_GYRO_DS_W * CAM_GYRO_DS_H);
			gt->has_prev_luma = true;
			gt->prev_ts_ns = ts_ns;
		}
		if (out != NULL) *out = gt->latest;
		return;
	}

	struct cam_gyro_sample est;
	memset(&est, 0, sizeof(est));
	est.ts_ns = ts_ns;
	est.from_imu = false;

	if (sampled && gt->has_prev_luma && ts_ns > gt->prev_ts_ns) {
		double dt_s = (double)(ts_ns - gt->prev_ts_ns) * 1e-9;
		if (dt_s >= 0.002 && dt_s <= 0.25) {
			float prev_px[CAM_GYRO_DS_W] = { 0 }, cur_px[CAM_GYRO_DS_W] = { 0 };
			float prev_py[CAM_GYRO_DS_H] = { 0 }, cur_py[CAM_GYRO_DS_H] = { 0 };
#if CAM_M3_NEON
			uint16_t p_col_u16[CAM_GYRO_DS_W] = { 0 };
			uint16_t c_col_u16[CAM_GYRO_DS_W] = { 0 };
			const float inv_h = 1.0f / (float)CAM_GYRO_DS_H;
			const float inv_w = 1.0f / (float)CAM_GYRO_DS_W;
			for (uint32_t r = 0u; r < CAM_GYRO_DS_H; r++) {
				const uint8_t *pr = gt->prev_luma + r * CAM_GYRO_DS_W;
				const uint8_t *cr = cur_ds + r * CAM_GYRO_DS_W;
				uint16x8_t v_prsum = vdupq_n_u16(0u);
				uint16x8_t v_crsum = vdupq_n_u16(0u);
				uint32_t c = 0u;
				for (; c + 16u <= CAM_GYRO_DS_W; c += 16u) {
					uint8x16_t vp = vld1q_u8(pr + c);
					uint8x16_t vc = vld1q_u8(cr + c);
					uint16x8_t vp_lo = vmovl_u8(vget_low_u8(vp));
					uint16x8_t vp_hi = vmovl_u8(vget_high_u8(vp));
					uint16x8_t vc_lo = vmovl_u8(vget_low_u8(vc));
					uint16x8_t vc_hi = vmovl_u8(vget_high_u8(vc));
					vst1q_u16(p_col_u16 + c + 0u, vaddq_u16(vld1q_u16(p_col_u16 + c + 0u), vp_lo));
					vst1q_u16(p_col_u16 + c + 8u, vaddq_u16(vld1q_u16(p_col_u16 + c + 8u), vp_hi));
					vst1q_u16(c_col_u16 + c + 0u, vaddq_u16(vld1q_u16(c_col_u16 + c + 0u), vc_lo));
					vst1q_u16(c_col_u16 + c + 8u, vaddq_u16(vld1q_u16(c_col_u16 + c + 8u), vc_hi));
					v_prsum = vaddq_u16(v_prsum, vaddq_u16(vp_lo, vp_hi));
					v_crsum = vaddq_u16(v_crsum, vaddq_u16(vc_lo, vc_hi));
				}
				uint32_t pr_s = vaddlvq_u16(v_prsum);
				uint32_t cr_s = vaddlvq_u16(v_crsum);
				for (; c < CAM_GYRO_DS_W; c++) {
					p_col_u16[c] = (uint16_t)(p_col_u16[c] + pr[c]);
					c_col_u16[c] = (uint16_t)(c_col_u16[c] + cr[c]);
					pr_s += pr[c];
					cr_s += cr[c];
				}
				prev_py[r] = (float)pr_s * inv_w;
				cur_py[r]  = (float)cr_s * inv_w;
			}
			for (uint32_t c = 0u; c + 4u <= CAM_GYRO_DS_W; c += 4u) {
				vst1q_f32(prev_px + c, vmulq_n_f32(vcvtq_f32_u32(vmovl_u16(vld1_u16(p_col_u16 + c))), inv_h));
				vst1q_f32(cur_px + c,  vmulq_n_f32(vcvtq_f32_u32(vmovl_u16(vld1_u16(c_col_u16 + c))), inv_h));
			}
			for (uint32_t c = (CAM_GYRO_DS_W & ~3u); c < CAM_GYRO_DS_W; c++) {
				prev_px[c] = (float)p_col_u16[c] * inv_h;
				cur_px[c]  = (float)c_col_u16[c] * inv_h;
			}
#else
			for (uint32_t r = 0u; r < CAM_GYRO_DS_H; r++) {
				for (uint32_t c = 0u; c < CAM_GYRO_DS_W; c++) {
					float pv = (float)gt->prev_luma[r * CAM_GYRO_DS_W + c];
					float cv = (float)cur_ds[r * CAM_GYRO_DS_W + c];
					prev_px[c] += pv;
					cur_px[c]  += cv;
					prev_py[r] += pv;
					cur_py[r]  += cv;
				}
			}
			for (uint32_t c = 0u; c < CAM_GYRO_DS_W; c++) {
				prev_px[c] /= (float)CAM_GYRO_DS_H;
				cur_px[c]  /= (float)CAM_GYRO_DS_H;
			}
			for (uint32_t r = 0u; r < CAM_GYRO_DS_H; r++) {
				prev_py[r] /= (float)CAM_GYRO_DS_W;
				cur_py[r]  /= (float)CAM_GYRO_DS_W;
			}
#endif
			/* Feature moving left (-dx) corresponds to camera panning right (+wy) */
			float dx_ds = m3_match_1d_shift(prev_px, cur_px, CAM_GYRO_DS_W, 10);
			float dy_ds = m3_match_1d_shift(prev_py, cur_py, CAM_GYRO_DS_H, 8);
			float hfov = m3_clampf(hfov_deg, 25.0f, 130.0f);
			float half_rad = (float)(0.5 * (double)hfov * M_PI / 180.0);
			float focal_full = (0.5f * (float)width) / tanf(half_rad);
			float dx_full = dx_ds * ((float)(width * 8u / 10u) / (float)CAM_GYRO_DS_W);
			float dy_full = dy_ds * ((float)(height * 8u / 10u) / (float)CAM_GYRO_DS_H);
			est.wy_rad_s = (float)((-(double)dx_full / (double)focal_full) / dt_s);
			est.wx_rad_s = (float)((-(double)dy_full / (double)focal_full) / dt_s);
			est.wz_rad_s = 0.0f;
		}
	}

	if (sampled) {
		memcpy(gt->prev_luma, cur_ds, CAM_GYRO_DS_W * CAM_GYRO_DS_H);
		gt->has_prev_luma = true;
		gt->prev_ts_ns = ts_ns;
	}
	gt->latest = est;
	if (out != NULL) *out = est;
}

void
cam_gyro_tracker_update_nv12(struct cam_gyro_tracker *gt, uint64_t ts_ns,
    const uint8_t *y, size_t y_stride, uint32_t width, uint32_t height,
    float hfov_deg, struct cam_gyro_sample *out)
{
	if (gt == NULL) return;
	uint8_t cur_ds[CAM_GYRO_DS_W * CAM_GYRO_DS_H];
	bool sampled = false;
	if (y != NULL && width >= CAM_GYRO_DS_W && height >= CAM_GYRO_DS_H && y_stride >= width) {
		/* Sample center 80% region to minimize lens distortion */
		uint32_t x0 = width / 10u;
		uint32_t y0 = height / 10u;
		uint32_t rw = width - 2u * x0;
		uint32_t rh = height - 2u * y0;
		for (uint32_t r = 0u; r < CAM_GYRO_DS_H; r++) {
			uint32_t sy = y0 + (uint32_t)(((uint64_t)r * rh + rh / 2u) / CAM_GYRO_DS_H);
			if (sy >= height) sy = height - 1u;
			const uint8_t *sr = y + (size_t)sy * y_stride;
			uint8_t *dr = cur_ds + (size_t)r * CAM_GYRO_DS_W;
			for (uint32_t c = 0u; c < CAM_GYRO_DS_W; c++) {
				uint32_t sx = x0 + (uint32_t)(((uint64_t)c * rw + rw / 2u) / CAM_GYRO_DS_W);
				if (sx >= width) sx = width - 1u;
				dr[c] = sr[sx];
			}
		}
		sampled = true;
	}
	cam_gyro_tracker_finish_ds(gt, ts_ns, cur_ds, sampled, width, height, hfov_deg, out);
}

void
cam_gyro_tracker_update_p010(struct cam_gyro_tracker *gt, uint64_t ts_ns,
    const uint16_t *y, size_t y_stride_bytes, uint32_t width, uint32_t height,
    float hfov_deg, struct cam_gyro_sample *out)
{
	if (gt == NULL) return;
	uint8_t cur_ds[CAM_GYRO_DS_W * CAM_GYRO_DS_H];
	bool sampled = false;
	if (y != NULL && width >= CAM_GYRO_DS_W && height >= CAM_GYRO_DS_H &&
	    (y_stride_bytes & 1u) == 0u && y_stride_bytes >= (size_t)width * 2u) {
		size_t stride_u16 = y_stride_bytes >> 1;
		uint32_t x0 = width / 10u;
		uint32_t y0 = height / 10u;
		uint32_t rw = width - 2u * x0;
		uint32_t rh = height - 2u * y0;
		for (uint32_t r = 0u; r < CAM_GYRO_DS_H; r++) {
			uint32_t sy = y0 + (uint32_t)(((uint64_t)r * rh + rh / 2u) / CAM_GYRO_DS_H);
			if (sy >= height) sy = height - 1u;
			const uint16_t *sr = y + (size_t)sy * stride_u16;
			uint8_t *dr = cur_ds + (size_t)r * CAM_GYRO_DS_W;
			for (uint32_t c = 0u; c < CAM_GYRO_DS_W; c++) {
				uint32_t sx = x0 + (uint32_t)(((uint64_t)c * rw + rw / 2u) / CAM_GYRO_DS_W);
				if (sx >= width) sx = width - 1u;
				/* P010 stores 10-bit luma in bits [15:6]; round cleanly to 8-bit [0..255] */
				uint32_t v8 = ((uint32_t)sr[sx] + 128u) >> 8;
				dr[c] = (uint8_t)(v8 > 255u ? 255u : v8);
			}
		}
		sampled = true;
	}
	cam_gyro_tracker_finish_ds(gt, ts_ns, cur_ds, sampled, width, height, hfov_deg, out);
}

float
cam_gyro_magnitude(const struct cam_gyro_sample *s)
{
	if (s == NULL) return 0.0f;
	float m = sqrtf(s->wx_rad_s * s->wx_rad_s +
	                s->wy_rad_s * s->wy_rad_s +
	                s->wz_rad_s * s->wz_rad_s);
	return isfinite(m) ? m : 0.0f;
}

/* ============================================================================
 * 2. ZSL (Zero-Shutter-Lag) 8-Frame NV12 Ring Buffer & Burst Capture
 * ============================================================================ */

static size_t
cam_zsl_ring_eff_budget(const struct cam_zsl_ring *ring)
{
	if (ring == NULL || ring->max_ring_bytes == 0u) {
		return (size_t)CAM_ZSL_DEFAULT_RING_BUDGET;
	}
	return ring->max_ring_bytes;
}

static size_t
cam_zsl_ring_other_resident(const struct cam_zsl_ring *ring, uint32_t exclude_idx)
{
	size_t total = 0u;
	for (uint32_t i = 0u; i < CAM_ZSL_RING_CAP; i++) {
		if (i == exclude_idx) continue;
		total += ring->slots[i].y_cap + ring->slots[i].uv_cap;
	}
	return total;
}

static uint32_t
cam_zsl_ring_recount_valid(const struct cam_zsl_ring *ring)
{
	uint32_t cnt = 0u;
	for (uint32_t i = 0u; i < CAM_ZSL_RING_CAP; i++) {
		if (ring->slots[i].valid) cnt++;
	}
	return cnt;
}

static void
cam_zsl_slot_release_bufs(struct cam_zsl_slot *sl, bool invalidate)
{
	free(sl->y);
	free(sl->uv);
	sl->y = NULL;
	sl->uv = NULL;
	sl->y_cap = 0u;
	sl->uv_cap = 0u;
	if (invalidate) {
		sl->valid = false;
		memset(&sl->meta, 0, sizeof(sl->meta));
	}
}

static void
cam_zsl_ring_evict_to_fit(struct cam_zsl_ring *ring, uint32_t exclude_idx, size_t needed_self_bytes)
{
	if (ring == NULL) return;
	size_t budget = cam_zsl_ring_eff_budget(ring);
	while (cam_zsl_ring_other_resident(ring, exclude_idx) + needed_self_bytes > budget) {
		/* Pass 1: reclaim already-invalid slots holding stale buffers before evicting valid frames */
		int victim = -1;
		for (uint32_t i = 0u; i < CAM_ZSL_RING_CAP; i++) {
			if (i == exclude_idx) continue;
			if (!ring->slots[i].valid &&
			    (ring->slots[i].y_cap > 0u || ring->slots[i].uv_cap > 0u)) {
				victim = (int)i;
				break;
			}
		}
		if (victim >= 0) {
			cam_zsl_slot_release_bufs(&ring->slots[victim], true);
			continue;
		}
		/* Pass 2: evict oldest valid slot (lowest sequence, oldest ring age as tiebreaker) */
		uint64_t best_seq = UINT64_MAX;
		uint32_t best_age = CAM_ZSL_RING_CAP;
		for (uint32_t i = 0u; i < CAM_ZSL_RING_CAP; i++) {
			if (i == exclude_idx) continue;
			const struct cam_zsl_slot *s = &ring->slots[i];
			if (!s->valid || (s->y_cap == 0u && s->uv_cap == 0u)) continue;
			uint32_t age = (i + CAM_ZSL_RING_CAP - (ring->head % CAM_ZSL_RING_CAP)) % CAM_ZSL_RING_CAP;
			if (victim < 0 || s->meta.sequence < best_seq ||
			    (s->meta.sequence == best_seq && age < best_age)) {
				victim = (int)i;
				best_seq = s->meta.sequence;
				best_age = age;
			}
		}
		if (victim < 0) {
			break;
		}
		cam_zsl_slot_release_bufs(&ring->slots[victim], true);
		ring->budget_evictions++;
	}
	ring->count = cam_zsl_ring_recount_valid(ring);
}

void
cam_zsl_ring_init(struct cam_zsl_ring *ring)
{
	if (ring == NULL) return;
	memset(ring, 0, sizeof(*ring));
	ring->max_ring_bytes = (size_t)CAM_ZSL_DEFAULT_RING_BUDGET;
}

void
cam_zsl_ring_set_budget(struct cam_zsl_ring *ring, size_t max_bytes)
{
	if (ring == NULL) return;
	ring->max_ring_bytes = (max_bytes > 0u) ? max_bytes : (size_t)CAM_ZSL_DEFAULT_RING_BUDGET;
	cam_zsl_ring_evict_to_fit(ring, CAM_ZSL_RING_CAP, 0u);
}

void
cam_zsl_ring_reset(struct cam_zsl_ring *ring)
{
	if (ring == NULL) return;
	for (uint32_t i = 0u; i < CAM_ZSL_RING_CAP; i++) {
		ring->slots[i].valid = false;
		memset(&ring->slots[i].meta, 0, sizeof(ring->slots[i].meta));
	}
	ring->head = 0u;
	ring->count = 0u;
}

void
cam_zsl_ring_destroy(struct cam_zsl_ring *ring)
{
	if (ring == NULL) return;
	for (uint32_t i = 0u; i < CAM_ZSL_RING_CAP; i++) {
		free(ring->slots[i].y);
		free(ring->slots[i].uv);
		ring->slots[i].y = NULL;
		ring->slots[i].uv = NULL;
		ring->slots[i].y_cap = 0u;
		ring->slots[i].uv_cap = 0u;
		ring->slots[i].valid = false;
	}
	ring->head = 0u;
	ring->count = 0u;
}

uint32_t
cam_zsl_ring_trim_for_sensor(struct cam_zsl_ring *ring, uint32_t active_sensor,
    bool release_buffers)
{
	if (ring == NULL) {
		return 0u;
	}
	uint32_t invalidated = 0u;
	uint32_t remaining = 0u;
	for (uint32_t i = 0u; i < CAM_ZSL_RING_CAP; i++) {
		struct cam_zsl_slot *sl = &ring->slots[i];
		if (sl->valid) {
			if (sl->meta.sensor != active_sensor) {
				sl->valid = false;
				memset(&sl->meta, 0, sizeof(sl->meta));
				invalidated++;
			} else {
				remaining++;
			}
		}
		if (release_buffers && !sl->valid) {
			free(sl->y);
			free(sl->uv);
			sl->y = NULL;
			sl->uv = NULL;
			sl->y_cap = 0u;
			sl->uv_cap = 0u;
		}
	}
	ring->count = remaining;
	return invalidated;
}

size_t
cam_zsl_ring_resident_bytes(const struct cam_zsl_ring *ring)
{
	if (ring == NULL) {
		return 0u;
	}
	size_t total = 0u;
	for (uint32_t i = 0u; i < CAM_ZSL_RING_CAP; i++) {
		total += ring->slots[i].y_cap + ring->slots[i].uv_cap;
	}
	return total;
}

bool
cam_zsl_ring_push(struct cam_zsl_ring *ring, const struct cam_zsl_meta *meta,
    const uint8_t *y, size_t y_stride, const uint8_t *uv, size_t uv_stride)
{
	if (ring == NULL || meta == NULL || y == NULL || uv == NULL) {
		return false;
	}
	if (meta->width < 2u || meta->height < 2u || meta->width > 8192u || meta->height > 6144u ||
	    (meta->width & 1u) != 0u || (meta->height & 1u) != 0u ||
	    y_stride < meta->width || uv_stride < meta->width) {
		return false;
	}
	uint64_t y_need64 = (uint64_t)meta->width * (uint64_t)meta->height;
	uint64_t uv_need64 = (uint64_t)meta->width * (uint64_t)(meta->height / 2u);
	if (y_need64 + uv_need64 > CAM_ZSL_MAX_SLOT_BYTES) {
		return false;
	}
	size_t y_need = (size_t)y_need64;
	size_t uv_need = (size_t)uv_need64;
	size_t slot_need = y_need + uv_need;
	size_t budget = cam_zsl_ring_eff_budget(ring);
	if (slot_need > budget) {
		return false;
	}
	uint32_t slot_idx = ring->head % CAM_ZSL_RING_CAP;
	cam_zsl_ring_evict_to_fit(ring, slot_idx, slot_need);
	struct cam_zsl_slot *sl = &ring->slots[slot_idx];
	size_t other_res = cam_zsl_ring_other_resident(ring, slot_idx);
	bool strict_shrink = (other_res + sl->y_cap + sl->uv_cap > budget);

	if (sl->y_cap < y_need) {
		/* Wave 17: Release old dead buffer BEFORE allocating a larger frame to avoid
		 * 2x transient realloc() RSS spike & dead-pixel memcpy under iOS Jetsam bursts. */
		free(sl->y);
		sl->y = NULL;
		sl->y_cap = 0u;
		sl->valid = false;
		uint8_t *ny = (uint8_t *)malloc(y_need);
		if (ny == NULL) {
			cam_zsl_slot_release_bufs(sl, true);
			ring->count = cam_zsl_ring_recount_valid(ring);
			return false;
		}
		sl->y = ny;
		sl->y_cap = y_need;
	} else if ((sl->y_cap > CAM_ZSL_SHRINK_THRESHOLD && y_need * 2u <= sl->y_cap) ||
	    (strict_shrink && sl->y_cap > y_need)) {
		uint8_t *ny = (uint8_t *)realloc(sl->y, y_need);
		if (ny != NULL) {
			sl->y = ny;
			sl->y_cap = y_need;
		}
	}
	if (sl->uv_cap < uv_need) {
		free(sl->uv);
		sl->uv = NULL;
		sl->uv_cap = 0u;
		sl->valid = false;
		uint8_t *nuv = (uint8_t *)malloc(uv_need);
		if (nuv == NULL) {
			/* Atomic rollback on UV OOM: never leave valid=true with stale meta & mismatched Y/UV */
			cam_zsl_slot_release_bufs(sl, true);
			ring->count = cam_zsl_ring_recount_valid(ring);
			return false;
		}
		sl->uv = nuv;
		sl->uv_cap = uv_need;
	} else if ((sl->uv_cap > (CAM_ZSL_SHRINK_THRESHOLD >> 1) && uv_need * 2u <= sl->uv_cap) ||
	    (strict_shrink && sl->uv_cap > uv_need)) {
		uint8_t *nuv = (uint8_t *)realloc(sl->uv, uv_need);
		if (nuv != NULL) {
			sl->uv = nuv;
			sl->uv_cap = uv_need;
		}
	}

	if (y_stride == meta->width) {
		memcpy(sl->y, y, y_need);
	} else {
		for (uint32_t r = 0u; r < meta->height; r++) {
			memcpy(sl->y + (size_t)r * meta->width, y + (size_t)r * y_stride, meta->width);
		}
	}
	if (uv_stride == meta->width) {
		memcpy(sl->uv, uv, uv_need);
	} else {
		for (uint32_t r = 0u; r < meta->height / 2u; r++) {
			memcpy(sl->uv + (size_t)r * meta->width, uv + (size_t)r * uv_stride, meta->width);
		}
	}
	sl->meta = *meta;
	sl->valid = true;

	ring->head = (slot_idx + 1u) % CAM_ZSL_RING_CAP;
	ring->count = cam_zsl_ring_recount_valid(ring);
	ring->total_pushed++;
	return true;
}

float
cam_zsl_score_slot(const struct cam_zsl_meta *m, uint64_t shutter_ts_ns, float max_sharpness)
{
	if (m == NULL) return -1e9f;
	float sharp_norm = 0.0f;
	if (isfinite(m->af_sharpness) && m->af_sharpness > 0.0f) {
		if (isfinite(max_sharpness) && max_sharpness > 1e-5f) {
			sharp_norm = m3_clampf(m->af_sharpness / max_sharpness, 0.0f, 1.0f);
		} else {
			sharp_norm = 1.0f;
		}
	}
	float score = 60.0f * sharp_norm;
	score += m->af_settled ? 20.0f : -15.0f;
	score += m->ae_settled ? 10.0f : -5.0f;

	/* Strongly penalize angular hand-shake (> ~20 deg/s = 0.35 rad/s) */
	float gyro = (isfinite(m->gyro_mag_rad_s) && m->gyro_mag_rad_s > 0.0f) ? m->gyro_mag_rad_s : 0.0f;
	float shake_norm = m3_clampf(gyro / 0.35f, 0.0f, 2.0f);
	score -= 45.0f * shake_norm;

	/* Gentle recency preference breaks ties toward the shutter moment */
	if (shutter_ts_ns > m->pts_ns) {
		float age_s = (float)((double)(shutter_ts_ns - m->pts_ns) * 1e-9);
		score -= 6.0f * m3_clampf(age_s, 0.0f, 2.0f);
	}
	return score;
}

int
cam_zsl_ring_pick_best(struct cam_zsl_ring *ring, uint64_t shutter_ts_ns,
    uint64_t max_age_ns, float *score_out)
{
	if (ring == NULL || ring->count == 0u) {
		return -1;
	}
	if (max_age_ns == 0ULL) {
		max_age_ns = CAM_ZSL_DEFAULT_MAX_AGE_NS;
	}

	bool eligible[CAM_ZSL_RING_CAP] = { false };
	uint32_t n_elig = 0u;
	float max_sharp = 0.0f;
	for (uint32_t i = 0u; i < CAM_ZSL_RING_CAP; i++) {
		if (!ring->slots[i].valid) continue;
		const struct cam_zsl_meta *m = &ring->slots[i].meta;
		bool fresh = (shutter_ts_ns == 0ULL || m->pts_ns >= shutter_ts_ns ||
		    (shutter_ts_ns - m->pts_ns) <= max_age_ns);
		if (fresh) {
			eligible[i] = true;
			n_elig++;
			if (isfinite(m->af_sharpness) && m->af_sharpness > max_sharp) {
				max_sharp = m->af_sharpness;
			}
		}
	}
	if (n_elig == 0u) {
		/* Fallback: consider all valid slots if shutter arrived after a stall */
		for (uint32_t i = 0u; i < CAM_ZSL_RING_CAP; i++) {
			if (!ring->slots[i].valid) continue;
			eligible[i] = true;
			n_elig++;
			if (isfinite(ring->slots[i].meta.af_sharpness) &&
			    ring->slots[i].meta.af_sharpness > max_sharp) {
				max_sharp = ring->slots[i].meta.af_sharpness;
			}
		}
	}
	if (n_elig == 0u) {
		return -1;
	}

	int best_idx = -1;
	float best_score = -1e30f;
	uint64_t best_seq = 0ULL;
	for (uint32_t i = 0u; i < CAM_ZSL_RING_CAP; i++) {
		if (!eligible[i]) continue;
		float sc = cam_zsl_score_slot(&ring->slots[i].meta, shutter_ts_ns, max_sharp);
		uint64_t seq = ring->slots[i].meta.sequence;
		if (best_idx < 0 || sc > best_score + 1e-4f ||
		    (fabsf(sc - best_score) <= 1e-4f && seq > best_seq)) {
			best_idx = (int)i;
			best_score = sc;
			best_seq = seq;
		}
	}
	if (best_idx >= 0) {
		ring->picks_zsl++;
		if (score_out != NULL) *score_out = best_score;
	}
	return best_idx;
}

uint32_t
cam_zsl_ring_extract_burst(struct cam_zsl_ring *ring, uint64_t shutter_ts_ns,
    uint32_t max_out, bool sort_by_score, bool deduplicate,
    int out_indices[CAM_ZSL_RING_CAP], float out_scores[CAM_ZSL_RING_CAP])
{
	if (ring == NULL || out_indices == NULL || max_out == 0u || ring->count == 0u) {
		return 0u;
	}
	if (max_out > CAM_ZSL_RING_CAP) {
		max_out = CAM_ZSL_RING_CAP;
	}

	float max_sharp = 0.0f;
	for (uint32_t i = 0u; i < CAM_ZSL_RING_CAP; i++) {
		if (!ring->slots[i].valid) continue;
		if (deduplicate && ring->slots[i].meta.sequence <= ring->last_burst_seq) continue;
		if (isfinite(ring->slots[i].meta.af_sharpness) &&
		    ring->slots[i].meta.af_sharpness > max_sharp) {
			max_sharp = ring->slots[i].meta.af_sharpness;
		}
	}

	struct {
		int      idx;
		uint64_t seq;
		float    score;
	} cand[CAM_ZSL_RING_CAP];
	uint32_t n = 0u;
	for (uint32_t i = 0u; i < CAM_ZSL_RING_CAP; i++) {
		if (!ring->slots[i].valid) continue;
		if (deduplicate && ring->slots[i].meta.sequence <= ring->last_burst_seq) continue;
		cand[n].idx = (int)i;
		cand[n].seq = ring->slots[i].meta.sequence;
		cand[n].score = cam_zsl_score_slot(&ring->slots[i].meta, shutter_ts_ns, max_sharp);
		n++;
	}
	if (n == 0u) {
		return 0u;
	}

	/* Sort either by descending quality score or ascending chronological sequence */
	for (uint32_t a = 0u; a < n; a++) {
		for (uint32_t b = a + 1u; b < n; b++) {
			bool swap = false;
			if (sort_by_score) {
				if (cand[b].score > cand[a].score + 1e-4f ||
				    (fabsf(cand[b].score - cand[a].score) <= 1e-4f && cand[b].seq > cand[a].seq)) {
					swap = true;
				}
			} else {
				if (cand[b].seq < cand[a].seq) {
					swap = true;
				}
			}
			if (swap) {
				__typeof__(cand[0]) tmp = cand[a];
				cand[a] = cand[b];
				cand[b] = tmp;
			}
		}
	}

	uint32_t take = n < max_out ? n : max_out;
	/* When chronological and n > max_out, take the newest `take` frames */
	uint32_t start = (!sort_by_score && n > take) ? (n - take) : 0u;
	uint64_t max_seq = ring->last_burst_seq;
	for (uint32_t i = 0u; i < take; i++) {
		out_indices[i] = cand[start + i].idx;
		if (out_scores != NULL) {
			out_scores[i] = cand[start + i].score;
		}
		if (cand[start + i].seq > max_seq) {
			max_seq = cand[start + i].seq;
		}
	}
	if (deduplicate) {
		ring->last_burst_seq = max_seq;
	}
	ring->bursts_exported++;
	return take;
}

/* ============================================================================
 * 3. Seamless Multi-Lens Zoom Controller (0.5x UW <-> 1x Main <-> 2x ISZ <-> 10x)
 * ============================================================================ */

void
cam_zoom_ctrl_init(struct cam_zoom_ctrl *zc, uint32_t initial_sensor)
{
	if (zc == NULL) return;
	memset(zc, 0, sizeof(*zc));
	zc->active_sensor = (initial_sensor == 3u) ? 3u : 1u;
	zc->start_ev_scale = 1.0f;
	zc->start_wb[0] = 1.0f;
	zc->start_wb[1] = 1.0f;
	zc->start_wb[2] = 1.0f;
	zc->start_drc = 1.0f;
}

void
cam_zoom_ctrl_set_sensor_otp(struct cam_zoom_ctrl *zc, uint32_t sensor,
    const struct cam_sensor_otp_cal *otp)
{
	if (zc == NULL || sensor > 3u) return;
	if (otp == NULL) {
		memset(&zc->sensor_otp[sensor], 0, sizeof(zc->sensor_otp[sensor]));
	} else {
		zc->sensor_otp[sensor] = *otp;
	}
}

/* ============================================================================
 * 3b. 4-Sensor Stock Chromatix refPtV1 Spectral Calibration & Cross-Sensor Handoff
 * ============================================================================ */

struct cam_sensor_ref_pt {
	float cct;
	float rg;
	float bg;
};

/*
 * Verbatim Planckian anchors (A 2856K, TL84/4150K, D50 5000K, D65 6500K) extracted from
 * NX789J Stock Chromatix V5.0.7.3 refPtV1 binaries:
 *   - com.zte.tuned.zte_ov02f10_aston.bin (sensor 0 Rear Macro)
 *   - com.zte.tuned.zte_ov50e40_aston.bin (sensor 1 Rear Wide 1x / 2x ISZ)
 *   - com.zte.tuned.zte_ov16a1q_aston.bin (sensor 2 Front UDC)
 *   - com.zte.tuned.zte_ov50d40_aston.bin (sensor 3 Rear Ultra-Wide 0.5x)
 */
static const struct cam_sensor_ref_pt k_stock_ref_pts[4][4] = {
	{ /* sensor 0: OV02F10 Rear Macro */
		{ 2856.0f, 1.040750f, 0.461620f },
		{ 4150.0f, 0.716914f, 0.638868f },
		{ 5000.0f, 0.613004f, 0.743699f },
		{ 6500.0f, 0.593302f, 0.788048f },
	},
	{ /* sensor 1: OV50E40 Rear Wide */
		{ 2856.0f, 0.676044f, 0.322111f },
		{ 4150.0f, 0.422943f, 0.515462f },
		{ 5000.0f, 0.344022f, 0.586789f },
		{ 6500.0f, 0.333278f, 0.629903f },
	},
	{ /* sensor 2: OV16A1Q Front UDC (through OLED display stack) */
		{ 2856.0f, 1.165801f, 0.280482f },
		{ 4150.0f, 0.787832f, 0.339449f },
		{ 5000.0f, 0.660929f, 0.375669f },
		{ 6500.0f, 0.626846f, 0.379157f },
	},
	{ /* sensor 3: OV50D40 Rear Ultra-Wide */
		{ 2856.0f, 0.856383f, 0.471533f },
		{ 4150.0f, 0.612474f, 0.638968f },
		{ 5000.0f, 0.524047f, 0.708586f },
		{ 6500.0f, 0.465000f, 0.763600f },
	},
};

bool
cam_sensor_golden_ref_at_cct(uint32_t sensor, float cct, float *out_rg, float *out_bg)
{
	if (sensor > 3u || out_rg == NULL || out_bg == NULL) {
		return false;
	}
	const struct cam_sensor_ref_pt *pts = k_stock_ref_pts[sensor];
	float c = isfinite(cct) ? cct : 5000.0f;
	/* Bounded log-Planckian extrapolation for warm indoor [2000K..2856K) and open shade
	 * (6500K..9000K]; bit-exact piecewise log interpolation inside [2856K..6500K]. */
	if (c < pts[0].cct) {
		float cc = m3_clampf(c, 2000.0f, pts[0].cct);
		float lc0 = logf(pts[0].cct);
		float lc1 = logf(pts[1].cct);
		float u = (lc1 > lc0 + 1e-6f) ? ((logf(cc) - lc0) / (lc1 - lc0)) : 0.0f; /* u <= 0 */
		float rg = expf(logf(pts[0].rg) + (logf(pts[1].rg) - logf(pts[0].rg)) * u);
		float bg = expf(logf(pts[0].bg) + (logf(pts[1].bg) - logf(pts[0].bg)) * u);
		*out_rg = m3_clampf(rg, 0.12f, 2.50f);
		*out_bg = m3_clampf(bg, 0.12f, 2.50f);
		return true;
	}
	if (c == pts[0].cct) {
		*out_rg = pts[0].rg;
		*out_bg = pts[0].bg;
		return true;
	}
	if (c > pts[3].cct) {
		float cc = m3_clampf(c, pts[3].cct, 9000.0f);
		float lc2 = logf(pts[2].cct);
		float lc3 = logf(pts[3].cct);
		float u = (lc3 > lc2 + 1e-6f) ? ((logf(cc) - lc3) / (lc3 - lc2)) : 0.0f; /* u >= 0 */
		float rg = expf(logf(pts[3].rg) + (logf(pts[3].rg) - logf(pts[2].rg)) * u);
		float bg = expf(logf(pts[3].bg) + (logf(pts[3].bg) - logf(pts[2].bg)) * u);
		*out_rg = m3_clampf(rg, 0.12f, 2.50f);
		*out_bg = m3_clampf(bg, 0.12f, 2.50f);
		return true;
	}
	if (c == pts[3].cct) {
		*out_rg = pts[3].rg;
		*out_bg = pts[3].bg;
		return true;
	}
	for (uint32_t i = 0u; i < 3u; i++) {
		if (c <= pts[i + 1u].cct) {
			float lc0 = logf(pts[i].cct);
			float lc1 = logf(pts[i + 1u].cct);
			float u = (lc1 > lc0 + 1e-6f) ? ((logf(c) - lc0) / (lc1 - lc0)) : 0.0f;
			u = m3_clampf(u, 0.0f, 1.0f);
			*out_rg = expf(logf(pts[i].rg) * (1.0f - u) + logf(pts[i + 1u].rg) * u);
			*out_bg = expf(logf(pts[i].bg) * (1.0f - u) + logf(pts[i + 1u].bg) * u);
			return true;
		}
	}
	*out_rg = pts[2].rg;
	*out_bg = pts[2].bg;
	return true;
}

float
cam_sensor_estimate_cct_from_wb(uint32_t sensor, const float wb[3])
{
	if (sensor > 3u || wb == NULL || !isfinite(wb[0]) || !isfinite(wb[2]) ||
	    wb[0] <= 0.1f || wb[2] <= 0.1f) {
		return 5000.0f;
	}
	/* White-patch sensor chromaticity ratio: bg/rg = (1/wb_b)/(1/wb_r) = wb_r/wb_b */
	float log_br = logf(wb[0] / wb[2]);
	const struct cam_sensor_ref_pt *pts = k_stock_ref_pts[sensor];
	float k[4];
	for (uint32_t i = 0u; i < 4u; i++) {
		k[i] = logf(pts[i].bg / pts[i].rg);
	}
	if (log_br < k[0]) {
		float denom = k[1] - k[0];
		if (denom <= 1e-6f) return pts[0].cct;
		float u = (log_br - k[0]) / denom; /* u < 0 */
		float cct = expf(logf(pts[0].cct) + (logf(pts[1].cct) - logf(pts[0].cct)) * u);
		return m3_clampf(cct, 2000.0f, pts[0].cct);
	}
	if (log_br == k[0]) return pts[0].cct;
	if (log_br > k[3]) {
		float denom = k[3] - k[2];
		if (denom <= 1e-6f) return pts[3].cct;
		float u = (log_br - k[3]) / denom; /* u > 0 */
		float cct = expf(logf(pts[3].cct) + (logf(pts[3].cct) - logf(pts[2].cct)) * u);
		return m3_clampf(cct, pts[3].cct, 9000.0f);
	}
	if (log_br == k[3]) return pts[3].cct;
	for (uint32_t i = 0u; i < 3u; i++) {
		if (log_br <= k[i + 1u]) {
			float denom = k[i + 1u] - k[i];
			float u = (denom > 1e-6f) ? ((log_br - k[i]) / denom) : 0.0f;
			u = m3_clampf(u, 0.0f, 1.0f);
			return expf(logf(pts[i].cct) * (1.0f - u) + logf(pts[i + 1u].cct) * u);
		}
	}
	return 5000.0f;
}

static float
cam_reconcile_cct_hint(uint32_t sensor, float cct_hint, const float wb_gold[3])
{
	bool wb_valid = (wb_gold != NULL && isfinite(wb_gold[0]) && isfinite(wb_gold[2]) &&
	    wb_gold[0] > 0.1f && wb_gold[2] > 0.1f);
	float est_cct = wb_valid ? cam_sensor_estimate_cct_from_wb(sensor, wb_gold) : 5000.0f;
	if (isfinite(cct_hint) && cct_hint >= 1800.0f && cct_hint <= 12000.0f) {
		if (!wb_valid) {
			return cct_hint;
		}
		/* Stale-CCT consistency guard: preserve caller hint within +-1200K of WB-implied CCT,
		 * and smoothly blend toward WB-implied CCT when hint diverges strongly (e.g. stale 6500K
		 * hint carried into a 2800K tungsten room). */
		float diff = fabsf(cct_hint - est_cct);
		if (diff > 1200.0f) {
			float w_est = m3_clampf((diff - 1200.0f) / 1200.0f, 0.0f, 0.85f);
			return expf(logf(cct_hint) * (1.0f - w_est) + logf(est_cct) * w_est);
		}
		return cct_hint;
	}
	return est_cct;
}

bool
cam_convert_wb_cross_sensor(uint32_t src_sensor, uint32_t dst_sensor, float cct_hint,
    const float src_wb[3], float dst_wb[3])
{
	if (src_sensor > 3u || dst_sensor > 3u || src_wb == NULL || dst_wb == NULL) {
		return false;
	}
	float sr = (isfinite(src_wb[0]) && src_wb[0] >= 0.25f) ? src_wb[0] : 1.0f;
	float sb = (isfinite(src_wb[2]) && src_wb[2] >= 0.25f) ? src_wb[2] : 1.0f;
	if (src_sensor == dst_sensor) {
		dst_wb[0] = m3_clampf(sr, 0.50f, 5.50f);
		dst_wb[1] = 1.0f;
		dst_wb[2] = m3_clampf(sb, 0.50f, 5.50f);
		return true;
	}
	float cct = cam_reconcile_cct_hint(src_sensor, cct_hint, src_wb);
	float rg_src = 0.0f, bg_src = 0.0f, rg_dst = 0.0f, bg_dst = 0.0f;
	if (!cam_sensor_golden_ref_at_cct(src_sensor, cct, &rg_src, &bg_src) ||
	    !cam_sensor_golden_ref_at_cct(dst_sensor, cct, &rg_dst, &bg_dst) ||
	    rg_dst <= 0.01f || bg_dst <= 0.01f) {
		return false;
	}
	/* wb_dst / wb_src = (1/rg_dst)/(1/rg_src) = rg_src / rg_dst */
	dst_wb[0] = m3_clampf(sr * (rg_src / rg_dst), 0.50f, 5.50f);
	dst_wb[1] = 1.0f;
	dst_wb[2] = m3_clampf(sb * (bg_src / bg_dst), 0.50f, 5.50f);
	return true;
}

static float
cam_sensor_rel_sensitivity(uint32_t sensor, bool isz_2x)
{
	switch (sensor) {
	case 0u: return 0.470f; /* OV02F10 Rear Macro (f/2.40, 1.75um) */
	case 1u: return isz_2x ? (1.0f / CAM_ZOOM_WIDE_TO_ISZ_EV_RATIO) : 1.000f; /* OV50E40 Wide / ISZ */
	case 2u: return 0.280f; /* OV16A1Q Front UDC (f/2.00 through BOE OLED aperture) */
	case 3u: return CAM_ZOOM_UW_TO_WIDE_EV_RATIO; /* OV50D40 Rear UW (f/2.20, 1.224um) */
	default: return 1.000f;
	}
}

float
cam_sensor_ev_ratio_ex(uint32_t src_sensor, bool src_isz, uint32_t dst_sensor, bool dst_isz)
{
	if (src_sensor > 3u || dst_sensor > 3u) {
		return 1.0f;
	}
	bool si = (src_sensor == 1u) && src_isz;
	bool di = (dst_sensor == 1u) && dst_isz;
	if (src_sensor == dst_sensor && si == di) {
		return 1.0f;
	}
	/* Exact identities for canonical UW <-> Wide pairs */
	if (src_sensor == 3u && dst_sensor == 1u && !di) {
		return CAM_ZOOM_UW_TO_WIDE_EV_RATIO;
	}
	if (src_sensor == 1u && !si && dst_sensor == 3u) {
		return CAM_ZOOM_WIDE_TO_UW_EV_RATIO;
	}
	float s_src = cam_sensor_rel_sensitivity(src_sensor, si);
	float s_dst = cam_sensor_rel_sensitivity(dst_sensor, di);
	/* More sensitive dst needs proportionally less exposure (dst_EV / src_EV = s_src / s_dst). */
	return m3_clampf(s_src / s_dst, 0.20f, 5.00f);
}

float
cam_sensor_ev_ratio(uint32_t src_sensor, uint32_t dst_sensor)
{
	return cam_sensor_ev_ratio_ex(src_sensor, false, dst_sensor, false);
}

float
cam_isz_effective_sub_zoom(float requested_zoom, bool hw_isz_active)
{
	float z = (isfinite(requested_zoom) && requested_zoom >= 1.0f) ? requested_zoom : 1.0f;
	if (hw_isz_active) {
		float rem = z * 0.5f;
		return (rem < 1.0f) ? 1.0f : rem;
	}
	return z;
}

bool
cam_warm_handoff_transfer(const struct cam_warm_handoff_in *in, struct cam_warm_handoff_out *out)
{
	if (in == NULL || out == NULL || in->src_sensor > 3u || in->dst_sensor > 3u ||
	    in->src_exp_ns < 10000ULL || !isfinite(in->src_gain_x) || in->src_gain_x < 0.5f) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	float ev_ratio = cam_sensor_ev_ratio(in->src_sensor, in->dst_sensor);
	double scaled_ev_ns = (double)in->src_exp_ns * (double)in->src_gain_x * (double)ev_ratio;
	/* Keep shutter near source integration time and absorb EV ratio in gain (clamped safely) */
	double dst_exp_ns = (double)in->src_exp_ns;
	double dst_gain = scaled_ev_ns / dst_exp_ns;
	if (dst_gain < 1.0) {
		dst_exp_ns = scaled_ev_ns;
		dst_gain = 1.0;
	} else if (dst_gain > 32.0) {
		dst_exp_ns = scaled_ev_ns / 32.0;
		dst_gain = 32.0;
	}
	if (dst_exp_ns < 50000.0) {
		dst_exp_ns = 50000.0;
	}
	if (dst_exp_ns > 100000000.0) {
		dst_exp_ns = 100000000.0;
	}
	out->dst_exp_ns = (uint64_t)(dst_exp_ns + 0.5);
	out->dst_gain_x = (float)dst_gain;
	if (!cam_convert_wb_cross_sensor(in->src_sensor, in->dst_sensor, in->src_cct,
	    in->src_wb, out->dst_wb)) {
		out->dst_wb[0] = 1.0f;
		out->dst_wb[1] = 1.0f;
		out->dst_wb[2] = 1.0f;
	}
	out->dst_lux = isfinite(in->src_lux) ? in->src_lux : -1.0f;
	out->dst_cct = cam_reconcile_cct_hint(in->src_sensor, in->src_cct, in->src_wb);
	out->dst_drc = (isfinite(in->src_drc) && in->src_drc >= 1.0f && in->src_drc <= 3.0f)
	    ? in->src_drc : 1.0f;
	out->ev_ratio = ev_ratio;
	out->cross_sensor = (in->src_sensor != in->dst_sensor);
	return true;
}

uint32_t
cam_sensor_exposure_delay_frames(uint32_t sensor)
{
	/* Stock sensormodule group-launch latency:
	 *   OV02F10 (0): bank-1 commit -> N+1
	 *   OV50E40 (1), OV16A1Q UDC (2), OV50D40 UW (3): 0x3208=0xA0 -> N+2 */
	return (sensor == 0u) ? 1u : 2u;
}

static bool
cam_otp_valid_ratios(const struct cam_sensor_otp_cal *otp, float *rg_ratio_out, float *bg_ratio_out)
{
	if (otp == NULL || !otp->valid ||
	    otp->awb_rg == 0u || otp->awb_bg == 0u ||
	    otp->awb_gold_rg == 0u || otp->awb_gold_bg == 0u) {
		if (rg_ratio_out != NULL) *rg_ratio_out = 1.0f;
		if (bg_ratio_out != NULL) *bg_ratio_out = 1.0f;
		return false;
	}
	float r_rat = (float)otp->awb_rg / (float)otp->awb_gold_rg;
	float b_rat = (float)otp->awb_bg / (float)otp->awb_gold_bg;
	if (!isfinite(r_rat) || !isfinite(b_rat) ||
	    r_rat < 0.50f || r_rat > 2.00f || b_rat < 0.50f || b_rat > 2.00f) {
		if (rg_ratio_out != NULL) *rg_ratio_out = 1.0f;
		if (bg_ratio_out != NULL) *bg_ratio_out = 1.0f;
		return false;
	}
	if (rg_ratio_out != NULL) *rg_ratio_out = m3_clampf(r_rat, 0.65f, 1.55f);
	if (bg_ratio_out != NULL) *bg_ratio_out = m3_clampf(b_rat, 0.65f, 1.55f);
	return true;
}

float
cam_sensor_estimate_cct_from_wb_otp(uint32_t sensor, const float wb[3],
    const struct cam_sensor_otp_cal *otp)
{
	if (sensor > 3u || wb == NULL || !isfinite(wb[0]) || !isfinite(wb[2]) ||
	    wb[0] <= 0.1f || wb[2] <= 0.1f) {
		return 5000.0f;
	}
	float rg_rat = 1.0f, bg_rat = 1.0f;
	(void)cam_otp_valid_ratios(otp, &rg_rat, &bg_rat);
	float wb_gold[3] = {
		m3_clampf(wb[0] * rg_rat, 0.40f, 6.00f),
		1.0f,
		m3_clampf(wb[2] * bg_rat, 0.40f, 6.00f),
	};
	return cam_sensor_estimate_cct_from_wb(sensor, wb_gold);
}

bool
cam_convert_wb_cross_sensor_otp(uint32_t src_sensor, uint32_t dst_sensor, float cct_k,
    const float src_wb[3], const struct cam_sensor_otp_cal *src_otp,
    const struct cam_sensor_otp_cal *dst_otp, float dst_wb[3])
{
	if (src_wb == NULL || dst_wb == NULL || src_sensor > 3u || dst_sensor > 3u) {
		return false;
	}
	if (!isfinite(src_wb[0]) || !isfinite(src_wb[2]) || src_wb[0] < 0.25f || src_wb[2] < 0.25f) {
		return false;
	}
	float src_rg_rat = 1.0f, src_bg_rat = 1.0f;
	float dst_rg_rat = 1.0f, dst_bg_rat = 1.0f;
	(void)cam_otp_valid_ratios(src_otp, &src_rg_rat, &src_bg_rat);
	(void)cam_otp_valid_ratios(dst_otp, &dst_rg_rat, &dst_bg_rat);

	/* Normalize source unit WB onto source golden reference:
	 *   rg_unit = rg_gold * (awb_rg / awb_gold_rg) => wb_gold = wb_unit * (awb_rg / awb_gold_rg) */
	float wb_src_gold[3] = {
		m3_clampf(src_wb[0] * src_rg_rat, 0.40f, 6.00f),
		1.0f,
		m3_clampf(src_wb[2] * src_bg_rat, 0.40f, 6.00f),
	};
	float wb_dst_gold[3] = { 1.0f, 1.0f, 1.0f };
	if (!cam_convert_wb_cross_sensor(src_sensor, dst_sensor, cct_k, wb_src_gold, wb_dst_gold)) {
		return false;
	}
	/* Apply target module unit-vs-golden OTP offset (exact round-trip with inverse switch). */
	dst_wb[0] = m3_clampf(wb_dst_gold[0] / dst_rg_rat, 0.40f, 6.00f);
	dst_wb[1] = 1.0f;
	dst_wb[2] = m3_clampf(wb_dst_gold[2] / dst_bg_rat, 0.40f, 6.00f);
	return true;
}

bool
cam_blend_ccm_smooth(const float src_ccm[9], const float dst_ccm[9], float alpha, float out_ccm[9])
{
	if (src_ccm == NULL || dst_ccm == NULL || out_ccm == NULL || !isfinite(alpha)) {
		return false;
	}
	for (int i = 0; i < 9; i++) {
		if (!isfinite(src_ccm[i]) || !isfinite(dst_ccm[i]) ||
		    fabsf(src_ccm[i]) > 16.0f || fabsf(dst_ccm[i]) > 16.0f) {
			return false;
		}
	}
	float a = m3_clampf(alpha, 0.0f, 1.0f);
	float ia = 1.0f - a;
	for (int r = 0; r < 3; r++) {
		float row_sum = 0.0f;
		for (int c = 0; c < 3; c++) {
			float v = src_ccm[r * 3 + c] * ia + dst_ccm[r * 3 + c] * a;
			out_ccm[r * 3 + c] = v;
			row_sum += v;
		}
		/* Preserve white-point neutrality (rows sum to 1.0 when near-unity valid CCMs). */
		if (isfinite(row_sum) && fabsf(row_sum) > 0.25f && fabsf(row_sum - 1.0f) > 1e-4f) {
			float inv_sum = 1.0f / row_sum;
			for (int c = 0; c < 3; c++) {
				out_ccm[r * 3 + c] *= inv_sum;
			}
		}
	}
	return true;
}

/*
 * Verbatim 4-Sensor Stock Chromatix V5.0.7.3 cc14_ipe_v2 broadband CCM tables
 * (row-normalized A 2856K / D50 5000K / D65 6500K indoor band1 anchors extracted verbatim from
 * com.zte.tuned.zte_{ov02f10,ov50e40,ov16a1q,ov50d40}_aston.bin, skipping TL84 narrowband notches).
 */
struct cam_stock_ccm_anchor {
	float cct;
	float m[9];
};

static const struct cam_stock_ccm_anchor k_stock_ccm_anchors[4][3] = {
	{ /* sensor 0: OV02F10 Rear Macro */
		{ 2856.0f, {  1.67723f, -0.64210f, -0.03513f, -0.46418f,  1.44736f,  0.01682f, -0.53364f, -1.00971f,  2.54334f } },
		{ 5000.0f, {  1.95131f, -0.80163f, -0.14968f, -0.24819f,  1.60262f, -0.35443f, -0.08832f, -0.75511f,  1.84343f } },
		{ 6500.0f, {  1.82524f, -0.83495f,  0.00971f, -0.25645f,  1.54925f, -0.29280f, -0.05583f, -0.72410f,  1.77993f } },
	},
	{ /* sensor 1: OV50E40 Rear Wide 1x & 2x ISZ */
		{ 2856.0f, {  2.14702f, -1.10498f, -0.04204f, -0.10438f,  1.16430f, -0.05991f, -0.03010f, -1.05853f,  2.08863f } },
		{ 5000.0f, {  2.12360f, -1.22028f,  0.09668f, -0.08941f,  1.20712f, -0.11771f,  0.05646f, -0.96588f,  1.90942f } },
		{ 6500.0f, {  2.13497f, -1.30222f,  0.16725f, -0.08894f,  1.18754f, -0.09860f,  0.05516f, -1.27823f,  2.22307f } },
	},
	{ /* sensor 2: OV16A1Q Front UDC (OLED stack blue compensation) */
		{ 2856.0f, {  1.77205f, -0.70814f, -0.06390f, -0.44825f,  1.12803f,  0.32022f, -0.61609f, -1.82752f,  3.44361f } },
		{ 5000.0f, {  1.80743f, -0.60589f, -0.20154f, -0.18208f,  0.97684f,  0.20524f, -0.15879f, -2.32783f,  3.48662f } },
		{ 6500.0f, {  1.77866f, -0.75114f, -0.02752f, -0.15446f,  1.05208f,  0.10238f, -0.10505f, -1.95248f,  3.05752f } },
	},
	{ /* sensor 3: OV50D40 Rear Ultra-Wide 0.5x */
		{ 2856.0f, {  1.73237f, -0.88640f,  0.15403f, -0.21437f,  1.20717f,  0.00720f, -0.35471f, -1.27535f,  2.63007f } },
		{ 5000.0f, {  1.96734f, -0.87941f, -0.08793f, -0.13201f,  1.36662f, -0.23461f, -0.12010f, -0.82548f,  1.94557f } },
		{ 6500.0f, {  1.99660f, -0.88901f, -0.10760f, -0.14002f,  1.31097f, -0.17095f, -0.08764f, -0.85273f,  1.94037f } },
	},
};

bool
cam_sensor_stock_ccm_at_cct(uint32_t sensor, float cct, float out_ccm[9])
{
	if (sensor > 3u || out_ccm == NULL) {
		return false;
	}
	const struct cam_stock_ccm_anchor *anc = k_stock_ccm_anchors[sensor];
	float c = (isfinite(cct) && cct >= 1500.0f && cct <= 15000.0f) ? cct : 5000.0f;
	if (c <= anc[0].cct) {
		return cam_blend_ccm_smooth(anc[0].m, anc[0].m, 0.0f, out_ccm);
	}
	if (c >= anc[2].cct) {
		return cam_blend_ccm_smooth(anc[2].m, anc[2].m, 0.0f, out_ccm);
	}
	uint32_t idx = (c <= anc[1].cct) ? 0u : 1u;
	float lc0 = logf(anc[idx].cct);
	float lc1 = logf(anc[idx + 1u].cct);
	float alpha = (lc1 > lc0 + 1e-6f) ? ((logf(c) - lc0) / (lc1 - lc0)) : 0.0f;
	return cam_blend_ccm_smooth(anc[idx].m, anc[idx + 1u].m, alpha, out_ccm);
}

bool
cam_sensor_eval_linear_srgb(const float raw_rgb[3], const float wb[3],
    const float ccm[9], float out_srgb[3])
{
	if (raw_rgb == NULL || wb == NULL || ccm == NULL || out_srgb == NULL) {
		return false;
	}
	for (int i = 0; i < 3; i++) {
		if (!isfinite(raw_rgb[i]) || !isfinite(wb[i]) || wb[i] <= 0.0f) {
			return false;
		}
	}
	for (int i = 0; i < 9; i++) {
		if (!isfinite(ccm[i]) || fabsf(ccm[i]) > 16.0f) {
			return false;
		}
	}
	float wr = raw_rgb[0] * wb[0];
	float wg = raw_rgb[1] * wb[1];
	float wb_v = raw_rgb[2] * wb[2];
	for (int r = 0; r < 3; r++) {
		float v = ccm[r * 3 + 0] * wr + ccm[r * 3 + 1] * wg + ccm[r * 3 + 2] * wb_v;
		out_srgb[r] = m3_clampf(v, 0.0f, 1.0f);
	}
	return true;
}

static double
cam_lab_f(double t)
{
	const double eps = 216.0 / 24389.0;
	const double kappa_div_116 = 841.0 / 108.0;
	return (t > eps) ? cbrt(t) : (kappa_div_116 * t + 4.0 / 29.0);
}

static void
cam_lin_srgb_to_lab_d65(const float rgb[3], double *L, double *a, double *b)
{
	double r = (double)m3_clampf(rgb[0], 0.0f, 1.0f);
	double g = (double)m3_clampf(rgb[1], 0.0f, 1.0f);
	double bl = (double)m3_clampf(rgb[2], 0.0f, 1.0f);

	double X = 0.4124564 * r + 0.3575761 * g + 0.1804375 * bl;
	double Y = 0.2126729 * r + 0.7151522 * g + 0.0721750 * bl;
	double Z = 0.0193339 * r + 0.1191920 * g + 0.9503041 * bl;

	double fx = cam_lab_f(X / 0.95047);
	double fy = cam_lab_f(Y / 1.00000);
	double fz = cam_lab_f(Z / 1.08883);

	*L = 116.0 * fy - 16.0;
	*a = 500.0 * (fx - fy);
	*b = 200.0 * (fy - fz);
}

float
cam_color_delta_e00_srgb(const float rgb_a[3], const float rgb_b[3])
{
	if (rgb_a == NULL || rgb_b == NULL) {
		return -1.0f;
	}
	for (int i = 0; i < 3; i++) {
		if (!isfinite(rgb_a[i]) || !isfinite(rgb_b[i])) {
			return -1.0f;
		}
	}
	double L1, a1, b1, L2, a2, b2;
	cam_lin_srgb_to_lab_d65(rgb_a, &L1, &a1, &b1);
	cam_lin_srgb_to_lab_d65(rgb_b, &L2, &a2, &b2);

	const double d2r = M_PI / 180.0;
	const double r2d = 180.0 / M_PI;
	double C1 = hypot(a1, b1);
	double C2 = hypot(a2, b2);
	double Cbar = 0.5 * (C1 + C2);
	double Cbar7 = pow(Cbar, 7.0);
	double G = 0.5 * (1.0 - sqrt(Cbar7 / (Cbar7 + 6103515625.0)));

	double a1p = (1.0 + G) * a1;
	double a2p = (1.0 + G) * a2;
	double C1p = hypot(a1p, b1);
	double C2p = hypot(a2p, b2);

	double h1p = (C1p < 1e-12) ? 0.0 : atan2(b1, a1p) * r2d;
	if (h1p < 0.0) h1p += 360.0;
	double h2p = (C2p < 1e-12) ? 0.0 : atan2(b2, a2p) * r2d;
	if (h2p < 0.0) h2p += 360.0;

	double dLp = L2 - L1;
	double dCp = C2p - C1p;
	double dhp = 0.0;
	if (C1p * C2p > 1e-12) {
		double dh = h2p - h1p;
		if (dh > 180.0) dh -= 360.0;
		else if (dh < -180.0) dh += 360.0;
		dhp = dh;
	}
	double dHp = 2.0 * sqrt(C1p * C2p) * sin(0.5 * dhp * d2r);

	double Lbarp = 0.5 * (L1 + L2);
	double Cbarp = 0.5 * (C1p + C2p);
	double hbarp;
	if (C1p * C2p <= 1e-12) {
		hbarp = h1p + h2p;
	} else if (fabs(h1p - h2p) <= 180.0) {
		hbarp = 0.5 * (h1p + h2p);
	} else if (h1p + h2p < 360.0) {
		hbarp = 0.5 * (h1p + h2p + 360.0);
	} else {
		hbarp = 0.5 * (h1p + h2p - 360.0);
	}

	double T = 1.0
	    - 0.17 * cos((hbarp - 30.0) * d2r)
	    + 0.24 * cos((2.0 * hbarp) * d2r)
	    + 0.32 * cos((3.0 * hbarp + 6.0) * d2r)
	    - 0.20 * cos((4.0 * hbarp - 63.0) * d2r);
	double dtheta = 30.0 * exp(-pow((hbarp - 275.0) / 25.0, 2.0));
	double Cbarp7 = pow(Cbarp, 7.0);
	double RC = 2.0 * sqrt(Cbarp7 / (Cbarp7 + 6103515625.0));
	double lm50 = Lbarp - 50.0;
	double SL = 1.0 + (0.015 * lm50 * lm50) / sqrt(20.0 + lm50 * lm50);
	double SC = 1.0 + 0.045 * Cbarp;
	double SH = 1.0 + 0.015 * Cbarp * T;
	double RT = -sin(2.0 * dtheta * d2r) * RC;

	double termL = dLp / SL;
	double termC = dCp / SC;
	double termH = dHp / SH;
	double v = termL * termL + termC * termC + termH * termH + RT * termC * termH;
	if (!isfinite(v) || v < 0.0) v = 0.0;
	return (float)sqrt(v);
}

/* Exact CIE 1931 D65 linear gamut conversion matrices (all rows sum to 1.0000000). */
static const double k_m3_srgb_to_p3[9] = {
	 0.8224620,  0.1775380,  0.0000000,
	 0.0331942,  0.9668058,  0.0000000,
	 0.0170826,  0.0723974,  0.9105200,
};
static const double k_m3_p3_to_srgb[9] = {
	 1.2249402, -0.2249402,  0.0000000,
	-0.0420570,  1.0420570,  0.0000000,
	-0.0196376, -0.0786360,  1.0982736,
};
static const double k_m3_srgb_to_2020[9] = {
	 0.6274039,  0.3292830,  0.0433131,
	 0.0690973,  0.9195404,  0.0113623,
	 0.0163914,  0.0880133,  0.8955953,
};
static const double k_m3_2020_to_srgb[9] = {
	 1.6604910, -0.5876411, -0.0728499,
	-0.1245505,  1.1328999, -0.0083494,
	-0.0181508, -0.1005789,  1.1187297,
};

bool
cam_sensor_stock_ccm_for_space(uint32_t sensor, float cct, int color_space, float out_ccm[9])
{
	if (out_ccm == NULL || color_space < CAM_CS_SRGB || color_space > CAM_CS_BT2020_PQ) {
		return false;
	}
	float srgb_ccm[9];
	if (!cam_sensor_stock_ccm_at_cct(sensor, cct, srgb_ccm)) {
		return false;
	}
	if (color_space == CAM_CS_SRGB) {
		memcpy(out_ccm, srgb_ccm, sizeof(srgb_ccm));
		return true;
	}
	const double *gm = (color_space == CAM_CS_DISPLAY_P3) ? k_m3_srgb_to_p3 : k_m3_srgb_to_2020;
	for (int r = 0; r < 3; r++) {
		double row[3];
		double rsum = 0.0;
		for (int c = 0; c < 3; c++) {
			double s = gm[r * 3 + 0] * (double)srgb_ccm[0 * 3 + c] +
			    gm[r * 3 + 1] * (double)srgb_ccm[1 * 3 + c] +
			    gm[r * 3 + 2] * (double)srgb_ccm[2 * 3 + c];
			row[c] = s;
			rsum += s;
		}
		if (fabs(rsum) > 0.25 && fabs(rsum - 1.0) > 1e-6) {
			double inv = 1.0 / rsum;
			row[0] *= inv;
			row[1] *= inv;
			row[2] *= inv;
		}
		out_ccm[r * 3 + 0] = (float)row[0];
		out_ccm[r * 3 + 1] = (float)row[1];
		out_ccm[r * 3 + 2] = (float)row[2];
	}
	return true;
}

bool
cam_color_convert_linear_gamut(const float in_rgb[3], int src_space, int dst_space,
    float out_rgb[3])
{
	if (in_rgb == NULL || out_rgb == NULL ||
	    src_space < CAM_CS_SRGB || src_space > CAM_CS_BT2020_PQ ||
	    dst_space < CAM_CS_SRGB || dst_space > CAM_CS_BT2020_PQ) {
		return false;
	}
	for (int i = 0; i < 3; i++) {
		if (!isfinite(in_rgb[i])) {
			return false;
		}
	}
	int src_g = (src_space >= CAM_CS_BT2020_HLG) ? 2 : src_space;
	int dst_g = (dst_space >= CAM_CS_BT2020_HLG) ? 2 : dst_space;
	if (src_g == dst_g) {
		out_rgb[0] = in_rgb[0];
		out_rgb[1] = in_rgb[1];
		out_rgb[2] = in_rgb[2];
		return true;
	}
	/* Step 1: src -> linear sRGB D65 hub */
	double srgb[3] = { (double)in_rgb[0], (double)in_rgb[1], (double)in_rgb[2] };
	if (src_g != 0) {
		const double *m = (src_g == 1) ? k_m3_p3_to_srgb : k_m3_2020_to_srgb;
		double t[3];
		for (int r = 0; r < 3; r++) {
			t[r] = m[r * 3 + 0] * srgb[0] + m[r * 3 + 1] * srgb[1] + m[r * 3 + 2] * srgb[2];
		}
		srgb[0] = t[0]; srgb[1] = t[1]; srgb[2] = t[2];
	}
	/* Step 2: linear sRGB D65 -> dst */
	double dst[3] = { srgb[0], srgb[1], srgb[2] };
	if (dst_g != 0) {
		const double *m = (dst_g == 1) ? k_m3_srgb_to_p3 : k_m3_srgb_to_2020;
		for (int r = 0; r < 3; r++) {
			dst[r] = m[r * 3 + 0] * srgb[0] + m[r * 3 + 1] * srgb[1] + m[r * 3 + 2] * srgb[2];
		}
	}
	out_rgb[0] = (float)dst[0];
	out_rgb[1] = (float)dst[1];
	out_rgb[2] = (float)dst[2];
	return true;
}

bool
cam_sensor_eval_linear_gamut_safe(const float raw_rgb[3], const float wb[3],
    const float ccm_space[9], float out_rgb[3])
{
	if (raw_rgb == NULL || wb == NULL || ccm_space == NULL || out_rgb == NULL) {
		return false;
	}
	for (int i = 0; i < 3; i++) {
		if (!isfinite(raw_rgb[i]) || !isfinite(wb[i]) || raw_rgb[i] < 0.0f || wb[i] <= 0.0f) {
			return false;
		}
	}
	for (int i = 0; i < 9; i++) {
		if (!isfinite(ccm_space[i])) {
			return false;
		}
	}
	float c0 = raw_rgb[0] * wb[0];
	float c1 = raw_rgb[1] * wb[1];
	float c2 = raw_rgb[2] * wb[2];
	float v[3];
	float max_v = 0.0f;
	for (int r = 0; r < 3; r++) {
		float val = ccm_space[r * 3 + 0] * c0 +
		    ccm_space[r * 3 + 1] * c1 +
		    ccm_space[r * 3 + 2] * c2;
		if (!isfinite(val) || val < 0.0f) val = 0.0f;
		v[r] = val;
		if (val > max_v) max_v = val;
	}
	/* Chromaticity-preserving proportional highlight roll-in (prevents yellow/magenta clip hue shift) */
	if (max_v > 1.0f) {
		float inv = 1.0f / max_v;
		v[0] *= inv;
		v[1] *= inv;
		v[2] *= inv;
	}
	out_rgb[0] = v[0];
	out_rgb[1] = v[1];
	out_rgb[2] = v[2];
	return true;
}

void
cam_burst_mem_guard_init(struct cam_burst_mem_guard *g, uint64_t budget_bytes)
{
	if (g == NULL) return;
	memset(g, 0, sizeof(*g));
	uint64_t b = (budget_bytes > 0ULL) ? budget_bytes : CAM_BURST_DEFAULT_USERLAND_BUDGET_BYTES;
	if (b > CAM_BURST_JETSAM_CEILING_BYTES) {
		b = CAM_BURST_JETSAM_CEILING_BYTES;
	}
	g->budget_bytes = b;
}

bool
cam_burst_mem_guard_try_acquire(struct cam_burst_mem_guard *g, uint64_t bytes)
{
	if (g == NULL || bytes == 0ULL) {
		return false;
	}
	uint64_t budget = (g->budget_bytes > 0ULL) ? g->budget_bytes : CAM_BURST_DEFAULT_USERLAND_BUDGET_BYTES;
	if (g->live_bytes > UINT64_MAX - bytes || g->live_bytes + bytes > budget) {
		g->budget_rejects++;
		return false;
	}
	g->live_bytes += bytes;
	if (g->live_bytes > g->peak_bytes) {
		g->peak_bytes = g->live_bytes;
	}
	g->acquire_ok++;
	return true;
}

void
cam_burst_mem_guard_release(struct cam_burst_mem_guard *g, uint64_t bytes)
{
	if (g == NULL) return;
	if (bytes >= g->live_bytes) {
		g->live_bytes = 0ULL;
	} else {
		g->live_bytes -= bytes;
	}
}

uint64_t
cam_burst_mem_guard_total_resident(const struct cam_zsl_ring *zsl, size_t tnr_bytes,
    uint64_t portrait_live_bytes, const struct cam_burst_mem_guard *g)
{
	uint64_t total = (uint64_t)tnr_bytes;
	if (zsl != NULL) {
		total += (uint64_t)cam_zsl_ring_resident_bytes(zsl);
	}
	total += portrait_live_bytes;
	if (g != NULL) {
		total += g->live_bytes;
	}
	return total;
}

void
cam_exp_pipe_reset(struct cam_exp_delay_pipe *p, uint32_t sensor, uint64_t epoch,
    uint64_t init_exp_ns, float init_gain_x)
{
	if (p == NULL) return;
	uint32_t flushed_prev = p->flushed_on_switch;
	uint32_t applied_prev = p->applied_count;
	uint32_t stale_prev = p->stale_echo_rejected;
	for (uint32_t i = 0u; i < CAM_EXP_PIPE_MAX_DELAY; i++) {
		if (p->slots[i].valid) {
			flushed_prev++;
		}
	}
	memset(p, 0, sizeof(*p));
	p->sensor = (sensor <= 3u) ? sensor : 1u;
	p->delay_frames = cam_sensor_exposure_delay_frames(p->sensor);
	p->epoch = epoch;
	p->frame_idx = 0ULL;
	p->active_exp_ns = (init_exp_ns >= 10000ULL) ? init_exp_ns : 10000000ULL;
	p->active_gain_x = (isfinite(init_gain_x) && init_gain_x >= 0.5f) ? m3_clampf(init_gain_x, 0.5f, 64.0f) : 1.0f;
	p->flushed_on_switch = flushed_prev;
	p->applied_count = applied_prev;
	p->stale_echo_rejected = stale_prev;
}

bool
cam_exp_pipe_enqueue(struct cam_exp_delay_pipe *p, uint64_t epoch,
    uint64_t exp_ns, float gain_x)
{
	if (p == NULL) return false;
	if (epoch != p->epoch) {
		p->stale_echo_rejected++;
		return false;
	}
	if (exp_ns < 10000ULL || !isfinite(gain_x) || gain_x < 0.5f) {
		return false;
	}
	uint32_t delay = (p->delay_frames >= 1u && p->delay_frames <= CAM_EXP_PIPE_MAX_DELAY)
	    ? p->delay_frames : cam_sensor_exposure_delay_frames(p->sensor);
	uint64_t target_frame = p->frame_idx + (uint64_t)delay;
	float clamped_gain = m3_clampf(gain_x, 0.5f, 64.0f);

	/* Coalesce if a command for the exact same apply_frame is already queued */
	int free_idx = -1;
	int oldest_idx = 0;
	uint64_t oldest_frame = UINT64_MAX;
	for (uint32_t i = 0u; i < CAM_EXP_PIPE_MAX_DELAY; i++) {
		if (p->slots[i].valid) {
			if (p->slots[i].apply_frame == target_frame) {
				p->slots[i].exp_ns = exp_ns;
				p->slots[i].gain_x = clamped_gain;
				return true;
			}
			if (p->slots[i].apply_frame < oldest_frame) {
				oldest_frame = p->slots[i].apply_frame;
				oldest_idx = (int)i;
			}
		} else if (free_idx < 0) {
			free_idx = (int)i;
		}
	}
	int dst = (free_idx >= 0) ? free_idx : oldest_idx;
	bool was_valid = p->slots[dst].valid;
	p->slots[dst].valid = true;
	p->slots[dst].apply_frame = target_frame;
	p->slots[dst].exp_ns = exp_ns;
	p->slots[dst].gain_x = clamped_gain;
	if (!was_valid) {
		p->pending_count++;
	}
	return true;
}

bool
cam_exp_pipe_on_frame(struct cam_exp_delay_pipe *p, uint64_t epoch, uint32_t sensor,
    uint64_t *expected_exp_ns_out, float *expected_gain_x_out, bool *in_flight_out)
{
	if (p == NULL) return false;
	if (epoch != p->epoch || sensor != p->sensor) {
		p->stale_echo_rejected++;
		return false;
	}
	p->frame_idx++;
	/* Apply the latest matured command with apply_frame <= p->frame_idx */
	uint64_t best_frame = 0ULL;
	bool matured = false;
	uint64_t best_exp = p->active_exp_ns;
	float best_gain = p->active_gain_x;
	uint32_t rem = 0u;
	for (uint32_t i = 0u; i < CAM_EXP_PIPE_MAX_DELAY; i++) {
		if (!p->slots[i].valid) continue;
		if (p->slots[i].apply_frame <= p->frame_idx) {
			if (!matured || p->slots[i].apply_frame >= best_frame) {
				best_frame = p->slots[i].apply_frame;
				best_exp = p->slots[i].exp_ns;
				best_gain = p->slots[i].gain_x;
				matured = true;
			}
			p->slots[i].valid = false;
			p->applied_count++;
		} else {
			rem++;
		}
	}
	if (matured) {
		p->active_exp_ns = best_exp;
		p->active_gain_x = best_gain;
	}
	p->pending_count = rem;
	if (expected_exp_ns_out != NULL) *expected_exp_ns_out = p->active_exp_ns;
	if (expected_gain_x_out != NULL) *expected_gain_x_out = p->active_gain_x;
	if (in_flight_out != NULL) *in_flight_out = (rem > 0u);
	return true;
}

bool
cam_warm_handoff_transfer_ex(const struct cam_warm_handoff_ex_in *in,
    struct cam_warm_handoff_ex_out *out)
{
	if (in == NULL || out == NULL || in->base.src_sensor > 3u || in->base.dst_sensor > 3u ||
	    in->base.src_exp_ns < 10000ULL || !isfinite(in->base.src_gain_x) || in->base.src_gain_x < 0.5f) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	float ev_ratio = cam_sensor_ev_ratio_ex(in->base.src_sensor, in->src_isz,
	    in->base.dst_sensor, in->dst_isz);
	double scaled_ev_ns = (double)in->base.src_exp_ns * (double)in->base.src_gain_x * (double)ev_ratio;
	double dst_exp_ns = (double)in->base.src_exp_ns;
	double dst_gain = scaled_ev_ns / dst_exp_ns;
	if (dst_gain < 1.0) {
		dst_exp_ns = scaled_ev_ns;
		dst_gain = 1.0;
	} else if (dst_gain > 32.0) {
		dst_exp_ns = scaled_ev_ns / 32.0;
		dst_gain = 32.0;
	}
	if (dst_exp_ns < 50000.0) {
		dst_exp_ns = 50000.0;
	}
	if (dst_exp_ns > 100000000.0) {
		dst_exp_ns = 100000000.0;
	}
	out->base.dst_exp_ns = (uint64_t)(dst_exp_ns + 0.5);
	out->base.dst_gain_x = (float)dst_gain;

	float src_rg_rat = 1.0f, src_bg_rat = 1.0f;
	float dst_rg_rat = 1.0f, dst_bg_rat = 1.0f;
	bool src_otp_ok = cam_otp_valid_ratios(&in->src_otp, &src_rg_rat, &src_bg_rat);
	bool dst_otp_ok = cam_otp_valid_ratios(&in->dst_otp, &dst_rg_rat, &dst_bg_rat);
	out->otp_applied = (src_otp_ok || dst_otp_ok);
	out->otp_rg_scale = src_rg_rat / dst_rg_rat;
	out->otp_bg_scale = src_bg_rat / dst_bg_rat;

	if (!cam_convert_wb_cross_sensor_otp(in->base.src_sensor, in->base.dst_sensor,
	    in->base.src_cct, in->base.src_wb,
	    src_otp_ok ? &in->src_otp : NULL,
	    dst_otp_ok ? &in->dst_otp : NULL,
	    out->base.dst_wb)) {
		out->base.dst_wb[0] = 1.0f;
		out->base.dst_wb[1] = 1.0f;
		out->base.dst_wb[2] = 1.0f;
	}
	out->base.dst_lux = isfinite(in->base.src_lux) ? in->base.src_lux : -1.0f;
	if (isfinite(in->base.src_wb[0]) && isfinite(in->base.src_wb[2]) &&
	    in->base.src_wb[0] > 0.1f && in->base.src_wb[2] > 0.1f) {
		float wb_src_gold[3] = {
			m3_clampf(in->base.src_wb[0] * src_rg_rat, 0.40f, 6.00f),
			1.0f,
			m3_clampf(in->base.src_wb[2] * src_bg_rat, 0.40f, 6.00f),
		};
		out->base.dst_cct = cam_reconcile_cct_hint(in->base.src_sensor, in->base.src_cct, wb_src_gold);
	} else {
		out->base.dst_cct = (isfinite(in->base.src_cct) && in->base.src_cct >= 1800.0f &&
		    in->base.src_cct <= 12000.0f) ? in->base.src_cct : 5000.0f;
	}
	out->base.dst_drc = (isfinite(in->base.src_drc) && in->base.src_drc >= 1.0f && in->base.src_drc <= 3.0f)
	    ? in->base.src_drc : 1.0f;
	out->base.ev_ratio = ev_ratio;
	out->base.cross_sensor = (in->base.src_sensor != in->base.dst_sensor);
	out->dst_ccm_invalidated = out->base.cross_sensor;
	out->dst_exp_delay_frames = cam_sensor_exposure_delay_frames(in->base.dst_sensor);
	return true;
}

static bool
cam_validate_and_norm_ccm(const float in_ccm[9], float out_ccm[9])
{
	if (in_ccm == NULL || out_ccm == NULL) return false;
	for (int i = 0; i < 9; i++) {
		if (!isfinite(in_ccm[i]) || fabsf(in_ccm[i]) > 16.0f) {
			return false;
		}
	}
	float tmp[9];
	for (int r = 0; r < 3; r++) {
		float row_sum = in_ccm[r * 3 + 0] + in_ccm[r * 3 + 1] + in_ccm[r * 3 + 2];
		if (!isfinite(row_sum) || fabsf(row_sum) <= 0.25f) {
			return false;
		}
		float scale = (fabsf(row_sum - 1.0f) > 1e-4f) ? (1.0f / row_sum) : 1.0f;
		tmp[r * 3 + 0] = in_ccm[r * 3 + 0] * scale;
		tmp[r * 3 + 1] = in_ccm[r * 3 + 1] * scale;
		tmp[r * 3 + 2] = in_ccm[r * 3 + 2] * scale;
	}
	memcpy(out_ccm, tmp, sizeof(tmp));
	return true;
}

static void
cam_set_identity_ccm(float ccm[9])
{
	static const float k_id[9] = { 1.0f, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, 0.0f, 1.0f };
	memcpy(ccm, k_id, sizeof(k_id));
}

void
cam_multicam_sync_init(struct cam_multicam_sync *ms, uint32_t initial_sensor, bool initial_isz)
{
	if (ms == NULL) return;
	memset(ms, 0, sizeof(*ms));
	ms->active_sensor = (initial_sensor <= 3u) ? initial_sensor : 1u;
	ms->active_isz = (ms->active_sensor == 1u) && initial_isz;
	ms->switch_epoch = 1ULL;
	ms->live_exp_ns = 10000000ULL;
	ms->live_gain_x = 1.0f;
	ms->live_wb[0] = 1.0f;
	ms->live_wb[1] = 1.0f;
	ms->live_wb[2] = 1.0f;
	ms->live_lux = 200.0f;
	ms->live_cct = 5000.0f;
	ms->live_drc = 1.0f;
	if (!cam_sensor_stock_ccm_at_cct(ms->active_sensor, ms->live_cct, ms->live_ccm)) {
		cam_set_identity_ccm(ms->live_ccm);
	}
	cam_exp_pipe_reset(&ms->exp_pipe, ms->active_sensor, ms->switch_epoch,
	    ms->live_exp_ns, ms->live_gain_x);
	memset(&ms->converge, 0, sizeof(ms->converge));
	ms->converge.settle_target_frames = 3u;
	ms->converge.converged = true;
}

void
cam_multicam_sync_set_otp(struct cam_multicam_sync *ms, uint32_t sensor,
    const struct cam_sensor_otp_cal *otp)
{
	if (ms == NULL || sensor > 3u) return;
	if (otp == NULL) {
		memset(&ms->sensor_otp[sensor], 0, sizeof(ms->sensor_otp[sensor]));
	} else {
		ms->sensor_otp[sensor] = *otp;
	}
}

bool
cam_multicam_sync_set_sensor_ccm(struct cam_multicam_sync *ms, uint32_t sensor,
    const float ccm[9])
{
	if (ms == NULL || sensor > 3u || ccm == NULL) return false;
	float norm[9];
	if (!cam_validate_and_norm_ccm(ccm, norm)) {
		return false;
	}
	memcpy(ms->sensor_ccm[sensor], norm, sizeof(norm));
	ms->sensor_ccm_valid[sensor] = true;
	if (sensor == ms->active_sensor && !ms->has_live_ccm) {
		memcpy(ms->live_ccm, norm, sizeof(norm));
		ms->has_live_ccm = true;
	}
	return true;
}

bool
cam_multicam_sync_meta_matches(const struct cam_multicam_sync *ms, uint64_t epoch,
    uint32_t sensor)
{
	return (ms != NULL && sensor <= 3u &&
	    epoch == ms->switch_epoch && sensor == ms->active_sensor);
}

bool
cam_multicam_sync_update_live(struct cam_multicam_sync *ms, uint64_t epoch,
    uint32_t sensor, uint64_t exp_ns, float gain_x, const float wb[3], float lux,
    float cct, float drc, const float ccm_opt[9])
{
	if (ms == NULL) return false;
	if (!cam_multicam_sync_meta_matches(ms, epoch, sensor)) {
		ms->stale_meta_rejected++;
		return false;
	}
	if (exp_ns < 10000ULL || !isfinite(gain_x) || gain_x < 0.5f ||
	    wb == NULL || !isfinite(wb[0]) || !isfinite(wb[2]) ||
	    wb[0] < 0.25f || wb[2] < 0.25f) {
		return false;
	}
	ms->live_exp_ns = exp_ns;
	ms->live_gain_x = m3_clampf(gain_x, 0.5f, 64.0f);
	ms->live_wb[0] = m3_clampf(wb[0], 0.40f, 6.00f);
	ms->live_wb[1] = 1.0f;
	ms->live_wb[2] = m3_clampf(wb[2], 0.40f, 6.00f);
	if (isfinite(lux)) {
		ms->live_lux = lux;
	}
	float rg_rat = 1.0f, bg_rat = 1.0f;
	(void)cam_otp_valid_ratios(&ms->sensor_otp[sensor], &rg_rat, &bg_rat);
	float wb_gold[3] = {
		m3_clampf(ms->live_wb[0] * rg_rat, 0.40f, 6.00f),
		1.0f,
		m3_clampf(ms->live_wb[2] * bg_rat, 0.40f, 6.00f),
	};
	ms->live_cct = cam_reconcile_cct_hint(sensor, cct, wb_gold);
	if (isfinite(drc) && drc >= 1.0f && drc <= 3.0f) {
		ms->live_drc = drc;
	}
	if (ccm_opt != NULL) {
		float norm[9];
		if (cam_validate_and_norm_ccm(ccm_opt, norm)) {
			memcpy(ms->live_ccm, norm, sizeof(norm));
			ms->has_live_ccm = true;
		}
	}
	ms->has_live = true;
	return true;
}

bool
cam_multicam_sync_switch(struct cam_multicam_sync *ms, uint32_t dst_sensor,
    bool dst_isz, struct cam_multicam_switch_out *out)
{
	if (ms == NULL || dst_sensor > 3u) return false;
	bool norm_dst_isz = (dst_sensor == 1u) && dst_isz;
	uint32_t src_sensor = ms->active_sensor;
	bool src_isz = ms->active_isz;

	if (src_sensor == dst_sensor && src_isz == norm_dst_isz) {
		if (out != NULL) {
			memset(out, 0, sizeof(*out));
			out->switch_epoch = ms->switch_epoch;
			out->src_sensor = src_sensor;
			out->src_isz = src_isz;
			out->dst_sensor = dst_sensor;
			out->dst_isz = norm_dst_isz;
			out->handoff.base.dst_exp_ns = ms->live_exp_ns;
			out->handoff.base.dst_gain_x = ms->live_gain_x;
			memcpy(out->handoff.base.dst_wb, ms->live_wb, sizeof(ms->live_wb));
			out->handoff.base.dst_lux = ms->live_lux;
			out->handoff.base.dst_cct = ms->live_cct;
			out->handoff.base.dst_drc = ms->live_drc;
			out->handoff.base.ev_ratio = 1.0f;
			out->handoff.base.cross_sensor = false;
			out->handoff.dst_ccm_invalidated = false;
			out->handoff.dst_exp_delay_frames = cam_sensor_exposure_delay_frames(dst_sensor);
			out->handoff.otp_rg_scale = 1.0f;
			out->handoff.otp_bg_scale = 1.0f;
			memcpy(out->dst_ccm, ms->live_ccm, sizeof(ms->live_ccm));
			out->dst_ccm_from_sensor = ms->sensor_ccm_valid[dst_sensor];
		}
		return true;
	}

	struct cam_warm_handoff_ex_in hi;
	memset(&hi, 0, sizeof(hi));
	hi.base.src_sensor = src_sensor;
	hi.base.dst_sensor = dst_sensor;
	hi.base.src_exp_ns = (ms->live_exp_ns >= 10000ULL) ? ms->live_exp_ns : 10000000ULL;
	hi.base.src_gain_x = (isfinite(ms->live_gain_x) && ms->live_gain_x >= 0.5f) ? ms->live_gain_x : 1.0f;
	hi.base.src_lux = ms->live_lux;
	hi.base.src_cct = ms->live_cct;
	hi.base.src_drc = ms->live_drc;
	hi.src_isz = src_isz;
	hi.dst_isz = norm_dst_isz;
	hi.src_otp = ms->sensor_otp[src_sensor];
	hi.dst_otp = ms->sensor_otp[dst_sensor];

	if (ms->has_live) {
		memcpy(hi.base.src_wb, ms->live_wb, sizeof(hi.base.src_wb));
	} else {
		/* Cold-switch before first live frame: derive physical D50 unit WB from Stock ref + OTP */
		float srg = 0.5f, sbg = 0.5f;
		(void)cam_sensor_golden_ref_at_cct(src_sensor, hi.base.src_cct, &srg, &sbg);
		float rg_rat = 1.0f, bg_rat = 1.0f;
		(void)cam_otp_valid_ratios(&hi.src_otp, &rg_rat, &bg_rat);
		hi.base.src_wb[0] = m3_clampf((1.0f / srg) / rg_rat, 0.40f, 6.00f);
		hi.base.src_wb[1] = 1.0f;
		hi.base.src_wb[2] = m3_clampf((1.0f / sbg) / bg_rat, 0.40f, 6.00f);
	}

	struct cam_warm_handoff_ex_out ho;
	if (!cam_warm_handoff_transfer_ex(&hi, &ho)) {
		return false;
	}

	float dst_native_ccm[9];
	if (ms->sensor_ccm_valid[dst_sensor]) {
		memcpy(dst_native_ccm, ms->sensor_ccm[dst_sensor], sizeof(dst_native_ccm));
	} else if (!cam_sensor_stock_ccm_at_cct(dst_sensor, ho.base.dst_cct, dst_native_ccm)) {
		cam_set_identity_ccm(dst_native_ccm);
	}

	ms->switch_epoch++;
	ms->switch_count++;
	ms->active_sensor = dst_sensor;
	ms->active_isz = norm_dst_isz;
	ms->live_exp_ns = ho.base.dst_exp_ns;
	ms->live_gain_x = ho.base.dst_gain_x;
	memcpy(ms->live_wb, ho.base.dst_wb, sizeof(ms->live_wb));
	ms->live_lux = ho.base.dst_lux;
	ms->live_cct = ho.base.dst_cct;
	ms->live_drc = ho.base.dst_drc;
	ms->has_live = true;
	cam_exp_pipe_reset(&ms->exp_pipe, dst_sensor, ms->switch_epoch,
	    ho.base.dst_exp_ns, ho.base.dst_gain_x);
	uint32_t prev_skips = ms->converge.pre_delay_skips;
	memset(&ms->converge, 0, sizeof(ms->converge));
	ms->converge.settle_target_frames = 3u;
	ms->converge.pre_delay_skips = prev_skips;
	ms->converge.converged = false;

	bool cross = ho.base.cross_sensor;
	if (cross) {
		/* Cross-sensor switch: hard-invalidate incompatible source CCM/LSC and snap to target native CCM */
		ms->ccm_ramp_step = 0u;
		ms->ccm_ramp_total = 0u;
		memcpy(ms->live_ccm, dst_native_ccm, sizeof(ms->live_ccm));
		ms->has_live_ccm = ms->sensor_ccm_valid[dst_sensor];
	} else {
		/* Same-sensor 1x <-> 2x ISZ: preserve smooth 4-frame CCM ramp without hard discontinuity */
		memcpy(ms->ccm_ramp_src, ms->live_ccm, sizeof(ms->ccm_ramp_src));
		memcpy(ms->ccm_ramp_dst, dst_native_ccm, sizeof(ms->ccm_ramp_dst));
		ms->ccm_ramp_step = 0u;
		ms->ccm_ramp_total = CAM_ZOOM_ISZ_TRANSITION_FRAMES;
	}

	if (out != NULL) {
		memset(out, 0, sizeof(*out));
		out->switch_epoch = ms->switch_epoch;
		out->src_sensor = src_sensor;
		out->src_isz = src_isz;
		out->dst_sensor = dst_sensor;
		out->dst_isz = norm_dst_isz;
		out->handoff = ho;
		memcpy(out->dst_ccm, dst_native_ccm, sizeof(out->dst_ccm));
		out->dst_ccm_from_sensor = ms->sensor_ccm_valid[dst_sensor];
		out->lsc_invalidated = cross;
		out->awb_reanchor_required = cross;
	}
	return true;
}

bool
cam_multicam_sync_step_ccm(struct cam_multicam_sync *ms, float out_ccm[9])
{
	if (ms == NULL || out_ccm == NULL) return false;
	if (ms->ccm_ramp_total > 0u && ms->ccm_ramp_step < ms->ccm_ramp_total) {
		ms->ccm_ramp_step++;
		float t = (float)ms->ccm_ramp_step / (float)ms->ccm_ramp_total;
		float alpha = t * t * (3.0f - 2.0f * t);
		if (!cam_blend_ccm_smooth(ms->ccm_ramp_src, ms->ccm_ramp_dst, alpha, out_ccm)) {
			memcpy(out_ccm, ms->ccm_ramp_dst, sizeof(ms->ccm_ramp_dst));
		}
		memcpy(ms->live_ccm, out_ccm, sizeof(ms->live_ccm));
		return true;
	}
	memcpy(out_ccm, ms->live_ccm, sizeof(ms->live_ccm));
	return false;
}

bool
cam_multicam_converge_step(struct cam_multicam_sync *ms, uint64_t epoch, uint32_t sensor,
    float measured_ev_err_stops, const float measured_wb[3], float measured_bright_frac,
    float *out_ev_delta_stops, float out_wb[3], bool *out_ae_gated)
{
	if (out_ev_delta_stops != NULL) *out_ev_delta_stops = 0.0f;
	if (out_ae_gated != NULL) *out_ae_gated = false;
	if (ms == NULL || !isfinite(measured_ev_err_stops) || !isfinite(measured_bright_frac)) {
		return false;
	}
	if (!cam_multicam_sync_meta_matches(ms, epoch, sensor)) {
		ms->stale_meta_rejected++;
		return false;
	}
	if (ms->converge.settle_target_frames == 0u) {
		ms->converge.settle_target_frames = 3u;
	}

	uint32_t step = ms->converge.settle_frames_done;
	uint32_t idx = (step < 3u) ? step : 2u;
	bool ae_gated = (ms->exp_pipe.pending_count > 0u);
	float ev_delta = 0.0f;

	if (ae_gated) {
		/* Gate AE while prior N+2 (OV50E40/OV50D40/OV16A1Q) or N+1 (OV02F10) command is in-flight */
		ms->converge.pre_delay_skips++;
	} else {
		static const float k_max_ev[3] = { 0.55f, 0.75f, 0.95f };
		static const float k_damp[3]   = { 0.55f, 0.62f, 0.68f };
		float err = m3_clampf(measured_ev_err_stops, -4.0f, 4.0f);
		if (fabsf(err) > 0.08f) {
			float raw_step = err * k_damp[idx];
			float cap = k_max_ev[idx];
			ev_delta = m3_clampf(raw_step, -cap, cap);
		}
		/* High-contrast white-text highlight zero-clipping guard (keep bright * 2^ev <= 0.94) */
		if (ev_delta > 0.0f && measured_bright_frac > 0.01f) {
			float bf = m3_clampf(measured_bright_frac, 0.01f, 2.0f);
			if (bf >= 0.94f) {
				ev_delta = 0.0f;
			} else {
				float max_hi_ev = log2f(0.94f / bf);
				if (ev_delta > max_hi_ev) {
					ev_delta = (max_hi_ev > 0.0f) ? max_hi_ev : 0.0f;
				}
			}
		}
		ms->converge.last_ev_step_stops = ev_delta;
		if (fabsf(ev_delta) > ms->converge.max_abs_ev_step_stops) {
			ms->converge.max_abs_ev_step_stops = fabsf(ev_delta);
		}
		ms->converge.settle_frames_done++;
		if (ms->converge.settle_frames_done >= ms->converge.settle_target_frames) {
			ms->converge.converged = true;
		}
	}

	/* Log-space monotonic WB smoothing (zero frame-0 snap flash across cross-sensor switches) */
	if (measured_wb != NULL && isfinite(measured_wb[0]) && isfinite(measured_wb[2]) &&
	    measured_wb[0] >= 0.25f && measured_wb[2] >= 0.25f) {
		static const float k_wb_alpha[3]   = { 0.28f, 0.36f, 0.44f };
		static const float k_wb_max_log[3] = { 0.14f, 0.18f, 0.22f };
		float tr = m3_clampf(measured_wb[0], 0.40f, 6.00f);
		float tb = m3_clampf(measured_wb[2], 0.40f, 6.00f);
		float pr = (isfinite(ms->live_wb[0]) && ms->live_wb[0] >= 0.25f) ? ms->live_wb[0] : tr;
		float pb = (isfinite(ms->live_wb[2]) && ms->live_wb[2] >= 0.25f) ? ms->live_wb[2] : tb;
		float dr = m3_clampf(k_wb_alpha[idx] * logf(tr / pr), -k_wb_max_log[idx], k_wb_max_log[idx]);
		float db = m3_clampf(k_wb_alpha[idx] * logf(tb / pb), -k_wb_max_log[idx], k_wb_max_log[idx]);
		float nr = m3_clampf(pr * expf(dr), 0.40f, 6.00f);
		float nb = m3_clampf(pb * expf(db), 0.40f, 6.00f);
		float pct_r = fabsf(nr - pr) / pr * 100.0f;
		float pct_b = fabsf(nb - pb) / pb * 100.0f;
		float pct = (pct_r > pct_b) ? pct_r : pct_b;
		if (pct > ms->converge.max_wb_step_pct) {
			ms->converge.max_wb_step_pct = pct;
		}
		ms->live_wb[0] = nr;
		ms->live_wb[1] = 1.0f;
		ms->live_wb[2] = nb;
	}

	if (out_ev_delta_stops != NULL) *out_ev_delta_stops = ev_delta;
	if (out_wb != NULL) {
		out_wb[0] = ms->live_wb[0];
		out_wb[1] = ms->live_wb[1];
		out_wb[2] = ms->live_wb[2];
	}
	if (out_ae_gated != NULL) *out_ae_gated = ae_gated;
	return true;
}

static void
cam_zoom_ctrl_step_impl(struct cam_zoom_ctrl *zc, float requested_zoom, uint64_t now_ms,
    float cur_lux, float cur_cct, bool spectral_convert, const float cur_wb[3], float cur_drc,
    struct cam_zoom_decision *out)
{
	if (zc == NULL || out == NULL) return;
	memset(out, 0, sizeof(*out));

	float z = m3_clampf(requested_zoom, CAM_ZOOM_MIN, CAM_ZOOM_MAX);
	float wb_in[3] = {
		(cur_wb != NULL && isfinite(cur_wb[0]) && cur_wb[0] > 0.25f) ? cur_wb[0] : 1.0f,
		(cur_wb != NULL && isfinite(cur_wb[1]) && cur_wb[1] > 0.25f) ? cur_wb[1] : 1.0f,
		(cur_wb != NULL && isfinite(cur_wb[2]) && cur_wb[2] > 0.25f) ? cur_wb[2] : 1.0f,
	};
	float drc_in = (isfinite(cur_drc) && cur_drc >= 1.0f && cur_drc <= 3.0f) ? cur_drc : 1.0f;
	bool dark_scene = isfinite(cur_lux) && cur_lux >= 430.0f;
	if (zc->has_switched && now_ms < zc->last_switch_ms) {
		/* Non-monotonic clock jump: re-anchor epoch so dwell guard never permanently stalls */
		zc->last_switch_ms = now_ms;
	}
	bool dwell_ok = !zc->has_switched ||
	    ((now_ms - zc->last_switch_ms) >= CAM_ZOOM_MIN_DWELL_MS);

	uint32_t prev_sensor = zc->active_sensor;
	bool prev_isz = zc->isz_active;
	bool prev_in_trans = (zc->trans_total > 0u && zc->trans_step < zc->trans_total);
	float cur_ev_inflight = 1.0f;
	float cur_wb_inflight[3] = { wb_in[0], 1.0f, wb_in[2] };
	float cur_drc_inflight = drc_in;
	if (prev_in_trans) {
		float tp = (float)zc->trans_step / (float)zc->trans_total;
		float ap = tp * tp * (3.0f - 2.0f * tp);
		float sev = (isfinite(zc->start_ev_scale) && zc->start_ev_scale > 0.1f) ? zc->start_ev_scale : 1.0f;
		float sw0 = (isfinite(zc->start_wb[0]) && zc->start_wb[0] > 0.25f) ? zc->start_wb[0] : wb_in[0];
		float sw2 = (isfinite(zc->start_wb[2]) && zc->start_wb[2] > 0.25f) ? zc->start_wb[2] : wb_in[2];
		float sdrc = (isfinite(zc->start_drc) && zc->start_drc >= 1.0f && zc->start_drc <= 3.0f) ? zc->start_drc : drc_in;
		cur_ev_inflight = expf(logf(sev) * (1.0f - ap));
		cur_wb_inflight[0] = expf(logf(sw0) * (1.0f - ap) + logf(wb_in[0]) * ap);
		cur_wb_inflight[1] = 1.0f;
		cur_wb_inflight[2] = expf(logf(sw2) * (1.0f - ap) + logf(wb_in[2]) * ap);
		cur_drc_inflight = sdrc * (1.0f - ap) + drc_in * ap;
	}

	uint32_t want_sensor = prev_sensor;
	if (prev_sensor == 3u) {
		/* Currently Ultra-Wide (0.5x..0.99x): hand off to Main at >= 1.00x */
		if (z >= CAM_ZOOM_UW_TO_WIDE_THR) {
			if (dwell_ok) {
				want_sensor = 1u;
			} else {
				zc->hysteresis_blocked++;
			}
		}
	} else {
		/* Currently Main Wide (1.0x..10.0x): asymmetric hysteresis threshold */
		float down_thr = dark_scene ? CAM_ZOOM_WIDE_TO_UW_DARK_THR : CAM_ZOOM_WIDE_TO_UW_THR;
		if (z <= down_thr) {
			if (dwell_ok) {
				want_sensor = 3u;
			} else {
				zc->hysteresis_blocked++;
			}
		} else if (z < CAM_ZOOM_UW_TO_WIDE_THR) {
			/* Inside hysteresis deadband (0.94..1.00 or dark 0.65..1.00): keep Main steady */
			zc->hysteresis_blocked++;
		}
	}

	/* 2x ISZ optical crop band hysteresis on Main sensor (1.98x on, 1.90x off, capped <= 2.55x) */
	bool want_isz = prev_isz;
	if (want_sensor != 1u || z > 2.55f) {
		want_isz = false;
	} else if (!want_isz && z >= CAM_ZOOM_ISZ_ON_THR) {
		want_isz = true;
	} else if (want_isz && z <= CAM_ZOOM_ISZ_OFF_THR) {
		want_isz = false;
	}

	bool switched = (want_sensor != prev_sensor);
	if (switched) {
		float ev_ratio = cam_sensor_ev_ratio_ex(prev_sensor, prev_isz, want_sensor, want_isz);
		zc->active_sensor = want_sensor;
		zc->isz_active = want_isz;
		zc->last_switch_ms = now_ms;
		zc->has_switched = true;
		zc->switch_count++;
		zc->trans_step = 0u;
		zc->trans_total = CAM_ZOOM_TRANSITION_FRAMES;
		/* Fold in-flight EV scale when a rapid bounce interrupts an active transition */
		zc->start_ev_scale = prev_in_trans
		    ? m3_clampf(cur_ev_inflight * ev_ratio, 0.35f, 2.80f)
		    : ev_ratio;
		const float *wb_src = prev_in_trans ? cur_wb_inflight : wb_in;
		if (spectral_convert) {
			const struct cam_sensor_otp_cal *src_otp = (prev_sensor <= 3u && zc->sensor_otp[prev_sensor].valid)
			    ? &zc->sensor_otp[prev_sensor] : NULL;
			const struct cam_sensor_otp_cal *dst_otp = (want_sensor <= 3u && zc->sensor_otp[want_sensor].valid)
			    ? &zc->sensor_otp[want_sensor] : NULL;
			if (src_otp != NULL || dst_otp != NULL) {
				(void)cam_convert_wb_cross_sensor_otp(prev_sensor, want_sensor, cur_cct,
				    wb_src, src_otp, dst_otp, zc->start_wb);
			} else {
				(void)cam_convert_wb_cross_sensor(prev_sensor, want_sensor, cur_cct,
				    wb_src, zc->start_wb);
			}
		} else {
			zc->start_wb[0] = wb_src[0];
			zc->start_wb[1] = 1.0f;
			zc->start_wb[2] = wb_src[2];
		}
		zc->start_drc = prev_in_trans ? cur_drc_inflight : drc_in;
	} else if (want_sensor == 1u && want_isz != prev_isz) {
		/* Seamless 4-frame micro-ramp across OV50E40 1x binned <-> 2x ISZ QBC remosaic
		 * (keeps physical switch_count & sensor_switched untouched). */
		float ev_ratio = cam_sensor_ev_ratio_ex(1u, prev_isz, 1u, want_isz);
		zc->isz_active = want_isz;
		zc->trans_step = 0u;
		zc->trans_total = CAM_ZOOM_ISZ_TRANSITION_FRAMES;
		zc->start_ev_scale = prev_in_trans
		    ? m3_clampf(cur_ev_inflight * ev_ratio, 0.35f, 2.80f)
		    : ev_ratio;
		const float *wb_src = prev_in_trans ? cur_wb_inflight : wb_in;
		zc->start_wb[0] = wb_src[0];
		zc->start_wb[1] = 1.0f;
		zc->start_wb[2] = wb_src[2];
		zc->start_drc = prev_in_trans ? cur_drc_inflight : drc_in;
	} else {
		zc->isz_active = want_isz;
	}

	/* Smooth cubic-step log-domain AE/AWB/DRC ramp across lens/ISZ handoff */
	float alpha = 1.0f;
	bool in_trans = false;
	if (zc->trans_total > 0u && zc->trans_step < zc->trans_total) {
		in_trans = true;
		float t = (float)zc->trans_step / (float)zc->trans_total;
		alpha = t * t * (3.0f - 2.0f * t);
		zc->trans_step++;
	}

	out->active_sensor = zc->active_sensor;
	out->sensor_switched = switched;
	out->isz_active = zc->isz_active;
	out->requested_zoom = z;
	if (zc->active_sensor == 3u) {
		out->sensor_sub_zoom = m3_clampf(z / CAM_ZOOM_UW_BASE, 1.0f, 4.0f);
	} else {
		out->sensor_sub_zoom = m3_clampf(z / CAM_ZOOM_WIDE_BASE, 1.0f, CAM_ZOOM_MAX);
	}
	out->in_transition = in_trans;
	out->transition_alpha = alpha;
	if (!in_trans) {
		out->smooth_ev_scale = 1.0f;
		out->smooth_wb[0] = wb_in[0];
		out->smooth_wb[1] = 1.0f;
		out->smooth_wb[2] = wb_in[2];
		out->smooth_drc   = drc_in;
	} else {
		/* Geometric (log-domain) interpolation keeps EV steps perceptually uniform in stops
		 * and keeps AWB gains strictly on the log-Planckian locus without tint excursions. */
		float sev = (isfinite(zc->start_ev_scale) && zc->start_ev_scale > 0.1f) ? zc->start_ev_scale : 1.0f;
		float sw0 = (isfinite(zc->start_wb[0]) && zc->start_wb[0] > 0.25f) ? zc->start_wb[0] : wb_in[0];
		float sw2 = (isfinite(zc->start_wb[2]) && zc->start_wb[2] > 0.25f) ? zc->start_wb[2] : wb_in[2];
		float sdrc = (isfinite(zc->start_drc) && zc->start_drc >= 1.0f && zc->start_drc <= 3.0f) ? zc->start_drc : drc_in;
		out->smooth_ev_scale = expf(logf(sev) * (1.0f - alpha));
		out->smooth_wb[0] = expf(logf(sw0) * (1.0f - alpha) + logf(wb_in[0]) * alpha);
		out->smooth_wb[1] = 1.0f;
		out->smooth_wb[2] = expf(logf(sw2) * (1.0f - alpha) + logf(wb_in[2]) * alpha);
		out->smooth_drc   = sdrc * (1.0f - alpha) + drc_in * alpha;
	}
}

void
cam_zoom_ctrl_step(struct cam_zoom_ctrl *zc, float requested_zoom, uint64_t now_ms,
    float cur_lux, const float cur_wb[3], float cur_drc, struct cam_zoom_decision *out)
{
	cam_zoom_ctrl_step_impl(zc, requested_zoom, now_ms, cur_lux, 5000.0f, false,
	    cur_wb, cur_drc, out);
}

void
cam_zoom_ctrl_step_spectral(struct cam_zoom_ctrl *zc, float requested_zoom, uint64_t now_ms,
    float cur_lux, float cur_cct, const float cur_wb[3], float cur_drc,
    struct cam_zoom_decision *out)
{
	cam_zoom_ctrl_step_impl(zc, requested_zoom, now_ms, cur_lux, cur_cct, true,
	    cur_wb, cur_drc, out);
}

/* ============================================================================
 * 4. DNG 1.4 / ProRAW Standard Encapsulation & Structural Validator
 * ============================================================================ */

enum {
	TIFF_BYTE      = 1,
	TIFF_ASCII     = 2,
	TIFF_SHORT     = 3,
	TIFF_LONG      = 4,
	TIFF_RATIONAL  = 5,
	TIFF_SRATIONAL = 10,
	TIFF_DOUBLE    = 12,
};

struct dng_buf {
	uint8_t *data;
	size_t   len;
	size_t   cap;
	bool     oom;
};

static bool
dng_reserve(struct dng_buf *b, size_t need)
{
	if (b->oom) return false;
	if (need <= b->cap) return true;
	size_t ncap = b->cap ? b->cap : 4096u;
	while (ncap < need) {
		if (ncap > (SIZE_MAX >> 1)) {
			b->oom = true;
			return false;
		}
		ncap <<= 1;
	}
	uint8_t *p = (uint8_t *)realloc(b->data, ncap);
	if (p == NULL) {
		b->oom = true;
		return false;
	}
	b->data = p;
	b->cap = ncap;
	return true;
}

static void
dng_put_u16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void
dng_put_u32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void
dng_put_i32(uint8_t *p, int32_t v)
{
	dng_put_u32(p, (uint32_t)v);
}

static uint16_t
dng_rd_u16(const uint8_t *p)
{
	return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t
dng_rd_u32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int32_t
dng_rd_i32(const uint8_t *p)
{
	return (int32_t)dng_rd_u32(p);
}

static uint32_t
dng_append_bytes(struct dng_buf *b, const void *src, size_t n)
{
	/* Align auxiliary value blocks to 4-byte boundary per TIFF/DNG best practice */
	size_t pad = (4u - (b->len & 3u)) & 3u;
	if (!dng_reserve(b, b->len + pad + n)) return 0u;
	if (pad > 0u) {
		memset(b->data + b->len, 0, pad);
		b->len += pad;
	}
	uint32_t off = (uint32_t)b->len;
	if (n > 0u) {
		memcpy(b->data + b->len, src, n);
		b->len += n;
	}
	return off;
}

struct dng_ifd_entry {
	uint16_t tag;
	uint16_t type;
	uint32_t count;
	uint8_t  val_inline[4];
	bool     has_ext;
	const uint8_t *ext_ptr;
	size_t   ext_len;
	uint32_t ext_off;
};

static size_t
dng_type_size(uint16_t type)
{
	switch (type) {
	case TIFF_BYTE:
	case TIFF_ASCII:     return 1u;
	case TIFF_SHORT:     return 2u;
	case TIFF_LONG:      return 4u;
	case TIFF_RATIONAL:
	case TIFF_SRATIONAL:
	case TIFF_DOUBLE:    return 8u;
	default:             return 0u;
	}
}

static bool
dng_invert_3x3(const double m[9], double inv[9])
{
	double c00 =  (m[4] * m[8] - m[5] * m[7]);
	double c01 = -(m[3] * m[8] - m[5] * m[6]);
	double c02 =  (m[3] * m[7] - m[4] * m[6]);
	double c10 = -(m[1] * m[8] - m[2] * m[7]);
	double c11 =  (m[0] * m[8] - m[2] * m[6]);
	double c12 = -(m[0] * m[7] - m[1] * m[6]);
	double c20 =  (m[1] * m[5] - m[2] * m[4]);
	double c21 = -(m[0] * m[5] - m[2] * m[3]);
	double c22 =  (m[0] * m[4] - m[1] * m[3]);
	double det = m[0] * c00 + m[1] * c01 + m[2] * c02;
	if (!isfinite(det) || fabs(det) < 1e-4) {
		return false;
	}
	double id = 1.0 / det;
	inv[0] = c00 * id; inv[1] = c10 * id; inv[2] = c20 * id;
	inv[3] = c01 * id; inv[4] = c11 * id; inv[5] = c21 * id;
	inv[6] = c02 * id; inv[7] = c12 * id; inv[8] = c22 * id;
	for (int i = 0; i < 9; i++) {
		if (!isfinite(inv[i]) || fabs(inv[i]) > 10.0) return false;
	}
	return true;
}

static void
dng_compute_color_matrix_for_sensor(uint32_t sensor, float cct_k, const float ccm[3][3],
    bool has_ccm, double out_cm[9])
{
	/* Standard ICC sRGB -> CIE XYZ (D50 Bradford-adapted) */
	static const double k_srgb_to_xyz50[9] = {
		0.4360747, 0.3850649, 0.1430804,
		0.2225045, 0.7168786, 0.0606169,
		0.0139322, 0.0971045, 0.7141733,
	};
	/* Calibrated fallback XYZ_D50 -> OV50E40 camera RGB (derived from stock D65 CCM diag ~2.10/1.33/2.04) */
	static const double k_fallback_cm[9] = {
		 0.9120, -0.2850, -0.0920,
		-0.3710,  1.2140,  0.1450,
		-0.0680,  0.1940,  0.6820,
	};
	float eff_ccm[3][3];
	bool use_ccm = has_ccm;
	if (use_ccm) {
		memcpy(eff_ccm, ccm, sizeof(eff_ccm));
	} else {
		float stock9[9];
		if (cam_sensor_stock_ccm_at_cct(sensor, cct_k, stock9)) {
			for (int i = 0; i < 9; i++) {
				eff_ccm[i / 3][i % 3] = stock9[i];
			}
			use_ccm = true;
		}
	}
	if (use_ccm) {
		double prod[9];
		for (int r = 0; r < 3; r++) {
			for (int c = 0; c < 3; c++) {
				double s = 0.0;
				for (int k = 0; k < 3; k++) {
					s += k_srgb_to_xyz50[r * 3 + k] * (double)eff_ccm[k][c];
				}
				prod[r * 3 + c] = s;
			}
		}
		if (dng_invert_3x3(prod, out_cm)) {
			return;
		}
	}
	memcpy(out_cm, k_fallback_cm, sizeof(k_fallback_cm));
}

bool
cam_color_eval_dng_cm_to_srgb(const double dng_cm[9], const float raw_rgb[3],
    const float wb[3], float out_srgb[3])
{
	/* Exact inverse of ICC sRGB -> CIE XYZ (D50 Bradford-adapted) used in dng_compute_color_matrix_for_sensor */
	static const double k_srgb_to_xyz50[9] = {
		0.4360747, 0.3850649, 0.1430804,
		0.2225045, 0.7168786, 0.0606169,
		0.0139322, 0.0971045, 0.7141733,
	};
	if (dng_cm == NULL || raw_rgb == NULL || wb == NULL || out_srgb == NULL) {
		return false;
	}
	for (int i = 0; i < 3; i++) {
		if (!isfinite(raw_rgb[i]) || !isfinite(wb[i]) || raw_rgb[i] < 0.0f || wb[i] <= 0.0f) {
			return false;
		}
	}
	double cam_to_xyz50[9], xyz50_to_srgb[9];
	if (!dng_invert_3x3(dng_cm, cam_to_xyz50) || !dng_invert_3x3(k_srgb_to_xyz50, xyz50_to_srgb)) {
		return false;
	}
	double c[3] = {
		(double)raw_rgb[0] * (double)wb[0],
		(double)raw_rgb[1] * (double)wb[1],
		(double)raw_rgb[2] * (double)wb[2],
	};
	double xyz[3];
	for (int r = 0; r < 3; r++) {
		xyz[r] = cam_to_xyz50[r * 3 + 0] * c[0] +
		    cam_to_xyz50[r * 3 + 1] * c[1] +
		    cam_to_xyz50[r * 3 + 2] * c[2];
	}
	for (int r = 0; r < 3; r++) {
		double s = xyz50_to_srgb[r * 3 + 0] * xyz[0] +
		    xyz50_to_srgb[r * 3 + 1] * xyz[1] +
		    xyz50_to_srgb[r * 3 + 2] * xyz[2];
		if (!isfinite(s) || s < 0.0) s = 0.0;
		if (s > 1.0) s = 1.0;
		out_srgb[r] = (float)s;
	}
	return true;
}

static void
dng_pack_srational9(const double m[9], uint8_t out[72])
{
	for (int i = 0; i < 9; i++) {
		double v = isfinite(m[i]) ? m[i] : 0.0;
		if (v < -100.0) v = -100.0;
		else if (v > 100.0) v = 100.0;
		int32_t num = (int32_t)llround(v * 10000.0);
		dng_put_i32(out + i * 8, num);
		dng_put_i32(out + i * 8 + 4, 10000);
	}
}

static void
dng_pack_cfa(uint32_t bayer, uint8_t cfa[4])
{
	/* TIFF/EP CFAPattern: 0=Red, 1=Green, 2=Blue */
	switch (bayer & 3u) {
	case 0u: cfa[0] = 0; cfa[1] = 1; cfa[2] = 1; cfa[3] = 2; break; /* RGGB */
	case 1u: cfa[0] = 1; cfa[1] = 0; cfa[2] = 2; cfa[3] = 1; break; /* GRBG */
	case 2u: cfa[0] = 1; cfa[1] = 2; cfa[2] = 0; cfa[3] = 1; break; /* GBRG (OV02F10) */
	default: cfa[0] = 2; cfa[1] = 1; cfa[2] = 1; cfa[3] = 0; break; /* BGGR (OV16A1Q) */
	}
}

static bool
dng_write_ifd(struct dng_buf *b, struct dng_ifd_entry *ents, uint32_t nents, uint32_t *ifd_off_out)
{
	/* Sort entries in strictly ascending tag order (mandatory TIFF 6.0 / DNG 1.4 rule) */
	for (uint32_t a = 0u; a < nents; a++) {
		for (uint32_t c = a + 1u; c < nents; c++) {
			if (ents[c].tag < ents[a].tag) {
				struct dng_ifd_entry tmp = ents[a];
				ents[a] = ents[c];
				ents[c] = tmp;
			}
		}
	}
	/* Align IFD start to 4-byte boundary */
	size_t pad = (4u - (b->len & 3u)) & 3u;
	size_t ifd_sz = 2u + (size_t)nents * 12u + 4u;
	if (!dng_reserve(b, b->len + pad + ifd_sz)) return false;
	if (pad > 0u) {
		memset(b->data + b->len, 0, pad);
		b->len += pad;
	}
	uint32_t ifd_off = (uint32_t)b->len;
	if (ifd_off_out != NULL) *ifd_off_out = ifd_off;
	/* Reserve IFD table space */
	memset(b->data + ifd_off, 0, ifd_sz);
	b->len += ifd_sz;

	/* Append external value payloads after IFD table */
	for (uint32_t i = 0u; i < nents; i++) {
		if (ents[i].has_ext) {
			ents[i].ext_off = dng_append_bytes(b, ents[i].ext_ptr, ents[i].ext_len);
			if (b->oom) return false;
		}
	}

	/* Populate IFD entries */
	uint8_t *p = b->data + ifd_off;
	dng_put_u16(p, (uint16_t)nents);
	p += 2;
	for (uint32_t i = 0u; i < nents; i++) {
		dng_put_u16(p + 0, ents[i].tag);
		dng_put_u16(p + 2, ents[i].type);
		dng_put_u32(p + 4, ents[i].count);
		if (ents[i].has_ext) {
			dng_put_u32(p + 8, ents[i].ext_off);
		} else {
			memcpy(p + 8, ents[i].val_inline, 4u);
		}
		p += 12;
	}
	dng_put_u32(p, 0u); /* next IFD offset = 0 */
	return true;
}

static struct dng_ifd_entry
mk_short1(uint16_t tag, uint16_t v)
{
	struct dng_ifd_entry e;
	memset(&e, 0, sizeof(e));
	e.tag = tag; e.type = TIFF_SHORT; e.count = 1u;
	dng_put_u16(e.val_inline, v);
	return e;
}

static struct dng_ifd_entry
mk_short2(uint16_t tag, uint16_t v0, uint16_t v1)
{
	struct dng_ifd_entry e;
	memset(&e, 0, sizeof(e));
	e.tag = tag; e.type = TIFF_SHORT; e.count = 2u;
	dng_put_u16(e.val_inline, v0);
	dng_put_u16(e.val_inline + 2, v1);
	return e;
}

static struct dng_ifd_entry
mk_long1(uint16_t tag, uint32_t v)
{
	struct dng_ifd_entry e;
	memset(&e, 0, sizeof(e));
	e.tag = tag; e.type = TIFF_LONG; e.count = 1u;
	dng_put_u32(e.val_inline, v);
	return e;
}

static struct dng_ifd_entry
mk_bytes4(uint16_t tag, uint16_t type, const uint8_t v[4])
{
	struct dng_ifd_entry e;
	memset(&e, 0, sizeof(e));
	e.tag = tag; e.type = type; e.count = 4u;
	memcpy(e.val_inline, v, 4u);
	return e;
}

static struct dng_ifd_entry
mk_ext(uint16_t tag, uint16_t type, uint32_t count, const void *ptr, size_t len)
{
	struct dng_ifd_entry e;
	memset(&e, 0, sizeof(e));
	e.tag = tag; e.type = type; e.count = count;
	if (len <= 4u) {
		memcpy(e.val_inline, ptr, len);
	} else {
		e.has_ext = true;
		e.ext_ptr = (const uint8_t *)ptr;
		e.ext_len = len;
	}
	return e;
}

bool
cam_dng_encode_raw10_ex(const struct cam_dng_params *p, const struct cam_dng_ext_meta *ext,
    uint8_t **out_buf, size_t *out_size)
{
	if (p == NULL || p->frame == NULL || p->raw10 == NULL || out_buf == NULL || out_size == NULL) {
		return false;
	}
	const struct redwood_camera_frame *f = p->frame;
	if (f->width < 4u || f->height < 4u || f->width > 16384u || f->height > 16384u ||
	    (f->width & 3u) != 0u || (f->height & 1u) != 0u) {
		return false;
	}
	uint64_t min_stride64 = ((uint64_t)f->width * 5ULL) / 4ULL;
	uint64_t raw_need64 = (uint64_t)f->stride * (uint64_t)f->height;
	if ((uint64_t)f->stride < min_stride64 || (uint64_t)p->raw10_bytes < raw_need64 ||
	    (uint64_t)f->width * (uint64_t)f->height > (64ULL * 1024ULL * 1024ULL)) {
		return false;
	}

	uint32_t crop_x = 0u, crop_y = 0u;
	uint32_t crop_w = f->width, crop_h = f->height;
	if (ext != NULL && ext->has_crop) {
		if (ext->crop_w < 4u || ext->crop_h < 4u ||
		    (ext->crop_x & 1u) != 0u || (ext->crop_y & 1u) != 0u ||
		    (ext->crop_w & 1u) != 0u || (ext->crop_h & 1u) != 0u ||
		    (uint64_t)ext->crop_x + (uint64_t)ext->crop_w > (uint64_t)f->width ||
		    (uint64_t)ext->crop_y + (uint64_t)ext->crop_h > (uint64_t)f->height) {
			return false;
		}
		crop_x = ext->crop_x;
		crop_y = ext->crop_y;
		crop_w = ext->crop_w;
		crop_h = ext->crop_h;
	}

	const bool is_isz_2x = (f->sensor == 1u && ext != NULL && ext->isz_2x);

	/* Per-sensor NX789J stock optical & model specs (incl. OV50E40 2x ISZ optical crop) */
	const char *unique_model = is_isz_2x ? "NX789J OV50E40 2x ISZ" : "NX789J OV50E40 Wide";
	uint32_t focal_num = 543u, fnum_num = 188u;
	uint16_t focal_35 = is_isz_2x ? 48u : 24u;
	double base_shot_s = is_isz_2x ? 3.2e-5 : 1.8e-5;
	double base_read_o = is_isz_2x ? 4.5e-7 : 2.5e-7;
	if (f->sensor == 3u) {
		unique_model = "NX789J OV50D40 UltraWide";
		focal_num = 216u; fnum_num = 220u; focal_35 = 13u;
		base_shot_s = 2.9e-5; base_read_o = 3.8e-7;
	} else if (f->sensor == 2u) {
		unique_model = "NX789J OV16A1Q Front";
		focal_num = 354u; fnum_num = 200u; focal_35 = 26u;
		base_shot_s = 4.6e-5; base_read_o = 6.5e-7;
	} else if (f->sensor == 0u) {
		unique_model = "NX789J OV02F10 Macro";
		focal_num = 197u; fnum_num = 240u; focal_35 = 28u;
		base_shot_s = 3.5e-5; base_read_o = 5.0e-7;
	}

	const char *make_str = "Nubia";
	const char *model_str = "RedMagic 10 Pro (NX789J)";
	const char *sw_str = "HakiOS Camera M3";
	char dt_safe[20];
	const char *dt_str = "2026:12:04 12:00:00";
	if (p->datetime[0] != '\0') {
		size_t dt_len = 0u;
		while (dt_len < sizeof(p->datetime) - 1u && p->datetime[dt_len] != '\0') {
			dt_safe[dt_len] = p->datetime[dt_len];
			dt_len++;
		}
		dt_safe[dt_len] = '\0';
		dt_str = dt_safe;
	}

	uint8_t cfa[4];
	dng_pack_cfa(f->bayer, cfa);
	uint8_t dng_ver[4] = { 1u, 4u, 0u, 0u };
	uint16_t orient = (p->exif_orientation >= 1 && p->exif_orientation <= 8) ?
	    (uint16_t)p->exif_orientation : 6u;

	uint32_t black = (f->black <= 512u) ? f->black : 64u;
	uint8_t black4[16];
	for (int i = 0; i < 4; i++) dng_put_u32(black4 + i * 4, black);

	uint8_t crop_org[8];
	dng_put_u32(crop_org + 0, crop_x);
	dng_put_u32(crop_org + 4, crop_y);
	uint8_t crop_sz[8];
	dng_put_u32(crop_sz + 0, crop_w);
	dng_put_u32(crop_sz + 4, crop_h);

	uint8_t active_area[16];
	dng_put_u32(active_area + 0,  0u);
	dng_put_u32(active_area + 4,  0u);
	dng_put_u32(active_area + 8,  f->height);
	dng_put_u32(active_area + 12, f->width);

	/* ColorMatrix2 (D65) & ColorMatrix1 (StdA 2856K): use verbatim per-sensor Stock Chromatix 2856K
	 * for ColorMatrix1 even when caller supplies a live/D65 CCM (eliminates heuristic 1.04x/0.94x drift). */
	double cm2[9], cm1[9];
	dng_compute_color_matrix_for_sensor(f->sensor, 6500.0f, p->ccm, p->has_ccm, cm2);
	dng_compute_color_matrix_for_sensor(f->sensor, 2856.0f, p->ccm, false, cm1);
	uint8_t cm1_raw[72], cm2_raw[72], cal_id_raw[72];
	dng_pack_srational9(cm1, cm1_raw);
	dng_pack_srational9(cm2, cm2_raw);
	static const double k_id9[9] = { 1, 0, 0,  0, 1, 0,  0, 0, 1 };
	dng_pack_srational9(k_id9, cal_id_raw);

	uint8_t analog_bal[24];
	for (int i = 0; i < 3; i++) {
		dng_put_u32(analog_bal + i * 8, 10000u);
		dng_put_u32(analog_bal + i * 8 + 4, 10000u);
	}

	float wr = (isfinite(p->wb[0]) && p->wb[0] > 0.2f && p->wb[0] < 8.0f) ? p->wb[0] : 1.80f;
	float wg = (isfinite(p->wb[1]) && p->wb[1] > 0.2f && p->wb[1] < 8.0f) ? p->wb[1] : 1.00f;
	float wb = (isfinite(p->wb[2]) && p->wb[2] > 0.2f && p->wb[2] < 8.0f) ? p->wb[2] : 1.60f;
	double asn[3] = { (double)wg / (double)wr, 1.0, (double)wg / (double)wb };
	uint8_t asn_raw[24];
	for (int i = 0; i < 3; i++) {
		uint32_t num = (uint32_t)llround(m3_clampf((float)asn[i], 0.05f, 10.0f) * 100000.0f);
		dng_put_u32(asn_raw + i * 8, num);
		dng_put_u32(asn_raw + i * 8 + 4, 100000u);
	}

	uint8_t base_ev_raw[8];
	dng_put_i32(base_ev_raw + 0, (int32_t)llround((double)m3_clampf(p->baseline_ev, -6.0f, 6.0f) * 1000.0));
	dng_put_i32(base_ev_raw + 4, 1000);

	/* Live ISO-scaled DNG 1.4 NoiseProfile (6 IEEE-754 LE doubles: [S_r, O_r, S_g, O_g, S_b, O_b]) */
	double gain_x = (f->gain_unity > 0u && f->gain > 0u) ? ((double)f->gain / (double)f->gain_unity) : 1.0;
	if (!isfinite(gain_x) || gain_x < 1.0) gain_x = 1.0;
	if (gain_x > 1024.0) gain_x = 1024.0;
	double shot_s = base_shot_s * gain_x;
	double read_o = base_read_o * gain_x * gain_x;
	double np[6] = { shot_s * 1.10, read_o, shot_s, read_o, shot_s * 1.15, read_o };
	uint8_t np_raw[48];
	memcpy(np_raw, np, sizeof(np_raw));

	/* EXIF values */
	uint64_t line_ns = (f->line_ns > 0u) ? (uint64_t)f->line_ns : 5333ULL;
	uint64_t exp_ns = (uint64_t)f->exposure_lines * line_ns;
	if (exp_ns < 1000ULL) exp_ns = 10000000ULL;
	uint64_t exp_us64 = exp_ns / 1000ULL;
	if (exp_us64 < 1ULL) exp_us64 = 1ULL;
	if (exp_us64 > 60000000ULL) exp_us64 = 60000000ULL;
	uint32_t exp_us = (uint32_t)exp_us64;
	uint8_t exp_rat[8], fnum_rat[8], focal_rat[8];
	dng_put_u32(exp_rat + 0, exp_us);
	dng_put_u32(exp_rat + 4, 1000000u);
	dng_put_u32(fnum_rat + 0, fnum_num);
	dng_put_u32(fnum_rat + 4, 100u);
	dng_put_u32(focal_rat + 0, focal_num);
	dng_put_u32(focal_rat + 4, 100u);
	uint32_t iso_val = (uint32_t)llround(100.0 * gain_x);
	if (iso_val < 50u) iso_val = 50u;
	if (iso_val > 65535u) iso_val = 65535u;
	static const uint8_t exif_ver[4] = { '0', '2', '3', '2' };

	/* Compute uncompressed 16-bit strip byte size */
	uint64_t strip_bytes_u64 = (uint64_t)f->width * (uint64_t)f->height * 2ULL;
	if (strip_bytes_u64 == 0ULL || strip_bytes_u64 > 0x3FFFFFFFULL) {
		return false;
	}
	uint32_t strip_bytes = (uint32_t)strip_bytes_u64;

	struct dng_buf buf;
	memset(&buf, 0, sizeof(buf));
	if (!dng_reserve(&buf, 4096u + (size_t)strip_bytes)) {
		free(buf.data);
		return false;
	}
	/* 8-byte TIFF little-endian header; patch IFD0 offset after ExifIFD */
	buf.data[0] = 'I'; buf.data[1] = 'I';
	dng_put_u16(buf.data + 2, 42u);
	dng_put_u32(buf.data + 4, 0u);
	buf.len = 8u;

	/* Write ExifIFD first so its file offset is known for IFD0 tag 34665 */
	struct dng_ifd_entry exif_ents[6];
	uint32_t nex = 0u;
	exif_ents[nex++] = mk_ext(33434u, TIFF_RATIONAL, 1u, exp_rat, 8u);
	exif_ents[nex++] = mk_ext(33437u, TIFF_RATIONAL, 1u, fnum_rat, 8u);
	exif_ents[nex++] = mk_short1(34855u, (uint16_t)iso_val);
	exif_ents[nex++] = mk_bytes4(36864u, TIFF_BYTE, exif_ver);
	exif_ents[nex++] = mk_ext(37386u, TIFF_RATIONAL, 1u, focal_rat, 8u);
	exif_ents[nex++] = mk_short1(41989u, focal_35);
	uint32_t exif_off = 0u;
	if (!dng_write_ifd(&buf, exif_ents, nex, &exif_off)) {
		free(buf.data);
		return false;
	}

	/* Build IFD0 with 37 tags (StripOffsets tag 273 patched after IFD0 write) */
	struct dng_ifd_entry ifd0[40];
	uint32_t n0 = 0u;
	ifd0[n0++] = mk_long1(254u, 0u);
	ifd0[n0++] = mk_long1(256u, f->width);
	ifd0[n0++] = mk_long1(257u, f->height);
	ifd0[n0++] = mk_short1(258u, 16u);
	ifd0[n0++] = mk_short1(259u, 1u);
	ifd0[n0++] = mk_short1(262u, 32803u); /* CFA */
	ifd0[n0++] = mk_ext(271u, TIFF_ASCII, (uint32_t)strlen(make_str) + 1u, make_str, strlen(make_str) + 1u);
	ifd0[n0++] = mk_ext(272u, TIFF_ASCII, (uint32_t)strlen(model_str) + 1u, model_str, strlen(model_str) + 1u);
	ifd0[n0++] = mk_long1(273u, 0u); /* StripOffsets placeholder */
	ifd0[n0++] = mk_short1(274u, orient);
	ifd0[n0++] = mk_short1(277u, 1u);
	ifd0[n0++] = mk_long1(278u, f->height);
	ifd0[n0++] = mk_long1(279u, strip_bytes);
	ifd0[n0++] = mk_short1(284u, 1u);
	ifd0[n0++] = mk_ext(305u, TIFF_ASCII, (uint32_t)strlen(sw_str) + 1u, sw_str, strlen(sw_str) + 1u);
	ifd0[n0++] = mk_ext(306u, TIFF_ASCII, (uint32_t)strlen(dt_str) + 1u, dt_str, strlen(dt_str) + 1u);
	ifd0[n0++] = mk_short2(33421u, 2u, 2u);
	ifd0[n0++] = mk_bytes4(33422u, TIFF_BYTE, cfa);
	ifd0[n0++] = mk_long1(34665u, exif_off);
	ifd0[n0++] = mk_bytes4(50706u, TIFF_BYTE, dng_ver);
	ifd0[n0++] = mk_bytes4(50707u, TIFF_BYTE, dng_ver);
	ifd0[n0++] = mk_ext(50708u, TIFF_ASCII, (uint32_t)strlen(unique_model) + 1u, unique_model, strlen(unique_model) + 1u);
	ifd0[n0++] = mk_short2(50713u, 2u, 2u);
	ifd0[n0++] = mk_ext(50714u, TIFF_LONG, 4u, black4, sizeof(black4));
	ifd0[n0++] = mk_long1(50717u, 1023u);
	ifd0[n0++] = mk_ext(50719u, TIFF_LONG, 2u, crop_org, sizeof(crop_org));
	ifd0[n0++] = mk_ext(50720u, TIFF_LONG, 2u, crop_sz, sizeof(crop_sz));
	ifd0[n0++] = mk_ext(50721u, TIFF_SRATIONAL, 9u, cm1_raw, sizeof(cm1_raw));
	ifd0[n0++] = mk_ext(50722u, TIFF_SRATIONAL, 9u, cm2_raw, sizeof(cm2_raw));
	ifd0[n0++] = mk_ext(50723u, TIFF_SRATIONAL, 9u, cal_id_raw, sizeof(cal_id_raw));
	ifd0[n0++] = mk_ext(50727u, TIFF_RATIONAL, 3u, analog_bal, sizeof(analog_bal));
	ifd0[n0++] = mk_ext(50728u, TIFF_RATIONAL, 3u, asn_raw, sizeof(asn_raw));
	ifd0[n0++] = mk_ext(50730u, TIFF_SRATIONAL, 1u, base_ev_raw, sizeof(base_ev_raw));
	ifd0[n0++] = mk_short1(50778u, 17u); /* Standard Light A */
	ifd0[n0++] = mk_short1(50779u, 21u); /* D65 */
	ifd0[n0++] = mk_ext(50829u, TIFF_LONG, 4u, active_area, sizeof(active_area));
	ifd0[n0++] = mk_ext(51041u, TIFF_DOUBLE, 6u, np_raw, sizeof(np_raw));

	uint32_t ifd0_off = 0u;
	if (!dng_write_ifd(&buf, ifd0, n0, &ifd0_off)) {
		free(buf.data);
		return false;
	}
	dng_put_u32(buf.data + 4, ifd0_off);

	/* Align pixel strip to 16-byte boundary and unpack MIPI RAW10 -> 16-bit LE linear CFA */
	size_t strip_pad = (16u - (buf.len & 15u)) & 15u;
	if (!dng_reserve(&buf, buf.len + strip_pad + (size_t)strip_bytes)) {
		free(buf.data);
		return false;
	}
	if (strip_pad > 0u) {
		memset(buf.data + buf.len, 0, strip_pad);
		buf.len += strip_pad;
	}
	uint32_t strip_off = (uint32_t)buf.len;

	/* Patch StripOffsets (tag 273) inside IFD0 */
	bool patched_strip = false;
	for (uint32_t i = 0u; i < n0; i++) {
		size_t eoff = (size_t)ifd0_off + 2u + (size_t)i * 12u;
		if (dng_rd_u16(buf.data + eoff) == 273u) {
			dng_put_u32(buf.data + eoff + 8u, strip_off);
			patched_strip = true;
			break;
		}
	}
	if (!patched_strip) {
		free(buf.data);
		return false;
	}

	uint8_t *dst = buf.data + strip_off;
	for (uint32_t y = 0u; y < f->height; y++) {
		const uint8_t *s = p->raw10 + (size_t)y * f->stride;
		uint8_t *d = dst + (size_t)y * (size_t)f->width * 2u;
		for (uint32_t x = 0u; x < f->width; x += 4u) {
			uint8_t b4 = s[4];
			uint16_t p0 = (uint16_t)(((uint16_t)s[0] << 2) | ((b4 >> 0) & 0x03u));
			uint16_t p1 = (uint16_t)(((uint16_t)s[1] << 2) | ((b4 >> 2) & 0x03u));
			uint16_t p2 = (uint16_t)(((uint16_t)s[2] << 2) | ((b4 >> 4) & 0x03u));
			uint16_t p3 = (uint16_t)(((uint16_t)s[3] << 2) | ((b4 >> 6) & 0x03u));
			dng_put_u16(d + 0, p0);
			dng_put_u16(d + 2, p1);
			dng_put_u16(d + 4, p2);
			dng_put_u16(d + 6, p3);
			s += 5;
			d += 8;
		}
	}
	buf.len += (size_t)strip_bytes;

	*out_buf = buf.data;
	*out_size = buf.len;
	return true;
}

bool
cam_dng_encode_raw10(const struct cam_dng_params *p, uint8_t **out_buf, size_t *out_size)
{
	return cam_dng_encode_raw10_ex(p, NULL, out_buf, out_size);
}

bool
cam_dng_write_file(const struct cam_dng_params *p, const char *path, size_t *bytes_written_out)
{
	if (path == NULL || path[0] == '\0') return false;
	uint8_t *buf = NULL;
	size_t sz = 0u;
	if (!cam_dng_encode_raw10(p, &buf, &sz)) {
		return false;
	}
	FILE *fp = fopen(path, "wb");
	if (fp == NULL) {
		free(buf);
		return false;
	}
	size_t nw = fwrite(buf, 1u, sz, fp);
	int rc_close = fclose(fp);
	free(buf);
	if (nw != sz || rc_close != 0) {
		return false;
	}
	if (bytes_written_out != NULL) *bytes_written_out = sz;
	return true;
}

static bool
dng_validate_ifd_table(const uint8_t *buf, size_t len, uint32_t ifd_off,
    uint32_t *count_out, bool is_exif, struct cam_dng_verify_info *info, uint32_t *exif_off_out)
{
	if ((size_t)ifd_off + 6u > len) return false;
	uint16_t cnt = dng_rd_u16(buf + ifd_off);
	if (cnt == 0u || (size_t)ifd_off + 2u + (size_t)cnt * 12u + 4u > len) return false;
	if (count_out != NULL) *count_out = cnt;

	int32_t prev_tag = -1;
	for (uint32_t i = 0u; i < cnt; i++) {
		size_t eoff = (size_t)ifd_off + 2u + (size_t)i * 12u;
		uint16_t tag = dng_rd_u16(buf + eoff + 0);
		uint16_t type = dng_rd_u16(buf + eoff + 2);
		uint32_t n = dng_rd_u32(buf + eoff + 4);
		if ((int32_t)tag <= prev_tag) {
			return false; /* TIFF 6.0 strictly ascending tag order violation */
		}
		prev_tag = (int32_t)tag;
		size_t tsz = dng_type_size(type);
		if (tsz == 0u || n == 0u) return false;
		uint64_t bytes = (uint64_t)tsz * (uint64_t)n;
		const uint8_t *valp = buf + eoff + 8u;
		if (bytes > 4ULL) {
			uint32_t off = dng_rd_u32(valp);
			if ((uint64_t)off + bytes > (uint64_t)len) return false;
			valp = buf + off;
		}
		if (info == NULL) continue;
		if (!is_exif) {
			switch (tag) {
			case 256u: info->width = dng_rd_u32(valp); break;
			case 257u: info->height = dng_rd_u32(valp); break;
			case 258u: info->bits_per_sample = dng_rd_u16(valp); break;
			case 262u: info->photometric = dng_rd_u16(valp); break;
			case 273u: info->strip_offset = dng_rd_u32(valp); break;
			case 279u: info->strip_bytes = dng_rd_u32(valp); break;
			case 33422u: if (n == 4u) memcpy(info->cfa_pattern, valp, 4u); break;
			case 34665u: if (exif_off_out != NULL) *exif_off_out = dng_rd_u32(valp); break;
			case 50706u: if (n == 4u) memcpy(info->dng_version, valp, 4u); break;
			case 50708u:
				if (type == TIFF_ASCII && n > 0u) {
					size_t cp = n < sizeof(info->unique_model) ? (size_t)n : (sizeof(info->unique_model) - 1u);
					memcpy(info->unique_model, valp, cp);
					info->unique_model[cp] = '\0';
				}
				break;
			case 50714u:
				if (n == 4u && type == TIFF_LONG) {
					for (int k = 0; k < 4; k++) info->black_level[k] = dng_rd_u32(valp + k * 4);
				}
				break;
			case 50717u: info->white_level = dng_rd_u32(valp); break;
			case 50719u:
				if (n == 2u && type == TIFF_LONG) {
					info->default_crop_origin[0] = dng_rd_u32(valp + 0);
					info->default_crop_origin[1] = dng_rd_u32(valp + 4);
				}
				break;
			case 50720u:
				if (n == 2u && type == TIFF_LONG) {
					info->default_crop_size[0] = dng_rd_u32(valp + 0);
					info->default_crop_size[1] = dng_rd_u32(valp + 4);
				}
				break;
			case 50721u:
				info->has_color_matrix1 = (n == 9u && type == TIFF_SRATIONAL);
				if (info->has_color_matrix1) {
					for (int k = 0; k < 9; k++) {
						int32_t num = dng_rd_i32(valp + k * 8);
						int32_t den = dng_rd_i32(valp + k * 8 + 4);
						info->color_matrix1[k] = den ? (double)num / (double)den : 0.0;
					}
				}
				break;
			case 50722u:
				info->has_color_matrix2 = (n == 9u && type == TIFF_SRATIONAL);
				if (info->has_color_matrix2) {
					for (int k = 0; k < 9; k++) {
						int32_t num = dng_rd_i32(valp + k * 8);
						int32_t den = dng_rd_i32(valp + k * 8 + 4);
						info->color_matrix2[k] = den ? (double)num / (double)den : 0.0;
					}
				}
				break;
			case 50728u:
				if (n == 3u && type == TIFF_RATIONAL) {
					for (int k = 0; k < 3; k++) {
						uint32_t num = dng_rd_u32(valp + k * 8);
						uint32_t den = dng_rd_u32(valp + k * 8 + 4);
						info->as_shot_neutral[k] = den ? (double)num / (double)den : 0.0;
					}
				}
				break;
			case 51041u:
				info->has_noise_profile = (n == 6u && type == TIFF_DOUBLE);
				if (info->has_noise_profile) {
					memcpy(info->noise_profile, valp, sizeof(info->noise_profile));
				}
				break;
			default: break;
			}
		} else {
			switch (tag) {
			case 33434u: {
				uint32_t num = dng_rd_u32(valp), den = dng_rd_u32(valp + 4);
				info->exposure_sec = den ? (double)num / (double)den : 0.0;
				break;
			}
			case 33437u: {
				uint32_t num = dng_rd_u32(valp), den = dng_rd_u32(valp + 4);
				info->fnumber = den ? (double)num / (double)den : 0.0;
				break;
			}
			case 34855u: info->iso = dng_rd_u16(valp); break;
			case 37386u: {
				uint32_t num = dng_rd_u32(valp), den = dng_rd_u32(valp + 4);
				info->focal_mm = den ? (double)num / (double)den : 0.0;
				break;
			}
			case 41989u: info->focal_35mm = dng_rd_u16(valp); break;
			default: break;
			}
		}
	}
	(void)dng_rd_i32;
	return true;
}

bool
cam_dng_validate_buffer(const uint8_t *buf, size_t len, struct cam_dng_verify_info *info_out)
{
	if (buf == NULL || len < 64u) return false;
	if (buf[0] != 'I' || buf[1] != 'I' || dng_rd_u16(buf + 2) != 42u) return false;
	uint32_t ifd0_off = dng_rd_u32(buf + 4);

	struct cam_dng_verify_info info;
	memset(&info, 0, sizeof(info));
	uint32_t exif_off = 0u;
	if (!dng_validate_ifd_table(buf, len, ifd0_off, &info.ifd0_tag_count, false, &info, &exif_off)) {
		return false;
	}
	if (exif_off == 0u ||
	    !dng_validate_ifd_table(buf, len, exif_off, &info.exif_tag_count, true, &info, NULL)) {
		return false;
	}
	if (info.width == 0u || info.height == 0u || info.bits_per_sample != 16u ||
	    info.photometric != 32803u || info.white_level != 1023u ||
	    info.dng_version[0] != 1u || info.dng_version[1] != 4u ||
	    !info.has_color_matrix1 || !info.has_color_matrix2 || !info.has_noise_profile) {
		return false;
	}
	if (info.default_crop_size[0] > 0u && info.default_crop_size[1] > 0u) {
		if ((uint64_t)info.default_crop_origin[0] + (uint64_t)info.default_crop_size[0] > (uint64_t)info.width ||
		    (uint64_t)info.default_crop_origin[1] + (uint64_t)info.default_crop_size[1] > (uint64_t)info.height) {
			return false;
		}
	}
	uint64_t expected_strip = (uint64_t)info.width * (uint64_t)info.height * 2ULL;
	if (info.strip_bytes != expected_strip ||
	    (uint64_t)info.strip_offset + (uint64_t)info.strip_bytes > (uint64_t)len) {
		return false;
	}
	if (info_out != NULL) *info_out = info;
	return true;
}

/* ============================================================================
 * 5. Gyro-Guided Panorama Strip Capture & Feather-Blended NV12 Stitcher
 * ============================================================================ */

void
cam_pano_init(struct cam_pano_ctx *ctx)
{
	if (ctx == NULL) return;
	memset(ctx, 0, sizeof(*ctx));
	ctx->state = CAM_PANO_IDLE;
}

void
cam_pano_destroy(struct cam_pano_ctx *ctx)
{
	if (ctx == NULL) return;
	free(ctx->canvas_y);
	free(ctx->canvas_uv);
	memset(ctx, 0, sizeof(*ctx));
	ctx->state = CAM_PANO_IDLE;
}

bool
cam_pano_start(struct cam_pano_ctx *ctx, uint32_t frame_w, uint32_t frame_h,
    float hfov_deg, uint32_t max_canvas_w, float max_pan_deg)
{
	if (ctx == NULL || frame_w < 128u || frame_h < 96u ||
	    frame_w > 8192u || frame_h > 8192u ||
	    (frame_w & 1u) != 0u || (frame_h & 1u) != 0u) {
		return false;
	}
	cam_pano_destroy(ctx);

	if (max_canvas_w == 0u || max_canvas_w > CAM_PANO_MAX_CANVAS_W) {
		max_canvas_w = CAM_PANO_MAX_CANVAS_W;
	}
	max_canvas_w &= ~1u;
	if (max_canvas_w < 256u) max_canvas_w = 256u;

	uint32_t v_margin = (frame_h / 16u) & ~1u;
	if (v_margin < 4u) v_margin = 4u;
	uint32_t canvas_h = (frame_h - 2u * v_margin) & ~1u;
	if (canvas_h < 64u) {
		v_margin = 0u;
		canvas_h = frame_h;
	}
	uint64_t cy_bytes64 = (uint64_t)max_canvas_w * (uint64_t)canvas_h;
	uint64_t cuv_bytes64 = (uint64_t)max_canvas_w * (uint64_t)(canvas_h / 2u);
	if (cy_bytes64 + cuv_bytes64 > (64ULL * 1024ULL * 1024ULL)) {
		return false;
	}

	uint8_t *cy = (uint8_t *)calloc((size_t)max_canvas_w, (size_t)canvas_h);
	uint8_t *cuv = (uint8_t *)malloc((size_t)cuv_bytes64);
	if (cy == NULL || cuv == NULL) {
		free(cy);
		free(cuv);
		return false;
	}
	memset(cuv, 128, (size_t)max_canvas_w * (size_t)(canvas_h / 2u));

	float hfov = m3_clampf(hfov_deg, 25.0f, 130.0f);
	float half_rad = (float)(0.5 * (double)hfov * M_PI / 180.0);
	ctx->focal_px = (0.5f * (float)frame_w) / tanf(half_rad);
	ctx->frame_w = frame_w;
	ctx->frame_h = frame_h;
	ctx->max_canvas_w = max_canvas_w;
	ctx->canvas_h = canvas_h;
	ctx->v_margin_px = v_margin;
	ctx->max_pan_deg = (isfinite(max_pan_deg) && max_pan_deg >= 30.0f && max_pan_deg <= 360.0f)
	    ? max_pan_deg : 240.0f;
	ctx->canvas_y = cy;
	ctx->canvas_uv = cuv;
	ctx->state = CAM_PANO_ARMED;
	return true;
}

static void
pano_blit_strip(struct cam_pano_ctx *ctx, const uint8_t *y, size_t y_stride,
    const uint8_t *uv, size_t uv_stride, uint32_t src_x, uint32_t src_y,
    uint32_t dst_x, uint32_t strip_w, uint32_t ov_px, bool ov_on_left)
{
	if (ctx == NULL || y == NULL || uv == NULL || ctx->canvas_y == NULL || ctx->canvas_uv == NULL ||
	    strip_w == 0u || (strip_w & 1u) != 0u || (src_x & 1u) != 0u || (src_y & 1u) != 0u ||
	    (dst_x & 1u) != 0u || y_stride < ctx->frame_w || uv_stride < ctx->frame_w ||
	    (uint64_t)src_x + (uint64_t)strip_w > (uint64_t)ctx->frame_w ||
	    (uint64_t)dst_x + (uint64_t)strip_w > (uint64_t)ctx->max_canvas_w ||
	    (uint64_t)src_y + (uint64_t)ctx->canvas_h > (uint64_t)ctx->frame_h) {
		return;
	}
	/* Copy non-overlapping strip body */
	for (uint32_t r = 0u; r < ctx->canvas_h; r++) {
		memcpy(ctx->canvas_y + (size_t)r * ctx->max_canvas_w + dst_x,
		    y + (size_t)(src_y + r) * y_stride + src_x, strip_w);
	}
	for (uint32_t r = 0u; r < ctx->canvas_h / 2u; r++) {
		memcpy(ctx->canvas_uv + (size_t)r * ctx->max_canvas_w + dst_x,
		    uv + (size_t)(src_y / 2u + r) * uv_stride + src_x, strip_w);
	}

	/* Linear feather blend across overlap band (even-aligned for NV12 4:2:0):
	 * precomputed Q8 weights + ARM64 NEON 8-px blend (0-LSB bit-exact, zero inner division!). */
	ov_px &= ~1u;
	if (ov_px < 2u) return;

	uint32_t ox_dst = 0u, ox_src = 0u;
	if (ov_on_left) {
		if (dst_x < ov_px || src_x < ov_px) return;
		ox_dst = dst_x - ov_px;
		ox_src = src_x - ov_px;
	} else {
		/* Right-to-left pan: overlap sits to the right of newly placed strip [dst_x + strip_w .. +ov_px) */
		ox_dst = dst_x + strip_w;
		ox_src = src_x + strip_w;
		if (ox_dst + ov_px > ctx->max_canvas_w || ox_src + ov_px > ctx->frame_w) return;
	}

	uint16_t stack_wy[256], stack_wuv[256];
	uint16_t *w_y = stack_wy, *w_uv = stack_wuv;
	uint16_t *w_heap = NULL;
	if (ov_px > 256u) {
		w_heap = (uint16_t *)malloc((size_t)ov_px * 2u * sizeof(uint16_t));
		if (w_heap == NULL) return;
		w_y  = w_heap;
		w_uv = w_heap + ov_px;
	}
	if (ov_on_left) {
		for (uint32_t k = 0u; k < ov_px; k++) {
			w_y[k] = (uint16_t)(((k * 2u + 1u) * 256u) / (ov_px * 2u));
		}
		for (uint32_t k = 0u; k < ov_px; k += 2u) {
			uint16_t a = (uint16_t)(((k + 1u) * 256u) / ov_px);
			w_uv[k + 0u] = a;
			w_uv[k + 1u] = a;
		}
	} else {
		for (uint32_t k = 0u; k < ov_px; k++) {
			w_y[k] = (uint16_t)((((ov_px - 1u - k) * 2u + 1u) * 256u) / (ov_px * 2u));
		}
		for (uint32_t k = 0u; k < ov_px; k += 2u) {
			uint16_t a = (uint16_t)(((ov_px - 1u - k) * 256u) / ov_px);
			w_uv[k + 0u] = a;
			w_uv[k + 1u] = a;
		}
	}

#if CAM_M3_NEON
	const uint16x8_t v_256 = vdupq_n_u16(256u);
	const uint16x8_t v_128 = vdupq_n_u16(128u);
#endif
	for (uint32_t r = 0u; r < ctx->canvas_h; r++) {
		uint8_t *dr = ctx->canvas_y + (size_t)r * ctx->max_canvas_w + ox_dst;
		const uint8_t *sr = y + (size_t)(src_y + r) * y_stride + ox_src;
		uint32_t k = 0u;
#if CAM_M3_NEON
		for (; k + 8u <= ov_px; k += 8u) {
			uint16x8_t d16  = vmovl_u8(vld1_u8(dr + k));
			uint16x8_t s16  = vmovl_u8(vld1_u8(sr + k));
			uint16x8_t a16  = vld1q_u16(w_y + k);
			uint16x8_t ia16 = vsubq_u16(v_256, a16);
			uint16x8_t out  = vshrq_n_u16(vaddq_u16(vmlaq_u16(vmulq_u16(d16, ia16), s16, a16), v_128), 8);
			vst1_u8(dr + k, vmovn_u16(out));
		}
#endif
		for (; k < ov_px; k++) {
			uint32_t a = w_y[k];
			dr[k] = (uint8_t)(((uint32_t)dr[k] * (256u - a) + (uint32_t)sr[k] * a + 128u) >> 8);
		}
	}
	for (uint32_t r = 0u; r < ctx->canvas_h / 2u; r++) {
		uint8_t *dr = ctx->canvas_uv + (size_t)r * ctx->max_canvas_w + ox_dst;
		const uint8_t *sr = uv + (size_t)(src_y / 2u + r) * uv_stride + ox_src;
		uint32_t k = 0u;
#if CAM_M3_NEON
		for (; k + 8u <= ov_px; k += 8u) {
			uint16x8_t d16  = vmovl_u8(vld1_u8(dr + k));
			uint16x8_t s16  = vmovl_u8(vld1_u8(sr + k));
			uint16x8_t a16  = vld1q_u16(w_uv + k);
			uint16x8_t ia16 = vsubq_u16(v_256, a16);
			uint16x8_t out  = vshrq_n_u16(vaddq_u16(vmlaq_u16(vmulq_u16(d16, ia16), s16, a16), v_128), 8);
			vst1_u8(dr + k, vmovn_u16(out));
		}
#endif
		for (; k < ov_px; k++) {
			uint32_t a = w_uv[k];
			dr[k] = (uint8_t)(((uint32_t)dr[k] * (256u - a) + (uint32_t)sr[k] * a + 128u) >> 8);
		}
	}
	free(w_heap);
}

bool
cam_pano_feed_frame(struct cam_pano_ctx *ctx, uint64_t ts_ns,
    const struct cam_gyro_sample *gyro,
    const uint8_t *y, size_t y_stride, const uint8_t *uv, size_t uv_stride,
    struct cam_pano_step_out *out)
{
	if (ctx == NULL || y == NULL || uv == NULL || ctx->canvas_y == NULL || ctx->canvas_uv == NULL) {
		return false;
	}
	if (ctx->state != CAM_PANO_ARMED && ctx->state != CAM_PANO_CAPTURING) {
		return false;
	}
	if (y_stride < ctx->frame_w || uv_stride < ctx->frame_w) {
		return false;
	}

	struct cam_pano_step_out st;
	memset(&st, 0, sizeof(st));

	double dt_s = 0.0333;
	if (ctx->has_ts) {
		if (ts_ns > ctx->last_ts_ns) {
			dt_s = (double)(ts_ns - ctx->last_ts_ns) * 1e-9;
			if (dt_s < 0.001) dt_s = 0.001;
			if (dt_s > 0.200) dt_s = 0.200;
			ctx->last_ts_ns = ts_ns;
		} else {
			/* Out-of-order / backwards timestamp: skip integration cleanly */
			dt_s = 0.0;
		}
	} else {
		ctx->last_ts_ns = ts_ns;
		ctx->has_ts = true;
	}

	float wy = (gyro != NULL && isfinite(gyro->wy_rad_s)) ? m3_clampf(gyro->wy_rad_s, -20.0f, 20.0f) : 0.0f;
	float wx = (gyro != NULL && isfinite(gyro->wx_rad_s)) ? m3_clampf(gyro->wx_rad_s, -20.0f, 20.0f) : 0.0f;
	float pan_rate_deg = (float)((double)wy * 180.0 / M_PI);
	if (fabsf(pan_rate_deg) > ctx->peak_rate_deg_s) {
		ctx->peak_rate_deg_s = fabsf(pan_rate_deg);
	}
	if (fabsf(pan_rate_deg) > 38.0f) {
		st.guide_flags |= CAM_PANO_GUIDE_TOO_FAST;
		ctx->fast_warnings++;
	}

	/* Initial anchor frame: seed center 64 px block */
	if (ctx->state == CAM_PANO_ARMED) {
		uint32_t anchor_w = 64u;
		if (anchor_w > ctx->frame_w / 2u) anchor_w = (ctx->frame_w / 2u) & ~1u;
		uint32_t src_x = ((ctx->frame_w - anchor_w) / 2u) & ~1u;
		pano_blit_strip(ctx, y, y_stride, uv, uv_stride, src_x, ctx->v_margin_px,
		    0u, anchor_w, 0u, true);
		ctx->used_w = anchor_w;
		ctx->strips_stitched = 1u;
		ctx->state = CAM_PANO_CAPTURING;
		st.state = ctx->state;
		st.direction = 0;
		st.strip_appended = true;
		st.strip_width_px = anchor_w;
		st.canvas_used_w = ctx->used_w;
		if (out != NULL) *out = st;
		return true;
	}

	float dpan_rad = (float)((double)wy * dt_s);
	ctx->pitch_rad = m3_clampf(ctx->pitch_rad + (float)((double)wx * dt_s), -1.5f, 1.5f);
	float pitch_deg = (float)((double)ctx->pitch_rad * 180.0 / M_PI);
	if (fabsf(pitch_deg) > ctx->max_abs_pitch_deg) {
		ctx->max_abs_pitch_deg = fabsf(pitch_deg);
	}
	if (pitch_deg > 4.0f) {
		st.guide_flags |= CAM_PANO_GUIDE_TILT_UP;
	} else if (pitch_deg < -4.0f) {
		st.guide_flags |= CAM_PANO_GUIDE_TILT_DOWN;
	}

	/* Auto-lock pan direction once cumulative pan reaches 2.5 degrees */
	if (ctx->direction == 0) {
		ctx->accum_pan_rad += dpan_rad;
		float deg = (float)((double)ctx->accum_pan_rad * 180.0 / M_PI);
		if (fabsf(deg) >= 2.5f) {
			ctx->direction = (deg > 0.0f) ? 1 : -1;
			if (ctx->direction < 0 && ctx->used_w <= ctx->max_canvas_w) {
				/* Shift initial anchor block to the right edge so R->L grows cleanly leftward */
				uint32_t dst_r = ctx->max_canvas_w - ctx->used_w;
				for (uint32_t r = 0u; r < ctx->canvas_h; r++) {
					memmove(ctx->canvas_y + (size_t)r * ctx->max_canvas_w + dst_r,
					    ctx->canvas_y + (size_t)r * ctx->max_canvas_w, ctx->used_w);
				}
				for (uint32_t r = 0u; r < ctx->canvas_h / 2u; r++) {
					memmove(ctx->canvas_uv + (size_t)r * ctx->max_canvas_w + dst_r,
					    ctx->canvas_uv + (size_t)r * ctx->max_canvas_w, ctx->used_w);
				}
			}
			ctx->pending_dx_px = m3_clampf(ctx->pending_dx_px + fabsf(ctx->accum_pan_rad) * ctx->focal_px, 0.0f, 4096.0f);
		}
	} else {
		float signed_step = dpan_rad * (float)ctx->direction;
		if (signed_step < -0.004f) {
			/* Reject reverse backtrack cleanly without smearing the canvas */
			ctx->reverse_dropped++;
			st.guide_flags |= CAM_PANO_GUIDE_REVERSE;
			st.state = ctx->state;
			st.direction = ctx->direction;
			st.canvas_used_w = ctx->used_w;
			st.total_pan_deg = fabsf((float)((double)ctx->accum_pan_rad * 180.0 / M_PI));
			st.pitch_drift_deg = pitch_deg;
			st.pan_rate_deg_s = pan_rate_deg;
			if (out != NULL) *out = st;
			return true;
		}
		if (signed_step > 0.0f) {
			ctx->accum_pan_rad += dpan_rad;
			ctx->pending_dx_px = m3_clampf(ctx->pending_dx_px + signed_step * ctx->focal_px, 0.0f, 4096.0f);
		}
	}

	/* Extract & feather-blend center strip whenever horizontal displacement >= 8 px */
	if (ctx->direction != 0 && ctx->pending_dx_px >= (float)CAM_PANO_MIN_STRIP_PX) {
		uint32_t rem = (ctx->max_canvas_w > ctx->used_w) ? ((ctx->max_canvas_w - ctx->used_w) & ~1u) : 0u;
		uint32_t want_w = ((uint32_t)floorf(ctx->pending_dx_px)) & ~1u;
		if (want_w > CAM_PANO_MAX_STRIP_PX) want_w = CAM_PANO_MAX_STRIP_PX;
		if (want_w > ctx->frame_w / 3u) want_w = (ctx->frame_w / 3u) & ~1u;
		if (want_w > rem) want_w = rem;

		if (want_w >= CAM_PANO_MIN_STRIP_PX) {
			int32_t dy = (int32_t)llround((double)ctx->pitch_rad * (double)ctx->focal_px);
			dy = m3_clampi(dy, -(int32_t)ctx->v_margin_px, (int32_t)ctx->v_margin_px);
			uint32_t src_y = (uint32_t)((int32_t)ctx->v_margin_px + dy) & ~1u;
			if (src_y + ctx->canvas_h > ctx->frame_h) {
				src_y = (ctx->frame_h - ctx->canvas_h) & ~1u;
			}
			uint32_t src_x = ((ctx->frame_w - want_w) / 2u) & ~1u;
			uint32_t ov = CAM_PANO_FEATHER_PX;
			if (ov > ctx->used_w) ov = ctx->used_w;

			if (ctx->direction > 0) {
				uint32_t dst_x = ctx->used_w;
				pano_blit_strip(ctx, y, y_stride, uv, uv_stride, src_x, src_y,
				    dst_x, want_w, ov, true);
			} else {
				uint32_t dst_x = ctx->max_canvas_w - ctx->used_w - want_w;
				pano_blit_strip(ctx, y, y_stride, uv, uv_stride, src_x, src_y,
				    dst_x, want_w, ov, false);
			}
			ctx->used_w += want_w;
			ctx->pending_dx_px -= (float)want_w;
			if (ctx->pending_dx_px < 0.0f) ctx->pending_dx_px = 0.0f;
			ctx->strips_stitched++;
			st.strip_appended = true;
			st.strip_width_px = want_w;
		}
	}

	float tot_deg = fabsf((float)((double)ctx->accum_pan_rad * 180.0 / M_PI));
	if (tot_deg >= ctx->max_pan_deg || ctx->used_w + CAM_PANO_MIN_STRIP_PX > ctx->max_canvas_w) {
		ctx->state = CAM_PANO_DONE;
		st.guide_flags |= CAM_PANO_GUIDE_MAX_REACHED;
	}

	st.state = ctx->state;
	st.direction = ctx->direction;
	st.canvas_used_w = ctx->used_w;
	st.total_pan_deg = tot_deg;
	st.pitch_drift_deg = pitch_deg;
	st.pan_rate_deg_s = pan_rate_deg;
	if (out != NULL) *out = st;
	return true;
}

bool
cam_pano_finish(struct cam_pano_ctx *ctx)
{
	if (ctx == NULL) return false;
	if (ctx->state == CAM_PANO_CAPTURING || ctx->state == CAM_PANO_ARMED || ctx->state == CAM_PANO_FINISHING) {
		if (ctx->used_w > 0u) {
			ctx->state = CAM_PANO_DONE;
		} else {
			cam_pano_abort(ctx);
		}
	}
	return ctx->state == CAM_PANO_DONE;
}

void
cam_pano_abort(struct cam_pano_ctx *ctx)
{
	if (ctx == NULL) return;
	/* Reclaim up to 64 MiB panorama NV12 canvas immediately on abnormal exit / cancel. */
	free(ctx->canvas_y);
	free(ctx->canvas_uv);
	ctx->canvas_y = NULL;
	ctx->canvas_uv = NULL;
	ctx->used_w = 0u;
	ctx->state = CAM_PANO_ABORTED;
}

size_t
cam_pano_resident_bytes(const struct cam_pano_ctx *ctx)
{
	if (ctx == NULL || ctx->max_canvas_w == 0u || ctx->canvas_h < 2u) {
		return 0u;
	}
	size_t total = 0u;
	if (ctx->canvas_y != NULL) {
		total += (size_t)ctx->max_canvas_w * (size_t)ctx->canvas_h;
	}
	if (ctx->canvas_uv != NULL) {
		total += (size_t)ctx->max_canvas_w * (size_t)(ctx->canvas_h / 2u);
	}
	return total;
}

bool
cam_pano_export_nv12(const struct cam_pano_ctx *ctx,
    uint8_t **out_y, uint8_t **out_uv, uint32_t *out_w, uint32_t *out_h)
{
	if (ctx == NULL || out_y == NULL || out_uv == NULL || out_w == NULL || out_h == NULL) {
		return false;
	}
	if ((ctx->state != CAM_PANO_DONE && ctx->state != CAM_PANO_CAPTURING) ||
	    ctx->canvas_y == NULL || ctx->canvas_uv == NULL ||
	    ctx->used_w < 2u || ctx->canvas_h < 2u || ctx->max_canvas_w < 2u) {
		return false;
	}
	uint32_t w = ctx->used_w & ~1u;
	if (w > ctx->max_canvas_w) {
		w = ctx->max_canvas_w & ~1u;
	}
	uint32_t h = ctx->canvas_h & ~1u;
	if (w < 2u || h < 2u) {
		return false;
	}
	uint64_t y_bytes64 = (uint64_t)w * (uint64_t)h;
	uint64_t uv_bytes64 = (uint64_t)w * (uint64_t)(h / 2u);
	if (y_bytes64 + uv_bytes64 > (64ULL * 1024ULL * 1024ULL)) {
		return false;
	}
	uint32_t x0 = (ctx->direction < 0) ? (ctx->max_canvas_w - w) : 0u;
	uint8_t *oy = (uint8_t *)malloc((size_t)y_bytes64);
	uint8_t *ouv = (uint8_t *)malloc((size_t)uv_bytes64);
	if (oy == NULL || ouv == NULL) {
		free(oy);
		free(ouv);
		return false;
	}
	for (uint32_t r = 0u; r < h; r++) {
		memcpy(oy + (size_t)r * w, ctx->canvas_y + (size_t)r * ctx->max_canvas_w + x0, w);
	}
	for (uint32_t r = 0u; r < h / 2u; r++) {
		memcpy(ouv + (size_t)r * w, ctx->canvas_uv + (size_t)r * ctx->max_canvas_w + x0, w);
	}
	*out_y = oy;
	*out_uv = ouv;
	*out_w = w;
	*out_h = h;
	return true;
}

bool
cam_pano_export_nv12_and_release(struct cam_pano_ctx *ctx,
    uint8_t **out_y, uint8_t **out_uv, uint32_t *out_w, uint32_t *out_h)
{
	if (ctx == NULL || out_y == NULL || out_uv == NULL || out_w == NULL || out_h == NULL) {
		return false;
	}
	if ((ctx->state != CAM_PANO_DONE && ctx->state != CAM_PANO_CAPTURING) ||
	    ctx->canvas_y == NULL || ctx->canvas_uv == NULL ||
	    ctx->used_w < 2u || ctx->canvas_h < 2u || ctx->max_canvas_w < 2u) {
		return false;
	}
	uint32_t w = ctx->used_w & ~1u;
	if (w > ctx->max_canvas_w) {
		w = ctx->max_canvas_w & ~1u;
	}
	uint32_t h = ctx->canvas_h & ~1u;
	if (w < 2u || h < 2u) {
		return false;
	}
	uint32_t x0 = (ctx->direction < 0) ? (ctx->max_canvas_w - w) : 0u;
	uint8_t *oy = ctx->canvas_y;
	uint8_t *ouv = ctx->canvas_uv;
	if (w < ctx->max_canvas_w || x0 > 0u) {
		/* Compact rows in-place leftwards: for all r>=0, r*w <= r*max_canvas_w + x0 */
		for (uint32_t r = 0u; r < h; r++) {
			memmove(oy + (size_t)r * w, oy + (size_t)r * ctx->max_canvas_w + x0, w);
		}
		for (uint32_t r = 0u; r < h / 2u; r++) {
			memmove(ouv + (size_t)r * w, ouv + (size_t)r * ctx->max_canvas_w + x0, w);
		}
		uint8_t *sy = (uint8_t *)realloc(oy, (size_t)w * (size_t)h);
		if (sy != NULL) oy = sy;
		uint8_t *suv = (uint8_t *)realloc(ouv, (size_t)w * (size_t)(h / 2u));
		if (suv != NULL) ouv = suv;
	}
	ctx->canvas_y = NULL;
	ctx->canvas_uv = NULL;
	ctx->used_w = 0u;
	ctx->state = CAM_PANO_IDLE;
	*out_y = oy;
	*out_uv = ouv;
	*out_w = w;
	*out_h = h;
	return true;
}

/* ============================================================================
 * 5. Calibrated PM8550 Dual-LED Flash Exposure & White-Balance Solver
 * ============================================================================ */

void
cam_flash_solve_main_exposure(double amb_key, double pre_key, float pre_ma, float main_ma,
    const struct redwood_camera_frame *f, uint32_t cur_lines, uint32_t cur_gain,
    uint32_t *out_lines, uint32_t *out_gain, uint32_t *out_vts, float *out_led_sens)
{
	double white = (f != NULL && f->black < 900u) ? (double)(1023u - f->black) : 959.0;
	/* Spectra Titan 980 (OV50E40 sensor==1) applies OFE BGTM/LTM tone lift on raw linear input
	 * targeting 0.078*white (matching isp_ae()); non-Spectra sensors target 0.135*white. */
	double target_key = ((f != NULL && f->sensor == 1u) ? 0.078 : 0.135) * white;
	double amb = (isfinite(amb_key) && amb_key > 0.0) ? amb_key : 0.0;
	double pre = (isfinite(pre_key) && pre_key > 0.0) ? pre_key : 0.0;
	double delta = (pre > amb) ? (pre - amb) : 0.0;
	double ma_ratio = (pre_ma > 1.0f && main_ma >= pre_ma) ? ((double)main_ma / (double)pre_ma) : 1.0;
	double main_led_luma = delta * ma_ratio;
	double pred_main = amb + main_led_luma;
	if (pred_main < 1.0) pred_main = 1.0;

	/* True Main-Flash LED light contribution fraction in the main exposure */
	float led_sens = (float)(main_led_luma / pred_main);
	led_sens = m3_clampf(led_sens, 0.05f, 1.00f);

	/* Firing a 600 mA Main Flash must never increase exposure/gain above ambient (<= 1.00) */
	double ev_scale = target_key / pred_main;
	if (!isfinite(ev_scale) || ev_scale < 0.06) ev_scale = 0.06;
	if (ev_scale > 1.00) ev_scale = 1.00;

	uint32_t unity = (f != NULL && f->gain_unity > 0u) ? f->gain_unity : 256u;
	uint32_t gmax = (f != NULL && f->gain_max >= unity) ? f->gain_max : (unity * 16u);
	uint32_t margin = (f != NULL && f->margin > 0u) ? f->margin : 16u;
	uint32_t vts_min = (f != NULL && f->frame_lines_min > margin + 8u) ? f->frame_lines_min : 3200u;
	uint32_t vts_max = (f != NULL && f->frame_lines_max >= vts_min) ? f->frame_lines_max : 65534u;
	uint32_t max_lines = vts_min > margin ? (vts_min - margin) : 4u;

	double g = (double)(cur_gain >= unity ? cur_gain : unity);
	double l = (double)(cur_lines >= 4u ? cur_lines : 4u);
	double total_ev = l * (g / (double)unity) * ev_scale;

	/* Prefer dropping analog gain toward 1.0x first (cleanest SNR), then shortening shutter */
	double new_l = l;
	if (new_l > (double)max_lines) new_l = (double)max_lines;
	double new_g = (total_ev / (new_l > 4.0 ? new_l : 4.0)) * (double)unity;
	if (new_g < (double)unity) {
		new_g = (double)unity;
		new_l = total_ev;
	} else if (new_g > (double)gmax) {
		new_g = (double)gmax;
		new_l = total_ev / ((double)gmax / (double)unity);
	}
	if (new_l < 4.0) new_l = 4.0;
	if (new_l > (double)(vts_max - margin)) new_l = (double)(vts_max - margin);

	uint32_t ql = (uint32_t)(new_l + 0.5);
	uint32_t qg = (uint32_t)(new_g + 0.5);
	if (ql < 4u) ql = 4u;
	if (qg < unity) qg = unity;
	if (qg > gmax) qg = gmax;
	uint32_t qv = (ql + margin > vts_min) ? (ql + margin) : vts_min;
	if (qv > vts_max) qv = vts_max;

	if (out_lines != NULL) *out_lines = ql;
	if (out_gain != NULL) *out_gain = qg;
	if (out_vts != NULL) *out_vts = qv;
	if (out_led_sens != NULL) *out_led_sens = led_sens;
}

void
cam_flash_blend_wb(uint32_t sensor, const float amb_wb[3], float led_sens,
    bool eep_valid, uint32_t eep_awb_rg, uint32_t eep_awb_bg, float out_wb[3])
{
	if (out_wb == NULL) return;
	float ar = (amb_wb != NULL && isfinite(amb_wb[0]) && amb_wb[0] > 0.5f) ? amb_wb[0] : 2.38f;
	float ab = (amb_wb != NULL && isfinite(amb_wb[2]) && amb_wb[2] > 0.5f) ? amb_wb[2] : 1.80f;

	/* Physical 5000K PM8550 dual-LED flash neutral point for NX789J sensors */
	float anc_r = ar;
	float anc_b = ab;
	if (eep_valid && eep_awb_rg >= 150u && eep_awb_rg <= 950u &&
	    eep_awb_bg >= 150u && eep_awb_bg <= 950u) {
		/* Factory 5100K EEPROM OTP: rg/1023, bg/1023; slight 0.94 B-scale matches 5000K dual-LED */
		anc_r = m3_clampf(1023.0f / (float)eep_awb_rg, 1.50f, 3.00f);
		anc_b = m3_clampf((1023.0f / (float)eep_awb_bg) * 0.94f, 1.40f, 2.80f);
	} else if (sensor == 1u) {
		/* Calibrated OV50E40 5000K anchor (prevents yellow-green cast from low RGB gains) */
		anc_r = 2.38f;
		anc_b = 1.95f;
	} else if (sensor == 3u) {
		/* Calibrated OV50D40 5000K anchor */
		anc_r = 2.15f;
		anc_b = 1.85f;
	}

	float w = m3_clampf(led_sens * 0.45f, 0.0f, 0.45f);
	out_wb[0] = ar * (1.0f - w) + anc_r * w;
	out_wb[1] = 1.0f;
	out_wb[2] = ab * (1.0f - w) + anc_b * w;
}

/* ============================================================================
 * 6. Native 10-bit P010 ('x420'/'xf20') Zero-Allocation NEON EIS Crop/Warp,
 *    Rolling-Shutter Compensation & 4K60 HDR10/HLG Frame-Pacing Coordinator
 * ============================================================================ */

static inline uint16_t
p010_bilerp_scalar(uint16_t v00, uint16_t v01, uint16_t v10, uint16_t v11,
    uint32_t fx, uint32_t ifx, uint32_t fy, uint32_t ify)
{
	uint32_t t0 = (((uint32_t)(v00 >> 6) * ifx) + ((uint32_t)(v01 >> 6) * fx) + 128u) >> 8;
	uint32_t t1 = (((uint32_t)(v10 >> 6) * ifx) + ((uint32_t)(v11 >> 6) * fx) + 128u) >> 8;
	uint32_t ov = ((t0 * ify) + (t1 * fy) + 128u) >> 8;
	if (ov > 1023u) ov = 1023u;
	return (uint16_t)(ov << 6);
}

static inline void
p010_q8_clamp_coord(int64_t q8, uint32_t limit_max, uint32_t *i0, uint32_t *i1,
    uint32_t *f, uint32_t *inv_f)
{
	int64_t hi = (int64_t)limit_max << 8;
	if (q8 <= 0) {
		*i0 = 0u;
		*i1 = 0u;
		*f = 0u;
		*inv_f = 256u;
		return;
	}
	if (q8 >= hi) {
		*i0 = limit_max;
		*i1 = limit_max;
		*f = 0u;
		*inv_f = 256u;
		return;
	}
	uint32_t idx = (uint32_t)(q8 >> 8);
	uint32_t frac = (uint32_t)(q8 & 255);
	*i0 = idx;
	*i1 = (idx < limit_max) ? (idx + 1u) : limit_max;
	*f = frac;
	*inv_f = 256u - frac;
}

bool
cam_p010_eis_compute_warp(uint32_t src_w, uint32_t src_h, uint32_t dst_w, uint32_t dst_h,
    float zoom, float eis_dx_px, float eis_dy_px, float rs_skew_x_px, float rs_skew_y_px,
    struct cam_p010_eis_warp *out)
{
	if (out == NULL) return false;
	memset(out, 0, sizeof(*out));
	if (src_w < 4u || src_h < 4u || dst_w < 4u || dst_h < 4u ||
	    src_w > 16384u || src_h > 16384u || dst_w > 16384u || dst_h > 16384u ||
	    (src_w & 1u) != 0u || (src_h & 1u) != 0u ||
	    (dst_w & 1u) != 0u || (dst_h & 1u) != 0u) {
		return false;
	}

	float z = (isfinite(zoom) && zoom > 1.0f) ? (zoom > 8.0f ? 8.0f : zoom) : 1.0f;
	float dx = isfinite(eis_dx_px) ? eis_dx_px : 0.0f;
	float dy = isfinite(eis_dy_px) ? eis_dy_px : 0.0f;
	/* Full-sensor top->bottom rolling-shutter skew spans 1/zoom of the sensor height inside the crop */
	float rsx = isfinite(rs_skew_x_px) ? (rs_skew_x_px / z) : 0.0f;
	float rsy = isfinite(rs_skew_y_px) ? (rs_skew_y_px / z) : 0.0f;

	float crop_w = (float)src_w / z;
	float crop_h = (float)src_h / z;
	float step_x = crop_w / (float)dst_w;
	float step_y = crop_h / (float)dst_h;

	/* Pixel-center coordinate for dst_x=0 at zero shift/skew */
	float base_x0 = 0.5f * ((float)src_w - crop_w) + 0.5f * step_x - 0.5f;
	float base_y0 = 0.5f * ((float)src_h - crop_h) + 0.5f * step_y - 0.5f;
	float margin_x = base_x0 > 0.0f ? base_x0 : 0.0f;
	float margin_y = base_y0 > 0.0f ? base_y0 : 0.0f;

	bool clamped = false;
	/* Reserve up to 70% of symmetric margin for rolling-shutter skew (0.5 * |rs_skew| <= 0.70 * margin) */
	float max_rsx = margin_x * 1.4f;
	float max_rsy = margin_y * 1.4f;
	if (rsx > max_rsx) { rsx = max_rsx; clamped = true; }
	if (rsx < -max_rsx) { rsx = -max_rsx; clamped = true; }
	if (rsy > max_rsy) { rsy = max_rsy; clamped = true; }
	if (rsy < -max_rsy) { rsy = -max_rsy; clamped = true; }

	float rem_x = margin_x - 0.5f * fabsf(rsx);
	float rem_y = margin_y - 0.5f * fabsf(rsy);
	if (rem_x < 0.0f) rem_x = 0.0f;
	if (rem_y < 0.0f) rem_y = 0.0f;
	if (dx > rem_x) { dx = rem_x; clamped = true; }
	if (dx < -rem_x) { dx = -rem_x; clamped = true; }
	if (dy > rem_y) { dy = rem_y; clamped = true; }
	if (dy < -rem_y) { dy = -rem_y; clamped = true; }

	float x0 = base_x0 + dx;
	float y0 = base_y0 + dy;

	out->src_w = src_w;
	out->src_h = src_h;
	out->dst_w = dst_w;
	out->dst_h = dst_h;
	out->zoom = z;
	out->x0_px = x0;
	out->y0_px = y0;
	out->step_x_px = step_x;
	out->step_y_px = step_y;
	out->eis_dx_px = dx;
	out->eis_dy_px = dy;
	out->rs_skew_x_px = rsx;
	out->rs_skew_y_px = rsy;
	out->clamped = clamped;

	if (src_w == dst_w * 2u && src_h == dst_h * 2u && z <= 1.0001f &&
	    fabsf(dx) < 1e-3f && fabsf(dy) < 1e-3f &&
	    fabsf(rsx) < 1e-3f && fabsf(rsy) < 1e-3f) {
		out->kind = CAM_P010_WARP_BOX2X;
		return true;
	}

	if (fabsf(step_x - 1.0f) < 1e-4f && fabsf(step_y - 1.0f) < 1e-4f &&
	    fabsf(rsx) < 1e-3f && fabsf(rsy) < 1e-3f) {
		int64_t ix = llround((double)x0);
		int64_t iy = llround((double)y0);
		if (ix >= 0 && iy >= 0 && (ix & 1LL) == 0LL && (iy & 1LL) == 0LL &&
		    fabs((double)x0 - (double)ix) < 1e-3 &&
		    fabs((double)y0 - (double)iy) < 1e-3 &&
		    (uint64_t)ix + (uint64_t)dst_w <= (uint64_t)src_w &&
		    (uint64_t)iy + (uint64_t)dst_h <= (uint64_t)src_h) {
			out->kind = CAM_P010_WARP_IDENTITY;
			out->int_x0 = (uint32_t)ix;
			out->int_y0 = (uint32_t)iy;
			return true;
		}
	}

	if (fabsf(step_x - 1.0f) < 1e-4f) {
		out->kind = CAM_P010_WARP_SHIFT1X;
	} else {
		out->kind = CAM_P010_WARP_BILINEAR;
	}
	return true;
}

static void
p010_copy_masked_u16(uint16_t *dst, const uint16_t *src, uint32_t count)
{
	uint32_t x = 0u;
#if CAM_M3_NEON
	uint16x8_t mask = vdupq_n_u16(0xFFC0u);
	for (; x + 8u <= count; x += 8u) {
		vst1q_u16(dst + x, vandq_u16(vld1q_u16(src + x), mask));
	}
#endif
	for (; x < count; x++) {
		dst[x] = (uint16_t)(src[x] & 0xFFC0u);
	}
}

static void
p010_apply_identity_slice(const struct cam_p010_eis_warp *w,
    const uint16_t *src_y, size_t src_ys, const uint16_t *src_uv, size_t src_uvs,
    uint16_t *dst_y, size_t dst_ys, uint16_t *dst_uv, size_t dst_uvs,
    uint32_t row_start, uint32_t row_end)
{
	for (uint32_t r = row_start; r < row_end; r++) {
		const uint16_t *sr = src_y + (size_t)(w->int_y0 + r) * src_ys + w->int_x0;
		uint16_t *dr = dst_y + (size_t)r * dst_ys;
		p010_copy_masked_u16(dr, sr, w->dst_w);
	}
	uint32_t ur0 = row_start >> 1;
	uint32_t ur1 = row_end >> 1;
	uint32_t u_x0 = w->int_x0; /* even-aligned: uint16_t offset == 2 * (int_x0 / 2) */
	for (uint32_t ur = ur0; ur < ur1; ur++) {
		const uint16_t *sr = src_uv + (size_t)((w->int_y0 >> 1) + ur) * src_uvs + u_x0;
		uint16_t *dr = dst_uv + (size_t)ur * dst_uvs;
		p010_copy_masked_u16(dr, sr, w->dst_w);
	}
}

static void
p010_apply_box2x_slice(const struct cam_p010_eis_warp *w,
    const uint16_t *src_y, size_t src_ys, const uint16_t *src_uv, size_t src_uvs,
    uint16_t *dst_y, size_t dst_ys, uint16_t *dst_uv, size_t dst_uvs,
    uint32_t row_start, uint32_t row_end)
{
	const uint32_t dw = w->dst_w;
	for (uint32_t r = row_start; r < row_end; r++) {
		const uint16_t *sr0 = src_y + (size_t)(r * 2u) * src_ys;
		const uint16_t *sr1 = sr0 + src_ys;
		uint16_t *dr = dst_y + (size_t)r * dst_ys;
		uint32_t x = 0u;
#if CAM_M3_NEON
		uint16x8_t v2 = vdupq_n_u16(2u);
		for (; x + 8u <= dw; x += 8u) {
			uint16x8x2_t a = vld2q_u16(sr0 + x * 2u);
			uint16x8x2_t b = vld2q_u16(sr1 + x * 2u);
			uint16x8_t s0 = vaddq_u16(vshrq_n_u16(a.val[0], 6), vshrq_n_u16(a.val[1], 6));
			uint16x8_t s1 = vaddq_u16(vshrq_n_u16(b.val[0], 6), vshrq_n_u16(b.val[1], 6));
			uint16x8_t avg = vshrq_n_u16(vaddq_u16(vaddq_u16(s0, s1), v2), 2);
			vst1q_u16(dr + x, vshlq_n_u16(avg, 6));
		}
#endif
		for (; x < dw; x++) {
			uint32_t sx = x * 2u;
			uint32_t s = (uint32_t)(sr0[sx] >> 6) + (uint32_t)(sr0[sx + 1u] >> 6) +
			             (uint32_t)(sr1[sx] >> 6) + (uint32_t)(sr1[sx + 1u] >> 6);
			dr[x] = (uint16_t)(((s + 2u) >> 2) << 6);
		}
	}

	const uint32_t dcw = dw >> 1;
	uint32_t ur0 = row_start >> 1;
	uint32_t ur1 = row_end >> 1;
	for (uint32_t ur = ur0; ur < ur1; ur++) {
		const uint16_t *sr0 = src_uv + (size_t)(ur * 2u) * src_uvs;
		const uint16_t *sr1 = sr0 + src_uvs;
		uint16_t *dr = dst_uv + (size_t)ur * dst_uvs;
		uint32_t cx = 0u;
#if CAM_M3_NEON
		uint16x8_t v2 = vdupq_n_u16(2u);
		for (; cx + 8u <= dcw; cx += 8u) {
			uint16x8x4_t a = vld4q_u16(sr0 + cx * 4u);
			uint16x8x4_t b = vld4q_u16(sr1 + cx * 4u);
			uint16x8_t su = vaddq_u16(
			    vaddq_u16(vshrq_n_u16(a.val[0], 6), vshrq_n_u16(a.val[2], 6)),
			    vaddq_u16(vshrq_n_u16(b.val[0], 6), vshrq_n_u16(b.val[2], 6)));
			uint16x8_t sv = vaddq_u16(
			    vaddq_u16(vshrq_n_u16(a.val[1], 6), vshrq_n_u16(a.val[3], 6)),
			    vaddq_u16(vshrq_n_u16(b.val[1], 6), vshrq_n_u16(b.val[3], 6)));
			uint16x8x2_t out_uv;
			out_uv.val[0] = vshlq_n_u16(vshrq_n_u16(vaddq_u16(su, v2), 2), 6);
			out_uv.val[1] = vshlq_n_u16(vshrq_n_u16(vaddq_u16(sv, v2), 2), 6);
			vst2q_u16(dr + cx * 2u, out_uv);
		}
#endif
		for (; cx < dcw; cx++) {
			uint32_t sc = cx * 4u;
			uint32_t su = (uint32_t)(sr0[sc + 0u] >> 6) + (uint32_t)(sr0[sc + 2u] >> 6) +
			              (uint32_t)(sr1[sc + 0u] >> 6) + (uint32_t)(sr1[sc + 2u] >> 6);
			uint32_t sv = (uint32_t)(sr0[sc + 1u] >> 6) + (uint32_t)(sr0[sc + 3u] >> 6) +
			              (uint32_t)(sr1[sc + 1u] >> 6) + (uint32_t)(sr1[sc + 3u] >> 6);
			dr[cx * 2u + 0u] = (uint16_t)(((su + 2u) >> 2) << 6);
			dr[cx * 2u + 1u] = (uint16_t)(((sv + 2u) >> 2) << 6);
		}
	}
}

static void
p010_apply_shift1x_slice(const struct cam_p010_eis_warp *w,
    const uint16_t *src_y, size_t src_ys, const uint16_t *src_uv, size_t src_uvs,
    uint16_t *dst_y, size_t dst_ys, uint16_t *dst_uv, size_t dst_uvs,
    uint32_t row_start, uint32_t row_end)
{
	const uint32_t sw_max = w->src_w - 1u;
	const uint32_t sh_max = w->src_h - 1u;
	const double inv_dh = 1.0 / (double)w->dst_h;

	for (uint32_t r = row_start; r < row_end; r++) {
		double t_r = ((double)r + 0.5) * inv_dh - 0.5;
		int64_t sy_q8 = llround(((double)w->y0_px + (double)r * (double)w->step_y_px +
		    t_r * (double)w->rs_skew_y_px) * 256.0);
		uint32_t iy0, iy1, fy, ify;
		p010_q8_clamp_coord(sy_q8, sh_max, &iy0, &iy1, &fy, &ify);

		const uint16_t *sr0 = src_y + (size_t)iy0 * src_ys;
		const uint16_t *sr1 = src_y + (size_t)iy1 * src_ys;
		uint16_t *dr = dst_y + (size_t)r * dst_ys;

		int64_t sx0_q8 = llround(((double)w->x0_px + t_r * (double)w->rs_skew_x_px) * 256.0);
		uint32_t x = 0u;
#if CAM_M3_NEON
		/* Fast contiguous 8-pixel NEON path where ix0 >= 0 && ix0 + 8 < src_w */
		int64_t base_ix = (sx0_q8 >= 0) ? (sx0_q8 >> 8) : -(((-sx0_q8) + 255) >> 8);
		uint32_t row_fx = (uint32_t)(sx0_q8 - (base_ix << 8));
		uint32_t row_ifx = 256u - row_fx;
		uint32_t vec_lo = (base_ix < 0) ? (uint32_t)(-base_ix) : 0u;
		if (vec_lo > w->dst_w) vec_lo = w->dst_w;
		int64_t hi_lim = (int64_t)w->src_w - 1LL - base_ix;
		uint32_t vec_hi = (hi_lim > 0) ? (uint32_t)(hi_lim > (int64_t)w->dst_w ? (int64_t)w->dst_w : hi_lim) : 0u;

		for (; x < vec_lo; x++) {
			uint32_t ix0, ix1, fx, ifx;
			p010_q8_clamp_coord(sx0_q8 + ((int64_t)x << 8), sw_max, &ix0, &ix1, &fx, &ifx);
			dr[x] = p010_bilerp_scalar(sr0[ix0], sr0[ix1], sr1[ix0], sr1[ix1], fx, ifx, fy, ify);
		}
		uint16x4_t v_fx = vdup_n_u16((uint16_t)row_fx);
		uint16x4_t v_ifx = vdup_n_u16((uint16_t)row_ifx);
		uint16x4_t v_fy = vdup_n_u16((uint16_t)fy);
		uint16x4_t v_ify = vdup_n_u16((uint16_t)ify);
		uint16x8_t v_max10 = vdupq_n_u16(1023u);
		for (; x + 8u <= vec_hi; x += 8u) {
			uint32_t ix = (uint32_t)(base_ix + (int64_t)x);
			uint16x8_t r0a = vshrq_n_u16(vld1q_u16(sr0 + ix), 6);
			uint16x8_t r0b = vshrq_n_u16(vld1q_u16(sr0 + ix + 1u), 6);
			uint16x8_t r1a = vshrq_n_u16(vld1q_u16(sr1 + ix), 6);
			uint16x8_t r1b = vshrq_n_u16(vld1q_u16(sr1 + ix + 1u), 6);

			uint16x4_t t0_lo = vrshrn_n_u32(vmlal_u16(vmull_u16(vget_low_u16(r0a), v_ifx),
			    vget_low_u16(r0b), v_fx), 8);
			uint16x4_t t0_hi = vrshrn_n_u32(vmlal_u16(vmull_u16(vget_high_u16(r0a), v_ifx),
			    vget_high_u16(r0b), v_fx), 8);
			uint16x4_t t1_lo = vrshrn_n_u32(vmlal_u16(vmull_u16(vget_low_u16(r1a), v_ifx),
			    vget_low_u16(r1b), v_fx), 8);
			uint16x4_t t1_hi = vrshrn_n_u32(vmlal_u16(vmull_u16(vget_high_u16(r1a), v_ifx),
			    vget_high_u16(r1b), v_fx), 8);

			uint16x4_t o_lo = vrshrn_n_u32(vmlal_u16(vmull_u16(t0_lo, v_ify), t1_lo, v_fy), 8);
			uint16x4_t o_hi = vrshrn_n_u32(vmlal_u16(vmull_u16(t0_hi, v_ify), t1_hi, v_fy), 8);
			uint16x8_t o = vminq_u16(vcombine_u16(o_lo, o_hi), v_max10);
			vst1q_u16(dr + x, vshlq_n_u16(o, 6));
		}
#endif
		for (; x < w->dst_w; x++) {
			uint32_t ix0, ix1, fx, ifx;
			p010_q8_clamp_coord(sx0_q8 + ((int64_t)x << 8), sw_max, &ix0, &ix1, &fx, &ifx);
			dr[x] = p010_bilerp_scalar(sr0[ix0], sr0[ix1], sr1[ix0], sr1[ix1], fx, ifx, fy, ify);
		}
	}

	/* 4:2:0 interleaved UV plane (Cb/Cr pairs; step_x == 1.0 chroma pair/pair) */
	const uint32_t scw = w->src_w >> 1;
	const uint32_t sch = w->src_h >> 1;
	const uint32_t dcw = w->dst_w >> 1;
	const uint32_t scw_max = scw - 1u;
	const uint32_t sch_max = sch - 1u;
	uint32_t ur0 = row_start >> 1;
	uint32_t ur1 = row_end >> 1;

	for (uint32_t ur = ur0; ur < ur1; ur++) {
		double t_uv = ((double)(ur * 2u) + 1.0) * inv_dh - 0.5;
		double sy_y = (double)w->y0_px + ((double)(ur * 2u) + 0.5) * (double)w->step_y_px +
		    t_uv * (double)w->rs_skew_y_px;
		double sy_c = (sy_y - 0.5) * 0.5;
		int64_t syc_q8 = llround(sy_c * 256.0);
		uint32_t iy0, iy1, fy, ify;
		p010_q8_clamp_coord(syc_q8, sch_max, &iy0, &iy1, &fy, &ify);

		const uint16_t *sr0 = src_uv + (size_t)iy0 * src_uvs;
		const uint16_t *sr1 = src_uv + (size_t)iy1 * src_uvs;
		uint16_t *dr = dst_uv + (size_t)ur * dst_uvs;

		double sx_y0 = (double)w->x0_px + 0.5 * (double)w->step_x_px + t_uv * (double)w->rs_skew_x_px;
		double sx_c0 = (sx_y0 - 0.5) * 0.5;
		int64_t sxc0_q8 = llround(sx_c0 * 256.0);
		uint32_t cx = 0u;
#if CAM_M3_NEON
		int64_t base_icx = (sxc0_q8 >= 0) ? (sxc0_q8 >> 8) : -(((-sxc0_q8) + 255) >> 8);
		uint32_t row_fx = (uint32_t)(sxc0_q8 - (base_icx << 8));
		uint32_t row_ifx = 256u - row_fx;
		uint32_t vec_lo = (base_icx < 0) ? (uint32_t)(-base_icx) : 0u;
		if (vec_lo > dcw) vec_lo = dcw;
		int64_t hi_lim = (int64_t)scw - 1LL - base_icx;
		uint32_t vec_hi = (hi_lim > 0) ? (uint32_t)(hi_lim > (int64_t)dcw ? (int64_t)dcw : hi_lim) : 0u;

		for (; cx < vec_lo; cx++) {
			uint32_t ix0, ix1, fx, ifx;
			p010_q8_clamp_coord(sxc0_q8 + ((int64_t)cx << 8), scw_max, &ix0, &ix1, &fx, &ifx);
			dr[cx * 2u + 0u] = p010_bilerp_scalar(sr0[ix0 * 2u], sr0[ix1 * 2u],
			    sr1[ix0 * 2u], sr1[ix1 * 2u], fx, ifx, fy, ify);
			dr[cx * 2u + 1u] = p010_bilerp_scalar(sr0[ix0 * 2u + 1u], sr0[ix1 * 2u + 1u],
			    sr1[ix0 * 2u + 1u], sr1[ix1 * 2u + 1u], fx, ifx, fy, ify);
		}
		uint16x4_t v_fx = vdup_n_u16((uint16_t)row_fx);
		uint16x4_t v_ifx = vdup_n_u16((uint16_t)row_ifx);
		uint16x4_t v_fy = vdup_n_u16((uint16_t)fy);
		uint16x4_t v_ify = vdup_n_u16((uint16_t)ify);
		uint16x8_t v_max10 = vdupq_n_u16(1023u);
		/* 4 chroma pairs = 8 uint16_t [U0,V0,U1,V1,U2,V2,U3,V3] blended with zero Cb/Cr bleed */
		for (; cx + 4u <= vec_hi; cx += 4u) {
			uint32_t icx = (uint32_t)(base_icx + (int64_t)cx);
			uint16x8_t r0a = vshrq_n_u16(vld1q_u16(sr0 + icx * 2u), 6);
			uint16x8_t r0b = vshrq_n_u16(vld1q_u16(sr0 + (icx + 1u) * 2u), 6);
			uint16x8_t r1a = vshrq_n_u16(vld1q_u16(sr1 + icx * 2u), 6);
			uint16x8_t r1b = vshrq_n_u16(vld1q_u16(sr1 + (icx + 1u) * 2u), 6);

			uint16x4_t t0_lo = vrshrn_n_u32(vmlal_u16(vmull_u16(vget_low_u16(r0a), v_ifx),
			    vget_low_u16(r0b), v_fx), 8);
			uint16x4_t t0_hi = vrshrn_n_u32(vmlal_u16(vmull_u16(vget_high_u16(r0a), v_ifx),
			    vget_high_u16(r0b), v_fx), 8);
			uint16x4_t t1_lo = vrshrn_n_u32(vmlal_u16(vmull_u16(vget_low_u16(r1a), v_ifx),
			    vget_low_u16(r1b), v_fx), 8);
			uint16x4_t t1_hi = vrshrn_n_u32(vmlal_u16(vmull_u16(vget_high_u16(r1a), v_ifx),
			    vget_high_u16(r1b), v_fx), 8);

			uint16x4_t o_lo = vrshrn_n_u32(vmlal_u16(vmull_u16(t0_lo, v_ify), t1_lo, v_fy), 8);
			uint16x4_t o_hi = vrshrn_n_u32(vmlal_u16(vmull_u16(t0_hi, v_ify), t1_hi, v_fy), 8);
			uint16x8_t o = vminq_u16(vcombine_u16(o_lo, o_hi), v_max10);
			vst1q_u16(dr + cx * 2u, vshlq_n_u16(o, 6));
		}
#endif
		for (; cx < dcw; cx++) {
			uint32_t ix0, ix1, fx, ifx;
			p010_q8_clamp_coord(sxc0_q8 + ((int64_t)cx << 8), scw_max, &ix0, &ix1, &fx, &ifx);
			dr[cx * 2u + 0u] = p010_bilerp_scalar(sr0[ix0 * 2u], sr0[ix1 * 2u],
			    sr1[ix0 * 2u], sr1[ix1 * 2u], fx, ifx, fy, ify);
			dr[cx * 2u + 1u] = p010_bilerp_scalar(sr0[ix0 * 2u + 1u], sr0[ix1 * 2u + 1u],
			    sr1[ix0 * 2u + 1u], sr1[ix1 * 2u + 1u], fx, ifx, fy, ify);
		}
	}
}

static void
p010_apply_bilinear_slice(const struct cam_p010_eis_warp *w,
    const uint16_t *src_y, size_t src_ys, const uint16_t *src_uv, size_t src_uvs,
    uint16_t *dst_y, size_t dst_ys, uint16_t *dst_uv, size_t dst_uvs,
    uint32_t row_start, uint32_t row_end)
{
	const uint32_t sw_max = w->src_w - 1u;
	const uint32_t sh_max = w->src_h - 1u;
	const double inv_dh = 1.0 / (double)w->dst_h;
	const int64_t step_x_q16 = llround((double)w->step_x_px * 65536.0);

	for (uint32_t r = row_start; r < row_end; r++) {
		double t_r = ((double)r + 0.5) * inv_dh - 0.5;
		int64_t sy_q8 = llround(((double)w->y0_px + (double)r * (double)w->step_y_px +
		    t_r * (double)w->rs_skew_y_px) * 256.0);
		uint32_t iy0, iy1, fy, ify;
		p010_q8_clamp_coord(sy_q8, sh_max, &iy0, &iy1, &fy, &ify);

		const uint16_t *sr0 = src_y + (size_t)iy0 * src_ys;
		const uint16_t *sr1 = src_y + (size_t)iy1 * src_ys;
		uint16_t *dr = dst_y + (size_t)r * dst_ys;

		int64_t sx_q16 = llround(((double)w->x0_px + t_r * (double)w->rs_skew_x_px) * 65536.0);
		uint32_t x = 0u;
#if CAM_M3_NEON
		uint16x4_t v_fy = vdup_n_u16((uint16_t)fy);
		uint16x4_t v_ify = vdup_n_u16((uint16_t)ify);
		uint16x4_t v_max10 = vdup_n_u16(1023u);
		for (; x + 4u <= w->dst_w; x += 4u) {
			uint16_t a0[4], b0[4], a1[4], b1[4], fxv[4], ifxv[4];
			for (int k = 0; k < 4; k++) {
				int64_t q8 = (sx_q16 + 128) >> 8;
				sx_q16 += step_x_q16;
				uint32_t ix0, ix1, fx, ifx;
				p010_q8_clamp_coord(q8, sw_max, &ix0, &ix1, &fx, &ifx);
				a0[k] = (uint16_t)(sr0[ix0] >> 6);
				b0[k] = (uint16_t)(sr0[ix1] >> 6);
				a1[k] = (uint16_t)(sr1[ix0] >> 6);
				b1[k] = (uint16_t)(sr1[ix1] >> 6);
				fxv[k] = (uint16_t)fx;
				ifxv[k] = (uint16_t)ifx;
			}
			uint16x4_t v_fx = vld1_u16(fxv);
			uint16x4_t v_ifx = vld1_u16(ifxv);
			uint16x4_t t0 = vrshrn_n_u32(vmlal_u16(vmull_u16(vld1_u16(a0), v_ifx),
			    vld1_u16(b0), v_fx), 8);
			uint16x4_t t1 = vrshrn_n_u32(vmlal_u16(vmull_u16(vld1_u16(a1), v_ifx),
			    vld1_u16(b1), v_fx), 8);
			uint16x4_t ov = vmin_u16(vrshrn_n_u32(vmlal_u16(vmull_u16(t0, v_ify), t1, v_fy), 8),
			    v_max10);
			vst1_u16(dr + x, vshl_n_u16(ov, 6));
		}
#endif
		for (; x < w->dst_w; x++) {
			int64_t q8 = (sx_q16 + 128) >> 8;
			sx_q16 += step_x_q16;
			uint32_t ix0, ix1, fx, ifx;
			p010_q8_clamp_coord(q8, sw_max, &ix0, &ix1, &fx, &ifx);
			dr[x] = p010_bilerp_scalar(sr0[ix0], sr0[ix1], sr1[ix0], sr1[ix1], fx, ifx, fy, ify);
		}
	}

	/* 4:2:0 interleaved UV plane */
	const uint32_t scw_max = (w->src_w >> 1) - 1u;
	const uint32_t sch_max = (w->src_h >> 1) - 1u;
	const uint32_t dcw = w->dst_w >> 1;
	uint32_t ur0 = row_start >> 1;
	uint32_t ur1 = row_end >> 1;

	for (uint32_t ur = ur0; ur < ur1; ur++) {
		double t_uv = ((double)(ur * 2u) + 1.0) * inv_dh - 0.5;
		double sy_y = (double)w->y0_px + ((double)(ur * 2u) + 0.5) * (double)w->step_y_px +
		    t_uv * (double)w->rs_skew_y_px;
		double sy_c = (sy_y - 0.5) * 0.5;
		int64_t syc_q8 = llround(sy_c * 256.0);
		uint32_t iy0, iy1, fy, ify;
		p010_q8_clamp_coord(syc_q8, sch_max, &iy0, &iy1, &fy, &ify);

		const uint16_t *sr0 = src_uv + (size_t)iy0 * src_uvs;
		const uint16_t *sr1 = src_uv + (size_t)iy1 * src_uvs;
		uint16_t *dr = dst_uv + (size_t)ur * dst_uvs;

		double sx_y0 = (double)w->x0_px + 0.5 * (double)w->step_x_px + t_uv * (double)w->rs_skew_x_px;
		double sx_c0 = (sx_y0 - 0.5) * 0.5;
		int64_t sxc_q16 = llround(sx_c0 * 65536.0);
		uint32_t cx = 0u;
#if CAM_M3_NEON
		uint16x4_t v_fy = vdup_n_u16((uint16_t)fy);
		uint16x4_t v_ify = vdup_n_u16((uint16_t)ify);
		uint16x4_t v_max10 = vdup_n_u16(1023u);
		/* 2 chroma pairs = 4 lanes [U0, V0, U1, V1] per NEON iteration */
		for (; cx + 2u <= dcw; cx += 2u) {
			uint16_t a0[4], b0[4], a1[4], b1[4], fxv[4], ifxv[4];
			for (int k = 0; k < 2; k++) {
				int64_t q8 = (sxc_q16 + 128) >> 8;
				sxc_q16 += step_x_q16;
				uint32_t ix0, ix1, fx, ifx;
				p010_q8_clamp_coord(q8, scw_max, &ix0, &ix1, &fx, &ifx);
				a0[k * 2 + 0] = (uint16_t)(sr0[ix0 * 2u + 0u] >> 6);
				a0[k * 2 + 1] = (uint16_t)(sr0[ix0 * 2u + 1u] >> 6);
				b0[k * 2 + 0] = (uint16_t)(sr0[ix1 * 2u + 0u] >> 6);
				b0[k * 2 + 1] = (uint16_t)(sr0[ix1 * 2u + 1u] >> 6);
				a1[k * 2 + 0] = (uint16_t)(sr1[ix0 * 2u + 0u] >> 6);
				a1[k * 2 + 1] = (uint16_t)(sr1[ix0 * 2u + 1u] >> 6);
				b1[k * 2 + 0] = (uint16_t)(sr1[ix1 * 2u + 0u] >> 6);
				b1[k * 2 + 1] = (uint16_t)(sr1[ix1 * 2u + 1u] >> 6);
				fxv[k * 2 + 0] = (uint16_t)fx;
				fxv[k * 2 + 1] = (uint16_t)fx;
				ifxv[k * 2 + 0] = (uint16_t)ifx;
				ifxv[k * 2 + 1] = (uint16_t)ifx;
			}
			uint16x4_t v_fx = vld1_u16(fxv);
			uint16x4_t v_ifx = vld1_u16(ifxv);
			uint16x4_t t0 = vrshrn_n_u32(vmlal_u16(vmull_u16(vld1_u16(a0), v_ifx),
			    vld1_u16(b0), v_fx), 8);
			uint16x4_t t1 = vrshrn_n_u32(vmlal_u16(vmull_u16(vld1_u16(a1), v_ifx),
			    vld1_u16(b1), v_fx), 8);
			uint16x4_t ov = vmin_u16(vrshrn_n_u32(vmlal_u16(vmull_u16(t0, v_ify), t1, v_fy), 8),
			    v_max10);
			vst1_u16(dr + cx * 2u, vshl_n_u16(ov, 6));
		}
#endif
		for (; cx < dcw; cx++) {
			int64_t q8 = (sxc_q16 + 128) >> 8;
			sxc_q16 += step_x_q16;
			uint32_t ix0, ix1, fx, ifx;
			p010_q8_clamp_coord(q8, scw_max, &ix0, &ix1, &fx, &ifx);
			dr[cx * 2u + 0u] = p010_bilerp_scalar(sr0[ix0 * 2u], sr0[ix1 * 2u],
			    sr1[ix0 * 2u], sr1[ix1 * 2u], fx, ifx, fy, ify);
			dr[cx * 2u + 1u] = p010_bilerp_scalar(sr0[ix0 * 2u + 1u], sr0[ix1 * 2u + 1u],
			    sr1[ix0 * 2u + 1u], sr1[ix1 * 2u + 1u], fx, ifx, fy, ify);
		}
	}
}

bool
cam_p010_eis_apply_slice(const struct cam_p010_eis_warp *w,
    const uint16_t *src_y, size_t src_y_stride_bytes,
    const uint16_t *src_uv, size_t src_uv_stride_bytes,
    uint16_t *dst_y, size_t dst_y_stride_bytes,
    uint16_t *dst_uv, size_t dst_uv_stride_bytes,
    uint32_t row_start, uint32_t row_end)
{
	if (w == NULL || w->kind == CAM_P010_WARP_INVALID ||
	    src_y == NULL || src_uv == NULL || dst_y == NULL || dst_uv == NULL) {
		return false;
	}
	if (w->src_w < 4u || w->src_h < 4u || w->dst_w < 4u || w->dst_h < 4u ||
	    w->src_w > 16384u || w->src_h > 16384u || w->dst_w > 16384u || w->dst_h > 16384u ||
	    (w->src_w & 1u) != 0u || (w->src_h & 1u) != 0u ||
	    (w->dst_w & 1u) != 0u || (w->dst_h & 1u) != 0u) {
		return false;
	}
	if ((src_y_stride_bytes & 1u) != 0u || (src_uv_stride_bytes & 1u) != 0u ||
	    (dst_y_stride_bytes & 1u) != 0u || (dst_uv_stride_bytes & 1u) != 0u) {
		return false;
	}
	if (src_y_stride_bytes < (size_t)w->src_w * 2u || src_uv_stride_bytes < (size_t)w->src_w * 2u ||
	    dst_y_stride_bytes < (size_t)w->dst_w * 2u || dst_uv_stride_bytes < (size_t)w->dst_w * 2u) {
		return false;
	}
	switch (w->kind) {
	case CAM_P010_WARP_IDENTITY:
		if ((w->int_x0 & 1u) != 0u || (w->int_y0 & 1u) != 0u ||
		    (uint64_t)w->int_x0 + (uint64_t)w->dst_w > (uint64_t)w->src_w ||
		    (uint64_t)w->int_y0 + (uint64_t)w->dst_h > (uint64_t)w->src_h) {
			return false;
		}
		break;
	case CAM_P010_WARP_BOX2X:
		if ((uint64_t)w->dst_w * 2ULL > (uint64_t)w->src_w ||
		    (uint64_t)w->dst_h * 2ULL > (uint64_t)w->src_h) {
			return false;
		}
		break;
	case CAM_P010_WARP_SHIFT1X:
	case CAM_P010_WARP_BILINEAR:
		if (!isfinite(w->x0_px) || !isfinite(w->y0_px) ||
		    !isfinite(w->step_x_px) || !isfinite(w->step_y_px) ||
		    !isfinite(w->rs_skew_x_px) || !isfinite(w->rs_skew_y_px) ||
		    w->step_x_px <= 0.0f || w->step_y_px <= 0.0f) {
			return false;
		}
		break;
	default:
		return false;
	}
	uint32_t r0 = row_start & ~1u;
	uint32_t r1 = row_end > w->dst_h ? w->dst_h : row_end;
	r1 &= ~1u;
	if (r0 >= r1) {
		return true;
	}

	size_t src_ys = src_y_stride_bytes >> 1;
	size_t src_uvs = src_uv_stride_bytes >> 1;
	size_t dst_ys = dst_y_stride_bytes >> 1;
	size_t dst_uvs = dst_uv_stride_bytes >> 1;

	switch (w->kind) {
	case CAM_P010_WARP_IDENTITY:
		p010_apply_identity_slice(w, src_y, src_ys, src_uv, src_uvs,
		    dst_y, dst_ys, dst_uv, dst_uvs, r0, r1);
		return true;
	case CAM_P010_WARP_BOX2X:
		p010_apply_box2x_slice(w, src_y, src_ys, src_uv, src_uvs,
		    dst_y, dst_ys, dst_uv, dst_uvs, r0, r1);
		return true;
	case CAM_P010_WARP_SHIFT1X:
		p010_apply_shift1x_slice(w, src_y, src_ys, src_uv, src_uvs,
		    dst_y, dst_ys, dst_uv, dst_uvs, r0, r1);
		return true;
	case CAM_P010_WARP_BILINEAR:
		p010_apply_bilinear_slice(w, src_y, src_ys, src_uv, src_uvs,
		    dst_y, dst_ys, dst_uv, dst_uvs, r0, r1);
		return true;
	default:
		return false;
	}
}

bool
cam_p010_eis_apply_frame(const struct cam_p010_eis_warp *w,
    const uint16_t *src_y, size_t src_y_stride_bytes,
    const uint16_t *src_uv, size_t src_uv_stride_bytes,
    uint16_t *dst_y, size_t dst_y_stride_bytes,
    uint16_t *dst_uv, size_t dst_uv_stride_bytes)
{
	if (w == NULL) return false;
	return cam_p010_eis_apply_slice(w, src_y, src_y_stride_bytes, src_uv, src_uv_stride_bytes,
	    dst_y, dst_y_stride_bytes, dst_uv, dst_uv_stride_bytes, 0u, w->dst_h);
}

bool
cam_p010_downscale_slice(
    const uint16_t *src_y, size_t src_y_stride_bytes,
    const uint16_t *src_uv, size_t src_uv_stride_bytes,
    uint32_t src_w, uint32_t src_h,
    uint16_t *dst_y, size_t dst_y_stride_bytes,
    uint16_t *dst_uv, size_t dst_uv_stride_bytes,
    uint32_t dst_w, uint32_t dst_h,
    uint32_t row_start, uint32_t row_end)
{
	struct cam_p010_eis_warp w;
	if (!cam_p010_eis_compute_warp(src_w, src_h, dst_w, dst_h, 1.0f, 0.0f, 0.0f, 0.0f, 0.0f, &w)) {
		return false;
	}
	return cam_p010_eis_apply_slice(&w, src_y, src_y_stride_bytes, src_uv, src_uv_stride_bytes,
	    dst_y, dst_y_stride_bytes, dst_uv, dst_uv_stride_bytes, row_start, row_end);
}

void
cam_video_hdr_eis_tracker_init(struct cam_video_hdr_eis_tracker *tr)
{
	if (tr == NULL) return;
	memset(tr, 0, sizeof(*tr));
}

bool
cam_video_hdr_eis_plan_step(struct cam_video_hdr_eis_tracker *tr,
    const struct cam_video_hdr_eis_cfg *cfg, uint64_t pts_ns,
    struct cam_video_hdr_eis_plan *out)
{
	if (cfg == NULL || out == NULL || cfg->width < 64u || cfg->height < 64u) {
		return false;
	}
	memset(out, 0, sizeof(*out));

	uint32_t fps = cfg->target_fps;
	if (fps < 1u) fps = 30u;
	if (fps > 240u) fps = 240u;

	/* FourCC: 'x420' (0x78343230) video-range P010, 'xf20' (0x78663230) full-range P010 */
	bool is_p010 = (cfg->pixel_format == 0x78343230u || cfg->pixel_format == 0x78663230u);
	bool is_hdr_bt2020 = is_p010 && (cfg->color_space == 2 || cfg->color_space == 3);
	bool is_display_p3 = !is_hdr_bt2020 && (cfg->color_space == 1);

	/* Calibrated NX789J sensor readout durations (OV50E40 4K60 Mode2 = 16.37 ms, OV50D40 UW = 14.04 ms) */
	float readout_s = (cfg->sensor == 1u) ? 0.01637f :
	                  (cfg->sensor == 3u) ? 0.01404f : 0.0280f;
	if (cfg->line_ns > 0u && cfg->sensor_height > 0u) {
		float meas = (float)((uint64_t)cfg->line_ns * (uint64_t)cfg->sensor_height) * 1e-9f;
		if (meas >= 0.002f && meas <= 0.040f) {
			readout_s = meas;
		}
	}

	uint64_t nom_ns = 1000000000ULL / (uint64_t)fps;
	/* Real-time ISP+EIS render budget (leaves headroom for Iris HEVCH9 HW encode + Audio mux) */
	uint32_t budget_us = (fps >= 120u) ? 4500u :
	                     (fps >= 60u)  ? (is_p010 ? 6500u : 8500u) : 18000u;

	/* DW9784 hardware OIS switches to Movie mode (0x8001) on Rear Wide during active recording */
	bool want_ois_movie = (cfg->sensor == 1u) && cfg->video_recording && !cfg->ois_movie_off;

	/* Native P010 EIS enabled for >= 1080p @ <= 60fps video recording unless killed */
	bool eis_eligible = cfg->video_recording && !cfg->p010_eis_off &&
	    (cfg->stab_mode > 0) && (fps <= 60u) &&
	    (cfg->width >= 1920u && cfg->height >= 1080u) &&
	    (cfg->sensor >= 1u && cfg->sensor <= 3u);
	bool want_action_rs = eis_eligible && (cfg->stab_mode >= 3);

	out->is_p010 = is_p010;
	out->is_hdr_bt2020 = is_hdr_bt2020;
	out->is_display_p3 = is_display_p3;
	out->require_p3_ccm = is_display_p3;
	out->want_ois_movie = want_ois_movie;
	out->want_p010_eis = is_p010 && eis_eligible;
	out->want_action_rs = want_action_rs;
	out->require_hevc_main10 = is_p010;
	out->min_eis_zoom = !eis_eligible ? 1.0f : (want_action_rs ? 1.18f : 1.066389f);
	out->readout_sec = readout_s;
	out->nominal_period_ns = nom_ns;
	out->max_budget_us = budget_us;
	out->pts_monotonic_ok = true;
	out->pts_delta_ns = 0ULL;
	out->est_dropped_frames = 0u;

	if (tr != NULL) {
		tr->frames++;
		if (tr->frames == 1ULL) {
			tr->last_sensor = cfg->sensor;
		} else if (tr->last_sensor != cfg->sensor) {
			tr->sensor_switches++;
			tr->last_sensor = cfg->sensor;
		}
		if (is_p010) tr->p010_frames++;
		if (out->want_p010_eis) tr->eis_active_frames++;
		if (!tr->has_pts) {
			tr->first_pts_ns = pts_ns;
			tr->last_pts_ns = pts_ns;
			tr->has_pts = true;
		} else if (pts_ns <= tr->last_pts_ns) {
			out->pts_monotonic_ok = false;
			tr->pts_backwards++;
		} else {
			uint64_t delta = pts_ns - tr->last_pts_ns;
			out->pts_delta_ns = delta;
			/* Exact integer-ns rational period bounds (e.g. 60fps: 16666666..16666667 ns) */
			uint64_t nom_hi = nom_ns + ((1000000000ULL % (uint64_t)fps != 0ULL) ? 1ULL : 0ULL);
			uint64_t exact_jit = 0ULL;
			if (delta < nom_ns) {
				exact_jit = nom_ns - delta;
			} else if (delta > nom_hi) {
				exact_jit = delta - nom_hi;
			}
			if (exact_jit > tr->max_abs_jitter_ns) {
				tr->max_abs_jitter_ns = exact_jit;
			}
			if (exact_jit > tr->hdr_jitter_max_ns) {
				tr->hdr_jitter_max_ns = exact_jit;
			}
			/* Frame drop detection when inter-frame delta exceeds 1.75x nominal period */
			if (delta > (nom_ns * 7ULL) / 4ULL) {
				uint64_t intervals = (delta + nom_ns / 2ULL) / nom_ns;
				if (intervals > 1ULL) {
					uint32_t drops = (intervals - 1ULL > 1000ULL) ? 1000u : (uint32_t)(intervals - 1ULL);
					out->est_dropped_frames = drops;
					tr->est_drops += drops;
				}
			}
			tr->last_pts_ns = pts_ns;
		}
	}
	return true;
}

/* ============================================================================
 * 7. Wave 18: 4K30/4K60/1080p60 Multi-Cam Video Recording Zoom Coordinator
 * ============================================================================ */

static void
cam_video_lens_optics(uint32_t sensor, bool isz_2x, float *fov_deg, float *readout_sec)
{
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
	if (fov_deg != NULL) *fov_deg = fov;
	if (readout_sec != NULL) *readout_sec = ro;
}

static uint64_t
cam_video_grid_pts_at(uint64_t base_pts_ns, uint64_t frame_idx, uint64_t fps)
{
	uint64_t whole_sec = frame_idx / fps;
	uint64_t rem_f = frame_idx % fps;
	return base_pts_ns + whole_sec * 1000000000ULL +
	    (rem_f * 1000000000ULL + fps / 2ULL) / fps;
}

void
cam_video_multicam_zoom_init(struct cam_video_multicam_zoom *vz,
    uint32_t initial_sensor, uint32_t target_fps, int color_space)
{
	if (vz == NULL) return;
	memset(vz, 0, sizeof(*vz));
	uint32_t s = (initial_sensor == 3u) ? 3u : 1u;
	uint32_t fps = (target_fps >= 1u && target_fps <= 240u) ? target_fps : 60u;
	int cs = (color_space >= CAM_CS_SRGB && color_space <= CAM_CS_BT2020_PQ)
	    ? color_space : CAM_CS_DISPLAY_P3;

	cam_zoom_ctrl_init(&vz->zoom, s);
	cam_multicam_sync_init(&vz->sync, s, false);
	cam_video_hdr_eis_tracker_init(&vz->hdr_tr);
	vz->target_fps = fps;
	vz->color_space = cs;
	vz->max_drift_ns = CAM_VIDEO_ZOOM_MAX_AV_DRIFT_NS;
	vz->eis_ramp_step = 3u; /* steady state until a lens switch occurs */
	cam_video_lens_optics(s, false, &vz->lens_fov_deg, &vz->lens_readout_sec);
	if (!cam_sensor_stock_ccm_for_space(s, 5000.0f, cs, vz->cur_ccm_space)) {
		cam_set_identity_ccm(vz->cur_ccm_space);
	}
	vz->valid = true;
}

void
cam_video_multicam_zoom_set_otp(struct cam_video_multicam_zoom *vz,
    uint32_t sensor, const struct cam_sensor_otp_cal *otp)
{
	if (vz == NULL || sensor > 3u) return;
	cam_zoom_ctrl_set_sensor_otp(&vz->zoom, sensor, otp);
	cam_multicam_sync_set_otp(&vz->sync, sensor, otp);
}

bool
cam_video_multicam_zoom_step(struct cam_video_multicam_zoom *vz,
    const struct cam_video_zoom_frame_in *in, struct cam_video_zoom_frame_out *out)
{
	if (vz == NULL || !vz->valid || in == NULL || out == NULL) {
		return false;
	}
	if (in->raw_pts_ns == 0ULL || in->width < 64u || in->height < 64u) {
		return false;
	}
	memset(out, 0, sizeof(*out));

	uint64_t fps = (uint64_t)((vz->target_fps >= 1u && vz->target_fps <= 240u) ? vz->target_fps : 60u);
	uint64_t nom_ns = 1000000000ULL / fps;
	uint64_t nom_hi = nom_ns + ((1000000000ULL % fps != 0ULL) ? 1ULL : 0ULL);
	int64_t max_drift = (vz->max_drift_ns > 0LL) ? vz->max_drift_ns : CAM_VIDEO_ZOOM_MAX_AV_DRIFT_NS;

	/* 1. Reject stale / out-of-order timestamps without retrograding PTS or raw clock */
	if (vz->has_pts && in->raw_pts_ns <= vz->last_raw_ns) {
		vz->stale_ooo_drops++;
		out->frame_dropped_stale = true;
		out->active_sensor = vz->sync.active_sensor;
		out->isz_active = vz->sync.active_isz;
		out->switch_epoch = vz->sync.switch_epoch;
		out->paced_pts_ns = vz->last_pts_ns;
		out->color_space = vz->color_space;
		out->lens_fov_deg = vz->lens_fov_deg;
		out->lens_readout_sec = vz->lens_readout_sec;
		memcpy(out->ccm_space, vz->cur_ccm_space, sizeof(out->ccm_space));
		return true;
	}

	float lux_in = isfinite(in->measured_lux) ? in->measured_lux : vz->sync.live_lux;
	float cct_in = (isfinite(in->measured_cct) && in->measured_cct >= 1800.0f &&
	    in->measured_cct <= 12000.0f) ? in->measured_cct : vz->sync.live_cct;
	float drc_in = (isfinite(in->measured_drc) && in->measured_drc >= 1.0f &&
	    in->measured_drc <= 3.0f) ? in->measured_drc : vz->sync.live_drc;
	float wb_in[3] = {
		(isfinite(in->measured_wb[0]) && in->measured_wb[0] >= 0.25f)
		    ? m3_clampf(in->measured_wb[0], 0.40f, 6.00f) : vz->sync.live_wb[0],
		1.0f,
		(isfinite(in->measured_wb[2]) && in->measured_wb[2] >= 0.25f)
		    ? m3_clampf(in->measured_wb[2], 0.40f, 6.00f) : vz->sync.live_wb[2],
	};
	float ev_err_in = isfinite(in->measured_ev_err_stops)
	    ? m3_clampf(in->measured_ev_err_stops, -4.0f, 4.0f) : 0.0f;
	float bright_in = isfinite(in->measured_bright_frac)
	    ? m3_clampf(in->measured_bright_frac, 0.0f, 2.0f) : 0.0f;
	uint64_t now_ms = in->raw_pts_ns / 1000000ULL;

	/* 2. Side-effect-free check for stale delayed frames from the previous physical sensor */
	if (in->frame_sensor != CAM_VIDEO_ZOOM_SENSOR_AUTO) {
		if (in->frame_sensor > 3u) {
			vz->stale_ooo_drops++;
			out->frame_dropped_stale = true;
			out->active_sensor = vz->sync.active_sensor;
			out->isz_active = vz->sync.active_isz;
			out->switch_epoch = vz->sync.switch_epoch;
			out->paced_pts_ns = vz->last_pts_ns;
			out->color_space = vz->color_space;
			out->lens_fov_deg = vz->lens_fov_deg;
			out->lens_readout_sec = vz->lens_readout_sec;
			memcpy(out->ccm_space, vz->cur_ccm_space, sizeof(out->ccm_space));
			return true;
		}
		struct cam_zoom_ctrl zprobe = vz->zoom;
		struct cam_zoom_decision zd_probe;
		cam_zoom_ctrl_step_spectral(&zprobe, in->requested_zoom, now_ms, lux_in, cct_in,
		    wb_in, drc_in, &zd_probe);
		if (in->frame_sensor != zd_probe.active_sensor) {
			vz->stale_ooo_drops++;
			out->frame_dropped_stale = true;
			out->active_sensor = vz->sync.active_sensor;
			out->isz_active = vz->sync.active_isz;
			out->switch_epoch = vz->sync.switch_epoch;
			out->paced_pts_ns = vz->last_pts_ns;
			out->color_space = vz->color_space;
			out->lens_fov_deg = vz->lens_fov_deg;
			out->lens_readout_sec = vz->lens_readout_sec;
			memcpy(out->ccm_space, vz->cur_ccm_space, sizeof(out->ccm_space));
			return true;
		}
	}

	/* 3. Execute spectral zoom controller & multi-cam sync state transition */
	uint32_t prev_sensor = vz->sync.active_sensor;
	bool prev_isz = vz->sync.active_isz;
	struct cam_zoom_decision zd;
	cam_zoom_ctrl_step_spectral(&vz->zoom, in->requested_zoom, now_ms, lux_in, cct_in,
	    wb_in, drc_in, &zd);

	bool cross_sw = (zd.active_sensor != prev_sensor);
	bool isz_sw = (!cross_sw && zd.isz_active != prev_isz);
	bool any_sw = (cross_sw || isz_sw);
	bool lsc_inv = false;

	if (any_sw) {
		struct cam_multicam_switch_out sw_out;
		(void)cam_multicam_sync_switch(&vz->sync, zd.active_sensor, zd.isz_active, &sw_out);
		lsc_inv = sw_out.lsc_invalidated;
		vz->lens_switches++;
		if (cross_sw) {
			vz->cross_sensor_switches++;
			/* Anchor zoom ramp WB to sync's exact prev-sensor -> dst-sensor spectral+OTP WB
			 * so callers passing either src or dst WB on cut frame never double-convert. */
			vz->zoom.start_wb[0] = vz->sync.live_wb[0];
			vz->zoom.start_wb[1] = 1.0f;
			vz->zoom.start_wb[2] = vz->sync.live_wb[2];
			zd.smooth_wb[0] = vz->sync.live_wb[0];
			zd.smooth_wb[1] = 1.0f;
			zd.smooth_wb[2] = vz->sync.live_wb[2];
		}
		cam_video_lens_optics(zd.active_sensor, zd.isz_active,
		    &vz->lens_fov_deg, &vz->lens_readout_sec);
		vz->eis_ramp_step = 0u;

		float dst_ccm_space[9];
		if (!cam_sensor_stock_ccm_for_space(zd.active_sensor, sw_out.handoff.base.dst_cct,
		    vz->color_space, dst_ccm_space)) {
			cam_set_identity_ccm(dst_ccm_space);
		}
		if (cross_sw) {
			/* Cross-sensor cut: atomically load target sensor native CCM in target color space */
			memcpy(vz->cur_ccm_space, dst_ccm_space, sizeof(vz->cur_ccm_space));
			vz->ccm_ramp_step = 0u;
			vz->ccm_ramp_total = 0u;
		} else {
			/* Same-sensor 1x <-> 2x ISZ: smooth 4-frame CCM ramp in target color space */
			memcpy(vz->ccm_ramp_src, vz->cur_ccm_space, sizeof(vz->ccm_ramp_src));
			memcpy(vz->ccm_ramp_dst, dst_ccm_space, sizeof(vz->ccm_ramp_dst));
			vz->ccm_ramp_step = 0u;
			vz->ccm_ramp_total = CAM_ZOOM_ISZ_TRANSITION_FRAMES;
		}
	} else {
		/* Tick N+2 hardware exposure-delay pipeline on steady active-sensor frame */
		(void)cam_exp_pipe_on_frame(&vz->sync.exp_pipe, vz->sync.switch_epoch,
		    vz->sync.active_sensor, NULL, NULL, NULL);
		/* Seed initial live WB on frame 0; afterwards preserve converged WB for smooth tracking */
		const float *wb_seed = vz->sync.has_live ? vz->sync.live_wb : wb_in;
		(void)cam_multicam_sync_update_live(&vz->sync, vz->sync.switch_epoch,
		    vz->sync.active_sensor, vz->sync.exp_pipe.active_exp_ns,
		    vz->sync.exp_pipe.active_gain_x, wb_seed, lux_in, cct_in, drc_in, NULL);
		if (vz->ccm_ramp_total > 0u && vz->ccm_ramp_step < vz->ccm_ramp_total) {
			vz->ccm_ramp_step++;
			float t = (float)vz->ccm_ramp_step / (float)vz->ccm_ramp_total;
			float alpha = t * t * (3.0f - 2.0f * t);
			float blended[9];
			if (cam_blend_ccm_smooth(vz->ccm_ramp_src, vz->ccm_ramp_dst, alpha, blended)) {
				memcpy(vz->cur_ccm_space, blended, sizeof(vz->cur_ccm_space));
			} else {
				memcpy(vz->cur_ccm_space, vz->ccm_ramp_dst, sizeof(vz->cur_ccm_space));
			}
		} else {
			float live_ccm[9];
			if (cam_sensor_stock_ccm_for_space(zd.active_sensor, vz->sync.live_cct,
			    vz->color_space, live_ccm)) {
				memcpy(vz->cur_ccm_space, live_ccm, sizeof(vz->cur_ccm_space));
			}
		}
	}

	/* 4. N+2 gated smooth AE/AWB convergence + strict zero-blowout highlight guard */
	float ae_delta_stops = 0.0f;
	float conv_wb[3] = { zd.smooth_wb[0], 1.0f, zd.smooth_wb[2] };
	bool ae_gated = false;
	(void)cam_multicam_converge_step(&vz->sync, vz->sync.switch_epoch, vz->sync.active_sensor,
	    ev_err_in, zd.smooth_wb, bright_in, &ae_delta_stops, conv_wb, &ae_gated);

	bool hi_clamped = false;
	float eff_ev_scale = (isfinite(zd.smooth_ev_scale) && zd.smooth_ev_scale > 0.1f)
	    ? zd.smooth_ev_scale : 1.0f;
	if (bright_in > 0.01f) {
		/* Prevent both immediate ramp EV and N+2 AE step from exceeding 0.92 highlight ceiling */
		float max_scale = CAM_VIDEO_ZOOM_HI_CEILING / bright_in;
		if (max_scale < 0.50f) max_scale = 0.50f;
		if (eff_ev_scale > max_scale) {
			eff_ev_scale = max_scale;
			hi_clamped = true;
		}
		if (ae_delta_stops > 0.0f) {
			float max_ae = (bright_in >= CAM_VIDEO_ZOOM_HI_CEILING)
			    ? 0.0f : log2f(CAM_VIDEO_ZOOM_HI_CEILING / bright_in);
			if (max_ae < 0.0f) max_ae = 0.0f;
			if (ae_delta_stops > max_ae) {
				ae_delta_stops = max_ae;
				hi_clamped = true;
			}
		}
	}
	if (hi_clamped) {
		vz->highlight_clamp_count++;
	}
	if (!ae_gated && fabsf(ae_delta_stops) > 0.01f) {
		double mul = pow(2.0, (double)ae_delta_stops);
		double prod = (double)vz->sync.exp_pipe.active_exp_ns *
		    (double)vz->sync.exp_pipe.active_gain_x * mul;
		double next_exp = (double)vz->sync.exp_pipe.active_exp_ns;
		double next_gain = prod / next_exp;
		if (next_gain < 1.0) {
			next_exp = prod;
			next_gain = 1.0;
		} else if (next_gain > 32.0) {
			next_exp = prod / 32.0;
			next_gain = 32.0;
		}
		if (next_exp < 50000.0) next_exp = 50000.0;
		if (next_exp > (double)nom_ns) next_exp = (double)nom_ns;
		(void)cam_exp_pipe_enqueue(&vz->sync.exp_pipe, vz->sync.switch_epoch,
		    (uint64_t)(next_exp + 0.5), (float)next_gain);
	}

	/* 5. Exact rational-grid PTS pacing (0.00 ms HDR jitter when within +/-2.0 ms wall-clock lock) */
	uint64_t paced = in->raw_pts_ns;
	int64_t drift_ns = 0LL;
	uint64_t hdr_jit_ns = 0ULL;

	if (!vz->has_pts) {
		vz->base_pts_ns = in->raw_pts_ns;
		vz->grid_frame_idx = 0ULL;
		vz->last_pts_ns = in->raw_pts_ns;
		vz->last_raw_ns = in->raw_pts_ns;
		vz->last_sensor_seq = in->sensor_seq;
		vz->has_pts = true;
	} else {
		uint64_t next_idx = vz->grid_frame_idx + 1ULL;
		if (in->raw_pts_ns > vz->base_pts_ns) {
			uint64_t elapsed = in->raw_pts_ns - vz->base_pts_ns;
			uint64_t est_idx = (elapsed / 1000000000ULL) * fps +
			    ((elapsed % 1000000000ULL) * fps + 500000000ULL) / 1000000000ULL;
			if (est_idx > vz->grid_frame_idx) {
				next_idx = est_idx;
			}
		}
		uint64_t cand = cam_video_grid_pts_at(vz->base_pts_ns, next_idx, fps);
		uint64_t abs_cand_drift = (cand >= in->raw_pts_ns)
		    ? (cand - in->raw_pts_ns) : (in->raw_pts_ns - cand);

		if (abs_cand_drift <= (uint64_t)max_drift && cand > vz->last_pts_ns) {
			paced = cand;
			vz->grid_frame_idx = next_idx;
		} else {
			/* Hard-clamp strictly inside [raw - max_drift, raw + max_drift] & re-anchor */
			if (cand >= in->raw_pts_ns) {
				paced = in->raw_pts_ns + (uint64_t)max_drift;
			} else {
				paced = (in->raw_pts_ns > (uint64_t)max_drift)
				    ? (in->raw_pts_ns - (uint64_t)max_drift) : in->raw_pts_ns;
			}
			if (paced <= vz->last_pts_ns) {
				paced = vz->last_pts_ns + 1ULL;
			}
			vz->base_pts_ns = paced;
			vz->grid_frame_idx = 0ULL;
			vz->pts_reanchors++;
		}

		uint64_t step_delta = paced - vz->last_pts_ns;
		if (step_delta < nom_ns) {
			hdr_jit_ns = nom_ns - step_delta;
		} else if (step_delta > nom_hi) {
			hdr_jit_ns = step_delta - nom_hi;
		} else {
			hdr_jit_ns = 0ULL;
		}
		if (hdr_jit_ns > vz->hdr_jitter_max_ns) {
			vz->hdr_jitter_max_ns = hdr_jit_ns;
		}

		if (paced >= in->raw_pts_ns) {
			uint64_t d = paced - in->raw_pts_ns;
			drift_ns = (d > (uint64_t)INT64_MAX) ? INT64_MAX : (int64_t)d;
			if (d > vz->max_abs_drift_ns) vz->max_abs_drift_ns = d;
		} else {
			uint64_t d = in->raw_pts_ns - paced;
			drift_ns = (d > (uint64_t)INT64_MAX) ? -INT64_MAX : -(int64_t)d;
			if (d > vz->max_abs_drift_ns) vz->max_abs_drift_ns = d;
		}
		vz->last_pts_ns = paced;
		vz->last_raw_ns = in->raw_pts_ns;
		vz->last_sensor_seq = in->sensor_seq;
	}

	/* 6. Smooth 3-frame EIS ramp-in across lens/ISZ switch (Frame 0 = 0.00 -> 0.35 -> 0.70 -> 1.00) */
	float ramp_gain = 1.0f;
	if (vz->eis_ramp_step == 0u) {
		ramp_gain = 0.0f;
		vz->eis_ramp_step = 1u;
	} else if (vz->eis_ramp_step == 1u) {
		ramp_gain = 0.35f;
		vz->eis_ramp_step = 2u;
	} else if (vz->eis_ramp_step == 2u) {
		ramp_gain = 0.70f;
		vz->eis_ramp_step = 3u;
	}

	float req_dx = isfinite(in->eis_req_dx_px) ? in->eis_req_dx_px : 0.0f;
	float req_dy = isfinite(in->eis_req_dy_px) ? in->eis_req_dy_px : 0.0f;
	float req_rx = isfinite(in->eis_req_rs_x_px) ? in->eis_req_rs_x_px : 0.0f;
	float req_ry = isfinite(in->eis_req_rs_y_px) ? in->eis_req_rs_y_px : 0.0f;

	/* 7. Populate HDR / P010 / OIS_MOVIE / EIS frame plan */
	struct cam_video_hdr_eis_cfg hcfg;
	memset(&hcfg, 0, sizeof(hcfg));
	hcfg.sensor = zd.active_sensor;
	hcfg.width = in->width;
	hcfg.height = in->height;
	hcfg.target_fps = (uint32_t)fps;
	hcfg.pixel_format = in->pixel_format;
	hcfg.color_space = vz->color_space;
	hcfg.stab_mode = in->stab_mode;
	hcfg.video_recording = true;
	(void)cam_video_hdr_eis_plan_step(&vz->hdr_tr, &hcfg, paced, &out->hdr_plan);

	vz->frames_emitted++;
	out->frame_dropped_stale = false;
	out->active_sensor = zd.active_sensor;
	out->isz_active = zd.isz_active;
	out->lens_switched = any_sw;
	out->cross_sensor_switch = cross_sw;
	out->switch_epoch = vz->sync.switch_epoch;
	out->sensor_sub_zoom = zd.sensor_sub_zoom;
	out->paced_pts_ns = paced;
	out->av_drift_ns = drift_ns;
	out->hdr_jitter_ns = hdr_jit_ns;
	out->effective_ev_scale = eff_ev_scale;
	out->ae_ev_delta_stops = ae_delta_stops;
	out->ae_gated = ae_gated;
	out->highlight_clamped = hi_clamped;
	out->effective_wb[0] = conv_wb[0];
	out->effective_wb[1] = 1.0f;
	out->effective_wb[2] = conv_wb[2];
	out->effective_drc = zd.smooth_drc;
	memcpy(out->ccm_space, vz->cur_ccm_space, sizeof(out->ccm_space));
	out->color_space = vz->color_space;
	out->lsc_invalidated = lsc_inv;
	out->lens_fov_deg = vz->lens_fov_deg;
	out->lens_readout_sec = vz->lens_readout_sec;
	out->eis_ramp_gain = ramp_gain;
	out->eis_dx_px = req_dx * ramp_gain;
	out->eis_dy_px = req_dy * ramp_gain;
	out->eis_rs_x_px = req_rx * ramp_gain;
	out->eis_rs_y_px = req_ry * ramp_gain;
	return true;
}
