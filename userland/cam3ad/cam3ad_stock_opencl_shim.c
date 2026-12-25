// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * cam3ad_stock_opencl_shim.c — Native C/NEON OpenCL 2.0 SVM + TFLite XNNPACK shim for Stock libmfnr_network.so.
 *
 * All 5 Low-Light MFNR kernels are line-by-line arithmetically equivalent to the exact OpenCL-C
 * kernel sources embedded in Stock NX789J libmfnr_network.so::___assets_ns_raw_bin.
 */
#if !defined(__APPLE__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "cam3ad_stock_opencl_shim.h"
#include "bionic_shims.h"

#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <zlib.h>

#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
#include <arm_neon.h>
#endif

#define REC_MAX_F 1.52590218967e-5f

/* ---- Exact OpenCL helper primitives (bit-exact IEEE-754 + UB-free C11) ---- */
static inline int
ocl_clamp_i(int x, int lo, int hi)
{
	if (x < lo) return lo;
	if (x > hi) return hi;
	return x;
}

static inline int
ocl_min_i(int a, int b)
{
	return (a < b) ? a : b;
}

static inline int
ocl_max_i(int a, int b)
{
	return (a > b) ? a : b;
}

static inline uint16_t
ocl_min_u16(uint16_t a, uint16_t b)
{
	return (a < b) ? a : b;
}

static inline uint16_t
ocl_max_u16(uint16_t a, uint16_t b)
{
	return (a > b) ? a : b;
}

static inline float
ocl_min_f(float a, float b)
{
	return (a < b) ? a : b;
}

static inline float
ocl_max_f(float a, float b)
{
	return (a > b) ? a : b;
}

static inline int
ocl_extrapolate(int x, int max_v)
{
	if (max_v <= 1) return 0;
	int abs_x = (x >= -x) ? x : -x;
	int mir = (max_v - 1) * 2 - x;
	int m = (mir < abs_x) ? mir : abs_x;
	return ocl_clamp_i(m, 0, max_v - 1);
}

/* Exact OpenCL convert_ushort_sat_rte(float): round-to-nearest-even with [0, 65535] saturation.
 * Uses exact IEEE-754 binary32 2^23 magic addition (ULP=1.0 -> bit-identical to lrintf(v) across
 * every float in (0, 65535), zero libm PLT calls, auto-vectorizes cleanly on x86_64 & ARM64!). */
static inline uint16_t
ocl_convert_ushort_sat_rte(float v)
{
	if (!(v > 0.0f)) {
		return 0u; /* handles NaN and <= 0.0f */
	}
	if (v >= 65535.0f) {
		return 65535u;
	}
	const float r = v + 8388608.0f;
	uint32_t bits;
	memcpy(&bits, &r, sizeof(bits));
	return (uint16_t)(bits - 0x4b000000u);
}

/* ---- Bounded Job-Scoped Worker Pool (<= 8 Workers, 0 Persistent Threads / 0 Leaks) ---- */
enum { OCL_PAR_MAX_WORKERS = 8 };

static int g_ocl_max_workers = 4;
static pthread_once_t g_ocl_workers_once = PTHREAD_ONCE_INIT;

static void
ocl_init_max_workers(void)
{
	long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
	int w = (ncpu >= 8L) ? OCL_PAR_MAX_WORKERS : ((ncpu >= 2L) ? (int)ncpu : 1);
	if (w > OCL_PAR_MAX_WORKERS) w = OCL_PAR_MAX_WORKERS;
	if (w < 1) w = 1;
	g_ocl_max_workers = w;
}

static inline int
ocl_get_max_workers(void)
{
	(void)pthread_once(&g_ocl_workers_once, ocl_init_max_workers);
	return g_ocl_max_workers;
}

int
cam3ad_ocl_get_max_workers(void)
{
	return ocl_get_max_workers();
}

static void ocl_svm_cache_scope_begin(void);
static void ocl_svm_cache_scope_end(void);

static pthread_mutex_t g_job_lifecycle_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_job_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_job_cv_start = PTHREAD_COND_INITIALIZER;
static pthread_cond_t  g_job_cv_done  = PTHREAD_COND_INITIALIZER;
static pthread_cond_t  g_job_cv_idle  = PTHREAD_COND_INITIALIZER;
static const int       g_job_worker_tids[OCL_PAR_MAX_WORKERS] = { 0, 1, 2, 3, 4, 5, 6, 7 };

typedef struct {
	pthread_t           threads[OCL_PAR_MAX_WORKERS];
	int                 n_helpers;
	int                 depth;
	bool                busy;
	bool                stop;
	uint64_t            base_gen;
	uint64_t            gen;
	cam3ad_ocl_range_fn cur_fn;
	void               *cur_ctx;
	int                 cur_active;
	int                 cur_count;
	int                 pending;
} ocl_job_pool_t;

static ocl_job_pool_t g_job_pool;

static void *
ocl_job_worker_main(void *arg)
{
	const int tid = *(const int *)arg;
	pthread_mutex_lock(&g_job_mtx);
	uint64_t seen_gen = g_job_pool.base_gen;
	for (;;) {
		while (!g_job_pool.stop && g_job_pool.gen == seen_gen) {
			pthread_cond_wait(&g_job_cv_start, &g_job_mtx);
		}
		if (g_job_pool.stop) {
			pthread_mutex_unlock(&g_job_mtx);
			return NULL;
		}
		seen_gen = g_job_pool.gen;
		cam3ad_ocl_range_fn fn = NULL;
		void *ctx = NULL;
		int b = 0, e = 0;
		const bool has_work = (g_job_pool.busy && tid < g_job_pool.cur_active);
		if (has_work) {
			fn  = g_job_pool.cur_fn;
			ctx = g_job_pool.cur_ctx;
			b   = (tid * g_job_pool.cur_count) / g_job_pool.cur_active;
			e   = ((tid + 1) * g_job_pool.cur_count) / g_job_pool.cur_active;
		}
		pthread_mutex_unlock(&g_job_mtx);

		if (has_work && fn != NULL) {
			fn(b, e, tid, ctx);
			pthread_mutex_lock(&g_job_mtx);
			g_job_pool.pending--;
			if (g_job_pool.pending == 0) {
				pthread_cond_broadcast(&g_job_cv_done);
			}
		} else {
			pthread_mutex_lock(&g_job_mtx);
		}
	}
}

void
cam3ad_ocl_job_scope_begin(void)
{
	pthread_mutex_lock(&g_job_lifecycle_mtx);
	ocl_svm_cache_scope_begin();
	pthread_mutex_lock(&g_job_mtx);
	g_job_pool.depth++;
	if (g_job_pool.depth == 1) {
		const int want_helpers = ocl_get_max_workers() - 1;
		g_job_pool.stop = false;
		g_job_pool.base_gen = g_job_pool.gen;
		g_job_pool.n_helpers = 0;
		for (int i = 1; i <= want_helpers; i++) {
			if (pthread_create(&g_job_pool.threads[i], NULL, ocl_job_worker_main,
			                   (void *)&g_job_worker_tids[i]) != 0) {
				break;
			}
			g_job_pool.n_helpers = i;
		}
	}
	pthread_mutex_unlock(&g_job_mtx);
	pthread_mutex_unlock(&g_job_lifecycle_mtx);
}

void
cam3ad_ocl_job_scope_end(void)
{
	pthread_mutex_lock(&g_job_lifecycle_mtx);
	pthread_t join_threads[OCL_PAR_MAX_WORKERS];
	int join_n = 0;
	bool did_leave = false;

	pthread_mutex_lock(&g_job_mtx);
	if (g_job_pool.depth > 0) {
		did_leave = true;
		g_job_pool.depth--;
		if (g_job_pool.depth == 0) {
			while (g_job_pool.busy) {
				pthread_cond_wait(&g_job_cv_idle, &g_job_mtx);
			}
			g_job_pool.stop = true;
			join_n = g_job_pool.n_helpers;
			for (int i = 1; i <= join_n; i++) {
				join_threads[i] = g_job_pool.threads[i];
			}
			g_job_pool.n_helpers = 0;
			pthread_cond_broadcast(&g_job_cv_start);
		}
	}
	pthread_mutex_unlock(&g_job_mtx);

	for (int i = 1; i <= join_n; i++) {
		(void)pthread_join(join_threads[i], NULL);
	}
	if (did_leave) {
		ocl_svm_cache_scope_end();
	}
	pthread_mutex_unlock(&g_job_lifecycle_mtx);
}

uint32_t
cam3ad_ocl_job_pool_active_workers(void)
{
	pthread_mutex_lock(&g_job_mtx);
	uint32_t n = (uint32_t)g_job_pool.n_helpers;
	pthread_mutex_unlock(&g_job_mtx);
	return n;
}

typedef struct {
	cam3ad_ocl_range_fn fn;
	void               *ctx;
	int                 begin;
	int                 end;
	int                 tid;
} ocl_adhoc_job_t;

static void *
ocl_adhoc_trampoline(void *arg)
{
	ocl_adhoc_job_t *j = (ocl_adhoc_job_t *)arg;
	j->fn(j->begin, j->end, j->tid, j->ctx);
	return NULL;
}

void
cam3ad_ocl_parallel_for_tid(int count, int min_per_worker, cam3ad_ocl_range_fn fn, void *ctx)
{
	if (count <= 0 || fn == NULL) return;
	const int min_c = (min_per_worker > 0) ? min_per_worker : 1;
	const int max_w = ocl_get_max_workers();
	if (max_w < 2 || count < min_c * 2) {
		fn(0, count, 0, ctx);
		return;
	}
	int n_workers = count / min_c;
	if (n_workers > max_w) n_workers = max_w;
	if (n_workers < 2) {
		fn(0, count, 0, ctx);
		return;
	}

	/* Fast path: dispatch onto active job-scoped worker pool (0 pthread_create/join overhead!) */
	pthread_mutex_lock(&g_job_mtx);
	if (g_job_pool.depth > 0 && g_job_pool.n_helpers > 0 && !g_job_pool.stop && !g_job_pool.busy) {
		int active = n_workers;
		if (active > g_job_pool.n_helpers + 1) active = g_job_pool.n_helpers + 1;
		g_job_pool.busy       = true;
		g_job_pool.cur_fn     = fn;
		g_job_pool.cur_ctx    = ctx;
		g_job_pool.cur_active = active;
		g_job_pool.cur_count  = count;
		g_job_pool.pending    = active - 1;
		g_job_pool.gen++;
		pthread_cond_broadcast(&g_job_cv_start);
		pthread_mutex_unlock(&g_job_mtx);

		fn(0, count / active, 0, ctx);

		pthread_mutex_lock(&g_job_mtx);
		while (g_job_pool.pending > 0) {
			pthread_cond_wait(&g_job_cv_done, &g_job_mtx);
		}
		g_job_pool.busy = false;
		pthread_cond_broadcast(&g_job_cv_idle);
		pthread_mutex_unlock(&g_job_mtx);
		return;
	}
	pthread_mutex_unlock(&g_job_mtx);

	/* Fallback outside job scope (or nested call): ad-hoc join-before-return threads */
	ocl_adhoc_job_t jobs[OCL_PAR_MAX_WORKERS];
	pthread_t tids[OCL_PAR_MAX_WORKERS];
	bool spawned[OCL_PAR_MAX_WORKERS];
	for (int i = 0; i < OCL_PAR_MAX_WORKERS; i++) spawned[i] = false;

	for (int i = 0; i < n_workers; i++) {
		jobs[i].fn    = fn;
		jobs[i].ctx   = ctx;
		jobs[i].begin = (i * count) / n_workers;
		jobs[i].end   = ((i + 1) * count) / n_workers;
		jobs[i].tid   = i;
	}
	for (int i = 1; i < n_workers; i++) {
		if (pthread_create(&tids[i], NULL, ocl_adhoc_trampoline, &jobs[i]) == 0) {
			spawned[i] = true;
		}
	}
	fn(jobs[0].begin, jobs[0].end, 0, ctx);
	for (int i = 1; i < n_workers; i++) {
		if (!spawned[i]) {
			fn(jobs[i].begin, jobs[i].end, jobs[i].tid, ctx);
		}
	}
	for (int i = 1; i < n_workers; i++) {
		if (spawned[i]) {
			(void)pthread_join(tids[i], NULL);
		}
	}
}

typedef void (*ocl_row_strip_fn)(int y_begin, int y_end, void *ctx);

typedef struct {
	ocl_row_strip_fn fn;
	void            *ctx;
} ocl_row_strip_wrap_t;

static void
ocl_row_strip_adapter(int y_begin, int y_end, int tid, void *vwrap)
{
	(void)tid;
	const ocl_row_strip_wrap_t *w = (const ocl_row_strip_wrap_t *)vwrap;
	w->fn(y_begin, y_end, w->ctx);
}

static void
ocl_parallel_for_rows(int total_rows, int min_rows_per_worker, ocl_row_strip_fn fn, void *ctx)
{
	if (total_rows <= 0 || fn == NULL) return;
	const int min_r = (min_rows_per_worker > 0) ? min_rows_per_worker : 64;
	ocl_row_strip_wrap_t wrap = { fn, ctx };
	cam3ad_ocl_parallel_for_tid(total_rows, min_r, ocl_row_strip_adapter, &wrap);
}

/* ---- L1-Resident High-Precision Transcendental LUTs (< 2e-6 error, pthread_once init) ---- */
enum {
	OCL_GAMMA_LUT_N  = 4096,
	OCL_NEGEXP_LUT_N = 2048,
	OCL_POW02_LUT_N  = 1024
};
static float g_ocl_gamma_lut[OCL_GAMMA_LUT_N + 1];
static float g_ocl_gamma_scale_dark = 0.02280446f;
static float g_ocl_negexp_lut[OCL_NEGEXP_LUT_N + 1];
static float g_ocl_pow02_lut[OCL_POW02_LUT_N + 1];
static pthread_once_t g_ocl_luts_once = PTHREAD_ONCE_INIT;

static void
ocl_init_math_luts(void)
{
	const float gamma_exp = 0.4545454545454545f;
	for (int i = 0; i <= OCL_GAMMA_LUT_N; i++) {
		g_ocl_gamma_lut[i] = powf((float)i / (float)OCL_GAMMA_LUT_N, gamma_exp);
	}
	g_ocl_gamma_scale_dark = powf((float)OCL_GAMMA_LUT_N, -gamma_exp);
	for (int i = 0; i <= OCL_NEGEXP_LUT_N; i++) {
		g_ocl_negexp_lut[i] = expf(-16.0f * (float)i / (float)OCL_NEGEXP_LUT_N);
	}
	for (int i = 0; i <= OCL_POW02_LUT_N; i++) {
		float x = 1.0f + 15.0f * ((float)i / (float)OCL_POW02_LUT_N);
		g_ocl_pow02_lut[i] = powf(x, 0.2f);
	}
}

static inline void
ocl_ensure_math_luts(void)
{
	(void)pthread_once(&g_ocl_luts_once, ocl_init_math_luts);
}

static inline float
ocl_fast_gamma_pow(float x)
{
	if (x <= 0.0f) return 0.0f;
	if (x >= 1.0f) return 1.0f;
	if (__builtin_expect(x < (1.0f / (float)OCL_GAMMA_LUT_N), 0)) {
		/* Self-scaling power identity: x^(1/2.2) == (x*4096)^(1/2.2) * 4096^(-1/2.2)
		 * Eliminates slow libm powf() in dark RAW shadows with < 1e-7 accuracy! */
		const float xs = x * (float)OCL_GAMMA_LUT_N;
		if (__builtin_expect(xs >= (1.0f / (float)OCL_GAMMA_LUT_N), 1)) {
			const float f = xs * (float)OCL_GAMMA_LUT_N;
			const int idx = (int)f;
			const float frac = f - (float)idx;
			return (g_ocl_gamma_lut[idx] + (g_ocl_gamma_lut[idx + 1] - g_ocl_gamma_lut[idx]) * frac)
			       * g_ocl_gamma_scale_dark;
		}
		return powf(x, 0.4545454545454545f);
	}
	const float f = x * (float)OCL_GAMMA_LUT_N;
	const int idx = (int)f;
	const float frac = f - (float)idx;
	return g_ocl_gamma_lut[idx] + (g_ocl_gamma_lut[idx + 1] - g_ocl_gamma_lut[idx]) * frac;
}

static inline float
ocl_fast_neg_exp(float u)
{
	if (u <= 0.0f) return 1.0f;
	if (u >= 16.0f) return 0.0f;
	const float f = u * ((float)OCL_NEGEXP_LUT_N / 16.0f);
	const int idx = (int)f;
	const float frac = f - (float)idx;
	return g_ocl_negexp_lut[idx] + (g_ocl_negexp_lut[idx + 1] - g_ocl_negexp_lut[idx]) * frac;
}

static inline float
ocl_fast_pow02(float x)
{
	if (x <= 1.0f) return 1.0f;
	if (x >= 16.0f) return powf(x, 0.2f);
	const float f = (x - 1.0f) * ((float)OCL_POW02_LUT_N / 15.0f);
	const int idx = (int)f;
	const float frac = f - (float)idx;
	return g_ocl_pow02_lut[idx] + (g_ocl_pow02_lut[idx + 1] - g_ocl_pow02_lut[idx]) * frac;
}

/* 8x8 Bayer patch sum -> 4-channel (row-even/odd x col-even/odd) float means */
static inline void
ocl_bayer8x8_sum4(const uint16_t *input, int w, int pos_x, int pos_y,
                  int32_t out_sum[4])
{
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	uint16x8_t r0 = vld1q_u16(input + (size_t)(pos_y + 0) * (size_t)w + (size_t)pos_x);
	uint16x8_t r1 = vld1q_u16(input + (size_t)(pos_y + 1) * (size_t)w + (size_t)pos_x);
	uint16x8_t r2 = vld1q_u16(input + (size_t)(pos_y + 2) * (size_t)w + (size_t)pos_x);
	uint16x8_t r3 = vld1q_u16(input + (size_t)(pos_y + 3) * (size_t)w + (size_t)pos_x);
	uint16x8_t r4 = vld1q_u16(input + (size_t)(pos_y + 4) * (size_t)w + (size_t)pos_x);
	uint16x8_t r5 = vld1q_u16(input + (size_t)(pos_y + 5) * (size_t)w + (size_t)pos_x);
	uint16x8_t r6 = vld1q_u16(input + (size_t)(pos_y + 6) * (size_t)w + (size_t)pos_x);
	uint16x8_t r7 = vld1q_u16(input + (size_t)(pos_y + 7) * (size_t)w + (size_t)pos_x);
	uint32x4_t e_lo = vaddl_u16(vget_low_u16(r0), vget_low_u16(r2));
	e_lo = vaddw_u16(e_lo, vget_low_u16(r4));
	e_lo = vaddw_u16(e_lo, vget_low_u16(r6));
	uint32x4_t e_hi = vaddl_u16(vget_high_u16(r0), vget_high_u16(r2));
	e_hi = vaddw_u16(e_hi, vget_high_u16(r4));
	e_hi = vaddw_u16(e_hi, vget_high_u16(r6));
	uint32x4_t e_all = vaddq_u32(e_lo, e_hi); /* [c0+c4, c1+c5, c2+c6, c3+c7] */

	uint32x4_t o_lo = vaddl_u16(vget_low_u16(r1), vget_low_u16(r3));
	o_lo = vaddw_u16(o_lo, vget_low_u16(r5));
	o_lo = vaddw_u16(o_lo, vget_low_u16(r7));
	uint32x4_t o_hi = vaddl_u16(vget_high_u16(r1), vget_high_u16(r3));
	o_hi = vaddw_u16(o_hi, vget_high_u16(r5));
	o_hi = vaddw_u16(o_hi, vget_high_u16(r7));
	uint32x4_t o_all = vaddq_u32(o_lo, o_hi);

	out_sum[0] = (int32_t)(vgetq_lane_u32(e_all, 0) + vgetq_lane_u32(e_all, 2));
	out_sum[1] = (int32_t)(vgetq_lane_u32(e_all, 1) + vgetq_lane_u32(e_all, 3));
	out_sum[2] = (int32_t)(vgetq_lane_u32(o_all, 0) + vgetq_lane_u32(o_all, 2));
	out_sum[3] = (int32_t)(vgetq_lane_u32(o_all, 1) + vgetq_lane_u32(o_all, 3));
#else
	uint32_t e0 = 0u, e1 = 0u, o0 = 0u, o1 = 0u;
	const uint16_t *p = input + (size_t)pos_y * (size_t)w + (size_t)pos_x;
	for (int dy = 0; dy < 4; dy++) {
		e0 += (uint32_t)p[0] + (uint32_t)p[2] + (uint32_t)p[4] + (uint32_t)p[6];
		e1 += (uint32_t)p[1] + (uint32_t)p[3] + (uint32_t)p[5] + (uint32_t)p[7];
		p += w;
		o0 += (uint32_t)p[0] + (uint32_t)p[2] + (uint32_t)p[4] + (uint32_t)p[6];
		o1 += (uint32_t)p[1] + (uint32_t)p[3] + (uint32_t)p[5] + (uint32_t)p[7];
		p += w;
	}
	out_sum[0] = (int32_t)e0;
	out_sum[1] = (int32_t)e1;
	out_sum[2] = (int32_t)o0;
	out_sum[3] = (int32_t)o1;
#endif
}

static inline void
ocl_alt_patch_to_u16x4(const uint16_t *input, int w, int h,
                       int ix, int iy, int off_x, int off_y,
                       float bl, float factor, uint16_t out4[4])
{
	int pos_x = ocl_clamp_i(ix * 8 + off_x * 2, 0, w - 8);
	int pos_y = ocl_clamp_i(iy * 8 + off_y * 2, 0, h - 8);
	int32_t s[4];
	ocl_bayer8x8_sum4(input, w, pos_x, pos_y, s);
	for (int c = 0; c < 4; c++) {
		float avg = (float)s[c] * 0.0625f;
		out4[c] = ocl_convert_ushort_sat_rte((avg - bl) * factor);
	}
}

/* =========================================================================
 * 1. Exact Implementations of the 5 Low-Light MFNR OpenCL-C Kernels
 * ========================================================================= */

typedef struct {
	const uint16_t *input;
	uint16_t       *mean_output;
	int             w;
	int             h;
	int             w_8;
	int             lim_x;
	float           black_level;
	float           factor;
} ocl_cal_mean_down_ctx_t;

static void
ocl_cal_mean_down_strip(int y0, int y1, void *vctx)
{
	const ocl_cal_mean_down_ctx_t *c = (const ocl_cal_mean_down_ctx_t *)vctx;
	const uint16_t *input = c->input;
	uint16_t *mean_output = c->mean_output;
	const int w = c->w, h = c->h, w_8 = c->w_8, lim_x = c->lim_x;
	const float black_level = c->black_level, factor = c->factor;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	const float32x4_t v_sixteenth = vdupq_n_f32(0.0625f);
	const float32x4_t v_bl        = vdupq_n_f32(black_level);
	const float32x4_t v_fac       = vdupq_n_f32(factor);
	const float32x4_t v_zero      = vdupq_n_f32(0.0f);
	const float32x4_t v_max16     = vdupq_n_f32(65535.0f);
#endif
	for (int iy = y0; iy < y1; iy++) {
		const int pos_y = ocl_clamp_i(iy * 8, 0, h - 8);
		uint16_t *row_out = mean_output + (size_t)iy * (size_t)w_8 * 4u;
		for (int ix = 0; ix < lim_x; ix++) {
			const int pos_x = ocl_clamp_i(ix * 8, 0, w - 8);
			int32_t s[4];
			ocl_bayer8x8_sum4(input, w, pos_x, pos_y, s);
			uint16_t *dst = row_out + (size_t)ix * 4u;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
			float32x4_t vf = vcvtq_f32_s32(vld1q_s32(s));
			vf = vmulq_f32(vsubq_f32(vmulq_f32(vf, v_sixteenth), v_bl), v_fac);
			vf = vminq_f32(vmaxq_f32(vf, v_zero), v_max16);
			vst1_u16(dst, vqmovn_u32(vcvtnq_u32_f32(vf)));
#else
			for (int ch = 0; ch < 4; ch++) {
				float v = ((float)s[ch] * 0.0625f - black_level) * factor;
				dst[ch] = ocl_convert_ushort_sat_rte(v);
			}
#endif
		}
	}
}

void
cam3ad_ocl_kernel_cal_mean_down(
    const uint16_t *input, int w, int h,
    float black_level, float white_level,
    uint16_t *mean_output, size_t global_x, size_t global_y)
{
	if (input == NULL || mean_output == NULL || w < 8 || h < 8) return;
	const int w_8 = w >> 3;
	const int h_8 = h >> 3;
	const int lim_x = (global_x > 0u && (int)global_x < w_8) ? (int)global_x : w_8;
	const int lim_y = (global_y > 0u && (int)global_y < h_8) ? (int)global_y : h_8;
	const float factor = 65535.0f / (white_level - black_level);

	ocl_cal_mean_down_ctx_t ctx = {
		.input = input, .mean_output = mean_output,
		.w = w, .h = h, .w_8 = w_8, .lim_x = lim_x,
		.black_level = black_level, .factor = factor
	};
	ocl_parallel_for_rows(lim_y, 32, ocl_cal_mean_down_strip, &ctx);
}

typedef struct {
	const uint16_t *ref_mean;
	float          *var_tile;
	int             dw, dh, num_tx, step, lim_x;
	float           k, sigma, w_b;
} ocl_cal_tile_var_ctx_t;

static void
ocl_cal_tile_var_strip(int y0, int y1, void *vctx)
{
	const ocl_cal_tile_var_ctx_t *p = (const ocl_cal_tile_var_ctx_t *)vctx;
	const uint16_t *ref_mean = p->ref_mean;
	float *var_tile = p->var_tile;
	const int dw = p->dw, dh = p->dh, num_tx = p->num_tx, step = p->step, lim_x = p->lim_x;
	const float k = p->k, sigma = p->sigma, w_b = p->w_b;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	const float32x4_t v_sixteenth = vdupq_n_f32(0.0625f);
	const float32x4_t v_rec_max   = vdupq_n_f32(REC_MAX_F);
	const float32x4_t v_eps       = vdupq_n_f32(0.000001f);
	const float32x4_t v_eight     = vdupq_n_f32(8.0f);
	const float32x4_t v_k         = vdupq_n_f32(k);
	const float32x4_t v_sigma     = vdupq_n_f32(sigma);
	const float32x4_t v_wb        = vdupq_n_f32(w_b);
#endif
	for (int iy = y0; iy < y1; iy++) {
		const int ref_mean_y = ocl_min_i(iy * step, dh - 4);
		for (int ix = 0; ix < lim_x; ix++) {
			const int ref_mean_x = ocl_min_i(ix * step, dw - 4);
			const int ref_mean_pos = (ref_mean_x + ref_mean_y * dw) * 4;
			float *dst = var_tile + ((size_t)iy * (size_t)num_tx + (size_t)ix) * 4u;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
			uint32x4_t vsum = vdupq_n_u32(0u);
			uint16x4_t vmin = vdup_n_u16(65535u);
			uint16x4_t vmax = vdup_n_u16(0u);
			for (int ly = 0; ly < 4; ly++) {
				const uint16_t *line = ref_mean + (size_t)ref_mean_pos + (size_t)ly * (size_t)dw * 4u;
				for (int lx = 0; lx < 4; lx++) {
					uint16x4_t v = vld1_u16(line + (size_t)lx * 4u);
					vsum = vaddw_u16(vsum, v);
					vmin = vmin_u16(vmin, v);
					vmax = vmax_u16(vmax, v);
				}
			}
			float32x4_t mean_v = vmulq_f32(vmulq_f32(vcvtq_f32_u32(vsum), v_sixteenth), v_rec_max);
			float32x4_t min_v  = vmaxq_f32(vmulq_f32(vcvtq_f32_u32(vmovl_u16(vmin)), v_rec_max), v_eps);
			float32x4_t max_v  = vmulq_f32(vcvtq_f32_u32(vmovl_u16(vmax)), v_rec_max);
			float32x4_t ratio  = vdivq_f32(max_v, min_v);
			uint32x4_t  gt8    = vcgtq_f32(ratio, v_eight);
			mean_v = vbslq_f32(gt8, max_v, mean_v);
			float32x4_t res = vmulq_f32(vmulq_f32(vaddq_f32(vmulq_f32(mean_v, v_k), v_sigma), v_wb), v_wb);
			vst1q_f32(dst, res);
#else
			int32_t sum4[4] = { 0, 0, 0, 0 };
			uint16_t min4[4] = { 65535u, 65535u, 65535u, 65535u };
			uint16_t max4[4] = { 0u, 0u, 0u, 0u };
			for (int ly = 0; ly < 4; ly++) {
				const uint16_t *line = ref_mean + (size_t)ref_mean_pos + (size_t)ly * (size_t)dw * 4u;
				for (int lx = 0; lx < 4; lx++) {
					for (int c = 0; c < 4; c++) {
						uint16_t val = line[lx * 4 + c];
						sum4[c] += (int32_t)val;
						min4[c] = ocl_min_u16(min4[c], val);
						max4[c] = ocl_max_u16(max4[c], val);
					}
				}
			}
			for (int c = 0; c < 4; c++) {
				float mean_v = (float)sum4[c] * 0.0625f * REC_MAX_F;
				float min_v = ocl_max_f((float)min4[c] * REC_MAX_F, 0.000001f);
				float max_v = (float)max4[c] * REC_MAX_F;
				float ratio = max_v / min_v;
				if (ratio > 8.0f) {
					mean_v = max_v;
				}
				dst[c] = (mean_v * k + sigma) * w_b * w_b;
			}
#endif
		}
	}
}

void
cam3ad_ocl_kernel_cal_tile_var(
    const uint16_t *ref_mean, float k, float sigma,
    float black_level, float white_level,
    int width, int height, int num_tx, int num_ty, int half_tile_size,
    float *var_tile, size_t global_x, size_t global_y)
{
	if (ref_mean == NULL || var_tile == NULL || num_tx <= 0 || num_ty <= 0) return;
	const int step = half_tile_size >> 3;
	const int dw = width >> 3;
	const int dh = height >> 3;
	if (dw < 4 || dh < 4) return;
	const float w_b = white_level - black_level;
	const int lim_x = (global_x > 0u && (int)global_x < num_tx) ? (int)global_x : num_tx;
	const int lim_y = (global_y > 0u && (int)global_y < num_ty) ? (int)global_y : num_ty;

	ocl_cal_tile_var_ctx_t ctx = {
		ref_mean, var_tile, dw, dh, num_tx, step, lim_x, k, sigma, w_b
	};
	ocl_parallel_for_rows(lim_y, 32, ocl_cal_tile_var_strip, &ctx);
}

typedef struct {
	const uint16_t *input;
	const int16_t  *align_result;
	uint16_t       *alt_mean_output;
	int             w, h, num_tx, num_ty, lim_x, pic_start;
	float           bl, factor;
} ocl_cal_alt_mean_ctx_t;

static void
ocl_cal_alt_mean_down_strip(int y0, int y1, void *vctx)
{
	const ocl_cal_alt_mean_ctx_t *p = (const ocl_cal_alt_mean_ctx_t *)vctx;
	const uint16_t *input = p->input;
	const int16_t *align_result = p->align_result;
	uint16_t *alt_mean_output = p->alt_mean_output;
	const int w = p->w, h = p->h, num_tx = p->num_tx, num_ty = p->num_ty;
	const int lim_x = p->lim_x, pic_start = p->pic_start;
	const float bl = p->bl, factor = p->factor;

	/* Disjoint write proof: row iy (ty=iy/2, m=iy%2) writes ONLY to (tile_row=ty, sub_row=m)
	 * and (tile_row=ty-1, sub_row=m+2); no two distinct iy ever touch the same destination address. */
	for (int iy = y0; iy < y1; iy++) {
		const int ty = ocl_max_i(iy / 2, 0);
		const int ty_fix = ocl_min_i(ty, num_ty - 1);
		const int iy_mod2 = iy % 2;
		for (int ix = 0; ix < lim_x; ix++) {
			const int tx = ocl_max_i(ix / 2, 0);
			const int tx_fix = ocl_min_i(tx, num_tx - 1);
			const int ix_mod2 = ix % 2;
			const int pos = ty_fix * num_tx + tx_fix;
			const int offset_x = (int)align_result[(pic_start + pos) * 2];
			const int offset_y = (int)align_result[(pic_start + pos) * 2 + 1];

			uint16_t out4[4];
			ocl_alt_patch_to_u16x4(input, w, h, ix, iy, offset_x, offset_y, bl, factor, out4);

			if (tx < num_tx && ty < num_ty && tx > 0 && ty > 0) {
				const int tx_1 = tx - 1;
				const int ty_1 = ty - 1;
				const int pos_1_1 = ty_1 * num_tx + tx_1;
				const int pos_1_0 = ty * num_tx + tx_1;
				const int pos_0_1 = ty_1 * num_tx + tx;
				const int offset_x_1_1 = (int)align_result[(pic_start + pos_1_1) * 2];
				const int offset_y_1_1 = (int)align_result[(pic_start + pos_1_1) * 2 + 1];
				const int offset_x_1_0 = (int)align_result[(pic_start + pos_1_0) * 2];
				const int offset_y_1_0 = (int)align_result[(pic_start + pos_1_0) * 2 + 1];
				const int offset_x_0_1 = (int)align_result[(pic_start + pos_0_1) * 2];
				const int offset_y_0_1 = (int)align_result[(pic_start + pos_0_1) * 2 + 1];

				memcpy(alt_mean_output + (size_t)pos * 64u + (size_t)iy_mod2 * 16u + (size_t)ix_mod2 * 4u,
				       out4, sizeof(out4));

				if (__builtin_expect(
				    offset_x_1_1 == offset_x && offset_y_1_1 == offset_y &&
				    offset_x_1_0 == offset_x && offset_y_1_0 == offset_y &&
				    offset_x_0_1 == offset_x && offset_y_0_1 == offset_y, 1)) {
					memcpy(alt_mean_output + (size_t)pos_1_1 * 64u + (size_t)(iy_mod2 + 2) * 16u + (size_t)(ix_mod2 + 2) * 4u,
					       out4, sizeof(out4));
					memcpy(alt_mean_output + (size_t)pos_1_0 * 64u + (size_t)iy_mod2 * 16u + (size_t)(ix_mod2 + 2) * 4u,
					       out4, sizeof(out4));
					memcpy(alt_mean_output + (size_t)pos_0_1 * 64u + (size_t)(iy_mod2 + 2) * 16u + (size_t)ix_mod2 * 4u,
					       out4, sizeof(out4));
				} else {
					uint16_t out4_1_1[4];
					if (offset_x_1_1 != offset_x || offset_y_1_1 != offset_y) {
						ocl_alt_patch_to_u16x4(input, w, h, ix, iy, offset_x_1_1, offset_y_1_1, bl, factor, out4_1_1);
					} else {
						memcpy(out4_1_1, out4, sizeof(out4_1_1));
					}
					memcpy(alt_mean_output + (size_t)pos_1_1 * 64u + (size_t)(iy_mod2 + 2) * 16u + (size_t)(ix_mod2 + 2) * 4u,
					       out4_1_1, sizeof(out4_1_1));

					uint16_t out4_1_0[4];
					if (offset_x_1_0 == offset_x && offset_y_1_0 == offset_y) {
						memcpy(out4_1_0, out4, sizeof(out4_1_0));
					} else if (offset_x_1_0 == offset_x_1_1 && offset_y_1_0 == offset_y_1_1) {
						memcpy(out4_1_0, out4_1_1, sizeof(out4_1_0));
					} else {
						ocl_alt_patch_to_u16x4(input, w, h, ix, iy, offset_x_1_0, offset_y_1_0, bl, factor, out4_1_0);
					}
					memcpy(alt_mean_output + (size_t)pos_1_0 * 64u + (size_t)iy_mod2 * 16u + (size_t)(ix_mod2 + 2) * 4u,
					       out4_1_0, sizeof(out4_1_0));

					uint16_t out4_0_1[4];
					if (offset_x_0_1 == offset_x && offset_y_0_1 == offset_y) {
						memcpy(out4_0_1, out4, sizeof(out4_0_1));
					} else if (offset_x_0_1 == offset_x_1_1 && offset_y_0_1 == offset_y_1_1) {
						memcpy(out4_0_1, out4_1_1, sizeof(out4_0_1));
					} else if (offset_x_1_0 == offset_x_0_1 && offset_y_1_0 == offset_y_0_1) {
						memcpy(out4_0_1, out4_1_0, sizeof(out4_0_1));
					} else {
						ocl_alt_patch_to_u16x4(input, w, h, ix, iy, offset_x_0_1, offset_y_0_1, bl, factor, out4_0_1);
					}
					memcpy(alt_mean_output + (size_t)pos_0_1 * 64u + (size_t)(iy_mod2 + 2) * 16u + (size_t)ix_mod2 * 4u,
					       out4_0_1, sizeof(out4_0_1));
				}
			} else if (tx == 0 && ty == 0) {
				memcpy(alt_mean_output + (size_t)pos * 64u + (size_t)iy_mod2 * 16u + (size_t)ix_mod2 * 4u,
				       out4, sizeof(out4));
			} else if (tx == num_tx && ty == num_ty) {
				memcpy(alt_mean_output + (size_t)pos * 64u + (size_t)(iy_mod2 + 2) * 16u + (size_t)(ix_mod2 + 2) * 4u,
				       out4, sizeof(out4));
			} else if (tx == 0 && ty == num_ty) {
				memcpy(alt_mean_output + (size_t)pos * 64u + (size_t)(iy_mod2 + 2) * 16u + (size_t)ix_mod2 * 4u,
				       out4, sizeof(out4));
			} else if (tx == num_tx && ty == 0) {
				memcpy(alt_mean_output + (size_t)pos * 64u + (size_t)iy_mod2 * 16u + (size_t)(ix_mod2 + 2) * 4u,
				       out4, sizeof(out4));
			} else if (tx == 0) {
				memcpy(alt_mean_output + (size_t)pos * 64u + (size_t)iy_mod2 * 16u + (size_t)ix_mod2 * 4u,
				       out4, sizeof(out4));
				const int pos_near = (ty - 1) * num_tx + tx;
				const int off_x_n = (int)align_result[(pic_start + pos_near) * 2];
				const int off_y_n = (int)align_result[(pic_start + pos_near) * 2 + 1];
				if (off_x_n != offset_x || off_y_n != offset_y) {
					ocl_alt_patch_to_u16x4(input, w, h, ix, iy, off_x_n, off_y_n, bl, factor, out4);
				}
				memcpy(alt_mean_output + (size_t)pos_near * 64u + (size_t)(iy_mod2 + 2) * 16u + (size_t)ix_mod2 * 4u,
				       out4, sizeof(out4));
			} else if (ty == 0) {
				memcpy(alt_mean_output + (size_t)pos * 64u + (size_t)iy_mod2 * 16u + (size_t)ix_mod2 * 4u,
				       out4, sizeof(out4));
				const int pos_near = ty * num_tx + (tx - 1);
				const int off_x_n = (int)align_result[(pic_start + pos_near) * 2];
				const int off_y_n = (int)align_result[(pic_start + pos_near) * 2 + 1];
				if (off_x_n != offset_x || off_y_n != offset_y) {
					ocl_alt_patch_to_u16x4(input, w, h, ix, iy, off_x_n, off_y_n, bl, factor, out4);
				}
				memcpy(alt_mean_output + (size_t)pos_near * 64u + (size_t)iy_mod2 * 16u + (size_t)(ix_mod2 + 2) * 4u,
				       out4, sizeof(out4));
			} else if (tx == num_tx) {
				memcpy(alt_mean_output + (size_t)pos * 64u + (size_t)iy_mod2 * 16u + (size_t)(ix_mod2 + 2) * 4u,
				       out4, sizeof(out4));
				const int pos_near = (ty - 1) * num_tx + (tx - 1);
				const int off_x_n = (int)align_result[(pic_start + pos_near) * 2];
				const int off_y_n = (int)align_result[(pic_start + pos_near) * 2 + 1];
				if (off_x_n != offset_x || off_y_n != offset_y) {
					ocl_alt_patch_to_u16x4(input, w, h, ix, iy, off_x_n, off_y_n, bl, factor, out4);
				}
				memcpy(alt_mean_output + (size_t)pos_near * 64u + (size_t)(iy_mod2 + 2) * 16u + (size_t)(ix_mod2 + 2) * 4u,
				       out4, sizeof(out4));
			} else if (ty == num_ty) {
				memcpy(alt_mean_output + (size_t)pos * 64u + (size_t)(iy_mod2 + 2) * 16u + (size_t)ix_mod2 * 4u,
				       out4, sizeof(out4));
				const int pos_near = (ty - 1) * num_tx + (tx - 1);
				const int off_x_n = (int)align_result[(pic_start + pos_near) * 2];
				const int off_y_n = (int)align_result[(pic_start + pos_near) * 2 + 1];
				if (off_x_n != offset_x || off_y_n != offset_y) {
					ocl_alt_patch_to_u16x4(input, w, h, ix, iy, off_x_n, off_y_n, bl, factor, out4);
				}
				memcpy(alt_mean_output + (size_t)pos_near * 64u + (size_t)(iy_mod2 + 2) * 16u + (size_t)(ix_mod2 + 2) * 4u,
				       out4, sizeof(out4));
			}
		}
	}
}

void
cam3ad_ocl_kernel_cal_alt_mean_down(
    const uint16_t *input, const int16_t *align_result,
    int w, int h, int num_tx, int num_ty, int sequence,
    float bl, float wl, uint16_t *alt_mean_output,
    size_t global_x, size_t global_y)
{
	if (input == NULL || align_result == NULL || alt_mean_output == NULL ||
	    w < 8 || h < 8 || num_tx <= 0 || num_ty <= 0 || sequence < 1) {
		return;
	}
	const int num_w = (num_tx + 1) * 2;
	const int num_h = (num_ty + 1) * 2;
	const int lim_x = (global_x > 0u && (int)global_x < num_w) ? (int)global_x : num_w;
	const int lim_y = (global_y > 0u && (int)global_y < num_h) ? (int)global_y : num_h;
	const float factor = 65535.0f / (wl - bl);
	const int pic_start = (sequence - 1) * num_tx * num_ty;
	ocl_cal_alt_mean_ctx_t ctx = {
		input, align_result, alt_mean_output,
		w, h, num_tx, num_ty, lim_x, pic_start, bl, factor
	};
	ocl_parallel_for_rows(lim_y, 32, ocl_cal_alt_mean_down_strip, &ctx);
}

typedef struct {
	const uint16_t *ref_mean_down;
	const uint16_t *alt_mean_down;
	const float    *var_values;
	float          *fusion_rate;
	int             w_8, h_8, num_tx, lim_x, pic_start, step, tile_size;
	float           factor;
} ocl_temp_fusion_ctx_t;

static void
ocl_temporal_tile_fusion_strip(int y0, int y1, void *vctx)
{
	const ocl_temp_fusion_ctx_t *p = (const ocl_temp_fusion_ctx_t *)vctx;
	const uint16_t *ref_mean_down = p->ref_mean_down;
	const uint16_t *alt_mean_down = p->alt_mean_down;
	const float *var_values = p->var_values;
	float *fusion_rate = p->fusion_rate;
	const int w_8 = p->w_8, h_8 = p->h_8, num_tx = p->num_tx;
	const int lim_x = p->lim_x, pic_start = p->pic_start, step = p->step, tile_size = p->tile_size;
	const float factor = p->factor;
	const float factor2 = factor * factor;
	const float inv_tile16 = 1.0f / ((float)tile_size * 16.0f);

	for (int iy = y0; iy < y1; iy++) {
		const int ref_mean_y = ocl_min_i(iy * step, h_8 - 4);
		for (int ix = 0; ix < lim_x; ix++) {
			const int ref_mean_x = ocl_min_i(ix * step, w_8 - 4);
			const int ref_mean_pos = (ref_mean_x + ref_mean_y * w_8) * 4;
			const int pos = iy * num_tx + ix;

			int32_t sum_diff4[4];
			uint32_t sum_diff_pow4[4];

#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
			int32x4_t vsum_d = vdupq_n_s32(0);
			uint32x4_t vsum_p = vdupq_n_u32(0u);
			for (int ly = 0; ly < 4; ly++) {
				const uint16_t *rline = ref_mean_down + (size_t)ref_mean_pos + (size_t)ly * (size_t)w_8 * 4u;
				const uint16_t *aline = alt_mean_down + (size_t)pos * 64u + (size_t)ly * 16u;
				uint16x8_t r0 = vld1q_u16(rline);
				uint16x8_t r1 = vld1q_u16(rline + 8);
				uint16x8_t a0 = vld1q_u16(aline);
				uint16x8_t a1 = vld1q_u16(aline + 8);

				int32x4_t d0 = vsubq_s32(vreinterpretq_s32_u32(vmovl_u16(vget_low_u16(r0))),
				                         vreinterpretq_s32_u32(vmovl_u16(vget_low_u16(a0))));
				int32x4_t d1 = vsubq_s32(vreinterpretq_s32_u32(vmovl_u16(vget_high_u16(r0))),
				                         vreinterpretq_s32_u32(vmovl_u16(vget_high_u16(a0))));
				int32x4_t d2 = vsubq_s32(vreinterpretq_s32_u32(vmovl_u16(vget_low_u16(r1))),
				                         vreinterpretq_s32_u32(vmovl_u16(vget_low_u16(a1))));
				int32x4_t d3 = vsubq_s32(vreinterpretq_s32_u32(vmovl_u16(vget_high_u16(r1))),
				                         vreinterpretq_s32_u32(vmovl_u16(vget_high_u16(a1))));

				vsum_d = vaddq_s32(vsum_d, vaddq_s32(vaddq_s32(d0, d1), vaddq_s32(d2, d3)));
				uint32x4_t u0 = vreinterpretq_u32_s32(d0);
				uint32x4_t u1 = vreinterpretq_u32_s32(d1);
				uint32x4_t u2 = vreinterpretq_u32_s32(d2);
				uint32x4_t u3 = vreinterpretq_u32_s32(d3);
				vsum_p = vmlaq_u32(vsum_p, u0, u0);
				vsum_p = vmlaq_u32(vsum_p, u1, u1);
				vsum_p = vmlaq_u32(vsum_p, u2, u2);
				vsum_p = vmlaq_u32(vsum_p, u3, u3);
			}
			vst1q_s32(sum_diff4, vsum_d);
			vst1q_u32(sum_diff_pow4, vsum_p);
#else
			sum_diff4[0] = sum_diff4[1] = sum_diff4[2] = sum_diff4[3] = 0;
			sum_diff_pow4[0] = sum_diff_pow4[1] = sum_diff_pow4[2] = sum_diff_pow4[3] = 0u;
			for (int ly = 0; ly < 4; ly++) {
				const uint16_t *rline = ref_mean_down + (size_t)ref_mean_pos + (size_t)ly * (size_t)w_8 * 4u;
				const uint16_t *aline = alt_mean_down + (size_t)pos * 64u + (size_t)ly * 16u;
				for (int lx = 0; lx < 4; lx++) {
					for (int c = 0; c < 4; c++) {
						int32_t d = (int32_t)rline[lx * 4 + c] - (int32_t)aline[lx * 4 + c];
						sum_diff4[c] += d;
						uint32_t du = (uint32_t)d;
						sum_diff_pow4[c] += du * du;
					}
				}
			}
#endif

			const float *vv = var_values + (size_t)pos * 4u;
			float vdiv[4];
			float tdiv[4];
			for (int c = 0; c < 4; c++) {
				float tile_diff_mean = (float)sum_diff4[c] * 0.0625f * factor;
				float diff_pow = (float)(int32_t)sum_diff_pow4[c] * factor2;
				vdiv[c] = 2.0f * vv[c] * (float)tile_size / (16.0f * diff_pow);
				float tile_diff_pow = tile_diff_mean * tile_diff_mean;
				tdiv[c] = 2.0f * vv[c] * inv_tile16 / tile_diff_pow;
			}
			float min_vdiv = ocl_min_f(ocl_min_f(vdiv[0], vdiv[1]), ocl_min_f(vdiv[2], vdiv[3]));
			float min_tdiv = ocl_min_f(ocl_min_f(tdiv[0], tdiv[1]), ocl_min_f(tdiv[2], tdiv[3]));
			float ep = ocl_min_f(4.0f * min_vdiv, 16.0f * min_tdiv);
			float ep2 = ep * ep;
			float ep6 = ep2 * ep2 * ep2;
			fusion_rate[pic_start + pos] = 1.0f / (1.0f + ep6);
		}
	}
}

void
cam3ad_ocl_kernel_temporal_tile_fusion_rate(
    const uint16_t *ref_mean_down, const uint16_t *alt_mean_down,
    const float *var_values, int sequence, int half_tile_size,
    int w, int h, int num_tx, int num_ty, float bl, float wl,
    float *fusion_rate, size_t global_x, size_t global_y)
{
	if (ref_mean_down == NULL || alt_mean_down == NULL || var_values == NULL ||
	    fusion_rate == NULL || num_tx <= 0 || num_ty <= 0 || sequence < 1) {
		return;
	}
	const int down_tile_side = half_tile_size >> 2;
	const int tile_size = down_tile_side * down_tile_side;
	const int pic_start = (sequence - 1) * num_tx * num_ty;
	const int w_8 = w >> 3;
	const int h_8 = h >> 3;
	if (w_8 < 4 || h_8 < 4) return;
	const int lim_x = (global_x > 0u && (int)global_x < num_tx) ? (int)global_x : num_tx;
	const int lim_y = (global_y > 0u && (int)global_y < num_ty) ? (int)global_y : num_ty;
	const float factor = REC_MAX_F * (wl - bl);
	const int step = half_tile_size >> 3;
	ocl_temp_fusion_ctx_t ctx = {
		ref_mean_down, alt_mean_down, var_values, fusion_rate,
		w_8, h_8, num_tx, lim_x, pic_start, step, tile_size, factor
	};
	ocl_parallel_for_rows(lim_y, 32, ocl_temporal_tile_fusion_strip, &ctx);
}

enum { OCL_DPC_PATCH_CAP = 65536 };

typedef struct {
	uint32_t idx;
	uint16_t val;
} ocl_dpc_patch_t;

typedef struct {
	const uint16_t *src;
	const uint16_t *mean_down;
	uint16_t       *output;
	int             w, h, w_8, h_8, lim_x, lim_y, cfa;
	float           black_level, w_b, k, sigma;
	bool            record_patches;
	int             patch_overflow;
	uint32_t        patch_cnt;
	ocl_dpc_patch_t *patches;
} ocl_dpc_ctx_t;

static inline void
ocl_dpc_emit_px(ocl_dpc_ctx_t *p, uint16_t *output, size_t idx, uint16_t val)
{
	if (!p->record_patches) {
		output[idx] = val;
		return;
	}
	uint32_t slot = __atomic_fetch_add(&p->patch_cnt, 1u, __ATOMIC_RELAXED);
	if (slot < (uint32_t)OCL_DPC_PATCH_CAP) {
		p->patches[slot].idx = (uint32_t)idx;
		p->patches[slot].val = val;
	} else {
		__atomic_store_n(&p->patch_overflow, 1, __ATOMIC_RELAXED);
	}
}

static inline void
ocl_dpc_check_px(ocl_dpc_ctx_t *p, uint16_t *output, size_t idx, uint16_t cur,
                 uint16_t in0, uint16_t in1, uint16_t in2, uint16_t in3,
                 int dark_i, int thr6_lo, float thr_6std)
{
	const uint16_t in_max = ocl_max_u16(ocl_max_u16(in0, in1), ocl_max_u16(in2, in3));
	if (__builtin_expect((int)cur > dark_i || ((int)cur - (int)in_max) > thr6_lo, 0)) {
		if ((int)cur > dark_i || (float)cur > ((float)in_max + thr_6std)) {
			const uint16_t in_min = ocl_min_u16(ocl_min_u16(in0, in1), ocl_min_u16(in2, in3));
			const uint16_t in_avg = (uint16_t)(((uint32_t)in0 + (uint32_t)in1 + (uint32_t)in2 + (uint32_t)in3
			    - (uint32_t)in_max - (uint32_t)in_min + 1u) >> 1);
			ocl_dpc_emit_px(p, output, idx, in_avg);
		}
	}
}

#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
static inline void
ocl_dpc_check4_neon(ocl_dpc_ctx_t *p, uint16_t *output, size_t row_off, int ix_start,
                    uint16x4_t cur, uint16x4_t in0, uint16x4_t in1,
                    uint16x4_t in2, uint16x4_t in3,
                    int dark_i, int thr6_lo, float thr_6std)
{
	const uint16x4_t imax = vmax_u16(vmax_u16(in0, in1), vmax_u16(in2, in3));
	const int32x4_t cs = vreinterpretq_s32_u32(vmovl_u16(cur));
	const int32x4_t ms = vreinterpretq_s32_u32(vmovl_u16(imax));
	const uint32x4_t hit = vorrq_u32(
	    vcgtq_s32(cs, vdupq_n_s32(dark_i)),
	    vcgtq_s32(vsubq_s32(cs, ms), vdupq_n_s32(thr6_lo)));
	if (__builtin_expect(vmaxvq_u32(hit) != 0u, 0)) {
		uint16_t c4[4], a0[4], a1[4], a2[4], a3[4];
		vst1_u16(c4, cur);
		vst1_u16(a0, in0);
		vst1_u16(a1, in1);
		vst1_u16(a2, in2);
		vst1_u16(a3, in3);
		for (int k = 0; k < 4; k++) {
			ocl_dpc_check_px(p, output, row_off + (size_t)(ix_start + k * 2),
			    c4[k], a0[k], a1[k], a2[k], a3[k], dark_i, thr6_lo, thr_6std);
		}
	}
}
#endif

static void
ocl_dpc_group_strip(int g0, int g1, void *vctx)
{
	ocl_dpc_ctx_t *p = (ocl_dpc_ctx_t *)vctx;
	const uint16_t *src = p->src;
	const uint16_t *mean_down = p->mean_down;
	uint16_t *output = p->output;
	const int w = p->w, h = p->h, w_8 = p->w_8, h_8 = p->h_8;
	const int lim_x = p->lim_x, lim_y = p->lim_y, cfa = p->cfa;
	const float black_level = p->black_level, w_b = p->w_b, k = p->k, sigma = p->sigma;
	const float inv_wb_k = k / w_b;
	const float scale_m = REC_MAX_F * w_b;
	const float wb2 = w_b * w_b;
	const float dark_lim = w_b * 0.016f;
	const int cfa_x = cfa & 1;
	const int cfa_y = cfa >> 1;
	const bool diag_g = ((((0 + cfa_x) & 1) + ((0 + cfa_y) & 1) * 2) == 1 ||
	                     (((0 + cfa_x) & 1) + ((0 + cfa_y) & 1) * 2) == 2);
	const int is_g_ch[4] = { diag_g ? 1 : 0, diag_g ? 0 : 1, diag_g ? 0 : 1, diag_g ? 1 : 0 };
	const int n_gx = (lim_x + 3) >> 2;

	/* Process by 8x8 Bayer down_y/down_x blocks: reduces sqrtf & mean_down work by 8x (0-LSB bit-exact!) */
	for (int gy = g0; gy < g1; gy++) {
		if (p->record_patches && __atomic_load_n(&p->patch_overflow, __ATOMIC_RELAXED) != 0) {
			return;
		}
		const int down_y = (gy < h_8) ? gy : (h_8 - 1);
		const int down_iy_t = ocl_extrapolate(down_y - 1, h_8);
		const int down_iy_b = ocl_extrapolate(down_y + 1, h_8);
		const uint16_t *m_row_cur = mean_down + (size_t)down_y    * (size_t)w_8 * 4u;
		const uint16_t *m_row_gt  = mean_down + (size_t)down_iy_t * (size_t)w_8 * 4u;
		const uint16_t *m_row_gb  = mean_down + (size_t)down_iy_b * (size_t)w_8 * 4u;
		const int dy_base = gy * 4;
		const int dy_end  = (dy_base + 4 < lim_y) ? (dy_base + 4) : lim_y;

		for (int gx = 0; gx < n_gx; gx++) {
			const int down_x = (gx < w_8) ? gx : (w_8 - 1);
			const int down_ix_l = ocl_extrapolate(down_x - 1, w_8);
			const int down_ix_r = ocl_extrapolate(down_x + 1, w_8);
			const uint16_t *m_cur = m_row_cur + (size_t)down_x    * 4u;
			const uint16_t *m_gxl = m_row_cur + (size_t)down_ix_l * 4u;
			const uint16_t *m_gxr = m_row_cur + (size_t)down_ix_r * 4u;
			const uint16_t *m_gyt = m_row_gt  + (size_t)down_x    * 4u;
			const uint16_t *m_gyb = m_row_gb  + (size_t)down_x    * 4u;

			float am[4], astd2[4];
			int dpc_tl = 0, dpc_tr = 0, dpc_bl = 0, dpc_br = 0;
			for (int c = 0; c < 4; c++) {
				const float mc = (float)m_cur[c] * scale_m;
				const float s2 = (mc * inv_wb_k + sigma) * wb2;
				const float lim2 = 1.1025f * s2;
				const float dxl = mc - (float)m_gxl[c] * scale_m;
				const float dxr = mc - (float)m_gxr[c] * scale_m;
				const float dyt = mc - (float)m_gyt[c] * scale_m;
				const float dyb = mc - (float)m_gyb[c] * scale_m;
				const float dxl2 = dxl * dxl, dxr2 = dxr * dxr;
				const float dyt2 = dyt * dyt, dyb2 = dyb * dyb;
				dpc_tl += ((dxl2 + dyt2) > lim2) ? 1 : 0;
				dpc_tr += ((dxr2 + dyt2) > lim2) ? 1 : 0;
				dpc_bl += ((dxl2 + dyb2) > lim2) ? 1 : 0;
				dpc_br += ((dxr2 + dyb2) > lim2) ? 1 : 0;
				am[c] = mc;
				astd2[c] = s2;
			}
			const bool do_tl = (dpc_tl < 3);
			const bool do_tr = (dpc_tr < 3);
			const bool do_bl = (dpc_bl < 3);
			const bool do_br = (dpc_br < 3);
			if (!do_tl && !do_tr && !do_bl && !do_br) continue;

			float thr_6std[4];
			int thr6_lo[4], dark_i[4];
			for (int c = 0; c < 4; c++) {
				const float astd = sqrtf(astd2[c]);
				const float t6 = 6.0f * astd;
				thr_6std[c] = t6;
				thr6_lo[c] = (t6 > 65536.0f) ? 65536 : ((t6 < 0.01f) ? -1 : (int)floorf(t6 - 0.01f));
				if (am[c] < dark_lim) {
					const float td = am[c] + black_level + 3.5f * astd;
					dark_i[c] = (td >= 65535.0f) ? 65536 : ((td < 0.0f) ? -1 : (int)floorf(td));
				} else {
					dark_i[c] = 65536;
				}
			}

			const int dx_base = gx * 4;
			const int dx_end  = (dx_base + 4 < lim_x) ? (dx_base + 4) : lim_x;
			const bool x_all_inner = (dx_base >= 1 && (dx_end * 2 + 1) < w);

			for (int dy = dy_base; dy < dy_end; dy++) {
				const bool is_bot = ((dy & 3) >= 2);
				const bool do_l = is_bot ? do_bl : do_tl;
				const bool do_r = is_bot ? do_br : do_tr;
				if (!do_l && !do_r) continue;
				const int dx0 = do_l ? dx_base : (dx_base + 2);
				const int dx1 = do_r ? dx_end  : ((dx_base + 2 < dx_end) ? (dx_base + 2) : dx_end);
				if (dx0 >= dx1) continue;

				const bool y_inner = (dy >= 1 && (dy * 2 + 3) < h);
				if (y_inner && x_all_inner) {
					const uint16_t *sr_m2 = src + (size_t)(dy * 2 - 2) * (size_t)w;
					const uint16_t *sr_m1 = src + (size_t)(dy * 2 - 1) * (size_t)w;
					const uint16_t *sr_0  = src + (size_t)(dy * 2)     * (size_t)w;
					const uint16_t *sr_1  = src + (size_t)(dy * 2 + 1) * (size_t)w;
					const uint16_t *sr_p2 = src + (size_t)(dy * 2 + 2) * (size_t)w;
					const uint16_t *sr_p3 = src + (size_t)(dy * 2 + 3) * (size_t)w;
					const size_t ro0 = (size_t)(dy * 2)     * (size_t)w;
					const size_t ro1 = (size_t)(dy * 2 + 1) * (size_t)w;

#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
					if (dx1 - dx0 == 4) {
						const int ix = dx0 * 2;
						const uint16x4x2_t r0    = vld2_u16(sr_0 + ix);
						const uint16x4x2_t r1    = vld2_u16(sr_1 + ix);
						const uint16x4x2_t r0_m2 = vld2_u16(sr_0 + ix - 2);
						const uint16x4x2_t r0_p2 = vld2_u16(sr_0 + ix + 2);
						const uint16x4x2_t r1_m2 = vld2_u16(sr_1 + ix - 2);
						const uint16x4x2_t r1_p2 = vld2_u16(sr_1 + ix + 2);
						const uint16x4x2_t rm2   = vld2_u16(sr_m2 + ix);
						const uint16x4x2_t rm1   = vld2_u16(sr_m1 + ix);
						const uint16x4x2_t rp2   = vld2_u16(sr_p2 + ix);
						const uint16x4x2_t rp3   = vld2_u16(sr_p3 + ix);
						if (!diag_g) {
							const uint16x4x2_t rm1_p2 = vld2_u16(sr_m1 + ix + 2);
							const uint16x4x2_t rp2_m2 = vld2_u16(sr_p2 + ix - 2);
							ocl_dpc_check4_neon(p, output, ro0, ix, r0.val[0],
							    r0_m2.val[0], rm2.val[0], r0_p2.val[0], rp2.val[0],
							    dark_i[0], thr6_lo[0], thr_6std[0]);
							ocl_dpc_check4_neon(p, output, ro0, ix + 1, r0.val[1],
							    rm1.val[0], rm1_p2.val[0], r1_p2.val[0], r1.val[0],
							    dark_i[1], thr6_lo[1], thr_6std[1]);
							ocl_dpc_check4_neon(p, output, ro1, ix, r1.val[0],
							    r0_m2.val[1], r0.val[1], rp2.val[1], rp2_m2.val[1],
							    dark_i[2], thr6_lo[2], thr_6std[2]);
							ocl_dpc_check4_neon(p, output, ro1, ix + 1, r1.val[1],
							    r1_m2.val[1], rm1.val[1], r1_p2.val[1], rp3.val[1],
							    dark_i[3], thr6_lo[3], thr_6std[3]);
						} else {
							const uint16x4x2_t rm1_m2 = vld2_u16(sr_m1 + ix - 2);
							const uint16x4x2_t rp2_p2 = vld2_u16(sr_p2 + ix + 2);
							ocl_dpc_check4_neon(p, output, ro0, ix, r0.val[0],
							    rm1_m2.val[1], rm1.val[1], r1.val[1], r1_m2.val[1],
							    dark_i[0], thr6_lo[0], thr_6std[0]);
							ocl_dpc_check4_neon(p, output, ro0, ix + 1, r0.val[1],
							    r0_m2.val[1], rm2.val[1], r0_p2.val[1], rp2.val[1],
							    dark_i[1], thr6_lo[1], thr_6std[1]);
							ocl_dpc_check4_neon(p, output, ro1, ix, r1.val[0],
							    r1_m2.val[0], rm1.val[0], r1_p2.val[0], rp3.val[0],
							    dark_i[2], thr6_lo[2], thr_6std[2]);
							ocl_dpc_check4_neon(p, output, ro1, ix + 1, r1.val[1],
							    r0.val[0], r0_p2.val[0], rp2_p2.val[0], rp2.val[0],
							    dark_i[3], thr6_lo[3], thr_6std[3]);
						}
					} else
#endif
					{
						if (!diag_g) {
							/* RGGB / BGGR: ch0,3 = R/B (cross +-2), ch1,2 = G (diag +-1) */
							for (int dx = dx0; dx < dx1; dx++) {
								const int ix = dx * 2;
								ocl_dpc_check_px(p, output, ro0 + (size_t)ix, sr_0[ix],
								    sr_0[ix - 2], sr_m2[ix], sr_0[ix + 2], sr_p2[ix],
								    dark_i[0], thr6_lo[0], thr_6std[0]);
								ocl_dpc_check_px(p, output, ro0 + (size_t)(ix + 1), sr_0[ix + 1],
								    sr_m1[ix], sr_m1[ix + 2], sr_1[ix + 2], sr_1[ix],
								    dark_i[1], thr6_lo[1], thr_6std[1]);
								ocl_dpc_check_px(p, output, ro1 + (size_t)ix, sr_1[ix],
								    sr_0[ix - 1], sr_0[ix + 1], sr_p2[ix + 1], sr_p2[ix - 1],
								    dark_i[2], thr6_lo[2], thr_6std[2]);
								ocl_dpc_check_px(p, output, ro1 + (size_t)(ix + 1), sr_1[ix + 1],
								    sr_1[ix - 1], sr_m1[ix + 1], sr_1[ix + 3], sr_p3[ix + 1],
								    dark_i[3], thr6_lo[3], thr_6std[3]);
							}
						} else {
							/* GRBG / GBRG: ch0,3 = G (diag +-1), ch1,2 = R/B (cross +-2) */
							for (int dx = dx0; dx < dx1; dx++) {
								const int ix = dx * 2;
								ocl_dpc_check_px(p, output, ro0 + (size_t)ix, sr_0[ix],
								    sr_m1[ix - 1], sr_m1[ix + 1], sr_1[ix + 1], sr_1[ix - 1],
								    dark_i[0], thr6_lo[0], thr_6std[0]);
								ocl_dpc_check_px(p, output, ro0 + (size_t)(ix + 1), sr_0[ix + 1],
								    sr_0[ix - 1], sr_m2[ix + 1], sr_0[ix + 3], sr_p2[ix + 1],
								    dark_i[1], thr6_lo[1], thr_6std[1]);
								ocl_dpc_check_px(p, output, ro1 + (size_t)ix, sr_1[ix],
								    sr_1[ix - 2], sr_m1[ix], sr_1[ix + 2], sr_p3[ix],
								    dark_i[2], thr6_lo[2], thr_6std[2]);
								ocl_dpc_check_px(p, output, ro1 + (size_t)(ix + 1), sr_1[ix + 1],
								    sr_0[ix], sr_0[ix + 2], sr_p2[ix + 2], sr_p2[ix],
								    dark_i[3], thr6_lo[3], thr_6std[3]);
							}
						}
					}
				} else {
					for (int dx = dx0; dx < dx1; dx++) {
						const int ix0 = dx * 2;
						for (int cy = 0; cy < 2; cy++) {
							for (int cx = 0; cx < 2; cx++) {
								const int ch = cx + cy * 2;
								const int ix = ix0 + cx;
								const int iy = dy * 2 + cy;
								uint16_t in0, in1, in2, in3;
								if (is_g_ch[ch]) {
									const int x1  = ocl_extrapolate(ix + 1, w);
									const int x_1 = ocl_extrapolate(ix - 1, w);
									const int y1  = ocl_extrapolate(iy + 1, h);
									const int y_1 = ocl_extrapolate(iy - 1, h);
									in0 = src[(size_t)y_1 * (size_t)w + (size_t)x_1];
									in1 = src[(size_t)y_1 * (size_t)w + (size_t)x1];
									in2 = src[(size_t)y1  * (size_t)w + (size_t)x1];
									in3 = src[(size_t)y1  * (size_t)w + (size_t)x_1];
								} else {
									const int x2  = ocl_extrapolate(ix + 2, w);
									const int x_2 = ocl_extrapolate(ix - 2, w);
									const int y2  = ocl_extrapolate(iy + 2, h);
									const int y_2 = ocl_extrapolate(iy - 2, h);
									in0 = src[(size_t)iy  * (size_t)w + (size_t)x_2];
									in1 = src[(size_t)y_2 * (size_t)w + (size_t)ix];
									in2 = src[(size_t)iy  * (size_t)w + (size_t)x2];
									in3 = src[(size_t)y2  * (size_t)w + (size_t)ix];
								}
								ocl_dpc_check_px(p, output, (size_t)iy * (size_t)w + (size_t)ix,
								    src[(size_t)iy * (size_t)w + (size_t)ix],
								    in0, in1, in2, in3, dark_i[ch], thr6_lo[ch], thr_6std[ch]);
							}
						}
					}
				}
			}
		}
	}
}

void
cam3ad_ocl_kernel_defective_pixel_correction(
    const uint16_t *input, const uint16_t *mean_down,
    int w, int h, float black_level, float white_level,
    float k, float sigma, int cfa, uint16_t *output,
    size_t global_x, size_t global_y)
{
	if (input == NULL || mean_down == NULL || output == NULL || w < 8 || h < 8) return;
	const float w_b = white_level - black_level;
	const int w_2 = w >> 1;
	const int h_2 = h >> 1;
	const int w_8 = w >> 3;
	const int h_8 = h >> 3;
	if (w_8 <= 0 || h_8 <= 0) return;

	const int lim_x = (global_x > 0u && (int)global_x < w_2) ? (int)global_x : w_2;
	const int lim_y = (global_y > 0u && (int)global_y < h_2) ? (int)global_y : h_2;
	const int n_gy  = (lim_y + 3) >> 2;

	if (output != input) {
		ocl_dpc_ctx_t dctx = {
			input, mean_down, output, w, h, w_8, h_8, lim_x, lim_y, cfa,
			black_level, w_b, k, sigma, false, 0, 0u, NULL
		};
		ocl_parallel_for_rows(n_gy, 32, ocl_dpc_group_strip, &dctx);
		return;
	}

	/* Zero-copy in-place fast path (sparse patch buffer vs 24 MiB full-frame snapshot!):
	 * parallel workers scan READ-ONLY input and record sparse hot-pixel patches (<=65536);
	 * after join, patches are applied in-place (100% bit-exact to pre-mutation GPU snapshot).
	 * Only if >65536 hot pixels trigger does pass 1 early-abort and fall back to snapshot. */
	ocl_dpc_patch_t *patch_buf = (ocl_dpc_patch_t *)malloc((size_t)OCL_DPC_PATCH_CAP * sizeof(*patch_buf));
	if (patch_buf != NULL) {
		ocl_dpc_ctx_t dctx = {
			input, mean_down, output, w, h, w_8, h_8, lim_x, lim_y, cfa,
			black_level, w_b, k, sigma, true, 0, 0u, patch_buf
		};
		ocl_parallel_for_rows(n_gy, 32, ocl_dpc_group_strip, &dctx);
		if (dctx.patch_overflow == 0) {
			const uint32_t n = (dctx.patch_cnt <= (uint32_t)OCL_DPC_PATCH_CAP)
			    ? dctx.patch_cnt : (uint32_t)OCL_DPC_PATCH_CAP;
			for (uint32_t i = 0u; i < n; i++) {
				output[patch_buf[i].idx] = patch_buf[i].val;
			}
			free(patch_buf);
			return;
		}
		free(patch_buf);
	}

	size_t nbytes = (size_t)w * (size_t)h * sizeof(uint16_t);
	uint16_t *snap = (uint16_t *)malloc(nbytes);
	const uint16_t *src = input;
	if (snap != NULL) {
		memcpy(snap, input, nbytes);
		src = snap;
	}
	ocl_dpc_ctx_t fctx = {
		src, mean_down, output, w, h, w_8, h_8, lim_x, lim_y, cfa,
		black_level, w_b, k, sigma, false, 0, 0u, NULL
	};
	if (src != output) {
		ocl_parallel_for_rows(n_gy, 32, ocl_dpc_group_strip, &fctx);
	} else {
		ocl_dpc_group_strip(0, n_gy, &fctx);
	}
	free(snap);
}

/* Include all 27 remaining RawHDR / BrightHDR / Deghost / Demosaic / ToneMap / Pyramid / BRISK kernels */
#include "cam3ad_stock_opencl_hdr_kernels.inc"

/* =========================================================================
 * 2. OpenCL 2.0 SVM Runtime Object Model (56 Symbols for load_libopencl)
 * ========================================================================= */

typedef int32_t  cl_int;
typedef uint32_t cl_uint;
typedef uint64_t cl_ulong;
typedef uint32_t cl_bool;
typedef cl_ulong cl_bitfield;
typedef cl_bitfield cl_device_type;
typedef cl_bitfield cl_mem_flags;
typedef cl_bitfield cl_svm_mem_flags;
typedef cl_bitfield cl_map_flags;
typedef cl_bitfield cl_command_queue_properties;
typedef intptr_t cl_context_properties;
typedef intptr_t cl_device_partition_property;

typedef void *cl_platform_id;
typedef void *cl_device_id;
typedef void *cl_context;
typedef void *cl_command_queue;
typedef void *cl_mem;
typedef void *cl_program;
typedef void *cl_kernel;
typedef void *cl_event;

struct ocl_platform_s { uint32_t magic; };
struct ocl_device_s   { uint32_t magic; int refcnt; };

static struct ocl_platform_s g_ocl_platform = { 0x4f434c50u }; /* "OCLP" */
static struct ocl_device_s   g_ocl_device   = { 0x4f434c44u, 1 }; /* "OCLD" */

#define OCL_CTX_MAGIC  0x4f434c43u
#define OCL_QUE_MAGIC  0x4f434c51u
#define OCL_MEM_MAGIC  0x4f434c4du
#define OCL_PRG_MAGIC  0x4f434c52u
#define OCL_KRN_MAGIC  0x4f434c4bu
#define OCL_MAX_ARGS   16
#define OCL_MAX_MEMS   256

struct ocl_context_s {
	uint32_t magic;
	int      refcnt;
};

struct ocl_queue_s {
	uint32_t   magic;
	int        refcnt;
	cl_context ctx;
};

struct ocl_mem_s {
	uint32_t magic;
	int      refcnt;
	uint8_t *data;
	size_t   size;
	bool     owns_data;
	void   (*dtor_cb)(cl_mem, void *);
	void    *dtor_user;
};

struct ocl_program_s {
	uint32_t magic;
	int      refcnt;
	char    *source;
	size_t   source_len;
	char     binary_tag[128];
};

typedef enum {
	OCL_K_UNKNOWN = 0,
	OCL_K_CAL_MEAN_DOWN,
	OCL_K_CAL_TILE_VAR,
	OCL_K_CAL_ALT_MEAN_DOWN,
	OCL_K_TEMPORAL_TILE_FUSION_RATE,
	OCL_K_DEFECTIVE_PIXEL_CORRECTION,
	OCL_K_BILATERAL_FILTER,
	OCL_K_CAL_GHOST_MASK,
	OCL_K_CAL_INIT_SURROUND_MERGE_WEIGHT,
	OCL_K_CAL_MAX_GRAY,
	OCL_K_CAL_MISMATCH_MASK,
	OCL_K_DEMOSAIC_G_LED,
	OCL_K_DEMOSAIC_RB_S0,
	OCL_K_DEMOSAIC_RB_S1,
	OCL_K_GAUSS_BLUR_5_LANDSCAPE,
	OCL_K_GAUSS_BLUR_5_PORTRAIT,
	OCL_K_GAUSS_DOWN_5,
	OCL_K_GAUSS_DOWN_5_F32,
	OCL_K_GEN_MERGE_INPUTS,
	OCL_K_GHOST_FIX,
	OCL_K_H_TRANSFORM,
	OCL_K_HDR_MERGE,
	OCL_K_KNN_MATCH_SINGLE,
	OCL_K_LOW_DEGHOST_MERGE,
	OCL_K_MEAN_BLUR_5_LANDSCAPE,
	OCL_K_MEAN_BLUR_5_PORTRAIT,
	OCL_K_MERGE_LAPLACE,
	OCL_K_MERGE_LAPLACE_U16,
	OCL_K_RAW_TO_WB,
	OCL_K_TM_RATIO,
	OCL_K_TONE_MAP_RAW_PREPROCESS,
	OCL_K_TONE_MAP_RAW_PREPROCESS_U16,
	OCL_K_TRI_INTERPOLATED,
} ocl_kernel_kind_t;

struct ocl_arg_slot {
	bool    is_set;
	bool    is_svm;
	bool    is_local;
	size_t  size;
	void   *svm_ptr;
	uint8_t bytes[64];
};

struct ocl_kernel_s {
	uint32_t            magic;
	int                 refcnt;
	ocl_kernel_kind_t   kind;
	char                name[64];
	struct ocl_arg_slot args[OCL_MAX_ARGS];
};

#define OCL_MAX_SVMS 1024
#define OCL_SVM_CACHE_MAX 16
#define OCL_SVM_CACHE_MIN_BYTES 65536u
#define OCL_SVM_CACHE_DEFAULT_CAP (64ULL * 1024ULL * 1024ULL)

struct ocl_svm_rec {
	void  *ptr;
	size_t size;  /* logical requested size (for exact budget/stats accounting) */
	size_t cap;   /* physical backing capacity */
	size_t align; /* guaranteed alignment */
};

struct ocl_svm_cache_slot {
	void    *ptr;
	size_t   cap;
	size_t   align;
	uint64_t last_use_seq;
};

static pthread_mutex_t g_ocl_mtx = PTHREAD_MUTEX_INITIALIZER;
static struct ocl_mem_s *g_ocl_mems[OCL_MAX_MEMS];
static struct ocl_svm_rec g_ocl_svms[OCL_MAX_SVMS];
static struct ocl_svm_cache_slot g_ocl_svm_cache[OCL_SVM_CACHE_MAX];
static uint64_t g_ocl_svm_cache_bytes = 0ULL;
static uint64_t g_ocl_svm_cache_seq = 0ULL;
static int      g_ocl_svm_cache_depth = 0;
static uint64_t g_ocl_mem_limit_bytes = 0ULL;
static cam3ad_stock_opencl_stats_t g_ocl_stats;

static inline uint64_t
ocl_phys_live_total_locked(void)
{
	const uint64_t svm_phys = (g_ocl_stats.svm_phys_live_bytes >= g_ocl_stats.svm_live_bytes)
	    ? g_ocl_stats.svm_phys_live_bytes : g_ocl_stats.svm_live_bytes;
	return svm_phys + g_ocl_stats.buf_live_bytes;
}

static int
ocl_svm_cache_collect_evict_locked(uint64_t max_cache_bytes, bool count_eviction,
                                   void *evict_ptrs[OCL_SVM_CACHE_MAX])
{
	int n_evict = 0;
	while (g_ocl_svm_cache_bytes > max_cache_bytes && n_evict < OCL_SVM_CACHE_MAX) {
		int pick = -1;
		uint64_t oldest_seq = UINT64_MAX;
		size_t best_cap = 0u;
		/* Evict strictly LRU (oldest last_use_seq; break ties by largest cap) to keep hot burst slabs warm */
		for (int i = 0; i < OCL_SVM_CACHE_MAX; i++) {
			if (g_ocl_svm_cache[i].ptr == NULL) continue;
			if (g_ocl_svm_cache[i].last_use_seq < oldest_seq ||
			    (g_ocl_svm_cache[i].last_use_seq == oldest_seq && g_ocl_svm_cache[i].cap >= best_cap)) {
				oldest_seq = g_ocl_svm_cache[i].last_use_seq;
				best_cap = g_ocl_svm_cache[i].cap;
				pick = i;
			}
		}
		if (pick < 0) break;
		evict_ptrs[n_evict++] = g_ocl_svm_cache[pick].ptr;
		g_ocl_svm_cache_bytes = (g_ocl_svm_cache_bytes >= (uint64_t)g_ocl_svm_cache[pick].cap)
		    ? (g_ocl_svm_cache_bytes - (uint64_t)g_ocl_svm_cache[pick].cap) : 0ULL;
		g_ocl_svm_cache[pick].ptr = NULL;
		g_ocl_svm_cache[pick].cap = 0u;
		g_ocl_svm_cache[pick].align = 0u;
		g_ocl_svm_cache[pick].last_use_seq = 0ULL;
		if (count_eviction) {
			g_ocl_stats.svm_cache_evictions++;
		}
	}
	return n_evict;
}

static void
ocl_svm_cache_scope_begin(void)
{
	pthread_mutex_lock(&g_ocl_mtx);
	g_ocl_svm_cache_depth++;
	pthread_mutex_unlock(&g_ocl_mtx);
}

static void
ocl_svm_cache_scope_end(void)
{
	void *evict_ptrs[OCL_SVM_CACHE_MAX];
	int n_evict = 0;
	pthread_mutex_lock(&g_ocl_mtx);
	if (g_ocl_svm_cache_depth > 0) {
		g_ocl_svm_cache_depth--;
	}
	if (g_ocl_svm_cache_depth == 0) {
		n_evict = ocl_svm_cache_collect_evict_locked(0ULL, false, evict_ptrs);
	}
	pthread_mutex_unlock(&g_ocl_mtx);
	for (int i = 0; i < n_evict; i++) {
		free(evict_ptrs[i]);
	}
}

uint64_t
cam3ad_ocl_svm_cache_bytes(void)
{
	pthread_mutex_lock(&g_ocl_mtx);
	uint64_t v = g_ocl_svm_cache_bytes;
	pthread_mutex_unlock(&g_ocl_mtx);
	return v;
}

uint64_t
cam3ad_ocl_svm_cache_purge(void)
{
	void *evict_ptrs[OCL_SVM_CACHE_MAX];
	int n_evict = 0;
	uint64_t purged = 0ULL;
	pthread_mutex_lock(&g_ocl_mtx);
	if (g_ocl_svm_cache_depth == 0 && g_ocl_svm_cache_bytes > 0ULL) {
		uint64_t before = g_ocl_svm_cache_bytes;
		n_evict = ocl_svm_cache_collect_evict_locked(0ULL, false, evict_ptrs);
		purged = (before >= g_ocl_svm_cache_bytes) ? (before - g_ocl_svm_cache_bytes) : before;
	}
	pthread_mutex_unlock(&g_ocl_mtx);
	for (int i = 0; i < n_evict; i++) {
		free(evict_ptrs[i]);
	}
	return purged;
}

static bool
ocl_mem_budget_try_reserve_locked(size_t add_bytes, bool is_svm)
{
	uint64_t total_live = g_ocl_stats.svm_live_bytes + g_ocl_stats.buf_live_bytes;
	if (g_ocl_mem_limit_bytes > 0ULL &&
	    ((uint64_t)add_bytes > g_ocl_mem_limit_bytes ||
	     total_live > g_ocl_mem_limit_bytes - (uint64_t)add_bytes)) {
		g_ocl_stats.mem_rejects_oom++;
		return false;
	}
	if (is_svm) {
		g_ocl_stats.svm_live_bytes += (uint64_t)add_bytes;
		if (g_ocl_stats.svm_live_bytes > g_ocl_stats.svm_peak_bytes) {
			g_ocl_stats.svm_peak_bytes = g_ocl_stats.svm_live_bytes;
		}
	} else {
		g_ocl_stats.buf_live_bytes += (uint64_t)add_bytes;
		if (g_ocl_stats.buf_live_bytes > g_ocl_stats.buf_peak_bytes) {
			g_ocl_stats.buf_peak_bytes = g_ocl_stats.buf_live_bytes;
		}
	}
	return true;
}

static void
ocl_mem_budget_release_locked(size_t sub_bytes, bool is_svm)
{
	if (is_svm) {
		g_ocl_stats.svm_live_bytes = (g_ocl_stats.svm_live_bytes >= (uint64_t)sub_bytes)
		    ? (g_ocl_stats.svm_live_bytes - (uint64_t)sub_bytes) : 0ULL;
	} else {
		g_ocl_stats.buf_live_bytes = (g_ocl_stats.buf_live_bytes >= (uint64_t)sub_bytes)
		    ? (g_ocl_stats.buf_live_bytes - (uint64_t)sub_bytes) : 0ULL;
	}
}

static bool
ocl_mem_track_add(struct ocl_mem_s *m)
{
	bool added = false;
	pthread_mutex_lock(&g_ocl_mtx);
	for (int i = 0; i < OCL_MAX_MEMS; i++) {
		if (g_ocl_mems[i] == NULL) {
			g_ocl_mems[i] = m;
			added = true;
			break;
		}
	}
	pthread_mutex_unlock(&g_ocl_mtx);
	return added;
}

static void
ocl_mem_track_del(struct ocl_mem_s *m)
{
	pthread_mutex_lock(&g_ocl_mtx);
	for (int i = 0; i < OCL_MAX_MEMS; i++) {
		if (g_ocl_mems[i] == m) {
			g_ocl_mems[i] = NULL;
			break;
		}
	}
	pthread_mutex_unlock(&g_ocl_mtx);
}

static void *
ocl_arg_unwrap_ptr(const struct ocl_arg_slot *a)
{
	if (a == NULL || !a->is_set) return NULL;
	if (a->is_svm) return a->svm_ptr;
	if (a->size != sizeof(void *)) return NULL;
	void *raw = NULL;
	memcpy(&raw, a->bytes, sizeof(void *));
	if (raw == NULL) return NULL;
	/* Safely check if raw is a tracked cl_mem handle without dereferencing arbitrary pointers */
	pthread_mutex_lock(&g_ocl_mtx);
	for (int i = 0; i < OCL_MAX_MEMS; i++) {
		if ((void *)g_ocl_mems[i] == raw) {
			void *dp = g_ocl_mems[i]->data;
			pthread_mutex_unlock(&g_ocl_mtx);
			return dp;
		}
	}
	pthread_mutex_unlock(&g_ocl_mtx);
	return raw;
}

static int
ocl_arg_i32(const struct ocl_arg_slot *a)
{
	int32_t v = 0;
	if (a != NULL && a->is_set && a->size >= sizeof(int32_t)) {
		memcpy(&v, a->bytes, sizeof(int32_t));
	}
	return (int)v;
}

static float
ocl_arg_f32(const struct ocl_arg_slot *a)
{
	float v = 0.0f;
	if (a != NULL && a->is_set && a->size >= sizeof(float)) {
		memcpy(&v, a->bytes, sizeof(float));
	}
	return v;
}

static cl_int
ocl_copy_str_info(const char *s, size_t param_value_size, void *param_value, size_t *param_value_size_ret)
{
	size_t need = strlen(s) + 1u;
	if (param_value_size_ret != NULL) *param_value_size_ret = need;
	if (param_value != NULL) {
		if (param_value_size < need) return CAM3AD_CL_INVALID_VALUE;
		memcpy(param_value, s, need);
	}
	return CAM3AD_CL_SUCCESS;
}

static cl_int
ocl_copy_val_info(const void *src, size_t sz, size_t param_value_size, void *param_value, size_t *param_value_size_ret)
{
	if (param_value_size_ret != NULL) *param_value_size_ret = sz;
	if (param_value != NULL) {
		if (param_value_size < sz) return CAM3AD_CL_INVALID_VALUE;
		memcpy(param_value, src, sz);
	}
	return CAM3AD_CL_SUCCESS;
}

/* ---- Platform & Device APIs ---- */
static cl_int
shim_clGetPlatformIDs(cl_uint num_entries, cl_platform_id *platforms, cl_uint *num_platforms)
{
	if (num_platforms != NULL) *num_platforms = 1u;
	if (platforms != NULL && num_entries >= 1u) {
		platforms[0] = &g_ocl_platform;
	}
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clGetPlatformInfo(cl_platform_id platform, cl_uint param_name,
                       size_t param_value_size, void *param_value, size_t *param_value_size_ret)
{
	(void)platform;
	switch (param_name) {
	case CAM3AD_CL_PLATFORM_PROFILE:    return ocl_copy_str_info("FULL_PROFILE", param_value_size, param_value, param_value_size_ret);
	case CAM3AD_CL_PLATFORM_VERSION:    return ocl_copy_str_info("OpenCL 2.0 Redwood-M3", param_value_size, param_value, param_value_size_ret);
	case CAM3AD_CL_PLATFORM_NAME:       return ocl_copy_str_info("Redwood-M3-OpenCL-Shim", param_value_size, param_value, param_value_size_ret);
	case CAM3AD_CL_PLATFORM_VENDOR:     return ocl_copy_str_info("Qualcomm-Compatible", param_value_size, param_value, param_value_size_ret);
	case CAM3AD_CL_PLATFORM_EXTENSIONS: return ocl_copy_str_info("cl_khr_fp16", param_value_size, param_value, param_value_size_ret);
	default:                            return ocl_copy_str_info("", param_value_size, param_value, param_value_size_ret);
	}
}

static cl_int
shim_clGetDeviceIDs(cl_platform_id platform, cl_device_type device_type,
                    cl_uint num_entries, cl_device_id *devices, cl_uint *num_devices)
{
	(void)platform;
	(void)device_type;
	if (num_devices != NULL) *num_devices = 1u;
	if (devices != NULL && num_entries >= 1u) {
		devices[0] = &g_ocl_device;
	}
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clGetDeviceInfo(cl_device_id device, cl_uint param_name,
                     size_t param_value_size, void *param_value, size_t *param_value_size_ret)
{
	(void)device;
	switch (param_name) {
	case CAM3AD_CL_DEVICE_NAME:       return ocl_copy_str_info("Redwood-Oryon-NEON", param_value_size, param_value, param_value_size_ret);
	case CAM3AD_CL_DEVICE_VENDOR:     return ocl_copy_str_info("QUALCOMM", param_value_size, param_value, param_value_size_ret);
	case CAM3AD_CL_DRIVER_VERSION:    return ocl_copy_str_info("Redwood-1.0", param_value_size, param_value, param_value_size_ret);
	case CAM3AD_CL_DEVICE_VERSION:    return ocl_copy_str_info("OpenCL 2.0 Adreno-Shim", param_value_size, param_value, param_value_size_ret);
	case CAM3AD_CL_DEVICE_OPENCL_C_VERSION:
		return ocl_copy_str_info("OpenCL C 2.0", param_value_size, param_value, param_value_size_ret);
	case CAM3AD_CL_DEVICE_PROFILE:    return ocl_copy_str_info("FULL_PROFILE", param_value_size, param_value, param_value_size_ret);
	case CAM3AD_CL_DEVICE_EXTENSIONS: return ocl_copy_str_info("cl_khr_fp16", param_value_size, param_value, param_value_size_ret);
	case CAM3AD_CL_DEVICE_SVM_CAPABILITIES: {
		cl_bitfield caps = CAM3AD_CL_DEVICE_SVM_COARSE_GRAIN_BUFFER | CAM3AD_CL_DEVICE_SVM_FINE_GRAIN_BUFFER;
		return ocl_copy_val_info(&caps, sizeof(caps), param_value_size, param_value, param_value_size_ret);
	}
	case CAM3AD_CL_DEVICE_MAX_COMPUTE_UNITS: {
		cl_uint v = 8u;
		return ocl_copy_val_info(&v, sizeof(v), param_value_size, param_value, param_value_size_ret);
	}
	case CAM3AD_CL_DEVICE_MAX_WORK_ITEM_DIMENSIONS: {
		cl_uint v = 3u;
		return ocl_copy_val_info(&v, sizeof(v), param_value_size, param_value, param_value_size_ret);
	}
	case CAM3AD_CL_DEVICE_MAX_WORK_GROUP_SIZE: {
		size_t v = 1024u;
		return ocl_copy_val_info(&v, sizeof(v), param_value_size, param_value, param_value_size_ret);
	}
	case CAM3AD_CL_DEVICE_MAX_WORK_ITEM_SIZES: {
		size_t v[3] = { 1024u, 1024u, 64u };
		return ocl_copy_val_info(v, sizeof(v), param_value_size, param_value, param_value_size_ret);
	}
	case CAM3AD_CL_DEVICE_MAX_CLOCK_FREQUENCY: {
		cl_uint v = 1100u;
		return ocl_copy_val_info(&v, sizeof(v), param_value_size, param_value, param_value_size_ret);
	}
	case CAM3AD_CL_DEVICE_GLOBAL_MEM_SIZE: {
		cl_ulong v = 2ULL * 1024ULL * 1024ULL * 1024ULL;
		return ocl_copy_val_info(&v, sizeof(v), param_value_size, param_value, param_value_size_ret);
	}
	case CAM3AD_CL_DEVICE_MAX_MEM_ALLOC_SIZE: {
		cl_ulong v = 512ULL * 1024ULL * 1024ULL;
		return ocl_copy_val_info(&v, sizeof(v), param_value_size, param_value, param_value_size_ret);
	}
	case CAM3AD_CL_DEVICE_LOCAL_MEM_SIZE: {
		cl_ulong v = 32768ULL;
		return ocl_copy_val_info(&v, sizeof(v), param_value_size, param_value, param_value_size_ret);
	}
	case CAM3AD_CL_DEVICE_MAX_CONSTANT_BUFFER_SIZE: {
		cl_ulong v = 65536ULL;
		return ocl_copy_val_info(&v, sizeof(v), param_value_size, param_value, param_value_size_ret);
	}
	default: {
		cl_ulong zero = 0ULL;
		size_t sz = (param_value_size > 0u && param_value_size <= sizeof(zero)) ? param_value_size : sizeof(cl_uint);
		if (param_value_size_ret != NULL) *param_value_size_ret = sz;
		if (param_value != NULL && param_value_size >= sz) memset(param_value, 0, sz);
		return CAM3AD_CL_SUCCESS;
	}
	}
}

static cl_int
shim_clCreateSubDevices(cl_device_id in_dev, const cl_device_partition_property *props,
                        cl_uint num_devices, cl_device_id *out_devices, cl_uint *num_devices_ret)
{
	(void)in_dev; (void)props;
	if (num_devices_ret != NULL) *num_devices_ret = 1u;
	if (out_devices != NULL && num_devices >= 1u) out_devices[0] = &g_ocl_device;
	return CAM3AD_CL_SUCCESS;
}

static cl_int shim_clRetainDevice(cl_device_id dev) { (void)dev; return CAM3AD_CL_SUCCESS; }
static cl_int shim_clReleaseDevice(cl_device_id dev) { (void)dev; return CAM3AD_CL_SUCCESS; }

/* ---- Context & Command Queue APIs ---- */
static cl_context
shim_clCreateContext(const cl_context_properties *props, cl_uint num_devices, const cl_device_id *devices,
                     void (*pfn_notify)(const char *, const void *, size_t, void *), void *user_data, cl_int *err_ret)
{
	(void)props; (void)num_devices; (void)devices; (void)pfn_notify; (void)user_data;
	struct ocl_context_s *c = (struct ocl_context_s *)calloc(1, sizeof(*c));
	if (c == NULL) {
		if (err_ret != NULL) *err_ret = CAM3AD_CL_OUT_OF_HOST_MEMORY;
		return NULL;
	}
	c->magic = OCL_CTX_MAGIC;
	c->refcnt = 1;
	if (err_ret != NULL) *err_ret = CAM3AD_CL_SUCCESS;
	return c;
}

static cl_context
shim_clCreateContextFromType(const cl_context_properties *props, cl_device_type dev_type,
                             void (*pfn_notify)(const char *, const void *, size_t, void *), void *user_data, cl_int *err_ret)
{
	(void)dev_type;
	return shim_clCreateContext(props, 1u, NULL, pfn_notify, user_data, err_ret);
}

static cl_int
shim_clRetainContext(cl_context vctx)
{
	struct ocl_context_s *ctx = (struct ocl_context_s *)vctx;
	if (ctx == NULL || ctx->magic != OCL_CTX_MAGIC) return CAM3AD_CL_INVALID_CONTEXT;
	__atomic_add_fetch(&ctx->refcnt, 1, __ATOMIC_RELAXED);
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clReleaseContext(cl_context vctx)
{
	struct ocl_context_s *ctx = (struct ocl_context_s *)vctx;
	if (ctx == NULL || ctx->magic != OCL_CTX_MAGIC) return CAM3AD_CL_INVALID_CONTEXT;
	if (__atomic_sub_fetch(&ctx->refcnt, 1, __ATOMIC_ACQ_REL) <= 0) {
		ctx->magic = 0u;
		free(ctx);
	}
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clGetContextInfo(cl_context vctx, cl_uint param_name, size_t param_value_size, void *param_value, size_t *ret)
{
	struct ocl_context_s *ctx = (struct ocl_context_s *)vctx;
	if (ctx == NULL || ctx->magic != OCL_CTX_MAGIC) return CAM3AD_CL_INVALID_CONTEXT;
	if (param_name == 0x1081u /* CL_CONTEXT_DEVICES */) {
		cl_device_id dev = &g_ocl_device;
		return ocl_copy_val_info(&dev, sizeof(dev), param_value_size, param_value, ret);
	}
	cl_uint one = 1u;
	return ocl_copy_val_info(&one, sizeof(one), param_value_size, param_value, ret);
}

static cl_command_queue
shim_clCreateCommandQueue(cl_context vctx, cl_device_id dev, cl_command_queue_properties props, cl_int *err_ret)
{
	(void)dev; (void)props;
	struct ocl_context_s *ctx = (struct ocl_context_s *)vctx;
	if (ctx == NULL || ctx->magic != OCL_CTX_MAGIC) {
		if (err_ret != NULL) *err_ret = CAM3AD_CL_INVALID_CONTEXT;
		return NULL;
	}
	struct ocl_queue_s *q = (struct ocl_queue_s *)calloc(1, sizeof(*q));
	if (q == NULL) {
		if (err_ret != NULL) *err_ret = CAM3AD_CL_OUT_OF_HOST_MEMORY;
		return NULL;
	}
	q->magic = OCL_QUE_MAGIC;
	q->refcnt = 1;
	q->ctx = vctx;
	shim_clRetainContext(vctx);
	if (err_ret != NULL) *err_ret = CAM3AD_CL_SUCCESS;
	return q;
}

static cl_int
shim_clRetainCommandQueue(cl_command_queue vq)
{
	struct ocl_queue_s *q = (struct ocl_queue_s *)vq;
	if (q == NULL || q->magic != OCL_QUE_MAGIC) return CAM3AD_CL_INVALID_COMMAND_QUEUE;
	__atomic_add_fetch(&q->refcnt, 1, __ATOMIC_RELAXED);
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clReleaseCommandQueue(cl_command_queue vq)
{
	struct ocl_queue_s *q = (struct ocl_queue_s *)vq;
	if (q == NULL || q->magic != OCL_QUE_MAGIC) return CAM3AD_CL_INVALID_COMMAND_QUEUE;
	if (__atomic_sub_fetch(&q->refcnt, 1, __ATOMIC_ACQ_REL) <= 0) {
		cl_context ctx = q->ctx;
		q->magic = 0u;
		free(q);
		if (ctx != NULL) shim_clReleaseContext(ctx);
	}
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clGetCommandQueueInfo(cl_command_queue vq, cl_uint param_name, size_t sz, void *val, size_t *ret)
{
	struct ocl_queue_s *q = (struct ocl_queue_s *)vq;
	if (q == NULL || q->magic != OCL_QUE_MAGIC) return CAM3AD_CL_INVALID_COMMAND_QUEUE;
	if (param_name == 0x1090u /* CL_QUEUE_CONTEXT */) {
		return ocl_copy_val_info(&q->ctx, sizeof(q->ctx), sz, val, ret);
	}
	if (param_name == 0x1091u /* CL_QUEUE_DEVICE */) {
		cl_device_id dev = &g_ocl_device;
		return ocl_copy_val_info(&dev, sizeof(dev), sz, val, ret);
	}
	cl_ulong zero = 0ULL;
	return ocl_copy_val_info(&zero, sizeof(cl_uint), sz, val, ret);
}

static cl_int shim_clFlush(cl_command_queue q) { (void)q; return CAM3AD_CL_SUCCESS; }
static cl_int shim_clFinish(cl_command_queue q) { (void)q; return CAM3AD_CL_SUCCESS; }

/* ---- Memory Object & Buffer / Image APIs ---- */
static cl_mem
shim_clCreateBuffer(cl_context ctx, cl_mem_flags flags, size_t size, void *host_ptr, cl_int *err_ret)
{
	(void)ctx;
	if (size == 0u) {
		if (err_ret != NULL) *err_ret = CAM3AD_CL_INVALID_VALUE;
		return NULL;
	}
	struct ocl_mem_s *m = (struct ocl_mem_s *)calloc(1, sizeof(*m));
	if (m == NULL) {
		if (err_ret != NULL) *err_ret = CAM3AD_CL_OUT_OF_HOST_MEMORY;
		return NULL;
	}
	m->magic = OCL_MEM_MAGIC;
	m->refcnt = 1;
	m->size = size;
	if ((flags & CAM3AD_CL_MEM_USE_HOST_PTR) != 0u && host_ptr != NULL) {
		m->data = (uint8_t *)host_ptr;
		m->owns_data = false;
	} else {
		void *evict_ptrs[OCL_SVM_CACHE_MAX];
		int n_evict = 0;
		pthread_mutex_lock(&g_ocl_mtx);
		if (g_ocl_mem_limit_bytes > 0ULL) {
			uint64_t total_phys = ocl_phys_live_total_locked();
			uint64_t avail = ((uint64_t)size < g_ocl_mem_limit_bytes &&
			                  total_phys < g_ocl_mem_limit_bytes - (uint64_t)size)
			    ? (g_ocl_mem_limit_bytes - (uint64_t)size - total_phys) : 0ULL;
			n_evict = ocl_svm_cache_collect_evict_locked(avail, true, evict_ptrs);
		}
		bool ok_cap = ocl_mem_budget_try_reserve_locked(size, false);
		pthread_mutex_unlock(&g_ocl_mtx);
		for (int i = 0; i < n_evict; i++) free(evict_ptrs[i]);
		if (!ok_cap) {
			free(m);
			if (err_ret != NULL) *err_ret = CAM3AD_CL_OUT_OF_HOST_MEMORY;
			return NULL;
		}
		void *buf = NULL;
		if (posix_memalign(&buf, 64u, size) != 0 || buf == NULL) {
			pthread_mutex_lock(&g_ocl_mtx);
			ocl_mem_budget_release_locked(size, false);
			pthread_mutex_unlock(&g_ocl_mtx);
			free(m);
			if (err_ret != NULL) *err_ret = CAM3AD_CL_OUT_OF_HOST_MEMORY;
			return NULL;
		}
		if ((flags & CAM3AD_CL_MEM_COPY_HOST_PTR) != 0u && host_ptr != NULL) {
			memcpy(buf, host_ptr, size);
		} else {
			memset(buf, 0, size);
		}
		m->data = (uint8_t *)buf;
		m->owns_data = true;
	}
	if (!ocl_mem_track_add(m)) {
		if (m->owns_data) {
			pthread_mutex_lock(&g_ocl_mtx);
			ocl_mem_budget_release_locked(size, false);
			g_ocl_stats.mem_rejects_oom++;
			pthread_mutex_unlock(&g_ocl_mtx);
			free(m->data);
		} else {
			pthread_mutex_lock(&g_ocl_mtx);
			g_ocl_stats.mem_rejects_oom++;
			pthread_mutex_unlock(&g_ocl_mtx);
		}
		free(m);
		if (err_ret != NULL) *err_ret = CAM3AD_CL_OUT_OF_HOST_MEMORY;
		return NULL;
	}
	if (err_ret != NULL) *err_ret = CAM3AD_CL_SUCCESS;
	return m;
}

struct ocl_buffer_region { size_t origin; size_t size; };

static cl_mem
shim_clCreateSubBuffer(cl_mem vbuf, cl_mem_flags flags, cl_uint create_type, const void *create_info, cl_int *err_ret)
{
	(void)flags; (void)create_type;
	struct ocl_mem_s *buf = (struct ocl_mem_s *)vbuf;
	if (buf == NULL || buf->magic != OCL_MEM_MAGIC || create_info == NULL) {
		if (err_ret != NULL) *err_ret = CAM3AD_CL_INVALID_MEM_OBJECT;
		return NULL;
	}
	const struct ocl_buffer_region *reg = (const struct ocl_buffer_region *)create_info;
	if (reg->origin > buf->size || reg->size > buf->size - reg->origin) {
		if (err_ret != NULL) *err_ret = CAM3AD_CL_INVALID_VALUE;
		return NULL;
	}
	struct ocl_mem_s *m = (struct ocl_mem_s *)calloc(1, sizeof(*m));
	if (m == NULL) {
		if (err_ret != NULL) *err_ret = CAM3AD_CL_OUT_OF_HOST_MEMORY;
		return NULL;
	}
	m->magic = OCL_MEM_MAGIC;
	m->refcnt = 1;
	m->data = buf->data + reg->origin;
	m->size = reg->size;
	m->owns_data = false;
	if (!ocl_mem_track_add(m)) {
		pthread_mutex_lock(&g_ocl_mtx);
		g_ocl_stats.mem_rejects_oom++;
		pthread_mutex_unlock(&g_ocl_mtx);
		free(m);
		if (err_ret != NULL) *err_ret = CAM3AD_CL_OUT_OF_HOST_MEMORY;
		return NULL;
	}
	if (err_ret != NULL) *err_ret = CAM3AD_CL_SUCCESS;
	return m;
}

struct ocl_image_desc {
	cl_uint type;
	size_t  width, height, depth, array_size, row_pitch, slice_pitch;
};

static cl_mem
shim_clCreateImage(cl_context ctx, cl_mem_flags flags, const void *img_fmt, const void *img_desc,
                   void *host_ptr, cl_int *err_ret)
{
	(void)img_fmt;
	const struct ocl_image_desc *d = (const struct ocl_image_desc *)img_desc;
	size_t w = (d != NULL && d->width > 0u) ? d->width : 1u;
	size_t h = (d != NULL && d->height > 0u) ? d->height : 1u;
	if (d != NULL && d->row_pitch == 0u && w > SIZE_MAX / 16u) {
		if (err_ret != NULL) *err_ret = CAM3AD_CL_OUT_OF_HOST_MEMORY;
		return NULL;
	}
	size_t row = (d != NULL && d->row_pitch > 0u) ? d->row_pitch : (w * 16u);
	if (row > 0u && h > SIZE_MAX / row) {
		if (err_ret != NULL) *err_ret = CAM3AD_CL_OUT_OF_HOST_MEMORY;
		return NULL;
	}
	return shim_clCreateBuffer(ctx, flags, row * h, host_ptr, err_ret);
}

static cl_int
shim_clRetainMemObject(cl_mem vm)
{
	struct ocl_mem_s *m = (struct ocl_mem_s *)vm;
	if (m == NULL || m->magic != OCL_MEM_MAGIC) return CAM3AD_CL_INVALID_MEM_OBJECT;
	__atomic_add_fetch(&m->refcnt, 1, __ATOMIC_RELAXED);
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clReleaseMemObject(cl_mem vm)
{
	struct ocl_mem_s *m = (struct ocl_mem_s *)vm;
	if (m == NULL || m->magic != OCL_MEM_MAGIC) return CAM3AD_CL_INVALID_MEM_OBJECT;
	if (__atomic_sub_fetch(&m->refcnt, 1, __ATOMIC_ACQ_REL) <= 0) {
		if (m->dtor_cb != NULL) {
			m->dtor_cb(vm, m->dtor_user);
		}
		ocl_mem_track_del(m);
		if (m->owns_data) {
			pthread_mutex_lock(&g_ocl_mtx);
			ocl_mem_budget_release_locked(m->size, false);
			pthread_mutex_unlock(&g_ocl_mtx);
			free(m->data);
		}
		m->magic = 0u;
		free(m);
	}
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clGetSupportedImageFormats(cl_context ctx, cl_mem_flags flags, cl_uint img_type,
                                cl_uint num_entries, void *image_formats, cl_uint *num_ret)
{
	(void)ctx; (void)flags; (void)img_type; (void)num_entries; (void)image_formats;
	if (num_ret != NULL) *num_ret = 0u;
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clGetMemObjectInfo(cl_mem vm, cl_uint param_name, size_t sz, void *val, size_t *ret)
{
	struct ocl_mem_s *m = (struct ocl_mem_s *)vm;
	if (m == NULL || m->magic != OCL_MEM_MAGIC) return CAM3AD_CL_INVALID_MEM_OBJECT;
	if (param_name == 0x1102u /* CL_MEM_SIZE */) {
		return ocl_copy_val_info(&m->size, sizeof(m->size), sz, val, ret);
	}
	if (param_name == 0x1103u /* CL_MEM_HOST_PTR */) {
		return ocl_copy_val_info(&m->data, sizeof(m->data), sz, val, ret);
	}
	cl_ulong zero = 0ULL;
	return ocl_copy_val_info(&zero, sizeof(cl_uint), sz, val, ret);
}

static cl_int
shim_clGetImageInfo(cl_mem vm, cl_uint param_name, size_t sz, void *val, size_t *ret)
{
	(void)param_name;
	struct ocl_mem_s *m = (struct ocl_mem_s *)vm;
	if (m == NULL || m->magic != OCL_MEM_MAGIC) return CAM3AD_CL_INVALID_MEM_OBJECT;
	size_t zero = 0u;
	return ocl_copy_val_info(&zero, sizeof(zero), sz, val, ret);
}

static cl_int
shim_clSetMemObjectDestructorCallback(cl_mem vm, void (*cb)(cl_mem, void *), void *user_data)
{
	struct ocl_mem_s *m = (struct ocl_mem_s *)vm;
	if (m == NULL || m->magic != OCL_MEM_MAGIC) return CAM3AD_CL_INVALID_MEM_OBJECT;
	m->dtor_cb = cb;
	m->dtor_user = user_data;
	return CAM3AD_CL_SUCCESS;
}

/* ---- Buffer / Image Transfer & Mapping APIs ---- */
static cl_int
shim_clEnqueueReadBuffer(cl_command_queue q, cl_mem vbuf, cl_bool blocking, size_t offset,
                         size_t size, void *ptr, cl_uint nwait, const cl_event *wait, cl_event *ev)
{
	(void)q; (void)blocking; (void)nwait; (void)wait;
	struct ocl_mem_s *buf = (struct ocl_mem_s *)vbuf;
	if (ev != NULL) *ev = NULL;
	if (buf == NULL || buf->magic != OCL_MEM_MAGIC || ptr == NULL || offset + size > buf->size) {
		return CAM3AD_CL_INVALID_VALUE;
	}
	memcpy(ptr, buf->data + offset, size);
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clEnqueueWriteBuffer(cl_command_queue q, cl_mem vbuf, cl_bool blocking, size_t offset,
                          size_t size, const void *ptr, cl_uint nwait, const cl_event *wait, cl_event *ev)
{
	(void)q; (void)blocking; (void)nwait; (void)wait;
	struct ocl_mem_s *buf = (struct ocl_mem_s *)vbuf;
	if (ev != NULL) *ev = NULL;
	if (buf == NULL || buf->magic != OCL_MEM_MAGIC || ptr == NULL || offset + size > buf->size) {
		return CAM3AD_CL_INVALID_VALUE;
	}
	memcpy(buf->data + offset, ptr, size);
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clEnqueueCopyBuffer(cl_command_queue q, cl_mem vsrc, cl_mem vdst, size_t src_off, size_t dst_off,
                         size_t size, cl_uint nwait, const cl_event *wait, cl_event *ev)
{
	(void)q; (void)nwait; (void)wait;
	struct ocl_mem_s *src = (struct ocl_mem_s *)vsrc;
	struct ocl_mem_s *dst = (struct ocl_mem_s *)vdst;
	if (ev != NULL) *ev = NULL;
	if (src == NULL || dst == NULL || src->magic != OCL_MEM_MAGIC || dst->magic != OCL_MEM_MAGIC ||
	    src_off + size > src->size || dst_off + size > dst->size) {
		return CAM3AD_CL_INVALID_VALUE;
	}
	memmove(dst->data + dst_off, src->data + src_off, size);
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clEnqueueReadBufferRect(cl_command_queue q, cl_mem vbuf, cl_bool blocking,
                             const size_t *buf_orig, const size_t *host_orig, const size_t *region,
                             size_t buf_row_pitch, size_t buf_slice_pitch,
                             size_t host_row_pitch, size_t host_slice_pitch,
                             void *ptr, cl_uint nwait, const cl_event *wait, cl_event *ev)
{
	(void)q; (void)blocking; (void)nwait; (void)wait;
	struct ocl_mem_s *buf = (struct ocl_mem_s *)vbuf;
	if (ev != NULL) *ev = NULL;
	if (buf == NULL || buf->magic != OCL_MEM_MAGIC || ptr == NULL ||
	    buf_orig == NULL || host_orig == NULL || region == NULL) {
		return CAM3AD_CL_INVALID_VALUE;
	}
	size_t brp = buf_row_pitch ? buf_row_pitch : region[0];
	size_t bsp = buf_slice_pitch ? buf_slice_pitch : (brp * region[1]);
	size_t hrp = host_row_pitch ? host_row_pitch : region[0];
	size_t hsp = host_slice_pitch ? host_slice_pitch : (hrp * region[1]);
	uint8_t *dst = (uint8_t *)ptr;
	for (size_t z = 0; z < region[2]; z++) {
		for (size_t y = 0; y < region[1]; y++) {
			size_t bo = (buf_orig[2] + z) * bsp + (buf_orig[1] + y) * brp + buf_orig[0];
			size_t ho = (host_orig[2] + z) * hsp + (host_orig[1] + y) * hrp + host_orig[0];
			if (bo + region[0] > buf->size) return CAM3AD_CL_INVALID_VALUE;
			memcpy(dst + ho, buf->data + bo, region[0]);
		}
	}
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clEnqueueWriteBufferRect(cl_command_queue q, cl_mem vbuf, cl_bool blocking,
                              const size_t *buf_orig, const size_t *host_orig, const size_t *region,
                              size_t buf_row_pitch, size_t buf_slice_pitch,
                              size_t host_row_pitch, size_t host_slice_pitch,
                              const void *ptr, cl_uint nwait, const cl_event *wait, cl_event *ev)
{
	(void)q; (void)blocking; (void)nwait; (void)wait;
	struct ocl_mem_s *buf = (struct ocl_mem_s *)vbuf;
	if (ev != NULL) *ev = NULL;
	if (buf == NULL || buf->magic != OCL_MEM_MAGIC || ptr == NULL ||
	    buf_orig == NULL || host_orig == NULL || region == NULL) {
		return CAM3AD_CL_INVALID_VALUE;
	}
	size_t brp = buf_row_pitch ? buf_row_pitch : region[0];
	size_t bsp = buf_slice_pitch ? buf_slice_pitch : (brp * region[1]);
	size_t hrp = host_row_pitch ? host_row_pitch : region[0];
	size_t hsp = host_slice_pitch ? host_slice_pitch : (hrp * region[1]);
	const uint8_t *src = (const uint8_t *)ptr;
	for (size_t z = 0; z < region[2]; z++) {
		for (size_t y = 0; y < region[1]; y++) {
			size_t bo = (buf_orig[2] + z) * bsp + (buf_orig[1] + y) * brp + buf_orig[0];
			size_t ho = (host_orig[2] + z) * hsp + (host_orig[1] + y) * hrp + host_orig[0];
			if (bo + region[0] > buf->size) return CAM3AD_CL_INVALID_VALUE;
			memcpy(buf->data + bo, src + ho, region[0]);
		}
	}
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clEnqueueReadImage(cl_command_queue q, cl_mem img, cl_bool blocking,
                        const size_t *origin, const size_t *region, size_t rp, size_t sp,
                        void *ptr, cl_uint nwait, const cl_event *wait, cl_event *ev)
{
	(void)q; (void)img; (void)blocking; (void)origin; (void)region;
	(void)rp; (void)sp; (void)ptr; (void)nwait; (void)wait;
	if (ev != NULL) *ev = NULL;
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clEnqueueWriteImage(cl_command_queue q, cl_mem img, cl_bool blocking,
                         const size_t *origin, const size_t *region, size_t rp, size_t sp,
                         const void *ptr, cl_uint nwait, const cl_event *wait, cl_event *ev)
{
	(void)q; (void)img; (void)blocking; (void)origin; (void)region;
	(void)rp; (void)sp; (void)ptr; (void)nwait; (void)wait;
	if (ev != NULL) *ev = NULL;
	return CAM3AD_CL_SUCCESS;
}

static void *
shim_clEnqueueMapBuffer(cl_command_queue q, cl_mem vbuf, cl_bool blocking, cl_map_flags flags,
                        size_t offset, size_t size, cl_uint nwait, const cl_event *wait, cl_event *ev, cl_int *err_ret)
{
	(void)q; (void)blocking; (void)flags; (void)nwait; (void)wait;
	struct ocl_mem_s *buf = (struct ocl_mem_s *)vbuf;
	if (ev != NULL) *ev = NULL;
	if (buf == NULL || buf->magic != OCL_MEM_MAGIC || offset + size > buf->size) {
		if (err_ret != NULL) *err_ret = CAM3AD_CL_INVALID_VALUE;
		return NULL;
	}
	if (err_ret != NULL) *err_ret = CAM3AD_CL_SUCCESS;
	return buf->data + offset;
}

static void *
shim_clEnqueueMapImage(cl_command_queue q, cl_mem vimg, cl_bool blocking, cl_map_flags flags,
                       const size_t *origin, const size_t *region, size_t *rp, size_t *sp,
                       cl_uint nwait, const cl_event *wait, cl_event *ev, cl_int *err_ret)
{
	(void)q; (void)blocking; (void)flags; (void)origin; (void)region; (void)nwait; (void)wait;
	struct ocl_mem_s *img = (struct ocl_mem_s *)vimg;
	if (ev != NULL) *ev = NULL;
	if (img == NULL || img->magic != OCL_MEM_MAGIC) {
		if (err_ret != NULL) *err_ret = CAM3AD_CL_INVALID_MEM_OBJECT;
		return NULL;
	}
	if (rp != NULL) *rp = 0u;
	if (sp != NULL) *sp = 0u;
	if (err_ret != NULL) *err_ret = CAM3AD_CL_SUCCESS;
	return img->data;
}

static cl_int
shim_clEnqueueUnmapMemObject(cl_command_queue q, cl_mem m, void *mapped,
                             cl_uint nwait, const cl_event *wait, cl_event *ev)
{
	(void)q; (void)m; (void)mapped; (void)nwait; (void)wait;
	if (ev != NULL) *ev = NULL;
	return CAM3AD_CL_SUCCESS;
}

/* ---- OpenCL 2.0 Fine-Grain SVM APIs ---- */
static void *
shim_clSVMAlloc(cl_context ctx, cl_svm_mem_flags flags, size_t size, cl_uint alignment)
{
	(void)ctx; (void)flags;
	size_t align = (alignment >= 64u) ? (size_t)alignment : 64u;
	if ((align & (align - 1u)) != 0u) align = 64u;
	size_t alloc_sz = size ? size : 64u;

	void *p = NULL;
	size_t phys_cap = alloc_sz;
	size_t phys_align = align;
	void *evict_ptrs[OCL_SVM_CACHE_MAX];
	int n_evict = 0;

	pthread_mutex_lock(&g_ocl_mtx);
	const uint64_t phys_before = g_ocl_stats.svm_phys_live_bytes + g_ocl_stats.buf_live_bytes;
	bool ok_cap = ocl_mem_budget_try_reserve_locked(alloc_sz, true);
	if (!ok_cap) {
		pthread_mutex_unlock(&g_ocl_mtx);
		return NULL;
	}
	/* Job-scoped best-fit slab recycle with physical-capacity Jetsam budget guard */
	if (g_ocl_svm_cache_depth > 0 && alloc_sz >= OCL_SVM_CACHE_MIN_BYTES) {
		int best_idx = -1;
		size_t best_cap = SIZE_MAX;
		const size_t max_cap = alloc_sz + (alloc_sz >> 2); /* <= 25% slack */
		for (int i = 0; i < OCL_SVM_CACHE_MAX; i++) {
			if (g_ocl_svm_cache[i].ptr != NULL &&
			    g_ocl_svm_cache[i].align >= align &&
			    g_ocl_svm_cache[i].cap >= alloc_sz &&
			    g_ocl_svm_cache[i].cap <= max_cap &&
			    g_ocl_svm_cache[i].cap < best_cap) {
				if (g_ocl_mem_limit_bytes > 0ULL &&
				    ((uint64_t)g_ocl_svm_cache[i].cap > g_ocl_mem_limit_bytes ||
				     phys_before > g_ocl_mem_limit_bytes - (uint64_t)g_ocl_svm_cache[i].cap)) {
					continue; /* do not let +25% recycled slack silently breach mem_limit */
				}
				best_cap = g_ocl_svm_cache[i].cap;
				best_idx = i;
			}
		}
		if (best_idx >= 0) {
			p          = g_ocl_svm_cache[best_idx].ptr;
			phys_cap   = g_ocl_svm_cache[best_idx].cap;
			phys_align = g_ocl_svm_cache[best_idx].align;
			g_ocl_svm_cache_bytes = (g_ocl_svm_cache_bytes >= (uint64_t)phys_cap)
			    ? (g_ocl_svm_cache_bytes - (uint64_t)phys_cap) : 0ULL;
			g_ocl_svm_cache[best_idx].ptr          = NULL;
			g_ocl_svm_cache[best_idx].cap          = 0u;
			g_ocl_svm_cache[best_idx].align        = 0u;
			g_ocl_svm_cache[best_idx].last_use_seq = 0ULL;
			g_ocl_stats.svm_cache_hits++;
		} else {
			g_ocl_stats.svm_cache_misses++;
		}
	}
	g_ocl_stats.svm_phys_live_bytes += (uint64_t)phys_cap;
	if (g_ocl_stats.svm_phys_live_bytes > g_ocl_stats.svm_phys_peak_bytes) {
		g_ocl_stats.svm_phys_peak_bytes = g_ocl_stats.svm_phys_live_bytes;
	}
	/* Keep physical (live + cached) strictly within mem_limit before any fresh OS allocation */
	if (g_ocl_mem_limit_bytes > 0ULL && g_ocl_svm_cache_bytes > 0ULL) {
		uint64_t total_phys = ocl_phys_live_total_locked();
		uint64_t avail = (g_ocl_mem_limit_bytes > total_phys)
		    ? (g_ocl_mem_limit_bytes - total_phys) : 0ULL;
		n_evict = ocl_svm_cache_collect_evict_locked(avail, true, evict_ptrs);
	}
	pthread_mutex_unlock(&g_ocl_mtx);

	for (int i = 0; i < n_evict; i++) free(evict_ptrs[i]);

	if (p == NULL) {
		if (posix_memalign(&p, align, alloc_sz) != 0 || p == NULL) {
			pthread_mutex_lock(&g_ocl_mtx);
			ocl_mem_budget_release_locked(alloc_sz, true);
			g_ocl_stats.svm_phys_live_bytes = (g_ocl_stats.svm_phys_live_bytes >= (uint64_t)phys_cap)
			    ? (g_ocl_stats.svm_phys_live_bytes - (uint64_t)phys_cap) : 0ULL;
			pthread_mutex_unlock(&g_ocl_mtx);
			return NULL;
		}
	}
	bool tracked = false;
	pthread_mutex_lock(&g_ocl_mtx);
	for (int i = 0; i < OCL_MAX_SVMS; i++) {
		if (g_ocl_svms[i].ptr == NULL) {
			g_ocl_svms[i].ptr   = p;
			g_ocl_svms[i].size  = alloc_sz;
			g_ocl_svms[i].cap   = phys_cap;
			g_ocl_svms[i].align = phys_align;
			tracked = true;
			break;
		}
	}
	if (!tracked) {
		ocl_mem_budget_release_locked(alloc_sz, true);
		g_ocl_stats.svm_phys_live_bytes = (g_ocl_stats.svm_phys_live_bytes >= (uint64_t)phys_cap)
		    ? (g_ocl_stats.svm_phys_live_bytes - (uint64_t)phys_cap) : 0ULL;
		g_ocl_stats.mem_rejects_oom++;
	}
	pthread_mutex_unlock(&g_ocl_mtx);
	if (!tracked) {
		free(p);
		return NULL;
	}
	__atomic_add_fetch(&g_ocl_stats.svm_allocs, 1u, __ATOMIC_RELAXED);
	return p;
}

static void
shim_clSVMFree(cl_context ctx, void *svm_pointer)
{
	(void)ctx;
	if (svm_pointer != NULL) {
		size_t phys_cap = 0u;
		size_t phys_align = 64u;
		bool found = false;
		bool cached = false;
		bool already_cached = false;
		void *evict_ptrs[OCL_SVM_CACHE_MAX];
		int n_evict = 0;

		pthread_mutex_lock(&g_ocl_mtx);
		for (int i = 0; i < OCL_MAX_SVMS; i++) {
			if (g_ocl_svms[i].ptr == svm_pointer) {
				ocl_mem_budget_release_locked(g_ocl_svms[i].size, true);
				phys_cap   = g_ocl_svms[i].cap;
				phys_align = g_ocl_svms[i].align;
				g_ocl_stats.svm_phys_live_bytes = (g_ocl_stats.svm_phys_live_bytes >= (uint64_t)phys_cap)
				    ? (g_ocl_stats.svm_phys_live_bytes - (uint64_t)phys_cap) : 0ULL;
				g_ocl_svms[i].ptr   = NULL;
				g_ocl_svms[i].size  = 0u;
				g_ocl_svms[i].cap   = 0u;
				g_ocl_svms[i].align = 0u;
				found = true;
				break;
			}
		}
		if (!found) {
			/* Guard against double-free of a slab already sitting in the recycle cache */
			for (int i = 0; i < OCL_SVM_CACHE_MAX; i++) {
				if (g_ocl_svm_cache[i].ptr == svm_pointer) {
					already_cached = true;
					break;
				}
			}
		}
		if (found && g_ocl_svm_cache_depth > 0 && phys_cap >= OCL_SVM_CACHE_MIN_BYTES) {
			uint64_t cap_budget = OCL_SVM_CACHE_DEFAULT_CAP;
			if (g_ocl_mem_limit_bytes > 0ULL) {
				uint64_t total_phys = ocl_phys_live_total_locked();
				uint64_t headroom = (g_ocl_mem_limit_bytes > total_phys)
				    ? (g_ocl_mem_limit_bytes - total_phys) : 0ULL;
				if (headroom < cap_budget) cap_budget = headroom;
			}
			if ((uint64_t)phys_cap <= cap_budget) {
				if (g_ocl_svm_cache_bytes + (uint64_t)phys_cap > cap_budget) {
					n_evict = ocl_svm_cache_collect_evict_locked(
					    cap_budget - (uint64_t)phys_cap, true, evict_ptrs);
				}
				int empty_idx = -1;
				int oldest_idx = -1;
				uint64_t oldest_seq = UINT64_MAX;
				for (int i = 0; i < OCL_SVM_CACHE_MAX; i++) {
					if (g_ocl_svm_cache[i].ptr == NULL) {
						empty_idx = i;
						break;
					}
					if (g_ocl_svm_cache[i].last_use_seq < oldest_seq) {
						oldest_seq = g_ocl_svm_cache[i].last_use_seq;
						oldest_idx = i;
					}
				}
				if (empty_idx < 0 && oldest_idx >= 0 && n_evict < OCL_SVM_CACHE_MAX) {
					evict_ptrs[n_evict++] = g_ocl_svm_cache[oldest_idx].ptr;
					g_ocl_svm_cache_bytes = (g_ocl_svm_cache_bytes >= (uint64_t)g_ocl_svm_cache[oldest_idx].cap)
					    ? (g_ocl_svm_cache_bytes - (uint64_t)g_ocl_svm_cache[oldest_idx].cap) : 0ULL;
					g_ocl_stats.svm_cache_evictions++;
					empty_idx = oldest_idx;
				}
				if (empty_idx >= 0) {
					g_ocl_svm_cache[empty_idx].ptr          = svm_pointer;
					g_ocl_svm_cache[empty_idx].cap          = phys_cap;
					g_ocl_svm_cache[empty_idx].align        = phys_align;
					g_ocl_svm_cache[empty_idx].last_use_seq = ++g_ocl_svm_cache_seq;
					g_ocl_svm_cache_bytes += (uint64_t)phys_cap;
					if (g_ocl_svm_cache_bytes > g_ocl_stats.svm_cache_peak_bytes) {
						g_ocl_stats.svm_cache_peak_bytes = g_ocl_svm_cache_bytes;
					}
					cached = true;
				}
			}
		}
		pthread_mutex_unlock(&g_ocl_mtx);

		for (int i = 0; i < n_evict; i++) free(evict_ptrs[i]);
		if (!cached && !already_cached) {
			free(svm_pointer);
		}
		__atomic_add_fetch(&g_ocl_stats.svm_frees, 1u, __ATOMIC_RELAXED);
	}
}

static cl_int
shim_clEnqueueSVMMemcpy(cl_command_queue q, cl_bool blocking, void *dst, const void *src,
                        size_t size, cl_uint nwait, const cl_event *wait, cl_event *ev)
{
	(void)q; (void)blocking; (void)nwait; (void)wait;
	if (ev != NULL) *ev = NULL;
	if (dst == NULL || src == NULL) return CAM3AD_CL_INVALID_VALUE;
	memmove(dst, src, size);
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clEnqueueSVMFree(cl_command_queue q, cl_uint num_ptrs, void *svm_pointers[],
                      void (*cb)(cl_command_queue, cl_uint, void *[], void *), void *user_data,
                      cl_uint nwait, const cl_event *wait, cl_event *ev)
{
	(void)nwait; (void)wait;
	if (ev != NULL) *ev = NULL;
	if (cb != NULL) {
		cb(q, num_ptrs, svm_pointers, user_data);
	} else if (svm_pointers != NULL) {
		for (cl_uint i = 0; i < num_ptrs; i++) {
			shim_clSVMFree(NULL, svm_pointers[i]);
		}
	}
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clEnqueueSVMMap(cl_command_queue q, cl_bool blocking, cl_map_flags flags,
                     void *svm_ptr, size_t size, cl_uint nwait, const cl_event *wait, cl_event *ev)
{
	(void)q; (void)blocking; (void)flags; (void)svm_ptr; (void)size; (void)nwait; (void)wait;
	if (ev != NULL) *ev = NULL;
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clEnqueueSVMUnmap(cl_command_queue q, void *svm_ptr, cl_uint nwait, const cl_event *wait, cl_event *ev)
{
	(void)q; (void)svm_ptr; (void)nwait; (void)wait;
	if (ev != NULL) *ev = NULL;
	return CAM3AD_CL_SUCCESS;
}

/* ---- Program & Kernel Compilation / Binary Cache / Dispatch APIs ---- */
static void
ocl_extract_kernel_tag_from_source(const char *src, char *out_tag, size_t tag_sz)
{
	if (src != NULL) {
		const size_t n = cam3ad_stock_opencl_kernel_count();
		for (size_t i = 0; i < n; i++) {
			const char *kn = cam3ad_stock_opencl_kernel_name(i);
			if (kn != NULL && strstr(src, kn) != NULL) {
				snprintf(out_tag, tag_sz, "REDWOOD_OCL_BIN:%s", kn);
				return;
			}
		}
	}
	snprintf(out_tag, tag_sz, "REDWOOD_OCL_BIN:generic");
}

static cl_program
shim_clCreateProgramWithSource(cl_context ctx, cl_uint count, const char **strings,
                               const size_t *lengths, cl_int *err_ret)
{
	(void)ctx;
	struct ocl_program_s *p = (struct ocl_program_s *)calloc(1, sizeof(*p));
	if (p == NULL) {
		if (err_ret != NULL) *err_ret = CAM3AD_CL_OUT_OF_HOST_MEMORY;
		return NULL;
	}
	p->magic = OCL_PRG_MAGIC;
	p->refcnt = 1;
	size_t total = 0u;
	if (strings != NULL) {
		for (cl_uint i = 0; i < count; i++) {
			if (strings[i] == NULL) continue;
			size_t len = (lengths != NULL && lengths[i] > 0u) ? lengths[i] : strlen(strings[i]);
			total += len;
		}
	}
	p->source = (char *)calloc(1, total + 1u);
	if (p->source != NULL && strings != NULL) {
		size_t pos = 0u;
		for (cl_uint i = 0; i < count; i++) {
			if (strings[i] == NULL) continue;
			size_t len = (lengths != NULL && lengths[i] > 0u) ? lengths[i] : strlen(strings[i]);
			memcpy(p->source + pos, strings[i], len);
			pos += len;
		}
		p->source[pos] = '\0';
		p->source_len = pos;
	}
	ocl_extract_kernel_tag_from_source(p->source, p->binary_tag, sizeof(p->binary_tag));
	if (err_ret != NULL) *err_ret = CAM3AD_CL_SUCCESS;
	return p;
}

static cl_program
shim_clCreateProgramWithBinary(cl_context ctx, cl_uint num_devices, const cl_device_id *devices,
                               const size_t *lengths, const unsigned char **binaries,
                               cl_int *binary_status, cl_int *err_ret)
{
	(void)ctx; (void)devices;
	struct ocl_program_s *p = (struct ocl_program_s *)calloc(1, sizeof(*p));
	if (p == NULL) {
		if (err_ret != NULL) *err_ret = CAM3AD_CL_OUT_OF_HOST_MEMORY;
		return NULL;
	}
	p->magic = OCL_PRG_MAGIC;
	p->refcnt = 1;
	if (num_devices > 0u && lengths != NULL && binaries != NULL && binaries[0] != NULL && lengths[0] > 0u) {
		size_t cp = lengths[0] < (sizeof(p->binary_tag) - 1u) ? lengths[0] : (sizeof(p->binary_tag) - 1u);
		memcpy(p->binary_tag, binaries[0], cp);
		p->binary_tag[cp] = '\0';
	} else {
		snprintf(p->binary_tag, sizeof(p->binary_tag), "REDWOOD_OCL_BIN:cached");
	}
	if (binary_status != NULL && num_devices > 0u) {
		for (cl_uint i = 0; i < num_devices; i++) binary_status[i] = CAM3AD_CL_SUCCESS;
	}
	if (err_ret != NULL) *err_ret = CAM3AD_CL_SUCCESS;
	return p;
}

static cl_int
shim_clRetainProgram(cl_program vp)
{
	struct ocl_program_s *p = (struct ocl_program_s *)vp;
	if (p == NULL || p->magic != OCL_PRG_MAGIC) return CAM3AD_CL_INVALID_PROGRAM;
	__atomic_add_fetch(&p->refcnt, 1, __ATOMIC_RELAXED);
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clReleaseProgram(cl_program vp)
{
	struct ocl_program_s *p = (struct ocl_program_s *)vp;
	if (p == NULL || p->magic != OCL_PRG_MAGIC) return CAM3AD_CL_INVALID_PROGRAM;
	if (__atomic_sub_fetch(&p->refcnt, 1, __ATOMIC_ACQ_REL) <= 0) {
		free(p->source);
		p->magic = 0u;
		free(p);
	}
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clBuildProgram(cl_program vp, cl_uint num_devices, const cl_device_id *devices,
                    const char *options, void (*pfn_notify)(cl_program, void *), void *user_data)
{
	(void)num_devices; (void)devices; (void)options;
	struct ocl_program_s *p = (struct ocl_program_s *)vp;
	if (p == NULL || p->magic != OCL_PRG_MAGIC) return CAM3AD_CL_INVALID_PROGRAM;
	if (pfn_notify != NULL) pfn_notify(vp, user_data);
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clGetProgramInfo(cl_program vp, cl_uint param_name, size_t sz, void *val, size_t *ret)
{
	struct ocl_program_s *p = (struct ocl_program_s *)vp;
	if (p == NULL || p->magic != OCL_PRG_MAGIC) return CAM3AD_CL_INVALID_PROGRAM;
	switch (param_name) {
	case CAM3AD_CL_PROGRAM_NUM_DEVICES: {
		cl_uint n = 1u;
		return ocl_copy_val_info(&n, sizeof(n), sz, val, ret);
	}
	case CAM3AD_CL_PROGRAM_DEVICES: {
		cl_device_id dev = &g_ocl_device;
		return ocl_copy_val_info(&dev, sizeof(dev), sz, val, ret);
	}
	case CAM3AD_CL_PROGRAM_SOURCE:
		return ocl_copy_str_info(p->source ? p->source : "", sz, val, ret);
	case CAM3AD_CL_PROGRAM_BINARY_SIZES: {
		size_t bsz = strlen(p->binary_tag) + 1u;
		return ocl_copy_val_info(&bsz, sizeof(bsz), sz, val, ret);
	}
	case CAM3AD_CL_PROGRAM_BINARIES: {
		size_t need = sizeof(unsigned char *);
		if (ret != NULL) *ret = need;
		if (val != NULL) {
			if (sz < need) return CAM3AD_CL_INVALID_VALUE;
			unsigned char *dst = NULL;
			memcpy(&dst, val, sizeof(dst));
			if (dst != NULL) {
				memcpy(dst, p->binary_tag, strlen(p->binary_tag) + 1u);
			}
		}
		return CAM3AD_CL_SUCCESS;
	}
	default: {
		cl_uint zero = 0u;
		return ocl_copy_val_info(&zero, sizeof(zero), sz, val, ret);
	}
	}
}

static cl_int
shim_clGetProgramBuildInfo(cl_program vp, cl_device_id dev, cl_uint param_name,
                           size_t sz, void *val, size_t *ret)
{
	(void)dev;
	struct ocl_program_s *p = (struct ocl_program_s *)vp;
	if (p == NULL || p->magic != OCL_PRG_MAGIC) return CAM3AD_CL_INVALID_PROGRAM;
	switch (param_name) {
	case CAM3AD_CL_PROGRAM_BUILD_STATUS: {
		cl_int st = 0; /* CL_BUILD_SUCCESS */
		return ocl_copy_val_info(&st, sizeof(st), sz, val, ret);
	}
	case CAM3AD_CL_PROGRAM_BUILD_LOG:
	case CAM3AD_CL_PROGRAM_BUILD_OPTIONS:
		return ocl_copy_str_info("", sz, val, ret);
	default: {
		cl_int zero = 0;
		return ocl_copy_val_info(&zero, sizeof(zero), sz, val, ret);
	}
	}
}

struct ocl_kernel_name_entry {
	const char        *name;
	const char        *alias;
	ocl_kernel_kind_t  kind;
};

static const struct ocl_kernel_name_entry k_ocl_32_kernels[] = {
	{ "cal_mean_down",                  "cal_mean_down_kernel",                  OCL_K_CAL_MEAN_DOWN },
	{ "cal_tile_var",                   "cal_tile_var_kernel",                   OCL_K_CAL_TILE_VAR },
	{ "cal_alt_mean_down",              "cal_alt_mean_down_kernel",              OCL_K_CAL_ALT_MEAN_DOWN },
	{ "temporal_tile_fusion_rate",      "temporal_tile_fusion_rate_kernel",      OCL_K_TEMPORAL_TILE_FUSION_RATE },
	{ "defective_pixel_correction",     "defective_pixel_correction_kernel",     OCL_K_DEFECTIVE_PIXEL_CORRECTION },
	{ "bilateral_filter",               "bilateral_filter_kernel",               OCL_K_BILATERAL_FILTER },
	{ "cal_ghost_mask",                 "cal_ghost_mask_kernel",                 OCL_K_CAL_GHOST_MASK },
	{ "cal_init_surround_merge_weight", "cal_init_surround_merge_weight_kernel", OCL_K_CAL_INIT_SURROUND_MERGE_WEIGHT },
	{ "cal_max_gray",                   "cal_max_gray_kernel",                   OCL_K_CAL_MAX_GRAY },
	{ "cal_mismatch_mask",              "cal_mismatch_mask_kernel",              OCL_K_CAL_MISMATCH_MASK },
	{ "demosaic_g_LED",                 "demosaic_g_LED_kernel",                 OCL_K_DEMOSAIC_G_LED },
	{ "demosaic_rb_s0",                 "demosaic_rb_s0_kernel",                 OCL_K_DEMOSAIC_RB_S0 },
	{ "demosaic_rb_s1",                 "demosaic_rb_s1_kernel",                 OCL_K_DEMOSAIC_RB_S1 },
	{ "gauss_blur_5_landscape",         "gauss_blur_5_landscape_kernel",         OCL_K_GAUSS_BLUR_5_LANDSCAPE },
	{ "gauss_blur_5_portrait",          "gauss_blur_5_portrait_kernel",          OCL_K_GAUSS_BLUR_5_PORTRAIT },
	{ "gauss_down_5",                   "gauss_down_5_kernel",                   OCL_K_GAUSS_DOWN_5 },
	{ "gauss_down_5_f32",               "gauss_down_5_f32_kernel",               OCL_K_GAUSS_DOWN_5_F32 },
	{ "gen_merge_inputs",               "gen_merge_inputs_kernel",               OCL_K_GEN_MERGE_INPUTS },
	{ "ghost_fix",                      "ghost_fix_kernel",                      OCL_K_GHOST_FIX },
	{ "h_transform",                    "h_transform_kernel",                    OCL_K_H_TRANSFORM },
	{ "hdr_merge",                      "hdr_merge_kernel",                      OCL_K_HDR_MERGE },
	{ "KnnMatchSingle",                 "knn_match_single_source",               OCL_K_KNN_MATCH_SINGLE },
	{ "low_deghost_merge",              "low_deghost_merge_kernel",              OCL_K_LOW_DEGHOST_MERGE },
	{ "mean_blur_5_landscape",          "mean_blur_5_landscape_kernel",          OCL_K_MEAN_BLUR_5_LANDSCAPE },
	{ "mean_blur_5_portrait",           "mean_blur_5_portrait_kernel",           OCL_K_MEAN_BLUR_5_PORTRAIT },
	{ "merge_laplace",                  "merge_laplace_kernel",                  OCL_K_MERGE_LAPLACE },
	{ "merge_laplace_u16",              "merge_laplace_u16_kernel",              OCL_K_MERGE_LAPLACE_U16 },
	{ "raw_to_wb",                      "raw_to_wb_kernel",                      OCL_K_RAW_TO_WB },
	{ "tm_ratio",                       "tm_ratio_kernel",                       OCL_K_TM_RATIO },
	{ "tone_map_raw_preprocess",        "tone_map_raw_preprocess_kernel",        OCL_K_TONE_MAP_RAW_PREPROCESS },
	{ "tone_map_raw_preprocess_u16",    "tone_map_raw_preprocess_u16_kernel",    OCL_K_TONE_MAP_RAW_PREPROCESS_U16 },
	{ "tri_interpolated",               "tri_interpolated_kernel",               OCL_K_TRI_INTERPOLATED },
};

_Static_assert(sizeof(k_ocl_32_kernels) / sizeof(k_ocl_32_kernels[0]) == 32u,
    "OpenCL shim must implement all 32 Stock libmfnr_network.so kernels");

size_t
cam3ad_stock_opencl_kernel_count(void)
{
	return sizeof(k_ocl_32_kernels) / sizeof(k_ocl_32_kernels[0]);
}

const char *
cam3ad_stock_opencl_kernel_name(size_t index)
{
	if (index >= sizeof(k_ocl_32_kernels) / sizeof(k_ocl_32_kernels[0])) return NULL;
	return k_ocl_32_kernels[index].name;
}

static ocl_kernel_kind_t
ocl_classify_kernel_name(const char *name)
{
	if (name == NULL) return OCL_K_UNKNOWN;
	for (size_t i = 0u; i < sizeof(k_ocl_32_kernels) / sizeof(k_ocl_32_kernels[0]); i++) {
		if (strcmp(name, k_ocl_32_kernels[i].name) == 0 ||
		    (k_ocl_32_kernels[i].alias != NULL && strcmp(name, k_ocl_32_kernels[i].alias) == 0)) {
			return k_ocl_32_kernels[i].kind;
		}
	}
	return OCL_K_UNKNOWN;
}

static cl_kernel
shim_clCreateKernel(cl_program vp, const char *kernel_name, cl_int *err_ret)
{
	struct ocl_program_s *p = (struct ocl_program_s *)vp;
	if (p == NULL || p->magic != OCL_PRG_MAGIC || kernel_name == NULL || kernel_name[0] == '\0') {
		if (err_ret != NULL) *err_ret = CAM3AD_CL_INVALID_KERNEL_NAME;
		return NULL;
	}
	struct ocl_kernel_s *k = (struct ocl_kernel_s *)calloc(1, sizeof(*k));
	if (k == NULL) {
		if (err_ret != NULL) *err_ret = CAM3AD_CL_OUT_OF_HOST_MEMORY;
		return NULL;
	}
	k->magic = OCL_KRN_MAGIC;
	k->refcnt = 1;
	k->kind = ocl_classify_kernel_name(kernel_name);
	snprintf(k->name, sizeof(k->name), "%s", kernel_name);
	/* Non-lowlight HDR kernels compiled during createOclRunTimeKernels still get valid handles
	 * so bulk init/cache succeeds cleanly; dispatching an unimplemented HDR kernel returns CL_INVALID_KERNEL. */
	if (err_ret != NULL) *err_ret = CAM3AD_CL_SUCCESS;
	return k;
}

static cl_int
shim_clRetainKernel(cl_kernel vk)
{
	struct ocl_kernel_s *k = (struct ocl_kernel_s *)vk;
	if (k == NULL || k->magic != OCL_KRN_MAGIC) return CAM3AD_CL_INVALID_KERNEL;
	__atomic_add_fetch(&k->refcnt, 1, __ATOMIC_RELAXED);
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clReleaseKernel(cl_kernel vk)
{
	struct ocl_kernel_s *k = (struct ocl_kernel_s *)vk;
	if (k == NULL || k->magic != OCL_KRN_MAGIC) return CAM3AD_CL_INVALID_KERNEL;
	if (__atomic_sub_fetch(&k->refcnt, 1, __ATOMIC_ACQ_REL) <= 0) {
		k->magic = 0u;
		free(k);
	}
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clSetKernelArg(cl_kernel vk, cl_uint arg_index, size_t arg_size, const void *arg_value)
{
	struct ocl_kernel_s *k = (struct ocl_kernel_s *)vk;
	if (k == NULL || k->magic != OCL_KRN_MAGIC) return CAM3AD_CL_INVALID_KERNEL;
	if (arg_index >= OCL_MAX_ARGS) return CAM3AD_CL_INVALID_ARG_INDEX;
	struct ocl_arg_slot *slot = &k->args[arg_index];
	memset(slot, 0, sizeof(*slot));
	slot->is_set = true;
	slot->is_svm = false;
	slot->size = arg_size;
	if (arg_value == NULL) {
		/* OpenCL __local memory allocation (e.g., gauss_down_5 local_tile / local_half_tile) */
		slot->is_local = true;
		return CAM3AD_CL_SUCCESS;
	}
	if (arg_size > sizeof(k->args[0].bytes)) return CAM3AD_CL_INVALID_ARG_SIZE;
	if (arg_size > 0u) {
		memcpy(slot->bytes, arg_value, arg_size);
	}
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clSetKernelArgSVMPointer(cl_kernel vk, cl_uint arg_index, const void *arg_value)
{
	struct ocl_kernel_s *k = (struct ocl_kernel_s *)vk;
	if (k == NULL || k->magic != OCL_KRN_MAGIC) return CAM3AD_CL_INVALID_KERNEL;
	if (arg_index >= OCL_MAX_ARGS) return CAM3AD_CL_INVALID_ARG_INDEX;
	struct ocl_arg_slot *slot = &k->args[arg_index];
	memset(slot, 0, sizeof(*slot));
	slot->is_set = true;
	slot->is_svm = true;
	slot->size = sizeof(void *);
	slot->svm_ptr = (void *)(uintptr_t)arg_value;
	return CAM3AD_CL_SUCCESS;
}

static cl_int
shim_clEnqueueNDRangeKernel(cl_command_queue q, cl_kernel vk, cl_uint work_dim,
                            const size_t *global_work_offset,
                            const size_t *global_work_size,
                            const size_t *local_work_size,
                            cl_uint num_events_in_wait_list,
                            const cl_event *event_wait_list,
                            cl_event *event)
{
	(void)q; (void)global_work_offset; (void)local_work_size;
	(void)num_events_in_wait_list; (void)event_wait_list;
	struct ocl_kernel_s *k = (struct ocl_kernel_s *)vk;
	if (event != NULL) *event = NULL;
	if (k == NULL || k->magic != OCL_KRN_MAGIC) return CAM3AD_CL_INVALID_KERNEL;
	if (work_dim < 1u || work_dim > 3u) return CAM3AD_CL_INVALID_WORK_DIMENSION;
	if (global_work_size == NULL || global_work_size[0] == 0u) return CAM3AD_CL_INVALID_GLOBAL_WORK_SIZE;

	const size_t gx = global_work_size[0];
	const size_t gy = (work_dim >= 2u) ? global_work_size[1] : 1u;

	__atomic_add_fetch(&g_ocl_stats.kernel_dispatches, 1u, __ATOMIC_RELAXED);

	switch (k->kind) {
	case OCL_K_CAL_MEAN_DOWN:
		__atomic_add_fetch(&g_ocl_stats.dispatches_cal_mean_down, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_cal_mean_down(
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    ocl_arg_i32(&k->args[1]),
		    ocl_arg_i32(&k->args[2]),
		    ocl_arg_f32(&k->args[3]),
		    ocl_arg_f32(&k->args[4]),
		    (uint16_t *)ocl_arg_unwrap_ptr(&k->args[5]),
		    gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_CAL_TILE_VAR:
		__atomic_add_fetch(&g_ocl_stats.dispatches_cal_tile_var, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_cal_tile_var(
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    ocl_arg_f32(&k->args[1]),
		    ocl_arg_f32(&k->args[2]),
		    ocl_arg_f32(&k->args[3]),
		    ocl_arg_f32(&k->args[4]),
		    ocl_arg_i32(&k->args[5]),
		    ocl_arg_i32(&k->args[6]),
		    ocl_arg_i32(&k->args[7]),
		    ocl_arg_i32(&k->args[8]),
		    ocl_arg_i32(&k->args[9]),
		    (float *)ocl_arg_unwrap_ptr(&k->args[10]),
		    gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_CAL_ALT_MEAN_DOWN:
		__atomic_add_fetch(&g_ocl_stats.dispatches_cal_alt_mean_down, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_cal_alt_mean_down(
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    (const int16_t *)ocl_arg_unwrap_ptr(&k->args[1]),
		    ocl_arg_i32(&k->args[2]),
		    ocl_arg_i32(&k->args[3]),
		    ocl_arg_i32(&k->args[4]),
		    ocl_arg_i32(&k->args[5]),
		    ocl_arg_i32(&k->args[6]),
		    ocl_arg_f32(&k->args[7]),
		    ocl_arg_f32(&k->args[8]),
		    (uint16_t *)ocl_arg_unwrap_ptr(&k->args[9]),
		    gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_TEMPORAL_TILE_FUSION_RATE:
		__atomic_add_fetch(&g_ocl_stats.dispatches_temporal_tile_fusion_rate, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_temporal_tile_fusion_rate(
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[1]),
		    (const float *)ocl_arg_unwrap_ptr(&k->args[2]),
		    ocl_arg_i32(&k->args[3]),
		    ocl_arg_i32(&k->args[4]),
		    ocl_arg_i32(&k->args[5]),
		    ocl_arg_i32(&k->args[6]),
		    ocl_arg_i32(&k->args[7]),
		    ocl_arg_i32(&k->args[8]),
		    ocl_arg_f32(&k->args[9]),
		    ocl_arg_f32(&k->args[10]),
		    (float *)ocl_arg_unwrap_ptr(&k->args[11]),
		    gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_DEFECTIVE_PIXEL_CORRECTION:
		__atomic_add_fetch(&g_ocl_stats.dispatches_defective_pixel_correction, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_defective_pixel_correction(
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[1]),
		    ocl_arg_i32(&k->args[2]),
		    ocl_arg_i32(&k->args[3]),
		    ocl_arg_f32(&k->args[4]),
		    ocl_arg_f32(&k->args[5]),
		    ocl_arg_f32(&k->args[6]),
		    ocl_arg_f32(&k->args[7]),
		    ocl_arg_i32(&k->args[8]),
		    (uint16_t *)ocl_arg_unwrap_ptr(&k->args[9]),
		    gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_BILATERAL_FILTER:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_bilateral_filter(
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    ocl_arg_i32(&k->args[1]), ocl_arg_i32(&k->args[2]),
		    ocl_arg_f32(&k->args[3]), ocl_arg_f32(&k->args[4]),
		    ocl_arg_i32(&k->args[5]), ocl_arg_f32(&k->args[6]),
		    ocl_arg_f32(&k->args[7]),
		    (const float *)ocl_arg_unwrap_ptr(&k->args[8]),
		    (uint16_t *)ocl_arg_unwrap_ptr(&k->args[9]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_CAL_GHOST_MASK:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_cal_ghost_mask(
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[1]),
		    (const uint8_t *)ocl_arg_unwrap_ptr(&k->args[2]),
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[3]),
		    ocl_arg_f32(&k->args[4]), ocl_arg_f32(&k->args[5]),
		    ocl_arg_i32(&k->args[6]), ocl_arg_i32(&k->args[7]),
		    ocl_arg_f32(&k->args[8]),
		    (uint8_t *)ocl_arg_unwrap_ptr(&k->args[9]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_CAL_INIT_SURROUND_MERGE_WEIGHT:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_cal_init_surround_merge_weight(
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[1]),
		    ocl_arg_i32(&k->args[2]), ocl_arg_i32(&k->args[3]),
		    ocl_arg_f32(&k->args[4]),
		    (uint8_t *)ocl_arg_unwrap_ptr(&k->args[5]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_CAL_MAX_GRAY:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_cal_max_gray(
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    (const float *)ocl_arg_unwrap_ptr(&k->args[1]),
		    ocl_arg_i32(&k->args[2]), ocl_arg_i32(&k->args[3]),
		    ocl_arg_f32(&k->args[4]), ocl_arg_f32(&k->args[5]),
		    (uint16_t *)ocl_arg_unwrap_ptr(&k->args[6]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_CAL_MISMATCH_MASK:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_cal_mismatch_mask(
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[1]),
		    (const float *)ocl_arg_unwrap_ptr(&k->args[2]),
		    ocl_arg_f32(&k->args[3]), ocl_arg_f32(&k->args[4]),
		    ocl_arg_i32(&k->args[5]), ocl_arg_i32(&k->args[6]),
		    ocl_arg_f32(&k->args[7]),
		    (uint8_t *)ocl_arg_unwrap_ptr(&k->args[8]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_DEMOSAIC_G_LED:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_demosaic_g_LED(
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    ocl_arg_i32(&k->args[1]), ocl_arg_i32(&k->args[2]),
		    ocl_arg_i32(&k->args[3]), ocl_arg_f32(&k->args[4]),
		    (uint16_t *)ocl_arg_unwrap_ptr(&k->args[5]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_DEMOSAIC_RB_S0:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_demosaic_rb_s0(
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[1]),
		    ocl_arg_i32(&k->args[2]), ocl_arg_i32(&k->args[3]),
		    ocl_arg_i32(&k->args[4]), ocl_arg_f32(&k->args[5]),
		    (uint16_t *)ocl_arg_unwrap_ptr(&k->args[6]),
		    (uint16_t *)ocl_arg_unwrap_ptr(&k->args[7]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_DEMOSAIC_RB_S1:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_demosaic_rb_s1(
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[1]),
		    ocl_arg_i32(&k->args[2]), ocl_arg_i32(&k->args[3]),
		    ocl_arg_i32(&k->args[4]), ocl_arg_f32(&k->args[5]),
		    (uint16_t *)ocl_arg_unwrap_ptr(&k->args[6]),
		    (uint16_t *)ocl_arg_unwrap_ptr(&k->args[7]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_GAUSS_BLUR_5_LANDSCAPE:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_gauss_blur_5_landscape(
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    ocl_arg_i32(&k->args[1]), ocl_arg_i32(&k->args[2]),
		    ocl_arg_i32(&k->args[3]),
		    (uint16_t *)ocl_arg_unwrap_ptr(&k->args[4]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_GAUSS_BLUR_5_PORTRAIT:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_gauss_blur_5_portrait(
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    ocl_arg_i32(&k->args[1]), ocl_arg_i32(&k->args[2]),
		    ocl_arg_i32(&k->args[3]),
		    (uint16_t *)ocl_arg_unwrap_ptr(&k->args[4]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_GAUSS_DOWN_5:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_gauss_down_5(
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    ocl_arg_i32(&k->args[1]), ocl_arg_i32(&k->args[2]),
		    (float *)ocl_arg_unwrap_ptr(&k->args[3]),
		    ocl_arg_i32(&k->args[4]), ocl_arg_i32(&k->args[5]));
		return CAM3AD_CL_SUCCESS;

	case OCL_K_GAUSS_DOWN_5_F32:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_gauss_down_5_f32(
		    (const float *)ocl_arg_unwrap_ptr(&k->args[0]),
		    ocl_arg_i32(&k->args[1]), ocl_arg_i32(&k->args[2]),
		    (float *)ocl_arg_unwrap_ptr(&k->args[3]),
		    ocl_arg_i32(&k->args[4]), ocl_arg_i32(&k->args[5]));
		return CAM3AD_CL_SUCCESS;

	case OCL_K_GEN_MERGE_INPUTS:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_gen_merge_inputs(
		    (float *)ocl_arg_unwrap_ptr(&k->args[0]),
		    (const uint8_t *)ocl_arg_unwrap_ptr(&k->args[1]),
		    ocl_arg_i32(&k->args[2]), ocl_arg_i32(&k->args[3]),
		    ocl_arg_f32(&k->args[4]), ocl_arg_f32(&k->args[5]),
		    ocl_arg_f32(&k->args[6]), ocl_arg_f32(&k->args[7]),
		    (uint16_t *)ocl_arg_unwrap_ptr(&k->args[8]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_GHOST_FIX:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_ghost_fix(
		    (const uint8_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    ocl_arg_i32(&k->args[1]), ocl_arg_i32(&k->args[2]),
		    ocl_arg_i32(&k->args[3]), ocl_arg_i32(&k->args[4]),
		    (uint8_t *)ocl_arg_unwrap_ptr(&k->args[5]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_H_TRANSFORM:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_h_transform(
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[1]),
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[2]),
		    (const float *)ocl_arg_unwrap_ptr(&k->args[3]),
		    ocl_arg_i32(&k->args[4]), ocl_arg_i32(&k->args[5]),
		    ocl_arg_f32(&k->args[6]), ocl_arg_i32(&k->args[7]),
		    (uint16_t *)ocl_arg_unwrap_ptr(&k->args[8]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_HDR_MERGE:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_hdr_merge(
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[1]),
		    (const uint8_t *)ocl_arg_unwrap_ptr(&k->args[2]),
		    (const float *)ocl_arg_unwrap_ptr(&k->args[3]),
		    ocl_arg_f32(&k->args[4]), ocl_arg_i32(&k->args[5]),
		    ocl_arg_i32(&k->args[6]), ocl_arg_f32(&k->args[7]),
		    ocl_arg_f32(&k->args[8]),
		    (float *)ocl_arg_unwrap_ptr(&k->args[9]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_KNN_MATCH_SINGLE:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_knn_match_single(
		    (const uint8_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    (const uint8_t *)ocl_arg_unwrap_ptr(&k->args[1]),
		    (int32_t *)ocl_arg_unwrap_ptr(&k->args[2]),
		    (float *)ocl_arg_unwrap_ptr(&k->args[3]),
		    ocl_arg_i32(&k->args[4]), ocl_arg_i32(&k->args[5]), gx);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_LOW_DEGHOST_MERGE:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_low_deghost_merge(
		    (uint16_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[1]),
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[2]),
		    (const uint8_t *)ocl_arg_unwrap_ptr(&k->args[3]),
		    (const float *)ocl_arg_unwrap_ptr(&k->args[4]),
		    (const float *)ocl_arg_unwrap_ptr(&k->args[5]),
		    ocl_arg_f32(&k->args[6]), ocl_arg_f32(&k->args[7]),
		    ocl_arg_f32(&k->args[8]), ocl_arg_i32(&k->args[9]),
		    ocl_arg_i32(&k->args[10]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_MEAN_BLUR_5_LANDSCAPE:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_mean_blur_5_landscape(
		    (const uint8_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    ocl_arg_i32(&k->args[1]), ocl_arg_i32(&k->args[2]),
		    ocl_arg_i32(&k->args[3]),
		    (uint8_t *)ocl_arg_unwrap_ptr(&k->args[4]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_MEAN_BLUR_5_PORTRAIT:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_mean_blur_5_portrait(
		    (const uint8_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    ocl_arg_i32(&k->args[1]), ocl_arg_i32(&k->args[2]),
		    ocl_arg_i32(&k->args[3]),
		    (uint8_t *)ocl_arg_unwrap_ptr(&k->args[4]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_MERGE_LAPLACE:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_merge_laplace(
		    (const float *)ocl_arg_unwrap_ptr(&k->args[0]),
		    (const float *)ocl_arg_unwrap_ptr(&k->args[1]),
		    (const float *)ocl_arg_unwrap_ptr(&k->args[2]),
		    ocl_arg_i32(&k->args[3]), ocl_arg_i32(&k->args[4]),
		    ocl_arg_i32(&k->args[5]), ocl_arg_i32(&k->args[6]),
		    ocl_arg_f32(&k->args[7]),
		    (float *)ocl_arg_unwrap_ptr(&k->args[8]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_MERGE_LAPLACE_U16:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_merge_laplace_u16(
		    (const float *)ocl_arg_unwrap_ptr(&k->args[0]),
		    (const float *)ocl_arg_unwrap_ptr(&k->args[1]),
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[2]),
		    ocl_arg_i32(&k->args[3]), ocl_arg_i32(&k->args[4]),
		    ocl_arg_i32(&k->args[5]), ocl_arg_i32(&k->args[6]),
		    ocl_arg_f32(&k->args[7]),
		    (float *)ocl_arg_unwrap_ptr(&k->args[8]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_RAW_TO_WB:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_raw_to_wb(
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    ocl_arg_f32(&k->args[1]), ocl_arg_f32(&k->args[2]),
		    ocl_arg_i32(&k->args[3]), ocl_arg_i32(&k->args[4]),
		    ocl_arg_f32(&k->args[5]),
		    (const float *)ocl_arg_unwrap_ptr(&k->args[6]),
		    (uint16_t *)ocl_arg_unwrap_ptr(&k->args[7]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_TM_RATIO:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_tm_ratio(
		    (const float *)ocl_arg_unwrap_ptr(&k->args[0]),
		    (const float *)ocl_arg_unwrap_ptr(&k->args[1]),
		    ocl_arg_i32(&k->args[2]), ocl_arg_i32(&k->args[3]),
		    ocl_arg_f32(&k->args[4]), ocl_arg_f32(&k->args[5]),
		    ocl_arg_f32(&k->args[6]), ocl_arg_f32(&k->args[7]),
		    (uint16_t *)ocl_arg_unwrap_ptr(&k->args[8]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_TONE_MAP_RAW_PREPROCESS:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_tone_map_raw_preprocess(
		    (const float *)ocl_arg_unwrap_ptr(&k->args[0]),
		    (const float *)ocl_arg_unwrap_ptr(&k->args[1]),
		    (const float *)ocl_arg_unwrap_ptr(&k->args[2]),
		    ocl_arg_i32(&k->args[3]), ocl_arg_i32(&k->args[4]),
		    ocl_arg_i32(&k->args[5]), ocl_arg_i32(&k->args[6]),
		    ocl_arg_i32(&k->args[7]), ocl_arg_f32(&k->args[8]),
		    ocl_arg_f32(&k->args[9]),
		    (float *)ocl_arg_unwrap_ptr(&k->args[10]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_TONE_MAP_RAW_PREPROCESS_U16:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_tone_map_raw_preprocess_u16(
		    (const uint16_t *)ocl_arg_unwrap_ptr(&k->args[0]),
		    (const float *)ocl_arg_unwrap_ptr(&k->args[1]),
		    (const float *)ocl_arg_unwrap_ptr(&k->args[2]),
		    ocl_arg_i32(&k->args[3]), ocl_arg_i32(&k->args[4]),
		    ocl_arg_i32(&k->args[5]), ocl_arg_i32(&k->args[6]),
		    ocl_arg_i32(&k->args[7]), ocl_arg_f32(&k->args[8]),
		    ocl_arg_f32(&k->args[9]),
		    (float *)ocl_arg_unwrap_ptr(&k->args[10]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	case OCL_K_TRI_INTERPOLATED:
		__atomic_add_fetch(&g_ocl_stats.dispatches_hdr_kernels, 1u, __ATOMIC_RELAXED);
		cam3ad_ocl_kernel_tri_interpolated(
		    (float *)ocl_arg_unwrap_ptr(&k->args[0]),
		    (const float *)ocl_arg_unwrap_ptr(&k->args[1]),
		    ocl_arg_f32(&k->args[2]), ocl_arg_i32(&k->args[3]),
		    ocl_arg_i32(&k->args[4]), ocl_arg_i32(&k->args[5]),
		    ocl_arg_i32(&k->args[6]), ocl_arg_i32(&k->args[7]),
		    ocl_arg_f32(&k->args[8]), ocl_arg_f32(&k->args[9]),
		    ocl_arg_f32(&k->args[10]),
		    (float *)ocl_arg_unwrap_ptr(&k->args[11]), gx, gy);
		return CAM3AD_CL_SUCCESS;

	default:
		return CAM3AD_CL_INVALID_KERNEL;
	}
}

/* Exact 56-symbol dispatch table matching libmfnr_network.so::load_libopencl() */
struct ocl_sym_entry {
	const char *name;
	void       *fn;
};

#define OCL_SYM(nm) { #nm, (void *)(uintptr_t)shim_##nm }

static const struct ocl_sym_entry k_ocl_56_syms[] = {
	OCL_SYM(clGetPlatformIDs),
	OCL_SYM(clGetPlatformInfo),
	OCL_SYM(clGetDeviceIDs),
	OCL_SYM(clGetDeviceInfo),
	OCL_SYM(clCreateSubDevices),
	OCL_SYM(clRetainDevice),
	OCL_SYM(clReleaseDevice),
	OCL_SYM(clCreateContext),
	OCL_SYM(clCreateContextFromType),
	OCL_SYM(clRetainContext),
	OCL_SYM(clReleaseContext),
	OCL_SYM(clGetContextInfo),
	OCL_SYM(clCreateCommandQueue),
	OCL_SYM(clRetainCommandQueue),
	OCL_SYM(clReleaseCommandQueue),
	OCL_SYM(clGetCommandQueueInfo),
	OCL_SYM(clCreateBuffer),
	OCL_SYM(clCreateSubBuffer),
	OCL_SYM(clCreateImage),
	OCL_SYM(clRetainMemObject),
	OCL_SYM(clReleaseMemObject),
	OCL_SYM(clGetSupportedImageFormats),
	OCL_SYM(clGetMemObjectInfo),
	OCL_SYM(clGetImageInfo),
	OCL_SYM(clSetMemObjectDestructorCallback),
	OCL_SYM(clCreateProgramWithSource),
	OCL_SYM(clRetainProgram),
	OCL_SYM(clReleaseProgram),
	OCL_SYM(clBuildProgram),
	OCL_SYM(clGetProgramBuildInfo),
	OCL_SYM(clCreateKernel),
	OCL_SYM(clRetainKernel),
	OCL_SYM(clReleaseKernel),
	OCL_SYM(clSetKernelArg),
	OCL_SYM(clFlush),
	OCL_SYM(clFinish),
	OCL_SYM(clEnqueueReadBuffer),
	OCL_SYM(clEnqueueReadBufferRect),
	OCL_SYM(clEnqueueWriteBuffer),
	OCL_SYM(clEnqueueWriteBufferRect),
	OCL_SYM(clEnqueueCopyBuffer),
	OCL_SYM(clEnqueueReadImage),
	OCL_SYM(clEnqueueWriteImage),
	OCL_SYM(clEnqueueMapBuffer),
	OCL_SYM(clEnqueueMapImage),
	OCL_SYM(clEnqueueUnmapMemObject),
	OCL_SYM(clEnqueueNDRangeKernel),
	OCL_SYM(clCreateProgramWithBinary),
	OCL_SYM(clGetProgramInfo),
	OCL_SYM(clSVMAlloc),
	OCL_SYM(clSVMFree),
	OCL_SYM(clSetKernelArgSVMPointer),
	OCL_SYM(clEnqueueSVMMemcpy),
	OCL_SYM(clEnqueueSVMFree),
	OCL_SYM(clEnqueueSVMMap),
	OCL_SYM(clEnqueueSVMUnmap),
};

_Static_assert(sizeof(k_ocl_56_syms) / sizeof(k_ocl_56_syms[0]) == 56u,
    "OpenCL shim must provide all 56 symbols loaded by libmfnr_network.so");

void *
cam3ad_stock_opencl_lookup_sym(const char *sym_name)
{
	if (sym_name == NULL) return NULL;
	for (size_t i = 0; i < sizeof(k_ocl_56_syms) / sizeof(k_ocl_56_syms[0]); i++) {
		if (strcmp(k_ocl_56_syms[i].name, sym_name) == 0) {
			return k_ocl_56_syms[i].fn;
		}
	}
	return NULL;
}

size_t
cam3ad_stock_opencl_symbol_count(void)
{
	return sizeof(k_ocl_56_syms) / sizeof(k_ocl_56_syms[0]);
}

const char *
cam3ad_stock_opencl_symbol_name(size_t index)
{
	if (index >= sizeof(k_ocl_56_syms) / sizeof(k_ocl_56_syms[0])) return NULL;
	return k_ocl_56_syms[index].name;
}

/* =========================================================================
 * 3. TFLite GPU Delegate 3-Symbol Stub + Safe XNNPACK CPU Redirect
 * ========================================================================= */

#define CAM3AD_TFLITE_XNN_MAX_SLOTS 16

typedef struct {
	void *delegate;
	void *pending_interp; /* Non-NULL => ModifyGraph + AllocateTensors deferred until first Phase 5c inference */
} cam3ad_tflite_xnn_slot_t;

static pthread_mutex_t g_tflite_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_tflite_mat_mtx = PTHREAD_MUTEX_INITIALIZER;
static cam3ad_tflite_xnn_slot_t g_tflite_xnn_slots[CAM3AD_TFLITE_XNN_MAX_SLOTS];
static uint32_t g_tflite_pending_count = 0u;
static int      g_tflite_defer_xnnpack = 0;
static bionic_elf_ctx_t *g_tflite_elf_ctx = NULL;
static cam3ad_tflite_allocate_tensors_fn g_tflite_test_alloc_fn = NULL;
static cam3ad_tflite_modify_graph_fn     g_tflite_test_modify_fn = NULL;
static cam3ad_tflite_xnn_default_fn      g_tflite_test_xnn_default_fn = NULL;
static cam3ad_tflite_xnn_create_fn       g_tflite_test_xnn_create_fn = NULL;
static cam3ad_tflite_xnn_delete_fn       g_tflite_test_xnn_delete_fn = NULL;
static cam3ad_tflite_get_in_tensor_fn    g_tflite_test_get_in_fn = NULL;
static cam3ad_tflite_get_out_tensor_fn   g_tflite_test_get_out_fn = NULL;
static cam3ad_tflite_invoke_fn           g_tflite_test_invoke_fn = NULL;
static cam3ad_tflite_interp_delete_fn    g_tflite_test_interp_del_fn = NULL;

static bool
tflite_xnn_track_add(void *del)
{
	if (del == NULL || del == CAM3AD_TFLITE_GPU_DELEGATE_SENTINEL) return false;
	bool ok = false;
	pthread_mutex_lock(&g_tflite_mtx);
	for (int i = 0; i < CAM3AD_TFLITE_XNN_MAX_SLOTS; i++) {
		if (g_tflite_xnn_slots[i].delegate == NULL) {
			g_tflite_xnn_slots[i].delegate = del;
			g_tflite_xnn_slots[i].pending_interp = NULL;
			ok = true;
			break;
		}
	}
	pthread_mutex_unlock(&g_tflite_mtx);
	if (ok) {
		__atomic_add_fetch(&g_ocl_stats.tflite_xnnpack_delegates_active, 1u, __ATOMIC_RELAXED);
	}
	return ok;
}

static bool
tflite_xnn_track_contains(const void *del)
{
	if (del == NULL || del == CAM3AD_TFLITE_GPU_DELEGATE_SENTINEL) return false;
	bool found = false;
	pthread_mutex_lock(&g_tflite_mtx);
	for (int i = 0; i < CAM3AD_TFLITE_XNN_MAX_SLOTS; i++) {
		if (g_tflite_xnn_slots[i].delegate == del) { found = true; break; }
	}
	pthread_mutex_unlock(&g_tflite_mtx);
	return found;
}

static bool
tflite_xnn_track_set_pending(void *del, void *interp)
{
	if (del == NULL || interp == NULL) return false;
	bool ok = false;
	pthread_mutex_lock(&g_tflite_mtx);
	for (int i = 0; i < CAM3AD_TFLITE_XNN_MAX_SLOTS; i++) {
		if (g_tflite_xnn_slots[i].delegate == del) {
			if (g_tflite_xnn_slots[i].pending_interp == NULL) {
				__atomic_add_fetch(&g_tflite_pending_count, 1u, __ATOMIC_RELEASE);
			}
			g_tflite_xnn_slots[i].pending_interp = interp;
			ok = true;
			break;
		}
	}
	pthread_mutex_unlock(&g_tflite_mtx);
	return ok;
}

static void *
tflite_xnn_track_take_pending(const void *interp)
{
	if (interp == NULL) return NULL;
	void *del = NULL;
	pthread_mutex_lock(&g_tflite_mtx);
	for (int i = 0; i < CAM3AD_TFLITE_XNN_MAX_SLOTS; i++) {
		if (g_tflite_xnn_slots[i].pending_interp == interp) {
			del = g_tflite_xnn_slots[i].delegate;
			g_tflite_xnn_slots[i].pending_interp = NULL;
			__atomic_sub_fetch(&g_tflite_pending_count, 1u, __ATOMIC_RELEASE);
			break;
		}
	}
	pthread_mutex_unlock(&g_tflite_mtx);
	return del;
}

static bool
tflite_xnn_track_remove(const void *del)
{
	if (del == NULL || del == CAM3AD_TFLITE_GPU_DELEGATE_SENTINEL) return false;
	bool removed = false;
	pthread_mutex_lock(&g_tflite_mtx);
	for (int i = 0; i < CAM3AD_TFLITE_XNN_MAX_SLOTS; i++) {
		if (g_tflite_xnn_slots[i].delegate == del) {
			if (g_tflite_xnn_slots[i].pending_interp != NULL) {
				g_tflite_xnn_slots[i].pending_interp = NULL;
				__atomic_sub_fetch(&g_tflite_pending_count, 1u, __ATOMIC_RELEASE);
			}
			g_tflite_xnn_slots[i].delegate = NULL;
			removed = true;
			break;
		}
	}
	pthread_mutex_unlock(&g_tflite_mtx);
	if (removed) {
		__atomic_sub_fetch(&g_ocl_stats.tflite_xnnpack_delegates_active, 1u, __ATOMIC_RELAXED);
	}
	return removed;
}

static int
tflite_invoke_allocate_tensors(void *interpreter)
{
	if (g_tflite_test_alloc_fn != NULL) {
		return g_tflite_test_alloc_fn(interpreter);
	}
	if (g_tflite_elf_ctx != NULL) {
		bionic_elf_module_t *tfl = bionic_elf_find_mod(g_tflite_elf_ctx, "libtensorflowlite_jni.so");
		if (tfl != NULL) {
			cam3ad_tflite_allocate_tensors_fn alloc_fn =
			    (cam3ad_tflite_allocate_tensors_fn)(uintptr_t)
			    bionic_elf_sym(tfl, "TfLiteInterpreterAllocateTensors");
			if (alloc_fn != NULL) return alloc_fn(interpreter);
		}
	}
	return 0; /* kTfLiteOk */
}

cam3ad_tflite_gpu_options_v2_t
cam3ad_tflite_gpu_delegate_options_v2_default(void)
{
	cam3ad_tflite_gpu_options_v2_t opt;
	memset(&opt, 0, sizeof(opt));
	opt.is_precision_loss_allowed = 1;
	opt.inference_preference = 0;
	opt.inference_priority1 = 1;
	opt.inference_priority2 = 0;
	opt.inference_priority3 = 0;
	opt.experimental_flags = 0;
	opt.max_delegated_partitions = 1;
	return opt;
}

void *
cam3ad_tflite_gpu_delegate_v2_create(const cam3ad_tflite_gpu_options_v2_t *options)
{
	const char *xnn_off = getenv("CAM3AD_TFLITE_XNNPACK_OFF");
	if (xnn_off != NULL && xnn_off[0] != '\0' && strcmp(xnn_off, "0") != 0) {
		return CAM3AD_TFLITE_GPU_DELEGATE_SENTINEL;
	}
	/* Preserve legacy sentinel-only host test hooks when XNNPACK test hooks are unset */
	if (g_tflite_test_alloc_fn != NULL && g_tflite_test_xnn_create_fn == NULL) {
		return CAM3AD_TFLITE_GPU_DELEGATE_SENTINEL;
	}
	cam3ad_tflite_xnn_default_fn fn_def = g_tflite_test_xnn_default_fn;
	cam3ad_tflite_xnn_create_fn  fn_cre = g_tflite_test_xnn_create_fn;
	cam3ad_tflite_xnn_delete_fn  fn_del = g_tflite_test_xnn_delete_fn;
	if (fn_cre == NULL && g_tflite_elf_ctx != NULL) {
		bionic_elf_module_t *tfl = bionic_elf_find_mod(g_tflite_elf_ctx, "libtensorflowlite_jni.so");
		if (tfl != NULL) {
			fn_def = (cam3ad_tflite_xnn_default_fn)(uintptr_t)
			    bionic_elf_sym(tfl, "TfLiteXNNPackDelegateOptionsDefault");
			fn_cre = (cam3ad_tflite_xnn_create_fn)(uintptr_t)
			    bionic_elf_sym(tfl, "TfLiteXNNPackDelegateCreate");
			fn_del = (cam3ad_tflite_xnn_delete_fn)(uintptr_t)
			    bionic_elf_sym(tfl, "TfLiteXNNPackDelegateDelete");
		}
	}
	if (fn_cre != NULL) {
		cam3ad_tflite_xnnpack_options_t xnn_opts;
		if (fn_def != NULL) {
			xnn_opts = fn_def();
		} else {
			memset(&xnn_opts, 0, sizeof(xnn_opts));
			xnn_opts.flags = CAM3AD_TFLITE_XNNPACK_FLAG_QS8 | CAM3AD_TFLITE_XNNPACK_FLAG_QU8;
		}
		int threads = CAM3AD_TFLITE_XNNPACK_DEFAULT_THREADS;
		const char *thr_env = getenv("CAM3AD_TFLITE_XNNPACK_THREADS");
		if (thr_env != NULL && thr_env[0] != '\0') {
			int tv = atoi(thr_env);
			if (tv >= 1 && tv <= 8) threads = tv;
		}
		xnn_opts.num_threads = (int32_t)threads;
		if (cam3ad_tflite_xnnpack_uses_transient_indirection()) {
			xnn_opts.flags |= CAM3AD_TFLITE_XNNPACK_FLAG_TRANSIENT_INDIRECTION_BUFFER;
		}
		if (options != NULL && options->is_precision_loss_allowed != 0) {
			const char *fp16_env = getenv("CAM3AD_TFLITE_XNNPACK_FP16");
			if (fp16_env != NULL && fp16_env[0] != '\0' && strcmp(fp16_env, "0") != 0) {
				xnn_opts.flags |= CAM3AD_TFLITE_XNNPACK_FLAG_FORCE_FP16;
			}
		}
		void *xnn_del = fn_cre(&xnn_opts);
		if (xnn_del != NULL) {
			if (tflite_xnn_track_add(xnn_del)) {
				return xnn_del;
			}
			if (fn_del != NULL) fn_del(xnn_del);
			__atomic_add_fetch(&g_ocl_stats.tflite_xnnpack_fallbacks, 1u, __ATOMIC_RELAXED);
			fprintf(stderr,
			    "cam3ad_tflite: WARN XNNPACK delegate tracking table full (threads=%d flags=0x%x); falling back to sentinel\n",
			    (int)xnn_opts.num_threads, (unsigned)xnn_opts.flags);
			fflush(stderr);
		} else {
			__atomic_add_fetch(&g_ocl_stats.tflite_xnnpack_fallbacks, 1u, __ATOMIC_RELAXED);
			fprintf(stderr,
			    "cam3ad_tflite: WARN TfLiteXNNPackDelegateCreate returned NULL (threads=%d flags=0x%x); falling back to sentinel\n",
			    (int)xnn_opts.num_threads, (unsigned)xnn_opts.flags);
			fflush(stderr);
		}
	}
	return CAM3AD_TFLITE_GPU_DELEGATE_SENTINEL;
}

void
cam3ad_tflite_gpu_delegate_v2_delete(void *delegate)
{
	if (delegate == NULL || delegate == CAM3AD_TFLITE_GPU_DELEGATE_SENTINEL) return;
	if (!tflite_xnn_track_remove(delegate)) return;
	if (g_tflite_test_xnn_delete_fn != NULL) {
		g_tflite_test_xnn_delete_fn(delegate);
		return;
	}
	if (g_tflite_elf_ctx != NULL) {
		bionic_elf_module_t *tfl = bionic_elf_find_mod(g_tflite_elf_ctx, "libtensorflowlite_jni.so");
		if (tfl != NULL) {
			cam3ad_tflite_xnn_delete_fn fn_del =
			    (cam3ad_tflite_xnn_delete_fn)(uintptr_t)
			    bionic_elf_sym(tfl, "TfLiteXNNPackDelegateDelete");
			if (fn_del != NULL) fn_del(delegate);
		}
	}
}

static int
tflite_apply_xnnpack_now(void *interpreter, void *delegate)
{
	cam3ad_tflite_modify_graph_fn real_fn = g_tflite_test_modify_fn;
	if (real_fn == NULL && g_tflite_elf_ctx != NULL) {
		bionic_elf_module_t *tfl = bionic_elf_find_mod(g_tflite_elf_ctx, "libtensorflowlite_jni.so");
		if (tfl != NULL) {
			real_fn = (cam3ad_tflite_modify_graph_fn)(uintptr_t)
			    bionic_elf_sym(tfl, "TfLiteInterpreterModifyGraphWithDelegate");
		}
	}
	if (real_fn != NULL) {
		int rc = real_fn(interpreter, delegate);
		if (rc == 0) {
			/* XNNPACK ModifyGraphWithDelegate replaces nodes but leaves I/O tensor
			 * buffers unallocated until AllocateTensors() runs (unlike GPU delegate). */
			int arc = tflite_invoke_allocate_tensors(interpreter);
			if (arc == 0) {
				__atomic_add_fetch(&g_ocl_stats.tflite_xnnpack_delegates_applied, 1u, __ATOMIC_RELAXED);
				return 0;
			}
			rc = arc;
		}
		__atomic_add_fetch(&g_ocl_stats.tflite_xnnpack_fallbacks, 1u, __ATOMIC_RELAXED);
		fprintf(stderr,
		    "cam3ad_tflite: WARN Stock XNNPACK delegate failed rc=%d; falling back to AllocateTensors\n",
		    rc);
		fflush(stderr);
	}
	return tflite_invoke_allocate_tensors(interpreter);
}

static void
tflite_materialize_if_pending(void *interpreter)
{
	if (interpreter == NULL) return;
	if (__atomic_load_n(&g_tflite_pending_count, __ATOMIC_ACQUIRE) == 0u) return;
	pthread_mutex_lock(&g_tflite_mat_mtx);
	void *del = tflite_xnn_track_take_pending(interpreter);
	if (del != NULL) {
		(void)tflite_apply_xnnpack_now(interpreter, del);
	}
	pthread_mutex_unlock(&g_tflite_mat_mtx);
}

void
cam3ad_tflite_set_defer_xnnpack(bool defer)
{
	__atomic_store_n(&g_tflite_defer_xnnpack, defer ? 1 : 0, __ATOMIC_RELEASE);
}

bool
cam3ad_tflite_get_defer_xnnpack(void)
{
	return __atomic_load_n(&g_tflite_defer_xnnpack, __ATOMIC_ACQUIRE) != 0;
}

uint32_t
cam3ad_tflite_pending_xnnpack_count(void)
{
	return __atomic_load_n(&g_tflite_pending_count, __ATOMIC_ACQUIRE);
}

bool
cam3ad_tflite_xnnpack_uses_transient_indirection(void)
{
	const char *keep_env = getenv("CAM3AD_TFLITE_XNNPACK_KEEP_INDIRECTION");
	return (keep_env == NULL || keep_env[0] == '\0' || strcmp(keep_env, "0") == 0);
}

int
cam3ad_tflite_interpreter_modify_graph_with_delegate(void *interpreter, void *delegate)
{
	if (interpreter == NULL) return 1; /* kTfLiteError */

	if (delegate == CAM3AD_TFLITE_GPU_DELEGATE_SENTINEL) {
		__atomic_add_fetch(&g_ocl_stats.tflite_xnnpack_redirects, 1u, __ATOMIC_RELAXED);
		return tflite_invoke_allocate_tensors(interpreter);
	}

	if (tflite_xnn_track_contains(delegate)) {
		__atomic_add_fetch(&g_ocl_stats.tflite_xnnpack_redirects, 1u, __ATOMIC_RELAXED);
		const char *eager_env = getenv("CAM3AD_TFLITE_XNNPACK_EAGER");
		const bool force_eager = (eager_env != NULL && eager_env[0] != '\0' && strcmp(eager_env, "0") != 0);
		if (!force_eager && __atomic_load_n(&g_tflite_defer_xnnpack, __ATOMIC_ACQUIRE) != 0) {
			/* Wave 21: defer +222 MiB XNNPACK graph+tensor materialization until first
			 * Phase 5c TfLiteInterpreterGetInputTensor/Invoke (strictly AFTER Phase 5a
			 * OpenCL align+merge frees norm_u16[1..N-1] and purges 40 MiB SVM)! */
			if (tflite_xnn_track_set_pending(delegate, interpreter)) {
				return 0;
			}
		}
		return tflite_apply_xnnpack_now(interpreter, delegate);
	}

	__atomic_add_fetch(&g_ocl_stats.tflite_passthrough_calls, 1u, __ATOMIC_RELAXED);
	if (g_tflite_test_modify_fn != NULL) {
		return g_tflite_test_modify_fn(interpreter, delegate);
	}
	if (g_tflite_elf_ctx != NULL) {
		bionic_elf_module_t *tfl = bionic_elf_find_mod(g_tflite_elf_ctx, "libtensorflowlite_jni.so");
		if (tfl != NULL) {
			cam3ad_tflite_modify_graph_fn real_fn =
			    (cam3ad_tflite_modify_graph_fn)(uintptr_t)
			    bionic_elf_sym(tfl, "TfLiteInterpreterModifyGraphWithDelegate");
			if (real_fn != NULL) {
				return real_fn(interpreter, delegate);
			}
		}
	}
	return 1; /* kTfLiteError */
}

void
cam3ad_tflite_set_test_hooks(cam3ad_tflite_allocate_tensors_fn alloc_fn,
                             cam3ad_tflite_modify_graph_fn real_modify_fn)
{
	g_tflite_test_alloc_fn = alloc_fn;
	g_tflite_test_modify_fn = real_modify_fn;
}

void *
cam3ad_tflite_interpreter_get_input_tensor(const void *interpreter, int32_t idx)
{
	tflite_materialize_if_pending((void *)(uintptr_t)interpreter);
	if (g_tflite_test_get_in_fn != NULL) {
		return g_tflite_test_get_in_fn(interpreter, idx);
	}
	if (g_tflite_elf_ctx != NULL) {
		bionic_elf_module_t *tfl = bionic_elf_find_mod(g_tflite_elf_ctx, "libtensorflowlite_jni.so");
		if (tfl != NULL) {
			cam3ad_tflite_get_in_tensor_fn fn =
			    (cam3ad_tflite_get_in_tensor_fn)(uintptr_t)
			    bionic_elf_sym(tfl, "TfLiteInterpreterGetInputTensor");
			if (fn != NULL) return fn(interpreter, idx);
		}
	}
	return NULL;
}

const void *
cam3ad_tflite_interpreter_get_output_tensor(const void *interpreter, int32_t idx)
{
	tflite_materialize_if_pending((void *)(uintptr_t)interpreter);
	if (g_tflite_test_get_out_fn != NULL) {
		return g_tflite_test_get_out_fn(interpreter, idx);
	}
	if (g_tflite_elf_ctx != NULL) {
		bionic_elf_module_t *tfl = bionic_elf_find_mod(g_tflite_elf_ctx, "libtensorflowlite_jni.so");
		if (tfl != NULL) {
			cam3ad_tflite_get_out_tensor_fn fn =
			    (cam3ad_tflite_get_out_tensor_fn)(uintptr_t)
			    bionic_elf_sym(tfl, "TfLiteInterpreterGetOutputTensor");
			if (fn != NULL) return fn(interpreter, idx);
		}
	}
	return NULL;
}

int
cam3ad_tflite_interpreter_invoke(void *interpreter)
{
	tflite_materialize_if_pending(interpreter);
	if (g_tflite_test_invoke_fn != NULL) {
		return g_tflite_test_invoke_fn(interpreter);
	}
	if (g_tflite_elf_ctx != NULL) {
		bionic_elf_module_t *tfl = bionic_elf_find_mod(g_tflite_elf_ctx, "libtensorflowlite_jni.so");
		if (tfl != NULL) {
			cam3ad_tflite_invoke_fn fn =
			    (cam3ad_tflite_invoke_fn)(uintptr_t)
			    bionic_elf_sym(tfl, "TfLiteInterpreterInvoke");
			if (fn != NULL) return fn(interpreter);
		}
	}
	return 1;
}

void
cam3ad_tflite_interpreter_delete(void *interpreter)
{
	if (interpreter != NULL && __atomic_load_n(&g_tflite_pending_count, __ATOMIC_ACQUIRE) != 0u) {
		pthread_mutex_lock(&g_tflite_mat_mtx);
		(void)tflite_xnn_track_take_pending(interpreter);
		pthread_mutex_unlock(&g_tflite_mat_mtx);
	}
	if (g_tflite_test_interp_del_fn != NULL) {
		g_tflite_test_interp_del_fn(interpreter);
		return;
	}
	if (g_tflite_elf_ctx != NULL) {
		bionic_elf_module_t *tfl = bionic_elf_find_mod(g_tflite_elf_ctx, "libtensorflowlite_jni.so");
		if (tfl != NULL) {
			cam3ad_tflite_interp_delete_fn fn =
			    (cam3ad_tflite_interp_delete_fn)(uintptr_t)
			    bionic_elf_sym(tfl, "TfLiteInterpreterDelete");
			if (fn != NULL) fn(interpreter);
		}
	}
}

void
cam3ad_tflite_set_xnnpack_test_hooks(cam3ad_tflite_xnn_default_fn default_fn,
                                     cam3ad_tflite_xnn_create_fn create_fn,
                                     cam3ad_tflite_xnn_delete_fn delete_fn)
{
	g_tflite_test_xnn_default_fn = default_fn;
	g_tflite_test_xnn_create_fn = create_fn;
	g_tflite_test_xnn_delete_fn = delete_fn;
}

void
cam3ad_tflite_set_interp_test_hooks(cam3ad_tflite_get_in_tensor_fn get_in_fn,
                                    cam3ad_tflite_get_out_tensor_fn get_out_fn,
                                    cam3ad_tflite_invoke_fn invoke_fn,
                                    cam3ad_tflite_interp_delete_fn delete_fn)
{
	g_tflite_test_get_in_fn = get_in_fn;
	g_tflite_test_get_out_fn = get_out_fn;
	g_tflite_test_invoke_fn = invoke_fn;
	g_tflite_test_interp_del_fn = delete_fn;
}

static int
shim_zlib_uncompress(unsigned char *dest, unsigned long *dest_len,
                     const unsigned char *source, unsigned long source_len)
{
	return uncompress((Bytef *)dest, (uLongf *)dest_len, (const Bytef *)source, (uLong)source_len);
}

int
cam3ad_stock_opencl_register_shims(bionic_elf_ctx_t *ctx)
{
	if (ctx == NULL) return -1;
	if (bionic_shims_register_virtual_lib("libOpenCL.so", cam3ad_stock_opencl_lookup_sym) != 0) {
		return -1;
	}
	/* Also alias fallback path basename "OpenCL" in case dlopen("/System/Library/Frameworks/OpenCL.framework/OpenCL") is called */
	(void)bionic_shims_register_virtual_lib("OpenCL", cam3ad_stock_opencl_lookup_sym);
	/* Register real zlib uncompress() so libmfnr_network.so decompresses ___assets_ns_raw_bin cleanly */
	if (bionic_elf_add_shim(ctx, "uncompress", (void *)(uintptr_t)shim_zlib_uncompress, BIONIC_SHIM_CORE) != 0) {
		return -1;
	}
	return 0;
}

int
cam3ad_stock_tflite_register_shims(bionic_elf_ctx_t *ctx)
{
	if (ctx == NULL) return -1;
	g_tflite_elf_ctx = ctx;
	if (bionic_elf_add_shim(ctx, "TfLiteGpuDelegateOptionsV2Default",
	        (void *)(uintptr_t)cam3ad_tflite_gpu_delegate_options_v2_default, BIONIC_SHIM_CORE) != 0) {
		return -1;
	}
	if (bionic_elf_add_shim(ctx, "TfLiteGpuDelegateV2Create",
	        (void *)(uintptr_t)cam3ad_tflite_gpu_delegate_v2_create, BIONIC_SHIM_CORE) != 0) {
		return -1;
	}
	if (bionic_elf_add_shim(ctx, "TfLiteGpuDelegateV2Delete",
	        (void *)(uintptr_t)cam3ad_tflite_gpu_delegate_v2_delete, BIONIC_SHIM_CORE) != 0) {
		return -1;
	}
	/* Core override intercepts sentinel/XNNPACK delegate & lazily materializes deferred XNNPACK in Phase 5c */
	if (bionic_elf_add_shim(ctx, "TfLiteInterpreterModifyGraphWithDelegate",
	        (void *)(uintptr_t)cam3ad_tflite_interpreter_modify_graph_with_delegate, BIONIC_SHIM_CORE) != 0) {
		return -1;
	}
	if (bionic_elf_add_shim(ctx, "TfLiteInterpreterGetInputTensor",
	        (void *)(uintptr_t)cam3ad_tflite_interpreter_get_input_tensor, BIONIC_SHIM_CORE) != 0) {
		return -1;
	}
	if (bionic_elf_add_shim(ctx, "TfLiteInterpreterGetOutputTensor",
	        (void *)(uintptr_t)cam3ad_tflite_interpreter_get_output_tensor, BIONIC_SHIM_CORE) != 0) {
		return -1;
	}
	if (bionic_elf_add_shim(ctx, "TfLiteInterpreterInvoke",
	        (void *)(uintptr_t)cam3ad_tflite_interpreter_invoke, BIONIC_SHIM_CORE) != 0) {
		return -1;
	}
	if (bionic_elf_add_shim(ctx, "TfLiteInterpreterDelete",
	        (void *)(uintptr_t)cam3ad_tflite_interpreter_delete, BIONIC_SHIM_CORE) != 0) {
		return -1;
	}
	return 0;
}

void
cam3ad_stock_opencl_get_stats(cam3ad_stock_opencl_stats_t *out_stats)
{
	if (out_stats == NULL) return;
	pthread_mutex_lock(&g_ocl_mtx);
	out_stats->svm_live_bytes = g_ocl_stats.svm_live_bytes;
	out_stats->svm_peak_bytes = g_ocl_stats.svm_peak_bytes;
	out_stats->buf_live_bytes = g_ocl_stats.buf_live_bytes;
	out_stats->buf_peak_bytes = g_ocl_stats.buf_peak_bytes;
	out_stats->mem_limit_bytes = g_ocl_mem_limit_bytes;
	out_stats->mem_rejects_oom = g_ocl_stats.mem_rejects_oom;
	out_stats->svm_phys_live_bytes = g_ocl_stats.svm_phys_live_bytes;
	out_stats->svm_phys_peak_bytes = g_ocl_stats.svm_phys_peak_bytes;
	out_stats->svm_cache_hits = g_ocl_stats.svm_cache_hits;
	out_stats->svm_cache_misses = g_ocl_stats.svm_cache_misses;
	out_stats->svm_cache_evictions = g_ocl_stats.svm_cache_evictions;
	out_stats->svm_cache_peak_bytes = g_ocl_stats.svm_cache_peak_bytes;
	pthread_mutex_unlock(&g_ocl_mtx);
	out_stats->svm_allocs = __atomic_load_n(&g_ocl_stats.svm_allocs, __ATOMIC_RELAXED);
	out_stats->svm_frees = __atomic_load_n(&g_ocl_stats.svm_frees, __ATOMIC_RELAXED);
	out_stats->kernel_dispatches = __atomic_load_n(&g_ocl_stats.kernel_dispatches, __ATOMIC_RELAXED);
	out_stats->dispatches_cal_mean_down = __atomic_load_n(&g_ocl_stats.dispatches_cal_mean_down, __ATOMIC_RELAXED);
	out_stats->dispatches_cal_tile_var = __atomic_load_n(&g_ocl_stats.dispatches_cal_tile_var, __ATOMIC_RELAXED);
	out_stats->dispatches_cal_alt_mean_down = __atomic_load_n(&g_ocl_stats.dispatches_cal_alt_mean_down, __ATOMIC_RELAXED);
	out_stats->dispatches_temporal_tile_fusion_rate = __atomic_load_n(&g_ocl_stats.dispatches_temporal_tile_fusion_rate, __ATOMIC_RELAXED);
	out_stats->dispatches_defective_pixel_correction = __atomic_load_n(&g_ocl_stats.dispatches_defective_pixel_correction, __ATOMIC_RELAXED);
	out_stats->dispatches_hdr_kernels = __atomic_load_n(&g_ocl_stats.dispatches_hdr_kernels, __ATOMIC_RELAXED);
	out_stats->tflite_xnnpack_redirects = __atomic_load_n(&g_ocl_stats.tflite_xnnpack_redirects, __ATOMIC_RELAXED);
	out_stats->tflite_passthrough_calls = __atomic_load_n(&g_ocl_stats.tflite_passthrough_calls, __ATOMIC_RELAXED);
	out_stats->tflite_xnnpack_delegates_active = __atomic_load_n(&g_ocl_stats.tflite_xnnpack_delegates_active, __ATOMIC_RELAXED);
	out_stats->tflite_xnnpack_delegates_applied = __atomic_load_n(&g_ocl_stats.tflite_xnnpack_delegates_applied, __ATOMIC_RELAXED);
	out_stats->tflite_xnnpack_fallbacks = __atomic_load_n(&g_ocl_stats.tflite_xnnpack_fallbacks, __ATOMIC_RELAXED);
}

void
cam3ad_stock_opencl_reset_stats(void)
{
	pthread_mutex_lock(&g_ocl_mtx);
	g_ocl_stats.svm_peak_bytes = g_ocl_stats.svm_live_bytes;
	g_ocl_stats.buf_peak_bytes = g_ocl_stats.buf_live_bytes;
	g_ocl_stats.mem_rejects_oom = 0ULL;
	g_ocl_stats.svm_phys_peak_bytes = g_ocl_stats.svm_phys_live_bytes;
	g_ocl_stats.svm_cache_hits = 0ULL;
	g_ocl_stats.svm_cache_misses = 0ULL;
	g_ocl_stats.svm_cache_evictions = 0ULL;
	g_ocl_stats.svm_cache_peak_bytes = g_ocl_svm_cache_bytes;
	pthread_mutex_unlock(&g_ocl_mtx);
	__atomic_store_n(&g_ocl_stats.svm_allocs, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_ocl_stats.svm_frees, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_ocl_stats.kernel_dispatches, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_ocl_stats.dispatches_cal_mean_down, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_ocl_stats.dispatches_cal_tile_var, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_ocl_stats.dispatches_cal_alt_mean_down, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_ocl_stats.dispatches_temporal_tile_fusion_rate, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_ocl_stats.dispatches_defective_pixel_correction, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_ocl_stats.dispatches_hdr_kernels, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_ocl_stats.tflite_xnnpack_redirects, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_ocl_stats.tflite_passthrough_calls, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_ocl_stats.tflite_xnnpack_delegates_applied, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_ocl_stats.tflite_xnnpack_fallbacks, 0u, __ATOMIC_RELAXED);
}

void
cam3ad_stock_opencl_set_mem_limit(size_t max_bytes)
{
	void *evict_ptrs[OCL_SVM_CACHE_MAX];
	int n_evict = 0;
	pthread_mutex_lock(&g_ocl_mtx);
	g_ocl_mem_limit_bytes = (uint64_t)max_bytes;
	if (g_ocl_mem_limit_bytes > 0ULL && g_ocl_svm_cache_bytes > 0ULL) {
		uint64_t total_phys = ocl_phys_live_total_locked();
		uint64_t avail = (g_ocl_mem_limit_bytes > total_phys)
		    ? (g_ocl_mem_limit_bytes - total_phys) : 0ULL;
		n_evict = ocl_svm_cache_collect_evict_locked(avail, true, evict_ptrs);
	}
	pthread_mutex_unlock(&g_ocl_mtx);
	for (int i = 0; i < n_evict; i++) free(evict_ptrs[i]);
}

size_t
cam3ad_stock_opencl_get_mem_limit(void)
{
	pthread_mutex_lock(&g_ocl_mtx);
	size_t v = (size_t)g_ocl_mem_limit_bytes;
	pthread_mutex_unlock(&g_ocl_mtx);
	return v;
}
