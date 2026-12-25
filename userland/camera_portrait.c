// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * camera_portrait.c - Real person/foreground segmentation, Fast Guided Filter edge-aware
 * matte refinement, and foreground-excluded multi-radius optical circular-disk bokeh.
 */

#define _POSIX_C_SOURCE 200809L

#include "camera_portrait.h"

#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__aarch64__) && !defined(CAM_PORTRAIT_FORCE_SCALAR)
#include <arm_neon.h>
#define CAM_PORTRAIT_NEON 1
#else
#define CAM_PORTRAIT_NEON 0
#endif

#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#include <CoreVideo/CoreVideo.h>
#include <dlfcn.h>
#include <objc/message.h>
#include <objc/runtime.h>
extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void *pool);
#endif

#define PORTRAIT_SEG_OFF_SENTINEL "/private/var/tmp/redwood_portrait_seg_off"
#define PORTRAIT_MAX_THREADS      4u

static pthread_mutex_t g_portrait_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_portrait_still_lock = PTHREAD_MUTEX_INITIALIZER;
static struct camera_portrait_stats g_stats;
static _Atomic uint32_t g_portrait_threads_override = 0u; /* 0 = auto (4), 1..4 = explicit */

/* Wave 15/17: Lock-free atomic scratch memory & Jetsam burst peak budget (TSan-clean). */
static _Atomic uint64_t g_mem_live_bytes     = 0u;
static _Atomic uint64_t g_mem_peak_bytes     = 0u;
static _Atomic uint64_t g_mem_budget_bytes   = CAM_PORTRAIT_DEFAULT_MEM_BUDGET_BYTES;
static _Atomic uint64_t g_mem_alloc_calls    = 0u;
static _Atomic uint64_t g_mem_free_calls     = 0u;
static _Atomic uint32_t g_mem_active_renders = 0u;
static _Atomic uint32_t g_mem_oom_fallbacks  = 0u;
static _Atomic uint32_t g_portrait_active_sensor = 0xFFFFFFFFu;
static _Atomic uint32_t g_portrait_sensor_switches = 0u;

void
camera_portrait_set_mem_budget(uint64_t max_bytes)
{
	uint64_t eff = (max_bytes > 0ULL) ? max_bytes : CAM_PORTRAIT_DEFAULT_MEM_BUDGET_BYTES;
	atomic_store_explicit(&g_mem_budget_bytes, eff, memory_order_relaxed);
}

uint64_t
camera_portrait_get_mem_budget(void)
{
	return atomic_load_explicit(&g_mem_budget_bytes, memory_order_relaxed);
}

static void *
portrait_alloc_bytes(size_t bytes)
{
	if (bytes == 0u) {
		return NULL;
	}
	uint64_t req = (uint64_t)bytes;
	uint64_t budget = atomic_load_explicit(&g_mem_budget_bytes, memory_order_relaxed);
	uint64_t prev = atomic_load_explicit(&g_mem_live_bytes, memory_order_relaxed);
	uint64_t cur = 0ULL;
	for (;;) {
		if (prev > UINT64_MAX - req || (budget > 0ULL && prev + req > budget)) {
			atomic_fetch_add_explicit(&g_mem_oom_fallbacks, 1u, memory_order_relaxed);
			return NULL;
		}
		cur = prev + req;
		if (atomic_compare_exchange_weak_explicit(&g_mem_live_bytes, &prev, cur,
		        memory_order_relaxed, memory_order_relaxed)) {
			break;
		}
	}
	void *p = malloc(bytes);
	if (p == NULL) {
		uint64_t rb = atomic_load_explicit(&g_mem_live_bytes, memory_order_relaxed);
		while (rb > 0ULL) {
			uint64_t nxt = (rb >= req) ? (rb - req) : 0ULL;
			if (atomic_compare_exchange_weak_explicit(&g_mem_live_bytes, &rb, nxt,
			        memory_order_relaxed, memory_order_relaxed)) {
				break;
			}
		}
		atomic_fetch_add_explicit(&g_mem_oom_fallbacks, 1u, memory_order_relaxed);
		return NULL;
	}
	atomic_fetch_add_explicit(&g_mem_alloc_calls, 1u, memory_order_relaxed);
	uint64_t prev_peak = atomic_load_explicit(&g_mem_peak_bytes, memory_order_relaxed);
	while (cur > prev_peak &&
	    !atomic_compare_exchange_weak_explicit(&g_mem_peak_bytes, &prev_peak, cur,
	        memory_order_relaxed, memory_order_relaxed)) {
	}
	return p;
}

static void
portrait_free_bytes(void *ptr, size_t bytes)
{
	if (ptr == NULL) {
		return;
	}
	free(ptr);
	atomic_fetch_add_explicit(&g_mem_free_calls, 1u, memory_order_relaxed);
	uint64_t prev = atomic_load_explicit(&g_mem_live_bytes, memory_order_relaxed);
	while (prev > 0u) {
		uint64_t next = (prev >= (uint64_t)bytes) ? (prev - (uint64_t)bytes) : 0u;
		if (atomic_compare_exchange_weak_explicit(&g_mem_live_bytes, &prev, next,
		    memory_order_relaxed, memory_order_relaxed)) {
			break;
		}
	}
}

void
camera_portrait_set_threads(uint32_t max_threads)
{
	if (max_threads > PORTRAIT_MAX_THREADS) {
		max_threads = PORTRAIT_MAX_THREADS;
	}
	atomic_store_explicit(&g_portrait_threads_override, max_threads, memory_order_relaxed);
}

uint32_t
camera_portrait_get_threads(void)
{
	uint32_t ov = atomic_load_explicit(&g_portrait_threads_override, memory_order_relaxed);
	if (ov >= 1u && ov <= PORTRAIT_MAX_THREADS) {
		return ov;
	}
	return PORTRAIT_MAX_THREADS;
}

typedef void (*portrait_slice_fn)(void *ctx, uint32_t tid, uint32_t start, uint32_t end);

struct portrait_job {
	portrait_slice_fn fn;
	void             *ctx;
	uint32_t          tid;
	uint32_t          start;
	uint32_t          end;
};

static void *
portrait_worker_trampoline(void *arg)
{
	struct portrait_job *j = (struct portrait_job *)arg;
	j->fn(j->ctx, j->tid, j->start, j->end);
	return NULL;
}

/*
 * Bounded join-before-return parallel dispatch (at most 4 threads, zero persistent background
 * threads, zero LSan leaks, bit-exact disjoint slices with inline fallback on pthread_create error).
 */
static void
portrait_parallel_run(uint32_t total_work, uint32_t min_per_thread,
    portrait_slice_fn fn, void *ctx)
{
	if (total_work == 0u || fn == NULL) {
		return;
	}
	uint32_t nt = camera_portrait_get_threads();
	if (min_per_thread < 1u) min_per_thread = 1u;
	uint32_t max_useful = total_work / min_per_thread;
	if (nt > max_useful) nt = max_useful;
	if (nt <= 1u) {
		fn(ctx, 0u, 0u, total_work);
		return;
	}
	if (nt > PORTRAIT_MAX_THREADS) {
		nt = PORTRAIT_MAX_THREADS;
	}

	struct portrait_job jobs[PORTRAIT_MAX_THREADS];
	pthread_t tids[PORTRAIT_MAX_THREADS];
	bool spawned[PORTRAIT_MAX_THREADS];
	uint32_t base = total_work / nt;
	uint32_t rem  = total_work % nt;
	uint32_t cur  = 0u;

	for (uint32_t t = 0u; t < nt; t++) {
		uint32_t len = base + (t < rem ? 1u : 0u);
		jobs[t].fn    = fn;
		jobs[t].ctx   = ctx;
		jobs[t].tid   = t;
		jobs[t].start = cur;
		jobs[t].end   = cur + len;
		cur += len;
		spawned[t] = false;
	}

	for (uint32_t t = 1u; t < nt; t++) {
		if (jobs[t].end > jobs[t].start) {
			if (pthread_create(&tids[t], NULL, portrait_worker_trampoline, &jobs[t]) == 0) {
				spawned[t] = true;
			}
		}
	}

	/* Run slice 0 on calling thread */
	if (jobs[0].end > jobs[0].start) {
		fn(ctx, 0u, jobs[0].start, jobs[0].end);
	}

	/* Join all spawned workers before touching any fallback slices */
	for (uint32_t t = 1u; t < nt; t++) {
		if (spawned[t]) {
			(void)pthread_join(tids[t], NULL);
		}
	}

	/* Inline fallback for any worker that failed to spawn */
	for (uint32_t t = 1u; t < nt; t++) {
		if (!spawned[t] && jobs[t].end > jobs[t].start) {
			fn(ctx, t, jobs[t].start, jobs[t].end);
		}
	}
}

static inline uint64_t
portrait_now_us(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		return 0ULL;
	}
	return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

static inline float
clampf_p(float v, float lo, float hi)
{
	if (!(v >= lo)) return lo;
	if (v > hi) return hi;
	return v;
}

static inline uint8_t
clamp_u8_p(int v)
{
	if (v < 0) return 0u;
	if (v > 255) return 255u;
	return (uint8_t)v;
}

static inline float
smoothstep_p(float edge0, float edge1, float x)
{
	if (edge1 <= edge0) {
		return (x >= edge1) ? 1.0f : 0.0f;
	}
	float t = clampf_p((x - edge0) / (edge1 - edge0), 0.0f, 1.0f);
	return t * t * (3.0f - 2.0f * t);
}

bool
camera_portrait_seg_enabled(void)
{
	const char *env = getenv("REDWOOD_PORTRAIT_SEG");
	if (env != NULL) {
		if (env[0] == '0' && env[1] == '\0') {
			return false;
		}
		if (strcmp(env, "off") == 0 || strcmp(env, "OFF") == 0 || strcmp(env, "false") == 0) {
			return false;
		}
	}
	if (access(PORTRAIT_SEG_OFF_SENTINEL, F_OK) == 0) {
		return false;
	}
	return true;
}

void
camera_portrait_get_stats(struct camera_portrait_stats *out)
{
	if (out == NULL) {
		return;
	}
	pthread_mutex_lock(&g_portrait_lock);
	*out = g_stats;
	pthread_mutex_unlock(&g_portrait_lock);
}

void
camera_portrait_reset_stats(void)
{
	pthread_mutex_lock(&g_portrait_lock);
	memset(&g_stats, 0, sizeof(g_stats));
	pthread_mutex_unlock(&g_portrait_lock);
}

void
camera_portrait_get_mem_stats(struct camera_portrait_mem_stats *out)
{
	if (out == NULL) {
		return;
	}
	out->live_bytes     = atomic_load_explicit(&g_mem_live_bytes, memory_order_relaxed);
	out->peak_bytes     = atomic_load_explicit(&g_mem_peak_bytes, memory_order_relaxed);
	out->alloc_calls    = atomic_load_explicit(&g_mem_alloc_calls, memory_order_relaxed);
	out->free_calls     = atomic_load_explicit(&g_mem_free_calls, memory_order_relaxed);
	out->active_renders = atomic_load_explicit(&g_mem_active_renders, memory_order_relaxed);
	out->oom_fallbacks  = atomic_load_explicit(&g_mem_oom_fallbacks, memory_order_relaxed);
}

void
camera_portrait_reset_mem_stats(void)
{
	uint64_t live = atomic_load_explicit(&g_mem_live_bytes, memory_order_relaxed);
	atomic_store_explicit(&g_mem_peak_bytes, live, memory_order_relaxed);
	atomic_store_explicit(&g_mem_alloc_calls, 0u, memory_order_relaxed);
	atomic_store_explicit(&g_mem_free_calls, 0u, memory_order_relaxed);
	atomic_store_explicit(&g_mem_oom_fallbacks, 0u, memory_order_relaxed);
}

/* ---- Bilinear Grid Helpers ------------------------------------------------------------------------ */

struct ds_nv12_ctx {
	const uint8_t *y;
	size_t         y_stride;
	const uint8_t *uv;
	size_t         uv_stride;
	uint32_t       width;
	uint32_t       height;
	uint8_t       *out_y;
	uint8_t       *out_u;
	uint8_t       *out_v;
	uint32_t       dw;
	uint32_t       dh;
};

static void
downsample_nv12_worker(void *vctx, uint32_t tid, uint32_t r_start, uint32_t r_end)
{
	(void)tid;
	const struct ds_nv12_ctx *p = (const struct ds_nv12_ctx *)vctx;
	const uint32_t width = p->width, height = p->height;
	const uint32_t dw = p->dw, dh = p->dh;
	const uint32_t uv_h = height / 2u;
	const uint32_t uv_w = width / 2u;

	for (uint32_t r = r_start; r < r_end; r++) {
		uint32_t sy0 = (uint32_t)(((uint64_t)r * height) / dh);
		uint32_t sy1 = (uint32_t)(((uint64_t)(r + 1u) * height) / dh);
		if (sy1 <= sy0) sy1 = (sy0 + 1u < height) ? (sy0 + 1u) : height;
		if (sy1 > height) sy1 = height;
		uint32_t sy_step = (sy1 - sy0 > 4u) ? ((sy1 - sy0) / 4u) : 1u;

		for (uint32_t c = 0u; c < dw; c++) {
			uint32_t sx0 = (uint32_t)(((uint64_t)c * width) / dw);
			uint32_t sx1 = (uint32_t)(((uint64_t)(c + 1u) * width) / dw);
			if (sx1 <= sx0) sx1 = (sx0 + 1u < width) ? (sx0 + 1u) : width;
			if (sx1 > width) sx1 = width;
			uint32_t sx_step = (sx1 - sx0 > 4u) ? ((sx1 - sx0) / 4u) : 1u;

			uint32_t sum_y = 0u, sum_u = 0u, sum_v = 0u, cnt = 0u;
			for (uint32_t sy = sy0; sy < sy1; sy += sy_step) {
				const uint8_t *yr = p->y + (size_t)sy * p->y_stride;
				uint32_t uvr = sy >> 1;
				if (uvr >= uv_h) uvr = uv_h - 1u;
				const uint8_t *cr = (p->uv != NULL) ? (p->uv + (size_t)uvr * p->uv_stride) : NULL;
				for (uint32_t sx = sx0; sx < sx1; sx += sx_step) {
					sum_y += yr[sx];
					if (cr != NULL) {
						uint32_t uvc = sx >> 1;
						if (uvc >= uv_w) uvc = uv_w - 1u;
						sum_u += cr[uvc * 2u + 0u];
						sum_v += cr[uvc * 2u + 1u];
					}
					cnt++;
				}
			}
			size_t idx = (size_t)r * dw + c;
			if (cnt > 0u) {
				p->out_y[idx] = (uint8_t)((sum_y + (cnt >> 1)) / cnt);
				if (p->out_u != NULL) p->out_u[idx] = (uint8_t)((sum_u + (cnt >> 1)) / cnt);
				if (p->out_v != NULL) p->out_v[idx] = (uint8_t)((sum_v + (cnt >> 1)) / cnt);
			} else {
				p->out_y[idx] = 0u;
				if (p->out_u != NULL) p->out_u[idx] = 128u;
				if (p->out_v != NULL) p->out_v[idx] = 128u;
			}
		}
	}
}

static void
downsample_nv12_planes(const uint8_t *y, size_t y_stride, const uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, uint8_t *out_y, uint8_t *out_u, uint8_t *out_v,
    uint32_t dw, uint32_t dh)
{
	if (y == NULL || out_y == NULL || width < 2u || height < 2u ||
	    dw == 0u || dh == 0u || y_stride < (size_t)width ||
	    (uv != NULL && uv_stride < (size_t)width)) {
		return;
	}
	struct ds_nv12_ctx ctx = {
		y, y_stride, uv, uv_stride, width, height, out_y, out_u, out_v, dw, dh
	};
	if ((uint64_t)dw * dh >= 20000ULL && width >= 1024u) {
		portrait_parallel_run(dh, 32u, downsample_nv12_worker, &ctx);
	} else {
		downsample_nv12_worker(&ctx, 0u, 0u, dh);
	}
}

static void
upsample_mask_bilinear_f32(const uint8_t *src, uint32_t sw, uint32_t sh,
    float *dst, uint32_t dw, uint32_t dh)
{
	if (src == NULL || dst == NULL || sw == 0u || sh == 0u || dw == 0u || dh == 0u) {
		return;
	}
	const float inv255 = 1.0f / 255.0f;
	for (uint32_t r = 0u; r < dh; r++) {
		float fy = (((float)r + 0.5f) * (float)sh) / (float)dh - 0.5f;
		fy = clampf_p(fy, 0.0f, (float)(sh - 1u));
		uint32_t y0 = (uint32_t)fy;
		uint32_t y1 = (y0 + 1u < sh) ? (y0 + 1u) : (sh - 1u);
		float wy = fy - (float)y0;
		const uint8_t *r0 = src + (size_t)y0 * sw;
		const uint8_t *r1 = src + (size_t)y1 * sw;
		float *dr = dst + (size_t)r * dw;

		for (uint32_t c = 0u; c < dw; c++) {
			float fx = (((float)c + 0.5f) * (float)sw) / (float)dw - 0.5f;
			fx = clampf_p(fx, 0.0f, (float)(sw - 1u));
			uint32_t x0 = (uint32_t)fx;
			uint32_t x1 = (x0 + 1u < sw) ? (x0 + 1u) : (sw - 1u);
			float wx = fx - (float)x0;

			float top = (float)r0[x0] * (1.0f - wx) + (float)r0[x1] * wx;
			float bot = (float)r1[x0] * (1.0f - wx) + (float)r1[x1] * wx;
			dr[c] = (top * (1.0f - wy) + bot * wy) * inv255;
		}
	}
}

/* ---- Tier 1: iOS 23G90 Vision.framework CPU-Pinned Person Segmentation ---------------------------- */

#ifdef __APPLE__
struct vision_ctx {
	bool  probed;
	bool  available;
	bool  balanced_unsupported;
	uint32_t consec_errors;
	void *vision_handle;
	void *coreml_handle;
	Class cls_session;
	Class cls_req;
	Class cls_handler;
	Class cls_array;
	Class cls_dict;
	Class cls_ml_cpu;
	id    stage_main;
	id    session; /* owned private VNSession, never pollutes globalSession */
	/* Temporal preview cache to keep 30fps preview smooth without stalling CPU */
	uint8_t *prev_mask;
	uint32_t prev_w;
	uint32_t prev_h;
	uint32_t prev_frame_w;
	uint32_t prev_frame_h;
	uint64_t last_run_us;
};

static struct vision_ctx g_vision;

typedef id   (*pmsg_id_0_t)(id, SEL);
typedef id   (*pmsg_cls_0_t)(Class, SEL);
typedef id   (*pmsg_cls_id_t)(Class, SEL, id);
typedef void (*pmsg_void_0_t)(id, SEL);
typedef void (*pmsg_void_ul_t)(id, SEL, unsigned long);
typedef void (*pmsg_void_u32_t)(id, SEL, uint32_t);
typedef void (*pmsg_void_bool_t)(id, SEL, bool);
typedef void (*pmsg_void_id_id_t)(id, SEL, id, id);
typedef id   (*pmsg_id_err_t)(id, SEL, id *);
typedef id   (*pmsg_id_id_t)(id, SEL, id);
typedef unsigned long (*pmsg_ul_0_t)(id, SEL);
typedef id   (*pmsg_id_ul_t)(id, SEL, unsigned long);
typedef bool (*pmsg_bool_cls_t)(id, SEL, Class);
typedef id   (*pmsg_handler_init_t)(id, SEL, CVPixelBufferRef, id, id);
typedef bool (*pmsg_perform_t)(id, SEL, id, id *);
typedef CVPixelBufferRef (*pmsg_pb_0_t)(id, SEL);

static bool
vision_env_disabled(void)
{
	const char *env = getenv("REDWOOD_PORTRAIT_VISION");
	return (env != NULL && env[0] == '0' && env[1] == '\0');
}

static bool
vision_env_allow_gpu(void)
{
	const char *env = getenv("REDWOOD_PORTRAIT_VISION_GPU");
	return (env != NULL && env[0] == '1' && env[1] == '\0');
}

static void
vision_ensure_loaded_locked(void)
{
	if (g_vision.probed) {
		return;
	}
	g_vision.probed = true;
	g_vision.available = false;

	if (vision_env_disabled()) {
		return;
	}
	g_vision.vision_handle = dlopen("/System/Library/Frameworks/Vision.framework/Vision", RTLD_LAZY);
	if (g_vision.vision_handle == NULL) {
		return;
	}
	g_vision.coreml_handle = dlopen("/System/Library/Frameworks/CoreML.framework/CoreML", RTLD_LAZY);
	g_vision.cls_session = objc_getClass("VNSession");
	g_vision.cls_req = objc_getClass("VNGeneratePersonSegmentationRequest");
	g_vision.cls_handler = objc_getClass("VNImageRequestHandler");
	g_vision.cls_array = objc_getClass("NSArray");
	g_vision.cls_dict = objc_getClass("NSDictionary");
	g_vision.cls_ml_cpu = objc_getClass("MLCPUComputeDevice");

	id *stage_ptr = (id *)dlsym(g_vision.vision_handle, "VNComputeStageMain");
	if (stage_ptr != NULL) {
		g_vision.stage_main = *stage_ptr;
	}
	if (g_vision.cls_session != Nil && g_vision.cls_req != Nil &&
	    g_vision.cls_handler != Nil && g_vision.cls_array != Nil &&
	    g_vision.cls_dict != Nil) {
		g_vision.available = true;
	}
}

static void
vision_pin_request_cpu_locked(id req)
{
	if (vision_env_allow_gpu()) {
		return;
	}
	((pmsg_void_bool_t)objc_msgSend)(req, sel_registerName("setUsesCPUOnly:"), true);

	if (g_vision.stage_main == nil || g_vision.cls_ml_cpu == Nil) {
		return;
	}
	SEL sel_sup = sel_registerName("supportedComputeStageDevicesAndReturnError:");
	SEL sel_set = sel_registerName("setComputeDevice:forComputeStage:");
	if (!((bool (*)(id, SEL, SEL))objc_msgSend)(req, sel_registerName("respondsToSelector:"), sel_sup) ||
	    !((bool (*)(id, SEL, SEL))objc_msgSend)(req, sel_registerName("respondsToSelector:"), sel_set)) {
		return;
	}
	id err = nil;
	id stage_map = ((pmsg_id_err_t)objc_msgSend)(req, sel_sup, &err);
	if (stage_map == nil) {
		return;
	}
	id dev_list = ((pmsg_id_id_t)objc_msgSend)(stage_map, sel_registerName("objectForKey:"), g_vision.stage_main);
	if (dev_list == nil) {
		return;
	}
	unsigned long cnt = ((pmsg_ul_0_t)objc_msgSend)(dev_list, sel_registerName("count"));
	SEL sel_obj_at = sel_registerName("objectAtIndex:");
	SEL sel_is_kind = sel_registerName("isKindOfClass:");
	for (unsigned long i = 0ul; i < cnt; i++) {
		id dev = ((pmsg_id_ul_t)objc_msgSend)(dev_list, sel_obj_at, i);
		if (dev != nil && ((pmsg_bool_cls_t)objc_msgSend)(dev, sel_is_kind, g_vision.cls_ml_cpu)) {
			((pmsg_void_id_id_t)objc_msgSend)(req, sel_set, dev, g_vision.stage_main);
			return;
		}
	}
}

static bool
vision_run_one_quality_locked(CVPixelBufferRef in_pb, unsigned long quality_level,
    uint8_t **out_mask, uint32_t *out_w, uint32_t *out_h)
{
	if (g_vision.session == nil) {
		id s_alloc = ((pmsg_cls_0_t)objc_msgSend)(g_vision.cls_session, sel_registerName("alloc"));
		if (s_alloc == nil) {
			return false;
		}
		g_vision.session = ((pmsg_id_0_t)objc_msgSend)(s_alloc, sel_registerName("init"));
		if (g_vision.session == nil) {
			return false;
		}
	}

	id req_alloc = ((pmsg_cls_0_t)objc_msgSend)(g_vision.cls_req, sel_registerName("alloc"));
	id req = (req_alloc != nil) ? ((pmsg_id_0_t)objc_msgSend)(req_alloc, sel_registerName("init")) : nil;
	if (req == nil) {
		return false;
	}
	((pmsg_void_ul_t)objc_msgSend)(req, sel_registerName("setQualityLevel:"), quality_level);
	((pmsg_void_u32_t)objc_msgSend)(req, sel_registerName("setOutputPixelFormat:"),
	    (uint32_t)kCVPixelFormatType_OneComponent8);
	vision_pin_request_cpu_locked(req);

	id empty_opts = ((pmsg_cls_0_t)objc_msgSend)(g_vision.cls_dict, sel_registerName("dictionary"));
	id h_alloc = ((pmsg_cls_0_t)objc_msgSend)(g_vision.cls_handler, sel_registerName("alloc"));
	id handler = (h_alloc != nil)
	    ? ((pmsg_handler_init_t)objc_msgSend)(h_alloc,
	        sel_registerName("initWithCVPixelBuffer:options:session:"),
	        in_pb, empty_opts, g_vision.session)
	    : nil;
	if (handler == nil) {
		((pmsg_void_0_t)objc_msgSend)(req, sel_registerName("release"));
		return false;
	}

	id req_arr = ((pmsg_cls_id_t)objc_msgSend)(g_vision.cls_array, sel_registerName("arrayWithObject:"), req);
	id err = nil;
	bool ok = ((pmsg_perform_t)objc_msgSend)(handler, sel_registerName("performRequests:error:"), req_arr, &err);

	bool got_mask = false;
	if (ok) {
		id results = ((pmsg_id_0_t)objc_msgSend)(req, sel_registerName("results"));
		id obs = (results != nil) ? ((pmsg_id_0_t)objc_msgSend)(results, sel_registerName("firstObject")) : nil;
		CVPixelBufferRef mpb = (obs != nil)
		    ? ((pmsg_pb_0_t)objc_msgSend)(obs, sel_registerName("pixelBuffer"))
		    : NULL;
		if (mpb != NULL && CVPixelBufferLockBaseAddress(mpb, kCVPixelBufferLock_ReadOnly) == kCVReturnSuccess) {
			size_t mw = CVPixelBufferGetWidth(mpb);
			size_t mh = CVPixelBufferGetHeight(mpb);
			size_t bpr = CVPixelBufferGetBytesPerRow(mpb);
			OSType fmt = CVPixelBufferGetPixelFormatType(mpb);
			const uint8_t *base = (const uint8_t *)CVPixelBufferGetBaseAddress(mpb);
			if (base != NULL && mw >= 16u && mh >= 16u && mw <= 4096u && mh <= 4096u) {
				size_t copy_bytes = mw * mh;
				uint8_t *copy = (uint8_t *)portrait_alloc_bytes(copy_bytes);
				if (copy != NULL) {
					if (fmt == kCVPixelFormatType_OneComponent8 && bpr >= mw) {
						for (size_t r = 0; r < mh; r++) {
							memcpy(copy + r * mw, base + r * bpr, mw);
						}
						got_mask = true;
					} else if (fmt == kCVPixelFormatType_OneComponent32Float && bpr >= mw * sizeof(float)) {
						for (size_t r = 0; r < mh; r++) {
							const float *fr = (const float *)(base + r * bpr);
							uint8_t *dr = copy + r * mw;
							for (size_t c = 0; c < mw; c++) {
								dr[c] = (uint8_t)(clampf_p(fr[c], 0.0f, 1.0f) * 255.0f + 0.5f);
							}
						}
						got_mask = true;
					}
					if (got_mask) {
						*out_mask = copy;
						*out_w = (uint32_t)mw;
						*out_h = (uint32_t)mh;
					} else {
						portrait_free_bytes(copy, copy_bytes);
					}
				}
			}
			CVPixelBufferUnlockBaseAddress(mpb, kCVPixelBufferLock_ReadOnly);
		}
	}

	((pmsg_void_0_t)objc_msgSend)(handler, sel_registerName("release"));
	((pmsg_void_0_t)objc_msgSend)(req, sel_registerName("release"));
	return got_mask;
}

static bool
vision_segment_person_nv12(const uint8_t *y, size_t y_stride, const uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool is_still,
    uint8_t **out_mask, uint32_t *out_w, uint32_t *out_h,
    float *fg_ratio_out, enum camera_portrait_backend *backend_out)
{
	pthread_mutex_lock(&g_portrait_lock);
	vision_ensure_loaded_locked();
	if (!g_vision.available || g_vision.consec_errors >= 3u) {
		pthread_mutex_unlock(&g_portrait_lock);
		return false;
	}

	uint64_t now_us = portrait_now_us();
	/* Preview frame rate throttling: reuse temporally cached mask within 100ms for smooth 30fps */
	if (!is_still && g_vision.prev_mask != NULL &&
	    g_vision.prev_frame_w == width && g_vision.prev_frame_h == height &&
	    now_us >= g_vision.last_run_us && (now_us - g_vision.last_run_us) < 100000ULL) {
		size_t sz = (size_t)g_vision.prev_w * g_vision.prev_h;
		uint8_t *copy = (uint8_t *)portrait_alloc_bytes(sz);
		if (copy != NULL) {
			memcpy(copy, g_vision.prev_mask, sz);
			uint64_t sum = 0ULL;
			for (size_t i = 0; i < sz; i++) sum += copy[i];
			*out_mask = copy;
			*out_w = g_vision.prev_w;
			*out_h = g_vision.prev_h;
			if (fg_ratio_out != NULL) *fg_ratio_out = (float)sum / (255.0f * (float)sz);
			if (backend_out != NULL) *backend_out = CAM_PORTRAIT_BACKEND_VISION_FAST;
			pthread_mutex_unlock(&g_portrait_lock);
			return true;
		}
	}

	/* Downsample NV12 to compact <=512x384 (still) / <=320x240 (preview) so VNImageBuffer stays <1.5 MiB */
	const uint32_t max_dim = is_still ? 512u : 320u;
	uint32_t in_w = width, in_h = height;
	if (in_w >= in_h && in_w > max_dim) {
		in_h = (uint32_t)(((uint64_t)in_h * max_dim) / in_w);
		in_w = max_dim;
	} else if (in_h > in_w && in_h > max_dim) {
		in_w = (uint32_t)(((uint64_t)in_w * max_dim) / in_h);
		in_h = max_dim;
	}
	in_w = (in_w + 1u) & ~1u;
	in_h = (in_h + 1u) & ~1u;
	if (in_w < 32u) in_w = 32u;
	if (in_h < 32u) in_h = 32u;

	const size_t in_plane_bytes = (size_t)in_w * in_h;
	uint8_t *tmp_y = (uint8_t *)portrait_alloc_bytes(in_plane_bytes);
	uint8_t *tmp_u = (uint8_t *)portrait_alloc_bytes(in_plane_bytes);
	uint8_t *tmp_v = (uint8_t *)portrait_alloc_bytes(in_plane_bytes);
	if (tmp_y == NULL || tmp_u == NULL || tmp_v == NULL) {
		portrait_free_bytes(tmp_y, in_plane_bytes);
		portrait_free_bytes(tmp_u, in_plane_bytes);
		portrait_free_bytes(tmp_v, in_plane_bytes);
		pthread_mutex_unlock(&g_portrait_lock);
		return false;
	}
	downsample_nv12_planes(y, y_stride, uv, uv_stride, width, height, tmp_y, tmp_u, tmp_v, in_w, in_h);

	CVPixelBufferRef in_pb = NULL;
	CVReturn cvr = CVPixelBufferCreate(kCFAllocatorDefault, in_w, in_h,
	    kCVPixelFormatType_420YpCbCr8BiPlanarFullRange, NULL, &in_pb);
	if (cvr != kCVReturnSuccess || in_pb == NULL) {
		portrait_free_bytes(tmp_y, in_plane_bytes);
		portrait_free_bytes(tmp_u, in_plane_bytes);
		portrait_free_bytes(tmp_v, in_plane_bytes);
		pthread_mutex_unlock(&g_portrait_lock);
		return false;
	}
	if (CVPixelBufferLockBaseAddress(in_pb, 0) == kCVReturnSuccess) {
		uint8_t *dst_y = (uint8_t *)CVPixelBufferGetBaseAddressOfPlane(in_pb, 0);
		size_t bpr_y = CVPixelBufferGetBytesPerRowOfPlane(in_pb, 0);
		uint8_t *dst_uv = (uint8_t *)CVPixelBufferGetBaseAddressOfPlane(in_pb, 1);
		size_t bpr_uv = CVPixelBufferGetBytesPerRowOfPlane(in_pb, 1);
		for (uint32_t r = 0u; r < in_h; r++) {
			memcpy(dst_y + (size_t)r * bpr_y, tmp_y + (size_t)r * in_w, in_w);
		}
		for (uint32_t r = 0u; r < in_h / 2u; r++) {
			uint8_t *duv = dst_uv + (size_t)r * bpr_uv;
			size_t sr0 = (size_t)(r * 2u) * in_w;
			size_t sr1 = (size_t)(r * 2u + 1u) * in_w;
			for (uint32_t c = 0u; c < in_w / 2u; c++) {
				size_t sc = (size_t)(c * 2u);
				uint32_t su = tmp_u[sr0 + sc] + tmp_u[sr0 + sc + 1u] +
				              tmp_u[sr1 + sc] + tmp_u[sr1 + sc + 1u];
				uint32_t sv = tmp_v[sr0 + sc] + tmp_v[sr0 + sc + 1u] +
				              tmp_v[sr1 + sc] + tmp_v[sr1 + sc + 1u];
				duv[c * 2u + 0u] = (uint8_t)((su + 2u) >> 2);
				duv[c * 2u + 1u] = (uint8_t)((sv + 2u) >> 2);
			}
		}
		CVPixelBufferUnlockBaseAddress(in_pb, 0);
	}
	portrait_free_bytes(tmp_y, in_plane_bytes);
	portrait_free_bytes(tmp_u, in_plane_bytes);
	portrait_free_bytes(tmp_v, in_plane_bytes);

	void *pool = objc_autoreleasePoolPush();
	uint8_t *mask = NULL;
	uint32_t mw = 0u, mh = 0u;
	enum camera_portrait_backend used = CAM_PORTRAIT_BACKEND_NONE;

	/* Still: try Balanced(1) CPU first, auto-fallback to Fast(2) CPU if unsupported */
	if (is_still && !g_vision.balanced_unsupported) {
		if (vision_run_one_quality_locked(in_pb, 1ul, &mask, &mw, &mh)) {
			used = CAM_PORTRAIT_BACKEND_VISION_BALANCED;
		} else {
			g_vision.balanced_unsupported = true;
		}
	}
	if (mask == NULL) {
		if (vision_run_one_quality_locked(in_pb, 2ul, &mask, &mw, &mh)) {
			used = CAM_PORTRAIT_BACKEND_VISION_FAST;
		}
	}

	/* Release cached Espresso/Vision model buffers right after still capture to protect Jetsam RSS! */
	if (is_still && g_vision.session != nil) {
		((pmsg_void_0_t)objc_msgSend)(g_vision.session, sel_registerName("releaseCachedResources"));
	}
	objc_autoreleasePoolPop(pool);
	CVPixelBufferRelease(in_pb);

	if (mask == NULL) {
		g_vision.consec_errors++;
		g_stats.vision_errors++;
		if (g_vision.consec_errors == 3u) {
			fprintf(stderr, "redwood: portrait: Vision CPU tripped circuit breaker after 3 failures, using pure-C geodesic fallback\n");
			if (g_vision.session != nil) {
				void *p2 = objc_autoreleasePoolPush();
				((pmsg_void_0_t)objc_msgSend)(g_vision.session, sel_registerName("releaseCachedResources"));
				objc_autoreleasePoolPop(p2);
			}
		}
		pthread_mutex_unlock(&g_portrait_lock);
		return false;
	}
	g_vision.consec_errors = 0u;

	/* Sanity gate: verify non-empty, non-collapsed person mask */
	size_t msz = (size_t)mw * mh;
	uint64_t sum = 0ULL;
	for (size_t i = 0; i < msz; i++) {
		sum += mask[i];
	}
	float fg_ratio = (float)sum / (255.0f * (float)msz);
	if (fg_ratio < 0.015f || fg_ratio > 0.96f) {
		portrait_free_bytes(mask, msz);
		pthread_mutex_unlock(&g_portrait_lock);
		return false;
	}

	/* Temporal EMA smoothing on preview masks to eliminate frame-to-frame edge flicker */
	if (!is_still) {
		if (g_vision.prev_mask != NULL && g_vision.prev_w == mw && g_vision.prev_h == mh) {
			for (size_t i = 0; i < msz; i++) {
				uint32_t v = (141u * (uint32_t)mask[i] + 115u * (uint32_t)g_vision.prev_mask[i] + 128u) >> 8;
				mask[i] = (uint8_t)v;
				g_vision.prev_mask[i] = (uint8_t)v;
			}
		} else {
			portrait_free_bytes(g_vision.prev_mask, (size_t)g_vision.prev_w * g_vision.prev_h);
			g_vision.prev_mask = (uint8_t *)portrait_alloc_bytes(msz);
			if (g_vision.prev_mask != NULL) {
				memcpy(g_vision.prev_mask, mask, msz);
				g_vision.prev_w = mw;
				g_vision.prev_h = mh;
			} else {
				g_vision.prev_w = 0u;
				g_vision.prev_h = 0u;
			}
		}
		g_vision.prev_frame_w = width;
		g_vision.prev_frame_h = height;
		g_vision.last_run_us = now_us;
	}

	*out_mask = mask;
	*out_w = mw;
	*out_h = mh;
	if (fg_ratio_out != NULL) *fg_ratio_out = fg_ratio;
	if (backend_out != NULL) *backend_out = used;
	pthread_mutex_unlock(&g_portrait_lock);
	return true;
}
#endif /* __APPLE__ */

void
camera_portrait_release_resources(void)
{
	pthread_mutex_lock(&g_portrait_lock);
#ifdef __APPLE__
	if (g_vision.session != nil) {
		void *pool = objc_autoreleasePoolPush();
		((pmsg_void_0_t)objc_msgSend)(g_vision.session, sel_registerName("releaseCachedResources"));
		((pmsg_void_0_t)objc_msgSend)(g_vision.session, sel_registerName("release"));
		objc_autoreleasePoolPop(pool);
		g_vision.session = nil;
	}
	portrait_free_bytes(g_vision.prev_mask, (size_t)g_vision.prev_w * g_vision.prev_h);
	g_vision.prev_mask = NULL;
	g_vision.prev_w = 0u;
	g_vision.prev_h = 0u;
	g_vision.prev_frame_w = 0u;
	g_vision.prev_frame_h = 0u;
	g_vision.last_run_us = 0ULL;
	g_vision.consec_errors = 0u;
#endif
	pthread_mutex_unlock(&g_portrait_lock);
}

void
camera_portrait_on_sensor_switch(uint32_t new_sensor)
{
	uint32_t prev = atomic_exchange_explicit(&g_portrait_active_sensor, new_sensor,
	    memory_order_relaxed);
	if (prev != new_sensor) {
		atomic_fetch_add_explicit(&g_portrait_sensor_switches, 1u, memory_order_relaxed);
	}
	pthread_mutex_lock(&g_portrait_lock);
#ifdef __APPLE__
	portrait_free_bytes(g_vision.prev_mask, (size_t)g_vision.prev_w * g_vision.prev_h);
	g_vision.prev_mask = NULL;
	g_vision.prev_w = 0u;
	g_vision.prev_h = 0u;
	g_vision.prev_frame_w = 0u;
	g_vision.prev_frame_h = 0u;
	g_vision.last_run_us = 0ULL;
	g_vision.consec_errors = 0u;
#endif
	pthread_mutex_unlock(&g_portrait_lock);
}

uint32_t
camera_portrait_get_sensor_switch_count(void)
{
	return atomic_load_explicit(&g_portrait_sensor_switches, memory_order_relaxed);
}

/* ---- Tier 2: Pure-C Focus-Anchored Geodesic Color/Luma Foreground Segmenter ----------------------- */

static void
smooth_3x3_u8(const uint8_t *src, uint8_t *dst, uint32_t w, uint32_t h)
{
	for (uint32_t r = 0u; r < h; r++) {
		uint32_t rm = (r > 0u) ? (r - 1u) : 0u;
		uint32_t rp = (r + 1u < h) ? (r + 1u) : (h - 1u);
		const uint8_t *r0 = src + (size_t)rm * w;
		const uint8_t *r1 = src + (size_t)r * w;
		const uint8_t *r2 = src + (size_t)rp * w;
		uint8_t *dr = dst + (size_t)r * w;
		uint32_t c = 0u;
		if (w > 0u) {
			uint32_t cp = (w > 1u) ? 1u : 0u;
			uint32_t s = r0[0] + 2u * r0[0] + r0[cp] +
			             2u * r1[0] + 4u * r1[0] + 2u * r1[cp] +
			             r2[0] + 2u * r2[0] + r2[cp];
			dr[0] = (uint8_t)((s + 8u) >> 4);
			c = 1u;
		}
#if CAM_PORTRAIT_NEON
		for (; c + 8u < w; c += 8u) {
			uint16x8_t top = vaddq_u16(
			    vaddq_u16(vmovl_u8(vld1_u8(r0 + c - 1u)), vmovl_u8(vld1_u8(r0 + c + 1u))),
			    vshlq_n_u16(vmovl_u8(vld1_u8(r0 + c)), 1));
			uint16x8_t mid = vaddq_u16(
			    vaddq_u16(vmovl_u8(vld1_u8(r1 + c - 1u)), vmovl_u8(vld1_u8(r1 + c + 1u))),
			    vshlq_n_u16(vmovl_u8(vld1_u8(r1 + c)), 1));
			uint16x8_t bot = vaddq_u16(
			    vaddq_u16(vmovl_u8(vld1_u8(r2 + c - 1u)), vmovl_u8(vld1_u8(r2 + c + 1u))),
			    vshlq_n_u16(vmovl_u8(vld1_u8(r2 + c)), 1));
			uint16x8_t sum = vaddq_u16(vaddq_u16(top, bot), vshlq_n_u16(mid, 1));
			vst1_u8(dr + c, vrshrn_n_u16(sum, 4));
		}
#endif
		for (; c < w; c++) {
			uint32_t cm = (c > 0u) ? (c - 1u) : 0u;
			uint32_t cp = (c + 1u < w) ? (c + 1u) : (w - 1u);
			uint32_t s = r0[cm] + 2u * r0[c] + r0[cp] +
			             2u * r1[cm] + 4u * r1[c] + 2u * r1[cp] +
			             r2[cm] + 2u * r2[c] + r2[cp];
			dr[c] = (uint8_t)((s + 8u) >> 4);
		}
	}
}

static inline float
ycbcr_dist(float y0, float u0, float v0, float y1, float u1, float v1)
{
	return fabsf(y0 - y1) + 1.85f * (fabsf(u0 - u1) + fabsf(v0 - v1));
}

bool
camera_portrait_segment_geodesic_nv12(const uint8_t *y, size_t y_stride,
    const uint8_t *uv, size_t uv_stride, uint32_t width, uint32_t height,
    float focus_cx, float focus_cy, uint8_t *out_mask, uint32_t mask_w, uint32_t mask_h,
    float *fg_ratio_out, float *sep_score_out)
{
	if (y == NULL || uv == NULL || out_mask == NULL ||
	    width < 32u || height < 32u || width > CAM_PORTRAIT_MAX_DIM || height > CAM_PORTRAIT_MAX_DIM ||
	    (width & 1u) != 0u || (height & 1u) != 0u || y_stride < width || uv_stride < width ||
	    mask_w < 16u || mask_h < 16u ||
	    mask_w > CAM_PORTRAIT_MAX_GEODESIC_DIM || mask_h > CAM_PORTRAIT_MAX_GEODESIC_DIM) {
		return false;
	}
	if (!isfinite(focus_cx) || focus_cx < 0.05f || focus_cx > 0.95f) focus_cx = 0.5f;
	if (!isfinite(focus_cy) || focus_cy < 0.05f || focus_cy > 0.95f) focus_cy = 0.5f;

	const size_t n = (size_t)mask_w * mask_h;
	const size_t ry_bytes = n * 6u;
	const size_t dfg_bytes = n * 3u * sizeof(float);
	uint8_t *ry = (uint8_t *)portrait_alloc_bytes(ry_bytes);
	float *d_fg = (float *)portrait_alloc_bytes(dfg_bytes);
	if (ry == NULL || d_fg == NULL) {
		portrait_free_bytes(ry, ry_bytes);
		portrait_free_bytes(d_fg, dfg_bytes);
		return false;
	}
	uint8_t *ru = ry + n;
	uint8_t *rv = ry + n * 2u;
	uint8_t *sy = ry + n * 3u;
	uint8_t *su = ry + n * 4u;
	uint8_t *sv = ry + n * 5u;
	float *d_bg = d_fg + n;
	float *bg_col_dist = d_fg + n * 2u;

	downsample_nv12_planes(y, y_stride, uv, uv_stride, width, height, ry, ru, rv, mask_w, mask_h);
	/* Two-pass 3x3 smoothing suppresses fine high-freq texture (checkerboard/grain) while keeping real contours */
	smooth_3x3_u8(ry, sy, mask_w, mask_h);
	smooth_3x3_u8(ru, su, mask_w, mask_h);
	smooth_3x3_u8(rv, sv, mask_w, mask_h);
	smooth_3x3_u8(sy, ry, mask_w, mask_h);
	smooth_3x3_u8(su, ru, mask_w, mask_h);
	smooth_3x3_u8(sv, rv, mask_w, mask_h);

	/* 1. Sample FG seed core around (focus_cx, focus_cy) */
	const float fcx_px = clampf_p(focus_cx * (float)(mask_w - 1u), 0.0f, (float)(mask_w - 1u));
	const float fcy_px = clampf_p(focus_cy * (float)(mask_h - 1u), 0.0f, (float)(mask_h - 1u));
	uint32_t fx_u = (uint32_t)fcx_px;
	uint32_t fy_u = (uint32_t)fcy_px;
	if (fx_u >= mask_w) fx_u = mask_w - 1u;
	if (fy_u >= mask_h) fy_u = mask_h - 1u;
	const size_t focal_idx = (size_t)fy_u * mask_w + fx_u;
	const float core_r = fmaxf(2.5f, 0.075f * (float)(mask_w < mask_h ? mask_w : mask_h));
	const float core_r2 = core_r * core_r;

	double fg_sy = 0.0, fg_su = 0.0, fg_sv = 0.0;
	uint32_t fg_cnt = 0u;
	for (uint32_t r = 0u; r < mask_h; r++) {
		float dy = (float)r - fcy_px;
		for (uint32_t c = 0u; c < mask_w; c++) {
			float dx = (float)c - fcx_px;
			if (dx * dx + dy * dy <= core_r2) {
				size_t idx = (size_t)r * mask_w + c;
				fg_sy += ry[idx];
				fg_su += ru[idx];
				fg_sv += rv[idx];
				fg_cnt++;
			}
		}
	}
	if (fg_cnt == 0u) {
		fg_sy = ry[focal_idx];
		fg_su = ru[focal_idx];
		fg_sv = rv[focal_idx];
		fg_cnt = 1u;
	}
	const float fg_my = (float)(fg_sy / (double)fg_cnt);
	const float fg_mu = (float)(fg_su / (double)fg_cnt);
	const float fg_mv = (float)(fg_sv / (double)fg_cnt);

	/* 2. Sample 3 border BG buckets: top, left, right (skips bottom-center where torso often sits) */
	double bg_sum[3][3] = { { 0.0 } };
	uint32_t bg_cnt[3] = { 0u, 0u, 0u };
	const uint32_t bx = (mask_w / 14u > 2u) ? (mask_w / 14u) : 2u;
	const uint32_t by = (mask_h / 14u > 2u) ? (mask_h / 14u) : 2u;
	const float excl_r2 = (core_r * 2.5f) * (core_r * 2.5f);

	for (uint32_t r = 0u; r < mask_h; r++) {
		float dy = (float)r - fcy_px;
		for (uint32_t c = 0u; c < mask_w; c++) {
			float dx = (float)c - fcx_px;
			if (dx * dx + dy * dy < excl_r2) {
				continue;
			}
			int bucket = -1;
			if (r < by) bucket = 0;
			else if (c < bx) bucket = 1;
			else if (c + bx >= mask_w) bucket = 2;
			if (bucket >= 0) {
				size_t idx = (size_t)r * mask_w + c;
				bg_sum[bucket][0] += ry[idx];
				bg_sum[bucket][1] += ru[idx];
				bg_sum[bucket][2] += rv[idx];
				bg_cnt[bucket]++;
			}
		}
	}
	float bg_m[3][3];
	uint32_t valid_buckets = 0u;
	float sep_sum = 0.0f;
	for (int b = 0; b < 3; b++) {
		if (bg_cnt[b] > 0u) {
			bg_m[valid_buckets][0] = (float)(bg_sum[b][0] / (double)bg_cnt[b]);
			bg_m[valid_buckets][1] = (float)(bg_sum[b][1] / (double)bg_cnt[b]);
			bg_m[valid_buckets][2] = (float)(bg_sum[b][2] / (double)bg_cnt[b]);
			sep_sum += ycbcr_dist(fg_my, fg_mu, fg_mv,
			    bg_m[valid_buckets][0], bg_m[valid_buckets][1], bg_m[valid_buckets][2]);
			valid_buckets++;
		}
	}
	float sep_score = (valid_buckets > 0u) ? (sep_sum / (float)valid_buckets) : 0.0f;
	if (sep_score_out != NULL) {
		*sep_score_out = sep_score;
	}
	/* Separation gate: flat or globally uniform-textured scene -> cleanly reject to focus-ellipse */
	if (valid_buckets == 0u || sep_score < 20.0f) {
		portrait_free_bytes(ry, ry_bytes);
		portrait_free_bytes(d_fg, dfg_bytes);
		return false;
	}

	/* 3. Compute per-pixel min BG color distance & initialize FG/BG geodesic seed maps
	 *    (ARM64 NEON 4-px fabd.4s YCbCr distance field on interior rows, 0-LSB exact). */
	const float INF = 1e9f;
	uint32_t bg_seeds = 0u;
#if CAM_PORTRAIT_NEON
	const float32x4_t v_inf    = vdupq_n_f32(INF);
	const float32x4_t v_zero   = vdupq_n_f32(0.0f);
	const float32x4_t v_cr2    = vdupq_n_f32(core_r2);
	const float32x4_t v_12     = vdupq_n_f32(12.0f);
	const float32x4_t v_fgy    = vdupq_n_f32(fg_my);
	const float32x4_t v_fgu    = vdupq_n_f32(fg_mu);
	const float32x4_t v_fgv    = vdupq_n_f32(fg_mv);
	const float32x4_t v_fcx    = vdupq_n_f32(fcx_px);
	static const float k_off4[4] = { 0.0f, 1.0f, 2.0f, 3.0f };
	const float32x4_t v_off4   = vld1q_f32(k_off4);
#endif
	for (uint32_t r = 0u; r < mask_h; r++) {
		float dy = (float)r - fcy_px;
		const bool row_interior = (r >= 2u && r + 2u < mask_h);
		uint32_t c = 0u;
#if CAM_PORTRAIT_NEON
		if (row_interior && mask_w >= 8u) {
			/* Process left 2 border columns scalar */
			for (; c < 2u; c++) {
				size_t idx = (size_t)r * mask_w + c;
				float dx = (float)c - fcx_px;
				float r2 = dx * dx + dy * dy;
				float dmin_bg = INF;
				for (uint32_t b = 0u; b < valid_buckets; b++) {
					float db = ycbcr_dist((float)ry[idx], (float)ru[idx], (float)rv[idx],
					    bg_m[b][0], bg_m[b][1], bg_m[b][2]);
					if (db < dmin_bg) dmin_bg = db;
				}
				bg_col_dist[idx] = dmin_bg;
				float d_to_fg = ycbcr_dist((float)ry[idx], (float)ru[idx], (float)rv[idx], fg_my, fg_mu, fg_mv);
				d_fg[idx] = (r2 <= core_r2 && d_to_fg <= dmin_bg * 1.25f + 12.0f) ? 0.0f : INF;
				if (r2 >= excl_r2 && dmin_bg < d_to_fg * 1.15f + 10.0f) {
					d_bg[idx] = 0.0f;
					bg_seeds++;
				} else {
					d_bg[idx] = INF;
				}
			}
			/* Interior columns [2 .. mask_w-2): branchless 4-px NEON YCbCr distance field */
			const float32x4_t v_dy2 = vdupq_n_f32(dy * dy);
			const uint32_t c_end = mask_w - 2u;
			for (; c + 4u <= c_end; c += 4u) {
				size_t idx = (size_t)r * mask_w + c;
				float y4[4] = { (float)ry[idx + 0u], (float)ry[idx + 1u], (float)ry[idx + 2u], (float)ry[idx + 3u] };
				float u4[4] = { (float)ru[idx + 0u], (float)ru[idx + 1u], (float)ru[idx + 2u], (float)ru[idx + 3u] };
				float v4[4] = { (float)rv[idx + 0u], (float)rv[idx + 1u], (float)rv[idx + 2u], (float)rv[idx + 3u] };
				float32x4_t vy = vld1q_f32(y4), vu = vld1q_f32(u4), vv = vld1q_f32(v4);

				float32x4_t dmin_bg4 = v_inf;
				for (uint32_t b = 0u; b < valid_buckets; b++) {
					float32x4_t db = vaddq_f32(vabdq_f32(vy, vdupq_n_f32(bg_m[b][0])),
					    vmulq_n_f32(vaddq_f32(vabdq_f32(vu, vdupq_n_f32(bg_m[b][1])),
					                          vabdq_f32(vv, vdupq_n_f32(bg_m[b][2]))), 1.85f));
					dmin_bg4 = vminq_f32(dmin_bg4, db);
				}
				vst1q_f32(bg_col_dist + idx, dmin_bg4);

				float32x4_t dfg4 = vaddq_f32(vabdq_f32(vy, v_fgy),
				    vmulq_n_f32(vaddq_f32(vabdq_f32(vu, v_fgu), vabdq_f32(vv, v_fgv)), 1.85f));
				float32x4_t dx4 = vsubq_f32(vaddq_f32(vdupq_n_f32((float)c), v_off4), v_fcx);
				float32x4_t r2_4 = vaddq_f32(vmulq_f32(dx4, dx4), v_dy2);
				uint32x4_t m_fg = vandq_u32(vcleq_f32(r2_4, v_cr2),
				    vcleq_f32(dfg4, vaddq_f32(vmulq_n_f32(dmin_bg4, 1.25f), v_12)));
				vst1q_f32(d_fg + idx, vbslq_f32(m_fg, v_zero, v_inf));
				vst1q_f32(d_bg + idx, v_inf);
			}
		}
#endif
		(void)row_interior;
		for (; c < mask_w; c++) {
			size_t idx = (size_t)r * mask_w + c;
			float dx = (float)c - fcx_px;
			float r2 = dx * dx + dy * dy;

			float dmin_bg = INF;
			for (uint32_t b = 0u; b < valid_buckets; b++) {
				float db = ycbcr_dist((float)ry[idx], (float)ru[idx], (float)rv[idx],
				    bg_m[b][0], bg_m[b][1], bg_m[b][2]);
				if (db < dmin_bg) dmin_bg = db;
			}
			bg_col_dist[idx] = dmin_bg;
			float d_to_fg = ycbcr_dist((float)ry[idx], (float)ru[idx], (float)rv[idx], fg_my, fg_mu, fg_mv);

			d_fg[idx] = (r2 <= core_r2 && d_to_fg <= dmin_bg * 1.25f + 12.0f) ? 0.0f : INF;

			bool on_border = (r < 2u || c < 2u || c + 2u >= mask_w ||
			    (r + 2u >= mask_h && (c < mask_w / 5u || c >= (mask_w * 4u) / 5u)));
			if (on_border && r2 >= excl_r2 && dmin_bg < d_to_fg * 1.15f + 10.0f) {
				d_bg[idx] = 0.0f;
				bg_seeds++;
			} else {
				d_bg[idx] = INF;
			}
		}
	}
	/* Guarantee focal center itself is always an FG seed */
	d_fg[focal_idx] = 0.0f;
	if (bg_seeds < 8u) {
		free(ry);
		free(d_fg);
		return false;
	}

	/* 4. Multi-pass 8-neighbor border Minimum-Barrier Geodesic Distance (d_bg):
	 *    Reaches entire border-connected background with low cost while jumping sharply
	 *    across ANY multi-colored foreground silhouette (hair, skin, clothing, limbs). */
	const int fwd_dr[4] = { 0, -1, -1, -1 };
	const int fwd_dc[4] = { -1, -1, 0, 1 };
	const float fwd_sp[4] = { 1.0f, 1.414f, 1.0f, 1.414f };
	const int bwd_dr[4] = { 0, 1, 1, 1 };
	const int bwd_dc[4] = { 1, 1, 0, -1 };
	const float bwd_sp[4] = { 1.0f, 1.414f, 1.0f, 1.414f };

	for (int iter = 0; iter < 3; iter++) {
		for (uint32_t r = 0u; r < mask_h; r++) {
			for (uint32_t c = 0u; c < mask_w; c++) {
				size_t idx = (size_t)r * mask_w + c;
				float y0 = (float)ry[idx], u0 = (float)ru[idx], v0 = (float)rv[idx];
				float bg_pen = (bg_col_dist[idx] > 28.0f) ? 1.65f : 0.75f;
				float best_bg = d_bg[idx];
				for (int k = 0; k < 4; k++) {
					int nr = (int)r + fwd_dr[k];
					int nc = (int)c + fwd_dc[k];
					if (nr < 0 || nc < 0 || nr >= (int)mask_h || nc >= (int)mask_w) continue;
					size_t nidx = (size_t)nr * mask_w + (size_t)nc;
					float edge = 0.15f + ycbcr_dist(y0, u0, v0,
					    (float)ry[nidx], (float)ru[nidx], (float)rv[nidx]);
					float cand_bg = d_bg[nidx] + edge * fwd_sp[k] * bg_pen;
					if (cand_bg < best_bg) best_bg = cand_bg;
				}
				d_bg[idx] = best_bg;
			}
		}
		for (int r = (int)mask_h - 1; r >= 0; r--) {
			for (int c = (int)mask_w - 1; c >= 0; c--) {
				size_t idx = (size_t)r * mask_w + (size_t)c;
				float y0 = (float)ry[idx], u0 = (float)ru[idx], v0 = (float)rv[idx];
				float bg_pen = (bg_col_dist[idx] > 28.0f) ? 1.65f : 0.75f;
				float best_bg = d_bg[idx];
				for (int k = 0; k < 4; k++) {
					int nr = r + bwd_dr[k];
					int nc = c + bwd_dc[k];
					if (nr < 0 || nc < 0 || nr >= (int)mask_h || nc >= (int)mask_w) continue;
					size_t nidx = (size_t)nr * mask_w + (size_t)nc;
					float edge = 0.15f + ycbcr_dist(y0, u0, v0,
					    (float)ry[nidx], (float)ru[nidx], (float)rv[nidx]);
					float cand_bg = d_bg[nidx] + edge * bwd_sp[k] * bg_pen;
					if (cand_bg < best_bg) best_bg = cand_bg;
				}
				d_bg[idx] = best_bg;
			}
		}
	}

	/* Anchor-calibrated foreground saliency S(p) from border barrier distance d_bg */
	size_t fidx = focal_idx;
	float ref_bg = d_bg[fidx];
	if (ref_bg < 24.0f || !isfinite(ref_bg)) {
		free(ry);
		free(d_fg);
		return false;
	}
	float thr = clampf_p(ref_bg * 0.36f, 24.0f, 84.0f);
	for (size_t i = 0; i < n; i++) {
		/* Reuse bg_col_dist as foreground saliency sal[i] in [0..1] */
		bg_col_dist[i] = smoothstep_p(thr * 0.62f, thr * 1.32f, d_bg[i]);
	}

	/* 5. Focus-connected geodesic connectivity gate over saliency S(p):
	 *    Traverses arbitrarily multi-colored connected subject parts (skin+hair+shirt+arm)
	 *    at near-zero cost while blocking disconnected background highlights/clutter! */
	for (uint32_t r = 0u; r < mask_h; r++) {
		float dy = (float)r - fcy_px;
		for (uint32_t c = 0u; c < mask_w; c++) {
			size_t idx = (size_t)r * mask_w + c;
			float dx = (float)c - fcx_px;
			d_fg[idx] = (dx * dx + dy * dy <= core_r2 && bg_col_dist[idx] >= 0.35f) ? 0.0f : INF;
		}
	}
	d_fg[fidx] = 0.0f;

	for (int iter = 0; iter < 4; iter++) {
		for (uint32_t r = 0u; r < mask_h; r++) {
			for (uint32_t c = 0u; c < mask_w; c++) {
				size_t idx = (size_t)r * mask_w + c;
				float s = bg_col_dist[idx];
				float cost = (s >= 0.45f) ? 0.04f : ((1.0f - s) * 18.0f + 0.5f);
				float best = d_fg[idx];
				for (int k = 0; k < 4; k++) {
					int nr = (int)r + fwd_dr[k];
					int nc = (int)c + fwd_dc[k];
					if (nr < 0 || nc < 0 || nr >= (int)mask_h || nc >= (int)mask_w) continue;
					float cand = d_fg[(size_t)nr * mask_w + (size_t)nc] + cost * fwd_sp[k];
					if (cand < best) best = cand;
				}
				d_fg[idx] = best;
			}
		}
		for (int r = (int)mask_h - 1; r >= 0; r--) {
			for (int c = (int)mask_w - 1; c >= 0; c--) {
				size_t idx = (size_t)r * mask_w + (size_t)c;
				float s = bg_col_dist[idx];
				float cost = (s >= 0.45f) ? 0.04f : ((1.0f - s) * 18.0f + 0.5f);
				float best = d_fg[idx];
				for (int k = 0; k < 4; k++) {
					int nr = r + bwd_dr[k];
					int nc = c + bwd_dc[k];
					if (nr < 0 || nc < 0 || nr >= (int)mask_h || nc >= (int)mask_w) continue;
					float cand = d_fg[(size_t)nr * mask_w + (size_t)nc] + cost * bwd_sp[k];
					if (cand < best) best = cand;
				}
				d_fg[idx] = best;
			}
		}
	}

	for (size_t i = 0; i < n; i++) {
		float conn_gate = 1.0f - smoothstep_p(10.0f, 22.0f, d_fg[i]);
		float soft = bg_col_dist[i] * conn_gate;
		sy[i] = (uint8_t)(soft * 255.0f + 0.5f);
	}
	/* Morphological closing (3x3 dilate then 3x3 erode) bridges 1px rim gaps, then border BFS
	 * topological hole fill closes larger interior holes (eyeglass lenses, eyes, buttons). */
	for (uint32_t r = 0u; r < mask_h; r++) {
		for (uint32_t c = 0u; c < mask_w; c++) {
			uint8_t mx = 0u;
			uint32_t r0 = (r > 0u) ? (r - 1u) : 0u;
			uint32_t r1 = (r + 1u < mask_h) ? (r + 1u) : (mask_h - 1u);
			uint32_t c0 = (c > 0u) ? (c - 1u) : 0u;
			uint32_t c1 = (c + 1u < mask_w) ? (c + 1u) : (mask_w - 1u);
			for (uint32_t rr = r0; rr <= r1; rr++) {
				for (uint32_t cc = c0; cc <= c1; cc++) {
					uint8_t v = sy[(size_t)rr * mask_w + cc];
					if (v > mx) mx = v;
				}
			}
			su[(size_t)r * mask_w + c] = mx;
		}
	}
	for (uint32_t r = 0u; r < mask_h; r++) {
		for (uint32_t c = 0u; c < mask_w; c++) {
			uint8_t mn = 255u;
			uint32_t r0 = (r > 0u) ? (r - 1u) : 0u;
			uint32_t r1 = (r + 1u < mask_h) ? (r + 1u) : (mask_h - 1u);
			uint32_t c0 = (c > 0u) ? (c - 1u) : 0u;
			uint32_t c1 = (c + 1u < mask_w) ? (c + 1u) : (mask_w - 1u);
			for (uint32_t rr = r0; rr <= r1; rr++) {
				for (uint32_t cc = c0; cc <= c1; cc++) {
					uint8_t v = su[(size_t)rr * mask_w + cc];
					if (v < mn) mn = v;
				}
			}
			out_mask[(size_t)r * mask_w + c] = mn;
		}
	}

	/* Topological interior hole fill (O(N) border flood-fill): any background region (<128)
	 * unreachable from the image border is enclosed inside the subject (e.g. eyeglass lenses). */
	const size_t bfs_bytes = n * sizeof(uint32_t);
	uint32_t *bfs_q = (uint32_t *)portrait_alloc_bytes(bfs_bytes);
	if (bfs_q != NULL) {
		uint8_t *vis = sv; /* reuse scratch buffer sv[n] */
		memset(vis, 0, n);
		uint32_t qh = 0u, qt = 0u;
		const uint32_t q_cap = (uint32_t)n;
		for (uint32_t c = 0u; c < mask_w; c++) {
			uint32_t top = c;
			uint32_t bot = (mask_h - 1u) * mask_w + c;
			if (out_mask[top] < 128u && !vis[top] && qt < q_cap) { vis[top] = 1u; bfs_q[qt++] = top; }
			if (out_mask[bot] < 128u && !vis[bot] && qt < q_cap) { vis[bot] = 1u; bfs_q[qt++] = bot; }
		}
		for (uint32_t r = 1u; r + 1u < mask_h; r++) {
			uint32_t lft = r * mask_w;
			uint32_t rgt = r * mask_w + (mask_w - 1u);
			if (out_mask[lft] < 128u && !vis[lft] && qt < q_cap) { vis[lft] = 1u; bfs_q[qt++] = lft; }
			if (out_mask[rgt] < 128u && !vis[rgt] && qt < q_cap) { vis[rgt] = 1u; bfs_q[qt++] = rgt; }
		}
		while (qh < qt) {
			uint32_t cur = bfs_q[qh++];
			uint32_t cr = cur / mask_w;
			uint32_t cc = cur - cr * mask_w;
			if (cc > 0u) {
				uint32_t nb = cur - 1u;
				if (!vis[nb] && out_mask[nb] < 128u && qt < q_cap) { vis[nb] = 1u; bfs_q[qt++] = nb; }
			}
			if (cc + 1u < mask_w) {
				uint32_t nb = cur + 1u;
				if (!vis[nb] && out_mask[nb] < 128u && qt < q_cap) { vis[nb] = 1u; bfs_q[qt++] = nb; }
			}
			if (cr > 0u) {
				uint32_t nb = cur - mask_w;
				if (!vis[nb] && out_mask[nb] < 128u && qt < q_cap) { vis[nb] = 1u; bfs_q[qt++] = nb; }
			}
			if (cr + 1u < mask_h) {
				uint32_t nb = cur + mask_w;
				if (!vis[nb] && out_mask[nb] < 128u && qt < q_cap) { vis[nb] = 1u; bfs_q[qt++] = nb; }
			}
		}
		for (size_t i = 0; i < n; i++) {
			if (out_mask[i] < 128u && !vis[i]) {
				out_mask[i] = 255u;
			}
		}
		portrait_free_bytes(bfs_q, bfs_bytes);
	}

	uint64_t fg_sum = 0ULL;
	for (size_t i = 0; i < n; i++) {
		fg_sum += out_mask[i];
	}

	float fg_ratio = (float)fg_sum / (255.0f * (float)n);
	if (fg_ratio_out != NULL) {
		*fg_ratio_out = fg_ratio;
	}
	uint8_t center_val = out_mask[focal_idx];
	portrait_free_bytes(ry, ry_bytes);
	portrait_free_bytes(d_fg, dfg_bytes);

	/* Plausibility check: foreground must occupy 2.5%..85% of frame and include the focal anchor */
	return (fg_ratio >= 0.025f && fg_ratio <= 0.85f && center_val >= 140u);
}

/* ---- Step 2: Fast Guided Filter Edge-Aware Matte Refinement (He & Sun) ---------------------------- */

static void
box_filter_f32(const float *src, float *dst, float *tmp, uint32_t w, uint32_t h, uint32_t r)
{
	if (src == NULL || dst == NULL || tmp == NULL ||
	    w == 0u || h == 0u || w > CAM_PORTRAIT_MAX_GUIDE_DIM || h > CAM_PORTRAIT_MAX_GUIDE_DIM ||
	    (uint64_t)w * (uint64_t)h > (uint64_t)CAM_PORTRAIT_MAX_GUIDE_PIXELS) {
		return;
	}
	if (r > 64u) r = 64u;
	const int ir = (int)r;
	const int iw = (int)w;
	const int ih = (int)h;

	/* Horizontal pass with branchless interior O(1) sliding double accumulator */
	const int mid_lo = (ir < iw) ? ir : iw;
	const int mid_hi = (iw - ir - 1 > mid_lo) ? (iw - ir - 1) : mid_lo;
	const double inv_full = 1.0 / (double)(2 * ir + 1);
	for (int row = 0; row < ih; row++) {
		const float *sr = src + (size_t)row * w;
		float *tr = tmp + (size_t)row * w;
		double acc = 0.0;
		int right_init = (ir < iw - 1) ? ir : (iw - 1);
		for (int c = 0; c <= right_init; c++) {
			acc += (double)sr[c];
		}
		for (int c = 0; c < mid_lo; c++) {
			int hi = (c + ir < iw - 1) ? (c + ir) : (iw - 1);
			tr[c] = (float)(acc / (double)(hi + 1));
			if (c + ir + 1 < iw) acc += (double)sr[c + ir + 1];
		}
		for (int c = mid_lo; c < mid_hi; c++) {
			tr[c] = (float)(acc * inv_full);
			acc += (double)sr[c + ir + 1] - (double)sr[c - ir];
		}
		for (int c = mid_hi; c < iw; c++) {
			int lo = (c - ir > 0) ? (c - ir) : 0;
			int hi = (c + ir < iw - 1) ? (c + ir) : (iw - 1);
			tr[c] = (float)(acc / (double)(hi - lo + 1));
			if (c + ir + 1 < iw) acc += (double)sr[c + ir + 1];
			if (c - ir >= 0) acc -= (double)sr[c - ir];
		}
	}

	/* Vertical pass: row-major streaming double accumulator (100% sequential L1 cache & ARM64 f64 SIMD!) */
	if (iw <= 512) {
		double col_acc[512];
		memset(col_acc, 0, (size_t)iw * sizeof(double));
		int bot_init = (ir < ih - 1) ? ir : (ih - 1);
		for (int row = 0; row <= bot_init; row++) {
			const float *tr = tmp + (size_t)row * w;
			int c = 0;
#if CAM_PORTRAIT_NEON
			for (; c + 4 <= iw; c += 4) {
				float32x4_t vf = vld1q_f32(tr + c);
				float64x2_t d0 = vaddq_f64(vld1q_f64(col_acc + c),     vcvt_f64_f32(vget_low_f32(vf)));
				float64x2_t d1 = vaddq_f64(vld1q_f64(col_acc + c + 2), vcvt_f64_f32(vget_high_f32(vf)));
				vst1q_f64(col_acc + c,     d0);
				vst1q_f64(col_acc + c + 2, d1);
			}
#endif
			for (; c < iw; c++) {
				col_acc[c] += (double)tr[c];
			}
		}
		for (int row = 0; row < ih; row++) {
			int lo = (row - ir > 0) ? (row - ir) : 0;
			int hi = (row + ir < ih - 1) ? (row + ir) : (ih - 1);
			double inv_cnt = 1.0 / (double)(hi - lo + 1);
			float *dr = dst + (size_t)row * w;
			int c = 0;
#if CAM_PORTRAIT_NEON
			for (; c + 4 <= iw; c += 4) {
				float32x2_t r0 = vcvt_f32_f64(vmulq_n_f64(vld1q_f64(col_acc + c),     inv_cnt));
				float32x2_t r1 = vcvt_f32_f64(vmulq_n_f64(vld1q_f64(col_acc + c + 2), inv_cnt));
				vst1q_f32(dr + c, vcombine_f32(r0, r1));
			}
#endif
			for (; c < iw; c++) {
				dr[c] = (float)(col_acc[c] * inv_cnt);
			}
			bool has_add = (row + ir + 1 < ih);
			bool has_sub = (row - ir >= 0);
			if (has_add && has_sub) {
				const float *ar = tmp + (size_t)(row + ir + 1) * w;
				const float *sr = tmp + (size_t)(row - ir) * w;
				c = 0;
#if CAM_PORTRAIT_NEON
				for (; c + 4 <= iw; c += 4) {
					float32x4_t va = vld1q_f32(ar + c);
					float32x4_t vs = vld1q_f32(sr + c);
					float64x2_t diff0 = vsubq_f64(vcvt_f64_f32(vget_low_f32(va)),  vcvt_f64_f32(vget_low_f32(vs)));
					float64x2_t diff1 = vsubq_f64(vcvt_f64_f32(vget_high_f32(va)), vcvt_f64_f32(vget_high_f32(vs)));
					vst1q_f64(col_acc + c,     vaddq_f64(vld1q_f64(col_acc + c),     diff0));
					vst1q_f64(col_acc + c + 2, vaddq_f64(vld1q_f64(col_acc + c + 2), diff1));
				}
#endif
				for (; c < iw; c++) {
					col_acc[c] += (double)ar[c] - (double)sr[c];
				}
			} else if (has_add) {
				const float *ar = tmp + (size_t)(row + ir + 1) * w;
				c = 0;
#if CAM_PORTRAIT_NEON
				for (; c + 4 <= iw; c += 4) {
					float32x4_t va = vld1q_f32(ar + c);
					vst1q_f64(col_acc + c,     vaddq_f64(vld1q_f64(col_acc + c),     vcvt_f64_f32(vget_low_f32(va))));
					vst1q_f64(col_acc + c + 2, vaddq_f64(vld1q_f64(col_acc + c + 2), vcvt_f64_f32(vget_high_f32(va))));
				}
#endif
				for (; c < iw; c++) {
					col_acc[c] += (double)ar[c];
				}
			} else if (has_sub) {
				const float *sr = tmp + (size_t)(row - ir) * w;
				c = 0;
#if CAM_PORTRAIT_NEON
				for (; c + 4 <= iw; c += 4) {
					float32x4_t vs = vld1q_f32(sr + c);
					vst1q_f64(col_acc + c,     vsubq_f64(vld1q_f64(col_acc + c),     vcvt_f64_f32(vget_low_f32(vs))));
					vst1q_f64(col_acc + c + 2, vsubq_f64(vld1q_f64(col_acc + c + 2), vcvt_f64_f32(vget_high_f32(vs))));
				}
#endif
				for (; c < iw; c++) {
					col_acc[c] -= (double)sr[c];
				}
			}
		}
		return;
	}

	for (int col = 0; col < iw; col++) {
		double acc = 0.0;
		int bot_init = (ir < ih - 1) ? ir : (ih - 1);
		for (int row = 0; row <= bot_init; row++) {
			acc += (double)tmp[(size_t)row * w + (size_t)col];
		}
		for (int row = 0; row < ih; row++) {
			int lo = (row - ir > 0) ? (row - ir) : 0;
			int hi = (row + ir < ih - 1) ? (row + ir) : (ih - 1);
			dst[(size_t)row * w + (size_t)col] = (float)(acc / (double)(hi - lo + 1));
			if (row + ir + 1 < ih) acc += (double)tmp[(size_t)(row + ir + 1) * w + (size_t)col];
			if (row - ir >= 0) acc -= (double)tmp[(size_t)(row - ir) * w + (size_t)col];
		}
	}
}

void
camera_portrait_refine_guided_matte(const uint8_t *guide_y, uint32_t gw, uint32_t gh,
    const uint8_t *coarse_mask, uint32_t mw, uint32_t mh,
    float *out_a, float *out_b, uint32_t radius, float eps)
{
	if (guide_y == NULL || coarse_mask == NULL || out_a == NULL || out_b == NULL ||
	    gw < 4u || gh < 4u || gw > CAM_PORTRAIT_MAX_GUIDE_DIM || gh > CAM_PORTRAIT_MAX_GUIDE_DIM ||
	    (uint64_t)gw * (uint64_t)gh > (uint64_t)CAM_PORTRAIT_MAX_GUIDE_PIXELS ||
	    mw < 2u || mh < 2u || mw > CAM_PORTRAIT_MAX_MASK_DIM || mh > CAM_PORTRAIT_MAX_MASK_DIM) {
		return;
	}
	if (radius < 1u) radius = 1u;
	if (radius > 16u) radius = 16u;
	if (!isfinite(eps) || eps < 1e-5f) eps = 0.0025f;

	const size_t n = (size_t)gw * gh;
	const size_t buf_bytes = n * 8u * sizeof(float);
	float *buf = (float *)portrait_alloc_bytes(buf_bytes);
	if (buf == NULL) {
		/* Graceful identity fallback: alpha = coarse_mask */
		upsample_mask_bilinear_f32(coarse_mask, mw, mh, out_b, gw, gh);
		memset(out_a, 0, n * sizeof(float));
		return;
	}
	float *I      = buf + n * 0u;
	float *p      = buf + n * 1u;
	float *mean_I = buf + n * 2u;
	float *mean_p = buf + n * 3u;
	float *corr_I = buf + n * 4u;
	float *corr_Ip = buf + n * 5u;
	float *a_raw  = buf + n * 6u;
	float *tmp    = buf + n * 7u;

	const float inv255 = 1.0f / 255.0f;
	for (size_t i = 0; i < n; i++) {
		I[i] = (float)guide_y[i] * inv255;
	}
	upsample_mask_bilinear_f32(coarse_mask, mw, mh, p, gw, gh);

	box_filter_f32(I, mean_I, tmp, gw, gh, radius);
	box_filter_f32(p, mean_p, tmp, gw, gh, radius);

	for (size_t i = 0; i < n; i++) {
		a_raw[i] = I[i] * I[i];
	}
	box_filter_f32(a_raw, corr_I, tmp, gw, gh, radius);

	for (size_t i = 0; i < n; i++) {
		a_raw[i] = I[i] * p[i];
	}
	box_filter_f32(a_raw, corr_Ip, tmp, gw, gh, radius);

	for (size_t i = 0; i < n; i++) {
		float var_I = corr_I[i] - mean_I[i] * mean_I[i];
		if (var_I < 0.0f) var_I = 0.0f;
		float cov_Ip = corr_Ip[i] - mean_I[i] * mean_p[i];
		float ai = cov_Ip / (var_I + eps);
		float bi = mean_p[i] - ai * mean_I[i];
		a_raw[i] = ai;
		corr_I[i] = bi; /* reuse corr_I as b_raw */
	}

	uint32_t r_avg = (radius > 3u) ? (radius / 2u) : radius;
	box_filter_f32(a_raw, out_a, tmp, gw, gh, r_avg);
	box_filter_f32(corr_I, out_b, tmp, gw, gh, r_avg);
	portrait_free_bytes(buf, buf_bytes);
}

struct guided_ycbcr_job_desc {
	const float *a;
	const float *b; /* NULL => filter(a); non-NULL => filter(a * b) */
	float       *dst;
};

struct guided_ycbcr_batch_ctx {
	const struct guided_ycbcr_job_desc *jobs;
	float                              *tmp_pool; /* PORTRAIT_MAX_THREADS * n */
	uint32_t                            gw;
	uint32_t                            gh;
	uint32_t                            radius;
};

static void
guided_ycbcr_box_worker(void *vctx, uint32_t tid, uint32_t j_start, uint32_t j_end)
{
	const struct guided_ycbcr_batch_ctx *c = (const struct guided_ycbcr_batch_ctx *)vctx;
	const size_t n = (size_t)c->gw * c->gh;
	float *tmp = c->tmp_pool + (size_t)tid * n;

	for (uint32_t j = j_start; j < j_end; j++) {
		const float *a = c->jobs[j].a;
		const float *b = c->jobs[j].b;
		float *dst = c->jobs[j].dst;
		if (b == NULL) {
			box_filter_f32(a, dst, tmp, c->gw, c->gh, c->radius);
		} else {
			/* box_filter_f32 reads src completely into tmp during horizontal pass,
			 * then writes dst in vertical pass -> dst-to-dst in-place is 100% alias-safe! */
			size_t i = 0;
#if CAM_PORTRAIT_NEON
			for (; i + 4u <= n; i += 4u) {
				vst1q_f32(dst + i, vmulq_f32(vld1q_f32(a + i), vld1q_f32(b + i)));
			}
#endif
			for (; i < n; i++) {
				dst[i] = a[i] * b[i];
			}
			box_filter_f32(dst, dst, tmp, c->gw, c->gh, c->radius);
		}
	}
}

struct guided_ycbcr_solve_ctx {
	float       *IY, *IU, *IV, *P;
	const float *mY, *mU, *mV, *mP;
	const float *vYY, *vYU, *vYV, *vUU, *vUV, *vVV;
	const float *cYP, *cUP, *cVP;
	float        eps;
	float        c_gain;
};

static void
guided_ycbcr_solve_worker(void *vctx, uint32_t tid, uint32_t i_start, uint32_t i_end)
{
	(void)tid;
	const struct guided_ycbcr_solve_ctx *c = (const struct guided_ycbcr_solve_ctx *)vctx;
	const float eps = c->eps;
	const float c_gain = c->c_gain;
	uint32_t i = i_start;

#if CAM_PORTRAIT_NEON
	const float32x4_t v_eps   = vdupq_n_f32(eps);
	const float32x4_t v_cgain = vdupq_n_f32(c_gain);
	const float32x4_t v_tiny  = vdupq_n_f32(1e-12f);
	const float32x4_t v_one   = vdupq_n_f32(1.0f);
	const float32x4_t v_zero  = vdupq_n_f32(0.0f);
	for (; i + 4u <= i_end; i += 4u) {
		float32x4_t my = vld1q_f32(c->mY + i);
		float32x4_t mu = vld1q_f32(c->mU + i);
		float32x4_t mv = vld1q_f32(c->mV + i);
		float32x4_t mp = vld1q_f32(c->mP + i);

		float32x4_t s00 = vaddq_f32(vsubq_f32(vld1q_f32(c->vYY + i), vmulq_f32(my, my)), v_eps);
		float32x4_t s01 = vsubq_f32(vld1q_f32(c->vYU + i), vmulq_f32(my, mu));
		float32x4_t s02 = vsubq_f32(vld1q_f32(c->vYV + i), vmulq_f32(my, mv));
		float32x4_t s11 = vaddq_f32(vsubq_f32(vld1q_f32(c->vUU + i), vmulq_f32(mu, mu)), v_eps);
		float32x4_t s12 = vsubq_f32(vld1q_f32(c->vUV + i), vmulq_f32(mu, mv));
		float32x4_t s22 = vaddq_f32(vsubq_f32(vld1q_f32(c->vVV + i), vmulq_f32(mv, mv)), v_eps);

		float32x4_t cy = vsubq_f32(vld1q_f32(c->cYP + i), vmulq_f32(my, mp));
		float32x4_t cu = vsubq_f32(vld1q_f32(c->cUP + i), vmulq_f32(mu, mp));
		float32x4_t cv = vsubq_f32(vld1q_f32(c->cVP + i), vmulq_f32(mv, mp));

		float32x4_t c00 = vsubq_f32(vmulq_f32(s11, s22), vmulq_f32(s12, s12));
		float32x4_t c01 = vsubq_f32(vmulq_f32(s12, s02), vmulq_f32(s01, s22));
		float32x4_t c02 = vsubq_f32(vmulq_f32(s01, s12), vmulq_f32(s11, s02));
		float32x4_t c11 = vsubq_f32(vmulq_f32(s00, s22), vmulq_f32(s02, s02));
		float32x4_t c12 = vsubq_f32(vmulq_f32(s01, s02), vmulq_f32(s00, s12));
		float32x4_t c22 = vsubq_f32(vmulq_f32(s00, s11), vmulq_f32(s01, s01));
		float32x4_t det = vaddq_f32(vaddq_f32(vmulq_f32(s00, c00), vmulq_f32(s01, c01)), vmulq_f32(s02, c02));

		uint32x4_t ok_det = vcgtq_f32(det, v_tiny);
		float32x4_t safe_det = vbslq_f32(ok_det, det, v_one);
		float32x4_t inv_det = vdivq_f32(v_one, safe_det);

		float32x4_t ay_3 = vmulq_f32(vaddq_f32(vaddq_f32(vmulq_f32(c00, cy), vmulq_f32(c01, cu)), vmulq_f32(c02, cv)), inv_det);
		float32x4_t au_3 = vmulq_f32(vaddq_f32(vaddq_f32(vmulq_f32(c01, cy), vmulq_f32(c11, cu)), vmulq_f32(c12, cv)), inv_det);
		float32x4_t av_3 = vmulq_f32(vaddq_f32(vaddq_f32(vmulq_f32(c02, cy), vmulq_f32(c12, cu)), vmulq_f32(c22, cv)), inv_det);
		float32x4_t ay_fb = vdivq_f32(cy, vmaxq_f32(s00, v_eps));

		float32x4_t ay_v = vbslq_f32(ok_det, ay_3, ay_fb);
		float32x4_t au_v = vbslq_f32(ok_det, au_3, v_zero);
		float32x4_t av_v = vbslq_f32(ok_det, av_3, v_zero);
		float32x4_t b_v  = vsubq_f32(mp, vaddq_f32(vaddq_f32(vmulq_f32(ay_v, my), vmulq_f32(au_v, mu)), vmulq_f32(av_v, mv)));

		vst1q_f32(c->IY + i, ay_v);
		vst1q_f32(c->IU + i, vmulq_f32(au_v, v_cgain));
		vst1q_f32(c->IV + i, vmulq_f32(av_v, v_cgain));
		vst1q_f32(c->P  + i, b_v);
	}
#endif
	for (; i < i_end; i++) {
		float s00 = c->vYY[i] - c->mY[i] * c->mY[i] + eps;
		float s01 = c->vYU[i] - c->mY[i] * c->mU[i];
		float s02 = c->vYV[i] - c->mY[i] * c->mV[i];
		float s11 = c->vUU[i] - c->mU[i] * c->mU[i] + eps;
		float s12 = c->vUV[i] - c->mU[i] * c->mV[i];
		float s22 = c->vVV[i] - c->mV[i] * c->mV[i] + eps;

		float cy = c->cYP[i] - c->mY[i] * c->mP[i];
		float cu = c->cUP[i] - c->mU[i] * c->mP[i];
		float cv = c->cVP[i] - c->mV[i] * c->mP[i];

		float c00 = s11 * s22 - s12 * s12;
		float c01 = s12 * s02 - s01 * s22;
		float c02 = s01 * s12 - s11 * s02;
		float c11 = s00 * s22 - s02 * s02;
		float c12 = s01 * s02 - s00 * s12;
		float c22 = s00 * s11 - s01 * s01;
		float det = s00 * c00 + s01 * c01 + s02 * c02;

		float ay_v = 0.0f, au_v = 0.0f, av_v = 0.0f;
		if (det > 1e-12f) {
			float inv_det = 1.0f / det;
			ay_v = (c00 * cy + c01 * cu + c02 * cv) * inv_det;
			au_v = (c01 * cy + c11 * cu + c12 * cv) * inv_det;
			av_v = (c02 * cy + c12 * cu + c22 * cv) * inv_det;
		} else {
			ay_v = cy / (s00 > eps ? s00 : eps);
		}
		float b_v = c->mP[i] - (ay_v * c->mY[i] + au_v * c->mU[i] + av_v * c->mV[i]);
		c->IY[i] = ay_v;
		c->IU[i] = au_v * c_gain;
		c->IV[i] = av_v * c_gain;
		c->P[i]  = b_v;
	}
}

void
camera_portrait_refine_guided_matte_ycbcr(const uint8_t *guide_y, const uint8_t *guide_u,
    const uint8_t *guide_v, uint32_t gw, uint32_t gh,
    const uint8_t *coarse_mask, uint32_t mw, uint32_t mh,
    float *out_ay, float *out_au, float *out_av, float *out_b,
    uint32_t radius, float eps)
{
	if (guide_y == NULL || coarse_mask == NULL ||
	    out_ay == NULL || out_au == NULL || out_av == NULL || out_b == NULL ||
	    gw < 4u || gh < 4u || gw > CAM_PORTRAIT_MAX_GUIDE_DIM || gh > CAM_PORTRAIT_MAX_GUIDE_DIM ||
	    (uint64_t)gw * (uint64_t)gh > (uint64_t)CAM_PORTRAIT_MAX_GUIDE_PIXELS ||
	    mw < 2u || mh < 2u || mw > CAM_PORTRAIT_MAX_MASK_DIM || mh > CAM_PORTRAIT_MAX_MASK_DIM) {
		return;
	}
	if (guide_u == NULL || guide_v == NULL) {
		memset(out_au, 0, (size_t)gw * gh * sizeof(float));
		memset(out_av, 0, (size_t)gw * gh * sizeof(float));
		camera_portrait_refine_guided_matte(guide_y, gw, gh, coarse_mask, mw, mh,
		    out_ay, out_b, radius, eps);
		return;
	}
	if (radius < 1u) radius = 1u;
	if (radius > 16u) radius = 16u;
	if (!isfinite(eps) || eps < 1e-5f) eps = 0.0015f;

	const size_t n = (size_t)gw * gh;
	/* 16 working planes + PORTRAIT_MAX_THREADS (4) per-thread scratch planes (freed before bokeh!) */
	const size_t buf_bytes = n * (16u + PORTRAIT_MAX_THREADS) * sizeof(float);
	float *buf = (float *)portrait_alloc_bytes(buf_bytes);
	if (buf == NULL) {
		memset(out_au, 0, n * sizeof(float));
		memset(out_av, 0, n * sizeof(float));
		camera_portrait_refine_guided_matte(guide_y, gw, gh, coarse_mask, mw, mh,
		    out_ay, out_b, radius, eps);
		return;
	}
	float *IY       = buf + n *  0u;
	float *IU       = buf + n *  1u;
	float *IV       = buf + n *  2u;
	float *P        = buf + n *  3u;
	float *mY       = buf + n *  4u;
	float *mU       = buf + n *  5u;
	float *mV       = buf + n *  6u;
	float *mP       = buf + n *  7u;
	float *vYY      = buf + n *  8u;
	float *vYU      = buf + n *  9u;
	float *vYV      = buf + n * 10u;
	float *vUU      = buf + n * 11u;
	float *vUV      = buf + n * 12u;
	float *vVV      = buf + n * 13u;
	float *cYP      = buf + n * 14u;
	float *cUP      = buf + n * 15u;
	float *tmp_pool = buf + n * 16u;

	/* Scale chroma channels by 1.5x so iso-luma color contours carry equal weight to luma edges. */
	const float inv255 = 1.0f / 255.0f;
	const float c_gain = 1.5f;
	const float c_scale = c_gain * inv255;
	for (size_t i = 0; i < n; i++) {
		IY[i] = (float)guide_y[i] * inv255;
		IU[i] = ((float)guide_u[i] - 128.0f) * c_scale;
		IV[i] = ((float)guide_v[i] - 128.0f) * c_scale;
	}
	upsample_mask_bilinear_f32(coarse_mask, mw, mh, P, gw, gh);

	/* 1. All 13 mean/covariance box filters are mutually independent -> single 4-thread dispatch! */
	const struct guided_ycbcr_job_desc cov_jobs[13] = {
		{ IY, NULL, mY     },
		{ IU, NULL, mU     },
		{ IV, NULL, mV     },
		{ P,  NULL, mP     },
		{ IY, IY,   vYY    },
		{ IY, IU,   vYU    },
		{ IY, IV,   vYV    },
		{ IU, IU,   vUU    },
		{ IU, IV,   vUV    },
		{ IV, IV,   vVV    },
		{ IY, P,    cYP    },
		{ IU, P,    cUP    },
		{ IV, P,    out_av }, /* temporary cVP storage before final smoothing */
	};
	struct guided_ycbcr_batch_ctx cov_ctx = { cov_jobs, tmp_pool, gw, gh, radius };
	portrait_parallel_run(13u, 1u, guided_ycbcr_box_worker, &cov_ctx);

	/* 2. Exact 3x3 symmetric SPD Cramer solve across 4 disjoint slices */
	struct guided_ycbcr_solve_ctx solve_ctx = {
		IY, IU, IV, P, mY, mU, mV, mP,
		vYY, vYU, vYV, vUU, vUV, vVV, cYP, cUP, out_av,
		eps, c_gain
	};
	portrait_parallel_run((uint32_t)n, 8192u, guided_ycbcr_solve_worker, &solve_ctx);

	/* 3. Final 4 coefficient smoothing passes in parallel */
	uint32_t r_avg = (radius > 3u) ? (radius / 2u) : radius;
	const struct guided_ycbcr_job_desc fin_jobs[4] = {
		{ IY, NULL, out_ay },
		{ IU, NULL, out_au },
		{ IV, NULL, out_av },
		{ P,  NULL, out_b  },
	};
	struct guided_ycbcr_batch_ctx fin_ctx = { fin_jobs, tmp_pool, gw, gh, r_avg };
	portrait_parallel_run(4u, 1u, guided_ycbcr_box_worker, &fin_ctx);
	portrait_free_bytes(buf, buf_bytes);
}

/* ---- Step 3: Foreground-Excluded Two-Layer Optical Circular-Disk Bokeh Renderer ------------------- */

struct disk_tap {
	int8_t dx;
	int8_t dy;
	float  w;
};

static uint32_t
build_circular_disk(struct disk_tap *taps, uint32_t max_taps, float radius)
{
	if (taps == NULL || max_taps == 0u) {
		return 0u;
	}
	if (max_taps > CAM_PORTRAIT_MAX_DISK_TAPS) {
		max_taps = CAM_PORTRAIT_MAX_DISK_TAPS;
	}
	radius = clampf_p(radius, 0.0f, 4.0f);
	int ir = (int)ceilf(radius);
	uint32_t cnt = 0u;
	float wsum = 0.0f;
	for (int dy = -ir; dy <= ir; dy++) {
		for (int dx = -ir; dx <= ir; dx++) {
			float d = sqrtf((float)(dx * dx + dy * dy));
			float w = clampf_p(radius + 0.5f - d, 0.0f, 1.0f);
			if (w > 0.01f && cnt < max_taps) {
				taps[cnt].dx = (int8_t)dx;
				taps[cnt].dy = (int8_t)dy;
				taps[cnt].w = w;
				wsum += w;
				cnt++;
			}
		}
	}
	if (wsum > 0.0f) {
		float inv = 1.0f / wsum;
		for (uint32_t i = 0u; i < cnt; i++) {
			taps[i].w *= inv;
		}
	}
	return cnt;
}

/*
 * Interleaved float4 AoS (wy, wu, wv, ww) normalized circular-disk bokeh convolution.
 * Wave 9 4-pixel horizontal unroll breaks the 4-cycle FMA latency dependency chain:
 *   - ARM64 NEON: 4 independent float32x4_t accumulators (acc0..acc3) load 1 contiguous 64B cache line
 *     per tap (vld1q_f32 + vfmaq_f32) -> 4-wide register transpose -> exact IEEE-754 vdivq_f32 (0-LSB!)
 *   - x86_64 / scalar fallback: identical 4-pixel tap-order unroll saturating SSE/AVX FMA ports.
 */
static void
convolve_disk_normalized_aos_rows(const float *xyzw,
    const uint8_t *raw_y, const uint8_t *raw_u, const uint8_t *raw_v,
    uint8_t *out_y, uint8_t *out_u, uint8_t *out_v,
    uint32_t w, uint32_t h, const struct disk_tap *taps, uint32_t ntaps,
    uint32_t r_start, uint32_t r_end)
{
	if (xyzw == NULL || raw_y == NULL || raw_u == NULL || raw_v == NULL ||
	    out_y == NULL || out_u == NULL || out_v == NULL || taps == NULL ||
	    w == 0u || h == 0u || w > CAM_PORTRAIT_MAX_GUIDE_DIM || h > CAM_PORTRAIT_MAX_GUIDE_DIM ||
	    r_start >= r_end || r_end > h || ntaps == 0u) {
		return;
	}
	if (ntaps > CAM_PORTRAIT_MAX_DISK_TAPS) {
		ntaps = CAM_PORTRAIT_MAX_DISK_TAPS;
	}
	const int iw = (int)w;
	const int ih = (int)h;
	int max_r = 0;
	int32_t tap_off4[CAM_PORTRAIT_MAX_DISK_TAPS];
	float tap_w[CAM_PORTRAIT_MAX_DISK_TAPS];
	for (uint32_t t = 0u; t < ntaps; t++) {
		int ax = taps[t].dx < 0 ? -taps[t].dx : taps[t].dx;
		int ay = taps[t].dy < 0 ? -taps[t].dy : taps[t].dy;
		if (ax > max_r) max_r = ax;
		if (ay > max_r) max_r = ay;
		tap_off4[t] = ((int32_t)taps[t].dy * iw + (int32_t)taps[t].dx) * 4;
		tap_w[t] = taps[t].w;
	}

	const int inner_lo = (max_r < iw) ? max_r : iw;
	const int inner_hi = (iw - max_r > inner_lo) ? (iw - max_r) : inner_lo;
#if CAM_PORTRAIT_NEON
	const float32x4_t v_one   = vdupq_n_f32(1.0f);
	const float32x4_t v_half  = vdupq_n_f32(0.5f);
	const float32x4_t v_1285  = vdupq_n_f32(128.5f);
	const float32x4_t v_minw  = vdupq_n_f32(1e-3f);
	const int32x4_t   v_z0    = vdupq_n_s32(0);
	const int32x4_t   v_255   = vdupq_n_s32(255);
#endif

	for (int r = (int)r_start; r < (int)r_end; r++) {
		bool r_in = (r >= max_r && r < ih - max_r);
		size_t row_base = (size_t)r * w;
		int c = 0;

		if (r_in && inner_hi > inner_lo) {
			/* Left border [0 .. inner_lo) */
			for (; c < inner_lo; c++) {
				size_t oidx = row_base + (size_t)c;
				float sy = 0.0f, su = 0.0f, sv = 0.0f, sw = 0.0f;
				for (uint32_t t = 0u; t < ntaps; t++) {
					int nr = r + (int)taps[t].dy;
					int nc = c + (int)taps[t].dx;
					if (nc < 0) nc = 0; else if (nc >= iw) nc = iw - 1;
					const float *p = xyzw + ((size_t)nr * w + (size_t)nc) * 4u;
					float tw = tap_w[t];
					sy += tw * p[0]; su += tw * p[1]; sv += tw * p[2]; sw += tw * p[3];
				}
				if (sw > 1e-3f) {
					float inv = 1.0f / sw;
					out_y[oidx] = clamp_u8_p((int)(sy * inv + 0.5f));
					out_u[oidx] = clamp_u8_p((int)(128.0f + su * inv + 0.5f));
					out_v[oidx] = clamp_u8_p((int)(128.0f + sv * inv + 0.5f));
				} else {
					out_y[oidx] = raw_y[oidx]; out_u[oidx] = raw_u[oidx]; out_v[oidx] = raw_v[oidx];
				}
			}

			/* Fast interior 4-pixel unrolled vector core [inner_lo .. inner_hi - 4] */
			for (; c + 4 <= inner_hi; c += 4) {
				size_t oidx = row_base + (size_t)c;
				const float *base = xyzw + oidx * 4u;
#if CAM_PORTRAIT_NEON
				float32x4_t a0 = vdupq_n_f32(0.0f);
				float32x4_t a1 = vdupq_n_f32(0.0f);
				float32x4_t a2 = vdupq_n_f32(0.0f);
				float32x4_t a3 = vdupq_n_f32(0.0f);
				for (uint32_t t = 0u; t < ntaps; t++) {
					const float *p = base + tap_off4[t];
					float32x4_t vtw = vdupq_n_f32(tap_w[t]);
					a0 = vfmaq_f32(a0, vld1q_f32(p +  0), vtw);
					a1 = vfmaq_f32(a1, vld1q_f32(p +  4), vtw);
					a2 = vfmaq_f32(a2, vld1q_f32(p +  8), vtw);
					a3 = vfmaq_f32(a3, vld1q_f32(p + 12), vtw);
				}
				/* Pure-register 4x4 transpose: a0..a3 [y,u,v,w] -> v_sy, v_su, v_sv, v_sw */
				float32x4_t t0 = vtrn1q_f32(a0, a1);
				float32x4_t t1 = vtrn2q_f32(a0, a1);
				float32x4_t t2 = vtrn1q_f32(a2, a3);
				float32x4_t t3 = vtrn2q_f32(a2, a3);
				float32x4_t v_sy = vcombine_f32(vget_low_f32(t0),  vget_low_f32(t2));
				float32x4_t v_su = vcombine_f32(vget_low_f32(t1),  vget_low_f32(t3));
				float32x4_t v_sv = vcombine_f32(vget_high_f32(t0), vget_high_f32(t2));
				float32x4_t v_sw = vcombine_f32(vget_high_f32(t1), vget_high_f32(t3));

				uint32x4_t ok_w = vcgtq_f32(v_sw, v_minw);
				float32x4_t safe_w = vbslq_f32(ok_w, v_sw, v_one);
				float32x4_t v_inv  = vdivq_f32(v_one, safe_w);

				int32x4_t iy = vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(vmulq_f32(v_sy, v_inv), v_half)), v_z0), v_255);
				int32x4_t iu = vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(vmulq_f32(v_su, v_inv), v_1285)), v_z0), v_255);
				int32x4_t iv = vminq_s32(vmaxq_s32(vcvtq_s32_f32(vaddq_f32(vmulq_f32(v_sv, v_inv), v_1285)), v_z0), v_255);

				uint32_t m0 = vgetq_lane_u32(ok_w, 0), m1 = vgetq_lane_u32(ok_w, 1);
				uint32_t m2 = vgetq_lane_u32(ok_w, 2), m3 = vgetq_lane_u32(ok_w, 3);
				out_y[oidx + 0u] = m0 ? (uint8_t)vgetq_lane_s32(iy, 0) : raw_y[oidx + 0u];
				out_u[oidx + 0u] = m0 ? (uint8_t)vgetq_lane_s32(iu, 0) : raw_u[oidx + 0u];
				out_v[oidx + 0u] = m0 ? (uint8_t)vgetq_lane_s32(iv, 0) : raw_v[oidx + 0u];
				out_y[oidx + 1u] = m1 ? (uint8_t)vgetq_lane_s32(iy, 1) : raw_y[oidx + 1u];
				out_u[oidx + 1u] = m1 ? (uint8_t)vgetq_lane_s32(iu, 1) : raw_u[oidx + 1u];
				out_v[oidx + 1u] = m1 ? (uint8_t)vgetq_lane_s32(iv, 1) : raw_v[oidx + 1u];
				out_y[oidx + 2u] = m2 ? (uint8_t)vgetq_lane_s32(iy, 2) : raw_y[oidx + 2u];
				out_u[oidx + 2u] = m2 ? (uint8_t)vgetq_lane_s32(iu, 2) : raw_u[oidx + 2u];
				out_v[oidx + 2u] = m2 ? (uint8_t)vgetq_lane_s32(iv, 2) : raw_v[oidx + 2u];
				out_y[oidx + 3u] = m3 ? (uint8_t)vgetq_lane_s32(iy, 3) : raw_y[oidx + 3u];
				out_u[oidx + 3u] = m3 ? (uint8_t)vgetq_lane_s32(iu, 3) : raw_u[oidx + 3u];
				out_v[oidx + 3u] = m3 ? (uint8_t)vgetq_lane_s32(iv, 3) : raw_v[oidx + 3u];
#else
				float a00 = 0.0f, a01 = 0.0f, a02 = 0.0f, a03 = 0.0f;
				float a10 = 0.0f, a11 = 0.0f, a12 = 0.0f, a13 = 0.0f;
				float a20 = 0.0f, a21 = 0.0f, a22 = 0.0f, a23 = 0.0f;
				float a30 = 0.0f, a31 = 0.0f, a32 = 0.0f, a33 = 0.0f;
				for (uint32_t t = 0u; t < ntaps; t++) {
					const float *p = base + tap_off4[t];
					float tw = tap_w[t];
					a00 += tw * p[ 0]; a01 += tw * p[ 1]; a02 += tw * p[ 2]; a03 += tw * p[ 3];
					a10 += tw * p[ 4]; a11 += tw * p[ 5]; a12 += tw * p[ 6]; a13 += tw * p[ 7];
					a20 += tw * p[ 8]; a21 += tw * p[ 9]; a22 += tw * p[10]; a23 += tw * p[11];
					a30 += tw * p[12]; a31 += tw * p[13]; a32 += tw * p[14]; a33 += tw * p[15];
				}
				const float sy4[4] = { a00, a10, a20, a30 };
				const float su4[4] = { a01, a11, a21, a31 };
				const float sv4[4] = { a02, a12, a22, a32 };
				const float sw4[4] = { a03, a13, a23, a33 };
				for (uint32_t k = 0u; k < 4u; k++) {
					if (sw4[k] > 1e-3f) {
						float inv = 1.0f / sw4[k];
						out_y[oidx + k] = clamp_u8_p((int)(sy4[k] * inv + 0.5f));
						out_u[oidx + k] = clamp_u8_p((int)(128.0f + su4[k] * inv + 0.5f));
						out_v[oidx + k] = clamp_u8_p((int)(128.0f + sv4[k] * inv + 0.5f));
					} else {
						out_y[oidx + k] = raw_y[oidx + k];
						out_u[oidx + k] = raw_u[oidx + k];
						out_v[oidx + k] = raw_v[oidx + k];
					}
				}
#endif
			}

			/* Interior tail [c .. inner_hi) */
			for (; c < inner_hi; c++) {
				size_t oidx = row_base + (size_t)c;
				const float *base = xyzw + oidx * 4u;
				float sy, su, sv, sw;
#if CAM_PORTRAIT_NEON
				float32x4_t acc = vdupq_n_f32(0.0f);
				for (uint32_t t = 0u; t < ntaps; t++) {
					acc = vfmaq_n_f32(acc, vld1q_f32(base + tap_off4[t]), tap_w[t]);
				}
				sy = vgetq_lane_f32(acc, 0); su = vgetq_lane_f32(acc, 1);
				sv = vgetq_lane_f32(acc, 2); sw = vgetq_lane_f32(acc, 3);
#else
				sy = 0.0f; su = 0.0f; sv = 0.0f; sw = 0.0f;
				for (uint32_t t = 0u; t < ntaps; t++) {
					const float *p = base + tap_off4[t];
					float tw = tap_w[t];
					sy += tw * p[0]; su += tw * p[1]; sv += tw * p[2]; sw += tw * p[3];
				}
#endif
				if (sw > 1e-3f) {
					float inv = 1.0f / sw;
					out_y[oidx] = clamp_u8_p((int)(sy * inv + 0.5f));
					out_u[oidx] = clamp_u8_p((int)(128.0f + su * inv + 0.5f));
					out_v[oidx] = clamp_u8_p((int)(128.0f + sv * inv + 0.5f));
				} else {
					out_y[oidx] = raw_y[oidx]; out_u[oidx] = raw_u[oidx]; out_v[oidx] = raw_v[oidx];
				}
			}
		}

		/* Right border (or entire top/bottom border rows) */
		for (; c < iw; c++) {
			size_t oidx = row_base + (size_t)c;
			float sy = 0.0f, su = 0.0f, sv = 0.0f, sw = 0.0f;
			for (uint32_t t = 0u; t < ntaps; t++) {
				int nr = r + (int)taps[t].dy;
				int nc = c + (int)taps[t].dx;
				if (nr < 0) nr = 0;
				else if (nr >= ih) nr = ih - 1;
				if (nc < 0) nc = 0;
				else if (nc >= iw) nc = iw - 1;
				const float *p = xyzw + ((size_t)nr * w + (size_t)nc) * 4u;
				float tw = tap_w[t];
				sy += tw * p[0];
				su += tw * p[1];
				sv += tw * p[2];
				sw += tw * p[3];
			}
			if (sw > 1e-3f) {
				float inv = 1.0f / sw;
				out_y[oidx] = clamp_u8_p((int)(sy * inv + 0.5f));
				out_u[oidx] = clamp_u8_p((int)(128.0f + su * inv + 0.5f));
				out_v[oidx] = clamp_u8_p((int)(128.0f + sv * inv + 0.5f));
			} else {
				out_y[oidx] = raw_y[oidx];
				out_u[oidx] = raw_u[oidx];
				out_v[oidx] = raw_v[oidx];
			}
		}
	}
}

struct disk_dual_ctx {
	const float           *xyzw;
	const uint8_t         *raw_y, *raw_u, *raw_v;
	uint8_t               *mid_y, *mid_u, *mid_v;
	uint8_t               *far_y, *far_u, *far_v;
	uint32_t               w, h;
	const struct disk_tap *mid_taps;
	uint32_t               n_mid;
	const struct disk_tap *far_taps;
	uint32_t               n_far;
};

static void
convolve_disk_dual_worker(void *vctx, uint32_t tid, uint32_t r_start, uint32_t r_end)
{
	(void)tid;
	const struct disk_dual_ctx *c = (const struct disk_dual_ctx *)vctx;
	convolve_disk_normalized_aos_rows(c->xyzw, c->raw_y, c->raw_u, c->raw_v,
	    c->mid_y, c->mid_u, c->mid_v, c->w, c->h, c->mid_taps, c->n_mid, r_start, r_end);
	convolve_disk_normalized_aos_rows(c->xyzw, c->raw_y, c->raw_u, c->raw_v,
	    c->far_y, c->far_u, c->far_v, c->w, c->h, c->far_taps, c->n_far, r_start, r_end);
}

/* 2-pass Chamfer foreground distance map -> smooth optical depth-of-field CoC falloff [0..255] */
static void
build_distance_coc_map(const uint8_t *fg_bin, uint8_t *coc_out, uint32_t w, uint32_t h)
{
	if (fg_bin == NULL || coc_out == NULL || w == 0u || h == 0u ||
	    (uint64_t)w * (uint64_t)h > (uint64_t)CAM_PORTRAIT_MAX_GUIDE_PIXELS) {
		return;
	}
	const size_t n = (size_t)w * h;
	const size_t dist_bytes = n * sizeof(uint16_t);
	uint16_t *dist = (uint16_t *)portrait_alloc_bytes(dist_bytes);
	if (dist == NULL) {
		memset(coc_out, 255, n);
		return;
	}
	const uint16_t INF16 = 30000u;
	for (size_t i = 0; i < n; i++) {
		dist[i] = fg_bin[i] ? 0u : INF16;
	}
	/* Forward pass (3-4 Chamfer: orthogonal +3, diagonal +4) */
	for (uint32_t r = 0u; r < h; r++) {
		for (uint32_t c = 0u; c < w; c++) {
			size_t idx = (size_t)r * w + c;
			uint16_t d = dist[idx];
			if (d == 0u) continue;
			if (c > 0u) {
				uint16_t v = (uint16_t)(dist[idx - 1u] + 3u);
				if (v < d) d = v;
			}
			if (r > 0u) {
				uint16_t v = (uint16_t)(dist[idx - w] + 3u);
				if (v < d) d = v;
				if (c > 0u) {
					uint16_t vd = (uint16_t)(dist[idx - w - 1u] + 4u);
					if (vd < d) d = vd;
				}
				if (c + 1u < w) {
					uint16_t vd = (uint16_t)(dist[idx - w + 1u] + 4u);
					if (vd < d) d = vd;
				}
			}
			dist[idx] = d;
		}
	}
	/* Backward pass */
	for (int r = (int)h - 1; r >= 0; r--) {
		for (int c = (int)w - 1; c >= 0; c--) {
			size_t idx = (size_t)r * w + (size_t)c;
			uint16_t d = dist[idx];
			if (d == 0u) continue;
			if (c + 1 < (int)w) {
				uint16_t v = (uint16_t)(dist[idx + 1u] + 3u);
				if (v < d) d = v;
			}
			if (r + 1 < (int)h) {
				uint16_t v = (uint16_t)(dist[idx + w] + 3u);
				if (v < d) d = v;
				if (c + 1 < (int)w) {
					uint16_t vd = (uint16_t)(dist[idx + w + 1u] + 4u);
					if (vd < d) d = vd;
				}
				if (c > 0) {
					uint16_t vd = (uint16_t)(dist[idx + w - 1u] + 4u);
					if (vd < d) d = vd;
				}
			}
			dist[idx] = d;
		}
	}

	/* Map distance [0 .. ~7% of min(w,h)] smoothly to [0.25 .. 1.0] (B_mid -> B_far optical falloff) */
	float max_d = fmaxf(9.0f, 0.07f * (float)(w < h ? w : h) * 3.0f);
	float inv_max = 1.0f / max_d;
	for (size_t i = 0; i < n; i++) {
		float t = clampf_p((float)dist[i] * inv_max, 0.0f, 1.0f);
		float s = 0.25f + 0.75f * (t * t * (3.0f - 2.0f * t));
		coc_out[i] = (uint8_t)(s * 255.0f + 0.5f);
	}
	portrait_free_bytes(dist, dist_bytes);
}

struct coord_lut {
	uint16_t i0;
	uint16_t i1;
	uint16_t w_q8; /* [0..256] */
};

static void
build_coord_lut(struct coord_lut *lut, uint32_t dst_len, uint32_t src_len)
{
	if (lut == NULL || dst_len == 0u || src_len == 0u || src_len > 65535u) {
		return;
	}
	for (uint32_t i = 0u; i < dst_len; i++) {
		float f = (((float)i + 0.5f) * (float)src_len) / (float)dst_len - 0.5f;
		f = clampf_p(f, 0.0f, (float)(src_len - 1u));
		uint32_t i0 = (uint32_t)f;
		uint32_t i1 = (i0 + 1u < src_len) ? (i0 + 1u) : (src_len - 1u);
		uint32_t wq = (uint32_t)((f - (float)i0) * 256.0f + 0.5f);
		if (wq > 256u) wq = 256u;
		lut[i].i0 = (uint16_t)i0;
		lut[i].i1 = (uint16_t)i1;
		lut[i].w_q8 = (uint16_t)wq;
	}
}

static inline uint32_t
bilerp_u8_q8(const uint8_t *r0, const uint8_t *r1, const struct coord_lut *cx, uint32_t wy_q8)
{
	uint32_t wx = cx->w_q8;
	uint32_t iwx = 256u - wx;
	uint32_t top = (r0[cx->i0] * iwx + r0[cx->i1] * wx + 128u) >> 8;
	uint32_t bot = (r1[cx->i0] * iwx + r1[cx->i1] * wx + 128u) >> 8;
	return (top * (256u - wy_q8) + bot * wy_q8 + 128u) >> 8;
}

static inline float
bilerp_f32_q8(const float *r0, const float *r1, const struct coord_lut *cx, float wy)
{
	float wx = (float)cx->w_q8 * (1.0f / 256.0f);
	float top = r0[cx->i0] * (1.0f - wx) + r0[cx->i1] * wx;
	float bot = r1[cx->i0] * (1.0f - wx) + r1[cx->i1] * wx;
	return top * (1.0f - wy) + bot * wy;
}

struct portrait_comp_ctx {
	uint8_t                *y;
	size_t                  y_stride;
	uint8_t                *uv;
	size_t                  uv_stride;
	uint32_t                width, height;
	uint32_t                gw, dw;
	const float            *gay, *gau, *gav, *gb;
	const uint8_t          *mid_y, *mid_u, *mid_v;
	const uint8_t          *far_y, *far_u, *far_v;
	const uint8_t          *coc_map;
	const struct coord_lut *gx_lut, *gy_lut;
	const struct coord_lut *bx_lut, *by_lut;
	float                   focus_cy;
	float                   strength;
};

static void
portrait_comp_2x2_worker(void *vctx, uint32_t tid, uint32_t ur_start, uint32_t ur_end)
{
	(void)tid;
	const struct portrait_comp_ctx *p = (const struct portrait_comp_ctx *)vctx;
	const uint32_t width  = p->width;
	const uint32_t height = p->height;
	const uint32_t gw     = p->gw;
	const uint32_t dw     = p->dw;
	const uint32_t uv_w   = width / 2u;
	const float inv_h     = 1.0f / (float)height;
	const float a_scale   = 65536.0f / (255.0f * 0.84f);
	const float b_scale   = 65536.0f / 0.84f;

	int32_t stack_q16[384u * 4u];
	int32_t *heap_q16 = NULL;
	size_t heap_q16_bytes = 0u;
	int32_t *row_q16 = stack_q16;
	if (gw > 384u) {
		heap_q16_bytes = (size_t)gw * 4u * sizeof(int32_t);
		heap_q16 = (int32_t *)portrait_alloc_bytes(heap_q16_bytes);
		if (heap_q16 == NULL) {
			return;
		}
		row_q16 = heap_q16;
	}

#if CAM_PORTRAIT_NEON
	const float32x4_t v_lo12   = vdupq_n_f32(-12.0f);
	const float32x4_t v_hi12   = vdupq_n_f32(12.0f);
	const float32x4_t v_ascale = vdupq_n_f32(a_scale);
	const float32x4_t v_bscale = vdupq_n_f32(b_scale);
	const float32x4_t v_boff   = vdupq_n_f32(0.08f);
#endif

	for (uint32_t ur = ur_start; ur < ur_end; ur++) {
		uint32_t r0 = ur * 2u;
		uint32_t r1 = (r0 + 1u < height) ? (r0 + 1u) : (height - 1u);
		uint8_t *yr0 = p->y + (size_t)r0 * p->y_stride;
		uint8_t *yr1 = p->y + (size_t)r1 * p->y_stride;
		uint8_t *cr  = p->uv + (size_t)ur * p->uv_stride;

		size_t g0_off = (size_t)p->gy_lut[r0].i0 * gw;
		size_t g1_off = (size_t)p->gy_lut[r0].i1 * gw;
		float gwy  = (float)p->gy_lut[r0].w_q8 * (1.0f / 256.0f);
		float igwy = 1.0f - gwy;
		uint32_t g = 0u;
#if CAM_PORTRAIT_NEON
		for (; g + 4u <= gw; g += 4u) {
			float32x4_t ayv = vaddq_f32(vmulq_n_f32(vld1q_f32(p->gay + g0_off + g), igwy),
			    vmulq_n_f32(vld1q_f32(p->gay + g1_off + g), gwy));
			float32x4_t auv = vaddq_f32(vmulq_n_f32(vld1q_f32(p->gau + g0_off + g), igwy),
			    vmulq_n_f32(vld1q_f32(p->gau + g1_off + g), gwy));
			float32x4_t avv = vaddq_f32(vmulq_n_f32(vld1q_f32(p->gav + g0_off + g), igwy),
			    vmulq_n_f32(vld1q_f32(p->gav + g1_off + g), gwy));
			float32x4_t bv  = vaddq_f32(vmulq_n_f32(vld1q_f32(p->gb  + g0_off + g), igwy),
			    vmulq_n_f32(vld1q_f32(p->gb  + g1_off + g), gwy));
			ayv = vminq_f32(vmaxq_f32(ayv, v_lo12), v_hi12);
			auv = vminq_f32(vmaxq_f32(auv, v_lo12), v_hi12);
			avv = vminq_f32(vmaxq_f32(avv, v_lo12), v_hi12);
			bv  = vminq_f32(vmaxq_f32(bv,  v_lo12), v_hi12);
			int32x4x4_t q4;
			q4.val[0] = vcvtq_s32_f32(vmulq_f32(ayv, v_ascale));
			q4.val[1] = vcvtq_s32_f32(vmulq_f32(auv, v_ascale));
			q4.val[2] = vcvtq_s32_f32(vmulq_f32(avv, v_ascale));
			q4.val[3] = vcvtq_s32_f32(vmulq_f32(vsubq_f32(bv, v_boff), v_bscale));
			vst4q_s32(row_q16 + (size_t)g * 4u, q4);
		}
#endif
		for (; g < gw; g++) {
			float ayv = clampf_p(p->gay[g0_off + g] * igwy + p->gay[g1_off + g] * gwy, -12.0f, 12.0f);
			float auv = clampf_p(p->gau[g0_off + g] * igwy + p->gau[g1_off + g] * gwy, -12.0f, 12.0f);
			float avv = clampf_p(p->gav[g0_off + g] * igwy + p->gav[g1_off + g] * gwy, -12.0f, 12.0f);
			float bv  = clampf_p(p->gb[g0_off + g]  * igwy + p->gb[g1_off + g]  * gwy, -12.0f, 12.0f);
			int32_t *dst4 = row_q16 + (size_t)g * 4u;
			dst4[0] = (int32_t)(ayv * a_scale);
			dst4[1] = (int32_t)(auv * a_scale);
			dst4[2] = (int32_t)(avv * a_scale);
			dst4[3] = (int32_t)((bv - 0.08f) * b_scale);
		}

		uint32_t by0  = p->by_lut[r0].i0, by1  = p->by_lut[r0].i1, bwy0 = p->by_lut[r0].w_q8;
		uint32_t by0b = p->by_lut[r1].i0, by1b = p->by_lut[r1].i1, bwy1 = p->by_lut[r1].w_q8;
		const uint8_t *my0  = p->mid_y + (size_t)by0  * dw, *my1  = p->mid_y + (size_t)by1  * dw;
		const uint8_t *fy0  = p->far_y + (size_t)by0  * dw, *fy1  = p->far_y + (size_t)by1  * dw;
		const uint8_t *my0b = p->mid_y + (size_t)by0b * dw, *my1b = p->mid_y + (size_t)by1b * dw;
		const uint8_t *fy0b = p->far_y + (size_t)by0b * dw, *fy1b = p->far_y + (size_t)by1b * dw;
		const uint8_t *mu0  = p->mid_u + (size_t)by0  * dw, *mu1  = p->mid_u + (size_t)by1  * dw;
		const uint8_t *mv0  = p->mid_v + (size_t)by0  * dw, *mv1  = p->mid_v + (size_t)by1  * dw;
		const uint8_t *fu0  = p->far_u + (size_t)by0  * dw, *fu1  = p->far_u + (size_t)by1  * dw;
		const uint8_t *fv0  = p->far_v + (size_t)by0  * dw, *fv1  = p->far_v + (size_t)by1  * dw;
		const uint8_t *coc_row = p->coc_map + (size_t)by0 * dw;

		float ny = (float)r0 * inv_h;
		float depth_mod = 1.0f + 0.10f * clampf_p(p->focus_cy - ny, -0.5f, 0.5f);
		uint32_t str_q8 = (uint32_t)(clampf_p(p->strength * depth_mod, 0.0f, 1.0f) * 256.0f + 0.5f);
		if (str_q8 > 256u) str_q8 = 256u;

		for (uint32_t uc = 0u; uc < uv_w; uc++) {
			uint32_t c0 = uc * 2u;
			uint32_t c1 = (c0 + 1u < width) ? (c0 + 1u) : (width - 1u);
			const struct coord_lut *gx = &p->gx_lut[c0];
			int32_t wx = (int32_t)gx->w_q8;
			int32_t iwx = 256 - wx;
			const int32_t *q0 = row_q16 + (size_t)gx->i0 * 4u;
			const int32_t *q1 = row_q16 + (size_t)gx->i1 * 4u;
#if CAM_PORTRAIT_NEON
			int32x4_t vc = vshrq_n_s32(vaddq_s32(vmulq_n_s32(vld1q_s32(q0), iwx),
			    vmulq_n_s32(vld1q_s32(q1), wx)), 8);
			int32_t ay16 = vgetq_lane_s32(vc, 0);
			int32_t au16 = vgetq_lane_s32(vc, 1);
			int32_t av16 = vgetq_lane_s32(vc, 2);
			int32_t b16  = vgetq_lane_s32(vc, 3);
#else
			int32_t ay16 = (q0[0] * iwx + q1[0] * wx) >> 8;
			int32_t au16 = (q0[1] * iwx + q1[1] * wx) >> 8;
			int32_t av16 = (q0[2] * iwx + q1[2] * wx) >> 8;
			int32_t b16  = (q0[3] * iwx + q1[3] * wx) >> 8;
#endif

			int32_t du = (int32_t)cr[c0] - 128;
			int32_t dv = (int32_t)cr[c0 + 1u] - 128;
			int32_t cb16 = au16 * du + av16 * dv + b16;

			uint32_t y00 = yr0[c0], y01 = yr0[c1];
			uint32_t y10 = yr1[c0], y11 = yr1[c1];
#if CAM_PORTRAIT_NEON
			int32x4_t v_y = { (int32_t)y00, (int32_t)y01, (int32_t)y10, (int32_t)y11 };
			int32x4_t v_f = vmlaq_n_s32(vdupq_n_s32(cb16), v_y, ay16);
			if (vminvq_s32(v_f) >= 65280) {
				continue;
			}
			int32_t f00 = vgetq_lane_s32(v_f, 0);
			int32_t f01 = vgetq_lane_s32(v_f, 1);
			int32_t f10 = vgetq_lane_s32(v_f, 2);
			int32_t f11 = vgetq_lane_s32(v_f, 3);
#else
			int32_t f00 = ay16 * (int32_t)y00 + cb16;
			int32_t f01 = ay16 * (int32_t)y01 + cb16;
			int32_t f10 = ay16 * (int32_t)y10 + cb16;
			int32_t f11 = ay16 * (int32_t)y11 + cb16;

			/* Fast path: entire 2x2 quad is solid foreground -> bit-exact untouched! */
			if (f00 >= 65280 && f01 >= 65280 && f10 >= 65280 && f11 >= 65280) {
				continue;
			}
#endif

			uint32_t q00 = (f00 <= 0) ? 0u : ((f00 >= 65536) ? 256u : (uint32_t)((f00 + 128) >> 8));
			uint32_t q01 = (f01 <= 0) ? 0u : ((f01 >= 65536) ? 256u : (uint32_t)((f01 + 128) >> 8));
			uint32_t q10 = (f10 <= 0) ? 0u : ((f10 >= 65536) ? 256u : (uint32_t)((f10 + 128) >> 8));
			uint32_t q11 = (f11 <= 0) ? 0u : ((f11 >= 65536) ? 256u : (uint32_t)((f11 + 128) >> 8));

			const struct coord_lut *bx0 = &p->bx_lut[c0];
			const struct coord_lut *bx1 = &p->bx_lut[c1];
			uint32_t coc_d = (uint32_t)coc_row[bx0->i0];
			if (coc_d == 255u) coc_d = 256u;

			/* Composite 4 Y pixels with distance-falloff CoC + Porter-Duff alpha-over */
			uint32_t inv00 = 256u - q00;
			if (inv00 > 1u) {
				uint32_t a = (inv00 * str_q8 + 128u) >> 8;
				if (a > 0u) {
					if (a > 256u) a = 256u;
					uint32_t yf = bilerp_u8_q8(fy0, fy1, bx0, bwy0);
					uint32_t coc = (inv00 < 128u) ? ((inv00 << 1) * coc_d >> 8) : coc_d;
					uint32_t bv = (coc >= 252u) ? yf
					    : ((bilerp_u8_q8(my0, my1, bx0, bwy0) * (256u - coc) + yf * coc + 128u) >> 8);
					yr0[c0] = (uint8_t)((y00 * (256u - a) + bv * a + 128u) >> 8);
				}
			}
			uint32_t inv01 = 256u - q01;
			if (inv01 > 1u) {
				uint32_t a = (inv01 * str_q8 + 128u) >> 8;
				if (a > 0u) {
					if (a > 256u) a = 256u;
					uint32_t yf = bilerp_u8_q8(fy0, fy1, bx1, bwy0);
					uint32_t coc = (inv01 < 128u) ? ((inv01 << 1) * coc_d >> 8) : coc_d;
					uint32_t bv = (coc >= 252u) ? yf
					    : ((bilerp_u8_q8(my0, my1, bx1, bwy0) * (256u - coc) + yf * coc + 128u) >> 8);
					yr0[c1] = (uint8_t)((y01 * (256u - a) + bv * a + 128u) >> 8);
				}
			}
			uint32_t inv10 = 256u - q10;
			if (inv10 > 1u && r1 != r0) {
				uint32_t a = (inv10 * str_q8 + 128u) >> 8;
				if (a > 0u) {
					if (a > 256u) a = 256u;
					uint32_t yf = bilerp_u8_q8(fy0b, fy1b, bx0, bwy1);
					uint32_t coc = (inv10 < 128u) ? ((inv10 << 1) * coc_d >> 8) : coc_d;
					uint32_t bv = (coc >= 252u) ? yf
					    : ((bilerp_u8_q8(my0b, my1b, bx0, bwy1) * (256u - coc) + yf * coc + 128u) >> 8);
					yr1[c0] = (uint8_t)((y10 * (256u - a) + bv * a + 128u) >> 8);
				}
			}
			uint32_t inv11 = 256u - q11;
			if (inv11 > 1u && r1 != r0) {
				uint32_t a = (inv11 * str_q8 + 128u) >> 8;
				if (a > 0u) {
					if (a > 256u) a = 256u;
					uint32_t yf = bilerp_u8_q8(fy0b, fy1b, bx1, bwy1);
					uint32_t coc = (inv11 < 128u) ? ((inv11 << 1) * coc_d >> 8) : coc_d;
					uint32_t bv = (coc >= 252u) ? yf
					    : ((bilerp_u8_q8(my0b, my1b, bx1, bwy1) * (256u - coc) + yf * coc + 128u) >> 8);
					yr1[c1] = (uint8_t)((y11 * (256u - a) + bv * a + 128u) >> 8);
				}
			}

			/* Conservative 2x2 UV chroma protection: keeps skin/hair chroma 100% spill-free */
			uint32_t qmax = q00;
			if (q01 > qmax) qmax = q01;
			if (q10 > qmax) qmax = q10;
			if (q11 > qmax) qmax = q11;
			uint32_t q_uv = (qmax > 179u) ? qmax : ((q00 + q01 + q10 + q11 + 2u) >> 2);
			uint32_t inv_uv = 256u - q_uv;
			uint32_t a_uv = (inv_uv * str_q8 + 128u) >> 8;
			if (a_uv > 0u) {
				if (a_uv > 256u) a_uv = 256u;
				uint32_t uf = bilerp_u8_q8(fu0, fu1, bx0, bwy0);
				uint32_t vf = bilerp_u8_q8(fv0, fv1, bx0, bwy0);
				uint32_t coc = (inv_uv < 128u) ? ((inv_uv << 1) * coc_d >> 8) : coc_d;
				uint32_t bu, bv;
				if (coc >= 252u) {
					bu = uf;
					bv = vf;
				} else {
					uint32_t um = bilerp_u8_q8(mu0, mu1, bx0, bwy0);
					uint32_t vm = bilerp_u8_q8(mv0, mv1, bx0, bwy0);
					bu = (um * (256u - coc) + uf * coc + 128u) >> 8;
					bv = (vm * (256u - coc) + vf * coc + 128u) >> 8;
				}
				cr[c0]      = (uint8_t)((cr[c0]      * (256u - a_uv) + bu * a_uv + 128u) >> 8);
				cr[c0 + 1u] = (uint8_t)((cr[c0 + 1u] * (256u - a_uv) + bv * a_uv + 128u) >> 8);
			}
		}
	}
	portrait_free_bytes(heap_q16, heap_q16_bytes);
}

struct bg_xyzw_build_ctx {
	const float            *gay, *gau, *gav, *gb;
	const uint8_t          *raw_y, *raw_u, *raw_v;
	uint8_t                *fg_bin;
	float                  *bg_xyzw;
	const struct coord_lut *dgx, *dgy;
	uint32_t                gw, dw;
};

static void
portrait_build_bg_xyzw_worker(void *vctx, uint32_t tid, uint32_t r_start, uint32_t r_end)
{
	(void)tid;
	const struct bg_xyzw_build_ctx *b = (const struct bg_xyzw_build_ctx *)vctx;
	const uint32_t gw = b->gw;
	const uint32_t dw = b->dw;
	const float inv255 = 1.0f / 255.0f;

	for (uint32_t r = r_start; r < r_end; r++) {
		size_t gy0_off = (size_t)b->dgy[r].i0 * gw;
		size_t gy1_off = (size_t)b->dgy[r].i1 * gw;
		float wy = (float)b->dgy[r].w_q8 * (1.0f / 256.0f);
		for (uint32_t c = 0u; c < dw; c++) {
			size_t idx = (size_t)r * dw + c;
			float ay_c = bilerp_f32_q8(b->gay + gy0_off, b->gay + gy1_off, &b->dgx[c], wy);
			float au_c = bilerp_f32_q8(b->gau + gy0_off, b->gau + gy1_off, &b->dgx[c], wy);
			float av_c = bilerp_f32_q8(b->gav + gy0_off, b->gav + gy1_off, &b->dgx[c], wy);
			float b_c  = bilerp_f32_q8(b->gb  + gy0_off, b->gb  + gy1_off, &b->dgx[c], wy);
			float y_val = (float)b->raw_y[idx];
			float u_rel = (float)b->raw_u[idx] - 128.0f;
			float v_rel = (float)b->raw_v[idx] - 128.0f;
			float fg = clampf_p(
			    ay_c * (y_val * inv255) + au_c * (u_rel * inv255) + av_c * (v_rel * inv255) + b_c,
			    0.0f, 1.0f);
			b->fg_bin[idx] = (fg >= 0.45f) ? 1u : 0u;

			/* Strictly zero foreground skin/hair weight (alpha >= 0.74 -> w_bg = 0.0) prevents spill! */
			float w_bg = clampf_p(1.0f - 1.35f * fg, 0.0f, 1.0f);
			float w_spec = 1.0f;
			if (w_bg > 0.5f && y_val > 196.0f) {
				float hi = (y_val - 196.0f) * (1.0f / 59.0f);
				w_spec = 1.0f + 0.70f * hi * hi;
			}
			float we = w_bg * w_spec;
			float *dst4 = b->bg_xyzw + idx * 4u;
			dst4[0] = y_val * we;
			dst4[1] = u_rel * we;
			dst4[2] = v_rel * we;
			dst4[3] = we;
		}
	}
}

static bool
render_optical_bokeh_nv12(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, const uint8_t *coarse_mask, uint32_t mw, uint32_t mh,
    float focus_cy, float strength, bool refine_guided,
    uint32_t *refine_us_out, uint32_t *bokeh_us_out)
{
	const bool is_still = ((uint64_t)width * height > 2500000ULL);
	/* Serialize high-res (>2.5MP) still renders to prevent 2x concurrent Jetsam RSS spikes,
	 * while keeping <=2.5MP preview renders lock-free parallel. */
	if (is_still) {
		pthread_mutex_lock(&g_portrait_still_lock);
	}
	atomic_fetch_add_explicit(&g_mem_active_renders, 1u, memory_order_relaxed);

	bool ok = false;
	uint8_t *guide_yuv = NULL;
	float *gcoef = NULL;
	uint8_t *pyr_u8 = NULL;
	float *bg_xyzw = NULL;
	struct coord_lut *dgx = NULL;
	struct coord_lut *dgy = NULL;
	struct coord_lut *gx_lut = NULL;
	struct coord_lut *gy_lut = NULL;
	struct coord_lut *bx_lut = NULL;
	struct coord_lut *by_lut = NULL;
	size_t pyr_bytes = 0u;
	size_t bg_xyzw_bytes = 0u;
	size_t dgx_bytes = 0u;
	size_t dgy_bytes = 0u;
	const size_t w_lut_bytes = (size_t)width * sizeof(struct coord_lut);
	const size_t h_lut_bytes = (size_t)height * sizeof(struct coord_lut);

	/* 1. 3-Channel YCbCr Guided Filter working grid (<=384 still, <=256 preview; exact aspect) */
	const uint32_t max_g = is_still ? 384u : 256u;
	uint32_t gw = width, gh = height;
	if (gw >= gh && gw > max_g) {
		gh = (uint32_t)(((uint64_t)gh * max_g) / gw);
		gw = max_g;
	} else if (gh > gw && gh > max_g) {
		gw = (uint32_t)(((uint64_t)gw * max_g) / gh);
		gh = max_g;
	}
	if (gw < 16u) gw = 16u;
	if (gh < 16u) gh = 16u;

	const size_t gn = (size_t)gw * gh;
	const size_t guide_yuv_bytes = gn * 3u;
	const size_t gcoef_bytes = gn * 4u * sizeof(float);
	guide_yuv = (uint8_t *)portrait_alloc_bytes(guide_yuv_bytes);
	gcoef = (float *)portrait_alloc_bytes(gcoef_bytes);
	if (guide_yuv == NULL || gcoef == NULL) {
		goto cleanup;
	}
	uint8_t *guide_y = guide_yuv + gn * 0u;
	uint8_t *guide_u = guide_yuv + gn * 1u;
	uint8_t *guide_v = guide_yuv + gn * 2u;
	float *gay = gcoef + gn * 0u;
	float *gau = gcoef + gn * 1u;
	float *gav = gcoef + gn * 2u;
	float *gb  = gcoef + gn * 3u;

	uint64_t t_ref0 = portrait_now_us();
	if (refine_guided) {
		downsample_nv12_planes(y, y_stride, uv, uv_stride, width, height,
		    guide_y, guide_u, guide_v, gw, gh);
		/* Scale guided filter radius to coarse-mask cell size so low-res neural masks snap onto
		 * true full-res hair/contour/color edges while high-res masks stay crisp. */
		uint32_t scale_x = (uint32_t)(((uint64_t)gw + (uint64_t)mw - 1ULL) / (uint64_t)mw);
		uint32_t scale_y = (uint32_t)(((uint64_t)gh + (uint64_t)mh - 1ULL) / (uint64_t)mh);
		uint32_t scale = (scale_x > scale_y) ? scale_x : scale_y;
		uint32_t g_rad = (scale <= 2u) ? 3u : (scale + 2u);
		if (g_rad > 12u) g_rad = 12u;
		camera_portrait_refine_guided_matte_ycbcr(guide_y, guide_u, guide_v, gw, gh,
		    coarse_mask, mw, mh, gay, gau, gav, gb, g_rad, 0.0015f);

		/* For low-res coarse masks (upscaled >=3x), run a tight 2nd color-guided snap pass
		 * to pull shifted coarse contours cleanly onto 1-pixel hair, glasses & clothing edges. */
		if (scale >= 3u) {
			uint8_t *mid_mask = (uint8_t *)portrait_alloc_bytes(gn);
			if (mid_mask != NULL) {
				const float inv255_g = 1.0f / 255.0f;
				for (size_t i = 0; i < gn; i++) {
					float q1 = clampf_p(
					    gay[i] * ((float)guide_y[i] * inv255_g) +
					    gau[i] * (((float)guide_u[i] - 128.0f) * inv255_g) +
					    gav[i] * (((float)guide_v[i] - 128.0f) * inv255_g) +
					    gb[i], 0.0f, 1.0f);
					float q_snap = smoothstep_p(0.18f, 0.72f, q1);
					mid_mask[i] = (uint8_t)(q_snap * 255.0f + 0.5f);
				}
				camera_portrait_refine_guided_matte_ycbcr(guide_y, guide_u, guide_v, gw, gh,
				    mid_mask, gw, gh, gay, gau, gav, gb, 4u, 0.0012f);
				portrait_free_bytes(mid_mask, gn);
			}
		}
	} else {
		memset(gay, 0, gn * 3u * sizeof(float));
		upsample_mask_bilinear_f32(coarse_mask, mw, mh, gb, gw, gh);
	}
	uint64_t t_ref1 = portrait_now_us();
	if (refine_us_out != NULL) {
		*refine_us_out = (t_ref1 >= t_ref0) ? (uint32_t)(t_ref1 - t_ref0) : 0u;
	}
	/* Stage 1 -> Stage 2 handoff: release guide_yuv immediately before bokeh allocations. */
	portrait_free_bytes(guide_yuv, guide_yuv_bytes);
	guide_yuv = NULL;

	/* 2. Background bokeh pyramid grid: <=224 long edge for live 30fps preview, <=448 for 12MP still */
	const uint32_t max_bok = is_still ? 448u : 224u;
	uint32_t dw = width / 2u;
	uint32_t dh = height / 2u;
	if (dw >= dh && dw > max_bok) {
		dh = (uint32_t)(((uint64_t)dh * max_bok) / dw);
		dw = max_bok;
	} else if (dh > dw && dh > max_bok) {
		dw = (uint32_t)(((uint64_t)dw * max_bok) / dh);
		dh = max_bok;
	}
	if (dw < 16u) dw = 16u;
	if (dh < 16u) dh = 16u;

	const size_t dn = (size_t)dw * dh;
	pyr_bytes = dn * 11u;
	bg_xyzw_bytes = dn * 4u * sizeof(float);
	dgx_bytes = (size_t)dw * sizeof(struct coord_lut);
	dgy_bytes = (size_t)dh * sizeof(struct coord_lut);

	pyr_u8 = (uint8_t *)portrait_alloc_bytes(pyr_bytes); /* raw(3) + mid(3) + far(3) + fg_bin(1) + coc_map(1) */
	bg_xyzw = (float *)portrait_alloc_bytes(bg_xyzw_bytes); /* interleaved float4 AoS */
	dgx = (struct coord_lut *)portrait_alloc_bytes(dgx_bytes);
	dgy = (struct coord_lut *)portrait_alloc_bytes(dgy_bytes);
	if (pyr_u8 == NULL || bg_xyzw == NULL || dgx == NULL || dgy == NULL) {
		goto cleanup;
	}

	uint8_t *raw_y   = pyr_u8 + dn *  0u;
	uint8_t *raw_u   = pyr_u8 + dn *  1u;
	uint8_t *raw_v   = pyr_u8 + dn *  2u;
	uint8_t *mid_y   = pyr_u8 + dn *  3u;
	uint8_t *mid_u   = pyr_u8 + dn *  4u;
	uint8_t *mid_v   = pyr_u8 + dn *  5u;
	uint8_t *far_y   = pyr_u8 + dn *  6u;
	uint8_t *far_u   = pyr_u8 + dn *  7u;
	uint8_t *far_v   = pyr_u8 + dn *  8u;
	uint8_t *fg_bin  = pyr_u8 + dn *  9u;
	uint8_t *coc_map = pyr_u8 + dn * 10u;

	uint64_t t_bok0 = portrait_now_us();
	downsample_nv12_planes(y, y_stride, uv, uv_stride, width, height, raw_y, raw_u, raw_v, dw, dh);

	/* Evaluate 3-channel refined alpha on the bokeh grid to build strictly foreground-excluded weights! */
	build_coord_lut(dgx, dw, gw);
	build_coord_lut(dgy, dh, gh);

	struct bg_xyzw_build_ctx bctx = {
		gay, gau, gav, gb, raw_y, raw_u, raw_v, fg_bin, bg_xyzw, dgx, dgy, gw, dw
	};
	portrait_parallel_run(dh, 24u, portrait_build_bg_xyzw_worker, &bctx);
	portrait_free_bytes(dgx, dgx_bytes);
	portrait_free_bytes(dgy, dgy_bytes);
	dgx = NULL;
	dgy = NULL;

	/* 3. Smooth optical distance-falloff CoC map + two-layer SIMD circular-disk PSF bokeh */
	build_distance_coc_map(fg_bin, coc_map, dw, dh);

	struct disk_tap mid_taps[25];
	struct disk_tap far_taps[81];
	uint32_t n_mid = build_circular_disk(mid_taps, 25u, is_still ? 1.8f : 1.5f);
	float far_r = is_still ? 4.0f : ((width >= 480u) ? 3.2f : 3.5f);
	uint32_t n_far = build_circular_disk(far_taps, 81u, far_r);

	struct disk_dual_ctx dctx = {
		bg_xyzw, raw_y, raw_u, raw_v,
		mid_y, mid_u, mid_v, far_y, far_u, far_v,
		dw, dh, mid_taps, n_mid, far_taps, n_far
	};
	portrait_parallel_run(dh, 24u, convolve_disk_dual_worker, &dctx);

	/* Stage 2 -> Stage 3 handoff: release bg_xyzw (~2.4 MiB on 12MP) BEFORE allocating compositing LUTs! */
	portrait_free_bytes(bg_xyzw, bg_xyzw_bytes);
	bg_xyzw = NULL;

	gx_lut = (struct coord_lut *)portrait_alloc_bytes(w_lut_bytes);
	gy_lut = (struct coord_lut *)portrait_alloc_bytes(h_lut_bytes);
	bx_lut = (struct coord_lut *)portrait_alloc_bytes(w_lut_bytes);
	by_lut = (struct coord_lut *)portrait_alloc_bytes(h_lut_bytes);
	if (gx_lut == NULL || gy_lut == NULL || bx_lut == NULL || by_lut == NULL) {
		goto cleanup;
	}

	/* 4. 4-thread tiled single-pass 2x2 Q16 integer Y+UV compositing (bit-exact vs scalar 1-thread). */
	build_coord_lut(gx_lut, width, gw);
	build_coord_lut(gy_lut, height, gh);
	build_coord_lut(bx_lut, width, dw);
	build_coord_lut(by_lut, height, dh);

	const uint32_t uv_h = height / 2u;
	struct portrait_comp_ctx cctx = {
		y, y_stride, uv, uv_stride, width, height, gw, dw,
		gay, gau, gav, gb,
		mid_y, mid_u, mid_v, far_y, far_u, far_v, coc_map,
		gx_lut, gy_lut, bx_lut, by_lut, focus_cy, strength
	};
	portrait_parallel_run(uv_h, 32u, portrait_comp_2x2_worker, &cctx);

	uint64_t t_bok1 = portrait_now_us();
	if (bokeh_us_out != NULL) {
		*bokeh_us_out = (t_bok1 >= t_bok0) ? (uint32_t)(t_bok1 - t_bok0) : 0u;
	}
	ok = true;

cleanup:
	portrait_free_bytes(guide_yuv, guide_yuv_bytes);
	portrait_free_bytes(gcoef, gcoef_bytes);
	portrait_free_bytes(pyr_u8, pyr_bytes);
	portrait_free_bytes(bg_xyzw, bg_xyzw_bytes);
	portrait_free_bytes(dgx, dgx_bytes);
	portrait_free_bytes(dgy, dgy_bytes);
	portrait_free_bytes(gx_lut, w_lut_bytes);
	portrait_free_bytes(gy_lut, h_lut_bytes);
	portrait_free_bytes(bx_lut, w_lut_bytes);
	portrait_free_bytes(by_lut, h_lut_bytes);
	atomic_fetch_sub_explicit(&g_mem_active_renders, 1u, memory_order_relaxed);
	if (is_still) {
		pthread_mutex_unlock(&g_portrait_still_lock);
	}
	return ok;
}

/* ---- Public High-Level Entry Points --------------------------------------------------------------- */

bool
camera_portrait_apply_with_mask_nv12(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, const uint8_t *coarse_mask, uint32_t mask_w, uint32_t mask_h,
    float focus_cx, float focus_cy, float strength, bool refine_guided)
{
	if (y == NULL || uv == NULL || coarse_mask == NULL ||
	    width < 32u || height < 32u || width > CAM_PORTRAIT_MAX_DIM || height > CAM_PORTRAIT_MAX_DIM ||
	    (width & 1u) != 0u || (height & 1u) != 0u || y_stride < width || uv_stride < width ||
	    mask_w < 8u || mask_h < 8u || mask_w > CAM_PORTRAIT_MAX_MASK_DIM || mask_h > CAM_PORTRAIT_MAX_MASK_DIM ||
	    !isfinite(strength) || strength <= 0.01f) {
		return false;
	}
	(void)focus_cx;
	if (!isfinite(focus_cy) || focus_cy < 0.05f || focus_cy > 0.95f) focus_cy = 0.5f;
	if (strength > 1.0f) strength = 1.0f;

	uint32_t ref_us = 0u, bok_us = 0u;
	bool ok = render_optical_bokeh_nv12(y, y_stride, uv, uv_stride, width, height,
	    coarse_mask, mask_w, mask_h, focus_cy, strength, refine_guided, &ref_us, &bok_us);
	if (ok) {
		size_t msz = (size_t)mask_w * mask_h;
		uint64_t sum = 0ULL;
		for (size_t i = 0; i < msz; i++) sum += coarse_mask[i];
		pthread_mutex_lock(&g_portrait_lock);
		g_stats.last_backend = CAM_PORTRAIT_BACKEND_CUSTOM_MASK;
		g_stats.frames_total++;
		g_stats.frames_custom_mask++;
		g_stats.last_fg_ratio = (float)sum / (255.0f * (float)msz);
		g_stats.last_seg_us = 0u;
		g_stats.last_refine_us = ref_us;
		g_stats.last_bokeh_us = bok_us;
		pthread_mutex_unlock(&g_portrait_lock);
	}
	return ok;
}

static void
build_ellipse_fallback_mask(uint8_t *mask, uint32_t mw, uint32_t mh, float focus_cx, float focus_cy)
{
	const float inv_w = 1.0f / (float)mw;
	const float inv_h = 1.0f / (float)mh;
	const float inv_rx = 1.0f / 0.28f;
	const float inv_ry = 1.0f / 0.38f;
	for (uint32_t r = 0u; r < mh; r++) {
		float ny = (((float)r + 0.5f) * inv_h - focus_cy) * inv_ry;
		float ny2 = ny * ny;
		for (uint32_t c = 0u; c < mw; c++) {
			float nx = (((float)c + 0.5f) * inv_w - focus_cx) * inv_rx;
			float r2 = nx * nx + ny2;
			if (r2 <= 1.0f) {
				mask[(size_t)r * mw + c] = 255u;
			} else {
				float t = clampf_p((sqrtf(r2) - 1.0f) * 1.4f, 0.0f, 1.0f);
				float bg = t * t * (3.0f - 2.0f * t);
				mask[(size_t)r * mw + c] = (uint8_t)((1.0f - bg) * 255.0f + 0.5f);
			}
		}
	}
}

bool
camera_portrait_apply_nv12(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, float focus_cx, float focus_cy, float strength)
{
	if (!camera_portrait_seg_enabled()) {
		return false;
	}
	if (y == NULL || uv == NULL || width < 32u || height < 32u ||
	    width > CAM_PORTRAIT_MAX_DIM || height > CAM_PORTRAIT_MAX_DIM ||
	    (width & 1u) != 0u || (height & 1u) != 0u ||
	    y_stride < width || uv_stride < width || !isfinite(strength) || strength <= 0.01f) {
		return false;
	}
	if (!isfinite(focus_cx) || focus_cx < 0.05f || focus_cx > 0.95f) focus_cx = 0.5f;
	if (!isfinite(focus_cy) || focus_cy < 0.05f || focus_cy > 0.95f) focus_cy = 0.5f;
	if (strength > 1.0f) strength = 1.0f;

	uint64_t t_seg0 = portrait_now_us();
	uint8_t *mask = NULL;
	uint32_t mw = 0u, mh = 0u;
	float fg_ratio = 0.0f;
	float sep_score = 0.0f;
	enum camera_portrait_backend backend = CAM_PORTRAIT_BACKEND_NONE;
	bool use_guided = true;

#ifdef __APPLE__
	const bool is_still = ((uint64_t)width * height > 2500000ULL);
	if (vision_segment_person_nv12(y, y_stride, uv, uv_stride, width, height, is_still,
	        &mask, &mw, &mh, &fg_ratio, &backend)) {
		use_guided = true;
	}
#endif

	/* Tier 2: Pure-C focus-anchored geodesic foreground segmenter (non-human subject or Vision fallback) */
	if (mask == NULL) {
		const uint32_t max_geo = 128u;
		uint32_t gw = width, gh = height;
		if (gw >= gh && gw > max_geo) {
			gh = (uint32_t)(((uint64_t)gh * max_geo) / gw);
			gw = max_geo;
		} else if (gh > gw && gh > max_geo) {
			gw = (uint32_t)(((uint64_t)gw * max_geo) / gh);
			gh = max_geo;
		}
		if (gw < 24u) gw = 24u;
		if (gh < 24u) gh = 24u;

		uint8_t *geo_mask = (uint8_t *)portrait_alloc_bytes((size_t)gw * gh);
		if (geo_mask != NULL) {
			if (camera_portrait_segment_geodesic_nv12(y, y_stride, uv, uv_stride, width, height,
			        focus_cx, focus_cy, geo_mask, gw, gh, &fg_ratio, &sep_score)) {
				mask = geo_mask;
				mw = gw;
				mh = gh;
				backend = CAM_PORTRAIT_BACKEND_GEODESIC;
				use_guided = true;
			} else {
				/* Tier 3: Flat/ambiguous scene -> clean optical focus-ellipse fallback */
				build_ellipse_fallback_mask(geo_mask, gw, gh, focus_cx, focus_cy);
				mask = geo_mask;
				mw = gw;
				mh = gh;
				backend = CAM_PORTRAIT_BACKEND_ELLIPSE;
				use_guided = false; /* keep smooth radial ellipse on flat/checkerboard scenes */
			}
		}
	}
	uint64_t t_seg1 = portrait_now_us();
	uint32_t seg_us = (t_seg1 >= t_seg0) ? (uint32_t)(t_seg1 - t_seg0) : 0u;

	if (mask == NULL) {
		return false;
	}

	uint32_t ref_us = 0u, bok_us = 0u;
	bool ok = render_optical_bokeh_nv12(y, y_stride, uv, uv_stride, width, height,
	    mask, mw, mh, focus_cy, strength, use_guided, &ref_us, &bok_us);
	portrait_free_bytes(mask, (size_t)mw * mh);
	if (!ok) {
		return false;
	}

	pthread_mutex_lock(&g_portrait_lock);
	bool backend_changed = (g_stats.last_backend != backend);
	g_stats.last_backend = backend;
	g_stats.frames_total++;
	if (backend == CAM_PORTRAIT_BACKEND_VISION_BALANCED || backend == CAM_PORTRAIT_BACKEND_VISION_FAST) {
		g_stats.frames_vision_ok++;
	} else if (backend == CAM_PORTRAIT_BACKEND_GEODESIC) {
		g_stats.frames_geodesic_ok++;
	} else {
		g_stats.frames_ellipse_fallback++;
	}
	g_stats.last_fg_ratio = fg_ratio;
	g_stats.last_sep_score = sep_score;
	g_stats.last_seg_us = seg_us;
	g_stats.last_refine_us = ref_us;
	g_stats.last_bokeh_us = bok_us;
	uint32_t fnum = g_stats.frames_total;
	pthread_mutex_unlock(&g_portrait_lock);

	if (backend_changed || fnum == 1u || (fnum % 60u) == 0u) {
		static const char *const k_names[] = {
			"none", "vision-balanced-cpu", "vision-fast-cpu", "geodesic-c", "ellipse-fallback", "custom"
		};
		const char *bname = ((unsigned)backend < 6u) ? k_names[backend] : "unknown";
		fprintf(stderr,
		    "redwood: portrait: %ux%u backend=%s fg=%.1f%% sep=%.1f seg=%.2fms ref=%.2fms bokeh=%.2fms\n",
		    width, height, bname, fg_ratio * 100.0f, sep_score,
		    (double)seg_us / 1000.0, (double)ref_us / 1000.0, (double)bok_us / 1000.0);
	}
	return true;
}
