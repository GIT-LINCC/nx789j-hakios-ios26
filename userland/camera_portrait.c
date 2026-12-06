/*
 * camera_portrait.c - Real person/foreground segmentation, Fast Guided Filter edge-aware
 * matte refinement, and foreground-excluded multi-radius optical circular-disk bokeh.
 */

#define _POSIX_C_SOURCE 200809L

#include "camera_portrait.h"

#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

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

static pthread_mutex_t g_portrait_lock = PTHREAD_MUTEX_INITIALIZER;
static struct camera_portrait_stats g_stats;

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
	if (v < lo) return lo;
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

/* ---- Bilinear Grid Helpers ------------------------------------------------------------------------ */

static void
downsample_nv12_planes(const uint8_t *y, size_t y_stride, const uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, uint8_t *out_y, uint8_t *out_u, uint8_t *out_v,
    uint32_t dw, uint32_t dh)
{
	const uint32_t uv_h = height / 2u;
	const uint32_t uv_w = width / 2u;

	for (uint32_t r = 0u; r < dh; r++) {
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
				const uint8_t *yr = y + (size_t)sy * y_stride;
				uint32_t uvr = sy >> 1;
				if (uvr >= uv_h) uvr = uv_h - 1u;
				const uint8_t *cr = (uv != NULL) ? (uv + (size_t)uvr * uv_stride) : NULL;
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
				out_y[idx] = (uint8_t)((sum_y + (cnt >> 1)) / cnt);
				if (out_u != NULL) out_u[idx] = (uint8_t)((sum_u + (cnt >> 1)) / cnt);
				if (out_v != NULL) out_v[idx] = (uint8_t)((sum_v + (cnt >> 1)) / cnt);
			} else {
				out_y[idx] = 0u;
				if (out_u != NULL) out_u[idx] = 128u;
				if (out_v != NULL) out_v[idx] = 128u;
			}
		}
	}
}

static void
upsample_mask_bilinear_f32(const uint8_t *src, uint32_t sw, uint32_t sh,
    float *dst, uint32_t dw, uint32_t dh)
{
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
				uint8_t *copy = (uint8_t *)malloc(mw * mh);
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
						free(copy);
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
		uint8_t *copy = (uint8_t *)malloc(sz);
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

	uint8_t *tmp_y = (uint8_t *)malloc((size_t)in_w * in_h);
	uint8_t *tmp_u = (uint8_t *)malloc((size_t)in_w * in_h);
	uint8_t *tmp_v = (uint8_t *)malloc((size_t)in_w * in_h);
	if (tmp_y == NULL || tmp_u == NULL || tmp_v == NULL) {
		free(tmp_y);
		free(tmp_u);
		free(tmp_v);
		pthread_mutex_unlock(&g_portrait_lock);
		return false;
	}
	downsample_nv12_planes(y, y_stride, uv, uv_stride, width, height, tmp_y, tmp_u, tmp_v, in_w, in_h);

	CVPixelBufferRef in_pb = NULL;
	CVReturn cvr = CVPixelBufferCreate(kCFAllocatorDefault, in_w, in_h,
	    kCVPixelFormatType_420YpCbCr8BiPlanarFullRange, NULL, &in_pb);
	if (cvr != kCVReturnSuccess || in_pb == NULL) {
		free(tmp_y);
		free(tmp_u);
		free(tmp_v);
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
	free(tmp_y);
	free(tmp_u);
	free(tmp_v);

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
		free(mask);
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
			free(g_vision.prev_mask);
			g_vision.prev_mask = (uint8_t *)malloc(msz);
			if (g_vision.prev_mask != NULL) {
				memcpy(g_vision.prev_mask, mask, msz);
				g_vision.prev_w = mw;
				g_vision.prev_h = mh;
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
	free(g_vision.prev_mask);
	g_vision.prev_mask = NULL;
	g_vision.prev_w = 0u;
	g_vision.prev_h = 0u;
	g_vision.prev_frame_w = 0u;
	g_vision.prev_frame_h = 0u;
	g_vision.last_run_us = 0ULL;
#endif
	pthread_mutex_unlock(&g_portrait_lock);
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
		for (uint32_t c = 0u; c < w; c++) {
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
	    width < 32u || height < 32u || y_stride < width || uv_stride < width ||
	    mask_w < 16u || mask_h < 16u) {
		return false;
	}
	if (!isfinite(focus_cx) || focus_cx < 0.05f || focus_cx > 0.95f) focus_cx = 0.5f;
	if (!isfinite(focus_cy) || focus_cy < 0.05f || focus_cy > 0.95f) focus_cy = 0.5f;

	const size_t n = (size_t)mask_w * mask_h;
	uint8_t *ry = (uint8_t *)malloc(n * 6u);
	float *d_fg = (float *)malloc(n * 3u * sizeof(float));
	if (ry == NULL || d_fg == NULL) {
		free(ry);
		free(d_fg);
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
	const float fcx_px = focus_cx * (float)(mask_w - 1u);
	const float fcy_px = focus_cy * (float)(mask_h - 1u);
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
		size_t idx = (size_t)(uint32_t)fcy_px * mask_w + (uint32_t)fcx_px;
		fg_sy = ry[idx];
		fg_su = ru[idx];
		fg_sv = rv[idx];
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
		free(ry);
		free(d_fg);
		return false;
	}

	/* 3. Compute per-pixel min BG color distance & initialize FG/BG geodesic seed maps */
	const float INF = 1e9f;
	uint32_t bg_seeds = 0u;
	for (uint32_t r = 0u; r < mask_h; r++) {
		float dy = (float)r - fcy_px;
		for (uint32_t c = 0u; c < mask_w; c++) {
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
	d_fg[(size_t)(uint32_t)fcy_px * mask_w + (uint32_t)fcx_px] = 0.0f;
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
	size_t fidx = (size_t)(uint32_t)fcy_px * mask_w + (uint32_t)fcx_px;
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
	/* Morphological closing (3x3 dilate then 3x3 erode) fills tiny interior holes (eyes/glasses/buttons) */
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
			su[r * mask_w + c] = mx;
		}
	}
	uint64_t fg_sum = 0ULL;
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
			fg_sum += mn;
		}
	}

	float fg_ratio = (float)fg_sum / (255.0f * (float)n);
	if (fg_ratio_out != NULL) {
		*fg_ratio_out = fg_ratio;
	}
	uint8_t center_val = out_mask[(size_t)(uint32_t)fcy_px * mask_w + (uint32_t)fcx_px];
	free(ry);
	free(d_fg);

	/* Plausibility check: foreground must occupy 2.5%..85% of frame and include the focal anchor */
	return (fg_ratio >= 0.025f && fg_ratio <= 0.85f && center_val >= 140u);
}

/* ---- Step 2: Fast Guided Filter Edge-Aware Matte Refinement (He & Sun) ---------------------------- */

static void
box_filter_f32(const float *src, float *dst, float *tmp, uint32_t w, uint32_t h, uint32_t r)
{
	const int ir = (int)r;
	const int iw = (int)w;
	const int ih = (int)h;

	/* Horizontal pass with O(1) sliding double accumulator */
	for (int row = 0; row < ih; row++) {
		const float *sr = src + (size_t)row * w;
		float *tr = tmp + (size_t)row * w;
		double acc = 0.0;
		int right_init = (ir < iw - 1) ? ir : (iw - 1);
		for (int c = 0; c <= right_init; c++) {
			acc += (double)sr[c];
		}
		for (int c = 0; c < iw; c++) {
			int lo = (c - ir > 0) ? (c - ir) : 0;
			int hi = (c + ir < iw - 1) ? (c + ir) : (iw - 1);
			tr[c] = (float)(acc / (double)(hi - lo + 1));
			if (c + ir + 1 < iw) acc += (double)sr[c + ir + 1];
			if (c - ir >= 0) acc -= (double)sr[c - ir];
		}
	}

	/* Vertical pass */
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
	    gw < 4u || gh < 4u || mw < 2u || mh < 2u) {
		return;
	}
	if (radius < 1u) radius = 1u;
	if (radius > 16u) radius = 16u;
	if (!isfinite(eps) || eps < 1e-5f) eps = 0.0025f;

	const size_t n = (size_t)gw * gh;
	float *buf = (float *)malloc(n * 8u * sizeof(float));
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
	free(buf);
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

static void
convolve_disk_normalized(const float *wy, const float *wu, const float *wv, const float *ww,
    const uint8_t *raw_y, const uint8_t *raw_u, const uint8_t *raw_v,
    uint8_t *out_y, uint8_t *out_u, uint8_t *out_v,
    uint32_t w, uint32_t h, const struct disk_tap *taps, uint32_t ntaps)
{
	const int iw = (int)w;
	const int ih = (int)h;
	int max_r = 0;
	int32_t tap_off[81];
	for (uint32_t t = 0u; t < ntaps; t++) {
		int ax = taps[t].dx < 0 ? -taps[t].dx : taps[t].dx;
		int ay = taps[t].dy < 0 ? -taps[t].dy : taps[t].dy;
		if (ax > max_r) max_r = ax;
		if (ay > max_r) max_r = ay;
		tap_off[t] = (int32_t)taps[t].dy * iw + (int32_t)taps[t].dx;
	}

	for (int r = 0; r < ih; r++) {
		bool r_in = (r >= max_r && r < ih - max_r);
		size_t row_base = (size_t)r * w;
		for (int c = 0; c < iw; c++) {
			size_t oidx = row_base + (size_t)c;
			float sy = 0.0f, su = 0.0f, sv = 0.0f, sw = 0.0f;
			if (r_in && c >= max_r && c < iw - max_r) {
				/* Branch-free interior fast path (~95% of pixels) */
				const float *py = wy + oidx;
				const float *pu = wu + oidx;
				const float *pv = wv + oidx;
				const float *pw = ww + oidx;
				for (uint32_t t = 0u; t < ntaps; t++) {
					int32_t off = tap_off[t];
					float tw = taps[t].w;
					sy += tw * py[off];
					su += tw * pu[off];
					sv += tw * pv[off];
					sw += tw * pw[off];
				}
			} else {
				for (uint32_t t = 0u; t < ntaps; t++) {
					int nr = r + (int)taps[t].dy;
					int nc = c + (int)taps[t].dx;
					if (nr < 0) nr = 0;
					else if (nr >= ih) nr = ih - 1;
					if (nc < 0) nc = 0;
					else if (nc >= iw) nc = iw - 1;
					size_t idx = (size_t)nr * w + (size_t)nc;
					float tw = taps[t].w;
					sy += tw * wy[idx];
					su += tw * wu[idx];
					sv += tw * wv[idx];
					sw += tw * ww[idx];
				}
			}
			if (sw > 1e-3f) {
				float inv = 1.0f / sw;
				out_y[oidx] = clamp_u8_p((int)(sy * inv + 0.5f));
				out_u[oidx] = clamp_u8_p((int)(128.0f + su * inv + 0.5f));
				out_v[oidx] = clamp_u8_p((int)(128.0f + sv * inv + 0.5f));
			} else {
				/* Deep interior of solid foreground (alpha ~ 1.0): never blended */
				out_y[oidx] = raw_y[oidx];
				out_u[oidx] = raw_u[oidx];
				out_v[oidx] = raw_v[oidx];
			}
		}
	}
}

struct coord_lut {
	uint16_t i0;
	uint16_t i1;
	uint16_t w_q8; /* [0..256] */
};

static void
build_coord_lut(struct coord_lut *lut, uint32_t dst_len, uint32_t src_len)
{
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

static bool
render_optical_bokeh_nv12(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, const uint8_t *coarse_mask, uint32_t mw, uint32_t mh,
    float focus_cy, float strength, bool refine_guided,
    uint32_t *refine_us_out, uint32_t *bokeh_us_out)
{
	const bool is_still = ((uint64_t)width * height > 2500000ULL);

	/* 1. Guided filter working grid (<=384 still, <=256 preview; preserves exact aspect ratio) */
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
	uint8_t *guide_y = (uint8_t *)malloc(gn);
	float *ga = (float *)malloc(gn * 2u * sizeof(float));
	if (guide_y == NULL || ga == NULL) {
		free(guide_y);
		free(ga);
		return false;
	}
	float *gb = ga + gn;

	uint64_t t_ref0 = portrait_now_us();
	if (refine_guided) {
		downsample_nv12_planes(y, y_stride, NULL, 0u, width, height, guide_y, NULL, NULL, gw, gh);
		/* Scale guided filter radius to coarse-mask cell size so low-res neural masks snap onto
		 * true full-res hair/contour edges while high-res masks stay crisp without over-blurring. */
		uint32_t scale_x = (gw + mw - 1u) / mw;
		uint32_t scale_y = (gh + mh - 1u) / mh;
		uint32_t scale = (scale_x > scale_y) ? scale_x : scale_y;
		uint32_t g_rad = (scale <= 2u) ? 3u : (scale + 2u);
		if (g_rad > 12u) g_rad = 12u;
		camera_portrait_refine_guided_matte(guide_y, gw, gh, coarse_mask, mw, mh, ga, gb, g_rad, 0.0015f);

		/* For low-res coarse masks (e.g. Vision Fast / 48x36..256x192 upscaled >=3x), run a tight
		 * second guided snap pass to pull shifted coarse contours cleanly onto 1-pixel hair edges. */
		if (scale >= 3u) {
			uint8_t *mid_mask = (uint8_t *)malloc(gn);
			if (mid_mask != NULL) {
				const float inv255_g = 1.0f / 255.0f;
				for (size_t i = 0; i < gn; i++) {
					float q1 = clampf_p(ga[i] * ((float)guide_y[i] * inv255_g) + gb[i], 0.0f, 1.0f);
					float q_snap = smoothstep_p(0.18f, 0.72f, q1);
					mid_mask[i] = (uint8_t)(q_snap * 255.0f + 0.5f);
				}
				camera_portrait_refine_guided_matte(guide_y, gw, gh, mid_mask, gw, gh, ga, gb, 4u, 0.0012f);
				free(mid_mask);
			}
		}
	} else {
		memset(ga, 0, gn * sizeof(float));
		upsample_mask_bilinear_f32(coarse_mask, mw, mh, gb, gw, gh);
	}
	uint64_t t_ref1 = portrait_now_us();
	if (refine_us_out != NULL) {
		*refine_us_out = (t_ref1 >= t_ref0) ? (uint32_t)(t_ref1 - t_ref0) : 0u;
	}
	free(guide_y);

	/* 2. Background bokeh pyramid grid (long edge <= 480 for <15ms optical disk blur & <6 MiB scratch) */
	uint32_t div = 2u;
	while ((width / div > 480u || height / div > 480u) && div < 8u) {
		div *= 2u;
	}
	uint32_t dw = width / div;
	uint32_t dh = height / div;
	if (dw < 16u) dw = 16u;
	if (dh < 16u) dh = 16u;

	const size_t dn = (size_t)dw * dh;
	uint8_t *pyr_u8 = (uint8_t *)malloc(dn * 9u); /* raw(3) + mid(3) + far(3) */
	float *pyr_f32 = (float *)malloc(dn * 4u * sizeof(float)); /* wy, wu, wv, ww */
	struct coord_lut *gx_lut = (struct coord_lut *)malloc((size_t)width * sizeof(struct coord_lut));
	struct coord_lut *gy_lut = (struct coord_lut *)malloc((size_t)height * sizeof(struct coord_lut));
	struct coord_lut *bx_lut = (struct coord_lut *)malloc((size_t)width * sizeof(struct coord_lut));
	struct coord_lut *by_lut = (struct coord_lut *)malloc((size_t)height * sizeof(struct coord_lut));
	if (pyr_u8 == NULL || pyr_f32 == NULL ||
	    gx_lut == NULL || gy_lut == NULL || bx_lut == NULL || by_lut == NULL) {
		free(ga);
		free(pyr_u8);
		free(pyr_f32);
		free(gx_lut);
		free(gy_lut);
		free(bx_lut);
		free(by_lut);
		return false;
	}

	uint8_t *raw_y = pyr_u8 + dn * 0u;
	uint8_t *raw_u = pyr_u8 + dn * 1u;
	uint8_t *raw_v = pyr_u8 + dn * 2u;
	uint8_t *mid_y = pyr_u8 + dn * 3u;
	uint8_t *mid_u = pyr_u8 + dn * 4u;
	uint8_t *mid_v = pyr_u8 + dn * 5u;
	uint8_t *far_y = pyr_u8 + dn * 6u;
	uint8_t *far_u = pyr_u8 + dn * 7u;
	uint8_t *far_v = pyr_u8 + dn * 8u;
	float *bg_wy = pyr_f32 + dn * 0u;
	float *bg_wu = pyr_f32 + dn * 1u;
	float *bg_wv = pyr_f32 + dn * 2u;
	float *bg_ww = pyr_f32 + dn * 3u;

	uint64_t t_bok0 = portrait_now_us();
	downsample_nv12_planes(y, y_stride, uv, uv_stride, width, height, raw_y, raw_u, raw_v, dw, dh);

	/* Evaluate refined guided alpha on the bokeh grid to build strictly foreground-excluded weights! */
	struct coord_lut *dgx = (struct coord_lut *)malloc((size_t)dw * sizeof(struct coord_lut));
	struct coord_lut *dgy = (struct coord_lut *)malloc((size_t)dh * sizeof(struct coord_lut));
	if (dgx == NULL || dgy == NULL) {
		free(dgx);
		free(dgy);
		free(ga);
		free(pyr_u8);
		free(pyr_f32);
		free(gx_lut);
		free(gy_lut);
		free(bx_lut);
		free(by_lut);
		return false;
	}
	build_coord_lut(dgx, dw, gw);
	build_coord_lut(dgy, dh, gh);

	const float inv255 = 1.0f / 255.0f;
	for (uint32_t r = 0u; r < dh; r++) {
		const float *ar0 = ga + (size_t)dgy[r].i0 * gw;
		const float *ar1 = ga + (size_t)dgy[r].i1 * gw;
		const float *br0 = gb + (size_t)dgy[r].i0 * gw;
		const float *br1 = gb + (size_t)dgy[r].i1 * gw;
		float wy = (float)dgy[r].w_q8 * (1.0f / 256.0f);
		for (uint32_t c = 0u; c < dw; c++) {
			size_t idx = (size_t)r * dw + c;
			float a_coef = bilerp_f32_q8(ar0, ar1, &dgx[c], wy);
			float b_coef = bilerp_f32_q8(br0, br1, &dgx[c], wy);
			float y_val = (float)raw_y[idx];
			float fg = clampf_p(a_coef * (y_val * inv255) + b_coef, 0.0f, 1.0f);

			/* Strictly zero foreground skin/hair weight (alpha >= 0.74 -> w_bg = 0.0) prevents spill! */
			float w_bg = clampf_p(1.0f - 1.35f * fg, 0.0f, 1.0f);
			float w_spec = 1.0f;
			if (w_bg > 0.5f && y_val > 196.0f) {
				float hi = (y_val - 196.0f) * (1.0f / 59.0f);
				w_spec = 1.0f + 0.70f * hi * hi;
			}
			float we = w_bg * w_spec;
			bg_wy[idx] = y_val * we;
			bg_wu[idx] = ((float)raw_u[idx] - 128.0f) * we;
			bg_wv[idx] = ((float)raw_v[idx] - 128.0f) * we;
			bg_ww[idx] = we;
		}
	}
	free(dgx);
	free(dgy);

	/* 3. Two-layer circular aperture PSF bokeh: B_mid (R=1.8) and B_far (R=3.5..4.0) */
	struct disk_tap mid_taps[25];
	struct disk_tap far_taps[81];
	uint32_t n_mid = build_circular_disk(mid_taps, 25u, 1.8f);
	float far_r = (width >= 480u) ? 4.0f : 3.5f;
	uint32_t n_far = build_circular_disk(far_taps, 81u, far_r);

	convolve_disk_normalized(bg_wy, bg_wu, bg_wv, bg_ww, raw_y, raw_u, raw_v,
	    mid_y, mid_u, mid_v, dw, dh, mid_taps, n_mid);
	convolve_disk_normalized(bg_wy, bg_wu, bg_wv, bg_ww, raw_y, raw_u, raw_v,
	    far_y, far_u, far_v, dw, dh, far_taps, n_far);

	/* 4. Full-resolution progressive Sharp -> B_mid -> B_far compositing with guided 1px edge matte */
	build_coord_lut(gx_lut, width, gw);
	build_coord_lut(gy_lut, height, gh);
	build_coord_lut(bx_lut, width, dw);
	build_coord_lut(by_lut, height, dh);

	/*
	 * Snapshot original Y for the 2x2 UV conservative foreground matte before overwriting Y in-place?
	 * Better: composite UV FIRST while Y is still unmodified (exact original luma for guided matte!),
	 * then composite Y in-place! ZERO extra 12MP buffer allocation!
	 */
	const uint32_t uv_h = height / 2u;
	const uint32_t uv_w = width / 2u;
	const float inv_h = 1.0f / (float)height;

	for (uint32_t ur = 0u; ur < uv_h; ur++) {
		uint32_t r0 = ur * 2u;
		uint32_t r1 = (r0 + 1u < height) ? (r0 + 1u) : (height - 1u);
		const uint8_t *yr0 = y + (size_t)r0 * y_stride;
		const uint8_t *yr1 = y + (size_t)r1 * y_stride;
		uint8_t *cr = uv + (size_t)ur * uv_stride;

		const float *ar0 = ga + (size_t)gy_lut[r0].i0 * gw;
		const float *ar1 = ga + (size_t)gy_lut[r0].i1 * gw;
		const float *br0 = gb + (size_t)gy_lut[r0].i0 * gw;
		const float *br1 = gb + (size_t)gy_lut[r0].i1 * gw;
		float gwy = (float)gy_lut[r0].w_q8 * (1.0f / 256.0f);

		uint32_t by0 = by_lut[r0].i0, by1 = by_lut[r0].i1, bwy = by_lut[r0].w_q8;
		const uint8_t *mu0 = mid_u + (size_t)by0 * dw, *mu1 = mid_u + (size_t)by1 * dw;
		const uint8_t *mv0 = mid_v + (size_t)by0 * dw, *mv1 = mid_v + (size_t)by1 * dw;
		const uint8_t *fu0 = far_u + (size_t)by0 * dw, *fu1 = far_u + (size_t)by1 * dw;
		const uint8_t *fv0 = far_v + (size_t)by0 * dw, *fv1 = far_v + (size_t)by1 * dw;

		/* Gentle vertical optical depth-plane modulation (slightly deeper blur above/behind subject) */
		float ny = (float)r0 * inv_h;
		float depth_mod = 1.0f + 0.10f * clampf_p(focus_cy - ny, -0.5f, 0.5f);

		for (uint32_t uc = 0u; uc < uv_w; uc++) {
			uint32_t c0 = uc * 2u;
			uint32_t c1 = (c0 + 1u < width) ? (c0 + 1u) : (width - 1u);
			float a_coef = bilerp_f32_q8(ar0, ar1, &gx_lut[c0], gwy);
			float b_coef = bilerp_f32_q8(br0, br1, &gx_lut[c0], gwy);

			/* Conservative 2x2 foreground protection + matte confidence ramp: locks solid FG to 1.0 & pure BG to 0.0 */
			float f00 = clampf_p((a_coef * ((float)yr0[c0] * inv255) + b_coef - 0.08f) * (1.0f / 0.84f), 0.0f, 1.0f);
			float f01 = clampf_p((a_coef * ((float)yr0[c1] * inv255) + b_coef - 0.08f) * (1.0f / 0.84f), 0.0f, 1.0f);
			float f10 = clampf_p((a_coef * ((float)yr1[c0] * inv255) + b_coef - 0.08f) * (1.0f / 0.84f), 0.0f, 1.0f);
			float f11 = clampf_p((a_coef * ((float)yr1[c1] * inv255) + b_coef - 0.08f) * (1.0f / 0.84f), 0.0f, 1.0f);
			float fg_max = fmaxf(fmaxf(f00, f01), fmaxf(f10, f11));
			float fg_avg = 0.25f * (f00 + f01 + f10 + f11);
			float fg = (fg_max > 0.70f) ? fg_max : fg_avg;

			float bg_amt = clampf_p((1.0f - fg) * strength * depth_mod, 0.0f, 1.0f);
			if (bg_amt <= 0.004f) {
				continue;
			}
			const struct coord_lut *bx = &bx_lut[c0];
			uint32_t u_mid = bilerp_u8_q8(mu0, mu1, bx, bwy);
			uint32_t v_mid = bilerp_u8_q8(mv0, mv1, bx, bwy);
			uint32_t u_far = bilerp_u8_q8(fu0, fu1, bx, bwy);
			uint32_t v_far = bilerp_u8_q8(fv0, fv1, bx, bwy);
			/* Progressive CoC: smooth B_mid -> B_far blur radius, then Porter-Duff alpha-over sharp FG */
			uint32_t coc = (uint32_t)(clampf_p((1.0f - fg) * 2.0f, 0.0f, 1.0f) * 256.0f + 0.5f);
			if (coc > 256u) coc = 256u;
			uint32_t bu = (u_mid * (256u - coc) + u_far * coc + 128u) >> 8;
			uint32_t bv = (v_mid * (256u - coc) + v_far * coc + 128u) >> 8;
			uint32_t a = (uint32_t)(bg_amt * 256.0f + 0.5f);
			if (a > 256u) a = 256u;
			cr[c0] = (uint8_t)((cr[c0] * (256u - a) + bu * a + 128u) >> 8);
			cr[c0 + 1u] = (uint8_t)((cr[c0 + 1u] * (256u - a) + bv * a + 128u) >> 8);
		}
	}

	/* Now composite full-resolution Y in-place using pre-interpolated scanline Q16 guided matte (0 float in inner loop) */
	int32_t *row_aq16 = (int32_t *)malloc((size_t)gw * 2u * sizeof(int32_t));
	if (row_aq16 != NULL) {
		int32_t *row_bq16 = row_aq16 + gw;
		const float a_scale = 65536.0f / (255.0f * 0.84f);
		const float b_scale = 65536.0f / 0.84f;
		for (uint32_t row = 0u; row < height; row++) {
			uint8_t *yr = y + (size_t)row * y_stride;
			const float *ar0 = ga + (size_t)gy_lut[row].i0 * gw;
			const float *ar1 = ga + (size_t)gy_lut[row].i1 * gw;
			const float *br0 = gb + (size_t)gy_lut[row].i0 * gw;
			const float *br1 = gb + (size_t)gy_lut[row].i1 * gw;
			float gwy = (float)gy_lut[row].w_q8 * (1.0f / 256.0f);
			float igwy = 1.0f - gwy;
			for (uint32_t g = 0u; g < gw; g++) {
				float av = clampf_p(ar0[g] * igwy + ar1[g] * gwy, -12.0f, 12.0f);
				float bv = clampf_p(br0[g] * igwy + br1[g] * gwy, -12.0f, 12.0f);
				row_aq16[g] = (int32_t)(av * a_scale);
				row_bq16[g] = (int32_t)((bv - 0.08f) * b_scale);
			}

			uint32_t by0 = by_lut[row].i0, by1 = by_lut[row].i1, bwy = by_lut[row].w_q8;
			const uint8_t *my0 = mid_y + (size_t)by0 * dw, *my1 = mid_y + (size_t)by1 * dw;
			const uint8_t *fy0 = far_y + (size_t)by0 * dw, *fy1 = far_y + (size_t)by1 * dw;

			float ny = (float)row * inv_h;
			float depth_mod = 1.0f + 0.10f * clampf_p(focus_cy - ny, -0.5f, 0.5f);
			uint32_t str_q8 = (uint32_t)(clampf_p(strength * depth_mod, 0.0f, 1.0f) * 256.0f + 0.5f);
			if (str_q8 > 256u) str_q8 = 256u;

			for (uint32_t col = 0u; col < width; col++) {
				const struct coord_lut *gx = &gx_lut[col];
				int32_t wx = (int32_t)gx->w_q8;
				int32_t iwx = 256 - wx;
				int32_t a16 = (row_aq16[gx->i0] * iwx + row_aq16[gx->i1] * wx) >> 8;
				int32_t b16 = (row_bq16[gx->i0] * iwx + row_bq16[gx->i1] * wx) >> 8;
				uint32_t y_orig = yr[col];
				int32_t fg16 = a16 * (int32_t)y_orig + b16;
				if (fg16 >= 65280) {
					continue; /* Pure foreground: bit-exact sharp! */
				}
				uint32_t fg_q8 = (fg16 <= 0) ? 0u : (uint32_t)((fg16 + 128) >> 8);
				if (fg_q8 >= 255u) {
					continue;
				}
				uint32_t inv_fg = 256u - fg_q8;
				uint32_t a = (inv_fg * str_q8 + 128u) >> 8;
				if (a == 0u) {
					continue;
				}
				if (a > 256u) a = 256u;
				const struct coord_lut *bx = &bx_lut[col];
				uint32_t yf = bilerp_u8_q8(fy0, fy1, bx, bwy);
				uint32_t by_val;
				if (inv_fg >= 128u) {
					/* Pure / far background (coc == 1.0): skip mid_y interpolation completely! */
					by_val = yf;
				} else {
					uint32_t ym = bilerp_u8_q8(my0, my1, bx, bwy);
					uint32_t coc = inv_fg << 1;
					by_val = (ym * (256u - coc) + yf * coc + 128u) >> 8;
				}
				yr[col] = (uint8_t)((y_orig * (256u - a) + by_val * a + 128u) >> 8);
			}
		}
		free(row_aq16);
	}

	uint64_t t_bok1 = portrait_now_us();
	if (bokeh_us_out != NULL) {
		*bokeh_us_out = (t_bok1 >= t_bok0) ? (uint32_t)(t_bok1 - t_bok0) : 0u;
	}

	free(ga);
	free(pyr_u8);
	free(pyr_f32);
	free(gx_lut);
	free(gy_lut);
	free(bx_lut);
	free(by_lut);
	return true;
}

/* ---- Public High-Level Entry Points --------------------------------------------------------------- */

bool
camera_portrait_apply_with_mask_nv12(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, const uint8_t *coarse_mask, uint32_t mask_w, uint32_t mask_h,
    float focus_cx, float focus_cy, float strength, bool refine_guided)
{
	if (y == NULL || uv == NULL || coarse_mask == NULL ||
	    width < 32u || height < 32u || y_stride < width || uv_stride < width ||
	    mask_w < 8u || mask_h < 8u || !isfinite(strength) || strength <= 0.01f) {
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

		uint8_t *geo_mask = (uint8_t *)malloc((size_t)gw * gh);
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
	free(mask);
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
