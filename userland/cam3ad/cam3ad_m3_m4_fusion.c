// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * cam3ad_m3_m4_fusion.c — M3 Multi-Frame Computational Photography (Low-Light MFNR +
 * RawHDR / DeghostHDR) fused with M4 Dual-ICP (OFE + IPE680) under strict Jetsam
 * Zero-Kill memory budgeting (< 384 MiB ActiveSoft / < 512 MiB InactiveHard).
 *
 * Pure C11, zero hard link dependencies on cam3ad_m2_cdm.c / cam3ad_ofehwl.c / cam3ad_ipehwl.c.
 * Drives the exact Stock OpenCL 2.0 SVM C API shim (cam3ad_stock_opencl_shim.c) so every
 * allocation watermark, OOM cap, 0-leak invariant, and Stock kernel dispatch is exercised end-to-end.
 */
#ifndef __APPLE__
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif
#include "cam3ad_m3_m4_fusion.h"
#include "cam3ad_mfnr_network.h"
#include "cam3ad_stock_opencl_shim.h"

#include <dirent.h>
#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifdef __APPLE__
#include <mach/mach.h>
#include <malloc/malloc.h>
#include <mach/task.h>
#endif

#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
#include <arm_neon.h>
#endif

/* ---- OpenCL 2.0 Function Pointer Signatures (resolved via cam3ad_stock_opencl_lookup_sym) ---- */
typedef int32_t (*ocl_get_platform_ids_fn)(uint32_t, void **, uint32_t *);
typedef int32_t (*ocl_get_device_ids_fn)(void *, uint64_t, uint32_t, void **, uint32_t *);
typedef void   *(*ocl_create_context_fn)(const intptr_t *, uint32_t, void *const *,
                                         void (*)(const char *, const void *, size_t, void *),
                                         void *, int32_t *);
typedef int32_t (*ocl_release_context_fn)(void *);
typedef void   *(*ocl_create_cmd_queue_fn)(void *, void *, uint64_t, int32_t *);
typedef int32_t (*ocl_release_cmd_queue_fn)(void *);
typedef void   *(*ocl_create_prog_src_fn)(void *, uint32_t, const char **, const size_t *, int32_t *);
typedef int32_t (*ocl_build_program_fn)(void *, uint32_t, void *const *, const char *,
                                        void (*)(void *, void *), void *);
typedef int32_t (*ocl_release_program_fn)(void *);
typedef void   *(*ocl_create_kernel_fn)(void *, const char *, int32_t *);
typedef int32_t (*ocl_release_kernel_fn)(void *);
typedef int32_t (*ocl_set_kernel_arg_fn)(void *, uint32_t, size_t, const void *);
typedef int32_t (*ocl_set_kernel_arg_svm_fn)(void *, uint32_t, const void *);
typedef int32_t (*ocl_enqueue_ndrange_fn)(void *, void *, uint32_t, const size_t *,
                                          const size_t *, const size_t *, uint32_t,
                                          void *const *, void **);
typedef int32_t (*ocl_finish_fn)(void *);
typedef void   *(*ocl_svm_alloc_fn)(void *, uint64_t, size_t, uint32_t);
typedef void    (*ocl_svm_free_fn)(void *, void *);

typedef struct {
	ocl_get_platform_ids_fn    get_platforms;
	ocl_get_device_ids_fn      get_devices;
	ocl_create_context_fn      create_context;
	ocl_release_context_fn     release_context;
	ocl_create_cmd_queue_fn    create_queue;
	ocl_release_cmd_queue_fn   release_queue;
	ocl_create_prog_src_fn     create_program;
	ocl_build_program_fn       build_program;
	ocl_release_program_fn     release_program;
	ocl_create_kernel_fn       create_kernel;
	ocl_release_kernel_fn      release_kernel;
	ocl_set_kernel_arg_fn      set_arg;
	ocl_set_kernel_arg_svm_fn  set_arg_svm;
	ocl_enqueue_ndrange_fn     enqueue;
	ocl_finish_fn              finish;
	ocl_svm_alloc_fn           svm_alloc;
	ocl_svm_free_fn            svm_free;

	void *platform;
	void *device;
	void *context;
	void *queue;
	void *program;
	bool  job_scoped;
} m3_ocl_runner_t;

static uint64_t
m3_mono_us(void)
{
#ifdef __APPLE__
	return clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000ULL;
#else
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0ULL;
	return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
#endif
}

static inline int
m3_clamp_i(int v, int lo, int hi)
{
	if (v < lo) return lo;
	if (v > hi) return hi;
	return v;
}

static inline float
m3_clamp_f(float v, float lo, float hi)
{
	if (v < lo) return lo;
	if (v > hi) return hi;
	return v;
}

static inline uint16_t
m3_round_clamp_u16(float v, float hi)
{
	if (!(v > 0.0f)) return 0u;
	if (v >= hi) return (uint16_t)hi;
	return (uint16_t)(v + 0.5f);
}

/* ---- Bounded Adaptive Parallel Helper (delegates to shared job-scoped worker pool, 0 persistent threads) ---- */
enum { M3_PAR_MAX_WORKERS = 8 };

typedef cam3ad_ocl_range_fn m3_par_range_fn;

static inline void
m3_parallel_for(int count, int min_per_worker, m3_par_range_fn fn, void *ctx)
{
	cam3ad_ocl_parallel_for_tid(count, min_per_worker, fn, ctx);
}

/* ---- OS Resident Footprint Probe (iOS Jetsam phys_footprint / Linux statm) ---- */
void
cam3ad_m3_trim_heap(void)
{
#ifdef __APPLE__
	malloc_zone_pressure_relief(NULL, 0);
#endif
}

uint32_t
cam3ad_m3_get_rss_kb(void)
{
#ifdef __APPLE__
	task_vm_info_data_t vminfo;
	mach_msg_type_number_t vmcount = TASK_VM_INFO_COUNT;
	if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&vminfo, &vmcount) == KERN_SUCCESS &&
	    vminfo.phys_footprint > 0u) {
		return (uint32_t)(vminfo.phys_footprint / 1024ULL);
	}
	mach_task_basic_info_data_t binfo;
	mach_msg_type_number_t bcount = MACH_TASK_BASIC_INFO_COUNT;
	if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&binfo, &bcount) == KERN_SUCCESS) {
		return (uint32_t)(binfo.resident_size / 1024ULL);
	}
	return 0u;
#else
	FILE *fp = fopen("/proc/self/statm", "r");
	if (fp == NULL) return 0u;
	unsigned long size_pg = 0ul, res_pg = 0ul;
	int n = fscanf(fp, "%lu %lu", &size_pg, &res_pg);
	fclose(fp);
	if (n < 2) return 0u;
	long pgsz = sysconf(_SC_PAGESIZE);
	if (pgsz <= 0L) pgsz = 4096L;
	return (uint32_t)(((uint64_t)res_pg * (uint64_t)pgsz) / 1024ULL);
#endif
}

/* ---- OpenCL 2.0 Runner Lifecycle ---- */
static int
m3_ocl_init(m3_ocl_runner_t *r)
{
	if (r == NULL) return -1;
	memset(r, 0, sizeof(*r));

	r->get_platforms   = (ocl_get_platform_ids_fn)cam3ad_stock_opencl_lookup_sym("clGetPlatformIDs");
	r->get_devices     = (ocl_get_device_ids_fn)cam3ad_stock_opencl_lookup_sym("clGetDeviceIDs");
	r->create_context  = (ocl_create_context_fn)cam3ad_stock_opencl_lookup_sym("clCreateContext");
	r->release_context = (ocl_release_context_fn)cam3ad_stock_opencl_lookup_sym("clReleaseContext");
	r->create_queue    = (ocl_create_cmd_queue_fn)cam3ad_stock_opencl_lookup_sym("clCreateCommandQueue");
	r->release_queue   = (ocl_release_cmd_queue_fn)cam3ad_stock_opencl_lookup_sym("clReleaseCommandQueue");
	r->create_program  = (ocl_create_prog_src_fn)cam3ad_stock_opencl_lookup_sym("clCreateProgramWithSource");
	r->build_program   = (ocl_build_program_fn)cam3ad_stock_opencl_lookup_sym("clBuildProgram");
	r->release_program = (ocl_release_program_fn)cam3ad_stock_opencl_lookup_sym("clReleaseProgram");
	r->create_kernel   = (ocl_create_kernel_fn)cam3ad_stock_opencl_lookup_sym("clCreateKernel");
	r->release_kernel  = (ocl_release_kernel_fn)cam3ad_stock_opencl_lookup_sym("clReleaseKernel");
	r->set_arg         = (ocl_set_kernel_arg_fn)cam3ad_stock_opencl_lookup_sym("clSetKernelArg");
	r->set_arg_svm     = (ocl_set_kernel_arg_svm_fn)cam3ad_stock_opencl_lookup_sym("clSetKernelArgSVMPointer");
	r->enqueue         = (ocl_enqueue_ndrange_fn)cam3ad_stock_opencl_lookup_sym("clEnqueueNDRangeKernel");
	r->finish          = (ocl_finish_fn)cam3ad_stock_opencl_lookup_sym("clFinish");
	r->svm_alloc       = (ocl_svm_alloc_fn)cam3ad_stock_opencl_lookup_sym("clSVMAlloc");
	r->svm_free        = (ocl_svm_free_fn)cam3ad_stock_opencl_lookup_sym("clSVMFree");

	if (!r->get_platforms || !r->get_devices || !r->create_context || !r->release_context ||
	    !r->create_queue || !r->release_queue || !r->create_program || !r->build_program ||
	    !r->release_program || !r->create_kernel || !r->release_kernel || !r->set_arg ||
	    !r->set_arg_svm || !r->enqueue || !r->finish || !r->svm_alloc || !r->svm_free) {
		return -2;
	}

	uint32_t np = 0u, nd = 0u;
	int32_t err = CAM3AD_CL_SUCCESS;
	if (r->get_platforms(1u, &r->platform, &np) != CAM3AD_CL_SUCCESS || np == 0u) return -3;
	if (r->get_devices(r->platform, CAM3AD_CL_DEVICE_TYPE_GPU, 1u, &r->device, &nd) != CAM3AD_CL_SUCCESS || nd == 0u) {
		return -4;
	}
	r->context = r->create_context(NULL, 1u, &r->device, NULL, NULL, &err);
	if (r->context == NULL || err != CAM3AD_CL_SUCCESS) return -5;
	r->queue = r->create_queue(r->context, r->device, 0ULL, &err);
	if (r->queue == NULL || err != CAM3AD_CL_SUCCESS) {
		r->release_context(r->context);
		r->context = NULL;
		return -6;
	}
	const char *dummy_src = "/* stock 32-kernel builtin catalog */";
	size_t dummy_len = strlen(dummy_src);
	r->program = r->create_program(r->context, 1u, &dummy_src, &dummy_len, &err);
	if (r->program == NULL || err != CAM3AD_CL_SUCCESS) {
		r->release_queue(r->queue);
		r->release_context(r->context);
		r->queue = NULL;
		r->context = NULL;
		return -7;
	}
	if (r->build_program(r->program, 1u, &r->device, "", NULL, NULL) != CAM3AD_CL_SUCCESS) {
		r->release_program(r->program);
		r->release_queue(r->queue);
		r->release_context(r->context);
		r->program = NULL;
		r->queue = NULL;
		r->context = NULL;
		return -8;
	}
	cam3ad_ocl_job_scope_begin();
	r->job_scoped = true;
	return 0;
}

static void
m3_ocl_destroy(m3_ocl_runner_t *r)
{
	if (r == NULL) return;
	const bool had_scope = r->job_scoped;
	if (r->program != NULL && r->release_program != NULL) r->release_program(r->program);
	if (r->queue != NULL && r->release_queue != NULL) r->release_queue(r->queue);
	if (r->context != NULL && r->release_context != NULL) r->release_context(r->context);
	memset(r, 0, sizeof(*r));
	if (had_scope) {
		cam3ad_ocl_job_scope_end();
	}
}

static void *
m3_svm_alloc(m3_ocl_runner_t *r, size_t nbytes)
{
	if (r == NULL || r->svm_alloc == NULL || nbytes == 0u) return NULL;
	return r->svm_alloc(r->context, 0u, nbytes, 64u);
}

static void
m3_svm_free(m3_ocl_runner_t *r, void *ptr)
{
	if (r == NULL || r->svm_free == NULL || ptr == NULL) return;
	r->svm_free(r->context, ptr);
}

static float
m3_bilerp_17x13(const float *grid, float u, float v)
{
	const float uc = m3_clamp_f(u, 0.0f, (float)(CAM3AD_M3_HDR_LSC_W - 1u));
	const float vc = m3_clamp_f(v, 0.0f, (float)(CAM3AD_M3_HDR_LSC_H - 1u));
	const uint32_t x0 = (uint32_t)uc;
	const uint32_t y0 = (uint32_t)vc;
	const uint32_t x1 = (x0 + 1u < CAM3AD_M3_HDR_LSC_W) ? (x0 + 1u) : x0;
	const uint32_t y1 = (y0 + 1u < CAM3AD_M3_HDR_LSC_H) ? (y0 + 1u) : y0;
	const float fx = uc - (float)x0;
	const float fy = vc - (float)y0;
	const float g00 = grid[y0 * CAM3AD_M3_HDR_LSC_W + x0];
	const float g01 = grid[y0 * CAM3AD_M3_HDR_LSC_W + x1];
	const float g10 = grid[y1 * CAM3AD_M3_HDR_LSC_W + x0];
	const float g11 = grid[y1 * CAM3AD_M3_HDR_LSC_W + x1];
	return (1.0f - fx) * (1.0f - fy) * g00 +
	       fx          * (1.0f - fy) * g01 +
	       (1.0f - fx) * fy          * g10 +
	       fx          * fy          * g11;
}

bool
cam3ad_m3_convert_eeprom_lsc_to_gain_rgba(
    const float *r_in, const float *gr_in, const float *gb_in, const float *b_in,
    bool is_isz_2x,
    float *out_lsc_rgba, uint32_t out_cap_floats,
    int32_t *out_lsc_w, int32_t *out_lsc_h)
{
	if (out_lsc_w != NULL) *out_lsc_w = 0;
	if (out_lsc_h != NULL) *out_lsc_h = 0;
	if (r_in == NULL || gr_in == NULL || gb_in == NULL || b_in == NULL ||
	    out_lsc_rgba == NULL || out_cap_floats < CAM3AD_M3_HDR_LSC_FLOATS) {
		return false;
	}
	const float *chs[4] = { r_in, gr_in, gb_in, b_in };
	const uint32_t W = CAM3AD_M3_HDR_LSC_W;
	const uint32_t H = CAM3AD_M3_HDR_LSC_H;
	const uint32_t N = W * H;
	const uint32_t ctr_idx = (H / 2u) * W + (W / 2u); /* 6*17 + 8 = 110 */
	float full_gain[4][CAM3AD_M3_HDR_LSC_W * CAM3AD_M3_HDR_LSC_H];

	for (uint32_t c = 0u; c < 4u; c++) {
		const float *src = chs[c];
		float ctr = src[ctr_idx];
		if (!isfinite(ctr) || ctr <= 1e-3f) {
			return false;
		}
		float c0 = src[0u];
		float c1 = src[W - 1u];
		float c2 = src[(H - 1u) * W];
		float c3 = src[N - 1u];
		if (!isfinite(c0) || !isfinite(c1) || !isfinite(c2) || !isfinite(c3)) {
			return false;
		}
		const float corner_avg = 0.25f * (c0 + c1 + c2 + c3);
		const bool is_shading = (corner_avg < ctr);
		float ref = ctr;
		if (is_shading) {
			for (uint32_t i = 0u; i < N; i++) {
				if (!isfinite(src[i]) || src[i] <= 1e-3f) return false;
				if (src[i] > ref) ref = src[i];
			}
		} else {
			for (uint32_t i = 0u; i < N; i++) {
				if (!isfinite(src[i]) || src[i] <= 1e-3f) return false;
				if (src[i] < ref) ref = src[i];
			}
		}
		for (uint32_t i = 0u; i < N; i++) {
			float g = is_shading ? (ref / src[i]) : (src[i] / ref);
			full_gain[c][i] = m3_clamp_f(g, 1.0f, 8.0f);
		}
	}

	if (!is_isz_2x) {
		for (uint32_t y = 0u; y < H; y++) {
			for (uint32_t x = 0u; x < W; x++) {
				const uint32_t idx = y * W + x;
				float *dst = out_lsc_rgba + (size_t)idx * 4u;
				dst[0] = full_gain[0][idx];
				dst[1] = full_gain[1][idx];
				dst[2] = full_gain[2][idx];
				dst[3] = full_gain[3][idx];
			}
		}
	} else {
		/* OV50E40 2x ISZ crops sensor center 50% ([25%..75%] in X & Y -> u in [4..12], v in [3..9]):
		 * resample center 50% bilinearly and re-normalize minimum to 1.0f per channel. */
		float min_c[4] = { 1e9f, 1e9f, 1e9f, 1e9f };
		for (uint32_t y = 0u; y < H; y++) {
			const float v = 3.0f + ((float)y * 6.0f) / (float)(H - 1u);
			for (uint32_t x = 0u; x < W; x++) {
				const float u = 4.0f + ((float)x * 8.0f) / (float)(W - 1u);
				float *dst = out_lsc_rgba + (size_t)(y * W + x) * 4u;
				for (uint32_t c = 0u; c < 4u; c++) {
					float g = m3_bilerp_17x13(full_gain[c], u, v);
					dst[c] = g;
					if (g < min_c[c]) min_c[c] = g;
				}
			}
		}
		for (uint32_t i = 0u; i < N; i++) {
			float *dst = out_lsc_rgba + (size_t)i * 4u;
			for (uint32_t c = 0u; c < 4u; c++) {
				float g = (min_c[c] > 1e-3f) ? (dst[c] / min_c[c]) : dst[c];
				dst[c] = m3_clamp_f(g, 1.0f, 8.0f);
			}
		}
	}

	if (out_lsc_w != NULL) *out_lsc_w = (int32_t)W;
	if (out_lsc_h != NULL) *out_lsc_h = (int32_t)H;
	return true;
}

/* ---- 1. Stock-Aligned Route Selection ---- */
cam3ad_m3_route_t
cam3ad_m3_select_route(const cam3ad_m3_mf_req_t *req)
{
	if (req == NULL) return CAM3AD_M3_ROUTE_BYPASS_1F;

	const uint32_t n_norm = req->num_normal;
	const uint32_t n_short = req->num_short;
	const bool hdr_valid = (n_short >= 1u && isfinite(req->hdr_gain) && req->hdr_gain > 1.25f);

	if (req->route != (uint32_t)CAM3AD_M3_ROUTE_AUTO) {
		switch ((cam3ad_m3_route_t)req->route) {
		case CAM3AD_M3_ROUTE_STAGE3_DGHDR:
			if (n_short >= 2u && hdr_valid) return CAM3AD_M3_ROUTE_STAGE3_DGHDR;
			if (hdr_valid) return CAM3AD_M3_ROUTE_STAGE3_HDR;
			return (n_norm >= 2u) ? CAM3AD_M3_ROUTE_STAGE2_MFNR : CAM3AD_M3_ROUTE_STAGE1_AI_1F;
		case CAM3AD_M3_ROUTE_STAGE3_HDR:
			if (hdr_valid) return CAM3AD_M3_ROUTE_STAGE3_HDR;
			return (n_norm >= 2u) ? CAM3AD_M3_ROUTE_STAGE2_MFNR : CAM3AD_M3_ROUTE_STAGE1_AI_1F;
		case CAM3AD_M3_ROUTE_STAGE2_MFNR:
			return (n_norm >= 2u) ? CAM3AD_M3_ROUTE_STAGE2_MFNR : CAM3AD_M3_ROUTE_STAGE1_AI_1F;
		case CAM3AD_M3_ROUTE_STAGE1_AI_1F:
			return CAM3AD_M3_ROUTE_STAGE1_AI_1F;
		case CAM3AD_M3_ROUTE_BYPASS_1F:
		default:
			return CAM3AD_M3_ROUTE_BYPASS_1F;
		}
	}

	/* AUTO selection aligned with Stock NX789J adaptive_shutter policy */
	if (n_short >= 2u && hdr_valid) return CAM3AD_M3_ROUTE_STAGE3_DGHDR;
	if (n_short >= 1u && hdr_valid) return CAM3AD_M3_ROUTE_STAGE3_HDR;
	if (n_norm >= 2u) return CAM3AD_M3_ROUTE_STAGE2_MFNR;

	/* Wave 23: align 1F low-light lux trigger with Stock NX789J adaptive_shutter_config.xml
	 * (OV50E40 Wide cam0/30 = 350.0, OV50D40 UW cam2 = 345.0, fallback = 380.0) and inspect
	 * the first normal exposure slot (is_short == 0) instead of hardcoded slots[0]. */
	const cam3ad_m3_mf_frame_slot_t *anchor_sl = &req->slots[0];
	uint32_t total_sl = n_norm + n_short;
	if (total_sl > CAM3AD_M3_MAX_TOTAL_FRAMES) total_sl = CAM3AD_M3_MAX_TOTAL_FRAMES;
	for (uint32_t si = 0u; si < total_sl; si++) {
		if (req->slots[si].is_short == 0u) {
			anchor_sl = &req->slots[si];
			break;
		}
	}
	float lowlight_lux_thr = 380.0f;
	if (req->camera_id == 0u || req->camera_id == 30u) {
		lowlight_lux_thr = 350.0f;
	} else if (req->camera_id == 2u) {
		lowlight_lux_thr = 345.0f;
	}
	const bool night_flag = (req->flags & CAM3AD_M3_MF_F_NIGHT_MODE) != 0u;
	const bool high_iso = (anchor_sl->iso >= 800) ||
	                      (isfinite(anchor_sl->sensor_gain) && anchor_sl->sensor_gain >= 4.0f) ||
	                      (isfinite(req->lux_index) && req->lux_index >= lowlight_lux_thr);
	if (night_flag || high_iso) {
		return CAM3AD_M3_ROUTE_STAGE1_AI_1F;
	}
	return CAM3AD_M3_ROUTE_BYPASS_1F;
}

/* ---- 1b. Wave 26 Stock Stage 2 MFNR Mode Parser & Resolver ---- */
int
cam3ad_m3_parse_mfnr_mode(const char *s, cam3ad_m3_mfnr_mode_t *out_mode)
{
	if (s == NULL || s[0] == '\0' || out_mode == NULL) {
		return -1;
	}
	if (strcmp(s, "auto") == 0 || strcmp(s, "AUTO") == 0) {
		*out_mode = CAM3AD_M3_MFNR_MODE_AUTO;
		return 0;
	}
	if (strcmp(s, "align") == 0 || strcmp(s, "ALIGN") == 0) {
		*out_mode = CAM3AD_M3_MFNR_MODE_ALIGN;
		return 0;
	}
	if (strcmp(s, "net") == 0 || strcmp(s, "NET") == 0) {
		*out_mode = CAM3AD_M3_MFNR_MODE_NET;
		return 0;
	}
	return -1;
}

const char *
cam3ad_m3_mfnr_mode_name(cam3ad_m3_mfnr_mode_t mode)
{
	switch (mode) {
	case CAM3AD_M3_MFNR_MODE_ALIGN: return "align";
	case CAM3AD_M3_MFNR_MODE_NET:   return "net";
	case CAM3AD_M3_MFNR_MODE_AUTO:
	default:                        return "auto";
	}
}

cam3ad_m3_mfnr_mode_t
cam3ad_m3_resolve_mfnr_mode(uint32_t requested_mode)
{
	if (requested_mode == (uint32_t)CAM3AD_M3_MFNR_MODE_ALIGN) {
		return CAM3AD_M3_MFNR_MODE_ALIGN;
	}
	if (requested_mode == (uint32_t)CAM3AD_M3_MFNR_MODE_NET) {
		return CAM3AD_M3_MFNR_MODE_NET;
	}
	const char *env = getenv(CAM3AD_M3_MFNR_MODE_ENV);
	cam3ad_m3_mfnr_mode_t parsed = CAM3AD_M3_MFNR_MODE_AUTO;
	if (env != NULL && cam3ad_m3_parse_mfnr_mode(env, &parsed) == 0) {
		return parsed;
	}
	return CAM3AD_M3_MFNR_MODE_AUTO;
}

/* ---- 2. Binary-Verified Jetsam Zero-Kill Memory Budget Planner ---- */
static uint32_t
m3_estimate_internal_mb(cam3ad_m3_route_t route, uint64_t npix)
{
	double scale = (double)npix / (4096.0 * 3072.0);
	if (scale < 0.0625) scale = 0.0625;
	if (scale > 2.0) scale = 2.0;

	switch (route) {
	case CAM3AD_M3_ROUTE_BYPASS_1F:
		return 0u;
	case CAM3AD_M3_ROUTE_STAGE1_AI_1F:
		/* TFLite 528x528x4 XNNPACK (~37 MiB) + tile crop scratch (~13 MiB at 12MP) */
		return (uint32_t)ceil(13.0 * scale + 37.0);
	case CAM3AD_M3_ROUTE_STAGE2_MFNR:
		/* cal_mean_down + var + align + alt_mean + merge + TFLite XNNPACK (~85 MiB at 12MP) */
		return (uint32_t)ceil(48.0 * scale + 37.0);
	case CAM3AD_M3_ROUTE_STAGE3_HDR:
		/* hdr_merge float (48 MiB) + tone_map pyramid + masks + TFLite (~118 MiB at 12MP) */
		return (uint32_t)ceil(86.0 * scale + 32.0);
	case CAM3AD_M3_ROUTE_STAGE3_DGHDR:
		/* Stage 3 HDR + dual-short deghost masks & blur (~128 MiB at 12MP) */
		return (uint32_t)ceil(96.0 * scale + 32.0);
	default:
		return 0u;
	}
}

static uint32_t
m3_estimate_raw16_mb(cam3ad_m3_route_t route, uint32_t n_norm, uint32_t n_short, uint64_t npix)
{
	uint32_t n_frames = 0u;
	switch (route) {
	case CAM3AD_M3_ROUTE_BYPASS_1F:
		return 0u;
	case CAM3AD_M3_ROUTE_STAGE1_AI_1F:
		n_frames = 2u; /* 1 in + 1 out */
		break;
	case CAM3AD_M3_ROUTE_STAGE2_MFNR:
		n_frames = n_norm + 1u; /* N in + 1 out */
		break;
	case CAM3AD_M3_ROUTE_STAGE3_HDR:
	case CAM3AD_M3_ROUTE_STAGE3_DGHDR:
		n_frames = n_norm + n_short + 1u; /* N normal + S short + 1 out */
		break;
	default:
		return 0u;
	}
	uint64_t bytes = (uint64_t)n_frames * npix * sizeof(uint16_t);
	return (uint32_t)((bytes + (1024ULL * 1024ULL - 1ULL)) / (1024ULL * 1024ULL));
}

static uint32_t
m3_estimate_ocl_only_mb(cam3ad_m3_route_t route, uint32_t n_norm, uint64_t npix)
{
	double scale = (double)npix / (4096.0 * 3072.0);
	if (scale < 0.0625) scale = 0.0625;
	if (scale > 2.0) scale = 2.0;
	switch (route) {
	case CAM3AD_M3_ROUTE_STAGE1_AI_1F:  return (uint32_t)ceil(13.0 * scale);
	case CAM3AD_M3_ROUTE_STAGE2_MFNR: {
		double base = 48.0 + ((n_norm > 4u) ? (double)(n_norm - 4u) * 6.0 : 0.0);
		return (uint32_t)ceil(base * scale);
	}
	case CAM3AD_M3_ROUTE_STAGE3_HDR:
		/* Wave 39 silicon-verified svmAlloc peak of libmfnr_network.so::mfnr_network_denoising_hdr_in_raw_10:
		 * Wave 37 measured exact 11-alloc peak = 138,163 KB (134.93 MiB: 2x48 MiB float SVM + 6 MiB
		 * DenoisingResource + 26-28 MiB AlignMerge + 6 MiB tone_map_raw @ 0x266708). Wave 38's 128 MiB
		 * estimate let ocl_cap_mb drop to ~130 MiB when post-M4 RSS was 140 MB, starving tone_map_raw's
		 * 11th 6,144 KB svmAlloc -> NULL -> all-black Y=0! Reserve 140 MiB (N>=2) / 136 MiB (N=1) so
		 * svmAlloc NEVER returns NULL and post-M4 RSS cleanly trims 2N+1S -> 1N+1S (< 368 MiB RSS). */
		return (uint32_t)ceil(((n_norm >= 2u) ? 140.0 : 136.0) * scale);
	case CAM3AD_M3_ROUTE_STAGE3_DGHDR:
		return (uint32_t)ceil(((n_norm >= 2u) ? 144.0 : 138.0) * scale);
	default:                            return 0u;
	}
}

static uint32_t
m3_plan_route_peak_delta_mb(
    cam3ad_m3_route_t route, uint32_t n_norm, uint32_t n_short,
    uint64_t npix, uint32_t stock_so_extra_mb, uint32_t plan_flags,
    uint32_t *out_raw16_mb, uint32_t *out_internal_mb)
{
	if (route == CAM3AD_M3_ROUTE_BYPASS_1F) {
		*out_raw16_mb = 0u;
		*out_internal_mb = 0u;
		return 0u;
	}
	const uint32_t raw16_mb = m3_estimate_raw16_mb(route, n_norm, n_short, npix);
	if ((plan_flags & CAM3AD_M3_PLAN_F_DEFERRED_XNNPACK) != 0u) {
		/* Wave 21 two-phase disjoint peak:
		 *   Phase 5a (OpenCL align+merge): raw16_mb + ocl_only_mb (XNNPACK still deferred!)
		 *   Phase 5c (XNNPACK neural): for Stage 2 MFNR, norm_u16[1..N-1] + SVM are freed first ->
		 *     only 2 RAW16 buffers + unfaulted stock_so_extra_mb coexist! */
		const uint32_t ocl_mb = m3_estimate_ocl_only_mb(route, n_norm, npix);
		const uint32_t p1_delta = raw16_mb + ocl_mb;
		uint32_t p2_raw_mb = (route == CAM3AD_M3_ROUTE_STAGE2_MFNR)
		    ? m3_estimate_raw16_mb(CAM3AD_M3_ROUTE_STAGE1_AI_1F, 1u, 0u, npix)
		    : raw16_mb;
		uint32_t p2_delta = p2_raw_mb + stock_so_extra_mb;
		if (route == CAM3AD_M3_ROUTE_STAGE1_AI_1F) {
			p2_delta += ocl_mb;
		} else if (route == CAM3AD_M3_ROUTE_STAGE3_HDR || route == CAM3AD_M3_ROUTE_STAGE3_DGHDR) {
			/* Wave 38 silicon-verified RSS model: during Stage 3 HDR Phase 2 (113-node
			 * XNNPACK inside network_denoising_in_hdr_raw), the float SVM buffers remain
			 * live alongside XNNPACK activations (~+48 MiB incremental above OCL-only peak).
			 * Keeps 92 MiB->2N+2S, 104 MiB->2N+1S, and 128..145 MiB->1N+1S cleanly < 368 MiB. */
			double scale = (double)npix / (4096.0 * 3072.0);
			if (scale < 0.0625) scale = 0.0625;
			if (scale > 2.0) scale = 2.0;
			p2_delta += (uint32_t)ceil(48.0 * scale);
		}
		const uint32_t max_delta = (p1_delta >= p2_delta) ? p1_delta : p2_delta;
		*out_raw16_mb = raw16_mb;
		*out_internal_mb = (max_delta > raw16_mb) ? (max_delta - raw16_mb) : ocl_mb;
		return max_delta;
	}
	if ((plan_flags & CAM3AD_M3_PLAN_F_XNNPACK_RESIDENT) != 0u) {
		/* Wave 21: XNNPACK is ALREADY resident in cur_rss_kb (unfaulted == 0).
		 * Do NOT double-count +37/+120 MiB TFLite on top of cur_rss_kb! */
		const uint32_t ocl_mb = m3_estimate_ocl_only_mb(route, n_norm, npix);
		*out_raw16_mb = raw16_mb;
		*out_internal_mb = ocl_mb;
		return raw16_mb + ocl_mb;
	}
	const uint32_t internal_mb = m3_estimate_internal_mb(route, npix) + stock_so_extra_mb;
	*out_raw16_mb = raw16_mb;
	*out_internal_mb = internal_mb;
	return raw16_mb + internal_mb;
}

static uint32_t
m3_plan_two_phase_peak_mb(
    uint32_t base_mb, uint32_t raw16_mb, uint32_t delta_mb,
    bool purge_shm_early, uint32_t resident_mf_shm_mb,
    uint32_t *out_exec_base_mb)
{
	const uint32_t unpack_peak = base_mb + raw16_mb;
	uint32_t exec_base = base_mb;
	if (purge_shm_early && resident_mf_shm_mb > 0u) {
		uint32_t shm_rel = resident_mf_shm_mb;
		if (base_mb <= 32u) {
			shm_rel = 0u;
		} else if (base_mb < 32u + shm_rel) {
			shm_rel = base_mb - 32u;
		}
		exec_base = base_mb - shm_rel;
	}
	if (out_exec_base_mb != NULL) {
		*out_exec_base_mb = exec_base;
	}
	const uint32_t exec_peak = exec_base + delta_mb;
	return (unpack_peak >= exec_peak) ? unpack_peak : exec_peak;
}

int
cam3ad_m3_plan_jetsam_budget_v3(
    uint32_t width, uint32_t height,
    uint32_t req_normal, uint32_t req_short,
    cam3ad_m3_route_t route,
    uint32_t cur_rss_kb, bool m4_warm_active,
    uint32_t soft_limit_mb, uint32_t hard_limit_mb,
    uint32_t stock_so_extra_mb,
    uint32_t plan_flags,
    uint32_t resident_mf_shm_mb,
    cam3ad_m3_jetsam_plan_t *out_plan)
{
	if (out_plan == NULL || width < 64u || height < 64u || (width & 7u) != 0u || (height & 7u) != 0u) {
		return -1;
	}
	memset(out_plan, 0, sizeof(*out_plan));

	if (soft_limit_mb == 0u) soft_limit_mb = CAM3AD_M3_JETSAM_SOFT_MB;
	if (hard_limit_mb == 0u) hard_limit_mb = CAM3AD_M3_JETSAM_HARD_MB;
	if (hard_limit_mb < soft_limit_mb) hard_limit_mb = soft_limit_mb;
	const uint32_t safe_target_mb = (soft_limit_mb > 16u) ? (soft_limit_mb - 16u) : soft_limit_mb;
	/* Strict < 368 MiB ceiling (<= 367 MiB) for active M3 bursts & OpenCL SVM budget.
	 * Wave 26: when CAM3AD_M3_PLAN_F_LIVE_SAFE_CAP is set (live daemon with lazy MAP_SHARED SHM),
	 * enforce conservative <= 350 MiB ceiling (>= 18 MiB cushion under 368 MiB) and cap 12MP
	 * Stage 2 MFNR to <= 6 frames while preserving N=5 uncapped! */
	uint32_t safe_strict_max = (safe_target_mb > 1u) ? (safe_target_mb - 1u) : safe_target_mb;
	const bool live_safe_cap = (plan_flags & CAM3AD_M3_PLAN_F_LIVE_SAFE_CAP) != 0u;
	if (live_safe_cap) {
		const uint32_t live_ceil = (soft_limit_mb > 34u) ? (soft_limit_mb - 34u) : safe_strict_max;
		if (live_ceil < safe_strict_max) {
			safe_strict_max = live_ceil;
		}
	}

	uint32_t n_norm = req_normal;
	uint32_t n_short = req_short;
	bool capped = false;
	if (n_norm == 0u) n_norm = 1u;
	if (n_norm > CAM3AD_M3_MAX_NORMAL_FRAMES) {
		n_norm = CAM3AD_M3_MAX_NORMAL_FRAMES;
		capped = true;
	}
	if (n_short > CAM3AD_M3_MAX_SHORT_FRAMES) {
		n_short = CAM3AD_M3_MAX_SHORT_FRAMES;
		capped = true;
	}
	if (n_norm + n_short > CAM3AD_M3_MAX_TOTAL_FRAMES) {
		n_norm = CAM3AD_M3_MAX_TOTAL_FRAMES - n_short;
		capped = true;
	}

	if (route == CAM3AD_M3_ROUTE_AUTO) {
		if (n_short >= 2u) route = CAM3AD_M3_ROUTE_STAGE3_DGHDR;
		else if (n_short == 1u) route = CAM3AD_M3_ROUTE_STAGE3_HDR;
		else if (n_norm >= 2u) route = CAM3AD_M3_ROUTE_STAGE2_MFNR;
		else route = CAM3AD_M3_ROUTE_STAGE1_AI_1F;
	}

	const uint64_t npix = (uint64_t)width * (uint64_t)height;
	if (live_safe_cap && route == CAM3AD_M3_ROUTE_STAGE2_MFNR &&
	    npix >= 10000000ULL && soft_limit_mb <= CAM3AD_M3_JETSAM_SOFT_MB &&
	    n_norm > CAM3AD_M3_LIVE_STAGE2_MAX_FRAMES_12MP) {
		n_norm = CAM3AD_M3_LIVE_STAGE2_MAX_FRAMES_12MP;
		capped = true;
	}
	const uint32_t cur_mb = (cur_rss_kb + 1023u) / 1024u;
	uint32_t base_mb = cur_mb;
	bool park_m4 = false;

	uint32_t raw16_mb = 0u, internal_mb = 0u;
	uint32_t delta_mb = m3_plan_route_peak_delta_mb(route, n_norm, n_short, npix,
	    stock_so_extra_mb, plan_flags, &raw16_mb, &internal_mb);
	bool purge_shm_early = (route != CAM3AD_M3_ROUTE_BYPASS_1F) && ((n_norm + n_short) >= 2u);
	uint32_t exec_base_mb = base_mb;
	uint32_t peak_mb = m3_plan_two_phase_peak_mb(base_mb, raw16_mb, delta_mb,
	    purge_shm_early, resident_mf_shm_mb, &exec_base_mb);

	/* Layer 1 Guard: Park M4 warm dual-ICP (~125 MiB) BEFORE multi-frame RAW16 allocations
	 * whenever keeping M4 warm would push predicted peak past safe_target_mb (368 MiB). */
	if (m4_warm_active && route != CAM3AD_M3_ROUTE_BYPASS_1F && peak_mb > safe_strict_max) {
		park_m4 = true;
		uint32_t release_mb = CAM3AD_M3_M4_WARM_RSS_EST_MB;
		if (base_mb <= 64u) {
			release_mb = 0u;
		} else if (base_mb < 64u + release_mb) {
			release_mb = base_mb - 64u;
		}
		base_mb -= release_mb;
		peak_mb = m3_plan_two_phase_peak_mb(base_mb, raw16_mb, delta_mb,
		    purge_shm_early, resident_mf_shm_mb, &exec_base_mb);
	}

	/* Layer 3 Guard: Dynamic burst-depth capping until predicted peak < safe_target_mb (< 368 MiB)
	 * AND remaining OpenCL SVM headroom >= ocl_need_mb (Stock libmfnr_network.so never NULL-checks
	 * svmAlloc(), so starving ocl_cap_mb below actual peak SVM causes SIGSEGV @ AlignMergeAlgorithm::doFirst!). */
	uint32_t ocl_need_mb = (route != CAM3AD_M3_ROUTE_BYPASS_1F)
	    ? m3_estimate_ocl_only_mb(route, n_norm, npix) : 0u;
	while (route != CAM3AD_M3_ROUTE_BYPASS_1F &&
	       (peak_mb > safe_strict_max || safe_strict_max < exec_base_mb + raw16_mb + ocl_need_mb)) {
		capped = true;
		if (live_safe_cap && route == CAM3AD_M3_ROUTE_STAGE3_DGHDR && n_short >= 2u && n_norm > 2u) {
			/* Wave 35/36: Under live_safe_cap (<= 350 MiB), trim 4N+2S -> 3N+2S -> 2N+2S BEFORE dropping
			 * the 2nd short frame so true Stock 2-short DeghostHDR stays active whenever SVM budget permits. */
			n_norm--;
		} else if (route == CAM3AD_M3_ROUTE_STAGE3_DGHDR && n_short >= 2u) {
			n_short = 1u;
			route = CAM3AD_M3_ROUTE_STAGE3_HDR;
		} else if (route == CAM3AD_M3_ROUTE_STAGE3_HDR && n_norm > 1u) {
			n_norm--;
		} else if (route == CAM3AD_M3_ROUTE_STAGE3_HDR && n_norm <= 1u) {
			n_short = 0u;
			route = CAM3AD_M3_ROUTE_STAGE1_AI_1F;
		} else if (route == CAM3AD_M3_ROUTE_STAGE2_MFNR && n_norm > 2u) {
			n_norm--;
		} else if (route == CAM3AD_M3_ROUTE_STAGE2_MFNR && n_norm <= 2u) {
			n_norm = 1u;
			route = CAM3AD_M3_ROUTE_STAGE1_AI_1F;
		} else if (route == CAM3AD_M3_ROUTE_STAGE1_AI_1F) {
			n_norm = 1u;
			n_short = 0u;
			route = CAM3AD_M3_ROUTE_BYPASS_1F;
		} else {
			break;
		}
		delta_mb = m3_plan_route_peak_delta_mb(route, n_norm, n_short, npix,
		    stock_so_extra_mb, plan_flags, &raw16_mb, &internal_mb);
		purge_shm_early = (route != CAM3AD_M3_ROUTE_BYPASS_1F) && ((n_norm + n_short) >= 2u);
		peak_mb = m3_plan_two_phase_peak_mb(base_mb, raw16_mb, delta_mb,
		    purge_shm_early, resident_mf_shm_mb, &exec_base_mb);
		ocl_need_mb = (route != CAM3AD_M3_ROUTE_BYPASS_1F)
		    ? m3_estimate_ocl_only_mb(route, n_norm, npix) : 0u;
	}

	uint32_t ocl_cap_mb = 16u;
	if (safe_strict_max > exec_base_mb + raw16_mb) {
		ocl_cap_mb = safe_strict_max - (exec_base_mb + raw16_mb);
	}
	if (ocl_cap_mb < 16u) ocl_cap_mb = 16u;
	if (ocl_cap_mb > 224u) ocl_cap_mb = 224u;

	out_plan->route = route;
	out_plan->eff_normal_frames = n_norm;
	out_plan->eff_short_frames = n_short;
	out_plan->frames_capped = capped;
	out_plan->need_park_m4_warm = park_m4;
	out_plan->need_purge_mf_shm_early = purge_shm_early;
	out_plan->raw16_frames_mb = raw16_mb;
	out_plan->m3_internal_mb = internal_mb;
	out_plan->predicted_peak_mb = peak_mb;
	out_plan->soft_headroom_mb = (soft_limit_mb > peak_mb) ? (soft_limit_mb - peak_mb) : 0u;
	out_plan->hard_headroom_mb = (hard_limit_mb > peak_mb) ? (hard_limit_mb - peak_mb) : 0u;
	out_plan->ocl_mem_limit_bytes = (size_t)ocl_cap_mb * 1024u * 1024u;
	out_plan->within_soft_limit = (peak_mb <= soft_limit_mb);
	out_plan->within_hard_limit = (peak_mb <= hard_limit_mb);
	return 0;
}

int
cam3ad_m3_plan_jetsam_budget_v2(
    uint32_t width, uint32_t height,
    uint32_t req_normal, uint32_t req_short,
    cam3ad_m3_route_t route,
    uint32_t cur_rss_kb, bool m4_warm_active,
    uint32_t soft_limit_mb, uint32_t hard_limit_mb,
    uint32_t stock_so_extra_mb,
    uint32_t plan_flags,
    cam3ad_m3_jetsam_plan_t *out_plan)
{
	return cam3ad_m3_plan_jetsam_budget_v3(width, height, req_normal, req_short, route,
	    cur_rss_kb, m4_warm_active, soft_limit_mb, hard_limit_mb, stock_so_extra_mb,
	    plan_flags, 0u, out_plan);
}

int
cam3ad_m3_plan_jetsam_budget_ex(
    uint32_t width, uint32_t height,
    uint32_t req_normal, uint32_t req_short,
    cam3ad_m3_route_t route,
    uint32_t cur_rss_kb, bool m4_warm_active,
    uint32_t soft_limit_mb, uint32_t hard_limit_mb,
    uint32_t stock_so_extra_mb,
    cam3ad_m3_jetsam_plan_t *out_plan)
{
	return cam3ad_m3_plan_jetsam_budget_v2(width, height, req_normal, req_short, route,
	    cur_rss_kb, m4_warm_active, soft_limit_mb, hard_limit_mb, stock_so_extra_mb, 0u, out_plan);
}

int
cam3ad_m3_plan_jetsam_budget(
    uint32_t width, uint32_t height,
    uint32_t req_normal, uint32_t req_short,
    cam3ad_m3_route_t route,
    uint32_t cur_rss_kb, bool m4_warm_active,
    uint32_t soft_limit_mb, uint32_t hard_limit_mb,
    cam3ad_m3_jetsam_plan_t *out_plan)
{
	return cam3ad_m3_plan_jetsam_budget_ex(width, height, req_normal, req_short, route,
	    cur_rss_kb, m4_warm_active, soft_limit_mb, hard_limit_mb, 0u, out_plan);
}

/* ---- 3. Post-M3 -> M4 OFE+IPE680 Scene Handoff ---- */
void
cam3ad_m3_compute_m4_handoff(
    cam3ad_m3_route_t route,
    uint32_t normal_used, uint32_t short_used,
    float sensor_gain, float digital_gain, float adrc_gain, float hdr_gain,
    cam3ad_m3_m4_handoff_t *out_handoff)
{
	if (out_handoff == NULL) return;
	memset(out_handoff, 0, sizeof(*out_handoff));

	const float g_in = (isfinite(sensor_gain) && sensor_gain > 0.0f) ? sensor_gain : 1.0f;
	const float dg_in = (isfinite(digital_gain) && digital_gain >= 1.0f) ? digital_gain : 1.0f;
	const float drc_in = (isfinite(adrc_gain) && adrc_gain >= 1.0f) ? adrc_gain : 1.0f;
	const float hdr_in = (isfinite(hdr_gain) && hdr_gain >= 1.0f) ? hdr_gain : 1.0f;
	const uint32_t n = (normal_used >= 1u) ? normal_used : 1u;
	(void)short_used;

	out_handoff->eff_digital_gain = dg_in;

	switch (route) {
	case CAM3AD_M3_ROUTE_BYPASS_1F:
		out_handoff->eff_sensor_gain = g_in;
		out_handoff->eff_drc_gain = drc_in;
		out_handoff->expected_snr_gain_db = 0.0f;
		break;
	case CAM3AD_M3_ROUTE_STAGE1_AI_1F:
		out_handoff->eff_sensor_gain = fmaxf(1.0f, g_in * 0.65f);
		out_handoff->eff_drc_gain = drc_in;
		out_handoff->expected_snr_gain_db = 3.5f;
		break;
	case CAM3AD_M3_ROUTE_STAGE2_MFNR: {
		const float div = fmaxf(1.0f, sqrtf((float)n) * 0.85f);
		out_handoff->eff_sensor_gain = fmaxf(1.0f, g_in / div);
		out_handoff->eff_drc_gain = drc_in;
		out_handoff->expected_snr_gain_db = (n >= 2u) ? (10.0f * log10f((float)n) * 0.85f) : 0.0f;
		break;
	}
	case CAM3AD_M3_ROUTE_STAGE3_HDR:
	case CAM3AD_M3_ROUTE_STAGE3_DGHDR: {
		const float div = (n >= 2u) ? fmaxf(1.0f, sqrtf((float)n) * 0.85f) : 1.25f;
		out_handoff->eff_sensor_gain = fmaxf(1.0f, g_in / div);
		/* Wave 38: Stock libmfnr_network.so tone_map_raw() already applies full ADRC tone
		 * mapping in RAW space; keep post-M3 M4 LTM203 ADRC minimal (<=1.15f) to prevent
		 * double-LTM shadow washout and preserve deep Stock blacks. */
		float drc_post = 1.0f + 0.15f * m3_clamp_f((drc_in - 1.0f) / fmaxf(hdr_in, 2.0f), 0.0f, 1.0f);
		out_handoff->eff_drc_gain = m3_clamp_f(drc_post, 1.0f, 1.15f);
		out_handoff->expected_snr_gain_db = (n >= 2u) ? (10.0f * log10f((float)n) * 0.85f) : 2.5f;
		break;
	}
	default:
		out_handoff->eff_sensor_gain = g_in;
		out_handoff->eff_drc_gain = drc_in;
		out_handoff->expected_snr_gain_db = 0.0f;
		break;
	}
}

void
cam3ad_m3_refine_handoff_from_quality(
    cam3ad_m3_m4_handoff_t *handoff,
    cam3ad_m3_route_t route,
    uint32_t normal_used,
    float raw_sensor_gain,
    const cam3ad_m3_raw_quality_t *qual)
{
	if (handoff == NULL || qual == NULL || normal_used < 2u) return;
	if (route != CAM3AD_M3_ROUTE_STAGE2_MFNR &&
	    route != CAM3AD_M3_ROUTE_STAGE3_HDR &&
	    route != CAM3AD_M3_ROUTE_STAGE3_DGHDR) {
		return;
	}

	const float g_in = (isfinite(raw_sensor_gain) && raw_sensor_gain >= 1.0f) ? raw_sensor_gain : 1.0f;
	const float max_div = fmaxf(1.0f, sqrtf((float)normal_used) * 0.85f);
	float meas_div = max_div;
	bool has_metric = false;

	/* Effective merged frame count from actual Stock temporal_tile_fusion_rate weights */
	if (isfinite(qual->mean_fusion_weight) && qual->mean_fusion_weight >= 0.0f &&
	    (qual->mean_fusion_weight > 0.0f || qual->ghost_rejected_pct > 0.0f)) {
		const float mw = m3_clamp_f(qual->mean_fusion_weight, 0.0f, 1.0f);
		const float n_eff = 1.0f + (float)(normal_used - 1u) * mw;
		const float w_div = fmaxf(1.0f, sqrtf(n_eff) * 0.85f);
		if (w_div < meas_div) meas_div = w_div;
		has_metric = true;
	}

	/* Measured RAW Bayer noise reduction (only when anchor has real measurable noise >= 0.5 DN).
	 * For Stage 3 RawHDR / DeghostHDR, ADRC tone-mapping scales both signal and noise upward, so
	 * qual->snr_gain_db reports signal-normalized SNR while qual->fused_noise_std holds the true
	 * post-tonemap pixel noise amplitude entering M4 IPE680 ANR142: use anchor_std/fused_std so
	 * M4 never under-denoises ADRC-lifted shadows! */
	if (isfinite(qual->anchor_noise_std) && qual->anchor_noise_std >= 0.5f &&
	    isfinite(qual->snr_gain_db)) {
		float s_div = 1.0f;
		if ((route == CAM3AD_M3_ROUTE_STAGE3_HDR || route == CAM3AD_M3_ROUTE_STAGE3_DGHDR) &&
		    isfinite(qual->fused_noise_std) && qual->fused_noise_std > 1e-4f) {
			s_div = fmaxf(1.0f, qual->anchor_noise_std / qual->fused_noise_std);
		} else {
			const float snr_lin = (qual->snr_gain_db > 0.0f) ? powf(10.0f, qual->snr_gain_db * 0.05f) : 1.0f;
			s_div = fmaxf(1.0f, snr_lin);
		}
		if (s_div < meas_div) meas_div = s_div;
		has_metric = true;
	}

	if (has_metric) {
		meas_div = m3_clamp_f(meas_div, 1.0f, max_div);
		handoff->eff_sensor_gain = fmaxf(1.0f, g_in / meas_div);
		handoff->expected_snr_gain_db = (meas_div > 1.0f) ? (20.0f * log10f(meas_div)) : 0.0f;
	}
}

/* ---- 4. Bit-Exact MIPI CSI-2 10-bit Packed RAW10 Unpack & Pack (ARM64 NEON + Adaptive Parallel) ---- */
typedef struct {
	const uint8_t *raw10;
	uint16_t      *out_u16;
	uint32_t       width;
	uint32_t       stride;
} m3_unpack_raw10_ctx_t;

static void
m3_unpack_raw10_rows(int y0, int y1, int tid, void *vctx)
{
	(void)tid;
	const m3_unpack_raw10_ctx_t *c = (const m3_unpack_raw10_ctx_t *)vctx;
	const uint32_t width = c->width;
	const uint32_t stride = c->stride;
	const uint32_t w8 = width & ~7u;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	const uint32_t w16 = width & ~15u;
	static const uint8_t k_idx_msb0[8] = { 0u, 1u, 2u, 3u, 5u, 6u, 7u, 8u };
	static const uint8_t k_idx_lsb0[8] = { 4u, 4u, 4u, 4u, 9u, 9u, 9u, 9u };
	static const uint8_t k_idx_msb1[8] = { 6u, 7u, 8u, 9u, 11u, 12u, 13u, 14u };
	static const uint8_t k_idx_lsb1[8] = { 10u, 10u, 10u, 10u, 15u, 15u, 15u, 15u };
	static const int8_t  k_lsb_sh[8]   = { 0, -2, -4, -6, 0, -2, -4, -6 };
	const uint8x8_t v_idx_msb0 = vld1_u8(k_idx_msb0);
	const uint8x8_t v_idx_lsb0 = vld1_u8(k_idx_lsb0);
	const uint8x8_t v_idx_msb1 = vld1_u8(k_idx_msb1);
	const uint8x8_t v_idx_lsb1 = vld1_u8(k_idx_lsb1);
	const int8x8_t  v_lsb_sh   = vld1_s8(k_lsb_sh);
	const uint8x8_t v_mask3    = vdup_n_u8(3u);
#endif
	for (int y = y0; y < y1; y++) {
		const uint8_t *src = c->raw10 + (size_t)y * (size_t)stride;
		uint16_t *dst = c->out_u16 + (size_t)y * (size_t)width;
		uint32_t x = 0u;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
		/* 16 pixels (20 bytes) per iteration using in-bounds dual 16B loads [0..15] & [4..19] */
		for (; x < w16; x += 16u) {
			uint8x16_t v0 = vld1q_u8(src);
			uint8x16_t v1 = vld1q_u8(src + 4);
			uint8x8_t m0 = vqtbl1_u8(v0, v_idx_msb0);
			uint8x8_t l0 = vand_u8(vshl_u8(vqtbl1_u8(v0, v_idx_lsb0), v_lsb_sh), v_mask3);
			uint8x8_t m1 = vqtbl1_u8(v1, v_idx_msb1);
			uint8x8_t l1 = vand_u8(vshl_u8(vqtbl1_u8(v1, v_idx_lsb1), v_lsb_sh), v_mask3);
			vst1q_u16(dst + x,      vorrq_u16(vshll_n_u8(m0, 2), vmovl_u8(l0)));
			vst1q_u16(dst + x + 8u, vorrq_u16(vshll_n_u8(m1, 2), vmovl_u8(l1)));
			src += 20;
		}
#endif
		for (; x < w8; x += 8u) {
			const uint8_t b0 = src[0], b1 = src[1], b2 = src[2], b3 = src[3], b4 = src[4];
			const uint8_t b5 = src[5], b6 = src[6], b7 = src[7], b8 = src[8], b9 = src[9];
			dst[x + 0u] = (uint16_t)(((uint16_t)b0 << 2) | ((b4 >> 0) & 3u));
			dst[x + 1u] = (uint16_t)(((uint16_t)b1 << 2) | ((b4 >> 2) & 3u));
			dst[x + 2u] = (uint16_t)(((uint16_t)b2 << 2) | ((b4 >> 4) & 3u));
			dst[x + 3u] = (uint16_t)(((uint16_t)b3 << 2) | ((b4 >> 6) & 3u));
			dst[x + 4u] = (uint16_t)(((uint16_t)b5 << 2) | ((b9 >> 0) & 3u));
			dst[x + 5u] = (uint16_t)(((uint16_t)b6 << 2) | ((b9 >> 2) & 3u));
			dst[x + 6u] = (uint16_t)(((uint16_t)b7 << 2) | ((b9 >> 4) & 3u));
			dst[x + 7u] = (uint16_t)(((uint16_t)b8 << 2) | ((b9 >> 6) & 3u));
			src += 10;
		}
		for (; x < width; x += 4u) {
			const uint8_t b0 = src[0], b1 = src[1], b2 = src[2], b3 = src[3], b4 = src[4];
			dst[x + 0u] = (uint16_t)(((uint16_t)b0 << 2) | ((b4 >> 0) & 3u));
			dst[x + 1u] = (uint16_t)(((uint16_t)b1 << 2) | ((b4 >> 2) & 3u));
			dst[x + 2u] = (uint16_t)(((uint16_t)b2 << 2) | ((b4 >> 4) & 3u));
			dst[x + 3u] = (uint16_t)(((uint16_t)b3 << 2) | ((b4 >> 6) & 3u));
			src += 5;
		}
	}
}

int
cam3ad_m3_unpack_mipi_raw10(
    const uint8_t *raw10, uint32_t width, uint32_t height, uint32_t stride,
    uint16_t *out_u16)
{
	if (raw10 == NULL || out_u16 == NULL || width < 4u || height < 2u || (width & 3u) != 0u) {
		return -1;
	}
	const uint32_t min_stride = (width * 5u) / 4u;
	if (stride < min_stride) return -2;

	m3_unpack_raw10_ctx_t ctx = {
		.raw10 = raw10, .out_u16 = out_u16, .width = width, .stride = stride
	};
	m3_parallel_for((int)height, 256, m3_unpack_raw10_rows, &ctx);
	return 0;
}

typedef struct {
	const uint16_t *in_u16;
	uint8_t        *out_raw10;
	uint32_t        width;
	uint32_t        dst_stride;
	uint32_t        min_stride;
} m3_pack_raw10_ctx_t;

static void
m3_pack_raw10_rows(int y0, int y1, int tid, void *vctx)
{
	(void)tid;
	const m3_pack_raw10_ctx_t *c = (const m3_pack_raw10_ctx_t *)vctx;
	const uint32_t width = c->width;
	const uint32_t dst_stride = c->dst_stride;
	const uint32_t min_stride = c->min_stride;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	const uint32_t w8 = width & ~7u;
	const uint16x8_t v_max10 = vdupq_n_u16(1023u);
	const uint16x8_t v_mask3 = vdupq_n_u16(3u);
	static const int8_t k_pk_sh[8] = { 0, 2, 4, 6, 0, 2, 4, 6 };
	const int8x8_t v_pk_sh = vld1_s8(k_pk_sh);
#endif
	for (int y = y0; y < y1; y++) {
		const uint16_t *src = c->in_u16 + (size_t)y * (size_t)width;
		uint8_t *dst = c->out_raw10 + (size_t)y * (size_t)dst_stride;
		uint8_t *p = dst;
		uint32_t x = 0u;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
		for (; x < w8; x += 8u) {
			uint16x8_t v = vminq_u16(vld1q_u16(src + x), v_max10);
			uint8x8_t msb = vshrn_n_u16(v, 2);
			uint8x8_t lsb = vshl_u8(vmovn_u16(vandq_u16(v, v_mask3)), v_pk_sh);
			uint8_t mb[8], lb[8];
			vst1_u8(mb, msb);
			vst1_u8(lb, lsb);
			p[0] = mb[0]; p[1] = mb[1]; p[2] = mb[2]; p[3] = mb[3];
			p[4] = (uint8_t)(lb[0] | lb[1] | lb[2] | lb[3]);
			p[5] = mb[4]; p[6] = mb[5]; p[7] = mb[6]; p[8] = mb[7];
			p[9] = (uint8_t)(lb[4] | lb[5] | lb[6] | lb[7]);
			p += 10;
		}
#endif
		for (; x < width; x += 4u) {
			uint16_t p0 = src[x + 0u]; if (p0 > 1023u) p0 = 1023u;
			uint16_t p1 = src[x + 1u]; if (p1 > 1023u) p1 = 1023u;
			uint16_t p2 = src[x + 2u]; if (p2 > 1023u) p2 = 1023u;
			uint16_t p3 = src[x + 3u]; if (p3 > 1023u) p3 = 1023u;
			p[0] = (uint8_t)(p0 >> 2);
			p[1] = (uint8_t)(p1 >> 2);
			p[2] = (uint8_t)(p2 >> 2);
			p[3] = (uint8_t)(p3 >> 2);
			p[4] = (uint8_t)((p0 & 3u) | ((p1 & 3u) << 2) | ((p2 & 3u) << 4) | ((p3 & 3u) << 6));
			p += 5;
		}
		if (dst_stride > min_stride) {
			memset(dst + min_stride, 0, dst_stride - min_stride);
		}
	}
}

int
cam3ad_m3_pack_mipi_raw10(
    const uint16_t *in_u16, uint32_t width, uint32_t height, uint32_t dst_stride,
    uint8_t *out_raw10)
{
	if (in_u16 == NULL || out_raw10 == NULL || width < 4u || height < 2u || (width & 3u) != 0u) {
		return -1;
	}
	const uint32_t min_stride = (width * 5u) / 4u;
	if (dst_stride < min_stride) return -2;

	m3_pack_raw10_ctx_t ctx = {
		.in_u16 = in_u16, .out_raw10 = out_raw10,
		.width = width, .dst_stride = dst_stride, .min_stride = min_stride
	};
	m3_parallel_for((int)height, 256, m3_pack_raw10_rows, &ctx);
	return 0;
}

/* ---- Robust Same-Channel Bayer Noise Estimator (continuous-CDF MAD of 2D Bayer Laplacian) ---- */
typedef struct {
	const uint16_t *raw;
	uint32_t        w;
	uint32_t        step_x;
	uint32_t        step_y;
	int32_t         hi_lim; /* < 0: all pixels; >= 0: dark-region filter (<= hi_lim) */
	uint32_t        hist[M3_PAR_MAX_WORKERS][512];
	uint64_t        total[M3_PAR_MAX_WORKERS];
} m3_bayer_noise_ctx_t;

static void
m3_bayer_noise_rows(int r0, int r1, int tid, void *vctx)
{
	m3_bayer_noise_ctx_t *c = (m3_bayer_noise_ctx_t *)vctx;
	if (tid < 0 || tid >= M3_PAR_MAX_WORKERS) return;
	const uint16_t *raw = c->raw;
	const uint32_t w = c->w, step_x = c->step_x, step_y = c->step_y;
	const int32_t hi_lim = c->hi_lim;
	uint32_t *hloc = c->hist[tid];
	uint64_t tot = 0ULL;

	if (hi_lim < 0) {
		for (int r = r0; r < r1; r++) {
			const uint32_t y = 4u + (uint32_t)r * step_y;
			const uint16_t *row  = raw + (size_t)y * (size_t)w;
			const uint16_t *row2 = raw + (size_t)(y + 2u) * (size_t)w;
			for (uint32_t x = 4u; x + 4u < w; x += step_x) {
				int32_t v00 = (int32_t)row[x];
				int32_t v02 = (int32_t)row[x + 2u];
				int32_t v20 = (int32_t)row2[x];
				int32_t v22 = (int32_t)row2[x + 2u];
				int32_t lap = abs(v00 - v02 - v20 + v22);
				if (lap > 511) lap = 511;
				hloc[lap]++;
				tot++;
			}
		}
	} else {
		for (int r = r0; r < r1; r++) {
			const uint32_t y = 4u + (uint32_t)r * step_y;
			const uint16_t *row  = raw + (size_t)y * (size_t)w;
			const uint16_t *row2 = raw + (size_t)(y + 2u) * (size_t)w;
			for (uint32_t x = 4u; x + 4u < w; x += step_x) {
				int32_t v00 = (int32_t)row[x];
				int32_t v02 = (int32_t)row[x + 2u];
				int32_t v20 = (int32_t)row2[x];
				int32_t v22 = (int32_t)row2[x + 2u];
				if (v00 > hi_lim || v02 > hi_lim || v20 > hi_lim || v22 > hi_lim) continue;
				int32_t lap = abs(v00 - v02 - v20 + v22);
				if (lap > 511) lap = 511;
				hloc[lap]++;
				tot++;
			}
		}
	}
	c->total[tid] = tot;
}

static float
m3_estimate_bayer_noise_common(const uint16_t *raw, uint32_t w, uint32_t h,
                               int32_t hi_lim, uint64_t min_samples)
{
	if (raw == NULL || w < 16u || h < 16u) return 0.0f;
	const uint32_t step_y = (h >= 1024u) ? 4u : 2u;
	const uint32_t step_x = (w >= 1024u) ? 4u : 2u;
	const uint32_t n_rows = (h > 8u) ? (((h - 9u) / step_y) + 1u) : 0u;
	if (n_rows == 0u) return 0.0f;

	m3_bayer_noise_ctx_t ctx;
	memset(&ctx, 0, sizeof(ctx));
	ctx.raw = raw;
	ctx.w = w;
	ctx.step_x = step_x;
	ctx.step_y = step_y;
	ctx.hi_lim = hi_lim;
	m3_parallel_for((int)n_rows, 64, m3_bayer_noise_rows, &ctx);

	uint32_t hist[512];
	memset(hist, 0, sizeof(hist));
	uint64_t total = 0ULL;
	for (int t = 0; t < M3_PAR_MAX_WORKERS; t++) {
		if (ctx.total[t] == 0ULL) continue;
		total += ctx.total[t];
		for (uint32_t i = 0u; i < 512u; i++) {
			hist[i] += ctx.hist[t][i];
		}
	}
	if (total < min_samples) return 0.0f;
	const double target = 0.5 * (double)total;
	uint64_t acc = 0ULL;
	double med_lap = 0.0;
	for (uint32_t i = 0u; i < 512u; i++) {
		uint64_t next_acc = acc + hist[i];
		if ((double)next_acc >= target) {
			double frac = (hist[i] > 0u) ? ((target - (double)acc) / (double)hist[i]) : 0.0;
			med_lap = (double)i + frac;
			break;
		}
		acc = next_acc;
	}
	/* For |N(0, 2*sigma)|, median = 2 * 0.67449 * sigma */
	return (float)(med_lap / (2.0 * 0.67449));
}

static float
m3_estimate_bayer_noise_std(const uint16_t *raw, uint32_t w, uint32_t h)
{
	return m3_estimate_bayer_noise_common(raw, w, h, -1, 1ULL);
}

/* Measure dark/low-luma same-channel Bayer noise std via 2D Bayer Laplacian MAD on pixels
 * within [bl, bl + 120] so cal_tile_var never underestimates real OV50E40 shadow read noise. */
static float
m3_estimate_dark_bayer_noise_std(const uint16_t *raw, uint32_t w, uint32_t h, float bl)
{
	return m3_estimate_bayer_noise_common(raw, w, h, (int32_t)bl + 120, 256ULL);
}

/* Thresholded L2 Tenengrad sharpness score in central 50% ROI using a shared burst noise
 * threshold T = 2.5 * sigma_0. Flat noisy pixels (gx^2 + gy^2 <= T^2) contribute 0, eliminating
 * per-frame noise-estimation jitter while strictly decreasing under any optical motion blur. */
static float
m3_frame_sharpness_score(const uint16_t *raw, uint32_t w, uint32_t h, double thr2)
{
	if (raw == NULL || w < 32u || h < 32u) return 0.0f;
	const uint32_t x0 = (w / 4u) & ~1u;
	const uint32_t x1 = (w - x0) & ~1u;
	const uint32_t y0 = (h / 4u) & ~1u;
	const uint32_t y1 = (h - y0) & ~1u;
	/* Use 2*odd strides (14/6/2) to preserve exact Bayer CFA phase while preventing
	 * spatial aliasing against 4px/8px/16px periodic UI/text/checkerboard grids. */
	const uint32_t step = (w >= 2048u) ? 14u : ((w >= 512u) ? 6u : 2u);
	double energy_sum = 0.0;
	uint64_t cnt = 0ULL;

	for (uint32_t y = y0; y + 4u < y1; y += step) {
		const uint16_t *r0 = raw + (size_t)y * (size_t)w;
		const uint16_t *r2 = raw + (size_t)(y + 2u) * (size_t)w;
		for (uint32_t x = x0; x + 4u < x1; x += step) {
			int32_t v00 = (int32_t)r0[x];
			int32_t v02 = (int32_t)r0[x + 2u];
			int32_t v20 = (int32_t)r2[x];
			/* Skip clipped highlights / stuck hot pixels */
			if (v00 >= 980 || v02 >= 980 || v20 >= 980) continue;
			double gx = (double)(v02 - v00);
			double gy = (double)(v20 - v00);
			double e2 = gx * gx + gy * gy;
			if (e2 > thr2) energy_sum += (e2 - thr2);
			cnt++;
		}
	}
	if (cnt == 0ULL) return 0.0f;
	double score = energy_sum / (double)cnt;
	return (score > 0.0) ? (float)sqrt(score) : 0.0f;
}

static uint32_t
m3_select_sharpest_anchor_ex(
    uint16_t *const *frames, uint32_t num_frames,
    uint32_t width, uint32_t height,
    float *out_f0_std)
{
	if (out_f0_std != NULL) *out_f0_std = -1.0f;
	if (frames == NULL || num_frames <= 1u || width < 32u || height < 32u) return 0u;
	/* Single shared burst noise threshold eliminates cross-frame sigma jitter */
	const float f0_std = (frames[0] != NULL) ? m3_estimate_bayer_noise_std(frames[0], width, height) : 0.0f;
	if (out_f0_std != NULL) *out_f0_std = f0_std;
	const double thr = 2.5 * (double)f0_std;
	const double thr2 = thr * thr;

	uint32_t best_idx = 0u;
	float s0 = m3_frame_sharpness_score(frames[0], width, height, thr2);
	float best_s = s0;
	for (uint32_t i = 1u; i < num_frames; i++) {
		if (frames[i] == NULL) continue;
		float si = m3_frame_sharpness_score(frames[i], width, height, thr2);
		if (si > best_s) {
			best_s = si;
			best_idx = i;
		}
	}
	/* 12% hysteresis preserves shutter-moment frame 0 unless frame 0 is genuinely blurred */
	if (best_idx != 0u && best_s <= s0 * 1.12f) {
		return 0u;
	}
	return best_idx;
}

uint32_t
cam3ad_m3_select_sharpest_anchor(
    uint16_t *const *frames, uint32_t num_frames,
    uint32_t width, uint32_t height)
{
	return m3_select_sharpest_anchor_ex(frames, num_frames, width, height, NULL);
}

/* Compute normalized Stock XML Poisson-Gaussian (k, sigma) for cal_tile_var & DPC.
 * Strictly honors prof.max_analog_iso (e.g. 1550 on OV50D40 UW / OV16A1Q UDC, 6400 on OV50E40):
 * above max_analog_iso, pure digital gain d = iso / max_analog_iso scales k by d and sigma^2 by d^2. */
static void
m3_stock_noise_params(int32_t camera_id, int32_t mode_id, int32_t iso,
                      float bl, float wl, float *out_k, float *out_sigma)
{
	cam3ad_mfnr_stock_noise_profile_t prof;
	if (cam3ad_mfnr_get_stock_noise_profile(camera_id, mode_id, &prof) != 0) {
		(void)cam3ad_mfnr_get_stock_noise_profile(CAM3AD_MFNR_CAM_MAIN_OV50E40, mode_id, &prof);
	}
	const float w_b = fmaxf(wl - bl, 1.0f);
	const float f_iso = (iso > 50) ? (float)iso : 100.0f;
	float analog_iso = f_iso;
	float dig_scale = 1.0f;
	if (prof.max_analog_iso > 100 && f_iso > (float)prof.max_analog_iso) {
		analog_iso = (float)prof.max_analog_iso;
		dig_scale = f_iso / analog_iso;
	}
	float k_dn = prof.k1 * analog_iso + prof.k2;
	if (k_dn < 0.02f) k_dn = 0.02f;
	float s_dn2 = prof.s1 * analog_iso * analog_iso + prof.s2 * analog_iso + prof.s3;
	if (s_dn2 < 0.50f) s_dn2 = 0.50f;
	if (dig_scale > 1.0f) {
		k_dn *= dig_scale;
		s_dn2 *= dig_scale * dig_scale;
	}
	if (mode_id == NX_MFNR_MODE_NIGHT) {
		/* Night XML permits slightly stronger temporal merge tolerance in ultra-dark shadows */
		s_dn2 *= 1.35f;
	}
	*out_k = k_dn / w_b;
	*out_sigma = s_dn2 / (w_b * w_b);
}

static int
m3_median_int(int *vals, int n)
{
	for (int i = 1; i < n; i++) {
		int v = vals[i];
		int j = i - 1;
		while (j >= 0 && vals[j] > v) {
			vals[j + 1] = vals[j];
			j--;
		}
		vals[j + 1] = v;
	}
	return vals[n / 2];
}

static void
m3_median_filter_grid(int *gx, int *gy, int mb_x, int mb_y)
{
	int tmp_x[64], tmp_y[64];
	const int n_tot = mb_x * mb_y;
	if (n_tot <= 1 || n_tot > 64) return;
	for (int my = 0; my < mb_y; my++) {
		for (int mx = 0; mx < mb_x; mx++) {
			int wx[9], wy[9], k = 0;
			for (int dy = -1; dy <= 1; dy++) {
				int ny = m3_clamp_i(my + dy, 0, mb_y - 1);
				for (int dx = -1; dx <= 1; dx++) {
					int nx = m3_clamp_i(mx + dx, 0, mb_x - 1);
					wx[k] = gx[ny * mb_x + nx];
					wy[k] = gy[ny * mb_x + nx];
					k++;
				}
			}
			tmp_x[my * mb_x + mx] = m3_median_int(wx, k);
			tmp_y[my * mb_x + mx] = m3_median_int(wy, k);
		}
	}
	memcpy(gx, tmp_x, (size_t)n_tot * sizeof(int));
	memcpy(gy, tmp_y, (size_t)n_tot * sizeof(int));
}

/* 4-stage coarse-to-fine local macroblock alignment:
 *   1. Global coarse seed on 8px cal_mean_down (+-32 px, 4-channel SAD).
 *   2. Local MB_X x MB_Y macroblock coarse search (+-24 px around global seed => +-56 px total)
 *      with gentle regularization + 3x3 spatial median filter (captures handheld roll/tilt/OIS
 *      skew while rejecting small moving objects).
 *   3. Per-macroblock hierarchical fine Bayer-quad search (+-10 px at exact 2px Bayer step)
 *      on full-res 4-channel Bayer + 3x3 spatial median filter.
 *   4. Smooth bilinear interpolation into every tile (tx, ty) of align_out_frame[]. */
typedef struct {
	const uint16_t *ref_down;
	const uint16_t *alt_down;
	const uint16_t *ref_raw;
	const uint16_t *alt_raw;
	int             w;
	int             h;
	int             w_8;
	int             h_8;
	int             mb_x;
	int             mb_y;
	int             best_gx;
	int             best_gy;
	int             r_loc;
	int             loc_step;
	int             max_qx;
	int             max_qy;
	int            *mb_gx;
	int            *mb_gy;
	int            *mb_qx;
	int            *mb_qy;
} m3_align_par_ctx_t;

static void
m3_align_stage2_blocks(int b0, int b1, int tid, void *vctx)
{
	(void)tid;
	const m3_align_par_ctx_t *c = (const m3_align_par_ctx_t *)vctx;
	const uint16_t *ref_down = c->ref_down;
	const uint16_t *alt_down = c->alt_down;
	const int w_8 = c->w_8, h_8 = c->h_8;
	const int mb_x = c->mb_x, mb_y = c->mb_y;
	const int best_gx = c->best_gx, best_gy = c->best_gy;
	const int r_loc = c->r_loc, loc_step = c->loc_step;

	for (int mb_i = b0; mb_i < b1; mb_i++) {
		const int my = mb_i / mb_x;
		const int mx = mb_i % mb_x;
		const int by0 = (my * h_8) / mb_y;
		const int by1 = ((my + 1) * h_8) / mb_y;
		const int bx0 = (mx * w_8) / mb_x;
		const int bx1 = ((mx + 1) * w_8) / mb_x;
		int lbx = best_gx, lby = best_gy;
		uint64_t l_seed = UINT64_MAX;
		/* Evaluate global seed (best_gx, best_gy) FIRST so L1 regularization is symmetric */
		{
			const int sy0 = m3_clamp_i(by0, (best_gy < 0) ? -best_gy : 0, h_8);
			const int sy1 = m3_clamp_i(by1, 0, (best_gy > 0) ? (h_8 - best_gy) : h_8);
			const int sx0 = m3_clamp_i(bx0, (best_gx < 0) ? -best_gx : 0, w_8);
			const int sx1 = m3_clamp_i(bx1, 0, (best_gx > 0) ? (w_8 - best_gx) : w_8);
			uint64_t sad = 0ULL, cnt = 0ULL;
			for (int y = sy0; y < sy1; y += loc_step) {
				const uint16_t *rr = ref_down + (size_t)y * (size_t)w_8 * 4u;
				const uint16_t *ar = alt_down + (size_t)(y + best_gy) * (size_t)w_8 * 4u;
				for (int x = sx0; x < sx1; x += loc_step) {
					const uint16_t *rp = rr + (size_t)x * 4u;
					const uint16_t *ap = ar + (size_t)(x + best_gx) * 4u;
					sad += (uint64_t)abs((int)rp[0] - (int)ap[0]) +
					       (uint64_t)abs((int)rp[1] - (int)ap[1]) +
					       (uint64_t)abs((int)rp[2] - (int)ap[2]) +
					       (uint64_t)abs((int)rp[3] - (int)ap[3]);
					cnt++;
				}
			}
			if (cnt > 0ULL) l_seed = (sad * 256ULL) / cnt;
		}
		uint64_t l_best = l_seed;

		for (int dly = -r_loc; dly <= r_loc; dly++) {
			const int cy = best_gy + dly;
			for (int dlx = -r_loc; dlx <= r_loc; dlx++) {
				if (dlx == 0 && dly == 0) continue;
				const int cx = best_gx + dlx;
				const int sy0 = m3_clamp_i(by0, (cy < 0) ? -cy : 0, h_8);
				const int sy1 = m3_clamp_i(by1, 0, (cy > 0) ? (h_8 - cy) : h_8);
				const int sx0 = m3_clamp_i(bx0, (cx < 0) ? -cx : 0, w_8);
				const int sx1 = m3_clamp_i(bx1, 0, (cx > 0) ? (w_8 - cx) : w_8);
				if (sy1 <= sy0 || sx1 <= sx0) continue;

				uint64_t sad = 0ULL;
				uint64_t cnt = 0ULL;
				for (int y = sy0; y < sy1; y += loc_step) {
					const uint16_t *rr = ref_down + (size_t)y * (size_t)w_8 * 4u;
					const uint16_t *ar = alt_down + (size_t)(y + cy) * (size_t)w_8 * 4u;
					for (int x = sx0; x < sx1; x += loc_step) {
						const uint16_t *rp = rr + (size_t)x * 4u;
						const uint16_t *ap = ar + (size_t)(x + cx) * 4u;
						sad += (uint64_t)abs((int)rp[0] - (int)ap[0]) +
						       (uint64_t)abs((int)rp[1] - (int)ap[1]) +
						       (uint64_t)abs((int)rp[2] - (int)ap[2]) +
						       (uint64_t)abs((int)rp[3] - (int)ap[3]);
						cnt++;
					}
				}
				if (cnt == 0ULL) continue;
				/* Mean SAD per sample + symmetric L1 prior toward global seed (prevents periodic aliasing) */
				uint64_t norm_sad = (sad * 256ULL) / cnt;
				uint64_t reg = (uint64_t)(abs(dlx) + abs(dly)) * ((l_seed < UINT64_MAX && l_seed > 0ULL) ? (l_seed / 100ULL) : 4ULL);
				uint64_t cost = norm_sad + reg;
				if (cost < l_best) {
					l_best = cost;
					lbx = cx;
					lby = cy;
				}
			}
		}
		/* Require >= 3% cost improvement to deviate from global seed (kills flat/periodic jitter) */
		if (l_seed < UINT64_MAX && l_best * 100ULL >= l_seed * 97ULL) {
			lbx = best_gx;
			lby = best_gy;
		}
		c->mb_gx[mb_i] = lbx;
		c->mb_gy[mb_i] = lby;
	}
}

static void
m3_align_stage3_blocks(int b0, int b1, int tid, void *vctx)
{
	(void)tid;
	const m3_align_par_ctx_t *c = (const m3_align_par_ctx_t *)vctx;
	const uint16_t *ref_raw = c->ref_raw;
	const uint16_t *alt_raw = c->alt_raw;
	const int w = c->w, h = c->h;
	const int mb_x = c->mb_x, mb_y = c->mb_y;
	const int max_qx = c->max_qx, max_qy = c->max_qy;

	for (int mb_i = b0; mb_i < b1; mb_i++) {
		const int my = mb_i / mb_x;
		const int mx = mb_i % mb_x;
		const int py0 = (my * h) / mb_y;
		const int py1 = ((my + 1) * h) / mb_y;
		const int px0 = (mx * w) / mb_x;
		const int px1 = ((mx + 1) * w) / mb_x;
		int qx = c->mb_gx[mb_i] * 4;
		int qy = c->mb_gy[mb_i] * 4;

		if (ref_raw != NULL && alt_raw != NULL && w >= 128 && h >= 128) {
			const int step_px = (w >= 2048) ? 24 : 12;
			/* Pass 3a: +-4 quads at step 2 (+-8 px) -> 5x5; Pass 3b: +-1 quad (+-2 px) -> 3x3 */
			const int radii[2] = { 4, 1 };
			const int qsteps[2] = { 2, 1 };
			for (int pass = 0; pass < 2; pass++) {
				const int base_qx = qx, base_qy = qy;
				const int rad = radii[pass];
				const int qs = qsteps[pass];
				uint64_t f_best = UINT64_MAX;
				uint64_t f_base = 0ULL;
				int win_qx = base_qx, win_qy = base_qy;

				for (int dqy = -rad; dqy <= rad; dqy += qs) {
					const int cqy = m3_clamp_i(base_qy + dqy, -max_qy, max_qy);
					const int oy = cqy * 2;
					int ry0 = (py0 + oy < 0) ? -oy : py0;
					int ry1 = (py1 + oy >= h - 1) ? (h - 2 - oy) : (py1 - 2);
					ry0 = (ry0 + 1) & ~1; /* keep even Bayer row */
					if (ry1 <= ry0) continue;

					for (int dqx = -rad; dqx <= rad; dqx += qs) {
						const int cqx = m3_clamp_i(base_qx + dqx, -max_qx, max_qx);
						const int ox = cqx * 2;
						int rx0 = (px0 + ox < 0) ? -ox : px0;
						int rx1 = (px1 + ox >= w - 1) ? (w - 2 - ox) : (px1 - 2);
						rx0 = (rx0 + 1) & ~1; /* keep even Bayer col */
						if (rx1 <= rx0) continue;

						uint64_t sad = 0ULL;
						uint64_t cnt = 0ULL;
						for (int y = ry0; y < ry1; y += step_px) {
							const uint16_t *r0 = ref_raw + (size_t)y * (size_t)w;
							const uint16_t *r1 = r0 + (size_t)w;
							const uint16_t *a0 = alt_raw + (size_t)(y + oy) * (size_t)w;
							const uint16_t *a1 = a0 + (size_t)w;
							for (int x = rx0; x < rx1; x += step_px) {
								sad += (uint64_t)abs((int)r0[x]     - (int)a0[x + ox]) +
								       (uint64_t)abs((int)r0[x + 1] - (int)a0[x + ox + 1]) +
								       (uint64_t)abs((int)r1[x]     - (int)a1[x + ox]) +
								       (uint64_t)abs((int)r1[x + 1] - (int)a1[x + ox + 1]);
								cnt++;
							}
						}
						if (cnt == 0ULL) continue;
						uint64_t norm = (sad * 256ULL) / cnt;
						if (dqx == 0 && dqy == 0) f_base = norm;
						uint64_t reg_f = (uint64_t)(abs(dqx) + abs(dqy)) * 8ULL;
						uint64_t cost_f = norm + reg_f;
						if (cost_f < f_best) {
							f_best = cost_f;
							win_qx = cqx;
							win_qy = cqy;
						}
					}
				}
				/* Require >= 2.5% improvement over seed to avoid snapping periodic/flat blocks to aliases */
				if (f_base == 0ULL || f_best * 1000ULL < f_base * 975ULL) {
					qx = win_qx;
					qy = win_qy;
				}
			}
		}
		c->mb_qx[mb_i] = qx;
		c->mb_qy[mb_i] = qy;
	}
}
typedef struct {
	const uint16_t *ref_down;
	const uint16_t *alt_down;
	int             w_8;
	int             r_g;
	int             step_s;
	int             x_lo, x_hi, y_lo, y_hi;
	uint64_t        row_best_sad[17]; /* supports r_g <= 8 */
	int             row_best_dx[17];
	uint64_t        row_zero_sad[17];
} m3_align_stage1_ctx_t;

static void
m3_align_stage1_rows(int b, int e, int tid, void *vctx)
{
	(void)tid;
	m3_align_stage1_ctx_t *c = (m3_align_stage1_ctx_t *)vctx;
	const uint16_t *ref_down = c->ref_down;
	const uint16_t *alt_down = c->alt_down;
	const int w_8 = c->w_8, r_g = c->r_g, step_s = c->step_s;
	const int x_lo = c->x_lo, x_hi = c->x_hi, y_lo = c->y_lo, y_hi = c->y_hi;

	for (int idx = b; idx < e; idx++) {
		const int dy = idx - r_g;
		uint64_t best_sad = UINT64_MAX;
		int best_dx = 0;
		uint64_t zsad = 0ULL;
		for (int dx = -r_g; dx <= r_g; dx++) {
			uint64_t sad = 0ULL;
			for (int y = y_lo; y < y_hi; y += step_s) {
				const uint16_t *rr = ref_down + (size_t)y * (size_t)w_8 * 4u;
				const uint16_t *ar = alt_down + (size_t)(y + dy) * (size_t)w_8 * 4u;
				for (int x = x_lo; x < x_hi; x += step_s) {
					const uint16_t *rp = rr + (size_t)x * 4u;
					const uint16_t *ap = ar + (size_t)(x + dx) * 4u;
					sad += (uint64_t)abs((int)rp[0] - (int)ap[0]) +
					       (uint64_t)abs((int)rp[1] - (int)ap[1]) +
					       (uint64_t)abs((int)rp[2] - (int)ap[2]) +
					       (uint64_t)abs((int)rp[3] - (int)ap[3]);
				}
			}
			if (dx == 0 && dy == 0) zsad = sad;
			if (sad < best_sad) {
				best_sad = sad;
				best_dx = dx;
			}
		}
		c->row_best_sad[idx] = best_sad;
		c->row_best_dx[idx]  = best_dx;
		c->row_zero_sad[idx] = zsad;
	}
}

static void
m3_estimate_tile_alignment(
    const uint16_t *ref_raw, const uint16_t *alt_raw, int w, int h,
    const uint16_t *ref_down, const uint16_t *alt_down,
    int w_8, int h_8, int num_tx, int num_ty,
    int16_t *align_out_frame)
{
	/* Stage 1: Parallel global coarse shift in w_8 units (1 unit = 8 px = 4 Bayer quads), radius +-4 (+-32 px) */
	const int r_g = (w_8 >= 64 && h_8 >= 64) ? 4 : ((w_8 >= 24 && h_8 >= 24) ? 2 : 1);
	const int n_dy = 2 * r_g + 1;
	int best_gx = 0, best_gy = 0;
	uint64_t zero_sad = 0ULL;
	uint64_t best_sad = UINT64_MAX;
	const int step_s = (w_8 >= 256) ? 4 : 2;
	const int x_lo = r_g, x_hi = w_8 - r_g;
	const int y_lo = r_g, y_hi = h_8 - r_g;

	m3_align_stage1_ctx_t s1ctx;
	memset(&s1ctx, 0, sizeof(s1ctx));
	s1ctx.ref_down = ref_down;
	s1ctx.alt_down = alt_down;
	s1ctx.w_8 = w_8;
	s1ctx.r_g = r_g;
	s1ctx.step_s = step_s;
	s1ctx.x_lo = x_lo; s1ctx.x_hi = x_hi;
	s1ctx.y_lo = y_lo; s1ctx.y_hi = y_hi;
	m3_parallel_for(n_dy, 1, m3_align_stage1_rows, &s1ctx);

	/* Deterministic ascending-dy reduction guarantees 0-LSB tie-break equivalence with scalar loop */
	zero_sad = s1ctx.row_zero_sad[r_g];
	for (int idx = 0; idx < n_dy; idx++) {
		if (s1ctx.row_best_sad[idx] < best_sad) {
			best_sad = s1ctx.row_best_sad[idx];
			best_gx  = s1ctx.row_best_dx[idx];
			best_gy  = idx - r_g;
		}
	}
	if (best_sad * 200ULL >= zero_sad * 199ULL) {
		best_gx = 0;
		best_gy = 0;
	}

	/* Choose macroblock grid dimensions: 8x6 at 12MP (512x512 px blocks), 4x3 at 1024x768 */
	int mb_x = (w_8 >= 256) ? 8 : ((w_8 >= 64) ? 4 : 1);
	int mb_y = (h_8 >= 192) ? 6 : ((h_8 >= 48) ? 3 : 1);
	int mb_gx[64], mb_gy[64], mb_qx[64], mb_qy[64];

	/* Stage 2 & Stage 3: Parallel local macroblock coarse + fine Bayer-quad search (bit-exact) */
	const int r_loc = (w_8 >= 64 && h_8 >= 64) ? 3 : 1;
	const int loc_step = (w_8 >= 256) ? 2 : 1;
	const int max_qx = (w / 4) - 4;
	const int max_qy = (h / 4) - 4;
	m3_align_par_ctx_t actx = {
		.ref_down = ref_down, .alt_down = alt_down,
		.ref_raw = ref_raw, .alt_raw = alt_raw,
		.w = w, .h = h, .w_8 = w_8, .h_8 = h_8,
		.mb_x = mb_x, .mb_y = mb_y,
		.best_gx = best_gx, .best_gy = best_gy,
		.r_loc = r_loc, .loc_step = loc_step,
		.max_qx = max_qx, .max_qy = max_qy,
		.mb_gx = mb_gx, .mb_gy = mb_gy,
		.mb_qx = mb_qx, .mb_qy = mb_qy
	};
	const int n_mb = mb_x * mb_y;
	m3_parallel_for(n_mb, 1, m3_align_stage2_blocks, &actx);
	if (mb_x >= 3 && mb_y >= 3) {
		m3_median_filter_grid(mb_gx, mb_gy, mb_x, mb_y);
	}
	m3_parallel_for(n_mb, 1, m3_align_stage3_blocks, &actx);
	if (mb_x >= 3 && mb_y >= 3) {
		m3_median_filter_grid(mb_qx, mb_qy, mb_x, mb_y);
	}

	/* Stage 4: Smooth bilinear interpolation from MB_X x MB_Y macroblock field -> every tile */
	for (int ty = 0; ty < num_ty; ty++) {
		const float fy = ((float)ty + 0.5f) * ((float)mb_y / (float)num_ty) - 0.5f;
		const int my0 = m3_clamp_i((int)floorf(fy), 0, mb_y - 1);
		const int my1 = m3_clamp_i(my0 + 1, 0, mb_y - 1);
		const float wy1 = m3_clamp_f(fy - (float)my0, 0.0f, 1.0f);
		const float wy0 = 1.0f - wy1;
		for (int tx = 0; tx < num_tx; tx++) {
			const float fx = ((float)tx + 0.5f) * ((float)mb_x / (float)num_tx) - 0.5f;
			const int mx0 = m3_clamp_i((int)floorf(fx), 0, mb_x - 1);
			const int mx1 = m3_clamp_i(mx0 + 1, 0, mb_x - 1);
			const float wx1 = m3_clamp_f(fx - (float)mx0, 0.0f, 1.0f);
			const float wx0 = 1.0f - wx1;

			const float qxf =
			    ((float)mb_qx[my0 * mb_x + mx0] * wx0 + (float)mb_qx[my0 * mb_x + mx1] * wx1) * wy0 +
			    ((float)mb_qx[my1 * mb_x + mx0] * wx0 + (float)mb_qx[my1 * mb_x + mx1] * wx1) * wy1;
			const float qyf =
			    ((float)mb_qy[my0 * mb_x + mx0] * wx0 + (float)mb_qy[my0 * mb_x + mx1] * wx1) * wy0 +
			    ((float)mb_qy[my1 * mb_x + mx0] * wx0 + (float)mb_qy[my1 * mb_x + mx1] * wx1) * wy1;

			const int qxi = m3_clamp_i((int)lroundf(qxf), -max_qx, max_qx);
			const int qyi = m3_clamp_i((int)lroundf(qyf), -max_qy, max_qy);
			const size_t idx = ((size_t)ty * (size_t)num_tx + (size_t)tx) * 2u;
			align_out_frame[idx + 0u] = (int16_t)qxi;
			align_out_frame[idx + 1u] = (int16_t)qyi;
		}
	}
}

/* ---- Helper: Dispatch individual Stock OpenCL kernels via the real cl* C API ---- */
static int
m3_dispatch_cal_mean_down(m3_ocl_runner_t *r, const uint16_t *in_svm, int w, int h,
                          float bl, float wl, uint16_t *out_svm)
{
	int32_t err = CAM3AD_CL_SUCCESS;
	void *k = r->create_kernel(r->program, "cal_mean_down", &err);
	if (k == NULL || err != CAM3AD_CL_SUCCESS) return -1;
	r->set_arg_svm(k, 0u, in_svm);
	r->set_arg(k, 1u, sizeof(int), &w);
	r->set_arg(k, 2u, sizeof(int), &h);
	r->set_arg(k, 3u, sizeof(float), &bl);
	r->set_arg(k, 4u, sizeof(float), &wl);
	r->set_arg_svm(k, 5u, out_svm);
	size_t gsz[2] = { (size_t)(w >> 3), (size_t)(h >> 3) };
	err = r->enqueue(r->queue, k, 2u, NULL, gsz, NULL, 0u, NULL, NULL);
	r->finish(r->queue);
	r->release_kernel(k);
	return (err == CAM3AD_CL_SUCCESS) ? 0 : -2;
}

static int
m3_dispatch_cal_tile_var(m3_ocl_runner_t *r, const uint16_t *ref_mean,
                         float k_noise, float sigma_noise, float bl, float wl,
                         int w, int h, int num_tx, int num_ty, int half_tile_size,
                         float *var_tile)
{
	int32_t err = CAM3AD_CL_SUCCESS;
	void *k = r->create_kernel(r->program, "cal_tile_var", &err);
	if (k == NULL || err != CAM3AD_CL_SUCCESS) return -1;
	r->set_arg_svm(k, 0u, ref_mean);
	r->set_arg(k, 1u, sizeof(float), &k_noise);
	r->set_arg(k, 2u, sizeof(float), &sigma_noise);
	r->set_arg(k, 3u, sizeof(float), &bl);
	r->set_arg(k, 4u, sizeof(float), &wl);
	r->set_arg(k, 5u, sizeof(int), &w);
	r->set_arg(k, 6u, sizeof(int), &h);
	r->set_arg(k, 7u, sizeof(int), &num_tx);
	r->set_arg(k, 8u, sizeof(int), &num_ty);
	r->set_arg(k, 9u, sizeof(int), &half_tile_size);
	r->set_arg_svm(k, 10u, var_tile);
	size_t gsz[2] = { (size_t)num_tx, (size_t)num_ty };
	err = r->enqueue(r->queue, k, 2u, NULL, gsz, NULL, 0u, NULL, NULL);
	r->finish(r->queue);
	r->release_kernel(k);
	return (err == CAM3AD_CL_SUCCESS) ? 0 : -2;
}

static int
m3_dispatch_cal_alt_mean_down(m3_ocl_runner_t *r, const uint16_t *alt_in, const int16_t *align_res,
                              int w, int h, int num_tx, int num_ty, int seq,
                              float bl, float wl, uint16_t *alt_mean_out)
{
	int32_t err = CAM3AD_CL_SUCCESS;
	void *k = r->create_kernel(r->program, "cal_alt_mean_down", &err);
	if (k == NULL || err != CAM3AD_CL_SUCCESS) return -1;
	r->set_arg_svm(k, 0u, alt_in);
	r->set_arg_svm(k, 1u, align_res);
	r->set_arg(k, 2u, sizeof(int), &w);
	r->set_arg(k, 3u, sizeof(int), &h);
	r->set_arg(k, 4u, sizeof(int), &num_tx);
	r->set_arg(k, 5u, sizeof(int), &num_ty);
	r->set_arg(k, 6u, sizeof(int), &seq);
	r->set_arg(k, 7u, sizeof(float), &bl);
	r->set_arg(k, 8u, sizeof(float), &wl);
	r->set_arg_svm(k, 9u, alt_mean_out);
	size_t gsz[2] = { (size_t)((num_tx + 1) * 2), (size_t)((num_ty + 1) * 2) };
	err = r->enqueue(r->queue, k, 2u, NULL, gsz, NULL, 0u, NULL, NULL);
	r->finish(r->queue);
	r->release_kernel(k);
	return (err == CAM3AD_CL_SUCCESS) ? 0 : -2;
}

static int
m3_dispatch_temporal_tile_fusion_rate(m3_ocl_runner_t *r, const uint16_t *ref_mean,
                                      const uint16_t *alt_mean, const float *var_tile,
                                      int seq, int half_tile_size, int w, int h,
                                      int num_tx, int num_ty, float bl, float wl,
                                      float *fusion_rate)
{
	int32_t err = CAM3AD_CL_SUCCESS;
	void *k = r->create_kernel(r->program, "temporal_tile_fusion_rate", &err);
	if (k == NULL || err != CAM3AD_CL_SUCCESS) return -1;
	r->set_arg_svm(k, 0u, ref_mean);
	r->set_arg_svm(k, 1u, alt_mean);
	r->set_arg_svm(k, 2u, var_tile);
	r->set_arg(k, 3u, sizeof(int), &seq);
	r->set_arg(k, 4u, sizeof(int), &half_tile_size);
	r->set_arg(k, 5u, sizeof(int), &w);
	r->set_arg(k, 6u, sizeof(int), &h);
	r->set_arg(k, 7u, sizeof(int), &num_tx);
	r->set_arg(k, 8u, sizeof(int), &num_ty);
	r->set_arg(k, 9u, sizeof(float), &bl);
	r->set_arg(k, 10u, sizeof(float), &wl);
	r->set_arg_svm(k, 11u, fusion_rate);
	size_t gsz[2] = { (size_t)num_tx, (size_t)num_ty };
	err = r->enqueue(r->queue, k, 2u, NULL, gsz, NULL, 0u, NULL, NULL);
	r->finish(r->queue);
	r->release_kernel(k);
	return (err == CAM3AD_CL_SUCCESS) ? 0 : -2;
}

static int
m3_dispatch_dpc(m3_ocl_runner_t *r, const uint16_t *in_raw, const uint16_t *mean_down,
                int w, int h, float bl, float wl, float k_noise, float sigma_noise,
                int cfa, uint16_t *out_raw)
{
	int32_t err = CAM3AD_CL_SUCCESS;
	void *k = r->create_kernel(r->program, "defective_pixel_correction", &err);
	if (k == NULL || err != CAM3AD_CL_SUCCESS) return -1;
	r->set_arg_svm(k, 0u, in_raw);
	r->set_arg_svm(k, 1u, mean_down);
	r->set_arg(k, 2u, sizeof(int), &w);
	r->set_arg(k, 3u, sizeof(int), &h);
	r->set_arg(k, 4u, sizeof(float), &bl);
	r->set_arg(k, 5u, sizeof(float), &wl);
	r->set_arg(k, 6u, sizeof(float), &k_noise);
	r->set_arg(k, 7u, sizeof(float), &sigma_noise);
	r->set_arg(k, 8u, sizeof(int), &cfa);
	r->set_arg_svm(k, 9u, out_raw);
	size_t gsz[2] = { (size_t)(w >> 1), (size_t)(h >> 1) };
	err = r->enqueue(r->queue, k, 2u, NULL, gsz, NULL, 0u, NULL, NULL);
	r->finish(r->queue);
	r->release_kernel(k);
	return (err == CAM3AD_CL_SUCCESS) ? 0 : -2;
}

/* ---- 5. End-to-End Stock-OpenCL Low-Light Multi-Frame RAW MFNR Engine ---- */
typedef struct {
	const uint16_t *const *ord;
	const float           *fusion_rate;
	const int16_t         *align_res;
	uint16_t              *out_raw;
	uint32_t               num_frames;
	int                    w;
	int                    h;
	int                    num_tx;
	int                    num_ty;
	size_t                 num_tiles;
	float                  black_level;
	float                  white_level;
	float                  k_dn;
	float                  s_dn2;
	bool                   night_dark_guard;
	const int             *edge_thr_lut;   /* [1024] L1 LUT for 10-bit RAW (0-LSB bit-exact!) */
	const float           *inv_thr2_s_lut; /* [1024] */
	const float           *inv_thr2_f_lut; /* [1024] */
} m3_mfnr_merge_ctx_t;

static void
m3_mfnr_merge_rows(int y0, int y1, int tid, void *vctx)
{
	(void)tid;
	const m3_mfnr_merge_ctx_t *c = (const m3_mfnr_merge_ctx_t *)vctx;
	const uint16_t *const *ord = c->ord;
	const float *fusion_rate = c->fusion_rate;
	const int16_t *align_res = c->align_res;
	uint16_t *out_raw = c->out_raw;
	const uint32_t num_frames = c->num_frames;
	const int w = c->w, h = c->h, num_tx = c->num_tx, num_ty = c->num_ty;
	const size_t num_tiles = c->num_tiles;
	const float black_level = c->black_level, white_level = c->white_level;
	const float k_dn = c->k_dn, s_dn2 = c->s_dn2;
	const bool night_dark_guard = c->night_dark_guard;
#if !defined(CAM3AD_FORCE_SCALAR)
	const int x_vec_end_raw = num_tx * 16;
	const int x_vec_end = (x_vec_end_raw <= w - 16) ? x_vec_end_raw : ((w - 16) & ~3);
#endif

#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	const float32x4_t v_bl    = vdupq_n_f32(black_level);
	const float32x4_t v_wl    = vdupq_n_f32(white_level);
	const float32x4_t v_kdn   = vdupq_n_f32(k_dn);
	const float32x4_t v_sdn2  = vdupq_n_f32(s_dn2);
	const float32x4_t v_zero  = vdupq_n_f32(0.0f);
	const float32x4_t v_one   = vdupq_n_f32(1.0f);
	const float32x4_t v_half  = vdupq_n_f32(0.5f);
	const float32x4_t v_c48   = vdupq_n_f32(48.0f);
	const float32x4_t v_c40   = vdupq_n_f32(4.0f);
	const float32x4_t v_c50   = vdupq_n_f32(5.0f);
	const float32x4_t v_c16   = vdupq_n_f32(16.0f);
	const float32x4_t v_c20   = vdupq_n_f32(20.0f);
	const float32x4_t v_c26   = vdupq_n_f32(2.6f);
	const float32x4_t v_c38   = vdupq_n_f32(3.8f);
	const float32x4_t v_c8    = vdupq_n_f32(8.0f);
	const float32x4_t v_c10   = vdupq_n_f32(10.0f);
	const float32x4_t v_c005  = vdupq_n_f32(0.005f);
	const float32x4_t v_c225  = vdupq_n_f32(2.25f);
	const float32x4_t v_c08   = vdupq_n_f32(0.8f);
	const float32x4_t v_c6    = vdupq_n_f32(6.0f);
	static const float k_step4[4] = { 0.0f, 0.0625f, 0.125f, 0.1875f };
	const float32x4_t v_step4 = vld1q_f32(k_step4);
#endif

	for (int y = y0; y < y1; y++) {
		const float fy_t = ((float)y - 16.0f) * (1.0f / 16.0f);
		const int ty0 = m3_clamp_i((int)floorf(fy_t), 0, num_ty - 1);
		const int ty1 = m3_clamp_i(ty0 + 1, 0, num_ty - 1);
		const float wy1 = m3_clamp_f(fy_t - (float)ty0, 0.0f, 1.0f);
		const float wy0 = 1.0f - wy1;
		const int ty_near = (wy1 >= 0.5f) ? ty1 : ty0;

		const uint16_t *ref_row = ord[0] + (size_t)y * (size_t)w;
		const uint16_t *ref_up2 = ord[0] + (size_t)((y >= 2) ? (y - 2) : y) * (size_t)w;
		const uint16_t *ref_dn2 = ord[0] + (size_t)((y + 2 < h) ? (y + 2) : y) * (size_t)w;
		uint16_t *out_row = out_raw + (size_t)y * (size_t)w;

		/* Cache per-tile-column bilinear fusion weights & row-clamped alt pointers every 16px */
		int cur_tx0 = -1;
		float fr_l[CAM3AD_M3_MAX_TOTAL_FRAMES];
		float fr_r[CAM3AD_M3_MAX_TOTAL_FRAMES];
		int ox_near0[CAM3AD_M3_MAX_TOTAL_FRAMES];
		int ox_near1[CAM3AD_M3_MAX_TOTAL_FRAMES];
		const uint16_t *alt_row0[CAM3AD_M3_MAX_TOTAL_FRAMES];
		const uint16_t *alt_row1[CAM3AD_M3_MAX_TOTAL_FRAMES];

		for (int x = 0; x < w; ) {
			const int x16 = x - 16;
			int tx0;
			float wx1;
			if (x16 <= 0) {
				tx0 = 0;
				wx1 = 0.0f;
			} else {
				tx0 = x16 >> 4;
				if (tx0 >= num_tx - 1) {
					tx0 = num_tx - 1;
					wx1 = (tx0 == (x16 >> 4)) ? ((float)(x16 & 15) * 0.0625f) : 1.0f;
				} else {
					wx1 = (float)(x16 & 15) * 0.0625f;
				}
			}
			const int tx1 = (tx0 + 1 < num_tx) ? (tx0 + 1) : (num_tx - 1);
			const bool use_tx1 = (wx1 >= 0.5f);

			if (tx0 != cur_tx0) {
				cur_tx0 = tx0;
				const size_t p00 = (size_t)ty0 * (size_t)num_tx + (size_t)tx0;
				const size_t p01 = (size_t)ty0 * (size_t)num_tx + (size_t)tx1;
				const size_t p10 = (size_t)ty1 * (size_t)num_tx + (size_t)tx0;
				const size_t p11 = (size_t)ty1 * (size_t)num_tx + (size_t)tx1;
				const size_t pn0 = (size_t)ty_near * (size_t)num_tx + (size_t)tx0;
				const size_t pn1 = (size_t)ty_near * (size_t)num_tx + (size_t)tx1;
				for (uint32_t seq = 1u; seq < num_frames; seq++) {
					const size_t base_t = (size_t)(seq - 1u) * num_tiles;
					fr_l[seq] = fusion_rate[base_t + p00] * wy0 + fusion_rate[base_t + p10] * wy1;
					fr_r[seq] = fusion_rate[base_t + p01] * wy0 + fusion_rate[base_t + p11] * wy1;
					ox_near0[seq] = (int)align_res[(base_t + pn0) * 2u + 0u] * 2;
					ox_near1[seq] = (int)align_res[(base_t + pn1) * 2u + 0u] * 2;
					int sy0 = y + (int)align_res[(base_t + pn0) * 2u + 1u] * 2;
					if (sy0 < 0) sy0 = y & 1;
					else if (sy0 >= h) sy0 = (h - 2) + (y & 1);
					int sy1 = y + (int)align_res[(base_t + pn1) * 2u + 1u] * 2;
					if (sy1 < 0) sy1 = y & 1;
					else if (sy1 >= h) sy1 = (h - 2) + (y & 1);
					alt_row0[seq] = ord[seq] + (size_t)sy0 * (size_t)w;
					alt_row1[seq] = ord[seq] + (size_t)sy1 * (size_t)w;
				}
			}

#if !defined(CAM3AD_FORCE_SCALAR)
			/* Aligned interior 4-pixel vector path: all 4 lanes share identical (tx0, tx1, use_tx1, alt_row) */
			if (x >= 16 && x < x_vec_end && (x & 3) == 0) {
#if defined(__aarch64__)
				float32x4_t ref_v  = vcvtq_f32_u32(vmovl_u16(vld1_u16(ref_row + x)));
				float32x4_t sig_dn = vmaxq_f32(vsubq_f32(ref_v, v_bl), v_zero);
				float32x4_t lsig   = vsqrtq_f32(vaddq_f32(vmulq_f32(sig_dn, v_kdn), v_sdn2));

				int32x4_t xl_s = vreinterpretq_s32_u32(vmovl_u16(vld1_u16(ref_row + x - 2)));
				int32x4_t xr_s = vreinterpretq_s32_u32(vmovl_u16(vld1_u16(ref_row + x + 2)));
				int32x4_t up_s = vreinterpretq_s32_u32(vmovl_u16(vld1_u16(ref_up2 + x)));
				int32x4_t dn_s = vreinterpretq_s32_u32(vmovl_u16(vld1_u16(ref_dn2 + x)));
				float32x4_t ledge = vcvtq_f32_s32(vmaxq_s32(vabdq_s32(xr_s, xl_s), vabdq_s32(dn_s, up_s)));

				uint32x4_t sh_norm = vandq_u32(vcgtq_f32(ledge, vmulq_f32(v_c40, lsig)),
				                               vcgtq_f32(ledge, v_c16));
				uint32x4_t is_sharp = sh_norm;
				if (night_dark_guard) {
					uint32x4_t sh_dark = vandq_u32(vcgtq_f32(ledge, vmulq_f32(v_c50, lsig)),
					                               vcgtq_f32(ledge, v_c20));
					is_sharp = vbslq_u32(vcltq_f32(sig_dn, v_c48), sh_dark, sh_norm);
				}
				float32x4_t rthr = vbslq_f32(is_sharp,
				                             vmaxq_f32(vmulq_f32(v_c26, lsig), v_c8),
				                             vmaxq_f32(vmulq_f32(v_c38, lsig), v_c10));
				float32x4_t inv_thr2 = vdivq_f32(v_one, vmulq_f32(rthr, rthr));
				float32x4_t v_wx1 = vaddq_f32(vdupq_n_f32(wx1), v_step4);
				float32x4_t v_wx0 = vsubq_f32(v_one, v_wx1);

				float32x4_t acc  = ref_v;
				float32x4_t wsum = v_one;

				for (uint32_t seq = 1u; seq < num_frames; seq++) {
					if (fr_l[seq] >= 0.995f && fr_r[seq] >= 0.995f) continue;
					float32x4_t fr = vaddq_f32(vmulq_f32(vdupq_n_f32(fr_l[seq]), v_wx0),
					                           vmulq_f32(vdupq_n_f32(fr_r[seq]), v_wx1));
					float32x4_t w_alt = vsubq_f32(v_one, fr);
					w_alt = vbslq_f32(vcgtq_f32(w_alt, v_c005), w_alt, v_zero);

					const int ox = use_tx1 ? ox_near1[seq] : ox_near0[seq];
					const uint16_t *arow = use_tx1 ? alt_row1[seq] : alt_row0[seq];
					const int sx0 = x + ox;
					float32x4_t alt_v;
					if (sx0 >= 0 && sx0 + 3 < w) {
						alt_v = vcvtq_f32_u32(vmovl_u16(vld1_u16(arow + sx0)));
					} else {
						uint16_t tmp4[4];
						for (int k = 0; k < 4; k++) {
							int sx = sx0 + k;
							if (sx < 0) sx = (x + k) & 1;
							else if (sx >= w) sx = (w - 2) + ((x + k) & 1);
							tmp4[k] = arow[sx];
						}
						alt_v = vcvtq_f32_u32(vmovl_u16(vld1_u16(tmp4)));
					}
					float32x4_t diff = vsubq_f32(alt_v, ref_v);
					float32x4_t d2 = vmulq_f32(vmulq_f32(diff, diff), inv_thr2);
					uint32x4_t gt1 = vcgtq_f32(d2, v_one);
					float32x4_t w_eff = w_alt;
					if (vmaxvq_u32(gt1) != 0u) {
						float32x4_t u = vmulq_f32(vsubq_f32(v_c225, d2), v_c08);
						float32x4_t u3 = vmulq_f32(vmulq_f32(u, u), u);
						float32x4_t w_s = vbslq_f32(vcltq_f32(d2, v_c225), vmulq_f32(w_alt, u3), v_zero);

						float32x4_t dm1 = vsubq_f32(d2, v_one);
						float32x4_t denom = vaddq_f32(v_one, vmulq_f32(vmulq_f32(dm1, dm1), v_c6));
						float32x4_t w_f = vbslq_f32(vcltq_f32(d2, v_c40), vdivq_f32(w_alt, denom), v_zero);

						float32x4_t w_out = vbslq_f32(is_sharp, w_s, w_f);
						w_eff = vbslq_f32(gt1, w_out, w_alt);
					}

					acc  = vaddq_f32(acc,  vmulq_f32(alt_v, w_eff));
					wsum = vaddq_f32(wsum, w_eff);
				}

				float32x4_t res = vminq_f32(vmaxq_f32(vdivq_f32(acc, wsum), v_zero), v_wl);
				uint16x4_t out4 = vmovn_u32(vcvtq_u32_f32(vaddq_f32(res, v_half)));
				vst1_u16(out_row + x, out4);
#else
				/* Portable branchless 4-lane vector block (L1-LUT accelerated, 0-LSB bit-exact to scalar) */
				float ref4[4], inv_thr4[4], acc4[4], wsum4[4];
				uint8_t sharp4[4];
				const int   *eth_lut = c->edge_thr_lut;
				const float *its_lut = c->inv_thr2_s_lut;
				const float *itf_lut = c->inv_thr2_f_lut;
				const float wx1_4[4] = { wx1, wx1 + 0.0625f, wx1 + 0.125f, wx1 + 0.1875f };
				const float wx0_4[4] = { 1.0f - wx1_4[0], 1.0f - wx1_4[1], 1.0f - wx1_4[2], 1.0f - wx1_4[3] };
				for (int k = 0; k < 4; k++) {
					const uint16_t rv_u = ref_row[x + k];
					const float rv = (float)rv_u;
					const int gxe = abs((int)ref_row[x + k + 2] - (int)ref_row[x + k - 2]);
					const int gye = abs((int)ref_dn2[x + k] - (int)ref_up2[x + k]);
					const int le_i = (gxe > gye) ? gxe : gye;
					bool sh;
					float it2;
					if (__builtin_expect(eth_lut != NULL && rv_u < 1024u, 1)) {
						sh  = (le_i > eth_lut[rv_u]);
						it2 = sh ? its_lut[rv_u] : itf_lut[rv_u];
					} else {
						const float sd = fmaxf(rv - black_level, 0.0f);
						const float ls = sqrtf(sd * k_dn + s_dn2);
						const float le = (float)le_i;
						sh = (night_dark_guard && sd < 48.0f)
						    ? (le > 5.0f * ls && le > 20.0f)
						    : (le > 4.0f * ls && le > 16.0f);
						const float rt = sh ? fmaxf(2.6f * ls, 8.0f) : fmaxf(3.8f * ls, 10.0f);
						it2 = 1.0f / (rt * rt);
					}
					ref4[k]     = rv;
					inv_thr4[k] = it2;
					sharp4[k]   = sh ? 1u : 0u;
					acc4[k]     = rv;
					wsum4[k]    = 1.0f;
				}
				for (uint32_t seq = 1u; seq < num_frames; seq++) {
					const float fl = fr_l[seq], frv = fr_r[seq];
					if (fl >= 0.995f && frv >= 0.995f) continue;
					const int ox = use_tx1 ? ox_near1[seq] : ox_near0[seq];
					const uint16_t *arow = use_tx1 ? alt_row1[seq] : alt_row0[seq];
					const int sx0 = x + ox;
					float alt4[4];
					if (sx0 >= 0 && sx0 + 3 < w) {
						alt4[0] = (float)arow[sx0 + 0];
						alt4[1] = (float)arow[sx0 + 1];
						alt4[2] = (float)arow[sx0 + 2];
						alt4[3] = (float)arow[sx0 + 3];
					} else {
						for (int k = 0; k < 4; k++) {
							int sx = sx0 + k;
							if (sx < 0) sx = (x + k) & 1;
							else if (sx >= w) sx = (w - 2) + ((x + k) & 1);
							alt4[k] = (float)arow[sx];
						}
					}
					float d2_4[4], wa_4[4];
					const bool unit_fr = (fl == 0.0f && frv == 0.0f);
					bool any_gt1 = false;
					if (unit_fr) {
						for (int k = 0; k < 4; k++) {
							const float diff = alt4[k] - ref4[k];
							const float d2 = diff * diff * inv_thr4[k];
							wa_4[k] = 1.0f;
							d2_4[k] = d2;
							if (d2 > 1.0f) any_gt1 = true;
						}
					} else {
						for (int k = 0; k < 4; k++) {
							float wa = 1.0f - (fl * wx0_4[k] + frv * wx1_4[k]);
							if (wa <= 0.005f) wa = 0.0f;
							const float diff = alt4[k] - ref4[k];
							const float d2 = diff * diff * inv_thr4[k];
							wa_4[k] = wa;
							d2_4[k] = d2;
							if (d2 > 1.0f) any_gt1 = true;
						}
					}
					if (!any_gt1) {
						if (unit_fr) {
							for (int k = 0; k < 4; k++) {
								acc4[k]  += alt4[k];
								wsum4[k] += 1.0f;
							}
						} else {
							for (int k = 0; k < 4; k++) {
								acc4[k]  += alt4[k] * wa_4[k];
								wsum4[k] += wa_4[k];
							}
						}
					} else {
						for (int k = 0; k < 4; k++) {
							float we = wa_4[k];
							const float d2 = d2_4[k];
							if (d2 > 1.0f) {
								if (sharp4[k]) {
									const float u = (2.25f - d2) * 0.8f;
									we = (d2 < 2.25f) ? (we * (u * u * u)) : 0.0f;
								} else {
									const float dm1 = d2 - 1.0f;
									we = (d2 < 4.0f) ? (we / (1.0f + dm1 * dm1 * 6.0f)) : 0.0f;
								}
							}
							acc4[k]  += alt4[k] * we;
							wsum4[k] += we;
						}
					}
				}
				for (int k = 0; k < 4; k++) {
					out_row[x + k] = m3_round_clamp_u16(acc4[k] / wsum4[k], white_level);
				}
#endif
				x += 4;
				continue;
			}
#endif /* !CAM3AD_FORCE_SCALAR */

			const float wx0 = 1.0f - wx1;
			const float ref_v = (float)ref_row[x];
			const float sig_dn = fmaxf(ref_v - black_level, 0.0f);
			const float local_sigma = sqrtf(sig_dn * k_dn + s_dn2);

			/* Same-channel local edge detector: crisp high-contrast edges (text/UI strokes)
			 * preserve full temporal weight for Gaussian inliers (d2 <= 1.0) so stationary
			 * fine detail achieves full SNR/SSIM gain, while steeply cutting off outliers
			 * (d2 >= 2.25 => |diff| >= 3.9*sigma) so +-1..2px shifted text NEVER double-ghosts.
			 * For Night / High-ISO dark shadows (< 48 DN), raise the edge gate to 5.0*sigma
			 * (> 20 DN) since std(r[x+2]-r[x-2]) = sqrt(2)*sigma, cutting false single-frame
			 * R/B chroma speckles by ~22x with zero softening of midtone/bright text. */
			const int xl = (x >= 2) ? (x - 2) : x;
			const int xr = (x + 2 < w) ? (x + 2) : x;
			const int gx_e = abs((int)ref_row[xr] - (int)ref_row[xl]);
			const int gy_e = abs((int)ref_dn2[x] - (int)ref_up2[x]);
			const float local_edge = (float)((gx_e > gy_e) ? gx_e : gy_e);
			const bool is_sharp_edge = (night_dark_guard && sig_dn < 48.0f)
			    ? (local_edge > 5.0f * local_sigma && local_edge > 20.0f)
			    : (local_edge > 4.0f * local_sigma && local_edge > 16.0f);
			const float robust_thr = is_sharp_edge
			    ? fmaxf(2.6f * local_sigma, 8.0f)
			    : fmaxf(3.8f * local_sigma, 10.0f);
			const float inv_thr2 = 1.0f / (robust_thr * robust_thr);

			float acc = ref_v;
			float wsum = 1.0f;

			for (uint32_t seq = 1u; seq < num_frames; seq++) {
				/* Bilinearly interpolated Stock ghost-rejection weight */
				const float fr = fr_l[seq] * wx0 + fr_r[seq] * wx1;
				float w_alt = 1.0f - fr;
				if (w_alt <= 0.005f) continue;

				/* Nearest-tile aligned coordinate preserving exact Bayer CFA phase */
				int sx = x + (use_tx1 ? ox_near1[seq] : ox_near0[seq]);
				if (sx < 0) sx = x & 1;
				else if (sx >= w) sx = (w - 2) + (x & 1);
				const uint16_t *arow = use_tx1 ? alt_row1[seq] : alt_row0[seq];

				const float alt_v = (float)arow[sx];
				const float diff = alt_v - ref_v;
				const float d2 = diff * diff * inv_thr2;
				if (d2 > 1.0f) {
					if (is_sharp_edge) {
						/* Steep outlier-only cutoff on high-contrast edges (0 halo, full inlier SSIM!) */
						if (d2 >= 2.25f) continue;
						const float u = (2.25f - d2) * 0.8f;
						w_alt *= u * u * u;
					} else {
						if (d2 >= 4.0f) continue;
						w_alt /= (1.0f + (d2 - 1.0f) * (d2 - 1.0f) * 6.0f);
					}
				}
				acc += alt_v * w_alt;
				wsum += w_alt;
			}
			out_row[x] = m3_round_clamp_u16(acc / wsum, white_level);
			x++;
		}
	}
}

int
cam3ad_m3_exec_stock_ocl_mfnr_raw(
    uint16_t *const *frames, uint32_t num_frames,
    uint32_t width, uint32_t height,
    int32_t camera_id, int32_t mode_id, int32_t iso,
    float black_level, float white_level, int32_t cfa,
    uint16_t *out_raw, cam3ad_m3_raw_quality_t *out_qual)
{
	if (frames == NULL || out_raw == NULL || num_frames < 1u || num_frames > CAM3AD_M3_MAX_TOTAL_FRAMES ||
	    width < 64u || height < 64u || (width & 7u) != 0u || (height & 7u) != 0u ||
	    white_level <= black_level) {
		return -1;
	}
	for (uint32_t i = 0u; i < num_frames; i++) {
		if (frames[i] == NULL) return -2;
	}
	if (out_qual != NULL) memset(out_qual, 0, sizeof(*out_qual));

	const size_t npix = (size_t)width * (size_t)height;

	/* Hold job-scoped pool across anchor selection, noise estimators, kernels & final stats (0 persistent threads) */
	cam3ad_ocl_job_scope_begin();

	/* Select sharpest anchor frame (without mutating caller's frames[] array) */
	float f0_std = -1.0f;
	const uint32_t anchor_idx = m3_select_sharpest_anchor_ex(frames, num_frames, width, height, &f0_std);
	const uint16_t *ord[CAM3AD_M3_MAX_TOTAL_FRAMES];
	ord[0] = frames[anchor_idx];
	uint32_t ord_n = 1u;
	for (uint32_t i = 0u; i < num_frames; i++) {
		if (i != anchor_idx) ord[ord_n++] = frames[i];
	}

	const float anchor_std = (out_qual != NULL)
	    ? ((anchor_idx == 0u && f0_std >= 0.0f) ? f0_std : m3_estimate_bayer_noise_std(ord[0], width, height))
	    : 0.0f;

	cam3ad_stock_opencl_stats_t st_before;
	cam3ad_stock_opencl_get_stats(&st_before);

	m3_ocl_runner_t r;
	if (m3_ocl_init(&r) != 0) {
		cam3ad_ocl_job_scope_end();
		return -3;
	}

	float k_noise = 0.0f, sigma_noise = 0.0f;
	m3_stock_noise_params(camera_id, mode_id, iso, black_level, white_level, &k_noise, &sigma_noise);

	/* Floor read-noise variance against empirical dark-region Bayer Laplacian noise std so real
	 * OV50E40 shadow read noise never causes 70-100% false ghost rejection on static dark tiles. */
	const float w_b_cal = fmaxf(white_level - black_level, 1.0f);
	const float emp_dark_std = m3_estimate_dark_bayer_noise_std(ord[0], width, height, black_level);
	if (emp_dark_std > 0.5f) {
		const float emp_var = 0.75f * emp_dark_std * emp_dark_std;
		const float emp_sigma = emp_var / (w_b_cal * w_b_cal);
		if (emp_sigma > sigma_noise) {
			sigma_noise = emp_sigma;
		}
	}

	const int w = (int)width;
	const int h = (int)height;
	const int w_8 = w >> 3;
	const int h_8 = h >> 3;
	const int half_tile_size = 16;
	const int num_tx = (w >> 4) - 1;
	const int num_ty = (h >> 4) - 1;
	if (num_tx <= 0 || num_ty <= 0) {
		m3_ocl_destroy(&r);
		cam3ad_ocl_job_scope_end();
		return -4;
	}
	const size_t num_tiles = (size_t)num_tx * (size_t)num_ty;
	const size_t down_bytes = (size_t)w_8 * (size_t)h_8 * 4u * sizeof(uint16_t);

	uint16_t *ref_mean = (uint16_t *)m3_svm_alloc(&r, down_bytes);
	if (ref_mean == NULL) {
		m3_ocl_destroy(&r);
		cam3ad_ocl_job_scope_end();
		return -5;
	}

	int rc = 0;
	if (num_frames == 1u) {
		/* Single-frame path: copy + Stock cal_mean_down + Stock DPC */
		memcpy(out_raw, ord[0], npix * sizeof(uint16_t));
		if (m3_dispatch_cal_mean_down(&r, out_raw, w, h, black_level, white_level, ref_mean) != 0 ||
		    m3_dispatch_dpc(&r, out_raw, ref_mean, w, h, black_level, white_level,
		                    k_noise, sigma_noise, cfa, out_raw) != 0) {
			rc = -6;
		}
		m3_svm_free(&r, ref_mean);
		m3_ocl_destroy(&r);
		if (rc == 0 && out_qual != NULL) {
			cam3ad_stock_opencl_stats_t st_after;
			cam3ad_stock_opencl_get_stats(&st_after);
			float fused_std = m3_estimate_bayer_noise_std(out_raw, width, height);
			out_qual->anchor_noise_std = anchor_std;
			out_qual->fused_noise_std = fused_std;
			out_qual->snr_gain_db = (anchor_std > 1e-4f && fused_std > 1e-4f)
			    ? 20.0f * log10f(anchor_std / fused_std) : 0.0f;
			out_qual->ocl_dispatches = (uint32_t)(st_after.kernel_dispatches - st_before.kernel_dispatches);
			out_qual->ocl_svm_peak_kb = (uint32_t)(st_after.svm_peak_bytes / 1024ULL);
		}
		cam3ad_ocl_job_scope_end();
		return rc;
	}

	const uint32_t n_alt = num_frames - 1u;
	uint16_t *alt_down = (uint16_t *)m3_svm_alloc(&r, down_bytes);
	float    *var_tile = (float *)m3_svm_alloc(&r, num_tiles * 4u * sizeof(float));
	int16_t  *align_res = (int16_t *)m3_svm_alloc(&r, (size_t)n_alt * num_tiles * 2u * sizeof(int16_t));
	uint16_t *alt_mean_buf = (uint16_t *)m3_svm_alloc(&r, num_tiles * 64u * sizeof(uint16_t));
	float    *fusion_rate = (float *)m3_svm_alloc(&r, (size_t)n_alt * num_tiles * sizeof(float));

	if (!alt_down || !var_tile || !align_res || !alt_mean_buf || !fusion_rate) {
		m3_svm_free(&r, fusion_rate);
		m3_svm_free(&r, alt_mean_buf);
		m3_svm_free(&r, align_res);
		m3_svm_free(&r, var_tile);
		m3_svm_free(&r, alt_down);
		m3_svm_free(&r, ref_mean);
		m3_ocl_destroy(&r);
		cam3ad_ocl_job_scope_end();
		return -7;
	}

	/* [01/32] cal_mean_down on sharpest anchor frame ord[0] */
	rc = m3_dispatch_cal_mean_down(&r, ord[0], w, h, black_level, white_level, ref_mean);
	/* [02/32] cal_tile_var on sharpest anchor frame ord[0] */
	if (rc == 0) {
		rc = m3_dispatch_cal_tile_var(&r, ref_mean, k_noise, sigma_noise, black_level, white_level,
		                              w, h, num_tx, num_ty, half_tile_size, var_tile);
	}

	/* Local macroblock align + [03/32] cal_alt_mean_down + [04/32] temporal_tile_fusion_rate */
	for (uint32_t seq = 1u; rc == 0 && seq < num_frames; seq++) {
		rc = m3_dispatch_cal_mean_down(&r, ord[seq], w, h, black_level, white_level, alt_down);
		if (rc != 0) break;
		int16_t *align_slice = align_res + (size_t)(seq - 1u) * num_tiles * 2u;
		m3_estimate_tile_alignment(ord[0], ord[seq], w, h, ref_mean, alt_down, w_8, h_8, num_tx, num_ty, align_slice);
		rc = m3_dispatch_cal_alt_mean_down(&r, ord[seq], align_res, w, h, num_tx, num_ty,
		                                   (int)seq, black_level, white_level, alt_mean_buf);
		if (rc != 0) break;
		rc = m3_dispatch_temporal_tile_fusion_rate(&r, ref_mean, alt_mean_buf, var_tile,
		                                           (int)seq, half_tile_size, w, h,
		                                           num_tx, num_ty, black_level, white_level,
		                                           fusion_rate);
	}

	/* Free alt_down & alt_mean_buf immediately before pixel merge to keep SVM watermark tight */
	m3_svm_free(&r, alt_mean_buf);
	alt_mean_buf = NULL;
	m3_svm_free(&r, alt_down);
	alt_down = NULL;

	/* Measure tile fusion statistics (Stock convention: fusion_rate ~0 => static merge, ~1 => ghost reject) */
	double sum_alt_w = 0.0;
	uint64_t ghost_tiles = 0ULL;
	const uint64_t total_alt_tiles = (uint64_t)n_alt * (uint64_t)num_tiles;
	if (rc == 0) {
		for (uint64_t i = 0ULL; i < total_alt_tiles; i++) {
			float fr = m3_clamp_f(fusion_rate[i], 0.0f, 1.0f);
			if (!isfinite(fr)) fr = 0.0f;
			fusion_rate[i] = fr;
			sum_alt_w += (double)(1.0f - fr);
			if (fr > 0.5f) ghost_tiles++;
		}

		/* Row-streaming bilinear tile-weighted edge-preserving Bayer temporal merge (ZERO 48 MiB float buffer, 4-way parallel!) */
		const float w_b = white_level - black_level;
		const float k_dn = k_noise * w_b;
		const float s_dn2 = sigma_noise * w_b * w_b;
		const bool night_dg = (mode_id == NX_MFNR_MODE_NIGHT || iso >= 1600);

		/* 12 KiB L1-resident LUT for all 10-bit RAW values [0..1023] (eliminates 12.6M sqrtf + divs, 0-LSB bit-exact!) */
		int   edge_thr_lut[1024];
		float inv_thr2_s_lut[1024];
		float inv_thr2_f_lut[1024];
		for (int v = 0; v < 1024; v++) {
			const float sd = fmaxf((float)v - black_level, 0.0f);
			const float ls = sqrtf(sd * k_dn + s_dn2);
			const float eth = (night_dg && sd < 48.0f) ? fmaxf(5.0f * ls, 20.0f) : fmaxf(4.0f * ls, 16.0f);
			edge_thr_lut[v] = (eth >= 65535.0f) ? 65536 : ((eth < 0.0f) ? -1 : (int)floorf(eth));
			const float rts = fmaxf(2.6f * ls, 8.0f);
			const float rtf = fmaxf(3.8f * ls, 10.0f);
			inv_thr2_s_lut[v] = 1.0f / (rts * rts);
			inv_thr2_f_lut[v] = 1.0f / (rtf * rtf);
		}

		m3_mfnr_merge_ctx_t mctx = {
			.ord = ord, .fusion_rate = fusion_rate, .align_res = align_res, .out_raw = out_raw,
			.num_frames = num_frames, .w = w, .h = h, .num_tx = num_tx, .num_ty = num_ty,
			.num_tiles = num_tiles, .black_level = black_level, .white_level = white_level,
			.k_dn = k_dn, .s_dn2 = s_dn2,
			.night_dark_guard = night_dg,
			.edge_thr_lut = edge_thr_lut,
			.inv_thr2_s_lut = inv_thr2_s_lut,
			.inv_thr2_f_lut = inv_thr2_f_lut
		};
		m3_parallel_for(h, 256, m3_mfnr_merge_rows, &mctx);

		/* [05/32] defective_pixel_correction on temporally merged RAW */
		rc = m3_dispatch_cal_mean_down(&r, out_raw, w, h, black_level, white_level, ref_mean);
		if (rc == 0) {
			rc = m3_dispatch_dpc(&r, out_raw, ref_mean, w, h, black_level, white_level,
			                     k_noise, sigma_noise, cfa, out_raw);
		}
	}

	m3_svm_free(&r, fusion_rate);
	m3_svm_free(&r, align_res);
	m3_svm_free(&r, var_tile);
	m3_svm_free(&r, ref_mean);
	m3_ocl_destroy(&r);

	if (rc == 0 && out_qual != NULL) {
		cam3ad_stock_opencl_stats_t st_after;
		cam3ad_stock_opencl_get_stats(&st_after);
		const float fused_std = m3_estimate_bayer_noise_std(out_raw, width, height);
		out_qual->anchor_noise_std = anchor_std;
		out_qual->fused_noise_std = fused_std;
		out_qual->snr_gain_db = (anchor_std > 1e-4f && fused_std > 1e-4f)
		    ? 20.0f * log10f(anchor_std / fused_std) : 0.0f;
		out_qual->mean_fusion_weight = (total_alt_tiles > 0ULL)
		    ? (float)(sum_alt_w / (double)total_alt_tiles) : 0.0f;
		out_qual->ghost_rejected_pct = (total_alt_tiles > 0ULL)
		    ? (float)(100.0 * (double)ghost_tiles / (double)total_alt_tiles) : 0.0f;
		out_qual->ocl_dispatches = (uint32_t)(st_after.kernel_dispatches - st_before.kernel_dispatches);
		out_qual->ocl_svm_peak_kb = (uint32_t)(st_after.svm_peak_bytes / 1024ULL);
	}
	cam3ad_ocl_job_scope_end();
	return rc;
}

/* ---- Helpers for Stage 3 Stock OpenCL HDR Kernel Dispatches ---- */
static int
m3_dispatch_raw_to_wb(m3_ocl_runner_t *r, const uint16_t *in_raw, float bl, float wl,
                      int w, int h, float factor, const float *wb_svm, uint16_t *out_wb)
{
	int32_t err = CAM3AD_CL_SUCCESS;
	void *k = r->create_kernel(r->program, "raw_to_wb", &err);
	if (k == NULL || err != CAM3AD_CL_SUCCESS) return -1;
	r->set_arg_svm(k, 0u, in_raw);
	r->set_arg(k, 1u, sizeof(float), &bl);
	r->set_arg(k, 2u, sizeof(float), &wl);
	r->set_arg(k, 3u, sizeof(int), &w);
	r->set_arg(k, 4u, sizeof(int), &h);
	r->set_arg(k, 5u, sizeof(float), &factor);
	r->set_arg_svm(k, 6u, wb_svm);
	r->set_arg_svm(k, 7u, out_wb);
	size_t gsz[2] = { (size_t)((w + 7) >> 3), (size_t)h };
	err = r->enqueue(r->queue, k, 2u, NULL, gsz, NULL, 0u, NULL, NULL);
	r->finish(r->queue);
	r->release_kernel(k);
	return (err == CAM3AD_CL_SUCCESS) ? 0 : -2;
}

static int
m3_dispatch_cal_max_gray(m3_ocl_runner_t *r, const uint16_t *in_raw, const float *wb_svm,
                         int half_w, int half_h, float bl, float factor, uint16_t *out_gray)
{
	int32_t err = CAM3AD_CL_SUCCESS;
	void *k = r->create_kernel(r->program, "cal_max_gray", &err);
	if (k == NULL || err != CAM3AD_CL_SUCCESS) return -1;
	r->set_arg_svm(k, 0u, in_raw);
	r->set_arg_svm(k, 1u, wb_svm);
	r->set_arg(k, 2u, sizeof(int), &half_w);
	r->set_arg(k, 3u, sizeof(int), &half_h);
	r->set_arg(k, 4u, sizeof(float), &bl);
	r->set_arg(k, 5u, sizeof(float), &factor);
	r->set_arg_svm(k, 6u, out_gray);
	size_t gsz[2] = { (size_t)half_w, (size_t)half_h };
	err = r->enqueue(r->queue, k, 2u, NULL, gsz, NULL, 0u, NULL, NULL);
	r->finish(r->queue);
	r->release_kernel(k);
	return (err == CAM3AD_CL_SUCCESS) ? 0 : -2;
}

static int
m3_dispatch_mean_blur_5_u8(m3_ocl_runner_t *r, const uint8_t *in_u8, int w, int h,
                           uint8_t *tmp_u8, uint8_t *out_u8)
{
	if (w < 16 || h < 4) {
		memcpy(out_u8, in_u8, (size_t)w * (size_t)h);
		return 0;
	}
	int32_t err = CAM3AD_CL_SUCCESS;
	int vec12_w = (w - 4 + 11) / 12;
	if (vec12_w < 1) vec12_w = 1;
	void *kl = r->create_kernel(r->program, "mean_blur_5_landscape", &err);
	if (kl == NULL || err != CAM3AD_CL_SUCCESS) return -1;
	r->set_arg_svm(kl, 0u, in_u8);
	r->set_arg(kl, 1u, sizeof(int), &w);
	r->set_arg(kl, 2u, sizeof(int), &h);
	r->set_arg(kl, 3u, sizeof(int), &vec12_w);
	r->set_arg_svm(kl, 4u, tmp_u8);
	size_t gsz_l[2] = { (size_t)vec12_w, (size_t)h };
	err = r->enqueue(r->queue, kl, 2u, NULL, gsz_l, NULL, 0u, NULL, NULL);
	r->finish(r->queue);
	r->release_kernel(kl);
	if (err != CAM3AD_CL_SUCCESS) return -2;

	int vec16_w = (w + 15) / 16;
	void *kp = r->create_kernel(r->program, "mean_blur_5_portrait", &err);
	if (kp == NULL || err != CAM3AD_CL_SUCCESS) return -3;
	r->set_arg_svm(kp, 0u, tmp_u8);
	r->set_arg(kp, 1u, sizeof(int), &w);
	r->set_arg(kp, 2u, sizeof(int), &h);
	r->set_arg(kp, 3u, sizeof(int), &vec16_w);
	r->set_arg_svm(kp, 4u, out_u8);
	size_t gsz_p[2] = { (size_t)vec16_w, (size_t)h };
	err = r->enqueue(r->queue, kp, 2u, NULL, gsz_p, NULL, 0u, NULL, NULL);
	r->finish(r->queue);
	r->release_kernel(kp);
	return (err == CAM3AD_CL_SUCCESS) ? 0 : -4;
}

/* ---- 6. End-to-End Stock-OpenCL High-Dynamic-Range Bright/Night DeghostHDR Engine ---- */
typedef struct {
	const float    *hdr_f32;
	int             w, w2;
	float           black_level, norm_scale, bin_scale;
	float           wb_local[4];
	uint32_t        hist[M3_PAR_MAX_WORKERS][256];
	uint64_t        hist_total[M3_PAR_MAX_WORKERS];
} m3_hdr_pass_a_ctx_t;

static void
m3_hdr_pass_a_rows(int row0, int row1, int tid, void *vctx)
{
	m3_hdr_pass_a_ctx_t *c = (m3_hdr_pass_a_ctx_t *)vctx;
	if (tid < 0 || tid >= M3_PAR_MAX_WORKERS) return;
	const float *hdr_f32 = c->hdr_f32;
	const int w = c->w, w2 = c->w2;
	const float black_level = c->black_level, norm_scale = c->norm_scale, bin_scale = c->bin_scale;
	const float wb0 = c->wb_local[0], wb1 = c->wb_local[1], wb2 = c->wb_local[2], wb3 = c->wb_local[3];
	uint32_t *hloc = c->hist[tid];
	uint64_t tot = 0ULL;
	for (int r = row0; r < row1; r++) {
		const int qy = r * 2;
		const size_t r0 = (size_t)(qy * 2) * (size_t)w;
		const size_t r1 = r0 + (size_t)w;
		for (int qx = 0; qx < w2; qx += 2) {
			const size_t x0 = (size_t)(qx * 2);
			const float c0 = fmaxf(hdr_f32[r0 + x0]      - black_level, 0.0f);
			const float c1 = fmaxf(hdr_f32[r0 + x0 + 1u] - black_level, 0.0f);
			const float c2 = fmaxf(hdr_f32[r1 + x0]      - black_level, 0.0f);
			const float c3 = fmaxf(hdr_f32[r1 + x0 + 1u] - black_level, 0.0f);
			const float rmax = fmaxf(fmaxf(c0, c1), fmaxf(c2, c3));
			const float w0 = c0 * wb0;
			const float w1 = c1 * wb1;
			const float w2v = c2 * wb2;
			const float w3 = c3 * wb3;
			const float wb_avg = 0.25f * (w0 + w1 + w2v + w3);
			const float wb_max = fmaxf(fmaxf(w0, w1), fmaxf(w2v, w3));
			const float lum_lin = 0.70f * wb_avg + 0.30f * wb_max;
			const float x_norm = fmaxf(rmax, lum_lin) * norm_scale;
			const float bf = x_norm * bin_scale;
			int b = (!isfinite(bf) || bf <= 0.0f) ? 0 : ((bf >= 255.0f) ? 255 : (int)bf);
			hloc[b]++;
			tot++;
		}
	}
	c->hist_total[tid] = tot;
}

typedef struct {
	const float    *hdr_f32;
	const uint16_t *ratio_u16;
	const uint16_t *norm0;
	uint16_t       *out_raw;
	int             w;
	int             w2;
	int             h2;
	uint16_t        clip_thr;
	float           black_level;
	float           white_level;
	float           wb_local[4];
	float           norm_scale;
	float           raw_adrc;
	float           k_sh;
	float           y_hi;
	float           eff_hdr_gain;
	double          sig_gain_sum[M3_PAR_MAX_WORKERS];
	uint64_t        sig_gain_cnt[M3_PAR_MAX_WORKERS];
	uint64_t        clipped_before[M3_PAR_MAX_WORKERS];
	uint64_t        clipped_after[M3_PAR_MAX_WORKERS];
	uint64_t        recovered_px[M3_PAR_MAX_WORKERS];
} m3_hdr_pass_b_ctx_t;

static void
m3_hdr_pass_b_rows(int qy0, int qy1, int tid, void *vctx)
{
	m3_hdr_pass_b_ctx_t *c = (m3_hdr_pass_b_ctx_t *)vctx;
	const float *hdr_f32 = c->hdr_f32;
	const uint16_t *ratio_u16 = c->ratio_u16;
	const uint16_t *norm0 = c->norm0;
	uint16_t *out_raw = c->out_raw;
	const int w = c->w, w2 = c->w2, h2 = c->h2;
	const uint16_t clip_thr = c->clip_thr;
	const float black_level = c->black_level, white_level = c->white_level;
	const float wb0 = c->wb_local[0], wb1 = c->wb_local[1], wb2 = c->wb_local[2], wb3 = c->wb_local[3];
	const float norm_scale = c->norm_scale, raw_adrc = c->raw_adrc;
	const float k_sh = c->k_sh, y_hi = c->y_hi, eff_hdr_gain = c->eff_hdr_gain;

	double local_sum = 0.0;
	uint64_t local_cnt = 0ULL;
	uint64_t cb = 0ULL, ca = 0ULL, rec = 0ULL;

#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	const float32x4_t v_bl    = vdupq_n_f32(black_level);
	const float32x4_t v_wl    = vdupq_n_f32(white_level);
	const float32x4_t v_zero  = vdupq_n_f32(0.0f);
	const float32x4_t v_half  = vdupq_n_f32(0.5f);
	const float32x4_t v_one   = vdupq_n_f32(1.0f);
	const float32x4_t v_qtr   = vdupq_n_f32(0.25f);
	const float32x4_t v_070   = vdupq_n_f32(0.70f);
	const float32x4_t v_030   = vdupq_n_f32(0.30f);
	const float32x4_t v_wb0   = vdupq_n_f32(wb0);
	const float32x4_t v_wb1   = vdupq_n_f32(wb1);
	const float32x4_t v_wb2   = vdupq_n_f32(wb2);
	const float32x4_t v_wb3   = vdupq_n_f32(wb3);
	const float32x4_t v_nsc   = vdupq_n_f32(norm_scale);
	const float32x4_t v_adrc  = vdupq_n_f32(raw_adrc);
	const float32x4_t v_ksh   = vdupq_n_f32(k_sh);
	const float32x4_t v_yhi   = vdupq_n_f32(y_hi);
	const float32x4_t v_eps   = vdupq_n_f32(1e-6f);
	const float32x4_t v_045   = vdupq_n_f32(0.045f);
	const float32x4_t v_005   = vdupq_n_f32(0.05f);
	const float32x4_t v_inv15 = vdupq_n_f32(1.0f / 0.15f);
	const float32x4_t v_16    = vdupq_n_f32(16.0f);
	const float32x4_t v_090   = vdupq_n_f32(0.90f);
	const float32x4_t v_112   = vdupq_n_f32(1.12f);
	const float32x4_t v_975   = vdupq_n_f32(0.975f);
	const float32x4_t v_0005  = vdupq_n_f32(0.005f);
	const float32x4_t v_035   = vdupq_n_f32(0.35f);
	const float32x4_t v_ehdr  = vdupq_n_f32(eff_hdr_gain);
	const uint16x4_t  v_cthr  = vdup_n_u16(clip_thr);
	const uint16x4_t  v_u1    = vdup_n_u16(1u);
#endif

	for (int qy = qy0; qy < qy1; qy++) {
		const size_t r0 = (size_t)(qy * 2) * (size_t)w;
		const size_t r1 = r0 + (size_t)w;
		const int qy_m = (qy >= 8) ? (qy - 8) : 0;
		const int qy_p = (qy + 8 < h2) ? (qy + 8) : (h2 - 1);
		const size_t rm = (size_t)(qy_m * 2) * (size_t)w;
		const size_t rp = (size_t)(qy_p * 2) * (size_t)w;
		int qx = 0;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
		for (; qx + 4 <= w2; qx += 4) {
			const size_t x0 = (size_t)(qx * 2);
			const float32x4x2_t h0 = vld2q_f32(hdr_f32 + r0 + x0);
			const float32x4x2_t h1 = vld2q_f32(hdr_f32 + r1 + x0);
			const float32x4_t vs0 = vsubq_f32(h0.val[0], v_bl);
			const float32x4_t vs1 = vsubq_f32(h0.val[1], v_bl);
			const float32x4_t vs2 = vsubq_f32(h1.val[0], v_bl);
			const float32x4_t vs3 = vsubq_f32(h1.val[1], v_bl);
			const float32x4_t vc0 = vmaxq_f32(vs0, v_zero);
			const float32x4_t vc1 = vmaxq_f32(vs1, v_zero);
			const float32x4_t vc2 = vmaxq_f32(vs2, v_zero);
			const float32x4_t vc3 = vmaxq_f32(vs3, v_zero);
			const float32x4_t vrmax = vmaxq_f32(vmaxq_f32(vc0, vc1), vmaxq_f32(vc2, vc3));
			const float32x4_t vrmax_n = vmulq_f32(vrmax, v_nsc);
			const float32x4_t vw0 = vmulq_f32(vc0, v_wb0);
			const float32x4_t vw1 = vmulq_f32(vc1, v_wb1);
			const float32x4_t vw2 = vmulq_f32(vc2, v_wb2);
			const float32x4_t vw3 = vmulq_f32(vc3, v_wb3);
			const float32x4_t vwb_avg = vmulq_f32(v_qtr, vaddq_f32(vaddq_f32(vw0, vw1), vaddq_f32(vw2, vw3)));
			const float32x4_t vwb_max = vmaxq_f32(vmaxq_f32(vw0, vw1), vmaxq_f32(vw2, vw3));
			const float32x4_t vlum = vaddq_f32(vmulq_f32(v_070, vwb_avg), vmulq_f32(v_030, vwb_max));
			const float32x4_t vxnorm = vmulq_f32(vmaxq_f32(vrmax, vlum), v_nsc);

			float32x4_t vgbase = vdivq_f32(v_adrc, vaddq_f32(v_one, vmulq_f32(v_ksh, vxnorm)));
			const float32x4_t vybase = vmulq_f32(vxnorm, vgbase);
			const uint32x4_t vsh_m = vandq_u32(vcgtq_f32(vybase, v_yhi), vcgtq_f32(vxnorm, v_eps));
			if (__builtin_expect(vmaxvq_u32(vsh_m) != 0u, 0)) {
				const float32x4_t vex = vsubq_f32(vybase, v_yhi);
				const float32x4_t vycap = vaddq_f32(v_yhi, vmulq_f32(v_045, vdivq_f32(vex, vaddq_f32(v_045, vex))));
				vgbase = vbslq_f32(vsh_m, vdivq_f32(vycap, vmaxq_f32(vxnorm, v_eps)), vgbase);
			}

			float32x4_t vgnorm = vgbase;
			const uint32x4_t vgt05 = vcgtq_f32(vxnorm, v_005);
			if (vmaxvq_u32(vgt05) != 0u) {
				float32x4_t vrcur, vravg;
				if (__builtin_expect(qx >= 8 && qx + 11 < w2, 1)) {
					const uint16x4_t rc = vld2_u16(ratio_u16 + r0 + x0).val[0];
					const uint16x4_t rl = vld2_u16(ratio_u16 + r0 + (size_t)((qx - 8) * 2)).val[0];
					const uint16x4_t rr = vld2_u16(ratio_u16 + r0 + (size_t)((qx + 8) * 2)).val[0];
					const uint16x4_t rt = vld2_u16(ratio_u16 + rm + x0).val[0];
					const uint16x4_t rb = vld2_u16(ratio_u16 + rp + x0).val[0];
					vrcur = vcvtq_f32_u32(vmovl_u16(rc));
					const float32x4_t vsum_r = vaddq_f32(
					    vaddq_f32(vcvtq_f32_u32(vmovl_u16(rl)), vcvtq_f32_u32(vmovl_u16(rr))),
					    vaddq_f32(vcvtq_f32_u32(vmovl_u16(rt)), vcvtq_f32_u32(vmovl_u16(rb))));
					vravg = vmulq_f32(v_qtr, vsum_r);
				} else {
					float rc4[4], ra4[4];
					for (int k = 0; k < 4; k++) {
						const int qxk = qx + k;
						const size_t xk = (size_t)(qxk * 2);
						const int qx_m = (qxk >= 8) ? (qxk - 8) : 0;
						const int qx_p = (qxk + 8 < w2) ? (qxk + 8) : (w2 - 1);
						rc4[k] = (float)ratio_u16[r0 + xk];
						ra4[k] = 0.25f * (
						    ((float)ratio_u16[r0 + (size_t)(qx_m * 2)] + (float)ratio_u16[r0 + (size_t)(qx_p * 2)]) +
						    ((float)ratio_u16[rm + xk] + (float)ratio_u16[rp + xk]));
					}
					vrcur = vld1q_f32(rc4);
					vravg = vld1q_f32(ra4);
				}
				const uint32x4_t vmod_m = vandq_u32(vgt05, vcgtq_f32(vravg, v_16));
				const float32x4_t vmod = vminq_f32(vmaxq_f32(vdivq_f32(vrcur, vmaxq_f32(vravg, v_one)), v_090), v_112);
				const float32x4_t vdet = vminq_f32(vmaxq_f32(vmulq_f32(vsubq_f32(vxnorm, v_005), v_inv15), v_zero), v_one);
				const float32x4_t vadj = vmulq_f32(vgbase, vaddq_f32(v_one, vmulq_f32(vdet, vsubq_f32(vmod, v_one))));
				vgnorm = vbslq_f32(vmod_m, vadj, vgbase);
			}

			const uint32x4_t vcap_m = vandq_u32(vcgtq_f32(vmulq_f32(vrmax_n, vgnorm), v_975), vcgtq_f32(vrmax_n, v_eps));
			if (__builtin_expect(vmaxvq_u32(vcap_m) != 0u, 0)) {
				vgnorm = vbslq_f32(vcap_m, vdivq_f32(v_975, vmaxq_f32(vrmax_n, v_eps)), vgnorm);
			}

			const uint32x4_t vmid_m = vandq_u32(vcgeq_f32(vxnorm, v_0005), vcleq_f32(vxnorm, v_035));
			if (vmaxvq_u32(vmid_m) != 0u) {
				uint32_t m4[4];
				float g4[4];
				vst1q_u32(m4, vmid_m);
				vst1q_f32(g4, vgnorm);
				for (int k = 0; k < 4; k++) {
					if (m4[k] != 0u) {
						local_sum += (double)g4[k];
						local_cnt++;
					}
				}
			}

			const float32x4_t vghdr = vmulq_f32(vgnorm, v_ehdr);
			const float32x4_t vp0 = vminq_f32(vmaxq_f32(vaddq_f32(vmulq_f32(vs0, vghdr), v_bl), v_zero), v_wl);
			const float32x4_t vp1 = vminq_f32(vmaxq_f32(vaddq_f32(vmulq_f32(vs1, vghdr), v_bl), v_zero), v_wl);
			const float32x4_t vp2 = vminq_f32(vmaxq_f32(vaddq_f32(vmulq_f32(vs2, vghdr), v_bl), v_zero), v_wl);
			const float32x4_t vp3 = vminq_f32(vmaxq_f32(vaddq_f32(vmulq_f32(vs3, vghdr), v_bl), v_zero), v_wl);

			uint16x4x2_t vo0, vo1;
			vo0.val[0] = vmovn_u32(vcvtq_u32_f32(vaddq_f32(vp0, v_half)));
			vo0.val[1] = vmovn_u32(vcvtq_u32_f32(vaddq_f32(vp1, v_half)));
			vo1.val[0] = vmovn_u32(vcvtq_u32_f32(vaddq_f32(vp2, v_half)));
			vo1.val[1] = vmovn_u32(vcvtq_u32_f32(vaddq_f32(vp3, v_half)));
			vst2_u16(out_raw + r0 + x0, vo0);
			vst2_u16(out_raw + r1 + x0, vo1);

			if (norm0 != NULL) {
				const uint16x4x2_t vn0 = vld2_u16(norm0 + r0 + x0);
				const uint16x4x2_t vn1 = vld2_u16(norm0 + r1 + x0);
				const uint16x4_t b0 = vcge_u16(vn0.val[0], v_cthr), a0 = vcge_u16(vo0.val[0], v_cthr);
				const uint16x4_t b1 = vcge_u16(vn0.val[1], v_cthr), a1 = vcge_u16(vo0.val[1], v_cthr);
				const uint16x4_t b2 = vcge_u16(vn1.val[0], v_cthr), a2 = vcge_u16(vo1.val[0], v_cthr);
				const uint16x4_t b3 = vcge_u16(vn1.val[1], v_cthr), a3 = vcge_u16(vo1.val[1], v_cthr);
				const uint16x4_t sb = vadd_u16(vadd_u16(vand_u16(b0, v_u1), vand_u16(b1, v_u1)),
				                               vadd_u16(vand_u16(b2, v_u1), vand_u16(b3, v_u1)));
				const uint16x4_t sa = vadd_u16(vadd_u16(vand_u16(a0, v_u1), vand_u16(a1, v_u1)),
				                               vadd_u16(vand_u16(a2, v_u1), vand_u16(a3, v_u1)));
				const uint16x4_t sr = vadd_u16(vadd_u16(vand_u16(vbic_u16(b0, a0), v_u1), vand_u16(vbic_u16(b1, a1), v_u1)),
				                               vadd_u16(vand_u16(vbic_u16(b2, a2), v_u1), vand_u16(vbic_u16(b3, a3), v_u1)));
				cb  += (uint64_t)vaddlv_u16(sb);
				ca  += (uint64_t)vaddlv_u16(sa);
				rec += (uint64_t)vaddlv_u16(sr);
			}
		}
#endif
		for (; qx < w2; qx++) {
			const size_t x0 = (size_t)(qx * 2);
			const float s0 = hdr_f32[r0 + x0]      - black_level;
			const float s1 = hdr_f32[r0 + x0 + 1u] - black_level;
			const float s2 = hdr_f32[r1 + x0]      - black_level;
			const float s3 = hdr_f32[r1 + x0 + 1u] - black_level;
			const float c0 = fmaxf(s0, 0.0f);
			const float c1 = fmaxf(s1, 0.0f);
			const float c2 = fmaxf(s2, 0.0f);
			const float c3 = fmaxf(s3, 0.0f);
			const float rmax = fmaxf(fmaxf(c0, c1), fmaxf(c2, c3));
			const float rmax_norm = rmax * norm_scale;
			const float w0 = c0 * wb0;
			const float w1 = c1 * wb1;
			const float w2v = c2 * wb2;
			const float w3 = c3 * wb3;
			const float wb_avg = 0.25f * ((w0 + w1) + (w2v + w3));
			const float wb_max = fmaxf(fmaxf(w0, w1), fmaxf(w2v, w3));
			const float lum_lin = 0.70f * wb_avg + 0.30f * wb_max;
			const float x_norm = fmaxf(rmax, lum_lin) * norm_scale;

			float g_base = raw_adrc / (1.0f + k_sh * x_norm);
			float y_base = x_norm * g_base;
			if (y_base > y_hi && x_norm > 1e-6f) {
				float ex = y_base - y_hi;
				float y_cap = y_hi + 0.045f * (ex / (0.045f + ex));
				g_base = y_cap / x_norm;
			}

			float g_norm = g_base;
			if (x_norm > 0.05f) {
				const int qx_m = (qx >= 8) ? (qx - 8) : 0;
				const int qx_p = (qx + 8 < w2) ? (qx + 8) : (w2 - 1);
				const float r_cur = (float)ratio_u16[r0 + x0];
				const float r_avg = 0.25f * (
				    ((float)ratio_u16[r0 + (size_t)(qx_m * 2)] +
				     (float)ratio_u16[r0 + (size_t)(qx_p * 2)]) +
				    ((float)ratio_u16[rm + x0] +
				     (float)ratio_u16[rp + x0]));
				if (r_avg > 16.0f) {
					float local_mod = m3_clamp_f(r_cur / r_avg, 0.90f, 1.12f);
					float detail_amt = m3_clamp_f((x_norm - 0.05f) * (1.0f / 0.15f), 0.0f, 1.0f);
					g_norm = g_base * (1.0f + detail_amt * (local_mod - 1.0f));
				}
			}
			if (rmax_norm * g_norm > 0.975f && rmax_norm > 1e-6f) {
				g_norm = 0.975f / rmax_norm;
			}
			if (x_norm >= 0.005f && x_norm <= 0.35f) {
				local_sum += (double)g_norm;
				local_cnt++;
			}

			const float g_hdr = g_norm * eff_hdr_gain;
			const uint16_t o0 = m3_round_clamp_u16(s0 * g_hdr + black_level, white_level);
			const uint16_t o1 = m3_round_clamp_u16(s1 * g_hdr + black_level, white_level);
			const uint16_t o2 = m3_round_clamp_u16(s2 * g_hdr + black_level, white_level);
			const uint16_t o3 = m3_round_clamp_u16(s3 * g_hdr + black_level, white_level);
			out_raw[r0 + x0]      = o0;
			out_raw[r0 + x0 + 1u] = o1;
			out_raw[r1 + x0]      = o2;
			out_raw[r1 + x0 + 1u] = o3;
			if (norm0 != NULL) {
				const bool b0 = (norm0[r0 + x0]      >= clip_thr), a0 = (o0 >= clip_thr);
				const bool b1 = (norm0[r0 + x0 + 1u] >= clip_thr), a1 = (o1 >= clip_thr);
				const bool b2 = (norm0[r1 + x0]      >= clip_thr), a2 = (o2 >= clip_thr);
				const bool b3 = (norm0[r1 + x0 + 1u] >= clip_thr), a3 = (o3 >= clip_thr);
				cb  += (uint64_t)b0 + b1 + b2 + b3;
				ca  += (uint64_t)a0 + a1 + a2 + a3;
				rec += (uint64_t)(b0 && !a0) + (b1 && !a1) + (b2 && !a2) + (b3 && !a3);
			}
		}
	}
	if (tid >= 0 && tid < M3_PAR_MAX_WORKERS) {
		c->sig_gain_sum[tid]   = local_sum;
		c->sig_gain_cnt[tid]   = local_cnt;
		c->clipped_before[tid] = cb;
		c->clipped_after[tid]  = ca;
		c->recovered_px[tid]   = rec;
	}
}

/* ---- Wave 12 DeghostHDR Hardening: Stock-style fix_hdr_gain + Short-Frame Alignment +
 *      Bidirectional Ghost Fusion & Edge-Preserving Highlight Weight Refinement ---- */

typedef struct {
	float a, b, tx;
	float c, d, ty;
	bool  is_identity;
	bool  is_pure_trans;
} m3_hdr_affine_t;

static inline void
m3_hdr_affine_identity(m3_hdr_affine_t *h)
{
	h->a = 1.0f; h->b = 0.0f; h->tx = 0.0f;
	h->c = 0.0f; h->d = 1.0f; h->ty = 0.0f;
	h->is_identity = true;
	h->is_pure_trans = true;
}

static inline int
m3_hdr_clamp_i(int v, int lo, int hi)
{
	return (v < lo) ? lo : ((v > hi) ? hi : v);
}

static inline int64_t
m3_hdr_safe_i64(double v, int64_t lo, int64_t hi)
{
	if (!isfinite(v) || v <= (double)lo) return lo;
	if (v >= (double)hi) return hi;
	return (int64_t)llround(v);
}

/* Measure actual exposure ratio (normal / short) via shift-invariant green-channel quantile matching
 * (aligned with Stock libmfnr_network.so::fix_hdr_gain, extended to dark high-contrast text scenes). */
static bool
m3_hdr_measure_short_ratio(const uint16_t *normal_raw, const uint16_t *short_raw,
                           int w, int h, float bl, float wl, float *ratio_out)
{
	if (normal_raw == NULL || short_raw == NULL || ratio_out == NULL ||
	    w < 16 || h < 16 || !isfinite(bl) || !isfinite(wl) || wl <= bl + 1e-3f) {
		return false;
	}
	uint32_t h_norm[1024];
	uint32_t h_short[1024];
	memset(h_norm, 0, sizeof(h_norm));
	memset(h_short, 0, sizeof(h_short));

	const int w2 = w >> 1;
	const int h2 = h >> 1;
	const int step = (w2 >= 1024 && h2 >= 768) ? 8 : ((w2 >= 512 && h2 >= 384) ? 4 : 1);
	const int32_t bl_i = (int32_t)m3_hdr_safe_i64((double)bl, -65536LL, 65536LL);
	const int64_t scale_q16 = m3_hdr_safe_i64((1023.0 * 65536.0) / fmax((double)wl - (double)bl, 1e-3), 0LL, (1LL << 32));
	uint64_t total = 0ULL;

	for (int qy = 0; qy < h2; qy += step) {
		const size_t r0 = (size_t)(qy * 2) * (size_t)w;
		const size_t r1 = r0 + (size_t)w;
		for (int qx = 0; qx < w2; qx += step) {
			const size_t x0 = (size_t)(qx * 2);
			/* Histogram Gr and Gb separately (never average across diagonal pixels, which halves
			 * sharp 1px text edges when shifted by odd pixel offsets!). */
			const int32_t gn0 = (int32_t)normal_raw[r0 + x0 + 1u] - bl_i;
			const int32_t gn1 = (int32_t)normal_raw[r1 + x0]      - bl_i;
			const int32_t gs0 = (int32_t)short_raw[r0 + x0 + 1u]  - bl_i;
			const int32_t gs1 = (int32_t)short_raw[r1 + x0]       - bl_i;
			int bn0 = (gn0 > 0) ? (int)(((int64_t)gn0 * scale_q16 + 32768LL) >> 16) : 0;
			int bn1 = (gn1 > 0) ? (int)(((int64_t)gn1 * scale_q16 + 32768LL) >> 16) : 0;
			int bs0 = (gs0 > 0) ? (int)(((int64_t)gs0 * scale_q16 + 32768LL) >> 16) : 0;
			int bs1 = (gs1 > 0) ? (int)(((int64_t)gs1 * scale_q16 + 32768LL) >> 16) : 0;
			if (bn0 > 1023) bn0 = 1023;
			if (bn1 > 1023) bn1 = 1023;
			if (bs0 > 1023) bs0 = 1023;
			if (bs1 > 1023) bs1 = 1023;
			h_norm[bn0]++;
			h_norm[bn1]++;
			h_short[bs0]++;
			h_short[bs1]++;
			total += 2ULL;
		}
	}
	if (total < 64ULL) {
		return false;
	}

	const int bands[3][2] = { { 123, 920 }, { 41, 950 }, { 12, 980 } };
	for (int bi = 0; bi < 3; bi++) {
		const int lo = bands[bi][0];
		const int hi = bands[bi][1];
		uint64_t below = 0ULL, mid = 0ULL;
		double sum_n = 0.0;
		for (int b = 0; b < lo; b++) below += h_norm[b];
		for (int b = lo; b <= hi; b++) {
			mid += h_norm[b];
			sum_n += (double)b * (double)h_norm[b];
		}
		const uint64_t min_cnt = (bi == 0)
		    ? ((total / 400ULL > 64ULL) ? (total / 400ULL) : 64ULL)
		    : ((total / 1000ULL > 32ULL) ? (total / 1000ULL) : 32ULL);
		if (mid < min_cnt) continue;

		/* Match trimmed [20%..80%] core of the band in BOTH histograms so bimodal text/highlight cliffs
		 * never spill over into the mean ratio when shifted by odd pixels or optical PSF. */
		const uint64_t trim = mid / 5ULL;
		const uint64_t q_lo = below + trim;
		const uint64_t q_hi = below + mid - trim;
		if (q_hi <= q_lo + 16ULL) continue;

		uint64_t cum_n = 0ULL, got_n = 0ULL;
		double sum_n_trim = 0.0;
		for (int b = 0; b < 1024 && cum_n < q_hi; b++) {
			const uint64_t c = h_norm[b];
			const uint64_t next = cum_n + c;
			if (next > q_lo && c > 0ULL) {
				const uint64_t s0 = (cum_n > q_lo) ? cum_n : q_lo;
				const uint64_t s1 = (next < q_hi) ? next : q_hi;
				if (s1 > s0) {
					const uint64_t take = s1 - s0;
					sum_n_trim += (double)b * (double)take;
					got_n += take;
				}
			}
			cum_n = next;
		}
		uint64_t cum_s = 0ULL, got_s = 0ULL;
		double sum_s = 0.0;
		for (int b = 0; b < 1024 && cum_s < q_hi; b++) {
			const uint64_t c = h_short[b];
			const uint64_t next = cum_s + c;
			if (next > q_lo && c > 0ULL) {
				const uint64_t s0 = (cum_s > q_lo) ? cum_s : q_lo;
				const uint64_t s1 = (next < q_hi) ? next : q_hi;
				if (s1 > s0) {
					const uint64_t take = s1 - s0;
					sum_s += (double)b * (double)take;
					got_s += take;
				}
			}
			cum_s = next;
		}
		(void)sum_n;
		if (got_n < 16ULL || got_s < 16ULL) continue;
		const double mean_n = sum_n_trim / (double)got_n;
		const double mean_s = sum_s / (double)got_s;
		if (mean_n >= 10.0 && mean_s >= 2.0) {
			*ratio_out = (float)(mean_n / mean_s);
			return true;
		}
	}
	return false;
}

typedef struct {
	const uint16_t *raw;
	uint8_t        *l0;
	int             w, w4;
	float           bl, gain_scale;
} m3_hdr_pyr_l0_ctx_t;

static void
m3_hdr_pyr_l0_rows(int y0, int y1, int tid, void *vctx)
{
	(void)tid;
	const m3_hdr_pyr_l0_ctx_t *p = (const m3_hdr_pyr_l0_ctx_t *)vctx;
	const uint16_t *raw = p->raw;
	uint8_t *l0 = p->l0;
	const int w = p->w, w4 = p->w4;
	const int32_t bl2 = (int32_t)m3_hdr_safe_i64((double)p->bl * 2.0, -131072LL, 131072LL);
	const int64_t gsc_q16 = m3_hdr_safe_i64((double)p->gain_scale * 32768.0, 0LL, (1LL << 32)); /* (1/2) * 65536 */
	for (int y = y0; y < y1; y++) {
		/* Single-row Gr pair: 4x lower RAW memory bandwidth (6 MiB vs 24 MiB) across normal + short0 + short1 */
		const uint16_t *r0 = raw + (size_t)(y * 4) * (size_t)w;
		uint8_t *dst = l0 + (size_t)y * (size_t)w4;
		for (int x = 0; x < w4; x++) {
			const size_t x0 = (size_t)(x * 4);
			const int32_t g_sum = (int32_t)r0[x0 + 1u] + (int32_t)r0[x0 + 3u] - bl2;
			if (g_sum <= 0) {
				dst[x] = 0u;
			} else {
				const int64_t v = ((int64_t)g_sum * gsc_q16 + 32768LL) >> 16;
				dst[x] = (v >= 255LL) ? 255u : (uint8_t)v;
			}
		}
	}
}

static void
m3_hdr_pyr_down2(const uint8_t *src, int sw, int sh, uint8_t *dst, int dw, int dh)
{
	for (int y = 0; y < dh; y++) {
		const int sy0 = y * 2;
		const int sy1 = (sy0 + 1 < sh) ? (sy0 + 1) : (sh - 1);
		const uint8_t *r0 = src + (size_t)sy0 * (size_t)sw;
		const uint8_t *r1 = src + (size_t)sy1 * (size_t)sw;
		uint8_t *out = dst + (size_t)y * (size_t)dw;
		for (int x = 0; x < dw; x++) {
			const int sx0 = x * 2;
			const int sx1 = (sx0 + 1 < sw) ? (sx0 + 1) : (sw - 1);
			out[x] = (uint8_t)(((uint32_t)r0[sx0] + r0[sx1] + r1[sx0] + r1[sx1] + 2u) >> 2);
		}
	}
}

/* Pre-clamped contiguous-x SAD (auto-vectorizes to 16-wide uabd/vpsadbw on ARM64 & x86_64) */
static uint64_t
m3_hdr_pyr_sad_box(const uint8_t *ref, const uint8_t *mov, int pw, int ph,
                   int x0, int y0, int x1, int y1, int dx, int dy, int ystep)
{
	int ys = y0, ye = y1;
	if (ys + dy < 0)  ys = -dy;
	if (ye + dy > ph) ye = ph - dy;
	int xs = x0, xe = x1;
	if (xs + dx < 0)  xs = -dx;
	if (xe + dx > pw) xe = pw - dx;
	if (ys >= ye || xs >= xe) return UINT64_MAX >> 2;

	const int nx = xe - xs;
	uint64_t sad = 0ULL;
	uint64_t rows = 0ULL;
	for (int y = ys; y < ye; y += ystep) {
		const uint8_t *rr = ref + (size_t)y * (size_t)pw + (size_t)xs;
		const uint8_t *mr = mov + (size_t)(y + dy) * (size_t)pw + (size_t)(xs + dx);
		uint32_t row_sad = 0u;
		for (int i = 0; i < nx; i++) {
			int d = (int)rr[i] - (int)mr[i];
			row_sad += (uint32_t)(d < 0 ? -d : d);
		}
		sad += (uint64_t)row_sad;
		rows++;
	}
	const uint64_t cnt = rows * (uint64_t)nx;
	if (cnt == 0ULL) return UINT64_MAX >> 2;
	/* Fixed-point mean SAD (scaled x256) so out-of-bounds shrinkage never biases toward large shifts */
	return (sad << 8) / cnt;
}

typedef struct {
	const uint8_t *ref;
	const uint8_t *mov;
	int            pw, ph, x0, y0, x1, y1, ystep;
	int            pen_shift;
	const int     *cand_dx;
	const int     *cand_dy;
	uint64_t      *scores;
} m3_hdr_pyr_search_ctx_t;

static void
m3_hdr_pyr_search_worker(int i0, int i1, int tid, void *vctx)
{
	(void)tid;
	m3_hdr_pyr_search_ctx_t *p = (m3_hdr_pyr_search_ctx_t *)vctx;
	for (int i = i0; i < i1; i++) {
		const int dx = p->cand_dx[i];
		const int dy = p->cand_dy[i];
		const uint64_t s = m3_hdr_pyr_sad_box(p->ref, p->mov, p->pw, p->ph,
		                                      p->x0, p->y0, p->x1, p->y1, dx, dy, p->ystep);
		p->scores[i] = s + (s >> p->pen_shift) * (uint64_t)(abs(dx) + abs(dy));
	}
}

static uint64_t
m3_hdr_quad_sad(const uint16_t *norm_raw, const uint16_t *short_raw,
                int w, int w2, int h2, float bl, float wl, float exp_gain,
                int dxq, int dyq, int margin_q, int step_q)
{
	const double w_b = fmax((double)wl - (double)bl, 1e-3);
	const int32_t bl2 = (int32_t)m3_hdr_safe_i64((double)bl * 2.0, -131072LL, 131072LL);
	const int64_t sc_n = m3_hdr_safe_i64((255.0 * 32768.0) / w_b, 0LL, (1LL << 32));
	const int64_t sc_s = m3_hdr_safe_i64(((double)exp_gain * 255.0 * 32768.0) / w_b, 0LL, (1LL << 32));
	int y_lo = margin_q;
	int y_hi = h2 - margin_q;
	int x_lo = margin_q;
	int x_hi = w2 - margin_q;
	if (y_lo + dyq < 0)   y_lo = -dyq;
	if (y_hi + dyq > h2)  y_hi = h2 - dyq;
	if (x_lo + dxq < 0)   x_lo = -dxq;
	if (x_hi + dxq > w2)  x_hi = w2 - dxq;
	if (y_lo >= y_hi || x_lo >= x_hi) return UINT64_MAX >> 2;

	uint64_t sad = 0ULL;
	for (int qy = y_lo; qy < y_hi; qy += step_q) {
		const int sy = qy + dyq;
		const size_t nr0 = (size_t)(qy * 2) * (size_t)w;
		const size_t nr1 = nr0 + (size_t)w;
		const size_t sr0 = (size_t)(sy * 2) * (size_t)w;
		const size_t sr1 = sr0 + (size_t)w;
		uint32_t row_sad = 0u;
		for (int qx = x_lo; qx < x_hi; qx += step_q) {
			const size_t nx0 = (size_t)(qx * 2);
			const size_t sx0 = (size_t)((qx + dxq) * 2);
			int32_t gn_raw = (int32_t)norm_raw[nr0 + nx0 + 1u] + (int32_t)norm_raw[nr1 + nx0] - bl2;
			int32_t gs_raw = (int32_t)short_raw[sr0 + sx0 + 1u] + (int32_t)short_raw[sr1 + sx0] - bl2;
			int32_t gn = (gn_raw > 0) ? (int32_t)(((int64_t)gn_raw * sc_n) >> 16) : 0;
			int32_t gs = (gs_raw > 0) ? (int32_t)(((int64_t)gs_raw * sc_s) >> 16) : 0;
			if (gn > 255) gn = 255;
			if (gs > 255) gs = 255;
			int32_t d = gn - gs;
			row_sad += (uint32_t)(d < 0 ? -d : d);
		}
		sad += (uint64_t)row_sad;
	}
	return sad;
}

typedef struct {
	const uint16_t *norm_raw;
	const uint16_t *short_raw;
	int             w, w2, h2, margin_q, step_q;
	float           bl, wl, exp_gain;
	int             dx_list[26];
	int             dy_list[26];
	uint64_t        scores[26];
} m3_hdr_quad_search_ctx_t;

static void
m3_hdr_quad_search_worker(int i0, int i1, int tid, void *vctx)
{
	(void)tid;
	m3_hdr_quad_search_ctx_t *p = (m3_hdr_quad_search_ctx_t *)vctx;
	for (int i = i0; i < i1; i++) {
		p->scores[i] = m3_hdr_quad_sad(p->norm_raw, p->short_raw, p->w, p->w2, p->h2,
		                               p->bl, p->wl, p->exp_gain,
		                               p->dx_list[i], p->dy_list[i], p->margin_q, p->step_q);
	}
}

typedef struct {
	const uint8_t *n_l0;
	const uint8_t *s_l0;
	int            w4, h4, pad_x, pad_y, cw, ch, dx0, dy0, sr_p, ystep_p;
	double         px[9], py[9], ux[9], uy[9];
	uint8_t        ok[9];
} m3_hdr_patch_ctx_t;

static float
m3_hdr_parabolic_sub(uint64_t s_m, uint64_t s_0, uint64_t s_p)
{
	const double denom = (double)s_m - 2.0 * (double)s_0 + (double)s_p;
	if (denom <= 1e-6) return 0.0f;
	const double delta = 0.5 * ((double)s_m - (double)s_p) / denom;
	if (delta < -0.5) return -0.5f;
	if (delta >  0.5) return  0.5f;
	return (float)delta;
}

static void
m3_hdr_patch_worker(int i0, int i1, int tid, void *vctx)
{
	(void)tid;
	m3_hdr_patch_ctx_t *p = (m3_hdr_patch_ctx_t *)vctx;
	const int w4 = p->w4, h4 = p->h4, cw = p->cw, ch = p->ch;
	const int sr_p = p->sr_p, ystep_p = p->ystep_p;
	for (int idx = i0; idx < i1; idx++) {
		const int gy = idx / 3;
		const int gx = idx % 3;
		const int x0 = p->pad_x + gx * cw;
		const int y0 = p->pad_y + gy * ch;
		const int x1 = x0 + cw;
		const int y1 = y0 + ch;
		p->ok[idx] = 0u;

		uint64_t sum_v = 0ULL, cnt_v = 0ULL;
		for (int y = y0; y < y1; y += ystep_p) {
			const uint8_t *rr = p->n_l0 + (size_t)y * (size_t)w4;
			for (int x = x0; x < x1; x += 2) { sum_v += rr[x]; cnt_v++; }
		}
		if (cnt_v == 0ULL) continue;
		const int mean_v = (int)(sum_v / cnt_v);
		uint64_t mad_v = 0ULL;
		for (int y = y0; y < y1; y += ystep_p) {
			const uint8_t *rr = p->n_l0 + (size_t)y * (size_t)w4;
			for (int x = x0; x < x1; x += 2) {
				int d = (int)rr[x] - mean_v;
				mad_v += (uint64_t)(d < 0 ? -d : d);
			}
		}
		if ((double)mad_v / (double)cnt_v < 4.0) continue;

		uint64_t pg[7][7];
		uint64_t pb = UINT64_MAX;
		int pbx = sr_p, pby = sr_p;
		for (int oy = -sr_p; oy <= sr_p; oy++) {
			for (int ox = -sr_p; ox <= sr_p; ox++) {
				uint64_t s = m3_hdr_pyr_sad_box(p->n_l0, p->s_l0, w4, h4,
				                                x0, y0, x1, y1, p->dx0 + ox, p->dy0 + oy, ystep_p);
				pg[oy + sr_p][ox + sr_p] = s;
				if (s < pb) { pb = s; pbx = ox + sr_p; pby = oy + sr_p; }
			}
		}
		float pfx = 0.0f, pfy = 0.0f;
		if (pbx > 0 && pbx < 2 * sr_p) pfx = m3_hdr_parabolic_sub(pg[pby][pbx - 1], pg[pby][pbx], pg[pby][pbx + 1]);
		if (pby > 0 && pby < 2 * sr_p) pfy = m3_hdr_parabolic_sub(pg[pby - 1][pbx], pg[pby][pbx], pg[pby + 1][pbx]);
		const double cx_q = (double)(x0 + x1); /* l0*2 == quad coords */
		const double cy_q = (double)(y0 + y1);
		p->px[idx] = cx_q;
		p->py[idx] = cy_q;
		p->ux[idx] = cx_q + 2.0 * ((double)(p->dx0 + pbx - sr_p) + (double)pfx);
		p->uy[idx] = cy_q + 2.0 * ((double)(p->dy0 + pby - sr_p) + (double)pfy);
		p->ok[idx] = 1u;
	}
}

static bool
m3_hdr_solve_3x3(const double A[3][3], const double b[3], double x_out[3])
{
	double m[3][4];
	for (int r = 0; r < 3; r++) {
		for (int c = 0; c < 3; c++) m[r][c] = A[r][c];
		m[r][3] = b[r];
	}
	for (int col = 0; col < 3; col++) {
		int piv = col;
		double best = fabs(m[col][col]);
		for (int r = col + 1; r < 3; r++) {
			if (fabs(m[r][col]) > best) { best = fabs(m[r][col]); piv = r; }
		}
		if (best < 1e-9) return false;
		if (piv != col) {
			for (int c = col; c < 4; c++) {
				double tmp = m[col][c]; m[col][c] = m[piv][c]; m[piv][c] = tmp;
			}
		}
		const double inv = 1.0 / m[col][col];
		for (int r = col + 1; r < 3; r++) {
			const double f = m[r][col] * inv;
			for (int c = col; c < 4; c++) m[r][c] -= f * m[col][c];
		}
	}
	for (int r = 2; r >= 0; r--) {
		double s = m[r][3];
		for (int c = r + 1; c < 3; c++) s -= m[r][c] * x_out[c];
		x_out[r] = s / m[r][r];
		if (!isfinite(x_out[r])) return false;
	}
	return true;
}

/* Estimate exposure-normalized 2D translation + optional 6-DOF affine homography (in half-res quad coords)
 * mapping each normal_fused quad (qx, qy) -> corresponding short_raw quad (sx_q, sy_q). */
static void
m3_hdr_align_short_to_normal(const uint16_t *norm_raw, const uint8_t *n_l0, const uint8_t *n_l1, const uint8_t *n_l2,
                             const uint16_t *short_raw, uint8_t *s_l0, uint8_t *s_l1, uint8_t *s_l2,
                             int w, int h, float bl, float wl, float exp_gain, bool allow_affine,
                             m3_hdr_affine_t *out_h)
{
	m3_hdr_affine_identity(out_h);
	const int w2 = w >> 1, h2 = h >> 1;
	const int w4 = w >> 2, h4 = h >> 2;
	const int w8 = w4 >> 1, h8 = h4 >> 1;
	const int w16 = w8 >> 1, h16 = h8 >> 1;
	if (!norm_raw || !short_raw || !n_l0 || !s_l0 || w4 < 16 || h4 < 12) return;

	m3_hdr_pyr_l0_ctx_t sctx = { short_raw, s_l0, w, w4, bl, exp_gain * (255.0f / (wl - bl)) };
	cam3ad_ocl_parallel_for_tid(h4, 64, m3_hdr_pyr_l0_rows, &sctx);
	if (n_l1 && s_l1 && w8 >= 8 && h8 >= 6) {
		m3_hdr_pyr_down2(s_l0, w4, h4, s_l1, w8, h8);
	}
	if (n_l2 && s_l2 && w16 >= 8 && h16 >= 6) {
		m3_hdr_pyr_down2(s_l1, w8, h8, s_l2, w16, h16);
	}

	int cand_dx[256], cand_dy[256];
	uint64_t cand_sc[256];

	int dx2 = 0, dy2 = 0;
	if (n_l2 && s_l2 && w16 >= 20 && h16 >= 16) {
		int sr = (w16 / 12 < h16 / 10) ? (w16 / 12) : (h16 / 10);
		if (sr > 6) sr = 6;
		if (sr < 2) sr = 2;
		const int mx = sr + 2, my = sr + 2;
		int nc = 0;
		for (int dy = -sr; dy <= sr; dy++) {
			for (int dx = -sr; dx <= sr; dx++) {
				cand_dx[nc] = dx;
				cand_dy[nc] = dy;
				nc++;
			}
		}
		const int ystep2 = (h16 >= 128) ? 2 : 1;
		m3_hdr_pyr_search_ctx_t sc2 = { n_l2, s_l2, w16, h16, mx, my, w16 - mx, h16 - my, ystep2, 7, cand_dx, cand_dy, cand_sc };
		cam3ad_ocl_parallel_for_tid(nc, 8, m3_hdr_pyr_search_worker, &sc2);
		uint64_t best = UINT64_MAX;
		for (int i = 0; i < nc; i++) {
			if (cand_sc[i] < best) { best = cand_sc[i]; dx2 = cand_dx[i]; dy2 = cand_dy[i]; }
		}
	}

	int dx1 = dx2 * 2, dy1 = dy2 * 2;
	if (n_l1 && s_l1 && w8 >= 24 && h8 >= 20) {
		const int sr = (w16 >= 20 && h16 >= 16) ? 2 : 4;
		const int ystep1 = (h8 >= 256) ? 4 : 1;
		const int max_s = (abs(dx1) > abs(dy1) ? abs(dx1) : abs(dy1)) + sr;
		const int mx = m3_hdr_clamp_i(max_s + 4, 4, w8 / 4);
		const int my = m3_hdr_clamp_i(max_s + 4, 4, h8 / 4);
		const int seeds[2][2] = { { 0, 0 }, { dx1, dy1 } };
		const int n_seeds = (dx1 == 0 && dy1 == 0) ? 1 : 2;
		int nc = 0;
		for (int si = 0; si < n_seeds; si++) {
			for (int dy = seeds[si][1] - sr; dy <= seeds[si][1] + sr; dy++) {
				for (int dx = seeds[si][0] - sr; dx <= seeds[si][0] + sr; dx++) {
					if (si == 1 && abs(dx) <= sr && abs(dy) <= sr) continue;
					cand_dx[nc] = dx;
					cand_dy[nc] = dy;
					nc++;
				}
			}
		}
		m3_hdr_pyr_search_ctx_t sc1 = { n_l1, s_l1, w8, h8, mx, my, w8 - mx, h8 - my, ystep1, 7, cand_dx, cand_dy, cand_sc };
		cam3ad_ocl_parallel_for_tid(nc, 4, m3_hdr_pyr_search_worker, &sc1);
		uint64_t best = UINT64_MAX;
		int bx = 0, by = 0;
		for (int i = 0; i < nc; i++) {
			if (cand_sc[i] < best) { best = cand_sc[i]; bx = cand_dx[i]; by = cand_dy[i]; }
		}
		dx1 = bx; dy1 = by;
	}

	int dx0 = dx1 * 2, dy0 = dy1 * 2;
	{
		const int sr = (w8 >= 24 && h8 >= 20) ? 1 : 6;
		const int ystep0 = (h4 >= 512) ? 6 : ((h4 >= 192) ? 2 : 1);
		const int max_s = (abs(dx0) > abs(dy0) ? abs(dx0) : abs(dy0)) + sr;
		const int mx = m3_hdr_clamp_i(max_s + 6, 6, w4 / 4);
		const int my = m3_hdr_clamp_i(max_s + 6, 6, h4 / 4);
		const int seeds[2][2] = { { 0, 0 }, { dx0, dy0 } };
		const int n_seeds = (dx0 == 0 && dy0 == 0) ? 1 : 2;
		int nc = 0;
		for (int si = 0; si < n_seeds; si++) {
			for (int dy = seeds[si][1] - sr; dy <= seeds[si][1] + sr; dy++) {
				for (int dx = seeds[si][0] - sr; dx <= seeds[si][0] + sr; dx++) {
					if (si == 1 && abs(dx) <= sr && abs(dy) <= sr) continue;
					if (nc < 256) {
						cand_dx[nc] = dx;
						cand_dy[nc] = dy;
						nc++;
					}
				}
			}
		}
		m3_hdr_pyr_search_ctx_t sc0 = { n_l0, s_l0, w4, h4, mx, my, w4 - mx, h4 - my, ystep0, 8, cand_dx, cand_dy, cand_sc };
		cam3ad_ocl_parallel_for_tid(nc, 4, m3_hdr_pyr_search_worker, &sc0);
		uint64_t best = UINT64_MAX;
		int bx = 0, by = 0;
		for (int i = 0; i < nc; i++) {
			if (cand_sc[i] < best) { best = cand_sc[i]; bx = cand_dx[i]; by = cand_dy[i]; }
		}
		dx0 = bx; dy0 = by;
		if (!allow_affine) {
			/* Fast path for secondary alt_short (low_deghost_merge only): parabolic sub-pixel on L0, 0 full-RAW sweeps */
			if (dx0 == 0 && dy0 == 0) {
				m3_hdr_affine_identity(out_h);
				return;
			}
			uint64_t s_xm = UINT64_MAX, s_xp = UINT64_MAX, s_ym = UINT64_MAX, s_yp = UINT64_MAX;
			for (int i = 0; i < nc; i++) {
				if (cand_dx[i] == dx0 - 1 && cand_dy[i] == dy0) s_xm = cand_sc[i];
				else if (cand_dx[i] == dx0 + 1 && cand_dy[i] == dy0) s_xp = cand_sc[i];
				else if (cand_dx[i] == dx0 && cand_dy[i] == dy0 - 1) s_ym = cand_sc[i];
				else if (cand_dx[i] == dx0 && cand_dy[i] == dy0 + 1) s_yp = cand_sc[i];
			}
			float fx0 = (s_xm != UINT64_MAX && s_xp != UINT64_MAX) ? m3_hdr_parabolic_sub(s_xm, best, s_xp) : 0.0f;
			float fy0 = (s_ym != UINT64_MAX && s_yp != UINT64_MAX) ? m3_hdr_parabolic_sub(s_ym, best, s_yp) : 0.0f;
			out_h->a = 1.0f; out_h->b = 0.0f; out_h->tx = 2.0f * ((float)dx0 + fx0);
			out_h->c = 0.0f; out_h->d = 1.0f; out_h->ty = 2.0f * ((float)dy0 + fy0);
			out_h->is_identity = (fabsf(out_h->tx) < 0.08f && fabsf(out_h->ty) < 0.08f);
			out_h->is_pure_trans = true;
			if (out_h->is_identity) m3_hdr_affine_identity(out_h);
			return;
		}
	}

	/* Direct half-res Bayer-quad refinement (adaptive 3x3 -> border-expand up to +/-2 quads = +/-4 full-res px)
	 * + parabolic sub-quad fit, evaluated in parallel with integer fixed-point arithmetic */
	const int cxq = dx0 * 2, cyq = dy0 * 2;
	const int max_abs = (abs(cxq) > abs(cyq)) ? abs(cxq) : abs(cyq);
	const int margin_q = m3_hdr_clamp_i(max_abs + 6, 8, (w2 < h2 ? w2 : h2) / 3);
	const int step_q = (w2 >= 1024) ? 16 : ((w2 >= 256) ? 2 : 1);
	m3_hdr_quad_search_ctx_t qctx;
	qctx.norm_raw  = norm_raw;
	qctx.short_raw = short_raw;
	qctx.w         = w;
	qctx.w2        = w2;
	qctx.h2        = h2;
	qctx.margin_q  = margin_q;
	qctx.step_q    = step_q;
	qctx.bl        = bl;
	qctx.wl        = wl;
	qctx.exp_gain  = exp_gain;
	int n_q = 0;
	for (int iy = -1; iy <= 1; iy++) {
		for (int ix = -1; ix <= 1; ix++) {
			qctx.dx_list[n_q] = cxq + ix;
			qctx.dy_list[n_q] = cyq + iy;
			n_q++;
		}
	}
	const bool zero_in_3x3 = (cxq >= -1 && cxq <= 1 && cyq >= -1 && cyq <= 1);
	if (!zero_in_3x3) {
		qctx.dx_list[n_q] = 0;
		qctx.dy_list[n_q] = 0;
		n_q++;
	}
	cam3ad_ocl_parallel_for_tid(n_q, 2, m3_hdr_quad_search_worker, &qctx);

	/* Fill 5x5 cache centered at (cxq, cyq) where index (2+ox, 2+oy) holds score (UINT64_MAX = uncomputed) */
	uint64_t grid[5][5];
	for (int iy = 0; iy < 5; iy++)
		for (int ix = 0; ix < 5; ix++)
			grid[iy][ix] = UINT64_MAX;
	uint64_t best_q = UINT64_MAX;
	int bix = 2, biy = 2;
	for (int iy = -1; iy <= 1; iy++) {
		for (int ix = -1; ix <= 1; ix++) {
			const uint64_t s = qctx.scores[(iy + 1) * 3 + (ix + 1)];
			grid[iy + 2][ix + 2] = s;
			if (s < best_q) { best_q = s; bix = ix + 2; biy = iy + 2; }
		}
	}
	const uint64_t sad_zero = zero_in_3x3 ? grid[2 - cyq][2 - cxq] : qctx.scores[9];

	/* If optimum touched the 3x3 border (index 1 or 3), evaluate missing cardinal neighbors in parallel
	 * so +/-2 quad shifts and parabolic sub-quad fitting remain exact */
	if (bix == 1 || bix == 3 || biy == 1 || biy == 3) {
		int ex_ix[8], ex_iy[8];
		int n_ex = 0;
		const int d4[4][2] = { { -1, 0 }, { 1, 0 }, { 0, -1 }, { 0, 1 } };
		for (int k = 0; k < 4; k++) {
			const int nix = bix + d4[k][0];
			const int niy = biy + d4[k][1];
			if (nix >= 0 && nix < 5 && niy >= 0 && niy < 5 && grid[niy][nix] == UINT64_MAX) {
				qctx.dx_list[n_ex] = cxq + (nix - 2);
				qctx.dy_list[n_ex] = cyq + (niy - 2);
				ex_ix[n_ex] = nix;
				ex_iy[n_ex] = niy;
				n_ex++;
			}
		}
		if (n_ex > 0) {
			cam3ad_ocl_parallel_for_tid(n_ex, 1, m3_hdr_quad_search_worker, &qctx);
			for (int k = 0; k < n_ex; k++) {
				const uint64_t s = qctx.scores[k];
				grid[ex_iy[k]][ex_ix[k]] = s;
				if (s < best_q) { best_q = s; bix = ex_ix[k]; biy = ex_iy[k]; }
			}
		}
	}
	const int best_dxq = cxq + (bix - 2);
	const int best_dyq = cyq + (biy - 2);

	/* Keep exact identity on static scenes (0-LSB zero-warp overhead, immune to tiny ghost patches) */
	if (sad_zero == 0ULL || (best_dxq == 0 && best_dyq == 0 && (double)best_q >= (double)sad_zero * 0.995) ||
	    (abs(best_dxq) <= 1 && abs(best_dyq) <= 1 && (double)best_q >= (double)sad_zero * 0.985)) {
		m3_hdr_affine_identity(out_h);
		return;
	}

	float fx = 0.0f, fy = 0.0f;
	if (bix > 0 && bix < 4 && grid[biy][bix - 1] != UINT64_MAX && grid[biy][bix + 1] != UINT64_MAX) {
		fx = m3_hdr_parabolic_sub(grid[biy][bix - 1], grid[biy][bix], grid[biy][bix + 1]);
	}
	if (biy > 0 && biy < 4 && grid[biy - 1][bix] != UINT64_MAX && grid[biy + 1][bix] != UINT64_MAX) {
		fy = m3_hdr_parabolic_sub(grid[biy - 1][bix], grid[biy][bix], grid[biy + 1][bix]);
	}
	const float tx_q = (float)best_dxq + fx;
	const float ty_q = (float)best_dyq + fy;

	out_h->a = 1.0f; out_h->b = 0.0f; out_h->tx = tx_q;
	out_h->c = 0.0f; out_h->d = 1.0f; out_h->ty = ty_q;
	out_h->is_identity = (fabsf(tx_q) < 0.08f && fabsf(ty_q) < 0.08f);
	out_h->is_pure_trans = true;
	if (out_h->is_identity || !allow_affine) {
		if (out_h->is_identity) m3_hdr_affine_identity(out_h);
		return;
	}

	/* Optional parallel 3x3 patch-grid 6-DOF affine upgrade to remove handheld wrist roll/scale */
	if (w4 >= 128 && h4 >= 96) {
		const int sr_p = 3;
		const int pad_x = m3_hdr_clamp_i(abs(dx0) + sr_p + 6, 10, w4 / 6);
		const int pad_y = m3_hdr_clamp_i(abs(dy0) + sr_p + 6, 10, h4 / 6);
		const int cw = (w4 - 2 * pad_x) / 3;
		const int ch = (h4 - 2 * pad_y) / 3;
		if (cw >= 16 && ch >= 12) {
			m3_hdr_patch_ctx_t pctx;
			memset(&pctx, 0, sizeof(pctx));
			pctx.n_l0    = n_l0;
			pctx.s_l0    = s_l0;
			pctx.w4      = w4;
			pctx.h4      = h4;
			pctx.pad_x   = pad_x;
			pctx.pad_y   = pad_y;
			pctx.cw      = cw;
			pctx.ch      = ch;
			pctx.dx0     = dx0;
			pctx.dy0     = dy0;
			pctx.sr_p    = sr_p;
			pctx.ystep_p = (ch >= 160) ? 4 : 2;
			cam3ad_ocl_parallel_for_tid(9, 1, m3_hdr_patch_worker, &pctx);

			double px[9], py[9], ux[9], uy[9];
			int n_ok = 0;
			for (int idx = 0; idx < 9; idx++) {
				if (pctx.ok[idx]) {
					px[n_ok] = pctx.px[idx];
					py[n_ok] = pctx.py[idx];
					ux[n_ok] = pctx.ux[idx];
					uy[n_ok] = pctx.uy[idx];
					n_ok++;
				}
			}
			if (n_ok >= 5) {
				/* Two-pass IRLS affine fit vs pure translation residual */
				double wts[9];
				for (int i = 0; i < n_ok; i++) wts[i] = 1.0;
				double sol_x[3] = { 1.0, 0.0, (double)tx_q };
				double sol_y[3] = { 0.0, 1.0, (double)ty_q };
				bool ok_fit = false;
				for (int iter = 0; iter < 2; iter++) {
					double A[3][3] = { {0,0,0}, {0,0,0}, {0,0,0} };
					double bx_v[3] = { 0, 0, 0 }, by_v[3] = { 0, 0, 0 };
					int inl = 0;
					for (int i = 0; i < n_ok; i++) {
						if (wts[i] <= 0.0) continue;
						inl++;
						const double v[3] = { px[i], py[i], 1.0 };
						for (int r = 0; r < 3; r++) {
							bx_v[r] += wts[i] * v[r] * ux[i];
							by_v[r] += wts[i] * v[r] * uy[i];
							for (int c = 0; c < 3; c++) A[r][c] += wts[i] * v[r] * v[c];
						}
					}
					if (inl < 5 || !m3_hdr_solve_3x3(A, bx_v, sol_x) || !m3_hdr_solve_3x3(A, by_v, sol_y)) {
						ok_fit = false;
						break;
					}
					ok_fit = true;
					for (int i = 0; i < n_ok; i++) {
						const double ex = (sol_x[0] * px[i] + sol_x[1] * py[i] + sol_x[2]) - ux[i];
						const double ey = (sol_y[0] * px[i] + sol_y[1] * py[i] + sol_y[2]) - uy[i];
						const double e = sqrt(ex * ex + ey * ey);
						wts[i] = (e <= 1.5) ? 1.0 : 0.0;
					}
				}
				if (ok_fit &&
				    fabs(sol_x[0] - 1.0) <= 0.03 && fabs(sol_y[1] - 1.0) <= 0.03 &&
				    fabs(sol_x[1]) <= 0.07 && fabs(sol_y[0]) <= 0.07) {
					double err_aff = 0.0, err_tr = 0.0;
					int inl = 0;
					for (int i = 0; i < n_ok; i++) {
						if (wts[i] <= 0.0) continue;
						const double exa = (sol_x[0] * px[i] + sol_x[1] * py[i] + sol_x[2]) - ux[i];
						const double eya = (sol_y[0] * px[i] + sol_y[1] * py[i] + sol_y[2]) - uy[i];
						const double ext = (px[i] + (double)tx_q) - ux[i];
						const double eyt = (py[i] + (double)ty_q) - uy[i];
						err_aff += sqrt(exa * exa + eya * eya);
						err_tr  += sqrt(ext * ext + eyt * eyt);
						inl++;
					}
					if (inl >= 5 && (err_tr / (double)inl) > 0.65 && err_aff < err_tr * 0.80) {
						out_h->a = (float)sol_x[0]; out_h->b = (float)sol_x[1]; out_h->tx = (float)sol_x[2];
						out_h->c = (float)sol_y[0]; out_h->d = (float)sol_y[1]; out_h->ty = (float)sol_y[2];
						out_h->is_identity = false;
						out_h->is_pure_trans = false;
					}
				}
			}
		}
	}
}

typedef struct {
	const uint16_t *short_raw;
	uint16_t       *under_wb;
	int             w, w2, h2;
	float           bl, sc0, sc1, sc2, sc3;
	m3_hdr_affine_t H;
} m3_hdr_warp_wb_ctx_t;

static inline uint16_t
m3_hdr_u16_wb_sat(float v, float bl, float sc)
{
	float x = (v - bl) * sc;
	if (x <= 0.0f) return 0u;
	if (x >= 65535.0f) return 65535u;
	return (uint16_t)(x + 0.5f);
}

static void
m3_hdr_warp_wb_rows(int qy0, int qy1, int tid, void *vctx)
{
	(void)tid;
	const m3_hdr_warp_wb_ctx_t *p = (const m3_hdr_warp_wb_ctx_t *)vctx;
	const uint16_t *src = p->short_raw;
	uint16_t *dst = p->under_wb;
	const int w = p->w, w2 = p->w2, h2 = p->h2;
	const float bl = p->bl, sc0 = p->sc0, sc1 = p->sc1, sc2 = p->sc2, sc3 = p->sc3;
	const m3_hdr_affine_t H = p->H;

	if (H.is_pure_trans) {
		const int kx = (int)lrintf(H.tx);
		const int ky = (int)lrintf(H.ty);
		if (fabsf(H.tx - (float)kx) < 0.12f && fabsf(H.ty - (float)ky) < 0.12f) {
			/* Exact integer-quad Bayer-phase copy + WB scaling (0 interpolation blur, SIMD float interior!) */
			const int qx_lo = (kx < 0) ? m3_hdr_clamp_i(-kx, 0, w2) : 0;
			const int qx_hi = (kx > 0) ? m3_hdr_clamp_i(w2 - kx, 0, w2) : w2;
			const float s0 = (isfinite(sc0) && sc0 > 0.0f) ? fminf(sc0, 16777216.0f) : 0.0f;
			const float s1 = (isfinite(sc1) && sc1 > 0.0f) ? fminf(sc1, 16777216.0f) : 0.0f;
			const float s2 = (isfinite(sc2) && sc2 > 0.0f) ? fminf(sc2, 16777216.0f) : 0.0f;
			const float s3 = (isfinite(sc3) && sc3 > 0.0f) ? fminf(sc3, 16777216.0f) : 0.0f;
			for (int qy = qy0; qy < qy1; qy++) {
				const int sy = m3_hdr_clamp_i(qy + ky, 0, h2 - 1);
				const uint16_t *sr0 = src + (size_t)(sy * 2) * (size_t)w;
				const uint16_t *sr1 = sr0 + (size_t)w;
				uint16_t *dr0 = dst + (size_t)(qy * 2) * (size_t)w;
				uint16_t *dr1 = dr0 + (size_t)w;
				for (int qx = 0; qx < qx_lo; qx++) {
					const size_t dx0 = (size_t)(qx * 2);
					dr0[dx0]      = m3_hdr_u16_wb_sat((float)sr0[0], bl, s0);
					dr0[dx0 + 1u] = m3_hdr_u16_wb_sat((float)sr0[1], bl, s1);
					dr1[dx0]      = m3_hdr_u16_wb_sat((float)sr1[0], bl, s2);
					dr1[dx0 + 1u] = m3_hdr_u16_wb_sat((float)sr1[1], bl, s3);
				}
				const uint16_t *sp0 = sr0 + (size_t)((qx_lo + kx) * 2);
				const uint16_t *sp1 = sr1 + (size_t)((qx_lo + kx) * 2);
				uint16_t *dp0 = dr0 + (size_t)(qx_lo * 2);
				uint16_t *dp1 = dr1 + (size_t)(qx_lo * 2);
				const int n_in = qx_hi - qx_lo;
				for (int i = 0; i < n_in; i++) {
					const size_t o = (size_t)i * 2u;
					const float v0 = fminf(fmaxf(((float)sp0[o]      - bl) * s0, 0.0f), 65535.0f);
					const float v1 = fminf(fmaxf(((float)sp0[o + 1u] - bl) * s1, 0.0f), 65535.0f);
					const float v2 = fminf(fmaxf(((float)sp1[o]      - bl) * s2, 0.0f), 65535.0f);
					const float v3 = fminf(fmaxf(((float)sp1[o + 1u] - bl) * s3, 0.0f), 65535.0f);
					dp0[o]      = (uint16_t)(v0 + 0.5f);
					dp0[o + 1u] = (uint16_t)(v1 + 0.5f);
					dp1[o]      = (uint16_t)(v2 + 0.5f);
					dp1[o + 1u] = (uint16_t)(v3 + 0.5f);
				}
				const size_t sx_last = (size_t)((w2 - 1) * 2);
				for (int qx = qx_hi; qx < w2; qx++) {
					const size_t dx0 = (size_t)(qx * 2);
					dr0[dx0]      = m3_hdr_u16_wb_sat((float)sr0[sx_last],      bl, s0);
					dr0[dx0 + 1u] = m3_hdr_u16_wb_sat((float)sr0[sx_last + 1u], bl, s1);
					dr1[dx0]      = m3_hdr_u16_wb_sat((float)sr1[sx_last],      bl, s2);
					dr1[dx0 + 1u] = m3_hdr_u16_wb_sat((float)sr1[sx_last + 1u], bl, s3);
				}
			}
			return;
		}
		/* Pure fractional translation (constant bilinear weights across whole frame -> zero floorf, unclamped interior!) */
		const int ix0 = (int)floorf(H.tx);
		const int iy0 = (int)floorf(H.ty);
		const int ax = m3_hdr_clamp_i((int)lrintf((H.tx - (float)ix0) * 256.0f), 0, 256);
		const int ay = m3_hdr_clamp_i((int)lrintf((H.ty - (float)iy0) * 256.0f), 0, 256);
		const int32_t iw00 = ((256 - ax) * (256 - ay) + 128) >> 8;
		const int32_t iw01 = (ax * (256 - ay) + 128) >> 8;
		const int32_t iw10 = ((256 - ax) * ay + 128) >> 8;
		const int32_t iw11 = 256 - iw00 - iw01 - iw10;
		const int qx_lo = m3_hdr_clamp_i(-ix0, 0, w2);
		const int qx_hi = m3_hdr_clamp_i(w2 - 1 - ix0, qx_lo, w2);
		const int32_t bl256 = (int32_t)m3_hdr_safe_i64((double)bl * 256.0, -16777216LL, 16777216LL);
		const int64_t f0 = m3_hdr_safe_i64((double)sc0 * 256.0, 0LL, (1LL << 32));
		const int64_t f1 = m3_hdr_safe_i64((double)sc1 * 256.0, 0LL, (1LL << 32));
		const int64_t f2 = m3_hdr_safe_i64((double)sc2 * 256.0, 0LL, (1LL << 32));
		const int64_t f3 = m3_hdr_safe_i64((double)sc3 * 256.0, 0LL, (1LL << 32));
		for (int qy = qy0; qy < qy1; qy++) {
			const int sy0 = m3_hdr_clamp_i(qy + iy0,     0, h2 - 1) * 2;
			const int sy1 = m3_hdr_clamp_i(qy + iy0 + 1, 0, h2 - 1) * 2;
			const uint16_t *r00 = src + (size_t)sy0 * (size_t)w;
			const uint16_t *r01 = r00 + (size_t)w;
			const uint16_t *r10 = src + (size_t)sy1 * (size_t)w;
			const uint16_t *r11 = r10 + (size_t)w;
			uint16_t *dr0 = dst + (size_t)(qy * 2) * (size_t)w;
			uint16_t *dr1 = dr0 + (size_t)w;
			for (int qx = 0; qx < qx_lo; qx++) {
				const int sx0 = m3_hdr_clamp_i(qx + ix0,     0, w2 - 1) * 2;
				const int sx1 = m3_hdr_clamp_i(qx + ix0 + 1, 0, w2 - 1) * 2;
				const size_t dx0 = (size_t)(qx * 2);
				const int32_t q0 = (int32_t)r00[sx0] * iw00 + (int32_t)r00[sx1] * iw01 + (int32_t)r10[sx0] * iw10 + (int32_t)r10[sx1] * iw11 - bl256;
				const int32_t q1 = (int32_t)r00[sx0 + 1] * iw00 + (int32_t)r00[sx1 + 1] * iw01 + (int32_t)r10[sx0 + 1] * iw10 + (int32_t)r10[sx1 + 1] * iw11 - bl256;
				const int32_t q2 = (int32_t)r01[sx0] * iw00 + (int32_t)r01[sx1] * iw01 + (int32_t)r11[sx0] * iw10 + (int32_t)r11[sx1] * iw11 - bl256;
				const int32_t q3 = (int32_t)r01[sx0 + 1] * iw00 + (int32_t)r01[sx1 + 1] * iw01 + (int32_t)r11[sx0 + 1] * iw10 + (int32_t)r11[sx1 + 1] * iw11 - bl256;
				const int64_t v0 = (q0 > 0) ? (((int64_t)q0 * f0 + 32768LL) >> 16) : 0LL;
				const int64_t v1 = (q1 > 0) ? (((int64_t)q1 * f1 + 32768LL) >> 16) : 0LL;
				const int64_t v2 = (q2 > 0) ? (((int64_t)q2 * f2 + 32768LL) >> 16) : 0LL;
				const int64_t v3 = (q3 > 0) ? (((int64_t)q3 * f3 + 32768LL) >> 16) : 0LL;
				dr0[dx0]      = (v0 >= 65535LL) ? 65535u : (uint16_t)v0;
				dr0[dx0 + 1u] = (v1 >= 65535LL) ? 65535u : (uint16_t)v1;
				dr1[dx0]      = (v2 >= 65535LL) ? 65535u : (uint16_t)v2;
				dr1[dx0 + 1u] = (v3 >= 65535LL) ? 65535u : (uint16_t)v3;
			}
			const int n_in = qx_hi - qx_lo;
			const uint16_t *p00 = r00 + (size_t)((qx_lo + ix0) * 2);
			const uint16_t *p01 = r01 + (size_t)((qx_lo + ix0) * 2);
			const uint16_t *p10 = r10 + (size_t)((qx_lo + ix0) * 2);
			const uint16_t *p11 = r11 + (size_t)((qx_lo + ix0) * 2);
			uint16_t *dp0 = dr0 + (size_t)(qx_lo * 2);
			uint16_t *dp1 = dr1 + (size_t)(qx_lo * 2);
			const float bl256_f = (float)bl256;
			const float sf0 = (float)f0 * (1.0f / 65536.0f);
			const float sf1 = (float)f1 * (1.0f / 65536.0f);
			const float sf2 = (float)f2 * (1.0f / 65536.0f);
			const float sf3 = (float)f3 * (1.0f / 65536.0f);
			for (int i = 0; i < n_in; i++) {
				const size_t o = (size_t)i * 2u;
				const float q0 = (float)((int32_t)p00[o] * iw00 + (int32_t)p00[o + 2u] * iw01 + (int32_t)p10[o] * iw10 + (int32_t)p10[o + 2u] * iw11) - bl256_f;
				const float q1 = (float)((int32_t)p00[o + 1u] * iw00 + (int32_t)p00[o + 3u] * iw01 + (int32_t)p10[o + 1u] * iw10 + (int32_t)p10[o + 3u] * iw11) - bl256_f;
				const float q2 = (float)((int32_t)p01[o] * iw00 + (int32_t)p01[o + 2u] * iw01 + (int32_t)p11[o] * iw10 + (int32_t)p11[o + 2u] * iw11) - bl256_f;
				const float q3 = (float)((int32_t)p01[o + 1u] * iw00 + (int32_t)p01[o + 3u] * iw01 + (int32_t)p11[o + 1u] * iw10 + (int32_t)p11[o + 3u] * iw11) - bl256_f;
				const float v0 = fminf(fmaxf(q0 * sf0, 0.0f), 65535.0f);
				const float v1 = fminf(fmaxf(q1 * sf1, 0.0f), 65535.0f);
				const float v2 = fminf(fmaxf(q2 * sf2, 0.0f), 65535.0f);
				const float v3 = fminf(fmaxf(q3 * sf3, 0.0f), 65535.0f);
				dp0[o]      = (uint16_t)(v0 + 0.5f);
				dp0[o + 1u] = (uint16_t)(v1 + 0.5f);
				dp1[o]      = (uint16_t)(v2 + 0.5f);
				dp1[o + 1u] = (uint16_t)(v3 + 0.5f);
			}
			for (int qx = qx_hi; qx < w2; qx++) {
				const int sx0 = m3_hdr_clamp_i(qx + ix0,     0, w2 - 1) * 2;
				const int sx1 = m3_hdr_clamp_i(qx + ix0 + 1, 0, w2 - 1) * 2;
				const size_t dx0 = (size_t)(qx * 2);
				const int32_t q0 = (int32_t)r00[sx0] * iw00 + (int32_t)r00[sx1] * iw01 + (int32_t)r10[sx0] * iw10 + (int32_t)r10[sx1] * iw11 - bl256;
				const int32_t q1 = (int32_t)r00[sx0 + 1] * iw00 + (int32_t)r00[sx1 + 1] * iw01 + (int32_t)r10[sx0 + 1] * iw10 + (int32_t)r10[sx1 + 1] * iw11 - bl256;
				const int32_t q2 = (int32_t)r01[sx0] * iw00 + (int32_t)r01[sx1] * iw01 + (int32_t)r11[sx0] * iw10 + (int32_t)r11[sx1] * iw11 - bl256;
				const int32_t q3 = (int32_t)r01[sx0 + 1] * iw00 + (int32_t)r01[sx1 + 1] * iw01 + (int32_t)r11[sx0 + 1] * iw10 + (int32_t)r11[sx1 + 1] * iw11 - bl256;
				const int64_t v0 = (q0 > 0) ? (((int64_t)q0 * f0 + 32768LL) >> 16) : 0LL;
				const int64_t v1 = (q1 > 0) ? (((int64_t)q1 * f1 + 32768LL) >> 16) : 0LL;
				const int64_t v2 = (q2 > 0) ? (((int64_t)q2 * f2 + 32768LL) >> 16) : 0LL;
				const int64_t v3 = (q3 > 0) ? (((int64_t)q3 * f3 + 32768LL) >> 16) : 0LL;
				dr0[dx0]      = (v0 >= 65535LL) ? 65535u : (uint16_t)v0;
				dr0[dx0 + 1u] = (v1 >= 65535LL) ? 65535u : (uint16_t)v1;
				dr1[dx0]      = (v2 >= 65535LL) ? 65535u : (uint16_t)v2;
				dr1[dx0 + 1u] = (v3 >= 65535LL) ? 65535u : (uint16_t)v3;
			}
		}
		return;
	}

	/* Per-Bayer-subchannel Q16-DDA bilinear warp + WB scaling (6-DOF affine wrist-roll, zero floorf!) */
	const int32_t bl256 = (int32_t)m3_hdr_safe_i64((double)bl * 256.0, -16777216LL, 16777216LL);
	const int64_t f0 = m3_hdr_safe_i64((double)sc0 * 256.0, 0LL, (1LL << 32));
	const int64_t f1 = m3_hdr_safe_i64((double)sc1 * 256.0, 0LL, (1LL << 32));
	const int64_t f2 = m3_hdr_safe_i64((double)sc2 * 256.0, 0LL, (1LL << 32));
	const int64_t f3 = m3_hdr_safe_i64((double)sc3 * 256.0, 0LL, (1LL << 32));
	const int64_t da_q16 = m3_hdr_safe_i64((double)H.a * 65536.0, -(1LL << 28), (1LL << 28));
	const int64_t dc_q16 = m3_hdr_safe_i64((double)H.c * 65536.0, -(1LL << 28), (1LL << 28));
	const int64_t bias_q16 = (16384LL << 16);
	for (int qy = qy0; qy < qy1; qy++) {
		uint16_t *dr0 = dst + (size_t)(qy * 2) * (size_t)w;
		uint16_t *dr1 = dr0 + (size_t)w;
		int64_t fx_q16 = m3_hdr_safe_i64(((double)H.b * (double)qy + (double)H.tx) * 65536.0, -(1LL << 29), (1LL << 29)) + bias_q16;
		int64_t fy_q16 = m3_hdr_safe_i64(((double)H.d * (double)qy + (double)H.ty) * 65536.0, -(1LL << 29), (1LL << 29)) + bias_q16;
		for (int qx = 0; qx < w2; qx++) {
			const uint64_t ux = (fx_q16 > 0LL) ? (uint64_t)fx_q16 : 0ULL;
			const uint64_t uy = (fy_q16 > 0LL) ? (uint64_t)fy_q16 : 0ULL;
			const int ix0 = (int)(ux >> 16) - 16384;
			const int iy0 = (int)(uy >> 16) - 16384;
			const int32_t ax = (int32_t)((ux >> 8) & 255ULL);
			const int32_t ay = (int32_t)((uy >> 8) & 255ULL);
			const int32_t iw00 = ((256 - ax) * (256 - ay) + 128) >> 8;
			const int32_t iw01 = (ax * (256 - ay) + 128) >> 8;
			const int32_t iw10 = ((256 - ax) * ay + 128) >> 8;
			const int32_t iw11 = 256 - iw00 - iw01 - iw10;
			const int sx0 = m3_hdr_clamp_i(ix0,     0, w2 - 1) * 2;
			const int sx1 = m3_hdr_clamp_i(ix0 + 1, 0, w2 - 1) * 2;
			const int sy0 = m3_hdr_clamp_i(iy0,     0, h2 - 1) * 2;
			const int sy1 = m3_hdr_clamp_i(iy0 + 1, 0, h2 - 1) * 2;
			const uint16_t *r00 = src + (size_t)sy0 * (size_t)w;
			const uint16_t *r01 = r00 + (size_t)w;
			const uint16_t *r10 = src + (size_t)sy1 * (size_t)w;
			const uint16_t *r11 = r10 + (size_t)w;
			const size_t dx0 = (size_t)(qx * 2);

			const int32_t q0 = (int32_t)r00[sx0] * iw00 + (int32_t)r00[sx1] * iw01 + (int32_t)r10[sx0] * iw10 + (int32_t)r10[sx1] * iw11 - bl256;
			const int32_t q1 = (int32_t)r00[sx0 + 1] * iw00 + (int32_t)r00[sx1 + 1] * iw01 + (int32_t)r10[sx0 + 1] * iw10 + (int32_t)r10[sx1 + 1] * iw11 - bl256;
			const int32_t q2 = (int32_t)r01[sx0] * iw00 + (int32_t)r01[sx1] * iw01 + (int32_t)r11[sx0] * iw10 + (int32_t)r11[sx1] * iw11 - bl256;
			const int32_t q3 = (int32_t)r01[sx0 + 1] * iw00 + (int32_t)r01[sx1 + 1] * iw01 + (int32_t)r11[sx0 + 1] * iw10 + (int32_t)r11[sx1 + 1] * iw11 - bl256;
			const int64_t v0 = (q0 > 0) ? (((int64_t)q0 * f0 + 32768LL) >> 16) : 0LL;
			const int64_t v1 = (q1 > 0) ? (((int64_t)q1 * f1 + 32768LL) >> 16) : 0LL;
			const int64_t v2 = (q2 > 0) ? (((int64_t)q2 * f2 + 32768LL) >> 16) : 0LL;
			const int64_t v3 = (q3 > 0) ? (((int64_t)q3 * f3 + 32768LL) >> 16) : 0LL;
			dr0[dx0]      = (v0 >= 65535LL) ? 65535u : (uint16_t)v0;
			dr0[dx0 + 1u] = (v1 >= 65535LL) ? 65535u : (uint16_t)v1;
			dr1[dx0]      = (v2 >= 65535LL) ? 65535u : (uint16_t)v2;
			dr1[dx0 + 1u] = (v3 >= 65535LL) ? 65535u : (uint16_t)v3;
			fx_q16 += da_q16;
			fy_q16 += dc_q16;
		}
	}
}

typedef struct {
	const uint16_t *normal_max_g;
	const uint16_t *under_max_g;
	uint8_t        *weight;
	uint8_t        *ghost_half;
	int             w2, h2;
	float           inv_hdr;
	m3_hdr_affine_t H;
	uint64_t        ghost_cnt[M3_PAR_MAX_WORKERS];
} m3_hdr_deghost_ctx_t;

static void
m3_hdr_deghost_pre_blur_rows(int qy0, int qy1, int tid, void *vctx)
{
	m3_hdr_deghost_ctx_t *p = (m3_hdr_deghost_ctx_t *)vctx;
	const uint16_t *nmg = p->normal_max_g;
	const uint16_t *umg = p->under_max_g;
	uint8_t *weight = p->weight;
	uint8_t *gh = p->ghost_half;
	const int w2 = p->w2, h2 = p->h2;
	const float inv_hdr = p->inv_hdr;
	const m3_hdr_affine_t H = p->H;
	uint64_t gcnt = 0ULL;

	const int oob_qx_lo = (!H.is_identity && H.is_pure_trans) ? m3_hdr_clamp_i((int)ceilf(-H.tx), 0, w2) : 0;
	const int oob_qx_hi = (!H.is_identity && H.is_pure_trans) ? m3_hdr_clamp_i((int)floorf((float)(w2 - 1) - H.tx) + 1, oob_qx_lo, w2) : w2;
	const int oob_qy_lo = (!H.is_identity && H.is_pure_trans) ? m3_hdr_clamp_i((int)ceilf(-H.ty), 0, h2) : 0;
	const int oob_qy_hi = (!H.is_identity && H.is_pure_trans) ? m3_hdr_clamp_i((int)floorf((float)(h2 - 1) - H.ty) + 1, oob_qy_lo, h2) : h2;

	for (int qy = qy0; qy < qy1; qy++) {
		const size_t row = (size_t)qy * (size_t)w2;
		uint8_t *wrow = weight + row;
		uint8_t *grow = gh + row;
		if (!H.is_identity && H.is_pure_trans) {
			if (qy < oob_qy_lo || qy >= oob_qy_hi) {
				memset(grow, 0, (size_t)w2);
				memset(wrow, 255, (size_t)w2);
				continue;
			}
			if (oob_qx_lo > 0) {
				memset(grow, 0, (size_t)oob_qx_lo);
				memset(wrow, 255, (size_t)oob_qx_lo);
			}
			if (oob_qx_hi < w2) {
				memset(grow + oob_qx_hi, 0, (size_t)(w2 - oob_qx_hi));
				memset(wrow + oob_qx_hi, 255, (size_t)(w2 - oob_qx_hi));
			}
		}
		const int x_beg = (!H.is_identity && H.is_pure_trans) ? oob_qx_lo : 0;
		const int x_end = (!H.is_identity && H.is_pure_trans) ? oob_qx_hi : w2;
		const bool check_aff_oob = (!H.is_identity && !H.is_pure_trans);
		for (int qx = x_beg; qx < x_end; ) {
			if (!check_aff_oob && qx + 8 <= x_end) {
				uint64_t w8, g8;
				memcpy(&w8, wrow + qx, 8u);
				memcpy(&g8, grow + qx, 8u);
				if (w8 == UINT64_MAX && g8 == UINT64_MAX) {
					qx += 8;
					continue;
				}
			}
			if (check_aff_oob) {
				const float sx = H.a * (float)qx + H.b * (float)qy + H.tx;
				const float sy = H.c * (float)qx + H.d * (float)qy + H.ty;
				if (sx < 0.0f || sx > (float)(w2 - 1) || sy < 0.0f || sy > (float)(h2 - 1)) {
					grow[qx] = 0u;
					wrow[qx] = 255u;
					qx++;
					continue;
				}
			}
			const uint8_t wv = wrow[qx];
			const uint8_t gv = grow[qx];
			if (wv == 255u && gv != 0u) { qx++; continue; }
			if (gv == 0u) {
				wrow[qx] = 255u;
				gcnt++;
				qx++;
				continue;
			}
			const size_t pos = row + (size_t)qx;
			const uint16_t nl = nmg[pos];
			const float n_exp = (float)nl * inv_hdr;
			const float u_exp = (float)umg[pos];
			/* Bidirectional thin-stroke & moving-object ghost guard:
			 *  (1) Clipped normal whose short frame fell far below lower bound (moving bright object left);
			 *  (2) Unclipped normal whose short frame strongly disagrees in either direction. */
			if ((nl >= 64000u && u_exp < n_exp * 0.72f) ||
			    (nl < 61000u && (u_exp > n_exp * 1.45f + 1200.0f || u_exp < n_exp * 0.55f - 1200.0f))) {
				grow[qx] = 0u;
				wrow[qx] = 255u;
				gcnt++;
			}
			qx++;
		}
	}
	if (tid >= 0 && tid < M3_PAR_MAX_WORKERS) {
		p->ghost_cnt[tid] = gcnt;
	}
}

/* Post-mean_blur_5 joint-brightness edge-preserving weight guard:
 * Prevents 10x10-px mean_blur_5 from bleeding under_wb onto unclipped dark text gaps / backgrounds
 * while preserving smooth highlight feathering on sky/lamp ramps (70%..90% -> 100%) and honoring ghost_half. */
static void
m3_hdr_refine_weight_post_blur_rows(int qy0, int qy1, int tid, void *vctx)
{
	m3_hdr_deghost_ctx_t *p = (m3_hdr_deghost_ctx_t *)vctx;
	const uint16_t *nmg = p->normal_max_g;
	const uint16_t *umg = p->under_max_g;
	uint8_t *wblur = p->weight;
	const uint8_t *gh = p->ghost_half;
	const int w2 = p->w2;
	const float inv_hdr = p->inv_hdr;
	uint64_t gcnt = 0ULL;

	for (int qy = qy0; qy < qy1; qy++) {
		const size_t row = (size_t)qy * (size_t)w2;
		uint8_t *wrow = wblur + row;
		for (int qx = 0; qx < w2; ) {
			if (qx + 8 <= w2) {
				uint64_t w8;
				memcpy(&w8, wrow + qx, 8u);
				if (w8 == UINT64_MAX) {
					qx += 8;
					continue;
				}
			}
			const size_t pos = row + (size_t)qx;
			uint8_t wv = wrow[qx];
			if (wv == 255u) { qx++; continue; }
			if (gh[pos] == 0u) {
				wrow[qx] = 255u;
				qx++;
				continue;
			}
			const uint16_t nl = nmg[pos];
			if (nl <= 45875u) {
				/* <= 70% of WB full scale: zero clipping -> never bleed under_wb into dark gaps/text edges */
				wrow[qx] = 255u;
				qx++;
				continue;
			}
			if (nl < 58982u) {
				/* Smooth ramp across 70%..90% WB full scale (preserves sky/lamp highlight feathering) */
				const uint8_t min_w = (uint8_t)((255u * (uint32_t)(58982u - nl) + 6553u) / 13107u);
				if (wv < min_w) wv = min_w;
			}
			const float n_exp = (float)nl * inv_hdr;
			const float u_exp = (float)umg[pos];
			if ((nl >= 64000u && u_exp < n_exp * 0.72f) ||
			    (nl < 61000u && (u_exp > n_exp * 1.45f + 1200.0f || u_exp < n_exp * 0.55f - 1200.0f))) {
				wrow[qx] = 255u;
				gcnt++;
				qx++;
				continue;
			}
			wrow[qx] = wv;
			qx++;
		}
	}
	if (tid >= 0 && tid < M3_PAR_MAX_WORKERS) {
		p->ghost_cnt[tid] = gcnt;
	}
}

int
cam3ad_m3_exec_stock_ocl_hdr_raw(
    uint16_t *const *normal_frames, uint32_t num_normal,
    uint16_t *const *short_frames, uint32_t num_short,
    uint32_t width, uint32_t height,
    int32_t camera_id, int32_t iso_normal, int32_t iso_short,
    float black_level, float white_level, int32_t cfa,
    const float wb4[4], float hdr_gain, float adrc_gain, bool is_night_hdr,
    uint16_t *out_raw, cam3ad_m3_raw_quality_t *out_qual)
{
	(void)iso_short;
	if (normal_frames == NULL || short_frames == NULL || out_raw == NULL ||
	    num_normal < 1u || num_normal > CAM3AD_M3_MAX_NORMAL_FRAMES ||
	    num_short < 1u || num_short > CAM3AD_M3_MAX_SHORT_FRAMES ||
	    width < 64u || height < 64u || (width & 7u) != 0u || (height & 7u) != 0u ||
	    white_level <= black_level) {
		return -1;
	}
	for (uint32_t i = 0u; i < num_normal; i++) if (normal_frames[i] == NULL) return -2;
	for (uint32_t i = 0u; i < num_short; i++)  if (short_frames[i] == NULL)  return -2;
	if (out_qual != NULL) memset(out_qual, 0, sizeof(*out_qual));

	const float eff_hdr_gain = m3_clamp_f((isfinite(hdr_gain) && hdr_gain > 1.25f) ? hdr_gain : 4.0f, 1.25f, 32.0f);
	/* Honor QTI AEC ADRC gain (matching Stock libmfnr_network.so::tone_map_raw hdr_gain * adrc_gain)
	 * coordinated with Step 7 cam3ad_m3_compute_m4_handoff() post-HDR M4 drc compression so total
	 * Stage 3 * M4 midtone exposure matches Stock Android seamlessly without -1.3 EV underexposure. */
	const float eff_adrc = m3_clamp_f(isfinite(adrc_gain) ? adrc_gain : 1.0f, 1.0f, 3.0f);
	const float m4_drc_post = m3_clamp_f(1.0f + (eff_adrc - 1.0f) / fmaxf(eff_hdr_gain, 2.0f), 1.0f, 1.35f);
	const float target_tot_drc = (eff_adrc <= 1.80f)
	    ? eff_adrc
	    : fminf(2.70f, 1.80f + 0.70f * (eff_adrc - 1.80f));
	float raw_adrc = fmaxf(1.0f, target_tot_drc / m4_drc_post);
	if (is_night_hdr && raw_adrc < 1.25f) {
		/* Stock mfnr_network_denoise_config_night.xml (camera_id=0 brighten_factor=1.25f):
		 * prevent night street shadow crush if AEC settles near adrc_gain=1.0. */
		raw_adrc = 1.25f;
	}
	float mean_sig_gain = raw_adrc;
	const int w = (int)width;
	const int h = (int)height;
	const int w2 = w >> 1;
	const int h2 = h >> 1;
	const int w4 = w >> 2;
	const int h4 = h >> 2;
	const size_t npix = (size_t)w * (size_t)h;
	const size_t npix2 = (size_t)w2 * (size_t)h2;
	const size_t npix4 = (size_t)w4 * (size_t)h4;

	cam3ad_stock_opencl_stats_t st_before;
	cam3ad_stock_opencl_get_stats(&st_before);

	/* Step 1: Temporally denoise normal burst via Stock MFNR if num_normal >= 2.
	 * Hold one outer job scope across noise estimation, Step 1 MFNR, Stage 3 HDR & final stats so workers & SVM slabs stay hot.
	 * Allocate normal_fused (24 MiB at 12MP) from the SVM slab cache so it recycles directly into pyr0_u16 / ratio_u16. */
	cam3ad_ocl_job_scope_begin();
	float anchor_std = (out_qual != NULL && num_normal < 2u)
	    ? m3_estimate_bayer_noise_std(normal_frames[0], width, height) : 0.0f;
	const uint16_t clip_thr = (uint16_t)(white_level - 8.0f);

	m3_ocl_runner_t r;
	if (m3_ocl_init(&r) != 0) {
		cam3ad_ocl_job_scope_end();
		return -5;
	}
	uint16_t *normal_fused = (uint16_t *)m3_svm_alloc(&r, npix * sizeof(uint16_t));
	if (normal_fused == NULL) {
		m3_ocl_destroy(&r);
		cam3ad_ocl_job_scope_end();
		return -3;
	}
	cam3ad_m3_raw_quality_t mfnr_q;
	memset(&mfnr_q, 0, sizeof(mfnr_q));
	if (num_normal >= 2u) {
		int mrc = cam3ad_m3_exec_stock_ocl_mfnr_raw(normal_frames, num_normal, width, height,
		    camera_id, is_night_hdr ? NX_MFNR_MODE_NIGHT : NX_MFNR_MODE_NORMAL,
		    iso_normal, black_level, white_level, cfa, normal_fused, out_qual ? &mfnr_q : NULL);
		if (mrc != 0) {
			m3_svm_free(&r, normal_fused);
			m3_ocl_destroy(&r);
			cam3ad_ocl_job_scope_end();
			return -4;
		}
		if (out_qual != NULL) anchor_std = mfnr_q.anchor_noise_std;
	} else {
		memcpy(normal_fused, normal_frames[0], npix * sizeof(uint16_t));
	}

	/* Normalize white balance gains so min(wb) == 1.0f (Stock raw_to_wb / hdr_merge contract) */
	float wb_local[4] = { 1.0f, 1.0f, 1.0f, 1.0f };
	if (wb4 != NULL) {
		float wmin = 1e9f;
		for (int c = 0; c < 4; c++) {
			float v = (isfinite(wb4[c]) && wb4[c] > 0.1f) ? m3_clamp_f(wb4[c], 0.1f, 32.0f) : 1.0f;
			wb_local[c] = v;
			if (v < wmin) wmin = v;
		}
		if (wmin > 0.0f) {
			for (int c = 0; c < 4; c++) wb_local[c] /= wmin;
		}
	}

	float    *wb_svm = (float *)m3_svm_alloc(&r, 4u * sizeof(float));
	float    *wb_unity = (float *)m3_svm_alloc(&r, 4u * sizeof(float));
	uint16_t *under_wb = (uint16_t *)m3_svm_alloc(&r, npix * sizeof(uint16_t));
	uint16_t *normal_max_g = (uint16_t *)m3_svm_alloc(&r, npix2 * sizeof(uint16_t));
	uint16_t *under_max_g = (uint16_t *)m3_svm_alloc(&r, npix2 * sizeof(uint16_t));
	uint8_t  *weight0 = (uint8_t *)m3_svm_alloc(&r, npix2 * sizeof(uint8_t));
	uint8_t  *weight0_tmp = (uint8_t *)m3_svm_alloc(&r, npix2 * sizeof(uint8_t));
	uint8_t  *weight0_blur = (uint8_t *)m3_svm_alloc(&r, npix2 * sizeof(uint8_t));
	uint8_t  *ghost_half = (uint8_t *)m3_svm_alloc(&r, npix2 * sizeof(uint8_t));

	if (!wb_svm || !wb_unity || !under_wb || !normal_max_g || !under_max_g ||
	    !weight0 || !weight0_tmp || !weight0_blur || !ghost_half) {
		m3_svm_free(&r, ghost_half);
		m3_svm_free(&r, weight0_blur);
		m3_svm_free(&r, weight0_tmp);
		m3_svm_free(&r, weight0);
		m3_svm_free(&r, under_max_g);
		m3_svm_free(&r, normal_max_g);
		m3_svm_free(&r, under_wb);
		m3_svm_free(&r, wb_unity);
		m3_svm_free(&r, wb_svm);
		m3_svm_free(&r, normal_fused);
		m3_ocl_destroy(&r);
		cam3ad_ocl_job_scope_end();
		return -6;
	}
	memcpy(wb_svm, wb_local, 4u * sizeof(float));
	wb_unity[0] = 1.0f; wb_unity[1] = 1.0f; wb_unity[2] = 1.0f; wb_unity[3] = 1.0f;

	int rc = 0;
	const float w_b = white_level - black_level;

	/* Step 1.5 (Wave 12): Stock-style fix_hdr_gain exposure verification + lagged short-frame guard +
	 * exposure-normalized multi-scale alignment of short_frames[0..1] to normal_fused. */
	const uint16_t *primary_short = short_frames[0];
	const uint16_t *alt_short     = (num_short >= 2u) ? short_frames[1] : NULL;
	float use_hdr_gain = eff_hdr_gain;
	bool have_valid_short = true;
	{
		float r_meas[CAM3AD_M3_MAX_SHORT_FRAMES] = { 0.0f };
		bool  r_ok[CAM3AD_M3_MAX_SHORT_FRAMES]   = { false };
		for (uint32_t si = 0u; si < num_short && si < CAM3AD_M3_MAX_SHORT_FRAMES; si++) {
			r_ok[si] = m3_hdr_measure_short_ratio(normal_fused, short_frames[si],
			                                      w, h, black_level, white_level, &r_meas[si]);
		}
		if (num_short >= 2u && r_ok[0] && r_ok[1]) {
			/* Guard OV50E40 1-frame shadow lag where short_frames[0] still carries normal/transition exposure
			 * while short_frames[1] carries the genuine -2EV short exposure. */
			const float lag_thr = fmaxf(1.35f, 0.72f * eff_hdr_gain);
			if (r_meas[0] < lag_thr && r_meas[1] >= lag_thr) {
				primary_short = short_frames[1];
				alt_short = NULL;
				use_hdr_gain = m3_clamp_f(r_meas[1], 1.35f, fmaxf(eff_hdr_gain * 1.35f, 16.0f));
			} else if (r_meas[0] < 1.35f && r_meas[1] < 1.35f) {
				/* Total exposure bracket lag: no short frame is actually underexposed -> skip highlight blend */
				have_valid_short = false;
				alt_short = NULL;
			} else {
				const float r_pri = r_meas[0];
				if (r_pri >= 1.35f) {
					if (fabsf(r_pri - eff_hdr_gain) >= 0.02f * eff_hdr_gain) {
						use_hdr_gain = m3_clamp_f(r_pri, 1.35f, fmaxf(eff_hdr_gain * 1.35f, 16.0f));
					}
					if (fabsf(r_meas[1] - r_pri) > 0.25f * r_pri) {
						alt_short = NULL;
					}
				} else if (r_meas[1] >= 1.35f) {
					primary_short = short_frames[1];
					alt_short = NULL;
					use_hdr_gain = m3_clamp_f(r_meas[1], 1.35f, fmaxf(eff_hdr_gain * 1.35f, 16.0f));
				}
			}
		} else if (r_ok[0]) {
			if (r_meas[0] < 1.35f) {
				have_valid_short = false;
				alt_short = NULL;
			} else if (fabsf(r_meas[0] - eff_hdr_gain) >= 0.02f * eff_hdr_gain) {
				use_hdr_gain = m3_clamp_f(r_meas[0], 1.35f, fmaxf(eff_hdr_gain * 1.35f, 16.0f));
			}
		}
	}

	m3_hdr_affine_t H_s0, H_s1;
	m3_hdr_affine_identity(&H_s0);
	m3_hdr_affine_identity(&H_s1);
	if (have_valid_short) {
		/* Zero-alloc scratch reuse: weight0 & weight0_tmp (each npix2 = 4*npix4 bytes) are unused until Step 4,
		 * while L0+L1+L2 occupy only 1.3125*npix4 bytes -> 0 mallocs, 0 SVM slab evictions, 0 page faults! */
		const int w8 = w4 >> 1, h8 = h4 >> 1;
		const int w16 = w8 >> 1, h16 = h8 >> 1;
		const size_t npix8 = (size_t)w8 * (size_t)h8;
		const size_t npix16 = (size_t)w16 * (size_t)h16;
		uint8_t *n_l0 = weight0;
		uint8_t *s_l0 = weight0_tmp;
		uint8_t *n_l1 = (w8 >= 8 && h8 >= 6 && npix4 + npix8 <= npix2) ? (weight0 + npix4) : NULL;
		uint8_t *s_l1 = (w8 >= 8 && h8 >= 6 && npix4 + npix8 <= npix2) ? (weight0_tmp + npix4) : NULL;
		uint8_t *n_l2 = (n_l1 && w16 >= 8 && h16 >= 6 && npix4 + npix8 + npix16 <= npix2) ? (n_l1 + npix8) : NULL;
		uint8_t *s_l2 = (s_l1 && w16 >= 8 && h16 >= 6 && npix4 + npix8 + npix16 <= npix2) ? (s_l1 + npix8) : NULL;

		m3_hdr_pyr_l0_ctx_t nctx = { normal_fused, n_l0, w, w4, black_level, 255.0f / w_b };
		cam3ad_ocl_parallel_for_tid(h4, 64, m3_hdr_pyr_l0_rows, &nctx);
		if (n_l1 != NULL) m3_hdr_pyr_down2(n_l0, w4, h4, n_l1, w8, h8);
		if (n_l2 != NULL) m3_hdr_pyr_down2(n_l1, w8, h8, n_l2, w16, h16);

		m3_hdr_align_short_to_normal(normal_fused, n_l0, n_l1, n_l2, primary_short, s_l0, s_l1, s_l2,
		                             w, h, black_level, white_level, use_hdr_gain, true, &H_s0);
		if (alt_short != NULL) {
			m3_hdr_align_short_to_normal(normal_fused, n_l0, n_l1, n_l2, alt_short, s_l0, s_l1, s_l2,
			                             w, h, black_level, white_level, use_hdr_gain, false, &H_s1);
		}
	}

	/* Step 2: [28/32] raw_to_wb (or fused Bayer-exact aligned warp + raw_to_wb) -> 16-bit WB-scaled under_wb */
	if (have_valid_short) {
		if (H_s0.is_identity) {
			rc = m3_dispatch_raw_to_wb(&r, primary_short, black_level, white_level, w, h,
			                           65535.0f / w_b, wb_svm, under_wb);
		} else {
			const float fac_wb = 65535.0f / w_b;
			m3_hdr_warp_wb_ctx_t wctx = {
				primary_short, under_wb, w, w2, h2, black_level,
				wb_local[0] * fac_wb, wb_local[1] * fac_wb, wb_local[2] * fac_wb, wb_local[3] * fac_wb,
				H_s0
			};
			cam3ad_ocl_parallel_for_tid(h2, 64, m3_hdr_warp_wb_rows, &wctx);
		}
	} else {
		memset(under_wb, 0, npix * sizeof(uint16_t));
	}

	/* Step 3: Dual-short DeghostHDR ([10/32] cal_mismatch_mask -> [19/32] ghost_fix ->
	 *         [24,25/32] mean_blur_5 -> [23/32] low_deghost_merge with aligned H_s1) when alt_short != NULL */
	uint64_t mismatch_ghost_px = 0ULL;
	if (rc == 0 && have_valid_short && alt_short != NULL) {
		uint8_t *mm = (uint8_t *)m3_svm_alloc(&r, npix4);
		uint8_t *gf = (uint8_t *)m3_svm_alloc(&r, npix4);
		uint8_t *gb_tmp = (uint8_t *)m3_svm_alloc(&r, npix4);
		uint8_t *gb_out = (uint8_t *)m3_svm_alloc(&r, npix4);
		float   *H_ldm = (float *)m3_svm_alloc(&r, 9u * sizeof(float));
		if (!mm || !gf || !gb_tmp || !gb_out || !H_ldm) {
			rc = -7;
		} else {
			int32_t err = CAM3AD_CL_SUCCESS;
			void *k_mm = r.create_kernel(r.program, "cal_mismatch_mask", &err);
			if (k_mm != NULL && err == CAM3AD_CL_SUCCESS) {
				r.set_arg_svm(k_mm, 0u, under_wb);
				r.set_arg_svm(k_mm, 1u, normal_fused);
				r.set_arg_svm(k_mm, 2u, wb_svm);
				r.set_arg(k_mm, 3u, sizeof(float), &black_level);
				r.set_arg(k_mm, 4u, sizeof(float), &white_level);
				r.set_arg(k_mm, 5u, sizeof(int), &w);
				r.set_arg(k_mm, 6u, sizeof(int), &h);
				r.set_arg(k_mm, 7u, sizeof(float), &use_hdr_gain);
				r.set_arg_svm(k_mm, 8u, mm);
				size_t g4[2] = { (size_t)w4, (size_t)h4 };
				err = r.enqueue(r.queue, k_mm, 2u, NULL, g4, NULL, 0u, NULL, NULL);
				r.finish(r.queue);
				r.release_kernel(k_mm);
			}
			if (err != CAM3AD_CL_SUCCESS) rc = -8;

			if (rc == 0) {
				void *k_gf = r.create_kernel(r.program, "ghost_fix", &err);
				if (k_gf != NULL && err == CAM3AD_CL_SUCCESS) {
					int sz = 3, thr = 4;
					r.set_arg_svm(k_gf, 0u, mm);
					r.set_arg(k_gf, 1u, sizeof(int), &w4);
					r.set_arg(k_gf, 2u, sizeof(int), &h4);
					r.set_arg(k_gf, 3u, sizeof(int), &sz);
					r.set_arg(k_gf, 4u, sizeof(int), &thr);
					r.set_arg_svm(k_gf, 5u, gf);
					size_t g4[2] = { (size_t)w4, (size_t)h4 };
					err = r.enqueue(r.queue, k_gf, 2u, NULL, g4, NULL, 0u, NULL, NULL);
					r.finish(r.queue);
					r.release_kernel(k_gf);
				}
				if (err != CAM3AD_CL_SUCCESS) rc = -9;
			}
			if (rc == 0) {
				for (size_t i = 0u; i < npix4; i++) {
					if (gf[i] == 0u) mismatch_ghost_px++;
					gf[i] = (gf[i] != 0u) ? 255u : 0u;
				}
				rc = m3_dispatch_mean_blur_5_u8(&r, gf, w4, h4, gb_tmp, gb_out);
			}
			if (rc == 0) {
				/* Convert half-res quad affine H_s1 into Stock low_deghost_merge down_sample=0.5 convention */
				H_ldm[0] = H_s1.a; H_ldm[1] = H_s1.b; H_ldm[2] = H_s1.tx * 0.5f;
				H_ldm[3] = H_s1.c; H_ldm[4] = H_s1.d; H_ldm[5] = H_s1.ty * 0.5f;
				H_ldm[6] = 0.0f;   H_ldm[7] = 0.0f;   H_ldm[8] = 1.0f;
				void *k_ldm = r.create_kernel(r.program, "low_deghost_merge", &err);
				if (k_ldm != NULL && err == CAM3AD_CL_SUCCESS) {
					r.set_arg_svm(k_ldm, 0u, under_wb);
					r.set_arg_svm(k_ldm, 1u, alt_short);
					r.set_arg_svm(k_ldm, 2u, normal_fused);
					r.set_arg_svm(k_ldm, 3u, gb_out);
					r.set_arg_svm(k_ldm, 4u, H_ldm);
					r.set_arg_svm(k_ldm, 5u, wb_svm);
					r.set_arg(k_ldm, 6u, sizeof(float), &use_hdr_gain);
					r.set_arg(k_ldm, 7u, sizeof(float), &black_level);
					r.set_arg(k_ldm, 8u, sizeof(float), &white_level);
					r.set_arg(k_ldm, 9u, sizeof(int), &w);
					r.set_arg(k_ldm, 10u, sizeof(int), &h);
					size_t g2[2] = { (size_t)w2, (size_t)h2 };
					err = r.enqueue(r.queue, k_ldm, 2u, NULL, g2, NULL, 0u, NULL, NULL);
					r.finish(r.queue);
					r.release_kernel(k_ldm);
				}
				if (err != CAM3AD_CL_SUCCESS) rc = -10;
			}
		}
		m3_svm_free(&r, H_ldm);
		m3_svm_free(&r, gb_out);
		m3_svm_free(&r, gb_tmp);
		m3_svm_free(&r, gf);
		m3_svm_free(&r, mm);
	}

	/* Step 4: [09/32] cal_max_gray -> [08/32] cal_init_surround_merge_weight ->
	 *         [07/32] cal_ghost_mask -> pre-blur ghost merge -> [24,25/32] mean_blur_5 ->
	 *         post-blur edge-preserving weight refinement */
	uint64_t ghost_half_px = 0ULL;
	if (rc == 0 && have_valid_short) {
		rc = m3_dispatch_cal_max_gray(&r, normal_fused, wb_svm, w2, h2,
		                              black_level, 1.0f / w_b, normal_max_g);
		if (rc == 0) {
			rc = m3_dispatch_cal_max_gray(&r, under_wb, wb_unity, w2, h2,
			                              0.0f, 1.0f / 65535.0f, under_max_g);
		}
		if (rc == 0) {
			int32_t err = CAM3AD_CL_SUCCESS;
			void *k_w = r.create_kernel(r.program, "cal_init_surround_merge_weight", &err);
			if (k_w != NULL && err == CAM3AD_CL_SUCCESS) {
				r.set_arg_svm(k_w, 0u, under_max_g);
				r.set_arg_svm(k_w, 1u, normal_max_g);
				r.set_arg(k_w, 2u, sizeof(int), &w2);
				r.set_arg(k_w, 3u, sizeof(int), &h2);
				r.set_arg(k_w, 4u, sizeof(float), &use_hdr_gain);
				r.set_arg_svm(k_w, 5u, weight0);
				size_t g2[2] = { (size_t)w2, (size_t)h2 };
				err = r.enqueue(r.queue, k_w, 2u, NULL, g2, NULL, 0u, NULL, NULL);
				r.finish(r.queue);
				r.release_kernel(k_w);
			}
			if (err != CAM3AD_CL_SUCCESS) rc = -11;
		}
		if (rc == 0) {
			int32_t err = CAM3AD_CL_SUCCESS;
			void *k_gm = r.create_kernel(r.program, "cal_ghost_mask", &err);
			if (k_gm != NULL && err == CAM3AD_CL_SUCCESS) {
				r.set_arg_svm(k_gm, 0u, under_max_g);
				r.set_arg_svm(k_gm, 1u, normal_max_g);
				r.set_arg_svm(k_gm, 2u, weight0);
				r.set_arg_svm(k_gm, 3u, normal_fused);
				r.set_arg(k_gm, 4u, sizeof(float), &black_level);
				r.set_arg(k_gm, 5u, sizeof(float), &white_level);
				r.set_arg(k_gm, 6u, sizeof(int), &w);
				r.set_arg(k_gm, 7u, sizeof(int), &h);
				r.set_arg(k_gm, 8u, sizeof(float), &use_hdr_gain);
				r.set_arg_svm(k_gm, 9u, ghost_half);
				size_t g2[2] = { (size_t)w2, (size_t)h2 };
				err = r.enqueue(r.queue, k_gm, 2u, NULL, g2, NULL, 0u, NULL, NULL);
				r.finish(r.queue);
				r.release_kernel(k_gm);
			}
			if (err != CAM3AD_CL_SUCCESS) rc = -12;
		}
		if (rc == 0) {
			m3_hdr_deghost_ctx_t dctx;
			memset(&dctx, 0, sizeof(dctx));
			dctx.normal_max_g = normal_max_g;
			dctx.under_max_g  = under_max_g;
			dctx.weight       = weight0;
			dctx.ghost_half   = ghost_half;
			dctx.w2           = w2;
			dctx.h2           = h2;
			dctx.inv_hdr      = 1.0f / use_hdr_gain;
			dctx.H            = H_s0;
			cam3ad_ocl_parallel_for_tid(h2, 128, m3_hdr_deghost_pre_blur_rows, &dctx);
			for (int t = 0; t < M3_PAR_MAX_WORKERS; t++) ghost_half_px += dctx.ghost_cnt[t];

			rc = m3_dispatch_mean_blur_5_u8(&r, weight0, w2, h2, weight0_tmp, weight0_blur);
			if (rc == 0) {
				memset(dctx.ghost_cnt, 0, sizeof(dctx.ghost_cnt));
				dctx.weight = weight0_blur;
				cam3ad_ocl_parallel_for_tid(h2, 128, m3_hdr_refine_weight_post_blur_rows, &dctx);
				for (int t = 0; t < M3_PAR_MAX_WORKERS; t++) ghost_half_px += dctx.ghost_cnt[t];
			}
		}
	} else if (rc == 0) {
		/* No valid underexposed short frame available: preserve crisp normal_fused cleanly */
		memset(weight0_blur, 255, npix2);
	}

	/* Release intermediate half-res maps before allocating hdr_f32 (48 MiB at 12MP) */
	m3_svm_free(&r, ghost_half);   ghost_half = NULL;
	m3_svm_free(&r, weight0_tmp);  weight0_tmp = NULL;
	m3_svm_free(&r, weight0);      weight0 = NULL;
	m3_svm_free(&r, under_max_g);  under_max_g = NULL;
	m3_svm_free(&r, normal_max_g); normal_max_g = NULL;
	m3_svm_free(&r, wb_unity);     wb_unity = NULL;

	/* Step 5: [21/32] hdr_merge -> full dynamic range linear Bayer hdr_f32[w * h] */
	float *hdr_f32 = NULL;
	if (rc == 0) {
		hdr_f32 = (float *)m3_svm_alloc(&r, npix * sizeof(float));
		if (hdr_f32 == NULL) {
			rc = -13;
		} else {
			int32_t err = CAM3AD_CL_SUCCESS;
			void *k_hm = r.create_kernel(r.program, "hdr_merge", &err);
			if (k_hm != NULL && err == CAM3AD_CL_SUCCESS) {
				r.set_arg_svm(k_hm, 0u, normal_fused);
				r.set_arg_svm(k_hm, 1u, under_wb);
				r.set_arg_svm(k_hm, 2u, weight0_blur);
				r.set_arg_svm(k_hm, 3u, wb_svm);
				r.set_arg(k_hm, 4u, sizeof(float), &use_hdr_gain);
				r.set_arg(k_hm, 5u, sizeof(int), &w);
				r.set_arg(k_hm, 6u, sizeof(int), &h);
				r.set_arg(k_hm, 7u, sizeof(float), &black_level);
				r.set_arg(k_hm, 8u, sizeof(float), &white_level);
				r.set_arg_svm(k_hm, 9u, hdr_f32);
				size_t g2[2] = { (size_t)w2, (size_t)h2 };
				err = r.enqueue(r.queue, k_hm, 2u, NULL, g2, NULL, 0u, NULL, NULL);
				r.finish(r.queue);
				r.release_kernel(k_hm);
			}
			if (err != CAM3AD_CL_SUCCESS) rc = -14;
		}
	}

	/* Free normal_fused & under_wb & weight0_blur BEFORE allocating tone-map pyramid (Jetsam tight!) */
	m3_svm_free(&r, normal_fused); normal_fused = NULL;
	m3_svm_free(&r, under_wb);     under_wb = NULL;
	m3_svm_free(&r, weight0_blur); weight0_blur = NULL;

	uint64_t clipped_before = 0ULL;
	uint64_t clipped_after  = 0ULL;
	uint64_t recovered_px   = 0ULL;

	/* Step 6: Stock Multi-Scale Raw Tone-Mapping:
	 *   [30/32] tone_map_raw_preprocess -> [18/32] gen_merge_inputs ->
	 *   [16/32] gauss_down_5 -> [17/32] gauss_down_5_f32 (4 levels) ->
	 *   [26/32] merge_laplace -> [27/32] merge_laplace_u16 -> [29/32] tm_ratio */
	if (rc == 0) {
		float    *tm_in = (float *)m3_svm_alloc(&r, npix2 * sizeof(float));
		uint8_t  *tm_mask = (uint8_t *)m3_svm_alloc(&r, npix2 * sizeof(uint8_t));
		uint16_t *pyr0_u16 = (uint16_t *)m3_svm_alloc(&r, npix2 * 4u * sizeof(uint16_t));
		if (!tm_in || !tm_mask || !pyr0_u16) {
			rc = -15;
		} else {
			memset(tm_mask, 255, npix2);
			int32_t err = CAM3AD_CL_SUCCESS;
			void *k_pre = r.create_kernel(r.program, "tone_map_raw_preprocess", &err);
			if (k_pre != NULL && err == CAM3AD_CL_SUCCESS) {
				int ls_zero = 0;
				const float *null_lsc = NULL;
				r.set_arg_svm(k_pre, 0u, hdr_f32);
				r.set_arg_svm(k_pre, 1u, null_lsc);
				r.set_arg_svm(k_pre, 2u, wb_svm);
				r.set_arg(k_pre, 3u, sizeof(int), &cfa);
				r.set_arg(k_pre, 4u, sizeof(int), &w);
				r.set_arg(k_pre, 5u, sizeof(int), &h);
				r.set_arg(k_pre, 6u, sizeof(int), &ls_zero);
				r.set_arg(k_pre, 7u, sizeof(int), &ls_zero);
				r.set_arg(k_pre, 8u, sizeof(float), &black_level);
				r.set_arg(k_pre, 9u, sizeof(float), &white_level);
				r.set_arg_svm(k_pre, 10u, tm_in);
				size_t g2[2] = { (size_t)w2, (size_t)h2 };
				err = r.enqueue(r.queue, k_pre, 2u, NULL, g2, NULL, 0u, NULL, NULL);
				r.finish(r.queue);
				r.release_kernel(k_pre);
			}
			if (err != CAM3AD_CL_SUCCESS) rc = -16;

			/* Generate 4 Stock virtual exposures scaled by raw_adrc:
			 * gain0=1.0 (highlights), gain_i=sqrt(G*raw_adrc), gain1=G*raw_adrc (ADRC-lifted normal), gain2=gain1*lift */
			if (rc == 0) {
				float g0  = 1.0f;
				float g1  = use_hdr_gain * raw_adrc;
				float gi  = sqrtf(g0 * g1);
				float g2v = g1 * (is_night_hdr ? 1.25f : 1.10f);
				void *k_gen = r.create_kernel(r.program, "gen_merge_inputs", &err);
				if (k_gen != NULL && err == CAM3AD_CL_SUCCESS) {
					r.set_arg_svm(k_gen, 0u, tm_in);
					r.set_arg_svm(k_gen, 1u, tm_mask);
					r.set_arg(k_gen, 2u, sizeof(int), &w2);
					r.set_arg(k_gen, 3u, sizeof(int), &h2);
					r.set_arg(k_gen, 4u, sizeof(float), &g0);
					r.set_arg(k_gen, 5u, sizeof(float), &g1);
					r.set_arg(k_gen, 6u, sizeof(float), &g2v);
					r.set_arg(k_gen, 7u, sizeof(float), &gi);
					r.set_arg_svm(k_gen, 8u, pyr0_u16);
					size_t g2[2] = { (size_t)w2, (size_t)h2 };
					err = r.enqueue(r.queue, k_gen, 2u, NULL, g2, NULL, 0u, NULL, NULL);
					r.finish(r.queue);
					r.release_kernel(k_gen);
				}
				if (err != CAM3AD_CL_SUCCESS) rc = -17;
			}
			m3_svm_free(&r, tm_mask);
			tm_mask = NULL;

			/* 5-level Stock Gaussian-Laplacian Exposure Fusion Pyramid */
			enum { PYR_LVLS = 5 };
			int pw[PYR_LVLS], ph[PYR_LVLS];
			float *pyr_f[PYR_LVLS] = { NULL, NULL, NULL, NULL, NULL };
			float *mrg_f[PYR_LVLS] = { NULL, NULL, NULL, NULL, NULL };
			pw[0] = w2; ph[0] = h2;
			int n_lvls = 1;
			for (int lv = 1; lv < PYR_LVLS; lv++) {
				int nw = (pw[lv - 1] + 1) / 2;
				int nh = (ph[lv - 1] + 1) / 2;
				if (nw < 4 || nh < 4) break;
				pw[lv] = nw;
				ph[lv] = nh;
				n_lvls = lv + 1;
			}

			for (int lv = 1; rc == 0 && lv < n_lvls; lv++) {
				pyr_f[lv] = (float *)m3_svm_alloc(&r, (size_t)pw[lv] * (size_t)ph[lv] * 4u * sizeof(float));
				if (pyr_f[lv] == NULL) { rc = -18; break; }
				const char *kname = (lv == 1) ? "gauss_down_5" : "gauss_down_5_f32";
				void *kd = r.create_kernel(r.program, kname, &err);
				if (kd == NULL || err != CAM3AD_CL_SUCCESS) { rc = -19; break; }
				if (lv == 1) r.set_arg_svm(kd, 0u, pyr0_u16);
				else         r.set_arg_svm(kd, 0u, pyr_f[lv - 1]);
				r.set_arg(kd, 1u, sizeof(int), &pw[lv - 1]);
				r.set_arg(kd, 2u, sizeof(int), &ph[lv - 1]);
				r.set_arg_svm(kd, 3u, pyr_f[lv]);
				r.set_arg(kd, 4u, sizeof(int), &pw[lv]);
				r.set_arg(kd, 5u, sizeof(int), &ph[lv]);
				size_t gd[2] = { (size_t)pw[lv], (size_t)ph[lv] };
				err = r.enqueue(r.queue, kd, 2u, NULL, gd, NULL, 0u, NULL, NULL);
				r.finish(r.queue);
				r.release_kernel(kd);
				if (err != CAM3AD_CL_SUCCESS) { rc = -20; break; }
			}

			/* Base level exposure fusion at coarsest pyramid level */
			if (rc == 0) {
				const int top = n_lvls - 1;
				const size_t top_n = (size_t)pw[top] * (size_t)ph[top];
				mrg_f[top] = (float *)m3_svm_alloc(&r, top_n * sizeof(float));
				if (mrg_f[top] == NULL) {
					rc = -21;
				} else {
					for (size_t i = 0u; i < top_n; i++) {
						const float *c4 = (top == 0) ? NULL : (pyr_f[top] + i * 4u);
						float v[4];
						if (c4 != NULL) {
							for (int c = 0; c < 4; c++) v[c] = c4[c];
						} else {
							for (int c = 0; c < 4; c++) v[c] = (float)pyr0_u16[i * 4u + (size_t)c];
						}
						float wsum = 0.0f, acc = 0.0f;
						for (int c = 0; c < 4; c++) {
							float d = v[c] / 65535.0f - 0.5f;
							float wt = expf(-12.5f * d * d);
							acc += v[c] * wt;
							wsum += wt;
						}
						mrg_f[top][i] = (wsum > 1e-6f) ? (acc / wsum) : v[1];
					}
				}
			}

			/* Reconstruct Laplacian pyramid top -> 0 via Stock merge_laplace & merge_laplace_u16 */
			const float w_central = 1.0f;
			for (int lv = n_lvls - 2; rc == 0 && lv >= 0; lv--) {
				mrg_f[lv] = (float *)m3_svm_alloc(&r, (size_t)pw[lv] * (size_t)ph[lv] * sizeof(float));
				if (mrg_f[lv] == NULL) { rc = -22; break; }
				const char *kname = (lv == 0) ? "merge_laplace_u16" : "merge_laplace";
				void *km = r.create_kernel(r.program, kname, &err);
				if (km == NULL || err != CAM3AD_CL_SUCCESS) { rc = -23; break; }
				r.set_arg_svm(km, 0u, mrg_f[lv + 1]);
				r.set_arg_svm(km, 1u, pyr_f[lv + 1]);
				if (lv == 0) r.set_arg_svm(km, 2u, pyr0_u16);
				else         r.set_arg_svm(km, 2u, pyr_f[lv]);
				r.set_arg(km, 3u, sizeof(int), &pw[lv + 1]);
				r.set_arg(km, 4u, sizeof(int), &ph[lv + 1]);
				r.set_arg(km, 5u, sizeof(int), &pw[lv]);
				r.set_arg(km, 6u, sizeof(int), &ph[lv]);
				r.set_arg(km, 7u, sizeof(float), &w_central);
				r.set_arg_svm(km, 8u, mrg_f[lv]);
				size_t gm[2] = { (size_t)pw[lv], (size_t)ph[lv] };
				err = r.enqueue(r.queue, km, 2u, NULL, gm, NULL, 0u, NULL, NULL);
				r.finish(r.queue);
				r.release_kernel(km);
				/* Immediately free consumed coarser level to keep Jetsam peak tight */
				m3_svm_free(&r, mrg_f[lv + 1]); mrg_f[lv + 1] = NULL;
				m3_svm_free(&r, pyr_f[lv + 1]); pyr_f[lv + 1] = NULL;
				if (err != CAM3AD_CL_SUCCESS) { rc = -24; break; }
			}

			/* Free pyr0_u16 BEFORE allocating ratio_u16 (24 MiB at 12MP) */
			m3_svm_free(&r, pyr0_u16);
			pyr0_u16 = NULL;

			/* [29/32] tm_ratio: upsample tone-map gain map (w/2 x h/2) -> (w x h) u16 */
			if (rc == 0 && mrg_f[0] != NULL) {
				uint16_t *ratio_u16 = (uint16_t *)m3_svm_alloc(&r, npix * sizeof(uint16_t));
				if (ratio_u16 == NULL) {
					rc = -25;
				} else {
					float g0 = 1.0f;
					float isp_g = 1.0f;
					float max_g = use_hdr_gain * raw_adrc * (is_night_hdr ? 1.45f : 1.30f);
					float min_v = 16.0f;
					void *kt = r.create_kernel(r.program, "tm_ratio", &err);
					if (kt != NULL && err == CAM3AD_CL_SUCCESS) {
						r.set_arg_svm(kt, 0u, tm_in);
						r.set_arg_svm(kt, 1u, mrg_f[0]);
						r.set_arg(kt, 2u, sizeof(int), &w2);
						r.set_arg(kt, 3u, sizeof(int), &h2);
						r.set_arg(kt, 4u, sizeof(float), &g0);
						r.set_arg(kt, 5u, sizeof(float), &isp_g);
						r.set_arg(kt, 6u, sizeof(float), &max_g);
						r.set_arg(kt, 7u, sizeof(float), &min_v);
						r.set_arg_svm(kt, 8u, ratio_u16);
						size_t gt[2] = { (size_t)w, (size_t)h };
						err = r.enqueue(r.queue, kt, 2u, NULL, gt, NULL, 0u, NULL, NULL);
						r.finish(r.queue);
						r.release_kernel(kt);
					}
					if (err != CAM3AD_CL_SUCCESS) {
						rc = -26;
					} else {
						/* Pass A: Measure 99.9th-percentile highlight peak L_hi in normal-exposure linear units
						 * [1.0 .. eff_hdr_gain] directly from linear hdr_f32 (parallel adaptive strips, bit-exact). */
						uint32_t hist[256];
						memset(hist, 0, sizeof(hist));
						uint64_t hist_total = 0ULL;
						const float inv_wb = 1.0f / w_b;
						const float norm_scale = inv_wb * use_hdr_gain;
						const float bin_scale = 255.0f / use_hdr_gain;
						m3_hdr_pass_a_ctx_t pa_ctx;
						memset(&pa_ctx, 0, sizeof(pa_ctx));
						pa_ctx.hdr_f32     = hdr_f32;
						pa_ctx.w           = w;
						pa_ctx.w2          = w2;
						pa_ctx.black_level = black_level;
						pa_ctx.norm_scale  = norm_scale;
						pa_ctx.bin_scale   = bin_scale;
						pa_ctx.wb_local[0] = wb_local[0];
						pa_ctx.wb_local[1] = wb_local[1];
						pa_ctx.wb_local[2] = wb_local[2];
						pa_ctx.wb_local[3] = wb_local[3];
						m3_parallel_for((h2 + 1) / 2, 64, m3_hdr_pass_a_rows, &pa_ctx);
						for (int t = 0; t < M3_PAR_MAX_WORKERS; t++) {
							hist_total += pa_ctx.hist_total[t];
							for (int b = 0; b < 256; b++) {
								hist[b] += pa_ctx.hist[t][b];
							}
						}
						float L_hi = 1.0f;
						if (hist_total > 0ULL) {
							const uint64_t thr999 = (hist_total * 999ULL) / 1000ULL;
							uint64_t acc = 0ULL;
							for (int b = 0; b < 256; b++) {
								acc += hist[b];
								if (acc >= thr999) {
									L_hi = ((float)b + 0.5f) / bin_scale;
									break;
								}
							}
						}
						L_hi = m3_clamp_f(L_hi, 1.0f, use_hdr_gain);
						const float y_hi = 0.94f;
						const float k_sh = fmaxf(0.0f, (raw_adrc / y_hi) - (1.0f / L_hi));

						/* Pass B: Apply strictly monotonic C1 rational ADRC curve + zero-DC Stock Laplacian
						 * micro-contrast uniformly across all 4 signed Bayer pixels of each 2x2 quad (parallel):
						 *  - Eliminates Mertens non-monotonic solarization & -1.3 EV exposure crush;
						 *  - Preserves exact R:Gr:Gb:B white-balance ratios in shadows/midtones/highlights;
						 *  - Signed (hdr_f32 - bl) scaling keeps sub-black dark read noise zero-mean (no cast). */
						m3_hdr_pass_b_ctx_t pb_ctx;
						memset(&pb_ctx, 0, sizeof(pb_ctx));
						pb_ctx.hdr_f32      = hdr_f32;
						pb_ctx.ratio_u16    = ratio_u16;
						pb_ctx.norm0        = (out_qual != NULL) ? normal_frames[0] : NULL;
						pb_ctx.out_raw      = out_raw;
						pb_ctx.w            = w;
						pb_ctx.w2           = w2;
						pb_ctx.h2           = h2;
						pb_ctx.clip_thr     = clip_thr;
						pb_ctx.black_level  = black_level;
						pb_ctx.white_level  = white_level;
						pb_ctx.wb_local[0]  = wb_local[0];
						pb_ctx.wb_local[1]  = wb_local[1];
						pb_ctx.wb_local[2]  = wb_local[2];
						pb_ctx.wb_local[3]  = wb_local[3];
						pb_ctx.norm_scale   = norm_scale;
						pb_ctx.raw_adrc     = raw_adrc;
						pb_ctx.k_sh         = k_sh;
						pb_ctx.y_hi         = y_hi;
						pb_ctx.eff_hdr_gain = use_hdr_gain;
						m3_parallel_for(h2, 128, m3_hdr_pass_b_rows, &pb_ctx);
						double sig_gain_sum = 0.0;
						uint64_t sig_gain_cnt = 0ULL;
						for (int t = 0; t < M3_PAR_MAX_WORKERS; t++) {
							sig_gain_sum   += pb_ctx.sig_gain_sum[t];
							sig_gain_cnt   += pb_ctx.sig_gain_cnt[t];
							clipped_before += pb_ctx.clipped_before[t];
							clipped_after  += pb_ctx.clipped_after[t];
							recovered_px   += pb_ctx.recovered_px[t];
						}
						if (sig_gain_cnt > 0ULL) {
							mean_sig_gain = m3_clamp_f((float)(sig_gain_sum / (double)sig_gain_cnt), 0.5f, 4.0f);
						}
					}
					m3_svm_free(&r, ratio_u16);
				}
			}

			for (int lv = 0; lv < PYR_LVLS; lv++) {
				m3_svm_free(&r, mrg_f[lv]);
				m3_svm_free(&r, pyr_f[lv]);
			}
		}
		m3_svm_free(&r, pyr0_u16);
		m3_svm_free(&r, tm_mask);
		m3_svm_free(&r, tm_in);
	}

	m3_svm_free(&r, hdr_f32);
	m3_svm_free(&r, wb_svm);
	m3_ocl_destroy(&r);

	if (rc == 0 && out_qual != NULL) {
		cam3ad_stock_opencl_stats_t st_after;
		cam3ad_stock_opencl_get_stats(&st_after);
		const float fused_std = m3_estimate_bayer_noise_std(out_raw, width, height);
		out_qual->anchor_noise_std = anchor_std;
		out_qual->fused_noise_std = fused_std;
		out_qual->snr_gain_db = (anchor_std > 1e-4f && fused_std > 1e-4f)
		    ? 20.0f * log10f((anchor_std * mean_sig_gain) / fused_std) : 0.0f;
		out_qual->mean_fusion_weight = (num_normal >= 2u) ? mfnr_q.mean_fusion_weight : 1.0f;
		const double ghost_pct_half = (npix2 > 0u) ? (100.0 * (double)ghost_half_px / (double)npix2) : 0.0;
		const double ghost_pct_mm = (npix4 > 0u) ? (100.0 * (double)mismatch_ghost_px / (double)npix4) : 0.0;
		out_qual->ghost_rejected_pct = (float)((ghost_pct_half >= ghost_pct_mm) ? ghost_pct_half : ghost_pct_mm);
		out_qual->hl_clipped_before_pct = (float)(100.0 * (double)clipped_before / (double)npix);
		out_qual->hl_clipped_after_pct = (float)(100.0 * (double)clipped_after / (double)npix);
		out_qual->hl_recovered_pct = (clipped_before > 0ULL)
		    ? (float)(100.0 * (double)recovered_px / (double)clipped_before) : 100.0f;
		out_qual->ocl_dispatches = (uint32_t)(st_after.kernel_dispatches - st_before.kernel_dispatches);
		out_qual->ocl_svm_peak_kb = (uint32_t)(st_after.svm_peak_bytes / 1024ULL);
	}
	cam3ad_ocl_job_scope_end();
	return rc;
}

/* ---- 7. Unified M3+M4 Multi-Frame Orchestrator ---- */

/* Wave 26: Shared-DenoisingResource Stock Stage 2 MFNR executor.
 * Preserves Phase 1 mfnr_denoising_in_raw() mutated DenoisingResource state (res->var_scale +0x50,
 * res->net_ratio +0x68, res->iso_ref +0x48, res->is_dark +0x3c) across the Jetsam memory barrier
 * (freeing norm_u16[1..N-1] + cached OpenCL SVM slabs) into Phase 2 network_denoising_in_raw(),
 * matching Stock libmfnr_network.so::mfnr_network_denoising_in_raw() bit-for-bit!
 * Also supports CAM3AD_M3_MFNR_MODE_ALIGN (pure Stock mfnr_denoising_in_raw align+merge, USED_STOCK_SO=1). */
static int
m3_exec_stock_stage2_mfnr(
    cam3ad_mfnr_ctx_t *stock_ctx,
    const cam3ad_mfnr_frame_desc_t *fdesc,
    cam3ad_m3_mfnr_mode_t eff_mfnr_mode,
    const cam3ad_m3_m4_fusion_ops_t *ops,
    uint32_t width, uint32_t height, size_t raw16_bytes,
    uint16_t **norm_u16, uint16_t **fused_u16_io,
    uint32_t *eff_normal_frames_io,
    uint32_t *peak_rss_kb_io,
    bool *ocl_scope_open_io,
    float *pre_anchor_std_out, bool *have_pre_anchor_std_out,
    bool *used_align_only_out)
{
	if (used_align_only_out != NULL) *used_align_only_out = false;
	if (eff_mfnr_mode == CAM3AD_M3_MFNR_MODE_ALIGN) {
		if (stock_ctx->ops.mfnr_denoise_in_raw == NULL) {
			return -1;
		}
		*pre_anchor_std_out = m3_estimate_bayer_noise_std(norm_u16[0], width, height);
		*have_pre_anchor_std_out = true;
		nx_mfnr_denoising_resource_t *dn_res = cam3ad_mfnr_create_stage2_res(stock_ctx, fdesc);
		if (dn_res == NULL) {
			return -4;
		}
		int rc = cam3ad_mfnr_run_stage2_align_merge_with_res(stock_ctx, fdesc, dn_res, norm_u16, *fused_u16_io);
		const uint32_t rss_p1 = (ops != NULL && ops->get_rss_kb != NULL)
		    ? ops->get_rss_kb(ops->user_ctx) : cam3ad_m3_get_rss_kb();
		if (rss_p1 > *peak_rss_kb_io) *peak_rss_kb_io = rss_p1;
		cam3ad_mfnr_release_stage2_res(stock_ctx, dn_res);
		if (rc == 0) {
			stock_ctx->stage2_runs++;
			if (used_align_only_out != NULL) *used_align_only_out = true;
			for (uint32_t fi = 1u; fi < CAM3AD_M3_MAX_NORMAL_FRAMES; fi++) {
				free(norm_u16[fi]);
				norm_u16[fi] = NULL;
			}
			if (*ocl_scope_open_io) {
				cam3ad_ocl_job_scope_end();
				*ocl_scope_open_io = false;
			}
			(void)cam3ad_ocl_svm_cache_purge();
			cam3ad_m3_trim_heap();
		}
		return rc;
	}

	if (stock_ctx->ops.mfnr_denoise_in_raw != NULL && stock_ctx->ops.network_denoise_in_raw != NULL) {
		*pre_anchor_std_out = m3_estimate_bayer_noise_std(norm_u16[0], width, height);
		*have_pre_anchor_std_out = true;
		nx_mfnr_denoising_resource_t *dn_res = cam3ad_mfnr_create_stage2_res(stock_ctx, fdesc);
		if (dn_res == NULL) {
			return -4;
		}
		int rc = cam3ad_mfnr_run_stage2_align_merge_with_res(stock_ctx, fdesc, dn_res, norm_u16, *fused_u16_io);
		if (rc != 0) {
			cam3ad_mfnr_release_stage2_res(stock_ctx, dn_res);
			return rc;
		}
		const uint32_t rss_p1 = (ops != NULL && ops->get_rss_kb != NULL)
		    ? ops->get_rss_kb(ops->user_ctx) : cam3ad_m3_get_rss_kb();
		if (rss_p1 > *peak_rss_kb_io) *peak_rss_kb_io = rss_p1;
		for (uint32_t fi = 1u; fi < CAM3AD_M3_MAX_NORMAL_FRAMES; fi++) {
			free(norm_u16[fi]);
			norm_u16[fi] = NULL;
		}
		if (*ocl_scope_open_io) {
			cam3ad_ocl_job_scope_end();
			*ocl_scope_open_io = false;
		}
		(void)cam3ad_ocl_svm_cache_purge();
		cam3ad_m3_trim_heap();
		/* Pass the EXACT SAME Phase 1 DenoisingResource* (preserving var_scale & net_ratio!) */
		rc = cam3ad_mfnr_run_stage2_net_denoise_with_res(stock_ctx, fdesc, dn_res, *fused_u16_io, norm_u16[0]);
		cam3ad_mfnr_release_stage2_res(stock_ctx, dn_res);
		if (rc == 0) {
			/* Swap denoised result into fused_u16 & free intermediate immediately (-24 MiB) */
			uint16_t *tmp_u16 = *fused_u16_io;
			*fused_u16_io = norm_u16[0];
			norm_u16[0] = NULL;
			free(tmp_u16);
		} else {
			/* Defense-in-depth if Phase 2 ever fails after norm_u16[1..N-1] were freed */
			memcpy(norm_u16[0], *fused_u16_io, raw16_bytes);
			*eff_normal_frames_io = 1u;
			if (!*ocl_scope_open_io) {
				cam3ad_ocl_job_scope_begin();
				*ocl_scope_open_io = true;
			}
		}
		return rc;
	}

	return cam3ad_mfnr_run_stage2_multiframe(stock_ctx, fdesc, norm_u16, *fused_u16_io);
}

int
cam3ad_m3_m4_execute_multiframe(
    const cam3ad_m3_m4_fusion_ops_t *ops,
    const cam3ad_m3_mf_req_t *req,
    const uint8_t *mf_shm_base, size_t mf_shm_bytes,
    uint8_t *out_buf, uint32_t out_cap,
    cam3ad_m3_mf_resp_t *resp_out)
{
	const bool skip_m4_check = (req != NULL) && ((req->flags & CAM3AD_M3_MF_F_SKIP_M4_ISP) != 0u);
	if (req == NULL || mf_shm_base == NULL || resp_out == NULL || (skip_m4_check && out_buf == NULL)) {
		return -1;
	}
	memset(resp_out, 0, sizeof(*resp_out));
	const uint64_t t_start = m3_mono_us();

	const uint32_t width = req->width;
	const uint32_t height = req->height;
	const uint32_t min_stride = (width * 5u) / 4u;
	if (req->stride != 0u && req->stride < min_stride) {
		resp_out->status = -2;
		return -2;
	}
	const uint32_t stride = (req->stride >= min_stride) ? req->stride : min_stride;
	if (width < 64u || height < 64u || (width & 7u) != 0u || (height & 7u) != 0u ||
	    req->num_normal < 1u || req->num_normal > CAM3AD_M3_MAX_NORMAL_FRAMES ||
	    req->num_short > CAM3AD_M3_MAX_SHORT_FRAMES ||
	    (req->num_normal + req->num_short) > CAM3AD_M3_MAX_TOTAL_FRAMES ||
	    req->total_shm_bytes > mf_shm_bytes) {
		resp_out->status = -2;
		return -2;
	}
	const uint32_t total_req_frames = req->num_normal + req->num_short;

	/* Collect normal & short slot indices from request slots[] */
	uint32_t norm_idx[CAM3AD_M3_MAX_NORMAL_FRAMES];
	uint32_t short_idx[CAM3AD_M3_MAX_SHORT_FRAMES];
	uint32_t n_norm_found = 0u, n_short_found = 0u;
	for (uint32_t i = 0u; i < total_req_frames; i++) {
		const cam3ad_m3_mf_frame_slot_t *sl = &req->slots[i];
		const uint64_t end_off = (uint64_t)sl->shm_offset + (uint64_t)sl->byte_length;
		if (sl->byte_length < (uint64_t)stride * (uint64_t)height || end_off > (uint64_t)mf_shm_bytes) {
			resp_out->status = -3;
			return -3;
		}
		if (sl->is_short != 0u) {
			if (n_short_found < CAM3AD_M3_MAX_SHORT_FRAMES) short_idx[n_short_found++] = i;
		} else {
			if (n_norm_found < CAM3AD_M3_MAX_NORMAL_FRAMES) norm_idx[n_norm_found++] = i;
		}
	}
	if (n_norm_found < 1u) {
		resp_out->status = -4;
		return -4;
	}

	/* Step 1: Select route & run Jetsam Zero-Kill Memory Budget Planner */
	const cam3ad_m3_route_t sel_route = cam3ad_m3_select_route(req);
	const uint32_t rss_start_kb = (ops != NULL && ops->get_rss_kb != NULL)
	    ? ops->get_rss_kb(ops->user_ctx) : cam3ad_m3_get_rss_kb();
	const bool m4_warm = (ops != NULL && ops->is_m4_warm_active != NULL)
	    ? ops->is_m4_warm_active(ops->user_ctx) : false;

	const uint32_t stock_extra_mb = (ops != NULL &&
	    (req->flags & CAM3AD_M3_MF_F_OCL_KERNEL_ONLY) == 0u) ? ops->stock_so_extra_mb : 0u;
	const uint32_t plan_flags = (ops != NULL &&
	    (req->flags & CAM3AD_M3_MF_F_OCL_KERNEL_ONLY) == 0u) ? ops->plan_flags : 0u;
	const uint32_t res_shm_mb = (ops != NULL && ops->release_mf_shm != NULL)
	    ? ops->resident_mf_shm_mb : 0u;
	cam3ad_m3_jetsam_plan_t plan;
	if (cam3ad_m3_plan_jetsam_budget_v3(width, height, n_norm_found, n_short_found, sel_route,
	                                    rss_start_kb, m4_warm,
	                                    CAM3AD_M3_JETSAM_SOFT_MB, CAM3AD_M3_JETSAM_HARD_MB,
	                                    stock_extra_mb, plan_flags, res_shm_mb, &plan) != 0) {
		resp_out->status = -5;
		return -5;
	}
	resp_out->route_used = (uint32_t)plan.route;
	resp_out->normal_used = plan.eff_normal_frames;
	resp_out->short_used = plan.eff_short_frames;
	resp_out->predicted_peak_mb = plan.predicted_peak_mb;
	if (plan.frames_capped) resp_out->resp_flags |= CAM3AD_M3_RESP_F_FRAMES_CAPPED;

	/* Step 2: Synchronously park M4 warm dual-ICP BEFORE multi-frame RAW16 allocations */
	if (plan.need_park_m4_warm && ops != NULL && ops->park_m4_warm != NULL) {
		if (ops->park_m4_warm(ops->user_ctx) == 0) {
			resp_out->resp_flags |= CAM3AD_M3_RESP_F_M4_PARKED;
		}
	}

	const uint32_t raw10_bytes = stride * height;
	const bool skip_m4 = (req->flags & CAM3AD_M3_MF_F_SKIP_M4_ISP) != 0u;
	uint32_t peak_rss_kb = rss_start_kb;

	/* Fast Bypass 1F path: zero RAW16 unpack, zero M3 compute, straight to M4 Dual-ICP */
	if (plan.route == CAM3AD_M3_ROUTE_BYPASS_1F) {
		const cam3ad_m3_mf_frame_slot_t *s0 = &req->slots[norm_idx[0]];
		const uint8_t *raw0 = mf_shm_base + s0->shm_offset;
		cam3ad_m3_m4_handoff_t hoff;
		cam3ad_m3_compute_m4_handoff(plan.route, 1u, 0u,
		                             s0->sensor_gain, s0->digital_gain, req->adrc_gain, 1.0f, &hoff);
		resp_out->post_m3_eff_gain = hoff.eff_sensor_gain;
		resp_out->post_m3_drc_gain = hoff.eff_drc_gain;
		resp_out->resp_flags |= CAM3AD_M3_RESP_F_ZERO_SVM_LEAK;
		if (skip_m4) {
			if (out_cap < raw10_bytes) { resp_out->status = -6; return -6; }
			memcpy(out_buf, raw0, raw10_bytes);
			resp_out->out_width = width;
			resp_out->out_height = height;
			resp_out->out_stride = stride;
			resp_out->out_bytes = raw10_bytes;
			resp_out->out_format = 1u;
		} else {
			if (ops == NULL || ops->render_m4_still == NULL) { resp_out->status = -7; return -7; }
			/* Ensure any pre-loaded M3 session is released before M4 Dual-ICP opens on BYPASS_1F */
			if (ops->release_m3_session != NULL) {
				ops->release_m3_session(ops->user_ctx);
			}
			uint64_t t_m4 = m3_mono_us();
			uint32_t ob = 0u, os = 0u, ofmt = 3u;
			int r4 = ops->render_m4_still(ops->user_ctx, req, &hoff, raw0, raw10_bytes,
			                              out_buf, out_cap, &ob, &os, &ofmt);
			resp_out->m4_isp_us = (uint32_t)(m3_mono_us() - t_m4);
			if (r4 != 0) { resp_out->status = r4; return r4; }
			resp_out->out_width = width;
			resp_out->out_height = height;
			resp_out->out_stride = os;
			resp_out->out_bytes = ob;
			resp_out->out_format = ofmt;
			resp_out->resp_flags |= CAM3AD_M3_RESP_F_USED_M4_ICP;
		}
		resp_out->peak_rss_kb = peak_rss_kb;
		resp_out->total_us = (uint32_t)(m3_mono_us() - t_start);
		resp_out->status = 0;
		return 0;
	}

	/* Step 3: Enforce OpenCL SVM hard memory cap from Jetsam plan & open outer job scope
	 * covering Unpack -> M3 MFNR/HDR -> Pack (torn down cleanly before Step 7 M4 Dual-ICP!). */
	const size_t prev_ocl_limit = cam3ad_stock_opencl_get_mem_limit();
	cam3ad_stock_opencl_set_mem_limit(plan.ocl_mem_limit_bytes);
	cam3ad_ocl_job_scope_begin();
	bool ocl_scope_open = true;

	/* Step 4: Unpack selected MIPI RAW10 slots -> uint16_t[W*H] and IMMEDIATELY purge MF SHM */
	const size_t raw16_bytes = (size_t)width * (size_t)height * sizeof(uint16_t);
	uint16_t *norm_u16[CAM3AD_M3_MAX_NORMAL_FRAMES] = { 0 };
	uint16_t *short_u16[CAM3AD_M3_MAX_SHORT_FRAMES] = { 0 };
	uint16_t *fused_u16 = (uint16_t *)malloc(raw16_bytes);
	int rc = (fused_u16 != NULL) ? 0 : -10;

	const uint64_t t_unp0 = m3_mono_us();
	for (uint32_t i = 0u; rc == 0 && i < plan.eff_normal_frames; i++) {
		norm_u16[i] = (uint16_t *)malloc(raw16_bytes);
		if (norm_u16[i] == NULL) { rc = -11; break; }
		const cam3ad_m3_mf_frame_slot_t *sl = &req->slots[norm_idx[i]];
		rc = cam3ad_m3_unpack_mipi_raw10(mf_shm_base + sl->shm_offset, width, height, stride, norm_u16[i]);
	}
	for (uint32_t i = 0u; rc == 0 && i < plan.eff_short_frames; i++) {
		short_u16[i] = (uint16_t *)malloc(raw16_bytes);
		if (short_u16[i] == NULL) { rc = -12; break; }
		const cam3ad_m3_mf_frame_slot_t *sl = &req->slots[short_idx[i]];
		rc = cam3ad_m3_unpack_mipi_raw10(mf_shm_base + sl->shm_offset, width, height, stride, short_u16[i]);
	}
	resp_out->m3_unpack_us = (uint32_t)(m3_mono_us() - t_unp0);

	/* Immediately release/purge multi-frame packed RAW10 SHM BEFORE M3 internal allocations! */
	if (plan.need_purge_mf_shm_early && ops != NULL && ops->release_mf_shm != NULL) {
		ops->release_mf_shm(ops->user_ctx);
		resp_out->resp_flags |= CAM3AD_M3_RESP_F_SHM_PURGED;
	}

	/* Step 5: Execute M3 algorithm (prefer genuine Stock libmfnr_network.so if initialized & not forced OCL) */
	const float bl = (req->black_level > 0u) ? (float)req->black_level : 64.0f;
	const float wl = (req->white_level > req->black_level) ? (float)req->white_level : 1023.0f;
	const int32_t mode_id = ((req->flags & CAM3AD_M3_MF_F_NIGHT_MODE) != 0u)
	    ? NX_MFNR_MODE_NIGHT : NX_MFNR_MODE_NORMAL;
	const float wb4[4] = {
		(req->wb_r > 0.1f) ? req->wb_r : 1.0f,
		(req->wb_g > 0.1f) ? req->wb_g : 1.0f,
		(req->wb_g > 0.1f) ? req->wb_g : 1.0f,
		(req->wb_b > 0.1f) ? req->wb_b : 1.0f,
	};
	const int32_t iso0 = (req->slots[norm_idx[0]].iso > 0) ? req->slots[norm_idx[0]].iso : 800;
	const int32_t iso_s = (plan.eff_short_frames > 0u && req->slots[short_idx[0]].iso > 0)
	    ? req->slots[short_idx[0]].iso : (iso0 / 4 > 50 ? iso0 / 4 : 50);

	cam3ad_m3_raw_quality_t raw_q;
	memset(&raw_q, 0, sizeof(raw_q));
	const uint64_t t_algo0 = m3_mono_us();

	cam3ad_mfnr_ctx_t *stock_ctx = (ops != NULL) ? (cam3ad_mfnr_ctx_t *)ops->stock_mfnr_ctx : NULL;
	const bool force_ocl_engine = (req->flags & CAM3AD_M3_MF_F_OCL_KERNEL_ONLY) != 0u;
	bool ran_stock_so = false;
	bool stock_downgraded_to_mfnr = false;

	if (rc == 0 && !force_ocl_engine && stock_ctx != NULL && stock_ctx->initialized && stock_ctx->model_loaded) {
		cam3ad_stock_opencl_stats_t ocl_before;
		cam3ad_stock_opencl_get_stats(&ocl_before);

		/* Select XML mode_id safely: Stock Night XML (mode=2) omits camera_id=30 (2x ISZ)
		 * and only exists when explicitly initialized via cam3ad_mfnr_ensure_mode(). */
		int32_t eff_mode_id = (stock_ctx->mode_id > 0) ? stock_ctx->mode_id : NX_MFNR_MODE_NORMAL;
		if (mode_id == NX_MFNR_MODE_NIGHT && req->camera_id != 30u &&
		    cam3ad_mfnr_mode_is_loaded(stock_ctx, NX_MFNR_MODE_NIGHT)) {
			eff_mode_id = NX_MFNR_MODE_NIGHT;
		}

		cam3ad_mfnr_frame_desc_t fdesc;
		memset(&fdesc, 0, sizeof(fdesc));
		fdesc.camera_id = (int32_t)req->camera_id;
		fdesc.mode_id = eff_mode_id;
		fdesc.width = (int32_t)width;
		fdesc.height = (int32_t)height;
		fdesc.num_frames = (int32_t)plan.eff_normal_frames;
		for (uint32_t i = 0u; i < plan.eff_normal_frames; i++) {
			int32_t si = req->slots[norm_idx[i]].iso;
			fdesc.iso[i] = (si > 0) ? si : iso0;
		}
		fdesc.black_level = bl;
		fdesc.white_level = wl;
		fdesc.cfa = (int32_t)(req->bayer & 3u);
		fdesc.network_input_depth_gain = 1.0f;
		fdesc.depth_gain = 1.0f;

		int stock_run_rc = -99;
		float pre_anchor_std = 0.0f;
		bool  have_pre_anchor_std = false;
		bool  used_mfnr_align_only = false;
		const cam3ad_m3_mfnr_mode_t eff_mfnr_mode = cam3ad_m3_resolve_mfnr_mode(
		    (ops != NULL) ? ops->mfnr_mode : (uint32_t)CAM3AD_M3_MFNR_MODE_AUTO);
		if (plan.route == CAM3AD_M3_ROUTE_STAGE1_AI_1F) {
			stock_run_rc = cam3ad_mfnr_run_stage1_single(stock_ctx, &fdesc, norm_u16[0], fused_u16);
			if (stock_run_rc == 0) ran_stock_so = true;
		} else if (plan.route == CAM3AD_M3_ROUTE_STAGE2_MFNR) {
			stock_run_rc = m3_exec_stock_stage2_mfnr(
			    stock_ctx, &fdesc, eff_mfnr_mode, ops, width, height, raw16_bytes,
			    norm_u16, &fused_u16, &plan.eff_normal_frames, &peak_rss_kb, &ocl_scope_open,
			    &pre_anchor_std, &have_pre_anchor_std, &used_mfnr_align_only);
			if (stock_run_rc == 0) ran_stock_so = true;
		} else if ((plan.route == CAM3AD_M3_ROUTE_STAGE3_HDR || plan.route == CAM3AD_M3_ROUTE_STAGE3_DGHDR) &&
		           stock_ctx->hdr_ready) {
			/* Guard OV50E40 1-frame short-exposure lag before passing short frames to Stock HDR/DeghostHDR */
			const float req_hdr_g = (isfinite(req->hdr_gain) && req->hdr_gain > 1.0f) ? req->hdr_gain : 4.0f;
			uint16_t *primary_short = short_u16[0];
			uint16_t *alt_short = (plan.eff_short_frames >= 2u) ? short_u16[1] : NULL;
			float use_hdr_gain = req_hdr_g;
			bool have_valid_short = (primary_short != NULL);
			if (have_valid_short) {
				float r_meas[CAM3AD_M3_MAX_SHORT_FRAMES] = { 0.0f };
				bool  r_ok[CAM3AD_M3_MAX_SHORT_FRAMES]   = { false };
				for (uint32_t si = 0u; si < plan.eff_short_frames && si < CAM3AD_M3_MAX_SHORT_FRAMES; si++) {
					r_ok[si] = m3_hdr_measure_short_ratio(norm_u16[0], short_u16[si],
					                                      (int)width, (int)height, bl, wl, &r_meas[si]);
				}
				if (plan.eff_short_frames >= 2u && r_ok[0] && r_ok[1]) {
					const float lag_thr = fmaxf(1.35f, 0.72f * req_hdr_g);
					if (r_meas[0] < lag_thr && r_meas[1] >= lag_thr) {
						primary_short = short_u16[1];
						alt_short = NULL;
						use_hdr_gain = m3_clamp_f(r_meas[1], 1.35f, fmaxf(req_hdr_g * 1.35f, 16.0f));
					} else if (r_meas[0] < 1.35f && r_meas[1] < 1.35f) {
						have_valid_short = false;
						alt_short = NULL;
					} else if (r_meas[0] >= 1.35f) {
						if (fabsf(r_meas[0] - req_hdr_g) >= 0.02f * req_hdr_g) {
							use_hdr_gain = m3_clamp_f(r_meas[0], 1.35f, fmaxf(req_hdr_g * 1.35f, 16.0f));
						}
						if (fabsf(r_meas[1] - r_meas[0]) > 0.25f * r_meas[0]) {
							alt_short = NULL;
						}
					} else if (r_meas[1] >= 1.35f) {
						primary_short = short_u16[1];
						alt_short = NULL;
						use_hdr_gain = m3_clamp_f(r_meas[1], 1.35f, fmaxf(req_hdr_g * 1.35f, 16.0f));
					}
				} else if (r_ok[0]) {
					if (r_meas[0] < 1.35f) {
						have_valid_short = false;
						alt_short = NULL;
					} else if (fabsf(r_meas[0] - req_hdr_g) >= 0.02f * req_hdr_g) {
						use_hdr_gain = m3_clamp_f(r_meas[0], 1.35f, fmaxf(req_hdr_g * 1.35f, 16.0f));
					}
				}
			}

			if (!have_valid_short) {
				/* Wave 23/26: Total short-bracket exposure lag -> free unused short_u16 (-24..48 MiB) FIRST,
				 * then execute shared-DenoisingResource two-phase Stock MFNR (preserving var_scale & net_ratio)! */
				for (uint32_t si = 0u; si < CAM3AD_M3_MAX_SHORT_FRAMES; si++) {
					free(short_u16[si]);
					short_u16[si] = NULL;
				}
				stock_downgraded_to_mfnr = true;
				if (plan.eff_normal_frames >= 2u) {
					stock_run_rc = m3_exec_stock_stage2_mfnr(
					    stock_ctx, &fdesc, eff_mfnr_mode, ops, width, height, raw16_bytes,
					    norm_u16, &fused_u16, &plan.eff_normal_frames, &peak_rss_kb, &ocl_scope_open,
					    &pre_anchor_std, &have_pre_anchor_std, &used_mfnr_align_only);
				} else {
					stock_run_rc = cam3ad_mfnr_run_stage1_single(stock_ctx, &fdesc, norm_u16[0], fused_u16);
				}
			} else {
				/* Wave 23: Immediately release any discarded short_u16 frame (-24 MiB) before Stock HDR */
				if (alt_short == NULL) {
					for (uint32_t si = 0u; si < CAM3AD_M3_MAX_SHORT_FRAMES; si++) {
						if (short_u16[si] != NULL && short_u16[si] != primary_short) {
							free(short_u16[si]);
							short_u16[si] = NULL;
						}
					}
				}
				float stock_ccm[9] = { 1.0f, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, 0.0f, 1.0f };
				float stock_lsc[CAM3AD_M3_HDR_LSC_FLOATS];
				bool  has_live_ccm = false;
				int32_t lsc_w = 0, lsc_h = 0;
				if (ops != NULL && ops->get_hdr_calib != NULL) {
					(void)ops->get_hdr_calib(ops->user_ctx, req,
					    stock_ccm, &has_live_ccm,
					    stock_lsc, CAM3AD_M3_HDR_LSC_FLOATS, &lsc_w, &lsc_h);
				}
				const bool has_live_lsc = (lsc_w >= 3 && lsc_h >= 3 &&
				    (uint32_t)lsc_w * (uint32_t)lsc_h * 4u <= CAM3AD_M3_HDR_LSC_FLOATS);
				const float anc_dg = (isfinite(req->slots[norm_idx[0]].digital_gain) &&
				    req->slots[norm_idx[0]].digital_gain >= 1.0f)
				    ? req->slots[norm_idx[0]].digital_gain : 1.0f;

				cam3ad_mfnr_hdr_desc_t hdesc;
				memset(&hdesc, 0, sizeof(hdesc));
				hdesc.low_raw = primary_short;
				hdesc.low_raw2 = alt_short;
				hdesc.low_black_level = bl;
				hdesc.low_white_level = wl;
				hdesc.iso_low = iso_s;
				hdesc.is_night_hdr = (eff_mode_id == NX_MFNR_MODE_NIGHT);
				hdesc.use_10bit_output = true;
				hdesc.wb_r = wb4[0];
				hdesc.wb_gr = wb4[1];
				hdesc.wb_gb = wb4[2];
				hdesc.wb_b = wb4[3];
				hdesc.hdr_gain = use_hdr_gain;
				hdesc.isp_gain = anc_dg;
				const float raw_hdr_adrc = (isfinite(req->adrc_gain) && req->adrc_gain >= 1.0f) ? req->adrc_gain : 1.0f;
				/* Wave 40: Stock libmfnr_network.so::get_custom_gains_with_origin_and_roi_brightness
				 * compares preview_brightness/255 against XML <Mode name="hdr"> target_brightness=0.20
				 * (51/255) AND lifts shadows by adrc_gain in RAW space. Our live preview_brightness is
				 * post-ADRC gamma luma (~71 on dark desks), which exceeded 0.20 and lifted dark p50
				 * from 95 -> 118. De-bias pb back to pre-ADRC brightness (pb / sqrt(adrc)) and apply a
				 * gentle soft-knee on hdesc.adrc_gain (<=1.75f) so tone_map_raw preserves deep blacks
				 * while keeping full 91% highlight recovery! */
				const float eff_hdr_adrc = (raw_hdr_adrc <= 1.0f) ? 1.0f
				    : fminf(1.75f, 1.0f + 0.45f * (raw_hdr_adrc - 1.0f));
				const float raw_pb = (isfinite(req->preview_brightness) && req->preview_brightness > 0.0f)
				    ? req->preview_brightness : 0.0f;
				const float debias_pb = (raw_pb > 0.0f)
				    ? (raw_pb / sqrtf(fmaxf(raw_hdr_adrc, 1.0f))) : 0.0f;
				hdesc.adrc_gain = eff_hdr_adrc;
				hdesc.preview_brightness = debias_pb;
				hdesc.zoom = (isfinite(req->zoom_ratio) && req->zoom_ratio > 1.0f) ? req->zoom_ratio : 1.0f;
				hdesc.lens_shading_map = has_live_lsc ? stock_lsc : NULL;
				hdesc.lsc_w = has_live_lsc ? lsc_w : 0;
				hdesc.lsc_h = has_live_lsc ? lsc_h : 0;
				hdesc.ccm = stock_ccm;

				fprintf(stderr,
				    "cam3ad: M3_HDR_CALIB cam_id=%u route=%u N=%u+%u ccm=%u(%.2f,%.2f,%.2f) "
				    "lsc=%dx%d(tl=%.2f,ctr=%.2f) pb=%.1f adrc=%.2f hdr=%.2f isp_g=%.2f night=%u\n",
				    req->camera_id, (unsigned)plan.route, plan.eff_normal_frames,
				    (hdesc.low_raw2 != NULL) ? 2u : 1u,
				    has_live_ccm ? 1u : 0u, stock_ccm[0], stock_ccm[4], stock_ccm[8],
				    hdesc.lsc_w, hdesc.lsc_h,
				    has_live_lsc ? stock_lsc[0] : 1.0f,
				    has_live_lsc ? stock_lsc[((size_t)(lsc_h / 2) * (size_t)lsc_w + (size_t)(lsc_w / 2)) * 4u] : 1.0f,
				    hdesc.preview_brightness, hdesc.adrc_gain, hdesc.hdr_gain, hdesc.isp_gain,
				    hdesc.is_night_hdr ? 1u : 0u);
				fflush(stderr);

				/* Wave 39 Stock ABI parity (libainativeprocessclient.so::ProcessHdr @ 0x4430 &
				 * libmfnr_network.so @ 0x25c5a4): Stock always creates DenoisingResource via
				 * createDenoisingResource (fdesc.mode_name = NULL), and mfnr_network_denoising_hdr_in_raw
				 * automatically binds <Mode name="hdr"> whenever hdr->is_night_hdr == 0. */
				/* Wave 37: Both mfnr_network_denoising_hdr_in_raw_10 and deghost_hdr_10 natively support
				 * num_frames >= 1 (AlignMergeAlgorithm::single_frame_process @ 0x25adf0 when N=1); never
				 * divert N=1 into float-only network_denoising_in_hdr_raw (24 MiB overflow SIGSEGV!). */
				if (plan.route == CAM3AD_M3_ROUTE_STAGE3_DGHDR && hdesc.low_raw2 != NULL) {
					stock_run_rc = cam3ad_mfnr_run_stage3_deghost_hdr(stock_ctx, &fdesc, &hdesc, norm_u16, fused_u16);
				} else {
					stock_run_rc = cam3ad_mfnr_run_stage3_raw_hdr(stock_ctx, &fdesc, &hdesc, norm_u16, fused_u16);
				}
			}
			if (stock_run_rc == 0) ran_stock_so = true;
		} else if (plan.route == CAM3AD_M3_ROUTE_STAGE3_HDR || plan.route == CAM3AD_M3_ROUTE_STAGE3_DGHDR) {
			stock_run_rc = -98; /* hdr_ready == false */
		}

		if (ran_stock_so) {
			cam3ad_stock_opencl_stats_t ocl_after;
			cam3ad_stock_opencl_get_stats(&ocl_after);
			raw_q.ocl_dispatches = (ocl_after.kernel_dispatches >= ocl_before.kernel_dispatches)
			    ? (uint32_t)(ocl_after.kernel_dispatches - ocl_before.kernel_dispatches) : 0u;
			raw_q.ocl_svm_peak_kb = (uint32_t)(ocl_after.svm_peak_bytes / 1024ULL);
			resp_out->resp_flags |= CAM3AD_M3_RESP_F_USED_STOCK_SO;
			if (used_mfnr_align_only) {
				resp_out->resp_flags |= CAM3AD_M3_RESP_F_MFNR_ALIGN_ONLY;
			}
			float a_std = have_pre_anchor_std ? pre_anchor_std
			    : ((norm_u16[0] != NULL) ? m3_estimate_bayer_noise_std(norm_u16[0], width, height) : 0.0f);
			float f_std = m3_estimate_bayer_noise_std(fused_u16, width, height);
			raw_q.anchor_noise_std = a_std;
			raw_q.fused_noise_std = f_std;
			raw_q.snr_gain_db = (a_std > 1e-4f && f_std > 1e-4f) ? 20.0f * log10f(a_std / f_std) : 0.0f;
			if (stock_downgraded_to_mfnr) {
				resp_out->route_used = (uint32_t)((plan.eff_normal_frames >= 2u)
				    ? CAM3AD_M3_ROUTE_STAGE2_MFNR : CAM3AD_M3_ROUTE_STAGE1_AI_1F);
				resp_out->short_used = 0u;
			}
			if (!stock_downgraded_to_mfnr &&
			    (plan.route == CAM3AD_M3_ROUTE_STAGE3_HDR || plan.route == CAM3AD_M3_ROUTE_STAGE3_DGHDR)) {
				const uint16_t clip_dn = (uint16_t)(bl + 0.96f * (wl - bl));
				const size_t npix_all = (size_t)width * (size_t)height;
				uint64_t clip_in = 0ULL, clip_rec = 0ULL;
				for (size_t pi = 0u; pi < npix_all; pi++) {
					if (norm_u16[0][pi] >= clip_dn) {
						clip_in++;
						if (fused_u16[pi] < clip_dn) clip_rec++;
					}
				}
				if (clip_in > 0ULL) {
					raw_q.hl_recovered_pct = (float)(100.0 * (double)clip_rec / (double)clip_in);
				}
			}
		} else {
			const int32_t init_rc = (ops != NULL && ops->stock_so_init_rc != 0)
			    ? ops->stock_so_init_rc : stock_ctx->last_init_rc;
			resp_out->resp_flags |= CAM3AD_M3_RESP_F_STOCK_SO_FAILED;
			fprintf(stderr,
			    "cam3ad: WARN Stock libmfnr_network.so route=%u cam_id=%u mode=%d N=%u+%u failed "
			    "stock_so_init_rc=%d stock_so_rc=%d; falling back to 32-kernel OCL\n",
			    (unsigned)plan.route, req->camera_id, eff_mode_id,
			    plan.eff_normal_frames, plan.eff_short_frames, init_rc, stock_run_rc);
			fflush(stderr);
		}
	} else if (rc == 0 && !force_ocl_engine) {
		const int32_t init_rc = (ops != NULL && ops->stock_so_init_rc != 0)
		    ? ops->stock_so_init_rc
		    : ((stock_ctx != NULL && stock_ctx->last_init_rc != 0) ? stock_ctx->last_init_rc : -1);
		resp_out->resp_flags |= CAM3AD_M3_RESP_F_STOCK_SO_FAILED;
		fprintf(stderr,
		    "cam3ad: WARN Stock libmfnr_network.so unavailable route=%u cam_id=%u N=%u+%u "
		    "stock_so_init_rc=%d ctx=%p init=%u model=%u; falling back to 32-kernel OCL\n",
		    (unsigned)plan.route, req->camera_id, plan.eff_normal_frames, plan.eff_short_frames,
		    init_rc, (const void *)stock_ctx,
		    (stock_ctx != NULL && stock_ctx->initialized) ? 1u : 0u,
		    (stock_ctx != NULL && stock_ctx->model_loaded) ? 1u : 0u);
		fflush(stderr);
	}

	if (rc == 0 && !ran_stock_so) {
		if (plan.route == CAM3AD_M3_ROUTE_STAGE3_HDR || plan.route == CAM3AD_M3_ROUTE_STAGE3_DGHDR) {
			rc = cam3ad_m3_exec_stock_ocl_hdr_raw(
			    norm_u16, plan.eff_normal_frames, short_u16, plan.eff_short_frames,
			    width, height, (int32_t)req->camera_id, iso0, iso_s,
			    bl, wl, (int32_t)(req->bayer & 3u), wb4, req->hdr_gain, req->adrc_gain,
			    (mode_id == NX_MFNR_MODE_NIGHT), fused_u16, &raw_q);
		} else {
			rc = cam3ad_m3_exec_stock_ocl_mfnr_raw(
			    norm_u16, plan.eff_normal_frames, width, height,
			    (int32_t)req->camera_id, mode_id, iso0, bl, wl,
			    (int32_t)(req->bayer & 3u), fused_u16, &raw_q);
		}
		if (rc == 0) {
			resp_out->resp_flags |= CAM3AD_M3_RESP_F_USED_STOCK_OCL;
		}
	}
	resp_out->m3_algo_us = (uint32_t)(m3_mono_us() - t_algo0);

	/* Sample peak RSS during M3 before freeing RAW16 buffers */
	const uint32_t rss_mid_kb = (ops != NULL && ops->get_rss_kb != NULL)
	    ? ops->get_rss_kb(ops->user_ctx) : cam3ad_m3_get_rss_kb();
	if (rss_mid_kb > peak_rss_kb) peak_rss_kb = rss_mid_kb;

	/* Immediately free ALL input RAW16 buffers BEFORE packing & M4 ICP stage */
	for (uint32_t i = 0u; i < CAM3AD_M3_MAX_NORMAL_FRAMES; i++) {
		free(norm_u16[i]);
		norm_u16[i] = NULL;
	}
	for (uint32_t i = 0u; i < CAM3AD_M3_MAX_SHORT_FRAMES; i++) {
		free(short_u16[i]);
		short_u16[i] = NULL;
	}

	/* Restore previous OpenCL memory limit and audit 0-leak SVM invariant */
	cam3ad_stock_opencl_set_mem_limit(prev_ocl_limit);
	cam3ad_stock_opencl_stats_t ocl_end;
	cam3ad_stock_opencl_get_stats(&ocl_end);
	if (ocl_end.svm_live_bytes == 0u && ocl_end.buf_live_bytes == 0u) {
		resp_out->resp_flags |= CAM3AD_M3_RESP_F_ZERO_SVM_LEAK;
	} else {
		fprintf(stderr,
		    "cam3ad: WARN OpenCL leak after M3 shot route=%u cam_id=%u svm_live=%llu buf_live=%llu\n",
		    (unsigned)plan.route, req->camera_id,
		    (unsigned long long)ocl_end.svm_live_bytes,
		    (unsigned long long)ocl_end.buf_live_bytes);
		fflush(stderr);
	}
	resp_out->m3_svm_peak_kb = (raw_q.ocl_svm_peak_kb > 0u)
	    ? raw_q.ocl_svm_peak_kb : (uint32_t)(ocl_end.svm_peak_bytes / 1024ULL);
	resp_out->ocl_dispatches = raw_q.ocl_dispatches;
	resp_out->m3_snr_gain_db = raw_q.snr_gain_db;
	resp_out->m3_hl_recovery_pct = raw_q.hl_recovered_pct;
	resp_out->m3_ghost_reject_pct = raw_q.ghost_rejected_pct;

	if (rc != 0) {
		free(fused_u16);
		if (ocl_scope_open) { cam3ad_ocl_job_scope_end(); ocl_scope_open = false; }
		if (ops != NULL && ops->release_m3_session != NULL) {
			ops->release_m3_session(ops->user_ctx);
		}
		resp_out->peak_rss_kb = peak_rss_kb;
		resp_out->total_us = (uint32_t)(m3_mono_us() - t_start);
		resp_out->status = rc;
		return rc;
	}

	/* Step 6: Pack fused 10-bit RAW16 -> MIPI RAW10 and immediately free fused_u16 */
	uint8_t *fused_raw10 = NULL;
	if (skip_m4) {
		if (out_cap < raw10_bytes) {
			free(fused_u16);
			if (ocl_scope_open) { cam3ad_ocl_job_scope_end(); ocl_scope_open = false; }
			if (ops != NULL && ops->release_m3_session != NULL) {
				ops->release_m3_session(ops->user_ctx);
			}
			resp_out->status = -20;
			return -20;
		}
		fused_raw10 = out_buf;
	} else {
		fused_raw10 = (uint8_t *)malloc(raw10_bytes);
		if (fused_raw10 == NULL) {
			free(fused_u16);
			if (ocl_scope_open) { cam3ad_ocl_job_scope_end(); ocl_scope_open = false; }
			if (ops != NULL && ops->release_m3_session != NULL) {
				ops->release_m3_session(ops->user_ctx);
			}
			resp_out->status = -21;
			return -21;
		}
	}

	const uint64_t t_pk0 = m3_mono_us();
	rc = cam3ad_m3_pack_mipi_raw10(fused_u16, width, height, stride, fused_raw10);
	resp_out->m3_pack_us = (uint32_t)(m3_mono_us() - t_pk0);
	free(fused_u16);
	fused_u16 = NULL;
	/* Tear down job-scoped workers, recycled SVM slabs & Stock libmfnr_network.so TFLite/OpenCL
	 * session + Darwin heap relief STRICTLY BEFORE Step 7 opens M4 Dual-ICP (+125 MiB):
	 * guarantees 0 M3+M4 memory overlap (< 368 MiB peak & << 250 MiB pre-UDC RSS)! */
	if (ocl_scope_open) { cam3ad_ocl_job_scope_end(); ocl_scope_open = false; }
	if (ops != NULL && ops->release_m3_session != NULL) {
		ops->release_m3_session(ops->user_ctx);
	}

	if (rc != 0) {
		if (!skip_m4) free(fused_raw10);
		resp_out->status = -22;
		return -22;
	}

	/* Step 7: Compute post-M3 -> M4 handoff (modulated by actual measured fusion weight & SNR!)
	 * and invoke M4 Dual-ICP OFE+IPE680 (if !skip_m4) */
	const cam3ad_m3_route_t handoff_route = (ran_stock_so && stock_downgraded_to_mfnr)
	    ? ((plan.eff_normal_frames >= 2u) ? CAM3AD_M3_ROUTE_STAGE2_MFNR : CAM3AD_M3_ROUTE_STAGE1_AI_1F)
	    : plan.route;
	const uint32_t handoff_short = (ran_stock_so && stock_downgraded_to_mfnr) ? 0u : plan.eff_short_frames;
	const cam3ad_m3_mf_frame_slot_t *s0 = &req->slots[norm_idx[0]];
	cam3ad_m3_m4_handoff_t hoff;
	cam3ad_m3_compute_m4_handoff(handoff_route, plan.eff_normal_frames, handoff_short,
	                             s0->sensor_gain, s0->digital_gain, req->adrc_gain, req->hdr_gain,
	                             &hoff);
	if (!ran_stock_so) {
		cam3ad_m3_refine_handoff_from_quality(&hoff, handoff_route, plan.eff_normal_frames,
		                                      s0->sensor_gain, &raw_q);
	}
	/* Wave 25 Stock-Parity MfsrPostFilter0_IPE3_cam0 alignment (camx_full.log L265764..L266168):
	 * When genuine Stock libmfnr_network.so fused >= 2 frames on OV50E40/OV50D40, route IPE680
	 * through Stock Chromatix feature2=13 (0.0|1.1|2.1|3.2|4.13|5.0|6.0) + EdgeMode=2 with full
	 * raw AEC sensor gain (NOT heavy 1F Snapshot feature2=0 which over-denoised & softened 0.57x!). */
	const bool is_isz_2x = (req->camera_id == 30u) || ((req->flags & CAM3AD_M3_MF_F_ISZ_2X) != 0u);
	const char *env_mfsr_f2 = getenv("CAM3AD_M4_MFSR_FEATURE2");
	const bool use_mfsr_postfilter = ran_stock_so &&
	    (env_mfsr_f2 == NULL || strcmp(env_mfsr_f2, "0") != 0) &&
	    ((plan.eff_normal_frames + handoff_short) >= 2u) &&
	    (handoff_route == CAM3AD_M3_ROUTE_STAGE2_MFNR ||
	     handoff_route == CAM3AD_M3_ROUTE_STAGE3_HDR ||
	     handoff_route == CAM3AD_M3_ROUTE_STAGE3_DGHDR) &&
	    (req->camera_id == 0u || req->camera_id == 2u || req->camera_id == 30u);
	if (use_mfsr_postfilter) {
		const float raw_g = (isfinite(s0->sensor_gain) && s0->sensor_gain >= 1.0f) ? s0->sensor_gain : 1.0f;
		hoff.eff_sensor_gain = raw_g;
		hoff.ipe_feature2    = CAM3AD_M3_IPE_FEATURE2_MFSR_POSTFILTER;
		hoff.ipe_edge_mode   = 2u;
	} else if (is_isz_2x &&
	    (plan.route == CAM3AD_M3_ROUTE_STAGE2_MFNR ||
	     plan.route == CAM3AD_M3_ROUTE_STAGE3_HDR ||
	     plan.route == CAM3AD_M3_ROUTE_STAGE3_DGHDR)) {
		const float raw_g = (isfinite(s0->sensor_gain) && s0->sensor_gain >= 1.0f) ? s0->sensor_gain : 1.0f;
		const float isz_g = fminf(raw_g, hoff.eff_sensor_gain * 1.45f);
		if (isfinite(isz_g) && isz_g > hoff.eff_sensor_gain) {
			hoff.eff_sensor_gain = isz_g;
		}
	}
	resp_out->post_m3_eff_gain = hoff.eff_sensor_gain;
	resp_out->post_m3_drc_gain = hoff.eff_drc_gain;

	if (skip_m4) {
		resp_out->out_width = width;
		resp_out->out_height = height;
		resp_out->out_stride = stride;
		resp_out->out_bytes = raw10_bytes;
		resp_out->out_format = 1u; /* MIPI RAW10 */
	} else {
		if (ops == NULL || ops->render_m4_still == NULL) {
			free(fused_raw10);
			resp_out->status = -23;
			return -23;
		}
		const uint64_t t_m4 = m3_mono_us();
		uint32_t ob = 0u, os = 0u, ofmt = 3u;
		rc = ops->render_m4_still(ops->user_ctx, req, &hoff, fused_raw10, raw10_bytes,
		                          out_buf, out_cap, &ob, &os, &ofmt);
		resp_out->m4_isp_us = (uint32_t)(m3_mono_us() - t_m4);
		free(fused_raw10);
		if (rc != 0) {
			resp_out->status = rc;
			return rc;
		}
		resp_out->out_width = width;
		resp_out->out_height = height;
		resp_out->out_stride = os;
		resp_out->out_bytes = ob;
		resp_out->out_format = ofmt;
		resp_out->resp_flags |= CAM3AD_M3_RESP_F_USED_M4_ICP;
	}

	const uint32_t rss_end_kb = (ops != NULL && ops->get_rss_kb != NULL)
	    ? ops->get_rss_kb(ops->user_ctx) : cam3ad_m3_get_rss_kb();
	if (rss_end_kb > peak_rss_kb) peak_rss_kb = rss_end_kb;
	resp_out->peak_rss_kb = peak_rss_kb;
	resp_out->total_us = (uint32_t)(m3_mono_us() - t_start);
	resp_out->status = 0;
	return 0;
}

/* ---- 8. Readonly Telemetry Formatters (`cam3ad --diag-json` & `--ping`) ---- */
static void
m3_json_escape_str(const char *src, char *dst, size_t dst_cap)
{
	if (dst == NULL || dst_cap == 0u) return;
	if (src == NULL) {
		dst[0] = '\0';
		return;
	}
	size_t o = 0u;
	for (size_t i = 0u; src[i] != '\0' && o + 7u < dst_cap; i++) {
		unsigned char ch = (unsigned char)src[i];
		if (ch == '"' || ch == '\\') {
			dst[o++] = '\\';
			dst[o++] = (char)ch;
		} else if (ch == '\n') {
			dst[o++] = '\\'; dst[o++] = 'n';
		} else if (ch == '\r') {
			dst[o++] = '\\'; dst[o++] = 'r';
		} else if (ch == '\t') {
			dst[o++] = '\\'; dst[o++] = 't';
		} else if (ch < 0x20u) {
			int w = snprintf(dst + o, dst_cap - o, "\\u%04x", (unsigned)ch);
			if (w > 0 && (size_t)w < dst_cap - o) o += (size_t)w;
		} else {
			dst[o++] = (char)ch;
		}
	}
	dst[o] = '\0';
}

int
cam3ad_m3_format_diag_json(const cam3ad_m3_diag_snapshot_t *snap, char *out_buf, size_t out_cap)
{
	if (out_buf == NULL || out_cap < 256u) return -1;
	cam3ad_m3_diag_snapshot_t empty_snap;
	if (snap == NULL) {
		memset(&empty_snap, 0, sizeof(empty_snap));
		empty_snap.m3_ready = true;
		empty_snap.m4_ready = true;
		empty_snap.daemon_status = -1;
		snap = &empty_snap;
	}

#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	const bool neon_enabled = true;
	const uint32_t neon_kernels = 23u;
#else
	const bool neon_enabled = false;
	const uint32_t neon_kernels = 0u;
#endif
#if defined(__aarch64__)
	const char *arch_str = "arm64";
#elif defined(__x86_64__)
	const char *arch_str = "x86_64";
#else
	const char *arch_str = "unknown";
#endif

	char esc_lib[512];
	char esc_sock[512];
	m3_json_escape_str(snap->lib_dir ? snap->lib_dir : "", esc_lib, sizeof(esc_lib));
	m3_json_escape_str(snap->ipc_sock ? snap->ipc_sock : "", esc_sock, sizeof(esc_sock));

	const int max_workers = cam3ad_ocl_get_max_workers();
	const uint32_t resident_threads = cam3ad_ocl_job_pool_active_workers();
	const uint64_t svm_cache_bytes = cam3ad_ocl_svm_cache_bytes();
	const size_t ocl_kernels = cam3ad_stock_opencl_kernel_count();
	cam3ad_stock_opencl_stats_t ocl_st;
	cam3ad_stock_opencl_get_stats(&ocl_st);

	int n = snprintf(out_buf, out_cap,
	    "{\n"
	    "  \"schema\": \"nx789j.cam3ad.diag.v1\",\n"
	    "  \"readonly\": true,\n"
	    "  \"status\": 0,\n"
	    "  \"arch\": \"%s\",\n"
	    "  \"neon_enabled\": %s,\n"
	    "  \"neon_kernels\": %u,\n"
	    "  \"max_workers\": %d,\n"
	    "  \"job_pool_supported\": true,\n"
	    "  \"resident_threads\": %u,\n"
	    "  \"svm_cache_bytes\": %llu,\n"
	    "  \"ocl_kernels\": %zu,\n"
	    "  \"m3_ready\": %s,\n"
	    "  \"m4_ready\": %s,\n"
	    "  \"jetsam_soft_mb\": %u,\n"
	    "  \"jetsam_hard_mb\": %u,\n"
	    "  \"lib_dir\": \"%s\",\n"
	    "  \"stock_libs_present\": %u,\n"
	    "  \"stock_libs_checked\": %u,\n"
	    "  \"ipc_sock\": \"%s\",\n"
	    "  \"daemon_ping_ok\": %s,\n"
	    "  \"daemon_status\": %d,\n"
	    "  \"daemon_libs\": %u,\n"
	    "  \"daemon_awb\": %u,\n"
	    "  \"daemon_aec\": %u,\n"
	    "  \"daemon_pdlib\": %u,\n"
	    "  \"daemon_sessions\": %u,\n"
	    "  \"daemon_f3a\": %llu,\n"
	    "  \"daemon_fpd\": %llu,\n"
	    "  \"daemon_m3_status_ok\": %s,\n"
	    "  \"daemon_mfnr_ready\": %u,\n"
	    "  \"daemon_hdr_ready\": %u,\n"
	    "  \"daemon_udc_ready\": %u,\n"
	    "  \"daemon_cur_rss_kb\": %u,\n"
	    "  \"daemon_svm_live_kb\": %u,\n"
	    "  \"daemon_mf_shots\": %llu,\n"
	    "  \"jetsam_safe_mb\": %u,\n"
	    "  \"stock_so_default\": true,\n"
	    "  \"daemon_udc_frames\": %llu,\n"
	    "  \"daemon_svm_peak_kb\": %u,\n"
	    "  \"daemon_within_safe_jetsam\": %s,\n"
	    "  \"svm_phys_live_bytes\": %llu,\n"
	    "  \"svm_cache_hits\": %llu,\n"
	    "  \"svm_cache_misses\": %llu,\n"
	    "  \"svm_cache_evictions\": %llu,\n"
	    "  \"svm_cache_peak_bytes\": %llu,\n"
	    "  \"tflite_xnnpack_applied\": %llu,\n"
	    "  \"tflite_xnnpack_fallbacks\": %llu\n"
	    "}\n",
	    arch_str,
	    neon_enabled ? "true" : "false",
	    neon_kernels,
	    max_workers,
	    resident_threads,
	    (unsigned long long)svm_cache_bytes,
	    ocl_kernels,
	    snap->m3_ready ? "true" : "false",
	    snap->m4_ready ? "true" : "false",
	    CAM3AD_M3_JETSAM_SOFT_MB,
	    CAM3AD_M3_JETSAM_HARD_MB,
	    esc_lib,
	    snap->stock_libs_present,
	    snap->stock_libs_checked,
	    esc_sock,
	    snap->daemon_ping_ok ? "true" : "false",
	    snap->daemon_ping_ok ? snap->daemon_status : -1,
	    snap->daemon_ping_ok ? snap->daemon_libs : 0u,
	    snap->daemon_ping_ok ? snap->daemon_awb : 0u,
	    snap->daemon_ping_ok ? snap->daemon_aec : 0u,
	    snap->daemon_ping_ok ? snap->daemon_pdlib : 0u,
	    snap->daemon_ping_ok ? snap->daemon_sessions : 0u,
	    (unsigned long long)(snap->daemon_ping_ok ? snap->daemon_f3a : 0ULL),
	    (unsigned long long)(snap->daemon_ping_ok ? snap->daemon_fpd : 0ULL),
	    snap->daemon_m3_status_ok ? "true" : "false",
	    snap->daemon_m3_status_ok ? snap->daemon_m3.mfnr_ready : 0u,
	    snap->daemon_m3_status_ok ? snap->daemon_m3.hdr_ready : 0u,
	    snap->daemon_m3_status_ok ? snap->daemon_m3.udc_ready : 0u,
	    snap->daemon_m3_status_ok ? snap->daemon_m3.cur_rss_kb : 0u,
	    snap->daemon_m3_status_ok ? snap->daemon_m3.svm_live_kb : 0u,
	    (unsigned long long)(snap->daemon_m3_status_ok ? snap->daemon_m3.mf_shots_served : 0ULL),
	    CAM3AD_M3_JETSAM_SAFE_TARGET_MB,
	    (unsigned long long)(snap->daemon_m3_status_ok ? snap->daemon_m3.udc_frames_served : 0ULL),
	    snap->daemon_m3_status_ok ? snap->daemon_m3.svm_peak_kb : 0u,
	    (snap->daemon_m3_status_ok &&
	     snap->daemon_m3.cur_rss_kb <= CAM3AD_M3_JETSAM_SAFE_TARGET_MB * 1024u &&
	     snap->daemon_m3.svm_live_kb == 0u) ? "true" : "false",
	    (unsigned long long)ocl_st.svm_phys_live_bytes,
	    (unsigned long long)ocl_st.svm_cache_hits,
	    (unsigned long long)ocl_st.svm_cache_misses,
	    (unsigned long long)ocl_st.svm_cache_evictions,
	    (unsigned long long)ocl_st.svm_cache_peak_bytes,
	    (unsigned long long)ocl_st.tflite_xnnpack_delegates_applied,
	    (unsigned long long)ocl_st.tflite_xnnpack_fallbacks);
	if (n < 0 || (size_t)n >= out_cap) return -2;
	return n;
}

typedef struct {
	uint32_t magic;
	uint32_t version;
	uint32_t op;
	uint32_t payload_bytes;
} m3_diag_wire_hdr_t;

typedef struct {
	int32_t  status;
	uint32_t libs_loaded;
	uint32_t awb_ready;
	uint32_t aec_ready;
	uint32_t pdlib_ready;
	uint32_t sessions;
	uint64_t frames_3a;
	uint64_t frames_pd;
} m3_diag_wire_ping_t;

_Static_assert(sizeof(m3_diag_wire_hdr_t) == 16u, "m3_diag_wire_hdr_t must match cam3ad_msg_hdr_t (16 B)");
_Static_assert(sizeof(m3_diag_wire_ping_t) == 40u, "m3_diag_wire_ping_t must match cam3ad_ping_resp_t (40 B)");

static int
m3_diag_read_all(int fd, void *buf, size_t n)
{
	uint8_t *p = (uint8_t *)buf;
	while (n > 0u) {
		ssize_t r = read(fd, p, n);
		if (r <= 0) {
			if (r < 0 && errno == EINTR) continue;
			return -1;
		}
		p += (size_t)r;
		n -= (size_t)r;
	}
	return 0;
}

static int
m3_diag_write_all(int fd, const void *buf, size_t n)
{
	const uint8_t *p = (const uint8_t *)buf;
	while (n > 0u) {
#ifdef MSG_NOSIGNAL
		ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
#else
		ssize_t w = write(fd, p, n);
#endif
		if (w <= 0) {
			if (w < 0 && errno == EINTR) continue;
			return -1;
		}
		p += (size_t)w;
		n -= (size_t)w;
	}
	return 0;
}

static int
m3_diag_connect_ro_sock(const char *sock_path, long timeout_ms)
{
	if (sock_path == NULL || sock_path[0] == '\0') return -1;
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) return -1;
	struct timeval tv;
	tv.tv_sec = timeout_ms / 1000L;
	tv.tv_usec = (suseconds_t)((timeout_ms % 1000L) * 1000L);
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#ifdef SO_NOSIGPIPE
	int one = 1;
	(void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1u);
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

int
cam3ad_m3_probe_diag_json(const char *lib_dir, const char *sock_path, char *out_buf, size_t out_cap)
{
	/* Strictly read-only: only R_OK checks + read-only OP_PING / OP_M3_STATUS socket probes. */
	if (out_buf == NULL || out_cap < 256u) return -1;
	const char *ld = (lib_dir != NULL && lib_dir[0] != '\0') ? lib_dir : "/private/var/hakios/cam3a";
	const char *sp = (sock_path != NULL && sock_path[0] != '\0') ? sock_path : "/private/var/tmp/cam3ad.sock";

	static const char *const k_probe_libs[] = {
		"libcamxcoreutils.so",
		"com.qti.stats.awb.so",
		"com.qti.stats.aec.so",
		"com.qti.stats.pdlib.so",
		"libmfnr_network.so",
		"libdehaze_nvx.so",
	};
	const uint32_t n_probe = (uint32_t)(sizeof(k_probe_libs) / sizeof(k_probe_libs[0]));
	uint32_t n_present = 0u;
	for (uint32_t i = 0u; i < n_probe; i++) {
		char path[512];
		snprintf(path, sizeof(path), "%s/%s", ld, k_probe_libs[i]);
		if (access(path, R_OK) == 0) {
			n_present++;
		}
	}

	cam3ad_m3_diag_snapshot_t snap;
	memset(&snap, 0, sizeof(snap));
	snap.lib_dir = ld;
	snap.ipc_sock = sp;
	snap.stock_libs_present = n_present;
	snap.stock_libs_checked = n_probe;
	snap.m3_ready = (cam3ad_stock_opencl_kernel_count() >= 32u);
	snap.m4_ready = true;
	snap.daemon_status = -1;

	/* Best-effort read-only live daemon probe (OP_PING=1u + CAM3AD_OP_M3_STATUS=11u) */
	const uint32_t k_magic = 0x43334144u; /* "C3AD" */
	const uint32_t k_ver   = 1u;
	int fd = m3_diag_connect_ro_sock(sp, 500L);
	if (fd >= 0) {
		m3_diag_wire_hdr_t req = { k_magic, k_ver, 1u /* CAM3AD_OP_PING */, 0u };
		m3_diag_wire_hdr_t rh;
		m3_diag_wire_ping_t presp;
		if (m3_diag_write_all(fd, &req, sizeof(req)) == 0 &&
		    m3_diag_read_all(fd, &rh, sizeof(rh)) == 0 &&
		    rh.magic == k_magic && rh.payload_bytes == sizeof(presp) &&
		    m3_diag_read_all(fd, &presp, sizeof(presp)) == 0) {
			snap.daemon_ping_ok  = true;
			snap.daemon_status   = presp.status;
			snap.daemon_libs     = presp.libs_loaded;
			snap.daemon_awb      = presp.awb_ready;
			snap.daemon_aec      = presp.aec_ready;
			snap.daemon_pdlib    = presp.pdlib_ready;
			snap.daemon_sessions = presp.sessions;
			snap.daemon_f3a      = presp.frames_3a;
			snap.daemon_fpd      = presp.frames_pd;
		}
		close(fd);
	}
	fd = m3_diag_connect_ro_sock(sp, 500L);
	if (fd >= 0) {
		m3_diag_wire_hdr_t req = { k_magic, k_ver, CAM3AD_OP_M3_STATUS, 0u };
		m3_diag_wire_hdr_t rh;
		cam3ad_m3_status_resp_t mresp;
		if (m3_diag_write_all(fd, &req, sizeof(req)) == 0 &&
		    m3_diag_read_all(fd, &rh, sizeof(rh)) == 0 &&
		    rh.magic == k_magic && rh.payload_bytes == sizeof(mresp) &&
		    m3_diag_read_all(fd, &mresp, sizeof(mresp)) == 0) {
			snap.daemon_m3_status_ok = true;
			snap.daemon_m3 = mresp;
		}
		close(fd);
	}

	return cam3ad_m3_format_diag_json(&snap, out_buf, out_cap);
}

int
cam3ad_m3_format_ping_line(int32_t status, uint32_t libs, uint32_t awb, uint32_t aec,
                           uint32_t pdlib, uint32_t sessions, uint64_t f3a, uint64_t fpd,
                           char *out_buf, size_t out_cap)
{
	if (out_buf == NULL || out_cap < 128u) return -1;
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	const uint32_t neon_flag = 1u;
#else
	const uint32_t neon_flag = 0u;
#endif
	int n = snprintf(out_buf, out_cap,
	    "CAM3AD_PING_OK status=%d libs=%u awb=%u aec=%u pdlib=%u sessions=%u f3a=%llu fpd=%llu "
	    "neon=%u workers=%d job_pool=1 m3_ready=1 m4_ready=1 resident_threads=%u\n",
	    status, libs, awb, aec, pdlib, sessions,
	    (unsigned long long)f3a, (unsigned long long)fpd,
	    neon_flag, cam3ad_ocl_get_max_workers(), cam3ad_ocl_job_pool_active_workers());
	if (n < 0 || (size_t)n >= out_cap) return -2;
	return n;
}

/* ---- 5. Wave 24: 5-Frame MFSR Golden-RAW Offline E2E Replay Helpers ---- */

void
cam3ad_m3_replay_cfg_default(cam3ad_m3_replay_cfg_t *cfg)
{
	if (cfg == NULL) return;
	memset(cfg, 0, sizeof(*cfg));
	cfg->max_frames       = 5u;
	cfg->width            = 4096u;
	cfg->height           = 3072u;
	cfg->stride           = 5120u;
	cfg->bayer            = 0u; /* RGGB (OV50E40 Wide) */
	cfg->black_level      = 64u;
	cfg->white_level      = 1023u;
	cfg->camera_id        = 0u;
	cfg->out_format       = 4u; /* NV21 matching Stock io_ipe_p185 / --m4-hw-exec */
	cfg->night_mode          = false;
	cfg->require_stock_so    = true;
	cfg->skip_m4_isp         = false;
	cfg->warmup_frames       = 1u;
	cfg->ofe_tintless_warmup = 0u;
	cfg->mfnr_mode           = (uint32_t)CAM3AD_M3_MFNR_MODE_AUTO;
}

int
cam3ad_m3_replay_parse_raw10_list(const char *csv_list, cam3ad_m3_replay_cfg_t *cfg)
{
	if (csv_list == NULL || csv_list[0] == '\0' || cfg == NULL) {
		return -1;
	}
	cfg->num_frames = 0u;
	const char *p = csv_list;
	while (*p != '\0') {
		while (*p == ' ' || *p == '\t' || *p == ',') {
			if (*p == ',') return -2; /* reject empty comma segment */
			p++;
		}
		if (*p == '\0') break;
		const char *start = p;
		while (*p != '\0' && *p != ',') p++;
		const char *end = p;
		while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
		size_t len = (size_t)(end - start);
		if (len == 0u || len >= CAM3AD_M3_REPLAY_MAX_PATH) {
			cfg->num_frames = 0u;
			return -2;
		}
		if (cfg->num_frames >= CAM3AD_M3_MAX_TOTAL_FRAMES) {
			cfg->num_frames = 0u;
			return -3;
		}
		memcpy(cfg->frame_paths[cfg->num_frames], start, len);
		cfg->frame_paths[cfg->num_frames][len] = '\0';
		cfg->num_frames++;
		if (*p == ',') {
			p++;
			if (*p == '\0') {
				cfg->num_frames = 0u;
				return -2; /* trailing empty comma */
			}
		}
	}
	return (cfg->num_frames > 0u) ? (int)cfg->num_frames : -1;
}

static int
m3_replay_cmp_path(const void *a, const void *b)
{
	return strcmp((const char *)a, (const char *)b);
}

static bool
m3_replay_has_raw_suffix(const char *name)
{
	size_t n = strlen(name);
	if (n >= 4u && strcmp(name + n - 4u, ".bin") == 0) return true;
	if (n >= 6u && strcmp(name + n - 6u, ".raw10") == 0) return true;
	if (n >= 4u && strcmp(name + n - 4u, ".raw") == 0) return true;
	return false;
}

int
cam3ad_m3_replay_discover_raw10_dir(const char *dir_path, uint32_t max_frames,
                                    cam3ad_m3_replay_cfg_t *cfg)
{
	if (dir_path == NULL || dir_path[0] == '\0' || cfg == NULL) {
		return -1;
	}
	uint32_t cap = max_frames;
	if (cap == 0u) cap = cfg->max_frames ? cfg->max_frames : 5u;
	if (cap > CAM3AD_M3_MAX_TOTAL_FRAMES) cap = CAM3AD_M3_MAX_TOTAL_FRAMES;

	const uint32_t w = cfg->width ? cfg->width : 4096u;
	const uint32_t h = cfg->height ? cfg->height : 3072u;
	const uint32_t stride = cfg->stride ? cfg->stride : (((w * 5u / 4u) + 15u) & ~15u);
	const uint64_t expected_bytes = (uint64_t)stride * (uint64_t)h;
	if (expected_bytes == 0ULL) return -2;

	DIR *dp = opendir(dir_path);
	if (dp == NULL) return -3;

	enum { M3_DIR_SCAN_CAP = 64 };
	char (*cands)[CAM3AD_M3_REPLAY_MAX_PATH] =
	    (char (*)[CAM3AD_M3_REPLAY_MAX_PATH])calloc(M3_DIR_SCAN_CAP, sizeof(*cands));
	if (cands == NULL) {
		closedir(dp);
		return -4;
	}

	uint32_t found = 0u;
	struct dirent *de = NULL;
	while ((de = readdir(dp)) != NULL) {
		const char *nm = de->d_name;
		if (nm[0] == '.') continue;
		if (strncmp(nm, "io_ipe_", 7) == 0) continue; /* never mis-pick IPE NV21 outputs */
		if (!m3_replay_has_raw_suffix(nm)) continue;

		char full[CAM3AD_M3_REPLAY_MAX_PATH];
		int pn = snprintf(full, sizeof(full), "%s/%s", dir_path, nm);
		if (pn <= 0 || (size_t)pn >= sizeof(full)) continue;

		struct stat sb;
		if (stat(full, &sb) != 0 || !S_ISREG(sb.st_mode)) continue;
		if ((uint64_t)sb.st_size != expected_bytes) continue;

		if (found < M3_DIR_SCAN_CAP) {
			memcpy(cands[found], full, (size_t)pn + 1u);
			found++;
		}
	}
	closedir(dp);

	if (found == 0u) {
		free(cands);
		cfg->num_frames = 0u;
		return -5;
	}

	qsort(cands, found, sizeof(cands[0]), m3_replay_cmp_path);
	uint32_t take = (found < cap) ? found : cap;
	for (uint32_t i = 0u; i < take; i++) {
		memcpy(cfg->frame_paths[i], cands[i], CAM3AD_M3_REPLAY_MAX_PATH);
	}
	cfg->num_frames = take;
	free(cands);
	return (int)take;
}

int
cam3ad_m3_replay_build_req(const cam3ad_m3_replay_cfg_t *cfg,
                           uint64_t exp_time_ns, float sensor_gain, float digital_gain,
                           float lux_index, float cct, float wb_r, float wb_g, float wb_b,
                           float adrc_gain, cam3ad_m3_mf_req_t *out_req)
{
	if (cfg == NULL || out_req == NULL || cfg->num_frames == 0u ||
	    cfg->num_frames > CAM3AD_M3_MAX_TOTAL_FRAMES) {
		return -1;
	}
	const uint32_t w = cfg->width ? cfg->width : 4096u;
	const uint32_t h = cfg->height ? cfg->height : 3072u;
	const uint32_t stride = cfg->stride ? cfg->stride : (((w * 5u / 4u) + 15u) & ~15u);
	if (w < 64u || h < 64u || (w & 7u) != 0u || (h & 7u) != 0u ||
	    stride < ((w * 5u + 3u) / 4u)) {
		return -2;
	}
	const uint64_t slot_bytes64 = (uint64_t)stride * (uint64_t)h;
	const uint64_t total64 = slot_bytes64 * (uint64_t)cfg->num_frames;
	if (slot_bytes64 == 0ULL || total64 > (uint64_t)UINT32_MAX) {
		return -3;
	}

	const uint64_t exp_ns = (exp_time_ns >= 10000ULL) ? exp_time_ns : 50000000ULL;
	const float gain = (isfinite(sensor_gain) && sensor_gain >= 1.0f && sensor_gain <= 128.0f)
	    ? sensor_gain : 15.747744f;
	const float dgain = (isfinite(digital_gain) && digital_gain >= 1.0f && digital_gain <= 16.0f)
	    ? digital_gain : 1.0f;
	const float lux = (isfinite(lux_index) && lux_index >= 1.0f && lux_index <= 800.0f)
	    ? lux_index : 347.241913f;
	const float cct_v = (isfinite(cct) && cct >= 1500.0f && cct <= 15000.0f) ? cct : 4385.0f;
	const float wr = (isfinite(wb_r) && wb_r >= 0.5f && wb_r <= 8.0f) ? wb_r : 2.090427f;
	const float wg = (isfinite(wb_g) && wb_g >= 0.5f && wb_g <= 4.0f) ? wb_g : 1.0f;
	const float wb = (isfinite(wb_b) && wb_b >= 0.5f && wb_b <= 8.0f) ? wb_b : 2.122002f;
	const float adrc = (isfinite(adrc_gain) && adrc_gain >= 1.0f && adrc_gain <= 8.0f)
	    ? adrc_gain : 1.014889f;
	const int32_t iso = (int32_t)lroundf(gain * 100.0f);

	memset(out_req, 0, sizeof(*out_req));
	out_req->frame_id        = 1ULL;
	out_req->camera_id       = cfg->camera_id;
	out_req->route           = (cfg->num_frames >= 2u)
	    ? (uint32_t)CAM3AD_M3_ROUTE_STAGE2_MFNR
	    : (uint32_t)CAM3AD_M3_ROUTE_BYPASS_1F;
	out_req->width           = w;
	out_req->height          = h;
	out_req->stride          = stride;
	out_req->bayer           = cfg->bayer & 3u;
	out_req->black_level     = (cfg->black_level <= 255u) ? cfg->black_level : 64u;
	out_req->white_level     = (cfg->white_level >= 256u && cfg->white_level <= 65535u)
	    ? cfg->white_level : 1023u;
	out_req->num_normal      = cfg->num_frames;
	out_req->num_short       = 0u;
	out_req->total_shm_bytes = (uint32_t)total64;
	out_req->flags           = 0u;
	if (cfg->out_format == 4u) out_req->flags |= CAM3AD_M3_MF_F_NV21_OUT;
	if (cfg->night_mode)       out_req->flags |= CAM3AD_M3_MF_F_NIGHT_MODE;
	if (cfg->skip_m4_isp)      out_req->flags |= CAM3AD_M3_MF_F_SKIP_M4_ISP;
	if (cfg->camera_id == 30u) out_req->flags |= CAM3AD_M3_MF_F_ISZ_2X;
	out_req->lux_index       = lux;
	out_req->cct             = cct_v;
	out_req->wb_r            = wr;
	out_req->wb_g            = wg;
	out_req->wb_b            = wb;
	out_req->adrc_gain       = adrc;
	out_req->hdr_gain        = 1.0f;
	out_req->zoom_ratio      = (cfg->camera_id == 30u) ? 2.0f : 1.0f;

	for (uint32_t i = 0u; i < cfg->num_frames; i++) {
		out_req->slots[i].shm_offset   = (uint32_t)((uint64_t)i * slot_bytes64);
		out_req->slots[i].byte_length  = (uint32_t)slot_bytes64;
		out_req->slots[i].exp_time_ns  = exp_ns;
		out_req->slots[i].sensor_gain  = gain;
		out_req->slots[i].digital_gain = dgain;
		out_req->slots[i].iso          = (iso >= 50) ? iso : 100;
		out_req->slots[i].is_short     = 0u;
	}
	return 0;
}

bool
cam3ad_m3_replay_verify_stock_so_gate(const cam3ad_m3_replay_cfg_t *cfg,
                                      const cam3ad_m3_mf_resp_t *resp,
                                      uint32_t svm_live_kb)
{
	if (cfg == NULL || resp == NULL || resp->status != 0) {
		return false;
	}
	if (svm_live_kb != 0u) {
		return false;
	}
	if (cfg->num_frames >= 2u) {
		if ((resp->resp_flags & CAM3AD_M3_RESP_F_ZERO_SVM_LEAK) == 0u) {
			return false;
		}
		if (cfg->require_stock_so) {
			if ((resp->resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) == 0u ||
			    (resp->resp_flags & CAM3AD_M3_RESP_F_STOCK_SO_FAILED) != 0u) {
				return false;
			}
		}
	}
	return true;
}

int
cam3ad_m3_replay_format_summary(bool pass, const cam3ad_m3_replay_cfg_t *cfg,
                                const cam3ad_m3_mf_resp_t *resp, int32_t stock_so_init_rc,
                                uint32_t svm_live_kb, uint32_t rss_kb, bool out_written,
                                char *out_buf, size_t out_cap)
{
	if (cfg == NULL || resp == NULL || out_buf == NULL || out_cap < 160u) {
		return -1;
	}
	const uint32_t used_so  = ((resp->resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) != 0u) ? 1u : 0u;
	const uint32_t used_ocl = ((resp->resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_OCL) != 0u) ? 1u : 0u;
	const char *mfnr_mode_str = ((resp->resp_flags & CAM3AD_M3_RESP_F_MFNR_ALIGN_ONLY) != 0u)
	    ? "align"
	    : cam3ad_m3_mfnr_mode_name(cam3ad_m3_resolve_mfnr_mode(cfg->mfnr_mode));
	const uint32_t eff_warmup = (cfg->ofe_tintless_warmup > 0u)
	    ? cfg->ofe_tintless_warmup
	    : ((cfg->warmup_frames > 0u) ? cfg->warmup_frames : 1u);
	const char *fmt_str = cfg->skip_m4_isp ? "raw10" : ((resp->out_format == 3u) ? "nv12" : "nv21");
	const double m3_ms = (double)(resp->m3_unpack_us + resp->m3_algo_us + resp->m3_pack_us) / 1000.0;
	const double m4_ms = (double)resp->m4_isp_us / 1000.0;
	const double tot_ms = (double)resp->total_us / 1000.0;
	int n = snprintf(out_buf, out_cap,
	    "%s N=%u+%u route=%u status=%d stock_so=%u ocl=%u stock_so_init_rc=%d "
	    "flags=%#x fmt=%s out=%uB svm_live=%uKB svm_peak=%uKB rss=%uKB "
	    "snr=+%.2fdB m3_ms=%.1f m4_ms=%.1f tot_ms=%.1f out_written=%d mfnr_mode=%s warmup=%u\n",
	    pass ? "CAM3AD_M3_M4_REPLAY_PASS" : "CAM3AD_M3_M4_REPLAY_FAIL",
	    resp->normal_used, resp->short_used, resp->route_used, resp->status,
	    used_so, used_ocl, stock_so_init_rc, resp->resp_flags, fmt_str, resp->out_bytes,
	    svm_live_kb, resp->m3_svm_peak_kb, rss_kb,
	    resp->m3_snr_gain_db, m3_ms, m4_ms, tot_ms, out_written ? 1 : 0,
	    mfnr_mode_str, eff_warmup);
	if (n < 0 || (size_t)n >= out_cap) return -2;
	return n;
}
