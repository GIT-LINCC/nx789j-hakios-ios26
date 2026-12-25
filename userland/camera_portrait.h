// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * camera_portrait.h - Real subject/person segmentation, Fast Guided Filter matte
 * refinement, and foreground-excluded optical circular-disk bokeh for NX789J.
 *
 * Architecture (verified on 23G90 Vision.framework disassembly + cameracaptured Path B1):
 *   Tier 1 (iOS runtime): dlopen Vision.framework VNGeneratePersonSegmentationRequest
 *     strictly pinned to CPU (usesCPUOnly=YES + MLCPUComputeDevice on VNComputeStageMain),
 *     Balanced(1) for stills -> Fast(2) fallback / preview, inside a dedicated private
 *     VNSession with releaseCachedResources to prevent permanent Jetsam RSS bloat.
 *     (Never uses Accurate/LearnedMattingTiled or VNGenerateForegroundInstanceMaskRequest
 *      which require GPU/ANE and are blocked by Path B1 Metal block in cameracaptured.)
 *   Tier 2 (Pure C fallback / non-human foreground): Focus-anchored Geodesic color/luma
 *     foreground segmentation (O(N) multi-pass minimum-barrier geodesic distance transform
 *     with border appearance clustering & separation sanity gate).
 *   Tier 3 (Flat / ambiguous scene or kill-switch): Graceful focus-ellipse fallback.
 *
 *   Unified Rendering:
 *     - Fast Guided Filter (He & Sun) edge-aware matte refinement at working resolution
 *       evaluated at full NV12 resolution for 1-pixel hair/contour lock.
 *     - Foreground-excluded normalized convolution (pre-multiplied background weights = 0
 *       on foreground skin/hair -> mathematically zero foreground color spill into halo).
 *     - Two-layer circular aperture disk bokeh (B_mid + B_far) with highlight specular
 *       preservation and conservative 2x2 NV12 UV chroma foreground protection.
 *
 * Instant Kill-Switch:
 *   REDWOOD_PORTRAIT_SEG=0 or /private/var/tmp/redwood_portrait_seg_off -> returns false
 *   so camera_isp.c runs its legacy focus-ellipse path immediately.
 */

#ifndef REDWOOD_CAMERA_PORTRAIT_H
#define REDWOOD_CAMERA_PORTRAIT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Wave 13/14 Jetsam & memory-boundary upper caps (0 OOB, 0 uint32 wrap, peak < 368 MiB). */
#define CAM_PORTRAIT_MAX_DIM          16384u
#define CAM_PORTRAIT_MAX_MASK_DIM     4096u
#define CAM_PORTRAIT_MAX_GUIDE_DIM    2048u
#define CAM_PORTRAIT_MAX_GUIDE_PIXELS (1024u * 1024u) /* <=80 MiB max for 20-plane YCbCr guided filter */
#define CAM_PORTRAIT_MAX_GEODESIC_DIM 1024u
#define CAM_PORTRAIT_MAX_DISK_TAPS    81u

enum camera_portrait_backend {
	CAM_PORTRAIT_BACKEND_NONE            = 0,
	CAM_PORTRAIT_BACKEND_VISION_BALANCED = 1,
	CAM_PORTRAIT_BACKEND_VISION_FAST     = 2,
	CAM_PORTRAIT_BACKEND_GEODESIC        = 3,
	CAM_PORTRAIT_BACKEND_ELLIPSE         = 4,
	CAM_PORTRAIT_BACKEND_CUSTOM_MASK     = 5,
};

struct camera_portrait_stats {
	enum camera_portrait_backend last_backend;
	uint32_t frames_total;
	uint32_t frames_vision_ok;
	uint32_t frames_geodesic_ok;
	uint32_t frames_ellipse_fallback;
	uint32_t frames_custom_mask;
	uint32_t vision_errors;
	float    last_fg_ratio;
	float    last_sep_score;
	uint32_t last_seg_us;
	uint32_t last_refine_us;
	uint32_t last_bokeh_us;
};

/* Wave 15: Lock-free atomic scratch memory & Jetsam peak telemetry (TSan-clean). */
struct camera_portrait_mem_stats {
	uint64_t live_bytes;      /* currently resident portrait scratch/cache bytes (0 when idle) */
	uint64_t peak_bytes;      /* high-water mark since init or last reset */
	uint64_t alloc_calls;     /* successful tracked heap allocations */
	uint64_t free_calls;      /* tracked heap frees */
	uint32_t active_renders;  /* concurrent bokeh renders currently executing */
	uint32_t oom_fallbacks;   /* graceful OOM / allocation fallback count */
};

/* Returns false when REDWOOD_PORTRAIT_SEG=0 or /private/var/tmp/redwood_portrait_seg_off exists. */
bool camera_portrait_seg_enabled(void);

/*
 * Main production entry point (strong symbol overriding weak fallback in camera_isp.c).
 * Returns true if the frame was processed in-place; returns false if disabled or invalid
 * so the caller can gracefully run the legacy focus-ellipse fallback.
 */
bool camera_portrait_apply_nv12(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, float focus_cx, float focus_cy, float strength);

/*
 * Applies Fast Guided Filter matte refinement (optional) + foreground-excluded two-layer
 * optical circular-disk bokeh using an explicit coarse foreground alpha matte
 * (0 = background, 255 = foreground).
 */
bool camera_portrait_apply_with_mask_nv12(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, const uint8_t *coarse_mask, uint32_t mask_w, uint32_t mask_h,
    float focus_cx, float focus_cy, float strength, bool refine_guided);

/*
 * Pure-C focus-anchored geodesic foreground segmenter (Tier 2).
 * Populates out_mask (mask_w * mask_h, 0=BG..255=FG) and returns true if a separable
 * foreground subject anchored at (focus_cx, focus_cy) is detected.
 */
bool camera_portrait_segment_geodesic_nv12(const uint8_t *y, size_t y_stride,
    const uint8_t *uv, size_t uv_stride, uint32_t width, uint32_t height,
    float focus_cx, float focus_cy, uint8_t *out_mask, uint32_t mask_w, uint32_t mask_h,
    float *fg_ratio_out, float *sep_score_out);

/*
 * Fast Guided Filter (He & Sun) producing linear matte coefficients (out_a, out_b) on a
 * (gw * gh) grid such that full-res alpha(x,y) = clamp(A(x,y) * (Y_full/255) + B(x,y), 0, 1).
 */
void camera_portrait_refine_guided_matte(const uint8_t *guide_y, uint32_t gw, uint32_t gh,
    const uint8_t *coarse_mask, uint32_t mw, uint32_t mh,
    float *out_a, float *out_b, uint32_t radius, float eps);

/*
 * 3-Channel YCbCr Color Guided Filter (He et al. TPAMI 2013 Eq. 19-21): solves exact 3x3
 * SPD local color covariance so BOTH luma edges (hair/glasses) AND iso-luma color contours
 * (blue shirt vs green foliage, warm skin vs mid-gray wall) snap cleanly to full-res edges.
 * Full-res evaluation: alpha = clamp(ay*(Y/255) + au*((U-128)/255) + av*((V-128)/255) + b, 0, 1).
 */
void camera_portrait_refine_guided_matte_ycbcr(const uint8_t *guide_y, const uint8_t *guide_u,
    const uint8_t *guide_v, uint32_t gw, uint32_t gh,
    const uint8_t *coarse_mask, uint32_t mw, uint32_t mh,
    float *out_ay, float *out_au, float *out_av, float *out_b,
    uint32_t radius, float eps);

/* Releases cached Vision VNSession resources & temporal preview mask buffers. */
void camera_portrait_release_resources(void);

/* Wave 16: Flush stale temporal preview mask & circuit-breaker state on cross-sensor switch
 * (e.g. 0.5x UW <-> 1x Wide <-> 2x ISZ <-> Front UDC sharing identical preview dimensions). */
void camera_portrait_on_sensor_switch(uint32_t new_sensor);
uint32_t camera_portrait_get_sensor_switch_count(void);

/* Configure bounded worker thread count (0 = auto up to 4 join-before-return threads; 1..4 = explicit). */
void camera_portrait_set_threads(uint32_t max_threads);
uint32_t camera_portrait_get_threads(void);

/* Wave 17: Configurable lock-free burst scratch memory budget ceiling (default 64 MiB). */
#define CAM_PORTRAIT_DEFAULT_MEM_BUDGET_BYTES (64ULL * 1024ULL * 1024ULL)

void     camera_portrait_set_mem_budget(uint64_t max_bytes);
uint64_t camera_portrait_get_mem_budget(void);

/* Diagnostic stats & memory telemetry helpers (thread-safe). */
void camera_portrait_get_stats(struct camera_portrait_stats *out);
void camera_portrait_reset_stats(void);
void camera_portrait_get_mem_stats(struct camera_portrait_mem_stats *out);
void camera_portrait_reset_mem_stats(void);

#ifdef __cplusplus
}
#endif

#endif /* REDWOOD_CAMERA_PORTRAIT_H */
