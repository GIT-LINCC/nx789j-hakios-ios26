// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Adreno 830 Vulkan Compute ISP acceleration (userland/camera_isp_gpu.c).
 * Offloads RAW10 -> NV12 preview/video and 12.2MP 5x5 Malvar-He-Cutler still demosaic +
 * edge-preserving denoise/USM enhancement to Turnip (/redwood/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib).
 * Falls back transparently to CPU NEON on any unsupported geometry, kill-switch (gpu_isp=0 /
 * REDWOOD_GPU_ISP=0), or Vulkan error.
 */
#ifndef CAMERA_ISP_GPU_H
#define CAMERA_ISP_GPU_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "camera_isp.h"

/* std140 UBO shared verbatim with userland/shaders/isp_*.comp (3664 bytes). */
struct isp_gpu_params {
	uint32_t raw_w;
	uint32_t raw_h;
	uint32_t raw_stride;
	uint32_t black;

	uint32_t bayer;
	uint32_t out_w;
	uint32_t out_h;
	uint32_t y_stride_u32;

	uint32_t uv_stride_u32;
	uint32_t video_range;
	uint32_t rot_mode;      /* 0=0deg, 1=90CW, 2=180/turned, 3=270CW */
	uint32_t lsc_on;

	float    crop_x0;
	float    crop_y0;
	float    step_x;
	float    step_y;

	float    m0[4];         /* m0[0..2] = row0, m0[3] = drc */
	float    m1[4];         /* m1[0..2] = row1, m1[3] = eff_gain */
	float    m2[4];         /* m2[0..2] = row2, m2[3] = reserved */

	int32_t  cth;
	int32_t  coring;
	int32_t  dn_q8;
	int32_t  usm_q8;

	float    lsc[LSC_H * LSC_W][4];
};

/* Populate std140 UBO from struct isp + frame metadata (also unit-tested on host). */
bool isp_gpu_fill_params(struct isp_gpu_params *p, const struct isp *isp,
    const struct redwood_camera_frame *f, uint32_t out_w, uint32_t out_h,
    size_t y_stride, size_t uv_stride, bool video_range, bool still);

/*
 * Attempt GPU-accelerated RAW10 -> NV12 render (including still denoise/USM when still=true).
 * Returns true if the output NV12 planes have been completely rendered by Adreno 830 GPU,
 * or false to instruct the caller to run the CPU NEON path.
 */
bool isp_gpu_render_nv12(const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *raw, uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, bool still, double *gpu_ms_out);

/* Optional clean release of GPU resources (safe to call even if never initialized). */
void isp_gpu_shutdown(void);

#endif /* CAMERA_ISP_GPU_H */
