// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * cam3ad_udc_dehaze.h — Native Stock libdehaze_nvx.so wrapper for NX789J OV16A1Q UDC front camera.
 *
 * Wraps genuine Stock libdehaze_nvx.so (100% pure CPU, zero OpenCL/DSP dependencies):
 *   - dehaze_for_nvx_with_roi       (contiguous NV12/NV21 buffer, in-place safe)
 *   - dehaze_for_nvx_plane_with_roi (split Y + interleaved UV/VU planes, in-place safe)
 *
 * Preserves Stock OV16A1Q UDC presets verified from libcamxudceffectenhance.so:
 *   - FULL (udcMode==1): sat_max_strength=1.00f, roi_reserve_strength=0.85f, manual_add_strength=0.00f
 *   - FAST (udcMode==2): sat_max_strength=1.00f, roi_reserve_strength=1.00f, manual_add_strength=0.00f
 */
#ifndef CAM3AD_UDC_DEHAZE_H
#define CAM3AD_UDC_DEHAZE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "bionic_elf.h"
#include "cam3ad_m3_m4_fusion.h"
#include "cam3ad_stock_opencl_shim.h"
#include "nx789j_stock_algo_c_abi.h"

#define CAM3AD_UDC_DEHAZE_MAX_DIM 8192

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
	CAM3AD_UDC_DEHAZE_PRESET_FULL = 1, /* (1.00f, 0.85f, 0.00f) */
	CAM3AD_UDC_DEHAZE_PRESET_FAST = 2, /* (1.00f, 1.00f, 0.00f) */
} cam3ad_udc_dehaze_preset_t;

typedef struct {
	float sat_max_strength;
	float roi_reserve_strength;
	float manual_add_strength;
} cam3ad_udc_dehaze_params_t;

typedef struct {
	nx_dehaze_nvx_with_roi_fn       nvx_with_roi;
	nx_dehaze_nvx_plane_with_roi_fn nvx_plane_with_roi;
} cam3ad_udc_dehaze_ops_t;

typedef struct {
	bool                     initialized;
	bool                     using_mock;
	bionic_elf_module_t     *mod_dehaze;
	cam3ad_udc_dehaze_ops_t  ops;
	uint64_t                 frames_processed;
	uint64_t                 inplace_frames;
	uint64_t                 roi_frames;
	int32_t                  last_init_rc;
	uint32_t                 unres_dehaze;
	uint64_t                 plane_frames;
	uint64_t                 error_frames;
} cam3ad_udc_dehaze_ctx_t;

void cam3ad_udc_dehaze_preset_params(cam3ad_udc_dehaze_preset_t preset,
                                     cam3ad_udc_dehaze_params_t *out_params);

/* Load real Stock libdehaze_nvx.so (0 UNDEFs) and resolve dehaze_for_nvx*_with_roi */
int  cam3ad_udc_dehaze_init(cam3ad_udc_dehaze_ctx_t *ctx, bionic_elf_ctx_t *elf);

/* Initialize with mock ops for host x86_64 ASan+LSan+UBSan tests */
int  cam3ad_udc_dehaze_init_with_ops(cam3ad_udc_dehaze_ctx_t *ctx,
                                     const cam3ad_udc_dehaze_ops_t *ops);

/* Process contiguous NV12/NV21 frame (in-place safe: out_nvx may equal in_nvx).
 * Passing roi==NULL automatically supplies Stock {-1, -1, -1, -1} whole-frame sentinel. */
int  cam3ad_udc_dehaze_process_nvx(cam3ad_udc_dehaze_ctx_t *ctx,
                                   uint8_t *in_nvx, uint8_t *out_nvx,
                                   int32_t width, int32_t height,
                                   const nx_dehaze_roi_t *roi,
                                   const cam3ad_udc_dehaze_params_t *params);

/* Process split Y + UV/VU planes (in-place safe: out_y/out_uv may alias in_y/in_uv). */
int  cam3ad_udc_dehaze_process_planes(cam3ad_udc_dehaze_ctx_t *ctx,
                                      uint8_t *in_y, uint8_t *in_uv,
                                      uint8_t *out_y, uint8_t *out_uv,
                                      int32_t width, int32_t height,
                                      const nx_dehaze_roi_t *roi,
                                      const cam3ad_udc_dehaze_params_t *params);

/* Canonical CAM3AD_OP_UDC_DEHAZE (op=9) server executor: validates bounds/params/Jetsam,
 * invokes genuine Stock dehaze_for_nvx_plane_with_roi in-place on tight Y + UV SHM planes,
 * enforces used_stock_so==1 ONLY for real non-mock Stock .so, and logs non-silent WARNs. */
int  cam3ad_udc_dehaze_exec_req(cam3ad_udc_dehaze_ctx_t *ctx,
                                const cam3ad_udc_dehaze_req_t *req,
                                uint8_t *shm_buf, size_t shm_cap,
                                uint32_t cur_rss_kb,
                                cam3ad_udc_dehaze_resp_t *resp);

void cam3ad_udc_dehaze_destroy(cam3ad_udc_dehaze_ctx_t *ctx);

/* ---- v57 Stage B Front UDC OV16A1Q RAW Neural Denoise (Stock FT 256/959 + TFLite 608/528) ---- */

#define CAM3AD_UDC_STAGEB_TILE_608        608u
#define CAM3AD_UDC_STAGEB_TILE_528        528u
#define CAM3AD_UDC_STAGEB_MAX_GRID        8u
#define CAM3AD_UDC_STAGEB_DEFAULT_RATIO   0.90f /* Stock OV16A1Q underdisplay XML min_net_ratio */
#define CAM3AD_UDC_STAGEB_NUM_THREADS     4

typedef int (*cam3ad_udc_stageb_tile_fn)(void *user_ctx,
                                         const float *in_tile_z,
                                         float *out_tile_residual,
                                         uint32_t tile_size);

typedef struct {
	uint32_t tile_size;
	uint32_t tiles_run;
	float    noise_before_dn;
	float    noise_after_dn;
	float    snr_gain_db;
	bool     used_stock_tflite;
	bool     used_xnnpack;
} cam3ad_udc_stageb_stats_t;

typedef struct {
	void *(*model_create)(const void *model_data, size_t model_size);
	void  (*model_delete)(void *model);
	void *(*opts_create)(void);
	void  (*opts_set_threads)(void *opts, int32_t num_threads);
	void  (*opts_delete)(void *opts);
	void *(*interp_create)(const void *model, const void *opts);
	void  (*interp_delete)(void *interp);
	int32_t (*interp_alloc)(void *interp);
	void *(*interp_get_in)(const void *interp, int32_t idx);
	const void *(*interp_get_out)(const void *interp, int32_t idx);
	int32_t (*interp_invoke)(void *interp);
	size_t (*tensor_bytes)(const void *tensor);
	int32_t (*tensor_copy_from)(void *tensor, const void *src, size_t bytes);
	int32_t (*tensor_copy_to)(const void *tensor, void *dst, size_t bytes);
	/* Wave 21: genuine Stock TfLiteXNNPackDelegate C API (eliminates CPU ref im2col & ~4-5x faster NEON) */
	cam3ad_tflite_xnnpack_options_t (*xnn_opts_default)(void);
	void *(*xnn_create)(const cam3ad_tflite_xnnpack_options_t *options);
	void  (*xnn_delete)(void *delegate);
	int32_t (*interp_modify_graph)(void *interp, void *delegate);
} cam3ad_udc_tflite_api_t;

typedef struct {
	bool                      initialized;
	bool                      using_mock;
	bool                      using_mock_tflite;
	uint32_t                  tile_size;     /* 608 (preferred 2x2=4 tiles) or 528 (3x2=6 tiles) */
	bionic_elf_module_t      *mod_tflite;
	bionic_elf_module_t      *mod_model;
	const uint8_t            *model_data;
	size_t                    model_size;
	cam3ad_udc_tflite_api_t   tfl;
	cam3ad_udc_stageb_tile_fn mock_tile_fn;
	void                     *mock_user_ctx;
	uint64_t                  frames_processed;
	uint64_t                  xnnpack_applied;
	uint64_t                  xnnpack_fallbacks;
} cam3ad_udc_stageb_ctx_t;

/* Stock OV16A1Q underdisplay XML noise model (camera_id=1, max_analog_iso=1550 with digital scaling) */
void cam3ad_udc_stageb_noise_params(int32_t iso, float *k_cam_out, float *sig2_cam_out);

/* Exact Stock Freeman-Tukey 256/959 VST forward & inverse (libmfnr_network.so @0x91ce78..0x91d594) */
float cam3ad_udc_stageb_ft_fwd(float x_dn, float kr, float q);
float cam3ad_udc_stageb_ft_inv(float z_hat, float kr, float q);

/* Compute overlapping tile grid coordinates covering [qw x qh] Bayer quads with [tile_size x tile_size] */
int cam3ad_udc_stageb_compute_tile_grid(uint32_t qw, uint32_t qh, uint32_t tile_size,
                                        uint32_t *nx_out, uint32_t *ny_out,
                                        uint32_t xs_out[CAM3AD_UDC_STAGEB_MAX_GRID],
                                        uint32_t ys_out[CAM3AD_UDC_STAGEB_MAX_GRID]);

/* Initialize real Stock libtensorflowlite_jni.so + denoised_{608_608,528_528}.so via bionic_elf */
int cam3ad_udc_stageb_init(cam3ad_udc_stageb_ctx_t *ctx, bionic_elf_ctx_t *elf, bool prefer_528);

/* Initialize with host-testable tile inference callback (ASan+LSan+UBSan safe on x86_64) */
int cam3ad_udc_stageb_init_with_ops(cam3ad_udc_stageb_ctx_t *ctx, uint32_t tile_size,
                                    cam3ad_udc_stageb_tile_fn tile_fn, void *user_ctx);

/* Initialize with host-testable Stock TFLite + XNNPACK C API ops (exercises real delegate lifecycle on x86_64) */
int cam3ad_udc_stageb_init_with_tflite_api(cam3ad_udc_stageb_ctx_t *ctx, uint32_t tile_size,
                                           const cam3ad_udc_tflite_api_t *tfl_api,
                                           const uint8_t *model_data, size_t model_size);

/* Run Stage B RAW neural denoise in-place on packed MIPI RAW10 (e.g. OV16A1Q 2304x1728 BGGR) */
int cam3ad_udc_stageb_process_raw10(cam3ad_udc_stageb_ctx_t *ctx,
                                    uint8_t *raw10_inout,
                                    uint32_t width, uint32_t height, uint32_t stride,
                                    uint32_t bayer, uint32_t black_level, uint32_t white_level,
                                    int32_t iso, float min_net_ratio,
                                    cam3ad_udc_stageb_stats_t *stats_out);

void cam3ad_udc_stageb_destroy(cam3ad_udc_stageb_ctx_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* CAM3AD_UDC_DEHAZE_H */
