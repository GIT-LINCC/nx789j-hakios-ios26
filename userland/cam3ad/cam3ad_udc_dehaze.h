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
#include "nx789j_stock_algo_c_abi.h"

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

void cam3ad_udc_dehaze_destroy(cam3ad_udc_dehaze_ctx_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* CAM3AD_UDC_DEHAZE_H */
