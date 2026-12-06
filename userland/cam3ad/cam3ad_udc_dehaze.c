/*
 * cam3ad_udc_dehaze.c — Native Stock libdehaze_nvx.so wrapper for NX789J OV16A1Q UDC front camera.
 */
#include "cam3ad_udc_dehaze.h"

#include <string.h>

void
cam3ad_udc_dehaze_preset_params(cam3ad_udc_dehaze_preset_t preset,
                                cam3ad_udc_dehaze_params_t *out_params)
{
	if (out_params == NULL) return;
	if (preset == CAM3AD_UDC_DEHAZE_PRESET_FAST) {
		out_params->sat_max_strength     = NX_DEHAZE_UDC_ONLY_SAT_MAX_STRENGTH;
		out_params->roi_reserve_strength = NX_DEHAZE_UDC_ONLY_ROI_RESERVE_STRENGTH;
		out_params->manual_add_strength  = NX_DEHAZE_UDC_ONLY_MANUAL_ADD_STRENGTH;
	} else {
		out_params->sat_max_strength     = NX_DEHAZE_UDC_FULL_SAT_MAX_STRENGTH;
		out_params->roi_reserve_strength = NX_DEHAZE_UDC_FULL_ROI_RESERVE_STRENGTH;
		out_params->manual_add_strength  = NX_DEHAZE_UDC_FULL_MANUAL_ADD_STRENGTH;
	}
}

int
cam3ad_udc_dehaze_init(cam3ad_udc_dehaze_ctx_t *ctx, bionic_elf_ctx_t *elf)
{
	if (ctx == NULL || elf == NULL) return -1;
	memset(ctx, 0, sizeof(*ctx));
	ctx->mod_dehaze = bionic_elf_load(elf, "libdehaze_nvx.so");
	if (ctx->mod_dehaze == NULL || ctx->mod_dehaze->unresolved_count != 0u) {
		return -2;
	}
	ctx->ops.nvx_with_roi =
	    (nx_dehaze_nvx_with_roi_fn)(uintptr_t)bionic_elf_sym(ctx->mod_dehaze, NX_DEHAZE_SYM_NVX_WITH_ROI);
	ctx->ops.nvx_plane_with_roi =
	    (nx_dehaze_nvx_plane_with_roi_fn)(uintptr_t)bionic_elf_sym(ctx->mod_dehaze, NX_DEHAZE_SYM_NVX_PLANE_WITH_ROI);
	if (ctx->ops.nvx_with_roi == NULL || ctx->ops.nvx_plane_with_roi == NULL) {
		return -3;
	}
	ctx->initialized = true;
	return 0;
}

int
cam3ad_udc_dehaze_init_with_ops(cam3ad_udc_dehaze_ctx_t *ctx,
                                const cam3ad_udc_dehaze_ops_t *ops)
{
	if (ctx == NULL || ops == NULL) return -1;
	if (ops->nvx_with_roi == NULL || ops->nvx_plane_with_roi == NULL) return -2;
	memset(ctx, 0, sizeof(*ctx));
	ctx->ops = *ops;
	ctx->using_mock = true;
	ctx->initialized = true;
	return 0;
}

static int
normalize_roi(const nx_dehaze_roi_t *roi, int32_t width, int32_t height,
              int32_t out_roi[4], bool *has_valid_roi)
{
	if (has_valid_roi != NULL) *has_valid_roi = false;
	if (roi == NULL ||
	    (roi->left == -1 && roi->top == -1 && roi->right == -1 && roi->bottom == -1)) {
		out_roi[0] = -1;
		out_roi[1] = -1;
		out_roi[2] = -1;
		out_roi[3] = -1;
		return 0;
	}
	int32_t l = roi->left;
	int32_t t = roi->top;
	int32_t r = roi->right;
	int32_t b = roi->bottom;
	if (l < 0) l = 0;
	if (t < 0) t = 0;
	if (r > width) r = width;
	if (b > height) b = height;
	if (r <= l || b <= t) {
		/* Degenerate ROI -> safely fall back to Stock {-1, -1, -1, -1} sentinel */
		out_roi[0] = -1;
		out_roi[1] = -1;
		out_roi[2] = -1;
		out_roi[3] = -1;
		return 0;
	}
	out_roi[0] = l;
	out_roi[1] = t;
	out_roi[2] = r;
	out_roi[3] = b;
	if (has_valid_roi != NULL) *has_valid_roi = true;
	return 0;
}

static int
validate_dims(int32_t width, int32_t height)
{
	if (width < 16 || height < 16 || (width & 1) != 0 || (height & 1) != 0) {
		return -1;
	}
	return 0;
}

int
cam3ad_udc_dehaze_process_nvx(cam3ad_udc_dehaze_ctx_t *ctx,
                              uint8_t *in_nvx, uint8_t *out_nvx,
                              int32_t width, int32_t height,
                              const nx_dehaze_roi_t *roi,
                              const cam3ad_udc_dehaze_params_t *params)
{
	if (ctx == NULL || !ctx->initialized || in_nvx == NULL || out_nvx == NULL) {
		return -1;
	}
	if (validate_dims(width, height) != 0) {
		return -2;
	}
	cam3ad_udc_dehaze_params_t p;
	if (params != NULL) {
		p = *params;
	} else {
		cam3ad_udc_dehaze_preset_params(CAM3AD_UDC_DEHAZE_PRESET_FULL, &p);
	}
	int32_t roi4[4];
	bool has_roi = false;
	normalize_roi(roi, width, height, roi4, &has_roi);

	ctx->ops.nvx_with_roi(in_nvx, width, height, roi4, out_nvx,
	                      p.sat_max_strength, p.roi_reserve_strength, p.manual_add_strength);
	ctx->frames_processed++;
	if (in_nvx == out_nvx) ctx->inplace_frames++;
	if (has_roi) ctx->roi_frames++;
	return 0;
}

int
cam3ad_udc_dehaze_process_planes(cam3ad_udc_dehaze_ctx_t *ctx,
                                 uint8_t *in_y, uint8_t *in_uv,
                                 uint8_t *out_y, uint8_t *out_uv,
                                 int32_t width, int32_t height,
                                 const nx_dehaze_roi_t *roi,
                                 const cam3ad_udc_dehaze_params_t *params)
{
	if (ctx == NULL || !ctx->initialized ||
	    in_y == NULL || in_uv == NULL || out_y == NULL || out_uv == NULL) {
		return -1;
	}
	if (validate_dims(width, height) != 0) {
		return -2;
	}
	cam3ad_udc_dehaze_params_t p;
	if (params != NULL) {
		p = *params;
	} else {
		cam3ad_udc_dehaze_preset_params(CAM3AD_UDC_DEHAZE_PRESET_FULL, &p);
	}
	int32_t roi4[4];
	bool has_roi = false;
	normalize_roi(roi, width, height, roi4, &has_roi);

	ctx->ops.nvx_plane_with_roi(in_y, in_uv, width, height, roi4, out_y, out_uv,
	                            p.sat_max_strength, p.roi_reserve_strength, p.manual_add_strength);
	ctx->frames_processed++;
	if (in_y == out_y && in_uv == out_uv) ctx->inplace_frames++;
	if (has_roi) ctx->roi_frames++;
	return 0;
}

void
cam3ad_udc_dehaze_destroy(cam3ad_udc_dehaze_ctx_t *ctx)
{
	if (ctx == NULL) return;
	memset(ctx, 0, sizeof(*ctx));
}
