// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * cam3ad_udc_dehaze.c — Native Stock libdehaze_nvx.so wrapper for NX789J OV16A1Q UDC front camera.
 */
#include "cam3ad_udc_dehaze.h"

#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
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
		ctx->unres_dehaze = (ctx->mod_dehaze != NULL) ? ctx->mod_dehaze->unresolved_count : 0u;
		ctx->last_init_rc = -2;
		fprintf(stderr,
		    "cam3ad_udc_dehaze: WARN Stock libdehaze_nvx.so load FAILED "
		    "(stock_so_init_rc=-2 mod=%p unres=%u)\n",
		    (void *)ctx->mod_dehaze, ctx->unres_dehaze);
		fflush(stderr);
		return -2;
	}
	ctx->ops.nvx_with_roi =
	    (nx_dehaze_nvx_with_roi_fn)(uintptr_t)bionic_elf_sym(ctx->mod_dehaze, NX_DEHAZE_SYM_NVX_WITH_ROI);
	ctx->ops.nvx_plane_with_roi =
	    (nx_dehaze_nvx_plane_with_roi_fn)(uintptr_t)bionic_elf_sym(ctx->mod_dehaze, NX_DEHAZE_SYM_NVX_PLANE_WITH_ROI);
	if (ctx->ops.nvx_with_roi == NULL || ctx->ops.nvx_plane_with_roi == NULL) {
		ctx->last_init_rc = -3;
		fprintf(stderr,
		    "cam3ad_udc_dehaze: WARN Stock libdehaze_nvx.so symbol lookup FAILED "
		    "(stock_so_init_rc=-3 nvx=%p plane=%p)\n",
		    (void *)(uintptr_t)ctx->ops.nvx_with_roi,
		    (void *)(uintptr_t)ctx->ops.nvx_plane_with_roi);
		fflush(stderr);
		return -3;
	}
	ctx->initialized = true;
	ctx->using_mock = false;
	ctx->last_init_rc = 0;
	ctx->unres_dehaze = 0u;
	fprintf(stderr,
	    "cam3ad_udc_dehaze: Stock libdehaze_nvx.so loaded OK "
	    "(0 UNDEFs, dehaze_for_nvx_plane_with_roi=%p)\n",
	    (void *)(uintptr_t)ctx->ops.nvx_plane_with_roi);
	fflush(stderr);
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
	if (width < 16 || height < 16 ||
	    width > CAM3AD_UDC_DEHAZE_MAX_DIM || height > CAM3AD_UDC_DEHAZE_MAX_DIM ||
	    (width & 1) != 0 || (height & 1) != 0) {
		return -1;
	}
	if ((uint64_t)width * (uint64_t)height > ((uint64_t)INT32_MAX / 2ULL)) {
		return -1;
	}
	return 0;
}

static float
clamp_f32_finite(float v, float lo, float hi)
{
	if (v < lo) return lo;
	if (v > hi) return hi;
	return v;
}

static int
validate_and_clamp_params(const cam3ad_udc_dehaze_params_t *in, cam3ad_udc_dehaze_params_t *out)
{
	if (out == NULL) return -1;
	if (in == NULL) {
		cam3ad_udc_dehaze_preset_params(CAM3AD_UDC_DEHAZE_PRESET_FULL, out);
		return 0;
	}
	if (!isfinite(in->sat_max_strength) ||
	    !isfinite(in->roi_reserve_strength) ||
	    !isfinite(in->manual_add_strength)) {
		return -3;
	}
	out->sat_max_strength     = clamp_f32_finite(in->sat_max_strength, 0.0f, 2.0f);
	out->roi_reserve_strength = clamp_f32_finite(in->roi_reserve_strength, 0.0f, 1.0f);
	out->manual_add_strength  = clamp_f32_finite(in->manual_add_strength, -1.0f, 1.0f);
	return 0;
}

int
cam3ad_udc_dehaze_process_nvx(cam3ad_udc_dehaze_ctx_t *ctx,
                              uint8_t *in_nvx, uint8_t *out_nvx,
                              int32_t width, int32_t height,
                              const nx_dehaze_roi_t *roi,
                              const cam3ad_udc_dehaze_params_t *params)
{
	if (ctx == NULL || !ctx->initialized || in_nvx == NULL || out_nvx == NULL ||
	    ctx->ops.nvx_with_roi == NULL) {
		if (ctx != NULL) ctx->error_frames++;
		return -1;
	}
	if (validate_dims(width, height) != 0) {
		ctx->error_frames++;
		return -2;
	}
	cam3ad_udc_dehaze_params_t p;
	if (validate_and_clamp_params(params, &p) != 0) {
		ctx->error_frames++;
		return -3;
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
	    in_y == NULL || in_uv == NULL || out_y == NULL || out_uv == NULL ||
	    ctx->ops.nvx_plane_with_roi == NULL) {
		if (ctx != NULL) ctx->error_frames++;
		return -1;
	}
	if (validate_dims(width, height) != 0) {
		ctx->error_frames++;
		return -2;
	}
	cam3ad_udc_dehaze_params_t p;
	if (validate_and_clamp_params(params, &p) != 0) {
		ctx->error_frames++;
		return -3;
	}
	int32_t roi4[4];
	bool has_roi = false;
	normalize_roi(roi, width, height, roi4, &has_roi);

	ctx->ops.nvx_plane_with_roi(in_y, in_uv, width, height, roi4, out_y, out_uv,
	                            p.sat_max_strength, p.roi_reserve_strength, p.manual_add_strength);
	ctx->frames_processed++;
	ctx->plane_frames++;
	if (in_y == out_y && in_uv == out_uv) ctx->inplace_frames++;
	if (has_roi) ctx->roi_frames++;
	return 0;
}

int
cam3ad_udc_dehaze_exec_req(cam3ad_udc_dehaze_ctx_t *ctx,
                           const cam3ad_udc_dehaze_req_t *req,
                           uint8_t *shm_buf, size_t shm_cap,
                           uint32_t cur_rss_kb,
                           cam3ad_udc_dehaze_resp_t *resp)
{
	if (resp == NULL) return -1;
	memset(resp, 0, sizeof(*resp));
	resp->rss_kb = cur_rss_kb;
	if (ctx == NULL || req == NULL || shm_buf == NULL) {
		resp->status = -1;
		return -1;
	}
	if (req->width < 16u || req->height < 16u ||
	    req->width > (uint32_t)CAM3AD_UDC_DEHAZE_MAX_DIM ||
	    req->height > (uint32_t)CAM3AD_UDC_DEHAZE_MAX_DIM ||
	    (req->width & 1u) != 0u || (req->height & 1u) != 0u) {
		resp->status = -1;
		ctx->error_frames++;
		fprintf(stderr,
		    "cam3ad_udc_dehaze: WARN invalid dims %ux%u (status=-1 stock_so=0)\n",
		    req->width, req->height);
		fflush(stderr);
		return -1;
	}
	const uint64_t y_bytes = (uint64_t)req->width * (uint64_t)req->height;
	const uint64_t tight_bytes = y_bytes + (y_bytes / 2ULL);
	if (req->total_bytes < tight_bytes || req->total_bytes > CAM3AD_UDC_SHM_BYTES ||
	    shm_cap < (size_t)tight_bytes) {
		resp->status = -2;
		ctx->error_frames++;
		fprintf(stderr,
		    "cam3ad_udc_dehaze: WARN invalid SHM bounds total=%u need=%llu cap=%zu (status=-2 stock_so=0)\n",
		    req->total_bytes, (unsigned long long)tight_bytes, shm_cap);
		fflush(stderr);
		return -2;
	}
	if (cur_rss_kb > CAM3AD_M3_JETSAM_SAFE_TARGET_MB * 1024u) {
		resp->status = -6;
		ctx->error_frames++;
		fprintf(stderr,
		    "cam3ad_udc_dehaze: WARN Jetsam safe ceiling exceeded rss=%uKB > %uKB "
		    "(status=-6 stock_so=0 stock_so_init_rc=%d)\n",
		    cur_rss_kb, CAM3AD_M3_JETSAM_SAFE_TARGET_MB * 1024u, ctx->last_init_rc);
		fflush(stderr);
		return -6;
	}
	if (!ctx->initialized) {
		resp->status = -3;
		ctx->error_frames++;
		fprintf(stderr,
		    "cam3ad_udc_dehaze: WARN Stock libdehaze_nvx.so uninitialized "
		    "(status=-3 stock_so=0 stock_so_init_rc=%d unres=%u rss=%uKB)\n",
		    ctx->last_init_rc, ctx->unres_dehaze, cur_rss_kb);
		fflush(stderr);
		return -3;
	}
	cam3ad_udc_dehaze_params_t params;
	if ((req->flags & CAM3AD_UDC_F_CUSTOM_PARAMS) != 0u) {
		cam3ad_udc_dehaze_params_t raw_p;
		raw_p.sat_max_strength     = req->sat_max_strength;
		raw_p.roi_reserve_strength = req->roi_reserve_strength;
		raw_p.manual_add_strength  = req->manual_add_strength;
		if (validate_and_clamp_params(&raw_p, &params) != 0) {
			resp->status = -5;
			ctx->error_frames++;
			fprintf(stderr,
			    "cam3ad_udc_dehaze: WARN non-finite custom params rejected "
			    "(status=-5 stock_so=0)\n");
			fflush(stderr);
			return -5;
		}
	} else {
		cam3ad_udc_dehaze_preset_t p = ((req->flags & CAM3AD_UDC_F_FAST_PRESET) != 0u)
		    ? CAM3AD_UDC_DEHAZE_PRESET_FAST : CAM3AD_UDC_DEHAZE_PRESET_FULL;
		cam3ad_udc_dehaze_preset_params(p, &params);
	}
	nx_dehaze_roi_t roi;
	const nx_dehaze_roi_t *roi_ptr = NULL;
	if ((req->flags & CAM3AD_UDC_F_HAS_ROI) != 0u) {
		roi.left   = req->roi_left;
		roi.top    = req->roi_top;
		roi.right  = req->roi_right;
		roi.bottom = req->roi_bottom;
		roi_ptr = &roi;
	}
	uint8_t *shm_y  = shm_buf;
	uint8_t *shm_uv = shm_buf + (size_t)y_bytes;
	int rc = cam3ad_udc_dehaze_process_planes(ctx, shm_y, shm_uv, shm_y, shm_uv,
	    (int32_t)req->width, (int32_t)req->height, roi_ptr, &params);
	resp->status = rc;
	resp->used_stock_so = (rc == 0 && !ctx->using_mock) ? 1u : 0u;
	resp->frames_processed = ctx->frames_processed;
	if (rc != 0 || resp->used_stock_so != 1u) {
		fprintf(stderr,
		    "cam3ad_udc_dehaze: WARN UDC_DEHAZE non-stock/error "
		    "(status=%d stock_so=%u using_mock=%u stock_so_init_rc=%d rss=%uKB)\n",
		    rc, resp->used_stock_so, ctx->using_mock ? 1u : 0u,
		    ctx->last_init_rc, cur_rss_kb);
		fflush(stderr);
	}
	return rc;
}

void
cam3ad_udc_dehaze_destroy(cam3ad_udc_dehaze_ctx_t *ctx)
{
	if (ctx == NULL) return;
	memset(ctx, 0, sizeof(*ctx));
}

/* ---- v57 Stage B Front UDC OV16A1Q RAW Neural Denoise (Stock FT 256/959 + TFLite 608/528) ---- */

static const float k_udc_ft_scale     = 256.0f / 959.0f;
static const float k_udc_ft_inv_scale = 959.0f / 256.0f;

void
cam3ad_udc_stageb_noise_params(int32_t iso, float *k_cam_out, float *sig2_cam_out)
{
	/* Verified Stock mfnr_network_denoise_config_underdisplay.xml (camera_id=1 OV16A1Q):
	 *   k1=6.15587989e-4, k2=6.329710338e-3, s1=2.34867537e-7, s2=2.002198465e-3,
	 *   s3=0.116830276, max_analog_iso=1550. */
	const float f_iso = (iso > 50) ? (float)iso : 100.0f;
	float analog_iso = f_iso;
	float dig_scale = 1.0f;
	if (f_iso > 1550.0f) {
		analog_iso = 1550.0f;
		dig_scale = f_iso / 1550.0f;
	}
	float k_cam = 0.000615587989f * analog_iso + 0.006329710338f;
	if (k_cam < 0.02f) k_cam = 0.02f;
	float sig2_cam = 2.34867537e-7f * analog_iso * analog_iso +
	                 0.002002198465f * analog_iso + 0.116830276f;
	if (sig2_cam < 0.05f) sig2_cam = 0.05f;
	if (dig_scale > 1.0f) {
		k_cam *= dig_scale;
		sig2_cam *= dig_scale * dig_scale;
	}
	if (k_cam_out != NULL) *k_cam_out = k_cam;
	if (sig2_cam_out != NULL) *sig2_cam_out = sig2_cam;
}

float
cam3ad_udc_stageb_ft_fwd(float x_dn, float kr, float q)
{
	const float xd = (x_dn > 0.0f) ? x_dn : 0.0f;
	const float denom = (kr > 1e-6f) ? kr : 1e-6f;
	const float u = xd / denom + q;
	const float u0 = (u > 0.0f) ? u : 0.0f;
	return (sqrtf(u0) + sqrtf(u0 + 1.0f)) * k_udc_ft_scale;
}

float
cam3ad_udc_stageb_ft_inv(float z_hat, float kr, float q)
{
	float z_u = z_hat * k_udc_ft_inv_scale;
	if (!(z_u >= 1.0f)) z_u = 1.0f;
	const float diff = z_u - (1.0f / z_u);
	const float u_hat = 0.25f * diff * diff;
	const float x_hat = (u_hat - q) * kr;
	return (x_hat > 0.0f) ? x_hat : 0.0f;
}

int
cam3ad_udc_stageb_compute_tile_grid(uint32_t qw, uint32_t qh, uint32_t tile_size,
                                    uint32_t *nx_out, uint32_t *ny_out,
                                    uint32_t xs_out[CAM3AD_UDC_STAGEB_MAX_GRID],
                                    uint32_t ys_out[CAM3AD_UDC_STAGEB_MAX_GRID])
{
	if (qw == 0u || qh == 0u || tile_size < 32u ||
	    nx_out == NULL || ny_out == NULL || xs_out == NULL || ys_out == NULL) {
		return -1;
	}
	uint32_t nx = (qw <= tile_size) ? 1u : ((qw + tile_size - 1u) / tile_size);
	uint32_t ny = (qh <= tile_size) ? 1u : ((qh + tile_size - 1u) / tile_size);
	if (nx > CAM3AD_UDC_STAGEB_MAX_GRID || ny > CAM3AD_UDC_STAGEB_MAX_GRID) {
		return -2;
	}
	xs_out[0] = 0u;
	for (uint32_t i = 1u; i < nx; i++) {
		xs_out[i] = (uint32_t)(((uint64_t)i * (uint64_t)(qw - tile_size)) / (uint64_t)(nx - 1u));
	}
	ys_out[0] = 0u;
	for (uint32_t j = 1u; j < ny; j++) {
		ys_out[j] = (uint32_t)(((uint64_t)j * (uint64_t)(qh - tile_size)) / (uint64_t)(ny - 1u));
	}
	*nx_out = nx;
	*ny_out = ny;
	return 0;
}

static bool
udc_try_load_model(bionic_elf_ctx_t *elf, const char *soname,
                   const char *data_sym, const char *len_sym, uint32_t tile_sz,
                   cam3ad_udc_stageb_ctx_t *ctx)
{
	bionic_elf_module_t *mod = bionic_elf_load(elf, soname);
	if (mod == NULL || mod->unresolved_count != 0u) {
		return false;
	}
	const uint8_t *mdata = (const uint8_t *)bionic_elf_sym(mod, data_sym);
	const uint64_t *mlen_p = (const uint64_t *)bionic_elf_sym(mod, len_sym);
	if (mdata == NULL || mlen_p == NULL) {
		return false;
	}
	const size_t mlen = (size_t)(*mlen_p);
	/* Validate TFL3 FlatBuffer magic at byte offset 4..7 */
	if (mlen < 64u || mlen > (32u * 1024u * 1024u) || memcmp(mdata + 4, "TFL3", 4) != 0) {
		return false;
	}
	ctx->mod_model = mod;
	ctx->model_data = mdata;
	ctx->model_size = mlen;
	ctx->tile_size = tile_sz;
	return true;
}

int
cam3ad_udc_stageb_init(cam3ad_udc_stageb_ctx_t *ctx, bionic_elf_ctx_t *elf, bool prefer_528)
{
	if (ctx == NULL || elf == NULL) return -1;
	memset(ctx, 0, sizeof(*ctx));

	ctx->mod_tflite = bionic_elf_load(elf, "libtensorflowlite_jni.so");
	if (ctx->mod_tflite == NULL || ctx->mod_tflite->unresolved_count != 0u) {
		return -2;
	}

	bool loaded_model = false;
	if (!prefer_528) {
		loaded_model = udc_try_load_model(elf, "libtflite_model_denoised_608_608.so",
		    "tflite_model_denoised_608_608", "tflite_model_denoised_608_608Length",
		    CAM3AD_UDC_STAGEB_TILE_608, ctx);
	}
	if (!loaded_model) {
		loaded_model = udc_try_load_model(elf, "libtflite_model_denoised_528_528.so",
		    "tflite_model_denoised_528_528", "tflite_model_denoised_528_528Length",
		    CAM3AD_UDC_STAGEB_TILE_528, ctx);
	}
	if (!loaded_model && prefer_528) {
		loaded_model = udc_try_load_model(elf, "libtflite_model_denoised_608_608.so",
		    "tflite_model_denoised_608_608", "tflite_model_denoised_608_608Length",
		    CAM3AD_UDC_STAGEB_TILE_608, ctx);
	}
	if (!loaded_model) {
		return -3;
	}

	ctx->tfl.model_create = (void *(*)(const void *, size_t))(uintptr_t)
	    bionic_elf_sym(ctx->mod_tflite, "TfLiteModelCreate");
	ctx->tfl.model_delete = (void (*)(void *))(uintptr_t)
	    bionic_elf_sym(ctx->mod_tflite, "TfLiteModelDelete");
	ctx->tfl.opts_create = (void *(*)(void))(uintptr_t)
	    bionic_elf_sym(ctx->mod_tflite, "TfLiteInterpreterOptionsCreate");
	ctx->tfl.opts_set_threads = (void (*)(void *, int32_t))(uintptr_t)
	    bionic_elf_sym(ctx->mod_tflite, "TfLiteInterpreterOptionsSetNumThreads");
	ctx->tfl.opts_delete = (void (*)(void *))(uintptr_t)
	    bionic_elf_sym(ctx->mod_tflite, "TfLiteInterpreterOptionsDelete");
	ctx->tfl.interp_create = (void *(*)(const void *, const void *))(uintptr_t)
	    bionic_elf_sym(ctx->mod_tflite, "TfLiteInterpreterCreate");
	ctx->tfl.interp_delete = (void (*)(void *))(uintptr_t)
	    bionic_elf_sym(ctx->mod_tflite, "TfLiteInterpreterDelete");
	ctx->tfl.interp_alloc = (int32_t (*)(void *))(uintptr_t)
	    bionic_elf_sym(ctx->mod_tflite, "TfLiteInterpreterAllocateTensors");
	ctx->tfl.interp_get_in = (void *(*)(const void *, int32_t))(uintptr_t)
	    bionic_elf_sym(ctx->mod_tflite, "TfLiteInterpreterGetInputTensor");
	ctx->tfl.interp_get_out = (const void *(*)(const void *, int32_t))(uintptr_t)
	    bionic_elf_sym(ctx->mod_tflite, "TfLiteInterpreterGetOutputTensor");
	ctx->tfl.interp_invoke = (int32_t (*)(void *))(uintptr_t)
	    bionic_elf_sym(ctx->mod_tflite, "TfLiteInterpreterInvoke");
	ctx->tfl.tensor_bytes = (size_t (*)(const void *))(uintptr_t)
	    bionic_elf_sym(ctx->mod_tflite, "TfLiteTensorByteSize");
	ctx->tfl.tensor_copy_from = (int32_t (*)(void *, const void *, size_t))(uintptr_t)
	    bionic_elf_sym(ctx->mod_tflite, "TfLiteTensorCopyFromBuffer");
	ctx->tfl.tensor_copy_to = (int32_t (*)(const void *, void *, size_t))(uintptr_t)
	    bionic_elf_sym(ctx->mod_tflite, "TfLiteTensorCopyToBuffer");
	/* Wave 21: resolve Stock TfLiteXNNPackDelegate C API (optional only for legacy mock .so) */
	ctx->tfl.xnn_opts_default = (cam3ad_tflite_xnnpack_options_t (*)(void))(uintptr_t)
	    bionic_elf_sym(ctx->mod_tflite, "TfLiteXNNPackDelegateOptionsDefault");
	ctx->tfl.xnn_create = (void *(*)(const cam3ad_tflite_xnnpack_options_t *))(uintptr_t)
	    bionic_elf_sym(ctx->mod_tflite, "TfLiteXNNPackDelegateCreate");
	ctx->tfl.xnn_delete = (void (*)(void *))(uintptr_t)
	    bionic_elf_sym(ctx->mod_tflite, "TfLiteXNNPackDelegateDelete");
	ctx->tfl.interp_modify_graph = (int32_t (*)(void *, void *))(uintptr_t)
	    bionic_elf_sym(ctx->mod_tflite, "TfLiteInterpreterModifyGraphWithDelegate");

	if (!ctx->tfl.model_create || !ctx->tfl.model_delete ||
	    !ctx->tfl.opts_create || !ctx->tfl.opts_set_threads || !ctx->tfl.opts_delete ||
	    !ctx->tfl.interp_create || !ctx->tfl.interp_delete || !ctx->tfl.interp_alloc ||
	    !ctx->tfl.interp_get_in || !ctx->tfl.interp_get_out || !ctx->tfl.interp_invoke ||
	    !ctx->tfl.tensor_bytes || !ctx->tfl.tensor_copy_from || !ctx->tfl.tensor_copy_to) {
		return -4;
	}
	if (!ctx->tfl.xnn_create || !ctx->tfl.xnn_delete || !ctx->tfl.interp_modify_graph) {
		fprintf(stderr,
		    "cam3ad_udc_stageb: WARN Stock XNNPACK symbols incomplete (create=%p del=%p mod=%p); will run Stock TFLite CPU\n",
		    (void *)(uintptr_t)ctx->tfl.xnn_create,
		    (void *)(uintptr_t)ctx->tfl.xnn_delete,
		    (void *)(uintptr_t)ctx->tfl.interp_modify_graph);
		fflush(stderr);
	}
	ctx->initialized = true;
	ctx->using_mock = false;
	ctx->using_mock_tflite = false;
	return 0;
}

int
cam3ad_udc_stageb_init_with_ops(cam3ad_udc_stageb_ctx_t *ctx, uint32_t tile_size,
                                cam3ad_udc_stageb_tile_fn tile_fn, void *user_ctx)
{
	if (ctx == NULL || tile_fn == NULL || tile_size < 32u || tile_size > 1024u) {
		return -1;
	}
	memset(ctx, 0, sizeof(*ctx));
	ctx->tile_size = tile_size;
	ctx->mock_tile_fn = tile_fn;
	ctx->mock_user_ctx = user_ctx;
	ctx->using_mock = true;
	ctx->using_mock_tflite = false;
	ctx->initialized = true;
	return 0;
}

int
cam3ad_udc_stageb_init_with_tflite_api(cam3ad_udc_stageb_ctx_t *ctx, uint32_t tile_size,
                                       const cam3ad_udc_tflite_api_t *tfl_api,
                                       const uint8_t *model_data, size_t model_size)
{
	if (ctx == NULL || tfl_api == NULL || tile_size < 32u || tile_size > 1024u) {
		return -1;
	}
	if (!tfl_api->model_create || !tfl_api->model_delete ||
	    !tfl_api->opts_create || !tfl_api->opts_set_threads || !tfl_api->opts_delete ||
	    !tfl_api->interp_create || !tfl_api->interp_delete || !tfl_api->interp_alloc ||
	    !tfl_api->interp_get_in || !tfl_api->interp_get_out || !tfl_api->interp_invoke ||
	    !tfl_api->tensor_bytes || !tfl_api->tensor_copy_from || !tfl_api->tensor_copy_to) {
		return -2;
	}
	memset(ctx, 0, sizeof(*ctx));
	ctx->tile_size = tile_size;
	ctx->tfl = *tfl_api;
	ctx->model_data = model_data;
	ctx->model_size = model_size;
	ctx->using_mock = false;
	ctx->using_mock_tflite = true;
	ctx->initialized = true;
	return 0;
}

static void
udc_unpack_raw10(const uint8_t *raw10, uint32_t w, uint32_t h, uint32_t stride, uint16_t *dst)
{
	const uint32_t groups = w >> 2;
	for (uint32_t y = 0u; y < h; y++) {
		const uint8_t *sr = raw10 + (size_t)y * (size_t)stride;
		uint16_t *dr = dst + (size_t)y * (size_t)w;
		for (uint32_t g = 0u; g < groups; g++) {
			const uint8_t *p = sr + (size_t)g * 5u;
			const uint8_t lsb = p[4];
			dr[g * 4u + 0u] = (uint16_t)(((uint32_t)p[0] << 2) | ((lsb >> 0) & 3u));
			dr[g * 4u + 1u] = (uint16_t)(((uint32_t)p[1] << 2) | ((lsb >> 2) & 3u));
			dr[g * 4u + 2u] = (uint16_t)(((uint32_t)p[2] << 2) | ((lsb >> 4) & 3u));
			dr[g * 4u + 3u] = (uint16_t)(((uint32_t)p[3] << 2) | ((lsb >> 6) & 3u));
		}
	}
}

static void
udc_pack_raw10(const uint16_t *src, uint32_t w, uint32_t h, uint32_t stride, uint8_t *raw10)
{
	const uint32_t groups = w >> 2;
	for (uint32_t y = 0u; y < h; y++) {
		const uint16_t *sr = src + (size_t)y * (size_t)w;
		uint8_t *dr = raw10 + (size_t)y * (size_t)stride;
		for (uint32_t g = 0u; g < groups; g++) {
			uint32_t v0 = sr[g * 4u + 0u]; if (v0 > 1023u) v0 = 1023u;
			uint32_t v1 = sr[g * 4u + 1u]; if (v1 > 1023u) v1 = 1023u;
			uint32_t v2 = sr[g * 4u + 2u]; if (v2 > 1023u) v2 = 1023u;
			uint32_t v3 = sr[g * 4u + 3u]; if (v3 > 1023u) v3 = 1023u;
			uint8_t *p = dr + (size_t)g * 5u;
			p[0] = (uint8_t)(v0 >> 2);
			p[1] = (uint8_t)(v1 >> 2);
			p[2] = (uint8_t)(v2 >> 2);
			p[3] = (uint8_t)(v3 >> 2);
			p[4] = (uint8_t)((v0 & 3u) | ((v1 & 3u) << 2) | ((v2 & 3u) << 4) | ((v3 & 3u) << 6));
		}
	}
}

static float
udc_estimate_bayer_noise_dn(const uint16_t *raw, uint32_t w, uint32_t h)
{
	if (raw == NULL || w < 16u || h < 16u) return 0.0f;
	uint32_t hist[512];
	memset(hist, 0, sizeof(hist));
	uint64_t total = 0ULL;
	const uint32_t step = (w >= 1024u) ? 4u : 2u;
	for (uint32_t y = 2u; y + 2u < h; y += step) {
		for (uint32_t x = 2u; x + 2u < w; x += step) {
			int c = (int)raw[(size_t)y * w + x];
			int l = (int)raw[(size_t)y * w + (x - 2u)];
			int r = (int)raw[(size_t)y * w + (x + 2u)];
			int u = (int)raw[(size_t)(y - 2u) * w + x];
			int d = (int)raw[(size_t)(y + 2u) * w + x];
			int lap = abs(4 * c - l - r - u - d);
			int bin = lap >> 2;
			if (bin > 511) bin = 511;
			hist[bin]++;
			total++;
		}
	}
	if (total < 16ULL) return 0.0f;
	const uint64_t half = total / 2ULL;
	uint64_t acc = 0ULL;
	double med = 0.0;
	for (int b = 0; b < 512; b++) {
		if (acc + hist[b] >= half) {
			double frac = (hist[b] > 0u) ? ((double)(half - acc) / (double)hist[b]) : 0.0;
			med = ((double)b + frac) * 4.0;
			break;
		}
		acc += hist[b];
	}
	/* Std of 4c - l - r - u - d for i.i.d. sigma is sqrt(20)*sigma; MAD = 0.67449*sqrt(20)*sigma */
	return (float)(med / (0.67449 * 4.472136));
}

int
cam3ad_udc_stageb_process_raw10(cam3ad_udc_stageb_ctx_t *ctx,
                                uint8_t *raw10_inout,
                                uint32_t width, uint32_t height, uint32_t stride,
                                uint32_t bayer, uint32_t black_level, uint32_t white_level,
                                int32_t iso, float min_net_ratio,
                                cam3ad_udc_stageb_stats_t *stats_out)
{
	if (stats_out != NULL) memset(stats_out, 0, sizeof(*stats_out));
	if (ctx == NULL || !ctx->initialized || raw10_inout == NULL) return -1;
	const uint32_t min_stride = (width * 5u) / 4u;
	if (width < 64u || height < 64u || (width & 3u) != 0u || (height & 1u) != 0u ||
	    stride < min_stride || white_level <= black_level) {
		return -2;
	}
	const uint32_t qw = width >> 1;
	const uint32_t qh = height >> 1;
	const uint32_t T = ctx->tile_size;
	uint32_t nx = 0u, ny = 0u;
	uint32_t xs[CAM3AD_UDC_STAGEB_MAX_GRID];
	uint32_t ys[CAM3AD_UDC_STAGEB_MAX_GRID];
	if (cam3ad_udc_stageb_compute_tile_grid(qw, qh, T, &nx, &ny, xs, ys) != 0) {
		return -3;
	}

	const size_t npix = (size_t)width * (size_t)height;
	const size_t nquads = (size_t)qw * (size_t)qh;
	const size_t tile_elems = (size_t)T * (size_t)T * 4u;
	uint16_t *raw_u16 = (uint16_t *)malloc(npix * sizeof(uint16_t));
	float *acc_val = (float *)calloc(nquads * 4u, sizeof(float));
	float *acc_w   = (float *)calloc(nquads, sizeof(float));
	float *tile_in = (float *)malloc(tile_elems * sizeof(float));
	float *tile_out = (float *)malloc(tile_elems * sizeof(float));
	if (!raw_u16 || !acc_val || !acc_w || !tile_in || !tile_out) {
		free(tile_out); free(tile_in); free(acc_w); free(acc_val); free(raw_u16);
		return -4;
	}

	udc_unpack_raw10(raw10_inout, width, height, stride, raw_u16);
	const float noise_before = udc_estimate_bayer_noise_dn(raw_u16, width, height);

	/* Canonical [R, Gr, Gb, B] involution for any Bayer CFA 0..3 (OV16A1Q is 3=BGGR) */
	static const uint8_t k_cfa_perm[4][4] = {
		{ 0u, 1u, 2u, 3u }, /* 0 = RGGB */
		{ 1u, 0u, 3u, 2u }, /* 1 = GRBG */
		{ 2u, 3u, 0u, 1u }, /* 2 = GBRG */
		{ 3u, 2u, 1u, 0u }, /* 3 = BGGR */
	};
	const uint8_t *perm = k_cfa_perm[bayer & 3u];

	const float bl = (float)black_level;
	const float wl = (float)white_level;
	const float in_span = fmaxf(wl - bl, 1.0f);
	const float to_net = 959.0f / in_span;
	const float from_net = in_span / 959.0f;
	const float ratio = (isfinite(min_net_ratio) && min_net_ratio >= 0.2f && min_net_ratio <= 2.0f)
	    ? min_net_ratio : CAM3AD_UDC_STAGEB_DEFAULT_RATIO;
	float k_cam = 0.0f, sig2_cam = 0.0f;
	cam3ad_udc_stageb_noise_params(iso, &k_cam, &sig2_cam);
	const float kr = k_cam * ratio;
	const float q  = sig2_cam / (kr * kr);

	void *tfl_model = NULL;
	void *tfl_opts = NULL;
	void *tfl_interp = NULL;
	void *tfl_xnn_del = NULL;
	void *tfl_in_tensor = NULL;
	const void *tfl_out_tensor = NULL;
	const size_t tile_bytes = tile_elems * sizeof(float);
	bool used_xnnpack = false;
	int rc = 0;

	if (!ctx->using_mock) {
		int xnn_threads = CAM3AD_UDC_STAGEB_NUM_THREADS;
		const char *thr_env = getenv("CAM3AD_TFLITE_XNNPACK_THREADS");
		if (thr_env != NULL && thr_env[0] != '\0') {
			int tv = atoi(thr_env);
			if (tv >= 1 && tv <= 8) xnn_threads = tv;
		}
		const char *xnn_off = getenv("CAM3AD_TFLITE_XNNPACK_OFF");
		const bool xnn_disabled = (xnn_off != NULL && xnn_off[0] != '\0' && strcmp(xnn_off, "0") != 0);
		const char *fp16_env = getenv("CAM3AD_TFLITE_XNNPACK_FP16");
		const bool xnn_fp16 = (fp16_env != NULL && fp16_env[0] != '\0' && strcmp(fp16_env, "0") != 0);

		tfl_model = ctx->tfl.model_create(ctx->model_data, ctx->model_size);
		tfl_opts = (tfl_model != NULL) ? ctx->tfl.opts_create() : NULL;
		if (tfl_opts != NULL) {
			ctx->tfl.opts_set_threads(tfl_opts, (int32_t)xnn_threads);
			tfl_interp = ctx->tfl.interp_create(tfl_model, tfl_opts);
		}
		if (tfl_interp == NULL) {
			rc = -5;
		} else {
			/* Wave 21: attach Stock TfLiteXNNPackDelegate BEFORE AllocateTensors so
			 * un-delegated CPU im2col buffers (~254 MiB on 608x608) are NEVER allocated! */
			if (!xnn_disabled && ctx->tfl.xnn_create != NULL &&
			    ctx->tfl.xnn_delete != NULL && ctx->tfl.interp_modify_graph != NULL) {
				cam3ad_tflite_xnnpack_options_t xopt;
				if (ctx->tfl.xnn_opts_default != NULL) {
					xopt = ctx->tfl.xnn_opts_default();
				} else {
					memset(&xopt, 0, sizeof(xopt));
					xopt.flags = CAM3AD_TFLITE_XNNPACK_FLAG_QS8 | CAM3AD_TFLITE_XNNPACK_FLAG_QU8;
				}
				xopt.num_threads = (int32_t)xnn_threads;
				const char *keep_ind_env = getenv("CAM3AD_TFLITE_XNNPACK_KEEP_INDIRECTION");
				if (keep_ind_env == NULL || keep_ind_env[0] == '\0' || strcmp(keep_ind_env, "0") == 0) {
					xopt.flags |= CAM3AD_TFLITE_XNNPACK_FLAG_TRANSIENT_INDIRECTION_BUFFER;
				}
				if (xnn_fp16) {
					xopt.flags |= CAM3AD_TFLITE_XNNPACK_FLAG_FORCE_FP16;
				}
				tfl_xnn_del = ctx->tfl.xnn_create(&xopt);
				if (tfl_xnn_del == NULL) {
					ctx->xnnpack_fallbacks++;
					fprintf(stderr,
					    "cam3ad_udc_stageb: WARN TfLiteXNNPackDelegateCreate returned NULL (threads=%d flags=0x%x); falling back to Stock TFLite CPU\n",
					    (int)xopt.num_threads, (unsigned)xopt.flags);
					fflush(stderr);
				} else {
					int32_t mrc = ctx->tfl.interp_modify_graph(tfl_interp, tfl_xnn_del);
					if (mrc == 0) {
						used_xnnpack = true;
					} else {
						ctx->xnnpack_fallbacks++;
						fprintf(stderr,
						    "cam3ad_udc_stageb: WARN TfLiteInterpreterModifyGraphWithDelegate failed rc=%d (threads=%d flags=0x%x); recreating Stock TFLite CPU interpreter\n",
						    (int)mrc, (int)xopt.num_threads, (unsigned)xopt.flags);
						fflush(stderr);
						ctx->tfl.interp_delete(tfl_interp);
						tfl_interp = NULL;
						ctx->tfl.xnn_delete(tfl_xnn_del);
						tfl_xnn_del = NULL;
						tfl_interp = ctx->tfl.interp_create(tfl_model, tfl_opts);
					}
				}
			}
			/* ALWAYS run AllocateTensors() AFTER ModifyGraphWithDelegate (I/O tensors stay NULL until allocated). */
			int32_t arc = (tfl_interp != NULL) ? ctx->tfl.interp_alloc(tfl_interp) : -1;
			if (arc != 0 && used_xnnpack) {
				used_xnnpack = false;
				ctx->xnnpack_fallbacks++;
				fprintf(stderr,
				    "cam3ad_udc_stageb: WARN TfLiteInterpreterAllocateTensors failed rc=%d after XNNPACK delegate; recreating Stock TFLite CPU interpreter\n",
				    (int)arc);
				fflush(stderr);
				ctx->tfl.interp_delete(tfl_interp);
				tfl_interp = NULL;
				if (tfl_xnn_del != NULL) {
					ctx->tfl.xnn_delete(tfl_xnn_del);
					tfl_xnn_del = NULL;
				}
				tfl_interp = ctx->tfl.interp_create(tfl_model, tfl_opts);
				arc = (tfl_interp != NULL) ? ctx->tfl.interp_alloc(tfl_interp) : -1;
			}
			if (tfl_interp == NULL || arc != 0) {
				rc = -5;
			} else {
				if (used_xnnpack) ctx->xnnpack_applied++;
				tfl_in_tensor = ctx->tfl.interp_get_in(tfl_interp, 0);
				tfl_out_tensor = ctx->tfl.interp_get_out(tfl_interp, 0);
				if (tfl_in_tensor == NULL || tfl_out_tensor == NULL ||
				    ctx->tfl.tensor_bytes(tfl_in_tensor) != tile_bytes ||
				    ctx->tfl.tensor_bytes(tfl_out_tensor) != tile_bytes) {
					rc = -6;
				}
			}
		}
	}

	/* Compute smooth internal-edge feather half-width (zero tile-seam artifacts) */
	const uint32_t ov_x = (nx > 1u && T > (xs[1] - xs[0])) ? (T - (xs[1] - xs[0])) : 0u;
	const uint32_t ov_y = (ny > 1u && T > (ys[1] - ys[0])) ? (T - (ys[1] - ys[0])) : 0u;
	const float feather_x = (ov_x > 8u) ? (float)(ov_x / 2u) : 1.0f;
	const float feather_y = (ov_y > 8u) ? (float)(ov_y / 2u) : 1.0f;
	uint32_t tiles_run = 0u;

	for (uint32_t iy = 0u; rc == 0 && iy < ny; iy++) {
		for (uint32_t ix = 0u; rc == 0 && ix < nx; ix++) {
			const uint32_t x0 = xs[ix];
			const uint32_t y0 = ys[iy];

			/* 1. Pack Bayer quads -> Freeman-Tukey 256/959 float tile [T, T, 4] (mirror-safe if qw/qh < T) */
			for (uint32_t ty = 0u; ty < T; ty++) {
				uint32_t qy = y0 + ty;
				if (qy >= qh) qy = (qh > 1u) ? (2u * qh - 2u - qy) : 0u;
				if (qy >= qh) qy = qh - 1u;
				const uint16_t *r0 = raw_u16 + (size_t)(2u * qy) * width;
				const uint16_t *r1 = raw_u16 + (size_t)(2u * qy + 1u) * width;
				float *td = tile_in + ((size_t)ty * T) * 4u;
				for (uint32_t tx = 0u; tx < T; tx++) {
					uint32_t qx = x0 + tx;
					if (qx >= qw) qx = (qw > 1u) ? (2u * qw - 2u - qx) : 0u;
					if (qx >= qw) qx = qw - 1u;
					const float qv[4] = {
						(float)r0[2u * qx + 0u],
						(float)r0[2u * qx + 1u],
						(float)r1[2u * qx + 0u],
						(float)r1[2u * qx + 1u],
					};
					for (uint32_t c = 0u; c < 4u; c++) {
						float x_dn = (qv[perm[c]] - bl) * to_net;
						td[tx * 4u + c] = cam3ad_udc_stageb_ft_fwd(x_dn, kr, q);
					}
				}
			}

			/* 2. Run neural residual U-Net: out = UNet(z) */
			if (ctx->using_mock) {
				rc = ctx->mock_tile_fn(ctx->mock_user_ctx, tile_in, tile_out, T);
			} else {
				if (ctx->tfl.tensor_copy_from(tfl_in_tensor, tile_in, tile_bytes) != 0 ||
				    ctx->tfl.interp_invoke(tfl_interp) != 0 ||
				    ctx->tfl.tensor_copy_to(tfl_out_tensor, tile_out, tile_bytes) != 0) {
					rc = -7;
				}
			}
			if (rc != 0) break;
			tiles_run++;

			/* 3. Residual add z_hat = z + UNet(z), exact inverse FT, & feathered blend into full plane */
			const bool has_left  = (ix > 0u);
			const bool has_right = (ix + 1u < nx);
			const bool has_top   = (iy > 0u);
			const bool has_bot   = (iy + 1u < ny);
			for (uint32_t ty = 0u; ty < T; ty++) {
				const uint32_t qy = y0 + ty;
				if (qy >= qh) continue;
				float wy = 1.0f;
				if (has_top && (float)ty < feather_y) {
					wy = ((float)ty + 0.5f) / feather_y;
				}
				if (has_bot && (float)(T - 1u - ty) < feather_y) {
					float wb = ((float)(T - 1u - ty) + 0.5f) / feather_y;
					if (wb < wy) wy = wb;
				}
				const float *ti_row = tile_in  + ((size_t)ty * T) * 4u;
				const float *to_row = tile_out + ((size_t)ty * T) * 4u;
				float *av_row = acc_val + ((size_t)qy * qw) * 4u;
				float *aw_row = acc_w   + (size_t)qy * qw;
				for (uint32_t tx = 0u; tx < T; tx++) {
					const uint32_t qx = x0 + tx;
					if (qx >= qw) continue;
					float wx = 1.0f;
					if (has_left && (float)tx < feather_x) {
						wx = ((float)tx + 0.5f) / feather_x;
					}
					if (has_right && (float)(T - 1u - tx) < feather_x) {
						float wr = ((float)(T - 1u - tx) + 0.5f) / feather_x;
						if (wr < wx) wx = wr;
					}
					const float w = (wx * wy > 0.02f) ? (wx * wy) : 0.02f;
					aw_row[qx] += w;
					for (uint32_t c = 0u; c < 4u; c++) {
						const float z_hat = ti_row[tx * 4u + c] + to_row[tx * 4u + c];
						const float x_hat = cam3ad_udc_stageb_ft_inv(z_hat, kr, q);
						av_row[qx * 4u + c] += w * x_hat;
					}
				}
			}
		}
	}

	/* Immediately destroy TFLite interpreter strictly BEFORE XNNPACK delegate so post-shot idle RSS returns to ~0 MiB! */
	if (tfl_interp  != NULL) ctx->tfl.interp_delete(tfl_interp);
	if (tfl_xnn_del != NULL && ctx->tfl.xnn_delete != NULL) ctx->tfl.xnn_delete(tfl_xnn_del);
	if (tfl_opts    != NULL) ctx->tfl.opts_delete(tfl_opts);
	if (tfl_model   != NULL) ctx->tfl.model_delete(tfl_model);

	if (rc == 0) {
		for (uint32_t qy = 0u; qy < qh; qy++) {
			uint16_t *r0 = raw_u16 + (size_t)(2u * qy) * width;
			uint16_t *r1 = raw_u16 + (size_t)(2u * qy + 1u) * width;
			const float *av_row = acc_val + ((size_t)qy * qw) * 4u;
			const float *aw_row = acc_w   + (size_t)qy * qw;
			for (uint32_t qx = 0u; qx < qw; qx++) {
				const float inv_w = (aw_row[qx] > 0.0f) ? (1.0f / aw_row[qx]) : 1.0f;
				uint16_t out_q[4];
				for (uint32_t c = 0u; c < 4u; c++) {
					float v = bl + (av_row[qx * 4u + c] * inv_w) * from_net;
					int vi = (int)(v + 0.5f);
					if (vi < 0) vi = 0;
					if (vi > 1023) vi = 1023;
					out_q[perm[c]] = (uint16_t)vi;
				}
				r0[2u * qx + 0u] = out_q[0];
				r0[2u * qx + 1u] = out_q[1];
				r1[2u * qx + 0u] = out_q[2];
				r1[2u * qx + 1u] = out_q[3];
			}
		}
		const float noise_after = udc_estimate_bayer_noise_dn(raw_u16, width, height);
		udc_pack_raw10(raw_u16, width, height, stride, raw10_inout);
		ctx->frames_processed++;
		if (stats_out != NULL) {
			stats_out->tile_size = T;
			stats_out->tiles_run = tiles_run;
			stats_out->noise_before_dn = noise_before;
			stats_out->noise_after_dn = noise_after;
			stats_out->snr_gain_db = (noise_before > 1e-4f && noise_after > 1e-4f)
			    ? 20.0f * log10f(noise_before / noise_after) : 0.0f;
			stats_out->used_stock_tflite = (!ctx->using_mock && !ctx->using_mock_tflite);
			stats_out->used_xnnpack = used_xnnpack;
		}
	}

	free(tile_out);
	free(tile_in);
	free(acc_w);
	free(acc_val);
	free(raw_u16);
	return rc;
}

void
cam3ad_udc_stageb_destroy(cam3ad_udc_stageb_ctx_t *ctx)
{
	if (ctx == NULL) return;
	memset(ctx, 0, sizeof(*ctx));
}
