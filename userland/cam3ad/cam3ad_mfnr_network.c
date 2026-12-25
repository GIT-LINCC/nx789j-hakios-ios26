// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * cam3ad_mfnr_network.c — Stock libmfnr_network.so Stage 1 (0-OpenCL) & Stage 2 (Multi-Frame RAW MFNR) wrapper.
 */
#ifndef __APPLE__
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif
#include "cam3ad_mfnr_network.h"
#include "cam3ad_stock_opencl_shim.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#ifdef __APPLE__
#include <malloc/malloc.h>
#endif

static uint64_t
mfnr_mono_us(void)
{
#ifdef __APPLE__
	return clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000ULL;
#else
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
#endif
}

uint32_t
cam3ad_mfnr_camera_id_to_sensor_id(uint32_t camera_id)
{
	switch (camera_id) {
	case CAM3AD_MFNR_CAM_MAIN_OV50E40:  return 1u;
	case CAM3AD_MFNR_CAM_UDC_OV16A1Q:   return 2u;
	case CAM3AD_MFNR_CAM_UW_OV50D40:    return 3u;
	case CAM3AD_MFNR_CAM_MACRO_OV02F10: return 0u;
	case CAM3AD_MFNR_CAM_ISZ_OV50E40:   return 1u;
	default:                            return 1u;
	}
}

uint32_t
cam3ad_mfnr_sensor_id_to_camera_id(uint32_t sensor_id, bool is_isz_2x)
{
	switch (sensor_id) {
	case 0u: return (uint32_t)CAM3AD_MFNR_CAM_MACRO_OV02F10;
	case 1u: return is_isz_2x ? (uint32_t)CAM3AD_MFNR_CAM_ISZ_OV50E40
	                          : (uint32_t)CAM3AD_MFNR_CAM_MAIN_OV50E40;
	case 2u: return (uint32_t)CAM3AD_MFNR_CAM_UDC_OV16A1Q;
	case 3u: return (uint32_t)CAM3AD_MFNR_CAM_UW_OV50D40;
	default: return (uint32_t)CAM3AD_MFNR_CAM_MAIN_OV50E40;
	}
}

/* Verified Stock NX789J XML camera noise profiles from /vendor/etc/camera/mfnr_network_denoise_config*.xml */
static const cam3ad_mfnr_stock_noise_profile_t k_stock_profiles[] = {
	/* camera_id=0: OV50E40 Main (50MP / 4096x3072 binned) */
	{
		.camera_id = CAM3AD_MFNR_CAM_MAIN_OV50E40,
		.k1 = 0.000418269915f, .k2 = 0.013188102514f,
		.s1 = 2.97415418e-7f,  .s2 = -0.000172424117f, .s3 = 0.467068619f,
		.black_level = 64.0f,  .white_level = 1023.0f,
		.max_analog_iso = 6400, .num_w = 4, .num_h = 3,
		.min_net_ratio = 0.85f, .clahe_strength = 1.0f,
	},
	/* camera_id=1: OV16A1Q Under-Display Front Camera (UDC) */
	{
		.camera_id = CAM3AD_MFNR_CAM_UDC_OV16A1Q,
		.k1 = 0.000595498060f, .k2 = 0.008813612685f,
		.s1 = 1.27360857e-6f,  .s2 = 0.001186456428f, .s3 = 0.034456136f,
		.black_level = 64.0f,  .white_level = 1023.0f,
		.max_analog_iso = 1550, .num_w = 3, .num_h = 2,
		.min_net_ratio = 0.70f, .clahe_strength = 0.5f,
	},
	/* camera_id=2: OV50D40 Ultra-Wide */
	{
		.camera_id = CAM3AD_MFNR_CAM_UW_OV50D40,
		.k1 = 0.000885859447f, .k2 = 0.064993323447f,
		.s1 = 5.38110849e-7f,  .s2 = 0.008811838945f, .s3 = -0.848360702f,
		.black_level = 64.0f,  .white_level = 1023.0f,
		.max_analog_iso = 1550, .num_w = 4, .num_h = 3,
		.min_net_ratio = 0.95f, .clahe_strength = 1.0f,
	},
	/* camera_id=3: OV02F10 Macro */
	{
		.camera_id = CAM3AD_MFNR_CAM_MACRO_OV02F10,
		.k1 = 0.000638086456f, .k2 = -0.025243978677f,
		.s1 = 9.41247502e-7f,  .s2 = 0.002762405421f, .s3 = 0.484221209f,
		.black_level = 64.0f,  .white_level = 1023.0f,
		.max_analog_iso = 1000, .num_w = 5, .num_h = 4,
		.min_net_ratio = 0.90f, .clahe_strength = 1.0f,
	},
	/* camera_id=30: OV50E40 2x ISZ crop (verified verbatim from Stock mfnr_network_denoise_config.xml) */
	{
		.camera_id = CAM3AD_MFNR_CAM_ISZ_OV50E40,
		.k1 = 0.002552345824f, .k2 = -0.100975914710f,
		.s1 = 3.764990007e-6f, .s2 = 0.011049621686f, .s3 = 1.936884837f,
		.black_level = 64.0f,  .white_level = 1023.0f,
		.max_analog_iso = 1000, .num_w = 5, .num_h = 4,
		.min_net_ratio = 0.90f, .clahe_strength = 1.0f,
	},
};

int
cam3ad_mfnr_register_shims(bionic_elf_ctx_t *elf)
{
	if (elf == NULL) return -1;
	if (cam3ad_stock_opencl_register_shims(elf) != 0) return -1;
	if (cam3ad_stock_tflite_register_shims(elf) != 0) return -1;
	return 0;
}

int
cam3ad_mfnr_get_stock_noise_profile(int32_t camera_id, int32_t mode_id,
                                    cam3ad_mfnr_stock_noise_profile_t *out_prof)
{
	if (out_prof == NULL) return -1;
	for (size_t i = 0; i < sizeof(k_stock_profiles) / sizeof(k_stock_profiles[0]); i++) {
		if (k_stock_profiles[i].camera_id == camera_id) {
			*out_prof = k_stock_profiles[i];
			/* UDC underdisplay XML uses k1=0.000615588, num_w=2, min_net_ratio=0.90 */
			if (camera_id == CAM3AD_MFNR_CAM_UDC_OV16A1Q && mode_id == NX_MFNR_MODE_NORMAL) {
				out_prof->k1 = 0.000615587989f;
				out_prof->k2 = 0.006329710338f;
				out_prof->s1 = 2.34867537e-7f;
				out_prof->s2 = 0.002002198465f;
				out_prof->s3 = 0.116830276f;
				out_prof->num_w = 2;
				out_prof->num_h = 2;
				out_prof->min_net_ratio = 0.90f;
			}
			return 0;
		}
	}
	return -1;
}

int
cam3ad_mfnr_resolve_xml_path(const char *xml_dir, int32_t mode_id, bool is_udc,
                             char *out_path, size_t out_sz)
{
	if (xml_dir == NULL || out_path == NULL || out_sz < 64u) return -1;
	const char *fname = "mfnr_network_denoise_config.xml";
	if (is_udc) {
		fname = "mfnr_network_denoise_config_underdisplay.xml";
	} else if (mode_id == NX_MFNR_MODE_NIGHT) {
		fname = "mfnr_network_denoise_config_night.xml";
	} else if (mode_id == NX_MFNR_MODE_RENWEN) {
		fname = "mfnr_network_denoise_config_renwen.xml";
	} else if (mode_id == NX_MFNR_MODE_MOON) {
		fname = "mfnr_network_denoise_config_moon.xml";
	}
	snprintf(out_path, out_sz, "%s/%s", xml_dir, fname);
	struct stat st;
	if (stat(out_path, &st) == 0 && st.st_size > 0) {
		return 0;
	}
	/* Fallback to base mfnr_network_denoise_config.xml */
	snprintf(out_path, out_sz, "%s/mfnr_network_denoise_config.xml", xml_dir);
	if (stat(out_path, &st) == 0 && st.st_size > 0) {
		return 0;
	}
	return -1;
}

static int
validate_frame_desc(const cam3ad_mfnr_frame_desc_t *desc, int min_frames, int max_frames)
{
	if (desc == NULL) return -1;
	if (desc->width < 64 || desc->height < 64 ||
	    (desc->width & 7) != 0 || (desc->height & 7) != 0) {
		return -2;
	}
	if (desc->num_frames < min_frames || desc->num_frames > max_frames) {
		return -3;
	}
	if (desc->cfa < 0 || desc->cfa > 3) {
		return -4;
	}
	if (!isfinite(desc->black_level) || !isfinite(desc->white_level) ||
	    desc->black_level < 0.0f || desc->white_level <= desc->black_level) {
		return -5;
	}
	if (!isfinite(desc->depth_gain) || !isfinite(desc->network_input_depth_gain) ||
	    desc->depth_gain <= 0.0f || desc->network_input_depth_gain <= 0.0f) {
		return -6;
	}
	for (int i = 0; i < desc->num_frames; i++) {
		if (desc->iso[i] <= 0) return -7;
	}
	if (desc->camera_id == CAM3AD_MFNR_CAM_ISZ_OV50E40 && desc->mode_id == NX_MFNR_MODE_NIGHT) {
		/* Stock mfnr_network_denoise_config_night.xml omits camera_id=30 (2x ISZ). */
		return -8;
	}
	return 0;
}

int
cam3ad_mfnr_init(cam3ad_mfnr_ctx_t *ctx, bionic_elf_ctx_t *elf,
                 const char *xml_path, int32_t mode_id, bool call_model_init)
{
	if (ctx == NULL || elf == NULL) return -1;
	memset(ctx, 0, sizeof(*ctx));
	ctx->mode_id = (mode_id > 0) ? mode_id : NX_MFNR_MODE_NORMAL;
	if (xml_path != NULL) {
		snprintf(ctx->xml_path, sizeof(ctx->xml_path), "%s", xml_path);
	}

	if (cam3ad_mfnr_register_shims(elf) != 0) {
		ctx->last_init_rc = -2;
		fprintf(stderr, "cam3ad_mfnr: init failed rc=-2 (OpenCL/TFLite shim registration failed)\n");
		return -2;
	}

	/* Load TFLite runtime FIRST so libmfnr_network.so resolves all 16 TfLite* imports with 0 UNDEFs */
	ctx->mod_tflite = bionic_elf_load(elf, "libtensorflowlite_jni.so");
	if (ctx->mod_tflite == NULL || ctx->mod_tflite->unresolved_count != 0u) {
		ctx->unres_tflite = (ctx->mod_tflite != NULL) ? ctx->mod_tflite->unresolved_count : 0xffffffffu;
		ctx->last_init_rc = -3;
		fprintf(stderr, "cam3ad_mfnr: init failed rc=-3 (libtensorflowlite_jni.so %s unres=%u)\n",
		    (ctx->mod_tflite == NULL) ? "missing" : "unresolved", ctx->unres_tflite);
		return -3;
	}

	/* Optional pre-load of the 528x528 neural denoiser weight library if present in search_dir */
	ctx->mod_model = bionic_elf_load(elf, "libtflite_model_denoised_528_528.so");
	if (ctx->mod_model != NULL && ctx->mod_model->unresolved_count != 0u) {
		ctx->unres_model = ctx->mod_model->unresolved_count;
		ctx->last_init_rc = -4;
		fprintf(stderr, "cam3ad_mfnr: init failed rc=-4 (libtflite_model_denoised_528_528.so unres=%u)\n",
		    ctx->unres_model);
		return -4;
	}

	ctx->mod_mfnr = bionic_elf_load(elf, "libmfnr_network.so");
	if (ctx->mod_mfnr == NULL || ctx->mod_mfnr->unresolved_count != 0u) {
		ctx->unres_mfnr = (ctx->mod_mfnr != NULL) ? ctx->mod_mfnr->unresolved_count : 0xffffffffu;
		ctx->last_init_rc = -5;
		fprintf(stderr, "cam3ad_mfnr: init failed rc=-5 (libmfnr_network.so %s unres=%u)\n",
		    (ctx->mod_mfnr == NULL) ? "missing" : "unresolved", ctx->unres_mfnr);
		return -5;
	}

	ctx->ops.model_init_with_xml =
	    (nx_mfnr_model_init_xml_fn)(uintptr_t)bionic_elf_sym(ctx->mod_mfnr, "mfnr_network_model_init_with_xml");
	ctx->ops.model_release =
	    (nx_mfnr_model_release_fn)(uintptr_t)bionic_elf_sym(ctx->mod_mfnr, "mfnr_network_model_release");
	ctx->ops.create_dn_res =
	    (nx_mfnr_create_dn_res_fn)(uintptr_t)bionic_elf_sym(ctx->mod_mfnr, "createDenoisingResource");
	ctx->ops.create_dn_mode_res =
	    (nx_mfnr_create_dn_mode_res_fn)(uintptr_t)bionic_elf_sym(ctx->mod_mfnr, "createDenoisingModeResource");
	ctx->ops.release_dn_res =
	    (nx_mfnr_release_dn_res_fn)(uintptr_t)bionic_elf_sym(ctx->mod_mfnr, "releaseDenoisingResource");
	ctx->ops.network_denoise_in_raw =
	    (nx_mfnr_network_denoise_raw_fn)(uintptr_t)bionic_elf_sym(ctx->mod_mfnr, "network_denoising_in_raw");
	ctx->ops.mfnr_network_denoise_in_raw =
	    (nx_mfnr_network_mfnr_raw_fn)(uintptr_t)bionic_elf_sym(ctx->mod_mfnr, "mfnr_network_denoising_in_raw");
	ctx->ops.mfnr_denoise_in_raw =
	    (nx_mfnr_network_mfnr_raw_fn)(uintptr_t)bionic_elf_sym(ctx->mod_mfnr, "mfnr_denoising_in_raw");

	/* Stage 3 RawHDR & DeghostHDR symbols (note exact Stock spelling createHdrDeghostResource) */
	ctx->ops.create_hdr_res =
	    (nx_mfnr_create_hdr_res_fn)(uintptr_t)bionic_elf_sym(ctx->mod_mfnr, "createHDRResource");
	ctx->ops.create_hdr_deghost_res =
	    (nx_mfnr_create_hdr_deghost_res_fn)(uintptr_t)bionic_elf_sym(ctx->mod_mfnr, "createHdrDeghostResource");
	ctx->ops.set_hdr_ext =
	    (nx_mfnr_set_hdr_ext_fn)(uintptr_t)bionic_elf_sym(ctx->mod_mfnr, "setHDRResourceExtension");
	ctx->ops.release_hdr_res =
	    (nx_mfnr_release_hdr_res_fn)(uintptr_t)bionic_elf_sym(ctx->mod_mfnr, "releaseHDRResource");
	ctx->ops.mfnr_network_denoise_hdr_in_raw =
	    (nx_mfnr_network_hdr_raw_fn)(uintptr_t)bionic_elf_sym(ctx->mod_mfnr, "mfnr_network_denoising_hdr_in_raw");
	ctx->ops.mfnr_network_denoise_hdr_in_raw_10 =
	    (nx_mfnr_network_hdr_raw_fn)(uintptr_t)bionic_elf_sym(ctx->mod_mfnr, "mfnr_network_denoising_hdr_in_raw_10");
	ctx->ops.mfnr_network_denoise_deghost_hdr =
	    (nx_mfnr_network_hdr_raw_fn)(uintptr_t)bionic_elf_sym(ctx->mod_mfnr, "mfnr_network_denoising_deghost_hdr");
	ctx->ops.mfnr_network_denoise_deghost_hdr_10 =
	    (nx_mfnr_network_hdr_raw_fn)(uintptr_t)bionic_elf_sym(ctx->mod_mfnr, "mfnr_network_denoising_deghost_hdr_10");
	ctx->ops.network_denoise_in_hdr_raw =
	    (nx_mfnr_network_denoise_hdr_single_fn)(uintptr_t)bionic_elf_sym(ctx->mod_mfnr, "network_denoising_in_hdr_raw");

	if (ctx->ops.model_init_with_xml == NULL || ctx->ops.model_release == NULL ||
	    ctx->ops.create_dn_res == NULL || ctx->ops.release_dn_res == NULL ||
	    ctx->ops.network_denoise_in_raw == NULL || ctx->ops.mfnr_network_denoise_in_raw == NULL) {
		ctx->last_init_rc = -6;
		fprintf(stderr, "cam3ad_mfnr: init failed rc=-6 (required libmfnr_network.so exports missing)\n");
		return -6;
	}

	ctx->hdr_ready = (ctx->ops.create_hdr_res != NULL && ctx->ops.release_hdr_res != NULL &&
	                  ctx->ops.mfnr_network_denoise_hdr_in_raw != NULL);

	if (call_model_init) {
		struct stat xml_st;
		if (ctx->xml_path[0] == '\0' || stat(ctx->xml_path, &xml_st) != 0 || xml_st.st_size <= 0) {
			ctx->last_init_rc = -7;
			fprintf(stderr, "cam3ad_mfnr: init failed rc=-7 (Stock XML missing/empty: %s)\n",
			    ctx->xml_path[0] ? ctx->xml_path : "(null)");
			return -7;
		}
		const uint64_t t0 = mfnr_mono_us();
		ctx->ops.model_init_with_xml(ctx->xml_path, ctx->mode_id);
		const uint64_t dt = mfnr_mono_us() - t0;
		ctx->last_init_us = (dt <= (uint64_t)UINT32_MAX) ? (uint32_t)dt : UINT32_MAX;
		ctx->total_init_us += dt;
		ctx->model_inits++;
		ctx->model_loaded = true;
		if (ctx->mode_id >= 1 && ctx->mode_id < 31) {
			ctx->loaded_modes_mask |= (1u << (uint32_t)ctx->mode_id);
		}
	}

	ctx->last_init_rc = 0;
	ctx->initialized = true;
	return 0;
}

int
cam3ad_mfnr_init_with_ops(cam3ad_mfnr_ctx_t *ctx, const cam3ad_mfnr_ops_t *ops,
                          const char *xml_path, int32_t mode_id)
{
	if (ctx == NULL || ops == NULL) return -1;
	if (ops->create_dn_res == NULL || ops->release_dn_res == NULL ||
	    ops->network_denoise_in_raw == NULL || ops->mfnr_network_denoise_in_raw == NULL) {
		return -2;
	}
	memset(ctx, 0, sizeof(*ctx));
	ctx->ops = *ops;
	ctx->mode_id = (mode_id > 0) ? mode_id : NX_MFNR_MODE_NORMAL;
	ctx->using_mock = true;
	ctx->hdr_ready = (ctx->ops.create_hdr_res != NULL && ctx->ops.release_hdr_res != NULL &&
	                  ctx->ops.mfnr_network_denoise_hdr_in_raw != NULL);
	if (xml_path != NULL) {
		snprintf(ctx->xml_path, sizeof(ctx->xml_path), "%s", xml_path);
	}
	if (ctx->ops.model_init_with_xml != NULL && ctx->xml_path[0] != '\0') {
		const uint64_t t0 = mfnr_mono_us();
		ctx->ops.model_init_with_xml(ctx->xml_path, ctx->mode_id);
		const uint64_t dt = mfnr_mono_us() - t0;
		ctx->last_init_us = (dt <= (uint64_t)UINT32_MAX) ? (uint32_t)dt : UINT32_MAX;
		ctx->total_init_us += dt;
		ctx->model_inits++;
		ctx->model_loaded = true;
		if (ctx->mode_id >= 1 && ctx->mode_id < 31) {
			ctx->loaded_modes_mask |= (1u << (uint32_t)ctx->mode_id);
		}
	}
	ctx->last_init_rc = 0;
	ctx->initialized = true;
	return 0;
}

bool
cam3ad_mfnr_mode_is_loaded(const cam3ad_mfnr_ctx_t *ctx, int32_t mode_id)
{
	if (ctx == NULL || !ctx->initialized || mode_id < 1 || mode_id >= 31) {
		return false;
	}
	return (ctx->loaded_modes_mask & (1u << (uint32_t)mode_id)) != 0u;
}

int
cam3ad_mfnr_ensure_mode(cam3ad_mfnr_ctx_t *ctx, const char *xml_path, int32_t mode_id)
{
	if (ctx == NULL || !ctx->initialized) return -1;
	if (mode_id < 1 || mode_id >= 31) {
		ctx->last_init_rc = -2;
		return -2;
	}
	if (cam3ad_mfnr_mode_is_loaded(ctx, mode_id)) {
		ctx->last_init_rc = 0;
		return 0;
	}
	if (xml_path == NULL || xml_path[0] == '\0' || ctx->ops.model_init_with_xml == NULL) {
		ctx->last_init_rc = -3;
		return -3;
	}
	if (!ctx->using_mock) {
		struct stat st;
		if (stat(xml_path, &st) != 0 || st.st_size <= 0) {
			ctx->last_init_rc = -4;
			return -4;
		}
	}
	const uint64_t t0 = mfnr_mono_us();
	ctx->ops.model_init_with_xml(xml_path, mode_id);
	const uint64_t dt = mfnr_mono_us() - t0;
	ctx->last_init_us = (dt <= (uint64_t)UINT32_MAX) ? (uint32_t)dt : UINT32_MAX;
	ctx->total_init_us += dt;
	ctx->model_inits++;
	const uint32_t prev_mask = ctx->loaded_modes_mask;
	ctx->loaded_modes_mask |= (1u << (uint32_t)mode_id);
	if (prev_mask == 0u || ctx->mode_id <= 0) ctx->mode_id = mode_id;
	ctx->model_loaded = true;
	ctx->last_init_rc = 0;
	return 0;
}

uint32_t
cam3ad_mfnr_release_models(cam3ad_mfnr_ctx_t *ctx)
{
	if (ctx == NULL || !ctx->initialized || ctx->ops.model_release == NULL) {
		return 0u;
	}
	uint32_t released = 0u;
	const uint64_t t0 = mfnr_mono_us();
	if (ctx->loaded_modes_mask != 0u) {
		for (int32_t m = 1; m < 31; m++) {
			if ((ctx->loaded_modes_mask & (1u << (uint32_t)m)) != 0u) {
				ctx->ops.model_release(m);
				released++;
			}
		}
	} else if (ctx->model_loaded) {
		ctx->ops.model_release(ctx->mode_id);
		released = 1u;
	}
	ctx->loaded_modes_mask = 0u;
	ctx->model_loaded = false;
	if (released > 0u) {
		const uint64_t dt = mfnr_mono_us() - t0;
		ctx->last_release_us = (dt <= (uint64_t)UINT32_MAX) ? (uint32_t)dt : UINT32_MAX;
		ctx->total_release_us += dt;
		ctx->model_releases += (uint64_t)released;
	}
	return released;
}

int
cam3ad_mfnr_switch_single_mode(cam3ad_mfnr_ctx_t *ctx, const char *xml_path, int32_t target_mode)
{
	if (ctx == NULL || !ctx->initialized) return -1;
	if (target_mode < 1 || target_mode >= 31) {
		ctx->last_init_rc = -2;
		return -2;
	}
	const uint32_t target_bit = (1u << (uint32_t)target_mode);
	if (ctx->loaded_modes_mask == target_bit && ctx->model_loaded) {
		ctx->mode_id = target_mode;
		ctx->last_init_rc = 0;
		return 0;
	}
	const uint32_t prev_mask = ctx->loaded_modes_mask;
	/* Enforce strict single-mode residency: release ALL currently loaded modes first */
	if (ctx->loaded_modes_mask != 0u || ctx->model_loaded) {
		(void)cam3ad_mfnr_release_models(ctx);
#ifdef __APPLE__
		malloc_zone_pressure_relief(NULL, 0);
#endif
	}
	int rc = cam3ad_mfnr_ensure_mode(ctx, xml_path, target_mode);
	if (rc == 0) {
		ctx->mode_id = target_mode;
		if (prev_mask != 0u && prev_mask != target_bit) {
			ctx->mode_switches++;
		}
	}
	return rc;
}

static nx_mfnr_denoising_resource_t *
create_res_for_desc(cam3ad_mfnr_ctx_t *ctx, const cam3ad_mfnr_frame_desc_t *desc)
{
	int32_t iso_local[CAM3AD_MFNR_MAX_FRAMES];
	memcpy(iso_local, desc->iso, sizeof(iso_local));
	const int32_t mode_id = (desc->mode_id > 0) ? desc->mode_id : ctx->mode_id;
	const bool requires_xml_mode = (ctx->ops.model_init_with_xml != NULL && ctx->xml_path[0] != '\0');
	if ((ctx->loaded_modes_mask != 0u || requires_xml_mode) && !cam3ad_mfnr_mode_is_loaded(ctx, mode_id)) {
		fprintf(stderr, "cam3ad_mfnr: refusing unloaded mode_id=%d (loaded_mask=%#x cam_id=%d)\n",
		    mode_id, ctx->loaded_modes_mask, desc->camera_id);
		return NULL;
	}
	if (desc->mode_name != NULL && desc->mode_name[0] != '\0' && ctx->ops.create_dn_mode_res != NULL) {
		return ctx->ops.create_dn_mode_res(
		    mode_id, desc->camera_id, desc->mode_name,
		    desc->width, desc->height, desc->num_frames, iso_local,
		    desc->black_level, desc->white_level, desc->cfa,
		    desc->network_input_depth_gain, desc->depth_gain);
	}
	return ctx->ops.create_dn_res(
	    mode_id, desc->camera_id,
	    desc->width, desc->height, desc->num_frames, iso_local,
	    desc->black_level, desc->white_level, desc->cfa,
	    desc->network_input_depth_gain, desc->depth_gain);
}

int
cam3ad_mfnr_run_stage1_single(cam3ad_mfnr_ctx_t *ctx,
                              const cam3ad_mfnr_frame_desc_t *desc,
                              uint16_t *in_raw, uint16_t *out_raw)
{
	if (ctx == NULL || !ctx->initialized || in_raw == NULL || out_raw == NULL) {
		return -1;
	}
	if (validate_frame_desc(desc, 1, 1) != 0) {
		ctx->last_run_rc = -2;
		return -2;
	}
	nx_mfnr_denoising_resource_t *res = create_res_for_desc(ctx, desc);
	if (res == NULL) {
		ctx->last_run_rc = -3;
		return -3;
	}
	ctx->ops.network_denoise_in_raw(in_raw, res, out_raw);
	ctx->ops.release_dn_res(res);
	ctx->stage1_runs++;
	ctx->last_run_rc = 0;
	return 0;
}

int
cam3ad_mfnr_run_stage2_multiframe(cam3ad_mfnr_ctx_t *ctx,
                                  const cam3ad_mfnr_frame_desc_t *desc,
                                  uint16_t **raw_frames, uint16_t *out_raw)
{
	if (ctx == NULL || !ctx->initialized || raw_frames == NULL || out_raw == NULL) {
		return -1;
	}
	if (validate_frame_desc(desc, 2, CAM3AD_MFNR_MAX_FRAMES) != 0) {
		ctx->last_run_rc = -2;
		return -2;
	}
	for (int i = 0; i < desc->num_frames; i++) {
		if (raw_frames[i] == NULL) {
			ctx->last_run_rc = -3;
			return -3;
		}
	}
	nx_mfnr_denoising_resource_t *res = create_res_for_desc(ctx, desc);
	if (res == NULL) {
		ctx->last_run_rc = -4;
		return -4;
	}
	ctx->ops.mfnr_network_denoise_in_raw(raw_frames, res, out_raw);
	ctx->ops.release_dn_res(res);
	ctx->stage2_runs++;
	ctx->last_run_rc = 0;
	return 0;
}

nx_mfnr_denoising_resource_t *
cam3ad_mfnr_create_stage2_res(cam3ad_mfnr_ctx_t *ctx,
                              const cam3ad_mfnr_frame_desc_t *desc)
{
	if (ctx == NULL || !ctx->initialized) {
		return NULL;
	}
	if (validate_frame_desc(desc, 2, CAM3AD_MFNR_MAX_FRAMES) != 0) {
		ctx->last_run_rc = -2;
		return NULL;
	}
	nx_mfnr_denoising_resource_t *res = create_res_for_desc(ctx, desc);
	if (res == NULL) {
		ctx->last_run_rc = -4;
		return NULL;
	}
	return res;
}

int
cam3ad_mfnr_run_stage2_align_merge_with_res(cam3ad_mfnr_ctx_t *ctx,
                                            const cam3ad_mfnr_frame_desc_t *desc,
                                            nx_mfnr_denoising_resource_t *res,
                                            uint16_t **raw_frames, uint16_t *out_raw)
{
	if (ctx == NULL || !ctx->initialized || res == NULL || raw_frames == NULL ||
	    out_raw == NULL || ctx->ops.mfnr_denoise_in_raw == NULL) {
		return -1;
	}
	if (validate_frame_desc(desc, 2, CAM3AD_MFNR_MAX_FRAMES) != 0) {
		ctx->last_run_rc = -2;
		return -2;
	}
	for (int i = 0; i < desc->num_frames; i++) {
		if (raw_frames[i] == NULL) {
			ctx->last_run_rc = -3;
			return -3;
		}
	}
	ctx->ops.mfnr_denoise_in_raw(raw_frames, res, out_raw);
	ctx->last_run_rc = 0;
	return 0;
}

int
cam3ad_mfnr_run_stage2_net_denoise_with_res(cam3ad_mfnr_ctx_t *ctx,
                                            const cam3ad_mfnr_frame_desc_t *desc,
                                            nx_mfnr_denoising_resource_t *res,
                                            uint16_t *merged_raw, uint16_t *out_raw)
{
	if (ctx == NULL || !ctx->initialized || res == NULL || merged_raw == NULL ||
	    out_raw == NULL || ctx->ops.network_denoise_in_raw == NULL) {
		return -1;
	}
	if (validate_frame_desc(desc, 1, CAM3AD_MFNR_MAX_FRAMES) != 0) {
		ctx->last_run_rc = -2;
		return -2;
	}
	ctx->ops.network_denoise_in_raw(merged_raw, res, out_raw);
	ctx->stage2_runs++;
	ctx->last_run_rc = 0;
	return 0;
}

void
cam3ad_mfnr_release_stage2_res(cam3ad_mfnr_ctx_t *ctx,
                               nx_mfnr_denoising_resource_t *res)
{
	if (ctx != NULL && res != NULL && ctx->ops.release_dn_res != NULL) {
		ctx->ops.release_dn_res(res);
	}
}

int
cam3ad_mfnr_run_stage2_align_merge(cam3ad_mfnr_ctx_t *ctx,
                                   const cam3ad_mfnr_frame_desc_t *desc,
                                   uint16_t **raw_frames, uint16_t *out_raw)
{
	if (ctx == NULL || !ctx->initialized || raw_frames == NULL || out_raw == NULL ||
	    ctx->ops.mfnr_denoise_in_raw == NULL) {
		return -1;
	}
	if (validate_frame_desc(desc, 2, CAM3AD_MFNR_MAX_FRAMES) != 0) {
		ctx->last_run_rc = -2;
		return -2;
	}
	for (int i = 0; i < desc->num_frames; i++) {
		if (raw_frames[i] == NULL) {
			ctx->last_run_rc = -3;
			return -3;
		}
	}
	nx_mfnr_denoising_resource_t *res = create_res_for_desc(ctx, desc);
	if (res == NULL) {
		ctx->last_run_rc = -4;
		return -4;
	}
	ctx->ops.mfnr_denoise_in_raw(raw_frames, res, out_raw);
	ctx->ops.release_dn_res(res);
	ctx->last_run_rc = 0;
	return 0;
}

int
cam3ad_mfnr_run_stage2_net_denoise(cam3ad_mfnr_ctx_t *ctx,
                                   const cam3ad_mfnr_frame_desc_t *desc,
                                   uint16_t *merged_raw, uint16_t *out_raw)
{
	if (ctx == NULL || !ctx->initialized || merged_raw == NULL || out_raw == NULL ||
	    ctx->ops.network_denoise_in_raw == NULL) {
		return -1;
	}
	if (validate_frame_desc(desc, 1, CAM3AD_MFNR_MAX_FRAMES) != 0) {
		ctx->last_run_rc = -2;
		return -2;
	}
	nx_mfnr_denoising_resource_t *res = create_res_for_desc(ctx, desc);
	if (res == NULL) {
		ctx->last_run_rc = -4;
		return -4;
	}
	ctx->ops.network_denoise_in_raw(merged_raw, res, out_raw);
	ctx->ops.release_dn_res(res);
	ctx->stage2_runs++;
	ctx->last_run_rc = 0;
	return 0;
}

float
cam3ad_mfnr_pack_adrc_preview_brightness(float adrc_gain, float preview_brightness)
{
	/*
	 * Stock createHdrDeghostResource (libmfnr_network.so @ 0x2597ec..0x259864) unpacks:
	 *   preview_brightness = floorf(packed / 10.0f)
	 *   adrc_gain          = packed - preview_brightness * 10.0f
	 */
	float adrc = (isfinite(adrc_gain) && adrc_gain > 0.0f) ? adrc_gain : 1.0f;
	if (adrc >= 10.0f) adrc = 9.999f;
	float pb = (isfinite(preview_brightness) && preview_brightness > 0.0f) ? floorf(preview_brightness) : 0.0f;
	if (pb > 100000.0f) pb = 100000.0f;
	return pb * 10.0f + adrc;
}

static bool
ccm_is_all_finite(const float *ccm)
{
	if (ccm == NULL) return false;
	for (int i = 0; i < 9; i++) {
		if (!isfinite(ccm[i])) return false;
	}
	return true;
}

static int
validate_hdr_desc(const cam3ad_mfnr_hdr_desc_t *hdr, bool require_deghost)
{
	if (hdr == NULL || hdr->low_raw == NULL) return -1;
	if (require_deghost && hdr->low_raw2 == NULL) return -2;
	if (!isfinite(hdr->low_black_level) || !isfinite(hdr->low_white_level) ||
	    hdr->low_black_level < 0.0f || hdr->low_white_level <= hdr->low_black_level) {
		return -3;
	}
	if (hdr->iso_low <= 0) return -4;
	if (!isfinite(hdr->hdr_gain) || hdr->hdr_gain <= 0.0f) return -5;
	if (!isfinite(hdr->wb_r) || !isfinite(hdr->wb_gr) || !isfinite(hdr->wb_gb) || !isfinite(hdr->wb_b) ||
	    hdr->wb_r <= 0.0f || hdr->wb_gr <= 0.0f || hdr->wb_gb <= 0.0f || hdr->wb_b <= 0.0f) {
		return -6;
	}
	if (hdr->lens_shading_map != NULL &&
	    (hdr->lsc_w <= 0 || hdr->lsc_h <= 0 || hdr->lsc_w > 256 || hdr->lsc_h > 256)) {
		return -7;
	}
	return 0;
}

#if defined(__APPLE__) && defined(__aarch64__)
/*
 * On Darwin arm64, 4-byte stack arguments (int32_t / float) are tightly packed,
 * whereas Android Bionic AAPCS64 allocates an 8-byte stack slot per argument.
 * createHDRResource takes 2 stack arguments after 8 GP + 8 FP registers:
 *   [sp+0x00] lsc_h (i32 -> uint64_t zero-extended slot), [sp+0x08] ccm (ptr).
 * createHdrDeghostResource takes 5 stack arguments after 8 GP + 8 FP registers:
 *   [sp+0x00] lens_shading_map (ptr), [sp+0x08] lsc_w (i32), [sp+0x10] lsc_h (i32),
 *   [sp+0x18] packed_adrc (f32), [sp+0x20] ccm (ptr).
 * Promoting scalar stack args to uint64_t aligns every slot byte-for-byte
 * with Bionic AAPCS64 when calling the real loaded Android ELF on iOS silicon.
 */
typedef nx_mfnr_hdr_resource_t *(*nx_mfnr_create_hdr_res_aapcs64_fn)(
    uint16_t *low_raw,
    float low_bl, float low_wl,
    int32_t iso_low,
    float wb_r, float wb_gr, float wb_gb, float wb_b, float hdr_gain,
    int32_t roi_left, int32_t roi_top, int32_t roi_right, int32_t roi_bottom,
    float *lens_shading_map, int32_t lsc_w,
    uint64_t lsc_h_slot,
    float isp_gain,
    float *ccm);

typedef nx_mfnr_hdr_resource_t *(*nx_mfnr_create_hdr_deghost_res_aapcs64_fn)(
    uint16_t *low_raw, uint16_t *low_raw2,
    float low_bl, float low_wl,
    uint8_t is_night_hdr, int32_t iso_low,
    float wb_r, float wb_gr, float wb_gb, float wb_b, float hdr_gain,
    int32_t roi_left, int32_t roi_top, int32_t roi_right, int32_t roi_bottom,
    float *lens_shading_map,
    uint64_t lsc_w_slot,
    uint64_t lsc_h_slot,
    float isp_gain,
    uint64_t packed_adrc_f32_bits_slot,
    float *ccm);
#endif

static nx_mfnr_hdr_resource_t *
create_hdr_res_for_desc(cam3ad_mfnr_ctx_t *ctx, const cam3ad_mfnr_hdr_desc_t *h, bool deghost)
{
	const float isp_gain = (isfinite(h->isp_gain) && h->isp_gain > 0.0f) ? h->isp_gain : 1.0f;
	nx_mfnr_hdr_resource_t *hdr = NULL;
	if (deghost) {
		if (ctx->ops.create_hdr_deghost_res == NULL) return NULL;
		const float packed = cam3ad_mfnr_pack_adrc_preview_brightness(
		    h->adrc_gain, h->preview_brightness);
#if defined(__APPLE__) && defined(__aarch64__)
		if (!ctx->using_mock) {
			uint32_t packed_bits = 0u;
			memcpy(&packed_bits, &packed, sizeof(packed_bits));
			nx_mfnr_create_hdr_deghost_res_aapcs64_fn fn =
			    (nx_mfnr_create_hdr_deghost_res_aapcs64_fn)(uintptr_t)ctx->ops.create_hdr_deghost_res;
			hdr = fn(
			    h->low_raw, h->low_raw2,
			    h->low_black_level, h->low_white_level,
			    h->is_night_hdr ? 1u : 0u, h->iso_low,
			    h->wb_r, h->wb_gr, h->wb_gb, h->wb_b, h->hdr_gain,
			    h->roi_left, h->roi_top, h->roi_right, h->roi_bottom,
			    h->lens_shading_map,
			    (uint64_t)(uint32_t)h->lsc_w,
			    (uint64_t)(uint32_t)h->lsc_h,
			    isp_gain,
			    (uint64_t)packed_bits,
			    h->ccm);
		} else
#endif
		{
			hdr = ctx->ops.create_hdr_deghost_res(
			    h->low_raw, h->low_raw2,
			    h->low_black_level, h->low_white_level,
			    h->is_night_hdr ? 1u : 0u, h->iso_low,
			    h->wb_r, h->wb_gr, h->wb_gb, h->wb_b, h->hdr_gain,
			    h->roi_left, h->roi_top, h->roi_right, h->roi_bottom,
			    h->lens_shading_map, h->lsc_w, h->lsc_h,
			    isp_gain, packed, h->ccm);
		}
	} else {
		if (ctx->ops.create_hdr_res == NULL) return NULL;
#if defined(__APPLE__) && defined(__aarch64__)
		if (!ctx->using_mock) {
			nx_mfnr_create_hdr_res_aapcs64_fn fn =
			    (nx_mfnr_create_hdr_res_aapcs64_fn)(uintptr_t)ctx->ops.create_hdr_res;
			hdr = fn(
			    h->low_raw,
			    h->low_black_level, h->low_white_level,
			    h->iso_low,
			    h->wb_r, h->wb_gr, h->wb_gb, h->wb_b, h->hdr_gain,
			    h->roi_left, h->roi_top, h->roi_right, h->roi_bottom,
			    h->lens_shading_map, h->lsc_w,
			    (uint64_t)(uint32_t)h->lsc_h,
			    isp_gain, h->ccm);
		} else
#endif
		{
			hdr = ctx->ops.create_hdr_res(
			    h->low_raw,
			    h->low_black_level, h->low_white_level,
			    h->iso_low,
			    h->wb_r, h->wb_gr, h->wb_gb, h->wb_b, h->hdr_gain,
			    h->roi_left, h->roi_top, h->roi_right, h->roi_bottom,
			    h->lens_shading_map, h->lsc_w, h->lsc_h,
			    isp_gain, h->ccm);
		}
		/* Stock createHDRResource hardcodes is_night_hdr=1, adrc_gain=1.0, preview_brightness=0.0;
		 * honor caller's bright_hdr / adrc_gain / preview_brightness values on the returned struct. */
		if (hdr != NULL) {
			hdr->is_night_hdr = h->is_night_hdr ? 1u : 0u;
			if (isfinite(h->adrc_gain) && h->adrc_gain >= 1.0f) {
				hdr->adrc_gain = h->adrc_gain;
			}
			if (isfinite(h->preview_brightness) && h->preview_brightness > 0.0f) {
				hdr->preview_brightness = h->preview_brightness;
			}
		}
	}
	if (hdr != NULL && isfinite(h->zoom) && h->zoom > 1.0f && ctx->ops.set_hdr_ext != NULL) {
		ctx->ops.set_hdr_ext(hdr, "zoom", h->zoom);
	}
	return hdr;
}

int
cam3ad_mfnr_run_stage3_raw_hdr(cam3ad_mfnr_ctx_t *ctx,
                               const cam3ad_mfnr_frame_desc_t *desc,
                               const cam3ad_mfnr_hdr_desc_t *hdr_desc,
                               uint16_t **raw_frames, uint16_t *out_raw)
{
	if (ctx == NULL || !ctx->initialized || raw_frames == NULL || out_raw == NULL) {
		return -1;
	}
	if (validate_frame_desc(desc, 1, CAM3AD_MFNR_MAX_FRAMES) != 0) {
		ctx->last_run_rc = -2;
		return -2;
	}
	if (validate_hdr_desc(hdr_desc, false) != 0) {
		ctx->last_run_rc = -3;
		return -3;
	}
	for (int i = 0; i < desc->num_frames; i++) {
		if (raw_frames[i] == NULL) {
			ctx->last_run_rc = -4;
			return -4;
		}
	}
	nx_mfnr_network_hdr_raw_fn run_fn = hdr_desc->use_10bit_output
	    ? ctx->ops.mfnr_network_denoise_hdr_in_raw_10
	    : ctx->ops.mfnr_network_denoise_hdr_in_raw;
	if (run_fn == NULL || ctx->ops.release_hdr_res == NULL) {
		ctx->last_run_rc = -5;
		return -5;
	}
	nx_mfnr_denoising_resource_t *res = create_res_for_desc(ctx, desc);
	if (res == NULL) {
		ctx->last_run_rc = -6;
		return -6;
	}
	/* Stock tone_map_raw (@0x2669bc) unconditionally dereferences HDRResource->ccm (float[9]).
	 * Always bind a thread-local identity 3x3 CCM when caller leaves hdr_desc->ccm NULL or non-finite. */
	float default_ccm[9] = { 1.0f, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, 0.0f, 1.0f };
	cam3ad_mfnr_hdr_desc_t hloc = *hdr_desc;
	if (!ccm_is_all_finite(hloc.ccm)) {
		hloc.ccm = default_ccm;
	}
	nx_mfnr_hdr_resource_t *hdr = create_hdr_res_for_desc(ctx, &hloc, false);
	if (hdr == NULL) {
		ctx->ops.release_dn_res(res);
		ctx->last_run_rc = -7;
		return -7;
	}
	run_fn(raw_frames, res, hdr, out_raw);
	ctx->ops.release_hdr_res(hdr);
	ctx->ops.release_dn_res(res);
	ctx->stage3_hdr_runs++;
	ctx->last_run_rc = 0;
	return 0;
}

int
cam3ad_mfnr_run_stage3_deghost_hdr(cam3ad_mfnr_ctx_t *ctx,
                                   const cam3ad_mfnr_frame_desc_t *desc,
                                   const cam3ad_mfnr_hdr_desc_t *hdr_desc,
                                   uint16_t **raw_frames, uint16_t *out_raw)
{
	if (ctx == NULL || !ctx->initialized || raw_frames == NULL || out_raw == NULL) {
		return -1;
	}
	if (validate_frame_desc(desc, 1, CAM3AD_MFNR_MAX_FRAMES) != 0) {
		ctx->last_run_rc = -2;
		return -2;
	}
	if (validate_hdr_desc(hdr_desc, true) != 0) {
		ctx->last_run_rc = -3;
		return -3;
	}
	for (int i = 0; i < desc->num_frames; i++) {
		if (raw_frames[i] == NULL) {
			ctx->last_run_rc = -4;
			return -4;
		}
	}
	nx_mfnr_network_hdr_raw_fn run_fn = hdr_desc->use_10bit_output
	    ? ctx->ops.mfnr_network_denoise_deghost_hdr_10
	    : ctx->ops.mfnr_network_denoise_deghost_hdr;
	if (run_fn == NULL || ctx->ops.release_hdr_res == NULL) {
		ctx->last_run_rc = -5;
		return -5;
	}
	nx_mfnr_denoising_resource_t *res = create_res_for_desc(ctx, desc);
	if (res == NULL) {
		ctx->last_run_rc = -6;
		return -6;
	}
	float default_ccm[9] = { 1.0f, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, 0.0f, 1.0f };
	cam3ad_mfnr_hdr_desc_t hloc = *hdr_desc;
	if (!ccm_is_all_finite(hloc.ccm)) {
		hloc.ccm = default_ccm;
	}
	nx_mfnr_hdr_resource_t *hdr = create_hdr_res_for_desc(ctx, &hloc, true);
	if (hdr == NULL) {
		ctx->ops.release_dn_res(res);
		ctx->last_run_rc = -7;
		return -7;
	}
	run_fn(raw_frames, res, hdr, out_raw);
	ctx->ops.release_hdr_res(hdr);
	ctx->ops.release_dn_res(res);
	ctx->stage3_deghost_runs++;
	ctx->last_run_rc = 0;
	return 0;
}

int
cam3ad_mfnr_run_stage3_single_hdr(cam3ad_mfnr_ctx_t *ctx,
                                  const cam3ad_mfnr_frame_desc_t *desc,
                                  const cam3ad_mfnr_hdr_desc_t *hdr_desc,
                                  uint16_t *in_raw, uint16_t *out_raw)
{
	if (ctx == NULL || !ctx->initialized || in_raw == NULL || out_raw == NULL) {
		return -1;
	}
	if (validate_frame_desc(desc, 1, 1) != 0) {
		ctx->last_run_rc = -2;
		return -2;
	}
	if (validate_hdr_desc(hdr_desc, false) != 0) {
		ctx->last_run_rc = -3;
		return -3;
	}
	/* Wave 37 binary-verified ABI fix:
	 * Stock libmfnr_network.so::network_denoising_in_hdr_raw (@0x25b72c) is an INTERNAL float32
	 * stage taking (float *in_hdr_48MiB, res, hdr, float *out_hdr_48MiB) — calling it with 24 MiB
	 * uint16_t RAW buffers overflows out_raw by 24 MiB -> guaranteed SIGSEGV @ postprocess_hdr+0x3c0
	 * (0x271974). Meanwhile mfnr_network_denoising_hdr_in_raw_10 / deghost_hdr_10 NATIVELY support
	 * num_frames == 1 via AlignMergeAlgorithm::single_frame_process (@0x25adf0) + hdr_merge +
	 * tone_map_raw -> 10-bit uint16_t output! Always route real-ELF 1N HDR through them. */
	if (!ctx->using_mock || ctx->ops.mfnr_network_denoise_hdr_in_raw_10 != NULL ||
	    ctx->ops.mfnr_network_denoise_hdr_in_raw != NULL) {
		uint16_t *single[1] = { in_raw };
		if (hdr_desc->low_raw2 != NULL &&
		    (ctx->ops.mfnr_network_denoise_deghost_hdr_10 != NULL ||
		     ctx->ops.mfnr_network_denoise_deghost_hdr != NULL)) {
			return cam3ad_mfnr_run_stage3_deghost_hdr(ctx, desc, hdr_desc, single, out_raw);
		}
		return cam3ad_mfnr_run_stage3_raw_hdr(ctx, desc, hdr_desc, single, out_raw);
	}
	if (ctx->ops.network_denoise_in_hdr_raw == NULL || ctx->ops.release_hdr_res == NULL) {
		ctx->last_run_rc = -4;
		return -4;
	}
	nx_mfnr_denoising_resource_t *res = create_res_for_desc(ctx, desc);
	if (res == NULL) {
		ctx->last_run_rc = -5;
		return -5;
	}
	float default_ccm[9] = { 1.0f, 0.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f, 0.0f, 1.0f };
	cam3ad_mfnr_hdr_desc_t hloc = *hdr_desc;
	if (!ccm_is_all_finite(hloc.ccm)) {
		hloc.ccm = default_ccm;
	}
	nx_mfnr_hdr_resource_t *hdr = create_hdr_res_for_desc(ctx, &hloc, false);
	if (hdr == NULL) {
		ctx->ops.release_dn_res(res);
		ctx->last_run_rc = -6;
		return -6;
	}
	ctx->ops.network_denoise_in_hdr_raw(in_raw, res, hdr, out_raw);
	ctx->ops.release_hdr_res(hdr);
	ctx->ops.release_dn_res(res);
	ctx->stage3_hdr_runs++;
	ctx->last_run_rc = 0;
	return 0;
}

void
cam3ad_mfnr_destroy(cam3ad_mfnr_ctx_t *ctx)
{
	if (ctx == NULL) return;
	if (ctx->initialized && ctx->ops.model_release != NULL) {
		if (ctx->loaded_modes_mask != 0u) {
			for (int32_t m = 1; m < 31; m++) {
				if ((ctx->loaded_modes_mask & (1u << (uint32_t)m)) != 0u) {
					ctx->ops.model_release(m);
				}
			}
		} else if (ctx->model_loaded) {
			ctx->ops.model_release(ctx->mode_id);
		}
	}
	memset(ctx, 0, sizeof(*ctx));
}
