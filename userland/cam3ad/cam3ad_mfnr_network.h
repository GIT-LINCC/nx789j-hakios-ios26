// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * cam3ad_mfnr_network.h — Native Stock libmfnr_network.so (Stage 1 Single-Frame + Stage 2 Multi-Frame RAW MFNR)
 * wrapper for NX789J iOS 26.6.2 (SM8750 / RedMagic 10 Pro).
 *
 * Bridges:
 *   - Stock libmfnr_network.so (v1.5.5-RelWithDebInfo_raw_hdr_09b1e0b6_24123019)
 *   - Stock libtensorflowlite_jni.so + libtflite_model_denoised_528_528.so (via XNNPACK 4-thread NEON)
 *   - cam3ad_stock_opencl_shim (56 OpenCL cl* symbols + 5 bit-exact Low-Light MFNR kernels)
 *   - Stock mfnr_network_denoise_config*.xml (camera_id 0=OV50E40, 1=OV16A1Q UDC, 2=OV50D40 UW, 3=OV02F10 Macro)
 */
#ifndef CAM3AD_MFNR_NETWORK_H
#define CAM3AD_MFNR_NETWORK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "bionic_elf.h"
#include "nx789j_stock_algo_c_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CAM3AD_MFNR_MIN_FRAMES  1
#define CAM3AD_MFNR_MAX_FRAMES  8

typedef enum {
	CAM3AD_MFNR_CAM_MAIN_OV50E40   = 0,
	CAM3AD_MFNR_CAM_UDC_OV16A1Q    = 1,
	CAM3AD_MFNR_CAM_UW_OV50D40     = 2,
	CAM3AD_MFNR_CAM_MACRO_OV02F10  = 3,
	CAM3AD_MFNR_CAM_ISZ_OV50E40    = 30,
} cam3ad_mfnr_camera_id_t;

typedef struct {
	int32_t camera_id;
	float   k1;
	float   k2;
	float   s1;
	float   s2;
	float   s3;
	float   black_level;
	float   white_level;
	int32_t max_analog_iso;
	int32_t num_w;
	int32_t num_h;
	float   min_net_ratio;
	float   clahe_strength;
} cam3ad_mfnr_stock_noise_profile_t;

typedef struct {
	int32_t  camera_id;                /* 0, 1, 2, 3, or 30 */
	int32_t  mode_id;                  /* NX_MFNR_MODE_NORMAL / NIGHT / RENWEN / MOON */
	const char *mode_name;             /* Optional sub-mode ("udc") or NULL */
	int32_t  width;                    /* RAW width (must be multiple of 8, >= 64) */
	int32_t  height;                   /* RAW height (must be multiple of 8, >= 64) */
	int32_t  num_frames;               /* 1 for Stage 1; 2..8 for Stage 2 MFNR */
	int32_t  iso[CAM3AD_MFNR_MAX_FRAMES];
	float    black_level;              /* e.g. 64.0f (10-bit RAW) */
	float    white_level;              /* e.g. 1023.0f (10-bit RAW) */
	int32_t  cfa;                      /* Bayer CFA 0..3 */
	float    network_input_depth_gain; /* e.g. 1.0f (or 16.0f for 14-bit) */
	float    depth_gain;               /* e.g. 1.0f */
} cam3ad_mfnr_frame_desc_t;

typedef struct {
	uint16_t *low_raw;            /* Short-exposure RAW frame 0 (required) */
	uint16_t *low_raw2;           /* Short-exposure RAW frame 1 (required for DeghostHDR) */
	float     low_black_level;    /* e.g. 64.0f */
	float     low_white_level;    /* e.g. 1023.0f */
	int32_t   iso_low;            /* Short-exposure ISO (> 0) */
	bool      is_night_hdr;       /* Night HDR vs Bright HDR flag */
	bool      use_10bit_output;   /* Select *_10 variant (10-bit packed/scaled RAW output) */
	float     wb_r;
	float     wb_gr;
	float     wb_gb;
	float     wb_b;
	float     hdr_gain;           /* Normal / Short exposure ratio (> 0) */
	float     isp_gain;           /* ISP digital gain (>= 1.0f) */
	float     adrc_gain;          /* ADRC gain (default 1.0f) */
	float     preview_brightness; /* Preview brightness for DeghostHDR packing */
	float     zoom;               /* Zoom factor (> 1.0f triggers setHDRResourceExtension("zoom")) */
	int32_t   roi_left;
	int32_t   roi_top;
	int32_t   roi_right;
	int32_t   roi_bottom;
	float    *lens_shading_map;   /* Optional LSC float[lsc_w*lsc_h*4] */
	int32_t   lsc_w;
	int32_t   lsc_h;
	float    *ccm;                /* Optional 3x3 CCM float[9] */
} cam3ad_mfnr_hdr_desc_t;

/* Single-frame HDR RAW denoise entrypoint in libmfnr_network.so */
typedef void (*nx_mfnr_network_denoise_hdr_single_fn)(
    uint16_t *in_raw, nx_mfnr_denoising_resource_t *res,
    nx_mfnr_hdr_resource_t *hdr, uint16_t *out_raw);

typedef struct {
	nx_mfnr_model_init_xml_fn             model_init_with_xml;
	nx_mfnr_model_release_fn              model_release;
	nx_mfnr_create_dn_res_fn              create_dn_res;
	nx_mfnr_create_dn_mode_res_fn         create_dn_mode_res;
	nx_mfnr_release_dn_res_fn             release_dn_res;
	nx_mfnr_network_denoise_raw_fn        network_denoise_in_raw;
	nx_mfnr_network_mfnr_raw_fn           mfnr_network_denoise_in_raw;
	/* Wave 19: Stock mfnr_denoising_in_raw (OpenCL align+merge only) for zero-overlap 2-phase MFNR */
	nx_mfnr_network_mfnr_raw_fn           mfnr_denoise_in_raw;
	/* Stage 3: RawHDR & DeghostHDR (bright_hdr / night_hdr) */
	nx_mfnr_create_hdr_res_fn             create_hdr_res;
	nx_mfnr_create_hdr_deghost_res_fn     create_hdr_deghost_res;
	nx_mfnr_set_hdr_ext_fn                set_hdr_ext;
	nx_mfnr_release_hdr_res_fn            release_hdr_res;
	nx_mfnr_network_hdr_raw_fn            mfnr_network_denoise_hdr_in_raw;
	nx_mfnr_network_hdr_raw_fn            mfnr_network_denoise_hdr_in_raw_10;
	nx_mfnr_network_hdr_raw_fn            mfnr_network_denoise_deghost_hdr;
	nx_mfnr_network_hdr_raw_fn            mfnr_network_denoise_deghost_hdr_10;
	nx_mfnr_network_denoise_hdr_single_fn network_denoise_in_hdr_raw;
} cam3ad_mfnr_ops_t;

typedef struct {
	bool               initialized;
	bool               model_loaded;
	bool               using_mock;
	bool               hdr_ready;
	int32_t            mode_id;
	uint32_t           loaded_modes_mask; /* bit (1u << mode_id) for each initialized Stock XML mode */
	int32_t            last_init_rc;      /* 0 on success, negative init error code on failure */
	int32_t            last_run_rc;       /* 0 on last run ok, negative on validation/runtime failure */
	uint32_t           unres_tflite;      /* unresolved symbols in libtensorflowlite_jni.so */
	uint32_t           unres_model;       /* unresolved symbols in libtflite_model_denoised_528_528.so */
	uint32_t           unres_mfnr;        /* unresolved symbols in libmfnr_network.so */
	char               xml_path[384];
	bionic_elf_module_t *mod_tflite;
	bionic_elf_module_t *mod_model;
	bionic_elf_module_t *mod_mfnr;
	cam3ad_mfnr_ops_t  ops;
	uint64_t           stage1_runs;
	uint64_t           stage2_runs;
	uint64_t           stage3_hdr_runs;
	uint64_t           stage3_deghost_runs;
	uint64_t           model_releases;    /* cross-camera / idle TFLite model release count */
	/* Wave 18: monotonic init/release latency & burst/mode-switch telemetry */
	uint64_t           model_inits;
	uint64_t           mode_switches;
	uint32_t           last_init_us;
	uint32_t           last_release_us;
	uint64_t           total_init_us;
	uint64_t           total_release_us;
} cam3ad_mfnr_ctx_t;

/* Register OpenCL + TFLite + zlib shims required to close libmfnr_network.so with 0 UNDEFs */
int  cam3ad_mfnr_register_shims(bionic_elf_ctx_t *elf);

/* Canonical 4-sensor Stock XML camera_id <-> runtime kernel sensor_id mapping:
 *   cam_id 0 (OV50E40 Wide) <-> sid 1 | cam_id 1 (OV16A1Q UDC) <-> sid 2
 *   cam_id 2 (OV50D40 UW)   <-> sid 3 | cam_id 3 (OV02F10 Macro) <-> sid 0
 *   cam_id 30 (OV50E40 ISZ) <-> sid 1 (is_isz_2x=true) */
uint32_t cam3ad_mfnr_camera_id_to_sensor_id(uint32_t camera_id);
uint32_t cam3ad_mfnr_sensor_id_to_camera_id(uint32_t sensor_id, bool is_isz_2x);

/* Lookup verified Stock NX789J XML noise parameters for camera_id (0, 1, 2, 3, 30) */
int  cam3ad_mfnr_get_stock_noise_profile(int32_t camera_id, int32_t mode_id,
                                         cam3ad_mfnr_stock_noise_profile_t *out_prof);

/* Resolve Stock XML path (prefers mode-specific file in xml_dir, falls back to base config) */
int  cam3ad_mfnr_resolve_xml_path(const char *xml_dir, int32_t mode_id, bool is_udc,
                                  char *out_path, size_t out_sz);

/* Initialize real Stock libmfnr_network.so + libtensorflowlite_jni.so via bionic_elf */
int  cam3ad_mfnr_init(cam3ad_mfnr_ctx_t *ctx, bionic_elf_ctx_t *elf,
                      const char *xml_path, int32_t mode_id, bool call_model_init);

/* Initialize with explicit function table (for host x86_64 ASan+LSan+UBSan unit tests) */
int  cam3ad_mfnr_init_with_ops(cam3ad_mfnr_ctx_t *ctx, const cam3ad_mfnr_ops_t *ops,
                               const char *xml_path, int32_t mode_id);

/* Multi-mode XML registration (e.g., lazy NX_MFNR_MODE_NIGHT alongside NX_MFNR_MODE_NORMAL) */
bool     cam3ad_mfnr_mode_is_loaded(const cam3ad_mfnr_ctx_t *ctx, int32_t mode_id);
int      cam3ad_mfnr_ensure_mode(cam3ad_mfnr_ctx_t *ctx, const char *xml_path, int32_t mode_id);
/* Release loaded TFLite model tensors (~60-110 MiB) while keeping Stock ELF loaded for lazy reload */
uint32_t cam3ad_mfnr_release_models(cam3ad_mfnr_ctx_t *ctx);
/* Strict single-mode residency: releases any other loaded mode BEFORE loading target_mode
 * so Day (mode=1) and Night (mode=2) TFLite interpreters NEVER coexist (~240 MiB saved!). */
int      cam3ad_mfnr_switch_single_mode(cam3ad_mfnr_ctx_t *ctx, const char *xml_path, int32_t target_mode);

/* Stage 1 (0-OpenCL): Single-frame RAW neural denoise via network_denoising_in_raw() */
int  cam3ad_mfnr_run_stage1_single(cam3ad_mfnr_ctx_t *ctx,
                                   const cam3ad_mfnr_frame_desc_t *desc,
                                   uint16_t *in_raw, uint16_t *out_raw);

/* Stage 2 (OpenCL 5-kernel + Halide FFT align + merge_multi_frame + TFLite XNNPACK):
 * Multi-frame RAW MFNR via mfnr_network_denoising_in_raw() */
int  cam3ad_mfnr_run_stage2_multiframe(cam3ad_mfnr_ctx_t *ctx,
                                       const cam3ad_mfnr_frame_desc_t *desc,
                                       uint16_t **raw_frames, uint16_t *out_raw);
/* Wave 19/26: Two-phase Stock Stage 2 MFNR with shared DenoisingResource lifecycle:
 * preserves Phase 1 mfnr_denoising_in_raw() mutated state (res->var_scale +0x50, res->net_ratio +0x68,
 * res->iso_ref +0x48, res->is_dark +0x3c) verbatim into Phase 2 network_denoising_in_raw(), achieving
 * 100% bit-exact parity with Stock mfnr_network_denoising_in_raw() while freeing frames[1..N-1]+SVM cache! */
nx_mfnr_denoising_resource_t *cam3ad_mfnr_create_stage2_res(cam3ad_mfnr_ctx_t *ctx,
                                                            const cam3ad_mfnr_frame_desc_t *desc);
int  cam3ad_mfnr_run_stage2_align_merge_with_res(cam3ad_mfnr_ctx_t *ctx,
                                                 const cam3ad_mfnr_frame_desc_t *desc,
                                                 nx_mfnr_denoising_resource_t *res,
                                                 uint16_t **raw_frames, uint16_t *out_raw);
int  cam3ad_mfnr_run_stage2_net_denoise_with_res(cam3ad_mfnr_ctx_t *ctx,
                                                 const cam3ad_mfnr_frame_desc_t *desc,
                                                 nx_mfnr_denoising_resource_t *res,
                                                 uint16_t *merged_raw, uint16_t *out_raw);
void cam3ad_mfnr_release_stage2_res(cam3ad_mfnr_ctx_t *ctx,
                                    nx_mfnr_denoising_resource_t *res);

/* Legacy standalone two-phase wrappers (retained for backward compatibility) */
int  cam3ad_mfnr_run_stage2_align_merge(cam3ad_mfnr_ctx_t *ctx,
                                        const cam3ad_mfnr_frame_desc_t *desc,
                                        uint16_t **raw_frames, uint16_t *out_raw);
int  cam3ad_mfnr_run_stage2_net_denoise(cam3ad_mfnr_ctx_t *ctx,
                                        const cam3ad_mfnr_frame_desc_t *desc,
                                        uint16_t *merged_raw, uint16_t *out_raw);

/* Stage 3 (Full 32-kernel OpenCL RawHDR / adaptive_shot:bright_hdr & DeghostHDR):
 * Multi-frame RAW HDR via mfnr_network_denoising_hdr_in_raw[_10]() and
 * dual-short DeghostHDR via mfnr_network_denoising_deghost_hdr[_10](). */
float cam3ad_mfnr_pack_adrc_preview_brightness(float adrc_gain, float preview_brightness);

int  cam3ad_mfnr_run_stage3_raw_hdr(cam3ad_mfnr_ctx_t *ctx,
                                    const cam3ad_mfnr_frame_desc_t *desc,
                                    const cam3ad_mfnr_hdr_desc_t *hdr_desc,
                                    uint16_t **raw_frames, uint16_t *out_raw);

int  cam3ad_mfnr_run_stage3_deghost_hdr(cam3ad_mfnr_ctx_t *ctx,
                                        const cam3ad_mfnr_frame_desc_t *desc,
                                        const cam3ad_mfnr_hdr_desc_t *hdr_desc,
                                        uint16_t **raw_frames, uint16_t *out_raw);

int  cam3ad_mfnr_run_stage3_single_hdr(cam3ad_mfnr_ctx_t *ctx,
                                       const cam3ad_mfnr_frame_desc_t *desc,
                                       const cam3ad_mfnr_hdr_desc_t *hdr_desc,
                                       uint16_t *in_raw, uint16_t *out_raw);

void cam3ad_mfnr_destroy(cam3ad_mfnr_ctx_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* CAM3AD_MFNR_NETWORK_H */
