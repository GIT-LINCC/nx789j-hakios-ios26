// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * cam3ad_swreg.h — Native Stock Qualcomm libswregistrationalgo.so Multi-Frame Registration (N2).
 *
 * Loads genuine RedMagic 10 Pro Android 15 libswregistrationalgo.so (5.26 MB, self-contained
 * OpenCV, ZERO non-standard DT_NEEDED, x18=0, tpidr_el0=0, 16 KiB aligned) via bionic_elf_load(),
 * closes its 6 embedded OpenCV zlib undefs (gzopen/gzclose/gzeof/gzgets/gzputs/gzrewind), and
 * wraps stock Qualcomm `register_mf` (v1.4.0) with:
 *   - Lucky-imaging Anchor selection (weighted gradient + Laplacian sharpness scoring)
 *   - Mutual-exclusion config enforcement (centered origin with scale=1.0, never violating
 *     libswregistrationalgo.so's "cannot move origin and resize simultaneously" guard)
 *   - Analytical centered homography rescaling from DS4/input resolution to full-res ICA1 grid
 *   - 4-layer geometric & confidence gating rejecting low-confidence matches, singular warps,
 *     excessive hand-shake displacement, and strong parallax/perspective distortion
 *   - Bit-exact Qualcomm SM8750 Titan 980 ICA1 24-bit float24 hardware word encoding
 *
 * Pure-C algorithmic, ABI, rescaling, gating, and multi-frame pipeline functions (with pluggable
 * mock register_mf callback) are host-testable under ASan+LSan+UBSan via -DCAM3AD_SWREG_HOST_TEST.
 */
#ifndef CAM3AD_SWREG_H
#define CAM3AD_SWREG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef CAM3AD_SWREG_HOST_TEST
#include "bionic_elf.h"
#else
typedef struct bionic_elf_ctx bionic_elf_ctx_t;
typedef struct bionic_elf_module bionic_elf_module_t;
#endif

#define CAM3AD_SWREG_MAX_FRAMES         8u
#define CAM3AD_SWREG_STOCK_CONF_PASS    256

/* ---- Frame Rejection Reason Bitmask ---- */
#define CAM3AD_SWREG_REJ_NONE           0u
#define CAM3AD_SWREG_REJ_CALL_FAILED    (1u << 0) /* register_mf returned != 0 */
#define CAM3AD_SWREG_REJ_LOW_CONF       (1u << 1) /* confidence < min_confidence */
#define CAM3AD_SWREG_REJ_NON_FINITE     (1u << 2) /* NaN/Inf or |H[8]| < 1e-3 */
#define CAM3AD_SWREG_REJ_BAD_DET        (1u << 3) /* 2x2 det outside [min_det, max_det] */
#define CAM3AD_SWREG_REJ_EXCESS_SHAKE   (1u << 4) /* max corner shift > max_corner_disp_px */
#define CAM3AD_SWREG_REJ_EXCESS_PERSP   (1u << 5) /* projective tilt / parallax > max_persp_dev */
#define CAM3AD_SWREG_REJ_INVALID_INPUT  (1u << 6) /* invalid frame ptr / dims / cfg */

/* ---- Binary-Verified 32-byte Frame Descriptor (com.qti.node.swregistration.so + libswregistrationalgo.so) ---- */
typedef struct {
	const void *data;      /* +0x00: luma plane pointer (8-bit or 16-bit unpacked) */
	uint32_t    width;     /* +0x08: image width in pixels */
	uint32_t    height;    /* +0x0c: image height in pixels */
	uint32_t    stride;    /* +0x10: row stride in bytes (0 defaults to width) */
	uint32_t    bit_depth; /* +0x14: 8 for 8-bit, 10..16 for 16-bit */
	uint32_t    is_16bit;  /* +0x18: 0 = 8-bit NV12/Y, 1 = 16-bit shifted by (bit_depth - 8) */
	uint32_t    format;    /* +0x1c: 0 = linear planar luma, 1 = packed 4B/2x2 */
} cam3ad_swreg_frame_t;

/* ---- Binary-Verified 32-byte Registration Config (libswregistrationalgo.so:0xc1290..0xc2470) ---- */
typedef struct {
	uint32_t resize_width;    /* +0x00: MUST be 0 when origin != (0,0) */
	uint32_t resize_height;   /* +0x04: MUST be 0 when origin != (0,0) */
	uint32_t origin_x;        /* +0x08: centered coordinate origin X (w / 2) */
	uint32_t origin_y;        /* +0x0c: centered coordinate origin Y (h / 2) */
	double   resize_factor_x; /* +0x10: MUST be 1.0 when origin != (0,0) */
	double   resize_factor_y; /* +0x18: MUST be 1.0 when origin != (0,0) */
} cam3ad_swreg_cfg_t;

_Static_assert(sizeof(cam3ad_swreg_frame_t) == 32u, "cam3ad_swreg_frame_t must be 32 bytes");
_Static_assert(offsetof(cam3ad_swreg_frame_t, data)      == 0x00u, "data @+0x00");
_Static_assert(offsetof(cam3ad_swreg_frame_t, width)     == 0x08u, "width @+0x08");
_Static_assert(offsetof(cam3ad_swreg_frame_t, height)    == 0x0cu, "height @+0x0c");
_Static_assert(offsetof(cam3ad_swreg_frame_t, stride)    == 0x10u, "stride @+0x10");
_Static_assert(offsetof(cam3ad_swreg_frame_t, bit_depth) == 0x14u, "bit_depth @+0x14");
_Static_assert(offsetof(cam3ad_swreg_frame_t, is_16bit)  == 0x18u, "is_16bit @+0x18");
_Static_assert(offsetof(cam3ad_swreg_frame_t, format)    == 0x1cu, "format @+0x1c");

_Static_assert(sizeof(cam3ad_swreg_cfg_t) == 32u, "cam3ad_swreg_cfg_t must be 32 bytes");
_Static_assert(offsetof(cam3ad_swreg_cfg_t, resize_width)    == 0x00u, "resize_width @+0x00");
_Static_assert(offsetof(cam3ad_swreg_cfg_t, resize_height)   == 0x04u, "resize_height @+0x04");
_Static_assert(offsetof(cam3ad_swreg_cfg_t, origin_x)        == 0x08u, "origin_x @+0x08");
_Static_assert(offsetof(cam3ad_swreg_cfg_t, origin_y)        == 0x0cu, "origin_y @+0x0c");
_Static_assert(offsetof(cam3ad_swreg_cfg_t, resize_factor_x) == 0x10u, "resize_factor_x @+0x10");
_Static_assert(offsetof(cam3ad_swreg_cfg_t, resize_factor_y) == 0x18u, "resize_factor_y @+0x18");

/* Stock libswregistrationalgo.so C function pointer types */
typedef int (*cam3ad_swreg_register_mf_fn)(
    const cam3ad_swreg_frame_t *anchor,
    const cam3ad_swreg_frame_t *ref,
    const cam3ad_swreg_cfg_t   *cfg,
    float                       out_matrix[9],
    int32_t                    *out_confidence);

typedef void (*cam3ad_swreg_print_ver_fn)(void);

typedef struct {
	int32_t min_confidence;       /* default 128 (stock returns 256 on match, 0 on fail) */
	float   min_det;              /* default 0.80f */
	float   max_det;              /* default 1.25f */
	float   max_corner_disp_px;   /* if > 0, explicit full-res pixel bound; else frac * diag */
	float   max_corner_disp_frac; /* default 0.06f (~307 px on 4096x3072) */
	float   max_persp_dev;        /* default 0.25f (|h20*W/2| + |h21*H/2| <= 0.25) */
	bool    select_sharpest;      /* default true: lucky-imaging anchor selection */
} cam3ad_swreg_policy_t;

typedef struct {
	uint32_t src_index;          /* original burst index [0..num_frames-1] */
	bool     is_anchor;          /* true for chosen anchor frame */
	bool     accepted;           /* true iff usable for Titan 980 MFNR blend */
	uint32_t reject_flags;       /* CAM3AD_SWREG_REJ_* bitmask */
	int32_t  confidence;         /* raw stock register_mf confidence (0 or 256) */
	float    sharpness_score;    /* anchor-selector sharpness score */
	float    max_corner_disp_px; /* full-res worst corner displacement in pixels */
	float    det_2x2;            /* normalized linear 2x2 determinant */
	float    persp_dev;          /* max corner projective denominator deviation */
	float    h_raw[9];           /* raw matrix returned by register_mf at reg resolution */
	double   h_full[9];          /* centered full-res 3x3 matrix (H[8] == 1.0, identity if rejected) */
	uint32_t ica1_hw[9];         /* encoded Titan 980 IPE680 ICA1 24-bit float24 hardware words */
} cam3ad_swreg_frame_res_t;

typedef struct {
	uint32_t                 num_frames;
	uint32_t                 anchor_index;
	uint32_t                 accepted_count; /* includes anchor (always >= 1 if num_frames >= 1) */
	uint32_t                 rejected_count;
	uint32_t                 full_width;
	uint32_t                 full_height;
	cam3ad_swreg_frame_res_t frames[CAM3AD_SWREG_MAX_FRAMES];
} cam3ad_swreg_burst_res_t;

typedef struct {
	bool                        ready;
	bool                        fastcv_loaded;
	bionic_elf_module_t        *swreg_mod;
	bionic_elf_module_t        *fastcv_mod;
	cam3ad_swreg_register_mf_fn fn_register_mf;
	cam3ad_swreg_print_ver_fn   fn_print_version;
} cam3ad_swreg_ctx_t;

/* ---- Pure-C Helpers (Available in BOTH Production arm64 & Host Test) ---- */
void cam3ad_swreg_policy_default(cam3ad_swreg_policy_t *pol);

/* Construct a legal centered-origin config guaranteed never to trip stock's mutual-exclusion check. */
void cam3ad_swreg_make_centered_cfg(uint32_t reg_w, uint32_t reg_h, cam3ad_swreg_cfg_t *out_cfg);

/* Verify libswregistrationalgo.so mutual-exclusion rule ("cannot move origin and resize simultaneously"). */
bool cam3ad_swreg_cfg_is_valid(const cam3ad_swreg_cfg_t *cfg);

/* Compute weighted gradient + Laplacian sharpness over burst and pick sharpest valid anchor index. */
uint32_t cam3ad_swreg_select_anchor(const cam3ad_swreg_frame_t *frames, uint32_t num_frames,
    float *scores_out);

/* Analytically rescale a centered 3x3 homography from (src_w, src_h) to (dst_w, dst_h). */
bool cam3ad_swreg_rescale_centered_h(const float h_src[9], uint32_t src_w, uint32_t src_h,
    uint32_t dst_w, uint32_t dst_h, double h_dst[9]);

/* 4-layer geometric & confidence validation gate; returns 0 (CAM3AD_SWREG_REJ_NONE) iff accepted. */
uint32_t cam3ad_swreg_validate_homography(const double h_full[9], uint32_t full_w, uint32_t full_h,
    int32_t confidence, const cam3ad_swreg_policy_t *pol,
    float *out_max_disp_px, float *out_det, float *out_persp_dev);

/* Exact Qualcomm SM8750 Titan 980 IPE680 ICA1 24-bit float24 codec (matches camera_isp_spectra.c). */
uint32_t cam3ad_swreg_encode_ica1_f24(double val);
double   cam3ad_swreg_decode_ica1_f24(uint32_t word);
void     cam3ad_swreg_encode_ica1_hw(const double h_full[9], uint32_t out_hw[9]);

/* Bind a custom register_mf function (e.g., deterministic host test mock or loaded stock symbol). */
void cam3ad_swreg_init_with_fn(cam3ad_swreg_ctx_t *ctx, cam3ad_swreg_register_mf_fn fn_reg);

/* Align a single (anchor, ref) frame pair and apply scaling + 4-layer rejection gate + ICA1 encoding. */
int cam3ad_swreg_align_pair(const cam3ad_swreg_ctx_t *ctx,
    const cam3ad_swreg_frame_t *anchor, const cam3ad_swreg_frame_t *ref,
    uint32_t full_w, uint32_t full_h, const cam3ad_swreg_policy_t *pol,
    cam3ad_swreg_frame_res_t *out_res);

/* Full multi-frame (up to 8 frames, typical 5F) burst alignment: anchor pick + N-1 register_mf + gate. */
int cam3ad_swreg_align_burst(const cam3ad_swreg_ctx_t *ctx,
    const cam3ad_swreg_frame_t *frames, uint32_t num_frames,
    uint32_t full_w, uint32_t full_h, const cam3ad_swreg_policy_t *pol,
    cam3ad_swreg_burst_res_t *out_burst);

#ifndef CAM3AD_SWREG_HOST_TEST
/*
 * Register the 6 embedded OpenCV zlib shims (gzopen/gzclose/gzeof/gzgets/gzputs/gzrewind) into elf.
 * Returns number of registered shims (>= 0) or negative on error.
 */
int cam3ad_swreg_register_shims(bionic_elf_ctx_t *elf);

/*
 * Register zlib shims, load libswregistrationalgo.so (and optionally probe libfastcvopt.so if
 * try_fastcv is true), and resolve register_mf + print_registration_version.
 * Returns 0 on success, negative on error.
 */
int cam3ad_swreg_init(cam3ad_swreg_ctx_t *ctx, bionic_elf_ctx_t *elf,
    const char *lib_dir, bool try_fastcv);

void cam3ad_swreg_destroy(cam3ad_swreg_ctx_t *ctx);
#endif /* !CAM3AD_SWREG_HOST_TEST */

#endif /* CAM3AD_SWREG_H */
