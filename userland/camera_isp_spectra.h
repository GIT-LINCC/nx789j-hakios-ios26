// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * SM8750 Qualcomm Spectra Titan 980 hardware ISP (OFE on icp1 -> IPE680 on icp0)
 * still-capture integration via /dev/redwood-spectra and relocatable Multi-ISO SPG3
 * Golden Blob (/redwood/fw/spectra_golden_p3.bin).
 */
#ifndef CAMERA_ISP_SPECTRA_H
#define CAMERA_ISP_SPECTRA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifndef CAMERA_ISP_SPECTRA_HOST_TEST
#include "camera_isp.h"
#endif

#define SPG3_MAGIC                  0x33475053u /* "SPG3" */
#define SPG3_VERSION                3u
#define SPG3_MAX_STAGES             4u
#define SPG3_MAX_BUFS               48u
#define SPG3_MAX_PRESETS            16u

#define SPG3_ROLE_CMD_STATIC        0u
#define SPG3_ROLE_SCRATCH_SH        1u
#define SPG3_ROLE_SCRATCH_IO        2u
#define SPG3_ROLE_IO_RAW_IN         3u
#define SPG3_ROLE_IO_UBWC_MID       4u
#define SPG3_ROLE_IO_PD10_DS4       5u
#define SPG3_ROLE_IO_PD10_DS16      6u
#define SPG3_ROLE_IO_PD10_DS64      7u
#define SPG3_ROLE_IO_NV12_OUT       8u
#define SPG3_ROLE_CONFIG_IO         9u

#define SPG3_RAW_FMT_PLAIN16_14     0u
#define SPG3_RAW_FMT_MIPI_RAW10     1u

/* spg3_preset_desc.pad discriminator (zero ABI change to 16-byte spg3_preset_desc) */
#define SPG3_PRESET_KIND_ISO        0u  /* iso = ISO tier (100..3200); orthogonal to ADRC */
#define SPG3_PRESET_KIND_OFE_ADRC   1u  /* iso = drc_milli (1000..2400); genuine OFE BGTM+LTM */

/* Dynamic 3A CDM register patch kinds (verified via Android 15 Camera2 differential probe) */
#define SPG3_DYN_OFE_WB_G_Q10       1u  /* OFE 0x0d868: round(G * 1024) */
#define SPG3_DYN_OFE_WB_B_Q10       2u  /* OFE 0x0d86c: round(B * 1024) */
#define SPG3_DYN_OFE_WB_R_Q10       3u  /* OFE 0x0d870: round(R * 1024) */
#define SPG3_DYN_OFE_WB_GB_Q12      4u  /* OFE 0x0d4d0: (G_q12 << 16) | B_q12 */
#define SPG3_DYN_OFE_WB_R_HI_Q12    5u  /* OFE 0x0d4d4: (R_q12 << 16) */
#define SPG3_DYN_OFE_WB_R_Q12       6u  /* OFE 0x0ce78: R_q12 */
#define SPG3_DYN_OFE_WB_B_Q12       7u  /* OFE 0x0ce7c: B_q12 */
#define SPG3_DYN_OFE_WB_INV_R_Q12   8u  /* OFE 0x0ce80: round(4096 / R) */
#define SPG3_DYN_OFE_WB_INV_B_Q12   9u  /* OFE 0x0ce84: round(4096 / B) */
#define SPG3_DYN_OFE_DG_Q10         10u /* OFE 0x0d270/0x0d274: (dg_q10 << 16) | dg_q10 */
#define SPG3_DYN_IPE_CCM_6REGS      11u /* IPE 0x15768..0x1577c: 6 u32s, 12-bit signed Q7 */
#define SPG3_DYN_IPE_GAMMA_256      12u /* IPE 0x01/02/03_014e08: 256 u32s, (delta_10b<<10)|base_10b */
#define SPG4_DYN_ICA1_MAT9          13u /* IPE MfsrBlend0_IPE1 ICA1 0x01004008: 9 u32s, float24 */

/* Titan 980 OFE LTM203 / GTM133 hardware DMI selectors (verified from libcamxofehwl.so @0x6025c/0x7f104) */
#define SPG3_OFE_DMI_BGTM           0x01004008u /* 2048 B */
#define SPG3_OFE_DMI_GTM133         0x0100d008u /* 256 B  (64 x u32) */
#define SPG3_OFE_DMI_LTM_MCURVE     0x03004508u /* 256 B  (64 x u32: 12b base + 12b signed delta) */
#define SPG3_OFE_DMI_LTM_MSCALE     0x04004508u /* 512 B  (64 x u64: 17b base + 17b signed delta << 17) */
#define SPG3_OFE_DMI_LTM_SCURVE     0x06004508u /* 64 B   (16 x u32: 12b base + 12b signed delta) */
#define SPG3_OFE_DMI_LTM_SSCALE     0x07004508u /* 64 B   (16 x u32: 12b base + 12b signed delta) */
#define SPG3_MAX_LTM_TARGETS        32u
#define SPG4_MAX_LTM_TARGETS        128u

/* Phase N4: Titan 980 IPE680 silicon-verified ANR142 & ASF352 dynamic Chromatix targets */
#define SPG3_IPE_REG_ANR_P0_SCALE   0x00004a48u /* ANR142 Pass 0 Bin 16 noise scale peak (213..384 = 0xd5..0x180) */
#define SPG3_IPE_DMI_ASF_GAIN       0x01011c08u /* ASF352 DMI word0: (pos_u8<<24)|(neg_u8<<16)|0xff00 */
#define SPG_NR_TARGET_ANR_P0_SCALE  1u
#define SPG_NR_TARGET_ASF_GAIN_W0   2u
#define SPG3_MAX_NR_TARGETS         16u
#define SPG4_MAX_NR_TARGETS         64u

/* Phase N4: OV50E40 Mode 9 2-Exposure Staggered HDR (SHDR / DOL-HDR) hardware constants */
#define OV50E40_SHDR_MODE9_W        4096u
#define OV50E40_SHDR_MODE9_H        2304u
#define OV50E40_SHDR_MODE9_FLL      3124u /* 0x0c34 @ 30.01 fps, llp=800 */
#define OV50E40_SHDR_LINE_BUF_OH    74u   /* 0x48 + 2 hardware staggered line-buffer overhead */
#define OV50E40_SHDR_MAX_REGS       24u
#define SPG4_STOCK_ISO_TIERS        11u   /* T0 (100) .. T10 (25600) from com.zte.tuned.zte_ov50e40_aston.bin */

/* ---- Phase A Multi-Frame Hardware MFNR (SPG4 / SP4Z) --------------------------------------- */
#define SPG4_MAGIC                  0x34475053u /* "SPG4" */
#define SP4Z_MAGIC                  0x5a345053u /* "SP4Z" zlib-compressed SPG4 */
#define SPG4_VERSION                4u
#define SPG4_VERSION_PRESETS        5u          /* SPG4 v5: appends SP4P multi-ISO & multi-ADRC presets */
#define SPG4_PRESET_MAGIC           0x50345053u /* "SP4P" */
#define SPG4_MAX_CTXS               16u
#define SPG4_MAX_STAGES             32u
#define SPG4_MAX_BUFS               128u
#define SPG4_MAX_RAW_FRAMES         8u
#define SPG4_MAX_PRESETS            32u
#define SPG4_DS16_W                 256u
#define SPG4_DS16_H                 192u

struct spg3_header {
	uint32_t magic;
	uint32_t version;
	uint32_t num_stages;
	uint32_t num_bufs;
	uint32_t num_chunks;
	uint32_t num_relocs;
	uint32_t num_presets;
	uint32_t num_deltas;
	uint32_t num_dyn_patches;
	uint32_t raw_format;
	uint32_t raw_width;
	uint32_t raw_height;
	uint32_t raw_stride;
	uint32_t nv12_stride;
	uint32_t nv12_uv_offset;
	uint32_t stages_off;
	uint32_t bufs_off;
	uint32_t chunks_off;
	uint32_t relocs_off;
	uint32_t presets_off;
	uint32_t deltas_off;
	uint32_t dyn_patches_off;
	uint32_t data_off;
	uint32_t total_size;
};

struct spg3_stage_desc {
	uint32_t core_id;
	uint32_t handle_type;
	uint32_t config_io_buf_id;
	uint32_t config_io_size;
	uint32_t frame_cmd_buf_id;
	uint32_t frame_cmd_offset;
	uint32_t first_reloc;
	uint32_t num_relocs;
};

struct spg3_buf_desc {
	uint32_t buf_id;
	uint32_t role;
	uint32_t region;
	uint32_t alloc_size;
	uint32_t num_chunks;
	uint32_t first_chunk;
	uint32_t orig_hdl;
	uint32_t pad;
};

struct spg3_chunk_desc {
	uint32_t dst_offset;
	uint32_t length;
	uint32_t file_offset;
	uint32_t pad;
};

struct spg3_reloc_desc {
	uint32_t dst_buf_id;
	uint32_t dst_offset;
	uint32_t src_buf_id;
	uint32_t src_offset;
	uint32_t shift8;
	uint32_t pad;
};

struct spg3_preset_desc {
	uint32_t iso;
	uint32_t first_delta;
	uint32_t num_deltas;
	uint32_t pad;
};

struct spg3_delta_desc {
	uint32_t buf_id;
	uint32_t dst_offset;
	uint32_t length;
	uint32_t file_offset;
};

struct spg3_dyn_patch_desc {
	uint32_t kind;
	uint32_t buf_id;
	uint32_t offset;
	uint32_t base_val;
};

struct spg_ltm_target {
	uint32_t stage_idx; /* 0 for SPG3; 0..12 for SPG4 */
	uint32_t dmi_addr;  /* SPG3_OFE_DMI_LTM_* */
	uint32_t buf_id;
	uint32_t dst_offset;
	uint32_t length;
};

struct spg_nr_target {
	uint32_t stage_idx; /* 0/1 for SPG3; 0..12 for SPG4 */
	uint32_t kind;      /* SPG_NR_TARGET_ANR_P0_SCALE or SPG_NR_TARGET_ASF_GAIN_W0 */
	uint32_t buf_id;
	uint32_t dst_offset;
	uint32_t base_val;
	uint32_t length;    /* byte length (4B for ANR reg; full 1024B = 256 words for ASF352 DMI) */
};

struct spg3_parsed {
	const struct spg3_header         *hdr;
	const struct spg3_stage_desc     *stages;
	const struct spg3_buf_desc       *bufs;
	const struct spg3_chunk_desc     *chunks;
	const struct spg3_reloc_desc     *relocs;
	const struct spg3_preset_desc    *presets;
	const struct spg3_delta_desc     *deltas;
	const struct spg3_dyn_patch_desc *dyn_patches;
	const uint8_t                    *blob;
	size_t                            blob_size;
	int                               raw_in_buf;
	int                               nv12_out_buf;
	uint32_t                          num_ltm_targets;
	struct spg_ltm_target             ltm_targets[SPG3_MAX_LTM_TARGETS];
	uint32_t                          num_nr_targets;
	struct spg_nr_target              nr_targets[SPG3_MAX_NR_TARGETS];
};

struct spg3_3a_params {
	float    r_gain;
	float    g_gain;
	float    b_gain;
	float    digital_gain;
	float    iso;
	float    drc;
	float    ccm[3][3];
	bool     has_ccm;
	bool     has_drc;
};

struct spg4_header {
	uint32_t magic;
	uint32_t version;
	uint32_t num_ctxs;
	uint32_t num_stages;
	uint32_t num_bufs;
	uint32_t num_chunks;
	uint32_t num_relocs;
	uint32_t num_raw_frames;
	uint32_t raw_in_buf;
	uint32_t nv12_out_buf;
	uint32_t raw_width;
	uint32_t raw_height;
	uint32_t raw_stride;
	uint32_t raw_format;
	uint32_t num_dyn_patches;
	uint32_t dyn_patches_off;
};

struct spg4_ctx_desc {
	uint32_t core_id;
	uint32_t handle_type;
	uint32_t config_io_buf_id;
	uint32_t config_io_size;
};

struct spg4_stage_desc {
	uint32_t ctx_id;
	uint32_t frame_cmd_buf_id;
	uint32_t frame_cmd_offset;
	int32_t  raw_frame_idx;
	uint32_t first_chunk;
	uint32_t num_chunks;
	uint32_t first_reloc;
	uint32_t num_relocs;
};

struct spg4_buf_desc {
	uint32_t role;
	uint32_t region;
	uint32_t alloc_size;
	uint32_t init_first_chunk;
	uint32_t init_num_chunks;
};

struct spg4_chunk_desc {
	uint32_t buf_id;
	uint32_t dst_offset;
	uint32_t file_offset;
	uint32_t length;
};

struct spg4_reloc_desc {
	uint32_t dst_buf_id;
	uint32_t dst_offset;
	uint32_t src_buf_id;
	uint32_t src_offset;
	uint8_t  shift8;
	uint8_t  pad[3];
};

struct spg4_dyn_patch_desc {
	uint32_t stage_idx;
	uint32_t kind;
	uint32_t buf_id;
	uint32_t offset;
	uint32_t aux;
};

struct spg4_preset_delta_desc {
	uint32_t stage_idx;
	uint32_t buf_id;
	uint32_t dst_offset;
	uint32_t length;
	uint32_t file_offset;
};

struct spg4_preset_footer {
	uint32_t magic;
	uint32_t presets_off;
	uint32_t num_presets;
	uint32_t deltas_off;
	uint32_t num_deltas;
	uint32_t reserved;
};

struct spg4_parsed {
	const struct spg4_header             *hdr;
	const struct spg4_ctx_desc           *ctxs;
	const struct spg4_stage_desc         *stages;
	const struct spg4_buf_desc           *bufs;
	const struct spg4_chunk_desc         *chunks;
	const struct spg4_reloc_desc         *relocs;
	const struct spg4_dyn_patch_desc     *dyn_patches;
	uint32_t                              num_presets;
	uint32_t                              num_deltas;
	const struct spg3_preset_desc        *presets;
	const struct spg4_preset_delta_desc  *deltas;
	const uint8_t                        *blob;
	size_t                                blob_size;
	uint32_t                              num_ltm_targets;
	struct spg_ltm_target                 ltm_targets[SPG4_MAX_LTM_TARGETS];
	uint32_t                              num_nr_targets;
	struct spg_nr_target                  nr_targets[SPG4_MAX_NR_TARGETS];
};

/* Exact Titan 980 silicon LTM203 PWL validators (disassembled libhwliqinterface2.so @0x24dc50..0x24deb8) */
bool spg3_validate_ltm203_master_scale_512b(const uint8_t *lut512, uint32_t *bad_idx_out);
bool spg3_validate_ltm203_pwl12_lut(const uint8_t *lut, uint32_t count, uint32_t *bad_idx_out);
bool spg3_validate_live_ltm203_bundle(const uint8_t lut_mc_256[256], const uint8_t lut_ms_512[512],
    const uint8_t lut_sc_64[64], const uint8_t lut_ss_64[64]);

/* Pure math & SPG3/SPG4 validation + DS16/DS2 alignment helpers (host-tested under ASan+UBSan). */
bool spg3_parse_and_validate(const uint8_t *blob, size_t blob_size, struct spg3_parsed *out);
bool spg4_parse_and_validate(const uint8_t *blob, size_t blob_size, struct spg4_parsed *out);
/* Stock AECXCore noise-equivalent ISO = 100 * sensor_gain * digital_gain * drc_gain (clamped [50, 12800]). */
float spg4_effective_noise_iso(float sensor_gain, float digital_gain, float drc_gain);
/* 5F-MFNR noise-tier ISO = 100 * sensor_gain * digital_gain * sqrt(drc_gain) (keeps indoor shots sharp in T400). */
float spg4_mfnr_noise_iso(float sensor_gain, float digital_gain, float drc_gain);
uint32_t spg4_select_iso_preset(const struct spg4_parsed *p, float iso, bool *found_out);
uint32_t spg4_select_adrc_preset(const struct spg4_parsed *p, float drc, bool *found_out);
uint32_t spg4_encode_ica1_f24(double val);
double spg4_decode_ica1_f24(uint32_t word);
void spg4_encode_ica1_matrix_hw(const double h9_fullres[9], uint32_t out_hw[9]);
void spg4_raw10_to_ds16_luma(const uint8_t *raw10, uint32_t width, uint32_t height,
    uint32_t stride, uint8_t *out_ds16);
void spg4_raw10_to_ds4_luma(const uint8_t *raw10, uint32_t width, uint32_t height,
    uint32_t stride, uint8_t *out_ds4);
uint32_t spg4_select_sharpest_anchor(const uint8_t *ds16_pool, uint32_t ds_w, uint32_t ds_h,
    uint32_t num_frames, float *scores_out);
bool spg4_estimate_centered_homography(const uint8_t *ref_raw10, const uint8_t *mov_raw10,
    const uint8_t *ref_ds16, const uint8_t *mov_ds16,
    uint32_t raw_w, uint32_t raw_h, uint32_t raw_stride,
    double out_h9[9], float *mean_shift_px_out, float *inlier_ratio_out);

/* Stock libswregistrationalgo.so burst alignment wire-neutral summary (host-testable) */
struct spg4_swreg_frame_info {
	bool     accepted;
	uint32_t reject_flags;
	int32_t  confidence;
	float    sharpness_score;
	float    max_corner_disp_px;
	uint32_t ica1_hw[9];
};

struct spg4_swreg_burst_out {
	uint32_t anchor_index;
	uint32_t accepted_count;
	uint32_t rejected_count;
	struct spg4_swreg_frame_info frames[SPG4_MAX_RAW_FRAMES];
};

typedef bool (*spg4_swreg_rpc_fn)(const uint8_t *const *ds4_frames, uint32_t num_frames,
    uint32_t ds4_w, uint32_t ds4_h, uint32_t full_w, uint32_t full_h,
    struct spg4_swreg_burst_out *out, void *user);

struct spg4_burst_align_result {
	bool     used_stock_swreg;
	uint32_t anchor_index;
	uint32_t align_failed;
	uint32_t blur_dropped;
	float    max_shift_px;
	float    sharp_scores[SPG4_MAX_RAW_FRAMES];    /* per-frame center-weighted sharpness scores */
	uint32_t ordered_src_idx[SPG4_MAX_RAW_FRAMES]; /* [0]=anchor, [1..N-1]=non-anchor (or anchor on drop) */
	uint32_t ica_mats[SPG4_MAX_RAW_FRAMES][9];     /* [b] for non-anchor slot b+1 */
	/* Wave 39 alignment rejection telemetry (for live diagnosis of Stock SWREG & DS4 residual gates) */
	uint32_t swreg_rej_mask;
	uint32_t swreg_res_fail;
	float    swreg_worst_gerr;
	float    swreg_worst_werr;
	float    swreg_min_sharp_ratio;
};

/* Post-warp DS4 4x3 tile photometric/parallax residual verifier (catches 3D parallax & RS ghosting). */
bool spg4_verify_ds4_warp_residual(const uint8_t *anchor_ds4, const uint8_t *ref_ds4,
    uint32_t ds4_w, uint32_t ds4_h, uint32_t full_w, uint32_t full_h,
    const uint32_t ica1_hw[9], float max_corner_disp_px,
    float *global_err_px_out, float *worst_tile_err_px_out);

/*
 * Unified 5F-MFNR burst alignment: invokes Stock libswregistrationalgo.so via swreg_fn (CAM3AD_OP_SWREG)
 * when available, falling back to hardened DS16/DS2-LK + residual/parallax-gated homography otherwise.
 */
bool spg4_align_burst_frames(const uint8_t *const *raw_frames, uint32_t num_frames,
    uint32_t raw_w, uint32_t raw_h, uint32_t raw_stride,
    spg4_swreg_rpc_fn swreg_fn, void *swreg_user,
    struct spg4_burst_align_result *out);
bool spg4_should_fallback_to_single_frame(const struct spg4_burst_align_result *res,
    uint32_t num_frames);
uint32_t spg3_select_iso_preset(const struct spg3_parsed *p, float iso);
uint32_t spg3_select_adrc_preset(const struct spg3_parsed *p, float drc, bool *found_out);
uint32_t spg3_encode_wb_q10(float gain);
uint32_t spg3_encode_wb_q12(float gain);
uint32_t spg3_encode_inv_wb_q12(float gain);
uint32_t spg3_encode_dg_q10(float digital_gain);
void spg3_encode_ccm_q7(const float ccm[3][3], uint32_t out_regs[6]);
void spg3_encode_gamma_lut(float drc, uint32_t out_lut[256]);
void spg3_copy_nv21_to_nv12_crop(const uint8_t *src_nv21, uint32_t src_w, uint32_t src_h,
    uint32_t src_stride, uint32_t src_uv_off,
    uint8_t *dst_y, size_t dst_y_stride, uint8_t *dst_uv, size_t dst_uv_stride,
    uint32_t dst_w, uint32_t dst_h, bool video_range);
void spg3_copy_nv12_to_nv12_crop(const uint8_t *src_nv12, uint32_t src_w, uint32_t src_h,
    uint32_t src_stride, uint32_t src_uv_off,
    uint8_t *dst_y, size_t dst_y_stride, uint8_t *dst_uv, size_t dst_uv_stride,
    uint32_t dst_w, uint32_t dst_h, bool video_range);
void spg3_copy_nv21_to_nv12_zoom_crop(const uint8_t *src_nv21, uint32_t src_w, uint32_t src_h,
    uint32_t src_stride, uint32_t src_uv_off,
    uint8_t *dst_y, size_t dst_y_stride, uint8_t *dst_uv, size_t dst_uv_stride,
    uint32_t dst_w, uint32_t dst_h, bool video_range, float zoom);

/* ---- Phase N4: OV50E40 2-Exp SHDR + Zero-Halo Bayer Dual-Exposure Fusion + 11-Tier ANR/TF/ASF ---- */
struct ov50e40_shdr_exp_plan {
	uint32_t fll;               /* 0x3840/380e/380f (24-bit VTS with FLL anti-tearing guard) */
	uint32_t long_lines;        /* 0x3500..02 (even-aligned) */
	uint32_t short_lines;       /* 0x3540..42 (even-aligned, <= FLL - H - 74) */
	uint16_t long_gain_reg;     /* 0x3508/09 (6-band quantized Q8 0x0100..0x3fc0, & 0xfe) */
	uint16_t short_gain_reg;    /* 0x3548/49 (6-band quantized Q8 0x0100..0x3fc0, & 0xfe) */
	uint16_t long_dgain_reg;    /* 0x350a..0c (14-bit Q10, 0x0400 = 1.0x) */
	uint16_t short_dgain_reg;   /* 0x354a..4c (14-bit Q10, 0x0400 = 1.0x) */
	uint8_t  dcg_r3506;         /* 0x3506: >=4.0x -> 0xfb, else 0xf9 */
	bool     fll_guard_applied;
	float    effective_ratio;   /* Achieved (long_lines * long_gain) / (short_lines * short_gain) */
};

struct ov50e40_shdr_reg_write {
	uint16_t reg;
	uint8_t  val;
	uint8_t  pad;
};

struct spg4_hdr_fuse_stats {
	uint64_t total_quads;
	uint64_t pure_long_quads;
	uint64_t blended_quads;
	uint64_t pure_short_quads;
	uint64_t ghost_rejected_quads;
	float    max_hdr_linear;
	float    used_ratio;
};

/* Stock RedMagic 10 Pro com.zte.tuned.zte_ov50e40_aston.bin 11-tier ANR142/TF241/ASF352 continuous profile */
struct spg4_nr_asf_profile {
	float    eff_iso;
	float    eff_gain;
	float    drc_gain;
	bool     is_mfnr;
	uint16_t anr_p0_scale_end;     /* Pass 0 +0x140 == Titan 980 reg 0x04a48 (213..384) */
	uint8_t  anr_p0_radial_th;     /* Pass 0 +0x0a0 (10..25) */
	uint8_t  anr_p0_edge_th;       /* Pass 0 +0x0ac (6..13) */
	uint8_t  anr_p0_dark_wt;       /* Pass 0 +0x658 (64..90 single / 64..76 MFNR) */
	uint8_t  anr_p1_luma_th;       /* Pass 1 +0x3c4 (3..22 single / 1..12 MFNR) */
	uint8_t  anr_p1_chroma_th;     /* Pass 1 +0x50c (3..22 strong chroma NR) */
	uint8_t  anr_p2_luma_th;       /* Pass 2 +0x3c4 (2..9 single / 0..6 MFNR) */
	uint8_t  anr_p2_chroma_th;     /* Pass 2 +0x50c (2..12) */
	uint16_t tf_mfnr_p0_luma_sad;  /* tf24_ipe_v2 0x23b Pass 0 +0x008 (68..522) */
	uint16_t tf_mfnr_p0_chroma_sad;/* tf24_ipe_v2 0x23b Pass 0 +0x074 (15..82) */
	uint16_t tf_mfnr_p1_luma_sad;  /* tf24_ipe_v2 0x23b Pass 1 +0x008 (24..288) */
	uint16_t tf_mfnr_p2_luma_sad;  /* tf24_ipe_v2 0x23b Pass 2 +0x008 (26..220) */
	uint16_t tf_ghost_lo;          /* tf24_ipe_v2 0x23b +0x39c (56..393) */
	uint16_t tf_ghost_hi;          /* tf24_ipe_v2 0x23b +0x3a8 (98..687) */
	uint16_t tf_prev_luma_th;      /* tf24_ipe_v2 0x06d Pass 0 +0x008 (28..172) */
	uint16_t tf_prev_chroma_th;    /* tf24_ipe_v2 0x06d Pass 0 +0x074 (9..49) */
	uint8_t  tf_prev_base_wt;      /* tf24_ipe_v2 0x06d +0x150 (28..192 / 256) */
	uint8_t  tf_prev_max_decay;    /* tf24_ipe_v2 0x06d +0x154 (114..30 / 256) */
	float    asf_pos_gain;         /* asf352_ipe_v2 0x27a +0x050 (2.35..1.20, -15% on DRC>=1.65) */
	float    asf_neg_gain;         /* asf352_ipe_v2 0x27a +0x150 (2.45..1.20, -15% on DRC>=1.65) */
	float    asf_preview_gain;     /* asf352_ipe_v2 0x06d +0x050 (1.40..1.20) */
	uint8_t  asf_clamp;            /* +0x354/+0x358: 32 (24 at ISO 800-1600) */
	uint8_t  asf_coring_pos;       /* +0x790: 0..2 */
	uint8_t  asf_coring_neg;       /* +0x794 abs: 0..4 */
	float    asf_dark_atten_start; /* +0x690: 0.40 -> 0.30 -> 0.20 */
	uint8_t  asf_kernel_class;     /* 0=fine (T0-T1), 1=mid (T2-T8), 2=wide (T9) */
	uint8_t  asf_dmi_pos_byte;     /* Titan 980 DMI 0x01011c08 byte3 (0x34..0x24) */
	uint8_t  asf_dmi_neg_byte;     /* Titan 980 DMI 0x01011c08 byte2 (0x37..0x24) */
};

uint16_t ov50e40_quantize_analog_gain(float gain);
bool ov50e40_shdr_compute_exposure(uint32_t fll_min, uint32_t active_h, uint32_t prev_long_lines,
    uint32_t want_long_lines, float want_long_gain, float want_ratio, bool fast_mode,
    struct ov50e40_shdr_exp_plan *out);
uint32_t ov50e40_shdr_build_reg_seq(const struct ov50e40_shdr_exp_plan *plan, bool grouphold,
    struct ov50e40_shdr_reg_write *out_regs, uint32_t max_regs);
uint8_t spg4_shdr_long_weight_u8(uint32_t norm255);
bool spg4_bayer_dual_exp_fuse_raw10(const uint8_t *raw_long, const uint8_t *raw_short,
    uint8_t *raw_out, uint32_t width, uint32_t height, uint32_t stride,
    uint32_t black, float exp_ratio, struct spg4_hdr_fuse_stats *stats_out);
void spg4_eval_stock_nr_asf_profile(float eff_iso, float drc_gain, bool is_mfnr,
    struct spg4_nr_asf_profile *out);
bool spg4_nr_target_applies(const struct spg_nr_target *t, bool filter_stage, uint32_t stage_idx);

/* ---- M4 Smart Scene Routing & Default-Enable Guardrails (Host-Testable Pure-C) ---- */
#define REDWOOD_M4_1F_TO_HW_MFSR_ISO       160.0f /* 1x OV50E40: <=160 fast 1F M4; 160..640 Titan 980 HW 5F-MFSR (Stock parity) */
#define REDWOOD_M4_DEFAULT_MAX_ISO         640.0f /* 1x OV50E40: >640 low-light -> Stock libmfnr_network.so AI MFNR */
#define REDWOOD_M4_DEFAULT_FAIL_THRESHOLD  2u

typedef struct sp_m4_route_input {
	uint32_t sensor_id;         /* 1=OV50E40 Wide, 3=OV50D40 UltraWide, 0=Macro, 2=Front */
	uint32_t width;
	uint32_t height;
	uint32_t stride;
	uint32_t bayer;             /* 0=RGGB */
	bool     turned;
	int      rotate_deg;
	float    zoom;
	float    eff_iso;           /* effective noise ISO */
	bool     is_night;
	bool     is_flash;
	bool     m4_enabled;
	bool     m4_breaker_tripped;
	bool     m4_force_all;      /* REDWOOD_M4_FORCE_ALL=1 A/B override */
	bool     mfnr_available;
	float    max_iso;           /* <=0 => REDWOOD_M4_DEFAULT_MAX_ISO (640.0f) */
} sp_m4_route_input_t;

typedef enum sp_m4_route_decision {
	SP_M4_ROUTE_FALLBACK = 0,   /* SPG3 / GPU / CPU fallback */
	SP_M4_ROUTE_M4       = 1,   /* M4 Dynamic Stock OFE+IPE680 (~74ms warm) */
	SP_M4_ROUTE_MFNR     = 2,   /* 5F/8F Hardware MFNR (SPG4) */
} sp_m4_route_decision_t;

sp_m4_route_decision_t sp_m4_decide_still_route(const sp_m4_route_input_t *in);
bool sp_m4_breaker_record(uint32_t *consec_fails, bool *tripped, uint32_t threshold, bool ok);

/* ---- v56 M3+M4 Multi-Frame Fusion Auto-Routing & HDR Bracket Guardrails (Host-Testable Pure-C) ---- */
#define REDWOOD_M3_MF_DEFAULT_HDR_ADRC      1.45f  /* Stock AECXCore ADRC >= 1.45x => high-contrast HDR */
#define REDWOOD_M3_MF_DEFAULT_HDR_CLIP_PCT  1.50f  /* >= 1.5% BHIST top-bin highlight clip => HDR */
#define REDWOOD_M3_MF_DEFAULT_MIN_HDR_LINES 16u    /* Need >= 16 lines so -2EV short >= 4 lines */
#define REDWOOD_M3_MF_DEFAULT_FAIL_THRESH   2u     /* Independent M3+M4 circuit breaker threshold */
#define REDWOOD_M3_MF_HDR_NORMAL_FRAMES     4u     /* Stock DeghostHDR 4 normal frames */
#define REDWOOD_M3_MF_HDR_SHORT_FRAMES      2u     /* Stock DeghostHDR 2 short frames (-2EV) */
#define REDWOOD_M3_MF_HDR_WAIT_MAX_FRAMES   8u     /* Max sensor frames to wait for -2EV readback */
#define REDWOOD_M3_UW_DEFAULT_MAX_1F_ISO    400.0f /* OV50D40 0.61um f/2.2 enters noisy MFNR regime earlier than OV50E40 */
#define REDWOOD_M3_UW_DEFAULT_HDR_ADRC      1.40f  /* 120-deg UW landscapes/windows benefit from proactive 4N+2S DeghostHDR */
#define REDWOOD_M3_ISZ_DEFAULT_MAX_1F_ISO   350.0f /* OV50E40 Mode 0 1x1 QBC has higher shot noise (camera_id=30, max_analog_iso=1000) */
#define REDWOOD_ISZ_2X_ENTER_LUX            370.0f /* Enter true 50MP Mode 0 2x ISZ when cur_lux in [0, 370) */
#define REDWOOD_ISZ_2X_EXIT_LUX             395.0f /* Lux hysteresis exit (> 395) prevents 369<->371 mode-switch chatter */

typedef enum sp_m3_still_mode {
	SP_M3_STILL_NONE         = 0, /* Stay on existing v55 1F M4 or legacy SPG4 MFNR path */
	SP_M3_STILL_MFNR_M4      = 1, /* Low-Light (5F) or Night (8F) burst -> op=10 M3 MFNR -> M4 */
	SP_M3_STILL_HDR_DGHDR_M4 = 2, /* High-Contrast 4N+2S bracket -> op=10 M3 DeghostHDR -> M4 */
} sp_m3_still_mode_t;

typedef enum sp_m3_force_mode {
	SP_M3_FORCE_AUTO = 0,
	SP_M3_FORCE_OFF  = 1,
	SP_M3_FORCE_MFNR = 2,
	SP_M3_FORCE_HDR  = 3,
} sp_m3_force_mode_t;

typedef struct sp_m3_preview_luma {
	bool  valid;
	float mean_y;          /* Mean full-range 8-bit preview Y [0..255] -> Stock ProcessHdr preview_brightness */
	float dark_pct;        /* % preview pixels with full-range Y < 10  [0..100] */
	float bright_pct_245;  /* % preview pixels with full-range Y > 245 [0..100] (OV50E40 adaptive_shutter) */
	float bright_pct_240;  /* % preview pixels with full-range Y > 240 [0..100] (OV50D40 lux > 290) */
	float bright_pct_235;  /* % preview pixels with full-range Y > 235 [0..100] (OV50D40 lux <= 290) */
} sp_m3_preview_luma_t;

typedef struct sp_m3_route_input {
	uint32_t           sensor_id;         /* 1=OV50E40 Wide, 3=OV50D40 UW (v57 M3+M4) */
	uint32_t           width;
	uint32_t           height;
	uint32_t           stride;
	uint32_t           bayer;             /* 0=RGGB */
	bool               turned;
	int                rotate_deg;
	float              zoom;              /* Native 1x (<= 1.01f) required for M4 Dual-ICP */
	float              eff_iso;
	float              max_m4_1f_iso;     /* <=0 => REDWOOD_M4_DEFAULT_MAX_ISO (640.0f) */
	float              adrc_gain;         /* Stock AECXCore ADRC (>=1.0) */
	float              hl_clip_pct;       /* BHIST top-bin highlight clip % [0..100] */
	uint32_t           exposure_lines;    /* Current sensor exposure lines */
	uint32_t           gain;              /* Current sensor gain register */
	uint32_t           gain_unity;        /* 1x sensor gain register */
	bool               is_night;
	bool               is_flash;
	bool               is_redeye;
	bool               m4_enabled;
	bool               m4_breaker_tripped;
	bool               m3_mf_enabled;     /* Master switch: REDWOOD_CAM_M3_MF != 0 */
	bool               m3_hdr_enabled;    /* HDR sub-switch: REDWOOD_CAM_M3_HDR != 0 */
	bool               m3_breaker_tripped;
	sp_m3_force_mode_t force_mode;        /* REDWOOD_CAM_M3_MF_FORCE=auto|off|mfnr|hdr */
	float              hdr_adrc_thresh;   /* <=0 => REDWOOD_M3_MF_DEFAULT_HDR_ADRC */
	float              hdr_clip_thresh;   /* <=0 => REDWOOD_M3_MF_DEFAULT_HDR_CLIP_PCT */
	/* v57 UltraWide OV50D40 (sid=3) M3+M4 controls (zero-init keeps v56 sid=3=NONE compat) */
	bool               m3_uw_enabled;        /* UW switch: REDWOOD_CAM_M3_UW != 0 (live default ON) */
	bool               m4_uw_tuning_missing; /* True if com.zte.tuned.zte_ov50d40_aston.bin absent */
	float              uw_max_m4_1f_iso;     /* <=0 => REDWOOD_M3_UW_DEFAULT_MAX_1F_ISO (400.0f) */
	float              uw_hdr_adrc_thresh;   /* <=0 => REDWOOD_M3_UW_DEFAULT_HDR_ADRC (1.40f) */
	/* v58 OV50E40 2x ISZ Mode 0 controls (zero-init keeps v56/v57 non-ISZ compat) */
	bool               hw_isz_2x;            /* True when OV50E40 Mode 0 CSID 2x center crop active */
	float              isz_max_m4_1f_iso;    /* <=0 => REDWOOD_M3_ISZ_DEFAULT_MAX_1F_ISO (350.0f) */
	/* Wave 35: Stock adaptive_shutter_config.xml preview Y dual-end HDR metrics (zero-init => off) */
	float                lux_index;          /* Live AECXCore lux_index (<=0 => 300.0f default) */
	sp_m3_preview_luma_t preview_luma;       /* Full-range 8-bit preview Y histogram summary */
} sp_m3_route_input_t;

typedef struct sp_m3_route_decision {
	sp_m3_still_mode_t mode;
	uint32_t           target_normal;     /* 5 (low-light), 8 (night), 4 (HDR), 0 (none) */
	uint32_t           target_short;      /* 0 (MFNR), 2 (DeghostHDR), 0 (none) */
	uint32_t           total_frames;      /* target_normal + target_short (<= 8) */
	float              target_hdr_ratio;  /* 4.0f (-2EV) for HDR, 1.0f otherwise */
} sp_m3_route_decision_t;

typedef struct sp_m3_frame_meta {
	uint64_t exp_time_ns;
	float    sensor_gain;
	float    digital_gain;
	int32_t  iso;
	uint32_t is_short;
} sp_m3_frame_meta_t;

/* Action flags returned by sp_m3_hdr_bracket_step() */
#define SP_M3_BRK_NONE             0u
#define SP_M3_BRK_STORE_NORMAL     (1u << 0) /* Copy frame into burst_buf[(store_slot-1)*rbytes] */
#define SP_M3_BRK_STORE_SHORT      (1u << 1) /* Copy frame into burst_buf[(short_base+store_slot)*rbytes] */
#define SP_M3_BRK_SKIP_TRANSITION  (1u << 2) /* Exposure transition / extra frame; do not store */
#define SP_M3_BRK_SEND_SHORT_EXP   (1u << 3) /* Write REDWOOD_CAMERA_EXPOSURE(short_lines, short_gain, base_vts) */
#define SP_M3_BRK_RESTORE_BASE_EXP (1u << 4) /* Write REDWOOD_CAMERA_EXPOSURE(base_lines, base_gain, base_vts) */
#define SP_M3_BRK_COMPLETE         (1u << 5) /* Burst ready for dispatch (check short_have for HDR vs MFNR) */

typedef struct sp_m3_hdr_bracket_state {
	bool               active;
	uint32_t           target_normal;
	uint32_t           target_short;
	uint32_t           normal_have;
	uint32_t           short_have;
	uint32_t           wait_frames;
	bool               short_cmd_sent;
	bool               need_restore_exp;
	uint32_t           base_lines;
	uint32_t           base_gain;
	uint32_t           base_vts;
	uint32_t           gain_unity;
	uint32_t           line_ns;
	uint32_t           short_lines;
	uint32_t           short_gain;
	double             base_ev;
	float              measured_hdr_ratio;
	sp_m3_frame_meta_t normal_metas[SPG4_MAX_RAW_FRAMES];
	sp_m3_frame_meta_t short_metas[2];
} sp_m3_hdr_bracket_state_t;

sp_m3_force_mode_t sp_m3_parse_force_mode(const char *s);
bool sp_m3_parse_mf_engine_prefer_stock(const char *s);
uint32_t sp_m3_camera_id_for_sensor(uint32_t sensor_id, bool hw_isz_2x);
bool sp_isz2x_parse_kill_switch(const char *env_val, bool off_file_exists, const char *flag_file_val);
bool sp_isz2x_should_activate(bool want_isz, bool vid_rec, bool hold_mode, float cur_lux,
    bool currently_isz, bool enabled);
float sp_m3_bhist_highlight_clip_pct(const uint32_t *bhist_y, uint32_t num_bins);
void sp_m3_measure_preview_luma_nv12(const uint8_t *y_plane, size_t y_stride,
    uint32_t width, uint32_t height, bool video_range, sp_m3_preview_luma_t *out);
bool sp_m3_adaptive_shutter_hdr_detect(uint32_t sensor_id, float lux_index,
    const sp_m3_preview_luma_t *luma);
float sp_m3_calc_short_exposure(uint32_t base_lines, uint32_t base_gain, uint32_t gain_unity,
    float target_ratio, uint32_t *short_lines_out, uint32_t *short_gain_out);
void sp_m3_decide_still_route(const sp_m3_route_input_t *in, sp_m3_route_decision_t *out);
bool sp_m3_hdr_bracket_begin(sp_m3_hdr_bracket_state_t *st, uint32_t target_normal, uint32_t target_short,
    uint32_t base_lines, uint32_t base_gain, uint32_t base_vts, uint32_t gain_unity, uint32_t line_ns,
    float digital_gain, float target_ratio);
uint32_t sp_m3_hdr_bracket_step(sp_m3_hdr_bracket_state_t *st, uint32_t cur_lines, uint32_t cur_gain,
    uint32_t cur_line_ns, float digital_gain, uint32_t *store_slot_out);
bool sp_m3_hdr_bracket_abort(sp_m3_hdr_bracket_state_t *st);

#ifndef CAMERA_ISP_SPECTRA_HOST_TEST
/*
 * Phase N4 dual-exposure HDR still render: performs zero-halo Bayer-domain long+short fusion
 * (Stock shdr10_sw_v2 86%..97% transition + C1 ratio-preserving shoulder compression) and feeds
 * the recovered MIPI_RAW10 straight into Titan 980 hardware OFE -> IPE680.
 */
bool isp_spectra_render_still_hdr_nv12(const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *raw_long, const uint8_t *raw_short, float exp_ratio,
    uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, double *spectra_ms_out);
/*
 * Return true if M4 Dynamic Stock OFE+IPE680 still pipeline is enabled (default ON when Stock
 * vendor libraries are present; instant kill-switch via REDWOOD_M4_STILL=0 or
 * /private/var/tmp/redwood_m4_off or '0' in /private/var/tmp/redwood_m4_still).
 */
bool isp_spectra_m4_enabled(void);

/*
 * Smart scene router: return true when this shutter capture should take the single-frame M4
 * Dynamic Stock OFE+IPE680 path (~74 ms warm) instead of starting a 5F/8F MFNR burst
 * (bright/mid-light native 1x OV50E40 with ISO <= max_iso, or UltraWide OV50D40 4096x3072).
 */
bool isp_spectra_should_prefer_m4_still(const struct isp *isp, const struct redwood_camera_frame *f,
    bool is_night, bool is_flash);
bool isp_spectra_should_prefer_m4_still_ex(const struct isp *isp, const struct redwood_camera_frame *f,
    bool is_night, bool is_flash, bool hw_isz_2x);

/*
 * Return true if v56 M3+M4 multi-frame still fusion (CAM3AD_OP_RENDER_STILL_MF) is enabled
 * (default ON when M4 Stock assets are present; instant kill-switch via REDWOOD_CAM_M3_MF=0
 * or /private/var/tmp/redwood_m3_mf_off or '0' in /private/var/tmp/redwood_m3_mf).
 */
bool isp_spectra_m3_mf_enabled(void);
bool isp_spectra_m3_hdr_enabled(void);
bool isp_spectra_m3_uw_enabled(void);
bool isp_spectra_isz2x_enabled(void);

/*
 * Plan v56 M3+M4 multi-frame capture for this shutter press (Night/Low-Light MFNR or
 * High-Contrast 4N+2S DeghostHDR). Outputs SP_M3_STILL_NONE for normal well-lit 1F M4 shots
 * or when disabled/tripped/incompatible.
 */
void isp_spectra_plan_m3_still_route(const struct isp *isp, const struct redwood_camera_frame *f,
    float hl_clip_pct, bool is_night, bool is_flash, bool is_redeye,
    sp_m3_route_decision_t *dec_out);
void isp_spectra_plan_m3_still_route_ex(const struct isp *isp, const struct redwood_camera_frame *f,
    float hl_clip_pct, bool is_night, bool is_flash, bool is_redeye, bool hw_isz_2x,
    sp_m3_route_decision_t *dec_out);
void isp_spectra_plan_m3_still_route_v2(const struct isp *isp, const struct redwood_camera_frame *f,
    float hl_clip_pct, bool is_night, bool is_flash, bool is_redeye, bool hw_isz_2x,
    float lux_index, const sp_m3_preview_luma_t *preview_luma,
    sp_m3_route_decision_t *dec_out);

/*
 * Execute v56 M3+M4 Multi-Frame Fusion (Low-Light/Night MFNR or 4N+2S DeghostHDR) via
 * CAM3AD_OP_RENDER_STILL_MF (op=10) with zero-copy M4 SHM readback and strict <384 MiB Jetsam
 * budget discipline. Returns false on any error/timeout/kill-switch so caller transparently falls
 * back to legacy SPG4 MFNR (for equal-exposure bursts) or Phase N4 dual-exp HDR / 1F M4!
 */
bool isp_spectra_render_still_m3_mf_nv12(const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *const *raw_frames, uint32_t num_normal, uint32_t num_short,
    const sp_m3_frame_meta_t *frame_metas, float hdr_gain, bool is_night,
    uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, double *spectra_ms_out);
bool isp_spectra_render_still_m3_mf_nv12_ex(const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *const *raw_frames, uint32_t num_normal, uint32_t num_short,
    const sp_m3_frame_meta_t *frame_metas, float hdr_gain, bool is_night, bool hw_isz_2x,
    uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, double *spectra_ms_out);
bool isp_spectra_render_still_m3_mf_nv12_v2(const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *const *raw_frames, uint32_t num_normal, uint32_t num_short,
    const sp_m3_frame_meta_t *frame_metas, float hdr_gain, bool is_night, bool hw_isz_2x,
    float preview_brightness, float lux_index, float cct,
    uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, double *spectra_ms_out);

/*
 * Return true if 5-frame hardware MFNR SPG4 atlas is present and enabled (kill-switch off).
 */
bool isp_spectra_mfnr_available(void);

/*
 * Attempt multi-frame hardware Titan 980 MFNR (Anchor OFE -> Prefilter -> 4x Non-Anchor OFE ->
 * 4x MfsrBlend0_IPE1 with live DS16/DS2 homography in ICA1 -> 3-pass MfsrPostFilter -> NV12).
 * Falls back cleanly (returns false) on extreme whip-pan motion, missing atlas, or HW error.
 */
bool isp_spectra_render_still_mfnr_nv12(const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *const *raw_frames, uint32_t num_frames,
    uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, double *spectra_ms_out);

/*
 * Attempt hardware Titan 980 (OFE -> IPE680) single-frame still-image render directly from OV50E40
 * 4096x3072 MIPI_RAW10 into NV12 destination planes (full-range 420f or video-range 420v).
 * Lazily boots /dev/redwood-spectra and keeps the dual-ICP session warm across back-to-back
 * shots until isp_spectra_shutdown() is called.
 * Returns true if NV12 output was produced by Titan 980 hardware, false to fall back to GPU/CPU.
 */
bool isp_spectra_render_still_nv12(const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *raw, uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, double *spectra_ms_out);
bool isp_spectra_render_still_nv12_ex(const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *raw, bool hw_isz_2x, uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, double *spectra_ms_out);

/*
 * Bind the genuine Stock libdehaze_nvx.so cam3ad RPC backend (CAM3AD_OP_UDC_DEHAZE=9,
 * dehaze_for_nvx_plane_with_roi) into camera_isp.c's default UDC Stock Bridge via
 * isp_udc_stock_bridge_bind_rpc(). Invoked automatically on dylib load and safe to
 * call idempotently before isp_udc_stock_dehaze_nv12(NULL, ...).
 */
bool isp_spectra_bind_udc_stock_rpc(void);

/*
 * Wait for any in-flight Titan 980 shot to finish, destroy ICP handles, free SMMU buffers,
 * and shut down icp0/icp1 cleanly. MUST be called before /dev/redwood-camera collapses
 * titan_top_gdsc or CAMCC PLL0 on stream stop / sensor mode switch!
 */
void isp_spectra_shutdown(void);
#endif

#endif /* CAMERA_ISP_SPECTRA_H */
