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
};

/*
 * Unified 5F-MFNR burst alignment: invokes Stock libswregistrationalgo.so via swreg_fn (CAM3AD_OP_SWREG)
 * when available, falling back to hardened DS16/DS2-LK + residual/parallax-gated homography otherwise.
 */
bool spg4_align_burst_frames(const uint8_t *const *raw_frames, uint32_t num_frames,
    uint32_t raw_w, uint32_t raw_h, uint32_t raw_stride,
    spg4_swreg_rpc_fn swreg_fn, void *swreg_user,
    struct spg4_burst_align_result *out);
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
void spg3_copy_nv21_to_nv12_zoom_crop(const uint8_t *src_nv21, uint32_t src_w, uint32_t src_h,
    uint32_t src_stride, uint32_t src_uv_off,
    uint8_t *dst_y, size_t dst_y_stride, uint8_t *dst_uv, size_t dst_uv_stride,
    uint32_t dst_w, uint32_t dst_h, bool video_range, float zoom);

#ifndef CAMERA_ISP_SPECTRA_HOST_TEST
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

/*
 * Wait for any in-flight Titan 980 shot to finish, destroy ICP handles, free SMMU buffers,
 * and shut down icp0/icp1 cleanly. MUST be called before /dev/redwood-camera collapses
 * titan_top_gdsc or CAMCC PLL0 on stream stop / sensor mode switch!
 */
void isp_spectra_shutdown(void);
#endif

#endif /* CAMERA_ISP_SPECTRA_H */
