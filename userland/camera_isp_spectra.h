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

/* Pure math & SPG3 validation helpers (host-tested under ASan+UBSan). */
bool spg3_parse_and_validate(const uint8_t *blob, size_t blob_size, struct spg3_parsed *out);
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

#ifndef CAMERA_ISP_SPECTRA_HOST_TEST
/*
 * Attempt hardware Titan 980 (OFE -> IPE680) still-image render directly from OV50E40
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
