// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Non-blocking / fault-tolerant arm64e client for cam3ad (stock Qualcomm 3A + PDLib daemon).
 * Linked into libredwood-torch26.dylib; gracefully falls back to built-in C ISP when unavailable
 * or when kill-switch REDWOOD_CAM3AD_OFF / /private/var/tmp/redwood_cam3ad_off is active.
 */
#ifndef CAM3AD_CLIENT_H
#define CAM3AD_CLIENT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "cam3ad/cam3ad_ipc.h"
#include "cam3ad/cam3ad_m3_m4_fusion.h"

#define CAM3AD_CLIENT_HAS_UDC_DEHAZE      1
#define CAM3AD_CLIENT_HAS_UDC_DEHAZE_EX   1
#define CAM3AD_CLIENT_HAS_UDC_DEHAZE_ROI  1
#define CAM3AD_CLIENT_HAS_UDC_STOCK_RPC   1
#define CAM3AD_CLIENT_HAS_UDC_STAGEB      1
#define CAM3AD_CLIENT_HAS_RENDER_STILL_MF 1
#define CAM3AD_CLIENT_HAS_ISZ2X_LSC       1

/* Stock Titan 980 / mc_tfe980 FrontEndLSC mesh (4 Bayer channels x 17x13, UQ6.10: 1024 == 1.0x) */
#define CAM3AD_LSC_GRID_W         17u
#define CAM3AD_LSC_GRID_H         13u
#define CAM3AD_LSC_CHANNELS       4u   /* 0=R, 1=Gr, 2=Gb, 3=B */
#define CAM3AD_LSC_UNITY_Q10      1024u
#define CAM3AD_LSC_MIN_Q10        512u  /* 0.5x */
#define CAM3AD_LSC_MAX_Q10        8192u /* 8.0x */

/* Stock OV50E40 IFE/TFE 14-bit post-BLC+LSC saturation thresholds (verified in camx_r1_filtered.log) */
#define CAM3AD_AWBBG_SAT_THR_14B  15423u /* FillBGConfigurationData CH_GainThr = 15423 */
#define CAM3AD_AECBG_SAT_THR_14B  15999u /* SetBGConfigFromAlgoConfig CGTh = 15999 */

/* Stock OV50E40 EEPROM LSC layout (verified in com.zte.eeprom.ov50e40_aston.so) */
#define CAM3AD_OV50E40_LSC_FLAG_OFF   0x0024u
#define CAM3AD_OV50E40_LSC_DATA_OFF   0x0025u
#define CAM3AD_OV50E40_LSC_DATA_LEN   1768u /* 17 * 13 * 4 * 2 bytes */
#define CAM3AD_OV50E40_LSC_CKSUM_OFF  0x070du
#define CAM3AD_OV50E40_LSC_MIN_BYTES  0x070eu

typedef struct {
	uint16_t gain[CAM3AD_LSC_CHANNELS][CAM3AD_LSC_GRID_H][CAM3AD_LSC_GRID_W];
	bool     valid;
} cam3ad_lsc_table_t;

struct cam3ad_client {
	int      fd;
	int      pd_shm_fd;
	uint8_t *pd_shm;
	size_t   pd_shm_len;
	int      swreg_shm_fd;
	uint8_t *swreg_shm;
	size_t   swreg_shm_len;
	int      m4_shm_fd;
	uint8_t *m4_shm;
	size_t   m4_shm_len;
	cam3ad_step_3a_req_t *req_3a_buf;
	char     sock_path[128];      /* optional override; empty -> CAM3AD_SOCK_PATH */
	char     swreg_shm_path[128]; /* optional override; empty -> CAM3AD_SWREG_SHM_PATH */
	char     m4_shm_path[128];    /* optional override; empty -> CAM3AD_M4_SHM_PATH */
	bool     session_ready;
	bool     awb_ready;
	bool     aec_ready;
	bool     pdlib_ready;
	bool     disabled;
	uint64_t retry_after_ns;
	uint64_t sw_check_ns;
	uint32_t err_streak;
	uint32_t ok_3a;
	uint32_t ok_pd;
	uint32_t ok_swreg;
	uint32_t ok_eval_isp;
	uint32_t ok_render_still;
	uint32_t ok_udc_dehaze;
	uint32_t ok_render_still_mf;
	char     udc_shm_path[128];   /* optional override; empty -> CAM3AD_UDC_SHM_PATH */
	char     m3_mf_shm_path[128]; /* optional override; empty -> CAM3AD_M3_MF_SHM_PATH */
};

/* Initialize a unity (1.0x = 1024 Q10) 4x17x13 FrontEndLSC table. */
void cam3ad_lsc_init_unity(cam3ad_lsc_table_t *out);

/*
 * Initialize the silicon-exact OV50E40 Rear Wide 4x17x13 FrontEndLSC table extracted verbatim
 * from Titan 980 SPG4 Stage 0 OFE_LSC (DMI 0x0100d408 / 0x0200d408, R/G=1.0462, B/G=0.9802),
 * eliminating the -3.3% B/G mismatch between uncalibrated lsc502_tfe_v2 tuning and OFE silicon.
 */
void cam3ad_lsc_init_ov50e40_ofe_hw(cam3ad_lsc_table_t *out);

/* Populate a 4x17x13 FrontEndLSC table from explicit UQ6.10 gains (clamped to [0.5x..8.0x]). */
bool cam3ad_lsc_set_q10(cam3ad_lsc_table_t *out,
    const uint16_t gain_q10[CAM3AD_LSC_CHANNELS][CAM3AD_LSC_GRID_H][CAM3AD_LSC_GRID_W]);

/*
 * Bilinearly resample a full-frame 17x13 LSC mesh onto its center 50% sub-grid
 * ([0.25..0.75] x [0.25..0.75], matching OV50E40 Mode 0 2x ISZ crop [2048..6143] x [1536..4607]).
 * Safe for in-place operation (dst == src). Preserves unity tables bit-for-bit.
 */
bool cam3ad_lsc_crop_center_50_q10(const cam3ad_lsc_table_t *src, cam3ad_lsc_table_t *dst);

/*
 * In-place bilinear center-50% crop for RGB float32 3x13x17 viewfinder/GPU/CPU ISP LSC tables
 * (matching isp.lsc.gain[3][13][17] without touching camera_isp.{h,c}).
 */
void cam3ad_lsc_crop_center_50_rgb_f32(
    float gain[3][CAM3AD_LSC_GRID_H][CAM3AD_LSC_GRID_W]);

/*
 * Parse OV50E40 factory EEPROM LSC section (0x0024 flag, 0x0025..0x070c 4x17x13 u16, 0x070d sum8).
 * Auto-detects BE/LE and optical-shading vs gain orientation, normalizing to UQ6.10 gains.
 */
bool cam3ad_lsc_parse_ov50e40_eeprom(const uint8_t *eep_raw, size_t eep_len, cam3ad_lsc_table_t *out);

/*
 * Stock Titan 980 / mc_tfe980 bit-exact MIPI RAW10 -> 64x48 14-bit AWB_BG + AEC_BG + 1024-bin BhistY.
 *   - Subtracts black level and shifts << 4 to 14-bit (NO 1023/959 stretch).
 *   - BhistY uses Stock Y=(5R+9G+2B+8)>>4 on pre-LSC 14-bit post-BLC values (preventing 3.3x corner
 *     LSC from falsely clipping highlights into top bins) with Stock camx_r1_filtered.log:1238-1249
 *     4-level concentric spatial ROI weights (0.2 / 0.4 / 0.8 / 1.0 -> exact integer 1 / 2 / 4 / 5).
 *   - Applies bilinear 4x17x13 FrontEndLSC when lsc != NULL && lsc->valid for AWB_BG and AEC_BG.
 *   - Strictly separates saturation thresholds:
 *       * out_awb_grid: excludes quads >= CAM3AD_AWBBG_SAT_THR_14B (15423) when LSC is active,
 *         or raw10 >= 1018 when lsc == NULL (preventing clipped white from skewing AWB).
 *       * out_aec_grid (optional): uses Stock CGTh = CAM3AD_AECBG_SAT_THR_14B (15999), preserving
 *         10-bit 1018..1023 bright monitor pixels so AEC AvgLuma never collapses.
 */
void cam3ad_extract_awbbg_bhist_lsc_raw10(const uint8_t *raw, uint32_t width, uint32_t height, uint32_t stride,
    uint32_t bayer, uint32_t black, const cam3ad_lsc_table_t *lsc,
    cam3ad_bg_cell_t *out_awb_grid, cam3ad_bg_cell_t *out_aec_grid, uint32_t *out_bhist_y);

/*
 * Fast MIPI RAW10 -> Spectra 880/980 64x48 14-bit AWBBG grid extractor (host-testable under ASan+UBSan).
 * Preserves ABI compatibility with camera_device_stream.inc (delegates with lsc=NULL, out_aec_grid=NULL).
 */
void cam3ad_extract_awbbg_raw10(const uint8_t *raw, uint32_t width, uint32_t height, uint32_t stride,
    uint32_t bayer, uint32_t black, cam3ad_bg_cell_t out_grid[CAM3AD_BG_CELLS]);

/*
 * Single-pass MIPI RAW10 -> 64x48 14-bit AWBBG + 1024-bin unstretched 14-bit BhistY extractor.
 * Preserves ABI compatibility with camera_device_stream.inc (delegates with lsc=NULL, out_aec_grid=NULL).
 */
void cam3ad_extract_awbbg_bhist_raw10(const uint8_t *raw, uint32_t width, uint32_t height, uint32_t stride,
    uint32_t bayer, uint32_t black, cam3ad_bg_cell_t out_grid[CAM3AD_BG_CELLS], uint32_t *out_bhist_y);

/*
 * Quantize stock AEC (next_exp_ns, next_gain, digital_gain) to OV50E40 hardware register units
 * (lines, gain, frame_lines), respecting HFR max_frame_lines lock and minimum change hysteresis.
 * Returns true if a new REDWOOD_CAMERA_EXPOSURE command should be issued.
 */
bool cam3ad_quantize_exposure(uint64_t next_exp_ns, float next_gain, float digital_gain,
    const struct redwood_camera_frame *f, uint32_t max_frame_lines,
    uint32_t *lines_out, uint32_t *gain_out, uint32_t *frame_lines_out, float *digital_out);

/*
 * Smart Auto-FPS (Dynamic VTS 60fps <-> 30fps) state machine & EV-preserving exposure remapper
 * for OV50E40 mode 4060 Photo viewfinder:
 *   - Bright light: runs 60 fps (VTS=3128, ET<=16.58 ms).
 *   - Indoor low light (ET >= 90% of 60fps max && gain >= 3.5x): relaxes VTS up to 2x fll_min
 *     (6256 = 30 fps, ET<=33.25 ms), halving sensor gain back into low-noise T400!
 *   - Hysteresis exit back to 60 fps only when total EV < 16.58ms * 2.20x sustained for 12 ticks.
 */
typedef struct {
	bool     lowlight_30fps;
	uint32_t enter_streak;
	uint32_t exit_streak;
} cam3ad_autofps_state_t;

bool cam3ad_autofps_update(cam3ad_autofps_state_t *st, bool enabled,
    uint64_t exp_ns, float gain, uint32_t fll_min, uint32_t line_ns, bool immediate_enter);

/* Front UDC OV16A1Q Smart Auto-FPS (30fps <-> 15fps): enters 15fps (VTS<=7840, ET<=66.6ms)
 * when total_gain >= 12x near 33.3ms ceiling, exits back to 30fps below 8x EV for 12 ticks. */
bool cam3ad_autofps_front_update(cam3ad_autofps_state_t *st, bool enabled,
    uint64_t exp_ns, float total_gain, uint32_t fll_min, uint32_t line_ns, bool immediate_enter);

bool cam3ad_autofps_remap_exposure(bool lowlight_30fps, const struct redwood_camera_frame *f,
    uint32_t max_frame_lines, uint64_t *exp_ns_io, float *gain_io);

/*
 * Convert cached warm-start exposure/VTS/gain (from a recent <60s stream session) into target
 * sensor mode register units while preserving total photometric EV across mode/line_ns changes.
 */
bool cam3ad_warm_convert_exposure(uint64_t warm_exp_ns, float warm_gain_x, uint64_t warm_frame_ns,
    uint32_t line_ns, uint32_t fll_min, uint32_t fll_max, uint32_t max_fll_allowed,
    uint32_t margin, uint32_t gain_unity, uint32_t gain_max,
    uint32_t *lines_out, uint32_t *gain_out, uint32_t *vts_out);

void cam3ad_client_init(struct cam3ad_client *c);
void cam3ad_client_close(struct cam3ad_client *c);
bool cam3ad_client_is_disabled(struct cam3ad_client *c);

bool cam3ad_client_reset(struct cam3ad_client *c,
    const struct redwood_camera_frame *f, const struct redwood_camera_eeprom *eep, bool has_eep,
    float fps_min, float fps_max, cam3ad_reset_resp_t *resp_out);

bool cam3ad_client_step_3a(struct cam3ad_client *c, uint64_t frame_id, uint64_t cur_exp_ns,
    float cur_gain, float exposure_bias, uint32_t flags,
    const cam3ad_bg_cell_t grid[CAM3AD_BG_CELLS], cam3ad_step_3a_resp_t *resp_out);

bool cam3ad_client_step_3a_bhist(struct cam3ad_client *c, uint64_t frame_id, uint64_t cur_exp_ns,
    float cur_gain, float exposure_bias, uint32_t flags,
    const cam3ad_bg_cell_t grid[CAM3AD_BG_CELLS], const uint32_t *bhist_y,
    cam3ad_step_3a_resp_t *resp_out);

bool cam3ad_client_step_3a_full(struct cam3ad_client *c, uint64_t frame_id, uint64_t cur_exp_ns,
    float cur_gain, float exposure_bias, uint32_t flags,
    const cam3ad_bg_cell_t awb_grid[CAM3AD_BG_CELLS],
    const cam3ad_bg_cell_t *aec_grid, const uint32_t *bhist_y,
    cam3ad_step_3a_resp_t *resp_out);

bool cam3ad_client_step_pd(struct cam3ad_client *c, uint64_t frame_id,
    const uint8_t *pd_raw, uint32_t pd_w, uint32_t pd_h, uint32_t pd_stride, uint32_t pd_bytes,
    const float window[4], float analog_gain, float digital_gain, float integration_sec,
    int32_t lens_pos_dac, cam3ad_step_pd_resp_t *resp_out);

/* Override Unix socket / swreg shm paths (NULL or "" keeps default production paths). */
void cam3ad_client_set_ipc_paths(struct cam3ad_client *c, const char *sock_path, const char *swreg_shm_path);

/*
 * Dispatch a multi-frame luma burst (e.g. 5x 1024x768 DS4 8-bit) to cam3ad CAM3AD_OP_SWREG
 * for genuine stock Qualcomm libswregistrationalgo.so registration + anchor selection + 4-layer gate.
 * Works independently of 3A session_ready so still capture can invoke swreg directly.
 */
bool cam3ad_client_swreg_burst(struct cam3ad_client *c, uint64_t frame_id,
    const uint8_t *const *luma_frames, uint32_t num_frames,
    uint32_t reg_w, uint32_t reg_h, uint32_t reg_stride,
    uint32_t full_w, uint32_t full_h, uint32_t flags,
    cam3ad_swreg_resp_t *resp_out);

/*
 * Query live Stock libhwliqinterface2.so per-shot ISP parameters (cc141 CCM + ltm203 DMI LUTs +
 * gtm133 DMI LUT + telemetry) via CAM3AD_OP_EVAL_ISP. Independent of 3A session_ready.
 */
bool cam3ad_client_eval_isp(struct cam3ad_client *c, const cam3ad_eval_isp_req_t *req,
    cam3ad_eval_isp_resp_t *resp_out);

/* Override M4 still SHM path (NULL or "" keeps default CAM3AD_M4_SHM_PATH). */
void cam3ad_client_set_m4_shm_path(struct cam3ad_client *c, const char *m4_shm_path);
/* Unmap lazy 20 MiB M4 SHM on cross-camera handoff without closing IPC socket. */
void cam3ad_client_release_m4_shm(struct cam3ad_client *c);

/*
 * M4 Phase 2 real-shot Dynamic Stock Titan 980 OFE + IPE680 still render via CAM3AD_OP_RENDER_STILL.
 * Copies raw10 into lazy 20 MiB CAM3AD_M4_SHM_PATH; on success *nv12_ptr_out points into c->m4_shm
 * containing resp_out->out_bytes of NV12/NV21 (valid until next M4 call or still_shutdown/close).
 */
bool cam3ad_client_render_still_m4(struct cam3ad_client *c, const cam3ad_render_still_req_t *req,
    const uint8_t *raw10, uint32_t raw_bytes, cam3ad_render_still_resp_t *resp_out,
    const uint8_t **nv12_ptr_out);

/*
 * Synchronously shut down cam3ad's warm dual-ICP M4 still runtime (CAM3AD_OP_STILL_SHUTDOWN),
 * freeing all kernel SMMU DMA buffers, closing /dev/redwood-spectra, and releasing m4_shm mapping.
 * MUST be invoked before /dev/redwood-camera collapses titan_top_gdsc or before SPG3/SPG4 opens Spectra!
 */
bool cam3ad_client_still_shutdown(struct cam3ad_client *c, cam3ad_still_shutdown_resp_t *resp_out);


/*
 * Step 1 Pure-CPU Stock UDC Dehaze (libdehaze_nvx.so) via CAM3AD_OP_UDC_DEHAZE (op=9).
 * Independent of 3A session_ready (safe on dedicated still_queue cam3ad_client instance).
 * Handles arbitrary y_stride >= width & uv_stride >= width; returns true ONLY when genuine
 * Stock libdehaze_nvx.so succeeds, leaving caller buffers untouched on failure for NEON fallback.
 * preset: 1 (or 0) = Stock FULL (1.0/0.85/0.0), 2 = Stock FAST (1.0/1.0/0.0).
 */
bool cam3ad_client_udc_dehaze_nv12(struct cam3ad_client *c, uint64_t frame_id,
    uint8_t *y_plane, uint32_t y_stride, uint8_t *uv_plane, uint32_t uv_stride,
    uint32_t width, uint32_t height, uint32_t preset, uint32_t *proc_us_out);

/* Scene-adaptive Stage A UDC Dehaze (supports explicit Stock libdehaze_nvx.so custom strengths). */
bool cam3ad_client_udc_dehaze_nv12_ex(struct cam3ad_client *c, uint64_t frame_id,
    uint8_t *y_plane, uint32_t y_stride, uint8_t *uv_plane, uint32_t uv_stride,
    uint32_t width, uint32_t height, uint32_t preset,
    bool use_custom_params, float sat_max_strength, float roi_reserve_strength,
    float manual_add_strength, uint32_t *proc_us_out);

/*
 * Full ROI-aware Stage A Stock UDC Dehaze RPC (CAM3AD_OP_UDC_DEHAZE, op=9).
 * Forwards optional face roi4[4] ({left,top,right,bottom}, setting CAM3AD_UDC_F_HAS_ROI when
 * roi4 != NULL && roi4[0] >= 0; otherwise Stock {-1,-1,-1,-1} sentinel) and returns the full
 * cam3ad_udc_dehaze_resp_t. Fail-closed: caller planes stay 100% untouched unless transport
 * succeeds AND resp.status == 0 && resp.used_stock_so == 1; emits explicit non-silent WARN
 * diagnostics on every failure/downgrade.
 */
bool cam3ad_client_udc_dehaze_nv12_roi(struct cam3ad_client *c, uint64_t frame_id,
    uint8_t *y_plane, uint32_t y_stride, uint8_t *uv_plane, uint32_t uv_stride,
    uint32_t width, uint32_t height, uint32_t preset,
    bool use_custom_params, float sat_max_strength, float roi_reserve_strength,
    float manual_add_strength, const int32_t roi4[4],
    cam3ad_udc_dehaze_resp_t *resp_out);

/*
 * Thread-safe adapter matching camera_isp.h::isp_udc_stock_rpc_nv12_fn (#32 contract).
 * Pass a struct cam3ad_client * as ctx when binding via isp_udc_stock_bridge_bind_rpc().
 * Returns 0 and sets *out_backend_flags = (USED_STOCK_SO 0x08 | RPC_BACKEND 0x40 [| REPACKED])
 * ONLY when genuine Stock libdehaze_nvx.so executed (status == 0 && used_stock_so == 1).
 * Any server silent downgrade (status == 0 && used_stock_so != 1) returns -7 (ERR_ABI_FLAG).
 */
int32_t cam3ad_client_udc_stock_rpc_nv12(void *ctx,
    uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, uint32_t preset, bool use_custom,
    float sat_max, float roi_reserve, float manual_add,
    const int32_t roi4[4], uint32_t *out_backend_flags);

/* v57 Stage B Front UDC OV16A1Q RAW Neural Denoise (CAM3AD_OP_UDC_STAGEB_RAW, op=12).
 * Runs Stock Freeman-Tukey 256/959 VST + TFLite denoised_{608,528}.so on MIPI RAW10 via lazy SHM. */
bool cam3ad_client_udc_stageb_raw10(struct cam3ad_client *c, uint64_t frame_id,
    const uint8_t *raw10_in, uint8_t *raw10_out,
    uint32_t width, uint32_t height, uint32_t stride,
    uint32_t bayer, uint32_t black_level, int32_t iso,
    float haze_index, float glare_score, uint32_t flags,
    cam3ad_udc_stageb_resp_t *resp_out);

/*
 * Step 2 M3 Multi-Frame MFNR / RawHDR / DeghostHDR -> M4 Dual-ICP via CAM3AD_OP_RENDER_STILL_MF (op=10).
 */
bool cam3ad_client_render_still_mf(struct cam3ad_client *c, const cam3ad_m3_mf_req_t *req,
    const uint8_t *const *raw10_frames, uint32_t num_frames,
    cam3ad_m3_mf_resp_t *resp_out, uint8_t *out_buf, uint32_t out_cap);

/*
 * Zero-copy variant of cam3ad_client_render_still_mf for cameracaptured: unmaps stale c->m4_shm
 * before RPC (SIGBUS-safe across M4 park/truncate), runs op=10, then remaps c->m4_shm and exposes
 * *nv12_ptr_out directly without a 20 MiB heap bounce allocation!
 */
#define CAM3AD_CLIENT_HAS_RENDER_STILL_MF_M4SHM 1
bool cam3ad_client_render_still_mf_m4shm(struct cam3ad_client *c, const cam3ad_m3_mf_req_t *req,
    const uint8_t *const *raw10_frames, uint32_t num_frames,
    cam3ad_m3_mf_resp_t *resp_out, const uint8_t **nv12_ptr_out);

/* Query M3 runtime status, 32/32 OpenCL kernels & Jetsam headroom via CAM3AD_OP_M3_STATUS (op=11). */
bool cam3ad_client_m3_status(struct cam3ad_client *c, cam3ad_m3_status_resp_t *resp_out);

#endif /* CAM3AD_CLIENT_H */
