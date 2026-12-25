// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Binary IPC protocol between arm64e libredwood-torch26.dylib (cameracaptured) and
 * arm64 cam3ad daemon hosting stock Qualcomm AWB / AEC+AECXCore / PDLib + TuningDataManager.
 *
 * Transport:
 *   - Unix domain stream socket: /private/var/tmp/cam3ad.sock (chmod 0666)
 *   - Zero-copy 2PD RAW10 shared mmap: /private/var/tmp/cam3ad_pd.shm (4 MiB, root:mobile 0660)
 */
#ifndef CAM3AD_IPC_H
#define CAM3AD_IPC_H

#include <stddef.h>
#include <stdint.h>
#include "redwood_camera.h"

#define CAM3AD_SOCK_PATH        "/private/var/tmp/cam3ad.sock"
#define CAM3AD_PD_SHM_PATH      "/private/var/tmp/cam3ad_pd.shm"
#define CAM3AD_PD_SHM_BYTES     (4u * 1024u * 1024u) /* >= 4096*768*5/4 = 3,932,160 B */
#define CAM3AD_SWREG_SHM_PATH   "/private/var/tmp/cam3ad_swreg.shm"
#define CAM3AD_SWREG_SHM_BYTES  (4u * 1024u * 1024u) /* >= 5 * 1024*768 = 3,932,160 B (DS4 5F) */
#define CAM3AD_M4_SHM_PATH      "/private/var/tmp/cam3ad_m4.shm"
#define CAM3AD_M4_SHM_BYTES     (20u * 1024u * 1024u) /* single shared 20 MiB buffer: 15.7 MB RAW10 IN -> 18.9 MB NV12 OUT */
#define CAM3AD_SHM_MODE                 0660u
#define CAM3AD_MFNR_CACHE_MAX_AGE_SEC   86400u                /* 24h TTL for stale mfnr_cache_* artifacts */
#define CAM3AD_MFNR_CACHE_MAX_FILES     8u                    /* bounded live mfnr_cache_* file count */
#define CAM3AD_MFNR_CACHE_MAX_BYTES     (16u * 1024u * 1024u) /* 16 MiB bounded mfnr_cache_* total cap */
#define CAM3AD_DEFAULT_LIB_DIR  "/private/var/hakios/cam3a"
#define CAM3AD_FALLBACK_LIB_DIR "/private/var/tmp/cam3a"

#define CAM3AD_MAGIC            0x43334144u /* "C3AD" */
#define CAM3AD_VERSION          1u

#define CAM3AD_BG_W             64u
#define CAM3AD_BG_H             48u
#define CAM3AD_BG_CELLS         (CAM3AD_BG_W * CAM3AD_BG_H) /* 3072 */
#define CAM3AD_BHIST_BINS       1024u

#define CAM3AD_OP_PING           1u
#define CAM3AD_OP_RESET          2u
#define CAM3AD_OP_STEP_3A        3u
#define CAM3AD_OP_STEP_PD        4u
#define CAM3AD_OP_SWREG          5u
#define CAM3AD_OP_EVAL_ISP       6u
#define CAM3AD_OP_RENDER_STILL   7u
#define CAM3AD_OP_STILL_SHUTDOWN 8u

#define CAM3AD_EVAL_ISP_F_FLASH_ON      (1u << 0)
#define CAM3AD_EVAL_ISP_F_MFNR          (1u << 1)

#define CAM3AD_RENDER_STILL_F_FLASH_ON   (1u << 0)
#define CAM3AD_RENDER_STILL_F_NV21       (1u << 1) /* 0 = NV12 (default), 1 = NV21 */
#define CAM3AD_RENDER_STILL_F_SEQUENTIAL (1u << 2) /* force sequential OFE->IPE teardown mode */
#define CAM3AD_RENDER_STILL_F_ISZ_2X     (1u << 3) /* v58: OV50E40 Mode 0 2x ISZ center crop -> OFE LSC502 sensorCrop */

#define CAM3AD_SWREG_IPC_MAX_FRAMES  8u
#define CAM3AD_SWREG_F_SELECT_ANCHOR (1u << 0)

#define CAM3AD_F_RUN_AEC        (1u << 0)
#define CAM3AD_F_RUN_AWB        (1u << 1)
#define CAM3AD_F_AE_APPLIED     (1u << 2)
#define CAM3AD_F_HAS_BHIST      (1u << 3)
#define CAM3AD_F_HAS_AEC_GRID   (1u << 4)
#define CAM3AD_F_CAP_FPS_30     (1u << 5) /* Auto-FPS indoor low-light: cap AECXCore fps_max=30.0 */
#define CAM3AD_F_FLASH_ON       (1u << 6)
#define CAM3AD_F_CAP_FPS_15     (1u << 7) /* Front UDC low-light Auto-FPS: cap AECXCore fps_max=15.0 (ET<=66.6ms) */

/* Stock OV50E40 + DW9784 actuator sensitivity (um/DAC) from stock ov50e40_pdaf */
#define CAM3AD_ACTUATOR_SENS_UM_PER_DAC 1.023018f

typedef struct {
	uint32_t magic;
	uint32_t version;
	uint32_t op;
	uint32_t payload_bytes;
} cam3ad_msg_hdr_t;

/* Compact 20-byte wire form of Spectra 880 14-bit AWBBG grid cell (61,440 B for 64x48) */
typedef struct {
	uint32_t r_sum;
	uint32_t b_sum;
	uint32_t gr_sum;
	uint32_t gb_sum;
	uint16_t valid_cnt;
	uint16_t sat_cnt;
} cam3ad_bg_cell_t;

_Static_assert(sizeof(cam3ad_bg_cell_t) == 20, "cam3ad_bg_cell_t must be 20 bytes");

typedef struct {
	int32_t  status;
	uint32_t libs_loaded;
	uint32_t awb_ready;
	uint32_t aec_ready;
	uint32_t pdlib_ready;
	uint32_t sessions;
	uint64_t frames_3a;
	uint64_t frames_pd;
} cam3ad_ping_resp_t;

typedef struct {
	uint32_t sensor_id;
	uint32_t sensor_w;
	uint32_t sensor_h;
	uint32_t bayer;
	uint32_t black_level;
	uint32_t line_ns;
	uint32_t frame_lines_min;
	uint32_t frame_lines_max;
	uint32_t margin;
	uint32_t gain_unity;
	uint32_t gain_max;
	uint32_t has_eeprom;
	float    fps_min;
	float    fps_max;
	uint64_t init_exp_ns;
	float    init_gain;
	uint32_t pad0;
	struct redwood_camera_eeprom eep;
} cam3ad_reset_req_t;

typedef struct {
	int32_t  status;
	uint32_t awb_ready;
	uint32_t aec_ready;
	uint32_t pdlib_ready;
	uint64_t start_exp_ns;
	float    start_gain;
	float    otp_rg;
	float    otp_bg;
	uint32_t pad0;
} cam3ad_reset_resp_t;

typedef struct {
	uint64_t         frame_id;
	uint64_t         cur_exp_ns;
	float            cur_gain;
	float            exposure_bias; /* linear 2^EV (1.0 = 0 EV) */
	uint32_t         flags;
	uint32_t         pad0;
	cam3ad_bg_cell_t grid[CAM3AD_BG_CELLS];      /* AWB_BG (CH_GainThr=15423) */
	uint32_t         bhist_y[CAM3AD_BHIST_BINS]; /* 10-bit uniform Y histogram (valid when CAM3AD_F_HAS_BHIST) */
	cam3ad_bg_cell_t aec_grid[CAM3AD_BG_CELLS];  /* AEC_BG (CGTh=15999, valid when CAM3AD_F_HAS_AEC_GRID) */
} cam3ad_step_3a_req_t;

#define CAM3AD_STEP_3A_REQ_V1_BYTES ((uint32_t)offsetof(cam3ad_step_3a_req_t, bhist_y))
#define CAM3AD_STEP_3A_REQ_V2_BYTES ((uint32_t)offsetof(cam3ad_step_3a_req_t, aec_grid))

/*
 * Stock Qualcomm AECAlgoInputBayerHist slot layout (112 bytes = 0x70, 4 slots = 0x1c0 for inputType=2).
 * Verified against com.qti.stats.aec.so CAECXProcessISPHistHWStats::SetStats / HandleStats.
 */
typedef struct {
	uint32_t  channelCount;      /* +0x00: 1 (Y-only BhistY) */
	uint32_t  pad0;              /* +0x04: 0 */
	uint32_t *pChannelData[7];   /* +0x08..+0x3f: [0]=uint32_t[1024], [1..6]=NULL */
	int32_t   channelColor[7];   /* +0x40..+0x5b: [0]=5 (Y), [1..6]=-1 */
	uint32_t  binCount;          /* +0x5c: 1024 */
	uint32_t  isSkipStats;       /* +0x60: 0 */
	uint32_t  isEven;            /* +0x64: 1 */
	int32_t   exposureType;      /* +0x68: slot[0]=0, slot[1..3]=-1 */
	uint32_t  pad1;              /* +0x6c: 0 */
} cam3ad_aec_bhist_slot_t;

_Static_assert(sizeof(cam3ad_aec_bhist_slot_t) == 112, "cam3ad_aec_bhist_slot_t must be 112 bytes");
_Static_assert(offsetof(cam3ad_aec_bhist_slot_t, pChannelData) == 0x08, "pChannelData offset");
_Static_assert(offsetof(cam3ad_aec_bhist_slot_t, channelColor) == 0x40, "channelColor offset");
_Static_assert(offsetof(cam3ad_aec_bhist_slot_t, binCount)     == 0x5c, "binCount offset");
_Static_assert(offsetof(cam3ad_aec_bhist_slot_t, isSkipStats)  == 0x60, "isSkipStats offset");
_Static_assert(offsetof(cam3ad_aec_bhist_slot_t, isEven)       == 0x64, "isEven offset");
_Static_assert(offsetof(cam3ad_aec_bhist_slot_t, exposureType) == 0x68, "exposureType offset");

/*
 * Photometric bin remapping for 1024-bin uniform BhistY when AECXCore AWBBG is scaled by total_scale
 * (ev_scale / exposure_bias): maps bin i -> min(1023, round(i * scale)), preserving total pixel count
 * and keeping BhistY & LumaBE16x16 strictly aligned during convergence and EV slider changes.
 */
static inline void
cam3ad_remap_bhist_y(const uint32_t in_bins[CAM3AD_BHIST_BINS],
    uint32_t out_bins[CAM3AD_BHIST_BINS], float scale)
{
	if (!(scale > 0.0f) || scale > 1000.0f) {
		scale = 1.0f;
	}
	float diff = scale - 1.0f;
	if (diff < 0.0f) {
		diff = -diff;
	}
	if (diff <= 0.01f) {
		if (out_bins != in_bins) {
			for (uint32_t i = 0u; i < CAM3AD_BHIST_BINS; i++) {
				out_bins[i] = in_bins[i];
			}
		}
		return;
	}
	uint32_t tmp[CAM3AD_BHIST_BINS];
	for (uint32_t i = 0u; i < CAM3AD_BHIST_BINS; i++) {
		tmp[i] = 0u;
	}
	for (uint32_t i = 0u; i < CAM3AD_BHIST_BINS; i++) {
		uint32_t cnt = in_bins[i];
		if (cnt == 0u) {
			continue;
		}
		float fdst = (float)i * scale + 0.5f;
		uint32_t dst = (fdst >= 1023.0f) ? 1023u : (uint32_t)fdst;
		uint64_t sum = (uint64_t)tmp[dst] + (uint64_t)cnt;
		tmp[dst] = (sum > 0xffffffffULL) ? 0xffffffffu : (uint32_t)sum;
	}
	for (uint32_t i = 0u; i < CAM3AD_BHIST_BINS; i++) {
		out_bins[i] = tmp[i];
	}
}

typedef struct {
	int32_t  status;
	int32_t  aec_rc;
	int32_t  awb_rc;
	uint32_t aec_valid;
	uint32_t awb_valid;
	uint32_t aec_settled;
	uint64_t next_exp_ns;
	float    next_gain;
	float    adrc_gain;
	float    digital_gain;
	float    lux_index;
	float    avg_luma;
	uint32_t iso;
	uint32_t cct;
	uint32_t awb_decision;
	uint32_t awb_state;
	float    wb_r;
	float    wb_g;
	float    wb_b;
	uint32_t proc_us;
	/* Phase 3 forward-compatible dynamic ISP IQ slots (zeroed in Phase 2) */
	uint32_t has_ccm;
	float    ccm[9];
	float    ltm_gain;
	float    ltm_dark_boost;
	float    reserved[8];
} cam3ad_step_3a_resp_t;

typedef struct {
	uint64_t frame_id;
	uint32_t pd_width;
	uint32_t pd_height;
	uint32_t pd_stride;
	uint32_t pd_bytes;
	float    roi_x;
	float    roi_y;
	float    roi_w;
	float    roi_h;
	float    analog_gain;
	float    digital_gain;
	float    integration_sec;
	int32_t  lens_pos_dac;
} cam3ad_step_pd_req_t;

typedef struct {
	int32_t  status;
	int32_t  pd_rc;
	int32_t  proc_result;  /* 1 = valid PDLib measurement */
	int32_t  defocus_um;
	int32_t  confidence;   /* 0..1000 */
	float    phase_diff;
	float    defocus_dac;  /* signed DW9784 physical DAC delta (+ = macro, - = inf) */
	uint32_t proc_us;
} cam3ad_step_pd_resp_t;

/* ---- N2 Multi-Frame Stock libswregistrationalgo.so Alignment IPC (CAM3AD_OP_SWREG) ---- */
typedef struct {
	uint64_t frame_id;
	uint32_t num_frames;           /* 2..CAM3AD_SWREG_IPC_MAX_FRAMES (typical 5) */
	uint32_t reg_width;            /* input luma width in CAM3AD_SWREG_SHM_PATH (e.g., 1024 DS4) */
	uint32_t reg_height;           /* input luma height (e.g., 768 DS4) */
	uint32_t reg_stride;           /* bytes per row (>= reg_width) */
	uint32_t full_width;           /* full-res target width for ICA1 rescaling (e.g., 4096) */
	uint32_t full_height;          /* full-res target height (e.g., 3072) */
	uint32_t bit_depth;            /* 8 for 8-bit luma, 10..16 for 16-bit */
	uint32_t is_16bit;             /* 0 = 8-bit, 1 = 16-bit */
	uint32_t flags;                /* CAM3AD_SWREG_F_* */
	float    max_corner_disp_frac; /* 0.0f -> default 0.06f */
	float    max_persp_dev;        /* 0.0f -> default 0.25f */
	uint32_t total_shm_bytes;      /* exact bytes written to swreg shm (<= CAM3AD_SWREG_SHM_BYTES) */
	uint32_t reserved[2];
} cam3ad_swreg_req_t;

typedef struct {
	uint32_t accepted;             /* 1 = accepted for Titan 980 MFNR blend, 0 = rejected */
	uint32_t reject_flags;         /* CAM3AD_SWREG_REJ_* bitmask */
	int32_t  confidence;           /* raw stock register_mf confidence (0 or 256) */
	float    sharpness_score;
	float    max_corner_disp_px;
	float    det_2x2;
	float    persp_dev;
	uint32_t pad0;
	float    h_full[9];            /* centered full-res 3x3 homography (H[8] = 1.0f; identity if rejected) */
	uint32_t ica1_hw[9];           /* encoded Titan 980 IPE680 ICA1 24-bit float24 hardware words */
} cam3ad_swreg_frame_wire_t;

typedef struct {
	int32_t  status;               /* 0 = ok, <0 = unavailable / error */
	uint32_t num_frames;
	uint32_t anchor_index;
	uint32_t accepted_count;
	uint32_t rejected_count;
	uint32_t proc_us;
	cam3ad_swreg_frame_wire_t frames[CAM3AD_SWREG_IPC_MAX_FRAMES];
} cam3ad_swreg_resp_t;

_Static_assert(sizeof(cam3ad_swreg_req_t) == 64u, "cam3ad_swreg_req_t must be 64 bytes");
_Static_assert(sizeof(cam3ad_swreg_frame_wire_t) == 104u, "cam3ad_swreg_frame_wire_t must be 104 bytes");
_Static_assert(sizeof(cam3ad_swreg_resp_t) == 24u + 8u * 104u, "cam3ad_swreg_resp_t wire size");

/* ---- N3a-1 Live Stock libhwliqinterface2.so Per-Shot ISP Eval IPC (CAM3AD_OP_EVAL_ISP) ---- */
typedef struct {
	uint64_t frame_id;
	float    lux_index;         /* <= 0 -> use cam3ad live AECXCore last_lux */
	float    gain;              /* <= 0 -> use cam3ad live AECXCore last_aec_gain */
	float    drc_gain;          /* < 1.0 -> use cam3ad live AECXCore last_adrc */
	float    cct;               /* < 1500 -> use cam3ad live AWB last_cct */
	float    led_sensitivity;
	float    total_scale_ratio;
	uint32_t led_idx;
	uint32_t img_w;
	uint32_t img_h;
	uint32_t flags;             /* CAM3AD_EVAL_ISP_F_* */
	uint32_t reserved[4];
} cam3ad_eval_isp_req_t;

typedef struct {
	int32_t  status;                 /* 0 = ok, <0 = unavailable / disabled / error */
	uint32_t ok_mask;                /* bit i => HWLIQ slot i succeeded (0=cc141..6=asf352) */
	uint32_t proc_us;
	uint32_t cc141_ok;
	uint32_t ltm203_luts_valid;      /* 1 = all 4 LTM203 DMI LUTs non-degenerate & slope-verified */
	uint32_t gtm133_lut_valid;       /* 1 = GTM133 256B DMI LUT populated */
	float    used_lux_index;
	float    used_gain;
	float    used_drc_gain;
	float    used_cct;
	float    cc141_ccm[9];           /* live Stock libhwliqinterface2.so 3x3 CCM */
	float    cc141_offset[3];
	int16_t  cc141_hw_en;
	int16_t  cc141_qfactor;
	int16_t  cc141_hw_c[9];
	int16_t  pad0;
	/* Live Stock Titan 980 OFE LTM203 hardware DMI payloads (verified libhwliqinterface2.so @0x24dc50..0x24deb8) */
	uint8_t  ltm_mcurve_256[256];    /* 0x03004508 (ltm203_luts[3], 64 x u32) */
	uint8_t  ltm_mscale_512[512];    /* 0x04004508 (ltm203_luts[4], 64 x u64, 17-bit slope) */
	uint8_t  ltm_scurve_64[64];      /* 0x06004508 (ltm203_luts[5], 16 x u32) */
	uint8_t  ltm_sscale_64[64];      /* 0x07004508 (ltm203_luts[6], 16 x u32) */
	/* Live Stock Titan 980 OFE GTM133 hardware DMI payload (verified libcamxofehwl.so @0x601ec..0x60264) */
	uint8_t  gtm_lut_256[256];       /* 0x0100d008 (gtm133 out+0x1c, 64 x u32) */
	/* Live Stock IQ telemetry */
	uint32_t swtmc201_nonzero_words;
	uint32_t ltm203_nonzero_words;
	uint32_t gtm133_nonzero_words;
	uint32_t anr142_nonzero_words;
	uint32_t asf352_nonzero_words;
	uint32_t reserved[3];
} cam3ad_eval_isp_resp_t;

_Static_assert(sizeof(cam3ad_eval_isp_req_t) == 64u, "cam3ad_eval_isp_req_t must be 64 bytes");

/* ---- M4 Phase 2 Real-Shot Dynamic Stock Titan 980 OFE + IPE680 Still Render IPC ---- */
typedef struct {
	uint64_t frame_id;        /* +0x00 */
	uint64_t exp_time_ns;     /* +0x08: exact shutter exposure time ns (0 => cam3ad live AEC) */
	uint32_t width;           /* +0x10: 4096 */
	uint32_t height;          /* +0x14: 3072 */
	uint32_t stride;          /* +0x18: 5120 */
	uint32_t raw_bytes;       /* +0x1c: 15,728,640 (<= CAM3AD_M4_SHM_BYTES) */
	uint32_t bayer;           /* +0x20: 0 = RGGB (OV50E40 12MP) */
	uint32_t flags;           /* +0x24: CAM3AD_RENDER_STILL_F_* */
	float    sensor_gain;     /* +0x28: exact shutter analog gain (<=0 => cam3ad live AEC) */
	float    digital_gain;    /* +0x2c: exact shutter digital gain (<1.0 => 1.0) */
	float    drc_gain;        /* +0x30: <1.0 => cam3ad live AECXCore ADRC */
	float    wb_r;            /* +0x34: <=0 => cam3ad live AWB R gain */
	float    wb_g;            /* +0x38: <=0 => 1.0 */
	float    wb_b;            /* +0x3c: <=0 => cam3ad live AWB B gain */
	float    lux_index;       /* +0x40: <=0 => cam3ad live AECXCore last_lux */
	float    cct;             /* +0x44: <1500 => cam3ad live AWB last_cct */
	float    led_sensitivity;  /* +0x48: flash LED sensitivity (0 if !flash) */
	uint32_t led_idx;          /* +0x4c: flash LED index */
	uint32_t sensor_id;        /* +0x50: 0 => cam3ad active_sensor_id; 1=OV50E40 Wide, 3=OV50D40 UltraWide */
	float    bls_digital_gain; /* +0x54: optional CG142 residual digital gain (<=0 => inherit digital_gain) */
	uint32_t reserved[2];      /* +0x58..+0x5f */
} cam3ad_render_still_req_t;

typedef struct {
	int32_t  status;           /* +0x00: 0 = ok (NV12/NV21 written into CAM3AD_M4_SHM_PATH), <0 = fallback */
	uint32_t out_width;        /* +0x04: 4096 */
	uint32_t out_height;       /* +0x08: 3072 */
	uint32_t out_stride;       /* +0x0c: 4096 */
	uint32_t out_slice_height; /* +0x10: 3072 */
	uint32_t out_bytes;        /* +0x14: 18,874,368 */
	uint32_t out_format;       /* +0x18: 0x03 (NV12) or 0x04 (NV21) */
	uint32_t warm_reused;      /* +0x1c: 1 = warm persistent dual-ICP session hit */
	uint32_t ofe_rtt_us;       /* +0x20 */
	uint32_t ipe_rtt_us;       /* +0x24 */
	uint32_t total_us;         /* +0x28 */
	uint32_t shot_seq;         /* +0x2c */
	uint32_t live_hw_bufs;     /* +0x30: active kernel SMMU DMA buffers in cam3ad */
	uint32_t rss_kb;           /* +0x34: cam3ad physical resident memory (KiB) */
	uint32_t ofe_err;          /* +0x38 */
	uint32_t ipe_err;          /* +0x3c */
	uint32_t smmu_fsr;         /* +0x40 */
	uint32_t pfault_info;      /* +0x44 */
	float    used_lux;         /* +0x48 */
	float    used_cct;         /* +0x4c */
	float    used_gain;        /* +0x50 */
	float    used_drc;         /* +0x54 */
	float    used_wb_r;        /* +0x58 */
	float    used_wb_b;        /* +0x5c */
	uint32_t reserved[4];      /* +0x60..+0x6f */
} cam3ad_render_still_resp_t;

typedef struct {
	int32_t  status;           /* +0x00 */
	uint32_t shots_served;     /* +0x04 */
	uint32_t live_hw_bufs;     /* +0x08: 0 after clean teardown */
	uint32_t rss_kb;           /* +0x0c */
} cam3ad_still_shutdown_resp_t;

_Static_assert(sizeof(cam3ad_render_still_req_t) == 96u, "cam3ad_render_still_req_t must be 96 bytes");
_Static_assert(offsetof(cam3ad_render_still_req_t, sensor_id) == 0x50u, "sensor_id @+0x50");
_Static_assert(offsetof(cam3ad_render_still_req_t, bls_digital_gain) == 0x54u, "bls_digital_gain @+0x54");
_Static_assert(sizeof(cam3ad_render_still_resp_t) == 112u, "cam3ad_render_still_resp_t must be 112 bytes");
_Static_assert(sizeof(cam3ad_still_shutdown_resp_t) == 16u, "cam3ad_still_shutdown_resp_t must be 16 bytes");
_Static_assert(sizeof(cam3ad_eval_isp_resp_t) == 1296u, "cam3ad_eval_isp_resp_t must be 1296 bytes");

#endif /* CAM3AD_IPC_H */
