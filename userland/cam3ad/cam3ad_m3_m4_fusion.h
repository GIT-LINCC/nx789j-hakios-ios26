// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * cam3ad_m3_m4_fusion.h — M3 Multi-Frame Computational Photography (Low-Light MFNR +
 * RawHDR / DeghostHDR + UDC Dehaze) fused with M4 Dual-ICP (OFE + IPE680) under strict
 * Jetsam Zero-Kill memory budgeting (< 384 MiB ActiveSoft / < 512 MiB InactiveHard).
 *
 * Strictly non-overlapping with mainline sysopt (4f453e4) cam3ad_ipc.h ops 1..8
 * and M2/M4 isolated files (cam3ad_ofehwl.*, cam3ad_ipehwl.*, cam3ad_csl_shim.*, cam3ad_m2_cdm.*).
 *
 * Pure C11 / C++17 ABI header with static assertions.
 */
#ifndef CAM3AD_M3_M4_FUSION_H
#define CAM3AD_M3_M4_FUSION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#define CAM3AD_M3F_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define CAM3AD_M3F_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

/* ---- Non-Overlapping IPC Opcodes atop mainline sysopt (4f453e4) ops 1..8 ---- */
#define CAM3AD_OP_UDC_DEHAZE       9u  /* Step 1: Pure-CPU Stock libdehaze_nvx.so NV12/NV21 dehaze */
#define CAM3AD_OP_RENDER_STILL_MF  10u /* Step 2: M3 Multi-Frame MFNR / RawHDR / DeghostHDR -> M4 Dual-ICP */
#define CAM3AD_OP_M3_STATUS        11u /* Query M3 4-lib status, 32/32 OpenCL kernels & Jetsam headroom */
#define CAM3AD_OP_UDC_STAGEB_RAW   12u /* v57: Front OV16A1Q UDC Stage B RAW neural denoise (FT 256/959 + TFLite) */

/* ---- Lazy SHM Paths & Zero-Idle Caps ---- */
#define CAM3AD_UDC_SHM_PATH        "/private/var/tmp/cam3ad_udc.shm"
#define CAM3AD_UDC_SHM_BYTES       (20u * 1024u * 1024u) /* Up to 16MP NV12; ftruncate(0) after shot */
#define CAM3AD_M3_MF_SHM_PATH      "/private/var/tmp/cam3ad_m3_mf.shm"
#define CAM3AD_M3_RAW10_SLOT_BYTES 15728640u /* 4096 * 3072 * 5 / 4 = 15.0 MiB exact */
#define CAM3AD_M3_MAX_NORMAL_FRAMES 8u
#define CAM3AD_M3_MAX_SHORT_FRAMES  2u
#define CAM3AD_M3_MAX_TOTAL_FRAMES  8u /* Hard cap: 8F Night MFNR or 4N+2S DeghostHDR */

/* ---- Jetsam Guard Constants (aligned with V53 plist: ActiveSoft=384 MiB, InactiveHard=512 MiB) ---- */
#define CAM3AD_M3_JETSAM_SOFT_MB        384u
#define CAM3AD_M3_JETSAM_HARD_MB        512u
#define CAM3AD_M3_JETSAM_SAFE_TARGET_MB 368u /* 16 MiB cushion under ActiveSoft, 144 MiB under Hard */
#define CAM3AD_M3_M4_WARM_RSS_EST_MB    125u /* Measured M4 warm OFE+IPE680 + 6 SMMU DMA buffers */
#define CAM3AD_M3_STATIC_LIBS_MB        22u  /* Binary-verified PT_LOAD: 12.35+3.43+4.00+1.72 = 21.5 MiB */
/* v58-wave17b silicon-calibrated Stock libmfnr_network.so single-mode TFLite/XNNPACK + Halide
 * extra runtime footprint above the 85 MiB pure-OCL internal estimate (total ~205 MiB/mode). */
#define CAM3AD_M3_STOCK_SO_EXTRA_MB     120u
/* v58-wave22 silicon-verified Stock XNNPACK 113/113 delegate footprint:
 *   - without TRANSIENT_INDIRECTION_BUFFER (0x20): 71 -> 308 MiB (+232 MiB)
 *   - with TRANSIENT_INDIRECTION_BUFFER (0x20): ~60-95 MiB + 25.5 MiB run_network tiles -> 128 MiB conservative cap */
#define CAM3AD_M3_XNNPACK_FOOTPRINT_MB  232u
#define CAM3AD_M3_XNNPACK_TRANSIENT_MB  128u

/* Wave 21/26 planner mode flags (strictly additive; 0 preserves exact legacy single-phase contract) */
#define CAM3AD_M3_PLAN_F_DEFERRED_XNNPACK (1u << 0) /* Stage 2 two-phase: Phase 5a OCL & Phase 5c XNNPACK disjoint */
#define CAM3AD_M3_PLAN_F_XNNPACK_RESIDENT (1u << 1) /* XNNPACK already materialized in cur_rss (0 double-count) */
#define CAM3AD_M3_PLAN_F_LIVE_SAFE_CAP    (1u << 2) /* Wave 26: live daemon conservative ceiling (<=350 MiB, 12MP Stage 2 N<=6) */

#define CAM3AD_M3_LIVE_SAFE_CEILING_MB         350u /* >=18 MiB cushion under 368 MiB ceiling, >=34 MiB under 384 MiB ActiveSoft */
#define CAM3AD_M3_LIVE_STAGE2_MAX_FRAMES_12MP  6u   /* Live 12MP Stage 2 MFNR safe cap (keeps N=5 uncapped, prevents N=8 spike) */

/* Wave 26: Stock libmfnr_network.so Stage 2 MFNR execution mode (100% Stock .so, USED_STOCK_SO=1):
 *   AUTO  (0): Shared-DenoisingResource 2-phase (mfnr_denoising_in_raw -> network_denoising_in_raw
 *              preserving res->var_scale & res->net_ratio, bit-exact with mfnr_network_denoising_in_raw)
 *   ALIGN (1): Pure Stock libmfnr_network.so::mfnr_denoising_in_raw (multi-frame FFT align+merge only)
 *   NET   (2): Explicit shared-DenoisingResource 2-phase (align+merge -> TFLite neural denoise) */
typedef enum {
	CAM3AD_M3_MFNR_MODE_AUTO  = 0,
	CAM3AD_M3_MFNR_MODE_ALIGN = 1,
	CAM3AD_M3_MFNR_MODE_NET   = 2,
} cam3ad_m3_mfnr_mode_t;
#define CAM3AD_M3_MFNR_MODE_ENV "CAM3AD_M3_MFNR_MODE"

/* Binary-verified Stock RedMagic 10 Pro MfsrPostFilter0_IPE3_cam0 Chromatix feature2 mode
 * (camx_full.log L265764: 0.0|1.1|2.1|3.2|4.13|5.0|6.0, L266166: EdgeMode=2, L265860: full raw AEC gain). */
#define CAM3AD_M3_IPE_FEATURE2_SNAPSHOT        0u
#define CAM3AD_M3_IPE_FEATURE2_MFSR_POSTFILTER 13u

/* ---- M3 Multi-Frame Computational Routes ---- */
typedef enum {
	CAM3AD_M3_ROUTE_AUTO         = 0, /* Auto-select from frame counts + ISO/ADRC/HDR ratio */
	CAM3AD_M3_ROUTE_STAGE1_AI_1F = 1, /* 1F High-ISO AI RAW Denoise -> M4 */
	CAM3AD_M3_ROUTE_STAGE2_MFNR  = 2, /* 2..8F Low-Light / Night RAW MFNR -> M4 */
	CAM3AD_M3_ROUTE_STAGE3_HDR   = 3, /* N normal + 1 short RawHDR -> M4 */
	CAM3AD_M3_ROUTE_STAGE3_DGHDR = 4, /* N normal + 2 short DeghostHDR -> M4 */
	CAM3AD_M3_ROUTE_BYPASS_1F    = 5, /* Direct 1F passthrough to M4 (no M3 Raw compute) */
} cam3ad_m3_route_t;

/* ---- Request / Response Flags ---- */
#define CAM3AD_UDC_F_FAST_PRESET     (1u << 0) /* 0=FULL (1.0/0.85/0.0), 1=FAST (1.0/1.0/0.0) */
#define CAM3AD_UDC_F_HAS_ROI         (1u << 1) /* Use roi_left/top/right/bottom instead of {-1,-1,-1,-1} */
#define CAM3AD_UDC_F_CUSTOM_PARAMS   (1u << 2) /* Use explicit sat/roi_reserve/manual_add floats */
#define CAM3AD_UDC_F_NV21            (1u << 3) /* 0=NV12, 1=NV21 */

#define CAM3AD_UDC_SB_F_PREFER_528   (1u << 0) /* Prefer 528x528 6-tile over 608x608 4-tile */
#define CAM3AD_UDC_SB_F_KEEP_WARM    (1u << 1) /* Keep TFLite interpreter warm if rear M4 is idle */

#define CAM3AD_M3_MF_F_NIGHT_MODE    (1u << 0) /* Select Night XML + strong MFNR noise model */
#define CAM3AD_M3_MF_F_FLASH_ON      (1u << 1)
#define CAM3AD_M3_MF_F_NV21_OUT      (1u << 2) /* 0=NV12, 1=NV21 */
#define CAM3AD_M3_MF_F_OCL_KERNEL_ONLY (1u << 3) /* Force deterministic Stock-OpenCL C engine (host/fallback) */
#define CAM3AD_M3_MF_F_SKIP_M4_ISP   (1u << 4) /* Raw-only mode: return packed fused RAW10 without M4 ISP */
#define CAM3AD_M3_MF_F_KEEP_M4_WARM  (1u << 5) /* Hint: keep M4 warm if Jetsam budget permits */
#define CAM3AD_M3_MF_F_ISZ_2X        (1u << 6) /* v58: 2x ISZ center crop -> camera_id=30 + OFE LSC502 sensorCrop */

#define CAM3AD_M3_RESP_F_M4_PARKED       (1u << 0) /* M4 warm session was cleanly parked to stay < Soft limit */
#define CAM3AD_M3_RESP_F_SHM_PURGED      (1u << 1) /* Multi-frame SHM was MADV_DONTNEED + ftruncate(0) */
#define CAM3AD_M3_RESP_F_FRAMES_CAPPED   (1u << 2) /* Burst N was auto-reduced to obey Jetsam ceiling */
#define CAM3AD_M3_RESP_F_USED_STOCK_SO   (1u << 3) /* Executed genuine Stock libmfnr_network.so */
#define CAM3AD_M3_RESP_F_USED_STOCK_OCL  (1u << 4) /* Executed bit-exact Stock 32-kernel OpenCL C engine */
#define CAM3AD_M3_RESP_F_USED_M4_ICP     (1u << 5) /* Executed M4 Dual-ICP OFE+IPE680 stage */
#define CAM3AD_M3_RESP_F_ZERO_SVM_LEAK   (1u << 6) /* Confirmed OpenCL svm_live_bytes == 0 && buf_live_bytes == 0 */
#define CAM3AD_M3_RESP_F_STOCK_SO_FAILED (1u << 7) /* Default Stock .so unavailable/failed -> non-silent fallback */
#define CAM3AD_M3_RESP_F_MFNR_ALIGN_ONLY (1u << 8) /* Wave 26: Stock mfnr_denoising_in_raw align+merge only (no TFLite net) */

/* ---- 1. Step 1 Wire ABI: CAM3AD_OP_UDC_DEHAZE (op=9) ---- */
typedef struct cam3ad_udc_dehaze_req {
	uint64_t frame_id;             /* +0x00 */
	uint32_t width;                /* +0x08: even >= 16 (e.g. 2320 or 4096) */
	uint32_t height;               /* +0x0c: even >= 16 (e.g. 1744 or 3072) */
	uint32_t stride;               /* +0x10: >= width (tight contiguous width preferred) */
	uint32_t total_bytes;          /* +0x14: <= CAM3AD_UDC_SHM_BYTES */
	uint32_t flags;                /* +0x18: CAM3AD_UDC_F_* */
	int32_t  roi_left;             /* +0x1c */
	int32_t  roi_top;              /* +0x20 */
	int32_t  roi_right;            /* +0x24 */
	int32_t  roi_bottom;           /* +0x28 */
	float    sat_max_strength;     /* +0x2c: default 1.00f */
	float    roi_reserve_strength; /* +0x30: FULL 0.85f / FAST 1.00f */
	float    manual_add_strength;  /* +0x34: default 0.00f */
	uint32_t reserved[2];          /* +0x38..+0x3f */
} cam3ad_udc_dehaze_req_t;

typedef struct cam3ad_udc_dehaze_resp {
	int32_t  status;           /* +0x00: 0 = ok (in-place output in cam3ad_udc.shm), <0 = fallback to NEON */
	uint32_t proc_us;          /* +0x04 */
	uint32_t used_stock_so;    /* +0x08: 1 = genuine libdehaze_nvx.so */
	uint32_t rss_kb;           /* +0x0c */
	uint64_t frames_processed; /* +0x10 */
	uint32_t reserved[2];      /* +0x18..+0x1f */
} cam3ad_udc_dehaze_resp_t;

CAM3AD_M3F_STATIC_ASSERT(sizeof(cam3ad_udc_dehaze_req_t) == 64u, "cam3ad_udc_dehaze_req_t must be 64 B");
CAM3AD_M3F_STATIC_ASSERT(sizeof(cam3ad_udc_dehaze_resp_t) == 32u, "cam3ad_udc_dehaze_resp_t must be 32 B");

/* ---- 1b. v57 Wire ABI: CAM3AD_OP_UDC_STAGEB_RAW (op=12) ---- */
typedef struct cam3ad_udc_stageb_req {
	uint64_t frame_id;      /* +0x00 */
	uint32_t width;         /* +0x08: even >= 64 (e.g. 2304 for OV16A1Q) */
	uint32_t height;        /* +0x0c: even >= 64 (e.g. 1728 for OV16A1Q) */
	uint32_t stride;        /* +0x10: packed MIPI RAW10 stride (>= width*5/4 = 2880) */
	uint32_t total_bytes;   /* +0x14: <= CAM3AD_UDC_SHM_BYTES (4.98 MiB for 2304x1728) */
	uint32_t bayer;         /* +0x18: 3=BGGR (OV16A1Q) */
	uint32_t black_level;   /* +0x1c: default 64 */
	uint32_t white_level;   /* +0x20: default 1023 */
	int32_t  iso;           /* +0x24: effective ISO (e.g. 600..3200) */
	uint32_t flags;         /* +0x28: CAM3AD_UDC_SB_F_* */
	float    haze_index;    /* +0x2c: [0..1] measured scene haze */
	float    glare_score;   /* +0x30: [0..1] measured OLED glare/bloom score */
	float    min_net_ratio; /* +0x34: <=0 => Stock OV16A1Q XML 0.90f */
	uint32_t reserved[2];   /* +0x38..+0x3f */
} cam3ad_udc_stageb_req_t;

typedef struct cam3ad_udc_stageb_resp {
	int32_t  status;            /* +0x00: 0 = ok (in-place denoised RAW10 in cam3ad_udc.shm) */
	uint32_t proc_us;           /* +0x04 */
	uint32_t used_stock_tflite; /* +0x08: 1 = genuine Stock libtensorflowlite_jni.so + model */
	uint32_t tile_size;         /* +0x0c: 608 (4-tile) or 528 (6-tile) */
	uint32_t tiles_run;         /* +0x10 */
	uint32_t rss_kb;            /* +0x14 */
	float    noise_before_dn;   /* +0x18: Bayer Laplacian noise std before Stage B */
	float    noise_after_dn;    /* +0x1c: Bayer Laplacian noise std after Stage B */
	float    snr_gain_db;       /* +0x20: 20*log10(before/after) */
	uint32_t reserved0;         /* +0x24 */
	uint64_t frames_processed;  /* +0x28..+0x2f */
} cam3ad_udc_stageb_resp_t;

CAM3AD_M3F_STATIC_ASSERT(sizeof(cam3ad_udc_stageb_req_t) == 64u, "cam3ad_udc_stageb_req_t must be 64 B");
CAM3AD_M3F_STATIC_ASSERT(sizeof(cam3ad_udc_stageb_resp_t) == 48u, "cam3ad_udc_stageb_resp_t must be 48 B");

/* ---- 2. Step 2 Wire ABI: CAM3AD_OP_RENDER_STILL_MF (op=10) ---- */
typedef struct cam3ad_m3_mf_frame_slot {
	uint32_t shm_offset;   /* +0x00: byte offset inside cam3ad_m3_mf.shm */
	uint32_t byte_length;  /* +0x04: packed MIPI RAW10 bytes (e.g. 15,728,640) */
	uint64_t exp_time_ns;  /* +0x08: exact sensor integration time ns */
	float    sensor_gain;  /* +0x10: linear analog gain */
	float    digital_gain; /* +0x14: linear digital gain (>= 1.0f) */
	int32_t  iso;          /* +0x18: integer ISO (e.g. 100..12800) */
	uint32_t is_short;     /* +0x1c: 0=normal exposure, 1=short bracket frame */
} cam3ad_m3_mf_frame_slot_t;

CAM3AD_M3F_STATIC_ASSERT(sizeof(cam3ad_m3_mf_frame_slot_t) == 32u, "cam3ad_m3_mf_frame_slot_t must be 32 B");

typedef struct cam3ad_m3_mf_req {
	uint64_t frame_id;           /* +0x00 */
	uint32_t camera_id;          /* +0x08: 0=OV50E40, 1=OV16A1Q, 2=OV50D40, 3=Macro, 30=ISZ */
	uint32_t route;              /* +0x0c: cam3ad_m3_route_t */
	uint32_t width;              /* +0x10: multiple of 8 (4096) */
	uint32_t height;             /* +0x14: multiple of 8 (3072) */
	uint32_t stride;             /* +0x18: packed MIPI RAW10 stride (>= width*5/4 = 5120) */
	uint32_t bayer;              /* +0x1c: 0=RGGB */
	uint32_t black_level;        /* +0x20: default 64 */
	uint32_t white_level;        /* +0x24: default 1023 */
	uint32_t num_normal;         /* +0x28: 1..8 */
	uint32_t num_short;          /* +0x2c: 0..2 (total <= 8) */
	uint32_t total_shm_bytes;    /* +0x30: exact bytes written in cam3ad_m3_mf.shm */
	uint32_t flags;              /* +0x34: CAM3AD_M3_MF_F_* */
	float    lux_index;          /* +0x38: <=0 => cam3ad live AECXCore */
	float    cct;                /* +0x3c: <1500 => cam3ad live AWB */
	float    wb_r;               /* +0x40 */
	float    wb_g;               /* +0x44 */
	float    wb_b;               /* +0x48 */
	float    adrc_gain;          /* +0x4c: >=1.0f */
	float    hdr_gain;           /* +0x50: normal/short EV ratio (e.g. 4.0f) */
	float    zoom_ratio;         /* +0x54: >=1.0f */
	float    preview_brightness; /* +0x58: for Stock DeghostHDR packing */
	float    led_sensitivity;    /* +0x5c */
	cam3ad_m3_mf_frame_slot_t slots[CAM3AD_M3_MAX_TOTAL_FRAMES]; /* +0x60..+0x15f (256 B) */
	uint32_t reserved[8];        /* +0x160..+0x17f */
} cam3ad_m3_mf_req_t;

typedef struct cam3ad_m3_mf_resp {
	int32_t  status;             /* +0x00: 0=ok (NV12 in cam3ad_m4.shm, or RAW10 if SKIP_M4_ISP) */
	uint32_t route_used;         /* +0x04: actual cam3ad_m3_route_t executed */
	uint32_t resp_flags;         /* +0x08: CAM3AD_M3_RESP_F_* */
	uint32_t normal_used;        /* +0x0c: actual normal frames fused (after Jetsam budget cap) */
	uint32_t short_used;         /* +0x10: actual short frames fused */
	uint32_t out_width;          /* +0x14 */
	uint32_t out_height;         /* +0x18 */
	uint32_t out_stride;         /* +0x1c */
	uint32_t out_bytes;          /* +0x20 */
	uint32_t out_format;         /* +0x24: 3=NV12, 4=NV21, 1=MIPI_RAW10 */
	uint32_t m3_unpack_us;       /* +0x28 */
	uint32_t m3_algo_us;         /* +0x2c */
	uint32_t m3_pack_us;         /* +0x30 */
	uint32_t m4_isp_us;          /* +0x34 */
	uint32_t total_us;           /* +0x38 */
	uint32_t peak_rss_kb;        /* +0x3c */
	uint32_t m3_svm_peak_kb;     /* +0x40 */
	uint32_t predicted_peak_mb;  /* +0x44 */
	float    post_m3_eff_gain;   /* +0x48: modulated gain handed to M4 OFE+IPE680 */
	float    post_m3_drc_gain;   /* +0x4c: modulated ADRC handed to M4 OFE+IPE680 */
	float    m3_snr_gain_db;     /* +0x50: measured/estimated RAW SNR gain (dB) */
	float    m3_hl_recovery_pct; /* +0x54: % of clipped normal pixels recovered by short HDR */
	float    m3_ghost_reject_pct;/* +0x58: % of tiles/pixels masked by motion/ghost rejection */
	uint32_t ocl_dispatches;     /* +0x5c: total Stock OpenCL kernel dispatches */
} cam3ad_m3_mf_resp_t;

CAM3AD_M3F_STATIC_ASSERT(sizeof(cam3ad_m3_mf_req_t) == 384u, "cam3ad_m3_mf_req_t must be 384 B");
CAM3AD_M3F_STATIC_ASSERT(sizeof(cam3ad_m3_mf_resp_t) == 96u, "cam3ad_m3_mf_resp_t must be 96 B");

/* ---- 3. CAM3AD_OP_M3_STATUS (op=11) ---- */
typedef struct cam3ad_m3_status_resp {
	int32_t  status;           /* +0x00 */
	uint32_t udc_ready;        /* +0x04: 1 = libdehaze_nvx.so loaded */
	uint32_t mfnr_ready;       /* +0x08: 1 = libmfnr_network.so + TFLite loaded */
	uint32_t hdr_ready;        /* +0x0c: 1 = Stage 3 RawHDR/DeghostHDR symbols ready */
	uint32_t ocl_kernels;      /* +0x10: 32 */
	uint32_t cur_rss_kb;       /* +0x14 */
	uint32_t svm_live_kb;      /* +0x18 */
	uint32_t svm_peak_kb;      /* +0x1c */
	uint32_t jetsam_soft_mb;   /* +0x20: 384 */
	uint32_t jetsam_hard_mb;   /* +0x24: 512 */
	uint64_t mf_shots_served;  /* +0x28 */
	uint64_t udc_frames_served;/* +0x30 */
	uint32_t reserved[2];      /* +0x38..+0x3f */
} cam3ad_m3_status_resp_t;

CAM3AD_M3F_STATIC_ASSERT(sizeof(cam3ad_m3_status_resp_t) == 64u, "cam3ad_m3_status_resp_t must be 64 B");

/* ---- Jetsam Budget Planner Structs ---- */
typedef struct cam3ad_m3_jetsam_plan {
	cam3ad_m3_route_t route;
	uint32_t          eff_normal_frames;
	uint32_t          eff_short_frames;
	bool              frames_capped;
	bool              need_park_m4_warm;
	bool              need_purge_mf_shm_early;
	uint32_t          raw16_frames_mb;
	uint32_t          m3_internal_mb;
	uint32_t          predicted_peak_mb;
	uint32_t          soft_headroom_mb;
	uint32_t          hard_headroom_mb;
	size_t            ocl_mem_limit_bytes;
	bool              within_soft_limit;
	bool              within_hard_limit;
} cam3ad_m3_jetsam_plan_t;

/* ---- Post-M3 -> M4 Scene Handoff ---- */
typedef struct cam3ad_m3_m4_handoff {
	float    eff_sensor_gain;
	float    eff_drc_gain;
	float    eff_digital_gain;
	float    expected_snr_gain_db;
	uint32_t ipe_feature2;  /* 0u=Snapshot (default/legacy), 13u=Stock MfsrPostFilter0_IPE3_cam0 */
	uint32_t ipe_edge_mode; /* 0u=auto, 1u=Fast, 2u=Stock MfsrPostFilter HighQuality */
} cam3ad_m3_m4_handoff_t;

/* ---- Decoupled M3+M4 Runtime Callbacks (zero hard link to cam3ad_m2_cdm.c!) ---- */
typedef struct cam3ad_m3_m4_fusion_ops {
	void *user_ctx;
	/* Query current process RSS in KiB (NULL => OS proc/rusage probe) */
	uint32_t (*get_rss_kb)(void *user_ctx);
	/* Query whether M4 warm dual-ICP session is currently holding ~125 MiB DMA/HWL RAM */
	bool (*is_m4_warm_active)(void *user_ctx);
	/* Synchronously park/shutdown M4 warm dual-ICP BEFORE M3 large-burst allocations */
	int (*park_m4_warm)(void *user_ctx);
	/* Immediately MADV_DONTNEED + munmap + ftruncate(0) multi-frame packed RAW10 SHM after unpack */
	void (*release_mf_shm)(void *user_ctx);
	/* Optional genuine Stock libmfnr_network.so context (void* to cam3ad_mfnr_ctx_t; NULL => Stock OCL C engine) */
	void *stock_mfnr_ctx;
	/* Render single fused MIPI RAW10 buffer via M4 Dual-ICP OFE+IPE680 into nv12_out */
	int (*render_m4_still)(void *user_ctx,
	    const cam3ad_m3_mf_req_t *orig_req,
	    const cam3ad_m3_m4_handoff_t *handoff,
	    const uint8_t *fused_raw10, uint32_t fused_raw10_bytes,
	    uint8_t *nv12_out, uint32_t nv12_cap,
	    uint32_t *out_bytes, uint32_t *out_stride, uint32_t *out_fmt);
	/* Last Stock libmfnr_network.so init error code for explicit non-silent diagnostics (0 if not attempted/ok) */
	int32_t stock_so_init_rc;
	/* Optional post-M3 / pre-M4 cleanup callback: releases Stock libmfnr_network.so TFLite/OpenCL
	 * session + SVM + Darwin heap pressure relief BEFORE M4 Dual-ICP (+125 MiB) opens! */
	void (*release_m3_session)(void *user_ctx);
	/* Additional un-faulted Stock libmfnr_network.so XNNPACK/Halide runtime overhead (MiB) for
	 * accurate Jetsam pred calibration (0 = pure 32-kernel OCL / already-measured RSS). */
	uint32_t stock_so_extra_mb;
	/* Wave 21 planner flags: CAM3AD_M3_PLAN_F_{DEFERRED_XNNPACK,XNNPACK_RESIDENT} (0 = legacy single-phase) */
	uint32_t plan_flags;
	/* Wave 25: MiB of multi-frame RAW10 SHM/buffer currently resident in get_rss_kb() that will be
	 * freed immediately after unpack by release_mf_shm() BEFORE OpenCL/XNNPACK run (0 = legacy / lazy mmap). */
	uint32_t resident_mf_shm_mb;
	/* Wave 26: Stock Stage 2 MFNR mode (cam3ad_m3_mfnr_mode_t: 0=AUTO/env, 1=ALIGN, 2=NET). */
	uint32_t mfnr_mode;
	/* Wave 35: Optional Stock ProcessHdr calibration provider: populates live 3x3 row-major
	 * cc14_ipe_v2 CCM and [lsc_h][lsc_w][4] interleaved multiplicative gain LSC map (>=1.0f,
	 * [R, Gr, Gb, B]) matching libmfnr_network.so::get_lens_shading_map() & tone_map_raw(). */
	bool (*get_hdr_calib)(void *user_ctx,
	    const cam3ad_m3_mf_req_t *orig_req,
	    float out_ccm[9], bool *out_has_ccm,
	    float *out_lsc_rgba, uint32_t lsc_cap_floats,
	    int32_t *out_lsc_w, int32_t *out_lsc_h);
} cam3ad_m3_m4_fusion_ops_t;

/* ---- Quality Telemetry from Stock-OpenCL End-to-End Raw Engines ---- */
typedef struct cam3ad_m3_raw_quality {
	float    anchor_noise_std;
	float    fused_noise_std;
	float    snr_gain_db;
	float    mean_fusion_weight;
	float    ghost_rejected_pct;
	float    hl_clipped_before_pct;
	float    hl_clipped_after_pct;
	float    hl_recovered_pct;
	uint32_t ocl_dispatches;
	uint32_t ocl_svm_peak_kb;
} cam3ad_m3_raw_quality_t;

/* ---- Public Pure-C API ---- */

/* Wave 35: Convert 17x13 planar shading-intensity (or gain) LSC mesh into Stock
 * libmfnr_network.so::get_lens_shading_map() [13][17][4] interleaved multiplicative gain
 * float[884] ([R, Gr, Gb, B], >= 1.0f), with optional bilinear center-50% crop for 2x ISZ. */
#define CAM3AD_M3_HDR_LSC_W      17u
#define CAM3AD_M3_HDR_LSC_H      13u
#define CAM3AD_M3_HDR_LSC_FLOATS (CAM3AD_M3_HDR_LSC_W * CAM3AD_M3_HDR_LSC_H * 4u)
bool cam3ad_m3_convert_eeprom_lsc_to_gain_rgba(
    const float *r_in, const float *gr_in, const float *gb_in, const float *b_in,
    bool is_isz_2x,
    float *out_lsc_rgba, uint32_t out_cap_floats,
    int32_t *out_lsc_w, int32_t *out_lsc_h);

/* Route auto-selection aligned with Stock RedMagic 10 Pro adaptive_shutter logic */
cam3ad_m3_route_t cam3ad_m3_select_route(const cam3ad_m3_mf_req_t *req);

/* Wave 26: Stock Stage 2 MFNR mode parser & env/CLI resolver (auto|align|net) */
int cam3ad_m3_parse_mfnr_mode(const char *s, cam3ad_m3_mfnr_mode_t *out_mode);
const char *cam3ad_m3_mfnr_mode_name(cam3ad_m3_mfnr_mode_t mode);
cam3ad_m3_mfnr_mode_t cam3ad_m3_resolve_mfnr_mode(uint32_t requested_mode);

/* Binary-verified Jetsam zero-kill memory planner (enforces < 384 MiB Soft / << 512 MiB Hard) */
int cam3ad_m3_plan_jetsam_budget(
    uint32_t width, uint32_t height,
    uint32_t req_normal, uint32_t req_short,
    cam3ad_m3_route_t route,
    uint32_t cur_rss_kb, bool m4_warm_active,
    uint32_t soft_limit_mb, uint32_t hard_limit_mb,
    cam3ad_m3_jetsam_plan_t *out_plan);

/* Silicon-calibrated planner accepting additional un-faulted Stock libmfnr_network.so TFLite/Halide
 * runtime overhead (stock_so_extra_mb) so pred accurately tracks real phys_footprint (< 368 MiB). */
int cam3ad_m3_plan_jetsam_budget_ex(
    uint32_t width, uint32_t height,
    uint32_t req_normal, uint32_t req_short,
    cam3ad_m3_route_t route,
    uint32_t cur_rss_kb, bool m4_warm_active,
    uint32_t soft_limit_mb, uint32_t hard_limit_mb,
    uint32_t stock_so_extra_mb,
    cam3ad_m3_jetsam_plan_t *out_plan);

/* Wave 21 two-phase & resident-XNNPACK aware Jetsam planner (prevents false downgrade to route=5 BYPASS_1F) */
int cam3ad_m3_plan_jetsam_budget_v2(
    uint32_t width, uint32_t height,
    uint32_t req_normal, uint32_t req_short,
    cam3ad_m3_route_t route,
    uint32_t cur_rss_kb, bool m4_warm_active,
    uint32_t soft_limit_mb, uint32_t hard_limit_mb,
    uint32_t stock_so_extra_mb,
    uint32_t plan_flags,
    cam3ad_m3_jetsam_plan_t *out_plan);

/* Wave 25 early-SHM-purge aware two-phase Jetsam planner: separates Unpack peak (base + raw16)
 * from Execute peak ((base - resident_mf_shm_mb) + delta) so 5F MFSR stays uncapped while strictly < 368 MiB. */
int cam3ad_m3_plan_jetsam_budget_v3(
    uint32_t width, uint32_t height,
    uint32_t req_normal, uint32_t req_short,
    cam3ad_m3_route_t route,
    uint32_t cur_rss_kb, bool m4_warm_active,
    uint32_t soft_limit_mb, uint32_t hard_limit_mb,
    uint32_t stock_so_extra_mb,
    uint32_t plan_flags,
    uint32_t resident_mf_shm_mb,
    cam3ad_m3_jetsam_plan_t *out_plan);

/* Immediately return freed heap dirty pages to XNU via malloc_zone_pressure_relief(NULL, 0) on iOS */
void cam3ad_m3_trim_heap(void);

/* Compute post-M3 -> M4 OFE+IPE680 effective gain & ADRC handoff (prevents double-NR / double-LTM) */
void cam3ad_m3_compute_m4_handoff(
    cam3ad_m3_route_t route,
    uint32_t normal_used, uint32_t short_used,
    float sensor_gain, float digital_gain, float adrc_gain, float hdr_gain,
    cam3ad_m3_m4_handoff_t *out_handoff);

/* Refine post-M3 -> M4 handoff using measured fusion weight / SNR gain & freerun LTM203 ADRC cap:
 * prevents M4 IPE680 ANR142 under-denoising when real motion/ghosting limits temporal merge,
 * and prevents unclamped ADRC (>1.80) freerun shadow washout without HW LTMDC stats. */
void cam3ad_m3_refine_handoff_from_quality(
    cam3ad_m3_m4_handoff_t *handoff,
    cam3ad_m3_route_t route,
    uint32_t normal_used,
    float raw_sensor_gain,
    const cam3ad_m3_raw_quality_t *qual);

/* Select sharpest frame index [0..num_frames-1] via noise-compensated Bayer gradient sharpness
 * (3% hysteresis favors frame 0 on near-ties for deterministic ordering). */
uint32_t cam3ad_m3_select_sharpest_anchor(
    uint16_t *const *frames, uint32_t num_frames,
    uint32_t width, uint32_t height);

/* Bit-exact MIPI CSI-2 10-bit packed RAW10 <-> 10-bit uint16_t unpack / pack */
int cam3ad_m3_unpack_mipi_raw10(
    const uint8_t *raw10, uint32_t width, uint32_t height, uint32_t stride,
    uint16_t *out_u16);

int cam3ad_m3_pack_mipi_raw10(
    const uint16_t *in_u16, uint32_t width, uint32_t height, uint32_t dst_stride,
    uint8_t *out_raw10);

/* End-to-End Stock-OpenCL-Kernel Low-Light Multi-Frame RAW MFNR Engine:
 * Runs Stock cal_mean_down -> cal_tile_var -> tile block-match alignment ->
 * cal_alt_mean_down -> temporal_tile_fusion_rate -> robust Bayer merge ->
 * defective_pixel_correction via cam3ad_stock_opencl_shim (exact 5 MFNR kernels). */
int cam3ad_m3_exec_stock_ocl_mfnr_raw(
    uint16_t *const *frames, uint32_t num_frames,
    uint32_t width, uint32_t height,
    int32_t camera_id, int32_t mode_id, int32_t iso,
    float black_level, float white_level, int32_t cfa,
    uint16_t *out_raw, cam3ad_m3_raw_quality_t *out_qual);

/* End-to-End Stock-OpenCL-Kernel High-Dynamic-Range Bright/Night DeghostHDR Engine:
 * Runs Stock MFNR on normal frames (if N>=2), then Stock cal_max_gray ->
 * cal_init_surround_merge_weight -> raw_to_wb -> cal_mismatch_mask -> cal_ghost_mask ->
 * ghost_fix -> mean_blur_5_{landscape,portrait} -> low_deghost_merge (if 2 short) ->
 * hdr_merge -> tone_map_raw_preprocess -> multi-scale exposure/tone compression ->
 * gen_merge_inputs -> 10-bit fused RAW16! */
int cam3ad_m3_exec_stock_ocl_hdr_raw(
    uint16_t *const *normal_frames, uint32_t num_normal,
    uint16_t *const *short_frames, uint32_t num_short,
    uint32_t width, uint32_t height,
    int32_t camera_id, int32_t iso_normal, int32_t iso_short,
    float black_level, float white_level, int32_t cfa,
    const float wb4[4], float hdr_gain, float adrc_gain, bool is_night_hdr,
    uint16_t *out_raw, cam3ad_m3_raw_quality_t *out_qual);

/* Unified M3+M4 Multi-Frame Orchestrator (Jetsam guard -> M4 park -> unpack + SHM purge ->
 * M3 Stock .so or Stock OCL engine -> pack RAW10 + free M3 -> M4 Dual-ICP -> NV12) */
int cam3ad_m3_m4_execute_multiframe(
    const cam3ad_m3_m4_fusion_ops_t *ops,
    const cam3ad_m3_mf_req_t *req,
    const uint8_t *mf_shm_base, size_t mf_shm_bytes,
    uint8_t *out_buf, uint32_t out_cap,
    cam3ad_m3_mf_resp_t *resp_out);

/* Query current OS resident set size (KiB) on Darwin or Linux */
uint32_t cam3ad_m3_get_rss_kb(void);

/* ---- 4. Readonly Diagnostics Telemetry Formatter (`cam3ad --diag-json` & `--ping` parity) ---- */
#define CAM3AD_M3_STATUS_CAP_NEON     (1u << 0)
#define CAM3AD_M3_STATUS_CAP_JOB_POOL (1u << 1)
#define CAM3AD_M3_STATUS_CAP_M4_READY (1u << 2)
#define CAM3AD_M3_STATUS_CAP_WORKERS_SHIFT 8u

typedef struct cam3ad_m3_diag_snapshot {
	const char             *lib_dir;
	const char             *ipc_sock;
	uint32_t                stock_libs_present;
	uint32_t                stock_libs_checked;
	bool                    m3_ready;
	bool                    m4_ready;
	bool                    daemon_ping_ok;
	int32_t                 daemon_status;
	uint32_t                daemon_libs;
	uint32_t                daemon_awb;
	uint32_t                daemon_aec;
	uint32_t                daemon_pdlib;
	uint32_t                daemon_sessions;
	uint64_t                daemon_f3a;
	uint64_t                daemon_fpd;
	bool                    daemon_m3_status_ok;
	cam3ad_m3_status_resp_t daemon_m3;
} cam3ad_m3_diag_snapshot_t;

/* Format strict RFC 8259 read-only JSON for `cam3ad --diag-json` (aligned with verify_cam_live.py) */
int cam3ad_m3_format_diag_json(const cam3ad_m3_diag_snapshot_t *snap, char *out_buf, size_t out_cap);

/* Strictly read-only end-to-end probe (R_OK stock lib check + AF_UNIX OP_PING/OP_M3_STATUS -> JSON) */
int cam3ad_m3_probe_diag_json(const char *lib_dir, const char *sock_path, char *out_buf, size_t out_cap);

/* Format backward-compatible `cam3ad --ping` banner with append-only NEON/M3/M4 telemetry tokens */
int cam3ad_m3_format_ping_line(int32_t status, uint32_t libs, uint32_t awb, uint32_t aec,
                               uint32_t pdlib, uint32_t sessions, uint64_t f3a, uint64_t fpd,
                               char *out_buf, size_t out_cap);

/* ---- 5. Wave 24: 5-Frame MFSR Golden-RAW Offline E2E Replay (`--m3-m4-replay`) ---- */
#define CAM3AD_M3_REPLAY_MAX_PATH 512u

typedef struct cam3ad_m3_replay_cfg {
	uint32_t    num_frames;
	char        frame_paths[CAM3AD_M3_MAX_TOTAL_FRAMES][CAM3AD_M3_REPLAY_MAX_PATH];
	uint32_t    max_frames;       /* default 5u when scanning --m3-raw10-dir (clamped 1..8) */
	uint32_t    width;            /* default 4096u */
	uint32_t    height;           /* default 3072u */
	uint32_t    stride;           /* default 5120u */
	uint32_t    bayer;            /* default 0u (RGGB) */
	uint32_t    black_level;      /* default 64u */
	uint32_t    white_level;      /* default 1023u */
	uint32_t    camera_id;        /* default 0u (OV50E40 Wide) */
	uint32_t    out_format;       /* 4u=NV21 (default), 3u=NV12 */
	bool        night_mode;       /* --m3-night */
	bool        require_stock_so; /* default true: fail-closed if Stock libmfnr_network.so unavailable (N>=2) */
	bool        skip_m4_isp;      /* --m3-skip-m4: raw-only output */
	const char *out_path;         /* --m3-out-nv12 / --m4-out-nv12 */
	const char *dump_dir;         /* optional --m2-cdm-dump */
	const char *eeprom_lsc_path;  /* optional --m4-eeprom-lsc <path|none> */
	uint32_t    warmup_frames;       /* Wave 26: M4 warmup frames (1..8, default 1u) */
	uint32_t    ofe_tintless_warmup; /* Wave 26: OFE-only Tintless232 warmup (0=off, 1..16) */
	uint32_t    mfnr_mode;           /* Wave 26: cam3ad_m3_mfnr_mode_t (0=auto, 1=align, 2=net) */
} cam3ad_m3_replay_cfg_t;

void cam3ad_m3_replay_cfg_default(cam3ad_m3_replay_cfg_t *cfg);
int  cam3ad_m3_replay_parse_raw10_list(const char *csv_list, cam3ad_m3_replay_cfg_t *cfg);
int  cam3ad_m3_replay_discover_raw10_dir(const char *dir_path, uint32_t max_frames,
                                         cam3ad_m3_replay_cfg_t *cfg);
int  cam3ad_m3_replay_build_req(const cam3ad_m3_replay_cfg_t *cfg,
                                uint64_t exp_time_ns, float sensor_gain, float digital_gain,
                                float lux_index, float cct, float wb_r, float wb_g, float wb_b,
                                float adrc_gain, cam3ad_m3_mf_req_t *out_req);
bool cam3ad_m3_replay_verify_stock_so_gate(const cam3ad_m3_replay_cfg_t *cfg,
                                           const cam3ad_m3_mf_resp_t *resp,
                                           uint32_t svm_live_kb);
int  cam3ad_m3_replay_format_summary(bool pass, const cam3ad_m3_replay_cfg_t *cfg,
                                     const cam3ad_m3_mf_resp_t *resp, int32_t stock_so_init_rc,
                                     uint32_t svm_live_kb, uint32_t rss_kb, bool out_written,
                                     char *out_buf, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* CAM3AD_M3_M4_FUSION_H */
