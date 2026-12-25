// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * NX789J (SM8750 / RedMagic 10 Pro) iOS 26.6.2 Camera Phase M3 — Stock Multi-Cam & Pro Photo Modules:
 *   1. ZSL (Zero-Shutter-Lag) 8-frame NV12 + metadata ring buffer & Burst capture selector
 *      (scored by AF sharpness + AF/AE settle + gyro angular stability + shutter recency).
 *   2. Seamless Multi-Lens Zoom Handoff Controller (0.5x UW <-> 1x Main <-> 2x ISZ <-> 10x)
 *      with asymmetric hysteresis, dwell guard, dark-scene guard, and smooth AE/AWB/DRC transfer.
 *   3. DNG 1.4 / ProRAW standard encapsulation (MIPI RAW10 -> 16-bit linear CFA + OV50E40/OV50D40/
 *      OV16A1Q/OV02F10 Black/White/CCM/AsShotNeutral/NoiseProfile/EXIF tags + structural validator).
 *   4. Gyro-guided Panorama strip capture & feather-blended NV12 stitcher state machine
 *      (with hardware IMU / visual 1D-projection optical-flow angular fallback).
 *
 * Pure C11, zero Apple/CF/Foundation dependencies: compiles identically into arm64e iOS
 * libredwood-torch26.dylib and Linux x86_64 host ASan+LSan+UBSan test suites.
 */
#ifndef CAMERA_M3_H
#define CAMERA_M3_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "redwood_camera.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * 1. Hybrid Gyro / Visual Optical-Flow Angular Rate Estimator
 * ============================================================================ */

#define CAM_GYRO_DS_W                   64u
#define CAM_GYRO_DS_H                   48u

struct cam_gyro_sample {
	uint64_t ts_ns;         /* monotonic timestamp in nanoseconds */
	float    wx_rad_s;      /* pitch rate (rad/s) */
	float    wy_rad_s;      /* yaw / horizontal pan rate (rad/s) */
	float    wz_rad_s;      /* roll rate (rad/s) */
	bool     from_imu;      /* true = hardware IMU, false = visual optical-flow fallback */
};

struct cam_gyro_tracker {
	bool     has_prev_luma;
	uint64_t prev_ts_ns;
	uint8_t  prev_luma[CAM_GYRO_DS_W * CAM_GYRO_DS_H];
	uint64_t last_imu_ns;
	struct cam_gyro_sample latest;
};

void cam_gyro_tracker_init(struct cam_gyro_tracker *gt);
void cam_gyro_tracker_feed_imu(struct cam_gyro_tracker *gt, uint64_t ts_ns,
    float wx_rad_s, float wy_rad_s, float wz_rad_s);
/* Estimate angular rate (rad/s) from NV12 Y plane if no fresh IMU sample arrived within 100 ms. */
void cam_gyro_tracker_update_nv12(struct cam_gyro_tracker *gt, uint64_t ts_ns,
    const uint8_t *y, size_t y_stride, uint32_t width, uint32_t height,
    float hfov_deg, struct cam_gyro_sample *out);
void cam_gyro_tracker_update_p010(struct cam_gyro_tracker *gt, uint64_t ts_ns,
    const uint16_t *y, size_t y_stride_bytes, uint32_t width, uint32_t height,
    float hfov_deg, struct cam_gyro_sample *out);
float cam_gyro_magnitude(const struct cam_gyro_sample *s);

/* ============================================================================
 * 2. ZSL (Zero-Shutter-Lag) 8-Frame NV12 Ring Buffer & Burst Capture
 * ============================================================================ */

#define CAM_ZSL_RING_CAP                8u
#define CAM_ZSL_DEFAULT_MAX_AGE_NS      500000000ULL /* 500 ms recency window */
#define CAM_ZSL_MAX_SLOT_BYTES          (24ULL * 1024ULL * 1024ULL) /* <=16MP NV12 per slot */
#define CAM_ZSL_DEFAULT_RING_BUDGET     (96ULL * 1024ULL * 1024ULL) /* <=96 MiB total ring Jetsam cap */
#define CAM_ZSL_SHRINK_THRESHOLD        (4ULL * 1024ULL * 1024ULL)  /* shrink buffers when dropping >=50% */

struct cam_zsl_meta {
	uint64_t sequence;
	uint64_t pts_ns;
	uint32_t sensor;
	uint32_t width;
	uint32_t height;
	bool     video_range;
	uint64_t exposure_ns;
	float    analog_gain;
	float    digital_gain;
	float    lux_index;
	float    cct;
	float    wb[3];
	float    zoom;
	float    af_sharpness;
	uint32_t af_pos;
	bool     af_settled;
	bool     ae_settled;
	float    gyro_mag_rad_s;
	bool     flash_on;
};

struct cam_zsl_slot {
	bool                valid;
	struct cam_zsl_meta meta;
	uint8_t            *y;
	size_t              y_cap;
	uint8_t            *uv;
	size_t              uv_cap;
};

struct cam_zsl_ring {
	struct cam_zsl_slot slots[CAM_ZSL_RING_CAP];
	uint32_t            head;              /* next slot index to write */
	uint32_t            count;             /* number of valid slots (0..8) */
	uint64_t            total_pushed;
	uint64_t            last_burst_seq;    /* deduplication watermark for burst capture */
	uint32_t            picks_zsl;
	uint32_t            bursts_exported;
	size_t              max_ring_bytes;    /* 0 => CAM_ZSL_DEFAULT_RING_BUDGET (96 MiB) */
	uint32_t            budget_evictions;  /* oldest slots evicted to keep total RSS <= budget */
};

void cam_zsl_ring_init(struct cam_zsl_ring *ring);
void cam_zsl_ring_reset(struct cam_zsl_ring *ring);
void cam_zsl_ring_destroy(struct cam_zsl_ring *ring);
/* Configure total ring Jetsam RSS cap (0 restores default 96 MiB) and immediately trim excess oldest slots. */
void cam_zsl_ring_set_budget(struct cam_zsl_ring *ring, size_t max_bytes);
/* Invalidate cross-sensor stale slots on multi-cam switch; optionally free buffers to reclaim Jetsam RSS. */
uint32_t cam_zsl_ring_trim_for_sensor(struct cam_zsl_ring *ring, uint32_t active_sensor,
    bool release_buffers);
size_t cam_zsl_ring_resident_bytes(const struct cam_zsl_ring *ring);

bool cam_zsl_ring_push(struct cam_zsl_ring *ring, const struct cam_zsl_meta *meta,
    const uint8_t *y, size_t y_stride, const uint8_t *uv, size_t uv_stride);

/* Deterministic per-frame quality score (higher = sharper, steadier, fresher). */
float cam_zsl_score_slot(const struct cam_zsl_meta *m, uint64_t shutter_ts_ns, float max_sharpness);

/* Select the single best ZSL slot index [0..CAM_ZSL_RING_CAP-1], or -1 if empty. */
int cam_zsl_ring_pick_best(struct cam_zsl_ring *ring, uint64_t shutter_ts_ns,
    uint64_t max_age_ns, float *score_out);

/*
 * Extract up to max_out (1..CAM_ZSL_RING_CAP) unique burst frame slot indices.
 *   - Skips frames with sequence <= last_burst_seq when deduplicate == true.
 *   - When sort_by_score == false, orders chronologically (oldest -> newest);
 *     when sort_by_score == true, orders best quality first.
 * Returns number of slot indices written into out_indices.
 */
uint32_t cam_zsl_ring_extract_burst(struct cam_zsl_ring *ring, uint64_t shutter_ts_ns,
    uint32_t max_out, bool sort_by_score, bool deduplicate,
    int out_indices[CAM_ZSL_RING_CAP], float out_scores[CAM_ZSL_RING_CAP]);

/* ============================================================================
 * 3. Seamless Multi-Lens Zoom Controller (0.5x UW <-> 1x Main <-> 2x ISZ <-> 10x)
 * ============================================================================ */

#define CAM_ZOOM_MIN                    0.50f
#define CAM_ZOOM_MAX                    10.00f
#define CAM_ZOOM_UW_BASE                0.50f
#define CAM_ZOOM_WIDE_BASE              1.00f
#define CAM_ZOOM_UW_TO_WIDE_THR         1.00f
#define CAM_ZOOM_WIDE_TO_UW_THR         0.94f   /* 6% asymmetric hysteresis deadband */
#define CAM_ZOOM_WIDE_TO_UW_DARK_THR    0.65f   /* preserve f/1.88 Main in very dark scenes */
#define CAM_ZOOM_ISZ_ON_THR             1.98f
#define CAM_ZOOM_ISZ_OFF_THR            1.90f
#define CAM_ZOOM_MIN_DWELL_MS           180u
#define CAM_ZOOM_TRANSITION_FRAMES      8u
#define CAM_ZOOM_ISZ_TRANSITION_FRAMES  4u

/* Calibrated NX789J optical sensitivity ratios (relative to OV50E40 1x binned f/1.88 2.0um = 1.00):
 *   - sensor 3 (OV50D40 UW f/2.20 1.224um):    0.520
 *   - sensor 1 (OV50E40 Wide 1x f/1.88 2.0um): 1.000
 *   - sensor 1 (OV50E40 ISZ 2x Mode 0 QBC):    0.893 (1.12x EV step vs binned Mode 1)
 *   - sensor 2 (OV16A1Q Front UDC via OLED):   0.280
 *   - sensor 0 (OV02F10 Macro f/2.40 1.75um):  0.470 */
#define CAM_ZOOM_UW_TO_WIDE_EV_RATIO    0.52f
#define CAM_ZOOM_WIDE_TO_UW_EV_RATIO    (1.0f / CAM_ZOOM_UW_TO_WIDE_EV_RATIO)
#define CAM_ZOOM_WIDE_TO_ISZ_EV_RATIO   1.12f
#define CAM_ZOOM_ISZ_TO_WIDE_EV_RATIO   (1.0f / CAM_ZOOM_WIDE_TO_ISZ_EV_RATIO)

struct cam_zoom_decision {
	uint32_t active_sensor;          /* 3 = Rear Ultra-Wide (OV50D40), 1 = Rear Wide (OV50E40) */
	bool     sensor_switched;        /* true on the exact tick a physical lens handoff occurred */
	bool     isz_active;             /* true when 2x ISZ optical-crop band (1.98x..2.55x) is active */
	float    requested_zoom;         /* clamped user zoom [0.50..10.00] */
	float    sensor_sub_zoom;        /* crop zoom applied inside active_sensor (>= 1.00) */
	bool     in_transition;          /* true while AE/AWB cross-lens smoothing ramp is active */
	float    transition_alpha;       /* 0.0 -> 1.0 smoothstep progress across handoff */
	float    smooth_ev_scale;        /* exposure multiplier to match perceived brightness on handoff */
	float    smooth_wb[3];           /* smoothly blended AWB gains across handoff */
	float    smooth_drc;             /* smoothly blended ADRC gain across handoff */
};

struct cam_sensor_otp_cal {
	bool     valid;
	uint16_t awb_rg;      /* Unit module R/G from factory EEPROM (0 = absent) */
	uint16_t awb_bg;      /* Unit module B/G from factory EEPROM (0 = absent) */
	uint16_t awb_gold_rg; /* Golden reference R/G from factory EEPROM (0 = absent) */
	uint16_t awb_gold_bg; /* Golden reference B/G from factory EEPROM (0 = absent) */
};

struct cam_zoom_ctrl {
	uint32_t active_sensor;          /* 1 (Wide) or 3 (UW) */
	bool     isz_active;
	uint64_t last_switch_ms;
	bool     has_switched;
	/* Smooth cross-sensor AE/AWB/DRC handoff ramp */
	uint32_t trans_step;
	uint32_t trans_total;
	float    start_ev_scale;
	float    start_wb[3];
	float    start_drc;
	/* Telemetry */
	uint32_t switch_count;
	uint32_t hysteresis_blocked;
	/* Optional per-sensor factory EEPROM OTP calibration for spectral handoff */
	struct cam_sensor_otp_cal sensor_otp[4];
};

void cam_zoom_ctrl_init(struct cam_zoom_ctrl *zc, uint32_t initial_sensor);
void cam_zoom_ctrl_set_sensor_otp(struct cam_zoom_ctrl *zc, uint32_t sensor,
    const struct cam_sensor_otp_cal *otp);
void cam_zoom_ctrl_step(struct cam_zoom_ctrl *zc, float requested_zoom, uint64_t now_ms,
    float cur_lux, const float cur_wb[3], float cur_drc, struct cam_zoom_decision *out);

/*
 * Spectrally-aligned seamless zoom handoff step: identical hysteresis, dwell guard, dark-scene
 * guard, and 2x ISZ band state machine as cam_zoom_ctrl_step(), but converts start_wb across
 * physical lenses (OV50D40 <-> OV50E40) using the Stock Chromatix refPtV1 spectral curve at
 * cur_cct so switching 0.5x <-> 1.0x produces zero cyan/green color flash.
 */
void cam_zoom_ctrl_step_spectral(struct cam_zoom_ctrl *zc, float requested_zoom, uint64_t now_ms,
    float cur_lux, float cur_cct, const float cur_wb[3], float cur_drc,
    struct cam_zoom_decision *out);

/*
 * 4-Sensor Stock Chromatix refPtV1 spectral calibration & cross-sensor handoff helpers
 * (verified verbatim from com.zte.tuned.zte_{ov02f10,ov50e40,ov16a1q,ov50d40}_aston.bin):
 *   - sensor 0: OV02F10 Rear Macro  (D50 rg=0.613004, bg=0.743699)
 *   - sensor 1: OV50E40 Rear Wide   (D50 rg=0.344022, bg=0.586789)
 *   - sensor 2: OV16A1Q Front UDC   (D50 rg=0.660929, bg=0.375669)
 *   - sensor 3: OV50D40 Rear UW     (D50 rg=0.524047, bg=0.708586)
 */
bool  cam_sensor_golden_ref_at_cct(uint32_t sensor, float cct, float *out_rg, float *out_bg);
float cam_sensor_estimate_cct_from_wb(uint32_t sensor, const float wb[3]);
bool  cam_convert_wb_cross_sensor(uint32_t src_sensor, uint32_t dst_sensor, float cct_hint,
    const float src_wb[3], float dst_wb[3]);
float cam_sensor_ev_ratio(uint32_t src_sensor, uint32_t dst_sensor);
/* Full 4-sensor + OV50E40 2x ISZ mode optical sensitivity EV multiplier (dst_EV / src_EV). */
float cam_sensor_ev_ratio_ex(uint32_t src_sensor, bool src_isz, uint32_t dst_sensor, bool dst_isz);

/*
 * Compute residual digital crop zoom for OV50E40 2x ISZ:
 *   - When hw_isz_active == true (sensor delivers native 2.0x hardware optical crop), divides
 *     requested_zoom by 2.0f (clamped >= 1.0f) to prevent 2x*2x=4x double-cropping.
 *   - When hw_isz_active == false (binned 12.5MP mode), returns max(1.0f, requested_zoom).
 */
float cam_isz_effective_sub_zoom(float requested_zoom, bool hw_isz_active);

/*
 * Cross-sensor warm-start handoff payload for seamless discrete stream transitions (0.5x <-> 1x):
 * transfers spectrally-converted AWB gains, optically EV-scaled exposure product (exp_ns, gain_x),
 * and scene lux/CCT/DRC while clearing incompatible source CCM.
 */
struct cam_warm_handoff_in {
	uint32_t src_sensor;
	uint32_t dst_sensor;
	uint64_t src_exp_ns;
	float    src_gain_x;
	float    src_wb[3];
	float    src_lux;
	float    src_cct;
	float    src_drc;
};

struct cam_warm_handoff_out {
	uint64_t dst_exp_ns;
	float    dst_gain_x;
	float    dst_wb[3];
	float    dst_lux;
	float    dst_cct;
	float    dst_drc;
	float    ev_ratio;
	bool     cross_sensor;
};

bool cam_warm_handoff_transfer(const struct cam_warm_handoff_in *in, struct cam_warm_handoff_out *out);

/*
 * Wave 13/15: Per-module EEPROM OTP AWB calibration, Stock sensormodule exposure delay lookup,
 * smooth row-sum-preserving CCM interpolation, extended ISZ/OTP/CCM-aware warm handoff, and
 * stateful 4-sensor + 2x ISZ rapid-switch synchronization coordinator.
 */

/* Estimate illuminant CCT after normalizing per-unit WB onto Stock golden reference via EEPROM OTP. */
float cam_sensor_estimate_cct_from_wb_otp(uint32_t sensor, const float wb[3],
    const struct cam_sensor_otp_cal *otp);

/* Stock sensormodule exposure group-launch latency (OV50E40/OV50D40/OV16A1Q=2, OV02F10=1). */
uint32_t cam_sensor_exposure_delay_frames(uint32_t sensor);

/* Cross-sensor WB conversion combining Stock Chromatix refPtV1 spectral curves with optional
 * per-unit EEPROM OTP unit-to-golden ratios (safely clamped [0.65..1.55] against corrupt OTP). */
bool cam_convert_wb_cross_sensor_otp(uint32_t src_sensor, uint32_t dst_sensor, float cct_k,
    const float src_wb[3], const struct cam_sensor_otp_cal *src_otp,
    const struct cam_sensor_otp_cal *dst_otp, float dst_wb[3]);

/* Finite, row-sum-preserving 3x3 CCM smooth blend for multi-cam / zoom transitions. */
bool cam_blend_ccm_smooth(const float src_ccm[9], const float dst_ccm[9],
    float alpha, float out_ccm[9]);

/*
 * Wave 16: Verbatim 4-Sensor Stock Chromatix V5.0.7.3 cc14_ipe_v2 broadband CCM lookup
 * (A 2856K / D50 5000K / D65 6500K extracted verbatim from com.zte.tuned.zte_*_aston.bin),
 * linear sRGB pipeline evaluator, and exact CIEDE2000 (Sharma 2005) color difference metric.
 */
bool  cam_sensor_stock_ccm_at_cct(uint32_t sensor, float cct, float out_ccm[9]);
bool  cam_sensor_eval_linear_srgb(const float raw_rgb[3], const float wb[3],
    const float ccm[9], float out_srgb[3]);
float cam_color_delta_e00_srgb(const float rgb_a[3], const float rgb_b[3]);

/*
 * Wave 17: 4-Sensor Display P3 / sRGB / BT.2020 / DNG Color Space Matrix Consistency &
 * highlight-chromaticity-preserving evaluation (Stock Chromatix grounded, zero custom tone curves).
 */
enum cam_color_space {
	CAM_CS_SRGB       = 0, /* sRGB / ITU-R BT.709 D65 */
	CAM_CS_DISPLAY_P3 = 1, /* Apple Display P3 (P3_D65) wide-color HEIF/preview */
	CAM_CS_BT2020_HLG = 2, /* ITU-R BT.2020 HLG 10-bit HDR */
	CAM_CS_BT2020_PQ  = 3, /* ITU-R BT.2020 PQ HDR10 */
};

bool cam_sensor_stock_ccm_for_space(uint32_t sensor, float cct, int color_space, float out_ccm[9]);
bool cam_color_convert_linear_gamut(const float in_rgb[3], int src_space, int dst_space,
    float out_rgb[3]);
bool cam_sensor_eval_linear_gamut_safe(const float raw_rgb[3], const float wb[3],
    const float ccm_space[9], float out_rgb[3]);
bool cam_color_eval_dng_cm_to_srgb(const double dng_cm[9], const float raw_rgb[3],
    const float wb[3], float out_srgb[3]);

/*
 * Wave 17: Unified Burst Capture Memory Peak Guard (NX789J Jetsam < 368 MiB ceiling,
 * default 96 MiB userland slice leaving > 270 MiB headroom for Stock cam3ad MFNR/UDC .so).
 */
#define CAM_BURST_JETSAM_CEILING_BYTES          (368ULL * 1024ULL * 1024ULL)
#define CAM_BURST_DEFAULT_USERLAND_BUDGET_BYTES ( 96ULL * 1024ULL * 1024ULL)

struct cam_burst_mem_guard {
	uint64_t budget_bytes;
	uint64_t live_bytes;
	uint64_t peak_bytes;
	uint32_t acquire_ok;
	uint32_t budget_rejects;
};

void     cam_burst_mem_guard_init(struct cam_burst_mem_guard *g, uint64_t budget_bytes);
bool     cam_burst_mem_guard_try_acquire(struct cam_burst_mem_guard *g, uint64_t bytes);
void     cam_burst_mem_guard_release(struct cam_burst_mem_guard *g, uint64_t bytes);
uint64_t cam_burst_mem_guard_total_resident(const struct cam_zsl_ring *zsl, size_t tnr_bytes,
    uint64_t portrait_live_bytes, const struct cam_burst_mem_guard *g);

/*
 * Wave 16: Per-sensor exposure-delay register pipeline tracker enforcing Stock sensormodule
 * group-launch latency (OV50E40/2x-ISZ/OV50D40/OV16A1Q = N+2, OV02F10 Macro = N+1) with atomic
 * flush on sensor switch and strict monotonic epoch rejection of stale echoes.
 */
#define CAM_EXP_PIPE_MAX_DELAY 4u

struct cam_exp_cmd_slot {
	bool     valid;
	uint64_t apply_frame;
	uint64_t exp_ns;
	float    gain_x;
};

struct cam_exp_delay_pipe {
	uint32_t                sensor;
	uint32_t                delay_frames; /* 2 for OV50E40/OV50D40/OV16A1Q, 1 for OV02F10 */
	uint64_t                epoch;
	uint64_t                frame_idx;
	uint64_t                active_exp_ns;
	float                   active_gain_x;
	struct cam_exp_cmd_slot slots[CAM_EXP_PIPE_MAX_DELAY];
	uint32_t                pending_count;
	uint32_t                flushed_on_switch;
	uint32_t                applied_count;
	uint32_t                stale_echo_rejected;
};

void cam_exp_pipe_reset(struct cam_exp_delay_pipe *p, uint32_t sensor, uint64_t epoch,
    uint64_t init_exp_ns, float init_gain_x);
bool cam_exp_pipe_enqueue(struct cam_exp_delay_pipe *p, uint64_t epoch,
    uint64_t exp_ns, float gain_x);
bool cam_exp_pipe_on_frame(struct cam_exp_delay_pipe *p, uint64_t epoch, uint32_t sensor,
    uint64_t *expected_exp_ns_out, float *expected_gain_x_out, bool *in_flight_out);

struct cam_warm_handoff_ex_in {
	struct cam_warm_handoff_in base;
	bool                       src_isz; /* true if source stream is OV50E40 2x ISZ */
	bool                       dst_isz; /* true if target stream is OV50E40 2x ISZ */
	struct cam_sensor_otp_cal  src_otp;
	struct cam_sensor_otp_cal  dst_otp;
};

struct cam_warm_handoff_ex_out {
	struct cam_warm_handoff_out base;
	bool                        otp_applied;          /* true if valid OTP ratio was applied */
	bool                        dst_ccm_invalidated;  /* true on cross-sensor switch -> reload dst CCM */
	uint32_t                    dst_exp_delay_frames; /* Stock sensormodule N+2 / N+1 latency */
	float                       otp_rg_scale;         /* Effective OTP R-gain multiplier */
	float                       otp_bg_scale;         /* Effective OTP B-gain multiplier */
};

bool cam_warm_handoff_transfer_ex(const struct cam_warm_handoff_ex_in *in,
    struct cam_warm_handoff_ex_out *out);

/*
 * Wave 15: Stateful 4-Sensor + 2x ISZ Rapid-Switch OTP/CCM/AWB Coordinator.
 * Tracks monotonic switch_epoch to reject out-of-order / stale 3A metadata from the previous
 * sensor during rapid switching (0.5x OV50D40 <-> 1x OV50E40 <-> 2x ISZ <-> Front UDC OV16A1Q),
 * carries OTP-normalized + stale-CCT-guarded AWB/EV, invalidates incompatible cross-sensor CCM/LSC,
 * and smoothly interpolates same-sensor 1x <-> 2x ISZ CCM transitions.
 */
/* Wave 17: First-3-frame post-switch smooth AE/AWB convergence & pre-delay anti-flash tracker. */
struct cam_switch_converge {
	uint32_t settle_frames_done;
	uint32_t settle_target_frames;   /* default 3 */
	uint32_t pre_delay_skips;        /* AE steps gated while exp_pipe has pending N+2/N+1 cmd */
	float    last_ev_step_stops;
	float    max_abs_ev_step_stops;
	float    max_wb_step_pct;
	bool     converged;
};

struct cam_multicam_sync {
	uint32_t                   active_sensor;        /* 0..3 */
	bool                       active_isz;           /* OV50E40 2x ISZ optical crop */
	uint64_t                   switch_epoch;         /* monotonic counter bumped on every switch */
	bool                       has_live;
	uint64_t                   live_exp_ns;
	float                      live_gain_x;
	float                      live_wb[3];
	float                      live_lux;
	float                      live_cct;
	float                      live_drc;
	float                      live_ccm[9];
	bool                       has_live_ccm;
	struct cam_sensor_otp_cal  sensor_otp[4];
	float                      sensor_ccm[4][9];
	bool                       sensor_ccm_valid[4];
	/* Smooth same-sensor (1x <-> 2x ISZ) CCM transition ramp */
	uint32_t                   ccm_ramp_step;
	uint32_t                   ccm_ramp_total;
	float                      ccm_ramp_src[9];
	float                      ccm_ramp_dst[9];
	/* Wave 16: Per-sensor N+2 / N+1 exposure-delay pipeline synced with switch_epoch */
	struct cam_exp_delay_pipe  exp_pipe;
	/* Wave 17: First-3-frame smooth anti-flash AE/AWB convergence tracker */
	struct cam_switch_converge converge;
	/* Diagnostics */
	uint32_t                   switch_count;
	uint32_t                   stale_meta_rejected;
};

struct cam_multicam_switch_out {
	uint64_t                       switch_epoch;
	uint32_t                       src_sensor;
	bool                           src_isz;
	uint32_t                       dst_sensor;
	bool                           dst_isz;
	struct cam_warm_handoff_ex_out handoff;
	float                          dst_ccm[9];
	bool                           dst_ccm_from_sensor;
	bool                           lsc_invalidated;
	bool                           awb_reanchor_required;
};

void cam_multicam_sync_init(struct cam_multicam_sync *ms, uint32_t initial_sensor,
    bool initial_isz);
void cam_multicam_sync_set_otp(struct cam_multicam_sync *ms, uint32_t sensor,
    const struct cam_sensor_otp_cal *otp);
bool cam_multicam_sync_set_sensor_ccm(struct cam_multicam_sync *ms, uint32_t sensor,
    const float ccm[9]);
bool cam_multicam_sync_meta_matches(const struct cam_multicam_sync *ms, uint64_t epoch,
    uint32_t sensor);
bool cam_multicam_sync_update_live(struct cam_multicam_sync *ms, uint64_t epoch,
    uint32_t sensor, uint64_t exp_ns, float gain_x, const float wb[3], float lux,
    float cct, float drc, const float ccm_opt[9]);
bool cam_multicam_sync_switch(struct cam_multicam_sync *ms, uint32_t dst_sensor,
    bool dst_isz, struct cam_multicam_switch_out *out);
bool cam_multicam_sync_step_ccm(struct cam_multicam_sync *ms, float out_ccm[9]);
bool cam_multicam_converge_step(struct cam_multicam_sync *ms, uint64_t epoch, uint32_t sensor,
    float measured_ev_err_stops, const float measured_wb[3], float measured_bright_frac,
    float *out_ev_delta_stops, float out_wb[3], bool *out_ae_gated);

/* ============================================================================
 * 4. DNG 1.4 / ProRAW Standard Encapsulation
 * ============================================================================ */

struct cam_dng_params {
	const struct redwood_camera_frame *frame;
	const uint8_t                     *raw10;
	size_t                             raw10_bytes;
	float                              wb[3];              /* AWB gains [R, G=1, B] */
	float                              ccm[3][3];          /* camera RGB -> linear sRGB */
	bool                               has_ccm;
	float                              baseline_ev;        /* ExposureBias EV (0.0 default) */
	int32_t                            exif_orientation;   /* TIFF 1..8 (6 = portrait) */
	char                               datetime[20];       /* "YYYY:MM:DD HH:MM:SS" (optional) */
};

struct cam_dng_verify_info {
	uint32_t width;
	uint32_t height;
	uint32_t bits_per_sample;
	uint32_t photometric;
	uint32_t white_level;
	uint32_t black_level[4];
	uint8_t  dng_version[4];
	uint8_t  cfa_pattern[4];
	uint32_t ifd0_tag_count;
	uint32_t exif_tag_count;
	uint32_t strip_offset;
	uint32_t strip_bytes;
	double   as_shot_neutral[3];
	double   exposure_sec;
	double   fnumber;
	double   focal_mm;
	uint32_t iso;
	uint32_t focal_35mm;
	bool     has_color_matrix1;
	bool     has_color_matrix2;
	bool     has_noise_profile;
	uint32_t default_crop_origin[2];
	uint32_t default_crop_size[2];
	double   noise_profile[6];
	char     unique_model[48];
	double   color_matrix1[9];     /* Wave 17: decoded TIFF tag 50721 (StdA 2856K XYZ_D50->Cam) */
	double   color_matrix2[9];     /* Wave 17: decoded TIFF tag 50722 (D65 6500K XYZ_D50->Cam) */
};

/* Extended DNG metadata for 2x ISZ optical crop & explicit even-aligned DefaultCrop. */
struct cam_dng_ext_meta {
	bool     isz_2x;       /* true: OV50E40 2x ISZ (48mm eq, QBC NoiseProfile) */
	bool     has_crop;     /* true: emit custom even-aligned DefaultCropOrigin/Size */
	uint32_t crop_x;
	uint32_t crop_y;
	uint32_t crop_w;
	uint32_t crop_h;
};

/*
 * Unpack MIPI RAW10 -> 16-bit linear CFA and serialize a complete DNG 1.4 buffer.
 * Caller owns *out_buf (free() when done). Returns true on success.
 */
bool cam_dng_encode_raw10(const struct cam_dng_params *p, uint8_t **out_buf, size_t *out_size);
bool cam_dng_encode_raw10_ex(const struct cam_dng_params *p, const struct cam_dng_ext_meta *ext,
    uint8_t **out_buf, size_t *out_size);
bool cam_dng_write_file(const struct cam_dng_params *p, const char *path, size_t *bytes_written_out);

/* Strict TIFF 6.0 + DNG 1.4 binary structural & ascending-tag-order validator (host-tested). */
bool cam_dng_validate_buffer(const uint8_t *buf, size_t len, struct cam_dng_verify_info *info_out);

/* ============================================================================
 * 5. Gyro-Guided Panorama Strip Capture & Feather-Blended NV12 Stitcher
 * ============================================================================ */

enum cam_pano_state {
	CAM_PANO_IDLE      = 0,
	CAM_PANO_ARMED     = 1,
	CAM_PANO_CAPTURING = 2,
	CAM_PANO_FINISHING = 3,
	CAM_PANO_DONE      = 4,
	CAM_PANO_ABORTED   = 5,
};

#define CAM_PANO_GUIDE_OK               0u
#define CAM_PANO_GUIDE_TOO_FAST         (1u << 0) /* |pan rate| > 38 deg/s */
#define CAM_PANO_GUIDE_TILT_UP          (1u << 1) /* pitch drifted above +4 deg */
#define CAM_PANO_GUIDE_TILT_DOWN        (1u << 2) /* pitch drifted below -4 deg */
#define CAM_PANO_GUIDE_REVERSE          (1u << 3) /* user panned backwards against locked direction */
#define CAM_PANO_GUIDE_MAX_REACHED      (1u << 4) /* hit 240 deg or canvas width ceiling */

#define CAM_PANO_MAX_CANVAS_W           8192u
#define CAM_PANO_FEATHER_PX             16u
#define CAM_PANO_MIN_STRIP_PX           8u
#define CAM_PANO_MAX_STRIP_PX           96u

struct cam_pano_step_out {
	enum cam_pano_state state;
	uint32_t            guide_flags;
	int                 direction;        /* 0 undecided, +1 L->R, -1 R->L */
	bool                strip_appended;
	uint32_t            strip_width_px;
	uint32_t            canvas_used_w;
	float               total_pan_deg;
	float               pitch_drift_deg;
	float               pan_rate_deg_s;
};

struct cam_pano_ctx {
	enum cam_pano_state state;
	uint32_t            frame_w;
	uint32_t            frame_h;
	uint32_t            max_canvas_w;
	uint32_t            canvas_h;         /* even <= frame_h (cropped slightly for vertical pitch margin) */
	uint32_t            v_margin_px;      /* vertical headroom for pitch compensation */
	float               focal_px;         /* horizontal focal length in pixels */
	float               max_pan_deg;
	int                 direction;        /* 0 undecided, +1 L->R, -1 R->L */
	float               accum_pan_rad;    /* signed cumulative pan angle */
	float               pending_dx_px;    /* fractional sub-strip displacement accumulator */
	float               pitch_rad;        /* integrated vertical pitch drift */
	float               max_abs_pitch_deg;
	float               peak_rate_deg_s;
	uint64_t            last_ts_ns;
	bool                has_ts;
	uint32_t            used_w;           /* pixels populated in canvas (0..max_canvas_w) */
	uint32_t            strips_stitched;
	uint32_t            reverse_dropped;
	uint32_t            fast_warnings;
	/* Allocated NV12 panorama canvas (row stride == max_canvas_w for both Y and UV) */
	uint8_t            *canvas_y;
	uint8_t            *canvas_uv;
};

void cam_pano_init(struct cam_pano_ctx *ctx);
void cam_pano_destroy(struct cam_pano_ctx *ctx);

bool cam_pano_start(struct cam_pano_ctx *ctx, uint32_t frame_w, uint32_t frame_h,
    float hfov_deg, uint32_t max_canvas_w, float max_pan_deg);

bool cam_pano_feed_frame(struct cam_pano_ctx *ctx, uint64_t ts_ns,
    const struct cam_gyro_sample *gyro,
    const uint8_t *y, size_t y_stride, const uint8_t *uv, size_t uv_stride,
    struct cam_pano_step_out *out);

bool cam_pano_finish(struct cam_pano_ctx *ctx);
void cam_pano_abort(struct cam_pano_ctx *ctx);
size_t cam_pano_resident_bytes(const struct cam_pano_ctx *ctx);

/*
 * Export tightly cropped NV12 panorama (ordered left-to-right regardless of pan direction).
 * Caller owns *out_y and *out_uv (free() when done).
 */
bool cam_pano_export_nv12(const struct cam_pano_ctx *ctx,
    uint8_t **out_y, uint8_t **out_uv, uint32_t *out_w, uint32_t *out_h);
/*
 * Zero-duplicate-allocation panorama export: compacts in-place, transfers canvas_y/canvas_uv
 * ownership directly to caller, and resets ctx to CAM_PANO_IDLE (halves Jetsam peak RSS).
 */
bool cam_pano_export_nv12_and_release(struct cam_pano_ctx *ctx,
    uint8_t **out_y, uint8_t **out_uv, uint32_t *out_w, uint32_t *out_h);

/* ============================================================================
 * 5. Calibrated PM8550 Dual-LED Flash Exposure & White-Balance Solver
 * ============================================================================ */

/*
 * Photometric Pre-Flash -> Main-Flash exposure solver calibrated to NX789J sensors:
 *   - Spectra Titan 980 OV50E40 (sensor==1) targets 0.078*white (matching OFE LTM headroom);
 *     non-Spectra sensors target 0.135*white.
 *   - Main-Flash ev_scale is strictly capped <= 1.00 (firing a 600 mA flash never raises
 *     sensor exposure/gain above ambient).
 *   - Reports true Main-Flash light contribution ratio led_sens = (delta * ma_ratio) / pred_main.
 */
void cam_flash_solve_main_exposure(double amb_key, double pre_key, float pre_ma, float main_ma,
    const struct redwood_camera_frame *f, uint32_t cur_lines, uint32_t cur_gain,
    uint32_t *out_lines, uint32_t *out_gain, uint32_t *out_vts, float *out_led_sens);

/*
 * Blend ambient WB toward the sensor's physical 5000K PM8550 dual-LED flash neutral point
 * (derived from factory EEPROM OTP 1023/awb_rg & 1023/awb_bg when valid, or calibrated
 * per-sensor anchors: OV50E40 2.38/1.95, OV50D40 2.15/1.85), preventing green/yellow cast.
 */
void cam_flash_blend_wb(uint32_t sensor, const float amb_wb[3], float led_sens,
    bool eep_valid, uint32_t eep_awb_rg, uint32_t eep_awb_bg, float out_wb[3]);

/* ============================================================================
 * 6. Native 10-bit P010 ('x420'/'xf20') Zero-Allocation NEON EIS Crop/Warp,
 *    Rolling-Shutter Compensation & 4K60 HDR10/HLG Frame-Pacing Coordinator
 * ============================================================================ */

enum cam_p010_warp_kind {
	CAM_P010_WARP_INVALID  = 0,
	CAM_P010_WARP_IDENTITY = 1, /* 1:1 even-aligned integer crop/copy, zero RS skew */
	CAM_P010_WARP_BOX2X    = 2, /* exact 2:1 10-bit NEON box-filter downscale */
	CAM_P010_WARP_SHIFT1X  = 3, /* 1:1 sub-pixel EIS translation and/or per-row RS skew */
	CAM_P010_WARP_BILINEAR = 4, /* arbitrary zoom + sub-pixel EIS shift + per-row RS skew */
};

struct cam_p010_eis_warp {
	enum cam_p010_warp_kind kind;
	uint32_t                src_w;
	uint32_t                src_h;
	uint32_t                dst_w;
	uint32_t                dst_h;
	float                   zoom;          /* clamped zoom factor >= 1.0f */
	float                   x0_px;         /* unskewed origin X at dst_x=0 (src pixels) */
	float                   y0_px;         /* unskewed origin Y at dst_y=0 (src pixels) */
	float                   step_x_px;     /* source X increment per dst pixel */
	float                   step_y_px;     /* source Y increment per dst row */
	float                   eis_dx_px;     /* bounds-clamped EIS translation X (src pixels) */
	float                   eis_dy_px;     /* bounds-clamped EIS translation Y (src pixels) */
	float                   rs_skew_x_px;  /* bounds-clamped RS horizontal skew top->bottom */
	float                   rs_skew_y_px;  /* bounds-clamped RS vertical skew top->bottom */
	uint32_t                int_x0;        /* even-aligned X origin for IDENTITY fast path */
	uint32_t                int_y0;        /* even-aligned Y origin for IDENTITY fast path */
	bool                    clamped;       /* true if shift or RS skew hit margin bounds */
};

/*
 * Compute bounds-safe P010 ('x420'/'xf20') EIS warp geometry for arbitrary zoom,
 * sub-pixel translation, and per-row rolling-shutter skew. All dimensions must be even (>= 4).
 */
bool cam_p010_eis_compute_warp(uint32_t src_w, uint32_t src_h, uint32_t dst_w, uint32_t dst_h,
    float zoom, float eis_dx_px, float eis_dy_px, float rs_skew_x_px, float rs_skew_y_px,
    struct cam_p010_eis_warp *out);

/*
 * Zero-allocation native 16-bit P010 NEON EIS crop/translation/rolling-shutter warp
 * for destination rows [row_start, row_end) (even-aligned). Preserves 10-bit [15:6]
 * precision with low 6 bits strictly cleared to 0 and zero Cb/Cr cross-bleed.
 * Safe for concurrent slice execution via dispatch_apply_f.
 */
bool cam_p010_eis_apply_slice(const struct cam_p010_eis_warp *w,
    const uint16_t *src_y, size_t src_y_stride_bytes,
    const uint16_t *src_uv, size_t src_uv_stride_bytes,
    uint16_t *dst_y, size_t dst_y_stride_bytes,
    uint16_t *dst_uv, size_t dst_uv_stride_bytes,
    uint32_t row_start, uint32_t row_end);

bool cam_p010_eis_apply_frame(const struct cam_p010_eis_warp *w,
    const uint16_t *src_y, size_t src_y_stride_bytes,
    const uint16_t *src_uv, size_t src_uv_stride_bytes,
    uint16_t *dst_y, size_t dst_y_stride_bytes,
    uint16_t *dst_uv, size_t dst_uv_stride_bytes);

/*
 * Zero-allocation NEON P010 downscaler slice (exact 2:1 box-filter fast path for
 * 4K P010 -> 1080p P010 dual-output preview reuse, bilinear fallback otherwise).
 */
bool cam_p010_downscale_slice(
    const uint16_t *src_y, size_t src_y_stride_bytes,
    const uint16_t *src_uv, size_t src_uv_stride_bytes,
    uint32_t src_w, uint32_t src_h,
    uint16_t *dst_y, size_t dst_y_stride_bytes,
    uint16_t *dst_uv, size_t dst_uv_stride_bytes,
    uint32_t dst_w, uint32_t dst_h,
    uint32_t row_start, uint32_t row_end);

/*
 * 4K60 / 10-bit P010 HDR10/HLG frame-pacing, PTS monotonicity & DW9784 OIS_MOVIE coordinator.
 */
struct cam_video_hdr_eis_cfg {
	uint32_t sensor;          /* 1=OV50E40 Wide, 2=OV16A1Q UDC, 3=OV50D40 UW */
	uint32_t width;           /* output video width (e.g. 3840) */
	uint32_t height;          /* output video height (e.g. 2160) */
	uint32_t target_fps;      /* 24, 30, 60, 120, 240 */
	uint32_t pixel_format;    /* FourCC: '420v'/'420f'/'x420'/'xf20' */
	int      color_space;     /* 0=sRGB, 1=P3_D65, 2=HLG_BT2020, 3=PQ_BT2020 */
	int      stab_mode;       /* 0=Off, 1=Standard, 2=Cinematic, 3+=Action/Extended */
	bool     video_recording; /* active movie recording */
	bool     ois_movie_off;   /* REDWOOD_OIS_MOVIE_OFF kill-switch */
	bool     p010_eis_off;    /* REDWOOD_P010_EIS_OFF kill-switch */
	uint32_t line_ns;         /* optional sensor line readout time in ns (0=calibrated default) */
	uint32_t sensor_height;   /* optional sensor active height (0=calibrated default) */
};

struct cam_video_hdr_eis_plan {
	bool     is_p010;
	bool     is_hdr_bt2020;       /* BT.2020 HLG or PQ 10-bit HDR */
	bool     is_display_p3;       /* Wave 17: Apple Display P3 (P3_D65) wide-color output */
	bool     require_p3_ccm;      /* Wave 17: requires sRGB->Display P3 linear gamut matrix */
	bool     want_ois_movie;      /* DW9784 REDWOOD_CAM_OIS_MOVIE (0x8001) on Rear Wide */
	bool     want_p010_eis;       /* native P010 EIS warp active */
	bool     want_action_rs;      /* per-row rolling-shutter skew compensation active */
	bool     require_hevc_main10; /* Iris HEVCH9 Main10 hardware profile required */
	float    min_eis_zoom;        /* 1.0 (off), 1.066389 (std), 1.18 (action) */
	float    readout_sec;         /* sensor readout duration for RS skew (s) */
	uint64_t nominal_period_ns;   /* 1e9 / target_fps */
	uint32_t max_budget_us;       /* per-frame real-time ISP+EIS budget (us) */
	bool     pts_monotonic_ok;    /* true if pts_ns strictly increased */
	uint64_t pts_delta_ns;        /* delta from previous PTS (0 on frame 0) */
	uint32_t est_dropped_frames;  /* estimated dropped frames on this step */
};

struct cam_video_hdr_eis_tracker {
	uint64_t frames;
	uint64_t p010_frames;
	uint64_t eis_active_frames;
	uint64_t first_pts_ns;
	uint64_t last_pts_ns;
	uint64_t pts_backwards;
	uint64_t est_drops;
	uint64_t max_abs_jitter_ns;
	bool     has_pts;
	/* Wave 18: Cross-sensor switch & exact rational-period HDR jitter tracking */
	uint32_t last_sensor;
	uint32_t sensor_switches;
	uint64_t hdr_jitter_max_ns;
};

void cam_video_hdr_eis_tracker_init(struct cam_video_hdr_eis_tracker *tr);
bool cam_video_hdr_eis_plan_step(struct cam_video_hdr_eis_tracker *tr,
    const struct cam_video_hdr_eis_cfg *cfg, uint64_t pts_ns,
    struct cam_video_hdr_eis_plan *out);

/* ============================================================================
 * 7. Wave 18: 4K30/4K60/1080p60 Multi-Cam Video Recording Zoom Coordinator
 *    (0.5x UW OV50D40 <-> 1x Wide OV50E40 <-> 2x ISZ OV50E40)
 *    Guarantees:
 *      - Exact rational-grid PTS pacing (hdr_jitter_max == 0.00 ms) with hard
 *        <= 2.0 ms A/V drift bound & stale old-sensor OOO rejection
 *      - Lens-calibrated EIS FOV/readout reconfiguration & 3-frame smooth ramp-in
 *      - Target-space (sRGB / Display P3 / BT.2020 HLG/PQ) row-sum=1 Stock CCM
 *      - Zero highlight blowout (bright * ev <= 0.92) + N+2 AE/AWB convergence
 * ============================================================================ */

#define CAM_VIDEO_ZOOM_MAX_AV_DRIFT_NS   2000000LL /* Hard 2.0 ms A/V lock */
#define CAM_VIDEO_ZOOM_HI_CEILING        0.92f     /* Zero highlight blowout headroom */
#define CAM_VIDEO_ZOOM_SENSOR_AUTO       0xFFFFFFFFu

struct cam_video_zoom_frame_in {
	uint64_t raw_pts_ns;            /* Hardware SOF / capture timestamp (ns) */
	uint64_t sensor_seq;            /* Per-sensor frame counter (may reset on cut) */
	uint32_t frame_sensor;          /* Producer sensor (0..3) or CAM_VIDEO_ZOOM_SENSOR_AUTO */
	uint32_t width;                 /* Output video width (e.g. 3840 or 1920) */
	uint32_t height;                /* Output video height (e.g. 2160 or 1080) */
	uint32_t pixel_format;          /* FourCC: 'x420'/'xf20'/'420v'/'420f' */
	int      stab_mode;             /* 0=Off, 1=Standard, 2=Cinematic, 3=Action */
	float    requested_zoom;        /* Continuous zoom factor [0.5x .. 10.0x] */
	float    measured_lux;          /* Scene lux index */
	float    measured_cct;          /* Illuminant CCT (K) */
	float    measured_ev_err_stops; /* Signed AE error (+ brighten, - darken) */
	float    measured_bright_frac;  /* Highlight peak fraction [0..2.0] */
	float    measured_wb[3];        /* Current AWB gains [R, 1, B] */
	float    measured_drc;          /* Current DRC gain [1.0..3.0] */
	float    eis_req_dx_px;         /* Pre-ramp EIS translation X (src px) */
	float    eis_req_dy_px;         /* Pre-ramp EIS translation Y (src px) */
	float    eis_req_rs_x_px;       /* Pre-ramp rolling-shutter skew X (src px) */
	float    eis_req_rs_y_px;       /* Pre-ramp rolling-shutter skew Y (src px) */
};

struct cam_video_zoom_frame_out {
	bool                          frame_dropped_stale;
	uint32_t                      active_sensor;
	bool                          isz_active;
	bool                          lens_switched;
	bool                          cross_sensor_switch;
	uint64_t                      switch_epoch;
	float                         sensor_sub_zoom;
	uint64_t                      paced_pts_ns;
	int64_t                       av_drift_ns;
	uint64_t                      hdr_jitter_ns;
	float                         effective_ev_scale;
	float                         ae_ev_delta_stops;
	bool                          ae_gated;
	bool                          highlight_clamped;
	float                         effective_wb[3];
	float                         effective_drc;
	float                         ccm_space[9];
	int                           color_space;
	bool                          lsc_invalidated;
	float                         lens_fov_deg;
	float                         lens_readout_sec;
	float                         eis_ramp_gain;
	float                         eis_dx_px;
	float                         eis_dy_px;
	float                         eis_rs_x_px;
	float                         eis_rs_y_px;
	struct cam_video_hdr_eis_plan hdr_plan;
};

struct cam_video_multicam_zoom {
	struct cam_zoom_ctrl             zoom;
	struct cam_multicam_sync         sync;
	struct cam_video_hdr_eis_tracker hdr_tr;
	uint32_t                         target_fps;
	int                              color_space;
	bool                             valid;
	/* Rational-grid PTS pacer */
	bool                             has_pts;
	uint64_t                         base_pts_ns;
	uint64_t                         grid_frame_idx;
	uint64_t                         last_pts_ns;
	uint64_t                         last_raw_ns;
	uint64_t                         last_sensor_seq;
	int64_t                          max_drift_ns;
	uint64_t                         max_abs_drift_ns;
	uint64_t                         hdr_jitter_max_ns;
	uint64_t                         pts_reanchors;
	uint64_t                         stale_ooo_drops;
	/* Lens-calibrated EIS ramp & target-space CCM continuity */
	uint32_t                         eis_ramp_step;
	float                            lens_fov_deg;
	float                            lens_readout_sec;
	float                            cur_ccm_space[9];
	float                            ccm_ramp_src[9];
	float                            ccm_ramp_dst[9];
	uint32_t                         ccm_ramp_step;
	uint32_t                         ccm_ramp_total;
	/* Diagnostics */
	uint64_t                         frames_emitted;
	uint32_t                         lens_switches;
	uint32_t                         cross_sensor_switches;
	uint32_t                         highlight_clamp_count;
};

void cam_video_multicam_zoom_init(struct cam_video_multicam_zoom *vz,
    uint32_t initial_sensor, uint32_t target_fps, int color_space);
void cam_video_multicam_zoom_set_otp(struct cam_video_multicam_zoom *vz,
    uint32_t sensor, const struct cam_sensor_otp_cal *otp);
bool cam_video_multicam_zoom_step(struct cam_video_multicam_zoom *vz,
    const struct cam_video_zoom_frame_in *in, struct cam_video_zoom_frame_out *out);

#ifdef __cplusplus
}
#endif

#endif /* CAMERA_M3_H */
