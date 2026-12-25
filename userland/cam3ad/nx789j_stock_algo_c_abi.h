// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * nx789j_stock_algo_c_abi.h
 *
 * Byte-exact Pure C11 / C++17 ABI header for the 3 stock RedMagic 10 Pro
 * (NX789J, SM8750) Nubia/ZTE camera algorithm shared libraries:
 *   1. libadaptive_shutter.so  (618,024 B, CN B25 SHA256 0a50b23eb628ed87...)
 *   2. libmfnr_network.so      (12,250,176 B, SHA256 09e609e1351484c6...)
 *   3. libdehaze_nvx.so        (1,770,136 B, SHA256 7b54f6b04e804e6e...)
 *
 * Every struct size, field offset, and AAPCS64 calling convention has been
 * bidirectionally verified against stock ELF disassembly (callees + callers:
 * camera.qcom.so, com.zte.node.motiondetect.so, libainativeprocessclient.so,
 * libcamxudceffectenhance.so). Zero guesswork; zero C++ runtime dependency.
 *
 * Target ABI: LP64 AArch64 (both Android bionic aarch64-linux-android and
 * Apple Darwin arm64e-apple-ios26.0 share identical LP64 struct layout).
 */

#ifndef NX789J_STOCK_ALGO_C_ABI_H
#define NX789J_STOCK_ALGO_C_ABI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#define NX789J_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define NX789J_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

/* ============================================================================
 * PART 0: Common Halide 11 C Runtime ABI (shared by libdehaze_nvx.so &
 *         libmfnr_network.so, verified @ libdehaze_nvx.so:0x1086d4..0x10873c)
 * ============================================================================ */

enum {
    NX_HALIDE_TYPE_INT    = 0,
    NX_HALIDE_TYPE_UINT   = 1,
    NX_HALIDE_TYPE_FLOAT  = 2,
    NX_HALIDE_TYPE_HANDLE = 3
};

typedef struct nx_halide_type_t {
    uint8_t  code;   /* +0x00: NX_HALIDE_TYPE_* */
    uint8_t  bits;   /* +0x01: 8, 16, 32, 64 */
    uint16_t lanes;  /* +0x02: 1 for scalar elements */
} nx_halide_type_t;

NX789J_STATIC_ASSERT(sizeof(nx_halide_type_t) == 0x04, "nx_halide_type_t size");

typedef struct nx_halide_dimension_t {
    int32_t  min;    /* +0x00 */
    int32_t  extent; /* +0x04 */
    int32_t  stride; /* +0x08 (in elements, NOT bytes) */
    uint32_t flags;  /* +0x0c */
} nx_halide_dimension_t;

NX789J_STATIC_ASSERT(sizeof(nx_halide_dimension_t) == 0x10, "nx_halide_dimension_t size");

typedef struct nx_halide_buffer_t {
    uint64_t               device;           /* +0x00: 0 for CPU host buffer */
    const void            *device_interface; /* +0x08: NULL for CPU host buffer */
    uint8_t               *host;             /* +0x10: pixel/element data ptr */
    uint64_t               flags;            /* +0x18: 0 or halide_buffer_flag_host_dirty (1) */
    nx_halide_type_t       type;             /* +0x20 */
    int32_t                dimensions;       /* +0x24: 1..5 */
    nx_halide_dimension_t *dim;              /* +0x28: array of `dimensions` descriptors */
    void                  *padding;          /* +0x30 */
} nx_halide_buffer_t;

NX789J_STATIC_ASSERT(sizeof(nx_halide_buffer_t) == 0x38, "nx_halide_buffer_t size");
NX789J_STATIC_ASSERT(offsetof(nx_halide_buffer_t, host) == 0x10, "halide_buffer_t.host");
NX789J_STATIC_ASSERT(offsetof(nx_halide_buffer_t, type) == 0x20, "halide_buffer_t.type");
NX789J_STATIC_ASSERT(offsetof(nx_halide_buffer_t, dimensions) == 0x24, "halide_buffer_t.dimensions");
NX789J_STATIC_ASSERT(offsetof(nx_halide_buffer_t, dim) == 0x28, "halide_buffer_t.dim");

/* ============================================================================
 * PART 1: libadaptive_shutter.so Pure-C ABI
 *   Version: "5.0-RelWithDebInfo_adaptive_shutter_4bcb98ad_25040715"
 *   DT_NEEDED: liblog.so, libm.so, libdl.so, libc.so (100% Pure CPU)
 *   Callers: com.zte.node.motiondetect.so, camera.qcom.so
 * ============================================================================ */

/* Mangled Itanium C++ dlsym symbol names (verified via nm -D) */
#define NX_AS_SYM_CFG_CTOR_PATH      "_ZN14adaptiveConfigC1EPKc"
#define NX_AS_SYM_CFG_CTOR_PATH_FLAG "_ZN14adaptiveConfigC1EPKcb"
#define NX_AS_SYM_CFG_CTOR_DEF       "_ZN14adaptiveConfigC1Ev"
#define NX_AS_SYM_CFG_DTOR           "_ZN14adaptiveConfigD1Ev"
#define NX_AS_SYM_CFG_GET_INSTANCE   "_ZN14adaptiveConfig11GetInstanceEPKc"
#define NX_AS_SYM_CFG_INITIALIZE     "_ZN14adaptiveConfig10InitializeEPKc"
#define NX_AS_SYM_CFG_LOAD           "_ZN14adaptiveConfig4loadEPKc"
#define NX_AS_SYM_CFG_GET_INFO       "_ZN14adaptiveConfig21getAdaptiveConfigInfoEPP17ConfigParamStructRi"
#define NX_AS_SYM_CFG_DUMP           "_ZN14adaptiveConfig4dumpEv"
#define NX_AS_SYM_CFG_DESTROY        "_ZN14adaptiveConfig7DestroyEv"

#define NX_AS_SYM_SSD_CREATE         "_ZN16SceneStateDetect6CreateEP31SceneStateDetectCreateInputInfo"
#define NX_AS_SYM_SSD_INIT           "_ZN16SceneStateDetect10InitializeEP31SceneStateDetectCreateInputInfo"
#define NX_AS_SYM_SSD_PROCESS        "_ZN16SceneStateDetect7processEiPhlffP27SceneStateDetectFlickerInfoP24SceneStateDetectGyroInfoP24SceneStateDetectMeasured"
#define NX_AS_SYM_SSD_DESTROY        "_ZN16SceneStateDetect7DestroyEv"

#define NX_AS_SYM_SHUTTER_CREATE     "_ZN15AdaptiveShutter6CreateEP17ConfigParamStructi"
#define NX_AS_SYM_SHUTTER_INIT       "_ZN15AdaptiveShutter10InitializeEP17ConfigParamStructi"
#define NX_AS_SYM_SHUTTER_PROCESS    "_ZN15AdaptiveShutter7processEP16InputParamStructiP17OutputParamStruct"
#define NX_AS_SYM_SHUTTER_DESTROY    "_ZN15AdaptiveShutter7DestroyEv"
#define NX_AS_SYM_STAR_ADJUST        "_Z25star_mode_adjust_exposurefP16InputParamStructP17ConfigParamStructP17OutputParamStruct"

#define NX_AS_STATUS_OK              0
#define NX_AS_STATUS_FAILURE         0xFFFF

/* Size of C++ adaptiveConfig object (camera.qcom.so:0x6e2650 `mov w0, #0x18`) */
#define NX_AS_ADAPTIVE_CONFIG_OBJ_SIZE 0x18

typedef struct nx_as_gain_range_to_capture_num_t {
    float   min_gain;    /* +0x00 */
    float   max_gain;    /* +0x04 */
    int32_t capture_num; /* +0x08 */
} nx_as_gain_range_to_capture_num_t;

NX789J_STATIC_ASSERT(sizeof(nx_as_gain_range_to_capture_num_t) == 0x0C, "GainRangeToCaptureNumStruct size");

typedef struct nx_as_gyro_max_exposure_time_t {
    float    gyro_angular_speed;   /* +0x00 (rad/s) */
    uint32_t pad_04;               /* +0x04 */
    int64_t  max_exposure_time_ns; /* +0x08 (ns = XML ms * 1e6) */
} nx_as_gyro_max_exposure_time_t;

NX789J_STATIC_ASSERT(sizeof(nx_as_gyro_max_exposure_time_t) == 0x10, "GyroMaxExposureTimeStruct size");

typedef struct nx_as_exposure_time_range_t {
    float min_short_exposure_gain; /* +0x00 */
    float max_long_exposure_gain;  /* +0x04 */
} nx_as_exposure_time_range_t;

NX789J_STATIC_ASSERT(sizeof(nx_as_exposure_time_range_t) == 0x08, "ExposureTimeRangeStruct size");

typedef struct nx_as_hdr_detect_param_t {
    float   lux_index;       /* +0x00 */
    int32_t dark_value_thr;  /* +0x04 */
    int32_t bright_value_thr;/* +0x08 */
    float   dark_per_thr;    /* +0x0c */
    float   bright_per_thr;  /* +0x10 */
} nx_as_hdr_detect_param_t;

NX789J_STATIC_ASSERT(sizeof(nx_as_hdr_detect_param_t) == 0x14, "HDRdetectParameterStruct size");

typedef struct nx_as_sprd_lv_tlum_t {
    float lv;   /* +0x00 */
    float tlum; /* +0x04 */
} nx_as_sprd_lv_tlum_t;

NX789J_STATIC_ASSERT(sizeof(nx_as_sprd_lv_tlum_t) == 0x08, "SprdLvTLumStruct size");

/* Exact ConfigParamStruct (sizeof == 0x1d0 = 464 B) */
typedef struct nx_as_config_param_t {
    int32_t  camera_id;                             /* +0x000 */
    float    min_sensor_gain;                       /* +0x004 */
    float    max_sensor_gain;                       /* +0x008 */
    float    max_isp_gain;                          /* +0x00c */
    int64_t  sensor_min_shutter_ns;                 /* +0x010 (ns = XML ms * 1e6) */
    int64_t  max_preview_exposure_time_ns;          /* +0x018 (ns) */
    int64_t  max_star_mode_exposure_time_ns;        /* +0x020 (ns) */
    int64_t  force_faster_shutter_time_ns;          /* +0x028 (ns) */
    float    threshold_focus_distance;              /* +0x030 (cm) */
    float    threshold_bright_dark;                 /* +0x034 (lux_index) */
    float    threshold_control_preview;             /* +0x038 (lux_index) */
    float    threshold_very_dark;                   /* +0x03c (lux_index) */
    float    luma_target_very_dark;                 /* +0x040 */
    uint8_t  hdr_detect_enable;                     /* +0x044 */
    uint8_t  pad_045[3];                            /* +0x045 */
    float    threshold_motion_blur_less_10ms;       /* +0x048 */
    float    threshold_motion_blur_11ms_to_30ms;    /* +0x04c */
    float    threshold_motion_blur_31ms_to_50ms;    /* +0x050 */
    float    threshold_motion_blur_51ms_to_70ms;    /* +0x054 */
    float    threshold_motion_blur_71ms_to_90ms;    /* +0x058 */
    int32_t  very_dark_capture_num;                 /* +0x05c */
    nx_as_gain_range_to_capture_num_t gain_range[3];/* +0x060..+0x083 (low/mid/high) */
    uint32_t pad_084;                               /* +0x084 */
    nx_as_gyro_max_exposure_time_t gyro_max_exp[4]; /* +0x088..+0x0c7 (tripod,lv1,lv2,lv3) */
    nx_as_exposure_time_range_t exp_time_range[11]; /* +0x0c8..+0x11f (<10ms,10..90ms,dark_night) */
    float    max_output_adrc_gain;                  /* +0x120 */
    nx_as_hdr_detect_param_t hdr_detect_param[4];   /* +0x124..+0x173 */
    float    hdr_low_exposure_reduce_ratio;         /* +0x174 */
    float    motion_speed_threshold_zoom;           /* +0x178 */
    float    threshold_gyroscope_motion_blur_pixel; /* +0x17c */
    nx_as_sprd_lv_tlum_t sprd_lv_tlum[9];           /* +0x180..+0x1c7 (zero on QCOM) */
    uint8_t  sport_mode_enable;                     /* +0x1c8 */
    uint8_t  isp_adrc_enable;                       /* +0x1c9 */
    uint8_t  pad_1ca[6];                            /* +0x1ca..+0x1cf */
} nx_as_config_param_t;

NX789J_STATIC_ASSERT(sizeof(nx_as_config_param_t) == 0x1D0, "ConfigParamStruct size");
NX789J_STATIC_ASSERT(offsetof(nx_as_config_param_t, sensor_min_shutter_ns) == 0x010, "ConfigParamStruct+0x10");
NX789J_STATIC_ASSERT(offsetof(nx_as_config_param_t, hdr_detect_enable) == 0x044, "ConfigParamStruct+0x44");
NX789J_STATIC_ASSERT(offsetof(nx_as_config_param_t, gain_range) == 0x060, "ConfigParamStruct+0x60");
NX789J_STATIC_ASSERT(offsetof(nx_as_config_param_t, gyro_max_exp) == 0x088, "ConfigParamStruct+0x88");
NX789J_STATIC_ASSERT(offsetof(nx_as_config_param_t, exp_time_range) == 0x0C8, "ConfigParamStruct+0xc8");
NX789J_STATIC_ASSERT(offsetof(nx_as_config_param_t, max_output_adrc_gain) == 0x120, "ConfigParamStruct+0x120");
NX789J_STATIC_ASSERT(offsetof(nx_as_config_param_t, hdr_detect_param) == 0x124, "ConfigParamStruct+0x124");
NX789J_STATIC_ASSERT(offsetof(nx_as_config_param_t, hdr_low_exposure_reduce_ratio) == 0x174, "ConfigParamStruct+0x174");
NX789J_STATIC_ASSERT(offsetof(nx_as_config_param_t, sprd_lv_tlum) == 0x180, "ConfigParamStruct+0x180");
NX789J_STATIC_ASSERT(offsetof(nx_as_config_param_t, sport_mode_enable) == 0x1C8, "ConfigParamStruct+0x1c8");
NX789J_STATIC_ASSERT(offsetof(nx_as_config_param_t, isp_adrc_enable) == 0x1C9, "ConfigParamStruct+0x1c9");

/* Exact SceneStateDetectCreateInputInfo (sizeof == 0x20 = 32 B) */
typedef struct nx_as_ssd_create_input_t {
    uint8_t               frame_motion_enable; /* +0x00 */
    uint8_t               gyro_enable;         /* +0x01 */
    uint8_t               flicker_enable;      /* +0x02 */
    uint8_t               pad_03;              /* +0x03 */
    int32_t               preview_width;       /* +0x04 */
    int32_t               preview_height;      /* +0x08 */
    uint32_t              pad_0c;              /* +0x0c */
    nx_as_config_param_t *p_config_params;     /* +0x10 */
    int32_t               camera_num;          /* +0x18 */
    int32_t               gyro_sampling_rate;  /* +0x1c (stock: 416 Hz) */
} nx_as_ssd_create_input_t;

NX789J_STATIC_ASSERT(sizeof(nx_as_ssd_create_input_t) == 0x20, "SceneStateDetectCreateInputInfo size");
NX789J_STATIC_ASSERT(offsetof(nx_as_ssd_create_input_t, p_config_params) == 0x10, "CreateInputInfo+0x10");
NX789J_STATIC_ASSERT(offsetof(nx_as_ssd_create_input_t, gyro_sampling_rate) == 0x1C, "CreateInputInfo+0x1c");

/* Exact SceneStateDetectFlickerSensorInfo (sizeof == 0x2c = 44 B) */
typedef struct nx_as_flicker_sensor_info_t {
    uint8_t  is_flicker_valid;    /* +0x00 */
    uint8_t  pad_01[3];           /* +0x01 */
    uint32_t reserved_04;         /* +0x04 (copied from CHI meta+0x04) */
    float    first_frequency;     /* +0x08 (Hz) */
    float    reserved_0c;         /* +0x0c */
    float    second_frequency;    /* +0x10 (Hz) */
    float    reserved_14;         /* +0x14 */
    int32_t  raw_flicker_max;     /* +0x18 */
    int32_t  raw_flicker_min;     /* +0x1c */
    int32_t  raw_flicker_avg;     /* +0x20 */
    float    flick_peak_percent;  /* +0x24 */
    float    second_peak_percent; /* +0x28 */
} nx_as_flicker_sensor_info_t;

NX789J_STATIC_ASSERT(sizeof(nx_as_flicker_sensor_info_t) == 0x2C, "SceneStateDetectFlickerSensorInfo size");
NX789J_STATIC_ASSERT(offsetof(nx_as_flicker_sensor_info_t, first_frequency) == 0x08, "FlickerSensorInfo+0x08");
NX789J_STATIC_ASSERT(offsetof(nx_as_flicker_sensor_info_t, second_frequency) == 0x10, "FlickerSensorInfo+0x10");
NX789J_STATIC_ASSERT(offsetof(nx_as_flicker_sensor_info_t, raw_flicker_max) == 0x18, "FlickerSensorInfo+0x18");
NX789J_STATIC_ASSERT(offsetof(nx_as_flicker_sensor_info_t, flick_peak_percent) == 0x24, "FlickerSensorInfo+0x24");
NX789J_STATIC_ASSERT(offsetof(nx_as_flicker_sensor_info_t, second_peak_percent) == 0x28, "FlickerSensorInfo+0x28");

/* Exact SceneStateDetectFlickerImageInfo (sizeof == 0x10 = 16 B) */
typedef struct nx_as_flicker_image_info_t {
    uint8_t  is_rotated_or_portrait; /* +0x00: 0=landscape(height), 1=portrait(width) */
    uint8_t  pad_01[7];              /* +0x01 */
    int64_t  rolling_shutter_time_ns;/* +0x08: frame rolling readout time in ns */
} nx_as_flicker_image_info_t;

NX789J_STATIC_ASSERT(sizeof(nx_as_flicker_image_info_t) == 0x10, "SceneStateDetectFlickerImageInfo size");
NX789J_STATIC_ASSERT(offsetof(nx_as_flicker_image_info_t, rolling_shutter_time_ns) == 0x08, "FlickerImageInfo+0x08");

/* Exact SceneStateDetectFlickerInfo (sizeof == 0x18 = 24 B) */
typedef struct nx_as_flicker_info_t {
    uint8_t                      use_sensor;    /* +0x00: 1->p_sensor_info, 0->p_image_info */
    uint8_t                      pad_01[7];     /* +0x01 */
    nx_as_flicker_sensor_info_t *p_sensor_info; /* +0x08 */
    nx_as_flicker_image_info_t  *p_image_info;  /* +0x10 */
} nx_as_flicker_info_t;

NX789J_STATIC_ASSERT(sizeof(nx_as_flicker_info_t) == 0x18, "SceneStateDetectFlickerInfo size");
NX789J_STATIC_ASSERT(offsetof(nx_as_flicker_info_t, p_sensor_info) == 0x08, "FlickerInfo+0x08");
NX789J_STATIC_ASSERT(offsetof(nx_as_flicker_info_t, p_image_info) == 0x10, "FlickerInfo+0x10");

/* Exact SceneStateDetectGyroInfo (sizeof == 0x3010 = 12,304 B, verified @ motiondetect.so:0xd000) */
typedef struct nx_as_gyro_sample_t {
    float    x;            /* +0x00 (rad/s) */
    float    y;            /* +0x04 (rad/s) */
    float    z;            /* +0x08 (rad/s) */
    uint32_t pad_0c;       /* +0x0c */
    uint64_t timestamp_ns; /* +0x10 (ns, converted from QTimer*1e9/19.2e6) */
} nx_as_gyro_sample_t;

NX789J_STATIC_ASSERT(sizeof(nx_as_gyro_sample_t) == 0x18, "GyroSample size");

typedef struct nx_as_gyro_info_t {
    nx_as_gyro_sample_t samples[512];    /* +0x0000..+0x2fff */
    int32_t             count;           /* +0x3000 (0..512) */
    float               focal_or_fov_x;  /* +0x3004 (motiondetect.so writes per-cam float) */
    float               focal_or_fov_y;  /* +0x3008 (motiondetect.so writes same float) */
    uint32_t            pad_300c;        /* +0x300c */
} nx_as_gyro_info_t;

NX789J_STATIC_ASSERT(sizeof(nx_as_gyro_info_t) == 0x3010, "SceneStateDetectGyroInfo size");
NX789J_STATIC_ASSERT(offsetof(nx_as_gyro_info_t, count) == 0x3000, "GyroInfo.count");
NX789J_STATIC_ASSERT(offsetof(nx_as_gyro_info_t, focal_or_fov_x) == 0x3004, "GyroInfo+0x3004");
NX789J_STATIC_ASSERT(offsetof(nx_as_gyro_info_t, focal_or_fov_y) == 0x3008, "GyroInfo+0x3008");

/* Exact SceneStateDetectMeasured (sizeof == 0x1c = 28 B) */
typedef struct nx_as_measured_t {
    float   motion_speed;       /* +0x00 (motion_magnitude_predict) */
    float   hand_held_average;  /* +0x04 (motion_magnitude_momentary) */
    uint8_t hand_held;          /* +0x08 (bool) */
    uint8_t pad_09[3];          /* +0x09 */
    float   gyro_angular_speed; /* +0x0c (rad/s) */
    int32_t is_flicker;         /* +0x10 (init to -1 before call; 0 or 1 out) */
    int32_t flicker_frequency;  /* +0x14 (Hz, 50/60/100/120) */
    float   hdr_score;          /* +0x18 */
} nx_as_measured_t;

NX789J_STATIC_ASSERT(sizeof(nx_as_measured_t) == 0x1C, "SceneStateDetectMeasured size");
NX789J_STATIC_ASSERT(offsetof(nx_as_measured_t, hand_held) == 0x08, "Measured+0x08");
NX789J_STATIC_ASSERT(offsetof(nx_as_measured_t, gyro_angular_speed) == 0x0C, "Measured+0x0c");
NX789J_STATIC_ASSERT(offsetof(nx_as_measured_t, is_flicker) == 0x10, "Measured+0x10");
NX789J_STATIC_ASSERT(offsetof(nx_as_measured_t, hdr_score) == 0x18, "Measured+0x18");

/* Exact InputParamStruct (sizeof == 0x40 = 64 B, bidirectional camera.qcom.so + adaptive_shutter) */
typedef struct nx_as_input_param_t {
    int64_t exposure_time_ns;  /* +0x00: AE exposure time (ns) */
    float   short_gain;        /* +0x08: current sensor short gain */
    float   adrc_gain;         /* +0x0c: current ADRC gain */
    int32_t is_flicker;        /* +0x10: IN/OUT (cleared to 0 by process() if freq invalid!) */
    int32_t flicker_frequency; /* +0x14: Hz (e.g., 50/60/100/120) */
    int32_t master_camera_id;  /* +0x18: written by camera.qcom.so; ignored by process() */
    float   angular_speed;     /* +0x1c: gyro angular speed (rad/s) */
    float   motion_speed;      /* +0x20: motion_magnitude_predict (NOTE: 0.0f && -1.0f -> 0xFFFF) */
    float   hand_held_average; /* +0x24: motion_magnitude_momentary */
    float   lux_index;         /* +0x28: AEC lux index */
    float   luma;              /* +0x2c: frame luma */
    uint8_t is_focused;        /* +0x30: AF converged bool */
    uint8_t pad_31[3];         /* +0x31 */
    float   focus_distance;    /* +0x34: cm (= 100.0f / diopters, 1000.0f if unavailable) */
    uint8_t is_pet_scene;      /* +0x38: pet detection flag */
    uint8_t pad_39[3];         /* +0x39 */
    float   hdr_score;         /* +0x3c: packed HDR score from SceneStateDetect */
} nx_as_input_param_t;

NX789J_STATIC_ASSERT(sizeof(nx_as_input_param_t) == 0x40, "InputParamStruct size");
NX789J_STATIC_ASSERT(offsetof(nx_as_input_param_t, short_gain) == 0x08, "InputParam+0x08");
NX789J_STATIC_ASSERT(offsetof(nx_as_input_param_t, is_flicker) == 0x10, "InputParam+0x10");
NX789J_STATIC_ASSERT(offsetof(nx_as_input_param_t, master_camera_id) == 0x18, "InputParam+0x18");
NX789J_STATIC_ASSERT(offsetof(nx_as_input_param_t, angular_speed) == 0x1C, "InputParam+0x1c");
NX789J_STATIC_ASSERT(offsetof(nx_as_input_param_t, lux_index) == 0x28, "InputParam+0x28");
NX789J_STATIC_ASSERT(offsetof(nx_as_input_param_t, is_focused) == 0x30, "InputParam+0x30");
NX789J_STATIC_ASSERT(offsetof(nx_as_input_param_t, is_pet_scene) == 0x38, "InputParam+0x38");
NX789J_STATIC_ASSERT(offsetof(nx_as_input_param_t, hdr_score) == 0x3C, "InputParam+0x3c");

/* Exact OutputParamStruct (sizeof == 0x70 = 112 B, zero-init before process()) */
typedef struct nx_as_output_param_t {
    int32_t status;                   /* +0x00: 0=OK, 0xFFFF=failure */
    uint32_t pad_04;                  /* +0x04 */
    int64_t normal_exp_time_ns;       /* +0x08 */
    float   normal_sensor_gain;       /* +0x10 */
    float   normal_isp_gain;          /* +0x14 */
    float   out_adrc;                 /* +0x18 */
    int32_t capture_num;              /* +0x1c */
    uint8_t is_bright;                /* +0x20 */
    uint8_t is_control_preview;       /* +0x21 */
    uint8_t is_motion_faster_shutter; /* +0x22 */
    uint8_t is_very_dark;             /* +0x23 */
    uint8_t is_star_mode;             /* +0x24 */
    uint8_t reserved_flag_25;         /* +0x25 (zeroed by process(); read by camera.qcom.so) */
    uint8_t is_bright_hdr;            /* +0x26 */
    uint8_t is_dark_hdr;              /* +0x27 */
    int64_t short_exp_time_ns;        /* +0x28 */
    float   short_sensor_gain;        /* +0x30 */
    float   short_isp_gain;           /* +0x34 */
    int64_t preview_exp_time_ns;      /* +0x38 */
    float   preview_sensor_gain;      /* +0x40 */
    float   preview_isp_gain;         /* +0x44 */
    int64_t star_normal_exp_time_ns;  /* +0x48 */
    float   star_normal_sensor_gain;  /* +0x50 */
    float   star_normal_isp_gain;     /* +0x54 */
    int32_t star_capture_num;         /* +0x58 */
    uint32_t pad_5c;                  /* +0x5c */
    int64_t star_short_exp_time_ns;   /* +0x60 */
    float   star_short_sensor_gain;   /* +0x68 */
    float   star_short_isp_gain;      /* +0x6c */
} nx_as_output_param_t;

NX789J_STATIC_ASSERT(sizeof(nx_as_output_param_t) == 0x70, "OutputParamStruct size");
NX789J_STATIC_ASSERT(offsetof(nx_as_output_param_t, normal_exp_time_ns) == 0x08, "OutputParam+0x08");
NX789J_STATIC_ASSERT(offsetof(nx_as_output_param_t, is_bright) == 0x20, "OutputParam+0x20");
NX789J_STATIC_ASSERT(offsetof(nx_as_output_param_t, is_dark_hdr) == 0x27, "OutputParam+0x27");
NX789J_STATIC_ASSERT(offsetof(nx_as_output_param_t, short_exp_time_ns) == 0x28, "OutputParam+0x28");
NX789J_STATIC_ASSERT(offsetof(nx_as_output_param_t, preview_exp_time_ns) == 0x38, "OutputParam+0x38");
NX789J_STATIC_ASSERT(offsetof(nx_as_output_param_t, star_normal_exp_time_ns) == 0x48, "OutputParam+0x48");
NX789J_STATIC_ASSERT(offsetof(nx_as_output_param_t, star_short_exp_time_ns) == 0x60, "OutputParam+0x60");

/* Function pointer typedefs for dlsym() from pure C */
typedef void  (*nx_as_cfg_ctor_fn)(void *cfg_obj_24b, const char *xml_path);
typedef void  (*nx_as_cfg_dtor_fn)(void *cfg_obj_24b);
typedef void  (*nx_as_cfg_get_info_fn)(void *cfg_obj_24b, nx_as_config_param_t **out_arr, int32_t *out_count);
typedef void  (*nx_as_cfg_dump_fn)(void *cfg_obj_24b);

typedef void *(*nx_as_ssd_create_fn)(nx_as_ssd_create_input_t *input);
typedef int32_t (*nx_as_ssd_process_fn)(
    void *ssd_obj,
    int32_t camera_id,
    uint8_t *y_plane,
    int64_t frame_timestamp_or_exp_ns,
    float exposure_s0,
    float zoom_or_lux_s1,
    nx_as_flicker_info_t *flicker_info,
    nx_as_gyro_info_t *gyro_info,
    nx_as_measured_t *out_measured);
typedef void  (*nx_as_ssd_destroy_fn)(void *ssd_obj);

typedef void *(*nx_as_shutter_create_fn)(nx_as_config_param_t *cfg_array, int32_t camera_num);
typedef int32_t (*nx_as_shutter_process_fn)(
    void *shutter_obj,
    nx_as_input_param_t *in_param,
    int32_t camera_id,
    nx_as_output_param_t *out_param);
typedef void  (*nx_as_shutter_destroy_fn)(void *shutter_obj);
typedef void  (*nx_as_star_adjust_fn)(
    float star_param,
    nx_as_input_param_t *in_param,
    nx_as_config_param_t *cfg,
    nx_as_output_param_t *out_param);

/* ============================================================================
 * PART 2: libmfnr_network.so Pure-C ABI
 *   Version: "1.5.5-RelWithDebInfo_raw_hdr_09b1e0b6_24123019"
 *   DT_NEEDED: libz.so, liblog.so, libtensorflowlite_jni.so,
 *              libtensorflowlite_gpu_jni.so, libm.so, libdl.so, libc.so
 *   Runtime dlopen: libOpenCL.so (56 cl* symbols, 32 .cl kernels),
 *                   libtflite_model_denoised_528_528.so
 *   Caller: libainativeprocessclient.so
 * ============================================================================ */

enum {
    NX_MFNR_MODE_NORMAL = 1, /* /vendor/etc/camera/mfnr_network_denoise_config.xml */
    NX_MFNR_MODE_RENWEN = 4, /* /vendor/etc/camera/mfnr_network_denoise_config_renwen.xml */
    NX_MFNR_MODE_MOON   = 6, /* /vendor/etc/camera/mfnr_network_denoise_config_moon.xml */
    NX_MFNR_MODE_NIGHT  = 2  /* default else -> mfnr_network_denoise_config_night.xml */
};

/* Exact DenoisingResource (sizeof == 0xa8 = 168 B, verified @ 0x259f88 & 0x25a27c) */
typedef struct nx_mfnr_denoising_resource_t {
    int32_t  mode_id;                  /* +0x00 */
    int32_t  camera_id;                /* +0x04 */
    int32_t  width;                    /* +0x08 */
    int32_t  height;                   /* +0x0c */
    int32_t  nums;                     /* +0x10: frame count */
    float    black_level;              /* +0x14 */
    float    white_level;              /* +0x18 */
    int32_t  cfa;                      /* +0x1c: Bayer pattern (0..3) */
    float    network_input_depth_gain; /* +0x20 */
    float    depth_gain;               /* +0x24 */
    int32_t  tile_w;                   /* +0x28: ceil(width * 0.0625f) */
    int32_t  tile_h;                   /* +0x2c: ceil(height * 0.0625f) */
    uint32_t reserved_30;              /* +0x30 */
    int32_t  ref_frame_index;          /* +0x34: init -1 */
    uint32_t reserved_38;              /* +0x38 */
    uint8_t  flag_3c;                  /* +0x3c: init 0 */
    uint8_t  flag_3d;                  /* +0x3d: init 0 */
    uint8_t  flag_3e;                  /* +0x3e: init 1 */
    uint8_t  pad_3f;                   /* +0x3f */
    int32_t *iso_array;                /* +0x40: new int[nums] */
    int32_t  base_iso;                 /* +0x48: iso_array[0] */
    uint32_t pad_4c;                   /* +0x4c */
    float   *var_scale;                /* +0x50: new float[tile_w * tile_h] */
    uint8_t *svm_weight_buf;           /* +0x58: svmAlloc(width * height / 2) */
    uint8_t *quarter_mask_buf;         /* +0x60: new uint8_t[width * height / 4] */
    float    nsr_ratio;                /* +0x68: default loaded from 0x11b568 */
    float    nsr_param_6c;             /* +0x6c */
    void    *align_merge_algo;         /* +0x70: AlignMergeAlgorithm* (optional cached) */
    void    *param_data_struct;        /* +0x78: ParamDataStruct* */
    uint64_t reserved_80;              /* +0x80 */
    uint8_t  mode_name_libcxx_str[24]; /* +0x88..+0x9f: std::__ndk1::string (24 B) */
    uint8_t  flag_a0;                  /* +0xa0: init 1 */
    uint8_t  pad_a1[7];                /* +0xa1..+0xa7 */
} nx_mfnr_denoising_resource_t;

NX789J_STATIC_ASSERT(sizeof(nx_mfnr_denoising_resource_t) == 0xA8, "DenoisingResource size");
NX789J_STATIC_ASSERT(offsetof(nx_mfnr_denoising_resource_t, cfa) == 0x1C, "DenoisingResource+0x1c");
NX789J_STATIC_ASSERT(offsetof(nx_mfnr_denoising_resource_t, tile_w) == 0x28, "DenoisingResource+0x28");
NX789J_STATIC_ASSERT(offsetof(nx_mfnr_denoising_resource_t, ref_frame_index) == 0x34, "DenoisingResource+0x34");
NX789J_STATIC_ASSERT(offsetof(nx_mfnr_denoising_resource_t, iso_array) == 0x40, "DenoisingResource+0x40");
NX789J_STATIC_ASSERT(offsetof(nx_mfnr_denoising_resource_t, var_scale) == 0x50, "DenoisingResource+0x50");
NX789J_STATIC_ASSERT(offsetof(nx_mfnr_denoising_resource_t, svm_weight_buf) == 0x58, "DenoisingResource+0x58");
NX789J_STATIC_ASSERT(offsetof(nx_mfnr_denoising_resource_t, nsr_ratio) == 0x68, "DenoisingResource+0x68");
NX789J_STATIC_ASSERT(offsetof(nx_mfnr_denoising_resource_t, mode_name_libcxx_str) == 0x88, "DenoisingResource+0x88");
NX789J_STATIC_ASSERT(offsetof(nx_mfnr_denoising_resource_t, flag_a0) == 0xA0, "DenoisingResource+0xa0");

/* Exact HDRResource (sizeof == 0x78 = 120 B, verified @ 0x25965c & 0x259764) */
typedef struct nx_mfnr_hdr_resource_t {
    uint16_t *low_raw;            /* +0x00: short-exposure RAW frame 0 */
    uint16_t *low_raw2;           /* +0x08: short-exposure RAW frame 1 (deghost only) */
    float     low_black_level;    /* +0x10 */
    float     low_white_level;    /* +0x14 */
    uint8_t   is_night_hdr;       /* +0x18: 1 in createHDRResource */
    uint8_t   pad_19[3];          /* +0x19 */
    int32_t   iso_low;            /* +0x1c */
    float     hdr_gain;           /* +0x20 */
    float     adrc_gain;          /* +0x24: 1.0f or packed % 10 */
    float     wb_r;               /* +0x28 */
    float     wb_gr;              /* +0x2c */
    float     wb_gb;              /* +0x30 */
    float     wb_b;               /* +0x34 */
    float     isp_gain;           /* +0x38 */
    uint32_t  pad_3c;             /* +0x3c */
    float    *ccm;                /* +0x40: 3x3 CCM float[9] */
    float    *lens_shading_map;   /* +0x48: LSC grid */
    int32_t   lsc_width;          /* +0x50 */
    int32_t   lsc_height;         /* +0x54 */
    int32_t   roi_left;           /* +0x58 */
    int32_t   roi_top;            /* +0x5c */
    int32_t   roi_right;          /* +0x60 */
    int32_t   roi_bottom;         /* +0x64 */
    uint32_t  reserved_68;        /* +0x68 */
    float     preview_brightness; /* +0x6c: 0.0f or floor(packed / 10.0f) */
    float     zoom;               /* +0x70: default 1.0f; setHDRResourceExtension("zoom") */
    uint32_t  pad_74;             /* +0x74 */
} nx_mfnr_hdr_resource_t;

NX789J_STATIC_ASSERT(sizeof(nx_mfnr_hdr_resource_t) == 0x78, "HDRResource size");
NX789J_STATIC_ASSERT(offsetof(nx_mfnr_hdr_resource_t, is_night_hdr) == 0x18, "HDRResource+0x18");
NX789J_STATIC_ASSERT(offsetof(nx_mfnr_hdr_resource_t, wb_r) == 0x28, "HDRResource+0x28");
NX789J_STATIC_ASSERT(offsetof(nx_mfnr_hdr_resource_t, ccm) == 0x40, "HDRResource+0x40");
NX789J_STATIC_ASSERT(offsetof(nx_mfnr_hdr_resource_t, roi_left) == 0x58, "HDRResource+0x58");
NX789J_STATIC_ASSERT(offsetof(nx_mfnr_hdr_resource_t, zoom) == 0x70, "HDRResource+0x70");

/* Exact DNInputParamStruct (sizeof == 0x60 = 96 B, verified @ 0x259f2c & 0x25b444) */
typedef struct nx_mfnr_dn_input_param_t {
    void    *input_raw;                /* +0x00: uint16_t* (or float* in HDR) */
    int32_t  width;                    /* +0x08 */
    int32_t  height;                   /* +0x0c */
    float    black_level;              /* +0x10 */
    float    white_level;              /* +0x14 */
    float   *var_scale;                /* +0x18 */
    uint8_t *weight0_buf;              /* +0x20 (res->svm_weight_buf) */
    int32_t  half_tile_size;           /* +0x28 (always 16) */
    int32_t  tile_w;                   /* +0x2c */
    int32_t  tile_h;                   /* +0x30 */
    int32_t  iso;                      /* +0x34 */
    int32_t  cfa;                      /* +0x38 */
    float    network_input_depth_gain; /* +0x3c */
    float    depth_gain;               /* +0x40 */
    float    nsr_ratio;                /* +0x44 */
    int32_t  frame_nums;               /* +0x48 */
    uint32_t pad_4c;                   /* +0x4c */
    uint8_t *tile_mask_buf;            /* +0x50 (res->svm_weight_buf) */
    int32_t  use_tile_mask;            /* +0x58 (0 for normal raw) */
    uint32_t pad_5c;                   /* +0x5c */
} nx_mfnr_dn_input_param_t;

NX789J_STATIC_ASSERT(sizeof(nx_mfnr_dn_input_param_t) == 0x60, "DNInputParamStruct size");
NX789J_STATIC_ASSERT(offsetof(nx_mfnr_dn_input_param_t, var_scale) == 0x18, "DNInputParam+0x18");
NX789J_STATIC_ASSERT(offsetof(nx_mfnr_dn_input_param_t, half_tile_size) == 0x28, "DNInputParam+0x28");
NX789J_STATIC_ASSERT(offsetof(nx_mfnr_dn_input_param_t, iso) == 0x34, "DNInputParam+0x34");
NX789J_STATIC_ASSERT(offsetof(nx_mfnr_dn_input_param_t, tile_mask_buf) == 0x50, "DNInputParam+0x50");
NX789J_STATIC_ASSERT(offsetof(nx_mfnr_dn_input_param_t, use_tile_mask) == 0x58, "DNInputParam+0x58");

/* Exact DNOutputParamStruct (sizeof == 0x10 = 16 B, verified @ 0x25b4a4..0x25b4b4) */
typedef struct nx_mfnr_dn_output_param_t {
    void     *reserved_00; /* +0x00 */
    uint16_t *output_raw;  /* +0x08 (or float* in HDR) */
} nx_mfnr_dn_output_param_t;

NX789J_STATIC_ASSERT(sizeof(nx_mfnr_dn_output_param_t) == 0x10, "DNOutputParamStruct size");
NX789J_STATIC_ASSERT(offsetof(nx_mfnr_dn_output_param_t, output_raw) == 0x08, "DNOutputParam+0x08");

/* Exact libainativeprocessclient.so Process()/ProcessHdr() input struct (sizeof == 0x1f8 = 504 B) */
typedef struct nx_ai_client_process_input_t {
    int32_t   sensor_id;                /* +0x000 */
    int32_t   width;                    /* +0x004 */
    int32_t   height;                   /* +0x008 */
    int32_t   input_num;                /* +0x00c */
    int32_t   iso_array[16];            /* +0x010..+0x04f */
    float     black_level[16];          /* +0x050..+0x08f */
    float     white_level[16];          /* +0x090..+0x0cf */
    int32_t   bayer_pattern;            /* +0x0d0 */
    uint8_t   is_hdr_or_night_hdr;      /* +0x0d4 */
    uint8_t   pad_0d5[3];               /* +0x0d5 */
    float     r_gain;                   /* +0x0d8 */
    float     g_gain;                   /* +0x0dc */
    float     b_gain;                   /* +0x0e0 */
    float     hdr_gain;                 /* +0x0e4 */
    int32_t   hdr_iso;                  /* +0x0e8 */
    int32_t   roi_left;                 /* +0x0ec */
    int32_t   roi_top;                  /* +0x0f0 */
    int32_t   roi_right;                /* +0x0f4 */
    int32_t   roi_bottom;               /* +0x0f8 */
    uint32_t  network_input_depth_gain; /* +0x0fc (converted via ucvtf to float) */
    uint32_t  depth_gain;               /* +0x100 (converted via ucvtf to float) */
    int32_t   frame_size;               /* +0x104 */
    uint8_t   reserved_108[0x48];       /* +0x108..+0x14f */
    uint16_t *input_frames[16];         /* +0x150..+0x1cf */
    uint16_t *output_frame;             /* +0x1d0 */
    float    *lens_shading_map;         /* +0x1d8 */
    int32_t   lsc_width;                /* +0x1e0 */
    int32_t   lsc_height;               /* +0x1e4 */
    float     isp_gain;                 /* +0x1e8 */
    float     adrc_gain_packed;         /* +0x1ec */
    float    *ccm;                      /* +0x1f0 */
} nx_ai_client_process_input_t;

NX789J_STATIC_ASSERT(sizeof(nx_ai_client_process_input_t) == 0x1F8, "AIProcessInput size");
NX789J_STATIC_ASSERT(offsetof(nx_ai_client_process_input_t, bayer_pattern) == 0x0D0, "AIProcessInput+0xd0");
NX789J_STATIC_ASSERT(offsetof(nx_ai_client_process_input_t, is_hdr_or_night_hdr) == 0x0D4, "AIProcessInput+0xd4");
NX789J_STATIC_ASSERT(offsetof(nx_ai_client_process_input_t, network_input_depth_gain) == 0x0FC, "AIProcessInput+0xfc");
NX789J_STATIC_ASSERT(offsetof(nx_ai_client_process_input_t, input_frames) == 0x150, "AIProcessInput+0x150");
NX789J_STATIC_ASSERT(offsetof(nx_ai_client_process_input_t, output_frame) == 0x1D0, "AIProcessInput+0x1d0");
NX789J_STATIC_ASSERT(offsetof(nx_ai_client_process_input_t, ccm) == 0x1F0, "AIProcessInput+0x1f0");

/* Unmangled extern "C" function pointer typedefs in libmfnr_network.so */
typedef void (*nx_mfnr_model_init_xml_fn)(const char *xml_path, int32_t mode_id);
typedef void (*nx_mfnr_model_release_fn)(int32_t mode_id);

typedef nx_mfnr_denoising_resource_t *(*nx_mfnr_create_dn_res_fn)(
    int32_t mode_id, int32_t camera_id, int32_t width, int32_t height,
    int32_t nums, int32_t *iso_array,
    float black_level, float white_level,
    int32_t cfa,
    float network_input_depth_gain, float depth_gain);

typedef nx_mfnr_denoising_resource_t *(*nx_mfnr_create_dn_mode_res_fn)(
    int32_t mode_id, int32_t camera_id, const char *mode_name,
    int32_t width, int32_t height, int32_t nums, int32_t *iso_array,
    float black_level, float white_level,
    int32_t cfa,
    float network_input_depth_gain, float depth_gain);

typedef void (*nx_mfnr_release_dn_res_fn)(nx_mfnr_denoising_resource_t *res);

typedef nx_mfnr_hdr_resource_t *(*nx_mfnr_create_hdr_res_fn)(
    uint16_t *low_raw,
    float low_bl, float low_wl,
    int32_t iso_low,
    float wb_r, float wb_gr, float wb_gb, float wb_b, float hdr_gain,
    int32_t roi_left, int32_t roi_top, int32_t roi_right, int32_t roi_bottom,
    float *lens_shading_map, int32_t lsc_w, int32_t lsc_h,
    float isp_gain, float *ccm);

typedef nx_mfnr_hdr_resource_t *(*nx_mfnr_create_hdr_deghost_res_fn)(
    uint16_t *low_raw, uint16_t *low_raw2,
    float low_bl, float low_wl,
    uint8_t is_night_hdr, int32_t iso_low,
    float wb_r, float wb_gr, float wb_gb, float wb_b, float hdr_gain,
    int32_t roi_left, int32_t roi_top, int32_t roi_right, int32_t roi_bottom,
    float *lens_shading_map, int32_t lsc_w, int32_t lsc_h,
    float isp_gain, float packed_adrc_preview_brightness, float *ccm);

typedef void (*nx_mfnr_set_hdr_ext_fn)(nx_mfnr_hdr_resource_t *hdr, const char *key, float value);
typedef void (*nx_mfnr_release_hdr_res_fn)(nx_mfnr_hdr_resource_t *hdr);

/* Pure CPU+TFLite single-frame AI RAW denoiser (ZERO OpenCL!) */
typedef void (*nx_mfnr_network_denoise_raw_fn)(
    uint16_t *in_raw, nx_mfnr_denoising_resource_t *res, uint16_t *out_raw);

/* Full MFNR / MFNR+AI / RawHDR / DeghostHDR pipelines (require OpenCL kernels) */
typedef void (*nx_mfnr_denoise_raw_fn)(
    uint16_t **raw_frames, nx_mfnr_denoising_resource_t *res, uint16_t *out_raw);
typedef void (*nx_mfnr_network_mfnr_raw_fn)(
    uint16_t **raw_frames, nx_mfnr_denoising_resource_t *res, uint16_t *out_raw);
typedef void (*nx_mfnr_network_hdr_raw_fn)(
    uint16_t **raw_frames, nx_mfnr_denoising_resource_t *res,
    nx_mfnr_hdr_resource_t *hdr, uint16_t *out_raw);

/* Key direct CPU Halide kernel typedefs exported by libmfnr_network.so */
typedef int32_t (*nx_halide_align_fn)(
    nx_halide_buffer_t *reference, nx_halide_buffer_t *alternate,
    int32_t width, int32_t height,
    nx_halide_buffer_t *align_output, nx_halide_buffer_t *d1_output);

typedef int32_t (*nx_halide_merge_multi_frame_fn)(
    nx_halide_buffer_t *in0, nx_halide_buffer_t *in1,
    nx_halide_buffer_t *in2, nx_halide_buffer_t *in3,
    nx_halide_buffer_t *in4, nx_halide_buffer_t *in5,
    nx_halide_buffer_t *in6, nx_halide_buffer_t *in7,
    int32_t half_tile_size,
    nx_halide_buffer_t *fusion_rates,
    nx_halide_buffer_t *alignments,
    float white_level, float depth_gain,
    nx_halide_buffer_t *var_scale_out,
    nx_halide_buffer_t *output);

typedef int32_t (*nx_halide_clarity_judgment_fn)(
    nx_halide_buffer_t *img, int32_t down_size, int32_t end_value,
    nx_halide_buffer_t *noise_profile, int32_t black_level, int32_t white_level,
    nx_halide_buffer_t *sum_gradient_out);

typedef int32_t (*nx_halide_cal_nsr_fn)(
    nx_halide_buffer_t *ref_mean, nx_halide_buffer_t *var_tile,
    nx_halide_buffer_t *var_scale, float black_level, float white_level,
    nx_halide_buffer_t *nsr_out);

typedef int32_t (*nx_halide_raw_digital_gain_fn)(
    nx_halide_buffer_t *input, float bl_in, float wl_in,
    float bl_out, float wl_out, float gain, nx_halide_buffer_t *output);

/* ============================================================================
 * PART 3: libdehaze_nvx.so Pure-C ABI
 *   Version: "1.3.7-RelWithDebInfo_raw_hdr_a31fcf31_24092318"
 *   DT_NEEDED: liblog.so, libm.so, libdl.so, libc.so (100% Pure CPU)
 *   Caller: libcamxudceffectenhance.so (OV16A1Q UDC front camera)
 * ============================================================================ */

#define NX_DEHAZE_SYM_NVX_WITH_ROI       "dehaze_for_nvx_with_roi"
#define NX_DEHAZE_SYM_NVX_PLANE_WITH_ROI "dehaze_for_nvx_plane_with_roi"
#define NX_DEHAZE_SYM_CPU_FUNC           "dehaze_nvx_cpu_func"

/* Stock UDC OV16A1Q defaults (libcamxudceffectenhance.so .rodata @ 0x2060) */
#define NX_DEHAZE_UDC_FULL_SAT_MAX_STRENGTH     1.00f /* +0xef54 (udcMode==1) */
#define NX_DEHAZE_UDC_FULL_ROI_RESERVE_STRENGTH 0.85f /* +0xef58 (udcMode==1) */
#define NX_DEHAZE_UDC_FULL_MANUAL_ADD_STRENGTH  0.00f /* +0xef5c (udcMode==1) */

#define NX_DEHAZE_UDC_ONLY_SAT_MAX_STRENGTH     1.00f /* +0xef50 (udcMode==2) */
#define NX_DEHAZE_UDC_ONLY_ROI_RESERVE_STRENGTH 1.00f /* imm 1.0 (udcMode==2) */
#define NX_DEHAZE_UDC_ONLY_MANUAL_ADD_STRENGTH  0.00f /* +0xef5c (udcMode==2) */

/* ROI rectangle layout: int32_t roi[4] = { left, top, right, bottom };
 * Pass { -1, -1, -1, -1 } when no face ROI is present. */
typedef struct nx_dehaze_roi_t {
    int32_t left;   /* +0x00 (-1 if no ROI) */
    int32_t top;    /* +0x04 (-1 if no ROI) */
    int32_t right;  /* +0x08 (= left + width; -1 if no ROI) */
    int32_t bottom; /* +0x0c (= top + height; -1 if no ROI) */
} nx_dehaze_roi_t;

NX789J_STATIC_ASSERT(sizeof(nx_dehaze_roi_t) == 0x10, "nx_dehaze_roi_t size");

/* Unmangled extern "C" entrypoints in libdehaze_nvx.so (100% in-place safe!) */
typedef void (*nx_dehaze_nvx_with_roi_fn)(
    uint8_t *in_nvx,            /* contiguous Y[W*H] + interleaved UV/VU[W*H/2] */
    int32_t  width,             /* must be even */
    int32_t  height,            /* must be even */
    int32_t *roi_4,             /* int32_t[4] = {left, top, right, bottom} or {-1,-1,-1,-1} */
    uint8_t *out_nvx,           /* may alias in_nvx (in-place safe) */
    float    sat_max_strength,
    float    roi_reserve_strength,
    float    manual_add_strength);

typedef void (*nx_dehaze_nvx_plane_with_roi_fn)(
    uint8_t *in_y,              /* Y plane [W*H] */
    uint8_t *in_uv,             /* interleaved UV/VU plane [2*(W/2)*(H/2)] */
    int32_t  width,             /* must be even */
    int32_t  height,            /* must be even */
    int32_t *roi_4,             /* int32_t[4] = {left, top, right, bottom} or {-1,-1,-1,-1} */
    uint8_t *out_y,             /* may alias in_y (in-place safe) */
    uint8_t *out_uv,            /* may alias in_uv (in-place safe) */
    float    sat_max_strength,
    float    roi_reserve_strength,
    float    manual_add_strength);

typedef int32_t (*nx_dehaze_nvx_cpu_func_fn)(
    nx_halide_buffer_t *y_input,              /* uint8[W, H] */
    nx_halide_buffer_t *vu_input,             /* uint8[2, W/2, H/2] */
    float               sat_max_strength,
    float               roi_reserve_strength,
    float               manual_add_strength,
    nx_halide_buffer_t *roi,                  /* int32[4] */
    nx_halide_buffer_t *y_out,                /* uint8[W, H] */
    nx_halide_buffer_t *vu_out);              /* uint8[2, W/2, H/2] */

#ifdef __cplusplus
}
#endif

#endif /* NX789J_STOCK_ALGO_C_ABI_H */
