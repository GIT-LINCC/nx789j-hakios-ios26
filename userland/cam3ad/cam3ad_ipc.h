/*
 * Binary IPC protocol between arm64e libredwood-torch26.dylib (cameracaptured) and
 * arm64 cam3ad daemon hosting stock Qualcomm AWB / AEC+AECXCore / PDLib + TuningDataManager.
 *
 * Transport:
 *   - Unix domain stream socket: /private/var/tmp/cam3ad.sock (chmod 0666)
 *   - Zero-copy 2PD RAW10 shared mmap: /private/var/tmp/cam3ad_pd.shm (4 MiB, chmod 0666)
 */
#ifndef CAM3AD_IPC_H
#define CAM3AD_IPC_H

#include <stdint.h>
#include "redwood_camera.h"

#define CAM3AD_SOCK_PATH        "/private/var/tmp/cam3ad.sock"
#define CAM3AD_PD_SHM_PATH      "/private/var/tmp/cam3ad_pd.shm"
#define CAM3AD_PD_SHM_BYTES     (4u * 1024u * 1024u) /* >= 4096*768*5/4 = 3,932,160 B */
#define CAM3AD_DEFAULT_LIB_DIR  "/private/var/hakios/cam3a"
#define CAM3AD_FALLBACK_LIB_DIR "/private/var/tmp/cam3a"

#define CAM3AD_MAGIC            0x43334144u /* "C3AD" */
#define CAM3AD_VERSION          1u

#define CAM3AD_BG_W             64u
#define CAM3AD_BG_H             48u
#define CAM3AD_BG_CELLS         (CAM3AD_BG_W * CAM3AD_BG_H) /* 3072 */

#define CAM3AD_OP_PING          1u
#define CAM3AD_OP_RESET         2u
#define CAM3AD_OP_STEP_3A       3u
#define CAM3AD_OP_STEP_PD       4u

#define CAM3AD_F_RUN_AEC        (1u << 0)
#define CAM3AD_F_RUN_AWB        (1u << 1)
#define CAM3AD_F_AE_APPLIED     (1u << 2)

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
	cam3ad_bg_cell_t grid[CAM3AD_BG_CELLS];
} cam3ad_step_3a_req_t;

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

#endif /* CAM3AD_IPC_H */
