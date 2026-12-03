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

struct cam3ad_client {
	int      fd;
	int      pd_shm_fd;
	uint8_t *pd_shm;
	size_t   pd_shm_len;
	cam3ad_step_3a_req_t *req_3a_buf;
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
};

/*
 * Fast MIPI RAW10 -> Spectra 880 64x48 14-bit AWBBG grid extractor (host-testable under ASan+UBSan).
 * Subtracts black level before shifting << 4 to 14-bit, excludes saturated quads (>=1018) into sat_cnt,
 * and scales subsampled regions to exact hardware quad count so saturation ratios match Spectra OFE.
 */
void cam3ad_extract_awbbg_raw10(const uint8_t *raw, uint32_t width, uint32_t height, uint32_t stride,
    uint32_t bayer, uint32_t black, cam3ad_bg_cell_t out_grid[CAM3AD_BG_CELLS]);

/*
 * Single-pass MIPI RAW10 -> 64x48 14-bit AWBBG + 1024-bin uniform BhistY extractor.
 * When out_bhist_y != NULL, accumulates every sampled quad (including >=1018 saturated pixels!)
 * using Stock Titan 980 IFE BHIST YStatsWeights=(5R+9G+2B)/16 on black-level-normalized [0..1023].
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

bool cam3ad_client_step_pd(struct cam3ad_client *c, uint64_t frame_id,
    const uint8_t *pd_raw, uint32_t pd_w, uint32_t pd_h, uint32_t pd_stride, uint32_t pd_bytes,
    const float window[4], float analog_gain, float digital_gain, float integration_sec,
    int32_t lens_pos_dac, cam3ad_step_pd_resp_t *resp_out);

#endif /* CAM3AD_CLIENT_H */
