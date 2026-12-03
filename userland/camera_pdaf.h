/*
 * Hardware 2PD (Dual-Photodiode) PDAF phase-shift & defocus solver for NX789J OV50E40 (4096x768 RAW10).
 * Consumes synchronized CSID-Lite0 RDI1 + VFE-Lite0 WM1 buffers and real OV50E40 EEPROM GainMap (17x13) + DCC (8x6).
 */
#ifndef CAMERA_PDAF_H
#define CAMERA_PDAF_H

#include <stdbool.h>
#include <stdint.h>
#include "redwood_camera.h"

struct pdaf_result {
	float           phase_px;       /* Sub-pixel L/R phase disparity in 2PD pairs (-16..+16) */
	float           dcc_slope;      /* DAC codes per 2PD pixel (EEPROM 8x6 DCC or calibrated fallback) */
	float           defocus_dac;    /* Signed lens delta in DW9784 DAC codes */
	uint32_t        confidence;     /* Qualcomm-style 0..1000 confidence score (>=200 reliable) */
	float           mean_l;         /* Black-subtracted mean Left photodiode level */
	float           mean_r;         /* Black-subtracted mean Right photodiode level */
	float           sad_min;        /* Minimum correlation SAD */
	float           sad_avg;        /* Mean correlation SAD across search range */
	uint32_t        samples;        /* Valid textured pixel samples accumulated */
	bool            valid;
};

/*
 * Computes phase disparity and DAC defocus from a 4096x768 MIPI RAW10 2PD frame over normalized ROI [x0..x1, y0..y1].
 * sign_scale (+1.0f or -1.0f) allows runtime polarity verification/calibration.
 */
void pdaf_compute_2pd(const uint8_t *raw_pd, uint32_t width, uint32_t height, uint32_t stride,
    uint32_t black, const struct redwood_camera_eeprom *eep,
    float x0, float y0, float x1, float y1, float sign_scale, struct pdaf_result *out);

#endif /* CAMERA_PDAF_H */
