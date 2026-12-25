// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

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

/*
 * Phase N4 Stock Qualcomm PDAF (com.zte.tuned.zte_ov50e40_aston.bin idx=143 + PDLib@+0x1c)
 * single-step closed-loop jump helpers:
 *   - pdaf_focus_damping: Search 2.0 (sid=0x21b5) & CAF (sid=0x219d) piecewise damping tables.
 *   - pdaf_min_confidence: gain-adaptive confidence gate (sid=0x219f: 200 @ <=24dB, 300 @ >=31dB).
 *   - pdaf_is_converged: direct lock gate (<=5.0 DAC, or <=7.0 DAC with conf >= 700, skipping AF_FINE).
 *   - pdaf_compute_step_dac: damped closed-loop jump (with 0.65x reverse damping on zero-crossing).
 *   - pdaf_needs_glitch_confirm: 2-frame same-sign confirmation guard on settled low-conf / big jumps.
 */
float pdaf_focus_damping(float abs_defocus_dac, bool caf_mode);
uint32_t pdaf_min_confidence(float analog_gain);
bool pdaf_is_converged(float abs_defocus_dac, uint32_t confidence);
float pdaf_compute_step_dac(float defocus_dac, uint32_t confidence, float analog_gain,
    bool caf_mode, bool zero_crossed);
bool pdaf_needs_glitch_confirm(bool settled, bool explicit_tap, uint32_t confidence,
    float abs_defocus_dac);

#endif /* CAMERA_PDAF_H */
