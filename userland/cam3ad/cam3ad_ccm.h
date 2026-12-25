// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Stock Qualcomm Chromatix V5.0.7.3 `cc14_ipe_v2` 2D (LuxIndex x CCT) 3x3 CCM parser & evaluator.
 * Reads directly from stock `com.zte.tuned.zte_ov50e40_aston.bin` without external dependencies.
 * Pure C99 — host-tested under ASan+UBSan alongside cam3ad IPC/AWBBG suites.
 */
#ifndef CAM3AD_CCM_H
#define CAM3AD_CCM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CAM3AD_CC14_MAX_LIGHTS  8u
#define CAM3AD_CC14_MAX_CCTS    8u

typedef struct {
	float cct_from;
	float cct_to;
	float mat[9]; /* row-major 3x3, each row normalized to sum == 1.0 */
} cam3ad_cc14_cct_t;

typedef struct {
	float             lux_from;
	float             lux_to;
	uint32_t          num_ccts;
	cam3ad_cc14_cct_t ccts[CAM3AD_CC14_MAX_CCTS];
} cam3ad_cc14_light_t;

typedef struct {
	bool                loaded;
	uint32_t            num_lights;
	uint32_t            total_mats;
	cam3ad_cc14_light_t lights[CAM3AD_CC14_MAX_LIGHTS];
	bool                has_flash;
	float               flash_mat[9];
} cam3ad_cc14_table_t;

/* Parse `cc14_ipe_v2` (primary non-flash + optional flash branch) from an in-memory V5.0.7.3 tuned blob. */
bool cam3ad_cc14_parse_blob(const uint8_t *blob, size_t blob_size, cam3ad_cc14_table_t *out);

/* Load and parse `cc14_ipe_v2` directly from a V5.0.7.3 tuned binary file path. */
bool cam3ad_cc14_load_file(const char *path, cam3ad_cc14_table_t *out);

/* Evaluate exact Qualcomm 2D piecewise-linear (LuxIndex x CCT) 3x3 CCM; rows guaranteed sum == 1.0. */
bool cam3ad_cc14_eval(const cam3ad_cc14_table_t *tbl, float lux_index, float cct, bool flash,
    float out_ccm[9]);

#endif /* CAM3AD_CCM_H */
