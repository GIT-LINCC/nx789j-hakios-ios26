// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Stock Qualcomm Chromatix V5.0.7.3 `cc14_ipe_v2` 2D (LuxIndex x CCT) 3x3 CCM parser & evaluator.
 *
 * Parses the Parameter Parser V5.0.7.3 binary header, section directory (named modules, data pool,
 * numeric symbol table), and the `cc14_ipe_v2` multi-level trigger tree (mode -> gain -> drc ->
 * flash -> lux -> cct -> 260-byte leaf matrix) directly from `com.zte.tuned.zte_ov50e40_aston.bin`.
 */
#include "cam3ad_ccm.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
	uint32_t sid;
	uint32_t ref;
	uint32_t len;
} v5_num_entry_t;

typedef struct {
	float    r_from;
	float    r_to;
	uint32_t ca;
	uint32_t sa;
	uint32_t cb;
	uint32_t sb;
} v5_trig_node_t;

static inline uint32_t
rd_u32(const uint8_t *p, size_t off)
{
	uint32_t v;
	memcpy(&v, p + off, sizeof(v));
	return v;
}

static inline float
rd_f32(const uint8_t *p, size_t off)
{
	float v;
	memcpy(&v, p + off, sizeof(v));
	return v;
}

static bool
v5_range_ok(size_t total, uint64_t off, uint64_t len)
{
	return off <= (uint64_t)total && len <= ((uint64_t)total - off);
}

/* Binary-search or linear lookup of numeric sid in section 3 (sorted in V5.0.7.3, fallback linear). */
static bool
v5_find_numeric(const uint8_t *blob, size_t sec3_off, uint32_t sec3_cnt, uint32_t sid,
    uint32_t *ref_out, uint32_t *len_out)
{
	/* Try binary search first (section 3 is ascending by sid in stock Qualcomm V5.0.7.3). */
	uint32_t lo = 0u, hi = sec3_cnt;
	while (lo < hi) {
		uint32_t mid = lo + ((hi - lo) >> 1);
		uint32_t msid = rd_u32(blob, sec3_off + (size_t)mid * 16u);
		if (msid == sid) {
			*ref_out = rd_u32(blob, sec3_off + (size_t)mid * 16u + 4u);
			*len_out = rd_u32(blob, sec3_off + (size_t)mid * 16u + 8u);
			return true;
		}
		if (msid < sid) {
			lo = mid + 1u;
		} else {
			hi = mid;
		}
	}
	/* Fallback linear scan in case a custom binary is unsorted. */
	for (uint32_t i = 0u; i < sec3_cnt; i++) {
		size_t at = sec3_off + (size_t)i * 16u;
		if (rd_u32(blob, at) == sid) {
			*ref_out = rd_u32(blob, at + 4u);
			*len_out = rd_u32(blob, at + 8u);
			return true;
		}
	}
	return false;
}

static uint32_t
v5_parse_triggers(const uint8_t *blob, size_t blob_size, size_t pool_off,
    size_t sec3_off, uint32_t sec3_cnt, uint32_t sid,
    v5_trig_node_t *nodes, uint32_t max_nodes)
{
	uint32_t ref = 0u, len = 0u;
	if (!v5_find_numeric(blob, sec3_off, sec3_cnt, sid, &ref, &len)) {
		return 0u;
	}
	if (len == 0u || (len % 24u) != 0u || len > 24u * 16u) {
		return 0u;
	}
	if (!v5_range_ok(blob_size, (uint64_t)pool_off + (uint64_t)ref, len)) {
		return 0u;
	}
	uint32_t n = len / 24u;
	if (n > max_nodes) {
		return 0u;
	}
	bool any_child = false;
	for (uint32_t i = 0u; i < n; i++) {
		size_t at = pool_off + (size_t)ref + (size_t)i * 24u;
		nodes[i].r_from = rd_f32(blob, at + 0u);
		nodes[i].r_to   = rd_f32(blob, at + 4u);
		nodes[i].ca     = rd_u32(blob, at + 8u);
		nodes[i].sa     = rd_u32(blob, at + 12u);
		nodes[i].cb     = rd_u32(blob, at + 16u);
		nodes[i].sb     = rd_u32(blob, at + 20u);
		uint32_t dummy_r, dummy_l;
		if ((nodes[i].ca > 0u && v5_find_numeric(blob, sec3_off, sec3_cnt, nodes[i].sa, &dummy_r, &dummy_l)) ||
		    (nodes[i].cb > 0u && v5_find_numeric(blob, sec3_off, sec3_cnt, nodes[i].sb, &dummy_r, &dummy_l))) {
			any_child = true;
		}
	}
	return any_child ? n : 0u;
}

static bool
v5_extract_ccm_leaf(const uint8_t *blob, size_t blob_size, size_t pool_off,
    size_t sec3_off, uint32_t sec3_cnt, uint32_t leaf_sid, float out_mat[9])
{
	uint32_t ref = 0u, len = 0u;
	if (!v5_find_numeric(blob, sec3_off, sec3_cnt, leaf_sid, &ref, &len)) {
		return false;
	}
	if (len < 36u || !v5_range_ok(blob_size, (uint64_t)pool_off + (uint64_t)ref, 36u)) {
		return false;
	}
	float raw[9];
	for (int i = 0; i < 9; i++) {
		raw[i] = rd_f32(blob, pool_off + (size_t)ref + (size_t)i * 4u);
		if (!isfinite(raw[i]) || raw[i] < -8.0f || raw[i] > 8.0f) {
			return false;
		}
	}
	/* Verify Qualcomm row-sum ~ 1.0 and re-normalize each row to exact 1.000000 for neutral grey fidelity */
	for (int r = 0; r < 3; r++) {
		float s = raw[r * 3 + 0] + raw[r * 3 + 1] + raw[r * 3 + 2];
		if (!isfinite(s) || s < 0.90f || s > 1.10f) {
			return false;
		}
		out_mat[r * 3 + 0] = raw[r * 3 + 0] / s;
		out_mat[r * 3 + 1] = raw[r * 3 + 1] / s;
		out_mat[r * 3 + 2] = raw[r * 3 + 2] / s;
	}
	return true;
}

static void
sort_ccts(cam3ad_cc14_cct_t *arr, uint32_t n)
{
	for (uint32_t i = 1u; i < n; i++) {
		cam3ad_cc14_cct_t key = arr[i];
		uint32_t j = i;
		while (j > 0u && (arr[j - 1u].cct_from > key.cct_from ||
		    (arr[j - 1u].cct_from == key.cct_from && arr[j - 1u].cct_to > key.cct_to))) {
			arr[j] = arr[j - 1u];
			j--;
		}
		arr[j] = key;
	}
}

static void
sort_lights(cam3ad_cc14_light_t *arr, uint32_t n)
{
	for (uint32_t i = 1u; i < n; i++) {
		cam3ad_cc14_light_t key = arr[i];
		uint32_t j = i;
		while (j > 0u && (arr[j - 1u].lux_from > key.lux_from ||
		    (arr[j - 1u].lux_from == key.lux_from && arr[j - 1u].lux_to > key.lux_to))) {
			arr[j] = arr[j - 1u];
			j--;
		}
		arr[j] = key;
	}
}

bool
cam3ad_cc14_parse_blob(const uint8_t *blob, size_t blob_size, cam3ad_cc14_table_t *out)
{
	if (blob == NULL || out == NULL || blob_size < 0x100u) {
		return false;
	}
	memset(out, 0, sizeof(*out));

	if (memcmp(blob, "QTI Chromatix Header\0", 21) != 0 ||
	    memcmp(blob + 0x28, "Parameter Parser V5.", 20) != 0) {
		return false;
	}

	uint32_t sec_off[4] = { 0 }, sec_sz[4] = { 0 };
	bool has_sec[4] = { false, false, false, false };
	for (int i = 0; i < 4; i++) {
		uint32_t kind = rd_u32(blob, 0xA8u + (size_t)i * 12u + 0u);
		uint32_t off  = rd_u32(blob, 0xA8u + (size_t)i * 12u + 4u);
		uint32_t sz   = rd_u32(blob, 0xA8u + (size_t)i * 12u + 8u);
		if (kind < 4u && v5_range_ok(blob_size, off, sz)) {
			sec_off[kind] = off;
			sec_sz[kind]  = sz;
			has_sec[kind] = true;
		}
	}
	if (!has_sec[0] || !has_sec[1] || !has_sec[3] || sec_sz[3] < 16u) {
		return false;
	}

	size_t pool_off = sec_off[1];
	size_t sec3_off = sec_off[3];
	uint32_t sec3_cnt = sec_sz[3] / 16u;

	/* Locate first `cc14_ipe_v2` (primary non-bypass color correction module) in section 0 */
	uint32_t cc_ref = 0u, cc_sz = 0u;
	bool found_cc14 = false;
	for (uint32_t at = sec_off[0]; at + 60u <= sec_off[0] + sec_sz[0]; at += 60u) {
		char name[33];
		memcpy(name, blob + at + 4u, 32u);
		name[32] = '\0';
		if (strcmp(name, "cc14_ipe_v2") == 0) {
			cc_ref = rd_u32(blob, at + 36u + 12u); /* fields[3] */
			cc_sz  = rd_u32(blob, at + 36u + 16u); /* fields[4] */
			if (cc_sz == 72u && v5_range_ok(blob_size, (uint64_t)pool_off + (uint64_t)cc_ref, 72u)) {
				found_cc14 = true;
				break;
			}
		}
	}
	if (!found_cc14) {
		return false;
	}

	uint32_t root_sid = rd_u32(blob, pool_off + (size_t)cc_ref + 68u);

	/* Descend outer single/primary branches until reaching LUX -> CCT -> LEAF; capture optional Flash branch */
	uint32_t cur_sid = root_sid;
	v5_trig_node_t nodes[16], sub[16], sub2[16];
	uint32_t lux_cnt = 0u;
	v5_trig_node_t lux_nodes[16];

	for (int depth = 0; depth < 8; depth++) {
		uint32_t n = v5_parse_triggers(blob, blob_size, pool_off, sec3_off, sec3_cnt, cur_sid, nodes, 16u);
		if (n == 0u || nodes[0].ca == 0u) {
			return false;
		}
		/* Check if this level is LUX -> CCT -> LEAF */
		uint32_t sn = v5_parse_triggers(blob, blob_size, pool_off, sec3_off, sec3_cnt, nodes[0].sa, sub, 16u);
		if (sn > 0u && sub[0].cb > 0u) {
			uint32_t leaf_check = v5_parse_triggers(blob, blob_size, pool_off, sec3_off, sec3_cnt, sub[0].sb, sub2, 16u);
			if (leaf_check == 0u) {
				lux_cnt = n;
				memcpy(lux_nodes, nodes, n * sizeof(v5_trig_node_t));
				break;
			}
		}
		/* Capture Flash branch if present at [1] with range [1..1] while primary is [0..0] */
		if (n >= 2u && nodes[0].r_from == 0.0f && nodes[0].r_to == 0.0f &&
		    nodes[1].r_from == 1.0f && nodes[1].r_to == 1.0f && nodes[1].ca > 0u) {
			v5_trig_node_t fl1[16], fl2[16];
			uint32_t fn1 = v5_parse_triggers(blob, blob_size, pool_off, sec3_off, sec3_cnt, nodes[1].sa, fl1, 16u);
			if (fn1 > 0u && fl1[0].ca > 0u) {
				uint32_t fn2 = v5_parse_triggers(blob, blob_size, pool_off, sec3_off, sec3_cnt, fl1[0].sa, fl2, 16u);
				if (fn2 > 0u && fl2[0].cb > 0u) {
					if (v5_extract_ccm_leaf(blob, blob_size, pool_off, sec3_off, sec3_cnt,
					    fl2[0].sb, out->flash_mat)) {
						out->has_flash = true;
					}
				}
			}
		}
		cur_sid = nodes[0].sa;
	}

	if (lux_cnt == 0u || lux_cnt > CAM3AD_CC14_MAX_LIGHTS) {
		return false;
	}

	uint32_t total = 0u;
	for (uint32_t li = 0u; li < lux_cnt; li++) {
		if (lux_nodes[li].ca == 0u) {
			return false;
		}
		uint32_t cn = v5_parse_triggers(blob, blob_size, pool_off, sec3_off, sec3_cnt,
		    lux_nodes[li].sa, sub, 16u);
		if (cn == 0u || cn > CAM3AD_CC14_MAX_CCTS) {
			return false;
		}
		cam3ad_cc14_light_t *lt = &out->lights[li];
		lt->lux_from = lux_nodes[li].r_from;
		lt->lux_to   = lux_nodes[li].r_to;
		lt->num_ccts = cn;
		for (uint32_t ci = 0u; ci < cn; ci++) {
			if (sub[ci].cb == 0u) {
				return false;
			}
			lt->ccts[ci].cct_from = sub[ci].r_from;
			lt->ccts[ci].cct_to   = sub[ci].r_to;
			if (!v5_extract_ccm_leaf(blob, blob_size, pool_off, sec3_off, sec3_cnt,
			    sub[ci].sb, lt->ccts[ci].mat)) {
				return false;
			}
			total++;
		}
		sort_ccts(lt->ccts, lt->num_ccts);
	}
	sort_lights(out->lights, lux_cnt);

	out->num_lights = lux_cnt;
	out->total_mats = total;
	out->loaded = (lux_cnt > 0u && total > 0u);
	return out->loaded;
}

bool
cam3ad_cc14_load_file(const char *path, cam3ad_cc14_table_t *out)
{
	if (path == NULL || out == NULL) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	FILE *fp = fopen(path, "rb");
	if (fp == NULL) {
		return false;
	}
	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		return false;
	}
	long sz = ftell(fp);
	if (sz < 256L || sz > 32L * 1024L * 1024L) {
		fclose(fp);
		return false;
	}
	rewind(fp);
	uint8_t *buf = (uint8_t *)malloc((size_t)sz);
	if (buf == NULL) {
		fclose(fp);
		return false;
	}
	size_t nread = fread(buf, 1, (size_t)sz, fp);
	fclose(fp);
	bool ok = (nread == (size_t)sz) && cam3ad_cc14_parse_blob(buf, nread, out);
	free(buf);
	return ok;
}

static void
pick_range_1d(const float *r_from, const float *r_to, uint32_t n, float x,
    uint32_t *a_out, uint32_t *b_out, float *t_out)
{
	*a_out = *b_out = n - 1u;
	*t_out = 0.0f;
	for (uint32_t i = 0u; i < n; i++) {
		if (x <= r_to[i]) {
			*a_out = *b_out = i;
			if (i > 0u && x < r_from[i]) {
				float denom = r_from[i] - r_to[i - 1u];
				*a_out = i - 1u;
				*t_out = (denom > 1e-6f) ? ((x - r_to[i - 1u]) / denom) : 0.0f;
				if (*t_out < 0.0f) *t_out = 0.0f;
				if (*t_out > 1.0f) *t_out = 1.0f;
			}
			return;
		}
	}
}

bool
cam3ad_cc14_eval(const cam3ad_cc14_table_t *tbl, float lux_index, float cct, bool flash,
    float out_ccm[9])
{
	if (tbl == NULL || !tbl->loaded || tbl->num_lights == 0u || out_ccm == NULL) {
		return false;
	}
	if (flash && tbl->has_flash) {
		memcpy(out_ccm, tbl->flash_mat, 9u * sizeof(float));
		return true;
	}
	if (!isfinite(lux_index)) lux_index = 250.0f;
	if (!isfinite(cct) || cct < 1000.0f) cct = 5000.0f;

	float l_from[CAM3AD_CC14_MAX_LIGHTS], l_to[CAM3AD_CC14_MAX_LIGHTS];
	for (uint32_t i = 0u; i < tbl->num_lights; i++) {
		l_from[i] = tbl->lights[i].lux_from;
		l_to[i]   = tbl->lights[i].lux_to;
	}
	uint32_t la = 0u, lb = 0u;
	float tl = 0.0f;
	pick_range_1d(l_from, l_to, tbl->num_lights, lux_index, &la, &lb, &tl);

	memset(out_ccm, 0, 9u * sizeof(float));
	for (int k = 0; k < 2; k++) {
		uint32_t li = (k == 0) ? la : lb;
		float wl = (k == 0) ? (1.0f - tl) : tl;
		if (wl <= 0.0f) {
			continue;
		}
		const cam3ad_cc14_light_t *lt = &tbl->lights[li];
		float c_from[CAM3AD_CC14_MAX_CCTS], c_to[CAM3AD_CC14_MAX_CCTS];
		for (uint32_t j = 0u; j < lt->num_ccts; j++) {
			c_from[j] = lt->ccts[j].cct_from;
			c_to[j]   = lt->ccts[j].cct_to;
		}
		uint32_t ca = 0u, cb = 0u;
		float tc = 0.0f;
		pick_range_1d(c_from, c_to, lt->num_ccts, cct, &ca, &cb, &tc);
		for (int m = 0; m < 9; m++) {
			float v = (1.0f - tc) * lt->ccts[ca].mat[m] + tc * lt->ccts[cb].mat[m];
			out_ccm[m] += wl * v;
		}
	}

	/* Final row-sum normalization guarantees neutral grey accuracy to float32 precision */
	for (int r = 0; r < 3; r++) {
		float s = out_ccm[r * 3 + 0] + out_ccm[r * 3 + 1] + out_ccm[r * 3 + 2];
		if (!isfinite(s) || fabsf(s) < 0.1f) {
			return false;
		}
		out_ccm[r * 3 + 0] /= s;
		out_ccm[r * 3 + 1] /= s;
		out_ccm[r * 3 + 2] /= s;
	}
	return true;
}
