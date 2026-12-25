// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * cam3ad_hwliq.c — Native Stock Qualcomm libhwliqinterface2.so IQ / NcLib Engine Bridge (N1a).
 *
 * All struct offsets, module IDs, trigger indices, TuningSetManager vtable slots, and the
 * IEEE-754 binary128 (fp128) llroundl ABI shim are binary-verified against RedMagic 10 Pro
 * Android 15 libhwliqinterface2.so, libcamxcoreutils.so, and libcamxhwlipedriver.so.
 */
#include "cam3ad_hwliq.h"

#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__aarch64__) && !defined(CAM3AD_HWLIQ_HOST_TEST)
#include <arm_neon.h>
#endif

/* ---- 1. Pure-C IEEE-754 binary128 (fp128) llroundl ----
 * On Android AArch64 Bionic, `long double` is 128-bit IEEE binary128 passed in q0 (16 bytes).
 * libhwliqinterface2.so calls __extenddftf2 -> llroundl@plt (verified @0xf51fc..0xf5200).
 * On Darwin ARM64, `long double` is 64-bit `double` in d0, so binding Darwin `llroundl` directly
 * would read garbage. This exact bit-level binary128 round-half-away-from-zero matches Bionic ABI.
 */
long long
cam3ad_fp128_llround(uint64_t lo, uint64_t hi)
{
	const uint64_t sign = (hi >> 63) & 1ULL;
	const uint32_t exp_raw = (uint32_t)((hi >> 48) & 0x7fffULL);
	const uint64_t frac_hi = hi & 0x0000ffffffffffffULL;

	/* Zero or subnormal: |x| < 2^-16382 < 0.5 -> rounds to 0 */
	if (exp_raw == 0u) {
		return 0LL;
	}
	/* NaN / Infinity */
	if (exp_raw == 0x7fffu) {
		if (frac_hi != 0ULL || lo != 0ULL) {
			return 0LL; /* NaN */
		}
		return sign ? LLONG_MIN : LLONG_MAX;
	}

	const int32_t exp = (int32_t)exp_raw - 16383;
	if (exp < -1) {
		return 0LL; /* |x| < 0.5 */
	}
	if (exp == -1) {
		/* 0.5 <= |x| < 1.0: C11 llroundl rounds halfway cases away from zero */
		return sign ? -1LL : 1LL;
	}
	if (exp >= 63) {
		return sign ? LLONG_MIN : LLONG_MAX;
	}

	/* 0 <= exp <= 62: 113-bit normalized significand = (m_hi << 64) | m_lo, bit 112 == 1 */
	const uint64_t m_hi = (1ULL << 48) | frac_hi;
	const uint64_t m_lo = lo;
	const uint32_t k = (uint32_t)(112 - exp); /* 50 <= k <= 112 */

	uint64_t int_part;
	uint64_t half_bit;
	if (k >= 64u) {
		const uint32_t s = k - 64u; /* 0 <= s <= 48 */
		int_part = m_hi >> s;
		if (s > 0u) {
			half_bit = (m_hi >> (s - 1u)) & 1ULL;
		} else {
			half_bit = (m_lo >> 63) & 1ULL;
		}
	} else {
		/* 50 <= k <= 63 => 1 <= (64 - k) <= 14 */
		int_part = (m_hi << (64u - k)) | (m_lo >> k);
		half_bit = (m_lo >> (k - 1u)) & 1ULL;
	}

	const uint64_t mag = int_part + half_bit;
	if (!sign) {
		if (mag >= (uint64_t)LLONG_MAX) {
			return LLONG_MAX;
		}
		return (long long)mag;
	}
	if (mag >= (1ULL << 63)) {
		return LLONG_MIN;
	}
	return -(long long)mag;
}

static inline void
set_trigger_slot(float master[CAM3AD_HWLIQ_NUM_TRIGGERS], uint64_t mask[2], int trig, float val)
{
	if (trig < 0 || (uint32_t)trig >= CAM3AD_HWLIQ_NUM_TRIGGERS) return;
	master[trig] = isfinite(val) ? val : 0.0f;
	uint32_t u = (uint32_t)trig;
	mask[u >> 6] |= (1ULL << (u & 63u));
}

void
cam3ad_hwliq_pack_triggers(const cam3ad_hwliq_eval_in_t *in,
    float master[CAM3AD_HWLIQ_NUM_TRIGGERS], uint64_t mask[2])
{
	memset(master, 0, sizeof(float) * CAM3AD_HWLIQ_NUM_TRIGGERS);
	mask[0] = 0ULL;
	mask[1] = 0ULL;
	if (in == NULL) return;

	float lux = (isfinite(in->lux_index) && in->lux_index >= 0.0f) ? in->lux_index : 250.0f;
	float gain = (isfinite(in->gain) && in->gain >= 1.0f) ? in->gain : 1.0f;
	float drc = (isfinite(in->drc_gain) && in->drc_gain >= 1.0f) ? in->drc_gain : 1.0f;
	float cct = (isfinite(in->cct) && in->cct >= 1500.0f && in->cct <= 15000.0f) ? in->cct : 5000.0f;
	float scale = (isfinite(in->total_scale_ratio) && in->total_scale_ratio > 0.0f) ? in->total_scale_ratio : 1.0f;
	float led_sens = in->flash_on
	    ? ((isfinite(in->led_sensitivity) && in->led_sensitivity > 0.0f) ? in->led_sensitivity : 1.0f)
	    : 0.0f;
	float led_idx = in->flash_on ? (float)(in->led_idx > 0u ? in->led_idx : 1u) : 0.0f;

	set_trigger_slot(master, mask, CAM3AD_TRIG_LUX_IDX,             lux);
	set_trigger_slot(master, mask, CAM3AD_TRIG_GAIN,                gain);
	set_trigger_slot(master, mask, CAM3AD_TRIG_DRC_GAIN,            drc);
	set_trigger_slot(master, mask, CAM3AD_TRIG_EXP_TIME_RATIO,      1.0f);
	set_trigger_slot(master, mask, CAM3AD_TRIG_EXP_GAIN_RATIO,      1.0f);
	set_trigger_slot(master, mask, CAM3AD_TRIG_AEC_EXP_SENS_RATIO,  1.0f);
	set_trigger_slot(master, mask, CAM3AD_TRIG_CCT,                 cct);
	set_trigger_slot(master, mask, CAM3AD_TRIG_HDR_MODE,            0.0f);
	set_trigger_slot(master, mask, CAM3AD_TRIG_LENS_POSITION,       0.0f);
	set_trigger_slot(master, mask, CAM3AD_TRIG_LENS_ZOOM,           1.0f);
	set_trigger_slot(master, mask, CAM3AD_TRIG_LED_SENSITIVITY,     led_sens);
	set_trigger_slot(master, mask, CAM3AD_TRIG_IFE_SCALE_RATIO,     1.0f);
	set_trigger_slot(master, mask, CAM3AD_TRIG_EFFECTIVE_GAIN,      gain * drc);
	set_trigger_slot(master, mask, CAM3AD_TRIG_PRE_NR_SCALE_RATIO,  1.0f);
	set_trigger_slot(master, mask, CAM3AD_TRIG_POST_NR_SCALE_RATIO, 1.0f);
	set_trigger_slot(master, mask, CAM3AD_TRIG_SR_SCALE_RATIO,      1.0f);
	set_trigger_slot(master, mask, CAM3AD_TRIG_TOTAL_SCALE_RATIO,   scale);
	set_trigger_slot(master, mask, CAM3AD_TRIG_T2T3_SENS_RATIO,     1.0f);
	set_trigger_slot(master, mask, CAM3AD_TRIG_T1T2_SENS_RATIO,     1.0f);
	set_trigger_slot(master, mask, CAM3AD_TRIG_INSTANCE,            0.0f);
	set_trigger_slot(master, mask, CAM3AD_TRIG_COLOR_FORMAT,        0.0f);
	set_trigger_slot(master, mask, CAM3AD_TRIG_LED_IDX,             led_idx);
}

/*
 * Binary-verified 7-module input/output/aux/interpolation layouts from Stock RedMagic 10 Pro
 * Android 15 libhwliqinterface2.so disassembly:
 *   - Every module expects a 16-byte InterpAuxDesc { void *pAux; uint32_t numNodes; uint32_t numLevels; }
 *     at in_buf + aux_off (verified @0x7c548..0x7c584, 0xf1730, 0xf1fd0, 0xf1ff0..0xf1ff8).
 *   - query_triggers populates QueryOut: +0x00=scratchSize, +0x04=numAuxNodes (72B each),
 *     +0x08=numInterpLevels, +0x0c=auxSize (= numAuxNodes * 0x48).
 *   - swtmc201 (mod_id=29) expects a 0x78-byte in_buf (pChromatix@+0x00, aux_desc@+0x60,
 *     pOutTmc@+0x70 -> 0x1800B buffer) and req.pOutHWSetting=NULL.
 *   - anr142 (mod_id=2) additionally dereferences in+0x78 -> uint32_t img_dim[2] (@0xf9c6c),
 *     in+0x50=numPasses (1), in+0xb0=0x00090800 (hwVer), in+0xc8=pass_reg, in+0x1b8=aux_data,
 *     and writes output to separate out+0x00=out_reg & out+0x08=aux_reg.
 */
static const cam3ad_hwliq_slot_layout_t k_hwliq_layouts[CAM3AD_HWLIQ_SLOT_COUNT] = {
	{ CAM3AD_HWLIQ_SLOT_CC141,    CAM3AD_IQ2_MOD_CC141,    "cc14_ipe_v2",   0x1b0u, 0x0e8u, 0x008u, 0x068u, 0x0104u, 0x00800u, false },
	{ CAM3AD_HWLIQ_SLOT_CC131,    CAM3AD_IQ2_MOD_CC131,    "cc13_ofe_v2",   0x068u, 0x01cu, 0x008u, 0x048u, 0x0030u, 0x00400u, false },
	{ CAM3AD_HWLIQ_SLOT_SWTMC201, CAM3AD_IQ2_MOD_SWTMC201, "tmc20_sw_v2",   0x078u, 0x1800u,0x000u, 0x060u, 0x017cu, 0x01800u, true  },
	{ CAM3AD_HWLIQ_SLOT_LTM203,   CAM3AD_IQ2_MOD_LTM203,   "ltm203_ofe_v2", 0x6d8u, 0x3d20u,0x418u, 0x6c0u, 0x042cu, 0x03000u, false },
	{ CAM3AD_HWLIQ_SLOT_GTM133,   CAM3AD_IQ2_MOD_GTM133,   "gtm133_ipe_v2", 0x070u, 0x0d0cu,0x008u, 0x060u, 0x0418u, 0x03000u, false },
	{ CAM3AD_HWLIQ_SLOT_ANR142,   CAM3AD_IQ2_MOD_ANR142,   "anr142_ipe_v2", 0x1f8u, 0x0010u,0x008u, 0x1e8u, 0x2164u, 0x11000u, false },
	{ CAM3AD_HWLIQ_SLOT_ASF352,   CAM3AD_IQ2_MOD_ASF352,   "asf352_ipe_v2", 0x0b8u, 0x1410u,0x008u, 0x0a8u, 0x0abcu, 0x06000u, false },
};

bool
cam3ad_hwliq_get_slot_layout(uint32_t slot_idx, cam3ad_hwliq_slot_layout_t *out)
{
	if (slot_idx >= CAM3AD_HWLIQ_SLOT_COUNT || out == NULL) {
		return false;
	}
	*out = k_hwliq_layouts[slot_idx];
	return true;
}

uint32_t
cam3ad_hwliq_calc_aux_bytes(const cam3ad_iq2_query_out_t *query, uint32_t reported_aux_sz)
{
	uint64_t need = 0x480ULL; /* >= 16 InterpNodes (0x48 B each) */
	if (reported_aux_sz > need && reported_aux_sz <= (1ULL << 20)) {
		need = reported_aux_sz;
	}
	if (query != NULL) {
		if (query->auxSize > need && query->auxSize <= (4ULL << 20)) {
			need = query->auxSize;
		}
		/* QueryOut+0x04 (numLevels field) holds numAuxNodes (0x48 bytes per node) */
		if (query->numLevels > 0u && query->numLevels <= 16384u) {
			uint64_t node_bytes = (uint64_t)query->numLevels * 0x48ULL;
			if (node_bytes > need) {
				need = node_bytes;
			}
		}
	}
	need = (need + 15ULL) & ~15ULL;
	if (need > (4ULL << 20)) {
		need = (4ULL << 20);
	}
	return (uint32_t)need;
}

uint32_t
cam3ad_hwliq_calc_interp_bytes(uint32_t slot_idx, const cam3ad_iq2_query_out_t *query,
    uint32_t reported_aux_sz)
{
	if (slot_idx >= CAM3AD_HWLIQ_SLOT_COUNT) {
		return 0x1000u;
	}
	const cam3ad_hwliq_slot_layout_t *d = &k_hwliq_layouts[slot_idx];
	uint64_t need = d->fallback_interp_sz;
	if (reported_aux_sz > need && reported_aux_sz <= (1ULL << 20)) {
		need = reported_aux_sz;
	}
	if (query != NULL) {
		if (query->scratchSize > need && query->scratchSize <= (4ULL << 20)) {
			need = query->scratchSize;
		}
		/* QueryOut+0x08 (numTriggers field) holds numInterpLevels */
		if (query->numTriggers <= 64u) {
			uint64_t lvl_bytes = (uint64_t)(query->numTriggers + 2u) * (uint64_t)d->interp_stride;
			if (lvl_bytes > need) {
				need = lvl_bytes;
			}
		}
	}
	if (need < 64ULL) {
		need = 64ULL;
	}
	need = (need + 15ULL) & ~15ULL;
	if (need > (4ULL << 20)) {
		need = (4ULL << 20);
	}
	return (uint32_t)need;
}

bool
cam3ad_hwliq_fill_aux_desc(uint32_t slot_idx, uint8_t *in_buf, uint32_t in_size,
    void *aux_buf, const cam3ad_iq2_query_out_t *query)
{
	if (slot_idx >= CAM3AD_HWLIQ_SLOT_COUNT || in_buf == NULL || aux_buf == NULL) {
		return false;
	}
	const cam3ad_hwliq_slot_layout_t *d = &k_hwliq_layouts[slot_idx];
	if ((uint64_t)d->aux_off + 16ULL > (uint64_t)in_size) {
		return false;
	}
	uintptr_t ptr_val = (uintptr_t)aux_buf;
	uint32_t num_nodes = (query != NULL && query->numLevels > 0u) ? query->numLevels : 1u;
	uint32_t num_levels = (query != NULL) ? query->numTriggers : 0u;
	memcpy(in_buf + d->aux_off + 0x00u, &ptr_val, sizeof(ptr_val));
	memcpy(in_buf + d->aux_off + 0x08u, &num_nodes, sizeof(num_nodes));
	memcpy(in_buf + d->aux_off + 0x0cu, &num_levels, sizeof(num_levels));
	return true;
}

bool
cam3ad_hwliq_verify_abi_layout(void)
{
	if (!(sizeof(cam3ad_iq2_ops_t)       == 56u &&
	      sizeof(cam3ad_iq2_query_out_t) == 32u &&
	      sizeof(cam3ad_iq2_calc_req_t)  == 64u &&
	      sizeof(cam3ad_cxx_vec_i32_t)   == 24u &&
	      offsetof(cam3ad_iq2_calc_req_t, inputDataSize)    == 0x08u &&
	      offsetof(cam3ad_iq2_calc_req_t, pInterpScratch)   == 0x10u &&
	      offsetof(cam3ad_iq2_calc_req_t, pOutHWSetting)    == 0x20u &&
	      offsetof(cam3ad_iq2_calc_req_t, outHWSettingSize) == 0x28u &&
	      offsetof(cam3ad_iq2_calc_req_t, pMasterTrigger)   == 0x30u &&
	      offsetof(cam3ad_iq2_calc_req_t, pTriggerVec)      == 0x38u)) {
		return false;
	}
	for (uint32_t i = 0u; i < CAM3AD_HWLIQ_SLOT_COUNT; i++) {
		const cam3ad_hwliq_slot_layout_t *d = &k_hwliq_layouts[i];
		if (d->slot_idx != (int)i || d->in_size == 0u || d->out_size == 0u ||
		    d->interp_stride == 0u ||
		    (uint64_t)d->chromatix_off + 8ULL > d->in_size ||
		    (uint64_t)d->aux_off + 16ULL > d->in_size) {
			return false;
		}
		if (d->out_in_input && (uint64_t)0x70u + 8ULL > d->in_size) {
			return false;
		}
	}
	return true;
}

void
cam3ad_hwliq_prepare_swtmc_in(uint8_t *in_buf, uint32_t in_size,
    float drc_gain, float dark_boost)
{
	if (in_buf == NULL || in_size < 0x48u) {
		return;
	}
	float drc = (isfinite(drc_gain) && drc_gain >= 1.0f && drc_gain <= 16.0f) ? drc_gain : 1.0f;
	float db  = (isfinite(dark_boost) && dark_boost >= 1.0f && dark_boost <= 16.0f) ? dark_boost : 1.0f;
	float one = 1.0f;
	float zero = 0.0f;
	/* Verified libhwliqinterface2.so @0xdf404..0xdf4d4:
	 *   +0x08 (s4)  = total DRC gain (>= 1.0f; divisor in fdiv s5, s12, s4 @0xdf4d4!)
	 *   +0x14 (s16) = dark_boost_gain (>= 1.0f; @0xdf404 -> (db - 1) * weight + 1)
	 *   +0x34 (s15) = tone/WB scale ratio (1.0f)
	 *   +0x44 (s8)  = face area ratio (0.0f) */
	memcpy(in_buf + 0x08u, &drc,  sizeof(drc));
	memcpy(in_buf + 0x14u, &db,   sizeof(db));
	memcpy(in_buf + 0x34u, &one,  sizeof(one));
	memcpy(in_buf + 0x44u, &zero, sizeof(zero));
}

static bool
hwliq_tmc_knees_inspect(const uint8_t *tmc_out, uint32_t tmc_out_size,
    uint32_t x_off, uint32_t y_off, float *max_delta_out)
{
	if (max_delta_out != NULL) {
		*max_delta_out = 0.0f;
	}
	if (tmc_out == NULL || x_off + 28u > tmc_out_size || y_off + 28u > tmc_out_size) {
		return false;
	}
	bool any_nz = false;
	float max_delta = 0.0f;
	for (uint32_t k = 0u; k < 7u; k++) {
		float kx = 0.0f, ky = 0.0f;
		memcpy(&kx, tmc_out + x_off + k * 4u, 4u);
		memcpy(&ky, tmc_out + y_off + k * 4u, 4u);
		if (!isfinite(kx) || !isfinite(ky) ||
		    kx < -0.01f || kx > 1.01f || ky < -0.01f || ky > 1.01f) {
			return false;
		}
		if (kx > 1e-4f || ky > 1e-4f) {
			any_nz = true;
		}
		float d = fabsf(ky - kx);
		if (d > max_delta) {
			max_delta = d;
		}
	}
	if (max_delta_out != NULL) {
		*max_delta_out = max_delta;
	}
	return any_nz;
}

bool
cam3ad_hwliq_prepare_ltm_in(uint8_t *ltm_in, uint32_t ltm_in_size,
    uint8_t *tmc_out, uint32_t tmc_out_size, float drc_gain,
    uint32_t img_w, uint32_t img_h)
{
	if (ltm_in == NULL || ltm_in_size < 0x6c0u) {
		return false;
	}
	float drc = (isfinite(drc_gain) && drc_gain >= 1.0f && drc_gain <= 16.0f) ? drc_gain : 1.0f;
	float one = 1.0f;
	uint32_t w = (img_w >= 64u && img_w <= 16384u) ? img_w : 4096u;
	uint32_t h = (img_h >= 64u && img_h <= 16384u) ? img_h : 3072u;
	uint32_t one_u = 1u;
	uint32_t zero_u = 0u;
	uint8_t  scale_q7 = 0x80u; /* 1.0 in Q7 (verified @0x24f3dc: (x * [in+0x58c] + 64) >> 7) */

	/* Pass/geometry fields verified @0x24bd48..0x24be30 & 0x24f50c..0x24f548 */
	memcpy(ltm_in + 0x404u, &one_u,   4u); /* numActivePasses = 1 */
	memcpy(ltm_in + 0x420u, &w,       4u); /* pass_width[0] */
	memcpy(ltm_in + 0x430u, &h,       4u); /* pass_height[0] */
	memcpy(ltm_in + 0x440u, &w,       4u); /* full_width */
	memcpy(ltm_in + 0x444u, &h,       4u); /* full_height */
	memcpy(ltm_in + 0x57cu, &one_u,   4u); /* numPasses = 1 */
	memcpy(ltm_in + 0x580u, &zero_u,  4u); /* enable TMC blend weight */
	memcpy(ltm_in + 0x584u, &zero_u,  4u); /* AI-CAM off */
	memcpy(ltm_in + 0x588u, &one_u,   4u); /* AI-CAM upscale factor >= 1 (avoids udiv 65536/0 @0x24f540) */
	ltm_in[0x58cu] = scale_q7;
	/* Fallback ratio guards (verified @0x24dab4..0x24dac4: fdiv [in+0x6b4] / [in+0x6b0]) */
	memcpy(ltm_in + 0x6b0u, &one,     4u);
	memcpy(ltm_in + 0x6b4u, &drc,     4u);
	memcpy(ltm_in + 0x6b8u, &zero_u,  4u); /* must be 0 so @0x24db88 preserves computed LUTs */

	/*
	 * Wire SWTMC201 pOutTmc -> ltm_in+0x550 when LTM1 (+0x54/+0x70/+0x100) and/or LTM2 (+0x8c/+0xa8/+0x13c)
	 * knee curves are finite & non-zero.
	 *
	 * CRITICAL (100% binary-verified in com.zte.tuned.zte_ov50e40_aston.bin + libhwliqinterface2.so
	 * @0x24d668, @0x24d998..0x24d9bc, @0x24f820..0x24fcd8):
	 *   - ltm203_ipe_v2[0] has rsvd_data+0x154 = 2 -> selects LTM2 (knees +0x8c/+0xa8 56B, spline +0x13c 60B)
	 *     and gates on `(w11=2) & *(pOutTmc + 0x10) != 0`.
	 *   - tmc20_sw_v2[0] (default mode) sets pChrom+0x58 = 1 with GTM%=0.20, LTM1%=0.80, LTM2%=0.00 ->
	 *     SWTMC201 puts the REAL 80%-ADRC curve into LTM1 (+0x54/+0x70/+0x100) and an IDENTITY (y == x)
	 *     curve into LTM2 (+0x8c/+0xa8/+0x13c)! Snapshot modes [5..9] use the symmetric GTM%=0.20,
	 *     LTM1%=0.00, LTM2%=0.80 split.
	 *   - GenerateAdrcLtmCurves (@0x24fcbc) computes MasterScale = max(0, y_out/x_in - 1), so an identity
	 *     LTM2 curve yields MasterScale == 0 (ms=0,0, ltm_v=0) and collapses MasterCurve to linear at drc>=2.
	 *   - Mirror whichever of LTM1/LTM2 carries the active non-identity ADRC curve (56B knees + 60B spline)
	 *     into the inactive/identity partner, and OR valid_bits into *(pOutTmc + 0x10) so both w11=1 and
	 *     w11=2 receive the genuine Stock 80%-ADRC tone curve.
	 */
	bool tmc_wired = false;
	if (tmc_out != NULL && tmc_out_size >= 0x180u) {
		float ltm1_delta = 0.0f, ltm2_delta = 0.0f;
		bool ltm1_ok = hwliq_tmc_knees_inspect(tmc_out, tmc_out_size, 0x54u, 0x70u, &ltm1_delta);
		bool ltm2_ok = hwliq_tmc_knees_inspect(tmc_out, tmc_out_size, 0x8cu, 0xa8u, &ltm2_delta);
		bool ltm1_active = ltm1_ok && (ltm1_delta > 1e-4f);
		bool ltm2_active = ltm2_ok && (ltm2_delta > 1e-4f);
		if (ltm1_active && !ltm2_active) {
			memcpy(tmc_out + 0x8cu,  tmc_out + 0x54u,  56u); /* X[7] + Y[7] */
			memcpy(tmc_out + 0x13cu, tmc_out + 0x100u, 60u); /* cubic spline coeffs (0x3c B @0x24d998) */
			ltm2_ok = true;
		} else if (ltm2_active && !ltm1_active) {
			memcpy(tmc_out + 0x54u,  tmc_out + 0x8cu,  56u);
			memcpy(tmc_out + 0x100u, tmc_out + 0x13cu, 60u);
			ltm1_ok = true;
		}
		uint32_t valid_bits = (ltm1_ok ? 0x1u : 0u) | (ltm2_ok ? 0x2u : 0u);
		if (valid_bits != 0u) {
			uint32_t mask_v = 0u;
			memcpy(&mask_v, tmc_out + 0x10u, 4u);
			mask_v |= valid_bits;
			memcpy(tmc_out + 0x10u, &mask_v, 4u);
			float hdr_drc = 0.0f;
			memcpy(&hdr_drc, tmc_out + 0x14u, 4u);
			if (!isfinite(hdr_drc) || hdr_drc < 1.0f) {
				memcpy(tmc_out + 0x14u, &drc, 4u);
			}
			uintptr_t p = (uintptr_t)tmc_out;
			memcpy(ltm_in + 0x550u, &p, sizeof(p));
			tmc_wired = true;
		}
	}
	return tmc_wired;
}

bool
cam3ad_hwliq_prepare_gtm_in(uint8_t *gtm_in, uint32_t gtm_in_size,
    const uint8_t *tmc_out, uint32_t tmc_out_size)
{
	if (gtm_in == NULL || gtm_in_size < 0x70u) {
		return false;
	}
	/* Binary-verified libhwliqinterface2.so @0x213da0..0x214394 & IPEHWLGTM133P @0x262280..0x2622f0:
	 *   +0x30 (u32) = Titan 980 ISP version 0x00090800 (selects 12/14-bit table, NOT legacy 16-bit!)
	 *   +0x34 (u16) = 3u (Stock IPEHWLGTM133P mode)
	 *   +0x20 (ptr) = validated SWTMC201 pOutTmc (+0x0c gtm_valid != 0, finite knees @+0x1c/+0x38) */
	uint32_t isp_ver = CAM3AD_HWLIQ_TITAN980_ISP_VER;
	uint16_t mode_v  = 3u;
	memcpy(gtm_in + 0x30u, &isp_ver, sizeof(isp_ver));
	memcpy(gtm_in + 0x34u, &mode_v,  sizeof(mode_v));

	if (tmc_out != NULL && tmc_out_size >= 0x140cu) {
		uint32_t gtm_valid = 0u;
		memcpy(&gtm_valid, tmc_out + 0x0cu, sizeof(gtm_valid));
		if (gtm_valid != 0u &&
		    hwliq_tmc_knees_inspect(tmc_out, tmc_out_size, 0x1cu, 0x38u, NULL)) {
			uintptr_t p = (uintptr_t)tmc_out;
			memcpy(gtm_in + 0x20u, &p, sizeof(p));
			return true;
		}
	}
	return false;
}

#ifndef CAM3AD_HWLIQ_HOST_TEST

/* ---- 2. Runtime Shims for libhwliqinterface2.so (registered without touching bionic_shims.c) ---- */
static const char *
shim_get_core_dump_dir(void)
{
	return "/private/var/tmp";
}

#ifdef __aarch64__
/* AAPCS64 passes uint64x2_t in q0, matching Android Bionic ARM64 IEEE-754 fp128 `long double` ABI! */
static long long
shim_bionic_llroundl_fp128(uint64x2_t q0)
{
	return cam3ad_fp128_llround(vgetq_lane_u64(q0, 0), vgetq_lane_u64(q0, 1));
}
#else
static long long
shim_bionic_llroundl_fp128(long double x)
{
	return llroundl(x);
}
#endif

static inline void
hwliq_wr_u16(uint8_t *b, size_t o, uint16_t v)
{
	memcpy(b + o, &v, 2);
}

static inline void
hwliq_wr_u32(uint8_t *b, size_t o, uint32_t v)
{
	memcpy(b + o, &v, 4);
}

static inline void
hwliq_wr_ptr(uint8_t *b, size_t o, const void *p)
{
	uintptr_t v = (uintptr_t)p;
	memcpy(b + o, &v, sizeof(v));
}

static uint32_t
count_nonzero_u32(const uint8_t *buf, size_t bytes)
{
	uint32_t nz = 0u;
	size_t n = bytes / 4u;
	for (size_t i = 0u; i < n; i++) {
		uint32_t w = 0u;
		memcpy(&w, buf + i * 4u, 4);
		if (w != 0u) nz++;
	}
	return nz;
}

/*
 * Resolve & parse a Chromatix ParameterModule from libcamxcoreutils.so TuningSetManager (pp):
 *   1. entry = pp->vt[6](pp, module_name)  (GetDefaultModule -> DefaultModuleEntry*)
 *   2. Walk entry->pModeList (+0x08) for ParameterModule *pm (fallback: entry->pDefault +0x00)
 *   3. If *(uint32_t*)(pm + 0x30) == 0, call pm->vt[3](pm, *(void**)(pp + 0x880)) (ParseModule)
 *   4. Return (uint8_t*)pm + 0x38 (exact pChromatix pointer expected by libhwliqinterface2.so).
 */
static void *
resolve_chromatix_module(void *chromatix_pp, const char *module_name)
{
	if (chromatix_pp == NULL || module_name == NULL) return NULL;
	void **pp_vt = *(void ***)chromatix_pp;
	if (pp_vt == NULL || pp_vt[6] == NULL) return NULL;

	typedef void *(*get_def_mod_fn)(void *, const char *);
	void *entry = ((get_def_mod_fn)pp_vt[6])(chromatix_pp, module_name);
	if (entry == NULL) return NULL;

	void *default_tmpl = NULL;
	void *node = NULL;
	memcpy(&default_tmpl, (const uint8_t *)entry + 0x00, sizeof(default_tmpl));
	memcpy(&node,         (const uint8_t *)entry + 0x08, sizeof(node));

	void *pm = NULL;
	void *first_pm = NULL;
	for (uint32_t guard = 0u; node != NULL && guard < 256u; guard++) {
		void *cand = NULL;
		void *next = NULL;
		memcpy(&cand, (const uint8_t *)node + 0x00, sizeof(cand));
		memcpy(&next, (const uint8_t *)node + 0x08, sizeof(next));
		if (cand != NULL) {
			if (first_pm == NULL) first_pm = cand;
			uint32_t parsed = 0u;
			memcpy(&parsed, (const uint8_t *)cand + 0x30, 4);
			if (parsed > 0u) {
				pm = cand;
				break;
			}
		}
		node = next;
	}
	if (pm == NULL) pm = (first_pm != NULL) ? first_pm : default_tmpl;
	if (pm == NULL) return NULL;

	uint32_t parsed_flag = 0u;
	memcpy(&parsed_flag, (const uint8_t *)pm + 0x30, 4);
	if (parsed_flag == 0u) {
		void *bin_file = NULL;
		memcpy(&bin_file, (const uint8_t *)chromatix_pp + 0x880, sizeof(bin_file));
		void **pm_vt = *(void ***)pm;
		if (bin_file == NULL || pm_vt == NULL || pm_vt[3] == NULL) {
			return NULL;
		}
		typedef int (*parse_mod_fn)(void *, void *);
		int rc = ((parse_mod_fn)pm_vt[3])(pm, bin_file);
		memcpy(&parsed_flag, (const uint8_t *)pm + 0x30, 4);
		if (rc == 0 && parsed_flag == 0u) {
			return NULL;
		}
	}
	return (uint8_t *)pm + 0x38;
}

/* Verified LTM203 output LUT element counts & byte capacities (from libcamxhwlipedriver.so @0x277ae0) */
static const uint16_t k_ltm203_lut_counts[7] = { 24u, 64u, 64u, 64u, 128u, 16u, 16u };
static const size_t   k_ltm203_lut_bytes[7]  = { 192u, 512u, 512u, 512u, 1024u, 128u, 128u };
static const size_t   k_ltm203_lut_ptr_off[7] = { 0x28u, 0x38u, 0x48u, 0x58u, 0x68u, 0x78u, 0x88u };
static const size_t   k_ltm203_lut_cnt_off[7] = { 0x30u, 0x40u, 0x50u, 0x60u, 0x70u, 0x80u, 0x90u };

static void
init_one_slot(cam3ad_hwliq_ctx_t *h, void *chromatix_pp, const cam3ad_hwliq_slot_layout_t *d)
{
	cam3ad_hwliq_slot_t *s = &h->slots[d->slot_idx];
	memset(s, 0, sizeof(*s));
	s->mod_id = d->mod_id;
	s->tuning_name = d->tuning_name;

	s->ops = h->fn_acquire_mod(d->mod_id);
	if (s->ops == NULL || s->ops->calculate == NULL) {
		return;
	}
	s->pChromatix = resolve_chromatix_module(chromatix_pp, d->tuning_name);
	if (s->pChromatix == NULL) {
		return;
	}

	uint32_t in_sz = d->in_size;
	uint32_t out_sz = d->out_size;
	uint32_t aux_sz = 0u;
	if (s->ops->get_input_size != NULL) {
		uint32_t q_in = 0u, q_out = 0u;
		s->ops->get_input_size(&q_in, &q_out);
		if (q_in > in_sz) in_sz = q_in;
		if (q_out > out_sz) out_sz = q_out;
	}
	if (s->ops->get_aux_size != NULL) {
		s->ops->get_aux_size(&aux_sz);
	}
	if (d->out_in_input && aux_sz > 0u && aux_sz <= (1u << 20)) {
		uint32_t need_out = (aux_sz + 0x400u + 15u) & ~15u;
		if (need_out > out_sz) out_sz = need_out;
	}

	/* Pre-size libc++ std::vector<int32_t> so query_triggers never triggers operator new */
	s->trig_vec.begin = s->trig_storage;
	s->trig_vec.end   = s->trig_storage;
	s->trig_vec.cap   = s->trig_storage + CAM3AD_HWLIQ_MAX_TRIG_VEC;

	memset(&s->query, 0, sizeof(s->query));
	if (s->ops->query_triggers != NULL) {
		(void)s->ops->query_triggers(s->pChromatix, &s->trig_vec, &s->query);
	}

	uint32_t aux_alloc = cam3ad_hwliq_calc_aux_bytes(&s->query, aux_sz);
	uint32_t interp_sz = cam3ad_hwliq_calc_interp_bytes((uint32_t)d->slot_idx, &s->query, aux_sz);

	s->in_size = in_sz;
	s->out_size = out_sz;
	s->aux_size = aux_sz;
	s->aux_alloc_size = aux_alloc;
	s->interp_size = interp_sz;

	s->in_buf = calloc(1, in_sz);
	s->interp_buf = calloc(1, interp_sz);
	s->out_buf = calloc(1, out_sz);
	s->aux_buf = calloc(1, aux_alloc);
	if (s->in_buf == NULL || s->interp_buf == NULL || s->out_buf == NULL || s->aux_buf == NULL) {
		return;
	}

	s->ready = true;
	h->ready_mask |= (1u << d->slot_idx);
}

int
cam3ad_hwliq_init(cam3ad_hwliq_ctx_t *h, bionic_elf_ctx_t *elf, void *chromatix_pp)
{
	if (h == NULL || elf == NULL || chromatix_pp == NULL) return -1;
	memset(h, 0, sizeof(*h));

	/* Register the 4 libhwliqinterface2.so shims (NOT in bionic_shims.c) before loading */
	(void)bionic_elf_add_shim(elf, "_ZN4CamX7OsUtils24GetCoreDumpDirectoryPathEv",
	    (void *)shim_get_core_dump_dir, BIONIC_SHIM_CORE);
	(void)bionic_elf_add_shim(elf, "frexp",    (void *)frexp,  BIONIC_SHIM_CORE);
	(void)bionic_elf_add_shim(elf, "frexpf",   (void *)frexpf, BIONIC_SHIM_CORE);
	(void)bionic_elf_add_shim(elf, "llroundl", (void *)shim_bionic_llroundl_fp128, BIONIC_SHIM_CORE);

	h->mod = bionic_elf_load(elf, "libhwliqinterface2.so");
	if (h->mod == NULL) {
		return -2;
	}

	h->fn_set_hw_ver = (int (*)(uint32_t, uint32_t))bionic_elf_sym(
	    h->mod, "_ZN4CamX12IQInterface220IQSetHardwareVersionEjj");
	h->fn_get_num_triggers = (uint32_t (*)(void))bionic_elf_sym(
	    h->mod, "_ZN4CamX12IQInterface214GetNumTriggersEv");
	h->fn_get_trigger_name = (const char *(*)(int))bionic_elf_sym(
	    h->mod, "_ZN4CamX12IQInterface218GetEnumTriggerNameEi");
	h->fn_update_trigger = (void (*)(float *, uint64_t[2], int, float))bionic_elf_sym(
	    h->mod, "_ZN4CamX12IQInterface223UpdateMasterTriggerDataEPfRNS_21EnumTriggerMaskStructE11EnumTriggerf");
	h->fn_acquire_mod = (const cam3ad_iq2_ops_t *(*)(int))bionic_elf_sym(
	    h->mod, "_ZN4CamX12IQInterface222AcquireModuleInterfaceENS_22IQInterface2ModuleTypeE");

	if (!h->fn_set_hw_ver || !h->fn_acquire_mod) {
		return -3;
	}

	int rc_ver = h->fn_set_hw_ver(CAM3AD_HWLIQ_TITAN980_ISP_VER, 0u);
	h->num_triggers = h->fn_get_num_triggers ? h->fn_get_num_triggers() : CAM3AD_HWLIQ_NUM_TRIGGERS;
	if (rc_ver == 0) {
		fprintf(stderr, "cam3ad_hwliq: IQSetHardwareVersion(0x%08x, 0) returned 0\n",
		    CAM3AD_HWLIQ_TITAN980_ISP_VER);
		return -4;
	}

	for (int i = 0; i < 7; i++) {
		h->ltm203_luts[i] = calloc(1, k_ltm203_lut_bytes[i]);
		if (h->ltm203_luts[i] == NULL) {
			cam3ad_hwliq_destroy(h);
			return -5;
		}
	}
	h->anr142_pass_reg  = calloc(1, 0x1000u); /* in+0xc8:  >= 0x99c per pass */
	h->anr142_out_reg   = calloc(1, 0x1000u); /* out+0x00: >= 0x1e0 per pass (no aliasing with in+0xc8) */
	h->anr142_aux_reg   = calloc(1, 0x0400u); /* out+0x08: >= 0x3f0 aux reg buffer */
	h->anr142_aux_data  = calloc(1, 0x2000u); /* in+0x1b8: >= 0x57c per pass aux input scratch */
	h->anr142_meta_buf  = calloc(1, 0x2000u); /* in+0xe0:  >= 0x1110 B (0xfadbc reads +0x1108/+0x110c!) */
	h->anr142_pass_stat = calloc(1, 0x0100u); /* in+0xa8:  >= 0x00e0 B (0xf9ca4 zeros 0xe0B, 0x16c6d0 cbz!) */
	h->anr142_img_dim[0] = 4096u;
	h->anr142_img_dim[1] = 3072u;
	if (h->anr142_pass_reg == NULL || h->anr142_out_reg == NULL ||
	    h->anr142_aux_reg == NULL || h->anr142_aux_data == NULL ||
	    h->anr142_meta_buf == NULL || h->anr142_pass_stat == NULL) {
		cam3ad_hwliq_destroy(h);
		return -5;
	}

	for (uint32_t i = 0u; i < CAM3AD_HWLIQ_SLOT_COUNT; i++) {
		init_one_slot(h, chromatix_pp, &k_hwliq_layouts[i]);
	}

	h->ready = (h->slots[CAM3AD_HWLIQ_SLOT_CC141].ready &&
	            h->slots[CAM3AD_HWLIQ_SLOT_SWTMC201].ready);
	fprintf(stderr, "cam3ad_hwliq: Titan980 (0x%08x) triggers=%u ready_mask=0x%02x "
	    "(cc141=%d cc131=%d swtmc201=%d ltm203=%d gtm133=%d anr142=%d asf352=%d)\n",
	    CAM3AD_HWLIQ_TITAN980_ISP_VER, h->num_triggers, h->ready_mask,
	    h->slots[0].ready ? 1 : 0, h->slots[1].ready ? 1 : 0, h->slots[2].ready ? 1 : 0,
	    h->slots[3].ready ? 1 : 0, h->slots[4].ready ? 1 : 0, h->slots[5].ready ? 1 : 0,
	    h->slots[6].ready ? 1 : 0);
	fflush(stderr);
	return h->ready ? 0 : -6;
}

void
cam3ad_hwliq_destroy(cam3ad_hwliq_ctx_t *h)
{
	if (h == NULL) return;
	for (uint32_t i = 0u; i < CAM3AD_HWLIQ_SLOT_COUNT; i++) {
		free(h->slots[i].in_buf);
		free(h->slots[i].interp_buf);
		free(h->slots[i].out_buf);
		free(h->slots[i].aux_buf);
		h->slots[i].in_buf = NULL;
		h->slots[i].interp_buf = NULL;
		h->slots[i].out_buf = NULL;
		h->slots[i].aux_buf = NULL;
		h->slots[i].aux_alloc_size = 0u;
		h->slots[i].ready = false;
	}
	for (int i = 0; i < 7; i++) {
		free(h->ltm203_luts[i]);
		h->ltm203_luts[i] = NULL;
	}
	free(h->anr142_pass_reg);
	free(h->anr142_out_reg);
	free(h->anr142_aux_reg);
	free(h->anr142_aux_data);
	free(h->anr142_meta_buf);
	free(h->anr142_pass_stat);
	h->anr142_pass_reg = NULL;
	h->anr142_out_reg = NULL;
	h->anr142_aux_reg = NULL;
	h->anr142_aux_data = NULL;
	h->anr142_meta_buf = NULL;
	h->anr142_pass_stat = NULL;
	h->ready = false;
	h->ready_mask = 0u;
}

int
cam3ad_hwliq_eval(cam3ad_hwliq_ctx_t *h, const cam3ad_hwliq_eval_in_t *in, cam3ad_hwliq_eval_out_t *out)
{
	if (h == NULL || !h->ready || in == NULL || out == NULL) return -1;
	memset(out, 0, sizeof(*out));
	for (uint32_t i = 0u; i < CAM3AD_HWLIQ_SLOT_COUNT; i++) {
		out->mod_rc[i] = -1;
	}

	float master[CAM3AD_HWLIQ_NUM_TRIGGERS];
	uint64_t mask[2];
	cam3ad_hwliq_pack_triggers(in, master, mask);

	/* Also run Stock UpdateMasterTriggerData on primary triggers if symbol is present */
	if (h->fn_update_trigger != NULL) {
		uint64_t stock_mask[2] = { 0ULL, 0ULL };
		h->fn_update_trigger(master, stock_mask, CAM3AD_TRIG_LUX_IDX,        master[CAM3AD_TRIG_LUX_IDX]);
		h->fn_update_trigger(master, stock_mask, CAM3AD_TRIG_GAIN,           master[CAM3AD_TRIG_GAIN]);
		h->fn_update_trigger(master, stock_mask, CAM3AD_TRIG_DRC_GAIN,       master[CAM3AD_TRIG_DRC_GAIN]);
		h->fn_update_trigger(master, stock_mask, CAM3AD_TRIG_EFFECTIVE_GAIN, master[CAM3AD_TRIG_EFFECTIVE_GAIN]);
		h->fn_update_trigger(master, stock_mask, CAM3AD_TRIG_CCT,            master[CAM3AD_TRIG_CCT]);
		h->fn_update_trigger(master, stock_mask, CAM3AD_TRIG_LED_IDX,        master[CAM3AD_TRIG_LED_IDX]);
		h->fn_update_trigger(master, stock_mask, CAM3AD_TRIG_LED_SENSITIVITY, master[CAM3AD_TRIG_LED_SENSITIVITY]);
	}

	int ok_cnt = 0;

	/* ---- 1. cc141 (IPE Color Correction 3x3 CCM — pChromatix@+0x08, aux_desc@+0x68) ---- */
	cam3ad_hwliq_slot_t *s_cc14 = &h->slots[CAM3AD_HWLIQ_SLOT_CC141];
	if (s_cc14->ready) {
		memset(s_cc14->in_buf, 0, s_cc14->in_size);
		memset(s_cc14->interp_buf, 0, s_cc14->interp_size);
		memset(s_cc14->out_buf, 0, s_cc14->out_size);
		memset(s_cc14->aux_buf, 0, s_cc14->aux_alloc_size);
		hwliq_wr_ptr(s_cc14->in_buf, 0x08u, s_cc14->pChromatix);
		hwliq_wr_u32(s_cc14->in_buf, 0x34u, 5u); /* ColorSpace=5 (native RGB, skip extra CSC multiply @0x7c7b8) */
		hwliq_wr_u32(s_cc14->in_buf, 0x40u, 1u); /* passEnable = 1 */
		(void)cam3ad_hwliq_fill_aux_desc(CAM3AD_HWLIQ_SLOT_CC141,
		    s_cc14->in_buf, s_cc14->in_size, s_cc14->aux_buf, &s_cc14->query);

		cam3ad_iq2_calc_req_t req = {
			.pInputData        = s_cc14->in_buf,
			.inputDataSize     = s_cc14->in_size,
			.pInterpScratch    = s_cc14->interp_buf,
			.interpScratchSize = s_cc14->interp_size,
			.pOutHWSetting     = s_cc14->out_buf,
			.outHWSettingSize  = s_cc14->out_size,
			.pMasterTrigger    = master,
			.pTriggerVec       = &s_cc14->trig_vec,
		};
		int rc = s_cc14->ops->calculate(&req);
		out->mod_rc[CAM3AD_HWLIQ_SLOT_CC141] = rc;
		if (rc == 0) {
			memcpy(out->cc141_ccm,    s_cc14->interp_buf + 0x00u, sizeof(out->cc141_ccm));
			memcpy(out->cc141_offset, s_cc14->interp_buf + 0x24u, sizeof(out->cc141_offset));
			memcpy(&out->cc141_hw_en,   s_cc14->out_buf + 0x00u, 2);
			memcpy(out->cc141_hw_c,     s_cc14->out_buf + 0x02u, sizeof(out->cc141_hw_c));
			memcpy(&out->cc141_qfactor, s_cc14->out_buf + 0x1au, 2);
			bool finite_ok = true;
			for (int i = 0; i < 9; i++) {
				if (!isfinite(out->cc141_ccm[i])) finite_ok = false;
			}
			if (finite_ok && fabsf(out->cc141_ccm[0]) > 0.1f) {
				out->cc141_ok = true;
				ok_cnt++;
			}
		}
	}

	/* ---- 2. cc131 (OFE Color Correction — pChromatix@+0x08, aux_desc@+0x48) ---- */
	cam3ad_hwliq_slot_t *s_cc13 = &h->slots[CAM3AD_HWLIQ_SLOT_CC131];
	if (s_cc13->ready) {
		memset(s_cc13->in_buf, 0, s_cc13->in_size);
		memset(s_cc13->interp_buf, 0, s_cc13->interp_size);
		memset(s_cc13->out_buf, 0, s_cc13->out_size);
		memset(s_cc13->aux_buf, 0, s_cc13->aux_alloc_size);
		hwliq_wr_ptr(s_cc13->in_buf, 0x08u, s_cc13->pChromatix);
		(void)cam3ad_hwliq_fill_aux_desc(CAM3AD_HWLIQ_SLOT_CC131,
		    s_cc13->in_buf, s_cc13->in_size, s_cc13->aux_buf, &s_cc13->query);
		cam3ad_iq2_calc_req_t req = {
			.pInputData        = s_cc13->in_buf,
			.inputDataSize     = s_cc13->in_size,
			.pInterpScratch    = s_cc13->interp_buf,
			.interpScratchSize = s_cc13->interp_size,
			.pOutHWSetting     = s_cc13->out_buf,
			.outHWSettingSize  = s_cc13->out_size,
			.pMasterTrigger    = master,
			.pTriggerVec       = &s_cc13->trig_vec,
		};
		int rc = s_cc13->ops->calculate(&req);
		out->mod_rc[CAM3AD_HWLIQ_SLOT_CC131] = rc;
		if (rc == 0) {
			memcpy(out->cc131_ccm,   s_cc13->interp_buf + 0x00u, sizeof(out->cc131_ccm));
			memcpy(&out->cc131_hw_en, s_cc13->out_buf + 0x00u, 2);
			out->cc131_ok = true;
			ok_cnt++;
		}
	}

	/* ---- 3. swtmc201 (TMC20 SW — 0x78B in_buf: pChromatix@+0x00, drc@+0x08, db@+0x14, aux@+0x60, out@+0x70) ---- */
	cam3ad_hwliq_slot_t *s_tmc = &h->slots[CAM3AD_HWLIQ_SLOT_SWTMC201];
	if (s_tmc->ready) {
		memset(s_tmc->in_buf, 0, s_tmc->in_size);
		memset(s_tmc->interp_buf, 0, s_tmc->interp_size);
		memset(s_tmc->out_buf, 0, s_tmc->out_size);
		memset(s_tmc->aux_buf, 0, s_tmc->aux_alloc_size);
		hwliq_wr_ptr(s_tmc->in_buf, 0x00u, s_tmc->pChromatix);
		cam3ad_hwliq_prepare_swtmc_in(s_tmc->in_buf, s_tmc->in_size,
		    master[CAM3AD_TRIG_DRC_GAIN], in->dark_boost);
		(void)cam3ad_hwliq_fill_aux_desc(CAM3AD_HWLIQ_SLOT_SWTMC201,
		    s_tmc->in_buf, s_tmc->in_size, s_tmc->aux_buf, &s_tmc->query);
		hwliq_wr_ptr(s_tmc->in_buf, 0x70u, s_tmc->out_buf);
		cam3ad_iq2_calc_req_t req = {
			.pInputData        = s_tmc->in_buf,
			.inputDataSize     = s_tmc->in_size,
			.pInterpScratch    = s_tmc->interp_buf,
			.interpScratchSize = s_tmc->interp_size,
			.pOutHWSetting     = NULL,
			.outHWSettingSize  = 0u,
			.pMasterTrigger    = master,
			.pTriggerVec       = &s_tmc->trig_vec,
		};
		int rc = s_tmc->ops->calculate(&req);
		out->mod_rc[CAM3AD_HWLIQ_SLOT_SWTMC201] = rc;
		if (rc == 0) {
			size_t out_scan = (s_tmc->out_size < 0x140cu) ? s_tmc->out_size : 0x140cu;
			size_t itp_scan = (s_tmc->interp_size < 0x017cu) ? s_tmc->interp_size : 0x017cu;
			uint32_t out_nz = count_nonzero_u32(s_tmc->out_buf, out_scan);
			uint32_t itp_nz = count_nonzero_u32(s_tmc->interp_buf, itp_scan);
			out->swtmc201_nonzero_words = out_nz + itp_nz;
			memcpy(out->swtmc201_sample,
			    (out_nz > 0u) ? s_tmc->out_buf : s_tmc->interp_buf,
			    sizeof(out->swtmc201_sample));
			if (out->swtmc201_nonzero_words > 0u) {
				out->swtmc201_ok = true;
				ok_cnt++;
			}
		}
	}

	/* ---- 4. gtm133 (IPE Global Tone Mapping — pChromatix@+0x08, pOutTmc@+0x20, ver@+0x30, mode@+0x34, aux@+0x60) ---- */
	cam3ad_hwliq_slot_t *s_gtm = &h->slots[CAM3AD_HWLIQ_SLOT_GTM133];
	if (s_gtm->ready) {
		memset(s_gtm->in_buf, 0, s_gtm->in_size);
		memset(s_gtm->interp_buf, 0, s_gtm->interp_size);
		memset(s_gtm->out_buf, 0, s_gtm->out_size);
		memset(s_gtm->aux_buf, 0, s_gtm->aux_alloc_size);
		hwliq_wr_ptr(s_gtm->in_buf, 0x08u, s_gtm->pChromatix);
		out->gtm133_tmc_wired = cam3ad_hwliq_prepare_gtm_in(s_gtm->in_buf, s_gtm->in_size,
		    out->swtmc201_ok ? s_tmc->out_buf : NULL,
		    out->swtmc201_ok ? s_tmc->out_size : 0u);
		(void)cam3ad_hwliq_fill_aux_desc(CAM3AD_HWLIQ_SLOT_GTM133,
		    s_gtm->in_buf, s_gtm->in_size, s_gtm->aux_buf, &s_gtm->query);
		cam3ad_iq2_calc_req_t req = {
			.pInputData        = s_gtm->in_buf,
			.inputDataSize     = s_gtm->in_size,
			.pInterpScratch    = s_gtm->interp_buf,
			.interpScratchSize = s_gtm->interp_size,
			.pOutHWSetting     = s_gtm->out_buf,
			.outHWSettingSize  = s_gtm->out_size,
			.pMasterTrigger    = master,
			.pTriggerVec       = &s_gtm->trig_vec,
		};
		int rc = s_gtm->ops->calculate(&req);
		out->mod_rc[CAM3AD_HWLIQ_SLOT_GTM133] = rc;
		if (rc == 0) {
			out->gtm133_nonzero_words = count_nonzero_u32(s_gtm->out_buf, s_gtm->out_size);
			out->gtm133_ok = true;
			ok_cnt++;
		}
	}

	/* ---- 5. ltm203 (IPE Local Tone Mapping — pChromatix@+0x418, pOutTmc@+0x550, aux@+0x6c0, 7 LUT ptrs) ---- */
	cam3ad_hwliq_slot_t *s_ltm = &h->slots[CAM3AD_HWLIQ_SLOT_LTM203];
	if (s_ltm->ready) {
		memset(s_ltm->in_buf, 0, s_ltm->in_size);
		memset(s_ltm->interp_buf, 0, s_ltm->interp_size);
		memset(s_ltm->out_buf, 0, s_ltm->out_size);
		memset(s_ltm->aux_buf, 0, s_ltm->aux_alloc_size);
		hwliq_wr_ptr(s_ltm->in_buf, 0x418u, s_ltm->pChromatix);
		out->ltm203_tmc_wired = cam3ad_hwliq_prepare_ltm_in(s_ltm->in_buf, s_ltm->in_size,
		    out->swtmc201_ok ? s_tmc->out_buf : NULL,
		    out->swtmc201_ok ? s_tmc->out_size : 0u,
		    master[CAM3AD_TRIG_DRC_GAIN], in->img_w, in->img_h);
		if (out->swtmc201_ok && s_tmc->out_buf != NULL && s_tmc->out_size >= 0x18u) {
			memcpy(&out->ltm203_tmc_mask, s_tmc->out_buf + 0x10u, 4u);
		}
		(void)cam3ad_hwliq_fill_aux_desc(CAM3AD_HWLIQ_SLOT_LTM203,
		    s_ltm->in_buf, s_ltm->in_size, s_ltm->aux_buf, &s_ltm->query);
		for (int i = 0; i < 7; i++) {
			memset(h->ltm203_luts[i], 0, k_ltm203_lut_bytes[i]);
			hwliq_wr_ptr(s_ltm->out_buf, k_ltm203_lut_ptr_off[i], h->ltm203_luts[i]);
			hwliq_wr_u16(s_ltm->out_buf, k_ltm203_lut_cnt_off[i], k_ltm203_lut_counts[i]);
		}
		cam3ad_iq2_calc_req_t req = {
			.pInputData        = s_ltm->in_buf,
			.inputDataSize     = s_ltm->in_size,
			.pInterpScratch    = s_ltm->interp_buf,
			.interpScratchSize = s_ltm->interp_size,
			.pOutHWSetting     = s_ltm->out_buf,
			.outHWSettingSize  = s_ltm->out_size,
			.pMasterTrigger    = master,
			.pTriggerVec       = &s_ltm->trig_vec,
		};
		int rc = s_ltm->ops->calculate(&req);
		out->mod_rc[CAM3AD_HWLIQ_SLOT_LTM203] = rc;
		if (rc == 0) {
			out->ltm203_nonzero_words = count_nonzero_u32(s_ltm->out_buf, s_ltm->out_size);
			uint32_t lut_nz = 0u;
			for (int i = 0; i < 7; i++) {
				lut_nz += count_nonzero_u32(h->ltm203_luts[i], k_ltm203_lut_bytes[i]);
			}
			out->ltm203_lut_nonzero = lut_nz;
			out->ltm203_ok = true;
			ok_cnt++;
		}
	}

	/* ---- 6. anr142 (IPE ANR — pChromatix@+0x08, numPasses@+0x50=1, img_dim@+0x78, stat@+0xa8, meta@+0xe0, aux@+0x1e8) ---- */
	cam3ad_hwliq_slot_t *s_anr = &h->slots[CAM3AD_HWLIQ_SLOT_ANR142];
	if (s_anr->ready) {
		memset(s_anr->in_buf, 0, s_anr->in_size);
		memset(s_anr->interp_buf, 0, s_anr->interp_size);
		memset(s_anr->out_buf, 0, s_anr->out_size);
		memset(s_anr->aux_buf, 0, s_anr->aux_alloc_size);
		memset(h->anr142_pass_reg,  0, 0x1000u);
		memset(h->anr142_out_reg,   0, 0x1000u);
		memset(h->anr142_aux_reg,   0, 0x0400u);
		memset(h->anr142_aux_data,  0, 0x2000u);
		memset(h->anr142_meta_buf,  0, 0x2000u);
		memset(h->anr142_pass_stat, 0, 0x0100u);
		h->anr142_img_dim[0] = (in->img_w > 0u) ? in->img_w : 4096u;
		h->anr142_img_dim[1] = (in->img_h > 0u) ? in->img_h : 3072u;

		hwliq_wr_ptr(s_anr->in_buf,  0x008u, s_anr->pChromatix);
		hwliq_wr_u32(s_anr->in_buf,  0x050u, 1u); /* numPasses = 1 (verified @0xf9984/@0xfd1dc) */
		hwliq_wr_ptr(s_anr->in_buf,  0x078u, h->anr142_img_dim); /* deref @0xf9c6c: ldp w28,w23,[x25] */
		hwliq_wr_ptr(s_anr->in_buf,  0x0a8u, h->anr142_pass_stat); /* required non-NULL @0x16c6d0, zeroed 0xe0B @0xf9ca4 */
		hwliq_wr_u32(s_anr->in_buf,  0x0b0u, CAM3AD_HWLIQ_TITAN980_ISP_VER); /* Titan 980 hwVer @0xf9dd0 */
		hwliq_wr_ptr(s_anr->in_buf,  0x0c8u, h->anr142_pass_reg);
		hwliq_wr_ptr(s_anr->in_buf,  0x0e0u, h->anr142_meta_buf); /* deref @0xfadbc: ldr w8,[x22,#0x1108] */
		hwliq_wr_u32(s_anr->in_buf,  0x1b0u, 1u); /* enable = 1 */
		hwliq_wr_ptr(s_anr->in_buf,  0x1b8u, h->anr142_aux_data);
		(void)cam3ad_hwliq_fill_aux_desc(CAM3AD_HWLIQ_SLOT_ANR142,
		    s_anr->in_buf, s_anr->in_size, s_anr->aux_buf, &s_anr->query);
		hwliq_wr_ptr(s_anr->out_buf, 0x000u, h->anr142_out_reg); /* separate from in+0xc8! */
		hwliq_wr_ptr(s_anr->out_buf, 0x008u, h->anr142_aux_reg);

		cam3ad_iq2_calc_req_t req = {
			.pInputData        = s_anr->in_buf,
			.inputDataSize     = s_anr->in_size,
			.pInterpScratch    = s_anr->interp_buf,
			.interpScratchSize = s_anr->interp_size,
			.pOutHWSetting     = s_anr->out_buf,
			.outHWSettingSize  = s_anr->out_size,
			.pMasterTrigger    = master,
			.pTriggerVec       = &s_anr->trig_vec,
		};
		int rc = s_anr->ops->calculate(&req);
		out->mod_rc[CAM3AD_HWLIQ_SLOT_ANR142] = rc;
		if (rc == 0) {
			out->anr142_nonzero_words =
			    count_nonzero_u32(h->anr142_out_reg, 0x1000u) +
			    count_nonzero_u32(h->anr142_pass_reg, 0x099cu) +
			    count_nonzero_u32(h->anr142_aux_reg, 0x03f0u);
			out->anr142_ok = true;
			ok_cnt++;
		}
	}

	/* ---- 7. asf352 (IPE Adaptive Spatial Filter — pChromatix@+0x08, aux_desc@+0xa8) ---- */
	cam3ad_hwliq_slot_t *s_asf = &h->slots[CAM3AD_HWLIQ_SLOT_ASF352];
	if (s_asf->ready) {
		memset(s_asf->in_buf, 0, s_asf->in_size);
		memset(s_asf->interp_buf, 0, s_asf->interp_size);
		memset(s_asf->out_buf, 0, s_asf->out_size);
		memset(s_asf->aux_buf, 0, s_asf->aux_alloc_size);
		hwliq_wr_ptr(s_asf->in_buf, 0x08u, s_asf->pChromatix);
		(void)cam3ad_hwliq_fill_aux_desc(CAM3AD_HWLIQ_SLOT_ASF352,
		    s_asf->in_buf, s_asf->in_size, s_asf->aux_buf, &s_asf->query);
		cam3ad_iq2_calc_req_t req = {
			.pInputData        = s_asf->in_buf,
			.inputDataSize     = s_asf->in_size,
			.pInterpScratch    = s_asf->interp_buf,
			.interpScratchSize = s_asf->interp_size,
			.pOutHWSetting     = s_asf->out_buf,
			.outHWSettingSize  = s_asf->out_size,
			.pMasterTrigger    = master,
			.pTriggerVec       = &s_asf->trig_vec,
		};
		int rc = s_asf->ops->calculate(&req);
		out->mod_rc[CAM3AD_HWLIQ_SLOT_ASF352] = rc;
		if (rc == 0) {
			out->asf352_nonzero_words = count_nonzero_u32(s_asf->out_buf, s_asf->out_size);
			out->asf352_ok = true;
			ok_cnt++;
		}
	}

	return ok_cnt;
}

bool
cam3ad_hwliq_eval_cc141_fast(cam3ad_hwliq_ctx_t *h, float lux_index, float cct, bool flash_on,
    float out_ccm[9])
{
	if (h == NULL || !h->ready || out_ccm == NULL) return false;
	cam3ad_hwliq_slot_t *s_cc14 = &h->slots[CAM3AD_HWLIQ_SLOT_CC141];
	if (!s_cc14->ready) return false;

	cam3ad_hwliq_eval_in_t in;
	memset(&in, 0, sizeof(in));
	in.lux_index = lux_index;
	in.gain = 1.0f;
	in.drc_gain = 1.0f;
	in.cct = cct;
	in.total_scale_ratio = 1.0f;
	in.flash_on = flash_on;
	in.led_sensitivity = flash_on ? 1.0f : 0.0f;
	in.led_idx = flash_on ? 1u : 0u;
	in.img_w = 4096u;
	in.img_h = 3072u;

	float master[CAM3AD_HWLIQ_NUM_TRIGGERS];
	uint64_t mask[2];
	cam3ad_hwliq_pack_triggers(&in, master, mask);
	if (h->fn_update_trigger != NULL) {
		uint64_t stock_mask[2] = { 0ULL, 0ULL };
		h->fn_update_trigger(master, stock_mask, CAM3AD_TRIG_LUX_IDX, master[CAM3AD_TRIG_LUX_IDX]);
		h->fn_update_trigger(master, stock_mask, CAM3AD_TRIG_CCT,     master[CAM3AD_TRIG_CCT]);
		h->fn_update_trigger(master, stock_mask, CAM3AD_TRIG_LED_IDX, master[CAM3AD_TRIG_LED_IDX]);
		h->fn_update_trigger(master, stock_mask, CAM3AD_TRIG_LED_SENSITIVITY, master[CAM3AD_TRIG_LED_SENSITIVITY]);
	}

	memset(s_cc14->in_buf, 0, s_cc14->in_size);
	memset(s_cc14->interp_buf, 0, s_cc14->interp_size);
	memset(s_cc14->out_buf, 0, s_cc14->out_size);
	memset(s_cc14->aux_buf, 0, s_cc14->aux_alloc_size);
	hwliq_wr_ptr(s_cc14->in_buf, 0x08u, s_cc14->pChromatix);
	hwliq_wr_u32(s_cc14->in_buf, 0x34u, 5u);
	hwliq_wr_u32(s_cc14->in_buf, 0x40u, 1u);
	(void)cam3ad_hwliq_fill_aux_desc(CAM3AD_HWLIQ_SLOT_CC141,
	    s_cc14->in_buf, s_cc14->in_size, s_cc14->aux_buf, &s_cc14->query);

	cam3ad_iq2_calc_req_t req = {
		.pInputData        = s_cc14->in_buf,
		.inputDataSize     = s_cc14->in_size,
		.pInterpScratch    = s_cc14->interp_buf,
		.interpScratchSize = s_cc14->interp_size,
		.pOutHWSetting     = s_cc14->out_buf,
		.outHWSettingSize  = s_cc14->out_size,
		.pMasterTrigger    = master,
		.pTriggerVec       = &s_cc14->trig_vec,
	};
	if (s_cc14->ops->calculate(&req) != 0) {
		return false;
	}
	float ccm[9];
	memcpy(ccm, s_cc14->interp_buf + 0x00u, sizeof(ccm));
	for (int i = 0; i < 9; i++) {
		if (!isfinite(ccm[i]) || fabsf(ccm[i]) > 8.0f) {
			return false;
		}
	}
	if (fabsf(ccm[0]) <= 0.1f || fabsf(ccm[4]) <= 0.1f || fabsf(ccm[8]) <= 0.1f) {
		return false;
	}
	memcpy(out_ccm, ccm, sizeof(ccm));
	return true;
}

int
cam3ad_hwliq_selftest(cam3ad_hwliq_ctx_t *h, const cam3ad_cc14_table_t *cc14_ref)
{
	if (h == NULL || !h->ready) {
		fprintf(stderr, "CAM3AD_HWLIQ_SELFTEST_FAIL hwliq not ready\n");
		return 1;
	}

	static const struct {
		const char *label;
		cam3ad_hwliq_eval_in_t in;
	} cases[5] = {
		{ "indoor_seq769", { .lux_index = 347.1f, .gain =  2.5f, .drc_gain = 1.25f, .dark_boost = 1.15f, .cct = 5000.0f, .led_sensitivity = 0.0f, .total_scale_ratio = 1.0f, .led_idx = 0u, .img_w = 4096u, .img_h = 3072u, .flash_on = false } },
		{ "indoor_4000k",  { .lux_index = 300.0f, .gain =  4.0f, .drc_gain = 2.40f, .dark_boost = 1.50f, .cct = 4000.0f, .led_sensitivity = 0.0f, .total_scale_ratio = 1.0f, .led_idx = 0u, .img_w = 4096u, .img_h = 3072u, .flash_on = false } },
		{ "bright_day",    { .lux_index = 120.0f, .gain =  1.0f, .drc_gain = 1.00f, .dark_boost = 1.00f, .cct = 5500.0f, .led_sensitivity = 0.0f, .total_scale_ratio = 1.0f, .led_idx = 0u, .img_w = 4096u, .img_h = 3072u, .flash_on = false } },
		{ "lowlight",      { .lux_index = 450.0f, .gain = 18.0f, .drc_gain = 2.00f, .dark_boost = 1.60f, .cct = 3500.0f, .led_sensitivity = 0.0f, .total_scale_ratio = 1.0f, .led_idx = 0u, .img_w = 4096u, .img_h = 3072u, .flash_on = false } },
		{ "flash_indoor",  { .lux_index = 300.0f, .gain =  4.0f, .drc_gain = 1.25f, .dark_boost = 1.00f, .cct = 5000.0f, .led_sensitivity = 1.0f, .total_scale_ratio = 1.0f, .led_idx = 1u, .img_w = 4096u, .img_h = 3072u, .flash_on = true  } },
	};

	bool all_pass = true;
	float max_cc14_diff = 0.0f;

	for (int ci = 0; ci < 5; ci++) {
		cam3ad_hwliq_eval_out_t out;
		int ok_cnt = cam3ad_hwliq_eval(h, &cases[ci].in, &out);
		float diff = 0.0f;
		if (out.cc141_ok && cc14_ref != NULL && cc14_ref->loaded) {
			float ref_ccm[9];
			if (cam3ad_cc14_eval(cc14_ref, cases[ci].in.lux_index, cases[ci].in.cct,
			    cases[ci].in.flash_on, ref_ccm)) {
				for (int j = 0; j < 9; j++) {
					float d = fabsf(out.cc141_ccm[j] - ref_ccm[j]);
					if (d > diff) diff = d;
				}
				if (diff > max_cc14_diff) max_cc14_diff = diff;
			}
		}

		uint32_t mc0 = 0u, mc63 = 0u, ms0 = 0u, ms1 = 0u, gtm0 = 0u;
		uint32_t lnz[7] = { 0u, 0u, 0u, 0u, 0u, 0u, 0u };
		for (int li = 0; li < 7; li++) {
			if (h->ltm203_luts[li] != NULL) {
				lnz[li] = count_nonzero_u32(h->ltm203_luts[li], k_ltm203_lut_bytes[li]);
			}
		}
		if (h->ltm203_luts[3] != NULL) {
			memcpy(&mc0,  h->ltm203_luts[3] + 0u, 4);
			memcpy(&mc63, h->ltm203_luts[3] + 63u * 4u, 4);
		}
		if (h->ltm203_luts[4] != NULL) {
			memcpy(&ms0, h->ltm203_luts[4] + 0u, 4);
			memcpy(&ms1, h->ltm203_luts[4] + 4u, 4);
		}
		if (h->slots[CAM3AD_HWLIQ_SLOT_GTM133].out_buf != NULL) {
			memcpy(&gtm0, h->slots[CAM3AD_HWLIQ_SLOT_GTM133].out_buf + 0x1cu, 4);
		}

		printf("  [HWLIQ %s] ok=%d/7 cc141(ok=%d rc=%d en=%d q=%d diag=%.3f/%.3f/%.3f diff=%.4f) "
		    "cc131(ok=%d rc=%d) swtmc201(ok=%d rc=%d nz=%u) ltm203(ok=%d rc=%d nz=%u lut=%u[%u/%u/%u/%u/%u/%u/%u] tmc=%d(m=%#x) mc=%#x/%#x ms=%#x,%#x) "
		    "gtm133(ok=%d rc=%d nz=%u tmc=%d w0=%#x) anr142(ok=%d rc=%d nz=%u) asf352(ok=%d rc=%d nz=%u)\n",
		    cases[ci].label, ok_cnt,
		    out.cc141_ok ? 1 : 0, out.mod_rc[0], (int)out.cc141_hw_en, (int)out.cc141_qfactor,
		    out.cc141_ccm[0], out.cc141_ccm[4], out.cc141_ccm[8], diff,
		    out.cc131_ok ? 1 : 0, out.mod_rc[1],
		    out.swtmc201_ok ? 1 : 0, out.mod_rc[2], out.swtmc201_nonzero_words,
		    out.ltm203_ok ? 1 : 0, out.mod_rc[3], out.ltm203_nonzero_words, out.ltm203_lut_nonzero,
		    lnz[0], lnz[1], lnz[2], lnz[3], lnz[4], lnz[5], lnz[6],
		    out.ltm203_tmc_wired ? 1 : 0, out.ltm203_tmc_mask,
		    mc0, mc63, ms0, ms1,
		    out.gtm133_ok ? 1 : 0, out.mod_rc[4], out.gtm133_nonzero_words, out.gtm133_tmc_wired ? 1 : 0, gtm0,
		    out.anr142_ok ? 1 : 0, out.mod_rc[5], out.anr142_nonzero_words,
		    out.asf352_ok ? 1 : 0, out.mod_rc[6], out.asf352_nonzero_words);

		if (!out.cc141_ok || !out.swtmc201_ok) {
			all_pass = false;
		}
		if (!cases[ci].in.flash_on && cc14_ref != NULL && cc14_ref->loaded && diff > 0.05f) {
			all_pass = false;
		}
	}

	printf("%s ready_mask=0x%02x max_cc14_diff=%.4f triggers=%u\n",
	    all_pass ? "CAM3AD_HWLIQ_SELFTEST_PASS" : "CAM3AD_HWLIQ_SELFTEST_FAIL",
	    h->ready_mask, max_cc14_diff, h->num_triggers);
	fflush(stdout);
	return all_pass ? 0 : 2;
}

#endif /* !CAM3AD_HWLIQ_HOST_TEST */
