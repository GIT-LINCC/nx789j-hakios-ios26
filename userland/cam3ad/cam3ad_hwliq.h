// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * cam3ad_hwliq.h — Native Stock Qualcomm libhwliqinterface2.so IQ / NcLib Engine Bridge (N1a).
 *
 * Loads genuine RedMagic 10 Pro Android 15 libhwliqinterface2.so inside arm64 cam3ad via
 * bionic_elf_load(), sets Titan 980 / SM8750 hardware version (0x00090800), resolves parsed
 * Chromatix ParameterModule payloads from libcamxcoreutils.so TuningSetManager, and evaluates
 * live hardware ISP parameters (cc141, cc131, swtmc201, ltm203, gtm133, anr142, asf352) for
 * arbitrary (LuxIndex, Gain, ADRCGain, CCT, Flash) trigger points.
 *
 * Pure-C helpers (cam3ad_fp128_llround, cam3ad_hwliq_pack_triggers, cam3ad_hwliq_verify_abi_layout)
 * are host-testable under ASan+UBSan when compiled with -DCAM3AD_HWLIQ_HOST_TEST.
 */
#ifndef CAM3AD_HWLIQ_H
#define CAM3AD_HWLIQ_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "cam3ad_ccm.h"

#ifndef CAM3AD_HWLIQ_HOST_TEST
#include "bionic_elf.h"
#else
typedef struct bionic_elf_ctx bionic_elf_ctx_t;
typedef struct bionic_elf_module bionic_elf_module_t;
#endif

/* Verified SM8750 / Apollo / Titan 980 ISP version for IQSetHardwareVersion(ispVer, hwVer) */
#define CAM3AD_HWLIQ_TITAN980_ISP_VER  0x00090800u
#define CAM3AD_HWLIQ_NUM_TRIGGERS      104u
#define CAM3AD_HWLIQ_MAX_TRIG_VEC      64u

/* Verified CamX::IQInterface2ModuleType IDs (from AcquireModuleInterface jump table 0x381da) */
typedef enum {
	CAM3AD_IQ2_MOD_ANR142   = 2,   /* anr142_ipe_v2 (in=0x1f8, out=0x10 + pass/aux ptrs) */
	CAM3AD_IQ2_MOD_CC131    = 9,   /* cc13_ofe_v2   (in=0x68,  out=0x1c) */
	CAM3AD_IQ2_MOD_SWTMC201 = 29,  /* tmc20_sw_v2   (in=0x78, out_ptr@in+0x70 -> 0x1800 B) */
	CAM3AD_IQ2_MOD_CC141    = 44,  /* cc14_ipe_v2   (in=0x1b0, out=0xe8) */
	CAM3AD_IQ2_MOD_GTM133   = 60,  /* gtm133_ipe_v2 (in=0x70,  out=0xd0c) */
	CAM3AD_IQ2_MOD_LTM203   = 63,  /* ltm203_ipe_v2 (in=0x6d8, out=0x3d20 + 7 LUT ptrs) */
	CAM3AD_IQ2_MOD_ASF352   = 65,  /* asf352_ipe_v2 (in=0xb8,  out=0x1410) */
} cam3ad_iq2_mod_id_t;

/* Verified CamX EnumTrigger indices (0..103 from GetEnumTriggerName) */
typedef enum {
	CAM3AD_TRIG_LUX_IDX             = 0,
	CAM3AD_TRIG_GAIN                = 1,
	CAM3AD_TRIG_DRC_GAIN            = 2,
	CAM3AD_TRIG_EXP_TIME_RATIO      = 3,
	CAM3AD_TRIG_EXP_GAIN_RATIO      = 4,
	CAM3AD_TRIG_AEC_EXP_SENS_RATIO  = 5,
	CAM3AD_TRIG_CCT                 = 6,
	CAM3AD_TRIG_HDR_MODE            = 7,
	CAM3AD_TRIG_LENS_POSITION       = 8,
	CAM3AD_TRIG_LENS_ZOOM           = 9,
	CAM3AD_TRIG_LED_SENSITIVITY     = 10,
	CAM3AD_TRIG_IFE_SCALE_RATIO     = 11,
	CAM3AD_TRIG_EFFECTIVE_GAIN      = 12,
	CAM3AD_TRIG_PRE_NR_SCALE_RATIO  = 13,
	CAM3AD_TRIG_POST_NR_SCALE_RATIO = 14,
	CAM3AD_TRIG_SR_SCALE_RATIO      = 15,
	CAM3AD_TRIG_TOTAL_SCALE_RATIO   = 16,
	CAM3AD_TRIG_T2T3_SENS_RATIO     = 17,
	CAM3AD_TRIG_T1T2_SENS_RATIO     = 18,
	CAM3AD_TRIG_INSTANCE            = 19,
	CAM3AD_TRIG_COLOR_FORMAT        = 20,
	CAM3AD_TRIG_LED_IDX             = 21,
} cam3ad_iq2_trigger_idx_t;

/* 56-byte module function table returned by AcquireModuleInterface(mod_id) */
typedef struct {
	int (*get_input_size)(uint32_t *in_sz, uint32_t *out_sz);
	int (*slot1_noop)(void);
	int (*query_triggers)(const void *pChromatix, void *pStdVecI32, void *pQueryOut);
	int (*get_aux_size)(uint32_t *aux_sz);
	int (*calculate)(const void *pCalcReq);
	void *reserved[2];
} cam3ad_iq2_ops_t;

/* 32-byte QueryOut filled by ops->query_triggers() */
typedef struct {
	uint32_t scratchSize;
	uint32_t numLevels;
	uint32_t numTriggers;
	uint32_t auxSize;
	uint64_t trigMask[2];
} cam3ad_iq2_query_out_t;

/* 64-byte universal request struct passed in x0 to ops->calculate() */
typedef struct {
	void    *pInputData;
	uint32_t inputDataSize;
	uint32_t pad0;
	void    *pInterpScratch;
	uint32_t interpScratchSize;
	uint32_t pad1;
	void    *pOutHWSetting;
	uint32_t outHWSettingSize;
	uint32_t pad2;
	float   *pMasterTrigger;
	void    *pTriggerVec;
} cam3ad_iq2_calc_req_t;

/* 24-byte libc++ std::vector<int32_t> ABI layout */
typedef struct {
	int32_t *begin;
	int32_t *end;
	int32_t *cap;
} cam3ad_cxx_vec_i32_t;

_Static_assert(sizeof(cam3ad_iq2_ops_t)       == 56u, "cam3ad_iq2_ops_t must be 56 bytes");
_Static_assert(sizeof(cam3ad_iq2_query_out_t) == 32u, "cam3ad_iq2_query_out_t must be 32 bytes");
_Static_assert(sizeof(cam3ad_iq2_calc_req_t)  == 64u, "cam3ad_iq2_calc_req_t must be 64 bytes");
_Static_assert(sizeof(cam3ad_cxx_vec_i32_t)   == 24u, "cam3ad_cxx_vec_i32_t must be 24 bytes");
_Static_assert(offsetof(cam3ad_iq2_calc_req_t, inputDataSize)     == 0x08u, "inputDataSize @+0x08");
_Static_assert(offsetof(cam3ad_iq2_calc_req_t, pInterpScratch)    == 0x10u, "pInterpScratch @+0x10");
_Static_assert(offsetof(cam3ad_iq2_calc_req_t, pOutHWSetting)     == 0x20u, "pOutHWSetting @+0x20");
_Static_assert(offsetof(cam3ad_iq2_calc_req_t, outHWSettingSize)  == 0x28u, "outHWSettingSize @+0x28");
_Static_assert(offsetof(cam3ad_iq2_calc_req_t, pMasterTrigger)    == 0x30u, "pMasterTrigger @+0x30");
_Static_assert(offsetof(cam3ad_iq2_calc_req_t, pTriggerVec)       == 0x38u, "pTriggerVec @+0x38");

enum {
	CAM3AD_HWLIQ_SLOT_CC141    = 0,
	CAM3AD_HWLIQ_SLOT_CC131    = 1,
	CAM3AD_HWLIQ_SLOT_SWTMC201 = 2,
	CAM3AD_HWLIQ_SLOT_LTM203   = 3,
	CAM3AD_HWLIQ_SLOT_GTM133   = 4,
	CAM3AD_HWLIQ_SLOT_ANR142   = 5,
	CAM3AD_HWLIQ_SLOT_ASF352   = 6,
	CAM3AD_HWLIQ_SLOT_COUNT    = 7,
};

typedef struct {
	int         slot_idx;
	int         mod_id;
	const char *tuning_name;
	uint32_t    in_size;
	uint32_t    out_size;
	uint32_t    chromatix_off;
	uint32_t    aux_off;
	uint32_t    interp_stride;
	uint32_t    fallback_interp_sz;
	bool        out_in_input;
} cam3ad_hwliq_slot_layout_t;

typedef struct {
	int                     mod_id;
	const char             *tuning_name;
	const cam3ad_iq2_ops_t *ops;
	void                   *pChromatix;
	uint32_t                in_size;
	uint32_t                out_size;
	uint32_t                aux_size;
	uint32_t                aux_alloc_size;
	uint32_t                interp_size;
	cam3ad_iq2_query_out_t  query;
	uint8_t                *in_buf;
	uint8_t                *interp_buf;
	uint8_t                *out_buf;
	uint8_t                *aux_buf;
	int32_t                 trig_storage[CAM3AD_HWLIQ_MAX_TRIG_VEC];
	cam3ad_cxx_vec_i32_t    trig_vec;
	bool                    ready;
} cam3ad_hwliq_slot_t;

typedef struct {
	bool                 ready;
	bionic_elf_module_t *mod;
	int                (*fn_set_hw_ver)(uint32_t isp_ver, uint32_t hw_ver);
	uint32_t           (*fn_get_num_triggers)(void);
	const char        *(*fn_get_trigger_name)(int idx);
	void               (*fn_update_trigger)(float *master, uint64_t mask[2], int trig, float val);
	const cam3ad_iq2_ops_t *(*fn_acquire_mod)(int mod_id);

	uint32_t             num_triggers;
	uint32_t             ready_mask; /* bit i => slots[i].ready */
	cam3ad_hwliq_slot_t  slots[CAM3AD_HWLIQ_SLOT_COUNT];

	/* Pre-allocated sub-buffers required by LTM203 (7 LUT ptrs) and ANR142 (pass/out/aux/meta/stat/dim) */
	uint8_t             *ltm203_luts[7];
	uint8_t             *anr142_pass_reg;
	uint8_t             *anr142_out_reg;
	uint8_t             *anr142_aux_reg;
	uint8_t             *anr142_aux_data;
	uint8_t             *anr142_meta_buf;  /* in+0xe0: >= 0x2000 B (0xfadbc reads [x22+0x1108/0x110c]) */
	uint8_t             *anr142_pass_stat; /* in+0xa8: >= 0x0100 B (0xf9ca4 zeros 0xe0B, 0x16c6d0 requires non-NULL) */
	uint32_t             anr142_img_dim[2];
} cam3ad_hwliq_ctx_t;

typedef struct {
	float    lux_index;
	float    gain;
	float    drc_gain;
	float    dark_boost;
	float    cct;
	float    led_sensitivity;
	float    total_scale_ratio;
	uint32_t led_idx;
	uint32_t img_w;
	uint32_t img_h;
	bool     flash_on;
} cam3ad_hwliq_eval_in_t;

typedef struct {
	bool     cc141_ok;
	bool     cc131_ok;
	bool     swtmc201_ok;
	bool     ltm203_ok;
	bool     gtm133_ok;
	bool     anr142_ok;
	bool     asf352_ok;

	float    cc141_ccm[9];
	float    cc141_offset[3];
	int16_t  cc141_hw_en;
	int16_t  cc141_qfactor;
	int16_t  cc141_hw_c[9];

	float    cc131_ccm[9];
	int16_t  cc131_hw_en;

	uint32_t swtmc201_nonzero_words;
	float    swtmc201_sample[4];
	uint32_t ltm203_nonzero_words;
	uint32_t ltm203_lut_nonzero;
	uint32_t ltm203_tmc_mask;
	bool     ltm203_tmc_wired;
	uint32_t gtm133_nonzero_words;
	bool     gtm133_tmc_wired;
	uint32_t anr142_nonzero_words;
	uint32_t asf352_nonzero_words;
	int      mod_rc[CAM3AD_HWLIQ_SLOT_COUNT];
} cam3ad_hwliq_eval_out_t;

/* Pure-C IEEE-754 binary128 (fp128) llroundl matching Android Bionic ARM64 ABI (q0 -> x0). */
long long cam3ad_fp128_llround(uint64_t lo, uint64_t hi);

/* Pure-C master trigger array packer (populates all 104 trigger slots + 128-bit mask). */
void cam3ad_hwliq_pack_triggers(const cam3ad_hwliq_eval_in_t *in,
    float master[CAM3AD_HWLIQ_NUM_TRIGGERS], uint64_t mask[2]);

/* Pure-C ABI layout sanity check (returns true iff all binary-verified struct layouts match). */
bool cam3ad_hwliq_verify_abi_layout(void);

/* Pure-C binary-verified 7-module layout query & InterpAuxDesc packer (host-testable). */
bool cam3ad_hwliq_get_slot_layout(uint32_t slot_idx, cam3ad_hwliq_slot_layout_t *out);
uint32_t cam3ad_hwliq_calc_aux_bytes(const cam3ad_iq2_query_out_t *query, uint32_t reported_aux_sz);
uint32_t cam3ad_hwliq_calc_interp_bytes(uint32_t slot_idx, const cam3ad_iq2_query_out_t *query,
    uint32_t reported_aux_sz);
bool cam3ad_hwliq_fill_aux_desc(uint32_t slot_idx, uint8_t *in_buf, uint32_t in_size,
    void *aux_buf, const cam3ad_iq2_query_out_t *query);

/*
 * Pure-C binary-verified SWTMC201 -> LTM203 input/handoff packers (host-testable):
 *   - cam3ad_hwliq_prepare_swtmc_in: populates drc_gain@+0x08 & dark_boost@+0x14
 *     (eliminates fdiv-by-0 at libhwliqinterface2.so @0xdf4d4).
 *   - cam3ad_hwliq_prepare_ltm_in: validates SWTMC201 knee points (+0x54/+0x70), ensures
 *     pOutTmc header (+0x10 valid_mask, +0x14 drc_gain), wires pOutTmc -> ltm_in+0x550, and
 *     populates pass/geometry/scale/fallback fields (+0x404/+0x420/+0x430/+0x440/+0x444/
 *     +0x57c/+0x58c/+0x6b0/+0x6b4/+0x6b8) verified @0x24bd48..0x24f7dc.
 */
void cam3ad_hwliq_prepare_swtmc_in(uint8_t *in_buf, uint32_t in_size,
    float drc_gain, float dark_boost);
bool cam3ad_hwliq_prepare_ltm_in(uint8_t *ltm_in, uint32_t ltm_in_size,
    uint8_t *tmc_out, uint32_t tmc_out_size, float drc_gain,
    uint32_t img_w, uint32_t img_h);
/* Binary-verified Stock libhwliqinterface2.so @0x213da0..0x214394 & IPEHWLGTM133P @0x262280..0x2622f0:
 * populates Titan 980 ispVer@+0x30 (0x00090800), mode@+0x34 (3u), and wires validated SWTMC201
 * pOutTmc -> gtm_in+0x20 when tmc_out+0x0c != 0 and GTM knees (+0x1c/+0x38) are finite & non-zero. */
bool cam3ad_hwliq_prepare_gtm_in(uint8_t *gtm_in, uint32_t gtm_in_size,
    const uint8_t *tmc_out, uint32_t tmc_out_size);

#ifndef CAM3AD_HWLIQ_HOST_TEST
/*
 * Register the 4 libhwliqinterface2.so shims (incl. fp128 llroundl), load libhwliqinterface2.so,
 * set Titan 980 HW version 0x00090800, and bind+parse all 7 core IQ modules from chromatix_pp.
 * Returns 0 on success (at least cc141 + swtmc201 ready), negative on error.
 */
int cam3ad_hwliq_init(cam3ad_hwliq_ctx_t *h, bionic_elf_ctx_t *elf, void *chromatix_pp);

void cam3ad_hwliq_destroy(cam3ad_hwliq_ctx_t *h);

/* Evaluate live Stock IQ modules for the supplied scene triggers. Returns count of succeeded modules. */
int cam3ad_hwliq_eval(cam3ad_hwliq_ctx_t *h, const cam3ad_hwliq_eval_in_t *in, cam3ad_hwliq_eval_out_t *out);

/* Fast single-module Stock cc141 evaluation for 30 Hz preview/3A loop (~0.15 ms, zero extra modules). */
bool cam3ad_hwliq_eval_cc141_fast(cam3ad_hwliq_ctx_t *h, float lux_index, float cct, bool flash_on,
    float out_ccm[9]);

/* Run multi-scene self-test (cross-checking live cc141 vs cc14_ref + verifying swtmc201/ltm203/anr142). */
int cam3ad_hwliq_selftest(cam3ad_hwliq_ctx_t *h, const cam3ad_cc14_table_t *cc14_ref);
#endif /* !CAM3AD_HWLIQ_HOST_TEST */

#endif /* CAM3AD_HWLIQ_H */
