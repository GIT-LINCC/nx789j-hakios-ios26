/*
 * cam3ad_ipehwl.h — Native Stock Qualcomm Titan 980 IPE680 HWL Packet Compiler (N2-IPE).
 *
 * Natively loads and drives genuine RedMagic 10 Pro Android 15 IPE680 vendor libraries inside
 * arm64 cam3ad via bionic_elf_load() + cam3ad_csl_shim:
 *   - libipebpsstriping.so       (SLv1.1080.5.01_2024_01_29_F: IPEStripingLibrary*)
 *   - com.qti.hwcfg.ipe.so       (ChiHwConfigEntry)
 *   - libcamxhwnodecontext.so    (HWNodeContext::GetNumberOfIPE / GetIPEHwCapability)
 *   - libcamxhwlipedriver.so     (IPEHWLInterfaceEntry @ 0x193250, IPEHWLib_9.0.980, Apollo980/Titan980)
 *
 * Integrates directly with cam3ad_csl_shim.h (SM8750 cam_packet + cam_patch_desc IOVA relocs +
 * cam3ad_csl_spectra_plan_t for /dev/redwood-spectra) and cam3ad_hwliq.h (live Stock IQ evaluation:
 * anr142, asf352, tf241, cc141, ica431, ltm203, gtm133) for both 1F still and 5F-MFNR
 * (m_AICameraMode = 0) hardware packet compilation.
 *
 * Pure-C helpers (ABI assertions, SM8750 IPE680 CONFIG_IO & FRAME_PROCESS packet compiler,
 * ICA431 float24 encoder, TF241 MFNR blend register generator, ImageFormatUtils::IsUHDResolution)
 * are host-testable under ASan+LSan+UBSan when compiled with -DCAM3AD_IPEHWL_HOST_TEST.
 *
 * BIONIC_ELF_MAX_MODS Capacity Audit:
 *   Base 3A+HWLIQ (9) + OFE (3) + SWReg (1) + IPE680 (4..5 incl. striping variant) = 17..18 slots
 *   (+2 for future N3 SWHME/libhme.so = 20 slots). Exceeds legacy BIONIC_ELF_MAX_MODS = 16;
 *   integration stage MUST raise BIONIC_ELF_MAX_MODS to >= 24 (recommended 32) in bionic_elf.h.
 */
#ifndef CAM3AD_IPEHWL_H
#define CAM3AD_IPEHWL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "cam3ad_csl_shim.h"
#include "cam3ad_hwliq.h"

#ifndef CAM3AD_IPEHWL_HOST_TEST
#include "bionic_elf.h"
#endif

/* Verified SM8750 / Titan 980 / Apollo 980 IPE680 hardware constants */
#define CAM3AD_IPE_TITAN980_HW_VER       0x00980100u /* libcamxhwnodecontext.so @ 0x5498 */
#define CAM3AD_IPE_TITAN980_CAM_VER      0x00090800u /* CSLCameraVersion / IQSetHardwareVersion */
#define CAM3AD_IPE_TITAN980_BASE_ADDR    0x00042000u /* ipe0@0x0ac42000 (nx789j_spectra_private.h) */
#define CAM3AD_IPE_MAX_LINE_WIDTH        2048u       /* GetIPEHwCapability(0x00980100) @ 0x5df8 */
#define CAM3AD_IPE_CREATE_PARAMS_BYTES   376u        /* IPEHWLCreate memcpy size @ 0x171768 (0x178) */
#define CAM3AD_IPE_AI_CAMERA_MODE_OFF    0u          /* Standard non-AI 1F / 5F-MFNR pipeline */

/* Verified extra libhwliqinterface2.so IQInterface2ModuleType IDs (disassembled from libcamxhwlipedriver.so) */
#define CAM3AD_IQ2_MOD_ICA431_M1         37          /* 0x25: ica43_ipe_module1_v2 (@ 0x267ef0) */
#define CAM3AD_IQ2_MOD_ICA431_M2         38          /* 0x26: ica43_ipe_module2_v2 (@ 0x267f00) */
#define CAM3AD_IQ2_MOD_TF241             57          /* 0x39: tf24_ipe_v2 (@ 0x2893ec) */

/* Titan 980 IPE680 multi-scale pass indices (4-pass MFNR pyramid) */
typedef enum {
	CAM3AD_IPE_PASS_FULL = 0,
	CAM3AD_IPE_PASS_DS4  = 1,
	CAM3AD_IPE_PASS_DS16 = 2,
	CAM3AD_IPE_PASS_DS64 = 3,
	CAM3AD_IPE_PASS_COUNT = 4,
} cam3ad_ipe_pass_id_t;

/* Titan 980 IPE680 pipeline operating mode */
typedef enum {
	CAM3AD_IPE_MODE_1F_STILL = 0, /* Single-frame photo (no temporal reference, TF bypassed) */
	CAM3AD_IPE_MODE_5F_MFNR  = 1, /* 5-frame MFNR (anchor + 4 ICA1-warped TF241 fusion frames) */
} cam3ad_ipe_mode_t;

/* Verified IPEHWLCreate input struct (88 B, disassembled @ 0x171730..0x1717d0) */
typedef struct {
	const char *pName;          /* +0x00 -> [this + 0x48] */
	void       *pHwContext;     /* +0x08 -> [this + 0x38] */
	uint32_t    hwVersion;      /* +0x10 -> [this + 0x40] (0x00980100u) */
	uint32_t    instanceId;     /* +0x14 -> [this + 0x1d8] */
	uint32_t    pad0;           /* +0x18 */
	uint32_t    hSession;       /* +0x1c -> [this + 0x1dc] */
	const void *pCreateParams;  /* +0x20 -> memcpy 376B (0x178) into [this + 0x50] */
	uint32_t    cfgBlock0[4];   /* +0x28..+0x37 -> [this + 0x0c] */
	uint32_t    cfgFlags;       /* +0x38 -> [this + 0x1c] */
	uint32_t    cfgBlock1[4];   /* +0x3c..+0x4b -> [this + 0x20] */
	uint32_t    cfgFlags2;      /* +0x4c -> [this + 0x30] */
	uint32_t    aiCameraMode;   /* +0x50 -> [this + 0x34] (m_AICameraMode = 0) */
	uint32_t    pad1;           /* +0x54 */
} cam3ad_ipe_create_in_t;

typedef struct {
	void *hDriver;  /* +0x00: 25,272B (0x62b8) IPEHWLayer* */
	void *reserved; /* +0x08 */
} cam3ad_ipe_create_out_t;

/*
 * Verified 72-byte 9-pointer C interface populated by libcamxhwlipedriver.so::IPEHWLInterfaceEntry
 * (disassembled @ 0x193250..0x193330 and 0x192cb0..0x193244).
 */
typedef struct {
	int32_t (*create)(const cam3ad_ipe_create_in_t *in, cam3ad_ipe_create_out_t *out); /* +0x00 (0x192cd0) */
	int32_t (*config_io)(void *hDriver, const void *cfgIn, void *cfgOut);              /* +0x08 (0x192f90) */
	int32_t (*activate)(void *hDriver);                                                /* +0x10 (0x192fb0) */
	int32_t (*process_request)(void *hDriver, const void *reqIn, void *reqOut);        /* +0x18 (0x192fc0) */
	int32_t (*request_done)(void *hDriver, uint64_t requestId);                        /* +0x20 (0x1930f0) */
	int32_t (*dump_scratch)(void *hDriver);                                            /* +0x28 (0x192fe0) */
	int32_t (*deactivate)(void *hDriver);                                              /* +0x30 (0x192ff0) */
	void    (*destroy)(void *hDriver);                                                 /* +0x38 (0x193210) */
	int32_t (*query_version)(void *hDriver, uint32_t strSize, char *outStr);           /* +0x40 (0x192cb0) */
} cam3ad_ipe_hwl_iface_t;

/* Verified libcamxhwnodecontext.so::IPEHWCapabilityInfo (@ 0x5df0) */
typedef struct {
	uint64_t maxLineWidth; /* +0x00: 2048 (0x800) for Titan 980 / IPE680 */
} cam3ad_ipe_hw_cap_info_t;

/* Verified com.qti.hwcfg.ipe.so::ChiHwConfigEntry output table (@ 0x14760) */
typedef struct {
	void *reserved0; /* +0x00: NULL */
	void *fn_entry1; /* +0x08: 0x124c0 */
	void *fn_entry2; /* +0x10: 0x12510 */
	void *fn_entry3; /* +0x18: 0x12490 */
} cam3ad_ipe_hwcfg_table_t;

/* Optional decoupled CSL/CDM callback table (NULL => binds directly to cam3ad_csl_shim.h) */
typedef struct {
	void    *user_ctx;
	int    (*acquire_device)(int32_t hSession, int32_t *phDevice, int32_t devIndex,
	    void *pRes, size_t numRes, void *pAttr, size_t numAttr, const char *pName);
	int    (*release_device)(int32_t hSession, int32_t hDevice);
	int    (*alloc_buf)(const char *pName, cam3ad_csl_buffer_info_t *pBufInfo,
	    size_t size, size_t alignment, uint32_t flags, const int32_t *phDevs, uint32_t numDevs);
	int    (*release_buf)(int32_t hBuffer);
	int    (*query_dev_caps)(int32_t hDevice, void *pCaps, size_t capsSize);
	int    (*submit)(int32_t hSession, int32_t hDevice, int32_t hPacketBuf,
	    uint64_t packetOffset, uint32_t flags);
} cam3ad_ipehwl_csl_ops_t;

/* CONFIG_IO request descriptor (1F or 5F-MFNR, m_AICameraMode = 0) */
typedef struct {
	cam3ad_ipe_mode_t mode;
	uint32_t          width;          /* e.g. 4096 */
	uint32_t          height;         /* e.g. 3072 */
	uint32_t          in_format;      /* e.g. 0x03 (NV12) or 0x0c (UBWC TP10) */
	uint32_t          out_format;     /* e.g. 0x03 (NV12) */
	uint32_t          num_passes;     /* 1 for 1F fast, 4 for Full+DS4+DS16+DS64 MFNR */
	uint32_t          ai_camera_mode; /* MUST be 0 (CAM3AD_IPE_AI_CAMERA_MODE_OFF) */
	uint32_t          max_line_width; /* 0 => auto 2048 from GetIPEHwCapability */
} cam3ad_ipe_config_io_req_t;

typedef struct {
	bool                      ok;
	int32_t                   h_device;
	uint32_t                  num_stripes;
	uint32_t                  num_passes;
	uint32_t                  max_line_width;
	uint32_t                  ai_camera_mode;
	uint32_t                  packet_bytes;
	cam3ad_csl_spectra_plan_t spectra_plan;
} cam3ad_ipe_config_io_out_t;

/* FRAME_PROCESS request descriptor (single frame or 1 of 5 MFNR frames) */
typedef struct {
	uint64_t               request_id;
	cam3ad_ipe_mode_t      mode;
	uint32_t               frame_idx;        /* 0 = anchor (or 1F), 1..4 = MFNR merge frames */
	uint32_t               total_frames;     /* 1 for 1F, 5 for 5F-MFNR */
	uint32_t               ai_camera_mode;   /* 0 = CAM3AD_IPE_AI_CAMERA_MODE_OFF */
	cam3ad_hwliq_eval_in_t scene;            /* Lux, Gain, ADRC, CCT, Flash, img_w, img_h */
	float                  ica1_homography[9]; /* Centered 3x3 homography from cam3ad_swreg (Identity for anchor/1F) */
	bool                   ica1_valid;
	int32_t                in_buf_handle;    /* Optional CSL handle (0 => auto temp buf) */
	int32_t                ref_buf_handle;   /* Optional MFNR reference handle (0 => auto temp buf) */
	int32_t                out_buf_handle;   /* Optional output handle (0 => auto temp buf) */
} cam3ad_ipe_frame_req_t;

typedef struct {
	bool                      ok;
	uint64_t                  request_id;
	uint32_t                  base_addr;        /* 0x00042000 (Titan 980 IPE0) */
	uint32_t                  num_stripes;
	uint32_t                  num_passes;
	uint32_t                  cdm_bytes;
	uint32_t                  dmi_blob_count;
	uint32_t                  dmi_total_bytes;
	uint32_t                  reloc_count;
	uint32_t                  hwliq_modules_ok;
	bool                      tf241_active;     /* true on MFNR merge frames (frame_idx > 0) */
	bool                      ica431_active;    /* true when ICA1 matrix encoded */
	uint32_t                  ica431_f24[9];    /* Encoded Titan 980 ICA1 24-bit float24 words */
	uint32_t                  tf241_blend_q8;   /* Computed temporal fusion weight Q8 (0..255) */
	cam3ad_csl_spectra_plan_t spectra_plan;
	char                      driver_version[64];
} cam3ad_ipe_frame_out_t;

/* Extra live IQ2 slots acquired by IPE680 beyond cam3ad_hwliq's base 7 modules */
typedef struct {
	const cam3ad_iq2_ops_t *tf241_ops;
	const cam3ad_iq2_ops_t *ica431_m1_ops;
	const cam3ad_iq2_ops_t *ica431_m2_ops;
	uint32_t                tf241_in_sz;
	uint32_t                tf241_out_sz;
	uint32_t                ica431_in_sz;
	uint32_t                ica431_out_sz;
	bool                    tf241_ready;
	bool                    ica431_ready;
} cam3ad_ipe_extra_iq_t;

typedef struct {
	bool                     ready;
	bool                     shims_registered;
	bool                     configured;
	bool                     owns_csl_shim;
	int32_t                  h_session;
	int32_t                  h_device;
	uint32_t                 max_line_width;
	uint32_t                 num_ipes;
	cam3ad_ipe_config_io_req_t active_cfg;

	cam3ad_csl_shim_ctx_t   *csl_shim;
	cam3ad_ipehwl_csl_ops_t  csl_ops;

	bionic_elf_module_t     *mod_striping;
	bionic_elf_module_t     *mod_hwcfg;
	bionic_elf_module_t     *mod_node_ctx;
	bionic_elf_module_t     *mod_ipehwl;

	/* Resolved Stock symbols */
	void       (*fn_ipe_hwl_entry)(cam3ad_ipe_hwl_iface_t *out_iface);
	void       (*fn_hwcfg_entry)(cam3ad_ipe_hwcfg_table_t *out_tbl);
	const char *(*fn_striping_version)(void);
	int32_t    (*fn_striping_calc_scratch)(const void *cfg, uint32_t *out_sz, uint32_t flags);
	uint32_t   (*fn_get_num_ipe)(uint32_t csl_hw_ver);
	void       (*fn_get_ipe_hw_cap)(cam3ad_ipe_hw_cap_info_t *out_cap, uint32_t csl_hw_ver);

	/* Populated Stock interface tables & handles */
	cam3ad_ipe_hwl_iface_t   hwl_iface;
	cam3ad_ipe_hwcfg_table_t hwcfg_tbl;
	void                    *hwl_driver_handle;
	cam3ad_ipe_extra_iq_t    extra_iq;
	char                     striping_version[64];
	char                     driver_version[64];
} cam3ad_ipehwl_ctx_t;

/* Binary-verified ABI layout assertions */
_Static_assert(sizeof(cam3ad_ipe_hwl_iface_t)    == 72u, "IPEHWLInterfaceEntry table must be 72 B (9 ptrs)");
_Static_assert(offsetof(cam3ad_ipe_hwl_iface_t, create)          == 0x00u, "slot[0] create @+0x00");
_Static_assert(offsetof(cam3ad_ipe_hwl_iface_t, config_io)       == 0x08u, "slot[1] config_io @+0x08");
_Static_assert(offsetof(cam3ad_ipe_hwl_iface_t, activate)        == 0x10u, "slot[2] activate @+0x10");
_Static_assert(offsetof(cam3ad_ipe_hwl_iface_t, process_request) == 0x18u, "slot[3] process_request @+0x18");
_Static_assert(offsetof(cam3ad_ipe_hwl_iface_t, request_done)    == 0x20u, "slot[4] request_done @+0x20");
_Static_assert(offsetof(cam3ad_ipe_hwl_iface_t, dump_scratch)    == 0x28u, "slot[5] dump_scratch @+0x28");
_Static_assert(offsetof(cam3ad_ipe_hwl_iface_t, deactivate)      == 0x30u, "slot[6] deactivate @+0x30");
_Static_assert(offsetof(cam3ad_ipe_hwl_iface_t, destroy)         == 0x38u, "slot[7] destroy @+0x38");
_Static_assert(offsetof(cam3ad_ipe_hwl_iface_t, query_version)   == 0x40u, "slot[8] query_version @+0x40");
_Static_assert(sizeof(cam3ad_ipe_create_in_t)    == 88u, "cam3ad_ipe_create_in_t must be 88 B");
_Static_assert(offsetof(cam3ad_ipe_create_in_t, hwVersion)     == 0x10u, "hwVersion @+0x10");
_Static_assert(offsetof(cam3ad_ipe_create_in_t, hSession)      == 0x1cu, "hSession @+0x1c");
_Static_assert(offsetof(cam3ad_ipe_create_in_t, pCreateParams) == 0x20u, "pCreateParams @+0x20");
_Static_assert(offsetof(cam3ad_ipe_create_in_t, aiCameraMode)  == 0x50u, "aiCameraMode @+0x50");
_Static_assert(sizeof(cam3ad_ipe_create_out_t)   == 16u, "cam3ad_ipe_create_out_t must be 16 B");
_Static_assert(sizeof(cam3ad_ipe_hw_cap_info_t)  == 8u,  "cam3ad_ipe_hw_cap_info_t must be 8 B");
_Static_assert(sizeof(cam3ad_ipe_hwcfg_table_t)  == 32u, "cam3ad_ipe_hwcfg_table_t must be 32 B");

/* ---- Pure-C Host-Testable Core Functions ---- */

bool     cam3ad_ipehwl_verify_abi_layout(void);

/* Bit-exact CamX::ImageFormatUtils::IsUHDResolution(w, h) (disassembled @ 0x21220) */
bool     cam3ad_ipehwl_is_uhd_resolution(uint32_t width, uint32_t height);

/* Compute Titan 980 IPE680 horizontal stripe count for width given hardware maxLineWidth (2048). */
uint32_t cam3ad_ipehwl_calc_stripe_count(uint32_t width, uint32_t max_line_width);

/* Bit-exact Titan 980 ICA1 24-bit float24 encoder (1s + 7e bias-63 + 16m, h22 hardware implicit +1.0). */
uint32_t cam3ad_ipehwl_encode_ica_f24(float val);
void     cam3ad_ipehwl_encode_ica_matrix(const float h3x3[9], uint32_t out_f24[9]);

/* Compute TF241 temporal merge Q8 weight for MFNR frame_idx (0 => 0, 1..4 => gain-adaptive Q8). */
uint32_t cam3ad_ipehwl_compute_tf241_blend_q8(cam3ad_ipe_mode_t mode, uint32_t frame_idx,
    uint32_t total_frames, float gain);

/*
 * Phase N4 silicon-verified Titan 980 IPE680 TF241 7-pass recursive accumulation registers
 * (captured from RedMagic 10 Pro phaseA_mfnr_r0 p187..p207: 1/2 -> 1/3 -> 1/4 -> 1/5 saturation):
 *   - 0x0588c accum_cnt: 3, 5, 7, 9, 9, 9, 9
 *   - 0x059b0 res_alpha: 0xb300b300, 0x6b006b00, 0x24002400, 0, ...
 *   - 0x059bc blend_q8 : 0x82 (1/2), 0x56 (1/3), 0x41 (1/4), 0x34 (1/5 sat)
 *   - 0x05a18 eff_q7   : 0x0080 (1.0), 0x0102 (2.0), 0x0180 (3.0), 0x0203 (4.0)
 */
void     cam3ad_ipehwl_tf241_stock_regs(uint32_t frame_idx, uint32_t *accum_cnt_out,
    uint32_t *res_alpha_out, uint32_t *blend_q8_out, uint32_t *eff_q7_out);

/* Bind default cam3ad_ipehwl_csl_ops_t straight onto cam3ad_csl_shim.h functions. */
void     cam3ad_ipehwl_bind_csl_shim_ops(cam3ad_ipehwl_csl_ops_t *ops);

/*
 * Build & submit genuine SM8750 IPE680 CONFIG_IO cam_packet through active CSL ops / cam3ad_csl_shim.
 * Works both on device (with loaded Stock libs) and under ASan+LSan+UBSan host tests!
 */
int      cam3ad_ipehwl_config_io(cam3ad_ipehwl_ctx_t *ctx,
    const cam3ad_ipe_config_io_req_t *req, cam3ad_ipe_config_io_out_t *out);

/*
 * Compile & submit genuine SM8750 IPE680 FRAME_PROCESS cam_packet (1F or 5F-MFNR, m_AICameraMode=0)
 * combining live cam3ad_hwliq_eval_out_t (anr142/asf352/cc141/ltm203/gtm133/swtmc201) + TF241 +
 * ICA431 float24 homography + CDM/DMI/cam_patch_desc IOVA relocations through cam3ad_csl_shim.
 */
int      cam3ad_ipehwl_compile_frame_with_iq(cam3ad_ipehwl_ctx_t *ctx,
    const cam3ad_ipe_frame_req_t *req, const cam3ad_hwliq_eval_out_t *iq_or_null,
    const uint8_t *ltm_lut_or_null, uint32_t ltm_lut_bytes,
    const uint8_t *gtm_lut_or_null, uint32_t gtm_lut_bytes,
    cam3ad_ipe_frame_out_t *out);

#ifndef CAM3AD_IPEHWL_HOST_TEST
/*
 * Register all IPE680 shims into `elf` (invokes cam3ad_csl_shim_register(elf) + deduplicated
 * registration of OfflineLogger, CoredumpLogSystem, ImageFormatUtils::IsUHDResolution & helpers,
 * SettingsManager, ChiLog, frexp/frexpf, fp128 llroundl, etc.).
 */
int  cam3ad_ipehwl_register_shims(cam3ad_ipehwl_ctx_t *ctx, bionic_elf_ctx_t *elf,
    cam3ad_csl_shim_ctx_t *csl_shim_or_null, const cam3ad_ipehwl_csl_ops_t *csl_ops_or_null);

/*
 * Load libipebpsstriping.so, com.qti.hwcfg.ipe.so, libcamxhwnodecontext.so, libcamxhwlipedriver.so,
 * verify 0 unresolved symbols, query IPEHWLInterfaceEntry (9 ptrs), HWNodeContext::GetIPEHwCapability,
 * GetStripingLibraryVersion, ChiHwConfigEntry, and acquire TF241(57) + ICA431(37/38) from hwliq.
 */
int  cam3ad_ipehwl_init(cam3ad_ipehwl_ctx_t *ctx, bionic_elf_ctx_t *elf,
    cam3ad_hwliq_ctx_t *hwliq_or_null, cam3ad_csl_shim_ctx_t *csl_shim_or_null,
    const cam3ad_ipehwl_csl_ops_t *csl_ops_or_null);

void cam3ad_ipehwl_destroy(cam3ad_ipehwl_ctx_t *ctx);

/* High-level live frame compilation: evaluates cam3ad_hwliq then compiles & submits IPE680 packet. */
int  cam3ad_ipehwl_compile_frame(cam3ad_ipehwl_ctx_t *ctx, cam3ad_hwliq_ctx_t *hwliq,
    const cam3ad_ipe_frame_req_t *req, cam3ad_ipe_frame_out_t *out);

/* Standalone self-test covering CONFIG_IO + 1F still + 5F-MFNR (m_AICameraMode=0) with 0 leaks. */
int  cam3ad_ipehwl_selftest(cam3ad_ipehwl_ctx_t *ctx, cam3ad_hwliq_ctx_t *hwliq);
#endif /* !CAM3AD_IPEHWL_HOST_TEST */

#endif /* CAM3AD_IPEHWL_H */
