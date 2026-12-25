// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * cam3ad_ofehwl.h — Native Stock Qualcomm Titan 980 OFE HWL Packet Compiler (N1b).
 *
 * Natively loads genuine RedMagic 10 Pro Android 15:
 *   - libofestriping.so              (sl_v2_init / sl_v2_run_striping / sl_v2_get_stripe_output / sl_v2_deinit)
 *   - com.qti.hwcfg.ofe.so           (ChiHwConfigEntry)
 *   - libcamxofehwl.so               (CreateHWLOFEInterface / DestroyHWLOFEInterface / OFEHWPipelineTitan980 / OFEIQModule)
 *   - com.qti.ofe.profiledb.default.bin (QTI Chromatix V5.0.7.3 OFEProfileDatabase)
 * inside arm64 cam3ad via bionic_elf_load(), with zero modifications to bionic_shims.c.
 *
 * CSL / CDM boundary is decoupled via struct cam3ad_ofehwl_csl_ops so this module compiles
 * and self-tests standalone using its built-in in-memory capture backend, and can be bound
 * in one line to an external CSL shim (e.g. cam3ad_csl_shim -> /dev/redwood_spectra) with
 * zero header coupling.
 *
 * Pure-C helpers (ABI layout assertions, ProfileDB parser, Titan 980 CDM encoder/decoder,
 * ImageFormatUtils bit-exact format math, and default CSL capture allocator/submitter) are
 * host-testable under ASan+LSan+UBSan when compiled with -DCAM3AD_OFEHWL_HOST_TEST.
 */
#ifndef CAM3AD_OFEHWL_H
#define CAM3AD_OFEHWL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "cam3ad_hwliq.h"
#include "cam_titan980_hwl_abi_spec.h"

#ifndef CAM3AD_OFEHWL_HOST_TEST
#include "bionic_elf.h"
#endif

/* Verified SM8750 / Titan 980 OFE hardware constants (disassembled from libcamxofehwl.so) */
#define CAM3AD_OFE_TITAN980_CAM_VER      0x00090800u /* OFEHWPipelineInterface::Create check */
#define CAM3AD_OFE_TITAN980_BASE_ADDR    0x0002a000u /* OFEHWPipelineTitan980::GetBaseAddr() */

/* Verified Stock OFEProfileID enum (libcamxofehwl.so @ 0x3ffb0 & 0xc237c: 1..10 valid, 0 INVALID!) */
#define CAM3AD_OFE_PROFILE_ID_NONHDR_PREVIEW_VIDEO        1u  /* nonHDR Preview Video */
#define CAM3AD_OFE_PROFILE_ID_HDR_PREVIEW_VIDEO           2u  /* Multipass Preview Video */
#define CAM3AD_OFE_PROFILE_ID_BAYERPROCESSING_SNAPSHOT    3u  /* B2Y Profile / Full Snapshot Pass */
#define CAM3AD_OFE_PROFILE_ID_MMF_SNAPSHOT                4u  /* MMF Profile */
#define CAM3AD_OFE_PROFILE_ID_IDEAL_RAW                   5u  /* IdealRaw Profile */
#define CAM3AD_OFE_PROFILE_ID_STATS_REGENERATION          6u  /* Stats Regeneration */
#define CAM3AD_OFE_PROFILE_ID_REMOSAIC                    7u  /* Remosaic Profile */
#define CAM3AD_OFE_PROFILE_ID_HDR_SNAPSHOT                8u  /* HDR Snapshot */
#define CAM3AD_OFE_PROFILE_ID_MULTIPASS_SNAPSHOT          9u  /* MultiPass Snapshot Profile */
#define CAM3AD_OFE_PROFILE_ID_MULTIPASS_PREVIEW_VIDEO_RDI 10u /* MultiPass preview RDI Profile */
#define CAM3AD_OFE_PROFILE_ID_MAX                         10u
#define CAM3AD_OFE_CREATE_OUT_BUF_BYTES                   256u

/* Verified Titan 980 CDM command opcodes (disassembled from libcamxcsl.so) */
#define CAM3AD_CDM_CMD_DMI               0x01u
#define CAM3AD_CDM_CMD_REG_CONT          0x03u
#define CAM3AD_CDM_CMD_REG_RAND          0x04u
#define CAM3AD_CDM_CMD_INDIRECT          0x05u
#define CAM3AD_CDM_CMD_CHANGE_BASE       0x08u
#define CAM3AD_CDM_CMD_TYPE_COUNT        12u

/* Verified CamX::Format values (disassembled from libcamximageformatutils.so, libcamxofehwl.so, libcamxhwlipedriver.so) */
#define CAM3AD_CAMX_FMT_PD8              0x01u /* CAM_FORMAT_PD8 (11): 1 plane, 1.0 bpp */
#define CAM3AD_CAMX_FMT_Y_ONLY           0x02u /* 1 plane, 2.0 bpp */
#define CAM3AD_CAMX_FMT_NV12             0x03u /* CAM_FORMAT_NV12 (20): 2 planes, 1.5 bpp */
#define CAM3AD_CAMX_FMT_NV21             0x04u
#define CAM3AD_CAMX_FMT_MIPI_RAW10       0x09u
#define CAM3AD_CAMX_FMT_UBWC_TP10        0x0cu
#define CAM3AD_CAMX_FMT_UBWC_NV12        0x0du
#define CAM3AD_CAMX_FMT_UBWC_NV12_4R     0x0eu
#define CAM3AD_CAMX_FMT_PD10             0x12u /* CAM_FORMAT_PD10 (10): 1 plane, 2.0 bpp (OFE/IPE DS4/DS16/DS64!) */
#define CAM3AD_CAMX_FMT_MIPI_RAW12       0x13u
#define CAM3AD_CAMX_FMT_PLAIN16_10       0x1au
#define CAM3AD_CAMX_FMT_PLAIN16_12       0x1bu
#define CAM3AD_CAMX_FMT_PLAIN16_14       0x1cu
#define CAM3AD_CAMX_FMT_PLAIN16_16       0x1du
#define CAM3AD_CAMX_FMT_ARGB             0x23u
#define CAM3AD_CAMX_FMT_GBR_UBWC         0x24u
#define CAM3AD_CAMX_FMT_GBR              0x25u
#define CAM3AD_CAMX_FMT_BAYER_UBWC_10    0x27u
#define CAM3AD_CAMX_FMT_RGB              0x29u
#define CAM3AD_CAMX_FMT_BAYER_UBWC_12    0x2au

/* Verified SM8750 / Titan 980 UBWC version constants (libcamximageformatutils.so:0x24f60
 * GetUBWCVersionForLink, libcamxofehwl.so:0x75450 UpdateUBWCLossyParams, SPG3_OFE/IPE_CONFIG_IO):
 * Internal node-to-node links (isHALBuffer=0) compute:
 *   mask = (ubwcVersionConsumerUsage & ubwcVersionProducerUsage) & 0x17u
 *   ubwcVersion = (mask >= 2) ? floor(log2(mask)) : 0
 * Bit 4 (0x10u) selects UBWC 4.0 (ubwcVersion = 4u), matching Stock SM8750 SPG3 OFE<->IPE TP10! */
#define CAM3AD_UBWC_VERSION_4            4u
#define CAM3AD_UBWC_VERSION_MASK_V4      (1u << CAM3AD_UBWC_VERSION_4) /* 0x10u */

/* Limits for built-in default capture CSL backend */
#define CAM3AD_OFEHWL_MAX_CSL_BUFS       256u
#define CAM3AD_OFEHWL_MAX_CSL_DEVS       16u
#define CAM3AD_OFEHWL_MAX_CAPTURED_PKTS  16u
#define CAM3AD_OFEHWL_MAX_DMI_BLOBS      16u

/*
 * M2a Unified 48-byte CSLBufferInfo layout used by libcamxcsl.so @ 0x6d1a0..0x6d1b0,
 * libcamxofehwl.so @ 0xdc5c8 (CSLAlloc), and libcamxcoreutils.so (ImageBuffer::ImportCSLBuffer).
 */
typedef cam3ad_titan980_csl_buf_info_t cam3ad_csl_buf_info_t;

/* Verified CreateHWLOFEInterface input/output ABI (disassembled @ 0xd8470 & 0xd9fc4) */
typedef struct {
	uint32_t camera_version; /* +0x00: 0x00090800u for Titan 980 */
	uint32_t mode;           /* +0x04: OFEProfileID (1..10 valid; 0 is rejected by OFEProfileManager::Initialize!) */
	void    *pSessionName;   /* +0x08: stored to [this + 0x250] */
	void    *pHwCaps;        /* +0x10: stored to [this + 0x248] (reads flags @ +0x58) */
} cam3ad_ofe_create_in_t;

typedef struct {
	void *pHWLOFEInterface; /* +0x00: OFEProfileManager* (vtable @ 0x11ea20) */
	void *pHWCapabilities;  /* +0x08: [this + 0x268] + 0x20 */
} cam3ad_ofe_create_out_t;

/* Verified HWLQueryDriverVersion (vt[6] @ 0xe6ba0) argument struct */
typedef struct {
	uint32_t size;     /* +0x00: 1..256 */
	uint32_t pad;      /* +0x04 */
	char    *pVersion; /* +0x08: destination buffer */
} cam3ad_ofe_ver_query_t;

/* Verified com.qti.hwcfg.ofe.so ChiHwConfigEntry output table (@ 0xca50) */
typedef struct {
	void *reserved0; /* +0x00: set to NULL */
	void *fn_entry1; /* +0x08: 0xa440 */
	void *fn_entry2; /* +0x10: 0xa3d0 */
	void *fn_entry3; /* +0x18: 0xa3e0 */
} cam3ad_ofe_hwcfg_table_t;

/* Verified CamX::ImageFormat partial ABI (disassembled from libcamximageformatutils.so & libcamxofehwl.so) */
typedef struct {
	uint32_t width;           /* +0x00 */
	uint32_t height;          /* +0x04 */
	uint32_t totalSize;       /* +0x08: read directly by ImageFormatUtils::GetTotalSize */
	uint32_t format;          /* +0x0c: CamX::Format enum */
	uint32_t reserved10[2];   /* +0x10..+0x17 */
	uint32_t rawBitsPerPixel; /* +0x18: MIPI RAW bitsPerPixel (8/10; checked @ TranslateFormatToFirmwareImageFormat 0x5eb28!) */
	uint32_t rawStride;       /* +0x1c: RAW line stride (InitializeRawFormatParams @ 0x248e0) */
	uint32_t rawScanlines;    /* +0x20: RAW height/scanlines */
	uint32_t rawPacking;      /* +0x24: MIPI packing unit (5 for RAW10) */
	uint8_t  pad0[0xb8];      /* +0x28..+0xdf */
	uint32_t ubwcVersion;     /* +0xe0: UBWC version (4 = UBWC 4.0; read by OFE @ 0x74954 & IPE @ 0x32a32c!) */
	uint32_t ubwcLossy;       /* +0xe4: 0 = lossless, 1 = lossy (read by OFE @ 0x75488 & IPE @ 0x329c14) */
	uint32_t numPlanes;       /* +0xe8: read by ImageFormatUtils::GetPlaneSize (0 for RAW after Stock InitializeFormatParams!) */
	uint8_t  pad1[0x20];      /* +0xec..+0x10b */
	struct {
		uint32_t stride;    /* +0x00 (+0x10c for plane 0) */
		uint32_t scanlines; /* +0x04 */
		uint32_t planeSize; /* +0x08 */
		uint32_t pad[6];    /* +0x0c..+0x23 (total 0x24 = 36 bytes) */
	} planes[3];
	uint64_t reserved_tail; /* +0x178..+0x17f -> exact 0x180 (384 B) matching ImageBuffer+0x230..+0x3b0 */
} cam3ad_camx_image_format_t;

/* Verified CamX::FormatParamInfo (2nd arg to ImageFormatUtils::InitializeFormatParams @ 0x23b90..0x24850,
 * and GetUBWCVersionForLink @ 0x24f60..0x250ac in libcamximageformatutils.so).
 * MUST be non-NULL: 0x23bc4 reads [x1 + 0x00] unconditionally (max accessed offset +0x50 -> 128 B).
 * Leaving ubwcVersionConsumerUsage (+0x1c) / ubwcVersionProducerUsage (+0x20) zero forced
 * GetUBWCVersionForLink -> 0 -> OFE/IPE CONFIG_IO UBWCVersion=0 (skipped UBWC 4.0 params -> 6px stripes!). */
typedef struct {
	uint32_t isHALBuffer;              /* +0x00: 0 = internal node link (OFE<->IPE), 1 = HAL/Gralloc buffer */
	uint32_t pad0;                     /* +0x04 */
	uint64_t usageFlags;               /* +0x08: HAL buffer usage flags (checked only when isHALBuffer != 0) */
	uint8_t  pad1[0x0c];               /* +0x10..+0x1b */
	uint32_t ubwcVersionConsumerUsage; /* +0x1c: bitmask (0x10u = UBWC 4.0) for internal consumer link */
	uint32_t ubwcVersionProducerUsage; /* +0x20: bitmask (0x10u = UBWC 4.0) for internal producer link */
	uint32_t ubwcLossyConsumerUsage;   /* +0x24: 0 = lossless UBWC consumer */
	uint32_t ubwcLossyProducerUsage;   /* +0x28: 0 = lossless UBWC producer */
	uint8_t  raw[0x54];                /* +0x2c..+0x7f (covers +0x2c..+0x50; total 0x80 B) */
} cam3ad_camx_format_param_info_t;

/* Verified UBWCTileInfo returned by ImageFormatUtils::GetUBWCTileInfo */
typedef struct {
	uint32_t tile_w;
	uint32_t tile_h;
	uint32_t meta_stride_align;
	uint32_t meta_scanline_align;
} cam3ad_ubwc_tile_info_t;

/* Parsed com.qti.ofe.profiledb.default.bin header summary */
typedef struct {
	bool     valid;
	uint32_t file_size;
	uint32_t declared_size;
	uint32_t header_version;
	char     parser_version[48];
	char     db_name[48];
	uint32_t profile_hits;
	bool     has_ofe_db;
	bool     has_full_snapshot_pass;
	bool     has_b2y_profile;
} cam3ad_ofe_profiledb_info_t;

/* Parsed Titan 980 CDM stream summary */
typedef struct {
	bool     valid;
	uint32_t total_dwords;
	uint32_t change_base_cmds;
	uint32_t last_base_addr;
	uint32_t reg_cont_cmds;
	uint32_t reg_rand_cmds;
	uint32_t total_reg_writes;
	uint32_t indirect_cmds;
	uint32_t dmi_cmds;
	uint32_t total_dmi_bytes;
} cam3ad_cdm_parse_stats_t;

/*
 * Decoupled CSL/CDM callback table registered for libcamxofehwl.so's 6 CSL/CDM symbols:
 *   CSLAcquireDevice, CSLReleaseDevice, CSLAlloc, CSLReleaseBuffer, CSLSubmit, cdm_get_cmd_header_size.
 * Pass NULL to cam3ad_ofehwl_register_shims() / cam3ad_ofehwl_init() to use the built-in
 * in-memory capture CSL backend; pass a custom table to bind directly to cam3ad_csl_shim.
 */
typedef struct cam3ad_ofehwl_csl_ops {
	void *user_ctx;

	int32_t  (*acquire_device)(void *user_ctx, uint32_t hSession, int32_t *phDevice,
	    uint32_t devIndex, void *pDevInfo, uint32_t numRes, void *pRes,
	    void *pCb, const char *pName);

	int32_t  (*release_device)(void *user_ctx, uint32_t hSession, int32_t hDevice);

	int32_t  (*alloc_buf)(void *user_ctx, const char *pName, cam3ad_csl_buf_info_t *pBufInfo,
	    uint32_t size, uint32_t alignment, uint32_t flags, uint64_t heapMask, uint32_t reserved);

	int32_t  (*release_buf)(void *user_ctx, uint32_t hBuffer);

	int32_t  (*submit)(void *user_ctx, uint32_t hSession, int32_t hDevice,
	    uint32_t hPacketBuf, uint64_t offset, uint32_t flags);

	uint32_t (*cdm_get_cmd_header_size)(void *user_ctx, uint32_t cmd_type);
} cam3ad_ofehwl_csl_ops_t;

/* Built-in default in-memory CSL capture backend */
typedef struct {
	bool     active;
	uint32_t handle;
	uint64_t iova;
	void    *ptr;
	size_t   size;
	uint32_t flags;
	char     name[48];
} cam3ad_csl_buf_slot_t;

typedef struct {
	bool     active;
	uint32_t session;
	int32_t  handle;
	uint32_t dev_index;
	char     name[48];
} cam3ad_csl_dev_slot_t;

typedef struct {
	uint32_t                 hSession;
	int32_t                  hDevice;
	uint32_t                 hPacketBuf;
	uint64_t                 offset;
	uint32_t                 flags;
	uint8_t                 *data;
	size_t                   size;
	cam3ad_cdm_parse_stats_t cdm_stats;
} cam3ad_csl_captured_pkt_t;

typedef struct {
	cam3ad_csl_buf_slot_t     bufs[CAM3AD_OFEHWL_MAX_CSL_BUFS];
	cam3ad_csl_dev_slot_t     devs[CAM3AD_OFEHWL_MAX_CSL_DEVS];
	cam3ad_csl_captured_pkt_t pkts[CAM3AD_OFEHWL_MAX_CAPTURED_PKTS];
	uint32_t                  next_buf_handle;
	int32_t                   next_dev_handle;
	uint32_t                  alloc_count;
	uint32_t                  release_count;
	uint32_t                  live_bufs;
	uint32_t                  acquire_count;
	uint32_t                  release_dev_count;
	uint32_t                  live_devs;
	uint32_t                  submit_count;
	uint32_t                  captured_count;
} cam3ad_ofehwl_default_csl_t;

/* Compiled single-frame Titan 980 OFE hardware packet & DMI summary */
typedef struct {
	bool                     ok;
	uint32_t                 base_addr;       /* 0x0002a000 from OFEHWPipelineTitan980::GetBaseAddr() */
	uint32_t                 stripe_count;    /* from OFEHWPipelineTitan980::CalculateStripeCount() */
	uint32_t                 stripe_overlap;  /* from OFEHWPipelineTitan980::CalculateStripeCount() */
	uint32_t                 clkbw_blob_size; /* from OFEHWPipelineTitan980::GetClockBWGenericBlobDataSize() */
	uint32_t                 cdm_bytes;       /* compiled Titan 980 CDM byte stream length */
	uint32_t                 dmi_blob_count;  /* number of DMI LUT payloads attached */
	uint32_t                 dmi_total_bytes; /* total DMI LUT payload bytes */
	uint32_t                 hwliq_modules_ok;
	cam3ad_cdm_parse_stats_t cdm_stats;
	char                     driver_version[64];
} cam3ad_ofehwl_frame_out_t;

typedef struct {
	bool                        ready;
	bool                        shims_registered;
	char                        lib_dir[256];
	cam3ad_ofe_profiledb_info_t profiledb;
	cam3ad_ofehwl_csl_ops_t     csl_ops;
	cam3ad_ofehwl_default_csl_t default_csl;

	bionic_elf_module_t        *mod_imgfmt;
	bionic_elf_module_t        *mod_settings;
	bionic_elf_module_t        *mod_striping;
	bionic_elf_module_t        *mod_hwcfg;
	bionic_elf_module_t        *mod_ofehwl;
	bool                        using_stock_imgfmt;
	bool                        using_stock_settings;

	/* Resolved Stock entrypoints */
	int32_t (*fn_create_hwl_ofe)(const cam3ad_ofe_create_in_t *in, cam3ad_ofe_create_out_t *out);
	void    (*fn_destroy_hwl_ofe)(void *hwl_ofe);
	void   *(*fn_create_pipeline)(uint32_t csl_cam_ver);
	uint32_t (*fn_pipe_get_base_addr)(void *pipe);
	int32_t (*fn_pipe_calc_stripes)(void *pipe, uint32_t w, uint32_t h, uint32_t *n_out, uint32_t *ov_out);
	uint32_t (*fn_pipe_clkbw_size)(void *pipe);
	void    (*fn_hwcfg_entry)(cam3ad_ofe_hwcfg_table_t *out_tbl);
	int32_t (*fn_sl_v2_init)(const void *cfg, void **handle_out);
	int32_t (*fn_sl_v2_run)(const void *in, void *out, void *ctx, void *handle);
	int32_t (*fn_sl_v2_get_out)(void *handle, void *out);
	int32_t (*fn_sl_v2_deinit)(void *handle);

	/* Live instantiated Stock objects */
	void                       *ofe_pipeline;     /* OFEHWPipelineTitan980* */
	void                       *hwl_ofe_obj;      /* OFEProfileManager* (if created) */
	void                       *hwl_ofe_caps;
	int32_t                     hwl_ofe_create_rc;
	uint32_t                    hwl_ofe_profile_id;
	cam3ad_ofe_hwcfg_table_t    hwcfg_tbl;
	char                        driver_version[64];
} cam3ad_ofehwl_ctx_t;

_Static_assert(sizeof(cam3ad_csl_buf_info_t)                 == 48u,   "CSLBufferInfo must be 48B");
_Static_assert(offsetof(cam3ad_csl_buf_info_t, hBuffer)      == 0x00u, "CSLBufferInfo.hBuffer @+0x00");
_Static_assert(offsetof(cam3ad_csl_buf_info_t, pVirtualAddr) == 0x08u, "CSLBufferInfo.pVirtualAddr @+0x08");
_Static_assert(offsetof(cam3ad_csl_buf_info_t, offset)       == 0x10u, "CSLBufferInfo.offset @+0x10");
_Static_assert(offsetof(cam3ad_csl_buf_info_t, fd)           == 0x14u, "CSLBufferInfo.fd @+0x14");
_Static_assert(offsetof(cam3ad_csl_buf_info_t, size)         == 0x20u, "CSLBufferInfo.size @+0x20");
_Static_assert(offsetof(cam3ad_csl_buf_info_t, flags)        == 0x28u, "CSLBufferInfo.flags @+0x28");
_Static_assert(sizeof(cam3ad_ofe_create_in_t)                == 24u,   "cam3ad_ofe_create_in_t must be 24B");
_Static_assert(sizeof(cam3ad_ofe_create_out_t)               == 16u,   "cam3ad_ofe_create_out_t must be 16B");
_Static_assert(sizeof(cam3ad_ofe_ver_query_t)                == 16u,   "cam3ad_ofe_ver_query_t must be 16B");
_Static_assert(sizeof(cam3ad_ofe_hwcfg_table_t)              == 32u,   "cam3ad_ofe_hwcfg_table_t must be 32B");
_Static_assert(offsetof(cam3ad_camx_image_format_t, totalSize)       == 0x08u, "ImageFormat.totalSize @+0x08");
_Static_assert(offsetof(cam3ad_camx_image_format_t, format)          == 0x0cu, "ImageFormat.format @+0x0c");
_Static_assert(offsetof(cam3ad_camx_image_format_t, rawBitsPerPixel) == 0x18u, "ImageFormat.rawBitsPerPixel @+0x18");
_Static_assert(offsetof(cam3ad_camx_image_format_t, rawStride)       == 0x1cu, "ImageFormat.rawStride @+0x1c");
_Static_assert(offsetof(cam3ad_camx_image_format_t, rawScanlines)    == 0x20u, "ImageFormat.rawScanlines @+0x20");
_Static_assert(offsetof(cam3ad_camx_image_format_t, rawPacking)      == 0x24u, "ImageFormat.rawPacking @+0x24");
_Static_assert(offsetof(cam3ad_camx_image_format_t, ubwcVersion)     == 0xe0u, "ImageFormat.ubwcVersion @+0xe0");
_Static_assert(offsetof(cam3ad_camx_image_format_t, ubwcLossy)       == 0xe4u, "ImageFormat.ubwcLossy @+0xe4");
_Static_assert(offsetof(cam3ad_camx_image_format_t, numPlanes)       == 0xe8u, "ImageFormat.numPlanes @+0xe8");
_Static_assert(offsetof(cam3ad_camx_image_format_t, planes)    == 0x10cu, "ImageFormat.planes @+0x10c");
_Static_assert(sizeof(((cam3ad_camx_image_format_t *)0)->planes[0]) == 0x24u, "PlaneInfo must be 0x24B");
_Static_assert(sizeof(cam3ad_camx_image_format_t)              == 0x180u, "ImageFormat must be 384B (0x180)");
_Static_assert(offsetof(cam3ad_camx_format_param_info_t, isHALBuffer)              == 0x00u, "FormatParamInfo.isHALBuffer @+0x00");
_Static_assert(offsetof(cam3ad_camx_format_param_info_t, usageFlags)               == 0x08u, "FormatParamInfo.usageFlags @+0x08");
_Static_assert(offsetof(cam3ad_camx_format_param_info_t, ubwcVersionConsumerUsage) == 0x1cu, "FormatParamInfo.ubwcVersionConsumerUsage @+0x1c");
_Static_assert(offsetof(cam3ad_camx_format_param_info_t, ubwcVersionProducerUsage) == 0x20u, "FormatParamInfo.ubwcVersionProducerUsage @+0x20");
_Static_assert(offsetof(cam3ad_camx_format_param_info_t, ubwcLossyConsumerUsage)   == 0x24u, "FormatParamInfo.ubwcLossyConsumerUsage @+0x24");
_Static_assert(offsetof(cam3ad_camx_format_param_info_t, ubwcLossyProducerUsage)   == 0x28u, "FormatParamInfo.ubwcLossyProducerUsage @+0x28");
_Static_assert(sizeof(cam3ad_camx_format_param_info_t)         == 0x80u,  "FormatParamInfo must be 128B (0x80)");

/* ---- Pure-C host-testable functions ---- */

bool     cam3ad_ofehwl_verify_abi_layout(void);
bool     cam3ad_ofehwl_parse_profiledb(const uint8_t *data, size_t len, cam3ad_ofe_profiledb_info_t *out);
bool     cam3ad_ofehwl_load_profiledb_file(const char *path, cam3ad_ofe_profiledb_info_t *out);

/* Bit-exact Titan 980 CDM encoder/decoder matching libcamxcsl.so */
uint32_t  cam3ad_cdm_get_cmd_header_size(uint32_t cmd_type);
uint32_t  cam3ad_cdm_offsetof_dmi_addr(void);
uint32_t  cam3ad_cdm_offsetof_indirect_addr(void);
uint32_t  cam3ad_cdm_required_size_changebase(void);
uint32_t  cam3ad_cdm_required_size_dmi(void);
uint32_t  cam3ad_cdm_required_size_indirect(void);
uint32_t  cam3ad_cdm_required_size_reg_continuous(uint32_t count);
uint32_t  cam3ad_cdm_required_size_reg_random(uint32_t count);
uint32_t *cam3ad_cdm_write_changebase(uint32_t *dst, uint32_t base_addr);
uint32_t *cam3ad_cdm_write_regcontinuous(uint32_t *dst, uint32_t reg_off, uint32_t count, const uint32_t *vals);
uint32_t *cam3ad_cdm_write_regrandom(uint32_t *dst, uint32_t count, const uint32_t *offset_val_pairs);
uint32_t *cam3ad_cdm_write_indirect(uint32_t *dst, uint32_t iova, uint32_t len_bytes);
uint32_t *cam3ad_cdm_write_dmi(uint32_t *dst, uint8_t dmi_cmd, uint32_t dmi_addr, uint8_t dmi_sel,
    uint32_t iova, uint32_t len_bytes);
bool      cam3ad_ofehwl_parse_cdm_stream(const uint32_t *words, size_t num_dwords,
    cam3ad_cdm_parse_stats_t *out);

/* Bit-exact ImageFormatUtils math matching libcamximageformatutils.so */
bool     cam3ad_imgfmt_is_raw(const cam3ad_camx_image_format_t *fmt);
bool     cam3ad_imgfmt_is_yuv(const cam3ad_camx_image_format_t *fmt);
bool     cam3ad_imgfmt_is_rgb(const cam3ad_camx_image_format_t *fmt);
bool     cam3ad_imgfmt_is_gbr(const cam3ad_camx_image_format_t *fmt);
bool     cam3ad_imgfmt_is_argb(const cam3ad_camx_image_format_t *fmt);
bool     cam3ad_imgfmt_is_ubwc(uint32_t fmt);
bool     cam3ad_imgfmt_is_yuv_ubwc(uint32_t fmt);
bool     cam3ad_imgfmt_is_bayer_ubwc(uint32_t fmt);
bool     cam3ad_imgfmt_is_gbr_ubwc(uint32_t fmt);
bool     cam3ad_imgfmt_is_10bit(uint32_t fmt);
bool     cam3ad_imgfmt_is_10bit_ubwc(uint32_t fmt);
bool     cam3ad_imgfmt_is_flex(uint32_t fmt);
uint32_t cam3ad_imgfmt_num_planes(const cam3ad_camx_image_format_t *fmt);
size_t   cam3ad_imgfmt_plane_size(const cam3ad_camx_image_format_t *fmt, uint32_t plane_idx);
size_t   cam3ad_imgfmt_total_size(const cam3ad_camx_image_format_t *fmt);
float    cam3ad_imgfmt_bpp(const cam3ad_camx_image_format_t *fmt);
uint32_t cam3ad_imgfmt_hw_mipi_padding(uint32_t fmt, uint32_t width);
const cam3ad_ubwc_tile_info_t *cam3ad_imgfmt_ubwc_tile_info(uint32_t fmt);

/* Built-in default CSL backend lifecycle & binding */
void cam3ad_ofehwl_default_csl_init(cam3ad_ofehwl_default_csl_t *csl);
void cam3ad_ofehwl_default_csl_destroy(cam3ad_ofehwl_default_csl_t *csl);
void cam3ad_ofehwl_bind_default_csl(cam3ad_ofehwl_default_csl_t *csl, cam3ad_ofehwl_csl_ops_t *ops);
void cam3ad_ofehwl_set_active_csl_ops(const cam3ad_ofehwl_csl_ops_t *ops);

/* Exported CSL dispatchers (also invoked by registered Bionic ELF shims & host tests) */
int32_t  cam3ad_ofehwl_csl_acquire_device(uint32_t hSession, int32_t *phDevice,
    uint32_t devIndex, void *pDevInfo, uint32_t numRes, void *pRes, void *pCb, const char *pName);
int32_t  cam3ad_ofehwl_csl_release_device(uint32_t hSession, int32_t hDevice);
int32_t  cam3ad_ofehwl_csl_alloc(const char *pName, cam3ad_csl_buf_info_t *pBufInfo,
    uint32_t size, uint32_t alignment, uint32_t flags, uint64_t heapMask, uint32_t reserved);
int32_t  cam3ad_ofehwl_csl_release_buffer(uint32_t hBuffer);
int32_t  cam3ad_ofehwl_csl_submit(uint32_t hSession, int32_t hDevice,
    uint32_t hPacketBuf, uint64_t offset, uint32_t flags);
uint32_t cam3ad_ofehwl_csl_cdm_hdr_size(uint32_t cmd_type);

#ifndef CAM3AD_OFEHWL_HOST_TEST
/*
 * Register all OFE HWL / CSL / CDM / ImageFormatUtils / ISPCffDump / SimInputGenUtil /
 * SettingsManager / ChiLog / OEMUtils shims into `elf`.
 * Call BEFORE loading libcamxcoreutils.so so coreutils' PacketBuilder / CmdBufferManager /
 * ImageBufferManager relocations also resolve to live shims with 0 traps.
 */
int cam3ad_ofehwl_register_shims(cam3ad_ofehwl_ctx_t *ctx, bionic_elf_ctx_t *elf,
    const char *lib_dir, const cam3ad_ofehwl_csl_ops_t *csl_ops_or_null);

/*
 * M2a: Load genuine Stock libcamximageformatutils.so & libcamxsettingsmanager.so with 0-UNDEF check
 * (replacing legacy hand-written ImageFormatUtils / SettingsManager stubs).
 */
int cam3ad_ofehwl_load_aux_libs(cam3ad_ofehwl_ctx_t *ctx, bionic_elf_ctx_t *elf);

/*
 * Load libofestriping.so, com.qti.hwcfg.ofe.so, libcamxofehwl.so + validate
 * com.qti.ofe.profiledb.default.bin, instantiate OFEHWPipelineTitan980 & OFEProfileManager.
 */
int cam3ad_ofehwl_init(cam3ad_ofehwl_ctx_t *ctx, bionic_elf_ctx_t *elf,
    const char *lib_dir, const cam3ad_ofehwl_csl_ops_t *csl_ops_or_null);

void cam3ad_ofehwl_destroy(cam3ad_ofehwl_ctx_t *ctx);

/*
 * Compile a live Titan 980 OFE CDM command packet + DMI LUT payloads for the supplied scene
 * by driving Stock OFEHWPipelineTitan980 + cam3ad_hwliq + CSL submit capture.
 */
int cam3ad_ofehwl_compile_frame(cam3ad_ofehwl_ctx_t *ctx, cam3ad_hwliq_ctx_t *hwliq,
    const cam3ad_hwliq_eval_in_t *scene, cam3ad_ofehwl_frame_out_t *out);

/* Full standalone native self-test invoked by `cam3ad --ofehwl-selftest`. */
int cam3ad_ofehwl_selftest(cam3ad_ofehwl_ctx_t *ctx, cam3ad_hwliq_ctx_t *hwliq, void *chromatix_pp);
#endif /* !CAM3AD_OFEHWL_HOST_TEST */

#endif /* CAM3AD_OFEHWL_H */
