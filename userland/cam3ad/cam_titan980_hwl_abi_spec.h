// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * cam_titan980_hwl_abi_spec.h — Binary-Verified C11 ABI Specification for Stock SM8750 / Titan 980
 * Qualcomm OFE (libcamxofehwl.so) & IPE680 (libcamxhwlipedriver.so) HWL Entrypoints.
 *
 * Bidirectionally verified against RedMagic 10 Pro (NX789J) Android 15 EEA Slot B binaries:
 *   - Caller: camera.qcom.sm8750.so (21,805,848 B, sha256=00bfe5e84a22...)
 *             OFENode (camxofenode.cpp @ 0xab4e20..0xac7850)
 *             IPENode (camxipenode.cpp @ 0x55ea0c..0x5d2a84)
 *   - Callee: libcamxofehwl.so        (OFEProfileManager vtable @ 0x11ea20)
 *             libcamxhwlipedriver.so  (IPEHWLInterfaceEntry @ 0x193250, IPEHWLayer 25,272 B)
 *             libcamxcoreutils.so     (CamX::ImageBuffer 0x6b8 B, Packet::AddIOConfig @ 0xec7d0)
 *             libcamxsettingsmanager.so (StaticSettings 0x60f0 B @ 0xfdf4)
 *             libcamxcsl.so           (CSLBufferInfo 48 B @ 0x6d1a0..0x6d1b0)
 *
 * All offsets and struct sizes are locked via C11 _Static_assert for arm64 (LP64).
 */
#ifndef CAM_TITAN980_HWL_ABI_SPEC_H
#define CAM_TITAN980_HWL_ABI_SPEC_H

#include <stddef.h>
#include <stdint.h>

/* ============================================================================
 * 0. Common Foundations: 48-byte CSLBufferInfo, Stock CamX::ImageBuffer & Port IDs
 * ============================================================================
 * Verified at libcamxcsl.so:0x6d1a0..0x6d1b0 AND libcamxcoreutils.so:0xc0024/0xc0190
 * (3 x 16-byte SIMD copy = 48 bytes; size read at +0x20).
 */
typedef struct cam3ad_titan980_csl_buf_info {
	int32_t  hBuffer;       /* +0x00: non-zero CSL handle */
	uint32_t pad0;          /* +0x04 */
	void    *pVirtualAddr;  /* +0x08: CPU-mapped VA */
	uint32_t offset;        /* +0x10: byte offset inside allocation */
	int32_t  fd;            /* +0x14: synthetic/DMA fd */
	uint64_t reserved;      /* +0x18 */
	uint64_t size;          /* +0x20: allocation byte size (checked vs ImageFormatUtils::GetTotalSize) */
	uint32_t flags;         /* +0x28: CSLBufferFlags (CSLMemFlagHw = 0x1, etc.) */
	uint32_t pad1;          /* +0x2c */
} cam3ad_titan980_csl_buf_info_t;

_Static_assert(sizeof(cam3ad_titan980_csl_buf_info_t) == 0x30u, "CSLBufferInfo must be 48 B");
_Static_assert(offsetof(cam3ad_titan980_csl_buf_info_t, hBuffer)      == 0x00u, "hBuffer @+0x00");
_Static_assert(offsetof(cam3ad_titan980_csl_buf_info_t, pVirtualAddr) == 0x08u, "pVirtualAddr @+0x08");
_Static_assert(offsetof(cam3ad_titan980_csl_buf_info_t, offset)       == 0x10u, "offset @+0x10");
_Static_assert(offsetof(cam3ad_titan980_csl_buf_info_t, fd)           == 0x14u, "fd @+0x14");
_Static_assert(offsetof(cam3ad_titan980_csl_buf_info_t, size)         == 0x20u, "size @+0x20");
_Static_assert(offsetof(cam3ad_titan980_csl_buf_info_t, flags)        == 0x28u, "flags @+0x28");

/*
 * Stock CamX::ImageBuffer (libcamxcoreutils.so:0xcf908 -> mov w0, #0x6b8; bl operator new).
 * DO NOT hand-craft a fake IImageBuffer vtable: Packet::AddIOConfig (0xecba4) runs an inline
 * LLVM CFI check comparing [pImage] against &_ZTVN4CamX11ImageBufferE + 0x10 (0x528040).
 * Instead, allocate CAM3AD_CAMX_IMAGE_BUFFER_BYTES zeroed bytes and invoke stock symbols:
 *   1. _ZN4CamX11ImageBufferC2Ev(void *self)                                  (@ 0xbf560)
 *   2. _ZN4CamX11ImageBuffer15ImportCSLBufferEPKNS_11ImageFormatEPK13CSLBufferInfo
 *      (void *self, const void *pImageFormat, const cam3ad_titan980_csl_buf_info_t *pCSLInfo) (@ 0xbffe0)
 */
#define CAM3AD_CAMX_IMAGE_BUFFER_BYTES  0x6b8u  /* 1,720 B (verified @ libcamxcoreutils.so:0xcf908) */
#define CAM3AD_M2_SETTINGS_STATIC_BYTES 0x60f0u /* 24,816 B (verified @ libcamxsettingsmanager.so:0xfdf4) */
#define CAM3AD_OFE_SYSCACHE_SCID_NONE   0xffffu /* verified @ camera.qcom.sm8750.so:0xaba6b4 */

/* Binary-verified OFEInputPortID values (libcamxofehwl.so jump table @ 0x3fe64, base 0xc6034) */
#define CAM3AD_OFE_IN_PORT_INVALID        0x00u
#define CAM3AD_OFE_IN_PORT_FULL_EXP1_GRP0 0x01u
#define CAM3AD_OFE_IN_PORT_DS4_EXP1_GRP0  0x02u
#define CAM3AD_OFE_IN_PORT_DS16_EXP1_GRP0 0x03u
#define CAM3AD_OFE_IN_PORT_FULL_EXP2_GRP0 0x04u
#define CAM3AD_OFE_IN_PORT_RAW            0x0au
#define CAM3AD_OFE_IN_PORT_XCFA           0x0bu

/* Binary-verified OFEOutputPortID values (libcamxofehwl.so relative table @ 0x3ffd8, 0..21) */
#define CAM3AD_OFE_OUT_PORT_INVALID          0x00u
#define CAM3AD_OFE_OUT_PORT_DISP_FULL        0x01u
#define CAM3AD_OFE_OUT_PORT_DISP_DS4         0x02u
#define CAM3AD_OFE_OUT_PORT_DISP_DS16        0x03u
#define CAM3AD_OFE_OUT_PORT_DISP_DS64        0x04u
#define CAM3AD_OFE_OUT_PORT_VIDEO_FULL       0x05u
#define CAM3AD_OFE_OUT_PORT_VIDEO_DS4        0x06u
#define CAM3AD_OFE_OUT_PORT_VIDEO_DS16       0x07u
#define CAM3AD_OFE_OUT_PORT_VIDEO_DS64       0x08u
#define CAM3AD_OFE_OUT_PORT_IDEAL_RAW_PREDEMO 0x0bu
#define CAM3AD_OFE_OUT_PORT_STATS_BG         0x0fu
#define CAM3AD_OFE_OUT_PORT_STATS_BHIST      0x10u

/* Binary-verified IPEInputPortID & IPEOutputPortID values
 * (disassembled @ libcamxhwlipedriver.so:0x173414..0x173434, 0x1766c4..0x17674c, 0x176adc..0x176b98) */
#define CAM3AD_IPE_IN_PORT_FULL        0x00u /* 0x173420 / 0x176720 -> full input */
#define CAM3AD_IPE_IN_PORT_DS4         0x01u /* 0x173418 -> DS4 input */
#define CAM3AD_IPE_IN_PORT_DS16        0x02u /* 0x176610 -> DS16 input */
#define CAM3AD_IPE_IN_PORT_DS64        0x03u /* 0x1766c8 -> DS64 input */
#define CAM3AD_IPE_IN_PORT_FULL_REF    0x04u /* 0x176724 -> increments m_numRefPorts */
#define CAM3AD_IPE_IN_PORT_DS4_REF     0x05u /* 0x1766d0 (5..7 -> ref DS inputs) */
#define CAM3AD_IPE_IN_PORT_DS16_REF    0x06u
#define CAM3AD_IPE_IN_PORT_DS64_REF    0x07u
#define CAM3AD_IPE_OUT_PORT_DISPLAY    0x08u /* 0x176ae8 (mask 0x300 -> bits 8 & 9) */
#define CAM3AD_IPE_OUT_PORT_VIDEO      0x09u
#define CAM3AD_IPE_OUT_PORT_FULL_REF   0x0au /* 0x176b94 (0xa..0xd -> ref outputs) */
#define CAM3AD_IPE_OUT_PORT_DS4_REF    0x0bu
#define CAM3AD_IPE_OUT_PORT_DS16_REF   0x0cu
#define CAM3AD_IPE_OUT_PORT_DS64_REF   0x0du

/* ChiModeInfo (8 B) + ChiTuningModeParameter (0x3c = 60 B)
 * Binary-verified across:
 *   - libcamxofehwl.so:0xe36ac..0xe36d4 (reads subModes @ +0x08, +0x10, +0x18, +0x20, +0x28, +0x30, +0x38)
 *   - libcamxhwlipedriver.so:0x288954..0x2889a0 & 0x331aa0..0x331bdc (ldr w25, [x24], #4 -> numModes @+0x00,
 *     followed by numModes x {uint32_t modeType, uint32_t subMode} pairs starting @+0x04!) */
typedef struct cam3ad_chi_mode_info {
	uint32_t modeType; /* +0x00: 0=Mode, 1=Sensor, 2=Usecase, 3=Feature1, 4=Feature2, 5=Scene, 6=Effect */
	uint32_t subMode;  /* +0x04: Stock RedMagic 10 Pro values: {0, 1, 0, 2, 0, 0, 0} */
} cam3ad_chi_mode_info_t;

typedef struct cam3ad_chi_tuning_mode_param {
	uint32_t               numModes; /* +0x00: 7u */
	cam3ad_chi_mode_info_t modes[7]; /* +0x04..+0x3b: 7 * 8 = 56 B */
} cam3ad_chi_tuning_mode_param_t;

_Static_assert(sizeof(cam3ad_chi_mode_info_t)        == 0x08u, "ChiModeInfo must be 8 B");
_Static_assert(sizeof(cam3ad_chi_tuning_mode_param_t) == 0x3cu, "ChiTuningModeParameter must be 60 B");
_Static_assert(offsetof(cam3ad_chi_tuning_mode_param_t, numModes) == 0x00u, "numModes @+0x00");
_Static_assert(offsetof(cam3ad_chi_tuning_mode_param_t, modes)    == 0x04u, "modes[0] @+0x04");
_Static_assert(offsetof(cam3ad_chi_tuning_mode_param_t, modes[0].subMode) == 0x08u, "modes[0].subMode @+0x08");
_Static_assert(offsetof(cam3ad_chi_tuning_mode_param_t, modes[1].subMode) == 0x10u, "modes[1].subMode @+0x10");
_Static_assert(offsetof(cam3ad_chi_tuning_mode_param_t, modes[3].subMode) == 0x20u, "modes[3].subMode @+0x20");
_Static_assert(offsetof(cam3ad_chi_tuning_mode_param_t, modes[4].subMode) == 0x28u, "modes[4].subMode @+0x28");
_Static_assert(offsetof(cam3ad_chi_tuning_mode_param_t, modes[6].subMode) == 0x38u, "modes[6].subMode @+0x38");

/* Binary-verified Stock RedMagic 10 Pro Android 15 Chromatix feature2 subModes
 * (Slot B camx_full.log L265764: IPE:MfsrPostFilter0_IPE3_cam0 mode : 0.0|1.1|2.1|3.2|4.13|5.0|6.0). */
#define CAM3AD_TUNING_FEATURE2_SNAPSHOT        0u
#define CAM3AD_TUNING_FEATURE2_MFSR_POSTFILTER 13u

/* Binary-verified OV50E40 EEPROM 17x13 LSC calibration table & OFEExecuteIn ExtraConfig ABI:
 *   - libcamxofehwl.so:0x9e758..0x9e838 (TranslateCalibrationTableToCommonLibrary):
 *       [OFEExecuteIn + 0x940] = uint32_t numExtraConfigs (1u)
 *       [OFEExecuteIn + 0x948] = const cam3ad_ofe_calib_entry_t *pExtraConfigs (stride 0x28 = 40 B)
 *   - libhwliqinterface2.so:0x87f6c..0x880a0, 0xbe800, 0xbb280:
 *       ratio[ch][i] = lscgolden502_ofe_v2[ch][i] / EEPROM[ch][i] (raw 10-bit brightness [0..1023])
 *       LSC_cal[ch][i] = Chromatix_lsc502[ch][i] * ratio[ch][i] (applied BEFORE Tintless232!)
 *   - camera.qcom.so:0x5bea44..0x5beb18 (EEPROMData::FormatLSCData):
 *       221 nodes x 8 B starting at EEPROM 0x0025..0x070C (BE16 {R, Gr, Gb, B}, direct float cast). */
#define CAM3AD_OFE_EXTRA_CFG_TYPE_LSC_CALIB 1u
#define CAM3AD_OFE_EEPROM_LSC_GRID_W        17u
#define CAM3AD_OFE_EEPROM_LSC_GRID_H        13u
#define CAM3AD_OFE_EEPROM_LSC_NODES         (CAM3AD_OFE_EEPROM_LSC_GRID_W * CAM3AD_OFE_EEPROM_LSC_GRID_H) /* 221u */
#define CAM3AD_OFE_EEPROM_LSC_RAW_BYTES     (CAM3AD_OFE_EEPROM_LSC_NODES * 4u * 2u) /* 1768u */

typedef struct cam3ad_ofe_calib_entry {
	uint32_t     type;  /* +0x00: 1u = CAM3AD_OFE_EXTRA_CFG_TYPE_LSC_CALIB */
	uint32_t     pad04; /* +0x04 */
	const float *pR;    /* +0x08: 221 floats (R channel 10-bit brightness) */
	const float *pGr;   /* +0x10: 221 floats (Gr channel 10-bit brightness) */
	const float *pGb;   /* +0x18: 221 floats (Gb channel 10-bit brightness) */
	const float *pB;    /* +0x20: 221 floats (B channel 10-bit brightness) */
} cam3ad_ofe_calib_entry_t;

_Static_assert(sizeof(cam3ad_ofe_calib_entry_t) == 0x28u, "OFE calib extra-config entry must be 40 B (0x28)");
_Static_assert(offsetof(cam3ad_ofe_calib_entry_t, type) == 0x00u, "calib type @+0x00");
_Static_assert(offsetof(cam3ad_ofe_calib_entry_t, pR)   == 0x08u, "calib pR @+0x08");
_Static_assert(offsetof(cam3ad_ofe_calib_entry_t, pGr)  == 0x10u, "calib pGr @+0x10");
_Static_assert(offsetof(cam3ad_ofe_calib_entry_t, pGb)  == 0x18u, "calib pGb @+0x18");
_Static_assert(offsetof(cam3ad_ofe_calib_entry_t, pB)   == 0x20u, "calib pB @+0x20");

/* ============================================================================
 * 1. OFEProfileManager::vt[0] FinalizeProfileProperty(this, pIn)
 *    Caller: camera.qcom.sm8750.so OFENode::PostPipelineCreate @ 0xaba7fc (x1 = sp+0x50)
 *    Callee: libcamxofehwl.so @ 0xdaa70 (vtable 0x11ea20 slot 0)
 * ============================================================================ */

/* Binary-verified OFESensorModeInfo
 * (libcamxofehwl.so @ 0xd0448..0xd0480, 0xdd724, 0xe4850, 0x5f0a4, 0x8deb0 & 0x8f6cc!) */
typedef struct cam3ad_ofe_sensor_mode {
	uint32_t sensorPixelFormat; /* +0x00: CamX::PixelFormat (0=RGGB,1=GRBG,2=GBRG,3=BGGR; <4 @ 0x5f0a4) */
	uint32_t width;             /* +0x04: sensor mode width (e.g. 4096) */
	uint32_t height;            /* +0x08: sensor mode height (e.g. 3072) */
	uint32_t cropLeft;          /* +0x0c: inclusive x_start (0); sensorW = (cropRight - cropLeft) + 1 */
	uint32_t cropTop;           /* +0x10: inclusive y_start (0); sensorH = (cropBottom - cropTop) + 1 */
	uint32_t cropRight;         /* +0x14: inclusive x_end (width - 1, e.g. 4095) */
	uint32_t cropBottom;        /* +0x18: inclusive y_end (height - 1, e.g. 3071) */
	uint32_t reserved1c[17];    /* +0x1c..+0x5f */
	uint32_t rawBitWidth;       /* +0x60: sensor RAW bit width (e.g. 10/12; read @ 0x8deb0 & 0x8f6cc!) */
	uint32_t reserved64[7];     /* +0x64..+0x7f */
} cam3ad_ofe_sensor_mode_t;

_Static_assert(sizeof(cam3ad_ofe_sensor_mode_t) == 0x80u, "OFESensorModeInfo must be 128 B (0x80)");
_Static_assert(offsetof(cam3ad_ofe_sensor_mode_t, sensorPixelFormat) == 0x00u, "sensorPixelFormat @+0x00");
_Static_assert(offsetof(cam3ad_ofe_sensor_mode_t, cropLeft)          == 0x0cu, "cropLeft @+0x0c");
_Static_assert(offsetof(cam3ad_ofe_sensor_mode_t, cropTop)           == 0x10u, "cropTop @+0x10");
_Static_assert(offsetof(cam3ad_ofe_sensor_mode_t, cropRight)         == 0x14u, "cropRight @+0x14");
_Static_assert(offsetof(cam3ad_ofe_sensor_mode_t, cropBottom)        == 0x18u, "cropBottom @+0x18");
_Static_assert(offsetof(cam3ad_ofe_sensor_mode_t, rawBitWidth)       == 0x60u, "rawBitWidth @+0x60");

/* 48-byte (0x30) OFE INPUT port descriptor element
 * (verified @ 0xc2da0, 0xc7c30..0xc7c44, 0xd04c4, 0xd0a18, 0xd4808..0xd4880, 0xdc684) */
typedef struct cam3ad_ofe_port_cfg {
	uint32_t    portId;        /* +0x00: non-zero OFEInputPortID (e.g. 0x0a RAW) */
	uint32_t    pad0;          /* +0x04 */
	const void *pImageFormat;  /* +0x08: non-NULL CamX::ImageFormat* (reads w@+0, h@+4, fmt@+0xc) */
	uint32_t    groupId;       /* +0x10: camera group index (0 for single cam; verified @ 0xd04d0, 0xd0a24) */
	uint32_t    reserved14[3]; /* +0x14..+0x1f */
	void       *pImageBuffer;  /* +0x20: Stock CamX::ImageBuffer* (read @ PatchImageBuffers 0xc7c38!) */
	uint32_t    isEnabled;     /* +0x28: MUST be 1 for active input port (verified @ 0xd04dc, 0xd0a60) */
	uint32_t    pad2c;         /* +0x2c */
} cam3ad_ofe_port_cfg_t;

_Static_assert(sizeof(cam3ad_ofe_port_cfg_t) == 0x30u, "OFE input port cfg element must be 48 B");
_Static_assert(offsetof(cam3ad_ofe_port_cfg_t, portId)       == 0x00u, "portId @+0x00");
_Static_assert(offsetof(cam3ad_ofe_port_cfg_t, pImageFormat) == 0x08u, "pImageFormat @+0x08");
_Static_assert(offsetof(cam3ad_ofe_port_cfg_t, groupId)      == 0x10u, "groupId @+0x10");
_Static_assert(offsetof(cam3ad_ofe_port_cfg_t, pImageBuffer) == 0x20u, "pImageBuffer @+0x20");
_Static_assert(offsetof(cam3ad_ofe_port_cfg_t, isEnabled)    == 0x28u, "isEnabled @+0x28");

/* 40-byte (0x28) OFE OUTPUT port descriptor element
 * (verified @ 0xc3570, 0xc6f84..0xc7008, 0xc7fac..0xc7fbc, 0xd0d08, 0xd10f0, 0xdd5c0):
 * FinalizeProfileProperty saves raw pOutputPorts ptr to this+0x560; PatchImageBuffers dereferences
 * +0x18 ppImageBuffer (*ppImageBuffer @ 0xc7fbc — NULL causes far=0 SIGSEGV!) and +0x20 numBuffers! */
typedef struct cam3ad_ofe_out_port_cfg {
	uint32_t    portId;        /* +0x00: non-zero OFEOutputPortID (1=DispFull, 2=DS4, 3=DS16, 4=DS64) */
	uint32_t    pad0;          /* +0x04 */
	const void *pImageFormat;  /* +0x08: non-NULL CamX::ImageFormat* */
	uint64_t    reserved10;    /* +0x10..+0x17 */
	void      **ppImageBuffer; /* +0x18: DOUBLE pointer (&img_buf) dereferenced @ 0xc7fb4..0xc7fbc! */
	uint32_t    numBuffers;    /* +0x20: number of buffers (1u; read @ 0xc7fb8!) */
	uint32_t    isEnabled;     /* +0x24: MUST be 1u for active output port (checked @ ReconfigIO 0xc6fcc!) */
} cam3ad_ofe_out_port_cfg_t;

_Static_assert(sizeof(cam3ad_ofe_out_port_cfg_t) == 0x28u, "OFE output port cfg element must be 40 B");
_Static_assert(offsetof(cam3ad_ofe_out_port_cfg_t, portId)        == 0x00u, "portId @+0x00");
_Static_assert(offsetof(cam3ad_ofe_out_port_cfg_t, pImageFormat)  == 0x08u, "pImageFormat @+0x08");
_Static_assert(offsetof(cam3ad_ofe_out_port_cfg_t, ppImageBuffer) == 0x18u, "ppImageBuffer @+0x18");
_Static_assert(offsetof(cam3ad_ofe_out_port_cfg_t, numBuffers)    == 0x20u, "numBuffers @+0x20");
_Static_assert(offsetof(cam3ad_ofe_out_port_cfg_t, isEnabled)     == 0x24u, "isEnabled @+0x24");

typedef struct cam3ad_ofe_finalize_profile_in {
	const cam3ad_ofe_port_cfg_t     *pInputPorts;         /* +0x00 -> this+0x550 (48 B/elem) */
	uint32_t                         numInputPorts;       /* +0x08 -> this+0x558 (must be 1..0x3e) */
	uint32_t                         pad0c;               /* +0x0c */
	const cam3ad_ofe_out_port_cfg_t *pOutputPorts;        /* +0x10 -> this+0x560 (40 B/elem!) */
	uint32_t                         numOutputPorts;      /* +0x18 -> this+0x568 (must be 1..0x16) */
	uint32_t                         pad1c;               /* +0x1c */
	uint32_t                         numCameraGroups;     /* +0x20 -> this+0x570 (1 for single cam) */
	uint32_t                         fps;                 /* +0x24 -> this+0x574 (from GetFPSAndBatchSize) */
	const cam3ad_ofe_sensor_mode_t  *pSensorMode;         /* +0x28 -> this+0x578 (REQUIRED! FillGeoLibInitInput @ 0xd0438) */
	uint32_t                         maxBatchSize;        /* +0x30 -> this+0x580 (from GetFPSAndBatchSize, e.g. 1) */
	uint32_t                         sysCacheSCID;        /* +0x34 -> this+0x584 & this+0x20b8 (0xFFFF = disabled) */
	uint32_t                         reserved38[3];       /* +0x38..+0x43 */
	uint32_t                         profileFlags;        /* +0x44 -> this+0x594 (mainOut mode: 0=Display) */
	float                            maxSrScaling;        /* +0x48 -> this+0x598 & this+0x540 (default 1.0f @ 0xd070c) */
	uint32_t                         pad4c;               /* +0x4c */
	const float                     *pVidOutFov;          /* +0x50 -> optional float[2]* (NULL -> vidOutSize) */
	const float                     *pDispOutFov;         /* +0x58 -> optional float[2]* (NULL -> dispOutSize) */
	const float                     *pAiOutFov;           /* +0x60 -> optional float[2]* (NULL -> aiOutSize) */
	uint32_t                         initStripingLibrary; /* +0x68 -> 1 invokes InitializeStripingLibrary (@ 0xdb524) */
	uint32_t                         pad6c;               /* +0x6c */
} cam3ad_ofe_finalize_profile_in_t;

_Static_assert(sizeof(cam3ad_ofe_finalize_profile_in_t) == 0x70u, "OFEFinalizeProfileIn must be 112 B");
_Static_assert(offsetof(cam3ad_ofe_finalize_profile_in_t, pInputPorts)         == 0x00u, "pInputPorts @+0x00");
_Static_assert(offsetof(cam3ad_ofe_finalize_profile_in_t, numInputPorts)       == 0x08u, "numInputPorts @+0x08");
_Static_assert(offsetof(cam3ad_ofe_finalize_profile_in_t, pOutputPorts)        == 0x10u, "pOutputPorts @+0x10");
_Static_assert(offsetof(cam3ad_ofe_finalize_profile_in_t, numOutputPorts)      == 0x18u, "numOutputPorts @+0x18");
_Static_assert(offsetof(cam3ad_ofe_finalize_profile_in_t, numCameraGroups)     == 0x20u, "numCameraGroups @+0x20");
_Static_assert(offsetof(cam3ad_ofe_finalize_profile_in_t, fps)                 == 0x24u, "fps @+0x24");
_Static_assert(offsetof(cam3ad_ofe_finalize_profile_in_t, pSensorMode)         == 0x28u, "pSensorMode @+0x28");
_Static_assert(offsetof(cam3ad_ofe_finalize_profile_in_t, maxBatchSize)        == 0x30u, "maxBatchSize @+0x30");
_Static_assert(offsetof(cam3ad_ofe_finalize_profile_in_t, sysCacheSCID)        == 0x34u, "sysCacheSCID @+0x34");
_Static_assert(offsetof(cam3ad_ofe_finalize_profile_in_t, profileFlags)        == 0x44u, "profileFlags @+0x44");
_Static_assert(offsetof(cam3ad_ofe_finalize_profile_in_t, maxSrScaling)        == 0x48u, "maxSrScaling @+0x48");
_Static_assert(offsetof(cam3ad_ofe_finalize_profile_in_t, initStripingLibrary) == 0x68u, "initStripingLibrary @+0x68");

/* ============================================================================
 * 2. OFEProfileManager::vt[2] SetupDeviceResource(this, pInOut)
 *    Caller: camera.qcom.sm8750.so OFENode::PostPipelineCreate @ 0xaba920 (x1 = sp+0xc0)
 *    Callee: libcamxofehwl.so @ 0xdc350 (vtable 0x11ea20 slot 2, +0x10)
 * ============================================================================ */
typedef struct cam3ad_ofe_setup_device_res_in {
	int32_t         hDeviceOut;     /* +0x00: output CSL device handle (inspected @ 0xaba928) */
	uint32_t        pad04;          /* +0x04 */
	const uint32_t *pDeviceIndices; /* +0x08: Node::DeviceIndices() (non-NULL, e.g. &devIdx) */
	int32_t         hCSLSession;    /* +0x10: Node::GetCSLSession() -> this+0x2c4 */
	uint32_t        isSecureMode;   /* +0x14: Node::IsSecureMode() (0 = non-secure) */
	uint32_t        maxBufferCount; /* +0x18: Node::GetPipelineDataInfo()->+0x04 (e.g. 4..8) */
	uint32_t        setupStage;     /* +0x1c: 0 = AcquireDevice + ConfigIO; 1 = CreateBufferManagers */
} cam3ad_ofe_setup_device_res_in_t;

_Static_assert(sizeof(cam3ad_ofe_setup_device_res_in_t) == 0x20u, "OFESetupDeviceResourceIn must be 32 B");
_Static_assert(offsetof(cam3ad_ofe_setup_device_res_in_t, hDeviceOut)     == 0x00u, "hDeviceOut @+0x00");
_Static_assert(offsetof(cam3ad_ofe_setup_device_res_in_t, pDeviceIndices) == 0x08u, "pDeviceIndices @+0x08");
_Static_assert(offsetof(cam3ad_ofe_setup_device_res_in_t, hCSLSession)    == 0x10u, "hCSLSession @+0x10");
_Static_assert(offsetof(cam3ad_ofe_setup_device_res_in_t, isSecureMode)   == 0x14u, "isSecureMode @+0x14");
_Static_assert(offsetof(cam3ad_ofe_setup_device_res_in_t, maxBufferCount) == 0x18u, "maxBufferCount @+0x18");
_Static_assert(offsetof(cam3ad_ofe_setup_device_res_in_t, setupStage)     == 0x1cu, "setupStage @+0x1c");

/* ============================================================================
 * 3. OFEProfileManager::vt[3] HWLExecute(this, pIn, pOut)
 *    Caller: camera.qcom.sm8750.so OFENode::ExecuteProcessRequest @ 0xac117c
 *            (x1 = sp+0x43d8, memset 0xc38 B @ 0xabce10; x2 = sp+0x170, memset 0x4268 B @ 0xabce50)
 *    Callee: libcamxofehwl.so @ 0xe1180 (vtable 0x11ea20 slot 3, +0x18)
 * ============================================================================ */

/* Per-port INPUT IO entry passed via OFEExecuteIn.pInputConfigIO (verified @ 0xe1998..0xe19f8) */
typedef struct cam3ad_ofe_exec_port {
	uint32_t       portId;       /* +0x00: passed as resourceType to Packet::AddIOConfig */
	uint32_t       pad04;        /* +0x04 */
	void          *pImageBuffer; /* +0x08: Stock CamX::ImageBuffer* (single ptr; must pass CFI!) */
	const int32_t *pFence;       /* +0x10: optional CSL fence ptr (NULL => numFences = 0) */
} cam3ad_ofe_exec_port_t;

_Static_assert(sizeof(cam3ad_ofe_exec_port_t) == 0x18u, "OFE exec input port entry must be 24 B");
_Static_assert(offsetof(cam3ad_ofe_exec_port_t, portId)       == 0x00u, "portId @+0x00");
_Static_assert(offsetof(cam3ad_ofe_exec_port_t, pImageBuffer) == 0x08u, "pImageBuffer @+0x08");
_Static_assert(offsetof(cam3ad_ofe_exec_port_t, pFence)       == 0x10u, "pFence @+0x10");

/* Per-port OUTPUT IO entry passed via OFEExecuteIn.pOutputConfigIO (verified @ 0xe1d98..0xe1f54:
 *   stride = 32 B [lsl x20, x22, #5], +0x08 = IImageBuffer** DOUBLE pointer, +0x10 = non-zero *pFence!) */
typedef struct cam3ad_ofe_exec_out_port {
	uint32_t       portId;        /* +0x00: OFEOutputPortID passed to Packet::AddIOConfig */
	uint32_t       pad04;         /* +0x04 */
	void         **ppImageBuffer; /* +0x08: DOUBLE pointer (&img_buf) dereferenced @ 0xe1da4..0xe1da8! */
	const int32_t *pFence;        /* +0x10: non-NULL ptr with *pFence != 0 (checked @ 0xe1db0..0xe1dbc!) */
	uint32_t       numBuffers;    /* +0x18: number of buffers (1) */
	uint32_t       pad1c;         /* +0x1c */
} cam3ad_ofe_exec_out_port_t;

_Static_assert(sizeof(cam3ad_ofe_exec_out_port_t) == 0x20u, "OFE exec output port entry must be 32 B");
_Static_assert(offsetof(cam3ad_ofe_exec_out_port_t, portId)        == 0x00u, "portId @+0x00");
_Static_assert(offsetof(cam3ad_ofe_exec_out_port_t, ppImageBuffer) == 0x08u, "ppImageBuffer @+0x08");
_Static_assert(offsetof(cam3ad_ofe_exec_out_port_t, pFence)        == 0x10u, "pFence @+0x10");
_Static_assert(offsetof(cam3ad_ofe_exec_out_port_t, numBuffers)    == 0x18u, "numBuffers @+0x18");

/* Per-port GeoLib INPUT descriptor passed via OFEExecuteIn.pGeoLibInputPorts (+0x78, count @ +0x80)
 * Binary-verified @ libcamxofehwl.so:0xd47e0..0xd4978 & 0xd5ba0 (stride = 0x30 = 48 B):
 *   +0x00 = portId (e.g. CAM3AD_OFE_IN_PORT_RAW = 0x0a), +0x20 = CamX::ImageBuffer*, +0x28 = isEnabled (1u). */
typedef struct cam3ad_ofe_geolib_in_port {
	uint32_t    portId;        /* +0x00: OFEInputPortID (0x0a RAW -> 0xd5ba0 returns 0 != 3) */
	uint32_t    pad04;         /* +0x04 */
	const void *pImageFormat;  /* +0x08: CamX::ImageFormat* (matches cam3ad_ofe_port_cfg_t 1:1) */
	uint32_t    reserved10[4]; /* +0x10..+0x1f */
	void       *pImageBuffer;  /* +0x20: Stock CamX::ImageBuffer* (GetFormat(0) called @ 0xd4880!) */
	uint32_t    isEnabled;     /* +0x28: MUST be 1u (checked @ 0xd4834..0xd483c!) */
	uint32_t    pad2c;         /* +0x2c */
} cam3ad_ofe_geolib_in_port_t;

_Static_assert(sizeof(cam3ad_ofe_geolib_in_port_t) == 0x30u, "OFE GeoLib input port must be 48 B (0x30)");
_Static_assert(offsetof(cam3ad_ofe_geolib_in_port_t, portId)       == 0x00u, "portId @+0x00");
_Static_assert(offsetof(cam3ad_ofe_geolib_in_port_t, pImageFormat) == 0x08u, "pImageFormat @+0x08");
_Static_assert(offsetof(cam3ad_ofe_geolib_in_port_t, pImageBuffer) == 0x20u, "pImageBuffer @+0x20");
_Static_assert(offsetof(cam3ad_ofe_geolib_in_port_t, isEnabled)    == 0x28u, "isEnabled @+0x28");

/* Binary-verified LSC502 Tintless232 Bayer Grid stats payload (0x54020 B = 344,096 B).
 * Verified across:
 *   - libcamxofehwl.so:0x9eb6c..0x9ebe0 (OFEHWLLSC502 forces w24=0 -> 32x24=768 cells, copies
 *     OFEExecuteIn +0x370/+0x374/+0x398/+0x3b0/+0x3b4 & +0x8f0 pTintlessStats)
 *   - libhwliqinterface2.so:0x23d908..0x23d9d0 (satLimit @+0x0c..+0x18, uqsub #1 -> 16382) & 0x23e1b4 (memcpy 0x54020 B)
 *   - libcamxtintlessalgo.so:0xca58..0xca6c (TintlessWrapper), 0xe24c..0xe344 (TintlessCoreInit 32x24),
 *     0xcd94 & 0xf69c..0xf840 (TintlessCoreProcess: flags@+0x00, numCells==768@+0x04, bank rSum@+0x00..rCount@+0x28) */
#define CAM3AD_OFE_TINTLESS_GRID_COLS      64u
#define CAM3AD_OFE_TINTLESS_GRID_ROWS      48u
#define CAM3AD_OFE_TINTLESS_GRID_CELLS     (CAM3AD_OFE_TINTLESS_GRID_COLS * CAM3AD_OFE_TINTLESS_GRID_ROWS)
#define CAM3AD_OFE_TINTLESS_32X24_COLS     32u
#define CAM3AD_OFE_TINTLESS_32X24_ROWS     24u
#define CAM3AD_OFE_TINTLESS_32X24_CELLS    (CAM3AD_OFE_TINTLESS_32X24_COLS * CAM3AD_OFE_TINTLESS_32X24_ROWS)
#define CAM3AD_OFE_TINTLESS_SAT_LIMIT_14B  16383u
#define CAM3AD_OFE_TINTLESS_FLAG_BG_VALID  0x02u

typedef struct cam3ad_ofe_tintless_bg_bank {
	uint64_t rSum;       /* +0x00 (verified @ libcamxtintlessalgo.so:0xf720) */
	uint64_t bSum;       /* +0x08 (verified @ 0xf7c0) */
	uint64_t grSum;      /* +0x10 (verified @ 0xf750, 0xfb80) */
	uint64_t gbSum;      /* +0x18 (verified @ 0xf788, 0xfb44) */
	uint64_t reserved20; /* +0x20 */
	uint16_t rCount;     /* +0x28 (verified @ 0xf72c; <= (subgridW/2)*(subgridH/2)) */
	uint16_t bCount;     /* +0x2a (verified @ 0xf7d4) */
	uint16_t grCount;    /* +0x2c (verified @ 0xf764, 0xfb8c) */
	uint16_t gbCount;    /* +0x2e (verified @ 0xf79c, 0xfb50) */
	uint64_t reserved30; /* +0x30 */
} cam3ad_ofe_tintless_bg_bank_t;

typedef struct cam3ad_ofe_tintless_bg_cell {
	cam3ad_ofe_tintless_bg_bank_t nonSat; /* +0x00..+0x37 (56 B) */
	cam3ad_ofe_tintless_bg_bank_t sat;    /* +0x38..+0x6f (56 B) */
} cam3ad_ofe_tintless_bg_cell_t;

typedef struct cam3ad_ofe_tintless_stats {
	uint8_t                       flags;      /* +0x00: bit 1 (0x02) = valid BG stats (0x70 stride) */
	uint8_t                       pad01[3];   /* +0x01..+0x03 */
	uint32_t                      numCells;   /* +0x04: 768u for OFEHWLLSC502 32x24 (0xcd94 & 0xf6a0) */
	uint32_t                      pad08;      /* +0x08..+0x0b */
	uint32_t                      satLimitR;  /* +0x0c: 16383u (uqsub #1 -> 16382 @ Slot B L155607) */
	uint32_t                      satLimitB;  /* +0x10 */
	uint32_t                      satLimitGr; /* +0x14 */
	uint32_t                      satLimitGb; /* +0x18 */
	uint32_t                      pad1c;      /* +0x1c */
	cam3ad_ofe_tintless_bg_cell_t cells[CAM3AD_OFE_TINTLESS_GRID_CELLS]; /* +0x20..+0x5401f */
} cam3ad_ofe_tintless_stats_t;

_Static_assert(sizeof(cam3ad_ofe_tintless_bg_bank_t) == 0x38u,    "Tintless BG bank must be 56 B (0x38)");
_Static_assert(sizeof(cam3ad_ofe_tintless_bg_cell_t) == 0x70u,    "Tintless BG cell must be 112 B (0x70)");
_Static_assert(sizeof(cam3ad_ofe_tintless_stats_t)   == 0x54020u, "Tintless stats must be 344,096 B (0x54020)");
_Static_assert(offsetof(cam3ad_ofe_tintless_bg_bank_t, rSum)    == 0x00u, "rSum @+0x00");
_Static_assert(offsetof(cam3ad_ofe_tintless_bg_bank_t, bSum)    == 0x08u, "bSum @+0x08");
_Static_assert(offsetof(cam3ad_ofe_tintless_bg_bank_t, grSum)   == 0x10u, "grSum @+0x10");
_Static_assert(offsetof(cam3ad_ofe_tintless_bg_bank_t, gbSum)   == 0x18u, "gbSum @+0x18");
_Static_assert(offsetof(cam3ad_ofe_tintless_bg_bank_t, rCount)  == 0x28u, "rCount @+0x28");
_Static_assert(offsetof(cam3ad_ofe_tintless_bg_bank_t, bCount)  == 0x2au, "bCount @+0x2a");
_Static_assert(offsetof(cam3ad_ofe_tintless_bg_bank_t, grCount) == 0x2cu, "grCount @+0x2c");
_Static_assert(offsetof(cam3ad_ofe_tintless_bg_bank_t, gbCount) == 0x2eu, "gbCount @+0x2e");
_Static_assert(offsetof(cam3ad_ofe_tintless_stats_t, flags)     == 0x00u, "flags @+0x00");
_Static_assert(offsetof(cam3ad_ofe_tintless_stats_t, numCells)  == 0x04u, "numCells @+0x04");
_Static_assert(offsetof(cam3ad_ofe_tintless_stats_t, satLimitR) == 0x0cu, "satLimitR @+0x0c");
_Static_assert(offsetof(cam3ad_ofe_tintless_stats_t, cells)     == 0x20u, "cells @+0x20");

typedef struct cam3ad_ofe_hwl_execute_in {
	uint32_t                              isRealTime;           /* +0x0000 */
	uint32_t                              isMultiCamera;        /* +0x0004 (Node::IsMultiCamera()) */
	uint64_t                              reserved0008;         /* +0x0008 */
	uint64_t                              requestId;            /* +0x0010 (frameID -> GetBuffer & Packet) */
	uint32_t                              activeGroupIdx;       /* +0x0018 */
	/* Binary-verified @ libcamxofehwl.so:0xe5030->0xc7bb8->0x76628/0x7686c (PatchPassImageBuffers)
	 * & 0xe554c->0x75f28 (FillFrameProcessCmd HFI cmd0+0x18): numBatchedFrames (MUST be >= 1u;
	 * leaving 0 silently skipped ALL 38 OFE IO + SCRATCH_IO cam_patch_desc relocations!). */
	uint32_t                              numBatchedFrames;     /* +0x001c (MUST be 1u for single-frame!) */
	uint32_t                              batchIndex;           /* +0x0020 */
	uint32_t                              passIndex;            /* +0x0024 */
	void                                 *pTuningDataManager;   /* +0x0028 (CamX::TuningDataManager*; checked @ 0xe3690!) */
	const cam3ad_chi_tuning_mode_param_t *pTuningModeParam;     /* +0x0030 (60 B ChiTuningModeParameter*; checked @ 0xe3698!) */
	uint32_t                              tuningModeFlags;      /* +0x0038 */
	uint32_t                              pad003c;              /* +0x003c */
	uint32_t                              cameraId;             /* +0x0040 (checked vs this+0x2140) */
	uint32_t                              profileId;            /* +0x0044 */
	uint32_t                              domainId;             /* +0x0048 (verified @ 0xe22e8 & 0x2eea8; 0 for single cam) */
	uint32_t                              groupIndex;           /* +0x004c (indexes m_pGeoLibInitInputs[groupIndex] @ 0xd35a4! MUST be 0!) */
	uint32_t                              hwPassModeOut;        /* +0x0050 (written by callee from this+0x590) */
	uint32_t                              frameControlFlags[2]; /* +0x0054..+0x005b */
	uint32_t                              pad005c;              /* +0x005c */
	float                                *pTriggerDataCur;      /* +0x0060 (writable float[104]; written @ 0xe523c!) */
	float                                *pTriggerDataPrev;     /* +0x0068 (writable float[104]; FillMasterTriggerDataMask @ 0xe3770) */
	void                                 *p3AAndSensorData;     /* +0x0070 */
	const cam3ad_ofe_geolib_in_port_t    *pGeoLibInputPorts;    /* +0x0078 (48 B/elem read @ FillGeoLibFrameInputSizes 0xd4808!) */
	uint32_t                              numGeoLibInputPorts;  /* +0x0080 (MUST be >= 1 @ 0xd47e4..0xd47e8, else rc=4!) */
	/* Binary-verified Anchor Bayer PSM & 3A/LSC/WB fields (libcamxofehwl.so & camera.qcom.sm8750.so):
	 *   +0x0084 primaryInputPortCFAPattern (0 = Bayer; non-zero disables cg142 @ 0x8f060 & pdpc33 @ 0xa3120!)
	 *   +0x0088 isBayerProcessDone (0 = Bayer active; 1 disables abfbincorr45/cg142/lsc502/pdpc33/wb14!) */
	uint32_t                              primaryInputPortCFAPattern; /* +0x0084 (0 = Bayer) */
	uint32_t                              isBayerProcessDone;   /* +0x0088 (0 = process Bayer in OFE) */
	uint32_t                              reserved008c[3];      /* +0x008c..+0x0097 */
	const cam3ad_ofe_exec_port_t         *pInputConfigIO;       /* +0x0098 (active input port, 24 B) */
	const cam3ad_ofe_exec_out_port_t     *pOutputConfigIO;      /* +0x00a0 (active output ports, 32 B/elem) */
	uint32_t                              numInputConfigIO;     /* +0x00a8 */
	uint32_t                              numOutputConfigIO;    /* +0x00ac (loop bound @ 0xe1fb8) */
	/* Binary-verified @ OFEHWLSWTMC::FillDependenceData (0xa6440..0xa6564) & OFEHWLLSC502 (0x9ebf8..0x9ec30):
	 *   +0x00b0 lscAecGain, +0x00b8 luxIndex, +0x00c0 prevLuxIndex, +0x00c4 lscDrcGain,
	 *   +0x00c8 drcGain, +0x00cc drcGainDark (unlocks real GTM133 4 DMI + LTM203 8 DMI curves!). */
	float                                 lscAecGain;           /* +0x00b0 (LSC502 @ 0x9ebfc) */
	uint32_t                              reserved00b4;         /* +0x00b4 */
	float                                 luxIndex;             /* +0x00b8 (SWTMC @ 0xa6488, LSC502 @ 0x9ec30) */
	uint32_t                              reserved00bc;         /* +0x00bc */
	float                                 prevLuxIndex;         /* +0x00c0 (SWTMC @ 0xa648c) */
	float                                 lscDrcGain;           /* +0x00c4 (LSC502 @ 0x9ebf8) */
	float                                 drcGain;              /* +0x00c8 (SWTMC ldp s3,s4 @ 0xa6494) */
	float                                 drcGainDark;          /* +0x00cc (SWTMC ldp s3,s4 @ 0xa6494) */
	/* Binary-verified @ camxofelsc502.cpp (libcamxofehwl.so:0x9eb80..0x9ebdc):
	 * LSC502 Tintless232 AWB gain & scale pairs copied when pTintlessStats != NULL. */
	float                                 tintlessAwbGains[3];  /* +0x00d0..+0x00db (R/G/B) */
	float                                 tintlessAwbScale[3];  /* +0x00dc..+0x00e7 (R/G/B scale) */
	uint8_t                               reserved00e8[0x18];   /* +0x00e8..+0x00ff */
	/* Binary-verified @ lsc502 (0x9eee0..0x9ef3c), wb14 (0xa7fa8..0xa820c) & OFENode (0xac90c0..0xac9ccc): */
	float                                 digitalGain;          /* +0x0100 (>= 1.0f; lsc502 & wb14 predictive gain) */
	uint8_t                               reserved0104[0x64];   /* +0x0104..+0x0167 */
	float                                 awbGainG;             /* +0x0168 (>= 1.0f; AWB green gain) */
	float                                 awbGainB;             /* +0x016c (>= 1.0f; AWB blue gain) */
	float                                 awbGainR;             /* +0x0170 (>= 1.0f; AWB red gain) */
	float                                 awbCCT;               /* +0x0174 (Kelvin, e.g. 5200.0f @ 0xac9c5c) */
	/* Binary-verified #666/#680 @ camxofecg142.cpp (libcamxofehwl.so:0x8ee98 -> ldr s0,[x8,#0x178]):
	 * 0.0f zeros CG142 registers 0x00d270/0x00d274! Must be 1.0f (digitalGain). */
	float                                 blsDigitalGain;       /* +0x0178 (1.0f) */
	uint32_t                              reserved017c[2];      /* +0x017c..+0x0183 */
	/* Binary-verified LSC502 / ABFBincorr451 sensor crop geometry (OFENode 0xac93d4..0xac946c): */
	uint32_t                              sensorCropFullWidth;  /* +0x0184 */
	uint32_t                              sensorCropFullHeight; /* +0x0188 */
	uint32_t                              sensorCropOutWidth;   /* +0x018c */
	uint32_t                              sensorCropOutHeight;  /* +0x0190 */
	uint32_t                              sensorCropOffsetX;    /* +0x0194 */
	uint32_t                              sensorCropOffsetY;    /* +0x0198 */
	uint32_t                              sensorCropScaleX;     /* +0x019c (1u) */
	uint32_t                              sensorCropScaleY;     /* +0x01a0 (1u) */
	uint32_t                              sensorCropBinning;    /* +0x01a4 (1u) */
	uint32_t                              reserved01a8;         /* +0x01a8..+0x01ab */
	uint8_t                               highlightKeepEnable;  /* +0x01ac (SWTMC @ 0xa6530; 0u) */
	uint8_t                               gtmCompensationEnable;/* +0x01ad (SWTMC @ 0xa653c; 0u) */
	uint8_t                               pad01ae[2];           /* +0x01ae..+0x01af */
	uint32_t                              reserved01b0;         /* +0x01b0..+0x01b3 */
	float                                 scaleRatioWB;         /* +0x01b4 (SWTMC @ 0xa6484; fmaxnm(val, 1.0f)) */
	uint32_t                              wbUseUnityGains;      /* +0x01b8 (0u = use awbGainG/B/R @ 0xa7fa8) */
	float                                 drcOrDigitalGain;     /* +0x01bc (1.0f; decoupled from drc_gain!) */
	float                                 satZoomScale;         /* +0x01c0 (written @ 0xac1138) */
	uint32_t                              longResidualOffset;   /* +0x01c4 (BLS131 pass 0x15 @ 0x8d694) */
	uint32_t                              shortResidualOffset;  /* +0x01c8 (BLS131 pass 0x11 @ 0x8d65c) */
	/* Binary-verified @ camxofecg142.cpp (libcamxofehwl.so:0x8f8fc..0x8f95c):
	 * Optional per-channel dynamic black level override (0 => use Chromatix static BL). */
	float                                 dynamicBlackLevelShort[4]; /* +0x01cc..+0x01db */
	float                                 dynamicBlackLevelLong[4];  /* +0x01dc..+0x01eb */
	uint8_t                               reserved01ec[0x14];        /* +0x01ec..+0x01ff */
	/* Binary-verified #666 @ camxofewb14.cpp (0xa8168..0xa81b8 & 0xa7f88..0xa7f94) & cc131 (0x8e658..0x8e68c):
	 * When isAutoWBCCMode (+0x204) == 0 && +0x2c8 == 0, WB14 enters manual mode (3) and loads
	 * zeroed wbManualGainG/B/R (+0x2b8/+0x2c0/+0x2b4), zeroing 0x00d868/0x00d86c/0x00d870!
	 * Setting isAutoWBCCMode=1, ccManualMode=0, wbManualMode=0 unlocks Auto AWB + Auto CC131! */
	uint32_t                              ccManualMode;         /* +0x0200 (0u = Auto CC131 @ 0x8e68c) */
	uint8_t                               isAutoWBCCMode;       /* +0x0204 (1u = Auto WB14/CC131 @ 0xa8168 & 0x8e658) */
	uint8_t                               reserved0205[0x27];   /* +0x0205..+0x022b */
	/* Binary-verified @ camxofecg142.cpp (libcamxofehwl.so:0x8f100..0x8f1fc & 0x8fa7c..0x8faa8):
	 *   +0x022c postRawBoostMode: 3 -> override blsDigitalGain with postRawDigitalGainF (+0x0234)
	 *   +0x0230 postRawSensitivityBoostPct: >= 1 -> override blsDigitalGain = pct / 100.0f
	 *   +0x0234 postRawDigitalGainF: float gain override when postRawBoostMode == 3
	 *   +0x0238 postRawInternalGainF: float internal post-raw gain (* 100 -> CG142 internal +0x28) */
	uint32_t                              postRawBoostMode;          /* +0x022c */
	int32_t                               postRawSensitivityBoostPct;/* +0x0230 */
	float                                 postRawDigitalGainF;       /* +0x0234 */
	float                                 postRawInternalGainF;      /* +0x0238 */
	uint8_t                               reserved023c[0x74];        /* +0x023c..+0x02af */
	uint32_t                              wbManualMode;         /* +0x02b0 (0u = Auto AWB @ 0xa81b8) */
	float                                 wbManualGainR;        /* +0x02b4 (manual fallback @ 0xa7f94) */
	float                                 wbManualGainG;        /* +0x02b8 (manual fallback @ 0xa7f88) */
	uint32_t                              reserved02bc;         /* +0x02bc */
	float                                 wbManualGainB;        /* +0x02c0 (manual fallback @ 0xa7f90) */
	uint8_t                               reserved02c4[0xac];   /* +0x02c4..+0x036f */
	/* Binary-verified @ libcamxofehwl.so:0x9eb6c..0x9eb90 & libcamxtintlessalgo.so:0xca58..0xca6c, 0xe26c..0xe344:
	 * OFEHWLLSC502 copies these 5 BG-grid geometry fields into pTintlessConfig (+0x24..+0x48); leaving any 0
	 * causes TintlessCoreInit to fail with -7 on every shot! */
	uint32_t                              tintlessBgNumCols;    /* +0x0370 (32u -> x1_core+0x1c checked ==0x20) */
	uint32_t                              tintlessBgNumRows;    /* +0x0374 (24u -> x1_core+0x18 checked ==0x18) */
	uint8_t                               reserved0378[0x20];   /* +0x0378..+0x0397 */
	uint32_t                              tintlessBgBitDepth;   /* +0x0398 (14u -> 1<<14 >= satLimit @ 0xe318) */
	uint8_t                               reserved039c[0x14];   /* +0x039c..+0x03af */
	uint32_t                              tintlessBgSubgridHeight; /* +0x03b0 (128u -> rev64 -> x1_core+0x14) */
	uint32_t                              tintlessBgSubgridWidth;  /* +0x03b4 (128u -> rev64 -> x1_core+0x10) */
	uint8_t                               reserved03b8[0x528];  /* +0x03b8..+0x08df */
	uint64_t                              satTransformPtr;      /* +0x08e0 (written @ 0xac1130) */
	uint32_t                              lscSensorCropValid;   /* +0x08e8 (1u @ 0xacaba0; enters lsc502 @ 0x9f10c) */
	uint32_t                              pad08ec;              /* +0x08ec..+0x08ef */
	const cam3ad_ofe_tintless_stats_t    *pTintlessStats;       /* +0x08f0 (LSC502 Tintless @ 0x9ebe0; NULL offline) */
	const cam3ad_ofe_tintless_stats_t    *pTintlessStatsExp1;   /* +0x08f8 (optional HDR exp1) */
	const cam3ad_ofe_tintless_stats_t    *pTintlessStatsExp2;   /* +0x0900 (optional HDR exp2) */
	uint8_t                               reserved0908[0x30];   /* +0x0908..+0x0937 */
	void                                 *pLTMStats;            /* +0x0938 (SWTMC LTM stats @ 0xa6478; NULL offline) */
	uint32_t                              numExtraConfigs;      /* +0x0940 */
	uint32_t                              pad0944;              /* +0x0944 */
	void                                 *pExtraConfigs;        /* +0x0948 */
	/* Binary-verified @ libcamxofehwl.so:0x8de98, 0x8f224, 0x8f6b4, 0x92e74, 0x9f1bc, 0xa5cb4, 0x9de2c & 0xe37e8:
	 * Unconditionally dereferenced (NO cbz!) by OFE IQ modules for +0x00 pixelFormat, +0x60 rawBitWidth,
	 * AND k=20 (0x9de2c..0x9de50) reads u32 [+0x888]! Must point to a >=0x900 B buffer (ofe_scratch->sensor_mode_ext). */
	const cam3ad_ofe_sensor_mode_t       *pSensorMode;          /* +0x0950 (REQUIRED non-NULL, >=0x900 B!) */
	/* Binary-verified @ libcamxofehwl.so:0xa9c00..0xa9c08 (k=30): ldr x8,[x24,#0x958]; ldr w9,[x8,#0x14] (NO cbz!). */
	void                                 *pExtraIQ0958;         /* +0x0958 (REQUIRED non-NULL, >=0x100 B zeroed!) */
	uint8_t                               reserved0960[0x50];   /* +0x0960..+0x09af */
	/* Binary-verified @ OFENode (0xabe574..0xabe63c) & libcamxofehwl.so (0x86cd8, 0x8f8cc, 0xa31fc, 0xa7ff4):
	 *   1 = normal single-exposure Bayer RAW, 3 = multi-exposure/HDR Bayer RAW */
	uint8_t                               rawPipelineMode;      /* +0x09b0 (1 = normal Bayer RAW) */
	uint8_t                               pad09b1[3];           /* +0x09b1..+0x09b3 */
	uint32_t                              numFaces;             /* +0x09b4 */
	uint8_t                               reserved09b8[0x3c];   /* +0x09b8..+0x09f3 */
	/* Verified @ FillGeoLibFrameInput 0xd374c..0xd3798, 0xd55a8..0xd569c & log 0x229de:
	 *   parentCropWindow {left, top, width, height} @ +0x9f4..+0xa00
	 *   refCropWindow {width, height}               @ +0xa04..+0xa08
	 * Leaving parentCropWidth/Height 0 divides 0.0f/0.0f = NaN! */
	int32_t                               parentCropLeft;       /* +0x09f4 (0) */
	int32_t                               parentCropTop;        /* +0x09f8 (0) */
	int32_t                               parentCropWidth;      /* +0x09fc (e.g. 4096) */
	int32_t                               parentCropHeight;     /* +0x0a00 (e.g. 3072) */
	int32_t                               refCropWidth;         /* +0x0a04 (e.g. 4096) */
	int32_t                               refCropHeight;        /* +0x0a08 (e.g. 3072) */
	uint32_t                              pad0a0c;              /* +0x0a0c */
	/* Binary-verified @ libcamxofehwl.so:0xd4250, 0xd4318, 0xd45a0..0xd45d8, 0x8f13c & 0x906bc:
	 * Per-pass CamX::ImageFormat* array translated via 0xd1a10 -> NcLib inputFormat (fixes rc=67108866!). */
	const void                           *pPassInputFormat[3];  /* +0x0a10..+0x0a27 (REQUIRED non-NULL!) */
	void                                 *pSimInputFlags;       /* +0x0a28 (reads u32 [+0x20] @ 0xe534c) */
	uint64_t                             *pTriggerMask;         /* +0x0a30 (16 B EnumTriggerMaskStruct* @ 0x9a834) */
	uint64_t                              reserved0a38;         /* +0x0a38 */
	uint32_t                              reconfigFlags;        /* +0x0a40 */
	uint8_t                               reserved0a44[0x4c];   /* +0x0a44..+0x0a8f */
	void                                 *pStatsData;           /* +0x0a90 */
	uint8_t                               reserved0a98[0x168];  /* +0x0a98..+0x0bff */
	/* Binary-verified @ libcamxofehwl.so:0x8c9b8..0x8c9bc (unconditional ldr w9,[x8], NO cbz!) & 0x8bbbc..0x8bbc8 (+0x6000):
	 * Leaving NULL causes SIGSEGV far=0x0 inside OFE IQ modules! */
	void                                 *pManualControlData;   /* +0x0c00 (REQUIRED non-NULL, >=0x6400 B!) */
	uint8_t                               reserved0c08[0x20];   /* +0x0c08..+0x0c27 */
	void                                 *pTransformMatrix;     /* +0x0c28 (3x3 float homography @ 0xe13c0; NULL for 1-cam!) */
	uint32_t                              forceTuningUpdate;    /* +0x0c30 (OR'd @ OFEIQModule::Execute 0x9a824!) */
	uint32_t                              pad0c34;              /* +0x0c34 */
} cam3ad_ofe_hwl_execute_in_t;

_Static_assert(sizeof(cam3ad_ofe_hwl_execute_in_t) == 0xc38u, "OFEExecuteIn must be 3,128 B (0xc38)");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, requestId)           == 0x0010u, "requestId @+0x10");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, pTuningDataManager)  == 0x0028u, "pTuningDataManager @+0x28");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, pTuningModeParam)    == 0x0030u, "pTuningModeParam @+0x30");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, cameraId)            == 0x0040u, "cameraId @+0x40");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, domainId)            == 0x0048u, "domainId @+0x48");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, groupIndex)          == 0x004cu, "groupIndex @+0x4c");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, hwPassModeOut)       == 0x0050u, "hwPassModeOut @+0x50");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, pTriggerDataCur)     == 0x0060u, "pTriggerDataCur @+0x60");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, pTriggerDataPrev)    == 0x0068u, "pTriggerDataPrev @+0x68");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, p3AAndSensorData)    == 0x0070u, "p3AAndSensorData @+0x70");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, pGeoLibInputPorts)   == 0x0078u, "pGeoLibInputPorts @+0x78");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, numGeoLibInputPorts)        == 0x0080u, "numGeoLibInputPorts @+0x80");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, primaryInputPortCFAPattern) == 0x0084u, "primaryInputPortCFAPattern @+0x84");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, isBayerProcessDone)         == 0x0088u, "isBayerProcessDone @+0x88");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, pInputConfigIO)             == 0x0098u, "pInputConfigIO @+0x98");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, pOutputConfigIO)            == 0x00a0u, "pOutputConfigIO @+0x0a0");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, numOutputConfigIO)          == 0x00acu, "numOutputConfigIO @+0xac");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, lscAecGain)                 == 0x00b0u, "lscAecGain @+0xb0");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, luxIndex)                   == 0x00b8u, "luxIndex @+0xb8");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, prevLuxIndex)               == 0x00c0u, "prevLuxIndex @+0xc0");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, lscDrcGain)                 == 0x00c4u, "lscDrcGain @+0xc4");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, drcGain)                    == 0x00c8u, "drcGain @+0xc8");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, drcGainDark)                == 0x00ccu, "drcGainDark @+0xcc");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, tintlessAwbGains)           == 0x00d0u, "tintlessAwbGains @+0xd0");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, tintlessAwbScale)           == 0x00dcu, "tintlessAwbScale @+0xdc");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, digitalGain)                == 0x0100u, "digitalGain @+0x100");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, awbGainG)                   == 0x0168u, "awbGainG @+0x168");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, awbGainB)                   == 0x016cu, "awbGainB @+0x16c");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, awbGainR)                   == 0x0170u, "awbGainR @+0x170");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, awbCCT)                     == 0x0174u, "awbCCT @+0x174");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, blsDigitalGain)             == 0x0178u, "blsDigitalGain @+0x178");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, sensorCropFullWidth)        == 0x0184u, "sensorCropFullWidth @+0x184");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, sensorCropOutWidth)         == 0x018cu, "sensorCropOutWidth @+0x18c");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, sensorCropScaleX)           == 0x019cu, "sensorCropScaleX @+0x19c");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, sensorCropBinning)          == 0x01a4u, "sensorCropBinning @+0x1a4");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, highlightKeepEnable)        == 0x01acu, "highlightKeepEnable @+0x1ac");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, gtmCompensationEnable)      == 0x01adu, "gtmCompensationEnable @+0x1ad");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, scaleRatioWB)               == 0x01b4u, "scaleRatioWB @+0x1b4");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, wbUseUnityGains)            == 0x01b8u, "wbUseUnityGains @+0x1b8");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, drcOrDigitalGain)           == 0x01bcu, "drcOrDigitalGain @+0x1bc");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, satZoomScale)               == 0x01c0u, "satZoomScale @+0x1c0");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, longResidualOffset)         == 0x01c4u, "longResidualOffset @+0x1c4");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, shortResidualOffset)        == 0x01c8u, "shortResidualOffset @+0x1c8");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, dynamicBlackLevelShort)     == 0x01ccu, "dynamicBlackLevelShort @+0x1cc");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, dynamicBlackLevelLong)      == 0x01dcu, "dynamicBlackLevelLong @+0x1dc");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, ccManualMode)               == 0x0200u, "ccManualMode @+0x200");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, isAutoWBCCMode)             == 0x0204u, "isAutoWBCCMode @+0x204");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, postRawBoostMode)           == 0x022cu, "postRawBoostMode @+0x22c");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, postRawSensitivityBoostPct) == 0x0230u, "postRawSensitivityBoostPct @+0x230");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, postRawDigitalGainF)        == 0x0234u, "postRawDigitalGainF @+0x234");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, postRawInternalGainF)       == 0x0238u, "postRawInternalGainF @+0x238");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, wbManualMode)               == 0x02b0u, "wbManualMode @+0x2b0");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, wbManualGainR)              == 0x02b4u, "wbManualGainR @+0x2b4");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, wbManualGainG)              == 0x02b8u, "wbManualGainG @+0x2b8");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, wbManualGainB)              == 0x02c0u, "wbManualGainB @+0x2c0");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, tintlessBgNumCols)          == 0x0370u, "tintlessBgNumCols @+0x370");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, tintlessBgNumRows)          == 0x0374u, "tintlessBgNumRows @+0x374");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, tintlessBgBitDepth)         == 0x0398u, "tintlessBgBitDepth @+0x398");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, tintlessBgSubgridHeight)    == 0x03b0u, "tintlessBgSubgridHeight @+0x3b0");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, tintlessBgSubgridWidth)     == 0x03b4u, "tintlessBgSubgridWidth @+0x3b4");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, lscSensorCropValid)         == 0x08e8u, "lscSensorCropValid @+0x8e8");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, pTintlessStats)             == 0x08f0u, "pTintlessStats @+0x8f0");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, pTintlessStatsExp1)         == 0x08f8u, "pTintlessStatsExp1 @+0x8f8");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, pTintlessStatsExp2)         == 0x0900u, "pTintlessStatsExp2 @+0x900");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, pLTMStats)                  == 0x0938u, "pLTMStats @+0x938");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, numExtraConfigs)            == 0x0940u, "numExtraConfigs @+0x940");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, pExtraConfigs)              == 0x0948u, "pExtraConfigs @+0x948");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, pSensorMode)                == 0x0950u, "pSensorMode @+0x950");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, pExtraIQ0958)               == 0x0958u, "pExtraIQ0958 @+0x958");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, rawPipelineMode)            == 0x09b0u, "rawPipelineMode @+0x9b0");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, numFaces)                   == 0x09b4u, "numFaces @+0x9b4");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, parentCropLeft)             == 0x09f4u, "parentCropLeft @+0x9f4");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, parentCropWidth)            == 0x09fcu, "parentCropWidth @+0x9fc");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, refCropWidth)               == 0x0a04u, "refCropWidth @+0xa04");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, refCropHeight)              == 0x0a08u, "refCropHeight @+0xa08");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, pPassInputFormat)           == 0x0a10u, "pPassInputFormat @+0xa10");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, pSimInputFlags)             == 0x0a28u, "pSimInputFlags @+0xa28");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, pTriggerMask)               == 0x0a30u, "pTriggerMask @+0xa30");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, reconfigFlags)              == 0x0a40u, "reconfigFlags @+0xa40");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, pManualControlData)         == 0x0c00u, "pManualControlData @+0xc00");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, pTransformMatrix)           == 0x0c28u, "pTransformMatrix @+0xc28");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_in_t, forceTuningUpdate)          == 0x0c30u, "forceTuningUpdate @+0xc30");

/* Binary-verified OFEExecuteOut -> IPEHWExecuteData handoff payload sizes */
#define CAM3AD_OFE_TMC_OUTPUT_BYTES        0x140cu /* 5,132 B -> IPE pIQModuleTMCData + 0x6818 */
#define CAM3AD_OFE_GAMMA_OUTPUT_BYTES      0x0404u /* 1,028 B -> IPE pIQModuleGammaData + 0x00 */
#define CAM3AD_OFE_UVGAMMA_INFO_BYTES      0x0208u /*   520 B -> IPE pIQModuleUVGammaData + 0x00 */
#define CAM3AD_OFE_GTM_INFO_BYTES          0x1510u /* 5,392 B -> IPE pIQModuleGTMData + 0x00 */

/*
 * OFEProfileManager::vt[3] HWLExecute output struct (17,000 B = 0x4268).
 * Binary-verified @ libcamxofehwl.so (pOut = [x1, #0x150]):
 *   - +0x03b8 pTMCOutputData        -> 0x140c B TMC20OutputData (0xa6a34..0xa6a3c; NULL -> SIGSEGV far=0x8!)
 *   - +0x03c0 offlineGammaOutput    -> 0x1008 B OFEGamma162 (+0x03c0 valid @0x954c4, +0x03c4 256 u32 LUT @0x951c0, +0x13c4 count @0x954c8)
 *   - +0x13c8 offlineGamma152Output -> 0x1008 B OFEGamma152 (+0x13c8 valid @0x96578, +0x13cc 64 u32 LUT @0x96398, +0x23cc count @0x9657c)
 *   - +0x23d0 offlineUVGammaInfo    -> 0x0208 B OFEUVGamma101 (+0x23d0 valid @0xa79f0, +0x23d4 128 u32 LUT @0xa7720..0xa7734)
 *   - +0x25d8 offlineGTMInfo        -> 0x1510 B OFEGTM133 (+0x25d8 base @0x97218, +0x2dd8 y_ratio @0x9722c, +0x35d8 en @0x97260, +0x36e0 ofe_adj @0x971cc)
 */
typedef struct cam3ad_ofe_hwl_execute_out {
	uint8_t pad_0000_03b8[0x03b8];                             /* +0x0000..+0x03b7 */
	void   *pTMCOutputData;                                    /* +0x03b8: TMC20OutputData* (REQUIRED non-NULL, >=0x2000 B!) */
	uint8_t offlineGammaOutput[0x1008];                        /* +0x03c0..+0x13c7: OFEGamma162 (first 0x404 B -> IPE Gamma) */
	uint8_t offlineGamma152Output[0x1008];                     /* +0x13c8..+0x23cf: OFEGamma152 */
	uint8_t offlineUVGammaInfo[CAM3AD_OFE_UVGAMMA_INFO_BYTES]; /* +0x23d0..+0x25d7: OFEUVGamma101 (520 B -> IPE UVGamma) */
	uint8_t offlineGTMInfo[CAM3AD_OFE_GTM_INFO_BYTES];         /* +0x25d8..+0x3ae7: OFEGTM133 (5,392 B -> IPE GTM) */
	uint8_t pad_3ae8_4268[0x4268u - 0x3ae8u];                  /* +0x3ae8..+0x4267 */
} cam3ad_ofe_hwl_execute_out_t;

_Static_assert(sizeof(cam3ad_ofe_hwl_execute_out_t) == 0x4268u, "OFEExecuteOut must be 17,000 B (0x4268)");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_out_t, pTMCOutputData)        == 0x03b8u, "pTMCOutputData @+0x3b8");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_out_t, offlineGammaOutput)    == 0x03c0u, "offlineGammaOutput @+0x3c0");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_out_t, offlineGamma152Output) == 0x13c8u, "offlineGamma152Output @+0x13c8");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_out_t, offlineUVGammaInfo)    == 0x23d0u, "offlineUVGammaInfo @+0x23d0");
_Static_assert(offsetof(cam3ad_ofe_hwl_execute_out_t, offlineGTMInfo)        == 0x25d8u, "offlineGTMInfo @+0x25d8");

/* ============================================================================
 * 3b. OFEProfileManager::vt[4] HWLRequestDone / ReleaseBuffers(this, pIn)
 *     Callee: libcamxofehwl.so @ 0xdf720 (vtable 0x11ea20 slot 4, +0x20)
 *     Reads requestId @ +0x00 (0xdf790, 0xdfa44, 0xdfad0) and isError @ +0x08 (0xdf770, 0xdf794),
 *     and calls OFEBufferManager::RecycleBuffer(pBufMgr, requestId, NULL) @ 0xdfae4 for every
 *     registered CmdBufferManager & ImageBufferManager so m_imageBufferMap ([bufMgr+0x70]) is
 *     drained BEFORE vt[5] ReleaseDeviceResource & ~OFEProfileManager destroy ImageBufferManagers
 *     (eliminating the UAF SIGKILL inside OFEBufferManager::Destroy @ 0xaca04..0xaca20!).
 * ============================================================================ */
typedef struct cam3ad_ofe_req_done_in {
	uint64_t requestId; /* +0x00: matches OFEExecuteIn.requestId (+0x10) */
	uint32_t isError;   /* +0x08: 0 = normal success, 1 = error (checked @ 0xdf770 & 0xdf794) */
	uint32_t pad0c;     /* +0x0c */
} cam3ad_ofe_req_done_in_t;

_Static_assert(sizeof(cam3ad_ofe_req_done_in_t) == 0x10u, "OFEReqDoneIn must be 16 B (0x10)");
_Static_assert(offsetof(cam3ad_ofe_req_done_in_t, requestId) == 0x00u, "requestId @+0x00");
_Static_assert(offsetof(cam3ad_ofe_req_done_in_t, isError)   == 0x08u, "isError @+0x08");

/* ============================================================================
 * 4. IPEHWLInterfaceEntry.config_io(hDriver, pIn, pOut) -> IPEHWLayer::HWConfigure
 *    Caller: camera.qcom.sm8750.so IPENode::PostPipelineCreate @ 0x5771ec
 *            (x1 = x19+0x2a0, x2 = x19+0x50)
 *    Callee: libcamxhwlipedriver.so @ 0x173090 (via thunk 0x192f90)
 * ============================================================================ */

/* 24-byte (0x18) IPE port config element (verified @ 0x5768fc..0x57692c & callee 0x173408) */
typedef struct cam3ad_ipe_port_cfg {
	uint32_t    portId;       /* +0x00 */
	uint32_t    pad04;        /* +0x04 */
	const void *pImageFormat; /* +0x08: non-NULL CamX::ImageFormat* */
	uint32_t    isSecure;     /* +0x10 */
	uint32_t    flags;        /* +0x14 */
} cam3ad_ipe_port_cfg_t;

_Static_assert(sizeof(cam3ad_ipe_port_cfg_t) == 0x18u, "IPE port cfg element must be 24 B");
_Static_assert(offsetof(cam3ad_ipe_port_cfg_t, portId)       == 0x00u, "portId @+0x00");
_Static_assert(offsetof(cam3ad_ipe_port_cfg_t, pImageFormat) == 0x08u, "pImageFormat @+0x08");

typedef struct cam3ad_ipe_hw_configure_in {
	uint32_t                     numBatchedFrames;  /* +0x0000 -> this+0x1ff8 (1 for still) */
	uint32_t                     maxBufferCount;    /* +0x0004 -> this+0xff8 (CmdBufferManager pool multiplier; MUST be >= 1!) */
	uint32_t                     numPasses;         /* +0x0008 -> this+0x1fb4 (NeedInternalMultipass @ 0x173614..0x173634: 4 <= numPasses skips InternalDSPass/DSX101!) */
	uint32_t                     modeFlags0;        /* +0x000c -> this+0x1020 */
	uint32_t                     batchSize;         /* +0x0010 -> this+0xfac (batchSize >= 1; mul @ 0x185e4c!) */
	uint32_t                     fps;               /* +0x0014 -> this+0xf98 (target FPS, e.g. 30; div @ 0x185d3c!) */
	uint32_t                     isSecureMode;      /* +0x0018 -> this+0x1000 (0 = non-secure) */
	uint32_t                     cameraIdFlags;     /* +0x001c -> this+0x1cc */
	uint32_t                     ubwcBwFlags;       /* +0x0020 */
	uint32_t                     pad0024;           /* +0x0024 */
	uint32_t                     numInputPorts;     /* +0x0028 (0x576950) */
	uint32_t                     numOutputPorts;    /* +0x002c (0x576954) */
	const cam3ad_ipe_port_cfg_t *pInputPorts;       /* +0x0030 (0x576958, 24 B/elem) */
	const cam3ad_ipe_port_cfg_t *pOutputPorts;      /* +0x0038 (0x57695c, 24 B/elem) */
	uint64_t                     featureMask0;      /* +0x0040 */
	uint64_t                     featureMask1;      /* +0x0048 */
	int32_t                      deviceIndex;       /* +0x0050 -> this+0xffc -> CSLQueryDeviceCapabilities! */
	uint32_t                     pad0054;           /* +0x0054 */
	const char                  *pNodeName;         /* +0x0058 -> this+0x48 (e.g. "IPE680_TITAN980") */
	uint32_t                     offlineModeFlags;  /* +0x0060 -> this+0x21e0 */
	int32_t                      hCSLSession;       /* +0x0064 -> CSLAcquireDevice */
	uint32_t                     isRealTime;        /* +0x0068 (0 = offline still/MFNR; ldur q0 @ 0x173110) */
	uint32_t                     scratchModeFlags;  /* +0x006c */
	uint32_t                     rtSubFlags[2];     /* +0x0070..+0x0077 */
	uint32_t                     reserved0078[4];   /* +0x0078..+0x0087 */
	uint32_t                     dsxMode;           /* +0x0088 -> this+0x1170 */
	uint32_t                     multiPassFlags;    /* +0x008c -> this+0x2200 */
	uint32_t                     passConfigBlock[4];/* +0x0090..+0x009f (ldr q0 @ 0x17315c) */
	uint32_t                     extraPassFlags;    /* +0x00a0 -> this+0x1f68 */
	uint32_t                     topoFlags[17];     /* +0x00a4..+0x00e7 */
	uint8_t                      ipeBlob0x848[0x848]; /* +0x00e8..+0x092f (memcpy 2,120 B -> this+0x59c8 @ 0x1731b8) */
	uint32_t                     profile;           /* +0x0930 -> this+0x38 @ 0x1731bc..0x1731d4 (15u = IPEProfileIdAI -> Pass ID 13 AIProcessingPass_Ins0!) */
	uint32_t                     tailFlag0934;      /* +0x0934 */
	void                        *pExtraCfg0938;     /* +0x0938 */
	uint32_t                     mfnrCtrlFlags;     /* +0x0940 */
	uint32_t                     refPortFlags;      /* +0x0944 */
	uint32_t                     reserved0948;      /* +0x0948 */
	uint32_t                     hdrModeFlags;      /* +0x094c -> this+0xf9c */
	uint32_t                     extraMode0950;     /* +0x0950 */
	uint32_t                     extraMode0954;     /* +0x0954 */
	uint32_t                     streamIntentFlags; /* +0x0958 -> this+0xfa0 */
	uint32_t                     extraMode095c;     /* +0x095c */
	uint32_t                     extraMode0960;     /* +0x0960 */
	uint32_t                     aiPreprocFlags;    /* +0x0964 -> this+0x1f6c (0 for standard non-AI) */
	uint32_t                     tailFlags0968;     /* +0x0968 */
	uint32_t                     pad096c;           /* +0x096c */
} cam3ad_ipe_hw_configure_in_t;

_Static_assert(sizeof(cam3ad_ipe_hw_configure_in_t) == 0x970u, "IPEHWConfigureData must be 2,416 B (0x970)");
_Static_assert(offsetof(cam3ad_ipe_hw_configure_in_t, maxBufferCount)    == 0x0004u, "maxBufferCount @+0x04");
_Static_assert(offsetof(cam3ad_ipe_hw_configure_in_t, numPasses)         == 0x0008u, "numPasses @+0x08");
_Static_assert(offsetof(cam3ad_ipe_hw_configure_in_t, batchSize)         == 0x0010u, "batchSize @+0x10");
_Static_assert(offsetof(cam3ad_ipe_hw_configure_in_t, fps)               == 0x0014u, "fps @+0x14");
_Static_assert(offsetof(cam3ad_ipe_hw_configure_in_t, isSecureMode)      == 0x0018u, "isSecureMode @+0x18");
_Static_assert(offsetof(cam3ad_ipe_hw_configure_in_t, cameraIdFlags)     == 0x001cu, "cameraIdFlags @+0x1c");
_Static_assert(offsetof(cam3ad_ipe_hw_configure_in_t, numInputPorts)     == 0x0028u, "numInputPorts @+0x28");
_Static_assert(offsetof(cam3ad_ipe_hw_configure_in_t, numOutputPorts)    == 0x002cu, "numOutputPorts @+0x2c");
_Static_assert(offsetof(cam3ad_ipe_hw_configure_in_t, pInputPorts)       == 0x0030u, "pInputPorts @+0x30");
_Static_assert(offsetof(cam3ad_ipe_hw_configure_in_t, pOutputPorts)      == 0x0038u, "pOutputPorts @+0x38");
_Static_assert(offsetof(cam3ad_ipe_hw_configure_in_t, featureMask0)      == 0x0040u, "featureMask0 @+0x40");
_Static_assert(offsetof(cam3ad_ipe_hw_configure_in_t, featureMask1)      == 0x0048u, "featureMask1 @+0x48");
_Static_assert(offsetof(cam3ad_ipe_hw_configure_in_t, deviceIndex)       == 0x0050u, "deviceIndex @+0x50");
_Static_assert(offsetof(cam3ad_ipe_hw_configure_in_t, pNodeName)         == 0x0058u, "pNodeName @+0x58");
_Static_assert(offsetof(cam3ad_ipe_hw_configure_in_t, isRealTime)        == 0x0068u, "isRealTime @+0x68");
_Static_assert(offsetof(cam3ad_ipe_hw_configure_in_t, ipeBlob0x848)      == 0x00e8u, "ipeBlob0x848 @+0xe8");
_Static_assert(offsetof(cam3ad_ipe_hw_configure_in_t, profile)           == 0x0930u, "profile @+0x930");
_Static_assert(offsetof(cam3ad_ipe_hw_configure_in_t, hdrModeFlags)      == 0x094cu, "hdrModeFlags @+0x94c");
_Static_assert(offsetof(cam3ad_ipe_hw_configure_in_t, streamIntentFlags) == 0x0958u, "streamIntentFlags @+0x958");
_Static_assert(offsetof(cam3ad_ipe_hw_configure_in_t, aiPreprocFlags)    == 0x0964u, "aiPreprocFlags @+0x964");

/* Output struct for config_io (verified @ libcamxhwlipedriver.so:0x173e00..0x173e50, 0x148f8c..0x1492f8):
 *   HWConfigure loads {pOut0, pOut1} from *pOutPair into passCreateInput[+0x78, +0x80].
 *   IPEGenericPassDefault::Initialize then calls:
 *     - pass->vt[+0x88] (0x13db80): emplaces supported input port/IQ IDs into pOut0 (40 B std::unordered_set<uint32_t>*)
 *     - pass->vt[+0x90] (0x13de40): emplaces supported output port IDs into pOut1 (40 B std::unordered_set<uint32_t>*)
 *   BOTH pOut0 AND pOut1 MUST point to valid zeroed 40 B cam3ad_ipe_libcxx_hash_table_t (max_load_factor=1.0f)! */
typedef struct cam3ad_ipe_hw_configure_out_pair {
	void *pOut0; /* +0x00: non-NULL cam3ad_ipe_libcxx_hash_table_t* (emplaced @ 0x13db80 -> 0x138d50) */
	void *pOut1; /* +0x08: non-NULL cam3ad_ipe_libcxx_hash_table_t* (emplaced @ 0x13de40 -> 0x138d50) */
} cam3ad_ipe_hw_configure_out_pair_t;

typedef struct cam3ad_ipe_hw_configure_out {
	cam3ad_ipe_hw_configure_out_pair_t *pOutPair;     /* +0x00: MUST be pre-initialized non-NULL! */
	uint64_t                            reserved[15]; /* +0x08..+0x7f (caller clears >=0x48 B) */
} cam3ad_ipe_hw_configure_out_t;

_Static_assert(sizeof(cam3ad_ipe_hw_configure_out_t) == 0x80u, "IPEHWConfigureOut >= 128 B");

/* ============================================================================
 * 5. IPEHWLInterfaceEntry.process_request(hDriver, pIn, pOut) -> IPEHWLayer::HWExecute
 *    Caller: camera.qcom.sm8750.so IPENode @ 0x59c85c (x1 = sp+0x280, x2 = sp+0xc00)
 *            and @ 0x598c70 (x1 = x19+0xc8)
 *    Callee: libcamxhwlipedriver.so @ 0x17c380 (via thunk 0x192fc0)
 *    Every single non-NULL check verified @ 0x17c48c..0x17c5b0 with official Qualcomm names!
 * ============================================================================ */
typedef struct cam3ad_ipe_hw_execute_in {
	void *pInputPortsInfo;       /* +0x00: REQUIRED (NULL -> line 857) */
	void *pOutputPortsInfo;      /* +0x08: REQUIRED (NULL -> line 862) */
	void *pFrameProcessData;     /* +0x10: REQUIRED (+0x88 activeFlag!=0, +0xf0 pPerReqBufInfo ring >= maxBufferCount*0x70 B) */
	void *pSensorData;           /* +0x18: REQUIRED (NULL -> line 872) */
	void *p3AData;               /* +0x20: REQUIRED (NULL -> line 877) */
	void *pStatsData;            /* +0x28: REQUIRED (NULL -> line 882) */
	void *pManualControlData;    /* +0x30: REQUIRED (NULL -> line 887) */
	void *pGeolibData;           /* +0x38: REQUIRED (NULL -> line 892) */
	void *pTuningData;           /* +0x40: REQUIRED (NULL -> line 897 -> TuningDataManager* + ChiTuningModeParam) */
	void *pExtraFrameData;       /* +0x48: optional (0 OK; copied by ldur q5 @ 0x17daf0) */
	void *pTriggerData;          /* +0x50: REQUIRED (NULL -> line 902) */
	void *pIQModuleICAData;      /* +0x58: REQUIRED (NULL -> line 907; ICA1 warp flags @ +0x884..+0x8a8) */
	void *pIQModuleTFData;       /* +0x60: REQUIRED (NULL -> line 912; MFNR TF241 frameIdx / anchor) */
	void *pIQModuleLTMData;      /* +0x68: REQUIRED (NULL -> line 917) */
	void *pIQModuleBlurData;     /* +0x70: REQUIRED (NULL -> line 922) */
	void *pIQModuleLinkData;     /* +0x78: REQUIRED (dereferenced @ 0x17c4a0..0x17c4d4: writes [p+0x18]!) */
	void *pIQModuleTMCData;      /* +0x80: REQUIRED (NULL -> line 932) */
	void *pIQModuleGammaData;    /* +0x88: REQUIRED (NULL -> line 937) */
	void *pIQModuleUVGammaData;  /* +0x90: REQUIRED (NULL -> line 942) */
	void *pIQModuleGTMData;      /* +0x98: REQUIRED (NULL -> line 947) */
	void *pIQModuleAWBRData;     /* +0xa0: REQUIRED (NULL -> line 952) */
	void *pCropScaleData;        /* +0xa8: REQUIRED (NULL -> line 957) */
	void *pFDData;               /* +0xb0: REQUIRED (NULL -> line 962) */
	void *pIQModuleAuxData;      /* +0xb8: REQUIRED (dereferenced @ 0x17c48c..0x17c4bc: reads u32 [p+0x14]!) */
	void *pIQModuleAIData;       /* +0xc0: REQUIRED (NULL -> line 972! Pass zeroed buffer when AI=0) */
} cam3ad_ipe_hw_execute_in_t;

_Static_assert(sizeof(cam3ad_ipe_hw_execute_in_t) == 0xc8u, "IPEHWExecuteData must be 200 B (0xc8)");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pInputPortsInfo)      == 0x00u, "pInputPortsInfo @+0x00");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pOutputPortsInfo)     == 0x08u, "pOutputPortsInfo @+0x08");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pFrameProcessData)    == 0x10u, "pFrameProcessData @+0x10");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pSensorData)          == 0x18u, "pSensorData @+0x18");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, p3AData)              == 0x20u, "p3AData @+0x20");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pStatsData)           == 0x28u, "pStatsData @+0x28");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pManualControlData)   == 0x30u, "pManualControlData @+0x30");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pGeolibData)          == 0x38u, "pGeolibData @+0x38");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pTuningData)          == 0x40u, "pTuningData @+0x40");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pTriggerData)         == 0x50u, "pTriggerData @+0x50");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pIQModuleICAData)     == 0x58u, "pIQModuleICAData @+0x58");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pIQModuleTFData)      == 0x60u, "pIQModuleTFData @+0x60");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pIQModuleLTMData)     == 0x68u, "pIQModuleLTMData @+0x68");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pIQModuleBlurData)    == 0x70u, "pIQModuleBlurData @+0x70");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pIQModuleLinkData)    == 0x78u, "pIQModuleLinkData @+0x78");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pIQModuleTMCData)     == 0x80u, "pIQModuleTMCData @+0x80");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pIQModuleGammaData)   == 0x88u, "pIQModuleGammaData @+0x88");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pIQModuleUVGammaData) == 0x90u, "pIQModuleUVGammaData @+0x90");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pIQModuleGTMData)     == 0x98u, "pIQModuleGTMData @+0x98");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pIQModuleAWBRData)    == 0xa0u, "pIQModuleAWBRData @+0xa0");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pCropScaleData)       == 0xa8u, "pCropScaleData @+0xa8");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pFDData)              == 0xb0u, "pFDData @+0xb0");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pIQModuleAuxData)     == 0xb8u, "pIQModuleAuxData @+0xb8");
_Static_assert(offsetof(cam3ad_ipe_hw_execute_in_t, pIQModuleAIData)      == 0xc0u, "pIQModuleAIData @+0xc0");

typedef struct cam3ad_ipe_hw_execute_out {
	uint8_t raw[0x3618]; /* 13,848 B (exact caller memset @ 0x59bdf8 & callee str @ 0x17d9e4+ -> +0x3610!) */
} cam3ad_ipe_hw_execute_out_t;

_Static_assert(sizeof(cam3ad_ipe_hw_execute_out_t) == 0x3618u, "IPEHWExecuteOut must be 13,848 B (0x3618)");

#endif /* CAM_TITAN980_HWL_ABI_SPEC_H */
