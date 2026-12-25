// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * cam3ad_m2_cdm.h — M2b Dynamic Stock Titan 980 OFE + IPE680 CDM Stream Engine.
 *
 * Drives genuine RedMagic 10 Pro (NX789J / SM8750) Android 15 vendor libraries:
 *   - libcamximageformatutils.so (CamX::ImageFormatUtils)
 *   - libcamxsettingsmanager.so  (CamX::SettingsManager)
 *   - libcamxcoreutils.so        (CamX::ImageBuffer + TuningDataManager + PacketBuilder)
 *   - libofestriping.so + com.qti.hwcfg.ofe.so + libcamxofehwl.so
 *       (OFEProfileManager::vt[0] FinalizeProfileProperty, vt[2] SetupDeviceResource, vt[3] HWLExecute)
 *   - libipebpsstriping.so + com.qti.hwcfg.ipe.so + libcamxhwnodecontext.so + libcamxhwlipedriver.so
 *       (IPEHWLInterfaceEntry::{create, config_io, activate, process_request, request_done, deactivate, destroy})
 *
 * Gated behind explicit CLI (--m2-cdm-selftest / --m2-cdm-dump <dir>) and feature flag
 * (CAM3AD_M2_DYNAMIC_CDM=1 or /private/var/tmp/redwood_m2_dynamic_cdm); default OFF so the
 * existing SPG3 / SPG4 production pipeline remains 100% untouched.
 */
#ifndef CAM3AD_M2_CDM_H
#define CAM3AD_M2_CDM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cam_titan980_hwl_abi_spec.h"
#include "cam3ad_csl_shim.h"
#include "cam3ad_hwliq.h"
#include "cam3ad_ofehwl.h"
#include "cam3ad_ipehwl.h"

#ifndef CAM3AD_M2_CDM_HOST_TEST
#include "bionic_elf.h"
#endif

/* Feature flag path & env var (default OFF: preserves existing SPG3/SPG4 path) */
#define CAM3AD_M2_FEATURE_ENV       "CAM3AD_M2_DYNAMIC_CDM"
#define CAM3AD_M2_FEATURE_FLAG_PATH "/private/var/tmp/redwood_m2_dynamic_cdm"
/* Optional Slot B seq=69 converged 3A reference preset (--m2-ref-3a or CAM3AD_M2_REF_3A=1) */
#define CAM3AD_M2_REF_3A_ENV        "CAM3AD_M2_REF_3A"
/* Optional Slot B seq=175/185 5F-MFSR converged 3A reference preset (--m2-ref-mfsr or CAM3AD_M2_REF_MFSR=1) */
#define CAM3AD_M2_REF_MFSR_ENV      "CAM3AD_M2_REF_MFSR"
/* Optional OV50E40 factory EEPROM 17x13 LSC override path (or "none"/"off" to disable for A/B testing) */
#define CAM3AD_M4_EEPROM_LSC_ENV    "CAM3AD_M4_EEPROM_LSC"
#define CAM3AD_OV50E40_EEPROM_LSC_CACHE_PATH "/private/var/hakios/cam3a/ov50e40_eeprom_lsc.bin"
#define CAM3AD_M4_MAX_WARMUP_FRAMES        8u  /* Legacy sequential warmup_frames cap (1..8) */
#define CAM3AD_M4_MAX_OFE_TINTLESS_WARMUP 16u  /* Extended OFE-only Tintless232 temporal convergence cap (1..16) */

/* Cross-module read-only ioctl mirror for OV50E40 factory EEPROM 17x13 LSC (0x0024..0x070D).
 * Exact 1792-byte wire layout agreed with kernel redwood_camera.h (CAMIOC_G_EEPROM_LSC = _IOWR('C', 6, ...))
 * without modifying any kernel header from userland/cam3ad/. */
typedef struct cam3ad_eeprom_lsc_ioctl {
	uint32_t sensor_id;                             /* +0x00: 0 or 1 = OV50E40 Rear Wide */
	uint32_t probed;                                /* +0x04: 1 once OV50E40 EEPROM (0x50) cached */
	uint32_t valid;                                 /* +0x08: 1 if flag(0x0024)==0x01 && non-blank */
	uint32_t csum_ok;                               /* +0x0c: 1 if nx_eep_csum_match passed */
	uint8_t  flag;                                  /* +0x10: raw byte at EEPROM 0x0024 */
	uint8_t  csum_stored;                           /* +0x11: raw byte at EEPROM 0x070D */
	uint8_t  csum_calc;                             /* +0x12: sum(0x0025..0x070C) & 0xFF */
	uint8_t  pad0;                                  /* +0x13: 0 */
	uint32_t reserved;                              /* +0x14: 0 (header=24 B) */
	uint8_t  raw[CAM3AD_OFE_EEPROM_LSC_RAW_BYTES];  /* +0x18..+0x6ff: 1768 B raw EEPROM LSC */
} cam3ad_eeprom_lsc_ioctl_t;

_Static_assert(sizeof(cam3ad_eeprom_lsc_ioctl_t) == 1792u, "CAMIOC_G_EEPROM_LSC payload must be 1792 B");
_Static_assert(offsetof(cam3ad_eeprom_lsc_ioctl_t, sensor_id)   == 0x00u, "sensor_id @+0x00");
_Static_assert(offsetof(cam3ad_eeprom_lsc_ioctl_t, probed)      == 0x04u, "probed @+0x04");
_Static_assert(offsetof(cam3ad_eeprom_lsc_ioctl_t, valid)       == 0x08u, "valid @+0x08");
_Static_assert(offsetof(cam3ad_eeprom_lsc_ioctl_t, csum_ok)     == 0x0cu, "csum_ok @+0x0c");
_Static_assert(offsetof(cam3ad_eeprom_lsc_ioctl_t, flag)        == 0x10u, "flag @+0x10");
_Static_assert(offsetof(cam3ad_eeprom_lsc_ioctl_t, csum_stored) == 0x11u, "csum_stored @+0x11");
_Static_assert(offsetof(cam3ad_eeprom_lsc_ioctl_t, csum_calc)   == 0x12u, "csum_calc @+0x12");
_Static_assert(offsetof(cam3ad_eeprom_lsc_ioctl_t, raw)         == 0x18u, "raw @+0x18");

/* Decoded OV50E40 17x13 4-channel LSC calibration table (raw 10-bit brightness floats [16..1023],
 * matching lscgolden502_ofe_v2 units in com.zte.tuned.zte_ov50e40_aston.bin & FormatLSCData @ 0x5bea44). */
typedef struct cam3ad_ofe_eeprom_lsc {
	uint32_t valid;                              /* 1u when decoded & sanity-verified */
	uint32_t sensor_id;                          /* 1u = OV50E40 Wide */
	uint64_t hash;                               /* FNV-1a 64-bit digest of decoded 884 floats */
	float    r[CAM3AD_OFE_EEPROM_LSC_NODES];     /* 221 floats */
	float    gr[CAM3AD_OFE_EEPROM_LSC_NODES];    /* 221 floats */
	float    gb[CAM3AD_OFE_EEPROM_LSC_NODES];    /* 221 floats */
	float    b[CAM3AD_OFE_EEPROM_LSC_NODES];     /* 221 floats */
} cam3ad_ofe_eeprom_lsc_t;
/* Binary-verified Stock libcamxofehwl.so @ 0xbea48 / 0xc07f4 & libofestriping.so @ 0x43708 / 0x24660:
 *   pSimInputFlags[+0x48] (uint32_t) = OFEStripingDumpMode passed directly into sl_v2_run_striping:
 *     0 = SL_V2_DUMP_ALL (writes ~440 KB StripingDump_OFE_*_{Input,Output}.txt on EVERY shot!),
 *     1 = SL_V2_DUMP_ON_ERROR (writes only when sl_v2_run_striping fails),
 *     2 = SL_V2_DUMP_DISABLED (0 fopen / 0 fprintf / 0 disk writes on both success and error). */
#define CAM3AD_OFE_SIM_FLAGS_STRIPING_DUMP_MODE_OFF 0x48u
#define CAM3AD_OFE_STRIPING_DUMP_MODE_ALL           0u
#define CAM3AD_OFE_STRIPING_DUMP_MODE_ON_ERROR      1u
#define CAM3AD_OFE_STRIPING_DUMP_MODE_DISABLED      2u

/* Fence descriptor shared by IPEInputPort.pFenceInfo (+0x10) and IPEOutputPort.pFenceInfo (+0x18)
 * -> [+0x08] = const int32_t* pFence.
 * Binary-verified @ libcamxhwlipedriver.so:0x1807d4..0x180818 (Input Port Packet::AddIOConfig)
 *                 & 0x183e98..0x183ed0 (Output Port Packet::AddIOConfig). */
typedef struct cam3ad_ipe_out_fence_info {
	uint64_t       reserved00; /* +0x00 */
	const int32_t *pFence;     /* +0x08: non-NULL ptr to non-zero int32_t fence */
} cam3ad_ipe_out_fence_info_t;

_Static_assert(sizeof(cam3ad_ipe_out_fence_info_t) == 0x10u, "IPE fence info must be 16 B");
_Static_assert(offsetof(cam3ad_ipe_out_fence_info_t, pFence) == 0x08u, "pFence @+0x08");

/* Verified IPEHWLayer::HWExecute INPUT port entry & list ABI
 * (libcamxhwlipedriver.so @ 0x1805c0..0x180818 & 0x180f6c..0x180fbc: stride = 0x30 = 48 B) */
typedef struct cam3ad_ipe_exec_port_entry {
	uint32_t                           portId;       /* +0x00: IPEInputPortID (0..7) */
	uint32_t                           pad0;         /* +0x04 */
	void                              *pImageBuffer; /* +0x08: Stock CamX::ImageBuffer* (single ptr; must pass LLVM CFI!) */
	const cam3ad_ipe_out_fence_info_t *pFenceInfo;   /* +0x10: [+0x08] passed as pHandleFences to Packet::AddIOConfig @ 0x1807d4! */
	uint64_t                           reserved18;   /* +0x18 */
	int32_t                            fence;        /* +0x20: input fence (logged @ 0x180f6c) */
	int32_t                            synxFence;    /* +0x24: synx fence (logged @ 0x180fbc & stored @ 0x180e80) */
	uint32_t                           isValid;      /* +0x28: MUST BE 1u! Checked @ 0x1805f0..0x1805f8 (else Invalid IO Config!) */
	uint32_t                           pad2c;        /* +0x2c */
} cam3ad_ipe_exec_port_entry_t;

_Static_assert(sizeof(cam3ad_ipe_exec_port_entry_t) == 0x30u, "IPE exec input port entry must be 48 B (0x30)");
_Static_assert(offsetof(cam3ad_ipe_exec_port_entry_t, portId)       == 0x00u, "portId @+0x00");
_Static_assert(offsetof(cam3ad_ipe_exec_port_entry_t, pImageBuffer) == 0x08u, "pImageBuffer @+0x08");
_Static_assert(offsetof(cam3ad_ipe_exec_port_entry_t, pFenceInfo)   == 0x10u, "pFenceInfo @+0x10");
_Static_assert(offsetof(cam3ad_ipe_exec_port_entry_t, fence)        == 0x20u, "fence @+0x20");
_Static_assert(offsetof(cam3ad_ipe_exec_port_entry_t, synxFence)    == 0x24u, "synxFence @+0x24");
_Static_assert(offsetof(cam3ad_ipe_exec_port_entry_t, isValid)      == 0x28u, "isValid @+0x28");

typedef struct cam3ad_ipe_exec_ports_info {
	uint32_t                      numPorts; /* +0x00 */
	uint32_t                      pad0;     /* +0x04 */
	cam3ad_ipe_exec_port_entry_t *pPorts;   /* +0x08 */
} cam3ad_ipe_exec_ports_info_t;

_Static_assert(sizeof(cam3ad_ipe_exec_ports_info_t) == 0x10u, "IPE exec input ports info must be 16 B");
_Static_assert(offsetof(cam3ad_ipe_exec_ports_info_t, numPorts) == 0x00u, "numPorts @+0x00");
_Static_assert(offsetof(cam3ad_ipe_exec_ports_info_t, pPorts)   == 0x08u, "pPorts @+0x08");

/* Verified IPEHWLayer::HWExecute OUTPUT port entry & list ABI
 * (libcamxhwlipedriver.so @ 0x18180c..0x181838, 0x183cd0..0x183ef0, 0x1852fc, 0x186ba4:
 *  stride = 0x40 = 64 B, +0x08 = IImageBuffer** DOUBLE POINTER, +0x30 = isValid == 1u!) */
typedef struct cam3ad_ipe_exec_out_port_entry {
	uint32_t                           portId;        /* +0x00: IPEOutputPortID (8..13) */
	uint32_t                           pad04;         /* +0x04 */
	void                             **ppImageBuffer; /* +0x08: DOUBLE pointer (&img_buf)! */
	uint32_t                           numBuffers;    /* +0x10: batch/buffer count (1u) */
	uint32_t                           pad14;         /* +0x14 */
	const cam3ad_ipe_out_fence_info_t *pFenceInfo;    /* +0x18: [+0x08] passed as pFences to Packet::AddIOConfig */
	uint64_t                           reserved20;    /* +0x20 */
	int32_t                            fence;         /* +0x28: output fence (logged @ 0x1852fc) */
	int32_t                            synxFence;     /* +0x2c: synx fence (logged @ 0x183df0 & 0x186ba4) */
	uint32_t                           isValid;       /* +0x30: MUST BE 1u! Checked @ 0x183cf8..0x183d00 */
	uint32_t                           skipAddIO;     /* +0x34: 0u -> invokes Packet::AddIOConfig @ 0x183e74 */
	uint64_t                           reserved38;    /* +0x38 */
} cam3ad_ipe_exec_out_port_entry_t;

_Static_assert(sizeof(cam3ad_ipe_exec_out_port_entry_t) == 0x40u, "IPE exec output port entry must be 64 B (0x40)");
_Static_assert(offsetof(cam3ad_ipe_exec_out_port_entry_t, portId)        == 0x00u, "portId @+0x00");
_Static_assert(offsetof(cam3ad_ipe_exec_out_port_entry_t, ppImageBuffer) == 0x08u, "ppImageBuffer @+0x08");
_Static_assert(offsetof(cam3ad_ipe_exec_out_port_entry_t, numBuffers)    == 0x10u, "numBuffers @+0x10");
_Static_assert(offsetof(cam3ad_ipe_exec_out_port_entry_t, pFenceInfo)    == 0x18u, "pFenceInfo @+0x18");
_Static_assert(offsetof(cam3ad_ipe_exec_out_port_entry_t, fence)         == 0x28u, "fence @+0x28");
_Static_assert(offsetof(cam3ad_ipe_exec_out_port_entry_t, synxFence)     == 0x2cu, "synxFence @+0x2c");
_Static_assert(offsetof(cam3ad_ipe_exec_out_port_entry_t, isValid)       == 0x30u, "isValid @+0x30");
_Static_assert(offsetof(cam3ad_ipe_exec_out_port_entry_t, skipAddIO)     == 0x34u, "skipAddIO @+0x34");

typedef struct cam3ad_ipe_exec_out_ports_info {
	uint32_t                          numPorts; /* +0x00 */
	uint32_t                          pad0;     /* +0x04 */
	cam3ad_ipe_exec_out_port_entry_t *pPorts;   /* +0x08 */
} cam3ad_ipe_exec_out_ports_info_t;

_Static_assert(sizeof(cam3ad_ipe_exec_out_ports_info_t) == 0x10u, "IPE exec output ports info must be 16 B");
_Static_assert(offsetof(cam3ad_ipe_exec_out_ports_info_t, numPorts) == 0x00u, "numPorts @+0x00");
_Static_assert(offsetof(cam3ad_ipe_exec_out_ports_info_t, pPorts)   == 0x08u, "pPorts @+0x08");

/* Verified IPEHWLayer::HWExecute pFrameProcessData key offsets
 * (@ 0x17c3cc, 0x17da00..0x17da28, 0x17db94, 0x17dbb0, 0x189eac..0x189eb0 & IPEIQModule::Execute 0x2acc28!) */
typedef struct cam3ad_ipe_frame_proc_data {
	uint64_t requestIdHead;  /* +0x00: read @ 0x17db94 -> [sp+0x360] */
	uint64_t pad08[2];       /* +0x08..+0x17 */
	void    *pFrameMetadata; /* +0x18: REQUIRED non-NULL @ IPEIQModule::Execute 0x2acc28! */
	uint32_t pad20;          /* +0x20 */
	uint32_t camVersion;     /* +0x24: REQUIRED 0x00090800u (Titan 980) @ anr142p 0x241128 & 0x23f8a4! */
	uint64_t pad28;          /* +0x28..+0x2f */
	uint64_t requestIdCmd;   /* +0x30: read @ 0x17dbb0 -> CmdBufferManager::GetBufferForRequest */
	uint8_t  pad38[0x10];    /* +0x38..+0x47 */
	int32_t  hCSLSession;    /* +0x48: REQUIRED non-zero @ 0x189eac..0x189eb0 (cbz -> rc=3, skips CSLSubmit!) */
	uint8_t  pad4c[0x10];    /* +0x4c..+0x5b */
	uint32_t maxNumPasses;   /* +0x5c: REQUIRED 4u (4-pass pyramid -> ANR142 @ 0x23f89c & TF241 @ 0x23713c!) */
	uint8_t  pad60[0x28];    /* +0x60..+0x87 (+0x60/+0x68 callee-written @ 0x17dc24) */
	uint32_t activeFlag;     /* +0x88: non-zero activates frame processing */
	uint32_t passMode;       /* +0x8c: 0=1F still, 1=MFNR */
	uint32_t frameIdx;       /* +0x90: 0=anchor, 1..4=MFNR merge */
	uint32_t syncInfo[4];    /* +0x94..+0xa3 (ldur q0 @ 0x17da1c) */
	uint8_t  mid[0x4c];       /* +0xa4..+0xef */
	/* Binary-verified @ libcamxhwlipedriver.so:0x17da28..0x17da2c (stored to [this+0x6218]),
	 * 0x184edc (stp x28,x25,[elem,#0x28]), 0x185f40..0x185f58 (UNGUARDED writes +0x14..+0x20!),
	 * 0x189bbc (writes +0x00..+0x10), & 0x18e33c (reads +0x28 on request_done):
	 * Per-request tracking ring buffer of maxBufferCount * 0x70 B elements (NOT scalar requestId!). */
	void    *pPerReqBufInfo;  /* +0xf0: non-NULL >= maxBufferCount * 0x70 B writable ring buffer */
	uint64_t tail;            /* +0xf8 */
} cam3ad_ipe_frame_proc_data_t;

_Static_assert(sizeof(cam3ad_ipe_frame_proc_data_t) == 0x100u, "IPEFrameProcessData must be 256 B");
_Static_assert(offsetof(cam3ad_ipe_frame_proc_data_t, requestIdHead)  == 0x00u, "requestIdHead @+0x00");
_Static_assert(offsetof(cam3ad_ipe_frame_proc_data_t, pFrameMetadata) == 0x18u, "pFrameMetadata @+0x18");
_Static_assert(offsetof(cam3ad_ipe_frame_proc_data_t, camVersion)     == 0x24u, "camVersion @+0x24");
_Static_assert(offsetof(cam3ad_ipe_frame_proc_data_t, requestIdCmd)   == 0x30u, "requestIdCmd @+0x30");
_Static_assert(offsetof(cam3ad_ipe_frame_proc_data_t, hCSLSession)    == 0x48u, "hCSLSession @+0x48");
_Static_assert(offsetof(cam3ad_ipe_frame_proc_data_t, maxNumPasses)   == 0x5cu, "maxNumPasses @+0x5c");
_Static_assert(offsetof(cam3ad_ipe_frame_proc_data_t, activeFlag)     == 0x88u, "activeFlag @+0x88");
_Static_assert(offsetof(cam3ad_ipe_frame_proc_data_t, passMode)       == 0x8cu, "passMode @+0x8c");
_Static_assert(offsetof(cam3ad_ipe_frame_proc_data_t, frameIdx)       == 0x90u, "frameIdx @+0x90");
_Static_assert(offsetof(cam3ad_ipe_frame_proc_data_t, pPerReqBufInfo) == 0xf0u, "pPerReqBufInfo @+0xf0");

/* Tuning block passed via IPEHWExecuteData.pTuningData (+0x40)
 * Binary-verified @ libcamxhwlipedriver.so:0x15372c, 0x288954, 0x2acc38..0x2acc9c,
 * AND #666 @ 0x125768 & 0x125900:
 *   [+0x00] = uint32_t isTuningValid (MUST be 1u @ 0x2acc48!)
 *   [+0x08] = POINTER to external ChiTuningModeParameter (arena->tuning_mode_storage)
 *   [+0x10] = CamX::TuningDataManager* (passed to IsValidChromatix()/GetChromatix() @ 0x2acc40..0x2acc68!)
 *   [+0x30/+0x38] = overwritten by IPEGenericPassDefault with CamxCalloc(216) ptr & size 216 (0xd8);
 *                   NEVER embed ChiTuningModeParameter inline inside this struct! */
typedef struct cam3ad_ipe_tuning_data {
	uint32_t                              isTuningValid;      /* +0x00: 1u */
	uint32_t                              pad04;              /* +0x04 */
	const cam3ad_chi_tuning_mode_param_t *pTuningModeData;    /* +0x08: MUST point OUTSIDE this struct! */
	void                                 *pTuningDataManager; /* +0x10: TuningDataManager* */
	uint8_t                               pad[0x1e8];         /* +0x18..+0x1ff (+0x30/+0x38 callee-written!) */
} cam3ad_ipe_tuning_data_t;

_Static_assert(sizeof(cam3ad_ipe_tuning_data_t) == 0x200u, "IPETuningData must be 512 B");
_Static_assert(offsetof(cam3ad_ipe_tuning_data_t, isTuningValid)      == 0x00u, "isTuningValid @+0x00");
_Static_assert(offsetof(cam3ad_ipe_tuning_data_t, pTuningModeData)    == 0x08u, "pTuningModeData @+0x08");
_Static_assert(offsetof(cam3ad_ipe_tuning_data_t, pTuningDataManager) == 0x10u, "pTuningDataManager @+0x10");

/* 3A block passed via IPEHWExecuteData.p3AData (+0x20)
 * Binary-verified @ libcamxhwlipedriver.so:
 *   - 0x182d08..0x182d48: unconditional deref of [p3AData+0x00]+0x14 (pAECUpdateData)
 *   - 0x2acc10..0x2acc20: checks [p3AData+0x00] && [p3AData+0x08] non-NULL
 *   - 0x277600..0x27760c (IPELTM): UNGUARDED ldr x11,[p3AData+0x18]; ldr s1,[x11+0x0c]! */
typedef struct cam3ad_ipe_3a_data {
	void   *pAECUpdateData;    /* +0x00: REQUIRED non-NULL (3x32 B exposure gains @ +0x00..+0x5f!) */
	void   *pAWBUpdateData;    /* +0x08: REQUIRED non-NULL (checked @ IPEIQModule::Execute 0x2acc1c!) */
	void   *pAFUpdateData;     /* +0x10: optional AF data */
	void   *pAECExposureExtra; /* +0x18: REQUIRED non-NULL (unguarded ldr s1,[x11,#0x0c] @ 0x277600!) */
	uint8_t pad[0x3e0];        /* +0x20..+0x3ff */
} cam3ad_ipe_3a_data_t;

_Static_assert(sizeof(cam3ad_ipe_3a_data_t) == 0x400u, "IPE3AData must be 1,024 B");
_Static_assert(offsetof(cam3ad_ipe_3a_data_t, pAECUpdateData)    == 0x00u, "pAECUpdateData @+0x00");
_Static_assert(offsetof(cam3ad_ipe_3a_data_t, pAWBUpdateData)    == 0x08u, "pAWBUpdateData @+0x08");
_Static_assert(offsetof(cam3ad_ipe_3a_data_t, pAECExposureExtra) == 0x18u, "pAECExposureExtra @+0x18");

/* Live OFE -> IPE680 tone-mapping / gamma handoff payload (binary-verified OFEExecuteOut offsets:
 *   +0x03b8 pTMCOutputData     (0x140c B -> IPE pIQModuleTMCData + 0x6818)
 *   +0x03c0 offlineGammaOutput (0x0404 B -> IPE pIQModuleGammaData + 0x00 & +0x828 ptr)
 *   +0x23d0 offlineUVGammaInfo (0x0208 B -> IPE pIQModuleUVGammaData + 0x00 & +0x208 ptr)
 *   +0x25d8 offlineGTMInfo     (0x1510 B -> IPE pIQModuleGTMData + 0x00)) */
typedef struct cam3ad_m2_ofe_to_ipe_handoff {
	bool    valid;
	bool    has_tmc;
	bool    has_gamma;
	bool    has_uvgamma;
	bool    has_gtm;
	uint8_t tmc_output[CAM3AD_OFE_TMC_OUTPUT_BYTES];
	uint8_t gamma_output[CAM3AD_OFE_GAMMA_OUTPUT_BYTES];
	uint8_t uvgamma_info[CAM3AD_OFE_UVGAMMA_INFO_BYTES];
	uint8_t gtm_info[CAM3AD_OFE_GTM_INFO_BYTES];
} cam3ad_m2_ofe_to_ipe_handoff_t;

/* Backing scratch for OFEProfileManager::vt[3] HWLExecute pointer fields
 * (+0x60 pTriggerDataCur, +0x68 pTriggerDataPrev, +0x78 pGeoLibInputPorts,
 *  +0x950 pSensorMode >=0x900 B, +0x958 pExtraIQ0958 >=0x100 B,
 *  +0xa28 pSimInputFlags, +0xa30 pTriggerMask, +0xc00 pManualControlData,
 *  and OFEExecuteOut +0x3b8 pTMCOutputData >=0x2000 B). */
typedef struct cam3ad_m2_ofe_exec_scratch {
	float                        trigger_cur[128];   /* >= 104 floats; written @ libcamxofehwl.so:0xe523c! */
	float                        trigger_prev[128];  /* >= 104 floats; zeroed on frame 1 so FillMasterTriggerDataMask detects changes */
	cam3ad_ofe_geolib_in_port_t  geolib_in_ports[8]; /* +0x78: 48 B/elem read @ FillGeoLibFrameInputSizes 0xd4808! */
	_Alignas(16) uint8_t         sensor_mode_ext[0x0900]; /* +0x950: 128 B sensor_mode + zero tail; k=20 (0x9de2c) reads [+0x888]! */
	_Alignas(16) uint8_t         extra_iq_0958[0x0100];   /* +0x958: k=30 (0xa9c00) reads u32 [+0x14] unguarded! */
	_Alignas(16) uint8_t         tmc_output_data[0x2000]; /* OFEExecuteOut +0x3b8: TMC20OutputData* (0xa6a3c/0xa6660 reads +0x08..+0x1414!) */
	uint8_t                      sim_flags[0x100];   /* +0xa28: reads +0x04/+0x20/+0x30/+0x40(@0xbccc4)/+0x48(@0xbea48)! */
	uint64_t                     trigger_mask[2];    /* +0xa30: 16 B EnumTriggerMaskStruct* read @ OFEIQModule::Execute 0x9a834 */
	cam3ad_ofe_calib_entry_t     lsc_calib_entry;    /* +0x948: 40 B OFEHWLLSC502 EEPROM 17x13 calibration descriptor */
	uint8_t                      manual_ctrl[0x6400];/* +0xc00: >=0x6000 B; [0..3]=0 read unconditionally @ 0x8c9bc! */
} cam3ad_m2_ofe_exec_scratch_t;

/*
 * Contiguous heap-allocatable backing arena for all 24 required non-NULL sub-struct pointers
 * inside cam3ad_ipe_hw_execute_in_t (sized against full 245,009-instruction disassembly audit
 * of libcamxhwlipedriver.so so enabling all 24 IQ modules has ZERO NULL-deref or heap OOB):
 *   - data_3a: +0x00 pAECUpdateData, +0x08 pAWBUpdateData, +0x18 pAECExposureExtra (0x277600 unguarded!)
 *   - stats_data: +0x10 -> aec_stats_ctrl (0xc00 B; 0x2fc758 unguarded read at +0x5e0/+0x5e4!)
 *   - iq_ica: +0x00 ICA version = 43 (0x2b Titan 980 ICA 4.3.1), +0x878 -> ica_extra_0878 (0x100 B; 0x235260!)
 *   - iq_link: +0x20 -> iq_link_0020 (0x100 B; 0x27c1bc & 0x2f0468 unguarded 24 B read!)
 *   - iq_aux: +0x18 -> iq_aux_0018 (0x100 B; 0x2864d4 unguarded ldr w8,[x30,#0x4]!)
 *   - trigger_data: +0x18 -> trigger_out_0018, +0x4d8 -> trigger_04d8, +0x598/+0x5a0 -> mask0/1
 *   - manual_ctrl >= 0x6400 B (+0x28 NR=1, +0x2c toneMapMode=2, +0x30 Edge=1, +0x90 curvePoints=64, +0x30a8 sharpness=1.0f)
 *   - iq_tmc >= 0x8000 B (0x6818 + 0x140c = 0x7c24 for TMCOutput @ 0x277620!)
 *   - iq_gtm >= 0x1800 B (+0x1510 OfflineGTMInfo + 8 B ptr @ 0x277618!)
 *   - iq_gamma >= 0x1000 B (+0x404 OfflineGammaOutput, +0x408 ptr=NULL, +0x828 ptr -> iq_gamma @ 0x2786c8!)
 *   - geolib_data 0x2c00, extra_frame 0x800, iq_tf 0x4000, crop_scale 0x1400 (all >= observed max_off!)
 */
typedef struct cam3ad_m2_ipe_substructs {
	cam3ad_ipe_exec_ports_info_t     in_ports_info;
	cam3ad_ipe_exec_out_ports_info_t out_ports_info;
	cam3ad_ipe_exec_port_entry_t     in_ports[8];
	cam3ad_ipe_exec_out_port_entry_t out_ports[6];
	cam3ad_ipe_out_fence_info_t      in_fence_infos[8];
	int32_t                          in_fences[8];
	cam3ad_ipe_out_fence_info_t      out_fence_infos[6];
	int32_t                          out_fences[6];
	cam3ad_ipe_frame_proc_data_t     frame_proc;
	cam3ad_ipe_tuning_data_t         tuning;
	cam3ad_chi_tuning_mode_param_t   tuning_mode_storage; /* external target of tuning.pTuningModeData (immune to +0x30/+0x38 clobber!) */
	cam3ad_ipe_3a_data_t             data_3a;
	_Alignas(16) uint64_t trigger_mask0[2]; /* 16 B EnumTriggerMaskStruct backing for trigger_data+0x598 */
	_Alignas(16) uint64_t trigger_mask1[2]; /* 16 B EnumTriggerMaskStruct backing for trigger_data+0x5a0 */
	_Alignas(16) uint8_t  per_req_buf_info[0x400]; /* pFrameProcessData->pPerReqBufInfo (+0xf0 -> this+0x6218; >= 8 * 0x70 B!) */
	uint8_t aec_update[0x400];      /* p3AData->pAECUpdateData (+0x00) */
	uint8_t awb_update[0x400];      /* p3AData->pAWBUpdateData (+0x08) */
	uint8_t aec_extra_0018[0x200];  /* p3AData->pAECExposureExtra (+0x18; +0x0c float read @ 0x277608!) */
	uint8_t aec_stats_ctrl[0xc00];  /* pStatsData[+0x10] (>= 0xa08 B; +0x5e0/+0x5e4 read @ 0x2fc760!) */
	uint8_t ica_extra_0878[0x100];  /* pIQModuleICAData[+0x878] (24 B read @ 0x235268!) */
	uint8_t iq_link_0020[0x100];    /* pIQModuleLinkData[+0x20] (24 B read @ 0x27c1c8 & 0x2f0474!) */
	uint8_t iq_aux_0018[0x100];     /* pIQModuleAuxData[+0x18] (u32 +0x04 read @ 0x2864d4..0x2864e0!) */
	uint8_t trigger_out_0018[0x200];/* pTriggerData[+0x18] (float writes @ 0x2a8e14!) */
	uint8_t trigger_04d8[0x100];    /* pTriggerData[+0x4d8] (read @ 0x2a8e10) */
	uint8_t frame_meta[0x400];      /* pFrameProcessData->pFrameMetadata (+0x18) */
	uint8_t sensor_data[0x400];
	uint8_t stats_data[0x400];
	uint8_t manual_ctrl[0x6400];    /* >= 0x62d0: +0x28 NR, +0x2c toneMap, +0x30 Edge, +0x90 pts, +0x30a8 sharp, +0x62a8..c4 */
	uint8_t geolib_data[0x2c00];    /* >= 0x2728 max observed IQ offset */
	uint8_t extra_frame[0x800];     /* >= 0x4f0 max observed IQ offset */
	uint8_t trigger_data[0x800];    /* >= 0x5a8: +0x18, +0x48/+0x1e8 triggers, +0x444 float, +0x4d8, +0x598/+0x5a0 */
	uint8_t iq_ica[0x980];          /* >= 0x8a8: +0x878 ptr, +0x884..+0x8a8 */
	uint8_t iq_tf[0x4000];          /* >= 0x3714 max observed IQ offset */
	uint8_t iq_ltm[0x800];
	uint8_t iq_blur[0x400];
	uint8_t iq_link[0x400];         /* writes [p + 0x18] @ 0x17c4a0, reads [p + 0x20] @ 0x27c1bc & 0x2f0468 */
	uint8_t iq_tmc[0x8000];         /* >= 0x7c24: TMCOutput (0x140c B) at +0x6818 @ 0x183154 & 0x277620! */
	uint8_t iq_gamma[0x1000];       /* >= 0x830: OfflineGammaOutput (0x404 B) @ +0x00, +0x408 ptr, +0x828 */
	uint8_t iq_uvgamma[0x800];      /* >= 0x210: OfflineUVGammaInfo (0x208 B) @ +0x00 */
	uint8_t iq_gtm[0x1800];         /* >= 0x1518: OfflineGTMInfo (0x1510 B) @ +0x00 + ptr @ +0x1510 @ 0x277618! */
	uint8_t iq_awbr[0x800];
	uint8_t crop_scale[0x1400];     /* >= 0x1014: ICA1 zoom +0x1c/+0x3c, fullW/H +0xdc/+0xe0 */
	uint8_t fd_data[0x400];
	uint8_t iq_aux[0x400];          /* reads u32 [p + 0x14] @ 0x17c48c & [p + 0x2c] @ 0x17dbac */
	uint8_t iq_ai[0x400];           /* MUST be non-NULL zeroed even when aiCameraMode=0 */
} cam3ad_m2_ipe_substructs_t;

/* Scene & pipeline configuration for M2 dynamic CDM generation */
typedef struct cam3ad_m2_scene_cfg {
	uint32_t width;
	uint32_t height;
	uint32_t raw_format;       /* default CAM3AD_CAMX_FMT_MIPI_RAW10 (0x09) */
	uint32_t yuv_format;       /* default CAM3AD_CAMX_FMT_UBWC_TP10 (0x0c) for OFE->IPE 10-bit Full handoff */
	uint32_t ipe_out_format;   /* default CAM3AD_CAMX_FMT_NV21 (0x04) for IPE Display output */
	uint32_t ds_format;        /* default CAM3AD_CAMX_FMT_PD10 (0x12) for DS4/DS16/DS64 pyramid */
	uint32_t ipe_profile;      /* default CAM3AD_IPE_PROFILE_DEFAULT (0u -> Pass ID 5 IPEGenericPassDefault: full NPS+PPS, no port 43) */
	uint32_t fps;              /* default 30 */
	uint32_t camera_id;        /* default 0 (OV50E40 main wide) */
	uint32_t sensor_id;        /* 0/1 = OV50E40 Wide (SensorMode 1), 3 = OV50D40 UltraWide (SensorMode 0) */
	uint32_t bayer_order;      /* 0=RGGB, 1=GRBG, 2=GBRG, 3=BGGR (mapped via cam3ad_m2_ofe_sensor_pixel_fmt_from_bayer) */
	uint64_t request_id;       /* default 1 */
	uint32_t mfnr_frame_idx;   /* 0 = 1F / anchor, 1..4 = MFNR merge */
	uint32_t mfnr_total_frames;/* 1 = 1F, 5 = 5F-MFNR */
	bool     is_mfnr;
	float    lux_index;
	float    prev_lux_index;   /* OFE SWTMC +0x0c0 & IPE AEC +0x64 (Slot B seq=69: 347.261017f) */
	float    gain;
	float    drc_gain;
	float    drc_gain_dark;    /* IPE AEC +0xd8 DRCGainDark (Slot B seq=71: 1.000000f) */
	float    ofe_drc_gain_dark;/* OFE SWTMC +0x0cc AEC input DRCGainDark (Slot B seq=69: 1.000000f; SWTMC outputs 1.217867) */
	float    digital_gain;     /* default 1.0f (decoupled from drc_gain; OFE +0x100/+0x1bc) */
	float    bls_digital_gain; /* optional CG142 +0x178 residual digital gain (<=0 => inherit digital_gain) */
	uint32_t post_raw_boost_mode;           /* CG142 +0x22c (3 => use post_raw_digital_gain) */
	int32_t  post_raw_sensitivity_boost_pct;/* CG142 +0x230 (>=1 => pct/100.0f override) */
	float    post_raw_digital_gain;         /* CG142 +0x234 */
	float    post_raw_internal_gain;        /* CG142 +0x238 */
	bool     has_dynamic_black_level;       /* true => populate CG142 +0x1cc..+0x1eb dynamicBlackLevel[4] */
	float    dynamic_black_level[4];
	const cam3ad_ofe_tintless_stats_t *p_tintless_stats; /* optional non-owning LSC502 Tintless232 stats */
	uint64_t tintless_hash;                 /* FNV-1a 64-bit digest of p_tintless_stats (0 when NULL) */
	float    cct;
	float    awb_gain_r;       /* default 1.8f (Slot B seq=69: 2.090427f) */
	float    awb_gain_g;       /* default 1.0f (Slot B seq=69: 1.000000f) */
	float    awb_gain_b;       /* default 1.6f (Slot B seq=69: 2.122002f) */
	uint64_t exp_time_ns;      /* default 33333333ULL (Slot B seq=69: 50000000ULL) */
	float    sensitivity;      /* default 100000000.0f (Slot B seq=69: 886211200.0f) */
	bool     flash_on;         /* true when flash strobe fired on this shot */
	float    led_sensitivity;  /* Stock CAM3AD_TRIG_LED_SENSITIVITY (0.0f when !flash_on) */
	uint32_t led_idx;          /* Stock CAM3AD_TRIG_LED_IDX (0u when !flash_on) */
	bool     is_isz_2x;        /* v58: OV50E40 Mode 0 2x ISZ center crop -> OFE LSC502 sensorCrop */
	const cam3ad_ofe_eeprom_lsc_t *p_eeprom_lsc; /* optional non-owning factory 17x13 EEPROM LSC table */
	uint64_t eeprom_lsc_hash;  /* FNV-1a 64-bit digest of p_eeprom_lsc (0 when NULL) */
	uint32_t ipe_feature2;     /* 0u=Snapshot (default), 13u=MfsrPostFilter0_IPE3_cam0 (post-M3 MFNR!) */
	uint32_t ipe_edge_mode;    /* 0u=auto (2u for feature2=13, 1u otherwise), or explicit 1u/2u */
} cam3ad_m2_scene_cfg_t;

/* Full 10-opcode Titan 980 CDM stream audit result */
typedef struct cam3ad_m2_cdm_audit {
	bool     valid;
	uint32_t total_dwords;
	uint32_t total_bytes;
	uint32_t change_base_cmds;
	uint32_t reg_cont_cmds;
	uint32_t reg_rand_cmds;
	uint32_t total_reg_writes;
	uint32_t dmi_cmds;
	uint32_t dmi32_cmds;
	uint32_t dmi64_cmds;
	uint32_t indirect_cmds;
	uint32_t gen_irq_cmds;
	uint32_t wait_event_cmds;
	uint32_t perf_ctrl_cmds;
	uint32_t total_dmi_bytes;
	uint32_t last_base_addr;
	bool     has_ofe_base;
	bool     has_ipe_base;
	uint32_t first_bad_dword;
} cam3ad_m2_cdm_audit_t;

/* SPG3 / SPG4 structural baseline envelope bounds (Stock RedMagic 10 Pro Android 15 captures) */
typedef struct cam3ad_m2_envelope {
	uint32_t min_ofe_regs;
	uint32_t min_ofe_dmis;
	uint32_t min_ipe_regs;
	uint32_t min_ipe_dmis;
	uint32_t min_relocs;
	bool     require_ipe_config_io;
} cam3ad_m2_envelope_t;

/* End-to-end M2 dynamic CDM execution summary */
typedef struct cam3ad_m2_run_summary {
	bool     ok;
	bool     ofe_ok;
	bool     ipe_ok;
	bool     stock_imgfmt_loaded;
	bool     stock_settings_loaded;
	bool     settings_mgr_ok;
	bool     stock_imagebuf_cfi_ok;
	int32_t  ofe_create_rc;
	uint32_t ofe_profile_id;
	int32_t  ofe_finalize_rc;
	int32_t  ofe_setup0_rc;
	int32_t  ofe_setup1_rc;
	int32_t  ofe_exec_rc;
	int32_t  ofe_req_done_rc;
	int32_t  ipe_create_rc;
	int32_t  ipe_config_io_rc;
	int32_t  ipe_activate_rc;
	int32_t  ipe_exec_rc;
	int32_t  ipe_req_done_rc;
	int32_t  ofe_h_device;
	uint32_t ofe_pkts;
	uint32_t ipe_pkts;
	uint32_t ipe_config_io_pkts;
	uint32_t ofe_cdm_streams;
	uint32_t ipe_cdm_streams;
	uint32_t ofe_total_regs;
	uint32_t ofe_total_dmis;
	uint32_t ofe_total_cdm_bytes;
	uint32_t ipe_total_regs;
	uint32_t ipe_total_dmis;
	uint32_t ipe_total_cdm_bytes;
	uint32_t total_relocs;
	uint32_t dumped_files;
	bool     cdm_audit_pass;
	bool     envelope_pass;
} cam3ad_m2_run_summary_t;

/*
 * Decoupled HWL operations table for M2b dynamic CDM execution.
 * On device, bound to genuine Stock OFEProfileManager::vt[0/2/3] & IPEHWLInterfaceEntry;
 * in host ASan+LSan+UBSan tests, bound to ABI-validating mock HWL callbacks.
 */
typedef struct cam3ad_m2_hwl_ops {
	void *user_ctx;
	void *ofe_obj;
	void *ipe_driver;

	int32_t (*init_image_format)(void *user_ctx, cam3ad_camx_image_format_t *fmt,
	    uint32_t w, uint32_t h, uint32_t camx_fmt);
	int32_t (*import_image_buf)(void *user_ctx, void *imgbuf_mem,
	    const cam3ad_camx_image_format_t *fmt, const cam3ad_csl_buffer_info_t *csl_info,
	    bool *cfi_ok_out);
	void    (*destroy_image_buf)(void *user_ctx, void *imgbuf_mem);

	int32_t (*ofe_finalize)(void *ofe_obj, const cam3ad_ofe_finalize_profile_in_t *in);
	int32_t (*ofe_setup_dev)(void *ofe_obj, cam3ad_ofe_setup_device_res_in_t *inout);
	int32_t (*ofe_execute)(void *ofe_obj, cam3ad_ofe_hwl_execute_in_t *in,
	    cam3ad_ofe_hwl_execute_out_t *out);
	int32_t (*ofe_req_done)(void *ofe_obj, const cam3ad_ofe_req_done_in_t *in); /* Optional vt[4] HWLRequestDone @ 0xdf720 */
	int32_t (*ofe_release_dev)(void *ofe_obj); /* Optional vt[5] ReleaseDeviceResource @ 0xdfb60 */

	int32_t (*ipe_config_io)(void *ipe_drv, const cam3ad_ipe_hw_configure_in_t *in,
	    cam3ad_ipe_hw_configure_out_t *out);
	int32_t (*ipe_activate)(void *ipe_drv);
	int32_t (*ipe_process_req)(void *ipe_drv, const cam3ad_ipe_hw_execute_in_t *in,
	    cam3ad_ipe_hw_execute_out_t *out);
	/* Binary-verified 3-arg IPE HWRequestDone(hDriver, requestIdHead, requestIdCmd/cslSyncId) @ 0x1930f0! */
	int32_t (*ipe_req_done)(void *ipe_drv, uint64_t request_id, uint64_t csl_sync_id);
	int32_t (*ipe_deactivate)(void *ipe_drv);

	/* Optional caller-owned OFE -> IPE680 handoff bridge across two-phase selftest calls
	 * (NULL => single-call run_with_ops uses an internal heap handoff buffer). */
	cam3ad_m2_ofe_to_ipe_handoff_t *handoff;

	/* Optional M4 phase-switch hook invoked right after OFE ReleaseDeviceResource and BEFORE
	 * IPE680 config_io (while shared IO pyramid DMA buffers remain live in SMMU RAM!). Allows
	 * native runtime to destroy ofehwl and initialize ipehwl with minimal peak Jetsam RSS. */
	int32_t (*on_ofe_to_ipe_switch)(void *user_ctx, void **out_ipe_driver);
} cam3ad_m2_hwl_ops_t;

/* ---- M4 Phase 1 Real /dev/redwood-spectra Hardware Execution Config & Telemetry ---- */
typedef struct cam3ad_m4_hw_cfg {
	const char *raw10_path;          /* Input 4096x3072 MIPI_RAW10 path (NULL => synthetic RAW10) */
	bool        synthetic_raw;       /* Generate deterministic BGGR color-checker + ramp MIPI_RAW10 */
	const char *out_nv12_path;       /* Output NV12/NV21 file path (NULL => skip disk write) */
	const char *dump_dir;            /* Optional --m2-cdm-dump directory alongside M4 HW execution */
	uint32_t    warmup_frames;       /* Number of frames to run (1..8, default 1) */
	uint32_t    repeat_shots;        /* M4 Phase 2 burst stress count via warm session (0/1=single, 2..20=burst) */
	uint32_t    out_format;          /* Optional override: 0 => scene default (NV21), or NV12/NV21 */
	uint32_t    ipe_scratch_fallback;/* Optional pre-v27 fallback bytes when icp0 CONFIG_IO reports 0 (0 => 0x014981c0) */
	bool        has_custom_scene;    /* Override scene 3A with custom_scene (--m4-scene) */
	bool        force_sequential;    /* Force per-shot OFE->teardown->IPE phase switch instead of warm session */
	cam3ad_m2_scene_cfg_t custom_scene;
	const uint8_t *raw10_mem;        /* Optional in-memory MIPI_RAW10 buffer (used by --m3-m4-replay) */
	uint32_t       raw10_mem_bytes;  /* Byte length of raw10_mem */
	const char    *eeprom_lsc_path;      /* Optional --m4-eeprom-lsc <path|none> override */
	uint32_t       ofe_tintless_warmup;  /* Optional OFE-only Tintless232 warmup (0=>warmup_frames, 1..16) */
} cam3ad_m4_hw_cfg_t;

typedef struct cam3ad_m4_nv12_stats {
	bool     valid;
	uint32_t width;
	uint32_t height;
	uint32_t stride;
	uint32_t slice_height;
	uint8_t  y_min;
	uint8_t  y_max;
	double   y_mean;
	double   y_nonzero_pct;
	uint8_t  u_min;
	uint8_t  u_max;
	double   u_mean;
	uint8_t  v_min;
	uint8_t  v_max;
	double   v_mean;
	double   uv_nonzero_pct;
	double   uv_nonneutral_pct;
} cam3ad_m4_nv12_stats_t;

typedef struct cam3ad_m4_hw_result {
	bool                       ok;
	int                        rc;
	uint32_t                   warmup_frames;
	uint32_t                   out_format;
	uint32_t                   raw_bytes;
	uint32_t                   out_bytes;
	bool                       out_written;
	uint32_t                   pyramid_iova[4]; /* Zero-copy OFE->IPE shared SMMU IOVAs (Full/DS4/16/64) */
	uint32_t                   raw_iova;
	uint32_t                   nv12_iova;
	cam3ad_csl_hw_exec_stats_t ofe_hw;
	cam3ad_csl_hw_exec_stats_t ipe_hw;
	cam3ad_m4_nv12_stats_t     nv12;
	cam3ad_m2_run_summary_t    m2_sum;
} cam3ad_m4_hw_result_t;

/* ---- Pure-C Host-Testable API ---- */

/* Check feature flag (CAM3AD_M2_DYNAMIC_CDM=1 or /private/var/tmp/redwood_m2_dynamic_cdm). */
bool cam3ad_m2_cdm_feature_enabled(void);

/* Check Slot B seq=69 reference 3A preset flag (--m2-ref-3a or CAM3AD_M2_REF_3A=1). */
bool cam3ad_m2_ref_3a_enabled(void);

/* Check Slot B seq=175/185 5F-MFSR reference 3A preset flag (--m2-ref-mfsr or CAM3AD_M2_REF_MFSR=1). */
bool cam3ad_m2_ref_mfsr_enabled(void);

/* Populate default 12MP OV50E40 1F still scene configuration. */
void cam3ad_m2_scene_default(cam3ad_m2_scene_cfg_t *cfg);

/* Populate exact Slot B converged Shot#12 (OFE seq=69 / IPE680 seq=71) 3A reference preset. */
void cam3ad_m2_scene_slotb_seq69(cam3ad_m2_scene_cfg_t *cfg);

/* Populate exact Slot B converged 5F-MFSR (OFE seq=175 / IPE680 seq=185 MfsrPostFilter) 3A preset. */
void cam3ad_m2_scene_slotb_seq185(cam3ad_m2_scene_cfg_t *cfg);

/* Build IPE680 ChiTuningModeParameter from scene (preserves sensor_id mode + applies scene->ipe_feature2). */
void cam3ad_m2_init_ipe_tuning_mode(const cam3ad_m2_scene_cfg_t *scene,
    cam3ad_chi_tuning_mode_param_t *out);

/* OV50E40 factory EEPROM 17x13 LSC checksum, raw-1768B decoder, file cache & live kernel ioctl loader. */
bool cam3ad_m2_eeprom_lsc_csum_match(const uint8_t *data, uint32_t len, uint8_t expected);
int  cam3ad_m2_decode_eeprom_lsc_raw1768(const uint8_t *raw1768, size_t len, uint32_t sensor_id,
    bool check_csum, uint8_t expected_csum, cam3ad_ofe_eeprom_lsc_t *out);
int  cam3ad_m2_load_eeprom_lsc_file(const char *path, uint32_t sensor_id,
    cam3ad_ofe_eeprom_lsc_t *out);
int  cam3ad_m2_save_eeprom_lsc_cache(const char *path, const cam3ad_eeprom_lsc_ioctl_t *pkt);
int  cam3ad_m2_acquire_eeprom_lsc(uint32_t sensor_id, const char *override_path,
    const char *cache_path, cam3ad_ofe_eeprom_lsc_t *out, const char **out_source);

/* Populate Stock RedMagic 10 Pro SPG3/SPG4 structural envelope thresholds. */
void cam3ad_m2_envelope_stock_default(cam3ad_m2_envelope_t *env);

/* Populate CamX::FormatParamInfo for Stock ImageFormatUtils::InitializeFormatParams:
 * selects lossless UBWC 4.0 (consumer/producer bitmask 0x10u -> ubwcVersion=4, ubwcLossy=0)
 * on UBWC formats (e.g. UBWC_TP10 0x0c) for internal OFE<->IPE links (isHALBuffer=0). */
void cam3ad_m2_init_format_param_info(cam3ad_camx_format_param_info_t *fpi, uint32_t camx_fmt);

/* Pure-C fallback CamX::ImageFormat initializer (host tests / non-stock fallback). */
int32_t cam3ad_m2_init_image_format_fallback(cam3ad_camx_image_format_t *fmt,
    uint32_t width, uint32_t height, uint32_t camx_fmt);

/* Populate Stock RedMagic 10 Pro ChiTuningModeParameter (numModes=7, sensor=1, usecase=1 Snapshot, feature1=2). */
void cam3ad_m2_init_tuning_mode_default(cam3ad_chi_tuning_mode_param_t *out);

/* Canonical all-4-sensor NX789J Chromatix / M4 hardware descriptor */
typedef struct cam3ad_m2_sensor_profile {
	uint32_t    sensor_id;             /* 0=OV02F10, 1=OV50E40, 2=OV16A1Q, 3=OV50D40 */
	uint32_t    stock_camera_id;       /* Stock XML camera_id: 3, 0 (or 30 ISZ), 1, 2 */
	uint32_t    sensor_mode;           /* Chromatix modes[1].subMode: 0, 1, 0, 0 */
	uint32_t    bayer_order;           /* redwood f->bayer: 3=BGGR, 0=RGGB, 2=GBRG, 0=RGGB */
	uint32_t    camx_pixel_fmt;        /* OFESensorModeInfo.sensorPixelFormat: 1, 3, 0, 3 */
	uint32_t    exp_frame_delay;       /* Stock sensormodule N+k: 1 (OV02F10), 2 (others) */
	bool        m4_dual_icp_supported; /* true for 12MP Spectra sensors (OV50E40/OV50D40) */
	const char *tuned_bin_name;        /* Stock com.zte.tuned.zte_*_aston.bin filename */
} cam3ad_m2_sensor_profile_t;

bool cam3ad_m2_get_sensor_profile(uint32_t sensor_id, cam3ad_m2_sensor_profile_t *out);

/* Sensor-aware ChiTuningModeParameter:
 *   - sensor_id=2 (OV16A1Q Front UDC) & sensor_id=3 (OV50D40 UltraWide) select SensorMode 0;
 *   - sensor_id=1 (OV50E40 Wide) & legacy zero-init (0) preserve SensorMode 1 (4096x3072). */
void cam3ad_m2_init_tuning_mode_for_sensor(uint32_t sensor_id, cam3ad_chi_tuning_mode_param_t *out);

/* Unambiguous Stock XML camera_id variant (covers all 4 sensors incl. OV02F10 Macro cam_id=3 -> SensorMode 0):
 *   cam_id 0/30 (OV50E40 Wide/ISZ) -> SensorMode 1; cam_id 1/2/3 (OV16A1Q/OV50D40/OV02F10) -> SensorMode 0. */
void cam3ad_m2_init_tuning_mode_for_camera(uint32_t camera_id, cam3ad_chi_tuning_mode_param_t *out);

/* Binary-verified Bayer order -> CamX OFE sensorPixelFormat inverse table
 * (libcamxofehwl.so:0x38a58 & libhwliqinterface2.so:0x750e0:
 *  redwood bayer 0=RGGB->3, 1=GRBG->2, 2=GBRG->0, 3=BGGR->1). */
uint32_t cam3ad_m2_ofe_sensor_pixel_fmt_from_bayer(uint32_t bayer);

/* Decoupled 20-byte BG grid cell matching cam3ad_bg_cell_t (verified via _Static_assert in cam3ad_main.c). */
typedef struct cam3ad_m2_bg_cell_in {
	uint32_t r_sum;
	uint32_t b_sum;
	uint32_t gr_sum;
	uint32_t gb_sum;
	uint16_t valid_cnt;
	uint16_t sat_cnt;
} cam3ad_m2_bg_cell_in_t;

_Static_assert(sizeof(cam3ad_m2_bg_cell_in_t) == 20u, "cam3ad_m2_bg_cell_in_t must be 20 B");

/* Pack live 64x48 14-bit BG stats grid into Stock 0x54020-byte LSC502 Tintless232 payload and return
 * a deterministic non-zero FNV-1a 64-bit digest (0 if inputs are NULL or all cells empty). */
uint64_t cam3ad_m2_pack_tintless_stats_from_bg(const cam3ad_m2_bg_cell_in_t *cells_3072,
    uint32_t sat_limit, cam3ad_ofe_tintless_stats_t *out);

/* Extract pre-LSC, black-level-subtracted 32x24 (768-cell) 14-bit Bayer Grid stats directly from a
 * packed MIPI RAW10 frame into Stock 0x54020-byte LSC502 Tintless232 payload (matches OFEHWLLSC502
 * TintlessCoreInit w24=0 & TintlessCoreProcess 0xf69c..0xf840 ABI bit-for-bit).
 * Returns deterministic non-zero FNV-1a 64-bit digest, or 0 on invalid arguments/geometry. */
uint64_t cam3ad_m2_extract_tintless_stats_from_raw10(const uint8_t *raw10,
    uint32_t width, uint32_t height, uint32_t stride, uint32_t bayer,
    uint32_t black_level_10b, uint32_t sat_limit_14b,
    cam3ad_ofe_tintless_stats_t *out);

/* Extract live TMC/Gamma/UVGamma/GTM handoff blobs from OFEExecuteOut (+0x3b8/+0x3c0/+0x23d0/+0x25d8). */
void cam3ad_m2_extract_ofe_handoff(const cam3ad_ofe_hwl_execute_out_t *ofe_out,
    cam3ad_m2_ofe_to_ipe_handoff_t *handoff);

/* Apply live OFE handoff (or Stock Slot-B Snapshot defaults when handoff_or_null is NULL/missing)
 * into IPE680 execution arena (iq_tmc+0x6818, iq_gamma+0x00/+0x828, iq_uvgamma+0x00/+0x208, iq_gtm+0x00). */
void cam3ad_m2_apply_ofe_handoff_to_ipe(const cam3ad_m2_ofe_to_ipe_handoff_t *handoff_or_null,
    cam3ad_m2_ipe_substructs_t *arena);

/* Populate the 5 binary-verified outer HWL structs with strict invariant checks. */
int cam3ad_m2_build_ofe_finalize_in(const cam3ad_m2_scene_cfg_t *scene,
    const cam3ad_ofe_port_cfg_t *in_ports, uint32_t num_in,
    const cam3ad_ofe_out_port_cfg_t *out_ports, uint32_t num_out,
    const cam3ad_ofe_sensor_mode_t *sensor_mode,
    cam3ad_ofe_finalize_profile_in_t *out);

int cam3ad_m2_build_ofe_setup_in(const uint32_t *dev_indices, int32_t h_session,
    uint32_t max_buf_count, uint32_t setup_stage,
    cam3ad_ofe_setup_device_res_in_t *out);

int cam3ad_m2_build_ofe_execute_in(const cam3ad_m2_scene_cfg_t *scene,
    const cam3ad_chi_tuning_mode_param_t *tuning_mode, void *tdm,
    const cam3ad_ofe_sensor_mode_t *sensor_mode, const void *p_in_format,
    const cam3ad_ofe_exec_port_t *in_io, uint32_t num_in,
    const cam3ad_ofe_exec_out_port_t *out_io, uint32_t num_out,
    cam3ad_m2_ofe_exec_scratch_t *scratch,
    cam3ad_ofe_hwl_execute_in_t *out);

/* Initialize OFEExecuteOut with non-NULL pTMCOutputData @ +0x3b8 (fixes SIGSEGV far=0x8 @ 0xa6a3c!). */
int cam3ad_m2_init_ofe_execute_out(cam3ad_m2_ofe_exec_scratch_t *scratch,
    cam3ad_ofe_hwl_execute_out_t *out);

int cam3ad_m2_build_ipe_configure_in(const cam3ad_m2_scene_cfg_t *scene,
    const cam3ad_ipe_port_cfg_t *in_ports, uint32_t num_in,
    const cam3ad_ipe_port_cfg_t *out_ports, uint32_t num_out,
    int32_t dev_index, int32_t h_session, const char *node_name,
    cam3ad_ipe_hw_configure_in_t *out);

int cam3ad_m2_build_ipe_execute_in(const cam3ad_m2_scene_cfg_t *scene,
    const cam3ad_chi_tuning_mode_param_t *tuning_mode, void *tdm,
    const cam3ad_ipe_exec_port_entry_t *in_ports, uint32_t num_in,
    const cam3ad_ipe_exec_out_port_entry_t *out_ports, uint32_t num_out,
    cam3ad_m2_ipe_substructs_t *arena,
    cam3ad_ipe_hw_execute_in_t *out);

/* Audit any Titan 980 CDM dword stream across all 10 verified CDM opcodes. */
bool cam3ad_m2_audit_cdm_stream(const uint32_t *words, size_t num_dwords,
    cam3ad_m2_cdm_audit_t *out);

/* Evaluate captured CSL packets against structural SPG3/SPG4 envelope thresholds. */
bool cam3ad_m2_check_envelope(const cam3ad_m2_run_summary_t *sum,
    const cam3ad_m2_envelope_t *env);

/* Dump all captured CSLSubmit packets as raw .bin + m2_cdm_manifest.json into dump_dir. */
int cam3ad_m2_dump_captures(cam3ad_csl_shim_ctx_t *csl, const char *dump_dir,
    cam3ad_m2_run_summary_t *summary);

/* Phase execution flags for cam3ad_m2_run_with_ops_flags() */
#define CAM3AD_M2_RUN_OFE   (1u << 0) /* Execute OFE (icp1) lifecycle */
#define CAM3AD_M2_RUN_IPE   (1u << 1) /* Execute IPE680 (icp0) lifecycle */
#define CAM3AD_M2_RUN_CLEAR (1u << 2) /* Reset summary & prior CSL captures before starting */
#define CAM3AD_M2_RUN_ALL   (CAM3AD_M2_RUN_OFE | CAM3AD_M2_RUN_IPE | CAM3AD_M2_RUN_CLEAR)

/*
 * Run the M2b OFE and/or IPE680 dynamic CDM lifecycle through `ops` and capture all CSLSubmit
 * packets into `csl`, auditing every CDM stream and optionally dumping to `dump_dir_or_null`.
 */
/* Parse CLI --m2-phase={ofe|ipe|both}; returns CAM3AD_M2_RUN_* mask or 0u on invalid arg. */
uint32_t cam3ad_m2_parse_phase_arg(const char *arg);

int cam3ad_m2_run_with_ops_flags(cam3ad_csl_shim_ctx_t *csl, const cam3ad_m2_hwl_ops_t *ops,
    const cam3ad_m2_scene_cfg_t *scene, void *tdm, const char *dump_dir_or_null,
    const cam3ad_m2_envelope_t *env_or_null, uint32_t run_flags,
    cam3ad_m2_run_summary_t *summary);

int cam3ad_m2_run_with_ops(cam3ad_csl_shim_ctx_t *csl, const cam3ad_m2_hwl_ops_t *ops,
    const cam3ad_m2_scene_cfg_t *scene, void *tdm, const char *dump_dir_or_null,
    const cam3ad_m2_envelope_t *env_or_null, cam3ad_m2_run_summary_t *summary);

/* ---- M4 Phase 1 & Phase 2 Pure-C Host-Testable Pipeline & Warm-Session API ---- */

/* Live 3A snapshot captured from cam3ad AECXCore + AWB state (decoupled from cam3ad_ipc.h). */
typedef struct cam3ad_m4_live_3a {
	bool     valid;
	uint64_t exp_time_ns;
	float    gain;
	float    digital_gain;
	float    sensitivity;
	float    lux_index;
	float    prev_lux_index;
	float    adrc_gain;
	float    dark_boost;
	float    cct;
	float    wb_r;
	float    wb_g;
	float    wb_b;
} cam3ad_m4_live_3a_t;

/* Per-shot input metadata from shutter frame (0/<=0 fields inherit live 3A snapshot). */
typedef struct cam3ad_m4_shot_params {
	uint64_t frame_id;
	uint64_t exp_time_ns;
	uint32_t width;
	uint32_t height;
	uint32_t stride;
	uint32_t out_format;      /* 0 => NV12 (default for live camera), or NV12/NV21 */
	uint32_t sensor_id;       /* 0/1 => OV50E40 Wide, 3 => OV50D40 UltraWide */
	uint32_t bayer_order;     /* 0=RGGB, 1=GRBG, 2=GBRG, 3=BGGR */
	float    sensor_gain;
	float    digital_gain;
	float    bls_digital_gain;/* optional CG142 +0x178 residual digital gain (<=0 => digital_gain) */
	float    drc_gain;
	float    wb_r;
	float    wb_g;
	float    wb_b;
	float    lux_index;
	float    cct;
	bool     flash_on;
	float    led_sensitivity;
	uint32_t led_idx;
	const cam3ad_ofe_tintless_stats_t *p_tintless_stats; /* optional LSC502 Tintless232 stats */
	uint64_t tintless_hash;
	bool     is_isz_2x;        /* v58: OV50E40 Mode 0 2x ISZ center crop -> OFE LSC502 sensorCrop */
	const cam3ad_ofe_eeprom_lsc_t *p_eeprom_lsc; /* optional factory 17x13 EEPROM LSC table */
	uint64_t eeprom_lsc_hash;
	uint32_t ipe_feature2;     /* 0u=Snapshot, 13u=MfsrPostFilter0_IPE3_cam0 */
	uint32_t ipe_edge_mode;    /* 0u=auto, 1u=Fast, 2u=HighQuality */
} cam3ad_m4_shot_params_t;

/* Per-shot warm-session execution telemetry */
typedef struct cam3ad_m4_shot_result {
	bool     ok;
	int      rc;
	bool     warm_reused;
	uint32_t out_width;
	uint32_t out_height;
	uint32_t out_stride;
	uint32_t out_slice_height;
	uint32_t out_bytes;
	uint32_t out_format;
	uint32_t ofe_rtt_us;
	uint32_t ipe_rtt_us;
	uint32_t total_us;
	uint32_t raw_write_us;
	uint32_t ofe_total_us;
	uint32_t ofe_pre_submit_us;
	uint32_t ofe_ioctl_wall_us;
	uint32_t ofe_post_submit_us;
	uint32_t ofe_done_us;
	uint32_t ofe_sync_us;
	uint64_t ofe_sync_bytes;
	bool     ofe_reconfig;
	bool     ofe_force_tuning;
	bool     ofe_replay_hit;
	uint32_t ipe_total_us;
	uint32_t ipe_sync_us;
	uint64_t ipe_sync_bytes;
	uint32_t nv12_read_us;
	uint32_t shot_seq;
	uint32_t live_csl_bufs;
	uint32_t live_hw_bufs;
	uint32_t rss_kb;
	uint32_t ofe_err;
	uint32_t ipe_err;
	uint32_t smmu_fsr;
	uint32_t pfault_info;
	cam3ad_m2_scene_cfg_t used_scene;
} cam3ad_m4_shot_result_t;

/* Reusable warm dual-ICP (OFE icp1 + IPE680 icp0) M4 still session:
 * Keeps 6 shared IO buffers (demand-paged zero shadow RSS) + OFE/IPE handles & arenas warm across
 * consecutive still shots (0 per-shot alloc/free churn, 0 SMMU leaks, 0 RSS creep). */
typedef struct cam3ad_m4_session {
	bool                            open;
	bool                            ofe_acquired;
	bool                            ipe_activated;
	uint32_t                        width;
	uint32_t                        height;
	uint32_t                        out_format;
	uint32_t                        bayer_order;
	uint32_t                        raw_stride;
	uint32_t                        raw_bytes;
	uint32_t                        out_stride;
	uint32_t                        out_slice_height;
	uint32_t                        out_bytes;
	uint32_t                        shot_seq;
	cam3ad_csl_shim_ctx_t          *csl;
	cam3ad_m2_hwl_ops_t             ops;
	cam3ad_camx_image_format_t      fmts[6];      /* [0]=RAW10, [1]=UBWC_TP10, [2..4]=PD10, [5]=NV12/NV21 */
	cam3ad_csl_buffer_info_t        csl_bufs[6];
	void                           *img_bufs[6];
	cam3ad_ofe_sensor_mode_t        ofe_sensor_mode;
	cam3ad_ofe_port_cfg_t           ofe_in_ports[1];
	cam3ad_ofe_out_port_cfg_t       ofe_out_ports[4];
	cam3ad_ofe_hwl_execute_in_t    *ofe_exec_in;
	cam3ad_ofe_hwl_execute_out_t   *ofe_exec_out;
	cam3ad_m2_ofe_exec_scratch_t   *ofe_scratch;
	cam3ad_ipe_hw_configure_in_t   *ipe_cfg_in;
	cam3ad_ipe_hw_execute_in_t     *ipe_exec_in;
	cam3ad_ipe_hw_execute_out_t    *ipe_exec_out;
	cam3ad_m2_ipe_substructs_t     *ipe_arena;
	cam3ad_m2_ofe_to_ipe_handoff_t *handoff;
	cam3ad_chi_tuning_mode_param_t  tmode;
	bool                            cfi_ok;
	/* Stock OFENode-aligned warm-frame cache state (camera.qcom.sm8750.so:0xabe4b8, 0xac0120..0xac02f4)
	 * + full bit-exact input fingerprint for zero-drift warm OFE CSL fast-reuse:
	 * tracks geometry, raw format, cameraId, TDM pointer, tuningMode, every sanitized 3A scalar
	 * consumed by cam3ad_m2_build_ofe_execute_in(), and all 128 trigger_cur floats. */
	bool                            ofe_prev_valid;
	uint32_t                        ofe_stock_shots;
	uint32_t                        ofe_prev_width;
	uint32_t                        ofe_prev_height;
	uint32_t                        ofe_prev_raw_format;
	uint32_t                        ofe_prev_camera_id;
	uint32_t                        ofe_prev_sensor_id;
	uint32_t                        ofe_prev_bayer_order;
	void                           *ofe_prev_tdm;
	cam3ad_chi_tuning_mode_param_t  ofe_prev_tmode;
	float                           ofe_prev_lux;
	float                           ofe_prev_prev_lux;
	float                           ofe_prev_gain;
	float                           ofe_prev_drc_gain;
	float                           ofe_prev_cct;
	float                           ofe_prev_awb_r;
	float                           ofe_prev_awb_g;
	float                           ofe_prev_awb_b;
	float                           ofe_prev_dig_gain;
	float                           ofe_prev_bls_dig_gain;
	float                           ofe_prev_drc_dark;
	uint32_t                        ofe_prev_post_raw_mode;
	int32_t                         ofe_prev_post_raw_pct;
	float                           ofe_prev_post_raw_dig;
	float                           ofe_prev_post_raw_int;
	bool                            ofe_prev_has_dyn_bl;
	float                           ofe_prev_dyn_bl[4];
	bool                            ofe_prev_has_tintless;
	uint64_t                        ofe_prev_tintless_hash;
	float                           ofe_prev_trigger_cur[128];
	bool                            ofe_prev_is_isz_2x;
	bool                            ofe_prev_has_eeprom_lsc;
	uint64_t                        ofe_prev_eeprom_lsc_hash;
} cam3ad_m4_session_t;

void     cam3ad_m2_apply_ofe_warm_state(const cam3ad_m4_session_t *sess,
             const cam3ad_m2_scene_cfg_t *scene,
             const cam3ad_chi_tuning_mode_param_t *tmode,
             bool force_reconfig, bool force_tuning,
             cam3ad_m2_ofe_exec_scratch_t *scratch,
             cam3ad_ofe_hwl_execute_in_t *exec_in);
/* TDM-aware variant: forces reconfigFlags=1 & forceTuningUpdate=1 whenever TuningDataManager* switches
 * (e.g. Wide OV50E40 <-> UltraWide OV50D40 sharing 4096x3072 RGGB geometry). */
void     cam3ad_m2_apply_ofe_warm_state_ex(const cam3ad_m4_session_t *sess,
             const cam3ad_m2_scene_cfg_t *scene,
             const cam3ad_chi_tuning_mode_param_t *tmode,
             const void *tdm,
             bool force_reconfig, bool force_tuning,
             cam3ad_m2_ofe_exec_scratch_t *scratch,
             cam3ad_ofe_hwl_execute_in_t *exec_in);
bool     cam3ad_m2_can_ofe_warm_replay(const cam3ad_m4_session_t *sess,
             const cam3ad_m2_scene_cfg_t *scene,
             const cam3ad_chi_tuning_mode_param_t *tmode,
             const void *tdm,
             bool force_reconfig, bool force_tuning,
             bool fast_reuse_enabled, uint32_t min_stock_shots,
             const cam3ad_m2_ofe_exec_scratch_t *scratch,
             const cam3ad_ofe_hwl_execute_in_t *exec_in,
             const char **out_reason);
void     cam3ad_m2_merge_ofe_handoff(const cam3ad_ofe_hwl_execute_out_t *ofe_out,
             bool preserve_cached, cam3ad_m2_ofe_to_ipe_handoff_t *handoff);

int      cam3ad_m4_generate_synthetic_raw10(uint8_t *dst, uint32_t width, uint32_t height,
             uint32_t stride);
bool     cam3ad_m4_analyze_nv12(const uint8_t *buf, size_t buf_len, uint32_t width, uint32_t height,
             uint32_t stride, uint32_t slice_height, cam3ad_m4_nv12_stats_t *out_stats);
uint32_t cam3ad_m4_get_rss_kb(void);
bool     cam3ad_m4_parse_scene_arg(const char *arg, cam3ad_m2_scene_cfg_t *out_scene);
/* Wave 23: Read-only 5-stage Stock NX789J tuning-pack parity auditor (host-testable,
 * validates sensor profile, Chromatix 7-tuple, Bayer/ISZ/Tintless/ADRC/AWB & 7-IQ contract). */
#define CAM3AD_M2_PARITY_IQ_ALL_7_MASK  0x7fu
#define CAM3AD_M2_PARITY_FAIL_PROFILE   (1u << 0)
#define CAM3AD_M2_PARITY_FAIL_TMODE     (1u << 1)
#define CAM3AD_M2_PARITY_FAIL_BAYER     (1u << 2)
#define CAM3AD_M2_PARITY_FAIL_ISZ_CROP  (1u << 3)
#define CAM3AD_M2_PARITY_FAIL_TINTLESS  (1u << 4)
#define CAM3AD_M2_PARITY_FAIL_ADRC      (1u << 5)
#define CAM3AD_M2_PARITY_FAIL_AWB       (1u << 6)
#define CAM3AD_M2_PARITY_FAIL_DIMS      (1u << 7)

typedef struct cam3ad_m2_parity_audit {
	bool     ok;
	uint32_t sensor_id;
	uint32_t stock_camera_id;
	uint32_t sensor_mode;
	uint32_t usecase_mode;
	uint32_t feature1_mode;
	uint32_t camx_pixel_fmt;
	uint32_t exp_frame_delay;
	uint32_t required_iq_mask;
	uint32_t fail_mask;
	bool     isz_2x_crop_ok;
	bool     tintless_guard_ok;
	bool     adrc_bounds_ok;
} cam3ad_m2_parity_audit_t;

bool     cam3ad_m2_audit_stock_tuning_pack(const cam3ad_m2_scene_cfg_t *scene,
             const cam3ad_chi_tuning_mode_param_t *tmode,
             cam3ad_m2_parity_audit_t *out);
void     cam3ad_m4_build_live_scene(const cam3ad_m4_shot_params_t *params,
             const cam3ad_m4_live_3a_t *live_3a, cam3ad_m2_scene_cfg_t *out_scene);
int      cam3ad_m4_session_open_ex(cam3ad_m4_session_t *sess, cam3ad_csl_shim_ctx_t *csl,
             const cam3ad_m2_hwl_ops_t *ops, uint32_t width, uint32_t height, uint32_t out_format,
             uint32_t bayer_order);
int      cam3ad_m4_session_open(cam3ad_m4_session_t *sess, cam3ad_csl_shim_ctx_t *csl,
             const cam3ad_m2_hwl_ops_t *ops, uint32_t width, uint32_t height, uint32_t out_format);
bool     cam3ad_m4_should_idle_shutdown(bool rt_active, bool has_shm, uint64_t now_us,
             uint64_t last_activity_us, uint32_t timeout_sec);
int      cam3ad_m4_session_render_frame(cam3ad_m4_session_t *sess, const cam3ad_m2_scene_cfg_t *scene,
             void *tdm, const uint8_t *raw10_in, uint32_t raw10_bytes,
             uint8_t *nv12_out, uint32_t nv12_cap, cam3ad_m4_shot_result_t *res);
void     cam3ad_m4_session_close(cam3ad_m4_session_t *sess);
int      cam3ad_m4_hw_run_with_ops(cam3ad_csl_shim_ctx_t *csl, const cam3ad_m2_hwl_ops_t *ops,
             const cam3ad_m2_scene_cfg_t *scene, void *tdm, const cam3ad_m4_hw_cfg_t *cfg,
             cam3ad_m4_hw_result_t *res);

#ifndef CAM3AD_M2_CDM_HOST_TEST
#include "cam3ad_spectra_exec.h"

/* Native daemon persistent M4 live still runtime (lazy-opened on first shot, torn down on
 * CAM3AD_OP_STILL_SHUTDOWN / error / daemon exit so /dev/redwood-spectra & titan_top_gdsc stay safe). */
typedef struct cam3ad_m4_live_runtime {
	bool                      active;
	bool                      spectra_open;
	bool                      hwl_inited;
	uint32_t                  shots_served;
	uint32_t                  ipe_scratch_fallback;
	cam3ad_spectra_exec_ctx_t exec;
	cam3ad_m4_session_t       sess;
	void                     *binding_storage; /* heap m4_stock_switch_ctx keeping ops.user_ctx valid */
} cam3ad_m4_live_runtime_t;

int  cam3ad_m4_live_render_still(cam3ad_m4_live_runtime_t *rt, bionic_elf_ctx_t *elf,
         cam3ad_csl_shim_ctx_t *csl, cam3ad_ofehwl_ctx_t *ofehwl, cam3ad_ipehwl_ctx_t *ipehwl,
         cam3ad_hwliq_ctx_t *hwliq, void *tdm, const char *lib_dir,
         const cam3ad_m4_shot_params_t *params, const cam3ad_m4_live_3a_t *live_3a,
         const uint8_t *raw10_in, uint32_t raw10_bytes,
         uint8_t *nv12_out, uint32_t nv12_cap, bool verbose_camx_log,
         bool force_sequential, cam3ad_m4_shot_result_t *res_out);
void cam3ad_m4_live_shutdown(cam3ad_m4_live_runtime_t *rt, cam3ad_csl_shim_ctx_t *csl,
         cam3ad_ofehwl_ctx_t *ofehwl, cam3ad_ipehwl_ctx_t *ipehwl,
         uint32_t *out_shots_served, uint32_t *out_live_hw_bufs);
/*
 * Full native device self-test invoked by:
 *   cam3ad --m2-cdm-selftest [--m2-phase=ofe|ipe|both] [lib_dir]
 *   cam3ad --m2-cdm-dump <dir> [--m2-phase=ofe|ipe|both] [lib_dir]
 * Loads genuine Stock libcamximageformatutils.so, libcamxsettingsmanager.so,
 * libcamxofehwl.so, libcamxhwlipedriver.so (+ striping/hwcfg/nodecontext), constructs real
 * Stock CamX::ImageBuffer instances (CFI-verified), drives OFEProfileManager::vt[0/2/3] &
 * IPEHWLInterfaceEntry::{create, config_io, activate, process_request, request_done, deactivate,
 * destroy}, audits every emitted Titan 980 CDM stream, and optionally dumps all binary packets
 * and m2_cdm_manifest.json into dump_dir_or_null.
 */
int cam3ad_m2_cdm_selftest_ex(bionic_elf_ctx_t *elf, cam3ad_csl_shim_ctx_t *csl,
    cam3ad_ofehwl_ctx_t *ofehwl, cam3ad_ipehwl_ctx_t *ipehwl, cam3ad_hwliq_ctx_t *hwliq,
    void *tdm, const char *lib_dir, const char *dump_dir_or_null, uint32_t phase_flags,
    cam3ad_m2_run_summary_t *summary_out);

int cam3ad_m2_cdm_selftest(bionic_elf_ctx_t *elf, cam3ad_csl_shim_ctx_t *csl,
    cam3ad_ofehwl_ctx_t *ofehwl, cam3ad_ipehwl_ctx_t *ipehwl, cam3ad_hwliq_ctx_t *hwliq,
    void *tdm, const char *lib_dir, const char *dump_dir_or_null,
    cam3ad_m2_run_summary_t *summary_out);

/*
 * M4 Phase 1 Real /dev/redwood-spectra Hardware Execution:
 *   cam3ad --m4-hw-exec [--m4-raw10 <path> | --m4-synthetic-raw] --m4-out-nv12 <path>
 *          [--m4-warmup-frames N] [--m4-fmt nv21|nv12] [--m2-ref-3a] [--m2-cdm-dump <dir>]
 * Drives Stock OFE (icp1) -> zero-copy 4-level UBWC_TP10/PD10 SMMU DMA pyramid -> Stock IPE680 (icp0)
 * on live Titan 980 hardware and reads back 4096x3072 NV21/NV12 image + HW latency/fault/pixel stats.
 */
int cam3ad_m4_hw_exec(bionic_elf_ctx_t *elf, cam3ad_csl_shim_ctx_t *csl,
    cam3ad_ofehwl_ctx_t *ofehwl, cam3ad_ipehwl_ctx_t *ipehwl, cam3ad_hwliq_ctx_t *hwliq,
    void *tdm, const char *lib_dir, const cam3ad_m4_hw_cfg_t *cfg,
    cam3ad_m4_hw_result_t *res_out);
#endif /* !CAM3AD_M2_CDM_HOST_TEST */

#endif /* CAM3AD_M2_CDM_H */
