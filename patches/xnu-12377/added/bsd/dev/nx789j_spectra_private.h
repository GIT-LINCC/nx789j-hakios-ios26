/*
 * Internal definitions for SM8750 Qualcomm Spectra Titan 980 dual-ICP driver on NX789J:
 *   - icp0@0x0ac06000 (qcom,cam-icp_v2_1, CAMERA_ICP.mbn,   PAS 0x21, 0x9b300000 8 MiB) -> ipe0@0x0ac42000
 *   - icp1@0x0ac16000 (qcom,cam-icp_v2_1, CAMERA_ICP_1.mbn, PAS 0x32, 0x9bb00000 8 MiB) -> ofe@0x0ac2a000
 *   - apps-smmu@0x15000000 (msm_cam_smmu_icp: SID 0x1820, 0x1800/mask 0xc0, 0x1980)
 *   - Register offsets verified against nx789j-stock.dts, Linux camcc-sm8750.c,
 *     and Qualcomm SM8750 camera-kernel (dada-v-oss).
 */
#ifndef _BSD_DEV_NX789J_SPECTRA_PRIVATE_H_
#define _BSD_DEV_NX789J_SPECTRA_PRIVATE_H_

#include <sys/nx789j_spectra.h>

#ifndef NX789J_SPECTRA_HOST_TEST
#include <kern/clock.h>
#include <kern/kalloc.h>
#include <kern/locks.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <mach/vm_param.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#include <sys/hakios_rpmh.h>
#include <sys/param.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/vnode.h>
#include <vm/memory_types.h>
#include <vm/vm_kern.h>
#include <vm/vm_kern_xnu.h>

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern vm_offset_t ml_io_map_wcomb(vm_offset_t phys_addr, vm_size_t size);
extern vm_offset_t ml_io_map_unmappable(vm_offset_t phys_addr, vm_size_t size, unsigned int flags);
extern void ml_io_unmap(vm_offset_t addr, vm_size_t sz);
extern void redwood_tl(const char *format, ...) __printflike(1, 2);
extern uint64_t kvtophys(vm_offset_t va);
extern const uint8_t *redwood_image_file(const char *dir, const char *name, uint64_t *size, int *disk_out);
extern lck_mtx_t redwood_smmu_lock;

/* Shared SM8750 CAMCC/GCC/titan_top_gdsc/PLL0 power coordinator (hakios_dada_camera.c).
 * Strict lock order: spectra_lock / nx_live_lock -> hakios_camcc_lock (leaf lock). */
extern bool hakios_camcc_top_get(vm_offset_t *gcc_out, vm_offset_t *camcc_out);
extern void hakios_camcc_top_put(void);
extern bool hakios_camcc_spectra_get(vm_offset_t *gcc_out, vm_offset_t *camcc_out);
extern void hakios_camcc_spectra_put(void);
extern void hakios_camcc_quiesce_release_lockless(bool is_spectra);
extern void hakios_camcc_get_refcounts(uint32_t *top_refs_out, uint32_t *spectra_refs_out);
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
typedef uintptr_t vm_offset_t;
#ifndef PAGE_SIZE
#define PAGE_SIZE 16384u
#define PAGE_MASK (PAGE_SIZE - 1u)
#endif
#endif

#ifdef NX789J_SPECTRA_HOST_TEST
#define spectra_say(...) printf("spectra: " __VA_ARGS__)
#else
#define spectra_say(...) redwood_tl("spectra: " __VA_ARGS__)
#endif

/* Physical MMIO & reserved memory apertures (verified against nx789j-stock.dts & UEFI MemoryMap) */
#define SPECTRA_GCC_PHYS                0x00100000UL
#define SPECTRA_GCC_SIZE                0x000b0000UL
#define SPECTRA_CAMCC_PHYS              0x0ade0000UL
#define SPECTRA_CAMCC_SIZE              0x00020000UL
#define SPECTRA_CPAS_TOP_PHYS           0x0ac04000UL
#define SPECTRA_CPAS_TOP_SIZE           0x00001000UL
#define SPECTRA_ICP0_CSR_PHYS           0x0ac06000UL
#define SPECTRA_ICP0_WD0_PHYS           0x0ac09000UL
#define SPECTRA_ICP1_CSR_PHYS           0x0ac16000UL
#define SPECTRA_ICP1_WD0_PHYS           0x0ac19000UL
#define SPECTRA_ICP_REG_SIZE            0x00001000UL
#define SPECTRA_APPS_SMMU_PHYS          0x15000000UL
#define SPECTRA_APPS_SMMU_SIZE          0x00100000UL

/* Reserved no-map PIL carveouts inside UEFI PIL_Reserved [0x89e00000..0xa3500000) */
#define SPECTRA_ICP0_MEM_PHYS           0x9b300000ULL
#define SPECTRA_ICP1_MEM_PHYS           0x9bb00000ULL
#define SPECTRA_ICP_MEM_SIZE            0x00800000u     /* 8 MiB each */
#define SPECTRA_ICP0_PAS_ID             0x21u           /* 33: CAMERA_ICP.mbn */
#define SPECTRA_ICP1_PAS_ID             0x32u           /* 50: CAMERA_ICP_1.mbn */

/* Free <4 GiB lowdma staging offset (+3.0 MiB: clear of audio/ADSP/sensors/modem/Iris/Wi-Fi) */
#define SPECTRA_LOWDMA_STAGE_OFF        0x00300000ULL

/* GCC camera branches (shared with hakios_dada_camera.c) */
#define SPECTRA_GCC_CAM_AHB_CBCR        0x26004u
#define SPECTRA_GCC_QMIP_NRT_AHB_CBCR   0x26008u
#define SPECTRA_GCC_QMIP_RT_AHB_CBCR    0x2600cu
#define SPECTRA_GCC_QMIP_CMD_AHB_CBCR   0x26010u
#define SPECTRA_GCC_CAM_HF_AXI_CBCR     0x26014u
#define SPECTRA_GCC_CAM_SF_AXI_CBCR     0x26024u
#define SPECTRA_GCC_CAM_XO_CBCR         0x26034u

/* CAMCC (0x0ade0000) Taycan ELU PLL bases & register offsets (Linux camcc-sm8750.c) */
#define SPECTRA_CAMCC_PLL0_BASE         0x0000u         /* 1200 MHz Main / 600 Even / 400 Odd */
#define SPECTRA_CAMCC_PLL1_BASE         0x1000u         /* 665 MHz Main / 332.5 Even (IPE) */
#define SPECTRA_CAMCC_PLL2_BASE         0x2000u         /* 677.6 MHz Main / 338.8 Even (OFE) */
#define SPECTRA_TPLL_MODE               0x000u
#define SPECTRA_TPLL_OPMODE             0x004u
#define SPECTRA_TPLL_STATUS             0x00cu
#define SPECTRA_TPLL_L_VAL              0x010u
#define SPECTRA_TPLL_ALPHA_VAL          0x014u
#define SPECTRA_TPLL_USER_CTL           0x018u
#define SPECTRA_TPLL_USER_CTL_U         0x01cu
#define SPECTRA_TPLL_CONFIG_CTL         0x020u
#define SPECTRA_TPLL_CONFIG_CTL_U       0x024u
#define SPECTRA_TPLL_CONFIG_CTL_U1      0x028u
#define SPECTRA_TPLL_TEST_CTL           0x02cu
#define SPECTRA_TPLL_TEST_CTL_U         0x030u
#define SPECTRA_TPLL_OUTCTRL            (1u << 0)
#define SPECTRA_TPLL_RESET_N            (1u << 2)
#define SPECTRA_TPLL_LOCK_DET           (1u << 31)
#define SPECTRA_TPLL_OUT_MASK           0x07u           /* main + even + odd */

/* CAMCC GDSCs (POLL_CFG_GDSCR: GDSCR at off, CFG_GDSCR at off + 4, bit 16 = PWR_ON) */
#define SPECTRA_CAMCC_TITAN_TOP_GDSCR   0x1134cu
#define SPECTRA_CAMCC_OFE_GDSCR         0x100c8u
#define SPECTRA_CAMCC_IPE0_GDSCR        0x1017cu

/* CAMCC RCG2 CMD_RCGR offsets (CFG_RCGR at cmd + 4) */
#define SPECTRA_CAMCC_XO_RCGR           0x11364u        /* BI_TCXO_AO / 1 (0x000) */
#define SPECTRA_CAMCC_SLOW_AHB_RCGR     0x10100u        /* PLL0_EVEN(600) / 7.5 = 80 MHz (0x20e) */
#define SPECTRA_CAMCC_FAST_AHB_RCGR     0x100dcu        /* PLL0_EVEN(600) / 2   = 300 MHz (0x203) */
#define SPECTRA_CAMCC_CAMNOC_AXI_RCGR   0x112e8u        /* PLL0_EVEN(600) / 1.5 = 400 MHz (0x202) */
#define SPECTRA_CAMCC_ICP0_RCGR         0x11214u        /* PLL0_EVEN(600) / 2   = 300 MHz (0x203) */
#define SPECTRA_CAMCC_ICP1_RCGR         0x1123cu        /* PLL0_EVEN(600) / 2   = 300 MHz (0x203) */
#define SPECTRA_CAMCC_IPE_NPS_RCGR      0x10190u        /* PLL1_EVEN(332.5) / 1 = 332.5 MHz (0x401) */
#define SPECTRA_CAMCC_OFE_RCGR          0x1011cu        /* PLL2_EVEN(338.8) / 1 = 338.8 MHz (0x501) */

/* CAMCC CBCR branches */
#define SPECTRA_CBCR_CAM_TOP_AHB        0x113acu
#define SPECTRA_CBCR_CAM_TOP_FAST_AHB   0x1139cu
#define SPECTRA_CBCR_CORE_AHB           0x11360u
#define SPECTRA_CBCR_QDSS_DEBUG_XO      0x11348u
#define SPECTRA_CBCR_CAMNOC_DCD_XO      0x11320u
#define SPECTRA_CBCR_CAMNOC_XO          0x11324u
#define SPECTRA_CBCR_CAMNOC_RT_AXI      0x11300u
#define SPECTRA_CBCR_CAMNOC_NRT_AXI     0x11310u
#define SPECTRA_CBCR_ICP0_AHB           0x11264u
#define SPECTRA_CBCR_ICP0               0x1122cu
#define SPECTRA_CBCR_ICP1_AHB           0x11268u
#define SPECTRA_CBCR_ICP1               0x11254u
#define SPECTRA_CBCR_IPE_NPS_AHB        0x101d4u
#define SPECTRA_CBCR_IPE_NPS_FAST_AHB   0x101d8u
#define SPECTRA_CBCR_IPE_PPS_FAST_AHB   0x101dcu
#define SPECTRA_CBCR_IPE_NPS            0x101a8u
#define SPECTRA_CBCR_IPE_PPS            0x101bcu
#define SPECTRA_CBCR_CAMNOC_NRT_IPE     0x101b8u
#define SPECTRA_CBCR_OFE_AHB            0x10118u
#define SPECTRA_CBCR_OFE_MAIN_FAHB      0x100f4u
#define SPECTRA_CBCR_OFE_ANCHOR_FAHB    0x100f8u
#define SPECTRA_CBCR_OFE_HDR_FAHB       0x100fcu
#define SPECTRA_CBCR_OFE_MAIN           0x10134u
#define SPECTRA_CBCR_OFE_ANCHOR         0x10148u
#define SPECTRA_CBCR_OFE_HDR            0x1015cu
#define SPECTRA_CBCR_CAMNOC_NRT_OFE_M   0x10144u
#define SPECTRA_CBCR_CAMNOC_NRT_OFE_A   0x10158u
#define SPECTRA_CBCR_CAMNOC_NRT_OFE_H   0x1016cu

/* CPAS_TOP (0x0ac04000) IPE/OFE power-collapse control registers (ipe_dev.c / ofe_dev.c) */
#define SPECTRA_CPAS_IPE0_PWR_STATUS    0x03cu
#define SPECTRA_CPAS_IPE0_PWR_CTRL      0x040u
#define SPECTRA_CPAS_OFE_PWR_STATUS     0x0fcu
#define SPECTRA_CPAS_OFE_PWR_CTRL       0x100u

/* ICP_V2_1 CSR registers (0x0ac06000 / 0x0ac16000; cam_icp_v2_reg.h & cam_icp_v2_dev.c) */
#define SPECTRA_ICP_GP_BASE             0x020u
#define SPECTRA_ICP_GP_REG(n)           (SPECTRA_ICP_GP_BASE + ((n) << 2))
#define SPECTRA_HFI_REG_FW_VERSION      SPECTRA_ICP_GP_REG(1)
#define SPECTRA_HFI_REG_HOST_INIT_REQ   SPECTRA_ICP_GP_REG(2)
#define SPECTRA_HFI_REG_ICP_INIT_RESP   SPECTRA_ICP_GP_REG(3)
#define SPECTRA_HFI_REG_SHARED_PTR      SPECTRA_ICP_GP_REG(4)
#define SPECTRA_HFI_REG_SHARED_SIZE     SPECTRA_ICP_GP_REG(5)
#define SPECTRA_HFI_REG_QTBL_PTR        SPECTRA_ICP_GP_REG(6)
#define SPECTRA_HFI_REG_SEC_HEAP_PTR    SPECTRA_ICP_GP_REG(7)
#define SPECTRA_HFI_REG_SEC_HEAP_SIZE   SPECTRA_ICP_GP_REG(8)
#define SPECTRA_HFI_REG_SFR_PTR         SPECTRA_ICP_GP_REG(10)
#define SPECTRA_HFI_REG_QDSS_IOVA       SPECTRA_ICP_GP_REG(11)
#define SPECTRA_HFI_REG_QDSS_SIZE       SPECTRA_ICP_GP_REG(12)
#define SPECTRA_HFI_REG_IO_IOVA         SPECTRA_ICP_GP_REG(13)
#define SPECTRA_HFI_REG_IO_SIZE         SPECTRA_ICP_GP_REG(14)
#define SPECTRA_HFI_REG_IO2_IOVA        SPECTRA_ICP_GP_REG(15)
#define SPECTRA_HFI_REG_IO2_SIZE        SPECTRA_ICP_GP_REG(16)
#define SPECTRA_HFI_REG_FWUNCACHED_IOVA SPECTRA_ICP_GP_REG(17)
#define SPECTRA_HFI_REG_FWUNCACHED_SIZE SPECTRA_ICP_GP_REG(18)
#define SPECTRA_HFI_REG_DEVICE_IOVA     SPECTRA_ICP_GP_REG(19)
#define SPECTRA_HFI_REG_DEVICE_SIZE     SPECTRA_ICP_GP_REG(20)

#define SPECTRA_ICP_OB_IRQ_MASK         0x200u
#define SPECTRA_ICP_OB_IRQ_CLEAR        0x204u
#define SPECTRA_ICP_OB_IRQ_SET          0x208u
#define SPECTRA_ICP_OB_IRQ_STATUS       0x20cu
#define SPECTRA_ICP_OB_IRQ_CMD          0x210u
#define SPECTRA_ICP_HOST2ICPINT         0x300u
#define SPECTRA_ICP_PFAULT_INFO         0x400u
#define SPECTRA_ICP_IRQ_ICP2HOST        (1u << 2)
#define SPECTRA_ICP_IRQ_WDT_BITE_WS0    (1u << 4)
#define SPECTRA_ICP_IRQ_CLEAR_CMD       (1u << 1)

/* Apps SMMU v500 offsets & msm_cam_smmu_icp SIDs (nx789j-stock.dts) */
#define SPECTRA_SMMU_NUM_SMRS           3u
#define SPECTRA_SID_0_ID                0x1820u
#define SPECTRA_SID_0_MASK              0x0000u
#define SPECTRA_SID_1_ID                0x1800u
#define SPECTRA_SID_1_MASK              0x00c0u
#define SPECTRA_SID_2_ID                0x1980u
#define SPECTRA_SID_2_MASK              0x0000u

#define SPECTRA_SMMU_IDR0               0x0020u
#define SPECTRA_SMMU_IDR1               0x0024u
#define SPECTRA_SMMU_SMR(n)             (0x0800u + 4u * (n))
#define SPECTRA_SMMU_S2CR(n)            (0x0c00u + 4u * (n))
#define SPECTRA_SMMU_GR1_CBAR(n)        (0x0000u + 4u * (n))
#define SPECTRA_SMMU_GR1_CBA2R(n)       (0x0800u + 4u * (n))
#define SPECTRA_CB_SCTLR                0x0000u
#define SPECTRA_CB_TCR2                 0x0010u
#define SPECTRA_CB_TTBR0                0x0020u
#define SPECTRA_CB_TTBR1                0x0028u
#define SPECTRA_CB_TCR                  0x0030u
#define SPECTRA_CB_MAIR0                0x0038u
#define SPECTRA_CB_MAIR1                0x003cu
#define SPECTRA_CB_FSR                  0x0058u
#define SPECTRA_CB_FAR_LO               0x0060u
#define SPECTRA_CB_FAR_HI               0x0064u
#define SPECTRA_CB_TLBIASID             0x0610u
#define SPECTRA_CB_TLBSYNC              0x07f0u
#define SPECTRA_CB_TLBSTATUS            0x07f4u

/* Exact DTS IOVA layout for msm_cam_smmu_icp */
#define SPECTRA_IOVA_QDSS               0x80000000u
#define SPECTRA_PHYS_QDSS               0x37790000ULL
#define SPECTRA_SIZE_QDSS               0x00100000u     /* 1 MiB (only map first 64K? DTS says 1 MiB) */
#define SPECTRA_IOVA_DEVICE             0x80100000u
#define SPECTRA_SIZE_DEVICE             0x00300000u
#define SPECTRA_IOVA_SYNX_HWMUTEX       0x80100000u
#define SPECTRA_PHYS_SYNX_HWMUTEX       0x01f4a000ULL
#define SPECTRA_IOVA_IPC_HWMUTEX        0x80101000u
#define SPECTRA_PHYS_IPC_HWMUTEX        0x01f4b000ULL
#define SPECTRA_IOVA_GLOBAL_CNTR        0x80102000u
#define SPECTRA_PHYS_GLOBAL_CNTR        0x0c220000ULL
#define SPECTRA_IOVA_LLCC_REG           0x80103000u
#define SPECTRA_PHYS_LLCC_REG           0x26c00000ULL
#define SPECTRA_SIZE_LLCC_REG           0x00200000u

#define SPECTRA_PHYS_GLOBAL_SYNC        0x82600000ULL
#define SPECTRA_SIZE_GLOBAL_SYNC        0x00100000u

/* Per-core HFI uncached + shared windows */
#define SPECTRA_ICP0_IOVA_GSYNC         0x80400000u
#define SPECTRA_ICP0_IOVA_FWUNCACHED    0x80500000u     /* after subtracting global_sync per cam_icp_hw_mgr.c */
#define SPECTRA_ICP0_SIZE_FWUNCACHED    0x00400000u
#define SPECTRA_ICP0_IOVA_SHARED        0x80e00000u
#define SPECTRA_ICP0_SIZE_SHARED        0x27200000u     /* [0x80e00000 .. 0xa8000000) = 626 MiB */

#define SPECTRA_ICP1_IOVA_GSYNC         0x80900000u
#define SPECTRA_ICP1_IOVA_FWUNCACHED    0x80a00000u
#define SPECTRA_ICP1_SIZE_FWUNCACHED    0x00400000u
#define SPECTRA_ICP1_IOVA_SHARED        0xa8000000u
#define SPECTRA_ICP1_SIZE_SHARED        0x20000000u     /* [0xa8000000 .. 0xc8000000) = 512 MiB */

#define SPECTRA_IOVA_IO_BASE            0xc8000000u
#define SPECTRA_IOVA_IO_SIZE            0x38000000u     /* 896 MiB below 4 GiB */

/* Sub-layout inside each core's 2 MiB icp_hfi uncached allocation (total 0x170000 = 1.44 MiB) */
#define SPECTRA_HFI_OFF_SEC_HEAP        0x000000u
#define SPECTRA_HFI_LEN_SEC_HEAP        0x110000u       /* 1 MiB + 64 KiB guard */
#define SPECTRA_HFI_OFF_QTBL            0x110000u
#define SPECTRA_HFI_LEN_QTBL            0x010000u
#define SPECTRA_HFI_OFF_CMD_Q           0x120000u
#define SPECTRA_HFI_LEN_CMD_Q           0x010000u       /* queue uses 8192 bytes */
#define SPECTRA_HFI_OFF_MSG_Q           0x130000u
#define SPECTRA_HFI_LEN_MSG_Q           0x010000u       /* queue uses 8192 bytes */
#define SPECTRA_HFI_OFF_DBG_Q           0x140000u
#define SPECTRA_HFI_LEN_DBG_Q           0x020000u       /* queue uses 102400 bytes */
#define SPECTRA_HFI_OFF_SFR             0x160000u
#define SPECTRA_HFI_LEN_SFR             0x010000u       /* 4096 bytes */
#define SPECTRA_HFI_TOTAL_BYTES         0x170000u

#define SPECTRA_CMD_Q_BYTES             8192u
#define SPECTRA_MSG_Q_BYTES             8192u
#define SPECTRA_DBG_Q_BYTES             102400u
#define SPECTRA_SFR_BYTES               4096u
#define SPECTRA_Q_CMD                   0u
#define SPECTRA_Q_MSG                   1u
#define SPECTRA_Q_DBG                   2u
#define SPECTRA_MAX_HFI_QUEUES          4u
#define SPECTRA_ACTIVE_HFI_QUEUES       3u
#define SPECTRA_MAX_MSG_WORDS           128u

/* HFI domain & command/message opcodes (hfi_sys_defs.h & hfi_session_defs.h) */
#define SPECTRA_HFI_DOM_ICP             (0u << 24)
#define SPECTRA_HFI_DOM_IPE_BPS         (1u << 24)
#define SPECTRA_HFI_DOM_OFE             (4u << 24)
#define SPECTRA_HFI_CMD_OFF             0x10000u
#define SPECTRA_HFI_MSG_OFF             0x20000u

#define SPECTRA_HFI_CMD_SYS_INIT        (SPECTRA_HFI_DOM_ICP + SPECTRA_HFI_CMD_OFF + 0x1u)
#define SPECTRA_HFI_CMD_SYS_PC_PREP     (SPECTRA_HFI_DOM_ICP + SPECTRA_HFI_CMD_OFF + 0x2u)
#define SPECTRA_HFI_CMD_SYS_SET_PROP    (SPECTRA_HFI_DOM_ICP + SPECTRA_HFI_CMD_OFF + 0x3u)
#define SPECTRA_HFI_CMD_SYS_PING        (SPECTRA_HFI_DOM_ICP + SPECTRA_HFI_CMD_OFF + 0x5u)
#define SPECTRA_HFI_CMD_SYS_RESET       (SPECTRA_HFI_DOM_ICP + SPECTRA_HFI_CMD_OFF + 0x6u)

#define SPECTRA_HFI_CMD_IPE_CREATE      (SPECTRA_HFI_DOM_IPE_BPS + SPECTRA_HFI_CMD_OFF + 0x8u)
#define SPECTRA_HFI_CMD_IPE_DIRECT      (SPECTRA_HFI_DOM_IPE_BPS + SPECTRA_HFI_CMD_OFF + 0xau)
#define SPECTRA_HFI_CMD_IPE_INDIRECT    (SPECTRA_HFI_DOM_IPE_BPS + SPECTRA_HFI_CMD_OFF + 0xeu)

#define SPECTRA_HFI_CMD_OFE_CREATE      (SPECTRA_HFI_DOM_OFE + SPECTRA_HFI_CMD_OFF + 0x8u)
#define SPECTRA_HFI_CMD_OFE_DIRECT      (SPECTRA_HFI_DOM_OFE + SPECTRA_HFI_CMD_OFF + 0xau)
#define SPECTRA_HFI_CMD_OFE_INDIRECT    (SPECTRA_HFI_DOM_OFE + SPECTRA_HFI_CMD_OFF + 0xeu)

#define SPECTRA_HFI_MSG_SYS_INIT_DONE   (SPECTRA_HFI_DOM_ICP + SPECTRA_HFI_MSG_OFF + 0x1u)
#define SPECTRA_HFI_MSG_SYS_PC_PREP_DN  (SPECTRA_HFI_DOM_ICP + SPECTRA_HFI_MSG_OFF + 0x2u)
#define SPECTRA_HFI_MSG_SYS_DEBUG       (SPECTRA_HFI_DOM_ICP + SPECTRA_HFI_MSG_OFF + 0x3u)
#define SPECTRA_HFI_MSG_SYS_IDLE        (SPECTRA_HFI_DOM_ICP + SPECTRA_HFI_MSG_OFF + 0x4u)
#define SPECTRA_HFI_MSG_SYS_PING_ACK    (SPECTRA_HFI_DOM_ICP + SPECTRA_HFI_MSG_OFF + 0x6u)
#define SPECTRA_HFI_MSG_SYS_RESET_ACK   (SPECTRA_HFI_DOM_ICP + SPECTRA_HFI_MSG_OFF + 0x7u)
#define SPECTRA_HFI_MSG_EVENT_NOTIFY    (SPECTRA_HFI_DOM_ICP + SPECTRA_HFI_MSG_OFF + 0x8u)

#define SPECTRA_HFI_MSG_IPE_CREATE_ACK  (SPECTRA_HFI_DOM_IPE_BPS + SPECTRA_HFI_MSG_OFF + 0x8u)
#define SPECTRA_HFI_MSG_IPE_DIRECT_ACK  (SPECTRA_HFI_DOM_IPE_BPS + SPECTRA_HFI_MSG_OFF + 0xau)
#define SPECTRA_HFI_MSG_IPE_INDIR_ACK   (SPECTRA_HFI_DOM_IPE_BPS + SPECTRA_HFI_MSG_OFF + 0xeu)

#define SPECTRA_HFI_MSG_OFE_CREATE_ACK  (SPECTRA_HFI_DOM_OFE + SPECTRA_HFI_MSG_OFF + 0x8u)
#define SPECTRA_HFI_MSG_OFE_DIRECT_ACK  (SPECTRA_HFI_DOM_OFE + SPECTRA_HFI_MSG_OFF + 0xau)
#define SPECTRA_HFI_MSG_OFE_INDIR_ACK   (SPECTRA_HFI_DOM_OFE + SPECTRA_HFI_MSG_OFF + 0xeu)

#define SPECTRA_HFI_OP_IPE_CONFIG_IO    0x5u
#define SPECTRA_HFI_OP_IPE_FRAME_PROC   0x6u
#define SPECTRA_HFI_OP_IPE_ABORT        0x7u
#define SPECTRA_HFI_OP_IPE_DESTROY      0x8u
#define SPECTRA_HFI_OP_IPE_MEM_MAP      0xeu
#define SPECTRA_HFI_OP_IPE_MEM_UNMAP    0xfu
#define SPECTRA_HFI_OP_OFE_CONFIG_IO    0x1u
#define SPECTRA_HFI_OP_OFE_FRAME_PROC   0x2u
#define SPECTRA_HFI_OP_OFE_ABORT        0x3u
#define SPECTRA_HFI_OP_OFE_DESTROY      0x4u

#define SPECTRA_HFI_PROP_DEBUG_CFG      0x1u
#define SPECTRA_HFI_PROP_SYS_SUPPORTED  0x4u
#define SPECTRA_HFI_PROP_UBWC_CFG_EX    0x9u
#define SPECTRA_HFI_PROP_MEM_REGIONS    0xeu

#define SPECTRA_MEM_REG_IPCLITE_SHMEM   0u
#define SPECTRA_MEM_REG_SYNX_HWMUTEX    1u
#define SPECTRA_MEM_REG_IPC_HWMUTEX     2u
#define SPECTRA_MEM_REG_GLOBAL_CNTR     3u
#define SPECTRA_MEM_REG_LLCC_REGISTER   4u
#define SPECTRA_MEM_TYPE_UNCACHED       1u
#define SPECTRA_MEM_TYPE_DEVICE         2u

/* Stock NX789J UBWC fetch/write values from nx789j-stock.dts */
#define SPECTRA_UBWC_FETCH_CFG          0x3f083u
#define SPECTRA_UBWC_WRITE_CFG          0x1620fu

/* HFI queue table structures (exact 64-byte cache-line separated layout matching hfi_reg.h) */
struct spectra_hfi_qtbl_hdr {
	uint32_t qtbl_version;
	uint32_t qtbl_size;
	uint32_t qtbl_qhdr0_offset;
	uint32_t qtbl_qhdr_size;
	uint32_t qtbl_num_q;
	uint32_t qtbl_num_active_q;
} __attribute__((packed));

struct spectra_hfi_q_hdr {
	uint32_t dummy0[15];
	uint32_t qhdr_status;
	uint32_t dummy1[15];
	uint32_t qhdr_start_addr;
	uint32_t dummy2[15];
	uint32_t qhdr_type;
	uint32_t dummy3[15];
	uint32_t qhdr_q_size;
	uint32_t dummy4[15];
	uint32_t qhdr_pkt_size;
	uint32_t dummy5[15];
	uint32_t qhdr_pkt_drop_cnt;
	uint32_t dummy6[15];
	uint32_t qhdr_rx_wm;
	uint32_t dummy7[15];
	uint32_t qhdr_tx_wm;
	uint32_t dummy8[15];
	uint32_t qhdr_rx_req;
	uint32_t dummy9[15];
	uint32_t qhdr_tx_req;
	uint32_t dummy10[15];
	uint32_t qhdr_rx_irq_status;
	uint32_t dummy11[15];
	uint32_t qhdr_tx_irq_status;
	uint32_t dummy12[15];
	uint32_t qhdr_read_idx;
	uint32_t dummy13[15];
	uint32_t qhdr_write_idx;
	uint32_t dummy14[15];
};

struct spectra_hfi_qtbl {
	struct spectra_hfi_qtbl_hdr q_tbl_hdr;
	struct spectra_hfi_q_hdr    q_hdr[SPECTRA_MAX_HFI_QUEUES];
};

struct spectra_sfr_buf {
	uint32_t size;
	char     msg[SPECTRA_SFR_BYTES];
};

/* Packed HFI command & message structs */
struct spectra_hfi_cmd_sys_init {
	uint32_t size;
	uint32_t pkt_type;
} __attribute__((packed));

struct spectra_hfi_cmd_ping {
	uint32_t size;
	uint32_t pkt_type;
	uint64_t user_data;
} __attribute__((packed));

struct spectra_hfi_cmd_create_handle {
	uint32_t size;
	uint32_t pkt_type;
	uint32_t handle_type;
	uint64_t user_data1;
	uint64_t user_data2;
} __attribute__((packed));

struct spectra_hfi_cmd_destroy_direct {
	uint32_t size;
	uint32_t pkt_type;
	uint32_t opcode;
	uint64_t user_data1;
	uint64_t user_data2;
	uint32_t num_fw_handles;
	uint32_t fw_handle;
	uint64_t destroy_user_data;
} __attribute__((packed));

struct spectra_hfi_cmd_mem_map {
	uint32_t size;
	uint32_t pkt_type;
	uint32_t opcode;
	uint64_t user_data1;
	uint64_t user_data2;
	uint32_t num_fw_handles;
	uint32_t fw_handle;
	uint64_t map_user_data;
	uint32_t num_regions;
	uint32_t region_iova;
	uint32_t region_size;
} __attribute__((packed));

struct spectra_hfi_cmd_indirect {
	uint32_t size;
	uint32_t pkt_type;
	uint32_t opcode;
	uint64_t user_data1;
	uint64_t user_data2;
	uint32_t num_fw_handles;
	uint32_t fw_handle;
	uint32_t indirect_iova;
} __attribute__((packed));

struct spectra_hfi_mem_region_entry {
	uint32_t region_id;
	uint32_t region_type;
	uint64_t start_addr;
	uint32_t size;
} __attribute__((packed));

struct spectra_hfi_msg_init_done {
	uint32_t size;
	uint32_t pkt_type;
	uint32_t err_type;
	uint32_t num_prop;
	uint32_t prop_data[1];
} __attribute__((packed));

struct spectra_hfi_msg_ping_ack {
	uint32_t size;
	uint32_t pkt_type;
	uint64_t user_data;
} __attribute__((packed));

struct spectra_hfi_msg_create_ack {
	uint32_t size;
	uint32_t pkt_type;
	uint32_t err_type;
	uint32_t fw_handle;
	uint64_t user_data1;
	uint64_t user_data2;
} __attribute__((packed));

struct spectra_hfi_msg_async_ack {
	uint32_t size;
	uint32_t pkt_type;
	uint32_t opcode;
	uint64_t user_data1;
	uint64_t user_data2;
	uint32_t err_type;
	uint32_t msg_data[1];
} __attribute__((packed));

struct spectra_hfi_msg_debug {
	uint32_t size;
	uint32_t pkt_type;
	uint32_t msg_type;
	uint32_t msg_size;
	uint32_t timestamp_hi;
	uint32_t timestamp_lo;
	char     msg_data[1];
} __attribute__((packed));

/* MBN parser output */
#define SPECTRA_MBN_META_MAX            0x4000u
#define SPECTRA_MBN_MAX_SEGS            32u

struct spectra_mbn_seg {
	uint32_t file_off;
	uint32_t file_sz;
	uint64_t paddr;
	uint32_t mem_sz;
};

struct spectra_mbn_image {
	uint32_t header_size;
	uint32_t hash_off;
	uint32_t hash_size;
	uint64_t min_paddr;
	uint32_t total_mem_size;
	uint32_t seg_count;
	struct spectra_mbn_seg segs[SPECTRA_MBN_MAX_SEGS];
};

/* SMMU & DMA tracking (sized for multi-frame MFNR: 9+ contexts, ~100 buffers, ~335 MiB) */
#define SPECTRA_MAX_PT_TABLES           640u
#define SPECTRA_MAX_HANDLES             16u
#define SPECTRA_MAX_USER_BUFS           128u
#define SPECTRA_USER_BUF_MAX_SIZE       (48u * 1024u * 1024u)
#define SPECTRA_USER_BUF_TOTAL_LIMIT    (512u * 1024u * 1024u)
#define SPECTRA_IOVA_ALIGN              0x10000u        /* 64 KiB (256B-aligned for >> 8) */

/* Allocatable IOVA windows per region */
#define SPECTRA_REGION0_BASE            SPECTRA_ICP0_IOVA_SHARED
#define SPECTRA_REGION0_SIZE            SPECTRA_ICP0_SIZE_SHARED
#define SPECTRA_REGION1_BASE            SPECTRA_ICP1_IOVA_SHARED
#define SPECTRA_REGION1_SIZE            SPECTRA_ICP1_SIZE_SHARED
#define SPECTRA_REGION2_BASE            SPECTRA_IOVA_IO_BASE
#define SPECTRA_REGION2_SIZE            0x37000000u     /* [0xc8000000 .. 0xff000000) = 880 MiB */

struct spectra_pt_entry {
	uint32_t level;
	uint32_t key;
	vm_offset_t kva;
	uint64_t pa;
};

struct spectra_dma_buf {
	vm_offset_t kva;
	uint32_t    iova;
	uint32_t    size;
};

struct spectra_user_buf {
	bool        active;
	int         owner_pid;
	uint32_t    region;
	uint32_t    flags;
	uint32_t    iova;
	uint32_t    size;               /* page-aligned allocated size */
	uint32_t    iova_span;          /* 64 KiB-aligned IOVA span */
	vm_offset_t kva;
};

struct spectra_handle_slot {
	bool     active;
	int      owner_pid;
	uint32_t core_id;
	uint32_t handle_type;
	uint32_t fw_handle;
};

struct spectra_icp_core {
	uint32_t core_id;
	const char *name;
	const char *fw_filename;
	uint32_t pas_id;
	uint64_t carveout_phys;
	uint32_t csr_phys;
	uint32_t wd0_phys;
	uint32_t iova_gsync;
	uint32_t iova_fwuncached;
	uint32_t size_fwuncached;
	uint32_t iova_shared;
	uint32_t size_shared;

	const uint8_t *fw_data;
	uint32_t fw_size;
	bool     fw_present;
	bool     fw_owned;

	vm_offset_t csr_va;
	vm_offset_t wd0_va;
	struct spectra_dma_buf hfi_mem;

	bool     pas_booted;
	bool     hfi_ready;
	uint32_t fw_version;
	uint32_t api_version;
	uint32_t dev_version;
	uint32_t num_icp_hw;
	uint32_t dbg_msgs;
	uint32_t ping_ok;
	char     fw_banner[96];
};

struct spectra_controller {
	bool        rpmh_voted;
	bool        clocks_on;
	bool        camcc_top_held;
	bool        core_clocks_on[SPECTRA_CORE_COUNT];
	bool        pll0_started;
	bool        pll1_started;
	bool        pll2_started;
	bool        titan_gdsc_started;
	bool        ipe_gdsc_on;
	bool        ofe_gdsc_on;
	bool        smmu_ready;
	bool        smmu_owned;
	uint32_t    smmu_page;
	uint32_t    smmu_pages;
	uint32_t    smmu_cb;
	uint32_t    smmu_smr[SPECTRA_SMMU_NUM_SMRS];
	uint32_t    smmu_last_fsr;
	uint32_t    table_count;
	struct spectra_pt_entry tables[SPECTRA_MAX_PT_TABLES];

	vm_offset_t gcc;
	vm_offset_t camcc;
	vm_offset_t cpas_top;
	vm_offset_t smmu;

	struct spectra_icp_core cores[SPECTRA_CORE_COUNT];
	struct spectra_handle_slot handles[SPECTRA_MAX_HANDLES];
	struct spectra_user_buf user_bufs[SPECTRA_MAX_USER_BUFS];
	uint32_t    user_buf_bytes;
	uint32_t    frames_ok[SPECTRA_CORE_COUNT];
	int32_t     last_error;
};

extern struct spectra_controller g_spectra;

/* Host-testable pure functions in nx789j_spectra_hw.c */
bool spectra_mbn_parse(const uint8_t *data, size_t size, struct spectra_mbn_image *img);
void spectra_mbn_load_buffer(uint8_t *dst_carveout, size_t carveout_sz,
    const uint8_t *fw_data, const struct spectra_mbn_image *img);
void spectra_hfi_qtbl_setup(uint8_t *hfi_base_va, uint32_t hfi_base_iova);
int  spectra_hfi_ring_write(struct spectra_hfi_qtbl *qtbl, uint32_t *cmd_q,
    const void *pkt, uint32_t pkt_bytes);
int  spectra_hfi_ring_read(struct spectra_hfi_qtbl *qtbl, uint32_t q_id,
    const uint32_t *ring_q, uint32_t *out_words, uint32_t max_words, uint32_t *words_read);
bool spectra_iova_region_bounds(uint32_t region, uint32_t *base_out, uint32_t *size_out);
bool spectra_iova_alloc_from_slots(const struct spectra_user_buf *bufs, uint32_t count,
    uint32_t region, uint32_t span, uint32_t *iova_out);
void spectra_hfi_build_mem_map(struct spectra_hfi_cmd_mem_map *cmd, bool is_map,
    uint32_t fw_handle, uint32_t iova, uint32_t size, uint64_t user_data1);
bool spectra_hfi_build_indirect(struct spectra_hfi_cmd_indirect *cmd, uint32_t core_id,
    uint32_t opcode, uint32_t fw_handle, uint32_t indirect_iova,
    uint64_t user_data1, uint64_t user_data2);

/* Hardware control entry points */
void spectra_hw_init_static(void);
bool spectra_hw_probe_firmware(uint32_t core_id);
int  spectra_hw_boot_core(uint32_t core_id);
int  spectra_hw_ping_core(uint32_t core_id, uint64_t cookie, uint64_t *echo_out, uint32_t *rtt_us_out);
int  spectra_hw_create_handle(uint32_t core_id, uint32_t handle_type, uint32_t *fw_handle_out, uint32_t *err_type_out);
int  spectra_hw_destroy_handle(uint32_t core_id, uint32_t handle_type, uint32_t fw_handle, uint32_t *err_type_out);
int  spectra_hw_shutdown_core(uint32_t core_id);
int  spectra_hw_alloc_user_buf(struct spectra_user_buf *slot, uint32_t region,
    uint32_t size, uint32_t flags);
void spectra_hw_free_user_buf(struct spectra_user_buf *slot);
int  spectra_hw_buf_write(const struct spectra_user_buf *slot, uint32_t offset,
    uint32_t length, uint64_t user_ptr);
int  spectra_hw_buf_read(const struct spectra_user_buf *slot, uint32_t offset,
    uint32_t length, uint64_t user_ptr);
int  spectra_hw_config_io(uint32_t core_id, uint32_t fw_handle, uint32_t config_iova,
    uint32_t config_size, uint32_t flags, uint32_t timeout_ms,
    uint32_t *err_type_out, uint32_t *scratch_out, uint32_t *rtt_us_out, uint32_t *fsr_out);
int  spectra_hw_frame_process(uint32_t core_id, uint32_t fw_handle, uint32_t indirect_iova,
    uint64_t request_id, uint32_t timeout_ms,
    uint32_t *err_type_out, uint32_t *rtt_us_out, uint32_t *fsr_out, uint32_t *pfault_out);
uint32_t spectra_hw_read_smmu_fsr(void);

#endif /* _BSD_DEV_NX789J_SPECTRA_PRIVATE_H_ */
