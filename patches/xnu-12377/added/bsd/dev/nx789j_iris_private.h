/*
 * Internal definitions for SM8750 Iris VPU v3.5 on NX789J:
 *   venus@0xaa00000, videocc@0xaaf0000, apps-smmu@0x15000000 (SID 0x1940/0x1947),
 *   PAS 9 video_region@0x9c300000 (8 MiB), HFI Gen2 bidirectional (encode + decode).
 */
#ifndef _BSD_DEV_NX789J_IRIS_PRIVATE_H_
#define _BSD_DEV_NX789J_IRIS_PRIVATE_H_

#include <sys/nx789j_iris.h>

#ifndef NX789J_IRIS_HOST_TEST
#include <kern/clock.h>
#include <kern/kalloc.h>
#include <kern/locks.h>
#include <kern/sched_prim.h>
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
#endif /* !NX789J_IRIS_HOST_TEST */

#ifdef NX789J_IRIS_HOST_TEST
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
#define iris_say(...) printf("iris: " __VA_ARGS__)
#else
#define iris_say(...) redwood_tl("iris: " __VA_ARGS__)
#endif

/* Hardware physical apertures on SM8750 (verified against nx789j-stock.dts) */
#define IRIS_GCC_PHYS                   0x00100000UL
#define IRIS_GCC_SIZE                   0x000b0000UL
#define IRIS_VIDCC_PHYS                 0x0aaf0000UL
#define IRIS_VIDCC_SIZE                 0x00010000UL
#define IRIS_MMIO_PHYS                  0x0aa00000UL
#define IRIS_MMIO_SIZE                  0x000f0000UL
#define IRIS_APPS_SMMU_PHYS             0x15000000UL
#define IRIS_APPS_SMMU_SIZE             0x00100000UL
#define IRIS_VIDEO_MEM_PHYS             0x9c300000ULL
#define IRIS_VIDEO_MEM_SIZE             0x00800000u
#define IRIS_PAS_ID                     9u

/* Free <4 GiB lowdma staging offset (+2.5 MiB: clear of audio/ADSP/sensors/modem/Wi-Fi) */
#define IRIS_LOWDMA_STAGE_OFF           0x00280000ULL

/* GCC video branches */
#define GCC_VIDEO_AHB_CBCR              0x32004u
#define GCC_VIDEO_AXI0_CBCR             0x32018u
#define GCC_VIDEO_AXI1_CBCR             0x32028u
#define GCC_VIDEO_XO_CBCR               0x32038u

/* VIDEO_CC (0x0aaf0000, Lucid Ole PLL0 + MVS0C/MVS0 GDSCs & clocks) */
#define VIDCC_PLL0_MODE                 0x0000u
#define VIDCC_PLL0_OPMODE               0x0004u
#define VIDCC_PLL0_L_VAL                0x0010u
#define VIDCC_PLL0_ALPHA_VAL            0x0014u
#define VIDCC_PLL0_USER_CTL             0x0018u
#define VIDCC_PLL0_USER_CTL_U           0x001cu
#define VIDCC_PLL0_CONFIG_CTL           0x0020u
#define VIDCC_PLL0_CONFIG_CTL_U         0x0024u
#define VIDCC_PLL0_CONFIG_CTL_U1        0x0028u
#define VIDCC_PLL0_TEST_CTL             0x002cu
#define VIDCC_PLL0_TEST_CTL_U           0x0030u
#define VIDCC_MVS0_CMD_RCGR             0x8000u
#define VIDCC_MVS0_CFG_RCGR             0x8004u
#define VIDCC_AHB_CMD_RCGR              0x8018u
#define VIDCC_AHB_CFG_RCGR              0x801cu
#define VIDCC_MVS0C_GDSCR               0x8034u
#define VIDCC_MVS0C_CFG_GDSCR           0x8040u
#define VIDCC_MVS0C_CBCR                0x804cu
#define VIDCC_MVS0C_FREERUN_CBCR        0x805cu
#define VIDCC_MVS0C_DIV2_CDIVR          0x8060u
#define VIDCC_MVS0_GDSCR                0x8068u
#define VIDCC_MVS0_CFG_GDSCR            0x8074u
#define VIDCC_MVS0_CBCR                 0x807cu
#define VIDCC_MVS0_FREERUN_EN           0x808cu
#define VIDCC_MVS0_FREERUN_CBCR         0x8090u
#define VIDCC_MVS0_DIV_CDIVR            0x809cu
#define VIDCC_AHB_CBCR                  0x80a4u
#define VIDCC_XO_CMD_RCGR               0x80bcu
#define VIDCC_XO_CFG_RCGR               0x80c0u
#define VIDCC_XO_CBCR                   0x80d4u
#define VIDCC_MVS0_SHIFT_CBCR           0x80d8u
#define VIDCC_MVS0C_SHIFT_CBCR          0x80dcu
#define VIDCC_SLEEP_CMD_RCGR            0x80e0u
#define VIDCC_SLEEP_CFG_RCGR            0x80e4u
#define VIDCC_SLEEP_CBCR                0x80f8u
#define VIDCC_MISC_AO_EN                0x9f24u

/* VPU35 MMIO offsets (0x0aa00000) */
#define VPU_WRAPPER_INTR_CLEAR          0xa001cu
#define VPU_CPU_CS_VCICMDARG0           0xa0024u
#define VPU_CPU_CS_VCICMDARG1           0xa0028u
#define VPU_CPU_CS_SCIACMD              0xa0048u
#define VPU_CPU_CS_SCIACMDARG0          0xa004cu
#define VPU_CPU_CS_SCIACMDARG1          0xa0050u
#define VPU_CPU_CS_SCIACMDARG2          0xa0054u
#define VPU_CPU_CS_SFR_ADDR             0xa005cu
#define VPU_CPU_CS_UC_REGION_ADDR       0xa0064u
#define VPU_CPU_CS_UC_REGION_SIZE       0xa0068u
#define VPU_CPU_CS_H2XSOFTINTEN         0xa0148u
#define VPU_HOST2XTENSA_INTR            0xa0150u
#define VPU_CPU_CS_X2RPMH               0xa0168u
#define VPU_WRAPPER_INTR_STATUS         0xb000cu
#define VPU_WRAPPER_INTR_MASK           0xb0010u
#define VPU_WRAPPER_CPU_STATUS          0xb0078u
#define VPU_WRAPPER_TZ_CPU_STATUS       0xb0088u

/* VPU35 power-off registers */
#define IRIS35_IDLE_PIPE                0x00070u
#define IRIS35_PIPE_DMA_IDLE            (1u << 22)
#define IRIS35_AHB_BRIDGE_RESET         0xa0160u
#define IRIS35_DEBUG_BRIDGE_REQ         0xb0054u
#define IRIS35_DEBUG_BRIDGE_STATUS      0xb0058u
#define IRIS35_CPU_NOC_REQ              0xb005cu
#define IRIS35_CPU_NOC_STATUS           0xb0060u
#define IRIS35_CORE_POWER_STATUS        0xb0080u
#define IRIS35_CORE_CLOCK_CONFIG        0xb0088u
#define IRIS35_MNOC_REQ                 0xe0000u
#define IRIS35_MNOC_STATUS              0xe0004u
#define IRIS35_CTL_NOC_REQ              0xe002cu
#define IRIS35_CTL_NOC_STATUS           0xe0030u

/* apps-smmu@15000000 registers & Stage-1 PTEs */
#define IRIS_SID_NON_PIXEL              0x1940u
#define IRIS_SID_PIXEL                  0x1947u
#define IRIS_SMMU_IDR0                  0x0020u
#define IRIS_SMMU_IDR1                  0x0024u
#define IRIS_SMMU_SMR(n)                (0x0800u + 4u * (n))
#define IRIS_SMMU_S2CR(n)               (0x0c00u + 4u * (n))
#define IRIS_SMMU_GR1_CBAR(n)           (0x0000u + 4u * (n))
#define IRIS_SMMU_GR1_CBA2R(n)          (0x0800u + 4u * (n))
#define IRIS_CB_SCTLR                   0x0000u
#define IRIS_CB_TCR2                    0x0010u
#define IRIS_CB_TTBR0                   0x0020u
#define IRIS_CB_TTBR1                   0x0028u
#define IRIS_CB_TCR                     0x0030u
#define IRIS_CB_MAIR0                   0x0038u
#define IRIS_CB_MAIR1                   0x003cu
#define IRIS_CB_FSR                     0x0058u
#define IRIS_CB_FAR_LO                  0x0060u
#define IRIS_CB_FAR_HI                  0x0064u
#define IRIS_CB_TLBIASID                0x0610u
#define IRIS_CB_TLBSYNC                 0x07f0u
#define IRIS_CB_TLBSTATUS               0x07f4u

/*
 * IOVA layout inside SM8750 non_secure_cb [0x25800000, 0xe0000000):
 *   UC_REGION  : 0x25800000 .. 0x25b00000 (3 MiB)
 *   SFR_REGION : 0x25c00000 .. 0x25c01000 (4 KiB)
 *   BITSTREAM  : 0x26000000 .. 0x2e000000 (4 sessions x 32 MiB)
 *   INTERNAL   : 0x30000000 .. 0x80000000 (4 sessions x 320 MiB: fits 4K 10-bit Main10 12-DPB)
 *   RAW        : 0x80000000 .. 0xe0000000 (4 sessions x 384 MiB: fits 4K 10-bit P010 16-RAW)
 */
#define IRIS_IOVA_UC_BASE               0x25800000u
#define IRIS_IOVA_UC_SIZE               0x00300000u
#define IRIS_IOVA_SFR_BASE              0x25c00000u
#define IRIS_IOVA_SFR_SIZE              0x00001000u
#define IRIS_IOVA_BITSTREAM_BASE        0x26000000u
#define IRIS_IOVA_BITSTREAM_STRIDE      0x02000000u
#define IRIS_IOVA_INTERNAL_BASE         0x30000000u
#define IRIS_IOVA_SESSION_STRIDE        0x14000000u
#define IRIS_IOVA_RAW_BASE              0x80000000u
#define IRIS_IOVA_RAW_SESSION_STRIDE    0x18000000u
#define IRIS_IOVA_DEV_QTIMER            0xffade000u
#define IRIS_PHYS_DEV_QTIMER            0x17421000ULL
#define IRIS_IOVA_DEV_QDSS              0xffadf000u
#define IRIS_PHYS_DEV_QDSS              0x00508000ULL

/* HFI Gen2 queue constants (indices & q_size in 32-bit dwords) */
#define IRIS_HFI_Q_DWORDS               0x32000u
#define IRIS_HFI_Q_BYTES                (IRIS_HFI_Q_DWORDS * 4u)
#define IRIS_HFI_CMDQ_OFF               0x000001c8u
#define IRIS_HFI_MSGQ_OFF               0x000c81c8u
#define IRIS_HFI_DBGQ_OFF               0x001901c8u

/* HFI Gen2 commands */
#define HFI_CMD_INIT                    0x01000001u
#define HFI_CMD_OPEN                    0x01000003u
#define HFI_CMD_CLOSE                   0x01000004u
#define HFI_CMD_START                   0x01000005u
#define HFI_CMD_STOP                    0x01000006u
#define HFI_CMD_DRAIN                   0x01000007u
#define HFI_CMD_RESUME                  0x01000008u
#define HFI_CMD_BUFFER                  0x01000009u
#define HFI_CMD_SUBSCRIBE_MODE          0x0100000bu
#define HFI_CMD_SETTINGS_CHANGE         0x0100000cu

/* HFI Gen2 error & information packets */
#define HFI_SESSION_ERROR_BEGIN         0x04000000u
#define HFI_SESSION_ERROR_END           0x04ffffffu
#define HFI_SYSTEM_ERROR_BEGIN          0x05000000u
#define HFI_SYSTEM_ERROR_END            0x05ffffffu
#define HFI_FW_FLAGS_SUCCESS            0x00000001u
#define HFI_FW_FLAGS_INFORMATION        0x00000002u
#define HFI_FW_FLAGS_SESSION_ERROR      0x00000004u
#define HFI_FW_FLAGS_SYSTEM_ERROR       0x00000008u
#define HFI_INFO_DATA_CORRUPT           0x06000002u
#define HFI_INFO_BUFFER_OVERFLOW        0x06000004u
#define HFI_INFO_HFI_FLAG_DRAIN_LAST    0x06000006u
#define HFI_INFO_HFI_FLAG_PSC_LAST      0x06000007u

/* HFI Gen2 system UBWC properties */
#define HFI_PROP_UBWC_MAX_CHANNELS      0x03000003u
#define HFI_PROP_UBWC_MAL_LENGTH        0x03000004u
#define HFI_PROP_UBWC_HBB               0x03000005u
#define HFI_PROP_UBWC_BANK_SWZL_LEVEL1  0x03000006u
#define HFI_PROP_UBWC_BANK_SWZL_LEVEL2  0x03000007u
#define HFI_PROP_UBWC_BANK_SWZL_LEVEL3  0x03000008u
#define HFI_PROP_UBWC_BANK_SPREADING    0x03000009u

/* HFI Gen2 session properties (shared + encoder + decoder) */
#define HFI_PROP_CODEC                          0x03000100u
#define HFI_PROP_COLOR_FORMAT                   0x03000101u
#define HFI_PROP_BITSTREAM_RESOLUTION           0x03000103u
#define HFI_PROP_LINEAR_STRIDE_SCANLINE         0x03000104u
#define HFI_PROP_CROP_OFFSETS                   0x03000105u
#define HFI_PROP_PROFILE                        0x03000107u
#define HFI_PROP_LEVEL                          0x03000108u
#define HFI_PROP_TIER                           0x03000109u
#define HFI_PROP_STAGE                          0x0300010au
#define HFI_PROP_PIPE                           0x0300010bu
#define HFI_PROP_FRAME_RATE                     0x0300010cu
#define HFI_PROP_LUMA_CHROMA_BIT_DEPTH          0x0300010fu
#define HFI_PROP_CODED_FRAMES                   0x03000120u
#define HFI_PROP_CABAC_SESSION                  0x03000121u
#define HFI_PROP_BUFFER_HOST_MAX_COUNT          0x03000123u
#define HFI_PROP_BUFFER_FW_MIN_OUTPUT_COUNT     0x03000124u
#define HFI_PROP_PIC_ORDER_CNT_TYPE             0x03000128u
#define HFI_PROP_RATE_CONTROL                   0x0300012au
#define HFI_PROP_TIME_DELTA_BASED_RATE_CONTROL  0x0300012bu
#define HFI_PROP_TOTAL_BITRATE                  0x0300013bu
#define HFI_PROP_REQUEST_SYNC_FRAME             0x03000145u
#define HFI_PROP_MAX_GOP_FRAMES                 0x03000146u
#define HFI_PROP_MAX_B_FRAMES                   0x03000147u
#define HFI_PROP_SEQ_HEADER_MODE                0x03000149u
#define HFI_PROP_SIGNAL_COLOR_INFO              0x03000155u
#define HFI_PROP_DECODE_ORDER_OUTPUT            0x0300015bu
#define HFI_PROP_PICTURE_TYPE                   0x03000162u
#define HFI_PROP_DEC_DEFAULT_HEADER             0x03000168u
#define HFI_PROP_NO_OUTPUT                      0x0300016au
#define HFI_PROP_RAW_RESOLUTION                 0x03000178u
#define HFI_PROP_TOTAL_PEAK_BITRATE             0x0300017cu
#define HFI_PROP_OPB_ENABLE                     0x03000184u
#define HFI_PROP_COMV_BUFFER_COUNT              0x03000193u

/* HFI Gen2 payload types (verified against upstream iris_hfi_common.h) */
#define HFI_PAYLOAD_NONE                0u
#define HFI_PAYLOAD_U32                 1u
#define HFI_PAYLOAD_S32                 2u
#define HFI_PAYLOAD_U64                 3u
#define HFI_PAYLOAD_STRUCTURE           5u
#define HFI_PAYLOAD_Q16                 8u
#define HFI_PAYLOAD_U32_ENUM            9u
#define HFI_PAYLOAD_32_PACKED           10u
#define HFI_PAYLOAD_U32_ARRAY           11u
#define HFI_PAYLOAD_64_PACKED           13u

/* HFI Gen2 packet flags, modes, codecs, color formats, ports */
#define HFI_HOST_FLAGS_NONE              0u
#define HFI_HOST_FLAGS_INTR_REQUIRED     1u
#define HFI_HOST_FLAGS_RESPONSE_REQUIRED 2u
#define HFI_HOST_FLAGS_NON_DISCARDABLE   4u

#define HFI_MODE_PORT_SETTINGS_CHANGE    1u
#define HFI_MODE_PROPERTY                2u

#define HFI_CODEC_DECODE_AVC             1u
#define HFI_CODEC_ENCODE_AVC             2u
#define HFI_CODEC_DECODE_HEVC            3u
#define HFI_CODEC_ENCODE_HEVC            4u

#define HFI_COLOR_FMT_NV12               1u
#define HFI_COLOR_FMT_P010               3u

/* Upstream Linux qcom/iris HFI Gen2 luma/chroma bit-depth & ITU-T H.273 colorimetry enums */
#define HFI_BIT_DEPTH_8                  ((8u << 16) | 8u)
#define HFI_BIT_DEPTH_10                 ((10u << 16) | 10u)

#define HFI_PRIMARIES_BT709              1u
#define HFI_PRIMARIES_BT470_BG           5u     /* EBU 3213 */
#define HFI_PRIMARIES_BT601_525          6u     /* SMPTE-C */
#define HFI_PRIMARIES_BT2020             9u
#define HFI_PRIMARIES_SMPTE_RP431_2      11u    /* DCI-P3 */
#define HFI_PRIMARIES_SMPTE_EG431_1      12u    /* Display P3 D65 */

#define HFI_TRANSFER_BT709               1u
#define HFI_TRANSFER_BT601               6u
#define HFI_TRANSFER_SMPTE_ST240M        7u
#define HFI_TRANSFER_LINEAR              8u
#define HFI_TRANSFER_SRGB_SYCC           13u
#define HFI_TRANSFER_SMPTE_ST2084_PQ     16u
#define HFI_TRANSFER_BT2100_2_HLG        18u

#define HFI_MATRIX_COEFF_BT709           1u
#define HFI_MATRIX_COEFF_BT470_BG        5u
#define HFI_MATRIX_COEFF_BT601           6u
#define HFI_MATRIX_COEFF_SMPTE_ST240     7u
#define HFI_MATRIX_COEFF_BT2020_NCL      9u

#define HFI_RC_VBR_CFR                   0u
#define HFI_RC_CBR_CFR                   1u

#define HFI_TIER_MAIN                    0u
#define HFI_TIER_HIGH                    1u

#define HFI_SEQ_HEADER_JOINED_WITH_1ST_FRAME   2u
#define HFI_SEQ_HEADER_PREFIX_WITH_SYNC_FRAME  4u

#define HFI_SYNC_FRAME_REQUEST_WITHOUT_SEQ_HDR     1u
#define HFI_SYNC_FRAME_REQUEST_WITH_PREFIX_SEQ_HDR 2u

#define HFI_GEN2_PICTURE_IDR             0x00000001u
#define HFI_GEN2_PICTURE_P               0x00000002u
#define HFI_GEN2_PICTURE_B               0x00000004u
#define HFI_GEN2_PICTURE_I               0x00000008u
#define HFI_GEN2_PICTURE_CRA             0x00000010u
#define HFI_GEN2_PICTURE_BLA             0x00000020u

#define HFI_PORT_NONE                    0u
#define HFI_PORT_BITSTREAM               1u
#define HFI_PORT_RAW                     2u

#define HFI_BUFFER_BITSTREAM             1u
#define HFI_BUFFER_RAW                   2u
#define HFI_BUFFER_DPB                   6u
#define HFI_BUFFER_BIN                   7u
#define HFI_BUFFER_LINE                  8u
#define HFI_BUFFER_ARP                   9u
#define HFI_BUFFER_COMV                  10u
#define HFI_BUFFER_NON_COMV              11u
#define HFI_BUFFER_PERSIST               12u

#define HFI_BUFFER_ARP_ENC               204800u
#define HFI_MAX_COL_FRAME                6u
#define IRIS_VPU35_NUM_PIPES             4u

#define HFI_BUF_HOST_FLAGS_CB_NON_SECURE 0x00000200u
#define HFI_BUF_FW_FLAG_READONLY         0x00000010u
#define HFI_BUF_FW_FLAG_LAST             0x10000000u
#define HFI_BUF_FW_FLAG_PSC_LAST         0x20000000u

/* Buffer pool state machine */
#define IRIS_BUF_HOST                    0u
#define IRIS_BUF_QUEUED                  1u
#define IRIS_BUF_RETURNED                2u
#define IRIS_BUF_RETURNED_CORRUPT        3u

#define IRIS_MAX_SESSIONS                4u
#define IRIS_RAW_POOL_COUNT              4u
#define IRIS_DPB_POOL_COUNT              6u
#define IRIS_RAW_POOL_MAX                16u
#define IRIS_ENC_BS_POOL_COUNT           4u
#define IRIS_ENC_BS_BUF_SIZE             (4u * 1024u * 1024u)
#define IRIS_MAX_BITSTREAM_BYTES         (4u * 1024u * 1024u)
#define IRIS_MAX_WIDTH                   4096u
#define IRIS_MAX_HEIGHT                  4096u
#define IRIS_MIN_DIM                     64u
#define IRIS_DEC_MIN_DIM                 96u    /* SM8750 Iris VPU35 HW decoder minimum (96x96) */
#define IRIS_MAX_RECOVERIES              5u     /* Bounded per-boot VPU SSR self-recovery cap */
#define IRIS_UC_MAX_PAGES                (IRIS_IOVA_UC_SIZE / 4096u)
#define IRIS_SMMU_MAX_TABLES             2048u
#define IRIS_DMA_POOL_MAX                32u
#define IRIS_DMA_POOL_MAX_BYTES          (256u * 1024u * 1024u)
#define IRIS_DMA_BATCH_FREE_MAX          64u
#define IRIS_DMA_POOL_MIN_BUF_BYTES      65536u
#define IRIS_DMA_POOL_MAX_BUF_BYTES      (160u * 1024u * 1024u)

struct hfi_queue_table_header {
	uint32_t version;
	uint32_t size;
	uint32_t qhdr0_offset;
	uint32_t qhdr_size;
	uint32_t num_q;
	uint32_t num_active_q;
	uint8_t  reserved[264];
} __attribute__((packed));

struct hfi_queue_header {
	uint32_t status;
	uint32_t start_addr;
	uint32_t type;
	uint32_t q_size;
	uint32_t pkt_size;
	uint32_t pkt_drop_cnt;
	uint32_t rx_wm;
	uint32_t tx_wm;
	uint32_t rx_req;
	uint32_t tx_req;
	uint32_t rx_irq_status;
	uint32_t tx_irq_status;
	uint32_t read_idx;
	uint32_t write_idx;
} __attribute__((packed));

struct hfi_header {
	uint32_t size;
	uint32_t session_id;
	uint32_t header_id;
	uint32_t reserved[4];
	uint32_t num_packets;
} __attribute__((packed));

struct hfi_packet {
	uint32_t size;
	uint32_t type;
	uint32_t flags;
	uint32_t payload_info;
	uint32_t port;
	uint32_t packet_id;
	uint32_t reserved[2];
} __attribute__((packed));

struct hfi_buffer {
	uint32_t type;
	uint32_t index;
	uint64_t base_address;
	uint32_t addr_offset;
	uint32_t buffer_size;
	uint32_t data_offset;
	uint32_t data_size;
	uint64_t timestamp;
	uint32_t flags;
	uint32_t reserved[5];
} __attribute__((packed));

struct iris_dma_buf {
	vm_offset_t kva;
	uint32_t    iova;
	uint32_t    size;
	bool        cached;
};

struct iris_smmu_table {
	vm_offset_t kva;
	uint64_t    pa;
	uint32_t    key;
	uint8_t     level;
};

struct iris_dma_pool_entry {
	vm_offset_t kva;
	uint32_t    iova;
	uint32_t    size;
	int         owner_pid;
	uint32_t    last_used_seq;
	bool        cached;
	bool        in_use;
};

struct iris_session {
	bool                active;
	bool                opened;
	bool                closing;
	bool                input_queued;       /* Decoder: single bitstream in-flight */
	bool                draining;
	bool                drain_ack;
	bool                drain_last;
	bool                psc_rejected;
	bool                is_10bit;
	bool                dec_prealloc_hint;  /* Decoder: bit-depth known at OPEN -> prealloc DPB+RAW in OPEN */
	bool                dec_decode_order;   /* Decoder: HFI_PROP_DECODE_ORDER_OUTPUT=1 (sync/low-latency) */
	uint32_t            domain;             /* IRIS_DOMAIN_DECODER / IRIS_DOMAIN_ENCODER */
	uint32_t            started_ports;
	uint32_t            drain_packet_id;
	uint32_t            wire_session_id;
	int                 error;
	uint32_t            response_logs;
	int                 owner_pid;
	uint32_t            session_id;
	uint32_t            codec_type;
	uint32_t            width;
	uint32_t            height;
	/* Encoder parameters */
	uint32_t            enc_fps;
	uint32_t            enc_bitrate;
	uint32_t            enc_gop;
	uint32_t            enc_rc_mode;
	uint32_t            enc_stage;
	uint32_t            enc_color_full_range;
	uint32_t            enc_color_flags;    /* packed IRIS_COLOR_* flags (range, cs, 10-bit P010) */
	uint32_t            enc_profile;
	uint32_t            enc_level;
	uint32_t            last_picture_type;
	uint32_t            enc_submitted;
	uint32_t            enc_emitted;
	/* Shared geometry */
	uint32_t            y_stride;
	uint32_t            y_scanlines;
	uint32_t            uv_stride;
	uint32_t            uv_scanlines;
	uint32_t            raw_frame_size;
	uint32_t            next_input_idx;
	uint32_t            dpb_frame_size;
	uint32_t            dpb_count;
	uint32_t            dpb_iova_base;      /* Decoder: IOVA base reserved for lazy PSC DPB */
	uint32_t            pref_out_stride;    /* Decoder: caller preferred aligned output stride */
	uint32_t            raw_count;
	uint32_t            bs_count;           /* Encoder: bitstream pool count */
	uint32_t            psc_seen;
	uint32_t            psc_values[11];
	/* DMA buffers */
	struct iris_dma_buf bitstream;          /* Decoder: single bitstream input */
	struct iris_dma_buf enc_bs[IRIS_ENC_BS_POOL_COUNT];
	uint8_t             enc_bs_state[IRIS_ENC_BS_POOL_COUNT];
	struct hfi_buffer   enc_bs_done[IRIS_ENC_BS_POOL_COUNT];
	uint32_t            enc_bs_pic_type[IRIS_ENC_BS_POOL_COUNT];
	uint8_t             enc_out_fifo[IRIS_ENC_BS_POOL_COUNT];
	uint32_t            enc_out_head;
	uint32_t            enc_out_tail;
	struct iris_dma_buf intern_slab;        /* Contiguous backing for bin/comv/non_comv/line/persist */
	struct iris_dma_buf intern_bin;
	struct iris_dma_buf intern_comv;
	struct iris_dma_buf intern_non_comv;
	struct iris_dma_buf intern_line;
	struct iris_dma_buf intern_persist;     /* Decoder: PERSIST; Encoder: ARP */
	struct iris_dma_buf intern_dpb;         /* Decoder: DPB array; Encoder: SCRATCH_2 as DPB */
	struct iris_dma_buf raw[IRIS_RAW_POOL_MAX];
	uint8_t             raw_state[IRIS_RAW_POOL_MAX];
	struct hfi_buffer   raw_done[IRIS_RAW_POOL_MAX];
	uint8_t             dec_out_fifo[IRIS_RAW_POOL_MAX];
	uint32_t            dec_out_head;
	uint32_t            dec_out_tail;
	uint8_t             close_retries;
};

/* REDWOOD_IRIS_W18_KERNEL_CORE_BEGIN */
/*
 * Wave 18 SM8750 Iris VPU v3.5 Kernel Hardening Core (pure integer C11, FP_ARITH=0):
 *   - Workload-tiered MC0 DDR bandwidth scaling (light 1.2GB/s, std 1.6GB/s, 4K60/P010 3.2GB/s, idle 0)
 *   - Adaptive low-latency HFI polling backoff (50us fast window -> steady interval)
 *   - Bounds-checked HFI CMDQ/MSGQ ring arithmetic + 4K60 CMDQ backpressure retry constants
 */
#define IRIS_BCM_MC0_BW_LIGHT_KBPS      1200000ULL
#define IRIS_BCM_MC0_BW_STD_KBPS        1600000ULL
#define IRIS_BCM_MC0_BW_HIGH_KBPS       3200000ULL
#define IRIS_CMDQ_BP_MAX_RETRIES        40u
#define IRIS_SESSION_CLOSE_MAX_RETRIES  2u
#define IRIS_MAX_USER_STRIDE            65536u

static inline bool
iris_is_4k_p010(uint32_t width, uint32_t height, bool is_10bit)
{
	return is_10bit && ((uint64_t)width * (uint64_t)height >= 3840ULL * 2160ULL);
}

static inline bool
iris_stride_valid(uint32_t stride, uint32_t width, bool is_10bit)
{
	if (width == 0u || width > IRIS_MAX_WIDTH) {
		return false;
	}
	uint32_t min_bytes = is_10bit ? (width * 2u) : width;
	if (stride < min_bytes || stride > IRIS_MAX_USER_STRIDE) {
		return false;
	}
	if (is_10bit && (stride & 1u) != 0u) {
		return false;
	}
	return true;
}

static inline uint32_t
iris_4k_p010_timeout_loops(uint32_t base_loops, uint32_t width, uint32_t height, bool is_10bit)
{
	if (iris_is_4k_p010(width, height, is_10bit)) {
		uint64_t scaled = ((uint64_t)base_loops * 3ULL) / 2ULL;
		return scaled > UINT32_MAX ? UINT32_MAX : (uint32_t)scaled;
	}
	return base_loops;
}

static inline uint64_t
iris_session_eff_px_per_sec(uint32_t width, uint32_t height, uint32_t fps, bool is_10bit)
{
	uint64_t f = (fps == 0u) ? 30ULL : (fps > 240u ? 240ULL : (uint64_t)fps);
	uint64_t px = (uint64_t)width * (uint64_t)height * f;
	if (is_10bit) {
		px = (px * 5ULL) / 4ULL;
	}
	return px;
}

static inline uint32_t
iris_aggregate_mc0_bw_kbps(uint64_t total_eff_px_per_sec, uint32_t active_sessions)
{
	if (active_sessions == 0u) {
		return 0u;
	}
	if (active_sessions > 1u || total_eff_px_per_sec > 270000000ULL) {
		return (uint32_t)IRIS_BCM_MC0_BW_HIGH_KBPS;
	}
	if (total_eff_px_per_sec > 65000000ULL) {
		return (uint32_t)IRIS_BCM_MC0_BW_STD_KBPS;
	}
	return (uint32_t)IRIS_BCM_MC0_BW_LIGHT_KBPS;
}

static inline uint32_t
iris_poll_sleep_us(uint32_t iter, uint32_t steady_us)
{
	if (iter < 16u && steady_us > 50u) {
		return 50u;
	}
	return steady_us;
}

static inline uint32_t
iris_cmdq_free_dwords(uint32_t rd, uint32_t wr, uint32_t q_dwords)
{
	if (q_dwords < 2u || rd >= q_dwords || wr >= q_dwords) {
		return 0u;
	}
	return (rd > wr) ? (rd - wr - 1u) : (q_dwords - (wr - rd) - 1u);
}

static inline uint32_t
iris_msgq_avail_dwords(uint32_t rd, uint32_t wr, uint32_t q_dwords)
{
	if (q_dwords < 2u || rd >= q_dwords || wr >= q_dwords) {
		return 0u;
	}
	return (wr >= rd) ? (wr - rd) : (q_dwords - rd + wr);
}
/* REDWOOD_IRIS_W18_KERNEL_CORE_END */

/* REDWOOD_IRIS_W22_PERF_CORE_BEGIN */
/*
 * Wave 22 SM8750 Iris VPU v3.5 Performance & SMMU Churn Reduction Core (pure integer, FP_ARITH=0):
 *   - Resolution/bit-depth-adaptive bitstream & encoder bitstream pool sizing (cuts 720p/1080p SMMU L3 churn)
 *   - Post-PSC decoder HIGH MC0 DDR bandwidth qualification (4K 8/10-bit & >=1080p 10-bit P010 -> 3.2 GB/s)
 *   - Hardware-aligned caller preferred stride adoption (eliminates row-by-row copyout on padded IOSurfaces)
 */
static inline uint32_t
iris_bitstream_buf_size(uint32_t width, uint32_t height, bool is_10bit)
{
	uint64_t pixels = (uint64_t)width * (uint64_t)height;
	if (pixels >= 3840ULL * 2160ULL) {
		return IRIS_MAX_BITSTREAM_BYTES; /* 4 MiB for 4K */
	}
	if (pixels >= 1920ULL * 1080ULL || is_10bit) {
		return 2u * 1024u * 1024u;       /* 2 MiB for 1080p / 10-bit */
	}
	return 1024u * 1024u;                    /* 1 MiB for <= 720p 8-bit */
}

static inline bool
iris_dec_post_psc_needs_high_bw(uint32_t width, uint32_t height, bool is_10bit)
{
	uint64_t pixels = (uint64_t)width * (uint64_t)height;
	if (pixels >= 3840ULL * 2160ULL) {
		return true;
	}
	if (is_10bit && pixels >= 1920ULL * 1080ULL) {
		return true;
	}
	return false;
}

static inline uint32_t
iris_dec_choose_aligned_stride(uint32_t min_stride, uint32_t pref_stride, uint32_t align_bytes)
{
	if (pref_stride < min_stride || align_bytes == 0u || (align_bytes & (align_bytes - 1u)) != 0u) {
		return min_stride;
	}
	if ((pref_stride & (align_bytes - 1u)) != 0u) {
		return min_stride;
	}
	if (pref_stride > min_stride + 512u || pref_stride > IRIS_MAX_USER_STRIDE) {
		return min_stride;
	}
	return pref_stride;
}
static inline bool
iris_dec_should_prealloc_open(uint32_t codec_type, bool is_10bit, uint32_t hint_fps)
{
	return codec_type == IRIS_CODEC_H264 || is_10bit || hint_fps != 0u;
}

static inline bool
iris_h273_primaries_valid(uint32_t p)
{
	return p == 1u || (p >= 4u && p <= 12u) || p == 22u;
}

static inline bool
iris_h273_transfer_valid(uint32_t t)
{
	return t == 1u || (t >= 4u && t <= 18u);
}

static inline bool
iris_h273_matrix_valid(uint32_t m)
{
	return m == 0u || m == 1u || (m >= 4u && m <= 10u);
}
/* REDWOOD_IRIS_W22_PERF_CORE_END */

struct iris_controller {
	bool                    fw_checked;
	bool                    fw_present;
	uint32_t                fw_size;
	const uint8_t          *fw_data;
	uint8_t                *fw_vfs_buf;

	bool                    hw_attempted;
	bool                    hw_ready;
	bool                    pas_authed;
	volatile bool           pas_shutdown_required;
	volatile bool           dma_shutdown_unconfirmed;
	bool                    smmu_ready;
	volatile bool           smmu_owned;
	bool                    rpmh_voted;
	bool                    rpmh_active;

	vm_offset_t             gcc;
	vm_offset_t             vidcc;
	vm_offset_t             mmio;
	vm_offset_t             smmu;
	vm_offset_t             pas_meta;

	uint32_t                smmu_page;
	uint32_t                smmu_pages;
	uint32_t                smmu_cb;
	uint32_t                smmu_smr_non_pix;
	uint32_t                smmu_smr_pix;
	struct iris_smmu_table  tables[IRIS_SMMU_MAX_TABLES];
	uint32_t                table_count;
	uint32_t                smmu_l3_cache_idx;
	uint32_t                smmu_batch_depth;
	bool                    smmu_tlb_dirty;
	struct iris_dma_buf     smmu_deferred_free[IRIS_DMA_BATCH_FREE_MAX];
	uint32_t                smmu_deferred_count;
	struct iris_dma_pool_entry dma_pool[IRIS_DMA_POOL_MAX];
	uint32_t                dma_pool_count;
	uint64_t                dma_pool_bytes;
	uint32_t                dma_pool_seq;
	uint64_t                dma_pool_hits;
	int                     dma_owner_pid;

	struct iris_dma_buf     uc_region;
	struct iris_dma_buf     sfr_region;
	vm_offset_t             uc_nc_pages[IRIS_UC_MAX_PAGES];
	uint32_t                uc_nc_page_count;
	uint32_t                uc_nc_page_size;
	bool                    uc_nc_ready;
	vm_offset_t             sfr_nc;
	uint32_t                next_header_id;
	uint32_t                next_packet_id;
	uint32_t                next_wire_session_id;

	/* Diagnostic telemetry & Wave 18 power/backpressure counters */
	uint32_t                enc_sessions_opened;
	uint32_t                dec_sessions_opened;
	uint64_t                enc_frames_total;
	uint64_t                enc_us_total;
	uint32_t                enc_us_max;
	uint64_t                dec_frames_total;
	uint64_t                dec_us_total;
	uint32_t                dec_us_max;
	int                     last_error;
	uint32_t                target_mc0_bw_kbps;
	uint32_t                mc0_bw_kbps;
	uint32_t                bringup_us;
	uint32_t                rpmh_drops;
	uint32_t                reap_count;
	uint32_t                cmdq_backpressure;
	uint32_t                msgq_drops;
	/* Wave 21 P010, fault/hang/timeout/OOB & SMMU L3 batch telemetry */
	uint32_t                p010_sessions_opened;
	uint64_t                p010_enc_frames_total;
	uint64_t                p010_dec_frames_total;
	uint32_t                fault_count;
	uint32_t                hang_count;
	uint32_t                timeout_count;
	uint32_t                oob_drop_count;
	uint32_t                corrupt_frame_count;
	uint32_t                recovery_count;
	uint32_t                recovery_fail_count;
	uint32_t                last_fault_code;
	char                    last_sfr[96];
	uint32_t                smmu_l3_batches;
	uint64_t                smmu_pages_mapped;
	uint32_t                smmu_tlb_syncs;
	uint32_t                smmu_tlb_fails;
	uint8_t                 hfi_rx_buf[2048];

	struct iris_session     sessions[IRIS_MAX_SESSIONS];
};

extern struct iris_controller g_iris;

uint64_t iris_now_us(void);
void iris_sleep_us(uint32_t us);
void iris_cache_clean_inval(const void *addr, size_t len);
bool iris_dma_alloc_map(struct iris_dma_buf *buf, uint32_t iova, uint32_t size, bool cached);
bool iris_dma_free_unmap(struct iris_dma_buf *buf);
static inline int iris_dma_get_owner_pid(void) { return g_iris.dma_owner_pid; }
#if !defined(NX789J_IRIS_HOST_TEST) || defined(NX789J_IRIS_HOST_TEST_HW)
void iris_dma_set_owner_pid(int pid);
void iris_dma_batch_begin(void);
bool iris_dma_batch_end(void);
void iris_dma_pool_purge_pid(int pid);
void iris_dma_pool_purge_all(void);
uint32_t iris_dma_pool_live_count(void);
#else
static inline void iris_dma_set_owner_pid(int pid) { g_iris.dma_owner_pid = pid; }
static inline void iris_dma_batch_begin(void) {}
static inline bool iris_dma_batch_end(void) { return true; }
static inline void iris_dma_pool_purge_pid(int pid) { (void)pid; }
static inline void iris_dma_pool_purge_all(void) {}
static inline uint32_t iris_dma_pool_live_count(void) { return 0u; }
#endif
bool iris_hw_probe_firmware(void);
bool iris_hw_ensure_ready(void);
void iris_hw_set_rpmh_active(bool active);
#ifndef NX789J_IRIS_HOST_TEST
uint32_t iris_uc_read32(uint32_t off);
void iris_uc_write32(uint32_t off, uint32_t val);
void iris_uc_read_bytes(void *dst, uint32_t off, uint32_t len);
void iris_uc_write_bytes(uint32_t off, const void *src, uint32_t len);
void iris_uc_zero_all(void);
uint32_t iris_sfr_read32(uint32_t off);
void iris_sfr_write32(uint32_t off, uint32_t val);
void iris_sfr_read_bytes(void *dst, uint32_t off, uint32_t len);
void iris_sfr_zero_all(void);
#else
static inline uint32_t
iris_uc_read32(uint32_t off)
{
	uint32_t v = 0u;
	if (g_iris.uc_region.kva != 0 && off <= g_iris.uc_region.size &&
	    g_iris.uc_region.size - off >= sizeof(uint32_t)) {
		memcpy(&v, (const uint8_t *)g_iris.uc_region.kva + off, sizeof(v));
	}
	return v;
}

static inline void
iris_uc_write32(uint32_t off, uint32_t val)
{
	if (g_iris.uc_region.kva != 0 && off <= g_iris.uc_region.size &&
	    g_iris.uc_region.size - off >= sizeof(uint32_t)) {
		memcpy((uint8_t *)g_iris.uc_region.kva + off, &val, sizeof(val));
	}
}

static inline void
iris_uc_read_bytes(void *dst, uint32_t off, uint32_t len)
{
	if (dst != NULL && len > 0u && g_iris.uc_region.kva != 0 &&
	    off <= g_iris.uc_region.size && len <= g_iris.uc_region.size - off) {
		memcpy(dst, (const uint8_t *)g_iris.uc_region.kva + off, len);
	}
}

static inline void
iris_uc_write_bytes(uint32_t off, const void *src, uint32_t len)
{
	if (src != NULL && len > 0u && g_iris.uc_region.kva != 0 &&
	    off <= g_iris.uc_region.size && len <= g_iris.uc_region.size - off) {
		memcpy((uint8_t *)g_iris.uc_region.kva + off, src, len);
	}
}

static inline void
iris_uc_zero_all(void)
{
	if (g_iris.uc_region.kva != 0 && g_iris.uc_region.size > 0u) {
		memset((void *)g_iris.uc_region.kva, 0, g_iris.uc_region.size);
	}
}

static inline uint32_t
iris_sfr_read32(uint32_t off)
{
	uint32_t v = 0u;
	if (g_iris.sfr_region.kva != 0 && off <= g_iris.sfr_region.size &&
	    g_iris.sfr_region.size - off >= sizeof(uint32_t)) {
		memcpy(&v, (const uint8_t *)g_iris.sfr_region.kva + off, sizeof(v));
	}
	return v;
}

static inline void
iris_sfr_write32(uint32_t off, uint32_t val)
{
	if (g_iris.sfr_region.kva != 0 && off <= g_iris.sfr_region.size &&
	    g_iris.sfr_region.size - off >= sizeof(uint32_t)) {
		memcpy((uint8_t *)g_iris.sfr_region.kva + off, &val, sizeof(val));
	}
}

static inline void
iris_sfr_read_bytes(void *dst, uint32_t off, uint32_t len)
{
	if (dst != NULL && len > 0u && g_iris.sfr_region.kva != 0 &&
	    off <= g_iris.sfr_region.size && len <= g_iris.sfr_region.size - off) {
		memcpy(dst, (const uint8_t *)g_iris.sfr_region.kva + off, len);
	}
}

static inline void
iris_sfr_zero_all(void)
{
	if (g_iris.sfr_region.kva != 0 && g_iris.sfr_region.size > 0u) {
		memset((void *)g_iris.sfr_region.kva, 0, g_iris.sfr_region.size);
	}
}
#endif

bool iris_hfi_sys_init(void);
int  iris_hfi_session_open(struct iris_session *s);
int  iris_hfi_decode_frame(struct iris_session *s, struct iris_decode_frame *req);
int  iris_hfi_encode_frame(struct iris_session *s, struct iris_encode_frame *req);
int  iris_hfi_enc_set_runtime_params(struct iris_session *s, const struct iris_enc_runtime_params *req);
int  iris_hfi_session_flush(struct iris_session *s);
int  iris_hfi_session_close(struct iris_session *s);
void iris_hfi_force_reclaim_all_sessions(void);
size_t iris_format_diag(char *buf, size_t cap);
size_t iris_format_stats(char *buf, size_t cap);

#endif /* _BSD_DEV_NX789J_IRIS_PRIVATE_H_ */
