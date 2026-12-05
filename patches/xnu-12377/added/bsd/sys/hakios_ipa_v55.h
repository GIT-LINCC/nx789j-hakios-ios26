/*
 * Clean-room Qualcomm SM8750 (Pakala / NX789J) IPA v5.5 + GSI v5.5 + QMAP +
 * Raw-IP cellular ifnet (pdp_ip0..3) XNU kernel driver interface.
 *
 * Derived strictly from docs/baseband/ipa_v55_cleanroom_spec.md and
 * docs/baseband/m0_commcenter_re.md (Q8). Pure integer kernel code (FP_ARITH=0),
 * zero LUN 5 / UFS access, pluggable platform ops for full host model testing.
 */
#ifndef _SYS_HAKIOS_IPA_V55_H_
#define _SYS_HAKIOS_IPA_V55_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- NX789J SM8750 Hardware Topology Constants ---------------------------------------------- */

#define HAKIOS_IPA_HW_VER_5_5           0x18u
#define HAKIOS_IPA_EE_AP                0u
#define HAKIOS_IPA_EE_MODEM             1u

/* Physical MMIO apertures */
#define HAKIOS_IPA_GSI_PHYS             0x03E04000ULL
#define HAKIOS_IPA_GSI_SIZE             0x000FC000u
#define HAKIOS_IPA_REG_PHYS             0x03F40000ULL
#define HAKIOS_IPA_REG_SIZE             0x00010000u
#define HAKIOS_IPA_SRAM_PHYS            0x03F50000ULL
#define HAKIOS_IPA_SRAM_SIZE            0x00005000u

/* NX789J GIC SPI interrupts (SPI 655 is NX789J SM8750 specific; SM8650 used 654) */
#define HAKIOS_IPA_IRQ_SPI              655u
#define HAKIOS_GSI_IRQ_SPI              432u
#define HAKIOS_IPA_IRQ_INTID            (32u + HAKIOS_IPA_IRQ_SPI)
#define HAKIOS_GSI_IRQ_INTID            (32u + HAKIOS_GSI_IRQ_SPI)

/* TrustZone PAS 15 firmware & carveouts */
#define HAKIOS_IPA_PAS_ID               15u
#define HAKIOS_IPA_FW_REGION_PHYS       0x9B080000ULL
#define HAKIOS_IPA_FW_REGION_SIZE       0x00010000u
#define HAKIOS_IPA_GSI_REGION_PHYS      0x9B090000ULL
#define HAKIOS_IPA_GSI_REGION_SIZE      0x0000A000u

/* Apps SMMU v500 & NX789J-specific IMEM / Q6 SMEM facts */
#define HAKIOS_IPA_SMMU_PHYS            0x15000000ULL
#define HAKIOS_IPA_SMMU_SIZE            0x00100000u
#define HAKIOS_IPA_SID_AP               0x04A0u
#define HAKIOS_IPA_SID_UC               0x04A2u
#define HAKIOS_IPA_IOVA_BASE            0x20000000u
#define HAKIOS_IPA_IOVA_END             0x40000000u
#define HAKIOS_IPA_IMEM_PHYS            0x14683000ULL
#define HAKIOS_IPA_IMEM_IOVA            0x14683000u
#define HAKIOS_IPA_IMEM_SIZE            0x00002000u
#define HAKIOS_IPA_Q6_SMEM_ITEM         497u
#define HAKIOS_IPA_Q6_SMEM_SIZE         0x0000D800u
#define HAKIOS_IPA_Q6_PERIPH_STATS_SIZE 0x00000800u
#define HAKIOS_IPA_Q6_FNR_START_IDX     128u
#define HAKIOS_IPA_Q6_FNR_IDX_CNT       68u
#define HAKIOS_IPA_Q6_FNR_END_IDX       (HAKIOS_IPA_Q6_FNR_START_IDX + HAKIOS_IPA_Q6_FNR_IDX_CNT - 1u)
#define HAKIOS_IPA_Q6_FNR_STATS_SIZE    (HAKIOS_IPA_Q6_FNR_IDX_CNT * 16u)

/* Core clock & bandwidth minimums */
#define HAKIOS_IPA_CORE_CLK_HZ          120000000u
#define HAKIOS_IPA_BW_MEM_AVG_KBPS      600000u
#define HAKIOS_IPA_BW_MEM_PEAK_KBPS     1900000u
#define HAKIOS_IPA_BW_CFG_PEAK_KBPS     76800u

/* PDP cellular interface geometry (pdp_ip0..3 <-> mux_id 1..4) */
#define HAKIOS_IPA_PDP_MAX              4u
#define HAKIOS_IPA_MUX_MIN              1u
#define HAKIOS_IPA_MUX_MAX              HAKIOS_IPA_PDP_MAX
#define HAKIOS_IPA_DEFAULT_MTU          1500u
#define HAKIOS_IPA_MIN_MTU              576u
#define HAKIOS_IPA_MAX_MTU              2048u
#define HAKIOS_IPA_RX_BUF_SIZE          8192u
#define HAKIOS_IPA_TX_BUF_SIZE          2048u
#define HAKIOS_IPA_MODEM_ROUTE_COUNT    11u
#define HAKIOS_IPA_TOTAL_ROUTE_COUNT    19u

/* ---- IPA v5.5 Register Offsets (relative to ipa-reg 0x03F40000) ----------------------------- */

#define HAKIOS_IPA_REG_FLAVOR_0                 0x0000u
#define HAKIOS_IPA_REG_COMP_CFG                 0x0048u
#define HAKIOS_IPA_REG_CLKON_CFG                0x0050u
#define HAKIOS_IPA_REG_ROUTE                    0x0054u
#define HAKIOS_IPA_REG_SHARED_MEM_SIZE          0x005Cu
#define HAKIOS_IPA_REG_QSB_MAX_WRITES           0x0070u
#define HAKIOS_IPA_REG_QSB_MAX_READS            0x0074u
#define HAKIOS_IPA_REG_STATE_AGGR_ACTIVE(n)     (0x0120u + 0x04u * (n))
#define HAKIOS_IPA_REG_FILT_ROUT_CACHE_FLUSH    0x0404u
#define HAKIOS_IPA_REG_LOCAL_PKT_PROC_CNTXT     0x0478u
#define HAKIOS_IPA_REG_IPA_TX_CFG               0x0488u
#define HAKIOS_IPA_REG_IDLE_INDICATION_CFG      0x04A8u
#define HAKIOS_IPA_REG_QTIME_TIMESTAMP_CFG      0x04ACu
#define HAKIOS_IPA_REG_TIMERS_XO_CLK_DIV_CFG    0x04B0u
#define HAKIOS_IPA_REG_TIMERS_PULSE_GRAN_CFG    0x04B4u

#define HAKIOS_IPA_REG_SRC_RSRC_GRP_01(t)       (0x0500u + 0x20u * (t))
#define HAKIOS_IPA_REG_SRC_RSRC_GRP_23(t)       (0x0504u + 0x20u * (t))
#define HAKIOS_IPA_REG_SRC_RSRC_GRP_45(t)       (0x0508u + 0x20u * (t))
#define HAKIOS_IPA_REG_SRC_RSRC_GRP_67(t)       (0x050Cu + 0x20u * (t))
#define HAKIOS_IPA_REG_DST_RSRC_GRP_01(t)       (0x0600u + 0x20u * (t))
#define HAKIOS_IPA_REG_DST_RSRC_GRP_23(t)       (0x0604u + 0x20u * (t))
#define HAKIOS_IPA_REG_DST_RSRC_GRP_45(t)       (0x0608u + 0x20u * (t))
#define HAKIOS_IPA_REG_DST_RSRC_GRP_67(t)       (0x060Cu + 0x20u * (t))
#define HAKIOS_IPA_REG_AGGR_FORCE_CLOSE(n)      (0x06B0u + 0x04u * (n))

/* IPA v5.5 hardware statistics base & mask registers (global FNR bases + per-EE masks) */
#define HAKIOS_IPA_REG_STAT_QUOTA_BASE(n)       (0x06D0u + 0x04u * (n))
#define HAKIOS_IPA_REG_STAT_TETHERING_BASE(n)   (0x06E0u + 0x04u * (n))
#define HAKIOS_IPA_REG_STAT_DROP_CNT_BASE(n)    (0x06F0u + 0x04u * (n))
#define HAKIOS_IPA_REG_STAT_FILTER_IPV4_BASE    0x0700u
#define HAKIOS_IPA_REG_STAT_FILTER_IPV6_BASE    0x0704u
#define HAKIOS_IPA_REG_STAT_ROUTER_IPV4_BASE    0x0708u
#define HAKIOS_IPA_REG_STAT_ROUTER_IPV6_BASE    0x070Cu
#define HAKIOS_IPA_REG_STAT_QUOTA_MASK_EE(e, k)     (0x0710u + 0x08u * (e) + 0x04u * (k))
#define HAKIOS_IPA_REG_STAT_TETHERING_MASK_EE(e, k) (0x0750u + 0x08u * (e) + 0x04u * (k))
#define HAKIOS_IPA_REG_STAT_DROP_CNT_MASK_EE(e, k)  (0x0790u + 0x08u * (e) + 0x04u * (k))

#define HAKIOS_IPA_REG_ENDP_INIT_CFG(ep)        (0x1008u + 0x80u * (ep))
#define HAKIOS_IPA_REG_ENDP_INIT_NAT(ep)        (0x100Cu + 0x80u * (ep))
#define HAKIOS_IPA_REG_ENDP_INIT_HDR(ep)        (0x1010u + 0x80u * (ep))
#define HAKIOS_IPA_REG_ENDP_INIT_HDR_EXT(ep)    (0x1014u + 0x80u * (ep))
#define HAKIOS_IPA_REG_ENDP_INIT_HDR_META(ep)   (0x1018u + 0x80u * (ep))
#define HAKIOS_IPA_REG_ENDP_INIT_MODE(ep)       (0x1020u + 0x80u * (ep))
#define HAKIOS_IPA_REG_ENDP_INIT_AGGR(ep)       (0x1024u + 0x80u * (ep))
#define HAKIOS_IPA_REG_ENDP_INIT_HOLB_EN(ep)    (0x102Cu + 0x80u * (ep))
#define HAKIOS_IPA_REG_ENDP_INIT_HOLB_TMR(ep)   (0x1030u + 0x80u * (ep))
#define HAKIOS_IPA_REG_ENDP_INIT_DEAGGR(ep)     (0x1034u + 0x80u * (ep))
#define HAKIOS_IPA_REG_ENDP_INIT_RSRC_GRP(ep)   (0x1038u + 0x80u * (ep))
#define HAKIOS_IPA_REG_ENDP_INIT_SEQ(ep)        (0x103Cu + 0x80u * (ep))
#define HAKIOS_IPA_REG_ENDP_STATUS(ep)          (0x1040u + 0x80u * (ep))
#define HAKIOS_IPA_REG_ENDP_INIT_CONN_TRACK(ep) (0x1050u + 0x80u * (ep))
#define HAKIOS_IPA_REG_ENDP_FILTER_CACHE(ep)    (0x105Cu + 0x80u * (ep))
#define HAKIOS_IPA_REG_ENDP_INIT_PROD_CFG(ep)   (0x106Cu + 0x80u * (ep))
#define HAKIOS_IPA_REG_ENDP_ROUTER_CACHE(ep)    (0x1070u + 0x80u * (ep))
#define HAKIOS_IPA_REG_ENDP_INIT_NAT_EXC_SUP(ep) (0x1078u + 0x80u * (ep))

/* IPA v5.5 global / endpoint control bit definitions */
#define HAKIOS_IPA_ROUTE_DEF_RETAIN_HDR         (1u << 27)
#define HAKIOS_IPA_ENDP_CFG_PIPE_REPLICATE      (1u << 9)
#define HAKIOS_IPA_ENDP_STATUS_PKT_SUPPRESS     (1u << 9)
#define HAKIOS_IPA_PROD_CFG_TX_SEL_UL           0u
#define HAKIOS_IPA_PROD_CFG_TX_SEL_DL           1u

/* GSI v5.5 CH_QOS fields */
#define HAKIOS_GSI_QOS_PREFETCH_ESCAPE_BUF      (1u << 10)
#define HAKIOS_GSI_QOS_PREFETCH_SMART           (2u << 10)
#define HAKIOS_GSI_QOS_EMPTY_LVL_THR(n)         (((uint32_t)(n) & 0xFFu) << 16)
#define HAKIOS_GSI_QOS_DB_IN_BYTES              (1u << 24)

/* Per-EE interrupt registers (0xC000 + 0x1000 * EE; AP EE = 0, Modem EE = 1) */
#define HAKIOS_IPA_REG_IRQ_STTS_EE(ee)          (0xC008u + 0x1000u * (ee))
#define HAKIOS_IPA_REG_IRQ_EN_EE(ee)            (0xC00Cu + 0x1000u * (ee))
#define HAKIOS_IPA_REG_IRQ_STTS                 0xC008u
#define HAKIOS_IPA_REG_IRQ_EN                   0xC00Cu
#define HAKIOS_IPA_REG_IRQ_CLR                  0xC010u
#define HAKIOS_IPA_REG_IRQ_UC                   0xC01Cu
#define HAKIOS_IPA_REG_IRQ_SUSPEND_INFO(n)      (0xC030u + 0x04u * (n))
#define HAKIOS_IPA_REG_IRQ_SUSPEND_EN(n)        (0xC050u + 0x04u * (n))
#define HAKIOS_IPA_REG_IRQ_SUSPEND_CLR(n)       (0xC070u + 0x04u * (n))

#define HAKIOS_IPA_IRQ_BIT_BAD_SNOC             (1u << 0)
#define HAKIOS_IPA_IRQ_BIT_UC_0                 (1u << 2)
#define HAKIOS_IPA_IRQ_BIT_UC_1                 (1u << 3)
#define HAKIOS_IPA_IRQ_BIT_RX_ERR               (1u << 9)
#define HAKIOS_IPA_IRQ_BIT_DEAGGR_ERR           (1u << 10)
#define HAKIOS_IPA_IRQ_BIT_TX_ERR               (1u << 11)
#define HAKIOS_IPA_IRQ_BIT_PROC_ERR             (1u << 13)
#define HAKIOS_IPA_IRQ_BIT_TX_SUSPEND           (1u << 14)
#define HAKIOS_IPA_IRQ_BIT_TX_HOLB_DROP         (1u << 15)
#define HAKIOS_IPA_IRQ_BIT_GSI_EE               (1u << 23)
#define HAKIOS_IPA_IRQ_BIT_ERR_NON_FATAL        (1u << 30)
#define HAKIOS_IPA_IRQ_BIT_ERR_FATAL            (1u << 31)
/* Exclude benign poll-mode GSI_EE (BIT 23); monitor true HW error & fatal bits */
#define HAKIOS_IPA_IRQ_ERR_MASK                 (HAKIOS_IPA_IRQ_BIT_BAD_SNOC | \
                                                 HAKIOS_IPA_IRQ_BIT_RX_ERR | \
                                                 HAKIOS_IPA_IRQ_BIT_DEAGGR_ERR | \
                                                 HAKIOS_IPA_IRQ_BIT_TX_ERR | \
                                                 HAKIOS_IPA_IRQ_BIT_PROC_ERR | \
                                                 HAKIOS_IPA_IRQ_BIT_TX_HOLB_DROP | \
                                                 HAKIOS_IPA_IRQ_BIT_ERR_NON_FATAL | \
                                                 HAKIOS_IPA_IRQ_BIT_ERR_FATAL)

/* ---- GSI v5.0 / v5.5 Register Offsets (relative to gsi 0x03E04000, EE stride 0x12000) ------- */

#define HAKIOS_GSI_EE_STRIDE                    0x12000u
#define HAKIOS_GSI_EE_OFF(ee)                   ((ee) * HAKIOS_GSI_EE_STRIDE)

#define HAKIOS_GSI_REG_INTER_EE_CH_IRQ_MSK      0x0C01Cu
#define HAKIOS_GSI_REG_INTER_EE_CH_IRQ_CLR      0x0C020u
#define HAKIOS_GSI_REG_INTER_EE_EV_IRQ_MSK      0x0C028u
#define HAKIOS_GSI_REG_INTER_EE_EV_IRQ_CLR      0x0C02Cu

#define HAKIOS_GSI_REG_CH_CNTXT_0(c)            (0x14000u + 0x80u * (c))
#define HAKIOS_GSI_REG_CH_CNTXT_1(c)            (0x14004u + 0x80u * (c))
#define HAKIOS_GSI_REG_CH_CNTXT_2(c)            (0x14008u + 0x80u * (c))
#define HAKIOS_GSI_REG_CH_CNTXT_3(c)            (0x1400Cu + 0x80u * (c))
#define HAKIOS_GSI_REG_CH_QOS(c)                (0x14048u + 0x80u * (c))
#define HAKIOS_GSI_REG_CH_SCRATCH_0(c)          (0x1404Cu + 0x80u * (c))
#define HAKIOS_GSI_REG_CH_SCRATCH_1(c)          (0x14050u + 0x80u * (c))
#define HAKIOS_GSI_REG_CH_SCRATCH_2(c)          (0x14054u + 0x80u * (c))
#define HAKIOS_GSI_REG_CH_SCRATCH_3(c)          (0x14058u + 0x80u * (c))

#define HAKIOS_GSI_REG_EV_CNTXT_0(e)            (0x1C000u + 0x80u * (e))
#define HAKIOS_GSI_REG_EV_CNTXT_1(e)            (0x1C004u + 0x80u * (e))
#define HAKIOS_GSI_REG_EV_CNTXT_2(e)            (0x1C008u + 0x80u * (e))
#define HAKIOS_GSI_REG_EV_CNTXT_3(e)            (0x1C00Cu + 0x80u * (e))
#define HAKIOS_GSI_REG_EV_CNTXT_4(e)            (0x1C010u + 0x80u * (e))
#define HAKIOS_GSI_REG_EV_CNTXT_8(e)            (0x1C020u + 0x80u * (e))
#define HAKIOS_GSI_REG_EV_CNTXT_9(e)            (0x1C024u + 0x80u * (e))
#define HAKIOS_GSI_REG_EV_CNTXT_10(e)           (0x1C028u + 0x80u * (e))
#define HAKIOS_GSI_REG_EV_CNTXT_11(e)           (0x1C02Cu + 0x80u * (e))
#define HAKIOS_GSI_REG_EV_CNTXT_12(e)           (0x1C030u + 0x80u * (e))
#define HAKIOS_GSI_REG_EV_CNTXT_13(e)           (0x1C034u + 0x80u * (e))
#define HAKIOS_GSI_REG_EV_SCRATCH_0(e)          (0x1C048u + 0x80u * (e))
#define HAKIOS_GSI_REG_EV_SCRATCH_1(e)          (0x1C04Cu + 0x80u * (e))

#define HAKIOS_GSI_REG_CH_DOORBELL_0(c)         (0x24000u + 0x08u * (c))
#define HAKIOS_GSI_REG_CH_DOORBELL_1(c)         (0x24004u + 0x08u * (c))
#define HAKIOS_GSI_REG_EV_DOORBELL_0(e)         (0x24800u + 0x08u * (e))
#define HAKIOS_GSI_REG_EV_DOORBELL_1(e)         (0x24804u + 0x08u * (e))

#define HAKIOS_GSI_REG_STATUS                   0x25000u
#define HAKIOS_GSI_REG_CH_CMD                   0x25008u
#define HAKIOS_GSI_REG_EV_CH_CMD                0x25010u
#define HAKIOS_GSI_REG_GENERIC_CMD              0x25018u
#define HAKIOS_GSI_REG_HW_PARAM_2               0x25040u
#define HAKIOS_GSI_REG_HW_PARAM_4               0x25050u
#define HAKIOS_GSI_REG_CNTXT_TYPE_IRQ           0x25080u
#define HAKIOS_GSI_REG_CNTXT_TYPE_IRQ_MSK       0x25088u
#define HAKIOS_GSI_REG_SRC_CH_IRQ               0x25090u
#define HAKIOS_GSI_REG_SRC_CH_IRQ_MSK           0x25094u
#define HAKIOS_GSI_REG_SRC_CH_IRQ_CLR           0x25098u
#define HAKIOS_GSI_REG_SRC_EV_IRQ               0x2509Cu
#define HAKIOS_GSI_REG_SRC_EV_IRQ_MSK           0x250A0u
#define HAKIOS_GSI_REG_SRC_EV_IRQ_CLR           0x250A4u
#define HAKIOS_GSI_REG_SRC_IEOB_IRQ             0x250A8u
#define HAKIOS_GSI_REG_SRC_IEOB_IRQ_MSK         0x250ACu
#define HAKIOS_GSI_REG_SRC_IEOB_IRQ_CLR         0x250B0u
#define HAKIOS_GSI_REG_GLOB_IRQ_STTS            0x25200u
#define HAKIOS_GSI_REG_GLOB_IRQ_EN              0x25204u
#define HAKIOS_GSI_REG_GLOB_IRQ_CLR             0x25208u
#define HAKIOS_GSI_REG_GSI_IRQ_STTS             0x2520Cu
#define HAKIOS_GSI_REG_GSI_IRQ_EN               0x25210u
#define HAKIOS_GSI_REG_GSI_IRQ_CLR              0x25214u
#define HAKIOS_GSI_REG_CNTXT_INTSET             0x25220u
#define HAKIOS_GSI_REG_ERROR_LOG                0x25240u
#define HAKIOS_GSI_REG_ERROR_LOG_CLR            0x25244u
#define HAKIOS_GSI_REG_CNTXT_SCRATCH_0          0x25400u

/* GSI command opcodes & channel states */
#define HAKIOS_GSI_CH_CMD_ALLOCATE              0x0u
#define HAKIOS_GSI_CH_CMD_START                 0x1u
#define HAKIOS_GSI_CH_CMD_STOP                  0x2u
#define HAKIOS_GSI_CH_CMD_RESET                 0x9u
#define HAKIOS_GSI_CH_CMD_DE_ALLOC              0xAu
#define HAKIOS_GSI_CH_CMD_DB_STOP               0xBu

#define HAKIOS_GSI_EV_CMD_ALLOCATE              0x0u
#define HAKIOS_GSI_EV_CMD_RESET                 0x9u
#define HAKIOS_GSI_EV_CMD_DE_ALLOC              0xAu

#define HAKIOS_GSI_GENERIC_HALT_CH              0x1u
#define HAKIOS_GSI_GENERIC_ALLOC_CH             0x2u
#define HAKIOS_GSI_GENERIC_EN_FLOW_CTRL         0x3u
#define HAKIOS_GSI_GENERIC_DIS_FLOW_CTRL        0x4u
#define HAKIOS_GSI_GENERIC_QRY_FLOW_CTRL        0x5u

#define HAKIOS_GSI_CH_STATE_NOT_ALLOCATED       0x0u
#define HAKIOS_GSI_CH_STATE_ALLOCATED           0x1u
#define HAKIOS_GSI_CH_STATE_STARTED             0x2u
#define HAKIOS_GSI_CH_STATE_STOPPED             0x3u
#define HAKIOS_GSI_CH_STATE_STOP_IN_PROC        0x4u
#define HAKIOS_GSI_CH_STATE_ERROR               0xFu

#define HAKIOS_GSI_PROTO_GPI                    0x2u
#define HAKIOS_GSI_RING_ELEM_SIZE               16u
#define HAKIOS_GSI_TRE_TYPE_XFER                0x2u
#define HAKIOS_GSI_TRE_TYPE_IMMD_CMD            0x3u
#define HAKIOS_GSI_TRE_FLAG_CHAIN               (1u << 0)
#define HAKIOS_GSI_TRE_FLAG_IEOT                (1u << 9)
#define HAKIOS_GSI_TRE_FLAG_BEI                 (1u << 10)
#define HAKIOS_GSI_EVT_CODE_SUCCESS             0x1u
#define HAKIOS_GSI_EVT_CODE_EOT                 0x2u
#define HAKIOS_GSI_EVT_CODE_OVERFLOW            0x3u
#define HAKIOS_GSI_EVT_CODE_EOB                 0x4u

/* IPA v5.5 SM8750 cellular endpoint & GSI channel assignments (all 9 Q6 EE=1 pipes) */
#define HAKIOS_IPA_EP_AP_CMD_TX                 14u
#define HAKIOS_IPA_CH_AP_CMD_TX                 12u
#define HAKIOS_IPA_EP_AP_LAN_RX                 17u
#define HAKIOS_IPA_CH_AP_LAN_RX                 14u
#define HAKIOS_IPA_EP_AP_MODEM_TX               2u
#define HAKIOS_IPA_CH_AP_MODEM_TX               11u
#define HAKIOS_IPA_EP_AP_MODEM_RX               24u
#define HAKIOS_IPA_CH_AP_MODEM_RX               1u
/* 4 Q6 PROD endpoints (EE = 1) */
#define HAKIOS_IPA_EP_MODEM_AP_TX               12u
#define HAKIOS_IPA_CH_MODEM_AP_TX               0u
#define HAKIOS_IPA_EP_MODEM_CMD_TX              13u
#define HAKIOS_IPA_CH_MODEM_CMD_TX              1u
#define HAKIOS_IPA_EP_MODEM_DL_NLO_TX           15u
#define HAKIOS_IPA_CH_MODEM_DL_NLO_TX           2u
#define HAKIOS_IPA_EP_MODEM_DL_NLO_LL_TX        5u
#define HAKIOS_IPA_CH_MODEM_DL_NLO_LL_TX        8u
/* 5 Q6 CONS endpoints (EE = 1) */
#define HAKIOS_IPA_EP_MODEM_LAN_RX              18u
#define HAKIOS_IPA_CH_MODEM_LAN_RX              3u
#define HAKIOS_IPA_EP_MODEM_QBAP_STATUS_RX      19u
#define HAKIOS_IPA_CH_MODEM_QBAP_STATUS_RX      4u
#define HAKIOS_IPA_EP_MODEM_UL_NLO_DATA_RX      20u
#define HAKIOS_IPA_CH_MODEM_UL_NLO_DATA_RX      5u
#define HAKIOS_IPA_EP_MODEM_UL_NLO_ACK_RX       21u
#define HAKIOS_IPA_CH_MODEM_UL_NLO_ACK_RX       6u
#define HAKIOS_IPA_EP_MODEM_AP_RX               22u
#define HAKIOS_IPA_CH_MODEM_AP_RX               7u

/* IPA immediate command opcodes */
#define HAKIOS_IPA_CMD_IP_V4_FILTER_INIT        0x03u
#define HAKIOS_IPA_CMD_IP_V6_FILTER_INIT        0x04u
#define HAKIOS_IPA_CMD_IP_V4_ROUTING_INIT       0x07u
#define HAKIOS_IPA_CMD_IP_V6_ROUTING_INIT       0x08u
#define HAKIOS_IPA_CMD_HDR_INIT_LOCAL           0x09u
#define HAKIOS_IPA_CMD_REGISTER_WRITE           0x0Cu
#define HAKIOS_IPA_CMD_IP_PACKET_INIT           0x10u
#define HAKIOS_IPA_CMD_DMA_SHARED_MEM           0x13u
#define HAKIOS_IPA_CMD_IP_PACKET_TAG_STATUS     0x14u

/* IPA uC shared memory response & event codes (SRAM + 0x1000) */
#define HAKIOS_IPA_UC_RESP_INIT_COMPLETED       0x01u
#define HAKIOS_IPA_UC_RESP_CMD_COMPLETED        0x02u
#define HAKIOS_IPA_UC_EVT_ERROR                 0x01u

/* QMI IPA (service 49 = 0x31) constants */
#define HAKIOS_QMI_SVC_IPA                      49u
#define HAKIOS_QMI_IPA_VER                      1u
#define HAKIOS_QMI_IPA_INST_AP                  1u
#define HAKIOS_QMI_IPA_INST_MODEM               2u
#define HAKIOS_QMI_IPA_MSG_IND_REG              0x0020u
#define HAKIOS_QMI_IPA_MSG_INIT_MODEM_DRV       0x0021u
#define HAKIOS_QMI_IPA_MSG_INIT_COMPLETE_IND    0x0022u
#define HAKIOS_QMI_IPA_MSG_INSTALL_FLTR         0x0023u
#define HAKIOS_QMI_IPA_MSG_FLTR_INSTALLED       0x0024u
#define HAKIOS_QMI_IPA_MSG_ENABLE_FORCE_CLEAR   0x0025u
#define HAKIOS_QMI_IPA_MSG_DISABLE_FORCE_CLEAR  0x0026u
#define HAKIOS_QMI_IPA_MSG_CONFIG               0x0027u
#define HAKIOS_QMI_IPA_MSG_INSTALL_FLTR_EX      0x002Cu
#define HAKIOS_QMI_IPA_MSG_DEINSTALL_FLTR_EX    0x002Du
#define HAKIOS_QMI_IPA_MSG_DRV_INIT_COMPLETE    0x0035u
#define HAKIOS_QMI_IPA_MSG_INSTALL_FLTR_EX_V01  0x0037u
#define HAKIOS_QMI_IPA_PLATFORM_ANDROID         3u

#define HAKIOS_QMI_CTRL_REQ                     0x00u
#define HAKIOS_QMI_CTRL_RSP                     0x02u
#define HAKIOS_QMI_CTRL_IND                     0x04u

/* QMAP protocol constants (network byte order on wire) */
#define HAKIOS_QMAP_FLAG_CMD                    0x80u
#define HAKIOS_QMAP_FLAG_NEXT_HDR               0x40u
#define HAKIOS_QMAP_FLAG_PAD_MASK               0x3Fu
#define HAKIOS_QMAP_V5_HDR_NEXT                 0x01u
#define HAKIOS_QMAP_V5_TYPE_CSUM_OFFLOAD        2u
#define HAKIOS_QMAP_V5_CSUM_VALID               0x80u
#define HAKIOS_QMAP_V4_UL_ENABLED               0x8000u
#define HAKIOS_QMAP_V4_UL_UDP                   0x4000u
#define HAKIOS_QMAP_V4_DL_VALID                 0x01u
#define HAKIOS_QMAP_CMD_FLOW_DISABLE            1u
#define HAKIOS_QMAP_CMD_FLOW_ENABLE             2u
#define HAKIOS_QMAP_CMD_TYPE_REQ                0u
#define HAKIOS_QMAP_CMD_TYPE_ACK                1u
#define HAKIOS_QMAP_CMD_TYPE_UNSUPPORTED        2u

/* ---- Data Structures & Pluggable Platform Ops ----------------------------------------------- */

enum hakios_ipa_mmio_space {
	HAKIOS_IPA_SPACE_GSI  = 0,
	HAKIOS_IPA_SPACE_REG  = 1,
	HAKIOS_IPA_SPACE_SRAM = 2,
	HAKIOS_IPA_SPACE_SMMU = 3,
};

enum hakios_qmap_mode {
	HAKIOS_QMAP_MODE_V1 = 1,
	HAKIOS_QMAP_MODE_V4 = 4,
	HAKIOS_QMAP_MODE_V5 = 5,
};

enum hakios_ipa_state {
	HAKIOS_IPA_STATE_UNINIT = 0,
	HAKIOS_IPA_STATE_INIT_READY,
	HAKIOS_IPA_STATE_HW_UP,
	HAKIOS_IPA_STATE_HANDSHAKE_SENT,
	HAKIOS_IPA_STATE_DATA_READY,
	HAKIOS_IPA_STATE_QUIESCED,
};

/* 16-byte hardware GSI TRE descriptor */
struct hakios_gsi_tre {
	uint64_t addr;
	uint16_t len_opcode;
	uint16_t reserved;
	uint32_t flags;
} __attribute__((packed));

/* 16-byte hardware GSI Event Ring descriptor */
struct hakios_gsi_event {
	uint64_t xfer_ptr;
	uint16_t len;
	uint8_t  reserved1;
	uint8_t  code;
	uint16_t reserved2;
	uint8_t  type;
	uint8_t  chid;
} __attribute__((packed));

/* Decoded IPA v5.5 32-byte packet status summary */
struct hakios_ipa_status_info {
	uint8_t  opcode;
	uint8_t  exception;
	uint16_t mask;
	uint16_t length;
	uint8_t  src_endpoint;
	uint8_t  dst_endpoint;
	uint8_t  router_table;
	uint16_t filter_rule;
	uint16_t router_rule;
	uint32_t metadata;
	uint64_t tag;
	bool     router_local;
	bool     router_hash;
	bool     ucp;
};

/* Pluggable platform operations table */
struct hakios_ipa_ops {
	uint32_t (*mmio_rd32)(void *ctx, enum hakios_ipa_mmio_space space, uint32_t off);
	void     (*mmio_wr32)(void *ctx, enum hakios_ipa_mmio_space space, uint32_t off, uint32_t val);
	void     (*smmu_lock)(void *ctx);
	void     (*smmu_unlock)(void *ctx);
	int      (*dma_alloc)(void *ctx, size_t size, size_t align, void **va_out, uint64_t *pa_out);
	void     (*dma_free)(void *ctx, void *va, uint64_t pa, size_t size);
	void     (*dma_sync)(void *ctx, void *va, size_t size, bool to_device);
	int      (*rpmh_vote)(void *ctx, bool enable);
	int      (*pas_load_ipa_fws)(void *ctx, uint64_t region_pa, uint32_t max_size, uint32_t *loaded_size);
	int      (*pas_shutdown_ipa_fws)(void *ctx);
	void     (*smp2p_set_clk)(void *ctx, bool valid, bool enabled);
	int      (*qmi_send)(void *ctx, uint32_t dst_node, uint32_t dst_port,
	             uint8_t ctrl_flag, uint16_t txn_id, uint16_t msg_id,
	             const uint8_t *tlv_payload, size_t tlv_len);
	void     (*udelay)(void *ctx, uint32_t usec);
	void     (*log_fn)(void *ctx, const char *msg);
	uint64_t (*now_ms)(void *ctx);
	int      (*gsi_irq_attach)(void *ctx, uint32_t intid, bool edge,
	             void (*handler)(void *hctx, uint32_t intid), void *hctx);
	void     (*gsi_irq_detach)(void *ctx, uint32_t intid);
	void     (*gsi_irq_mask)(void *ctx, uint32_t intid);
	void     (*gsi_irq_unmask)(void *ctx, uint32_t intid);
};

typedef void (*hakios_ipa_rx_fn)(void *ctx, uint8_t mux_id, uint8_t ip_ver,
    const uint8_t *pkt, size_t len, bool csum_valid);
typedef void (*hakios_ipa_ipv6_dad_fn)(void *ctx, uint8_t mux_id, const uint8_t target_ipv6[16]);
typedef void (*hakios_ipa_wake_fn)(void *ctx);

/* Pure-integer telemetry snapshot (zero subscriber/privacy fields) */
struct hakios_ipa_stats {
	uint32_t enabled;
	uint32_t state;
	uint32_t hw_ver;
	uint32_t qmap_mode;
	uint32_t smmu_ready;
	uint32_t smmu_cb;
	uint32_t smmu_mapped_pages;
	uint32_t uc_ready;
	uint32_t smp2p_ready;
	uint32_t qmi_ind_reg_rx;
	uint32_t qmi_init_req_tx;
	uint32_t qmi_init_rsp_rx;
	uint32_t qmi_drv_done_rx;
	uint32_t qmi_init_ind_tx;
	uint32_t qmi_fltr_req_rx;
	uint32_t ul_flt_v4_cnt;
	uint32_t ul_flt_v6_cnt;
	uint32_t imm_cmds_ok;
	uint32_t imm_cmds_err;
	uint32_t gsi_irqs;
	uint32_t ipa_irqs;
	uint32_t gsi_err_log;
	uint32_t tx_pkts;
	uint32_t tx_bytes;
	uint32_t tx_drops;
	uint32_t rx_pkts;
	uint32_t rx_bytes;
	uint32_t rx_drops;
	uint32_t qmap_ctrl_rx;
	uint32_t qmap_ctrl_ack_tx;
	uint32_t pdp_v4_mask;
	uint32_t pdp_v6_mask;
	uint32_t pdp_mtu[HAKIOS_IPA_PDP_MAX];
	uint32_t pdp_tx_pkts[HAKIOS_IPA_PDP_MAX];
	uint32_t pdp_tx_bytes[HAKIOS_IPA_PDP_MAX];
	uint32_t pdp_rx_pkts[HAKIOS_IPA_PDP_MAX];
	uint32_t pdp_rx_bytes[HAKIOS_IPA_PDP_MAX];
	uint32_t dad_ns_intercepted;
	uint32_t gsi_irq_hard_cnt;
	uint32_t gsi_irq_attached;
	uint32_t gsi_irq_storm;
	uint32_t gsi_irq_spurious_cnt;
	uint32_t rx_ev_max_batch;
	uint32_t pdp1_rx_max_gap_ms;
	uint32_t pdp1_rx_gaps_gt60ms;
};

/* ---- Public Driver & Clean-Room Protocol API ------------------------------------------------ */

int      hakios_ipa_init(const struct hakios_ipa_ops *ops, void *ops_ctx);
void     hakios_ipa_reset_for_test(void);
int      hakios_ipa_set_q6_smem(void *va, uint64_t pa, uint32_t size);
int      hakios_ipa_hw_start(void);
void     hakios_ipa_dump_fault_regs(const char *tag);
void     hakios_ipa_on_smp2p_clock_query(bool asserted);
void     hakios_ipa_on_smp2p_ready(void);
void     hakios_ipa_on_mpss_qmi_server(uint32_t node, uint32_t port, bool online);
int      hakios_ipa_on_qmi_msg(uint32_t src_node, uint32_t src_port, const uint8_t *msg, size_t len);
int      hakios_ipa_data_send(uint8_t mux_id, const uint8_t *pkt, size_t len);
void     hakios_ipa_set_rx_cb(hakios_ipa_rx_fn cb, void *ctx);
void     hakios_ipa_set_ipv6_dad_cb(hakios_ipa_ipv6_dad_fn cb, void *ctx);
void     hakios_ipa_set_tx_wake_cb(hakios_ipa_wake_fn cb, void *ctx);
void     hakios_ipa_set_rx_irq_wake_cb(hakios_ipa_wake_fn cb, void *ctx);
bool     hakios_ipa_gsi_irq_is_ready(void);
bool     hakios_ipa_gsi_irq_arm(void);
bool     hakios_ipa_gsi_irq_disarm(void);
void     hakios_ipa_gsi_irq_note_poll(bool irq_fired, uint32_t drained_events);
uint32_t hakios_ipa_get_tx_pkts(void);
uint32_t hakios_ipa_poll(void);
void     hakios_ipa_handle_gsi_irq(void);
void     hakios_ipa_handle_ipa_irq(void);
int      hakios_ipa_quiesce(bool full_shutdown);
int      hakios_ipa_ssr_post_shutdown(void);
void     hakios_ipa_ssr_before_powerup(void);
int      hakios_ipa_set_pdp_family_state(uint8_t mux_id, uint8_t ip_ver, bool up, uint32_t mtu);
int      hakios_ipa_set_qmap_mode(enum hakios_qmap_mode mode, bool ul_csum, bool dl_csum);
void     hakios_ipa_get_stats(struct hakios_ipa_stats *out);
size_t   hakios_ipa_format_stats(char *buf, size_t cap);

/* Pure protocol helpers (usable directly by unit tests and upper layers) */
int      hakios_ipa_decode_status_v55(const uint8_t *raw32, struct hakios_ipa_status_info *out);
int      hakios_qmap_encap(enum hakios_qmap_mode mode, bool ul_csum, uint8_t mux_id,
             const uint8_t *ip_pkt, size_t ip_len, uint8_t *out, size_t out_cap, size_t *out_len);
int      hakios_qmap_decap(enum hakios_qmap_mode mode, bool dl_csum,
             const uint8_t *buf, size_t len, hakios_ipa_rx_fn rx_cb, void *rx_ctx,
             uint32_t *ctrl_frames_out, uint32_t *drop_out);
uint64_t hakios_ipa_smmu_lookup_pa(uint32_t iova);
bool     hakios_ipa_parse_ipv6_dad_ns(const uint8_t *pkt, size_t len, uint8_t out_target16[16]);

#ifndef HAKIOS_IPA_HOST_TEST
/* XNU boot entry point: checks boot-arg bb_ipa (default 0 = zero overhead) */
void     hakios_ipa_boot_init(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* _SYS_HAKIOS_IPA_V55_H_ */
