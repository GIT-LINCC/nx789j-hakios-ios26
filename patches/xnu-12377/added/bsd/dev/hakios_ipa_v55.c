/*
 * Clean-room Qualcomm SM8750 (Pakala / NX789J) IPA v5.5 + GSI v5.5 + QMAP +
 * Raw-IP cellular ifnet (pdp_ip0..3) XNU kernel driver.
 *
 * Strictly derived from docs/baseband/ipa_v55_cleanroom_spec.md and
 * docs/baseband/m0_commcenter_re.md (Q8). Zero GPL code, zero UFS/LUN 5
 * access, FP_ARITH=0, stack frames <= 2048 B, host ASan+LSan+UBSan testable.
 */

#include <sys/hakios_ipa_v55.h>

#ifdef HAKIOS_IPA_HOST_TEST
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef PAGE_SIZE
#define PAGE_SIZE 4096u
#endif
#else
#include <kern/clock.h>
#include <kern/kalloc.h>
#include <kern/locks.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <mach/vm_param.h>
#include <net/bpf.h>
#include <net/if.h>
#include <net/if_private.h>
#include <net/if_types.h>
#include <net/kpi_interface.h>
#include <net/kpi_protocol.h>
#include <netinet/in.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#include <sys/kern_event.h>
#include <sys/kpi_mbuf.h>
#include <sys/param.h>
#include <sys/sockio.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <vm/memory_types.h>
#include <vm/vm_kern.h>
#include <vm/vm_kern_xnu.h>

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern uint64_t kvtophys(vm_offset_t va);
extern void redwood_tl(const char *format, ...) __printflike(1, 2);
extern lck_mtx_t redwood_smmu_lock;
extern kern_return_t gic_v3_spi_attach(uint32_t intid, bool edge,
    void (*handler)(void *context, uint32_t intid), void *context) __attribute__((weak));
extern void gic_v3_spi_detach(uint32_t intid) __attribute__((weak));
extern void gic_v3_spi_mask(uint32_t intid) __attribute__((weak));
extern void gic_v3_spi_unmask(uint32_t intid) __attribute__((weak));
#endif

/* ---- Internal Constants --------------------------------------------------------------------- */

#define IPA_SMMU_IDR0                   0x0020u
#define IPA_SMMU_IDR1                   0x0024u
#define IPA_SMMU_SMR(n)                 (0x0800u + 4u * (n))
#define IPA_SMMU_S2CR(n)                (0x0C00u + 4u * (n))
#define IPA_SMMU_GR1_CBAR(n)            (0x0000u + 4u * (n))
#define IPA_SMMU_GR1_CBA2R(n)           (0x0800u + 4u * (n))
#define IPA_SMMU_CB_SCTLR               0x0000u
#define IPA_SMMU_CB_TCR2                0x0010u
#define IPA_SMMU_CB_TTBR0               0x0020u
#define IPA_SMMU_CB_TTBR1               0x0028u
#define IPA_SMMU_CB_TCR                 0x0030u
#define IPA_SMMU_CB_MAIR0               0x0038u
#define IPA_SMMU_CB_MAIR1               0x003Cu
#define IPA_SMMU_CB_FSR                 0x0058u
#define IPA_SMMU_CB_FAR_LO              0x0060u
#define IPA_SMMU_CB_FAR_HI              0x0064u
#define IPA_SMMU_CB_TLBIASID            0x0610u
#define IPA_SMMU_CB_TLBSYNC             0x07F0u
#define IPA_SMMU_CB_TLBSTATUS           0x07F4u

#define IPA_PTE_TABLE                   3ULL
#define IPA_PTE_ADDR_MASK               0x0000FFFFFFFFF000ULL
/* MAIR0 = 0xF404FF44: idx0=Normal-NC, idx1=Normal-WBWA, idx2=Device-nGnRE */
#define IPA_PTE_NORMAL_NC               (3ULL | (1ULL << 6) | (0ULL << 2) | (3ULL << 8) | (1ULL << 10) | (1ULL << 11))
#define IPA_PTE_NORMAL_WB               (3ULL | (1ULL << 6) | (1ULL << 2) | (3ULL << 8) | (1ULL << 10) | (1ULL << 11))
#define IPA_PTE_DEVICE_XN               (3ULL | (1ULL << 6) | (2ULL << 2) | (1ULL << 10) | (1ULL << 11) | (3ULL << 53))

#define IPA_SMMU_NUM_SIDS               2u
#define IPA_SMMU_MAX_PT_TABLES          32u
#define IPA_SMMU_MAX_MAPPINGS           64u
#define IPA_SMMU_PAGE_BYTES             4096u

#define IPA_CANARY_MAGIC                0xDEADBEEFu
#define IPA_CMD_WAIT_ITERS              2000u
#define IPA_GSI_CMD_WAIT_ITERS          500u

/* AP GSI channels indexed 0..3 locally */
enum ipa_ap_chan_idx {
	IPA_CHAN_CMD_TX   = 0,
	IPA_CHAN_LAN_RX   = 1,
	IPA_CHAN_MODEM_TX = 2,
	IPA_CHAN_MODEM_RX = 3,
	IPA_CHAN_AP_COUNT = 4,
};

#define IPA_LAN_RX_SLOTS                8u
#define IPA_MODEM_RX_SLOTS              32u
#define IPA_MODEM_TX_SLOTS              64u
#define IPA_TX_BULK_HI_WM               56u
#define IPA_UL_BATCH_MAX_PKTS           8u
#define IPA_UL_BATCH_ENGAGE_DEPTH       2u
#define IPA_UL_BATCH_MIN_PKT_BYTES      128u
#define IPA_POLL_EV_BUDGET              64u
#define IPA_DB_BATCH_STRIDE             16u
#define IPA_RX_CH_REFILL_STRIDE         12u
#define IPA_RX_PDP1_PREEMPT_MIN         4u
#define IPA_RX_MBUF_CACHE_CAP           64u
#define IPA_RX_MBUF_CACHE_LOW_WM        48u
#define IPA_QMAP_FC_MAX_HOLD_MS         15000ULL
#define IPA_PDP1_WAKE_IDLE_GAP_MS       500ULL
#define IPA_COALESCE_BURST_EVENTS       8u
#define IPA_COALESCE_STREAK_MIN         3u
#define IPA_COALESCE_GAP_MAX_MS         25ULL
#define IPA_COALESCE_HOLDOFF_MS         8ULL
#define IPA_COALESCE_VOLTE_GUARD_MS     2000ULL
#define IPA_GSI_IRQ_STORM_LIMIT         32u
#define IPA_GSI_IRQ_EMPTY_WINDOW_MS     100ULL
#define IPA_GSI_IRQ_COOLDOWN_MS         10000ULL
#define IPA_GSI_IRQ_MAX_RECOVERIES      3u
#define IPA_GSI_IRQ_TYPE_IEOB_BIT       (1u << 3)
#define IPA_GSI_IRQ_DATA_EV_MASK        ((1u << IPA_CHAN_LAN_RX) | \
                                         (1u << IPA_CHAN_MODEM_TX) | \
                                         (1u << IPA_CHAN_MODEM_RX))
#define IPA_GSI_IRQ_ST_DISARMED         0u
#define IPA_GSI_IRQ_ST_ARMED            1u
#define IPA_GSI_IRQ_ST_DISARMING        2u
#define IPA_PDP1_RTP_ESTABLISH_MAX_MS   50ULL
#define IPA_PDP1_RTP_ESTABLISH_STREAK   2u
#define IPA_PDP1_GAP_ACTIVE_MAX_MS      1000ULL
#define IPA_PDP1_GAP_WARN_MS            60ULL
#define IPA_PDP1_SIG_GAP_CAP_MS         60000ULL
#define IPA_QMI_MAX_BODY                384u
#define IPA_UL_FLT_MAX_RULES            32u
/* Slot index of EP 2 (AP_MODEM_TX) inside IPA_FILTERED_EP_MASK (bit 1=EP1->slot0, bit 2=EP2->slot1) */
#define IPA_EP2_FLT_SLOT_OFF            16u
/*
 * Complete SM8750 IPA v5.5 hardware filter-capable PROD endpoint bitmap (10 EPs):
 *   EP 1, 2 (AP_MODEM_TX), 3, 4, 5 (MODEM_DL_NLO_LL_TX), 6, 7, 10, 12 (MODEM_AP_TX), 15 (MODEM_DL_NLO_TX)
 *   = 0x000094FEULL -> 1 bitmap slot + 10 rule-table pointers = 88 bytes (<= 0x78 SRAM filter table size).
 */
#define IPA_FILTERED_EP_MASK            ((1ULL << 1) | \
                                         (1ULL << HAKIOS_IPA_EP_AP_MODEM_TX) | \
                                         (1ULL << 3) | \
                                         (1ULL << 4) | \
                                         (1ULL << HAKIOS_IPA_EP_MODEM_DL_NLO_LL_TX) | \
                                         (1ULL << 6) | \
                                         (1ULL << 7) | \
                                         (1ULL << 10) | \
                                         (1ULL << HAKIOS_IPA_EP_MODEM_AP_TX) | \
                                         (1ULL << HAKIOS_IPA_EP_MODEM_DL_NLO_TX))
#define IPA_FILTERED_EP_COUNT           10u
#define IPA_FILTER_TBL_BYTES            ((1u + IPA_FILTERED_EP_COUNT) * 8u)

/* ---- Static IPA v5.5 Specification Tables (Clean-Room Facts) -------------------------------- */

struct ipa_ep_spec {
	uint8_t  ee_id;
	uint8_t  ch_id;
	uint8_t  ep_id;
	uint8_t  toward_ipa;
	uint16_t tre_count;
	uint16_t ev_count;
	uint8_t  tlv_count;
	uint8_t  rsrc_grp;
	uint8_t  filter_support;
	uint8_t  seq_type;
	uint8_t  prefetch_mode;
	uint8_t  empty_lvl_thr;
};

static const struct ipa_ep_spec k_ipa_ep_specs[8] = {
	/* AP endpoints (0..3) */
	{ HAKIOS_IPA_EE_AP,    HAKIOS_IPA_CH_AP_CMD_TX,          HAKIOS_IPA_EP_AP_CMD_TX,          1u, 256u, 256u, 20u, 0u, 0u, 0x00u, 1u, 0u },
	{ HAKIOS_IPA_EE_AP,    HAKIOS_IPA_CH_AP_LAN_RX,          HAKIOS_IPA_EP_AP_LAN_RX,          0u, 256u, 256u,  9u, 0u, 0u, 0x00u, 1u, 0u },
	{ HAKIOS_IPA_EE_AP,    HAKIOS_IPA_CH_AP_MODEM_TX,        HAKIOS_IPA_EP_AP_MODEM_TX,        1u, 512u, 512u, 25u, 0u, 1u, 0x04u, 2u, 3u },
	{ HAKIOS_IPA_EE_AP,    HAKIOS_IPA_CH_AP_MODEM_RX,        HAKIOS_IPA_EP_AP_MODEM_RX,        0u, 256u, 256u,  9u, 1u, 0u, 0x00u, 2u, 3u },
	/* Modem endpoints (4..7) */
	{ HAKIOS_IPA_EE_MODEM, HAKIOS_IPA_CH_MODEM_AP_TX,        HAKIOS_IPA_EP_MODEM_AP_TX,        1u,   0u,   0u,  0u, 1u, 1u, 0x15u, 2u, 2u },
	{ HAKIOS_IPA_EE_MODEM, HAKIOS_IPA_CH_MODEM_AP_RX,        HAKIOS_IPA_EP_MODEM_AP_RX,        0u,   0u,   0u,  0u, 0u, 0u, 0x00u, 1u, 0u },
	{ HAKIOS_IPA_EE_MODEM, HAKIOS_IPA_CH_MODEM_DL_NLO_TX,    HAKIOS_IPA_EP_MODEM_DL_NLO_TX,    1u,   0u,   0u,  0u, 1u, 1u, 0x15u, 3u, 3u },
	{ HAKIOS_IPA_EE_MODEM, HAKIOS_IPA_CH_MODEM_DL_NLO_LL_TX, HAKIOS_IPA_EP_MODEM_DL_NLO_LL_TX, 1u,   0u,   0u,  0u, 4u, 1u, 0x15u, 2u, 3u },
};

/* Source resource group limits: 5 types x 8 groups [min, max] */
struct ipa_rsrc_lim {
	uint8_t lo;
	uint8_t hi;
};

static const struct ipa_rsrc_lim k_src_rsrc[5][8] = {
	/* t=0 PKT_CONTEXTS */
	{ {3, 9},   {4, 10},  {0, 0}, {0, 0}, {1, 63},  {0, 63}, {0, 0}, {0, 0} },
	/* t=1 DESCRIPTOR_LISTS */
	{ {9, 9},   {12, 12}, {0, 0}, {0, 0}, {10, 10}, {0, 0},  {0, 0}, {0, 0} },
	/* t=2 DESCRIPTOR_BUFF */
	{ {9, 9},   {24, 24}, {0, 0}, {0, 0}, {20, 20}, {0, 0},  {0, 0}, {0, 0} },
	/* t=3 HPS_DMARS */
	{ {0, 63},  {0, 63},  {0, 0}, {0, 0}, {1, 63},  {0, 63}, {0, 0}, {0, 0} },
	/* t=4 ACK_ENTRIES */
	{ {22, 22}, {16, 16}, {0, 0}, {0, 0}, {16, 16}, {0, 0},  {0, 0}, {0, 0} },
};

/* Destination resource group limits: 3 types x 8 groups [min, max] */
static const struct ipa_rsrc_lim k_dst_rsrc[3][8] = {
	/* t=0 DATA_SECTORS */
	{ {6, 6},  {5, 5},  {0, 0}, {0, 0}, {0, 0}, {0, 0}, {39, 39}, {0, 0} },
	/* t=1 DPS_DMARS */
	{ {0, 3},  {0, 3},  {0, 0}, {0, 0}, {0, 0}, {0, 0}, {0, 0},   {0, 0} },
	/* t=2 ULSO_SEGMENTS */
	{ {0, 63}, {0, 63}, {0, 0}, {0, 0}, {0, 0}, {0, 0}, {0, 0},   {0, 0} },
};

/* 25 IPA v5.5 internal SRAM regions (relative to SHARED_MEM_SIZE.MEM_BADDR) */
enum ipa_sram_id {
	SRAM_UC_EVENT_RING = 0,
	SRAM_UC_SHARED,
	SRAM_UC_INFO,
	SRAM_V4_FILTER_HASHED,
	SRAM_V4_FILTER,
	SRAM_V6_FILTER_HASHED,
	SRAM_V6_FILTER,
	SRAM_V4_ROUTE_HASHED,
	SRAM_V4_ROUTE,
	SRAM_V6_ROUTE_HASHED,
	SRAM_V6_ROUTE,
	SRAM_MODEM_HEADER,
	SRAM_AP_HEADER,
	SRAM_MODEM_PROC_CTX,
	SRAM_AP_PROC_CTX,
	SRAM_STATS_QUOTA_MODEM,
	SRAM_STATS_QUOTA_AP,
	SRAM_STATS_TETHERING,
	SRAM_AP_V4_FILTER,
	SRAM_AP_V6_FILTER,
	SRAM_STATS_FILTER_ROUTE,
	SRAM_STATS_DROP,
	SRAM_MODEM,
	SRAM_NAT_TABLE,
	SRAM_PDN_CONFIG,
	SRAM_REGION_COUNT,
};

struct ipa_sram_region {
	uint16_t offset;
	uint16_t size;
	uint8_t  canaries;
};

static const struct ipa_sram_region k_sram_regions[SRAM_REGION_COUNT] = {
	[SRAM_UC_EVENT_RING]      = { 0x0000u, 0x1000u, 0u },
	[SRAM_UC_SHARED]          = { 0x1000u, 0x0080u, 0u },
	[SRAM_UC_INFO]            = { 0x1080u, 0x0200u, 0u },
	[SRAM_V4_FILTER_HASHED]   = { 0x1288u, 0x0078u, 2u },
	[SRAM_V4_FILTER]          = { 0x1308u, 0x0078u, 2u },
	[SRAM_V6_FILTER_HASHED]   = { 0x1388u, 0x0078u, 2u },
	[SRAM_V6_FILTER]          = { 0x1408u, 0x0078u, 2u },
	[SRAM_V4_ROUTE_HASHED]    = { 0x1488u, 0x0098u, 2u },
	[SRAM_V4_ROUTE]           = { 0x1528u, 0x0098u, 2u },
	[SRAM_V6_ROUTE_HASHED]    = { 0x15C8u, 0x0098u, 2u },
	[SRAM_V6_ROUTE]           = { 0x1668u, 0x0098u, 2u },
	[SRAM_MODEM_HEADER]       = { 0x1708u, 0x0240u, 2u },
	[SRAM_AP_HEADER]          = { 0x1948u, 0x01E0u, 0u },
	[SRAM_MODEM_PROC_CTX]     = { 0x1B40u, 0x0B20u, 2u },
	[SRAM_AP_PROC_CTX]        = { 0x2660u, 0x0200u, 0u },
	[SRAM_STATS_QUOTA_MODEM]  = { 0x2868u, 0x0060u, 2u },
	[SRAM_STATS_QUOTA_AP]     = { 0x28C8u, 0x0048u, 0u },
	[SRAM_STATS_TETHERING]    = { 0x2910u, 0x03C0u, 0u },
	/* AP filter regions overlap TETHERING when unused on SM8750: never place canaries at 0x29B0 */
	[SRAM_AP_V4_FILTER]       = { 0x29B8u, 0x0188u, 0u },
	[SRAM_AP_V6_FILTER]       = { 0x2B40u, 0x0228u, 0u },
	/* Zero gap after SRAM_STATS_TETHERING (0x2910..0x2CD0): no canaries before 0x2CD0 */
	[SRAM_STATS_FILTER_ROUTE] = { 0x2CD0u, 0x0C40u, 0u },
	[SRAM_STATS_DROP]         = { 0x3910u, 0x0020u, 0u },
	[SRAM_MODEM]              = { 0x3938u, 0x0D48u, 2u },
	[SRAM_NAT_TABLE]          = { 0x4680u, 0x0900u, 0u },
	[SRAM_PDN_CONFIG]         = { 0x4F88u, 0x0050u, 2u },
};

/* ---- Runtime Driver Context ----------------------------------------------------------------- */

struct ipa_dma_mem {
	void     *va;
	uint64_t  pa;
	uint32_t  iova;
	uint32_t  size;
};

struct ipa_smmu_pt {
	uint32_t level;
	uint32_t key;
	void    *va;
	uint64_t pa;
};

struct ipa_smmu_map_rec {
	uint32_t iova;
	uint32_t size;
	bool     used;
};

struct ipa_gsi_chan {
	uint8_t  ch_id;
	uint8_t  ep_id;
	uint8_t  ev_id;
	uint8_t  toward_ipa;
	uint16_t tre_count;
	uint16_t ev_count;
	uint16_t tre_wp;
	uint16_t tre_rp;
	uint16_t ev_rp;
	bool     allocated;
	bool     started;
	struct ipa_dma_mem tre_ring;
	struct ipa_dma_mem ev_ring;
};

struct ipa_pdp_ctx {
	uint8_t  mux_id;
	bool     v4_up;
	bool     v6_up;
	bool     congested;
	uint64_t congested_since_ms;
	uint32_t mtu;
#ifndef HAKIOS_IPA_HOST_TEST
	ifnet_t  ifp;
#endif
};

struct ipa_driver_ctx {
	bool initialized;
	bool ops_ready;
	struct hakios_ipa_ops ops;
	void *ops_ctx;

	enum hakios_ipa_state state;
	enum hakios_qmap_mode qmap_mode;
	bool ul_csum;
	bool dl_csum;
	bool rpmh_active;
	bool pas_loaded;
	bool uc_ready;
	bool smp2p_ready;
	bool wan_chans_up;
	bool tx_quiescing;

	/* Hardware capabilities discovered at runtime */
	uint32_t sram_baddr;
	uint32_t sram_size;
	uint32_t gsi_num_ch;
	uint32_t gsi_num_ev;

	/* SMMU state (SIDs 0x4a0 and 0x4a2 bound to one Stage-1 CB) */
	bool smmu_ready;
	bool smmu_owned;
	uint32_t smmu_page;
	uint32_t smmu_pages;
	uint32_t smmu_cb;
	uint32_t smmu_smr[IPA_SMMU_NUM_SIDS];
	uint32_t smmu_pt_count;
	uint32_t smmu_mapped_pages;
	uint32_t iova_cursor;
	struct ipa_smmu_pt smmu_pts[IPA_SMMU_MAX_PT_TABLES];
	struct ipa_smmu_map_rec smmu_maps[IPA_SMMU_MAX_MAPPINGS];

	/* Q6 SMEM item 497 (0xD800 B, mapped 1:1 into IPA SMMU CB + 0x800 B peripheral stats header) */
	void    *q6_smem_va;
	uint64_t q6_smem_pa;
	uint32_t q6_smem_size;
	bool     q6_smem_mapped;

	/* GSI channels & DMA pools */
	struct ipa_gsi_chan chans[IPA_CHAN_AP_COUNT];
	struct ipa_dma_mem zero_page;
	struct ipa_dma_mem cmd_buf;
	struct ipa_dma_mem flt_tbl_buf;
	struct ipa_dma_mem rt_tbl_buf;
	struct ipa_dma_mem ul_flt_v4_buf[2];
	struct ipa_dma_mem ul_flt_v6_buf[2];
	struct ipa_dma_mem lan_rx_pool;
	struct ipa_dma_mem modem_rx_pool;
	struct ipa_dma_mem modem_tx_pool;
	uint8_t  tx_slot_busy[IPA_MODEM_TX_SLOTS];
	uint16_t tx_slot_cursor;
	uint32_t tx_slots_in_use;
	uint8_t  ul_flt_v4_active;
	uint8_t  ul_flt_v6_active;
	uint32_t ul_flt_v4_cnt;
	uint32_t ul_flt_v6_cnt;

	/* QMI IPA (svc=49) session state */
	bool     mpss_qmi_online;
	uint32_t mpss_qmi_node;
	uint32_t mpss_qmi_port;
	bool     modem_ind_subscribed;
	uint32_t modem_ind_node;
	uint32_t modem_ind_port;
	bool     modem_init_sent;
	bool     modem_init_acked;
	bool     modem_init_pending;
	bool     modem_init_skip_uc;
	bool     modem_drv_complete;
	bool     init_complete_ind_sent;
	uint16_t qmi_txn_seq;

	/* Data plane callbacks & PDP interfaces */
	hakios_ipa_rx_fn rx_cb;
	void *rx_ctx;
	struct ipa_pdp_ctx pdp[HAKIOS_IPA_PDP_MAX];

	/* Pure-integer telemetry */
	struct hakios_ipa_stats stats;
	uint32_t hw_err_log_cnt;
	uint32_t rx_drop_log_cnt;
	uint32_t pdp1_tx_log_cnt;
	uint32_t pdp1_rx_log_cnt;
	uint64_t pdp1_rx_last_ms;
	uint64_t pdp1_tx_last_ms;
	uint64_t gsi_irq_last_fire_ms;

	/* Lockless GICv3 GSI SPI 432 (INTID 464) 3-state arm/disarm & storm-guard state */
	uint32_t gsi_irq_attached;
	uint32_t gsi_irq_state;          /* IPA_GSI_IRQ_ST_DISARMED / ARMED / DISARMING */
	uint32_t gsi_irq_in_isr;         /* >0 while hard-IRQ top-half is executing */
	uint32_t gsi_irq_fired;
	uint32_t gsi_irq_storm;
	uint32_t gsi_irq_hard_cnt;
	uint32_t gsi_irq_spurious_streak;
	uint32_t gsi_irq_spurious_cnt;
	uint32_t gsi_irq_unarmed_streak;
	uint32_t gsi_irq_unarmed_cnt;
	uint32_t gsi_irq_recover_cnt;
	uint64_t gsi_irq_empty_last_ms;
	uint64_t gsi_irq_storm_ts_ms;
	bool     gsi_irq_storm_logged;

	/* Wave 6: VoLTE-safe adaptive bulk IRQ coalescing, doorbell batching & RX mbuf cache */
	uint32_t gsi_irq_coalesce_en;
	uint32_t gsi_irq_coalesce_streak;
	uint64_t gsi_irq_coalesce_last_ms;
	uint64_t gsi_irq_coalesce_until_ms;
	uint32_t gsi_irq_coalesce_skips;
	uint32_t db_batched_saved;
	uint32_t tx_enobufs_wakes;
	uint32_t rx_mbuf_cache_hits;
	uint32_t rx_mbuf_cache_misses;
	uint32_t rx_mbuf_cache_cnt;
	uint32_t rx_mbuf_refill_ops;
	/* Wave 7: QMAPv5 batch ifnet_input_extended, QMAP flow-control backpressure & dark VoLTE wake latency */
	uint32_t rx_batch_submits;
	uint32_t rx_batch_multi;
	uint32_t rx_batch_max_pkts;
	uint32_t tx_fc_disable_rx;
	uint32_t tx_fc_enable_rx;
	uint32_t tx_fc_drops;
	uint32_t tx_fc_watchdog_clears;
	uint32_t tx_wm_throttles;
	uint32_t pdp1_wake_cnt;
	uint32_t pdp1_wake_sig_cnt;
	uint32_t pdp1_wake_irq_cnt;
	uint32_t pdp1_wake_lat_last_ms;
	uint32_t pdp1_wake_lat_max_ms;
	uint32_t pdp1_wake_log_cnt;
	/* Wave 8: hardware-safe pdp_ip0 multi-TRE UL CH_DOORBELL batching (VoLTE pdp_ip1 zero-batch) */
	uint32_t tx_ul_batch_en;
	uint32_t tx_ul_pending_tres;
	uint32_t tx_ul_batches;
	uint32_t tx_ul_db_saved;
	uint32_t tx_ul_max_batch;
	uint32_t tx_ul_volte_imm;
	/* Wave 9 (v58-wave18): active VoLTE RTP vs idle IMS SIP gap separation & priority-first pdp1 flush */
	uint64_t pdp1_rtp_last_ms;
	uint64_t pdp1_sig_last_ms;
	uint32_t pdp1_rtp_streak;
	bool     pdp1_rtp_active;
	uint32_t pdp1_rtp_rx_pkts;
	uint32_t pdp1_sig_rx_pkts;
	uint32_t pdp1_sig_max_gap_ms;
	uint32_t pdp1_rx_imm_flushes;
	/* Wave 20: GSI late-IEOB re-drain recovery & per-cause RX drop diagnostics */
	uint32_t gsi_irq_redrain_hits;
	uint32_t rx_drop_pdp_down;
	uint32_t rx_drop_qmap;
	uint32_t rx_drop_bad_ev;
	uint32_t rx_drop_mbuf;
	/* Wave 23: high-bandwidth 5G UL inline TX reclaim & mixed 5G DL VoLTE pdp1 preemption */
	uint32_t tx_ul_reclaim_inline;
	uint32_t rx_pdp1_preempts;
#ifdef HAKIOS_IPA_HOST_TEST
	void    *rx_mbuf_cache[IPA_RX_MBUF_CACHE_CAP];
#else
	mbuf_t   rx_mbuf_cache[IPA_RX_MBUF_CACHE_CAP];
#endif

	/* Dedicated scratch buffers: tx_scratch for ifnet_output, ctrl_tx_scratch for QMAP ctrl ACK */
	uint8_t tx_scratch[HAKIOS_IPA_TX_BUF_SIZE];
	uint8_t ctrl_tx_scratch[HAKIOS_IPA_TX_BUF_SIZE];
	uint8_t qmi_rsp_scratch[640];

#ifndef HAKIOS_IPA_HOST_TEST
	vm_offset_t mmio_gsi;
	vm_offset_t mmio_reg;
	vm_offset_t mmio_sram;
	vm_offset_t mmio_smmu;
	bool        ifnet_plumbers_ok;
	bool        ifnet_attached;
#endif
};

static struct ipa_driver_ctx g_ipa;

/* Lockless Proxy-DAD callback (strictly invoked outside g_ipa_tx_lock / g_ipa_rx_lock). */
static hakios_ipa_ipv6_dad_fn g_ipa_ipv6_dad_cb;
static void                  *g_ipa_ipv6_dad_ctx;

/* Lockless TX wakeup callback (strictly invoked outside g_ipa_tx_lock / g_ipa_rx_lock). */
static hakios_ipa_wake_fn     g_ipa_tx_wake_cb;
static void                  *g_ipa_tx_wake_ctx;

/* Lockless GSI hard-IRQ RX wakeup callback (strictly IRQ-safe, zero locks/sleep). */
static hakios_ipa_wake_fn     g_ipa_rx_irq_wake_cb;
static void                  *g_ipa_rx_irq_wake_ctx;

static inline void
ipa_notify_tx_wake_unlocked(void)
{
	hakios_ipa_wake_fn cb = __atomic_load_n(&g_ipa_tx_wake_cb, __ATOMIC_ACQUIRE);
	if (cb != NULL) {
		void *ctx = __atomic_load_n(&g_ipa_tx_wake_ctx, __ATOMIC_ACQUIRE);
		cb(ctx);
	}
}

static inline void
ipa_notify_rx_irq_wake_unlocked(void)
{
	hakios_ipa_wake_fn cb = __atomic_load_n(&g_ipa_rx_irq_wake_cb, __ATOMIC_ACQUIRE);
	if (cb != NULL) {
		void *ctx = __atomic_load_n(&g_ipa_rx_irq_wake_ctx, __ATOMIC_ACQUIRE);
		cb(ctx);
	}
}

/*
 * Lock hierarchy (strictly enforced to prevent deadlocks and SSR/teardown UAF):
 *   g_ipa_rx_lock -> g_ipa_tx_lock
 * Neither lock is ever held across redwood_smmu_lock, DMA/MMIO teardown, or XNU ifnet_* calls.
 */
#ifdef HAKIOS_IPA_HOST_TEST
static pthread_mutex_t g_ipa_rx_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_ipa_tx_lock = PTHREAD_MUTEX_INITIALIZER;
static __thread int    g_ipa_rx_lock_held;
static __thread int    g_ipa_tx_lock_held;

static inline void
ipa_rx_lock(void)
{
	(void)pthread_mutex_lock(&g_ipa_rx_lock);
	g_ipa_rx_lock_held++;
}

static inline void
ipa_rx_unlock(void)
{
	g_ipa_rx_lock_held--;
	(void)pthread_mutex_unlock(&g_ipa_rx_lock);
}

static inline void
ipa_tx_lock(void)
{
	(void)pthread_mutex_lock(&g_ipa_tx_lock);
	g_ipa_tx_lock_held++;
}

static inline void
ipa_tx_unlock(void)
{
	g_ipa_tx_lock_held--;
	(void)pthread_mutex_unlock(&g_ipa_tx_lock);
}
#else
static LCK_GRP_DECLARE(g_ipa_lck_grp, "hakios-ipa-v55");
static LCK_MTX_DECLARE(g_ipa_rx_lock, &g_ipa_lck_grp);
static LCK_MTX_DECLARE(g_ipa_tx_lock, &g_ipa_lck_grp);

static inline void
ipa_rx_lock(void)
{
	lck_mtx_lock(&g_ipa_rx_lock);
}

static inline void
ipa_rx_unlock(void)
{
	lck_mtx_unlock(&g_ipa_rx_lock);
}

static inline void
ipa_tx_lock(void)
{
	lck_mtx_lock(&g_ipa_tx_lock);
}

static inline void
ipa_tx_unlock(void)
{
	lck_mtx_unlock(&g_ipa_tx_lock);
}
#endif

/* ---- Low-Level Helpers & Little/Big-Endian Accessors ---------------------------------------- */

static uint16_t
rd_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t
rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	    ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint16_t
rd_be16(const uint8_t *p)
{
	return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
}

static void
wr_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xFFu);
	p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void
wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xFFu);
	p[1] = (uint8_t)((v >> 8) & 0xFFu);
	p[2] = (uint8_t)((v >> 16) & 0xFFu);
	p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void ipa_rx_mbuf_cache_refill_unlocked(bool force_full);
static void ipa_rx_mbuf_cache_drain_unlocked(void);

static void
wr_le64(uint8_t *p, uint64_t v)
{
	wr_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
	wr_le32(p + 4u, (uint32_t)(v >> 32));
}

static void
wr_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)((v >> 8) & 0xFFu);
	p[1] = (uint8_t)(v & 0xFFu);
}

static uint32_t
ipa_rd32(enum hakios_ipa_mmio_space sp, uint32_t off)
{
	if (g_ipa.ops.mmio_rd32 != NULL) {
		return g_ipa.ops.mmio_rd32(g_ipa.ops_ctx, sp, off);
	}
	return 0xFFFFFFFFu;
}

static void
ipa_wr32(enum hakios_ipa_mmio_space sp, uint32_t off, uint32_t val)
{
	if (g_ipa.ops.mmio_wr32 != NULL) {
		g_ipa.ops.mmio_wr32(g_ipa.ops_ctx, sp, off, val);
	}
}

static void
ipa_udelay(uint32_t usec)
{
	if (g_ipa.ops.udelay != NULL) {
		g_ipa.ops.udelay(g_ipa.ops_ctx, usec);
	}
}

static void
ipa_log(const char *msg)
{
	if (g_ipa.ops.log_fn != NULL) {
		g_ipa.ops.log_fn(g_ipa.ops_ctx, msg);
	}
}

static void
ipa_dma_sync(void *va, size_t sz, bool to_dev)
{
	if (g_ipa.ops.dma_sync != NULL && va != NULL && sz > 0u) {
		g_ipa.ops.dma_sync(g_ipa.ops_ctx, va, sz, to_dev);
	}
}

static uint64_t
ipa_now_ms(void)
{
	if (g_ipa.ops.now_ms != NULL) {
		return g_ipa.ops.now_ms(g_ipa.ops_ctx);
	}
	return 0ULL;
}

static inline bool
ipa_volte_pdp1_active_now(uint64_t now)
{
	if (now == 0ULL) {
		return false;
	}
	uint64_t last_rx = __atomic_load_n(&g_ipa.pdp1_rx_last_ms, __ATOMIC_ACQUIRE);
	uint64_t last_tx = __atomic_load_n(&g_ipa.pdp1_tx_last_ms, __ATOMIC_ACQUIRE);
	uint64_t last = (last_rx >= last_tx) ? last_rx : last_tx;
	return (last != 0ULL && now >= last && (now - last) < IPA_COALESCE_VOLTE_GUARD_MS);
}

/*
 * Wave 7 QMAP Flow-Control & VoLTE-active TX watermark backpressure (requires g_ipa_tx_lock held):
 *   1. Per-PDP QMAP FLOW_DISABLE congestion gate with 15 s watchdog auto-unwedge (prevents
 *      permanent TX wedge if MPSS drops a FLOW_ENABLE frame across SSR/races).
 *   2. Dynamic VoLTE TX headroom: when pdp_ip1 (mux_id=2) is active within 2 s, reserve 8 of 64
 *      TX DMA slots (IPA_TX_BULK_HI_WM=56) for VoLTE SIP/RTP & QMAP control ACKs so 5G bulk
 *      uploads on pdp_ip0 never starve voice frames.
 */
static inline int
ipa_pdp_check_tx_backpressure_locked(uint8_t mux_id)
{
	struct ipa_pdp_ctx *pdp = &g_ipa.pdp[mux_id - 1u];
	uint64_t now = ipa_now_ms();
	if (pdp->congested) {
		if (pdp->congested_since_ms != 0ULL && now >= pdp->congested_since_ms &&
		    (now - pdp->congested_since_ms) >= IPA_QMAP_FC_MAX_HOLD_MS) {
			pdp->congested = false;
			pdp->congested_since_ms = 0ULL;
			__atomic_fetch_add(&g_ipa.tx_fc_watchdog_clears, 1u, __ATOMIC_RELAXED);
		} else {
			__atomic_fetch_add(&g_ipa.tx_fc_drops, 1u, __ATOMIC_RELAXED);
			g_ipa.stats.tx_drops++;
			return ENOBUFS;
		}
	}
	if (mux_id != 2u && g_ipa.tx_slots_in_use >= IPA_TX_BULK_HI_WM &&
	    ipa_volte_pdp1_active_now(now)) {
		__atomic_fetch_add(&g_ipa.tx_wm_throttles, 1u, __ATOMIC_RELAXED);
		g_ipa.stats.tx_drops++;
		return ENOBUFS;
	}
	return 0;
}

/* ---- Default XNU-12377 Platform Backend ----------------------------------------------------- */

#ifndef HAKIOS_IPA_HOST_TEST

static void
xnu_cache_civac(const void *ptr, size_t len)
{
	uintptr_t start = (uintptr_t)ptr & ~(uintptr_t)63u;
	uintptr_t end = ((uintptr_t)ptr + len + 63u) & ~(uintptr_t)63u;

	__asm__ volatile ("dsb ishst" ::: "memory");
	for (uintptr_t a = start; a < end; a += 64u) {
		__asm__ volatile ("dc civac, %0" :: "r"(a) : "memory");
	}
	__asm__ volatile ("dsb sy" ::: "memory");
}

static vm_offset_t
xnu_space_base(enum hakios_ipa_mmio_space sp, uint32_t off)
{
	switch (sp) {
	case HAKIOS_IPA_SPACE_GSI:
		return (g_ipa.mmio_gsi != 0 && off + 4u <= HAKIOS_IPA_GSI_SIZE) ? g_ipa.mmio_gsi : 0;
	case HAKIOS_IPA_SPACE_REG:
		return (g_ipa.mmio_reg != 0 && off + 4u <= HAKIOS_IPA_REG_SIZE) ? g_ipa.mmio_reg : 0;
	case HAKIOS_IPA_SPACE_SRAM:
		return (g_ipa.mmio_sram != 0 && off + 4u <= HAKIOS_IPA_SRAM_SIZE) ? g_ipa.mmio_sram : 0;
	case HAKIOS_IPA_SPACE_SMMU:
		return (g_ipa.mmio_smmu != 0 && off + 4u <= HAKIOS_IPA_SMMU_SIZE) ? g_ipa.mmio_smmu : 0;
	default:
		return 0;
	}
}

static uint32_t
xnu_mmio_rd32(__unused void *ctx, enum hakios_ipa_mmio_space sp, uint32_t off)
{
	vm_offset_t base = xnu_space_base(sp, off);

	if (base == 0) {
		return 0xFFFFFFFFu;
	}
	uint32_t v = *(volatile uint32_t *)(base + off);
	__asm__ volatile ("dsb ld" ::: "memory");
	return v;
}

static void
xnu_mmio_wr32(__unused void *ctx, enum hakios_ipa_mmio_space sp, uint32_t off, uint32_t val)
{
	vm_offset_t base = xnu_space_base(sp, off);

	if (base == 0) {
		return;
	}
	__asm__ volatile ("dsb st" ::: "memory");
	*(volatile uint32_t *)(base + off) = val;
	__asm__ volatile ("dsb sy" ::: "memory");
}

static void
xnu_smmu_lock(__unused void *ctx)
{
	lck_mtx_lock(&redwood_smmu_lock);
}

static void
xnu_smmu_unlock(__unused void *ctx)
{
	lck_mtx_unlock(&redwood_smmu_lock);
}

static int
xnu_dma_alloc(__unused void *ctx, size_t size, size_t align, void **va_out, uint64_t *pa_out)
{
	size_t alloc_sz = (size + (size_t)PAGE_MASK) & ~(size_t)PAGE_MASK;
	vm_offset_t kva = 0;

	(void)align;
	if (alloc_sz == 0 || va_out == NULL || pa_out == NULL) {
		return EINVAL;
	}
	if (kmem_alloc(kernel_map, &kva, alloc_sz, KMA_KOBJECT | KMA_ZERO | KMA_DATA,
	    VM_KERN_MEMORY_BSD) != KERN_SUCCESS) {
		return ENOMEM;
	}
	xnu_cache_civac((const void *)kva, alloc_sz);
	uint64_t pa = kvtophys(kva);
	if (pa == 0 || (pa & 0xFFFULL) != 0) {
		kmem_free(kernel_map, kva, alloc_sz);
		return EIO;
	}
	*va_out = (void *)kva;
	*pa_out = pa;
	return 0;
}

static void
xnu_dma_free(__unused void *ctx, void *va, __unused uint64_t pa, size_t size)
{
	size_t alloc_sz = (size + (size_t)PAGE_MASK) & ~(size_t)PAGE_MASK;

	if (va != NULL && alloc_sz > 0) {
		kmem_free(kernel_map, (vm_offset_t)va, alloc_sz);
	}
}

static void
xnu_dma_sync(__unused void *ctx, void *va, size_t size, __unused bool to_dev)
{
	if (va != NULL && size > 0) {
		xnu_cache_civac(va, size);
	}
}

static void
xnu_udelay(__unused void *ctx, uint32_t usec)
{
	if (usec >= 1000u) {
		delay_for_interval(usec / 1000u, NSEC_PER_MSEC);
	} else if (usec > 0u) {
		delay(usec);
	}
}

static void
xnu_log(__unused void *ctx, const char *msg)
{
	redwood_tl("ipa-v55: %s\n", msg);
}

static uint64_t
xnu_now_ms(__unused void *ctx)
{
	uint64_t up = 0ULL, ns = 0ULL;

	clock_get_uptime(&up);
	absolutetime_to_nanoseconds(up, &ns);
	return ns / 1000000ULL;
}

static int
xnu_gsi_irq_attach(__unused void *ctx, uint32_t intid, bool edge,
    void (*handler)(void *hctx, uint32_t intid), void *hctx)
{
	uint32_t bb_ipa_irq = 1u;

	(void)PE_parse_boot_argn("bb_ipa_irq", &bb_ipa_irq, sizeof(bb_ipa_irq));
	if (bb_ipa_irq == 0u) {
		return ENOTSUP;
	}
	if (gic_v3_spi_attach == NULL || gic_v3_spi_detach == NULL ||
	    gic_v3_spi_mask == NULL || gic_v3_spi_unmask == NULL) {
		return ENOTSUP;
	}
	kern_return_t kr = gic_v3_spi_attach(intid, edge, handler, hctx);
	if (kr != KERN_SUCCESS) {
		return (kr == KERN_NAME_EXISTS) ? EBUSY : EIO;
	}
	/* Always start masked; arm/unmask only right before mpss_m1_run sleeps in DATA_READY */
	gic_v3_spi_mask(intid);
	return 0;
}

static void
xnu_gsi_irq_detach(__unused void *ctx, uint32_t intid)
{
	if (gic_v3_spi_mask != NULL) {
		gic_v3_spi_mask(intid);
	}
	if (gic_v3_spi_detach != NULL) {
		gic_v3_spi_detach(intid);
	}
}

static void
xnu_gsi_irq_mask(__unused void *ctx, uint32_t intid)
{
	if (gic_v3_spi_mask != NULL) {
		gic_v3_spi_mask(intid);
	}
}

static void
xnu_gsi_irq_unmask(__unused void *ctx, uint32_t intid)
{
	if (gic_v3_spi_unmask != NULL) {
		gic_v3_spi_unmask(intid);
	}
}

static bool
xnu_map_mmio(void)
{
	if (g_ipa.mmio_gsi == 0) {
		g_ipa.mmio_gsi = ml_io_map((vm_offset_t)HAKIOS_IPA_GSI_PHYS, HAKIOS_IPA_GSI_SIZE);
	}
	if (g_ipa.mmio_reg == 0) {
		g_ipa.mmio_reg = ml_io_map((vm_offset_t)HAKIOS_IPA_REG_PHYS, HAKIOS_IPA_REG_SIZE);
	}
	if (g_ipa.mmio_sram == 0) {
		g_ipa.mmio_sram = ml_io_map((vm_offset_t)HAKIOS_IPA_SRAM_PHYS, HAKIOS_IPA_SRAM_SIZE);
	}
	if (g_ipa.mmio_smmu == 0) {
		g_ipa.mmio_smmu = ml_io_map((vm_offset_t)HAKIOS_IPA_SMMU_PHYS, HAKIOS_IPA_SMMU_SIZE);
	}
	return g_ipa.mmio_gsi != 0 && g_ipa.mmio_reg != 0 &&
	    g_ipa.mmio_sram != 0 && g_ipa.mmio_smmu != 0;
}

#endif /* !HAKIOS_IPA_HOST_TEST */

/* ---- SM8750 Apps SMMU Stage-1 CB & 3-Level Page Table Manager ------------------------------- */

static bool
ipa_smmu_tlb_sync(void)
{
	if (!g_ipa.smmu_ready) {
		return false;
	}
	uint32_t cb_off = (g_ipa.smmu_pages + g_ipa.smmu_cb) * g_ipa.smmu_page;

	ipa_wr32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_TLBIASID, g_ipa.smmu_cb);
	ipa_wr32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_TLBSYNC, 1u);
	for (uint32_t i = 0; i < 2000u; i++) {
		if ((ipa_rd32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_TLBSTATUS) & 1u) == 0u) {
			return true;
		}
		ipa_udelay(2u);
	}
	return false;
}

static uint64_t *
ipa_smmu_get_table(uint32_t level, uint32_t key, uint64_t *pa_out)
{
	for (uint32_t i = 0; i < g_ipa.smmu_pt_count; i++) {
		if (g_ipa.smmu_pts[i].level == level && g_ipa.smmu_pts[i].key == key) {
			if (pa_out != NULL) {
				*pa_out = g_ipa.smmu_pts[i].pa;
			}
			return (uint64_t *)g_ipa.smmu_pts[i].va;
		}
	}
	if (g_ipa.smmu_pt_count >= IPA_SMMU_MAX_PT_TABLES || g_ipa.ops.dma_alloc == NULL) {
		return NULL;
	}
	void *va = NULL;
	uint64_t pa = 0;
	if (g_ipa.ops.dma_alloc(g_ipa.ops_ctx, IPA_SMMU_PAGE_BYTES, IPA_SMMU_PAGE_BYTES,
	    &va, &pa) != 0 || va == NULL || pa == 0 || (pa & 0xFFFULL) != 0) {
		if (va != NULL && g_ipa.ops.dma_free != NULL) {
			g_ipa.ops.dma_free(g_ipa.ops_ctx, va, pa, IPA_SMMU_PAGE_BYTES);
		}
		return NULL;
	}
	memset(va, 0, IPA_SMMU_PAGE_BYTES);
	ipa_dma_sync(va, IPA_SMMU_PAGE_BYTES, true);

	struct ipa_smmu_pt *e = &g_ipa.smmu_pts[g_ipa.smmu_pt_count++];
	e->level = level;
	e->key = key;
	e->va = va;
	e->pa = pa;
	if (pa_out != NULL) {
		*pa_out = pa;
	}
	return (uint64_t *)va;
}

static bool
ipa_smmu_map_page(uint32_t iova, uint64_t pa, uint64_t attrs)
{
	uint32_t idx1 = (iova >> 30) & 0x1FFu;
	uint32_t idx2 = (iova >> 21) & 0x1FFu;
	uint32_t idx3 = (iova >> 12) & 0x1FFu;
	uint32_t key2 = (idx1 << 9) | idx2;
	uint64_t l2_pa = 0, l3_pa = 0;

	if ((iova & 0xFFFu) != 0 || pa == 0 || (pa & 0xFFFULL) != 0) {
		return false;
	}
	uint64_t *p1 = ipa_smmu_get_table(0u, 0u, NULL);
	uint64_t *p2 = ipa_smmu_get_table(1u, idx1, &l2_pa);
	uint64_t *p3 = ipa_smmu_get_table(2u, key2, &l3_pa);
	if (p1 == NULL || p2 == NULL || p3 == NULL) {
		return false;
	}
	if (p1[idx1] == 0ULL) {
		p1[idx1] = (l2_pa & IPA_PTE_ADDR_MASK) | IPA_PTE_TABLE;
		ipa_dma_sync(&p1[idx1], sizeof(uint64_t), true);
	}
	if (p2[idx2] == 0ULL) {
		p2[idx2] = (l3_pa & IPA_PTE_ADDR_MASK) | IPA_PTE_TABLE;
		ipa_dma_sync(&p2[idx2], sizeof(uint64_t), true);
	}
	if (p3[idx3] == 0ULL) {
		__atomic_fetch_add(&g_ipa.smmu_mapped_pages, 1u, __ATOMIC_RELAXED);
	}
	p3[idx3] = (pa & IPA_PTE_ADDR_MASK) | attrs;
	ipa_dma_sync(&p3[idx3], sizeof(uint64_t), true);
	return true;
}

static void
ipa_smmu_unmap_page(uint32_t iova)
{
	uint32_t idx1 = (iova >> 30) & 0x1FFu;
	uint32_t idx2 = (iova >> 21) & 0x1FFu;
	uint32_t idx3 = (iova >> 12) & 0x1FFu;
	uint32_t key2 = (idx1 << 9) | idx2;

	for (uint32_t i = 0; i < g_ipa.smmu_pt_count; i++) {
		if (g_ipa.smmu_pts[i].level == 2u && g_ipa.smmu_pts[i].key == key2) {
			uint64_t *p3 = (uint64_t *)g_ipa.smmu_pts[i].va;
			if (p3[idx3] != 0ULL) {
				p3[idx3] = 0ULL;
				ipa_dma_sync(&p3[idx3], sizeof(uint64_t), true);
				uint32_t prev_pg = __atomic_load_n(&g_ipa.smmu_mapped_pages, __ATOMIC_RELAXED);
				if (prev_pg > 0u) {
					__atomic_store_n(&g_ipa.smmu_mapped_pages, prev_pg - 1u, __ATOMIC_RELAXED);
				}
			}
			return;
		}
	}
}

uint64_t
hakios_ipa_smmu_lookup_pa(uint32_t iova)
{
	uint32_t idx1 = (iova >> 30) & 0x1FFu;
	uint32_t idx2 = (iova >> 21) & 0x1FFu;
	uint32_t idx3 = (iova >> 12) & 0x1FFu;
	uint32_t key2 = (idx1 << 9) | idx2;

	for (uint32_t i = 0; i < g_ipa.smmu_pt_count; i++) {
		if (g_ipa.smmu_pts[i].level == 2u && g_ipa.smmu_pts[i].key == key2) {
			uint64_t pte = ((const uint64_t *)g_ipa.smmu_pts[i].va)[idx3];
			if ((pte & 3ULL) != 3ULL) {
				return 0ULL;
			}
			return (pte & IPA_PTE_ADDR_MASK) | (uint64_t)(iova & 0xFFFu);
		}
	}
	return 0ULL;
}

static uint32_t
ipa_iova_alloc(uint32_t size, uint32_t align)
{
	uint32_t aligned_sz = (size + IPA_SMMU_PAGE_BYTES - 1u) & ~(IPA_SMMU_PAGE_BYTES - 1u);
	uint32_t a = (align > IPA_SMMU_PAGE_BYTES) ? align : IPA_SMMU_PAGE_BYTES;

	if (aligned_sz == 0u || (a & (a - 1u)) != 0u) {
		return 0u;
	}
	if (g_ipa.iova_cursor < HAKIOS_IPA_IOVA_BASE) {
		g_ipa.iova_cursor = HAKIOS_IPA_IOVA_BASE;
	}
	uint32_t cand = (g_ipa.iova_cursor + a - 1u) & ~(a - 1u);
	if (cand < g_ipa.iova_cursor || cand > HAKIOS_IPA_IOVA_END ||
	    aligned_sz > HAKIOS_IPA_IOVA_END - cand) {
		return 0u;
	}
	for (uint32_t i = 0; i < IPA_SMMU_MAX_MAPPINGS; i++) {
		if (!g_ipa.smmu_maps[i].used) {
			g_ipa.smmu_maps[i].iova = cand;
			g_ipa.smmu_maps[i].size = aligned_sz;
			g_ipa.smmu_maps[i].used = true;
			g_ipa.iova_cursor = cand + aligned_sz;
			return cand;
		}
	}
	return 0u;
}

static void
ipa_iova_release(uint32_t iova, uint32_t size)
{
	for (uint32_t off = 0; off < size; off += IPA_SMMU_PAGE_BYTES) {
		ipa_smmu_unmap_page(iova + off);
	}
	for (uint32_t i = 0; i < IPA_SMMU_MAX_MAPPINGS; i++) {
		if (g_ipa.smmu_maps[i].used && g_ipa.smmu_maps[i].iova == iova) {
			g_ipa.smmu_maps[i].used = false;
			break;
		}
	}
	if (g_ipa.smmu_ready) {
		(void)ipa_smmu_tlb_sync();
	}
}

static int
ipa_dma_alloc_mapped(struct ipa_dma_mem *m, uint32_t size, uint32_t align)
{
	uint32_t aligned_sz = (size + IPA_SMMU_PAGE_BYTES - 1u) & ~(IPA_SMMU_PAGE_BYTES - 1u);

	if (m == NULL || aligned_sz == 0u || g_ipa.ops.dma_alloc == NULL) {
		return EINVAL;
	}
	memset(m, 0, sizeof(*m));
	uint32_t iova = ipa_iova_alloc(aligned_sz, align);
	if (iova == 0u) {
		return ENOMEM;
	}
	void *va = NULL;
	uint64_t pa = 0;
	int rc = g_ipa.ops.dma_alloc(g_ipa.ops_ctx, aligned_sz,
	    align > IPA_SMMU_PAGE_BYTES ? align : IPA_SMMU_PAGE_BYTES, &va, &pa);
	if (rc != 0 || va == NULL || pa == 0) {
		ipa_iova_release(iova, aligned_sz);
		return (rc != 0) ? rc : ENOMEM;
	}
	memset(va, 0, aligned_sz);
	ipa_dma_sync(va, aligned_sz, true);

	for (uint32_t off = 0; off < aligned_sz; off += IPA_SMMU_PAGE_BYTES) {
		uint64_t page_pa = pa + off;
#ifndef HAKIOS_IPA_HOST_TEST
		page_pa = kvtophys((vm_offset_t)((uint8_t *)va + off));
#endif
		if (!ipa_smmu_map_page(iova + off, page_pa, IPA_PTE_NORMAL_WB)) {
			ipa_iova_release(iova, off);
			if (g_ipa.ops.dma_free != NULL) {
				g_ipa.ops.dma_free(g_ipa.ops_ctx, va, pa, aligned_sz);
			}
			return ENOMEM;
		}
	}
	if (g_ipa.smmu_ready) {
		(void)ipa_smmu_tlb_sync();
	}
	m->va = va;
	m->pa = pa;
	m->iova = iova;
	m->size = aligned_sz;
	return 0;
}

static void
ipa_dma_free_mapped(struct ipa_dma_mem *m)
{
	if (m == NULL || m->va == NULL || m->size == 0u) {
		return;
	}
	if (m->iova != 0u) {
		ipa_iova_release(m->iova, m->size);
	}
	if (g_ipa.ops.dma_free != NULL) {
		g_ipa.ops.dma_free(g_ipa.ops_ctx, m->va, m->pa, m->size);
	}
	memset(m, 0, sizeof(*m));
}

static inline void
ipa_wcomb_wr32(void *base, uint32_t off, uint32_t val)
{
	*(volatile uint32_t *)((uintptr_t)base + (uintptr_t)off) = val;
}

static inline void
ipa_wcomb_barrier(void)
{
#ifdef HAKIOS_IPA_HOST_TEST
	__atomic_thread_fence(__ATOMIC_SEQ_CST);
#else
	__asm__ volatile ("dsb sy" ::: "memory");
#endif
}

/*
 * Initialize the SM8750 Q6 peripheral stats TLV header in SMEM item 497.
 * CRITICAL: On XNU ARM64, SMEM is mapped VM_WIMG_WCOMB (Device-GRE). NEVER call
 * memset()/memcpy()/dc civac on WCOMB (memset emits DC ZVA -> Alignment Fault EC=0x25)!
 * Use strictly 4-byte aligned volatile uint32_t stores + dsb sy.
 */
static void
ipa_init_peripheral_stats_hdr(void *va, uint32_t size)
{
	if (va == NULL || ((uintptr_t)va & 3u) != 0u || size < HAKIOS_IPA_Q6_PERIPH_STATS_SIZE) {
		return;
	}
	for (uint32_t off = 0u; off < HAKIOS_IPA_Q6_PERIPH_STATS_SIZE; off += 4u) {
		ipa_wcomb_wr32(va, off, 0u);
	}
	/* SM8750 peripheral stats TLV header: 20 entries (id 0..19; id 6 has 8B payload, others 4B) */
	ipa_wcomb_wr32(va, 0x04u, 20u);
	uint32_t pos = 0x08u;
	for (uint32_t id = 0u; id < 20u; id++) {
		uint32_t pay_sz = (id == 6u) ? 8u : 4u;
		ipa_wcomb_wr32(va, pos, (id & 0xFFFFu) | ((pay_sz & 0xFFFFu) << 16));
		pos += 4u + pay_sz;
	}
	ipa_wcomb_wr32(va, 0xA8u, 0u);
	ipa_wcomb_barrier();
}

static bool
ipa_smmu_map_q6_smem(void)
{
	if (g_ipa.q6_smem_pa == 0ULL || g_ipa.q6_smem_size < IPA_SMMU_PAGE_BYTES) {
		return true;
	}
	if (g_ipa.q6_smem_mapped) {
		return true;
	}
	uint64_t p_start = g_ipa.q6_smem_pa & ~0xFFFULL;
	uint64_t p_end = (g_ipa.q6_smem_pa + (uint64_t)g_ipa.q6_smem_size + 0xFFFULL) & ~0xFFFULL;
	if (p_end <= p_start || p_end > 0xFFFFFFFFULL) {
		return false;
	}
	for (uint64_t addr = p_start; addr < p_end; addr += IPA_SMMU_PAGE_BYTES) {
		if (!ipa_smmu_map_page((uint32_t)addr, addr, IPA_PTE_NORMAL_NC)) {
			return false;
		}
	}
	g_ipa.q6_smem_mapped = true;
	return true;
}

int
hakios_ipa_set_q6_smem(void *va, uint64_t pa, uint32_t size)
{
	if (!g_ipa.initialized || pa == 0ULL || size < HAKIOS_IPA_Q6_PERIPH_STATS_SIZE ||
	    pa + (uint64_t)size > 0xFFFFFFFFULL) {
		return EINVAL;
	}
	g_ipa.q6_smem_va = va;
	g_ipa.q6_smem_pa = pa;
	g_ipa.q6_smem_size = size;
	g_ipa.q6_smem_mapped = false;
	if (va != NULL) {
		ipa_init_peripheral_stats_hdr(va, size);
	}
	if (g_ipa.smmu_ready) {
		if (!ipa_smmu_map_q6_smem()) {
			return ENOMEM;
		}
		(void)ipa_smmu_tlb_sync();
	}
	return 0;
}

static int
ipa_smmu_setup(void)
{
	static const uint32_t k_target_sids[IPA_SMMU_NUM_SIDS] = {
		HAKIOS_IPA_SID_AP,
		HAKIOS_IPA_SID_UC,
	};
	static const uint32_t k_smr_targets[IPA_SMMU_NUM_SIDS] = {
		(1u << 31) | HAKIOS_IPA_SID_AP,
		(1u << 31) | HAKIOS_IPA_SID_UC,
	};

	if (g_ipa.smmu_ready) {
		return 0;
	}

	/* Pre-allocate L1 table, 1:1 NX789J IMEM 0x14683000 (8 KiB) and optional Q6 SMEM 497 before smmu_lock */
	uint64_t root_pa = 0;
	if (ipa_smmu_get_table(0u, 0u, &root_pa) == NULL) {
		return ENOMEM;
	}
	for (uint32_t off = 0; off < HAKIOS_IPA_IMEM_SIZE; off += IPA_SMMU_PAGE_BYTES) {
		if (!ipa_smmu_map_page(HAKIOS_IPA_IMEM_IOVA + off,
		    HAKIOS_IPA_IMEM_PHYS + off, IPA_PTE_DEVICE_XN)) {
			return ENOMEM;
		}
	}
	if (!ipa_smmu_map_q6_smem()) {
		return ENOMEM;
	}

	int rc = EIO;
	if (g_ipa.ops.smmu_lock != NULL) {
		g_ipa.ops.smmu_lock(g_ipa.ops_ctx);
	}

	uint32_t idr0 = ipa_rd32(HAKIOS_IPA_SPACE_SMMU, IPA_SMMU_IDR0);
	uint32_t idr1 = ipa_rd32(HAKIOS_IPA_SPACE_SMMU, IPA_SMMU_IDR1);
	if (idr0 == 0xFFFFFFFFu || idr1 == 0xFFFFFFFFu) {
		rc = ENXIO;
		goto out_unlock;
	}
	uint32_t page = (idr1 >> 31) ? 0x10000u : 0x1000u;
	uint32_t pages = 2u << ((idr1 >> 28) & 7u);
	uint32_t streams = idr0 & 0xFFu;
	uint32_t banks = idr1 & 0xFFu;
	if (streams > 128u) {
		streams = 128u;
	}
	if (banks > 128u) {
		banks = 128u;
	}
	if (banks < 4u || streams < 4u ||
	    (uint64_t)(pages + 1u) * (uint64_t)page > (uint64_t)HAKIOS_IPA_SMMU_SIZE) {
		rc = ENXIO;
		goto out_unlock;
	}
	g_ipa.smmu_page = page;
	g_ipa.smmu_pages = pages;

	int slots[IPA_SMMU_NUM_SIDS] = { -1, -1 };
	uint64_t used_cbs[2] = { 0ULL, 0ULL };
	for (uint32_t i = 0; i < streams; i++) {
		uint32_t smr = ipa_rd32(HAKIOS_IPA_SPACE_SMMU, IPA_SMMU_SMR(i));
		uint32_t s2cr = ipa_rd32(HAKIOS_IPA_SPACE_SMMU, IPA_SMMU_S2CR(i));
		if ((smr & (1u << 31)) != 0u) {
			uint32_t mask = (smr >> 16) & 0x7FFFu;
			uint32_t smr_id = smr & 0x7FFFu;
			bool matched = false;
			for (uint32_t k = 0; k < IPA_SMMU_NUM_SIDS; k++) {
				if (smr == k_smr_targets[k]) {
					slots[k] = (int)i;
					matched = true;
				} else if ((smr_id & ~mask) == (k_target_sids[k] & ~mask)) {
					/* Existing masked SMR overlaps our SID; abort safely */
					rc = EBUSY;
					goto out_unlock;
				}
			}
			if (!matched) {
				uint32_t cb_idx = s2cr & 0x7Fu;
				used_cbs[cb_idx >> 6] |= (1ULL << (cb_idx & 63u));
			}
		}
	}
	for (uint32_t k = 0; k < IPA_SMMU_NUM_SIDS; k++) {
		if (slots[k] >= 0) {
			continue;
		}
		for (uint32_t i = 0; i < streams; i++) {
			uint32_t smr = ipa_rd32(HAKIOS_IPA_SPACE_SMMU, IPA_SMMU_SMR(i));
			if ((smr & (1u << 31)) != 0u) {
				continue;
			}
			bool taken = false;
			for (uint32_t j = 0; j < k; j++) {
				if (slots[j] == (int)i) {
					taken = true;
				}
			}
			if (!taken) {
				slots[k] = (int)i;
				break;
			}
		}
		if (slots[k] < 0) {
			rc = ENOSPC;
			goto out_unlock;
		}
	}

	/* Reserve last_cb = banks - 1 (shared bypass bank used by audio/wifi); scan from banks - 2 down */
	uint32_t gr1_off = page;
	uint32_t cbar_s1 = (1u << 16) | (0xFu << 12) | (3u << 8);
	int chosen_cb = -1;
	for (uint32_t idx = banks - 1u; idx > 1u; idx--) {
		uint32_t cb = idx - 1u;
		if (cb >= 128u ||
		    (uint64_t)(pages + cb + 1u) * (uint64_t)page > (uint64_t)HAKIOS_IPA_SMMU_SIZE ||
		    (used_cbs[cb >> 6] & (1ULL << (cb & 63u))) != 0ULL) {
			continue;
		}
		uint32_t old_cbar = ipa_rd32(HAKIOS_IPA_SPACE_SMMU, gr1_off + IPA_SMMU_GR1_CBAR(cb));
		if ((old_cbar & 0x30000u) == 0x30000u) {
			continue;
		}
		uint32_t old_cba2r = ipa_rd32(HAKIOS_IPA_SPACE_SMMU, gr1_off + IPA_SMMU_GR1_CBA2R(cb));
		/* Program CBA2R (AArch64) BEFORE CBAR on SMMU v500; restore both on probe miss */
		ipa_wr32(HAKIOS_IPA_SPACE_SMMU, gr1_off + IPA_SMMU_GR1_CBA2R(cb), 1u);
		ipa_wr32(HAKIOS_IPA_SPACE_SMMU, gr1_off + IPA_SMMU_GR1_CBAR(cb), cbar_s1);
		uint32_t rb_cbar = ipa_rd32(HAKIOS_IPA_SPACE_SMMU, gr1_off + IPA_SMMU_GR1_CBAR(cb));
		if ((rb_cbar & 0x30000u) != 0x10000u) {
			ipa_wr32(HAKIOS_IPA_SPACE_SMMU, gr1_off + IPA_SMMU_GR1_CBAR(cb), old_cbar);
			ipa_wr32(HAKIOS_IPA_SPACE_SMMU, gr1_off + IPA_SMMU_GR1_CBA2R(cb), old_cba2r);
			continue;
		}
		uint32_t cb_off = (pages + cb) * page;
		uint32_t sctlr = ipa_rd32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_SCTLR);
		if ((sctlr & 1u) == 0u) {
			chosen_cb = (int)cb;
			break;
		}
		ipa_wr32(HAKIOS_IPA_SPACE_SMMU, gr1_off + IPA_SMMU_GR1_CBAR(cb), old_cbar);
		ipa_wr32(HAKIOS_IPA_SPACE_SMMU, gr1_off + IPA_SMMU_GR1_CBA2R(cb), old_cba2r);
	}
	if (chosen_cb < 0) {
		rc = ENOSPC;
		goto out_unlock;
	}

	uint32_t cb = (uint32_t)chosen_cb;
	uint32_t cb_off = (pages + cb) * page;

	g_ipa.smmu_cb = cb;
	for (uint32_t k = 0; k < IPA_SMMU_NUM_SIDS; k++) {
		g_ipa.smmu_smr[k] = (uint32_t)slots[k];
	}
	g_ipa.smmu_owned = true;

	/* Program 3-level 36-bit AArch64 Stage-1 context bank before arming SMRs */
	ipa_wr32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_SCTLR, 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_SMMU, gr1_off + IPA_SMMU_GR1_CBA2R(cb), 1u);
	ipa_wr32(HAKIOS_IPA_SPACE_SMMU, gr1_off + IPA_SMMU_GR1_CBAR(cb), cbar_s1);
	ipa_wr32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_TCR2, 0x00038011u);
	ipa_wr32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_TCR, 0x00803519u);
	uint64_t ttbr0 = (root_pa & IPA_PTE_ADDR_MASK) | ((uint64_t)cb << 48);
	ipa_wr32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_TTBR0, (uint32_t)ttbr0);
	ipa_wr32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_TTBR0 + 4u, (uint32_t)(ttbr0 >> 32));
	ipa_wr32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_TTBR1, 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_TTBR1 + 4u, 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_MAIR0, 0xF404FF44u);
	ipa_wr32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_MAIR1, 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_FSR, 0xC00001FEu);
	ipa_wr32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_TLBIASID, cb);
	ipa_wr32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_TLBSYNC, 1u);
	bool synced = false;
	for (uint32_t i = 0; i < 2000u; i++) {
		if ((ipa_rd32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_TLBSTATUS) & 1u) == 0u) {
			synced = true;
			break;
		}
		ipa_udelay(2u);
	}
	if (!synced) {
		rc = ETIMEDOUT;
		goto out_unlock;
	}
	/* BIT12 = S1_ASIDPNE | M | TRE | AFE | CFIE | CFRE */
	ipa_wr32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_SCTLR, 0x1027u);

	/*
	 * Arm S2CR = cb (SHCFG=0 incoming, matching dma-coherent IPA SMMU) while SMR.VALID == 0,
	 * verify readback, then enable SMR = (1u << 31) | sid and verify readback.
	 */
	for (uint32_t k = 0; k < IPA_SMMU_NUM_SIDS; k++) {
		uint32_t slot = (uint32_t)slots[k];
		ipa_wr32(HAKIOS_IPA_SPACE_SMMU, IPA_SMMU_SMR(slot), 0u);
		ipa_wr32(HAKIOS_IPA_SPACE_SMMU, IPA_SMMU_S2CR(slot), cb);
		if (ipa_rd32(HAKIOS_IPA_SPACE_SMMU, IPA_SMMU_S2CR(slot)) != cb) {
			rc = EIO;
			goto out_unlock;
		}
		ipa_wr32(HAKIOS_IPA_SPACE_SMMU, IPA_SMMU_SMR(slot), k_smr_targets[k]);
		if (ipa_rd32(HAKIOS_IPA_SPACE_SMMU, IPA_SMMU_SMR(slot)) != k_smr_targets[k]) {
			rc = EIO;
			goto out_unlock;
		}
	}
	__atomic_store_n(&g_ipa.smmu_ready, true, __ATOMIC_RELEASE);
	if (!ipa_smmu_tlb_sync()) {
		__atomic_store_n(&g_ipa.smmu_ready, false, __ATOMIC_RELEASE);
		rc = ETIMEDOUT;
		goto out_unlock;
	}
	rc = 0;

out_unlock:
	if (g_ipa.ops.smmu_unlock != NULL) {
		g_ipa.ops.smmu_unlock(g_ipa.ops_ctx);
	}
	return rc;
}

static void
ipa_smmu_teardown(void)
{
	if (g_ipa.smmu_owned) {
		if (g_ipa.ops.smmu_lock != NULL) {
			g_ipa.ops.smmu_lock(g_ipa.ops_ctx);
		}
		for (uint32_t k = 0; k < IPA_SMMU_NUM_SIDS; k++) {
			if (g_ipa.smmu_smr[k] < 128u) {
				ipa_wr32(HAKIOS_IPA_SPACE_SMMU, IPA_SMMU_SMR(g_ipa.smmu_smr[k]), 0u);
			}
		}
		if (g_ipa.smmu_page > 0u) {
			uint32_t cb_off = (g_ipa.smmu_pages + g_ipa.smmu_cb) * g_ipa.smmu_page;
			ipa_wr32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_SCTLR, 0u);
			ipa_wr32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_TLBIASID, g_ipa.smmu_cb);
			ipa_wr32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_TLBSYNC, 1u);
		}
		__atomic_store_n(&g_ipa.smmu_ready, false, __ATOMIC_RELEASE);
		g_ipa.smmu_owned = false;
		if (g_ipa.ops.smmu_unlock != NULL) {
			g_ipa.ops.smmu_unlock(g_ipa.ops_ctx);
		}
	}
	for (uint32_t i = 0; i < g_ipa.smmu_pt_count; i++) {
		if (g_ipa.smmu_pts[i].va != NULL && g_ipa.ops.dma_free != NULL) {
			g_ipa.ops.dma_free(g_ipa.ops_ctx, g_ipa.smmu_pts[i].va,
			    g_ipa.smmu_pts[i].pa, IPA_SMMU_PAGE_BYTES);
		}
	}
	g_ipa.smmu_pt_count = 0u;
	__atomic_store_n(&g_ipa.smmu_mapped_pages, 0u, __ATOMIC_RELAXED);
	g_ipa.q6_smem_mapped = false;
	memset(g_ipa.smmu_pts, 0, sizeof(g_ipa.smmu_pts));
	memset(g_ipa.smmu_maps, 0, sizeof(g_ipa.smmu_maps));
	g_ipa.iova_cursor = HAKIOS_IPA_IOVA_BASE;
}

/* ---- GSI v5.5 Channel & Event Ring Engine --------------------------------------------------- */

static int
gsi_wait_ev_cmd(uint8_t ev_id)
{
	uint32_t mask = 1u << ev_id;

	for (uint32_t i = 0; i < IPA_GSI_CMD_WAIT_ITERS; i++) {
		uint32_t st = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_EV_IRQ);
		if ((st & mask) != 0u) {
			ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_EV_IRQ_CLR, mask);
			return 0;
		}
		ipa_udelay(100u);
	}
	return ETIMEDOUT;
}

static int
gsi_wait_ch_cmd(uint8_t ch_id)
{
	uint32_t mask = 1u << ch_id;

	for (uint32_t i = 0; i < IPA_GSI_CMD_WAIT_ITERS; i++) {
		uint32_t st = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_CH_IRQ);
		if ((st & mask) != 0u) {
			ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_CH_IRQ_CLR, mask);
			return 0;
		}
		ipa_udelay(100u);
	}
	return ETIMEDOUT;
}

static uint32_t
gsi_read_ch_state(uint8_t ch_id)
{
	uint32_t c0 = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CH_CNTXT_0(ch_id));
	return (c0 >> 20) & 0xFu;
}

static int
gsi_generic_modem_cmd(uint8_t opcode, uint8_t modem_ch_id, uint32_t *res_out)
{
	uint32_t cmd = ((uint32_t)opcode & 0x1Fu) |
	    (((uint32_t)modem_ch_id & 0xFFu) << 5) |
	    (((uint32_t)HAKIOS_IPA_EE_MODEM & 0xFu) << 13);

	if (res_out != NULL) {
		*res_out = 0u;
	}
	for (uint32_t attempt = 0u; attempt < 10u; attempt++) {
		/* Clear GENERIC_EE_RESULT[7:5] in CNTXT_SCRATCH_0 before issuing GENERIC_CMD */
		uint32_t scr0 = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CNTXT_SCRATCH_0);
		ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CNTXT_SCRATCH_0, scr0 & ~(0x7u << 5));
		ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_GLOB_IRQ_CLR, (1u << 1));
		ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_GENERIC_CMD, cmd);

		bool done = false;
		uint32_t res = 0u;
		for (uint32_t i = 0u; i < IPA_GSI_CMD_WAIT_ITERS; i++) {
			uint32_t st = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_GLOB_IRQ_STTS);
			if ((st & (1u << 1)) != 0u) {
				ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_GLOB_IRQ_CLR, (1u << 1));
				uint32_t scr = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CNTXT_SCRATCH_0);
				res = (scr >> 5) & 0x7u;
				done = true;
				break;
			}
			ipa_udelay(100u);
		}
		if (!done) {
			return ETIMEDOUT;
		}
		if (res_out != NULL) {
			*res_out = res;
		}
		/* 1 = SUCCESS, 2 = INCORRECT_CHANNEL_STATE (already halted / not allocated) */
		if (res == 1u || res == 2u) {
			return 0;
		}
		/* 6 = RETRY (channel draining / busy): back off 5 ms up to 10 attempts */
		if (res == 6u) {
			ipa_udelay(5000u);
			continue;
		}
		return EBUSY;
	}
	return EBUSY;
}

static void
gsi_ring_ev_db(struct ipa_gsi_chan *c)
{
	/* Advertise hardware write ceiling 1 element behind current consumer read index (MSB first) */
	uint16_t lim_idx = (c->ev_rp == 0u) ? (uint16_t)(c->ev_count - 1u) : (uint16_t)(c->ev_rp - 1u);
	uint32_t db = c->ev_ring.iova + (uint32_t)lim_idx * HAKIOS_GSI_RING_ELEM_SIZE;

	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_EV_DOORBELL_1(c->ev_id), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_EV_DOORBELL_0(c->ev_id), db);
}

static void
gsi_ring_ch_db(struct ipa_gsi_chan *c)
{
	uint32_t db = c->tre_ring.iova + (uint32_t)c->tre_wp * HAKIOS_GSI_RING_ELEM_SIZE;

	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CH_DOORBELL_1(c->ch_id), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CH_DOORBELL_0(c->ch_id), db);
}

static int
gsi_alloc_channel(enum ipa_ap_chan_idx idx)
{
	const struct ipa_ep_spec *sp = &k_ipa_ep_specs[idx];
	struct ipa_gsi_chan *c = &g_ipa.chans[idx];

	if (c->allocated) {
		return 0;
	}
	c->ch_id = sp->ch_id;
	c->ep_id = sp->ep_id;
	c->ev_id = (uint8_t)idx;
	c->toward_ipa = sp->toward_ipa;
	c->tre_count = sp->tre_count;
	c->ev_count = sp->ev_count;
	c->tre_wp = 0u;
	c->tre_rp = 0u;
	c->ev_rp = 0u;

	uint32_t tre_bytes = (uint32_t)c->tre_count * HAKIOS_GSI_RING_ELEM_SIZE;
	uint32_t ev_bytes = (uint32_t)c->ev_count * HAKIOS_GSI_RING_ELEM_SIZE;
	int rc = ipa_dma_alloc_mapped(&c->tre_ring, tre_bytes, tre_bytes);
	if (rc != 0) {
		return rc;
	}
	rc = ipa_dma_alloc_mapped(&c->ev_ring, ev_bytes, ev_bytes);
	if (rc != 0) {
		ipa_dma_free_mapped(&c->tre_ring);
		return rc;
	}

	/* Step 1: Allocate Event Ring BEFORE programming EV_CNTXT registers (HW requirement) */
	uint32_t ev_cmd = (HAKIOS_GSI_EV_CMD_ALLOCATE << 24) | c->ev_id;
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_EV_CH_CMD, ev_cmd);
	rc = gsi_wait_ev_cmd(c->ev_id);
	if (rc != 0) {
		goto err_free;
	}

	uint32_t ev_c0 = HAKIOS_GSI_PROTO_GPI |
	    (1u << 7) | /* EV_INTYPE = IRQ */
	    ((uint32_t)c->ev_id << 8) |
	    ((uint32_t)HAKIOS_IPA_EE_AP << 16) |
	    ((uint32_t)HAKIOS_GSI_RING_ELEM_SIZE << 24);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_EV_CNTXT_0(c->ev_id), ev_c0);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_EV_CNTXT_1(c->ev_id), ev_bytes & 0x00FFFFFFu);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_EV_CNTXT_2(c->ev_id), c->ev_ring.iova);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_EV_CNTXT_3(c->ev_id), 0u);
	/* Never write EV_CNTXT_4 (HW read-only cursor register on GSI v5.5; writing 0 corrupts RP/WP) */
	/* Moderation: modt=0 with modc=1 avoids delayed 1 ms tail IEOB firing on already-drained rings */
	uint32_t modt = 0u;
	uint32_t modc = 1u;
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_EV_CNTXT_8(c->ev_id), modt | (modc << 16));
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_EV_CNTXT_9(c->ev_id), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_EV_CNTXT_10(c->ev_id), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_EV_CNTXT_11(c->ev_id), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_EV_CNTXT_12(c->ev_id), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_EV_CNTXT_13(c->ev_id), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_EV_SCRATCH_0(c->ev_id), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_EV_SCRATCH_1(c->ev_id), 0u);
	gsi_ring_ev_db(c);

	/* Step 2: Allocate Channel BEFORE programming CH_CNTXT registers */
	uint32_t ch_cmd = (HAKIOS_GSI_CH_CMD_ALLOCATE << 24) | c->ch_id;
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CH_CMD, ch_cmd);
	rc = gsi_wait_ch_cmd(c->ch_id);
	if (rc != 0) {
		goto err_dealloc_ev;
	}

	/*
	 * IPA v5.0 / v5.5 critical layout:
	 *   CH_CNTXT_0: CHTYPE_PROTOCOL[6:0], CHTYPE_DIR[7], CH_EE[11:8], CHID[19:12], ELEMENT_SIZE[31:24]
	 *   CH_CNTXT_1: CH_R_LENGTH[23:0], CH_ERINDEX[31:24] (moved from CNTXT_0 in GSI v5.0+!)
	 *   CH_C_QOS:   WRR_WEIGHT=15(CMD)/1(DATA), USE_DB_ENG=0 (direct mode), PREFETCH_MODE=BIT10,
	 *               DB_IN_BYTES=BIT24 (mandatory on GSI >= v4.9).
	 */
	uint32_t ch_c0 = (HAKIOS_GSI_PROTO_GPI & 0x7Fu) |
	    (c->toward_ipa ? (1u << 7) : 0u) |
	    ((uint32_t)HAKIOS_IPA_EE_AP << 8) |
	    ((uint32_t)c->ch_id << 12) |
	    ((uint32_t)HAKIOS_GSI_RING_ELEM_SIZE << 24);
	uint32_t ch_c1 = (tre_bytes & 0x00FFFFFFu) | ((uint32_t)c->ev_id << 24);
	uint32_t wrr = (idx == IPA_CHAN_CMD_TX) ? 15u : 1u;
	uint32_t qos = wrr |
	    (((uint32_t)sp->prefetch_mode & 0xFu) << 10) |
	    HAKIOS_GSI_QOS_EMPTY_LVL_THR(sp->empty_lvl_thr) |
	    HAKIOS_GSI_QOS_DB_IN_BYTES;
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CH_CNTXT_0(c->ch_id), ch_c0);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CH_CNTXT_1(c->ch_id), ch_c1);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CH_CNTXT_2(c->ch_id), c->tre_ring.iova);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CH_CNTXT_3(c->ch_id), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CH_QOS(c->ch_id), qos);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CH_SCRATCH_0(c->ch_id), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CH_SCRATCH_1(c->ch_id), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CH_SCRATCH_2(c->ch_id), 0u);
	uint32_t scr3 = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CH_SCRATCH_3(c->ch_id));
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CH_SCRATCH_3(c->ch_id), scr3 & 0xFFFFu);

	/*
	 * Enable IEOB IRQ ONLY on data/exception event rings (ev=1..3: LAN_RX, MODEM_TX, MODEM_RX).
	 * AP_COMMAND_TX (ev=0) is synchronously polled inside ipa_submit_imm_cmd() and stays masked.
	 */
	uint32_t ieob_msk = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ_MSK);
	if (idx != IPA_CHAN_CMD_TX) {
		ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ_MSK, ieob_msk | (1u << c->ev_id));
	} else {
		ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ_MSK, ieob_msk & ~(1u << c->ev_id));
	}

	c->allocated = true;
	return 0;

err_dealloc_ev:
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_EV_CH_CMD,
	    (HAKIOS_GSI_EV_CMD_DE_ALLOC << 24) | c->ev_id);
	(void)gsi_wait_ev_cmd(c->ev_id);
err_free:
	ipa_dma_free_mapped(&c->ev_ring);
	ipa_dma_free_mapped(&c->tre_ring);
	return rc;
}

static int
gsi_start_channel(enum ipa_ap_chan_idx idx)
{
	struct ipa_gsi_chan *c = &g_ipa.chans[idx];

	if (!c->allocated) {
		return EINVAL;
	}
	if (c->started) {
		return 0;
	}
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CH_CMD,
	    (HAKIOS_GSI_CH_CMD_START << 24) | c->ch_id);
	int rc = gsi_wait_ch_cmd(c->ch_id);
	if (rc != 0) {
		return rc;
	}
	if (gsi_read_ch_state(c->ch_id) != HAKIOS_GSI_CH_STATE_STARTED) {
		return EIO;
	}
	c->started = true;
	return 0;
}

static int
gsi_stop_and_reset_channel(enum ipa_ap_chan_idx idx, bool dealloc)
{
	struct ipa_gsi_chan *c = &g_ipa.chans[idx];

	if (!c->allocated) {
		return 0;
	}
	if (c->started) {
		for (uint32_t retry = 0; retry < 10u; retry++) {
			ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CH_CMD,
			    (HAKIOS_GSI_CH_CMD_STOP << 24) | c->ch_id);
			(void)gsi_wait_ch_cmd(c->ch_id);
			uint32_t st = gsi_read_ch_state(c->ch_id);
			if (st == HAKIOS_GSI_CH_STATE_STOPPED || st == HAKIOS_GSI_CH_STATE_ALLOCATED) {
				break;
			}
			ipa_udelay(500u);
		}
		/* Force close any open RX aggregation window before reset */
		if (!c->toward_ipa) {
			uint32_t word = c->ep_id / 32u;
			uint32_t bit = 1u << (c->ep_id % 32u);
			uint32_t active = ipa_rd32(HAKIOS_IPA_SPACE_REG,
			    HAKIOS_IPA_REG_STATE_AGGR_ACTIVE(word));
			if ((active & bit) != 0u) {
				ipa_wr32(HAKIOS_IPA_SPACE_REG,
				    HAKIOS_IPA_REG_AGGR_FORCE_CLOSE(word), bit);
			}
		}
		ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CH_CMD,
		    (HAKIOS_GSI_CH_CMD_RESET << 24) | c->ch_id);
		(void)gsi_wait_ch_cmd(c->ch_id);
		c->started = false;
		c->tre_wp = 0u;
		c->tre_rp = 0u;
	}
	if (dealloc) {
		uint32_t ieob_msk = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ_MSK);
		ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ_MSK,
		    ieob_msk & ~(1u << c->ev_id));
		ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CH_CMD,
		    (HAKIOS_GSI_CH_CMD_DE_ALLOC << 24) | c->ch_id);
		(void)gsi_wait_ch_cmd(c->ch_id);
		ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_EV_CH_CMD,
		    (HAKIOS_GSI_EV_CMD_DE_ALLOC << 24) | c->ev_id);
		(void)gsi_wait_ev_cmd(c->ev_id);
		ipa_dma_free_mapped(&c->ev_ring);
		ipa_dma_free_mapped(&c->tre_ring);
		c->allocated = false;
		c->ev_rp = 0u;
	}
	return 0;
}

static bool
gsi_ring_has_space(const struct ipa_gsi_chan *c)
{
	uint16_t next_wp = (uint16_t)((c->tre_wp + 1u) & (c->tre_count - 1u));
	return next_wp != c->tre_rp;
}

static int
gsi_post_tre(struct ipa_gsi_chan *c, uint64_t addr_iova, uint16_t len_opcode,
    uint8_t tre_type, uint32_t extra_flags, bool ring_db)
{
	if (!c->started || c->tre_ring.va == NULL) {
		return ENETDOWN;
	}
	if (!gsi_ring_has_space(c)) {
		return ENOBUFS;
	}
	struct hakios_gsi_tre *ring = (struct hakios_gsi_tre *)c->tre_ring.va;
	struct hakios_gsi_tre *tre = &ring[c->tre_wp];
	tre->addr = addr_iova;
	tre->len_opcode = len_opcode;
	tre->reserved = 0u;
	tre->flags = extra_flags | (((uint32_t)tre_type & 0xFFu) << 16);
	ipa_dma_sync(tre, sizeof(*tre), true);

	c->tre_wp = (uint16_t)((c->tre_wp + 1u) & (c->tre_count - 1u));
	if (ring_db) {
		gsi_ring_ch_db(c);
	}
	return 0;
}

/*
 * Wave 8 hardware-safe UL multi-TRE CH_DOORBELL coalescing (requires g_ipa_tx_lock held):
 *   SM8750 AP_MODEM_TX (EP 2 / Ch 11) runs ENDP_INIT_AGGR == BYPASS(0) (1 QMAPv5 frame per TRE).
 *   Coalescing up to IPA_UL_BATCH_MAX_PKTS (8) pdp_ip0 bulk TREs behind ONE CH_DOORBELL cuts MMIO
 *   doorbell writes & dsb barriers up to 8x while preserving exact EP 2 framing, per-TRE IEOT
 *   reclaim, and strict zero-batch immediate dispatch for pdp_ip1 VoLTE, QMAP ctrl, and <128B pkts.
 */
static uint32_t
ipa_tx_flush_ul_batch_locked(void)
{
	uint32_t n = g_ipa.tx_ul_pending_tres;
	if (n == 0u) {
		return 0u;
	}
	g_ipa.tx_ul_pending_tres = 0u;
	struct ipa_gsi_chan *tx = &g_ipa.chans[IPA_CHAN_MODEM_TX];
	if (tx->started && tx->tre_ring.va != NULL) {
		gsi_ring_ch_db(tx);
	}
	if (n >= 2u) {
		__atomic_fetch_add(&g_ipa.tx_ul_batches, 1u, __ATOMIC_RELAXED);
		__atomic_fetch_add(&g_ipa.tx_ul_db_saved, n - 1u, __ATOMIC_RELAXED);
	}
	uint32_t cur_max = __atomic_load_n(&g_ipa.tx_ul_max_batch, __ATOMIC_RELAXED);
	while (n > cur_max &&
	    !__atomic_compare_exchange_n(&g_ipa.tx_ul_max_batch, &cur_max, n,
	    false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
	}
	return n;
}

static inline bool
ipa_tx_should_defer_db_locked(uint8_t mux_id, size_t pkt_len, bool has_more)
{
	/* Strict zero-batch guarantee for pdp_ip1 VoLTE RTP/SIP, non-pdp_ip0 PDPs, and <128B ctrl pkts */
	if (mux_id != 1u || pkt_len < IPA_UL_BATCH_MIN_PKT_BYTES ||
	    __atomic_load_n(&g_ipa.tx_ul_batch_en, __ATOMIC_ACQUIRE) == 0u) {
		return false;
	}
	if (g_ipa.tx_ul_pending_tres + 1u >= IPA_UL_BATCH_MAX_PKTS) {
		return false;
	}
	if (has_more) {
		return true;
	}
	/*
	 * Single-packet tail: only defer when GSI HW already has >= IPA_UL_BATCH_ENGAGE_DEPTH (2)
	 * rung TREs in flight, guaranteeing IEOB completion flushes the tail without stranding idle pipes.
	 */
	uint32_t in_flight_hw = (g_ipa.tx_slots_in_use > (g_ipa.tx_ul_pending_tres + 1u))
	    ? (g_ipa.tx_slots_in_use - g_ipa.tx_ul_pending_tres - 1u) : 0u;
	return (in_flight_hw >= IPA_UL_BATCH_ENGAGE_DEPTH);
}

static bool
gsi_pop_event_ex(struct ipa_gsi_chan *c, struct hakios_gsi_event *out, bool ring_db)
{
	if (!c->allocated || c->ev_ring.va == NULL || out == NULL) {
		return false;
	}
	/* Poll HW write cursor EV_CNTXT_4 with strict range/alignment guard (no CPU write to ev_ring) */
	uint32_t wp_iova = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_EV_CNTXT_4(c->ev_id));
	if (wp_iova < c->ev_ring.iova ||
	    wp_iova >= c->ev_ring.iova + c->ev_ring.size ||
	    ((wp_iova - c->ev_ring.iova) % HAKIOS_GSI_RING_ELEM_SIZE) != 0u) {
		return false;
	}
	uint16_t hw_wp_idx = (uint16_t)((wp_iova - c->ev_ring.iova) / HAKIOS_GSI_RING_ELEM_SIZE);
	if (c->ev_rp == hw_wp_idx) {
		return false;
	}
	struct hakios_gsi_event *ev_ring = (struct hakios_gsi_event *)c->ev_ring.va;
	struct hakios_gsi_event *ev = &ev_ring[c->ev_rp];
	ipa_dma_sync(ev, sizeof(*ev), false);
	*out = *ev;

	c->ev_rp = (uint16_t)((c->ev_rp + 1u) & (c->ev_count - 1u));
	/* Only advance tre_rp for valid, aligned TRE completions while a TRE is in flight */
	if (c->tre_rp != c->tre_wp &&
	    out->xfer_ptr >= c->tre_ring.iova &&
	    out->xfer_ptr < c->tre_ring.iova + c->tre_ring.size &&
	    ((out->xfer_ptr - c->tre_ring.iova) % HAKIOS_GSI_RING_ELEM_SIZE) == 0ULL) {
		c->tre_rp = (uint16_t)((c->tre_rp + 1u) & (c->tre_count - 1u));
	}
	if (ring_db) {
		gsi_ring_ev_db(c);
	}
	return true;
}

static bool
gsi_pop_event(struct ipa_gsi_chan *c, struct hakios_gsi_event *out)
{
	return gsi_pop_event_ex(c, out, true);
}

/*
 * Wave 23: Reclaim completed AP_MODEM_TX GSI events (requires g_ipa_tx_lock held).
 * Shared between poll-loop drain and inline high-bandwidth 5G UL pressure reclaim so
 * sustained bursts recycle HW-completed TX DMA slots before hitting ENOBUFS/tx_drops.
 */
static uint32_t
ipa_tx_reclaim_events_locked(uint32_t budget)
{
	struct ipa_gsi_chan *c = &g_ipa.chans[IPA_CHAN_MODEM_TX];
	struct hakios_gsi_event ev;
	uint32_t count = 0u;
	uint32_t ev_pending_db = 0u;

	if (!g_ipa.initialized ||
	    __atomic_load_n(&g_ipa.tx_quiescing, __ATOMIC_ACQUIRE) ||
	    !__atomic_load_n(&g_ipa.wan_chans_up, __ATOMIC_ACQUIRE) ||
	    !c->started || g_ipa.modem_tx_pool.va == NULL) {
		return 0u;
	}
	while (count < budget && gsi_pop_event_ex(c, &ev, false)) {
		count++;
		ev_pending_db++;
		uint64_t base = g_ipa.modem_tx_pool.iova;
		if (ev.xfer_ptr < c->tre_ring.iova ||
		    ev.xfer_ptr >= c->tre_ring.iova + c->tre_ring.size ||
		    ((ev.xfer_ptr - c->tre_ring.iova) % HAKIOS_GSI_RING_ELEM_SIZE) != 0ULL) {
			g_ipa.stats.tx_drops++;
		} else {
			uint32_t tre_idx = (uint32_t)((ev.xfer_ptr - c->tre_ring.iova) /
			    HAKIOS_GSI_RING_ELEM_SIZE);
			const struct hakios_gsi_tre *tre =
			    &((const struct hakios_gsi_tre *)c->tre_ring.va)[tre_idx];
			if (tre->addr >= base && tre->addr < base + g_ipa.modem_tx_pool.size) {
				uint32_t slot = (uint32_t)((tre->addr - base) / HAKIOS_IPA_TX_BUF_SIZE);
				if (slot < IPA_MODEM_TX_SLOTS && g_ipa.tx_slot_busy[slot] != 0u) {
					g_ipa.tx_slot_busy[slot] = 0u;
					if (g_ipa.tx_slots_in_use > 0u) {
						g_ipa.tx_slots_in_use--;
					}
				}
			}
		}
		if (ev_pending_db >= IPA_DB_BATCH_STRIDE) {
			gsi_ring_ev_db(c);
			__atomic_fetch_add(&g_ipa.db_batched_saved, ev_pending_db - 1u, __ATOMIC_RELAXED);
			ev_pending_db = 0u;
		}
	}
	if (ev_pending_db > 0u) {
		gsi_ring_ev_db(c);
		if (ev_pending_db > 1u) {
			__atomic_fetch_add(&g_ipa.db_batched_saved, ev_pending_db - 1u, __ATOMIC_RELAXED);
		}
	}
	return count;
}

/* ---- IPA v5.5 Immediate Commands, SRAM, Endpoints & Status Decoder -------------------------- */

int
hakios_ipa_decode_status_v55(const uint8_t *raw32, struct hakios_ipa_status_info *out)
{
	if (raw32 == NULL || out == NULL) {
		return EINVAL;
	}
	uint32_t w[8];
	for (uint32_t i = 0; i < 8u; i++) {
		w[i] = rd_le32(raw32 + 4u * i);
	}
	memset(out, 0, sizeof(*out));
	out->opcode = (uint8_t)(w[0] & 0xFFu);
	out->exception = (uint8_t)((w[0] >> 8) & 0xFFu);
	out->mask = (uint16_t)((w[0] >> 16) & 0xFFFFu);
	out->length = (uint16_t)(w[1] & 0xFFFFu);
	/* IPA v5.0/v5.5 relocated fields */
	out->src_endpoint = (uint8_t)((w[1] >> 16) & 0xFFu);
	out->router_local = ((w[1] >> 27) & 1u) != 0u;
	out->router_hash = ((w[1] >> 28) & 1u) != 0u;
	out->metadata = w[2];
	out->filter_rule = (uint16_t)((w[3] >> 4) & 0x3FFu);
	out->router_table = (uint8_t)((w[3] >> 14) & 0xFFu);
	out->router_rule = (uint16_t)((w[3] >> 22) & 0x3FFu);
	uint32_t tag_lo = ((w[4] >> 16) & 0xFFFFu) | ((w[5] & 0xFFFFu) << 16);
	uint32_t tag_hi = (w[5] >> 16) & 0xFFFFu;
	out->tag = ((uint64_t)tag_hi << 32) | (uint64_t)tag_lo;
	out->dst_endpoint = (uint8_t)((w[7] >> 16) & 0xFFu);
	out->ucp = ((w[7] >> 31) & 1u) != 0u;
	return 0;
}

static int
ipa_submit_imm_cmd(uint16_t opcode_with_opts, const void *payload, size_t payload_len)
{
	struct ipa_gsi_chan *cmd_ch = &g_ipa.chans[IPA_CHAN_CMD_TX];

	if (!cmd_ch->started || g_ipa.cmd_buf.va == NULL || payload_len > g_ipa.cmd_buf.size) {
		__atomic_fetch_add(&g_ipa.stats.imm_cmds_err, 1u, __ATOMIC_RELAXED);
		return EINVAL;
	}
	memcpy(g_ipa.cmd_buf.va, payload, payload_len);
	ipa_dma_sync(g_ipa.cmd_buf.va, payload_len, true);

	int rc = gsi_post_tre(cmd_ch, g_ipa.cmd_buf.iova, opcode_with_opts,
	    HAKIOS_GSI_TRE_TYPE_IMMD_CMD, HAKIOS_GSI_TRE_FLAG_IEOT, true);
	if (rc != 0) {
		__atomic_fetch_add(&g_ipa.stats.imm_cmds_err, 1u, __ATOMIC_RELAXED);
		return rc;
	}
	struct hakios_gsi_event ev;
	for (uint32_t i = 0; i < IPA_CMD_WAIT_ITERS; i++) {
		if (gsi_pop_event(cmd_ch, &ev)) {
			if (ev.code == HAKIOS_GSI_EVT_CODE_EOT ||
			    ev.code == HAKIOS_GSI_EVT_CODE_EOB ||
			    ev.code == HAKIOS_GSI_EVT_CODE_SUCCESS) {
				__atomic_fetch_add(&g_ipa.stats.imm_cmds_ok, 1u, __ATOMIC_RELAXED);
				return 0;
			}
			char lbuf[160];
			(void)snprintf(lbuf, sizeof(lbuf),
			    "imm_cmd FAIL op=0x%x code=0x%x type=0x%x chid=%u len=%u ptr=0x%llx",
			    (unsigned)opcode_with_opts, (unsigned)ev.code, (unsigned)ev.type,
			    (unsigned)ev.chid, (unsigned)ev.len,
			    (unsigned long long)ev.xfer_ptr);
			ipa_log(lbuf);
			__atomic_fetch_add(&g_ipa.stats.imm_cmds_err, 1u, __ATOMIC_RELAXED);
			return EIO;
		}
		ipa_udelay(50u);
	}
	__atomic_fetch_add(&g_ipa.stats.imm_cmds_err, 1u, __ATOMIC_RELAXED);
	return ETIMEDOUT;
}

static int
ipa_init_sram_and_canaries(void)
{
	uint32_t sz_reg = ipa_rd32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_SHARED_MEM_SIZE);
	uint32_t hw_size = (sz_reg & 0xFFFFu) * 8u;
	uint32_t hw_baddr = ((sz_reg >> 16) & 0xFFFFu) * 8u;

	if (hw_size == 0u || hw_size > HAKIOS_IPA_SRAM_SIZE) {
		hw_size = HAKIOS_IPA_SRAM_SIZE;
	}
	if (hw_baddr >= HAKIOS_IPA_SRAM_SIZE) {
		hw_baddr = 0u;
	}
	uint32_t sram_end = hw_baddr + hw_size;
	if (sram_end > HAKIOS_IPA_SRAM_SIZE) {
		sram_end = HAKIOS_IPA_SRAM_SIZE;
	}
	g_ipa.sram_size = hw_size;
	g_ipa.sram_baddr = hw_baddr;

	/* Zero non-uC SRAM (starting at sram_baddr + 0x1280) before writing canaries */
	for (uint32_t off = hw_baddr + 0x1280u; off + 4u <= sram_end; off += 4u) {
		ipa_wr32(HAKIOS_IPA_SPACE_SRAM, off, 0u);
	}
	for (uint32_t i = 0; i < SRAM_REGION_COUNT; i++) {
		const struct ipa_sram_region *r = &k_sram_regions[i];
		if ((uint32_t)r->offset + (uint32_t)r->size > hw_size) {
			continue;
		}
		uint32_t abs_off = hw_baddr + (uint32_t)r->offset;
		if (abs_off + (uint32_t)r->size > sram_end) {
			continue;
		}
		if (r->canaries == 2u && r->offset >= 8u && abs_off >= 8u) {
			ipa_wr32(HAKIOS_IPA_SPACE_SRAM, abs_off - 8u, IPA_CANARY_MAGIC);
			ipa_wr32(HAKIOS_IPA_SPACE_SRAM, abs_off - 4u, IPA_CANARY_MAGIC);
		}
	}

	/* Program LOCAL_PKT_PROC_CNTXT base to MODEM_PROC_CTX SRAM offset */
	uint32_t proc_off = g_ipa.sram_baddr + k_sram_regions[SRAM_MODEM_PROC_CTX].offset;
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_LOCAL_PKT_PROC_CNTXT, proc_off & 0x3FFFFu);
	return 0;
}

static int
ipa_submit_reg_write(uint32_t reg_off, uint32_t val, uint32_t mask)
{
	/* IPA v4.0+/v5.5 REGISTER_WRITE (0x0C): 16B payload, FULL_PIPELINE_CLEAR (2) in opcode[10:9] */
	uint8_t cmd16[16];
	uint64_t w0 = (((uint64_t)reg_off >> 5) & 0x7800ULL) |
	    (((uint64_t)(reg_off & 0xFFFFu)) << 16) |
	    (((uint64_t)val) << 32);
	wr_le64(cmd16 + 0u, w0);
	wr_le32(cmd16 + 8u, mask);
	wr_le32(cmd16 + 12u, 0u);
	return ipa_submit_imm_cmd(
	    (uint16_t)(HAKIOS_IPA_CMD_REGISTER_WRITE | (2u << 9)),
	    cmd16, sizeof(cmd16));
}

static int
ipa_init_tables_and_hdr(void)
{
	/* Zero rule lives at zero_page.iova (128-byte aligned, all zeros) */
	uint64_t zero_iova = g_ipa.zero_page.iova;

	/*
	 * Filter table (IPA v5.0 / v5.5 critical rule):
	 *   No global filter slot! Word[0] is raw filtered endpoint bitmap WITHOUT << 1 shift.
	 *   Followed by 1 zero-rule pointer per set endpoint bit (10 endpoints -> 11 * 8 = 88 B).
	 */
	uint8_t *flt = (uint8_t *)g_ipa.flt_tbl_buf.va;
	memset(flt, 0, g_ipa.flt_tbl_buf.size);
	wr_le64(flt + 0u, IPA_FILTERED_EP_MASK);
	for (uint32_t i = 0; i < IPA_FILTERED_EP_COUNT; i++) {
		wr_le64(flt + (size_t)(1u + i) * 8u, zero_iova);
	}
	ipa_dma_sync(flt, 128u, true);

	/* Route table: 19 entries (11 Modem + 8 AP) * 8 B = 152 B (0x98 B) */
	uint8_t *rt = (uint8_t *)g_ipa.rt_tbl_buf.va;
	memset(rt, 0, g_ipa.rt_tbl_buf.size);
	for (uint32_t i = 0; i < HAKIOS_IPA_TOTAL_ROUTE_COUNT; i++) {
		wr_le64(rt + (size_t)i * 8u, zero_iova);
	}
	ipa_dma_sync(rt, (size_t)HAKIOS_IPA_TOTAL_ROUTE_COUNT * 8u, true);

	/* 1. HDR_INIT_LOCAL for MODEM_HEADER + AP_HEADER */
	uint8_t hdr_cmd[16];
	memset(hdr_cmd, 0, sizeof(hdr_cmd));
	uint32_t hdr_sz = (uint32_t)k_sram_regions[SRAM_MODEM_HEADER].size +
	    (uint32_t)k_sram_regions[SRAM_AP_HEADER].size;
	uint32_t hdr_off = g_ipa.sram_baddr + k_sram_regions[SRAM_MODEM_HEADER].offset;
	wr_le64(hdr_cmd + 0u, zero_iova);
	wr_le32(hdr_cmd + 8u, (hdr_sz & 0xFFFu) | ((hdr_off & 0xFFFFu) << 12));
	int rc = ipa_submit_imm_cmd(HAKIOS_IPA_CMD_HDR_INIT_LOCAL, hdr_cmd, sizeof(hdr_cmd));
	if (rc != 0) {
		return rc;
	}

	/* 2. IPv4/IPv6 Filter & Routing table init commands (24-byte payload each) */
	static const struct {
		uint16_t opcode;
		enum ipa_sram_id hash_id;
		enum ipa_sram_id nhash_id;
		uint16_t tbl_bytes;
		bool     is_filter;
	} k_tbl_cmds[4] = {
		{ HAKIOS_IPA_CMD_IP_V4_FILTER_INIT,  SRAM_V4_FILTER_HASHED, SRAM_V4_FILTER, IPA_FILTER_TBL_BYTES, true  },
		{ HAKIOS_IPA_CMD_IP_V6_FILTER_INIT,  SRAM_V6_FILTER_HASHED, SRAM_V6_FILTER, IPA_FILTER_TBL_BYTES, true  },
		{ HAKIOS_IPA_CMD_IP_V4_ROUTING_INIT, SRAM_V4_ROUTE_HASHED,  SRAM_V4_ROUTE,  152u,                 false },
		{ HAKIOS_IPA_CMD_IP_V6_ROUTING_INIT, SRAM_V6_ROUTE_HASHED,  SRAM_V6_ROUTE,  152u,                 false },
	};

	for (uint32_t i = 0; i < 4u; i++) {
		uint64_t src_iova = k_tbl_cmds[i].is_filter ? g_ipa.flt_tbl_buf.iova : g_ipa.rt_tbl_buf.iova;
		uint64_t h_off = (uint64_t)(g_ipa.sram_baddr + k_sram_regions[k_tbl_cmds[i].hash_id].offset);
		uint64_t nh_off = (uint64_t)(g_ipa.sram_baddr + k_sram_regions[k_tbl_cmds[i].nhash_id].offset);
		uint64_t sz = k_tbl_cmds[i].tbl_bytes;
		uint64_t flags = (sz & 0xFFFULL) |
		    ((h_off & 0xFFFFULL) << 12) |
		    ((sz & 0xFFFULL) << 28) |
		    ((nh_off & 0xFFFFULL) << 40);
		uint8_t cmd24[24];
		wr_le64(cmd24 + 0u, src_iova);
		wr_le64(cmd24 + 8u, flags);
		wr_le64(cmd24 + 16u, src_iova);
		rc = ipa_submit_imm_cmd(k_tbl_cmds[i].opcode, cmd24, sizeof(cmd24));
		if (rc != 0) {
			return rc;
		}
	}

	/* 3. Disable per-endpoint filter caches (all filtered PROD EPs < 16) & router caches (route 0..18) */
	for (uint32_t ep = 0; ep < 16u; ep++) {
		if (((1ULL << ep) & IPA_FILTERED_EP_MASK) != 0ULL) {
			ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_FILTER_CACHE(ep), 0u);
		}
	}
	for (uint32_t r = 0; r < HAKIOS_IPA_TOTAL_ROUTE_COUNT; r++) {
		ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_ROUTER_CACHE(r), 0u);
	}
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_FILT_ROUT_CACHE_FLUSH, (1u << 0) | (1u << 4));
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_FILT_ROUT_CACHE_FLUSH, 0u);

	/*
	 * 4. Program IPA v5.5 global Filter/Router stats SRAM bases (0x0700..0x070C) and AP EE=0
	 * quota/tethering/drop bases & masks via IPA_IMM_CMD_REGISTER_WRITE (matching stock ipam.ko).
	 * Leaving 0x0700..0x070C at 0 causes the first Modem FNR-counted packet (idx 128..195) to
	 * write into protected uC/TZ SRAM (0x0800+), tripping MPSS IPA_CFG_HW_FATAL_IRQ & TZ crash.
	 */
	uint32_t fnr_base = g_ipa.sram_baddr + k_sram_regions[SRAM_STATS_FILTER_ROUTE].offset;
	const struct {
		uint32_t reg;
		uint32_t val;
	} k_stat_writes[13] = {
		{ HAKIOS_IPA_REG_STAT_FILTER_IPV4_BASE, fnr_base },
		{ HAKIOS_IPA_REG_STAT_FILTER_IPV6_BASE, fnr_base },
		{ HAKIOS_IPA_REG_STAT_ROUTER_IPV4_BASE, fnr_base },
		{ HAKIOS_IPA_REG_STAT_ROUTER_IPV6_BASE, fnr_base },
		{ HAKIOS_IPA_REG_STAT_QUOTA_BASE(0u),     g_ipa.sram_baddr + k_sram_regions[SRAM_STATS_QUOTA_AP].offset },
		{ HAKIOS_IPA_REG_STAT_TETHERING_BASE(0u), g_ipa.sram_baddr + k_sram_regions[SRAM_STATS_TETHERING].offset },
		{ HAKIOS_IPA_REG_STAT_DROP_CNT_BASE(0u),  g_ipa.sram_baddr + k_sram_regions[SRAM_STATS_DROP].offset },
		{ HAKIOS_IPA_REG_STAT_QUOTA_MASK_EE(0u, 0u),     0u },
		{ HAKIOS_IPA_REG_STAT_QUOTA_MASK_EE(0u, 1u),     0u },
		{ HAKIOS_IPA_REG_STAT_TETHERING_MASK_EE(0u, 0u), 0u },
		{ HAKIOS_IPA_REG_STAT_TETHERING_MASK_EE(0u, 1u), 0u },
		{ HAKIOS_IPA_REG_STAT_DROP_CNT_MASK_EE(0u, 0u),  0u },
		{ HAKIOS_IPA_REG_STAT_DROP_CNT_MASK_EE(0u, 1u),  0u },
	};
	for (uint32_t i = 0u; i < 13u; i++) {
		rc = ipa_submit_reg_write(k_stat_writes[i].reg, k_stat_writes[i].val, 0xFFFFFFFFu);
		if (rc != 0) {
			return rc;
		}
	}
	return 0;
}

static void
ipa_configure_global_regs(void)
{
	/* Disable all IPA interrupts and clear stale status (IRQ_SUSPEND has 2 banks: n=0..1) */
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_IRQ_EN, 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_IRQ_CLR, 0xFFFFFFFFu);
	for (uint32_t n = 0; n < 2u; n++) {
		ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_IRQ_SUSPEND_EN(n), 0u);
		ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_IRQ_SUSPEND_CLR(n), 0xFFFFFFFFu);
	}

	/* COMP_CFG (0x0048): set GSI_MULTI_INORDER_RD/WR_DIS (BIT7|BIT8); skip CLKON_CFG on IPA >= v4.5 */
	uint32_t comp_cfg = ipa_rd32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_COMP_CFG);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_COMP_CFG, comp_cfg | 0x180u);

	/* SM8750 QSB limits (RMW preserving [31:16]): WRITES[7:0]=0x8C, READS[7:0]=0x00 */
	uint32_t qsb_w = ipa_rd32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_QSB_MAX_WRITES);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_QSB_MAX_WRITES, (qsb_w & ~0xFFu) | 0x8Cu);
	uint32_t qsb_r = ipa_rd32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_QSB_MAX_READS);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_QSB_MAX_READS, qsb_r & ~0xFFu);

	/* Default exception/fragment route -> AP_LAN_RX (EP 17 on SM8750), retain header on default route */
	uint32_t route = (uint32_t)HAKIOS_IPA_EP_AP_LAN_RX |
	    ((uint32_t)HAKIOS_IPA_EP_AP_LAN_RX << 8) |
	    HAKIOS_IPA_ROUTE_DEF_RETAIN_HDR;
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ROUTE, route);

	/*
	 * IPA v5.5 QTIME_TIMESTAMP_CFG (0x04AC):
	 *   DPL bits were removed in v5.5! Program ONLY TAG_TIMESTAMP_LSB[12:8]=14 and NAT_TIMESTAMP_LSB[20:16]=24.
	 */
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_QTIME_TIMESTAMP_CFG,
	    (14u << 8) | (24u << 16));

	/* IPA v5.0+ 4-channel pulse granularity: 0=100us(3), 1=1ms(4), 2=10ms(5), 3=10ms(5) */
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_TIMERS_PULSE_GRAN_CFG,
	    (3u << 0) | (4u << 3) | (5u << 6) | (5u << 9));
	/* 19.2 MHz XO / 192 -> 100 kHz base pulse: set DIV_VALUE=191 first, then assert DIV_ENABLE */
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_TIMERS_XO_CLK_DIV_CFG, 191u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_TIMERS_XO_CLK_DIV_CFG, 191u | (1u << 31));
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_IDLE_INDICATION_CFG, 256u);

	/* Program all 5 source resource types x 8 groups */
	for (uint32_t t = 0; t < 5u; t++) {
		uint32_t v01 = ((uint32_t)k_src_rsrc[t][0].lo) | ((uint32_t)k_src_rsrc[t][0].hi << 8) |
		    ((uint32_t)k_src_rsrc[t][1].lo << 16) | ((uint32_t)k_src_rsrc[t][1].hi << 24);
		uint32_t v23 = ((uint32_t)k_src_rsrc[t][2].lo) | ((uint32_t)k_src_rsrc[t][2].hi << 8) |
		    ((uint32_t)k_src_rsrc[t][3].lo << 16) | ((uint32_t)k_src_rsrc[t][3].hi << 24);
		uint32_t v45 = ((uint32_t)k_src_rsrc[t][4].lo) | ((uint32_t)k_src_rsrc[t][4].hi << 8) |
		    ((uint32_t)k_src_rsrc[t][5].lo << 16) | ((uint32_t)k_src_rsrc[t][5].hi << 24);
		uint32_t v67 = ((uint32_t)k_src_rsrc[t][6].lo) | ((uint32_t)k_src_rsrc[t][6].hi << 8) |
		    ((uint32_t)k_src_rsrc[t][7].lo << 16) | ((uint32_t)k_src_rsrc[t][7].hi << 24);
		ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_SRC_RSRC_GRP_01(t), v01);
		ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_SRC_RSRC_GRP_23(t), v23);
		ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_SRC_RSRC_GRP_45(t), v45);
		ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_SRC_RSRC_GRP_67(t), v67);
	}

	/* Program all 3 destination resource types x 8 groups */
	for (uint32_t t = 0; t < 3u; t++) {
		uint32_t v01 = ((uint32_t)k_dst_rsrc[t][0].lo) | ((uint32_t)k_dst_rsrc[t][0].hi << 8) |
		    ((uint32_t)k_dst_rsrc[t][1].lo << 16) | ((uint32_t)k_dst_rsrc[t][1].hi << 24);
		uint32_t v23 = ((uint32_t)k_dst_rsrc[t][2].lo) | ((uint32_t)k_dst_rsrc[t][2].hi << 8) |
		    ((uint32_t)k_dst_rsrc[t][3].lo << 16) | ((uint32_t)k_dst_rsrc[t][3].hi << 24);
		uint32_t v45 = ((uint32_t)k_dst_rsrc[t][4].lo) | ((uint32_t)k_dst_rsrc[t][4].hi << 8) |
		    ((uint32_t)k_dst_rsrc[t][5].lo << 16) | ((uint32_t)k_dst_rsrc[t][5].hi << 24);
		uint32_t v67 = ((uint32_t)k_dst_rsrc[t][6].lo) | ((uint32_t)k_dst_rsrc[t][6].hi << 8) |
		    ((uint32_t)k_dst_rsrc[t][7].lo << 16) | ((uint32_t)k_dst_rsrc[t][7].hi << 24);
		ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_DST_RSRC_GRP_01(t), v01);
		ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_DST_RSRC_GRP_23(t), v23);
		ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_DST_RSRC_GRP_45(t), v45);
		ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_DST_RSRC_GRP_67(t), v67);
	}
}

static void
ipa_configure_cmd_and_lan_endpoints(void)
{
	/* AP_COMMAND_TX (EP 14): DMA mode targeting AP_LAN_RX (EP 17 on SM8750) */
	uint32_t ep_cmd = HAKIOS_IPA_EP_AP_CMD_TX;
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_CFG(ep_cmd), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_NAT(ep_cmd), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_HDR(ep_cmd), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_HDR_EXT(ep_cmd), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_MODE(ep_cmd),
	    3u | ((uint32_t)HAKIOS_IPA_EP_AP_LAN_RX << 4));
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_AGGR(ep_cmd), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_DEAGGR(ep_cmd), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_RSRC_GRP(ep_cmd), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_SEQ(ep_cmd), 0x00u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_STATUS(ep_cmd), 0u);

	/* AP_LAN_RX (EP 17 on SM8750): exception/status pipe, PIPE_REPLICATE_EN, TX_SEL=UL(0) */
	uint32_t ep_lan = HAKIOS_IPA_EP_AP_LAN_RX;
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_CFG(ep_lan),
	    HAKIOS_IPA_ENDP_CFG_PIPE_REPLICATE);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_HDR(ep_lan), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_HDR_EXT(ep_lan), (2u << 10));
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_AGGR(ep_lan),
	    1u | (4u << 2) | (6u << 5) | (5u << 12));
	/* HOLB sequence: disable first, configure 31 ms (gran=1ms, limit=31), double-write EN=1 */
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_HOLB_EN(ep_lan), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_HOLB_TMR(ep_lan), 0x011Fu);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_HOLB_EN(ep_lan), 1u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_HOLB_EN(ep_lan), 1u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_RSRC_GRP(ep_lan), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_PROD_CFG(ep_lan),
	    HAKIOS_IPA_PROD_CFG_TX_SEL_UL);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_STATUS(ep_lan), 1u);
}

static void
ipa_update_wan_qmap_regs(void)
{
	bool is_v5 = (g_ipa.qmap_mode == HAKIOS_QMAP_MODE_V5);
	bool ul_has_cs_hdr = is_v5 || (g_ipa.qmap_mode == HAKIOS_QMAP_MODE_V4 && g_ipa.ul_csum);
	bool dl_has_cs_offload = is_v5 || (g_ipa.qmap_mode == HAKIOS_QMAP_MODE_V4 && g_ipa.dl_csum);
	uint32_t ul_hdr_len = ul_has_cs_hdr ? 8u : 4u;
	uint32_t dl_hdr_len = is_v5 ? 8u : 4u;

	/*
	 * IPA v5.5 QMAPv5 (8B header = 4B base + 4B inline csum ext header):
	 *   - AP_MODEM_TX (EP 2): PIPE_REPLICATE_EN | CS_OFFLOAD_EN=INLINE(1) | CS_METADATA_HDR_OFFSET=1
	 *     AGGR_EN == BYPASS(0): leave HDR_OFST_PKT_SIZE_VALID=0 so HW never misparses single UL frames.
	 *   - AP_MODEM_RX (EP 24): PIPE_REPLICATE_EN | CS_OFFLOAD_EN=INLINE(1)
	 * QMAPv1 (4B header): CS_OFFLOAD_EN=NONE(0), preserving PIPE_REPLICATE_EN (BIT 9).
	 */
	uint32_t ep_tx = HAKIOS_IPA_EP_AP_MODEM_TX;
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_CFG(ep_tx),
	    (ul_has_cs_hdr ? ((1u << 1) | (1u << 3)) : 0u) | HAKIOS_IPA_ENDP_CFG_PIPE_REPLICATE);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_HDR(ep_tx),
	    (ul_hdr_len & 0x3Fu) | (1u << 6));

	uint32_t ep_rx = HAKIOS_IPA_EP_AP_MODEM_RX;
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_CFG(ep_rx),
	    (dl_has_cs_offload ? (1u << 1) : 0u) | HAKIOS_IPA_ENDP_CFG_PIPE_REPLICATE);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_HDR(ep_rx),
	    (dl_hdr_len & 0x3Fu) | (1u << 6) | (1u << 7) | (1u << 19) | (2u << 20));
}

static void
ipa_configure_wan_endpoints(void)
{
	/* AP_MODEM_TX (EP 2) & AP_MODEM_RX (EP 24): QMAP header length & checksum offload */
	ipa_update_wan_qmap_regs();

	/*
	 * AP_MODEM_TX (EP 2): WAN uplink (AGGR_EN == BYPASS(0)):
	 *   - HDR_EXT: HDR_ENDIANNESS=1 only (do NOT enable PAD_VALID/INC_PADDING; QMAPv5 byte 0 has NEXT_HDR=0x40)
	 *   - Do NOT write ENDP_INIT_HDR_META (CONS-only register, min_ep=13 on IPA v5.5)
	 *   - ENDP_STATUS: STATUS_EN=1 | STATUS_EP=22 (MODEM_AP_RX) | STATUS_PKT_SUPPRESS=BIT9 (0x22D)
	 *     Suppressing per-packet status avoids flooding MPSS Q6_WAN_CONS (EP 22 / Ch 7) on UL TX.
	 */
	uint32_t ep_tx = HAKIOS_IPA_EP_AP_MODEM_TX;
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_NAT(ep_tx), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_NAT_EXC_SUP(ep_tx), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_CONN_TRACK(ep_tx), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_HDR_EXT(ep_tx), (1u << 0));
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_MODE(ep_tx), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_AGGR(ep_tx), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_DEAGGR(ep_tx), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_RSRC_GRP(ep_tx), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_SEQ(ep_tx), 0x04u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_STATUS(ep_tx),
	    1u | ((uint32_t)HAKIOS_IPA_EP_MODEM_AP_RX << 1) |
	    HAKIOS_IPA_ENDP_STATUS_PKT_SUPPRESS);

	/* AP_MODEM_RX (EP 24 on SM8750): WAN downlink, BE metadata_mask=0xFF000000, TX_SEL=DL(1) */
	uint32_t ep_rx = HAKIOS_IPA_EP_AP_MODEM_RX;
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_HDR_EXT(ep_rx),
	    (1u << 0) | (1u << 1) | (1u << 3));
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_HDR_META(ep_rx), 0xFF000000u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_AGGR(ep_rx),
	    1u | (4u << 2) | (6u << 5) | (5u << 12) | (1u << 23));
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_HOLB_EN(ep_rx), 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_HOLB_TMR(ep_rx), 0x011Fu);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_HOLB_EN(ep_rx), 1u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_HOLB_EN(ep_rx), 1u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_RSRC_GRP(ep_rx), 1u);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_PROD_CFG(ep_rx),
	    HAKIOS_IPA_PROD_CFG_TX_SEL_DL);
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_STATUS(ep_rx), 0u);
}

static int
ipa_post_rx_pool(enum ipa_ap_chan_idx ch_idx, struct ipa_dma_mem *pool, uint32_t slots)
{
	struct ipa_gsi_chan *c = &g_ipa.chans[ch_idx];

	for (uint32_t i = 0; i < slots; i++) {
		uint32_t iova = pool->iova + i * HAKIOS_IPA_RX_BUF_SIZE;
		int rc = gsi_post_tre(c, iova, (uint16_t)HAKIOS_IPA_RX_BUF_SIZE,
		    HAKIOS_GSI_TRE_TYPE_XFER, HAKIOS_GSI_TRE_FLAG_IEOT, i + 1u == slots);
		if (rc != 0) {
			return rc;
		}
	}
	return 0;
}

static int
ipa_start_wan_channels(void)
{
	if (g_ipa.wan_chans_up) {
		return 0;
	}
	int rc = ipa_dma_alloc_mapped(&g_ipa.modem_rx_pool,
	    IPA_MODEM_RX_SLOTS * HAKIOS_IPA_RX_BUF_SIZE, IPA_SMMU_PAGE_BYTES);
	if (rc != 0) {
		return rc;
	}
	rc = ipa_dma_alloc_mapped(&g_ipa.modem_tx_pool,
	    IPA_MODEM_TX_SLOTS * HAKIOS_IPA_TX_BUF_SIZE, IPA_SMMU_PAGE_BYTES);
	if (rc != 0) {
		ipa_dma_free_mapped(&g_ipa.modem_rx_pool);
		return rc;
	}
	memset(g_ipa.tx_slot_busy, 0, sizeof(g_ipa.tx_slot_busy));
	g_ipa.tx_slot_cursor = 0u;

	rc = gsi_alloc_channel(IPA_CHAN_MODEM_TX);
	if (rc != 0) {
		goto err_cleanup;
	}
	rc = gsi_alloc_channel(IPA_CHAN_MODEM_RX);
	if (rc != 0) {
		goto err_cleanup;
	}
	ipa_configure_wan_endpoints();

	rc = gsi_start_channel(IPA_CHAN_MODEM_RX);
	if (rc != 0) {
		goto err_cleanup;
	}
	rc = ipa_post_rx_pool(IPA_CHAN_MODEM_RX, &g_ipa.modem_rx_pool, IPA_MODEM_RX_SLOTS);
	if (rc != 0) {
		goto err_cleanup;
	}
	rc = gsi_start_channel(IPA_CHAN_MODEM_TX);
	if (rc != 0) {
		goto err_cleanup;
	}
	ipa_rx_lock();
	ipa_tx_lock();
	__atomic_store_n(&g_ipa.tx_quiescing, false, __ATOMIC_RELEASE);
	__atomic_store_n(&g_ipa.wan_chans_up, true, __ATOMIC_RELEASE);
	ipa_tx_unlock();
	ipa_rx_unlock();
	return 0;

err_cleanup:
	(void)gsi_stop_and_reset_channel(IPA_CHAN_MODEM_TX, true);
	(void)gsi_stop_and_reset_channel(IPA_CHAN_MODEM_RX, true);
	ipa_dma_free_mapped(&g_ipa.modem_tx_pool);
	ipa_dma_free_mapped(&g_ipa.modem_rx_pool);
	{
		char ebuf[96];
		(void)snprintf(ebuf, sizeof(ebuf), "wan_chans start FAIL rc=%d", rc);
		ipa_log(ebuf);
	}
	return rc;
}

/* ---- QMAP v1 / v4 / v5 Encapsulation, Decapsulation & Flow Control -------------------------- */

static uint8_t
qmap_ip_version(const uint8_t *pkt, size_t len)
{
	if (pkt == NULL || len < 20u) {
		return 0u;
	}
	uint8_t ver = (uint8_t)(pkt[0] >> 4);
	if (ver == 4u && len >= 20u) {
		uint8_t ihl = (uint8_t)((pkt[0] & 0x0Fu) * 4u);
		if (ihl >= 20u && (size_t)ihl <= len) {
			return 4u;
		}
	} else if (ver == 6u && len >= 40u) {
		return 6u;
	}
	return 0u;
}

#define IPA_IPV6_MIN_MTU                1280u /* RFC 8200 mandatory minimum IPv6 link MTU */

/*
 * Bounded RFC 8200 IPv6 extension-header walker (max 4 headers: HBH=0, Routing=43, DestOpts=60).
 * Stops on Fragment Header (NH=44), validates 8-byte fragment header bounds, and reports *is_frag_out=true.
 */
static bool
ipa_ipv6_walk_ext_hdrs(const uint8_t *pkt, size_t len, uint8_t *proto_out,
    size_t *l4_off_out, bool *is_frag_out)
{
	if (pkt == NULL || len < 40u || (pkt[0] >> 4) != 6u) {
		return false;
	}
	uint8_t nh = pkt[6];
	size_t off = 40u;
	bool is_frag = false;
	for (uint32_t depth = 0u; depth < 4u; depth++) {
		if (nh == 44u) {
			if (off + 8u > len) {
				return false;
			}
			is_frag = true;
			break;
		}
		if (nh == 0u || nh == 43u || nh == 60u) {
			if (off + 2u > len) {
				return false;
			}
			size_t ext_len = ((size_t)pkt[off + 1u] + 1u) * 8u;
			if (ext_len > len - off) {
				return false;
			}
			nh = pkt[off];
			off += ext_len;
			continue;
		}
		break;
	}
	if (proto_out != NULL) {
		*proto_out = nh;
	}
	if (l4_off_out != NULL) {
		*l4_off_out = off;
	}
	if (is_frag_out != NULL) {
		*is_frag_out = is_frag;
	}
	return true;
}

/*
 * Shared pure-C QMAP v1/v4/v5 UL header writer:
 *   Used by both hakios_qmap_encap() (raw-buffer API) and single-copy XNU ipa_pdp_output()
 *   (which copies the mbuf payload ONCE straight into dst + hdr_len with zero tx_scratch bounce).
 */
static int
ipa_qmap_write_ul_hdr(enum hakios_qmap_mode mode, bool ul_csum, uint8_t mux_id,
    const uint8_t *ip_pkt, size_t ip_len, uint8_t *out, size_t out_cap,
    size_t *hdr_len_out, uint8_t *pad_out, size_t *total_out)
{
	if (out == NULL || ip_pkt == NULL || hdr_len_out == NULL ||
	    pad_out == NULL || total_out == NULL ||
	    mux_id < HAKIOS_IPA_MUX_MIN || mux_id > HAKIOS_IPA_MUX_MAX) {
		return EINVAL;
	}
	uint8_t ip_ver = qmap_ip_version(ip_pkt, ip_len);
	if (ip_ver == 0u || ip_len > 0xFF00u) {
		return EINVAL;
	}

	/*
	 * EP 2 (AP_MODEM_TX) leaves HDR_TOTAL_LEN_OR_PAD_VALID=0 in QMAPv5 mode (byte 0 carries NEXT_HDR=0x40):
	 * emit pad=0 on QMAPv5 UL so non-4B-aligned DNS/TCP packets never append trailing zero bytes into IP payload.
	 */
	uint8_t pad = (mode == HAKIOS_QMAP_MODE_V5) ? 0u : (uint8_t)((4u - (ip_len & 3u)) & 3u);
	size_t hdr_len = 4u;
	if (mode == HAKIOS_QMAP_MODE_V5 || (mode == HAKIOS_QMAP_MODE_V4 && ul_csum)) {
		hdr_len = 8u;
	}
	size_t total = hdr_len + ip_len + pad;
	if (total > out_cap || ip_len + pad > 0xFFFFu) {
		return ENOBUFS;
	}

	/* Base 4-byte QMAP header */
	out[0] = (uint8_t)(pad & HAKIOS_QMAP_FLAG_PAD_MASK);
	if (mode == HAKIOS_QMAP_MODE_V5) {
		out[0] |= HAKIOS_QMAP_FLAG_NEXT_HDR;
	}
	out[1] = mux_id;
	wr_be16(out + 2u, (uint16_t)(ip_len + pad));

	/* Detect fragmented IPv4/IPv6 (and chained IPv6 ext headers): never enable HW UL csum offload on fragments */
	bool is_frag = false;
	uint8_t l4_proto = 0u;
	size_t l4_off = 0u;
	if (ul_csum) {
		if (ip_ver == 4u) {
			l4_off = (size_t)(ip_pkt[0] & 0x0Fu) * 4u;
			l4_proto = ip_pkt[9];
			is_frag = ((rd_be16(ip_pkt + 6u) & 0x3FFFu) != 0u);
		} else {
			if (!ipa_ipv6_walk_ext_hdrs(ip_pkt, ip_len, &l4_proto, &l4_off, &is_frag)) {
				is_frag = true;
			}
		}
	}

	/* Optional 4-byte checksum offload header (v4 UL or v5 extension) */
	if (mode == HAKIOS_QMAP_MODE_V5) {
		out[4] = (uint8_t)(HAKIOS_QMAP_V5_TYPE_CSUM_OFFLOAD << 1);
		out[5] = (ul_csum && !is_frag) ? HAKIOS_QMAP_V5_CSUM_VALID : 0u;
		out[6] = 0u;
		out[7] = 0u;
	} else if (mode == HAKIOS_QMAP_MODE_V4 && ul_csum) {
		uint16_t start_off = (l4_off <= 0xFFFFu) ? (uint16_t)l4_off : 0u;
		uint16_t csum_info = 0u;
		if (!is_frag) {
			if (l4_proto == 6u && l4_off + 20u <= ip_len) {
				csum_info = HAKIOS_QMAP_V4_UL_ENABLED | 16u;
			} else if (l4_proto == 17u && l4_off + 8u <= ip_len) {
				csum_info = HAKIOS_QMAP_V4_UL_ENABLED | HAKIOS_QMAP_V4_UL_UDP | 6u;
			}
		}
		wr_be16(out + 4u, start_off);
		wr_be16(out + 6u, csum_info);
	}
	*hdr_len_out = hdr_len;
	*pad_out = pad;
	*total_out = total;
	return 0;
}

int
hakios_qmap_encap(enum hakios_qmap_mode mode, bool ul_csum, uint8_t mux_id,
    const uint8_t *ip_pkt, size_t ip_len, uint8_t *out, size_t out_cap, size_t *out_len)
{
	if (out_len == NULL) {
		return EINVAL;
	}
	size_t hdr_len = 0u, total = 0u;
	uint8_t pad = 0u;
	int rc = ipa_qmap_write_ul_hdr(mode, ul_csum, mux_id, ip_pkt, ip_len,
	    out, out_cap, &hdr_len, &pad, &total);
	if (rc != 0) {
		return rc;
	}
	memcpy(out + hdr_len, ip_pkt, ip_len);
	if (pad > 0u) {
		memset(out + hdr_len + ip_len, 0, pad);
	}
	*out_len = total;
	return 0;
}

int
hakios_qmap_decap(enum hakios_qmap_mode mode, bool dl_csum,
    const uint8_t *buf, size_t len, hakios_ipa_rx_fn rx_cb, void *rx_ctx,
    uint32_t *ctrl_frames_out, uint32_t *drop_out)
{
	if (buf == NULL || len == 0u) {
		return EINVAL;
	}
	size_t off = 0u;
	int delivered = 0;

	while (off < len) {
		if (len - off < 4u) {
			if (drop_out != NULL) {
				(*drop_out)++;
			}
			break;
		}
		uint8_t flags = buf[off + 0u];
		uint8_t mux_id = buf[off + 1u];
		uint16_t pkt_len = rd_be16(buf + off + 2u);
		bool is_cmd = (flags & HAKIOS_QMAP_FLAG_CMD) != 0u;
		bool next_hdr = (flags & HAKIOS_QMAP_FLAG_NEXT_HDR) != 0u;
		uint8_t pad = flags & HAKIOS_QMAP_FLAG_PAD_MASK;
		off += 4u;

		/* Parse optional QMAPv5 chained 4-byte extension headers */
		bool csum_valid = false;
		if (next_hdr) {
			uint32_t ext_guard = 0u;
			for (;;) {
				if (len - off < 4u || ext_guard >= 8u) {
					if (drop_out != NULL) {
						(*drop_out)++;
					}
					return delivered;
				}
				uint8_t hdr_info = buf[off + 0u];
				uint8_t csum_info = buf[off + 1u];
				uint8_t hdr_type = (uint8_t)((hdr_info >> 1) & 0x7Fu);
				if (hdr_type == HAKIOS_QMAP_V5_TYPE_CSUM_OFFLOAD &&
				    (csum_info & HAKIOS_QMAP_V5_CSUM_VALID) != 0u) {
					csum_valid = true;
				}
				off += 4u;
				ext_guard++;
				if ((hdr_info & HAKIOS_QMAP_V5_HDR_NEXT) == 0u) {
					break;
				}
			}
		}

		if (pkt_len == 0u || (size_t)pkt_len > len - off) {
			if (drop_out != NULL) {
				(*drop_out)++;
			}
			break;
		}
		const uint8_t *payload = buf + off;
		size_t frame_len = (size_t)pkt_len;
		off += frame_len;

		if (is_cmd) {
			if (ctrl_frames_out != NULL) {
				(*ctrl_frames_out)++;
			}
			continue;
		}

		/* Optional QMAPv4 8-byte downlink checksum trailer (appended after payload+pad) */
		if (mode == HAKIOS_QMAP_MODE_V4 && dl_csum) {
			if (frame_len <= 8u) {
				if (drop_out != NULL) {
					(*drop_out)++;
				}
				continue;
			}
			const uint8_t *tr = payload + frame_len - 8u;
			if ((tr[1] & HAKIOS_QMAP_V4_DL_VALID) != 0u) {
				csum_valid = true;
			}
			frame_len -= 8u;
		}

		if ((size_t)pad >= frame_len) {
			if (drop_out != NULL) {
				(*drop_out)++;
			}
			continue;
		}
		size_t ip_len = frame_len - (size_t)pad;
		uint8_t ip_ver = qmap_ip_version(payload, ip_len);
		if (ip_ver == 0u || mux_id < HAKIOS_IPA_MUX_MIN || mux_id > HAKIOS_IPA_MUX_MAX) {
			if (drop_out != NULL) {
				(*drop_out)++;
			}
			continue;
		}
		if (rx_cb != NULL) {
			rx_cb(rx_ctx, mux_id, ip_ver, payload, ip_len, csum_valid);
		}
		delivered++;
	}
	return delivered;
}

/* Requires g_ipa_tx_lock held */
static int
ipa_send_raw_qmap_frame_locked(const uint8_t *frame, size_t frame_len)
{
	struct ipa_gsi_chan *tx = &g_ipa.chans[IPA_CHAN_MODEM_TX];

	if (!g_ipa.initialized || g_ipa.tx_quiescing || !g_ipa.wan_chans_up ||
	    !tx->started || g_ipa.modem_tx_pool.va == NULL ||
	    frame == NULL || frame_len == 0u || frame_len > HAKIOS_IPA_TX_BUF_SIZE) {
		return EINVAL;
	}
	int slot = -1;
	for (uint32_t i = 0; i < IPA_MODEM_TX_SLOTS; i++) {
		uint32_t idx = (g_ipa.tx_slot_cursor + i) % IPA_MODEM_TX_SLOTS;
		if (!g_ipa.tx_slot_busy[idx]) {
			slot = (int)idx;
			g_ipa.tx_slot_cursor = (uint16_t)((idx + 1u) % IPA_MODEM_TX_SLOTS);
			break;
		}
	}
	if (slot < 0) {
		return ENOBUFS;
	}
	uint8_t *dst = (uint8_t *)g_ipa.modem_tx_pool.va + (size_t)slot * HAKIOS_IPA_TX_BUF_SIZE;
	uint32_t iova = g_ipa.modem_tx_pool.iova + (uint32_t)slot * HAKIOS_IPA_TX_BUF_SIZE;
	memcpy(dst, frame, frame_len);
	ipa_dma_sync(dst, frame_len, true);

	int rc = gsi_post_tre(tx, iova, (uint16_t)frame_len,
	    HAKIOS_GSI_TRE_TYPE_XFER, HAKIOS_GSI_TRE_FLAG_IEOT, false);
	if (rc != 0) {
		(void)ipa_tx_flush_ul_batch_locked();
		return rc;
	}
	if (g_ipa.tx_slot_busy[slot] == 0u) {
		g_ipa.tx_slot_busy[slot] = 1u;
		g_ipa.tx_slots_in_use++;
	}
	/* QMAP control frames ALWAYS flush immediately (zero-batch) alongside any pending UL TREs */
	g_ipa.tx_ul_pending_tres++;
	(void)ipa_tx_flush_ul_batch_locked();
	return 0;
}

/* Requires g_ipa_rx_lock held (acquires g_ipa_tx_lock strictly after g_ipa_rx_lock) */
static bool
ipa_handle_qmap_ctrl_replies(const uint8_t *buf, size_t len)
{
	size_t off = 0u;
	bool need_tx_wake = false;

	while (off + 4u <= len) {
		uint8_t flags = buf[off + 0u];
		uint8_t mux_id = buf[off + 1u];
		uint16_t pkt_len = rd_be16(buf + off + 2u);
		size_t hdr_skip = 4u;
		bool ext_ok = true;
		if ((flags & HAKIOS_QMAP_FLAG_NEXT_HDR) != 0u) {
			uint32_t ext_guard = 0u;
			bool more = true;
			while (more) {
				if (len - off < hdr_skip + 4u || ext_guard >= 8u) {
					ext_ok = false;
					break;
				}
				uint8_t hi = buf[off + hdr_skip];
				hdr_skip += 4u;
				ext_guard++;
				more = ((hi & HAKIOS_QMAP_V5_HDR_NEXT) != 0u);
			}
		}
		if (!ext_ok || pkt_len == 0u || (size_t)pkt_len > len - off - hdr_skip) {
			break;
		}
		if ((flags & HAKIOS_QMAP_FLAG_CMD) != 0u && pkt_len >= 8u &&
		    8u + (size_t)pkt_len <= sizeof(g_ipa.ctrl_tx_scratch)) {
			const uint8_t *cmd = buf + off + hdr_skip;
			uint8_t cmd_name = cmd[0];
			uint8_t cmd_type = cmd[1] & 0x03u;
			if (cmd_type == HAKIOS_QMAP_CMD_TYPE_REQ) {
				uint8_t ack_type = (cmd_name == HAKIOS_QMAP_CMD_FLOW_DISABLE ||
				    cmd_name == HAKIOS_QMAP_CMD_FLOW_ENABLE)
				    ? HAKIOS_QMAP_CMD_TYPE_ACK : HAKIOS_QMAP_CMD_TYPE_UNSUPPORTED;
				ipa_tx_lock();
				if (mux_id >= HAKIOS_IPA_MUX_MIN && mux_id <= HAKIOS_IPA_MUX_MAX) {
					struct ipa_pdp_ctx *pdp = &g_ipa.pdp[mux_id - 1u];
					if (cmd_name == HAKIOS_QMAP_CMD_FLOW_DISABLE) {
						pdp->congested = true;
						pdp->congested_since_ms = ipa_now_ms();
						__atomic_fetch_add(&g_ipa.tx_fc_disable_rx, 1u, __ATOMIC_RELAXED);
					} else if (cmd_name == HAKIOS_QMAP_CMD_FLOW_ENABLE) {
						pdp->congested = false;
						pdp->congested_since_ms = 0ULL;
						__atomic_fetch_add(&g_ipa.tx_fc_enable_rx, 1u, __ATOMIC_RELAXED);
						need_tx_wake = true;
					}
				}
				bool is_v5 = (g_ipa.qmap_mode == HAKIOS_QMAP_MODE_V5);
				size_t out_hdr = is_v5 ? 8u : 4u;
				g_ipa.ctrl_tx_scratch[0] = (uint8_t)(HAKIOS_QMAP_FLAG_CMD |
				    (is_v5 ? HAKIOS_QMAP_FLAG_NEXT_HDR : 0u));
				g_ipa.ctrl_tx_scratch[1] = mux_id;
				wr_be16(g_ipa.ctrl_tx_scratch + 2u, pkt_len);
				if (is_v5) {
					g_ipa.ctrl_tx_scratch[4] = (uint8_t)(HAKIOS_QMAP_V5_TYPE_CSUM_OFFLOAD << 1);
					g_ipa.ctrl_tx_scratch[5] = 0u;
					g_ipa.ctrl_tx_scratch[6] = 0u;
					g_ipa.ctrl_tx_scratch[7] = 0u;
				}
				memcpy(g_ipa.ctrl_tx_scratch + out_hdr, cmd, pkt_len);
				g_ipa.ctrl_tx_scratch[out_hdr + 1u] = (uint8_t)((cmd[1] & 0xFCu) | ack_type);
				if (ipa_send_raw_qmap_frame_locked(g_ipa.ctrl_tx_scratch, out_hdr + (size_t)pkt_len) == 0) {
					g_ipa.stats.qmap_ctrl_ack_tx++;
				}
				ipa_tx_unlock();
			}
		}
		off += hdr_skip + pkt_len;
	}
	return need_tx_wake;
}

/* ---- QMI IPA (svc = 49) Wire Protocol & Handshake Engine ------------------------------------ */

static size_t
qmi_append_tlv(uint8_t *dst, size_t cap, size_t pos, uint8_t type, const void *val, uint16_t vlen)
{
	if (pos + 3u + (size_t)vlen > cap) {
		return pos;
	}
	dst[pos + 0u] = type;
	wr_le16(dst + pos + 1u, vlen);
	if (vlen > 0u && val != NULL) {
		memcpy(dst + pos + 3u, val, vlen);
	}
	return pos + 3u + (size_t)vlen;
}

static size_t
qmi_append_u8(uint8_t *dst, size_t cap, size_t pos, uint8_t type, uint8_t v)
{
	return qmi_append_tlv(dst, cap, pos, type, &v, 1u);
}

static size_t
qmi_append_u32(uint8_t *dst, size_t cap, size_t pos, uint8_t type, uint32_t v)
{
	uint8_t tmp[4];
	wr_le32(tmp, v);
	return qmi_append_tlv(dst, cap, pos, type, tmp, 4u);
}

static size_t
qmi_append_pair(uint8_t *dst, size_t cap, size_t pos, uint8_t type, uint32_t a, uint32_t b)
{
	uint8_t tmp[8];
	wr_le32(tmp + 0u, a);
	wr_le32(tmp + 4u, b);
	return qmi_append_tlv(dst, cap, pos, type, tmp, 8u);
}

static size_t
qmi_append_fnr_stats(uint8_t *dst, size_t cap, size_t pos, uint8_t type,
    uint32_t start_addr, uint32_t size, uint8_t start_idx, uint8_t end_idx)
{
	uint8_t tmp[10];
	wr_le32(tmp + 0u, start_addr);
	wr_le32(tmp + 4u, size);
	tmp[8] = start_idx;
	tmp[9] = end_idx;
	return qmi_append_tlv(dst, cap, pos, type, tmp, 10u);
}

static size_t
qmi_append_rsp_result(uint8_t *dst, size_t cap, size_t pos, uint16_t result, uint16_t error)
{
	uint8_t tmp[4];
	wr_le16(tmp + 0u, result);
	wr_le16(tmp + 2u, error);
	return qmi_append_tlv(dst, cap, pos, 0x02u, tmp, 4u);
}

static void
ipa_try_finish_handshake(void)
{
	if (!g_ipa.modem_init_acked) {
		return;
	}
	/*
	 * Stock SM8750 ipam.ko (ipa3_q6_clnt_svc_arrive @ 0x910e8..0x912ac):
	 * On SSR bootup (TLV 0x18 is_ssr_bootup / skip_uc=1), uC is already resident so MPSS
	 * skips uC reload and never sends 0x0035 DRV_INIT_COMPLETE even though 0x0021 RSP
	 * still carries pending=1. Only wait for 0x0035 on cold boot (skip_uc=0).
	 */
	if (g_ipa.modem_init_pending && !g_ipa.modem_drv_complete && !g_ipa.modem_init_skip_uc) {
		return;
	}
	if (!g_ipa.wan_chans_up) {
		if (ipa_start_wan_channels() != 0) {
			return;
		}
	}
	if (g_ipa.modem_ind_subscribed && !g_ipa.init_complete_ind_sent && g_ipa.ops.qmi_send != NULL) {
		uint8_t body[16];
		size_t blen = qmi_append_rsp_result(body, sizeof(body), 0u, 0u, 0u);
		uint16_t txn = ++g_ipa.qmi_txn_seq;
		int irc = g_ipa.ops.qmi_send(g_ipa.ops_ctx, g_ipa.modem_ind_node, g_ipa.modem_ind_port,
		    HAKIOS_QMI_CTRL_IND, txn, HAKIOS_QMI_IPA_MSG_INIT_COMPLETE_IND, body, blen);
		if (irc == 0) {
			g_ipa.init_complete_ind_sent = true;
			__atomic_fetch_add(&g_ipa.stats.qmi_init_ind_tx, 1u, __ATOMIC_RELAXED);
		} else {
			char lbuf[128];
			(void)snprintf(lbuf, sizeof(lbuf),
			    "qmi tx 0x0022 INIT_COMPLETE_IND -> %u:%u rc=%d",
			    g_ipa.modem_ind_node, g_ipa.modem_ind_port, irc);
			ipa_log(lbuf);
		}
	}
	bool became_ready = false;
	ipa_rx_lock();
	ipa_tx_lock();
	if (__atomic_load_n(&g_ipa.state, __ATOMIC_ACQUIRE) != HAKIOS_IPA_STATE_DATA_READY) {
		__atomic_store_n(&g_ipa.state, HAKIOS_IPA_STATE_DATA_READY, __ATOMIC_RELEASE);
		became_ready = true;
	}
	ipa_tx_unlock();
	ipa_rx_unlock();
	if (became_ready) {
		ipa_rx_mbuf_cache_refill_unlocked(true);
		char lbuf[96];
		(void)snprintf(lbuf, sizeof(lbuf),
		    "state -> DATA_READY (uc=%u ind_sent=%u)",
		    __atomic_load_n(&g_ipa.uc_ready, __ATOMIC_ACQUIRE) ? 1u : 0u,
		    g_ipa.init_complete_ind_sent ? 1u : 0u);
		ipa_log(lbuf);
	}
}

static void
ipa_try_send_init_modem_driver(void)
{
	/*
	 * SM8750 loads ipa_fws from AP via PAS 15 (modem_init=false): MPSS does NOT assert
	 * SMP2P "ipa" bit 1 (ipa-setup-ready). Send 0x0021 as soon as HW is up and MPSS QMI
	 * IPA server (svc=49 inst=2) arrives.
	 */
	if (__atomic_load_n(&g_ipa.state, __ATOMIC_ACQUIRE) != HAKIOS_IPA_STATE_HW_UP ||
	    !g_ipa.mpss_qmi_online || g_ipa.modem_init_sent || g_ipa.ops.qmi_send == NULL) {
		return;
	}
	uint32_t b = g_ipa.sram_baddr;
	uint32_t rt_hi = HAKIOS_IPA_MODEM_ROUTE_COUNT - 1u;
	uint8_t skip_uc = __atomic_load_n(&g_ipa.uc_ready, __ATOMIC_ACQUIRE) ? 1u : 0u;
	uint8_t body[IPA_QMI_MAX_BODY];
	size_t pos = 0u;

	pos = qmi_append_u32(body, sizeof(body), pos, 0x10u, HAKIOS_QMI_IPA_PLATFORM_ANDROID);
	pos = qmi_append_pair(body, sizeof(body), pos, 0x11u,
	    b + k_sram_regions[SRAM_MODEM_HEADER].offset,
	    b + k_sram_regions[SRAM_MODEM_HEADER].offset + k_sram_regions[SRAM_MODEM_HEADER].size - 1u);
	pos = qmi_append_pair(body, sizeof(body), pos, 0x12u,
	    b + k_sram_regions[SRAM_V4_ROUTE].offset, rt_hi);
	pos = qmi_append_pair(body, sizeof(body), pos, 0x13u,
	    b + k_sram_regions[SRAM_V6_ROUTE].offset, rt_hi);
	pos = qmi_append_u32(body, sizeof(body), pos, 0x14u,
	    b + k_sram_regions[SRAM_V4_FILTER].offset);
	pos = qmi_append_u32(body, sizeof(body), pos, 0x15u,
	    b + k_sram_regions[SRAM_V6_FILTER].offset);
	pos = qmi_append_pair(body, sizeof(body), pos, 0x16u,
	    b + k_sram_regions[SRAM_MODEM].offset, k_sram_regions[SRAM_MODEM].size);
	pos = qmi_append_u32(body, sizeof(body), pos, 0x17u, HAKIOS_IPA_EP_AP_MODEM_RX);
	/* TLV 0x18 (is_ssr_bootup / skip_uc_load): omit on cold boot, send 1 only after SSR */
	if (skip_uc != 0u) {
		pos = qmi_append_u8(body, sizeof(body), pos, 0x18u, skip_uc);
	}
	pos = qmi_append_pair(body, sizeof(body), pos, 0x19u,
	    b + k_sram_regions[SRAM_MODEM_PROC_CTX].offset,
	    b + k_sram_regions[SRAM_MODEM_PROC_CTX].offset + k_sram_regions[SRAM_MODEM_PROC_CTX].size - 1u);
	pos = qmi_append_pair(body, sizeof(body), pos, 0x1Bu,
	    b + k_sram_regions[SRAM_V4_ROUTE_HASHED].offset, rt_hi);
	pos = qmi_append_pair(body, sizeof(body), pos, 0x1Cu,
	    b + k_sram_regions[SRAM_V6_ROUTE_HASHED].offset, rt_hi);
	pos = qmi_append_u32(body, sizeof(body), pos, 0x1Du,
	    b + k_sram_regions[SRAM_V4_FILTER_HASHED].offset);
	pos = qmi_append_u32(body, sizeof(body), pos, 0x1Eu,
	    b + k_sram_regions[SRAM_V6_FILTER_HASHED].offset);
	pos = qmi_append_u32(body, sizeof(body), pos, 0x1Fu,
	    b + k_sram_regions[SRAM_STATS_QUOTA_MODEM].offset);
	pos = qmi_append_u32(body, sizeof(body), pos, 0x20u,
	    k_sram_regions[SRAM_STATS_QUOTA_MODEM].size);
	pos = qmi_append_u32(body, sizeof(body), pos, 0x21u,
	    b + k_sram_regions[SRAM_STATS_DROP].offset);
	pos = qmi_append_u32(body, sizeof(body), pos, 0x22u,
	    k_sram_regions[SRAM_STATS_DROP].size);
	pos = qmi_append_fnr_stats(body, sizeof(body), pos, 0x23u,
	    b + k_sram_regions[SRAM_STATS_FILTER_ROUTE].offset,
	    HAKIOS_IPA_Q6_FNR_STATS_SIZE,
	    (uint8_t)HAKIOS_IPA_Q6_FNR_START_IDX,
	    (uint8_t)HAKIOS_IPA_Q6_FNR_END_IDX);
	pos = qmi_append_pair(body, sizeof(body), pos, 0x24u, 0u, HAKIOS_IPA_Q6_SMEM_SIZE);
	if (g_ipa.q6_smem_mapped && g_ipa.q6_smem_pa != 0ULL) {
		pos = qmi_append_pair(body, sizeof(body), pos, 0x25u,
		    (uint32_t)g_ipa.q6_smem_pa, HAKIOS_IPA_Q6_PERIPH_STATS_SIZE);
	}

	uint16_t txn = ++g_ipa.qmi_txn_seq;
	int qrc = g_ipa.ops.qmi_send(g_ipa.ops_ctx, g_ipa.mpss_qmi_node, g_ipa.mpss_qmi_port,
	    HAKIOS_QMI_CTRL_REQ, txn, HAKIOS_QMI_IPA_MSG_INIT_MODEM_DRV, body, pos);
	if (qrc == 0) {
		g_ipa.modem_init_sent = true;
		g_ipa.modem_init_skip_uc = (skip_uc != 0u);
		__atomic_fetch_add(&g_ipa.stats.qmi_init_req_tx, 1u, __ATOMIC_RELAXED);
		ipa_rx_lock();
		ipa_tx_lock();
		__atomic_store_n(&g_ipa.state, HAKIOS_IPA_STATE_HANDSHAKE_SENT, __ATOMIC_RELEASE);
		ipa_tx_unlock();
		ipa_rx_unlock();
	} else {
		char lbuf[192];
		(void)snprintf(lbuf, sizeof(lbuf),
		    "qmi tx 0x0021 INIT_MODEM_DRV -> %u:%u (len=%zu rt_hi=%u ctrl_ep=%u skip_uc=%u smem=0x%x pstats=0x%llx rc=%d)",
		    g_ipa.mpss_qmi_node, g_ipa.mpss_qmi_port, pos, rt_hi,
		    (unsigned)HAKIOS_IPA_EP_AP_MODEM_RX, (unsigned)skip_uc,
		    (unsigned)HAKIOS_IPA_Q6_SMEM_SIZE,
		    (unsigned long long)(g_ipa.q6_smem_mapped ? g_ipa.q6_smem_pa : 0ULL), qrc);
		ipa_log(lbuf);
	}
}

static int
ipa_commit_ep2_flt_slot(bool is_v6, uint64_t rule_iova)
{
	if (!g_ipa.initialized || g_ipa.flt_tbl_buf.va == NULL ||
	    !g_ipa.chans[IPA_CHAN_CMD_TX].started || (rule_iova & 0x7FULL) != 0ULL) {
		return EINVAL;
	}
	uint8_t *slot_va = (uint8_t *)g_ipa.flt_tbl_buf.va + 128u;
	uint64_t slot_iova = (uint64_t)g_ipa.flt_tbl_buf.iova + 128ULL;
	wr_le64(slot_va, rule_iova);
	ipa_dma_sync(slot_va, 8u, true);

	const enum ipa_sram_id ids[2] = {
		is_v6 ? SRAM_V6_FILTER : SRAM_V4_FILTER,
		is_v6 ? SRAM_V6_FILTER_HASHED : SRAM_V4_FILTER_HASHED,
	};
	for (uint32_t i = 0u; i < 2u; i++) {
		uint32_t sram_off = g_ipa.sram_baddr + k_sram_regions[ids[i]].offset + IPA_EP2_FLT_SLOT_OFF;
		uint8_t dma_cmd[16];
		/* IPA v4.0+/v5.5 DMA_SHARED_MEM: direction=0 (SYS->LOCAL), pipeline clear goes in TRE opcode[10:9] */
		uint64_t w0 = ((uint64_t)8u << 16) |
		    ((uint64_t)(sram_off & 0xFFFFu) << 32);
		wr_le64(dma_cmd + 0u, w0);
		wr_le64(dma_cmd + 8u, slot_iova);
		int rc = ipa_submit_imm_cmd(
		    (uint16_t)(HAKIOS_IPA_CMD_DMA_SHARED_MEM | (2u << 9)),
		    dma_cmd, sizeof(dma_cmd));
		if (rc != 0) {
			return rc;
		}
	}
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_FILT_ROUT_CACHE_FLUSH, (1u << 0) | (1u << 4));
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_FILT_ROUT_CACHE_FLUSH, 0u);
	return 0;
}

/*
 * Compile one QMI 150-byte ipa_filter_rule_type_v01 entry into an IPA v5.5 hardware filter rule.
 * Returns total 8-byte-aligned bytes written to dst, or 0 on overflow/invalid input.
 */
static size_t
ipa_compile_qmi_flt_rule_v55(uint8_t *dst, size_t cap, const uint8_t *r150,
    uint32_t action, bool rt_valid, uint32_t rt_idx, uint32_t rule_id, uint8_t prio)
{
	if (dst == NULL || r150 == NULL || cap < 160u) {
		return 0u;
	}
	uint16_t eq_bm = rd_le16(r150 + 0u);
	uint8_t tos_pres = r150[2];
	uint8_t proto_pres = r150[4];
	uint8_t proto_val = r150[5];
	uint8_t num_rng16 = r150[6];
	uint8_t num_meq32 = r150[17];
	uint8_t tc_pres = r150[36];
	uint8_t tc_val = r150[37];
	uint8_t flow_pres = r150[38];
	uint32_t flow_val = rd_le32(r150 + 39u);
	uint8_t eq16_pres = r150[43];
	uint8_t eq32_pres = r150[47];
	uint8_t num_ihl_meq32 = r150[53];
	uint8_t num_meq128 = r150[72];
	uint8_t meta_pres = r150[139];

	if (num_rng16 > 2u) num_rng16 = 2u;
	if (num_meq32 > 2u) num_meq32 = 2u;
	if (num_ihl_meq32 > 2u) num_ihl_meq32 = 2u;
	if (num_meq128 > 2u) num_meq128 = 2u;

	uint32_t hw_rule_id = (rule_id < 0x3FFu) ? rule_id : (rule_id & 0x3FEu);
	uint32_t hw_act = (action <= 3u) ? action : 0u;
	uint32_t hw_rt = rt_valid ? (rt_idx & 0xFFu) : 0u;

	/* Match-all rule (eq_bm == 0): emit OFFSET_MEQ32_0 (bit 5), retain_hdr=1 (BIT 62) */
	if (eq_bm == 0u) {
		memset(dst, 0, 24u);
		uint64_t hdr = (1ULL << 5) |
		    ((uint64_t)hw_rt << 16) |
		    ((uint64_t)prio << 32) |
		    ((uint64_t)hw_rule_id << 42) |
		    ((uint64_t)hw_act << 52) |
		    (1ULL << 62);
		wr_le64(dst + 0u, hdr);
		return 24u;
	}

	uint32_t extra_n = (tos_pres != 0u ? 1u : 0u) +
	    (proto_pres != 0u ? 1u : 0u) +
	    (tc_pres != 0u ? 1u : 0u) +
	    (uint32_t)num_meq128 +
	    (uint32_t)num_meq32 +
	    (uint32_t)num_ihl_meq32 +
	    (uint32_t)num_rng16 +
	    (eq32_pres != 0u ? 1u : 0u) +
	    (eq16_pres != 0u ? 1u : 0u);
	if (extra_n >= 14u) {
		return 0u;
	}
	size_t extra_pad = (extra_n == 0u) ? 0u : ((extra_n <= 8u) ? 8u : 16u);
	memset(dst, 0, 160u);

	/* All Q6 UL filter rules retain the 8B QMAPv5 header across EP 2 -> EP 22 routing (BIT 62) */
	uint64_t hdr = (uint64_t)eq_bm |
	    ((uint64_t)hw_rt << 16) |
	    ((uint64_t)prio << 32) |
	    ((uint64_t)hw_rule_id << 42) |
	    ((uint64_t)hw_act << 52) |
	    (1ULL << 62);
	wr_le64(dst + 0u, hdr);

	size_t ep = 8u;
	size_t bp = 8u + extra_pad;

	if (tos_pres != 0u) {
		/* IPA v5.5: TOS/PURE_ACK extra byte must be 0 */
		dst[ep++] = 0u;
	}
	if (proto_pres != 0u) {
		dst[ep++] = proto_val;
	}
	if (tc_pres != 0u) {
		dst[ep++] = tc_val;
	}
	for (uint32_t i = 0u; i < num_meq128; i++) {
		const uint8_t *e = r150 + 73u + (size_t)i * 33u;
		dst[ep++] = e[0];
		memcpy(dst + bp + 0u, e + 1u, 8u);   /* mask[0..7] */
		memcpy(dst + bp + 8u, e + 17u, 8u);  /* val[0..7] */
		memcpy(dst + bp + 16u, e + 9u, 8u);  /* mask[8..15] */
		memcpy(dst + bp + 24u, e + 25u, 8u); /* val[8..15] */
		bp += 32u;
	}
	for (uint32_t i = 0u; i < num_meq32; i++) {
		const uint8_t *e = r150 + 18u + (size_t)i * 9u;
		dst[ep++] = e[0];
		wr_le32(dst + bp + 0u, rd_le32(e + 1u));
		wr_le32(dst + bp + 4u, rd_le32(e + 5u));
		bp += 8u;
	}
	for (uint32_t i = 0u; i < num_ihl_meq32; i++) {
		const uint8_t *e = r150 + 54u + (size_t)i * 9u;
		dst[ep++] = e[0];
		wr_le32(dst + bp + 0u, rd_le32(e + 1u));
		wr_le32(dst + bp + 4u, rd_le32(e + 5u));
		bp += 8u;
	}
	if (meta_pres != 0u) {
		wr_le32(dst + bp + 0u, rd_le32(r150 + 141u));
		wr_le32(dst + bp + 4u, rd_le32(r150 + 145u));
		bp += 8u;
	}
	for (uint32_t i = 0u; i < num_rng16; i++) {
		const uint8_t *e = r150 + 7u + (size_t)i * 5u;
		dst[ep++] = e[0];
		wr_le16(dst + bp + 0u, rd_le16(e + 3u)); /* range_high first */
		wr_le16(dst + bp + 2u, rd_le16(e + 1u)); /* range_low second */
		bp += 4u;
	}
	if (eq32_pres != 0u) {
		dst[ep++] = r150[48];
		wr_le32(dst + bp + 0u, rd_le32(r150 + 49u));
		bp += 4u;
	}
	if (eq16_pres != 0u) {
		dst[ep++] = r150[44];
		wr_le16(dst + bp + 0u, rd_le16(r150 + 45u));
		wr_le16(dst + bp + 2u, 0u);
		bp += 4u;
	}
	if (flow_pres != 0u) {
		wr_le32(dst + bp + 0u, flow_val & 0xFFFFFu);
		bp += 4u;
	}
	if (ep > 8u + extra_pad) {
		return 0u;
	}
	return (bp + 7u) & ~(size_t)7u;
}

static int
ipa_handle_install_fltr_req(uint32_t src_node, uint32_t src_port, uint16_t txn_id,
    uint16_t msg_id, const uint8_t *tlvs, uint16_t tlv_len)
{
	uint32_t spec_ids[IPA_UL_FLT_MAX_RULES];
	uint32_t spec_hdls[IPA_UL_FLT_MAX_RULES];
	uint32_t ex_rule_ids[IPA_UL_FLT_MAX_RULES];
	uint32_t spec_cnt = 0u;
	uint32_t ex_cnt = 0u;
	uint32_t v4_cnt = 0u;
	uint32_t v6_cnt = 0u;
	size_t v4_pos = 0u;
	size_t v6_pos = 0u;
	bool seen_v4_num = false;
	bool seen_v6_num = false;
	uint32_t req_v4_num = 0u;
	uint32_t req_v6_num = 0u;
	bool v4_cleared_dst = false;
	bool v6_cleared_dst = false;

	bool have_r0 = false;
	uint32_t r0_ip = 0u, r0_act = 0u, r0_rt = 0u, r0_mux = 0u, r0_id = 0u;
	uint16_t r0_eq = 0u;

	bool is_ex_msg = (msg_id == HAKIOS_QMI_IPA_MSG_INSTALL_FLTR_EX ||
	    msg_id == HAKIOS_QMI_IPA_MSG_INSTALL_FLTR_EX_V01);

	/*
	 * A/B ping-pong double buffering: ALWAYS compile new UL filter rules into the
	 * inactive slot so IPA HW EP 2 DMA never observes an in-place overwrite during
	 * second-wave VoLTE QCI-1 dedicated-bearer filter updates.
	 */
	uint8_t v4_next = (uint8_t)((g_ipa.ul_flt_v4_active ^ 1u) & 1u);
	uint8_t v6_next = (uint8_t)((g_ipa.ul_flt_v6_active ^ 1u) & 1u);
	struct ipa_dma_mem *v4_dst = &g_ipa.ul_flt_v4_buf[v4_next];
	struct ipa_dma_mem *v6_dst = &g_ipa.ul_flt_v6_buf[v6_next];
	uint8_t *v4_buf = (uint8_t *)v4_dst->va;
	uint8_t *v6_buf = (uint8_t *)v6_dst->va;
	size_t v4_cap = (v4_buf != NULL && v4_dst->size > 16u) ? (v4_dst->size - 8u) : 0u;
	size_t v6_cap = (v6_buf != NULL && v6_dst->size > 16u) ? (v6_dst->size - 8u) : 0u;

	size_t p = 0u;
	while (p + 3u <= tlv_len) {
		uint8_t t = tlvs[p];
		uint16_t l = rd_le16(tlvs + p + 1u);
		if (p + 3u + l > tlv_len) {
			return EBADMSG;
		}
		const uint8_t *val = tlvs + p + 3u;
		if (t == 0x12u && l >= 4u) {
			seen_v4_num = true;
			req_v4_num = rd_le32(val);
		} else if (t == 0x13u && l >= 4u) {
			seen_v6_num = true;
			req_v6_num = rd_le32(val);
		}
		bool is_v01_spec = (msg_id == HAKIOS_QMI_IPA_MSG_INSTALL_FLTR && t == 0x10u);
		bool is_ex_spec = (msg_id == HAKIOS_QMI_IPA_MSG_INSTALL_FLTR && (t == 0x15u || t == 0x16u)) ||
		    (is_ex_msg && (t == 0x10u || t == 0x15u));

		if ((is_v01_spec || is_ex_spec) && l >= 1u) {
			uint8_t cnt = val[0];
			size_t elem_sz = is_v01_spec ? 172u : 173u;
			size_t avail = (l - 1u) / elem_sz;
			if ((size_t)cnt > avail) {
				cnt = (uint8_t)avail;
			}
			for (uint32_t i = 0u; i < (uint32_t)cnt; i++) {
				const uint8_t *e = val + 1u + (size_t)i * elem_sz;
				uint32_t spec_id = is_v01_spec ? rd_le32(e + 0u) : 0u;
				const uint8_t *body = is_v01_spec ? (e + 4u) : e;
				uint32_t ip_type = rd_le32(body + 0u);
				const uint8_t *r150 = body + 4u;
				uint32_t action = rd_le32(body + 154u);
				bool rt_valid = (body[158] != 0u);
				uint32_t rt_idx = rd_le32(body + 159u);
				bool mux_valid = (body[163] != 0u);
				uint32_t mux_id = rd_le32(body + 164u);
				uint32_t rule_id = is_v01_spec ? (i + 1u) : rd_le32(body + 168u);

				if (!have_r0) {
					have_r0 = true;
					r0_ip = ip_type;
					r0_act = action;
					r0_rt = rt_valid ? rt_idx : 0xFFu;
					r0_mux = mux_valid ? mux_id : 0u;
					r0_eq = rd_le16(r150 + 0u);
					r0_id = rule_id;
				}
				if (is_v01_spec && spec_cnt < IPA_UL_FLT_MAX_RULES) {
					spec_ids[spec_cnt] = spec_id;
					spec_hdls[spec_cnt] = 0x100u + spec_cnt;
					spec_cnt++;
				} else if (is_ex_spec && ex_cnt < IPA_UL_FLT_MAX_RULES) {
					ex_rule_ids[ex_cnt++] = rule_id;
				}

				if (ip_type == 0u && v4_buf != NULL && v4_cnt < IPA_UL_FLT_MAX_RULES) {
					if (!v4_cleared_dst) {
						memset(v4_buf, 0, v4_dst->size);
						v4_cleared_dst = true;
					}
					size_t w = ipa_compile_qmi_flt_rule_v55(v4_buf + v4_pos,
					    v4_cap - v4_pos, r150, action, rt_valid, rt_idx,
					    rule_id, (uint8_t)(v4_cnt + 1u));
					if (w > 0u) {
						v4_pos += w;
						v4_cnt++;
					}
				} else if (ip_type == 1u && v6_buf != NULL && v6_cnt < IPA_UL_FLT_MAX_RULES) {
					if (!v6_cleared_dst) {
						memset(v6_buf, 0, v6_dst->size);
						v6_cleared_dst = true;
					}
					size_t w = ipa_compile_qmi_flt_rule_v55(v6_buf + v6_pos,
					    v6_cap - v6_pos, r150, action, rt_valid, rt_idx,
					    rule_id, (uint8_t)(v6_cnt + 1u));
					if (w > 0u) {
						v6_pos += w;
						v6_cnt++;
					}
				}
			}
		}
		p += 3u + l;
	}

	int rc4 = 0, rc6 = 0;
	if (v4_cnt > 0u && v4_buf != NULL) {
		wr_le64(v4_buf + v4_pos, 0ULL);
		ipa_dma_sync(v4_buf, v4_pos + 8u, true);
		rc4 = ipa_commit_ep2_flt_slot(false, v4_dst->iova);
		if (rc4 == 0) {
			g_ipa.ul_flt_v4_active = v4_next;
			__atomic_store_n(&g_ipa.ul_flt_v4_cnt, v4_cnt, __ATOMIC_RELAXED);
		}
	} else if (__atomic_load_n(&g_ipa.ul_flt_v4_cnt, __ATOMIC_RELAXED) > 0u && g_ipa.zero_page.iova != 0u &&
	    ((seen_v4_num && req_v4_num == 0u) || (!seen_v4_num && !seen_v6_num && v6_cnt == 0u))) {
		rc4 = ipa_commit_ep2_flt_slot(false, g_ipa.zero_page.iova);
		if (rc4 == 0) {
			__atomic_store_n(&g_ipa.ul_flt_v4_cnt, 0u, __ATOMIC_RELAXED);
		}
	}
	if (v6_cnt > 0u && v6_buf != NULL) {
		wr_le64(v6_buf + v6_pos, 0ULL);
		ipa_dma_sync(v6_buf, v6_pos + 8u, true);
		rc6 = ipa_commit_ep2_flt_slot(true, v6_dst->iova);
		if (rc6 == 0) {
			g_ipa.ul_flt_v6_active = v6_next;
			__atomic_store_n(&g_ipa.ul_flt_v6_cnt, v6_cnt, __ATOMIC_RELAXED);
		}
	} else if (__atomic_load_n(&g_ipa.ul_flt_v6_cnt, __ATOMIC_RELAXED) > 0u && g_ipa.zero_page.iova != 0u &&
	    ((seen_v6_num && req_v6_num == 0u) || (!seen_v4_num && !seen_v6_num && v4_cnt == 0u))) {
		rc6 = ipa_commit_ep2_flt_slot(true, g_ipa.zero_page.iova);
		if (rc6 == 0) {
			__atomic_store_n(&g_ipa.ul_flt_v6_cnt, 0u, __ATOMIC_RELAXED);
		}
	}

	__atomic_fetch_add(&g_ipa.stats.qmi_fltr_req_rx, 1u, __ATOMIC_RELAXED);
	char lbuf[224];
	if (rc4 != 0 || rc6 != 0) {
		(void)snprintf(lbuf, sizeof(lbuf),
		    "qmi rx 0x%04x FLTR from %u:%u (tlv=%u v4=%u/%zuB@s%u rc=%d v6=%u/%zuB@s%u rc=%d r0[ip=%u act=%u rt=%u mux=%u eq=0x%x id=%u])",
		    (unsigned)msg_id, src_node, src_port, (unsigned)tlv_len,
		    v4_cnt, v4_pos, (unsigned)g_ipa.ul_flt_v4_active, rc4,
		    v6_cnt, v6_pos, (unsigned)g_ipa.ul_flt_v6_active, rc6,
		    r0_ip, r0_act, r0_rt, r0_mux, (unsigned)r0_eq, r0_id);
		ipa_log(lbuf);
	}

	if (g_ipa.ops.qmi_send != NULL) {
		uint8_t *rsp = g_ipa.qmi_rsp_scratch;
		size_t cap = sizeof(g_ipa.qmi_rsp_scratch);
		size_t rlen = qmi_append_rsp_result(rsp, cap, 0u, 0u, 0u);
		if (msg_id == HAKIOS_QMI_IPA_MSG_INSTALL_FLTR && spec_cnt > 0u) {
			uint16_t vlen = (uint16_t)(1u + spec_cnt * 8u);
			if (rlen + 3u + vlen <= cap) {
				rsp[rlen + 0u] = 0x10u;
				wr_le16(rsp + rlen + 1u, vlen);
				rsp[rlen + 3u] = (uint8_t)spec_cnt;
				for (uint32_t i = 0u; i < spec_cnt; i++) {
					wr_le32(rsp + rlen + 4u + (size_t)i * 8u, spec_ids[i]);
					wr_le32(rsp + rlen + 8u + (size_t)i * 8u, spec_hdls[i]);
				}
				rlen += 3u + vlen;
			}
		}
		if (ex_cnt > 0u) {
			uint8_t id_tlv = is_ex_msg ? 0x10u : 0x11u;
			uint16_t vlen = (uint16_t)(1u + ex_cnt * 4u);
			if (rlen + 3u + vlen <= cap) {
				rsp[rlen + 0u] = id_tlv;
				wr_le16(rsp + rlen + 1u, vlen);
				rsp[rlen + 3u] = (uint8_t)ex_cnt;
				for (uint32_t i = 0u; i < ex_cnt; i++) {
					wr_le32(rsp + rlen + 4u + (size_t)i * 4u, ex_rule_ids[i]);
				}
				rlen += 3u + vlen;
			}
		}
		(void)g_ipa.ops.qmi_send(g_ipa.ops_ctx, src_node, src_port,
		    HAKIOS_QMI_CTRL_RSP, txn_id, msg_id, rsp, rlen);

		/* Notify Modem QMI IPA server (0x0024 FLTR_INSTALLED_NOTIF_REQ) after committing EP 2 UL rules */
		if (g_ipa.mpss_qmi_online && (v4_cnt > 0u || v6_cnt > 0u) && rc4 == 0 && rc6 == 0) {
			size_t nlen = 0u;
			uint8_t u16_zero[2] = { 0u, 0u };
			nlen = qmi_append_u32(rsp, cap, nlen, 0x01u, HAKIOS_IPA_EP_AP_MODEM_TX);
			nlen = qmi_append_tlv(rsp, cap, nlen, 0x02u, u16_zero, 2u);
			{
				uint16_t vlen = (uint16_t)(1u + spec_cnt * 8u);
				if (nlen + 3u + vlen <= cap) {
					rsp[nlen + 0u] = 0x03u;
					wr_le16(rsp + nlen + 1u, vlen);
					rsp[nlen + 3u] = (uint8_t)spec_cnt;
					for (uint32_t i = 0u; i < spec_cnt; i++) {
						wr_le32(rsp + nlen + 4u + (size_t)i * 8u, spec_ids[i]);
						wr_le32(rsp + nlen + 8u + (size_t)i * 8u, spec_hdls[i]);
					}
					nlen += 3u + vlen;
				}
			}
			if (ex_cnt > 0u) {
				uint16_t vlen = (uint16_t)(1u + ex_cnt * 4u);
				if (nlen + 3u + vlen <= cap) {
					rsp[nlen + 0u] = 0x17u;
					wr_le16(rsp + nlen + 1u, vlen);
					rsp[nlen + 3u] = (uint8_t)ex_cnt;
					for (uint32_t i = 0u; i < ex_cnt; i++) {
						wr_le32(rsp + nlen + 4u + (size_t)i * 4u, ex_rule_ids[i]);
					}
					nlen += 3u + vlen;
				}
			}
			uint16_t ntxn = ++g_ipa.qmi_txn_seq;
			int nrc = g_ipa.ops.qmi_send(g_ipa.ops_ctx, g_ipa.mpss_qmi_node, g_ipa.mpss_qmi_port,
			    HAKIOS_QMI_CTRL_REQ, ntxn, HAKIOS_QMI_IPA_MSG_FLTR_INSTALLED, rsp, nlen);
			(void)snprintf(lbuf, sizeof(lbuf),
			    "qmi tx 0x0024 FLTR_INSTALLED_NOTIF -> %u:%u (ep=%u spec=%u ex=%u rc=%d)",
			    g_ipa.mpss_qmi_node, g_ipa.mpss_qmi_port,
			    (unsigned)HAKIOS_IPA_EP_AP_MODEM_TX, spec_cnt, ex_cnt, nrc);
			ipa_log(lbuf);
		}
	}
	return 0;
}

int
hakios_ipa_on_qmi_msg(uint32_t src_node, uint32_t src_port, const uint8_t *msg, size_t len)
{
	if (!g_ipa.initialized || msg == NULL || len < 7u) {
		return EINVAL;
	}
	uint8_t ctrl = msg[0];
	uint16_t txn_id = rd_le16(msg + 1u);
	uint16_t msg_id = rd_le16(msg + 3u);
	uint16_t tlv_len = rd_le16(msg + 5u);
	if (7u + (size_t)tlv_len > len) {
		return EBADMSG;
	}
	const uint8_t *tlvs = msg + 7u;
	char lbuf[160];

	if (msg_id == HAKIOS_QMI_IPA_MSG_IND_REG && ctrl == HAKIOS_QMI_CTRL_REQ) {
		size_t p = 0u;
		while (p + 3u <= tlv_len) {
			uint8_t t = tlvs[p];
			uint16_t l = rd_le16(tlvs + p + 1u);
			if (p + 3u + l > tlv_len) {
				return EBADMSG;
			}
			if (t == 0x10u && l >= 1u && tlvs[p + 3u] != 0u) {
				g_ipa.modem_ind_subscribed = true;
				g_ipa.modem_ind_node = src_node;
				g_ipa.modem_ind_port = src_port;
			}
			p += 3u + l;
		}
		__atomic_fetch_add(&g_ipa.stats.qmi_ind_reg_rx, 1u, __ATOMIC_RELAXED);
		if (!g_ipa.modem_ind_subscribed) {
			(void)snprintf(lbuf, sizeof(lbuf),
			    "qmi rx 0x0020 IND_REG from %u:%u (sub=0)",
			    src_node, src_port);
			ipa_log(lbuf);
		}
		if (g_ipa.ops.qmi_send != NULL) {
			uint8_t rsp[16];
			size_t rlen = qmi_append_rsp_result(rsp, sizeof(rsp), 0u, 0u, 0u);
			(void)g_ipa.ops.qmi_send(g_ipa.ops_ctx, src_node, src_port,
			    HAKIOS_QMI_CTRL_RSP, txn_id, HAKIOS_QMI_IPA_MSG_IND_REG, rsp, rlen);
		}
		ipa_try_finish_handshake();
		return 0;
	}

	if (msg_id == HAKIOS_QMI_IPA_MSG_INIT_MODEM_DRV && ctrl == HAKIOS_QMI_CTRL_RSP) {
		bool have_rsp = false;
		uint16_t res = 1u;
		uint16_t err = 0u;
		uint8_t pending = 0u;
		uint32_t ctrl_ep = 0u;
		uint32_t def_ep = 0u;
		size_t p = 0u;
		while (p + 3u <= tlv_len) {
			uint8_t t = tlvs[p];
			uint16_t l = rd_le16(tlvs + p + 1u);
			if (p + 3u + l > tlv_len) {
				return EBADMSG;
			}
			if (t == 0x02u && l >= 4u) {
				have_rsp = true;
				res = rd_le16(tlvs + p + 3u);
				err = rd_le16(tlvs + p + 5u);
			} else if (t == 0x10u && l >= 4u) {
				ctrl_ep = rd_le32(tlvs + p + 3u);
			} else if (t == 0x11u && l >= 4u) {
				def_ep = rd_le32(tlvs + p + 3u);
			} else if (t == 0x12u && l >= 1u) {
				pending = tlvs[p + 3u];
			}
			p += 3u + l;
		}
		if (!have_rsp || res != 0u || err != 0u) {
			(void)snprintf(lbuf, sizeof(lbuf),
			    "qmi rx 0x0021 RSP from %u:%u res=%u err=%u pending=%u ctrl_ep=%u def_ep=%u",
			    src_node, src_port, (unsigned)res, (unsigned)err, (unsigned)pending,
			    ctrl_ep, def_ep);
			ipa_log(lbuf);
		}
		if (!have_rsp || res != 0u) {
			return EIO;
		}
		__atomic_fetch_add(&g_ipa.stats.qmi_init_rsp_rx, 1u, __ATOMIC_RELAXED);
		g_ipa.modem_init_acked = true;
		g_ipa.modem_init_pending = (pending != 0u);
		ipa_try_finish_handshake();
		return 0;
	}

	if (msg_id == HAKIOS_QMI_IPA_MSG_DRV_INIT_COMPLETE && ctrl == HAKIOS_QMI_CTRL_REQ) {
		bool have_status = false;
		uint8_t st = 0u;
		size_t p = 0u;
		while (p + 3u <= tlv_len) {
			uint8_t t = tlvs[p];
			uint16_t l = rd_le16(tlvs + p + 1u);
			if (p + 3u + l > tlv_len) {
				return EBADMSG;
			}
			if (t == 0x01u && l >= 1u) {
				have_status = true;
				st = tlvs[p + 3u];
			}
			p += 3u + l;
		}
		if (!have_status) {
			return EBADMSG;
		}
		__atomic_fetch_add(&g_ipa.stats.qmi_drv_done_rx, 1u, __ATOMIC_RELAXED);
		if (st == 0u) {
			(void)snprintf(lbuf, sizeof(lbuf),
			    "qmi rx 0x0035 DRV_INIT_COMPLETE from %u:%u status=0",
			    src_node, src_port);
			ipa_log(lbuf);
		}
		if (g_ipa.ops.qmi_send != NULL) {
			uint8_t rsp[16];
			size_t rlen = qmi_append_rsp_result(rsp, sizeof(rsp), 0u, 0u, 0u);
			(void)g_ipa.ops.qmi_send(g_ipa.ops_ctx, src_node, src_port,
			    HAKIOS_QMI_CTRL_RSP, txn_id, HAKIOS_QMI_IPA_MSG_DRV_INIT_COMPLETE, rsp, rlen);
		}
		if (st != 0u) {
			g_ipa.modem_drv_complete = true;
			ipa_try_finish_handshake();
		}
		return 0;
	}

	if (ctrl == HAKIOS_QMI_CTRL_REQ &&
	    (msg_id == HAKIOS_QMI_IPA_MSG_INSTALL_FLTR ||
	     msg_id == HAKIOS_QMI_IPA_MSG_INSTALL_FLTR_EX ||
	     msg_id == HAKIOS_QMI_IPA_MSG_INSTALL_FLTR_EX_V01)) {
		return ipa_handle_install_fltr_req(src_node, src_port, txn_id, msg_id, tlvs, tlv_len);
	}

	if (ctrl == HAKIOS_QMI_CTRL_RSP && msg_id == HAKIOS_QMI_IPA_MSG_FLTR_INSTALLED) {
		return 0;
	}

	if (ctrl == HAKIOS_QMI_CTRL_REQ &&
	    (msg_id == HAKIOS_QMI_IPA_MSG_FLTR_INSTALLED ||
	     msg_id == HAKIOS_QMI_IPA_MSG_ENABLE_FORCE_CLEAR ||
	     msg_id == HAKIOS_QMI_IPA_MSG_DISABLE_FORCE_CLEAR ||
	     msg_id == HAKIOS_QMI_IPA_MSG_CONFIG ||
	     msg_id == HAKIOS_QMI_IPA_MSG_DEINSTALL_FLTR_EX)) {
		if (g_ipa.ops.qmi_send != NULL) {
			uint8_t rsp[16];
			size_t rlen = qmi_append_rsp_result(rsp, sizeof(rsp), 0u, 0u, 0u);
			(void)g_ipa.ops.qmi_send(g_ipa.ops_ctx, src_node, src_port,
			    HAKIOS_QMI_CTRL_RSP, txn_id, msg_id, rsp, rlen);
		}
		return 0;
	}

	(void)snprintf(lbuf, sizeof(lbuf),
	    "qmi rx unhandled ctrl=0x%x msg=0x%04x from %u:%u (tlv_len=%u)",
	    (unsigned)ctrl, (unsigned)msg_id, src_node, src_port, (unsigned)tlv_len);
	ipa_log(lbuf);
	return ENOTSUP;
}

/* ---- XNU BSD ifnet Raw-IP Cellular Interfaces (pdp_ip0..3) ---------------------------------- */

static int ipa_data_send_locked(uint8_t mux_id, const uint8_t *pkt, size_t len);
static inline bool ipa_pdp1_pkt_is_icmpv6(const uint8_t *pkt, size_t hdr_len);
static void ipa_log_pdp1_pkt_meta(const char *dir, uint32_t seq, const uint8_t *pkt,
    size_t hdr_len, size_t wire_len);

/*
 * Parse a raw IPv6 packet (at least the first 64 bytes in pkt, total packet length len)
 * and match an RFC 4861/4862 global-unicast Duplicate Address Detection Neighbor Solicitation:
 *   - IPv6 (ver=6), Next Header = ICMPv6 (58), Payload Length >= 24 and 40 + pay_len <= len
 *   - Source address == :: (unspecified)
 *   - Destination address == ff02::1:ffXX:XXXX matching target[13..15]
 *   - ICMPv6 Type == 135 (NS), Code == 0
 *   - Target address is global unicast (rejects ::, ::1, fe80::/10, ff00::/8)
 */
bool
hakios_ipa_parse_ipv6_dad_ns(const uint8_t *pkt, size_t len, uint8_t out_target16[16])
{
	static const uint8_t k_sol_mcast_prefix[13] = {
		0xFFu, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
		0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0xFFu,
	};

	if (pkt == NULL || out_target16 == NULL || len < 64u) {
		return false;
	}
	if ((pkt[0] >> 4) != 6u || pkt[6] != 58u) {
		return false;
	}
	uint16_t pay_len = rd_be16(pkt + 4u);
	if (pay_len < 24u || 40u + (size_t)pay_len > len) {
		return false;
	}
	/* Source address must be :: (all 16 bytes zero) */
	uint8_t src_or = 0u;
	for (uint32_t i = 0u; i < 16u; i++) {
		src_or |= pkt[8u + i];
	}
	if (src_or != 0u) {
		return false;
	}
	/* ICMPv6 Neighbor Solicitation: type=135, code=0 */
	if (pkt[40] != 135u || pkt[41] != 0u) {
		return false;
	}
	/* Destination must be solicited-node multicast ff02::1:ff<target[13..15]> */
	const uint8_t *target = pkt + 48u;
	if (memcmp(pkt + 24u, k_sol_mcast_prefix, sizeof(k_sol_mcast_prefix)) != 0 ||
	    pkt[37] != target[13] || pkt[38] != target[14] || pkt[39] != target[15]) {
		return false;
	}
	/* Reject multicast (ff00::/8) and link-local (fe80::/10) */
	if (target[0] == 0xFFu || (target[0] == 0xFEu && (target[1] & 0xC0u) == 0x80u)) {
		return false;
	}
	/* Reject unspecified (::) and loopback (::1) */
	uint8_t tgt_hi15 = 0u;
	for (uint32_t i = 0u; i < 15u; i++) {
		tgt_hi15 |= target[i];
	}
	if (tgt_hi15 == 0u && target[15] <= 1u) {
		return false;
	}
	memcpy(out_target16, target, 16u);
	return true;
}

/* Strictly invoked outside g_ipa_tx_lock / g_ipa_rx_lock (zero lock nesting). */
static bool
ipa_try_intercept_ipv6_dad(uint8_t mux_id, const uint8_t *hdr64, size_t pkt_len)
{
	if (mux_id < HAKIOS_IPA_MUX_MIN || mux_id > HAKIOS_IPA_MUX_MAX ||
	    hdr64 == NULL || pkt_len < 64u) {
		return false;
	}
	hakios_ipa_ipv6_dad_fn dad_cb = __atomic_load_n(&g_ipa_ipv6_dad_cb, __ATOMIC_ACQUIRE);
	if (dad_cb == NULL) {
		return false;
	}
	const struct ipa_pdp_ctx *pdp = &g_ipa.pdp[mux_id - 1u];
	if (!__atomic_load_n(&pdp->v6_up, __ATOMIC_ACQUIRE)) {
		return false;
	}
	uint8_t target16[16];
	if (!hakios_ipa_parse_ipv6_dad_ns(hdr64, pkt_len, target16)) {
		return false;
	}
	void *dad_ctx = __atomic_load_n(&g_ipa_ipv6_dad_ctx, __ATOMIC_ACQUIRE);
	__atomic_fetch_add(&g_ipa.stats.dad_ns_intercepted, 1u, __ATOMIC_RELAXED);
	dad_cb(dad_ctx, mux_id, target16);
	return true;
}

#ifndef HAKIOS_IPA_HOST_TEST

static struct ipa_pdp_ctx *
ipa_pdp_from_ifp(ifnet_t ifp)
{
	if (ifp == NULL) {
		return NULL;
	}
	uint32_t unit = ifnet_unit(ifp);
	if (unit >= HAKIOS_IPA_PDP_MAX) {
		return NULL;
	}
	return &g_ipa.pdp[unit];
}

static errno_t
ipa_pdp_demux(__unused ifnet_t interface, mbuf_t data,
    __unused char *frame_header, protocol_family_t *protocol)
{
	struct ipa_pdp_ctx *pdp = ipa_pdp_from_ifp(interface);

	while (data != NULL && mbuf_len(data) < 1u) {
		data = mbuf_next(data);
	}
	if (data == NULL || protocol == NULL || pdp == NULL) {
		return ENOENT;
	}
	uint8_t b0 = *(const uint8_t *)mbuf_data(data);
	uint8_t ver = (uint8_t)(b0 >> 4);
	if (ver == 4u && __atomic_load_n(&pdp->v4_up, __ATOMIC_ACQUIRE)) {
		*protocol = PF_INET;
		return 0;
	}
	if (ver == 6u && __atomic_load_n(&pdp->v6_up, __ATOMIC_ACQUIRE)) {
		*protocol = PF_INET6;
		return 0;
	}
	return ENOENT;
}

static errno_t
ipa_pdp_framer(__unused ifnet_t interface, __unused mbuf_t *packet,
    __unused const struct sockaddr *dest, __unused IFNET_LLADDR_T dest_lladdr,
    __unused IFNET_FRAME_TYPE_T frame_type, u_int32_t *prepend_len, u_int32_t *postpend_len)
{
	if (prepend_len != NULL) {
		*prepend_len = 0u;
	}
	if (postpend_len != NULL) {
		*postpend_len = 0u;
	}
	return 0;
}

static errno_t
ipa_pdp_add_proto(__unused ifnet_t interface, protocol_family_t protocol,
    __unused const struct ifnet_demux_desc *demux_array, __unused u_int32_t demux_count)
{
	if (protocol == PF_INET || protocol == PF_INET6) {
		return 0;
	}
	return ENOPROTOOPT;
}

static errno_t
ipa_pdp_del_proto(__unused ifnet_t interface, __unused protocol_family_t protocol)
{
	return 0;
}

static errno_t
ipa_pdp_proto_input(ifnet_t interface, protocol_family_t protocol,
    mbuf_t m, __unused char *frame_header)
{
	/*
	 * packets_in / bytes_in are already accounted once via ifnet_input(..., &st)
	 * in ipa_rx_batch_flush_unlocked(); only increment input errors if proto_input() rejects m.
	 */
	if (proto_input(protocol, m) != 0) {
		mbuf_freem(m);
		ifnet_stat_increment_in(interface, 0, 0, 1);
	}
	return 0;
}

static errno_t
ipa_pdp_proto_pre_output(ifnet_t interface, protocol_family_t protocol,
    __unused mbuf_t *packet, __unused const struct sockaddr *dest,
    __unused void *route, char *frame_type, __unused char *link_layer_dest)
{
	struct ipa_pdp_ctx *pdp = ipa_pdp_from_ifp(interface);

	if (pdp == NULL) {
		return ENXIO;
	}
	if (protocol == PF_INET && !__atomic_load_n(&pdp->v4_up, __ATOMIC_ACQUIRE)) {
		return ENETDOWN;
	}
	if (protocol == PF_INET6 && !__atomic_load_n(&pdp->v6_up, __ATOMIC_ACQUIRE)) {
		return ENETDOWN;
	}
	if (frame_type != NULL) {
		*(protocol_family_t *)(void *)frame_type = protocol;
	}
	return 0;
}

static errno_t
ipa_pdp_attach_proto(ifnet_t interface, protocol_family_t protocol)
{
	struct ifnet_attach_proto_param proto;

	bzero(&proto, sizeof(proto));
	proto.input = ipa_pdp_proto_input;
	proto.pre_output = ipa_pdp_proto_pre_output;
	errno_t rc = ifnet_attach_protocol(interface, protocol, &proto);
	return (rc == EEXIST) ? 0 : rc;
}

/* Single-copy direct-to-DMA BSD cellular TX (requires g_ipa_tx_lock held) */
static int
ipa_pdp_send_mbuf_locked(uint8_t mux_id, mbuf_t packet, size_t length, bool has_more)
{
	if (!g_ipa.initialized || g_ipa.tx_quiescing ||
	    g_ipa.state != HAKIOS_IPA_STATE_DATA_READY || !g_ipa.wan_chans_up) {
		g_ipa.stats.tx_drops++;
		return ENETDOWN;
	}
	if (mux_id < HAKIOS_IPA_MUX_MIN || mux_id > HAKIOS_IPA_MUX_MAX || packet == NULL) {
		g_ipa.stats.tx_drops++;
		return EINVAL;
	}
	const struct ipa_pdp_ctx *pdp = &g_ipa.pdp[mux_id - 1u];
	if (length > pdp->mtu) {
		g_ipa.stats.tx_drops++;
		return EMSGSIZE;
	}
	size_t hdr_len = (g_ipa.qmap_mode == HAKIOS_QMAP_MODE_V5 ||
	    (g_ipa.qmap_mode == HAKIOS_QMAP_MODE_V4 && g_ipa.ul_csum)) ? 8u : 4u;
	uint8_t pad = (g_ipa.qmap_mode == HAKIOS_QMAP_MODE_V5) ? 0u : (uint8_t)((4u - (length & 3u)) & 3u);
	if (hdr_len + length + pad > HAKIOS_IPA_TX_BUF_SIZE) {
		g_ipa.stats.tx_drops++;
		return EMSGSIZE;
	}
	struct ipa_gsi_chan *tx = &g_ipa.chans[IPA_CHAN_MODEM_TX];
	if (!tx->started || g_ipa.modem_tx_pool.va == NULL) {
		g_ipa.stats.tx_drops++;
		return ENETDOWN;
	}
	if (g_ipa.tx_slots_in_use >= IPA_TX_BULK_HI_WM) {
		if (g_ipa.tx_ul_pending_tres > 0u) {
			(void)ipa_tx_flush_ul_batch_locked();
		}
		uint32_t rec = ipa_tx_reclaim_events_locked(IPA_MODEM_TX_SLOTS);
		if (rec > 0u) {
			__atomic_fetch_add(&g_ipa.tx_ul_reclaim_inline, rec, __ATOMIC_RELAXED);
		}
	}
	int bp_rc = ipa_pdp_check_tx_backpressure_locked(mux_id);
	if (bp_rc != 0) {
		if (g_ipa.tx_ul_pending_tres > 0u) {
			(void)ipa_tx_flush_ul_batch_locked();
		}
		return bp_rc;
	}
	int slot = -1;
	for (uint32_t i = 0; i < IPA_MODEM_TX_SLOTS; i++) {
		uint32_t idx = (g_ipa.tx_slot_cursor + i) % IPA_MODEM_TX_SLOTS;
		if (!g_ipa.tx_slot_busy[idx]) {
			slot = (int)idx;
			g_ipa.tx_slot_cursor = (uint16_t)((idx + 1u) % IPA_MODEM_TX_SLOTS);
			break;
		}
	}
	if (slot < 0) {
		if (g_ipa.tx_ul_pending_tres > 0u) {
			(void)ipa_tx_flush_ul_batch_locked();
		}
		g_ipa.stats.tx_drops++;
		return ENOBUFS;
	}
	uint8_t *dst = (uint8_t *)g_ipa.modem_tx_pool.va + (size_t)slot * HAKIOS_IPA_TX_BUF_SIZE;
	uint32_t iova = g_ipa.modem_tx_pool.iova + (uint32_t)slot * HAKIOS_IPA_TX_BUF_SIZE;
	/* Single copy directly from XNU mbuf chain into SMMU-mapped DMA TX slot */
	if (mbuf_copydata(packet, 0, length, dst + hdr_len) != 0) {
		g_ipa.stats.tx_drops++;
		return EIO;
	}
	uint8_t ip_ver = qmap_ip_version(dst + hdr_len, length);
	bool fam_up = (ip_ver == 4u) ? __atomic_load_n(&pdp->v4_up, __ATOMIC_ACQUIRE)
	    : ((ip_ver == 6u) ? __atomic_load_n(&pdp->v6_up, __ATOMIC_ACQUIRE) : false);
	if (ip_ver == 0u || !fam_up) {
		g_ipa.stats.tx_drops++;
		return ENETDOWN;
	}
	size_t wr_hdr = 0u, frame_len = 0u;
	uint8_t wr_pad = 0u;
	int rc = ipa_qmap_write_ul_hdr(g_ipa.qmap_mode, g_ipa.ul_csum, mux_id,
	    dst + hdr_len, length, dst, HAKIOS_IPA_TX_BUF_SIZE, &wr_hdr, &wr_pad, &frame_len);
	if (rc != 0 || wr_hdr != hdr_len) {
		g_ipa.stats.tx_drops++;
		return (rc != 0) ? rc : EINVAL;
	}
	if (wr_pad > 0u) {
		memset(dst + hdr_len + length, 0, wr_pad);
	}
	ipa_dma_sync(dst, frame_len, true);
	rc = gsi_post_tre(tx, iova, (uint16_t)frame_len,
	    HAKIOS_GSI_TRE_TYPE_XFER, HAKIOS_GSI_TRE_FLAG_IEOT, false);
	if (rc != 0) {
		if (g_ipa.tx_ul_pending_tres > 0u) {
			(void)ipa_tx_flush_ul_batch_locked();
		}
		g_ipa.stats.tx_drops++;
		return rc;
	}
	if (g_ipa.tx_slot_busy[slot] == 0u) {
		g_ipa.tx_slot_busy[slot] = 1u;
		g_ipa.tx_slots_in_use++;
	}
	bool defer_db = ipa_tx_should_defer_db_locked(mux_id, length, has_more);
	g_ipa.tx_ul_pending_tres++;
	if (!defer_db) {
		(void)ipa_tx_flush_ul_batch_locked();
	}
	if (mux_id == 2u) {
		__atomic_fetch_add(&g_ipa.tx_ul_volte_imm, 1u, __ATOMIC_RELAXED);
		/* Immediately disengage bulk RX IRQ coalescing on pdp_ip1 UL SIP/RTP activity */
		__atomic_store_n(&g_ipa.gsi_irq_coalesce_until_ms, 0ULL, __ATOMIC_RELEASE);
		uint64_t t_now = ipa_now_ms();
		if (t_now != 0ULL) {
			__atomic_store_n(&g_ipa.pdp1_tx_last_ms, t_now, __ATOMIC_RELEASE);
		}
	}
	__atomic_fetch_add(&g_ipa.stats.tx_pkts, 1u, __ATOMIC_RELAXED);
	g_ipa.stats.tx_bytes += (uint32_t)length;
	g_ipa.stats.pdp_tx_pkts[mux_id - 1u]++;
	g_ipa.stats.pdp_tx_bytes[mux_id - 1u] += (uint32_t)length;
	return 0;
}

static errno_t
ipa_pdp_output(ifnet_t ifp, mbuf_t packet)
{
	struct ipa_pdp_ctx *pdp = ipa_pdp_from_ifp(ifp);
	uint8_t pdp1_meta[64];
	size_t pdp1_meta_len = 0u;
	size_t pdp1_wire_len = 0u;
	bool log_pdp1_tx = false;
	uint32_t out_pkts = 0u;
	uint32_t out_bytes = 0u;
	uint32_t out_errs = 0u;
	bool saw_enobufs = false;

	if (pdp == NULL || packet == NULL) {
		while (packet != NULL) {
			mbuf_t next = mbuf_nextpkt(packet);
			mbuf_setnextpkt(packet, NULL);
			mbuf_freem(packet);
			packet = next;
		}
		return 0;
	}

	/* Collect up to IPA_UL_BATCH_MAX_PKTS from mbuf_nextpkt chain per lock window */
	while (packet != NULL) {
		mbuf_t batch[IPA_UL_BATCH_MAX_PKTS];
		size_t blens[IPA_UL_BATCH_MAX_PKTS];
		uint32_t nbatch = 0u;

		while (packet != NULL && nbatch < IPA_UL_BATCH_MAX_PKTS) {
			mbuf_t cur = packet;
			packet = mbuf_nextpkt(cur);
			mbuf_setnextpkt(cur, NULL);
			size_t length = mbuf_pkthdr_len(cur);
			if (length < 20u || length > HAKIOS_IPA_TX_BUF_SIZE - 16u) {
				out_errs++;
				mbuf_freem(cur);
				continue;
			}
			bpf_tap_out(ifp, DLT_RAW, cur, NULL, 0);
			if (length >= 64u && __atomic_load_n(&g_ipa_ipv6_dad_cb, __ATOMIC_ACQUIRE) != NULL) {
				uint8_t hdr64[64];
				if (mbuf_copydata(cur, 0, sizeof(hdr64), hdr64) == 0 &&
				    ipa_try_intercept_ipv6_dad(pdp->mux_id, hdr64, length)) {
					out_pkts++;
					out_bytes += (uint32_t)length;
					mbuf_freem(cur);
					continue;
				}
			}
			if (!log_pdp1_tx && pdp->mux_id == 2u &&
			    __atomic_load_n(&g_ipa.pdp1_tx_log_cnt, __ATOMIC_RELAXED) < 3u) {
				pdp1_meta_len = (length < sizeof(pdp1_meta)) ? length : sizeof(pdp1_meta);
				if (mbuf_copydata(cur, 0, pdp1_meta_len, pdp1_meta) == 0) {
					pdp1_wire_len = length;
					log_pdp1_tx = true;
				}
			}
			batch[nbatch] = cur;
			blens[nbatch] = length;
			nbatch++;
		}
		if (nbatch == 0u) {
			continue;
		}
		ipa_tx_lock();
		bool batch_err = false;
		for (uint32_t i = 0u; i < nbatch; i++) {
			bool has_more = (i + 1u < nbatch);
			int rc = ipa_pdp_send_mbuf_locked(pdp->mux_id, batch[i], blens[i], has_more);
			if (rc == 0) {
				out_pkts++;
				out_bytes += (uint32_t)blens[i];
			} else {
				batch_err = true;
				out_errs++;
				if (rc == ENOBUFS) {
					saw_enobufs = true;
				}
			}
		}
		if (batch_err && g_ipa.tx_ul_pending_tres > 0u) {
			(void)ipa_tx_flush_ul_batch_locked();
		}
		ipa_tx_unlock();
		for (uint32_t i = 0u; i < nbatch; i++) {
			mbuf_freem(batch[i]);
		}
	}

	if (out_pkts > 0u || out_errs > 0u) {
		ifnet_stat_increment_out(ifp, out_pkts, out_bytes, out_errs);
	}
	if (log_pdp1_tx && out_pkts > 0u && !ipa_pdp1_pkt_is_icmpv6(pdp1_meta, pdp1_meta_len)) {
		uint32_t seq = __atomic_fetch_add(&g_ipa.pdp1_tx_log_cnt, 1u, __ATOMIC_RELAXED);
		if (seq < 3u) {
			ipa_log_pdp1_pkt_meta("TX", seq + 1u, pdp1_meta, pdp1_meta_len, pdp1_wire_len);
		}
	}
	if (saw_enobufs) {
		/* Upstream 3cbfd627 class anti-stall: wake poll loop immediately on ENOBUFS */
		__atomic_fetch_add(&g_ipa.tx_enobufs_wakes, 1u, __ATOMIC_RELAXED);
		ipa_notify_tx_wake_unlocked();
	} else if (out_pkts > 0u) {
		ipa_notify_tx_wake_unlocked();
	}
	return 0;
}

static errno_t
ipa_pdp_ioctl(ifnet_t ifp, u_long command, void *data)
{
	struct ipa_pdp_ctx *pdp = ipa_pdp_from_ifp(ifp);
	struct ifreq *ifr = (struct ifreq *)data;

	if (pdp == NULL) {
		return ENXIO;
	}
	switch (command) {
	case SIOCSIFADDR:
		ifnet_set_flags(ifp, IFF_UP | IFF_RUNNING, IFF_UP | IFF_RUNNING);
		return 0;
	case SIOCSIFFLAGS:
		ifnet_set_flags(ifp, (ifnet_flags(ifp) & IFF_UP) ? IFF_RUNNING : 0, IFF_RUNNING);
		return 0;
	case SIOCGIFDEVMTU:
		if (ifr == NULL) {
			return EINVAL;
		}
		ifr->ifr_devmtu.ifdm_current = ifnet_mtu(ifp);
		ifr->ifr_devmtu.ifdm_min = __atomic_load_n(&pdp->v6_up, __ATOMIC_ACQUIRE)
		    ? IPA_IPV6_MIN_MTU : HAKIOS_IPA_MIN_MTU;
		ifr->ifr_devmtu.ifdm_max = HAKIOS_IPA_MAX_MTU;
		return 0;
	case SIOCSIFMTU: {
		uint32_t min_mtu = __atomic_load_n(&pdp->v6_up, __ATOMIC_ACQUIRE)
		    ? IPA_IPV6_MIN_MTU : HAKIOS_IPA_MIN_MTU;
		if (ifr == NULL || ifr->ifr_mtu < (int)min_mtu ||
		    ifr->ifr_mtu > (int)HAKIOS_IPA_MAX_MTU) {
			return EINVAL;
		}
		ipa_tx_lock();
		pdp->mtu = (uint32_t)ifr->ifr_mtu;
		ipa_tx_unlock();
		return ifnet_set_mtu(ifp, (uint32_t)ifr->ifr_mtu);
	}
	case SIOCADDMULTI:
	case SIOCDELMULTI:
		return 0;
#ifdef SIOCSIFCONGESTEDLINK
	case SIOCSIFCONGESTEDLINK:
		if (ifr != NULL) {
			bool cong = (ifr->ifr_intval != 0);
			ipa_tx_lock();
			pdp->congested = cong;
			pdp->congested_since_ms = cong ? ipa_now_ms() : 0ULL;
			ipa_tx_unlock();
		}
		return 0;
#endif
#ifdef SIOCGIFCONGESTEDLINK
	case SIOCGIFCONGESTEDLINK:
		if (ifr != NULL) {
			ipa_tx_lock();
			ifr->ifr_intval = pdp->congested ? 1 : 0;
			ipa_tx_unlock();
		}
		return 0;
#endif
	default:
		return EOPNOTSUPP;
	}
}

static void
ipa_pdp_attach_all_ifnets(void)
{
	if (g_ipa.ifnet_attached) {
		return;
	}
	if (!g_ipa.ifnet_plumbers_ok) {
		errno_t r4 = proto_register_plumber(PF_INET, IFNET_FAMILY_CELLULAR,
		    ipa_pdp_attach_proto, NULL);
		errno_t r6 = proto_register_plumber(PF_INET6, IFNET_FAMILY_CELLULAR,
		    ipa_pdp_attach_proto, NULL);
		if ((r4 == 0 || r4 == EEXIST) && (r6 == 0 || r6 == EEXIST)) {
			g_ipa.ifnet_plumbers_ok = true;
		}
	}
	for (uint32_t i = 0; i < HAKIOS_IPA_PDP_MAX; i++) {
		char uid[16];
		snprintf(uid, sizeof(uid), "hakios-pdp%u", i);
		struct ifnet_init_eparams init;
		bzero(&init, sizeof(init));
		init.ver = IFNET_INIT_CURRENT_VERSION;
		init.len = sizeof(init);
		init.flags = IFNET_INIT_LEGACY | IFNET_INIT_NX_NOAUTO;
		init.uniqueid = uid;
		init.uniqueid_len = (uint32_t)strlen(uid);
		init.name = "pdp_ip";
		init.unit = i;
		init.family = IFNET_FAMILY_CELLULAR;
		init.type = IFT_CELLULAR;
		init.output = ipa_pdp_output;
		init.demux = ipa_pdp_demux;
		init.add_proto = ipa_pdp_add_proto;
		init.del_proto = ipa_pdp_del_proto;
		init.framer_extended = ipa_pdp_framer;
		init.ioctl = ipa_pdp_ioctl;

		ifnet_t ifp = NULL;
		if (ifnet_allocate_extended(&init, &ifp) != 0 || ifp == NULL) {
			continue;
		}
		ifnet_set_capabilities_enabled(ifp, 0, -1);
		ifnet_set_addrlen(ifp, 0);
		ifnet_set_hdrlen(ifp, 0);
		ifnet_set_mtu(ifp, g_ipa.pdp[i].mtu);
		ifnet_set_baudrate(ifp, 1000u * 1000u * 1000u);
		ifnet_set_flags(ifp, IFF_POINTOPOINT | IFF_MULTICAST | IFF_NOARP, 0xFFFFu);
		ifnet_set_offload(ifp, 0);
		if (ifnet_attach(ifp, NULL) != 0) {
			ifnet_release(ifp);
			continue;
		}
		bpfattach(ifp, DLT_RAW, 0);
		g_ipa.pdp[i].ifp = ifp;
	}
	g_ipa.ifnet_attached = true;
}

#endif /* !HAKIOS_IPA_HOST_TEST */

/* ---- Data Path Dispatch & Interrupt / Poll Processing --------------------------------------- */

/* Wave 25: Skip routine ICMPv6 RS/NS/RA (nh=58) from pdp_ip1 COM6 boot logs so slots stay for SIP/ESP */
static inline bool
ipa_pdp1_pkt_is_icmpv6(const uint8_t *pkt, size_t hdr_len)
{
	return (pkt != NULL && hdr_len >= 40u && (pkt[0] >> 4) == 6u && pkt[6] == 58u);
}

/* Privacy-safe numeric-only metadata logger for pdp_ip1 (mux=2, IMS: SIP/ESP/TCP, zero IP/PII) */
static void
ipa_log_pdp1_pkt_meta(const char *dir, uint32_t seq, const uint8_t *pkt, size_t hdr_len, size_t wire_len)
{
	if (pkt == NULL || hdr_len < 1u) {
		return;
	}
	uint8_t ver = (uint8_t)(pkt[0] >> 4);
	uint8_t nh = 0u;
	size_t l4_off = 0u;
	if (ver == 6u && hdr_len >= 40u) {
		nh = pkt[6];
		l4_off = 40u;
	} else if (ver == 4u && hdr_len >= 20u) {
		size_t ihl = (size_t)(pkt[0] & 0x0Fu) * 4u;
		if (ihl >= 20u && ihl <= hdr_len) {
			nh = pkt[9];
			l4_off = ihl;
		}
	}
	char pbuf[128];
	if ((nh == 6u || nh == 17u) && l4_off != 0u && l4_off + 4u <= hdr_len) {
		uint16_t sp = (uint16_t)(((uint16_t)pkt[l4_off] << 8) | pkt[l4_off + 1u]);
		uint16_t dp = (uint16_t)(((uint16_t)pkt[l4_off + 2u] << 8) | pkt[l4_off + 3u]);
		(void)snprintf(pbuf, sizeof(pbuf),
		    "pdp1 %s #%u ipv=%u nh=%u sp=%u dp=%u len=%zu",
		    dir, seq, (unsigned)ver, (unsigned)nh, (unsigned)sp, (unsigned)dp, wire_len);
	} else {
		(void)snprintf(pbuf, sizeof(pbuf),
		    "pdp1 %s #%u ipv=%u nh=%u len=%zu",
		    dir, seq, (unsigned)ver, (unsigned)nh, wire_len);
	}
	ipa_log(pbuf);
}

/*
 * Lockless RX delivery batch: populated under g_ipa_rx_lock while copying packets
 * out of GSI DMA slots (before recycling TREs back to hardware), then flushed
 * strictly AFTER ipa_rx_unlock() so XNU ifnet_input()/bpf_tap_in() and rx_cb()
 * never run while holding g_ipa_rx_lock.
 */
#ifdef HAKIOS_IPA_HOST_TEST
struct ipa_rx_host_node {
	struct ipa_rx_host_node *next;
	uint8_t                  mux_id;
	uint8_t                  ip_ver;
	bool                     csum_valid;
	bool                     from_cache;
	size_t                   len;
	uint8_t                  data[];
};

struct ipa_rx_batch {
	struct ipa_rx_host_node *pdp1_head;
	struct ipa_rx_host_node *pdp1_tail;
	struct ipa_rx_host_node *head;
	struct ipa_rx_host_node *tail;
	uint32_t                 pdp_pkts[HAKIOS_IPA_PDP_MAX];
	hakios_ipa_rx_fn         rx_cb;
	void                    *rx_ctx;
	bool                     need_tx_wake;
	bool                     pdp1_seen;
	bool                     bulk_seen;
};

static void
ipa_rx_mbuf_cache_refill_unlocked(bool force_full)
{
	if (!g_ipa.initialized || __atomic_load_n(&g_ipa.tx_quiescing, __ATOMIC_ACQUIRE) ||
	    !__atomic_load_n(&g_ipa.wan_chans_up, __ATOMIC_ACQUIRE) ||
	    __atomic_load_n(&g_ipa.state, __ATOMIC_ACQUIRE) != HAKIOS_IPA_STATE_DATA_READY) {
		return;
	}
	uint32_t cur = __atomic_load_n(&g_ipa.rx_mbuf_cache_cnt, __ATOMIC_ACQUIRE);
	if (cur >= IPA_RX_MBUF_CACHE_CAP || (!force_full && cur >= IPA_RX_MBUF_CACHE_LOW_WM)) {
		return;
	}
	uint32_t need = IPA_RX_MBUF_CACHE_CAP - cur;
	void *fresh[IPA_RX_MBUF_CACHE_CAP];
	uint32_t nfresh = 0u;
	size_t node_sz = sizeof(struct ipa_rx_host_node) + HAKIOS_IPA_TX_BUF_SIZE;
	for (uint32_t i = 0u; i < need; i++) {
		void *p = malloc(node_sz);
		if (p == NULL) {
			break;
		}
		fresh[nfresh++] = p;
	}
	if (nfresh == 0u) {
		return;
	}
	__atomic_fetch_add(&g_ipa.rx_mbuf_refill_ops, 1u, __ATOMIC_RELAXED);
	ipa_rx_lock();
	uint32_t stored = 0u;
	if (g_ipa.initialized && !__atomic_load_n(&g_ipa.tx_quiescing, __ATOMIC_ACQUIRE) &&
	    __atomic_load_n(&g_ipa.wan_chans_up, __ATOMIC_ACQUIRE) &&
	    __atomic_load_n(&g_ipa.state, __ATOMIC_ACQUIRE) == HAKIOS_IPA_STATE_DATA_READY) {
		uint32_t cnt = __atomic_load_n(&g_ipa.rx_mbuf_cache_cnt, __ATOMIC_RELAXED);
		while (stored < nfresh && cnt < IPA_RX_MBUF_CACHE_CAP) {
			g_ipa.rx_mbuf_cache[cnt++] = fresh[stored++];
		}
		__atomic_store_n(&g_ipa.rx_mbuf_cache_cnt, cnt, __ATOMIC_RELEASE);
	}
	ipa_rx_unlock();
	for (uint32_t i = stored; i < nfresh; i++) {
		free(fresh[i]);
	}
}

static void
ipa_rx_mbuf_cache_drain_unlocked(void)
{
	void *stale[IPA_RX_MBUF_CACHE_CAP];
	uint32_t nstale = 0u;
	ipa_rx_lock();
	uint32_t cnt = __atomic_load_n(&g_ipa.rx_mbuf_cache_cnt, __ATOMIC_RELAXED);
	while (cnt > 0u) {
		stale[nstale++] = g_ipa.rx_mbuf_cache[--cnt];
		g_ipa.rx_mbuf_cache[cnt] = NULL;
	}
	__atomic_store_n(&g_ipa.rx_mbuf_cache_cnt, 0u, __ATOMIC_RELEASE);
	ipa_rx_unlock();
	for (uint32_t i = 0u; i < nstale; i++) {
		free(stale[i]);
	}
}

static void
ipa_rx_batch_enqueue_locked(struct ipa_rx_batch *batch, uint8_t mux_id, uint8_t ip_ver,
    const uint8_t *pkt, size_t len, bool csum_valid)
{
	if (batch == NULL || g_ipa.rx_cb == NULL || pkt == NULL || len == 0u) {
		return;
	}
	struct ipa_rx_host_node *node = NULL;
	bool from_cache = false;
	uint32_t cnt = __atomic_load_n(&g_ipa.rx_mbuf_cache_cnt, __ATOMIC_RELAXED);
	if (len <= HAKIOS_IPA_TX_BUF_SIZE && cnt > 0u) {
		node = (struct ipa_rx_host_node *)g_ipa.rx_mbuf_cache[--cnt];
		g_ipa.rx_mbuf_cache[cnt] = NULL;
		__atomic_store_n(&g_ipa.rx_mbuf_cache_cnt, cnt, __ATOMIC_RELEASE);
		from_cache = true;
		__atomic_fetch_add(&g_ipa.rx_mbuf_cache_hits, 1u, __ATOMIC_RELAXED);
	} else {
		node = (struct ipa_rx_host_node *)malloc(sizeof(*node) + len);
		__atomic_fetch_add(&g_ipa.rx_mbuf_cache_misses, 1u, __ATOMIC_RELAXED);
	}
	if (node == NULL) {
		g_ipa.stats.rx_drops++;
		__atomic_fetch_add(&g_ipa.rx_drop_mbuf, 1u, __ATOMIC_RELAXED);
		return;
	}
	node->next = NULL;
	node->mux_id = mux_id;
	node->ip_ver = ip_ver;
	node->csum_valid = csum_valid;
	node->from_cache = from_cache;
	node->len = len;
	memcpy(node->data, pkt, len);
	if (mux_id == 2u) {
		if (batch->pdp1_tail != NULL) {
			batch->pdp1_tail->next = node;
		} else {
			batch->pdp1_head = node;
		}
		batch->pdp1_tail = node;
	} else {
		if (batch->tail != NULL) {
			batch->tail->next = node;
		} else {
			batch->head = node;
		}
		batch->tail = node;
	}
	if (mux_id >= HAKIOS_IPA_MUX_MIN && mux_id <= HAKIOS_IPA_MUX_MAX) {
		batch->pdp_pkts[mux_id - 1u]++;
	}
	batch->rx_cb = g_ipa.rx_cb;
	batch->rx_ctx = g_ipa.rx_ctx;
}

static void
ipa_rx_batch_flush_unlocked(struct ipa_rx_batch *batch)
{
	if (batch == NULL) {
		return;
	}
	for (uint32_t i = 0u; i < HAKIOS_IPA_PDP_MAX; i++) {
		uint32_t pkts = batch->pdp_pkts[i];
		if (pkts == 0u) {
			continue;
		}
		__atomic_fetch_add(&g_ipa.rx_batch_submits, 1u, __ATOMIC_RELAXED);
		if (pkts >= 2u) {
			__atomic_fetch_add(&g_ipa.rx_batch_multi, 1u, __ATOMIC_RELAXED);
		}
		uint32_t cur_max = __atomic_load_n(&g_ipa.rx_batch_max_pkts, __ATOMIC_RELAXED);
		while (pkts > cur_max &&
		    !__atomic_compare_exchange_n(&g_ipa.rx_batch_max_pkts, &cur_max, pkts,
		    false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
		}
	}
	struct ipa_rx_host_node *p1 = batch->pdp1_head;
	struct ipa_rx_host_node *n = batch->head;
	hakios_ipa_rx_fn cb = batch->rx_cb;
	void *cb_ctx = batch->rx_ctx;
	bool wake_tx = batch->need_tx_wake;
	batch->pdp1_head = NULL;
	batch->pdp1_tail = NULL;
	batch->head = NULL;
	batch->tail = NULL;
	batch->need_tx_wake = false;
	batch->pdp1_seen = false;
	batch->bulk_seen = false;
	if (p1 != NULL) {
		__atomic_fetch_add(&g_ipa.pdp1_rx_imm_flushes, 1u, __ATOMIC_RELAXED);
		while (p1 != NULL) {
			struct ipa_rx_host_node *next = p1->next;
			if (cb != NULL) {
				cb(cb_ctx, p1->mux_id, p1->ip_ver, p1->data, p1->len, p1->csum_valid);
			}
			free(p1);
			p1 = next;
		}
	}
	while (n != NULL) {
		struct ipa_rx_host_node *next = n->next;
		if (cb != NULL) {
			cb(cb_ctx, n->mux_id, n->ip_ver, n->data, n->len, n->csum_valid);
		}
		free(n);
		n = next;
	}
	ipa_rx_mbuf_cache_refill_unlocked(false);
	if (wake_tx) {
		ipa_notify_tx_wake_unlocked();
	}
}
#else
struct ipa_rx_batch {
	ifnet_t          ifp[HAKIOS_IPA_PDP_MAX];
	mbuf_t           head[HAKIOS_IPA_PDP_MAX];
	mbuf_t           tail[HAKIOS_IPA_PDP_MAX];
	uint32_t         pkts[HAKIOS_IPA_PDP_MAX];
	uint32_t         bytes[HAKIOS_IPA_PDP_MAX];
	hakios_ipa_rx_fn rx_cb;
	void            *rx_ctx;
	bool             need_tx_wake;
	bool             pdp1_seen;
	bool             bulk_seen;
};

static void
ipa_rx_mbuf_cache_refill_unlocked(bool force_full)
{
	if (!g_ipa.initialized || __atomic_load_n(&g_ipa.tx_quiescing, __ATOMIC_ACQUIRE) ||
	    !__atomic_load_n(&g_ipa.wan_chans_up, __ATOMIC_ACQUIRE) ||
	    __atomic_load_n(&g_ipa.state, __ATOMIC_ACQUIRE) != HAKIOS_IPA_STATE_DATA_READY) {
		return;
	}
	uint32_t cur = __atomic_load_n(&g_ipa.rx_mbuf_cache_cnt, __ATOMIC_ACQUIRE);
	if (cur >= IPA_RX_MBUF_CACHE_CAP || (!force_full && cur >= IPA_RX_MBUF_CACHE_LOW_WM)) {
		return;
	}
	uint32_t need = IPA_RX_MBUF_CACHE_CAP - cur;
	mbuf_t fresh[IPA_RX_MBUF_CACHE_CAP];
	uint32_t nfresh = 0u;
	for (uint32_t i = 0u; i < need; i++) {
		unsigned int chunks = 1u;
		mbuf_t m = NULL;
		if (mbuf_allocpacket(MBUF_DONTWAIT, HAKIOS_IPA_TX_BUF_SIZE, &chunks, &m) != 0 || m == NULL) {
			break;
		}
		if (mbuf_next(m) != NULL || mbuf_maxlen(m) < HAKIOS_IPA_TX_BUF_SIZE) {
			mbuf_freem(m);
			break;
		}
		fresh[nfresh++] = m;
	}
	if (nfresh == 0u) {
		return;
	}
	__atomic_fetch_add(&g_ipa.rx_mbuf_refill_ops, 1u, __ATOMIC_RELAXED);
	ipa_rx_lock();
	uint32_t stored = 0u;
	if (g_ipa.initialized && !__atomic_load_n(&g_ipa.tx_quiescing, __ATOMIC_ACQUIRE) &&
	    __atomic_load_n(&g_ipa.wan_chans_up, __ATOMIC_ACQUIRE) &&
	    __atomic_load_n(&g_ipa.state, __ATOMIC_ACQUIRE) == HAKIOS_IPA_STATE_DATA_READY) {
		uint32_t cnt = __atomic_load_n(&g_ipa.rx_mbuf_cache_cnt, __ATOMIC_RELAXED);
		while (stored < nfresh && cnt < IPA_RX_MBUF_CACHE_CAP) {
			g_ipa.rx_mbuf_cache[cnt++] = fresh[stored++];
		}
		__atomic_store_n(&g_ipa.rx_mbuf_cache_cnt, cnt, __ATOMIC_RELEASE);
	}
	ipa_rx_unlock();
	for (uint32_t i = stored; i < nfresh; i++) {
		mbuf_freem(fresh[i]);
	}
}

static void
ipa_rx_mbuf_cache_drain_unlocked(void)
{
	mbuf_t stale[IPA_RX_MBUF_CACHE_CAP];
	uint32_t nstale = 0u;
	ipa_rx_lock();
	uint32_t cnt = __atomic_load_n(&g_ipa.rx_mbuf_cache_cnt, __ATOMIC_RELAXED);
	while (cnt > 0u) {
		stale[nstale++] = g_ipa.rx_mbuf_cache[--cnt];
		g_ipa.rx_mbuf_cache[cnt] = NULL;
	}
	__atomic_store_n(&g_ipa.rx_mbuf_cache_cnt, 0u, __ATOMIC_RELEASE);
	ipa_rx_unlock();
	for (uint32_t i = 0u; i < nstale; i++) {
		mbuf_freem(stale[i]);
	}
}

static void
ipa_rx_batch_enqueue_locked(struct ipa_rx_batch *batch, uint8_t mux_id, __unused uint8_t ip_ver,
    const uint8_t *pkt, size_t len, __unused bool csum_valid)
{
	if (batch == NULL || mux_id < HAKIOS_IPA_MUX_MIN || mux_id > HAKIOS_IPA_MUX_MAX) {
		return;
	}
	uint32_t idx = (uint32_t)(mux_id - 1u);
	ifnet_t ifp = g_ipa.pdp[idx].ifp;
	if (ifp == NULL || len < 20u || len > HAKIOS_IPA_RX_BUF_SIZE) {
		return;
	}
	mbuf_t m = NULL;
	uint32_t cnt = __atomic_load_n(&g_ipa.rx_mbuf_cache_cnt, __ATOMIC_RELAXED);
	if (len <= HAKIOS_IPA_TX_BUF_SIZE && cnt > 0u) {
		m = g_ipa.rx_mbuf_cache[--cnt];
		g_ipa.rx_mbuf_cache[cnt] = NULL;
		__atomic_store_n(&g_ipa.rx_mbuf_cache_cnt, cnt, __ATOMIC_RELEASE);
		__atomic_fetch_add(&g_ipa.rx_mbuf_cache_hits, 1u, __ATOMIC_RELAXED);
		memcpy(mbuf_data(m), pkt, len);
		mbuf_setlen(m, len);
		mbuf_pkthdr_setlen(m, len);
	} else {
		unsigned int chunks = 1u;
		__atomic_fetch_add(&g_ipa.rx_mbuf_cache_misses, 1u, __ATOMIC_RELAXED);
		if (mbuf_allocpacket(MBUF_DONTWAIT, len, &chunks, &m) != 0 || m == NULL) {
			g_ipa.stats.rx_drops++;
			__atomic_fetch_add(&g_ipa.rx_drop_mbuf, 1u, __ATOMIC_RELAXED);
			return;
		}
		if (mbuf_next(m) == NULL && mbuf_maxlen(m) >= len) {
			memcpy(mbuf_data(m), pkt, len);
			mbuf_setlen(m, len);
			mbuf_pkthdr_setlen(m, len);
		} else if (mbuf_copyback(m, 0, len, pkt, MBUF_DONTWAIT) != 0) {
			mbuf_freem(m);
			g_ipa.stats.rx_drops++;
			__atomic_fetch_add(&g_ipa.rx_drop_mbuf, 1u, __ATOMIC_RELAXED);
			return;
		}
	}
	mbuf_pkthdr_setrcvif(m, ifp);
	mbuf_setnextpkt(m, NULL);
	if (batch->tail[idx] != NULL) {
		mbuf_setnextpkt(batch->tail[idx], m);
	} else {
		batch->head[idx] = m;
	}
	batch->tail[idx] = m;
	batch->ifp[idx] = ifp;
	batch->pkts[idx]++;
	batch->bytes[idx] += (uint32_t)len;
	if (g_ipa.rx_cb != NULL) {
		batch->rx_cb = g_ipa.rx_cb;
		batch->rx_ctx = g_ipa.rx_ctx;
	}
}

static void
ipa_rx_batch_flush_unlocked(struct ipa_rx_batch *batch)
{
	/* Priority-first delivery: flush VoLTE/IMS pdp_ip1 (idx 1) strictly before bulk pdp_ip0 (idx 0) */
	static const uint32_t k_flush_order[HAKIOS_IPA_PDP_MAX] = { 1u, 0u, 2u, 3u };
	if (batch == NULL) {
		return;
	}
	for (uint32_t ord = 0u; ord < HAKIOS_IPA_PDP_MAX; ord++) {
		uint32_t i = k_flush_order[ord];
		mbuf_t head = batch->head[i];
		mbuf_t tail = batch->tail[i];
		ifnet_t ifp = batch->ifp[i];
		if (head == NULL) {
			continue;
		}
		batch->head[i] = NULL;
		batch->tail[i] = NULL;
		if (ifp == NULL) {
			while (head != NULL) {
				mbuf_t next = mbuf_nextpkt(head);
				mbuf_setnextpkt(head, NULL);
				mbuf_freem(head);
				head = next;
			}
			continue;
		}
		if (i == 1u) {
			__atomic_fetch_add(&g_ipa.pdp1_rx_imm_flushes, 1u, __ATOMIC_RELAXED);
		}
		for (mbuf_t m = head; m != NULL; m = mbuf_nextpkt(m)) {
			bpf_tap_in(ifp, DLT_RAW, m, NULL, 0);
			if (batch->rx_cb != NULL && mbuf_next(m) == NULL) {
				const uint8_t *mp = (const uint8_t *)mbuf_data(m);
				size_t ml = mbuf_pkthdr_len(m);
				uint8_t mv = (ml >= 1u) ? (uint8_t)(mp[0] >> 4) : 0u;
				batch->rx_cb(batch->rx_ctx, (uint8_t)(i + 1u), mv, mp, ml, true);
			}
		}
		uint32_t pkts = batch->pkts[i];
		__atomic_fetch_add(&g_ipa.rx_batch_submits, 1u, __ATOMIC_RELAXED);
		if (pkts >= 2u) {
			__atomic_fetch_add(&g_ipa.rx_batch_multi, 1u, __ATOMIC_RELAXED);
		}
		uint32_t cur_max = __atomic_load_n(&g_ipa.rx_batch_max_pkts, __ATOMIC_RELAXED);
		while (pkts > cur_max &&
		    !__atomic_compare_exchange_n(&g_ipa.rx_batch_max_pkts, &cur_max, pkts,
		    false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
		}
		struct ifnet_stat_increment_param st;
		bzero(&st, sizeof(st));
		st.packets_in = pkts;
		st.bytes_in = batch->bytes[i];
		(void)ifnet_input_extended(ifp, head, tail, &st);
	}
	bool wake_tx = batch->need_tx_wake;
	batch->need_tx_wake = false;
	batch->pdp1_seen = false;
	batch->bulk_seen = false;
	ipa_rx_mbuf_cache_refill_unlocked(false);
	if (wake_tx) {
		ipa_notify_tx_wake_unlocked();
	}
}
#endif

/*
 * Zero-PII L3/L4 classifier for pdp_ip1 (IMS/VoLTE):
 *   - SIGNALING: ICMPv4/v6 (1/58), TCP SIP (6), IPv6-Frag (44), IPv4-Frag, IPsec ESP/AH (50/51),
 *     UDP control ports (53/67/68/500/546/547/4500/5060/5061), and RTCP (PT 200..204).
 *   - RTP_MEDIA: non-fragmented non-control UDP payload >= 12B (VoLTE AMR-WB/EVS RTP/SRTP).
 */
enum ipa_pdp1_pkt_kind {
	IPA_PDP1_PKT_OTHER     = 0,
	IPA_PDP1_PKT_SIGNALING = 1,
	IPA_PDP1_PKT_RTP_MEDIA = 2,
};

static inline bool
ipa_pdp1_is_ctrl_udp_port(uint16_t port)
{
	return port == 53u || port == 67u || port == 68u || port == 500u ||
	    port == 546u || port == 547u || port == 4500u ||
	    port == 5060u || port == 5061u;
}

static inline enum ipa_pdp1_pkt_kind
ipa_pdp1_classify_pkt(const uint8_t *pkt, size_t len)
{
	if (pkt == NULL || len < 20u) {
		return IPA_PDP1_PKT_OTHER;
	}
	uint8_t ver = (uint8_t)(pkt[0] >> 4);
	uint8_t proto = 0u;
	size_t l4_off = 0u;
	if (ver == 6u && len >= 40u) {
		bool is_frag = false;
		if (!ipa_ipv6_walk_ext_hdrs(pkt, len, &proto, &l4_off, &is_frag)) {
			return IPA_PDP1_PKT_OTHER;
		}
		if (is_frag) {
			return IPA_PDP1_PKT_SIGNALING;
		}
	} else if (ver == 4u) {
		size_t ihl = (size_t)(pkt[0] & 0x0Fu) * 4u;
		if (ihl < 20u || ihl > len) {
			return IPA_PDP1_PKT_OTHER;
		}
		if ((rd_be16(pkt + 6u) & 0x3FFFu) != 0u) {
			return IPA_PDP1_PKT_SIGNALING;
		}
		proto = pkt[9];
		l4_off = ihl;
	} else {
		return IPA_PDP1_PKT_OTHER;
	}
	if (proto == 1u || proto == 6u || proto == 44u ||
	    proto == 50u || proto == 51u || proto == 58u) {
		return IPA_PDP1_PKT_SIGNALING;
	}
	if (proto == 17u && l4_off + 8u <= len) {
		uint16_t sp = rd_be16(pkt + l4_off);
		uint16_t dp = rd_be16(pkt + l4_off + 2u);
		if (ipa_pdp1_is_ctrl_udp_port(sp) || ipa_pdp1_is_ctrl_udp_port(dp)) {
			return IPA_PDP1_PKT_SIGNALING;
		}
		size_t udp_pay_off = l4_off + 8u;
		size_t udp_pay_len = len - udp_pay_off;
		if (udp_pay_len >= 8u) {
			const uint8_t *u = pkt + udp_pay_off;
			if ((u[0] & 0xC0u) == 0x80u && u[1] >= 200u && u[1] <= 204u) {
				return IPA_PDP1_PKT_SIGNALING;
			}
		}
		if (udp_pay_len >= 12u) {
			return IPA_PDP1_PKT_RTP_MEDIA;
		}
	}
	return IPA_PDP1_PKT_OTHER;
}

static inline __attribute__((unused)) bool
ipa_pdp1_is_ims_signaling(const uint8_t *pkt, size_t len)
{
	return ipa_pdp1_classify_pkt(pkt, len) == IPA_PDP1_PKT_SIGNALING;
}

static void
ipa_dispatch_rx_packet(void *ctx, uint8_t mux_id, uint8_t ip_ver,
    const uint8_t *pkt, size_t len, bool csum_valid)
{
	struct ipa_rx_batch *batch = (struct ipa_rx_batch *)ctx;
	if (mux_id < HAKIOS_IPA_MUX_MIN || mux_id > HAKIOS_IPA_MUX_MAX) {
		g_ipa.stats.rx_drops++;
		__atomic_fetch_add(&g_ipa.rx_drop_qmap, 1u, __ATOMIC_RELAXED);
		return;
	}
	const struct ipa_pdp_ctx *pdp = &g_ipa.pdp[mux_id - 1u];
	bool v4_up = __atomic_load_n(&pdp->v4_up, __ATOMIC_ACQUIRE);
	bool v6_up = __atomic_load_n(&pdp->v6_up, __ATOMIC_ACQUIRE);
	bool fam_up = (ip_ver == 4u) ? v4_up : ((ip_ver == 6u) ? v6_up : false);
	if (!fam_up) {
		g_ipa.stats.rx_drops++;
		__atomic_fetch_add(&g_ipa.rx_drop_pdp_down, 1u, __ATOMIC_RELAXED);
		if (g_ipa.rx_drop_log_cnt < 8u) {
			g_ipa.rx_drop_log_cnt++;
			uint8_t proto = 0u;
			if (pkt != NULL) {
				if (ip_ver == 4u && len >= 20u) {
					proto = pkt[9];
				} else if (ip_ver == 6u && len >= 40u) {
					proto = pkt[6];
				}
			}
			char dbuf[128];
			(void)snprintf(dbuf, sizeof(dbuf),
			    "rx_drop(pdp_down): mux=%u ipv=%u proto=%u len=%zu v4=%u v6=%u",
			    (unsigned)mux_id, (unsigned)ip_ver, (unsigned)proto, len,
			    v4_up ? 1u : 0u, v6_up ? 1u : 0u);
			ipa_log(dbuf);
		}
		return;
	}
	g_ipa.stats.rx_pkts++;
	g_ipa.stats.rx_bytes += (uint32_t)len;
	g_ipa.stats.pdp_rx_pkts[mux_id - 1u]++;
	g_ipa.stats.pdp_rx_bytes[mux_id - 1u] += (uint32_t)len;
	if (mux_id == 2u) {
		enum ipa_pdp1_pkt_kind kind = ipa_pdp1_classify_pkt(pkt, len);
		bool is_sig = (kind == IPA_PDP1_PKT_SIGNALING);
		if (batch != NULL) {
			batch->pdp1_seen = true;
		}
		/* VoLTE pdp_ip1 active traffic immediately disengages bulk IRQ coalescing (<1 ms latency) */
		g_ipa.gsi_irq_coalesce_streak = 0u;
		__atomic_store_n(&g_ipa.gsi_irq_coalesce_until_ms, 0ULL, __ATOMIC_RELEASE);
		uint64_t t_now = ipa_now_ms();
		if (t_now != 0ULL) {
			uint64_t prev_ms = __atomic_exchange_n(&g_ipa.pdp1_rx_last_ms, t_now, __ATOMIC_ACQ_REL);
			bool is_idle_wake = (prev_ms == 0ULL) ||
			    (t_now >= prev_ms && (t_now - prev_ms) >= IPA_PDP1_WAKE_IDLE_GAP_MS);
			if (is_idle_wake) {
				__atomic_fetch_add(&g_ipa.pdp1_wake_cnt, 1u, __ATOMIC_RELAXED);
				if (is_sig) {
					__atomic_fetch_add(&g_ipa.pdp1_wake_sig_cnt, 1u, __ATOMIC_RELAXED);
				}
				uint64_t fire_ms = __atomic_exchange_n(&g_ipa.gsi_irq_last_fire_ms, 0ULL, __ATOMIC_ACQ_REL);
				if (fire_ms != 0ULL && t_now >= fire_ms && (t_now - fire_ms) <= 5000ULL) {
					uint32_t lat = (uint32_t)(t_now - fire_ms);
					__atomic_fetch_add(&g_ipa.pdp1_wake_irq_cnt, 1u, __ATOMIC_RELAXED);
					__atomic_store_n(&g_ipa.pdp1_wake_lat_last_ms, lat, __ATOMIC_RELAXED);
					uint32_t prev_max = __atomic_load_n(&g_ipa.pdp1_wake_lat_max_ms, __ATOMIC_RELAXED);
					while (lat > prev_max &&
					    !__atomic_compare_exchange_n(&g_ipa.pdp1_wake_lat_max_ms, &prev_max, lat,
					    false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
					}
					uint32_t wseq = __atomic_fetch_add(&g_ipa.pdp1_wake_log_cnt, 1u, __ATOMIC_RELAXED);
					if (wseq < 2u || (lat > 50u && wseq < 16u)) {
						char wbuf[96];
						(void)snprintf(wbuf, sizeof(wbuf),
						    "pdp1 wake #%u lat=%ums sig=%u len=%zu",
						    wseq + 1u, lat, is_sig ? 1u : 0u, len);
						ipa_log(wbuf);
					}
				}
			}
			/*
			 * Separate idle IMS SIP/ESP/ICMPv6 signaling keepalives (seconds apart) from
			 * active VoLTE UDP RTP media bursts (>=2 consecutive <=50ms frames):
			 * only real mid-call RTP stalls in [60ms, 1000ms] increment pdp1_rx_gaps_gt60ms!
			 */
			if (kind == IPA_PDP1_PKT_RTP_MEDIA) {
				__atomic_fetch_add(&g_ipa.pdp1_rtp_rx_pkts, 1u, __ATOMIC_RELAXED);
				uint64_t prev_rtp = __atomic_exchange_n(&g_ipa.pdp1_rtp_last_ms, t_now, __ATOMIC_ACQ_REL);
				if (prev_rtp != 0ULL && t_now >= prev_rtp) {
					uint64_t dt = t_now - prev_rtp;
					bool rtp_act = __atomic_load_n(&g_ipa.pdp1_rtp_active, __ATOMIC_ACQUIRE);
					if (dt <= IPA_PDP1_RTP_ESTABLISH_MAX_MS) {
						uint32_t streak = __atomic_add_fetch(&g_ipa.pdp1_rtp_streak, 1u, __ATOMIC_RELAXED);
						if (!rtp_act && streak >= IPA_PDP1_RTP_ESTABLISH_STREAK) {
							__atomic_store_n(&g_ipa.pdp1_rtp_active, true, __ATOMIC_RELEASE);
							rtp_act = true;
						}
						if (rtp_act && (uint32_t)dt > g_ipa.stats.pdp1_rx_max_gap_ms) {
							g_ipa.stats.pdp1_rx_max_gap_ms = (uint32_t)dt;
						}
					} else if (rtp_act && dt <= IPA_PDP1_GAP_ACTIVE_MAX_MS) {
						if ((uint32_t)dt > g_ipa.stats.pdp1_rx_max_gap_ms) {
							g_ipa.stats.pdp1_rx_max_gap_ms = (uint32_t)dt;
						}
						if (dt >= IPA_PDP1_GAP_WARN_MS) {
							g_ipa.stats.pdp1_rx_gaps_gt60ms++;
						}
					} else {
						__atomic_store_n(&g_ipa.pdp1_rtp_active, false, __ATOMIC_RELEASE);
						__atomic_store_n(&g_ipa.pdp1_rtp_streak, 0u, __ATOMIC_RELAXED);
					}
				}
			} else {
				__atomic_fetch_add(&g_ipa.pdp1_sig_rx_pkts, 1u, __ATOMIC_RELAXED);
				uint64_t prev_sig = __atomic_exchange_n(&g_ipa.pdp1_sig_last_ms, t_now, __ATOMIC_ACQ_REL);
				if (prev_sig != 0ULL && t_now >= prev_sig) {
					uint64_t sdt = t_now - prev_sig;
					if (sdt > IPA_PDP1_SIG_GAP_CAP_MS) {
						sdt = IPA_PDP1_SIG_GAP_CAP_MS;
					}
					uint32_t sgap = (uint32_t)sdt;
					uint32_t prev_smax = __atomic_load_n(&g_ipa.pdp1_sig_max_gap_ms, __ATOMIC_RELAXED);
					while (sgap > prev_smax &&
					    !__atomic_compare_exchange_n(&g_ipa.pdp1_sig_max_gap_ms, &prev_smax, sgap,
					    false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
					}
				}
			}
		}
		if (!ipa_pdp1_pkt_is_icmpv6(pkt, len)) {
			uint32_t seq = __atomic_fetch_add(&g_ipa.pdp1_rx_log_cnt, 1u, __ATOMIC_RELAXED);
			if (seq < 3u) {
				ipa_log_pdp1_pkt_meta("RX", seq + 1u, pkt, len, len);
			}
		}
	} else if (batch != NULL) {
		batch->bulk_seen = true;
	}
	if (batch != NULL) {
		ipa_rx_batch_enqueue_locked(batch, mux_id, ip_ver, pkt, len, csum_valid);
	}
#ifdef HAKIOS_IPA_HOST_TEST
	else if (g_ipa.rx_cb != NULL) {
		g_ipa.rx_cb(g_ipa.rx_ctx, mux_id, ip_ver, pkt, len, csum_valid);
	}
#endif
}

/* Requires g_ipa_rx_lock held */
static uint32_t
ipa_drain_channel_events_rx_locked(enum ipa_ap_chan_idx idx, struct ipa_rx_batch *rx_batch)
{
	struct ipa_gsi_chan *c = &g_ipa.chans[idx];
	struct hakios_gsi_event ev;
	uint32_t count = 0u;

	if (idx == IPA_CHAN_MODEM_TX) {
		ipa_tx_lock();
		if (g_ipa.initialized &&
		    !__atomic_load_n(&g_ipa.tx_quiescing, __ATOMIC_ACQUIRE) &&
		    __atomic_load_n(&g_ipa.wan_chans_up, __ATOMIC_ACQUIRE) &&
		    c->started && g_ipa.modem_tx_pool.va != NULL) {
			if (g_ipa.tx_ul_pending_tres > 0u) {
				(void)ipa_tx_flush_ul_batch_locked();
			}
			count = ipa_tx_reclaim_events_locked(IPA_POLL_EV_BUDGET);
		}
		ipa_tx_unlock();
		return count;
	}

	if (!c->started || c->tre_ring.va == NULL) {
		return 0u;
	}
	uint32_t ev_pending_db = 0u;
	uint32_t ch_pending_db = 0u;
	uint32_t ch_stride = (idx == IPA_CHAN_MODEM_RX) ? IPA_RX_CH_REFILL_STRIDE : IPA_DB_BATCH_STRIDE;
	while (count < IPA_POLL_EV_BUDGET && gsi_pop_event_ex(c, &ev, false)) {
		count++;
		ev_pending_db++;
		if (idx == IPA_CHAN_MODEM_RX && g_ipa.modem_rx_pool.va != NULL) {
			uint64_t base = g_ipa.modem_rx_pool.iova;
			if (ev.xfer_ptr < c->tre_ring.iova ||
			    ev.xfer_ptr >= c->tre_ring.iova + c->tre_ring.size ||
			    ((ev.xfer_ptr - c->tre_ring.iova) % HAKIOS_GSI_RING_ELEM_SIZE) != 0ULL) {
				g_ipa.stats.rx_drops++;
				__atomic_fetch_add(&g_ipa.rx_drop_bad_ev, 1u, __ATOMIC_RELAXED);
			} else {
				uint32_t tre_idx = (uint32_t)((ev.xfer_ptr - c->tre_ring.iova) /
				    HAKIOS_GSI_RING_ELEM_SIZE);
				const struct hakios_gsi_tre *tre =
				    &((const struct hakios_gsi_tre *)c->tre_ring.va)[tre_idx];
				if (tre->addr >= base && tre->addr < base + g_ipa.modem_rx_pool.size) {
					uint32_t slot = (uint32_t)((tre->addr - base) / HAKIOS_IPA_RX_BUF_SIZE);
					if (slot < IPA_MODEM_RX_SLOTS) {
						uint8_t *buf = (uint8_t *)g_ipa.modem_rx_pool.va +
						    (size_t)slot * HAKIOS_IPA_RX_BUF_SIZE;
						size_t rx_len = ev.len;
						if (rx_len > HAKIOS_IPA_RX_BUF_SIZE) {
							rx_len = HAKIOS_IPA_RX_BUF_SIZE;
						}
						if (rx_len > 0u) {
							ipa_dma_sync(buf, rx_len, false);
							uint32_t ctrl_n = 0u, drops = 0u;
							(void)hakios_qmap_decap(g_ipa.qmap_mode, g_ipa.dl_csum,
							    buf, rx_len, ipa_dispatch_rx_packet, rx_batch,
							    &ctrl_n, &drops);
							g_ipa.stats.qmap_ctrl_rx += ctrl_n;
							g_ipa.stats.rx_drops += drops;
							if (drops > 0u) {
								__atomic_fetch_add(&g_ipa.rx_drop_qmap, drops, __ATOMIC_RELAXED);
							}
							if (drops > 0u && g_ipa.rx_drop_log_cnt < 8u) {
								g_ipa.rx_drop_log_cnt++;
								uint8_t h[16];
								memset(h, 0, sizeof(h));
								size_t hn = rx_len < 16u ? rx_len : 16u;
								memcpy(h, buf, hn);
								char dbuf[160];
								(void)snprintf(dbuf, sizeof(dbuf),
								    "rx_drop(qmap): len=%zu drops=%u head=%02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x",
								    rx_len, drops,
								    h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7],
								    h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]);
								ipa_log(dbuf);
							}
							if (ctrl_n > 0u) {
								if (ipa_handle_qmap_ctrl_replies(buf, rx_len) && rx_batch != NULL) {
									rx_batch->need_tx_wake = true;
								}
							}
						}
						/* Recycle buffer back to AP_MODEM_RX with batched CH_DOORBELL */
						if (gsi_post_tre(c, base + (uint64_t)slot * HAKIOS_IPA_RX_BUF_SIZE,
						    (uint16_t)HAKIOS_IPA_RX_BUF_SIZE, HAKIOS_GSI_TRE_TYPE_XFER,
						    HAKIOS_GSI_TRE_FLAG_IEOT, false) == 0) {
							ch_pending_db++;
						}
					}
				}
			}
		} else if (idx == IPA_CHAN_LAN_RX && g_ipa.lan_rx_pool.va != NULL) {
			uint64_t base = g_ipa.lan_rx_pool.iova;
			if (ev.xfer_ptr < c->tre_ring.iova ||
			    ev.xfer_ptr >= c->tre_ring.iova + c->tre_ring.size ||
			    ((ev.xfer_ptr - c->tre_ring.iova) % HAKIOS_GSI_RING_ELEM_SIZE) != 0ULL) {
				g_ipa.stats.rx_drops++;
				__atomic_fetch_add(&g_ipa.rx_drop_bad_ev, 1u, __ATOMIC_RELAXED);
			} else {
				uint32_t tre_idx = (uint32_t)((ev.xfer_ptr - c->tre_ring.iova) /
				    HAKIOS_GSI_RING_ELEM_SIZE);
				const struct hakios_gsi_tre *tre =
				    &((const struct hakios_gsi_tre *)c->tre_ring.va)[tre_idx];
				if (tre->addr >= base && tre->addr < base + g_ipa.lan_rx_pool.size) {
					uint32_t slot = (uint32_t)((tre->addr - base) / HAKIOS_IPA_RX_BUF_SIZE);
					if (slot < IPA_LAN_RX_SLOTS) {
						if (gsi_post_tre(c, base + (uint64_t)slot * HAKIOS_IPA_RX_BUF_SIZE,
						    (uint16_t)HAKIOS_IPA_RX_BUF_SIZE, HAKIOS_GSI_TRE_TYPE_XFER,
						    HAKIOS_GSI_TRE_FLAG_IEOT, false) == 0) {
							ch_pending_db++;
						}
					}
				}
			}
		}
		if (ev_pending_db >= IPA_DB_BATCH_STRIDE) {
			gsi_ring_ev_db(c);
			__atomic_fetch_add(&g_ipa.db_batched_saved, ev_pending_db - 1u, __ATOMIC_RELAXED);
			ev_pending_db = 0u;
		}
		if (ch_pending_db >= ch_stride) {
			gsi_ring_ch_db(c);
			__atomic_fetch_add(&g_ipa.db_batched_saved, ch_pending_db - 1u, __ATOMIC_RELAXED);
			ch_pending_db = 0u;
		}
		if (idx == IPA_CHAN_MODEM_RX && rx_batch != NULL &&
		    rx_batch->pdp1_seen && rx_batch->bulk_seen &&
		    count >= IPA_RX_PDP1_PREEMPT_MIN) {
			__atomic_fetch_add(&g_ipa.rx_pdp1_preempts, 1u, __ATOMIC_RELAXED);
			break;
		}
	}
	if (ev_pending_db > 0u) {
		gsi_ring_ev_db(c);
		if (ev_pending_db > 1u) {
			__atomic_fetch_add(&g_ipa.db_batched_saved, ev_pending_db - 1u, __ATOMIC_RELAXED);
		}
	}
	if (ch_pending_db > 0u) {
		gsi_ring_ch_db(c);
		if (ch_pending_db > 1u) {
			__atomic_fetch_add(&g_ipa.db_batched_saved, ch_pending_db - 1u, __ATOMIC_RELAXED);
		}
	}
	if (idx == IPA_CHAN_MODEM_RX && count > g_ipa.stats.rx_ev_max_batch) {
		g_ipa.stats.rx_ev_max_batch = count;
	}
	return count;
}

/* ---- Lockless GICv3 GSI SPI 432 (INTID 464) Top-Half & Arm/Disarm Control ------------------- */

static inline bool
ipa_is_wan_chan(uint32_t idx)
{
	return idx == (uint32_t)IPA_CHAN_MODEM_TX || idx == (uint32_t)IPA_CHAN_MODEM_RX;
}

static bool
ipa_has_pending_events_rx_locked(void)
{
	bool wan_up = __atomic_load_n(&g_ipa.wan_chans_up, __ATOMIC_ACQUIRE);
	for (uint32_t i = 0u; i < IPA_CHAN_AP_COUNT; i++) {
		if (i == (uint32_t)IPA_CHAN_CMD_TX || (ipa_is_wan_chan(i) && !wan_up)) {
			continue;
		}
		const struct ipa_gsi_chan *c = &g_ipa.chans[i];
		if (!c->started || !c->allocated || c->ev_ring.va == NULL) {
			continue;
		}
		uint32_t wp_iova = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_EV_CNTXT_4(c->ev_id));
		if (wp_iova < c->ev_ring.iova ||
		    wp_iova >= c->ev_ring.iova + c->ev_ring.size ||
		    ((wp_iova - c->ev_ring.iova) % HAKIOS_GSI_RING_ELEM_SIZE) != 0u) {
			continue;
		}
		uint16_t hw_wp_idx = (uint16_t)((wp_iova - c->ev_ring.iova) / HAKIOS_GSI_RING_ELEM_SIZE);
		if (c->ev_rp != hw_wp_idx) {
			return true;
		}
	}
	return false;
}

/*
 * Hard-IRQ top-half for level-triggered GICv3 GSI SPI 432 (INTID 464).
 * Strictly lockless, zero sleep, zero IPA/GSI MMIO access: 3-state
 * ARMED -> DISARMING -> DISARMED protocol absorbs benign cross-CPU races with
 * hakios_ipa_gsi_irq_disarm() without incurring false unarmed/spurious strikes.
 */
static void
ipa_gsi_spi_handler(void *hctx, uint32_t intid)
{
	(void)hctx;
	__atomic_fetch_add(&g_ipa.gsi_irq_in_isr, 1u, __ATOMIC_ACQ_REL);
	uint32_t expected = IPA_GSI_IRQ_ST_ARMED;
	bool was_armed = __atomic_compare_exchange_n(&g_ipa.gsi_irq_state, &expected,
	    IPA_GSI_IRQ_ST_DISARMED, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
	if (g_ipa.ops.gsi_irq_mask != NULL) {
		g_ipa.ops.gsi_irq_mask(g_ipa.ops_ctx, intid);
	}
	__atomic_fetch_add(&g_ipa.gsi_irq_hard_cnt, 1u, __ATOMIC_RELAXED);
	if (was_armed) {
		__atomic_store_n(&g_ipa.gsi_irq_unarmed_streak, 0u, __ATOMIC_RELAXED);
		__atomic_store_n(&g_ipa.gsi_irq_last_fire_ms, ipa_now_ms(), __ATOMIC_RELEASE);
		__atomic_store_n(&g_ipa.gsi_irq_fired, 1u, __ATOMIC_RELEASE);
		__atomic_fetch_sub(&g_ipa.gsi_irq_in_isr, 1u, __ATOMIC_RELEASE);
		ipa_notify_rx_irq_wake_unlocked();
		return;
	}
	__atomic_fetch_sub(&g_ipa.gsi_irq_in_isr, 1u, __ATOMIC_RELEASE);
	if (expected == IPA_GSI_IRQ_ST_DISARMING) {
		/* Benign cross-CPU in-flight IRQ racing with hakios_ipa_gsi_irq_disarm() */
		__atomic_store_n(&g_ipa.gsi_irq_unarmed_streak, 0u, __ATOMIC_RELAXED);
		return;
	}
	/* Unexpected hard IRQ while strictly DISARMED */
	__atomic_fetch_add(&g_ipa.gsi_irq_unarmed_cnt, 1u, __ATOMIC_RELAXED);
	uint32_t s = __atomic_add_fetch(&g_ipa.gsi_irq_unarmed_streak, 1u, __ATOMIC_RELAXED);
	if (s >= IPA_GSI_IRQ_STORM_LIMIT) {
		__atomic_store_n(&g_ipa.gsi_irq_storm, 1u, __ATOMIC_RELEASE);
	}
}

static int
ipa_gsi_irq_attach_internal(void)
{
	if (__atomic_load_n(&g_ipa.gsi_irq_attached, __ATOMIC_ACQUIRE) != 0u) {
		return 0;
	}
	if (g_ipa.ops.gsi_irq_attach == NULL || g_ipa.ops.gsi_irq_detach == NULL ||
	    g_ipa.ops.gsi_irq_mask == NULL || g_ipa.ops.gsi_irq_unmask == NULL) {
		return ENOTSUP;
	}
	__atomic_store_n(&g_ipa.gsi_irq_state, IPA_GSI_IRQ_ST_DISARMING, __ATOMIC_RELEASE);
	__atomic_store_n(&g_ipa.gsi_irq_fired, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_ipa.gsi_irq_storm, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_ipa.gsi_irq_spurious_streak, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_ipa.gsi_irq_unarmed_streak, 0u, __ATOMIC_RELEASE);
	g_ipa.gsi_irq_storm_logged = false;

	int rc = g_ipa.ops.gsi_irq_attach(g_ipa.ops_ctx, HAKIOS_GSI_IRQ_INTID, false,
	    ipa_gsi_spi_handler, NULL);
	if (rc == 0) {
		g_ipa.ops.gsi_irq_mask(g_ipa.ops_ctx, HAKIOS_GSI_IRQ_INTID);
		__atomic_store_n(&g_ipa.gsi_irq_state, IPA_GSI_IRQ_ST_DISARMED, __ATOMIC_RELEASE);
		__atomic_store_n(&g_ipa.gsi_irq_attached, 1u, __ATOMIC_RELEASE);
	} else {
		__atomic_store_n(&g_ipa.gsi_irq_state, IPA_GSI_IRQ_ST_DISARMED, __ATOMIC_RELEASE);
	}
	return rc;
}

static void
ipa_gsi_irq_detach_internal(void)
{
	__atomic_store_n(&g_ipa.gsi_irq_state, IPA_GSI_IRQ_ST_DISARMING, __ATOMIC_RELEASE);
	__atomic_store_n(&g_ipa.gsi_irq_fired, 0u, __ATOMIC_RELEASE);
	if (__atomic_exchange_n(&g_ipa.gsi_irq_attached, 0u, __ATOMIC_ACQ_REL) != 0u) {
		if (g_ipa.ops.gsi_irq_mask != NULL) {
			g_ipa.ops.gsi_irq_mask(g_ipa.ops_ctx, HAKIOS_GSI_IRQ_INTID);
		}
		if (g_ipa.ops.gsi_irq_detach != NULL) {
			g_ipa.ops.gsi_irq_detach(g_ipa.ops_ctx, HAKIOS_GSI_IRQ_INTID);
		}
	}
	__atomic_store_n(&g_ipa.gsi_irq_state, IPA_GSI_IRQ_ST_DISARMED, __ATOMIC_RELEASE);
}

static bool
ipa_check_uc_shared(uint32_t *resp_word_out)
{
	uint32_t resp_word = ipa_rd32(HAKIOS_IPA_SPACE_SRAM,
	    k_sram_regions[SRAM_UC_SHARED].offset + 0x0Cu);
	uint8_t resp = (uint8_t)(resp_word & 0xFFu);
	if (resp == HAKIOS_IPA_UC_RESP_INIT_COMPLETED &&
	    !__atomic_load_n(&g_ipa.uc_ready, __ATOMIC_ACQUIRE)) {
		__atomic_store_n(&g_ipa.uc_ready, true, __ATOMIC_RELEASE);
		if (resp_word_out != NULL) {
			*resp_word_out = resp_word;
		}
		return true;
	}
	return false;
}

/* ---- Public Lifecycle, Data & Control APIs -------------------------------------------------- */

void
hakios_ipa_reset_for_test(void)
{
	if (g_ipa.initialized) {
		(void)hakios_ipa_quiesce(true);
	}
	hakios_ipa_set_ipv6_dad_cb(NULL, NULL);
	hakios_ipa_set_tx_wake_cb(NULL, NULL);
	hakios_ipa_set_rx_irq_wake_cb(NULL, NULL);
	memset(&g_ipa, 0, sizeof(g_ipa));
}

int
hakios_ipa_init(const struct hakios_ipa_ops *ops, void *ops_ctx)
{
	if (!g_ipa.initialized) {
		memset(&g_ipa, 0, sizeof(g_ipa));
		g_ipa.qmap_mode = HAKIOS_QMAP_MODE_V5;
		g_ipa.ul_csum = false;
		g_ipa.dl_csum = false;
		g_ipa.gsi_irq_coalesce_en = 1u;
		g_ipa.tx_ul_batch_en = 1u;
		g_ipa.iova_cursor = HAKIOS_IPA_IOVA_BASE;
		g_ipa.smmu_smr[0] = 0xFFFFFFFFu;
		g_ipa.smmu_smr[1] = 0xFFFFFFFFu;
		for (uint32_t i = 0; i < HAKIOS_IPA_PDP_MAX; i++) {
			g_ipa.pdp[i].mux_id = (uint8_t)(i + 1u);
			g_ipa.pdp[i].mtu = HAKIOS_IPA_DEFAULT_MTU;
			g_ipa.pdp[i].v4_up = false;
			g_ipa.pdp[i].v6_up = false;
		}
#ifndef HAKIOS_IPA_HOST_TEST
		g_ipa.ops.mmio_rd32 = xnu_mmio_rd32;
		g_ipa.ops.mmio_wr32 = xnu_mmio_wr32;
		g_ipa.ops.smmu_lock = xnu_smmu_lock;
		g_ipa.ops.smmu_unlock = xnu_smmu_unlock;
		g_ipa.ops.dma_alloc = xnu_dma_alloc;
		g_ipa.ops.dma_free = xnu_dma_free;
		g_ipa.ops.dma_sync = xnu_dma_sync;
		g_ipa.ops.udelay = xnu_udelay;
		g_ipa.ops.log_fn = xnu_log;
		g_ipa.ops.now_ms = xnu_now_ms;
		g_ipa.ops.gsi_irq_attach = xnu_gsi_irq_attach;
		g_ipa.ops.gsi_irq_detach = xnu_gsi_irq_detach;
		g_ipa.ops.gsi_irq_mask = xnu_gsi_irq_mask;
		g_ipa.ops.gsi_irq_unmask = xnu_gsi_irq_unmask;
#endif
		g_ipa.initialized = true;
		g_ipa.state = HAKIOS_IPA_STATE_INIT_READY;
	}
	if (ops != NULL) {
		if (ops->mmio_rd32 != NULL) g_ipa.ops.mmio_rd32 = ops->mmio_rd32;
		if (ops->mmio_wr32 != NULL) g_ipa.ops.mmio_wr32 = ops->mmio_wr32;
		if (ops->smmu_lock != NULL) g_ipa.ops.smmu_lock = ops->smmu_lock;
		if (ops->smmu_unlock != NULL) g_ipa.ops.smmu_unlock = ops->smmu_unlock;
		if (ops->dma_alloc != NULL) g_ipa.ops.dma_alloc = ops->dma_alloc;
		if (ops->dma_free != NULL) g_ipa.ops.dma_free = ops->dma_free;
		if (ops->dma_sync != NULL) g_ipa.ops.dma_sync = ops->dma_sync;
		if (ops->rpmh_vote != NULL) g_ipa.ops.rpmh_vote = ops->rpmh_vote;
		if (ops->pas_load_ipa_fws != NULL) g_ipa.ops.pas_load_ipa_fws = ops->pas_load_ipa_fws;
		if (ops->pas_shutdown_ipa_fws != NULL) g_ipa.ops.pas_shutdown_ipa_fws = ops->pas_shutdown_ipa_fws;
		if (ops->smp2p_set_clk != NULL) g_ipa.ops.smp2p_set_clk = ops->smp2p_set_clk;
		if (ops->qmi_send != NULL) g_ipa.ops.qmi_send = ops->qmi_send;
		if (ops->udelay != NULL) g_ipa.ops.udelay = ops->udelay;
		if (ops->log_fn != NULL) g_ipa.ops.log_fn = ops->log_fn;
		if (ops->now_ms != NULL) g_ipa.ops.now_ms = ops->now_ms;
		if (ops->gsi_irq_attach != NULL) g_ipa.ops.gsi_irq_attach = ops->gsi_irq_attach;
		if (ops->gsi_irq_detach != NULL) g_ipa.ops.gsi_irq_detach = ops->gsi_irq_detach;
		if (ops->gsi_irq_mask != NULL) g_ipa.ops.gsi_irq_mask = ops->gsi_irq_mask;
		if (ops->gsi_irq_unmask != NULL) g_ipa.ops.gsi_irq_unmask = ops->gsi_irq_unmask;
		g_ipa.ops_ctx = ops_ctx;
	}
	g_ipa.ops_ready = true;
	return 0;
}

static void
ipa_log_hw_fail(const char *stage, int rc)
{
	uint32_t gsi_st = 0u, hw2 = 0u, hw4 = 0u, err_log = 0u;
	uint32_t c0_12 = 0u, c0_14 = 0u, shm_sz = 0u, cb_fsr = 0xFFFFFFFFu;

	if (g_ipa.rpmh_active || g_ipa.ops.rpmh_vote == NULL) {
		gsi_st = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_STATUS);
		hw2 = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_HW_PARAM_2);
		hw4 = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_HW_PARAM_4);
		err_log = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_ERROR_LOG);
		c0_12 = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CH_CNTXT_0(HAKIOS_IPA_CH_AP_CMD_TX));
		c0_14 = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CH_CNTXT_0(HAKIOS_IPA_CH_AP_LAN_RX));
		shm_sz = ipa_rd32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_SHARED_MEM_SIZE);
	}
	if (g_ipa.smmu_owned && g_ipa.smmu_page > 0u &&
	    (uint64_t)(g_ipa.smmu_pages + g_ipa.smmu_cb + 1u) * (uint64_t)g_ipa.smmu_page <=
	    (uint64_t)HAKIOS_IPA_SMMU_SIZE) {
		uint32_t cb_off = (g_ipa.smmu_pages + g_ipa.smmu_cb) * g_ipa.smmu_page;
		cb_fsr = ipa_rd32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_FSR);
	}
	char lbuf[256];
	(void)snprintf(lbuf, sizeof(lbuf),
	    "hw_start FAIL stage=%s rc=%d gsi_st=0x%x hw2=0x%x hw4=0x%x err=0x%x "
	    "ch12=0x%x ch14=0x%x shm=0x%x cb_fsr=0x%x",
	    stage, rc, gsi_st, hw2, hw4, err_log, c0_12, c0_14, shm_sz, cb_fsr);
	ipa_log(lbuf);
}

int
hakios_ipa_hw_start(void)
{
	if (!g_ipa.initialized) {
		return EINVAL;
	}
	if (g_ipa.state >= HAKIOS_IPA_STATE_HW_UP && g_ipa.state != HAKIOS_IPA_STATE_QUIESCED) {
		return 0;
	}

	int rc = 0;
	const char *stage = "0.0_mmio";
	char pbuf[128];
#ifndef HAKIOS_IPA_HOST_TEST
	if (g_ipa.ops.mmio_rd32 == xnu_mmio_rd32 && !xnu_map_mmio()) {
		ipa_log("hw_start FAIL stage=0.0_mmio rc=12");
		return ENOMEM;
	}
#endif

	/* Phase 0.1: RPMh core clock ("IP0") and interconnect ("CN0"/"SN0"/"SH0"/"MC0") vote */
	stage = "0.1_rpmh";
	if (g_ipa.ops.rpmh_vote != NULL) {
		rc = g_ipa.ops.rpmh_vote(g_ipa.ops_ctx, true);
		if (rc != 0) {
			ipa_log_hw_fail(stage, rc);
			return rc;
		}
		g_ipa.rpmh_active = true;
	}
	ipa_log("hw_start phase 0.1 rpmh OK");

	/* Phase 0.2: Apps SMMU Stage-1 CB for SID 0x4a0 (AP) and 0x4a2 (uC) + IMEM 0x14683000 */
	stage = "0.2_smmu";
	rc = ipa_smmu_setup();
	if (rc != 0) {
		goto err_fail;
	}
	(void)snprintf(pbuf, sizeof(pbuf),
	    "hw_start phase 0.2 smmu OK (cb=%u smr=%u,%u)",
	    g_ipa.smmu_cb, g_ipa.smmu_smr[0], g_ipa.smmu_smr[1]);
	ipa_log(pbuf);

	/* Phase 0.3: PAS 15 firmware load & auth (0x9B090000, <= 0xA000) */
	stage = "0.3_pas15";
	if (g_ipa.ops.pas_load_ipa_fws != NULL) {
		uint32_t loaded_sz = 0u;
		rc = g_ipa.ops.pas_load_ipa_fws(g_ipa.ops_ctx, HAKIOS_IPA_GSI_REGION_PHYS,
		    HAKIOS_IPA_GSI_REGION_SIZE, &loaded_sz);
		if (rc != 0 || loaded_sz == 0u || loaded_sz > HAKIOS_IPA_GSI_REGION_SIZE) {
			rc = (rc != 0) ? rc : EIO;
			goto err_fail;
		}
		g_ipa.pas_loaded = true;
		(void)snprintf(pbuf, sizeof(pbuf),
		    "hw_start phase 0.3 pas15 OK (loaded=%u)", loaded_sz);
		ipa_log(pbuf);
	}

	/* Phase 0.4: Poll GSI_STATUS.ENABLED == 1 and read HW_PARAM_2 / HW_PARAM_4 */
	stage = "0.4_gsi_en";
	bool gsi_en = false;
	for (uint32_t i = 0; i < 500u; i++) {
		if ((ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_STATUS) & 1u) != 0u) {
			gsi_en = true;
			break;
		}
		ipa_udelay(100u);
	}
	if (!gsi_en) {
		rc = ETIMEDOUT;
		goto err_fail;
	}
	uint32_t hw2 = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_HW_PARAM_2);
	uint32_t hw4 = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_HW_PARAM_4);
	g_ipa.gsi_num_ch = hw2 & 0xFFu;
	g_ipa.gsi_num_ev = hw4 & 0xFFu;
	if (g_ipa.gsi_num_ch < 15u || g_ipa.gsi_num_ev < 4u) {
		rc = ENXIO;
		goto err_fail;
	}
	(void)snprintf(pbuf, sizeof(pbuf),
	    "hw_start phase 0.4 gsi_en OK (ch=%u ev=%u)",
	    g_ipa.gsi_num_ch, g_ipa.gsi_num_ev);
	ipa_log(pbuf);

	/* Phase 1: IPA global configuration + GSI interrupt setup (EE=0 registers only; never touch 0x0C000 INTER_EE) */
	stage = "1_global";
	ipa_configure_global_regs();
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CNTXT_TYPE_IRQ_MSK, 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ_MSK, 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_CH_IRQ_CLR, 0xFFFFFFFFu);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_EV_IRQ_CLR, 0xFFFFFFFFu);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ_CLR, 0xFFFFFFFFu);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_GLOB_IRQ_CLR, 0xFFFFFFFFu);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_GSI_IRQ_CLR, 0xFFFFFFFFu);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_ERROR_LOG, 0u);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_ERROR_LOG_CLR, 0xFFFFFFFFu);
	/* Attach level-triggered GICv3 GSI SPI 432 (INTID 464) masked while GSI IRQ line is quiet */
	__atomic_store_n(&g_ipa.gsi_irq_recover_cnt, 0u, __ATOMIC_RELEASE);
	g_ipa.gsi_irq_empty_last_ms = 0ULL;
	g_ipa.gsi_irq_storm_ts_ms = 0ULL;
	int irq_rc = ipa_gsi_irq_attach_internal();
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CNTXT_INTSET, 1u);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_GLOB_IRQ_EN, (1u << 0) | (1u << 1));
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_GSI_IRQ_EN, 0x0Eu);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_CH_IRQ_MSK, 0xFFFFFFFFu);
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_EV_IRQ_MSK, 0xFFFFFFFFu);
	/*
	 * Propagate ONLY IEOB (bit 3) to GICv3 GSI SPI 432 (INTID 464).
	 * CH/EV/GLOB/GEN status registers remain enabled for synchronous command waiters
	 * and hakios_ipa_poll() error polling without asserting SPI 464 on non-data events.
	 */
	ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CNTXT_TYPE_IRQ_MSK, IPA_GSI_IRQ_TYPE_IEOB_BIT);
	(void)snprintf(pbuf, sizeof(pbuf),
	    "hw_start phase 1 global/irq OK (gsi_irq intid=%u attached=%u rc=%d)",
	    HAKIOS_GSI_IRQ_INTID,
	    __atomic_load_n(&g_ipa.gsi_irq_attached, __ATOMIC_ACQUIRE) != 0u ? 1u : 0u,
	    irq_rc);
	ipa_log(pbuf);

	/* Phase 2: Allocate command/table/A-B UL-filter DMA buffers + AP_COMMAND_TX (Ch12) & AP_LAN_RX (Ch14) */
	stage = "2_dma_alloc";
	g_ipa.ul_flt_v4_active = 1u;
	g_ipa.ul_flt_v6_active = 1u;
	if ((rc = ipa_dma_alloc_mapped(&g_ipa.zero_page, 4096u, 4096u)) != 0 ||
	    (rc = ipa_dma_alloc_mapped(&g_ipa.cmd_buf, 4096u, 4096u)) != 0 ||
	    (rc = ipa_dma_alloc_mapped(&g_ipa.flt_tbl_buf, 4096u, 4096u)) != 0 ||
	    (rc = ipa_dma_alloc_mapped(&g_ipa.rt_tbl_buf, 4096u, 4096u)) != 0 ||
	    (rc = ipa_dma_alloc_mapped(&g_ipa.ul_flt_v4_buf[0], 4096u, 4096u)) != 0 ||
	    (rc = ipa_dma_alloc_mapped(&g_ipa.ul_flt_v4_buf[1], 4096u, 4096u)) != 0 ||
	    (rc = ipa_dma_alloc_mapped(&g_ipa.ul_flt_v6_buf[0], 4096u, 4096u)) != 0 ||
	    (rc = ipa_dma_alloc_mapped(&g_ipa.ul_flt_v6_buf[1], 4096u, 4096u)) != 0 ||
	    (rc = ipa_dma_alloc_mapped(&g_ipa.lan_rx_pool,
	        IPA_LAN_RX_SLOTS * HAKIOS_IPA_RX_BUF_SIZE, 4096u)) != 0) {
		goto err_fail;
	}
	stage = "2_ch_alloc";
	if ((rc = gsi_alloc_channel(IPA_CHAN_CMD_TX)) != 0 ||
	    (rc = gsi_alloc_channel(IPA_CHAN_LAN_RX)) != 0) {
		goto err_fail;
	}
	ipa_configure_cmd_and_lan_endpoints();
	stage = "2_ch_start";
	if ((rc = gsi_start_channel(IPA_CHAN_LAN_RX)) != 0 ||
	    (rc = ipa_post_rx_pool(IPA_CHAN_LAN_RX, &g_ipa.lan_rx_pool, IPA_LAN_RX_SLOTS)) != 0 ||
	    (rc = gsi_start_channel(IPA_CHAN_CMD_TX)) != 0) {
		goto err_fail;
	}
	ipa_log("hw_start phase 2 cmd/lan chans OK");

	/* Phase 3: SRAM zeroing, canaries, filter/route/header init via immediate commands */
	stage = "3_sram";
	if ((rc = ipa_init_sram_and_canaries()) != 0) {
		goto err_fail;
	}
	stage = "3_tables";
	if ((rc = ipa_init_tables_and_hdr()) != 0) {
		goto err_fail;
	}
	(void)snprintf(pbuf, sizeof(pbuf),
	    "hw_start phase 3 sram/tables OK (baddr=0x%x sz=0x%x)",
	    g_ipa.sram_baddr, g_ipa.sram_size);
	ipa_log(pbuf);

	/* Phase 4a: Enable uC & TX_SUSPEND IRQs, check uC ready, advertise SMP2P clock-enabled */
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_IRQ_EN,
	    HAKIOS_IPA_IRQ_BIT_UC_0 | HAKIOS_IPA_IRQ_BIT_UC_1 | HAKIOS_IPA_IRQ_BIT_TX_SUSPEND);
	uint32_t uc_word = 0u;
	(void)ipa_check_uc_shared(&uc_word);
	if (g_ipa.ops.smp2p_set_clk != NULL) {
		g_ipa.ops.smp2p_set_clk(g_ipa.ops_ctx, true, true);
	}
	ipa_rx_lock();
	ipa_tx_lock();
	__atomic_store_n(&g_ipa.tx_quiescing, false, __ATOMIC_RELEASE);
	__atomic_store_n(&g_ipa.state, HAKIOS_IPA_STATE_HW_UP, __ATOMIC_RELEASE);
	ipa_tx_unlock();
	ipa_rx_unlock();
	ipa_log("HW start OK (IPA v5.5 / GSI v5.5)");
	ipa_try_send_init_modem_driver();
	return 0;

err_fail:
	ipa_log_hw_fail(stage, rc);
	(void)hakios_ipa_quiesce(true);
	return rc;
}

void
hakios_ipa_on_smp2p_clock_query(bool asserted)
{
	(void)asserted;
	if (!g_ipa.initialized || g_ipa.ops.smp2p_set_clk == NULL) {
		return;
	}
	enum hakios_ipa_state st = __atomic_load_n(&g_ipa.state, __ATOMIC_ACQUIRE);
	bool clk_on = !__atomic_load_n(&g_ipa.tx_quiescing, __ATOMIC_ACQUIRE) &&
	    st >= HAKIOS_IPA_STATE_HW_UP &&
	    st != HAKIOS_IPA_STATE_QUIESCED;
	g_ipa.ops.smp2p_set_clk(g_ipa.ops_ctx, true, clk_on);
}

void
hakios_ipa_on_smp2p_ready(void)
{
	if (!g_ipa.initialized) {
		return;
	}
	__atomic_store_n(&g_ipa.smp2p_ready, true, __ATOMIC_RELEASE);
	ipa_try_send_init_modem_driver();
}

void
hakios_ipa_on_mpss_qmi_server(uint32_t node, uint32_t port, bool online)
{
	if (!g_ipa.initialized) {
		return;
	}
	g_ipa.mpss_qmi_online = online;
	g_ipa.mpss_qmi_node = online ? node : 0u;
	g_ipa.mpss_qmi_port = online ? port : 0u;
	if (online) {
		ipa_try_send_init_modem_driver();
	} else {
		/* MPSS went down (SSR): reset QMI session & quiesce WAN pipes safely */
		(void)hakios_ipa_quiesce(false);
	}
}

/* Requires g_ipa_tx_lock held */
static int
ipa_data_send_locked_ex(uint8_t mux_id, const uint8_t *pkt, size_t len, bool has_more)
{
	if (!g_ipa.initialized ||
	    __atomic_load_n(&g_ipa.tx_quiescing, __ATOMIC_ACQUIRE) ||
	    __atomic_load_n(&g_ipa.state, __ATOMIC_ACQUIRE) != HAKIOS_IPA_STATE_DATA_READY ||
	    !__atomic_load_n(&g_ipa.wan_chans_up, __ATOMIC_ACQUIRE)) {
		g_ipa.stats.tx_drops++;
		return ENETDOWN;
	}
	if (mux_id < HAKIOS_IPA_MUX_MIN || mux_id > HAKIOS_IPA_MUX_MAX || pkt == NULL) {
		g_ipa.stats.tx_drops++;
		return EINVAL;
	}
	uint8_t ip_ver = qmap_ip_version(pkt, len);
	const struct ipa_pdp_ctx *pdp = &g_ipa.pdp[mux_id - 1u];
	bool fam_up = (ip_ver == 4u) ? __atomic_load_n(&pdp->v4_up, __ATOMIC_ACQUIRE)
	    : ((ip_ver == 6u) ? __atomic_load_n(&pdp->v6_up, __ATOMIC_ACQUIRE) : false);
	if (ip_ver == 0u || !fam_up) {
		g_ipa.stats.tx_drops++;
		return ENETDOWN;
	}
	if (len > pdp->mtu) {
		g_ipa.stats.tx_drops++;
		return EMSGSIZE;
	}

	size_t frame_len = 0u;
	struct ipa_gsi_chan *tx = &g_ipa.chans[IPA_CHAN_MODEM_TX];
	if (!tx->started || g_ipa.modem_tx_pool.va == NULL) {
		g_ipa.stats.tx_drops++;
		return ENETDOWN;
	}
	if (g_ipa.tx_slots_in_use >= IPA_TX_BULK_HI_WM) {
		if (g_ipa.tx_ul_pending_tres > 0u) {
			(void)ipa_tx_flush_ul_batch_locked();
		}
		uint32_t rec = ipa_tx_reclaim_events_locked(IPA_MODEM_TX_SLOTS);
		if (rec > 0u) {
			__atomic_fetch_add(&g_ipa.tx_ul_reclaim_inline, rec, __ATOMIC_RELAXED);
		}
	}
	int bp_rc = ipa_pdp_check_tx_backpressure_locked(mux_id);
	if (bp_rc != 0) {
		if (g_ipa.tx_ul_pending_tres > 0u) {
			(void)ipa_tx_flush_ul_batch_locked();
		}
		return bp_rc;
	}
	int slot = -1;
	for (uint32_t i = 0; i < IPA_MODEM_TX_SLOTS; i++) {
		uint32_t idx = (g_ipa.tx_slot_cursor + i) % IPA_MODEM_TX_SLOTS;
		if (!g_ipa.tx_slot_busy[idx]) {
			slot = (int)idx;
			g_ipa.tx_slot_cursor = (uint16_t)((idx + 1u) % IPA_MODEM_TX_SLOTS);
			break;
		}
	}
	if (slot < 0) {
		if (g_ipa.tx_ul_pending_tres > 0u) {
			(void)ipa_tx_flush_ul_batch_locked();
		}
		g_ipa.stats.tx_drops++;
		return ENOBUFS;
	}
	uint8_t *dst = (uint8_t *)g_ipa.modem_tx_pool.va + (size_t)slot * HAKIOS_IPA_TX_BUF_SIZE;
	uint32_t iova = g_ipa.modem_tx_pool.iova + (uint32_t)slot * HAKIOS_IPA_TX_BUF_SIZE;
	int rc = hakios_qmap_encap(g_ipa.qmap_mode, g_ipa.ul_csum, mux_id, pkt, len,
	    dst, HAKIOS_IPA_TX_BUF_SIZE, &frame_len);
	if (rc != 0) {
		g_ipa.stats.tx_drops++;
		return rc;
	}
	ipa_dma_sync(dst, frame_len, true);
	rc = gsi_post_tre(tx, iova, (uint16_t)frame_len,
	    HAKIOS_GSI_TRE_TYPE_XFER, HAKIOS_GSI_TRE_FLAG_IEOT, false);
	if (rc != 0) {
		if (g_ipa.tx_ul_pending_tres > 0u) {
			(void)ipa_tx_flush_ul_batch_locked();
		}
		g_ipa.stats.tx_drops++;
		return rc;
	}
	if (g_ipa.tx_slot_busy[slot] == 0u) {
		g_ipa.tx_slot_busy[slot] = 1u;
		g_ipa.tx_slots_in_use++;
	}
	bool defer_db = ipa_tx_should_defer_db_locked(mux_id, len, has_more);
	g_ipa.tx_ul_pending_tres++;
	if (!defer_db) {
		(void)ipa_tx_flush_ul_batch_locked();
	}
	if (mux_id == 2u) {
		__atomic_fetch_add(&g_ipa.tx_ul_volte_imm, 1u, __ATOMIC_RELAXED);
		/* Immediately disengage bulk RX IRQ coalescing on pdp_ip1 UL SIP/RTP activity */
		__atomic_store_n(&g_ipa.gsi_irq_coalesce_until_ms, 0ULL, __ATOMIC_RELEASE);
		uint64_t t_now = ipa_now_ms();
		if (t_now != 0ULL) {
			__atomic_store_n(&g_ipa.pdp1_tx_last_ms, t_now, __ATOMIC_RELEASE);
		}
	}
	__atomic_fetch_add(&g_ipa.stats.tx_pkts, 1u, __ATOMIC_RELAXED);
	g_ipa.stats.tx_bytes += (uint32_t)len;
	g_ipa.stats.pdp_tx_pkts[mux_id - 1u]++;
	g_ipa.stats.pdp_tx_bytes[mux_id - 1u] += (uint32_t)len;
	return 0;
}

static int
ipa_data_send_locked(uint8_t mux_id, const uint8_t *pkt, size_t len)
{
	return ipa_data_send_locked_ex(mux_id, pkt, len, false);
}

#ifdef HAKIOS_IPA_HOST_TEST
static int
ipa_data_send_batch_host(uint8_t mux_id, const uint8_t *const *pkts, const size_t *lens,
    uint32_t count, uint32_t *sent_out)
{
	uint32_t sent = 0u;
	int last_rc = 0;
	bool saw_enobufs = false;

	ipa_tx_lock();
	for (uint32_t i = 0u; i < count; i++) {
		bool has_more = (i + 1u < count);
		int rc = ipa_data_send_locked_ex(mux_id, pkts[i], lens[i], has_more);
		if (rc == 0) {
			sent++;
		} else {
			last_rc = rc;
			if (rc == ENOBUFS) {
				saw_enobufs = true;
			}
		}
	}
	if (last_rc != 0 && g_ipa.tx_ul_pending_tres > 0u) {
		(void)ipa_tx_flush_ul_batch_locked();
	}
	ipa_tx_unlock();
	if (sent_out != NULL) {
		*sent_out = sent;
	}
	if (saw_enobufs) {
		__atomic_fetch_add(&g_ipa.tx_enobufs_wakes, 1u, __ATOMIC_RELAXED);
		ipa_notify_tx_wake_unlocked();
	} else if (sent > 0u) {
		ipa_notify_tx_wake_unlocked();
	}
	return last_rc;
}
#endif

uint32_t
hakios_ipa_get_tx_pkts(void)
{
	return __atomic_load_n(&g_ipa.stats.tx_pkts, __ATOMIC_RELAXED);
}

int
hakios_ipa_data_send(uint8_t mux_id, const uint8_t *pkt, size_t len)
{
	if (ipa_try_intercept_ipv6_dad(mux_id, pkt, len)) {
		return 0;
	}
	ipa_tx_lock();
	int rc = ipa_data_send_locked(mux_id, pkt, len);
	ipa_tx_unlock();
	if (rc == 0) {
		if (mux_id == 2u && !ipa_pdp1_pkt_is_icmpv6(pkt, len)) {
			uint32_t seq = __atomic_fetch_add(&g_ipa.pdp1_tx_log_cnt, 1u, __ATOMIC_RELAXED);
			if (seq < 3u) {
				ipa_log_pdp1_pkt_meta("TX", seq + 1u, pkt, len, len);
			}
		}
		ipa_notify_tx_wake_unlocked();
	} else if (rc == ENOBUFS) {
		__atomic_fetch_add(&g_ipa.tx_enobufs_wakes, 1u, __ATOMIC_RELAXED);
		ipa_notify_tx_wake_unlocked();
	}
	return rc;
}

void
hakios_ipa_set_rx_cb(hakios_ipa_rx_fn cb, void *ctx)
{
	ipa_rx_lock();
	g_ipa.rx_cb = cb;
	g_ipa.rx_ctx = ctx;
	ipa_rx_unlock();
}

void
hakios_ipa_set_ipv6_dad_cb(hakios_ipa_ipv6_dad_fn cb, void *ctx)
{
	if (cb == NULL) {
		__atomic_store_n(&g_ipa_ipv6_dad_cb, NULL, __ATOMIC_RELEASE);
		__atomic_store_n(&g_ipa_ipv6_dad_ctx, NULL, __ATOMIC_RELEASE);
	} else {
		__atomic_store_n(&g_ipa_ipv6_dad_ctx, ctx, __ATOMIC_RELEASE);
		__atomic_store_n(&g_ipa_ipv6_dad_cb, cb, __ATOMIC_RELEASE);
	}
}

void
hakios_ipa_set_tx_wake_cb(hakios_ipa_wake_fn cb, void *ctx)
{
	if (cb == NULL) {
		__atomic_store_n(&g_ipa_tx_wake_cb, NULL, __ATOMIC_RELEASE);
		__atomic_store_n(&g_ipa_tx_wake_ctx, NULL, __ATOMIC_RELEASE);
	} else {
		__atomic_store_n(&g_ipa_tx_wake_ctx, ctx, __ATOMIC_RELEASE);
		__atomic_store_n(&g_ipa_tx_wake_cb, cb, __ATOMIC_RELEASE);
	}
}

void
hakios_ipa_set_rx_irq_wake_cb(hakios_ipa_wake_fn cb, void *ctx)
{
	if (cb == NULL) {
		__atomic_store_n(&g_ipa_rx_irq_wake_cb, NULL, __ATOMIC_RELEASE);
		__atomic_store_n(&g_ipa_rx_irq_wake_ctx, NULL, __ATOMIC_RELEASE);
	} else {
		__atomic_store_n(&g_ipa_rx_irq_wake_ctx, ctx, __ATOMIC_RELEASE);
		__atomic_store_n(&g_ipa_rx_irq_wake_cb, cb, __ATOMIC_RELEASE);
	}
}

static inline bool
ipa_coalesce_holdoff_active(bool count_skip)
{
	if (__atomic_load_n(&g_ipa.gsi_irq_coalesce_en, __ATOMIC_ACQUIRE) == 0u) {
		return false;
	}
	uint64_t until = __atomic_load_n(&g_ipa.gsi_irq_coalesce_until_ms, __ATOMIC_ACQUIRE);
	if (until == 0ULL) {
		return false;
	}
	uint64_t now = ipa_now_ms();
	if (now == 0ULL || now >= until || ipa_volte_pdp1_active_now(now)) {
		__atomic_store_n(&g_ipa.gsi_irq_coalesce_until_ms, 0ULL, __ATOMIC_RELEASE);
		return false;
	}
	if (count_skip) {
		__atomic_fetch_add(&g_ipa.gsi_irq_coalesce_skips, 1u, __ATOMIC_RELAXED);
	}
	return true;
}

static inline void
ipa_coalesce_note_poll_locked(uint32_t drained_events, bool saw_pdp1)
{
	if (__atomic_load_n(&g_ipa.gsi_irq_coalesce_en, __ATOMIC_ACQUIRE) == 0u || saw_pdp1) {
		g_ipa.gsi_irq_coalesce_streak = 0u;
		__atomic_store_n(&g_ipa.gsi_irq_coalesce_until_ms, 0ULL, __ATOMIC_RELEASE);
		return;
	}
	uint64_t now = ipa_now_ms();
	if (now == 0ULL || ipa_volte_pdp1_active_now(now)) {
		g_ipa.gsi_irq_coalesce_streak = 0u;
		__atomic_store_n(&g_ipa.gsi_irq_coalesce_until_ms, 0ULL, __ATOMIC_RELEASE);
		return;
	}
	if (drained_events >= IPA_COALESCE_BURST_EVENTS) {
		if (g_ipa.gsi_irq_coalesce_last_ms != 0ULL &&
		    now >= g_ipa.gsi_irq_coalesce_last_ms &&
		    (now - g_ipa.gsi_irq_coalesce_last_ms) <= IPA_COALESCE_GAP_MAX_MS) {
			if (g_ipa.gsi_irq_coalesce_streak < 255u) {
				g_ipa.gsi_irq_coalesce_streak++;
			}
		} else {
			g_ipa.gsi_irq_coalesce_streak = 1u;
		}
		g_ipa.gsi_irq_coalesce_last_ms = now;
		if (g_ipa.gsi_irq_coalesce_streak >= IPA_COALESCE_STREAK_MIN) {
			__atomic_store_n(&g_ipa.gsi_irq_coalesce_until_ms,
			    now + IPA_COALESCE_HOLDOFF_MS, __ATOMIC_RELEASE);
		}
	} else if (g_ipa.gsi_irq_coalesce_last_ms != 0ULL &&
	    now >= g_ipa.gsi_irq_coalesce_last_ms &&
	    (now - g_ipa.gsi_irq_coalesce_last_ms) > IPA_COALESCE_GAP_MAX_MS) {
		g_ipa.gsi_irq_coalesce_streak = 0u;
	}
}

void hakios_ipa_clear_irq_coalesce(void);

/*
 * Wave 23: Clear any lingering bright-to-dark 5G bulk IRQ coalesce holdoff right before
 * dark-screen sleep so GSI SPI 464 always arms for <3 ms VoLTE/IMS SIP wake latency.
 */
void
hakios_ipa_clear_irq_coalesce(void)
{
	__atomic_store_n(&g_ipa.gsi_irq_coalesce_until_ms, 0ULL, __ATOMIC_RELEASE);
}

bool
hakios_ipa_gsi_irq_is_ready(void)
{
	return g_ipa.initialized &&
	    !__atomic_load_n(&g_ipa.tx_quiescing, __ATOMIC_ACQUIRE) &&
	    __atomic_load_n(&g_ipa.wan_chans_up, __ATOMIC_ACQUIRE) &&
	    __atomic_load_n(&g_ipa.state, __ATOMIC_ACQUIRE) == HAKIOS_IPA_STATE_DATA_READY &&
	    __atomic_load_n(&g_ipa.gsi_irq_attached, __ATOMIC_ACQUIRE) != 0u &&
	    __atomic_load_n(&g_ipa.gsi_irq_storm, __ATOMIC_ACQUIRE) == 0u &&
	    !ipa_coalesce_holdoff_active(true);
}

bool
hakios_ipa_gsi_irq_arm(void)
{
	if (!hakios_ipa_gsi_irq_is_ready() ||
	    g_ipa.ops.gsi_irq_unmask == NULL || g_ipa.ops.gsi_irq_mask == NULL) {
		return false;
	}
	ipa_rx_lock();
	if (!g_ipa.initialized ||
	    __atomic_load_n(&g_ipa.tx_quiescing, __ATOMIC_ACQUIRE) ||
	    !__atomic_load_n(&g_ipa.wan_chans_up, __ATOMIC_ACQUIRE) ||
	    __atomic_load_n(&g_ipa.state, __ATOMIC_ACQUIRE) != HAKIOS_IPA_STATE_DATA_READY ||
	    __atomic_load_n(&g_ipa.gsi_irq_attached, __ATOMIC_ACQUIRE) == 0u ||
	    __atomic_load_n(&g_ipa.gsi_irq_storm, __ATOMIC_ACQUIRE) != 0u) {
		ipa_rx_unlock();
		return false;
	}
	if (__atomic_load_n(&g_ipa.gsi_irq_in_isr, __ATOMIC_ACQUIRE) != 0u ||
	    ipa_has_pending_events_rx_locked()) {
		ipa_rx_unlock();
		return false;
	}
	uint32_t ieob = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ);
	if (ieob != 0u) {
		ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ_CLR, ieob);
		(void)ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ);
		/*
		 * Wave 20: if a data-channel IEOB bit was already latched between poll() and arm(),
		 * refuse to unmask immediately on a de-asserting level wire and force the caller's
		 * retry poll to drain the arriving completion first (prevents spurious SPI 464).
		 */
		if ((ieob & IPA_GSI_IRQ_DATA_EV_MASK) != 0u) {
			ipa_rx_unlock();
			return false;
		}
	}
	/* Re-check IEOB status (acts as MMIO write barrier) & ring write cursors before unmask */
	uint32_t ieob_rem = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ) &
	    IPA_GSI_IRQ_DATA_EV_MASK;
	uint32_t type = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CNTXT_TYPE_IRQ) &
	    IPA_GSI_IRQ_TYPE_IEOB_BIT;
	if (ieob_rem != 0u || type != 0u || ipa_has_pending_events_rx_locked()) {
		ipa_rx_unlock();
		return false;
	}
	__atomic_store_n(&g_ipa.gsi_irq_fired, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_ipa.gsi_irq_state, IPA_GSI_IRQ_ST_ARMED, __ATOMIC_RELEASE);
	__atomic_thread_fence(__ATOMIC_SEQ_CST);
	g_ipa.ops.gsi_irq_unmask(g_ipa.ops_ctx, HAKIOS_GSI_IRQ_INTID);
	ipa_rx_unlock();
	return true;
}

bool
hakios_ipa_gsi_irq_disarm(void)
{
	/*
	 * Transition ARMED -> DISARMING BEFORE gsi_irq_mask() so any in-flight SPI 464
	 * racing on another CPU while GICD_ICENABLER + RWP completes sees DISARMING
	 * instead of DISARMED, then transition DISARMING -> DISARMED strictly AFTER mask.
	 */
	uint32_t exp = IPA_GSI_IRQ_ST_ARMED;
	bool entered_disarming = __atomic_compare_exchange_n(&g_ipa.gsi_irq_state,
	    &exp, IPA_GSI_IRQ_ST_DISARMING, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
	if (g_ipa.ops.gsi_irq_mask != NULL &&
	    __atomic_load_n(&g_ipa.gsi_irq_attached, __ATOMIC_ACQUIRE) != 0u) {
		g_ipa.ops.gsi_irq_mask(g_ipa.ops_ctx, HAKIOS_GSI_IRQ_INTID);
	}
	if (entered_disarming) {
		__atomic_store_n(&g_ipa.gsi_irq_state, IPA_GSI_IRQ_ST_DISARMED, __ATOMIC_RELEASE);
	} else {
		/*
		 * Wave 20 SMP barrier: if another CPU's hard-IRQ top-half won ARMED->DISARMED,
		 * wait (bounded <=200 us) for it to finish publishing gsi_irq_fired & last_fire_ms
		 * before exchanging gsi_irq_fired so we never miss or misattribute an IRQ edge.
		 */
		for (uint32_t w = 0u; w < 200u; w++) {
			if (__atomic_load_n(&g_ipa.gsi_irq_in_isr, __ATOMIC_ACQUIRE) == 0u) {
				break;
			}
			ipa_udelay(1u);
		}
	}
	return __atomic_exchange_n(&g_ipa.gsi_irq_fired, 0u, __ATOMIC_ACQ_REL) != 0u;
}

void
hakios_ipa_gsi_irq_note_poll(bool irq_fired, uint32_t drained_events)
{
	if (!g_ipa.initialized) {
		return;
	}
	uint64_t now = ipa_now_ms();
	if (irq_fired) {
		if (drained_events > 0u) {
			__atomic_store_n(&g_ipa.gsi_irq_spurious_streak, 0u, __ATOMIC_RELAXED);
			g_ipa.gsi_irq_empty_last_ms = 0ULL;
		} else {
			__atomic_fetch_add(&g_ipa.gsi_irq_spurious_cnt, 1u, __ATOMIC_RELAXED);
			uint32_t streak;
			if (g_ipa.gsi_irq_empty_last_ms != 0ULL &&
			    now >= g_ipa.gsi_irq_empty_last_ms &&
			    (now - g_ipa.gsi_irq_empty_last_ms) <= IPA_GSI_IRQ_EMPTY_WINDOW_MS) {
				streak = __atomic_add_fetch(&g_ipa.gsi_irq_spurious_streak, 1u, __ATOMIC_RELAXED);
			} else {
				streak = 1u;
				__atomic_store_n(&g_ipa.gsi_irq_spurious_streak, 1u, __ATOMIC_RELAXED);
			}
			g_ipa.gsi_irq_empty_last_ms = now;
			if (streak >= IPA_GSI_IRQ_STORM_LIMIT) {
				__atomic_store_n(&g_ipa.gsi_irq_storm, 1u, __ATOMIC_RELEASE);
			}
		}
	}
	if (__atomic_load_n(&g_ipa.gsi_irq_storm, __ATOMIC_ACQUIRE) != 0u) {
		if (!g_ipa.gsi_irq_storm_logged) {
			ipa_gsi_irq_detach_internal();
			g_ipa.gsi_irq_storm_ts_ms = now;
			g_ipa.gsi_irq_storm_logged = true;
			uint32_t rec = __atomic_load_n(&g_ipa.gsi_irq_recover_cnt, __ATOMIC_RELAXED);
			char sbuf[160];
			(void)snprintf(sbuf, sizeof(sbuf),
			    "gsi_irq storm guard triggered (intid=%u hard=%u spur=%u unarm=%u rec=%u/%u) -> %s",
			    HAKIOS_GSI_IRQ_INTID,
			    __atomic_load_n(&g_ipa.gsi_irq_hard_cnt, __ATOMIC_RELAXED),
			    __atomic_load_n(&g_ipa.gsi_irq_spurious_cnt, __ATOMIC_RELAXED),
			    __atomic_load_n(&g_ipa.gsi_irq_unarmed_cnt, __ATOMIC_RELAXED),
			    rec, IPA_GSI_IRQ_MAX_RECOVERIES,
			    (rec < IPA_GSI_IRQ_MAX_RECOVERIES) ? "10s polling cooldown" : "permanent polling fallback");
			ipa_log(sbuf);
		} else if (__atomic_load_n(&g_ipa.gsi_irq_recover_cnt, __ATOMIC_RELAXED) < IPA_GSI_IRQ_MAX_RECOVERIES &&
		    now >= g_ipa.gsi_irq_storm_ts_ms &&
		    (now - g_ipa.gsi_irq_storm_ts_ms) >= IPA_GSI_IRQ_COOLDOWN_MS &&
		    !__atomic_load_n(&g_ipa.tx_quiescing, __ATOMIC_ACQUIRE) &&
		    __atomic_load_n(&g_ipa.wan_chans_up, __ATOMIC_ACQUIRE) &&
		    __atomic_load_n(&g_ipa.state, __ATOMIC_ACQUIRE) == HAKIOS_IPA_STATE_DATA_READY) {
			bool recovered = false;
			int rrc = 0;
			uint32_t rec_num = 0u;
			ipa_rx_lock();
			if (!__atomic_load_n(&g_ipa.tx_quiescing, __ATOMIC_ACQUIRE) &&
			    __atomic_load_n(&g_ipa.wan_chans_up, __ATOMIC_ACQUIRE) &&
			    __atomic_load_n(&g_ipa.state, __ATOMIC_ACQUIRE) == HAKIOS_IPA_STATE_DATA_READY &&
			    __atomic_load_n(&g_ipa.gsi_irq_storm, __ATOMIC_ACQUIRE) != 0u &&
			    __atomic_load_n(&g_ipa.gsi_irq_recover_cnt, __ATOMIC_RELAXED) < IPA_GSI_IRQ_MAX_RECOVERIES) {
				ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CNTXT_TYPE_IRQ_MSK, 0u);
				ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ_CLR, 0xFFFFFFFFu);
				rrc = ipa_gsi_irq_attach_internal();
				ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CNTXT_TYPE_IRQ_MSK,
				    IPA_GSI_IRQ_TYPE_IEOB_BIT);
				rec_num = __atomic_add_fetch(&g_ipa.gsi_irq_recover_cnt, 1u, __ATOMIC_RELAXED);
				if (rrc == 0) {
					g_ipa.gsi_irq_empty_last_ms = 0ULL;
					g_ipa.gsi_irq_storm_ts_ms = 0ULL;
					recovered = true;
				} else {
					__atomic_store_n(&g_ipa.gsi_irq_storm, 1u, __ATOMIC_RELEASE);
					g_ipa.gsi_irq_storm_logged = true;
					g_ipa.gsi_irq_storm_ts_ms = now;
				}
			}
			ipa_rx_unlock();
			if (rec_num > 0u) {
				char rbuf[160];
				(void)snprintf(rbuf, sizeof(rbuf),
				    "gsi_irq cooldown recovery #%u/%u (intid=%u ok=%u rc=%d)",
				    rec_num, IPA_GSI_IRQ_MAX_RECOVERIES,
				    HAKIOS_GSI_IRQ_INTID, recovered ? 1u : 0u, rrc);
				ipa_log(rbuf);
			}
		}
	}
}

void
hakios_ipa_handle_gsi_irq(void)
{
	struct ipa_rx_batch rx_batch;
	memset(&rx_batch, 0, sizeof(rx_batch));

	ipa_rx_lock();
	enum hakios_ipa_state gsi_st_cur = __atomic_load_n(&g_ipa.state, __ATOMIC_ACQUIRE);
	if (!g_ipa.initialized ||
	    __atomic_load_n(&g_ipa.tx_quiescing, __ATOMIC_ACQUIRE) ||
	    gsi_st_cur < HAKIOS_IPA_STATE_HW_UP ||
	    gsi_st_cur == HAKIOS_IPA_STATE_QUIESCED) {
		ipa_rx_unlock();
		return;
	}
	g_ipa.stats.gsi_irqs++;
	uint32_t type = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CNTXT_TYPE_IRQ);
	if ((type & (1u << 2)) != 0u) {
		uint32_t glob = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_GLOB_IRQ_STTS);
		if ((glob & (1u << 0)) != 0u) {
			g_ipa.stats.gsi_err_log = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_ERROR_LOG);
			ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_ERROR_LOG, 0u);
			ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_ERROR_LOG_CLR, 0xFFFFFFFFu);
		}
		ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_GLOB_IRQ_CLR, glob);
	}
	if ((type & IPA_GSI_IRQ_TYPE_IEOB_BIT) != 0u) {
		uint32_t ieob = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ);
		uint32_t drained = 0u;
		bool wan_up = __atomic_load_n(&g_ipa.wan_chans_up, __ATOMIC_ACQUIRE);
		for (uint32_t i = 0; i < IPA_CHAN_AP_COUNT; i++) {
			if (i == (uint32_t)IPA_CHAN_CMD_TX || (ipa_is_wan_chan(i) && !wan_up)) {
				continue;
			}
			if ((ieob & (1u << i)) != 0u) {
				drained += ipa_drain_channel_events_rx_locked((enum ipa_ap_chan_idx)i, &rx_batch);
			}
		}
		if (ieob != 0u) {
			ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ_CLR, ieob);
			(void)ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ);
		}
		if (drained > 0u) {
			__atomic_store_n(&g_ipa.gsi_irq_last_fire_ms, 0ULL, __ATOMIC_RELEASE);
		}
	}
	if ((type & (1u << 6)) != 0u) {
		uint32_t gen = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_GSI_IRQ_STTS);
		ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_GSI_IRQ_CLR, gen);
	}
	ipa_rx_unlock();
	ipa_rx_batch_flush_unlocked(&rx_batch);
}

void
hakios_ipa_handle_ipa_irq(void)
{
	ipa_rx_lock();
	enum hakios_ipa_state ipa_st_cur = __atomic_load_n(&g_ipa.state, __ATOMIC_ACQUIRE);
	if (!g_ipa.initialized ||
	    __atomic_load_n(&g_ipa.tx_quiescing, __ATOMIC_ACQUIRE) ||
	    ipa_st_cur < HAKIOS_IPA_STATE_HW_UP ||
	    ipa_st_cur == HAKIOS_IPA_STATE_QUIESCED) {
		ipa_rx_unlock();
		return;
	}
	g_ipa.stats.ipa_irqs++;
	uint32_t st = ipa_rd32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_IRQ_STTS);
	if (st == 0u) {
		ipa_rx_unlock();
		return;
	}
	ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_IRQ_CLR, st);
	uint32_t uc_word = 0u;
	if ((st & (HAKIOS_IPA_IRQ_BIT_UC_0 | HAKIOS_IPA_IRQ_BIT_UC_1)) != 0u) {
		(void)ipa_check_uc_shared(&uc_word);
	}
	if ((st & HAKIOS_IPA_IRQ_BIT_TX_SUSPEND) != 0u) {
		for (uint32_t n = 0; n < 2u; n++) {
			uint32_t susp = ipa_rd32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_IRQ_SUSPEND_INFO(n));
			if (susp != 0u) {
				ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_IRQ_SUSPEND_CLR(n), susp);
			}
		}
	}
	ipa_rx_unlock();
}

uint32_t
hakios_ipa_poll(void)
{
	struct ipa_rx_batch rx_batch;
	memset(&rx_batch, 0, sizeof(rx_batch));

	ipa_rx_lock();
	enum hakios_ipa_state poll_st_cur = __atomic_load_n(&g_ipa.state, __ATOMIC_ACQUIRE);
	if (!g_ipa.initialized ||
	    __atomic_load_n(&g_ipa.tx_quiescing, __ATOMIC_ACQUIRE) ||
	    poll_st_cur < HAKIOS_IPA_STATE_HW_UP ||
	    poll_st_cur == HAKIOS_IPA_STATE_QUIESCED) {
		ipa_rx_unlock();
		return 0u;
	}
	uint32_t total = 0u;
	bool wan_up = __atomic_load_n(&g_ipa.wan_chans_up, __ATOMIC_ACQUIRE);
	/*
	 * Drain-then-clear order (matching Linux NAPI): consume all pending data event rings
	 * (skipping synchronous CMD_TX and unstarted WAN pipes during SSR bring-up) and push
	 * EV_DOORBELL BEFORE clearing SRC_IEOB_IRQ_CLR so no residual IEOB remains latched.
	 */
	for (uint32_t i = 0; i < IPA_CHAN_AP_COUNT; i++) {
		if (i == (uint32_t)IPA_CHAN_CMD_TX || (ipa_is_wan_chan(i) && !wan_up)) {
			continue;
		}
		if (g_ipa.chans[i].started) {
			total += ipa_drain_channel_events_rx_locked((enum ipa_ap_chan_idx)i, &rx_batch);
		}
	}
	uint32_t ieob = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ);
	if (ieob != 0u) {
		ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ_CLR, ieob);
		/* Posted-MMIO readback barrier ensures IEOB clear reaches GSI before any re-arm */
		(void)ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ);
		/*
		 * Wave 20: if our initial sweep saw 0 events yet a data-ring IEOB bit was latched
		 * (cross-channel race or SNOC EV_CNTXT_4 visibility lag), do one bounded 2 us
		 * settle + targeted re-drain so legitimate completions never register as spurious.
		 */
		uint32_t data_ieob = ieob & IPA_GSI_IRQ_DATA_EV_MASK;
		if (total == 0u && data_ieob != 0u) {
			ipa_udelay(2u);
			__atomic_thread_fence(__ATOMIC_ACQUIRE);
			uint32_t extra = 0u;
			for (uint32_t i = 0u; i < IPA_CHAN_AP_COUNT; i++) {
				if (i == (uint32_t)IPA_CHAN_CMD_TX || (ipa_is_wan_chan(i) && !wan_up)) {
					continue;
				}
				if ((data_ieob & (1u << i)) != 0u && g_ipa.chans[i].started) {
					extra += ipa_drain_channel_events_rx_locked((enum ipa_ap_chan_idx)i, &rx_batch);
				}
			}
			if (extra > 0u) {
				total += extra;
				__atomic_fetch_add(&g_ipa.gsi_irq_redrain_hits, 1u, __ATOMIC_RELAXED);
				uint32_t ieob2 = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ);
				if (ieob2 != 0u) {
					ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ_CLR, ieob2);
					(void)ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ);
				}
			}
		}
	}
	/* Clear consumed/non-pdp1 IRQ fire timestamp so old IRQs never misattribute to later polled pdp_ip1 */
	if (total > 0u) {
		__atomic_store_n(&g_ipa.gsi_irq_last_fire_ms, 0ULL, __ATOMIC_RELEASE);
	} else {
		uint64_t fms = __atomic_load_n(&g_ipa.gsi_irq_last_fire_ms, __ATOMIC_ACQUIRE);
		uint64_t pnow = (fms != 0ULL) ? ipa_now_ms() : 0ULL;
		if (fms != 0ULL && pnow >= fms && (pnow - fms) > 5000ULL) {
			__atomic_store_n(&g_ipa.gsi_irq_last_fire_ms, 0ULL, __ATOMIC_RELEASE);
		}
	}
	ipa_coalesce_note_poll_locked(total, rx_batch.pdp1_seen);
	uint32_t uc_word = 0u;
	if (!__atomic_load_n(&g_ipa.uc_ready, __ATOMIC_ACQUIRE)) {
		(void)ipa_check_uc_shared(&uc_word);
	}
	/* Poll-mode hardware fault visibility (AP EE=0 error registers; preserves GP_INT1) */
	bool hw_err_seen = false;
	uint32_t err_glob = 0u, err_log = 0u, err_gen = 0u, err_ipa = 0u;
	uint32_t glob_st = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_GLOB_IRQ_STTS);
	uint32_t gen_st = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_GSI_IRQ_STTS);
	uint32_t ipa_st = ipa_rd32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_IRQ_STTS);
	if ((glob_st & (1u << 0)) != 0u || gen_st != 0u || (ipa_st & HAKIOS_IPA_IRQ_ERR_MASK) != 0u) {
		err_glob = glob_st;
		err_gen = gen_st;
		err_ipa = ipa_st;
		if ((glob_st & (1u << 0)) != 0u) {
			err_log = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_ERROR_LOG);
			g_ipa.stats.gsi_err_log = err_log;
			ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_ERROR_LOG, 0u);
			ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_ERROR_LOG_CLR, 0xFFFFFFFFu);
			ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_GLOB_IRQ_CLR, (1u << 0));
		}
		if (gen_st != 0u) {
			ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_GSI_IRQ_CLR, gen_st);
		}
		if ((ipa_st & HAKIOS_IPA_IRQ_ERR_MASK) != 0u) {
			ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_IRQ_CLR, ipa_st & HAKIOS_IPA_IRQ_ERR_MASK);
		}
		if (g_ipa.hw_err_log_cnt < 8u) {
			g_ipa.hw_err_log_cnt++;
			hw_err_seen = true;
		}
	}
	ipa_rx_unlock();
	ipa_rx_batch_flush_unlocked(&rx_batch);
	if (hw_err_seen) {
		char ebuf[160];
		(void)snprintf(ebuf, sizeof(ebuf),
		    "hw_err poll: gsi_glob=0x%x err_log=0x%x gsi_gen=0x%x ipa_irq=0x%x",
		    err_glob, err_log, err_gen, err_ipa);
		ipa_log(ebuf);
	}
	return total;
}

void
hakios_ipa_dump_fault_regs(const char *tag)
{
	if (!g_ipa.initialized || (!g_ipa.rpmh_active && g_ipa.ops.rpmh_vote != NULL)) {
		return;
	}
	/* Strictly HLOS (EE=0) registers only: NEVER touch Modem EE=1 (0xD000+) or raw stats MMIO (0x0700+) */
	uint32_t irq0 = ipa_rd32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_IRQ_STTS_EE(0u));
	uint32_t en0  = ipa_rd32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_IRQ_EN_EE(0u));
	uint32_t st2  = ipa_rd32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_STATUS(HAKIOS_IPA_EP_AP_MODEM_TX));
	uint32_t st24 = ipa_rd32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_STATUS(HAKIOS_IPA_EP_AP_MODEM_RX));
	uint32_t glob = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_GLOB_IRQ_STTS);
	uint32_t gerr = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_ERROR_LOG);
	uint32_t fsr  = 0xFFFFFFFFu;
	uint64_t far  = 0ULL;
	if (g_ipa.smmu_owned && g_ipa.smmu_page > 0u &&
	    (uint64_t)(g_ipa.smmu_pages + g_ipa.smmu_cb + 1u) * (uint64_t)g_ipa.smmu_page <=
	    (uint64_t)HAKIOS_IPA_SMMU_SIZE) {
		uint32_t cb_off = (g_ipa.smmu_pages + g_ipa.smmu_cb) * g_ipa.smmu_page;
		fsr = ipa_rd32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_FSR);
		far = (uint64_t)ipa_rd32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_FAR_LO) |
		    ((uint64_t)ipa_rd32(HAKIOS_IPA_SPACE_SMMU, cb_off + IPA_SMMU_CB_FAR_HI) << 32);
	}
	char fbuf[256];
	(void)snprintf(fbuf, sizeof(fbuf),
	    "fault_dump(%s): ee0=0x%x/0x%x epst(2=0x%x,24=0x%x) gsi(g=0x%x,e=0x%x) smmu(fsr=0x%x,far=0x%llx) flt=%u/%u",
	    tag != NULL ? tag : "?", irq0, en0, st2, st24, glob, gerr,
	    fsr, (unsigned long long)far, g_ipa.ul_flt_v4_cnt, g_ipa.ul_flt_v6_cnt);
	ipa_log(fbuf);
}

static int
ipa_dma_sram_write(uint32_t sram_off, uint32_t size, uint64_t src_iova)
{
	if (!g_ipa.initialized || !g_ipa.chans[IPA_CHAN_CMD_TX].started ||
	    size == 0u || (size & 3u) != 0u || size > 4096u ||
	    sram_off + size > HAKIOS_IPA_SRAM_SIZE) {
		return EINVAL;
	}
	uint8_t dma_cmd[16];
	/* IPA v4.0+/v5.5 DMA_SHARED_MEM: direction=0 (SYS->LOCAL), FULL_PIPELINE_CLEAR (2) in opcode[10:9] */
	uint64_t w0 = ((uint64_t)(size & 0xFFFFu) << 16) |
	    ((uint64_t)(sram_off & 0xFFFFu) << 32);
	wr_le64(dma_cmd + 0u, w0);
	wr_le64(dma_cmd + 8u, src_iova);
	return ipa_submit_imm_cmd(
	    (uint16_t)(HAKIOS_IPA_CMD_DMA_SHARED_MEM | (2u << 9)),
	    dma_cmd, sizeof(dma_cmd));
}

static void
ipa_q6_avoid_holb(void)
{
	/*
	 * All 5 SM8750 Q6 CONS endpoints (EE=1): stock ipam.ko (0x5c74..0x5c9c) &
	 * dataipa only double-write HOLB_EN=1 and NEVER reset HOLB_EN=0 or HOLB_TMR=0
	 * on Q6 pipes during SSR.
	 */
	static const uint8_t k_q6_cons_eps[5] = {
		HAKIOS_IPA_EP_MODEM_LAN_RX,
		HAKIOS_IPA_EP_MODEM_QBAP_STATUS_RX,
		HAKIOS_IPA_EP_MODEM_UL_NLO_DATA_RX,
		HAKIOS_IPA_EP_MODEM_UL_NLO_ACK_RX,
		HAKIOS_IPA_EP_MODEM_AP_RX,
	};
	for (uint32_t i = 0u; i < 5u; i++) {
		uint32_t ep = k_q6_cons_eps[i];
		ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_HOLB_EN(ep), 1u);
		ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_ENDP_INIT_HOLB_EN(ep), 1u);
	}
}

static uint32_t
ipa_q6_pipe_flow_control(bool enable)
{
	/* Only Q6 PROD channels (4 on SM8750) accept EN_FLOW_CTRL / DIS_FLOW_CTRL */
	static const uint8_t k_q6_prod_chs[4] = {
		HAKIOS_IPA_CH_MODEM_AP_TX,
		HAKIOS_IPA_CH_MODEM_CMD_TX,
		HAKIOS_IPA_CH_MODEM_DL_NLO_TX,
		HAKIOS_IPA_CH_MODEM_DL_NLO_LL_TX,
	};
	uint8_t op = enable ? HAKIOS_GSI_GENERIC_EN_FLOW_CTRL : HAKIOS_GSI_GENERIC_DIS_FLOW_CTRL;
	uint32_t ok = 0u;

	for (uint32_t i = 0u; i < 4u; i++) {
		if (gsi_generic_modem_cmd(op, k_q6_prod_chs[i], NULL) == 0) {
			ok++;
		}
	}
	return ok;
}

static int
ipa_q6_clean_tables(void)
{
	if (!g_ipa.chans[IPA_CHAN_CMD_TX].started || g_ipa.zero_page.iova == 0u ||
	    g_ipa.flt_tbl_buf.va == NULL || g_ipa.rt_tbl_buf.va == NULL) {
		return EINVAL;
	}
	uint64_t zero_iova = g_ipa.zero_page.iova;
	int first_err = 0;

	/* 1. Reset AP_MODEM_TX (EP 2) and all 3 Q6 filtered PROD slots (EP 5, 12, 15) in all 4 filter tables */
	uint8_t *slot_va = (uint8_t *)g_ipa.flt_tbl_buf.va + 128u;
	uint64_t slot_iova = (uint64_t)g_ipa.flt_tbl_buf.iova + 128ULL;
	wr_le64(slot_va, zero_iova);
	ipa_dma_sync(slot_va, 8u, true);

	static const enum ipa_sram_id k_flt_tbls[4] = {
		SRAM_V4_FILTER_HASHED,
		SRAM_V4_FILTER,
		SRAM_V6_FILTER_HASHED,
		SRAM_V6_FILTER,
	};
	/* Offsets inside IPA_FILTERED_EP_MASK: EP2=+16, EP5=+40, EP12=+72, EP15=+80 */
	static const uint32_t k_flt_slot_offs[4] = {
		IPA_EP2_FLT_SLOT_OFF,
		40u,
		72u,
		80u,
	};
	for (uint32_t t = 0u; t < 4u; t++) {
		uint32_t base_off = g_ipa.sram_baddr + k_sram_regions[k_flt_tbls[t]].offset;
		for (uint32_t s = 0u; s < 4u; s++) {
			int rc = ipa_dma_sram_write(base_off + k_flt_slot_offs[s], 8u, slot_iova);
			if (rc != 0 && first_err == 0) {
				first_err = rc;
			}
		}
	}

	/* 2. Reset all 11 Modem route entries (0..10 = 88 B) in all 4 route tables back to zero rule */
	uint8_t *rt = (uint8_t *)g_ipa.rt_tbl_buf.va;
	for (uint32_t i = 0u; i < HAKIOS_IPA_MODEM_ROUTE_COUNT; i++) {
		wr_le64(rt + (size_t)i * 8u, zero_iova);
	}
	uint32_t rt_bytes = HAKIOS_IPA_MODEM_ROUTE_COUNT * 8u;
	ipa_dma_sync(rt, rt_bytes, true);

	static const enum ipa_sram_id k_rt_tbls[4] = {
		SRAM_V4_ROUTE_HASHED,
		SRAM_V4_ROUTE,
		SRAM_V6_ROUTE_HASHED,
		SRAM_V6_ROUTE,
	};
	for (uint32_t t = 0u; t < 4u; t++) {
		uint32_t base_off = g_ipa.sram_baddr + k_sram_regions[k_rt_tbls[t]].offset;
		int rc = ipa_dma_sram_write(base_off, rt_bytes, g_ipa.rt_tbl_buf.iova);
		if (rc != 0 && first_err == 0) {
			first_err = rc;
		}
	}

	/* 3. Flush filter & router caches via REGISTER_WRITE with FULL_PIPELINE_CLEAR */
	int frc = ipa_submit_reg_write(HAKIOS_IPA_REG_FILT_ROUT_CACHE_FLUSH,
	    (1u << 0) | (1u << 4), (1u << 0) | (1u << 4));
	if (frc != 0 && first_err == 0) {
		first_err = frc;
	}
	frc = ipa_submit_reg_write(HAKIOS_IPA_REG_FILT_ROUT_CACHE_FLUSH,
	    0u, (1u << 0) | (1u << 4));
	if (frc != 0 && first_err == 0) {
		first_err = frc;
	}
	return first_err;
}

static uint32_t
ipa_q6_reset_exception_paths(void)
{
	/* Clear ENDP_STATUS via REGISTER_WRITE (FULL_PIPELINE_CLEAR) on AP_MODEM_TX + all 4 Q6 PROD EPs */
	static const uint8_t k_ex_eps[5] = {
		HAKIOS_IPA_EP_AP_MODEM_TX,
		HAKIOS_IPA_EP_MODEM_DL_NLO_LL_TX,
		HAKIOS_IPA_EP_MODEM_AP_TX,
		HAKIOS_IPA_EP_MODEM_CMD_TX,
		HAKIOS_IPA_EP_MODEM_DL_NLO_TX,
	};
	uint32_t ok = 0u;

	if (!g_ipa.chans[IPA_CHAN_CMD_TX].started) {
		return 0u;
	}
	for (uint32_t i = 0u; i < 5u; i++) {
		if (ipa_submit_reg_write(HAKIOS_IPA_REG_ENDP_STATUS(k_ex_eps[i]), 0u, 0xFFFFFFFFu) == 0) {
			ok++;
		}
	}
	return ok;
}

static uint32_t
ipa_q6_halt_all_gsi_channels(uint32_t *fail_mask_out)
{
	/* Halt ALL 9 SM8750 Q6 EE=1 GSI channels (4 PROD + 5 CONS) */
	static const uint8_t k_q6_all_chs[9] = {
		HAKIOS_IPA_CH_MODEM_AP_TX,
		HAKIOS_IPA_CH_MODEM_CMD_TX,
		HAKIOS_IPA_CH_MODEM_DL_NLO_TX,
		HAKIOS_IPA_CH_MODEM_LAN_RX,
		HAKIOS_IPA_CH_MODEM_QBAP_STATUS_RX,
		HAKIOS_IPA_CH_MODEM_UL_NLO_DATA_RX,
		HAKIOS_IPA_CH_MODEM_UL_NLO_ACK_RX,
		HAKIOS_IPA_CH_MODEM_AP_RX,
		HAKIOS_IPA_CH_MODEM_DL_NLO_LL_TX,
	};
	uint32_t ok = 0u;
	uint32_t fail_mask = 0u;

	for (uint32_t i = 0u; i < 9u; i++) {
		uint8_t ch = k_q6_all_chs[i];
		if (gsi_generic_modem_cmd(HAKIOS_GSI_GENERIC_HALT_CH, ch, NULL) == 0) {
			ok++;
		} else {
			fail_mask |= (1u << ch);
		}
	}
	if (fail_mask_out != NULL) {
		*fail_mask_out = fail_mask;
	}
	return ok;
}

static void
ipa_clear_hw_error_irqs(uint32_t *glob_out, uint32_t *gen_out, uint32_t *ipa_out)
{
	uint32_t glob_st = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_GLOB_IRQ_STTS);
	uint32_t gen_st = ipa_rd32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_GSI_IRQ_STTS);
	uint32_t ipa_st = ipa_rd32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_IRQ_STTS);

	if ((glob_st & (1u << 0)) != 0u) {
		ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_ERROR_LOG, 0u);
		ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_ERROR_LOG_CLR, 0xFFFFFFFFu);
		ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_GLOB_IRQ_CLR, (1u << 0));
	}
	if (gen_st != 0u) {
		ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_GSI_IRQ_CLR, gen_st);
	}
	if ((ipa_st & HAKIOS_IPA_IRQ_ERR_MASK) != 0u) {
		ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_IRQ_CLR, ipa_st & HAKIOS_IPA_IRQ_ERR_MASK);
	}
	if (glob_out != NULL) *glob_out = glob_st;
	if (gen_out != NULL) *gen_out = gen_st;
	if (ipa_out != NULL) *ipa_out = ipa_st;
}

int
hakios_ipa_ssr_post_shutdown(void)
{
	if (!g_ipa.initialized) {
		return 0;
	}
	if (g_ipa.state < HAKIOS_IPA_STATE_HW_UP || g_ipa.state == HAKIOS_IPA_STATE_QUIESCED) {
		return 0;
	}

	/*
	 * SSR AFTER_SHUTDOWN (called strictly after PAS_SHUTDOWN(modem) returns rc=0):
	 *   1. Zero the 4 Modem-owned IPA SRAM regions via DMA_SHARED_MEM from zero_page.iova
	 *      (MODEM_HEADER, MODEM_PROC_CTX, Q6 FNR stats slice at +0x800, MODEM;
	 *      do NOT touch SRAM_PDN_CONFIG or SRAM_STATS_QUOTA_MODEM).
	 *   2. Preserve Q6 SMEM item 497 untouched across SSR (stock ipam.ko allocates &
	 *      initializes it once at cold boot in ipa3_attach_to_smmu so resident ipa_uc
	 *      never observes a wiped stats buffer during SSR).
	 *   3. Clear any stale HW error IRQs accumulated during shutdown.
	 */
	int first_err = 0;
	uint32_t sram_ok = 0u;
	if (g_ipa.chans[IPA_CHAN_CMD_TX].started && g_ipa.zero_page.iova != 0u) {
		static const struct {
			enum ipa_sram_id id;
			uint16_t sub_off;
			uint16_t max_len;
		} k_modem_sram[4] = {
			{ SRAM_MODEM_HEADER,       0u, 0u },
			{ SRAM_MODEM_PROC_CTX,     0u, 0u },
			{ SRAM_STATS_FILTER_ROUTE, (uint16_t)(HAKIOS_IPA_Q6_FNR_START_IDX * 16u), (uint16_t)HAKIOS_IPA_Q6_FNR_STATS_SIZE },
			{ SRAM_MODEM,              0u, 0u },
		};
		for (uint32_t i = 0u; i < 4u; i++) {
			const struct ipa_sram_region *r = &k_sram_regions[k_modem_sram[i].id];
			uint32_t sub = (uint32_t)k_modem_sram[i].sub_off;
			if (sub >= (uint32_t)r->size) {
				continue;
			}
			uint32_t avail = (uint32_t)r->size - sub;
			uint32_t len = (k_modem_sram[i].max_len != 0u && k_modem_sram[i].max_len < avail)
			    ? (uint32_t)k_modem_sram[i].max_len : avail;
			uint32_t abs_off = g_ipa.sram_baddr + (uint32_t)r->offset + sub;
			int rc = ipa_dma_sram_write(abs_off, len, g_ipa.zero_page.iova);
			if (rc == 0) {
				sram_ok++;
			} else if (first_err == 0) {
				first_err = rc;
			}
		}
	}

	uint32_t e_glob = 0u, e_gen = 0u, e_ipa = 0u;
	ipa_clear_hw_error_irqs(&e_glob, &e_gen, &e_ipa);

	char sbuf[192];
	(void)snprintf(sbuf, sizeof(sbuf),
	    "ssr_post_shutdown: sram_zero=%u/4 rc=%d q6_smem=keep err_clr(glob=0x%x gen=0x%x ipa=0x%x)",
	    sram_ok, first_err, e_glob, e_gen, e_ipa);
	ipa_log(sbuf);
	return first_err;
}

void
hakios_ipa_ssr_before_powerup(void)
{
	if (!g_ipa.initialized || g_ipa.state < HAKIOS_IPA_STATE_HW_UP ||
	    g_ipa.state == HAKIOS_IPA_STATE_QUIESCED) {
		return;
	}
	ipa_clear_hw_error_irqs(NULL, NULL, NULL);
	/*
	 * Stock ipam.ko (ipa3_reset_freeze_vote @ 0xd980) & Linux ipa_modem.c:398
	 * clear SMP2P "ipa" output bits (CLK_RSP_CMPLT=0, CLK_VOTE=0) on BEFORE_POWERUP;
	 * hakios_ipa_on_smp2p_clock_query(true) answers (1, 1) on demand when MPSS queries.
	 */
	if (g_ipa.ops.smp2p_set_clk != NULL) {
		g_ipa.ops.smp2p_set_clk(g_ipa.ops_ctx, false, false);
	}
	hakios_ipa_dump_fault_regs("ssr_pre_boot");
	ipa_log("IPA v5.5 SSR BEFORE_POWERUP ready (smp2p_clk=0, on-demand query)");
}

int
hakios_ipa_quiesce(bool full_shutdown)
{
	if (!g_ipa.initialized) {
		return 0;
	}

	/* Mask GSI SPI 432 immediately before taking quiesce barriers or halting channels */
	(void)hakios_ipa_gsi_irq_disarm();
	if (full_shutdown) {
		ipa_gsi_irq_detach_internal();
	}
	/* Bounded wait (<= 5 ms) for any in-flight CPU hard-IRQ top-half to exit before HW teardown */
	for (uint32_t w = 0u; w < 500u && __atomic_load_n(&g_ipa.gsi_irq_in_isr, __ATOMIC_ACQUIRE) != 0u; w++) {
		ipa_udelay(10u);
	}

	/*
	 * Quiesce barrier (lock order: g_ipa_rx_lock -> g_ipa_tx_lock):
	 * Wait for any active RX/IRQ poll or BSD TX/QMAP-ctrl caller to finish, then
	 * mark tx_quiescing=true & wan_chans_up=false so no concurrent caller can touch
	 * DMA pools, TRE rings, or MMIO once locks are released for hardware teardown.
	 */
	ipa_rx_lock();
	ipa_tx_lock();
	bool had_wan = __atomic_load_n(&g_ipa.wan_chans_up, __ATOMIC_ACQUIRE);
	enum hakios_ipa_state prev_st = __atomic_load_n(&g_ipa.state, __ATOMIC_ACQUIRE);
	bool was_hw_up = (prev_st >= HAKIOS_IPA_STATE_HW_UP &&
	    prev_st != HAKIOS_IPA_STATE_QUIESCED);
	__atomic_store_n(&g_ipa.tx_quiescing, true, __ATOMIC_RELEASE);
	__atomic_store_n(&g_ipa.wan_chans_up, false, __ATOMIC_RELEASE);
	g_ipa.tx_ul_pending_tres = 0u;
	g_ipa.gsi_irq_coalesce_streak = 0u;
	g_ipa.gsi_irq_coalesce_last_ms = 0ULL;
	__atomic_store_n(&g_ipa.gsi_irq_coalesce_until_ms, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&g_ipa.gsi_irq_last_fire_ms, 0ULL, __ATOMIC_RELEASE);
	for (uint32_t i = 0; i < HAKIOS_IPA_PDP_MAX; i++) {
		g_ipa.pdp[i].congested = false;
		g_ipa.pdp[i].congested_since_ms = 0ULL;
	}
	if (full_shutdown) {
		__atomic_store_n(&g_ipa.state, HAKIOS_IPA_STATE_QUIESCED, __ATOMIC_RELEASE);
		for (uint32_t i = 0; i < HAKIOS_IPA_PDP_MAX; i++) {
			__atomic_store_n(&g_ipa.pdp[i].v4_up, false, __ATOMIC_RELEASE);
			__atomic_store_n(&g_ipa.pdp[i].v6_up, false, __ATOMIC_RELEASE);
		}
	} else if (prev_st > HAKIOS_IPA_STATE_HW_UP) {
		__atomic_store_n(&g_ipa.state, HAKIOS_IPA_STATE_HW_UP, __ATOMIC_RELEASE);
	}
	__atomic_store_n(&g_ipa.ul_flt_v4_cnt, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_ipa.ul_flt_v6_cnt, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_ipa.smp2p_ready, false, __ATOMIC_RELEASE);
	ipa_tx_unlock();
	ipa_rx_unlock();

	/* Release pre-allocated RX mbuf cache strictly outside locks (zero leaks across SSR/sleep) */
	ipa_rx_mbuf_cache_drain_unlocked();

	/*
	 * SSR BEFORE_SHUTDOWN sequence (matches stock NX789J ipam.ko & Linux ipa_modem.c):
	 *   Must freeze Q6 PROD pipes, avoid HOLB on all 5 Q6 CONS endpoints, clean ALL Q6
	 *   filter/route SRAM tables + flush caches, reset exception paths (ENDP_STATUS=0),
	 *   and disable Q6 PROD flow control BEFORE deallocating AP WAN DMA/SMMU pools,
	 *   then re-assert HOLB drop and halt ALL 9 Q6 GSI channels (Ch 0..8) before PAS_SHUTDOWN!
	 */
	if (!full_shutdown && was_hw_up) {
		uint32_t fc_en_ok = ipa_q6_pipe_flow_control(true);
		ipa_q6_avoid_holb();
		int tbl_rc = ipa_q6_clean_tables();
		uint32_t ex_ok = ipa_q6_reset_exception_paths();
		uint32_t fc_dis_ok = ipa_q6_pipe_flow_control(false);

		if (had_wan) {
			(void)gsi_stop_and_reset_channel(IPA_CHAN_MODEM_TX, true);
			(void)gsi_stop_and_reset_channel(IPA_CHAN_MODEM_RX, true);
			ipa_dma_free_mapped(&g_ipa.modem_tx_pool);
			ipa_dma_free_mapped(&g_ipa.modem_rx_pool);
			memset(g_ipa.tx_slot_busy, 0, sizeof(g_ipa.tx_slot_busy));
			g_ipa.tx_slot_cursor = 0u;
			g_ipa.tx_slots_in_use = 0u;
		}

		ipa_q6_avoid_holb();
		uint32_t halt_fail_mask = 0u;
		uint32_t halt_ok = ipa_q6_halt_all_gsi_channels(&halt_fail_mask);

		char qbuf[192];
		(void)snprintf(qbuf, sizeof(qbuf),
		    "ssr_pre_shutdown: fc_en=%u/4 tbl_rc=%d ex=%u/5 fc_dis=%u/4 wan=%u halt=%u/9(fail=0x%x)",
		    fc_en_ok, tbl_rc, ex_ok, fc_dis_ok, had_wan ? 1u : 0u, halt_ok, halt_fail_mask);
		ipa_log(qbuf);
		hakios_ipa_dump_fault_regs("ssr_quiesce");
	} else if (had_wan) {
		(void)gsi_stop_and_reset_channel(IPA_CHAN_MODEM_TX, true);
		(void)gsi_stop_and_reset_channel(IPA_CHAN_MODEM_RX, true);
		ipa_dma_free_mapped(&g_ipa.modem_tx_pool);
		ipa_dma_free_mapped(&g_ipa.modem_rx_pool);
		memset(g_ipa.tx_slot_busy, 0, sizeof(g_ipa.tx_slot_busy));
		g_ipa.tx_slot_cursor = 0u;
		g_ipa.tx_slots_in_use = 0u;
	}
	/* Reset QMI handshake state for next MPSS boot */
	g_ipa.modem_ind_subscribed = false;
	g_ipa.modem_init_sent = false;
	g_ipa.modem_init_acked = false;
	g_ipa.modem_init_pending = false;
	g_ipa.modem_init_skip_uc = false;
	g_ipa.modem_drv_complete = false;
	g_ipa.init_complete_ind_sent = false;
	__atomic_store_n(&g_ipa.pdp1_tx_log_cnt, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_ipa.pdp1_rx_log_cnt, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_ipa.pdp1_rx_last_ms, 0ULL, __ATOMIC_RELAXED);
	__atomic_store_n(&g_ipa.pdp1_tx_last_ms, 0ULL, __ATOMIC_RELAXED);
	__atomic_store_n(&g_ipa.pdp1_rtp_last_ms, 0ULL, __ATOMIC_RELAXED);
	__atomic_store_n(&g_ipa.pdp1_sig_last_ms, 0ULL, __ATOMIC_RELAXED);
	__atomic_store_n(&g_ipa.pdp1_rtp_streak, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_ipa.pdp1_rtp_active, false, __ATOMIC_RELEASE);
	__atomic_store_n(&g_ipa.pdp1_wake_log_cnt, 0u, __ATOMIC_RELAXED);

	if (!full_shutdown) {
		/*
		 * SSR resets per-MPSS-session GSI IRQ recovery budget and re-attaches SPI 464
		 * if a prior session fell back to polling, so the new session starts clean.
		 */
		__atomic_store_n(&g_ipa.gsi_irq_recover_cnt, 0u, __ATOMIC_RELEASE);
		__atomic_store_n(&g_ipa.gsi_irq_spurious_streak, 0u, __ATOMIC_RELAXED);
		__atomic_store_n(&g_ipa.gsi_irq_unarmed_streak, 0u, __ATOMIC_RELAXED);
		g_ipa.gsi_irq_empty_last_ms = 0ULL;
		g_ipa.gsi_irq_storm_ts_ms = 0ULL;
		ipa_rx_lock();
		if (was_hw_up &&
		    (__atomic_load_n(&g_ipa.gsi_irq_attached, __ATOMIC_ACQUIRE) == 0u ||
		     __atomic_load_n(&g_ipa.gsi_irq_storm, __ATOMIC_ACQUIRE) != 0u)) {
			ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CNTXT_TYPE_IRQ_MSK, 0u);
			ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_SRC_IEOB_IRQ_CLR, 0xFFFFFFFFu);
			if (__atomic_load_n(&g_ipa.gsi_irq_attached, __ATOMIC_ACQUIRE) == 0u) {
				(void)ipa_gsi_irq_attach_internal();
			} else {
				__atomic_store_n(&g_ipa.gsi_irq_storm, 0u, __ATOMIC_RELEASE);
				g_ipa.gsi_irq_storm_logged = false;
			}
			ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CNTXT_TYPE_IRQ_MSK,
			    IPA_GSI_IRQ_TYPE_IEOB_BIT);
		}
		ipa_tx_lock();
		__atomic_store_n(&g_ipa.tx_quiescing, false, __ATOMIC_RELEASE);
		ipa_tx_unlock();
		ipa_rx_unlock();
		return 0;
	}

#ifndef HAKIOS_IPA_HOST_TEST
	for (uint32_t i = 0; i < HAKIOS_IPA_PDP_MAX; i++) {
		if (g_ipa.pdp[i].ifp != NULL) {
			ifnet_set_flags(g_ipa.pdp[i].ifp, 0, IFF_UP | IFF_RUNNING);
		}
	}
#endif

	/* Full teardown: stop CMD/LAN channels, mask IRQs, drop SMP2P/PAS 15/RPMh/SMMU */
	(void)gsi_stop_and_reset_channel(IPA_CHAN_CMD_TX, true);
	(void)gsi_stop_and_reset_channel(IPA_CHAN_LAN_RX, true);
	ipa_dma_free_mapped(&g_ipa.lan_rx_pool);
	ipa_dma_free_mapped(&g_ipa.ul_flt_v6_buf[1]);
	ipa_dma_free_mapped(&g_ipa.ul_flt_v6_buf[0]);
	ipa_dma_free_mapped(&g_ipa.ul_flt_v4_buf[1]);
	ipa_dma_free_mapped(&g_ipa.ul_flt_v4_buf[0]);
	g_ipa.ul_flt_v4_active = 1u;
	g_ipa.ul_flt_v6_active = 1u;
	ipa_dma_free_mapped(&g_ipa.rt_tbl_buf);
	ipa_dma_free_mapped(&g_ipa.flt_tbl_buf);
	ipa_dma_free_mapped(&g_ipa.cmd_buf);
	ipa_dma_free_mapped(&g_ipa.zero_page);

	if (was_hw_up) {
		ipa_wr32(HAKIOS_IPA_SPACE_REG, HAKIOS_IPA_REG_IRQ_EN, 0u);
		ipa_wr32(HAKIOS_IPA_SPACE_GSI, HAKIOS_GSI_REG_CNTXT_TYPE_IRQ_MSK, 0u);
	}
	if (g_ipa.ops.smp2p_set_clk != NULL) {
		g_ipa.ops.smp2p_set_clk(g_ipa.ops_ctx, true, false);
	}
	if (g_ipa.pas_loaded && g_ipa.ops.pas_shutdown_ipa_fws != NULL) {
		(void)g_ipa.ops.pas_shutdown_ipa_fws(g_ipa.ops_ctx);
		g_ipa.pas_loaded = false;
	}
	if (g_ipa.rpmh_active && g_ipa.ops.rpmh_vote != NULL) {
		(void)g_ipa.ops.rpmh_vote(g_ipa.ops_ctx, false);
		g_ipa.rpmh_active = false;
	}
	ipa_smmu_teardown();
	/* Keep the 4 ml_io_map() MMIO apertures permanently cached across quiesce/restart cycles */
	ipa_rx_lock();
	ipa_tx_lock();
	__atomic_store_n(&g_ipa.uc_ready, false, __ATOMIC_RELEASE);
	__atomic_store_n(&g_ipa.tx_quiescing, false, __ATOMIC_RELEASE);
	__atomic_store_n(&g_ipa.state, HAKIOS_IPA_STATE_QUIESCED, __ATOMIC_RELEASE);
	ipa_tx_unlock();
	ipa_rx_unlock();
	return 0;
}

int
hakios_ipa_set_pdp_family_state(uint8_t mux_id, uint8_t ip_ver, bool up, uint32_t mtu)
{
	if (!g_ipa.initialized || mux_id < HAKIOS_IPA_MUX_MIN || mux_id > HAKIOS_IPA_MUX_MAX) {
		return EINVAL;
	}
	if (ip_ver != 4u && ip_ver != 6u) {
		return EINVAL;
	}
	if (mtu != 0u && (mtu < HAKIOS_IPA_MIN_MTU || mtu > HAKIOS_IPA_MAX_MTU)) {
		return EINVAL;
	}
	struct ipa_pdp_ctx *pdp = &g_ipa.pdp[mux_id - 1u];
	uint32_t eff_mtu = 0u;
	ipa_tx_lock();
	bool was_any_up = pdp->v4_up || __atomic_load_n(&pdp->v6_up, __ATOMIC_ACQUIRE);
	if (ip_ver == 4u) {
		__atomic_store_n(&pdp->v4_up, up, __ATOMIC_RELEASE);
	} else {
		__atomic_store_n(&pdp->v6_up, up, __ATOMIC_RELEASE);
	}
	bool v6_active = __atomic_load_n(&pdp->v6_up, __ATOMIC_ACQUIRE);
	if (mtu != 0u) {
		uint32_t adj = (v6_active && mtu < IPA_IPV6_MIN_MTU) ? IPA_IPV6_MIN_MTU : mtu;
		pdp->mtu = adj;
		eff_mtu = adj;
	} else if (v6_active && pdp->mtu < IPA_IPV6_MIN_MTU) {
		pdp->mtu = IPA_IPV6_MIN_MTU;
		eff_mtu = IPA_IPV6_MIN_MTU;
	}
	bool any_up = pdp->v4_up || v6_active;
	/* Wave-56: clear stale QMAP/ioctl congestion latch across PDP disconnect or fresh reconnect. */
	if (!any_up || (up && !was_any_up)) {
		pdp->congested = false;
		pdp->congested_since_ms = 0ULL;
	}
	if (mux_id == 2u && !any_up) {
		__atomic_store_n(&g_ipa.pdp1_rx_last_ms, 0ULL, __ATOMIC_RELAXED);
		__atomic_store_n(&g_ipa.pdp1_rtp_last_ms, 0ULL, __ATOMIC_RELAXED);
		__atomic_store_n(&g_ipa.pdp1_sig_last_ms, 0ULL, __ATOMIC_RELAXED);
		__atomic_store_n(&g_ipa.pdp1_rtp_streak, 0u, __ATOMIC_RELAXED);
		__atomic_store_n(&g_ipa.pdp1_rtp_active, false, __ATOMIC_RELEASE);
	}
	ipa_tx_unlock();
#ifndef HAKIOS_IPA_HOST_TEST
	if (pdp->ifp != NULL) {
		if (eff_mtu != 0u) {
			(void)ifnet_set_mtu(pdp->ifp, eff_mtu);
		}
		ifnet_set_flags(pdp->ifp, any_up ? (IFF_UP | IFF_RUNNING) : 0, IFF_UP | IFF_RUNNING);
	}
#else
	(void)eff_mtu;
	(void)any_up;
#endif
	return 0;
}

int
hakios_ipa_set_qmap_mode(enum hakios_qmap_mode mode, bool ul_csum, bool dl_csum)
{
	if (mode != HAKIOS_QMAP_MODE_V1 && mode != HAKIOS_QMAP_MODE_V4 &&
	    mode != HAKIOS_QMAP_MODE_V5) {
		return EINVAL;
	}
	bool changed = false;
	bool reconf = false;
	ipa_rx_lock();
	ipa_tx_lock();
	changed = (g_ipa.qmap_mode != mode || g_ipa.ul_csum != ul_csum || g_ipa.dl_csum != dl_csum);
	g_ipa.qmap_mode = mode;
	g_ipa.ul_csum = ul_csum;
	g_ipa.dl_csum = dl_csum;
	if (changed && g_ipa.wan_chans_up && !g_ipa.tx_quiescing &&
	    g_ipa.state >= HAKIOS_IPA_STATE_HW_UP && g_ipa.state != HAKIOS_IPA_STATE_QUIESCED) {
		ipa_update_wan_qmap_regs();
		reconf = true;
	}
	ipa_tx_unlock();
	ipa_rx_unlock();
	if (changed && g_ipa.initialized) {
		char lbuf[96];
		(void)snprintf(lbuf, sizeof(lbuf),
		    "qmap mode -> v%u (ul_cs=%u dl_cs=%u wan_reconf=%u)",
		    (unsigned)mode, ul_csum ? 1u : 0u, dl_csum ? 1u : 0u, reconf ? 1u : 0u);
		ipa_log(lbuf);
	}
	return 0;
}

void
hakios_ipa_get_stats(struct hakios_ipa_stats *out)
{
	if (out == NULL) {
		return;
	}
	memset(out, 0, sizeof(*out));
	ipa_rx_lock();
	ipa_tx_lock();
	out->enabled = g_ipa.initialized ? 1u : 0u;
	out->state = (uint32_t)__atomic_load_n(&g_ipa.state, __ATOMIC_ACQUIRE);
	out->hw_ver = HAKIOS_IPA_HW_VER_5_5;
	out->qmap_mode = (uint32_t)g_ipa.qmap_mode;
	out->smmu_ready = __atomic_load_n(&g_ipa.smmu_ready, __ATOMIC_ACQUIRE) ? 1u : 0u;
	out->smmu_cb = g_ipa.smmu_cb;
	out->smmu_mapped_pages = __atomic_load_n(&g_ipa.smmu_mapped_pages, __ATOMIC_RELAXED);
	out->uc_ready = __atomic_load_n(&g_ipa.uc_ready, __ATOMIC_ACQUIRE) ? 1u : 0u;
	out->smp2p_ready = __atomic_load_n(&g_ipa.smp2p_ready, __ATOMIC_ACQUIRE) ? 1u : 0u;
	out->qmi_ind_reg_rx = __atomic_load_n(&g_ipa.stats.qmi_ind_reg_rx, __ATOMIC_RELAXED);
	out->qmi_init_req_tx = __atomic_load_n(&g_ipa.stats.qmi_init_req_tx, __ATOMIC_RELAXED);
	out->qmi_init_rsp_rx = __atomic_load_n(&g_ipa.stats.qmi_init_rsp_rx, __ATOMIC_RELAXED);
	out->qmi_drv_done_rx = __atomic_load_n(&g_ipa.stats.qmi_drv_done_rx, __ATOMIC_RELAXED);
	out->qmi_init_ind_tx = __atomic_load_n(&g_ipa.stats.qmi_init_ind_tx, __ATOMIC_RELAXED);
	out->qmi_fltr_req_rx = __atomic_load_n(&g_ipa.stats.qmi_fltr_req_rx, __ATOMIC_RELAXED);
	out->ul_flt_v4_cnt = __atomic_load_n(&g_ipa.ul_flt_v4_cnt, __ATOMIC_RELAXED);
	out->ul_flt_v6_cnt = __atomic_load_n(&g_ipa.ul_flt_v6_cnt, __ATOMIC_RELAXED);
	out->imm_cmds_ok = __atomic_load_n(&g_ipa.stats.imm_cmds_ok, __ATOMIC_RELAXED);
	out->imm_cmds_err = __atomic_load_n(&g_ipa.stats.imm_cmds_err, __ATOMIC_RELAXED);
	out->gsi_irqs = g_ipa.stats.gsi_irqs;
	out->ipa_irqs = g_ipa.stats.ipa_irqs;
	out->gsi_err_log = g_ipa.stats.gsi_err_log;
	out->tx_pkts = __atomic_load_n(&g_ipa.stats.tx_pkts, __ATOMIC_RELAXED);
	out->tx_bytes = g_ipa.stats.tx_bytes;
	out->tx_drops = g_ipa.stats.tx_drops;
	out->rx_pkts = g_ipa.stats.rx_pkts;
	out->rx_bytes = g_ipa.stats.rx_bytes;
	out->rx_drops = g_ipa.stats.rx_drops;
	out->qmap_ctrl_rx = g_ipa.stats.qmap_ctrl_rx;
	out->qmap_ctrl_ack_tx = g_ipa.stats.qmap_ctrl_ack_tx;
	out->pdp_v4_mask = 0u;
	out->pdp_v6_mask = 0u;
	for (uint32_t i = 0; i < HAKIOS_IPA_PDP_MAX; i++) {
		if (__atomic_load_n(&g_ipa.pdp[i].v4_up, __ATOMIC_ACQUIRE)) {
			out->pdp_v4_mask |= (1u << i);
		}
		if (__atomic_load_n(&g_ipa.pdp[i].v6_up, __ATOMIC_ACQUIRE)) {
			out->pdp_v6_mask |= (1u << i);
		}
		out->pdp_mtu[i] = g_ipa.pdp[i].mtu;
		out->pdp_tx_pkts[i] = g_ipa.stats.pdp_tx_pkts[i];
		out->pdp_tx_bytes[i] = g_ipa.stats.pdp_tx_bytes[i];
		out->pdp_rx_pkts[i] = g_ipa.stats.pdp_rx_pkts[i];
		out->pdp_rx_bytes[i] = g_ipa.stats.pdp_rx_bytes[i];
	}
	out->dad_ns_intercepted = __atomic_load_n(&g_ipa.stats.dad_ns_intercepted, __ATOMIC_RELAXED);
	out->gsi_irq_hard_cnt = __atomic_load_n(&g_ipa.gsi_irq_hard_cnt, __ATOMIC_RELAXED);
	out->gsi_irq_attached = __atomic_load_n(&g_ipa.gsi_irq_attached, __ATOMIC_RELAXED);
	out->gsi_irq_storm = __atomic_load_n(&g_ipa.gsi_irq_storm, __ATOMIC_RELAXED);
	out->gsi_irq_spurious_cnt = __atomic_load_n(&g_ipa.gsi_irq_spurious_cnt, __ATOMIC_RELAXED);
	out->rx_ev_max_batch = g_ipa.stats.rx_ev_max_batch;
	out->pdp1_rx_max_gap_ms = g_ipa.stats.pdp1_rx_max_gap_ms;
	out->pdp1_rx_gaps_gt60ms = g_ipa.stats.pdp1_rx_gaps_gt60ms;
	ipa_tx_unlock();
	ipa_rx_unlock();
}

size_t
hakios_ipa_format_stats(char *buf, size_t cap)
{
	struct hakios_ipa_stats st;

	if (buf == NULL || cap == 0u) {
		return 0u;
	}
	hakios_ipa_get_stats(&st);
	uint32_t gsi_un = __atomic_load_n(&g_ipa.gsi_irq_unarmed_cnt, __ATOMIC_RELAXED);
	uint32_t gsi_rec = __atomic_load_n(&g_ipa.gsi_irq_recover_cnt, __ATOMIC_RELAXED);
	uint32_t db_sav = __atomic_load_n(&g_ipa.db_batched_saved, __ATOMIC_RELAXED);
	uint32_t mc_hit = __atomic_load_n(&g_ipa.rx_mbuf_cache_hits, __ATOMIC_RELAXED);
	uint32_t mc_mis = __atomic_load_n(&g_ipa.rx_mbuf_cache_misses, __ATOMIC_RELAXED);
	uint32_t c_skip = __atomic_load_n(&g_ipa.gsi_irq_coalesce_skips, __ATOMIC_RELAXED);
	uint32_t ew_cnt = __atomic_load_n(&g_ipa.tx_enobufs_wakes, __ATOMIC_RELAXED);
	uint32_t rb_sub = __atomic_load_n(&g_ipa.rx_batch_submits, __ATOMIC_RELAXED);
	uint32_t rb_mul = __atomic_load_n(&g_ipa.rx_batch_multi, __ATOMIC_RELAXED);
	uint32_t rb_max = __atomic_load_n(&g_ipa.rx_batch_max_pkts, __ATOMIC_RELAXED);
	uint32_t fc_dis = __atomic_load_n(&g_ipa.tx_fc_disable_rx, __ATOMIC_RELAXED);
	uint32_t fc_en = __atomic_load_n(&g_ipa.tx_fc_enable_rx, __ATOMIC_RELAXED);
	uint32_t fc_drp = __atomic_load_n(&g_ipa.tx_fc_drops, __ATOMIC_RELAXED);
	uint32_t wm_thr = __atomic_load_n(&g_ipa.tx_wm_throttles, __ATOMIC_RELAXED);
	uint32_t p1_wk = __atomic_load_n(&g_ipa.pdp1_wake_cnt, __ATOMIC_RELAXED);
	uint32_t p1_sig = __atomic_load_n(&g_ipa.pdp1_wake_sig_cnt, __ATOMIC_RELAXED);
	uint32_t p1_lat = __atomic_load_n(&g_ipa.pdp1_wake_lat_max_ms, __ATOMIC_RELAXED);
	uint32_t ub_cnt = __atomic_load_n(&g_ipa.tx_ul_batches, __ATOMIC_RELAXED);
	uint32_t ub_sav = __atomic_load_n(&g_ipa.tx_ul_db_saved, __ATOMIC_RELAXED);
	uint32_t ub_max = __atomic_load_n(&g_ipa.tx_ul_max_batch, __ATOMIC_RELAXED);
	uint32_t vi_cnt = __atomic_load_n(&g_ipa.tx_ul_volte_imm, __ATOMIC_RELAXED);
	uint32_t p1_rtp = __atomic_load_n(&g_ipa.pdp1_rtp_rx_pkts, __ATOMIC_RELAXED);
	uint32_t p1_sig_rx = __atomic_load_n(&g_ipa.pdp1_sig_rx_pkts, __ATOMIC_RELAXED);
	uint32_t p1_sgap = __atomic_load_n(&g_ipa.pdp1_sig_max_gap_ms, __ATOMIC_RELAXED);
	uint32_t p1_imm = __atomic_load_n(&g_ipa.pdp1_rx_imm_flushes, __ATOMIC_RELAXED);
	uint32_t gsi_rd = __atomic_load_n(&g_ipa.gsi_irq_redrain_hits, __ATOMIC_RELAXED);
	uint32_t drp_pdp = __atomic_load_n(&g_ipa.rx_drop_pdp_down, __ATOMIC_RELAXED);
	uint32_t drp_qmap = __atomic_load_n(&g_ipa.rx_drop_qmap, __ATOMIC_RELAXED);
	uint32_t drp_ev = __atomic_load_n(&g_ipa.rx_drop_bad_ev, __ATOMIC_RELAXED);
	uint32_t drp_mb = __atomic_load_n(&g_ipa.rx_drop_mbuf, __ATOMIC_RELAXED);
	uint32_t ur_cnt = __atomic_load_n(&g_ipa.tx_ul_reclaim_inline, __ATOMIC_RELAXED);
	uint32_t pp_cnt = __atomic_load_n(&g_ipa.rx_pdp1_preempts, __ATOMIC_RELAXED);
	char w11_s[32];
	if (ur_cnt != 0u || pp_cnt != 0u) {
		(void)snprintf(w11_s, sizeof(w11_s), " w11(ur=%u,pp=%u)", ur_cnt, pp_cnt);
	} else {
		w11_s[0] = '\0';
	}
	int n = snprintf(buf, cap,
	    "en=%u st=%u ver=0x%x qmap=v%u smmu=%u(cb=%u,pg=%u) uc=%u smp2p=%u "
	    "qmi(reg=%u,req=%u,rsp=%u,done=%u,ind=%u,fltr=%u) flt(%u/%u) cmd(%u/%u) irq(g=%u,i=%u,err=0x%x) "
	    "tx(%u/%uB,d=%u) rx(%u/%uB,d=%u) ctrl(%u/%u) pdp(v4=0x%x,v6=0x%x,mtu=%u/%u/%u/%u) "
	    "pdp1(tx=%u/%uB,rx=%u/%uB) dad=%u "
	    "gsi_irq(h=%u,a=%u,s=%u,sp=%u,un=%u,rec=%u) rx_mb=%u pdp1_gap(max=%u,g60=%u) "
	    "w6(db=%u,mc=%u/%u,csk=%u,ew=%u) w7(b=%u/%u/%u,fc=%u/%u/%u,wm=%u,p1w=%u/%u/%u) "
	    "w8(ub=%u/%u/%u,vi=%u) w9(rtp=%u,sig=%u,sgap=%u,p1imm=%u) w10(rd=%u,drp=%u/%u/%u/%u)%s",
	    st.enabled, st.state, st.hw_ver, st.qmap_mode,
	    st.smmu_ready, st.smmu_cb, st.smmu_mapped_pages,
	    st.uc_ready, st.smp2p_ready,
	    st.qmi_ind_reg_rx, st.qmi_init_req_tx, st.qmi_init_rsp_rx,
	    st.qmi_drv_done_rx, st.qmi_init_ind_tx, st.qmi_fltr_req_rx,
	    st.ul_flt_v4_cnt, st.ul_flt_v6_cnt,
	    st.imm_cmds_ok, st.imm_cmds_err,
	    st.gsi_irqs, st.ipa_irqs, st.gsi_err_log,
	    st.tx_pkts, st.tx_bytes, st.tx_drops,
	    st.rx_pkts, st.rx_bytes, st.rx_drops,
	    st.qmap_ctrl_rx, st.qmap_ctrl_ack_tx,
	    st.pdp_v4_mask, st.pdp_v6_mask,
	    st.pdp_mtu[0], st.pdp_mtu[1], st.pdp_mtu[2], st.pdp_mtu[3],
	    st.pdp_tx_pkts[1], st.pdp_tx_bytes[1],
	    st.pdp_rx_pkts[1], st.pdp_rx_bytes[1],
	    st.dad_ns_intercepted,
	    st.gsi_irq_hard_cnt, st.gsi_irq_attached, st.gsi_irq_storm, st.gsi_irq_spurious_cnt,
	    gsi_un, gsi_rec,
	    st.rx_ev_max_batch, st.pdp1_rx_max_gap_ms, st.pdp1_rx_gaps_gt60ms,
	    db_sav, mc_hit, mc_mis, c_skip, ew_cnt,
	    rb_sub, rb_mul, rb_max, fc_dis, fc_en, fc_drp, wm_thr, p1_wk, p1_sig, p1_lat,
	    ub_cnt, ub_sav, ub_max, vi_cnt,
	    p1_rtp, p1_sig_rx, p1_sgap, p1_imm,
	    gsi_rd, drp_pdp, drp_qmap, drp_ev, drp_mb, w11_s);
	if (n < 0) {
		buf[0] = '\0';
		return 0u;
	}
	return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;
}

/* ---- XNU Read-Only Sysctl & Boot Entry Point ------------------------------------------------ */

#ifndef HAKIOS_IPA_HOST_TEST

static int
sysctl_nx789j_ipa_stats SYSCTL_HANDLER_ARGS
{
	char out[768];
	size_t len = hakios_ipa_format_stats(out, sizeof(out));

	(void)oidp;
	(void)arg1;
	(void)arg2;
	return SYSCTL_OUT(req, out, len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_ipa_stats,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_ipa_stats, "A",
    "SM8750 NX789J IPA v5.5 / GSI v5.5 cellular data plane statistics");

static int
sysctl_nx789j_ipa_irq_coalesce SYSCTL_HANDLER_ARGS
{
	(void)arg1;
	(void)arg2;
	int val = (int)__atomic_load_n(&g_ipa.gsi_irq_coalesce_en, __ATOMIC_ACQUIRE);
	int err = sysctl_handle_int(oidp, &val, 0, req);
	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 1) {
		return EINVAL;
	}
	__atomic_store_n(&g_ipa.gsi_irq_coalesce_en, (uint32_t)val, __ATOMIC_RELEASE);
	if (val == 0) {
		__atomic_store_n(&g_ipa.gsi_irq_coalesce_until_ms, 0ULL, __ATOMIC_RELEASE);
	}
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_ipa_irq_coalesce,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_ipa_irq_coalesce, "I",
    "SM8750 IPA v5.5 VoLTE-safe adaptive bulk GSI IRQ coalescing (0=off, 1=auto)");

static int
sysctl_nx789j_ipa_ul_batch SYSCTL_HANDLER_ARGS
{
	(void)arg1;
	(void)arg2;
	int val = (int)__atomic_load_n(&g_ipa.tx_ul_batch_en, __ATOMIC_ACQUIRE);
	int err = sysctl_handle_int(oidp, &val, 0, req);
	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 1) {
		return EINVAL;
	}
	__atomic_store_n(&g_ipa.tx_ul_batch_en, (uint32_t)val, __ATOMIC_RELEASE);
	if (val == 0 && g_ipa.initialized) {
		ipa_tx_lock();
		if (g_ipa.tx_ul_pending_tres > 0u) {
			(void)ipa_tx_flush_ul_batch_locked();
		}
		ipa_tx_unlock();
	}
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_ipa_ul_batch,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_ipa_ul_batch, "I",
    "SM8750 IPA v5.5 pdp_ip0 multi-TRE UL CH_DOORBELL coalescing (0=off, 1=auto; pdp_ip1 VoLTE always immediate)");

void
hakios_ipa_boot_init(void)
{
	uint32_t bb_ipa = 0u;

	if (!PE_parse_boot_argn("bb_ipa", &bb_ipa, sizeof(bb_ipa)) || bb_ipa == 0u) {
		return;
	}
	if (hakios_ipa_init(NULL, NULL) != 0) {
		return;
	}
	ipa_pdp_attach_all_ifnets();
	redwood_tl("ipa-v55: boot_init enabled (bb_ipa=%u, pdp_ip0..3 attached)\n", bb_ipa);
}

#endif /* !HAKIOS_IPA_HOST_TEST */
