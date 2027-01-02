/*
 * HakiosBaseband.cpp — iOS 26.6.2 (23G90) CommCenter / Mav25 virtual baseband IOKit bridge
 *
 * Strictly gated by boot-arg bb=1 (default bb=0: zero services, zero DT nodes, zero allocations).
 * Optional boot-arg bb_fake_boot=1 starts directly at bootstage=2 (AMSS) for Route A (Fake Boot);
 * default bb_fake_boot=0 supports Route B (PBL BHI + Sahara mode=0 -> bootstage 0 -> 1 -> 2).
 *
 * Published IOKit hierarchy (when bb=1, started before PID 1):
 *   - IODeviceTree:/baseband                (clean V53AP/Mav25 properties, zero real HW IDs)
 *   - AppleBaseband                         (+ AppleBasebandUserClient, selectors 0..50)
 *   - AppleBasebandPCI
 *     |- AppleBasebandPCIControl            (SInt32 "bootstage", 0xe3ff8100 interest, 4 selectors)
 *     |- AppleBasebandPCIInterface x 18     (ABPInterfaceProtocol matching, 1024-frame queues,
 *     |                                      0xe3ff8101 interest, 13-selector UserClient incl.
 *     |                                      sel 7 sendAsyncResult64(ref, OK, NULL, 0))
 *     `- AppleBasebandPCIMAVPDPManager      (inherits AppleBasebandPCIPDPManager -> Base;
 *                                            selects ApplePDPHelper variant=0, bypassing Skywalk)
 *   - AppleIPAppender                       (+ AppleIPAppenderUserClient, all 21 selectors 0..20)
 *
 * Locking & XNU arm64e invariants:
 *   - Never hold bb_lock across IOMemoryDescriptor prepare/copy/complete, sendAsyncResult64,
 *     messageClients, or QRTR transport callbacks.
 *   - Zero floating-point arithmetic (FP_ARITH=0), stack frames <= 2048 B, no static C++ dtors.
 *   - Never log IMEI / ICCID / IMSI / factory serial plaintext.
 */

#ifndef HAKIOS_BB_HOST_LOGIC_ONLY
extern "C" {
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#if __has_include(<sys/hakios_bb_bridge.h>)
#include <sys/hakios_bb_bridge.h>
#else
#include "../../bsd/sys/hakios_bb_bridge.h"
#endif
extern bool hakios_bb_qmux_wms_err_is_benign_probe(uint16_t msg_id, uint16_t qmi_err, uint8_t local_err);
extern bool hakios_bb_qmux_wms_err_is_pre_ims_defer(uint16_t msg_id, uint16_t qmi_err,
    uint8_t local_err, uint32_t *out_dom, uint32_t *out_pdp1, uint32_t *out_fmt);
extern void hakios_bb_qmux_wms_last_diag(uint32_t *out_ft, uint32_t *out_fc,
    uint32_t *out_rp, uint32_t *out_tp);
extern bool hakios_bb_qmux_qmi_err_is_benign_probe(uint8_t svc, uint16_t msg_id, uint16_t qmi_err);
}

#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <kern/clock.h>
#include <kern/thread_call.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#else /* HAKIOS_BB_HOST_LOGIC_ONLY */
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "../../bsd/sys/hakios_bb_bridge.h"
extern "C" bool hakios_bb_qmux_wms_err_is_benign_probe(uint16_t msg_id, uint16_t qmi_err, uint8_t local_err);
extern "C" bool hakios_bb_qmux_wms_err_is_pre_ims_defer(uint16_t msg_id, uint16_t qmi_err,
    uint8_t local_err, uint32_t *out_dom, uint32_t *out_pdp1, uint32_t *out_fmt);
extern "C" void hakios_bb_qmux_wms_last_diag(uint32_t *out_ft, uint32_t *out_fc,
    uint32_t *out_rp, uint32_t *out_tp);
extern "C" bool hakios_bb_qmux_qmi_err_is_benign_probe(uint8_t svc, uint16_t msg_id, uint16_t qmi_err);
#endif

#define HAKIOS_BB_CH_QUEUE_CAP          1024U
#define HAKIOS_BB_CH_READS_CAP          8U
#define HAKIOS_BB_TX_QUEUE_CAP          64U
#define HAKIOS_BB_TX_EAGAIN_MAX_RETRIES 40U
#define HAKIOS_BB_TX_EAGAIN_TIMEOUT_MS  2000ULL
#define HAKIOS_BB_IO_FRAME_MAX          (64U * 1024U)
#define HAKIOS_BB_SYNC_READ_SECS        30U
#define HAKIOS_BB_MAX_FLOWS             16U
#define HAKIOS_BB_MAX_PDP_UNITS         8U
#define HAKIOS_BB_RECENT_QMI_CAP        16U
#define HAKIOS_BB_DEDUP_QMI_ERR_CAP     16U
#define HAKIOS_BB_DEDUP_QMI_UNSUPP_CAP  12U
#define HAKIOS_BB_DEDUP_WMS_PROBE_CAP   8U
#define HAKIOS_BB_DEDUP_QMI_MS_CAP      24U

/* Wave 22: Lock-free atomic serial-log tuple deduplicator (zero heap alloc, SSR-resettable) */
static inline bool
bb_log_dedup_try(uint64_t *slots, uint32_t cap, uint64_t raw_key)
{
	if (slots == nullptr || cap == 0U) {
		return false;
	}
	const uint64_t key = raw_key | (1ULL << 63);
	for (uint32_t i = 0U; i < cap; i++) {
		uint64_t cur = __atomic_load_n(&slots[i], __ATOMIC_ACQUIRE);
		if (cur == key) {
			return false;
		}
		if (cur == 0ULL) {
			uint64_t expected = 0ULL;
			if (__atomic_compare_exchange_n(&slots[i], &expected, key,
			    false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
				return true;
			}
			if (expected == key) {
				return false;
			}
		}
	}
	return false;
}

static inline void
bb_log_dedup_reset(uint64_t *slots, uint32_t cap)
{
	if (slots == nullptr) {
		return;
	}
	for (uint32_t i = 0U; i < cap; i++) {
		__atomic_store_n(&slots[i], 0ULL, __ATOMIC_RELEASE);
	}
}

#ifdef HAKIOS_BB_HOST_LOGIC_ONLY
extern "C" bool
hakios_bb_host_dedup_try(uint64_t *slots, uint32_t cap, uint64_t raw_key)
{
	return bb_log_dedup_try(slots, cap, raw_key);
}

extern "C" void
hakios_bb_host_dedup_reset(uint64_t *slots, uint32_t cap)
{
	bb_log_dedup_reset(slots, cap);
}
#endif

/* Privacy-safe recent QMI metadata ring (zero payload bytes, zero PII) */
struct bb_recent_qmi_entry {
	uint8_t  dir;     /* 0=TX(host->modem), 1=RX(modem->host), 2=LO(host->local) */
	uint8_t  svc;
	uint8_t  cid;
	uint8_t  flags;
	uint16_t msg_id;
	uint16_t qmi_err;
};

struct bb_recent_qmi_ring {
	bb_recent_qmi_entry entries[HAKIOS_BB_RECENT_QMI_CAP];
	uint32_t            head;
	uint32_t            count;
};

static inline void
bb_recent_qmi_push(bb_recent_qmi_ring *ring, uint8_t dir, uint8_t svc, uint8_t cid,
    uint8_t flags, uint16_t msg_id, uint16_t qmi_err)
{
	if (ring == nullptr) {
		return;
	}
	bb_recent_qmi_entry *e = &ring->entries[ring->head];
	e->dir = dir;
	e->svc = svc;
	e->cid = cid;
	e->flags = flags;
	e->msg_id = msg_id;
	e->qmi_err = qmi_err;
	ring->head = (ring->head + 1U) % HAKIOS_BB_RECENT_QMI_CAP;
	if (ring->count < HAKIOS_BB_RECENT_QMI_CAP) {
		ring->count++;
	}
}

static inline uint32_t
bb_recent_qmi_snapshot(const bb_recent_qmi_ring *ring, bb_recent_qmi_entry *out, uint32_t cap)
{
	if (ring == nullptr || out == nullptr || cap == 0U || ring->count == 0U) {
		return 0U;
	}
	uint32_t n = (ring->count < cap) ? ring->count : cap;
	uint32_t start = (ring->head + HAKIOS_BB_RECENT_QMI_CAP - ring->count) % HAKIOS_BB_RECENT_QMI_CAP;
	start = (start + (ring->count - n)) % HAKIOS_BB_RECENT_QMI_CAP;
	for (uint32_t i = 0U; i < n; i++) {
		out[i] = ring->entries[(start + i) % HAKIOS_BB_RECENT_QMI_CAP];
	}
	return n;
}

/*
 * Shared pure-logic security & concurrency primitives (compiled into both
 * XNU arm64e HakiosBaseband.cpp and host ASan+LSan+UBSan unit tests):
 *   - D2-3: 64-bit length validation BEFORE 32-bit narrowing or memory pinning.
 *   - D2-2: FIFO TX ring front-requeue + bounded EAGAIN retry/timeout guard.
 */
struct bb_tx_item {
	uint32_t local_port;
	uint32_t dst_node;
	uint32_t dst_port;
	uint32_t len;
	uint32_t retries;
	uint64_t deadline_abstime;
	uint8_t *data;
};

static inline bool
bb_valid_io_len(uint64_t raw_len, uint32_t max_len, uint32_t *out_len)
{
	if (raw_len == 0ULL || raw_len > (uint64_t)max_len) {
		return false;
	}
	if (out_len != nullptr) {
		*out_len = (uint32_t)raw_len;
	}
	return true;
}

static inline bool
bb_tx_should_requeue(int rc, bb_tx_item *item, uint64_t now, uint64_t new_deadline)
{
	if (item == nullptr || (rc != EAGAIN && rc != -EAGAIN)) {
		return false;
	}
	if (item->deadline_abstime == 0ULL) {
		item->deadline_abstime = new_deadline;
	}
	item->retries++;
	return (item->retries <= HAKIOS_BB_TX_EAGAIN_MAX_RETRIES &&
	        now < item->deadline_abstime);
}

/* Push batch[start..ntx-1] back to the front of txq in exact FIFO order; returns overflow count. */
static inline uint32_t
bb_txq_requeue_front(bb_tx_item *txq, uint32_t *head, uint32_t *count,
    bb_tx_item *batch, uint32_t start, uint32_t ntx)
{
	uint32_t overflow = 0U;
	for (uint32_t idx = ntx; idx > start; idx--) {
		uint32_t k = idx - 1U;
		if (batch[k].data == nullptr) {
			continue;
		}
		if (*count < HAKIOS_BB_TX_QUEUE_CAP) {
			*head = (*head + HAKIOS_BB_TX_QUEUE_CAP - 1U) % HAKIOS_BB_TX_QUEUE_CAP;
			txq[*head] = batch[k];
			(*count)++;
			batch[k].data = nullptr;
			batch[k].len = 0U;
		} else {
			overflow++;
		}
	}
	return overflow;
}

static inline void
bb_initial_boot_state(bool fake_boot, uint32_t mpss_probe,
    uint8_t *out_in_reset, int32_t *out_bootstage, bool *out_ready)
{
	if (fake_boot && mpss_probe >= 5U) {
		*out_in_reset = 1U;
		*out_bootstage = HAKIOS_BB_EXEC_PBL;
		*out_ready = false;
	} else if (fake_boot) {
		*out_in_reset = 0U;
		*out_bootstage = HAKIOS_BB_EXEC_AMSS;
		*out_ready = true;
	} else {
		*out_in_reset = 0U;
		*out_bootstage = HAKIOS_BB_EXEC_PBL;
		*out_ready = false;
	}
}

static inline void
bb_next_modem_ready_state(bool ready,
    uint8_t *out_in_reset, int32_t *out_bootstage, uint32_t *out_msg)
{
	*out_in_reset = ready ? 0U : 1U;
	*out_bootstage = ready ? HAKIOS_BB_EXEC_AMSS : HAKIOS_BB_EXEC_PBL;
	*out_msg = ready ? HAKIOS_BB_MSG_BB_ALIVE : HAKIOS_BB_MSG_BB_RESET;
}

static inline __attribute__((unused)) uint8_t
bb_qmux_peek_ctl_qsvc(const uint8_t *frame, uint32_t len)
{
	const uint32_t hdr = HAKIOS_BB_QMUX_HDR_LEN + HAKIOS_BB_CTL_HDR_LEN;
	if (frame == nullptr || len < hdr) {
		return 0xFFU;
	}
	uint16_t tlv_total = (uint16_t)((uint16_t)frame[10] | ((uint16_t)frame[11] << 8));
	uint32_t end = hdr + (uint32_t)tlv_total;
	if (end > len) {
		end = len;
	}
	uint32_t pos = hdr;
	while (pos + 3U <= end) {
		uint8_t t = frame[pos];
		uint16_t l = (uint16_t)((uint16_t)frame[pos + 1U] | ((uint16_t)frame[pos + 2U] << 8));
		if (pos + 3U + (uint32_t)l > end) {
			break;
		}
		if (t == 0x01U && l >= 1U) {
			return frame[pos + 3U];
		}
		pos += 3U + (uint32_t)l;
	}
	return 0xFFU;
}

static inline bool
bb_is_host_ctl_sync(const uint8_t *frame, uint32_t len)
{
	if (frame == nullptr || len < HAKIOS_BB_QMUX_HDR_LEN + HAKIOS_BB_CTL_HDR_LEN) {
		return false;
	}
	if (frame[0] != HAKIOS_BB_QMUX_IF_TYPE || frame[3] != 0x00U ||
	    frame[4] != HAKIOS_BB_SVC_CTL || frame[6] != HAKIOS_BB_CTL_FLAG_REQ) {
		return false;
	}
	uint16_t msg_id = (uint16_t)((uint16_t)frame[8] | ((uint16_t)frame[9] << 8));
	return msg_id == HAKIOS_BB_CTL_SYNC;
}

/*
 * Wave 6 DSDS VoLTE Anti-Tune-Away Guard (#655 / #657):
 *   Passively observes multi-slot QMI UIM (0x0047/0x0048/0x002F/0x0032) physical card
 *   presence and per-subscription QMI NAS SYS_INFO (0x004D/0x004E) service status (ZERO PII,
 *   zero LUN 5 writes, zero new boot-args).
 *   - Default policy (BB_DSDS_POL_AUTO_SINGLE_SIM = 1): after 2 agreeing multi-slot UIM
 *     reports confirm 1 physical SIM + 1 absent/error slot, arms boot-idle NAS 0x004B
 *     (8-byte LE TLV 0x14 ActiveSubs) strictly when active_call_depth == 0 to silence
 *     empty-slot 5G NR SA emergency camping & cross-RAT RF tune-away.
 *   - Automatically restores dual-SIM (0x03) if a second physical SIM is hot-inserted.
 *   - Runtime RW sysctl hw.nx789j_bb_dsds_policy (0..4) allows live A/B toggling.
 */
enum bb_dsds_policy {
	BB_DSDS_POL_OFF             = 0U,
	BB_DSDS_POL_AUTO_SINGLE_SIM = 1U,
	BB_DSDS_POL_FORCE_SUB0      = 2U,
	BB_DSDS_POL_FORCE_DUAL      = 3U,
	BB_DSDS_POL_AUTO_UNREG_SUB1 = 4U,
};

#define BB_DSDS_SRV_UNKNOWN         0xFFU
#define BB_DSDS_SRV_NONE            0U
#define BB_DSDS_SRV_LIMITED         1U
#define BB_DSDS_SRV_FULL            2U
#define BB_DSDS_UNREG_STREAK_THR    4U

struct bb_dsds_guard {
	uint8_t  policy;
	uint8_t  manual_mask;
	uint8_t  uim_present_mask;
	uint8_t  uim_absent_mask;
	uint8_t  uim_cand_present;
	uint8_t  uim_cand_absent;
	uint8_t  uim_agree_cnt;
	uint8_t  uim_confirmed;
	uint8_t  sub_srv[HAKIOS_BB_SIM_SLOTS];
	uint8_t  sub1_unreg_streak;
	uint8_t  applied_mask;
	uint8_t  desired_mask;
	uint32_t auto_4b_triggers;
	uint32_t call_defer_cnt;
	uint32_t sub1_emerg_obs;
};

static inline void
bb_dsds_init(bb_dsds_guard *g, uint8_t manual_boot_mask)
{
	if (g == nullptr) {
		return;
	}
	memset(g, 0, sizeof(*g));
	g->manual_mask = (manual_boot_mask <= 3U) ? manual_boot_mask : 3U;
	g->policy = (g->manual_mask == 0U)
	    ? (uint8_t)BB_DSDS_POL_AUTO_SINGLE_SIM
	    : (uint8_t)BB_DSDS_POL_OFF;
	g->applied_mask = g->manual_mask;
	g->desired_mask = g->manual_mask;
	g->sub_srv[0] = BB_DSDS_SRV_UNKNOWN;
	g->sub_srv[1] = BB_DSDS_SRV_UNKNOWN;
}

static inline void
bb_dsds_on_ssr(bb_dsds_guard *g)
{
	if (g == nullptr) {
		return;
	}
	g->uim_present_mask = 0U;
	g->uim_absent_mask = 0U;
	g->uim_cand_present = 0U;
	g->uim_cand_absent = 0U;
	g->uim_agree_cnt = 0U;
	g->uim_confirmed = 0U;
	g->sub_srv[0] = BB_DSDS_SRV_UNKNOWN;
	g->sub_srv[1] = BB_DSDS_SRV_UNKNOWN;
	g->sub1_unreg_streak = 0U;
	g->applied_mask = g->manual_mask;
	g->desired_mask = g->manual_mask;
}

static inline bool
bb_dsds_find_tlv(const uint8_t *tlvs, uint32_t tlv_len, uint8_t target_t,
    const uint8_t **val_out, uint16_t *len_out)
{
	if (tlvs == nullptr || val_out == nullptr || len_out == nullptr) {
		return false;
	}
	uint32_t pos = 0U;
	while (pos + 3U <= tlv_len) {
		uint8_t t = tlvs[pos];
		uint16_t l = (uint16_t)((uint16_t)tlvs[pos + 1U] | ((uint16_t)tlvs[pos + 2U] << 8));
		if (pos + 3U + (uint32_t)l > tlv_len) {
			return false;
		}
		if (t == target_t) {
			*val_out = tlvs + pos + 3U;
			*len_out = l;
			return true;
		}
		pos += 3U + (uint32_t)l;
	}
	return false;
}

static inline bool
bb_dsds_resp_result_ok(const uint8_t *tlvs, uint32_t tlv_len)
{
	const uint8_t *rv = nullptr;
	uint16_t rl = 0U;
	if (!bb_dsds_find_tlv(tlvs, tlv_len, 0x02U, &rv, &rl) || rl < 4U) {
		return false;
	}
	uint16_t res = (uint16_t)((uint16_t)rv[0] | ((uint16_t)rv[1] << 8));
	return res == 0U;
}

static inline void
bb_dsds_record_uim_sample(bb_dsds_guard *g, uint8_t pres, uint8_t abs_m)
{
	if (g == nullptr || (pres | abs_m) != 0x03U || (pres & abs_m) != 0U) {
		return;
	}
	if (g->uim_cand_present == pres && g->uim_cand_absent == abs_m) {
		if (g->uim_agree_cnt < 255U) {
			g->uim_agree_cnt++;
		}
	} else {
		g->uim_cand_present = pres;
		g->uim_cand_absent = abs_m;
		g->uim_agree_cnt = 1U;
	}
	if (g->uim_agree_cnt >= 2U) {
		g->uim_present_mask = pres;
		g->uim_absent_mask = abs_m;
		g->uim_confirmed = 1U;
	}
}

static inline bool
bb_dsds_parse_uim_slots_tlv(const uint8_t *v, uint16_t vl, uint8_t *pres_out, uint8_t *abs_out)
{
	if (v == nullptr || vl < 1U || pres_out == nullptr || abs_out == nullptr) {
		return false;
	}
	uint8_t nslots = v[0];
	if (nslots < 2U) {
		return false;
	}
	uint32_t off = 1U;
	uint8_t pres = 0U;
	uint8_t abs_m = 0U;
	for (uint8_t s = 0U; s < nslots && s < 4U; s++) {
		if (off + 10U > (uint32_t)vl) {
			return false;
		}
		uint32_t card_st = (uint32_t)v[off + 0U] | ((uint32_t)v[off + 1U] << 8) |
		    ((uint32_t)v[off + 2U] << 16) | ((uint32_t)v[off + 3U] << 24);
		uint8_t id_len = v[off + 9U];
		off += 10U;
		if (off + (uint32_t)id_len > (uint32_t)vl) {
			return false;
		}
		off += (uint32_t)id_len;
		if (s < HAKIOS_BB_SIM_SLOTS) {
			if (card_st == 2U) {
				pres |= (uint8_t)(1U << s);
			} else if (card_st == 1U || card_st == 3U) {
				abs_m |= (uint8_t)(1U << s);
			}
		}
	}
	if ((pres | abs_m) != 0x03U) {
		return false;
	}
	*pres_out = pres;
	*abs_out = abs_m;
	return true;
}

static inline bool
bb_dsds_parse_uim_cards_block(const uint8_t *v, uint16_t vl, uint32_t start_off, uint8_t ncards,
    uint8_t *pres_out, uint8_t *abs_out)
{
	if (v == nullptr || ncards < 2U || pres_out == nullptr || abs_out == nullptr) {
		return false;
	}
	uint32_t off = start_off;
	uint8_t pres = 0U;
	uint8_t abs_m = 0U;
	for (uint8_t c = 0U; c < ncards && c < 4U; c++) {
		if (off + 6U > (uint32_t)vl) {
			return false;
		}
		uint8_t cstate = v[off + 0U];
		uint8_t napps = v[off + 5U];
		off += 6U;
		for (uint8_t a = 0U; a < napps; a++) {
			if (off + 7U > (uint32_t)vl) {
				return false;
			}
			uint8_t aid_len = v[off + 6U];
			uint32_t step = 7U + (uint32_t)aid_len + 7U;
			if (off + step > (uint32_t)vl) {
				return false;
			}
			off += step;
		}
		if (c < HAKIOS_BB_SIM_SLOTS) {
			if (cstate == 1U) {
				pres |= (uint8_t)(1U << c);
			} else if (cstate == 0U || cstate == 2U) {
				abs_m |= (uint8_t)(1U << c);
			}
		}
	}
	if ((pres | abs_m) != 0x03U) {
		return false;
	}
	*pres_out = pres;
	*abs_out = abs_m;
	return true;
}

static inline bool
bb_uim_parse_sdu_pres(const uint8_t *sdu, uint32_t len,
    uint8_t *kind_out, bool *is_ind_out, uint8_t *pres_out, uint8_t *abs_out)
{
	if (sdu == nullptr || len < HAKIOS_BB_QMI_SDU_HDR_LEN ||
	    pres_out == nullptr || abs_out == nullptr) {
		return false;
	}
	uint8_t flags = sdu[0];
	uint16_t msg_id = (uint16_t)((uint16_t)sdu[3] | ((uint16_t)sdu[4] << 8));
	uint16_t tlv_len = (uint16_t)((uint16_t)sdu[5] | ((uint16_t)sdu[6] << 8));
	if (HAKIOS_BB_QMI_SDU_HDR_LEN + (uint32_t)tlv_len > len) {
		return false;
	}
	const uint8_t *tlvs = sdu + HAKIOS_BB_QMI_SDU_HDR_LEN;
	uint8_t pres = 0U, abs_m = 0U;
	uint8_t kind = 0U;
	bool is_ind = false;
	bool parsed = false;

	if ((flags == HAKIOS_BB_QMI_FLAG_RESP && msg_id == 0x0047U) ||
	    (flags == HAKIOS_BB_QMI_FLAG_IND && msg_id == 0x0048U)) {
		kind = 1U;
		is_ind = (flags == HAKIOS_BB_QMI_FLAG_IND);
		if (!is_ind && !bb_dsds_resp_result_ok(tlvs, tlv_len)) {
			return false;
		}
		const uint8_t *v = nullptr;
		uint16_t vl = 0U;
		if (bb_dsds_find_tlv(tlvs, tlv_len, 0x10U, &v, &vl)) {
			parsed = bb_dsds_parse_uim_slots_tlv(v, vl, &pres, &abs_m);
		}
	} else if ((flags == HAKIOS_BB_QMI_FLAG_RESP && msg_id == 0x002FU) ||
	    (flags == HAKIOS_BB_QMI_FLAG_IND && msg_id == 0x0032U)) {
		kind = 0U;
		is_ind = (flags == HAKIOS_BB_QMI_FLAG_IND);
		if (!is_ind && !bb_dsds_resp_result_ok(tlvs, tlv_len)) {
			return false;
		}
		const uint8_t *v = nullptr;
		uint16_t vl = 0U;
		uint8_t ext_t = is_ind ? 0x12U : 0x13U;
		if (bb_dsds_find_tlv(tlvs, tlv_len, ext_t, &v, &vl) && vl >= 3U) {
			uint32_t off = 1U + 2U * (uint32_t)v[0];
			if (off < (uint32_t)vl) {
				off += 1U + 2U * (uint32_t)v[off];
				if (off < (uint32_t)vl) {
					parsed = bb_dsds_parse_uim_cards_block(v, vl, off + 1U, v[off], &pres, &abs_m);
				}
			}
		}
		if (!parsed && bb_dsds_find_tlv(tlvs, tlv_len, 0x10U, &v, &vl) && vl >= 9U) {
			parsed = bb_dsds_parse_uim_cards_block(v, vl, 9U, v[8], &pres, &abs_m);
		}
	}
	if (!parsed) {
		return false;
	}
	if (kind_out != nullptr) {
		*kind_out = kind;
	}
	if (is_ind_out != nullptr) {
		*is_ind_out = is_ind;
	}
	*pres_out = pres;
	*abs_out = abs_m;
	return true;
}

static inline __attribute__((unused)) bool
bb_dsds_observe_uim_sdu(bb_dsds_guard *g, const uint8_t *sdu, uint32_t len)
{
	if (g == nullptr) {
		return false;
	}
	uint8_t pres = 0U, abs_m = 0U;
	if (!bb_uim_parse_sdu_pres(sdu, len, nullptr, nullptr, &pres, &abs_m)) {
		return false;
	}
	bb_dsds_record_uim_sample(g, pres, abs_m);
	return true;
}

/*
 * Wave-104c: Dual-SIM non-atomic physical tray-pull / re-insert UIM IND coalescer.
 *
 * A single physical dual-sided tray pull emits two UIM 0x0032/0x0048 indications <1 ms
 * apart (pres=0x02 then pres=0x00), causing CommCenter to persist default voice & data
 * onto Slot 2 (kTwo). Coalescing transient symmetric (0x03/0x00) -> partial (0x01/0x02)
 * indications over a bounded 120 ms window delivers a single atomic transition on tray
 * pull/re-insert while flushing genuine single-SIM changes unmodified upon deadline.
 */
#define BB_UIM_COAL_SLOTS      4U
#define BB_UIM_COAL_WINDOW_MS  120ULL

enum bb_uim_coal_action {
	BB_UIM_COAL_PASS = 0,
	BB_UIM_COAL_HELD = 1,
};

struct bb_uim_coal_slot {
	uint8_t  used;
	uint8_t  channel;
	uint8_t  cid;
	uint8_t  kind;          /* 0=CardStatus(0x002F/0x0032), 1=SlotsStatus(0x0047/0x0048) */
	uint8_t  last_pres;     /* 0xFF=unknown, else 0x00..0x03 */
	uint8_t  held_pres;
	uint32_t held_len;
	uint64_t held_deadline;
	uint8_t *held_data;
};

struct bb_uim_coalescer {
	bb_uim_coal_slot slots[BB_UIM_COAL_SLOTS];
	uint32_t         held_cnt;
	uint32_t         coalesced_cnt;
	uint32_t         flushed_cnt;
};

static inline void
bb_uim_coal_init(bb_uim_coalescer *c)
{
	if (c == nullptr) {
		return;
	}
	memset(c, 0, sizeof(*c));
	for (uint32_t i = 0U; i < BB_UIM_COAL_SLOTS; i++) {
		c->slots[i].last_pres = 0xFFU;
	}
}

static inline bb_uim_coal_slot *
bb_uim_coal_find_or_alloc(bb_uim_coalescer *c, uint8_t channel, uint8_t cid, uint8_t kind)
{
	if (c == nullptr) {
		return nullptr;
	}
	bb_uim_coal_slot *free_s = nullptr;
	bb_uim_coal_slot *idle_s = nullptr;
	for (uint32_t i = 0U; i < BB_UIM_COAL_SLOTS; i++) {
		bb_uim_coal_slot *s = &c->slots[i];
		if (s->used != 0U && s->channel == channel && s->cid == cid && s->kind == kind) {
			return s;
		}
		if (s->used == 0U && free_s == nullptr) {
			free_s = s;
		} else if (s->used != 0U && s->held_data == nullptr && idle_s == nullptr) {
			idle_s = s;
		}
	}
	bb_uim_coal_slot *dst = (free_s != nullptr) ? free_s : idle_s;
	if (dst == nullptr) {
		return nullptr;
	}
	memset(dst, 0, sizeof(*dst));
	dst->used = 1U;
	dst->channel = channel;
	dst->cid = cid;
	dst->kind = kind;
	dst->last_pres = 0xFFU;
	return dst;
}

static inline uint64_t
bb_uim_coal_earliest_deadline(const bb_uim_coalescer *c)
{
	uint64_t earliest = 0ULL;
	if (c == nullptr) {
		return 0ULL;
	}
	for (uint32_t i = 0U; i < BB_UIM_COAL_SLOTS; i++) {
		const bb_uim_coal_slot *s = &c->slots[i];
		if (s->used != 0U && s->held_data != nullptr && s->held_deadline != 0ULL) {
			if (earliest == 0ULL || s->held_deadline < earliest) {
				earliest = s->held_deadline;
			}
		}
	}
	return earliest;
}

static inline void
bb_uim_coal_observe_resp(bb_uim_coalescer *c, uint8_t channel, uint8_t cid,
    uint8_t kind, uint8_t pres, uint8_t **drop_data_out, uint32_t *drop_len_out)
{
	if (drop_data_out != nullptr) {
		*drop_data_out = nullptr;
	}
	if (drop_len_out != nullptr) {
		*drop_len_out = 0U;
	}
	if (c == nullptr || pres > 0x03U) {
		return;
	}
	bb_uim_coal_slot *s = bb_uim_coal_find_or_alloc(c, channel, cid, kind);
	if (s == nullptr) {
		return;
	}
	if (s->held_data != nullptr && (pres == 0x00U || pres == 0x03U)) {
		if (drop_data_out != nullptr) {
			*drop_data_out = s->held_data;
		}
		if (drop_len_out != nullptr) {
			*drop_len_out = s->held_len;
		}
		s->held_data = nullptr;
		s->held_len = 0U;
		s->held_deadline = 0ULL;
		c->coalesced_cnt++;
		s->last_pres = pres;
	} else if (s->held_data == nullptr) {
		s->last_pres = pres;
	}
}

static inline enum bb_uim_coal_action
bb_uim_coal_on_ind(bb_uim_coalescer *c, uint8_t channel, uint8_t cid,
    uint8_t kind, uint8_t pres, uint8_t *frame_data, uint32_t frame_len,
    uint64_t new_deadline, uint8_t **drop_data_out, uint32_t *drop_len_out,
    bool *arm_timer_out, uint64_t *arm_deadline_out)
{
	if (drop_data_out != nullptr) {
		*drop_data_out = nullptr;
	}
	if (drop_len_out != nullptr) {
		*drop_len_out = 0U;
	}
	if (arm_timer_out != nullptr) {
		*arm_timer_out = false;
	}
	if (arm_deadline_out != nullptr) {
		*arm_deadline_out = 0ULL;
	}
	if (c == nullptr || frame_data == nullptr || frame_len == 0U || pres > 0x03U) {
		return BB_UIM_COAL_PASS;
	}
	bb_uim_coal_slot *s = bb_uim_coal_find_or_alloc(c, channel, cid, kind);
	if (s == nullptr) {
		return BB_UIM_COAL_PASS;
	}
	bool symmetric_prev = (s->last_pres == 0x03U || s->last_pres == 0x00U);
	bool partial_new = (pres == 0x01U || pres == 0x02U);
	if (symmetric_prev && partial_new) {
		if (s->held_data != nullptr) {
			/* Keep original deadline so repeated partial updates never starve flush */
			if (drop_data_out != nullptr) {
				*drop_data_out = s->held_data;
			}
			if (drop_len_out != nullptr) {
				*drop_len_out = s->held_len;
			}
			s->held_data = frame_data;
			s->held_len = frame_len;
			s->held_pres = pres;
			return BB_UIM_COAL_HELD;
		}
		s->held_data = frame_data;
		s->held_len = frame_len;
		s->held_pres = pres;
		s->held_deadline = new_deadline;
		c->held_cnt++;
		uint64_t earliest = bb_uim_coal_earliest_deadline(c);
		if (arm_timer_out != nullptr && arm_deadline_out != nullptr && earliest != 0ULL) {
			*arm_timer_out = true;
			*arm_deadline_out = earliest;
		}
		return BB_UIM_COAL_HELD;
	}
	if (s->held_data != nullptr) {
		if (drop_data_out != nullptr) {
			*drop_data_out = s->held_data;
		}
		if (drop_len_out != nullptr) {
			*drop_len_out = s->held_len;
		}
		s->held_data = nullptr;
		s->held_len = 0U;
		s->held_deadline = 0ULL;
		c->coalesced_cnt++;
	}
	s->last_pres = pres;
	return BB_UIM_COAL_PASS;
}

static inline bool
bb_uim_coal_pop_expired(bb_uim_coalescer *c, uint64_t now,
    uint8_t *ch_out, uint8_t **data_out, uint32_t *len_out, uint64_t *next_deadline_out)
{
	if (data_out != nullptr) {
		*data_out = nullptr;
	}
	if (len_out != nullptr) {
		*len_out = 0U;
	}
	if (next_deadline_out != nullptr) {
		*next_deadline_out = 0ULL;
	}
	if (c == nullptr) {
		return false;
	}
	for (uint32_t i = 0U; i < BB_UIM_COAL_SLOTS; i++) {
		bb_uim_coal_slot *s = &c->slots[i];
		if (s->used != 0U && s->held_data != nullptr && now >= s->held_deadline) {
			if (ch_out != nullptr) {
				*ch_out = s->channel;
			}
			if (data_out != nullptr) {
				*data_out = s->held_data;
			}
			if (len_out != nullptr) {
				*len_out = s->held_len;
			}
			s->last_pres = s->held_pres;
			s->held_data = nullptr;
			s->held_len = 0U;
			s->held_deadline = 0ULL;
			c->flushed_cnt++;
			if (next_deadline_out != nullptr) {
				*next_deadline_out = bb_uim_coal_earliest_deadline(c);
			}
			return true;
		}
	}
	if (next_deadline_out != nullptr) {
		*next_deadline_out = bb_uim_coal_earliest_deadline(c);
	}
	return false;
}

static inline uint32_t
bb_uim_coal_reset_drain(bb_uim_coalescer *c, uint8_t **out_data, uint32_t *out_len, uint32_t cap)
{
	uint32_t n = 0U;
	if (c == nullptr) {
		return 0U;
	}
	for (uint32_t i = 0U; i < BB_UIM_COAL_SLOTS; i++) {
		bb_uim_coal_slot *s = &c->slots[i];
		if (s->held_data != nullptr && out_data != nullptr && out_len != nullptr && n < cap) {
			out_data[n] = s->held_data;
			out_len[n] = s->held_len;
			n++;
		}
		memset(s, 0, sizeof(*s));
		s->last_pres = 0xFFU;
	}
	return n;
}

static inline bool
bb_dsds_observe_nas_sdu(bb_dsds_guard *g, uint8_t sub, const uint8_t *sdu, uint32_t len)
{
	if (g == nullptr || sub >= HAKIOS_BB_SIM_SLOTS ||
	    sdu == nullptr || len < HAKIOS_BB_QMI_SDU_HDR_LEN) {
		return false;
	}
	uint8_t flags = sdu[0];
	uint16_t msg_id = (uint16_t)((uint16_t)sdu[3] | ((uint16_t)sdu[4] << 8));
	uint16_t tlv_len = (uint16_t)((uint16_t)sdu[5] | ((uint16_t)sdu[6] << 8));
	if (HAKIOS_BB_QMI_SDU_HDR_LEN + (uint32_t)tlv_len > len) {
		return false;
	}
	bool is_ind = false;
	if (flags == HAKIOS_BB_QMI_FLAG_RESP && msg_id == 0x004DU) {
		is_ind = false;
	} else if (flags == HAKIOS_BB_QMI_FLAG_IND && msg_id == 0x004EU) {
		is_ind = true;
	} else {
		return false;
	}
	const uint8_t *tlvs = sdu + HAKIOS_BB_QMI_SDU_HDR_LEN;
	if (!is_ind && !bb_dsds_resp_result_ok(tlvs, tlv_len)) {
		return false;
	}
	const uint8_t rat_tlvs[4] = { 0x12U, 0x13U, 0x14U, (uint8_t)(is_ind ? 0x4CU : 0x4AU) };
	uint8_t best = BB_DSDS_SRV_NONE;
	bool saw_any = false;
	for (uint32_t i = 0U; i < 4U; i++) {
		const uint8_t *v = nullptr;
		uint16_t vl = 0U;
		if (bb_dsds_find_tlv(tlvs, tlv_len, rat_tlvs[i], &v, &vl) && vl >= 1U) {
			saw_any = true;
			uint8_t raw = v[0];
			uint8_t norm = BB_DSDS_SRV_NONE;
			if (raw == 2U) {
				norm = BB_DSDS_SRV_FULL;
			} else if (raw == 1U || raw == 3U) {
				norm = BB_DSDS_SRV_LIMITED;
			}
			if (norm > best) {
				best = norm;
			}
		}
	}
	if (!saw_any) {
		return false;
	}
	g->sub_srv[sub] = best;
	if (sub == 0U && best != BB_DSDS_SRV_FULL) {
		/* Primary SIM dropped or switched away: clear stale sub1 streak so SIM2 can take over cleanly */
		g->sub1_unreg_streak = 0U;
	} else if (sub == 1U) {
		if (best == BB_DSDS_SRV_FULL) {
			g->sub1_unreg_streak = 0U;
		} else if (g->sub_srv[0] == BB_DSDS_SRV_FULL) {
			if (g->sub1_unreg_streak < 255U) {
				g->sub1_unreg_streak++;
			}
			g->sub1_emerg_obs++;
		}
	}
	return true;
}

static inline uint8_t
bb_dsds_compute_desired_mask(const bb_dsds_guard *g)
{
	if (g == nullptr) {
		return 0U;
	}
	if (g->manual_mask != 0U) {
		return g->manual_mask;
	}
	switch (g->policy) {
	case BB_DSDS_POL_OFF:
		return 0U;
	case BB_DSDS_POL_FORCE_SUB0:
		return 1U;
	case BB_DSDS_POL_FORCE_DUAL:
		return 3U;
	case BB_DSDS_POL_AUTO_SINGLE_SIM:
	case BB_DSDS_POL_AUTO_UNREG_SUB1:
		if (g->uim_confirmed == 0U) {
			return 0U;
		}
		if (g->uim_present_mask == 0x01U && g->uim_absent_mask == 0x02U) {
			return 1U;
		}
		if (g->uim_present_mask == 0x02U && g->uim_absent_mask == 0x01U) {
			return 2U;
		}
		if (g->uim_present_mask == 0x03U) {
			if (g->policy == BB_DSDS_POL_AUTO_UNREG_SUB1 &&
			    g->sub_srv[0] == BB_DSDS_SRV_FULL &&
			    g->sub_srv[1] != BB_DSDS_SRV_FULL &&
			    g->sub1_unreg_streak >= BB_DSDS_UNREG_STREAK_THR) {
				return 1U;
			}
			if (g->applied_mask == 1U || g->applied_mask == 2U) {
				return 3U;
			}
		}
		return 0U;
	default:
		return 0U;
	}
}

static inline bool
bb_dsds_sync_qmux(bb_dsds_guard *g, struct hakios_bb_qmux *q)
{
	if (g == nullptr || q == nullptr) {
		return false;
	}
	uint8_t want = bb_dsds_compute_desired_mask(g);
	g->desired_mask = want;
	if (want == 0U || want == g->applied_mask) {
		return false;
	}
	/* SM8750 MPSS QDB (#657): NEVER dispatch NAS 0x004B while a voice/VoLTE call is active */
	if (q->active_call_depth != 0U) {
		g->call_defer_cnt++;
		return false;
	}
	hakios_bb_qmux_set_active_subs(q, 0U);
	hakios_bb_qmux_set_active_subs(q, want);
	g->applied_mask = want;
	g->auto_4b_triggers++;
	return hakios_bb_qmux_has_pending_active_subs(q);
}

/*
 * Wave 7 zero-PII control-plane dark-wake observer:
 *   Passively counts incoming QMI VOICE ALL_CALL_STATUS_IND (0x002E) and WMS EVENT_REPORT_IND
 *   (0x0001) wakeups after >=5s QRTR RX silence, strictly inspecting (svc, flags, msg_id) and
 *   monotonic uptime ms (zero caller numbers, zero SMS content, zero PII).
 */
#define BB_WAKE_IDLE_GAP_MS 5000ULL

struct bb_wake_obs {
	uint64_t last_rx_ms;
	uint32_t voice_ind_cnt;
	uint32_t wms_ind_cnt;
	uint32_t dark_voice_wakes;
	uint32_t dark_voice_gap_max_ms;
};

static inline void
bb_wake_observe_rx(bb_wake_obs *w, uint8_t svc, uint8_t flags, uint16_t msg_id, uint64_t now_ms)
{
	if (w == nullptr || now_ms == 0ULL) {
		return;
	}
	uint64_t gap = (w->last_rx_ms != 0ULL && now_ms >= w->last_rx_ms) ? (now_ms - w->last_rx_ms) : 0ULL;
	w->last_rx_ms = now_ms;
	if (flags != HAKIOS_BB_QMI_FLAG_IND) {
		return;
	}
	if (svc == HAKIOS_BB_SVC_VOICE && msg_id == 0x002EU) {
		w->voice_ind_cnt++;
		if (gap >= BB_WAKE_IDLE_GAP_MS) {
			w->dark_voice_wakes++;
			uint32_t g32 = (gap > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (uint32_t)gap;
			if (g32 > w->dark_voice_gap_max_ms) {
				w->dark_voice_gap_max_ms = g32;
			}
		}
	} else if (svc == HAKIOS_BB_SVC_WMS && msg_id == 0x0001U) {
		w->wms_ind_cnt++;
	}
}

#ifdef HAKIOS_BB_HOST_LOGIC_ONLY
extern "C" void hakios_bb_test_dsds_init(bb_dsds_guard *g, uint8_t manual_boot_mask);
extern "C" void hakios_bb_test_dsds_on_ssr(bb_dsds_guard *g);
extern "C" bool hakios_bb_test_dsds_observe_uim(bb_dsds_guard *g, const uint8_t *sdu, uint32_t len);
extern "C" bool hakios_bb_test_dsds_observe_nas(bb_dsds_guard *g, uint8_t sub, const uint8_t *sdu, uint32_t len);
extern "C" bool hakios_bb_test_dsds_sync_qmux(bb_dsds_guard *g, struct hakios_bb_qmux *q);
extern "C" void hakios_bb_test_wake_observe_rx(bb_wake_obs *w, uint8_t svc, uint8_t flags,
    uint16_t msg_id, uint64_t now_ms);
extern "C" void hakios_bb_test_uim_coal_init(bb_uim_coalescer *c);
extern "C" bool hakios_bb_test_uim_parse_sdu_pres(const uint8_t *sdu, uint32_t len,
    uint8_t *kind_out, bool *is_ind_out, uint8_t *pres_out, uint8_t *abs_out);
extern "C" void hakios_bb_test_uim_coal_observe_resp(bb_uim_coalescer *c, uint8_t channel, uint8_t cid,
    uint8_t kind, uint8_t pres, uint8_t **drop_data_out, uint32_t *drop_len_out);
extern "C" int hakios_bb_test_uim_coal_on_ind(bb_uim_coalescer *c, uint8_t channel, uint8_t cid,
    uint8_t kind, uint8_t pres, uint8_t *frame_data, uint32_t frame_len,
    uint64_t new_deadline, uint8_t **drop_data_out, uint32_t *drop_len_out,
    bool *arm_timer_out, uint64_t *arm_deadline_out);
extern "C" bool hakios_bb_test_uim_coal_pop_expired(bb_uim_coalescer *c, uint64_t now,
    uint8_t *ch_out, uint8_t **data_out, uint32_t *len_out, uint64_t *next_deadline_out);
extern "C" uint32_t hakios_bb_test_uim_coal_reset_drain(bb_uim_coalescer *c,
    uint8_t **out_data, uint32_t *out_len, uint32_t cap);

extern "C" void
hakios_bb_test_uim_coal_init(bb_uim_coalescer *c)
{
	bb_uim_coal_init(c);
}

extern "C" bool
hakios_bb_test_uim_parse_sdu_pres(const uint8_t *sdu, uint32_t len,
    uint8_t *kind_out, bool *is_ind_out, uint8_t *pres_out, uint8_t *abs_out)
{
	return bb_uim_parse_sdu_pres(sdu, len, kind_out, is_ind_out, pres_out, abs_out);
}

extern "C" void
hakios_bb_test_uim_coal_observe_resp(bb_uim_coalescer *c, uint8_t channel, uint8_t cid,
    uint8_t kind, uint8_t pres, uint8_t **drop_data_out, uint32_t *drop_len_out)
{
	bb_uim_coal_observe_resp(c, channel, cid, kind, pres, drop_data_out, drop_len_out);
}

extern "C" int
hakios_bb_test_uim_coal_on_ind(bb_uim_coalescer *c, uint8_t channel, uint8_t cid,
    uint8_t kind, uint8_t pres, uint8_t *frame_data, uint32_t frame_len,
    uint64_t new_deadline, uint8_t **drop_data_out, uint32_t *drop_len_out,
    bool *arm_timer_out, uint64_t *arm_deadline_out)
{
	return (int)bb_uim_coal_on_ind(c, channel, cid, kind, pres, frame_data, frame_len,
	    new_deadline, drop_data_out, drop_len_out, arm_timer_out, arm_deadline_out);
}

extern "C" bool
hakios_bb_test_uim_coal_pop_expired(bb_uim_coalescer *c, uint64_t now,
    uint8_t *ch_out, uint8_t **data_out, uint32_t *len_out, uint64_t *next_deadline_out)
{
	return bb_uim_coal_pop_expired(c, now, ch_out, data_out, len_out, next_deadline_out);
}

extern "C" uint32_t
hakios_bb_test_uim_coal_reset_drain(bb_uim_coalescer *c,
    uint8_t **out_data, uint32_t *out_len, uint32_t cap)
{
	return bb_uim_coal_reset_drain(c, out_data, out_len, cap);
}

extern "C" void
hakios_bb_test_wake_observe_rx(bb_wake_obs *w, uint8_t svc, uint8_t flags,
    uint16_t msg_id, uint64_t now_ms)
{
	bb_wake_observe_rx(w, svc, flags, msg_id, now_ms);
}

extern "C" void
hakios_bb_test_dsds_init(bb_dsds_guard *g, uint8_t manual_boot_mask)
{
	bb_dsds_init(g, manual_boot_mask);
}

extern "C" void
hakios_bb_test_dsds_on_ssr(bb_dsds_guard *g)
{
	bb_dsds_on_ssr(g);
}

extern "C" bool
hakios_bb_test_dsds_observe_uim(bb_dsds_guard *g, const uint8_t *sdu, uint32_t len)
{
	return bb_dsds_observe_uim_sdu(g, sdu, len);
}

extern "C" bool
hakios_bb_test_dsds_observe_nas(bb_dsds_guard *g, uint8_t sub, const uint8_t *sdu, uint32_t len)
{
	return bb_dsds_observe_nas_sdu(g, sub, sdu, len);
}

extern "C" bool
hakios_bb_test_dsds_sync_qmux(bb_dsds_guard *g, struct hakios_bb_qmux *q)
{
	return bb_dsds_sync_qmux(g, q);
}
extern "C" bool hakios_bb_test_valid_io_len(uint64_t raw_len, uint32_t max_len, uint32_t *out_len);
extern "C" bool hakios_bb_test_tx_should_requeue(int rc, bb_tx_item *item, uint64_t now, uint64_t new_deadline);
extern "C" uint32_t hakios_bb_test_txq_requeue_front(bb_tx_item *txq, uint32_t *head, uint32_t *count,
    bb_tx_item *batch, uint32_t start, uint32_t ntx);
extern "C" void hakios_bb_test_initial_boot_state(bool fake_boot, uint32_t mpss_probe,
    uint8_t *out_in_reset, int32_t *out_bootstage, bool *out_ready);
extern "C" void hakios_bb_test_next_modem_ready_state(bool ready,
    uint8_t *out_in_reset, int32_t *out_bootstage, uint32_t *out_msg);
extern "C" uint8_t hakios_bb_test_qmux_peek_ctl_qsvc(const uint8_t *frame, uint32_t len);
extern "C" bool hakios_bb_test_is_host_ctl_sync(const uint8_t *frame, uint32_t len);
extern "C" void hakios_bb_test_recent_qmi_push(bb_recent_qmi_ring *ring, uint8_t dir, uint8_t svc,
    uint8_t cid, uint8_t flags, uint16_t msg_id, uint16_t qmi_err);
extern "C" uint32_t hakios_bb_test_recent_qmi_snapshot(const bb_recent_qmi_ring *ring,
    bb_recent_qmi_entry *out, uint32_t cap);

extern "C" bool
hakios_bb_test_valid_io_len(uint64_t raw_len, uint32_t max_len, uint32_t *out_len)
{
	return bb_valid_io_len(raw_len, max_len, out_len);
}

extern "C" bool
hakios_bb_test_tx_should_requeue(int rc, bb_tx_item *item, uint64_t now, uint64_t new_deadline)
{
	return bb_tx_should_requeue(rc, item, now, new_deadline);
}

extern "C" uint32_t
hakios_bb_test_txq_requeue_front(bb_tx_item *txq, uint32_t *head, uint32_t *count,
    bb_tx_item *batch, uint32_t start, uint32_t ntx)
{
	return bb_txq_requeue_front(txq, head, count, batch, start, ntx);
}

extern "C" void
hakios_bb_test_initial_boot_state(bool fake_boot, uint32_t mpss_probe,
    uint8_t *out_in_reset, int32_t *out_bootstage, bool *out_ready)
{
	bb_initial_boot_state(fake_boot, mpss_probe, out_in_reset, out_bootstage, out_ready);
}

extern "C" void
hakios_bb_test_next_modem_ready_state(bool ready,
    uint8_t *out_in_reset, int32_t *out_bootstage, uint32_t *out_msg)
{
	bb_next_modem_ready_state(ready, out_in_reset, out_bootstage, out_msg);
}

extern "C" uint8_t
hakios_bb_test_qmux_peek_ctl_qsvc(const uint8_t *frame, uint32_t len)
{
	return bb_qmux_peek_ctl_qsvc(frame, len);
}

extern "C" bool
hakios_bb_test_is_host_ctl_sync(const uint8_t *frame, uint32_t len)
{
	return bb_is_host_ctl_sync(frame, len);
}

extern "C" void
hakios_bb_test_recent_qmi_push(bb_recent_qmi_ring *ring, uint8_t dir, uint8_t svc,
    uint8_t cid, uint8_t flags, uint16_t msg_id, uint16_t qmi_err)
{
	bb_recent_qmi_push(ring, dir, svc, cid, flags, msg_id, qmi_err);
}

extern "C" uint32_t
hakios_bb_test_recent_qmi_snapshot(const bb_recent_qmi_ring *ring,
    bb_recent_qmi_entry *out, uint32_t cap)
{
	return bb_recent_qmi_snapshot(ring, out, cap);
}
#else /* !HAKIOS_BB_HOST_LOGIC_ONLY */

/* Forward declarations */
class AppleBaseband;
class AppleBasebandPCI;
class AppleBasebandPCIControl;
class AppleBasebandPCIInterface;
class AppleBasebandPCIMAVPDPManager;
class AppleIPAppender;

namespace {

struct bb_frame {
	uint32_t len;
	uint8_t *data;
};

struct bb_pending_read {
	OSAsyncReference64  ref;
	IOMemoryDescriptor *mem;
	uint32_t            max_len;
	void               *owner;
};

struct bb_channel_queue {
	bb_frame        frames[HAKIOS_BB_CH_QUEUE_CAP];
	uint32_t        head;
	uint32_t        count;
	bb_pending_read reads[HAKIOS_BB_CH_READS_CAP];
	uint32_t        reads_waiting;
	void           *owner;
	uint32_t        opens;
	uint32_t        frames_in;
	uint32_t        frames_out;
	uint32_t        frames_dropped;
};

struct bb_appender_state {
	bool               enabled;
	bool               lp_throttle_en;
	bool               lp_throttle_act;
	int32_t            link_quality;
	uint32_t           dormancy_interval;
	uint32_t           dormancy_param;
	uint32_t           flow_ids[HAKIOS_BB_MAX_FLOWS];
	uint32_t           pdp_blocked_mask;
	bool               filter_cb_set;
	OSAsyncReference64 filter_cb_ref;
};

/* Heap-allocated runtime context: zero footprint when bb=0, tiny kernel stack frames. */
struct hakios_bb_runtime {
	IOLock                       *lock;
	thread_call_t                 complete_call;
	thread_call_t                 uim_coal_call;
	struct hakios_bb_qmux         qmux;
	struct hakios_bb_sahara_state sahara;
	struct hakios_bb_ctrl_state   ctrl;
	bb_channel_queue              ch[HAKIOS_BB_CH_COUNT];
	bb_tx_item                    txq[HAKIOS_BB_TX_QUEUE_CAP];
	uint32_t                      tx_head;
	uint32_t                      tx_count;
	uint32_t                      tx_dropped;
	uint32_t                      tx_eagain_requeues;
	uint32_t                      del_eagain_requeues;
	bb_appender_state             appender;

	hakios_bb_qrtr_tx_fn          tx_fn;
	hakios_bb_qrtr_del_fn         del_fn;
	void                         *transport_ctx;
	hakios_bb_uim_prov_cb_fn      uim_prov_cb;
	void                         *uim_prov_ctx;

	bool                          fake_boot;
	bool                          modem_ready;
	bool                          pbl_image_sent;
	int32_t                       bootstage;
	bool                          published;

	/* Rate-limited first-connect / uncapped QMUX diagnostic counters (zero PII) */
	uint32_t                      log_bb_uc;
	uint32_t                      log_bb_ident;
	uint32_t                      log_ctrl_uc;
	uint32_t                      log_ctrl_open;
	uint32_t                      log_iface_uc_mask;
	uint32_t                      log_iface_open_mask;
	uint32_t                      stat_qmux1_tx;
	uint32_t                      stat_qmux1_rx;
	uint32_t                      stat_qmux2_tx;
	uint32_t                      stat_qmux2_rx;
	uint32_t                      stat_appender_uc;
	uint32_t                      stat_appender_calls;
	uint32_t                      log_qmi_err;
	uint32_t                      log_qmi_unsupp;
	uint32_t                      log_wms_err;
	uint32_t                      log_wms_probe;
	uint32_t                      log_qmi_ms;
	uint32_t                      log_ims_wms_ms;
	uint32_t                      log_nas_ims_pref;
	uint32_t                      log_nas_00a1_rsp;
	uint32_t                      log_nas_004b_tx;
	uint32_t                      log_nas_004b_rsp;
	uint32_t                      log_nas_dc_tx;
	uint32_t                      log_nas_dc_rsp;
	uint32_t                      log_drop;
	uint32_t                      log_dad_5561;
	uint32_t                      log_bb_reset;
	uint32_t                      log_pdp_block;
	uint32_t                      log_ctl_sync;
	uint64_t                      dedup_qmi_err[HAKIOS_BB_DEDUP_QMI_ERR_CAP];
	uint64_t                      dedup_qmi_unsupp[HAKIOS_BB_DEDUP_QMI_UNSUPP_CAP];
	uint64_t                      dedup_wms_probe[HAKIOS_BB_DEDUP_WMS_PROBE_CAP];
	uint64_t                      dedup_qmi_ms[HAKIOS_BB_DEDUP_QMI_MS_CAP];
	bb_recent_qmi_ring            recent_qmi;
	bb_dsds_guard                 dsds;
	bb_wake_obs                   wake_obs;
	bb_uim_coalescer              uim_coal;

	/* Owned service pointers (retained on publish) */
	AppleBaseband                *svc_bb;
	AppleBasebandPCI             *svc_pci;
	AppleBasebandPCIControl      *svc_ctrl;
	AppleBasebandPCIInterface    *svc_ifaces[HAKIOS_BB_CH_COUNT];
	AppleBasebandPCIMAVPDPManager *svc_pdp_mgr;
	AppleIPAppender              *svc_appender;
};

/* Caller-owned transient staging buffers allocated strictly outside g_bb->lock (D2-5). */
struct bb_qmux_host_stage {
	uint8_t host[2][HAKIOS_BB_FRAME_MAX];
	uint8_t modem[HAKIOS_BB_FRAME_MAX];
};

struct bb_qmux_rx_stage {
	uint8_t host[2][HAKIOS_BB_FRAME_MAX];
};

/* Pure POD globals (zero static C++ constructors/destructors). */
static hakios_bb_runtime *g_bb = nullptr;
static int g_bb_enabled_cached = -1;
static hakios_bb_wake_fn g_bb_tx_wake_cb = nullptr;
static void *g_bb_tx_wake_ctx = nullptr;

static inline uint64_t
bb_now_ms(void)
{
	uint64_t up = 0ULL, ns = 0ULL;
	clock_get_uptime(&up);
	absolutetime_to_nanoseconds(up, &ns);
	return ns / 1000000ULL;
}

/* Lockless TX wakeup hook (strictly invoked outside g_bb->lock). */
static inline void
bb_notify_tx_wake_unlocked(void)
{
	hakios_bb_wake_fn cb = __atomic_load_n(&g_bb_tx_wake_cb, __ATOMIC_ACQUIRE);
	if (cb != nullptr) {
		void *ctx = __atomic_load_n(&g_bb_tx_wake_ctx, __ATOMIC_ACQUIRE);
		cb(ctx);
	}
}

/* Forward-only subclass exposing protected static IOUserClient::sendAsyncResult64. */
class HakiosBBAsyncHelper : public IOUserClient
{
public:
	static IOReturn
	deliver(OSAsyncReference64 ref, IOReturn res, io_user_reference_t *args, UInt32 count)
	{
		return sendAsyncResult64(ref, res, args, count);
	}
};

static bool
bb_is_async(const IOExternalMethodArguments *args)
{
	return args != nullptr && args->asyncWakePort != MACH_PORT_NULL && args->asyncReference != nullptr;
}

static void
bb_copy_async_ref(OSAsyncReference64 dst, const IOExternalMethodArguments *args)
{
	memset(dst, 0, sizeof(OSAsyncReference64));
	if (args == nullptr || args->asyncReference == nullptr) {
		return;
	}
	uint32_t n = args->asyncReferenceCount;
	if (n > kOSAsyncRef64Count) {
		n = kOSAsyncRef64Count;
	}
	memcpy(dst, args->asyncReference, sizeof(io_user_reference_t) * n);
}

static void
bb_reply_async(const IOExternalMethodArguments *args, IOReturn res,
    uint32_t count, uint64_t a0 = 0ULL, uint64_t a1 = 0ULL)
{
	OSAsyncReference64 ref;
	bb_copy_async_ref(ref, args);
	if (count == 0U) {
		(void)HakiosBBAsyncHelper::deliver(ref, res, nullptr, 0U);
		return;
	}
	io_user_reference_t vals[2] = { a0, a1 };
	if (count > 2U) {
		count = 2U;
	}
	(void)HakiosBBAsyncHelper::deliver(ref, res, vals, count);
}

/* ---- Channel ring buffer helpers (D2-5: ZERO IOMallocData while holding g_bb->lock) ---- */

static bool
bb_ch_push_owned_locked(uint32_t ch_idx, uint8_t *buf, uint32_t len)
{
	if (g_bb == nullptr || ch_idx >= (uint32_t)HAKIOS_BB_CH_COUNT || buf == nullptr || len == 0U ||
	    len > HAKIOS_BB_IO_FRAME_MAX) {
		return false;
	}
	bb_channel_queue *ch = &g_bb->ch[ch_idx];
	if (ch->count >= HAKIOS_BB_CH_QUEUE_CAP) {
		ch->frames_dropped++;
		return false;
	}
	uint32_t tail = (ch->head + ch->count) % HAKIOS_BB_CH_QUEUE_CAP;
	ch->frames[tail].len = len;
	ch->frames[tail].data = buf;
	ch->count++;
	ch->frames_out++;

	IOLockWakeup(g_bb->lock, ch, false);
	if (ch->reads_waiting > 0U && g_bb->complete_call != nullptr) {
		thread_call_enter(g_bb->complete_call);
	}
	return true;
}

static void
bb_ch_push_unlocked(uint32_t ch_idx, const uint8_t *data, uint32_t len)
{
	if (g_bb == nullptr || g_bb->lock == nullptr || ch_idx >= (uint32_t)HAKIOS_BB_CH_COUNT ||
	    data == nullptr || len == 0U || len > HAKIOS_BB_IO_FRAME_MAX) {
		return;
	}
	uint8_t *copy = static_cast<uint8_t *>(IOMallocData(len));
	if (copy == nullptr) {
		IOLockLock(g_bb->lock);
		g_bb->ch[ch_idx].frames_dropped++;
		IOLockUnlock(g_bb->lock);
		return;
	}
	memcpy(copy, data, len);

	IOLockLock(g_bb->lock);
	bool pushed = bb_ch_push_owned_locked(ch_idx, copy, len);
	IOLockUnlock(g_bb->lock);

	if (!pushed) {
		IOFreeData(copy, len);
	}
}

static bb_frame
bb_ch_pop_locked(uint32_t ch_idx)
{
	bb_frame f = { 0U, nullptr };
	if (g_bb == nullptr || ch_idx >= (uint32_t)HAKIOS_BB_CH_COUNT) {
		return f;
	}
	bb_channel_queue *ch = &g_bb->ch[ch_idx];
	if (ch->count == 0U) {
		return f;
	}
	f = ch->frames[ch->head];
	ch->frames[ch->head].data = nullptr;
	ch->frames[ch->head].len = 0U;
	ch->head = (ch->head + 1U) % HAKIOS_BB_CH_QUEUE_CAP;
	ch->count--;
	return f;
}

static void
bb_ch_flush_locked(uint32_t ch_idx)
{
	if (g_bb == nullptr || ch_idx >= (uint32_t)HAKIOS_BB_CH_COUNT) {
		return;
	}
	bb_channel_queue *ch = &g_bb->ch[ch_idx];
	while (ch->count > 0U) {
		bb_frame f = bb_ch_pop_locked(ch_idx);
		if (f.data != nullptr) {
			IOFreeData(f.data, f.len);
		}
	}
}

static bool
bb_queue_tx_owned_locked(uint32_t local_port, uint32_t dst_node, uint32_t dst_port,
    uint8_t *buf, uint32_t len)
{
	if (g_bb == nullptr || buf == nullptr || len == 0U || len > HAKIOS_BB_IO_FRAME_MAX) {
		return false;
	}
	if (g_bb->tx_count >= HAKIOS_BB_TX_QUEUE_CAP) {
		g_bb->tx_dropped++;
		return false;
	}
	uint32_t tail = (g_bb->tx_head + g_bb->tx_count) % HAKIOS_BB_TX_QUEUE_CAP;
	g_bb->txq[tail].local_port = local_port;
	g_bb->txq[tail].dst_node = dst_node;
	g_bb->txq[tail].dst_port = dst_port;
	g_bb->txq[tail].len = len;
	g_bb->txq[tail].retries = 0U;
	g_bb->txq[tail].deadline_abstime = 0ULL;
	g_bb->txq[tail].data = buf;
	g_bb->tx_count++;
	return true;
}

static uint32_t
bb_qmux_to_ch(uint8_t qmux_ch)
{
	return (qmux_ch == 1U) ? (uint32_t)HAKIOS_BB_CH_QMUX2 : (uint32_t)HAKIOS_BB_CH_QMUX1;
}

/* ---- Asynchronous read completion (runs outside g_bb->lock) ---- */

static void
bb_finish_read(bb_pending_read *rd, IOReturn res, const uint8_t *data, uint32_t len)
{
	io_user_reference_t args[1] = { 0ULL };
	if (data != nullptr && rd->mem != nullptr) {
		uint32_t n = (len < rd->max_len) ? len : rd->max_len;
		args[0] = (io_user_reference_t)rd->mem->writeBytes(0, data, n);
		if (len > rd->max_len) {
			res = kIOReturnOverrun;
		}
	}
	if (rd->mem != nullptr) {
		rd->mem->complete();
		rd->mem->release();
		rd->mem = nullptr;
	}
	(void)HakiosBBAsyncHelper::deliver(rd->ref, res, args, 1U);
}

static void
bb_complete_reads_call(thread_call_param_t /*p0*/, thread_call_param_t /*p1*/)
{
	if (g_bb == nullptr || g_bb->lock == nullptr) {
		return;
	}
	for (;;) {
		bb_pending_read rd;
		bb_frame frame = { 0U, nullptr };
		bool found = false;

		IOLockLock(g_bb->lock);
		for (uint32_t c = 0U; c < (uint32_t)HAKIOS_BB_CH_COUNT && !found; c++) {
			bb_channel_queue *ch = &g_bb->ch[c];
			if (ch->reads_waiting == 0U || ch->count == 0U) {
				continue;
			}
			rd = ch->reads[0];
			ch->reads_waiting--;
			if (ch->reads_waiting > 0U) {
				memmove(&ch->reads[0], &ch->reads[1],
				    ch->reads_waiting * sizeof(ch->reads[0]));
			}
			frame = bb_ch_pop_locked(c);
			found = true;
		}
		IOLockUnlock(g_bb->lock);

		if (!found) {
			return;
		}
		bb_finish_read(&rd, kIOReturnSuccess, frame.data, frame.len);
		if (frame.data != nullptr) {
			IOFreeData(frame.data, frame.len);
		}
	}
}

static void
bb_uim_coal_flush_call(thread_call_param_t /*p0*/, thread_call_param_t /*p1*/)
{
	if (g_bb == nullptr || g_bb->lock == nullptr) {
		return;
	}
	uint64_t now = 0ULL;
	clock_get_uptime(&now);

	uint8_t *drop_bufs[BB_UIM_COAL_SLOTS];
	uint32_t drop_lens[BB_UIM_COAL_SLOTS];
	uint32_t ndrop = 0U;
	uint64_t next_deadline = 0ULL;
	uint32_t flushed_q1 = 0U;
	uint32_t flushed_q2 = 0U;

	IOLockLock(g_bb->lock);
	for (uint32_t round = 0U; round < BB_UIM_COAL_SLOTS; round++) {
		uint8_t qch = 0U;
		uint8_t *data = nullptr;
		uint32_t len = 0U;
		if (!bb_uim_coal_pop_expired(&g_bb->uim_coal, now, &qch, &data, &len, &next_deadline)) {
			break;
		}
		uint32_t ch_idx = bb_qmux_to_ch(qch);
		if (bb_ch_push_owned_locked(ch_idx, data, len)) {
			if (ch_idx == (uint32_t)HAKIOS_BB_CH_QMUX1) {
				flushed_q1++;
			} else if (ch_idx == (uint32_t)HAKIOS_BB_CH_QMUX2) {
				flushed_q2++;
			}
		} else if (ndrop < BB_UIM_COAL_SLOTS) {
			drop_bufs[ndrop] = data;
			drop_lens[ndrop] = len;
			ndrop++;
		}
	}
	IOLockUnlock(g_bb->lock);

	for (uint32_t i = 0U; i < ndrop; i++) {
		if (drop_bufs[i] != nullptr) {
			IOFreeData(drop_bufs[i], drop_lens[i]);
		}
	}
	if (flushed_q1 > 0U) {
		(void)__atomic_fetch_add(&g_bb->stat_qmux1_rx, flushed_q1, __ATOMIC_RELAXED);
	}
	if (flushed_q2 > 0U) {
		(void)__atomic_fetch_add(&g_bb->stat_qmux2_rx, flushed_q2, __ATOMIC_RELAXED);
	}
	if (next_deadline != 0ULL && g_bb->uim_coal_call != nullptr) {
		thread_call_enter_delayed(g_bb->uim_coal_call, next_deadline);
	}
}

static void
bb_abort_channel_reads(uint32_t ch_idx, void *owner, IOReturn res)
{
	if (g_bb == nullptr || g_bb->lock == nullptr || ch_idx >= (uint32_t)HAKIOS_BB_CH_COUNT) {
		return;
	}
	bb_pending_read ended[HAKIOS_BB_CH_READS_CAP];
	uint32_t n = 0U;

	IOLockLock(g_bb->lock);
	bb_channel_queue *ch = &g_bb->ch[ch_idx];
	for (uint32_t i = 0U; i < ch->reads_waiting;) {
		if (owner == nullptr || ch->reads[i].owner == owner) {
			ended[n++] = ch->reads[i];
			ch->reads_waiting--;
			if (i < ch->reads_waiting) {
				memmove(&ch->reads[i], &ch->reads[i + 1U],
				    (ch->reads_waiting - i) * sizeof(ch->reads[0]));
			}
		} else {
			i++;
		}
	}
	IOLockWakeup(g_bb->lock, ch, false);
	IOLockUnlock(g_bb->lock);

	for (uint32_t i = 0U; i < n; i++) {
		bb_finish_read(&ended[i], res, nullptr, 0U);
	}
}

/* ---- User memory copy helper (runs outside g_bb->lock) ---- */

static uint8_t *
bb_copy_from_user(task_t task, mach_vm_address_t addr, uint32_t len)
{
	if (len == 0U || len > HAKIOS_BB_IO_FRAME_MAX) {
		return nullptr;
	}
	IOMemoryDescriptor *mem = IOMemoryDescriptor::withAddressRange(addr, len, kIODirectionOut, task);
	uint8_t *buf = static_cast<uint8_t *>(IOMallocData(len));
	bool ok = (mem != nullptr && buf != nullptr && mem->prepare() == kIOReturnSuccess);
	if (ok) {
		ok = (mem->readBytes(0, buf, len) == len);
		mem->complete();
	}
	OSSafeReleaseNULL(mem);
	if (!ok && buf != nullptr) {
		IOFreeData(buf, len);
		buf = nullptr;
	}
	return buf;
}

static IOReturn
bb_zero_struct_out(IOExternalMethodArguments *args)
{
	if (args->structureOutput != nullptr && args->structureOutputSize > 0U) {
		bzero(args->structureOutput, args->structureOutputSize);
	}
	if (args->structureOutputDescriptor != nullptr) {
		IOMemoryDescriptor *mem = args->structureOutputDescriptor;
		uint64_t raw_len = (uint64_t)mem->getLength();
		uint32_t len = 0U;
		if (bb_valid_io_len(raw_len, HAKIOS_BB_FRAME_MAX, &len)) {
			uint8_t *z = static_cast<uint8_t *>(IOMallocData(len));
			if (z == nullptr) {
				return kIOReturnNoMemory;
			}
			bzero(z, len);
			IOReturn ret = mem->prepare();
			if (ret == kIOReturnSuccess) {
				mem->writeBytes(0, z, len);
				mem->complete();
				args->structureOutputDescriptorSize = len;
			}
			IOFreeData(z, len);
			return ret;
		}
		if (raw_len > (uint64_t)HAKIOS_BB_FRAME_MAX) {
			return kIOReturnBadArgument;
		}
		args->structureOutputDescriptorSize = 0U;
	}
	return kIOReturnSuccess;
}

template <class Client>
static IOReturn
bb_open_client(IOService *service, task_t task, void *security, UInt32 type,
    OSDictionary *props, IOUserClient **out)
{
	if (out == nullptr) {
		return kIOReturnBadArgument;
	}
	*out = nullptr;
	Client *client = OSTypeAlloc(Client);
	if (client == nullptr) {
		return kIOReturnNoMemory;
	}
	if (!client->initWithTask(task, security, type, props) || !client->attach(service)) {
		client->release();
		return kIOReturnError;
	}
	if (!client->start(service)) {
		client->detach(service);
		client->release();
		return kIOReturnError;
	}
	*out = client;
	return kIOReturnSuccess;
}

/* Declared here; defined after AppleBasebandPCIControl. */
static void bb_publish_bootstage(int32_t stage, bool notify);

struct bb_write_outcome {
	int32_t                  new_stage;
	hakios_bb_uim_prov_cb_fn uim_cb;
	void                    *uim_ctx;
	uint8_t                  uim_slot;
	uint8_t                  uim_session;
};

/* ---- Rate-limited privacy-safe diagnostic helpers (zero payload/PII) ---- */

static void
bb_copy_proc_name(char *buf, size_t cap)
{
	if (buf == nullptr || cap == 0U) {
		return;
	}
	buf[0] = '?';
	if (cap > 1U) {
		buf[1] = '\0';
	}
	proc_selfname(buf, (int)cap);
	buf[cap - 1U] = '\0';
}

static void
bb_qmux_peek_hdr(const uint8_t *frame, uint32_t len, uint8_t *out_svc, uint16_t *out_msgid)
{
	*out_svc = 0xFFU;
	*out_msgid = 0xFFFFU;
	if (frame == nullptr || len < HAKIOS_BB_QMUX_HDR_LEN) {
		return;
	}
	uint8_t svc = frame[4];
	*out_svc = svc;
	if (svc == HAKIOS_BB_SVC_CTL) {
		if (len >= HAKIOS_BB_QMUX_HDR_LEN + 4U) {
			*out_msgid = (uint16_t)((uint16_t)frame[8] | ((uint16_t)frame[9] << 8));
		}
	} else {
		if (len >= HAKIOS_BB_QMUX_HDR_LEN + 5U) {
			*out_msgid = (uint16_t)((uint16_t)frame[9] | ((uint16_t)frame[10] << 8));
		}
	}
}

static void
bb_log_qmux_event(const struct hakios_bb_qmux_result &r)
{
	if (g_bb == nullptr) {
		return;
	}
	if (r.evt_has_err != 0U) {
		if (r.service == HAKIOS_BB_SVC_WMS) {
			uint32_t wdom = 0U, wp1 = 0U, wfmt = 0xFFU;
			if (hakios_bb_qmux_wms_err_is_benign_probe(r.evt_msg_id, r.evt_qmi_err, r.evt_local_err)) {
				uint64_t pkey = ((uint64_t)r.evt_msg_id << 16) | (uint64_t)r.evt_qmi_err;
				if (bb_log_dedup_try(g_bb->dedup_wms_probe, HAKIOS_BB_DEDUP_WMS_PROBE_CAP, pkey) &&
				    __atomic_fetch_add(&g_bb->log_wms_probe, 1U, __ATOMIC_RELAXED) < 4U) {
					IOLog("HakiosBaseband: wms probe cid=%u msg=0x%04x err=0x%04x (expected)\n",
					    (unsigned)r.cid, (unsigned)r.evt_msg_id, (unsigned)r.evt_qmi_err);
				}
			} else if (hakios_bb_qmux_wms_err_is_pre_ims_defer(r.evt_msg_id, r.evt_qmi_err,
			    r.evt_local_err, &wdom, &wp1, &wfmt)) {
				uint64_t dkey = ((uint64_t)r.evt_msg_id << 16) | (uint64_t)r.evt_qmi_err;
				if (bb_log_dedup_try(g_bb->dedup_wms_probe, HAKIOS_BB_DEDUP_WMS_PROBE_CAP, dkey)) {
					uint32_t wft = 0xFFU, wfc = 0xFFU;
					hakios_bb_qmux_wms_last_diag(&wft, &wfc, nullptr, nullptr);
					IOLog("HakiosBaseband: wms defer cid=%u msg=0x%04x err=0x%04x ft=%u fc=%u dom=%u p1=0 fmt=%u (pre-ims-temp)\n",
					    (unsigned)r.cid, (unsigned)r.evt_msg_id, (unsigned)r.evt_qmi_err,
					    (unsigned)wft, (unsigned)wfc, (unsigned)wdom, (unsigned)wfmt);
				}
			} else if (__atomic_fetch_add(&g_bb->log_wms_err, 1U, __ATOMIC_RELAXED) < 16U) {
				uint32_t wft = 0xFFU, wfc = 0xFFU, wrp = 0U, wtp = 0U;
				hakios_bb_qmux_wms_last_diag(&wft, &wfc, &wrp, &wtp);
				IOLog("HakiosBaseband: wms err cid=%u msg=0x%04x err=0x%04x local=%u dom=%u p1=%u fmt=%u ft=%u fc=%u rp=%u tp=%u\n",
				    (unsigned)r.cid, (unsigned)r.evt_msg_id, (unsigned)r.evt_qmi_err,
				    (unsigned)r.evt_local_err, (unsigned)wdom, (unsigned)wp1, (unsigned)wfmt,
				    (unsigned)wft, (unsigned)wfc, (unsigned)wrp, (unsigned)wtp);
			}
		} else if (r.evt_qmi_err == HAKIOS_BB_QMI_ERR_NOT_SUPPORTED) {
			/* Wave 24: local Apple-private NOT_SUPPORTED is already counted in local_handled; only log unexpected modem-side unsupp */
			if (r.evt_local_err == 0U) {
				uint64_t ukey = ((uint64_t)r.service << 24) | ((uint64_t)r.evt_msg_id << 8);
				if (bb_log_dedup_try(g_bb->dedup_qmi_unsupp, HAKIOS_BB_DEDUP_QMI_UNSUPP_CAP, ukey) &&
				    __atomic_fetch_add(&g_bb->log_qmi_unsupp, 1U, __ATOMIC_RELAXED) < 4U) {
					IOLog("HakiosBaseband: qmi unsupp svc=0x%02x cid=%u msg=0x%04x local=%u\n",
					    (unsigned)r.service, (unsigned)r.cid, (unsigned)r.evt_msg_id,
					    (unsigned)r.evt_local_err);
				}
			}
		} else if (!hakios_bb_qmux_qmi_err_is_benign_probe(r.service, r.evt_msg_id, r.evt_qmi_err) &&
		    r.evt_ms_kind != (uint8_t)HAKIOS_BB_MS_WDS_START_NET &&
		    r.evt_ms_kind != (uint8_t)HAKIOS_BB_MS_WDS_BIND_MUX) {
			uint64_t ekey = ((uint64_t)r.service << 32) | ((uint64_t)r.evt_msg_id << 16) |
			    (uint64_t)r.evt_qmi_err;
			if (bb_log_dedup_try(g_bb->dedup_qmi_err, HAKIOS_BB_DEDUP_QMI_ERR_CAP, ekey) &&
			    __atomic_fetch_add(&g_bb->log_qmi_err, 1U, __ATOMIC_RELAXED) < 4U) {
				IOLog("HakiosBaseband: qmi err svc=0x%02x msg=0x%04x err=0x%04x\n",
				    (unsigned)r.service, (unsigned)r.evt_msg_id, (unsigned)r.evt_qmi_err);
			}
		}
	}
	if (r.evt_ms_kind == (uint8_t)HAKIOS_BB_MS_NAS_00A1_RSP) {
		if (__atomic_fetch_add(&g_bb->log_nas_00a1_rsp, 1U, __ATOMIC_RELAXED) < 32U) {
			IOLog("HakiosBaseband: nas_00a1_rsp err=0x%04x cid=%u fl=0x%x\n",
			    (unsigned)r.evt_qmi_err, (unsigned)r.evt_ms_b, (unsigned)r.evt_ms_a);
		}
	} else if (r.evt_ms_kind == (uint8_t)HAKIOS_BB_MS_NAS_004B_RSP) {
		if (__atomic_fetch_add(&g_bb->log_nas_004b_rsp, 1U, __ATOMIC_RELAXED) < 16U) {
			IOLog("HakiosBaseband: nas_004b_rsp err=0x%04x mask=0x%x\n",
			    (unsigned)r.evt_qmi_err, (unsigned)r.evt_ms_a);
		}
	} else if (r.evt_ms_kind == (uint8_t)HAKIOS_BB_MS_NAS_DC_RSP) {
		if (__atomic_fetch_add(&g_bb->log_nas_dc_rsp, 1U, __ATOMIC_RELAXED) < 16U) {
			IOLog("HakiosBaseband: nas_dc_rsp sub=%u err=0x%04x st=%u\n",
			    (unsigned)r.evt_ms_a, (unsigned)r.evt_qmi_err, (unsigned)r.evt_ms_b);
		}
	} else if (r.evt_ms_kind == (uint8_t)HAKIOS_BB_MS_NAS_IMS_PREF) {
		/* Wave 25: routine passthrough (synth=0) is tracked in hw.nx789j_bb_qmi_stats; log only synthetic overrides */
		if (((r.evt_ms_b >> 7) & 1U) != 0U) {
			uint64_t pkey = ((uint64_t)r.evt_ms_kind << 32) | ((uint64_t)r.evt_msg_id << 16) |
			    ((uint64_t)r.evt_ms_a << 8) | (uint64_t)r.evt_ms_b;
			if (bb_log_dedup_try(g_bb->dedup_qmi_ms, HAKIOS_BB_DEDUP_QMI_MS_CAP, pkey) &&
			    __atomic_fetch_add(&g_bb->log_nas_ims_pref, 1U, __ATOMIC_RELAXED) < 8U) {
				IOLog("HakiosBaseband: nas-ims-pref msg=0x%04x sys=0x%02x mask=0x%02x synth=%u\n",
				    (unsigned)r.evt_msg_id, (unsigned)r.evt_ms_a,
				    (unsigned)(r.evt_ms_b & 0x7FU), (unsigned)((r.evt_ms_b >> 7) & 1U));
			}
		}
	} else if (r.evt_ms_kind == (uint8_t)HAKIOS_BB_MS_NAS_IMS_CTL ||
	    r.evt_ms_kind == (uint8_t)HAKIOS_BB_MS_WMS_RAW_SEND) {
		/* Wave 26: skip routine WMS tlv13=0 and tlv13=255 (omitted->auto-injected 0, counted in wms i13=); log explicit non-zero */
		if (r.evt_ms_kind == (uint8_t)HAKIOS_BB_MS_NAS_IMS_CTL ||
		    (r.evt_ms_a != 0U && r.evt_ms_a != 0xFFU)) {
			uint64_t ikey = ((uint64_t)r.evt_ms_kind << 32) | ((uint64_t)r.evt_msg_id << 16) |
			    ((uint64_t)r.evt_ms_a << 8) | (uint64_t)r.evt_ms_b;
			if (bb_log_dedup_try(g_bb->dedup_qmi_ms, HAKIOS_BB_DEDUP_QMI_MS_CAP, ikey) &&
			    __atomic_fetch_add(&g_bb->log_ims_wms_ms, 1U, __ATOMIC_RELAXED) < 8U) {
				if (r.evt_ms_kind == (uint8_t)HAKIOS_BB_MS_NAS_IMS_CTL) {
					IOLog("HakiosBaseband: ms nas_ims msg=0x%04x cid=%u act=%u\n",
					    (unsigned)r.evt_msg_id, (unsigned)r.evt_ms_b, (unsigned)r.evt_ms_a);
				} else {
					IOLog("HakiosBaseband: ms wms_send cid=%u tlv13=%u\n",
					    (unsigned)r.evt_ms_b, (unsigned)r.evt_ms_a);
				}
			}
		}
	} else if (r.evt_ms_kind != (uint8_t)HAKIOS_BB_MS_NONE) {
		bool emit_ms = true;
		if (r.evt_ms_kind == (uint8_t)HAKIOS_BB_MS_BSP_ACT_IND) {
			/* Routine dual-slot id=0x3/0x3 is tracked in hw.nx789j_bb_qmi_stats; keep COM6 silent */
			emit_ms = false;
		} else if (r.evt_ms_kind == (uint8_t)HAKIOS_BB_MS_WDS_BIND_MUX ||
		    r.evt_ms_kind == (uint8_t)HAKIOS_BB_MS_WDS_START_NET) {
			/* Routine wds_a2/wds_20 err=0x0 is already reported by mpss-ipa pdp_ipN -> UP; only log failures */
			emit_ms = (r.evt_qmi_err != 0U);
		} else if (r.evt_ms_kind == (uint8_t)HAKIOS_BB_MS_DMS_SET_OP_MODE) {
			/* mode=0 ONLINE is already logged by mpss-m1 passive DMS op_mode; log non-ONLINE transitions */
			emit_ms = (r.evt_ms_a != 0U);
		}
		if (emit_ms) {
			uint64_t mkey = ((uint64_t)r.evt_ms_kind << 32) | ((uint64_t)r.evt_ms_a << 24) |
			    ((uint64_t)r.evt_ms_b << 16) | (uint64_t)r.evt_qmi_err;
			bool allow_ms = (r.evt_qmi_err != 0U) ||
			    bb_log_dedup_try(g_bb->dedup_qmi_ms, HAKIOS_BB_DEDUP_QMI_MS_CAP, mkey);
			if (allow_ms && __atomic_fetch_add(&g_bb->log_qmi_ms, 1U, __ATOMIC_RELAXED) < 12U) {
				switch (r.evt_ms_kind) {
				case HAKIOS_BB_MS_WDS_BIND_MUX:
					IOLog("HakiosBaseband: ms wds_a2 mux=%u err=0x%x\n",
					    (unsigned)r.evt_ms_a, (unsigned)r.evt_qmi_err);
					break;
				case HAKIOS_BB_MS_WDS_START_NET:
					IOLog("HakiosBaseband: ms wds_20 mux=%u ip=%u err=0x%x\n",
					    (unsigned)r.evt_ms_a, (unsigned)r.evt_ms_b, (unsigned)r.evt_qmi_err);
					break;
				case HAKIOS_BB_MS_BSP_ACT_IND:
					IOLog("HakiosBaseband: ms bsp_b00c id=0x%x/0x%x\n",
					    (unsigned)r.evt_ms_a, (unsigned)r.evt_ms_b);
					break;
				case HAKIOS_BB_MS_DMS_SET_OP_MODE:
					IOLog("HakiosBaseband: ms dms_op mode=%u\n", (unsigned)r.evt_ms_a);
					break;
				default:
					break;
				}
			}
		}
	}
}

/* ---- Host channel write dispatcher (D2-5: runs unlocked; all IOMallocData outside g_bb->lock) ---- */

static IOReturn
bb_host_write_dispatch(uint32_t ch_idx, const uint8_t *data, uint32_t len, bb_write_outcome *out)
{
	*out = { HAKIOS_BB_EXEC_INVALID, nullptr, nullptr, 0U, 0U };

	if (ch_idx == (uint32_t)HAKIOS_BB_CH_QMUX1 || ch_idx == (uint32_t)HAKIOS_BB_CH_QMUX2) {
		bb_qmux_host_stage *stage = static_cast<bb_qmux_host_stage *>(IOMallocData(sizeof(*stage)));
		if (stage == nullptr) {
			return kIOReturnNoMemory;
		}
		uint32_t qch = (ch_idx == (uint32_t)HAKIOS_BB_CH_QMUX2) ? 1U : 0U;
		bool host_ctl_sync = bb_is_host_ctl_sync(data, len);

		IOLockLock(g_bb->lock);
		g_bb->ch[ch_idx].frames_in++;
		struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&g_bb->qmux, qch,
		    data, len,
		    stage->host[0], stage->host[1], HAKIOS_BB_FRAME_MAX,
		    stage->modem, HAKIOS_BB_FRAME_MAX);
		if (host_ctl_sync && r.action == HAKIOS_BB_ACT_TO_HOST) {
			g_bb->appender.pdp_blocked_mask = 0U;
		}
		if ((r.action == HAKIOS_BB_ACT_TO_MODEM || r.action == HAKIOS_BB_ACT_TO_HOST) &&
		    len >= 11U && data[4] != HAKIOS_BB_SVC_CTL) {
			uint8_t rdir = (r.action == HAKIOS_BB_ACT_TO_MODEM) ? 0U : 2U;
			uint16_t rmsg = (uint16_t)((uint16_t)data[9] | ((uint16_t)data[10] << 8));
			uint16_t rerr = 0U;
			if (rdir == 2U && r.host_count > 0U && r.host_len[0] >= 20U &&
			    stage->host[0][13] == 0x02U && stage->host[0][14] == 0x04U &&
			    stage->host[0][15] == 0x00U) {
				rerr = (uint16_t)((uint16_t)stage->host[0][18] |
				    ((uint16_t)stage->host[0][19] << 8));
			}
			bb_recent_qmi_push(&g_bb->recent_qmi, rdir, data[4], data[5], data[6], rmsg, rerr);
		}
		if (r.uim_prov_fired != 0U && g_bb->uim_prov_cb != nullptr) {
			out->uim_cb = g_bb->uim_prov_cb;
			out->uim_ctx = g_bb->uim_prov_ctx;
			out->uim_slot = r.uim_prov_slot;
			out->uim_session = r.uim_prov_session;
		}
		uint32_t tmp_rel_port = 0U;
		bool has_pending_del = (hakios_bb_qmux_peek_releases(&g_bb->qmux, &tmp_rel_port, 1U) > 0U);
		bool dsds_4b_wake = bb_dsds_sync_qmux(&g_bb->dsds, &g_bb->qmux) ||
		    hakios_bb_qmux_has_pending_active_subs(&g_bb->qmux) ||
		    hakios_bb_qmux_has_pending_nas_dc(&g_bb->qmux);
		IOLockUnlock(g_bb->lock);

		uint8_t *hbufs[2] = { nullptr, nullptr };
		uint32_t hlens[2] = { 0U, 0U };
		uint32_t hchs[2] = { 0U, 0U };
		uint32_t nhost = 0U;
		uint8_t *mbuf = nullptr;
		bool want_modem = false;

		if (r.action == HAKIOS_BB_ACT_TO_HOST) {
			for (uint32_t i = 0U; i < r.host_count && i < 2U; i++) {
				if (r.host_len[i] > 0U && r.host_len[i] <= HAKIOS_BB_FRAME_MAX) {
					hchs[nhost] = bb_qmux_to_ch(r.host_ch[i]);
					hlens[nhost] = r.host_len[i];
					hbufs[nhost] = static_cast<uint8_t *>(IOMallocData(hlens[nhost]));
					if (hbufs[nhost] != nullptr) {
						memcpy(hbufs[nhost], stage->host[i], hlens[nhost]);
					}
					nhost++;
				}
			}
		} else if (r.action == HAKIOS_BB_ACT_TO_MODEM &&
		    r.modem_len > 0U && r.modem_len <= HAKIOS_BB_FRAME_MAX) {
			want_modem = true;
			mbuf = static_cast<uint8_t *>(IOMallocData(r.modem_len));
			if (mbuf != nullptr) {
				memcpy(mbuf, stage->modem, r.modem_len);
			}
		}
		IOFreeData(stage, sizeof(*stage));

		bool queued_modem = false;
		if (nhost > 0U || want_modem) {
			IOLockLock(g_bb->lock);
			for (uint32_t i = 0U; i < nhost; i++) {
				if (hbufs[i] == nullptr) {
					if (hchs[i] < (uint32_t)HAKIOS_BB_CH_COUNT) {
						g_bb->ch[hchs[i]].frames_dropped++;
					}
					continue;
				}
				if (bb_ch_push_owned_locked(hchs[i], hbufs[i], hlens[i])) {
					hbufs[i] = nullptr;
				}
			}
			if (want_modem) {
				if (mbuf == nullptr) {
					g_bb->tx_dropped++;
				} else if (bb_queue_tx_owned_locked(r.local_port, r.node, r.port,
				    mbuf, r.modem_len)) {
					mbuf = nullptr;
					queued_modem = true;
				}
			}
			IOLockUnlock(g_bb->lock);

			for (uint32_t i = 0U; i < nhost; i++) {
				if (hbufs[i] != nullptr) {
					IOFreeData(hbufs[i], hlens[i]);
				}
			}
			if (mbuf != nullptr) {
				IOFreeData(mbuf, r.modem_len);
			}
		}
		if (queued_modem || has_pending_del || dsds_4b_wake) {
			bb_notify_tx_wake_unlocked();
		}
		if (ch_idx == (uint32_t)HAKIOS_BB_CH_QMUX1) {
			(void)__atomic_fetch_add(&g_bb->stat_qmux1_tx, 1U, __ATOMIC_RELAXED);
		} else if (ch_idx == (uint32_t)HAKIOS_BB_CH_QMUX2) {
			(void)__atomic_fetch_add(&g_bb->stat_qmux2_tx, 1U, __ATOMIC_RELAXED);
		}
		if (r.action == HAKIOS_BB_ACT_DROP &&
		    __atomic_fetch_add(&g_bb->log_drop, 1U, __ATOMIC_RELAXED) < 24U) {
			uint8_t svc = 0xFFU;
			uint16_t msgid = 0xFFFFU;
			bb_qmux_peek_hdr(data, len, &svc, &msgid);
			uint8_t cid = (len >= 6U) ? data[5] : 0xFFU;
			IOLog("HakiosBaseband: drop dir=host ch=%u svc=0x%02x cid=%u msg=0x%04x len=%u\n",
			    (unsigned)qch, (unsigned)svc, (unsigned)cid, (unsigned)msgid, (unsigned)len);
		}
		bb_log_qmux_event(r);
		return kIOReturnSuccess;
	}

	if (ch_idx == (uint32_t)HAKIOS_BB_CH_SAHARA) {
		struct hakios_bb_sahara_out sahara_out;
		memset(&sahara_out, 0, sizeof(sahara_out));

		IOLockLock(g_bb->lock);
		g_bb->ch[ch_idx].frames_in++;
		int32_t prev_stage = g_bb->sahara.bootstage;
		(void)hakios_bb_sahara_rx(&g_bb->sahara, data, len, &sahara_out);
		if (!g_bb->fake_boot && g_bb->sahara.bootstage != prev_stage) {
			g_bb->bootstage = g_bb->sahara.bootstage;
			out->new_stage = g_bb->bootstage;
		}
		IOLockUnlock(g_bb->lock);

		for (uint32_t i = 0U; i < sahara_out.count && i < HAKIOS_BB_SAHARA_MAX_OUT; i++) {
			if (sahara_out.len[i] > 0U) {
				bb_ch_push_unlocked(HAKIOS_BB_CH_SAHARA,
				    sahara_out.pkt[i], sahara_out.len[i]);
			}
		}
		return kIOReturnSuccess;
	}

	IOLockLock(g_bb->lock);
	g_bb->ch[ch_idx].frames_in++;
	IOLockUnlock(g_bb->lock);
	return kIOReturnSuccess;
}

} /* anonymous namespace */

/* =========================================================================
 * IOKit Class 1: AppleBaseband + AppleBasebandUserClient (selectors 0..50)
 * ========================================================================= */

class AppleBasebandUserClient : public IOUserClient
{
	OSDeclareDefaultStructors(AppleBasebandUserClient);

public:
	virtual IOReturn clientClose(void) APPLE_KEXT_OVERRIDE;
	virtual IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args,
	    IOExternalMethodDispatch *dispatch, OSObject *target, void *reference) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleBasebandUserClient, IOUserClient);

IOReturn
AppleBasebandUserClient::clientClose(void)
{
	if (!isInactive()) {
		terminate();
	}
	return kIOReturnSuccess;
}

IOReturn
AppleBasebandUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments *args,
    IOExternalMethodDispatch * /*dispatch*/, OSObject * /*target*/, void * /*reference*/)
{
	if (args == nullptr || g_bb == nullptr || g_bb->lock == nullptr) {
		return kIOReturnBadArgument;
	}
	uint64_t out[4] = { 0ULL, 0ULL, 0ULL, 0ULL };
	uint32_t nout = args->scalarOutputCount;
	if (nout > 4U) {
		nout = 4U;
	}
	bool stage_changed = false;
	int32_t next_stage = HAKIOS_BB_EXEC_INVALID;
	bool is_reset_sel = (selector == HAKIOS_BB_SEL_RESET_MODEM ||
	    selector == HAKIOS_BB_SEL_POWERCYCLE ||
	    (selector == HAKIOS_BB_SEL_POWER && args->scalarInputCount > 0U && args->scalarInput[0] != 0ULL));
	bool was_fake = false;
	int32_t cur_stage = HAKIOS_BB_EXEC_INVALID;
	uint32_t prev_blk = 0U;

	IOLockLock(g_bb->lock);
	int rc = hakios_bb_ctrl_call(&g_bb->ctrl, selector,
	    args->scalarInput, args->scalarInputCount, out, &nout);
	was_fake = g_bb->fake_boot;
	cur_stage = g_bb->bootstage;
	if (rc == HAKIOS_BB_CTRL_OK && is_reset_sel) {
		prev_blk = g_bb->appender.pdp_blocked_mask;
		g_bb->appender.pdp_blocked_mask = 0U;
		if (!g_bb->fake_boot) {
			g_bb->pbl_image_sent = false;
			hakios_bb_sahara_init(&g_bb->sahara, 0x15U);
			bb_ch_flush_locked(HAKIOS_BB_CH_SAHARA);
			if (g_bb->bootstage != HAKIOS_BB_EXEC_PBL) {
				g_bb->bootstage = HAKIOS_BB_EXEC_PBL;
				next_stage = HAKIOS_BB_EXEC_PBL;
				cur_stage = HAKIOS_BB_EXEC_PBL;
				stage_changed = true;
			}
		}
	}
	IOLockUnlock(g_bb->lock);

	if (is_reset_sel && __atomic_fetch_add(&g_bb->log_bb_reset, 1U, __ATOMIC_RELAXED) < 16U) {
		char pname[32];
		bb_copy_proc_name(pname, sizeof(pname));
		uint64_t in0 = (args->scalarInputCount > 0U) ? args->scalarInput[0] : 0ULL;
		IOLog("HakiosBaseband: AppleBaseband reset sel=%u in0=0x%llx fake=%u stage=%d prev_blk=0x%x proc=%s[%d] rc=0x%x\n",
		    (unsigned)selector, (unsigned long long)in0, was_fake ? 1U : 0U,
		    cur_stage, (unsigned)prev_blk, pname, proc_selfpid(), (unsigned)rc);
	}
	if (stage_changed) {
		bb_publish_bootstage(next_stage, true);
	}
	if (selector == HAKIOS_BB_SEL_SELF_IDENTIFY &&
	    (rc != kIOReturnSuccess ||
	     __atomic_fetch_add(&g_bb->log_bb_ident, 1U, __ATOMIC_RELAXED) < 1U)) {
		char cname[64];
		size_t clen = 0U;
		if (args->structureInput != nullptr && args->structureInputSize > 0U) {
			const uint8_t *src = static_cast<const uint8_t *>(args->structureInput);
			size_t lim = (args->structureInputSize < sizeof(cname) - 1U)
			    ? (size_t)args->structureInputSize : (sizeof(cname) - 1U);
			while (clen < lim && src[clen] != 0U) {
				uint8_t ch = src[clen];
				cname[clen] = (ch >= 0x20U && ch <= 0x7EU) ? static_cast<char>(ch) : '.';
				clen++;
			}
		}
		cname[clen] = '\0';
		char pname[32];
		bb_copy_proc_name(pname, sizeof(pname));
		IOLog("HakiosBaseband: AppleBaseband sel=15 client=\"%s\" proc=%s[%d] in=%u rc=0x%x\n",
		    clen > 0U ? cname : "?", pname, proc_selfpid(),
		    (unsigned)args->structureInputSize, (unsigned)rc);
	}
	for (uint32_t i = 0U; i < nout; i++) {
		args->scalarOutput[i] = out[i];
	}
	args->scalarOutputCount = nout;
	return (IOReturn)rc;
}

class AppleBaseband : public IOService
{
	OSDeclareDefaultStructors(AppleBaseband);

public:
	virtual IOReturn newUserClient(task_t task, void *security, UInt32 type,
	    OSDictionary *props, IOUserClient **out) APPLE_KEXT_OVERRIDE;
	virtual IOReturn newUserClient(task_t task, void *security, UInt32 type,
	    IOUserClient **out) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleBaseband, IOService);

IOReturn
AppleBaseband::newUserClient(task_t task, void *security, UInt32 type,
    OSDictionary *props, IOUserClient **out)
{
	IOReturn rc = bb_open_client<AppleBasebandUserClient>(this, task, security, type, props, out);
	if (g_bb != nullptr && rc != kIOReturnSuccess &&
	    __atomic_fetch_add(&g_bb->log_bb_uc, 1U, __ATOMIC_RELAXED) < 4U) {
		char pname[32];
		bb_copy_proc_name(pname, sizeof(pname));
		IOLog("HakiosBaseband: AppleBaseband::newUserClient proc=%s[%d] type=%u rc=0x%x\n",
		    pname, proc_selfpid(), (unsigned)type, (unsigned)rc);
	}
	return rc;
}

IOReturn
AppleBaseband::newUserClient(task_t task, void *security, UInt32 type, IOUserClient **out)
{
	return newUserClient(task, security, type, nullptr, out);
}

/* =========================================================================
 * IOKit Class 2: AppleBasebandPCI + AppleBasebandPCIControl (4 selectors)
 * ========================================================================= */

class AppleBasebandPCI : public IOService
{
	OSDeclareDefaultStructors(AppleBasebandPCI);
};

OSDefineMetaClassAndStructors(AppleBasebandPCI, IOService);

class AppleBasebandPCIControlUserClient : public IOUserClient
{
	OSDeclareDefaultStructors(AppleBasebandPCIControlUserClient);

	IOLock            *fLock;
	OSAsyncReference64 fLogsRef;
	bool               fLogsPending;

	void abortLogs(void);

public:
	virtual bool initWithTask(task_t task, void *security, UInt32 type,
	    OSDictionary *props) APPLE_KEXT_OVERRIDE;
	virtual void free(void) APPLE_KEXT_OVERRIDE;
	virtual IOReturn clientClose(void) APPLE_KEXT_OVERRIDE;
	virtual IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args,
	    IOExternalMethodDispatch *dispatch, OSObject *target, void *reference) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleBasebandPCIControlUserClient, IOUserClient);

bool
AppleBasebandPCIControlUserClient::initWithTask(task_t task, void *security, UInt32 type,
    OSDictionary *props)
{
	fLock = IOLockAlloc();
	if (fLock == nullptr) {
		return false;
	}
	fLogsPending = false;
	memset(fLogsRef, 0, sizeof(fLogsRef));
	if (!IOUserClient::initWithTask(task, security, type, props)) {
		IOLockFree(fLock);
		fLock = nullptr;
		return false;
	}
	return true;
}

void
AppleBasebandPCIControlUserClient::free(void)
{
	if (fLock != nullptr) {
		IOLockFree(fLock);
		fLock = nullptr;
	}
	IOUserClient::free();
}

void
AppleBasebandPCIControlUserClient::abortLogs(void)
{
	OSAsyncReference64 local_ref;
	bool should_deliver = false;

	if (fLock == nullptr) {
		return;
	}
	IOLockLock(fLock);
	if (fLogsPending) {
		memcpy(local_ref, fLogsRef, sizeof(local_ref));
		memset(fLogsRef, 0, sizeof(fLogsRef));
		fLogsPending = false;
		should_deliver = true;
	}
	IOLockUnlock(fLock);
	if (should_deliver) {
		io_user_reference_t zero[1] = { 0ULL };
		(void)HakiosBBAsyncHelper::deliver(local_ref, kIOReturnAborted, zero, 1U);
	}
}

IOReturn
AppleBasebandPCIControlUserClient::clientClose(void)
{
	abortLogs();
	if (!isInactive()) {
		terminate();
	}
	return kIOReturnSuccess;
}

IOReturn
AppleBasebandPCIControlUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments *args,
    IOExternalMethodDispatch * /*dispatch*/, OSObject * /*target*/, void * /*reference*/)
{
	if (args == nullptr) {
		return kIOReturnBadArgument;
	}
	switch (selector) {
	case 0U: /* open */
		if (g_bb != nullptr && __atomic_fetch_add(&g_bb->log_ctrl_open, 1U, __ATOMIC_RELAXED) < 4U) {
			char pname[32];
			bb_copy_proc_name(pname, sizeof(pname));
			int32_t stage = __atomic_load_n(&g_bb->bootstage, __ATOMIC_RELAXED);
			IOLog("HakiosBaseband: AppleBasebandPCIControl::open proc=%s[%d] nin=%u bootstage=%d\n",
			    pname, proc_selfpid(), (unsigned)args->scalarInputCount, stage);
		}
		return kIOReturnSuccess;

	case 3U: /* loggerTune */
		return kIOReturnSuccess;

	case 1U: /* close */
		abortLogs();
		return kIOReturnSuccess;

	case 2U: { /* readLogs (async): holds until close/abort */
		if (!bb_is_async(args) || fLock == nullptr) {
			return kIOReturnBadArgument;
		}
		IOLockLock(fLock);
		if (fLogsPending) {
			IOLockUnlock(fLock);
			return kIOReturnBadArgument;
		}
		bb_copy_async_ref(fLogsRef, args);
		fLogsPending = true;
		IOLockUnlock(fLock);
		return kIOReturnSuccess;
	}

	default:
		return kIOReturnUnsupported;
	}
}

class AppleBasebandPCIControl : public IOService
{
	OSDeclareDefaultStructors(AppleBasebandPCIControl);

public:
	void setBootstageProperty(int32_t stage, bool notify);
	virtual IOReturn newUserClient(task_t task, void *security, UInt32 type,
	    OSDictionary *props, IOUserClient **out) APPLE_KEXT_OVERRIDE;
	virtual IOReturn newUserClient(task_t task, void *security, UInt32 type,
	    IOUserClient **out) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleBasebandPCIControl, IOService);

void
AppleBasebandPCIControl::setBootstageProperty(int32_t stage, bool notify)
{
	OSNumber *num = OSNumber::withNumber((unsigned long long)(uint32_t)stage, 32);
	if (num != nullptr) {
		setProperty("bootstage", num);
		num->release();
	}
	if (notify) {
		struct hakios_bb_abp_event ev;
		ev.error_type = 0U;
		ev.pad = 0U;
		ev.arg1 = (uint64_t)(uint32_t)stage;
		ev.arg2 = 0ULL;
		(void)messageClients(HAKIOS_BB_MSG_CTRL_EVENT, &ev, sizeof(ev));
	}
}

IOReturn
AppleBasebandPCIControl::newUserClient(task_t task, void *security, UInt32 type,
    OSDictionary *props, IOUserClient **out)
{
	IOReturn rc = bb_open_client<AppleBasebandPCIControlUserClient>(this, task, security, type, props, out);
	if (g_bb != nullptr && __atomic_fetch_add(&g_bb->log_ctrl_uc, 1U, __ATOMIC_RELAXED) < 4U) {
		char pname[32];
		bb_copy_proc_name(pname, sizeof(pname));
		int32_t stage = __atomic_load_n(&g_bb->bootstage, __ATOMIC_RELAXED);
		IOLog("HakiosBaseband: AppleBasebandPCIControl::newUserClient proc=%s[%d] type=%u bootstage=%d rc=0x%x\n",
		    pname, proc_selfpid(), (unsigned)type, stage, (unsigned)rc);
	}
	return rc;
}

IOReturn
AppleBasebandPCIControl::newUserClient(task_t task, void *security, UInt32 type, IOUserClient **out)
{
	return newUserClient(task, security, type, nullptr, out);
}

namespace {

static void
bb_publish_bootstage(int32_t stage, bool notify)
{
	if (g_bb != nullptr && g_bb->svc_ctrl != nullptr) {
		g_bb->svc_ctrl->setBootstageProperty(stage, notify);
	}
}

} /* anonymous namespace */

/* =========================================================================
 * IOKit Class 3: AppleBasebandPCIInterface x 18 + AppleBasebandPCIUserClient
 * ========================================================================= */

class AppleBasebandPCIUserClient : public IOUserClient
{
	OSDeclareDefaultStructors(AppleBasebandPCIUserClient);

	task_t   fTask;
	uint32_t fChannel;

	void     closeChannel(void);
	IOReturn handleWrite(IOExternalMethodArguments *args);
	IOReturn handleRead(IOExternalMethodArguments *args);
	IOReturn handleReadRegister(IOExternalMethodArguments *args);

public:
	void setChannel(uint32_t ch) { fChannel = ch; }
	virtual bool initWithTask(task_t task, void *security, UInt32 type,
	    OSDictionary *props) APPLE_KEXT_OVERRIDE;
	virtual IOReturn clientClose(void) APPLE_KEXT_OVERRIDE;
	virtual IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args,
	    IOExternalMethodDispatch *dispatch, OSObject *target, void *reference) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleBasebandPCIUserClient, IOUserClient);

bool
AppleBasebandPCIUserClient::initWithTask(task_t task, void *security, UInt32 type,
    OSDictionary *props)
{
	fTask = task;
	return IOUserClient::initWithTask(task, security, type, props);
}

void
AppleBasebandPCIUserClient::closeChannel(void)
{
	if (g_bb == nullptr || g_bb->lock == nullptr || fChannel >= (uint32_t)HAKIOS_BB_CH_COUNT) {
		return;
	}
	bb_abort_channel_reads(fChannel, this, kIOReturnAborted);
	IOLockLock(g_bb->lock);
	if (g_bb->ch[fChannel].owner == this) {
		g_bb->ch[fChannel].owner = nullptr;
	}
	IOLockUnlock(g_bb->lock);
}

IOReturn
AppleBasebandPCIUserClient::clientClose(void)
{
	closeChannel();
	if (!isInactive()) {
		terminate();
	}
	return kIOReturnSuccess;
}

IOReturn
AppleBasebandPCIUserClient::handleWrite(IOExternalMethodArguments *args)
{
	uint8_t *copy = nullptr;
	uint32_t len = 0U;

	if (bb_is_async(args)) {
		if (args->scalarInputCount < 2U ||
		    !bb_valid_io_len(args->scalarInput[1], HAKIOS_BB_IO_FRAME_MAX, &len)) {
			return kIOReturnBadArgument;
		}
		copy = bb_copy_from_user(fTask, args->scalarInput[0], len);
	} else if (args->structureInputDescriptor != nullptr) {
		IOMemoryDescriptor *mem = args->structureInputDescriptor;
		if (!bb_valid_io_len((uint64_t)mem->getLength(), HAKIOS_BB_IO_FRAME_MAX, &len)) {
			return kIOReturnBadArgument;
		}
		copy = static_cast<uint8_t *>(IOMallocData(len));
		bool ok = (copy != nullptr && mem->prepare() == kIOReturnSuccess);
		if (ok) {
			ok = (mem->readBytes(0, copy, len) == len);
			mem->complete();
		}
		if (!ok && copy != nullptr) {
			IOFreeData(copy, len);
			copy = nullptr;
		}
	} else if (args->structureInput != nullptr && args->structureInputSize > 0U) {
		if (!bb_valid_io_len((uint64_t)args->structureInputSize, HAKIOS_BB_IO_FRAME_MAX, &len)) {
			return kIOReturnBadArgument;
		}
		copy = static_cast<uint8_t *>(IOMallocData(len));
		if (copy != nullptr) {
			memcpy(copy, args->structureInput, len);
		}
	}

	if (copy == nullptr) {
		return kIOReturnBadArgument;
	}

	bb_write_outcome out;
	IOReturn wr_rc = bb_host_write_dispatch(fChannel, copy, len, &out);

	IOFreeData(copy, len);
	if (wr_rc != kIOReturnSuccess) {
		return wr_rc;
	}
	if (out.new_stage >= HAKIOS_BB_EXEC_PBL) {
		bb_publish_bootstage(out.new_stage, true);
	}
	if (out.uim_cb != nullptr) {
		out.uim_cb(out.uim_ctx, out.uim_slot, out.uim_session);
	}
	if (bb_is_async(args)) {
		bb_reply_async(args, kIOReturnSuccess, 1U, (uint64_t)len);
	}
	return kIOReturnSuccess;
}

IOReturn
AppleBasebandPCIUserClient::handleRead(IOExternalMethodArguments *args)
{
	if (bb_is_async(args)) {
		uint32_t max_len = 0U;
		if (args->scalarInputCount < 2U ||
		    !bb_valid_io_len(args->scalarInput[1], HAKIOS_BB_IO_FRAME_MAX, &max_len)) {
			return kIOReturnBadArgument;
		}
		bb_pending_read rd;
		memset(&rd, 0, sizeof(rd));
		bb_copy_async_ref(rd.ref, args);
		rd.max_len = max_len;
		rd.owner = this;
		rd.mem = IOMemoryDescriptor::withAddressRange(args->scalarInput[0],
		    rd.max_len, kIODirectionIn, fTask);
		if (rd.mem == nullptr || rd.mem->prepare() != kIOReturnSuccess) {
			OSSafeReleaseNULL(rd.mem);
			return kIOReturnVMError;
		}

		IOLockLock(g_bb->lock);
		bb_channel_queue *ch = &g_bb->ch[fChannel];
		bool queued = (ch->reads_waiting < HAKIOS_BB_CH_READS_CAP);
		if (queued) {
			ch->reads[ch->reads_waiting++] = rd;
			if (ch->count > 0U && g_bb->complete_call != nullptr) {
				thread_call_enter(g_bb->complete_call);
			}
		}
		IOLockUnlock(g_bb->lock);

		if (!queued) {
			rd.mem->complete();
			rd.mem->release();
			return kIOReturnNoResources;
		}
		return kIOReturnSuccess;
	}

	/* Synchronous read: wait up to HAKIOS_BB_SYNC_READ_SECS for next frame */
	uint64_t deadline = 0ULL;
	clock_interval_to_deadline(HAKIOS_BB_SYNC_READ_SECS, kSecondScale, &deadline);

	IOLockLock(g_bb->lock);
	bb_channel_queue *ch = &g_bb->ch[fChannel];
	int waited = THREAD_AWAKENED;
	while (ch->count == 0U && ch->owner == this && waited == THREAD_AWAKENED) {
		waited = IOLockSleepDeadline(g_bb->lock, ch, deadline, THREAD_INTERRUPTIBLE);
	}
	bb_frame frame = bb_ch_pop_locked(fChannel);
	IOLockUnlock(g_bb->lock);

	if (frame.data == nullptr) {
		return (waited == THREAD_TIMED_OUT) ? kIOReturnTimeout : kIOReturnAborted;
	}

	IOReturn res = kIOReturnSuccess;
	if (args->structureOutputDescriptor != nullptr) {
		IOMemoryDescriptor *mem = args->structureOutputDescriptor;
		uint32_t room = 0U;
		if (!bb_valid_io_len((uint64_t)mem->getLength(), HAKIOS_BB_IO_FRAME_MAX, &room)) {
			res = kIOReturnBadArgument;
		} else {
			uint32_t n = (frame.len < room) ? frame.len : room;
			if (mem->prepare() == kIOReturnSuccess) {
				mem->writeBytes(0, frame.data, n);
				mem->complete();
				args->structureOutputDescriptorSize = n;
			} else {
				res = kIOReturnVMError;
			}
			if (res == kIOReturnSuccess && frame.len > room) {
				res = kIOReturnOverrun;
			}
		}
	} else if (args->structureOutput != nullptr) {
		uint32_t n = (frame.len < args->structureOutputSize) ? frame.len : args->structureOutputSize;
		memcpy(args->structureOutput, frame.data, n);
		if (frame.len > args->structureOutputSize) {
			res = kIOReturnOverrun;
		}
		args->structureOutputSize = n;
	} else {
		res = kIOReturnBadArgument;
	}

	IOFreeData(frame.data, frame.len);
	return res;
}

IOReturn
AppleBasebandPCIUserClient::handleReadRegister(IOExternalMethodArguments *args)
{
	if (args->scalarInputCount < 1U) {
		return kIOReturnBadArgument;
	}
	uint32_t reg = (uint32_t)args->scalarInput[0];
	if (args->structureOutput != nullptr && args->structureOutputSize > 0U) {
		if (args->structureOutputSize > HAKIOS_BB_IO_FRAME_MAX) {
			return kIOReturnBadArgument;
		}
		hakios_bb_bhi_read_reg(reg, static_cast<uint8_t *>(args->structureOutput),
		    args->structureOutputSize);
		return kIOReturnSuccess;
	}
	if (args->structureOutputDescriptor != nullptr) {
		IOMemoryDescriptor *mem = args->structureOutputDescriptor;
		uint32_t sz = 0U;
		if (!bb_valid_io_len((uint64_t)mem->getLength(), HAKIOS_BB_IO_FRAME_MAX, &sz)) {
			return kIOReturnBadArgument;
		}
		uint8_t *buf = static_cast<uint8_t *>(IOMallocData(sz));
		if (buf == nullptr) {
			return kIOReturnNoMemory;
		}
		hakios_bb_bhi_read_reg(reg, buf, sz);
		IOReturn ret = mem->prepare();
		if (ret == kIOReturnSuccess) {
			mem->writeBytes(0, buf, sz);
			mem->complete();
			args->structureOutputDescriptorSize = sz;
		}
		IOFreeData(buf, sz);
		return ret;
	}
	return kIOReturnBadArgument;
}

IOReturn
AppleBasebandPCIUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments *args,
    IOExternalMethodDispatch * /*dispatch*/, OSObject * /*target*/, void * /*reference*/)
{
	if (args == nullptr || g_bb == nullptr || g_bb->lock == nullptr ||
	    fChannel >= (uint32_t)HAKIOS_BB_CH_COUNT) {
		return kIOReturnBadArgument;
	}

	switch (selector) {
	case 0U: { /* open(flags) */
		bool ok = false;
		int32_t new_stage = HAKIOS_BB_EXEC_INVALID;
		int32_t cur_stage = HAKIOS_BB_EXEC_INVALID;
		struct hakios_bb_sahara_out sahara_out;
		memset(&sahara_out, 0, sizeof(sahara_out));

		IOLockLock(g_bb->lock);
		bb_channel_queue *ch = &g_bb->ch[fChannel];
		if (ch->owner == nullptr || ch->owner == this) {
			ch->owner = this;
			ch->opens++;
			ok = true;
			if (fChannel == (uint32_t)HAKIOS_BB_CH_SAHARA && !g_bb->fake_boot &&
			    (g_bb->pbl_image_sent || g_bb->sahara.phase == HAKIOS_BB_SAHARA_IDLE)) {
				g_bb->pbl_image_sent = false;
				bb_ch_flush_locked(HAKIOS_BB_CH_SAHARA);
				hakios_bb_sahara_start(&g_bb->sahara, &sahara_out);
				if (g_bb->bootstage != g_bb->sahara.bootstage) {
					g_bb->bootstage = g_bb->sahara.bootstage;
					new_stage = g_bb->bootstage;
				}
			}
		}
		cur_stage = g_bb->bootstage;
		IOLockUnlock(g_bb->lock);

		for (uint32_t i = 0U; i < sahara_out.count && i < HAKIOS_BB_SAHARA_MAX_OUT; i++) {
			if (sahara_out.len[i] > 0U) {
				bb_ch_push_unlocked(HAKIOS_BB_CH_SAHARA,
				    sahara_out.pkt[i], sahara_out.len[i]);
			}
		}
		if (new_stage >= HAKIOS_BB_EXEC_PBL) {
			bb_publish_bootstage(new_stage, true);
		}
		if (!ok && fChannel < 32U) {
			uint32_t bit = (1U << fChannel);
			if ((__atomic_fetch_or(&g_bb->log_iface_open_mask, bit, __ATOMIC_RELAXED) & bit) == 0U) {
				const struct hakios_bb_channel_desc *d = hakios_bb_channel_info(fChannel);
				char pname[32];
				bb_copy_proc_name(pname, sizeof(pname));
				IOLog("HakiosBaseband: PCIInterface::open proto=%s ch=%u proc=%s[%d] ok=%u bootstage=%d\n",
				    (d != nullptr && d->protocol != nullptr) ? d->protocol : "?",
				    (unsigned)fChannel, pname, proc_selfpid(), ok ? 1U : 0U, cur_stage);
			}
		}
		return ok ? kIOReturnSuccess : kIOReturnExclusiveAccess;
	}

	case 1U: /* close() */
		closeChannel();
		return kIOReturnSuccess;

	case 2U: /* write */
		return handleWrite(args);

	case 3U: /* read */
		return handleRead(args);

	case 4U: { /* sendImage (PBL BHI): consume image bytes cleanly */
		uint64_t img_len = (args->scalarInputCount > 1U) ? args->scalarInput[1] : 0ULL;
		int32_t new_stage = HAKIOS_BB_EXEC_INVALID;
		IOLockLock(g_bb->lock);
		if (fChannel == (uint32_t)HAKIOS_BB_CH_PBL) {
			g_bb->pbl_image_sent = true;
			if (!g_bb->fake_boot && g_bb->bootstage < HAKIOS_BB_EXEC_SBL) {
				g_bb->bootstage = HAKIOS_BB_EXEC_SBL;
				new_stage = HAKIOS_BB_EXEC_SBL;
			}
		}
		IOLockUnlock(g_bb->lock);
		if (new_stage >= HAKIOS_BB_EXEC_PBL) {
			bb_publish_bootstage(new_stage, true);
		}
		if (bb_is_async(args)) {
			bb_reply_async(args, kIOReturnSuccess, 2U, img_len, 0ULL);
		}
		if (args->scalarOutputCount >= 2U) {
			args->scalarOutput[0] = img_len;
			args->scalarOutput[1] = 0ULL;
			args->scalarOutputCount = 2U;
		}
		return kIOReturnSuccess;
	}

	case 5U: /* readRegister */
		return handleReadRegister(args);

	case 6U: /* abortChannelAsync(dir) */
		bb_abort_channel_reads(fChannel, this, kIOReturnAborted);
		if (bb_is_async(args)) {
			bb_reply_async(args, kIOReturnSuccess, 0U);
		}
		return kIOReturnSuccess;

	case 7U:  /* startChannelAsync(dir): MUST send 0-arg async completion (prevents th::init 5s timeout!) */
	case 8U:  /* mapMemory */
	case 9U:  /* mapMemoryWithClientData */
	case 10U: /* unmapMemory */
	case 12U: /* deregisterTimeEvent */
		if (bb_is_async(args)) {
			bb_reply_async(args, kIOReturnSuccess, 0U);
		}
		return kIOReturnSuccess;

	case 11U: /* registerTimeEvent */
		return kIOReturnSuccess;

	default:
		return kIOReturnUnsupported;
	}
}

class AppleBasebandPCIInterface : public IOService
{
	OSDeclareDefaultStructors(AppleBasebandPCIInterface);

	uint32_t fChannel;

	bool matchProtocol(OSDictionary *table) const;

public:
	bool setupChannel(uint32_t ch_idx);
	void postEvent(uint32_t error_type, uint64_t arg1, uint64_t arg2);
	virtual bool matchPropertyTable(OSDictionary *table, SInt32 *score) APPLE_KEXT_OVERRIDE;
	virtual bool matchPropertyTable(OSDictionary *table) APPLE_KEXT_OVERRIDE;
	virtual IOReturn newUserClient(task_t task, void *security, UInt32 type,
	    OSDictionary *props, IOUserClient **out) APPLE_KEXT_OVERRIDE;
	virtual IOReturn newUserClient(task_t task, void *security, UInt32 type,
	    IOUserClient **out) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleBasebandPCIInterface, IOService);

bool
AppleBasebandPCIInterface::setupChannel(uint32_t ch_idx)
{
	const struct hakios_bb_channel_desc *d = hakios_bb_channel_info(ch_idx);
	if (d == nullptr) {
		return false;
	}
	fChannel = ch_idx;
	bool ok = setProperty("ABPInterfaceProtocol", d->protocol);
	OSNumber *unit = OSNumber::withNumber((unsigned long long)d->wire_id, 32);
	if (unit != nullptr) {
		ok = ok && setProperty("ABPInterfaceUnit", unit);
		unit->release();
	}
	return ok;
}

void
AppleBasebandPCIInterface::postEvent(uint32_t error_type, uint64_t arg1, uint64_t arg2)
{
	struct hakios_bb_abp_event ev;
	ev.error_type = error_type;
	ev.pad = 0U;
	ev.arg1 = arg1;
	ev.arg2 = arg2;
	(void)messageClients(HAKIOS_BB_MSG_IFACE_EVENT, &ev, sizeof(ev));
}

bool
AppleBasebandPCIInterface::matchProtocol(OSDictionary *table) const
{
	if (table == nullptr) {
		return true;
	}
	const struct hakios_bb_channel_desc *d = hakios_bb_channel_info(fChannel);
	if (d == nullptr) {
		return false;
	}
	OSString *wanted = OSDynamicCast(OSString, table->getObject("ABPInterfaceProtocol"));
	return (wanted == nullptr) || wanted->isEqualTo(d->protocol);
}

bool
AppleBasebandPCIInterface::matchPropertyTable(OSDictionary *table, SInt32 *score)
{
	return IOService::matchPropertyTable(table, score) && matchProtocol(table);
}

bool
AppleBasebandPCIInterface::matchPropertyTable(OSDictionary *table)
{
	return IOService::matchPropertyTable(table) && matchProtocol(table);
}

IOReturn
AppleBasebandPCIInterface::newUserClient(task_t task, void *security, UInt32 type,
    OSDictionary *props, IOUserClient **out)
{
	if (out == nullptr) {
		return kIOReturnBadArgument;
	}
	*out = nullptr;
	AppleBasebandPCIUserClient *client = OSTypeAlloc(AppleBasebandPCIUserClient);
	if (client == nullptr) {
		return kIOReturnNoMemory;
	}
	client->setChannel(fChannel);
	if (!client->initWithTask(task, security, type, props) || !client->attach(this)) {
		client->release();
		return kIOReturnError;
	}
	if (!client->start(this)) {
		client->detach(this);
		client->release();
		return kIOReturnError;
	}
	*out = client;
	if (g_bb != nullptr && fChannel < 32U) {
		uint32_t bit = (1U << fChannel);
		(void)__atomic_fetch_or(&g_bb->log_iface_uc_mask, bit, __ATOMIC_RELAXED);
	}
	return kIOReturnSuccess;
}

IOReturn
AppleBasebandPCIInterface::newUserClient(task_t task, void *security, UInt32 type,
    IOUserClient **out)
{
	return newUserClient(task, security, type, nullptr, out);
}

/* =========================================================================
 * IOKit Class 4: AppleBasebandPCIMAVPDPManager (selects probeVariant -> 0)
 * ========================================================================= */

class AppleBasebandPCIPDPManagerBase : public IOService
{
	OSDeclareDefaultStructors(AppleBasebandPCIPDPManagerBase);
};
OSDefineMetaClassAndStructors(AppleBasebandPCIPDPManagerBase, IOService);

class AppleBasebandPCIPDPManager : public AppleBasebandPCIPDPManagerBase
{
	OSDeclareDefaultStructors(AppleBasebandPCIPDPManager);
};
OSDefineMetaClassAndStructors(AppleBasebandPCIPDPManager, AppleBasebandPCIPDPManagerBase);

class AppleBasebandPCIMAVPDPManager : public AppleBasebandPCIPDPManager
{
	OSDeclareDefaultStructors(AppleBasebandPCIMAVPDPManager);
};
OSDefineMetaClassAndStructors(AppleBasebandPCIMAVPDPManager, AppleBasebandPCIPDPManager);

/* =========================================================================
 * IOKit Class 5: AppleIPAppender + AppleIPAppenderUserClient (21 selectors)
 * ========================================================================= */

class AppleIPAppenderUserClient : public IOUserClient
{
	OSDeclareDefaultStructors(AppleIPAppenderUserClient);

public:
	virtual IOReturn clientClose(void) APPLE_KEXT_OVERRIDE;
	virtual IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args,
	    IOExternalMethodDispatch *dispatch, OSObject *target, void *reference) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleIPAppenderUserClient, IOUserClient);

IOReturn
AppleIPAppenderUserClient::clientClose(void)
{
	if (!isInactive()) {
		terminate();
	}
	return kIOReturnSuccess;
}

IOReturn
AppleIPAppenderUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments *args,
    IOExternalMethodDispatch * /*dispatch*/, OSObject * /*target*/, void * /*reference*/)
{
	if (args == nullptr || g_bb == nullptr || g_bb->lock == nullptr) {
		return kIOReturnBadArgument;
	}
	__atomic_fetch_add(&g_bb->stat_appender_calls, 1U, __ATOMIC_RELAXED);

	switch (selector) {
	case 0U: { /* addFlow(trafficClass, flowId) - struct input */
		uint32_t tc = 0U, fid = 0U;
		if (args->structureInput != nullptr && args->structureInputSize >= 8U) {
			const uint32_t *p = static_cast<const uint32_t *>(args->structureInput);
			tc = p[0];
			fid = p[1];
		} else if (args->scalarInputCount >= 2U) {
			tc = (uint32_t)args->scalarInput[0];
			fid = (uint32_t)args->scalarInput[1];
		}
		IOLockLock(g_bb->lock);
		if (tc < HAKIOS_BB_MAX_FLOWS) {
			g_bb->appender.flow_ids[tc] = fid;
		}
		IOLockUnlock(g_bb->lock);
		return kIOReturnSuccess;
	}

	case 1U: { /* removeFlow(trafficClass) - scalar */
		uint32_t tc = (args->scalarInputCount >= 1U) ? (uint32_t)args->scalarInput[0] : 0U;
		IOLockLock(g_bb->lock);
		if (tc < HAKIOS_BB_MAX_FLOWS) {
			g_bb->appender.flow_ids[tc] = 0U;
		}
		IOLockUnlock(g_bb->lock);
		return kIOReturnSuccess;
	}

	case 2U: { /* getFlow(trafficClass, uint32_t *outFlowId) - scalar */
		uint32_t tc = (args->scalarInputCount >= 1U) ? (uint32_t)args->scalarInput[0] : 0U;
		uint32_t fid = 0U;
		IOLockLock(g_bb->lock);
		if (tc < HAKIOS_BB_MAX_FLOWS) {
			fid = g_bb->appender.flow_ids[tc];
		}
		IOLockUnlock(g_bb->lock);
		if (args->scalarOutputCount >= 1U) {
			args->scalarOutput[0] = (uint64_t)fid;
			args->scalarOutputCount = 1U;
		}
		return kIOReturnSuccess;
	}

	case 3U: { /* enable(bool enable, bool *outEnabled) - scalar */
		bool en = (args->scalarInputCount >= 1U && args->scalarInput[0] != 0ULL);
		IOLockLock(g_bb->lock);
		g_bb->appender.enabled = en;
		IOLockUnlock(g_bb->lock);
		if (args->scalarOutputCount >= 1U) {
			args->scalarOutput[0] = en ? 1ULL : 0ULL;
			args->scalarOutputCount = 1U;
		}
		return kIOReturnSuccess;
	}

	case 4U: { /* setDormancyInterval(interval, param) - struct */
		uint32_t iv = 0U, pm = 0U;
		if (args->structureInput != nullptr && args->structureInputSize >= 8U) {
			const uint32_t *p = static_cast<const uint32_t *>(args->structureInput);
			iv = p[0];
			pm = p[1];
		}
		IOLockLock(g_bb->lock);
		g_bb->appender.dormancy_interval = iv;
		g_bb->appender.dormancy_param = pm;
		IOLockUnlock(g_bb->lock);
		return kIOReturnSuccess;
	}

	case 5U: /* getDormancyTime(uint32_t *out) - scalar */
		if (args->scalarOutputCount >= 1U) {
			args->scalarOutput[0] = 0ULL;
			args->scalarOutputCount = 1U;
		}
		return kIOReturnSuccess;

	case 6U: /* getTimeAdjustment(mach_timespec *) - struct out {0, 0} */
		return bb_zero_struct_out(args);

	case 7U: { /* getStatus(AppleIPAppenderStatus_t *) - struct out */
		IOReturn ret = bb_zero_struct_out(args);
		if (ret != kIOReturnSuccess) {
			return ret;
		}
		bool en;
		IOLockLock(g_bb->lock);
		en = g_bb->appender.enabled;
		IOLockUnlock(g_bb->lock);
		if (args->structureOutput != nullptr && args->structureOutputSize >= 1U) {
			static_cast<uint8_t *>(args->structureOutput)[0] = en ? 1U : 0U;
		}
		return kIOReturnSuccess;
	}

	case 8U: /* setLinkQualityMetric(int lqm) - scalar */
		if (args->scalarInputCount >= 1U) {
			IOLockLock(g_bb->lock);
			g_bb->appender.link_quality = (int32_t)args->scalarInput[0];
			IOLockUnlock(g_bb->lock);
		}
		return kIOReturnSuccess;

	case 9U:  /* restartDormancyCheck() */
	case 11U: /* reportLinkThroughput(AppleIPAppenderThroughput_t *) */
		return kIOReturnSuccess;

	case 10U: /* copyWakeBuffer(buf, cap, *outLen, *outTs) - mixed: 0 bytes */
	case 12U: /* getOpenPortsExt(..., *outCount) - mixed: 0 ports */
	case 18U: /* getKeepaliveOffloadFrames(..., *outCount) - mixed: 0 frames */
		for (uint32_t i = 0U; i < args->scalarOutputCount; i++) {
			args->scalarOutput[i] = 0ULL;
		}
		if (args->structureOutput != nullptr && args->structureOutputSize > 0U) {
			bzero(args->structureOutput, args->structureOutputSize);
			args->structureOutputSize = 0U;
		}
		if (args->structureOutputDescriptor != nullptr) {
			args->structureOutputDescriptorSize = 0U;
		}
		return kIOReturnSuccess;

	case 13U: /* enableLowPowerPDPThrottle(bool) */
		IOLockLock(g_bb->lock);
		g_bb->appender.lp_throttle_en = (args->scalarInputCount >= 1U && args->scalarInput[0] != 0ULL);
		IOLockUnlock(g_bb->lock);
		return kIOReturnSuccess;

	case 14U: /* activateLowPowerPDPThrottle(bool) */
		IOLockLock(g_bb->lock);
		g_bb->appender.lp_throttle_act = (args->scalarInputCount >= 1U && args->scalarInput[0] != 0ULL);
		IOLockUnlock(g_bb->lock);
		return kIOReturnSuccess;

	case 15U: /* getNumLowPowerPDPThrottleStats(struct *) - zeroed */
	case 19U: /* notifyDedicatedBearer(in *, out *) - zeroed out */
		return bb_zero_struct_out(args);

	case 16U: { /* blockPDPTraffic(uint32_t pdpIdx, bool block) */
		if (args->scalarInputCount < 2U ||
		    args->scalarInput[0] >= (uint64_t)HAKIOS_BB_MAX_PDP_UNITS) {
			return kIOReturnBadArgument;
		}
		uint32_t idx = (uint32_t)args->scalarInput[0];
		bool block = (args->scalarInput[1] != 0ULL);
		uint32_t prev_mask = 0U;
		uint32_t new_mask = 0U;
		IOLockLock(g_bb->lock);
		prev_mask = g_bb->appender.pdp_blocked_mask;
		if (block) {
			g_bb->appender.pdp_blocked_mask |= (1U << idx);
		} else {
			g_bb->appender.pdp_blocked_mask &= ~(1U << idx);
		}
		new_mask = g_bb->appender.pdp_blocked_mask;
		IOLockUnlock(g_bb->lock);
		if (new_mask == 0U && new_mask != prev_mask &&
		    __atomic_fetch_add(&g_bb->log_pdp_block, 1U, __ATOMIC_RELAXED) < 2U) {
			char pname[32];
			bb_copy_proc_name(pname, sizeof(pname));
			IOLog("HakiosBaseband: AppleIPAppender sel=16 blockPDPTraffic pdp=%u blk=%u mask=0x%x proc=%s[%d]\n",
			    (unsigned)idx, block ? 1U : 0U, (unsigned)new_mask, pname, proc_selfpid());
		}
		return kIOReturnSuccess;
	}

	case 17U: /* enableMetadataTrailer(bool, bool *outEnabled) -> always false (0) */
		if (args->scalarOutputCount >= 1U) {
			args->scalarOutput[0] = 0ULL;
			args->scalarOutputCount = 1U;
		}
		return kIOReturnSuccess;

	case 20U: /* registerFilterRuleCallBack(...) - async scalar */
		if (bb_is_async(args)) {
			IOLockLock(g_bb->lock);
			bb_copy_async_ref(g_bb->appender.filter_cb_ref, args);
			g_bb->appender.filter_cb_set = true;
			IOLockUnlock(g_bb->lock);
		}
		return kIOReturnSuccess;

	default:
		return kIOReturnUnsupported;
	}
}

class AppleIPAppender : public IOService
{
	OSDeclareDefaultStructors(AppleIPAppender);

public:
	virtual IOReturn newUserClient(task_t task, void *security, UInt32 type,
	    OSDictionary *props, IOUserClient **out) APPLE_KEXT_OVERRIDE;
	virtual IOReturn newUserClient(task_t task, void *security, UInt32 type,
	    IOUserClient **out) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleIPAppender, IOService);

IOReturn
AppleIPAppender::newUserClient(task_t task, void *security, UInt32 type,
    OSDictionary *props, IOUserClient **out)
{
	IOReturn rc = bb_open_client<AppleIPAppenderUserClient>(this, task, security, type, props, out);
	if (rc == kIOReturnSuccess && g_bb != nullptr) {
		__atomic_fetch_add(&g_bb->stat_appender_uc, 1U, __ATOMIC_RELAXED);
	}
	return rc;
}

IOReturn
AppleIPAppender::newUserClient(task_t task, void *security, UInt32 type, IOUserClient **out)
{
	return newUserClient(task, security, type, nullptr, out);
}

/* =========================================================================
 * DeviceTree /baseband node publisher & service publication
 * ========================================================================= */

namespace {

static void
bb_dt_set_str(OSDictionary *props, const char *key, const char *val)
{
	OSData *d = OSData::withBytes(val, (unsigned int)strlen(val) + 1U);
	if (d != nullptr) {
		props->setObject(key, d);
		d->release();
	}
}

static void
bb_dt_set_u32(OSDictionary *props, const char *key, uint32_t val)
{
	uint8_t le[4] = {
		(uint8_t)(val & 0xFFU),
		(uint8_t)((val >> 8) & 0xFFU),
		(uint8_t)((val >> 16) & 0xFFU),
		(uint8_t)((val >> 24) & 0xFFU),
	};
	OSData *d = OSData::withBytes(le, sizeof(le));
	if (d != nullptr) {
		props->setObject(key, d);
		d->release();
	}
}

/*
 * Publish clean V53AP/Mav25 /baseband node under IODeviceTree root (before PID 1).
 * Contains zero real hardware IDs (no IMEI / ICCID / IMSI / factory serial).
 */
static void
bb_publish_dt_node(void)
{
	IORegistryEntry *existing = IORegistryEntry::fromPath("/baseband", gIODTPlane);
	if (existing != nullptr) {
		existing->release();
		return;
	}
	IORegistryEntry *root = IORegistryEntry::fromPath("/", gIODTPlane);
	if (root == nullptr) {
		IOLog("HakiosBaseband: / not found in IODeviceTree\n");
		return;
	}
	IOService *node = OSTypeAlloc(IOService);
	OSDictionary *props = OSDictionary::withCapacity(12);
	if (node != nullptr && props != nullptr) {
		bb_dt_set_str(props, "name", "baseband");
		bb_dt_set_str(props, "device_type", "baseband");
		bb_dt_set_str(props, "compatible", "baseband,mav25");
		bb_dt_set_str(props, "baseband-chipset", "Mav25");
		bb_dt_set_str(props, "model", "Mav25");
		bb_dt_set_str(props, "transport-type", "pcie");
		bb_dt_set_u32(props, "chip-id", HAKIOS_BB_MAV25_CHIP_ID);
		bb_dt_set_u32(props, "chip-rev", HAKIOS_BB_MAV25_CHIP_REV);
		bb_dt_set_u32(props, "class", 3U);
		bb_dt_set_u32(props, "imeisv", 10U);
		if (node->init(props)) {
			node->setName("baseband");
			node->attachToParent(root, gIODTPlane);
		}
	}
	OSSafeReleaseNULL(props);
	OSSafeReleaseNULL(node);
	root->release();
}

template <class Service>
static Service *
bb_publish_svc(IOService *provider, uint32_t ch_idx = ~0U)
{
	Service *svc = OSTypeAlloc(Service);
	bool ok = (svc != nullptr && svc->init());
	if (ok && ch_idx != ~0U) {
		AppleBasebandPCIInterface *iface = OSDynamicCast(AppleBasebandPCIInterface, svc);
		ok = (iface != nullptr && iface->setupChannel(ch_idx));
	}
	ok = ok && svc->attach(provider);
	if (ok && !svc->start(provider)) {
		svc->detach(provider);
		ok = false;
	}
	if (!ok) {
		OSSafeReleaseNULL(svc);
		return nullptr;
	}
	svc->registerService();
	return svc;
}

static uint32_t
bb_count_servers_locked(const struct hakios_bb_qmux *q)
{
	uint32_t n = 0U;
	for (uint32_t i = 0U; i < HAKIOS_BB_MAX_SERVERS; i++) {
		if (q->servers[i].present != 0U) {
			n++;
		}
	}
	return n;
}

static uint32_t
bb_count_clients_locked(const struct hakios_bb_qmux *q)
{
	uint32_t n = 0U;
	for (uint32_t i = 0U; i < HAKIOS_BB_MAX_CLIENTS; i++) {
		if (q->clients[i].used != 0U) {
			n++;
		}
	}
	return n;
}

static size_t
bb_format_stats(char *out, size_t cap)
{
	if (out == nullptr || cap == 0U) {
		return 0U;
	}
	if (g_bb == nullptr || g_bb->lock == nullptr) {
		int n = snprintf(out, cap,
		    "ready=0 in_reset=0 bootstage=-1 servers=0 clients=0 "
		    "ctl_reqs=0 local_handled=0 dropped=0 "
		    "qmux1_tx=0 qmux1_rx=0 qmux2_tx=0 qmux2_rx=0");
		return (n < 0) ? 0U : (((size_t)n >= cap) ? (cap - 1U) : (size_t)n);
	}
	uint32_t ready, in_reset, servers, clients, ctl_reqs, local_handled, dropped;
	int32_t bootstage;

	IOLockLock(g_bb->lock);
	ready = g_bb->modem_ready ? 1U : 0U;
	in_reset = g_bb->ctrl.in_reset ? 1U : 0U;
	bootstage = g_bb->bootstage;
	servers = bb_count_servers_locked(&g_bb->qmux);
	clients = bb_count_clients_locked(&g_bb->qmux);
	ctl_reqs = g_bb->qmux.ctl_reqs;
	local_handled = g_bb->qmux.local_handled;
	dropped = g_bb->qmux.dropped + g_bb->tx_dropped;
	IOLockUnlock(g_bb->lock);

	uint32_t q1_tx = __atomic_load_n(&g_bb->stat_qmux1_tx, __ATOMIC_RELAXED);
	uint32_t q1_rx = __atomic_load_n(&g_bb->stat_qmux1_rx, __ATOMIC_RELAXED);
	uint32_t q2_tx = __atomic_load_n(&g_bb->stat_qmux2_tx, __ATOMIC_RELAXED);
	uint32_t q2_rx = __atomic_load_n(&g_bb->stat_qmux2_rx, __ATOMIC_RELAXED);

	int n = snprintf(out, cap,
	    "ready=%u in_reset=%u bootstage=%d servers=%u clients=%u "
	    "ctl_reqs=%u local_handled=%u dropped=%u "
	    "qmux1_tx=%u qmux1_rx=%u qmux2_tx=%u qmux2_rx=%u",
	    ready, in_reset, bootstage, servers, clients,
	    ctl_reqs, local_handled, dropped,
	    q1_tx, q1_rx, q2_tx, q2_rx);
	if (n < 0) {
		out[0] = '\0';
		return 0U;
	}
	return ((size_t)n >= cap) ? (cap - 1U) : (size_t)n;
}

static size_t
bb_format_qmi_stats(char *out, size_t cap)
{
	if (out == nullptr || cap == 0U) {
		return 0U;
	}
	if (g_bb == nullptr || g_bb->lock == nullptr) {
		int n = snprintf(out, cap,
		    "svc(wds=0/0/0 dms=0/0/0 nas=0/0/0 qos=0/0/0 wms=0/0/0 voi=0/0/0 "
		    "uim=0/0/0 wda=0/0/0 pdc=0/0/0 dsd=0/0/0 bsp=0/0/0 vin=0/0/0 oth=0/0/0) "
		    "ms(act=0 id=0x0/0x0 b001=0 b00c=0 a000=0 u20=0/0 u6e=0 "
		    "wda20=0/0 wdsa2=0/0 wds20=0/0 wds2d=0/0 nas24=0 nas4d=0 dms2d=0 app=0/0 dad5561=0) "
		    "ims(1007=0,a1=0,e4=0) wms20=0 nasmux(bind=0,e03=0,v=0) "
		    "a1pt(tx=0,ok=0,er=0,e4n=0,e4s=0,e6=0,4b=0) "
		    "dsds(p=0,sim=0x0/0x0,srv=255/255,tgt=0x0,t=0,d=0,em=0) "
		    "wk(v=0,s=0,dv=0,g=0) pbm=0 uimc=0/0 c7=0/0 dc=0/0/0");
		return (n < 0) ? 0U : (((size_t)n >= cap) ? (cap - 1U) : (size_t)n);
	}
	uint32_t tx[HAKIOS_BB_BKT_COUNT];
	uint32_t rx[HAKIOS_BB_BKT_COUNT];
	uint32_t er[HAKIOS_BB_BKT_COUNT];
	uint32_t act, id_c, id_m, b001, b00c, a000, u20_1, u20_2, u6e;
	uint32_t wda20_ok, wda20_er, wdsa2_ok, wdsa2_er, wds20_ok, wds20_er, wds2d_ok, wds2d_er;
	uint32_t nas24, nas4d, nas1007, nasa1, nase4, nas_bc, nas_e03, nas_vp, wms20, dms2d, dad5561;
	uint32_t a1_pt, a1_ok, a1_er, e4_nat, e4_syn, e6_pt, n4b_tx;
	uint32_t ds_pol, ds_pres, ds_abs, ds_s0, ds_s1, ds_tgt, ds_trig, ds_def, ds_em;
	uint32_t wk_v, wk_s, wk_dv, wk_g, pbm_fo, uimc_d, uimc_f, wds_c7_tr, wds_c7_id;
	uint32_t dc_tx, dc_ok, dc_er;

	IOLockLock(g_bb->lock);
	memcpy(tx, g_bb->qmux.svc_tx, sizeof(tx));
	memcpy(rx, g_bb->qmux.svc_rx, sizeof(rx));
	memcpy(er, g_bb->qmux.svc_err, sizeof(er));
	act = g_bb->qmux.act_registered;
	id_c = g_bb->qmux.iccid_valid_mask;
	id_m = g_bb->qmux.imsi_valid_mask;
	b001 = g_bb->qmux.bsp_b001;
	b00c = g_bb->qmux.bsp_b00c_ind;
	a000 = g_bb->qmux.bsp_files_acked;
	u20_1 = g_bb->qmux.uim_0020_s1;
	u20_2 = g_bb->qmux.uim_0020_s2;
	u6e = g_bb->qmux.uim_006e_mapped;
	wda20_ok = g_bb->qmux.wda_0020_ok;
	wda20_er = g_bb->qmux.wda_0020_err;
	wdsa2_ok = g_bb->qmux.wds_00a2_ok;
	wdsa2_er = g_bb->qmux.wds_00a2_err;
	wds20_ok = g_bb->qmux.wds_0020_ok;
	wds20_er = g_bb->qmux.wds_0020_err;
	wds2d_ok = g_bb->qmux.wds_002d_ok;
	wds2d_er = g_bb->qmux.wds_002d_err;
	nas24 = g_bb->qmux.nas_0024_rx;
	nas4d = g_bb->qmux.nas_004d_rx;
	nas1007 = g_bb->qmux.nas_1007_tx;
	nasa1 = g_bb->qmux.nas_00a1_tx;
	nase4 = g_bb->qmux.nas_00e4_ind;
	a1_pt = g_bb->qmux.nas_00a1_pt_tx;
	a1_ok = g_bb->qmux.nas_00a1_rsp_ok;
	a1_er = g_bb->qmux.nas_00a1_rsp_err;
	e4_nat = g_bb->qmux.nas_00e4_native;
	e4_syn = g_bb->qmux.nas_00e4_synth;
	e6_pt = g_bb->qmux.nas_00e6_pt_tx;
	n4b_tx = g_bb->qmux.nas_004b_tx;
	nas_bc = g_bb->qmux.nas_mux_bind_cached;
	nas_e03 = g_bb->qmux.nas_0003_empty_ok;
	nas_vp = g_bb->qmux.nas_ims_voice_patched;
	wms20 = g_bb->qmux.wms_0020_tx;
	dms2d = g_bb->qmux.dms_002d_tx;
	dad5561 = g_bb->qmux.wds_5561_tx;
	ds_pol = g_bb->dsds.policy;
	ds_pres = g_bb->dsds.uim_present_mask;
	ds_abs = g_bb->dsds.uim_absent_mask;
	ds_s0 = g_bb->dsds.sub_srv[0];
	ds_s1 = g_bb->dsds.sub_srv[1];
	ds_tgt = g_bb->dsds.applied_mask;
	ds_trig = g_bb->dsds.auto_4b_triggers;
	ds_def = g_bb->dsds.call_defer_cnt;
	ds_em = g_bb->dsds.sub1_emerg_obs;
	wk_v = g_bb->wake_obs.voice_ind_cnt;
	wk_s = g_bb->wake_obs.wms_ind_cnt;
	wk_dv = g_bb->wake_obs.dark_voice_wakes;
	wk_g = g_bb->wake_obs.dark_voice_gap_max_ms;
	pbm_fo = g_bb->qmux.pbm_000d_fanout;
	uimc_d = g_bb->uim_coal.coalesced_cnt;
	uimc_f = g_bb->uim_coal.flushed_cnt;
	wds_c7_tr = g_bb->qmux.wds_00c7_translated;
	wds_c7_id = g_bb->qmux.wds_00c7_idemp;
	dc_tx = g_bb->qmux.nas_dc_tx;
	dc_ok = g_bb->qmux.nas_dc_rsp_ok;
	dc_er = g_bb->qmux.nas_dc_rsp_err;
	IOLockUnlock(g_bb->lock);

	uint32_t app_uc = __atomic_load_n(&g_bb->stat_appender_uc, __ATOMIC_RELAXED);
	uint32_t app_calls = __atomic_load_n(&g_bb->stat_appender_calls, __ATOMIC_RELAXED);

	int n = snprintf(out, cap,
	    "svc(wds=%u/%u/%u dms=%u/%u/%u nas=%u/%u/%u qos=%u/%u/%u wms=%u/%u/%u voi=%u/%u/%u "
	    "uim=%u/%u/%u wda=%u/%u/%u pdc=%u/%u/%u dsd=%u/%u/%u bsp=%u/%u/%u vin=%u/%u/%u oth=%u/%u/%u) "
	    "ms(act=%u id=0x%x/0x%x b001=%u b00c=%u a000=%u u20=%u/%u u6e=%u "
	    "wda20=%u/%u wdsa2=%u/%u wds20=%u/%u wds2d=%u/%u nas24=%u nas4d=%u dms2d=%u app=%u/%u dad5561=%u) "
	    "ims(1007=%u,a1=%u,e4=%u) wms20=%u nasmux(bind=%u,e03=%u,v=%u) "
	    "a1pt(tx=%u,ok=%u,er=%u,e4n=%u,e4s=%u,e6=%u,4b=%u) "
	    "dsds(p=%u,sim=0x%x/0x%x,srv=%u/%u,tgt=0x%x,t=%u,d=%u,em=%u) "
	    "wk(v=%u,s=%u,dv=%u,g=%u) pbm=%u uimc=%u/%u c7=%u/%u dc=%u/%u/%u",
	    tx[HAKIOS_BB_BKT_WDS], rx[HAKIOS_BB_BKT_WDS], er[HAKIOS_BB_BKT_WDS],
	    tx[HAKIOS_BB_BKT_DMS], rx[HAKIOS_BB_BKT_DMS], er[HAKIOS_BB_BKT_DMS],
	    tx[HAKIOS_BB_BKT_NAS], rx[HAKIOS_BB_BKT_NAS], er[HAKIOS_BB_BKT_NAS],
	    tx[HAKIOS_BB_BKT_QOS], rx[HAKIOS_BB_BKT_QOS], er[HAKIOS_BB_BKT_QOS],
	    tx[HAKIOS_BB_BKT_WMS], rx[HAKIOS_BB_BKT_WMS], er[HAKIOS_BB_BKT_WMS],
	    tx[HAKIOS_BB_BKT_VOICE], rx[HAKIOS_BB_BKT_VOICE], er[HAKIOS_BB_BKT_VOICE],
	    tx[HAKIOS_BB_BKT_UIM], rx[HAKIOS_BB_BKT_UIM], er[HAKIOS_BB_BKT_UIM],
	    tx[HAKIOS_BB_BKT_WDA], rx[HAKIOS_BB_BKT_WDA], er[HAKIOS_BB_BKT_WDA],
	    tx[HAKIOS_BB_BKT_PDC], rx[HAKIOS_BB_BKT_PDC], er[HAKIOS_BB_BKT_PDC],
	    tx[HAKIOS_BB_BKT_DSD], rx[HAKIOS_BB_BKT_DSD], er[HAKIOS_BB_BKT_DSD],
	    tx[HAKIOS_BB_BKT_BSP], rx[HAKIOS_BB_BKT_BSP], er[HAKIOS_BB_BKT_BSP],
	    tx[HAKIOS_BB_BKT_VINYL], rx[HAKIOS_BB_BKT_VINYL], er[HAKIOS_BB_BKT_VINYL],
	    tx[HAKIOS_BB_BKT_OTHER], rx[HAKIOS_BB_BKT_OTHER], er[HAKIOS_BB_BKT_OTHER],
	    act, id_c, id_m, b001, b00c, a000, u20_1, u20_2, u6e,
	    wda20_ok, wda20_er, wdsa2_ok, wdsa2_er, wds20_ok, wds20_er, wds2d_ok, wds2d_er,
	    nas24, nas4d, dms2d, app_uc, app_calls, dad5561,
	    nas1007, nasa1, nase4, wms20, nas_bc, nas_e03, nas_vp,
	    a1_pt, a1_ok, a1_er, e4_nat, e4_syn, e6_pt, n4b_tx,
	    ds_pol, ds_pres, ds_abs, ds_s0, ds_s1, ds_tgt, ds_trig, ds_def, ds_em,
	    wk_v, wk_s, wk_dv, wk_g, pbm_fo, uimc_d, uimc_f, wds_c7_tr, wds_c7_id,
	    dc_tx, dc_ok, dc_er);
	if (n < 0) {
		out[0] = '\0';
		return 0U;
	}
	return ((size_t)n >= cap) ? (cap - 1U) : (size_t)n;
}

} /* anonymous namespace */

extern "C" bool
hakios_bb_bridge_enabled(void)
{
	if (g_bb_enabled_cached < 0) {
		uint32_t en = 0U;
		g_bb_enabled_cached = (PE_parse_boot_argn("bb", &en, sizeof(en)) && en != 0U) ? 1 : 0;
	}
	return g_bb_enabled_cached != 0;
}

extern "C" bool
hakios_bb_bridge_start(void)
{
	if (!hakios_bb_bridge_enabled()) {
		return false;
	}
	if (g_bb != nullptr && g_bb->published) {
		return true;
	}
	IOService *res = IOService::getResourceService();
	if (res == nullptr) {
		return false;
	}

	hakios_bb_runtime *rt = static_cast<hakios_bb_runtime *>(IOMallocData(sizeof(*rt)));
	if (rt == nullptr) {
		return false;
	}
	memset(rt, 0, sizeof(*rt));
	rt->lock = IOLockAlloc();
	rt->complete_call = thread_call_allocate(bb_complete_reads_call, nullptr);
	rt->uim_coal_call = thread_call_allocate(bb_uim_coal_flush_call, nullptr);
	if (rt->lock == nullptr || rt->complete_call == nullptr || rt->uim_coal_call == nullptr) {
		if (rt->uim_coal_call != nullptr) {
			thread_call_free(rt->uim_coal_call);
		}
		if (rt->complete_call != nullptr) {
			thread_call_free(rt->complete_call);
		}
		if (rt->lock != nullptr) {
			IOLockFree(rt->lock);
		}
		IOFreeData(rt, sizeof(*rt));
		return false;
	}

	uint32_t fake_boot = 0U;
	uint32_t mpss_probe = 0U;
	(void)PE_parse_boot_argn("bb_fake_boot", &fake_boot, sizeof(fake_boot));
	(void)PE_parse_boot_argn("mpss_probe", &mpss_probe, sizeof(mpss_probe));
	rt->fake_boot = (fake_boot != 0U);

	hakios_bb_qmux_init(&rt->qmux);
	hakios_bb_sahara_init(&rt->sahara, 0x15U);
	hakios_bb_ctrl_init(&rt->ctrl);
	bb_initial_boot_state(rt->fake_boot, mpss_probe,
	    &rt->ctrl.in_reset, &rt->bootstage, &rt->modem_ready);

	uint32_t ep_type = HAKIOS_BB_IPA_EP_EMBEDDED;
	uint32_t ep_iface = HAKIOS_BB_IPA_IFACE_DEFAULT;
	uint32_t nas_a1_pt = 1U;
	uint32_t nas_dc_en = 1U;
	uint32_t active_subs = 0U;
	(void)PE_parse_boot_argn("bb_ipa_ep", &ep_type, sizeof(ep_type));
	(void)PE_parse_boot_argn("bb_ipa_iface", &ep_iface, sizeof(ep_iface));
	(void)PE_parse_boot_argn("bb_nas_callstate_pt", &nas_a1_pt, sizeof(nas_a1_pt));
	(void)PE_parse_boot_argn("bb_data_centric", &nas_dc_en, sizeof(nas_dc_en));
	(void)PE_parse_boot_argn("bb_active_subs", &active_subs, sizeof(active_subs));
	if (active_subs > 3U) {
		active_subs = 3U;
	}
	hakios_bb_qmux_set_ipa_ep(&rt->qmux, ep_type, ep_iface);
	hakios_bb_qmux_set_nas_callstate_pt(&rt->qmux, nas_a1_pt != 0U);
	hakios_bb_qmux_set_nas_data_centric(&rt->qmux, nas_dc_en != 0U);
	hakios_bb_qmux_set_active_subs(&rt->qmux, (uint8_t)active_subs);
	bb_dsds_init(&rt->dsds, (uint8_t)active_subs);
	bb_uim_coal_init(&rt->uim_coal);

	g_bb = rt;

	/* 1. Publish /baseband DT node before PID 1 */
	bb_publish_dt_node();

	/* 2. Publish AppleBaseband, AppleBasebandPCI, Control, 18 Interfaces, PDP Manager, IPAppender */
	uint32_t made = 0U;
	rt->svc_bb = bb_publish_svc<AppleBaseband>(res);
	if (rt->svc_bb != nullptr) {
		made++;
	}
	rt->svc_pci = bb_publish_svc<AppleBasebandPCI>(res);
	IOService *pci_parent = (rt->svc_pci != nullptr) ? static_cast<IOService *>(rt->svc_pci) : res;
	if (rt->svc_pci != nullptr) {
		made++;
	}
	rt->svc_ctrl = bb_publish_svc<AppleBasebandPCIControl>(pci_parent);
	if (rt->svc_ctrl != nullptr) {
		rt->svc_ctrl->setBootstageProperty(rt->bootstage, rt->modem_ready);
		made++;
	}
	for (uint32_t c = 0U; c < (uint32_t)HAKIOS_BB_CH_COUNT; c++) {
		rt->svc_ifaces[c] = bb_publish_svc<AppleBasebandPCIInterface>(pci_parent, c);
		if (rt->svc_ifaces[c] != nullptr) {
			made++;
		}
	}
	rt->svc_pdp_mgr = bb_publish_svc<AppleBasebandPCIMAVPDPManager>(pci_parent);
	if (rt->svc_pdp_mgr != nullptr) {
		made++;
	}
	rt->svc_appender = bb_publish_svc<AppleIPAppender>(res);
	if (rt->svc_appender != nullptr) {
		made++;
	}

	rt->published = true;
	IOLog("HakiosBaseband: published %u/%u services (fake_boot=%u bootstage=%d in_reset=%u mpss_probe=%u ipa_ep=%u/%u a1_pt=%u asubs=%u)\n",
	    made, 5U + (uint32_t)HAKIOS_BB_CH_COUNT, rt->fake_boot ? 1U : 0U,
	    rt->bootstage, (unsigned)rt->ctrl.in_reset, (unsigned)mpss_probe, ep_type, ep_iface,
	    (nas_a1_pt != 0U) ? 1U : 0U, (unsigned)active_subs);
	return true;
}

extern "C" void
hakios_bb_bridge_bind_transport(hakios_bb_qrtr_tx_fn tx_fn, hakios_bb_qrtr_del_fn del_fn, void *ctx)
{
	if (g_bb == nullptr || g_bb->lock == nullptr) {
		return;
	}
	IOLockLock(g_bb->lock);
	g_bb->tx_fn = tx_fn;
	g_bb->del_fn = del_fn;
	g_bb->transport_ctx = ctx;
	IOLockUnlock(g_bb->lock);
}

extern "C" void
hakios_bb_bridge_server_new(uint32_t service, uint32_t ver_inst, uint32_t node, uint32_t port)
{
	if (g_bb == nullptr || g_bb->lock == nullptr) {
		return;
	}
	IOLockLock(g_bb->lock);
	(void)hakios_bb_qmux_server_new(&g_bb->qmux, service, ver_inst, node, port);
	IOLockUnlock(g_bb->lock);
}

extern "C" void
hakios_bb_bridge_server_del(uint32_t service, uint32_t node, uint32_t port)
{
	if (g_bb == nullptr || g_bb->lock == nullptr) {
		return;
	}
	uint8_t revoke_bufs[16][64];
	uint32_t revoke_lens[16];
	uint8_t revoke_chs[16];
	uint8_t *ptrs[16];

	/* D3-5 + D2-5: drain ALL matching clients in 16-entry batches, allocating outside g_bb->lock. */
	const uint32_t max_rounds = (HAKIOS_BB_MAX_CLIENTS + 15U) / 16U + 1U;
	for (uint32_t round = 0U; round < max_rounds; round++) {
		IOLockLock(g_bb->lock);
		uint32_t n = hakios_bb_qmux_server_del(&g_bb->qmux, service, node, port,
		    revoke_bufs, revoke_lens, revoke_chs, 16U);
		IOLockUnlock(g_bb->lock);

		if (n == 0U) {
			break;
		}
		for (uint32_t i = 0U; i < n; i++) {
			ptrs[i] = nullptr;
			if (revoke_lens[i] > 0U && revoke_lens[i] <= 64U) {
				ptrs[i] = static_cast<uint8_t *>(IOMallocData(revoke_lens[i]));
				if (ptrs[i] != nullptr) {
					memcpy(ptrs[i], revoke_bufs[i], revoke_lens[i]);
				}
			}
		}

		IOLockLock(g_bb->lock);
		for (uint32_t i = 0U; i < n; i++) {
			uint32_t ch_idx = bb_qmux_to_ch(revoke_chs[i]);
			if (ptrs[i] == nullptr) {
				if (ch_idx < (uint32_t)HAKIOS_BB_CH_COUNT) {
					g_bb->ch[ch_idx].frames_dropped++;
				}
				continue;
			}
			if (bb_ch_push_owned_locked(ch_idx, ptrs[i], revoke_lens[i])) {
				ptrs[i] = nullptr;
			}
		}
		IOLockUnlock(g_bb->lock);

		for (uint32_t i = 0U; i < n; i++) {
			if (ptrs[i] != nullptr) {
				IOFreeData(ptrs[i], revoke_lens[i]);
				ptrs[i] = nullptr;
			}
		}
		if (n < 16U) {
			break;
		}
	}
}

extern "C" int
hakios_bb_bridge_qrtr_rx(uint32_t dst_port, uint32_t src_node, uint32_t /*src_port*/,
    const void *sdu, uint32_t len)
{
	if (dst_port < HAKIOS_BB_QRTR_PORT_BASE ||
	    dst_port >= HAKIOS_BB_QRTR_PORT_BASE + HAKIOS_BB_MAX_CLIENTS) {
		return 0;
	}
	if (g_bb == nullptr || g_bb->lock == nullptr || sdu == nullptr) {
		return 1;
	}
	bb_qmux_rx_stage *stage = static_cast<bb_qmux_rx_stage *>(IOMallocData(sizeof(*stage)));
	if (stage == nullptr) {
		IOLockLock(g_bb->lock);
		g_bb->ch[HAKIOS_BB_CH_QMUX1].frames_dropped++;
		IOLockUnlock(g_bb->lock);
		return 1;
	}

	uint8_t dad_bufs[HAKIOS_BB_DAD_IND_MAX_FRAMES][HAKIOS_BB_DAD_IND_FRAME_CAP];
	uint32_t dad_lens[HAKIOS_BB_DAD_IND_MAX_FRAMES];
	uint8_t dad_chs[HAKIOS_BB_DAD_IND_MAX_FRAMES];
	uint32_t ndad = 0U;
	struct hakios_bb_nas_target nas_tgts[HAKIOS_BB_NAS_FANOUT_MAX];
	uint32_t nnas = 0U;
	struct hakios_bb_nas_target pbm_tgts[HAKIOS_BB_PBM_FANOUT_MAX];
	uint32_t npbm = 0U;
	bool uim_coal_ind_ready = false;
	uint8_t uim_coal_kind = 0U;
	uint8_t uim_coal_pres = 0U;
	uint8_t *coal_drop_data = nullptr;
	uint32_t coal_drop_len = 0U;

	IOLockLock(g_bb->lock);
	struct hakios_bb_qmux_result r = hakios_bb_qmux_from_modem(&g_bb->qmux,
	    dst_port, src_node, static_cast<const uint8_t *>(sdu), len,
	    stage->host[0], stage->host[1], HAKIOS_BB_FRAME_MAX);
	if (r.action == HAKIOS_BB_ACT_TO_HOST && len >= 5U) {
		const uint8_t *sb = static_cast<const uint8_t *>(sdu);
		uint16_t smsg = (uint16_t)((uint16_t)sb[3] | ((uint16_t)sb[4] << 8));
		uint16_t serr = (r.evt_has_err != 0U) ? r.evt_qmi_err : 0U;
		bb_recent_qmi_push(&g_bb->recent_qmi, 1U, r.service, r.cid, sb[0], smsg, serr);
		bb_wake_observe_rx(&g_bb->wake_obs, r.service, sb[0], smsg, bb_now_ms());
		if (r.service == HAKIOS_BB_SVC_WDS &&
		    sb[0] == HAKIOS_BB_QMI_FLAG_RESP &&
		    smsg == 0x002DU && r.evt_has_err == 0U) {
			ndad = hakios_bb_qmux_replay_ipv6_dad(&g_bb->qmux, r.channel, r.cid,
			    dad_bufs, dad_lens, dad_chs, HAKIOS_BB_DAD_IND_MAX_FRAMES);
			for (uint32_t i = 0U; i < ndad; i++) {
				bb_recent_qmi_push(&g_bb->recent_qmi, 2U, HAKIOS_BB_SVC_WDS,
				    dad_bufs[i][5], HAKIOS_BB_QMI_FLAG_IND,
				    HAKIOS_BB_WDS_DAD_COMPLETE_IND, 0U);
			}
		}
		if (r.evt_nas_fanout_sub != 0U && r.host_count > 0U &&
		    r.host_len[0] >= HAKIOS_BB_QMUX_HDR_LEN && r.host_len[0] <= HAKIOS_BB_FRAME_MAX) {
			nnas = hakios_bb_qmux_nas_ind_targets(&g_bb->qmux,
			    (uint8_t)(r.evt_nas_fanout_sub - 1U), r.host_ch[0], r.cid,
			    nas_tgts, HAKIOS_BB_NAS_FANOUT_MAX);
		}
		if (r.evt_pbm_fanout != 0U && r.host_count > 0U &&
		    r.host_len[0] >= HAKIOS_BB_QMUX_HDR_LEN && r.host_len[0] <= HAKIOS_BB_FRAME_MAX) {
			npbm = hakios_bb_qmux_pbm_ind_targets(&g_bb->qmux,
			    r.host_ch[0], r.cid, pbm_tgts, HAKIOS_BB_PBM_FANOUT_MAX);
			g_bb->qmux.pbm_000d_fanout += npbm;
		}
		if (r.service == HAKIOS_BB_SVC_UIM) {
			uint8_t uk = 0U, up = 0U, ua = 0U;
			bool uind = false;
			if (bb_uim_parse_sdu_pres(sb, len, &uk, &uind, &up, &ua)) {
				bb_dsds_record_uim_sample(&g_bb->dsds, up, ua);
				if (!uind) {
					bb_uim_coal_observe_resp(&g_bb->uim_coal, r.channel, r.cid,
					    uk, up, &coal_drop_data, &coal_drop_len);
				} else if (r.host_count == 1U) {
					uim_coal_ind_ready = true;
					uim_coal_kind = uk;
					uim_coal_pres = up;
				}
			}
		} else if (r.service == HAKIOS_BB_SVC_NAS) {
			if (dst_port == HAKIOS_BB_NAS_POOL_PORT(0U)) {
				(void)bb_dsds_observe_nas_sdu(&g_bb->dsds, 0U, sb, len);
			} else if (dst_port == HAKIOS_BB_NAS_POOL_PORT(1U)) {
				(void)bb_dsds_observe_nas_sdu(&g_bb->dsds, 1U, sb, len);
			}
		}
	}
	bool dsds_armed = bb_dsds_sync_qmux(&g_bb->dsds, &g_bb->qmux);
	bool want_4b_wake = dsds_armed || hakios_bb_qmux_has_pending_active_subs(&g_bb->qmux) ||
	    hakios_bb_qmux_has_pending_nas_dc(&g_bb->qmux);
	IOLockUnlock(g_bb->lock);

	if (coal_drop_data != nullptr) {
		IOFreeData(coal_drop_data, coal_drop_len);
		coal_drop_data = nullptr;
		coal_drop_len = 0U;
	}
	if (want_4b_wake) {
		bb_notify_tx_wake_unlocked();
	}

	uint8_t *hbufs[2U + HAKIOS_BB_DAD_IND_MAX_FRAMES + HAKIOS_BB_NAS_FANOUT_MAX + HAKIOS_BB_PBM_FANOUT_MAX];
	uint32_t hlens[2U + HAKIOS_BB_DAD_IND_MAX_FRAMES + HAKIOS_BB_NAS_FANOUT_MAX + HAKIOS_BB_PBM_FANOUT_MAX];
	uint32_t hchs[2U + HAKIOS_BB_DAD_IND_MAX_FRAMES + HAKIOS_BB_NAS_FANOUT_MAX + HAKIOS_BB_PBM_FANOUT_MAX];
	uint32_t nhost = 0U;

	if (r.action == HAKIOS_BB_ACT_TO_HOST) {
		for (uint32_t i = 0U; i < r.host_count && i < 2U; i++) {
			if (r.host_len[i] > 0U && r.host_len[i] <= HAKIOS_BB_FRAME_MAX &&
			    r.host_ch[i] < HAKIOS_BB_QMUX_CHANNELS) {
				hchs[nhost] = bb_qmux_to_ch(r.host_ch[i]);
				hlens[nhost] = r.host_len[i];
				hbufs[nhost] = static_cast<uint8_t *>(IOMallocData(hlens[nhost]));
				if (hbufs[nhost] != nullptr) {
					memcpy(hbufs[nhost], stage->host[i], hlens[nhost]);
				}
				nhost++;
			}
		}
		for (uint32_t i = 0U; i < ndad && i < HAKIOS_BB_DAD_IND_MAX_FRAMES; i++) {
			if (dad_lens[i] > 0U && dad_lens[i] <= HAKIOS_BB_DAD_IND_FRAME_CAP &&
			    dad_chs[i] < HAKIOS_BB_QMUX_CHANNELS) {
				hchs[nhost] = bb_qmux_to_ch(dad_chs[i]);
				hlens[nhost] = dad_lens[i];
				hbufs[nhost] = static_cast<uint8_t *>(IOMallocData(hlens[nhost]));
				if (hbufs[nhost] != nullptr) {
					memcpy(hbufs[nhost], dad_bufs[i], hlens[nhost]);
				}
				nhost++;
			}
		}
		for (uint32_t i = 0U; i < nnas && i < HAKIOS_BB_NAS_FANOUT_MAX; i++) {
			if (nas_tgts[i].channel < HAKIOS_BB_QMUX_CHANNELS &&
			    r.host_len[0] >= HAKIOS_BB_QMUX_HDR_LEN &&
			    r.host_len[0] <= HAKIOS_BB_FRAME_MAX) {
				hchs[nhost] = bb_qmux_to_ch(nas_tgts[i].channel);
				hlens[nhost] = r.host_len[0];
				hbufs[nhost] = static_cast<uint8_t *>(IOMallocData(hlens[nhost]));
				if (hbufs[nhost] != nullptr) {
					memcpy(hbufs[nhost], stage->host[0], hlens[nhost]);
					hbufs[nhost][5] = nas_tgts[i].cid;
				}
				nhost++;
			}
		}
		for (uint32_t i = 0U; i < npbm && i < HAKIOS_BB_PBM_FANOUT_MAX; i++) {
			if (pbm_tgts[i].channel < HAKIOS_BB_QMUX_CHANNELS &&
			    r.host_len[0] >= HAKIOS_BB_QMUX_HDR_LEN &&
			    r.host_len[0] <= HAKIOS_BB_FRAME_MAX) {
				hchs[nhost] = bb_qmux_to_ch(pbm_tgts[i].channel);
				hlens[nhost] = r.host_len[0];
				hbufs[nhost] = static_cast<uint8_t *>(IOMallocData(hlens[nhost]));
				if (hbufs[nhost] != nullptr) {
					memcpy(hbufs[nhost], stage->host[0], hlens[nhost]);
					hbufs[nhost][5] = pbm_tgts[i].cid;
				}
				nhost++;
			}
		}
	}
	IOFreeData(stage, sizeof(*stage));

	if (nhost > 0U) {
		uint64_t uim_new_deadline = 0ULL;
		bool arm_uim_timer = false;
		uint64_t arm_uim_deadline = 0ULL;
		if (uim_coal_ind_ready && nhost == 1U && hbufs[0] != nullptr) {
			clock_interval_to_deadline(BB_UIM_COAL_WINDOW_MS,
			    kMillisecondScale, &uim_new_deadline);
		}
		IOLockLock(g_bb->lock);
		if (uim_coal_ind_ready && nhost == 1U && hbufs[0] != nullptr) {
			if (bb_uim_coal_on_ind(&g_bb->uim_coal, r.host_ch[0], r.cid,
			    uim_coal_kind, uim_coal_pres, hbufs[0], hlens[0], uim_new_deadline,
			    &coal_drop_data, &coal_drop_len,
			    &arm_uim_timer, &arm_uim_deadline) == BB_UIM_COAL_HELD) {
				hbufs[0] = nullptr;
				nhost = 0U;
			}
		}
		for (uint32_t i = 0U; i < nhost; i++) {
			if (hbufs[i] == nullptr) {
				if (hchs[i] < (uint32_t)HAKIOS_BB_CH_COUNT) {
					g_bb->ch[hchs[i]].frames_dropped++;
				}
				continue;
			}
			if (bb_ch_push_owned_locked(hchs[i], hbufs[i], hlens[i])) {
				hbufs[i] = nullptr;
			}
		}
		IOLockUnlock(g_bb->lock);

		if (coal_drop_data != nullptr) {
			IOFreeData(coal_drop_data, coal_drop_len);
			coal_drop_data = nullptr;
			coal_drop_len = 0U;
		}
		if (arm_uim_timer && g_bb->uim_coal_call != nullptr) {
			thread_call_enter_delayed(g_bb->uim_coal_call, arm_uim_deadline);
		}
		for (uint32_t i = 0U; i < nhost; i++) {
			if (hbufs[i] != nullptr) {
				IOFreeData(hbufs[i], hlens[i]);
			}
		}
		if (ndad > 0U) {
			uint64_t dkey = (0x5561ULL << 32) | ((uint64_t)r.cid << 8) | 2ULL;
			if (bb_log_dedup_try(g_bb->dedup_qmi_ms, HAKIOS_BB_DEDUP_QMI_MS_CAP, dkey) &&
			    __atomic_fetch_add(&g_bb->log_dad_5561, 1U, __ATOMIC_RELAXED) < 8U) {
				IOLog("HakiosBaseband: proxy-dad wds_5561 replay cid=%u sent=%u\n",
				    (unsigned)r.cid, (unsigned)ndad);
			}
		}
		if (nhost > 0U) {
			if (hchs[0] == (uint32_t)HAKIOS_BB_CH_QMUX1) {
				(void)__atomic_fetch_add(&g_bb->stat_qmux1_rx, 1U, __ATOMIC_RELAXED);
			} else if (hchs[0] == (uint32_t)HAKIOS_BB_CH_QMUX2) {
				(void)__atomic_fetch_add(&g_bb->stat_qmux2_rx, 1U, __ATOMIC_RELAXED);
			}
		}
	}
	if (r.action == HAKIOS_BB_ACT_DROP &&
	    r.evt_ms_kind != (uint8_t)HAKIOS_BB_MS_NAS_004B_RSP &&
	    r.evt_ms_kind != (uint8_t)HAKIOS_BB_MS_NAS_DC_RSP &&
	    __atomic_fetch_add(&g_bb->log_drop, 1U, __ATOMIC_RELAXED) < 24U) {
		const uint8_t *sb = static_cast<const uint8_t *>(sdu);
		uint16_t msgid = (len >= 5U)
		    ? (uint16_t)((uint16_t)sb[3] | ((uint16_t)sb[4] << 8)) : 0xFFFFU;
		IOLog("HakiosBaseband: drop dir=modem port=0x%x src=%u msg=0x%04x len=%u\n",
		    (unsigned)dst_port, (unsigned)src_node, (unsigned)msgid, (unsigned)len);
	}
	bb_log_qmux_event(r);
	return 1;
}

extern "C" void
hakios_bb_bridge_poll(void)
{
	if (g_bb == nullptr || g_bb->lock == nullptr) {
		return;
	}
	bb_tx_item batch[16];
	uint32_t ntx = 0U;
	hakios_bb_qrtr_tx_fn tx_fn = nullptr;
	hakios_bb_qrtr_del_fn del_fn = nullptr;
	void *tctx = nullptr;

	IOLockLock(g_bb->lock);
	tx_fn = g_bb->tx_fn;
	del_fn = g_bb->del_fn;
	tctx = g_bb->transport_ctx;
	while (g_bb->tx_count > 0U && ntx < 16U) {
		batch[ntx++] = g_bb->txq[g_bb->tx_head];
		g_bb->txq[g_bb->tx_head].data = nullptr;
		g_bb->txq[g_bb->tx_head].len = 0U;
		g_bb->tx_head = (g_bb->tx_head + 1U) % HAKIOS_BB_TX_QUEUE_CAP;
		g_bb->tx_count--;
	}
	IOLockUnlock(g_bb->lock);

	uint32_t requeue_start = ntx;
	uint32_t dropped = 0U;
	uint32_t requeued = 0U;

	for (uint32_t i = 0U; i < ntx; i++) {
		if (batch[i].data == nullptr) {
			continue;
		}
		if (tx_fn == nullptr) {
			IOFreeData(batch[i].data, batch[i].len);
			batch[i].data = nullptr;
			dropped++;
			continue;
		}
		int rc = tx_fn(tctx, batch[i].local_port, batch[i].dst_node,
		    batch[i].dst_port, batch[i].data, batch[i].len);
		if (rc == EAGAIN || rc == -EAGAIN) {
			uint64_t now = 0ULL;
			uint64_t new_deadline = 0ULL;
			clock_get_uptime(&now);
			if (batch[i].deadline_abstime == 0ULL) {
				clock_interval_to_deadline(HAKIOS_BB_TX_EAGAIN_TIMEOUT_MS,
				    kMillisecondScale, &new_deadline);
			}
			if (bb_tx_should_requeue(rc, &batch[i], now, new_deadline)) {
				requeue_start = i;
				requeued++;
				break;
			}
			/* Exceeded retry cap (40) or timeout (2000 ms): drop expired head frame, keep trailing order */
			if (__atomic_fetch_add(&g_bb->log_drop, 1U, __ATOMIC_RELAXED) < 24U) {
				uint16_t msgid = (batch[i].len >= 5U)
				    ? (uint16_t)((uint16_t)batch[i].data[3] | ((uint16_t)batch[i].data[4] << 8))
				    : 0xFFFFU;
				IOLog("HakiosBaseband: drop dir=tx_eagain port=0x%x->%u:%u msg=0x%04x len=%u retries=%u\n",
				    (unsigned)batch[i].local_port, (unsigned)batch[i].dst_node,
				    (unsigned)batch[i].dst_port, (unsigned)msgid,
				    (unsigned)batch[i].len, (unsigned)batch[i].retries);
			}
			IOFreeData(batch[i].data, batch[i].len);
			batch[i].data = nullptr;
			dropped++;
			if (i + 1U < ntx) {
				requeue_start = i + 1U;
			}
			break;
		}
		if (rc != 0 && __atomic_fetch_add(&g_bb->log_drop, 1U, __ATOMIC_RELAXED) < 24U) {
			uint16_t msgid = (batch[i].len >= 5U)
			    ? (uint16_t)((uint16_t)batch[i].data[3] | ((uint16_t)batch[i].data[4] << 8))
			    : 0xFFFFU;
			IOLog("HakiosBaseband: drop dir=tx_err port=0x%x->%u:%u msg=0x%04x len=%u rc=%d\n",
			    (unsigned)batch[i].local_port, (unsigned)batch[i].dst_node,
			    (unsigned)batch[i].dst_port, (unsigned)msgid,
			    (unsigned)batch[i].len, rc);
		}
		IOFreeData(batch[i].data, batch[i].len);
		batch[i].data = nullptr;
		if (rc != 0) {
			dropped++;
		}
	}

	if (requeue_start < ntx || dropped > 0U || requeued > 0U) {
		IOLockLock(g_bb->lock);
		if (requeue_start < ntx) {
			dropped += bb_txq_requeue_front(g_bb->txq, &g_bb->tx_head, &g_bb->tx_count,
			    batch, requeue_start, ntx);
		}
		g_bb->tx_dropped += dropped;
		g_bb->tx_eagain_requeues += requeued;
		IOLockUnlock(g_bb->lock);

		/* Free any overflow items strictly outside g_bb->lock */
		for (uint32_t i = requeue_start; i < ntx; i++) {
			if (batch[i].data != nullptr) {
				IOFreeData(batch[i].data, batch[i].len);
				batch[i].data = nullptr;
			}
		}
	}
	/* Optional boot-idle NAS 0x004B SetDualStandbyPref (only when bb_active_subs=1..3, never during active call) */
	if (tx_fn != nullptr) {
		uint32_t lp4b = 0U, n4b = 0U, p4b = 0U, len4b = 0U;
		uint16_t txn4b = 0U;
		uint8_t sdu4b[24];
		uint8_t mask4b = 0U;
		bool send4b = false;

		IOLockLock(g_bb->lock);
		if (hakios_bb_qmux_poll_active_subs_req(&g_bb->qmux, &lp4b, &n4b, &p4b,
		    &txn4b, sdu4b, (uint32_t)sizeof(sdu4b), &len4b)) {
			mask4b = g_bb->qmux.active_subs_mask;
			send4b = true;
		}
		IOLockUnlock(g_bb->lock);

		if (send4b) {
			int rc4b = tx_fn(tctx, lp4b, n4b, p4b, sdu4b, len4b);
			if (rc4b == EAGAIN || rc4b == -EAGAIN) {
				IOLockLock(g_bb->lock);
				hakios_bb_qmux_retry_active_subs(&g_bb->qmux, txn4b);
				g_bb->tx_eagain_requeues++;
				IOLockUnlock(g_bb->lock);
			} else if (rc4b == 0) {
				if (__atomic_fetch_add(&g_bb->log_nas_004b_tx, 1U, __ATOMIC_RELAXED) < 8U) {
					IOLog("HakiosBaseband: nas_004b_tx mask=0x%x port=0x%x->%u:%u len=%u\n",
					    (unsigned)mask4b, (unsigned)lp4b, (unsigned)n4b, (unsigned)p4b,
					    (unsigned)len4b);
				}
			} else {
				IOLockLock(g_bb->lock);
				g_bb->tx_dropped++;
				IOLockUnlock(g_bb->lock);
				if (__atomic_fetch_add(&g_bb->log_drop, 1U, __ATOMIC_RELAXED) < 24U) {
					IOLog("HakiosBaseband: drop dir=tx_4b port=0x%x->%u:%u rc=%d\n",
					    (unsigned)lp4b, (unsigned)n4b, (unsigned)p4b, rc4b);
				}
			}
		}
		/* Wave-105: RAM-only NAS 0x0033 DATA_CENTRIC (TLV 0x17=0 POWER_CYCLE, TLV 0x21=2) per bound sub */
		for (uint32_t round = 0U; round < HAKIOS_BB_NAS_POOL_SUBS; round++) {
			uint8_t sub_dc = 0U;
			uint32_t lp_dc = 0U, n_dc = 0U, p_dc = 0U, len_dc = 0U;
			uint16_t txn_dc = 0U;
			uint8_t sdu_dc[24];
			bool send_dc = false;

			IOLockLock(g_bb->lock);
			if (hakios_bb_qmux_poll_nas_dc_req(&g_bb->qmux, &sub_dc, &lp_dc, &n_dc, &p_dc,
			    &txn_dc, sdu_dc, (uint32_t)sizeof(sdu_dc), &len_dc)) {
				send_dc = true;
			}
			IOLockUnlock(g_bb->lock);

			if (!send_dc) {
				break;
			}
			int rc_dc = tx_fn(tctx, lp_dc, n_dc, p_dc, sdu_dc, len_dc);
			if (rc_dc == EAGAIN || rc_dc == -EAGAIN) {
				IOLockLock(g_bb->lock);
				hakios_bb_qmux_retry_nas_dc(&g_bb->qmux, sub_dc, txn_dc);
				g_bb->tx_eagain_requeues++;
				IOLockUnlock(g_bb->lock);
				break;
			} else if (rc_dc == 0) {
				if (__atomic_fetch_add(&g_bb->log_nas_dc_tx, 1U, __ATOMIC_RELAXED) < 16U) {
					IOLog("HakiosBaseband: nas_dc_tx sub=%u port=0x%x->%u:%u len=%u\n",
					    (unsigned)sub_dc, (unsigned)lp_dc, (unsigned)n_dc, (unsigned)p_dc,
					    (unsigned)len_dc);
				}
			} else {
				IOLockLock(g_bb->lock);
				g_bb->tx_dropped++;
				IOLockUnlock(g_bb->lock);
				if (__atomic_fetch_add(&g_bb->log_drop, 1U, __ATOMIC_RELAXED) < 24U) {
					IOLog("HakiosBaseband: drop dir=tx_dc sub=%u port=0x%x->%u:%u rc=%d\n",
					    (unsigned)sub_dc, (unsigned)lp_dc, (unsigned)n_dc, (unsigned)p_dc, rc_dc);
				}
			}
		}
	}
	/*
	 * P0-3: Drain QRTR_PKT_DEL_CLIENT using peek -> send -> ack so GLINK EAGAIN never
	 * silently drops DEL_CLIENT or lets qmux_client_alloc() reuse a stale MPSS port.
	 */
	for (uint32_t round = 0U; round < 4U; round++) {
		uint32_t rel_ports[32];
		uint32_t ack_ports[32];
		uint32_t nrel = 0U;
		uint32_t nack = 0U;
		uint32_t del_eagain = 0U;

		IOLockLock(g_bb->lock);
		nrel = hakios_bb_qmux_peek_releases(&g_bb->qmux, rel_ports, 32U);
		IOLockUnlock(g_bb->lock);

		if (nrel == 0U) {
			break;
		}
		for (uint32_t i = 0U; i < nrel; i++) {
			if (del_fn == nullptr) {
				ack_ports[nack++] = rel_ports[i];
				continue;
			}
			int drc = del_fn(tctx, rel_ports[i]);
			if (drc == EAGAIN || drc == -EAGAIN) {
				del_eagain++;
				break;
			}
			if (drc != 0 && __atomic_fetch_add(&g_bb->log_drop, 1U, __ATOMIC_RELAXED) < 24U) {
				IOLog("HakiosBaseband: drop dir=del_err port=0x%x rc=%d\n",
				    (unsigned)rel_ports[i], drc);
			}
			ack_ports[nack++] = rel_ports[i];
		}
		if (nack > 0U || del_eagain > 0U) {
			IOLockLock(g_bb->lock);
			for (uint32_t i = 0U; i < nack; i++) {
				hakios_bb_qmux_ack_release(&g_bb->qmux, ack_ports[i]);
			}
			g_bb->del_eagain_requeues += del_eagain;
			IOLockUnlock(g_bb->lock);
		}
		if (del_eagain > 0U || nrel < 32U) {
			break;
		}
	}
}

extern "C" void
hakios_bb_bridge_ssr_notify(void)
{
	if (g_bb == nullptr || g_bb->lock == nullptr) {
		return;
	}
	uint8_t sync_bufs[HAKIOS_BB_QMUX_CHANNELS][32];
	uint32_t sync_lens[HAKIOS_BB_QMUX_CHANNELS] = { 0U, 0U };
	uint8_t *coal_stale[BB_UIM_COAL_SLOTS];
	uint32_t coal_stale_lens[BB_UIM_COAL_SLOTS];
	uint32_t ncoal_stale = 0U;

	if (g_bb->uim_coal_call != nullptr) {
		(void)thread_call_cancel(g_bb->uim_coal_call);
	}

	IOLockLock(g_bb->lock);
	(void)hakios_bb_qmux_ssr_reset(&g_bb->qmux, sync_bufs, sync_lens);
	bb_dsds_on_ssr(&g_bb->dsds);
	ncoal_stale = bb_uim_coal_reset_drain(&g_bb->uim_coal, coal_stale, coal_stale_lens, BB_UIM_COAL_SLOTS);
	g_bb->wake_obs.last_rx_ms = 0ULL;
	g_bb->appender.pdp_blocked_mask = 0U;
	memset(&g_bb->recent_qmi, 0, sizeof(g_bb->recent_qmi));
	__atomic_store_n(&g_bb->log_qmi_err, 0U, __ATOMIC_RELAXED);
	__atomic_store_n(&g_bb->log_qmi_unsupp, 0U, __ATOMIC_RELAXED);
	__atomic_store_n(&g_bb->log_wms_err, 0U, __ATOMIC_RELAXED);
	__atomic_store_n(&g_bb->log_wms_probe, 0U, __ATOMIC_RELAXED);
	__atomic_store_n(&g_bb->log_qmi_ms, 0U, __ATOMIC_RELAXED);
	__atomic_store_n(&g_bb->log_ims_wms_ms, 0U, __ATOMIC_RELAXED);
	__atomic_store_n(&g_bb->log_nas_ims_pref, 0U, __ATOMIC_RELAXED);
	__atomic_store_n(&g_bb->log_nas_00a1_rsp, 0U, __ATOMIC_RELAXED);
	__atomic_store_n(&g_bb->log_nas_004b_tx, 0U, __ATOMIC_RELAXED);
	__atomic_store_n(&g_bb->log_nas_004b_rsp, 0U, __ATOMIC_RELAXED);
	__atomic_store_n(&g_bb->log_nas_dc_tx, 0U, __ATOMIC_RELAXED);
	__atomic_store_n(&g_bb->log_nas_dc_rsp, 0U, __ATOMIC_RELAXED);
	__atomic_store_n(&g_bb->log_drop, 0U, __ATOMIC_RELAXED);
	__atomic_store_n(&g_bb->log_dad_5561, 0U, __ATOMIC_RELAXED);
	__atomic_store_n(&g_bb->log_bb_reset, 0U, __ATOMIC_RELAXED);
	__atomic_store_n(&g_bb->log_pdp_block, 0U, __ATOMIC_RELAXED);
	__atomic_store_n(&g_bb->log_ctl_sync, 0U, __ATOMIC_RELAXED);
	bb_log_dedup_reset(g_bb->dedup_qmi_err, HAKIOS_BB_DEDUP_QMI_ERR_CAP);
	bb_log_dedup_reset(g_bb->dedup_qmi_unsupp, HAKIOS_BB_DEDUP_QMI_UNSUPP_CAP);
	bb_log_dedup_reset(g_bb->dedup_wms_probe, HAKIOS_BB_DEDUP_WMS_PROBE_CAP);
	bb_log_dedup_reset(g_bb->dedup_qmi_ms, HAKIOS_BB_DEDUP_QMI_MS_CAP);
	IOLockUnlock(g_bb->lock);

	for (uint32_t i = 0U; i < ncoal_stale; i++) {
		if (coal_stale[i] != nullptr) {
			IOFreeData(coal_stale[i], coal_stale_lens[i]);
			coal_stale[i] = nullptr;
		}
	}

	/* Bounded drain of stale pre-SSR txq frames (IOFreeData strictly outside g_bb->lock) */
	for (uint32_t round = 0U; round < (HAKIOS_BB_TX_QUEUE_CAP + 15U) / 16U; round++) {
		bb_tx_item stale[16];
		uint32_t nstale = 0U;

		IOLockLock(g_bb->lock);
		while (g_bb->tx_count > 0U && nstale < 16U) {
			stale[nstale++] = g_bb->txq[g_bb->tx_head];
			g_bb->txq[g_bb->tx_head].data = nullptr;
			g_bb->txq[g_bb->tx_head].len = 0U;
			g_bb->tx_head = (g_bb->tx_head + 1U) % HAKIOS_BB_TX_QUEUE_CAP;
			g_bb->tx_count--;
		}
		IOLockUnlock(g_bb->lock);

		for (uint32_t i = 0U; i < nstale; i++) {
			if (stale[i].data != nullptr) {
				IOFreeData(stale[i].data, stale[i].len);
				stale[i].data = nullptr;
			}
		}
		if (nstale < 16U) {
			break;
		}
	}

	for (uint32_t ch = 0U; ch < HAKIOS_BB_QMUX_CHANNELS; ch++) {
		if (sync_lens[ch] > 0U) {
			bb_ch_push_unlocked(bb_qmux_to_ch((uint8_t)ch), sync_bufs[ch], sync_lens[ch]);
		}
	}

	for (uint32_t ch = 0U; ch < HAKIOS_BB_QMUX_CHANNELS; ch++) {
		uint32_t idx = bb_qmux_to_ch((uint8_t)ch);
		if (g_bb->svc_ifaces[idx] != nullptr) {
			/* 39U = kABPLinkDown (matches Apple libIOABP.dylib abpErrorTypeStrings) */
			g_bb->svc_ifaces[idx]->postEvent(39U, 0ULL, 0ULL);
		}
	}
}

extern "C" void
hakios_bb_bridge_set_modem_ready(bool ready)
{
	if (g_bb == nullptr || g_bb->lock == nullptr) {
		return;
	}
	uint8_t next_reset = 0U;
	int32_t next_stage = HAKIOS_BB_EXEC_PBL;
	uint32_t msg_code = HAKIOS_BB_MSG_BB_RESET;
	bb_next_modem_ready_state(ready, &next_reset, &next_stage, &msg_code);

	uint32_t nservers = 0U;
	AppleBaseband *svc_bb = nullptr;

	IOLockLock(g_bb->lock);
	g_bb->modem_ready = ready;
	g_bb->ctrl.in_reset = next_reset;
	g_bb->bootstage = next_stage;
	nservers = bb_count_servers_locked(&g_bb->qmux);
	svc_bb = g_bb->svc_bb;
	IOLockUnlock(g_bb->lock);

	bb_publish_bootstage(next_stage, true);
	if (svc_bb != nullptr) {
		(void)svc_bb->messageClients(msg_code);
	}
	IOLog("HakiosBaseband: modem_ready=%u in_reset=%u bootstage=%d servers=%u\n",
	    ready ? 1U : 0U, (unsigned)next_reset, next_stage, (unsigned)nservers);
}

extern "C" void
hakios_bb_bridge_set_bootstage(int32_t stage)
{
	if (g_bb == nullptr || g_bb->lock == nullptr) {
		return;
	}
	IOLockLock(g_bb->lock);
	g_bb->bootstage = stage;
	IOLockUnlock(g_bb->lock);
	bb_publish_bootstage(stage, true);
}

extern "C" void
hakios_bb_bridge_set_sim_identity(const uint8_t *iccid_bcd10, const uint8_t *imsi_bcd8)
{
	if (g_bb == nullptr || g_bb->lock == nullptr) {
		return;
	}
	uint8_t act_buf[192];
	uint32_t act_len = 0U;
	uint8_t act_ch = 0U;

	IOLockLock(g_bb->lock);
	hakios_bb_qmux_set_sim_identity(&g_bb->qmux, iccid_bcd10, imsi_bcd8);
	if (g_bb->qmux.act_registered != 0U) {
		act_len = hakios_bb_qmux_build_activation_ind(&g_bb->qmux,
		    act_buf, (uint32_t)sizeof(act_buf));
		if (act_len > 0U) {
			g_bb->qmux.bsp_b00c_ind++;
		}
		act_ch = g_bb->qmux.act_channel;
	}
	IOLockUnlock(g_bb->lock);

	if (act_len > 0U) {
		bb_ch_push_unlocked(bb_qmux_to_ch(act_ch), act_buf, act_len);
	}
}

extern "C" void
hakios_bb_bridge_set_uim_prov_cb(hakios_bb_uim_prov_cb_fn cb, void *ctx)
{
	if (g_bb == nullptr || g_bb->lock == nullptr) {
		return;
	}
	IOLockLock(g_bb->lock);
	/* Stored on runtime and invoked strictly outside g_bb->lock */
	g_bb->uim_prov_cb = cb;
	g_bb->uim_prov_ctx = ctx;
	IOLockUnlock(g_bb->lock);
}

extern "C" void
hakios_bb_bridge_set_tx_wake_cb(hakios_bb_wake_fn cb, void *ctx)
{
	if (cb == nullptr) {
		__atomic_store_n(&g_bb_tx_wake_cb, nullptr, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_tx_wake_ctx, nullptr, __ATOMIC_RELEASE);
	} else {
		__atomic_store_n(&g_bb_tx_wake_ctx, ctx, __ATOMIC_RELEASE);
		__atomic_store_n(&g_bb_tx_wake_cb, cb, __ATOMIC_RELEASE);
	}
}

extern "C" bool
hakios_bb_bridge_pdp_is_blocked(uint32_t pdp_idx)
{
	if (g_bb == nullptr || g_bb->lock == nullptr || pdp_idx >= HAKIOS_BB_MAX_PDP_UNITS) {
		return false;
	}
	bool blocked;
	IOLockLock(g_bb->lock);
	blocked = ((g_bb->appender.pdp_blocked_mask & (1U << pdp_idx)) != 0U);
	IOLockUnlock(g_bb->lock);
	return blocked;
}

extern "C" bool
hakios_bb_bridge_want_online_after_ssr(void)
{
	if (g_bb == nullptr || g_bb->lock == nullptr) {
		return false;
	}
	bool want = false;
	IOLockLock(g_bb->lock);
	want = hakios_bb_qmux_want_online_after_ssr(&g_bb->qmux);
	IOLockUnlock(g_bb->lock);
	return want;
}

extern "C" void
hakios_bb_bridge_dump_recent_qmi(const char *tag)
{
	if (g_bb == nullptr || g_bb->lock == nullptr) {
		return;
	}
	bb_recent_qmi_entry snap[HAKIOS_BB_RECENT_QMI_CAP];
	uint32_t n = 0U;

	IOLockLock(g_bb->lock);
	n = bb_recent_qmi_snapshot(&g_bb->recent_qmi, snap, HAKIOS_BB_RECENT_QMI_CAP);
	IOLockUnlock(g_bb->lock);

	const char *lbl = (tag != nullptr) ? tag : "dump";
	if (n == 0U) {
		IOLog("HakiosBaseband: recent_qmi[%s]: empty\n", lbl);
		return;
	}
	for (uint32_t base = 0U; base < n; base += 4U) {
		char line[256];
		size_t pos = 0U;
		uint32_t end = (base + 4U < n) ? (base + 4U) : n;
		for (uint32_t i = base; i < end && pos + 2U < sizeof(line); i++) {
			const char *d = (snap[i].dir == 0U) ? "TX" : ((snap[i].dir == 1U) ? "RX" : "LO");
			int w = snprintf(line + pos, sizeof(line) - pos,
			    "%s%s(%02x:c%u f%u m%04x e%x)",
			    (i > base) ? " " : "", d,
			    (unsigned)snap[i].svc, (unsigned)snap[i].cid,
			    (unsigned)snap[i].flags, (unsigned)snap[i].msg_id,
			    (unsigned)snap[i].qmi_err);
			if (w <= 0) {
				break;
			}
			size_t uw = (size_t)w;
			pos += (uw < sizeof(line) - pos) ? uw : (sizeof(line) - pos - 1U);
		}
		line[pos] = '\0';
		IOLog("HakiosBaseband: recent_qmi[%s] %u..%u/%u: %s\n",
		    lbl, (unsigned)(base + 1U), (unsigned)end, (unsigned)n, line);
	}
}

extern "C" void
hakios_bb_bridge_notify_ipv6_dad(uint8_t mux_id, const uint8_t target_ipv6[16])
{
	if (g_bb == nullptr || g_bb->lock == nullptr || target_ipv6 == nullptr) {
		return;
	}
	uint8_t dad_bufs[HAKIOS_BB_DAD_IND_MAX_FRAMES][HAKIOS_BB_DAD_IND_FRAME_CAP];
	uint32_t dad_lens[HAKIOS_BB_DAD_IND_MAX_FRAMES];
	uint8_t dad_chs[HAKIOS_BB_DAD_IND_MAX_FRAMES];

	IOLockLock(g_bb->lock);
	uint32_t n = hakios_bb_qmux_on_ipv6_dad(&g_bb->qmux, mux_id, target_ipv6,
	    dad_bufs, dad_lens, dad_chs, HAKIOS_BB_DAD_IND_MAX_FRAMES);
	for (uint32_t i = 0U; i < n; i++) {
		bb_recent_qmi_push(&g_bb->recent_qmi, 2U, HAKIOS_BB_SVC_WDS,
		    dad_bufs[i][5], HAKIOS_BB_QMI_FLAG_IND,
		    HAKIOS_BB_WDS_DAD_COMPLETE_IND, 0U);
	}
	IOLockUnlock(g_bb->lock);

	for (uint32_t i = 0U; i < n; i++) {
		if (dad_lens[i] > 0U && dad_chs[i] < HAKIOS_BB_QMUX_CHANNELS) {
			bb_ch_push_unlocked(bb_qmux_to_ch(dad_chs[i]), dad_bufs[i], dad_lens[i]);
		}
	}
	if (n > 0U) {
		uint64_t dkey = (0x5561ULL << 32) | ((uint64_t)mux_id << 8) | 1ULL;
		if (bb_log_dedup_try(g_bb->dedup_qmi_ms, HAKIOS_BB_DEDUP_QMI_MS_CAP, dkey) &&
		    __atomic_fetch_add(&g_bb->log_dad_5561, 1U, __ATOMIC_RELAXED) < 8U) {
			IOLog("HakiosBaseband: proxy-dad wds_5561 mux=%u sent=%u\n",
			    (unsigned)mux_id, (unsigned)n);
		}
	}
}

extern "C" {

static int
sysctl_nx789j_bb_stats SYSCTL_HANDLER_ARGS
{
	char out[256];
	size_t len = bb_format_stats(out, sizeof(out));

	(void)oidp;
	(void)arg1;
	(void)arg2;
	return SYSCTL_OUT(req, out, len + 1U);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_bb_stats,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_bb_stats, "A",
    "NX789J baseband IOKit bridge statistics");

static int
sysctl_nx789j_bb_qmi_stats SYSCTL_HANDLER_ARGS
{
	char out[768];
	size_t len = bb_format_qmi_stats(out, sizeof(out));

	(void)oidp;
	(void)arg1;
	(void)arg2;
	return SYSCTL_OUT(req, out, len + 1U);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_bb_qmi_stats,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_bb_qmi_stats, "A",
    "NX789J baseband per-service QMI counters and milestones");

static int
sysctl_nx789j_bb_dsds_policy SYSCTL_HANDLER_ARGS
{
	(void)arg1;
	(void)arg2;
	int val = (int)BB_DSDS_POL_AUTO_SINGLE_SIM;
	if (g_bb != nullptr && g_bb->lock != nullptr) {
		IOLockLock(g_bb->lock);
		val = (int)g_bb->dsds.policy;
		IOLockUnlock(g_bb->lock);
	}
	int err = sysctl_handle_int(oidp, &val, 0, req);
	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > (int)BB_DSDS_POL_AUTO_UNREG_SUB1) {
		return EINVAL;
	}
	if (g_bb == nullptr || g_bb->lock == nullptr) {
		return ENXIO;
	}
	bool wake = false;
	IOLockLock(g_bb->lock);
	g_bb->dsds.manual_mask = 0U;
	g_bb->dsds.policy = (uint8_t)val;
	if (val == (int)BB_DSDS_POL_OFF) {
		g_bb->dsds.applied_mask = 0U;
		g_bb->dsds.desired_mask = 0U;
		hakios_bb_qmux_set_active_subs(&g_bb->qmux, 0U);
	} else {
		wake = bb_dsds_sync_qmux(&g_bb->dsds, &g_bb->qmux);
	}
	IOLockUnlock(g_bb->lock);
	if (wake) {
		bb_notify_tx_wake_unlocked();
	}
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_bb_dsds_policy,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_bb_dsds_policy, "I",
    "NX789J DSDS anti-tune-away policy (0=off,1=auto_1sim,2=force_sub0,3=force_dual,4=auto_unreg)");

} /* extern "C" */

#endif /* !HAKIOS_BB_HOST_LOGIC_ONLY */
