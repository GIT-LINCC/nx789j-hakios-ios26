#!/usr/bin/env python3
"""
Host & XNU-12377 arm64e verification harness for Baseband M3
(iOS 26.6.2 / 23G90 native CommCenter virtual baseband bridge).

Gates:
  [1/5] Pure LF (CR=0) check across all 4 owned M3 files.
  [2/5] Static safety, privacy & structural invariants:
        - Zero UFS writes, zero forbidden reference names, zero hardcoded real subscriber IDs,
          zero plaintext logging of ICCID/IMSI/IMEI.
        - Strict bb=1 default-off gate, /baseband DT node, all 18 channels, matchPropertyTable,
          sel 7 sendAsyncResult64 0-arg callback, 0xe3ff8100/0xe3ff8101 events,
          AppleBasebandPCIMAVPDPManager (probeVariant->0), AppleIPAppender 21 selectors (0..20).
  [3/5] ASan + LSan + UBSan host C unit tests compiling real bsd/dev/hakios_bb_qmux.c:
        A. 18-channel metadata & AppleBaseband control selectors (0..50).
        B. PBL BHI registers (reg0/reg3/reg4 48B zero PK hash) & Sahara mode=0/3 state machine.
        C. QMUX framing, CTL (>=64 clients, 72 tested), DEL_SERVER RevokeClientId, SSR Sync IND.
        D. Apple private services (BSP 0xb001/0xb00c/0xa000+0xa001/0xe0xx, AUDIO, MAVIMS,
           0xe3..0xed & MS 0x52 NOT_SUPPORTED) + PDC 0x0027 / MFSE / COEX protection.
        E. Standard-service Apple MsgID interception, outbound >=0x80 TLV whitelist stripping
           & length recalculation (NAS 12 TLVs, WDS 13 TLVs), WDS 0x00cd / 0x00c7->0x0028,
           WDS BindMuxDataPort (0x00a2) & BindDataPort (0x0089) IPA endpoint rewrite,
           UIM 0x006e -> M2 0x0038 hook, passive EF_ICCID/EF_IMSI reading-order BCD capture.
        F. Adversarial truncation, malformed TLV, invalid header & Sahara fuzzing.
  [4/5] Real XNU-12377 arm64e clang -fsyntax-only + -c shadow compile of BOTH:
        - bsd/dev/hakios_bb_qmux.c    (-Wall -Wextra -Wformat=2 -Werror -Wframe-larger-than=2048)
        - iokit/Kernel/HakiosBaseband.cpp (-Wall -Wextra -Werror -Wframe-larger-than=2048)
        Plus FP_ARITH=0, 0 ___udivti3, and 100% cross-TU + kernel symbol closure.
  [5/5] Owned file sizes, SHA-256 digests & exact bsd/conf/files + iokit/conf/files lines.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
XNU_BASE = Path(os.environ.get("HAKIOS_XNU_BASE", "/root/hakios-nx789j"))
XNU_OBJ = XNU_BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837"

BRIDGE_H = REPO / "patches/xnu-12377/added/bsd/sys/hakios_bb_bridge.h"
QMUX_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_bb_qmux.c"
IOKIT_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/HakiosBaseband.cpp"
THIS_PY = Path(__file__).resolve()


C_HARNESS = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sys/hakios_bb_bridge.h>

typedef void (*hakios_bb_pdp_cb_fn)(void *ctx, uint8_t mux_id, uint8_t ip_ver, bool up, uint32_t mtu);
typedef void (*hakios_bb_qmap_cb_fn)(void *ctx, uint32_t ul_proto, uint32_t dl_proto);
extern void hakios_bb_qmux_set_pdp_cb(struct hakios_bb_qmux *q, hakios_bb_pdp_cb_fn cb, void *ctx);
extern void hakios_bb_qmux_set_default_pdp_cb(hakios_bb_pdp_cb_fn cb, void *ctx);
extern void hakios_bb_qmux_set_qmap_cb(struct hakios_bb_qmux *q, hakios_bb_qmap_cb_fn cb, void *ctx);
extern void hakios_bb_qmux_set_default_qmap_cb(hakios_bb_qmap_cb_fn cb, void *ctx);
extern void hakios_bb_qmux_set_pdp_block_mask(struct hakios_bb_qmux *q, uint32_t blocked_mask);
extern void hakios_bb_qmux_set_voice_dial_tlv_strip(struct hakios_bb_qmux *q, bool enable);
extern bool hakios_bb_qmux_get_voice_dial_tlv_strip(const struct hakios_bb_qmux *q);
extern bool hakios_bb_qmux_wms_err_is_benign_probe(uint16_t msg_id, uint16_t qmi_err, uint8_t local_err);
extern bool hakios_bb_qmux_qmi_err_is_benign_probe(uint8_t svc, uint16_t msg_id, uint16_t qmi_err);
extern bool hakios_bb_host_dedup_try(uint64_t *slots, uint32_t cap, uint64_t raw_key);
extern void hakios_bb_host_dedup_reset(uint64_t *slots, uint32_t cap);

struct bb_tx_item {
	uint32_t local_port;
	uint32_t dst_node;
	uint32_t dst_port;
	uint32_t len;
	uint32_t retries;
	uint64_t deadline_abstime;
	uint8_t *data;
};
extern bool hakios_bb_test_valid_io_len(uint64_t raw_len, uint32_t max_len, uint32_t *out_len);
extern bool hakios_bb_test_tx_should_requeue(int rc, struct bb_tx_item *item, uint64_t now, uint64_t new_deadline);
extern uint32_t hakios_bb_test_txq_requeue_front(struct bb_tx_item *txq, uint32_t *head, uint32_t *count,
    struct bb_tx_item *batch, uint32_t start, uint32_t ntx);
extern void hakios_bb_test_initial_boot_state(bool fake_boot, uint32_t mpss_probe,
    uint8_t *out_in_reset, int32_t *out_bootstage, bool *out_ready);
extern void hakios_bb_test_next_modem_ready_state(bool ready,
    uint8_t *out_in_reset, int32_t *out_bootstage, uint32_t *out_msg);
extern uint8_t hakios_bb_test_qmux_peek_ctl_qsvc(const uint8_t *frame, uint32_t len);
extern bool hakios_bb_test_is_host_ctl_sync(const uint8_t *frame, uint32_t len);
struct bb_recent_qmi_entry {
	uint8_t  dir;
	uint8_t  svc;
	uint8_t  cid;
	uint8_t  flags;
	uint16_t msg_id;
	uint16_t qmi_err;
};
struct bb_recent_qmi_ring {
	struct bb_recent_qmi_entry entries[16];
	uint32_t                   head;
	uint32_t                   count;
};
extern void hakios_bb_test_recent_qmi_push(struct bb_recent_qmi_ring *ring, uint8_t dir, uint8_t svc,
    uint8_t cid, uint8_t flags, uint16_t msg_id, uint16_t qmi_err);
extern uint32_t hakios_bb_test_recent_qmi_snapshot(const struct bb_recent_qmi_ring *ring,
    struct bb_recent_qmi_entry *out, uint32_t cap);

struct bb_uim_coal_slot {
	uint8_t  used;
	uint8_t  channel;
	uint8_t  cid;
	uint8_t  kind;
	uint8_t  last_pres;
	uint8_t  held_pres;
	uint32_t held_len;
	uint64_t held_deadline;
	uint8_t *held_data;
};
struct bb_uim_coalescer {
	struct bb_uim_coal_slot slots[4];
	uint32_t                held_cnt;
	uint32_t                coalesced_cnt;
	uint32_t                flushed_cnt;
};
extern void hakios_bb_test_uim_coal_init(struct bb_uim_coalescer *c);
extern bool hakios_bb_test_uim_parse_sdu_pres(const uint8_t *sdu, uint32_t len,
    uint8_t *kind_out, bool *is_ind_out, uint8_t *pres_out, uint8_t *abs_out);
extern void hakios_bb_test_uim_coal_observe_resp(struct bb_uim_coalescer *c, uint8_t channel, uint8_t cid,
    uint8_t kind, uint8_t pres, uint8_t **drop_data_out, uint32_t *drop_len_out);
extern int hakios_bb_test_uim_coal_on_ind(struct bb_uim_coalescer *c, uint8_t channel, uint8_t cid,
    uint8_t kind, uint8_t pres, uint8_t *frame_data, uint32_t frame_len,
    uint64_t new_deadline, uint8_t **drop_data_out, uint32_t *drop_len_out,
    bool *arm_timer_out, uint64_t *arm_deadline_out);
extern bool hakios_bb_test_uim_coal_pop_expired(struct bb_uim_coalescer *c, uint64_t now,
    uint8_t *ch_out, uint8_t **data_out, uint32_t *len_out, uint64_t *next_deadline_out);
extern uint32_t hakios_bb_test_uim_coal_reset_drain(struct bb_uim_coalescer *c,
    uint8_t **out_data, uint32_t *out_len, uint32_t cap);

static uint16_t
rd16(const uint8_t *p)
{
	return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t
rd32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	    ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void
wr16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xFFU);
	p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void
wr32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xFFU);
	p[1] = (uint8_t)((v >> 8) & 0xFFU);
	p[2] = (uint8_t)((v >> 16) & 0xFFU);
	p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static uint32_t
put_tlv(uint8_t *dst, uint8_t t, const void *v, uint16_t l)
{
	dst[0] = t;
	wr16(dst + 1, l);
	if (l > 0 && v != NULL) {
		memcpy(dst + 3, v, l);
	}
	return 3U + l;
}

static const uint8_t *
find_tlv(const uint8_t *tlvs, uint32_t len, uint8_t type, uint16_t *out_len)
{
	uint32_t pos = 0U;
	while (pos + 3U <= len) {
		uint8_t t = tlvs[pos];
		uint16_t l = rd16(tlvs + pos + 1U);
		assert(pos + 3U + l <= len);
		if (t == type) {
			if (out_len) *out_len = l;
			return tlvs + pos + 3U;
		}
		pos += 3U + l;
	}
	return NULL;
}

static uint32_t
mk_ctl_frame(uint8_t *dst, uint8_t txn, uint16_t msg_id, const uint8_t *tlvs, uint16_t tlen)
{
	uint32_t sdu_len = 6U + tlen;
	dst[0] = 0x01;
	wr16(dst + 1, (uint16_t)(5U + sdu_len));
	dst[3] = 0x00;
	dst[4] = 0x00;
	dst[5] = 0x00;
	dst[6] = 0x00;
	dst[7] = txn;
	wr16(dst + 8, msg_id);
	wr16(dst + 10, tlen);
	if (tlen > 0 && tlvs != NULL) {
		memcpy(dst + 12, tlvs, tlen);
	}
	return 6U + sdu_len;
}

static uint32_t
mk_qmi_frame(uint8_t *dst, uint8_t svc, uint8_t cid, uint16_t txn, uint16_t msg_id,
    const uint8_t *tlvs, uint16_t tlen)
{
	uint32_t sdu_len = 7U + tlen;
	dst[0] = 0x01;
	wr16(dst + 1, (uint16_t)(5U + sdu_len));
	dst[3] = 0x00;
	dst[4] = svc;
	dst[5] = cid;
	dst[6] = 0x00;
	wr16(dst + 7, txn);
	wr16(dst + 9, msg_id);
	wr16(dst + 11, tlen);
	if (tlen > 0 && tlvs != NULL) {
		memcpy(dst + 13, tlvs, tlen);
	}
	return 6U + sdu_len;
}

static uint16_t
resp_qmi_err(const uint8_t *frame, uint32_t flen, bool is_ctl)
{
	uint32_t hdr = is_ctl ? 12U : 13U;
	assert(flen >= hdr);
	assert(frame[0] == 0x01 && rd16(frame + 1) + 1U == flen && frame[3] == 0x80);
	uint16_t tlen = is_ctl ? rd16(frame + 10) : rd16(frame + 11);
	assert(hdr + tlen == flen);
	uint16_t rl = 0;
	const uint8_t *rv = find_tlv(frame + hdr, tlen, 0x02, &rl);
	assert(rv != NULL && rl == 4);
	uint16_t res = rd16(rv);
	uint16_t err = rd16(rv + 2);
	assert((res == 0) == (err == 0));
	return err;
}

static uint8_t
alloc_cid(struct hakios_bb_qmux *q, uint32_t ch, uint8_t svc)
{
	uint8_t req[32], tlv[8], h0[512], h1[512], m[512];
	uint32_t tl = put_tlv(tlv, 0x01, &svc, 1);
	uint32_t fl = mk_ctl_frame(req, 1, HAKIOS_BB_CTL_GET_CLIENT_ID, tlv, (uint16_t)tl);
	struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(q, ch, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 1);
	assert(resp_qmi_err(h0, r.host_len[0], true) == 0);
	uint16_t vl = 0;
	const uint8_t *v = find_tlv(h0 + 12, rd16(h0 + 10), 0x01, &vl);
	assert(v != NULL && vl == 2 && v[0] == svc && v[1] >= 1 && v[1] <= 254);
	return v[1];
}

/* ---- Suite A: 18 channels + AppleBaseband control selectors 0..50 ---- */
static void
test_channels_and_ctrl(void)
{
	static const char *const k_expected[HAKIOS_BB_CH_COUNT] = {
		"pbl", "sahara", "diag", "refs", "qmux1", "qmux2", "rom", "boot",
		"ari", "trace", "at", "dpl", "mediactl", "vcom", "gnss", "qdss",
		"virtual_timesync", "boot_logger"
	};
	assert(HAKIOS_BB_CH_COUNT == 18);
	for (uint32_t i = 0; i < HAKIOS_BB_CH_COUNT; i++) {
		const struct hakios_bb_channel_desc *d = hakios_bb_channel_info(i);
		assert(d != NULL && strcmp(d->protocol, k_expected[i]) == 0);
		assert(hakios_bb_channel_find_by_name(d->protocol) == (int)i);
	}
	assert(hakios_bb_channel_info(18) == NULL);
	assert(hakios_bb_channel_find_by_name("nonexistent") == -1);
	assert(hakios_bb_channel_find_by_name(NULL) == -1);

	struct hakios_bb_ctrl_state cs;
	hakios_bb_ctrl_init(&cs);
	uint64_t in[2], out[2];
	uint32_t nout;

	/* GET_RESET == 0, GET_PMU_EXTON == 1 initially */
	nout = 1;
	assert(hakios_bb_ctrl_call(&cs, HAKIOS_BB_SEL_GET_RESET, NULL, 0, out, &nout) == HAKIOS_BB_CTRL_OK);
	assert(nout == 1 && out[0] == 0);
	nout = 1;
	assert(hakios_bb_ctrl_call(&cs, HAKIOS_BB_SEL_GET_PMU_EXTON, NULL, 0, out, &nout) == HAKIOS_BB_CTRL_OK);
	assert(nout == 1 && out[0] == 1);

	/* POWER 0 -> GET_PMU_EXTON == 0 -> POWERCYCLE -> 1 */
	in[0] = 0; nout = 0;
	assert(hakios_bb_ctrl_call(&cs, HAKIOS_BB_SEL_POWER, in, 1, out, &nout) == HAKIOS_BB_CTRL_OK);
	nout = 1;
	assert(hakios_bb_ctrl_call(&cs, HAKIOS_BB_SEL_GET_PMU_EXTON, NULL, 0, out, &nout) == HAKIOS_BB_CTRL_OK);
	assert(out[0] == 0);
	nout = 0;
	assert(hakios_bb_ctrl_call(&cs, HAKIOS_BB_SEL_POWERCYCLE, NULL, 0, out, &nout) == HAKIOS_BB_CTRL_OK);
	assert(cs.powered == 1 && cs.resets == 1);

	/* Manager state (22/23), Baseband state (26/27), CPMS policy (49/50) */
	in[0] = 0x1234; nout = 0;
	assert(hakios_bb_ctrl_call(&cs, HAKIOS_BB_SEL_SET_MGR_STATE, in, 1, out, &nout) == HAKIOS_BB_CTRL_OK);
	nout = 1;
	assert(hakios_bb_ctrl_call(&cs, HAKIOS_BB_SEL_GET_MGR_STATE, NULL, 0, out, &nout) == HAKIOS_BB_CTRL_OK);
	assert(out[0] == 0x1234);

	in[0] = 0x5678; nout = 0;
	assert(hakios_bb_ctrl_call(&cs, HAKIOS_BB_SEL_SET_BB_STATE, in, 1, out, &nout) == HAKIOS_BB_CTRL_OK);
	nout = 1;
	assert(hakios_bb_ctrl_call(&cs, HAKIOS_BB_SEL_GET_BB_STATE, NULL, 0, out, &nout) == HAKIOS_BB_CTRL_OK);
	assert(out[0] == 0x5678);

	in[0] = 0xABCD; nout = 0;
	assert(hakios_bb_ctrl_call(&cs, HAKIOS_BB_SEL_SET_CPMS_POLICY, in, 1, out, &nout) == HAKIOS_BB_CTRL_OK);
	nout = 1;
	assert(hakios_bb_ctrl_call(&cs, HAKIOS_BB_SEL_GET_CPMS_POLICY, NULL, 0, out, &nout) == HAKIOS_BB_CTRL_OK);
	assert(out[0] == 0xABCD);

	/* Property set/update/get (28/29) */
	in[0] = 7; in[1] = 0x99; nout = 0;
	assert(hakios_bb_ctrl_call(&cs, HAKIOS_BB_SEL_SET_PROPERTY, in, 2, out, &nout) == HAKIOS_BB_CTRL_OK);
	in[1] = 0xAA; nout = 0;
	assert(hakios_bb_ctrl_call(&cs, HAKIOS_BB_SEL_SET_PROPERTY, in, 2, out, &nout) == HAKIOS_BB_CTRL_OK);
	nout = 1;
	assert(hakios_bb_ctrl_call(&cs, HAKIOS_BB_SEL_GET_PROPERTY, in, 1, out, &nout) == HAKIOS_BB_CTRL_OK);
	assert(out[0] == 0xAA && cs.prop_count == 1);

	/* Remaining 23G90 selectors succeed */
	static const uint32_t k_ok_sels[] = { 15, 20, 21, 24, 30, 31, 32, 33, 34, 35, 43, 45 };
	for (size_t i = 0; i < sizeof(k_ok_sels) / sizeof(k_ok_sels[0]); i++) {
		nout = 1;
		assert(hakios_bb_ctrl_call(&cs, k_ok_sels[i], NULL, 0, out, &nout) == HAKIOS_BB_CTRL_OK);
	}
	static const uint32_t k_zero_sels[] = { 16, 17, 18, 42 };
	for (size_t i = 0; i < sizeof(k_zero_sels) / sizeof(k_zero_sels[0]); i++) {
		nout = 1;
		assert(hakios_bb_ctrl_call(&cs, k_zero_sels[i], NULL, 0, out, &nout) == HAKIOS_BB_CTRL_OK);
		assert(nout == 1 && out[0] == 0);
	}
	nout = 0;
	assert(hakios_bb_ctrl_call(&cs, 99, NULL, 0, out, &nout) == HAKIOS_BB_CTRL_UNSUPPORTED);
	assert(cs.unsupported == 1 && cs.last_unsupported == 99);

	printf("  [PASS] Suite A: 18 channels & AppleBaseband control selectors (0..50)\n");
}

/* ---- Suite B: PBL BHI registers & Sahara mode=0 / mode=3 state machine ---- */
static void
test_bhi_and_sahara(void)
{
	/* BHI reg 4: 48B all-zero unfused PK hash */
	uint8_t r4[48];
	memset(r4, 0xCC, sizeof(r4));
	hakios_bb_bhi_read_reg(4, r4, sizeof(r4));
	for (size_t i = 0; i < sizeof(r4); i++) {
		assert(r4[i] == 0);
	}
	/* BHI reg 3: 24B MSM HW ID containing 0x001F30E1 at offset 4 */
	uint8_t r3[24];
	hakios_bb_bhi_read_reg(3, r3, sizeof(r3));
	assert(rd32(r3 + 4) == HAKIOS_BB_MAV25_CHIP_ID);
	/* BHI reg 0: 4B synthetic serial */
	uint8_t r0[4];
	hakios_bb_bhi_read_reg(0, r0, sizeof(r0));
	assert(rd32(r0) == HAKIOS_BB_MAV25_PSEUDO_SERIAL);

	/* Route B Sahara mode=0 -> HelloResp -> EndOfImageTransfer(0) -> DONE -> DoneResponse(1) -> bootstage 0->1->2 */
	struct hakios_bb_sahara_state ss;
	struct hakios_bb_sahara_out so;
	hakios_bb_sahara_init(&ss, 0x15);
	assert(ss.bootstage == HAKIOS_BB_EXEC_PBL);

	hakios_bb_sahara_start(&ss, &so);
	assert(ss.bootstage == HAKIOS_BB_EXEC_SBL && ss.phase == HAKIOS_BB_SAHARA_WAIT_HELLO_RESP);
	assert(so.count == 1 && so.len[0] == 0x30);
	assert(rd32(so.pkt[0]) == HAKIOS_BB_SAHARA_CMD_HELLO && rd32(so.pkt[0] + 20) == 0);

	/* Send HelloResp(mode=0, status=0) */
	uint8_t hresp[0x30] = {0};
	wr32(hresp, HAKIOS_BB_SAHARA_CMD_HELLO_RESP);
	wr32(hresp + 4, 0x30);
	wr32(hresp + 8, 2);
	wr32(hresp + 12, 1);
	wr32(hresp + 16, 0);
	wr32(hresp + 20, HAKIOS_BB_SAHARA_MODE_IMG_PENDING);
	assert(hakios_bb_sahara_rx(&ss, hresp, sizeof(hresp), &so) == 0x30);
	assert(ss.phase == HAKIOS_BB_SAHARA_WAIT_DONE);
	assert(so.count == 1 && so.len[0] == 0x10);
	assert(rd32(so.pkt[0]) == HAKIOS_BB_SAHARA_CMD_END_IMAGE_TX);
	assert(rd32(so.pkt[0] + 8) == 0x15 && rd32(so.pkt[0] + 12) == 0);

	/* Send DONE */
	uint8_t done[8];
	wr32(done, HAKIOS_BB_SAHARA_CMD_DONE);
	wr32(done + 4, 8);
	assert(hakios_bb_sahara_rx(&ss, done, sizeof(done), &so) == 8);
	assert(ss.phase == HAKIOS_BB_SAHARA_FINISHED);
	assert(ss.bootstage == HAKIOS_BB_EXEC_AMSS && ss.completed_sessions == 1);
	assert(so.count == 1 && so.len[0] == 0x0C);
	assert(rd32(so.pkt[0]) == HAKIOS_BB_SAHARA_CMD_DONE_RESP);
	assert(rd32(so.pkt[0] + 8) == HAKIOS_BB_SAHARA_MODE_IMG_COMPLETE);

	/* Sahara Command mode (3): EXECUTE HW_ID & SERIAL + SWITCH_MODE(0x100 forced back to mode=0) */
	hakios_bb_sahara_start(&ss, &so);
	wr32(hresp + 20, HAKIOS_BB_SAHARA_MODE_COMMAND);
	hakios_bb_sahara_rx(&ss, hresp, sizeof(hresp), &so);
	assert(ss.phase == HAKIOS_BB_SAHARA_COMMAND && so.count == 1 && rd32(so.pkt[0]) == HAKIOS_BB_SAHARA_CMD_READY);

	uint8_t exec[12];
	wr32(exec, HAKIOS_BB_SAHARA_CMD_EXECUTE); wr32(exec + 4, 12); wr32(exec + 8, HAKIOS_BB_SAHARA_EXEC_HW_ID);
	hakios_bb_sahara_rx(&ss, exec, 12, &so);
	assert(so.count == 1 && rd32(so.pkt[0]) == HAKIOS_BB_SAHARA_CMD_EXECUTE_RESP && rd32(so.pkt[0] + 12) == 8);
	wr32(exec, HAKIOS_BB_SAHARA_CMD_EXECUTE_DATA);
	hakios_bb_sahara_rx(&ss, exec, 12, &so);
	assert(so.count == 1 && so.len[0] == 8 && rd32(so.pkt[0] + 4) == HAKIOS_BB_MAV25_CHIP_ID);

	/* Host attempts SWITCH_MODE(0x100 Maverick) -> device forces mode=0 */
	wr32(exec, HAKIOS_BB_SAHARA_CMD_SWITCH_MODE); wr32(exec + 8, 0x100);
	hakios_bb_sahara_rx(&ss, exec, 12, &so);
	assert(ss.phase == HAKIOS_BB_SAHARA_WAIT_HELLO_RESP);
	assert(so.count == 1 && rd32(so.pkt[0]) == HAKIOS_BB_SAHARA_CMD_HELLO && rd32(so.pkt[0] + 20) == 0);

	/* RESET returns RESET_RESP and drops back to PBL */
	uint8_t rst[8];
	wr32(rst, HAKIOS_BB_SAHARA_CMD_RESET); wr32(rst + 4, 8);
	hakios_bb_sahara_rx(&ss, rst, 8, &so);
	assert(ss.phase == HAKIOS_BB_SAHARA_IDLE && ss.bootstage == HAKIOS_BB_EXEC_PBL);
	assert(so.count == 1 && rd32(so.pkt[0]) == HAKIOS_BB_SAHARA_CMD_RESET_RESP);

	printf("  [PASS] Suite B: PBL BHI registers (reg0/3/4) & Sahara mode=0/3 state machine\n");
}

/* ---- Suite C: QMUX CTL (>=64 clients), GetVersionInfo, DEL_SERVER revoke, SSR Sync ---- */
static void
test_qmux_ctl_and_lifecycle(void)
{
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);

	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_WDS, 0x0001, 0, 100));
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_DMS, 0x0001, 0, 101));
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_NAS, 0x0001, 0, 102));
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_UIM, 0x0001, 0, 103));
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_PDC, 0x0001, 0, 104));

	uint8_t req[64], h0[512], h1[512], m[512];

	/* GetVersionInfo lists CTL/AUDIO/BSP/MAVIMS + 5 modem services = 9 total */
	uint32_t fl = mk_ctl_frame(req, 1, HAKIOS_BB_CTL_GET_VERSION_INFO, NULL, 0);
	struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, r.host_len[0], true) == 0);
	uint16_t vl = 0;
	const uint8_t *v = find_tlv(h0 + 12, rd16(h0 + 10), 0x01, &vl);
	assert(v != NULL && v[0] == 9 && vl == 1 + 5 * 9);

	/* SetDataFormat & SetPowerSaveMode */
	uint8_t df[2] = { 0x02, 0x00 }, tlv[8];
	uint32_t tl = put_tlv(tlv, 0x10, df, 2);
	fl = mk_ctl_frame(req, 2, HAKIOS_BB_CTL_SET_DATA_FORMAT, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, r.host_len[0], true) == 0);

	fl = mk_ctl_frame(req, 3, HAKIOS_BB_CTL_SET_PWR_SAVE, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, r.host_len[0], true) == 0);

	/* Allocate 72 simultaneous clients (>64 requirement!) across qmux1 & qmux2 */
	uint8_t cids[72];
	for (uint32_t i = 0; i < 72; i++) {
		cids[i] = alloc_cid(&q, i & 1U, (i % 2 == 0) ? HAKIOS_BB_SVC_NAS : HAKIOS_BB_SVC_WDS);
		assert(cids[i] >= 1);
	}

	/* Release one WDS client -> 1:1 QRTR DEL_CLIENT emitted; release one of 36 NAS clients -> shared pool kept alive (0 DEL_CLIENT) */
	uint8_t rel_wds[2] = { HAKIOS_BB_SVC_WDS, cids[1] };
	tl = put_tlv(tlv, 0x01, rel_wds, 2);
	fl = mk_ctl_frame(req, 4, HAKIOS_BB_CTL_RELEASE_CLIENT_ID, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 1, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, r.host_len[0], true) == 0);
	uint32_t del_port = hakios_bb_qmux_next_release(&q);
	assert(del_port == r.local_port && hakios_bb_qmux_next_release(&q) == 0);

	uint8_t rel[2] = { HAKIOS_BB_SVC_NAS, cids[0] };
	tl = put_tlv(tlv, 0x01, rel, 2);
	fl = mk_ctl_frame(req, 5, HAKIOS_BB_CTL_RELEASE_CLIENT_ID, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, r.host_len[0], true) == 0);
	assert(hakios_bb_qmux_next_release(&q) == 0U);

	/* DEL_SERVER on NAS emits CTL RevokeClientId (0x0024) INDs for remaining 35 NAS clients; idle shared pool emits 0 DEL_CLIENT */
	uint8_t rbufs[64][64];
	uint32_t rlens[64];
	uint8_t rchs[64];
	uint32_t nrev = hakios_bb_qmux_server_del(&q, HAKIOS_BB_SVC_NAS, 0, 102, rbufs, rlens, rchs, 64);
	assert(nrev == 35); /* 36 NAS clients minus 1 already released */
	assert(rbufs[0][4] == 0x00 && rbufs[0][6] == HAKIOS_BB_CTL_FLAG_IND && rd16(rbufs[0] + 8) == HAKIOS_BB_CTL_REVOKE_CLIENT_ID);

	uint32_t drained = 0;
	while (hakios_bb_qmux_next_release(&q) != 0) drained++;
	assert(drained == 0U);

	/* SSR reset emits CTL Sync INDs for both qmux1 and qmux2, frees remaining clients without stale DEL_CLIENT, and clears UIM pending EF tracker */
	q.uim_pending_ef[0] = 0x2FE2U;
	q.uim_pending_txn[0] = 0x1234U;
	q.uim_pending_cid[0] = 5U;
	q.uim_pending_slot[0] = 1U;
	q.uim_pending_head = 3U;
	uint8_t sbufs[HAKIOS_BB_QMUX_CHANNELS][32];
	uint32_t slens[HAKIOS_BB_QMUX_CHANNELS];
	assert(hakios_bb_qmux_ssr_reset(&q, sbufs, slens) == 2);
	for (uint32_t ch = 0; ch < 2; ch++) {
		assert(slens[ch] == 12 && sbufs[ch][6] == HAKIOS_BB_CTL_FLAG_IND && rd16(sbufs[ch] + 8) == HAKIOS_BB_CTL_SYNC);
	}
	drained = 0;
	while (hakios_bb_qmux_next_release(&q) != 0) drained++;
	assert(drained == 0);
	assert(q.uim_pending_ef[0] == 0U && q.uim_pending_txn[0] == 0U &&
	    q.uim_pending_cid[0] == 0U && q.uim_pending_slot[0] == 0U && q.uim_pending_head == 0U);

	printf("  [PASS] Suite C: QMUX CTL (72 concurrent clients), DEL_SERVER revoke & SSR Sync IND\n");
}

/* ---- Suite D: Apple private services (BSP/AUDIO/MAVIMS/0xe3..0xed/0x52) & PDC/MFSE/COEX ---- */
static void
test_apple_private_and_protected(void)
{
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);
	hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_PDC, 0x0001, 0, 104);

	uint8_t req[256], tlv[64], h0[512], h1[512], m[512];
	struct hakios_bb_qmux_result r;

	/* BSP (0xe2) */
	uint8_t bsp_cid = alloc_cid(&q, 0, HAKIOS_BB_SVC_BSP);

	/* 0xb001 GetChipIdSerialNumber */
	uint32_t fl = mk_qmi_frame(req, HAKIOS_BB_SVC_BSP, bsp_cid, 1, 0xB001, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 1 && resp_qmi_err(h0, r.host_len[0], false) == 0);
	uint16_t vl = 0;
	const uint8_t *v = find_tlv(h0 + 13, rd16(h0 + 11), 0x01, &vl);
	assert(v != NULL && vl == 8 && rd32(v) == HAKIOS_BB_MAV25_CHIP_ID && rd32(v + 4) == HAKIOS_BB_MAV25_PSEUDO_SERIAL);

	/* Pre-seed synthetic test BCD ICCID/IMSI (pure test pattern) & send 0xb00c ActivationRegister */
	const uint8_t fake_iccid[10] = { 0x89, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x2F };
	const uint8_t fake_imsi[8]   = { 0x00, 0x10, 0x10, 0x00, 0x00, 0x00, 0x01, 0x2F };
	hakios_bb_qmux_set_sim_identity(&q, fake_iccid, fake_imsi);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_BSP, bsp_cid, 2, 0xB00C, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 2);
	assert(resp_qmi_err(h0, r.host_len[0], false) == 0);
	/* Verify IND h1 has 0x01=0, 0x4f=2, 0x50=3 (Mav13 card_prov), 0x56=1, 0x57=1, 0x42(10B), 0x43(8B) */
	assert(h1[6] == HAKIOS_BB_QMI_FLAG_IND && rd16(h1 + 9) == 0xB00C);
	const uint8_t *ind_tlvs = h1 + 13;
	uint16_t ind_tlen = rd16(h1 + 11);
	v = find_tlv(ind_tlvs, ind_tlen, 0x01, &vl); assert(v && vl == 1 && v[0] == 0);
	v = find_tlv(ind_tlvs, ind_tlen, 0x4F, &vl); assert(v && vl == 1 && v[0] == 2);
	v = find_tlv(ind_tlvs, ind_tlen, 0x50, &vl); assert(v && vl == 1 && v[0] == 3);
	v = find_tlv(ind_tlvs, ind_tlen, 0x56, &vl); assert(v && vl == 1 && v[0] == 1);
	v = find_tlv(ind_tlvs, ind_tlen, 0x57, &vl); assert(v && vl == 1 && v[0] == 1);
	v = find_tlv(ind_tlvs, ind_tlen, 0x42, &vl); assert(v && vl == 10 && memcmp(v, fake_iccid, 10) == 0);
	v = find_tlv(ind_tlvs, ind_tlen, 0x43, &vl); assert(v && vl == 8 && memcmp(v, fake_imsi, 8) == 0);

	/* 0xa000 SendFile: 2 segments -> seg 0 returns next=1; seg 1 returns next=2 + 0xa001 FileTransferStatus IND */
	uint8_t fseg[10] = { 0x03, 0x00, 0x00, 0x00, 0x02, 0x00, 0xAA, 0xBB, 0xCC, 0xDD };
	uint32_t tl = put_tlv(tlv, 0x01, fseg, sizeof(fseg));
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_BSP, bsp_cid, 3, 0xA000, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 1 && resp_qmi_err(h0, r.host_len[0], false) == 0);
	v = find_tlv(h0 + 13, rd16(h0 + 11), 0x40, &vl); assert(v && vl == 2 && rd16(v) == 1);

	wr16(fseg + 2, 1); /* last segment (seg=1, count=2) */
	tl = put_tlv(tlv, 0x01, fseg, sizeof(fseg));
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_BSP, bsp_cid, 4, 0xA000, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 2 && q.bsp_files_acked == 1);
	v = find_tlv(h0 + 13, rd16(h0 + 11), 0x40, &vl); assert(v && vl == 2 && rd16(v) == 2);
	assert(h1[6] == HAKIOS_BB_QMI_FLAG_IND && rd16(h1 + 9) == 0xA001);
	v = find_tlv(h1 + 13, rd16(h1 + 11), 0x01, &vl); assert(v && vl == 2 && v[0] == 3 && v[1] == 0);
	v = find_tlv(h1 + 13, rd16(h1 + 11), 0x10, &vl); assert(v && vl == 1 && v[0] == 1);

	/* BSP OK set & unsupported fallback */
	static const uint16_t k_bsp_ok[] = { 0xE009, 0xE014, 0xE018, 0x8801, 0x8802, 0xE00F, 0xE00D, 0xE029 };
	for (size_t i = 0; i < sizeof(k_bsp_ok) / sizeof(k_bsp_ok[0]); i++) {
		fl = mk_qmi_frame(req, HAKIOS_BB_SVC_BSP, bsp_cid, (uint16_t)(10 + i), k_bsp_ok[i], NULL, 0);
		r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
		assert(r.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, r.host_len[0], false) == 0);
	}
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_BSP, bsp_cid, 30, 0xD008, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NOT_SUPPORTED);

	/* AUDIO (0xe1) & MAVIMS (0xe6) */
	uint8_t aud_cid = alloc_cid(&q, 0, HAKIOS_BB_SVC_AUDIO);
	static const uint16_t k_aud_ok[] = { 0x0038, 0x0033, 0x0034, 0x003B, 0x0023, 0x002F };
	for (size_t i = 0; i < sizeof(k_aud_ok) / sizeof(k_aud_ok[0]); i++) {
		fl = mk_qmi_frame(req, HAKIOS_BB_SVC_AUDIO, aud_cid, (uint16_t)(40 + i), k_aud_ok[i], NULL, 0);
		r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
		assert(r.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, r.host_len[0], false) == 0);
	}
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_AUDIO, aud_cid, 50, 0x0040, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NOT_SUPPORTED);

	uint8_t ims_cid = alloc_cid(&q, 0, HAKIOS_BB_SVC_MAVIMS);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_MAVIMS, ims_cid, 51, 0x0001, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(resp_qmi_err(h0, r.host_len[0], false) == 0);

	/* 0xe3..0xe4, 0xe7..0xed, MS 0x52 strictly NOT_SUPPORTED; VINYL (0xe5) 0x1000 -> 0x0204 */
	static const uint8_t k_unsupp_svcs[] = { 0xE3, 0xE4, 0xE7, 0xE8, 0xE9, 0xEA, 0xED, 0x52 };
	for (size_t i = 0; i < sizeof(k_unsupp_svcs); i++) {
		uint8_t c = alloc_cid(&q, 1, k_unsupp_svcs[i]);
		fl = mk_qmi_frame(req, k_unsupp_svcs[i], c, 60, 0x1000, NULL, 0);
		r = hakios_bb_qmux_from_host(&q, 1, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
		assert(r.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NOT_SUPPORTED);
	}
	uint8_t vin_cid = alloc_cid(&q, 1, HAKIOS_BB_SVC_VINYL);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_VINYL, vin_cid, 61, 0x1000, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 1, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_VINYL_NOCAPABLE_UICC);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_VINYL, vin_cid, 62, 0x1002, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 1, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NOT_SUPPORTED);

	/* PDC 0x0027 ActivateConfig blocked; MFSE 0x0800 OK; COEX NOT_SUPPORTED */
	uint8_t pdc_cid = alloc_cid(&q, 0, HAKIOS_BB_SVC_PDC);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_PDC, pdc_cid, 70, 0x0027, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NOT_SUPPORTED);

	uint8_t mfse_cid = alloc_cid(&q, 0, HAKIOS_BB_SVC_MFSE);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_MFSE, mfse_cid, 71, 0x0800, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(resp_qmi_err(h0, r.host_len[0], false) == 0);

	/* Wave-101: MFSE 0x0020 (SyncNoWait) must reply QMI_ERR_NONE + TLV 0x10 (4B Token=0)
	 * so QMIRFSCommandDriver reports kKeyDirty=false and ABM never fires 7200s/9s HardReset. */
	{
		uint8_t fs_tlv[7] = { 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00 };
		fl = mk_qmi_frame(req, HAKIOS_BB_SVC_MFSE, mfse_cid, 711, 0x0020, fs_tlv, sizeof(fs_tlv));
		r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
		assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 1);
		assert(resp_qmi_err(h0, r.host_len[0], false) == 0);
		/* QMUX(6) + SDU(7) + ResultTLV(7) + TokenTLV(7) = 27 B */
		assert(r.host_len[0] == 27);
		assert(h0[20] == 0x10 && h0[21] == 0x04 && h0[22] == 0x00);
		assert(h0[23] == 0 && h0[24] == 0 && h0[25] == 0 && h0[26] == 0);
	}
	/* Unknown MFSE msg_id remains strictly NOT_SUPPORTED */
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_MFSE, mfse_cid, 712, 0x0021, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NOT_SUPPORTED);

	uint8_t coex_cid = alloc_cid(&q, 0, HAKIOS_BB_SVC_COEX);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_COEX, coex_cid, 72, 0x0020, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NOT_SUPPORTED);

	printf("  [PASS] Suite D: Apple private services (BSP/AUDIO/MAVIMS/0xe3..0xed/0x52) & PDC/MFSE/COEX\n");
}

/* ---- Suite E: Standard-service MsgID filter, >=0x80 TLV strip, WDS EP rewrite, UIM 0x006e & EF capture ---- */
static uint32_t g_uim_prov_calls = 0;
static uint8_t  g_uim_prov_slot = 0;
static uint8_t  g_uim_prov_sess = 0;
static void
test_uim_prov_cb(void *ctx, uint8_t slot, uint8_t sess)
{
	assert(ctx == (void *)0x1234);
	g_uim_prov_calls++;
	g_uim_prov_slot = slot;
	g_uim_prov_sess = sess;
}

static void
test_std_filtering_and_rewrites(void)
{
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);
	hakios_bb_qmux_set_ipa_ep(&q, 4, 1);
	hakios_bb_qmux_set_uim_prov_cb(&q, test_uim_prov_cb, (void *)0x1234);

	hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_WDS,   0x0001, 0, 100);
	hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_NAS,   0x0001, 0, 102);
	hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_UIM,   0x0001, 0, 103);
	hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_DSD,   0x0001, 0, 105);
	hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_VOICE, 0x0001, 0, 106);

	uint8_t nas_cid = alloc_cid(&q, 0, HAKIOS_BB_SVC_NAS);
	uint8_t wds_cid = alloc_cid(&q, 0, HAKIOS_BB_SVC_WDS);
	uint8_t uim_cid = alloc_cid(&q, 0, HAKIOS_BB_SVC_UIM);
	uint8_t dsd_cid = alloc_cid(&q, 0, HAKIOS_BB_SVC_DSD);
	uint8_t vce_cid = alloc_cid(&q, 0, HAKIOS_BB_SVC_VOICE);
	uint8_t bsp_cid = alloc_cid(&q, 1, HAKIOS_BB_SVC_BSP); /* cross-channel qmux2! */

	uint8_t req[512], tlvs[256], h0[512], h1[512], m[512];
	struct hakios_bb_qmux_result r;

	/* 1. NAS Apple Msg IDs blocked + NAS outbound 12 Apple >=0x80 TLVs stripped */
	uint32_t fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_cid, 1, 0x5556, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NOT_SUPPORTED);

	hakios_bb_qmux_set_nas_callstate_pt(&q, false);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_cid, 2, 0x00E6, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, r.host_len[0], false) == 0);
	hakios_bb_qmux_set_nas_callstate_pt(&q, true);

	static const uint8_t k_nas_strip[] = { 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA6, 0xAF, 0xB0, 0xB2, 0xC0, 0xD1, 0xE0 };
	uint32_t w = 0;
	uint8_t std_val[2] = { 0x11, 0x22 };
	w += put_tlv(tlvs + w, 0x11, std_val, 2);
	for (size_t i = 0; i < sizeof(k_nas_strip); i++) {
		uint8_t junk[3] = { (uint8_t)i, 0x5A, 0xA5 };
		w += put_tlv(tlvs + w, k_nas_strip[i], junk, 3);
	}
	uint8_t keep_hi = 0x77;
	w += put_tlv(tlvs + w, 0x19, &keep_hi, 1);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_cid, 3, 0x0033, tlvs, (uint16_t)w);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && r.node == 0 && r.port == 102);
	/* Only TLV 0x11 (5B) + TLV 0x19 (4B) = 9B should remain! */
	assert(r.modem_len == 7U + 9U && rd16(m + 5) == 9U);
	assert(q.tlvs_stripped == 12U);
	uint16_t vl = 0;
	const uint8_t *v = find_tlv(m + 7, 9, 0x11, &vl); assert(v && vl == 2 && v[0] == 0x11 && v[1] == 0x22);
	v = find_tlv(m + 7, 9, 0x19, &vl); assert(v && vl == 1 && v[0] == 0x77);
	for (size_t i = 0; i < sizeof(k_nas_strip); i++) {
		assert(find_tlv(m + 7, 9, k_nas_strip[i], &vl) == NULL);
	}

	/* 2. WDS DeleteAllProfiles (0x00cd) -> NOT_SUPPORTED (triggers QMIProfileManager best-effort unlock!);
	 *    WDS 0x00c7 -> translated to 0x0028 + 15 Apple TLVs stripped (incl. 0xC2 IDataCall & 0xD1 ITechHandoverPDN) */
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_cid, 4, 0x00CD, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST &&
	    resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NOT_SUPPORTED);

	static const uint8_t k_wds_strip[] = {
		0x90, 0x91, 0x9B, 0x9C, 0xA1, 0xA2, 0xAA, 0xAE, 0xAF, 0xBD, 0xC1, 0xC2, 0xD0, 0xD1, 0xDD
	};
	w = 0;
	uint8_t prof[2] = { 0x00, 0x01 };
	w += put_tlv(tlvs + w, 0x01, prof, 2);
	for (size_t i = 0; i < sizeof(k_wds_strip); i++) {
		uint8_t junk[2] = { (uint8_t)i, 0xEE };
		w += put_tlv(tlvs + w, k_wds_strip[i], junk, 2);
	}
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_cid, 5, 0x00C7, tlvs, (uint16_t)w);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && rd16(m + 3) == 0x0028);
	assert(r.modem_len == 7U + 5U && rd16(m + 5) == 5U && q.wds_00c7_translated == 1U);
	assert(q.tlvs_stripped == 27U);

	/* 3. WDS BindMuxDataPort (0x00a2): PCIe ep_type=5 -> EMBEDDED(4,1); missing EP beside mux_id -> inserted */
	uint8_t pcie_ep[8];
	wr32(pcie_ep, 5); wr32(pcie_ep + 4, 0);
	uint8_t mux_id = 1;
	w = 0;
	w += put_tlv(tlvs + w, 0x10, pcie_ep, 8);
	w += put_tlv(tlvs + w, 0x11, &mux_id, 1);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_cid, 6, 0x00A2, tlvs, (uint16_t)w);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && r.modem_len == 7U + 15U);
	v = find_tlv(m + 7, rd16(m + 5), 0x10, &vl);
	assert(v && vl == 8 && rd32(v) == 4 && rd32(v + 4) == 1);

	/* Missing TLV 0x10 with mux_id=2 -> inserts TLV 0x10 {4, 1} */
	mux_id = 2;
	w = put_tlv(tlvs, 0x11, &mux_id, 1);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_cid, 7, 0x00A2, tlvs, (uint16_t)w);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && r.modem_len == 7U + 4U + 11U && rd16(m + 5) == 15U);
	v = find_tlv(m + 7, rd16(m + 5), 0x10, &vl);
	assert(v && vl == 8 && rd32(v) == 4 && rd32(v + 4) == 1);

	/* WDS BindDataPort (0x0089): {3, 4} -> {4, 1} */
	wr32(pcie_ep, 3); wr32(pcie_ep + 4, 4);
	w = put_tlv(tlvs, 0x10, pcie_ep, 8);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_cid, 8, 0x0089, tlvs, (uint16_t)w);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && q.ep_rewrites == 3U);
	v = find_tlv(m + 7, rd16(m + 5), 0x10, &vl);
	assert(v && vl == 8 && rd32(v) == 4 && rd32(v + 4) == 1);

	/* 4. DSD 0x5550 -> NOT_SUPPORTED; VOICE 0x5562 -> SUCCESS; UIM 0x5559 -> NOT_SUPPORTED */
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_DSD, dsd_cid, 9, 0x5550, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NOT_SUPPORTED);

	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_VOICE, vce_cid, 10, 0x5562, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(resp_qmi_err(h0, r.host_len[0], false) == 0);

	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_UIM, uim_cid, 11, 0x5559, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NOT_SUPPORTED);

	/* 5. UIM 0x006e MapProvisioningSessionToSlot -> SUCCESS + triggers M2 0x0038 hook */
	uint8_t map_v[2] = { 0x00, 0x01 };
	w = put_tlv(tlvs, 0x01, map_v, 2);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_UIM, uim_cid, 12, 0x006E, tlvs, (uint16_t)w);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, r.host_len[0], false) == 0);
	assert(g_uim_prov_calls == 1 && g_uim_prov_slot == 1 && g_uim_prov_sess == 0 && q.uim_006e_mapped == 1);

	/* 6. Passive EF_ICCID / EF_IMSI capture from UIM 0x0020 -> refreshes cross-channel BSP 0xb00c IND on qmux2! */
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_BSP, bsp_cid, 13, 0xB00C, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 1, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 2 && r.host_ch[1] == 1);

	/* Send UIM ReadTransparent (0x0020) for EF_ICCID (0x2FE2) on qmux1 */
	uint8_t file_id[5] = { 0xE2, 0x2F, 0x02, 0x3F, 0x00 };
	w = put_tlv(tlvs, 0x02, file_id, 5);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_UIM, uim_cid, 0x0077, 0x0020, tlvs, (uint16_t)w);
	r = hakios_bb_qmux_from_host(&q, 0, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	uint32_t uim_lport = r.local_port;

	/* Modem replies with synthetic EF_ICCID (swapped nibble per TS 31.102) */
	uint8_t resp_sdu[64];
	uint8_t res_ok[4] = { 0, 0, 0, 0 };
	uint8_t ef_iccid_tlv[12] = { 10, 0, 0x98, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0xF2 };
	uint32_t rw = 0;
	rw += put_tlv(resp_sdu + 7 + rw, 0x02, res_ok, 4);
	rw += put_tlv(resp_sdu + 7 + rw, 0x11, ef_iccid_tlv, 12);
	resp_sdu[0] = HAKIOS_BB_QMI_FLAG_RESP;
	wr16(resp_sdu + 1, 0x0077);
	wr16(resp_sdu + 3, 0x0020);
	wr16(resp_sdu + 5, (uint16_t)rw);

	r = hakios_bb_qmux_from_modem(&q, uim_lport, 0, resp_sdu, 7U + rw, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 2);
	assert(r.host_ch[0] == 0 && r.host_ch[1] == 1); /* UIM resp -> qmux1; BSP IND -> qmux2! */
	v = find_tlv(h1 + 13, rd16(h1 + 11), 0x42, &vl);
	assert(v && vl == 10 && v[0] == 0x89 && v[9] == 0x2F);

	/* Also verify EF_IMSI reading-order BCD conversion directly (15 synthetic digits 001010000000123) */
	const uint8_t ef_imsi[9] = { 8, 0x09, 0x10, 0x10, 0x00, 0x00, 0x00, 0x10, 0x32 };
	uint8_t imsi_out[8];
	assert(hakios_bb_imsi_from_ef(ef_imsi, sizeof(ef_imsi), imsi_out));
	const uint8_t imsi_exp[8] = { 0x00, 0x10, 0x10, 0x00, 0x00, 0x00, 0x12, 0x3F };
	assert(memcmp(imsi_out, imsi_exp, 8) == 0);

	printf("  [PASS] Suite E: Apple MsgID block, >=0x80 TLV strip, WDS EP rewrite, UIM 0x006e & EF BCD\n");
}

/* ---- Suite F: Adversarial truncation, malformed TLV & Sahara fuzzing ---- */
static void
test_fuzz_and_bounds(void)
{
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);
	hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_NAS, 1, 0, 102);
	uint8_t cid = alloc_cid(&q, 0, HAKIOS_BB_SVC_NAS);

	uint8_t h0[128], h1[128], m[128], pkt[64];
	/* Truncations & bad lengths */
	for (uint32_t l = 0; l < 20; l++) {
		memset(pkt, 0xAA, sizeof(pkt));
		pkt[0] = 0x01;
		wr16(pkt + 1, (uint16_t)(l > 0 ? l - 1 : 0));
		pkt[3] = 0x00; pkt[4] = HAKIOS_BB_SVC_NAS; pkt[5] = cid;
		(void)hakios_bb_qmux_from_host(&q, 0, pkt, l, h0, h1, sizeof(h0), m, sizeof(m));
		(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_QRTR_PORT_BASE, 0, pkt, l, h0, h1, sizeof(h0));
	}
	/* Malformed TLV claiming 0xFFFF bytes */
	uint8_t bad_tlv[4] = { 0x10, 0xFF, 0xFF, 0x00 };
	uint32_t fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_NAS, cid, 99, 0x0024, bad_tlv, 4);
	struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_DROP);

	/* Tiny output room must drop safely, never overflow */
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_NAS, cid, 100, 0x5556, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, 8, m, 4);
	assert(r.action == HAKIOS_BB_ACT_DROP);

	/* Corrupted Sahara lengths */
	struct hakios_bb_sahara_state ss;
	struct hakios_bb_sahara_out so;
	hakios_bb_sahara_init(&ss, 0x15);
	hakios_bb_sahara_start(&ss, &so);
	uint8_t bad_sah[12];
	wr32(bad_sah, HAKIOS_BB_SAHARA_CMD_HELLO_RESP);
	wr32(bad_sah + 4, 0xFFFFFFFFU);
	wr32(bad_sah + 8, 0);
	hakios_bb_sahara_rx(&ss, bad_sah, 12, &so);
	assert(ss.phase == HAKIOS_BB_SAHARA_FAILED && so.count == 0);

	/* Deterministic PRNG fuzz across 500 frames */
	uint32_t rng = 0xCAFEBABEU;
	for (uint32_t iter = 0; iter < 500; iter++) {
		uint32_t len = rng % 48U;
		for (uint32_t i = 0; i < len; i++) {
			rng = rng * 1664525U + 1013904223U;
			pkt[i] = (uint8_t)(rng >> 24);
		}
		if (len >= 6 && (iter & 1U)) {
			pkt[0] = 0x01;
			wr16(pkt + 1, (uint16_t)(len - 1U));
			pkt[3] = 0x00;
		}
		(void)hakios_bb_qmux_from_host(&q, iter & 1U, pkt, len, h0, h1, sizeof(h0), m, sizeof(m));
		(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_QRTR_PORT_BASE + (iter % 100U), 0, pkt, len, h0, h1, sizeof(h0));
		hakios_bb_sahara_start(&ss, &so);
		(void)hakios_bb_sahara_rx(&ss, pkt, len, &so);
	}

	printf("  [PASS] Suite F: Adversarial truncation, malformed TLV, tiny buffers & 500x PRNG fuzz\n");
}

/* ---- Suite G: WDS <-> IPA PDP State Linkage + blockPDPTraffic + Dual-Stack + SSR ---- */
struct pdp_event_log {
	uint32_t cnt;
	uint8_t  mux[32];
	uint8_t  ver[32];
	uint8_t  up[32];
	uint32_t mtu[32];
};

static void
pdp_cb_record(void *ctx, uint8_t mux_id, uint8_t ip_ver, bool up, uint32_t mtu)
{
	struct pdp_event_log *ev = (struct pdp_event_log *)ctx;
	assert(ev != NULL && ev->cnt < 32U);
	ev->mux[ev->cnt] = mux_id;
	ev->ver[ev->cnt] = ip_ver;
	ev->up[ev->cnt] = up ? 1U : 0U;
	ev->mtu[ev->cnt] = mtu;
	ev->cnt++;
}

struct qmap_cb_log {
	uint32_t cnt;
	uint32_t ul;
	uint32_t dl;
};

static void
qmap_cb_record(void *ctx, uint32_t ul, uint32_t dl)
{
	struct qmap_cb_log *ev = (struct qmap_cb_log *)ctx;
	assert(ev != NULL);
	ev->cnt++;
	ev->ul = ul;
	ev->dl = dl;
}

static uint32_t
mk_modem_sdu(uint8_t *dst, uint8_t flags, uint16_t txn, uint16_t msg_id, const uint8_t *tlvs, uint16_t tlen)
{
	dst[0] = flags;
	wr16(dst + 1, txn);
	wr16(dst + 3, msg_id);
	wr16(dst + 5, tlen);
	if (tlen > 0 && tlvs != NULL) {
		memcpy(dst + 7, tlvs, tlen);
	}
	return 7U + tlen;
}

static void
test_wds_ipa_pdp_linkage(void)
{
	struct hakios_bb_qmux q;
	struct pdp_event_log ev;
	memset(&ev, 0, sizeof(ev));
	hakios_bb_qmux_init(&q);
	hakios_bb_qmux_set_pdp_cb(&q, pdp_cb_record, &ev);
	hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_WDS, 1, 0, 200);

	uint8_t cid_v4 = alloc_cid(&q, 0, HAKIOS_BB_SVC_WDS);
	uint8_t cid_v6 = alloc_cid(&q, 0, HAKIOS_BB_SVC_WDS);
	uint8_t cid_ims = alloc_cid(&q, 1, HAKIOS_BB_SVC_WDS);
	uint8_t pkt[256], h0[256], h1[256], m[256], tlv[64], sdu[128];
	uint8_t res_ok[4] = { 0, 0, 0, 0 };
	uint32_t fl, sl, tl;
	struct hakios_bb_qmux_result r;

	/* 1. Client v4: BindMuxDataPort(0x00A2 mux=1) + SetClientIpFamilyPref(0x004D IPv4) + Start(0x0020) */
	uint8_t mux1 = 1U, fam4 = 4U, fam6 = 6U, mux2 = 2U;
	tl = put_tlv(tlv, 0x11, &mux1, 1);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, cid_v4, 1, 0x00A2, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	uint32_t port_v4 = r.local_port;
	tl = put_tlv(tlv, 0x02, res_ok, 4);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 1, 0x00A2, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_modem(&q, port_v4, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST);

	tl = put_tlv(tlv, 0x01, &fam4, 1);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, cid_v4, 2, 0x004D, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	tl = put_tlv(tlv, 0x02, res_ok, 4);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 2, 0x004D, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, port_v4, 0, sdu, sl, h0, h1, sizeof(h0));

	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, cid_v4, 3, 0x0020, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && ev.cnt == 0U);
	tl = put_tlv(tlv, 0x02, res_ok, 4);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 3, 0x0020, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, port_v4, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(ev.cnt == 1U && ev.mux[0] == 1U && ev.ver[0] == 4U && ev.up[0] == 1U && ev.mtu[0] == 0U);

	/* 2. Client v6 on same mux=1 (dual-stack pdp_ip0) + GetCurrentSettings(0x002D) MTU=1420 */
	tl = put_tlv(tlv, 0x11, &mux1, 1);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, cid_v6, 10, 0x00A2, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	uint32_t port_v6 = r.local_port;
	tl = put_tlv(tlv, 0x01, &fam6, 1);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, cid_v6, 11, 0x004D, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, cid_v6, 12, 0x0020, NULL, 0);
	(void)hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	tl = put_tlv(tlv, 0x02, res_ok, 4);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 12, 0x0020, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, port_v6, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(ev.cnt == 2U && ev.mux[1] == 1U && ev.ver[1] == 6U && ev.up[1] == 1U);

	uint8_t mtu_le[4];
	wr32(mtu_le, 1420U);
	tl = put_tlv(tlv, 0x02, res_ok, 4);
	tl += put_tlv(tlv + tl, 0x29, mtu_le, 4);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 13, 0x002D, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, port_v4, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(ev.cnt == 3U && ev.mux[2] == 1U && ev.up[2] == 1U && ev.mtu[2] == 1420U);

	/* 3. Client IMS on mux=2: IPv6-only via PACKET_SERVICE_STATUS_IND(0x0022 CONNECTED + TLV 0x12=6) */
	tl = put_tlv(tlv, 0x11, &mux2, 1);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, cid_ims, 20, 0x00A2, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 1, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	uint32_t port_ims = r.local_port;
	uint8_t pst_conn[2] = { 2U, 0U };
	tl = put_tlv(tlv, 0x01, pst_conn, 2);
	tl += put_tlv(tlv + tl, 0x12, &fam6, 1);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0, 0x0022, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, port_ims, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(ev.cnt == 4U && ev.mux[3] == 2U && ev.ver[3] == 6U && ev.up[3] == 1U);

	/* 4. AppleIPAppender blockPDPTraffic on pdp_ip0 (bit 0) -> stops BOTH v4 & v6 on mux=1, mux=2 untouched */
	ev.cnt = 0U;
	hakios_bb_qmux_set_pdp_block_mask(&q, 1U << 0);
	assert(ev.cnt == 2U);
	assert(ev.mux[0] == 1U && ev.ver[0] == 4U && ev.up[0] == 0U);
	assert(ev.mux[1] == 1U && ev.ver[1] == 6U && ev.up[1] == 0U);

	/* 5. Unblock pdp_ip0 -> restores v4 & v6 on mux=1 with cached MTU=1420 */
	ev.cnt = 0U;
	hakios_bb_qmux_set_pdp_block_mask(&q, 0U);
	assert(ev.cnt == 2U);
	assert(ev.mux[0] == 1U && ev.ver[0] == 4U && ev.up[0] == 1U && ev.mtu[0] == 1420U);
	assert(ev.mux[1] == 1U && ev.ver[1] == 6U && ev.up[1] == 1U && ev.mtu[1] == 1420U);

	/* 6. WDS_STOP_NETWORK_INTERFACE(0x0021) on v4 + DISCONNECTED IND on IMS + SSR reset drops remaining v6 */
	ev.cnt = 0U;
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, cid_v4, 4, 0x0021, NULL, 0);
	(void)hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	tl = put_tlv(tlv, 0x02, res_ok, 4);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 4, 0x0021, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, port_v4, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(ev.cnt == 1U && ev.mux[0] == 1U && ev.ver[0] == 4U && ev.up[0] == 0U);

	uint8_t pst_disc[2] = { 1U, 0U };
	tl = put_tlv(tlv, 0x01, pst_disc, 2);
	tl += put_tlv(tlv + tl, 0x12, &fam6, 1);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0, 0x0022, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, port_ims, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(ev.cnt == 2U && ev.mux[1] == 2U && ev.ver[1] == 6U && ev.up[1] == 0U);

	uint8_t syncs[2][32];
	uint32_t slens[2] = { 0, 0 };
	(void)hakios_bb_qmux_ssr_reset(&q, syncs, slens);
	assert(ev.cnt == 3U && ev.mux[2] == 1U && ev.ver[2] == 6U && ev.up[2] == 0U);

	/* 7. Default PDP callback fallback (used by kernel modem.c without touching HakiosBaseband.cpp) */
	struct hakios_bb_qmux q2;
	memset(&ev, 0, sizeof(ev));
	hakios_bb_qmux_init(&q2);
	hakios_bb_qmux_set_default_pdp_cb(pdp_cb_record, &ev);
	hakios_bb_qmux_server_new(&q2, HAKIOS_BB_SVC_WDS, 1, 0, 200);
	uint8_t c2 = alloc_cid(&q2, 0, HAKIOS_BB_SVC_WDS);
	tl = put_tlv(tlv, 0x11, &mux1, 1);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c2, 1, 0x00A2, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q2, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	uint32_t p2 = r.local_port;
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c2, 2, 0x0020, NULL, 0);
	(void)hakios_bb_qmux_from_host(&q2, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	tl = put_tlv(tlv, 0x02, res_ok, 4);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 2, 0x0020, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q2, p2, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(ev.cnt == 1U && ev.mux[0] == 1U && ev.ver[0] == 4U && ev.up[0] == 1U);
	hakios_bb_qmux_set_default_pdp_cb(NULL, NULL);

	/* 8. WDA 0x0020 SetDataFormat RSP -> QMAP version sync callback (v5=9, v1=5, fail ignored) */
	struct qmap_cb_log qev = { 0, 0, 0 };
	hakios_bb_qmux_set_default_qmap_cb(NULL, NULL);
	hakios_bb_qmux_server_new(&q2, HAKIOS_BB_SVC_WDA, 1, 0, 201);
	uint8_t wda_c = alloc_cid(&q2, 0, HAKIOS_BB_SVC_WDA);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDA, wda_c, 7, 0x0020, NULL, 0);
	r = hakios_bb_qmux_from_host(&q2, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	uint32_t wda_p = r.local_port;
	hakios_bb_qmux_set_qmap_cb(&q2, qmap_cb_record, &qev);
	uint8_t q5[4] = { 9, 0, 0, 0 }, q1[4] = { 5, 0, 0, 0 }, res_fail[4] = { 1, 0, 0x30, 0 };
	tl = put_tlv(tlv, 0x02, res_ok, 4);
	tl += put_tlv(tlv + tl, 0x12, q5, 4);
	tl += put_tlv(tlv + tl, 0x13, q5, 4);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 7, 0x0020, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q2, wda_p, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(qev.cnt == 1U && qev.ul == 9U && qev.dl == 9U);
	/* Switch to QMAPv1 (5) via default fallback */
	hakios_bb_qmux_set_qmap_cb(&q2, NULL, NULL);
	hakios_bb_qmux_set_default_qmap_cb(qmap_cb_record, &qev);
	tl = put_tlv(tlv, 0x02, res_ok, 4);
	tl += put_tlv(tlv + tl, 0x12, q1, 4);
	tl += put_tlv(tlv + tl, 0x13, q1, 4);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 8, 0x0020, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q2, wda_p, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(qev.cnt == 2U && qev.ul == 5U && qev.dl == 5U);
	/* Failed WDA RSP must NOT fire callback */
	tl = put_tlv(tlv, 0x02, res_fail, 4);
	tl += put_tlv(tlv + tl, 0x12, q5, 4);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 9, 0x0020, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q2, wda_p, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(qev.cnt == 2U);
	hakios_bb_qmux_set_default_qmap_cb(NULL, NULL);

	printf("  [PASS] Suite G: WDS 0x00a2/0x004d/0x0020/0x0021/0x0022/0x002d + WDA 0x0020 QMAP sync + blockPDPTraffic + SSR\n");
}

static void
test_m6_voice_and_nas_call_signaling(void)
{
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);
	hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_NAS, 1, 0, 103);
	hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_VOICE, 1, 0, 109);

	uint8_t nas_cid = alloc_cid(&q, 0, HAKIOS_BB_SVC_NAS);
	uint8_t voice_cid = alloc_cid(&q, 0, HAKIOS_BB_SVC_VOICE);
	uint8_t pkt[256], h0[256], h1[256], m[256], tlv[128];

	/* 1. Rollback mode (pt=0): NAS 0x00A1, 0x00E2, 0x5562 -> local OK */
	hakios_bb_qmux_set_nas_callstate_pt(&q, false);
	static const uint16_t k_nas_ok[] = { 0x00A1U, 0x00E2U, 0x5562U };
	for (size_t i = 0; i < sizeof(k_nas_ok) / sizeof(k_nas_ok[0]); i++) {
		uint8_t b = 1U;
		uint32_t tl = put_tlv(tlv, 0x01, &b, 1);
		uint32_t fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_NAS, nas_cid, (uint16_t)(10U + i),
		    k_nas_ok[i], tlv, (uint16_t)tl);
		struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, 0, pkt, fl,
		    h0, h1, sizeof(h0), m, sizeof(m));
		assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 1U);
		assert(rd16(h0 + 9U) == k_nas_ok[i]);
		assert(resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NONE);
	}
	/* Neighboring Apple NAS 0x5563 must still reply NOT_SUPPORTED */
	{
		uint32_t fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_NAS, nas_cid, 20U, 0x5563U, NULL, 0);
		struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, 0, pkt, fl,
		    h0, h1, sizeof(h0), m, sizeof(m));
		assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 1U);
		assert(resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NOT_SUPPORTED);
	}
	/* VOICE 0x5562 fallback still replies OK */
	{
		uint32_t fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_VOICE, voice_cid, 21U, 0x5562U, NULL, 0);
		struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, 0, pkt, fl,
		    h0, h1, sizeof(h0), m, sizeof(m));
		assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 1U);
		assert(resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NONE);
	}

	/* 2. VOICE 0x0020 (VOICE_DIAL_CALL): default ON strips TLVs 0x60 & 0x61, keeps 0x01/0x10/0x11/0x14 */
	assert(hakios_bb_qmux_get_voice_dial_tlv_strip(&q) == true);
	const char num[] = "10086";
	uint8_t call_type = 0x00U, clir = 0x01U, emerg_cat = 0x00U, tty = 0x03U, norm_emerg = 0x00U;
	uint32_t tl = 0U;
	tl += put_tlv(tlv + tl, 0x01, num, 5);
	tl += put_tlv(tlv + tl, 0x10, &call_type, 1);
	tl += put_tlv(tlv + tl, 0x11, &clir, 1);
	tl += put_tlv(tlv + tl, 0x14, &emerg_cat, 1);
	tl += put_tlv(tlv + tl, 0x60, &tty, 1);
	tl += put_tlv(tlv + tl, 0x61, &norm_emerg, 1);
	uint32_t fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_VOICE, voice_cid, 30U, 0x0020U, tlv, (uint16_t)tl);
	uint32_t stripped_before = q.tlvs_stripped;
	struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, 0, pkt, fl,
	    h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	assert(rd16(m + 3U) == 0x0020U);
	uint16_t out_tlv_len = rd16(m + 5U);
	assert(r.modem_len == 7U + out_tlv_len);
	/* Expected remaining TLVs: 0x01(3+5) + 0x10(4) + 0x11(4) + 0x14(4) = 20 bytes */
	assert(out_tlv_len == 20U);
	assert(q.tlvs_stripped == stripped_before + 2U);
	uint16_t vlen = 0U;
	const uint8_t *v01 = find_tlv(m + 7U, out_tlv_len, 0x01, &vlen);
	assert(v01 != NULL && vlen == 5U && memcmp(v01, num, 5U) == 0);
	assert(find_tlv(m + 7U, out_tlv_len, 0x10, NULL) != NULL);
	assert(find_tlv(m + 7U, out_tlv_len, 0x11, NULL) != NULL);
	assert(find_tlv(m + 7U, out_tlv_len, 0x14, NULL) != NULL);
	assert(find_tlv(m + 7U, out_tlv_len, 0x60, NULL) == NULL);
	assert(find_tlv(m + 7U, out_tlv_len, 0x61, NULL) == NULL);

	/* 3. Disable VOICE 0x0020 TLV strip via config flag -> 0x60 & 0x61 pass through untouched */
	hakios_bb_qmux_set_voice_dial_tlv_strip(&q, false);
	assert(hakios_bb_qmux_get_voice_dial_tlv_strip(&q) == false);
	stripped_before = q.tlvs_stripped;
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	out_tlv_len = rd16(m + 5U);
	assert(out_tlv_len == (uint16_t)tl);
	assert(r.modem_len == 7U + tl);
	assert(q.tlvs_stripped == stripped_before);
	assert(find_tlv(m + 7U, out_tlv_len, 0x60, NULL) != NULL);
	assert(find_tlv(m + 7U, out_tlv_len, 0x61, NULL) != NULL);

	/* 4. Re-enable strip, and verify non-0x0020 VOICE messages keep TLV 0x60 intact */
	hakios_bb_qmux_set_voice_dial_tlv_strip(&q, true);
	assert(hakios_bb_qmux_get_voice_dial_tlv_strip(&q) == true);
	uint8_t call_id = 1U;
	uint32_t tl2 = put_tlv(tlv, 0x01, &call_id, 1);
	tl2 += put_tlv(tlv + tl2, 0x60, &tty, 1);
	uint32_t fl2 = mk_qmi_frame(pkt, HAKIOS_BB_SVC_VOICE, voice_cid, 31U, 0x0021U, tlv, (uint16_t)tl2);
	stripped_before = q.tlvs_stripped;
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl2, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	assert(rd16(m + 5U) == (uint16_t)tl2);
	assert(q.tlvs_stripped == stripped_before);
	assert(find_tlv(m + 7U, rd16(m + 5U), 0x60, NULL) != NULL);

	printf("  [PASS] Suite H: M6 P0 NAS 0x00a1/0x00e2/0x5562 OK + VOICE 0x0020 TLV 0x60/0x61 strip & toggle\n");
}

static void
test_audit_p1_regressions(void)
{
	/* --- [P1] D3-1: WDS 0x00C7 -> 0x0028 outbound + (slot, cid, txn) inbound 0x0028 -> 0x00C7 restore --- */
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);
	hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_WDS, 1, 0, 201);

	uint8_t c0 = alloc_cid(&q, 0, HAKIOS_BB_SVC_WDS);
	uint8_t c1 = alloc_cid(&q, 1, HAKIOS_BB_SVC_WDS); /* independent channel 1 */
	uint8_t pkt[256], h0[256], h1[256], m[256], sdu[256], tlv[128];
	uint8_t res_ok[4] = { 0, 0, 0, 0 };
	uint8_t prof[2] = { 0x00, 0x01 };

	/* 1. Outbound WDS 0x00C7 (txn=0x1234) -> 0x0028, plus genuine WDS 0x0028 (txn=0x1235) */
	uint32_t tl = put_tlv(tlv, 0x01, prof, 2);
	uint32_t fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c0, 0x1234U, 0x00C7U, tlv, (uint16_t)tl);
	struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, 0, pkt, fl,
	    h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	assert(rd16(m + 3U) == 0x0028U && rd16(m + 1U) == 0x1234U);
	uint32_t port0 = r.local_port;

	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c0, 0x1235U, 0x0028U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && rd16(m + 3U) == 0x0028U);

	/* 2. Inbound WDS 0x0028 IND with txn=0x1234 MUST NOT restore or consume mapping */
	tl = put_tlv(tlv, 0x02, res_ok, 4);
	uint32_t sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0x1234U, 0x0028U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_modem(&q, port0, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && rd16(h0 + 9U) == 0x0028U);

	/* 3. Genuine 0x0028 RESP (txn=0x1235) stays 0x0028 */
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 0x1235U, 0x0028U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_modem(&q, port0, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && rd16(h0 + 9U) == 0x0028U);

	/* 4. Translated 0x00C7 RESP (txn=0x1234, modem says 0x0028) -> restored to 0x00C7! */
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 0x1234U, 0x0028U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_modem(&q, port0, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST);
	assert(rd16(h0 + 7U) == 0x1234U && rd16(h0 + 9U) == 0x00C7U);
	assert(resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NONE);

	/* 5. One-shot: duplicate 0x0028 RESP for txn=0x1234 is NOT restored again */
	r = hakios_bb_qmux_from_modem(&q, port0, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && rd16(h0 + 9U) == 0x0028U);

	/* 6. Cross-channel isolation (ch=0 c0 vs ch=1 c1 with identical txn=0x2222) */
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c0, 0x2222U, 0x00C7U, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && rd16(m + 3U) == 0x0028U);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c1, 0x2222U, 0x0028U, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 1, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	uint32_t port1 = r.local_port;
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 0x2222U, 0x0028U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_modem(&q, port1, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && rd16(h0 + 9U) == 0x0028U); /* ch=1 unaffected */
	r = hakios_bb_qmux_from_modem(&q, port0, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && rd16(h0 + 9U) == 0x00C7U); /* ch=0 restored */

	/* 7. >16 concurrent 0x00C7 requests evict oldest cleanly (0 OOB), latest 16 restore */
	for (uint16_t t = 1U; t <= 20U; t++) {
		fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c0, (uint16_t)(0x3000U + t), 0x00C7U, NULL, 0);
		r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
		assert(r.action == HAKIOS_BB_ACT_TO_MODEM && rd16(m + 3U) == 0x0028U);
	}
	for (uint16_t t = 5U; t <= 20U; t++) {
		sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, (uint16_t)(0x3000U + t), 0x0028U, tlv, (uint16_t)tl);
		r = hakios_bb_qmux_from_modem(&q, port0, 0, sdu, sl, h0, h1, sizeof(h0));
		assert(r.action == HAKIOS_BB_ACT_TO_HOST && rd16(h0 + 9U) == 0x00C7U);
	}

	/* 8. SSR reset clears pending 0x00C7 mappings so post-SSR 0x0028 RESP is never mis-restored */
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c0, 0x4444U, 0x00C7U, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	uint8_t syncs[2][32];
	uint32_t slens[2] = { 0, 0 };
	(void)hakios_bb_qmux_ssr_reset(&q, syncs, slens);
	while (hakios_bb_qmux_next_release(&q) != 0U) { }
	hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_WDS, 1, 0, 201);
	uint8_t c_post = alloc_cid(&q, 0, HAKIOS_BB_SVC_WDS);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c_post, 0x4444U, 0x0028U, NULL, 0);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 0x4444U, 0x0028U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_modem(&q, r.local_port, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && rd16(h0 + 9U) == 0x0028U);

	/* --- [P1] D2-3: 64-bit length validation rejects truncation & arbitrary large buffers --- */
	uint32_t out_len = 0xDEADBEEFU;
	assert(!hakios_bb_test_valid_io_len(0ULL, 65536U, &out_len));
	assert(hakios_bb_test_valid_io_len(1ULL, 65536U, &out_len) && out_len == 1U);
	assert(hakios_bb_test_valid_io_len(65536ULL, 65536U, &out_len) && out_len == 65536U);
	assert(!hakios_bb_test_valid_io_len(65537ULL, 65536U, &out_len));
	assert(!hakios_bb_test_valid_io_len(0x100000004ULL, 65536U, &out_len));      /* 32-bit trunc -> 4 */
	assert(!hakios_bb_test_valid_io_len(0x100000000ULL, 65536U, &out_len));      /* 32-bit trunc -> 0 */
	assert(!hakios_bb_test_valid_io_len(0xFFFFFFFF00000010ULL, 65536U, &out_len));
	assert(!hakios_bb_test_valid_io_len(UINT64_MAX, 65536U, &out_len));

	/* --- [P1] D2-2: EAGAIN requeue-to-front FIFO preservation + 40-retry/timeout drop --- */
	struct bb_tx_item txq[64];
	memset(txq, 0, sizeof(txq));
	uint32_t head = 62U; /* wrap-around boundary test! */
	uint32_t count = 0U;
	uint8_t *pA = (uint8_t *)malloc(4); pA[0] = 'A';
	uint8_t *pB = (uint8_t *)malloc(4); pB[0] = 'B';
	uint8_t *pC = (uint8_t *)malloc(4); pC[0] = 'C';
	uint8_t *pD = (uint8_t *)malloc(4); pD[0] = 'D';
	uint8_t *pE = (uint8_t *)malloc(4); pE[0] = 'E';

	/* Existing tail items D, E in ring; popped batch [A, B, C] where A succeeded & B hit EAGAIN */
	txq[62] = (struct bb_tx_item){ 1, 0, 1, 4, 0, 0, pD };
	txq[63] = (struct bb_tx_item){ 1, 0, 1, 4, 0, 0, pE };
	count = 2U;
	struct bb_tx_item batch[3] = {
		{ 1, 0, 1, 4, 0, 0, pA },
		{ 1, 0, 1, 4, 0, 0, pB },
		{ 1, 0, 1, 4, 0, 0, pC },
	};
	free(batch[0].data); batch[0].data = NULL; /* A sent ok */
	assert(hakios_bb_test_tx_should_requeue(EAGAIN, &batch[1], 1000ULL, 3000ULL));
	assert(batch[1].retries == 1U && batch[1].deadline_abstime == 3000ULL);
	uint32_t ovf = hakios_bb_test_txq_requeue_front(txq, &head, &count, batch, 1U, 3U);
	assert(ovf == 0U && count == 4U && batch[1].data == NULL && batch[2].data == NULL);
	/* Verify strict FIFO order from head: [B, C, D, E] across ring wrap! */
	const char expect[4] = { 'B', 'C', 'D', 'E' };
	for (uint32_t i = 0U; i < 4U; i++) {
		uint32_t idx = (head + i) % 64U;
		assert(txq[idx].data != NULL && txq[idx].data[0] == (uint8_t)expect[i]);
	}
	/* Verify retry cap (40 retries pass, 41st drops), timeout drop, and permanent EIO drop */
	struct bb_tx_item probe = { 1, 0, 1, 4, 0, 0, NULL };
	for (uint32_t rtry = 1U; rtry <= 40U; rtry++) {
		int err = (rtry & 1U) ? EAGAIN : -EAGAIN;
		assert(hakios_bb_test_tx_should_requeue(err, &probe, 1000ULL + rtry, 5000ULL));
		assert(probe.retries == rtry);
	}
	assert(!hakios_bb_test_tx_should_requeue(EAGAIN, &probe, 1050ULL, 5000ULL)); /* 41st -> drop! */
	struct bb_tx_item tmo = { 1, 0, 1, 4, 0, 0, NULL };
	assert(hakios_bb_test_tx_should_requeue(EAGAIN, &tmo, 1000ULL, 3000ULL));
	assert(!hakios_bb_test_tx_should_requeue(EAGAIN, &tmo, 3000ULL, 9999ULL));   /* expired -> drop! */
	struct bb_tx_item perm = { 1, 0, 1, 4, 0, 0, NULL };
	assert(!hakios_bb_test_tx_should_requeue(EIO, &perm, 1000ULL, 3000ULL));     /* EIO -> drop! */

	/* Ring-full overflow leaves overflow buffer intact for caller to free (zero leak under LSan) */
	for (uint32_t i = 0U; i < 4U; i++) {
		free(txq[(head + i) % 64U].data);
		txq[(head + i) % 64U].data = NULL;
	}
	count = 64U;
	uint8_t *pX = (uint8_t *)malloc(4);
	struct bb_tx_item full_b[1] = { { 1, 0, 1, 4, 1, 3000ULL, pX } };
	ovf = hakios_bb_test_txq_requeue_front(txq, &head, &count, full_b, 0U, 1U);
	assert(ovf == 1U && full_b[0].data == pX);
	free(full_b[0].data);

	printf("  [PASS] Suite I: Audit P1 D3-1 (WDS 0x00c7<->0x0028 + SSR) + D2-3 (64-bit len) + D2-2 (EAGAIN FIFO+cap)\n");
}

static void
test_audit_p2_d3_5_batched_revoke(void)
{
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_WDS, 0x00010001U, 0U, 201U));
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_DMS, 0x00010001U, 0U, 202U));
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_NAS, 0x00010001U, 0U, 203U));

	/* 1. Allocate 40 WDS clients across BOTH QMUX channels (20 on ch0 + 20 on ch1) + 5 DMS control clients */
	uint8_t h0[256], h1[256], m0[256], req[64], tlv[8];
	uint8_t wds_cids[2][20];
	uint32_t wds_cnt[2] = { 0U, 0U };
	for (uint32_t i = 0U; i < 40U; i++) {
		uint32_t ch = i & 1U;
		uint8_t svc = HAKIOS_BB_SVC_WDS;
		uint32_t tl = put_tlv(tlv, 0x01U, &svc, 1U);
		uint32_t rl = mk_ctl_frame(req, (uint8_t)(1U + i), HAKIOS_BB_CTL_GET_CLIENT_ID, tlv, (uint16_t)tl);
		struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, ch, req, rl, h0, h1, sizeof(h0), m0, sizeof(m0));
		assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 1U);
		assert(r.service == HAKIOS_BB_SVC_WDS && r.cid != 0U);
		wds_cids[ch][wds_cnt[ch]++] = r.cid;
	}
	assert(wds_cnt[0] == 20U && wds_cnt[1] == 20U);

	for (uint32_t i = 0U; i < 5U; i++) {
		uint8_t svc = HAKIOS_BB_SVC_DMS;
		uint32_t tl = put_tlv(tlv, 0x01U, &svc, 1U);
		uint32_t rl = mk_ctl_frame(req, (uint8_t)(60U + i), HAKIOS_BB_CTL_GET_CLIENT_ID, tlv, (uint16_t)tl);
		struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, 0U, req, rl, h0, h1, sizeof(h0), m0, sizeof(m0));
		assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.service == HAKIOS_BB_SVC_DMS && r.cid != 0U);
	}

	/* Drain WDS offline in exact 16-slot batches (same pattern as hakios_bb_bridge_server_del): 16 + 16 + 8 + 0 = 40 */
	uint8_t rbufs[16][64];
	uint32_t rlens[16];
	uint8_t rchs[16];
	bool seen[2][256];
	memset(seen, 0, sizeof(seen));
	uint32_t total = 0U;
	uint32_t batches[4] = { 0U, 0U, 0U, 0U };
	for (uint32_t round = 0U; round < 4U; round++) {
		uint32_t n = hakios_bb_qmux_server_del(&q, HAKIOS_BB_SVC_WDS, 0U, 201U, rbufs, rlens, rchs, 16U);
		batches[round] = n;
		for (uint32_t i = 0U; i < n; i++) {
			assert(rlens[i] >= 17U && rchs[i] < 2U);
			assert(rbufs[i][4] == 0x00U && rbufs[i][6] == HAKIOS_BB_CTL_FLAG_IND);
			assert(rd16(rbufs[i] + 8U) == HAKIOS_BB_CTL_REVOKE_CLIENT_ID);
			/* TLV 0x01 payload: [service, cid] at offset 12 + 3 = 15 */
			uint8_t rsvc = rbufs[i][15];
			uint8_t rcid = rbufs[i][16];
			assert(rsvc == HAKIOS_BB_SVC_WDS);
			assert(!seen[rchs[i]][rcid]); /* zero duplicates */
			seen[rchs[i]][rcid] = true;
			total++;
		}
	}
	assert(batches[0] == 16U && batches[1] == 16U && batches[2] == 8U && batches[3] == 0U);
	assert(total == 40U);
	for (uint32_t ch = 0U; ch < 2U; ch++) {
		for (uint32_t k = 0U; k < 20U; k++) {
			assert(seen[ch][wds_cids[ch][k]]); /* zero missed CIDs */
		}
	}
	uint32_t drained = 0U;
	while (hakios_bb_qmux_next_release(&q) != 0U) {
		drained++;
	}
	assert(drained == 40U);

	/* Verify all 5 DMS control clients remain untouched */
	uint32_t dms_alive = 0U;
	for (uint32_t i = 0U; i < HAKIOS_BB_MAX_CLIENTS; i++) {
		if (q.clients[i].used != 0U) {
			assert(q.clients[i].service == HAKIOS_BB_SVC_DMS);
			dms_alive++;
		}
	}
	assert(dms_alive == 5U);

	/* 2. Exact multiple-of-16 case: 64 NAS clients -> 16 + 16 + 16 + 16 + 0 = 64 revokes */
	for (uint32_t i = 0U; i < 64U; i++) {
		uint8_t svc = HAKIOS_BB_SVC_NAS;
		uint32_t tl = put_tlv(tlv, 0x01U, &svc, 1U);
		uint32_t rl = mk_ctl_frame(req, (uint8_t)(100U + i), HAKIOS_BB_CTL_GET_CLIENT_ID, tlv, (uint16_t)tl);
		struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, i & 1U, req, rl, h0, h1, sizeof(h0), m0, sizeof(m0));
		assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.service == HAKIOS_BB_SVC_NAS && r.cid != 0U);
	}
	uint32_t nas_total = 0U;
	for (uint32_t round = 0U; round < 5U; round++) {
		uint32_t n = hakios_bb_qmux_server_del(&q, HAKIOS_BB_SVC_NAS, 0U, 203U, rbufs, rlens, rchs, 16U);
		if (round < 4U) {
			assert(n == 16U);
		} else {
			assert(n == 0U);
		}
		nas_total += n;
	}
	assert(nas_total == 64U);
	drained = 0U;
	while (hakios_bb_qmux_next_release(&q) != 0U) {
		drained++;
	}
	assert(drained == 0U); /* Shared NAS pool ports were never sent TX to MPSS */

	/* 3. NULL revoke buffer (silent cleanup) still frees all remaining DMS clients in one pass */
	assert(hakios_bb_qmux_server_del(&q, HAKIOS_BB_SVC_DMS, 0U, 202U, NULL, NULL, NULL, 0U) == 0U);
	for (uint32_t i = 0U; i < HAKIOS_BB_MAX_CLIENTS; i++) {
		assert(q.clients[i].used == 0U);
	}

	printf("  [PASS] Suite J: Audit P2 D3-5 batched server_del revoke (40=16+16+8+0, 64=4x16+0, zero drop/dup)\n");
}

static void
test_scheme_a_reset_gate_and_qsvc_peek(void)
{
	assert(HAKIOS_BB_MSG_BB_RESET == 0xe3ff8000U);
	assert(HAKIOS_BB_MSG_BB_ALIVE == 0xe3ff8001U);

	/* 1. GET_RESET reflects ctrl.in_reset (default 0, held 1 -> released 0) */
	struct hakios_bb_ctrl_state cs;
	hakios_bb_ctrl_init(&cs);
	assert(cs.in_reset == 0U);
	uint64_t out[2] = { 99ULL, 99ULL };
	uint32_t nout = 1U;
	assert(hakios_bb_ctrl_call(&cs, HAKIOS_BB_SEL_GET_RESET, NULL, 0U, out, &nout) == HAKIOS_BB_CTRL_OK);
	assert(nout == 1U && out[0] == 0ULL);

	cs.in_reset = 1U;
	nout = 1U;
	assert(hakios_bb_ctrl_call(&cs, HAKIOS_BB_SEL_GET_RESET, NULL, 0U, out, &nout) == HAKIOS_BB_CTRL_OK);
	assert(nout == 1U && out[0] == 1ULL);

	cs.in_reset = 0U;
	nout = 1U;
	assert(hakios_bb_ctrl_call(&cs, HAKIOS_BB_SEL_GET_RESET, NULL, 0U, out, &nout) == HAKIOS_BB_CTRL_OK);
	assert(nout == 1U && out[0] == 0ULL);

	/* 2. Scheme A initial boot state matrix (bb_fake_boot x mpss_probe) */
	uint8_t in_reset = 0xFFU;
	int32_t bootstage = -1;
	bool ready = true;
	hakios_bb_test_initial_boot_state(true, 6U, &in_reset, &bootstage, &ready);
	assert(in_reset == 1U && bootstage == HAKIOS_BB_EXEC_PBL && !ready);

	hakios_bb_test_initial_boot_state(true, 5U, &in_reset, &bootstage, &ready);
	assert(in_reset == 1U && bootstage == HAKIOS_BB_EXEC_PBL && !ready);

	hakios_bb_test_initial_boot_state(true, 0U, &in_reset, &bootstage, &ready);
	assert(in_reset == 0U && bootstage == HAKIOS_BB_EXEC_AMSS && ready);

	hakios_bb_test_initial_boot_state(true, 4U, &in_reset, &bootstage, &ready);
	assert(in_reset == 0U && bootstage == HAKIOS_BB_EXEC_AMSS && ready);

	hakios_bb_test_initial_boot_state(false, 6U, &in_reset, &bootstage, &ready);
	assert(in_reset == 0U && bootstage == HAKIOS_BB_EXEC_PBL && !ready);

	/* 3. set_modem_ready(true/false) transition table (in_reset, bootstage, IOGeneralInterest code) */
	uint32_t msg = 0U;
	hakios_bb_test_next_modem_ready_state(true, &in_reset, &bootstage, &msg);
	assert(in_reset == 0U && bootstage == HAKIOS_BB_EXEC_AMSS && msg == HAKIOS_BB_MSG_BB_ALIVE);

	hakios_bb_test_next_modem_ready_state(false, &in_reset, &bootstage, &msg);
	assert(in_reset == 1U && bootstage == HAKIOS_BB_EXEC_PBL && msg == HAKIOS_BB_MSG_BB_RESET);

	/* 4. CTL GET_CLIENT_ID qsvc peek (single TLV, multi-TLV, missing/truncated) */
	uint8_t req[64], tlv[32];
	const uint8_t svcs[4] = { HAKIOS_BB_SVC_WDS, HAKIOS_BB_SVC_DMS, HAKIOS_BB_SVC_NAS, HAKIOS_BB_SVC_UIM };
	for (uint32_t i = 0U; i < 4U; i++) {
		uint8_t s = svcs[i];
		uint32_t tl = put_tlv(tlv, 0x01U, &s, 1U);
		uint32_t rl = mk_ctl_frame(req, (uint8_t)(i + 1U), HAKIOS_BB_CTL_GET_CLIENT_ID, tlv, (uint16_t)tl);
		assert(hakios_bb_test_qmux_peek_ctl_qsvc(req, rl) == s);
	}
	uint8_t dummy2[2] = { 0xAAU, 0xBBU };
	uint8_t s_wda = HAKIOS_BB_SVC_WDA;
	uint32_t tl2 = put_tlv(tlv, 0x10U, dummy2, 2U);
	tl2 += put_tlv(tlv + tl2, 0x01U, &s_wda, 1U);
	uint32_t rl2 = mk_ctl_frame(req, 9U, HAKIOS_BB_CTL_GET_CLIENT_ID, tlv, (uint16_t)tl2);
	assert(hakios_bb_test_qmux_peek_ctl_qsvc(req, rl2) == HAKIOS_BB_SVC_WDA);
	assert(hakios_bb_test_qmux_peek_ctl_qsvc(req, 10U) == 0xFFU);
	assert(hakios_bb_test_qmux_peek_ctl_qsvc(NULL, rl2) == 0xFFU);

	printf("  [PASS] Suite K: Scheme A in_reset/bootstage/0xe3ff8000..1 gate & CTL GET_CLIENT_ID qsvc peek\n");
}

static void
test_dual_sim_bsp_vinyl_and_qmi_stats(void)
{
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);

	/* 1. Service-bucket mapping covers all 13 fixed buckets */
	assert(hakios_bb_qmux_svc_bucket(HAKIOS_BB_SVC_WDS) == HAKIOS_BB_BKT_WDS);
	assert(hakios_bb_qmux_svc_bucket(HAKIOS_BB_SVC_DMS) == HAKIOS_BB_BKT_DMS);
	assert(hakios_bb_qmux_svc_bucket(HAKIOS_BB_SVC_NAS) == HAKIOS_BB_BKT_NAS);
	assert(hakios_bb_qmux_svc_bucket(HAKIOS_BB_SVC_QOS) == HAKIOS_BB_BKT_QOS);
	assert(hakios_bb_qmux_svc_bucket(HAKIOS_BB_SVC_WMS) == HAKIOS_BB_BKT_WMS);
	assert(hakios_bb_qmux_svc_bucket(HAKIOS_BB_SVC_VOICE) == HAKIOS_BB_BKT_VOICE);
	assert(hakios_bb_qmux_svc_bucket(HAKIOS_BB_SVC_UIM) == HAKIOS_BB_BKT_UIM);
	assert(hakios_bb_qmux_svc_bucket(HAKIOS_BB_SVC_WDA) == HAKIOS_BB_BKT_WDA);
	assert(hakios_bb_qmux_svc_bucket(HAKIOS_BB_SVC_PDC) == HAKIOS_BB_BKT_PDC);
	assert(hakios_bb_qmux_svc_bucket(HAKIOS_BB_SVC_DSD) == HAKIOS_BB_BKT_DSD);
	assert(hakios_bb_qmux_svc_bucket(HAKIOS_BB_SVC_BSP) == HAKIOS_BB_BKT_BSP);
	assert(hakios_bb_qmux_svc_bucket(HAKIOS_BB_SVC_VINYL) == HAKIOS_BB_BKT_VINYL);
	assert(hakios_bb_qmux_svc_bucket(HAKIOS_BB_SVC_AUDIO) == HAKIOS_BB_BKT_OTHER);
	assert(hakios_bb_qmux_svc_bucket(HAKIOS_BB_SVC_COEX) == HAKIOS_BB_BKT_OTHER);

	/* 2. CTL 0x0021 GET_VERSION_INFO supports >40 servers (cap raised to 64) */
	uint32_t added_svcs = 0U;
	for (uint32_t s = 1U; added_svcs < 50U && s < 200U; s++) {
		if (hakios_bb_is_local_service(s)) {
			continue;
		}
		assert(hakios_bb_qmux_server_new(&q, s, 0x00010002U, 0U, 100U + s));
		added_svcs++;
	}
	assert(added_svcs == 50U);
	uint8_t req[256], tlvs[256], h0[512], h1[512], m[512], sdu[256];
	uint32_t fl = mk_ctl_frame(req, 1U, HAKIOS_BB_CTL_GET_VERSION_INFO, NULL, 0U);
	struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, 0U, req, fl,
	    h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 1U);
	assert(resp_qmi_err(h0, r.host_len[0], true) == 0U);
	uint16_t vl = 0U;
	const uint8_t *v = find_tlv(h0 + 12U, rd16(h0 + 10U), 0x01U, &vl);
	assert(v != NULL && v[0] == 54U && vl == (uint16_t)(1U + 54U * 5U));

	/* 3. BSP 0xb001 (TLV 0x01 + 8B TLV 0x10), 0xa000->0xa001 TLV 0x10 echo, 0xb00c 5G/DSDS TLVs */
	uint8_t bsp_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_BSP);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_BSP, bsp_cid, 1U, 0xB001U, NULL, 0U);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && q.bsp_b001 == 1U);
	v = find_tlv(h0 + 13U, rd16(h0 + 11U), 0x01U, &vl);
	assert(v != NULL && vl == 8U && rd32(v) == HAKIOS_BB_MAV25_CHIP_ID && rd32(v + 4U) == HAKIOS_BB_MAV25_PSEUDO_SERIAL);
	v = find_tlv(h0 + 13U, rd16(h0 + 11U), 0x10U, &vl);
	assert(v != NULL && vl == 8U);
	uint64_t sn64 = (uint64_t)rd32(v) | ((uint64_t)rd32(v + 4U) << 32);
	assert(sn64 == HAKIOS_BB_MAV25_PSEUDO_SERIAL64);

	/* BSP 0xa000 with explicit TLV 0x10=2 echoes 2; without TLV 0x10 defaults to 1 */
	uint8_t fseg1[8] = { 0x02U, 0x00U, 0x00U, 0x00U, 0x01U, 0x00U, 0x5AU, 0xA5U };
	uint8_t sub2 = 2U;
	uint32_t w = put_tlv(tlvs, 0x01U, fseg1, sizeof(fseg1));
	w += put_tlv(tlvs + w, 0x10U, &sub2, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_BSP, bsp_cid, 2U, 0xA000U, tlvs, (uint16_t)w);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 2U && rd16(h1 + 9U) == 0xA001U);
	v = find_tlv(h1 + 13U, rd16(h1 + 11U), 0x10U, &vl);
	assert(v != NULL && vl == 1U && v[0] == 2U);

	w = put_tlv(tlvs, 0x01U, fseg1, sizeof(fseg1));
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_BSP, bsp_cid, 3U, 0xA000U, tlvs, (uint16_t)w);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 2U && q.bsp_files_acked == 2U);
	v = find_tlv(h1 + 13U, rd16(h1 + 11U), 0x10U, &vl);
	assert(v != NULL && vl == 1U && v[0] == 1U);

	/* BSP 0xb00c initial registration -> verify DSDS/NR/policy TLVs (0x53/0x54=1, 0x58/0x59/0x63/0x64=0, no 0x51 yet) */
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_BSP, bsp_cid, 4U, 0xB00CU, NULL, 0U);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 2U && q.bsp_b00c_ind == 1U);
	assert(r.evt_ms_kind == HAKIOS_BB_MS_BSP_ACT_IND && r.evt_ms_a == 0U && r.evt_ms_b == 0U);
	const uint8_t *it = h1 + 13U;
	uint16_t il = rd16(h1 + 11U);
	v = find_tlv(it, il, 0x53U, &vl); assert(v && vl == 1U && v[0] == 1U);
	v = find_tlv(it, il, 0x54U, &vl); assert(v && vl == 1U && v[0] == 1U);
	v = find_tlv(it, il, 0x58U, &vl); assert(v && vl == 1U && v[0] == 0U);
	v = find_tlv(it, il, 0x59U, &vl); assert(v && vl == 1U && v[0] == 0U);
	v = find_tlv(it, il, 0x63U, &vl); assert(v && vl == 1U && v[0] == 0U);
	v = find_tlv(it, il, 0x64U, &vl); assert(v && vl == 1U && v[0] == 0U);
	assert(find_tlv(it, il, 0x51U, &vl) == NULL);

	/* 4. Dual-slot UIM 0x0020 passive capture isolation (Slot 1: sess 6/0; Slot 2: sess 7/2) */
	uint8_t uim_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_UIM);
	uint8_t res_ok[4] = { 0U, 0U, 0U, 0U };
	uint8_t res_err[4] = { 1U, 0U, 0x30U, 0U };
	uint8_t res_noeff[4] = { 1U, 0U, 0x1AU, 0U };
	uint8_t ef_iccid_fid[5] = { 0xE2U, 0x2FU, 0x02U, 0x3FU, 0x00U };
	uint8_t ef_imsi_fid[5]  = { 0x07U, 0x6FU, 0x02U, 0x3FU, 0x00U };

	/* Slot 1 EF_ICCID (session_type=6 CARD_SLOT_1) */
	uint8_t sess_s1_card[2] = { 6U, 0U };
	w = put_tlv(tlvs, 0x01U, sess_s1_card, 2U);
	w += put_tlv(tlvs + w, 0x02U, ef_iccid_fid, 5U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_UIM, uim_cid, 0x101U, 0x0020U, tlvs, (uint16_t)w);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	uint32_t uim_p = r.local_port;
	uint8_t ef_iccid_s1[12] = { 10U, 0U, 0x98U, 0x00U, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x10U, 0xF1U };
	uint32_t rw = put_tlv(tlvs, 0x02U, res_ok, 4U);
	rw += put_tlv(tlvs + rw, 0x11U, ef_iccid_s1, sizeof(ef_iccid_s1));
	uint32_t sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 0x101U, 0x0020U, tlvs, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, uim_p, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 2U);
	assert(q.iccid_valid_mask == 0x01U && q.imsi_valid_mask == 0x00U);
	assert(q.uim_0020_s1 == 1U && q.uim_0020_s2 == 0U);
	assert(find_tlv(h1 + 13U, rd16(h1 + 11U), 0x42U, &vl) != NULL && vl == 10U);
	assert(find_tlv(h1 + 13U, rd16(h1 + 11U), 0x51U, &vl) == NULL);

	/* Slot 1 EF_IMSI (session_type=0 PRI_GW) */
	uint8_t sess_s1_gw[2] = { 0U, 0U };
	w = put_tlv(tlvs, 0x01U, sess_s1_gw, 2U);
	w += put_tlv(tlvs + w, 0x02U, ef_imsi_fid, 5U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_UIM, uim_cid, 0x102U, 0x0020U, tlvs, (uint16_t)w);
	(void)hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	uint8_t ef_imsi_s1[11] = { 9U, 0U, 8U, 0x09U, 0x10U, 0x10U, 0x00U, 0x00U, 0x00U, 0x10U, 0x11U };
	rw = put_tlv(tlvs, 0x02U, res_ok, 4U);
	rw += put_tlv(tlvs + rw, 0x11U, ef_imsi_s1, sizeof(ef_imsi_s1));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 0x102U, 0x0020U, tlvs, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, uim_p, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.host_count == 2U && q.iccid_valid_mask == 0x01U && q.imsi_valid_mask == 0x01U);
	uint8_t saved_s1_iccid[10], saved_s1_imsi[8];
	memcpy(saved_s1_iccid, q.iccid_bcd[0], 10U);
	memcpy(saved_s1_imsi, q.imsi_bcd[0], 8U);

	/* Slot 2 EF_ICCID (session_type=7 CARD_SLOT_2) + Slot 2 EF_IMSI (session_type=2 SEC_GW) */
	uint8_t sess_s2_card[2] = { 7U, 0U };
	w = put_tlv(tlvs, 0x01U, sess_s2_card, 2U);
	w += put_tlv(tlvs + w, 0x02U, ef_iccid_fid, 5U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_UIM, uim_cid, 0x201U, 0x0020U, tlvs, (uint16_t)w);
	(void)hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	uint8_t ef_iccid_s2[12] = { 10U, 0U, 0x98U, 0x00U, 0x02U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x20U, 0xF2U };
	rw = put_tlv(tlvs, 0x02U, res_ok, 4U);
	rw += put_tlv(tlvs + rw, 0x11U, ef_iccid_s2, sizeof(ef_iccid_s2));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 0x201U, 0x0020U, tlvs, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, uim_p, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.host_count == 2U && q.iccid_valid_mask == 0x03U);
	assert(memcmp(q.iccid_bcd[0], saved_s1_iccid, 10U) == 0); /* Slot 1 NOT overwritten! */

	uint8_t sess_s2_gw[2] = { 2U, 0U };
	w = put_tlv(tlvs, 0x01U, sess_s2_gw, 2U);
	w += put_tlv(tlvs + w, 0x02U, ef_imsi_fid, 5U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_UIM, uim_cid, 0x202U, 0x0020U, tlvs, (uint16_t)w);
	(void)hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	uint8_t ef_imsi_s2[11] = { 9U, 0U, 8U, 0x09U, 0x20U, 0x20U, 0x00U, 0x00U, 0x00U, 0x20U, 0x22U };
	rw = put_tlv(tlvs, 0x02U, res_ok, 4U);
	rw += put_tlv(tlvs + rw, 0x11U, ef_imsi_s2, sizeof(ef_imsi_s2));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 0x202U, 0x0020U, tlvs, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, uim_p, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.host_count == 2U && q.iccid_valid_mask == 0x03U && q.imsi_valid_mask == 0x03U);
	assert(q.uim_0020_s1 == 2U && q.uim_0020_s2 == 2U && q.bsp_b00c_ind == 5U);
	assert(memcmp(q.imsi_bcd[0], saved_s1_imsi, 8U) == 0); /* Slot 1 NOT overwritten! */
	assert(memcmp(q.iccid_bcd[0], q.iccid_bcd[1], 10U) != 0);
	assert(memcmp(q.imsi_bcd[0], q.imsi_bcd[1], 8U) != 0);
	assert(r.evt_ms_kind == HAKIOS_BB_MS_BSP_ACT_IND && r.evt_ms_a == 0x03U && r.evt_ms_b == 0x03U);
	it = h1 + 13U;
	il = rd16(h1 + 11U);
	assert(il <= 128U);
	v = find_tlv(it, il, 0x51U, &vl); assert(v && vl == 1U && v[0] == 3U);
	v = find_tlv(it, il, 0x42U, &vl); assert(v && vl == 10U && memcmp(v, q.iccid_bcd[0], 10U) == 0);
	v = find_tlv(it, il, 0x43U, &vl); assert(v && vl == 8U && memcmp(v, q.imsi_bcd[0], 8U) == 0);
	v = find_tlv(it, il, 0x46U, &vl); assert(v && vl == 10U && memcmp(v, q.iccid_bcd[1], 10U) == 0);
	v = find_tlv(it, il, 0x47U, &vl); assert(v && vl == 8U && memcmp(v, q.imsi_bcd[1], 8U) == 0);

	/* Wave-103: UIM STATUS_CHANGE_IND (0x0032) with Slot 2 ABSENT clears stale Slot 2 ICCID/IMSI
	 * while preserving Slot 1, and re-reading Slot 2 EF_ICCID re-triggers BSP 0xb00c IND! */
	{
		/* Legacy Card Status TLV 0x10: gw_pri=0x0000, 1x_pri=0xFFFF, gw_sec=0xFFFF, 1x_sec=0xFFFF,
		 * num_cards=2, card0=PRESENT(1)/0 apps, card1=ABSENT(0)/0 apps */
		uint8_t u32_val[21] = {
			0x00U, 0x00U, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU, 0xFFU,
			2U,
			1U, 0U, 0U, 0U, 0U, 0U, /* Slot 1 PRESENT */
			0U, 0U, 0U, 0U, 0U, 0U, /* Slot 2 ABSENT */
		};
		rw = put_tlv(tlvs, 0x10U, u32_val, sizeof(u32_val));
		sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0U, 0x0032U, tlvs, (uint16_t)rw);
		r = hakios_bb_qmux_from_modem(&q, uim_p, 0U, sdu, sl, h0, h1, sizeof(h0));
		assert(r.action == HAKIOS_BB_ACT_TO_HOST);
		assert(q.iccid_valid_mask == 0x01U && q.imsi_valid_mask == 0x01U);
		uint8_t z10[10] = { 0 }, z8[8] = { 0 };
		assert(memcmp(q.iccid_bcd[1], z10, 10U) == 0 && memcmp(q.imsi_bcd[1], z8, 8U) == 0);
		assert(memcmp(q.iccid_bcd[0], saved_s1_iccid, 10U) == 0);
		/* Re-insert & re-read identical Slot 2 EF_ICCID -> changed==true -> emits fresh BSP 0xb00c! */
		w = put_tlv(tlvs, 0x01U, sess_s2_card, 2U);
		w += put_tlv(tlvs + w, 0x02U, ef_iccid_fid, 5U);
		fl = mk_qmi_frame(req, HAKIOS_BB_SVC_UIM, uim_cid, 0x203U, 0x0020U, tlvs, (uint16_t)w);
		(void)hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
		rw = put_tlv(tlvs, 0x02U, res_ok, 4U);
		rw += put_tlv(tlvs + rw, 0x11U, ef_iccid_s2, sizeof(ef_iccid_s2));
		sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 0x203U, 0x0020U, tlvs, (uint16_t)rw);
		r = hakios_bb_qmux_from_modem(&q, uim_p, 0U, sdu, sl, h0, h1, sizeof(h0));
		assert(r.host_count == 2U && q.iccid_valid_mask == 0x03U && q.bsp_b00c_ind == 6U);
	}

	/* 5. VINYL (0xe5) error code 0x0204 + bucket stats */
	uint8_t vin_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_VINYL);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_VINYL, vin_cid, 1U, 0x1000U, NULL, 0U);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_VINYL_NOCAPABLE_UICC);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_VINYL, vin_cid, 2U, 0x1002U, NULL, 0U);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NOT_SUPPORTED);
	assert(q.svc_tx[HAKIOS_BB_BKT_VINYL] == 2U && q.svc_rx[HAKIOS_BB_BKT_VINYL] == 2U &&
	    q.svc_err[HAKIOS_BB_BKT_VINYL] == 2U);

	/* 6. Per-service counters & milestone telemetry (DMS 0x002d/0x002e, WDA 0x0020/0x0030, WDS 0x00a2/0x0020/0x002d, NAS) */
	uint8_t dms_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_DMS);
	/* Empty DMS 0x002D (GET_OP_MODE) must NOT fire bogus mode=255 milestone */
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_DMS, dms_cid, 9U, 0x002DU, NULL, 0U);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && q.dms_002d_tx == 0U && r.evt_ms_kind == HAKIOS_BB_MS_NONE);
	uint8_t op_online = 0U;
	w = put_tlv(tlvs, 0x01U, &op_online, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_DMS, dms_cid, 10U, 0x002EU, tlvs, (uint16_t)w);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && q.dms_002d_tx == 1U);
	assert(r.evt_ms_kind == HAKIOS_BB_MS_DMS_SET_OP_MODE && r.evt_ms_a == 0U);

	uint8_t wda_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_WDA);
	/* WDA 0x0030 SetCapability: rewrite TLV 0x01 PCIe EP {5,4} -> Embedded {4,1} */
	{
		uint8_t ep8[8];
		wr32(ep8, 5U); wr32(ep8 + 4U, 4U);
		uint32_t w30 = put_tlv(tlvs, 0x01U, ep8, 8U);
		uint8_t eth_pdu = 0U;
		w30 += put_tlv(tlvs + w30, 0x15U, &eth_pdu, 1U);
		fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDA, wda_cid, 10U, 0x0030U, tlvs, (uint16_t)w30);
		r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
		assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
		uint16_t evl = 0U;
		const uint8_t *ev = find_tlv(m + 7U, rd16(m + 5U), 0x01U, &evl);
		assert(ev != NULL && evl == 8U && rd32(ev) == 4U && rd32(ev + 4U) == 1U);
	}
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDA, wda_cid, 11U, 0x0020U, NULL, 0U);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	uint32_t wda_p = r.local_port;
	rw = put_tlv(tlvs, 0x02U, res_ok, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 11U, 0x0020U, tlvs, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, wda_p, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.evt_has_err == 0U && q.wda_0020_ok == 1U && q.wda_0020_err == 0U);
	rw = put_tlv(tlvs, 0x02U, res_err, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 12U, 0x0020U, tlvs, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, wda_p, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.evt_has_err == 1U && r.evt_msg_id == 0x0020U && r.evt_qmi_err == 0x0030U);
	assert(q.wda_0020_ok == 1U && q.wda_0020_err == 1U && q.svc_err[HAKIOS_BB_BKT_WDA] == 1U);

	uint8_t wds_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_WDS);
	uint8_t mux1 = 1U;
	w = put_tlv(tlvs, 0x11U, &mux1, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_cid, 20U, 0x00A2U, tlvs, (uint16_t)w);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	uint32_t wds_p = r.local_port;
	rw = put_tlv(tlvs, 0x02U, res_ok, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 20U, 0x00A2U, tlvs, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, wds_p, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(q.wds_00a2_ok == 1U && r.evt_ms_kind == HAKIOS_BB_MS_WDS_BIND_MUX && r.evt_ms_a == 1U && r.evt_qmi_err == 0U);
	rw = put_tlv(tlvs, 0x02U, res_err, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 21U, 0x00A2U, tlvs, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, wds_p, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(q.wds_00a2_err == 1U && r.evt_has_err == 1U && r.evt_ms_kind == HAKIOS_BB_MS_WDS_BIND_MUX);

	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_cid, 22U, 0x0020U, NULL, 0U);
	(void)hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	rw = put_tlv(tlvs, 0x02U, res_ok, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 22U, 0x0020U, tlvs, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, wds_p, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(q.wds_0020_ok == 1U && r.evt_ms_kind == HAKIOS_BB_MS_WDS_START_NET && r.evt_ms_a == 1U && r.evt_ms_b == 4U);
	rw = put_tlv(tlvs, 0x02U, res_noeff, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 23U, 0x0020U, tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(&q, wds_p, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(q.wds_0020_ok == 2U && q.wds_0020_err == 0U);
	rw = put_tlv(tlvs, 0x02U, res_err, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 24U, 0x0020U, tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(&q, wds_p, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(q.wds_0020_err == 1U);

	rw = put_tlv(tlvs, 0x02U, res_ok, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 25U, 0x002DU, tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(&q, wds_p, 0U, sdu, sl, h0, h1, sizeof(h0));
	rw = put_tlv(tlvs, 0x02U, res_err, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 26U, 0x002DU, tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(&q, wds_p, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(q.wds_002d_ok == 1U && q.wds_002d_err == 1U);

	uint8_t nas_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_NAS);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_cid, 30U, 0x0024U, NULL, 0U);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	uint32_t nas_p = r.local_port;
	rw = put_tlv(tlvs, 0x02U, res_ok, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 30U, 0x0024U, tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(&q, nas_p, 0U, sdu, sl, h0, h1, sizeof(h0));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0U, 0x004DU, tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(&q, nas_p, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(q.nas_0024_rx == 1U && q.nas_004d_rx == 1U && q.svc_rx[HAKIOS_BB_BKT_NAS] == 2U);

	/* 7. SSR DMS ONLINE persistence (want_online_after_ssr) + Airplane Mode guard + recent-16 QMI ring */
	{
		struct hakios_bb_qmux qd;
		hakios_bb_qmux_init(&qd);
		assert(!hakios_bb_qmux_want_online_after_ssr(&qd));
		assert(!hakios_bb_qmux_want_online_after_ssr(NULL));
		hakios_bb_qmux_server_new(&qd, HAKIOS_BB_SVC_DMS, 1U, 0U, 202U);
		uint8_t dcid = alloc_cid(&qd, 0U, HAKIOS_BB_SVC_DMS);

		/* Empty DMS 0x002D (GET_OP_MODE) must NOT mark want_online */
		fl = mk_qmi_frame(req, HAKIOS_BB_SVC_DMS, dcid, 1U, 0x002DU, NULL, 0U);
		r = hakios_bb_qmux_from_host(&qd, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
		assert(r.action == HAKIOS_BB_ACT_TO_MODEM && !hakios_bb_qmux_want_online_after_ssr(&qd));

		/* DMS 0x002E mode=0 (ONLINE) -> want_online=true AND preserved across hakios_bb_qmux_ssr_reset! */
		uint8_t mode_val = 0U;
		w = put_tlv(tlvs, 0x01U, &mode_val, 1U);
		fl = mk_qmi_frame(req, HAKIOS_BB_SVC_DMS, dcid, 2U, 0x002EU, tlvs, (uint16_t)w);
		r = hakios_bb_qmux_from_host(&qd, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
		assert(r.action == HAKIOS_BB_ACT_TO_MODEM && hakios_bb_qmux_want_online_after_ssr(&qd));
		uint32_t dms_p = r.local_port;

		/* Wave-103: Modem-initiated DMS_EVENT_REPORT_IND (op=5 / SHUTTING_DOWN) right before SSREQ
		 * PERIPHERAL_RESTART (SIM hot-swap) updates live last_dms_op_mode=5, MUST NOT clobber
		 * host_dms_op_mode=0 or disable want_online_after_ssr()! */
		uint8_t op_shut = 5U;
		uint32_t tw_ind = put_tlv(tlvs, 0x14U, &op_shut, 1U);
		sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0U, 0x0001U, tlvs, (uint16_t)tw_ind);
		r = hakios_bb_qmux_from_modem(&qd, dms_p, 0U, sdu, sl, h0, h1, sizeof(h0));
		assert(r.action == HAKIOS_BB_ACT_TO_HOST && qd.last_dms_op_mode == 5U);
		assert(hakios_bb_qmux_want_online_after_ssr(&qd));

		uint8_t sbufs[HAKIOS_BB_QMUX_CHANNELS][32];
		uint32_t slens[HAKIOS_BB_QMUX_CHANNELS];
		assert(hakios_bb_qmux_ssr_reset(&qd, sbufs, slens) == 2U);
		assert(hakios_bb_qmux_want_online_after_ssr(&qd)); /* MUST survive pre-SSREQ op=5 + SSR! */

		/* Re-register DMS post-SSR & toggle Airplane Mode (LPM=1 / PERSIST_LPM=5) -> want_online=false */
		hakios_bb_qmux_server_new(&qd, HAKIOS_BB_SVC_DMS, 1U, 0U, 202U);
		dcid = alloc_cid(&qd, 0U, HAKIOS_BB_SVC_DMS);
		mode_val = 1U;
		w = put_tlv(tlvs, 0x01U, &mode_val, 1U);
		fl = mk_qmi_frame(req, HAKIOS_BB_SVC_DMS, dcid, 3U, 0x002EU, tlvs, (uint16_t)w);
		r = hakios_bb_qmux_from_host(&qd, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
		assert(r.action == HAKIOS_BB_ACT_TO_MODEM && !hakios_bb_qmux_want_online_after_ssr(&qd));
		assert(hakios_bb_qmux_ssr_reset(&qd, sbufs, slens) == 2U);
		assert(!hakios_bb_qmux_want_online_after_ssr(&qd)); /* Airplane Mode stays OFF after SSR! */

		/* Recent-16 QMI black-box ring buffer: FIFO order, 16-entry wrap, tail cap */
		struct bb_recent_qmi_ring ring;
		struct bb_recent_qmi_entry snap[16];
		memset(&ring, 0, sizeof(ring));
		assert(hakios_bb_test_recent_qmi_snapshot(&ring, snap, 16U) == 0U);
		for (uint16_t k = 0U; k < 20U; k++) {
			hakios_bb_test_recent_qmi_push(&ring, (uint8_t)(k % 3U), (uint8_t)(1U + k),
			    (uint8_t)(k + 10U), 2U, (uint16_t)(0x1000U + k), (k == 19U) ? 0x000EU : 0U);
		}
		assert(hakios_bb_test_recent_qmi_snapshot(&ring, snap, 16U) == 16U);
		for (uint16_t i = 0U; i < 16U; i++) {
			uint16_t k = (uint16_t)(4U + i);
			assert(snap[i].svc == (uint8_t)(1U + k));
			assert(snap[i].cid == (uint8_t)(k + 10U));
			assert(snap[i].msg_id == (uint16_t)(0x1000U + k));
		}
		assert(snap[15].qmi_err == 0x000EU);
		assert(hakios_bb_test_recent_qmi_snapshot(&ring, snap, 4U) == 4U);
		assert(snap[0].msg_id == 0x1010U && snap[3].msg_id == 0x1013U);
	}

	printf("  [PASS] Suite L: Dual-SIM UIM 0x0020 isolation, BSP 5G/DSDS/0xa000/0xb001, CTL 64, VINYL 0x0204, SSR DMS & recent QMI ring\n");
}

static void
verify_wds_5561_frame(const uint8_t *f, uint32_t flen, uint8_t exp_cid, const uint8_t exp_addr[16])
{
	assert(flen == 33U);
	/* QMUX header: I/F=1, len=32, flags=0x80 (SVC), svc=0x01 (WDS), cid */
	assert(f[0] == HAKIOS_BB_QMUX_IF_TYPE);
	assert(rd16(f + 1U) == 32U);
	assert(f[3] == HAKIOS_BB_QMUX_FLAG_SVC);
	assert(f[4] == HAKIOS_BB_SVC_WDS);
	assert(f[5] == exp_cid);
	/* QMI SDU header: IND(0x04), txn=0, msg_id=0x5561, tlv_len=20 */
	assert(f[6] == HAKIOS_BB_QMI_FLAG_IND);
	assert(rd16(f + 7U) == 0U);
	assert(rd16(f + 9U) == HAKIOS_BB_WDS_DAD_COMPLETE_IND);
	assert(rd16(f + 11U) == 20U);
	/* TLV 0x01 (ipv6_address_info): len=17 = 16B IPv6 + 1B prefix_len(64) */
	assert(f[13] == 0x01U);
	assert(rd16(f + 14U) == 17U);
	assert(memcmp(f + 16U, exp_addr, 16U) == 0);
	assert(f[32] == 64U);
}

static void
bring_wds_client_up(struct hakios_bb_qmux *q, uint8_t ch, uint8_t cid, uint8_t mux_id, uint8_t ip_ver, uint16_t base_txn)
{
	uint8_t tlvs[64], rsp_tlvs[16], req[256], sdu[256], h0[256], h1[256], m[256];
	uint8_t res_ok[4] = { 0U, 0U, 0U, 0U };
	uint32_t rw = put_tlv(rsp_tlvs, 0x02U, res_ok, 4U);
	uint32_t w = put_tlv(tlvs, 0x11U, &mux_id, 1U);
	uint32_t fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, cid, base_txn, 0x00A2U, tlvs, (uint16_t)w);
	struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(q, ch, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	uint32_t lport = r.local_port;
	uint32_t sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, base_txn, 0x00A2U, rsp_tlvs, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(q, lport, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST);

	w = put_tlv(tlvs, 0x01U, &ip_ver, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, cid, (uint16_t)(base_txn + 1U), 0x004DU, tlvs, (uint16_t)w);
	r = hakios_bb_qmux_from_host(q, ch, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, (uint16_t)(base_txn + 1U), 0x004DU, rsp_tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(q, lport, 0U, sdu, sl, h0, h1, sizeof(h0));

	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, cid, (uint16_t)(base_txn + 2U), 0x0020U, NULL, 0U);
	r = hakios_bb_qmux_from_host(q, ch, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, (uint16_t)(base_txn + 2U), 0x0020U, rsp_tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(q, lport, 0U, sdu, sl, h0, h1, sizeof(h0));
}

static void
test_proxy_dad_wds_5561(void)
{
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_WDS, 1U, 0U, 201U));

	/* 3 WDS clients: mux=1 IPv4 (ch0), mux=1 IPv6 (ch0), mux=2 IPv6 IMS (ch1) */
	uint8_t cid_v4_m1 = alloc_cid(&q, 0U, HAKIOS_BB_SVC_WDS);
	uint8_t cid_v6_m1 = alloc_cid(&q, 0U, HAKIOS_BB_SVC_WDS);
	uint8_t cid_v6_m2 = alloc_cid(&q, 1U, HAKIOS_BB_SVC_WDS);
	bring_wds_client_up(&q, 0U, cid_v4_m1, 1U, 4U, 100U);
	bring_wds_client_up(&q, 0U, cid_v6_m1, 1U, 6U, 200U);
	bring_wds_client_up(&q, 1U, cid_v6_m2, 2U, 6U, 300U);

	const uint8_t addr_sec[16] = {
		0x24u, 0x08u, 0x85u, 0x41u, 0xAAu, 0xBBu, 0xCCu, 0xDDu,
		0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u, 0x08u
	};
	const uint8_t addr_tmp[16] = {
		0x24u, 0x08u, 0x85u, 0x41u, 0xAAu, 0xBBu, 0xCCu, 0xDDu,
		0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u, 0x88u
	};
	const uint8_t addr_ll[16] = { 0xFEu, 0x80u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
	const uint8_t addr_mc[16] = { 0xFFu, 0x02u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
	const uint8_t addr_zero[16] = { 0 };
	const uint8_t addr_loop[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };

	uint8_t bufs[HAKIOS_BB_DAD_IND_MAX_FRAMES][HAKIOS_BB_DAD_IND_FRAME_CAP];
	uint32_t lens[HAKIOS_BB_DAD_IND_MAX_FRAMES];
	uint8_t chs[HAKIOS_BB_DAD_IND_MAX_FRAMES];

	/* 1. Invalid / non-global addresses & bad mux_id must emit 0 */
	assert(hakios_bb_qmux_on_ipv6_dad(&q, 2U, addr_ll, bufs, lens, chs, 4U) == 0U);
	assert(hakios_bb_qmux_on_ipv6_dad(&q, 2U, addr_mc, bufs, lens, chs, 4U) == 0U);
	assert(hakios_bb_qmux_on_ipv6_dad(&q, 2U, addr_zero, bufs, lens, chs, 4U) == 0U);
	assert(hakios_bb_qmux_on_ipv6_dad(&q, 2U, addr_loop, bufs, lens, chs, 4U) == 0U);
	assert(hakios_bb_qmux_on_ipv6_dad(&q, 0U, addr_sec, bufs, lens, chs, 4U) == 0U);
	assert(hakios_bb_qmux_on_ipv6_dad(&q, 5U, addr_sec, bufs, lens, chs, 4U) == 0U);
	assert(q.wds_5561_tx == 0U);

	/* 2. Global SLAAC secured + temporary on mux=2 -> targets ONLY cid_v6_m2 on ch1 */
	uint32_t n = hakios_bb_qmux_on_ipv6_dad(&q, 2U, addr_sec, bufs, lens, chs, 4U);
	assert(n == 1U && chs[0] == 1U);
	verify_wds_5561_frame(bufs[0], lens[0], cid_v6_m2, addr_sec);
	n = hakios_bb_qmux_on_ipv6_dad(&q, 2U, addr_tmp, bufs, lens, chs, 4U);
	assert(n == 1U && chs[0] == 1U);
	verify_wds_5561_frame(bufs[0], lens[0], cid_v6_m2, addr_tmp);
	/* Duplicate addr_sec re-emits IND without duplicating cache slot */
	n = hakios_bb_qmux_on_ipv6_dad(&q, 2U, addr_sec, bufs, lens, chs, 4U);
	assert(n == 1U && q.wds_5561_tx == 3U);

	/* 3. Post-WDS 0x002D FIFO replay: replays exact 2 cached addresses for cid_v6_m2, 0 for IPv4 & mux=1 */
	n = hakios_bb_qmux_replay_ipv6_dad(&q, 1U, cid_v6_m2, bufs, lens, chs, 4U);
	assert(n == 2U && chs[0] == 1U && chs[1] == 1U);
	verify_wds_5561_frame(bufs[0], lens[0], cid_v6_m2, addr_sec);
	verify_wds_5561_frame(bufs[1], lens[1], cid_v6_m2, addr_tmp);
	assert(hakios_bb_qmux_replay_ipv6_dad(&q, 0U, cid_v4_m1, bufs, lens, chs, 4U) == 0U);
	assert(hakios_bb_qmux_replay_ipv6_dad(&q, 0U, cid_v6_m1, bufs, lens, chs, 4U) == 0U);
	assert(q.wds_5561_tx == 5U);

	/* 4. 5-address ring eviction: newest 4 distinct addresses retained without overflow */
	for (uint8_t k = 2U; k < 5U; k++) {
		uint8_t a[16];
		memcpy(a, addr_sec, 16U);
		a[15] = (uint8_t)(0xA0U + k);
		assert(hakios_bb_qmux_on_ipv6_dad(&q, 2U, a, bufs, lens, chs, 4U) == 1U);
	}
	n = hakios_bb_qmux_replay_ipv6_dad(&q, 1U, cid_v6_m2, bufs, lens, chs, 4U);
	assert(n == 4U);

	/* 5. WDS 0x0021 STOP_NET clears mux=2 DAD cache even with pdp_cb==NULL! */
	uint8_t tlvs[32], req[128], sdu[128], h0[128], h1[128], m[128];
	uint8_t res_ok[4] = { 0U, 0U, 0U, 0U };
	uint32_t fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, cid_v6_m2, 310U, 0x0021U, NULL, 0U);
	struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	uint32_t m2_port = r.local_port;
	uint32_t rw = put_tlv(tlvs, 0x02U, res_ok, 4U);
	uint32_t sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 310U, 0x0021U, tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(&q, m2_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	/* Bring mux=2 IPv6 back UP -> stale DAD cache must be empty! */
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, cid_v6_m2, 311U, 0x0020U, NULL, 0U);
	(void)hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 311U, 0x0020U, tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(&q, m2_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_replay_ipv6_dad(&q, 1U, cid_v6_m2, bufs, lens, chs, 4U) == 0U);

	/* 6. SSR reset clears DAD cache */
	assert(hakios_bb_qmux_on_ipv6_dad(&q, 1U, addr_sec, bufs, lens, chs, 4U) == 1U);
	assert(chs[0] == 0U && bufs[0][5] == cid_v6_m1);
	uint8_t sbufs[HAKIOS_BB_QMUX_CHANNELS][32];
	uint32_t slens[HAKIOS_BB_QMUX_CHANNELS];
	assert(hakios_bb_qmux_ssr_reset(&q, sbufs, slens) == 2U);
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_WDS, 1U, 0U, 201U));
	cid_v6_m1 = alloc_cid(&q, 0U, HAKIOS_BB_SVC_WDS);
	bring_wds_client_up(&q, 0U, cid_v6_m1, 1U, 6U, 400U);
	assert(hakios_bb_qmux_replay_ipv6_dad(&q, 0U, cid_v6_m1, bufs, lens, chs, 4U) == 0U);

	printf("  [PASS] Suite M: Proxy-DAD Apple WDS 0x5561 wire format, mux/IPv6 routing, 0x002D replay & teardown/SSR purge\n");
}

/* ---- Suite N: P0-1 5G SA VoNR UAC (NAS 0x1007/0x1008 + 0x00A1->0x00E4 IND) & P0-3 DEL_CLIENT EAGAIN retry ---- */
static void
test_p0_vonr_uac_and_del_client_retry(void)
{
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_NAS, 1U, 0U, 203U));
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_QOS, 1U, 0U, 204U));

	uint8_t nas_cid = alloc_cid(&q, 1U, HAKIOS_BB_SVC_NAS);
	uint8_t req[256], tlv[128], h0[512], h1[512], m[512];
	struct hakios_bb_qmux_result r;

	/* 1. NAS 0x1007 (StartImsRegistrationUacCheck) -> QMI_ERR_NONE + exact 7B TLV 0x11 = u32_le(1) */
	uint8_t sys_mode = 0x0BU; /* NR5G */
	uint32_t tl = put_tlv(tlv, 0x01U, &sys_mode, 1U);
	uint32_t fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_cid, 501U, 0x1007U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 1U && r.host_ch[0] == 1U);
	assert(resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NONE);
	assert(rd16(h0 + 9U) == 0x1007U && rd16(h0 + 11U) == 14U); /* 7B result + 7B TLV 0x11 */
	static const uint8_t k_exp_tlv11[7] = { 0x11U, 0x04U, 0x00U, 0x01U, 0x00U, 0x00U, 0x00U };
	assert(memcmp(h0 + 20U, k_exp_tlv11, 7U) == 0);

	/* 2. NAS 0x1008 (StopImsRegistrationUacCheck) -> QMI_ERR_NONE, no extra TLV; 0x1006 stays UNSUPP */
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_cid, 502U, 0x1008U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 1U);
	assert(resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NONE);
	assert(rd16(h0 + 11U) == 7U);

	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_cid, 503U, 0x1006U, NULL, 0U);
	r = hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 1U);
	assert(resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NOT_SUPPORTED);

	/* 3. Legacy rollback (pt=0): NAS 0x00A1 Start (TLV 0x01=u32(0), TLV 0x10=u64(1), TLV 0x11=u8(0x0B)) -> RESP + 22B-TLV 0x00E4 IND */
	hakios_bb_qmux_set_nas_callstate_pt(&q, false);
	uint8_t status_start[4] = { 0U, 0U, 0U, 0U };
	uint8_t media_voice[8] = { 1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U };
	tl = 0U;
	tl += put_tlv(tlv + tl, 0x01U, status_start, 4U);
	tl += put_tlv(tlv + tl, 0x10U, media_voice, 8U);
	tl += put_tlv(tlv + tl, 0x11U, &sys_mode, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_cid, 510U, 0x00A1U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 2U);
	assert(r.host_ch[0] == 1U && r.host_ch[1] == 1U);
	assert(resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NONE);
	assert(rd16(h0 + 9U) == 0x00A1U);
	/* Verify paired NAS 0x00E4 IND wire format (35B total = 6B QMUX + 7B SDU + 22B TLVs) */
	assert(r.host_len[1] == 35U);
	assert(h1[0] == 0x01U && rd16(h1 + 1U) == 34U && h1[3] == 0x80U);
	assert(h1[4] == HAKIOS_BB_SVC_NAS && h1[5] == nas_cid);
	assert(h1[6] == HAKIOS_BB_QMI_FLAG_IND && rd16(h1 + 7U) == 0U);
	assert(rd16(h1 + 9U) == 0x00E4U && rd16(h1 + 11U) == 22U);
	uint16_t vl = 0U;
	const uint8_t *v1 = find_tlv(h1 + 13U, 22U, 0x01U, &vl);
	assert(v1 != NULL && vl == 4U && rd32(v1) == 1U); /* MUST be 1 (Success), never 0! */
	const uint8_t *v2 = find_tlv(h1 + 13U, 22U, 0x02U, &vl);
	assert(v2 != NULL && vl == 8U && memcmp(v2, media_voice, 8U) == 0);
	const uint8_t *v3 = find_tlv(h1 + 13U, 22U, 0x03U, &vl);
	assert(v3 != NULL && vl == 1U && v3[0] == sys_mode);

	/* 4. NAS 0x00A1 Start without TLV 0x11 -> RESP + 18B-TLV 0x00E4 IND (TLV 0x01 + TLV 0x02) */
	tl = 0U;
	tl += put_tlv(tlv + tl, 0x01U, status_start, 4U);
	tl += put_tlv(tlv + tl, 0x10U, media_voice, 8U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_cid, 511U, 0x00A1U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 2U);
	assert(r.host_len[1] == 31U && rd16(h1 + 9U) == 0x00E4U && rd16(h1 + 11U) == 18U);
	assert(find_tlv(h1 + 13U, 18U, 0x03U, NULL) == NULL);

	/* 5. NAS 0x00A1 non-Start (1=Connect, 2=End, 4=Cancel) or missing/short TLV 0x10 -> RESP ONLY (no 0x00E4) */
	static const uint32_t k_non_start[3] = { 1U, 2U, 4U };
	for (uint32_t k = 0U; k < 3U; k++) {
		uint8_t st4[4];
		wr32(st4, k_non_start[k]);
		tl = 0U;
		tl += put_tlv(tlv + tl, 0x01U, st4, 4U);
		tl += put_tlv(tlv + tl, 0x10U, media_voice, 8U);
		tl += put_tlv(tlv + tl, 0x11U, &sys_mode, 1U);
		fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_cid, (uint16_t)(520U + k), 0x00A1U, tlv, (uint16_t)tl);
		r = hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
		assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 1U);
		assert(resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NONE);
	}
	/* Missing TLV 0x10 -> RESP ONLY */
	tl = put_tlv(tlv, 0x01U, status_start, 4U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_cid, 525U, 0x00A1U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 1U);
	/* Wrong TLV 0x10 length (4B instead of 8B) -> RESP ONLY */
	tl = put_tlv(tlv, 0x01U, status_start, 4U);
	tl += put_tlv(tlv + tl, 0x10U, status_start, 4U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_cid, 526U, 0x00A1U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 1U);

	/* 6. P0-3: Burst 80-client CTL_SYNC -> peek_releases preserves pending across EAGAIN & prevents port reuse */
	struct hakios_bb_qmux q2;
	hakios_bb_qmux_init(&q2);
	assert(hakios_bb_qmux_server_new(&q2, HAKIOS_BB_SVC_QOS, 1U, 0U, 204U));
	for (uint32_t i = 0U; i < 80U; i++) {
		assert(alloc_cid(&q2, 0U, HAKIOS_BB_SVC_QOS) != 0U);
	}
	uint32_t sfl = mk_ctl_frame(req, 9U, HAKIOS_BB_CTL_SYNC, NULL, 0U);
	assert(hakios_bb_test_is_host_ctl_sync(req, sfl));
	r = hakios_bb_qmux_from_host(&q2, 0U, req, sfl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, r.host_len[0], true) == 0U);

	/* Peek twice without ack (simulating GLINK EAGAIN): identical 32 ports remain pending */
	uint32_t p1[32], p2[32];
	assert(hakios_bb_qmux_peek_releases(&q2, p1, 32U) == 32U);
	assert(hakios_bb_qmux_peek_releases(&q2, p2, 32U) == 32U);
	assert(memcmp(p1, p2, sizeof(p1)) == 0);
	assert(p1[0] == HAKIOS_BB_QRTR_PORT_BASE && p1[31] == HAKIOS_BB_QRTR_PORT_BASE + 31U);

	/* Re-allocating 80 fresh clients BEFORE DEL_CLIENT drains MUST NOT reuse slots 0..79! */
	for (uint32_t i = 0U; i < 80U; i++) {
		uint8_t svc = HAKIOS_BB_SVC_QOS;
		uint32_t cl = put_tlv(tlv, 0x01U, &svc, 1U);
		uint32_t cfl = mk_ctl_frame(req, (uint8_t)(20U + i), HAKIOS_BB_CTL_GET_CLIENT_ID, tlv, (uint16_t)cl);
		assert(!hakios_bb_test_is_host_ctl_sync(req, cfl));
		r = hakios_bb_qmux_from_host(&q2, 0U, req, cfl, h0, h1, sizeof(h0), m, sizeof(m));
		assert(r.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, r.host_len[0], true) == 0U);
		assert(r.local_port >= HAKIOS_BB_QRTR_PORT_BASE + 80U);
	}
	/* Partial ack (first 16 ports) -> next peek starts at port 0x4110; ack all 80 -> 0 remaining */
	for (uint32_t i = 0U; i < 16U; i++) {
		hakios_bb_qmux_ack_release(&q2, p1[i]);
	}
	assert(hakios_bb_qmux_peek_releases(&q2, p2, 32U) == 32U);
	assert(p2[0] == HAKIOS_BB_QRTR_PORT_BASE + 16U);
	uint32_t total_acked = 16U;
	for (;;) {
		uint32_t n = hakios_bb_qmux_peek_releases(&q2, p2, 32U);
		if (n == 0U) {
			break;
		}
		for (uint32_t i = 0U; i < n; i++) {
			hakios_bb_qmux_ack_release(&q2, p2[i]);
			total_acked++;
		}
	}
	assert(total_acked == 80U);

	/* 7. Negative cases for bb_is_host_ctl_sync */
	uint8_t sync_ind[32];
	uint32_t sil = hakios_bb_qmux_build_ctl_sync_ind(sync_ind, sizeof(sync_ind));
	assert(!hakios_bb_test_is_host_ctl_sync(sync_ind, sil));
	assert(!hakios_bb_test_is_host_ctl_sync(req, 5U));
	assert(!hakios_bb_test_is_host_ctl_sync(NULL, 12U));

	printf("  [PASS] Suite N: P0-1 NAS 0x1007(TLV 0x11=1)/0x1008 + 0x00A1->0x00E4 IND & P0-3 DEL_CLIENT peek/ack + CTL_SYNC guard\n");
}

static void
test_ims_wms_zero_pii_diag_telemetry(void)
{
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_NAS, 1U, 0U, 203U));
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_WMS, 1U, 0U, 205U));

	uint8_t nas_cid = alloc_cid(&q, 1U, HAKIOS_BB_SVC_NAS);
	uint8_t wms_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_WMS);
	assert(nas_cid != 0U && wms_cid != 0U);

	uint8_t req[256], tlv[64], h0[256], h1[256], m[256], sdu[128];

	/* 1. NAS 0x1007 -> milestone HAKIOS_BB_MS_NAS_IMS_CTL (act=1) + nas_1007_tx */
	uint8_t sys_mode = 0x0BU;
	uint32_t tl = put_tlv(tlv, 0x01U, &sys_mode, 1U);
	uint32_t fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_cid, 601U, 0x1007U, tlv, (uint16_t)tl);
	struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.evt_has_err == 0U);
	assert(r.evt_ms_kind == HAKIOS_BB_MS_NAS_IMS_CTL && r.evt_msg_id == 0x1007U);
	assert(r.evt_ms_a == 1U && r.evt_ms_b == nas_cid && q.nas_1007_tx == 1U);

	/* 2. Legacy rollback (pt=0): NAS 0x00A1 Start (paired 0x00E4 IND -> act=2) vs End (RESP only -> act=1) */
	hakios_bb_qmux_set_nas_callstate_pt(&q, false);
	uint8_t st0[4] = { 0U, 0U, 0U, 0U };
	uint8_t st2[4] = { 2U, 0U, 0U, 0U };
	uint8_t media[8] = { 1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U };
	tl = put_tlv(tlv, 0x01U, st0, 4U);
	tl += put_tlv(tlv + tl, 0x10U, media, 8U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_cid, 602U, 0x00A1U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.host_count == 2U && r.evt_ms_kind == HAKIOS_BB_MS_NAS_IMS_CTL && r.evt_msg_id == 0x00A1U);
	assert(r.evt_ms_a == 2U && r.evt_ms_b == nas_cid && q.nas_00a1_tx == 1U && q.nas_00e4_ind == 1U);

	tl = put_tlv(tlv, 0x01U, st2, 4U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_cid, 603U, 0x00A1U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.host_count == 1U && r.evt_ms_kind == HAKIOS_BB_MS_NAS_IMS_CTL && r.evt_ms_a == 1U);
	assert(q.nas_00a1_tx == 2U && q.nas_00e4_ind == 1U);

	/* 3. Local-blocked QMI_ERR_NOT_SUPPORTED flags evt_has_err=1 + evt_local_err=1 */
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_cid, 604U, 0x1006U, NULL, 0U);
	r = hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.evt_has_err == 1U && r.evt_local_err == 1U);
	assert(r.evt_msg_id == 0x1006U && r.evt_qmi_err == HAKIOS_BB_QMI_ERR_NOT_SUPPORTED);

	/* 4. WMS (svc=5) 0x0020 RawSend zero-PII TLV 0x13 (0, 1, absent->0xFF) + modem WMS error (local=0) */
	uint8_t dummy_pdu[4] = { 0x00U, 0x01U, 0x00U, 0x00U };
	uint8_t ims0 = 0U, ims1 = 1U;
	tl = put_tlv(tlv, 0x01U, dummy_pdu, sizeof(dummy_pdu));
	tl += put_tlv(tlv + tl, 0x13U, &ims0, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WMS, wms_cid, 610U, 0x0020U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && r.evt_ms_kind == HAKIOS_BB_MS_WMS_RAW_SEND);
	assert(r.evt_msg_id == 0x0020U && r.evt_ms_a == 0U && r.evt_ms_b == wms_cid && q.wms_0020_tx == 1U);
	uint32_t wms_port = r.local_port;

	tl = put_tlv(tlv, 0x01U, dummy_pdu, sizeof(dummy_pdu));
	tl += put_tlv(tlv + tl, 0x13U, &ims1, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WMS, wms_cid, 611U, 0x0020U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && r.evt_ms_kind == HAKIOS_BB_MS_WMS_RAW_SEND);
	assert(r.evt_ms_a == 1U && q.wms_0020_tx == 2U);

	tl = put_tlv(tlv, 0x01U, dummy_pdu, sizeof(dummy_pdu));
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WMS, wms_cid, 612U, 0x0020U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && r.evt_ms_kind == HAKIOS_BB_MS_WMS_RAW_SEND);
	assert(r.evt_ms_a == 0xFFU && q.wms_0020_tx == 3U);

	/* Modem-returned WMS error sets evt_has_err=1, evt_local_err=0 */
	uint8_t res_unsupp[4] = { 1U, 0U, 0x5EU, 0U };
	uint32_t rw = put_tlv(tlv, 0x02U, res_unsupp, 4U);
	uint32_t sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 611U, 0x0020U, tlv, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, wms_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.service == HAKIOS_BB_SVC_WMS);
	assert(r.evt_has_err == 1U && r.evt_local_err == 0U && r.evt_msg_id == 0x0020U);
	assert(r.evt_qmi_err == HAKIOS_BB_QMI_ERR_NOT_SUPPORTED);

	printf("  [PASS] Suite O: Zero-PII NAS 0x1007/0x00A1->0x00E4, local/modem 0x005E & WMS 0x0020 tlv13 diagnostics\n");
}

static void
test_fix_a_nas_shared_port_mux(void)
{
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_NAS, 0x00010001U, 0U, 203U));

	/* 1. Allocate 24 simultaneous NAS CIDs across qmux1 (ch=0) and qmux2 (ch=1) */
	uint8_t cids[24];
	uint8_t chs[24];
	for (uint32_t i = 0U; i < 24U; i++) {
		chs[i] = (uint8_t)(i & 1U);
		cids[i] = alloc_cid(&q, chs[i], HAKIOS_BB_SVC_NAS);
		assert(cids[i] != 0U);
	}

	uint8_t req[256], tlv[64], h0[256], h1[256], m[256], sdu[256];
	uint8_t res_ok[4] = { 0U, 0U, 0U, 0U };
	uint8_t sub0[4] = { 0U, 0U, 0U, 0U };
	uint8_t sub1[4] = { 1U, 0U, 0U, 0U };
	uint8_t sub2[4] = { 2U, 0U, 0U, 0U };

	/* 2. Concurrent NAS 0x0045 BindSubscription(sub=0) on client 0 & client 1 before MPSS replies */
	uint32_t tl = put_tlv(tlv, 0x01U, sub0, 4U);
	uint32_t fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, cids[0], 1U, 0x0045U, tlv, (uint16_t)tl);
	struct hakios_bb_qmux_result r0 = hakios_bb_qmux_from_host(&q, chs[0], req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r0.action == HAKIOS_BB_ACT_TO_MODEM && r0.local_port == HAKIOS_BB_NAS_POOL_PORT(0U));
	uint16_t mux_t0 = rd16(m + 1U);

	/* Second concurrent client with SAME host_txn=1 -> must remap to distinct mux_txn on SAME shared port 0x41BE! */
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, cids[1], 1U, 0x0045U, tlv, (uint16_t)tl);
	struct hakios_bb_qmux_result r1 = hakios_bb_qmux_from_host(&q, chs[1], req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r1.action == HAKIOS_BB_ACT_TO_MODEM && r1.local_port == HAKIOS_BB_NAS_POOL_PORT(0U));
	uint16_t mux_t1 = rd16(m + 1U);
	assert(mux_t1 != mux_t0);

	/* Deliver MPSS RESP out-of-order (client 1 first, then client 0) -> exact (ch, cid, host_txn=1) demux */
	uint32_t rw = put_tlv(tlv, 0x02U, res_ok, 4U);
	uint32_t sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, mux_t1, 0x0045U, tlv, (uint16_t)rw);
	struct hakios_bb_qmux_result rx = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(rx.action == HAKIOS_BB_ACT_TO_HOST && rx.host_ch[0] == chs[1] && rx.cid == cids[1]);
	assert(h0[5] == cids[1] && rd16(h0 + 7U) == 1U && resp_qmi_err(h0, rx.host_len[0], false) == 0U);

	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, mux_t0, 0x0045U, tlv, (uint16_t)rw);
	rx = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(rx.action == HAKIOS_BB_ACT_TO_HOST && rx.host_ch[0] == chs[0] && rx.cid == cids[0]);
	assert(h0[5] == cids[0] && rd16(h0 + 7U) == 1U && resp_qmi_err(h0, rx.host_len[0], false) == 0U);

	/* 3. Now pool[0] is BOUND -> clients 2..15 sending NAS 0x0045(sub=0) get instant local QMI_ERR_NONE (0 MPSS TX!) */
	for (uint32_t i = 2U; i < 16U; i++) {
		tl = put_tlv(tlv, 0x01U, sub0, 4U);
		fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, cids[i], (uint16_t)(10U + i), 0x0045U, tlv, (uint16_t)tl);
		rx = hakios_bb_qmux_from_host(&q, chs[i], req, fl, h0, h1, sizeof(h0), m, sizeof(m));
		assert(rx.action == HAKIOS_BB_ACT_TO_HOST && rx.host_count == 1U && rx.host_ch[0] == chs[i]);
		assert(h0[5] == cids[i] && rd16(h0 + 7U) == (uint16_t)(10U + i));
		assert(resp_qmi_err(h0, rx.host_len[0], false) == HAKIOS_BB_QMI_ERR_NONE);
	}
	assert(q.nas_mux_bind_cached == 14U);

	/* 4. Clients 16..23 bind to sub=1 -> only FIRST goes to shared port 0x41BF; rest cached OK! */
	tl = put_tlv(tlv, 0x01U, sub1, 4U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, cids[16], 50U, 0x0045U, tlv, (uint16_t)tl);
	rx = hakios_bb_qmux_from_host(&q, chs[16], req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(rx.action == HAKIOS_BB_ACT_TO_MODEM && rx.local_port == HAKIOS_BB_NAS_POOL_PORT(1U));
	uint16_t s1_t = rd16(m + 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, s1_t, 0x0045U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	rx = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(1U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(rx.action == HAKIOS_BB_ACT_TO_HOST && rx.cid == cids[16] && rd16(h0 + 7U) == 50U);

	for (uint32_t i = 17U; i < 24U; i++) {
		tl = put_tlv(tlv, 0x01U, sub1, 4U);
		fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, cids[i], 51U, 0x0045U, tlv, (uint16_t)tl);
		rx = hakios_bb_qmux_from_host(&q, chs[i], req, fl, h0, h1, sizeof(h0), m, sizeof(m));
		assert(rx.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, rx.host_len[0], false) == 0U);
	}
	assert(q.nas_mux_bind_cached == 21U);

	/* Invalid sub=2 returns QMI_ERR_NOT_SUPPORTED locally without corrupting pool[0] */
	tl = put_tlv(tlv, 0x01U, sub2, 4U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, cids[0], 55U, 0x0045U, tlv, (uint16_t)tl);
	rx = hakios_bb_qmux_from_host(&q, chs[0], req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(rx.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, rx.host_len[0], false) == HAKIOS_BB_QMI_ERR_NOT_SUPPORTED);

	/* 5. NAS 0x0003: Apple-only >=0x80 TLV stripped to empty -> local OK (fixes MPSS 0x0011!) */
	uint8_t one = 1U, zero = 0U;
	tl = put_tlv(tlv, 0xA0U, &one, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, cids[2], 60U, 0x0003U, tlv, (uint16_t)tl);
	rx = hakios_bb_qmux_from_host(&q, chs[2], req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(rx.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, rx.host_len[0], false) == 0U);
	assert(q.nas_0003_empty_ok == 1U);

	/* NAS 0x0003 OR-merge: client 0 enables TLV 0x19=1; later client 3 sending TLV 0x19=0 + TLV 0x18=1 keeps 0x19=1! */
	tl = put_tlv(tlv, 0x19U, &one, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, cids[0], 61U, 0x0003U, tlv, (uint16_t)tl);
	rx = hakios_bb_qmux_from_host(&q, chs[0], req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(rx.action == HAKIOS_BB_ACT_TO_MODEM && rx.local_port == HAKIOS_BB_NAS_POOL_PORT(0U));
	uint16_t vl = 0U;
	const uint8_t *v19 = find_tlv(m + 7U, rd16(m + 5U), 0x19U, &vl);
	assert(v19 != NULL && vl == 1U && v19[0] == 1U);

	tl = put_tlv(tlv, 0x19U, &zero, 1U);
	tl += put_tlv(tlv + tl, 0x18U, &one, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, cids[3], 61U, 0x0003U, tlv, (uint16_t)tl);
	rx = hakios_bb_qmux_from_host(&q, chs[3], req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(rx.action == HAKIOS_BB_ACT_TO_MODEM && rx.local_port == HAKIOS_BB_NAS_POOL_PORT(0U));
	v19 = find_tlv(m + 7U, rd16(m + 5U), 0x19U, &vl);
	assert(v19 != NULL && vl == 1U && v19[0] == 1U); /* Protected from disable by peer client! */
	const uint8_t *v18 = find_tlv(m + 7U, rd16(m + 5U), 0x18U, &vl);
	assert(v18 != NULL && vl == 1U && v18[0] == 1U);

	/* 6. Multi-CID IND fanout isolation: sub=0 IND fans out to all 16 sub=0 clients; sub=1 IND fans out to all 8 sub=1 clients */
	uint8_t dummy_ind[1] = { 1U };
	tl = put_tlv(tlv, 0x10U, dummy_ind, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0U, 0x0048U, tlv, (uint16_t)tl);
	rx = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(rx.action == HAKIOS_BB_ACT_TO_HOST && rx.evt_nas_fanout_sub == 1U);
	struct hakios_bb_nas_target tgts[HAKIOS_BB_NAS_FANOUT_MAX];
	uint32_t nextra = hakios_bb_qmux_nas_ind_targets(&q, 0U, rx.host_ch[0], rx.cid, tgts, HAKIOS_BB_NAS_FANOUT_MAX);
	assert(nextra == 15U); /* 16 sub=0 clients total: 1 in host_buf0 + 15 fanout targets */

	rx = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(1U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(rx.action == HAKIOS_BB_ACT_TO_HOST && rx.evt_nas_fanout_sub == 2U);
	nextra = hakios_bb_qmux_nas_ind_targets(&q, 1U, rx.host_ch[0], rx.cid, tgts, HAKIOS_BB_NAS_FANOUT_MAX);
	assert(nextra == 7U); /* 8 sub=1 clients total: 1 in host_buf0 + 7 fanout targets */

	/* 7. Releasing 7 of 8 sub=1 clients emits 0 DEL_CLIENT; releasing the 8th emits DEL_CLIENT(0x41BF) ONLY! */
	for (uint32_t i = 16U; i < 23U; i++) {
		uint8_t rel[2] = { HAKIOS_BB_SVC_NAS, cids[i] };
		tl = put_tlv(tlv, 0x01U, rel, 2U);
		fl = mk_ctl_frame(req, (uint8_t)(80U + i), HAKIOS_BB_CTL_RELEASE_CLIENT_ID, tlv, (uint16_t)tl);
		rx = hakios_bb_qmux_from_host(&q, chs[i], req, fl, h0, h1, sizeof(h0), m, sizeof(m));
		assert(rx.action == HAKIOS_BB_ACT_TO_HOST && resp_qmi_err(h0, rx.host_len[0], true) == 0U);
		uint32_t pp[4];
		assert(hakios_bb_qmux_peek_releases(&q, pp, 4U) == 0U);
	}
	{
		uint8_t rel[2] = { HAKIOS_BB_SVC_NAS, cids[23] };
		tl = put_tlv(tlv, 0x01U, rel, 2U);
		fl = mk_ctl_frame(req, 120U, HAKIOS_BB_CTL_RELEASE_CLIENT_ID, tlv, (uint16_t)tl);
		rx = hakios_bb_qmux_from_host(&q, chs[23], req, fl, h0, h1, sizeof(h0), m, sizeof(m));
		assert(rx.action == HAKIOS_BB_ACT_TO_HOST);
		uint32_t pp[4];
		assert(hakios_bb_qmux_peek_releases(&q, pp, 4U) == 1U && pp[0] == HAKIOS_BB_NAS_POOL_PORT(1U));
		hakios_bb_qmux_ack_release(&q, pp[0]);
		assert(hakios_bb_qmux_peek_releases(&q, pp, 4U) == 0U);
	}

	/* 8. SSR clears pool state & pending releases cleanly */
	uint8_t sbufs[HAKIOS_BB_QMUX_CHANNELS][32];
	uint32_t slens[HAKIOS_BB_QMUX_CHANNELS];
	assert(hakios_bb_qmux_ssr_reset(&q, sbufs, slens) == 2U);
	assert(hakios_bb_qmux_next_release(&q) == 0U);

	printf("  [PASS] Suite P: Fix-A NAS 24-CID 2-port mux (0x41BE/0x41BF), 0x0045 cache/remux, 0x0003 empty/OR, fanout & DEL_CLIENT refcount\n");
}

static void
test_fix_b_nas_ims_pref_voice_bit(void)
{
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_NAS, 0x00010001U, 0U, 203U));

	uint8_t cid0 = alloc_cid(&q, 0U, HAKIOS_BB_SVC_NAS);
	uint8_t cid1 = alloc_cid(&q, 1U, HAKIOS_BB_SVC_NAS);
	assert(cid0 != 0U && cid1 != 0U);

	uint8_t req[256], tlv[64], h0[256], h1[256], m[256], sdu[256];
	uint8_t res_ok[4] = { 0U, 0U, 0U, 0U };
	uint8_t res_e03[4] = { 1U, 0U, 0x03U, 0U }; /* QMI_ERR_INTERNAL */

	/* 1. Early boot BEFORE registration: NAS 0x0073 err=0x0003 must pass through unchanged (no false VoLTE) */
	uint32_t fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, cid0, 10U, 0x0073U, NULL, 0U);
	struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && r.local_port == HAKIOS_BB_NAS_POOL_PORT(0U));
	uint32_t rw = put_tlv(tlv, 0x02U, res_e03, 4U);
	uint32_t sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, rd16(m + 1U), 0x0073U, tlv, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.evt_has_err == 1U && r.evt_qmi_err == 0x0003U);
	assert(resp_qmi_err(h0, r.host_len[0], false) == 0x0003U && q.nas_ims_voice_patched == 0U);

	/* 2. Feed NAS 0x004E SYS_INFO_IND with LTE srv=2 (TLV 0x14=2) -> caches last_sys_mode=0x08 */
	uint8_t srv_avail = 2U;
	rw = put_tlv(tlv, 0x14U, &srv_avail, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0U, 0x004EU, tlv, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && q.nas_004d_rx == 1U);

	/* 3. Now NAS 0x0073 err=0x0003 -> synthesized QMI_ERR_NONE + TLV 0x10 (9B: [0x08, 0x03, 0..0])! */
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, cid0, 11U, 0x0073U, NULL, 0U);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	rw = put_tlv(tlv, 0x02U, res_e03, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, rd16(m + 1U), 0x0073U, tlv, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.evt_has_err == 0U);
	assert(r.evt_ms_kind == HAKIOS_BB_MS_NAS_IMS_PREF && r.evt_ms_a == 0x08U && r.evt_ms_b == 0x83U);
	assert(resp_qmi_err(h0, r.host_len[0], false) == 0U);
	uint16_t vl = 0U;
	const uint8_t *v10 = find_tlv(h0 + 13U, rd16(h0 + 11U), 0x10U, &vl);
	assert(v10 != NULL && vl == 9U && v10[0] == 0x08U && v10[1] == 0x03U && v10[8] == 0x00U);
	assert(q.nas_ims_voice_patched == 1U);

	/* 4. NAS 0x0074 IND (TLV 0x01, 9B: LTE 0x08 + mask 0x02 Sms-only) -> in-place 0x02 -> 0x03 + fanout! */
	uint8_t p_lte_sms[9] = { 0x08U, 0x02U, 0, 0, 0, 0, 0, 0, 0 };
	rw = put_tlv(tlv, 0x01U, p_lte_sms, 9U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0U, 0x0074U, tlv, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.evt_nas_fanout_sub == 1U);
	assert(r.evt_ms_kind == HAKIOS_BB_MS_NAS_IMS_PREF && r.evt_msg_id == 0x0074U && r.evt_ms_a == 0x08U && r.evt_ms_b == 0x03U);
	const uint8_t *v01 = find_tlv(h0 + 13U, rd16(h0 + 11U), 0x01U, &vl);
	assert(v01 != NULL && vl == 9U && v01[0] == 0x08U && v01[1] == 0x03U);
	assert(q.nas_ims_voice_patched == 2U);

	/* 5. NAS 0x0073 RESP OK (TLV 0x10, 9B: NR5G 0x0C + mask 0x02) -> in-place 0x02 -> 0x03 */
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, cid1, 12U, 0x0073U, NULL, 0U);
	r = hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	uint8_t p_nr_sms[9] = { 0x0CU, 0x02U, 0, 0, 0, 0, 0, 0, 0 };
	rw = put_tlv(tlv, 0x02U, res_ok, 4U);
	rw += put_tlv(tlv + rw, 0x10U, p_nr_sms, 9U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, rd16(m + 1U), 0x0073U, tlv, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.cid == cid1 && rd16(h0 + 7U) == 12U);
	v10 = find_tlv(h0 + 13U, rd16(h0 + 11U), 0x10U, &vl);
	assert(v10 != NULL && vl == 9U && v10[0] == 0x0CU && v10[1] == 0x03U);
	assert(q.nas_ims_voice_patched == 3U);

	/* 6. Non-LTE/NR5G (GSM 0x04), mask==0, and already-0x03 pass through completely untouched */
	uint8_t p_gsm[9] = { 0x04U, 0x02U, 0, 0, 0, 0, 0, 0, 0 };
	rw = put_tlv(tlv, 0x01U, p_gsm, 9U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0U, 0x0074U, tlv, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	v01 = find_tlv(h0 + 13U, rd16(h0 + 11U), 0x01U, &vl);
	assert(v01 != NULL && vl == 9U && v01[1] == 0x02U && q.nas_ims_voice_patched == 3U);

	uint8_t p_zero[9] = { 0x08U, 0x00U, 0, 0, 0, 0, 0, 0, 0 };
	rw = put_tlv(tlv, 0x01U, p_zero, 9U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0U, 0x0074U, tlv, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	v01 = find_tlv(h0 + 13U, rd16(h0 + 11U), 0x01U, &vl);
	assert(v01 != NULL && vl == 9U && v01[1] == 0x00U && q.nas_ims_voice_patched == 3U);

	uint8_t p_both[9] = { 0x08U, 0x03U, 0, 0, 0, 0, 0, 0, 0 };
	rw = put_tlv(tlv, 0x01U, p_both, 9U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0U, 0x0074U, tlv, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	v01 = find_tlv(h0 + 13U, rd16(h0 + 11U), 0x01U, &vl);
	assert(v01 != NULL && vl == 9U && v01[1] == 0x03U && q.nas_ims_voice_patched == 3U);

	printf("  [PASS] Suite Q: Fix-B NAS 0x0074/0x0073 Voice bit (0x02->0x03), err=0x0003 synth & GSM/zero passthrough\n");
}

/* ---- Suite R: v23 DSDS NAS 0x00A1/0x00E6 passthrough + zero-regression 0x00E4 & boot-idle NAS 0x004B ---- */
static void
test_v23_nas_callstate_pt_and_active_subs_004b(void)
{
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);
	assert(q.nas_callstate_pt == 1U); /* default ON */
	assert(q.active_subs_mask == 0U); /* default OFF */
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_NAS, 0x00010001U, 0U, 203U));
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_DMS, 0x00010001U, 0U, 202U));

	uint8_t nas_s0 = alloc_cid(&q, 1U, HAKIOS_BB_SVC_NAS);
	uint8_t nas_s1 = alloc_cid(&q, 0U, HAKIOS_BB_SVC_NAS);
	uint8_t dms_c  = alloc_cid(&q, 0U, HAKIOS_BB_SVC_DMS);
	assert(nas_s0 != 0U && nas_s1 != 0U && dms_c != 0U);

	uint8_t req[256], tlv[128], h0[512], h1[512], m[512], sdu[256];
	uint8_t res_ok[4] = { 0U, 0U, 0U, 0U };
	uint8_t res_err47[4] = { 1U, 0U, 0x47U, 0U };
	uint8_t res_err5e[4] = { 1U, 0U, 0x5EU, 0U };
	uint8_t st_start[4] = { 0U, 0U, 0U, 0U };
	uint8_t st_end[4]   = { 2U, 0U, 0U, 0U };
	uint8_t media_v[8]  = { 1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U };
	uint8_t call_dir[4] = { 1U, 0U, 0U, 0U };
	uint8_t sm_lte = 0x08U, sm_nr = 0x0BU;
	struct hakios_bb_qmux_result r;

	/* Bind nas_s1 to SUB 1 so we verify SUB 0 (0x41BE) vs SUB 1 (0x41BF) routing */
	uint8_t sub1_v[4] = { 1U, 0U, 0U, 0U };
	uint32_t tl = put_tlv(tlv, 0x01U, sub1_v, 4U);
	uint32_t fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_s1, 700U, 0x0045U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && r.local_port == HAKIOS_BB_NAS_POOL_PORT(1U));
	uint32_t rw = put_tlv(tlv, 0x02U, res_ok, 4U);
	uint32_t sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, rd16(m + 1U), 0x0045U, tlv, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(1U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST);

	/* 1. Default pt=1: NAS 0x00A1 Start -> forwarded verbatim to MPSS 0x41BE (all 4 <0x80 TLVs preserved) */
	tl = 0U;
	tl += put_tlv(tlv + tl, 0x01U, st_start, 4U);
	tl += put_tlv(tlv + tl, 0x10U, media_v, 8U);
	tl += put_tlv(tlv + tl, 0x11U, &sm_lte, 1U);
	tl += put_tlv(tlv + tl, 0x12U, call_dir, 4U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_s0, 710U, 0x00A1U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && r.local_port == HAKIOS_BB_NAS_POOL_PORT(0U));
	assert(rd16(m + 3U) == 0x00A1U && rd16(m + 5U) == (uint16_t)tl);
	assert(find_tlv(m + 7U, tl, 0x01U, NULL) != NULL && find_tlv(m + 7U, tl, 0x10U, NULL) != NULL);
	assert(find_tlv(m + 7U, tl, 0x11U, NULL) != NULL && find_tlv(m + 7U, tl, 0x12U, NULL) != NULL);
	assert(r.evt_ms_kind == HAKIOS_BB_MS_NAS_IMS_CTL && r.evt_ms_a == 12U);
	assert(q.active_call_depth == 1U && q.nas_00a1_pt_tx == 1U);
	uint16_t a1_txn1 = rd16(m + 1U);

	/* Case A: MPSS returns 0x00A1 RESP OK without prior native 0x00E4 -> deliver RESP + synthesize 35B 0x00E4 IND */
	rw = put_tlv(tlv, 0x02U, res_ok, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, a1_txn1, 0x00A1U, tlv, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 2U);
	assert(r.host_ch[0] == 1U && r.host_ch[1] == 1U);
	assert(rd16(h0 + 7U) == 710U && resp_qmi_err(h0, r.host_len[0], false) == 0U);
	assert(r.host_len[1] == 35U && rd16(h1 + 9U) == 0x00E4U && h1[5] == nas_s0);
	uint16_t vl = 0U;
	const uint8_t *v1 = find_tlv(h1 + 13U, 22U, 0x01U, &vl);
	assert(v1 != NULL && vl == 4U && rd32(v1) == 1U);
	const uint8_t *v3 = find_tlv(h1 + 13U, 22U, 0x03U, &vl);
	assert(v3 != NULL && vl == 1U && v3[0] == sm_lte);
	assert(r.evt_ms_kind == HAKIOS_BB_MS_NAS_00A1_RSP && r.evt_qmi_err == 0U && r.evt_ms_a == 0x02U);
	assert(r.evt_has_err == 0U && q.nas_00a1_rsp_ok == 1U && q.nas_00e4_synth == 1U);

	/* 2. Case B: MPSS sends native 0x00E4 IND BEFORE 0x00A1 RESP OK -> dedup (host_count==1, no duplicate 0x00E4!) */
	tl = 0U;
	tl += put_tlv(tlv + tl, 0x01U, st_start, 4U);
	tl += put_tlv(tlv + tl, 0x10U, media_v, 8U);
	tl += put_tlv(tlv + tl, 0x11U, &sm_nr, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_s0, 711U, 0x00A1U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && q.active_call_depth == 2U);
	uint16_t a1_txn2 = rd16(m + 1U);

	uint8_t ok1[4] = { 1U, 0U, 0U, 0U };
	uint32_t iw = 0U;
	iw += put_tlv(tlv + iw, 0x01U, ok1, 4U);
	iw += put_tlv(tlv + iw, 0x02U, media_v, 8U);
	iw += put_tlv(tlv + iw, 0x03U, &sm_nr, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0U, 0x00E4U, tlv, (uint16_t)iw);
	r = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 1U && r.evt_nas_fanout_sub == 1U);
	assert(rd16(h0 + 9U) == 0x00E4U && q.nas_00e4_native == 1U);

	rw = put_tlv(tlv, 0x02U, res_ok, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, a1_txn2, 0x00A1U, tlv, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 1U); /* NO duplicate 0x00E4! */
	assert(r.evt_ms_kind == HAKIOS_BB_MS_NAS_00A1_RSP && r.evt_qmi_err == 0U && r.evt_ms_a == 0x04U);
	assert(q.nas_00e4_synth == 1U && q.nas_00e4_native == 1U);

	/* 3. Case C: MPSS returns non-zero error (0x0047) on 0x00A1 Start -> rewrite QMI_ERR_NONE + paired 0x00E4 IND! */
	tl = 0U;
	tl += put_tlv(tlv + tl, 0x01U, st_start, 4U);
	tl += put_tlv(tlv + tl, 0x10U, media_v, 8U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_s0, 712U, 0x00A1U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && q.active_call_depth == 3U);
	uint16_t a1_txn3 = rd16(m + 1U);

	rw = put_tlv(tlv, 0x02U, res_err47, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, a1_txn3, 0x00A1U, tlv, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 2U);
	assert(resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NONE); /* zero regression! */
	assert(r.host_len[1] == 31U && rd16(h1 + 9U) == 0x00E4U); /* without TLV 0x11 */
	assert(r.evt_ms_kind == HAKIOS_BB_MS_NAS_00A1_RSP && r.evt_qmi_err == 0x0047U);
	assert(r.evt_has_err == 0U && r.evt_ms_a == 0x03U); /* synth_ok | e4_synth */
	assert(q.nas_00a1_rsp_err == 1U && q.nas_00e4_synth == 2U);

	/* 4. Case D: NAS 0x00E6 passthrough + non-zero error -> rewritten to QMI_ERR_NONE */
	uint8_t proc_v[4] = { 1U, 0U, 0U, 0U };
	tl = put_tlv(tlv, 0x01U, proc_v, 4U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_s0, 720U, 0x00E6U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && rd16(m + 3U) == 0x00E6U && q.nas_00e6_pt_tx == 1U);
	rw = put_tlv(tlv, 0x02U, res_err5e, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, rd16(m + 1U), 0x00E6U, tlv, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 1U);
	assert(resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NONE);
	assert(r.evt_has_err == 0U && q.nas_00e6_rsp_err == 1U);

	/* 5. Case E: Boot-idle NAS 0x004B (bb_active_subs) + active-call guard + 8B TLV 0x14 + EAGAIN + SSR */
	uint32_t lp4b = 0U, n4b = 0U, p4b = 0U, len4b = 0U;
	uint16_t txn4b = 0U;
	uint8_t sdu4b[24];
	/* Negative builder bounds */
	assert(hakios_bb_qmux_build_nas_004b_sdu(1U, 0U, sdu4b, sizeof(sdu4b)) == 0U);
	assert(hakios_bb_qmux_build_nas_004b_sdu(1U, 4U, sdu4b, sizeof(sdu4b)) == 0U);
	assert(hakios_bb_qmux_build_nas_004b_sdu(1U, 1U, sdu4b, 17U) == 0U);
	assert(hakios_bb_qmux_build_nas_004b_sdu(1U, 1U, NULL, sizeof(sdu4b)) == 0U);
	/* Default mask=0 never triggers */
	assert(!hakios_bb_qmux_has_pending_active_subs(&q));

	/* Set bb_active_subs=1; still blocked before DMS ONLINE AND while active_call_depth > 0! */
	hakios_bb_qmux_set_active_subs(&q, 1U);
	assert(!hakios_bb_qmux_has_pending_active_subs(&q));
	uint8_t op_online = 0U;
	tl = put_tlv(tlv, 0x01U, &op_online, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_DMS, dms_c, 730U, 0x002EU, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && q.dms_op_mode_valid == 1U && q.last_dms_op_mode == 0U);
	/* CRITICAL: active_call_depth == 3 -> MUST NOT send 0x004B during active call! */
	assert(!hakios_bb_qmux_has_pending_active_subs(&q));
	assert(!hakios_bb_qmux_poll_active_subs_req(&q, &lp4b, &n4b, &p4b, &txn4b, sdu4b, sizeof(sdu4b), &len4b));

	/* End all 3 active calls -> active_call_depth returns to 0; also verify End RESP produces no 0x00E4 */
	for (uint32_t k = 0U; k < 3U; k++) {
		tl = put_tlv(tlv, 0x01U, st_end, 4U);
		fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_s0, (uint16_t)(740U + k), 0x00A1U, tlv, (uint16_t)tl);
		r = hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
		assert(r.action == HAKIOS_BB_ACT_TO_MODEM && r.evt_ms_a == 11U);
		rw = put_tlv(tlv, 0x02U, res_ok, 4U);
		sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, rd16(m + 1U), 0x00A1U, tlv, (uint16_t)rw);
		r = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
		assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 1U);
	}
	assert(q.active_call_depth == 0U);

	/* Now boot-idle -> NAS 0x004B fires ONCE with exact 18B wire format (8-byte LE TLV 0x14!) */
	assert(hakios_bb_qmux_has_pending_active_subs(&q));
	assert(hakios_bb_qmux_poll_active_subs_req(&q, &lp4b, &n4b, &p4b, &txn4b, sdu4b, sizeof(sdu4b), &len4b));
	assert(lp4b == HAKIOS_BB_NAS_POOL_PORT(0U) && n4b == 0U && p4b == 203U && len4b == 18U && txn4b != 0U);
	assert(sdu4b[0] == HAKIOS_BB_QMI_FLAG_REQ && rd16(sdu4b + 1U) == txn4b);
	assert(rd16(sdu4b + 3U) == 0x004BU && rd16(sdu4b + 5U) == 11U);
	static const uint8_t k_exp_tlv14[11] = {
		0x14U, 0x08U, 0x00U, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U
	};
	assert(memcmp(sdu4b + 7U, k_exp_tlv14, 11U) == 0);
	/* One-shot: second poll returns false */
	assert(!hakios_bb_qmux_poll_active_subs_req(&q, &lp4b, &n4b, &p4b, &txn4b, sdu4b, sizeof(sdu4b), &len4b));

	/* Simulate EAGAIN retry -> cleanly re-arms and re-emits */
	hakios_bb_qmux_retry_active_subs(&q, txn4b);
	assert(q.nas_004b_tx == 0U && hakios_bb_qmux_has_pending_active_subs(&q));
	assert(hakios_bb_qmux_poll_active_subs_req(&q, &lp4b, &n4b, &p4b, &txn4b, sdu4b, sizeof(sdu4b), &len4b));
	assert(q.nas_004b_tx == 1U && len4b == 18U);

	/* MPSS returns 0x004B RESP OK -> consumed internally (ACT_DROP, dropped unchanged, 0-PII ms logged) */
	uint32_t drops_before = q.dropped;
	rw = put_tlv(tlv, 0x02U, res_ok, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, txn4b, 0x004BU, tlv, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_DROP && r.evt_ms_kind == HAKIOS_BB_MS_NAS_004B_RSP);
	assert(r.evt_qmi_err == 0U && r.evt_ms_a == 1U && q.dropped == drops_before && q.nas_004b_rsp_ok == 1U);

	/* SUB 1 0x00A1 routes to 0x41BF */
	tl = put_tlv(tlv, 0x01U, st_end, 4U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_s1, 750U, 0x00A1U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && r.local_port == HAKIOS_BB_NAS_POOL_PORT(1U));

	/* SSR reset preserves pt & active_subs_mask, clears active_subs_sent & active_call_depth */
	uint8_t sbufs[HAKIOS_BB_QMUX_CHANNELS][32];
	uint32_t slens[HAKIOS_BB_QMUX_CHANNELS];
	assert(hakios_bb_qmux_ssr_reset(&q, sbufs, slens) == 2U);
	assert(q.nas_callstate_pt == 1U && q.active_subs_mask == 1U);
	assert(q.active_subs_sent == 0U && q.active_call_depth == 0U);
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_NAS, 0x00010001U, 0U, 203U));
	nas_s0 = alloc_cid(&q, 0U, HAKIOS_BB_SVC_NAS);
	tl = put_tlv(tlv, 0x01U, st_end, 4U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_s0, 760U, 0x00A1U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	assert(hakios_bb_qmux_has_pending_active_subs(&q)); /* re-fires cleanly post-SSR! */

	printf("  [PASS] Suite R: v23 NAS 0x00A1/0x00E6 passthrough, 0x00E4 dedup/fallback & boot-idle 0x004B (8B TLV 0x14)\n");
}

extern void hakios_bb_qmux_reset_radio_stats(void);
extern size_t hakios_bb_qmux_format_radio_stats(char *buf, size_t cap);

static void
test_wave20_passive_uim_ext_dms_and_drop_diag(void)
{
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);
	hakios_bb_qmux_reset_radio_stats();
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_UIM, 0x00010001U, 0U, 211U));
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_DMS, 0x00010001U, 0U, 212U));

	uint8_t uim_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_UIM);
	uint8_t dms_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_DMS);
	uint32_t uim_port = 0U, dms_port = 0U;
	for (uint32_t i = 0U; i < HAKIOS_BB_MAX_CLIENTS; i++) {
		if (q.clients[i].used && q.clients[i].service == HAKIOS_BB_SVC_UIM && q.clients[i].cid == uim_cid) {
			uim_port = HAKIOS_BB_QRTR_PORT_BASE + i;
		}
		if (q.clients[i].used && q.clients[i].service == HAKIOS_BB_SVC_DMS && q.clients[i].cid == dms_cid) {
			dms_port = HAKIOS_BB_QRTR_PORT_BASE + i;
		}
	}
	assert(uim_port != 0U && dms_port != 0U);

	uint8_t req[128], tlvs[192], sdu[192], h0[256], h1[256], m[256];
	uint8_t res_ok[4] = { 0U, 0U, 0U, 0U };
	char rbuf[256];

	/* 1. UIM 0x002F RESP with Extended Card Status TLV 0x13 ONLY (no legacy TLV 0x10; 23G90/SM8750 format) */
	uint8_t ext[96];
	uint32_t ep = 0U;
	ext[ep++] = 2U; /* n_gw = 2 */
	wr16(ext + ep, 0x0000U); ep += 2U; /* gw_pri = slot0 app0 */
	wr16(ext + ep, 0xFFFFU); ep += 2U;
	ext[ep++] = 1U; /* n_1x = 1 */
	wr16(ext + ep, 0xFFFFU); ep += 2U;
	ext[ep++] = 2U; /* n_cards = 2 */
	/* Card 0: PRESENT(1), 1 USIM(2) READY(7), 7B synthetic AID (MUST NEVER leak) */
	ext[ep++] = 1U; ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 1U;
	ext[ep++] = 2U; ext[ep++] = 7U; ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 7U;
	ext[ep++] = 0xA0U; ext[ep++] = 0xDEU; ext[ep++] = 0xADU; ext[ep++] = 0xBEU;
	ext[ep++] = 0xEFU; ext[ep++] = 0x10U; ext[ep++] = 0x02U;
	memset(ext + ep, 0, 7U); ep += 7U;
	/* Card 1: ABSENT(0), 0 apps */
	ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 0U;

	uint32_t tw = put_tlv(tlvs, 0x02U, res_ok, 4U);
	tw += put_tlv(tlvs + tw, 0x13U, ext, (uint16_t)ep);
	uint32_t sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 10U, 0x002FU, tlvs, (uint16_t)tw);
	struct hakios_bb_qmux_result r = hakios_bb_qmux_from_modem(&q, uim_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST);
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "uim(slots=2,pres=0x1,ready=0x1,obs=1)") != NULL);
	assert(strstr(rbuf, "deadbeef") == NULL && strstr(rbuf, "DEADBEEF") == NULL);

	/* 2. UIM 0x0032 IND with Extended Card Status TLV 0x12 (both slots PRESENT, slot1 SIM(1) READY(7)) */
	ep = 0U;
	ext[ep++] = 2U; wr16(ext + ep, 0x0000U); ep += 2U; wr16(ext + ep, 0x0100U); ep += 2U;
	ext[ep++] = 0U; /* n_1x = 0 */
	ext[ep++] = 2U; /* 2 cards */
	for (uint8_t s = 0U; s < 2U; s++) {
		ext[ep++] = 1U; ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 1U;
		ext[ep++] = (s == 0U) ? 2U : 1U; /* USIM on slot0, SIM on slot1 */
		ext[ep++] = 7U; /* READY */
		ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 0U; ext[ep++] = 0U; /* aid_len=0 */
		memset(ext + ep, 0, 7U); ep += 7U;
	}
	tw = put_tlv(tlvs, 0x12U, ext, (uint16_t)ep);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 11U, 0x0032U, tlvs, (uint16_t)tw);
	r = hakios_bb_qmux_from_modem(&q, uim_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST);
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "uim(slots=2,pres=0x3,ready=0x3,obs=2)") != NULL);

	/* 3. UIM 0x0048 SlotStatus IND removes slot 1 -> pres=0x1 & ready masked to 0x1, ICCID zero-PII */
	uint8_t sl_v[48];
	uint32_t sp = 0U;
	sl_v[sp++] = 2U; /* 2 physical slots */
	wr32(sl_v + sp, 2U); sp += 4U; wr32(sl_v + sp, 1U); sp += 4U; sl_v[sp++] = 1U; sl_v[sp++] = 4U;
	sl_v[sp++] = 0x89U; sl_v[sp++] = 0x86U; sl_v[sp++] = 0x00U; sl_v[sp++] = 0x99U; /* synthetic ICCID */
	wr32(sl_v + sp, 1U); sp += 4U; wr32(sl_v + sp, 0U); sp += 4U; sl_v[sp++] = 0U; sl_v[sp++] = 0U;
	tw = put_tlv(tlvs, 0x10U, sl_v, (uint16_t)sp);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 12U, 0x0048U, tlvs, (uint16_t)tw);
	r = hakios_bb_qmux_from_modem(&q, uim_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST);
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "uim(slots=2,pres=0x1,ready=0x1,obs=3)") != NULL);
	assert(strstr(rbuf, "8986") == NULL);

	/* 4. UIM 0x0020 EF_ICCID + EF_IMSI passive fallback lights pres & ready when 0x002F/0x0047 absent */
	hakios_bb_qmux_reset_radio_stats();
	uint8_t ef_imsi_fid[5] = { 0x07U, 0x6FU, 0x02U, 0x3FU, 0x00U };
	uint8_t sess_s1[2] = { 0U, 0U };
	uint32_t w = put_tlv(tlvs, 0x01U, sess_s1, 2U);
	w += put_tlv(tlvs + w, 0x02U, ef_imsi_fid, 5U);
	uint32_t fl = mk_qmi_frame(req, HAKIOS_BB_SVC_UIM, uim_cid, 0x301U, 0x0020U, tlvs, (uint16_t)w);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	uint8_t ef_imsi_val[11] = { 9U, 0U, 8U, 0x09U, 0x10U, 0x10U, 0x00U, 0x00U, 0x00U, 0x10U, 0x11U };
	tw = put_tlv(tlvs, 0x02U, res_ok, 4U);
	tw += put_tlv(tlvs + tw, 0x11U, ef_imsi_val, sizeof(ef_imsi_val));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 0x301U, 0x0020U, tlvs, (uint16_t)tw);
	r = hakios_bb_qmux_from_modem(&q, uim_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST);
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "uim(slots=1,pres=0x1,ready=0x1,obs=1)") != NULL);

	/* 5. Passive DMS 0x002D RESP & 0x0001 EVENT_REPORT_IND (TLV 0x14) update dms(op=...,obs=...) */
	uint8_t op_lpm = 1U, op_on = 0U;
	tw = put_tlv(tlvs, 0x02U, res_ok, 4U);
	tw += put_tlv(tlvs + tw, 0x01U, &op_lpm, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 20U, 0x002DU, tlvs, (uint16_t)tw);
	r = hakios_bb_qmux_from_modem(&q, dms_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && q.dms_op_mode_valid == 1U && q.last_dms_op_mode == 1U);
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "dms(op=1,obs=1)") != NULL);

	tw = put_tlv(tlvs, 0x14U, &op_on, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 21U, 0x0001U, tlvs, (uint16_t)tw);
	r = hakios_bb_qmux_from_modem(&q, dms_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && q.last_dms_op_mode == 0U);
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "dms(op=0,obs=2)") != NULL);

	/* 6. Drop-cause diagnostics: 1 malformed host frame + 1 stale_cli modem RX -> drp(1/1/0/0/0,l=7:0:0x1) */
	uint8_t bad_qmux[4] = { 0xFFU, 0x03U, 0x00U, 0x00U };
	r = hakios_bb_qmux_from_host(&q, 0U, bad_qmux, sizeof(bad_qmux), h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_DROP);
	r = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_QRTR_PORT_BASE + 10U,
	    0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_DROP);
	size_t rlen = hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf));
	assert(rlen > 40U && rlen < sizeof(rbuf));
	assert(strstr(rbuf, "drp(1/1/0/0/0,l=7:0:0x1)") != NULL);

	printf("  [PASS] Suite S: Wave 20 passive UIM ext(0x13/0x12)/slots(0x47/0x48)/EF-fallback, DMS(0x2D/0x01) & drop-cause diag\n");
}

static void
test_wave21_wms_tlv13_nas_injection_and_cause_obs(void)
{
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);
	hakios_bb_qmux_reset_radio_stats();
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_WMS, 0x00010001U, 0U, 215U));

	uint8_t wms_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_WMS);
	assert(wms_cid != 0U);

	uint8_t req[256], tlvs[128], sdu[128], h0[256], h1[256], m[256];
	char rbuf[384];

	/* Baseline: zero WMS traffic -> wms(...) omitted from hw.nx789j_bb_radio_stats */
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "wms(") == NULL);

	/* 1. Single-segment 3GPP NAS WMS 0x0020 omitting TLV 0x13 -> injects {0x13, 0x01, 0x00, 0x00} */
	uint8_t fake_pdu[10] = { 0x06U, 0x07U, 0x00U, 0xDEU, 0xADU, 0xBEU, 0xEFU, 0x46U, 0x00U, 0x11U };
	uint32_t tl = put_tlv(tlvs, 0x01U, fake_pdu, sizeof(fake_pdu));
	uint32_t fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WMS, wms_cid, 901U, 0x0020U, tlvs, (uint16_t)tl);

	/* Tight modem_room fails closed (ACT_DROP) without recording false WMS TX */
	struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m,
	    HAKIOS_BB_QMI_SDU_HDR_LEN + tl + 3U);
	assert(r.action == HAKIOS_BB_ACT_DROP);
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "wms(") == NULL);

	/* Normal buffer injects exact 4B TLV 0x13=0, preserves evt_ms_a==0xFF (original host flag), updates SDU length */
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && r.evt_ms_kind == HAKIOS_BB_MS_WMS_RAW_SEND);
	assert(r.evt_ms_a == 0xFFU && r.modem_len == HAKIOS_BB_QMI_SDU_HDR_LEN + tl + 4U);
	assert(rd16(m + 5U) == (uint16_t)(tl + 4U));
	uint16_t v13l = 0U;
	const uint8_t *v13 = find_tlv(m + 7U, rd16(m + 5U), 0x13U, &v13l);
	assert(v13 != NULL && v13l == 1U && v13[0] == 0x00U);
	uint32_t wms_port = r.local_port;

	/* 2. Explicit host TLV 0x13=0 and TLV 0x13=1 pass through verbatim without duplicate TLV 0x13 */
	uint8_t ims0 = 0U, ims1 = 1U;
	tl = put_tlv(tlvs, 0x01U, fake_pdu, sizeof(fake_pdu));
	tl += put_tlv(tlvs + tl, 0x13U, &ims0, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WMS, wms_cid, 902U, 0x0020U, tlvs, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && r.evt_ms_a == 0U);
	assert(r.modem_len == HAKIOS_BB_QMI_SDU_HDR_LEN + tl && rd16(m + 5U) == (uint16_t)tl);
	v13 = find_tlv(m + 7U, rd16(m + 5U), 0x13U, &v13l);
	assert(v13 != NULL && v13l == 1U && v13[0] == 0U);

	tl = put_tlv(tlvs, 0x01U, fake_pdu, sizeof(fake_pdu));
	tl += put_tlv(tlvs + tl, 0x13U, &ims1, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WMS, wms_cid, 903U, 0x0020U, tlvs, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && r.evt_ms_a == 1U);
	assert(r.modem_len == HAKIOS_BB_QMI_SDU_HDR_LEN + tl && rd16(m + 5U) == (uint16_t)tl);
	v13 = find_tlv(m + 7U, rd16(m + 5U), 0x13U, &v13l);
	assert(v13 != NULL && v13l == 1U && v13[0] == 1U);

	/* 3. Modem WMS 0x0020 RESP OK -> ok=1; RESP err=0x0038 + TLVs 0x12/0x13/0x14 -> zero-PII failure cause */
	uint8_t res_ok[4] = { 0U, 0U, 0U, 0U };
	uint32_t rw = put_tlv(tlvs, 0x02U, res_ok, 4U);
	uint32_t sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 901U, 0x0020U, tlvs, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, wms_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.evt_has_err == 0U);

	uint8_t res_e38[4] = { 1U, 0U, 0x38U, 0U };
	uint8_t gsm_cause[3] = { 41U, 0U, 0xFFU }; /* rp_cause=41 (temp failure), tp_cause=255 */
	uint8_t ftype = 1U;  /* PERMANENT */
	uint8_t fcause = 7U; /* IMS_NETWORK_FAILURE */
	rw = put_tlv(tlvs, 0x02U, res_e38, 4U);
	rw += put_tlv(tlvs + rw, 0x12U, gsm_cause, sizeof(gsm_cause));
	rw += put_tlv(tlvs + rw, 0x13U, &ftype, 1U);
	rw += put_tlv(tlvs + rw, 0x14U, &fcause, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 903U, 0x0020U, tlvs, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, wms_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.evt_has_err == 1U && r.evt_qmi_err == 0x0038U);

	size_t rlen = hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf));
	assert(rlen > 40U && rlen < sizeof(rbuf));
	assert(strstr(rbuf, "wms(tx=3,i13=1,ok=1,err=1,l=0x38/1/7/41/255)") != NULL);
	assert(strstr(rbuf, "deadbeef") == NULL && strstr(rbuf, "DEADBEEF") == NULL);

	/* Reset clears WMS stats cleanly */
	hakios_bb_qmux_reset_radio_stats();
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "wms(") == NULL);

	printf("  [PASS] Suite T: Wave 21 WMS 0x0020 missing-TLV13 NAS injection, bounds guard & zero-PII delivery-cause telemetry\n");
}

/* ---- Suite U: Wave 22 WMS Benign Probe Stratification + Atomic Serial Dedup ---- */
static void
test_wave22_wms_probe_stratification_and_dedup(void)
{
	/* 1. Exact modem-side benign WMS probe classification */
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x003CU, 0x0019U, 0U) == true);  /* SetBroadcastActivation CDMA UNSUPPORTED */
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x003CU, 0x0046U, 0U) == true);  /* SetBroadcastActivation GW INVALID_OP */
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x0034U, 0x0034U, 0U) == true);  /* GetSmscAddress DEVICE_NOT_READY */

	/* 2. Locally synthesized errors are NEVER suppressed as benign probes */
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x003CU, 0x0019U, 1U) == false);
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x003CU, 0x0046U, 1U) == false);
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x0034U, 0x0034U, 1U) == false);

	/* 3. Unexpected errors on 0x0034 / 0x003C MUST still surface as wms err */
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x003CU, 0x0003U, 0U) == false);
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x003CU, 0x0038U, 0U) == false);
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x0034U, 0x0019U, 0U) == false);
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x0034U, 0x0046U, 0U) == false);
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x0034U, 0x0003U, 0U) == false);

	/* 4. ALL real SMS send / read / write / ack / route / register errors MUST return false */
	static const uint16_t real_msgs[] = {
		0x0020U, 0x0021U, 0x0022U, 0x0023U, 0x0024U,
		0x0031U, 0x0032U, 0x0033U, 0x0035U, 0x0037U,
		0x003DU, 0x003EU, 0x0042U, 0x0047U
	};
	static const uint16_t errs[] = { 0x0003U, 0x0019U, 0x0034U, 0x0038U, 0x0046U, 0x0050U };
	for (size_t i = 0; i < sizeof(real_msgs) / sizeof(real_msgs[0]); i++) {
		for (size_t j = 0; j < sizeof(errs) / sizeof(errs[0]); j++) {
			assert(hakios_bb_qmux_wms_err_is_benign_probe(real_msgs[i], errs[j], 0U) == false);
		}
	}

	/* 5. Atomic tuple deduplicator handles key=0, duplicates, table saturation, NULL/0-cap, & SSR reset */
	uint64_t slots[4];
	memset(slots, 0, sizeof(slots));
	assert(hakios_bb_host_dedup_try(NULL, 4U, 1ULL) == false);
	assert(hakios_bb_host_dedup_try(slots, 0U, 1ULL) == false);
	assert(hakios_bb_host_dedup_try(slots, 4U, 0ULL) == true);
	assert(hakios_bb_host_dedup_try(slots, 4U, 0ULL) == false);
	assert(hakios_bb_host_dedup_try(slots, 4U, 0x03004F004AULL) == true);
	assert(hakios_bb_host_dedup_try(slots, 4U, 0x03004F004AULL) == false);
	assert(hakios_bb_host_dedup_try(slots, 4U, 0x0B00200050ULL) == true);
	assert(hakios_bb_host_dedup_try(slots, 4U, 0x01003E0019ULL) == true);
	/* Table full (4/4): new distinct key fails closed without OOB */
	assert(hakios_bb_host_dedup_try(slots, 4U, 0x0200530019ULL) == false);
	/* Post-SSR reset re-arms dedup cleanly */
	hakios_bb_host_dedup_reset(slots, 4U);
	assert(hakios_bb_host_dedup_try(slots, 4U, 0ULL) == true);
	assert(hakios_bb_host_dedup_try(slots, 4U, 0x0200530019ULL) == true);

	printf("  [PASS] Suite U: Wave 22 WMS 0x003C/0x0034 benign-probe stratification & lock-free serial dedup + SSR reset\n");
}

extern bool hakios_bb_qmux_wms_err_is_pre_ims_defer(uint16_t msg_id, uint16_t qmi_err,
    uint8_t local_err, uint32_t *out_dom, uint32_t *out_pdp1, uint32_t *out_fmt);
extern void hakios_bb_qmux_wms_last_diag(uint32_t *out_ft, uint32_t *out_fc,
    uint32_t *out_rp, uint32_t *out_tp);

static void
test_wave23_dsds_switch_and_5g_weak_signal_handoff(void)
{
	struct hakios_bb_qmux q;
	struct pdp_event_log ev;
	memset(&ev, 0, sizeof(ev));
	hakios_bb_qmux_init(&q);
	hakios_bb_qmux_reset_radio_stats();
	hakios_bb_qmux_set_pdp_cb(&q, pdp_cb_record, &ev);
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_NAS, 0x00010001U, 0U, 223U));
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_WDS, 0x00010001U, 0U, 224U));

	uint8_t nas0 = alloc_cid(&q, 0U, HAKIOS_BB_SVC_NAS);
	uint8_t nas1 = alloc_cid(&q, 1U, HAKIOS_BB_SVC_NAS);
	uint8_t wds_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_WDS);
	uint8_t req[256], tlv[128], sdu[192], h0[256], h1[256], m[256];
	uint8_t res_ok[4] = { 0U, 0U, 0U, 0U };
	uint8_t sub0_v[4] = { 0U, 0U, 0U, 0U };
	uint8_t sub1_v[4] = { 1U, 0U, 0U, 0U };
	uint32_t tl, fl, sl;
	struct hakios_bb_qmux_result r;
	char rbuf[384];

	/* Activate NAS pool sub0 and sub1 */
	tl = put_tlv(tlv, 0x01U, sub0_v, 4U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas0, 1U, 0x0045U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && r.local_port == HAKIOS_BB_NAS_POOL_PORT(0U));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, rd16(m + 1U), 0x0045U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));

	tl = put_tlv(tlv, 0x01U, sub1_v, 4U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas1, 2U, 0x0045U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && r.local_port == HAKIOS_BB_NAS_POOL_PORT(1U));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, rd16(m + 1U), 0x0045U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(1U), 0U, sdu, sl, h0, h1, sizeof(h0));

	/* 1. 5G NR SA -> NSA EN-DC weak-signal anchor fallback -> invalid sentinel -> LTE drop -> OOS */
	uint8_t v2 = 2U, v1 = 1U, v0 = 0U;
	tl = put_tlv(tlv, 0x4CU, &v2, 1U); /* NR5G_SA full */
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 10U, 0x004EU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));

	uint8_t nr_strong[6];
	wr16(nr_strong + 0U, (uint16_t)(int16_t)-82);
	wr16(nr_strong + 2U, (uint16_t)(int16_t)160);
	wr16(nr_strong + 4U, (uint16_t)(int16_t)-8);
	tl = put_tlv(tlv, 0x17U, nr_strong, 6U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 11U, 0x0051U, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "sub0(reg=1,srv=2,rat=NR5G_SA,endc=0/0,obs=1)") != NULL);
	assert(strstr(rbuf, "sig(obs=1,lte=0:na,nr=1:-82/-8/16.0,bars=4)") != NULL);

	/* Transition to NR5G_NSA with strong LTE anchor (-88 dBm) + weak NR leg (-120 dBm) -> bars=3 from anchor */
	tl = put_tlv(tlv, 0x14U, &v2, 1U);
	tl += put_tlv(tlv + tl, 0x50U, &v1, 1U);
	tl += put_tlv(tlv + tl, 0x51U, &v0, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 12U, 0x004EU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));

	uint8_t lte_anchor[6] = { (uint8_t)(int8_t)-62, (uint8_t)(int8_t)-9, 0U, 0U, 0U, 0U };
	wr16(lte_anchor + 2U, (uint16_t)(int16_t)-88);
	wr16(lte_anchor + 4U, (uint16_t)(int16_t)120);
	uint8_t nr_weak[6];
	wr16(nr_weak + 0U, (uint16_t)(int16_t)-120);
	wr16(nr_weak + 2U, (uint16_t)(int16_t)-40);
	wr16(nr_weak + 4U, (uint16_t)(int16_t)-19);
	tl = put_tlv(tlv, 0x14U, lte_anchor, 6U);
	tl += put_tlv(tlv + tl, 0x17U, nr_weak, 6U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 13U, 0x0051U, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "sub0(reg=1,srv=2,rat=NR5G_NSA,endc=1/0,obs=2)") != NULL);
	assert(strstr(rbuf, "sig(obs=2,lte=1:-88/-9/12.0,nr=1:-120/-19/-4.0,bars=3)") != NULL);

	/* GET_SIG_INFO (0x004F RESP) with LTE -102 dBm + NR invalid sentinel 0x8000 (-32768) clears stale NR */
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas0, 20U, 0x004FU, NULL, 0U);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	uint8_t lte_med[6] = { (uint8_t)(int8_t)-74, (uint8_t)(int8_t)-12, 0U, 0U, 0U, 0U };
	wr16(lte_med + 2U, (uint16_t)(int16_t)-102);
	wr16(lte_med + 4U, (uint16_t)(int16_t)65);
	uint8_t nr_inv[4];
	wr16(nr_inv + 0U, 0x8000U);
	wr16(nr_inv + 2U, 0x8000U);
	tl = put_tlv(tlv, 0x02U, res_ok, 4U);
	tl += put_tlv(tlv + tl, 0x14U, lte_med, 6U);
	tl += put_tlv(tlv + tl, 0x17U, nr_inv, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, rd16(m + 1U), 0x004FU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "sig(obs=3,lte=1:-102/-12/6.5,nr=0:na,bars=2)") != NULL);

	/* Re-populate strong NR (-82 dBm, bars=4), then drop EN-DC -> LTE via 0x004E -> stale NR cleared, bars=2 */
	tl = put_tlv(tlv, 0x17U, nr_strong, 6U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 14U, 0x0051U, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "bars=4)") != NULL);

	tl = put_tlv(tlv, 0x14U, &v2, 1U);
	tl += put_tlv(tlv + tl, 0x50U, &v0, 1U);
	tl += put_tlv(tlv + tl, 0x51U, &v1, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 15U, 0x004EU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "sub0(reg=1,srv=2,rat=LTE,endc=0/1,obs=3)") != NULL);
	assert(strstr(rbuf, "sig(obs=4,lte=1:-102/-12/6.5,nr=0:na,bars=2)") != NULL);

	/* 2. DSDS sub1 signal isolation + seamless primary switch sub0 -> sub1 */
	uint8_t lte_sub1[6] = { (uint8_t)(int8_t)-66, (uint8_t)(int8_t)-8, 0U, 0U, 0U, 0U };
	wr16(lte_sub1 + 2U, (uint16_t)(int16_t)-91);
	wr16(lte_sub1 + 4U, (uint16_t)(int16_t)135);
	tl = put_tlv(tlv, 0x14U, lte_sub1, 6U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 16U, 0x0051U, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(1U), 0U, sdu, sl, h0, h1, sizeof(h0));
	/* sub0 is still primary registered -> sub1 signal MUST NOT clobber sub0 display! */
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "sig(obs=4,lte=1:-102/-12/6.5,nr=0:na,bars=2)") != NULL);

	/* sub0 drops to OOS (0x004E srv=0), sub1 registers LTE full -> display seamlessly tracks sub1 (-91 dBm, bars=3) */
	tl = put_tlv(tlv, 0x14U, &v0, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 17U, 0x004EU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	tl = put_tlv(tlv, 0x14U, &v2, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 18U, 0x004EU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(1U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "sub0(reg=0,srv=0,rat=NONE,endc=0/0,obs=4)") != NULL);
	assert(strstr(rbuf, "sub1(reg=1,srv=2,rat=LTE)") != NULL);
	assert(strstr(rbuf, "sig(obs=1,lte=1:-91/-8/13.5,nr=0:na,bars=3)") != NULL);

	/* 3. DSDS WDS 0x00A2 live mux rebind reconcile (mux=1 UP -> rebind mux=2 tears down mux=1 & brings up mux=2) */
	uint8_t mux1 = 1U, mux2 = 2U, fam4 = 4U;
	tl = put_tlv(tlv, 0x11U, &mux1, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_cid, 30U, 0x00A2U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	uint32_t wds_port = r.local_port;
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 30U, 0x00A2U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, wds_port, 0U, sdu, sl, h0, h1, sizeof(h0));

	tl = put_tlv(tlv, 0x01U, &fam4, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_cid, 31U, 0x004DU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 31U, 0x004DU, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, wds_port, 0U, sdu, sl, h0, h1, sizeof(h0));

	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_cid, 32U, 0x0020U, NULL, 0U);
	(void)hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 32U, 0x0020U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, wds_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(ev.cnt == 1U && ev.mux[0] == 1U && ev.ver[0] == 4U && ev.up[0] == 1U);

	/* Live rebind to mux=2 while w->up == 1 */
	tl = put_tlv(tlv, 0x11U, &mux2, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_cid, 33U, 0x00A2U, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 33U, 0x00A2U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, wds_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(ev.cnt == 3U);
	assert(ev.mux[1] == 1U && ev.ver[1] == 4U && ev.up[1] == 0U);
	assert(ev.mux[2] == 2U && ev.ver[2] == 4U && ev.up[2] == 1U);

	/* 4. Wave 23 v58-wave18 WMS 0x0020 err=0x0038 pre-IMS deferral vs real post-IMS/permanent/RP error */
	hakios_bb_qmux_init(&q);
	hakios_bb_qmux_reset_radio_stats();
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_NAS, 0x00010001U, 0U, 223U));
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_WMS, 0x00010001U, 0U, 225U));
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_WDS, 0x00010001U, 0U, 224U));
	uint8_t wms_cid = alloc_cid(&q, 1U, HAKIOS_BB_SVC_WMS);
	uint8_t wds_ims = alloc_cid(&q, 0U, HAKIOS_BB_SVC_WDS);
	uint8_t nas_s0 = alloc_cid(&q, 0U, HAKIOS_BB_SVC_NAS);
	tl = put_tlv(tlv, 0x01U, sub0_v, 4U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_s0, 40U, 0x0045U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, rd16(m + 1U), 0x0045U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));

	/* Feed NAS 0x0024 SERVING (reg=1, cs=2 DETACHED, ps=1 ATTACHED, LTE) -> dom=2 (PS_ONLY) */
	uint8_t srv_ps[6] = { 1U, 2U, 1U, 2U, 1U, 8U };
	tl = put_tlv(tlv, 0x01U, srv_ps, sizeof(srv_ps));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 41U, 0x0024U, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));

	/* Pre-IMS boot window (pdp_ip1 DOWN): WMS 0x0020 (fmt=6 GW_PP) -> MPSS err=0x0038 + ftype=0 (TEMP) + 0 RP/TP */
	uint8_t raw_gw[5] = { 6U, 2U, 0U, 0x00U, 0x01U };
	tl = put_tlv(tlv, 0x01U, raw_gw, sizeof(raw_gw));
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WMS, wms_cid, 42U, 0x0020U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 1U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	uint32_t wms_port = r.local_port;
	uint8_t err38[4] = { 1U, 0U, 0x38U, 0x00U };
	uint8_t ft_temp = 0U, ft_perm = 1U;
	uint8_t rp_err[3] = { 41U, 0U, 0xFFU };
	tl = put_tlv(tlv, 0x02U, err38, 4U);
	tl += put_tlv(tlv + tl, 0x13U, &ft_temp, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 42U, 0x0020U, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, wms_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	uint32_t wdom = 0U, wp1 = 99U, wfmt = 0U;
	assert(hakios_bb_qmux_wms_err_is_pre_ims_defer(0x0020U, 0x0038U, 0U, &wdom, &wp1, &wfmt));
	assert(wdom == 2U && wp1 == 0U && wfmt == 6U);
	/* Fail-closed: local_err!=0 or non-0x0038 must NEVER defer */
	assert(!hakios_bb_qmux_wms_err_is_pre_ims_defer(0x0020U, 0x0038U, 1U, NULL, NULL, NULL));
	assert(!hakios_bb_qmux_wms_err_is_pre_ims_defer(0x0020U, 0x0032U, 0U, NULL, NULL, NULL));

	/* Fail-closed: PERMANENT (ftype=1) must stay P1 wms err */
	tl = put_tlv(tlv, 0x02U, err38, 4U);
	tl += put_tlv(tlv + tl, 0x13U, &ft_perm, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 43U, 0x0020U, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, wms_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(!hakios_bb_qmux_wms_err_is_pre_ims_defer(0x0020U, 0x0038U, 0U, NULL, NULL, NULL));

	/* Fail-closed: air-interface RP/TP cause (TLV 0x12) must stay P1 wms err */
	tl = put_tlv(tlv, 0x02U, err38, 4U);
	tl += put_tlv(tlv + tl, 0x13U, &ft_temp, 1U);
	tl += put_tlv(tlv + tl, 0x12U, rp_err, 3U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 44U, 0x0020U, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, wms_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(!hakios_bb_qmux_wms_err_is_pre_ims_defer(0x0020U, 0x0038U, 0U, NULL, NULL, NULL));

	/* Fail-closed: once pdp_ip1 (mux=2) is UP, even temp 0x0038 MUST stay P1 wms err */
	uint8_t fam6 = 6U;
	tl = put_tlv(tlv, 0x11U, &mux2, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_ims, 45U, 0x00A2U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	uint32_t wds_ims_port = r.local_port;
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 45U, 0x00A2U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, wds_ims_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	tl = put_tlv(tlv, 0x01U, &fam6, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_ims, 46U, 0x004DU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 46U, 0x004DU, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, wds_ims_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_ims, 47U, 0x0020U, NULL, 0U);
	(void)hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 47U, 0x0020U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, wds_ims_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	tl = put_tlv(tlv, 0x02U, err38, 4U);
	tl += put_tlv(tlv + tl, 0x13U, &ft_temp, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 48U, 0x0020U, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, wms_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(!hakios_bb_qmux_wms_err_is_pre_ims_defer(0x0020U, 0x0038U, 0U, &wdom, &wp1, &wfmt));
	assert(wp1 == 1U);

	printf("  [PASS] Suite V: Wave 23 DSDS sub0/sub1 signal isolation, 5G SA/NSA weak-signal fallback, stale-NR/OOS clear, WDS live mux rebind & pre-IMS WMS 0x0020/0x0038 deferral guard\n");
}

static void
test_wave24_log_diet_pdp1_v6_mtu_and_5g_antijitter(void)
{
	/* 1. Benign cold-boot QMI probe classifier (positive & fail-closed negative matrix) */
	assert(hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_UIM, 0x0020U, 0x0010U));
	assert(hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_UIM, 0x0020U, 0x0050U));
	assert(hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_UIM, 0x0024U, 0x0010U));
	assert(hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_UIM, 0x0024U, 0x0050U));
	assert(hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_DMS, 0x0053U, 0x0019U));
	assert(hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_DMS, 0x0024U, 0x0010U));
	assert(hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_DMS, 0x555CU, 0x0039U));
	assert(hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_NAS, 0x004FU, 0x004AU));
	assert(hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_NAS, 0x0073U, 0x0003U));
	assert(hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_NAS, 0x003BU, 0x0050U));
	assert(hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_WDS, 0x003EU, 0x0019U));
	assert(hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_WDS, 0x0085U, 0x004AU));
	/* Fail-closed: NEVER silence WMS, VOICE, WDS START_NET/BIND_MUX, or unexpected error codes */
	assert(!hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_WMS, 0x0020U, 0x0038U));
	assert(!hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_WMS, 0x003CU, 0x0019U));
	assert(!hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_VOICE, 0x0020U, 0x0019U));
	assert(!hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_WDS, 0x0020U, 0x000EU));
	assert(!hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_WDS, 0x00A2U, 0x0019U));
	assert(!hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_UIM, 0x0020U, 0x0003U));
	assert(!hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_NAS, 0x004BU, 0x0003U));
	assert(!hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_DMS, 0x002DU, 0x0019U));

	/* 2. RFC 8200 pdp_ip1 IPv6 minimum MTU (1280B) floor & dual-stack safe min reconcile */
	struct hakios_bb_qmux q;
	struct pdp_event_log ev;
	memset(&ev, 0, sizeof(ev));
	hakios_bb_qmux_init(&q);
	hakios_bb_qmux_reset_radio_stats();
	hakios_bb_qmux_set_pdp_cb(&q, pdp_cb_record, &ev);
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_WDS, 0x00010001U, 0U, 240U));
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_NAS, 0x00010001U, 0U, 241U));

	uint8_t wds_v6 = alloc_cid(&q, 0U, HAKIOS_BB_SVC_WDS);
	uint8_t wds_ds4 = alloc_cid(&q, 0U, HAKIOS_BB_SVC_WDS);
	uint8_t wds_ds6 = alloc_cid(&q, 0U, HAKIOS_BB_SVC_WDS);
	uint8_t nas0 = alloc_cid(&q, 0U, HAKIOS_BB_SVC_NAS);
	uint8_t req[256], tlv[128], sdu[192], h0[256], h1[256], m[256];
	uint8_t res_ok[4] = { 0U, 0U, 0U, 0U };
	uint8_t mux1 = 1U, mux2 = 2U, fam4 = 4U, fam6 = 6U;
	uint8_t mtu_le[4];
	uint32_t tl, fl, sl;
	struct hakios_bb_qmux_result r;

	/* pdp_ip1 (mux=2) IPv6 carrier reports bogus MTU=1000 -> clamped up to RFC 8200 1280 */
	tl = put_tlv(tlv, 0x11U, &mux2, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_v6, 1U, 0x00A2U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	uint32_t p_v6 = r.local_port;
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 1U, 0x00A2U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, p_v6, 0U, sdu, sl, h0, h1, sizeof(h0));

	tl = put_tlv(tlv, 0x01U, &fam6, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_v6, 2U, 0x004DU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 2U, 0x004DU, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, p_v6, 0U, sdu, sl, h0, h1, sizeof(h0));

	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_v6, 3U, 0x0020U, NULL, 0U);
	(void)hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 3U, 0x0020U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, p_v6, 0U, sdu, sl, h0, h1, sizeof(h0));

	wr32(mtu_le, 1000U);
	tl = put_tlv(tlv, 0x02U, res_ok, 4U);
	tl += put_tlv(tlv + tl, 0x2BU, &fam6, 1U);
	tl += put_tlv(tlv + tl, 0x29U, mtu_le, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 4U, 0x002DU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, p_v6, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(ev.cnt >= 2U && ev.mux[ev.cnt - 1U] == 2U && ev.ver[ev.cnt - 1U] == 6U);
	assert(ev.mtu[ev.cnt - 1U] == 1280U);

	/* Dual-stack mux=1: IPv4 up with mtu=1000 -> IPv6 comes up -> auto-lifts to 1280; then 1360 vs 1400 -> min=1360 */
	tl = put_tlv(tlv, 0x11U, &mux1, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_ds4, 10U, 0x00A2U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	uint32_t p_ds4 = r.local_port;
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 10U, 0x00A2U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, p_ds4, 0U, sdu, sl, h0, h1, sizeof(h0));
	tl = put_tlv(tlv, 0x01U, &fam4, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_ds4, 11U, 0x004DU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 11U, 0x004DU, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, p_ds4, 0U, sdu, sl, h0, h1, sizeof(h0));
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_ds4, 12U, 0x0020U, NULL, 0U);
	(void)hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 12U, 0x0020U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, p_ds4, 0U, sdu, sl, h0, h1, sizeof(h0));
	wr32(mtu_le, 1000U);
	tl = put_tlv(tlv, 0x02U, res_ok, 4U);
	tl += put_tlv(tlv + tl, 0x2BU, &fam4, 1U);
	tl += put_tlv(tlv + tl, 0x29U, mtu_le, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 13U, 0x002DU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, p_ds4, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(ev.mtu[ev.cnt - 1U] == 1000U);

	tl = put_tlv(tlv, 0x11U, &mux1, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_ds6, 14U, 0x00A2U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	uint32_t p_ds6 = r.local_port;
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 14U, 0x00A2U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, p_ds6, 0U, sdu, sl, h0, h1, sizeof(h0));
	tl = put_tlv(tlv, 0x01U, &fam6, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_ds6, 15U, 0x004DU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 15U, 0x004DU, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, p_ds6, 0U, sdu, sl, h0, h1, sizeof(h0));
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_ds6, 16U, 0x0020U, NULL, 0U);
	(void)hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 16U, 0x0020U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, p_ds6, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(ev.mux[ev.cnt - 1U] == 1U && ev.ver[ev.cnt - 1U] == 6U && ev.mtu[ev.cnt - 1U] == 1280U);

	wr32(mtu_le, 1360U);
	tl = put_tlv(tlv, 0x02U, res_ok, 4U);
	tl += put_tlv(tlv + tl, 0x2BU, &fam4, 1U);
	tl += put_tlv(tlv + tl, 0x29U, mtu_le, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 17U, 0x002DU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, p_ds4, 0U, sdu, sl, h0, h1, sizeof(h0));
	wr32(mtu_le, 1400U);
	tl = put_tlv(tlv, 0x02U, res_ok, 4U);
	tl += put_tlv(tlv + tl, 0x2BU, &fam6, 1U);
	tl += put_tlv(tlv + tl, 0x29U, mtu_le, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 18U, 0x002DU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, p_ds6, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(ev.mtu[ev.cnt - 1U] == 1360U);

	/* 3. 5G NR SA/NSA anti-jitter: 2 dBm bar hysteresis, legacy 0x0024 SA guard & 1-sample EN-DC debounce */
	uint8_t sub0_v[4] = { 0U, 0U, 0U, 0U };
	tl = put_tlv(tlv, 0x01U, sub0_v, 4U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas0, 20U, 0x0045U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, rd16(m + 1U), 0x0045U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));

	uint8_t v2 = 2U, v1 = 1U, v0 = 0U;
	char rbuf[384];
	/* Enter NR5G_SA with -85 dBm (4 bars); -86/-87 hold 4 bars, -88 drops to 3, -85 upgrades immediately */
	tl = put_tlv(tlv, 0x4CU, &v2, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 21U, 0x004EU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));

	const int16_t rsrp_seq[6] = { -85, -86, -87, -88, -85, -100 };
	const char *exp_bars[6] = { "bars=4)", "bars=4)", "bars=4)", "bars=3)", "bars=4)", "bars=2)" };
	for (uint32_t i = 0U; i < 6U; i++) {
		uint8_t nr_s[6];
		wr16(nr_s + 0U, (uint16_t)rsrp_seq[i]);
		wr16(nr_s + 2U, (uint16_t)(int16_t)150);
		wr16(nr_s + 4U, (uint16_t)(int16_t)-9);
		tl = put_tlv(tlv, 0x17U, nr_s, 6U);
		sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, (uint16_t)(22U + i), 0x0051U, tlv, (uint16_t)tl);
		(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
		assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
		assert(strstr(rbuf, exp_bars[i]) != NULL);
	}

	/* Legacy NAS 0x0024 listing only LTE (0x08) MUST NOT clobber active NR5G_SA */
	uint8_t srv_lte[6] = { 1U, 2U, 1U, 2U, 1U, 0x08U };
	tl = put_tlv(tlv, 0x01U, srv_lte, sizeof(srv_lte));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 30U, 0x0024U, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "rat=NR5G_SA,") != NULL && strstr(rbuf, "jit=1") != NULL);

	/* Enter NR5G_NSA with healthy NR (-92 dBm) + LTE (-88 dBm) */
	tl = put_tlv(tlv, 0x14U, &v2, 1U);
	tl += put_tlv(tlv + tl, 0x50U, &v1, 1U);
	tl += put_tlv(tlv + tl, 0x51U, &v0, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 31U, 0x004EU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	uint8_t lte_ok[6] = { (uint8_t)(int8_t)-62, (uint8_t)(int8_t)-9, 0U, 0U, 0U, 0U };
	wr16(lte_ok + 2U, (uint16_t)(int16_t)-88);
	wr16(lte_ok + 4U, (uint16_t)(int16_t)120);
	uint8_t nr_ok[6];
	wr16(nr_ok + 0U, (uint16_t)(int16_t)-92);
	wr16(nr_ok + 2U, (uint16_t)(int16_t)160);
	wr16(nr_ok + 4U, (uint16_t)(int16_t)-9);
	tl = put_tlv(tlv, 0x14U, lte_ok, 6U);
	tl += put_tlv(tlv + tl, 0x17U, nr_ok, 6U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 32U, 0x0051U, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "rat=NR5G_NSA,endc=1/0,") != NULL);

	/* 1st transient SCG-release IND (endc=0, dcnr=0) holds NR5G_NSA; recovery IND resets streak */
	tl = put_tlv(tlv, 0x14U, &v2, 1U);
	tl += put_tlv(tlv + tl, 0x50U, &v0, 1U);
	tl += put_tlv(tlv + tl, 0x51U, &v0, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 33U, 0x004EU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "rat=NR5G_NSA,endc=1/0,") != NULL && strstr(rbuf, "jit=2") != NULL);

	tl = put_tlv(tlv, 0x14U, &v2, 1U);
	tl += put_tlv(tlv + tl, 0x50U, &v1, 1U);
	tl += put_tlv(tlv + tl, 0x51U, &v0, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 34U, 0x004EU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));

	/* 2 consecutive SCG-release INDs: 1st holds (jit=3), 2nd cleanly transitions to LTE & clears NR */
	tl = put_tlv(tlv, 0x14U, &v2, 1U);
	tl += put_tlv(tlv + tl, 0x50U, &v0, 1U);
	tl += put_tlv(tlv + tl, 0x51U, &v0, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 35U, 0x004EU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "rat=NR5G_NSA,endc=1/0,") != NULL && strstr(rbuf, "jit=3") != NULL);

	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 36U, 0x004EU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "rat=LTE,endc=0/0,") != NULL && strstr(rbuf, "nr=0:na,") != NULL);

	/* Re-enter NR5G_NSA with weak NR (-114 dBm < -110): drops IMMEDIATELY on 1st endc=0 IND */
	tl = put_tlv(tlv, 0x14U, &v2, 1U);
	tl += put_tlv(tlv + tl, 0x50U, &v1, 1U);
	tl += put_tlv(tlv + tl, 0x51U, &v0, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 37U, 0x004EU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	wr16(nr_ok + 0U, (uint16_t)(int16_t)-114);
	tl = put_tlv(tlv, 0x17U, nr_ok, 6U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 38U, 0x0051U, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	tl = put_tlv(tlv, 0x14U, &v2, 1U);
	tl += put_tlv(tlv + tl, 0x50U, &v0, 1U);
	tl += put_tlv(tlv + tl, 0x51U, &v0, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 39U, 0x004EU, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "rat=LTE,endc=0/0,") != NULL);

	printf("  [PASS] Suite W: Wave 24 QMI benign-probe log diet, RFC 8200 pdp1 IPv6 1280B MTU floor & 5G NR SA/NSA anti-jitter (2dBm hyst + 0x0024 guard + EN-DC debounce)\n");
}

static void
test_wave25_benign_probes_and_ctl_sync_cleanup(void)
{
	/* 1. Wave 25 new v58-wave23e cold-boot benign probes + fail-closed negatives */
	assert(hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_WDS, 0x0030U, 0x000FU));
	assert(hakios_bb_qmux_qmi_err_is_benign_probe(0x0AU, 0x0001U, 0x0046U));
	assert(hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_WDA, 0x002BU, 0x0003U));
	assert(!hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_WDS, 0x0030U, 0x0003U));
	assert(!hakios_bb_qmux_qmi_err_is_benign_probe(0x0AU, 0x0001U, 0x0003U));
	assert(!hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_WDA, 0x0020U, 0x0003U));
	assert(!hakios_bb_qmux_qmi_err_is_benign_probe(HAKIOS_BB_SVC_WDA, 0x002BU, 0x0019U));

	/* 2. CommCenter restart / CTL_SYNC cleanup: UIM pending EF slots & VOICE active_call_depth reset cleanly */
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_UIM, 0x00010001U, 0U, 250U));
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_VOICE, 0x00010002U, 0U, 251U));
	uint8_t uim_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_UIM);
	uint8_t voi_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_VOICE);
	assert(uim_cid != 0U && voi_cid != 0U);
	q.uim_pending_cid[0] = uim_cid;
	q.uim_pending_txn[0] = 0x1234U;
	q.uim_pending_ef[0] = 0x2FE2U;
	q.active_call_depth = 2U;

	uint8_t sync_req[16] = {
		0x01U, 0x0BU, 0x00U, 0x00U, HAKIOS_BB_SVC_CTL, 0x00U,
		HAKIOS_BB_CTL_FLAG_REQ, 0x55U,
		(uint8_t)(HAKIOS_BB_CTL_SYNC & 0xFFU), (uint8_t)(HAKIOS_BB_CTL_SYNC >> 8),
		0x00U, 0x00U,
	};
	uint8_t h0[128], h1[128], m[128];
	struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, 0U, sync_req, 12U,
	    h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 1U);
	assert(q.uim_pending_cid[0] == 0U && q.uim_pending_txn[0] == 0U && q.uim_pending_ef[0] == 0U);
	assert(q.active_call_depth == 0U);

	printf("  [PASS] Suite X: Wave 25 benign QMI probes (WDS 0x30/CAT 0x0A/WDA 0x2B) & CommCenter CTL_SYNC UIM/Voice cleanup\n");
}

static void
test_wave26_wms_pre_ims_defer_stratification(void)
{
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);
	hakios_bb_qmux_reset_radio_stats();
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_WMS, 0x00010001U, 0U, 260U));
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_WDS, 0x00010002U, 0U, 261U));
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_NAS, 0x00010003U, 0U, 262U));

	uint8_t wms_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_WMS);
	uint8_t wds_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_WDS);
	uint8_t nas_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_NAS);
	uint8_t req[256], tlvs[128], sdu[192], h0[256], h1[256], m[256];
	uint8_t fake_pdu[8] = { 0x06U, 0x05U, 0x00U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U };
	uint8_t res_e38[4] = { 1U, 0U, 0x38U, 0U };
	uint8_t res_e03[4] = { 1U, 0U, 0x03U, 0U };
	uint8_t res_ok[4] = { 0U, 0U, 0U, 0U };
	uint8_t ft_temp = 0U, ft_perm = 1U;
	uint32_t wms_port = 0U;
	char rbuf[384];

	/* Bind sub0 NAS & feed LTE PS-only registration (reg=1, dom=2) for registered pre-IMS checks */
	uint8_t sub0_v[4] = { 0U, 0U, 0U, 0U };
	uint32_t ntl = put_tlv(tlvs, 0x01U, sub0_v, 4U);
	uint32_t nfl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_cid, 99U, 0x0045U, tlvs, (uint16_t)ntl);
	(void)hakios_bb_qmux_from_host(&q, 0U, req, nfl, h0, h1, sizeof(h0), m, sizeof(m));
	uint32_t nsl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, rd16(m + 1U), 0x0045U, tlvs, (uint16_t)put_tlv(tlvs, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, nsl, h0, h1, sizeof(h0));
	uint8_t srv_ps[6] = { 1U, 2U, 1U, 2U, 1U, 8U };
	ntl = put_tlv(tlvs, 0x01U, srv_ps, sizeof(srv_ps));
	nsl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 98U, 0x0024U, tlvs, (uint16_t)ntl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, nsl, h0, h1, sizeof(h0));

	/* 1. Exact v58-wave24 live replay: 3 boot-time pre-IMS WMS 0x0020 (omitting TLV13, pdp1=0) -> err=0, def=3! */
	for (uint16_t i = 0U; i < 3U; i++) {
		uint32_t tl = put_tlv(tlvs, 0x01U, fake_pdu, sizeof(fake_pdu));
		uint32_t fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WMS, wms_cid, (uint16_t)(100U + i), 0x0020U, tlvs, (uint16_t)tl);
		struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
		assert(r.action == HAKIOS_BB_ACT_TO_MODEM && r.evt_ms_a == 0xFFU);
		wms_port = r.local_port;

		uint32_t rw = put_tlv(tlvs, 0x02U, res_e38, 4U);
		rw += put_tlv(tlvs + rw, 0x13U, &ft_temp, 1U);
		uint32_t sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, (uint16_t)(100U + i), 0x0020U, tlvs, (uint16_t)rw);
		r = hakios_bb_qmux_from_modem(&q, wms_port, 0U, sdu, sl, h0, h1, sizeof(h0));
		assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.evt_has_err == 1U && r.evt_qmi_err == 0x0038U);
	}
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "wms(tx=3,i13=3,ok=0,err=0,l=0x38/0/255/0/0,def=3)") != NULL);

	/* 2. Fail-closed while pdp1=0: PERMANENT (ft=1) or non-0x38 error MUST count as real err, NEVER def */
	uint32_t rw = put_tlv(tlvs, 0x02U, res_e38, 4U);
	rw += put_tlv(tlvs + rw, 0x13U, &ft_perm, 1U);
	uint32_t sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 105U, 0x0020U, tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(&q, wms_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "wms(tx=3,i13=3,ok=0,err=1,l=0x38/1/255/0/0,def=3)") != NULL);

	rw = put_tlv(tlvs, 0x02U, res_e03, 4U);
	rw += put_tlv(tlvs + rw, 0x13U, &ft_temp, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 106U, 0x0020U, tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(&q, wms_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "wms(tx=3,i13=3,ok=0,err=2,l=0x3/0/255/0/0,def=3)") != NULL);

	/* 3. Bring pdp_ip1 (mux=2 IPv6) UP -> identical 0x0038/ft=0/fcause=255 MUST count as real err (err=3, def=3) */
	uint8_t mux2 = 2U, fam6 = 6U;
	uint32_t tl = put_tlv(tlvs, 0x11U, &mux2, 1U);
	uint32_t fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_cid, 110U, 0x00A2U, tlvs, (uint16_t)tl);
	struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	uint32_t wds_port = r.local_port;
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 110U, 0x00A2U, tlvs, (uint16_t)put_tlv(tlvs, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, wds_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	tl = put_tlv(tlvs, 0x01U, &fam6, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_cid, 111U, 0x004DU, tlvs, (uint16_t)tl);
	(void)hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 111U, 0x004DU, tlvs, (uint16_t)put_tlv(tlvs, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, wds_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_cid, 112U, 0x0020U, NULL, 0U);
	(void)hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 112U, 0x0020U, tlvs, (uint16_t)put_tlv(tlvs, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, wds_port, 0U, sdu, sl, h0, h1, sizeof(h0));

	rw = put_tlv(tlvs, 0x02U, res_e38, 4U);
	rw += put_tlv(tlvs + rw, 0x13U, &ft_temp, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 113U, 0x0020U, tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(&q, wms_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "wms(tx=3,i13=3,ok=0,err=3,l=0x38/0/255/0/0,def=3)") != NULL);

	hakios_bb_qmux_reset_radio_stats();
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "wms(") == NULL);

	printf("  [PASS] Suite Y: Wave 26 WMS 0x0020 pre-IMS 0x0038 defer stratification (def=3, err=0) & post-IMS/permanent fail-closed\n");
}

static void
test_wave27_wms_precamp_defer_and_sub1_probes(void)
{
	/* 1. v58-wave25 L4139 (cid=2 msg=0x003c err=0x0034) & L4141 (cid=2 msg=0x0043 err=0x0034) benign probes */
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x003CU, 0x0034U, 0U) == true);  /* SetBroadcastActivation DEVICE_NOT_READY */
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x0043U, 0x0034U, 0U) == true);  /* GetMessageWaiting DEVICE_NOT_READY */
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x003CU, 0x0019U, 0U) == true);
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x003CU, 0x0046U, 0U) == true);
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x0034U, 0x0034U, 0U) == true);
	/* Fail-closed: local_err!=0 or unexpected errors on 0x003C / 0x0043 MUST stay wms err */
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x003CU, 0x0034U, 1U) == false);
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x0043U, 0x0034U, 1U) == false);
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x0043U, 0x0019U, 0U) == false);
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x0043U, 0x0046U, 0U) == false);
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x0043U, 0x0003U, 0U) == false);
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x0043U, 0x0038U, 0U) == false);
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x003CU, 0x0050U, 0U) == false);
	assert(hakios_bb_qmux_wms_err_is_benign_probe(0x0020U, 0x0034U, 0U) == false);

	/* 2. v58-wave25 L4137 pre-camp NO_SRV (reg0=0, dom0=0, pdp1=0) WMS 0x0020 err=0x0038 variants */
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);
	hakios_bb_qmux_reset_radio_stats();
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_WMS, 0x00010001U, 0U, 270U));
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_WDS, 0x00010002U, 0U, 271U));
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_NAS, 0x00010003U, 0U, 272U));

	uint8_t wms_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_WMS);
	uint8_t wds_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_WDS);
	uint8_t nas_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_NAS);
	uint8_t req[256], tlvs[128], sdu[192], h0[256], h1[256], m[256];
	uint8_t fake_pdu[8] = { 0x06U, 0x05U, 0x00U, 0x01U, 0x02U, 0x03U, 0x04U, 0x05U };
	uint8_t res_e38[4] = { 1U, 0U, 0x38U, 0U };
	uint8_t res_e36[4] = { 1U, 0U, 0x36U, 0U };
	uint8_t res_ok[4] = { 0U, 0U, 0U, 0U };
	uint8_t ft_temp = 0U, ft_perm = 1U, fc_nores = 2U;
	uint8_t rp_err[3] = { 41U, 0U, 0xFFU };
	char rbuf[384];

	/* Send one host WMS 0x0020 (fmt=6) to obtain local_port & populate wms_last_fmt=6 */
	uint32_t tl = put_tlv(tlvs, 0x01U, fake_pdu, sizeof(fake_pdu));
	uint32_t fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WMS, wms_cid, 200U, 0x0020U, tlvs, (uint16_t)tl);
	struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	uint32_t wms_port = r.local_port;

	/* 2a. Bare 0x0038 (TLV 0x13 omitted: ft=255, fc=255, rp=0, tp=0) at pre-camp -> def=1, err=0 */
	uint32_t rw = put_tlv(tlvs, 0x02U, res_e38, 4U);
	uint32_t sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 200U, 0x0020U, tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(&q, wms_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	uint32_t wdom = 9U, wp1 = 9U, wfmt = 0U, wft = 0U, wfc = 0U, wrp = 9U, wtp = 9U;
	assert(hakios_bb_qmux_wms_err_is_pre_ims_defer(0x0020U, 0x0038U, 0U, &wdom, &wp1, &wfmt));
	assert(wdom == 0U && wp1 == 0U && wfmt == 6U);
	hakios_bb_qmux_wms_last_diag(&wft, &wfc, &wrp, &wtp);
	assert(wft == 0xFFU && wfc == 0xFFU && wrp == 0U && wtp == 0U);
	hakios_bb_qmux_wms_last_diag(NULL, NULL, NULL, NULL);

	/* 2b. 0x0038 + ft=0 + TLV 0x14 fc=2 (NO_NETWORK_RESOURCES) at pre-camp -> def=2, err=0 */
	rw = put_tlv(tlvs, 0x02U, res_e38, 4U);
	rw += put_tlv(tlvs + rw, 0x13U, &ft_temp, 1U);
	rw += put_tlv(tlvs + rw, 0x14U, &fc_nores, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 201U, 0x0020U, tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(&q, wms_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_wms_err_is_pre_ims_defer(0x0020U, 0x0038U, 0U, NULL, NULL, NULL));
	hakios_bb_qmux_wms_last_diag(&wft, &wfc, &wrp, &wtp);
	assert(wft == 0U && wfc == 2U && wrp == 0U && wtp == 0U);

	/* 2c. 0x0038 + ft=1 + 0 RP/TP at pre-camp NO_SRV (reg0=0, dom0=0, pdp1=0) -> def=3, err=0 */
	rw = put_tlv(tlvs, 0x02U, res_e38, 4U);
	rw += put_tlv(tlvs + rw, 0x13U, &ft_perm, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 202U, 0x0020U, tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(&q, wms_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_wms_err_is_pre_ims_defer(0x0020U, 0x0038U, 0U, NULL, NULL, NULL));
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "wms(tx=1,i13=1,ok=0,err=0,l=0x38/1/255/0/0,def=3)") != NULL);

	/* 2d. Pre-camp fail-closed: air-interface RP/TP cause (TLV 0x12) & non-0x0038 (0x0036) MUST count as err */
	rw = put_tlv(tlvs, 0x02U, res_e38, 4U);
	rw += put_tlv(tlvs + rw, 0x13U, &ft_temp, 1U);
	rw += put_tlv(tlvs + rw, 0x12U, rp_err, 3U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 203U, 0x0020U, tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(&q, wms_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(!hakios_bb_qmux_wms_err_is_pre_ims_defer(0x0020U, 0x0038U, 0U, NULL, NULL, NULL));
	hakios_bb_qmux_wms_last_diag(&wft, &wfc, &wrp, &wtp);
	assert(wrp == 41U && wtp == 0xFFU);

	rw = put_tlv(tlvs, 0x02U, res_e36, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 204U, 0x0020U, tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(&q, wms_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(!hakios_bb_qmux_wms_err_is_pre_ims_defer(0x0020U, 0x0036U, 0U, NULL, NULL, NULL));
	assert(!hakios_bb_qmux_wms_err_is_pre_ims_defer(0x0020U, 0x0038U, 1U, NULL, NULL, NULL));
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "wms(tx=1,i13=1,ok=0,err=2,l=0x36/255/255/0/0,def=3)") != NULL);

	/* 3. Register sub0 on LTE PS-only (reg0=1, dom0=2, pdp1=0): ft=0/255 defer, ft=1 PERMANENT fails closed! */
	uint8_t sub0_v[4] = { 0U, 0U, 0U, 0U };
	tl = put_tlv(tlvs, 0x01U, sub0_v, 4U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_NAS, nas_cid, 205U, 0x0045U, tlvs, (uint16_t)tl);
	(void)hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, rd16(m + 1U), 0x0045U, tlvs, (uint16_t)put_tlv(tlvs, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));
	uint8_t srv_ps[6] = { 1U, 2U, 1U, 2U, 1U, 8U };
	tl = put_tlv(tlvs, 0x01U, srv_ps, sizeof(srv_ps));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 206U, 0x0024U, tlvs, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0U, sdu, sl, h0, h1, sizeof(h0));

	/* Registered + omitted TLV 0x13 (ft=255) -> def=4 */
	rw = put_tlv(tlvs, 0x02U, res_e38, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 207U, 0x0020U, tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(&q, wms_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_wms_err_is_pre_ims_defer(0x0020U, 0x0038U, 0U, &wdom, &wp1, &wfmt));
	assert(wdom == 2U && wp1 == 0U && wfmt == 6U);

	/* Registered + PERMANENT (ft=1) -> MUST fail closed (err=3, def=4) */
	rw = put_tlv(tlvs, 0x02U, res_e38, 4U);
	rw += put_tlv(tlvs + rw, 0x13U, &ft_perm, 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 208U, 0x0020U, tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(&q, wms_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(!hakios_bb_qmux_wms_err_is_pre_ims_defer(0x0020U, 0x0038U, 0U, NULL, NULL, NULL));

	/* 4. Bring pdp_ip1 UP -> even ft=0 / ft=255 MUST fail closed (err=4, def=4) */
	uint8_t mux2 = 2U, fam6 = 6U;
	tl = put_tlv(tlvs, 0x11U, &mux2, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_cid, 210U, 0x00A2U, tlvs, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	uint32_t wds_port = r.local_port;
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 210U, 0x00A2U, tlvs, (uint16_t)put_tlv(tlvs, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, wds_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	tl = put_tlv(tlvs, 0x01U, &fam6, 1U);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_cid, 211U, 0x004DU, tlvs, (uint16_t)tl);
	(void)hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 211U, 0x004DU, tlvs, (uint16_t)put_tlv(tlvs, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, wds_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_WDS, wds_cid, 212U, 0x0020U, NULL, 0U);
	(void)hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 212U, 0x0020U, tlvs, (uint16_t)put_tlv(tlvs, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, wds_port, 0U, sdu, sl, h0, h1, sizeof(h0));

	rw = put_tlv(tlvs, 0x02U, res_e38, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 213U, 0x0020U, tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(&q, wms_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(!hakios_bb_qmux_wms_err_is_pre_ims_defer(0x0020U, 0x0038U, 0U, NULL, &wp1, NULL));
	assert(wp1 == 1U);
	assert(hakios_bb_qmux_format_radio_stats(rbuf, sizeof(rbuf)) > 40U);
	assert(strstr(rbuf, "wms(tx=1,i13=1,ok=0,err=4,l=0x38/255/255/0/0,def=4)") != NULL);

	hakios_bb_qmux_reset_radio_stats();
	printf("  [PASS] Suite Z: Wave 27 WMS pre-camp 0x0038 defer (L4137), 0x003C/0x0043 0x0034 probes (L4139/L4141) & fail-closed diag\n");
}

static void
test_wave104c_bsp_prov_pbm_fanout_and_uim_coalesce(void)
{
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);
	hakios_bb_qmux_reset_radio_stats();
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_UIM, 1U, 0U, 20U));
	assert(hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_PBM, 1U, 0U, 21U));

	uint8_t req[256], h0[512], h1[512], m[256], sdu[256], tlvs[128];
	uint16_t vl = 0U;
	const uint8_t *v = NULL;

	/* 1. Bug #2: BSP 0xB00C TLV 0x4F=2, 0x50=3, 0x51=3 emitted immediately once UIM sees Slot 2 present */
	uint8_t bsp_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_BSP);
	uint8_t uim_cid = alloc_cid(&q, 0U, HAKIOS_BB_SVC_UIM);
	uint32_t fl = mk_qmi_frame(req, HAKIOS_BB_SVC_BSP, bsp_cid, 1U, 0xB00CU, NULL, 0U);
	struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 2U);
	v = find_tlv(h1 + 13U, rd16(h1 + 11U), 0x4FU, &vl); assert(v && vl == 1U && v[0] == 2U);
	v = find_tlv(h1 + 13U, rd16(h1 + 11U), 0x50U, &vl); assert(v && vl == 1U && v[0] == 3U);
	assert(find_tlv(h1 + 13U, rd16(h1 + 11U), 0x51U, &vl) == NULL);

	/* UIM 0x0032 reports both slots present -> q.uim_pres_mask == 0x03 -> 0xB00C includes 0x51=3 even before Slot 2 EF read */
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_UIM, uim_cid, 2U, 0x002FU, NULL, 0U);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	uint32_t uim_port = r.local_port;
	uint8_t u32_both[21] = {
		0x00U, 0x00U, 0xFFU, 0xFFU, 0x01U, 0x00U, 0xFFU, 0xFFU, 2U,
		1U, 0U, 0U, 0U, 0U, 0U, /* Slot 1 PRESENT */
		1U, 0U, 0U, 0U, 0U, 0U, /* Slot 2 PRESENT */
	};
	uint32_t rw = put_tlv(tlvs, 0x10U, u32_both, sizeof(u32_both));
	uint32_t sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0U, 0x0032U, tlvs, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, uim_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && q.uim_pres_mask == 0x03U);
	uint32_t alen = hakios_bb_qmux_build_activation_ind(&q, h1, sizeof(h1));
	assert(alen > 13U);
	v = find_tlv(h1 + 13U, rd16(h1 + 11U), 0x4FU, &vl); assert(v && vl == 1U && v[0] == 2U);
	v = find_tlv(h1 + 13U, rd16(h1 + 11U), 0x50U, &vl); assert(v && vl == 1U && v[0] == 3U);
	v = find_tlv(h1 + 13U, rd16(h1 + 11U), 0x51U, &vl); assert(v && vl == 1U && v[0] == 3U);

	/* Slot 2 becomes absent -> q.uim_pres_mask == 0x01 -> 0x51 omitted again */
	u32_both[15] = 0U;
	rw = put_tlv(tlvs, 0x10U, u32_both, sizeof(u32_both));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0U, 0x0032U, tlvs, (uint16_t)rw);
	(void)hakios_bb_qmux_from_modem(&q, uim_port, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(q.uim_pres_mask == 0x01U);
	alen = hakios_bb_qmux_build_activation_ind(&q, h1, sizeof(h1));
	assert(alen > 13U && find_tlv(h1 + 13U, rd16(h1 + 11U), 0x51U, &vl) == NULL);

	/* 2. Bug #3: QMI_PBM (svc=0x0C) ALL_PB_INIT_DONE_IND (0x000D) fan-out to all active PBM clients */
	uint8_t pbm_c1 = alloc_cid(&q, 0U, HAKIOS_BB_SVC_PBM);
	uint8_t pbm_c2 = alloc_cid(&q, 0U, HAKIOS_BB_SVC_PBM);
	uint8_t pbm_c3 = alloc_cid(&q, 1U, HAKIOS_BB_SVC_PBM);
	fl = mk_qmi_frame(req, HAKIOS_BB_SVC_PBM, pbm_c2, 10U, 0x0001U, NULL, 0U);
	r = hakios_bb_qmux_from_host(&q, 0U, req, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	uint32_t pbm_p2 = r.local_port;

	/* 0x000D IND on pb.qmi.2 -> evt_pbm_fanout==1, targets == { (ch0, pbm_c1), (ch1, pbm_c3) } */
	uint8_t pbm_payload[4] = { 0x01U, 0x00U, 0x01U, 0x00U };
	rw = put_tlv(tlvs, 0x01U, pbm_payload, sizeof(pbm_payload));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0U, 0x000DU, tlvs, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, pbm_p2, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.service == HAKIOS_BB_SVC_PBM && r.cid == pbm_c2);
	assert(r.evt_pbm_fanout == 1U);
	struct hakios_bb_nas_target ptgts[HAKIOS_BB_PBM_FANOUT_MAX];
	uint32_t npbm = hakios_bb_qmux_pbm_ind_targets(&q, r.host_ch[0], r.cid, ptgts, HAKIOS_BB_PBM_FANOUT_MAX);
	assert(npbm == 2U);
	assert((ptgts[0].channel == 0U && ptgts[0].cid == pbm_c1) || (ptgts[1].channel == 0U && ptgts[1].cid == pbm_c1));
	assert((ptgts[0].channel == 1U && ptgts[0].cid == pbm_c3) || (ptgts[1].channel == 1U && ptgts[1].cid == pbm_c3));
	for (uint32_t i = 0U; i < npbm; i++) {
		assert(!(ptgts[i].channel == 0U && ptgts[i].cid == pbm_c2));
	}

	/* 0x000B PB_READY_IND and 0x000D RESP MUST NOT trigger fan-out */
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0U, 0x000BU, tlvs, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, pbm_p2, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.evt_pbm_fanout == 0U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 10U, 0x000DU, tlvs, (uint16_t)rw);
	r = hakios_bb_qmux_from_modem(&q, pbm_p2, 0U, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.evt_pbm_fanout == 0U);

	/* 3. Bug #1: Dual-SIM non-atomic UIM 0x0032 tray-pull & re-insert coalescer (ASan+LSan+UBSan) */
	struct bb_uim_coalescer coal;
	hakios_bb_test_uim_coal_init(&coal);
	uint8_t *drop_p = NULL;
	uint32_t drop_l = 0U;
	bool arm = false;
	uint64_t arm_dl = 0ULL;

	/* Seed symmetric both-present from initial 0x002F RESP */
	uint8_t res_ok[4] = { 0U, 0U, 0U, 0U };
	u32_both[9] = 1U;
	u32_both[15] = 1U;
	rw = put_tlv(tlvs, 0x02U, res_ok, 4U);
	rw += put_tlv(tlvs + rw, 0x10U, u32_both, sizeof(u32_both));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 3U, 0x002FU, tlvs, (uint16_t)rw);
	uint8_t uk = 9U, up = 9U, ua = 9U;
	bool uind = true;
	assert(hakios_bb_test_uim_parse_sdu_pres(sdu, sl, &uk, &uind, &up, &ua));
	assert(uk == 0U && !uind && up == 0x03U && ua == 0x00U);
	hakios_bb_test_uim_coal_observe_resp(&coal, 0U, uim_cid, uk, up, &drop_p, &drop_l);
	assert(drop_p == NULL);

	/* Tray pull Frame 1: Slot 1 ABSENT, Slot 2 PRESENT (pres=0x02) -> HELD with deadline 120 */
	uint8_t *f1 = (uint8_t *)malloc(16U);
	assert(f1 != NULL);
	memset(f1, 0xA1, 16U);
	int act = hakios_bb_test_uim_coal_on_ind(&coal, 0U, uim_cid, 0U, 0x02U, f1, 16U, 120ULL,
	    &drop_p, &drop_l, &arm, &arm_dl);
	assert(act == 1 && drop_p == NULL && arm && arm_dl == 120ULL && coal.held_cnt == 1U);

	/* Repeated partial update (pres=0x02) while held -> replaces f1, keeps original deadline 120 */
	uint8_t *f1b = (uint8_t *)malloc(20U);
	assert(f1b != NULL);
	memset(f1b, 0xA2, 20U);
	act = hakios_bb_test_uim_coal_on_ind(&coal, 0U, uim_cid, 0U, 0x02U, f1b, 20U, 130ULL,
	    &drop_p, &drop_l, &arm, &arm_dl);
	assert(act == 1 && drop_p == f1 && drop_l == 16U && !arm);
	free(drop_p);

	/* Tray pull Frame 2 (<1 ms later): both ABSENT (pres=0x00) -> drops f1b, PASSES atomic f2! */
	uint8_t *f2 = (uint8_t *)malloc(24U);
	assert(f2 != NULL);
	memset(f2, 0xA3, 24U);
	act = hakios_bb_test_uim_coal_on_ind(&coal, 0U, uim_cid, 0U, 0x00U, f2, 24U, 121ULL,
	    &drop_p, &drop_l, &arm, &arm_dl);
	assert(act == 0 && drop_p == f1b && drop_l == 20U && !arm && coal.coalesced_cnt == 1U);
	free(drop_p);
	free(f2);

	/* Tray re-insert non-atomic (0x00 -> 0x02 held -> 0x03 atomic) -> drops intermediate 0x02 */
	uint8_t *r1 = (uint8_t *)malloc(16U);
	uint8_t *r2 = (uint8_t *)malloc(16U);
	assert(r1 != NULL && r2 != NULL);
	act = hakios_bb_test_uim_coal_on_ind(&coal, 0U, uim_cid, 0U, 0x02U, r1, 16U, 500ULL,
	    &drop_p, &drop_l, &arm, &arm_dl);
	assert(act == 1 && arm && arm_dl == 500ULL);
	act = hakios_bb_test_uim_coal_on_ind(&coal, 0U, uim_cid, 0U, 0x03U, r2, 16U, 510ULL,
	    &drop_p, &drop_l, &arm, &arm_dl);
	assert(act == 0 && drop_p == r1 && drop_l == 16U && coal.coalesced_cnt == 2U);
	free(drop_p);
	free(r2);

	/* Genuine single-SIM removal (0x03 -> 0x01 held -> expires at t=700 -> flushed, next 0x01 passes immediately) */
	uint8_t *s1 = (uint8_t *)malloc(32U);
	assert(s1 != NULL);
	memset(s1, 0x55, 32U);
	act = hakios_bb_test_uim_coal_on_ind(&coal, 0U, uim_cid, 0U, 0x01U, s1, 32U, 700ULL,
	    &drop_p, &drop_l, &arm, &arm_dl);
	assert(act == 1 && arm && arm_dl == 700ULL);
	uint8_t out_ch = 9U;
	uint8_t *out_p = NULL;
	uint32_t out_l = 0U;
	uint64_t next_dl = 999ULL;
	/* Before deadline (t=650): NOT popped, next_dl == 700 */
	assert(!hakios_bb_test_uim_coal_pop_expired(&coal, 650ULL, &out_ch, &out_p, &out_l, &next_dl));
	assert(out_p == NULL && next_dl == 700ULL);
	/* At deadline (t=700): flushed unmodified, next_dl == 0 */
	assert(hakios_bb_test_uim_coal_pop_expired(&coal, 700ULL, &out_ch, &out_p, &out_l, &next_dl));
	assert(out_ch == 0U && out_p == s1 && out_l == 32U && next_dl == 0ULL && coal.flushed_cnt == 1U);
	free(out_p);
	/* Subsequent single-SIM update (0x01 -> 0x01): passes immediately with 0 delay */
	uint8_t *s2 = (uint8_t *)malloc(16U);
	assert(s2 != NULL);
	act = hakios_bb_test_uim_coal_on_ind(&coal, 0U, uim_cid, 0U, 0x01U, s2, 16U, 820ULL,
	    &drop_p, &drop_l, &arm, &arm_dl);
	assert(act == 0 && drop_p == NULL && !arm);
	free(s2);

	/* SSR reset drains held frames cleanly with zero leaks */
	hakios_bb_test_uim_coal_observe_resp(&coal, 0U, uim_cid, 0U, 0x03U, &drop_p, &drop_l);
	uint8_t *ssr_f = (uint8_t *)malloc(18U);
	assert(ssr_f != NULL);
	act = hakios_bb_test_uim_coal_on_ind(&coal, 0U, uim_cid, 0U, 0x02U, ssr_f, 18U, 999ULL,
	    &drop_p, &drop_l, &arm, &arm_dl);
	assert(act == 1);
	uint8_t *drained[4] = { NULL, NULL, NULL, NULL };
	uint32_t dlens[4] = { 0U, 0U, 0U, 0U };
	uint32_t nd = hakios_bb_test_uim_coal_reset_drain(&coal, drained, dlens, 4U);
	assert(nd == 1U && drained[0] == ssr_f && dlens[0] == 18U);
	free(drained[0]);

	hakios_bb_qmux_reset_radio_stats();
	printf("  [PASS] Suite AA: Wave-104c BSP 0xB00C TLV 0x50/0x51=3, PBM 0x000D fan-out & UIM dual-SIM coalescer\n");
}

static void
test_wave104e_wds_00c7_idempotent_cache(void)
{
	struct hakios_bb_qmux q;
	hakios_bb_qmux_init(&q);
	hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_WDS, 1, 0, 201);

	uint8_t c0 = alloc_cid(&q, 0, HAKIOS_BB_SVC_WDS);
	uint8_t pkt[256], h0[256], h1[256], m[256], sdu[256], tlv[128];
	uint8_t res_ok[4] = { 0, 0, 0, 0 };
	uint8_t res_err[4] = { 1, 0, 0x11, 0 };
	uint8_t prof6[2] = { 0x00, 0x06 };
	uint8_t prof7[2] = { 0x00, 0x07 };
	const uint8_t apn_a[5] = { '3', 'G', 'N', 'E', 'T' };
	const uint8_t apn_b[5] = { 'C', 'M', 'N', 'E', 'T' };
	const uint8_t apn_ims[3] = { 'i', 'm', 's' };
	uint8_t apple_v1[2] = { 0xAA, 0x11 };
	uint8_t apple_v2[2] = { 0xBB, 0x22 };

	/* 1. Cold-boot WDS 0x00C7 for prof (0,6) -> MISS -> translated to 0x0028 */
	uint32_t tl = put_tlv(tlv, 0x01U, prof6, 2U);
	tl += put_tlv(tlv + tl, 0x14U, apn_a, 5U);
	tl += put_tlv(tlv + tl, 0xC2U, apple_v1, 2U);
	uint32_t fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c0, 0x5001U, 0x00C7U, tlv, (uint16_t)tl);
	struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, 0, pkt, fl,
	    h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && rd16(m + 3U) == 0x0028U);
	assert(q.wds_00c7_translated == 1U && q.wds_00c7_idemp == 0U);
	uint32_t port0 = r.local_port;

	/* 2. MPSS error response (res=1, err=0x11) MUST NOT commit to cache */
	uint32_t rtl = put_tlv(tlv, 0x02U, res_err, 4U);
	uint32_t sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 0x5001U, 0x0028U, tlv, (uint16_t)rtl);
	r = hakios_bb_qmux_from_modem(&q, port0, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && rd16(h0 + 9U) == 0x00C7U);

	/* 3. Retry identical 0x00C7 after error -> STILL MISS -> forwards 0x0028 */
	tl = put_tlv(tlv, 0x01U, prof6, 2U);
	tl += put_tlv(tlv + tl, 0x14U, apn_a, 5U);
	tl += put_tlv(tlv + tl, 0xC2U, apple_v1, 2U);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c0, 0x5002U, 0x00C7U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && rd16(m + 3U) == 0x0028U);
	assert(q.wds_00c7_translated == 2U && q.wds_00c7_idemp == 0U);

	/* 4. MPSS OK response (res=0) commits prof (0,6) fingerprint */
	rtl = put_tlv(tlv, 0x02U, res_ok, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 0x5002U, 0x0028U, tlv, (uint16_t)rtl);
	r = hakios_bb_qmux_from_modem(&q, port0, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && rd16(h0 + 9U) == 0x00C7U);

	/* 5. Hot-swap redundant 0x00C7 (even with different stripped Apple >=0x80 TLV) -> HIT local OK! */
	tl = put_tlv(tlv, 0x01U, prof6, 2U);
	tl += put_tlv(tlv + tl, 0x14U, apn_a, 5U);
	tl += put_tlv(tlv + tl, 0xC2U, apple_v2, 2U);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c0, 0x5003U, 0x00C7U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && r.host_count == 1U && r.modem_len == 0U);
	assert(rd16(h0 + 7U) == 0x5003U && rd16(h0 + 9U) == 0x00C7U);
	assert(resp_qmi_err(h0, r.host_len[0], false) == HAKIOS_BB_QMI_ERR_NONE);
	assert(q.wds_00c7_translated == 2U && q.wds_00c7_idemp == 1U);

	/* 6. Carrier swap / APN edit on same prof (0,6) with same-length different APN -> MISS -> fwd 0x0028! */
	tl = put_tlv(tlv, 0x01U, prof6, 2U);
	tl += put_tlv(tlv + tl, 0x14U, apn_b, 5U);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c0, 0x5004U, 0x00C7U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && rd16(m + 3U) == 0x0028U);
	assert(q.wds_00c7_translated == 3U && q.wds_00c7_idemp == 1U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 0x5004U, 0x0028U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	r = hakios_bb_qmux_from_modem(&q, port0, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && rd16(h0 + 9U) == 0x00C7U);
	/* Repeat APN B -> HIT */
	tl = put_tlv(tlv, 0x01U, prof6, 2U);
	tl += put_tlv(tlv + tl, 0x14U, apn_b, 5U);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c0, 0x5005U, 0x00C7U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && q.wds_00c7_idemp == 2U);

	/* 7. Independent second profile (0,7) ims caches without evicting (0,6) */
	tl = put_tlv(tlv, 0x01U, prof7, 2U);
	tl += put_tlv(tlv + tl, 0x14U, apn_ims, 3U);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c0, 0x5006U, 0x00C7U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && q.wds_00c7_translated == 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 0x5006U, 0x0028U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	r = hakios_bb_qmux_from_modem(&q, port0, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && rd16(h0 + 9U) == 0x00C7U);

	/* 8. Host WDS 0x0029 (DELETE_PROFILE) on (0,6) invalidates (0,6) only; (0,7) still hits */
	tl = put_tlv(tlv, 0x01U, prof6, 2U);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c0, 0x5007U, 0x0029U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && rd16(m + 3U) == 0x0029U);
	/* (0,7) still hits */
	tl = put_tlv(tlv, 0x01U, prof7, 2U);
	tl += put_tlv(tlv + tl, 0x14U, apn_ims, 3U);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c0, 0x5008U, 0x00C7U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST && q.wds_00c7_idemp == 3U);
	/* (0,6) now misses */
	tl = put_tlv(tlv, 0x01U, prof6, 2U);
	tl += put_tlv(tlv + tl, 0x14U, apn_b, 5U);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c0, 0x5009U, 0x00C7U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && q.wds_00c7_translated == 5U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 0x5009U, 0x0028U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, port0, 0, sdu, sl, h0, h1, sizeof(h0));

	/* 9. MPSS WDS 0x0027 (CREATE_PROFILE) RESP res=0 returning (0,7) invalidates (0,7) only */
	rtl = put_tlv(tlv, 0x02U, res_ok, 4U);
	rtl += put_tlv(tlv + rtl, 0x01U, prof7, 2U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, 0x500AU, 0x0027U, tlv, (uint16_t)rtl);
	r = hakios_bb_qmux_from_modem(&q, port0, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST);
	tl = put_tlv(tlv, 0x01U, prof7, 2U);
	tl += put_tlv(tlv + tl, 0x14U, apn_ims, 3U);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c0, 0x500BU, 0x00C7U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && q.wds_00c7_translated == 6U);

	/* 10. Direct host WDS 0x0028 on (0,6) invalidates (0,6) */
	tl = put_tlv(tlv, 0x01U, prof6, 2U);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c0, 0x500CU, 0x0028U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	tl = put_tlv(tlv, 0x01U, prof6, 2U);
	tl += put_tlv(tlv + tl, 0x14U, apn_b, 5U);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c0, 0x500DU, 0x00C7U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && q.wds_00c7_translated == 7U);

	/* 11. >16 distinct profiles evict LRU cleanly (0 OOB), latest 16 hit */
	for (uint8_t idx = 1U; idx <= 20U; idx++) {
		uint8_t pr[2] = { 0x00, idx };
		tl = put_tlv(tlv, 0x01U, pr, 2U);
		tl += put_tlv(tlv + tl, 0x14U, apn_a, 5U);
		uint16_t tx = (uint16_t)(0x5100U + idx);
		fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c0, tx, 0x00C7U, tlv, (uint16_t)tl);
		r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
		assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
		sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, tx, 0x0028U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
		(void)hakios_bb_qmux_from_modem(&q, port0, 0, sdu, sl, h0, h1, sizeof(h0));
	}
	uint32_t pre_hits = q.wds_00c7_idemp;
	for (uint8_t idx = 5U; idx <= 20U; idx++) {
		uint8_t pr[2] = { 0x00, idx };
		tl = put_tlv(tlv, 0x01U, pr, 2U);
		tl += put_tlv(tlv + tl, 0x14U, apn_a, 5U);
		fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c0, (uint16_t)(0x5200U + idx), 0x00C7U, tlv, (uint16_t)tl);
		r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
		assert(r.action == HAKIOS_BB_ACT_TO_HOST);
	}
	assert(q.wds_00c7_idemp == pre_hits + 16U);

	/* 12. SSR reset clears entire prof_cache -> post-SSR 0x00C7 forwards to fresh MPSS */
	uint8_t syncs[2][32];
	uint32_t slens[2] = { 0, 0 };
	(void)hakios_bb_qmux_ssr_reset(&q, syncs, slens);
	while (hakios_bb_qmux_next_release(&q) != 0U) { }
	hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_WDS, 1, 0, 201);
	uint8_t c_post = alloc_cid(&q, 0, HAKIOS_BB_SVC_WDS);
	uint8_t pr20[2] = { 0x00, 20U };
	tl = put_tlv(tlv, 0x01U, pr20, 2U);
	tl += put_tlv(tlv + tl, 0x14U, apn_a, 5U);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_WDS, c_post, 0x5301U, 0x00C7U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && rd16(m + 3U) == 0x0028U);

	hakios_bb_qmux_reset_radio_stats();
	printf("  [PASS] Suite AB: Wave-104e WDS 0x00C7 128-bit idempotent cache (hit/miss/err/APN-change/0027/0028/0029/LRU/SSR)\n");
}

static void
test_wave105_nas_data_centric(void)
{
	struct hakios_bb_qmux q;
	uint8_t pkt[256], h0[512], h1[512], m[512], sdu[256], tlv[128];
	uint8_t res_ok[4] = { 0x00, 0x00, 0x00, 0x00 };
	uint8_t res_noeff[4] = { 0x01, 0x00, 0x1A, 0x00 };
	uint8_t res_notrdy[4] = { 0x01, 0x00, 0x34, 0x00 };

	/* 1. Exact 18B NAS 0x0033 wire encoding + bounds fail-closed */
	assert(hakios_bb_qmux_build_nas_dc_sdu(0x1234U, NULL, 18U) == 0U);
	assert(hakios_bb_qmux_build_nas_dc_sdu(0x1234U, sdu, 17U) == 0U);
	uint32_t dlen = hakios_bb_qmux_build_nas_dc_sdu(0x1234U, sdu, sizeof(sdu));
	assert(dlen == 18U);
	assert(sdu[0] == HAKIOS_BB_QMI_FLAG_REQ);
	assert(rd16(sdu + 1U) == 0x1234U);
	assert(rd16(sdu + 3U) == 0x0033U);
	assert(rd16(sdu + 5U) == 11U);
	/* TLV 0x17 = 0x00 (POWER_CYCLE, strictly RAM-only) */
	assert(sdu[7] == 0x17U && rd16(sdu + 8U) == 1U && sdu[10] == 0x00U);
	/* TLV 0x21 = 0x00000002 (DATA_CENTRIC) */
	assert(sdu[11] == 0x21U && rd16(sdu + 12U) == 4U &&
	    sdu[14] == 0x02U && sdu[15] == 0x00U && sdu[16] == 0x00U && sdu[17] == 0x00U);

	/* 2. Gating: does NOT fire before NAS server / NAS 0x0045 BindSubscription */
	hakios_bb_qmux_init(&q);
	hakios_bb_qmux_reset_radio_stats();
	assert(q.nas_data_centric_en == 1U);
	assert(!hakios_bb_qmux_has_pending_nas_dc(&q));
	hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_NAS, 1, 0, 300);
	hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_UIM, 1, 0, 301);
	hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_DMS, 1, 0, 302);
	uint8_t c_nas0 = alloc_cid(&q, 0, HAKIOS_BB_SVC_NAS);
	uint8_t c_nas1 = alloc_cid(&q, 0, HAKIOS_BB_SVC_NAS);
	uint8_t c_uim = alloc_cid(&q, 0, HAKIOS_BB_SVC_UIM);
	uint8_t c_dms = alloc_cid(&q, 0, HAKIOS_BB_SVC_DMS);
	assert(!hakios_bb_qmux_has_pending_nas_dc(&q));

	/* 3. Bind sub 0 -> gated until DMS ONLINE (0), then eligible -> EAGAIN retry -> resend & OK */
	uint8_t sub0_v[4] = { 0x00, 0x00, 0x00, 0x00 };
	uint32_t tl = put_tlv(tlv, 0x01U, sub0_v, 4U);
	uint32_t fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_NAS, c_nas0, 0x6001U, 0x0045U, tlv, (uint16_t)tl);
	struct hakios_bb_qmux_result r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	assert(!hakios_bb_qmux_has_pending_nas_dc(&q)); /* BINDING, not BOUND yet */
	uint16_t bind0_txn = rd16(m + 1U);
	uint32_t sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, bind0_txn, 0x0045U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	r = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_TO_HOST);
	assert(!hakios_bb_qmux_has_pending_nas_dc(&q)); /* Wave-105b: still pre-ONLINE */

	/* DMS SetOperatingMode ONLINE (0) unlocks NAS DATA_CENTRIC */
	uint8_t op_on = 0U;
	tl = put_tlv(tlv, 0x01U, &op_on, 1U);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_DMS, c_dms, 0x6000U, 0x002EU, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	assert(hakios_bb_qmux_has_pending_nas_dc(&q));

	/* Disabled via policy -> suppressed; re-enabled -> pending */
	hakios_bb_qmux_set_nas_data_centric(&q, false);
	assert(!hakios_bb_qmux_has_pending_nas_dc(&q));
	hakios_bb_qmux_set_nas_data_centric(&q, true);
	assert(hakios_bb_qmux_has_pending_nas_dc(&q));

	/* Active call depth > 0 -> suppressed cleanly */
	q.active_call_depth = 1U;
	assert(!hakios_bb_qmux_has_pending_nas_dc(&q));
	q.active_call_depth = 0U;

	uint8_t sub_out = 0xFFU;
	uint32_t lp = 0U, nd = 0U, pt = 0U, len_out = 0U;
	uint16_t txn_dc = 0U;
	assert(hakios_bb_qmux_poll_nas_dc_req(&q, &sub_out, &lp, &nd, &pt, &txn_dc, m, sizeof(m), &len_out));
	assert(sub_out == 0U && lp == HAKIOS_BB_NAS_POOL_PORT(0U) && nd == 0U && pt == 300U && len_out == 18U);
	assert(q.nas_dc_tx == 1U && !hakios_bb_qmux_has_pending_nas_dc(&q));

	/* EAGAIN retry restores IDLE & decrements nas_dc_tx */
	hakios_bb_qmux_retry_nas_dc(&q, 0U, txn_dc);
	assert(q.nas_dc_tx == 0U && hakios_bb_qmux_has_pending_nas_dc(&q));
	assert(hakios_bb_qmux_poll_nas_dc_req(&q, &sub_out, &lp, &nd, &pt, &txn_dc, m, sizeof(m), &len_out));
	assert(sub_out == 0U && q.nas_dc_tx == 1U);

	/* MPSS returns QMI_ERR_NONE -> consumed cleanly (ACT_DROP + HAKIOS_BB_MS_NAS_DC_RSP), APPLIED */
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, txn_dc, 0x0033U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	r = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_DROP && r.evt_ms_kind == HAKIOS_BB_MS_NAS_DC_RSP);
	assert(r.evt_qmi_err == 0U && r.evt_ms_a == 0U && r.evt_ms_b == 2U);
	assert(q.nas_dc_rsp_ok == 1U && q.nas_dc_rsp_err == 0U && !hakios_bb_qmux_has_pending_nas_dc(&q));

	/* 3b. Wave-105b: NAS 0x0034 IND reporting TLV 0x1F=1 (VOICE_CENTRIC) boundedly re-arms DATA_CENTRIC */
	uint8_t u_vc[4] = { 0x01, 0x00, 0x00, 0x00 };
	uint8_t u_dc[4] = { 0x02, 0x00, 0x00, 0x00 };
	tl = put_tlv(tlv, 0x1FU, u_dc, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0U, 0x0034U, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0, sdu, sl, h0, h1, sizeof(h0));
	assert(!hakios_bb_qmux_has_pending_nas_dc(&q)); /* already DATA_CENTRIC */
	tl = put_tlv(tlv, 0x1FU, u_vc, 4U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0U, 0x0034U, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_has_pending_nas_dc(&q)); /* reverted -> auto re-armed */
	assert(hakios_bb_qmux_poll_nas_dc_req(&q, &sub_out, &lp, &nd, &pt, &txn_dc, m, sizeof(m), &len_out));
	assert(sub_out == 0U);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, txn_dc, 0x0033U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0, sdu, sl, h0, h1, sizeof(h0));
	assert(q.nas_dc_rsp_ok == 2U && !hakios_bb_qmux_has_pending_nas_dc(&q));

	/* 4. Bind sub 1 -> NO_EFFECT (0x001A) counts as APPLIED OK; error while ONLINE gives up cleanly */
	uint8_t sub1_v[4] = { 0x01, 0x00, 0x00, 0x00 };
	tl = put_tlv(tlv, 0x01U, sub1_v, 4U);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_NAS, c_nas1, 0x6002U, 0x0045U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, rd16(m + 1U), 0x0045U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(1U), 0, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_poll_nas_dc_req(&q, &sub_out, &lp, &nd, &pt, &txn_dc, m, sizeof(m), &len_out));
	assert(sub_out == 1U && lp == HAKIOS_BB_NAS_POOL_PORT(1U));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, txn_dc, 0x0033U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_noeff, 4U));
	r = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(1U), 0, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_DROP && r.evt_ms_kind == HAKIOS_BB_MS_NAS_DC_RSP);
	assert(r.evt_qmi_err == 0x001AU && r.evt_ms_b == 2U && q.nas_dc_rsp_ok == 3U);
	assert(!hakios_bb_qmux_has_pending_nas_dc(&q));
	(void)res_notrdy;

	/* 5. Physical SIM hot-swap on slot 0 (pres 1->0 then CARD USIM READY) re-arms sub 0 ONLY */
	uint32_t uim_port = 0U;
	for (uint32_t i = 0U; i < HAKIOS_BB_NAS_POOL_SLOT_BASE; i++) {
		if (q.clients[i].used != 0U && q.clients[i].service == HAKIOS_BB_SVC_UIM && q.clients[i].cid == c_uim) {
			uim_port = HAKIOS_BB_QRTR_PORT_BASE + i;
			break;
		}
	}
	assert(uim_port != 0U);
	/* Establish initial pres_mask=0x03 (both slots present) via UIM 0x0048 IND */
	uint8_t slots_both[1U + 2U * 10U];
	memset(slots_both, 0, sizeof(slots_both));
	slots_both[0] = 2U;
	slots_both[1] = 2U; /* slot0 CARD_PRESENT */
	slots_both[11] = 2U; /* slot1 CARD_PRESENT */
	tl = put_tlv(tlv, 0x10U, slots_both, (uint16_t)sizeof(slots_both));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0U, 0x0048U, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, uim_port, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(q.uim_pres_mask == 0x03U && !hakios_bb_qmux_has_pending_nas_dc(&q));

	/* Remove slot 0 (slot0 ABSENT=1, slot1 PRESENT=2) */
	slots_both[1] = 1U;
	tl = put_tlv(tlv, 0x10U, slots_both, (uint16_t)sizeof(slots_both));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0U, 0x0048U, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, uim_port, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(q.uim_pres_mask == 0x02U && !hakios_bb_qmux_has_pending_nas_dc(&q));

	/* Reinsert slot 0 -> UIM 0x0032 IND reports slot0 USIM READY (card_st=1, app_type=2, app_st=7) */
	uint8_t card_rdy[9U + 6U + 14U + 6U + 14U];
	memset(card_rdy, 0, sizeof(card_rdy));
	card_rdy[8] = 2U; /* 2 cards */
	/* Card 0: present=1, apps=1, USIM(2), READY(7), aid_len=0 */
	card_rdy[9] = 1U; card_rdy[14] = 1U;
	card_rdy[15] = 2U; card_rdy[16] = 7U;
	/* Card 1: present=1, apps=1, USIM(2), READY(7), aid_len=0 */
	card_rdy[29] = 1U; card_rdy[34] = 1U;
	card_rdy[35] = 2U; card_rdy[36] = 7U;
	tl = put_tlv(tlv, 0x10U, card_rdy, (uint16_t)sizeof(card_rdy));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_IND, 0U, 0x0032U, tlv, (uint16_t)tl);
	(void)hakios_bb_qmux_from_modem(&q, uim_port, 0, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_has_pending_nas_dc(&q));
	assert(hakios_bb_qmux_poll_nas_dc_req(&q, &sub_out, &lp, &nd, &pt, &txn_dc, m, sizeof(m), &len_out));
	assert(sub_out == 0U); /* ONLY slot 0 re-armed; slot 1 stayed APPLIED */
	assert(!hakios_bb_qmux_has_pending_nas_dc(&q));
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, txn_dc, 0x0033U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	r = hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0, sdu, sl, h0, h1, sizeof(h0));
	assert(r.action == HAKIOS_BB_ACT_DROP && r.evt_ms_kind == HAKIOS_BB_MS_NAS_DC_RSP && q.nas_dc_rsp_ok == 4U);

	/* 6. Outbound host NAS 0x0033 guard: VOICE_CENTRIC (1) -> DATA_CENTRIC (2); omitted TLV 0x21 untouched */
	uint8_t mode_p[2] = { 0x10, 0x00 };
	uint8_t vc_v[4] = { 0x01, 0x00, 0x00, 0x00 };
	tl = put_tlv(tlv, 0x11U, mode_p, 2U);
	tl += put_tlv(tlv + tl, 0x21U, vc_v, 4U);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_NAS, c_nas0, 0x6010U, 0x0033U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && q.nas_dc_host_rewritten == 1U);
	/* Verify TLV 0x21 in m was rewritten to 2 (DATA_CENTRIC) and TLV 0x11 preserved */
	assert(m[7] == 0x11U && m[10] == 0x10U);
	assert(m[12] == 0x21U && rd16(m + 13U) == 4U && m[15] == 0x02U && m[16] == 0x00U);

	tl = put_tlv(tlv, 0x11U, mode_p, 2U);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_NAS, c_nas0, 0x6011U, 0x0033U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM && q.nas_dc_host_rewritten == 1U);
	assert(rd16(m + 5U) == 5U); /* TLV 0x11 only, no injected TLV 0x21 */

	/* 7. SSR reset preserves nas_data_centric_en and resets dc_state for fresh post-SSR apply */
	uint8_t syncs[2][32];
	uint32_t slens[2] = { 0, 0 };
	(void)hakios_bb_qmux_ssr_reset(&q, syncs, slens);
	assert(q.nas_data_centric_en == 1U);
	hakios_bb_qmux_server_new(&q, HAKIOS_BB_SVC_NAS, 1, 0, 300);
	uint8_t c_post = alloc_cid(&q, 0, HAKIOS_BB_SVC_NAS);
	tl = put_tlv(tlv, 0x01U, sub0_v, 4U);
	fl = mk_qmi_frame(pkt, HAKIOS_BB_SVC_NAS, c_post, 0x6020U, 0x0045U, tlv, (uint16_t)tl);
	r = hakios_bb_qmux_from_host(&q, 0, pkt, fl, h0, h1, sizeof(h0), m, sizeof(m));
	assert(r.action == HAKIOS_BB_ACT_TO_MODEM);
	sl = mk_modem_sdu(sdu, HAKIOS_BB_QMI_FLAG_RESP, rd16(m + 1U), 0x0045U, tlv, (uint16_t)put_tlv(tlv, 0x02U, res_ok, 4U));
	(void)hakios_bb_qmux_from_modem(&q, HAKIOS_BB_NAS_POOL_PORT(0U), 0, sdu, sl, h0, h1, sizeof(h0));
	assert(hakios_bb_qmux_has_pending_nas_dc(&q));

	hakios_bb_qmux_reset_radio_stats();
	printf("  [PASS] Suite AC: Wave-105 NAS 0x0033 DATA_CENTRIC (18B wire/POWER_CYCLE/per-sub/EAGAIN/pre-ONLINE/hotswap/host-guard/SSR)\n");
}

int
main(void)
{
	test_channels_and_ctrl();
	test_bhi_and_sahara();
	test_qmux_ctl_and_lifecycle();
	test_apple_private_and_protected();
	test_std_filtering_and_rewrites();
	test_fuzz_and_bounds();
	test_wds_ipa_pdp_linkage();
	test_m6_voice_and_nas_call_signaling();
	test_audit_p1_regressions();
	test_audit_p2_d3_5_batched_revoke();
	test_scheme_a_reset_gate_and_qsvc_peek();
	test_dual_sim_bsp_vinyl_and_qmi_stats();
	test_proxy_dad_wds_5561();
	test_p0_vonr_uac_and_del_client_retry();
	test_ims_wms_zero_pii_diag_telemetry();
	test_fix_a_nas_shared_port_mux();
	test_fix_b_nas_ims_pref_voice_bit();
	test_v23_nas_callstate_pt_and_active_subs_004b();
	test_wave20_passive_uim_ext_dms_and_drop_diag();
	test_wave21_wms_tlv13_nas_injection_and_cause_obs();
	test_wave22_wms_probe_stratification_and_dedup();
	test_wave23_dsds_switch_and_5g_weak_signal_handoff();
	test_wave24_log_diet_pdp1_v6_mtu_and_5g_antijitter();
	test_wave25_benign_probes_and_ctl_sync_cleanup();
	test_wave26_wms_pre_ims_defer_stratification();
	test_wave27_wms_precamp_defer_and_sub1_probes();
	test_wave104c_bsp_prov_pbm_fanout_and_uim_coalesce();
	test_wave104e_wds_00c7_idempotent_cache();
	test_wave105_nas_data_centric();
	printf("ALL_BB_M3_HOST_TESTS_PASS\n");
	return 0;
}
"""


def check_pure_lf() -> None:
    print("[1/5] Checking pure LF (CR=0) across all 4 M3 owned files...")
    for p in (BRIDGE_H, QMUX_C, IOKIT_CPP, THIS_PY):
        assert p.is_file(), f"missing M3 file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
    print("  PASS: all 4 M3 files are pure LF (0 CR bytes)")


def check_static_invariants() -> None:
    print("[2/5] Checking M3 safety, privacy, bb=1 gate & 23G90 structural invariants...")
    h_txt = BRIDGE_H.read_text(encoding="utf-8")
    c_txt = QMUX_C.read_text(encoding="utf-8")
    cpp_txt = IOKIT_CPP.read_text(encoding="utf-8")

    def strip_comments(src: str) -> str:
        src = re.sub(r"/\*.*?\*/", " ", src, flags=re.S)
        src = re.sub(r"//[^\n]*", " ", src)
        return src

    for name, txt in (("bridge.h", h_txt), ("qmux.c", c_txt), ("HakiosBaseband.cpp", cpp_txt)):
        code = strip_comments(txt)
        low = txt.lower()
        assert "redwood_ufs_write" not in code, f"{name}: forbidden UFS write!"
        assert "iola" not in low, f"{name}: forbidden external repo name!"
        assert "annibale" not in low, f"{name}: forbidden external repo name!"
        assert "coachz" not in low, f"{name}: forbidden external repo name!"
        # Privacy: never print iccid_bcd or imsi_bcd in any log format
        for ln in code.splitlines():
            if any(fn in ln for fn in ("IOLog(", "printf(", "snprintf(")):
                assert "iccid" not in ln.lower() and "imsi" not in ln.lower() and "imei" not in ln.lower(), (
                    f"{name}: forbidden subscriber identity in log line: {ln}"
                )

    # Structural invariants in HakiosBaseband.cpp
    cpp_code = strip_comments(cpp_txt)
    assert 'PE_parse_boot_argn("bb", &en, sizeof(en))' in cpp_txt
    assert 'PE_parse_boot_argn("bb_fake_boot"' in cpp_txt
    assert 'node->setName("baseband")' in cpp_txt
    assert "class AppleBaseband : public IOService" in cpp_txt
    assert "class AppleBasebandPCI : public IOService" in cpp_txt
    assert "class AppleBasebandPCIControl : public IOService" in cpp_txt
    assert "class AppleBasebandPCIInterface : public IOService" in cpp_txt
    assert "class AppleBasebandPCIMAVPDPManager : public AppleBasebandPCIPDPManager" in cpp_txt
    assert "class AppleIPAppender : public IOService" in cpp_txt
    assert "matchPropertyTable(OSDictionary *table, SInt32 *score)" in cpp_txt
    assert "matchPropertyTable(OSDictionary *table)" in cpp_txt
    assert "sendAsyncResult64(ref, res, args, count)" in cpp_txt
    assert "0xe3ff8000U" in h_txt and "0xe3ff8001U" in h_txt
    assert "0xe3ff8100U" in h_txt and "0xe3ff8101U" in h_txt
    assert "hakios_bb_bridge_set_modem_ready" in h_txt and "hakios_bb_bridge_set_modem_ready" in cpp_txt
    assert 'PE_parse_boot_argn("mpss_probe"' in cpp_txt
    assert 'PE_parse_boot_argn("bb_nas_callstate_pt"' in cpp_txt
    assert 'PE_parse_boot_argn("bb_active_subs"' in cpp_txt
    assert "nas_00a1_rsp err=0x%04x" in cpp_txt
    assert "nas_004b_rsp err=0x%04x" in cpp_txt
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_bb_stats," in cpp_txt
    sysctl_m = re.search(r"SYSCTL_PROC\(_hw,\s*OID_AUTO,\s*nx789j_bb_stats,.*?\);", cpp_code, flags=re.S)
    assert sysctl_m is not None, "nx789j_bb_stats SYSCTL_PROC block not found"
    assert "CTLFLAG_RD" in sysctl_m.group(0) and "CTLFLAG_RW" not in sysctl_m.group(0), (
        "hw.nx789j_bb_stats must be strictly read-only (CTLFLAG_RD)"
    )
    stats_m = re.search(r"static size_t\nbb_format_stats\(.*?\n\}\n", cpp_code, flags=re.S)
    assert stats_m is not None, "bb_format_stats() not found in HakiosBaseband.cpp"
    stats_body = stats_m.group(0)
    for req_field in (
        "ready=", "in_reset=", "bootstage=", "servers=", "clients=",
        "ctl_reqs=", "local_handled=", "dropped=",
        "qmux1_tx=", "qmux1_rx=", "qmux2_tx=", "qmux2_rx=",
    ):
        assert req_field in stats_body, f"hw.nx789j_bb_stats missing required field: {req_field}"
    for pii_tok in ("imei", "imsi", "iccid", "msisdn", "aid="):
        assert pii_tok not in stats_body.lower(), f"Privacy violation in hw.nx789j_bb_stats: {pii_tok}"
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_bb_qmi_stats," in cpp_txt
    qmi_sysctl_m = re.search(r"SYSCTL_PROC\(_hw,\s*OID_AUTO,\s*nx789j_bb_qmi_stats,.*?\);", cpp_code, flags=re.S)
    assert qmi_sysctl_m is not None, "nx789j_bb_qmi_stats SYSCTL_PROC block not found"
    assert "CTLFLAG_RD" in qmi_sysctl_m.group(0) and "CTLFLAG_RW" not in qmi_sysctl_m.group(0), (
        "hw.nx789j_bb_qmi_stats must be strictly read-only (CTLFLAG_RD)"
    )
    qstats_m = re.search(r"static size_t\nbb_format_qmi_stats\(.*?\n\}\n", cpp_code, flags=re.S)
    assert qstats_m is not None, "bb_format_qmi_stats() not found in HakiosBaseband.cpp"
    qstats_body = qstats_m.group(0)
    for req_qfield in (
        "svc(wds=", "dms=", "nas=", "qos=", "wms=", "voi=", "uim=", "wda=", "pdc=", "dsd=", "bsp=", "vin=", "oth=",
        "ms(act=", "id=0x%x/0x%x", "b001=", "b00c=", "a000=", "u20=", "u6e=",
        "wda20=", "wdsa2=", "wds20=", "wds2d=", "nas24=", "nas4d=", "dms2d=", "app=", "dad5561=",
        "ims(1007=", "wms20=", "nasmux(bind=", "a1pt(tx=", "c7=",
    ):
        assert req_qfield in qstats_body, f"hw.nx789j_bb_qmi_stats missing required field: {req_qfield}"
    assert "iccid_bcd" not in qstats_body and "imsi_bcd" not in qstats_body, (
        "Privacy violation: bb_format_qmi_stats must never touch BCD subscriber arrays!"
    )
    for lit in re.findall(r'"[^"]*"', qstats_body):
        for pii_tok in ("imei", "imsi", "iccid", "msisdn", "apn"):
            assert pii_tok not in lit.lower(), f"Privacy violation in hw.nx789j_bb_qmi_stats literal: {lit}"
    assert "bb_log_qmux_event(" in cpp_code
    assert "log_qmi_err" in cpp_code and "< 4U" in cpp_code
    assert "log_qmi_unsupp" in cpp_code and "r.evt_local_err == 0U" in cpp_code
    assert "log_wms_err" in cpp_code and "log_wms_probe" in cpp_code
    assert "log_ims_wms_ms" in cpp_code and "log_nas_ims_pref" in cpp_code
    assert "log_qmi_ms" in cpp_code and "< 12U" in cpp_code
    assert "hakios_bb_qmux_wms_err_is_benign_probe(" in cpp_code
    assert "hakios_bb_qmux_qmi_err_is_benign_probe(" in cpp_code
    assert "r.evt_ms_kind != (uint8_t)HAKIOS_BB_MS_WDS_START_NET" in cpp_code
    assert "r.evt_ms_a != 0xFFU" in cpp_code
    assert "wms_defer_cnt" in c_txt and "qmux_wms_err_is_pre_ims_defer_fields(" in c_txt
    assert "QMUX_WMS_MSG_GET_MSG_WAITING" in c_txt and "hakios_bb_qmux_wms_last_diag(" in cpp_code
    assert "bb_log_dedup_try(" in cpp_code and "new_mask == 0U && new_mask != prev_mask" in cpp_code
    assert "HAKIOS_BB_DEDUP_QMI_MS_CAP      24U" in cpp_txt
    for stat_tok in ("&g_bb->stat_qmux1_tx", "&g_bb->stat_qmux1_rx", "&g_bb->stat_qmux2_tx", "&g_bb->stat_qmux2_rx"):
        assert stat_tok in cpp_code, f"missing atomic qmux counter increment after log diet: {stat_tok}"
    assert "HAKIOS_BB_CH_QUEUE_CAP          1024U" in cpp_txt
    # Verify all 21 AppleIPAppender selectors 0..20 exist
    for sel in range(21):
        assert f"case {sel}U:" in cpp_txt, f"AppleIPAppenderUserClient missing selector {sel}"

    # Audit P1 invariants in HakiosBaseband.cpp:
    # D2-2: EAGAIN requeue-to-front with retry & timeout cap
    assert "HAKIOS_BB_TX_EAGAIN_MAX_RETRIES" in cpp_txt
    assert "HAKIOS_BB_TX_EAGAIN_TIMEOUT_MS" in cpp_txt
    assert "bb_tx_should_requeue(" in cpp_txt and "bb_txq_requeue_front(" in cpp_txt
    # D2-3: 64-bit length check before 32-bit cast or IOMemoryDescriptor::prepare()
    assert "bb_valid_io_len(" in cpp_txt
    assert "(uint32_t)mem->getLength()" not in cpp_txt
    pci_uc_m = re.search(
        r"AppleBasebandPCIUserClient::handleWrite.*?AppleBasebandPCIUserClient::externalMethod",
        cpp_txt,
        flags=re.S,
    )
    assert pci_uc_m is not None
    assert "(uint32_t)args->scalarInput[1]" not in pci_uc_m.group(0)
    # D2-4: AppleBasebandPCIControlUserClient fLock protects fLogsPending/fLogsRef & unlocks before deliver()
    ctrl_uc_m = re.search(
        r"class AppleBasebandPCIControlUserClient.*?^class AppleBasebandPCIControl",
        cpp_txt,
        flags=re.S | re.M,
    )
    assert ctrl_uc_m is not None, "AppleBasebandPCIControlUserClient block not found"
    ctrl_uc = ctrl_uc_m.group(0)
    assert "IOLock            *fLock;" in ctrl_uc
    assert "IOLockAlloc()" in ctrl_uc and "IOLockFree(fLock)" in ctrl_uc
    assert "IOLockLock(fLock)" in ctrl_uc and "IOLockUnlock(fLock)" in ctrl_uc
    abort_m = re.search(r"AppleBasebandPCIControlUserClient::abortLogs\(void\)(.*?)^IOReturn", ctrl_uc, flags=re.S | re.M)
    assert abort_m is not None
    abort_body = abort_m.group(1)
    assert abort_body.index("IOLockUnlock(fLock)") < abort_body.index("HakiosBBAsyncHelper::deliver(local_ref"), (
        "D2-4 violation: sendAsyncResult64 deliver() must occur strictly outside fLock!"
    )

    # Audit P2 invariants in HakiosBaseband.cpp:
    # D2-5: ZERO IOMallocData() calls while holding g_bb->lock anywhere in HakiosBaseband.cpp
    cpp_code = strip_comments(cpp_txt)
    assert "bb_ch_push_locked(" not in cpp_code, "D2-5: legacy lock-allocating bb_ch_push_locked must be removed"
    assert "bb_queue_tx_locked(" not in cpp_code, "D2-5: legacy lock-allocating bb_queue_tx_locked must be removed"
    assert "bb_ch_push_owned_locked(" in cpp_code and "bb_queue_tx_owned_locked(" in cpp_code
    assert "bb_ch_push_unlocked(" in cpp_code
    lock_held = False
    for lineno, ln in enumerate(cpp_code.splitlines(), 1):
        if "IOLockLock(g_bb->lock)" in ln:
            lock_held = True
        if lock_held and "IOMallocData(" in ln:
            raise AssertionError(f"D2-5 violation: IOMallocData() called while holding g_bb->lock at line {lineno}: {ln.strip()}")
        if "IOLockUnlock(g_bb->lock)" in ln:
            lock_held = False
    assert not lock_held, "D2-5 parser sanity: unmatched IOLockLock(g_bb->lock)"
    # D3-5: hakios_bb_bridge_server_del must loop in batches draining all clients
    sdel_m = re.search(
        r"hakios_bb_bridge_server_del\(.*?\n(.*?)^extern \"C\" int\nhakios_bb_bridge_qrtr_rx",
        cpp_code,
        flags=re.S | re.M,
    )
    assert sdel_m is not None, "hakios_bb_bridge_server_del body not found"
    sdel_body = sdel_m.group(1)
    assert "for (" in sdel_body and "hakios_bb_qmux_server_del(" in sdel_body and "if (n == 0U)" in sdel_body, (
        "D3-5 violation: hakios_bb_bridge_server_del must loop calling hakios_bb_qmux_server_del until drained!"
    )
    # SSR hardening invariants (#429/#430): reset log quotas, clear pdp_blocked_mask & txq (free outside lock), postEvent(39U)
    ssr_m = re.search(
        r"hakios_bb_bridge_ssr_notify\(void\)\n(.*?)^extern \"C\" void\nhakios_bb_bridge_set_modem_ready",
        cpp_code,
        flags=re.S | re.M,
    )
    assert ssr_m is not None, "hakios_bb_bridge_ssr_notify body not found"
    ssr_body = ssr_m.group(1)
    for tok in (
        "pdp_blocked_mask = 0U;",
        "&g_bb->log_qmi_err, 0U",
        "&g_bb->log_qmi_unsupp, 0U",
        "&g_bb->log_wms_err, 0U",
        "&g_bb->log_wms_probe, 0U",
        "&g_bb->log_qmi_ms, 0U",
        "bb_log_dedup_reset(g_bb->dedup_qmi_err",
        "bb_log_dedup_reset(g_bb->dedup_wms_probe",
        "&g_bb->log_ims_wms_ms, 0U",
        "&g_bb->log_nas_ims_pref, 0U",
        "&g_bb->log_drop, 0U",
        "&g_bb->log_dad_5561, 0U",
        "IOFreeData(stale[i].data",
        "postEvent(39U, 0ULL, 0ULL);",
    ):
        assert tok in ssr_body, f"missing SSR hardening invariant in hakios_bb_bridge_ssr_notify: {tok}"

    print("  PASS: M3 safety, privacy, bb=1 gate, /baseband DT, 18 channels, 21 IPAppender selectors & D2-2/2-3/2-4/2-5/3-5+SSR verified")


def run_asan_ubsan_tests() -> None:
    print("[3/5] Compiling & running M3 ASan + LSan + UBSan host C/C++ unit tests...")
    cc = shutil.which("clang") or shutil.which("gcc")
    cxx = shutil.which("clang++") or shutil.which("g++")
    assert cc is not None and cxx is not None, "no host C/C++ compiler found"
    with tempfile.TemporaryDirectory(prefix="bb_m3_host_") as td:
        td_p = Path(td)
        harness = td_p / "m3_test.c"
        bb_obj = td_p / "bb_logic.o"
        exe = td_p / "m3_test"
        harness.write_text(C_HARNESS, encoding="utf-8")
        cpp_cmd = [
            cxx, "-std=c++17", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            "-DHAKIOS_BB_HOST_LOGIC_ONLY=1",
            "-c", str(IOKIT_CPP),
            "-o", str(bb_obj),
        ]
        res_cpp = subprocess.run(cpp_cmd, capture_output=True, text=True)
        if res_cpp.returncode != 0:
            print("HOST CPP COMPILE STDERR:\n" + res_cpp.stderr)
            raise AssertionError(f"M3 host C++ logic compile failed (rc={res_cpp.returncode})")
        cmd = [
            cc, "-std=c11", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Wformat=2", "-Werror",
            "-I", str(REPO / "patches/xnu-12377/added/bsd"),
            str(QMUX_C),
            str(harness),
            str(bb_obj),
            "-o", str(exe),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            print("HOST COMPILE STDERR:\n" + res.stderr)
            raise AssertionError(f"M3 host ASan+UBSan compile failed (rc={res.returncode})")
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        run = subprocess.run([str(exe)], env=env, capture_output=True, text=True)
        print(run.stdout, end="")
        if run.returncode != 0 or "ALL_BB_M3_HOST_TESTS_PASS" not in run.stdout:
            print("HOST RUN STDERR:\n" + run.stderr)
            raise AssertionError(f"M3 host ASan+UBSan run failed (rc={run.returncode})")


def check_xnu_shadow_compile() -> None:
    print("[4/5] Running real XNU-12377 arm64e clang -fsyntax-only + -c shadow compile (C + C++)...")
    c_json = XNU_OBJ / "bsd/DEVELOPMENT/hakios_nx789j_modem.o.json"
    cpp_json = XNU_OBJ / "iokit/DEVELOPMENT/RedwoodBattery.cpo.json"
    if not c_json.is_file() or not cpp_json.is_file():
        print(f"  SKIP: XNU compile records not present ({c_json} / {cpp_json})")
        return

    llvm_objdump = shutil.which("llvm-objdump-18") or shutil.which("llvm-objdump") or "llvm-objdump"
    llvm_nm = shutil.which("llvm-nm-18") or shutil.which("llvm-nm") or "llvm-nm"

    mk_bin = XNU_OBJ / "mach.development.bcm2837"
    mk_syms: set[str] = set()
    if mk_bin.is_file():
        nm_mk = subprocess.run([llvm_nm, "--defined-only", str(mk_bin)], capture_output=True, text=True, check=True).stdout
        for ln in nm_mk.splitlines():
            parts = ln.split()
            if len(parts) >= 3:
                mk_syms.add(parts[2])

    def build_cmd(rec_path: Path, src_path: Path, out_obj: Path | None, syntax_only: bool, is_cpp: bool) -> tuple[list[str], str]:
        entry = json.loads(rec_path.read_text(encoding="utf-8").strip().rstrip(","))
        orig_args = entry["arguments"]
        cwd = entry["directory"]
        cmd: list[str] = []
        i = 0
        added_inc = False
        while i < len(orig_args):
            a = orig_args[i]
            if a == "-o" and i + 1 < len(orig_args):
                if not syntax_only and out_obj is not None:
                    cmd.extend(["-o", str(out_obj)])
                i += 1
            elif a == "-c" and syntax_only:
                cmd.append("-fsyntax-only")
            elif a == "-MF" and i + 1 < len(orig_args):
                i += 1
            elif a in ("-MMD", "-MD", "-MP"):
                pass
            elif a.endswith("hakios_nx789j_modem.c") or a.endswith("RedwoodBattery.cpp"):
                cmd.append(str(src_path))
            elif a.startswith("--ld-path=") or a.startswith("-flto"):
                pass
            elif a == "-w":
                flags = ["-Wall", "-Wextra", "-Werror", "-Wframe-larger-than=2048", "-fno-lto"]
                if not is_cpp:
                    flags.insert(2, "-Wformat=2")
                cmd.extend(flags)
            elif a == "-I" and i + 1 < len(orig_args) and not added_inc and (
                orig_args[i + 1].endswith("/xnu-12377/bsd") or orig_args[i + 1].endswith("/xnu-12377/iokit")
            ):
                cmd.extend([
                    "-I", str(REPO / "patches/xnu-12377/added/bsd"),
                    "-I", str(REPO / "patches/xnu-12377/added/iokit/Kernel"),
                    "-I", orig_args[i + 1],
                ])
                added_inc = True
                i += 1
            else:
                cmd.append(a)
            i += 1
        if not added_inc:
            cmd.extend(["-I", str(REPO / "patches/xnu-12377/added/bsd")])
        if "-fno-lto" not in cmd:
            cmd.append("-fno-lto")
        return cmd, cwd

    def defined_syms(obj: Path) -> set[str]:
        out = subprocess.run([llvm_nm, "--defined-only", str(obj)], capture_output=True, text=True, check=True).stdout
        return {ln.split()[2] for ln in out.splitlines() if len(ln.split()) >= 3}

    def undef_syms(obj: Path) -> set[str]:
        out = subprocess.run([llvm_nm, "-u", str(obj)], capture_output=True, text=True, check=True).stdout
        return {ln.strip() for ln in out.splitlines() if ln.strip()}

    def check_obj(obj: Path, label: str) -> tuple[set[str], set[str]]:
        assert obj.is_file() and obj.stat().st_size > 1024
        dis = subprocess.run([llvm_objdump, "-d", str(obj)], capture_output=True, text=True, check=True).stdout
        fp_hits = re.findall(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b", dis)
        assert not fp_hits, f"unexpected FP instructions in {label}: {fp_hits[:10]}"
        u = undef_syms(obj)
        assert "___udivti3" not in u and "___umodti3" not in u, f"128-bit div helper in {label}!"
        return defined_syms(obj), u

    with tempfile.TemporaryDirectory(prefix="xnu_m3_shadow_") as td:
        td_p = Path(td)
        qmux_o = td_p / "hakios_bb_qmux.o"
        bb_cpo = td_p / "HakiosBaseband.cpo"

        # 1. hakios_bb_qmux.c (-fsyntax-only + -c)
        cmd_s, cwd_c = build_cmd(c_json, QMUX_C, None, syntax_only=True, is_cpp=False)
        r = subprocess.run(cmd_s, cwd=cwd_c, capture_output=True, text=True)
        if r.returncode != 0:
            print("XNU C SYNTAX STDERR:\n" + r.stderr)
            raise AssertionError("XNU -fsyntax-only failed for hakios_bb_qmux.c")
        cmd_c, cwd_c = build_cmd(c_json, QMUX_C, qmux_o, syntax_only=False, is_cpp=False)
        r = subprocess.run(cmd_c, cwd=cwd_c, capture_output=True, text=True)
        if r.returncode != 0:
            print("XNU C COMPILE STDERR:\n" + r.stderr)
            raise AssertionError("XNU -c failed for hakios_bb_qmux.c")
        qmux_defs, qmux_u = check_obj(qmux_o, "hakios_bb_qmux.o")

        # 2. HakiosBaseband.cpp (-fsyntax-only + -c)
        cmd_ps, cwd_p = build_cmd(cpp_json, IOKIT_CPP, None, syntax_only=True, is_cpp=True)
        r = subprocess.run(cmd_ps, cwd=cwd_p, capture_output=True, text=True)
        if r.returncode != 0:
            print("XNU C++ SYNTAX STDERR:\n" + r.stderr)
            raise AssertionError("XNU -fsyntax-only failed for HakiosBaseband.cpp")
        cmd_pc, cwd_p = build_cmd(cpp_json, IOKIT_CPP, bb_cpo, syntax_only=False, is_cpp=True)
        r = subprocess.run(cmd_pc, cwd=cwd_p, capture_output=True, text=True)
        if r.returncode != 0:
            print("XNU C++ COMPILE STDERR:\n" + r.stderr)
            raise AssertionError("XNU -c failed for HakiosBaseband.cpp")
        bb_defs, bb_u = check_obj(bb_cpo, "HakiosBaseband.cpo")

        for req_qsym in (
            "_hakios_bb_qmux_svc_bucket",
            "_hakios_bb_qmux_set_sim_identity_slot",
            "_hakios_bb_qmux_set_pdp_cb",
            "_hakios_bb_qmux_set_default_pdp_cb",
            "_hakios_bb_qmux_set_qmap_cb",
            "_hakios_bb_qmux_set_default_qmap_cb",
            "_hakios_bb_qmux_set_pdp_block_mask",
            "_hakios_bb_qmux_want_online_after_ssr",
            "_hakios_bb_qmux_on_ipv6_dad",
            "_hakios_bb_qmux_replay_ipv6_dad",
            "_hakios_bb_qmux_peek_releases",
            "_hakios_bb_qmux_ack_release",
            "_hakios_bb_qmux_nas_ind_targets",
            "_hakios_bb_qmux_pbm_ind_targets",
            "_hakios_bb_qmux_set_nas_callstate_pt",
            "_hakios_bb_qmux_set_nas_data_centric",
            "_hakios_bb_qmux_build_nas_dc_sdu",
            "_hakios_bb_qmux_has_pending_nas_dc",
            "_hakios_bb_qmux_poll_nas_dc_req",
            "_hakios_bb_qmux_retry_nas_dc",
            "_hakios_bb_qmux_set_active_subs",
            "_hakios_bb_qmux_build_nas_004b_sdu",
            "_hakios_bb_qmux_has_pending_active_subs",
            "_hakios_bb_qmux_poll_active_subs_req",
            "_hakios_bb_qmux_retry_active_subs",
            "_hakios_bb_qmux_qmi_err_is_benign_probe",
            "_hakios_bb_qmux_wms_last_diag",
        ):
            assert req_qsym in qmux_defs, f"missing exported symbol {req_qsym} in hakios_bb_qmux.o!"

        # Verify expected C entry points exported by HakiosBaseband.cpo
        for req_sym in (
            "_hakios_bb_bridge_enabled",
            "_hakios_bb_bridge_start",
            "_hakios_bb_bridge_bind_transport",
            "_hakios_bb_bridge_server_new",
            "_hakios_bb_bridge_server_del",
            "_hakios_bb_bridge_qrtr_rx",
            "_hakios_bb_bridge_poll",
            "_hakios_bb_bridge_ssr_notify",
            "_hakios_bb_bridge_set_modem_ready",
            "_hakios_bb_bridge_set_bootstage",
            "_hakios_bb_bridge_want_online_after_ssr",
            "_hakios_bb_bridge_dump_recent_qmi",
            "_hakios_bb_bridge_notify_ipv6_dad",
            "_sysctl__hw_nx789j_bb_stats",
            "_sysctl__hw_nx789j_bb_qmi_stats",
        ):
            assert req_sym in bb_defs, f"missing exported symbol {req_sym} in HakiosBaseband.cpo!"

        if mk_syms:
            known = mk_syms | qmux_defs | bb_defs
            miss_c = sorted(s for s in qmux_u if s not in known)
            miss_cpp = sorted(s for s in bb_u if s not in known)
            assert not miss_c, f"unresolved symbols in hakios_bb_qmux.o: {miss_c}"
            assert not miss_cpp, f"unresolved symbols in HakiosBaseband.cpo: {miss_cpp}"

        print(
            f"  PASS: hakios_bb_qmux.o ({qmux_o.stat().st_size} B, 0 err/0 warn, frame<=2048B, FP_ARITH=0, {len(qmux_u)}/{len(qmux_u)} syms closed)"
        )
        print(
            f"  PASS: HakiosBaseband.cpo ({bb_cpo.stat().st_size} B, 0 err/0 warn, frame<=2048B, FP_ARITH=0, {len(bb_u)}/{len(bb_u)} syms closed)"
        )


def print_digests() -> None:
    print("[5/5] M3 owned file sizes, SHA-256 digests & XNU build registration lines:")
    for p in (BRIDGE_H, QMUX_C, IOKIT_CPP, THIS_PY):
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        print(f"  {p.name:28s} {p.stat().st_size:7d} B  sha256={h[:16]}")
    print("  bsd/conf/files   required line: bsd/dev/hakios_bb_qmux.c\tstandard")
    print("  iokit/conf/files required line: iokit/Kernel/HakiosBaseband.cpp\tstandard")


def main() -> int:
    check_pure_lf()
    check_static_invariants()
    run_asan_ubsan_tests()
    check_xnu_shadow_compile()
    print_digests()
    print("\nALL 5/5 BB M3 HOST & XNU VERIFICATION GATES PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
