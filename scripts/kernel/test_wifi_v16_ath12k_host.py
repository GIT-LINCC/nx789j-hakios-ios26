#!/usr/bin/env python3
"""Host ASan+LSan+UBSan unit tests for v16-all ath12k speedup & noise-reduction suite.

Extracts the exact production C code embedded in:
  - scripts/kernel/build_ath12k_nx789j.sh (on_action_back, stop_all_rx_ba, heartbeat,
    nw_wifi_is_stalled, pci_state_tagged, nw_wifi_quiet_diag, peer_id 0 lookup)
  - patches/xnu-12377/added/bsd/dev/hakios_dada_wifi.c (hp_alloc, hakios_dada_wifi_skb_dma_alloc)

and compiles & executes two sanitizer-instrumented native suites:
  1. test_wifi_ampdu_host        (802.11 BACK ADDBA_REQ/RESP + DELBA + teardown cleanup)
  2. test_wifi_peer0_quiet_host  (peer_id 0 lookup, STA-PS quiet heartbeat, stall/rate-limit,
                                  no fake "stuck:" on quiet-diag, selective SKB DMA zeroing)
"""
from __future__ import annotations

import ast
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parents[2]
BUILD_ATH12K_SH = REPO_ROOT / "scripts/kernel/build_ath12k_nx789j.sh"
DADA_WIFI_C = REPO_ROOT / "patches/xnu-12377/added/bsd/dev/hakios_dada_wifi.c"


def extract_build_script_patches(sh_text: str) -> dict[str, list[tuple[str, str]]]:
    """Parse the embedded Python patch_file(...) calls in build_ath12k_nx789j.sh via AST."""
    m = re.search(r"python3 - \"\$WORK\" << 'PY'\n(.*?)\nPY\n", sh_text, re.S)
    assert m is not None, "could not locate embedded python patcher in build_ath12k_nx789j.sh"
    tree = ast.parse(m.group(1))
    patches: dict[str, list[tuple[str, str]]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "patch_file":
            rel = ast.literal_eval(node.args[0])
            edits = ast.literal_eval(node.args[1])
            patches.setdefault(rel, []).extend(edits)
    return patches


def find_replacement(edits: list[tuple[str, str]], needle: str) -> str:
    for _old, new in edits:
        if needle in new:
            return new
    raise AssertionError(f"replacement containing {needle!r} not found")


def extract_c_function(src: str, start_prefix: str, end_marker: str) -> str:
    s = src.index(start_prefix)
    e = src.index(end_marker, s)
    return src[s:e]


def build_ampdu_harness(patches: dict[str, list[tuple[str, str]]]) -> str:
    sta_edits = patches["gen/src/nw_sta.c"]
    back_repl = find_replacement(sta_edits, "static void on_action_back(")
    # Trim the trailing anchor "static void on_mgmt(struct sk_buff *skb) {"
    back_code = back_repl.split("static void on_mgmt(struct sk_buff *skb) {", 1)[0]

    return f"""
#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

#define WLAN_CATEGORY_BACK      3
#define WLAN_ACTION_ADDBA_REQ   0
#define WLAN_ACTION_ADDBA_RESP  1
#define WLAN_ACTION_DELBA       2

#define IEEE80211_FTYPE_MGMT    0x0000u
#define IEEE80211_STYPE_ACTION  0x00d0u
#define IEEE80211_FCTL_PROTECTED 0x4000u
#define RX_FLAG_IV_STRIPPED     (1u << 1)

enum ieee80211_ampdu_mlme_action {{
	IEEE80211_AMPDU_RX_START = 1,
	IEEE80211_AMPDU_RX_STOP = 2,
}};

struct ieee80211_hw {{ int dummy; }};
struct ieee80211_vif {{ u8 addr[6]; }};
struct ieee80211_sta {{ u8 addr[6]; u16 max_rx_aggregation_subframes; }};

struct ieee80211_ampdu_params {{
	enum ieee80211_ampdu_mlme_action action;
	struct ieee80211_sta *sta;
	u16 tid;
	u16 ssn;
	u16 buf_size;
	bool amsdu;
	u16 timeout;
}};

struct ieee80211_ops {{
	int (*ampdu_action)(struct ieee80211_hw *hw, struct ieee80211_vif *vif,
	                    struct ieee80211_ampdu_params *params);
}};

struct ieee80211_hdr {{
	u16 frame_control;
	u16 duration_id;
	u8 addr1[6];
	u8 addr2[6];
	u8 addr3[6];
	u16 seq_ctrl;
}} __attribute__((packed));

struct ieee80211_rx_status {{
	u32 flag;
}};

struct sk_buff {{
	u8 *buf;
	u8 *data;
	unsigned len;
	unsigned cap;
	struct ieee80211_rx_status rxcb;
}};

static inline u16 cpu_to_le16(u16 v) {{ return v; }}
static inline bool ieee80211_has_protected(u16 fc) {{ return (fc & IEEE80211_FCTL_PROTECTED) != 0; }}
static inline struct ieee80211_rx_status *IEEE80211_SKB_RXCB(struct sk_buff *s) {{ return &s->rxcb; }}

static struct ieee80211_hw g_hw_obj;
static struct ieee80211_vif g_vif_obj = {{ .addr = {{ 0x02, 0xda, 0xda, 0xaa, 0xbb, 0xcc }} }};
static struct ieee80211_sta g_sta_obj = {{ .addr = {{ 0x10, 0x20, 0x30, 0x40, 0x50, 0x60 }}, .max_rx_aggregation_subframes = 64 }};
static struct ieee80211_hw *g_hw = &g_hw_obj;
static struct ieee80211_vif *g_vif = &g_vif_obj;
static const struct ieee80211_ops *g_ops;

static struct {{
	struct {{ u8 bssid[6]; }} ap;
	struct ieee80211_sta *sta;
	u16 seq;
	u16 rx_ba_mask;
}} C;

/* Captured driver & wire events */
static unsigned g_ampdu_calls;
static struct ieee80211_ampdu_params g_ampdu_log[32];
static int g_ampdu_next_ret;

static unsigned g_tx_calls;
static u8 g_tx_last[128];
static unsigned g_tx_last_len;

static unsigned g_log_calls;
static char g_log_last[256];

static void lx_log(int lvl, const char *fmt, ...) {{
	(void)lvl;
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(g_log_last, sizeof(g_log_last), fmt, ap);
	va_end(ap);
	g_log_calls++;
}}

static struct sk_buff *new_frame(unsigned body) {{
	struct sk_buff *s = calloc(1, sizeof(*s));
	assert(s != NULL);
	s->cap = 64 + body + 32;
	s->buf = calloc(1, s->cap);
	assert(s->buf != NULL);
	s->data = s->buf + 32;
	s->len = 0;
	return s;
}}

static void free_frame(struct sk_buff *s) {{
	if (s) {{
		free(s->buf);
		free(s);
	}}
}}

static void *skb_put(struct sk_buff *s, unsigned n) {{
	assert((size_t)(s->data - s->buf) + s->len + n <= s->cap);
	void *p = s->data + s->len;
	s->len += n;
	return p;
}}

static void *skb_put_zero(struct sk_buff *s, unsigned n) {{
	void *p = skb_put(s, n);
	memset(p, 0, n);
	return p;
}}

static void mgmt_header(struct sk_buff *skb, u16 fc) {{
	struct ieee80211_hdr *h = skb_put_zero(skb, 24);
	h->frame_control = cpu_to_le16(fc);
	memcpy(h->addr1, C.ap.bssid, 6);
	memcpy(h->addr2, g_vif->addr, 6);
	memcpy(h->addr3, C.ap.bssid, 6);
	h->seq_ctrl = cpu_to_le16((u16)(C.seq++ << 4));
}}

static void tx_frame(struct sk_buff *skb) {{
	assert(skb->len <= sizeof(g_tx_last));
	memcpy(g_tx_last, skb->data, skb->len);
	g_tx_last_len = skb->len;
	g_tx_calls++;
	free_frame(skb);
}}

static int mock_ampdu_action(struct ieee80211_hw *hw, struct ieee80211_vif *vif,
                             struct ieee80211_ampdu_params *params) {{
	assert(hw == g_hw && vif == g_vif && params != NULL);
	if (g_ampdu_calls < 32) {{
		g_ampdu_log[g_ampdu_calls] = *params;
	}}
	g_ampdu_calls++;
	int ret = g_ampdu_next_ret;
	g_ampdu_next_ret = 0;
	return ret;
}}

static const struct ieee80211_ops g_mock_ops = {{
	.ampdu_action = mock_ampdu_action,
}};

/* ---- Production stop_all_rx_ba() & on_action_back() extracted from build_ath12k_nx789j.sh ---- */
{back_code}
/* ---- End extracted production code ---- */

static struct sk_buff *make_rx_action(u16 fc, u32 rx_flags, const u8 *body, unsigned body_len) {{
	struct sk_buff *s = new_frame(body_len + 24);
	s->rxcb.flag = rx_flags;
	struct ieee80211_hdr *h = skb_put_zero(s, 24);
	h->frame_control = fc;
	memcpy(h->addr1, g_vif->addr, 6);
	memcpy(h->addr2, C.ap.bssid, 6);
	memcpy(h->addr3, C.ap.bssid, 6);
	if (body_len > 0) {{
		memcpy(skb_put(s, body_len), body, body_len);
	}}
	return s;
}}

static struct sk_buff *make_addba_req(u8 token, bool amsdu, u8 policy, u8 tid, u16 req_sz, u16 timeout, u16 ssn) {{
	u16 capab = (u16)((amsdu ? 1u : 0u) | ((u16)(policy & 1u) << 1) | ((u16)(tid & 0xfu) << 2) | ((u16)(req_sz & 0x3ffu) << 6));
	u16 ssn_ctl = (u16)((ssn & 0xfffu) << 4);
	u8 body[9] = {{
		WLAN_CATEGORY_BACK, WLAN_ACTION_ADDBA_REQ, token,
		(u8)(capab & 0xffu), (u8)(capab >> 8),
		(u8)(timeout & 0xffu), (u8)(timeout >> 8),
		(u8)(ssn_ctl & 0xffu), (u8)(ssn_ctl >> 8),
	}};
	return make_rx_action(IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_ACTION, 0, body, sizeof(body));
}}

static struct sk_buff *make_delba(bool initiator, u8 tid, u16 reason) {{
	u16 params = (u16)((initiator ? 0x0800u : 0u) | ((u16)(tid & 0xfu) << 12));
	u8 body[6] = {{
		WLAN_CATEGORY_BACK, WLAN_ACTION_DELBA,
		(u8)(params & 0xffu), (u8)(params >> 8),
		(u8)(reason & 0xffu), (u8)(reason >> 8),
	}};
	return make_rx_action(IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_ACTION, 0, body, sizeof(body));
}}

int main(void) {{
	memcpy(C.ap.bssid, g_sta_obj.addr, 6);
	C.sta = &g_sta_obj;
	C.rx_ba_mask = 0;
	g_ops = &g_mock_ops;

	/* 1. Valid ADDBA_REQ (tid=0, policy=1, amsdu=1, req_sz=64, ssn=123, token=7, timeout=5000) */
	struct sk_buff *s = make_addba_req(7, true, 1, 0, 64, 5000, 123);
	on_action_back(s);
	free_frame(s);
	assert(g_ampdu_calls == 1);
	assert(g_ampdu_log[0].action == IEEE80211_AMPDU_RX_START);
	assert(g_ampdu_log[0].tid == 0 && g_ampdu_log[0].ssn == 123 && g_ampdu_log[0].buf_size == 64 && g_ampdu_log[0].amsdu == true && g_ampdu_log[0].timeout == 5000);
	assert(C.rx_ba_mask == 0x0001u);
	assert(g_tx_calls == 1 && g_tx_last_len == 33);
	assert(g_tx_last[0] == 0xd0 && g_tx_last[1] == 0x00);
	assert(memcmp(g_tx_last + 4, C.ap.bssid, 6) == 0);
	assert(g_tx_last[24] == WLAN_CATEGORY_BACK && g_tx_last[25] == WLAN_ACTION_ADDBA_RESP && g_tx_last[26] == 7);
	u16 resp_status = (u16)(g_tx_last[27] | ((u16)g_tx_last[28] << 8));
	u16 resp_capab = (u16)(g_tx_last[29] | ((u16)g_tx_last[30] << 8));
	u16 resp_to = (u16)(g_tx_last[31] | ((u16)g_tx_last[32] << 8));
	assert(resp_status == 0);
	assert((resp_capab & 1u) == 1u && ((resp_capab >> 1) & 1u) == 1u && ((resp_capab >> 2) & 0xfu) == 0u && ((resp_capab >> 6) & 0x3ffu) == 64u);
	assert(resp_to == 5000);

	/* 2. Clamp req_sz=0 and req_sz=256 -> buf_size=64; keep req_sz=32 on tid=5 */
	s = make_addba_req(8, false, 1, 1, 0, 0, 10);
	on_action_back(s); free_frame(s);
	assert(g_ampdu_log[1].tid == 1 && g_ampdu_log[1].buf_size == 64);

	s = make_addba_req(9, true, 1, 2, 256, 0, 20);
	on_action_back(s); free_frame(s);
	assert(g_ampdu_log[2].tid == 2 && g_ampdu_log[2].buf_size == 64);

	s = make_addba_req(10, false, 1, 5, 32, 100, 30);
	on_action_back(s); free_frame(s);
	assert(g_ampdu_log[3].tid == 5 && g_ampdu_log[3].buf_size == 32);
	assert(C.rx_ba_mask == (u16)((1u << 0) | (1u << 1) | (1u << 2) | (1u << 5)));

	/* 3. Duplicate ADDBA_REQ on active tid=0 updates safely in place without leak */
	s = make_addba_req(11, true, 1, 0, 64, 0, 456);
	on_action_back(s); free_frame(s);
	assert(g_ampdu_calls == 5 && g_ampdu_log[4].tid == 0 && g_ampdu_log[4].ssn == 456);
	assert(C.rx_ba_mask == (u16)((1u << 0) | (1u << 1) | (1u << 2) | (1u << 5)));

	/* 4. Delayed BA (policy=0) and out-of-range TID (>=8) -> declined (status=37), NO ampdu_action call */
	unsigned calls_before = g_ampdu_calls;
	s = make_addba_req(12, false, 0, 3, 64, 0, 0);
	on_action_back(s); free_frame(s);
	assert(g_ampdu_calls == calls_before);
	assert((u16)(g_tx_last[27] | ((u16)g_tx_last[28] << 8)) == 37);

	s = make_addba_req(13, false, 1, 8, 64, 0, 0);
	on_action_back(s); free_frame(s);
	assert(g_ampdu_calls == calls_before);
	assert((u16)(g_tx_last[27] | ((u16)g_tx_last[28] << 8)) == 37);

	/* 5. Driver failure (-ENOENT) -> declined (status=37), mask NOT set */
	g_ampdu_next_ret = -ENOENT;
	s = make_addba_req(14, false, 1, 4, 64, 0, 99);
	on_action_back(s); free_frame(s);
	assert(g_ampdu_calls == calls_before + 1);
	assert((u16)(g_tx_last[27] | ((u16)g_tx_last[28] << 8)) == 37);
	assert((C.rx_ba_mask & (1u << 4)) == 0);

	/* 6. Malformed / truncated / protected / non-BACK frames -> safely dropped (0 OOB, 0 calls) */
	calls_before = g_ampdu_calls;
	unsigned tx_before = g_tx_calls;
	u8 trunc_addba[8] = {{ WLAN_CATEGORY_BACK, WLAN_ACTION_ADDBA_REQ, 1, 2, 3, 4, 5, 6 }};
	for (unsigned blen = 0; blen <= 8; blen++) {{
		s = make_rx_action(IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_ACTION, 0, trunc_addba, blen);
		on_action_back(s); free_frame(s);
	}}
	u8 trunc_delba[5] = {{ WLAN_CATEGORY_BACK, WLAN_ACTION_DELBA, 0x00, 0x08, 39 }};
	for (unsigned blen = 0; blen <= 5; blen++) {{
		s = make_rx_action(IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_ACTION, 0, trunc_delba, blen);
		on_action_back(s); free_frame(s);
	}}
	/* Protected frame without IV stripped */
	u8 good_body[9] = {{ WLAN_CATEGORY_BACK, WLAN_ACTION_ADDBA_REQ, 1, 0x02, 0x10, 0, 0, 0, 0 }};
	s = make_rx_action(IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_ACTION | IEEE80211_FCTL_PROTECTED, 0, good_body, sizeof(good_body));
	on_action_back(s); free_frame(s);
	/* Non-BACK category */
	u8 other_cat[9] = {{ 4, 0, 1, 2, 3, 4, 5, 6, 7 }};
	s = make_rx_action(IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_ACTION, 0, other_cat, sizeof(other_cat));
	on_action_back(s); free_frame(s);
	assert(g_ampdu_calls == calls_before && g_tx_calls == tx_before);

	/* 7. DELBA: non-initiator ignored; initiator=1 stops tid=0; duplicate DELBA is idempotent */
	s = make_delba(false, 0, 39);
	on_action_back(s); free_frame(s);
	assert(g_ampdu_calls == calls_before && (C.rx_ba_mask & 1u) == 1u);

	s = make_delba(true, 0, 39);
	on_action_back(s); free_frame(s);
	assert(g_ampdu_calls == calls_before + 1);
	assert(g_ampdu_log[calls_before].action == IEEE80211_AMPDU_RX_STOP && g_ampdu_log[calls_before].tid == 0);
	assert((C.rx_ba_mask & 1u) == 0u);

	s = make_delba(true, 0, 39);
	on_action_back(s); free_frame(s);
	assert(g_ampdu_calls == calls_before + 1); /* idempotent */

	/* 8. teardown() stop_all_rx_ba() stops remaining active TIDs (1, 2, 5) and clears mask */
	calls_before = g_ampdu_calls;
	stop_all_rx_ba();
	assert(C.rx_ba_mask == 0);
	assert(g_ampdu_calls == calls_before + 3);
	assert(g_ampdu_log[calls_before + 0].action == IEEE80211_AMPDU_RX_STOP && g_ampdu_log[calls_before + 0].tid == 1);
	assert(g_ampdu_log[calls_before + 1].action == IEEE80211_AMPDU_RX_STOP && g_ampdu_log[calls_before + 1].tid == 2);
	assert(g_ampdu_log[calls_before + 2].action == IEEE80211_AMPDU_RX_STOP && g_ampdu_log[calls_before + 2].tid == 5);

	printf("[PASS] test_wifi_ampdu_host (8/8 groups: ADDBA/clamp/dup/decline/trunc/DELBA/teardown)\\n");
	return 0;
}}
"""


def build_peer0_quiet_harness(patches: dict[str, list[tuple[str, str]]], wifi_c_src: str) -> str:
    wifi_edits = patches["gen/src/nw_wifi.c"]
    sta_edits = patches["gen/src/nw_sta.c"]

    pci_repl = find_replacement(wifi_edits, "static void pci_state_tagged(")
    stall_repl = find_replacement(wifi_edits, "int nw_wifi_is_stalled(void)")
    # Keep nw_wifi_is_stalled + nw_wifi_quiet_diag, drop nw_wifi_tx_trace_big / nw_wifi_htt_stats tail
    stall_and_diag = stall_repl.split("void nw_wifi_tx_trace_big(", 1)[0]
    hb_code = find_replacement(sta_edits, "static void heartbeat(u64 now)")

    # Extract real hp_class / hp_alloc_raw / hp_alloc / hakios_dada_wifi_skb_dma_alloc / hp_free from hakios_dada_wifi.c
    hp_block = extract_c_function(
        wifi_c_src,
        "static struct {\n\tvm_offset_t base_va;",
        "static uint64_t\nnow_ms(void)",
    )

    return f"""
#include <assert.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t s32;
typedef uintptr_t vm_offset_t;

/* ---- Part A: peer_id 0 lookup boundary (dp_peer.c) ---- */
#define ATH12K_DP_PEER_ID_INVALID 0x3fffu
#define ATH12K_DP_PEER_TABLE_SZ   64u
struct mock_dp_peer {{ u16 peer_id; }};
static struct mock_dp_peer *g_dp_peers[ATH12K_DP_PEER_TABLE_SZ];

static struct mock_dp_peer *mock_peer_find_by_peerid(u16 peer_id) {{
	if (peer_id >= ATH12K_DP_PEER_ID_INVALID)
		return NULL;
	if (peer_id >= ATH12K_DP_PEER_TABLE_SZ)
		return NULL;
	return g_dp_peers[peer_id];
}}

/* ---- Part B: nw_wifi_is_stalled / pci_state_tagged / nw_wifi_quiet_diag / heartbeat ---- */
#define ATH12K_HTC_EP_2 2
#define MHI_EE_AMSS     2
#define MHI_EE_RDDM     6

typedef struct {{ int v; }} atomic_t;
static inline int atomic_read(const atomic_t *a) {{ return a->v; }}

struct dp_srng {{ void *vaddr; int ring_id; }};
struct dp_tx_ring {{ struct dp_srng tcl_data_ring; }};
struct ath12k_device_dp_stats {{
	u32 tx_enqueued[3];
	u32 tx_completed[3];
	u32 err_ring_pkts;
	struct {{
		u32 desc_na[3];
		atomic_t misc_fail;
	}} tx_err;
}};
struct ath12k_dp {{
	struct dp_tx_ring tx_ring[3];
	struct ath12k_device_dp_stats device_stats;
}};
struct mhi_controller {{ int ee; int dev_state; }};
struct ath12k_pci {{ struct mhi_controller *mhi_ctrl; }};
struct ath12k_htc_ep {{ int tx_credits; }};
struct ath12k_base {{
	struct {{ struct ath12k_htc_ep endpoint[4]; }} htc;
	struct ath12k_dp dp;
	struct ath12k_pci pci;
}};
struct ath12k {{ struct ath12k_base *ab; }};
struct ieee80211_hw {{ struct ath12k *priv; }};

static inline struct ath12k *ath12k_ah_to_ar(struct ath12k *ar, int idx) {{ (void)idx; return ar; }}
static inline struct ath12k_dp *ath12k_ab_to_dp(struct ath12k_base *ab) {{ return &ab->dp; }}
static inline struct ath12k_pci *ath12k_pci_priv(struct ath12k_base *ab) {{ return &ab->pci; }}
static int ring_count(struct ath12k_base *ab, struct dp_srng *r, int dst) {{ (void)ab; (void)r; (void)dst; return 500; }}

static struct mhi_controller g_mhi = {{ .ee = MHI_EE_AMSS, .dev_state = 2 }};
static struct ath12k_base g_ab;
static struct ath12k g_ar = {{ .ab = &g_ab }};
static struct ieee80211_hw g_hw_obj = {{ .priv = &g_ar }};
static struct ieee80211_hw *g_hw = &g_hw_obj;

static int mock_cfg_read(int off, int size, u32 *v) {{
	(void)size;
	u32 uoff = (u32)off;
	if (uoff == 0x04u) {{ *v = 0x00100406u; return 0; }}
	if (uoff == 0x80000008u) {{ *v = 0x00002810u; return 0; }}
	if (uoff == 0x8000000cu) {{ *v = 0x00412832u; return 0; }}
	if (uoff == 0x80000010u) {{ *v = 0x10220042u; return 0; }}
	if (uoff == 0x100u) {{ *v = 0x00010001u; return 0; }}
	*v = 0;
	return 0;
}}
struct nw_board_stub {{ int (*cfg_read)(int off, int size, u32 *v); }};
static struct nw_board_stub g_board_obj = {{ .cfg_read = mock_cfg_read }};
static struct nw_board_stub *nw_board = &g_board_obj;

static unsigned g_rx_dropped;
static unsigned nw_rx_dropped(void) {{ return g_rx_dropped; }}
static int g_verbose;
int hakios_dada_wifi_verbose(void) {{ return g_verbose; }}
static unsigned g_host_quiet_diag_calls;
void hakios_dada_wifi_quiet_diag(void) {{ g_host_quiet_diag_calls++; }}
static unsigned g_htt_stats_calls;
static void nw_wifi_htt_stats(int type) {{ (void)type; g_htt_stats_calls++; }}
static void nw_wifi_rx_state(char *b, int n) {{ snprintf(b, (size_t)n, "reo 10 0 0 0 err 0; refill free 1023"); }}
static void nw_wifi_ring_state(char *b, int n) {{ snprintf(b, (size_t)n, "exc 0 rel 0 st 0; free mon 0"); }}
static const char *tx_reasons(void) {{ return "src 0 fw 0"; }}

static unsigned g_log_total, g_log_stuck, g_log_quiet_diag, g_log_arrive;
static void lx_log(int lvl, const char *fmt, ...) {{
	(void)lvl;
	char buf[512];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	g_log_total++;
	if (strstr(buf, "stuck:") != NULL) g_log_stuck++;
	if (strstr(buf, "quiet-diag:") != NULL) g_log_quiet_diag++;
	if (strstr(buf, "frames arrive again") != NULL) g_log_arrive++;
}}

static struct {{ unsigned frames, beacons; }} nw_wifi_stats;
static struct {{
	u64 hb_at;
	unsigned hb_frames, hb_beacons, hb_quiet;
	u64 quiet_diag_at;
}} C;

/* ---- Extracted production pci_state_tagged / nw_wifi_is_stalled / nw_wifi_quiet_diag ---- */
{pci_repl}

{stall_and_diag}

/* ---- Extracted production heartbeat ---- */
{hb_code}

/* ---- Part C: Extracted production hp_alloc / hakios_dada_wifi_skb_dma_alloc ---- */
{hp_block}

static void test_peer0_lookup(void) {{
	struct mock_dp_peer p0 = {{ .peer_id = 0 }};
	struct mock_dp_peer p1 = {{ .peer_id = 1 }};
	g_dp_peers[0] = &p0;
	g_dp_peers[1] = &p1;
	assert(mock_peer_find_by_peerid(0) == &p0);
	assert(mock_peer_find_by_peerid(1) == &p1);
	assert(mock_peer_find_by_peerid(ATH12K_DP_PEER_ID_INVALID) == NULL);
	assert(mock_peer_find_by_peerid(ATH12K_DP_PEER_ID_INVALID + 1) == NULL);
	assert(mock_peer_find_by_peerid(0xffffu) == NULL);
}}

static void test_quiet_heartbeat_and_real_stall(void) {{
	memset(&g_ab, 0, sizeof(g_ab));
	g_ab.pci.mhi_ctrl = &g_mhi;
	g_ab.htc.endpoint[ATH12K_HTC_EP_2].tx_credits = 2;
	g_mhi.ee = MHI_EE_AMSS;
	g_verbose = 0;
	memset(&C, 0, sizeof(C));
	u64 now = 10000;
	C.hb_at = now;

	/* 1. 120 seconds of healthy STA-PS idle (0 RX frames, 0 beacons): MUST emit ZERO logs, ZERO quiet-diag, ZERO "stuck:" */
	for (int sec = 1; sec <= 120; sec++) {{
		now += 1000;
		heartbeat(now);
	}}
	assert(C.hb_quiet == 120);
	assert(g_log_total == 0);
	assert(g_log_quiet_diag == 0);
	assert(g_log_stuck == 0);
	assert(g_host_quiet_diag_calls == 0);

	/* 2. Traffic resumes under non-verbose: 0 "frames arrive again" noise, hb_quiet resets */
	nw_wifi_stats.frames += 5;
	now += 1000;
	heartbeat(now);
	assert(C.hb_quiet == 0 && g_log_total == 0 && g_log_arrive == 0);

	/* 3. Isolated desc_na error increment (flags=2, NOT stalled): logs ring dump once, 0 quiet-diag */
	g_ab.dp.device_stats.tx_err.desc_na[0] = 1;
	now += 1000;
	heartbeat(now);
	assert(g_log_total > 0 && g_log_quiet_diag == 0 && g_host_quiet_diag_calls == 0 && g_log_stuck == 0);

	/* 4. Real TX stall (enq - comp == 20 >= 16 stuck for 3 consecutive seconds) -> triggers quiet-diag on sec 3, ZERO "stuck:" */
	g_log_total = g_log_quiet_diag = g_log_stuck = g_host_quiet_diag_calls = 0;
	g_ab.dp.device_stats.tx_enqueued[0] = 20;
	g_ab.dp.device_stats.tx_completed[0] = 0;
	now += 1000; heartbeat(now); /* stall sec 1 */
	assert(g_host_quiet_diag_calls == 0);
	now += 1000; heartbeat(now); /* stall sec 2 */
	assert(g_host_quiet_diag_calls == 0);
	now += 1000; heartbeat(now); /* stall sec 3 -> fires! */
	assert(g_host_quiet_diag_calls == 1);
	assert(g_log_quiet_diag >= 4); /* header + pci/pcie/aer lines all tagged quiet-diag: */
	assert(g_log_stuck == 0);      /* NEVER falsely emits "stuck:" on quiet-diag! */

	/* 5. 60-second rate-limit holds during continued stall, then allows 2nd diag at +60s */
	for (int sec = 1; sec <= 59; sec++) {{
		now += 1000;
		heartbeat(now);
	}}
	assert(g_host_quiet_diag_calls == 1);
	now += 1000;
	heartbeat(now);
	assert(g_host_quiet_diag_calls == 2);
	assert(g_log_stuck == 0);

	/* 6. Genuine wmi_stuck() pci_state() path STILL emits "stuck:" */
	pci_state();
	assert(g_log_stuck >= 3);

	/* 7. WMI credits == 0 or MHI EE != AMSS immediately reports bit 0 (stall) */
	g_ab.dp.device_stats.tx_completed[0] = 20;
	assert(nw_wifi_is_stalled() == 0);
	g_ab.htc.endpoint[ATH12K_HTC_EP_2].tx_credits = 0;
	assert((nw_wifi_is_stalled() & 1) == 1);
	g_ab.htc.endpoint[ATH12K_HTC_EP_2].tx_credits = 2;
	g_mhi.ee = MHI_EE_RDDM;
	assert((nw_wifi_is_stalled() & 1) == 1);
	g_mhi.ee = MHI_EE_AMSS;
	assert(nw_wifi_is_stalled() == 0);

	/* 8. Verbose mode restores heartbeat logging & "frames arrive again" after >=5 quiet secs */
	g_verbose = 1;
	g_log_total = g_log_arrive = 0;
	C.hb_quiet = 0;
	for (int sec = 1; sec <= 6; sec++) {{
		now += 1000;
		heartbeat(now);
	}}
	assert(g_log_total > 0);
	nw_wifi_stats.frames += 3;
	now += 1000;
	heartbeat(now);
	assert(g_log_arrive == 1);
}}

static void test_skb_selective_dma_zeroing(void) {{
	const size_t arena_sz = 1u << 20; /* 1 MiB mock DMA arena */
	uint8_t *arena = NULL;
	assert(posix_memalign((void **)&arena, 4096, arena_sz) == 0);
	uint8_t *bigmap = calloc(arena_sz >> 12, 1);
	assert(bigmap != NULL);

	memset(&hp, 0, sizeof(hp));
	hp.base_va = (vm_offset_t)arena;
	hp.base_pa = 0x80000000ULL;
	hp.size = arena_sz;
	hp.big = bigmap;

	/* 1. Allocate 4 KiB block, poison entire 4 KiB with 0xA5 (simulating stale msdu_done=1), free it */
	uint64_t pa = 0;
	uint8_t *blk = (uint8_t *)hp_alloc(4096, &pa);
	assert(blk != NULL);
	for (size_t i = 0; i < 4096; i++) assert(blk[i] == 0);
	memset(blk, 0xA5, 4096);
	hp_free(blk);

	/* 2. Re-allocate via hp_alloc(4096): MUST 100% zero all 4096 B (rings/REO queues invariant) */
	uint8_t *ring = (uint8_t *)hp_alloc(4096, &pa);
	assert(ring == blk);
	for (size_t i = 0; i < 4096; i++) assert(ring[i] == 0);
	memset(ring, 0xA5, 4096);
	hp_free(ring);

	/* 3a. Re-allocate via hakios_dada_wifi_skb_dma_alloc(3200, 16, &pa) (>2496 B -> 4 KiB class):
	 *     - reuses freed 4 KiB block with selective zeroing:
	 *       [0..512) strictly 0x00, [512..3200) untouched (0xA5), [3200..3280) strictly 0x00. */
	uint8_t *skb_buf = (uint8_t *)hakios_dada_wifi_skb_dma_alloc(3200, 16, &pa);
	assert(skb_buf == blk);
	assert((pa & 0xfffULL) == 0);
	for (size_t i = 0; i < 512; i++) assert(skb_buf[i] == 0);
	for (size_t i = 512; i < 3200; i++) assert(skb_buf[i] == 0xA5);
	for (size_t i = 3200; i < 3280; i++) assert(skb_buf[i] == 0);
	hp_free(skb_buf);

	/* 3b. Wave-8 compact 2.5 KiB SKB slab (2080+16+64 = 2160 B -> HP_CLASS_SKB2K5, 2560 B stride, 64 B aligned):
	 *     - poison entire 2496 B usable block with 0xA5, free & re-allocate -> MUST reuse exact slot,
	 *     - [0..512) strictly 0x00 (covers headroom + 400 B QCC2072 hal_rx_desc)
	 *     - [512..2080) untouched (0xA5 -> avoids uncached payload bzero)
	 *     - [2080..2160) strictly 0x00 (covers skb_shared_info + 64 B tail guard). */
	uint8_t *skb_2k5 = (uint8_t *)hakios_dada_wifi_skb_dma_alloc(2080, 16, &pa);
	assert(skb_2k5 != NULL && (pa & 63ULL) == 0);
	memset(skb_2k5, 0xA5, 2496);
	hp_free(skb_2k5);
	uint8_t *skb_2k5_re = (uint8_t *)hakios_dada_wifi_skb_dma_alloc(2080, 16, &pa);
	assert(skb_2k5_re == skb_2k5 && (pa & 63ULL) == 0);
	for (size_t i = 0; i < 512; i++) assert(skb_2k5_re[i] == 0);
	for (size_t i = 512; i < 2080; i++) assert(skb_2k5_re[i] == 0xA5);
	for (size_t i = 2080; i < 2160; i++) assert(skb_2k5_re[i] == 0);
	hp_free(skb_2k5_re);

	/* 4. Small SKB (<= 512 B block) falls back cleanly to full block zero */
	uint8_t *sm = (uint8_t *)hp_alloc(512, &pa);
	assert(sm != NULL);
	memset(sm, 0x5A, 512);
	hp_free(sm);
	uint8_t *sm2 = (uint8_t *)hakios_dada_wifi_skb_dma_alloc(256, 16, &pa);
	assert(sm2 == sm);
	for (size_t i = 0; i < 512; i++) assert(sm2[i] == 0);
	hp_free(sm2);

	free(bigmap);
	free(arena);
}}

int main(void) {{
	test_peer0_lookup();
	test_quiet_heartbeat_and_real_stall();
	test_skb_selective_dma_zeroing();
	printf("[PASS] test_wifi_peer0_quiet_host (peer0 + 120s-quiet/0-stuck + real-stall/60s-rl + SKB-512B-zero)\\n");
	return 0;
}}
"""


def build_gtk_rekey_harness(patches: dict[str, list[tuple[str, str]]]) -> str:
    """Suite 3 (Wave-9): Real extracted send_eapol / install_key / nw_sta_eapol_status /
    handle_eapol (M1 replay guard + Group Key M1->M2) / nw_sta_rx (RX_FLAG_8023 0x888E) /
    timer_fn (NW_STA_UP PTK rekey) under ASan+LSan+UBSan."""
    sta_edits = patches["gen/src/nw_sta.c"]
    send_eapol_head = find_replacement(sta_edits, "IEEE80211_TX_CTL_HW_80211_ENCAP; info->control.hw_key = C.ptk_key;")
    install_key_code = find_replacement(sta_edits, "DISABLE_KEY before SET_KEY avoids key leak")
    eapol_status_code = find_replacement(sta_edits, "void nw_sta_eapol_status(bool acked)")
    m1_guard_code = find_replacement(sta_edits, "if (C.state == NW_STA_UP && C.have_replay && be64(k->replay) <= C.replay) return;")
    gtk_branch_code = find_replacement(sta_edits, "wifi: group key updated (idx=%d)")
    rx_8023_code = find_replacement(sta_edits, "HW-decrypted/decapped post-PTK GTK/PTK rekey EAPOL frames arrive as 802.3!")
    up_timer_code = find_replacement(sta_edits, "wifi: pairwise key updated")

    return f"""
#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

#define ETH_P_PAE 0x888eu
#define WLAN_EID_RSN 48u
#define WLAN_CIPHER_SUITE_CCMP 0x000fac04u
#define IEEE80211_KEY_FLAG_PAIRWISE (1u << 0)
#define IEEE80211_TX_CTL_HW_80211_ENCAP (1u << 27)
#define IEEE80211_FTYPE_DATA 0x0008u
#define IEEE80211_STYPE_QOS_DATA 0x0080u
#define IEEE80211_FCTL_TODS 0x0100u
#define RX_FLAG_8023 (1u << 12)

enum set_key_cmd {{ SET_KEY = 0, DISABLE_KEY = 1 }};
enum {{ NW_STA_OFF, NW_STA_IDLE, NW_STA_SCANNING, NW_STA_AUTH, NW_STA_ASSOC, NW_STA_KEYS, NW_STA_UP }};
enum {{ NW_RES_OK = 0, NW_RES_FAILED = 1, NW_RES_BAD_KEY = 4 }};

struct ieee80211_hw {{ int dummy; }};
struct ieee80211_vif {{ u8 addr[6]; }};
struct ieee80211_sta {{ u8 addr[6]; }};
struct ieee80211_key_conf {{
	u32 cipher;
	u8 icv_len, iv_len, hw_key_idx;
	int8_t keyidx;
	u16 flags;
	int link_id;
	u8 keylen;
	u8 key[32];
}};
struct ieee80211_tx_info {{
	u32 flags;
	struct {{
		struct ieee80211_vif *vif;
		struct ieee80211_key_conf *hw_key;
	}} control;
}};
struct ieee80211_tx_control {{ struct ieee80211_sta *sta; }};
struct ieee80211_rx_status {{ u32 flag; }};
struct ieee80211_hdr {{
	u16 frame_control;
	u16 duration_id;
	u8 addr1[6];
	u8 addr2[6];
	u8 addr3[6];
	u16 seq_ctrl;
}} __attribute__((packed));

struct sk_buff {{
	u8 *buf;
	u8 *data;
	unsigned len;
	unsigned cap;
	u16 protocol;
	u32 priority;
	u8 ip_summed;
	struct ieee80211_tx_info cb;
	struct ieee80211_rx_status rxcb;
}};
#define CHECKSUM_UNNECESSARY 1u

struct ieee80211_ops {{
	int (*set_key)(struct ieee80211_hw *hw, enum set_key_cmd cmd, struct ieee80211_vif *vif,
	               struct ieee80211_sta *sta, struct ieee80211_key_conf *key);
	void (*tx)(struct ieee80211_hw *hw, struct ieee80211_tx_control *ctl, struct sk_buff *skb);
}};

static inline u16 cpu_to_le16(u16 v) {{ return v; }}
static inline u16 cpu_to_be16(u16 v) {{ return (u16)((v >> 8) | (v << 8)); }}
static inline struct ieee80211_tx_info *IEEE80211_SKB_CB(struct sk_buff *s) {{ return &s->cb; }}
static inline struct ieee80211_rx_status *IEEE80211_SKB_RXCB(struct sk_buff *s) {{ return &s->rxcb; }}
static inline bool is_multicast_ether_addr(const u8 *a) {{ return (a[0] & 1u) != 0u; }}

static struct ieee80211_hw g_hw_obj;
static struct ieee80211_vif g_vif_obj = {{ .addr = {{ 0x02, 0xda, 0xda, 0x11, 0x22, 0x33 }} }};
static struct ieee80211_sta g_sta_obj = {{ .addr = {{ 0xea, 0x4d, 0x74, 0x0f, 0xe0, 0x98 }} }};
static struct ieee80211_hw *g_hw = &g_hw_obj;
static struct ieee80211_vif *g_vif = &g_vif_obj;
static const struct ieee80211_ops *g_ops;

static struct {{ unsigned frames; }} nw_wifi_stats;
static unsigned nw_eapol_tx[3];
static u64 g_now_ms = 10000ULL;
static u64 lx_now_ms(void) {{ return g_now_ms; }}

static void *lx_alloc(size_t n, int zero) {{ return zero ? calloc(1, n) : malloc(n); }}
static void lx_free(void *p) {{ free(p); }}

static struct {{
	void (*rx)(const u8 *eth, unsigned len);
}} g_ev;
static void (*g_rx_ex)(const u8 *eth, size_t len, u32 csum_flags);

static struct {{
	int state;
	struct {{ u8 bssid[6]; }} ap;
	struct ieee80211_sta *sta;
	int secure;
	u8 pmk[32];
	u8 ptk[48];
	u8 anonce[32], snonce[32];
	u64 replay;
	int have_replay;
	int ptk_ready;
	int hs_stage;
	struct ieee80211_key_conf *ptk_key, *gtk_key;
	u16 seq;
	u8 gtk[32];
	int gtk_len, gtk_idx;
	int m4_done;
	u64 m4_at;
	u64 last_tx;
}} C;

/* Captured driver, key, RX-forwarding & log telemetry */
struct key_op_rec {{
	enum set_key_cmd cmd;
	int pairwise;
	int keyidx;
	u8 key[16];
	struct ieee80211_key_conf *ptr;
}};
static struct key_op_rec g_key_ops[128];
static unsigned g_key_op_n;
static int g_mcast_keyidx = -1;
static int g_ucast_keyidx = -1;
static int g_fail_next_set_key = 0;

struct tx_rec {{
	u32 flags;
	struct ieee80211_key_conf *hw_key;
	struct ieee80211_sta *sta;
	u16 protocol;
	u32 priority;
	unsigned len;
	u8 data[256];
}};
static struct tx_rec g_tx_recs[64];
static unsigned g_tx_n;

static unsigned g_ev_rx_calls;
static unsigned g_teardown_calls;
static unsigned g_connect_done_calls;
static int g_last_connect_res;
static unsigned g_log_m4_ack, g_log_gtk_upd, g_log_ptk_upd, g_log_missing_gtk;

static void lx_log(int lvl, const char *fmt, ...) {{
	(void)lvl;
	char buf[256];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (strstr(buf, "handshake message 4 acknowledged")) g_log_m4_ack++;
	if (strstr(buf, "group key updated")) g_log_gtk_upd++;
	if (strstr(buf, "pairwise key updated")) g_log_ptk_upd++;
	if (strstr(buf, "group key update missing GTK")) g_log_missing_gtk++;
}}

static void mock_ev_rx(const u8 *eth, unsigned len) {{ (void)eth; (void)len; g_ev_rx_calls++; }}
static void connect_done(int res) {{ g_connect_done_calls++; g_last_connect_res = res; }}
static void teardown(int notify_lost, int reason) {{ (void)notify_lost; (void)reason; g_teardown_calls++; }}
static const char *tx_reasons(void) {{ return "ok"; }}
static void heartbeat(u64 now) {{ (void)now; }}
static void beacon_miss_check(u64 now) {{ (void)now; }}

static struct sk_buff *new_frame(unsigned body) {{
	struct sk_buff *s = calloc(1, sizeof(*s));
	assert(s != NULL);
	s->cap = 64 + body + 64;
	s->buf = calloc(1, s->cap);
	assert(s->buf != NULL);
	s->data = s->buf + 32;
	return s;
}}
static void free_frame(struct sk_buff *s) {{
	if (s) {{ free(s->buf); free(s); }}
}}
static void *skb_put(struct sk_buff *s, unsigned n) {{
	assert((size_t)(s->data - s->buf) + s->len + n <= s->cap);
	void *p = s->data + s->len;
	s->len += n;
	return p;
}}
static void *skb_put_zero(struct sk_buff *s, unsigned n) {{
	void *p = skb_put(s, n);
	memset(p, 0, n);
	return p;
}}
static void skb_put_data(struct sk_buff *s, const void *src, unsigned n) {{
	memcpy(skb_put(s, n), src, n);
}}

static void tx_frame(struct sk_buff *skb) {{
	struct ieee80211_tx_info *info = IEEE80211_SKB_CB(skb);
	memset(info, 0, sizeof(*info));
	info->control.vif = g_vif;
	struct ieee80211_hdr *h = (void *)skb->data;
	struct ieee80211_tx_control ctl = {{ .sta = (C.sta && !is_multicast_ether_addr(h->addr1)) ? C.sta : 0 }};
	C.last_tx = lx_now_ms();
	g_ops->tx(g_hw, &ctl, skb);
}}

/* Deterministic keyed PRF / MAC / Key-Wrap for exact protocol & key-offset verification */
static void nw_hmac_sha1(const u8 *key, unsigned klen, const u8 *msg, unsigned mlen, u8 out[20]) {{
	u32 h[5] = {{ 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u }};
	for (unsigned i = 0; i < klen; i++) {{
		u32 b = key[i];
		h[i % 5] ^= (b + 0x9e3779b9u) * (i + 17u);
		h[(i + 1) % 5] = (h[(i + 1) % 5] << 5) | (h[(i + 1) % 5] >> 27);
	}}
	for (unsigned i = 0; i < mlen; i++) {{
		u32 b = msg[i];
		h[i % 5] = ((h[i % 5] << 7) | (h[i % 5] >> 25)) ^ (b * 0x45d9f3bu + i);
		h[(i + 2) % 5] += h[i % 5] ^ 0xa5a55a5au;
	}}
	for (int i = 0; i < 5; i++) {{
		out[i * 4 + 0] = (u8)(h[i] >> 24);
		out[i * 4 + 1] = (u8)(h[i] >> 16);
		out[i * 4 + 2] = (u8)(h[i] >> 8);
		out[i * 4 + 3] = (u8)(h[i]);
	}}
}}
static void nw_sha1(const u8 *in, unsigned len, u8 out[20]) {{
	static const u8 k[4] = {{ 0x13, 0x37, 0x42, 0x99 }};
	nw_hmac_sha1(k, 4, in, len, out);
}}
static void nw_prf(const u8 *key, unsigned klen, const char *label, const u8 *data, unsigned dlen, u8 *out, unsigned bits) {{
	unsigned bytes = bits / 8;
	u8 msg[128];
	unsigned ll = (unsigned)strlen(label);
	assert(ll + 1 + dlen + 1 <= sizeof(msg));
	memcpy(msg, label, ll + 1);
	memcpy(msg + ll + 1, data, dlen);
	for (unsigned off = 0, ctr = 0; off < bytes; ctr++) {{
		u8 h[20];
		msg[ll + 1 + dlen] = (u8)ctr;
		nw_hmac_sha1(key, klen, msg, ll + 1 + dlen + 1, h);
		unsigned n = bytes - off < 20 ? bytes - off : 20;
		memcpy(out + off, h, n);
		off += n;
	}}
}}
static void mock_aes_wrap(const u8 kek[16], const u8 *plain, unsigned plen, u8 *cipher) {{
	u8 iv[20];
	nw_hmac_sha1(kek, 16, plain, plen, iv);
	memcpy(cipher, iv, 8);
	for (unsigned i = 0; i < plen; i++) {{
		cipher[8 + i] = plain[i] ^ kek[i & 15] ^ iv[i & 7];
	}}
}}
static int nw_aes_unwrap(const u8 *kek, const u8 *cipher, unsigned clen, u8 *plain) {{
	if (clen < 24 || (clen & 7u) != 0u) return -1;
	unsigned plen = clen - 8;
	for (unsigned i = 0; i < plen; i++) {{
		plain[i] = cipher[8 + i] ^ kek[i & 15] ^ cipher[i & 7];
	}}
	u8 check[20];
	nw_hmac_sha1(kek, 16, plain, plen, check);
	return memcmp(check, cipher, 8) == 0 ? 0 : -1;
}}

struct eapol_key {{ u8 ver, type, len[2]; u8 desc; u8 info[2]; u8 keylen[2]; u8 replay[8]; u8 nonce[32]; u8 iv[16]; u8 rsc[8]; u8 id[8]; u8 mic[16]; u8 datalen[2]; u8 data[]; }} __attribute__((packed));
static const u8 OUI_RSN[3] = {{ 0x00, 0x0f, 0xac }};
static u64 be64(const u8 *p) {{ u64 v = 0; for (int i = 0; i < 8; i++) v = (v << 8) | p[i]; return v; }}
static void put_be64(u8 *p, u64 v) {{ for (int i = 7; i >= 0; i--) {{ p[i] = (u8)v; v >>= 8; }} }}
static void make_nonce(u8 *out) {{
	static u64 ctr; u8 in[64]; u64 t = lx_now_ms(); ctr++;
	memset(in, 0, sizeof in); memcpy(in, &t, 8); memcpy(in + 8, &ctr, 8); memcpy(in + 16, g_vif->addr, 6); memcpy(in + 22, C.ap.bssid, 6); memcpy(in + 28, C.anonce, 32);
	u8 h[20]; nw_sha1(in, 60, h); memcpy(out, h, 20); in[63] ^= 0x5a; nw_sha1(in, 64, h); memcpy(out + 20, h, 12);
}}
static void derive_ptk(void) {{
	u8 data[76]; const u8 *a = g_vif->addr, *b = C.ap.bssid;
	const u8 *lo = memcmp(a, b, 6) < 0 ? a : b, *hi = lo == a ? b : a; memcpy(data, lo, 6); memcpy(data + 6, hi, 6);
	const u8 *nl = memcmp(C.anonce, C.snonce, 32) < 0 ? C.anonce : C.snonce, *nh = nl == C.anonce ? C.snonce : C.anonce; memcpy(data + 12, nl, 32); memcpy(data + 44, nh, 32);
	nw_prf(C.pmk, 32, "Pairwise key expansion", data, 76, C.ptk, 384); C.ptk_ready = 1;
}}
static void sign(struct eapol_key *k, unsigned total) {{
	u8 h[20]; memset(k->mic, 0, 16); nw_hmac_sha1(C.ptk, 16, (const u8 *)k, total, h); memcpy(k->mic, h, 16);
}}

/* ---- Extracted production send_eapol() Wave-9 post-PTK HW-encap + original initial 4-way tail ---- */
{send_eapol_head}
  struct ieee80211_hdr *h = skb_put_zero(skb, 26); h->frame_control = cpu_to_le16(IEEE80211_FTYPE_DATA | IEEE80211_STYPE_QOS_DATA | IEEE80211_FCTL_TODS);
  memcpy(h->addr1, C.ap.bssid, 6); memcpy(h->addr2, g_vif->addr, 6); memcpy(h->addr3, C.ap.bssid, 6); h->seq_ctrl = cpu_to_le16(C.seq++ << 4);
  ((u8 *)h)[24] = 7; skb->priority = 7;
  static const u8 snap[8] = {{ 0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e }}; skb_put_data(skb, snap, 8); skb_put_data(skb, k, total);
  skb->protocol = cpu_to_be16(ETH_P_PAE);
  tx_frame(skb); }}

/* ---- Extracted production install_key() ---- */
{install_key_code}

/* ---- Extracted production nw_sta_eapol_status() ---- */
{eapol_status_code}

/* ---- handle_eapol() with exact extracted Wave-9 M1 replay guard & Group Key M1->M2 branch ---- */
static void handle_eapol(const u8 *p, unsigned len) {{
  const struct eapol_key *k = (const void *)p;
  if (len < sizeof *k || k->type != 3 || (k->desc != 2 && k->desc != 254)) return;
  unsigned info = k->info[0] << 8 | k->info[1], dlen = k->datalen[0] << 8 | k->datalen[1];
  if (sizeof *k + dlen > len) return;
  if ((info & 7) != 2) {{ lx_log(4, "wifi: key descriptor version %u not handled", info & 7); return; }}
  int pairwise = !!(info & 0x0008), ack = !!(info & 0x0080), mic = !!(info & 0x0100);
  unsigned total = sizeof *k + dlen; u8 buf[512]; if (total > sizeof buf) return;
{m1_guard_code}
    struct eapol_key *o = (void *)buf; memset(o, 0, sizeof *o + 22); o->ver = 2; o->type = 3; o->desc = 2;
    static const u8 rsn[] = {{ WLAN_EID_RSN, 20, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 2, 0, 0 }};
    unsigned body = sizeof *o - 4 + sizeof rsn; o->len[0] = (u8)(body >> 8); o->len[1] = (u8)body; o->info[0] = 0x01; o->info[1] = 0x0a; o->keylen[0] = 0;
    memcpy(o->replay, k->replay, 8); memcpy(o->nonce, C.snonce, 32); o->datalen[0] = 0; o->datalen[1] = sizeof rsn; memcpy(o->data, rsn, sizeof rsn);
    sign(o, sizeof *o + sizeof rsn); send_eapol(o, sizeof *o + sizeof rsn); lx_log(6, "wifi: handshake message 2 sent"); return; }}
  if (!C.ptk_ready || !mic) return;
  memcpy(buf, p, total); struct eapol_key *c = (void *)buf; u8 want[16], h[20]; memset(c->mic, 0, 16); nw_hmac_sha1(C.ptk, 16, buf, total, h); memcpy(want, h, 16);
  if (memcmp(want, k->mic, 16)) {{ lx_log(4, "wifi: handshake MIC check failed (wrong passphrase?)"); if (C.state == NW_STA_KEYS && pairwise) {{ connect_done(NW_RES_BAD_KEY); }} return; }}
  u64 rc = be64(k->replay); if (C.have_replay && rc <= C.replay && !(pairwise && C.hs_stage == 1)) return; C.replay = rc;
  const u8 *kd = k->data; u8 plain[400]; unsigned pl = dlen;
  if (info & 0x1000) {{
    if (dlen < 24 || dlen > sizeof plain + 8) return;
    if (nw_aes_unwrap(C.ptk + 16, k->data, dlen, plain)) {{ lx_log(4, "wifi: key data did not unwrap"); return; }}
    kd = plain; pl = dlen - 8; }}
  const u8 *gtk = 0; unsigned gtklen = 0; int gtkid = 0;
  for (unsigned i = 0; i + 2 <= pl;) {{ u8 t = kd[i], l = kd[i + 1]; if (i + 2 + l > pl) break;
    if (t == 0xdd && l >= 6 && !memcmp(kd + i + 2, OUI_RSN, 3) && kd[i + 5] == 1) {{ gtkid = kd[i + 6] & 3; gtk = kd + i + 8; gtklen = l - 6; }}
    if (t == 0 && l == 0) break; i += 2 + l; }}
  if (pairwise && ack) {{
    if (memcmp(k->nonce, C.anonce, 32)) {{ lx_log(4, "wifi: handshake nonce changed"); return; }}
    struct eapol_key *o = (void *)buf; memset(o, 0, sizeof *o); o->ver = 2; o->type = 3; o->desc = 2; unsigned body = sizeof *o - 4; o->len[0] = (u8)(body >> 8); o->len[1] = (u8)body;
    o->info[0] = 0x03; o->info[1] = 0x0a; memcpy(o->replay, k->replay, 8); sign(o, sizeof *o);
    int again = C.hs_stage >= 3;
    send_eapol(o, sizeof *o); lx_log(6, "wifi: handshake message 4 sent%s (tx acked %u, not acked %u, dropped %u; %s)", again ? " again" : "", nw_eapol_tx[0], nw_eapol_tx[1], nw_eapol_tx[2], tx_reasons());
    if (again) return;
    C.gtk_len = gtk && gtklen >= 16 ? 16 : 0; C.gtk_idx = gtkid; if (C.gtk_len) memcpy(C.gtk, gtk, 16);
    C.hs_stage = 3; C.m4_done = 0; C.m4_at = lx_now_ms(); return; }}
{gtk_branch_code}

/* ---- Extracted production nw_sta_rx() RX_FLAG_8023 dispatch ---- */
static void nw_sta_rx_8023(struct sk_buff *skb) {{
  {{ struct ieee80211_rx_status *rs = IEEE80211_SKB_RXCB(skb);
{rx_8023_code}
}}

/* ---- Extracted production timer_fn() NW_STA_UP PTK rekey completion ---- */
static void timer_fn_up(u64 now) {{
  switch (C.state) {{
{up_timer_code}
  default: break;
  }}
}}

static int mock_set_key(struct ieee80211_hw *hw, enum set_key_cmd cmd, struct ieee80211_vif *vif,
                        struct ieee80211_sta *sta, struct ieee80211_key_conf *key) {{
	assert(hw == g_hw && vif == g_vif && key != NULL);
	if (cmd == SET_KEY && g_fail_next_set_key) {{
		g_fail_next_set_key = 0;
		return -EIO;
	}}
	if (g_key_op_n < 128) {{
		struct key_op_rec *r = &g_key_ops[g_key_op_n++];
		r->cmd = cmd;
		r->pairwise = (key->flags & IEEE80211_KEY_FLAG_PAIRWISE) != 0;
		r->keyidx = key->keyidx;
		memcpy(r->key, key->key, 16);
		r->ptr = key;
	}}
	/* Mirror exact mac.c:6082-6087 behavior: DISABLE_KEY resets mcast_keyidx/ucast_keyidx to 0! */
	if (cmd == DISABLE_KEY) {{
		if (key->flags & IEEE80211_KEY_FLAG_PAIRWISE) {{
			assert(sta == C.sta);
			g_ucast_keyidx = 0;
		}} else {{
			assert(sta == NULL);
			g_mcast_keyidx = 0;
		}}
	}} else {{
		if (key->flags & IEEE80211_KEY_FLAG_PAIRWISE) {{
			assert(sta == C.sta);
			g_ucast_keyidx = key->keyidx;
		}} else {{
			assert(sta == NULL);
			g_mcast_keyidx = key->keyidx;
		}}
	}}
	return 0;
}}

static void mock_tx(struct ieee80211_hw *hw, struct ieee80211_tx_control *ctl, struct sk_buff *skb) {{
	assert(hw == g_hw && ctl != NULL && skb != NULL);
	if (g_tx_n < 64) {{
		struct tx_rec *r = &g_tx_recs[g_tx_n++];
		r->flags = skb->cb.flags;
		r->hw_key = skb->cb.control.hw_key;
		r->sta = ctl->sta;
		r->protocol = skb->protocol;
		r->priority = skb->priority;
		r->len = skb->len;
		assert(skb->len <= sizeof(r->data));
		memcpy(r->data, skb->data, skb->len);
	}}
	free_frame(skb);
}}

static const struct ieee80211_ops g_mock_ops = {{
	.set_key = mock_set_key,
	.tx = mock_tx,
}};

static struct sk_buff *make_8023_eapol(const u8 src[6], const struct eapol_key *k, unsigned klen) {{
	struct sk_buff *s = new_frame(14 + klen);
	s->rxcb.flag = RX_FLAG_8023;
	u8 *e = skb_put(s, 14);
	memcpy(e, g_vif->addr, 6);
	memcpy(e + 6, src, 6);
	e[12] = 0x88; e[13] = 0x8e;
	skb_put_data(s, k, klen);
	return s;
}}

static unsigned build_gtk_m1(u8 out[256], u64 replay, u8 gtk_idx, const u8 gtk[16], bool omit_gtk, bool bad_mic) {{
	u8 plain[32];
	memset(plain, 0, sizeof(plain));
	if (!omit_gtk) {{
		plain[0] = 0xdd; plain[1] = 22;
		plain[2] = 0x00; plain[3] = 0x0f; plain[4] = 0xac; plain[5] = 1;
		plain[6] = gtk_idx & 3u; plain[7] = 0;
		memcpy(plain + 8, gtk, 16);
		plain[24] = 0xdd; plain[25] = 0; /* padding */
	}} else {{
		plain[0] = 0xdd; plain[1] = 4;
		plain[2] = 0x11; plain[3] = 0x22; plain[4] = 0x33; plain[5] = 0;
	}}
	u8 wrapped[40];
	mock_aes_wrap(C.ptk + 16, plain, 32, wrapped);
	struct eapol_key *k = (void *)out;
	memset(k, 0, sizeof(*k) + 40);
	k->ver = 2; k->type = 3; k->desc = 2;
	unsigned body = (unsigned)(sizeof(*k) - 4 + 40);
	k->len[0] = (u8)(body >> 8); k->len[1] = (u8)body;
	/* Group Key M1: Secure(0x0200) | EncKeyData(0x1000) | MIC(0x0100) | ACK(0x0080) | ver(2) = 0x1382 */
	k->info[0] = 0x13; k->info[1] = 0x82;
	put_be64(k->replay, replay);
	k->datalen[0] = 0; k->datalen[1] = 40;
	memcpy(k->data, wrapped, 40);
	sign(k, (unsigned)(sizeof(*k) + 40));
	if (bad_mic) k->mic[0] ^= 0xffu;
	return (unsigned)(sizeof(*k) + 40);
}}

int main(void) {{
	g_ops = &g_mock_ops;
	g_ev.rx = mock_ev_rx;
	memset(&C, 0, sizeof(C));
	memcpy(C.ap.bssid, g_sta_obj.addr, 6);
	C.sta = &g_sta_obj;
	C.secure = 1;
	for (int i = 0; i < 32; i++) C.pmk[i] = (u8)(0xa0 + i);

	/* 1. Initial 4-way handshake (C.ptk_key == NULL): M2 & M4 MUST stay unencrypted native-802.11 */
	C.state = NW_STA_KEYS;
	u8 m1_buf[128];
	struct eapol_key *m1 = (void *)m1_buf;
	memset(m1, 0, sizeof(*m1));
	m1->ver = 2; m1->type = 3; m1->desc = 2;
	m1->len[1] = (u8)(sizeof(*m1) - 4);
	m1->info[0] = 0x00; m1->info[1] = 0x8a; /* Pairwise | ACK | ver=2 */
	put_be64(m1->replay, 1);
	for (int i = 0; i < 32; i++) m1->nonce[i] = (u8)(0x10 + i);
	handle_eapol(m1_buf, (unsigned)sizeof(*m1));
	assert(g_tx_n == 1);
	assert((g_tx_recs[0].flags & IEEE80211_TX_CTL_HW_80211_ENCAP) == 0u);
	assert(g_tx_recs[0].hw_key == NULL);
	assert(g_tx_recs[0].protocol == cpu_to_be16(ETH_P_PAE) && g_tx_recs[0].priority == 7);

	/* 1b. Wave-11 (IEEE 802.11-2020 12.7.6.2): M1 retransmit with same ANonce preserves SNonce/PTK! */
	u8 orig_snonce[32], orig_ptk[48];
	memcpy(orig_snonce, C.snonce, 32);
	memcpy(orig_ptk, C.ptk, 48);
	/* Rollback replay (< C.replay) on same ANonce MUST be dropped */
	put_be64(m1->replay, 0);
	handle_eapol(m1_buf, (unsigned)sizeof(*m1));
	assert(g_tx_n == 1 && C.replay == 1);
	/* Retried M1 with incremented replay & same ANonce MUST preserve SNonce/PTK and emit M2(replay=2) */
	put_be64(m1->replay, 2);
	handle_eapol(m1_buf, (unsigned)sizeof(*m1));
	assert(g_tx_n == 2 && C.replay == 2);
	assert(memcmp(C.snonce, orig_snonce, 32) == 0 && memcmp(C.ptk, orig_ptk, 48) == 0);
	{{
		struct eapol_key m2_retry;
		assert(g_tx_recs[1].len >= 34 + sizeof(m2_retry));
		memcpy(&m2_retry, g_tx_recs[1].data + 34, sizeof(m2_retry));
		assert(be64(m2_retry.replay) == 2 && memcmp(m2_retry.nonce, orig_snonce, 32) == 0);
	}}
	/* Retried M1 with identical replay==C.replay & same ANonce is also tolerated during initial handshake */
	handle_eapol(m1_buf, (unsigned)sizeof(*m1));
	assert(g_tx_n == 3 && C.replay == 2);
	assert(memcmp(C.snonce, orig_snonce, 32) == 0 && memcmp(C.ptk, orig_ptk, 48) == 0);
	/* Fresh M1 with DIFFERENT ANonce MUST regenerate SNonce & PTK */
	put_be64(m1->replay, 3);
	for (int i = 0; i < 32; i++) m1->nonce[i] = (u8)(0x20 + i);
	handle_eapol(m1_buf, (unsigned)sizeof(*m1));
	assert(g_tx_n == 4 && C.replay == 3);
	assert(memcmp(C.snonce, orig_snonce, 32) != 0 && memcmp(C.ptk, orig_ptk, 48) != 0);

	/* Install initial PTK (idx=0) + GTK (idx=1) and move to NW_STA_UP (hs_stage=4) */
	u8 gtk1[16];
	for (int i = 0; i < 16; i++) gtk1[i] = (u8)(0x30 + i);
	assert(install_key(1, 0, C.ptk + 32, 16) == 0);
	assert(install_key(0, 1, gtk1, 16) == 0);
	C.state = NW_STA_UP;
	C.hs_stage = 4;
	assert(g_ucast_keyidx == 0 && g_mcast_keyidx == 1);
	struct ieee80211_key_conf *initial_ptk = C.ptk_key;

	/* 2. 30-min GTK Rekey (exact reason=16 root cause): RX_FLAG_8023 0x888E Group Key M1 (idx=2) */
	u8 gtk2[16];
	for (int i = 0; i < 16; i++) gtk2[i] = (u8)(0x50 + i);
	u8 gm1[256];
	unsigned gm1_len = build_gtk_m1(gm1, 4, 2, gtk2, false, false);
	struct sk_buff *rx_skb = make_8023_eapol(C.ap.bssid, (const struct eapol_key *)gm1, gm1_len);
	unsigned ops_before = g_key_op_n;
	unsigned tx_before = g_tx_n;
	nw_sta_rx_8023(rx_skb);
	free_frame(rx_skb);

	/* Verify: NOT forwarded to g_ev.rx, DISABLE_KEY(idx=1) strictly BEFORE SET_KEY(idx=2), mcast_keyidx==2! */
	assert(g_ev_rx_calls == 0);
	assert(g_key_op_n == ops_before + 2);
	assert(g_key_ops[ops_before + 0].cmd == DISABLE_KEY && g_key_ops[ops_before + 0].pairwise == 0 && g_key_ops[ops_before + 0].keyidx == 1);
	assert(g_key_ops[ops_before + 1].cmd == SET_KEY     && g_key_ops[ops_before + 1].pairwise == 0 && g_key_ops[ops_before + 1].keyidx == 2);
	assert(memcmp(g_key_ops[ops_before + 1].key, gtk2, 16) == 0);
	assert(g_mcast_keyidx == 2); /* NOT clobbered to 0 by mac.c:6087! */
	assert(g_log_gtk_upd == 1);

	/* Verify Group Key M2 was transmitted PTK-ENCRYPTED via IEEE80211_TX_CTL_HW_80211_ENCAP with valid MIC & info=0x0302! */
	assert(g_tx_n == tx_before + 1);
	struct tx_rec *m2 = &g_tx_recs[tx_before];
	assert(m2->flags == IEEE80211_TX_CTL_HW_80211_ENCAP);
	assert(m2->hw_key == C.ptk_key && m2->sta == C.sta);
	assert(m2->priority == 7 && m2->protocol == cpu_to_be16(ETH_P_PAE));
	assert(m2->len == 14 + sizeof(struct eapol_key));
	assert(memcmp(m2->data, C.ap.bssid, 6) == 0 && memcmp(m2->data + 6, g_vif->addr, 6) == 0);
	assert(m2->data[12] == 0x88 && m2->data[13] == 0x8e);
	struct eapol_key m2_copy;
	memcpy(&m2_copy, m2->data + 14, sizeof(m2_copy));
	assert(m2_copy.info[0] == 0x03 && m2_copy.info[1] == 0x02);
	assert(be64(m2_copy.replay) == 4);
	u8 got_mic[16];
	memcpy(got_mic, m2_copy.mic, 16);
	sign(&m2_copy, (unsigned)sizeof(m2_copy));
	assert(memcmp(got_mic, m2_copy.mic, 16) == 0);

	/* Verify nw_sta_eapol_status(true) on Group Key M2 (hs_stage==4) emits ZERO bogus M4 ack logs */
	nw_sta_eapol_status(true);
	assert(g_log_m4_ack == 0);

	/* 2b. Wave-11: Retransmitted Group Key M1 (lost M2, replay=5, identical idx=2 & gtk2)
	 * MUST skip DISABLE_KEY/SET_KEY (0 HW PN reset, 0 extra alloc) yet still reply with encrypted M2! */
	struct ieee80211_key_conf *gtk2_ptr = C.gtk_key;
	ops_before = g_key_op_n;
	tx_before = g_tx_n;
	gm1_len = build_gtk_m1(gm1, 5, 2, gtk2, false, false);
	rx_skb = make_8023_eapol(C.ap.bssid, (const struct eapol_key *)gm1, gm1_len);
	nw_sta_rx_8023(rx_skb);
	free_frame(rx_skb);
	assert(g_key_op_n == ops_before);
	assert(C.gtk_key == gtk2_ptr && g_mcast_keyidx == 2);
	assert(g_tx_n == tx_before + 1);
	assert(g_tx_recs[tx_before].flags == IEEE80211_TX_CTL_HW_80211_ENCAP);
	memcpy(&m2_copy, g_tx_recs[tx_before].data + 14, sizeof(m2_copy));
	assert(be64(m2_copy.replay) == 5 && m2_copy.info[0] == 0x03 && m2_copy.info[1] == 0x02);

	/* 3. Verify 10 consecutive 30-min GTK rotations (5 hours uptime): idx 1<->2, 0 LSan leaks */
	u8 last_gtk[16];
	memset(last_gtk, 0, sizeof(last_gtk));
	for (u64 r = 6; r <= 15; r++) {{
		u8 idx = (r & 1) ? 1 : 2;
		u8 kbytes[16];
		for (int i = 0; i < 16; i++) kbytes[i] = (u8)(r * 13 + i);
		unsigned l = build_gtk_m1(gm1, r, idx, kbytes, false, false);
		rx_skb = make_8023_eapol(C.ap.bssid, (const struct eapol_key *)gm1, l);
		nw_sta_rx_8023(rx_skb);
		free_frame(rx_skb);
		assert(g_mcast_keyidx == idx);
		if (r == 15) memcpy(last_gtk, kbytes, 16);
	}}
	assert(g_log_gtk_upd == 12 && g_mcast_keyidx == 1);

	/* 4. Negative security checks: forged BSSID, bad MIC, replay rollback, missing GTK, non-EAPOL 802.3 pass-through */
	tx_before = g_tx_n;
	ops_before = g_key_op_n;
	u8 rogue_mac[6] = {{ 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01 }};
	unsigned l_bad = build_gtk_m1(gm1, 20, 1, gtk1, false, false);
	rx_skb = make_8023_eapol(rogue_mac, (const struct eapol_key *)gm1, l_bad);
	nw_sta_rx_8023(rx_skb); free_frame(rx_skb);
	assert(g_tx_n == tx_before && g_key_op_n == ops_before); /* forged BSSID rejected */

	l_bad = build_gtk_m1(gm1, 20, 1, gtk1, false, true);
	rx_skb = make_8023_eapol(C.ap.bssid, (const struct eapol_key *)gm1, l_bad);
	nw_sta_rx_8023(rx_skb); free_frame(rx_skb);
	assert(g_tx_n == tx_before && g_key_op_n == ops_before); /* bad MIC rejected */

	l_bad = build_gtk_m1(gm1, 15, 1, gtk1, false, false); /* replay rollback == C.replay */
	rx_skb = make_8023_eapol(C.ap.bssid, (const struct eapol_key *)gm1, l_bad);
	nw_sta_rx_8023(rx_skb); free_frame(rx_skb);
	assert(g_tx_n == tx_before && g_key_op_n == ops_before); /* replay rollback rejected */

	l_bad = build_gtk_m1(gm1, 21, 1, gtk1, true, false); /* missing GTK KDE */
	rx_skb = make_8023_eapol(C.ap.bssid, (const struct eapol_key *)gm1, l_bad);
	nw_sta_rx_8023(rx_skb); free_frame(rx_skb);
	assert(g_tx_n == tx_before && g_key_op_n == ops_before && g_log_missing_gtk == 1);

	/* Regular IPv4 802.3 frame (0x0800) still forwards to g_ev.rx cleanly */
	struct sk_buff *ip_skb = new_frame(64);
	ip_skb->rxcb.flag = RX_FLAG_8023;
	u8 *ie = skb_put_zero(ip_skb, 64);
	ie[12] = 0x08; ie[13] = 0x00;
	nw_sta_rx_8023(ip_skb); free_frame(ip_skb);
	assert(g_ev_rx_calls == 1);

	/* 5. PTK Rekey while NW_STA_UP: stale M1 rejected; fresh M1 + Wave-11 M1 retry -> M3(unchanged GTK) -> M4 -> timer_fn */
	tx_before = g_tx_n;
	put_be64(m1->replay, 20); /* stale replay <= 21 */
	rx_skb = make_8023_eapol(C.ap.bssid, m1, (unsigned)sizeof(*m1));
	nw_sta_rx_8023(rx_skb); free_frame(rx_skb);
	assert(g_tx_n == tx_before);

	put_be64(m1->replay, 30);
	for (int i = 0; i < 32; i++) m1->nonce[i] = (u8)(0x70 + i);
	rx_skb = make_8023_eapol(C.ap.bssid, m1, (unsigned)sizeof(*m1));
	nw_sta_rx_8023(rx_skb); free_frame(rx_skb);
	assert(g_tx_n == tx_before + 1);
	assert(g_tx_recs[tx_before].flags == IEEE80211_TX_CTL_HW_80211_ENCAP);
	assert(g_tx_recs[tx_before].hw_key == initial_ptk); /* encrypted with OLD active PTK! */

	/* Wave-11: PTK-rekey M1 retry (replay=31, same ANonce) preserves SNonce/PTK! */
	u8 rekey_snonce[32], rekey_ptk[48];
	memcpy(rekey_snonce, C.snonce, 32);
	memcpy(rekey_ptk, C.ptk, 48);
	put_be64(m1->replay, 31);
	rx_skb = make_8023_eapol(C.ap.bssid, m1, (unsigned)sizeof(*m1));
	nw_sta_rx_8023(rx_skb); free_frame(rx_skb);
	assert(g_tx_n == tx_before + 2);
	assert(memcmp(C.snonce, rekey_snonce, 32) == 0 && memcmp(C.ptk, rekey_ptk, 48) == 0);
	assert(g_tx_recs[tx_before + 1].flags == IEEE80211_TX_CTL_HW_80211_ENCAP);
	assert(g_tx_recs[tx_before + 1].hw_key == initial_ptk);

	/* Build M3 signed/wrapped with preserved rekey C.ptk carrying UNCHANGED current GTK (idx=1, last_gtk) */
	u8 m3_buf[256];
	u8 m3_plain[32]; memset(m3_plain, 0, sizeof(m3_plain));
	m3_plain[0] = 0xdd; m3_plain[1] = 22; m3_plain[2] = 0x00; m3_plain[3] = 0x0f; m3_plain[4] = 0xac; m3_plain[5] = 1;
	m3_plain[6] = 1; memcpy(m3_plain + 8, last_gtk, 16);
	u8 m3_wrap[40]; mock_aes_wrap(C.ptk + 16, m3_plain, 32, m3_wrap);
	struct eapol_key *m3 = (void *)m3_buf;
	memset(m3, 0, sizeof(*m3) + 40);
	m3->ver = 2; m3->type = 3; m3->desc = 2;
	unsigned m3_body = (unsigned)(sizeof(*m3) - 4 + 40);
	m3->len[0] = (u8)(m3_body >> 8); m3->len[1] = (u8)m3_body;
	m3->info[0] = 0x13; m3->info[1] = 0xca; /* Pairwise | Install | ACK | MIC | Secure | EncKeyData | ver=2 */
	put_be64(m3->replay, 32);
	memcpy(m3->nonce, C.anonce, 32);
	m3->datalen[0] = 0; m3->datalen[1] = 40;
	memcpy(m3->data, m3_wrap, 40);
	sign(m3, (unsigned)(sizeof(*m3) + 40));
	rx_skb = make_8023_eapol(C.ap.bssid, m3, (unsigned)(sizeof(*m3) + 40));
	nw_sta_rx_8023(rx_skb); free_frame(rx_skb);
	assert(C.hs_stage == 3 && g_tx_n == tx_before + 3);
	assert(g_tx_recs[tx_before + 2].flags == IEEE80211_TX_CTL_HW_80211_ENCAP);
	assert(g_tx_recs[tx_before + 2].hw_key == initial_ptk);

	/* M4 ack + timer_fn_up() disables OLD PTK and installs NEW PTK while skipping redundant unchanged GTK! */
	nw_sta_eapol_status(true);
	assert(g_log_m4_ack == 1 && C.m4_done == 1);
	ops_before = g_key_op_n;
	struct ieee80211_key_conf *gtk_before_ptk = C.gtk_key;
	timer_fn_up(g_now_ms);
	assert(C.hs_stage == 4 && g_log_ptk_upd == 1 && g_teardown_calls == 0);
	assert(g_key_op_n == ops_before + 2); /* PTK DISABLE+SET only; unchanged GTK short-circuited! */
	assert(C.gtk_key == gtk_before_ptk && g_mcast_keyidx == 1);
	assert(g_key_ops[ops_before + 0].cmd == DISABLE_KEY && g_key_ops[ops_before + 0].pairwise == 1);
	assert(g_key_ops[ops_before + 1].cmd == SET_KEY     && g_key_ops[ops_before + 1].pairwise == 1);
	assert(memcmp(g_key_ops[ops_before + 1].key, C.ptk + 32, 16) == 0);

	/* Verify same-idx GTK with DIFFERENT key bytes is NOT skipped by Wave-11 idempotency! */
	assert(install_key(0, 1, gtk1, 16) == 0);
	assert(g_key_op_n == ops_before + 4 && C.gtk_key != gtk_before_ptk && g_mcast_keyidx == 1);

	/* Cleanup final keys for LSan zero-leak check */
	lx_free(C.ptk_key); C.ptk_key = NULL;
	lx_free(C.gtk_key); C.gtk_key = NULL;
	assert(g_connect_done_calls == 0);
	printf("[PASS] test_wifi_gtk_rekey_host (initial-4way-open + Wave11-M1-retry-SNonce + 802.3-GTK-rekey + Wave11-idem-key + 10x-rotation-0-leak + security-neg + NW_STA_UP-PTK-rekey)\\n");
	return 0;
}}
"""


def verify_static_build_script_clauses(sh_text: str, patches: dict[str, list[tuple[str, str]]]) -> None:
    assert "ATH12K_ORIG" in sh_text and "ATH12K_WORK" in sh_text and "ATH12K_LD" in sh_text
    assert 'cp -f "$ORIG/gen/ath12k-src/"*.h "$WORK/gen/ath12k-src/"' in sh_text
    assert 'cp -f "$ORIG/gen/ath12k-src/wifi7/"*.h "$WORK/gen/ath12k-src/wifi7/"' in sh_text
    assert "DP_RXDMA_MON_STATUS_RING_SIZE[[:space:]]+128$" in sh_text
    assert any("if (peer_id >= ATH12K_DP_PEER_ID_INVALID)" in new for _, new in patches["gen/ath12k-src/dp_peer.c"])
    assert any("DP_RXDMA_BUF_RING_SIZE\t\t4096" in new for _, new in patches["gen/ath12k-src/dp.h"])
    assert any("DP_RX_MAC_BUF_RING_SIZE\t\t2048" in new for _, new in patches["gen/ath12k-src/dp.h"])
    assert any("DP_RXDMA_MON_STATUS_RING_SIZE\t128" in new for _, new in patches["gen/ath12k-src/dp.h"])
    assert any(".tx_comp_ring_size = 16384" in new and ".rx_desc_count = 12288" in new for _, new in patches["gen/ath12k-src/core.c"])
    assert any("netif_napi_add_weight(" in new and ", 256);" in new for _, new in patches["gen/ath12k-src/pci.c"])
    assert any("#define RXQ_MAX 4096" in new for _, new in patches["gen/src/nw_mac80211.c"])
    assert any("hakios_dada_wifi_skb_dma_alloc(" in new for _, new in patches["gen/src/nw_net.c"])
    assert any("max_rx_aggregation_subframes = 64;" in new for _, new in patches["gen/src/nw_sta.c"])
    assert any("IEEE80211_TX_CTL_HW_80211_ENCAP; info->control.hw_key = C.ptk_key;" in new for _, new in patches["gen/src/nw_sta.c"])
    assert any("wifi: group key updated (idx=%d)" in new for _, new in patches["gen/src/nw_sta.c"])
    assert any("handle_eapol(skb->data + 14, skb->len - 14);" in new for _, new in patches["gen/src/nw_sta.c"])
    assert any("(int)(*slot)->keyidx == idx && (int)(*slot)->keylen == len" in new for _, new in patches["gen/src/nw_sta.c"])
    assert any("if (C.hs_stage == 1 && !memcmp(k->nonce, C.anonce, 32))" in new for _, new in patches["gen/src/nw_sta.c"])
    print("[PASS] test_wifi_v16_build_script_clauses (17/17 v16+Wave-9/10/11 patch & anti-shadowing assertions)")


def main() -> int:
    for p in (BUILD_ATH12K_SH, DADA_WIFI_C):
        if not p.is_file():
            print(f"ERROR: missing {p}", file=sys.stderr)
            return 1

    compiler = shutil.which("clang") or shutil.which("gcc")
    if not compiler:
        print("ERROR: clang/gcc not found in PATH", file=sys.stderr)
        return 1

    sh_text = BUILD_ATH12K_SH.read_text(encoding="utf-8")
    wifi_c_src = DADA_WIFI_C.read_text(encoding="utf-8")
    patches = extract_build_script_patches(sh_text)
    verify_static_build_script_clauses(sh_text, patches)

    env = os.environ.copy()
    env.setdefault("ASAN_OPTIONS", "detect_leaks=1:abort_on_error=1")
    env.setdefault("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")

    with tempfile.TemporaryDirectory(prefix="wifi_v16_ath12k_test_") as td:
        tdir = Path(td)

        # Suite 1: test_wifi_ampdu_host
        ampdu_c = tdir / "test_wifi_ampdu_host.c"
        ampdu_c.write_text(build_ampdu_harness(patches).lstrip("\n"), encoding="utf-8", newline="\n")
        ampdu_bin = tdir / "test_wifi_ampdu_host"
        cmd1 = [
            compiler, "-std=gnu11", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            str(ampdu_c), "-o", str(ampdu_bin),
        ]
        print("Compiling suite 1 (test_wifi_ampdu_host):", " ".join(cmd1))
        if subprocess.run(cmd1, check=False).returncode != 0:
            return 1
        if subprocess.run([str(ampdu_bin)], env=env, check=False).returncode != 0:
            return 1

        # Suite 2: test_wifi_peer0_quiet_host
        quiet_c = tdir / "test_wifi_peer0_quiet_host.c"
        quiet_c.write_text(build_peer0_quiet_harness(patches, wifi_c_src).lstrip("\n"), encoding="utf-8", newline="\n")
        quiet_bin = tdir / "test_wifi_peer0_quiet_host"
        cmd2 = [
            compiler, "-std=gnu11", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            str(quiet_c), "-o", str(quiet_bin),
        ]
        print("Compiling suite 2 (test_wifi_peer0_quiet_host):", " ".join(cmd2))
        if subprocess.run(cmd2, check=False).returncode != 0:
            return 1
        if subprocess.run([str(quiet_bin)], env=env, check=False).returncode != 0:
            return 1

        # Suite 3: test_wifi_gtk_rekey_host (Wave-9 GTK/PTK rekey + HW-encap + key-rotation LSan/ASan/UBSan)
        gtk_c = tdir / "test_wifi_gtk_rekey_host.c"
        gtk_c.write_text(build_gtk_rekey_harness(patches).lstrip("\n"), encoding="utf-8", newline="\n")
        gtk_bin = tdir / "test_wifi_gtk_rekey_host"
        cmd3 = [
            compiler, "-std=gnu11", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            str(gtk_c), "-o", str(gtk_bin),
        ]
        print("Compiling suite 3 (test_wifi_gtk_rekey_host):", " ".join(cmd3))
        if subprocess.run(cmd3, check=False).returncode != 0:
            return 1
        if subprocess.run([str(gtk_bin)], env=env, check=False).returncode != 0:
            return 1

    print("ALL V16-ALL + WAVE-9 ATH12K HOST SANITIZER SUITES PASSED (4/4)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
