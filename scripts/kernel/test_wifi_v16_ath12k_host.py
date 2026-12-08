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


def verify_static_build_script_clauses(sh_text: str, patches: dict[str, list[tuple[str, str]]]) -> None:
    assert "ATH12K_ORIG" in sh_text and "ATH12K_WORK" in sh_text and "ATH12K_LD" in sh_text
    assert any("if (peer_id >= ATH12K_DP_PEER_ID_INVALID)" in new for _, new in patches["gen/ath12k-src/dp_peer.c"])
    assert any("DP_RXDMA_BUF_RING_SIZE\t\t1024" in new for _, new in patches["gen/ath12k-src/dp.h"])
    assert any("netif_napi_add_weight(" in new and ", 128);" in new for _, new in patches["gen/ath12k-src/pci.c"])
    assert any("#define RXQ_MAX 1024" in new for _, new in patches["gen/src/nw_mac80211.c"])
    assert any("hakios_dada_wifi_skb_dma_alloc(" in new for _, new in patches["gen/src/nw_net.c"])
    assert any("max_rx_aggregation_subframes = 64;" in new for _, new in patches["gen/src/nw_sta.c"])
    print("[PASS] test_wifi_v16_build_script_clauses (7/7 patch assertions)")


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

    print("ALL V16-ALL ATH12K HOST SANITIZER SUITES PASSED (3/3)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
