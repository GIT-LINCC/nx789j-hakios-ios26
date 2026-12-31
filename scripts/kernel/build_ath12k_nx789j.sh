#!/bin/bash
# Build NX789J-specific ath12k.o in /root/hakios-nx789j/build-ath12k-nx789j/
# WITHOUT modifying /root/hakios-nx789j/repo.
#
# Changes relative to /root/hakios-nx789j/repo/base/xnu-deps/build/ath12k:
#   1. nw_wifi.c: Gate nw_wifi_htt_stats(int type) on hakios_dada_wifi_htt_stats()
#      (default 0, boot-arg dadawifi_httstats=1) so heartbeat() at n=10 does not send
#      HTT_EXT_STATS 37 (RING_IF_INFO), which crashes NX789J peach into MHI_CB_EE_RDDM.
#   2. nw_mhi.c: Run nw_mhi_pre_load() (200 ms settle + mhi_init_mmio) on EVERY MHI
#      boot (including Mission Mode boot 2 after Cold-Boot Calibration), not only once.
#   3. pci.c: Call hakios_dada_wifi_post_hot_rst() after GCC_GCC_PCIE_HOT_RST in
#      ath12k_pci_enable_ltssm() to verify/restore endpoint BAR0, BusMaster, 128B
#      MaxReadReq, LTR/L1SS (0x40960000), and MSI; guard CE IRQ enable/disable once
#      (upstream ae7547bbbb).
#   4. reg.c (upstream c5ad042123 + non-blocking regd_update): Fix single-pdev 2.4/5 GHz
#      NL80211_BAND_* indexing, keep 5 GHz enabled after 11d regulatory updates in CN,
#      skip 3 s wait_for_completion_timeout during boot init, and complete regd_update_completed
#      in ath12k_reg_handle_chan_list() so post-association regd update takes 0 ms instead of 3 s.
#   5. wmi.c + core.c (upstream cfa013a74f + 658c139dd9): Assign cmd->scan_priority so
#      host scans are not starved by 11d scans, and clear WMI_DBS_FW_MODE_CFG_ASYNC_SBS
#      via WMI_PDEV_SET_MAC_CONFIG_CMDID on peach (as SM8750 vendor INI enable_sbs=0).
#   6. mac.c + nw_sta.c + dp_rx.c (upstream 78b68e13b1 + c7d728f364 + Ath12kWifi vht-rx-mcs):
#      Send both SAR reason-1 and plain reason-0 TXPOWER_LIMIT2G/5G at mac_start, cap plain
#      reason-0 txpower in ath12k_mac_txpower_recalc(), cap vdev_start arg.max_power &
#      nw_sta bss_conf.txpower to sar/2 dBm (15 dBm for dadawifi_sar=30, preventing >20 dBm
#      5 GHz 80 MHz WCN7860 DEV_SOL crash), pass C.sta in tx_eth(), and allow VHT MCS 10/11 RX.
#   7. v16-all speedup & noise-reduction suite:
#      - dp_peer.c: backport upstream Linux "wifi: ath12k: allow peer_id 0 in dp peer lookup".
#      - nw_sta.c: 802.11 WLAN_CATEGORY_BACK RX ADDBA_REQ/RESP + DELBA (max_rx_aggregation=64)
#        with full teardown cleanup, plus STA-PS quiet-aware heartbeat (0 chatter under idle,
#        60s rate-limited quiet-diag ONLY on real WMI/TX/MHI stall).
#      - nw_wifi.c: nw_wifi_is_stalled() detector + pci_state_tagged("quiet-diag") so non-stuck
#        diagnostics never emit "stuck:" lines or trip trail_keep().
#      - dp.h + pci.c + nw_mac80211.c + nw_net.c: DP_RXDMA_BUF_RING_SIZE 512->1024, NAPI weight
#        64->128, RXQ_MAX 512->1024, and alloc_skb() wired to hakios_dada_wifi_skb_dma_alloc().
#   8. Wave-9/10 GTK/PTK rekey & STA low-mem DP tuning:
#      - nw_sta.c: dispatch RX_FLAG_8023 0x888E EAPOL frames from AP BSSID into handle_eapol(),
#        encrypt post-PTK Group Key M2 / PTK rekey frames via IEEE80211_TX_CTL_HW_80211_ENCAP
#        (preventing ath12k_wifi7_dp_tx HAL_ENCRYPT_TYPE_OPEN unencrypted fallback), disable/free
#        previous key BEFORE SET_KEY in install_key() (0 leak + avoids mac.c mcast_keyidx=0 clobber),
#        complete PTK rekey in NW_STA_UP timer_fn(), and guard nw_sta_eapol_status() on hs_stage==3.
#      - dp.h + core.c (Wave-10 header-shadowing fix): copy ALL ath12k-src/*.h + wifi7/*.h into
#        $WORK so core.h's `#include "dp.h"` resolves to patched $WORK/gen/ath12k-src/dp.h instead
#        of $ORIG; activate DP_RXDMA_BUF_RING_SIZE 512->1024 and trim DP_RXDMA_MON_STATUS_RING_SIZE
#        1024->128 (-3.6 MiB idle monitor status SKBs, net -2.4 MiB vs shadowed 512/1024) alongside
#        upstream LOW_512_M DP ring/pool counts (tx_comp 16384, tx_desc 16384, rx_desc 6144;
#        keeping QMI/WMI MEMORY_MODE_DEFAULT num_vdevs/max_client unchanged).
#   9. Wave-11 RSN retransmission hardening (cross-audited against u0er/unixnu-wcn7860-wifidriver
#      PeachRsn.c / PeachWmi.c & IEEE 802.11-2020 12.7.6.2):
#      - nw_sta.c: preserve SNonce/PTK when AP retries 4-way M1 with identical ANonce while
#        hs_stage==1 (rejecting replay rollback < C.replay so in-flight M3 for our first M2
#        still passes MIC instead of tripping NW_RES_BAD_KEY / 8s timeout), and short-circuit
#        install_key() when (keyidx, keylen, key) is identical to the active slot (avoiding
#        unnecessary DISABLE_KEY->SET_KEY multicast blackhole & HW CCMP PN reset on retransmitted
#        Group Key M1 or unchanged GTK during PTK rekey).
#  10. Wave-17 RX/TX batching & dark-wake/roam fast-recovery hardening:
#      - nw_sta.c: arm64 yield inside g_lock spinloop; O(1) whole-batch dequeue in send_queued()
#        (1 lock/burst vs 1 lock/pkt), TX queue depth 128->256 with atomic fast-reject & teardown
#        stale-TXQ purge, pure-TX active-step counter nw_sta_tx_submitted() wired into nw_wifi_step()
#        so upload/ACK bursts immediately reap TX completions; request snapshot under g_lock +
#        REQ_DISCONNECT cancels g_connect_waits & running scan (no phantom reconnect); AP-scoped
#        C.ap_rx_frames + active unicast PROBE_REQ liveness check on beacon_miss (2.5 s teardown,
#        0 neighbor-beacon zombies, C.bmiss_at cleared in teardown/start_connect) + nw_wifi_wake_probe()
#        pre-warm hook on >=15 s dark->bright wake while associated.
set -euo pipefail

ORIG="${ATH12K_ORIG:-/root/hakios-nx789j/repo/base/xnu-deps/build/ath12k}"
WORK="${ATH12K_WORK:-/root/hakios-nx789j/build-ath12k-nx789j}"
if [ -n "${ATH12K_LD:-}" ]; then
  LD="$ATH12K_LD"
elif [ -x /root/hakios-nx789j/repo/base/xnu-deps/host/bin/ld64 ]; then
  LD=/root/hakios-nx789j/repo/base/xnu-deps/host/bin/ld64
else
  LD=/root/hakios-nx789j/host-bin/ld64
fi
W="$ORIG/ath12kwifi"

export PATH="/opt/unixnu-linux/CommandLineTools/usr/bin:/opt/unixnu-linux/bin:$PATH"

rm -rf "$WORK"
mkdir -p "$WORK/gen/src" "$WORK/gen/ath12k-src/wifi7" "$WORK/obj" "$WORK/out"

cp -a "$ORIG/obj/"*.o "$WORK/obj/"
cp -f "$ORIG/gen/src/nw_wifi.c" "$WORK/gen/src/nw_wifi.c"
cp -f "$ORIG/gen/src/nw_sta.c" "$WORK/gen/src/nw_sta.c"
cp -f "$ORIG/gen/src/nw_mac80211.c" "$WORK/gen/src/nw_mac80211.c"
cp -f "$W/src/nw_mhi.c" "$WORK/gen/src/nw_mhi.c"
cp -f "$W/src/nw_net.c" "$WORK/gen/src/nw_net.c"
cp -f "$ORIG/gen/shim/src/lx_rt.c" "$WORK/gen/src/lx_rt.c"
# Wave-10: copy all ath12k headers so `#include "dp.h"` in core.h resolves to $WORK, never shadowed by $ORIG!
cp -f "$ORIG/gen/ath12k-src/"*.h "$WORK/gen/ath12k-src/"
cp -f "$ORIG/gen/ath12k-src/wifi7/"*.h "$WORK/gen/ath12k-src/wifi7/"
for f in pci.c reg.c wmi.c core.c mac.c dp.c dp_peer.c dp_rx.c dp_htt.c wifi7/dp_rx.c wifi7/dp_tx.c; do
  cp -f "$ORIG/gen/ath12k-src/$f" "$WORK/gen/ath12k-src/$f"
done

python3 - "$WORK" << 'PY'
import pathlib, sys

work = pathlib.Path(sys.argv[1])

def patch_file(rel: str, edits: list[tuple[str, str]]):
    p = work / rel
    s = p.read_text()
    for old, new in edits:
        cnt = s.count(old)
        assert cnt == 1, f"{rel}: expected 1 match for {old[:70]!r}, got {cnt}"
        s = s.replace(old, new)
    p.write_text(s)

# 1. nw_wifi.c: gate nw_wifi_htt_stats, skip WCN7850 ddr_check on QCC2072, safe MMIO RDDM guard,
#    pci_state_tagged() (no fake "stuck:" on quiet-diag), nw_wifi_is_stalled(), and nw_wifi_phy_state()
patch_file("gen/src/nw_wifi.c", [
    (
        '#include "core.h"',
        '#include "core.h"\n#include "dp_peer.h"',
    ),
    (
        "static void on_rx(struct ieee80211_hw *hw, struct sk_buff *skb) { (void)hw; nw_sta_rx(skb); }",
        "static volatile u8 g_last_rx_enc, g_last_rx_mcs, g_last_rx_nss, g_last_rx_bw, g_last_rx_sgi;\n"
        "static void on_rx(struct ieee80211_hw *hw, struct sk_buff *skb) {\n"
        "  (void)hw;\n"
        "  if (skb) {\n"
        "    struct ieee80211_rx_status *rs = IEEE80211_SKB_RXCB(skb);\n"
        "    if (rs->flag & RX_FLAG_8023) {\n"
        "      g_last_rx_enc = (u8)rs->encoding; g_last_rx_mcs = rs->rate_idx; g_last_rx_nss = rs->nss;\n"
        "      g_last_rx_bw = rs->bw; g_last_rx_sgi = !!(rs->enc_flags & RX_ENC_FLAG_SHORT_GI);\n"
        "    }\n"
        "  }\n"
        "  nw_sta_rx(skb);\n"
        "}",
    ),
    (
        "if (c->type != 1 || !c->v.addr) continue;",
        "if (c->type != 1 || !c->v.addr || ab->hw_rev == ATH12K_HW_QCC2072_HW10) continue;",
    ),
    (
        "static void pci_state(void) {\n"
        "  u32 v, v2, v3, v4;\n"
        '  if (!nw_board->cfg_read(0x04, 4, &v)) lx_log(3, "stuck: pci command/status %08x", v);\n'
        "  if (!nw_board->cfg_read(0x80000008, 4, &v) && !nw_board->cfg_read(0x8000000c, 4, &v2) && !nw_board->cfg_read(0x80000010, 4, &v3))\n"
        '    lx_log(3, "stuck: pcie devctl/sta %08x linkcap %08x linkctl/sta %08x", v, v2, v3);\n'
        "  for (u32 at = 0x100, guard = 0; at >= 0x100 && at < 0x1000 && guard < 32; guard++) {\n"
        "    if (nw_board->cfg_read(at, 4, &v)) break;\n"
        "    if ((v & 0xffff) == 1) {\n"
        "      u32 ue = 0, uem = 0, ces = 0, cap = 0;\n"
        "      nw_board->cfg_read(at + 4, 4, &ue); nw_board->cfg_read(at + 8, 4, &uem); nw_board->cfg_read(at + 0x10, 4, &ces); nw_board->cfg_read(at + 0x18, 4, &cap);\n"
        '      lx_log(3, "stuck: aer at %x ue %08x mask %08x ce %08x cap %08x", at, ue, uem, ces, cap);\n'
        "      nw_board->cfg_read(at + 0x1c, 4, &v); nw_board->cfg_read(at + 0x20, 4, &v2); nw_board->cfg_read(at + 0x24, 4, &v3); nw_board->cfg_read(at + 0x28, 4, &v4);\n"
        '      lx_log(3, "stuck: aer header log %08x %08x %08x %08x", v, v2, v3, v4);\n'
        "      return;\n"
        "    }\n"
        "    at = v >> 20;\n"
        "  }\n"
        '  lx_log(3, "stuck: no aer capability");\n'
        "}",
        "static void pci_state_tagged(const char *tag) {\n"
        "  u32 v, v2, v3, v4;\n"
        "  int lvl = tag[0] == 's' ? 3 : 4;\n"
        '  if (!nw_board->cfg_read(0x04, 4, &v)) lx_log(lvl, "%s: pci command/status %08x", tag, v);\n'
        "  if (!nw_board->cfg_read(0x80000008, 4, &v) && !nw_board->cfg_read(0x8000000c, 4, &v2) && !nw_board->cfg_read(0x80000010, 4, &v3))\n"
        '    lx_log(lvl, "%s: pcie devctl/sta %08x linkcap %08x linkctl/sta %08x", tag, v, v2, v3);\n'
        "  for (u32 at = 0x100, guard = 0; at >= 0x100 && at < 0x1000 && guard < 32; guard++) {\n"
        "    if (nw_board->cfg_read(at, 4, &v)) break;\n"
        "    if ((v & 0xffff) == 1) {\n"
        "      u32 ue = 0, uem = 0, ces = 0, cap = 0;\n"
        "      nw_board->cfg_read(at + 4, 4, &ue); nw_board->cfg_read(at + 8, 4, &uem); nw_board->cfg_read(at + 0x10, 4, &ces); nw_board->cfg_read(at + 0x18, 4, &cap);\n"
        '      lx_log(lvl, "%s: aer at %x ue %08x mask %08x ce %08x cap %08x", tag, at, ue, uem, ces, cap);\n'
        "      nw_board->cfg_read(at + 0x1c, 4, &v); nw_board->cfg_read(at + 0x20, 4, &v2); nw_board->cfg_read(at + 0x24, 4, &v3); nw_board->cfg_read(at + 0x28, 4, &v4);\n"
        '      lx_log(lvl, "%s: aer header log %08x %08x %08x %08x", tag, v, v2, v3, v4);\n'
        "      return;\n"
        "    }\n"
        "    at = v >> 20;\n"
        "  }\n"
        '  lx_log(lvl, "%s: no aer capability", tag);\n'
        "}\n"
        'static void pci_state(void) { pci_state_tagged("stuck"); }',
    ),
    (
        "  { extern int hakios_dada_wifi_sol_crash(void); if (hakios_dada_wifi_sol_crash()) { g_wmi_stuck = 3; return; } }\t/* tools/mk-ath12k.sh 29 */\n"
        "  lx_log(3, \"stuck: wmi credits %d, mhi ee %d state %d\", ab->htc.endpoint[ATH12K_HTC_EP_2].tx_credits, ath12k_pci_priv(ab)->mhi_ctrl->ee,\n"
        "         ath12k_pci_priv(ab)->mhi_ctrl->dev_state);\n"
        "  pci_state();\n"
        "  ddr_check(ab);",
        "  lx_log(3, \"stuck: wmi credits %d, mhi ee %d state %d\", ab->htc.endpoint[ATH12K_HTC_EP_2].tx_credits, ath12k_pci_priv(ab)->mhi_ctrl->ee,\n"
        "         ath12k_pci_priv(ab)->mhi_ctrl->dev_state);\n"
        "  pci_state();\n"
        "  ddr_check(ab);\n"
        "  { extern int hakios_dada_wifi_sol_crash(void); int sol = hakios_dada_wifi_sol_crash();\n"
        "    if (sol == 1) { g_wmi_stuck = 3; return; }\n"
        "    if (sol == 2) {\n"
        "      atomic_set(&ab->fail_cont_count, ATH12K_RESET_MAX_FAIL_COUNT_FINAL);\n"
        "      g_wmi_stuck = 3;\n"
        "      if (ath12k_pci_priv(ab)->mhi_ctrl->ee != MHI_EE_RDDM)\n"
        "        lx_log(3, \"stuck: asking for the RAM dump (safe MMIO SYS_ERR): %d (ee=%d)\",\n"
        "               mhi_force_rddm_mode(ath12k_pci_priv(ab)->mhi_ctrl), ath12k_pci_priv(ab)->mhi_ctrl->ee);\n"
        "      return;\n"
        "    } }\t/* tools/mk-ath12k.sh 29 */",
    ),
    (
        "void nw_wifi_restarted(void) { g_wmi_stuck = 0; }",
        "void nw_wifi_restarted(void) {\n"
        "  extern void hakios_dada_wifi_on_fw_restarted(void) __attribute__((weak));\n"
        "  g_wmi_stuck = 0;\n"
        "  if (hakios_dada_wifi_on_fw_restarted) hakios_dada_wifi_on_fw_restarted();\n"
        "}",
    ),
    (
        "void nw_wifi_htt_stats(int type) {\n  if (!g_hw) return;",
        "int nw_wifi_is_stalled(void) {\n"
        "  static u32 last_comp, last_desc_na, last_misc, last_err_ring, last_rx_drop;\n"
        "  static unsigned tx_stall_secs;\n"
        "  static int inited;\n"
        "  if (!g_hw) return 0;\n"
        "  struct ath12k *ar = ath12k_ah_to_ar(g_hw->priv, 0); struct ath12k_base *ab = ar->ab;\n"
        "  struct ath12k_dp *dp = ath12k_ab_to_dp(ab); struct ath12k_device_dp_stats *st = &dp->device_stats;\n"
        "  struct mhi_controller *mhi = ath12k_pci_priv(ab)->mhi_ctrl;\n"
        "  u32 comp = st->tx_completed[0];\n"
        "  u32 desc_na = st->tx_err.desc_na[0] + st->tx_err.desc_na[1] + st->tx_err.desc_na[2];\n"
        "  u32 misc = (u32)atomic_read(&st->tx_err.misc_fail);\n"
        "  u32 err_ring = st->err_ring_pkts;\n"
        "  u32 rx_drop = nw_rx_dropped();\n"
        "  s32 tx_pend = (s32)(st->tx_enqueued[0] - comp);\n"
        "  int flags = 0;\n"
        "  if (!inited) {\n"
        "    last_comp = comp; last_desc_na = desc_na; last_misc = misc; last_err_ring = err_ring; last_rx_drop = rx_drop;\n"
        "    tx_stall_secs = 0; inited = 1;\n"
        "  }\n"
        "  if (tx_pend >= 16 && comp == last_comp) tx_stall_secs++;\n"
        "  else tx_stall_secs = 0;\n"
        "  if (ab->htc.endpoint[ATH12K_HTC_EP_2].tx_credits == 0) flags |= 1;\n"
        "  if (mhi && mhi->ee != MHI_EE_AMSS) flags |= 1;\n"
        "  if (tx_stall_secs >= 3) flags |= 1;\n"
        "  if (desc_na != last_desc_na || misc != last_misc || err_ring != last_err_ring || rx_drop != last_rx_drop) flags |= 2;\n"
        "  last_comp = comp; last_desc_na = desc_na; last_misc = misc; last_err_ring = err_ring; last_rx_drop = rx_drop;\n"
        "  return flags;\n"
        "}\n"
        "void nw_wifi_quiet_diag(void) {\n"
        "  if (!g_hw) return;\n"
        "  struct ath12k *ar = ath12k_ah_to_ar(g_hw->priv, 0); struct ath12k_base *ab = ar->ab;\n"
        "  struct ath12k_dp *dp = ath12k_ab_to_dp(ab); struct ath12k_device_dp_stats *st = &dp->device_stats;\n"
        "  struct mhi_controller *mhi = ath12k_pci_priv(ab)->mhi_ctrl;\n"
        "  lx_log(4, \"quiet-diag: wmi credits %d, mhi ee %d state %d; tcl_free %d/%d/%d; enq %u/%u/%u comp %u/%u/%u desc_na %u/%u/%u misc %d\",\n"
        "         ab->htc.endpoint[ATH12K_HTC_EP_2].tx_credits, mhi ? (int)mhi->ee : -1, mhi ? (int)mhi->dev_state : -1,\n"
        "         ring_count(ab, &dp->tx_ring[0].tcl_data_ring, 0), ring_count(ab, &dp->tx_ring[1].tcl_data_ring, 0), ring_count(ab, &dp->tx_ring[2].tcl_data_ring, 0),\n"
        "         st->tx_enqueued[0], st->tx_enqueued[1], st->tx_enqueued[2],\n"
        "         st->tx_completed[0], st->tx_completed[1], st->tx_completed[2],\n"
        "         st->tx_err.desc_na[0], st->tx_err.desc_na[1], st->tx_err.desc_na[2],\n"
        "         atomic_read(&st->tx_err.misc_fail));\n"
        '  pci_state_tagged("quiet-diag");\n'
        "  { extern void hakios_dada_wifi_quiet_diag(void); hakios_dada_wifi_quiet_diag(); }\n"
        "}\n"
        "void nw_wifi_tx_trace_big(unsigned seq, unsigned len, u16 proto, const u8 *dst) {\n"
        "  if (!g_hw) return;\n"
        "  struct ath12k *ar = ath12k_ah_to_ar(g_hw->priv, 0); struct ath12k_base *ab = ar->ab;\n"
        "  struct ath12k_dp *dp = ath12k_ab_to_dp(ab); struct ath12k_device_dp_stats *st = &dp->device_stats;\n"
        "  lx_log(6, \"tx_big #%u len=%u proto=%04x dst=%02x:%02x:%02x enq=%u comp=%u tcl_free=%d cred=%d\",\n"
        "         seq, len, proto, dst[0], dst[1], dst[2],\n"
        "         st->tx_enqueued[0], st->tx_completed[0],\n"
        "         ring_count(ab, &dp->tx_ring[0].tcl_data_ring, 0),\n"
        "         ab->htc.endpoint[ATH12K_HTC_EP_2].tx_credits);\n"
        "}\n"
        "struct nw_sta_phy_snap {\n"
        "  u8 ht_on, vht_on, he_on, he_mode, ap_he, peer_nss, peer_bw, rx_enc, rx_mcs, rx_nss, rx_bw, rx_sgi, rx_gi;\n"
        "  u16 width_mhz, rx_ba_mask;\n"
        "  u8 bssid[6];\n"
        "};\n"
        "extern void nw_sta_get_phy_snap(struct nw_sta_phy_snap *out);\n"
        "static const char *nw_rx_enc_str(u8 enc) {\n"
        "  switch (enc) {\n"
        "  case RX_ENC_HT: return \"11n\";\n"
        "  case RX_ENC_VHT: return \"11ac\";\n"
        "  case RX_ENC_HE: return \"11ax\";\n"
        "  case RX_ENC_EHT: return \"11be\";\n"
        "  default: return \"legacy\";\n"
        "  }\n"
        "}\n"
        "static const char *nw_tx_enc_str(u16 flags, u16 legacy) {\n"
        "  if (flags & RATE_INFO_FLAGS_EHT_MCS) return \"11be\";\n"
        "  if (flags & RATE_INFO_FLAGS_HE_MCS) return \"11ax\";\n"
        "  if (flags & RATE_INFO_FLAGS_VHT_MCS) return \"11ac\";\n"
        "  if (flags & RATE_INFO_FLAGS_MCS) return \"11n\";\n"
        "  return legacy ? \"legacy\" : \"none\";\n"
        "}\n"
        "static unsigned nw_rate_bw_mhz(u8 bw) {\n"
        "  switch (bw) {\n"
        "  case RATE_INFO_BW_20: return 20;\n"
        "  case RATE_INFO_BW_40: return 40;\n"
        "  case RATE_INFO_BW_80: return 80;\n"
        "  case RATE_INFO_BW_160: return 160;\n"
        "  case RATE_INFO_BW_320: return 320;\n"
        "  default: return 0;\n"
        "  }\n"
        "}\n"
        "void nw_wifi_phy_state(char *b, int n) {\n"
        "  if (!b || n <= 0) return;\n"
        "  b[0] = 0;\n"
        "  struct nw_sta_phy_snap sp; memset(&sp, 0, sizeof sp);\n"
        "  nw_sta_get_phy_snap(&sp);\n"
        "  const char *tx_enc = \"none\"; u8 tx_mcs = 0, tx_nss = 0; unsigned tx_bw = 0; u16 tx_leg = 0;\n"
        "  if (g_hw && (sp.bssid[0] | sp.bssid[1] | sp.bssid[2] | sp.bssid[3] | sp.bssid[4] | sp.bssid[5])) {\n"
        "    struct ath12k *ar = ath12k_ah_to_ar(g_hw->priv, 0);\n"
        "    if (ar && ar->ab) {\n"
        "      struct ath12k_dp_link_peer_rate_info ri; memset(&ri, 0, sizeof ri);\n"
        "      ath12k_dp_link_peer_get_sta_rate_info_stats(ath12k_ab_to_dp(ar->ab), sp.bssid, &ri);\n"
        "      tx_enc = nw_tx_enc_str(ri.txrate.flags, ri.txrate.legacy);\n"
        "      tx_mcs = ri.txrate.mcs; tx_nss = ri.txrate.nss; tx_leg = ri.txrate.legacy;\n"
        "      if (!tx_nss && (ri.txrate.flags & RATE_INFO_FLAGS_MCS)) tx_nss = (u8)((ri.txrate.mcs / 8) + 1);\n"
        "      tx_bw = nw_rate_bw_mhz(ri.txrate.bw);\n"
        "    }\n"
        "  }\n"
        "  snprintf(b, (size_t)n,\n"
        "           \"he_mode=%u ap_he=%u neg=%s bw=%u nss=%u rx_ba=0x%x rx=%s/mcs%u/nss%u/bw%u/sgi%u tx=%s/mcs%u/nss%u/bw%u/leg%u\",\n"
        "           (unsigned)sp.he_mode, (unsigned)sp.ap_he,\n"
        "           sp.he_on ? \"11ax\" : (sp.vht_on ? \"11ac\" : (sp.ht_on ? \"11n\" : \"legacy\")),\n"
        "           (unsigned)sp.width_mhz, (unsigned)sp.peer_nss, (unsigned)sp.rx_ba_mask,\n"
        "           nw_rx_enc_str(g_last_rx_enc), (unsigned)g_last_rx_mcs, (unsigned)g_last_rx_nss,\n"
        "           nw_rate_bw_mhz(g_last_rx_bw), (unsigned)g_last_rx_sgi,\n"
        "           tx_enc, (unsigned)tx_mcs, (unsigned)tx_nss, tx_bw, (unsigned)tx_leg);\n"
        "}\n"
        "void nw_wifi_htt_stats(int type) {\n"
        "  extern int hakios_dada_wifi_htt_stats(void);\n"
        "  if (!g_hw || !hakios_dada_wifi_htt_stats()) return;",
    ),
    (
        "void lx_irq_raise_all(void);\nstatic void irq_poll(void) { lx_irq_raise_all(); }",
        "void lx_irq_raise_all(void);\n"
        "void lx_irq_raise_dp(void);\n"
        "/* Wave-60: during stage>=8 bursts, poll DP_EXT_IRQ every sub-ms step and CE/MHI/WMI on 1 ms tick. */\n"
        "static void irq_poll(void) {\n"
        "  static u64 last_full_ms;\n"
        "  u64 now = lx_now_ms();\n"
        "  if (nw_wifi_stats.stage < 8 || now != last_full_ms) {\n"
        "    last_full_ms = now;\n"
        "    lx_irq_raise_all();\n"
        "  } else {\n"
        "    lx_irq_raise_dp();\n"
        "  }\n"
        "}",
    ),
    (
        "int nw_wifi_step(void) {\n"
        "  static unsigned last_frames; irq_poll(); lx_pump(); nw_sta_run(); wmi_stuck();\n"
        "  const unsigned f = nw_wifi_stats.frames; const int moved = f != last_frames; last_frames = f;\n"
        "  return moved || nw_sta_tx_pending(); }",
        "int nw_wifi_step(void) {\n"
        "  extern unsigned nw_sta_tx_submitted(void);\n"
        "  static unsigned last_frames, last_tx; irq_poll(); lx_pump(); nw_sta_run(); wmi_stuck();\n"
        "  const unsigned f = nw_wifi_stats.frames, t = nw_sta_tx_submitted();\n"
        "  const int moved = (f != last_frames) || (t != last_tx); last_frames = f; last_tx = t;\n"
        "  return moved || nw_sta_tx_pending(); }",
    ),
])

# 1b. lx_rt.c (Wave-60): tag DP_EXT_IRQ for selective sub-ms data-plane polling + 4 ms lx_pump work slice cap
patch_file("gen/src/lx_rt.c", [
    (
        "static struct { int used; unsigned int irq; irq_handler_t h, t; void *id; int pending; int disabled, strict; } g_irq[64];",
        "static struct { int used; unsigned int irq; irq_handler_t h, t; void *id; int pending; int disabled, strict, is_dp; } g_irq[64];",
    ),
    (
        'g_irq[i].strict = n && (!strcmp(n, "bhi") || !strcmp(n, "mhi")); return 0;',
        'g_irq[i].strict = n && (!strcmp(n, "bhi") || !strcmp(n, "mhi")); g_irq[i].is_dp = n && !strcmp(n, "DP_EXT_IRQ"); return 0;',
    ),
    (
        "    g_running[g_nrunning++] = w; if (w->func) w->func(w); g_nrunning--;\n  }",
        "    g_running[g_nrunning++] = w; if (w->func) w->func(w); g_nrunning--;\n"
        "    if (budget < 256 && (lx_now_ms() - now) >= 4) break;\n  }",
    ),
    (
        "void lx_irq_raise_all(void) { for (int i = 0; i < 64; i++) if (g_irq[i].used) g_irq[i].pending = 1; }",
        "void lx_irq_raise_all(void) { for (int i = 0; i < 64; i++) if (g_irq[i].used) g_irq[i].pending = 1; }\n"
        "void lx_irq_raise_dp(void) { for (int i = 0; i < 64; i++) if (g_irq[i].used && g_irq[i].is_dp) g_irq[i].pending = 1; }",
    ),
])

# 2. nw_mhi.c: run 200 ms settle + mhi_init_mmio on every MHI boot (CBC + Mission Mode)
patch_file("gen/src/nw_mhi.c", [
    (
        "void nw_mhi_pre_load(struct mhi_controller *c) {\n"
        "  static int done; if (done) return; done = 1;\n"
        "  lx_delay_ms(NW_BOOT_SETTLE_MS);\n"
        "  int r = mhi_init_mmio(c);\n"
        '  lx_log(6, "mhi: contexts programmed before the image: %d", r);\n'
        "}",
        "void nw_mhi_pre_load(struct mhi_controller *c) {\n"
        "  static int boots;\n"
        "  boots++;\n"
        "  lx_delay_ms(NW_BOOT_SETTLE_MS);\n"
        "  int r = mhi_init_mmio(c);\n"
        '  lx_log(6, "mhi: boot %d contexts programmed before the image: %d", boots, r);\n'
        "}",
    ),
])

# 3. pci.c: post-hot-rst PCIe config verify/restore + CE IRQ guard (ae7547bbbb) + NAPI weight 64->128
patch_file("gen/ath12k-src/pci.c", [
    (
        '\tath12k_dbg(ab, ATH12K_DBG_PCI, "pci pcie_hot_rst 0x%x\\n", val);\n\n\tmdelay(5);\n}',
        '\tath12k_dbg(ab, ATH12K_DBG_PCI, "pci pcie_hot_rst 0x%x\\n", val);\n\n\tmdelay(5);\n'
        "\t{ extern void hakios_dada_wifi_post_hot_rst(void); hakios_dada_wifi_post_hot_rst(); }\n}",
    ),
    (
        "\tclear_bit(ATH12K_FLAG_CE_IRQ_ENABLED, &ab->dev_flags);",
        "\tif (!test_and_clear_bit(ATH12K_FLAG_CE_IRQ_ENABLED, &ab->dev_flags))\n\t\treturn;",
    ),
    (
        "\tset_bit(ATH12K_FLAG_CE_IRQ_ENABLED, &ab->dev_flags);",
        "\tif (test_and_set_bit(ATH12K_FLAG_CE_IRQ_ENABLED, &ab->dev_flags))\n\t\treturn;",
    ),
    (
        "\t\tnetif_napi_add(irq_grp->napi_ndev, &irq_grp->napi,\n\t\t\t       ath12k_pci_ext_grp_napi_poll);",
        "\t\tnetif_napi_add_weight(irq_grp->napi_ndev, &irq_grp->napi,\n\t\t\t\t      ath12k_pci_ext_grp_napi_poll, 256);",
    ),
])

# 4. reg.c (c5ad042123 + non-blocking regd_update): single-pdev 2.4/5 GHz frequency range fix + 0 ms regd_update
patch_file("gen/ath12k-src/reg.c", [
    (
        "\ttime_left = wait_for_completion_timeout(&ar->regd_update_completed,\n"
        "\t\t\t\t\t\tATH12K_REG_UPDATE_TIMEOUT_HZ);\n"
        "\tif (time_left == 0) {\n"
        '\t\tath12k_warn(ab, "Timeout while waiting for regulatory update");\n'
        "\t\t/* Even though timeout has occurred, still continue since at least boot\n"
        "\t\t * time data would be there to process\n"
        "\t\t */\n"
        "\t}",
        "\tif (!init) {\n"
        "\t\ttime_left = wait_for_completion_timeout(&ar->regd_update_completed,\n"
        "\t\t\t\t\t\t\tATH12K_REG_UPDATE_TIMEOUT_HZ);\n"
        "\t\tif (time_left == 0)\n"
        '\t\t\tath12k_warn(ab, "Timeout while waiting for regulatory update");\n'
        "\t}",
    ),
    (
        "\tif (supported_bands & WMI_HOST_WLAN_2GHZ_CAP) {\n"
        "\t\tif (ab->hw_params->single_pdev_only) {\n"
        "\t\t\tphy_id = ar->pdev->cap.band[WMI_HOST_WLAN_2GHZ_CAP].phy_id;\n"
        "\t\t\treg_cap = &ab->hal_reg_cap[phy_id];\n"
        "\t\t}",
        "\tif (supported_bands & WMI_HOST_WLAN_2GHZ_CAP) {\n"
        "\t\tif (ab->hw_params->single_pdev_only) {\n"
        "\t\t\tphy_id = ar->pdev->cap.band[NL80211_BAND_2GHZ].phy_id;\n"
        "\t\t\treg_cap = &ab->hal_reg_cap[phy_id];\n"
        "\t\t}",
    ),
    (
        "\tif (supported_bands & WMI_HOST_WLAN_5GHZ_CAP && !ar->supports_6ghz) {\n"
        "\t\tif (ab->hw_params->single_pdev_only) {\n"
        "\t\t\tphy_id = ar->pdev->cap.band[WMI_HOST_WLAN_5GHZ_CAP].phy_id;\n"
        "\t\t\treg_cap = &ab->hal_reg_cap[phy_id];\n"
        "\t\t}",
        "\tif (supported_bands & WMI_HOST_WLAN_5GHZ_CAP &&\n"
        "\t    (!ar->supports_6ghz || ab->hw_params->single_pdev_only)) {\n"
        "\t\tif (ab->hw_params->single_pdev_only) {\n"
        "\t\t\tphy_id = ar->pdev->cap.band[NL80211_BAND_5GHZ].phy_id;\n"
        "\t\t\treg_cap = &ab->hal_reg_cap[phy_id];\n"
        "\t\t}",
    ),
    (
        "\t\tab->new_regd[pdev_idx] = regd;\n"
        "\t\tqueue_work(ab->workqueue, &ar->regd_update_work);",
        "\t\tab->new_regd[pdev_idx] = regd;\n"
        "\t\tcomplete_all(&ar->regd_update_completed);\n"
        "\t\tqueue_work(ab->workqueue, &ar->regd_update_work);",
    ),
])

# 5. wmi.c + core.c: scan_priority (cfa013a74f) + fast-scan dwell (UniXNU/Ath12kWifi 24e29df4) + disable async SBS (658c139dd9)
patch_file("gen/ath12k-src/wmi.c", [
    (
        "\targ->dwell_time_active = 50;\n"
        "\targ->dwell_time_active_2g = 0;\n"
        "\targ->dwell_time_passive = 150;\n"
        "\targ->dwell_time_active_6g = 70;\n"
        "\targ->dwell_time_passive_6g = 70;\n"
        "\targ->min_rest_time = 50;\n"
        "\targ->max_rest_time = 500;",
        "\t/* Wave-56 (UniXNU/Ath12kWifi 24e29df4): fast-scan dwell & home-channel return cadence. */\n"
        "\targ->dwell_time_active = 30;\n"
        "\targ->dwell_time_active_2g = 0;\n"
        "\targ->dwell_time_passive = 105;\n"
        "\targ->dwell_time_active_6g = 70;\n"
        "\targ->dwell_time_passive_6g = 70;\n"
        "\targ->min_rest_time = 25;\n"
        "\targ->max_rest_time = 100;\n"
        "\targ->adaptive_dwell_time_mode = WMI_SCAN_DWELL_MODE_CONSERVATIVE;",
    ),
    (
        "\tif (ar->state_11d == ATH12K_11D_PREPARING)\n"
        "\t\targ->scan_priority = WMI_SCAN_PRIORITY_MEDIUM;\n"
        "\telse\n"
        "\t\targ->scan_priority = WMI_SCAN_PRIORITY_LOW;\n"
        "\tcmd->notify_scan_events = cpu_to_le32(arg->notify_scan_events);",
        "\tif (ar->state_11d == ATH12K_11D_PREPARING)\n"
        "\t\targ->scan_priority = WMI_SCAN_PRIORITY_MEDIUM;\n"
        "\telse\n"
        "\t\targ->scan_priority = WMI_SCAN_PRIORITY_LOW;\n"
        "\tcmd->scan_priority = cpu_to_le32(arg->scan_priority);\n"
        "\tcmd->notify_scan_events = cpu_to_le32(arg->notify_scan_events);",
    ),
    (
        "int ath12k_wmi_set_hw_mode(struct ath12k_base *ab,\n"
        "\t\t\t   enum wmi_host_hw_mode_config_type mode)\n{",
        "static u32 nw_default_conc_scan_config_bits;\n"
        "static u32 nw_default_fw_config_bits;\n\n"
        "struct nw_wmi_pdev_set_mac_config_cmd {\n"
        "\t__le32 tlv_header;\n"
        "\t__le32 pdev_id;\n"
        "\t__le32 concurrent_scan_config_bits;\n"
        "\t__le32 fw_mode_config_bits;\n"
        "} __packed;\n\n"
        "int nw_ath12k_wmi_disable_async_sbs(struct ath12k_base *ab)\n"
        "{\n"
        "\tstruct ath12k_wmi_base *wmi_ab = &ab->wmi_ab;\n"
        "\tstruct nw_wmi_pdev_set_mac_config_cmd *cmd;\n"
        "\tu32 scan_config = nw_default_conc_scan_config_bits;\n"
        "\tu32 fw_mode_config = nw_default_fw_config_bits & ~BIT(26);\n"
        "\tstruct sk_buff *skb;\n"
        "\tint ret;\n\n"
        "\tskb = ath12k_wmi_alloc_skb(wmi_ab, sizeof(*cmd));\n"
        "\tif (!skb)\n"
        "\t\treturn -ENOMEM;\n"
        "\tcmd = (struct nw_wmi_pdev_set_mac_config_cmd *)skb->data;\n"
        "\tcmd->tlv_header = ath12k_wmi_tlv_cmd_hdr(WMI_TAG_PDEV_SET_MAC_CONFIG_CMD, sizeof(*cmd));\n"
        "\tcmd->pdev_id = cpu_to_le32(WMI_PDEV_ID_SOC);\n"
        "\tcmd->concurrent_scan_config_bits = cpu_to_le32(scan_config);\n"
        "\tcmd->fw_mode_config_bits = cpu_to_le32(fw_mode_config);\n"
        '\tath12k_dbg(ab, ATH12K_DBG_WMI, "WMI pdev set mac config scan 0x%x fw mode 0x%x (default 0x%x)\\n",\n'
        "\t\t   scan_config, fw_mode_config, nw_default_fw_config_bits);\n"
        "\tret = ath12k_wmi_cmd_send(&wmi_ab->wmi[0], skb, WMI_PDEV_SET_MAC_CONFIG_CMDID);\n"
        "\tif (ret) {\n"
        '\t\tath12k_warn(ab, "failed to send WMI_PDEV_SET_MAC_CONFIG_CMDID: %d\\n", ret);\n'
        "\t\tdev_kfree_skb(skb);\n"
        "\t}\n"
        "\treturn ret;\n"
        "}\n\n"
        "int ath12k_wmi_set_hw_mode(struct ath12k_base *ab,\n"
        "\t\t\t   enum wmi_host_hw_mode_config_type mode)\n{",
    ),
    (
        '\t\tif (ret) {\n\t\t\tath12k_warn(ab, "unable to extract ext params\\n");\n\t\t\treturn ret;\n\t\t}\n\t\tbreak;',
        '\t\tif (ret) {\n\t\t\tath12k_warn(ab, "unable to extract ext params\\n");\n\t\t\treturn ret;\n\t\t}\n'
        "\t\tnw_default_conc_scan_config_bits = svc_rdy_ext->arg.default_conc_scan_config_bits;\n"
        "\t\tnw_default_fw_config_bits = svc_rdy_ext->arg.default_fw_config_bits;\n"
        "\t\tbreak;",
    ),
])

patch_file("gen/ath12k-src/core.c", [
    (
        "\t\t.dp_params = {\n"
        "\t\t\t.tx_comp_ring_size = 32768,\n"
        "\t\t\t.rxdma_monitor_buf_ring_size = 4096,\n"
        "\t\t\t.rxdma_monitor_dst_ring_size = 8092,\n"
        "\t\t\t.num_pool_tx_desc = 32768,\n"
        "\t\t\t.rx_desc_count = 12288,\n"
        "\t\t},",
        "\t\t.dp_params = {\n"
        "\t\t\t/* Wave-60: restore mainline rx_desc_count=12288 for 4096-entry RXDMA ring while keeping trimmed monitor rings. */\n"
        "\t\t\t.tx_comp_ring_size = 16384,\n"
        "\t\t\t.rxdma_monitor_buf_ring_size = 256,\n"
        "\t\t\t.rxdma_monitor_dst_ring_size = 512,\n"
        "\t\t\t.num_pool_tx_desc = 16384,\n"
        "\t\t\t.rx_desc_count = 12288,\n"
        "\t\t},",
    ),
    (
        "\tret = ath12k_dp_tx_htt_h2t_ver_req_msg(ab);",
        "\t{ extern int hakios_dada_wifi_no_async_sbs(void);\n"
        "\t  extern int nw_ath12k_wmi_disable_async_sbs(struct ath12k_base *);\n"
        "\t  if (ab->hw_params->single_pdev_only && hakios_dada_wifi_no_async_sbs())\n"
        "\t\t(void)nw_ath12k_wmi_disable_async_sbs(ab); }\n"
        "\tret = ath12k_dp_tx_htt_h2t_ver_req_msg(ab);",
    ),
])

# 6. mac.c + dp_rx.c + nw_sta.c: dual SAR reason-1 + plain reason-0 TX power cap, ring-pumped vdev_create settle, vdev restart count, VHT MCS 10/11, RTS disable, tx_eth C.sta
patch_file("gen/ath12k-src/mac.c", [
    (
        '\tath12k_dbg(ar->ab, ATH12K_DBG_MAC, "txpower to set in hw %d\\n",\n\t\t   txpower / 2);\n',
        "\t{ extern int hakios_dada_wifi_sar(void); int sar = hakios_dada_wifi_sar();\n"
        "\t  if (sar > 0) txpower = min_t(u32, (u32)txpower, (u32)sar); }\n"
        '\tath12k_dbg(ar->ab, ATH12K_DBG_MAC, "txpower to set in hw %d (raw %u)\\n",\n\t\t   txpower / 2, txpower);\n',
    ),
    (
        "\t{ extern int hakios_dada_wifi_sar(void); int sar = hakios_dada_wifi_sar();\t/* tools/mk-ath12k.sh 19 */\n"
        "\t  if (sar > 0) {\n"
        "\t\tret = ath12k_wmi_pdev_set_param(ar, WMI_PDEV_PARAM_TXPOWER_LIMIT2G, (1u << 8) | (u32)sar, pdev->pdev_id);\n"
        "\t\tif (!ret) ret = ath12k_wmi_pdev_set_param(ar, WMI_PDEV_PARAM_TXPOWER_LIMIT5G, (1u << 8) | (u32)sar, pdev->pdev_id);\n"
        '\t\tif (ret) ath12k_warn(ab, "sar txpower limit: %d\\n", ret);\n'
        "\t\tar->txpower_limit_2g = ar->txpower_limit_5g = (1u << 8) | (u32)sar;\n"
        "\t  } }",
        "\t{ extern int hakios_dada_wifi_sar(void); int sar = hakios_dada_wifi_sar();\t/* dual REASON_SAR + plain reason-0 cap (d9d029f0c + 78b68e13b1) */\n"
        "\t  if (sar > 0) {\n"
        "\t\tret = ath12k_wmi_pdev_set_param(ar, WMI_PDEV_PARAM_TXPOWER_LIMIT2G, (1u << 8) | (u32)sar, pdev->pdev_id);\n"
        "\t\tif (!ret) ret = ath12k_wmi_pdev_set_param(ar, WMI_PDEV_PARAM_TXPOWER_LIMIT5G, (1u << 8) | (u32)sar, pdev->pdev_id);\n"
        "\t\tif (!ret) ret = ath12k_wmi_pdev_set_param(ar, WMI_PDEV_PARAM_TXPOWER_LIMIT2G, (u32)sar, pdev->pdev_id);\n"
        "\t\tif (!ret) ret = ath12k_wmi_pdev_set_param(ar, WMI_PDEV_PARAM_TXPOWER_LIMIT5G, (u32)sar, pdev->pdev_id);\n"
        '\t\tif (ret) ath12k_warn(ab, "sar+plain txpower limit: %d\\n", ret);\n'
        "\t\tar->txpower_limit_2g = ar->txpower_limit_5g = (u32)sar;\n"
        "\t  } }",
    ),
    (
        "\t{ extern void hakios_dada_wifi_settle(void); hakios_dada_wifi_settle(); }\t/* tools/mk-ath12k.sh 15 */",
        "\t{ extern u32 hakios_dada_wifi_settle_ms(void); u32 sms = hakios_dada_wifi_settle_ms(); if (sms) lx_delay_ms(sms); }\t/* ring-pumped settle */",
    ),
    (
        "\targ.min_power = 0;\n"
        "\targ.max_power = chandef->chan->max_power;",
        "\t{ extern int hakios_dada_wifi_he_mode(void);\n"
        "\t  extern int hakios_dada_wifi_vdev_ac(void);\n"
        "\t  int hem = hakios_dada_wifi_he_mode();\n"
        "\t  if (hem >= 1 && chandef->chan->band == NL80211_BAND_5GHZ) {\n"
        "\t\tif (arg.mode == MODE_11BE_EHT160) arg.mode = MODE_11AX_HE160;\n"
        "\t\telse if (arg.mode == MODE_11BE_EHT80) arg.mode = MODE_11AX_HE80;\n"
        "\t\telse if (arg.mode == MODE_11BE_EHT40) arg.mode = MODE_11AX_HE40;\n"
        "\t\telse if (arg.mode == MODE_11BE_EHT20) arg.mode = MODE_11AX_HE20;\n"
        "\t  } else if (hakios_dada_wifi_vdev_ac() && chandef->chan->band == NL80211_BAND_5GHZ) {\n"
        "\t\tif (arg.mode == MODE_11BE_EHT80) arg.mode = MODE_11AC_VHT80;\n"
        "\t\telse if (arg.mode == MODE_11BE_EHT40) arg.mode = MODE_11AC_VHT40;\n"
        "\t\telse if (arg.mode == MODE_11BE_EHT20) arg.mode = MODE_11AC_VHT20;\n"
        "\t  } }\n"
        "\targ.min_power = 0;\n"
        "\targ.max_power = chandef->chan->max_power;\n"
        "\t{ extern int hakios_dada_wifi_sar(void); int sar = hakios_dada_wifi_sar();\n"
        "\t  if (sar > 0 && arg.max_power > (u32)(sar / 2)) arg.max_power = (u32)(sar / 2); }",
    ),
    (
        "\tar->num_started_vdevs++;\n\tath12k_dbg(ab, ATH12K_DBG_MAC,  \"vdev %pM started, vdev_id %d\\n\",",
        "\tif (!restart)\n\t\tar->num_started_vdevs++;\n\tath12k_dbg(ab, ATH12K_DBG_MAC,  \"vdev %pM started, vdev_id %d\\n\",",
    ),
    (
        "\tret = wait_for_completion_timeout(&ar->scan.started, 1 * HZ);",
        "\t/* Wave-56 (UniXNU/Ath12kWifi 24e29df4): allow 3s scan start under associated traffic. */\n"
        "\tret = wait_for_completion_timeout(&ar->scan.started, 3 * HZ);",
    ),
    (
        "\tif (ar->state_11d == ATH12K_11D_PREPARING &&\n"
        "\t    ahvif->vdev_type == WMI_VDEV_TYPE_STA &&\n"
        "\t    ahvif->vdev_subtype == WMI_VDEV_SUBTYPE_NONE)\n"
        "\t\tath12k_mac_11d_scan_start(ar, arvif->vdev_id);",
        "\tif (0 && ar->state_11d == ATH12K_11D_PREPARING &&\n"
        "\t    ahvif->vdev_type == WMI_VDEV_TYPE_STA &&\n"
        "\t    ahvif->vdev_subtype == WMI_VDEV_SUBTYPE_NONE)\n"
        "\t\tath12k_mac_11d_scan_start(ar, arvif->vdev_id);",
    ),
    (
        "void ath12k_mac_11d_scan_start(struct ath12k *ar, u32 vdev_id)\n"
        "{\n"
        "\tstruct wmi_11d_scan_start_arg arg;\n"
        "\tint ret;\n\n"
        "\tlockdep_assert_wiphy(ath12k_ar_to_hw(ar)->wiphy);\n\n"
        "\tif (ar->regdom_set_by_user)",
        "void ath12k_mac_11d_scan_start(struct ath12k *ar, u32 vdev_id)\n"
        "{\n"
        "\tstruct wmi_11d_scan_start_arg arg;\n"
        "\tint ret;\n\n"
        "\tlockdep_assert_wiphy(ath12k_ar_to_hw(ar)->wiphy);\n\n"
        "\t/* Wave-56 (UniXNU/Ath12kWifi 24e29df4): disable 4.88s per-scan 11D offload stall. */\n"
        "\tgoto fin;\n"
        "\tif (ar->regdom_set_by_user)",
    ),
    (
        "\t\tif (test_bit(WMI_TLV_SERVICE_11D_OFFLOAD, ab->wmi_ab.svc_map) &&\n"
        "\t\t    ahvif->vdev_type == WMI_VDEV_TYPE_STA &&\n"
        "\t\t    ahvif->vdev_subtype == WMI_VDEV_SUBTYPE_NONE) {\n"
        "\t\t\treinit_completion(&ar->completed_11d_scan);\n"
        "\t\t\tar->state_11d = ATH12K_11D_PREPARING;\n"
        "\t\t}",
        "\t\tif (0 && test_bit(WMI_TLV_SERVICE_11D_OFFLOAD, ab->wmi_ab.svc_map) &&\n"
        "\t\t    ahvif->vdev_type == WMI_VDEV_TYPE_STA &&\n"
        "\t\t    ahvif->vdev_subtype == WMI_VDEV_SUBTYPE_NONE) {\n"
        "\t\t\treinit_completion(&ar->completed_11d_scan);\n"
        "\t\t\tar->state_11d = ATH12K_11D_PREPARING;\n"
        "\t\t}",
    ),
    (
        "\tif (test_bit(WMI_TLV_SERVICE_11D_OFFLOAD, ab->wmi_ab.svc_map) &&\n"
        "\t    ahvif->vdev_type == WMI_VDEV_TYPE_STA &&\n"
        "\t    ahvif->vdev_subtype == WMI_VDEV_SUBTYPE_NONE &&\n"
        "\t    ar->state_11d != ATH12K_11D_PREPARING) {\n"
        "\t\treinit_completion(&ar->completed_11d_scan);\n"
        "\t\tar->state_11d = ATH12K_11D_PREPARING;\n"
        "\t}",
        "\tif (0 && test_bit(WMI_TLV_SERVICE_11D_OFFLOAD, ab->wmi_ab.svc_map) &&\n"
        "\t    ahvif->vdev_type == WMI_VDEV_TYPE_STA &&\n"
        "\t    ahvif->vdev_subtype == WMI_VDEV_SUBTYPE_NONE &&\n"
        "\t    ar->state_11d != ATH12K_11D_PREPARING) {\n"
        "\t\treinit_completion(&ar->completed_11d_scan);\n"
        "\t\tar->state_11d = ATH12K_11D_PREPARING;\n"
        "\t}",
    ),
])

patch_file("gen/ath12k-src/dp_rx.c", [
    (
        "\tcase RX_MSDU_START_PKT_TYPE_11N:\n"
        "\t\trx_status->encoding = RX_ENC_HT;\n"
        "\t\tif (rate_mcs > ATH12K_HT_MCS_MAX) {\n"
        "\t\t\tath12k_warn(dp->ab,\n"
        "\t\t\t\t    \"Received with invalid mcs in HT mode %d\\n\",\n"
        "\t\t\t\t     rate_mcs);\n"
        "\t\t\tbreak;\n"
        "\t\t}\n"
        "\t\trx_status->rate_idx = rate_mcs + (8 * (nss - 1));\n"
        "\t\tif (sgi)\n"
        "\t\t\trx_status->enc_flags |= RX_ENC_FLAG_SHORT_GI;\n"
        "\t\trx_status->bw = ath12k_mac_bw_to_mac80211_bw(bw);\n"
        "\t\tbreak;\n"
        "\tcase RX_MSDU_START_PKT_TYPE_11AC:\n"
        "\t\trx_status->encoding = RX_ENC_VHT;\n"
        "\t\trx_status->rate_idx = rate_mcs;\n"
        "\t\tif (rate_mcs > ATH12K_VHT_MCS_MAX) {\n"
        "\t\t\tath12k_warn(dp->ab,\n"
        "\t\t\t\t    \"Received with invalid mcs in VHT mode %d\\n\",\n"
        "\t\t\t\t     rate_mcs);\n"
        "\t\t\tbreak;\n"
        "\t\t}\n"
        "\t\trx_status->nss = nss;\n"
        "\t\tif (sgi)\n"
        "\t\t\trx_status->enc_flags |= RX_ENC_FLAG_SHORT_GI;\n"
        "\t\trx_status->bw = ath12k_mac_bw_to_mac80211_bw(bw);\n"
        "\t\tbreak;\n"
        "\tcase RX_MSDU_START_PKT_TYPE_11AX:\n"
        "\t\trx_status->rate_idx = rate_mcs;\n"
        "\t\tif (rate_mcs > ATH12K_HE_MCS_MAX) {\n"
        "\t\t\tath12k_warn(dp->ab,\n"
        "\t\t\t\t    \"Received with invalid mcs in HE mode %d\\n\",\n"
        "\t\t\t\t    rate_mcs);\n"
        "\t\t\tbreak;\n"
        "\t\t}\n"
        "\t\trx_status->encoding = RX_ENC_HE;\n"
        "\t\trx_status->nss = nss;\n"
        "\t\trx_status->he_gi = ath12k_he_gi_to_nl80211_he_gi(sgi);\n"
        "\t\trx_status->bw = ath12k_mac_bw_to_mac80211_bw(bw);\n"
        "\t\tbreak;\n"
        "\tcase RX_MSDU_START_PKT_TYPE_11BE:\n"
        "\t\trx_status->rate_idx = rate_mcs;\n\n"
        "\t\tif (rate_mcs > ATH12K_EHT_MCS_MAX) {\n"
        "\t\t\tath12k_warn(dp->ab,\n"
        "\t\t\t\t    \"Received with invalid mcs in EHT mode %d\\n\",\n"
        "\t\t\t\t    rate_mcs);\n"
        "\t\t\tbreak;\n"
        "\t\t}\n\n"
        "\t\trx_status->encoding = RX_ENC_EHT;\n"
        "\t\trx_status->nss = nss;\n"
        "\t\trx_status->eht.gi = ath12k_mac_eht_gi_to_nl80211_eht_gi(sgi);\n"
        "\t\trx_status->bw = ath12k_mac_bw_to_mac80211_bw(bw);\n"
        "\t\tbreak;",
        "\tcase RX_MSDU_START_PKT_TYPE_11N:\n"
        "\t\trx_status->encoding = RX_ENC_HT;\n"
        "\t\tif (!nss || nss > 4)\n"
        "\t\t\tnss = 1;\n"
        "\t\tif (rate_mcs > ATH12K_HT_MCS_MAX) {\n"
        "\t\t\tath12k_warn(dp->ab,\n"
        "\t\t\t\t    \"Received with invalid mcs in HT mode %d\\n\",\n"
        "\t\t\t\t     rate_mcs);\n"
        "\t\t\trate_mcs = ATH12K_HT_MCS_MAX;\n"
        "\t\t}\n"
        "\t\trx_status->rate_idx = rate_mcs + (8 * (nss - 1));\n"
        "\t\tif (sgi)\n"
        "\t\t\trx_status->enc_flags |= RX_ENC_FLAG_SHORT_GI;\n"
        "\t\trx_status->bw = ath12k_mac_bw_to_mac80211_bw(bw);\n"
        "\t\tbreak;\n"
        "\tcase RX_MSDU_START_PKT_TYPE_11AC:\n"
        "\t\trx_status->encoding = RX_ENC_VHT;\n"
        "\t\tif (rate_mcs > 11) {\n"
        "\t\t\tath12k_warn(dp->ab,\n"
        "\t\t\t\t    \"Received with invalid mcs in VHT mode %d\\n\",\n"
        "\t\t\t\t     rate_mcs);\n"
        "\t\t\trate_mcs = 11;\n"
        "\t\t}\n"
        "\t\trx_status->rate_idx = rate_mcs;\n"
        "\t\trx_status->nss = (nss && nss <= 8) ? nss : 1;\n"
        "\t\tif (sgi)\n"
        "\t\t\trx_status->enc_flags |= RX_ENC_FLAG_SHORT_GI;\n"
        "\t\trx_status->bw = ath12k_mac_bw_to_mac80211_bw(bw);\n"
        "\t\tbreak;\n"
        "\tcase RX_MSDU_START_PKT_TYPE_11AX:\n"
        "\t\t/* Wave-60 (upstream a42666a3): clamp vendor 4096-QAM HE MCS 12/13 instead of dropping. */\n"
        "\t\tif (rate_mcs > 13) {\n"
        "\t\t\tath12k_warn(dp->ab,\n"
        "\t\t\t\t    \"Received with invalid mcs in HE mode %d\\n\",\n"
        "\t\t\t\t    rate_mcs);\n"
        "\t\t\trate_mcs = ATH12K_HE_MCS_MAX;\n"
        "\t\t} else if (rate_mcs > ATH12K_HE_MCS_MAX) {\n"
        "\t\t\trate_mcs = ATH12K_HE_MCS_MAX;\n"
        "\t\t}\n"
        "\t\trx_status->encoding = RX_ENC_HE;\n"
        "\t\trx_status->rate_idx = rate_mcs;\n"
        "\t\trx_status->nss = (nss && nss <= 8) ? nss : 1;\n"
        "\t\trx_status->he_gi = ath12k_he_gi_to_nl80211_he_gi(sgi);\n"
        "\t\trx_status->bw = ath12k_mac_bw_to_mac80211_bw(bw);\n"
        "\t\tbreak;\n"
        "\tcase RX_MSDU_START_PKT_TYPE_11BE:\n"
        "\t\tif (rate_mcs > ATH12K_EHT_MCS_MAX) {\n"
        "\t\t\tath12k_warn(dp->ab,\n"
        "\t\t\t\t    \"Received with invalid mcs in EHT mode %d\\n\",\n"
        "\t\t\t\t    rate_mcs);\n"
        "\t\t\trate_mcs = ATH12K_EHT_MCS_MAX;\n"
        "\t\t}\n"
        "\t\trx_status->encoding = RX_ENC_EHT;\n"
        "\t\trx_status->rate_idx = rate_mcs;\n"
        "\t\trx_status->nss = (nss && nss <= 8) ? nss : 1;\n"
        "\t\trx_status->eht.gi = ath12k_mac_eht_gi_to_nl80211_eht_gi(sgi);\n"
        "\t\trx_status->bw = ath12k_mac_bw_to_mac80211_bw(bw);\n"
        "\t\tbreak;",
    ),
])

patch_file("gen/ath12k-src/dp_htt.c", [
    (
        "\tif (flags == WMI_RATE_PREAMBLE_HE && mcs > ATH12K_HE_MCS_MAX) {\n"
        "\t\tath12k_warn(ab, \"Invalid HE mcs %d peer stats\",  mcs);\n"
        "\t\treturn;\n"
        "\t}\n\n"
        "\tif (flags == WMI_RATE_PREAMBLE_VHT && mcs > ATH12K_VHT_MCS_MAX) {\n"
        "\t\tath12k_warn(ab, \"Invalid VHT mcs %d peer stats\",  mcs);\n"
        "\t\treturn;\n"
        "\t}",
        "\tif (flags == WMI_RATE_PREAMBLE_HE && mcs > ATH12K_HE_MCS_MAX) {\n"
        "\t\tif (mcs <= 13) {\n"
        "\t\t\tmcs = ATH12K_HE_MCS_MAX;\n"
        "\t\t} else {\n"
        "\t\t\tath12k_warn(ab, \"Invalid HE mcs %d peer stats\",  mcs);\n"
        "\t\t\treturn;\n"
        "\t\t}\n"
        "\t}\n\n"
        "\tif (flags == WMI_RATE_PREAMBLE_VHT && mcs > ATH12K_VHT_MCS_MAX) {\n"
        "\t\tif (mcs <= 11) {\n"
        "\t\t\tmcs = ATH12K_VHT_MCS_MAX;\n"
        "\t\t} else {\n"
        "\t\t\tath12k_warn(ab, \"Invalid VHT mcs %d peer stats\",  mcs);\n"
        "\t\t\treturn;\n"
        "\t\t}\n"
        "\t}",
    ),
])

patch_file("gen/ath12k-src/wifi7/dp_tx.c", [
    (
        "\tcase HAL_TX_RATE_STATS_PKT_TYPE_11AC:\n"
        "\t\tif (ts->mcs > ATH12K_VHT_MCS_MAX) {\n"
        "\t\t\tath12k_warn(dp->ab, \"Invalid VHT mcs index %d\\n\", ts->mcs);\n"
        "\t\t\treturn;\n"
        "\t\t}\n\n"
        "\t\ttxrate.mcs = ts->mcs;\n"
        "\t\ttxrate.flags = RATE_INFO_FLAGS_VHT_MCS;\n\n"
        "\t\tif (ts->sgi)\n"
        "\t\t\ttxrate.flags |= RATE_INFO_FLAGS_SHORT_GI;\n"
        "\t\tbreak;\n"
        "\tcase HAL_TX_RATE_STATS_PKT_TYPE_11AX:\n"
        "\t\tif (ts->mcs > ATH12K_HE_MCS_MAX) {\n"
        "\t\t\tath12k_warn(dp->ab, \"Invalid HE mcs index %d\\n\", ts->mcs);\n"
        "\t\t\treturn;\n"
        "\t\t}\n\n"
        "\t\ttxrate.mcs = ts->mcs;",
        "\tcase HAL_TX_RATE_STATS_PKT_TYPE_11AC:\n"
        "\t\tif (ts->mcs > 11) {\n"
        "\t\t\tath12k_warn(dp->ab, \"Invalid VHT mcs index %d\\n\", ts->mcs);\n"
        "\t\t\treturn;\n"
        "\t\t}\n\n"
        "\t\ttxrate.mcs = ts->mcs > ATH12K_VHT_MCS_MAX ? ATH12K_VHT_MCS_MAX : ts->mcs;\n"
        "\t\ttxrate.flags = RATE_INFO_FLAGS_VHT_MCS;\n\n"
        "\t\tif (ts->sgi)\n"
        "\t\t\ttxrate.flags |= RATE_INFO_FLAGS_SHORT_GI;\n"
        "\t\tbreak;\n"
        "\tcase HAL_TX_RATE_STATS_PKT_TYPE_11AX:\n"
        "\t\tif (ts->mcs > 13) {\n"
        "\t\t\tath12k_warn(dp->ab, \"Invalid HE mcs index %d\\n\", ts->mcs);\n"
        "\t\t\treturn;\n"
        "\t\t}\n\n"
        "\t\ttxrate.mcs = ts->mcs > ATH12K_HE_MCS_MAX ? ATH12K_HE_MCS_MAX : ts->mcs;",
    ),
])

# 7. wifi7/dp_rx.c: non-reentrant dsb/isb/yield msdu_done poll across all 3 checkpoints + no null_q_desc batch purge
patch_file("gen/ath12k-src/wifi7/dp_rx.c", [
    (
        "\tath12k_dp_extract_rx_desc_data(hal, rx_info, rx_desc, lrx_desc);\n"
        "\tif (!rx_info->msdu_done) {",
        "\tath12k_dp_extract_rx_desc_data(hal, rx_info, rx_desc, lrx_desc);\n"
        "\tfor (int tries = 0; !rx_info->msdu_done && tries < 8000; tries++) {\n"
        "\t\t__asm__ volatile(\"dsb sy; isb; yield\" ::: \"memory\");\n"
        "\t\tath12k_dp_extract_rx_desc_data(hal, rx_info, rx_desc, lrx_desc);\n"
        "\t}\n"
        "\tif (!rx_info->msdu_done) {",
    ),
    (
        "\tath12k_wifi7_dp_rx_process_received_packets(dp, napi, &msdu_list,\n"
        "\t\t\t\t\t\t    ring_id);",
        "\tif (!total_msdu_reaped) {\n"
        "\t\t__skb_queue_purge(&msdu_list);\n"
        "\t\treturn 0;\n"
        "\t}\n\n"
        "\tath12k_wifi7_dp_rx_process_received_packets(dp, napi, &msdu_list,\n"
        "\t\t\t\t\t\t    ring_id);",
    ),
    (
        "\tu16 msdu_len = rx_info->msdu_len;\n"
        "\tstruct hal_rx_desc *desc = (struct hal_rx_desc *)msdu->data;\n"
        "\tu8 l3pad_bytes = rx_info->l3_pad_bytes;\n"
        "\tstruct ath12k_skb_rxcb *rxcb = ATH12K_SKB_RXCB(msdu);\n"
        "\tu32 hal_rx_desc_sz = dp->ab->hal.hal_desc_sz;\n",
        "\tstruct hal_rx_desc *desc = (struct hal_rx_desc *)msdu->data;\n"
        "\tstruct ath12k_skb_rxcb *rxcb = ATH12K_SKB_RXCB(msdu);\n"
        "\tu32 hal_rx_desc_sz = dp->ab->hal.hal_desc_sz;\n"
        "\tfor (int tries = 0; !rx_info->msdu_done && tries < 8000; tries++) {\n"
        "\t\t__asm__ volatile(\"dsb sy; isb; yield\" ::: \"memory\");\n"
        "\t\tath12k_dp_extract_rx_desc_data(dp->hal, rx_info, desc, desc);\n"
        "\t}\n"
        "\tu16 msdu_len = rx_info->msdu_len;\n"
        "\tu8 l3pad_bytes = rx_info->l3_pad_bytes;\n",
    ),
    (
        "\tif (!rx_info->msdu_done) {\n"
        "\t\tath12k_warn(ab,\n"
        "\t\t\t    \"msdu_done bit not set in null_q_des processing\\n\");\n"
        "\t\t__skb_queue_purge(msdu_list);\n"
        "\t\treturn -EIO;\n"
        "\t}",
        "\tif (!rx_info->msdu_done) {\n"
        "\t\tath12k_warn(ab,\n"
        "\t\t\t    \"msdu_done bit not set in null_q_des processing\\n\");\n"
        "\t\treturn -EIO;\n"
        "\t}",
    ),
    (
        "\tath12k_dp_extract_rx_desc_data(dp->hal, &rx_info, rx_desc, rx_desc);\n",
        "\tath12k_dp_extract_rx_desc_data(dp->hal, &rx_info, rx_desc, rx_desc);\n"
        "\tfor (int tries = 0; !rx_info.msdu_done && tries < 8000; tries++) {\n"
        "\t\t__asm__ volatile(\"dsb sy; isb; yield\" ::: \"memory\");\n"
        "\t\tath12k_dp_extract_rx_desc_data(dp->hal, &rx_info, rx_desc, rx_desc);\n"
        "\t}\n",
    ),
])

# 8. v16-all + Wave-60b: dp.c bank_profiles NULL guard (upstream 24e29df4), peer_id 0 lookup, RX ring 4096, SKB pool
patch_file("gen/ath12k-src/dp.c", [
    (
        "\tspin_lock_bh(&dp->tx_bank_lock);\n"
        "\t/* TODO: implement using idr kernel framework*/",
        "\tspin_lock_bh(&dp->tx_bank_lock);\n"
        "\tif (!dp->bank_profiles) {\n"
        "\t\tspin_unlock_bh(&dp->tx_bank_lock);\n"
        "\t\treturn DP_INVALID_BANK_ID;\n"
        "\t}\n"
        "\t/* TODO: implement using idr kernel framework*/",
    ),
    (
        "void ath12k_dp_tx_put_bank_profile(struct ath12k_dp *dp, u8 bank_id)\n"
        "{\n"
        "\tspin_lock_bh(&dp->tx_bank_lock);\n"
        "\tdp->bank_profiles[bank_id].num_users--;\n"
        "\tspin_unlock_bh(&dp->tx_bank_lock);\n"
        "}",
        "void ath12k_dp_tx_put_bank_profile(struct ath12k_dp *dp, u8 bank_id)\n"
        "{\n"
        "\tif (!dp)\n"
        "\t\treturn;\n"
        "\tspin_lock_bh(&dp->tx_bank_lock);\n"
        "\tif (dp->bank_profiles && bank_id < dp->num_bank_profiles &&\n"
        "\t    dp->bank_profiles[bank_id].num_users)\n"
        "\t\tdp->bank_profiles[bank_id].num_users--;\n"
        "\tspin_unlock_bh(&dp->tx_bank_lock);\n"
        "}",
    ),
    (
        "static void ath12k_dp_deinit_bank_profiles(struct ath12k_base *ab)\n"
        "{\n"
        "\tstruct ath12k_dp *dp = ath12k_ab_to_dp(ab);\n\n"
        "\tkfree(dp->bank_profiles);\n"
        "\tdp->bank_profiles = NULL;\n"
        "}",
        "static void ath12k_dp_deinit_bank_profiles(struct ath12k_base *ab)\n"
        "{\n"
        "\tstruct ath12k_dp *dp = ath12k_ab_to_dp(ab);\n\n"
        "\tif (!dp->bank_profiles)\n"
        "\t\treturn;\n"
        "\tspin_lock_bh(&dp->tx_bank_lock);\n"
        "\tkfree(dp->bank_profiles);\n"
        "\tdp->bank_profiles = NULL;\n"
        "\tdp->num_bank_profiles = 0;\n"
        "\tspin_unlock_bh(&dp->tx_bank_lock);\n"
        "}",
    ),
])

patch_file("gen/ath12k-src/dp_peer.c", [
    (
        "\tif (!peer_id || peer_id >= ATH12K_DP_PEER_ID_INVALID)",
        "\tif (peer_id >= ATH12K_DP_PEER_ID_INVALID)",
    ),
])

patch_file("gen/ath12k-src/dp.h", [
    (
        "#define DP_RXDMA_BUF_RING_SIZE\t\t512",
        "#define DP_RXDMA_BUF_RING_SIZE\t\t4096",
    ),
    (
        "#define DP_RX_MAC_BUF_RING_SIZE\t\t128",
        "#define DP_RX_MAC_BUF_RING_SIZE\t\t2048",
    ),
    (
        "#define DP_RXDMA_MON_STATUS_RING_SIZE\t1024",
        "#define DP_RXDMA_MON_STATUS_RING_SIZE\t128",
    ),
])

patch_file("gen/src/nw_mac80211.c", [
    (
        "#define RXQ_MAX 512",
        "#define RXQ_MAX 4096",
    ),
    (
        "void ieee80211_rx_napi(struct ieee80211_hw *hw, struct ieee80211_sta *sta, struct sk_buff *skb, struct napi_struct *napi) {\n"
        "  (void)hw; (void)napi; (void)sta; rx_defer(skb); }",
        "void ieee80211_rx_napi(struct ieee80211_hw *hw, struct ieee80211_sta *sta, struct sk_buff *skb, struct napi_struct *napi) {\n"
        "  (void)hw; (void)napi; (void)sta;\n"
        "  /* Wave-60: inline 802.3 non-EAPOL data RX fast-path (0 g_rxq hop, instant DMA & sk_buff recycle before refill). */\n"
        "  if (skb && g_hooks.rx) {\n"
        "    struct ieee80211_rx_status *rs = IEEE80211_SKB_RXCB(skb);\n"
        "    if ((rs->flag & RX_FLAG_8023) && skb->len >= 14 &&\n"
        "        !(skb->data[12] == 0x88 && skb->data[13] == 0x8e)) {\n"
        "      g_hooks.rx(g_hw, skb);\n"
        "      kfree_skb(skb);\n"
        "      return;\n"
        "    }\n"
        "  }\n"
        "  rx_defer(skb); }",
    ),
])

patch_file("gen/src/nw_net.c", [
    (
        "struct sk_buff *alloc_skb(unsigned int size, gfp_t f) {\n"
        "  (void)f; struct sk_buff *s = lx_alloc(sizeof *s, 1); if (!s) return 0;\n"
        "  /* packet data lives in the DMA window: the device reads and writes it */\n"
        "  size = ALIGN(size, 4); u64 bus; u8 *b = lx_plat->dma_alloc(size + sizeof(struct skb_shared_info) + 64, &bus); if (!b) { lx_free(s); return 0; }\n"
        "  s->head = s->data = s->tail = b; s->end = b + size; s->truesize = size; return s; }\n"
        "struct sk_buff *__dev_alloc_skb(unsigned int size, gfp_t f) { struct sk_buff *s = alloc_skb(size + 32, f); if (s) skb_reserve(s, 32); return s; }\n"
        "void kfree_skb(struct sk_buff *s) { if (!s) return; lx_plat->dma_free(0, s->head, 0); lx_free(s); }",
        "/* Wave-60: 2048-slot O(1) sk_buff metadata pool (0 per-packet kalloc_data/kfree_data on hot RX/TX). */\n"
        "#define NW_SKB_POOL_MAX 2048u\n"
        "static struct sk_buff *g_skb_pool;\n"
        "static unsigned g_skb_pool_n;\n"
        "static volatile int g_skb_pool_lock;\n"
        "static inline void skb_pool_lock(void) { while (__atomic_exchange_n(&g_skb_pool_lock, 1, __ATOMIC_ACQUIRE)) { __asm__ volatile(\"yield\" ::: \"memory\"); } }\n"
        "static inline void skb_pool_unlock(void) { __atomic_store_n(&g_skb_pool_lock, 0, __ATOMIC_RELEASE); }\n"
        "static struct sk_buff *skb_struct_get(void) {\n"
        "  struct sk_buff *s = 0;\n"
        "  skb_pool_lock();\n"
        "  if (g_skb_pool) { s = g_skb_pool; g_skb_pool = s->next; g_skb_pool_n--; }\n"
        "  skb_pool_unlock();\n"
        "  if (s) { memset(s, 0, sizeof *s); return s; }\n"
        "  return lx_alloc(sizeof *s, 1);\n"
        "}\n"
        "static void skb_struct_put(struct sk_buff *s) {\n"
        "  int cached = 0;\n"
        "  skb_pool_lock();\n"
        "  if (g_skb_pool_n < NW_SKB_POOL_MAX) { s->next = g_skb_pool; g_skb_pool = s; g_skb_pool_n++; cached = 1; }\n"
        "  skb_pool_unlock();\n"
        "  if (!cached) lx_free(s);\n"
        "}\n"
        "struct sk_buff *alloc_skb(unsigned int size, gfp_t f) {\n"
        "  extern void *hakios_dada_wifi_skb_dma_alloc(size_t payload_sz, size_t shared_info_sz, u64 *bus);\n"
        "  (void)f; struct sk_buff *s = skb_struct_get(); if (!s) return 0;\n"
        "  size = ALIGN(size, 4); u64 bus; u8 *b = hakios_dada_wifi_skb_dma_alloc(size, sizeof(struct skb_shared_info), &bus);\n"
        "  if (!b) { skb_struct_put(s); return 0; }\n"
        "  s->head = s->data = s->tail = b; s->end = b + size; s->truesize = size; return s; }\n"
        "struct sk_buff *__dev_alloc_skb(unsigned int size, gfp_t f) { struct sk_buff *s = alloc_skb(size + 32, f); if (s) skb_reserve(s, 32); return s; }\n"
        "void kfree_skb(struct sk_buff *s) { if (!s) return; lx_plat->dma_free(0, s->head, 0); skb_struct_put(s); }",
    ),
])

patch_file("gen/src/nw_sta.c", [
    (
        "#define MAX_BSS 48",
        "/* Wave-56 (UniXNU/Ath12kWifi): double BSS cache capacity to 96 for dense environments. */\n"
        "#define MAX_BSS 96\n"
        "#define NW_SCAN_FREQ_MAX 64",
    ),
    (
        "struct bss { u8 bssid[6]; u8 ssid_len; u8 ssid[32]; u32 freq; s8 signal; u16 caps, interval; u64 seen; u16 ie_len; u8 ie[IE_MAX]; };",
        "struct bss { u8 bssid[6]; u8 ssid_len; u8 ssid[32]; u32 freq; s8 signal; u16 caps, interval; u64 seen; u16 ie_len; u8 ie[IE_MAX]; u8 he_cap_len, he_op_len; u8 he_cap[48]; u8 he_op[16]; };\n"
        "struct nw_sta_phy_snap {\n"
        "  u8 ht_on, vht_on, he_on, he_mode, ap_he, peer_nss, peer_bw, rx_enc, rx_mcs, rx_nss, rx_bw, rx_sgi, rx_gi;\n"
        "  u16 width_mhz, rx_ba_mask;\n"
        "  u8 bssid[6];\n"
        "};\n"
        "static struct nw_sta_phy_snap g_phy_snap;\n"
        "static void nw_extract_he_ies(const u8 *ies, unsigned full_len, struct bss *b) {\n"
        "  const u8 *p = ies, *end = ies + full_len;\n"
        "  while (p + 2 <= end) {\n"
        "    u8 eid = p[0], elen = p[1];\n"
        "    if (p + 2 + elen > end) break;\n"
        "    if (eid == WLAN_EID_EXTENSION && elen >= 2) {\n"
        "      u8 ext = p[2], dlen = (u8)(elen - 1);\n"
        "      if (ext == WLAN_EID_EXT_HE_CAPABILITY && dlen >= 25 && dlen <= sizeof(b->he_cap)) {\n"
        "        b->he_cap_len = dlen; memcpy(b->he_cap, p + 3, dlen);\n"
        "      } else if (ext == WLAN_EID_EXT_HE_OPERATION && dlen >= 6 && dlen <= sizeof(b->he_op)) {\n"
        "        b->he_op_len = dlen; memcpy(b->he_op, p + 3, dlen);\n"
        "      }\n"
        "    }\n"
        "    p += 2 + elen;\n"
        "  }\n"
        "}",
    ),
    (
        "  const u8 *ie = skb->data + hdr; unsigned len = skb->len - hdr; if (len > IE_MAX) len = IE_MAX;\n"
        "  const struct element *ssid = cfg80211_find_elem_match(WLAN_EID_SSID, ie, len, 0, 0, 0);\n"
        "  struct bss b; memset(&b, 0, sizeof b); memcpy(b.bssid, m->bssid, 6);\n"
        "  if (ssid && ssid->datalen <= 32) { b.ssid_len = ssid->datalen; memcpy(b.ssid, ssid->data, ssid->datalen); }\n"
        "  b.freq = st->freq; b.signal = st->signal; b.caps = le16_to_cpu(m->u.beacon.capab_info); b.interval = le16_to_cpu(m->u.beacon.beacon_int);\n"
        "  b.seen = lx_now_ms(); b.ie_len = len; memcpy(b.ie, ie, len);",
        "  const u8 *ie = skb->data + hdr; unsigned full_len = skb->len - hdr; unsigned len = full_len > IE_MAX ? IE_MAX : full_len;\n"
        "  const struct element *ssid = cfg80211_find_elem_match(WLAN_EID_SSID, ie, len, 0, 0, 0);\n"
        "  struct bss b; memset(&b, 0, sizeof b); memcpy(b.bssid, m->bssid, 6);\n"
        "  if (ssid && ssid->datalen <= 32) { b.ssid_len = ssid->datalen; memcpy(b.ssid, ssid->data, ssid->datalen); }\n"
        "  b.freq = st->freq; b.signal = st->signal; b.caps = le16_to_cpu(m->u.beacon.capab_info); b.interval = le16_to_cpu(m->u.beacon.beacon_int);\n"
        "  b.seen = lx_now_ms(); b.ie_len = len; memcpy(b.ie, ie, len);\n"
        "  nw_extract_he_ies(ie, full_len, &b);",
    ),
    (
        "int nw_wifi_bss_count(void) { return g_nbss; }",
        "int nw_wifi_bss_count(void) { return __atomic_load_n(&g_nbss, __ATOMIC_ACQUIRE); }\n"
        "void nw_wifi_bss_clear(void) { lock(); g_nbss = 0; nw_wifi_stats.bss_seen = 0; unlock(); }",
    ),
    (
        "  if (at < 0) { if (g_nbss < MAX_BSS) at = g_nbss++; else { u64 old = ~0ull; for (int i = 0; i < MAX_BSS; i++) if (g_bss[i].seen < old) { old = g_bss[i].seen; at = i; } } }",
        "  if (at < 0) {\n"
        "    if (g_nbss < MAX_BSS) at = g_nbss++;\n"
        "    else {\n"
        "      u64 old = ~0ull;\n"
        "      for (int i = 0; i < MAX_BSS; i++) {\n"
        "        if (C.state >= NW_STA_AUTH && !memcmp(g_bss[i].bssid, C.ap.bssid, 6)) continue;\n"
        "        if (g_bss[i].seen < old) { old = g_bss[i].seen; at = i; }\n"
        "      }\n"
        "      if (at < 0) { unlock(); return; }\n"
        "    }\n"
        "  }",
    ),
    (
        "static int g_scan_running; static int g_connect_waits; static int g_scan_directed; static u8 g_scan_ssid[32]; static u8 g_scan_ssid_len;",
        "static int g_scan_running; static int g_connect_waits; static int g_scan_directed; static u8 g_scan_ssid[32]; static u8 g_scan_ssid_len;\n"
        "static u16 g_scan_freqs[NW_SCAN_FREQ_MAX]; static u8 g_scan_nfreqs;\n"
        "void nw_sta_get_phy_snap(struct nw_sta_phy_snap *out) {\n"
        "  if (!out) return;\n"
        "  extern int hakios_dada_wifi_he_mode(void);\n"
        "  *out = g_phy_snap;\n"
        "  out->he_mode = (u8)hakios_dada_wifi_he_mode();\n"
        "  out->rx_ba_mask = C.rx_ba_mask;\n"
        "}",
    ),
    (
        "static void do_scan(const u8 *ssid, u8 len) {\n"
        "  if (!g_hw || !g_vif || g_scan_running || g_connect_waits || (C.state >= NW_STA_AUTH && C.state != NW_STA_UP)) return;\n"
        "  int n = 0; for (int b = 0; b < NUM_NL80211_BANDS; b++) if (g_hw->wiphy->bands[b]) n += g_hw->wiphy->bands[b]->n_channels;\n"
        "  struct ieee80211_scan_request *rq = lx_alloc(sizeof *rq + sizeof(struct ieee80211_channel *) * n + 2 * sizeof(struct cfg80211_ssid), 1); if (!rq) return;\n"
        "  struct cfg80211_ssid *ss = (struct cfg80211_ssid *)((u8 *)rq + sizeof *rq + sizeof(struct ieee80211_channel *) * n);\n"
        "  int k = 0;\n"
        "  /* 6 GHz is left out: the system is never offered its channels, and its 59 passive channels were most of an 11 s scan */\n"
        "  for (int b = 0; b < NUM_NL80211_BANDS; b++) { struct ieee80211_supported_band *sb = g_hw->wiphy->bands[b]; if (!sb || b == NL80211_BAND_6GHZ) continue;\n"
        "    for (int i = 0; i < sb->n_channels; i++) if (!(sb->channels[i].flags & IEEE80211_CHAN_DISABLED)) rq->req.channels[k++] = &sb->channels[i]; }\n"
        "  rq->req.n_channels = k; rq->req.wiphy = g_hw->wiphy; rq->req.flags = 0;",
        "static void do_scan(const u8 *ssid, u8 len, const u16 *freqs, u8 nfreqs) {\n"
        "  if (!g_hw || !g_vif || g_scan_running || g_connect_waits || (C.state >= NW_STA_AUTH && C.state != NW_STA_UP)) {\n"
        "    if (!g_scan_running && g_ev.scan_done) g_ev.scan_done();\n"
        "    return;\n"
        "  }\n"
        "  int n = 0; for (int b = 0; b < NUM_NL80211_BANDS; b++) if (g_hw->wiphy->bands[b]) n += g_hw->wiphy->bands[b]->n_channels;\n"
        "  struct ieee80211_scan_request *rq = lx_alloc(sizeof *rq + sizeof(struct ieee80211_channel *) * n + 2 * sizeof(struct cfg80211_ssid), 1); if (!rq) { if (g_ev.scan_done) g_ev.scan_done(); return; }\n"
        "  struct cfg80211_ssid *ss = (struct cfg80211_ssid *)((u8 *)rq + sizeof *rq + sizeof(struct ieee80211_channel *) * n);\n"
        "  int k = 0;\n"
        "  /* Wave-56: honor requested 2.4/5 GHz channel subsets for sub-second Settings/wifid scans; fall back to full 2.4/5 GHz sweep. */\n"
        "  if (freqs && nfreqs > 0) {\n"
        "    for (u8 fi = 0; fi < nfreqs && k < n; fi++) {\n"
        "      u32 target = freqs[fi];\n"
        "      if (target >= 5925u) continue;\n"
        "      for (int b = 0; b < NUM_NL80211_BANDS; b++) {\n"
        "        struct ieee80211_supported_band *sb = g_hw->wiphy->bands[b]; if (!sb || b == NL80211_BAND_6GHZ) continue;\n"
        "        for (int i = 0; i < sb->n_channels; i++) {\n"
        "          if ((u32)sb->channels[i].center_freq == target && !(sb->channels[i].flags & IEEE80211_CHAN_DISABLED)) {\n"
        "            int dup = 0; for (int j = 0; j < k; j++) if (rq->req.channels[j] == &sb->channels[i]) { dup = 1; break; }\n"
        "            if (!dup) rq->req.channels[k++] = &sb->channels[i];\n"
        "          }\n"
        "        }\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "  if (k == 0) {\n"
        "    for (int b = 0; b < NUM_NL80211_BANDS; b++) { struct ieee80211_supported_band *sb = g_hw->wiphy->bands[b]; if (!sb || b == NL80211_BAND_6GHZ) continue;\n"
        "      for (int i = 0; i < sb->n_channels; i++) if (!(sb->channels[i].flags & IEEE80211_CHAN_DISABLED)) rq->req.channels[k++] = &sb->channels[i]; }\n"
        "  }\n"
        "  rq->req.n_channels = k; rq->req.wiphy = g_hw->wiphy; rq->req.flags = 0;",
    ),
    (
        "int nw_wifi_scan(const uint8_t *ssid, size_t len) { lock(); g_req.kind = REQ_SCAN; g_scan_directed = len != 0; g_scan_ssid_len = len > 32 ? 32 : len; if (ssid) memcpy(g_scan_ssid, ssid, g_scan_ssid_len); unlock(); return 0; }",
        "int nw_wifi_scan_frequencies(const uint8_t *ssid, size_t len, const uint16_t *freqs, size_t nfreqs) {\n"
        "  lock();\n"
        "  g_req.kind = REQ_SCAN;\n"
        "  g_scan_directed = len != 0;\n"
        "  g_scan_ssid_len = len > 32 ? 32 : (u8)len;\n"
        "  if (ssid && g_scan_ssid_len) memcpy(g_scan_ssid, ssid, g_scan_ssid_len);\n"
        "  if (freqs && nfreqs > 0) {\n"
        "    u8 cnt = nfreqs > NW_SCAN_FREQ_MAX ? NW_SCAN_FREQ_MAX : (u8)nfreqs;\n"
        "    memcpy(g_scan_freqs, freqs, (size_t)cnt * sizeof(u16));\n"
        "    g_scan_nfreqs = cnt;\n"
        "  } else {\n"
        "    g_scan_nfreqs = 0;\n"
        "  }\n"
        "  unlock();\n"
        "  return 0;\n"
        "}\n"
        "int nw_wifi_scan(const uint8_t *ssid, size_t len) { return nw_wifi_scan_frequencies(ssid, len, 0, 0); }",
    ),
    (
        "static void lock(void) { while (__atomic_exchange_n(&g_lock, 1, __ATOMIC_ACQUIRE)) { } }",
        "static void lock(void) { while (__atomic_exchange_n(&g_lock, 1, __ATOMIC_ACQUIRE)) { __asm__ volatile(\"yield\" ::: \"memory\"); } }",
    ),
    (
        "static struct { int kind; u8 ssid[32]; u8 ssid_len; u8 bssid[6]; int has_bssid; char pass[65]; int pass_len; int has_pass; } g_req;",
        "struct nw_req_snap { int kind; u8 ssid[32]; u8 ssid_len; u8 bssid[6]; int has_bssid; char pass[65]; int pass_len; int has_pass; };\n"
        "static struct nw_req_snap g_req, g_conn_req;\n"
        "static volatile unsigned g_tx_submitted;\n"
        "static void (*g_rx_ex)(const uint8_t *eth, size_t len, uint32_t csum_flags);\n"
        "static u8 g_tx_next_csum;\n"
        "static struct txq_item *g_txq_pool;\n"
        "static unsigned g_txq_pool_n;\n"
        "void nw_wifi_set_rx_ex(void (*fn)(const uint8_t *eth, size_t len, uint32_t csum_flags)) { g_rx_ex = fn; }",
    ),
    (
        "  u8 gtk[32]; int gtk_len, gtk_idx; int m4_done; u64 m4_at; u64 hb_at; unsigned hb_frames, hb_beacons, hb_quiet; u64 bmiss_at; unsigned bmiss_frames;",
        "  u8 gtk[32]; int gtk_len, gtk_idx; int m4_done; u64 m4_at; u64 hb_at; unsigned hb_frames, hb_beacons, hb_quiet; u64 bmiss_at; unsigned bmiss_frames;\n"
        "  u16 rx_ba_mask; u64 quiet_diag_at; unsigned ap_rx_frames; u8 bmiss_probes;",
    ),
    (
        "  sta->link[0] = &sta->deflink; sta->max_rx_aggregation_subframes = 8; sta->deflink.rx_nss = 1; sta->deflink.bandwidth = cap_bandwidth();",
        "  sta->link[0] = &sta->deflink; sta->max_rx_aggregation_subframes = 64; sta->deflink.rx_nss = 1; sta->deflink.bandwidth = cap_bandwidth(); C.rx_ba_mask = 0;",
    ),
    (
        "static u8 g_vht_ie[2 + sizeof(struct ieee80211_vht_cap)];\n"
        "static unsigned g_ht_ie_len, g_vht_ie_len;\n"
        "static enum nl80211_band g_cap_band;\n"
        "static bool g_ht_on, g_vht_on;",
        "static u8 g_vht_ie[2 + sizeof(struct ieee80211_vht_cap)];\n"
        "static u8 g_he_ie[64];\n"
        "static unsigned g_ht_ie_len, g_vht_ie_len, g_he_ie_len;\n"
        "static enum nl80211_band g_cap_band;\n"
        "static bool g_ht_on, g_vht_on, g_he_on;",
    ),
    (
        "  if (vht && vht[1] >= 5 && primary >= 4900) {\n"
        "    const u8 width = vht[2]; u32 centre = freq_of_index(vht[3], primary);\n"
        "    if (width == 2 && vht[4] < 200) {                                /* 160 MHz: segment 0 is one half, segment 1 the other */\n"
        "      u32 other = freq_of_index(vht[4], primary);\n"
        "      if (other == centre - 40 || other == centre + 40) centre = (centre + other) / 2; }\n"
        "    if (centre && (centre == primary - 30 || centre == primary - 10 || centre == primary + 10 || centre == primary + 30\n"
        "                   || centre == primary - 50 || centre == primary + 50 || centre == primary - 70 || centre == primary + 70)) {\n"
        "      g_center_freq1 = centre;\n"
        "      if (width == 2) return NL80211_CHAN_WIDTH_160;\n"
        "      if (width == 1) return NL80211_CHAN_WIDTH_80;\n"
        "      if (width == 3 && vht[4] < 200) return NL80211_CHAN_WIDTH_80P80; } }",
        "  extern int hakios_dada_wifi_max_bw(void), hakios_dada_wifi_he_mode(void);\n"
        "  int max_bw = hakios_dada_wifi_max_bw();\n"
        "  if (hakios_dada_wifi_he_mode() >= 2 && max_bw < 160) max_bw = 160;\n"
        "  if (max_bw >= 80 && vht && vht[1] >= 5 && primary >= 4900) {\n"
        "    const u8 width = vht[2]; u32 centre = freq_of_index(vht[3], primary);\n"
        "    /* Wave-60b: support both legacy VHT width==2 and IEEE 802.11-2020 width==1 + ccfs1=centre+-40 MHz for 160 MHz. */\n"
        "    if (max_bw >= 160 && width == 1 && vht[4] != 0 && vht[4] < 200) {\n"
        "      u32 c160 = freq_of_index(vht[4], primary);\n"
        "      if (c160 == centre - 40 || c160 == centre + 40) {\n"
        "        g_center_freq1 = c160;\n"
        "        return NL80211_CHAN_WIDTH_160;\n"
        "      }\n"
        "    }\n"
        "    if (max_bw >= 160 && width == 2 && vht[4] < 200) {               /* 160 MHz: segment 0 is one half, segment 1 the other */\n"
        "      u32 other = freq_of_index(vht[4], primary);\n"
        "      if (other == centre - 40 || other == centre + 40) centre = (centre + other) / 2; }\n"
        "    if (centre && (centre == primary - 30 || centre == primary - 10 || centre == primary + 10 || centre == primary + 30\n"
        "                   || centre == primary - 50 || centre == primary + 50 || centre == primary - 70 || centre == primary + 70)) {\n"
        "      g_center_freq1 = centre;\n"
        "      if (max_bw >= 160 && width == 2) return NL80211_CHAN_WIDTH_160;\n"
        "      if (width == 1 || width == 2) return NL80211_CHAN_WIDTH_80;\n"
        "      if (width == 3 && vht[4] < 200) return NL80211_CHAN_WIDTH_80P80; } }",
    ),
    (
        "  if (!any40) return NL80211_CHAN_WIDTH_20;",
        "  if (!any40 || max_bw < 40) return NL80211_CHAN_WIDTH_20;",
    ),
    (
        "  if (sb->ht_cap.ht_supported) {\n"
        "    struct ieee80211_ht_cap cap; memset(&cap, 0, sizeof cap);\n"
        "    cap.cap_info = cpu_to_le16(sb->ht_cap.cap & ~(wide ? 0 : IEEE80211_HT_CAP_SUP_WIDTH_20_40));\n"
        "    cap.ampdu_params_info = (sb->ht_cap.ampdu_factor & 0x3) | ((sb->ht_cap.ampdu_density & 0x7) << 2);\n"
        "    memcpy(&cap.mcs, &sb->ht_cap.mcs, sizeof cap.mcs);",
        "  extern int hakios_dada_wifi_ht_en(void), hakios_dada_wifi_vht_en(void), hakios_dada_wifi_max_nss(void);\n"
        "  int ht_en = hakios_dada_wifi_ht_en(), vht_en = hakios_dada_wifi_vht_en(), max_nss = hakios_dada_wifi_max_nss();\n"
        "  if (ht_en && sb->ht_cap.ht_supported) {\n"
        "    struct ieee80211_ht_cap cap; memset(&cap, 0, sizeof cap);\n"
        "    cap.cap_info = cpu_to_le16(sb->ht_cap.cap & ~(wide ? 0 : IEEE80211_HT_CAP_SUP_WIDTH_20_40));\n"
        "    cap.ampdu_params_info = (sb->ht_cap.ampdu_factor & 0x3) | ((sb->ht_cap.ampdu_density & 0x7) << 2);\n"
        "    memcpy(&cap.mcs, &sb->ht_cap.mcs, sizeof cap.mcs);\n"
        "    for (int i = max_nss; i < 4; i++) cap.mcs.rx_mask[i] = 0;",
    ),
    (
        "  g_ht_ie_len = g_vht_ie_len = 0; g_ht_on = g_vht_on = false; g_cap_band = band;",
        "  g_ht_ie_len = g_vht_ie_len = g_he_ie_len = 0; g_ht_on = g_vht_on = g_he_on = false; g_cap_band = band;",
    ),
    (
        "  if (sb->vht_cap.vht_supported && band != NL80211_BAND_2GHZ) {\n"
        "    struct ieee80211_vht_cap cap; memset(&cap, 0, sizeof cap);\n"
        "    cap.vht_cap_info = cpu_to_le32(sb->vht_cap.cap);\n"
        "    memcpy(&cap.supp_mcs, &sb->vht_cap.vht_mcs, sizeof cap.supp_mcs);\n"
        "    g_vht_ie[0] = WLAN_EID_VHT_CAPABILITY; g_vht_ie[1] = sizeof cap; memcpy(g_vht_ie + 2, &cap, sizeof cap);\n"
        "    g_vht_ie_len = 2 + sizeof cap; g_vht_on = true;\n"
        "  }",
        "  if (ht_en && vht_en && sb->vht_cap.vht_supported && band != NL80211_BAND_2GHZ) {\n"
        "    struct ieee80211_vht_cap cap; memset(&cap, 0, sizeof cap);\n"
        "    cap.vht_cap_info = cpu_to_le32(sb->vht_cap.cap);\n"
        "    memcpy(&cap.supp_mcs, &sb->vht_cap.vht_mcs, sizeof cap.supp_mcs);\n"
        "    if (max_nss < 2) {\n"
        "      u16 rm = le16_to_cpu(cap.supp_mcs.rx_mcs_map), tm = le16_to_cpu(cap.supp_mcs.tx_mcs_map);\n"
        "      for (int i = max_nss; i < 8; i++) { rm |= (u16)(3u << (2 * i)); tm |= (u16)(3u << (2 * i)); }\n"
        "      cap.supp_mcs.rx_mcs_map = cpu_to_le16(rm); cap.supp_mcs.tx_mcs_map = cpu_to_le16(tm);\n"
        "    }\n"
        "    g_vht_ie[0] = WLAN_EID_VHT_CAPABILITY; g_vht_ie[1] = sizeof cap; memcpy(g_vht_ie + 2, &cap, sizeof cap);\n"
        "    g_vht_ie_len = 2 + sizeof cap; g_vht_on = true;\n"
        "  }\n"
        "  { extern int hakios_dada_wifi_he_mode(void);\n"
        "    int he_mode = hakios_dada_wifi_he_mode();\n"
        "    const struct ieee80211_sband_iftype_data *iftd = (he_mode >= 1 && ht_en && C.ap.he_cap_len >= 25) ?\n"
        "        ieee80211_get_sband_iftype_data(sb, NL80211_IFTYPE_STATION) : 0;\n"
        "    if (iftd && iftd->he_cap.has_he) {\n"
        "      struct ieee80211_he_cap_elem he_elem = iftd->he_cap.he_cap_elem;\n"
        "      u8 cw = he_elem.phy_cap_info[0];\n"
        "      cw &= (u8)~(IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_80PLUS80_MHZ_IN_5G);\n"
        "      if (g_width != NL80211_CHAN_WIDTH_160) cw &= (u8)~IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_160MHZ_IN_5G;\n"
        "      if (!wide) cw &= (u8)~(IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_40MHZ_IN_2G | IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_40MHZ_80MHZ_IN_5G);\n"
        "      he_elem.phy_cap_info[0] = cw;\n"
        "      he_elem.phy_cap_info[3] &= (u8)~IEEE80211_HE_PHY_CAP3_SU_BEAMFORMER;\n"
        "      he_elem.phy_cap_info[4] = 0;\n"
        "      he_elem.phy_cap_info[5] &= (u8)~(IEEE80211_HE_PHY_CAP5_BEAMFORMEE_NUM_SND_DIM_UNDER_80MHZ_MASK | IEEE80211_HE_PHY_CAP5_BEAMFORMEE_NUM_SND_DIM_ABOVE_80MHZ_MASK);\n"
        "      he_elem.phy_cap_info[6] &= (u8)~IEEE80211_HE_PHY_CAP6_PPE_THRESHOLD_PRESENT;\n"
        "      u16 rx80 = le16_to_cpu(iftd->he_cap.he_mcs_nss_supp.rx_mcs_80);\n"
        "      u16 tx80 = le16_to_cpu(iftd->he_cap.he_mcs_nss_supp.tx_mcs_80);\n"
        "      u16 rx160 = le16_to_cpu(iftd->he_cap.he_mcs_nss_supp.rx_mcs_160);\n"
        "      u16 tx160 = le16_to_cpu(iftd->he_cap.he_mcs_nss_supp.tx_mcs_160);\n"
        "      for (int i = max_nss; i < 8; i++) {\n"
        "        u16 m = (u16)(3u << (2 * i)); rx80 |= m; tx80 |= m; rx160 |= m; tx160 |= m;\n"
        "      }\n"
        "      bool has160 = !!(cw & IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_160MHZ_IN_5G);\n"
        "      unsigned mcs_sz = has160 ? 8u : 4u;\n"
        "      unsigned body = 1u + sizeof(he_elem) + mcs_sz;\n"
        "      if (2u + body <= sizeof(g_he_ie)) {\n"
        "        g_he_ie[0] = WLAN_EID_EXTENSION; g_he_ie[1] = (u8)body; g_he_ie[2] = WLAN_EID_EXT_HE_CAPABILITY;\n"
        "        memcpy(g_he_ie + 3, &he_elem, sizeof(he_elem));\n"
        "        u8 *mp = g_he_ie + 3 + sizeof(he_elem);\n"
        "        __le16 v; v = cpu_to_le16(rx80); memcpy(mp, &v, 2); v = cpu_to_le16(tx80); memcpy(mp + 2, &v, 2);\n"
        "        if (has160) { v = cpu_to_le16(rx160); memcpy(mp + 4, &v, 2); v = cpu_to_le16(tx160); memcpy(mp + 6, &v, 2); }\n"
        "        g_he_ie_len = 2u + body; g_he_on = true;\n"
        "      }\n"
        "    }\n"
        "  }",
    ),
    (
        "static void send_assoc(void) {\n"
        "  struct sk_buff *skb = new_frame(256); if (!skb) return;",
        "static void send_assoc(void) {\n"
        "  struct sk_buff *skb = new_frame(320); if (!skb) return;",
    ),
    (
        "  if (g_vht_ie_len) skb_put_data(skb, g_vht_ie, g_vht_ie_len);\n"
        "  tx_frame(skb); }",
        "  if (g_vht_ie_len) skb_put_data(skb, g_vht_ie, g_vht_ie_len);\n"
        "  if (g_he_ie_len) skb_put_data(skb, g_he_ie, g_he_ie_len);\n"
        "  { static const u8 wmm_ie[] = { 0xdd, 7, 0x00, 0x50, 0xf2, 2, 0, 1, 0 };\n"
        "    skb_put_data(skb, wmm_ie, sizeof wmm_ie); }\n"
        "  tx_frame(skb); }",
    ),
    (
        "  ctx->min_def = ctx->def; ctx->ap = ctx->def; ctx->rx_chains_static = 1; ctx->rx_chains_dynamic = 1;",
        "  { extern int hakios_dada_wifi_max_nss(void); u8 chn = (u8)hakios_dada_wifi_max_nss();\n"
        "    ctx->min_def = ctx->def; ctx->ap = ctx->def; ctx->rx_chains_static = chn; ctx->rx_chains_dynamic = chn; }",
    ),
    (
        "g_vif->bss_conf.txpower = ch->max_power;",
        "{ extern int hakios_dada_wifi_sar(void); int sar = hakios_dada_wifi_sar(); int lim = sar > 0 ? sar / 2 : ch->max_power; g_vif->bss_conf.txpower = ch->max_power > lim ? lim : ch->max_power; }",
    ),
    (
        "  { int own_nss = 0; for (int i = 0; i < 4; i++) if (sb->ht_cap.mcs.rx_mask[i]) own_nss = i + 1; if (own_nss && nss > own_nss) nss = own_nss; }",
        "  { extern int hakios_dada_wifi_max_nss(void); int mn = hakios_dada_wifi_max_nss();\n"
        "    int own_nss = 0; for (int i = 0; i < 4; i++) if (sb->ht_cap.mcs.rx_mask[i]) own_nss = i + 1;\n"
        "    if (own_nss && nss > own_nss) nss = own_nss;\n"
        "    if (nss > mn) nss = mn;\n"
        "    if (mn < 2) {\n"
        "      for (int i = mn; i < 4; i++) sta->deflink.ht_cap.mcs.rx_mask[i] = 0;\n"
        "      if (sta->deflink.vht_cap.vht_supported) {\n"
        "        u16 rm = le16_to_cpu(sta->deflink.vht_cap.vht_mcs.rx_mcs_map), tm = le16_to_cpu(sta->deflink.vht_cap.vht_mcs.tx_mcs_map);\n"
        "        for (int i = mn; i < 8; i++) { rm |= (u16)(3u << (2 * i)); tm |= (u16)(3u << (2 * i)); }\n"
        "        sta->deflink.vht_cap.vht_mcs.rx_mcs_map = cpu_to_le16(rm); sta->deflink.vht_cap.vht_mcs.tx_mcs_map = cpu_to_le16(tm);\n"
        "      }\n"
        "    } }",
    ),
    (
        "  lx_log(6, \"wifi: peer HT %s cap %04x, VHT %s cap %08x, %d stream%s, width %d\", sta->deflink.ht_cap.ht_supported ? \"yes\" : \"no\", sta->deflink.ht_cap.cap,\n"
        "         sta->deflink.vht_cap.vht_supported ? \"yes\" : \"no\", sta->deflink.vht_cap.cap, sta->deflink.rx_nss, sta->deflink.rx_nss == 1 ? \"\" : \"s\", sta->deflink.bandwidth);",
        "  if (g_he_on && sta->deflink.ht_cap.ht_supported && C.ap.he_cap_len >= 25) {\n"
        "    const struct ieee80211_sband_iftype_data *iftd = ieee80211_get_sband_iftype_data(sb, NL80211_IFTYPE_STATION);\n"
        "    if (iftd && iftd->he_cap.has_he) {\n"
        "      struct ieee80211_sta_he_cap *hc = &sta->deflink.he_cap;\n"
        "      memset(hc, 0, sizeof *hc);\n"
        "      memcpy(&hc->he_cap_elem, C.ap.he_cap, sizeof(hc->he_cap_elem));\n"
        "      hc->he_cap_elem.phy_cap_info[0] &= iftd->he_cap.he_cap_elem.phy_cap_info[0];\n"
        "      hc->he_cap_elem.phy_cap_info[0] &= (u8)~IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_80PLUS80_MHZ_IN_5G;\n"
        "      if (g_width != NL80211_CHAN_WIDTH_160) hc->he_cap_elem.phy_cap_info[0] &= (u8)~IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_160MHZ_IN_5G;\n"
        "      hc->he_cap_elem.phy_cap_info[3] &= (u8)~IEEE80211_HE_PHY_CAP3_SU_BEAMFORMER;\n"
        "      hc->he_cap_elem.phy_cap_info[4] = 0;\n"
        "      hc->he_cap_elem.phy_cap_info[5] &= (u8)~(IEEE80211_HE_PHY_CAP5_BEAMFORMEE_NUM_SND_DIM_UNDER_80MHZ_MASK | IEEE80211_HE_PHY_CAP5_BEAMFORMEE_NUM_SND_DIM_ABOVE_80MHZ_MASK);\n"
        "      hc->he_cap_elem.phy_cap_info[6] &= (u8)~IEEE80211_HE_PHY_CAP6_PPE_THRESHOLD_PRESENT;\n"
        "      const u8 *mp = C.ap.he_cap + sizeof(hc->he_cap_elem);\n"
        "      memcpy(&hc->he_mcs_nss_supp.rx_mcs_80, mp, 2);\n"
        "      memcpy(&hc->he_mcs_nss_supp.tx_mcs_80, mp + 2, 2);\n"
        "      if ((hc->he_cap_elem.phy_cap_info[0] & IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_160MHZ_IN_5G) && C.ap.he_cap_len >= 29) {\n"
        "        memcpy(&hc->he_mcs_nss_supp.rx_mcs_160, mp + 4, 2);\n"
        "        memcpy(&hc->he_mcs_nss_supp.tx_mcs_160, mp + 6, 2);\n"
        "      } else {\n"
        "        hc->he_mcs_nss_supp.rx_mcs_160 = cpu_to_le16(0xffffu);\n"
        "        hc->he_mcs_nss_supp.tx_mcs_160 = cpu_to_le16(0xffffu);\n"
        "      }\n"
        "      hc->he_mcs_nss_supp.rx_mcs_80p80 = cpu_to_le16(0xffffu);\n"
        "      hc->he_mcs_nss_supp.tx_mcs_80p80 = cpu_to_le16(0xffffu);\n"
        "      hc->has_he = true;\n"
        "      g_vif->bss_conf.he_support = true;\n"
        "      if (C.ap.he_op_len >= 6) {\n"
        "        u32 op = (u32)C.ap.he_op[0] | ((u32)C.ap.he_op[1] << 8) | ((u32)C.ap.he_op[2] << 16);\n"
        "        g_vif->bss_conf.he_oper.params = op;\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "  memset(&g_phy_snap, 0, sizeof g_phy_snap);\n"
        "  g_phy_snap.ht_on = sta->deflink.ht_cap.ht_supported ? 1 : 0;\n"
        "  g_phy_snap.vht_on = sta->deflink.vht_cap.vht_supported ? 1 : 0;\n"
        "  g_phy_snap.he_on = sta->deflink.he_cap.has_he ? 1 : 0;\n"
        "  g_phy_snap.ap_he = C.ap.he_cap_len >= 25 ? 1 : 0;\n"
        "  g_phy_snap.peer_nss = sta->deflink.rx_nss;\n"
        "  g_phy_snap.peer_bw = (u8)sta->deflink.bandwidth;\n"
        "  g_phy_snap.width_mhz = g_width == NL80211_CHAN_WIDTH_160 ? 160 : (g_width == NL80211_CHAN_WIDTH_80 ? 80 : (g_width == NL80211_CHAN_WIDTH_40 ? 40 : 20));\n"
        "  memcpy(g_phy_snap.bssid, C.ap.bssid, 6);\n"
        "  lx_log(6, \"wifi: peer HT %s cap %04x, VHT %s cap %08x, HE %s (ap_he=%u), %d stream%s, width %u MHz\", sta->deflink.ht_cap.ht_supported ? \"yes\" : \"no\", sta->deflink.ht_cap.cap,\n"
        "         sta->deflink.vht_cap.vht_supported ? \"yes\" : \"no\", sta->deflink.vht_cap.cap, sta->deflink.he_cap.has_he ? \"yes\" : \"no\", (unsigned)g_phy_snap.ap_he,\n"
        "         sta->deflink.rx_nss, sta->deflink.rx_nss == 1 ? \"\" : \"s\", (unsigned)g_phy_snap.width_mhz);",
    ),
    (
        "  struct ieee80211_tx_control ctl = { .sta = is_multicast_ether_addr(e) ? 0 : C.sta };\n"
        "  C.last_tx = lx_now_ms(); g_ops->tx(g_hw, &ctl, skb); }",
        "  skb->ip_summed = g_tx_next_csum ? CHECKSUM_PARTIAL : CHECKSUM_NONE; g_tx_next_csum = 0;\n"
        "  struct ieee80211_tx_control ctl = { .sta = C.sta };\n"
        "  { static unsigned big_n, post_n;\n"
        "    if (len >= 400 || post_n > 0) {\n"
        "      if (len >= 400) { big_n++; post_n = 5; } else { post_n--; }\n"
        "      if (big_n <= 25) {\n"
        "        extern void nw_wifi_tx_trace_big(unsigned seq, unsigned len, u16 proto, const u8 *dst);\n"
        "        nw_wifi_tx_trace_big(big_n, len, (u16)(e[12] << 8 | e[13]), e);\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "  C.last_tx = lx_now_ms(); g_ops->tx(g_hw, &ctl, skb);\n"
        "  if (len >= 400) {\n"
        "    extern u32 hakios_dada_wifi_tx_pace_ms(void); u32 pms = hakios_dada_wifi_tx_pace_ms();\n"
        "    if (pms) lx_delay_ms(pms);\n"
        "  } }",
    ),
    (
        "  if (g_ev.rx) g_ev.rx(eth, 14 + plen);",
        "  if (g_rx_ex) g_rx_ex(eth, 14 + plen, 0u); else if (g_ev.rx) g_ev.rx(eth, 14 + plen);",
    ),
    (
        "  g_ops->link_info_changed(g_hw, g_vif, &g_vif->bss_conf, BSS_CHANGED_BSSID | BSS_CHANGED_TXPOWER);",
        "  g_ops->link_info_changed(g_hw, g_vif, &g_vif->bss_conf, BSS_CHANGED_BSSID | BSS_CHANGED_TXPOWER);\n"
        "  if (g_ops->conf_tx) {\n"
        "    /* Configure all 4 WMM/EDCA queues from AP WMM Parameter IE (or IEEE 802.11a/n/ac defaults). */\n"
        "    struct ieee80211_tx_queue_params q[4]; memset(q, 0, sizeof q);\n"
        "    q[IEEE80211_AC_VO].aifs = 2; q[IEEE80211_AC_VO].cw_min = 3;  q[IEEE80211_AC_VO].cw_max = 7;    q[IEEE80211_AC_VO].txop = 47;\n"
        "    q[IEEE80211_AC_VI].aifs = 2; q[IEEE80211_AC_VI].cw_min = 7;  q[IEEE80211_AC_VI].cw_max = 15;   q[IEEE80211_AC_VI].txop = 94;\n"
        "    q[IEEE80211_AC_BE].aifs = 3; q[IEEE80211_AC_BE].cw_min = 15; q[IEEE80211_AC_BE].cw_max = 1023; q[IEEE80211_AC_BE].txop = 0;\n"
        "    q[IEEE80211_AC_BK].aifs = 7; q[IEEE80211_AC_BK].cw_min = 15; q[IEEE80211_AC_BK].cw_max = 1023; q[IEEE80211_AC_BK].txop = 0;\n"
        "    const u8 *p = C.ap.ie, *end = C.ap.ie + C.ap.ie_len; int from_ap = 0;\n"
        "    while (p + 2 <= end) {\n"
        "      u8 eid = p[0], elen = p[1]; if (p + 2 + elen > end) break;\n"
        "      if (eid == 0xdd && elen >= 24 && p[2] == 0x00 && p[3] == 0x50 && p[4] == 0xf2 && p[5] == 2 && p[6] == 1) {\n"
        "        static const u16 aci2ac[4] = { IEEE80211_AC_BE, IEEE80211_AC_BK, IEEE80211_AC_VI, IEEE80211_AC_VO };\n"
        "        for (int i = 0; i < 4; i++) {\n"
        "          const u8 *r = p + 10 + 4 * i; u16 ac = aci2ac[(r[0] >> 5) & 3];\n"
        "          u8 aifsn = r[0] & 0x0f, ecwmin = r[1] & 0x0f, ecwmax = (r[1] >> 4) & 0x0f;\n"
        "          q[ac].aifs = aifsn ? aifsn : 2;\n"
        "          q[ac].cw_min = ecwmin < 15 ? (u16)((1u << ecwmin) - 1u) : 15;\n"
        "          q[ac].cw_max = ecwmax < 15 ? (u16)((1u << ecwmax) - 1u) : 1023;\n"
        "          q[ac].txop = (u16)(r[2] | (r[3] << 8));\n"
        "          q[ac].acm = !!(r[0] & 0x10); q[ac].uapsd = false;\n"
        "        }\n"
        "        from_ap = 1; break;\n"
        "      }\n"
        "      p += 2 + elen;\n"
        "    }\n"
        "    for (u16 ac = 0; ac < 4; ac++) (void)g_ops->conf_tx(g_hw, g_vif, 0, ac, &q[ac]);\n"
        "    lx_log(6, \"wifi: WMM/EDCA configured (%s) BE=%u/%u/%u/%u VO=%u/%u/%u/%u\", from_ap ? \"AP IE\" : \"defaults\",\n"
        "           q[IEEE80211_AC_BE].aifs, q[IEEE80211_AC_BE].cw_min, q[IEEE80211_AC_BE].cw_max, q[IEEE80211_AC_BE].txop,\n"
        "           q[IEEE80211_AC_VO].aifs, q[IEEE80211_AC_VO].cw_min, q[IEEE80211_AC_VO].cw_max, q[IEEE80211_AC_VO].txop);\n"
        "  }",
    ),
    (
        "static void heartbeat(u64 now) {\n"
        "  if (now - C.hb_at < 1000) return;\n"
        "  unsigned f = nw_wifi_stats.frames - C.hb_frames, bc = nw_wifi_stats.beacons - C.hb_beacons; static unsigned n;\n"
        "  C.hb_at = now; C.hb_frames = nw_wifi_stats.frames; C.hb_beacons = nw_wifi_stats.beacons; n++;\n"
        "  if (f || bc) { if (C.hb_quiet) lx_log(6, \"wifi: frames arrive again after %u quiet seconds\", C.hb_quiet); C.hb_quiet = 0; if (n % 10) return; nw_wifi_htt_stats(37); }\n"
        "  else C.hb_quiet++;\n"
        "  char rx[200]; nw_wifi_rx_state(rx, sizeof rx); const char *semi = strchr(rx, ';');\n"
        "  lx_log(6, \"wifi: last second %u frames %u beacons, quiet %u; rx %.*s\", f, bc, C.hb_quiet, semi ? (int)(semi - rx) : (int)strlen(rx), rx);\n"
        "  if (semi) lx_log(6, \"wifi: rx rings%s\", semi + 1);\n"
        "  lx_log(6, \"wifi: tx %s\", tx_reasons());\n"
        "  nw_wifi_ring_state(rx, sizeof rx); semi = strchr(rx, ';'); lx_log(6, \"wifi: rings %.*s\", semi ? (int)(semi - rx) : (int)strlen(rx), rx); if (semi) lx_log(6, \"wifi: rings%s\", semi + 1);\n"
        "  if (C.hb_quiet == 1) { nw_wifi_htt_stats(37); nw_wifi_htt_stats(5); nw_wifi_htt_stats(45); nw_wifi_htt_stats(15); } }",
        "static void heartbeat(u64 now) {\n"
        "  extern int hakios_dada_wifi_verbose(void);\n"
        "  extern int nw_wifi_is_stalled(void);\n"
        "  extern void nw_wifi_quiet_diag(void);\n"
        "  if (now - C.hb_at < 1000) return;\n"
        "  unsigned f = nw_wifi_stats.frames - C.hb_frames, bc = nw_wifi_stats.beacons - C.hb_beacons; static unsigned n;\n"
        "  int verbose = hakios_dada_wifi_verbose();\n"
        "  C.hb_at = now; C.hb_frames = nw_wifi_stats.frames; C.hb_beacons = nw_wifi_stats.beacons; n++;\n"
        "  if (f || bc) {\n"
        "    if (verbose && C.hb_quiet >= 5) lx_log(6, \"wifi: frames arrive again after %u quiet seconds\", C.hb_quiet);\n"
        "    C.hb_quiet = 0;\n"
        "    if (!verbose || (n % 10)) return;\n"
        "    nw_wifi_htt_stats(37);\n"
        "  } else {\n"
        "    C.hb_quiet++;\n"
        "    int st = nw_wifi_is_stalled();\n"
        "    if (!verbose && !st) return;\n"
        "    if ((st & 1) && (C.quiet_diag_at == 0 || now - C.quiet_diag_at >= 60000ULL)) {\n"
        "      C.quiet_diag_at = now;\n"
        "      nw_wifi_quiet_diag();\n"
        "    }\n"
        "  }\n"
        "  char rx[200]; nw_wifi_rx_state(rx, sizeof rx); const char *semi = strchr(rx, ';');\n"
        "  lx_log(6, \"wifi: last second %u frames %u beacons, quiet %u; rx %.*s\", f, bc, C.hb_quiet, semi ? (int)(semi - rx) : (int)strlen(rx), rx);\n"
        "  if (semi) lx_log(6, \"wifi: rx rings%s\", semi + 1);\n"
        "  lx_log(6, \"wifi: tx %s\", tx_reasons());\n"
        "  nw_wifi_ring_state(rx, sizeof rx); semi = strchr(rx, ';'); lx_log(6, \"wifi: rings %.*s\", semi ? (int)(semi - rx) : (int)strlen(rx), rx); if (semi) lx_log(6, \"wifi: rings%s\", semi + 1);\n"
        "  if (verbose && C.hb_quiet == 1) { nw_wifi_htt_stats(37); nw_wifi_htt_stats(5); nw_wifi_htt_stats(45); nw_wifi_htt_stats(15); } }",
    ),
    (
        "static void on_mgmt(struct sk_buff *skb) {",
        "static void stop_all_rx_ba(void) {\n"
        "  if (C.sta && g_ops && g_ops->ampdu_action && C.rx_ba_mask) {\n"
        "    for (u8 tid = 0; tid < 8; tid++) {\n"
        "      if (!(C.rx_ba_mask & (1u << tid))) continue;\n"
        "      struct ieee80211_ampdu_params ap; memset(&ap, 0, sizeof ap);\n"
        "      ap.action = IEEE80211_AMPDU_RX_STOP; ap.sta = C.sta; ap.tid = tid;\n"
        "      (void)g_ops->ampdu_action(g_hw, g_vif, &ap);\n"
        "    }\n"
        "  }\n"
        "  C.rx_ba_mask = 0;\n"
        "}\n"
        "static void on_action_back(struct sk_buff *skb) {\n"
        "  struct ieee80211_hdr *h = (void *)skb->data;\n"
        "  struct ieee80211_rx_status *st = IEEE80211_SKB_RXCB(skb);\n"
        "  if (ieee80211_has_protected(h->frame_control) && !(st->flag & RX_FLAG_IV_STRIPPED)) return;\n"
        "  if (skb->len < 26) return;\n"
        "  const u8 *b = skb->data + 24;\n"
        "  if (b[0] != WLAN_CATEGORY_BACK) return;\n"
        "  if (b[1] == WLAN_ACTION_ADDBA_REQ) {\n"
        "    if (skb->len < 33) return;\n"
        "    u8 token = b[2];\n"
        "    u16 capab = (u16)(b[3] | ((u16)b[4] << 8));\n"
        "    u16 timeout = (u16)(b[5] | ((u16)b[6] << 8));\n"
        "    u16 ssn_ctl = (u16)(b[7] | ((u16)b[8] << 8));\n"
        "    bool amsdu = !!(capab & 0x0001u);\n"
        "    u8 policy = (u8)((capab >> 1) & 0x0001u);\n"
        "    u8 tid = (u8)((capab >> 2) & 0x000fu);\n"
        "    u16 req_sz = (u16)((capab >> 6) & 0x03ffu);\n"
        "    u16 ssn = (u16)((ssn_ctl >> 4) & 0x0fffu);\n"
        "    u16 status = 37;\n"
        "    u16 win = 0;\n"
        "    u16 resp_capab = (u16)(((u16)policy << 1) | ((u16)tid << 2));\n"
        "    if (policy == 1 && tid < 8 && g_ops && g_ops->ampdu_action) {\n"
        "      win = (req_sz == 0 || req_sz > 64u) ? 64u : req_sz;\n"
        "      struct ieee80211_ampdu_params ap; memset(&ap, 0, sizeof ap);\n"
        "      ap.action = IEEE80211_AMPDU_RX_START; ap.sta = C.sta; ap.tid = tid;\n"
        "      ap.ssn = ssn; ap.buf_size = win; ap.amsdu = amsdu; ap.timeout = timeout;\n"
        "      if (g_ops->ampdu_action(g_hw, g_vif, &ap) == 0) {\n"
        "        C.rx_ba_mask |= (u16)(1u << tid);\n"
        "        status = 0;\n"
        "        resp_capab = (u16)((amsdu ? 1u : 0u) | (1u << 1) | ((u16)tid << 2) | (win << 6));\n"
        "      }\n"
        "    }\n"
        "    struct sk_buff *resp = new_frame(16);\n"
        "    if (resp) {\n"
        "      mgmt_header(resp, IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_ACTION);\n"
        "      u8 *rb = skb_put(resp, 9);\n"
        "      rb[0] = WLAN_CATEGORY_BACK; rb[1] = WLAN_ACTION_ADDBA_RESP; rb[2] = token;\n"
        "      rb[3] = (u8)(status & 0xffu); rb[4] = (u8)(status >> 8);\n"
        "      rb[5] = (u8)(resp_capab & 0xffu); rb[6] = (u8)(resp_capab >> 8);\n"
        "      rb[7] = (u8)(timeout & 0xffu); rb[8] = (u8)(timeout >> 8);\n"
        "      tx_frame(resp);\n"
        "    }\n"
        "    lx_log(6, \"wifi: RX ADDBA tid=%u ssn=%u win=%u (req=%u) amsdu=%u status=%u\",\n"
        "           tid, ssn, win, req_sz, (unsigned)amsdu, status);\n"
        "    return;\n"
        "  }\n"
        "  if (b[1] == WLAN_ACTION_DELBA) {\n"
        "    if (skb->len < 30) return;\n"
        "    u16 params = (u16)(b[2] | ((u16)b[3] << 8));\n"
        "    u16 reason = (u16)(b[4] | ((u16)b[5] << 8));\n"
        "    int initiator = !!(params & 0x0800u);\n"
        "    u8 tid = (u8)((params >> 12) & 0x000fu);\n"
        "    if (initiator && tid < 8 && (C.rx_ba_mask & (1u << tid))) {\n"
        "      if (g_ops && g_ops->ampdu_action) {\n"
        "        struct ieee80211_ampdu_params ap; memset(&ap, 0, sizeof ap);\n"
        "        ap.action = IEEE80211_AMPDU_RX_STOP; ap.sta = C.sta; ap.tid = tid;\n"
        "        (void)g_ops->ampdu_action(g_hw, g_vif, &ap);\n"
        "      }\n"
        "      C.rx_ba_mask &= (u16)~(1u << tid);\n"
        "      lx_log(6, \"wifi: RX DELBA tid=%u reason=%u\", tid, reason);\n"
        "    }\n"
        "  }\n"
        "}\n"
        "static void on_mgmt(struct sk_buff *skb) {",
    ),
    (
        "  if ((ieee80211_is_deauth(m->frame_control) || ieee80211_is_disassoc(m->frame_control)) && C.state >= NW_STA_AUTH) {",
        "  if (C.state >= NW_STA_KEYS && C.sta && ieee80211_is_action(m->frame_control)) { on_action_back(skb); return; }\n"
        "  if ((ieee80211_is_deauth(m->frame_control) || ieee80211_is_disassoc(m->frame_control)) && C.state >= NW_STA_AUTH) {",
    ),
    (
        "static void teardown(int notify_lost, int reason) {\n  if (C.sta) {\n    if (C.ptk_key)",
        "static void teardown(int notify_lost, int reason) {\n  if (C.sta) {\n    stop_all_rx_ba();\n    if (C.ptk_key)",
    ),
    (
        " nw_wifi_chanctx_set(0); lx_free(C.ctx); C.ctx = 0; }\n"
        "  nw_wifi_bss_set(0, 0, 0, 0);",
        " nw_wifi_chanctx_set(0); lx_free(C.ctx); C.ctx = 0; }\n"
        "  nw_wifi_bss_set(0, 0, 0, 0);\n"
        "  g_vif->bss_conf.he_support = false; g_vif->bss_conf.he_oper.params = 0;\n"
        "  memset(&g_phy_snap, 0, sizeof g_phy_snap);",
    ),
    (
        "  g_vif->bss_conf.bssid = g_no_bssid; C.ptk_ready = 0; C.hs_stage = 0; C.have_replay = 0; C.chanctx_up = 0;",
        "  g_vif->bss_conf.bssid = g_no_bssid; C.ptk_ready = 0; C.hs_stage = 0; C.have_replay = 0; C.chanctx_up = 0;\n"
        "  C.quiet_diag_at = 0; C.bmiss_at = 0; C.bmiss_probes = 0; C.ap_rx_frames = 0;\n"
        "  { struct txq_item *stale, *pool; lock(); stale = g_txq_head; g_txq_head = g_txq_tail = 0; g_txq_n = 0; pool = g_txq_pool; g_txq_pool = 0; g_txq_pool_n = 0; unlock();\n"
        "    while (stale) { struct txq_item *nx = stale->next; lx_free(stale); stale = nx; }\n"
        "    while (pool) { struct txq_item *nx = pool->next; lx_free(pool); pool = nx; } }",
    ),
    (
        "void nw_sta_ready(struct ieee80211_hw *hw) {\n  int r; g_hw = hw; g_ops = nw_wifi_ops(); nw_wifi_stats.stage = 3;",
        "void nw_sta_ready(struct ieee80211_hw *hw) {\n  int r; g_hw = hw; g_ops = nw_wifi_ops(); nw_wifi_stats.stage = 3;\n  hw->wiphy->rts_threshold = (u32)-1;",
    ),
    (
        "  lx_log(6, \"wifi: connected\"); connect_done(NW_RES_OK); }",
        "  { extern int hakios_dada_wifi_sta_ps(void); int ps_ms = hakios_dada_wifi_sta_ps();\n"
        "    if (ps_ms > 0) { g_hw->conf.dynamic_ps_timeout = ps_ms; g_vif->cfg.ps = true;\n"
        "      g_ops->link_info_changed(g_hw, g_vif, &g_vif->bss_conf, BSS_CHANGED_PS);\n"
        "      lx_log(6, \"wifi: STA power save enabled (timeout %d ms)\", ps_ms); } }\n"
        "  lx_log(6, \"wifi: connected\"); connect_done(NW_RES_OK); }",
    ),
    (
        "    if (g_vif->cfg.assoc) { g_vif->cfg.assoc = false; g_vif->cfg.aid = 0; g_ops->vif_cfg_changed(g_hw, g_vif, BSS_CHANGED_ASSOC); }",
        "    if (g_vif->cfg.ps) { g_vif->cfg.ps = false; g_ops->link_info_changed(g_hw, g_vif, &g_vif->bss_conf, BSS_CHANGED_PS); }\n"
        "    if (g_vif->cfg.assoc) { g_vif->cfg.assoc = false; g_vif->cfg.aid = 0; g_ops->vif_cfg_changed(g_hw, g_vif, BSS_CHANGED_ASSOC); }",
    ),
    (
        "static void send_eapol(const struct eapol_key *k, unsigned total) {\n"
        "  struct sk_buff *skb = new_frame(total + 64); if (!skb) return;",
        "static void send_eapol(const struct eapol_key *k, unsigned total) {\n"
        "  if (C.ptk_key && C.sta) {\n"
        "    /* Wave-9 (IEEE 802.11i 12.7.7.3): post-PTK Group/PTK rekey MUST be PTK-encrypted via HW encap\n"
        "     * so ath12k_wifi7_dp_tx does not force HAL_ENCRYPT_TYPE_OPEN on native-802.11 ETH_P_PAE. */\n"
        "    struct sk_buff *skb = new_frame(14 + total + 32); if (!skb) return;\n"
        "    u8 *eth = skb_put(skb, 14);\n"
        "    memcpy(eth, C.ap.bssid, 6); memcpy(eth + 6, g_vif->addr, 6); eth[12] = 0x88; eth[13] = 0x8e;\n"
        "    skb_put_data(skb, k, total);\n"
        "    skb->priority = 7; skb->protocol = cpu_to_be16(ETH_P_PAE);\n"
        "    struct ieee80211_tx_info *info = IEEE80211_SKB_CB(skb); memset(info, 0, sizeof *info);\n"
        "    info->control.vif = g_vif; info->flags = IEEE80211_TX_CTL_HW_80211_ENCAP; info->control.hw_key = C.ptk_key;\n"
        "    struct ieee80211_tx_control ctl = { .sta = C.sta };\n"
        "    C.last_tx = lx_now_ms(); g_ops->tx(g_hw, &ctl, skb); return; }\n"
        "  struct sk_buff *skb = new_frame(total + 64); if (!skb) return;",
    ),
    (
        "static int install_key(int pairwise, int idx, const u8 *key, int len) {\n"
        "  struct ieee80211_key_conf *kc = lx_alloc(sizeof *kc + 32, 1); if (!kc) return -ENOMEM;\n"
        "  kc->cipher = WLAN_CIPHER_SUITE_CCMP; kc->keyidx = idx; kc->keylen = len; kc->icv_len = 8; kc->iv_len = 8; kc->hw_key_idx = 0xff; kc->link_id = -1;\n"
        "  kc->flags = pairwise ? IEEE80211_KEY_FLAG_PAIRWISE : 0; memcpy(kc->key, key, len);\n"
        "  int r = g_ops->set_key(g_hw, SET_KEY, g_vif, pairwise ? C.sta : 0, kc);\n"
        "  if (r) { lx_log(3, \"wifi: installing the %s key failed: %d\", pairwise ? \"pairwise\" : \"group\", r); lx_free(kc); return r; }\n"
        "  if (pairwise) { C.ptk_key = kc; } else { C.gtk_key = kc; }\n"
        "  return 0; }",
        "static int install_key(int pairwise, int idx, const u8 *key, int len) {\n"
        "  struct ieee80211_key_conf **slot = pairwise ? &C.ptk_key : &C.gtk_key;\n"
        "  /* Wave-11: idempotent same-key retransmit (lost Group M2 / unchanged GTK on PTK rekey)\n"
        "   * avoids DISABLE_KEY->SET_KEY multicast blackhole, HW CCMP PN reset, and extra alloc. */\n"
        "  if (*slot && key && len > 0 && (int)(*slot)->keyidx == idx && (int)(*slot)->keylen == len &&\n"
        "      !memcmp((*slot)->key, key, (size_t)len))\n"
        "    return 0;\n"
        "  struct ieee80211_key_conf *kc = lx_alloc(sizeof *kc + 32, 1); if (!kc) return -ENOMEM;\n"
        "  kc->cipher = WLAN_CIPHER_SUITE_CCMP; kc->keyidx = idx; kc->keylen = len; kc->icv_len = 8; kc->iv_len = 8; kc->hw_key_idx = 0xff; kc->link_id = -1;\n"
        "  kc->flags = pairwise ? IEEE80211_KEY_FLAG_PAIRWISE : 0; memcpy(kc->key, key, len);\n"
        "  /* Wave-9: DISABLE_KEY before SET_KEY avoids key leak and mac.c:6087 mcast_keyidx=0 clobber on GTK rotation. */\n"
        "  if (*slot) {\n"
        "    (void)g_ops->set_key(g_hw, DISABLE_KEY, g_vif, pairwise ? C.sta : 0, *slot);\n"
        "    lx_free(*slot); *slot = 0;\n"
        "  }\n"
        "  int r = g_ops->set_key(g_hw, SET_KEY, g_vif, pairwise ? C.sta : 0, kc);\n"
        "  if (r) { lx_log(3, \"wifi: installing the %s key failed: %d\", pairwise ? \"pairwise\" : \"group\", r); lx_free(kc); return r; }\n"
        "  *slot = kc;\n"
        "  return 0; }",
    ),
    (
        "void nw_sta_eapol_status(bool acked) {\n"
        "  if (C.hs_stage < 3) return;\n"
        "  lx_log(6, \"wifi: handshake message 4 %s\", acked ? \"acknowledged\" : \"not acknowledged\"); if (C.hs_stage == 3) C.m4_done = 1; }",
        "void nw_sta_eapol_status(bool acked) {\n"
        "  if (C.hs_stage != 3) return;\n"
        "  lx_log(6, \"wifi: handshake message 4 %s\", acked ? \"acknowledged\" : \"not acknowledged\"); C.m4_done = 1; }",
    ),
    (
        "  if (pairwise && ack && !mic) {   /* message 1: the access point's nonce */\n"
        "    memcpy(C.anonce, k->nonce, 32); make_nonce(C.snonce); derive_ptk(); C.replay = be64(k->replay); C.have_replay = 1; C.hs_stage = 1;",
        "  if (pairwise && ack && !mic) {   /* message 1: the access point's nonce */\n"
        "    if (C.state == NW_STA_UP && C.have_replay && be64(k->replay) <= C.replay) return;\n"
        "    if (C.hs_stage == 1 && !memcmp(k->nonce, C.anonce, 32)) {\n"
        "      /* Wave-11 (IEEE 802.11-2020 12.7.6.2): AP retried M1 with same ANonce; reject replay\n"
        "       * rollback and preserve SNonce/PTK so an in-flight M3 for earlier M2 still verifies. */\n"
        "      if (C.have_replay && be64(k->replay) < C.replay) return;\n"
        "    } else {\n"
        "      memcpy(C.anonce, k->nonce, 32); make_nonce(C.snonce); derive_ptk();\n"
        "    }\n"
        "    C.replay = be64(k->replay); C.have_replay = 1; C.hs_stage = 1;",
    ),
    (
        "  if (!pairwise && ack) {   /* group key update */\n"
        "    if (gtk && gtklen >= 16) install_key(0, gtkid, gtk, 16);\n"
        "    struct eapol_key *o = (void *)buf; memset(o, 0, sizeof *o); o->ver = 2; o->type = 3; o->desc = 2; unsigned body = sizeof *o - 4; o->len[0] = body >> 8; o->len[1] = body;\n"
        "    o->info[0] = 0x03; o->info[1] = 0x02; memcpy(o->replay, k->replay, 8); sign(o, sizeof *o); send_eapol(o, sizeof *o); } }",
        "  if (!pairwise && ack) {   /* group key update (IEEE 802.11i 12.7.7) */\n"
        "    if (!gtk || gtklen < 16) { lx_log(4, \"wifi: group key update missing GTK\"); return; }\n"
        "    if (install_key(0, gtkid, gtk, 16)) return;\n"
        "    C.gtk_len = 16; C.gtk_idx = gtkid; memcpy(C.gtk, gtk, 16);\n"
        "    struct eapol_key *o = (void *)buf; memset(o, 0, sizeof *o); o->ver = 2; o->type = 3; o->desc = 2; unsigned body = sizeof *o - 4; o->len[0] = body >> 8; o->len[1] = body;\n"
        "    o->info[0] = 0x03; o->info[1] = 0x02; memcpy(o->replay, k->replay, 8); sign(o, sizeof *o); send_eapol(o, sizeof *o);\n"
        "    lx_log(6, \"wifi: group key updated (idx=%d)\", gtkid); } }",
    ),
    (
        "    if (rs->flag & RX_FLAG_8023) {   /* the hardware already made an Ethernet frame of it */\n"
        "      nw_wifi_stats.frames++;\n"
        "      if (skb->len >= 14 && !(skb->data[12] == 0x88 && skb->data[13] == 0x8e) && C.state >= NW_STA_KEYS && g_ev.rx) g_ev.rx(skb->data, skb->len);\n"
        "      return; } }",
        "    if (rs->flag & RX_FLAG_8023) {   /* the hardware already made an Ethernet frame of it */\n"
        "      nw_wifi_stats.frames++;\n"
        "      if (skb->len >= 14 && skb->data[12] == 0x88 && skb->data[13] == 0x8e) {\n"
        "        /* Wave-9: HW-decrypted/decapped post-PTK GTK/PTK rekey EAPOL frames arrive as 802.3! */\n"
        "        if (C.secure && C.state >= NW_STA_KEYS && !memcmp(skb->data + 6, C.ap.bssid, 6))\n"
        "          handle_eapol(skb->data + 14, skb->len - 14);\n"
        "      } else if (skb->len >= 14 && C.state >= NW_STA_KEYS) {\n"
        "        if (g_rx_ex) g_rx_ex(skb->data, skb->len, (skb->ip_summed == CHECKSUM_UNNECESSARY) ? 1u : 0u);\n"
        "        else if (g_ev.rx) g_ev.rx(skb->data, skb->len);\n"
        "      }\n"
        "      return; } }",
    ),
    (
        "  case NW_STA_UP: heartbeat(now); beacon_miss_check(now); break;",
        "  case NW_STA_UP:\n"
        "    if (C.hs_stage == 3 && (C.m4_done || now - C.m4_at >= 300)) {\n"
        "      if (install_key(1, 0, C.ptk + 32, 16) == 0) {\n"
        "        if (C.gtk_len) (void)install_key(0, C.gtk_idx, C.gtk, 16);\n"
        "        C.hs_stage = 4; lx_log(6, \"wifi: pairwise key updated\");\n"
        "      } else { teardown(1, 0); break; }\n"
        "    }\n"
        "    heartbeat(now); beacon_miss_check(now); break;",
    ),
    (
        "void nw_sta_rx(struct sk_buff *skb) {\n"
        "  { struct ieee80211_rx_status *rs = IEEE80211_SKB_RXCB(skb);",
        "void nw_sta_rx(struct sk_buff *skb) {\n"
        "  { struct ieee80211_rx_status *rs = IEEE80211_SKB_RXCB(skb);\n"
        "    if ((rs->flag & RX_FLAG_8023) && skb->len >= 14 && C.state >= NW_STA_KEYS) C.ap_rx_frames++;",
    ),
    (
        "  struct ieee80211_hdr *h = (void *)skb->data;\n"
        "  if (ieee80211_is_beacon(h->frame_control) || ieee80211_is_probe_resp(h->frame_control)) {",
        "  struct ieee80211_hdr *h = (void *)skb->data;\n"
        "  if (C.state >= NW_STA_AUTH && !memcmp(h->addr2, C.ap.bssid, 6)) C.ap_rx_frames++;\n"
        "  if (ieee80211_is_beacon(h->frame_control) || ieee80211_is_probe_resp(h->frame_control)) {",
    ),
    (
        "static void start_connect(void) {\n"
        "  if (C.state != NW_STA_IDLE && C.state != NW_STA_SCANNING) return;\n"
        "  struct bss *best = 0;\n"
        "  lock();\n"
        "  for (int i = 0; i < g_nbss; i++) { struct bss *b = &g_bss[i]; if (b->ssid_len != g_req.ssid_len || memcmp(b->ssid, g_req.ssid, b->ssid_len)) continue;\n"
        "    if (g_req.has_bssid && memcmp(b->bssid, g_req.bssid, 6)) continue; if (!best || b->signal > best->signal) best = b; }\n"
        "  if (best) C.ap = *best;\n"
        "  unlock();\n"
        "  memcpy(C.ssid, g_req.ssid, 32); C.ssid_len = g_req.ssid_len; C.result = 0;\n"
        "  if (!best) { lx_log(4, \"wifi: network not in the scan list\"); connect_done(NW_RES_NOT_FOUND); return; }\n"
        "  const u8 *rsn = find_rsn(C.ap.ie, C.ap.ie_len); C.secure = g_req.has_pass;\n"
        "  if (C.secure) {\n"
        "    if (rsn_check(rsn)) { lx_log(4, \"wifi: network security not supported\"); connect_done(NW_RES_UNSUPPORTED); return; }\n"
        "    if (g_req.pass_len == 64) { for (int i = 0; i < 32; i++) { unsigned v; const char *s = g_req.pass + 2 * i; int hi = (s[0] <= '9' ? s[0] - '0' : (s[0] | 32) - 'a' + 10), lo = (s[1] <= '9' ? s[1] - '0' : (s[1] | 32) - 'a' + 10); v = hi << 4 | lo; C.pmk[i] = v; } }\n"
        "    else nw_pbkdf2_sha1(g_req.pass, g_req.pass_len, C.ssid, C.ssid_len, 4096, C.pmk, 32);\n"
        "  } else if (rsn) { lx_log(4, \"wifi: network needs a passphrase\"); connect_done(NW_RES_BAD_KEY); return; }",
        "static void start_connect(void) {\n"
        "  if (C.state != NW_STA_IDLE && C.state != NW_STA_SCANNING) return;\n"
        "  struct nw_req_snap req = g_conn_req;\n"
        "  memset(&g_conn_req, 0, sizeof g_conn_req);\n"
        "  C.bmiss_at = 0; C.bmiss_probes = 0; C.ap_rx_frames = 0;\n"
        "  struct bss *best = 0;\n"
        "  lock();\n"
        "  for (int i = 0; i < g_nbss; i++) { struct bss *b = &g_bss[i]; if (b->ssid_len != req.ssid_len || memcmp(b->ssid, req.ssid, b->ssid_len)) continue;\n"
        "    if (req.has_bssid && memcmp(b->bssid, req.bssid, 6)) continue; if (!best || b->signal > best->signal) best = b; }\n"
        "  if (best) C.ap = *best;\n"
        "  unlock();\n"
        "  memcpy(C.ssid, req.ssid, 32); C.ssid_len = req.ssid_len; C.result = 0;\n"
        "  if (!best) { memset(&req, 0, sizeof req); lx_log(4, \"wifi: network not in the scan list\"); connect_done(NW_RES_NOT_FOUND); return; }\n"
        "  const u8 *rsn = find_rsn(C.ap.ie, C.ap.ie_len); C.secure = req.has_pass;\n"
        "  if (C.secure) {\n"
        "    if (rsn_check(rsn)) { memset(&req, 0, sizeof req); lx_log(4, \"wifi: network security not supported\"); connect_done(NW_RES_UNSUPPORTED); return; }\n"
        "    if (req.pass_len == 64) { for (int i = 0; i < 32; i++) { unsigned v; const char *s = req.pass + 2 * i; int hi = (s[0] <= '9' ? s[0] - '0' : (s[0] | 32) - 'a' + 10), lo = (s[1] <= '9' ? s[1] - '0' : (s[1] | 32) - 'a' + 10); v = hi << 4 | lo; C.pmk[i] = v; } }\n"
        "    else nw_pbkdf2_sha1(req.pass, req.pass_len, C.ssid, C.ssid_len, 4096, C.pmk, 32);\n"
        "  } else if (rsn) { memset(&req, 0, sizeof req); lx_log(4, \"wifi: network needs a passphrase\"); connect_done(NW_RES_BAD_KEY); return; }\n"
        "  memset(&req, 0, sizeof req);",
    ),
    (
        "static void send_queued(void) {\n"
        "  for (;;) {\n"
        "    lock(); struct txq_item *it = g_txq_head; if (it) { g_txq_head = it->next; if (!g_txq_head) g_txq_tail = 0; g_txq_n--; } unlock();\n"
        "    if (!it) return;\n"
        "    if (C.state == NW_STA_UP && it->len >= 14) tx_eth(it->data, it->len);\n"
        "    lx_free(it); } }\n"
        "int nw_sta_tx_pending(void) { return g_txq_n != 0; }\n"
        "int nw_wifi_tx(const uint8_t *eth, size_t len) {\n"
        "  if (len < 14 || len > 2000) return -1; if (g_txq_n >= 128) return -2;\n"
        "  struct txq_item *it = lx_plat->alloc(sizeof *it + len); if (!it) return -3; it->len = len; it->next = 0; memcpy(it->data, eth, len);\n"
        "  lock(); if (g_txq_tail) g_txq_tail->next = it; else g_txq_head = it; g_txq_tail = it; g_txq_n++; unlock(); return 0; }",
        "/* Wave-60: 2048-entry TX queue + O(1) pooled txq_item freelist (0 steady-state kalloc/kfree) + HW TX csum flag. */\n"
        "#define NW_TXQ_CAP 2048u\n"
        "#define NW_TXQ_POOL_MAX 256u\n"
        "#define NW_TXQ_ITEM_DATA 2000u\n"
        "#define NW_TXQ_LEN_CSUM 0x8000u\n"
        "static void send_queued(void) {\n"
        "  struct txq_item *batch, *recycle_h = 0, *recycle_t = 0;\n"
        "  unsigned recycle_n = 0;\n"
        "  lock(); batch = g_txq_head; g_txq_head = g_txq_tail = 0; g_txq_n = 0; unlock();\n"
        "  while (batch) {\n"
        "    struct txq_item *it = batch; batch = it->next;\n"
        "    unsigned raw_len = (unsigned)(it->len & 0x7fffu);\n"
        "    u8 csum = (it->len & NW_TXQ_LEN_CSUM) ? 1u : 0u;\n"
        "    if (C.state == NW_STA_UP && raw_len >= 14) {\n"
        "      g_tx_next_csum = csum;\n"
        "      tx_eth(it->data, raw_len);\n"
        "      g_tx_next_csum = 0;\n"
        "      __atomic_fetch_add(&g_tx_submitted, 1u, __ATOMIC_RELAXED);\n"
        "    }\n"
        "    if (recycle_n < NW_TXQ_POOL_MAX) {\n"
        "      it->next = recycle_h; recycle_h = it; if (!recycle_t) recycle_t = it; recycle_n++;\n"
        "    } else {\n"
        "      lx_free(it);\n"
        "    }\n"
        "  }\n"
        "  if (recycle_h) {\n"
        "    struct txq_item *overflow = 0;\n"
        "    lock();\n"
        "    if (g_txq_pool_n + recycle_n <= NW_TXQ_POOL_MAX) {\n"
        "      recycle_t->next = g_txq_pool; g_txq_pool = recycle_h; g_txq_pool_n += recycle_n;\n"
        "    } else {\n"
        "      while (recycle_h && g_txq_pool_n < NW_TXQ_POOL_MAX) {\n"
        "        struct txq_item *nx = recycle_h->next; recycle_h->next = g_txq_pool; g_txq_pool = recycle_h; g_txq_pool_n++; recycle_h = nx;\n"
        "      }\n"
        "      overflow = recycle_h;\n"
        "    }\n"
        "    unlock();\n"
        "    while (overflow) { struct txq_item *nx = overflow->next; lx_free(overflow); overflow = nx; }\n"
        "  }\n"
        "}\n"
        "unsigned nw_sta_tx_submitted(void) { return __atomic_load_n(&g_tx_submitted, __ATOMIC_RELAXED); }\n"
        "int nw_sta_tx_pending(void) { return __atomic_load_n(&g_txq_n, __ATOMIC_RELAXED) != 0; }\n"
        "int nw_wifi_tx_ex(const uint8_t *eth, size_t len, uint32_t csum_flags) {\n"
        "  if (len < 14 || len > NW_TXQ_ITEM_DATA) return -1;\n"
        "  if (__atomic_load_n(&g_txq_n, __ATOMIC_RELAXED) >= NW_TXQ_CAP) return -2;\n"
        "  struct txq_item *it = 0;\n"
        "  lock();\n"
        "  if (g_txq_n >= NW_TXQ_CAP) { unlock(); return -2; }\n"
        "  if (g_txq_pool) { it = g_txq_pool; g_txq_pool = it->next; g_txq_pool_n--; }\n"
        "  unlock();\n"
        "  if (!it) { it = lx_plat->alloc(sizeof *it + NW_TXQ_ITEM_DATA); if (!it) return -3; }\n"
        "  it->len = (u16)len | (csum_flags ? NW_TXQ_LEN_CSUM : 0u); it->next = 0; memcpy(it->data, eth, len);\n"
        "  lock();\n"
        "  if (g_txq_n >= NW_TXQ_CAP) {\n"
        "    if (g_txq_pool_n < NW_TXQ_POOL_MAX) { it->next = g_txq_pool; g_txq_pool = it; g_txq_pool_n++; unlock(); }\n"
        "    else { unlock(); lx_free(it); }\n"
        "    return -2;\n"
        "  }\n"
        "  if (g_txq_tail) g_txq_tail->next = it; else g_txq_head = it;\n"
        "  g_txq_tail = it; g_txq_n++; unlock(); return 0; }\n"
        "int nw_wifi_tx(const uint8_t *eth, size_t len) { return nw_wifi_tx_ex(eth, len, 0u); }",
    ),
    (
        "void nw_sta_run(void) {\n"
        "  int kind; lock(); kind = g_req.kind; g_req.kind = REQ_NONE; unlock();\n"
        "  if (g_vif) {\n"
        "    if (kind == REQ_SCAN) do_scan(g_scan_directed ? g_scan_ssid : 0, g_scan_directed ? g_scan_ssid_len : 0);\n"
        "    else if (kind == REQ_CONNECT && g_scan_running) {   /* the radio leaves the channel while it scans: the join waits for the scan's end */\n"
        "      if (!g_connect_waits) { g_connect_waits = 1; lx_log(6, \"wifi: join waits for the running scan, which is cancelled\"); g_ops->cancel_hw_scan(g_hw, g_vif); } }\n"
        "    else if (kind == REQ_CONNECT) start_connect();\n"
        "    if (g_connect_waits && !g_scan_running) { g_connect_waits = 0; start_connect(); }\n"
        "    else if (kind == REQ_DISCONNECT && C.state >= NW_STA_AUTH) { teardown(0, 0); C.state = NW_STA_IDLE; }\n"
        "    if (C.state == NW_STA_UP || C.state >= NW_STA_AUTH) send_queued(); } }",
        "void nw_sta_run(void) {\n"
        "  int kind, sdir = 0; u8 sssid[32]; u8 sslen = 0; u16 sfreqs[NW_SCAN_FREQ_MAX]; u8 snfreqs = 0;\n"
        "  lock();\n"
        "  kind = g_req.kind; g_req.kind = REQ_NONE;\n"
        "  if (kind == REQ_SCAN) {\n"
        "    sdir = g_scan_directed; sslen = g_scan_ssid_len; if (sslen > 32) sslen = 32;\n"
        "    if (sslen) memcpy(sssid, g_scan_ssid, sslen);\n"
        "    snfreqs = g_scan_nfreqs > NW_SCAN_FREQ_MAX ? NW_SCAN_FREQ_MAX : g_scan_nfreqs;\n"
        "    if (snfreqs) memcpy(sfreqs, g_scan_freqs, (size_t)snfreqs * sizeof(u16));\n"
        "  } else if (kind == REQ_CONNECT) { g_conn_req = g_req; memset(&g_req.pass, 0, sizeof g_req.pass); }\n"
        "  unlock();\n"
        "  if (g_vif) {\n"
        "    if (kind == REQ_DISCONNECT) {\n"
        "      /* Wave-17: cancel any deferred connect & active scan so disconnect never triggers phantom rejoin. */\n"
        "      g_connect_waits = 0; memset(&g_conn_req, 0, sizeof g_conn_req);\n"
        "      if (g_scan_running && g_ops->cancel_hw_scan) g_ops->cancel_hw_scan(g_hw, g_vif);\n"
        "      if (C.state >= NW_STA_AUTH) { teardown(0, 0); C.state = NW_STA_IDLE; }\n"
        "    } else if (kind == REQ_SCAN) {\n"
        "      do_scan(sdir ? sssid : 0, sdir ? sslen : 0, snfreqs ? sfreqs : 0, snfreqs);\n"
        "    } else if (kind == REQ_CONNECT && g_scan_running) {\n"
        "      if (!g_connect_waits) { g_connect_waits = 1; lx_log(6, \"wifi: join waits for the running scan, which is cancelled\"); g_ops->cancel_hw_scan(g_hw, g_vif); }\n"
        "    } else if (kind == REQ_CONNECT) {\n"
        "      g_connect_waits = 0; start_connect();\n"
        "    }\n"
        "    if (g_connect_waits && !g_scan_running) { g_connect_waits = 0; start_connect(); }\n"
        "    if (C.state == NW_STA_UP || C.state >= NW_STA_AUTH) send_queued(); } }",
    ),
    (
        "void nw_sta_link_lost(void) {\n"
        "  if (C.state == NW_STA_UP) { if (!C.bmiss_at) { C.bmiss_at = lx_now_ms(); C.bmiss_frames = nw_wifi_stats.frames; lx_log(6, \"wifi: beacon miss reported, waiting 5 s for frames\"); } return; }\n"
        "  if (C.state >= NW_STA_AUTH) teardown(1, 0); }\n"
        "static void beacon_miss_check(u64 now) {\n"
        "  if (!C.bmiss_at) return;\n"
        "  if (nw_wifi_stats.frames - C.bmiss_frames >= 2) { lx_log(6, \"wifi: beacon miss, but %u frames arrived: staying\", nw_wifi_stats.frames - C.bmiss_frames); C.bmiss_at = 0; return; }\n"
        "  if (now - C.bmiss_at >= 5000) { lx_log(4, \"wifi: beacon miss and nothing received for 5 s: link lost\"); C.bmiss_at = 0; teardown(1, 0); } }",
        "/* Wave-17: Active unicast PROBE_REQ to C.ap.bssid + AP-scoped liveness check (0 neighbor-beacon zombies, 2.5s dead-link recovery). */\n"
        "static void send_probe_req_ap(void) {\n"
        "  if (!g_vif || !C.sta || C.state != NW_STA_UP) return;\n"
        "  struct sk_buff *skb = new_frame(128); if (!skb) return;\n"
        "  mgmt_header(skb, IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_PROBE_REQ);\n"
        "  u8 sl = C.ssid_len > 32 ? 32 : C.ssid_len;\n"
        "  u8 *e = skb_put(skb, 2 + sl); e[0] = WLAN_EID_SSID; e[1] = sl; if (sl) memcpy(e + 2, C.ssid, sl);\n"
        "  int five = C.ap.freq >= 4900; const int *r = five ? rates_5g : rates_2g; int nr = five ? 8 : 12;\n"
        "  int first = nr > 8 ? 8 : nr; e = skb_put(skb, 2 + first); e[0] = WLAN_EID_SUPP_RATES; e[1] = (u8)first;\n"
        "  for (int i = 0; i < first; i++) e[2 + i] = (u8)r[i];\n"
        "  if (nr > 8) { e = skb_put(skb, 2 + nr - 8); e[0] = WLAN_EID_EXT_SUPP_RATES; e[1] = (u8)(nr - 8); for (int i = 8; i < nr; i++) e[2 + i - 8] = (u8)r[i]; }\n"
        "  tx_frame(skb); }\n"
        "void nw_wifi_wake_probe(void) {\n"
        "  /* Non-destructive on-channel pre-warm after >=15 s dark standby -> bright wake: wakes L1.2/STA-PS & refreshes RSSI. */\n"
        "  if (C.state == NW_STA_UP && !C.bmiss_at && !g_scan_running) send_probe_req_ap(); }\n"
        "void nw_sta_link_lost(void) {\n"
        "  if (C.state == NW_STA_UP) {\n"
        "    if (!C.bmiss_at) {\n"
        "      C.bmiss_at = lx_now_ms(); C.bmiss_frames = C.ap_rx_frames; C.bmiss_probes = 1;\n"
        "      send_probe_req_ap();\n"
        "      lx_log(6, \"wifi: beacon miss reported, probing AP (2.5 s timeout)\");\n"
        "    }\n"
        "    return;\n"
        "  }\n"
        "  if (C.state >= NW_STA_AUTH) teardown(1, 0); }\n"
        "static void beacon_miss_check(u64 now) {\n"
        "  if (!C.bmiss_at) return;\n"
        "  if (C.ap_rx_frames != C.bmiss_frames) {\n"
        "    lx_log(6, \"wifi: beacon miss cleared (%u AP frames arrived): staying\", C.ap_rx_frames - C.bmiss_frames);\n"
        "    C.bmiss_at = 0; C.bmiss_probes = 0; return;\n"
        "  }\n"
        "  if (C.bmiss_probes < 2 && now - C.bmiss_at >= 1000) { C.bmiss_probes = 2; send_probe_req_ap(); }\n"
        "  if (now - C.bmiss_at >= 2500) { lx_log(4, \"wifi: beacon miss and 0 AP frames after 2 probes (2.5 s): link lost\"); C.bmiss_at = 0; C.bmiss_probes = 0; teardown(1, 0); } }",
    ),
    (
        "  g_scan_running = 0; g_connect_waits = 0; memset(&C, 0, sizeof C); C.state = NW_STA_OFF;",
        "  g_scan_running = 0; g_connect_waits = 0; memset(&g_conn_req, 0, sizeof g_conn_req); memset(&C, 0, sizeof C); C.state = NW_STA_OFF;\n"
        "  { struct txq_item *stale, *pool; lock(); stale = g_txq_head; g_txq_head = g_txq_tail = 0; g_txq_n = 0; pool = g_txq_pool; g_txq_pool = 0; g_txq_pool_n = 0; unlock();\n"
        "    while (stale) { struct txq_item *nx = stale->next; lx_free(stale); stale = nx; }\n"
        "    while (pool) { struct txq_item *nx = pool->next; lx_free(pool); pool = nx; } }",
    ),
])
print("ATH12K_PATCHES_APPLIED_OK")
PY

CC="clang -target arm64e-apple-ios16.5"
CINC=$(clang -print-resource-dir)/include
CFLAGS="-mkernel -mgeneral-regs-only -fno-builtin -fno-common -ffreestanding -fno-strict-aliasing -nostdinc \
  -isystem $W/shim/libc -isystem $CINC -std=gnu11 -O2 -g0 -w -DCONFIG_ATH12K_DEBUG -include lx_pci.h \
  -I$W/shim/include -I$W/include -I$ORIG/gen/pinned -I$W/src -I$WORK/gen/ath12k-src -I$WORK/gen/ath12k-src/wifi7 \
  -I$ORIG/gen/ath12k-src -I$ORIG/gen/ath12k-src/wifi7 -I$ORIG/gen/mhi-src"

$CC $CFLAGS -c "$WORK/gen/src/nw_wifi.c" -o "$WORK/obj/nw_wifi.o" &
$CC $CFLAGS -c "$WORK/gen/src/nw_sta.c" -o "$WORK/obj/nw_sta.o" &
$CC $CFLAGS -c "$WORK/gen/src/nw_mac80211.c" -o "$WORK/obj/nw_mac80211.o" &
$CC $CFLAGS -c "$WORK/gen/src/nw_mhi.c" -o "$WORK/obj/nw_mhi.o" &
$CC $CFLAGS -c "$WORK/gen/src/nw_net.c" -o "$WORK/obj/nw_net.o" &
$CC $CFLAGS -c "$WORK/gen/src/lx_rt.c" -o "$WORK/obj/lx_rt.o" &
$CC $CFLAGS -c "$WORK/gen/ath12k-src/wifi7/dp_rx.c" -o "$WORK/obj/ath12k_wifi7_dp_rx.o" &
$CC $CFLAGS -c "$WORK/gen/ath12k-src/wifi7/dp_tx.c" -o "$WORK/obj/ath12k_wifi7_dp_tx.o" &
for f in pci reg wmi core mac dp dp_peer dp_rx dp_htt; do
  $CC $CFLAGS -c "$WORK/gen/ath12k-src/$f.c" -o "$WORK/obj/ath12k_$f.o" &
done
wait

# Wave-60 anti-shadowing guard: prove dp_rx.c actually expanded patched $WORK/gen/ath12k-src/dp.h macros!
$CC $CFLAGS -E -dM "$WORK/gen/ath12k-src/dp_rx.c" > "$WORK/out/dp_rx_macros.txt"
grep -Eq '^#define DP_RXDMA_BUF_RING_SIZE[[:space:]]+4096$' "$WORK/out/dp_rx_macros.txt" || {
  echo "build_ath12k_nx789j.sh: DP_RXDMA_BUF_RING_SIZE macro shadowed or wrong!" >&2
  exit 1
}
grep -Eq '^#define DP_RX_MAC_BUF_RING_SIZE[[:space:]]+2048$' "$WORK/out/dp_rx_macros.txt" || {
  echo "build_ath12k_nx789j.sh: DP_RX_MAC_BUF_RING_SIZE macro shadowed or wrong!" >&2
  exit 1
}
grep -Eq '^#define DP_RXDMA_MON_STATUS_RING_SIZE[[:space:]]+128$' "$WORK/out/dp_rx_macros.txt" || {
  echo "build_ath12k_nx789j.sh: DP_RXDMA_MON_STATUS_RING_SIZE macro shadowed or wrong!" >&2
  exit 1
}
rm -f "$WORK/out/dp_rx_macros.txt"

"$LD" -r -arch arm64e "$WORK/obj/"*.o -o "$WORK/out/all.o"

KERNEL="hakios_dada_wifi_note hakios_dada_wifi_rddm_seen hakios_dada_wifi_cbc_cold hakios_dada_wifi_sol_crash \
  hakios_dada_wifi_quiet_diag hakios_dada_wifi_verbose hakios_dada_wifi_skb_dma_alloc \
  hakios_dada_wifi_coex hakios_dada_wifi_htt_stats hakios_dada_wifi_no_async_sbs hakios_dada_wifi_post_hot_rst \
  hakios_dada_wifi_max_bw hakios_dada_wifi_settle_ms \
  hakios_dada_wifi_max_nss hakios_dada_wifi_ht_en hakios_dada_wifi_vht_en hakios_dada_wifi_vdev_ac hakios_dada_wifi_he_mode hakios_dada_wifi_tx_pace_ms \
  hakios_dada_wifi_vcmode hakios_dada_wifi_credits \
  hakios_dada_wifi_cycle hakios_dada_wifi_on_fw_restarted hakios_dada_wifi_settle hakios_dada_wifi_skip_nss hakios_dada_wifi_idle_ps hakios_dada_wifi_sta_ps \
  hakios_dada_wifi_hw_mode hakios_dada_wifi_sar hakios_dada_wifi_passive hakios_dada_wifi_nm_modem \
  hakios_dada_wifi_just_cycled hakios_dada_wifi_features hakios_dada_wifi_no_cbc \
  memcmp memcpy memmove memset strcmp strncmp strlen strnlen strchr strrchr strncpy strlcpy strlcat strtoul bzero \
  snprintf vsnprintf __stack_chk_fail __stack_chk_guard"

nm -u "$WORK/out/all.o" | sed 's/^_//' | sort -u > "$WORK/out/undefined.txt"
for s in $(cat "$WORK/out/undefined.txt"); do
  case " $(echo $KERNEL) " in *" $s "*) continue ;; esac
  echo "build_ath12k_nx789j.sh: unexpected undefined symbol: $s" >&2
  exit 1
done
grep -q '^hakios_dada_wifi_htt_stats$' "$WORK/out/undefined.txt"
grep -q '^hakios_dada_wifi_post_hot_rst$' "$WORK/out/undefined.txt"
grep -q '^hakios_dada_wifi_on_fw_restarted$' "$WORK/out/undefined.txt"
grep -q '^hakios_dada_wifi_no_async_sbs$' "$WORK/out/undefined.txt"
grep -q '^hakios_dada_wifi_max_bw$' "$WORK/out/undefined.txt"
grep -q '^hakios_dada_wifi_verbose$' "$WORK/out/undefined.txt"
grep -q '^hakios_dada_wifi_skb_dma_alloc$' "$WORK/out/undefined.txt"

printf '_nw_wifi_*\n_lx_stack_peak\n_lx_depth_peak\n' > "$WORK/out/exported.txt"
"$LD" -r -arch arm64e -exported_symbols_list "$WORK/out/exported.txt" "$WORK/out/all.o" -o "$WORK/out/ath12k.o"
rm -f "$WORK/out/all.o"

SHA=$(sha256sum "$WORK/out/ath12k.o" | awk '{print $1}')
echo "ATH12K_NX789J_OK sha256=$SHA size=$(stat -c%s "$WORK/out/ath12k.o")"
