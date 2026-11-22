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
set -euo pipefail

ORIG=/root/hakios-nx789j/repo/base/xnu-deps/build/ath12k
WORK=/root/hakios-nx789j/build-ath12k-nx789j
LD=/root/hakios-nx789j/repo/base/xnu-deps/host/bin/ld64
W="$ORIG/ath12kwifi"

export PATH="/opt/unixnu-linux/CommandLineTools/usr/bin:/opt/unixnu-linux/bin:$PATH"

rm -rf "$WORK"
mkdir -p "$WORK/gen/src" "$WORK/gen/ath12k-src/wifi7" "$WORK/obj" "$WORK/out"

cp -a "$ORIG/obj/"*.o "$WORK/obj/"
cp -f "$ORIG/gen/src/nw_wifi.c" "$WORK/gen/src/nw_wifi.c"
cp -f "$ORIG/gen/src/nw_sta.c" "$WORK/gen/src/nw_sta.c"
cp -f "$W/src/nw_mhi.c" "$WORK/gen/src/nw_mhi.c"
for f in pci.c reg.c wmi.c core.c mac.c dp_rx.c wifi7/dp_rx.c; do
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

# 1. nw_wifi.c: gate nw_wifi_htt_stats
patch_file("gen/src/nw_wifi.c", [
    (
        "void nw_wifi_htt_stats(int type) {\n  if (!g_hw) return;",
        "void nw_wifi_htt_stats(int type) {\n"
        "  extern int hakios_dada_wifi_htt_stats(void);\n"
        "  if (!g_hw || !hakios_dada_wifi_htt_stats()) return;",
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

# 3. pci.c: post-hot-rst PCIe config verify/restore + CE IRQ guard (ae7547bbbb)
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

# 5. wmi.c + core.c: scan_priority (cfa013a74f) + disable async SBS (658c139dd9, no shared struct change!)
patch_file("gen/ath12k-src/wmi.c", [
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
        "\tret = ath12k_dp_tx_htt_h2t_ver_req_msg(ab);",
        "\t{ extern int hakios_dada_wifi_no_async_sbs(void);\n"
        "\t  extern int nw_ath12k_wmi_disable_async_sbs(struct ath12k_base *);\n"
        "\t  if (ab->hw_params->single_pdev_only && hakios_dada_wifi_no_async_sbs())\n"
        "\t\t(void)nw_ath12k_wmi_disable_async_sbs(ab); }\n"
        "\tret = ath12k_dp_tx_htt_h2t_ver_req_msg(ab);",
    ),
])

# 6. mac.c + dp_rx.c + nw_sta.c: plain reason-0 + SAR TX power cap (78b68e13b1) + vdev restart count (c7d728f364) + VHT MCS 10/11 + tx_eth C.sta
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
        "\t{ extern int hakios_dada_wifi_sar(void); int sar = hakios_dada_wifi_sar();\t/* plain reason-0 TX power cap (upstream 78b68e13b1; no REASON_SAR after CBC) */\n"
        "\t  if (sar > 0) {\n"
        "\t\tret = ath12k_wmi_pdev_set_param(ar, WMI_PDEV_PARAM_TXPOWER_LIMIT2G, (u32)sar, pdev->pdev_id);\n"
        "\t\tif (!ret) ret = ath12k_wmi_pdev_set_param(ar, WMI_PDEV_PARAM_TXPOWER_LIMIT5G, (u32)sar, pdev->pdev_id);\n"
        '\t\tif (ret) ath12k_warn(ab, "plain txpower limit: %d\\n", ret);\n'
        "\t\tar->txpower_limit_2g = ar->txpower_limit_5g = (u32)sar;\n"
        "\t  } }",
    ),
    (
        "\targ.min_power = 0;\n"
        "\targ.max_power = chandef->chan->max_power;",
        "\targ.min_power = 0;\n"
        "\targ.max_power = chandef->chan->max_power;\n"
        "\t{ extern int hakios_dada_wifi_sar(void); int sar = hakios_dada_wifi_sar();\n"
        "\t  if (sar > 0 && arg.max_power > (u32)(sar / 2)) arg.max_power = (u32)(sar / 2); }",
    ),
    (
        "\tar->num_started_vdevs++;\n\tath12k_dbg(ab, ATH12K_DBG_MAC,  \"vdev %pM started, vdev_id %d\\n\",",
        "\tif (!restart)\n\t\tar->num_started_vdevs++;\n\tath12k_dbg(ab, ATH12K_DBG_MAC,  \"vdev %pM started, vdev_id %d\\n\",",
    ),
])

patch_file("gen/ath12k-src/dp_rx.c", [
    (
        "\t\tif (rate_mcs > ATH12K_VHT_MCS_MAX) {",
        "\t\tif (rate_mcs > 11) {",
    ),
])

# 7. wifi7/dp_rx.c: upstream a8900fcf17 continuation skb purge + PCIe RC posted-write msdu_done wait
patch_file("gen/ath12k-src/wifi7/dp_rx.c", [
    (
        "\tath12k_dp_extract_rx_desc_data(hal, rx_info, rx_desc, lrx_desc);\n"
        "\tif (!rx_info->msdu_done) {",
        "\tath12k_dp_extract_rx_desc_data(hal, rx_info, rx_desc, lrx_desc);\n"
        "\tfor (int tries = 0; !rx_info->msdu_done && tries < 50; tries++) {\n"
        "\t\tudelay(1);\n"
        "\t\t__builtin_arm_dmb(0xf);\n"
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
        "\tath12k_dp_extract_rx_desc_data(dp->hal, &rx_info, rx_desc, rx_desc);\n",
        "\tath12k_dp_extract_rx_desc_data(dp->hal, &rx_info, rx_desc, rx_desc);\n"
        "\tfor (int tries = 0; !rx_info.msdu_done && tries < 50; tries++) {\n"
        "\t\tudelay(1);\n"
        "\t\t__builtin_arm_dmb(0xf);\n"
        "\t\tath12k_dp_extract_rx_desc_data(dp->hal, &rx_info, rx_desc, rx_desc);\n"
        "\t}\n",
    ),
])

patch_file("gen/src/nw_sta.c", [
    (
        "  if (vht && vht[1] >= 5 && primary >= 4900) {",
        "  extern int hakios_dada_wifi_max_bw(void);\n"
        "  int max_bw = hakios_dada_wifi_max_bw();\n"
        "  if (max_bw >= 80 && vht && vht[1] >= 5 && primary >= 4900) {",
    ),
    (
        "  if (!any40) return NL80211_CHAN_WIDTH_20;",
        "  if (!any40 || max_bw < 40) return NL80211_CHAN_WIDTH_20;",
    ),
    (
        "  if (sb->vht_cap.vht_supported && band != NL80211_BAND_2GHZ) {",
        "  if (sb->vht_cap.vht_supported && band != NL80211_BAND_2GHZ &&\n"
        "      (g_width == NL80211_CHAN_WIDTH_80 || g_width == NL80211_CHAN_WIDTH_80P80 || g_width == NL80211_CHAN_WIDTH_160)) {",
    ),
    (
        "g_vif->bss_conf.txpower = ch->max_power;",
        "{ extern int hakios_dada_wifi_sar(void); int sar = hakios_dada_wifi_sar(); int lim = sar > 0 ? sar / 2 : ch->max_power; g_vif->bss_conf.txpower = ch->max_power > lim ? lim : ch->max_power; }",
    ),
    (
        "  struct ieee80211_tx_control ctl = { .sta = is_multicast_ether_addr(e) ? 0 : C.sta };",
        "  struct ieee80211_tx_control ctl = { .sta = C.sta };",
    ),
])
print("ATH12K_PATCHES_APPLIED_OK")
PY

CC="clang -target arm64e-apple-ios16.5"
CINC=$(clang -print-resource-dir)/include
CFLAGS="-mkernel -mgeneral-regs-only -fno-builtin -fno-common -ffreestanding -fno-strict-aliasing -nostdinc \
  -isystem $W/shim/libc -isystem $CINC -std=gnu11 -O2 -g0 -w -DCONFIG_ATH12K_DEBUG -include lx_pci.h \
  -I$W/shim/include -I$W/include -I$ORIG/gen/pinned -I$W/src -I$ORIG/gen/ath12k-src -I$ORIG/gen/ath12k-src/wifi7 \
  -I$ORIG/gen/mhi-src"

$CC $CFLAGS -c "$WORK/gen/src/nw_wifi.c" -o "$WORK/obj/nw_wifi.o" &
$CC $CFLAGS -c "$WORK/gen/src/nw_sta.c" -o "$WORK/obj/nw_sta.o" &
$CC $CFLAGS -c "$WORK/gen/src/nw_mhi.c" -o "$WORK/obj/nw_mhi.o" &
$CC $CFLAGS -c "$WORK/gen/ath12k-src/wifi7/dp_rx.c" -o "$WORK/obj/ath12k_wifi7_dp_rx.o" &
for f in pci reg wmi core mac dp_rx; do
  $CC $CFLAGS -c "$WORK/gen/ath12k-src/$f.c" -o "$WORK/obj/ath12k_$f.o" &
done
wait

"$LD" -r -arch arm64e "$WORK/obj/"*.o -o "$WORK/out/all.o"

KERNEL="hakios_dada_wifi_note hakios_dada_wifi_rddm_seen hakios_dada_wifi_cbc_cold hakios_dada_wifi_sol_crash \
  hakios_dada_wifi_coex hakios_dada_wifi_htt_stats hakios_dada_wifi_no_async_sbs hakios_dada_wifi_post_hot_rst \
  hakios_dada_wifi_max_bw \
  hakios_dada_wifi_vcmode hakios_dada_wifi_credits \
  hakios_dada_wifi_cycle hakios_dada_wifi_settle hakios_dada_wifi_skip_nss hakios_dada_wifi_idle_ps \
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
grep -q '^hakios_dada_wifi_no_async_sbs$' "$WORK/out/undefined.txt"
grep -q '^hakios_dada_wifi_max_bw$' "$WORK/out/undefined.txt"

printf '_nw_wifi_*\n_lx_stack_peak\n_lx_depth_peak\n' > "$WORK/out/exported.txt"
"$LD" -r -arch arm64e -exported_symbols_list "$WORK/out/exported.txt" "$WORK/out/all.o" -o "$WORK/out/ath12k.o"
rm -f "$WORK/out/all.o"

SHA=$(sha256sum "$WORK/out/ath12k.o" | awk '{print $1}')
echo "ATH12K_NX789J_OK sha256=$SHA size=$(stat -c%s "$WORK/out/ath12k.o")"
