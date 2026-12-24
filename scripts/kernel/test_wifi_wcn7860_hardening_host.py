#!/usr/bin/env python3
"""Wave-1 WCN7860 Wi-Fi Deep Audit & Hardening Host Verification Suite.

Runs dual-compiler (clang + gcc) ASan+UBSan and TSan suites against the real
production code in:
  - patches/xnu-12377/added/bsd/dev/hakios_dada_wifi.c
  - patches/xnu-12377/added/bsd/dev/hakios_dada_wlan.c
  - userland/nx789j_wifi_probe.c

Coverage:
  1. Static gates: pure LF (CR=0), zero forbidden branding, zero float/double
     in pure helpers, zero ml_io_unmap, zero new boot-args, pmic_wr=0 delta.
  2. Dual-compiler (clang + gcc) ASan+UBSan pure-helper & DMA heap suite:
       - hp_class overflow/infinite-loop guard (0, 1<<63, UINT64_MAX)
       - hp_alloc_raw / hp_alloc / hakios_dada_wifi_skb_dma_alloc / hp_free:
         OOB-before-base (off=0..7), misaligned ptr, unallocated tail, corrupt
         big/small header, immediate double-free cycle protection, freelist
         quarantine, 10,000-op randomized fuzz
       - wifi_dma_range_valid, wifi_cfg_offset_valid, wifi_pcie_aspm_link_ready,
         wifi_l1ss_ltr_valid, wifi_burst_yield_us, wifi_status_log_interval
         (exhaustive edge cases + 20,000-iter randomized fuzz)
  3. Dual-compiler (clang + gcc) ASan+UBSan real hakios_dada_wlan.c suite:
       - Dark-screen RF dead-zone (have_bss==0, dark==1) scan throttle
       - Bright-screen have_bss==0 immediate scan preservation
       - Active AUTH/ASSOC/KEYS & 15 s post-join DHCP/IPv6-RA off-channel scan block
       - EAPOL / ARP / DHCPv4 / ICMPv6 RS+RA+NS+NA / DHCPv6 immediate RX flush
         vs bulk data 64-pkt batching
       - Instant driver wakeup on scan / join / disconnect
       - Immediate error return on nw_wifi_scan() failure (0 x 15s stall)
       - NULL / oversized SSID / short TX frame guards
  4. Dual-compiler (clang + gcc) TSan multi-threaded concurrency suite on real
     hakios_dada_wlan.c:
       - 4 concurrent threads hammering sta_heard(), ev_scan()/ev_join()/ev_rx(),
         link_transmit() + log_l2_diag() (atomic pkt_log_left CAS stress across
         8,000 concurrent TX+RX ARP/DHCP/ICMPv6-RA frames with ZERO underflow!),
         sysctl wlan_dark_scan_ms, and hakios_dada_wlan_poll() -> ZERO data races.
  5. Dual-compiler (clang + gcc) ASan+UBSan userland/nx789j_wifi_probe.c suite:
       - IPv4 + IPv6 loopback http-get & tcping, invalid port / CR-LF injection
         rejection, oversized HTTP header rejection, status lo.
"""
from __future__ import annotations

import http.server
import json
import os
from pathlib import Path
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
WIFI_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_wifi.c"
WLAN_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_wlan.c"
APPLE80211_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_apple80211.c"
REDWOOD_NET_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_net.c"
STA_H = REPO / "patches/xnu-12377/added/bsd/sys/redwood_sta.h"
PROBE_C = REPO / "userland/nx789j_wifi_probe.c"
TELEM_PY = REPO / "scripts/kernel/test_wifi_telemetry_verify.py"
V16_PY = REPO / "scripts/kernel/test_wifi_v16_ath12k_host.py"
SELF_PY = Path(__file__).resolve()


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def strip_c_comments(s: str) -> str:
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    s = re.sub(r"//[^\n]*", "", s)
    return s


def discover_compilers() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for label, cands in (
        ("clang", ("/usr/bin/clang", "clang")),
        ("gcc", ("/usr/bin/gcc", "gcc")),
    ):
        for c in cands:
            p = shutil.which(c)
            if p:
                found.append((label, p))
                break
    if not found:
        raise RuntimeError("No C compiler (clang/gcc) found in PATH")
    return found


def gate1_static() -> None:
    forbidden = b"anni" + b"bale"
    for p in (WIFI_C, WLAN_C, APPLE80211_C, REDWOOD_NET_C, PROBE_C, TELEM_PY, V16_PY, SELF_PY):
        assert p.is_file(), f"missing {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token in {p}"

    wifi_s = WIFI_C.read_text(encoding="utf-8")
    wlan_s = WLAN_C.read_text(encoding="utf-8")
    a8_s = APPLE80211_C.read_text(encoding="utf-8")
    net_s = REDWOOD_NET_C.read_text(encoding="utf-8")

    assert "ml_io_unmap" not in wifi_s, "forbidden ml_io_unmap found in hakios_dada_wifi.c"
    assert "ml_io_unmap" not in wlan_s, "forbidden ml_io_unmap found in hakios_dada_wlan.c"
    assert "ml_io_unmap" not in a8_s, "forbidden ml_io_unmap found in redwood_apple80211.c"
    assert "ml_io_unmap" not in net_s, "forbidden ml_io_unmap found in redwood_net.c"

    # Zero float/double in Wave-1 & Wave-2 pure helpers
    wifi_w1 = strip_c_comments(
        between(
            wifi_s,
            "/* ---- Pure Wave-1 WCN7860 DMA/PCIe/burst hardening helpers",
            "/* ---- End pure Wave-1 WCN7860 DMA/PCIe/burst hardening helpers",
        )
    )
    wifi_w2 = strip_c_comments(
        between(
            wifi_s,
            "/* ---- Pure Wave-2 handshake & dark-wake recovery cadence cap",
            "/* ---- End pure Wave-2 handshake & dark-wake recovery cadence cap",
        )
    )
    wifi_w3 = strip_c_comments(
        between(
            wifi_s,
            "/* ---- Pure Wave-3 cold-boot readiness wait & post-join RA holdover",
            "/* ---- End pure Wave-3 cold-boot readiness wait & post-join RA holdover",
        )
    )
    wifi_w5 = strip_c_comments(
        between(
            wifi_s,
            "/* ---- Pure Wave-5 dark multicast noise quiet-preservation helper",
            "/* ---- End pure Wave-5 dark multicast noise quiet-preservation helper",
        )
    )
    wifi_w6 = strip_c_comments(
        between(
            wifi_s,
            "/* ---- Pure Wave-6 dark-wake first-pkt, ARP/NDP & weak-signal anti-jitter cap",
            "/* ---- End pure Wave-6 dark-wake first-pkt, ARP/NDP & weak-signal anti-jitter cap",
        )
    )
    wifi_w7 = strip_c_comments(
        between(
            wifi_s,
            "/* ---- Pure Wave-7 PCIe hot-reset/suspend guard & effective-stage normalizer",
            "/* ---- End pure Wave-7 PCIe hot-reset/suspend guard & effective-stage normalizer",
        )
    )
    wifi_w8 = strip_c_comments(
        between(
            wifi_s,
            "/* ---- Pure Wave-8 cold-boot fast poll, link delays & stage-log filter",
            "/* ---- End pure Wave-8 cold-boot fast poll, link delays & stage-log filter",
        )
    )
    wifi_w9 = strip_c_comments(
        between(
            wifi_s,
            "/* ---- Pure Wave-9 weak-hold rising-edge counter & dark-wake release helper",
            "/* ---- End pure Wave-9 weak-hold rising-edge counter & dark-wake release helper",
        )
    )
    wlan_l2 = strip_c_comments(
        between(
            wlan_s,
            "/* ---- Pure Wave-1 L2/L3 control-frame classifier & atomic diag budget",
            "/* ---- End pure Wave-1 L2/L3 control-frame classifier & atomic diag budget",
        )
    )
    wlan_w2 = strip_c_comments(
        between(
            wlan_s,
            "/* ---- Pure Wave-2 TX backpressure, roam classifier & telemetry formatter",
            "/* ---- End pure Wave-2 TX backpressure, roam classifier & telemetry formatter",
        )
    )
    wlan_sc = strip_c_comments(
        between(
            wlan_s,
            "/* ---- Pure Wave-1 scan-coalesce & DHCP/RA/handshake guard",
            "/* ---- End pure Wave-1 scan-coalesce & DHCP/RA/handshake guard",
        )
    )
    wlan_w56 = strip_c_comments(
        between(
            wlan_s,
            "/* ---- Pure Wave-56 per-channel air-scan cooldown",
            "/* ---- End pure Wave-56 per-channel air-scan cooldown",
        )
    )
    a8_w4 = strip_c_comments(
        between(
            a8_s,
            "/* ---- Pure Wave-4 Apple80211 console noise filter",
            "/* ---- End pure Wave-4 Apple80211 console noise filter",
        )
    )
    a8_w5 = strip_c_comments(
        between(
            a8_s,
            "/* ---- Pure Wave-5 dark-screen LQM broadcast gate",
            "/* ---- End pure Wave-5 dark-screen LQM broadcast gate",
        )
    )
    a8_w6 = strip_c_comments(
        between(
            a8_s,
            "/* ---- Pure Wave-6 2.4/5/6 GHz channel & band helper",
            "/* ---- End pure Wave-6 2.4/5/6 GHz channel & band helper",
        )
    )
    a8_w7 = strip_c_comments(
        between(
            a8_s,
            "/* ---- Pure Wave-7 Apple80211 connection epoch helper",
            "/* ---- End pure Wave-7 Apple80211 connection epoch helper",
        )
    )
    net_w10 = strip_c_comments(
        between(
            net_s,
            "/* ---- Pure redwood_net console noise filter",
            "/* ---- End redwood_net console noise filter",
        )
    )
    for name, blk in (
        ("wifi_w1", wifi_w1),
        ("wifi_w2", wifi_w2),
        ("wifi_w3", wifi_w3),
        ("wifi_w5", wifi_w5),
        ("wifi_w6", wifi_w6),
        ("wifi_w7", wifi_w7),
        ("wifi_w8", wifi_w8),
        ("wifi_w9", wifi_w9),
        ("wlan_l2", wlan_l2),
        ("wlan_w2", wlan_w2),
        ("wlan_sc", wlan_sc),
        ("wlan_w56", wlan_w56),
        ("a8_w4", a8_w4),
        ("a8_w5", a8_w5),
        ("a8_w6", a8_w6),
        ("a8_w7", a8_w7),
        ("net_w10", net_w10),
    ):
        assert "float" not in blk and "double" not in blk, f"FP token in {name}"
        assert "__uint128_t" not in blk and "__int128" not in blk, f"128-bit div risk in {name}"

    # Verify pmic_wr=0 delta (existing SPMI writes strictly unchanged at 17 calls)
    wifi_code = strip_c_comments(wifi_s)
    wlan_code = strip_c_comments(wlan_s)
    a8_code = strip_c_comments(a8_s)
    net_code = strip_c_comments(net_s)
    assert wlan_code.count("spmi_write") == 0
    assert a8_code.count("spmi_write") == 0
    assert net_code.count("spmi_write") == 0
    assert wifi_code.count("spmi_write8(") == 17, (
        f"unexpected spmi_write8 count in hakios_dada_wifi.c: {wifi_code.count('spmi_write8(')}"
    )

    # Key Wave-1, Wave-2, Wave-3 & Wave-4 wiring assertions
    assert "wifi_dma_range_valid(" in wifi_s
    assert "wifi_cfg_offset_valid(" in wifi_s
    assert "wifi_pcie_aspm_link_ready(" in wifi_s
    assert "wifi_l1ss_ltr_valid(" in wifi_s
    assert "wifi_burst_yield_us(" in wifi_s
    assert "wifi_wave2_sleep_cap_us(" in wifi_s
    assert "wifi_coldboot_floor_ms(" in wifi_s
    assert "wifi_coldboot_mpss_settle_ms(" in wifi_s
    assert "wifi_wave3_postjoin_cap_us(" in wifi_s
    assert "wifi_boot_ready_ms" in wifi_s
    assert "hp_alloc_large(" in wifi_s
    assert "hp_free_ext_insert(" in wifi_s
    assert "hp_carve_from_free_ext(" in wifi_s
    assert "hp_reclaim_small_from_free_ext(" in wifi_s
    assert "wifi_wave5_next_quiet_on_moved(" in wifi_s
    assert "wifi_wave6_wake_and_weak_cap_us(" in wifi_s
    assert "wifi_wake_hold_caps" in wifi_s
    assert "wifi_pcie_link_up_for_cfg(" in wifi_s
    assert "wifi_pcie_hot_rst_ready(" in wifi_s
    assert "wifi_effective_stage(" in wifi_s
    assert "wifi_stage8_hold_start_ms(" in wifi_s
    assert "HP_CLASS_SKB2K5" in wifi_s
    assert "hp_is_skb2k5_bytes(" in wifi_s
    assert "hp_reclaim_skb2k5_from_free_ext(" in wifi_s
    assert "wifi_coldboot_link_delays_ms(" in wifi_s
    assert "wifi_wave8_coldboot_cap_us(" in wifi_s
    assert "wifi_should_log_stage(" in wifi_s
    assert "wifi_wave9_should_count_weak_hold(" in wifi_s
    assert "wifi_wave9_dark_wake_after_moved(" in wifi_s
    assert "wlan_ctrl_tx_clear_mask_on_rx(" in wlan_s
    assert "arp_log_left" in wlan_s
    assert "WIFI_COLDBOOT_MPSS_POLL_MS" in wifi_s
    assert "say_v(" in wifi_s
    assert "wifi_link_ready" in wifi_s
    assert "hakios_dada_wlan_get_link_hint(" in wifi_s
    assert "HP_TAG_FREED_EXT" in wifi_s
    assert "reclaimed_bytes" in wifi_s
    assert 'strcmp(base, "firmware-2.bin") == 0' in wifi_s
    assert "hakios_dada_wifi_get_diag(" in wifi_s
    assert "wifi_aspm_armed" in wifi_s
    assert "wlan_is_ctrl_l2_frame(" in wlan_s
    assert "wlan_is_arp_ndp_dhcp_frame(" in wlan_s
    assert "wlan_is_dns_udp_frame(" in wlan_s
    assert "wlan_dark_should_drop_mcast(" in wlan_s
    assert "hakios_dada_wlan_get_activity(" in wlan_s
    assert "hakios_dada_wlan_get_link_hint(" in wlan_s
    assert "rx_batch_pending" in wlan_s
    assert "dark_mcast_drop=" in wlan_s
    assert "weak_sig=" in wlan_s and "weak_holds=" in wlan_s and "arp_ndp_rx=" in wlan_s
    assert "net_switch=" in wlan_s
    assert "wlan_effective_stage(" in wlan_s
    assert "wlan_try_consume_pkt_log(" in wlan_s
    assert "wlan_tx_backpressure_wait_us(" in wlan_s
    assert "wlan_tx_backpressure_wait_us_ex(" in wlan_s
    assert "wlan_rssi_ema_update(" in wlan_s
    assert "wlan_rssi_decode_state(" in wlan_s
    assert "wlan_classify_join_transition(" in wlan_s
    assert "wlan_classify_join_transition_ex(" in wlan_s
    assert "wlan_classify_deauth_reason(" in wlan_s
    assert "wlan_format_wifi_stats(" in wlan_s
    assert "wlan_scan_should_coalesce(" in wlan_s
    assert "wlan_scan_should_coalesce_ex(" in wlan_s
    assert "wlan_air_scan_all_recent(" in wlan_s
    assert "wlan_coalesced_pace_ms(" in wlan_s
    assert "nw_wifi_scan_frequencies" in wlan_s
    assert "sta_clear_scan_cache" in wlan_s
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_wifi_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED" in wlan_s
    assert "struct wlan_heard_scratch" in wlan_s
    assert "memset_s(pass, sizeof(pass), 0, sizeof(pass))" in wlan_s
    assert "apple80211_should_log_ioctl(" in a8_s
    assert "apple80211_ioctl_is_state_transition(" in a8_s
    assert "apple80211_should_post_lqm(" in a8_s
    assert "apple80211_channel_number(" in a8_s
    assert "apple80211_channel_band_flag(" in a8_s
    assert "apple80211_next_connection_id(" in a8_s
    assert "CHANNEL_6GHZ" in a8_s
    assert "static unsigned nxio_said;" in a8_s
    assert "if (!is_set && request->req_type == 11)" in a8_s

    # Ensure zero PII/secret keys in wlan_format_wifi_stats
    for bad_key in ("ssid=", "bssid=", "psk=", "passphrase=", "pmk=", "mac="):
        assert bad_key not in wlan_w2.lower(), f"PII/secret key {bad_key} found in telemetry formatter!"

    print("[1/6] Static hygiene (LF=clean, zero-float, pmic_wr=0 delta, Wave-1..9 invariants, zero-PII) PASS")


def build_wifi_heap_pcie_harness(wifi_s: str, wlan_s: str, a8_s: str) -> str:
    hp_block = between(
        wifi_s,
        "static struct {\n\tvm_offset_t base_va;",
        "static uint64_t\nnow_ms(void)",
    )
    w1_block = between(
        wifi_s,
        "/* ---- Pure Wave-1 WCN7860 DMA/PCIe/burst hardening helpers",
        "/* ---- End pure Wave-1 WCN7860 DMA/PCIe/burst hardening helpers",
    )
    l1ss_block = between(
        wifi_s,
        "/* ---- Pure Wi-Fi PCIe L1SS capability & timing calculator",
        "/* ---- End pure Wi-Fi PCIe L1SS capability & timing calculator",
    )
    w2_block = between(
        wifi_s,
        "/* ---- Pure Wave-2 handshake & dark-wake recovery cadence cap",
        "/* ---- End pure Wave-2 handshake & dark-wake recovery cadence cap",
    )
    w3_block = between(
        wifi_s,
        "/* ---- Pure Wave-3 cold-boot readiness wait & post-join RA holdover",
        "/* ---- End pure Wave-3 cold-boot readiness wait & post-join RA holdover",
    )
    w5_block = between(
        wifi_s,
        "/* ---- Pure Wave-5 dark multicast noise quiet-preservation helper",
        "/* ---- End pure Wave-5 dark multicast noise quiet-preservation helper",
    )
    w6_block = between(
        wifi_s,
        "/* ---- Pure Wave-6 dark-wake first-pkt, ARP/NDP & weak-signal anti-jitter cap",
        "/* ---- End pure Wave-6 dark-wake first-pkt, ARP/NDP & weak-signal anti-jitter cap",
    )
    w7_block = between(
        wifi_s,
        "/* ---- Pure Wave-7 PCIe hot-reset/suspend guard & effective-stage normalizer",
        "/* ---- End pure Wave-7 PCIe hot-reset/suspend guard & effective-stage normalizer",
    )
    w8_block = between(
        wifi_s,
        "/* ---- Pure Wave-8 cold-boot fast poll, link delays & stage-log filter",
        "/* ---- End pure Wave-8 cold-boot fast poll, link delays & stage-log filter",
    )
    w9_block = between(
        wifi_s,
        "/* ---- Pure Wave-9 weak-hold rising-edge counter & dark-wake release helper",
        "/* ---- End pure Wave-9 weak-hold rising-edge counter & dark-wake release helper",
    )
    chatter_block = between(
        wifi_s,
        "/* ---- Pure Wi-Fi log noise filter",
        "/* ---- End Wi-Fi log noise filter",
    )
    a8_w4_block = between(
        a8_s,
        "/* ---- Pure Wave-4 Apple80211 console noise filter",
        "/* ---- End pure Wave-4 Apple80211 console noise filter",
    )
    a8_w5_block = between(
        a8_s,
        "/* ---- Pure Wave-5 dark-screen LQM broadcast gate",
        "/* ---- End pure Wave-5 dark-screen LQM broadcast gate",
    )
    a8_w6_block = between(
        a8_s,
        "/* ---- Pure Wave-6 2.4/5/6 GHz channel & band helper",
        "/* ---- End pure Wave-6 2.4/5/6 GHz channel & band helper",
    )
    a8_w7_block = between(
        a8_s,
        "/* ---- Pure Wave-7 Apple80211 connection epoch helper",
        "/* ---- End pure Wave-7 Apple80211 connection epoch helper",
    )
    wlan_unjoined_block = between(
        wlan_s,
        "/* ---- Pure Wi-Fi scan coalescing window",
        "/* ---- End pure Wi-Fi scan coalescing window",
    )
    wlan_touch_block = between(
        wlan_s,
        "/* ---- Pure Wave-4 active-touch Wi-Fi scan coalescing helper",
        "/* ---- End pure Wave-4 active-touch Wi-Fi scan coalescing helper",
    )
    wlan_sc_block = between(
        wlan_s,
        "/* ---- Pure Wave-1 scan-coalesce & DHCP/RA/handshake guard",
        "/* ---- End pure Wave-1 scan-coalesce & DHCP/RA/handshake guard",
    )
    wlan_w56_block = between(
        wlan_s,
        "/* ---- Pure Wave-56 per-channel air-scan cooldown",
        "/* ---- End pure Wave-56 per-channel air-scan cooldown",
    )
    net_w10_block = between(
        REDWOOD_NET_C.read_text(encoding="utf-8"),
        "/* ---- Pure redwood_net console noise filter",
        "/* ---- End redwood_net console noise filter",
    )
    return f"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

typedef uintptr_t vm_offset_t;

static bool has(const char *hay, const char *needle) {{
	size_t n = strlen(needle);
	for (; *hay; hay++) {{
		if (strncmp(hay, needle, n) == 0) return true;
	}}
	return false;
}}

{hp_block}

{chatter_block}

{w1_block}

{l1ss_block}

{w2_block}

{w3_block}

{w5_block}

{w6_block}

{w7_block}

{w8_block}

{w9_block}

{a8_w4_block}

{a8_w5_block}

#ifndef CHANNEL_2GHZ
#define CHANNEL_2GHZ 0x0008u
#define CHANNEL_5GHZ 0x0010u
#define CHANNEL_6GHZ 0x2000u
#endif
{a8_w6_block}

{a8_w7_block}

enum {{ NW_STA_OFF, NW_STA_IDLE, NW_STA_SCANNING, NW_STA_AUTH, NW_STA_ASSOC, NW_STA_KEYS, NW_STA_UP }};
{wlan_unjoined_block}
{wlan_touch_block}
{wlan_sc_block}
{wlan_w56_block}
{net_w10_block}

static uint64_t rng = 0xd1b54a32d192ed03ULL;
static uint64_t next_u64(void) {{
	uint64_t x = rng;
	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	rng = x;
	return x;
}}

static void test_hp_boundaries_and_fuzz(void) {{
	/* 1. hp_class overflow & extreme value safety (no shift UB / no infinite loop) */
	assert(hp_class(0) == 6u);
	assert(hp_class(1) == 6u);
	assert(hp_class(64) == 6u);
	assert(hp_class(65) == 7u);
	assert(hp_class(4096) == 12u);
	assert(hp_class(1ULL << 31) == 31u);
	assert(hp_class((1ULL << 31) + 1ULL) == 31u);
	assert(hp_class(1ULL << 63) == 31u);
	assert(hp_class(UINT64_MAX) == 31u);

	const size_t arena_sz = 2u << 20; /* 2 MiB mock DMA arena */
	uint8_t *arena = NULL;
	assert(posix_memalign((void **)&arena, 4096, arena_sz) == 0);
	uint8_t *bigmap = calloc(arena_sz >> 12, 1);
	assert(bigmap != NULL);

	/* Uninitialized heap rejects cleanly */
	memset(&hp, 0, sizeof(hp));
	uint64_t pa = 0;
	assert(hp_alloc(64, &pa) == NULL && hp.fails == 1);
	hp_free(arena);

	memset(&hp, 0, sizeof(hp));
	hp.base_va = (vm_offset_t)arena;
	hp.base_pa = 0x80000000ULL;
	hp.size = arena_sz;
	hp.big = bigmap;

	/* Oversized requests fail safely without corrupting state */
	assert(hp_alloc((1ULL << 31) + 1ULL, &pa) == NULL);
	assert(hp_alloc(UINT64_MAX, &pa) == NULL);
	assert(hp_alloc(arena_sz + 4096, &pa) == NULL);
	assert(hakios_dada_wifi_skb_dma_alloc(SIZE_MAX, 16, &pa) == NULL);
	assert(hakios_dada_wifi_skb_dma_alloc(2048, SIZE_MAX, &pa) == NULL);
	assert(hp.used == 0 && hp.live == 0);

	/* Freeing off=0..7 when nothing allocated at off=0 MUST NOT read before hp.base_va! */
	uint8_t *sm0 = (uint8_t *)hp_alloc(64, &pa);
	assert(sm0 != NULL && pa >= hp.base_pa + 64);
	uint32_t bad_before = hp.bad_frees;
	hp_free(arena);       /* off == 0, big[0] == 0 -> off < 8 guard! */
	hp_free(arena + 4);   /* misaligned */
	hp_free(arena + 16);  /* misaligned */
	hp_free(arena + arena_sz - 64); /* unallocated tail >= hp.used */
	assert(hp.bad_frees == bad_before + 4);
	assert(hp.live == 1);

	/* Immediate double-free MUST be caught and not cycle freelist */
	hp_free(sm0);
	assert(hp.live == 0);
	uint32_t bf2 = hp.bad_frees;
	hp_free(sm0);
	assert(hp.bad_frees == bf2 + 1 && hp.live == 0);

	/* Re-allocate sm0 cleanly; verify freelist works after double-free rejection */
	uint8_t *sm1 = (uint8_t *)hp_alloc(64, &pa);
	assert(sm1 == sm0 && hp.live == 1);
	hp_free(sm1);
	assert(hp.live == 0);

	/* Corrupt small block size header -> hp_free rejects without OOB class write */
	uint8_t *sm2 = (uint8_t *)hp_alloc(128, &pa);
	assert(sm2 != NULL);
	size_t sm2_off = (size_t)(sm2 - arena);
	assert(sm2_off >= 8 && sm2_off < arena_sz);
	uint64_t bogus_sz = 0xdeadbeefULL;
	memcpy(arena + sm2_off - 8, &bogus_sz, 8);
	uint32_t bf3 = hp.bad_frees;
	hp_free(sm2);
	assert(hp.bad_frees == bf3 + 1);
	/* Restore valid header and free cleanly */
	uint64_t real_sz = 128;
	memcpy(arena + sm2_off - 8, &real_sz, 8);
	hp_free(sm2);
	assert(hp.live == 0);

	/* Corrupt freelist head -> hp_alloc_raw quarantines and allocates fresh slab */
	hp.free_off[6] = (uint32_t)(arena_sz + 128);
	uint32_t bf4 = hp.bad_frees;
	uint8_t *sm3 = (uint8_t *)hp_alloc(64, &pa);
	assert(sm3 != NULL && hp.bad_frees == bf4 + 1 && hp.free_off[6] == 0);
	hp_free(sm3);

	/* 10,000-op randomized alloc/free/skb-alloc fuzz (small + medium + >64KiB large extents) */
	uint32_t bf_pre_fuzz = hp.bad_frees;
	void *slots[64];
	memset(slots, 0, sizeof(slots));
	for (int iter = 0; iter < 10000; iter++) {{
		unsigned idx = (unsigned)(next_u64() % 64ULL);
		if (slots[idx] != NULL) {{
			hp_free(slots[idx]);
			slots[idx] = NULL;
		}} else {{
			uint64_t r = next_u64();
			if ((r & 3ULL) == 0ULL) {{
				size_t psz = (size_t)(256 + (r % 2500ULL));
				slots[idx] = hakios_dada_wifi_skb_dma_alloc(psz, 32, &pa);
				if (slots[idx] != NULL) {{
					assert(pa >= hp.base_pa && pa < hp.base_pa + hp.size && (pa & 63ULL) == 0);
					uint8_t *b = (uint8_t *)slots[idx];
					size_t zlen = psz + 32 + 64 <= 512 ? 256 : 512;
					for (size_t k = 0; k < zlen; k++) assert(b[k] == 0);
					memset(b, 0xCC, 512);
				}}
			}} else {{
				static const uint64_t sizes[] = {{ 0, 16, 64, 128, 512, 1024, 2048, 4096, 8192, 16384, 65536, 70000, 131072, 262151 }};
				uint64_t sz = sizes[r % 14ULL];
				slots[idx] = hp_alloc(sz, &pa);
				if (slots[idx] != NULL) {{
					assert(pa >= hp.base_pa && pa < hp.base_pa + hp.size);
					if (sz > HP_LARGE_THRESH) assert((pa & (HP_LARGE_ALIGN - 1ULL)) == 0);
					else if (sz >= 4096) assert((pa & (sz - 1)) == 0);
					else assert((pa & 63ULL) == 0);
				}}
			}}
		}}
	}}
	for (unsigned i = 0; i < 64; i++) {{
		if (slots[i] != NULL) hp_free(slots[i]);
	}}
	assert(hp.live == 0 && hp.bad_frees == bf_pre_fuzz);

	/* Wave-4 large-extent double-free & tail-trim tombstone safety */
	uint8_t *lg0 = (uint8_t *)hp_alloc(131072, &pa);
	assert(lg0 != NULL && (pa & (HP_LARGE_ALIGN - 1ULL)) == 0);
	uint8_t *lg1 = (uint8_t *)hp_alloc(131072, &pa);
	assert(lg1 != NULL);
	/* Free lg0 (middle extent -> HP_TAG_FREED_EXT tombstone) then attempt double-free -> MUST catch! */
	hp_free(lg0);
	uint32_t bf_lg = hp.bad_frees;
	hp_free(lg0);
	assert(hp.bad_frees == bf_lg + 1 && hp.live == 1);
	/* Free interior pointer inside lg1 -> MUST catch! */
	hp_free(lg1 + 4096);
	assert(hp.bad_frees == bf_lg + 2 && hp.live == 1);
	hp_free(lg1);
	assert(hp.live == 0);

	/* Wave-5: tight DMA arena saturation -> 8..64 KiB + <=2 KiB slabs reclaim from freed extents with hp_oom=0! */
	memset(&hp, 0, sizeof(hp));
	memset(bigmap, 0, arena_sz >> 12);
	hp.base_va = (vm_offset_t)arena;
	hp.base_pa = 0x80000000ULL;
	hp.size = arena_sz;
	hp.big = bigmap;
	void *e0 = hp_alloc(524288, &pa); /* 512 KiB */
	void *e1 = hp_alloc(524288, &pa); /* 512 KiB */
	void *e2 = hp_alloc(524288, &pa); /* 512 KiB */
	void *e3 = hp_alloc(524288, &pa); /* fills entire 2 MiB arena: hp.used == hp.size! */
	assert(e0 && e1 && e2 && e3 && hp.used == hp.size && hp.fails == 0);
	hp_free(e1); /* trapped middle 512 KiB free extent while hp.used == hp.size */
	void *k16 = hp_alloc(16384, &pa);
	assert(k16 != NULL && (pa & 0x3fffULL) == 0);
	void *k64 = hp_alloc(65536, &pa);
	assert(k64 != NULL && (pa & 0xffffULL) == 0);
	void *s128[20];
	for (int i = 0; i < 20; i++) {{
		s128[i] = hakios_dada_wifi_skb_dma_alloc(64, 16, &pa); /* c=8 (256 B) -> reclaims page from e1! */
		assert(s128[i] != NULL && (pa & 63ULL) == 0);
	}}
	void *s2k = hakios_dada_wifi_skb_dma_alloc(1400, 16, &pa); /* c=11 (2048 B) -> reclaims page from e1! */
	assert(s2k != NULL && (pa & 63ULL) == 0);
	/* Wave-8: compact 2.5 KiB SKB slab boundaries, 4 KiB preservation for hp_alloc(2304), double-free & 20 KiB chunk reclaim! */
	assert(!hp_is_skb2k5_bytes(2048ULL) && hp_is_skb2k5_bytes(2049ULL) && hp_is_skb2k5_bytes(2288ULL));
	assert(hp_is_skb2k5_bytes(HP_SKB2K5_BLOCK) && !hp_is_skb2k5_bytes(HP_SKB2K5_BLOCK + 1ULL));
	void *ring2k3 = hp_alloc(2304, &pa); /* non-SKB ring/desc MUST stay 4 KiB page-aligned! */
	assert(ring2k3 != NULL && (pa & 0xfffULL) == 0);
	void *s2k5[16];
	for (int i = 0; i < 16; i++) {{
		s2k5[i] = hakios_dada_wifi_skb_dma_alloc(2208, 16, &pa); /* 2288 B -> 2x20 KiB (5-page -> 8x2560 B) carved from e1! */
		assert(s2k5[i] != NULL && (pa & 63ULL) == 0);
	}}
	assert(hp.fails == 0 && hp.bad_frees == 0);
	hp_free(s2k5[0]);
	uint32_t bf_2k5 = hp.bad_frees;
	hp_free(s2k5[0]); /* immediate double-free on HP_CLASS_SKB2K5 MUST be caught! */
	assert(hp.bad_frees == bf_2k5 + 1u);
	s2k5[0] = hakios_dada_wifi_skb_dma_alloc(2208, 16, &pa);
	assert(s2k5[0] != NULL && (pa & 63ULL) == 0);
	for (int i = 0; i < 16; i++) hp_free(s2k5[i]);
	hp_free(ring2k3);
	for (int i = 0; i < 20; i++) hp_free(s128[i]);
	hp_free(s2k); hp_free(k16); hp_free(k64);
	hp_free(e0); hp_free(e2); hp_free(e3);
	assert(hp.live == 0 && hp.bad_frees == bf_2k5 + 1u && hp.fails == 0);

	/* Wave-10: compact 2 KiB SKB slab (HP_CLASS_SKB2K: 1984 B block, 2048 B exact half-page stride -> 2/page 100% pack),
	 * 1985..2048 B fallback to c=11, non-SKB hp_alloc(1800) pow2 preservation, double-free guard & proactive sub-64K gap reclaim! */
	memset(&hp, 0, sizeof(hp));
	memset(bigmap, 0, arena_sz >> 12);
	hp.base_va = (vm_offset_t)arena;
	hp.base_pa = 0x80004000ULL; /* non-64K aligned -> creates 60 KiB alignment gap before first 64K large extent! */
	hp.size = arena_sz;
	hp.big = bigmap;
	assert(!hp_is_skb2k_bytes(1024ULL) && hp_is_skb2k_bytes(1025ULL) && hp_is_skb2k_bytes(1888ULL));
	assert(hp_is_skb2k_bytes(HP_SKB2K_BLOCK) && !hp_is_skb2k_bytes(HP_SKB2K_BLOCK + 1ULL));
	void *p_gap_anchor = hp_alloc(180288, &pa); /* 184 KiB extent: leaves trapped 12 KiB sub-64K gap before next 64K extent! */
	void *p512 = hp_alloc(524288, &pa);
	void *p512_b = hp_alloc(524288, &pa);
	assert(p_gap_anchor != NULL && p512 != NULL && p512_b != NULL && (pa & 0xffffULL) == 0 && hp.free_ext_bytes >= 4096ULL);
	hp_free(p512); /* trapped 512 KiB large extent MUST NOT be fragmented by proactive <=2 KiB gap reclaim! */
	uint64_t peak_before_small = hp.peak;
	void *sm_gap = hp_alloc(256, &pa); /* reclaims from the trapped sub-64K gap, NOT from 512 KiB p512 and NOT bumping hp.peak! */
	assert(sm_gap != NULL && hp.peak == peak_before_small);
	void *p512_reuse = hp_alloc(524288, &pa); /* proves 512 KiB p512 extent stayed 100% intact for fbc[0]! */
	assert(p512_reuse == p512 && hp.peak == peak_before_small);
	void *s2k_compact[8];
	for (int i = 0; i < 8; i++) {{
		s2k_compact[i] = hakios_dada_wifi_skb_dma_alloc(1776, 16, &pa); /* 1856 B -> HP_CLASS_SKB2K (2 per 4K page!) */
		assert(s2k_compact[i] != NULL && (pa & 63ULL) == 0);
	}}
	assert(hp.peak == peak_before_small); /* 8 x 2048 B = 16 KiB came 100% from 48 KiB + 12 KiB alignment gaps! */
	hp_free(s2k_compact[0]);
	uint32_t bf_2k = hp.bad_frees;
	hp_free(s2k_compact[0]); /* immediate double-free on HP_CLASS_SKB2K MUST be caught! */
	assert(hp.bad_frees == bf_2k + 1u);
	s2k_compact[0] = hakios_dada_wifi_skb_dma_alloc(1776, 16, &pa);
	assert(s2k_compact[0] != NULL);
	void *s2k_upper = hakios_dada_wifi_skb_dma_alloc(1940, 16, &pa); /* 2020 B > 1984 B -> clean c=11 (2048 B) fallback */
	assert(s2k_upper != NULL && (pa & 63ULL) == 0);
	for (int i = 0; i < 8; i++) hp_free(s2k_compact[i]);
	hp_free(s2k_upper); hp_free(sm_gap); hp_free(p512_reuse); hp_free(p512_b); hp_free(p_gap_anchor);
	assert(hp.live == 0 && hp.bad_frees == bf_2k + 1u && hp.fails == 0);

	free(bigmap);
	free(arena);
}}

static void test_wave4_v58_wave17b_dma_replay(void) {{
	/* Exact replay of v58-wave21 real-silicon DMA window (base_pa=0xb9a88000), WITH 14x512 KiB
	 * fbc_image kept LIVE (matching nw_mhi.c:30 demand-paging on real silicon!):
	 *   - Legacy pow2 (v58-wave17b): 63,785 KiB (62.3 MiB)
	 *   - Wave-4..7 (v58-wave21):    46,567 KiB (45.5 MiB)
	 *   - Wave-8 compact 2.5 KiB SKB slab: MUST stay <= 42,500 KiB (~41.0 MiB, saving >5 MiB vs w21)! */
	const size_t arena_sz = 64u << 20;
	uint8_t *arena = NULL;
	assert(posix_memalign((void **)&arena, 16384, arena_sz) == 0);
	uint8_t *bigmap = calloc(arena_sz >> 12, 1);
	assert(bigmap != NULL);

	memset(&hp, 0, sizeof(hp));
	hp.base_va = (vm_offset_t)arena;
	hp.base_pa = 0xb9a88000ULL; /* real non-64K-aligned base_pa from v58-wave17b/21! */
	hp.size = arena_sz;
	hp.big = bigmap;

	uint64_t pa = 0;
	void *sink = hp_alloc(4096, &pa);
	assert(sink != NULL);

	/* 1. 15 x 512 KiB RDDM crash vector segments (live forever) */
	void *rddm[15];
	for (int i = 0; i < 15; i++) {{
		rddm[i] = hp_alloc(524288, &pa);
		assert(rddm[i] != NULL && (pa & 0xffffULL) == 0);
	}}

	/* 2. MHI BHIe firmware load: 1 probe (freed) + amss20.bin (6,840,384 B = 13x512 KiB + 180,288 B, LIVE per nw_mhi.c:30!) */
	void *probe = hp_alloc(524288, &pa);
	assert(probe != NULL);
	hp_free(probe);
	void *fbc[14];
	for (int i = 0; i < 14; i++) {{
		uint64_t seg_sz = (i < 13) ? 524288ULL : 180288ULL;
		fbc[i] = hp_alloc(seg_sz, &pa);
		assert(fbc[i] != NULL && (pa & 0xffffULL) == 0);
	}}
	assert(hp.bad_frees == 0 && hp.fails == 0);

	/* 3. QMI target memory segments (exact v58-wave21 sizes: 7,405,568 + 4,145,152 + 4,096) */
	void *qmi0 = hp_alloc(7405568, &pa); assert(qmi0 != NULL && (pa & 0xffffULL) == 0);
	void *qmi1 = hp_alloc(4145152, &pa); assert(qmi1 != NULL && (pa & 0xffffULL) == 0);
	void *qmi2 = hp_alloc(4096, &pa);    assert(qmi2 != NULL && (pa & 0xfffULL) == 0);

	/* 4. HAL DP SRNGs (exact v58-wave21 silicon footprint that peaked at 46,539 KiB with 4 KiB SKBs!) */
	static const uint64_t srng_sz[] = {{
		290816, 262151, 2097152, 2097152, 1048583
	}};
	void *srngs[5], *tinys[5];
	for (int i = 0; i < 5; i++) {{
		tinys[i] = hp_alloc(4096, &pa); /* interleaved small rings as on real silicon! */
		assert(tinys[i] != NULL);
		srngs[i] = hp_alloc(srng_sz[i], &pa);
		assert(srngs[i] != NULL && (pa & 0xffffULL) == 0);
	}}

	/* 5. Test mid-heap freed large extent reuse + Wave-8 20 KiB -> 8x2560 B SKB carving */
	void *mid_tmp = hp_alloc(524288, &pa);
	void *pin = hp_alloc(131072, &pa);
	assert(mid_tmp != NULL && pin != NULL);
	hp_free(mid_tmp); /* trapped below pin -> MUST be carved by 2.5 KiB SKBs below! */

	/* 6. 3,550 live RX/TX SKB buffers (exact ath12k_dp_rx.o 2176 + 32 B = 2208 B -> HP_CLASS_SKB2K5 2560 B stride!) */
	void **skbs = calloc(3550, sizeof(void *));
	assert(skbs != NULL);
	for (int i = 0; i < 3550; i++) {{
		skbs[i] = hakios_dada_wifi_skb_dma_alloc(2208, 16, &pa);
		assert(skbs[i] != NULL && (pa & 63ULL) == 0);
	}}

	uint32_t peak_kib = (uint32_t)(hp.peak >> 10);
	uint32_t recl_kib = (uint32_t)(hp.reclaimed_bytes >> 10);
	assert(hp.fails == 0 && hp.bad_frees == 0);
	assert(hp.live >= 3580u);
	assert(peak_kib <= 41500u); /* Even WITH 6.84 MiB amss20.bin LIVE: <=40.5 MiB (vs 46,539 KiB w21 & 63,785 KiB w17b)! */
	assert(recl_kib >= 720u);   /* Proves mid_tmp (512 KiB) + 4K-granularity alignment gaps (>=208 KiB) reclaimed into 2.5 KiB SKBs! */

	/* Cleanup all live allocs and verify zero bad_frees & zero leaks */
	for (int i = 0; i < 3550; i++) hp_free(skbs[i]);
	free(skbs);
	hp_free(pin);
	for (int i = 0; i < 5; i++) {{ hp_free(srngs[i]); hp_free(tinys[i]); }}
	hp_free(qmi0); hp_free(qmi1); hp_free(qmi2);
	for (int i = 0; i < 14; i++) hp_free(fbc[i]);
	for (int i = 0; i < 15; i++) hp_free(rddm[i]);
	hp_free(sink);
	assert(hp.live == 0 && hp.bad_frees == 0 && hp.fails == 0);
	printf("REPLAY_DMA peak=%uKiB (live-fbc vs 46567KiB w21 / 63785KiB w17b) reclaimed=%uKiB\\n", peak_kib, recl_kib);

	free(bigmap);
	free(arena);
}}

static void test_wave10_v58_wave24_dma_replay(void) {{
	/* Exact Wave-10 real-silicon replay (v58-wave24 base_pa=0xb9a88000, unshadowed dp.h:
	 * DP_RXDMA_BUF_RING_SIZE=1024 active data RX SKBs + DP_RXDMA_MON_STATUS_RING_SIZE=128 (256 mon SKBs)
	 * + Wave-9 LOW_512_M DP rings + Wave-10 HP_CLASS_SKB2K + proactive sub-64K gap reclaim):
	 * MUST achieve peak_kib < 39500 KiB (vs 41645 KiB v58-wave24 shadowed / 46567 KiB w21 / 63785 KiB w17b)! */
	const size_t arena_sz = 64u << 20;
	uint8_t *arena = NULL;
	assert(posix_memalign((void **)&arena, 16384, arena_sz) == 0);
	uint8_t *bigmap = calloc(arena_sz >> 12, 1);
	assert(bigmap != NULL);

	memset(&hp, 0, sizeof(hp));
	hp.base_va = (vm_offset_t)arena;
	hp.base_pa = 0xb9a88000ULL;
	hp.size = arena_sz;
	hp.big = bigmap;

	uint64_t pa = 0;
	void *sink = hp_alloc(4096, &pa); assert(sink != NULL);
	void *rddm[15];
	for (int i = 0; i < 15; i++) {{ rddm[i] = hp_alloc(524288, &pa); assert(rddm[i] != NULL); }}
	void *probe = hp_alloc(524288, &pa); assert(probe != NULL);
	hp_free(probe);
	void *fbc[14];
	for (int i = 0; i < 14; i++) {{
		fbc[i] = hp_alloc((i < 13) ? 524288ULL : 180288ULL, &pa);
		assert(fbc[i] != NULL);
	}}
	void *qmi0 = hp_alloc(7405568, &pa); assert(qmi0 != NULL);
	void *qmi1 = hp_alloc(4145152, &pa); assert(qmi1 != NULL);
	void *qmi2 = hp_alloc(4096, &pa);    assert(qmi2 != NULL);
	/* Wave-9 LOW_512_M DP SRNGs (3x 16384 tx_comp = 512 KiB each vs 1 MiB, plus REO/WBM/TCL) */
	static const uint64_t srng_w10[] = {{ 290816, 262151, 1572864, 1572864, 524288 }};
	void *srngs[5], *tinys[5];
	for (int i = 0; i < 5; i++) {{
		tinys[i] = hp_alloc(4096, &pa); assert(tinys[i] != NULL);
		srngs[i] = hp_alloc(srng_w10[i], &pa); assert(srngs[i] != NULL);
	}}
	/* Active data RX ring (1024 x 2208 B -> HP_CLASS_SKB2K5) + Monitor status (2x128 = 256 x 1776 B -> HP_CLASS_SKB2K)
	 * + CE/MHI/WMI small allocs (~600 x 1536 B SKBs + 128 x 256 B rings) */
	void **rx_skbs = calloc(1024, sizeof(void *));
	void **mon_skbs = calloc(256, sizeof(void *));
	void **ce_skbs = calloc(600, sizeof(void *));
	void **sm_rings = calloc(128, sizeof(void *));
	assert(rx_skbs && mon_skbs && ce_skbs && sm_rings);
	for (int i = 0; i < 128; i++) {{ sm_rings[i] = hp_alloc(256, &pa); assert(sm_rings[i] != NULL); }}
	for (int i = 0; i < 600; i++) {{ ce_skbs[i] = hakios_dada_wifi_skb_dma_alloc(1536, 16, &pa); assert(ce_skbs[i] != NULL); }}
	for (int i = 0; i < 1024; i++) {{ rx_skbs[i] = hakios_dada_wifi_skb_dma_alloc(2208, 16, &pa); assert(rx_skbs[i] != NULL); }}
	for (int i = 0; i < 256; i++) {{ mon_skbs[i] = hakios_dada_wifi_skb_dma_alloc(1776, 16, &pa); assert(mon_skbs[i] != NULL); }}

	uint32_t peak_kib = (uint32_t)(hp.peak >> 10);
	uint32_t recl_kib = (uint32_t)(hp.reclaimed_bytes >> 10);
	assert(hp.fails == 0 && hp.bad_frees == 0);
	assert(peak_kib < 39500u); /* Wave-10 hard target: < 39,500 KiB with 1024-entry active RX ring! */
	for (int i = 0; i < 256; i++) hp_free(mon_skbs[i]);
	for (int i = 0; i < 1024; i++) hp_free(rx_skbs[i]);
	for (int i = 0; i < 600; i++) hp_free(ce_skbs[i]);
	for (int i = 0; i < 128; i++) hp_free(sm_rings[i]);
	free(mon_skbs); free(rx_skbs); free(ce_skbs); free(sm_rings);
	for (int i = 0; i < 5; i++) {{ hp_free(srngs[i]); hp_free(tinys[i]); }}
	hp_free(qmi0); hp_free(qmi1); hp_free(qmi2);
	for (int i = 0; i < 14; i++) hp_free(fbc[i]);
	for (int i = 0; i < 15; i++) hp_free(rddm[i]);
	hp_free(sink);
	assert(hp.live == 0 && hp.bad_frees == 0 && hp.fails == 0);
	printf("REPLAY_W10_DMA peak=%uKiB (<39500KiB target; RXDMA=1024 MON=128 SKB2K) reclaimed=%uKiB\\n", peak_kib, recl_kib);

	free(bigmap);
	free(arena);
}}

static void test_wave4_apple80211_console_filter(void) {{
	/* Exact replay of v58-wave17b 151 ioctl console calls (+ 32 scan results + 7 scan_done = 190 lines) */
	unsigned said = 0, nxio = 0, ebusy = 0, down = 0, refused = 0;
	unsigned logged = 0;
	struct {{ bool is_set; int32_t type; int err; unsigned count; }} seq[] = {{
		{{ false, 19,  0, 24 }},       /* wifid gets 19 (POWER) */
		{{ false, 254, 0, 14 }},       /* wifid gets 254 (HW_SUPPORTED_CHANNELS) */
		{{ false, 115, 0, 12 }},       /* wifid gets 115 (POWER_DEBUG_INFO) */
		{{ true,  545, 0, 12 }},       /* wifid sets 545 */
		{{ true,  10,  EBUSY, 11 }},   /* pre-attach SCAN_REQ EBUSY */
		{{ true,  10,  0, 7 }},        /* SCAN_REQ answered (transition) */
		{{ false, 103, ENXIO, 5 }},    /* unjoined CURRENT_NETWORK ENXIO */
		{{ false, 12,  0, 7 }},        /* configd+wifid gets 12 (CARD_CAPABILITIES) */
		{{ true,  483, 0, 3 }},        /* EXTERNAL_POWER_STATE */
		{{ false, 423, 0, 3 }},        /* COUNTRY_BAND_SUPPORT */
		{{ true,  383, EOPNOTSUPP, 3 }}, /* unsupported iOS 26 ioctl (REFUSED) */
		{{ true,  548, 0, 3 }},
		{{ false, 1,   ENXIO, 4 }},    /* configd+wifid gets 1 (SSID) ENXIO */
		{{ false, 2,   ENXIO, 2 }},
		{{ false, 4,   ENXIO, 2 }},
		{{ false, 8,   ENXIO, 1 }},
		{{ false, 9,   ENXIO, 1 }},
		{{ false, 16,  ENXIO, 1 }},
		{{ false, 57,  ENXIO, 1 }},
		{{ false, 15,  0, 2 }},
		{{ false, 51,  0, 2 }},
		{{ true,  485, 0, 2 }},
		{{ true,  560, 0, 1 }},
		{{ false, 106, 0, 1 }},
		{{ false, 207, 0, 1 }},
		{{ true,  564, 0, 1 }},
		{{ true,  470, 0, 1 }},
		{{ false, 5,   0, 1 }},
		{{ false, 13,  0, 1 }},
		{{ false, 14,  0, 1 }},
		{{ false, 17,  0, 1 }},
		{{ true,  473, 0, 1 }},
		{{ true,  512, 0, 1 }},
		{{ true,  582, 0, 1 }},
		{{ false, 96,  0, 1 }},
		{{ false, 97,  EOPNOTSUPP, 1 }},
		{{ true,  25,  0, 1 }},
		{{ true,  51,  0, 1 }},
		{{ false, 70,  0, 1 }},
		{{ true,  20,  0, 1 }},        /* ASSOCIATE (transition) */
		{{ false, 2,   0, 2 }},        /* configd+wifid gets 2 (AUTH_TYPE) */
	}};
	unsigned total_in = 0;
	for (size_t i = 0; i < sizeof(seq) / sizeof(seq[0]); i++) {{
		for (unsigned k = 0; k < seq[i].count; k++) {{
			total_in++;
			if (apple80211_should_log_ioctl(seq[i].is_set, seq[i].type, seq[i].err, false,
			    &said, &nxio, &ebusy, &down, &refused)) {{
				logged++;
			}}
		}}
	}}
	/* Input: 138 ioctls -> Wave-9 logged must be <= 10 (>92% noise reduction!) */
	assert(total_in >= 130u);
	assert(logged <= 10u);
	assert(nxio == 2u && ebusy == 2u && refused == 2u && said == 2u);

	/* Wave-5: 100 more routine SCAN_REQ / SCAN_REQ_MULTIPLE over an 8-hour soak add 0 console lines under !verbose! */
	unsigned extra_logged = 0;
	for (int i = 0; i < 100; i++) {{
		if (apple80211_should_log_ioctl(true, (i & 1) ? 86 : 10, 0, false,
		    &said, &nxio, &ebusy, &down, &refused)) {{
			extra_logged++;
		}}
	}}
	assert(extra_logged == 0u);
	/* Verbose restores scan logging */
	assert(apple80211_should_log_ioctl(true, 10, 0, true, &said, &nxio, &ebusy, &down, &refused) == true);

	/* State-machine transitions & unexpected errors MUST ALWAYS log even after routine caps! */
	assert(apple80211_should_log_ioctl(true, 19, 0, false, &said, &nxio, &ebusy, &down, &refused) == true);
	assert(apple80211_should_log_ioctl(true, 20, 0, false, &said, &nxio, &ebusy, &down, &refused) == true);
	assert(apple80211_should_log_ioctl(true, 22, 0, false, &said, &nxio, &ebusy, &down, &refused) == true);
	assert(apple80211_should_log_ioctl(false, 29, 0, false, &said, &nxio, &ebusy, &down, &refused) == true);
	assert(apple80211_should_log_ioctl(false, 12, EFAULT, false, &said, &nxio, &ebusy, &down, &refused) == true);
	assert(apple80211_should_log_ioctl(true, 20, ETIMEDOUT, false, &said, &nxio, &ebusy, &down, &refused) == true);
	/* Routine configd gets 12/19 suppressed under !verbose, restored under verbose=true */
	assert(apple80211_should_log_ioctl(false, 12, 0, false, &said, &nxio, &ebusy, &down, &refused) == false);
	assert(apple80211_should_log_ioctl(false, 19, 0, false, &said, &nxio, &ebusy, &down, &refused) == false);
	assert(apple80211_should_log_ioctl(false, 12, 0, true, &said, &nxio, &ebusy, &down, &refused) == true);

	/* Wave-5 dark-screen LQM broadcast gate */
	assert(apple80211_should_post_lqm(false, true, 5000000000ULL, 0ULL) == false);   /* dark suppresses 1 Hz poll LQM */
	assert(apple80211_should_post_lqm(true, true, 5000000000ULL, 4900000000ULL) == true); /* force=true always posts */
	assert(apple80211_should_post_lqm(false, false, 1000000000ULL, 0ULL) == true);  /* bright first post */
	assert(apple80211_should_post_lqm(false, false, 1500000000ULL, 1000000000ULL) == false); /* <1 s throttled */
	assert(apple80211_should_post_lqm(false, false, 2000000000ULL, 1000000000ULL) == true);  /* >=1 s allowed */
	assert(apple80211_should_post_lqm(false, false, 500000000ULL, 1000000000ULL) == false);  /* clock-backwards safe */

	/* Wave-6 2.4 / 5 / 6 GHz channel number & band flag helper (fixes 6 GHz bogus ch 227 + CHANNEL_5GHZ) */
	assert(apple80211_channel_number(2412u) == 1u && apple80211_channel_band_flag(2412u) == CHANNEL_2GHZ);
	assert(apple80211_channel_number(2437u) == 6u && apple80211_channel_band_flag(2437u) == CHANNEL_2GHZ);
	assert(apple80211_channel_number(2484u) == 14u && apple80211_channel_band_flag(2484u) == CHANNEL_2GHZ);
	assert(apple80211_channel_number(5180u) == 36u && apple80211_channel_band_flag(5180u) == CHANNEL_5GHZ);
	assert(apple80211_channel_number(5745u) == 149u && apple80211_channel_band_flag(5745u) == CHANNEL_5GHZ);
	assert(apple80211_channel_number(5825u) == 165u && apple80211_channel_band_flag(5825u) == CHANNEL_5GHZ);
	assert(apple80211_channel_number(5935u) == 2u && apple80211_channel_band_flag(5935u) == CHANNEL_6GHZ);
	assert(apple80211_channel_number(5955u) == 1u && apple80211_channel_band_flag(5955u) == CHANNEL_6GHZ);
	assert(apple80211_channel_number(6135u) == 37u && apple80211_channel_band_flag(6135u) == CHANNEL_6GHZ);
	assert(apple80211_channel_number(6175u) == 45u && apple80211_channel_band_flag(6175u) == CHANNEL_6GHZ);
	assert(apple80211_channel_number(7115u) == 233u && apple80211_channel_band_flag(7115u) == CHANNEL_6GHZ);
	assert(apple80211_channel_number(0u) == 0u && apple80211_channel_number(2400u) == 0u && apple80211_channel_number(4900u) == 0u);

	/* Wave-7 Apple80211 monotonic connection epoch (GET 563 CONNECTION_ID) */
	assert(apple80211_next_connection_id(0u, 1) == 1u);
	assert(apple80211_next_connection_id(1u, 1) == 2u);
	assert(apple80211_next_connection_id(2u, 0) == 2u);
	assert(apple80211_next_connection_id(2u, 104) == 2u);
	assert(apple80211_next_connection_id(UINT32_MAX, 1) == 1u);
}}

static void test_pcie_dma_burst_helpers(void) {{
	/* 1. wifi_dma_range_valid */
	uint64_t off = 999;
	assert(wifi_dma_range_valid(0x10000ULL, 0x100000ULL, 0x10000ULL, 4096ULL, &off) && off == 0ULL);
	assert(wifi_dma_range_valid(0x10000ULL, 0x100000ULL, 0x10f000ULL, 4096ULL, &off) && off == 0xff000ULL);
	assert(!wifi_dma_range_valid(0x10000ULL, 0x100000ULL, 0x10f000ULL, 4097ULL, &off));
	assert(!wifi_dma_range_valid(0x10000ULL, 0x100000ULL, 0x0ffffULL, 16ULL, &off));
	assert(!wifi_dma_range_valid(0ULL, 0x100000ULL, 0x10000ULL, 16ULL, &off));
	assert(!wifi_dma_range_valid(0x10000ULL, 0x100000ULL, 0x10000ULL, UINT64_MAX, &off));

	/* 2. wifi_cfg_offset_valid */
	uint32_t real = 0;
	assert(wifi_cfg_offset_valid(0x04u, 2, 0x70u, &real) && real == 0x04u);
	assert(wifi_cfg_offset_valid(0x80000008u, 2, 0x70u, &real) && real == 0x78u);
	assert(!wifi_cfg_offset_valid(0x80000008u, 2, 0u, &real));     /* missing pcie_cap rejected */
	assert(!wifi_cfg_offset_valid(0x04u, 0, 0x70u, &real));        /* size 0 rejected */
	assert(!wifi_cfg_offset_valid(0x04u, 3, 0x70u, &real));        /* size 3 rejected */
	assert(!wifi_cfg_offset_valid(0x04u, 8, 0x70u, &real));        /* size 8 rejected */
	assert(!wifi_cfg_offset_valid(0x03u, 2, 0x70u, &real));        /* crosses dword boundary */
	assert(!wifi_cfg_offset_valid(0x0ffeu, 4, 0x70u, &real));      /* past 0x1000 */
	assert(wifi_cfg_offset_valid(0x0ffcu, 4, 0x70u, &real) && real == 0x0ffcu);

	/* 3. wifi_pcie_aspm_link_ready & wifi_l1ss_ltr_valid */
	assert(wifi_pcie_aspm_link_ready(0x110e17cbu, 1u << 4, 0x00000c00u, 0x00000c00u));
	assert(!wifi_pcie_aspm_link_ready(0xffffffffu, 1u << 4, 0x00000c00u, 0x00000c00u));
	assert(!wifi_pcie_aspm_link_ready(0x110e1234u, 1u << 4, 0x00000c00u, 0x00000c00u));
	assert(!wifi_pcie_aspm_link_ready(0x110e17cbu, 0u, 0x00000c00u, 0x00000c00u));
	assert(!wifi_pcie_aspm_link_ready(0x110e17cbu, 1u << 4, 0x00000400u, 0x00000c00u)); /* RP no L1 */
	assert(!wifi_pcie_aspm_link_ready(0x110e17cbu, 1u << 4, 0x00000c00u, 0x00000400u)); /* EP no L1 */

	assert(wifi_l1ss_ltr_valid(0x40960000u));  /* NX789J scale=2 val=0x96 */
	assert(wifi_l1ss_ltr_valid(0x40df0000u));  /* dada scale=2 val=0xdf */
	assert(!wifi_l1ss_ltr_valid(0x00000000u)); /* zero val panics WCN7860 FW */
	assert(!wifi_l1ss_ltr_valid(0x40000000u)); /* scale=2 val=0 rejected */
	assert(!wifi_l1ss_ltr_valid(0xc0960000u)); /* reserved scale=6 rejected */
	assert(!wifi_l1ss_ltr_valid(0xe0960000u)); /* reserved scale=7 rejected */

	/* 4. wifi_burst_yield_us & wifi_status_log_interval */
	for (uint32_t b = 0; b < WIFI_BURST_YIELD_STEPS; b++) {{
		assert(wifi_burst_yield_us(b, false) == 0u);
		assert(wifi_burst_yield_us(b, true) == 0u);
	}}
	assert(wifi_burst_yield_us(WIFI_BURST_YIELD_STEPS, false) == WIFI_BURST_YIELD_BRIGHT_US);
	assert(wifi_burst_yield_us(WIFI_BURST_YIELD_STEPS, true) == WIFI_BURST_YIELD_DARK_US);
	assert(wifi_status_log_interval(6u, 0) == 1500u);
	assert(wifi_status_log_interval(8u, -5) == 1500u);
	assert(wifi_status_log_interval(8u, 0) == 7500u);

	/* 5. Wave-2 handshake (stage 7) & dark->bright first-packet wake cap */
	uint32_t lw = 999u;
	bool capped = false;
	assert(wifi_wave2_sleep_cap_us(400000u, 100000u, false, 7u, false, &lw, &capped) == 2000u);
	assert(lw == 0u && capped == true);
	assert(wifi_wave2_sleep_cap_us(40000u, 8000u, false, 7u, false, &lw, &capped) == 2000u);
	assert(lw == 0u && capped == true);
	assert(wifi_wave2_sleep_cap_us(150u, 0u, false, 7u, false, &lw, &capped) == 150u);
	assert(lw == 0u && capped == false);
	assert(wifi_wave2_sleep_cap_us(80000u, 20000u, false, 8u, true, &lw, &capped) == 500u);
	assert(lw == 0u && capped == true);
	assert(wifi_wave2_sleep_cap_us(80000u, 20000u, false, 8u, false, &lw, &capped) == 80000u);
	assert(lw == 20000u && capped == false);
	assert(wifi_wave2_sleep_cap_us(400000u, 100000u, false, 6u, false, &lw, &capped) == 400000u);
	assert(lw == 100000u && capped == false);
	assert(wifi_wave2_sleep_cap_us(10000u, 0u, true, 7u, true, &lw, &capped) == 10000u);
	assert(lw == 0u && capped == false);

	/* 5b. Wave-3 cold-boot wait, post-join RA holdover & COM6 UART chatter filter */
	assert(wifi_coldboot_floor_ms(true, true) == 6000u);
	assert(wifi_coldboot_floor_ms(true, false) == 12000u);
	assert(wifi_coldboot_floor_ms(false, true) == 20000u);
	assert(wifi_coldboot_floor_ms(false, false) == 20000u);
	assert(wifi_coldboot_mpss_settle_ms(true, 1) == 700u);
	assert(wifi_coldboot_mpss_settle_ms(true, 0) == 0u);
	assert(wifi_coldboot_mpss_settle_ms(true, -1) == 0u);
	assert(wifi_coldboot_mpss_settle_ms(false, 1) == 0u);

	/* Bright stage 8 within 5s -> capped to <=2ms, leeway=0 */
	assert(wifi_wave3_postjoin_cap_us(16000u, 4000u, false, 8u, false, 14999ULL, 10000ULL, &lw, &capped) == 2000u);
	assert(lw == 0u && capped == true);
	/* At exact 5s boundary -> untouched (zero steady-state bright idle regression) */
	assert(wifi_wave3_postjoin_cap_us(16000u, 4000u, false, 8u, false, 15000ULL, 10000ULL, &lw, &capped) == 16000u);
	assert(lw == 4000u && capped == false);
	/* Dark standby within 5s -> strictly untouched (zero dark wakeup regression) */
	assert(wifi_wave3_postjoin_cap_us(80000u, 20000u, false, 8u, true, 11000ULL, 10000ULL, &lw, &capped) == 80000u);
	assert(lw == 20000u && capped == false);
	/* Custom poll_us or underflowed clock or pre-stage-8 -> untouched */
	assert(wifi_wave3_postjoin_cap_us(16000u, 4000u, true, 8u, false, 11000ULL, 10000ULL, &lw, &capped) == 16000u);
	assert(wifi_wave3_postjoin_cap_us(16000u, 4000u, false, 8u, false, 9999ULL, 10000ULL, &lw, &capped) == 16000u);
	assert(wifi_wave3_postjoin_cap_us(16000u, 4000u, false, 6u, false, 11000ULL, 10000ULL, &lw, &capped) == 16000u);

	/* Wave-3 cold-boot COM6 UART chatter suppression (!verbose filtered, verbose=1 restored, critical preserved) */
	assert(wifi_log_is_chatter("tx_big #12 len=1450 tcl=0", false) == true);
	assert(wifi_log_is_chatter("tx_big #12 len=1450 tcl=0", true) == false);
	assert(wifi_log_is_chatter("ath12k_dp_tx_htt_srng_setup ring_type 0", false) == true);
	assert(wifi_log_is_chatter("ring_id: 4 ring_type: 1", false) == true);
	assert(wifi_log_is_chatter("wifi: frame type=0x40 len=58", false) == true);
	assert(wifi_log_is_chatter("wifi: beacon rssi=-52", false) == true);
	assert(wifi_log_is_chatter("processing regulatory ext event", false) == true);
	assert(wifi_log_is_chatter("6g Regular client: start 5955", false) == true);
	assert(wifi_log_is_chatter("hw_mode_cfg 1 num_phys 2", false) == true);
	/* Wave-4 additional cold-boot chatter filters */
	assert(wifi_log_is_chatter("", false) == true);
	assert(wifi_log_is_chatter("irq:3 group:2", false) == true);
	assert(wifi_log_is_chatter("irq:3 group:2", true) == false);
	assert(wifi_log_is_chatter("1. (2402 - 2482 @ 40) (0, 20) (0 ms) (FLAGS 0) (0, 0)", false) == true);
	assert(wifi_log_is_chatter("Unknown eventid: 0x9001", false) == true);
	assert(wifi_log_is_chatter("devmem [0] start 0x100 size 4096", false) == true);
	assert(wifi_log_is_chatter("WMI vdev 0 set FILS discovery interval to 20 TU", false) == true);
	assert(wifi_log_is_chatter("qmi req mem_seg[0] 0x100 7405568 1", false) == true);
	/* Critical lines MUST NEVER be filtered */
	assert(wifi_log_is_chatter("ol cpr: VDDD_WLCX_0P9 wake 920 sleep 0", false) == false);
	assert(wifi_log_is_chatter("MHI_CB_EE_RDDM", false) == false);
	assert(wifi_log_is_chatter("wifi: connected", false) == false);
	assert(wifi_log_is_chatter("wifi: handshake complete", false) == false);
	assert(wifi_log_is_chatter("wifi: keys installed", false) == false);
	assert(wifi_log_is_chatter("wifi: RX ADDBA tid=0 ssn=1 win=64", false) == false);
	assert(wifi_log_is_chatter("wifi: RX DELBA tid=0 reason=39", false) == false);
	assert(wifi_log_is_chatter("wifi: scan starts on 41 channels", false) == false);
	assert(wifi_log_is_chatter("wifi: scan 1 finished, 14 networks", false) == false);
	assert(wifi_log_is_chatter("quiet-diag: mhi ee 2", false) == false);
	assert(wifi_log_is_chatter("stuck: wmi credits 0", false) == false);

	/* 5c. Wave-5 dark multicast noise quiet-preservation helper */
	bool sup = false;
	assert(wifi_wave5_next_quiet_on_moved(42u, true, 8u, 100ULL, 100ULL, 5ULL, 6ULL, &sup) == 42u && sup);
	assert(wifi_wave5_next_quiet_on_moved(42u, true, 8u, 100ULL, 101ULL, 5ULL, 6ULL, &sup) == 0u && !sup);
	assert(wifi_wave5_next_quiet_on_moved(42u, false, 8u, 100ULL, 100ULL, 5ULL, 6ULL, &sup) == 0u && !sup);
	assert(wifi_wave5_next_quiet_on_moved(42u, true, 7u, 100ULL, 100ULL, 5ULL, 6ULL, &sup) == 0u && !sup);
	assert(wifi_wave5_next_quiet_on_moved(42u, true, 8u, 100ULL, 100ULL, 5ULL, 5ULL, &sup) == 0u && !sup);

	/* 5d. Wave-6 bright-only dark-wake 1.5s first-packet, ARP/NDP 250ms & weak-signal active burst cap */
	assert(wifi_wave6_wake_and_weak_cap_us(16000u, 4000u, false, 8u, false, 200u, 11499ULL, 10000ULL, false, false, &lw, &capped) == 2000u && lw == 0u && capped);
	assert(wifi_wave6_wake_and_weak_cap_us(16000u, 4000u, false, 8u, false, 200u, 11500ULL, 10000ULL, false, false, &lw, &capped) == 16000u && lw == 4000u && !capped);
	assert(wifi_wave6_wake_and_weak_cap_us(16000u, 4000u, false, 8u, false, 200u, 20000ULL, 0ULL, true, false, &lw, &capped) == 2000u && lw == 0u && capped);
	assert(wifi_wave6_wake_and_weak_cap_us(16000u, 4000u, false, 8u, false, 119u, 20000ULL, 0ULL, false, true, &lw, &capped) == 2000u && lw == 0u && capped);
	assert(wifi_wave6_wake_and_weak_cap_us(16000u, 4000u, false, 8u, false, 120u, 20000ULL, 0ULL, false, true, &lw, &capped) == 16000u && lw == 4000u && !capped);
	assert(wifi_wave6_wake_and_weak_cap_us(80000u, 20000u, false, 8u, true, 10u, 10500ULL, 10000ULL, true, true, &lw, &capped) == 80000u && lw == 20000u && !capped);
	assert(wifi_wave6_wake_and_weak_cap_us(16000u, 4000u, true, 8u, false, 10u, 10500ULL, 10000ULL, true, true, &lw, &capped) == 16000u && lw == 4000u && !capped);
	assert(wifi_wave6_wake_and_weak_cap_us(16000u, 4000u, false, 7u, false, 10u, 10500ULL, 10000ULL, true, true, &lw, &capped) == 16000u && lw == 4000u && !capped);
	assert(wifi_wave6_wake_and_weak_cap_us(1000u, 0u, false, 8u, false, 10u, 10500ULL, 10000ULL, true, true, &lw, &capped) == 1000u && lw == 0u && !capped);

	/* Wave-6 weak-signal active-traffic assoc_scan wildcard cooldown (20s -> 45s) */
	uint32_t sc_ms = 0u;
	assert(wlan_scan_should_coalesce_ex(NW_STA_UP, 4, false, true, false, 180000u, false, true, false, 60000ULL, 10000ULL, 35000ULL, &sc_ms) == false); /* 25s normal -> allowed */
	assert(wlan_scan_should_coalesce_ex(NW_STA_UP, 4, false, true, false, 180000u, false, true, true,  60000ULL, 10000ULL, 35000ULL, &sc_ms) == true && sc_ms == 40u); /* 25s weak active -> deferred */
	assert(wlan_scan_should_coalesce_ex(NW_STA_UP, 4, false, true, false, 180000u, false, true, true,  80000ULL, 10000ULL, 35000ULL, &sc_ms) == false); /* 45s weak active -> allowed */
	assert(wlan_scan_should_coalesce_ex(NW_STA_UP, 4, true,  true, false, 180000u, false, true, true,  60000ULL, 10000ULL, 35000ULL, &sc_ms) == false); /* named probe -> allowed */

	/* Wave-56: per-channel air-scan cooldown & coalesced pacing */
	{{
		struct wlan_air_scan_cache ac;
		uint16_t ch5[2] = {{ 5180u, 5200u }};
		uint16_t ch2[2] = {{ 2412u, 2437u }};
		uint16_t ch_mix[2] = {{ 5180u, 2462u }};
		wlan_air_scan_reset(&ac);
		assert(!wlan_air_scan_all_recent(&ac, NULL, 0u, 10000ULL, 20000u));
		assert(!wlan_air_scan_all_recent(&ac, ch5, 2u, 10000ULL, 20000u));
		/* Mark 5 GHz subset -> 5 GHz recent for 20 s, 2.4 GHz NOT recent! */
		wlan_air_scan_mark(&ac, ch5, 2u, 10000ULL);
		assert(wlan_air_scan_all_recent(&ac, ch5, 2u, 25000ULL, 20000u));
		assert(!wlan_air_scan_all_recent(&ac, ch2, 2u, 25000ULL, 20000u));
		assert(!wlan_air_scan_all_recent(&ac, ch_mix, 2u, 25000ULL, 20000u));
		assert(!wlan_air_scan_all_recent(&ac, NULL, 0u, 25000ULL, 20000u));
		assert(!wlan_air_scan_all_recent(&ac, ch5, 2u, 30000ULL, 20000u)); /* expired at +20 s */
		/* Full-band mark covers all channels + wildcard for 20 s */
		wlan_air_scan_mark(&ac, NULL, 0u, 40000ULL);
		assert(wlan_air_scan_all_recent(&ac, NULL, 0u, 59999ULL, 20000u));
		assert(wlan_air_scan_all_recent(&ac, ch2, 2u, 59999ULL, 20000u));
		assert(!wlan_air_scan_all_recent(&ac, NULL, 0u, 60000ULL, 20000u));
		/* Reset clears all timestamps immediately */
		wlan_air_scan_mark(&ac, NULL, 0u, 70000ULL);
		wlan_air_scan_reset(&ac);
		assert(!wlan_air_scan_all_recent(&ac, NULL, 0u, 70001ULL, 20000u));
		/* Coalesced pacing: bright associated wildcard -> 1500 ms (eliminates Settings 40x/min spin), named/dark/unjoined -> base */
		assert(wlan_coalesced_pace_ms(NW_STA_UP, false, false, 40u) == 1500u);
		assert(wlan_coalesced_pace_ms(NW_STA_UP, false, true,  40u) == 40u);
		assert(wlan_coalesced_pace_ms(NW_STA_UP, true,  false, 40u) == 40u);
		assert(wlan_coalesced_pace_ms(NW_STA_IDLE, false, false, 40u) == 40u);
		assert(wlan_coalesced_pace_ms(NW_STA_UP, false, false, 2000u) == 2000u);

		/* Wave-56b: DHCPv4 ACK fast-settle (200 ms after DHCPACK) & 15 s fallback when no DHCPACK */
		assert(!wlan_post_assoc_settled(10500ULL, 10000ULL, 0ULL));
		assert(wlan_post_assoc_settled(25000ULL, 10000ULL, 0ULL));
		assert(!wlan_post_assoc_settled(10299ULL, 10000ULL, 10100ULL));
		assert(wlan_post_assoc_settled(10300ULL, 10000ULL, 10100ULL));
		assert(!wlan_post_assoc_settled(10500ULL, 10000ULL, 9999ULL)); /* stale pre-assoc ACK ignored */
		assert(!wlan_scan_should_coalesce_w56(NW_STA_UP, 0, false, true, false, 180000u, false, true, false, 2000ULL, 1000ULL, 1200ULL, 0ULL, &sc_ms));
		assert(wlan_scan_should_coalesce_w56(NW_STA_UP, 0, false, true, false, 180000u, false, true, false, 1350ULL, 1000ULL, 1200ULL, 0ULL, &sc_ms));
		assert(wlan_scan_should_coalesce_w56(NW_STA_UP, 4, false, true, false, 180000u, false, true, false, 2000ULL, 1000ULL, 1200ULL, 1900ULL, &sc_ms));
		assert(!wlan_scan_should_coalesce_w56(NW_STA_UP, 4, false, true, false, 180000u, false, true, false, 25000ULL, 24000ULL, 24200ULL, 1000ULL, &sc_ms));
	}}

	/* 5e. Wave-7 PCIe hot-reset/link-up guard, effective-stage normalizer & hotspot-switch stage8 holdover */
	assert(wifi_pcie_link_up_for_cfg(1u << 4) == true);
	assert(wifi_pcie_link_up_for_cfg(0u) == false);
	assert(wifi_pcie_hot_rst_ready(0x11u, 1u << 4, 0x110e17cbu) == true);
	assert(wifi_pcie_hot_rst_ready(0x11u, 1u << 4, 0xffffffffu) == false);
	assert(wifi_pcie_hot_rst_ready(0x11u, 1u << 4, 0x110e1234u) == false);
	assert(wifi_pcie_hot_rst_ready(0x14u, 1u << 4, 0x110e17cbu) == false);
	assert(wifi_pcie_hot_rst_ready(0x11u, 0u, 0x110e17cbu) == false);

	assert(wifi_effective_stage(3u, 6u) == 3u);
	assert(wifi_effective_stage(8u, 0u) == 8u);
	assert(wifi_effective_stage(8u, 1u) == 6u);
	assert(wifi_effective_stage(7u, 1u) == 6u);
	assert(wifi_effective_stage(6u, 6u) == 8u);
	assert(wifi_effective_stage(5u, 6u) == 8u);
	assert(wifi_effective_stage(6u, 3u) == 7u);
	assert(wifi_effective_stage(6u, 4u) == 7u);
	assert(wifi_effective_stage(6u, 5u) == 7u);
	assert(wifi_effective_stage(6u, 2u) == 5u);

	assert(wifi_stage8_hold_start_ms(10000ULL, 6u, 8u, 2u, 2u, 15000ULL) == 0ULL);
	assert(wifi_stage8_hold_start_ms(0ULL, 8u, 7u, 1u, 0u, 10000ULL) == 10000ULL);
	assert(wifi_stage8_hold_start_ms(10000ULL, 8u, 8u, 1u, 1u, 12000ULL) == 10000ULL);
	assert(wifi_stage8_hold_start_ms(10000ULL, 8u, 8u, 2u, 1u, 25000ULL) == 25000ULL);

	/* 5f. Wave-8 cold-boot fast poll, link delays, stage-log filter & WMI hex-dump chatter */
	uint32_t wlo = 0u, whi = 0u, wperst = 0u;
	wifi_coldboot_link_delays_ms(true, &wlo, &whi, &wperst);
	assert(wlo == 80u && whi == 80u && wperst == 25u);
	assert(whi + wperst >= 100u); /* T_PVPERL >= 105 ms (plus ~20 ms PHY init) > 100 ms PCIe 5.0 spec */
	wifi_coldboot_link_delays_ms(false, &wlo, &whi, &wperst);
	assert(wlo == 150u && whi == 100u && wperst == 100u);

	assert(wifi_wave8_coldboot_cap_us(2000u, 500u, false, 3u, false, &lw, &capped) == 500u && lw == 0u && capped);
	assert(wifi_wave8_coldboot_cap_us(2000u, 500u, false, 5u, false, &lw, &capped) == 500u && lw == 0u && capped);
	assert(wifi_wave8_coldboot_cap_us(2000u, 500u, false, 6u, false, &lw, &capped) == 2000u && lw == 500u && !capped);
	assert(wifi_wave8_coldboot_cap_us(2000u, 500u, false, 3u, true,  &lw, &capped) == 2000u && lw == 500u && !capped);
	assert(wifi_wave8_coldboot_cap_us(2000u, 500u, true,  3u, false, &lw, &capped) == 2000u && lw == 500u && !capped);
	assert(wifi_wave8_coldboot_cap_us(300u,  0u,   false, 3u, false, &lw, &capped) == 300u  && lw == 0u   && !capped);

	assert(wifi_should_log_stage(2u, 0u, 0u, 0u, 0, 0, 0u, 1500u, false) == false);
	assert(wifi_should_log_stage(5u, 2u, 0u, 0u, 0, 0, 0u, 1500u, false) == false);
	assert(wifi_should_log_stage(6u, 5u, 1u, 0u, 0, 0, 0u, 1500u, false) == true);
	assert(wifi_should_log_stage(7u, 6u, 1u, 1u, 0, 0, 0u, 1500u, false) == false);
	assert(wifi_should_log_stage(8u, 7u, 1u, 1u, 0, 0, 0u, 7500u, false) == true);
	assert(wifi_should_log_stage(8u, 8u, 2u, 1u, 0, 0, 0u, 7500u, false) == false);
	assert(wifi_should_log_stage(2u, 0u, 0u, 0u, 0, 0, 0u, 1500u, true)  == true);
	assert(wifi_should_log_stage(8u, 8u, 2u, 1u, 0, 0, 0u, 7500u, true)  == true);
	assert(wifi_should_log_stage(5u, 5u, 0u, 0u, -5, 0, 0u, 1500u, false) == true);
	assert(wifi_should_log_stage(8u, 8u, 1u, 1u, 0, 0, 7499u, 7500u, false) == true);

	assert(wifi_log_is_chatter("0000: 10 00 00 00 01 00 00 00", false) == true);
	assert(wifi_log_is_chatter("0000: 10 00 00 00 01 00 00 00", true)  == false);
	assert(wifi_log_is_chatter("boot htc service WMI", false) == true);
	assert(wifi_log_is_chatter("qmi mem seg 0: 0x0 7405568", false) == true);
	assert(wifi_log_is_chatter("qmi BDF download 100%", false) == true);
	assert(wifi_log_is_chatter("mlo hw_link_id 0", false) == true);
	assert(wifi_log_is_chatter("WMI no.of chan = 41", false) == true);
	assert(wifi_log_is_chatter("mac ht peer 0", false) == true);
	assert(wifi_log_is_chatter("vdev install key ev 0", false) == true);
	assert(wifi_log_is_chatter("BHIe programming for RDDM", false) == false);

	/* 5g. Wave-9 weak_holds rising-edge (weak_sig=0 -> 0 holds!), dark_wake clear on moved, & COM6 ath12k noise filter */
	bool wh_active = false;
	unsigned wh_cnt = 0u;
	for (int tick = 0; tick < 10000; tick++) {{
		/* 10,000 ticks of bright DNS/ARP/dark-wake cap with weak_sig=false (rssi=-66) MUST yield weak_holds == 0! */
		if (wifi_wave9_should_count_weak_hold(true, false, wh_active, &wh_active)) {{
			wh_cnt++;
		}}
	}}
	assert(wh_cnt == 0u && wh_active == false);
	/* Genuine weak_sig=true burst held for 50 consecutive 2ms ticks -> counts EXACTLY 1 rising-edge episode! */
	for (int tick = 0; tick < 50; tick++) {{
		if (wifi_wave9_should_count_weak_hold(true, true, wh_active, &wh_active)) {{
			wh_cnt++;
		}}
	}}
	assert(wh_cnt == 1u && wh_active == true);
	/* Traffic arrives / cap ends -> resets active, next weak episode counts +1 */
	assert(wifi_wave9_should_count_weak_hold(false, true, wh_active, &wh_active) == false && wh_active == false);
	assert(wifi_wave9_should_count_weak_hold(true, true, wh_active, &wh_active) == true && wh_active == true);
	wh_cnt++;
	assert(wh_cnt == 2u);

	assert(wifi_wave9_dark_wake_after_moved(10000ULL, false, 0) == 10000ULL);
	assert(wifi_wave9_dark_wake_after_moved(10000ULL, false, 1) == 0ULL);
	assert(wifi_wave9_dark_wake_after_moved(10000ULL, true,  0) == 0ULL);

	/* Wave-9 whitespace-only blank lines & routine cold-boot/assoc echoes suppressed under !verbose, restored under verbose=1 */
	assert(wifi_log_is_chatter("   \t ", false) == true);
	assert(wifi_log_is_chatter("cookie:0x0", false) == true);
	assert(wifi_log_is_chatter("WLAON_WARM_SW_ENTRY 0x0", false) == true);
	assert(wifi_log_is_chatter("mhi: boot 1 contexts programmed before the image: 0", false) == true);
	assert(wifi_log_is_chatter("CC: US 5 GHz reg rules number 6 from fw", false) == true);
	assert(wifi_log_is_chatter("mac vdev 0 start center_freq 5180", false) == true);
	assert(wifi_log_is_chatter("wifi: handshake message 2 sent", false) == true);
	assert(wifi_log_is_chatter("wifi: STA power save enabled (timeout 200 ms)", false) == true);
	assert(wifi_log_is_chatter("cookie:0x0", true) == false);
	assert(wifi_log_is_chatter("wifi: handshake message 2 sent", true) == false);
	/* Critical Wave-9 milestones & GTK/PTK rekey logs MUST NEVER be filtered */
	assert(wifi_log_is_chatter("Wi-Fi 7 Hardware name: qcc2072 hw1.0", false) == false);
	assert(wifi_log_is_chatter("mhi notify status reason MHI_CB_EE_MISSION_MODE", false) == false);
	assert(wifi_log_is_chatter("qmi firmware ready", false) == false);
	assert(wifi_log_is_chatter("wifi: group key updated (idx=2)", false) == false);
	assert(wifi_log_is_chatter("wifi: pairwise key updated", false) == false);
	assert(wifi_log_is_chatter("wifi: access point ended the connection: reason 16", false) == false);
	/* Wave-10: leading-newline multi-line regulatory header echoes ("\\nCountry US, CFG Regdomain ...") suppressed under !verbose */
	assert(wifi_log_is_chatter("\\nCountry US, CFG Regdomain FCC FW Regdomain 1, num_reg_rules 7", false) == true);
	assert(wifi_log_is_chatter("\\nCountry US, CFG Regdomain FCC FW Regdomain 1, num_reg_rules 7", true)  == false);

	/* 5h. Wave-10 redwood_net console noise gate (80x wifid ioctl & minute stats suppressed under !verbose, restored on drops/verbose) */
	assert(redwood_net_should_log_ioctl(true,  false, 0u)  == false);
	assert(redwood_net_should_log_ioctl(true,  false, 79u) == false);
	assert(redwood_net_should_log_ioctl(true,  true,  0u)  == true);
	assert(redwood_net_should_log_ioctl(true,  true,  79u) == true);
	assert(redwood_net_should_log_ioctl(true,  true,  80u) == false);
	assert(redwood_net_should_log_ioctl(false, true,  0u)  == false);
	assert(redwood_net_should_log_periodic_stats(false, 500ULL, 500ULL, 0ULL, 0ULL) == false);
	assert(redwood_net_should_log_periodic_stats(false, 600ULL, 500ULL, 0ULL, 0ULL) == false);
	assert(redwood_net_should_log_periodic_stats(false, 601ULL, 500ULL, 1ULL, 0ULL) == true);
	assert(redwood_net_should_log_periodic_stats(true,  600ULL, 500ULL, 0ULL, 0ULL) == true);
	assert(redwood_net_should_log_periodic_stats(true,  500ULL, 500ULL, 0ULL, 0ULL) == false);

	/* 6. 20,000-iter randomized fuzz over L1SS + cfg + DMA + Wave-2/3/5/6/7/8 cadence & stage helpers */
	for (int i = 0; i < 20000; i++) {{
		uint32_t raw = (uint32_t)next_u64();
		int sz = (int)(next_u64() % 10ULL) - 1;
		uint16_t cap = (uint16_t)(next_u64() & 0xffu);
		uint32_t r = 0;
		if (wifi_cfg_offset_valid(raw, sz, cap, &r)) {{
			assert(sz == 1 || sz == 2 || sz == 4);
			assert(r + (uint32_t)sz <= 0x1000u);
			assert(((r & 3u) + (uint32_t)sz) <= 4u);
		}}
		uint64_t base = 0x100000ULL + (next_u64() & 0xffff000ULL);
		uint64_t hsz = (next_u64() & 0x3ffffffULL);
		uint64_t ptr = base - 64 + (next_u64() & 0x4ffffffULL);
		uint64_t len = (next_u64() & 0xfffffULL);
		uint64_t doff = 0;
		if (wifi_dma_range_valid(base, hsz, ptr, len, &doff)) {{
			assert(ptr >= base && doff == ptr - base);
			assert(doff < hsz && len <= hsz - doff);
		}}
		uint32_t slp = (uint32_t)(next_u64() % 500000ULL);
		uint32_t ilw = (uint32_t)(next_u64() % 100000ULL);
		uint32_t stg = (uint32_t)(next_u64() % 10ULL);
		bool pc = (next_u64() & 1u) != 0;
		bool dw = (next_u64() & 1u) != 0;
		bool dk = (next_u64() & 1u) != 0;
		uint32_t olw = 0;
		bool ocap = false;
		uint32_t cres = wifi_wave2_sleep_cap_us(slp, ilw, pc, stg, dw, &olw, &ocap);
		assert(cres <= slp && olw <= ilw);
		if (!pc && dw) assert(cres <= 500u);
		if (!pc && stg == 7u) assert(cres <= 2000u);

		uint64_t s8 = 10000ULL;
		uint64_t now = 9000ULL + (next_u64() % 9000ULL);
		uint32_t pj_lw = 0;
		bool pj_cap = false;
		uint32_t pj = wifi_wave3_postjoin_cap_us(cres, olw, pc, stg, dk, now, s8, &pj_lw, &pj_cap);
		assert(pj <= cres && pj_lw <= olw);
		if (dk || pc) assert(pj == cres && pj_lw == olw && !pj_cap);
		if (!dk && !pc && stg >= 8u && now >= s8 && (now - s8) < 5000ULL) assert(pj <= 2000u);

		uint32_t cur_q = (uint32_t)(next_u64() % 500ULL);
		uint64_t pd = next_u64() % 1000ULL;
		uint64_t cd = pd + (next_u64() % 3ULL);
		uint64_t pm = next_u64() % 1000ULL;
		uint64_t cm = pm + (next_u64() % 3ULL);
		bool w5_sup = false;
		uint32_t nq = wifi_wave5_next_quiet_on_moved(cur_q, dk, stg, pd, cd, pm, cm, &w5_sup);
		if (w5_sup) assert(dk && stg >= 8u && cm > pm && cd == pd && nq == cur_q);
		else assert(nq == 0u);

		bool ctr_tx = (next_u64() & 3u) == 0u;
		bool ws = (next_u64() & 1u) != 0u;
		uint64_t dw_ms = (next_u64() & 1u) ? 10000ULL : 0ULL;
		uint32_t w6_lw = 0;
		bool w6_cap = false;
		uint32_t w6 = wifi_wave6_wake_and_weak_cap_us(pj, pj_lw, pc, stg, dk, cur_q, now, dw_ms, ctr_tx, ws, &w6_lw, &w6_cap);
		assert(w6 <= pj && w6_lw <= pj_lw);
		if (dk || pc || stg < 8u) assert(w6 == pj && w6_lw == pj_lw && !w6_cap);
		if (w6_cap) assert(!dk && !pc && stg >= 8u && w6 == 2000u && w6_lw == 0u);
		bool in_dw = (dw_ms != 0ULL && now >= dw_ms && (now - dw_ms) < 1500ULL);
		if (!dk && !pc && stg >= 8u && (in_dw || ctr_tx || (ws && cur_q < 120u))) assert(w6 <= 2000u);

		uint32_t f_st = (uint32_t)(next_u64() % 7ULL);
		uint32_t eff_s = wifi_effective_stage(stg, f_st);
		if (stg < 5u || f_st == 0u) assert(eff_s == stg);
		else if (f_st == 6u) assert(eff_s == 8u);
		else if (f_st >= 3u && f_st <= 5u) assert(eff_s == 7u);
		else if (f_st == 2u) assert(eff_s == 5u);
		else if (f_st == 1u && stg >= 7u) assert(eff_s == 6u);
		uint32_t ep_prev = (uint32_t)(next_u64() % 4ULL);
		uint32_t ep_cur = ep_prev + (uint32_t)(next_u64() & 1u);
		uint64_t hms = wifi_stage8_hold_start_ms(s8, eff_s, 8u, ep_cur, ep_prev, now);
		if (eff_s < 8u) assert(hms == 0ULL);
		else if (ep_cur != 0u && ep_cur != ep_prev) assert(hms == now);
		else assert(hms == s8);

		uint32_t w8_lw = 0u;
		bool w8_cap = false;
		uint32_t w8 = wifi_wave8_coldboot_cap_us(w6, w6_lw, pc, eff_s, dk, &w8_lw, &w8_cap);
		assert(w8 <= w6 && w8_lw <= w6_lw);
		if (dk || pc || eff_s >= 6u) assert(w8 == w6 && w8_lw == w6_lw && !w8_cap);
		if (!dk && !pc && eff_s < 6u) assert(w8 <= WIFI_COLDBOOT_FAST_POLL_US);
	}}
}}

int main(void) {{
	test_hp_boundaries_and_fuzz();
	test_wave4_v58_wave17b_dma_replay();
	test_wave10_v58_wave24_dma_replay();
	test_wave4_apple80211_console_filter();
	test_pcie_dma_burst_helpers();
	printf("PASS wifi_heap_pcie_hardening (10k DMA fuzz + SKB2K/SKB2K5 gap reclaim + w21/w24(<39.5M) replay + redwood_net/apple80211 + 20k PCIe/Wave2-10 fuzz)\\n");
	return 0;
}}
"""


STUB_HEADERS: dict[str, str] = {
    "kern/clock.h": r"""
#ifndef _STUB_KERN_CLOCK_H_
#define _STUB_KERN_CLOCK_H_
#include <stdint.h>
#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_MSEC 1000000ULL
#define NSEC_PER_SEC  1000000000ULL
extern volatile uint64_t stub_now_ns;
static inline uint64_t mach_continuous_time(void) { return __atomic_load_n(&stub_now_ns, __ATOMIC_RELAXED); }
static inline uint64_t mach_absolute_time(void) { return __atomic_load_n(&stub_now_ns, __ATOMIC_RELAXED); }
static inline void absolutetime_to_nanoseconds(uint64_t abstime, uint64_t *res) { *res = abstime; }
extern void stub_delay_ms(uint32_t ms);
static inline void delay_for_interval(uint32_t interval, uint64_t scale) {
	if (scale == NSEC_PER_MSEC) {
		stub_delay_ms(interval);
	} else if (scale == NSEC_PER_USEC) {
		__atomic_fetch_add(&stub_now_ns, (uint64_t)interval * NSEC_PER_USEC, __ATOMIC_RELAXED);
	}
}
#endif
""",
    "kern/kalloc.h": r"""
#ifndef _STUB_KERN_KALLOC_H_
#define _STUB_KERN_KALLOC_H_
#include <stdlib.h>
#define Z_WAITOK 0x0
#define Z_ZERO   0x1
static inline void *kalloc_data(size_t sz, int flags) {
	return (flags & Z_ZERO) ? calloc(1, sz ? sz : 1) : malloc(sz ? sz : 1);
}
static inline void kfree_data(void *p, size_t sz) { (void)sz; free(p); }
#endif
""",
    "kern/locks.h": r"""
#ifndef _STUB_KERN_LOCKS_H_
#define _STUB_KERN_LOCKS_H_
#include <pthread.h>
typedef int lck_grp_t;
typedef pthread_mutex_t lck_mtx_t;
#define LCK_GRP_DECLARE(var, name) lck_grp_t var __attribute__((unused)) = 0
#define LCK_MTX_DECLARE(var, grp)  lck_mtx_t var = PTHREAD_MUTEX_INITIALIZER
static inline void lck_mtx_lock(lck_mtx_t *m) { pthread_mutex_lock(m); }
static inline void lck_mtx_unlock(lck_mtx_t *m) { pthread_mutex_unlock(m); }
#endif
""",
    "libkern/libkern.h": r"""
#ifndef _STUB_LIBKERN_H_
#define _STUB_LIBKERN_H_
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifndef __unused
#define __unused __attribute__((unused))
#endif
#ifndef __printflike
#define __printflike(a, b) __attribute__((format(printf, a, b)))
#endif
static inline int memset_s(void *s, size_t smax, int c, size_t n) {
	if (s == NULL) return 22;
	memset(s, c, n < smax ? n : smax);
	return 0;
}
#endif
""",
    "mach/mach_types.h": r"""
#ifndef _STUB_MACH_TYPES_H_
#define _STUB_MACH_TYPES_H_
#include <stdint.h>
typedef uintptr_t user_addr_t;
#define USER_ADDR_NULL ((user_addr_t)0)
typedef int errno_t;
#endif
""",
    "pexpert/pexpert.h": r"""
#ifndef _STUB_PEXPERT_H_
#define _STUB_PEXPERT_H_
#include <stdbool.h>
static inline bool PE_parse_boot_argn(const char *arg, void *buf, int len) {
	(void)arg; (void)buf; (void)len;
	return false;
}
#endif
""",
    "sys/errno.h": r"""
#ifndef _STUB_SYS_ERRNO_H_
#define _STUB_SYS_ERRNO_H_
#include <errno.h>
#ifndef EAUTH
#define EAUTH 80
#endif
#ifndef ENOTSUP
#define ENOTSUP 45
#endif
#endif
""",
    "sys/redwood_net.h": r"""
#ifndef _STUB_REDWOOD_NET_H_
#define _STUB_REDWOOD_NET_H_
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define REDWOOD_NET_FRAME_MAX 2048
typedef void *mbuf_t;
struct redwood_net_link {
	const char *name;
	uint8_t address[6];
	bool wireless;
	bool up;
	bool (*transmit)(mbuf_t packet, size_t length);
	bool (*poll)(void);
};
extern bool redwood_net_attach(const struct redwood_net_link *link);
extern void redwood_net_link_state(bool up);
extern void redwood_net_input(const uint8_t *frame, size_t length);
extern void redwood_net_input_queue(const uint8_t *frame, size_t length);
extern void redwood_net_input_flush(void);
#endif
""",
    "sys/kpi_mbuf.h": r"""
#ifndef _STUB_KPI_MBUF_H_
#define _STUB_KPI_MBUF_H_
#include <stddef.h>
#include <string.h>
#include <sys/redwood_net.h>
static inline int mbuf_copydata(mbuf_t m, size_t off, size_t len, void *out) {
	if (m == NULL || out == NULL) return 22;
	memcpy(out, ((const uint8_t *)m) + off, len);
	return 0;
}
#endif
""",
    "sys/sysctl.h": r"""
#ifndef _STUB_SYS_SYSCTL_H_
#define _STUB_SYS_SYSCTL_H_
#include <stddef.h>
#include <string.h>
#include <mach/mach_types.h>
struct sysctl_oid { int unused; };
struct sysctl_req {
	user_addr_t newptr;
	int new_val;
	char *out_buf;
	size_t out_cap;
	size_t out_len;
};
#define OID_AUTO 0
#define CTLTYPE_INT 2
#define CTLTYPE_STRING 3
#define CTLFLAG_RD 4
#define CTLFLAG_RW 1
#define CTLFLAG_LOCKED 2
static inline int sysctl_handle_int(struct sysctl_oid *oidp, void *arg1, int arg2, struct sysctl_req *req) {
	(void)oidp; (void)arg2;
	if (req->newptr != USER_ADDR_NULL) {
		*(int *)arg1 = req->new_val;
	}
	return 0;
}
static inline int _stub_sysctl_out(struct sysctl_req *req, const void *p, size_t l) {
	if (req == NULL || p == NULL) return 22;
	if (req->out_buf != NULL && req->out_cap > 0) {
		size_t n = l < req->out_cap ? l : req->out_cap;
		memcpy(req->out_buf, p, n);
		if (n == req->out_cap) req->out_buf[req->out_cap - 1] = '\0';
		req->out_len = n;
	}
	return 0;
}
#define SYSCTL_OUT(req, p, l) _stub_sysctl_out((req), (p), (l))
#define SYSCTL_PROC(parent, nbr, name, access, ptr, arg, handler, fmt, descr) \
	int test_invoke_sysctl_##name(struct sysctl_req *req) { return handler(NULL, NULL, 0, req); }
#endif
""",
    "sys/systm.h": "#ifndef _STUB_SYS_SYSTM_H_\n#define _STUB_SYS_SYSTM_H_\n#include <strings.h>\n#endif\n",
}


WLAN_HARNESS_C = r"""
#include <assert.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/errno.h>
#include <sys/redwood_net.h>
#include <sys/redwood_sta.h>
#include <sys/sysctl.h>

volatile uint64_t stub_now_ns = 100000000000ULL; /* 100 s */
static volatile int g_panel_off = 0;
uint64_t redwood_touch_last = 0;

bool hakios_dada_panel_is_off(void) { return __atomic_load_n(&g_panel_off, __ATOMIC_ACQUIRE) != 0; }

static volatile unsigned g_wake_calls = 0;
static volatile unsigned g_rx_queue_calls = 0;
static volatile unsigned g_rx_flush_calls = 0;
static volatile unsigned g_diag_logs = 0;
static volatile unsigned g_frames_logs = 0;
static volatile int g_scan_ret = 0;
static volatile int g_bss_cnt = 0;
static volatile uint32_t g_bss_age_ms = 0;
static volatile unsigned g_bss_clear_calls = 0;
static volatile uint32_t g_nw_state = 1; /* NW_STA_IDLE */
static volatile uint32_t g_nw_freq = 5180;
static volatile uint32_t g_nw_bssid_tail = 0x11;
static volatile int8_t g_nw_signal = -48;
static volatile int g_nw_not_found_left = 0;
static volatile int g_nw_join_forced_res = 0;
static volatile int g_nw_disconnect_stuck = 0;
static volatile int g_tx_full_left = 0;
static volatile int g_tx_oom_left = 0;
static volatile int g_tx_forced_rc = 0;
static volatile unsigned g_nw_scan_calls = 0;
static volatile unsigned g_nw_connect_calls = 0;
static volatile unsigned g_nw_disconnect_calls = 0;
static pthread_mutex_t g_tx_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_st_mtx = PTHREAD_MUTEX_INITIALIZER;
static uint8_t g_cur_ssid[32];
static uint8_t g_cur_ssid_len = 0;

struct hakios_dada_wifi_diag {
	uint32_t aspm_armed;
	uint32_t aspm_l1ss_ok;
	uint32_t hp_live;
	uint32_t hp_peak_kib;
	uint32_t hp_fails;
	uint32_t hp_bad_frees;
	uint32_t hot_resets;
	uint32_t power_cycles;
	uint32_t burst_yields;
	uint32_t dark_wakes;
	uint32_t hs_poll_caps;
	uint32_t rddm_seen;
	uint32_t boot_ms;
	uint32_t wake_hold_caps;
};

void hakios_dada_wifi_get_diag(struct hakios_dada_wifi_diag *out) {
	if (!out) return;
	out->aspm_armed = 1u;
	out->aspm_l1ss_ok = 1u;
	out->hp_live = 144u;
	out->hp_peak_kib = 9216u;
	out->hp_fails = 0u;
	out->hp_bad_frees = 0u;
	out->hot_resets = 2u;
	out->power_cycles = 0u;
	out->burst_yields = 9u;
	out->dark_wakes = 3u;
	out->hs_poll_caps = 5u;
	out->rddm_seen = 0u;
	out->boot_ms = 14820u;
	out->wake_hold_caps = 7u;
}

static const struct redwood_sta_ops *g_sta_ops = NULL;
static const struct redwood_net_link *g_net_link = NULL;

struct nw_bss_info_s {
	uint8_t bssid[6]; uint8_t ssid_len; uint8_t ssid[32];
	uint32_t freq_mhz; int8_t signal_dbm; uint16_t caps, beacon_int; uint32_t age_ms;
	uint16_t ie_len; uint8_t ie[384];
};
struct nw_wifi_status_s {
	uint32_t state; int32_t result; uint8_t bssid[6]; uint8_t ssid_len; uint8_t ssid[32];
	uint32_t freq_mhz; int8_t signal_dbm; uint8_t mac[6]; uint32_t channels;
};
struct nw_wifi_events_s {
	void (*scan_done)(void);
	void (*connect_done)(int result);
	void (*link_lost)(int reason);
	void (*rx)(const uint8_t *eth, size_t len);
};
struct nw_wifi_stats_s { uint32_t stage, scans, frames, beacons, bss_seen; int last_err; };

struct nw_wifi_stats_s nw_wifi_stats = { .stage = 6, .bss_seen = 0 };
static const struct nw_wifi_events_s *g_ev = NULL;

void stub_delay_ms(uint32_t ms) {
	__atomic_fetch_add(&stub_now_ns, (uint64_t)ms * 1000000ULL, __ATOMIC_RELAXED);
}
void hakios_dada_wifi_wake_tx(void) { __atomic_fetch_add(&g_wake_calls, 1u, __ATOMIC_RELAXED); }
void redwood_tl(const char *fmt, ...) {
	char buf[256];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (strstr(buf, " arp ") || strstr(buf, " dhcp ") || strstr(buf, " icmpv6 ")) {
		__atomic_fetch_add(&g_diag_logs, 1u, __ATOMIC_RELAXED);
	}
	if (strstr(buf, "frames: ")) {
		__atomic_fetch_add(&g_frames_logs, 1u, __ATOMIC_RELAXED);
	}
}
const uint8_t *redwood_image_file(const char *d, const char *n, uint64_t *s, int *dk) {
	(void)d; (void)n; (void)s; (void)dk; return NULL;
}
bool redwood_wifi_radio_address(uint8_t *a) { (void)a; return false; }
bool redwood_net_attach(const struct redwood_net_link *l) { g_net_link = l; return true; }
void redwood_net_link_state(bool up) { (void)up; }
void redwood_net_input(const uint8_t *f, size_t n) { (void)f; (void)n; }
void redwood_net_input_queue(const uint8_t *f, size_t n) {
	(void)f; (void)n; __atomic_fetch_add(&g_rx_queue_calls, 1u, __ATOMIC_RELAXED);
}
void redwood_net_input_flush(void) { __atomic_fetch_add(&g_rx_flush_calls, 1u, __ATOMIC_RELAXED); }
void redwood_sta_attach(const struct redwood_sta_ops *ops) { g_sta_ops = ops; }
void redwood_sta_lost(int err) { (void)err; }
void redwood_sta_refresh_heard(void) {}
bool redwood_sta_busy(void) { return false; }

void nw_wifi_set_events(const struct nw_wifi_events_s *ev) { g_ev = ev; }
int nw_wifi_scan(const uint8_t *ssid, size_t len) {
	(void)ssid; (void)len;
	__atomic_fetch_add(&g_nw_scan_calls, 1u, __ATOMIC_RELAXED);
	int r = __atomic_load_n(&g_scan_ret, __ATOMIC_ACQUIRE);
	if (r != 0) return r;
	if (g_ev && g_ev->scan_done) g_ev->scan_done();
	return 0;
}
int nw_wifi_bss_count(void) { return __atomic_load_n(&g_bss_cnt, __ATOMIC_ACQUIRE); }
void nw_wifi_bss_clear(void) { __atomic_fetch_add(&g_bss_clear_calls, 1u, __ATOMIC_RELAXED); __atomic_store_n(&g_bss_cnt, 0, __ATOMIC_RELEASE); }
int nw_wifi_bss_get(int i, struct nw_bss_info_s *o) {
	memset(o, 0, sizeof(*o));
	o->bssid[5] = (uint8_t)(i + 1);
	o->ssid_len = 5;
	memcpy(o->ssid, "NXAP0", 5);
	o->ssid[4] = (uint8_t)('0' + (i % 10));
	o->freq_mhz = 5180;
	o->signal_dbm = -48;
	o->age_ms = __atomic_load_n(&g_bss_age_ms, __ATOMIC_ACQUIRE);
	o->ie_len = 16;
	memset(o->ie, 0xaa, 16);
	return 0;
}
int nw_wifi_connect(const uint8_t *ssid, size_t len, const uint8_t *bssid, const char *pass, size_t plen) {
	(void)pass; (void)plen;
	__atomic_fetch_add(&g_nw_connect_calls, 1u, __ATOMIC_RELAXED);
	int fres = __atomic_exchange_n(&g_nw_join_forced_res, 0, __ATOMIC_ACQ_REL);
	if (fres != 0) {
		__atomic_store_n(&g_nw_state, 1u, __ATOMIC_RELEASE);
		if (g_ev && g_ev->connect_done) g_ev->connect_done(fres);
		return 0;
	}
	int nf = __atomic_load_n(&g_nw_not_found_left, __ATOMIC_ACQUIRE);
	while (nf > 0) {
		if (__atomic_compare_exchange_n(&g_nw_not_found_left, &nf, nf - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
			__atomic_store_n(&g_nw_state, 1u, __ATOMIC_RELEASE);
			if (g_ev && g_ev->connect_done) g_ev->connect_done(1); /* NW_RES_NOT_FOUND */
			return 0;
		}
	}
	pthread_mutex_lock(&g_st_mtx);
	g_cur_ssid_len = len > 32 ? 32 : (uint8_t)len;
	memset(g_cur_ssid, 0, sizeof(g_cur_ssid));
	if (ssid && g_cur_ssid_len) memcpy(g_cur_ssid, ssid, g_cur_ssid_len);
	if (bssid) __atomic_store_n(&g_nw_bssid_tail, bssid[5], __ATOMIC_RELEASE);
	pthread_mutex_unlock(&g_st_mtx);
	__atomic_store_n(&g_nw_state, 6u, __ATOMIC_RELEASE);
	__atomic_store_n(&nw_wifi_stats.stage, 8u, __ATOMIC_RELEASE);
	if (g_ev && g_ev->connect_done) g_ev->connect_done(0);
	return 0;
}
void nw_wifi_disconnect(void) {
	__atomic_fetch_add(&g_nw_disconnect_calls, 1u, __ATOMIC_RELAXED);
	if (!__atomic_load_n(&g_nw_disconnect_stuck, __ATOMIC_ACQUIRE)) {
		__atomic_store_n(&g_nw_state, 1u, __ATOMIC_RELEASE);
	}
}
int nw_wifi_tx(const uint8_t *eth, size_t len) {
	(void)eth; (void)len;
	int forced = __atomic_load_n(&g_tx_forced_rc, __ATOMIC_ACQUIRE);
	if (forced != 0) return forced;
	int oom = __atomic_load_n(&g_tx_oom_left, __ATOMIC_ACQUIRE);
	while (oom > 0) {
		if (__atomic_compare_exchange_n(&g_tx_oom_left, &oom, oom - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
			return -3;
		}
	}
	int fl = __atomic_load_n(&g_tx_full_left, __ATOMIC_ACQUIRE);
	while (fl > 0) {
		if (__atomic_compare_exchange_n(&g_tx_full_left, &fl, fl - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
			return -2;
		}
	}
	return 0;
}
void nw_wifi_status_get(struct nw_wifi_status_s *st) {
	memset(st, 0, sizeof(*st));
	st->state = __atomic_load_n(&g_nw_state, __ATOMIC_ACQUIRE);
	st->freq_mhz = __atomic_load_n(&g_nw_freq, __ATOMIC_ACQUIRE);
	st->signal_dbm = __atomic_load_n(&g_nw_signal, __ATOMIC_ACQUIRE);
	st->bssid[0] = 0x02; st->bssid[1] = 0x78; st->bssid[5] = (uint8_t)__atomic_load_n(&g_nw_bssid_tail, __ATOMIC_ACQUIRE);
	pthread_mutex_lock(&g_st_mtx);
	st->ssid_len = g_cur_ssid_len;
	memcpy(st->ssid, g_cur_ssid, g_cur_ssid_len);
	pthread_mutex_unlock(&g_st_mtx);
}

struct hakios_dada_wlan_link_hint {
	uint64_t delivered;
	uint64_t dark_drop;
	uint32_t weak_sig;
	uint32_t ctrl_tx_recent;
	uint32_t assoc_epoch;
	uint32_t sta_state;
};

extern void hakios_dada_wlan_early(void);
extern void hakios_dada_wlan_events(void);
extern void hakios_dada_wlan_poll(void);
extern void hakios_dada_wlan_get_activity(uint64_t *delivered_out, uint64_t *dark_drop_out);
extern void hakios_dada_wlan_get_link_hint(struct hakios_dada_wlan_link_hint *out);
extern int test_invoke_sysctl_nx789j_wifi_dark_scan_ms(struct sysctl_req *req);
extern int test_invoke_sysctl_nx789j_wifi_stats(struct sysctl_req *req);

static void make_mdns_v4(uint8_t out[96]) {
	memset(out, 0, 96);
	out[0] = 0x01; out[1] = 0x00; out[2] = 0x5e; out[3] = 0x00; out[4] = 0x00; out[5] = 0xfb;
	out[12] = 0x08; out[13] = 0x00;
	out[14] = 0x45; out[23] = 17; /* UDP 5353 mDNS */
	out[34] = 5353 >> 8; out[35] = 5353 & 0xff;
	out[36] = 5353 >> 8; out[37] = 5353 & 0xff;
}
static void make_mdns_v6(uint8_t out[110]) {
	memset(out, 0, 110);
	out[0] = 0x33; out[1] = 0x33; out[2] = 0x00; out[3] = 0x00; out[4] = 0x00; out[5] = 0xfb;
	out[12] = 0x86; out[13] = 0xdd;
	out[14 + 6] = 17; /* UDP 5353 IPv6 mDNS */
	out[14 + 40] = 5353 >> 8; out[14 + 41] = 5353 & 0xff;
	out[14 + 42] = 5353 >> 8; out[14 + 43] = 5353 & 0xff;
}
static void make_ssdp_bcast(uint8_t out[96]) {
	memset(out, 0, 96);
	memset(out, 0xff, 6); /* broadcast dst */
	out[12] = 0x08; out[13] = 0x00;
	out[14] = 0x45; out[23] = 17; /* UDP 1900 SSDP/NetBIOS broadcast chatter */
	out[34] = 1900 >> 8; out[35] = 1900 & 0xff;
	out[36] = 1900 >> 8; out[37] = 1900 & 0xff;
}

static void make_arp(uint8_t out[42]) {
	memset(out, 0, 42);
	out[12] = 0x08; out[13] = 0x06;
	out[21] = 1;
}
static void make_eapol(uint8_t out[64]) {
	memset(out, 0, 64);
	out[12] = 0x88; out[13] = 0x8e;
}
static void make_dhcpv4(uint8_t out[300]) {
	memset(out, 0, 300);
	out[12] = 0x08; out[13] = 0x00;
	out[14] = 0x45; out[23] = 17;
	out[34] = 0; out[35] = 67; out[36] = 0; out[37] = 68;
	/* magic cookie */
	out[14 + 20 + 8 + 236] = 99;
	out[14 + 20 + 8 + 237] = 130;
	out[14 + 20 + 8 + 238] = 83;
	out[14 + 20 + 8 + 239] = 99;
	out[14 + 20 + 8 + 240] = 53;
	out[14 + 20 + 8 + 241] = 1;
	out[14 + 20 + 8 + 242] = 5; /* DHCPACK */
	out[14 + 20 + 8 + 243] = 255;
}
static void make_icmpv6_ra(uint8_t out[70]) {
	memset(out, 0, 70);
	out[12] = 0x86; out[13] = 0xdd;
	out[14 + 6] = 58; /* ICMPv6 */
	out[14 + 40] = 134; /* Router Advertisement */
}
static void make_dhcpv6(uint8_t out[70]) {
	memset(out, 0, 70);
	out[12] = 0x86; out[13] = 0xdd;
	out[14 + 6] = 17; /* UDP */
	out[14 + 40] = 547 >> 8; out[14 + 41] = 547 & 0xff;
	out[14 + 42] = 546 >> 8; out[14 + 43] = 546 & 0xff;
}
static void make_tcp_bulk(uint8_t out[128]) {
	memset(out, 0, 128);
	out[12] = 0x08; out[13] = 0x00;
	out[14] = 0x45; out[23] = 6; /* TCP */
}
static void make_ipv6_hbh_mldv2(uint8_t out[96]) {
	memset(out, 0, 96);
	out[12] = 0x86; out[13] = 0xdd;
	out[14 + 6] = 0;   /* Hop-by-Hop Options */
	out[14 + 40] = 58; /* Next Header: ICMPv6 */
	out[14 + 41] = 0;  /* Hdr Ext Len = 0 -> 8 bytes */
	out[14 + 48] = 143; /* MLDv2 Multicast Listener Report */
}
static void make_ipv6_hbh_trunc(uint8_t out[66]) {
	memset(out, 0, 66);
	out[12] = 0x86; out[13] = 0xdd;
	out[14 + 6] = 0;   /* Hop-by-Hop Options */
	out[14 + 40] = 58;
	out[14 + 41] = 20; /* ext_len = 168 > remaining 12 bytes -> MUST NOT OOB */
}
static void make_igmp(uint8_t out[46]) {
	memset(out, 0, 46);
	out[12] = 0x08; out[13] = 0x00;
	out[14] = 0x45; out[23] = 2; /* IGMP */
}
static void make_dhcpv4_frag(uint8_t out[96]) {
	memset(out, 0, 96);
	out[12] = 0x08; out[13] = 0x00;
	out[14] = 0x45; out[20] = 0x00; out[21] = 0x08; /* non-zero IPv4 fragment offset (64 B) */
	out[23] = 17;
	out[34] = 0; out[35] = 67; out[36] = 0; out[37] = 68;
}
static void make_dns_v4(uint8_t out[96]) {
	memset(out, 0, 96);
	out[0] = 0x02; out[5] = 0xaa; /* unicast dst */
	out[12] = 0x08; out[13] = 0x00;
	out[14] = 0x45; out[23] = 17; /* UDP port 53 DNS */
	out[34] = 0xc0; out[35] = 0x01; out[36] = 0; out[37] = 53;
}
static void make_dns_v6(uint8_t out[110]) {
	memset(out, 0, 110);
	out[0] = 0x02; out[5] = 0xbb; /* unicast dst */
	out[12] = 0x86; out[13] = 0xdd;
	out[14 + 6] = 17; /* IPv6 UDP port 53 DNS */
	out[14 + 40] = 0xc0; out[14 + 41] = 0x02; out[14 + 42] = 0; out[14 + 43] = 53;
}

static void test_dark_deadzone_dhcp_ctrl_flush_and_guards(void) {
	hakios_dada_wlan_early();
	hakios_dada_wlan_events();
	hakios_dada_wlan_poll();
	assert(g_sta_ops != NULL && g_net_link != NULL && g_ev != NULL);

	/* 1. Dark-screen RF dead-zone (have_bss == 0, dark == 1): MUST throttle to 180s after 1st scan! */
	__atomic_store_n(&g_bss_cnt, 0, __ATOMIC_RELEASE);
	__atomic_store_n(&g_panel_off, 1, __ATOMIC_RELEASE);
	__atomic_store_n(&g_nw_state, 1u, __ATOMIC_RELEASE);
	struct redwood_sta_scan sc;
	memset(&sc, 0, sizeof(sc));
	unsigned wakes_before = g_wake_calls;
	assert(g_sta_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 1);
	assert(g_wake_calls == wakes_before + 1); /* scan immediately wakes driver thread! */

	/* 10 s later while dark & have_bss==0: MUST coalesce BOTH wildcard AND named AutoJoin scans! */
	stub_delay_ms(10000);
	assert(g_sta_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 1);
	struct redwood_sta_scan sc_named;
	memset(&sc_named, 0, sizeof(sc_named));
	sc_named.ssid_length = 4;
	memcpy(sc_named.ssid, "NXAP", 4);
	assert(g_sta_ops->scan(&sc_named) == 0);
	assert(g_nw_scan_calls == 1); /* Wave-5: dark named AutoJoin probe coalesced too! */

	/* Bright screen with have_bss==0: MUST scan immediately so empty picker populates! */
	__atomic_store_n(&g_panel_off, 0, __ATOMIC_RELEASE);
	assert(g_sta_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 2);
	/* Bright screen with have_bss>0 & named==true: MUST scan immediately (hidden SSID / explicit probe) */
	__atomic_store_n(&g_bss_cnt, 4, __ATOMIC_RELEASE);
	assert(g_sta_ops->scan(&sc_named) == 0);
	assert(g_nw_scan_calls == 3);
	__atomic_store_n(&g_bss_cnt, 0, __ATOMIC_RELEASE);

	/* Back to dark, 181 s later: dark throttle window elapsed -> allows 1 scan */
	__atomic_store_n(&g_panel_off, 1, __ATOMIC_RELEASE);
	stub_delay_ms(181000);
	assert(g_sta_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 4);
	__atomic_store_n(&g_panel_off, 0, __ATOMIC_RELEASE);

	/* 2. Active handshake (NW_STA_KEYS=5) & 15s post-join DHCP/IPv6-RA window block off-channel scans even when have_bss==0 */
	__atomic_store_n(&g_nw_state, 5u, __ATOMIC_RELEASE);
	assert(g_sta_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 4); /* blocked during 4-way handshake */

	struct redwood_sta_join jn;
	memset(&jn, 0, sizeof(jn));
	jn.ssid_length = 4;
	memcpy(jn.ssid, "NXAP", 4);
	wakes_before = g_wake_calls;
	assert(g_sta_ops->join(&jn) == 0);
	/* Draining NW_STA_KEYS dirties vdev -> sta_join cleans it via 1 air scan before connecting! */
	assert(g_nw_scan_calls == 5);
	assert(g_wake_calls >= wakes_before + 3); /* disconnect + vdev-clean scan + connect woke driver thread */

	/* Within 15s post-join (DHCP/IPv6 RA settlement) with have_bss==0: off-channel scan blocked! */
	__atomic_store_n(&g_bss_cnt, 0, __ATOMIC_RELEASE);
	assert(g_sta_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 5);
	/* Wave-5: past 15s post-join while associated & dark (even with have_bss==0): STILL blocked (0 off-channel RF storms)! */
	stub_delay_ms(20000);
	__atomic_store_n(&g_panel_off, 1, __ATOMIC_RELEASE);
	assert(g_sta_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 5);
	__atomic_store_n(&g_panel_off, 0, __ATOMIC_RELEASE);

	/* Wave-56: bright settled associated scan (>15s post-join, >20s cooldown) runs on-air, then coalesces inside 20s,
	 *          and clear_scan_cache() immediately invalidates cooldown so user pull-to-refresh scans right away! */
	__atomic_store_n(&g_bss_cnt, 4, __ATOMIC_RELEASE);
	stub_delay_ms(21000);
	assert(g_sta_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 6);
	assert(g_sta_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 6); /* coalesced inside 20 s cooldown */
	assert(g_sta_ops->clear_scan_cache != NULL);
	g_sta_ops->clear_scan_cache();
	assert(g_sta_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 7); /* immediate fresh air scan after SCANCACHE_CLEAR */
	__atomic_store_n(&g_bss_cnt, 0, __ATOMIC_RELEASE);

	/* 3. Control frames (EAPOL/ARP/DHCPv4/ICMPv6-RA/DHCPv6/MLDv2-HBH/IGMP) flush RX immediately; bulk TCP stays batched;
	 *    Wave-5: rx_batch_pending avoids redundant empty flushes; dark standby filters mDNS/SSDP/bcast chatter! */
	g_rx_queue_calls = 0;
	g_rx_flush_calls = 0;
	uint8_t bulk[128], arp[42], eapol[64], dhcp4[300], ra[70], dhcp6[70], mld2[96], hbh_bad[66], igmp[46];
	uint8_t mdns4[96], mdns6[110], ssdp[96], dhcp4_frag[96], dns4[96], dns6[110];
	make_tcp_bulk(bulk); make_arp(arp); make_eapol(eapol);
	make_dhcpv4(dhcp4); make_icmpv6_ra(ra); make_dhcpv6(dhcp6);
	make_ipv6_hbh_mldv2(mld2); make_ipv6_hbh_trunc(hbh_bad); make_igmp(igmp);
	make_mdns_v4(mdns4); make_mdns_v6(mdns6); make_ssdp_bcast(ssdp);
	make_dhcpv4_frag(dhcp4_frag); make_dns_v4(dns4); make_dns_v6(dns6);

	/* Idle poll with 0 queued RX MUST NOT invoke redwood_net_input_flush()! */
	hakios_dada_wlan_poll();
	assert(g_rx_flush_calls == 0);

	g_ev->rx(bulk, sizeof(bulk));
	g_ev->rx(bulk, sizeof(bulk));
	g_ev->rx(hbh_bad, sizeof(hbh_bad)); /* truncated Hop-by-Hop must not OOB or trigger ctrl flush */
	g_ev->rx(dhcp4_frag, sizeof(dhcp4_frag)); /* non-first IPv4 fragment must not spoof DHCPv4 ctrl flush or arp_ndp_rx */
	assert(g_rx_queue_calls == 4 && g_rx_flush_calls == 0); /* bulk, malformed HBH & IPv4 frag stay batched */
	hakios_dada_wlan_poll();
	assert(g_rx_flush_calls == 1); /* 1 batch flush */
	hakios_dada_wlan_poll();
	assert(g_rx_flush_calls == 1); /* 2nd poll with no new RX -> 0 redundant lock/flush! */

	g_ev->rx(eapol, sizeof(eapol)); assert(g_rx_flush_calls == 2);
	g_ev->rx(arp, sizeof(arp));     assert(g_rx_flush_calls == 3);
	g_ev->rx(dhcp4, sizeof(dhcp4)); assert(g_rx_flush_calls == 4);
	g_ev->rx(ra, sizeof(ra));       assert(g_rx_flush_calls == 5);
	g_ev->rx(dhcp6, sizeof(dhcp6)); assert(g_rx_flush_calls == 6);
	g_ev->rx(mld2, sizeof(mld2));   assert(g_rx_flush_calls == 7);
	g_ev->rx(igmp, sizeof(igmp));   assert(g_rx_flush_calls == 8);
	hakios_dada_wlan_poll();
	assert(g_rx_flush_calls == 8); /* ctrl frames already flushed -> 0 extra flush in poll! */
	assert(g_diag_logs >= 3); /* ARP + DHCPv4 + ICMPv6 RA logged within budget */

	/* Wave-5 dark-screen multicast chatter filter: bright passes mDNS/SSDP; dark drops mDNS/SSDP/bcast while passing unicast & ARP/RA! */
	unsigned q_pre_bright = g_rx_queue_calls;
	g_ev->rx(mdns4, sizeof(mdns4));
	g_ev->rx(mdns6, sizeof(mdns6));
	g_ev->rx(ssdp, sizeof(ssdp));
	assert(g_rx_queue_calls == q_pre_bright + 3); /* bright screen: 100% pass-through */
	hakios_dada_wlan_poll();

	__atomic_store_n(&g_panel_off, 1, __ATOMIC_RELEASE);
	uint64_t act_deliv0 = 0, act_drop0 = 0, act_deliv1 = 0, act_drop1 = 0;
	hakios_dada_wlan_get_activity(&act_deliv0, &act_drop0);
	unsigned q_pre_dark = g_rx_queue_calls;
	unsigned f_pre_dark = g_rx_flush_calls;
	g_ev->rx(mdns4, sizeof(mdns4));
	g_ev->rx(mdns6, sizeof(mdns6));
	g_ev->rx(ssdp, sizeof(ssdp));
	hakios_dada_wlan_poll();
	hakios_dada_wlan_get_activity(&act_deliv1, &act_drop1);
	assert(g_rx_queue_calls == q_pre_dark && g_rx_flush_calls == f_pre_dark); /* 0 mbuf alloc, 0 DLIL wakeup! */
	assert(act_deliv1 == act_deliv0 && act_drop1 == act_drop0 + 3ULL);
	/* Unicast TCP + broadcast ARP + multicast ICMPv6 RA MUST still pass while dark! */
	uint8_t arp_bcast[42], ra_mcast[70];
	make_arp(arp_bcast); memset(arp_bcast, 0xff, 6);
	make_icmpv6_ra(ra_mcast); ra_mcast[0] = 0x33; ra_mcast[1] = 0x33; ra_mcast[5] = 0x01;
	g_ev->rx(bulk, sizeof(bulk)); /* unicast dst 00:00:... */
	g_ev->rx(arp_bcast, sizeof(arp_bcast));
	g_ev->rx(ra_mcast, sizeof(ra_mcast));
	assert(g_rx_queue_calls == q_pre_dark + 3 && g_rx_flush_calls == f_pre_dark + 2);
	hakios_dada_wlan_get_activity(&act_deliv1, &act_drop1);
	assert(act_deliv1 == act_deliv0 + 3ULL && act_drop1 == act_drop0 + 3ULL);
	__atomic_store_n(&g_panel_off, 0, __ATOMIC_RELEASE);

	/* 4. nw_wifi_scan() failure returns EIO immediately (0 x 15s wait) */
	assert(g_sta_ops->leave() == 0);
	uint64_t t_before = stub_now_ns;
	__atomic_store_n(&g_scan_ret, -1, __ATOMIC_RELEASE);
	assert(g_sta_ops->scan(&sc) == EIO);
	assert(stub_now_ns - t_before < 1000000000ULL);
	__atomic_store_n(&g_scan_ret, 0, __ATOMIC_RELEASE);

	/* 5. NULL / short TX frame / NULL join guards */
	assert(g_sta_ops->join(NULL) == EINVAL);
	assert(g_net_link->transmit(NULL, 64) == false);
	assert(g_net_link->transmit((mbuf_t)bulk, 13) == false);

	/* 6. Idle poll suppresses repeated "frames:" log lines when counters don't move */
	g_frames_logs = 0;
	stub_delay_ms(35000); hakios_dada_wlan_poll();
	unsigned first_logs = g_frames_logs;
	assert(first_logs == 1);
	stub_delay_ms(35000); hakios_dada_wlan_poll();
	assert(g_frames_logs == first_logs); /* unchanged counters -> 0 idle spam! */

	/* 7. Wave-5 TX ring-full backpressure (bulk 4-retry <=1.95ms + ctrl 5-retry <=3.95ms + bounded OOM reclaim) */
	__atomic_store_n(&g_tx_full_left, 4, __ATOMIC_RELEASE);
	assert(g_net_link->transmit((mbuf_t)bulk, sizeof(bulk)) == true); /* absorbs 4 consecutive -2 burst hits with 0 drop! */
	assert(__atomic_load_n(&g_tx_full_left, __ATOMIC_ACQUIRE) == 0);

	__atomic_store_n(&g_tx_full_left, 7, __ATOMIC_RELEASE);
	assert(g_net_link->transmit((mbuf_t)bulk, sizeof(bulk)) == false); /* bulk capped at 4 retries (5 tries total) */
	assert(__atomic_load_n(&g_tx_full_left, __ATOMIC_ACQUIRE) == 2);

	/* Critical control frame (ARP) survives 5 consecutive -2 hits via 5-retry ctrl budget */
	__atomic_store_n(&g_tx_full_left, 5, __ATOMIC_RELEASE);
	assert(g_net_link->transmit((mbuf_t)arp, sizeof(arp)) == true);
	assert(__atomic_load_n(&g_tx_full_left, __ATOMIC_ACQUIRE) == 0);

	/* OOM (-3): Wave-5 bulk recovers from 1 transient -3 OOM (250 us reclaim); persistent -3 drops boundedly */
	__atomic_store_n(&g_tx_oom_left, 1, __ATOMIC_RELEASE);
	assert(g_net_link->transmit((mbuf_t)bulk, sizeof(bulk)) == true);
	assert(__atomic_load_n(&g_tx_oom_left, __ATOMIC_ACQUIRE) == 0);

	__atomic_store_n(&g_tx_forced_rc, -3, __ATOMIC_RELEASE);
	wakes_before = g_wake_calls;
	assert(g_net_link->transmit((mbuf_t)bulk, sizeof(bulk)) == false);
	assert(g_wake_calls == wakes_before + 2); /* 1 initial -3 wake + 1 retry -3 wake */
	__atomic_store_n(&g_tx_forced_rc, 0, __ATOMIC_RELEASE);

	__atomic_store_n(&g_tx_oom_left, 2, __ATOMIC_RELEASE);
	wakes_before = g_wake_calls;
	assert(g_net_link->transmit((mbuf_t)mld2, sizeof(mld2)) == true); /* ctrl recovers from 2 transient -3 hits */
	assert(__atomic_load_n(&g_tx_oom_left, __ATOMIC_ACQUIRE) == 0);
	assert(g_wake_calls == wakes_before + 3); /* 2 reclaim wakes + 1 success wake */

	__atomic_store_n(&g_tx_oom_left, 3, __ATOMIC_RELEASE);
	assert(g_net_link->transmit((mbuf_t)eapol, sizeof(eapol)) == false); /* bounded to 2 ctrl OOM retries (3 tries) */
	assert(__atomic_load_n(&g_tx_oom_left, __ATOMIC_ACQUIRE) == 0);

	/* 8. Wave-2/3 AP deauth/roam/rejoin + 1-shot NW_RES_NOT_FOUND refresh + join root-cause counters */
	memset(&jn, 0, sizeof(jn));
	jn.ssid_length = 4;
	memcpy(jn.ssid, "NXAP", 4);
	jn.bssid[0] = 0x02; jn.bssid[1] = 0x78; jn.bssid[5] = 0x11;
	__atomic_store_n(&g_nw_freq, 5180u, __ATOMIC_RELEASE);
	assert(g_sta_ops->join(&jn) == 0);

	/* Simulate AP involuntary deauth (reason=4 inactivity) -> band-steered rejoin to 6 GHz sibling BSSID 0x22 */
	__atomic_store_n(&g_nw_state, 1u, __ATOMIC_RELEASE);
	g_ev->link_lost(4);
	jn.bssid[5] = 0x22;
	__atomic_store_n(&g_nw_freq, 6175u, __ATOMIC_RELEASE);
	assert(g_sta_ops->join(&jn) == 0); /* increments rejoin_cnt & roam_cnt */

	/* Active roam while associated (NW_STA_UP) to BSSID 0x33 on same SSID */
	jn.bssid[5] = 0x33;
	assert(g_sta_ops->join(&jn) == 0); /* increments roam_cnt again */

	/* Auth/4-way timeout deauth (reason=15) -> increments deauth_auth */
	__atomic_store_n(&g_nw_state, 1u, __ATOMIC_RELEASE);
	g_ev->link_lost(15);

	/* Beacon-loss involuntary disconnect (reason=0) */
	__atomic_store_n(&g_nw_state, 1u, __ATOMIC_RELEASE);
	g_ev->link_lost(0);
	/* Clean scan clears vdev_dirty; then simulate stale BSS NW_RES_NOT_FOUND -> 1-shot directed scan + retry succeeds! */
	assert(g_sta_ops->scan(&sc) == 0);
	unsigned scans_pre_nf = g_nw_scan_calls;
	__atomic_store_n(&g_nw_not_found_left, 1, __ATOMIC_RELEASE);
	assert(g_sta_ops->join(&jn) == 0);
	assert(g_nw_scan_calls == scans_pre_nf + 1);

	/* Bounded failure root causes: NOT_FOUND, BAD_KEY, REJECTED, TIMEOUT + disconnect drain timeout */
	__atomic_store_n(&g_nw_disconnect_stuck, 1, __ATOMIC_RELEASE);
	assert(g_sta_ops->leave() == 0); /* hits 1500 ms drain timeout -> disc_to=1 */
	__atomic_store_n(&g_nw_disconnect_stuck, 0, __ATOMIC_RELEASE);
	__atomic_store_n(&g_nw_state, 1u, __ATOMIC_RELEASE);

	assert(g_sta_ops->scan(&sc) == 0);
	__atomic_store_n(&g_nw_not_found_left, 2, __ATOMIC_RELEASE);
	assert(g_sta_ops->join(&jn) == ENOENT);
	__atomic_store_n(&g_nw_not_found_left, 0, __ATOMIC_RELEASE);

	__atomic_store_n(&g_nw_join_forced_res, 4, __ATOMIC_RELEASE); /* NW_RES_BAD_KEY */
	assert(g_sta_ops->join(&jn) == EAUTH);
	__atomic_store_n(&g_nw_join_forced_res, 3, __ATOMIC_RELEASE); /* NW_RES_REJECTED */
	assert(g_sta_ops->join(&jn) == ECONNREFUSED);
	__atomic_store_n(&g_nw_join_forced_res, 2, __ATOMIC_RELEASE); /* NW_RES_TIMEOUT */
	assert(g_sta_ops->join(&jn) == ETIMEDOUT);

	/* Re-join clean for Wave-6 tests & telemetry readout */
	assert(g_sta_ops->join(&jn) == 0);

	/* 8b. Wave-6: post-deauth drain preserves rejoin_cnt; RSSI EWMA dip rejection + 200ms burst gate + 3dBm hysteresis + 5<->6GHz re-seed + weak 5-retry bulk TX + ctrl_tx_recent */
	__atomic_store_n(&g_nw_state, 1u, __ATOMIC_RELEASE);
	g_ev->link_lost(4); /* sets last_lost_ms, deauth_cnt 2->3, deauth_inact 1->2 */
	/* Simulate transient AUTH state requiring sta_drain_disconnect("switching network", clear_lost=false): MUST preserve last_lost_ms -> rejoin_cnt 1->2! */
	__atomic_store_n(&g_nw_state, 3u, __ATOMIC_RELEASE);
	assert(g_sta_ops->join(&jn) == 0);

	struct redwood_sta_state sst;
	struct hakios_dada_wlan_link_hint lh;
	__atomic_store_n(&g_nw_freq, 5180u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_nw_bssid_tail, 0x44u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_nw_signal, (int8_t)-80, __ATOMIC_RELEASE);
	g_sta_ops->state(&sst);
	assert(sst.bss.rssi == -80);
	hakios_dada_wlan_get_link_hint(&lh);
	assert(lh.weak_sig == 1u);

	/* Single-frame multipath dip (-90 dBm) stays >= -83 (above -85 roam floor), and 5 rapid ioctls within 0ms MUST NOT collapse EWMA! */
	stub_delay_ms(250);
	__atomic_store_n(&g_nw_signal, (int8_t)-90, __ATOMIC_RELEASE);
	g_sta_ops->state(&sst);
	assert(sst.bss.rssi == -83);
	for (int k = 0; k < 5; k++) {
		g_sta_ops->state(&sst);
		assert(sst.bss.rssi == -83);
	}
	/* Real sustained fade (-88 dBm over 4 x 500ms polls) converges below -85 cleanly */
	__atomic_store_n(&g_nw_signal, (int8_t)-88, __ATOMIC_RELEASE);
	for (int k = 0; k < 4; k++) {
		stub_delay_ms(500);
		hakios_dada_wlan_poll();
	}
	g_sta_ops->state(&sst);
	assert(sst.bss.rssi <= -85 && sst.bss.rssi >= -88);

	/* 3 dBm hysteresis: enter at -75, stay weak at -73, exit at -72, stay normal at -74 */
	__atomic_store_n(&g_nw_bssid_tail, 0x45u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_nw_signal, (int8_t)-75, __ATOMIC_RELEASE);
	g_sta_ops->state(&sst);
	hakios_dada_wlan_get_link_hint(&lh);
	assert(sst.bss.rssi == -75 && lh.weak_sig == 1u);
	__atomic_store_n(&g_nw_signal, (int8_t)-73, __ATOMIC_RELEASE);
	for (int k = 0; k < 12; k++) {
		stub_delay_ms(250);
		g_sta_ops->state(&sst);
	}
	hakios_dada_wlan_get_link_hint(&lh);
	assert(sst.bss.rssi == -73 && lh.weak_sig == 1u);
	__atomic_store_n(&g_nw_signal, (int8_t)-71, __ATOMIC_RELEASE);
	for (int k = 0; k < 12; k++) {
		stub_delay_ms(250);
		g_sta_ops->state(&sst);
	}
	hakios_dada_wlan_get_link_hint(&lh);
	assert(sst.bss.rssi >= -72 && lh.weak_sig == 0u);
	__atomic_store_n(&g_nw_signal, (int8_t)-74, __ATOMIC_RELEASE);
	for (int k = 0; k < 12; k++) {
		stub_delay_ms(250);
		g_sta_ops->state(&sst);
	}
	hakios_dada_wlan_get_link_hint(&lh);
	assert(sst.bss.rssi == -74 && lh.weak_sig == 0u);

	/* Instant 5 GHz (-82 weak) -> 6 GHz (-56 strong) BSSID/freq roam re-seeds in 0 ms! */
	__atomic_store_n(&g_nw_bssid_tail, 0x46u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_nw_freq, 5180u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_nw_signal, (int8_t)-82, __ATOMIC_RELEASE);
	g_sta_ops->state(&sst);
	hakios_dada_wlan_get_link_hint(&lh);
	assert(sst.bss.rssi == -82 && lh.weak_sig == 1u);

	/* Under weak_sig==1, bulk TX absorbs 5 consecutive -2 ring-full hits with 0 drop! */
	__atomic_store_n(&g_tx_full_left, 5, __ATOMIC_RELEASE);
	assert(g_net_link->transmit((mbuf_t)bulk, sizeof(bulk)) == true);
	assert(__atomic_load_n(&g_tx_full_left, __ATOMIC_ACQUIRE) == 0);

	/* Wave-7 ctrl_tx_recent windows: 600ms ARP/NDP/DHCP/EAPOL (covers RFC 4861 500ms RA delay) + 150ms unicast UDP-53 DNS */
	stub_delay_ms(650);
	hakios_dada_wlan_get_link_hint(&lh);
	assert(lh.ctrl_tx_recent == 0u && lh.weak_sig == 1u);
	assert(g_net_link->transmit((mbuf_t)arp, sizeof(arp)) == true);
	hakios_dada_wlan_get_link_hint(&lh);
	assert(lh.ctrl_tx_recent == 1u);
	stub_delay_ms(400);
	hakios_dada_wlan_get_link_hint(&lh);
	assert(lh.ctrl_tx_recent == 1u); /* still active at 400ms (< 600ms) */
	stub_delay_ms(220);
	hakios_dada_wlan_get_link_hint(&lh);
	assert(lh.ctrl_tx_recent == 0u); /* expired at 620ms */

	/* Unicast IPv4/IPv6 UDP-53 DNS TX activates 150ms bright RX holdover WITHOUT inflating ctrl_tx */
	assert(g_net_link->transmit((mbuf_t)dns4, sizeof(dns4)) == true);
	hakios_dada_wlan_get_link_hint(&lh);
	assert(lh.ctrl_tx_recent == 1u);
	stub_delay_ms(100);
	hakios_dada_wlan_get_link_hint(&lh);
	assert(lh.ctrl_tx_recent == 1u);
	stub_delay_ms(60);
	hakios_dada_wlan_get_link_hint(&lh);
	assert(lh.ctrl_tx_recent == 0u);
	assert(g_net_link->transmit((mbuf_t)dns6, sizeof(dns6)) == true);
	hakios_dada_wlan_get_link_hint(&lh);
	assert(lh.ctrl_tx_recent == 1u);
	stub_delay_ms(160);
	hakios_dada_wlan_get_link_hint(&lh);
	assert(lh.ctrl_tx_recent == 0u);

	/* Wave-9: receiving matching ARP / DNS RX reply IMMEDIATELY clears ctrl_tx_recent (0 ms wasted 500 Hz hold)! */
	assert(g_net_link->transmit((mbuf_t)arp, sizeof(arp)) == true);
	hakios_dada_wlan_get_link_hint(&lh);
	assert(lh.ctrl_tx_recent == 1u);
	g_ev->rx(arp, sizeof(arp));
	hakios_dada_wlan_get_link_hint(&lh);
	assert(lh.ctrl_tx_recent == 0u); /* cleared on ARP RX reply! */

	uint8_t dns4_resp[96], dns6_resp[110];
	make_dns_v4(dns4_resp); dns4_resp[34] = 0; dns4_resp[35] = 53; dns4_resp[36] = 0xc0; dns4_resp[37] = 0x01;
	make_dns_v6(dns6_resp); dns6_resp[14 + 40] = 0; dns6_resp[14 + 41] = 53; dns6_resp[14 + 42] = 0xc0; dns6_resp[14 + 43] = 0x02;
	assert(g_net_link->transmit((mbuf_t)dns4, sizeof(dns4)) == true);
	hakios_dada_wlan_get_link_hint(&lh);
	assert(lh.ctrl_tx_recent == 1u);
	g_ev->rx(dns4_resp, sizeof(dns4_resp));
	hakios_dada_wlan_get_link_hint(&lh);
	assert(lh.ctrl_tx_recent == 0u); /* cleared on IPv4 UDP-53 DNS reply! */

	assert(g_net_link->transmit((mbuf_t)dns6, sizeof(dns6)) == true);
	hakios_dada_wlan_get_link_hint(&lh);
	assert(lh.ctrl_tx_recent == 1u);
	g_ev->rx(dns6_resp, sizeof(dns6_resp));
	hakios_dada_wlan_get_link_hint(&lh);
	assert(lh.ctrl_tx_recent == 0u); /* cleared on IPv6 UDP-53 DNS reply! */

	/* Entering dark screen on RX immediately clears any active bright holdover */
	assert(g_net_link->transmit((mbuf_t)dns4, sizeof(dns4)) == true);
	hakios_dada_wlan_get_link_hint(&lh);
	assert(lh.ctrl_tx_recent == 1u);
	__atomic_store_n(&g_panel_off, 1, __ATOMIC_RELEASE);
	g_ev->rx(mdns4, sizeof(mdns4));
	__atomic_store_n(&g_panel_off, 0, __ATOMIC_RELEASE);
	hakios_dada_wlan_get_link_hint(&lh);
	assert(lh.ctrl_tx_recent == 0u);

	/* Read-only sysctl while weak (-82 dBm) MUST report weak_sig=1 without altering EWMA */
	char wbuf[1024];
	memset(wbuf, 0, sizeof(wbuf));
	struct sysctl_req wweak = { .newptr = USER_ADDR_NULL, .new_val = 0, .out_buf = wbuf, .out_cap = sizeof(wbuf), .out_len = 0 };
	assert(test_invoke_sysctl_nx789j_wifi_stats(&wweak) == 0);
	assert(strstr(wbuf, "weak_sig=1") != NULL && strstr(wbuf, "weak_holds=7") != NULL && strstr(wbuf, "arp_ndp_rx=7") != NULL);

	/* Instant 5 -> 6 GHz band roam re-seed (0 ms elapsed) to strong -48 dBm */
	__atomic_store_n(&g_nw_bssid_tail, 0x33u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_nw_freq, 6175u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_nw_signal, (int8_t)-48, __ATOMIC_RELEASE);
	g_sta_ops->state(&sst);
	hakios_dada_wlan_get_link_hint(&lh);
	assert(sst.bss.rssi == -48 && lh.weak_sig == 0u && lh.sta_state == 6u);

	/* 8c. Wave-7: stage/state normalization (nw_sta_scan_done stage=6 clobber while UP) + explicit hotspot switch (NXAP -> HOTSPOT2) */
	__atomic_store_n(&nw_wifi_stats.stage, 6u, __ATOMIC_RELEASE);
	memset(wbuf, 0, sizeof(wbuf));
	struct sysctl_req rstage = { .newptr = USER_ADDR_NULL, .new_val = 0, .out_buf = wbuf, .out_cap = sizeof(wbuf), .out_len = 0 };
	assert(test_invoke_sysctl_nx789j_wifi_stats(&rstage) == 0);
	assert(strstr(wbuf, "stage=8 state=6") != NULL);
	__atomic_store_n(&nw_wifi_stats.stage, 8u, __ATOMIC_RELEASE);

	uint32_t epoch_pre_switch = lh.assoc_epoch;
	assert(epoch_pre_switch >= 5u);
	struct redwood_sta_join jn_hs;
	memset(&jn_hs, 0, sizeof(jn_hs));
	jn_hs.ssid_length = 8;
	memcpy(jn_hs.ssid, "HOTSPOT2", 8);
	jn_hs.bssid[0] = 0x02; jn_hs.bssid[1] = 0x78; jn_hs.bssid[5] = 0x77;
	__atomic_store_n(&g_nw_freq, 5745u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_nw_signal, (int8_t)-48, __ATOMIC_RELEASE);
	assert(g_sta_ops->join(&jn_hs) == 0);
	g_sta_ops->state(&sst);
	hakios_dada_wlan_get_link_hint(&lh);
	assert(lh.assoc_epoch == epoch_pre_switch + 1u && lh.sta_state == 6u && lh.weak_sig == 0u);

	/* 9. Wave-2..7 read-only sysctl hw.nx789j_wifi_stats (write EPERM + zero-PII + all 53 fields) */
	char sbuf[1024];
	memset(sbuf, 0, sizeof(sbuf));
	struct sysctl_req wreq = { .newptr = (user_addr_t)1, .new_val = 0, .out_buf = sbuf, .out_cap = sizeof(sbuf), .out_len = 0 };
	assert(test_invoke_sysctl_nx789j_wifi_stats(&wreq) == EPERM);

	struct sysctl_req rreq = { .newptr = USER_ADDR_NULL, .new_val = 0, .out_buf = sbuf, .out_cap = sizeof(sbuf), .out_len = 0 };
	assert(test_invoke_sysctl_nx789j_wifi_stats(&rreq) == 0);
	assert(rreq.out_len > 200 && strstr(sbuf, "aspm_armed=1") != NULL);
	assert(strstr(sbuf, "hp_bad_frees=0") != NULL);
	assert(strstr(sbuf, "dark_scan_coal=3") != NULL);
	assert(strstr(sbuf, "ctrl_fast_flush=10") != NULL);
	assert(strstr(sbuf, "dark_mcast_drop=4") != NULL);
	assert(strstr(sbuf, "weak_sig=0") != NULL);
	assert(strstr(sbuf, "weak_holds=7") != NULL);
	assert(strstr(sbuf, "arp_ndp_rx=7") != NULL);
	assert(strstr(sbuf, "net_switch=1") != NULL);
	assert(strstr(sbuf, "roam_cnt=2") != NULL);
	assert(strstr(sbuf, "rejoin_cnt=3") != NULL);
	assert(strstr(sbuf, "deauth_cnt=3") != NULL);
	assert(strstr(sbuf, "deauth_inact=2") != NULL);
	assert(strstr(sbuf, "deauth_auth=1") != NULL);
	assert(strstr(sbuf, "bmiss_cnt=1") != NULL);
	assert(strstr(sbuf, "tx_bp_ok=3") != NULL);
	assert(strstr(sbuf, "tx_oom=8") != NULL);
	assert(strstr(sbuf, "boot_ms=14820") != NULL);
	assert(strstr(sbuf, "ctrl_tx=4") != NULL);
	assert(strstr(sbuf, "ctrl_tx_drop=1") != NULL);
	assert(strstr(sbuf, "join_nf=1") != NULL);
	assert(strstr(sbuf, "join_to=1") != NULL);
	assert(strstr(sbuf, "join_key=1") != NULL);
	assert(strstr(sbuf, "join_rej=1") != NULL);
	assert(strstr(sbuf, "nf_retry_ok=1") != NULL);
	assert(strstr(sbuf, "disc_to=1") != NULL);
	assert(strstr(sbuf, "NXAP") == NULL && strstr(sbuf, "HOTSPOT2") == NULL); /* strict zero-PII: SSID must NEVER appear */
	printf("TELEMETRY_LINE: %s\n", sbuf);
}

static void noop_each(const struct redwood_sta_bss *bss, void *ctx) {
	unsigned *cnt = (unsigned *)ctx;
	assert(bss->ssid_length <= 32 && bss->elements_length <= 384);
	(*cnt)++;
}

static volatile int g_stop_mt = 0;

static void *thr_heard_worker(void *arg) {
	(void)arg;
	for (int i = 0; i < 400; i++) {
		unsigned cnt = 0;
		g_sta_ops->heard(noop_each, &cnt);
		assert(cnt == 6);
	}
	return NULL;
}

static void *thr_tx_arp_worker(void *arg) {
	(void)arg;
	uint8_t arp[42];
	make_arp(arp);
	for (int i = 0; i < 4000; i++) {
		if ((i & 63) == 0) {
			__atomic_store_n(&g_tx_full_left, 1, __ATOMIC_RELEASE);
		}
		pthread_mutex_lock(&g_tx_mtx);
		(void)g_net_link->transmit((mbuf_t)arp, sizeof(arp));
		pthread_mutex_unlock(&g_tx_mtx);
	}
	return NULL;
}

static void *thr_rx_poll_worker(void *arg) {
	(void)arg;
	uint8_t ra[70], mdns4[96];
	make_icmpv6_ra(ra);
	make_mdns_v4(mdns4);
	for (int i = 0; i < 4000; i++) {
		if ((i & 255) == 0) {
			g_ev->connect_done(0); /* resets pkt_log_left = 20 concurrently with TX/RX! */
			g_ev->scan_done();
		}
		__atomic_store_n(&g_panel_off, (i >> 5) & 1, __ATOMIC_RELEASE);
		__atomic_store_n(&g_nw_signal, (int8_t)(((i >> 4) & 1) ? -82 : -52), __ATOMIC_RELEASE);
		g_ev->rx((i & 1) ? mdns4 : ra, (i & 1) ? sizeof(mdns4) : sizeof(ra));
		if ((i & 31) == 0) {
			uint64_t d = 0, m = 0;
			struct hakios_dada_wlan_link_hint lh;
			struct redwood_sta_state sst;
			hakios_dada_wlan_get_activity(&d, &m);
			hakios_dada_wlan_get_link_hint(&lh);
			g_sta_ops->state(&sst);
			hakios_dada_wlan_poll();
		}
	}
	__atomic_store_n(&g_panel_off, 0, __ATOMIC_RELEASE);
	__atomic_store_n(&g_nw_signal, (int8_t)-48, __ATOMIC_RELEASE);
	return NULL;
}

static void *thr_sysctl_worker(void *arg) {
	(void)arg;
	char sbuf[1024];
	for (int i = 0; i < 1000 && !__atomic_load_n(&g_stop_mt, __ATOMIC_ACQUIRE); i++) {
		struct sysctl_req req = { .newptr = (user_addr_t)1, .new_val = (i & 1) ? 180000 : 60000, .out_buf = NULL, .out_cap = 0, .out_len = 0 };
		assert(test_invoke_sysctl_nx789j_wifi_dark_scan_ms(&req) == 0);
		struct sysctl_req sreq = { .newptr = USER_ADDR_NULL, .new_val = 0, .out_buf = sbuf, .out_cap = sizeof(sbuf), .out_len = 0 };
		assert(test_invoke_sysctl_nx789j_wifi_stats(&sreq) == 0);
		assert(sreq.out_len > 100);
	}
	return NULL;
}

static void test_mt_tsan_concurrency(void) {
	__atomic_store_n(&g_bss_cnt, 6, __ATOMIC_RELEASE);
	__atomic_store_n(&g_diag_logs, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_stop_mt, 0, __ATOMIC_RELEASE);

	pthread_t t1, t2, t3, t4, t5;
	assert(pthread_create(&t1, NULL, thr_heard_worker, NULL) == 0);
	assert(pthread_create(&t2, NULL, thr_heard_worker, NULL) == 0);
	assert(pthread_create(&t3, NULL, thr_tx_arp_worker, NULL) == 0);
	assert(pthread_create(&t4, NULL, thr_rx_poll_worker, NULL) == 0);
	assert(pthread_create(&t5, NULL, thr_sysctl_worker, NULL) == 0);

	pthread_join(t1, NULL);
	pthread_join(t2, NULL);
	pthread_join(t3, NULL);
	pthread_join(t4, NULL);
	__atomic_store_n(&g_stop_mt, 1, __ATOMIC_RELEASE);
	pthread_join(t5, NULL);

	/* 16 resets * 20 budget = max 320 diag logs; if pkt_log_left ever underflowed, g_diag_logs would be ~8000! */
	unsigned logs = __atomic_load_n(&g_diag_logs, __ATOMIC_ACQUIRE);
	assert(logs <= 400u);
}

static void test_wave56b_fast_toggle_and_partial_scan(void) {
	struct redwood_sta_join jn;
	struct redwood_sta_scan sc_full, sc_1ch, sc_2g;
	uint8_t dhcp_ack[300];
	unsigned calls0;

	memset(&jn, 0, sizeof(jn));
	jn.ssid_length = 4;
	memcpy(jn.ssid, "NXAP", 4);
	memset(&sc_full, 0, sizeof(sc_full));
	memset(&sc_1ch, 0, sizeof(sc_1ch));
	sc_1ch.frequency_count = 1;
	sc_1ch.frequencies[0] = 5180u;
	memset(&sc_2g, 0, sizeof(sc_2g));
	sc_2g.frequency_count = 2;
	sc_2g.frequencies[0] = 2412u;
	sc_2g.frequencies[1] = 2437u;
	make_dhcpv4(dhcp_ack);

	__atomic_store_n(&g_panel_off, 0, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bss_age_ms, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bss_cnt, 4, __ATOMIC_RELEASE);

	/* 1. Toggle OFF -> clears g_bss[] cleanly via nw_wifi_bss_clear() */
	unsigned clr0 = __atomic_load_n(&g_bss_clear_calls, __ATOMIC_ACQUIRE);
	assert(g_sta_ops->power(false) == 0);
	assert(__atomic_load_n(&g_bss_clear_calls, __ATOMIC_ACQUIRE) == clr0 + 1u);
	assert(__atomic_load_n(&g_bss_cnt, __ATOMIC_ACQUIRE) == 0);
	assert(g_sta_ops->power(true) == 0);

	/* 2. 1-ch connect scan + join + DHCPv4 ACK -> 200 ms later full-band & 2.4 GHz Settings scans MUST run immediately (NOT blocked 15 s or 20 s!) */
	__atomic_store_n(&g_bss_cnt, 4, __ATOMIC_RELEASE);
	calls0 = g_nw_scan_calls;
	assert(g_sta_ops->scan(&sc_1ch) == 0);
	assert(g_nw_scan_calls == calls0 + 1u);
	assert(g_sta_ops->join(&jn) == 0);
	g_ev->rx(dhcp_ack, sizeof(dhcp_ack));
	/* At +100 ms (<200 ms post-DHCP) with existing neighbors (have=4): still protected */
	stub_delay_ms(100);
	calls0 = g_nw_scan_calls;
	assert(g_sta_ops->scan(&sc_full) == 0);
	assert(g_nw_scan_calls == calls0);
	/* At +250 ms (>=200 ms post-DHCP): 1-ch scan MUST NOT poison 2.4 GHz or full-band scan! */
	stub_delay_ms(150);
	assert(g_sta_ops->scan(&sc_2g) == 0);
	assert(g_nw_scan_calls == calls0 + 1u);
	assert(g_sta_ops->scan(&sc_full) == 0);
	assert(g_nw_scan_calls == calls0 + 2u);
	/* Immediately after full-band scan, duplicate full-band scan coalesces cleanly within 20 s */
	assert(g_sta_ops->scan(&sc_full) == 0);
	assert(g_nw_scan_calls == calls0 + 2u);

	/* 2b. Settings hard-toggle replay: have==0 neighbors right after DHCPACK (0 ms elapsed) -> waits <=200 ms and EXECUTES scan instead of dropping into 10 s Settings timer! */
	assert(g_sta_ops->power(false) == 0);
	assert(g_sta_ops->power(true) == 0);
	assert(g_sta_ops->scan(&sc_1ch) == 0);
	assert(g_sta_ops->join(&jn) == 0);
	__atomic_store_n(&g_bss_cnt, 0, __ATOMIC_RELEASE);
	g_ev->rx(dhcp_ack, sizeof(dhcp_ack));
	calls0 = g_nw_scan_calls;
	assert(g_sta_ops->scan(&sc_2g) == 0);
	assert(g_nw_scan_calls == calls0 + 1u); /* waited 200 ms for settle and ran on-air! */

	/* 3. Expired g_bss[] (age_ms > 120 s) MUST NOT fool wlan_fresh_bss_count() into coalescing! */
	__atomic_store_n(&g_bss_cnt, 4, __ATOMIC_RELEASE);
	__atomic_store_n(&g_bss_age_ms, 180000u, __ATOMIC_RELEASE);
	assert(g_sta_ops->scan(&sc_full) == 0);
	assert(g_nw_scan_calls == calls0 + 2u);
	__atomic_store_n(&g_bss_age_ms, 0u, __ATOMIC_RELEASE);
}

int main(void) {
	test_dark_deadzone_dhcp_ctrl_flush_and_guards();
	test_wave56b_fast_toggle_and_partial_scan();
	test_mt_tsan_concurrency();
	printf("PASS wlan_hardening_mt (Wave1..9+56b dark-deadzone + MLD/IGMP/DHCP/RA/DNS-RX-clear + fast-toggle/partial-scan + 5-thread TSan)\n");
	return 0;
}
"""


class _TestHTTPHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        if self.path == "/hugehdr":
            self.send_response(200)
            for i in range(120):
                self.send_header(f"X-Pad-{i:03d}", "A" * 48)
            self.end_headers()
            self.wfile.write(b"ok")
            return
        body = b"WCN7860_OK_" * 1024
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _TCPServerV6(socketserver.TCPServer):
    address_family = socket.AF_INET6
    allow_reuse_address = True


class _TCPServerV4(socketserver.TCPServer):
    allow_reuse_address = True


def run_probe_tests(probe_bin: Path, env: dict[str, str], label: str) -> None:
    srv4 = _TCPServerV4(("127.0.0.1", 0), _TestHTTPHandler)
    port4 = srv4.server_address[1]
    t4 = threading.Thread(target=srv4.serve_forever, daemon=True)
    t4.start()
    try:
        r = subprocess.run([str(probe_bin), "http-get", "127.0.0.1", str(port4), "/ok", "5"],
                           env=env, capture_output=True, text=True, check=False)
        assert r.returncode == 0 and "HTTP_STATUS=200 BYTES=11264" in r.stdout, f"{label} v4 http-get: {r.stdout} {r.stderr}"

        r_big = subprocess.run([str(probe_bin), "http-get", "127.0.0.1", str(port4), "/hugehdr", "5"],
                               env=env, capture_output=True, text=True, check=False)
        assert r_big.returncode != 0 and "header exceeds" in r_big.stderr, f"{label} hugehdr: {r_big.stdout} {r_big.stderr}"

        r_badp = subprocess.run([str(probe_bin), "http-get", "127.0.0.1", "0", "/ok", "5"],
                                env=env, capture_output=True, text=True, check=False)
        assert r_badp.returncode == 2, f"{label} bad port: {r_badp.returncode}"

        r_crlf = subprocess.run([str(probe_bin), "http-get", "127.0.0.1", str(port4), "/ok\r\nX:1", "5"],
                                env=env, capture_output=True, text=True, check=False)
        assert r_crlf.returncode == 2, f"{label} crlf injection: {r_crlf.returncode}"

        r_tcp4 = subprocess.run([str(probe_bin), "tcping", "127.0.0.1", str(port4), "2", "1000"],
                                env=env, capture_output=True, text=True, check=False)
        assert r_tcp4.returncode == 0 and "rx=2 loss=0.0%" in r_tcp4.stdout, f"{label} tcping v4: {r_tcp4.stdout}"

        r_st = subprocess.run([str(probe_bin), "status", "lo"],
                              env=env, capture_output=True, text=True, check=False)
        assert r_st.returncode == 0 and "IFACE=lo FOUND=1 UP=1" in r_st.stdout, f"{label} status lo: {r_st.stdout}"
    finally:
        srv4.shutdown()
        srv4.server_close()

    # Optional IPv6 loopback test when host kernel has ::1 enabled
    try:
        srv6 = _TCPServerV6(("::1", 0), _TestHTTPHandler)
    except OSError:
        srv6 = None
    if srv6 is not None:
        port6 = srv6.server_address[1]
        t6 = threading.Thread(target=srv6.serve_forever, daemon=True)
        t6.start()
        try:
            r6 = subprocess.run([str(probe_bin), "http-get", "::1", str(port6), "/ok", "5"],
                                env=env, capture_output=True, text=True, check=False)
            assert r6.returncode == 0 and "HTTP_STATUS=200 BYTES=11264" in r6.stdout, f"{label} v6 http-get: {r6.stdout} {r6.stderr}"
            rt6 = subprocess.run([str(probe_bin), "tcping", "::1", str(port6), "2", "1000"],
                                 env=env, capture_output=True, text=True, check=False)
            assert rt6.returncode == 0 and "rx=2 loss=0.0%" in rt6.stdout, f"{label} tcping v6: {rt6.stdout}"
        finally:
            srv6.shutdown()
            srv6.server_close()


def run_checked(cmd: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    r = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    if r.returncode != 0:
        if r.stdout:
            print("STDOUT:", r.stdout, file=sys.stderr)
        if r.stderr:
            print("STDERR:", r.stderr, file=sys.stderr)
        raise subprocess.CalledProcessError(r.returncode, cmd, r.stdout, r.stderr)
    return r


def tsan_run_cmd(bin_path: Path) -> list[str]:
    # Linux >= 6.6 high-entropy PIE ASLR breaks GCC 13 libtsan shadow layout
    # ("unexpected memory mapping") unless ADDR_NO_RANDOMIZE is set for the child.
    setarch = shutil.which("setarch")
    if setarch and sys.platform.startswith("linux"):
        return [setarch, os.uname().machine, "-R", str(bin_path)]
    return [str(bin_path)]


def main() -> int:
    print("=== Wave-1+2+3 WCN7860 Wi-Fi Hardening Dual-Compiler ASan+UBSan+TSan Suite ===")
    gate1_static()

    compilers = discover_compilers()
    wifi_s = WIFI_C.read_text(encoding="utf-8")
    wlan_s = WLAN_C.read_text(encoding="utf-8")
    a8_s = APPLE80211_C.read_text(encoding="utf-8")

    asan_env = os.environ.copy()
    asan_env.setdefault("ASAN_OPTIONS", "detect_leaks=1:abort_on_error=1")
    asan_env.setdefault("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")

    tsan_env = os.environ.copy()
    tsan_env.setdefault("TSAN_OPTIONS", "halt_on_error=1:second_deadlock_stack=1")

    captured_telem: list[str] = []

    with tempfile.TemporaryDirectory(prefix="wifi_wcn7860_w2_") as td:
        tdir = Path(td)
        inc = tdir / "inc"
        for rel, body in STUB_HEADERS.items():
            dst = inc / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(body.lstrip("\n"), encoding="utf-8", newline="\n")
        shutil.copy2(STA_H, inc / "sys/redwood_sta.h")

        heap_c = tdir / "wifi_heap_pcie.c"
        heap_c.write_text(build_wifi_heap_pcie_harness(wifi_s, wlan_s, a8_s).lstrip("\n"), encoding="utf-8", newline="\n")
        wlan_c = tdir / "wlan_harness.c"
        wlan_c.write_text(WLAN_HARNESS_C.lstrip("\n"), encoding="utf-8", newline="\n")

        for label, cc in compilers:
            extra_cc = ["-B/usr/bin"] if label == "gcc" and Path("/usr/bin/as").is_file() else []

            # [2/6] DMA heap + PCIe ASPM + burst yield + Wave-2 cadence cap ASan+UBSan
            b_heap = tdir / f"heap_{label}"
            run_checked([
                cc, *extra_cc, "-std=gnu11", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                str(heap_c), "-o", str(b_heap),
            ])
            r = run_checked([str(b_heap)], env=asan_env)
            print(f"[2/6][{label} ASan+UBSan] {r.stdout.strip()}")

            # [3/6] Real hakios_dada_wlan.c ASan+UBSan (Wave-1+2 + sysctl hw.nx789j_wifi_stats)
            b_wlan_asan = tdir / f"wlan_asan_{label}"
            run_checked([
                cc, *extra_cc, "-std=gnu11", "-DKERNEL=1", "-O1", "-g",
                "-Wall", "-Wextra", "-Werror", "-Wno-format", "-Wno-unused-function",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                f"-I{inc}", str(wlan_c), str(WLAN_C), "-lpthread", "-o", str(b_wlan_asan),
            ])
            r = run_checked([str(b_wlan_asan)], env=asan_env)
            pass_line = ""
            for ln in r.stdout.splitlines():
                if ln.startswith("TELEMETRY_LINE:"):
                    captured_telem.append(ln)
                elif ln.startswith("PASS "):
                    pass_line = ln
            print(f"[3/6][{label} ASan+UBSan] {pass_line}")

            # [4/6] Real hakios_dada_wlan.c TSan multi-threaded race gate
            b_wlan_tsan = tdir / f"wlan_tsan_{label}"
            run_checked([
                cc, *extra_cc, "-std=gnu11", "-DKERNEL=1", "-O1", "-g",
                "-Wall", "-Wextra", "-Werror", "-Wno-format", "-Wno-unused-function",
                "-fsanitize=thread", "-fno-omit-frame-pointer",
                f"-I{inc}", str(wlan_c), str(WLAN_C), "-lpthread", "-o", str(b_wlan_tsan),
            ])
            r = run_checked(tsan_run_cmd(b_wlan_tsan), env=tsan_env)
            pass_line = next((ln for ln in r.stdout.splitlines() if ln.startswith("PASS ")), r.stdout.strip())
            print(f"[4/6][{label} TSan] {pass_line}")

            # [5/6] Real userland/nx789j_wifi_probe.c ASan+UBSan (IPv4+IPv6+boundary)
            b_probe = tdir / f"probe_{label}"
            run_checked([
                cc, *extra_cc, "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                str(PROBE_C), "-o", str(b_probe),
            ])
            run_probe_tests(b_probe, asan_env, label)
            print(f"[5/6][{label} ASan+UBSan] PASS nx789j_wifi_probe (IPv4+IPv6 http-get/tcping/header-limit/CRLF-guard)")

    # [6/6] Read-only telemetry & COM6 verifier: Wave-4/5 peak+COM6 gates + Wave-2 compat + real C->Python E2E lockstep
    run_checked([sys.executable, str(TELEM_PY), "--offline-fixture", "all"])
    w2_line = (
        "stage=8 state=6 freq=5180 rssi=-52 aspm_armed=1 l1ss=1 "
        "hp_live=3572 hp_peak_kib=63785 hp_oom=0 hp_bad_frees=0 "
        "hot_resets=1 cycles=0 rddm=0 burst_yields=0 dark_wakes=0 hs_caps=3 "
        "dark_scan_ms=180000 dark_scan_coal=13 scan_coal=14 ctrl_fast_flush=90 "
        "rx_pkts=31897 tx_pkts=10862 tx_drop=0 tx_ring_full=0 "
        "tx_bp_retry=0 tx_bp_ok=0 tx_oom=0 "
        "roam_cnt=0 rejoin_cnt=0 disc_cnt=0 link_loss=0 "
        "deauth_cnt=0 bmiss_cnt=0 last_reason=0 vdev_dirty=0\n"
    )
    # Default strict Wave-3/4 MUST reject legacy 35-key snapshot; --compat-wave2 MUST accept it (with peak warn); partial MUST FAIL!
    p_strict = subprocess.run([sys.executable, str(TELEM_PY), "--stdin", "--require-associated"],
                              input=w2_line, capture_output=True, text=True, check=False)
    assert p_strict.returncode == 1, "strict Wave-3/4 should reject 35-key Wave-2 snapshot"
    p_compat = subprocess.run([sys.executable, str(TELEM_PY), "--stdin", "--require-associated", "--compat-wave2"],
                              input=w2_line, capture_output=True, text=True, check=False)
    assert p_compat.returncode == 0, f"--compat-wave2 should accept legacy v58-w17b 35-key snapshot: {p_compat.stdout} {p_compat.stderr}"
    p_compat_peak = subprocess.run(
        [sys.executable, str(TELEM_PY), "--stdin", "--require-associated", "--compat-wave2", "--max-hp-peak-kib", "49152"],
        input=w2_line, capture_output=True, text=True, check=False,
    )
    assert p_compat_peak.returncode == 1, "explicit --max-hp-peak-kib 49152 MUST fail legacy 63785 KiB peak"
    p_partial = subprocess.run([sys.executable, str(TELEM_PY), "--stdin", "--require-associated", "--compat-wave2"],
                               input=w2_line.strip() + " boot_ms=14820\n", capture_output=True, text=True, check=False)
    assert p_partial.returncode == 1, "partial Wave-3 truncation MUST FAIL even under --compat-wave2"

    # Verify --com6-log standalone and combined modes (clean Wave-4 PASS vs spam/RDDM FAIL)
    with tempfile.TemporaryDirectory(prefix="wifi_com6_gate_") as c6d:
        c6_ok = Path(c6d) / "ok.log"
        c6_spam = Path(c6d) / "spam.log"
        c6_rddm = Path(c6d) / "rddm.log"
        c6_ok.write_text(
            "dwifi/ath12k: BHIe programming for RDDM\n"
            "dwifi: dma: 7405568 bytes at 0xb9f00000 (0x0)\n"
            "net: en0 attached on ath12k (a radio), link down\n"
            "net: en0 IFF_UP 0 -> 1\n"
            "net: the link (ath12k) is up\n"
            "apple80211: wifid sets 10 (SCAN_REQ), value 0, 5528 bytes: answered\n"
            "apple80211: wifid sets 20 (ASSOCIATE), value 0, 908 bytes: answered\n"
            + "".join(f"apple80211: in this run: get {i} (?) 1 times, answered 1 times\n" for i in range(63)),
            encoding="utf-8",
            newline="\n",
        )
        c6_spam.write_text(
            "dwifi/ath12k: BHIe programming for RDDM\n"
            + "".join("net: en0 is asked 0xc02869c9 by wifid\n" for _ in range(80))
            + "".join("dwifi: rails: ldof3 voted 1800 mV (mode 7)\n" for _ in range(72))
            + "".join("apple80211: wifid gets 19 (POWER), value 0, 24 bytes: answered\n" for _ in range(80)),
            encoding="utf-8",
            newline="\n",
        )
        c6_dwifi_spam = Path(c6d) / "dwifi_spam.log"
        c6_dwifi_spam.write_text(
            "dwifi/ath12k: BHIe programming for RDDM\n"
            + "".join("dwifi: rails: ldof3 voted 1800 mV (mode 7)\n" for _ in range(72)),
            encoding="utf-8",
            newline="\n",
        )
        c6_net_spam = Path(c6d) / "net_spam.log"
        c6_net_spam.write_text(
            "dwifi/ath12k: BHIe programming for RDDM\n"
            + "".join("net: en0 is asked 0xc02869c9 by wifid\n" for _ in range(80)),
            encoding="utf-8",
            newline="\n",
        )
        c6_rddm.write_text(
            "dwifi/ath12k: BHIe programming for RDDM\n"
            "dwifi/ath12k: MHI_CB_EE_RDDM\n",
            encoding="utf-8",
            newline="\n",
        )
        run_checked([sys.executable, str(TELEM_PY), "--com6-log", str(c6_ok), "--max-dwifi-lines", "35", "--max-net-lines", "10"])
        assert subprocess.run([sys.executable, str(TELEM_PY), "--com6-log", str(c6_spam)],
                              capture_output=True, text=True, check=False).returncode == 1
        assert subprocess.run([sys.executable, str(TELEM_PY), "--com6-log", str(c6_dwifi_spam), "--max-dwifi-lines", "35"],
                              capture_output=True, text=True, check=False).returncode == 1
        assert subprocess.run([sys.executable, str(TELEM_PY), "--com6-log", str(c6_net_spam), "--max-net-lines", "10"],
                              capture_output=True, text=True, check=False).returncode == 1
        assert subprocess.run([sys.executable, str(TELEM_PY), "--com6-log", str(c6_rddm)],
                              capture_output=True, text=True, check=False).returncode == 1

        assert len(captured_telem) == len(compilers), f"missing C telemetry lines: {len(captured_telem)}"
        for idx, tline in enumerate(captured_telem):
            pr = subprocess.run(
                [
                    sys.executable, str(TELEM_PY), "--stdin", "--require-associated",
                    "--require-wave5", "--require-wave6", "--require-wave7", "--com6-log", str(c6_ok),
                ],
                input=tline + "\n",
                capture_output=True,
                text=True,
                check=False,
            )
            assert pr.returncode == 0, f"C->Python telemetry+COM6 verify failed [{idx}]: {pr.stdout}\n{pr.stderr}"

        # Wave-7 CLI --compare + --compare-com6 + read-only --com7 (mock hot.py sysctl) E2E gates
        base_f = Path(c6d) / "base_w2.txt"
        cand_ok_f = Path(c6d) / "cand_w7.txt"
        cand_reg_f = Path(c6d) / "cand_reg.txt"
        c_telem_f = Path(c6d) / "c_telem.txt"
        base_f.write_text(w2_line, encoding="utf-8", newline="\n")
        cand_w7_line = (
            "stage=8 state=6 freq=5745 rssi=-48 aspm_armed=1 l1ss=1 "
            "hp_live=3570 hp_peak_kib=46245 hp_oom=0 hp_bad_frees=0 "
            "hot_resets=1 cycles=0 rddm=0 burst_yields=0 dark_wakes=0 hs_caps=2 "
            "dark_scan_ms=180000 dark_scan_coal=4 scan_coal=6 ctrl_fast_flush=48 "
            "rx_pkts=16000 tx_pkts=9000 tx_drop=0 tx_ring_full=0 "
            "tx_bp_retry=0 tx_bp_ok=0 tx_oom=0 "
            "roam_cnt=1 rejoin_cnt=0 disc_cnt=2 link_loss=0 "
            "deauth_cnt=0 bmiss_cnt=0 last_reason=0 vdev_dirty=0 "
            "boot_ms=14500 ctrl_tx=18 ctrl_tx_drop=0 "
            "join_ok=3 join_fail=0 join_nf=0 join_to=0 join_key=0 join_rej=0 "
            "nf_retry_ok=0 disc_to=0 deauth_inact=0 deauth_auth=0 "
            "dark_mcast_drop=11 weak_sig=0 weak_holds=0 arp_ndp_rx=32 net_switch=2\n"
        )
        cand_ok_f.write_text(cand_w7_line, encoding="utf-8", newline="\n")
        cand_reg_f.write_text(cand_w7_line.replace("hot_resets=1", "hot_resets=4"), encoding="utf-8", newline="\n")
        c_telem_f.write_text(captured_telem[0] + "\n", encoding="utf-8", newline="\n")

        p_imp = run_checked([
            sys.executable, str(TELEM_PY),
            "--compare", str(base_f), str(cand_ok_f),
            "--compare-com6", str(c6_spam), str(c6_ok),
            "--max-dwifi-lines", "35",
            "--require-associated", "--require-wave5", "--require-wave6", "--require-wave7",
        ])
        imp_json = json.loads(p_imp.stdout)
        assert imp_json["ok"] is True and imp_json["verdict"] == "IMPROVED", f"unexpected compare verdict: {imp_json}"
        assert imp_json["com6_compare"]["delta_dwifi_lines"] < 0, f"expected dwifi line reduction: {imp_json}"

        p_stb = run_checked([
            sys.executable, str(TELEM_PY),
            "--compare", str(c_telem_f), str(c_telem_f),
            "--require-associated", "--require-wave5", "--require-wave6", "--require-wave7",
        ])
        stb_json = json.loads(p_stb.stdout)
        assert stb_json["ok"] is True and stb_json["verdict"] == "STABLE", f"unexpected self-compare verdict: {stb_json}"

        p_reg = subprocess.run(
            [
                sys.executable, str(TELEM_PY),
                "--compare", str(cand_ok_f), str(cand_reg_f),
                "--require-associated", "--require-wave7",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_reg.returncode == 1, f"hot_resets regression should fail compare: {p_reg.stdout}"
        reg_json = json.loads(p_reg.stdout)
        assert reg_json["ok"] is False and reg_json["verdict"] == "REGRESSION"

        # Verify --com7 invokes hot.py with exact read-only OP_SYSCTL argv: ["--port", "COM7", "sysctl", "hw.nx789j_wifi_stats"]
        mock_hot = Path(c6d) / "mock_hot.py"
        mock_hot.write_text(
            "import sys\n"
            "assert sys.argv[1:] == ['--port', 'COM7', 'sysctl', 'hw.nx789j_wifi_stats'], f'bad argv: {sys.argv[1:]}'\n"
            f"print({cand_w7_line.strip()!r})\n",
            encoding="utf-8",
            newline="\n",
        )
        run_checked([
            sys.executable, str(TELEM_PY),
            "--com7", "COM7", "--hot-py", str(mock_hot),
            "--require-associated", "--require-wave5", "--require-wave6", "--require-wave7",
        ])
    print(f"[6/6] PASS test_wifi_telemetry_verify.py (19+4+9 offline fixtures + Wave-4..10 peak/COM6/dwifi/net/compare/COM7-sysctl gates + {len(captured_telem)}x C->Python E2E)")

    print(f"=== ALL WAVE-1..10 WCN7860 HARDENING SUITES PASSED ({len(compilers)} compilers x ASan+UBSan+TSan + E2E) ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
