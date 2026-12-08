#!/usr/bin/env python3
"""Strictly read-only, zero-write offline, COM6 & COM7 verifier for NX789J WCN7860 Wi-Fi 7 telemetry.

Validates verbatim kernel telemetry from `sysctl -n hw.nx789j_wifi_stats` (or `nx789j_wifi_probe stats`)
and optional COM6 boot/soak logs (`--com6-log`):
  - Zero PII / Zero secrets guarantee (forbids SSID, BSSID, MAC, PSK, passphrase, PMK, IP leaks)
  - Required Wave 1/2/3/4/5 key schema completeness (all 48 telemetry keys + optional Wave-5 dark_mcast_drop;
    --compat-wave2 for legacy 35-key snapshots; --require-wave5 for strict 49-key Wave-5 check)
  - Hardware & DMA heap safety invariants (hp_bad_frees == 0, rddm == 0, hp_oom == 0)
  - Wave-4 DMA peak regression gate (hp_peak_kib <= 49152 KiB [48 MiB] vs legacy 63785 KiB)
  - Optional --com6-log Wave-4 regression gate (apple80211: runtime lines <= 60, 0 RDDM crash, 0 WMI stuck)
  - PCIe ASPM/L1SS arming & stage health (aspm_armed == 1, stage >= 6)
  - Backpressure, ctrl-TX, roam/rejoin, disconnect/join root-cause & dark-scan arithmetic invariants

Modes:
  1. --offline-fixture {all,healthy,healthy-wave5,bad-free,rddm,pii-leak,aspm-unarmed,hp-oom,
                        hp-peak-regress,tx-bp-corrupt,missing-key,root-cause-corrupt,
                        deauth-sub-corrupt,ctrl-drop-corrupt}
  2. --stdin / --file <path> [--compat-wave2] [--max-hp-peak-kib N] [--strict-burst] [--expect-dark-idle]
  3. --com6-log <path> [--max-apple80211-lines N]  (standalone or combined with telemetry source)
  4. --com7 <COMx> [--hot-py PATH] [--timeout SEC]  (strictly read-only allowlist; hard write refusal)

Output schema: nx789j.wifi.stats.verify.v1
Exit code: 0 = PASS, 1 = FAIL.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "nx789j.wifi.stats.verify.v1"

# Wave-4 coalesced 64 KiB DMA extent ceiling (post-Wave-4 replay: 41,372 KiB vs legacy 63,785 KiB).
DEFAULT_MAX_HP_PEAK_KIB = 49152
# Wave-4/5 Apple80211 runtime console line ceiling (post-Wave-4/5: ~19-21 lines vs legacy 180-190 lines).
DEFAULT_MAX_APPLE80211_LINES = 60
DEFAULT_WARN_DMA_LOG_LINES = 16

REQUIRED_KEYS_BASE: tuple[str, ...] = (
    "stage", "state", "freq", "rssi",
    "aspm_armed", "l1ss",
    "hp_live", "hp_peak_kib", "hp_oom", "hp_bad_frees",
    "hot_resets", "cycles", "rddm",
    "burst_yields", "dark_wakes", "hs_caps",
    "dark_scan_ms", "dark_scan_coal", "scan_coal",
    "ctrl_fast_flush",
    "rx_pkts", "tx_pkts", "tx_drop", "tx_ring_full",
    "tx_bp_retry", "tx_bp_ok", "tx_oom",
    "roam_cnt", "rejoin_cnt", "disc_cnt",
    "link_loss", "deauth_cnt", "bmiss_cnt", "last_reason",
    "vdev_dirty",
)

WAVE3_KEYS: tuple[str, ...] = (
    "boot_ms", "ctrl_tx", "ctrl_tx_drop",
    "join_ok", "join_fail", "join_nf", "join_to", "join_key", "join_rej",
    "nf_retry_ok", "disc_to", "deauth_inact", "deauth_auth",
)

WAVE5_OPTIONAL_KEYS: tuple[str, ...] = (
    "dark_mcast_drop",
)

WAVE6_OPTIONAL_KEYS: tuple[str, ...] = (
    "weak_sig", "weak_holds", "arp_ndp_rx",
)

ALL_OPTIONAL_KEYS: tuple[str, ...] = WAVE5_OPTIONAL_KEYS + WAVE6_OPTIONAL_KEYS

REQUIRED_KEYS: tuple[str, ...] = REQUIRED_KEYS_BASE + WAVE3_KEYS

# Strictly read-only COM7 allowlist (exact strings; zero writes, zero sysctl -w, zero shell metacharacters)
READONLY_COM7_COMMANDS: tuple[str, ...] = (
    "sysctl -n hw.nx789j_wifi_stats",
    "sysctl -n hw.nx789j_wifi_dark_scan_ms",
    "ifconfig en0",
    "netstat -I en0 -b",
)

FORBIDDEN_WRITE_RE = re.compile(
    r"(?:sysctl\s+-w|[;|&`><]|rm\s|nvram\s|reboot|halt|shutdown|dd\s|mount\s|kill\s)",
    re.I,
)

# Strict zero-PII / zero-secret patterns in hw.nx789j_wifi_stats
FORBIDDEN_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("secret_or_id_key", re.compile(r"\b(?:ssid|bssid|psk|passphrase|password|pmk|ptk|gtk|mac|addr|ip|ipv4|ipv6)\s*=", re.I)),
    ("mac_or_bssid_literal", re.compile(r"\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b", re.I)),
    ("ipv4_literal", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
)

# COM6 real-crash patterns (distinguishes real RDDM/fatal events from benign "BHIe programming for RDDM")
COM6_RDDM_CRASH_RE = re.compile(
    r"(?:MHI_CB_EE_RDDM|MHI_CB_SYS_ERROR|MHI_CB_FATAL_ERROR|\bdwifi:\s*rddm:|"
    r"asking for the RAM dump|mhi_force_rddm_mode|\bee=0x6\b|host SOL \(gpio202\) high)"
)
COM6_WMI_STUCK_RE = re.compile(r"\bdwifi(?:/ath12k)?:\s*stuck:")

KV_RE = re.compile(r"^([a-z][a-z0-9_]*)=([-]?[0-9]+)$")

FIXTURES: dict[str, tuple[str, bool, str]] = {
    "healthy": (
        "stage=8 state=6 freq=5180 rssi=-52 aspm_armed=1 l1ss=1 "
        "hp_live=142 hp_peak_kib=9216 hp_oom=0 hp_bad_frees=0 "
        "hot_resets=2 cycles=0 rddm=0 burst_yields=12 dark_wakes=3 hs_caps=5 "
        "dark_scan_ms=180000 dark_scan_coal=4 scan_coal=9 ctrl_fast_flush=18 "
        "rx_pkts=42000 tx_pkts=21000 tx_drop=0 tx_ring_full=4 "
        "tx_bp_retry=4 tx_bp_ok=2 tx_oom=0 "
        "roam_cnt=1 rejoin_cnt=1 disc_cnt=1 link_loss=1 "
        "deauth_cnt=1 bmiss_cnt=0 last_reason=4 vdev_dirty=0 "
        "boot_ms=14820 ctrl_tx=16 ctrl_tx_drop=0 "
        "join_ok=2 join_fail=1 join_nf=1 join_to=0 join_key=0 join_rej=0 "
        "nf_retry_ok=1 disc_to=0 deauth_inact=1 deauth_auth=0",
        True,
        "Healthy WCN7860 associated 5GHz L1SS + Wave-3/4 state",
    ),
    "healthy-wave5": (
        "stage=8 state=6 freq=5180 rssi=-58 aspm_armed=1 l1ss=1 "
        "hp_live=3572 hp_peak_kib=41372 hp_oom=0 hp_bad_frees=0 "
        "hot_resets=1 cycles=0 rddm=0 burst_yields=4 dark_wakes=0 hs_caps=3 "
        "dark_scan_ms=180000 dark_scan_coal=13 scan_coal=14 ctrl_fast_flush=90 "
        "rx_pkts=31897 tx_pkts=10862 tx_drop=0 tx_ring_full=6 "
        "tx_bp_retry=6 tx_bp_ok=6 tx_oom=0 "
        "roam_cnt=0 rejoin_cnt=0 disc_cnt=0 link_loss=0 "
        "deauth_cnt=0 bmiss_cnt=0 last_reason=0 vdev_dirty=0 "
        "boot_ms=14200 ctrl_tx=24 ctrl_tx_drop=0 "
        "join_ok=1 join_fail=0 join_nf=0 join_to=0 join_key=0 join_rej=0 "
        "nf_retry_ok=0 disc_to=0 deauth_inact=0 deauth_auth=0 dark_mcast_drop=47",
        True,
        "Healthy Wave-4/5 49-key state (41372 KiB peak, dark_wakes=0, dark_mcast_drop=47, 0 drops)",
    ),
    "healthy-wave6-weak": (
        "stage=8 state=6 freq=6175 rssi=-82 aspm_armed=1 l1ss=1 "
        "hp_live=3572 hp_peak_kib=41372 hp_oom=0 hp_bad_frees=0 "
        "hot_resets=1 cycles=0 rddm=0 burst_yields=6 dark_wakes=0 hs_caps=3 "
        "dark_scan_ms=180000 dark_scan_coal=13 scan_coal=15 ctrl_fast_flush=90 "
        "rx_pkts=31897 tx_pkts=10862 tx_drop=0 tx_ring_full=8 "
        "tx_bp_retry=8 tx_bp_ok=8 tx_oom=0 "
        "roam_cnt=2 rejoin_cnt=1 disc_cnt=1 link_loss=1 "
        "deauth_cnt=1 bmiss_cnt=0 last_reason=4 vdev_dirty=0 "
        "boot_ms=14200 ctrl_tx=24 ctrl_tx_drop=0 "
        "join_ok=3 join_fail=0 join_nf=0 join_to=0 join_key=0 join_rej=0 "
        "nf_retry_ok=0 disc_to=0 deauth_inact=1 deauth_auth=0 "
        "dark_mcast_drop=22 weak_sig=1 weak_holds=18 arp_ndp_rx=14",
        True,
        "Healthy Wave-6 52-key 6GHz weak-signal (-82dBm) anti-jitter + roam + ARP/NDP state",
    ),
    "weak-sig-corrupt": (
        "stage=8 state=6 freq=5180 rssi=-82 aspm_armed=1 l1ss=1 "
        "hp_live=120 hp_peak_kib=9216 hp_oom=0 hp_bad_frees=0 "
        "hot_resets=1 cycles=0 rddm=0 burst_yields=0 dark_wakes=0 hs_caps=0 "
        "dark_scan_ms=180000 dark_scan_coal=0 scan_coal=0 ctrl_fast_flush=5 "
        "rx_pkts=100 tx_pkts=50 tx_drop=0 tx_ring_full=0 "
        "tx_bp_retry=0 tx_bp_ok=0 tx_oom=0 "
        "roam_cnt=0 rejoin_cnt=0 disc_cnt=0 link_loss=0 "
        "deauth_cnt=0 bmiss_cnt=0 last_reason=0 vdev_dirty=0 "
        "boot_ms=14500 ctrl_tx=2 ctrl_tx_drop=0 "
        "join_ok=1 join_fail=0 join_nf=0 join_to=0 join_key=0 join_rej=0 "
        "nf_retry_ok=0 disc_to=0 deauth_inact=0 deauth_auth=0 "
        "dark_mcast_drop=0 weak_sig=2 weak_holds=0 arp_ndp_rx=1",
        False,
        "Negative tamper: invalid weak_sig=2 boolean flag must FAIL",
    ),
    "arp-ndp-corrupt": (
        "stage=8 state=6 freq=5180 rssi=-58 aspm_armed=1 l1ss=1 "
        "hp_live=120 hp_peak_kib=9216 hp_oom=0 hp_bad_frees=0 "
        "hot_resets=1 cycles=0 rddm=0 burst_yields=0 dark_wakes=0 hs_caps=0 "
        "dark_scan_ms=180000 dark_scan_coal=0 scan_coal=0 ctrl_fast_flush=5 "
        "rx_pkts=100 tx_pkts=50 tx_drop=0 tx_ring_full=0 "
        "tx_bp_retry=0 tx_bp_ok=0 tx_oom=0 "
        "roam_cnt=0 rejoin_cnt=0 disc_cnt=0 link_loss=0 "
        "deauth_cnt=0 bmiss_cnt=0 last_reason=0 vdev_dirty=0 "
        "boot_ms=14500 ctrl_tx=2 ctrl_tx_drop=0 "
        "join_ok=1 join_fail=0 join_nf=0 join_to=0 join_key=0 join_rej=0 "
        "nf_retry_ok=0 disc_to=0 deauth_inact=0 deauth_auth=0 "
        "dark_mcast_drop=0 weak_sig=0 weak_holds=0 arp_ndp_rx=9",
        False,
        "Negative tamper: arp_ndp_rx > ctrl_fast_flush arithmetic violation must FAIL",
    ),
    "bad-free": (
        "stage=8 state=6 freq=5180 rssi=-55 aspm_armed=1 l1ss=1 "
        "hp_live=120 hp_peak_kib=8192 hp_oom=0 hp_bad_frees=1 "
        "hot_resets=2 cycles=0 rddm=0 burst_yields=0 dark_wakes=0 hs_caps=0 "
        "dark_scan_ms=180000 dark_scan_coal=0 scan_coal=0 ctrl_fast_flush=5 "
        "rx_pkts=100 tx_pkts=50 tx_drop=0 tx_ring_full=0 "
        "tx_bp_retry=0 tx_bp_ok=0 tx_oom=0 "
        "roam_cnt=0 rejoin_cnt=0 disc_cnt=0 link_loss=0 "
        "deauth_cnt=0 bmiss_cnt=0 last_reason=0 vdev_dirty=0 "
        "boot_ms=14500 ctrl_tx=2 ctrl_tx_drop=0 "
        "join_ok=1 join_fail=0 join_nf=0 join_to=0 join_key=0 join_rej=0 "
        "nf_retry_ok=0 disc_to=0 deauth_inact=0 deauth_auth=0",
        False,
        "Negative tamper: non-zero DMA heap bad_frees must FAIL",
    ),
    "rddm": (
        "stage=8 state=6 freq=5180 rssi=-55 aspm_armed=1 l1ss=1 "
        "hp_live=120 hp_peak_kib=8192 hp_oom=0 hp_bad_frees=0 "
        "hot_resets=2 cycles=1 rddm=1 burst_yields=0 dark_wakes=0 hs_caps=0 "
        "dark_scan_ms=180000 dark_scan_coal=0 scan_coal=0 ctrl_fast_flush=5 "
        "rx_pkts=100 tx_pkts=50 tx_drop=0 tx_ring_full=0 "
        "tx_bp_retry=0 tx_bp_ok=0 tx_oom=0 "
        "roam_cnt=0 rejoin_cnt=0 disc_cnt=0 link_loss=1 "
        "deauth_cnt=0 bmiss_cnt=1 last_reason=0 vdev_dirty=1 "
        "boot_ms=15000 ctrl_tx=2 ctrl_tx_drop=0 "
        "join_ok=1 join_fail=0 join_nf=0 join_to=0 join_key=0 join_rej=0 "
        "nf_retry_ok=0 disc_to=0 deauth_inact=0 deauth_auth=0",
        False,
        "Negative tamper: firmware RDDM crash flag must FAIL",
    ),
    "pii-leak": (
        "stage=8 state=6 freq=5180 rssi=-55 aspm_armed=1 l1ss=1 "
        "hp_live=120 hp_peak_kib=8192 hp_oom=0 hp_bad_frees=0 "
        "hot_resets=2 cycles=0 rddm=0 burst_yields=0 dark_wakes=0 hs_caps=0 "
        "dark_scan_ms=180000 dark_scan_coal=0 scan_coal=0 ctrl_fast_flush=5 "
        "rx_pkts=100 tx_pkts=50 tx_drop=0 tx_ring_full=0 "
        "tx_bp_retry=0 tx_bp_ok=0 tx_oom=0 "
        "roam_cnt=0 rejoin_cnt=0 disc_cnt=0 link_loss=0 "
        "deauth_cnt=0 bmiss_cnt=0 last_reason=0 vdev_dirty=0 "
        "boot_ms=14500 ctrl_tx=2 ctrl_tx_drop=0 "
        "join_ok=1 join_fail=0 join_nf=0 join_to=0 join_key=0 join_rej=0 "
        "nf_retry_ok=0 disc_to=0 deauth_inact=0 deauth_auth=0 bssid=aa:bb:cc:dd:ee:ff",
        False,
        "Negative tamper: BSSID/MAC PII leak must FAIL",
    ),
    "aspm-unarmed": (
        "stage=8 state=6 freq=5180 rssi=-55 aspm_armed=0 l1ss=0 "
        "hp_live=120 hp_peak_kib=8192 hp_oom=0 hp_bad_frees=0 "
        "hot_resets=2 cycles=0 rddm=0 burst_yields=0 dark_wakes=0 hs_caps=0 "
        "dark_scan_ms=180000 dark_scan_coal=0 scan_coal=0 ctrl_fast_flush=5 "
        "rx_pkts=100 tx_pkts=50 tx_drop=0 tx_ring_full=0 "
        "tx_bp_retry=0 tx_bp_ok=0 tx_oom=0 "
        "roam_cnt=0 rejoin_cnt=0 disc_cnt=0 link_loss=0 "
        "deauth_cnt=0 bmiss_cnt=0 last_reason=0 vdev_dirty=0 "
        "boot_ms=14500 ctrl_tx=2 ctrl_tx_drop=0 "
        "join_ok=1 join_fail=0 join_nf=0 join_to=0 join_key=0 join_rej=0 "
        "nf_retry_ok=0 disc_to=0 deauth_inact=0 deauth_auth=0",
        False,
        "Negative tamper: stage>=6 with aspm_armed=0 must FAIL",
    ),
    "hp-oom": (
        "stage=8 state=6 freq=5180 rssi=-55 aspm_armed=1 l1ss=1 "
        "hp_live=120 hp_peak_kib=45056 hp_oom=2 hp_bad_frees=0 "
        "hot_resets=2 cycles=0 rddm=0 burst_yields=0 dark_wakes=0 hs_caps=0 "
        "dark_scan_ms=180000 dark_scan_coal=0 scan_coal=0 ctrl_fast_flush=5 "
        "rx_pkts=100 tx_pkts=50 tx_drop=0 tx_ring_full=0 "
        "tx_bp_retry=0 tx_bp_ok=0 tx_oom=0 "
        "roam_cnt=0 rejoin_cnt=0 disc_cnt=0 link_loss=0 "
        "deauth_cnt=0 bmiss_cnt=0 last_reason=0 vdev_dirty=0 "
        "boot_ms=14500 ctrl_tx=2 ctrl_tx_drop=0 "
        "join_ok=1 join_fail=0 join_nf=0 join_to=0 join_key=0 join_rej=0 "
        "nf_retry_ok=0 disc_to=0 deauth_inact=0 deauth_auth=0",
        False,
        "Negative tamper: non-zero DMA heap OOM must FAIL",
    ),
    "hp-peak-regress": (
        "stage=8 state=6 freq=5180 rssi=-55 aspm_armed=1 l1ss=1 "
        "hp_live=3572 hp_peak_kib=63785 hp_oom=0 hp_bad_frees=0 "
        "hot_resets=1 cycles=0 rddm=0 burst_yields=0 dark_wakes=0 hs_caps=3 "
        "dark_scan_ms=180000 dark_scan_coal=13 scan_coal=14 ctrl_fast_flush=90 "
        "rx_pkts=31897 tx_pkts=10862 tx_drop=0 tx_ring_full=0 "
        "tx_bp_retry=0 tx_bp_ok=0 tx_oom=0 "
        "roam_cnt=0 rejoin_cnt=0 disc_cnt=0 link_loss=0 "
        "deauth_cnt=0 bmiss_cnt=0 last_reason=0 vdev_dirty=0 "
        "boot_ms=14500 ctrl_tx=20 ctrl_tx_drop=0 "
        "join_ok=1 join_fail=0 join_nf=0 join_to=0 join_key=0 join_rej=0 "
        "nf_retry_ok=0 disc_to=0 deauth_inact=0 deauth_auth=0",
        False,
        "Negative Wave-4 regression: legacy 63785 KiB DMA peak exceeds 49152 KiB ceiling",
    ),
    "tx-bp-corrupt": (
        "stage=8 state=6 freq=5180 rssi=-55 aspm_armed=1 l1ss=1 "
        "hp_live=120 hp_peak_kib=8192 hp_oom=0 hp_bad_frees=0 "
        "hot_resets=2 cycles=0 rddm=0 burst_yields=0 dark_wakes=0 hs_caps=0 "
        "dark_scan_ms=180000 dark_scan_coal=0 scan_coal=0 ctrl_fast_flush=5 "
        "rx_pkts=100 tx_pkts=50 tx_drop=0 tx_ring_full=1 "
        "tx_bp_retry=2 tx_bp_ok=5 tx_oom=0 "
        "roam_cnt=0 rejoin_cnt=0 disc_cnt=0 link_loss=0 "
        "deauth_cnt=0 bmiss_cnt=0 last_reason=0 vdev_dirty=0 "
        "boot_ms=14500 ctrl_tx=2 ctrl_tx_drop=0 "
        "join_ok=1 join_fail=0 join_nf=0 join_to=0 join_key=0 join_rej=0 "
        "nf_retry_ok=0 disc_to=0 deauth_inact=0 deauth_auth=0",
        False,
        "Negative tamper: tx_bp_ok > tx_bp_retry arithmetic violation must FAIL",
    ),
    "missing-key": (
        "stage=8 state=6 freq=5180 rssi=-55 aspm_armed=1 l1ss=1 hp_live=120",
        False,
        "Negative tamper: truncated stats missing required keys must FAIL",
    ),
    "root-cause-corrupt": (
        "stage=8 state=6 freq=5180 rssi=-55 aspm_armed=1 l1ss=1 "
        "hp_live=120 hp_peak_kib=8192 hp_oom=0 hp_bad_frees=0 "
        "hot_resets=2 cycles=0 rddm=0 burst_yields=0 dark_wakes=0 hs_caps=0 "
        "dark_scan_ms=180000 dark_scan_coal=0 scan_coal=0 ctrl_fast_flush=5 "
        "rx_pkts=100 tx_pkts=50 tx_drop=0 tx_ring_full=0 "
        "tx_bp_retry=0 tx_bp_ok=0 tx_oom=0 "
        "roam_cnt=0 rejoin_cnt=0 disc_cnt=0 link_loss=0 "
        "deauth_cnt=0 bmiss_cnt=0 last_reason=0 vdev_dirty=0 "
        "boot_ms=14500 ctrl_tx=2 ctrl_tx_drop=0 "
        "join_ok=1 join_fail=1 join_nf=1 join_to=1 join_key=0 join_rej=0 "
        "nf_retry_ok=0 disc_to=0 deauth_inact=0 deauth_auth=0",
        False,
        "Negative tamper: join_nf+join_to+join_key+join_rej > join_fail must FAIL",
    ),
    "deauth-sub-corrupt": (
        "stage=8 state=6 freq=5180 rssi=-55 aspm_armed=1 l1ss=1 "
        "hp_live=120 hp_peak_kib=8192 hp_oom=0 hp_bad_frees=0 "
        "hot_resets=2 cycles=0 rddm=0 burst_yields=0 dark_wakes=0 hs_caps=0 "
        "dark_scan_ms=180000 dark_scan_coal=0 scan_coal=0 ctrl_fast_flush=5 "
        "rx_pkts=100 tx_pkts=50 tx_drop=0 tx_ring_full=0 "
        "tx_bp_retry=0 tx_bp_ok=0 tx_oom=0 "
        "roam_cnt=0 rejoin_cnt=0 disc_cnt=0 link_loss=1 "
        "deauth_cnt=1 bmiss_cnt=0 last_reason=4 vdev_dirty=0 "
        "boot_ms=14500 ctrl_tx=2 ctrl_tx_drop=0 "
        "join_ok=1 join_fail=0 join_nf=0 join_to=0 join_key=0 join_rej=0 "
        "nf_retry_ok=0 disc_to=0 deauth_inact=1 deauth_auth=1",
        False,
        "Negative tamper: deauth_inact+deauth_auth > deauth_cnt must FAIL",
    ),
    "ctrl-drop-corrupt": (
        "stage=8 state=6 freq=5180 rssi=-55 aspm_armed=1 l1ss=1 "
        "hp_live=120 hp_peak_kib=8192 hp_oom=0 hp_bad_frees=0 "
        "hot_resets=2 cycles=0 rddm=0 burst_yields=0 dark_wakes=0 hs_caps=0 "
        "dark_scan_ms=180000 dark_scan_coal=0 scan_coal=0 ctrl_fast_flush=5 "
        "rx_pkts=100 tx_pkts=50 tx_drop=1 tx_ring_full=0 "
        "tx_bp_retry=0 tx_bp_ok=0 tx_oom=0 "
        "roam_cnt=0 rejoin_cnt=0 disc_cnt=0 link_loss=0 "
        "deauth_cnt=0 bmiss_cnt=0 last_reason=0 vdev_dirty=0 "
        "boot_ms=14500 ctrl_tx=2 ctrl_tx_drop=2 "
        "join_ok=1 join_fail=0 join_nf=0 join_to=0 join_key=0 join_rej=0 "
        "nf_retry_ok=0 disc_to=0 deauth_inact=0 deauth_auth=0",
        False,
        "Negative tamper: ctrl_tx_drop > tx_drop must FAIL",
    ),
}

COM6_FIXTURES: dict[str, tuple[str, bool, str]] = {
    "com6-healthy-wave4": (
        "\n".join(
            [
                "dwifi/ath12k: BHIe programming for RDDM",
                "dwifi: dma: 7405568 bytes at 0xb9f00000 (0xfffffe0000000000)",
                "dwifi: dma: 4145152 bytes at 0xba610000 (0xfffffe0000710000)",
                "dwifi: dma: 2097152 bytes at 0xbaa10000 (0xfffffe0000b10000)",
                "dwifi: dma: 2097152 bytes at 0xbac10000 (0xfffffe0000d10000)",
                "dwifi: ath12k: PCIe L1SS armed (en=0xf cm=70us tpo=150us)",
                "apple80211: the station says: power, 1",
                "apple80211: the station says: a scan is over, 0",
                "apple80211: wifid sets 10 (SCAN_REQ), value 0, 5528 bytes: answered",
                "apple80211: wifid sets 20 (ASSOCIATE), value 0, 908 bytes: answered",
                "apple80211: the station says: a join is over, 0",
                "apple80211: post event 9 (460 bytes) -> 0",
                "apple80211: the station says: the link, 1",
                *[f"apple80211: in this run: get {i} (?) 1 times, answered 1 times" for i in range(63)],
            ]
        ),
        True,
        "Healthy Wave-4/5 COM6 log (benign BHIe RDDM setup, 7 runtime apple80211 + 63 shutdown summary, 0 crash)",
    ),
    "com6-apple80211-spam": (
        "\n".join(
            [
                "dwifi/ath12k: BHIe programming for RDDM",
                *[f"apple80211: wifid gets 19 (POWER), value 0, 24 bytes: answered" for _ in range(95)],
            ]
        ),
        False,
        "Negative Wave-4 COM6 regression: 95 runtime apple80211 lines exceed 60 ceiling",
    ),
    "com6-rddm-crash": (
        "\n".join(
            [
                "dwifi/ath12k: BHIe programming for RDDM",
                "apple80211: the station says: power, 1",
                "dwifi/ath12k: MHI_CB_EE_RDDM",
                "dwifi: rddm: Q6-SFR (+0x48): fatal assert",
            ]
        ),
        False,
        "Negative COM6 crash: MHI_CB_EE_RDDM / Q6-SFR crash must FAIL",
    ),
    "com6-wmi-stuck": (
        "\n".join(
            [
                "dwifi/ath12k: BHIe programming for RDDM",
                "dwifi/ath12k: stuck: wmi credits 0, mhi ee 2 state 2",
            ]
        ),
        False,
        "Negative COM6 hang: WMI/PCIe stuck must FAIL",
    ),
}


def validate_com7_command(cmd: str) -> None:
    if cmd not in READONLY_COM7_COMMANDS:
        raise ValueError(f"Refused non-allowlisted COM7 command: {cmd!r}")
    if FORBIDDEN_WRITE_RE.search(cmd):
        raise ValueError(f"Refused unsafe/write COM7 command: {cmd!r}")


def extract_stats_line(raw_text: str) -> str:
    for line in raw_text.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("WIFI_STATS "):
            return s[len("WIFI_STATS "):].strip()
        if s.startswith("TELEMETRY_LINE:"):
            return s[len("TELEMETRY_LINE:"):].strip()
        if s.startswith("hw.nx789j_wifi_stats:"):
            return s[len("hw.nx789j_wifi_stats:"):].strip()
        if "stage=" in s and "aspm_armed=" in s:
            return s
    return raw_text.strip()


def verify_com6_log(
    raw_log: str,
    max_apple80211_lines: int = DEFAULT_MAX_APPLE80211_LINES,
) -> dict[str, Any]:
    lines = raw_log.splitlines()
    errors: list[str] = []
    warnings: list[str] = []

    a8_runtime = 0
    a8_summary = 0
    dwifi_dma = 0
    benign_bhie_rddm = 0
    rddm_hits = 0
    stuck_hits = 0
    rddm_samples: list[str] = []
    stuck_samples: list[str] = []

    for line in lines:
        if "apple80211:" in line:
            if "apple80211: in this run:" in line:
                a8_summary += 1
            else:
                a8_runtime += 1
        if "dwifi: dma:" in line:
            dwifi_dma += 1
        if "BHIe programming for RDDM" in line:
            benign_bhie_rddm += 1
        if COM6_RDDM_CRASH_RE.search(line):
            rddm_hits += 1
            if len(rddm_samples) < 5:
                rddm_samples.append(line.strip()[:160])
        if COM6_WMI_STUCK_RE.search(line):
            stuck_hits += 1
            if len(stuck_samples) < 5:
                stuck_samples.append(line.strip()[:160])

    if rddm_hits > 0:
        errors.append(f"WCN7860 RDDM/MHI fatal crash detected in COM6 log (hits={rddm_hits})")
    if stuck_hits > 0:
        errors.append(f"WCN7860 WMI/PCIe stuck detected in COM6 log (hits={stuck_hits})")
    if max_apple80211_lines > 0 and a8_runtime > max_apple80211_lines:
        errors.append(
            f"Wave-4 apple80211 console spam regression: runtime_lines={a8_runtime} > limit={max_apple80211_lines}"
        )
    if dwifi_dma > DEFAULT_WARN_DMA_LOG_LINES:
        warnings.append(
            f"dwifi: dma: log lines elevated ({dwifi_dma} > {DEFAULT_WARN_DMA_LOG_LINES}; Wave-4 default is <=4)"
        )

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "metrics": {
            "total_lines": len(lines),
            "apple80211_runtime_lines": a8_runtime,
            "apple80211_summary_lines": a8_summary,
            "dwifi_dma_lines": dwifi_dma,
            "benign_bhie_rddm_lines": benign_bhie_rddm,
            "rddm_crash_hits": rddm_hits,
            "wmi_stuck_hits": stuck_hits,
            "max_apple80211_lines": max_apple80211_lines,
        },
        "rddm_samples": rddm_samples,
        "stuck_samples": stuck_samples,
    }


def verify_wifi_stats(
    raw_text: str,
    require_associated: bool = False,
    compat_wave2: bool = False,
    max_hp_peak_kib: int | None = None,
    require_wave5: bool = False,
    require_wave6: bool = False,
    strict_burst: bool = False,
    expect_dark_idle: bool = False,
) -> dict[str, Any]:
    line = extract_stats_line(raw_text)
    errors: list[str] = []
    warnings: list[str] = []
    parsed: dict[str, int] = {}

    if not line:
        return {
            "schema": SCHEMA_VERSION,
            "ok": False,
            "errors": ["empty telemetry line"],
            "warnings": [],
            "parsed": {},
        }

    # 1. Strict Zero-PII / Zero-Secret scan BEFORE token parsing
    for name, pat in FORBIDDEN_PII_PATTERNS:
        if pat.search(line):
            errors.append(f"PII/secret leak detected ({name})")

    # 2. Parse key=value tokens
    for tok in line.split():
        m = KV_RE.match(tok)
        if not m:
            errors.append(f"malformed token: {tok!r}")
            continue
        k, v = m.group(1), int(m.group(2))
        if k in parsed:
            errors.append(f"duplicate key: {k}")
        parsed[k] = v

    # 3. Required key completeness (48 keys strict by default; 35 keys only under --compat-wave2 with 0 partial Wave-3 keys)
    wave3_present = [k for k in WAVE3_KEYS if k in parsed]
    legacy_wave2 = compat_wave2 and not wave3_present and not require_wave5 and not require_wave6
    if legacy_wave2:
        expected_keys = REQUIRED_KEYS_BASE
    elif require_wave6:
        expected_keys = REQUIRED_KEYS + ALL_OPTIONAL_KEYS
    elif require_wave5:
        expected_keys = REQUIRED_KEYS + WAVE5_OPTIONAL_KEYS
    else:
        expected_keys = REQUIRED_KEYS
    missing = [k for k in expected_keys if k not in parsed]
    if missing:
        errors.append(f"missing required keys: {','.join(missing)}")

    if not missing:
        # 4. Range & non-negative bounds (including optional Wave-5/6 keys whenever present)
        signed_keys = {"rssi", "last_reason"}
        present_checked = list(expected_keys) + [
            k for k in ALL_OPTIONAL_KEYS if k in parsed and k not in expected_keys
        ]
        for k in present_checked:
            if k not in signed_keys and parsed[k] < 0:
                errors.append(f"negative unsigned counter {k}={parsed[k]}")

        if parsed["aspm_armed"] not in (0, 1):
            errors.append(f"invalid aspm_armed={parsed['aspm_armed']}")
        if parsed["l1ss"] not in (0, 1):
            errors.append(f"invalid l1ss={parsed['l1ss']}")
        if parsed["rddm"] not in (0, 1):
            errors.append(f"invalid rddm={parsed['rddm']}")
        if parsed["vdev_dirty"] not in (0, 1):
            errors.append(f"invalid vdev_dirty={parsed['vdev_dirty']}")
        if "weak_sig" in parsed and parsed["weak_sig"] not in (0, 1):
            errors.append(f"invalid weak_sig={parsed['weak_sig']}")
        if "arp_ndp_rx" in parsed and parsed["arp_ndp_rx"] > parsed["ctrl_fast_flush"]:
            errors.append(f"arp_ndp_rx ({parsed['arp_ndp_rx']}) > ctrl_fast_flush ({parsed['ctrl_fast_flush']})")
        if not (0 <= parsed["dark_scan_ms"] <= 300000):
            errors.append(f"dark_scan_ms out of range [0..300000]: {parsed['dark_scan_ms']}")
        if parsed["state"] == 6 and not (-110 <= parsed["rssi"] <= 0):
            errors.append(f"associated rssi out of bounds [-110..0]: {parsed['rssi']}")

        # 5. Hardware & Wave 1/2/4 safety invariants
        if parsed["hp_bad_frees"] != 0:
            errors.append(f"DMA heap corrupted/double free detected: hp_bad_frees={parsed['hp_bad_frees']}")
        if parsed["hp_oom"] != 0:
            errors.append(f"DMA heap OOM detected: hp_oom={parsed['hp_oom']}")
        if parsed["rddm"] != 0:
            errors.append("WCN7860 firmware RDDM crash observed (rddm=1)")
        if parsed["stage"] < 6:
            errors.append(f"Wi-Fi driver not initialized to station-ready stage>=6: stage={parsed['stage']}")
        if parsed["stage"] >= 6 and parsed["aspm_armed"] != 1:
            errors.append(f"PCIe ASPM not armed at stage={parsed['stage']}: aspm_armed={parsed['aspm_armed']}")
        if parsed["l1ss"] == 1 and parsed["aspm_armed"] != 1:
            errors.append("l1ss=1 without aspm_armed=1")

        # Wave-4 DMA heap peak ceiling check (49152 KiB [48 MiB] default; warn-only for legacy --compat-wave2 unless explicit)
        eff_peak_limit = DEFAULT_MAX_HP_PEAK_KIB if max_hp_peak_kib is None else max_hp_peak_kib
        if eff_peak_limit > 0 and parsed["hp_peak_kib"] > eff_peak_limit:
            msg = (
                f"Wave-4 DMA heap peak regression: hp_peak_kib={parsed['hp_peak_kib']} KiB "
                f"> ceiling {eff_peak_limit} KiB"
            )
            if legacy_wave2 and max_hp_peak_kib is None:
                warnings.append(msg)
            else:
                errors.append(msg)

        # 6. Counter monotonicity / arithmetic invariants
        if parsed["dark_scan_coal"] > parsed["scan_coal"]:
            errors.append(f"dark_scan_coal ({parsed['dark_scan_coal']}) > scan_coal ({parsed['scan_coal']})")
        if parsed["tx_bp_ok"] > parsed["tx_bp_retry"]:
            errors.append(f"tx_bp_ok ({parsed['tx_bp_ok']}) > tx_bp_retry ({parsed['tx_bp_retry']})")
        if parsed["tx_bp_retry"] > parsed["tx_ring_full"]:
            errors.append(f"tx_bp_retry ({parsed['tx_bp_retry']}) > tx_ring_full ({parsed['tx_ring_full']})")
        if parsed["deauth_cnt"] + parsed["bmiss_cnt"] > parsed["link_loss"]:
            errors.append(
                f"deauth_cnt+bmiss_cnt ({parsed['deauth_cnt']}+{parsed['bmiss_cnt']}) > link_loss ({parsed['link_loss']})"
            )
        if parsed["ctrl_fast_flush"] > parsed["rx_pkts"]:
            errors.append(f"ctrl_fast_flush ({parsed['ctrl_fast_flush']}) > rx_pkts ({parsed['rx_pkts']})")

        # 7. Wave-3 cold-boot, ctrl-TX & disconnect/join root-cause arithmetic invariants
        if not legacy_wave2:
            if parsed["ctrl_tx"] > parsed["tx_pkts"]:
                errors.append(f"ctrl_tx ({parsed['ctrl_tx']}) > tx_pkts ({parsed['tx_pkts']})")
            if parsed["ctrl_tx_drop"] > parsed["tx_drop"]:
                errors.append(f"ctrl_tx_drop ({parsed['ctrl_tx_drop']}) > tx_drop ({parsed['tx_drop']})")
            rc_sum = parsed["join_nf"] + parsed["join_to"] + parsed["join_key"] + parsed["join_rej"]
            if rc_sum > parsed["join_fail"]:
                errors.append(f"join root-cause sum ({rc_sum}) > join_fail ({parsed['join_fail']})")
            if parsed["nf_retry_ok"] > parsed["join_ok"]:
                errors.append(f"nf_retry_ok ({parsed['nf_retry_ok']}) > join_ok ({parsed['join_ok']})")
            if parsed["disc_to"] > parsed["disc_cnt"]:
                errors.append(f"disc_to ({parsed['disc_to']}) > disc_cnt ({parsed['disc_cnt']})")
            if parsed["deauth_inact"] + parsed["deauth_auth"] > parsed["deauth_cnt"]:
                errors.append(
                    f"deauth_inact+deauth_auth ({parsed['deauth_inact']}+{parsed['deauth_auth']}) "
                    f"> deauth_cnt ({parsed['deauth_cnt']})"
                )
            if parsed["ctrl_tx_drop"] > 0:
                warnings.append(f"ctrl_tx_drop={parsed['ctrl_tx_drop']}")
            if parsed["disc_to"] > 0:
                warnings.append(f"disc_to={parsed['disc_to']}")

        # 8. Optional Wave-5 burst & idle-dark strict gates
        if strict_burst:
            if parsed["tx_drop"] != 0:
                errors.append(f"strict-burst violation: tx_drop={parsed['tx_drop']}")
            if parsed["tx_oom"] != 0:
                errors.append(f"strict-burst violation: tx_oom={parsed['tx_oom']}")
            if not legacy_wave2 and parsed["ctrl_tx_drop"] != 0:
                errors.append(f"strict-burst violation: ctrl_tx_drop={parsed['ctrl_tx_drop']}")
        if expect_dark_idle and parsed["dark_wakes"] != 0:
            errors.append(f"expect-dark-idle violation: dark_wakes={parsed['dark_wakes']}")

        if require_associated and (parsed["stage"] < 8 or parsed["state"] != 6):
            errors.append(f"not associated: stage={parsed['stage']} state={parsed['state']}")

        if parsed["tx_oom"] > 0:
            warnings.append(f"tx_oom={parsed['tx_oom']}")
        if parsed["cycles"] > 0:
            warnings.append(f"power_cycles={parsed['cycles']}")

    return {
        "schema": SCHEMA_VERSION,
        "ok": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "parsed": parsed,
    }


def run_com7_readonly(port: str, hot_py: str, timeout_s: int) -> str:
    cmd = "sysctl -n hw.nx789j_wifi_stats"
    validate_com7_command(cmd)
    r = subprocess.run(
        [sys.executable, hot_py, "--port", port, "exec", cmd],
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    if r.returncode != 0:
        raise RuntimeError(f"COM7 read-only exec failed (rc={r.returncode}): {r.stderr.strip()}")
    return r.stdout


def run_offline_fixtures(which: str) -> int:
    # Verify COM7 allowlist rejects all write/unsafe commands
    for bad in (
        "sysctl -w hw.nx789j_wifi_dark_scan_ms=0",
        "sysctl -n hw.nx789j_wifi_stats; reboot",
        "rm -rf /tmp/x",
        "nvram boot-args=foo",
    ):
        try:
            validate_com7_command(bad)
            print(f"FAIL: write/unsafe COM7 command not rejected: {bad}", file=sys.stderr)
            return 1
        except ValueError:
            pass
    for good in READONLY_COM7_COMMANDS:
        validate_com7_command(good)

    names = list(FIXTURES.keys()) if which == "all" else [which]
    results: dict[str, Any] = {}
    all_ok = True
    for name in names:
        raw, expect_ok, desc = FIXTURES[name]
        res = verify_wifi_stats(
            raw,
            require_associated=(name in ("healthy", "healthy-wave5", "healthy-wave6-weak")),
            require_wave5=(name == "healthy-wave5"),
            require_wave6=(name == "healthy-wave6-weak"),
            strict_burst=(name in ("healthy-wave5", "healthy-wave6-weak")),
            expect_dark_idle=(name in ("healthy-wave5", "healthy-wave6-weak")),
        )
        matched = (res["ok"] == expect_ok)
        if not matched:
            all_ok = False
        results[name] = {
            "desc": desc,
            "expect_ok": expect_ok,
            "actual_ok": res["ok"],
            "matched": matched,
            "errors": res["errors"],
        }

    com6_results: dict[str, Any] = {}
    if which == "all":
        for cname, (craw, cexpect_ok, cdesc) in COM6_FIXTURES.items():
            cres = verify_com6_log(craw)
            cmatched = (cres["ok"] == cexpect_ok)
            if not cmatched:
                all_ok = False
            com6_results[cname] = {
                "desc": cdesc,
                "expect_ok": cexpect_ok,
                "actual_ok": cres["ok"],
                "matched": cmatched,
                "errors": cres["errors"],
                "metrics": cres["metrics"],
            }

    out = {
        "schema": SCHEMA_VERSION,
        "mode": f"offline-fixture:{which}",
        "ok": all_ok,
        "fixtures": results,
    }
    if com6_results:
        out["com6_fixtures"] = com6_results
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if all_ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="NX789J WCN7860 Wi-Fi 7 read-only telemetry & COM6 verifier")
    ap.add_argument("--offline-fixture", choices=["all", *FIXTURES.keys()], default=None)
    ap.add_argument("--stdin", action="store_true")
    ap.add_argument("--file", type=Path, default=None)
    ap.add_argument("--com7", default=None, help="Read-only COM7 port (e.g. COM7)")
    ap.add_argument("--hot-py", default="scripts/host/hot.py")
    ap.add_argument("--timeout", type=int, default=15)
    ap.add_argument("--require-associated", action="store_true")
    ap.add_argument("--compat-wave2", action="store_true", help="Accept legacy 35-key Wave-2 telemetry")
    ap.add_argument("--require-wave5", action="store_true", help="Require 49-key Wave-5 telemetry (incl. dark_mcast_drop)")
    ap.add_argument("--require-wave6", action="store_true", help="Require 52-key Wave-6 telemetry (incl. weak_sig/weak_holds/arp_ndp_rx)")
    ap.add_argument("--strict-burst", action="store_true", help="Enforce zero burst drops (tx_drop=0, tx_oom=0, ctrl_tx_drop=0)")
    ap.add_argument("--expect-dark-idle", action="store_true", help="Enforce zero dark-screen wake transitions (dark_wakes=0)")
    ap.add_argument(
        "--max-hp-peak-kib",
        type=int,
        default=None,
        help=f"Wave-4 DMA heap peak ceiling in KiB (default {DEFAULT_MAX_HP_PEAK_KIB}; 0 disables)",
    )
    ap.add_argument(
        "--com6-log",
        type=Path,
        default=None,
        help="Optional COM6 boot/soak log to verify Wave-4 apple80211 quietness & zero RDDM/stuck",
    )
    ap.add_argument(
        "--max-apple80211-lines",
        type=int,
        default=DEFAULT_MAX_APPLE80211_LINES,
        help=f"Max allowed runtime apple80211: lines in --com6-log (default {DEFAULT_MAX_APPLE80211_LINES}; 0 disables)",
    )
    args = ap.parse_args()

    if args.offline_fixture is not None:
        return run_offline_fixtures(args.offline_fixture)

    has_stats = args.stdin or (args.file is not None) or (args.com7 is not None)
    if not has_stats and args.com6_log is None:
        return run_offline_fixtures("all")

    res: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "ok": True,
        "errors": [],
        "warnings": [],
    }
    if has_stats:
        if args.stdin:
            raw = sys.stdin.read()
        elif args.file is not None:
            raw = args.file.read_text(encoding="utf-8")
        else:
            raw = run_com7_readonly(args.com7, args.hot_py, args.timeout)
        res = verify_wifi_stats(
            raw,
            require_associated=args.require_associated,
            compat_wave2=args.compat_wave2,
            max_hp_peak_kib=args.max_hp_peak_kib,
            require_wave5=args.require_wave5,
            require_wave6=args.require_wave6,
            strict_burst=args.strict_burst,
            expect_dark_idle=args.expect_dark_idle,
        )

    if args.com6_log is not None:
        com6_text = args.com6_log.read_text(encoding="utf-8", errors="replace")
        com6_res = verify_com6_log(com6_text, max_apple80211_lines=args.max_apple80211_lines)
        res["com6"] = com6_res
        res["errors"] = list(res["errors"]) + list(com6_res["errors"])
        res["warnings"] = list(res["warnings"]) + list(com6_res["warnings"])
        res["ok"] = bool(res["ok"]) and bool(com6_res["ok"])

    print(json.dumps(res, indent=2, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
