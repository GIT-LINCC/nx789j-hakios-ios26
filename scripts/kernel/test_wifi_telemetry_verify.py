#!/usr/bin/env python3
"""Strictly read-only, zero-write offline & COM7 verifier for NX789J WCN7860 Wi-Fi 7 telemetry.

Validates verbatim kernel telemetry from `sysctl -n hw.nx789j_wifi_stats` (or `nx789j_wifi_probe stats`):
  - Zero PII / Zero secrets guarantee (forbids SSID, BSSID, MAC, PSK, passphrase, PMK, IP leaks)
  - Required Wave 1/2/3 key schema completeness (all 48 telemetry keys; --compat-wave2 for legacy 35-key)
  - Hardware & DMA heap safety invariants (hp_bad_frees == 0, rddm == 0, hp_oom == 0)
  - PCIe ASPM/L1SS arming & stage health (aspm_armed == 1, stage >= 6)
  - Backpressure, ctrl-TX, roam/rejoin, disconnect/join root-cause & dark-scan arithmetic invariants

Modes:
  1. --offline-fixture {all,healthy,bad-free,rddm,pii-leak,aspm-unarmed,hp-oom,tx-bp-corrupt,missing-key,root-cause-corrupt,deauth-sub-corrupt,ctrl-drop-corrupt}
  2. --stdin / --file <path> [--compat-wave2]
  3. --com7 <COMx> [--hot-py PATH] [--timeout SEC]  (strictly read-only allowlist; hard write refusal)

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
        "Healthy WCN7860 associated 5GHz L1SS + Wave-3 root-cause state",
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


def verify_wifi_stats(
    raw_text: str,
    require_associated: bool = False,
    compat_wave2: bool = False,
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
    expected_keys = REQUIRED_KEYS_BASE if (compat_wave2 and not wave3_present) else REQUIRED_KEYS
    missing = [k for k in expected_keys if k not in parsed]
    if missing:
        errors.append(f"missing required keys: {','.join(missing)}")

    if not missing:
        # 4. Range & non-negative bounds
        signed_keys = {"rssi", "last_reason"}
        for k in expected_keys:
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
        if not (0 <= parsed["dark_scan_ms"] <= 300000):
            errors.append(f"dark_scan_ms out of range [0..300000]: {parsed['dark_scan_ms']}")
        if parsed["state"] == 6 and not (-110 <= parsed["rssi"] <= 0):
            errors.append(f"associated rssi out of bounds [-110..0]: {parsed['rssi']}")

        # 5. Hardware & Wave 1/2 safety invariants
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
        if expected_keys == REQUIRED_KEYS:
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
        res = verify_wifi_stats(raw, require_associated=(name == "healthy"))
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

    out = {
        "schema": SCHEMA_VERSION,
        "mode": f"offline-fixture:{which}",
        "ok": all_ok,
        "fixtures": results,
    }
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if all_ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="NX789J WCN7860 Wi-Fi 7 read-only telemetry verifier")
    ap.add_argument("--offline-fixture", choices=["all", *FIXTURES.keys()], default=None)
    ap.add_argument("--stdin", action="store_true")
    ap.add_argument("--file", type=Path, default=None)
    ap.add_argument("--com7", default=None, help="Read-only COM7 port (e.g. COM7)")
    ap.add_argument("--hot-py", default="scripts/host/hot.py")
    ap.add_argument("--timeout", type=int, default=15)
    ap.add_argument("--require-associated", action="store_true")
    ap.add_argument("--compat-wave2", action="store_true", help="Accept legacy 35-key Wave-2 telemetry")
    args = ap.parse_args()

    if args.offline_fixture is not None:
        return run_offline_fixtures(args.offline_fixture)

    if args.stdin:
        raw = sys.stdin.read()
    elif args.file is not None:
        raw = args.file.read_text(encoding="utf-8")
    elif args.com7 is not None:
        raw = run_com7_readonly(args.com7, args.hot_py, args.timeout)
    else:
        return run_offline_fixtures("all")

    res = verify_wifi_stats(
        raw,
        require_associated=args.require_associated,
        compat_wave2=args.compat_wave2,
    )
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
