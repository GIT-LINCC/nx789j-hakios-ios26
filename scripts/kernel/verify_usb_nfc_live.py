#!/usr/bin/env python3
"""Strictly read-only, zero-write live & CI verification harness for NX789J USB-C DRD/PD/Thermal & NFC.

Validates verbatim kernel sysctls:
  - hw.nx789j_nfc_probe     (SDA/SCL idle high, 0 I2C writes, VEN standby discipline, chip hint)
  - hw.nx789j_usb_drd_stats (role=device at boot, dev_susp=0, host=0, usb2_lpm=0 -> COM6/COM7 safe)
  - hw.nx789j_usb_pd_stats  (pmic_wr=0, integer power consistency, PPS/EPR bounds)
  - hw.nx789j_chg_thermal   (pmic_wr=0, exact stock nx789j-stock.dts 6-tier FCC cap table, safety)
  - hw.nx789j_nfc_stats     (optional enrichment: i2c_err, chip, nci)

Input modes:
  1. --offline-fixture <all|name>     Deterministic host CI verification (healthy + negative tamper).
  2. --stdin / --bundle-file <path>   Parse combined or unlabeled sysctl output stream.
  3. --nfc-probe / --usb-drd / --usb-pd / --chg-thermal <file>   Individual captured files.
  4. --com7 <COMx> [--hot-py <path>]  Live strictly read-only collection over COM7 (hard write-refusal).

Outputs strict RFC 8259 JSON verdict with schema "nx789j.usbnfc.verify.v1" and readonly=true.
Exit code: 0 = PASS, 1 = FAIL.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import html
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "nx789j.usbnfc.verify.v1"
SERIES_SCHEMA_VERSION = "nx789j.usbnfc.series.v1"
SERIAL_SCHEMA_VERSION = "nx789j.usbnfc.serial.v1"
DIFF_SCHEMA_VERSION = "nx789j.usbnfc.diff.v1"
TREND_SCHEMA_VERSION = "nx789j.usbnfc.trend.v1"
BUNDLE_SCHEMA_VERSION = "nx789j.usbnfc.bundle.v1"
BUNDLE_VERIFY_SCHEMA_VERSION = "nx789j.usbnfc.bundle_verify.v1"

TRANSIENT_COM7_PATTERNS = (
    "busy",
    "timeout",
    "timed out",
    "access is denied",
    "permissionerror",
    "could not open port",
    "hotr",
    "crc",
    "short read",
    "broken pipe",
    "device not ready",
    "resource temporarily unavailable",
    "serialexception",
    "clearcommerror",
    "write timeout",
)

REDLINE_FAIL_CODES = frozenset({
    "DRD_USB2_LPM_ENABLED",
    "DRD_BOOT_NOT_DEVICE",
    "PD_PMIC_WRITE_VIOLATION",
    "THERM_PMIC_WRITE_VIOLATION",
    "NFC_RO_WRITE_VIOLATION",
    "PD_CAPS_PMIC_WR_ZERO",
    "XHCI_PMIC_WR_ZERO",
    "XHCI_USB2_LPM_ZERO",
    "SERIES_SUSTAINED_USB2_LPM_ZERO",
    "SERIES_SUSTAINED_PMIC_WR_ZERO",
    "SERIES_SUSTAINED_NFC_I2C_WR_ZERO",
    "SERIES_SUSTAINED_COM6_COM7_INTACT",
    "SERIAL_COM6_COM7_PRESERVED",
    "SERIAL_ZERO_USB2_LPM",
    "SERIAL_ZERO_FORBIDDEN_PMIC",
    "USB2_LPM_REGRESSION",
    "PMIC_WRITE_REGRESSION",
    "NFC_I2C_WRITE_REGRESSION",
    "COM6_COM7_DROP_REGRESSION",
})

# Stock nx789j-stock.dts qcom,battery_charger qcom,thermal-mitigation 6-tier table (mA)
STOCK_THERMAL_LEVELS: dict[int, tuple[str, int]] = {
    0: ("normal", 13000),
    1: ("mild", 6000),
    2: ("warm", 4000),
    3: ("hot", 2000),
    4: ("severe", 1000),
    5: ("critical", 300),
}

ALLOWED_NFC_HINTS = {"none", "nxp-sn300", "st-st21nfc"}
ALLOWED_NFC_PROBE_STATES = {
    "active_sn300",
    "active_st21",
    "powered_no_ack",
    "powered_bus_low",
    "standby_egpio_island",
    "standby_unpulled",
    "standby_rail_gated",
    "standby_idle",
    "standby_bus_asym",
}

# Strictly read-only COM7 command allowlist (exact command prefixes)
READONLY_COM7_COMMANDS = (
    "sysctl -n hw.nx789j_nfc_probe",
    "sysctl -n hw.nx789j_usb_drd_stats",
    "sysctl -n hw.nx789j_usb_pd_stats",
    "sysctl -n hw.nx789j_chg_thermal",
    "sysctl -n hw.nx789j_nfc_stats",
    "sysctl -n hw.nx789j_usb_pd_caps",
    "sysctl -n hw.nx789j_usb_xhci_stats",
    "sysctl -n hw.nx789j_usb_ncm_stats",
    "sysctl -n hw.nx789j_usb_mtp_stats",
    "sysctl -n hw.nx789j_usb_stats",
)

FORBIDDEN_CMD_PATTERNS = (
    re.compile(r"(?:^|\s)sysctl\s+-w\b"),
    re.compile(r"[;&|`$<>]"),
    re.compile(r"\b(kill|killall|launchctl|reboot|halt|shutdown|rm|dd|tee|chmod|chown|mount)\b"),
    re.compile(r"\b(spmi|0x1ee|s7i|boot_b|vendor_boot_b|lun\s*5|/dev/sdf)\b", re.IGNORECASE),
    re.compile(r"--(write-uri|write-text|apdu|serve|read)\b"),
    re.compile(r"--probe(?!-ro)\b"),
    re.compile(r"hw\.nx789j_(usb_role|nfc_ctl)\s*="),
)


def assert_readonly_command(cmd: str) -> None:
    """Hard write-refusal guard: only strictly read-only telemetry queries may run on COM7."""
    s = cmd.strip()
    if not s:
        raise ValueError("READONLY_VIOLATION: empty command")
    for pat in FORBIDDEN_CMD_PATTERNS:
        if pat.search(s):
            raise ValueError(f"READONLY_VIOLATION: forbidden write/mutation token in {s!r}")
    if s in READONLY_COM7_COMMANDS or s == "/redwood/bin/redwood_nfcd_bridge --probe-ro":
        return
    raise ValueError(f"READONLY_VIOLATION: command not in strict read-only allowlist: {s!r}")


def _parse_int(val: str, field: str) -> int:
    try:
        return int(val, 0)
    except ValueError as exc:
        raise ValueError(f"bad integer for {field}: {val!r}") from exc


def _parse_kv_tokens(line: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for tok in line.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def parse_nfc_probe(line: str) -> dict[str, Any]:
    s = line.strip()
    if ":" in s and "sda=" in s:
        s = s[s.index("sda="):]
    kv = _parse_kv_tokens(s)
    req = ("sda", "scl", "ven", "clkreq", "irq", "egpio", "sn300_ack", "st21_ack", "hint", "i2c_wr")
    missing = [k for k in req if k not in kv]
    if missing:
        raise ValueError(f"hw.nx789j_nfc_probe missing keys: {missing}")
    out: dict[str, Any] = {
        "sda": _parse_int(kv["sda"], "sda"),
        "scl": _parse_int(kv["scl"], "scl"),
        "ven": _parse_int(kv["ven"], "ven"),
        "clkreq": _parse_int(kv["clkreq"], "clkreq"),
        "irq": _parse_int(kv["irq"], "irq"),
        "egpio": _parse_int(kv["egpio"], "egpio"),
        "sn300_ack": _parse_int(kv["sn300_ack"], "sn300_ack"),
        "st21_ack": _parse_int(kv["st21_ack"], "st21_ack"),
        "hint": kv["hint"],
        "i2c_wr": _parse_int(kv["i2c_wr"], "i2c_wr"),
    }
    for opt_k in ("egpio_ap", "i2c_pull", "ese_rst"):
        if opt_k in kv:
            out[opt_k] = _parse_int(kv[opt_k], opt_k)
    if "state" in kv:
        out["state"] = kv["state"]
    return out


def parse_nfc_stats(line: str) -> dict[str, Any]:
    s = line.strip()
    if "chip=" in s:
        s = s[s.index("chip="):]
    kv = _parse_kv_tokens(s)
    req = ("chip", "addr", "pwr", "nci", "poll", "tx", "rx", "i2c_err", "tags", "err")
    missing = [k for k in req if k not in kv]
    if missing:
        raise ValueError(f"hw.nx789j_nfc_stats missing keys: {missing}")
    out: dict[str, Any] = {
        "chip": kv["chip"],
        "addr": _parse_int(kv["addr"], "addr"),
        "pwr": _parse_int(kv["pwr"], "pwr"),
        "nci": _parse_int(kv["nci"], "nci"),
        "poll": _parse_int(kv["poll"], "poll"),
        "tx": _parse_int(kv["tx"], "tx"),
        "rx": _parse_int(kv["rx"], "rx"),
        "i2c_err": _parse_int(kv["i2c_err"], "i2c_err"),
        "tags": _parse_int(kv["tags"], "tags"),
        "err": _parse_int(kv["err"], "err"),
    }
    if "mode" in kv:
        out["mode"] = kv["mode"]
    if "probes" in kv:
        out["probes"] = _parse_int(kv["probes"], "probes")
    return out


def parse_usb_stats(line: str) -> dict[str, Any]:
    s = line.strip()
    if "phase=" in s:
        s = s[s.index("phase="):]
    kv = _parse_kv_tokens(s)
    req = (
        "phase", "speed_mbps", "mps", "trb_max", "com6_tx", "com6_drop", "com6_rx",
        "com7_rdy", "open", "gen", "rx_bytes", "tx_bytes", "tx_chunks", "tx_zlp",
        "rx_pend", "tx_pend", "tx_spsc", "tx_free", "ep9_act", "zlp_pend",
        "tx_err", "rx_err", "rx_ovf", "irq_armed", "susp", "ncm_up", "mtp_act",
    )
    missing = [k for k in req if k not in kv]
    if missing:
        raise ValueError(f"hw.nx789j_usb_stats missing keys: {missing}")
    return {k: _parse_int(kv[k], k) for k in req}


def parse_usb_drd_stats(line: str) -> dict[str, Any]:
    s = line.strip()
    if "role=" in s:
        s = s[s.index("role="):]
    kv = _parse_kv_tokens(s)
    req = (
        "role", "policy", "cc", "gpio61", "scope", "dev_susp", "host", "rptr",
        "sw_host", "sw_dev", "rollbacks", "ucsi_ntf", "alt_ntf", "svid",
        "dp_pin", "hpd", "xhci_noop", "xhci_ports", "usb2_lpm", "err",
    )
    missing = [k for k in req if k not in kv]
    if missing:
        raise ValueError(f"hw.nx789j_usb_drd_stats missing keys: {missing}")
    return {
        "role": kv["role"].lower(),
        "policy": _parse_int(kv["policy"], "policy"),
        "cc": _parse_int(kv["cc"], "cc"),
        "gpio61": _parse_int(kv["gpio61"], "gpio61"),
        "scope": _parse_int(kv["scope"], "scope"),
        "dev_susp": _parse_int(kv["dev_susp"], "dev_susp"),
        "host": _parse_int(kv["host"], "host"),
        "rptr": _parse_int(kv["rptr"], "rptr"),
        "sw_host": _parse_int(kv["sw_host"], "sw_host"),
        "sw_dev": _parse_int(kv["sw_dev"], "sw_dev"),
        "rollbacks": _parse_int(kv["rollbacks"], "rollbacks"),
        "ucsi_ntf": _parse_int(kv["ucsi_ntf"], "ucsi_ntf"),
        "alt_ntf": _parse_int(kv["alt_ntf"], "alt_ntf"),
        "svid": _parse_int(kv["svid"], "svid"),
        "dp_pin": _parse_int(kv["dp_pin"], "dp_pin"),
        "hpd": _parse_int(kv["hpd"], "hpd"),
        "xhci_noop": _parse_int(kv["xhci_noop"], "xhci_noop"),
        "xhci_ports": _parse_int(kv["xhci_ports"], "xhci_ports"),
        "usb2_lpm": _parse_int(kv["usb2_lpm"], "usb2_lpm"),
        "err": _parse_int(kv["err"], "err"),
    }


def parse_usb_pd_stats(line: str) -> dict[str, Any]:
    s = line.strip()
    if "online=" in s:
        s = s[s.index("online="):]
    kv = _parse_kv_tokens(s)
    req = (
        "online", "proto", "pps", "epr", "live_mv", "live_ma", "live_mw",
        "neg_mv", "neg_ma", "neg_mw", "max_mv", "max_ma", "max_w", "icl_ma",
        "pdo_pos", "src_pdos", "pps_pdos", "cc", "temp_dc", "rdo", "pmic_wr",
    )
    missing = [k for k in req if k not in kv]
    if missing:
        raise ValueError(f"hw.nx789j_usb_pd_stats missing keys: {missing}")
    out = {
        "online": _parse_int(kv["online"], "online"),
        "proto": kv["proto"],
        "pps": _parse_int(kv["pps"], "pps"),
        "epr": _parse_int(kv["epr"], "epr"),
        "live_mv": _parse_int(kv["live_mv"], "live_mv"),
        "live_ma": _parse_int(kv["live_ma"], "live_ma"),
        "live_mw": _parse_int(kv["live_mw"], "live_mw"),
        "neg_mv": _parse_int(kv["neg_mv"], "neg_mv"),
        "neg_ma": _parse_int(kv["neg_ma"], "neg_ma"),
        "neg_mw": _parse_int(kv["neg_mw"], "neg_mw"),
        "max_mv": _parse_int(kv["max_mv"], "max_mv"),
        "max_ma": _parse_int(kv["max_ma"], "max_ma"),
        "max_w": _parse_int(kv["max_w"], "max_w"),
        "icl_ma": _parse_int(kv["icl_ma"], "icl_ma"),
        "pdo_pos": _parse_int(kv["pdo_pos"], "pdo_pos"),
        "src_pdos": _parse_int(kv["src_pdos"], "src_pdos"),
        "pps_pdos": _parse_int(kv["pps_pdos"], "pps_pdos"),
        "cc": kv["cc"],
        "temp_dc": _parse_int(kv["temp_dc"], "temp_dc"),
        "rdo": _parse_int(kv["rdo"], "rdo"),
        "pmic_wr": _parse_int(kv["pmic_wr"], "pmic_wr"),
    }
    for opt_k in ("sink_pdos", "sink_pps"):
        if opt_k in kv:
            out[opt_k] = _parse_int(kv[opt_k], opt_k)
    return out


def parse_chg_thermal(line: str) -> dict[str, Any]:
    s = line.strip()
    if "level=" in s:
        s = s[s.index("level="):]
    kv = _parse_kv_tokens(s)
    req = (
        "level", "batt_c", "health", "dark", "chg", "cap_ma",
        "icl_ma", "live_ma", "adsp_throt", "over_ma", "trans", "pmic_wr",
    )
    missing = [k for k in req if k not in kv]
    if missing:
        raise ValueError(f"hw.nx789j_chg_thermal missing keys: {missing}")
    m = re.fullmatch(r"(\d+)\(([a-z]+)\)", kv["level"])
    if not m:
        raise ValueError(f"bad level format in hw.nx789j_chg_thermal: {kv['level']!r}")
    batt_c_raw = kv["batt_c"]
    batt_deci_c: int | None
    if batt_c_raw == "na":
        batt_deci_c = None
    else:
        bm = re.fullmatch(r"(-?)(\d+)\.(\d)", batt_c_raw)
        if not bm:
            raise ValueError(f"bad batt_c format: {batt_c_raw!r}")
        sign = -1 if bm.group(1) == "-" else 1
        batt_deci_c = sign * (int(bm.group(2)) * 10 + int(bm.group(3)))
    return {
        "level": int(m.group(1)),
        "level_name": m.group(2),
        "batt_c": batt_c_raw,
        "batt_deci_c": batt_deci_c,
        "health": _parse_int(kv["health"], "health"),
        "dark": _parse_int(kv["dark"], "dark"),
        "chg": _parse_int(kv["chg"], "chg"),
        "cap_ma": _parse_int(kv["cap_ma"], "cap_ma"),
        "icl_ma": _parse_int(kv["icl_ma"], "icl_ma"),
        "live_ma": _parse_int(kv["live_ma"], "live_ma"),
        "adsp_throt": _parse_int(kv["adsp_throt"], "adsp_throt"),
        "over_ma": _parse_int(kv["over_ma"], "over_ma"),
        "trans": _parse_int(kv["trans"], "trans"),
        "pmic_wr": _parse_int(kv["pmic_wr"], "pmic_wr"),
    }


def parse_usb_pd_caps(line: str) -> dict[str, Any]:
    """Parse hw.nx789j_usb_pd_caps (rwpd_format_caps: 'none (src_pdos=0 pmic_wr=0)' or semicolon PDO list)."""
    s = line.strip()
    if not s:
        raise ValueError("empty hw.nx789j_usb_pd_caps line")
    m_none = re.fullmatch(r"none\s*\(\s*(?:src_pdos|sink_pdos)=(\d+)\s+pmic_wr=(\d+)\s*\)", s)
    if m_none:
        return {
            "pdo_count": int(m_none.group(1)),
            "pps_count": 0,
            "epr_avs_count": 0,
            "max_mv": 0,
            "max_ma": 0,
            "max_w": 0,
            "pmic_wr": int(m_none.group(2)),
            "entries": [],
        }
    entries: list[dict[str, Any]] = []
    max_mv = 0
    max_ma = 0
    max_w = 0
    pps_cnt = 0
    avs_cnt = 0
    for raw_part in s.split(";"):
        part = raw_part.strip()
        if not part:
            continue
        m_fix = re.fullmatch(r"PDO(\d+):FIX\s+(\d+)mV\s+(\d+)mA", part)
        m_pps = re.fullmatch(r"PDO(\d+):(PPS|VAR)\s+(\d+)-(\d+)mV\s+(\d+)mA", part)
        m_avs = re.fullmatch(r"PDO(\d+):AVS\s+(\d+)-(\d+)mV\s+(\d+)W", part)
        m_bat = re.fullmatch(r"PDO(\d+):BAT\s+(\d+)-(\d+)mV\s+(\d+)mW", part)
        if m_fix:
            mv, ma = int(m_fix.group(2)), int(m_fix.group(3))
            w = (mv * ma + 500000) // 1000000
            entries.append({"pos": int(m_fix.group(1)), "kind": "FIX", "min_mv": mv, "max_mv": mv, "max_ma": ma, "max_w": w})
            max_mv, max_ma, max_w = max(max_mv, mv), max(max_ma, ma), max(max_w, w)
        elif m_pps:
            kind = m_pps.group(2)
            lo_mv, hi_mv, ma = int(m_pps.group(3)), int(m_pps.group(4)), int(m_pps.group(5))
            if lo_mv > hi_mv:
                raise ValueError(f"inverted voltage range in {part!r}")
            w = (hi_mv * ma + 500000) // 1000000
            entries.append({"pos": int(m_pps.group(1)), "kind": kind, "min_mv": lo_mv, "max_mv": hi_mv, "max_ma": ma, "max_w": w})
            max_mv, max_ma, max_w = max(max_mv, hi_mv), max(max_ma, ma), max(max_w, w)
            if kind == "PPS":
                pps_cnt += 1
        elif m_avs:
            lo_mv, hi_mv, w = int(m_avs.group(2)), int(m_avs.group(3)), int(m_avs.group(4))
            if lo_mv > hi_mv:
                raise ValueError(f"inverted AVS range in {part!r}")
            entries.append({"pos": int(m_avs.group(1)), "kind": "AVS", "min_mv": lo_mv, "max_mv": hi_mv, "max_ma": 0, "max_w": w})
            max_mv, max_w = max(max_mv, hi_mv), max(max_w, w)
            avs_cnt += 1
            pps_cnt += 1
        elif m_bat:
            lo_mv, hi_mv, mw = int(m_bat.group(2)), int(m_bat.group(3)), int(m_bat.group(4))
            if lo_mv > hi_mv:
                raise ValueError(f"inverted BAT range in {part!r}")
            w = (mw + 500) // 1000
            entries.append({"pos": int(m_bat.group(1)), "kind": "BAT", "min_mv": lo_mv, "max_mv": hi_mv, "max_ma": 0, "max_w": w})
            max_mv, max_w = max(max_mv, hi_mv), max(max_w, w)
        else:
            raise ValueError(f"unrecognized PDO entry in hw.nx789j_usb_pd_caps: {part!r}")
    if not entries:
        raise ValueError(f"no valid PDO entries parsed from {s!r}")
    return {
        "pdo_count": len(entries),
        "pps_count": pps_cnt,
        "epr_avs_count": avs_cnt,
        "max_mv": max_mv,
        "max_ma": max_ma,
        "max_w": max_w,
        "pmic_wr": 0,
        "entries": entries,
    }


def parse_usb_xhci_stats(line: str) -> dict[str, Any]:
    """Parse hw.nx789j_usb_xhci_stats (rxhci_format_stats)."""
    kv = _parse_kv_tokens(line)
    int_keys = (
        "running", "halted", "dma_contig", "gsnpsid_ok", "ports", "active_slots",
        "noop", "msc", "msc_ro", "hid", "uac2", "usb2_lpm", "pmic_wr", "err",
    )
    out: dict[str, Any] = {}
    for k in int_keys:
        if k not in kv:
            raise ValueError(f"hw.nx789j_usb_xhci_stats missing key {k!r}")
        out[k] = _parse_int(kv[k], k)
    if "otg_preflight" not in kv:
        raise ValueError("hw.nx789j_usb_xhci_stats missing key 'otg_preflight'")
    out["otg_preflight"] = kv["otg_preflight"]
    return out


def parse_usb_ncm_stats(line: str) -> dict[str, Any]:
    """Parse hw.nx789j_usb_ncm_stats (Wave 17 CDC-NCM 1.0 en1 telemetry)."""
    kv = _parse_kv_tokens(line)
    int_keys = (
        "en", "link", "alt", "speed_mbps", "ntb_max", "filt", "txf", "gen",
        "rx_ntb", "rx_pkt", "rx_bytes", "rx_drop",
        "tx_ntb", "tx_pkt", "tx_bytes", "tx_drop", "link_ev",
    )
    out: dict[str, Any] = {}
    for k in int_keys:
        if k not in kv:
            raise ValueError(f"hw.nx789j_usb_ncm_stats missing key {k!r}")
        out[k] = _parse_int(kv[k], k)
    for sk in ("if", "mac"):
        if sk not in kv:
            raise ValueError(f"hw.nx789j_usb_ncm_stats missing key {sk!r}")
        out[sk] = kv[sk]
    for opt_k in ("rsn", "reqs", "stalls", "notif_tx", "notif_st", "ep11", "rx_err", "tx_err", "ip_st", "dhcp_rx", "dhcp_tx", "tx_zc", "rx_zc"):
        if opt_k in kv:
            out[opt_k] = _parse_int(kv[opt_k], opt_k)
    return out


def parse_usb_mtp_stats(line: str) -> dict[str, Any]:
    """Parse hw.nx789j_usb_mtp_stats (Wave 18 USB MTP 1.1 /dev/redwood-mtp telemetry)."""
    kv = _parse_kv_tokens(line)
    int_keys = (
        "en", "open", "active", "mps", "gen", "cancel", "fifo",
        "rx_bytes", "tx_bytes", "resets", "drops",
    )
    out: dict[str, Any] = {}
    for k in int_keys:
        if k not in kv:
            raise ValueError(f"hw.nx789j_usb_mtp_stats missing key {k!r}")
        out[k] = _parse_int(kv[k], k)
    return out


def extract_bundle_lines(text: str) -> dict[str, str]:
    """Extract raw sysctl lines from combined labeled or unlabeled capture text."""
    found: dict[str, str] = {}
    pending_key: str | None = None
    for raw in text.splitlines():
        ln = raw.strip()
        if not ln:
            continue
        hdr = re.match(r"^===+\s*(hw\.nx789j_[a-z0-9_]+)\s*===+$", ln)
        if hdr:
            pending_key = hdr.group(1)
            continue
        pref = re.match(r"^(hw\.nx789j_[a-z0-9_]+)\s*[:=]\s*(.+)$", ln)
        if pref:
            found[pref.group(1)] = pref.group(2).strip()
            pending_key = None
            continue
        if pending_key is not None:
            found[pending_key] = ln
            pending_key = None
            continue
        # Auto-classify unlabeled sysctl lines by their unique leading keys
        if "sda=" in ln and "scl=" in ln and "i2c_wr=" in ln:
            found["hw.nx789j_nfc_probe"] = ln
        elif "role=" in ln and "dev_susp=" in ln and "xhci_noop=" in ln:
            found["hw.nx789j_usb_drd_stats"] = ln
        elif "online=" in ln and "proto=" in ln and "rdo=" in ln:
            found["hw.nx789j_usb_pd_stats"] = ln
        elif "level=" in ln and "cap_ma=" in ln and "adsp_throt=" in ln:
            found["hw.nx789j_chg_thermal"] = ln
        elif "chip=" in ln and "addr=" in ln and "i2c_err=" in ln:
            found["hw.nx789j_nfc_stats"] = ln
        elif "otg_preflight=" in ln and "dma_contig=" in ln and "msc_ro=" in ln:
            found["hw.nx789j_usb_xhci_stats"] = ln
        elif "if=" in ln and "ntb_max=" in ln and "rx_ntb=" in ln and "tx_ntb=" in ln:
            found["hw.nx789j_usb_ncm_stats"] = ln
        elif "en=" in ln and "open=" in ln and "fifo=" in ln and "resets=" in ln and "drops=" in ln:
            found["hw.nx789j_usb_mtp_stats"] = ln
        elif "phase=" in ln and "com7_rdy=" in ln and "trb_max=" in ln and "tx_zlp=" in ln:
            found["hw.nx789j_usb_stats"] = ln
        elif ln.startswith("PDO1:") or ln.startswith("none (src_pdos="):
            found["hw.nx789j_usb_pd_caps"] = ln
    return found


def _nfc_i2c_bus_ok(nfc: dict[str, Any]) -> bool:
    """True when SDA/SCL are idle-high (1/1) OR cleanly power-gated OFF in standby (ven=0 & 0/0, NX789J live boot)."""
    sda, scl, ven = int(nfc["sda"]), int(nfc["scl"]), int(nfc["ven"])
    if sda == 1 and scl == 1:
        return True
    return ven == 0 and sda == 0 and scl == 0


def verify_snapshot(
    raw_lines: dict[str, str],
    *,
    allow_host: bool = False,
    source: str = "stdin",
) -> dict[str, Any]:
    """Validate all 4 required USB/NFC sysctls + optional nfc_stats into strict JSON verdict."""
    checks: list[dict[str, Any]] = []
    parsed: dict[str, Any] = {}
    failures: list[str] = []

    def rec(code: str, ok: bool, detail: str) -> None:
        checks.append({"code": code, "ok": bool(ok), "detail": detail})
        if not ok:
            failures.append(code)

    required = (
        ("hw.nx789j_nfc_probe", parse_nfc_probe),
        ("hw.nx789j_usb_drd_stats", parse_usb_drd_stats),
        ("hw.nx789j_usb_pd_stats", parse_usb_pd_stats),
        ("hw.nx789j_chg_thermal", parse_chg_thermal),
    )
    for key, parser in required:
        if key not in raw_lines:
            rec("SCHEMA_PARSE_ERROR", False, f"missing required sysctl {key}")
            continue
        try:
            parsed[key] = parser(raw_lines[key])
            rec(f"PARSE_{key}", True, "parsed cleanly")
        except ValueError as exc:
            rec("SCHEMA_PARSE_ERROR", False, f"{key}: {exc}")

    for opt_key, opt_parser in (
        ("hw.nx789j_nfc_stats", parse_nfc_stats),
        ("hw.nx789j_usb_pd_caps", parse_usb_pd_caps),
        ("hw.nx789j_usb_xhci_stats", parse_usb_xhci_stats),
        ("hw.nx789j_usb_ncm_stats", parse_usb_ncm_stats),
        ("hw.nx789j_usb_stats", parse_usb_stats),
    ):
        if opt_key in raw_lines:
            try:
                parsed[opt_key] = opt_parser(raw_lines[opt_key])
                rec(f"PARSE_{opt_key}", True, "parsed cleanly")
            except ValueError as exc:
                rec("SCHEMA_PARSE_ERROR", False, f"{opt_key}: {exc}")

    # 1. NFC RO Probe invariants
    nfc = parsed.get("hw.nx789j_nfc_probe")
    if nfc is not None:
        rec("NFC_RO_WRITE_VIOLATION", nfc["i2c_wr"] == 0, f"i2c_wr={nfc['i2c_wr']} (must be 0)")
        rec("NFC_I2C_BUS_STUCK", _nfc_i2c_bus_ok(nfc),
            f"sda={nfc['sda']} scl={nfc['scl']} ven={nfc['ven']} (expect 1/1 idle-high, or 0/0 rail-gated when ven=0)")
        rec("NFC_HINT_ENUM", nfc["hint"] in ALLOWED_NFC_HINTS, f"hint={nfc['hint']}")
        rec("NFC_EGPIO_RANGE", 0 <= nfc["egpio"] <= 0x1F, f"egpio={nfc['egpio']:#x}")
        if "egpio_ap" in nfc:
            ap_ok = 0 <= nfc["egpio_ap"] <= 0x1F and (nfc["egpio_ap"] & ~nfc["egpio"]) == 0
            rec("NFC_EGPIO_AP_RANGE", ap_ok, f"egpio_ap={nfc['egpio_ap']:#x} egpio={nfc['egpio']:#x}")
        if "i2c_pull" in nfc:
            rec("NFC_I2C_PULL_RANGE", 0 <= nfc["i2c_pull"] <= 0x3, f"i2c_pull={nfc['i2c_pull']:#x}")
        if "ese_rst" in nfc:
            rec("NFC_ESE_RST_RANGE", nfc["ese_rst"] in (0, 1), f"ese_rst={nfc['ese_rst']}")
        if "state" in nfc:
            st_s = nfc["state"]
            st_ok = (
                st_s in ALLOWED_NFC_PROBE_STATES
                and (st_s.startswith("standby_") if nfc["ven"] == 0 else (st_s.startswith("active_") or st_s.startswith("powered_")))
            )
            rec("NFC_PROBE_STATE_VALID", st_ok, f"ven={nfc['ven']} state={st_s}")
        if nfc["ven"] == 0:
            rec("NFC_STANDBY_NO_ACK", nfc["sn300_ack"] == 0 and nfc["st21_ack"] == 0,
                f"ven=0 requires sn300_ack=0 st21_ack=0, got {nfc['sn300_ack']}/{nfc['st21_ack']}")
        else:
            hint_ok = True
            if nfc["sn300_ack"] == 1:
                hint_ok = nfc["hint"] == "nxp-sn300"
            elif nfc["st21_ack"] == 1:
                hint_ok = nfc["hint"] == "st-st21nfc"
            rec("NFC_POWERED_HINT_MATCH", hint_ok,
                f"ven=1 sn300_ack={nfc['sn300_ack']} st21_ack={nfc['st21_ack']} hint={nfc['hint']}")

    # 2. USB-C DRD invariants (COM6/COM7 zero-regression & USB2 LPM=0 redline)
    drd = parsed.get("hw.nx789j_usb_drd_stats")
    if drd is not None:
        rec("DRD_USB2_LPM_ENABLED", drd["usb2_lpm"] == 0, f"usb2_lpm={drd['usb2_lpm']} (hard redline: 0)")
        rec("DRD_ROLE_ENUM", drd["role"] in ("device", "host"), f"role={drd['role']}")
        rec("DRD_POLICY_ENUM", drd["policy"] in (0, 1, 2), f"policy={drd['policy']}")
        rec("DRD_RPTR_ENUM", drd["rptr"] in (0, 1, 2), f"rptr={drd['rptr']}")
        if not allow_host:
            rec("DRD_BOOT_NOT_DEVICE",
                drd["role"] == "device" and drd["dev_susp"] == 0 and drd["host"] == 0,
                f"role={drd['role']} dev_susp={drd['dev_susp']} host={drd['host']} (COM6/COM7 must stay active)")
        else:
            state_ok = (drd["dev_susp"] == 0 and drd["host"] == 0) if drd["role"] == "device" else (drd["dev_susp"] == 1)
            rec("DRD_ROLE_STATE_CONSISTENT", state_ok,
                f"role={drd['role']} dev_susp={drd['dev_susp']} host={drd['host']}")
        rec("DRD_LAST_ERR_ZERO", drd["err"] == 0, f"err={drd['err']}")

    # 3. USB-PD / PPS telemetry invariants (0 PMIC writes)
    pd = parsed.get("hw.nx789j_usb_pd_stats")
    if pd is not None:
        rec("PD_PMIC_WRITE_VIOLATION", pd["pmic_wr"] == 0, f"pmic_wr={pd['pmic_wr']} (hard redline: 0)")
        rec("PD_FLAGS_RANGE",
            pd["online"] in (0, 1) and pd["pps"] in (0, 1) and pd["epr"] in (0, 1),
            f"online={pd['online']} pps={pd['pps']} epr={pd['epr']}")
        rec("PD_ELECTRICAL_BOUNDS",
            0 <= pd["live_mv"] <= 30000 and 0 <= pd["live_ma"] <= 15000 and 0 <= pd["live_mw"] <= 160000,
            f"mv={pd['live_mv']} ma={pd['live_ma']} mw={pd['live_mw']}")
        expected_mw = (pd["live_mv"] * pd["live_ma"]) // 1000
        rec("PD_POWER_MATH", abs(pd["live_mw"] - expected_mw) <= 5,
            f"live_mw={pd['live_mw']} expected={expected_mw}")
        tdc = pd["temp_dc"]
        rec("PD_TEMP_BOUNDS", tdc == -2730 or (-200 <= tdc <= 1000),
            f"temp_dc={tdc} (expect -200..1000 deci-C or -2730 cold-boot sentinel)")
        if pd["online"] == 0:
            rec("PD_OFFLINE_CLEAR", pd["pps"] == 0 and pd["epr"] == 0,
                f"online=0 requires pps=0 epr=0, got pps={pd['pps']} epr={pd['epr']}")
        if "sink_pdos" in pd or "sink_pps" in pd:
            sp = pd.get("sink_pdos", 0)
            spps = pd.get("sink_pps", 0)
            rec("PD_SINK_CAPS_BOUNDS", 0 <= spps <= sp <= 8,
                f"sink_pdos={sp} sink_pps={spps}")

    # 4. Fast-charge thermal-throttling policy invariants (stock DT 6-tier table, 0 PMIC writes)
    th = parsed.get("hw.nx789j_chg_thermal")
    if th is not None:
        rec("THERM_PMIC_WRITE_VIOLATION", th["pmic_wr"] == 0, f"pmic_wr={th['pmic_wr']} (hard redline: 0)")
        tier = STOCK_THERMAL_LEVELS.get(th["level"])
        rec("THERM_TIER_VALID", tier is not None and tier[0] == th["level_name"],
            f"level={th['level']}({th['level_name']})")
        rec("THERM_CAP_STOCK_DT_MATCH", tier is not None and th["cap_ma"] == tier[1],
            f"cap_ma={th['cap_ma']} expected={tier[1] if tier else 'invalid'}")
        rec("THERM_FLAGS_RANGE",
            th["dark"] in (0, 1) and th["chg"] in (0, 1) and th["adsp_throt"] in (0, 1),
            f"dark={th['dark']} chg={th['chg']} adsp_throt={th['adsp_throt']}")
        exp_over = max(0, th["live_ma"] - th["cap_ma"]) if th["chg"] == 1 else 0
        rec("THERM_OVERBUDGET_MATH", th["over_ma"] == exp_over,
            f"over_ma={th['over_ma']} expected={exp_over}")
        rec("THERMAL_CRITICAL_OVERBUDGET",
            not (th["level"] == 5 and th["chg"] == 1 and th["over_ma"] > 500),
            f"level={th['level']} chg={th['chg']} live_ma={th['live_ma']} cap_ma={th['cap_ma']} over_ma={th['over_ma']}")

    # 5. Cross-sysctl consistency
    if pd is not None and th is not None:
        rec("CROSS_ONLINE_MATCH", pd["online"] == th["chg"],
            f"pd.online={pd['online']} thermal.chg={th['chg']}")
        if pd["online"] == 1 and th["batt_deci_c"] is not None:
            tdc_ok = -200 <= pd["temp_dc"] <= 1000
            rec("PD_TEMP_ONLINE_POPULATED", tdc_ok,
                f"online=1 batt_deci_c={th['batt_deci_c']} pd.temp_dc={pd['temp_dc']} (must fuse live temp, not -2730)")

    # 6. Optional NFC stats check
    nstats = parsed.get("hw.nx789j_nfc_stats")
    if nstats is not None:
        rec("NFC_STATS_NO_I2C_ERR", nstats["i2c_err"] == 0, f"i2c_err={nstats['i2c_err']}")
        if "mode" in nstats:
            m_ok = nstats["mode"] in ("standby", "active", "probed_none") and nstats.get("probes", 0) >= 0
            rec("NFC_STATS_MODE_VALID", m_ok, f"mode={nstats['mode']} probes={nstats.get('probes', 0)}")

    # 6b. Optional Wave 28 USB COM6/COM7 core telemetry check (hw.nx789j_usb_stats)
    ustats = parsed.get("hw.nx789j_usb_stats")
    if ustats is not None:
        trb_ok = (
            ustats["speed_mbps"] in (0, 12, 480, 5000)
            and ustats["mps"] in (0, 64, 512, 1024)
            and ustats["trb_max"] in (0, 4096, 32768)
            and (ustats["speed_mbps"] != 480 or ustats["trb_max"] == 4096)
        )
        rec("USB_COM7_SPEED_TRB_VALID", trb_ok,
            f"speed_mbps={ustats['speed_mbps']} mps={ustats['mps']} trb_max={ustats['trb_max']}")
        rec("USB_COM7_ZERO_ERRORS",
            ustats["tx_err"] == 0 and ustats["rx_err"] == 0 and ustats["rx_ovf"] == 0,
            f"tx_err={ustats['tx_err']} rx_err={ustats['rx_err']} rx_ovf={ustats['rx_ovf']}")
        cnt_ok = all(
            ustats[k] >= 0 for k in ("rx_bytes", "tx_bytes", "tx_chunks", "tx_zlp", "rx_pend", "tx_pend", "tx_spsc", "tx_free")
        )
        rec("USB_COUNTERS_NONNEG", cnt_ok,
            f"com7_rdy={ustats['com7_rdy']} rx_bytes={ustats['rx_bytes']} tx_bytes={ustats['tx_bytes']} tx_zlp={ustats['tx_zlp']}")

    # 7. Optional USB-PD PDO/PPS/EPR capabilities audit (hw.nx789j_usb_pd_caps, 0 PMIC writes)
    pdcaps = parsed.get("hw.nx789j_usb_pd_caps")
    if pdcaps is not None:
        rec("PD_CAPS_PMIC_WR_ZERO", pdcaps["pmic_wr"] == 0, f"pmic_wr={pdcaps['pmic_wr']} (must be 0)")
        rec("PD_CAPS_BOUNDS",
            0 <= pdcaps["max_mv"] <= 48000 and 0 <= pdcaps["max_ma"] <= 10000 and 0 <= pdcaps["max_w"] <= 240,
            f"pdos={pdcaps['pdo_count']} pps={pdcaps['pps_count']} avs={pdcaps['epr_avs_count']} max_mv={pdcaps['max_mv']} max_w={pdcaps['max_w']}")
        if pd is not None and pd["src_pdos"] > 0:
            rec("PD_CAPS_CONSISTENT_WITH_STATS",
                pdcaps["pdo_count"] == pd["src_pdos"] and pdcaps["pps_count"] == pd["pps_pdos"],
                f"caps={pdcaps['pdo_count']}/{pdcaps['pps_count']} stats={pd['src_pdos']}/{pd['pps_pdos']}")

    # 7b. Optional USB-PD SinkCap capabilities audit (hw.nx789j_usb_pd_sink_caps, 0 PMIC writes)
    if "hw.nx789j_usb_pd_sink_caps" in raw_lines:
        try:
            pdsink = parse_usb_pd_caps(raw_lines["hw.nx789j_usb_pd_sink_caps"])
            parsed["hw.nx789j_usb_pd_sink_caps"] = pdsink
        except ValueError as exc:
            rec("PD_SINK_CAPS_PARSE_ERROR", False, str(exc))
            pdsink = None
    else:
        pdsink = None
    if pdsink is not None:
        rec("PD_SINK_CAPS_PMIC_WR_ZERO", pdsink["pmic_wr"] == 0,
            f"pmic_wr={pdsink['pmic_wr']} (must be 0)")
        rec("PD_SINK_CAPS_RANGE",
            0 <= pdsink["max_mv"] <= 48000 and 0 <= pdsink["max_ma"] <= 10000 and 0 <= pdsink["max_w"] <= 240,
            f"sink_pdos={pdsink['pdo_count']} sink_pps={pdsink['pps_count']} max_mv={pdsink['max_mv']} max_w={pdsink['max_w']}")
        if pd is not None and "sink_pdos" in pd and pd["sink_pdos"] > 0:
            rec("PD_SINK_CAPS_CONSISTENT",
                pdsink["pdo_count"] == pd["sink_pdos"] and pdsink["pps_count"] == pd.get("sink_pps", 0),
                f"sink_caps={pdsink['pdo_count']}/{pdsink['pps_count']} stats={pd['sink_pdos']}/{pd.get('sink_pps', 0)}")

    # 8. Optional xHCI OTG read-only preflight & host class audit (hw.nx789j_usb_xhci_stats)
    xhci = parsed.get("hw.nx789j_usb_xhci_stats")
    if xhci is not None:
        rec("XHCI_PMIC_WR_ZERO", xhci["pmic_wr"] == 0, f"pmic_wr={xhci['pmic_wr']} (must be 0)")
        rec("XHCI_USB2_LPM_ZERO", xhci["usb2_lpm"] == 0, f"usb2_lpm={xhci['usb2_lpm']} (hard redline: 0)")
        rec("XHCI_DMA_CONTIG", xhci["dma_contig"] == 1, f"dma_contig={xhci['dma_contig']} (must be 1)")
        rec("XHCI_MSC_RO_DEFAULT", xhci["msc_ro"] == 1, f"msc_ro={xhci['msc_ro']} (read-only MSC safety default)")
        rec("XHCI_PREFLIGHT_VALID", xhci["otg_preflight"] in ("ready", "standby"),
            f"otg_preflight={xhci['otg_preflight']} gsnpsid_ok={xhci['gsnpsid_ok']}")
        if not allow_host:
            rec("XHCI_IDLE_CONSISTENT", xhci["running"] == 0 and xhci["err"] == 0,
                f"running={xhci['running']} halted={xhci['halted']} err={xhci['err']}")
        else:
            cls_ok = (xhci["active_slots"] > 0) if (xhci["msc"] + xhci["hid"] + xhci["uac2"] > 0) else True
            rec("XHCI_HOST_CLASS_CONSISTENT", cls_ok and xhci["err"] == 0,
                f"running={xhci['running']} slots={xhci['active_slots']} msc={xhci['msc']} hid={xhci['hid']} uac2={xhci['uac2']} err={xhci['err']}")

    # 9. Optional Wave 17 CDC-NCM 1.0 Ethernet (en1) read-only telemetry audit
    ncm = parsed.get("hw.nx789j_usb_ncm_stats")
    if ncm is not None:
        mac_ok = bool(re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", ncm["mac"].lower()))
        rec("NCM_IFNET_IDENTITY", ncm["if"] in ("en1", "none") and mac_ok and ncm["en"] in (0, 1),
            f"if={ncm['if']} en={ncm['en']} mac={ncm['mac']}")
        ntb_ok = (ncm["ntb_max"] == 0 and ncm["en"] == 0) or (2048 <= ncm["ntb_max"] <= 16384)
        rec("NCM_NTB16_BOUNDS", ntb_ok, f"ntb_max={ncm['ntb_max']} (expect 2048..16384)")
        link_ok = (
            ncm["link"] in (0, 1)
            and ncm["alt"] in (0, 1)
            and ncm["speed_mbps"] in (0, 12, 480, 5000)
            and (ncm["link"] == 0 or (ncm["alt"] == 1 and ncm["en"] == 1 and ncm["speed_mbps"] > 0))
        )
        rec("NCM_LINK_ALT_CONSISTENT", link_ok,
            f"link={ncm['link']} alt={ncm['alt']} speed_mbps={ncm['speed_mbps']} en={ncm['en']}")
        cnt_ok = all(
            ncm[k] >= 0 for k in ("rx_ntb", "rx_pkt", "rx_bytes", "rx_drop", "tx_ntb", "tx_pkt", "tx_bytes", "tx_drop")
        )
        rec("NCM_COUNTERS_NONNEG", cnt_ok,
            f"rx={ncm['rx_ntb']}/{ncm['rx_pkt']}/{ncm['rx_bytes']}B tx={ncm['tx_ntb']}/{ncm['tx_pkt']}/{ncm['tx_bytes']}B")
        if "tx_zc" in ncm or "rx_zc" in ncm:
            tx_zc = ncm.get("tx_zc", 0)
            rx_zc = ncm.get("rx_zc", 0)
            dhcp_tx = ncm.get("dhcp_tx", 0)
            dhcp_rx = ncm.get("dhcp_rx", 0)
            zc_ok = (
                0 <= tx_zc <= ncm["tx_pkt"]
                and 0 <= rx_zc <= ncm["rx_pkt"]
                and (ncm["tx_pkt"] <= dhcp_tx + 4 or tx_zc > 0)
                and (ncm["rx_pkt"] <= dhcp_rx + 4 or rx_zc > 0)
            )
            rec("NCM_ZCOPY_CONSISTENT", zc_ok,
                f"tx_zc={tx_zc}/{ncm['tx_pkt']} rx_zc={rx_zc}/{ncm['rx_pkt']}")

    # 8. Optional Wave 18 USB MTP 1.1 (/dev/redwood-mtp) telemetry
    if "hw.nx789j_usb_mtp_stats" in raw_lines:
        try:
            mtp = parse_usb_mtp_stats(raw_lines["hw.nx789j_usb_mtp_stats"])
            parsed["hw.nx789j_usb_mtp_stats"] = mtp
        except ValueError as exc:
            rec("MTP_STATS_PARSE_ERROR", False, str(exc))
            mtp = None
    else:
        mtp = None
    if mtp is not None:
        rec("MTP_BOOL_FLAGS",
            mtp["en"] in (0, 1) and mtp["open"] in (0, 1) and mtp["active"] in (0, 1),
            f"en={mtp['en']} open={mtp['open']} active={mtp['active']}")
        rec("MTP_ACTIVE_REQUIRES_ENABLED",
            not (mtp["active"] == 1 and mtp["en"] == 0),
            f"en={mtp['en']} active={mtp['active']}")
        rec("MTP_MAX_PACKET_VALID",
            mtp["mps"] in (64, 512, 1024),
            f"mps={mtp['mps']}")
        rec("MTP_TXFIFO_NONNEG",
            mtp["fifo"] >= 0 and (mtp["en"] == 0 or mtp["fifo"] == 0 or mtp["fifo"] >= 64),
            f"fifo={mtp['fifo']} words")
        cnt_ok = all(mtp[k] >= 0 for k in ("gen", "cancel", "rx_bytes", "tx_bytes", "resets", "drops"))
        rec("MTP_COUNTERS_NONNEG", cnt_ok,
            f"rx={mtp['rx_bytes']}B tx={mtp['tx_bytes']}B resets={mtp['resets']} drops={mtp['drops']}")
        rec("MTP_ZERO_DROPS", mtp["drops"] == 0, f"drops={mtp['drops']} (expect 0)")
        rec("MTP_ENUM_NO_RX_STALL",
            not (mtp["en"] == 1 and mtp["open"] == 1 and mtp["active"] == 1 and
                 mtp["rx_bytes"] > 0 and mtp["tx_bytes"] == 0),
            f"en={mtp['en']} open={mtp['open']} active={mtp['active']} rx={mtp['rx_bytes']}B tx={mtp['tx_bytes']}B resets={mtp['resets']}")

    verdict = "PASS" if not failures else "FAIL"
    return {
        "schema": SCHEMA_VERSION,
        "readonly": True,
        "source": source,
        "verdict": verdict,
        "checks_passed": sum(1 for c in checks if c["ok"]),
        "checks_total": len(checks),
        "failed_codes": sorted(set(failures)),
        "parsed": parsed,
        "checks": checks,
    }


def build_offline_fixtures() -> dict[str, tuple[dict[str, str], bool, str | None]]:
    """Return {name: (raw_lines, expect_pass, expected_fail_code)} for deterministic CI."""
    base_nfc = "sda=1 scl=1 ven=0 clkreq=0 irq=0 egpio=0x1f sn300_ack=0 st21_ack=0 hint=none i2c_wr=0"
    base_drd = (
        "role=device policy=0 cc=1 gpio61=0 scope=1 dev_susp=0 host=0 rptr=0 "
        "sw_host=0 sw_dev=0 rollbacks=0 ucsi_ntf=0 alt_ntf=0 svid=0x0 dp_pin=0x0 hpd=0 "
        "xhci_noop=0 xhci_ports=0 usb2_lpm=0 err=0"
    )
    base_pd = (
        "online=0 proto=NONE pps=0 epr=0 live_mv=0 live_ma=0 live_mw=0 "
        "neg_mv=0 neg_ma=0 neg_mw=0 max_mv=0 max_ma=0 max_w=0 icl_ma=0 "
        "pdo_pos=0 src_pdos=0 pps_pdos=0 cc=open temp_dc=-2730 rdo=0x0 pmic_wr=0"
    )
    base_therm = (
        "level=0(normal) batt_c=29.5 health=1 dark=0 chg=0 cap_ma=13000 "
        "icl_ma=0 live_ma=0 adsp_throt=0 over_ma=0 trans=0 pmic_wr=0"
    )

    def mk(**over: str) -> dict[str, str]:
        d = {
            "hw.nx789j_nfc_probe": base_nfc,
            "hw.nx789j_usb_drd_stats": base_drd,
            "hw.nx789j_usb_pd_stats": base_pd,
            "hw.nx789j_chg_thermal": base_therm,
        }
        d.update(over)
        return d

    pd_pps = (
        "online=1 proto=PD_PPS pps=1 epr=0 live_mv=18120 live_ma=4350 live_mw=78822 "
        "neg_mv=18200 neg_ma=4400 neg_mw=80080 max_mv=21000 max_ma=5000 max_w=105 icl_ma=4400 "
        "pdo_pos=4 src_pdos=5 pps_pdos=2 cc=CC2 temp_dc=315 rdo=0x40071c58 pmic_wr=0"
    )
    therm_pps = (
        "level=0(normal) batt_c=31.5 health=1 dark=0 chg=1 cap_ma=13000 "
        "icl_ma=4400 live_ma=4350 adsp_throt=1 over_ma=0 trans=0 pmic_wr=0"
    )
    therm_hot = (
        "level=3(hot) batt_c=42.8 health=1 dark=0 chg=1 cap_ma=2000 "
        "icl_ma=2000 live_ma=1950 adsp_throt=1 over_ma=0 trans=3 pmic_wr=0"
    )
    pd_hot = (
        "online=1 proto=PD_PPS pps=1 epr=0 live_mv=9000 live_ma=1950 live_mw=17550 "
        "neg_mv=9000 neg_ma=2000 neg_mw=18000 max_mv=21000 max_ma=5000 max_w=105 icl_ma=2000 "
        "pdo_pos=4 src_pdos=4 pps_pdos=1 cc=CC1 temp_dc=428 rdo=0x40038428 pmic_wr=0"
    )

    return {
        "boot-idle": (mk(), True, None),
        "live-nx789j-v58w6-boot": (
            mk(**{
                "hw.nx789j_nfc_probe": "sda=0 scl=0 ven=0 clkreq=0 irq=0 egpio=0xf sn300_ack=0 st21_ack=0 hint=none i2c_wr=0",
                "hw.nx789j_usb_drd_stats": base_drd.replace("cc=1 gpio61=0", "cc=2 gpio61=1"),
                "hw.nx789j_usb_pd_stats": (
                    "online=1 proto=SDP pps=0 epr=0 live_mv=5000 live_ma=494 live_mw=2470 "
                    "neg_mv=5000 neg_ma=500 neg_mw=2500 max_mv=5000 max_ma=500 max_w=3 icl_ma=500 "
                    "pdo_pos=1 src_pdos=1 pps_pdos=0 cc=CC2 temp_dc=400 rdo=0x0 pmic_wr=0"
                ),
                "hw.nx789j_chg_thermal": (
                    "level=2(warm) batt_c=40.0 health=1 dark=1 chg=1 cap_ma=4000 "
                    "icl_ma=500 live_ma=494 adsp_throt=1 over_ma=0 trans=2 pmic_wr=0"
                ),
            }),
            True,
            None,
        ),
        "live-nx789j-v58w7-6sysctl": (
            mk(**{
                "hw.nx789j_nfc_probe": "sda=0 scl=0 ven=0 clkreq=0 irq=0 egpio=0xf sn300_ack=0 st21_ack=0 hint=none i2c_wr=0",
                "hw.nx789j_usb_drd_stats": base_drd.replace("cc=1 gpio61=0", "cc=2 gpio61=1"),
                "hw.nx789j_usb_pd_stats": (
                    "online=1 proto=SDP pps=0 epr=0 live_mv=5000 live_ma=494 live_mw=2470 "
                    "neg_mv=5000 neg_ma=500 neg_mw=2500 max_mv=5000 max_ma=500 max_w=3 icl_ma=500 "
                    "pdo_pos=1 src_pdos=1 pps_pdos=0 cc=CC2 temp_dc=365 rdo=0x0 pmic_wr=0"
                ),
                "hw.nx789j_usb_pd_caps": "PDO1:FIX 5000mV 500mA",
                "hw.nx789j_usb_xhci_stats": (
                    "running=0 halted=1 dma_contig=1 gsnpsid_ok=1 otg_preflight=ready "
                    "ports=0 active_slots=0 noop=0 msc=0 msc_ro=1 hid=0 uac2=0 usb2_lpm=0 pmic_wr=0 err=0"
                ),
                "hw.nx789j_chg_thermal": (
                    "level=1(mild) batt_c=36.5 health=1 dark=0 chg=1 cap_ma=6000 "
                    "icl_ma=500 live_ma=494 adsp_throt=1 over_ma=0 trans=1 pmic_wr=0"
                ),
                "hw.nx789j_nfc_stats": (
                    "chip=none addr=0x0 pwr=0 nci=0 poll=0 ver=0x0 mfr=0x0 max_ctrl=0 "
                    "irq=0 clkreq=0 feat=0x0 tx=0 rx=0 i2c_err=0 tags=0 err=0"
                ),
            }),
            True,
            None,
        ),
        "live-nx789j-v58w8-otg-ready": (
            mk(**{
                "hw.nx789j_nfc_probe": "sda=0 scl=0 ven=0 clkreq=0 irq=0 egpio=0xf sn300_ack=0 st21_ack=0 hint=none i2c_wr=0",
                "hw.nx789j_usb_drd_stats": base_drd.replace("cc=1 gpio61=0", "cc=2 gpio61=1"),
                "hw.nx789j_usb_pd_stats": pd_pps,
                "hw.nx789j_usb_pd_caps": (
                    "PDO1:FIX 5000mV 3000mA; PDO2:FIX 9000mV 3000mA; PDO3:FIX 20000mV 5000mA; "
                    "PDO4:PPS 3300-21000mV 5000mA; PDO5:AVS 15000-28000mV 140W"
                ),
                "hw.nx789j_usb_xhci_stats": (
                    "running=0 halted=1 dma_contig=1 gsnpsid_ok=1 otg_preflight=ready "
                    "ports=0 active_slots=0 noop=0 msc=0 msc_ro=1 hid=0 uac2=0 usb2_lpm=0 pmic_wr=0 err=0"
                ),
                "hw.nx789j_chg_thermal": therm_pps,
                "hw.nx789j_nfc_stats": (
                    "chip=none addr=0x0 pwr=0 nci=0 poll=0 ver=0x0 mfr=0x0 max_ctrl=0 "
                    "irq=0 clkreq=0 feat=0x0 tx=0 rx=0 i2c_err=0 tags=0 err=0"
                ),
            }),
            True,
            None,
        ),
        "pd-pps-charging": (mk(**{"hw.nx789j_usb_pd_stats": pd_pps, "hw.nx789j_chg_thermal": therm_pps}), True, None),
        "thermal-throttling": (mk(**{"hw.nx789j_usb_pd_stats": pd_hot, "hw.nx789j_chg_thermal": therm_hot}), True, None),
        "nfc-sn300-powered": (
            mk(**{
                "hw.nx789j_nfc_probe": "sda=1 scl=1 ven=1 clkreq=1 irq=0 egpio=0x1f sn300_ack=1 st21_ack=0 hint=nxp-sn300 i2c_wr=0"
            }),
            True,
            None,
        ),
        "nfc-st21-powered": (
            mk(**{
                "hw.nx789j_nfc_probe": "sda=1 scl=1 ven=1 clkreq=1 irq=0 egpio=0x1f sn300_ack=0 st21_ack=1 hint=st-st21nfc i2c_wr=0"
            }),
            True,
            None,
        ),
        "fault-role-host": (
            mk(**{"hw.nx789j_usb_drd_stats": base_drd.replace("role=device", "role=host").replace("dev_susp=0 host=0", "dev_susp=1 host=1")}),
            False,
            "DRD_BOOT_NOT_DEVICE",
        ),
        "fault-usb2-lpm": (
            mk(**{"hw.nx789j_usb_drd_stats": base_drd.replace("usb2_lpm=0", "usb2_lpm=1")}),
            False,
            "DRD_USB2_LPM_ENABLED",
        ),
        "fault-pmic-write": (
            mk(**{"hw.nx789j_usb_pd_stats": pd_pps.replace("pmic_wr=0", "pmic_wr=1"), "hw.nx789j_chg_thermal": therm_pps}),
            False,
            "PD_PMIC_WRITE_VIOLATION",
        ),
        "fault-nfc-write": (
            mk(**{"hw.nx789j_nfc_probe": base_nfc.replace("i2c_wr=0", "i2c_wr=1")}),
            False,
            "NFC_RO_WRITE_VIOLATION",
        ),
        "fault-i2c-stuck": (
            mk(**{"hw.nx789j_nfc_probe": base_nfc.replace("sda=1", "sda=0")}),
            False,
            "NFC_I2C_BUS_STUCK",
        ),
        "fault-i2c-stuck-powered": (
            mk(**{"hw.nx789j_nfc_probe": "sda=0 scl=0 ven=1 clkreq=0 irq=0 egpio=0x1f sn300_ack=0 st21_ack=0 hint=none i2c_wr=0"}),
            False,
            "NFC_I2C_BUS_STUCK",
        ),
        "fault-thermal-overbudget": (
            mk(**{
                "hw.nx789j_usb_pd_stats": pd_hot,
                "hw.nx789j_chg_thermal": (
                    "level=5(critical) batt_c=47.5 health=2 dark=0 chg=1 cap_ma=300 "
                    "icl_ma=2500 live_ma=2500 adsp_throt=1 over_ma=2200 trans=5 pmic_wr=0"
                ),
            }),
            False,
            "THERMAL_CRITICAL_OVERBUDGET",
        ),
        "fault-bad-schema": (
            {"hw.nx789j_nfc_probe": "corrupted line without kv"},
            False,
            "SCHEMA_PARSE_ERROR",
        ),
        "pd-caps-epr-and-xhci-preflight": (
            mk(**{
                "hw.nx789j_usb_pd_stats": pd_pps,
                "hw.nx789j_chg_thermal": therm_pps,
                "hw.nx789j_usb_pd_caps": (
                    "PDO1:FIX 5000mV 3000mA; PDO2:FIX 9000mV 3000mA; PDO3:FIX 20000mV 5000mA; "
                    "PDO4:PPS 3300-21000mV 5000mA; PDO5:AVS 15000-28000mV 140W"
                ),
                "hw.nx789j_usb_xhci_stats": (
                    "running=0 halted=1 dma_contig=1 gsnpsid_ok=1 otg_preflight=ready "
                    "ports=2 active_slots=0 noop=0 msc=0 msc_ro=1 hid=0 uac2=0 usb2_lpm=0 pmic_wr=0 err=0"
                ),
            }),
            True,
            None,
        ),
        "fault-pd-caps-mismatch": (
            mk(**{
                "hw.nx789j_usb_pd_stats": pd_pps,
                "hw.nx789j_chg_thermal": therm_pps,
                "hw.nx789j_usb_pd_caps": "PDO1:FIX 5000mV 3000mA; PDO2:FIX 9000mV 3000mA",
            }),
            False,
            "PD_CAPS_CONSISTENT_WITH_STATS",
        ),
        "fault-xhci-dma-noncontig": (
            mk(**{
                "hw.nx789j_usb_xhci_stats": (
                    "running=0 halted=1 dma_contig=0 gsnpsid_ok=1 otg_preflight=blocked "
                    "ports=2 active_slots=0 noop=0 msc=0 msc_ro=1 hid=0 uac2=0 usb2_lpm=0 pmic_wr=0 err=0"
                ),
            }),
            False,
            "XHCI_DMA_CONTIG",
        ),
        "ncm-en1-hs-link-up": (
            mk(**{
                "hw.nx789j_usb_ncm_stats": (
                    "if=en1 en=1 link=1 alt=1 speed_mbps=480 ntb_max=16384 filt=0xc txf=136 gen=2 "
                    "rx_ntb=128 rx_pkt=1024 rx_bytes=1548288 rx_drop=0 "
                    "tx_ntb=128 tx_pkt=1024 tx_bytes=1548288 tx_drop=0 link_ev=1 mac=02:78:9a:00:00:02"
                ),
            }),
            True,
            None,
        ),
        "fault-ncm-link-alt-mismatch": (
            mk(**{
                "hw.nx789j_usb_ncm_stats": (
                    "if=en1 en=1 link=1 alt=0 speed_mbps=480 ntb_max=16384 filt=0x0 txf=136 gen=1 "
                    "rx_ntb=0 rx_pkt=0 rx_bytes=0 rx_drop=0 "
                    "tx_ntb=0 tx_pkt=0 tx_bytes=0 tx_drop=0 link_ev=1 mac=02:78:9a:00:00:02"
                ),
            }),
            False,
            "NCM_LINK_ALT_CONSISTENT",
        ),
        "mtp-ready-idle": (
            mk(**{
                "hw.nx789j_usb_mtp_stats": (
                    "en=1 open=1 active=0 mps=512 gen=1 cancel=0 fifo=134 "
                    "rx_bytes=0 tx_bytes=0 resets=0 drops=0"
                ),
            }),
            True,
            None,
        ),
        "mtp-active-transfer": (
            mk(**{
                "hw.nx789j_usb_mtp_stats": (
                    "en=1 open=1 active=1 mps=512 gen=2 cancel=0 fifo=134 "
                    "rx_bytes=262144 tx_bytes=16777216 resets=1 drops=0"
                ),
            }),
            True,
            None,
        ),
        "fault-mtp-active-disabled": (
            mk(**{
                "hw.nx789j_usb_mtp_stats": (
                    "en=0 open=1 active=1 mps=512 gen=1 cancel=0 fifo=0 "
                    "rx_bytes=0 tx_bytes=0 resets=0 drops=0"
                ),
            }),
            False,
            "MTP_ACTIVE_REQUIRES_ENABLED",
        ),
        "live-nx789j-w24-zcopy-pd-nfc-ro": (
            mk(**{
                "hw.nx789j_nfc_probe": (
                    "sda=0 scl=0 ven=0 clkreq=0 irq=0 egpio=0xf sn300_ack=0 st21_ack=0 hint=none i2c_wr=0 "
                    "egpio_ap=0x0 i2c_pull=0x0 ese_rst=0 state=standby_egpio_island"
                ),
                "hw.nx789j_usb_drd_stats": base_drd.replace("cc=1 gpio61=0", "cc=2 gpio61=1"),
                "hw.nx789j_usb_pd_stats": (
                    "online=1 proto=USB-C pps=0 epr=0 live_mv=4863 live_ma=397 live_mw=1930 "
                    "neg_mv=0 neg_ma=0 neg_mw=0 max_mv=5000 max_ma=3000 max_w=15 icl_ma=500 "
                    "pdo_pos=0 src_pdos=0 pps_pdos=0 cc=CC2 temp_dc=340 rdo=0x0 pmic_wr=0"
                ),
                "hw.nx789j_chg_thermal": (
                    "level=0(normal) batt_c=34.0 health=1 dark=0 chg=1 cap_ma=13000 "
                    "icl_ma=500 live_ma=397 adsp_throt=1 over_ma=0 trans=0 pmic_wr=0"
                ),
                "hw.nx789j_usb_ncm_stats": (
                    "if=en1 en=1 link=1 alt=1 speed_mbps=480 ntb_max=16384 filt=0xc txf=131 gen=4 "
                    "rx_ntb=210 rx_pkt=256 rx_bytes=362144 rx_drop=0 "
                    "tx_ntb=96 tx_pkt=128 tx_bytes=184320 tx_drop=0 "
                    "ip_st=1 dhcp_rx=1 dhcp_tx=1 link_ev=1 mac=02:78:9a:00:00:02 tx_zc=127 rx_zc=255"
                ),
                "hw.nx789j_usb_mtp_stats": (
                    "en=1 open=1 active=1 mps=512 gen=3 cancel=0 fifo=131 "
                    "rx_bytes=4096 tx_bytes=2097152 resets=0 drops=0"
                ),
            }),
            True,
            None,
        ),
        "fault-pd-temp-unpopulated-online": (
            mk(**{
                "hw.nx789j_usb_pd_stats": pd_pps.replace("temp_dc=315", "temp_dc=-2730"),
                "hw.nx789j_chg_thermal": therm_pps,
            }),
            False,
            "PD_TEMP_ONLINE_POPULATED",
        ),
        "fault-pd-temp-out-of-range": (
            mk(**{
                "hw.nx789j_usb_pd_stats": pd_pps.replace("temp_dc=315", "temp_dc=2500"),
                "hw.nx789j_chg_thermal": therm_pps,
            }),
            False,
            "PD_TEMP_BOUNDS",
        ),
        "fault-ncm-zcopy-inconsistent": (
            mk(**{
                "hw.nx789j_usb_ncm_stats": (
                    "if=en1 en=1 link=1 alt=1 speed_mbps=480 ntb_max=16384 filt=0xc txf=131 gen=2 "
                    "rx_ntb=16 rx_pkt=20 rx_bytes=16384 rx_drop=0 "
                    "tx_ntb=16 tx_pkt=20 tx_bytes=16384 tx_drop=0 "
                    "link_ev=1 mac=02:78:9a:00:00:02 tx_zc=25 rx_zc=20"
                ),
            }),
            False,
            "NCM_ZCOPY_CONSISTENT",
        ),
        "fault-mtp-drops": (
            mk(**{
                "hw.nx789j_usb_mtp_stats": (
                    "en=1 open=1 active=1 mps=512 gen=2 cancel=0 fifo=131 "
                    "rx_bytes=1024 tx_bytes=65536 resets=0 drops=3"
                ),
            }),
            False,
            "MTP_ZERO_DROPS",
        ),
        "wave28-usb-stats-and-nfc-standby": (
            mk(**{
                "hw.nx789j_usb_stats": (
                    "phase=3 speed_mbps=480 mps=512 trb_max=4096 com6_tx=831488 com6_drop=0 com6_rx=0 "
                    "com7_rdy=1 open=1 gen=2 rx_bytes=4096 tx_bytes=203426 tx_chunks=50 tx_zlp=0 "
                    "rx_pend=0 tx_pend=0 tx_spsc=0 tx_free=524288 ep9_act=0 zlp_pend=0 "
                    "tx_err=0 rx_err=0 rx_ovf=0 irq_armed=1 susp=0 ncm_up=1 mtp_act=1"
                ),
                "hw.nx789j_nfc_stats": (
                    "chip=none addr=0x0 pwr=0 nci=0 poll=0 ver=0x0 mfr=0x0 max_ctrl=0 "
                    "irq=0 clkreq=0 feat=0x0 tx=0 rx=0 i2c_err=0 tags=0 err=0 mode=standby probes=0"
                ),
            }),
            True,
            None,
        ),
        "fault-usb-stats-tx-err": (
            mk(**{
                "hw.nx789j_usb_stats": (
                    "phase=3 speed_mbps=480 mps=512 trb_max=4096 com6_tx=4096 com6_drop=0 com6_rx=0 "
                    "com7_rdy=1 open=1 gen=2 rx_bytes=512 tx_bytes=203426 tx_chunks=50 tx_zlp=0 "
                    "rx_pend=0 tx_pend=0 tx_spsc=0 tx_free=524288 ep9_act=0 zlp_pend=0 "
                    "tx_err=2 rx_err=0 rx_ovf=0 irq_armed=1 susp=0 ncm_up=1 mtp_act=1"
                ),
            }),
            False,
            "USB_COM7_ZERO_ERRORS",
        ),
        "fault-nfc-egpio-ap-mismatch": (
            mk(**{
                "hw.nx789j_nfc_probe": (
                    "sda=0 scl=0 ven=0 clkreq=0 irq=0 egpio=0xf sn300_ack=0 st21_ack=0 hint=none i2c_wr=0 "
                    "egpio_ap=0x1f i2c_pull=0x0 ese_rst=0 state=standby_egpio_island"
                ),
            }),
            False,
            "NFC_EGPIO_AP_RANGE",
        ),
        "fault-mtp-enum-rx16-tx0-stall": (
            mk(**{
                "hw.nx789j_usb_mtp_stats": (
                    "en=1 open=1 active=1 mps=512 gen=1 cancel=0 fifo=131 "
                    "rx_bytes=16 tx_bytes=0 resets=1 drops=0"
                ),
            }),
            False,
            "MTP_ENUM_NO_RX_STALL",
        ),
        "pd-pps-sinkcap-100w-ro": (
            mk(**{
                "hw.nx789j_usb_pd_stats": (
                    "online=1 proto=PD_PPS pps=1 epr=0 live_mv=18000 live_ma=4500 live_mw=81000 "
                    "neg_mv=18000 neg_ma=4500 neg_mw=81000 max_mv=21000 max_ma=5000 max_w=105 icl_ma=4500 "
                    "pdo_pos=6 src_pdos=7 pps_pdos=2 cc=CC2 temp_dc=335 rdo=0x6007085a pmic_wr=0 "
                    "sink_pdos=4 sink_pps=1"
                ),
                "hw.nx789j_chg_thermal": therm_pps,
                "hw.nx789j_usb_pd_caps": (
                    "PDO1:FIX 5000mV 3000mA; PDO2:FIX 9000mV 3000mA; PDO3:FIX 12000mV 3000mA; "
                    "PDO4:FIX 15000mV 3000mA; PDO5:FIX 20000mV 5000mA; "
                    "PDO6:PPS 3300-11000mV 5000mA; PDO7:PPS 3300-21000mV 5000mA"
                ),
                "hw.nx789j_usb_pd_sink_caps": (
                    "PDO1:FIX 5000mV 3000mA; PDO2:FIX 9000mV 3000mA; "
                    "PDO3:FIX 15000mV 3000mA; PDO4:PPS 3300-21000mV 5000mA"
                ),
            }),
            True,
            None,
        ),
    }


def run_readonly_guard_selftest() -> tuple[int, list[str]]:
    errors: list[str] = []
    passed = 0
    for cmd in READONLY_COM7_COMMANDS:
        try:
            assert_readonly_command(cmd)
            passed += 1
        except ValueError as exc:
            errors.append(f"allowed cmd rejected: {cmd} ({exc})")
    try:
        assert_readonly_command("/redwood/bin/redwood_nfcd_bridge --probe-ro")
        passed += 1
    except ValueError as exc:
        errors.append(f"allowed probe-ro rejected: {exc}")

    bad_cmds = (
        "sysctl -w hw.nx789j_usb_role=1",
        "sysctl -w hw.nx789j_nfc_ctl=2",
        "sysctl -n hw.nx789j_nfc_probe > /tmp/x",
        "sysctl -n hw.nx789j_nfc_probe; reboot",
        "redwood_nfcd_bridge --probe",
        "redwood_nfcd_bridge --write-uri https://x",
        "redwood_nfcd_bridge --serve",
        "spmi write 0x1ee 0x46 1",
        "dd if=/dev/zero of=/dev/sdf",
        "kill -9 1",
    )
    for cmd in bad_cmds:
        try:
            assert_readonly_command(cmd)
            errors.append(f"forbidden cmd NOT rejected: {cmd}")
        except ValueError:
            passed += 1
    return passed, errors


def _is_transient_com7_error(detail: str) -> bool:
    """Return True only for transient serial/USB-CDC busy/timeout/framing faults (never policy/contract errors)."""
    low = detail.lower()
    if "readonly_violation" in low or "refusing non-allowlisted" in low:
        return False
    return any(tok in low for tok in TRANSIENT_COM7_PATTERNS)


def run_com7_readonly(
    com_port: str,
    hot_py: str,
    timeout_sec: int,
    *,
    retries: int = 0,
    retry_delay_ms: int = 200,
    retry_counter: list[int] | None = None,
) -> dict[str, str]:
    """Execute strictly read-only sysctl queries over COM7 using hot.py `sysctl <key>` (zero value arg)."""
    if retries < 0 or retries > 3:
        raise ValueError(f"invalid --com7-retries {retries} (expect 0..3)")
    if retry_delay_ms < 10 or retry_delay_ms > 5000:
        raise ValueError(f"invalid --com7-retry-delay-ms {retry_delay_ms} (expect 10..5000)")
    collected: dict[str, str] = {}
    optional_keys = {
        "hw.nx789j_nfc_stats",
        "hw.nx789j_usb_pd_caps",
        "hw.nx789j_usb_xhci_stats",
        "hw.nx789j_usb_ncm_stats",
        "hw.nx789j_usb_mtp_stats",
        "hw.nx789j_usb_stats",
    }
    for cmd in READONLY_COM7_COMMANDS:
        assert_readonly_command(cmd)
        key = cmd.split()[-1]
        if "=" in key or not key.startswith("hw.nx789j_"):
            raise ValueError(f"Refusing non-allowlisted readonly sysctl key: {key!r}")
        attempt = 0
        while True:
            try:
                proc = subprocess.run(
                    [sys.executable, hot_py, "--port", com_port, "sysctl", key],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout_sec,
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                if attempt < retries:
                    attempt += 1
                    if retry_counter is not None:
                        retry_counter[0] += 1
                    time.sleep(retry_delay_ms / 1000.0)
                    continue
                raise RuntimeError(f"COM7 readonly query timeout (sysctl {key}): {exc}") from exc

            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout or "").strip().replace("\r", "")[:160]
                if attempt < retries and _is_transient_com7_error(detail):
                    attempt += 1
                    if retry_counter is not None:
                        retry_counter[0] += 1
                    time.sleep(retry_delay_ms / 1000.0)
                    continue
                if key in optional_keys and not _is_transient_com7_error(detail):
                    break
                if key in optional_keys and attempt >= retries:
                    break
                raise RuntimeError(f"COM7 readonly query failed (sysctl {key}): rc={proc.returncode} {detail}")
            raw_out = _ANSI_ESC_RE.sub("", proc.stdout or "").replace("\x00", "").replace("\r", "")
            lines = [ln.strip() for ln in raw_out.splitlines() if ln.strip()]
            if lines:
                val = re.sub(r"^status=\d+:\s*", "", lines[-1]).strip()
                if val:
                    collected[key] = val
            break
    return collected


def parse_series_text(text: str) -> list[dict[str, Any]]:
    """Parse multi-sample series from NDJSON or '--- SAMPLE ---' delimited sysctl text."""
    stripped = text.strip()
    if not stripped:
        return []
    first_line = stripped.splitlines()[0].strip()
    samples: list[dict[str, Any]] = []
    if first_line.startswith("{"):
        for idx, raw_ln in enumerate(stripped.splitlines()):
            ln = raw_ln.strip()
            if not ln:
                continue
            obj = json.loads(ln)
            if not isinstance(obj, dict):
                raise ValueError(f"NDJSON line {idx + 1} must be a JSON object")
            ts = obj.get("timestamp_ms")
            if "raw_lines" in obj and isinstance(obj["raw_lines"], dict):
                rl = {str(k): str(v) for k, v in obj["raw_lines"].items()}
            else:
                rl = {str(k): str(v) for k, v in obj.items() if str(k).startswith("hw.nx789j_")}
            samples.append({"index": len(samples), "timestamp_ms": ts, "raw_lines": rl})
        return samples

    blocks = re.split(r"(?m)^---\s*SAMPLE(?:\s+\d+)?\s*---\s*$", stripped)
    for blk in blocks:
        b = blk.strip()
        if not b:
            continue
        rl = extract_bundle_lines(b)
        if rl:
            samples.append({"index": len(samples), "timestamp_ms": None, "raw_lines": rl})
    return samples


def verify_series(
    samples: list[dict[str, Any]],
    *,
    allow_host: bool = False,
    source: str = "series",
) -> dict[str, Any]:
    """Evaluate multi-sample soak invariants into strict nx789j.usbnfc.series.v1 JSON verdict."""
    checks: list[dict[str, Any]] = []
    failures: list[str] = []

    def rec(code: str, ok: bool, detail: str) -> None:
        checks.append({"code": code, "ok": bool(ok), "detail": detail})
        if not ok:
            failures.append(code)

    rec("SERIES_MIN_SAMPLES", len(samples) >= 2, f"samples={len(samples)} (require >= 2)")

    frame_verdicts: list[dict[str, Any]] = []
    frame_failed_indices: list[int] = []
    timeline: list[dict[str, Any]] = []

    max_lpm = 0
    max_pmic_wr = 0
    max_i2c_wr = 0
    bus_idle_all = True
    com6_intact_all = True
    batt_temps: list[int] = []
    live_mws: list[int] = []
    cap_mas: list[int] = []
    levels: list[int] = []
    level_temps: list[int | None] = []

    mono_keys = (
        ("hw.nx789j_chg_thermal", "trans"),
        ("hw.nx789j_usb_drd_stats", "sw_host"),
        ("hw.nx789j_usb_drd_stats", "sw_dev"),
        ("hw.nx789j_usb_drd_stats", "rollbacks"),
        ("hw.nx789j_usb_drd_stats", "ucsi_ntf"),
        ("hw.nx789j_usb_drd_stats", "alt_ntf"),
    )
    prev_counters: dict[str, int] = {}
    mono_regressions: list[str] = []

    for idx, item in enumerate(samples):
        rl = item.get("raw_lines", {})
        fv = verify_snapshot(rl, allow_host=allow_host, source=f"{source}[{idx}]")
        frame_verdicts.append({
            "index": idx,
            "timestamp_ms": item.get("timestamp_ms"),
            "verdict": fv["verdict"],
            "failed_codes": fv["failed_codes"],
        })
        if fv["verdict"] != "PASS":
            frame_failed_indices.append(idx)

        p = fv["parsed"]
        nfc = p.get("hw.nx789j_nfc_probe")
        drd = p.get("hw.nx789j_usb_drd_stats")
        pd = p.get("hw.nx789j_usb_pd_stats")
        th = p.get("hw.nx789j_chg_thermal")

        if nfc is not None:
            max_i2c_wr = max(max_i2c_wr, int(nfc["i2c_wr"]))
            if not _nfc_i2c_bus_ok(nfc):
                bus_idle_all = False
        if drd is not None:
            max_lpm = max(max_lpm, int(drd["usb2_lpm"]))
            if not allow_host:
                if not (drd["role"] == "device" and drd["dev_susp"] == 0 and drd["host"] == 0):
                    com6_intact_all = False
        if pd is not None:
            max_pmic_wr = max(max_pmic_wr, int(pd["pmic_wr"]))
            live_mws.append(int(pd["live_mw"]))
        if th is not None:
            max_pmic_wr = max(max_pmic_wr, int(th["pmic_wr"]))
            cap_mas.append(int(th["cap_ma"]))
            levels.append(int(th["level"]))
            level_temps.append(th["batt_deci_c"])
            if th["batt_deci_c"] is not None:
                batt_temps.append(int(th["batt_deci_c"]))

        for sec, fld in mono_keys:
            if sec in p and fld in p[sec]:
                val = int(p[sec][fld])
                cname = f"{sec}.{fld}"
                if cname in prev_counters and val < prev_counters[cname]:
                    mono_regressions.append(f"{cname}@{idx}:{prev_counters[cname]}->{val}")
                prev_counters[cname] = val

        timeline.append({
            "index": idx,
            "timestamp_ms": item.get("timestamp_ms"),
            "role": drd["role"] if drd else "na",
            "usb2_lpm": drd["usb2_lpm"] if drd else None,
            "live_mw": pd["live_mw"] if pd else None,
            "batt_c": th["batt_c"] if th else "na",
            "batt_deci_c": th["batt_deci_c"] if th else None,
            "level": th["level"] if th else None,
            "level_name": th["level_name"] if th else "na",
            "cap_ma": th["cap_ma"] if th else None,
            "trans": th["trans"] if th else None,
            "pmic_wr": max(pd["pmic_wr"] if pd else 0, th["pmic_wr"] if th else 0),
            "nfc_i2c_wr": nfc["i2c_wr"] if nfc else None,
            "nfc_hint": nfc["hint"] if nfc else "na",
            "verdict": fv["verdict"],
        })

    rec("SERIES_ALL_FRAMES_PASS", len(frame_failed_indices) == 0,
        f"failed_frames={frame_failed_indices}")
    rec("SERIES_SUSTAINED_USB2_LPM_ZERO", max_lpm == 0,
        f"max_usb2_lpm={max_lpm} across {len(samples)} samples")
    rec("SERIES_SUSTAINED_PMIC_WR_ZERO", max_pmic_wr == 0,
        f"max_pmic_wr={max_pmic_wr} across {len(samples)} samples")
    rec("SERIES_SUSTAINED_NFC_I2C_WR_ZERO", max_i2c_wr == 0,
        f"max_nfc_i2c_wr={max_i2c_wr} across {len(samples)} samples")
    rec("SERIES_SUSTAINED_NFC_BUS_IDLE", bus_idle_all,
        f"sda_scl_idle_all={bus_idle_all}")
    if not allow_host:
        rec("SERIES_SUSTAINED_COM6_COM7_INTACT", com6_intact_all,
            f"com6_com7_intact={com6_intact_all}")
    rec("SERIES_MONOTONIC_COUNTERS", len(mono_regressions) == 0,
        f"regressions={mono_regressions}")

    # Thermal hysteresis anti-flap check: rapid A->B->A ping-pong across < 1.5 C delta violates hysteresis
    flap_events: list[str] = []
    for i in range(1, len(levels) - 1):
        if levels[i] != levels[i - 1] and levels[i + 1] == levels[i - 1]:
            t_prev, t_cur, t_next = level_temps[i - 1], level_temps[i], level_temps[i + 1]
            if t_prev is not None and t_cur is not None and t_next is not None:
                d_step = max(abs(t_cur - t_prev), abs(t_next - t_cur))
                if d_step < 15:
                    flap_events.append(
                        f"idx={i - 1}..{i + 1}:L{levels[i - 1]}->L{levels[i]}->L{levels[i + 1]}(dT={d_step / 10:.1f}C)"
                    )
    rec("SERIES_THERMAL_NO_FLAP", len(flap_events) == 0, f"flap_events={flap_events}")

    first_trans = timeline[0]["trans"] if timeline and timeline[0]["trans"] is not None else 0
    last_trans = timeline[-1]["trans"] if timeline and timeline[-1]["trans"] is not None else 0
    summary = {
        "samples": len(samples),
        "batt_c_min": round(min(batt_temps) / 10.0, 1) if batt_temps else None,
        "batt_c_max": round(max(batt_temps) / 10.0, 1) if batt_temps else None,
        "live_mw_min": min(live_mws) if live_mws else None,
        "live_mw_max": max(live_mws) if live_mws else None,
        "cap_ma_min": min(cap_mas) if cap_mas else None,
        "cap_ma_max": max(cap_mas) if cap_mas else None,
        "thermal_level_max": max(levels) if levels else None,
        "thermal_transitions_delta": last_trans - first_trans,
        "max_usb2_lpm": max_lpm,
        "max_pmic_wr": max_pmic_wr,
        "max_nfc_i2c_wr": max_i2c_wr,
        "com6_com7_intact": com6_intact_all,
    }
    verdict = "PASS" if not failures else "FAIL"
    return {
        "schema": SERIES_SCHEMA_VERSION,
        "readonly": True,
        "source": source,
        "verdict": verdict,
        "checks_passed": sum(1 for c in checks if c["ok"]),
        "checks_total": len(checks),
        "failed_codes": sorted(set(failures)),
        "summary": summary,
        "timeline": timeline,
        "frames": frame_verdicts,
        "checks": checks,
    }


def run_com7_series_readonly(
    com_port: str,
    hot_py: str,
    count: int,
    interval_ms: int,
    timeout_sec: int,
    series_out: str | None = None,
    *,
    retries: int = 0,
    retry_delay_ms: int = 200,
    retry_counter: list[int] | None = None,
) -> list[dict[str, Any]]:
    """Collect N strictly read-only snapshots over COM7 at fixed interval_ms."""
    if count < 2 or count > 60:
        raise ValueError(f"invalid --com7-series count {count} (expect 2..60)")
    if interval_ms < 10 or interval_ms > 30000:
        raise ValueError(f"invalid --interval-ms {interval_ms} (expect 10..30000)")
    samples: list[dict[str, Any]] = []
    t0 = time.monotonic()
    for i in range(count):
        if i > 0:
            time.sleep(interval_ms / 1000.0)
        ts_ms = int((time.monotonic() - t0) * 1000.0)
        rl = run_com7_readonly(
            com_port, hot_py, timeout_sec,
            retries=retries, retry_delay_ms=retry_delay_ms, retry_counter=retry_counter,
        )
        samples.append({"index": i, "timestamp_ms": ts_ms, "raw_lines": rl})
    if series_out:
        ndjson = "".join(json.dumps(s, sort_keys=False) + "\n" for s in samples)
        Path(series_out).write_bytes(ndjson.encode("utf-8"))
    return samples


def build_series_offline_fixtures() -> dict[str, tuple[list[dict[str, Any]], bool, str | None]]:
    """Return {name: (samples, expect_pass, expected_fail_code)} for multi-sample CI."""
    base_nfc = "sda=1 scl=1 ven=0 clkreq=0 irq=0 egpio=0x1f sn300_ack=0 st21_ack=0 hint=none i2c_wr=0"
    base_drd = (
        "role=device policy=0 cc=1 gpio61=0 scope=1 dev_susp=0 host=0 rptr=0 "
        "sw_host=0 sw_dev=0 rollbacks=0 ucsi_ntf=0 alt_ntf=0 svid=0x0 dp_pin=0x0 hpd=0 "
        "xhci_noop=0 xhci_ports=0 usb2_lpm=0 err=0"
    )

    def frame(
        idx: int,
        *,
        batt_c: str,
        level: int,
        lname: str,
        cap_ma: int,
        live_mv: int,
        live_ma: int,
        trans: int,
        drd: str = base_drd,
        nfc: str = base_nfc,
        pmic_wr: int = 0,
    ) -> dict[str, Any]:
        live_mw = (live_mv * live_ma) // 1000
        chg = 1 if live_mv > 0 else 0
        over_ma = max(0, live_ma - cap_ma) if chg else 0
        proto = "PD_PPS" if chg else "NONE"
        pd_line = (
            f"online={chg} proto={proto} pps={chg} epr=0 live_mv={live_mv} live_ma={live_ma} live_mw={live_mw} "
            f"neg_mv={live_mv} neg_ma={cap_ma if chg else 0} neg_mw={(live_mv * cap_ma) // 1000 if chg else 0} "
            f"max_mv={21000 if chg else 0} max_ma={5000 if chg else 0} max_w={105 if chg else 0} "
            f"icl_ma={min(live_ma, cap_ma) if chg else 0} pdo_pos={4 if chg else 0} src_pdos={5 if chg else 0} "
            f"pps_pdos={2 if chg else 0} cc={'CC2' if chg else 'open'} temp_dc=315 rdo=0x0 pmic_wr={pmic_wr}"
        )
        th_line = (
            f"level={level}({lname}) batt_c={batt_c} health=1 dark=0 chg={chg} cap_ma={cap_ma} "
            f"icl_ma={min(live_ma, cap_ma) if chg else 0} live_ma={live_ma} adsp_throt={1 if chg and cap_ma < 5000 else 0} "
            f"over_ma={over_ma} trans={trans} pmic_wr={pmic_wr}"
        )
        return {
            "index": idx,
            "timestamp_ms": idx * 500,
            "raw_lines": {
                "hw.nx789j_nfc_probe": nfc,
                "hw.nx789j_usb_drd_stats": drd,
                "hw.nx789j_usb_pd_stats": pd_line,
                "hw.nx789j_chg_thermal": th_line,
            },
        }

    soak_pass = [
        frame(i, batt_c=f"{29.5 + i * 0.1:.1f}", level=0, lname="normal", cap_ma=13000, live_mv=0, live_ma=0, trans=0)
        for i in range(4)
    ]
    thermal_ramp_pass = [
        frame(0, batt_c="31.5", level=0, lname="normal", cap_ma=13000, live_mv=18120, live_ma=4350, trans=0),
        frame(1, batt_c="36.5", level=1, lname="mild", cap_ma=6000, live_mv=15000, live_ma=3000, trans=1),
        frame(2, batt_c="40.2", level=2, lname="warm", cap_ma=4000, live_mv=12000, live_ma=2800, trans=2),
        frame(3, batt_c="42.8", level=3, lname="hot", cap_ma=2000, live_mv=9000, live_ma=1950, trans=3),
        frame(4, batt_c="40.4", level=2, lname="warm", cap_ma=4000, live_mv=10000, live_ma=2700, trans=4),
        frame(5, batt_c="38.2", level=1, lname="mild", cap_ma=6000, live_mv=12000, live_ma=3000, trans=5),
    ]
    fault_lpm = [
        frame(0, batt_c="30.0", level=0, lname="normal", cap_ma=13000, live_mv=0, live_ma=0, trans=0),
        frame(1, batt_c="30.1", level=0, lname="normal", cap_ma=13000, live_mv=0, live_ma=0, trans=0,
              drd=base_drd.replace("usb2_lpm=0", "usb2_lpm=1")),
        frame(2, batt_c="30.2", level=0, lname="normal", cap_ma=13000, live_mv=0, live_ma=0, trans=0),
    ]
    fault_pmic = [
        frame(0, batt_c="31.0", level=0, lname="normal", cap_ma=13000, live_mv=18000, live_ma=4000, trans=0),
        frame(1, batt_c="31.5", level=0, lname="normal", cap_ma=13000, live_mv=18000, live_ma=4000, trans=0, pmic_wr=1),
    ]
    fault_com6 = [
        frame(0, batt_c="30.0", level=0, lname="normal", cap_ma=13000, live_mv=0, live_ma=0, trans=0),
        frame(1, batt_c="30.1", level=0, lname="normal", cap_ma=13000, live_mv=0, live_ma=0, trans=0,
              drd=base_drd.replace("role=device", "role=host").replace("dev_susp=0 host=0", "dev_susp=1 host=1")),
    ]
    fault_trans_reg = [
        frame(0, batt_c="36.5", level=1, lname="mild", cap_ma=6000, live_mv=15000, live_ma=3000, trans=3),
        frame(1, batt_c="36.6", level=1, lname="mild", cap_ma=6000, live_mv=15000, live_ma=3000, trans=2),
    ]
    fault_flap = [
        frame(0, batt_c="36.2", level=1, lname="mild", cap_ma=6000, live_mv=15000, live_ma=3000, trans=1),
        frame(1, batt_c="35.8", level=0, lname="normal", cap_ma=13000, live_mv=18000, live_ma=4000, trans=2),
        frame(2, batt_c="36.1", level=1, lname="mild", cap_ma=6000, live_mv=15000, live_ma=3000, trans=3),
    ]
    fault_i2c_glitch = [
        frame(0, batt_c="30.0", level=0, lname="normal", cap_ma=13000, live_mv=0, live_ma=0, trans=0),
        frame(1, batt_c="30.1", level=0, lname="normal", cap_ma=13000, live_mv=0, live_ma=0, trans=0,
              nfc=base_nfc.replace("scl=1", "scl=0")),
    ]

    return {
        "series-soak-pass": (soak_pass, True, None),
        "series-thermal-ramp-pass": (thermal_ramp_pass, True, None),
        "series-fault-lpm-spike": (fault_lpm, False, "SERIES_SUSTAINED_USB2_LPM_ZERO"),
        "series-fault-pmic-write": (fault_pmic, False, "SERIES_SUSTAINED_PMIC_WR_ZERO"),
        "series-fault-com6-drop": (fault_com6, False, "SERIES_SUSTAINED_COM6_COM7_INTACT"),
        "series-fault-trans-regress": (fault_trans_reg, False, "SERIES_MONOTONIC_COUNTERS"),
        "series-fault-thermal-flap": (fault_flap, False, "SERIES_THERMAL_NO_FLAP"),
        "series-fault-i2c-glitch": (fault_i2c_glitch, False, "SERIES_SUSTAINED_NFC_BUS_IDLE"),
    }


def run_series_offline_fixture_suite(name: str) -> dict[str, Any]:
    sfix = build_series_offline_fixtures()
    guard_ok, guard_errs = run_readonly_guard_selftest()
    if name != "series-all":
        samples, _, _ = sfix[name]
        return verify_series(samples, source=f"offline-fixture:{name}")

    results: list[dict[str, Any]] = []
    all_ok = len(guard_errs) == 0
    total_assertions = guard_ok
    for fname, (samples, expect_pass, expected_code) in sfix.items():
        res = verify_series(samples, source=f"offline-fixture:{fname}")
        total_assertions += res["checks_total"]
        if expect_pass:
            matched = res["verdict"] == "PASS"
        else:
            matched = res["verdict"] == "FAIL" and (expected_code in res["failed_codes"])
        if not matched:
            all_ok = False
        results.append({
            "fixture": fname,
            "expect_pass": expect_pass,
            "expected_fail_code": expected_code,
            "verdict": res["verdict"],
            "failed_codes": res["failed_codes"],
            "matched": matched,
        })
    return {
        "schema": SERIES_SCHEMA_VERSION,
        "readonly": True,
        "source": "offline-fixture:series-all",
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly_guard_checks": guard_ok,
        "readonly_guard_errors": guard_errs,
        "fixtures_passed": sum(1 for r in results if r["matched"]),
        "fixtures_total": len(results),
        "assertions_total": total_assertions,
        "results": results,
    }


def _svg_series_chart(timeline: list[dict[str, Any]]) -> str:
    """Render zero-dependency inline SVG dual-axis waveform (Batt Temp C + Live Power W + Cap mA)."""
    if len(timeline) < 2:
        return ""
    w, h = 680, 210
    ml, mr, mt, mb = 50, 56, 20, 34
    pw, ph = w - ml - mr, h - mt - mb
    n = len(timeline)

    def x_at(i: int) -> float:
        return ml + (pw * i) / max(1, n - 1)

    t_vals = [float(r["batt_deci_c"]) / 10.0 for r in timeline if r.get("batt_deci_c") is not None]
    w_vals = [float(r["live_mw"]) / 1000.0 for r in timeline if r.get("live_mw") is not None]
    t_min = min(20.0, min(t_vals) - 2.0) if t_vals else 20.0
    t_max = max(50.0, max(t_vals) + 2.0) if t_vals else 50.0
    w_max = max(20.0, max(w_vals) * 1.15) if w_vals else 100.0

    def yt(v: float) -> float:
        return mt + ph - ((v - t_min) / max(1.0, t_max - t_min)) * ph

    def yw(v: float) -> float:
        return mt + ph - (v / max(1.0, w_max)) * ph

    t_pts = " ".join(
        f"{x_at(i):.1f},{yt(float(r['batt_deci_c']) / 10.0):.1f}"
        for i, r in enumerate(timeline) if r.get("batt_deci_c") is not None
    )
    w_pts = " ".join(
        f"{x_at(i):.1f},{yw(float(r['live_mw']) / 1000.0):.1f}"
        for i, r in enumerate(timeline) if r.get("live_mw") is not None
    )
    grid = []
    for k in range(5):
        gy = mt + (ph * k) / 4.0
        tv = t_max - (t_max - t_min) * (k / 4.0)
        wv = w_max * (1.0 - k / 4.0)
        grid.append(
            f'<line x1="{ml}" y1="{gy:.1f}" x2="{w - mr}" y2="{gy:.1f}" stroke="#2b3344" stroke-width="1"/>'
            f'<text x="{ml - 6}" y="{gy + 4:.1f}" fill="#f59e0b" font-size="10" text-anchor="end">{tv:.0f}C</text>'
            f'<text x="{w - mr + 6}" y="{gy + 4:.1f}" fill="#38bdf8" font-size="10" text-anchor="start">{wv:.0f}W</text>'
        )
    x_labels = "".join(
        f'<text x="{x_at(i):.1f}" y="{h - 10}" fill="#94a3b8" font-size="10" text-anchor="middle">#{i}</text>'
        for i in range(n)
    )
    lines = [
        f'<svg viewBox="0 0 {w} {h}" width="{w}" height="{h}" '
        f'style="background:#0f172a;border-radius:8px;border:1px solid #1e293b">',
        *grid,
        f'<polyline fill="none" stroke="#38bdf8" stroke-width="2.2" points="{w_pts}"/>' if w_pts else "",
        f'<polyline fill="none" stroke="#f59e0b" stroke-width="2.4" points="{t_pts}"/>' if t_pts else "",
        x_labels,
        f'<text x="{ml}" y="13" fill="#f59e0b" font-size="11">Batt Temp (C)</text>',
        f'<text x="{w - mr}" y="13" fill="#38bdf8" font-size="11" text-anchor="end">Live PD Power (W)</text>',
        "</svg>",
    ]
    return "\n".join(s for s in lines if s)


_ANSI_ESC_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def verify_serial_log(
    log_text: str,
    *,
    allow_boot_probe: bool = False,
    source: str = "serial-log",
) -> dict[str, Any]:
    """Strictly read-only COM6 boot-log replay audit for NX789J USB-C DRD/xHCI & NFC."""
    lines = log_text.splitlines()
    checks: list[dict[str, Any]] = []
    failures: list[str] = []
    fault_hits: list[dict[str, Any]] = []

    def rec(code: str, ok: bool, detail: str) -> None:
        checks.append({"code": code, "ok": bool(ok), "detail": detail})
        if not ok:
            failures.append(code)

    milestone_pats: dict[str, re.Pattern[str]] = {
        "drd_ready_device": re.compile(
            r"redwood-usb-drd:\s*/dev/redwood-usb-drd\s+ready\s*\(default\s+DEVICE,\s*COM6/COM7\s+preserved\)"
        ),
        "usb_data_ready": re.compile(
            r"redwood-usb:\s*/dev/redwood-usb\s+ready"
        ),
        "nfc_ready_standby": re.compile(
            r"redwood-nfc:\s*/dev/redwood-nfc\s+ready\s*\(standby"
        ),
    }
    milestones: dict[str, int | None] = {k: None for k in milestone_pats}

    fault_pats: list[tuple[str, re.Pattern[str]]] = [
        ("SERIAL_NFC_TLMM_MAP_FAIL", re.compile(r"redwood-nfc:\s*failed to map SM8750 TLMM")),
        ("SERIAL_NFC_STANDBY_CLEAN", re.compile(r"redwood-nfc:\s*boot probe\b")),
        ("SERIAL_USB_DATA_READY", re.compile(r"redwood-usb:\s*cannot create /dev/redwood-usb")),
        ("SERIAL_XHCI_DMA_CONTIG", re.compile(r"redwood-xhci:\s*static DMA arena is not physically contiguous")),
        ("SERIAL_ZERO_USB2_LPM", re.compile(r"\busb2_lpm=1\b|\bENBLSLPM\b.*(?:enabled|=1)|enabling\s+USB2\s+LPM", re.IGNORECASE)),
        ("SERIAL_ZERO_FORBIDDEN_PMIC", re.compile(
            r"(?:spmi\s+write.*0x1ee|"
            r"(?:redwood-(?:usb|nfc|xhci)|rwdrd|rwnfc).*(?:0x1ee|\bs7i\b)|"
            r"(?:write|program|disable|turn\s*off)\b.*(?:ppid\s*[:=\s]\s*0x1ee|\bs7i\b)|"
            r"\bs7i\b\s*(?:write|disabled?|off)\b|"
            r"\bpmic_wr=[1-9]\d*\b|\bi2c_wr=[1-9]\d*\b)",
            re.IGNORECASE,
        )),
        ("SERIAL_ZERO_SMMU_FAULT", re.compile(r"(?:(?:dwc3|usb|xhci|nfc).*smmu.*fault|smmu.*fault.*(?:dwc3|usb|xhci|sid=0x40)|s3a_sf=0x[1-9a-fA-F])", re.IGNORECASE)),
        ("SERIAL_COM6_COM7_INTACT", re.compile(r"(?:qcom_usb_debug.*(?:REFUSED|IO_FAILED|stop_failed=1)|COM[67].*(?:lost|dropped|dead)|redwood-usb-drd.*(?:rollback\b(?!s=0)|rollbacks=[1-9]))", re.IGNORECASE)),
        ("SERIAL_ZERO_KERNEL_PANIC", re.compile(r"(?:panic\(cpu\s+\d+|Debugger called:|Kernel Panic|redwood-(?:nfc|usb|xhci).*(?:panic|crash))", re.IGNORECASE)),
    ]
    benign_pmic_mention_re = re.compile(
        r"(?:^\s*(?:\[[^\]]+\]\s*)?torch:|hard-?skipped|\buntouched\b|refusing\s+to\s+write|wlan_pdc.*s7i\.v)",
        re.IGNORECASE,
    )
    hits_by_code: dict[str, list[dict[str, Any]]] = {code: [] for code, _ in fault_pats}
    clean_lines: list[str] = []

    for lineno, raw_ln in enumerate(lines, start=1):
        ln = _ANSI_ESC_RE.sub("", raw_ln).replace("\x00", "").strip()
        if not ln:
            continue
        clean_lines.append(ln)
        for mkey, mpat in milestone_pats.items():
            if milestones[mkey] is None and mpat.search(ln):
                milestones[mkey] = lineno
        for fcode, fpat in fault_pats:
            if fcode == "SERIAL_NFC_STANDBY_CLEAN" and allow_boot_probe:
                continue
            if fcode == "SERIAL_ZERO_FORBIDDEN_PMIC" and benign_pmic_mention_re.search(ln):
                continue
            if fpat.search(ln):
                hit = {"code": fcode, "line_no": lineno, "text": ln[:180]}
                hits_by_code[fcode].append(hit)
                fault_hits.append(hit)

    rec("SERIAL_LOG_NONEMPTY", len(clean_lines) > 0, f"lines={len(lines)}")
    rec("SERIAL_DRD_DEFAULT_DEVICE_READY", milestones["drd_ready_device"] is not None,
        f"line={milestones['drd_ready_device']}")
    rec("SERIAL_USB_DATA_READY",
        milestones["usb_data_ready"] is not None and not hits_by_code["SERIAL_USB_DATA_READY"],
        f"line={milestones['usb_data_ready']} errs={len(hits_by_code['SERIAL_USB_DATA_READY'])}")
    rec("SERIAL_NFC_STANDBY_READY", milestones["nfc_ready_standby"] is not None,
        f"line={milestones['nfc_ready_standby']}")

    for fcode, _ in fault_pats:
        if fcode == "SERIAL_USB_DATA_READY":
            continue
        hits = hits_by_code[fcode]
        rec(fcode, len(hits) == 0,
            "clean (0 matches)" if not hits else f"{len(hits)} match(es), first line {hits[0]['line_no']}: {hits[0]['text']}")

    # Validate any embedded sysctl lines if present in the boot log
    embedded = extract_bundle_lines("\n".join(clean_lines))
    if embedded:
        emb_lpm_ok = True
        emb_wr_ok = True
        if "hw.nx789j_usb_drd_stats" in embedded:
            try:
                emb_lpm_ok = parse_usb_drd_stats(embedded["hw.nx789j_usb_drd_stats"])["usb2_lpm"] == 0
            except ValueError:
                emb_lpm_ok = False
        if "hw.nx789j_usb_pd_stats" in embedded:
            try:
                emb_wr_ok = emb_wr_ok and (parse_usb_pd_stats(embedded["hw.nx789j_usb_pd_stats"])["pmic_wr"] == 0)
            except ValueError:
                emb_wr_ok = False
        if "hw.nx789j_nfc_probe" in embedded:
            try:
                emb_wr_ok = emb_wr_ok and (parse_nfc_probe(embedded["hw.nx789j_nfc_probe"])["i2c_wr"] == 0)
            except ValueError:
                emb_wr_ok = False
        if "hw.nx789j_chg_thermal" in embedded:
            try:
                emb_wr_ok = emb_wr_ok and (parse_chg_thermal(embedded["hw.nx789j_chg_thermal"])["pmic_wr"] == 0)
            except ValueError:
                emb_wr_ok = False
        rec("SERIAL_EMBEDDED_SYSCTL_REDLINES", emb_lpm_ok and emb_wr_ok,
            f"embedded_keys={sorted(embedded.keys())} lpm_ok={emb_lpm_ok} wr_ok={emb_wr_ok}")

    summary = {
        "lines_scanned": len(lines),
        "milestones_present": sum(1 for v in milestones.values() if v is not None),
        "milestones_total": len(milestones),
        "fault_count": len(fault_hits),
        "com6_com7_preserved": milestones["drd_ready_device"] is not None and not hits_by_code["SERIAL_COM6_COM7_INTACT"],
        "nfc_standby_clean": milestones["nfc_ready_standby"] is not None and not hits_by_code["SERIAL_NFC_STANDBY_CLEAN"],
        "max_usb2_lpm": 1 if hits_by_code["SERIAL_ZERO_USB2_LPM"] else 0,
        "max_pmic_wr": 1 if hits_by_code["SERIAL_ZERO_FORBIDDEN_PMIC"] else 0,
        "max_nfc_i2c_wr": 1 if hits_by_code["SERIAL_ZERO_FORBIDDEN_PMIC"] else 0,
        "com6_com7_intact": milestones["drd_ready_device"] is not None and not hits_by_code["SERIAL_COM6_COM7_INTACT"],
    }
    passed = sum(1 for c in checks if c["ok"])
    uniq_fails = sorted(set(failures))
    verdict = "PASS" if not uniq_fails else "FAIL"
    return {
        "schema": SERIAL_SCHEMA_VERSION,
        "readonly": True,
        "mode": "serial-log",
        "source": source,
        "verdict": verdict,
        "pmic_writes": summary["max_pmic_wr"],
        "checks_passed": passed,
        "checks_failed": len(checks) - passed,
        "checks_total": len(checks),
        "failed_codes": uniq_fails,
        "failures": uniq_fails,
        "milestones": milestones,
        "fault_hits": fault_hits,
        "summary": summary,
        "checks": checks,
    }


def build_serial_offline_fixtures() -> dict[str, tuple[str, bool, str | None]]:
    """Return {name: (boot_log_text, expect_pass, expected_fail_code)} for COM6 replay CI."""
    clean_cold = "\n".join([
        "[0.112] QcomUsbDebug: DWC3 active (SMMU SID 0x40 bypass, COM6/COM7 online)",
        "[0.240] torch: channel 42 is flash (ppid 0x1ee, map 0x2a01ee); written by system 0",
        "[0.260] rm-fan: ready (OFF at boot, 0 hw writes; pwm190=a10/o0; 0x1ee hard-skipped)",
        "[0.265] periph-rm: 0x1ee HARD-SKIPPED (flash LED)",
        "[0.310] bt: powered down (BT_EN=0 only, s7i/shared_rails untouched, err=0)",
        "[0.415] \x1b[32mredwood-usb: /dev/redwood-usb ready (high-speed Port 1 data pipe)\x1b[0m",
        "[0.422] redwood-usb-drd: /dev/redwood-usb-drd ready (default DEVICE, COM6/COM7 preserved)",
        "[0.438] redwood-nfc: /dev/redwood-nfc ready (standby, SN300 0x28 / ST21NFC 0x08 auto-probe)",
        "[2.890] SpringBoard[65]: boot complete, usb2_lpm=0 pmic_wr=0 i2c_wr=0",
    ]) + "\n"

    clean_otg = clean_cold + "\n".join([
        "[18.100] redwood-xhci: port 1 -> slot 1 vid=0781 pid=5567 speed=4 msc=1 hid=0 uac2=0",
        "[18.120] redwood-xhci: registered read-only USB Mass Storage block device /dev/rusb0",
        "[24.005] redwood-usb-drd: returned to DEVICE role, COM6/COM7 resumed cleanly",
        "hw.nx789j_nfc_probe: sda=1 scl=1 ven=0 clkreq=0 irq=0 egpio=0x1f sn300_ack=0 st21_ack=0 hint=none i2c_wr=0",
        "hw.nx789j_usb_pd_stats: online=1 proto=PD_PPS pps=1 epr=0 live_mv=18120 live_ma=4350 live_mw=78822 neg_mv=18200 neg_ma=4400 neg_mw=80080 max_mv=21000 max_ma=5000 max_w=105 icl_ma=4400 pdo_pos=4 src_pdos=5 pps_pdos=2 cc=CC2 temp_dc=315 rdo=0x40071c58 pmic_wr=0",
    ]) + "\n"

    return {
        "serial-cold-boot-pass": (clean_cold, True, None),
        "serial-otg-clean-boot-pass": (clean_otg, True, None),
        "serial-fault-missing-drd-ready": (
            clean_cold.replace(
                "redwood-usb-drd: /dev/redwood-usb-drd ready (default DEVICE, COM6/COM7 preserved)",
                "redwood-usb-drd: skipped",
            ),
            False,
            "SERIAL_DRD_DEFAULT_DEVICE_READY",
        ),
        "serial-fault-nfc-boot-probe": (
            clean_cold + "[0.440] redwood-nfc: boot probe rc=-19 chip=none addr=0x0 ver=0x0 mfr=0x0\n",
            False,
            "SERIAL_NFC_STANDBY_CLEAN",
        ),
        "serial-fault-usb2-lpm": (
            clean_cold + "[1.100] dwc3: warning usb2_lpm=1 ENBLSLPM enabled\n",
            False,
            "SERIAL_ZERO_USB2_LPM",
        ),
        "serial-fault-pmic-0x1ee": (
            clean_cold + "[1.200] spmi write ppid=0x1ee reg=0x46 val=0x01\n",
            False,
            "SERIAL_ZERO_FORBIDDEN_PMIC",
        ),
        "serial-fault-smmu-fault": (
            clean_cold + "[3.450] arm-smmu: dwc3 smmu fault sid=0x40 iova=0x90000000\n",
            False,
            "SERIAL_ZERO_SMMU_FAULT",
        ),
        "serial-fault-com6-rollback": (
            clean_cold + "[3.800] redwood-usb-drd: host start failed, rollback to DEVICE\n",
            False,
            "SERIAL_COM6_COM7_INTACT",
        ),
        "serial-fault-kernel-panic": (
            clean_cold + "[4.000] panic(cpu 0 caller 0xfffffe00): redwood-usb-drd fault\n",
            False,
            "SERIAL_ZERO_KERNEL_PANIC",
        ),
        "serial-fault-embedded-sysctl": (
            clean_cold + "hw.nx789j_usb_drd_stats: role=device corrupted_truncated_line\n",
            False,
            "SERIAL_EMBEDDED_SYSCTL_REDLINES",
        ),
    }


def run_serial_offline_fixture_suite(name: str) -> dict[str, Any]:
    sfix = build_serial_offline_fixtures()
    guard_ok, guard_errs = run_readonly_guard_selftest()
    if name != "serial-all":
        log_txt, _, _ = sfix[name]
        return verify_serial_log(log_txt, source=f"offline-fixture:{name}")

    results: list[dict[str, Any]] = []
    all_ok = len(guard_errs) == 0
    total_assertions = guard_ok
    for fname, (log_txt, expect_pass, expected_code) in sfix.items():
        res = verify_serial_log(log_txt, source=f"offline-fixture:{fname}")
        total_assertions += res["checks_total"]
        if expect_pass:
            matched = res["verdict"] == "PASS"
        else:
            matched = res["verdict"] == "FAIL" and (expected_code in res["failed_codes"])
        if not matched:
            all_ok = False
        results.append({
            "fixture": fname,
            "expect_pass": expect_pass,
            "expected_fail_code": expected_code,
            "verdict": res["verdict"],
            "failed_codes": res["failed_codes"],
            "matched": matched,
        })
    return {
        "schema": SERIAL_SCHEMA_VERSION,
        "readonly": True,
        "mode": "serial-all",
        "source": "offline-fixture:serial-all",
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly_guard_checks": guard_ok,
        "readonly_guard_errors": guard_errs,
        "fixtures_passed": sum(1 for r in results if r["matched"]),
        "fixtures_total": len(results),
        "assertions_total": total_assertions,
        "results": results,
    }


def _extract_compare_metrics(obj: dict[str, Any]) -> dict[str, Any]:
    """Normalize comparable health & redline metrics across verify/series/serial JSON verdicts."""
    schema = str(obj.get("schema") or "")
    parsed = obj.get("parsed") if isinstance(obj.get("parsed"), dict) else {}
    summary = obj.get("summary") if isinstance(obj.get("summary"), dict) else {}
    drd = parsed.get("hw.nx789j_usb_drd_stats") if isinstance(parsed.get("hw.nx789j_usb_drd_stats"), dict) else {}
    pd = parsed.get("hw.nx789j_usb_pd_stats") if isinstance(parsed.get("hw.nx789j_usb_pd_stats"), dict) else {}
    pdcaps = parsed.get("hw.nx789j_usb_pd_caps") if isinstance(parsed.get("hw.nx789j_usb_pd_caps"), dict) else {}
    xhci = parsed.get("hw.nx789j_usb_xhci_stats") if isinstance(parsed.get("hw.nx789j_usb_xhci_stats"), dict) else {}
    th = parsed.get("hw.nx789j_chg_thermal") if isinstance(parsed.get("hw.nx789j_chg_thermal"), dict) else {}
    nfc = parsed.get("hw.nx789j_nfc_probe") if isinstance(parsed.get("hw.nx789j_nfc_probe"), dict) else {}

    usb2_lpm = summary.get("max_usb2_lpm") if "max_usb2_lpm" in summary else drd.get("usb2_lpm")
    if usb2_lpm is not None and "usb2_lpm" in xhci:
        usb2_lpm = max(int(usb2_lpm), int(xhci["usb2_lpm"]))
    if "max_pmic_wr" in summary:
        pmic_wr = summary.get("max_pmic_wr")
    elif "pmic_wr" in pd or "pmic_wr" in th or "pmic_wr" in pdcaps or "pmic_wr" in xhci:
        pmic_wr = max(int(pd.get("pmic_wr") or 0), int(th.get("pmic_wr") or 0),
                      int(pdcaps.get("pmic_wr") or 0), int(xhci.get("pmic_wr") or 0))
    else:
        pmic_wr = obj.get("pmic_writes")
    nfc_i2c_wr = summary.get("max_nfc_i2c_wr") if "max_nfc_i2c_wr" in summary else nfc.get("i2c_wr")

    pd_max_w = pdcaps.get("max_w") if "max_w" in pdcaps else pd.get("max_w")
    pd_caps_count = pdcaps.get("pdo_count") if "pdo_count" in pdcaps else pd.get("src_pdos")
    pps_pdo_count = pdcaps.get("pps_count") if "pps_count" in pdcaps else pd.get("pps_pdos")
    epr_avs_count = pdcaps.get("epr_avs_count") if "epr_avs_count" in pdcaps else None
    xhci_otg_preflight = xhci.get("otg_preflight") if "otg_preflight" in xhci else None
    xhci_dma_contig = xhci.get("dma_contig") if "dma_contig" in xhci else None

    com6_intact: bool | None = None
    if "com6_com7_preserved" in summary:
        com6_intact = bool(summary["com6_com7_preserved"])
    elif "com6_com7_intact" in summary:
        com6_intact = bool(summary["com6_com7_intact"])
    elif drd:
        com6_intact = (drd.get("role") == "device" and drd.get("dev_susp") == 0 and drd.get("rollbacks", 0) == 0)

    thermal_level_max = summary.get("thermal_level_max") if "thermal_level_max" in summary else th.get("level")
    cap_ma_min = summary.get("cap_ma_min") if "cap_ma_min" in summary else th.get("cap_ma")
    batt_c_max = summary.get("batt_c_max")
    if batt_c_max is None and "batt_deci_c" in th and th["batt_deci_c"] is not None:
        batt_c_max = round(float(th["batt_deci_c"]) / 10.0, 1)

    failed = sorted(set(str(x) for x in (obj.get("failed_codes") or obj.get("failures") or [])))
    return {
        "schema": schema,
        "readonly": obj.get("readonly"),
        "verdict": str(obj.get("verdict") or "UNKNOWN"),
        "checks_passed": obj.get("checks_passed"),
        "checks_total": obj.get("checks_total"),
        "assertions_total": obj.get("assertions_total"),
        "fixtures_passed": obj.get("fixtures_passed"),
        "fixtures_total": obj.get("fixtures_total"),
        "failed_codes": failed,
        "usb2_lpm": usb2_lpm,
        "pmic_wr": pmic_wr,
        "nfc_i2c_wr": nfc_i2c_wr,
        "com6_com7_intact": com6_intact,
        "thermal_level_max": thermal_level_max,
        "cap_ma_min": cap_ma_min,
        "batt_c_max": batt_c_max,
        "pd_max_w": pd_max_w,
        "pd_caps_count": pd_caps_count,
        "pps_pdo_count": pps_pdo_count,
        "epr_avs_count": epr_avs_count,
        "xhci_otg_preflight": xhci_otg_preflight,
        "xhci_dma_contig": xhci_dma_contig,
        "milestones_present": summary.get("milestones_present"),
        "fault_count": summary.get("fault_count"),
    }


def compare_verdicts(
    base_obj: dict[str, Any],
    cur_obj: dict[str, Any],
    *,
    base_label: str = "base",
    cur_label: str = "cur",
    max_temp_rise_c: float = 3.0,
) -> dict[str, Any]:
    """Strictly read-only cross-wave regression comparison for NX789J USB-C & NFC verdicts."""
    b = _extract_compare_metrics(base_obj)
    c = _extract_compare_metrics(cur_obj)
    regressions: list[dict[str, str]] = []
    improvements: list[dict[str, str]] = []

    def add_reg(code: str, sev: str, detail: str) -> None:
        regressions.append({"code": code, "severity": sev, "detail": detail})

    def add_imp(code: str, detail: str) -> None:
        improvements.append({"code": code, "detail": detail})

    valid_schemas = {SCHEMA_VERSION, SERIES_SCHEMA_VERSION, SERIAL_SCHEMA_VERSION}
    if b["schema"] not in valid_schemas or c["schema"] not in valid_schemas or b["schema"] != c["schema"]:
        add_reg("SCHEMA_MISMATCH", "P0_CRITICAL", f"base={b['schema']!r} vs cur={c['schema']!r}")
    if c["readonly"] is not True:
        add_reg("READONLY_CONTRACT_BREACH", "P0_CRITICAL", f"cur.readonly={c['readonly']!r} (must be true)")
    if b["verdict"] == "PASS" and c["verdict"] != "PASS":
        add_reg("VERDICT_REGRESSION", "P0_CRITICAL", f"{b['verdict']} -> {c['verdict']}")
    elif b["verdict"] != "PASS" and c["verdict"] == "PASS":
        add_imp("VERDICT_RECOVERED", f"{b['verdict']} -> PASS")

    # Hard safety redlines (never tolerate regressions in USB2 LPM, PMIC writes, NFC I2C writes, COM6/COM7)
    if c["usb2_lpm"] is not None and (c["usb2_lpm"] > 0 or (b["usb2_lpm"] is not None and c["usb2_lpm"] > b["usb2_lpm"])):
        add_reg("USB2_LPM_REGRESSION", "P0_CRITICAL", f"base={b['usb2_lpm']} -> cur={c['usb2_lpm']}")
    if c["pmic_wr"] is not None and (c["pmic_wr"] > 0 or (b["pmic_wr"] is not None and c["pmic_wr"] > b["pmic_wr"])):
        add_reg("PMIC_WRITE_REGRESSION", "P0_CRITICAL", f"base={b['pmic_wr']} -> cur={c['pmic_wr']}")
    if c["nfc_i2c_wr"] is not None and (c["nfc_i2c_wr"] > 0 or (b["nfc_i2c_wr"] is not None and c["nfc_i2c_wr"] > b["nfc_i2c_wr"])):
        add_reg("NFC_I2C_WRITE_REGRESSION", "P0_CRITICAL", f"base={b['nfc_i2c_wr']} -> cur={c['nfc_i2c_wr']}")
    if b["com6_com7_intact"] is True and c["com6_com7_intact"] is False:
        add_reg("COM6_COM7_DROP_REGRESSION", "P0_CRITICAL", "COM6/COM7 intact=True -> False")
    elif b["com6_com7_intact"] is False and c["com6_com7_intact"] is True:
        add_imp("COM6_COM7_RESTORED", "COM6/COM7 intact=False -> True")

    # Failed codes delta
    new_fails = sorted(set(c["failed_codes"]) - set(b["failed_codes"]))
    cleared_fails = sorted(set(b["failed_codes"]) - set(c["failed_codes"]))
    if new_fails:
        add_reg("NEW_FAILED_CODES", "P1_HIGH", f"added={new_fails}")
    if cleared_fails:
        add_imp("FAILED_CODES_CLEARED", f"cleared={cleared_fails}")

    # Assertions / checks coverage delta
    if b["assertions_total"] is not None and c["assertions_total"] is not None:
        if c["assertions_total"] < b["assertions_total"]:
            add_reg("ASSERTIONS_DROP", "P1_HIGH", f"assertions {b['assertions_total']} -> {c['assertions_total']}")
        elif c["assertions_total"] > b["assertions_total"]:
            add_imp("ASSERTIONS_INCREASED", f"assertions {b['assertions_total']} -> {c['assertions_total']}")
    elif b["checks_passed"] is not None and c["checks_passed"] is not None:
        if c["checks_passed"] < b["checks_passed"]:
            add_reg("CHECKS_PASSED_DROP", "P1_HIGH", f"checks_passed {b['checks_passed']} -> {c['checks_passed']}")
        elif c["checks_passed"] > b["checks_passed"]:
            add_imp("CHECKS_PASSED_INCREASED", f"checks_passed {b['checks_passed']} -> {c['checks_passed']}")

    # Thermal throttling & battery temperature headroom delta
    if b["thermal_level_max"] is not None and c["thermal_level_max"] is not None:
        if c["thermal_level_max"] > b["thermal_level_max"]:
            add_reg("THERMAL_TIER_REGRESSION", "P1_HIGH", f"level L{b['thermal_level_max']} -> L{c['thermal_level_max']}")
        elif c["thermal_level_max"] < b["thermal_level_max"]:
            add_imp("THERMAL_TIER_IMPROVED", f"level L{b['thermal_level_max']} -> L{c['thermal_level_max']}")
    if b["cap_ma_min"] is not None and c["cap_ma_min"] is not None:
        if c["cap_ma_min"] < b["cap_ma_min"]:
            add_reg("THERMAL_CAP_REGRESSION", "P1_HIGH", f"cap_ma {b['cap_ma_min']} -> {c['cap_ma_min']}")
        elif c["cap_ma_min"] > b["cap_ma_min"]:
            add_imp("THERMAL_CAP_IMPROVED", f"cap_ma {b['cap_ma_min']} -> {c['cap_ma_min']}")
    if b["batt_c_max"] is not None and c["batt_c_max"] is not None:
        delta_c = round(float(c["batt_c_max"]) - float(b["batt_c_max"]), 2)
        if delta_c > max_temp_rise_c:
            add_reg("BATT_TEMP_RISE_REGRESSION", "P1_HIGH", f"peak_c {b['batt_c_max']} -> {c['batt_c_max']} (+{delta_c}C > {max_temp_rise_c}C)")
        elif delta_c < -max_temp_rise_c:
            add_imp("BATT_TEMP_COOLED", f"peak_c {b['batt_c_max']} -> {c['batt_c_max']} ({delta_c}C)")

    # USB-PD charging power-tier & PPS/EPR capability regression tracking
    if b["pd_max_w"] is not None and c["pd_max_w"] is not None and b["pd_max_w"] > 0:
        if c["pd_max_w"] < b["pd_max_w"]:
            add_reg("PD_POWER_TIER_REGRESSION", "P1_HIGH", f"max_w {b['pd_max_w']}W -> {c['pd_max_w']}W")
        elif c["pd_max_w"] > b["pd_max_w"]:
            add_imp("PD_POWER_TIER_IMPROVED", f"max_w {b['pd_max_w']}W -> {c['pd_max_w']}W")
    if b["pps_pdo_count"] is not None and c["pps_pdo_count"] is not None:
        if b["pps_pdo_count"] > 0 and c["pps_pdo_count"] == 0:
            add_reg("PD_PPS_CAPS_LOST", "P1_HIGH", f"pps_pdos {b['pps_pdo_count']} -> 0")
        elif c["pps_pdo_count"] > b["pps_pdo_count"]:
            add_imp("PD_PPS_CAPS_GAINED", f"pps_pdos {b['pps_pdo_count']} -> {c['pps_pdo_count']}")
    if b["epr_avs_count"] is not None and c["epr_avs_count"] is not None:
        if b["epr_avs_count"] > 0 and c["epr_avs_count"] == 0:
            add_reg("PD_EPR_AVS_LOST", "P1_HIGH", f"epr_avs {b['epr_avs_count']} -> 0")
        elif c["epr_avs_count"] > b["epr_avs_count"]:
            add_imp("PD_EPR_AVS_GAINED", f"epr_avs {b['epr_avs_count']} -> {c['epr_avs_count']}")

    # xHCI OTG preflight & DMA contiguity regression tracking
    if b["xhci_dma_contig"] == 1 and c["xhci_dma_contig"] == 0:
        add_reg("XHCI_DMA_CONTIG_REGRESSION", "P0_CRITICAL", "dma_contig 1 -> 0")
    if b["xhci_otg_preflight"] == "ready" and c["xhci_otg_preflight"] == "blocked":
        add_reg("XHCI_OTG_PREFLIGHT_REGRESSION", "P1_HIGH", "otg_preflight ready -> blocked")
    elif b["xhci_otg_preflight"] == "blocked" and c["xhci_otg_preflight"] == "ready":
        add_imp("XHCI_OTG_PREFLIGHT_READY", "otg_preflight blocked -> ready")

    # COM6 serial boot milestones & fault hits delta
    if b["milestones_present"] is not None and c["milestones_present"] is not None:
        if c["milestones_present"] < b["milestones_present"]:
            add_reg("SERIAL_MILESTONE_DROP", "P0_CRITICAL", f"milestones {b['milestones_present']} -> {c['milestones_present']}")
    if b["fault_count"] is not None and c["fault_count"] is not None:
        if c["fault_count"] > b["fault_count"]:
            add_reg("SERIAL_FAULT_INCREASE", "P0_CRITICAL", f"faults {b['fault_count']} -> {c['fault_count']}")
        elif c["fault_count"] < b["fault_count"]:
            add_imp("SERIAL_FAULTS_CLEARED", f"faults {b['fault_count']} -> {c['fault_count']}")

    status = "REGRESSED" if regressions else ("IMPROVED" if improvements else "UNCHANGED")
    verdict = "FAIL" if regressions else "PASS"
    reg_codes = sorted({r["code"] for r in regressions})
    return {
        "schema": DIFF_SCHEMA_VERSION,
        "readonly": True,
        "mode": "compare",
        "source": f"compare:{base_label}..{cur_label}",
        "base_label": base_label,
        "cur_label": cur_label,
        "compared_schema": c["schema"] or b["schema"],
        "status": status,
        "verdict": verdict,
        "regression_count": len(regressions),
        "improvement_count": len(improvements),
        "failed_codes": reg_codes,
        "failures": reg_codes,
        "regressions": regressions,
        "improvements": improvements,
        "metrics": {"base": b, "cur": c},
    }


def _svg_trend_chart(rows: list[dict[str, Any]]) -> str:
    """Pure offline inline SVG multi-wave evolution chart (PD Max W + Battery Peak C; zero external URLs)."""
    if not rows:
        return ""
    w, h, pad = 640, 180, 36
    n = len(rows)
    powers = [float(r["pd_max_w"]) if r.get("pd_max_w") is not None else 0.0 for r in rows]
    temps = [float(r["batt_c_max"]) if r.get("batt_c_max") is not None else 30.0 for r in rows]
    p_hi = max(max(powers), 30.0)
    t_lo, t_hi = min(min(temps), 20.0), max(max(temps), 50.0)
    t_span = max(t_hi - t_lo, 5.0)

    def x_at(i: int) -> float:
        return pad + (w - 2 * pad) * (i / max(n - 1, 1))

    p_pts = " ".join(f"{x_at(i):.1f},{h - pad - (h - 2 * pad) * (p / p_hi):.1f}" for i, p in enumerate(powers))
    t_pts = " ".join(f"{x_at(i):.1f},{h - pad - (h - 2 * pad) * ((t - t_lo) / t_span):.1f}" for i, t in enumerate(temps))
    dots = "".join(
        f'<circle cx="{x_at(i):.1f}" cy="{h - pad - (h - 2 * pad) * (powers[i] / p_hi):.1f}" r="3.5" fill="#22c55e"/>'
        f'<text x="{x_at(i):.1f}" y="{h - 10}" text-anchor="middle" fill="#94a3b8" font-size="10">{html.escape(str(rows[i]["wave"])[:12])}</text>'
        for i in range(n)
    )
    return (
        f'<svg viewBox="0 0 {w} {h}" width="100%" height="{h}" '
        'style="background:#0f172a;border:1px solid #334155;border-radius:8px">'
        f'<line x1="{pad}" y1="{h - pad}" x2="{w - pad}" y2="{h - pad}" stroke="#475569" stroke-width="1"/>'
        f'<polyline fill="none" stroke="#22c55e" stroke-width="2.5" points="{p_pts}"/>'
        f'<polyline fill="none" stroke="#f97316" stroke-width="2" stroke-dasharray="4 3" points="{t_pts}"/>'
        f'{dots}'
        f'<text x="{pad}" y="18" fill="#22c55e" font-size="11">PD Max Power (W): {int(min(powers))}..{int(max(powers))}W</text>'
        f'<text x="275" y="18" fill="#f97316" font-size="11">Peak Batt Temp (C): {min(temps):.1f}..{max(temps):.1f}C</text>'
        f'<text x="{w - 115}" y="18" fill="#94a3b8" font-size="11">Waves: {n}</text>'
        "</svg>"
    )


def compute_usbnfc_trend(
    snapshots: list[tuple[str, dict[str, Any]]],
    *,
    max_temp_rise_c: float = 3.0,
) -> dict[str, Any]:
    """Compute multi-wave read-only USB-C/PD/xHCI/NFC evolution trend (schema nx789j.usbnfc.trend.v1)."""
    if len(snapshots) < 2:
        raise ValueError("compute_usbnfc_trend requires at least 2 wave snapshots")
    rows: list[dict[str, Any]] = []
    for label, obj in snapshots:
        m = _extract_compare_metrics(obj)
        rows.append({
            "wave": str(label),
            "schema": m["schema"],
            "verdict": m["verdict"],
            "checks_passed": m["checks_passed"],
            "assertions_total": m["assertions_total"],
            "usb2_lpm": m["usb2_lpm"],
            "pmic_wr": m["pmic_wr"],
            "nfc_i2c_wr": m["nfc_i2c_wr"],
            "com6_com7_intact": m["com6_com7_intact"],
            "pd_max_w": m["pd_max_w"],
            "pd_caps_count": m["pd_caps_count"],
            "pps_pdo_count": m["pps_pdo_count"],
            "epr_avs_count": m["epr_avs_count"],
            "xhci_dma_contig": m["xhci_dma_contig"],
            "xhci_otg_preflight": m["xhci_otg_preflight"],
            "thermal_level_max": m["thermal_level_max"],
            "cap_ma_min": m["cap_ma_min"],
            "batt_c_max": m["batt_c_max"],
        })

    step_diffs: list[dict[str, Any]] = []
    all_regs: list[dict[str, Any]] = []
    all_imps: list[dict[str, Any]] = []

    for idx in range(1, len(snapshots)):
        b_lbl, b_obj = snapshots[idx - 1]
        c_lbl, c_obj = snapshots[idx]
        d = compare_verdicts(b_obj, c_obj, base_label=b_lbl, cur_label=c_lbl, max_temp_rise_c=max_temp_rise_c)
        step_regs = list(d["regressions"])
        step_imps = list(d["improvements"])
        r_prev, r_cur = rows[idx - 1], rows[idx]
        if r_prev["verdict"] != "PASS" and r_cur["verdict"] == "PASS":
            step_imps.append({"code": "VERDICT_RECOVERED", "detail": f"{b_lbl}->{c_lbl}: {r_prev['verdict']}->PASS"})
        if (
            r_prev["checks_passed"] is not None
            and r_cur["checks_passed"] is not None
            and r_cur["checks_passed"] > r_prev["checks_passed"]
        ):
            step_imps.append({
                "code": "ASSERTIONS_EXPANDED",
                "detail": f"{b_lbl}->{c_lbl}: checks_passed {r_prev['checks_passed']}->{r_cur['checks_passed']}",
            })
        for reg in step_regs:
            all_regs.append({"step": f"{b_lbl}->{c_lbl}", **reg})
        for imp in step_imps:
            all_imps.append({"step": f"{b_lbl}->{c_lbl}", **imp})
        step_diffs.append({
            "from": b_lbl,
            "to": c_lbl,
            "status": "REGRESSED" if step_regs else ("IMPROVED" if step_imps else "UNCHANGED"),
            "verdict": "FAIL" if step_regs else "PASS",
            "regression_count": len(step_regs),
            "improvement_count": len(step_imps),
            "failed_codes": sorted({r["code"] for r in step_regs}),
        })

    # Global trajectory redline checks across all waves
    zero_lpm_all = all((r["usb2_lpm"] or 0) == 0 for r in rows)
    zero_pmic_all = all((r["pmic_wr"] or 0) == 0 for r in rows)
    zero_i2c_all = all((r["nfc_i2c_wr"] or 0) == 0 for r in rows)
    com6_all = all(r["com6_com7_intact"] is not False for r in rows)
    waves_pass = sum(1 for r in rows if r["verdict"] == "PASS")
    waves_fail = len(rows) - waves_pass

    checks: list[dict[str, Any]] = [
        {"code": "TREND_ZERO_REGRESSIONS", "ok": len(all_regs) == 0, "detail": f"regressions={len(all_regs)}"},
        {"code": "TREND_ZERO_USB2_LPM", "ok": zero_lpm_all, "detail": f"zero_lpm_all={zero_lpm_all}"},
        {"code": "TREND_ZERO_PMIC_WRITES", "ok": zero_pmic_all, "detail": f"zero_pmic_all={zero_pmic_all}"},
        {"code": "TREND_ZERO_NFC_I2C_WRITES", "ok": zero_i2c_all, "detail": f"zero_i2c_all={zero_i2c_all}"},
        {"code": "TREND_COM6_COM7_INTACT", "ok": com6_all, "detail": f"com6_com7_intact_all={com6_all}"},
    ]
    failed_codes = sorted({r["code"] for r in all_regs} | {c["code"] for c in checks if not c["ok"]})
    has_reg = len(failed_codes) > 0
    status = "REGRESSED" if has_reg else ("IMPROVED" if all_imps else "UNCHANGED")
    verdict = "FAIL" if has_reg else "PASS"

    p_vals = [r["pd_max_w"] for r in rows if r["pd_max_w"] is not None]
    t_vals = [r["batt_c_max"] for r in rows if r["batt_c_max"] is not None]
    summary = {
        "waves_total": len(rows),
        "waves_pass": waves_pass,
        "waves_fail": waves_fail,
        "first_wave": rows[0]["wave"],
        "latest_wave": rows[-1]["wave"],
        "pd_max_w_min": min(p_vals) if p_vals else None,
        "pd_max_w_max": max(p_vals) if p_vals else None,
        "batt_c_peak": max(t_vals) if t_vals else None,
        "com6_com7_intact_all": com6_all,
        "zero_lpm_all": zero_lpm_all,
        "zero_pmic_wr_all": zero_pmic_all,
        "zero_nfc_i2c_wr_all": zero_i2c_all,
        "latest_otg_preflight": rows[-1]["xhci_otg_preflight"],
    }
    return {
        "schema": TREND_SCHEMA_VERSION,
        "readonly": True,
        "mode": "trend",
        "source": f"trend:{rows[0]['wave']}..{rows[-1]['wave']}({len(rows)})",
        "status": status,
        "verdict": verdict,
        "overall_pass": not has_reg,
        "waves_total": len(rows),
        "regression_count": len(all_regs),
        "improvement_count": len(all_imps),
        "checks_passed": sum(1 for c in checks if c["ok"]),
        "checks_failed": sum(1 for c in checks if not c["ok"]),
        "checks_total": len(checks),
        "failed_codes": failed_codes,
        "failures": failed_codes,
        "summary": summary,
        "rows": rows,
        "step_diffs": step_diffs,
        "regressions": all_regs,
        "improvements": all_imps,
        "checks": checks,
    }


TREND_VALID_INPUT_SCHEMAS = {SCHEMA_VERSION, SERIES_SCHEMA_VERSION, SERIAL_SCHEMA_VERSION}

TREND_CSV_COLUMNS = (
    "wave",
    "schema",
    "verdict",
    "checks_passed",
    "assertions_total",
    "usb2_lpm",
    "pmic_wr",
    "nfc_i2c_wr",
    "com6_com7_intact",
    "pd_max_w",
    "pd_caps_count",
    "pps_pdo_count",
    "epr_avs_count",
    "xhci_dma_contig",
    "xhci_otg_preflight",
    "thermal_level_max",
    "cap_ma_min",
    "batt_c_max",
)


def _canonical_wave_key(label: str) -> str:
    """Normalize wave label for separator-invariant ordering & dual-source dedup (v58_wave8 == v58-wave8)."""
    return re.sub(r"[^a-z0-9]+", "-", label.strip().lower()).strip("-")


def _natural_wave_sort_key(name: str) -> tuple[tuple[int, Any], ...]:
    """Natural alphanumeric key (separator-normalized so v58_wave6 < v58_wave7 < v58-wave8 < v58_wave10)."""
    parts = re.split(r"(\d+)", _canonical_wave_key(name))
    key: list[tuple[int, Any]] = []
    for part in parts:
        if not part:
            continue
        if part.isdigit():
            key.append((0, int(part)))
        else:
            key.append((1, part))
    return tuple(key)


_BUNDLE_INTEGRITY_CHECKS = {
    "bundle_dir_and_manifest_valid",
    "sha256sums_and_manifest_verified",
    "no_untracked_files_in_bundle",
    "pure_lf_all_text_artifacts",
    "html_zero_external_urls_and_scripts",
    "json_contracts_parseable_and_readonly",
}


def load_trend_dir(trend_dir: Path) -> list[tuple[str, dict[str, Any]]]:
    """Auto-discover >=2 read-only verdict JSONs in natural wave order with signed-bundle dedup.

    Supports both flat `<wave>.json` files and `<wave>/usbnfc_verdict.json` bundle directories.
    When both a flat JSON and an intact signed bundle exist for the same canonical wave key,
    prefers the verified signed bundle and drops the duplicate flat file. Signed bundles that
    fail cryptographic/structural integrity (checks 1..6) are rejected fail-closed.
    """
    if not trend_dir.is_dir():
        raise ValueError(f"--trend-dir not found or not a directory: {trend_dir}")

    # canonical_key -> (priority, label, obj); priority 2 = intact signed bundle, 1 = unsigned/flat json
    selected: dict[str, tuple[int, str, dict[str, Any]]] = {}

    for entry in sorted(trend_dir.iterdir(), key=lambda p: _natural_wave_sort_key(p.name)):
        label = ""
        fp: Path | None = None
        priority = 1
        if entry.is_file() and entry.suffix.lower() == ".json":
            if entry.name.lower() == "bundle_manifest.json":
                continue
            label = entry.stem
            fp = entry
            priority = 1
        elif entry.is_dir():
            vp = entry / "usbnfc_verdict.json"
            if not vp.is_file():
                continue
            label = entry.name
            fp = vp
            has_sig = (entry / "bundle_manifest.json").is_file() or (entry / "SHA256SUMS.txt").is_file()
            if has_sig:
                vres = verify_usbnfc_bundle(entry, require_pass=False)
                failed = set(vres.get("failed_codes") or [])
                if failed & _BUNDLE_INTEGRITY_CHECKS:
                    continue
                priority = 2
            else:
                priority = 1
        else:
            continue

        try:
            obj = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        if obj.get("readonly") is not True:
            continue
        if str(obj.get("schema") or "") not in TREND_VALID_INPUT_SCHEMAS:
            continue

        ckey = _canonical_wave_key(label) or label
        prev = selected.get(ckey)
        if prev is None or priority > prev[0]:
            selected[ckey] = (priority, label, obj)

    snaps = [
        (lbl, obj)
        for _, lbl, obj in sorted(selected.values(), key=lambda item: _natural_wave_sort_key(item[1]))
    ]
    if len(snaps) < 2:
        raise ValueError(
            f"--trend-dir {trend_dir} yielded {len(snaps)} valid read-only verdict(s); require >= 2"
        )
    return snaps


def _csv_cell(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, bool):
        return "true" if val else "false"
    return str(val).replace("\r\n", " ").replace("\r", " ").replace("\n", " ")


def render_trend_csv(verdict_obj: dict[str, Any]) -> str:
    """Render pure-LF (CR=0) RFC-4180 CSV ledger for multi-wave trends or single/diff verdicts."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    schema = str(verdict_obj.get("schema") or "")

    if schema == TREND_SCHEMA_VERSION and isinstance(verdict_obj.get("rows"), list):
        writer.writerow(TREND_CSV_COLUMNS)
        for row in verdict_obj["rows"]:
            writer.writerow([_csv_cell(row.get(col)) for col in TREND_CSV_COLUMNS])
    elif isinstance(verdict_obj.get("results"), list) and schema in (
        TREND_SCHEMA_VERSION,
        BUNDLE_VERIFY_SCHEMA_VERSION,
        DIFF_SCHEMA_VERSION,
    ):
        cols = ("fixture", "verdict", "matched", "failed_codes")
        writer.writerow(cols)
        for item in verdict_obj["results"]:
            fc = ";".join(str(x) for x in (item.get("failed_codes") or []))
            writer.writerow([
                _csv_cell(item.get("fixture")),
                _csv_cell(item.get("verdict")),
                _csv_cell(item.get("matched")),
                _csv_cell(fc),
            ])
    elif schema == DIFF_SCHEMA_VERSION and isinstance(verdict_obj.get("metrics"), dict):
        writer.writerow(TREND_CSV_COLUMNS)
        for role_key, label_key in (("base", "base_label"), ("cur", "cur_label")):
            m = verdict_obj["metrics"].get(role_key) or {}
            row = {"wave": verdict_obj.get(label_key, role_key), **m}
            writer.writerow([_csv_cell(row.get(col)) for col in TREND_CSV_COLUMNS])
    else:
        m = _extract_compare_metrics(verdict_obj)
        row = {"wave": verdict_obj.get("source", "single"), **m}
        writer.writerow(TREND_CSV_COLUMNS)
        writer.writerow([_csv_cell(row.get(col)) for col in TREND_CSV_COLUMNS])

    return buf.getvalue().replace("\r\n", "\n").replace("\r", "\n")


def render_report_md(verdict_obj: dict[str, Any]) -> str:
    """Render pure-LF offline Markdown diagnostic report for single-shot, series, serial-log, diff, or trend verdicts."""
    schema = verdict_obj.get("schema", "")
    verdict = verdict_obj.get("verdict", "UNKNOWN")
    source = verdict_obj.get("source", "")
    lines = [
        "# NX789J USB-C & NFC Read-Only Verification Report",
        "",
        f"- **Schema**: `{schema}`",
        f"- **Verdict**: **{verdict}** (`readonly={verdict_obj.get('readonly')}`)",
        f"- **Source**: `{source}`",
    ]
    if schema == TREND_SCHEMA_VERSION and isinstance(verdict_obj.get("rows"), list):
        lines.extend([
            f"- **Trend Status**: `{verdict_obj.get('status')}` (`waves={verdict_obj.get('waves_total', 0)}`, `regressions={verdict_obj.get('regression_count', 0)}`, `improvements={verdict_obj.get('improvement_count', 0)}`)",
            "",
            "## Multi-Wave USB-C / PD / xHCI / NFC Evolution",
            "",
            "| Wave | Verdict | Checks | PD Max W | PPS/AVS | OTG Preflight | LPM | PMIC WR | Batt Peak C |",
            "| --- | --- | ---: | ---: | --- | --- | ---: | ---: | ---: |",
        ])
        for r in verdict_obj["rows"]:
            lines.append(
                f"| `{r['wave']}` | **{r['verdict']}** | {r['checks_passed']} | {r['pd_max_w']} | "
                f"{r['pps_pdo_count']}/{r['epr_avs_count']} | `{r['xhci_otg_preflight']}` | "
                f"{r['usb2_lpm']} | {r['pmic_wr']} | {r['batt_c_max']} |"
            )
        lines.append("")
        regs = verdict_obj.get("regressions") or []
        if regs:
            lines.extend(["## Regressions", "", "| Step | Severity | Code | Detail |", "| --- | --- | --- | --- |"])
            for r in regs:
                lines.append(f"| `{r.get('step', '')}` | **{r['severity']}** | `{r['code']}` | {r['detail']} |")
            lines.append("")
        imps = verdict_obj.get("improvements") or []
        if imps:
            lines.extend(["## Improvements", "", "| Step | Code | Detail |", "| --- | --- | --- |"])
            for im in imps:
                lines.append(f"| `{im.get('step', '')}` | `{im['code']}` | {im['detail']} |")
            lines.append("")
        return "\n".join(lines).replace("\r\n", "\n").replace("\r", "\n") + "\n"
    if schema == DIFF_SCHEMA_VERSION:
        lines.extend([
            f"- **Diff Status**: `{verdict_obj.get('status')}` (`regressions={verdict_obj.get('regression_count', 0)}`, `improvements={verdict_obj.get('improvement_count', 0)}`)",
            "",
            "## Cross-Wave Regression Diff Summary",
            "",
            "| Metric | Baseline | Candidate |",
            "| --- | --- | --- |",
        ])
        mb = (verdict_obj.get("metrics") or {}).get("base") or {}
        mc = (verdict_obj.get("metrics") or {}).get("cur") or {}
        for key in ("verdict", "checks_passed", "assertions_total", "usb2_lpm", "pmic_wr", "nfc_i2c_wr",
                    "com6_com7_intact", "thermal_level_max", "cap_ma_min", "batt_c_max",
                    "pd_max_w", "pd_caps_count", "pps_pdo_count", "epr_avs_count",
                    "xhci_otg_preflight", "xhci_dma_contig", "milestones_present", "fault_count"):
            if mb.get(key) is not None or mc.get(key) is not None:
                lines.append(f"| `{key}` | `{mb.get(key)}` | `{mc.get(key)}` |")
        lines.append("")
        regs = verdict_obj.get("regressions") or []
        if regs:
            lines.extend(["## Regressions", "", "| Severity | Code | Detail |", "| --- | --- | --- |"])
            for r in regs:
                lines.append(f"| **{r['severity']}** | `{r['code']}` | {r['detail']} |")
            lines.append("")
        imps = verdict_obj.get("improvements") or []
        if imps:
            lines.extend(["## Improvements", "", "| Code | Detail |", "| --- | --- |"])
            for im in imps:
                lines.append(f"| `{im['code']}` | {im['detail']} |")
            lines.append("")
        return "\n".join(lines).replace("\r\n", "\n").replace("\r", "\n") + "\n"

    lines.append(
        f"- **Checks**: `{verdict_obj.get('checks_passed', verdict_obj.get('fixtures_passed', 0))}/"
        f"{verdict_obj.get('checks_total', verdict_obj.get('fixtures_total', 0))}`"
    )
    failed = verdict_obj.get("failed_codes") or []
    if failed:
        lines.append(f"- **Failed Codes**: `{', '.join(str(x) for x in failed)}`")
    lines.append("")

    if "milestones" in verdict_obj:
        s = verdict_obj.get("summary", {})
        lines.extend([
            "## COM6 Boot-Log Audit Summary",
            "",
            "| Metric | Value |",
            "| --- | --- |",
            f"| Lines Scanned | `{s.get('lines_scanned')}` |",
            f"| Boot Milestones | `{s.get('milestones_present')}/{s.get('milestones_total')}` |",
            f"| COM6/COM7 Preserved | `{s.get('com6_com7_preserved')}` |",
            f"| NFC Standby Clean | `{s.get('nfc_standby_clean')}` |",
            f"| Fault Matches | `{s.get('fault_count')}` |",
            "",
        ])
    elif "summary" in verdict_obj:
        s = verdict_obj["summary"]
        lines.extend([
            "## Soak Summary",
            "",
            "| Metric | Value |",
            "| --- | --- |",
            f"| Samples | `{s.get('samples')}` |",
            f"| Battery Temp Range | `{s.get('batt_c_min')} .. {s.get('batt_c_max')} C` |",
            f"| Live Power Range | `{s.get('live_mw_min')} .. {s.get('live_mw_max')} mW` |",
            f"| Thermal Cap Range | `{s.get('cap_ma_min')} .. {s.get('cap_ma_max')} mA` (max L{s.get('thermal_level_max')}) |",
            f"| COM6/COM7 Intact | `{s.get('com6_com7_intact')}` |",
            f"| Hard Redlines (LPM / PMIC WR / NFC I2C WR) | `{s.get('max_usb2_lpm')} / {s.get('max_pmic_wr')} / {s.get('max_nfc_i2c_wr')}` |",
            "",
        ])
    if "timeline" in verdict_obj:
        lines.extend([
            "## Sample Timeline",
            "",
            "| # | Role | LPM | Live mW | Batt C | Level | Cap mA | Trans | PMIC WR | NFC WR | Verdict |",
            "| ---: | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | ---: | --- |",
        ])
        for row in verdict_obj["timeline"]:
            lines.append(
                f"| {row['index']} | {row['role']} | {row['usb2_lpm']} | {row['live_mw']} | "
                f"{row['batt_c']} | L{row['level']}({row['level_name']}) | {row['cap_ma']} | "
                f"{row['trans']} | {row['pmic_wr']} | {row['nfc_i2c_wr']} | {row['verdict']} |"
            )
        lines.append("")
    if "checks" in verdict_obj:
        lines.extend(["## Invariant Checks", "", "| Code | Status | Detail |", "| --- | --- | --- |"])
        for c in verdict_obj["checks"]:
            lines.append(f"| `{c['code']}` | {'PASS' if c['ok'] else 'FAIL'} | {c['detail']} |")
        lines.append("")
    return "\n".join(lines).replace("\r\n", "\n").replace("\r", "\n") + "\n"


def render_report_html(verdict_obj: dict[str, Any]) -> str:
    """Render zero-CDN, XSS-safe (html.escape), pure-LF offline HTML5 diagnostic dashboard."""
    e = html.escape
    raw_schema = str(verdict_obj.get("schema", ""))
    schema = e(raw_schema)
    verdict = str(verdict_obj.get("verdict", "UNKNOWN"))
    v_esc = e(verdict)
    v_col = "#22c55e" if verdict == "PASS" else "#ef4444"
    source = e(str(verdict_obj.get("source", "")))

    kpi_html = ""
    diff_html = ""
    if raw_schema == DIFF_SCHEMA_VERSION:
        cards = [
            ("Diff Status", str(verdict_obj.get("status", "UNKNOWN"))),
            ("Regressions", str(verdict_obj.get("regression_count", 0))),
            ("Improvements", str(verdict_obj.get("improvement_count", 0))),
            ("Target Schema", str(verdict_obj.get("compared_schema", ""))),
        ]
        kpi_html = '<div class="kpis">' + "".join(
            f'<div class="kpi"><div class="k">{e(k)}</div><div class="v">{e(v)}</div></div>'
            for k, v in cards
        ) + "</div>"
        mb = (verdict_obj.get("metrics") or {}).get("base") or {}
        mc = (verdict_obj.get("metrics") or {}).get("cur") or {}
        mrows = "".join(
            f"<tr><td><code>{e(key)}</code></td><td>{e(str(mb.get(key)))}</td><td>{e(str(mc.get(key)))}</td></tr>"
            for key in ("verdict", "checks_passed", "assertions_total", "usb2_lpm", "pmic_wr", "nfc_i2c_wr",
                        "com6_com7_intact", "thermal_level_max", "cap_ma_min", "batt_c_max", "milestones_present", "fault_count",
                        "pd_max_w", "pd_caps_count", "pps_pdo_count", "epr_avs_count", "xhci_dma_contig", "xhci_otg_preflight")
            if mb.get(key) is not None or mc.get(key) is not None
        )
        diff_html += (
            "<section><h2>Cross-Wave Metric Comparison</h2><table><thead><tr>"
            f"<th>Metric</th><th>Baseline ({e(str(verdict_obj.get('base_label', 'base')))})</th>"
            f"<th>Candidate ({e(str(verdict_obj.get('cur_label', 'cur')))})</th>"
            f"</tr></thead><tbody>{mrows}</tbody></table></section>"
        )
        regs = verdict_obj.get("regressions") or []
        if regs:
            rrows = "".join(
                f"<tr><td style=\"color:#ef4444;font-weight:700\">{e(str(r['severity']))}</td>"
                f"<td><code>{e(str(r['code']))}</code></td><td>{e(str(r['detail']))}</td></tr>"
                for r in regs
            )
            diff_html += (
                "<section><h2>Regressions</h2><table><thead><tr>"
                f"<th>Severity</th><th>Code</th><th>Detail</th></tr></thead><tbody>{rrows}</tbody></table></section>"
            )
        imps = verdict_obj.get("improvements") or []
        if imps:
            irows = "".join(
                f"<tr><td><code>{e(str(im['code']))}</code></td><td>{e(str(im['detail']))}</td></tr>"
                for im in imps
            )
            diff_html += (
                "<section><h2>Improvements</h2><table><thead><tr>"
                f"<th>Code</th><th>Detail</th></tr></thead><tbody>{irows}</tbody></table></section>"
            )
    elif raw_schema == TREND_SCHEMA_VERSION and isinstance(verdict_obj.get("rows"), list):
        cards = [
            ("Trend Status", str(verdict_obj.get("status", "UNKNOWN"))),
            ("Waves", str(verdict_obj.get("waves_total", 0))),
            ("Regressions", str(verdict_obj.get("regression_count", 0))),
            ("Improvements", str(verdict_obj.get("improvement_count", 0))),
            ("Latest OTG", str((verdict_obj.get("summary") or {}).get("latest_otg_preflight", "na"))),
        ]
        kpi_html = '<div class="kpis">' + "".join(
            f'<div class="kpi"><div class="k">{e(k)}</div><div class="v">{e(v)}</div></div>'
            for k, v in cards
        ) + "</div>"
        trows = "".join(
            "<tr>"
            f"<td><code>{e(str(r['wave']))}</code></td>"
            f"<td style=\"color:{'#22c55e' if r['verdict']=='PASS' else '#ef4444'};font-weight:700\">{e(str(r['verdict']))}</td>"
            f"<td>{e(str(r['checks_passed']))}</td><td>{e(str(r['pd_max_w']))}</td>"
            f"<td>{e(str(r['pps_pdo_count']))}/{e(str(r['epr_avs_count']))}</td>"
            f"<td><code>{e(str(r['xhci_otg_preflight']))}</code></td>"
            f"<td>{e(str(r['usb2_lpm']))}</td><td>{e(str(r['pmic_wr']))}</td>"
            f"<td>{e(str(r['batt_c_max']))}</td></tr>"
            for r in verdict_obj["rows"]
        )
        diff_html += (
            "<section><h2>Multi-Wave Evolution Chart</h2>" + _svg_trend_chart(verdict_obj["rows"]) + "</section>"
            "<section><h2>Wave Trajectory Table</h2><table><thead><tr>"
            "<th>Wave</th><th>Verdict</th><th>Checks</th><th>PD Max W</th><th>PPS/AVS</th>"
            "<th>OTG Preflight</th><th>LPM</th><th>PMIC WR</th><th>Batt Peak C</th>"
            f"</tr></thead><tbody>{trows}</tbody></table></section>"
        )
    elif raw_schema == BUNDLE_VERIFY_SCHEMA_VERSION:
        cards = [
            ("Bundle Verdict", verdict),
            ("Wave", str(verdict_obj.get("wave_name") or "na")),
            ("Audit Checks", f"{verdict_obj.get('checks_passed', 0)}/{verdict_obj.get('checks_total', 7)}"),
            ("Artifacts", str(verdict_obj.get("artifact_count", 0))),
            ("Read-Only", "TRUE" if verdict_obj.get("readonly", True) else "FALSE"),
        ]
        kpi_html = '<div class="kpis">' + "".join(
            f'<div class="kpi"><div class="k">{e(k)}</div><div class="v">{e(v)}</div></div>'
            for k, v in cards
        ) + "</div>"
    elif "parsed" in verdict_obj and isinstance(verdict_obj["parsed"], dict):
        p = verdict_obj["parsed"]
        drd = p.get("hw.nx789j_usb_drd_stats") or {}
        pd = p.get("hw.nx789j_usb_pd_stats") or {}
        pdc = p.get("hw.nx789j_usb_pd_caps") or {}
        xhc = p.get("hw.nx789j_usb_xhci_stats") or {}
        th = p.get("hw.nx789j_chg_thermal") or {}
        cards = [
            ("Role / LPM", f"{drd.get('role', 'na')} / lpm={drd.get('usb2_lpm', 'na')}"),
            ("USB-PD", f"{pd.get('proto', 'na')} {pd.get('live_mw', 0)} mW"),
            ("PD Caps", f"{pdc.get('max_w', pd.get('max_w', 0))}W (PPS={pdc.get('pps_count', pd.get('pps_pdos', 0))})"),
            ("OTG Preflight", str(xhc.get("otg_preflight", "na"))),
            ("Thermal", f"L{th.get('level', 'na')} ({th.get('batt_c', 'na')} C)"),
            ("Checks", f"{verdict_obj.get('checks_passed', 0)}/{verdict_obj.get('checks_total', 0)}"),
        ]
        kpi_html = '<div class="kpis">' + "".join(
            f'<div class="kpi"><div class="k">{e(k)}</div><div class="v">{e(v)}</div></div>'
            for k, v in cards
        ) + "</div>"
    elif "milestones" in verdict_obj:
        s = verdict_obj.get("summary", {})
        cards = [
            ("COM6/COM7", "PRESERVED" if s.get("com6_com7_preserved") else "REGRESSION"),
            ("NFC Standby", "CLEAN" if s.get("nfc_standby_clean") else "VIOLATION"),
            ("Milestones", f"{s.get('milestones_present')}/{s.get('milestones_total')}"),
            ("Fault Hits", str(s.get("fault_count"))),
            ("Lines Scanned", str(s.get("lines_scanned"))),
        ]
        kpi_html = '<div class="kpis">' + "".join(
            f'<div class="kpi"><div class="k">{e(k)}</div><div class="v">{e(v)}</div></div>'
            for k, v in cards
        ) + "</div>"
    elif "summary" in verdict_obj:
        s = verdict_obj["summary"]
        cards = [
            ("COM6/COM7", "INTACT" if s.get("com6_com7_intact") else "DROPPED"),
            ("USB2 LPM Max", str(s.get("max_usb2_lpm"))),
            ("PMIC Writes", str(s.get("max_pmic_wr"))),
            ("NFC I2C Writes", str(s.get("max_nfc_i2c_wr"))),
            ("Batt Temp", f"{s.get('batt_c_min')}..{s.get('batt_c_max')} C"),
            ("Max Thermal", f"L{s.get('thermal_level_max')} ({s.get('cap_ma_min')} mA)"),
        ]
        kpi_html = '<div class="kpis">' + "".join(
            f'<div class="kpi"><div class="k">{e(k)}</div><div class="v">{e(v)}</div></div>'
            for k, v in cards
        ) + "</div>"

    svg_html = ""
    if "timeline" in verdict_obj:
        svg_html = '<section><h2>Telemetry Waveform</h2>' + _svg_series_chart(verdict_obj["timeline"]) + "</section>"

    tl_html = ""
    if "timeline" in verdict_obj:
        rows = "".join(
            "<tr>"
            f"<td>{e(str(r['index']))}</td><td>{e(str(r['role']))}</td>"
            f"<td>{e(str(r['usb2_lpm']))}</td><td>{e(str(r['live_mw']))}</td>"
            f"<td>{e(str(r['batt_c']))}</td><td>L{e(str(r['level']))} ({e(str(r['level_name']))})</td>"
            f"<td>{e(str(r['cap_ma']))}</td><td>{e(str(r['trans']))}</td>"
            f"<td>{e(str(r['pmic_wr']))}</td><td>{e(str(r['nfc_i2c_wr']))}</td>"
            f"<td>{e(str(r['verdict']))}</td></tr>"
            for r in verdict_obj["timeline"]
        )
        tl_html = (
            "<section><h2>Sample Timeline</h2><table><thead><tr>"
            "<th>#</th><th>Role</th><th>LPM</th><th>Live mW</th><th>Batt C</th>"
            "<th>Thermal</th><th>Cap mA</th><th>Trans</th><th>PMIC WR</th><th>NFC WR</th><th>Verdict</th>"
            f"</tr></thead><tbody>{rows}</tbody></table></section>"
        )

    chk_rows = "".join(
        f"<tr><td><code>{e(str(c['code']))}</code></td>"
        f"<td style=\"color:{'#22c55e' if c['ok'] else '#ef4444'};font-weight:700\">"
        f"{'PASS' if c['ok'] else 'FAIL'}</td>"
        f"<td>{e(str(c['detail']))}</td></tr>"
        for c in verdict_obj.get("checks", [])
    )
    chk_html = (
        "<section><h2>Invariant Checks</h2><table><thead><tr>"
        f"<th>Check Code</th><th>Status</th><th>Detail</th></tr></thead><tbody>{chk_rows}</tbody></table></section>"
        if chk_rows else ""
    )

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>NX789J USB-C &amp; NFC Read-Only Verification ({v_esc})</title>
<style>
body{{margin:0;padding:24px;background:#020617;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif;line-height:1.45}}
header{{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #1e293b;padding-bottom:14px;margin-bottom:18px}}
.badge{{padding:6px 14px;border-radius:999px;background:{v_col};color:#020617;font-weight:800;letter-spacing:0.05em}}
.meta{{color:#94a3b8;font-size:13px}}
.kpis{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:16px 0}}
.kpi{{background:#0f172a;border:1px solid #1e293b;border-radius:8px;padding:12px}}
.kpi .k{{font-size:12px;color:#94a3b8}}.kpi .v{{font-size:18px;font-weight:700;margin-top:4px}}
section{{margin-top:20px}}h2{{font-size:16px;color:#cbd5e1;margin:0 0 10px}}
table{{width:100%;border-collapse:collapse;background:#0f172a;border:1px solid #1e293b;font-size:13px}}
th,td{{padding:7px 10px;border-bottom:1px solid #1e293b;text-align:left}}
th{{background:#1e293b;color:#cbd5e1}}code{{color:#38bdf8}}
</style>
</head>
<body>
<header>
  <div>
    <h1 style="margin:0;font-size:20px">NX789J USB-C &amp; NFC Read-Only Verification</h1>
    <div class="meta">schema=<code>{schema}</code> &middot; readonly=<code>true</code> &middot; source=<code>{source}</code></div>
  </div>
  <span class="badge">{v_esc}</span>
</header>
{kpi_html}
{diff_html}
{svg_html}
{tl_html}
{chk_html}
</body>
</html>
"""
    return doc.replace("\r\n", "\n").replace("\r", "\n")


def run_diff_offline_fixture_suite() -> dict[str, Any]:
    """Run deterministic cross-wave --compare fixtures (unchanged, improved, regressed)."""
    guard_ok, guard_errs = run_readonly_guard_selftest()
    sfix = build_series_offline_fixtures()
    base_res = verify_series(sfix["series-thermal-ramp-pass"][0], source="offline-fixture:base")
    imp_res = json.loads(json.dumps(base_res))
    imp_res["summary"]["thermal_level_max"] = 2
    imp_res["summary"]["cap_ma_min"] = 4000
    reg_res = json.loads(json.dumps(base_res))
    reg_res["verdict"] = "FAIL"
    reg_res["failed_codes"] = ["SERIES_SUSTAINED_USB2_LPM_ZERO"]
    reg_res["summary"]["max_usb2_lpm"] = 1
    reg_res["summary"]["max_pmic_wr"] = 1
    reg_res["summary"]["com6_com7_intact"] = False
    reg_res["summary"]["batt_c_max"] = float(base_res["summary"]["batt_c_max"]) + 4.5

    s_fix = build_offline_fixtures()
    pd_base = verify_snapshot(s_fix["pd-caps-epr-and-xhci-preflight"][0], source="offline-fixture:pd-base")
    pd_drop_lines = dict(s_fix["pd-caps-epr-and-xhci-preflight"][0])
    pd_drop_lines["hw.nx789j_usb_pd_stats"] = pd_drop_lines["hw.nx789j_usb_pd_stats"].replace(
        "max_mv=21000 max_ma=5000 max_w=105", "max_mv=9000 max_ma=3000 max_w=27"
    ).replace("src_pdos=5 pps_pdos=2", "src_pdos=2 pps_pdos=0")
    pd_drop_lines["hw.nx789j_usb_pd_caps"] = "PDO1:FIX 5000mV 3000mA; PDO2:FIX 9000mV 3000mA"
    pd_drop = verify_snapshot(pd_drop_lines, source="offline-fixture:pd-drop")
    xhci_blk_lines = dict(s_fix["pd-caps-epr-and-xhci-preflight"][0])
    xhci_blk_lines["hw.nx789j_usb_xhci_stats"] = xhci_blk_lines["hw.nx789j_usb_xhci_stats"].replace(
        "dma_contig=1 gsnpsid_ok=1 otg_preflight=ready", "dma_contig=0 gsnpsid_ok=1 otg_preflight=blocked"
    )
    xhci_blk = verify_snapshot(xhci_blk_lines, source="offline-fixture:xhci-blk")

    cases = [
        ("diff-unchanged", base_res, base_res, "UNCHANGED", "PASS", None),
        ("diff-improved-thermal", base_res, imp_res, "IMPROVED", "PASS", None),
        ("diff-regressed-redlines", base_res, reg_res, "REGRESSED", "FAIL", "USB2_LPM_REGRESSION"),
        ("diff-schema-mismatch", base_res, verify_serial_log(build_serial_offline_fixtures()["serial-cold-boot-pass"][0]), "REGRESSED", "FAIL", "SCHEMA_MISMATCH"),
        ("diff-regressed-pd-power-tier", pd_base, pd_drop, "REGRESSED", "FAIL", "PD_POWER_TIER_REGRESSION"),
        ("diff-regressed-xhci-preflight", pd_base, xhci_blk, "REGRESSED", "FAIL", "XHCI_OTG_PREFLIGHT_REGRESSION"),
    ]
    results: list[dict[str, Any]] = []
    all_ok = len(guard_errs) == 0
    total_assertions = guard_ok
    for name, b_obj, c_obj, exp_status, exp_verdict, exp_code in cases:
        d = compare_verdicts(b_obj, c_obj, base_label=f"{name}-base", cur_label=f"{name}-cur")
        total_assertions += 4 + len(d["regressions"]) + len(d["improvements"])
        matched = (
            d["status"] == exp_status
            and d["verdict"] == exp_verdict
            and (exp_code is None or exp_code in d["failed_codes"])
        )
        if not matched:
            all_ok = False
        results.append({
            "fixture": name,
            "expected_status": exp_status,
            "status": d["status"],
            "verdict": d["verdict"],
            "failed_codes": d["failed_codes"],
            "matched": matched,
        })
    return {
        "schema": DIFF_SCHEMA_VERSION,
        "readonly": True,
        "mode": "diff-all",
        "source": "offline-fixture:diff-all",
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly_guard_checks": guard_ok,
        "readonly_guard_errors": guard_errs,
        "fixtures_passed": sum(1 for r in results if r["matched"]),
        "fixtures_total": len(results),
        "assertions_total": total_assertions,
        "results": results,
    }


def run_trend_offline_fixture_suite() -> dict[str, Any]:
    """Run multi-wave evolution trend fixtures (v58-w6->w7->w8 improved, steady, and 4 regression traps)."""
    guard_ok, guard_errs = run_readonly_guard_selftest()
    sfix = build_offline_fixtures()
    w6 = verify_snapshot(sfix["live-nx789j-v58w6-boot"][0], source="offline-fixture:v58-wave6")
    w7 = verify_snapshot(sfix["live-nx789j-v58w7-6sysctl"][0], source="offline-fixture:v58-wave7")
    w8 = verify_snapshot(sfix["live-nx789j-v58w8-otg-ready"][0], source="offline-fixture:v58-wave8")

    # Faulty step fixtures for regression traps
    w8_lpm = json.loads(json.dumps(w8))
    w8_lpm["parsed"]["hw.nx789j_usb_drd_stats"]["usb2_lpm"] = 1
    w8_lpm["verdict"] = "FAIL"
    w8_lpm["failed_codes"] = ["DRD_USB2_LPM_ENABLED"]

    w8_pd_drop = json.loads(json.dumps(w8))
    w8_pd_drop["parsed"]["hw.nx789j_usb_pd_stats"]["max_w"] = 27
    w8_pd_drop["parsed"]["hw.nx789j_usb_pd_caps"]["max_w"] = 27
    w8_pd_drop["parsed"]["hw.nx789j_usb_pd_caps"]["pps_count"] = 0
    w8_pd_drop["parsed"]["hw.nx789j_usb_pd_caps"]["epr_avs_count"] = 0

    w8_otg_drop = json.loads(json.dumps(w8))
    w8_otg_drop["parsed"]["hw.nx789j_usb_xhci_stats"]["dma_contig"] = 0
    w8_otg_drop["parsed"]["hw.nx789j_usb_xhci_stats"]["otg_preflight"] = "blocked"
    w8_otg_drop["verdict"] = "FAIL"
    w8_otg_drop["failed_codes"] = ["XHCI_DMA_CONTIG"]

    w8_pmic = json.loads(json.dumps(w8))
    w8_pmic["parsed"]["hw.nx789j_usb_pd_stats"]["pmic_wr"] = 1
    w8_pmic["verdict"] = "FAIL"
    w8_pmic["failed_codes"] = ["PD_PMIC_WRITE_VIOLATION"]

    cases = (
        ("trend-v58w6-w7-w8-improved", [("v58-w6", w6), ("v58-w7", w7), ("v58-w8", w8)], "IMPROVED", "PASS", None),
        ("trend-steady-3wave", [("w7a", w7), ("w7b", w7), ("w7c", w7)], "UNCHANGED", "PASS", None),
        ("trend-reg-usb2-lpm", [("v58-w6", w6), ("v58-w7", w7), ("v58-w8-lpm", w8_lpm)], "REGRESSED", "FAIL", "USB2_LPM_REGRESSION"),
        ("trend-reg-pd-power-drop", [("v58-w7", w7), ("v58-w8", w8), ("v58-w9-drop", w8_pd_drop)], "REGRESSED", "FAIL", "PD_POWER_TIER_REGRESSION"),
        ("trend-reg-xhci-preflight-lost", [("v58-w7", w7), ("v58-w8", w8), ("v58-w9-otg", w8_otg_drop)], "REGRESSED", "FAIL", "XHCI_OTG_PREFLIGHT_REGRESSION"),
        ("trend-reg-pmic-write", [("v58-w6", w6), ("v58-w7", w7), ("v58-w8-pmic", w8_pmic)], "REGRESSED", "FAIL", "PMIC_WRITE_REGRESSION"),
    )
    results: list[dict[str, Any]] = []
    all_ok = len(guard_errs) == 0
    total_assertions = guard_ok
    for name, snaps, exp_status, exp_verdict, exp_code in cases:
        tr = compute_usbnfc_trend(snaps)
        total_assertions += len(tr["checks"]) + len(tr["step_diffs"]) + len(tr["regressions"]) + len(tr["improvements"])
        matched = (
            tr["status"] == exp_status
            and tr["verdict"] == exp_verdict
            and (exp_code is None or exp_code in tr["failed_codes"])
        )
        if not matched:
            all_ok = False
        results.append({
            "fixture": name,
            "expected_status": exp_status,
            "status": tr["status"],
            "verdict": tr["verdict"],
            "failed_codes": tr["failed_codes"],
            "matched": matched,
        })

    # Natural wave-order directory auto-discovery + pure-LF RFC-4180 CSV ledger check
    with tempfile.TemporaryDirectory(prefix="usbnfc_trend_dir_ci_") as td:
        tdir = Path(td)
        (tdir / "v58_wave10.json").write_bytes((json.dumps(w8) + "\n").encode("utf-8"))
        (tdir / "v58_wave6.json").write_bytes((json.dumps(w6) + "\n").encode("utf-8"))
        (tdir / "v58_wave7.json").write_bytes((json.dumps(w7) + "\n").encode("utf-8"))
        (tdir / "bundle_manifest.json").write_bytes(b'{"schema":"nx789j.usbnfc.bundle.v1","readonly":true}\n')
        (tdir / "ignored_not_ro.json").write_bytes(b'{"schema":"nx789j.usbnfc.verify.v1","readonly":false}\n')
        loaded = load_trend_dir(tdir)
        tr_dir = compute_usbnfc_trend(loaded)
        csv_txt = render_trend_csv(tr_dir)
        csv_rows = list(csv.DictReader(io.StringIO(csv_txt)))
        order_ok = [lbl for lbl, _ in loaded] == ["v58_wave6", "v58_wave7", "v58_wave10"]
        csv_ok = (
            "\r" not in csv_txt
            and len(csv_rows) == 3
            and [r["wave"] for r in csv_rows] == ["v58_wave6", "v58_wave7", "v58_wave10"]
            and csv_rows[-1]["xhci_otg_preflight"] == "ready"
            and csv_rows[-1]["pmic_wr"] == "0"
        )
        matched_dir = order_ok and csv_ok and tr_dir["status"] == "IMPROVED" and tr_dir["verdict"] == "PASS"
        total_assertions += len(tr_dir["checks"]) + len(csv_rows) + 3
        if not matched_dir:
            all_ok = False
        results.append({
            "fixture": "trend-dir-natural-sort-and-csv",
            "expected_status": "IMPROVED",
            "status": tr_dir["status"],
            "verdict": tr_dir["verdict"] if matched_dir else "FAIL",
            "failed_codes": [] if matched_dir else ["TREND_DIR_OR_CSV_MISMATCH"],
            "matched": matched_dir,
        })

    # Dual-source same-wave dedup (prefer intact signed bundle over flat JSON) & reject tampered signed bundle
    with tempfile.TemporaryDirectory(prefix="usbnfc_trend_dedup_ci_") as td:
        ddir = Path(td)
        (ddir / "v58_wave6.json").write_bytes((json.dumps(w6) + "\n").encode("utf-8"))
        (ddir / "v58_wave7.json").write_bytes((json.dumps(w7) + "\n").encode("utf-8"))
        # Stale flat copy for wave 8 (w7 payload) vs authentic signed bundle for wave 8 (w8 OTG-ready payload)
        (ddir / "v58_wave8.json").write_bytes((json.dumps(w7) + "\n").encode("utf-8"))
        export_usbnfc_bundle(w8, ddir / "v58-wave8", wave_name="v58-wave8")
        # Tampered signed bundle for wave 9 -> MUST be fail-closed rejected!
        export_usbnfc_bundle(w8, ddir / "v58-wave9", wave_name="v58-wave9")
        (ddir / "v58-wave9" / "usbnfc_verdict.json").write_bytes(
            (ddir / "v58-wave9" / "usbnfc_verdict.json").read_bytes() + b"\n"
        )
        dedup_loaded = load_trend_dir(ddir)
        tr_dedup = compute_usbnfc_trend(dedup_loaded)
        dedup_ok = (
            [lbl for lbl, _ in dedup_loaded] == ["v58_wave6", "v58_wave7", "v58-wave8"]
            and tr_dedup["waves_total"] == 3
            and tr_dedup["status"] == "IMPROVED"
            and tr_dedup["verdict"] == "PASS"
            and tr_dedup["rows"][-1]["xhci_otg_preflight"] == "ready"
        )
        total_assertions += len(tr_dedup["checks"]) + 5
        if not dedup_ok:
            all_ok = False
        results.append({
            "fixture": "trend-dir-dedup-prefer-signed",
            "expected_status": "IMPROVED",
            "status": tr_dedup["status"],
            "verdict": tr_dedup["verdict"] if dedup_ok else "FAIL",
            "failed_codes": [] if dedup_ok else ["TREND_DIR_DEDUP_MISMATCH"],
            "matched": dedup_ok,
        })

    passed = sum(1 for r in results if r["matched"])
    failed = len(results) - passed
    return {
        "schema": TREND_SCHEMA_VERSION,
        "readonly": True,
        "mode": "trend-all",
        "source": "offline-fixture:trend-all",
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "readonly_guard_checks": guard_ok,
        "readonly_guard_errors": guard_errs,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks_total": len(results),
        "fixtures_passed": passed,
        "fixtures_total": len(results),
        "assertions_total": total_assertions,
        "results": results,
    }


def run_bundle_offline_fixture_suite() -> dict[str, Any]:
    """Run self-contained signed bundle export + 7-point tamper-rejection offline CI suite."""
    guard_ok, guard_errs = run_readonly_guard_selftest()
    results: list[dict[str, Any]] = []
    all_ok = len(guard_errs) == 0
    total_assertions = guard_ok

    def _resign_dir(dst: Path) -> None:
        man_p = dst / "bundle_manifest.json"
        man = json.loads(man_p.read_text(encoding="utf-8"))
        arts = []
        for a in man.get("artifacts", []):
            raw = (dst / a["path"]).read_bytes()
            arts.append({"path": a["path"], "bytes": len(raw), "sha256": _sha256_bytes(raw)})
        man["artifacts"] = arts
        mb = (json.dumps(man, indent=2, sort_keys=False) + "\n").encode("utf-8")
        man_p.write_bytes(mb)
        entries = sorted(
            [(a["path"], a["sha256"]) for a in arts] + [("bundle_manifest.json", _sha256_bytes(mb))],
            key=lambda x: x[0],
        )
        (dst / "SHA256SUMS.txt").write_bytes("".join(f"{h}  {p}\n" for p, h in entries).encode("utf-8"))

    with tempfile.TemporaryDirectory(prefix="usbnfc_bundle_ci_") as td:
        root = Path(td)
        sfix = build_offline_fixtures()
        tr_3w = compute_usbnfc_trend([
            ("v58-w6", verify_snapshot(sfix["live-nx789j-v58w6-boot"][0], source="offline-fixture:v58-wave6")),
            ("v58-w7", verify_snapshot(sfix["live-nx789j-v58w7-6sysctl"][0], source="offline-fixture:v58-wave7")),
            ("v58-w8", verify_snapshot(sfix["live-nx789j-v58w8-otg-ready"][0], source="offline-fixture:v58-wave8")),
        ])
        pos_cases = (
            ("bundle-live-v58w7-pass", verify_snapshot(sfix["live-nx789j-v58w7-6sysctl"][0], source="offline-fixture:live-nx789j-v58w7-6sysctl"), 4),
            ("bundle-series-soak-pass", verify_series(build_series_offline_fixtures()["series-thermal-ramp-pass"][0], source="offline-fixture:series-thermal-ramp-pass"), 4),
            ("bundle-serial-boot-pass", verify_serial_log(build_serial_offline_fixtures()["serial-cold-boot-pass"][0], source="offline-fixture:serial-cold-boot-pass"), 4),
            ("bundle-diff-compare-pass", run_diff_offline_fixture_suite(), 4),
            ("bundle-trend-evolution-pass", run_trend_offline_fixture_suite(), 4),
            ("bundle-trend-csv-signed-pass", tr_3w, 5),
        )
        base_dir = root / "bundle-live-v58w7-pass"
        trend_csv_dir = root / "bundle-trend-csv-signed-pass"
        for name, obj, exp_arts in pos_cases:
            bdir = root / name
            export_usbnfc_bundle(obj, bdir, wave_name="v58-bundle-ci")
            vres = verify_usbnfc_bundle(bdir, require_pass=True)
            total_assertions += vres["checks_total"] + 1
            csv_present_ok = (exp_arts != 5) or (bdir / "usbnfc_trend.csv").is_file()
            matched = (
                vres["verdict"] == "PASS"
                and vres["checks_passed"] == 7
                and vres["checks_failed"] == 0
                and vres["artifact_count"] == exp_arts
                and csv_present_ok
            )
            if not matched:
                all_ok = False
            results.append({
                "fixture": name,
                "expect_pass": True,
                "expected_fail_code": None,
                "verdict": vres["verdict"],
                "failed_codes": vres["failed_codes"],
                "matched": matched,
            })

        tamper_cases = (
            ("bundle-tamper-hash", base_dir,
             lambda d: (d / "usbnfc_report.md").write_bytes((d / "usbnfc_report.md").read_bytes() + b"x"),
             False, False, "sha256sums_and_manifest_verified"),
            ("bundle-tamper-trend-csv", trend_csv_dir,
             lambda d: (d / "usbnfc_trend.csv").write_bytes((d / "usbnfc_trend.csv").read_bytes() + b"forged,0\n"),
             False, False, "sha256sums_and_manifest_verified"),
            ("bundle-tamper-untracked", base_dir,
             lambda d: (d / "rogue.txt").write_bytes(b"untracked\n"),
             False, False, "no_untracked_files_in_bundle"),
            ("bundle-tamper-crlf", base_dir,
             lambda d: (d / "usbnfc_report.md").write_bytes((d / "usbnfc_report.md").read_bytes().replace(b"\n", b"\r\n")),
             True, False, "pure_lf_all_text_artifacts"),
            ("bundle-tamper-external-url", base_dir,
             lambda d: (d / "usbnfc_report.html").write_bytes((d / "usbnfc_report.html").read_bytes().replace(b"</body>", b"<!-- https://cdn.example --></body>")),
             True, False, "html_zero_external_urls_and_scripts"),
            ("bundle-tamper-script-xss", base_dir,
             lambda d: (d / "usbnfc_report.html").write_bytes((d / "usbnfc_report.html").read_bytes().replace(b"</body>", b"<script>alert(1)</script></body>")),
             True, False, "html_zero_external_urls_and_scripts"),
            ("bundle-tamper-not-readonly", base_dir,
             lambda d: (d / "usbnfc_verdict.json").write_bytes((d / "usbnfc_verdict.json").read_bytes().replace(b'"readonly": true', b'"readonly": false')),
             True, False, "json_contracts_parseable_and_readonly"),
            ("bundle-tamper-safety-gate", base_dir,
             lambda d: (d / "bundle_manifest.json").write_bytes((d / "bundle_manifest.json").read_bytes().replace(b'"overall_pass": true', b'"overall_pass": false')),
             True, True, "manifest_safety_and_verdict_gate"),
        )
        for name, src_dir, mut_fn, resign, req_p, exp_code in tamper_cases:
            tdst = root / name
            shutil.copytree(src_dir, tdst)
            mut_fn(tdst)
            if resign:
                _resign_dir(tdst)
            vres = verify_usbnfc_bundle(tdst, require_pass=req_p)
            total_assertions += vres["checks_total"]
            matched = vres["verdict"] == "FAIL" and exp_code in vres["failed_codes"]
            if not matched:
                all_ok = False
            results.append({
                "fixture": name,
                "expect_pass": False,
                "expected_fail_code": exp_code,
                "verdict": vres["verdict"],
                "failed_codes": vres["failed_codes"],
                "matched": matched,
            })

    passed = sum(1 for r in results if r["matched"])
    failed = len(results) - passed
    return {
        "schema": BUNDLE_VERIFY_SCHEMA_VERSION,
        "readonly": True,
        "mode": "bundle-all",
        "source": "offline-fixture:bundle-all",
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "readonly_guard_checks": guard_ok,
        "readonly_guard_errors": guard_errs,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks_total": len(results),
        "fixtures_passed": passed,
        "fixtures_total": len(results),
        "assertions_total": total_assertions,
        "results": results,
    }


def run_offline_fixture_suite(name: str) -> dict[str, Any]:
    if name == "trend-all":
        return run_trend_offline_fixture_suite()
    if name == "bundle-all":
        return run_bundle_offline_fixture_suite()
    if name == "diff-all":
        return run_diff_offline_fixture_suite()
    sfix = build_series_offline_fixtures()
    if name == "series-all" or name in sfix:
        return run_series_offline_fixture_suite(name)
    serfix = build_serial_offline_fixtures()
    if name == "serial-all" or name in serfix:
        return run_serial_offline_fixture_suite(name)
    fixtures = build_offline_fixtures()
    guard_ok, guard_errs = run_readonly_guard_selftest()
    if name != "all":
        if name not in fixtures:
            all_names = ", ".join(["all", "series-all", "serial-all", "diff-all", "bundle-all", "trend-all", *fixtures.keys(), *sfix.keys(), *serfix.keys()])
            raise ValueError(f"unknown fixture {name!r}; choose from: {all_names}")
        raw_lines, _, _ = fixtures[name]
        return verify_snapshot(raw_lines, source=f"offline-fixture:{name}")

    results: list[dict[str, Any]] = []
    all_ok = len(guard_errs) == 0
    total_assertions = guard_ok
    for fname, (raw_lines, expect_pass, expected_code) in fixtures.items():
        res = verify_snapshot(raw_lines, source=f"offline-fixture:{fname}")
        total_assertions += res["checks_total"]
        if expect_pass:
            matched = res["verdict"] == "PASS"
        else:
            matched = res["verdict"] == "FAIL" and (expected_code in res["failed_codes"])
        if not matched:
            all_ok = False
        results.append({
            "fixture": fname,
            "expect_pass": expect_pass,
            "expected_fail_code": expected_code,
            "verdict": res["verdict"],
            "failed_codes": res["failed_codes"],
            "matched": matched,
        })
    return {
        "schema": SCHEMA_VERSION,
        "readonly": True,
        "source": "offline-fixture:all",
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly_guard_checks": guard_ok,
        "readonly_guard_errors": guard_errs,
        "fixtures_passed": sum(1 for r in results if r["matched"]),
        "fixtures_total": len(results),
        "assertions_total": total_assertions,
        "results": results,
    }


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_bundle_relpath(rel: str) -> bool:
    if not rel or rel.startswith("/") or rel.startswith("\\") or ".." in Path(rel).parts:
        return False
    return True


def _eval_bundle_safety(verdict_obj: dict[str, Any]) -> tuple[bool, bool, bool, bool]:
    """Compute (safety_invariants_ok, com6_com7_intact, zero_pmic_writes, zero_usb2_lpm)."""
    readonly_ok = verdict_obj.get("readonly") is True
    failed_codes = {str(c) for c in (verdict_obj.get("failed_codes") or [])}
    no_redline_fail = len(failed_codes & REDLINE_FAIL_CODES) == 0

    com6_ok = True
    pmic_zero = True
    lpm_zero = True

    parsed = verdict_obj.get("parsed")
    if isinstance(parsed, dict):
        drd = parsed.get("hw.nx789j_usb_drd_stats")
        if isinstance(drd, dict):
            if int(drd.get("usb2_lpm", 0)) != 0:
                lpm_zero = False
            if drd.get("role") == "host" and "DRD_BOOT_NOT_DEVICE" in failed_codes:
                com6_ok = False
        for key in ("hw.nx789j_usb_pd_stats", "hw.nx789j_chg_thermal", "hw.nx789j_usb_pd_caps", "hw.nx789j_usb_xhci_stats"):
            sec = parsed.get(key)
            if isinstance(sec, dict) and int(sec.get("pmic_wr", 0)) != 0:
                pmic_zero = False
        xhc = parsed.get("hw.nx789j_usb_xhci_stats")
        if isinstance(xhc, dict) and int(xhc.get("usb2_lpm", 0)) != 0:
            lpm_zero = False
        nfc = parsed.get("hw.nx789j_nfc_probe")
        if isinstance(nfc, dict) and int(nfc.get("i2c_wr", 0)) != 0:
            pmic_zero = False

    summary = verdict_obj.get("summary")
    if isinstance(summary, dict):
        if summary.get("max_usb2_lpm", 0) not in (0, None):
            lpm_zero = False
        if summary.get("max_pmic_wr", 0) not in (0, None) or summary.get("max_nfc_i2c_wr", 0) not in (0, None):
            pmic_zero = False
        if summary.get("com6_com7_intact") is False or summary.get("com6_com7_preserved") is False:
            com6_ok = False

    safety_ok = readonly_ok and no_redline_fail and com6_ok and pmic_zero and lpm_zero
    return safety_ok, com6_ok, pmic_zero, lpm_zero


def verify_bundle_checksums(bundle_dir: Path) -> tuple[bool, list[str], set[str]]:
    """Verify standard GNU SHA256SUMS.txt inside bundle_dir; returns (ok, errors, listed_paths)."""
    sums_path = bundle_dir / "SHA256SUMS.txt"
    errors: list[str] = []
    listed: set[str] = set()
    if not sums_path.is_file():
        return False, ["MISSING:SHA256SUMS.txt"], listed
    raw_lines = sums_path.read_text(encoding="utf-8", errors="replace").splitlines()
    if not raw_lines:
        return False, ["EMPTY:SHA256SUMS.txt"], listed
    for idx, ln in enumerate(raw_lines, 1):
        m = re.match(r"^([0-9a-f]{64})  (.+)$", ln)
        if not m:
            errors.append(f"BAD_LINE:{idx}")
            continue
        digest, rel = m.group(1), m.group(2)
        if not _safe_bundle_relpath(rel):
            errors.append(f"UNSAFE_PATH:{rel}")
            continue
        if rel in listed:
            errors.append(f"DUPLICATE:{rel}")
            continue
        listed.add(rel)
        fp = bundle_dir / rel
        if not fp.is_file():
            errors.append(f"MISSING:{rel}")
            continue
        actual = _sha256_bytes(fp.read_bytes())
        if actual != digest:
            errors.append(f"HASH_MISMATCH:{rel}")
    if "bundle_manifest.json" not in listed:
        errors.append("MANIFEST_NOT_SIGNED")
    return len(errors) == 0, errors, listed


def verify_usbnfc_bundle(bundle_dir: Path, *, require_pass: bool = False) -> dict[str, Any]:
    """Perform 7-point read-only tamper-evident audit on an exported USB-C/NFC bundle."""
    checks: list[dict[str, Any]] = []
    failed_codes: list[str] = []
    failures: list[str] = []

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"code": name, "name": name, "ok": bool(ok), "pass": bool(ok), "detail": detail})
        if not ok:
            failed_codes.append(name)
            failures.append(f"{name}: {detail}")

    required_core = (
        "usbnfc_verdict.json",
        "usbnfc_report.html",
        "usbnfc_report.md",
        "bundle_manifest.json",
        "SHA256SUMS.txt",
    )

    # 1. Directory, core files & manifest structure
    man: dict[str, Any] = {}
    man_ok = False
    missing_core: list[str] = []
    if bundle_dir.is_dir():
        missing_core = [f for f in required_core if not (bundle_dir / f).is_file()]
        mp = bundle_dir / "bundle_manifest.json"
        if mp.is_file():
            try:
                man = json.loads(mp.read_text(encoding="utf-8"))
                man_ok = (
                    isinstance(man, dict)
                    and man.get("schema") == BUNDLE_SCHEMA_VERSION
                    and man.get("readonly") is True
                    and isinstance(man.get("artifacts"), list)
                )
            except Exception:
                man_ok = False
    _chk(
        "bundle_dir_and_manifest_valid",
        bundle_dir.is_dir() and man_ok and len(missing_core) == 0,
        f"manifest_ok={man_ok} missing_core={missing_core}",
    )

    # 2. Cryptographic SHA256SUMS.txt & manifest artifacts consistency
    sums_ok, sums_errs, listed = (
        verify_bundle_checksums(bundle_dir) if bundle_dir.is_dir() else (False, ["BUNDLE_DIR_NOT_FOUND"], set())
    )
    man_mismatches: list[str] = []
    if man_ok and bundle_dir.is_dir():
        for art in man.get("artifacts", []):
            rel = str(art.get("path") or "")
            if not _safe_bundle_relpath(rel):
                man_mismatches.append(f"UNSAFE:{rel}")
                continue
            fp = bundle_dir / rel
            if not fp.is_file():
                man_mismatches.append(f"MISSING:{rel}")
                continue
            raw = fp.read_bytes()
            if len(raw) != int(art.get("bytes") or -1) or _sha256_bytes(raw) != str(art.get("sha256") or ""):
                man_mismatches.append(f"MISMATCH:{rel}")
            if rel not in listed:
                man_mismatches.append(f"UNSIGNED:{rel}")
    _chk(
        "sha256sums_and_manifest_verified",
        sums_ok and len(man_mismatches) == 0,
        f"sums_errs={sums_errs[:4]} manifest_mismatches={man_mismatches[:4]}",
    )

    # 3. Zero untracked rogue files inside bundle_dir
    untracked: list[str] = []
    if bundle_dir.is_dir() and (bundle_dir / "SHA256SUMS.txt").is_file():
        for fp in sorted(bundle_dir.rglob("*")):
            if not fp.is_file() or fp.name == "SHA256SUMS.txt":
                continue
            rel = fp.relative_to(bundle_dir).as_posix()
            if rel not in listed:
                untracked.append(rel)
    _chk(
        "no_untracked_files_in_bundle",
        bundle_dir.is_dir() and (bundle_dir / "SHA256SUMS.txt").is_file() and len(untracked) == 0,
        f"untracked={untracked[:5]}",
    )

    # 4. Pure LF (CR=0) across all text artifacts
    cr_files: list[str] = []
    text_exts = {".html", ".md", ".csv", ".json", ".txt", ".ndjson"}
    if bundle_dir.is_dir():
        for fp in sorted(bundle_dir.rglob("*")):
            if fp.is_file() and fp.suffix.lower() in text_exts:
                if b"\r" in fp.read_bytes():
                    cr_files.append(fp.relative_to(bundle_dir).as_posix())
    _chk(
        "pure_lf_all_text_artifacts",
        bundle_dir.is_dir() and len(cr_files) == 0,
        f"cr_files={cr_files[:5]}",
    )

    # 5. Zero external URLs & zero <script> tags in all HTML artifacts
    html_issues: list[str] = []
    html_checked = 0
    if bundle_dir.is_dir():
        for fp in sorted(bundle_dir.rglob("*.html")):
            if not fp.is_file():
                continue
            html_checked += 1
            rel = fp.relative_to(bundle_dir).as_posix()
            txt = fp.read_text(encoding="utf-8", errors="replace")
            low = txt.lower()
            if not txt.startswith("<!DOCTYPE html>"):
                html_issues.append(f"{rel}:missing_doctype")
            if "http://" in low or "https://" in low:
                html_issues.append(f"{rel}:external_url")
            if "<script" in low:
                html_issues.append(f"{rel}:script_tag")
    _chk(
        "html_zero_external_urls_and_scripts",
        html_checked >= 1 and len(html_issues) == 0,
        f"html_checked={html_checked} issues={html_issues[:5]}",
    )

    # 6. Core JSON verdict contract parseable & readonly=true
    json_issues: list[str] = []
    vpath = bundle_dir / "usbnfc_verdict.json"
    if not vpath.is_file():
        json_issues.append("usbnfc_verdict.json:missing")
    else:
        try:
            vobj = json.loads(vpath.read_text(encoding="utf-8"))
            sch = str(vobj.get("schema") or "")
            if not (sch.startswith("nx789j.usbnfc.") and sch.endswith(".v1")):
                json_issues.append(f"usbnfc_verdict.json:bad_schema({sch})")
            if vobj.get("readonly") is not True:
                json_issues.append("usbnfc_verdict.json:not_readonly")
        except Exception as exc:
            json_issues.append(f"usbnfc_verdict.json:parse_err({exc})")
    _chk(
        "json_contracts_parseable_and_readonly",
        len(json_issues) == 0,
        f"issues={json_issues[:5]}",
    )

    # 7. Safety invariants intact (& optional --require-pass verdict gate)
    saf_ok = bool(man.get("safety_invariants_ok")) if man_ok else False
    ver_ok = bool(man.get("overall_pass")) if man_ok else False
    gate_ok = saf_ok and (ver_ok if require_pass else True)
    _chk(
        "manifest_safety_and_verdict_gate",
        gate_ok,
        f"safety_invariants_ok={saf_ok} overall_pass={ver_ok} require_pass={require_pass}",
    )

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    overall_pass = failed == 0
    return {
        "schema": BUNDLE_VERIFY_SCHEMA_VERSION,
        "readonly": True,
        "source": f"verify-bundle:{bundle_dir}",
        "bundle_dir": str(bundle_dir),
        "wave_name": man.get("wave_name") if man_ok else None,
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks_total": len(checks),
        "artifact_count": int(man.get("artifact_count") or 0) if man_ok else 0,
        "failed_codes": failed_codes,
        "failures": failures,
        "checks": checks,
    }


def export_usbnfc_bundle(
    verdict_obj: dict[str, Any],
    bundle_dir: Path,
    *,
    wave_name: str = "latest",
) -> dict[str, Any]:
    """Export self-contained tamper-evident pure-LF signed bundle + GNU SHA256SUMS.txt."""
    bundle_dir.mkdir(parents=True, exist_ok=True)
    clean_obj = {k: v for k, v in verdict_obj.items() if k != "bundle_export"}
    verdict_bytes = (json.dumps(clean_obj, indent=2, sort_keys=False) + "\n").replace("\r\n", "\n").encode("utf-8")
    html_bytes = render_report_html(clean_obj).encode("utf-8")
    md_bytes = render_report_md(clean_obj).encode("utf-8")

    (bundle_dir / "usbnfc_verdict.json").write_bytes(verdict_bytes)
    (bundle_dir / "usbnfc_report.html").write_bytes(html_bytes)
    (bundle_dir / "usbnfc_report.md").write_bytes(md_bytes)

    core_files: list[str] = ["usbnfc_report.html", "usbnfc_report.md", "usbnfc_verdict.json"]
    if clean_obj.get("schema") == TREND_SCHEMA_VERSION and isinstance(clean_obj.get("rows"), list):
        csv_bytes = render_trend_csv(clean_obj).encode("utf-8")
        (bundle_dir / "usbnfc_trend.csv").write_bytes(csv_bytes)
        core_files.append("usbnfc_trend.csv")
    artifacts: list[dict[str, Any]] = []
    for rel in sorted(core_files):
        raw = (bundle_dir / rel).read_bytes()
        artifacts.append({"path": rel, "bytes": len(raw), "sha256": _sha256_bytes(raw)})

    safety_ok, com6_ok, pmic_zero, lpm_zero = _eval_bundle_safety(clean_obj)
    overall_pass = str(clean_obj.get("verdict", "FAIL")).upper() == "PASS"
    manifest: dict[str, Any] = {
        "schema": BUNDLE_SCHEMA_VERSION,
        "readonly": True,
        "wave_name": str(wave_name or "latest").strip() or "latest",
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "verdict_schema": clean_obj.get("schema"),
        "source": clean_obj.get("source"),
        "safety_invariants_ok": safety_ok,
        "com6_com7_intact": com6_ok,
        "zero_pmic_writes": pmic_zero,
        "zero_usb2_lpm": lpm_zero,
        "artifact_count": len(artifacts) + 1,  # includes bundle_manifest.json
        "artifacts": artifacts,
    }
    man_bytes = (json.dumps(manifest, indent=2, sort_keys=False) + "\n").replace("\r\n", "\n").encode("utf-8")
    (bundle_dir / "bundle_manifest.json").write_bytes(man_bytes)
    man_sha = _sha256_bytes(man_bytes)

    sum_entries = sorted(
        [(a["path"], a["sha256"]) for a in artifacts] + [("bundle_manifest.json", man_sha)],
        key=lambda x: x[0],
    )
    sums_txt = "".join(f"{digest}  {rel}\n" for rel, digest in sum_entries)
    (bundle_dir / "SHA256SUMS.txt").write_bytes(sums_txt.encode("utf-8"))

    self_chk = verify_usbnfc_bundle(bundle_dir, require_pass=False)
    return {
        "bundle_dir": str(bundle_dir),
        "wave_name": manifest["wave_name"],
        "manifest_sha256": man_sha,
        "artifact_count": manifest["artifact_count"],
        "safety_invariants_ok": safety_ok,
        "self_verify_verdict": self_chk["verdict"],
        "self_verify_checks": f"{self_chk['checks_passed']}/{self_chk['checks_total']}",
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="NX789J strictly read-only USB-C & NFC live verifier")
    ap.add_argument("--offline-fixture", help="all, series-all, serial-all, diff-all, bundle-all, trend-all")
    ap.add_argument("--stdin", action="store_true", help="Read combined sysctl output from stdin")
    ap.add_argument("--bundle-file", help="Read combined sysctl output from file")
    ap.add_argument("--series-file", help="Read multi-sample NDJSON or '--- SAMPLE ---' capture file")
    ap.add_argument("--serial-log", help="Read-only COM6 boot-log file to audit for USB-C DRD/xHCI & NFC milestones/faults")
    ap.add_argument("--allow-boot-probe", action="store_true", help="Permit explicit nfc_ctl boot probe lines in --serial-log")
    ap.add_argument("--compare", nargs=2, metavar=("BASE", "CUR"), help="Compare two read-only JSON verdicts for cross-wave regressions")
    ap.add_argument("--trend", nargs="+", metavar="JSON", help="Compute multi-wave evolution trend across >=2 read-only verdict JSONs")
    ap.add_argument("--trend-dir", metavar="DIR", help="Auto-discover >=2 verdict JSONs in DIR (natural wave order) and compute trend")
    ap.add_argument("--max-temp-rise-c", type=float, default=3.0, help="Max peak battery temp rise (C) before --compare flags regression")
    ap.add_argument("--nfc-probe", help="File containing hw.nx789j_nfc_probe")
    ap.add_argument("--usb-drd", help="File containing hw.nx789j_usb_drd_stats")
    ap.add_argument("--usb-pd", help="File containing hw.nx789j_usb_pd_stats")
    ap.add_argument("--usb-pd-caps", help="Optional file containing hw.nx789j_usb_pd_caps")
    ap.add_argument("--usb-xhci", help="Optional file containing hw.nx789j_usb_xhci_stats")
    ap.add_argument("--usb-ncm", help="Optional file containing hw.nx789j_usb_ncm_stats")
    ap.add_argument("--usb-stats", help="Optional file containing hw.nx789j_usb_stats")
    ap.add_argument("--chg-thermal", help="File containing hw.nx789j_chg_thermal")
    ap.add_argument("--nfc-stats", help="Optional file containing hw.nx789j_nfc_stats")
    ap.add_argument("--com7", help="Live COM7 port (strict read-only sysctl -n queries only)")
    ap.add_argument("--com7-series", type=int, help="Collect N read-only samples over COM7 (2..60)")
    ap.add_argument("--interval-ms", type=int, default=500, help="Sample interval in ms for --com7-series (10..30000)")
    ap.add_argument("--series-out", help="Optional NDJSON path to archive --com7-series samples")
    ap.add_argument("--hot-py", default="hot.py", help="Path to hot.py helper for --com7")
    ap.add_argument("--timeout-sec", type=int, default=15, help="Per-command timeout for --com7")
    ap.add_argument("--com7-retries", type=int, default=0, help="Max retries (0..3) on transient COM7 busy/timeout faults")
    ap.add_argument("--com7-retry-delay-ms", type=int, default=200, help="Pause ms between COM7 retries (10..5000)")
    ap.add_argument("--allow-host", action="store_true", help="Permit role=host (for explicit OTG check)")
    ap.add_argument("--export-bundle", help="Export tamper-evident pure-LF signed bundle + SHA256SUMS.txt to DIR")
    ap.add_argument("--verify-bundle", help="Audit an exported USB-C/NFC bundle directory (7-point integrity check)")
    ap.add_argument("--wave-name", default="latest", help="Wave label recorded in exported bundle_manifest.json")
    ap.add_argument("--require-pass", action="store_true", help="With --verify-bundle, require bundle overall_pass=true")
    ap.add_argument("--json-out", help="Optional path to write JSON verdict")
    ap.add_argument("--csv-out", metavar="PATH", help="Optional path to write pure-LF RFC-4180 CSV ledger")
    ap.add_argument("--report-html", help="Optional path to write offline zero-CDN HTML5 dashboard")
    ap.add_argument("--report-md", help="Optional path to write offline Markdown report")
    args = ap.parse_args(argv)

    if args.com7_series is not None:
        if not args.com7:
            ap.error("--com7-series requires --com7")
        if args.com7_series < 2 or args.com7_series > 60:
            ap.error("--com7-series must be in 2..60")
        if args.interval_ms < 10 or args.interval_ms > 30000:
            ap.error("--interval-ms must be in 10..30000")
    if args.com7_retries < 0 or args.com7_retries > 3:
        ap.error("--com7-retries must be in 0..3")
    if args.com7_retry_delay_ms < 10 or args.com7_retry_delay_ms > 5000:
        ap.error("--com7-retry-delay-ms must be in 10..5000")

    is_compare = False
    if args.verify_bundle:
        out = verify_usbnfc_bundle(Path(args.verify_bundle), require_pass=args.require_pass)
    elif args.offline_fixture:
        out = run_offline_fixture_suite(args.offline_fixture)
    elif args.compare:
        is_compare = True
        bpath, cpath = Path(args.compare[0]), Path(args.compare[1])
        base_obj = json.loads(bpath.read_text(encoding="utf-8"))
        cur_obj = json.loads(cpath.read_text(encoding="utf-8"))
        out = compare_verdicts(
            base_obj, cur_obj,
            base_label=bpath.name, cur_label=cpath.name,
            max_temp_rise_c=args.max_temp_rise_c,
        )
    elif args.trend:
        is_compare = True
        if len(args.trend) < 2:
            ap.error("--trend requires at least 2 verdict JSON paths")
        snaps: list[tuple[str, dict[str, Any]]] = []
        for p_str in args.trend:
            p = Path(p_str)
            snaps.append((p.stem, json.loads(p.read_text(encoding="utf-8"))))
        out = compute_usbnfc_trend(snaps, max_temp_rise_c=args.max_temp_rise_c)
    elif args.trend_dir:
        is_compare = True
        snaps = load_trend_dir(Path(args.trend_dir))
        out = compute_usbnfc_trend(snaps, max_temp_rise_c=args.max_temp_rise_c)
    elif args.serial_log:
        log_txt = sys.stdin.read() if args.serial_log == "-" else Path(args.serial_log).read_text(encoding="utf-8", errors="replace")
        out = verify_serial_log(log_txt, allow_boot_probe=args.allow_boot_probe, source=f"serial-log:{args.serial_log}")
    elif args.series_file:
        samples = parse_series_text(Path(args.series_file).read_text(encoding="utf-8"))
        out = verify_series(samples, allow_host=args.allow_host, source=f"series-file:{args.series_file}")
    elif args.com7 and args.com7_series is not None:
        retries_used = [0]
        try:
            samples = run_com7_series_readonly(
                args.com7, args.hot_py, args.com7_series, args.interval_ms, args.timeout_sec, args.series_out,
                retries=args.com7_retries, retry_delay_ms=args.com7_retry_delay_ms, retry_counter=retries_used,
            )
            out = verify_series(samples, allow_host=args.allow_host, source=f"com7-series:{args.com7}")
            out["com7_retries_used"] = retries_used[0]
        except Exception as exc:
            code = "READONLY_VIOLATION" if isinstance(exc, ValueError) and "READONLY" in str(exc) else "COM7_QUERY_ERROR"
            out = {
                "schema": SERIES_SCHEMA_VERSION,
                "readonly": True,
                "source": f"com7-series:{args.com7}",
                "verdict": "FAIL",
                "com7_retries_used": retries_used[0],
                "checks_passed": 0,
                "checks_failed": 1,
                "checks_total": 1,
                "failed_codes": [code],
                "failures": [str(exc)],
            }
    elif args.com7:
        retries_used = [0]
        try:
            raw_lines = run_com7_readonly(
                args.com7, args.hot_py, args.timeout_sec,
                retries=args.com7_retries, retry_delay_ms=args.com7_retry_delay_ms, retry_counter=retries_used,
            )
            out = verify_snapshot(raw_lines, allow_host=args.allow_host, source=f"com7:{args.com7}")
            out["com7_retries_used"] = retries_used[0]
        except Exception as exc:
            code = "READONLY_VIOLATION" if isinstance(exc, ValueError) and "READONLY" in str(exc) else "COM7_QUERY_ERROR"
            out = {
                "schema": SCHEMA_VERSION,
                "readonly": True,
                "source": f"com7:{args.com7}",
                "verdict": "FAIL",
                "com7_retries_used": retries_used[0],
                "checks_passed": 0,
                "checks_failed": 1,
                "checks_total": 1,
                "failed_codes": [code],
                "failures": [str(exc)],
            }
    else:
        raw_lines: dict[str, str] = {}
        source = "files"
        if args.stdin:
            raw_lines.update(extract_bundle_lines(sys.stdin.read()))
            source = "stdin"
        if args.bundle_file:
            raw_lines.update(extract_bundle_lines(Path(args.bundle_file).read_text(encoding="utf-8")))
            source = f"bundle:{args.bundle_file}"
        file_map = (
            ("hw.nx789j_nfc_probe", args.nfc_probe),
            ("hw.nx789j_usb_drd_stats", args.usb_drd),
            ("hw.nx789j_usb_pd_stats", args.usb_pd),
            ("hw.nx789j_usb_pd_caps", args.usb_pd_caps),
            ("hw.nx789j_usb_xhci_stats", args.usb_xhci),
            ("hw.nx789j_usb_ncm_stats", args.usb_ncm),
            ("hw.nx789j_usb_stats", args.usb_stats),
            ("hw.nx789j_chg_thermal", args.chg_thermal),
            ("hw.nx789j_nfc_stats", args.nfc_stats),
        )
        for key, path in file_map:
            if path:
                txt = Path(path).read_text(encoding="utf-8").strip()
                raw_lines[key] = txt.splitlines()[-1] if txt else ""
        if not raw_lines:
            ap.error("provide --verify-bundle, --offline-fixture, --serial-log, --series-file, --stdin, --bundle-file, --com7, or sysctl files")
        out = verify_snapshot(raw_lines, allow_host=args.allow_host, source=source)

    if args.export_bundle and not args.verify_bundle:
        out["bundle_export"] = export_usbnfc_bundle(out, Path(args.export_bundle), wave_name=args.wave_name)

    payload = json.dumps(out, indent=2, sort_keys=False) + "\n"
    if args.json_out:
        Path(args.json_out).write_bytes(payload.encode("utf-8"))
    if args.csv_out:
        Path(args.csv_out).write_bytes(render_trend_csv(out).encode("utf-8"))
    if args.report_html:
        Path(args.report_html).write_bytes(render_report_html(out).encode("utf-8"))
    if args.report_md:
        Path(args.report_md).write_bytes(render_report_md(out).encode("utf-8"))
    sys.stdout.write(payload)
    if out["verdict"] == "PASS":
        return 0
    return 2 if is_compare else 1


if __name__ == "__main__":
    raise SystemExit(main())
