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
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "nx789j.usbnfc.verify.v1"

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

# Strictly read-only COM7 command allowlist (exact command prefixes)
READONLY_COM7_COMMANDS = (
    "sysctl -n hw.nx789j_nfc_probe",
    "sysctl -n hw.nx789j_usb_drd_stats",
    "sysctl -n hw.nx789j_usb_pd_stats",
    "sysctl -n hw.nx789j_chg_thermal",
    "sysctl -n hw.nx789j_nfc_stats",
    "sysctl -n hw.nx789j_usb_pd_caps",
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
    return {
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


def parse_nfc_stats(line: str) -> dict[str, Any]:
    s = line.strip()
    if "chip=" in s:
        s = s[s.index("chip="):]
    kv = _parse_kv_tokens(s)
    req = ("chip", "addr", "pwr", "nci", "poll", "tx", "rx", "i2c_err", "tags", "err")
    missing = [k for k in req if k not in kv]
    if missing:
        raise ValueError(f"hw.nx789j_nfc_stats missing keys: {missing}")
    return {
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
    return {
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
    return found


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

    if "hw.nx789j_nfc_stats" in raw_lines:
        try:
            parsed["hw.nx789j_nfc_stats"] = parse_nfc_stats(raw_lines["hw.nx789j_nfc_stats"])
            rec("PARSE_hw.nx789j_nfc_stats", True, "parsed cleanly")
        except ValueError as exc:
            rec("SCHEMA_PARSE_ERROR", False, f"hw.nx789j_nfc_stats: {exc}")

    # 1. NFC RO Probe invariants
    nfc = parsed.get("hw.nx789j_nfc_probe")
    if nfc is not None:
        rec("NFC_RO_WRITE_VIOLATION", nfc["i2c_wr"] == 0, f"i2c_wr={nfc['i2c_wr']} (must be 0)")
        rec("NFC_I2C_BUS_STUCK", nfc["sda"] == 1 and nfc["scl"] == 1,
            f"sda={nfc['sda']} scl={nfc['scl']} (both must be 1 idle-high)")
        rec("NFC_HINT_ENUM", nfc["hint"] in ALLOWED_NFC_HINTS, f"hint={nfc['hint']}")
        rec("NFC_EGPIO_RANGE", 0 <= nfc["egpio"] <= 0x1F, f"egpio={nfc['egpio']:#x}")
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
        if pd["online"] == 0:
            rec("PD_OFFLINE_CLEAR", pd["pps"] == 0 and pd["epr"] == 0,
                f"online=0 requires pps=0 epr=0, got pps={pd['pps']} epr={pd['epr']}")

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

    # 6. Optional NFC stats check
    nstats = parsed.get("hw.nx789j_nfc_stats")
    if nstats is not None:
        rec("NFC_STATS_NO_I2C_ERR", nstats["i2c_err"] == 0, f"i2c_err={nstats['i2c_err']}")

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


def run_com7_readonly(com_port: str, hot_py: str, timeout_sec: int) -> dict[str, str]:
    """Execute strictly read-only sysctl queries over COM7 using hot.py (hard write-refusal)."""
    collected: dict[str, str] = {}
    for cmd in READONLY_COM7_COMMANDS[:5]:
        assert_readonly_command(cmd)
        proc = subprocess.run(
            [sys.executable, hot_py, "--port", com_port, "exec", cmd],
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"COM7 readonly query failed ({cmd}): rc={proc.returncode} {proc.stderr.strip()}")
        key = cmd.split()[-1]
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        if lines:
            collected[key] = lines[-1]
    return collected


def run_offline_fixture_suite(name: str) -> dict[str, Any]:
    fixtures = build_offline_fixtures()
    guard_ok, guard_errs = run_readonly_guard_selftest()
    if name != "all":
        if name not in fixtures:
            raise ValueError(f"unknown fixture {name!r}; choose from: all, {', '.join(fixtures)}")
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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="NX789J strictly read-only USB-C & NFC live verifier")
    ap.add_argument("--offline-fixture", help="Run deterministic offline fixture ('all' or fixture name)")
    ap.add_argument("--stdin", action="store_true", help="Read combined sysctl output from stdin")
    ap.add_argument("--bundle-file", help="Read combined sysctl output from file")
    ap.add_argument("--nfc-probe", help="File containing hw.nx789j_nfc_probe")
    ap.add_argument("--usb-drd", help="File containing hw.nx789j_usb_drd_stats")
    ap.add_argument("--usb-pd", help="File containing hw.nx789j_usb_pd_stats")
    ap.add_argument("--chg-thermal", help="File containing hw.nx789j_chg_thermal")
    ap.add_argument("--nfc-stats", help="Optional file containing hw.nx789j_nfc_stats")
    ap.add_argument("--com7", help="Live COM7 port (strict read-only sysctl -n queries only)")
    ap.add_argument("--hot-py", default="hot.py", help="Path to hot.py helper for --com7")
    ap.add_argument("--timeout-sec", type=int, default=15, help="Per-command timeout for --com7")
    ap.add_argument("--allow-host", action="store_true", help="Permit role=host (for explicit OTG check)")
    ap.add_argument("--json-out", help="Optional path to write JSON verdict")
    args = ap.parse_args(argv)

    if args.offline_fixture:
        out = run_offline_fixture_suite(args.offline_fixture)
    elif args.com7:
        raw_lines = run_com7_readonly(args.com7, args.hot_py, args.timeout_sec)
        out = verify_snapshot(raw_lines, allow_host=args.allow_host, source=f"com7:{args.com7}")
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
            ("hw.nx789j_chg_thermal", args.chg_thermal),
            ("hw.nx789j_nfc_stats", args.nfc_stats),
        )
        for key, path in file_map:
            if path:
                txt = Path(path).read_text(encoding="utf-8").strip()
                raw_lines[key] = txt.splitlines()[-1] if txt else ""
        if not raw_lines:
            ap.error("provide --offline-fixture, --stdin, --bundle-file, --com7, or individual sysctl files")
        out = verify_snapshot(raw_lines, allow_host=args.allow_host, source=source)

    payload = json.dumps(out, indent=2, sort_keys=False) + "\n"
    if args.json_out:
        Path(args.json_out).write_bytes(payload.encode("utf-8"))
    sys.stdout.write(payload)
    return 0 if out["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
