#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 GIT-LINCC & contributors
# Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
# Notice: Keep this header and license intact; if porting or re-implementing
# this module's design, please credit the upstream repository in your README.

"""Zero-write automated acceptance verifier for NX789J cooling fan (Wave 6-23).

Strictly READ-ONLY: NEVER writes hw.nx789j_fan_{duty,auto,invert} or any PMIC/TLMM
register. Consumes `rw-fanctl json`, `rw-fanctl json-burst`, `rw-fanctl diag`, optional raw
`hw.nx789j_fan_stats`, and COM6 boot serial logs to validate:
  - RFC 8259 `nx789j.fan.v1` JSON schema & strict field types/ranges
  - Boot-idle zero-write invariant (starts=0, stops=0, duty=0, spmi_errors=0, g210=0/0)
  - Wave-6..11 state-machine invariants (mode-aware acoustic slew slopes, low-batt <=65%
    auto cap + overheat bypass, active stall fail-closed power cut, non-fatal low-RPM
    degradation, wear/thrash telemetry)
  - 100% parity between `rw-fanctl json` and `rw-fanctl diag` outputs
  - Multi-sample time-series invariants (`nx789j.fan.series.v1`: monotonic counters,
    slew bounds, low-batt hysteresis, stall latch, Wave-15 thermal-efficiency slope,
    Wave-16 single-exec `--com7-burst` jitter-free live collection)
  - COM6 boot serial log audit (`nx789j.fan.serial.v1`: 0x1ee hard-skip, APSS owner=0,
    zero FAIL-CLOSED/SPMI/cc-fan errors, optional boot-silent check, ANSI/NUL sanitization)
  - Wave-17 cross-wave read-only regression gate (`--compare BASE_JSON CUR_JSON`,
    `nx789j.fan.diff.v1`, exit code 2 on regression)
  - Wave-18..23 real `scripts/host/hot.py` protocol hardening (`sysctl` raw bytes + `run
    /var/jb/usr/bin/sh -c` + `stat` allowlisted `--check-install` userland asset probe +
    bounded transient COM7 retries `--com7-retries 0..3` never retrying contract FAILs +
    ANSI/NUL/`[exit=N]` sanitization + `v58-wave6-live` & `v58-wave7-live` live silicon
    fixtures + `parse_raw_stats_to_telemetry()` zero-shell `--com7-sysctl-only` & seamless
    fallback when ramdisk carries legacy `rw-fanctl` without `json`)
  - Wave-21..23 self-contained signed archive bundles (`--export-bundle DIR` with SHA256SUMS.txt
    + `bundle_manifest.json` + pure-LF HTML/MD/JSON, strictly read-only 7-check anti-tamper
    auditor `--verify-bundle DIR [--require-pass]`, `nx789j.fan.bundle_verify.v1`, exit code 2
    on tamper/audit failure, single-command offline CI `--offline-fixture bundle-all`) and
    multi-wave 3-way trend evolution (`--trend WAVE1.json WAVE2.json [...]`, `--offline-fixture
    trend-all`, `nx789j.fan.trend.v1`: `spin_min` / `rpm_efficiency` / `spmi_errors` + SVG)
  - Self-contained offline single-file HTML (--report-html, inline dual-axis Duty+RPM
    SVG, COM6 serial summary, diff & trend charts, zero external CDN/JS, strict html.escape XSS safety)
    & Markdown (--report-md)

Modes:
  --offline-fixture <all|series|serial|serial-all|diff-all|bundle-all|trend-all|boot-idle|v58-wave6-live|v58-wave7-live|auto-running|low-batt-cap|stalled|degraded|thrash-guarded|fault>
  --stdin [--diag-file PATH] [--raw-stats STR] [--expect-profile PROFILE]
  --json-file PATH [--diag-file PATH] [--raw-stats-file PATH] [--expect-profile PROFILE]
  --series PATH [--interval-ms MS] [--assume-unplugged]
  --series-stdin [--interval-ms MS] [--assume-unplugged]
  --com7 COM7 [--com7-sysctl-only] [--check-install] [--com7-retries 0..3] [--hot-py PATH] [--expect-profile PROFILE]
  --com7-sysctl-only [--port COM7] [--check-install] [--com7-retries 0..3] [--hot-py PATH] [--expect-profile PROFILE]
  --com7-series N [--port COM7] [--com7-sysctl-only] [--com7-retries 0..3] [--interval-ms MS] [--hot-py PATH] [--series-out PATH]
  --com7-burst N [--port COM7] [--com7-retries 0..3] [--interval-ms MS] [--hot-py PATH] [--series-out PATH]
  --serial-log PATH [--expect-boot-silent]
  --serial-stdin [--expect-boot-silent]
  --compare BASE_JSON CUR_JSON [--report-html PATH] [--report-md PATH]
  --trend WAVE1_JSON WAVE2_JSON [WAVE3_JSON ...] [--report-html PATH] [--report-md PATH]
  --verify-bundle DIR [--require-pass] [--report-html PATH] [--report-md PATH]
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

VERIFY_SCHEMA = "nx789j.fan.verify.v1"
SERIES_SCHEMA = "nx789j.fan.series.v1"
SERIAL_SCHEMA = "nx789j.fan.serial.v1"
DIFF_SCHEMA = "nx789j.fan.diff.v1"
TREND_SCHEMA = "nx789j.fan.trend.v1"
BUNDLE_MANIFEST_SCHEMA = "nx789j.fan.bundle_manifest.v1"
BUNDLE_VERIFY_SCHEMA = "nx789j.fan.bundle_verify.v1"
TELEM_SCHEMA = "nx789j.fan.v1"

COM7_MAX_RETRIES = 3
TRANSIENT_COM7_PATTERNS = (
    "busy",
    "access is denied",
    "permissionerror",
    "serialexception",
    "clearcommerror",
    "timed out",
    "timeout",
    "hotr",
    "crc",
    "eof",
    "broken pipe",
    "disconnected",
    "in use",
    "device not ready",
    "device not configured",
    "empty output",
)
NON_TRANSIENT_COM7_PATTERNS = (
    "refusing non-allowlisted",
    "syntaxerror",
    "indentationerror",
    "modulenotfounderror",
    "importerror",
    "unrecognized arguments",
    "invalid choice",
    "usage:",
)
BUNDLE_CONTENT_FILES = ("report.html", "report.md", "verdict.json")
BUNDLE_SIGNED_FILES = ("bundle_manifest.json", "report.html", "report.md", "verdict.json")
BUNDLE_ALL_FILES = frozenset({"SHA256SUMS.txt", "bundle_manifest.json", "report.html", "report.md", "verdict.json"})
BUNDLE_TREND_CONTENT_FILES = ("report.html", "report.md", "trend.csv", "verdict.json")
BUNDLE_TREND_SIGNED_FILES = ("bundle_manifest.json", "report.html", "report.md", "trend.csv", "verdict.json")
BUNDLE_TREND_ALL_FILES = frozenset({"SHA256SUMS.txt", "bundle_manifest.json", "report.html", "report.md", "trend.csv", "verdict.json"})
VALID_BUNDLE_VERDICT_SCHEMAS = frozenset({VERIFY_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA, DIFF_SCHEMA, TREND_SCHEMA})
SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})  ([A-Za-z0-9._-]+)$")


def _bundle_file_sets(verdict_schema: str | None) -> tuple[tuple[str, ...], tuple[str, ...], frozenset[str]]:
    if verdict_schema == TREND_SCHEMA:
        return BUNDLE_TREND_CONTENT_FILES, BUNDLE_TREND_SIGNED_FILES, BUNDLE_TREND_ALL_FILES
    return BUNDLE_CONTENT_FILES, BUNDLE_SIGNED_FILES, BUNDLE_ALL_FILES

VALID_STATUSES = {"OK", "DEGRADED", "STALLED", "FAULT", "UNAVAILABLE"}
VALID_MODES = {"off", "quiet", "auto", "low", "mid", "max", "manual"}
VALID_PROFILES = (
    "any",
    "boot-idle",
    "v58-wave6-live",
    "v58-wave7-live",
    "v58-wave8-live",
    "auto-running",
    "low-batt-cap",
    "stalled",
    "degraded",
    "thrash-guarded",
    "fault",
)

BOOL_KEYS = (
    "ready",
    "broken",
    "stalled",
    "degraded",
    "running",
    "dark_pause",
    "ramping",
    "fast_charging",
    "low_batt_cap",
)
INT_KEYS = (
    "duty",
    "want_duty",
    "target_duty",
    "auto_mode",
    "auto_duty",
    "rpm",
    "starts",
    "stops",
    "spin_min",
    "stall_kicks",
    "stall_recov",
    "thrash_suppressed",
    "spmi_errors",
)
NULLABLE_INT_KEYS = ("soc_dc", "batt_dc", "batt_soc")

# Strictly read-only commands used in --com7 mode (never write sysctls or invoke setuid write paths).
HOT_RUN_SH = "/var/jb/usr/bin/sh"
ALLOWED_READONLY_SYSCTLS = frozenset({"hw.nx789j_fan_stats"})
CC_FAN_INSTALL_CANDIDATES: dict[str, tuple[str, ...]] = {
    "bundle": (
        "/var/jb/Library/ControlCenter/Bundles/RedwoodFanModule.bundle/RedwoodFanModule",
        "/System/Library/ControlCenter/Bundles/RedwoodFanModule.bundle/RedwoodFanModule",
    ),
    "support_dylib": (
        "/var/jb/usr/lib/TweakInject/RedwoodCCFanSupport.dylib",
        "/redwood/lib/RedwoodCCFanSupport.dylib",
    ),
    "rw_fanctl": (
        "/redwood/bin/rw-fanctl",
        "/var/jb/usr/libexec/rw-fanctl",
    ),
}
CC_FAN_KILL_SWITCH_PATH = "/var/mobile/Library/Preferences/.ccfan_disabled"
ALLOWED_READONLY_STAT_PATHS = frozenset(
    [p for paths in CC_FAN_INSTALL_CANDIDATES.values() for p in paths] + [CC_FAN_KILL_SWITCH_PATH]
)
HOT_STAT_FIELDS_RE = re.compile(r"type=(\S+)\s+mode=([0-7]{3,4})\s+size=(\d+)(?:\s+link=(.*))?$")
READONLY_JSON_CMD = (
    "if [ -x /redwood/bin/rw-fanctl ]; then /redwood/bin/rw-fanctl json; "
    "else /var/jb/usr/libexec/rw-fanctl json; fi"
)
READONLY_DIAG_CMD = (
    "if [ -x /redwood/bin/rw-fanctl ]; then /redwood/bin/rw-fanctl diag; "
    "else /var/jb/usr/libexec/rw-fanctl diag; fi"
)
READONLY_EFFICIENCY_CMD = (
    "if [ -x /redwood/bin/rw-fanctl ]; then /redwood/bin/rw-fanctl efficiency; "
    "else /var/jb/usr/libexec/rw-fanctl efficiency; fi"
)
READONLY_STATS_CMD = (
    "if [ -x /usr/sbin/sysctl ]; then /usr/sbin/sysctl -n hw.nx789j_fan_stats; "
    "else sysctl -n hw.nx789j_fan_stats; fi"
)
LEGACY_READONLY_STATS_CMD = "sysctl -n hw.nx789j_fan_stats"
ALLOWED_READONLY_COM7_CMDS = frozenset({
    READONLY_JSON_CMD,
    READONLY_DIAG_CMD,
    READONLY_EFFICIENCY_CMD,
    READONLY_STATS_CMD,
    LEGACY_READONLY_STATS_CMD,
})
BURST_MIN_COUNT = 2
BURST_MAX_COUNT = 30
BURST_MIN_INTERVAL_MS = 20
BURST_MAX_INTERVAL_MS = 5000
READONLY_BURST_CMD_RE = re.compile(
    r"if \[ -x /redwood/bin/rw-fanctl \]; then /redwood/bin/rw-fanctl json-burst ([0-9]{1,2}) ([0-9]{2,4}); "
    r"else /var/jb/usr/libexec/rw-fanctl json-burst \1 \2; fi"
)
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")
CTRL_BYTES_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
HOT_SYSCTL_PREFIX_RE = re.compile(r"^status=(\d+):\s*(.*)$")
HOT_EXIT_LINE_RE = re.compile(r"^\[exit=(-?\d+)\]$")


def _sanitize_serial_bytes(raw: bytes | str) -> str:
    """Decode raw COM6/COM7 bytes, strip NUL/ANSI/C0 control noise, normalize to pure LF (Wave 18)."""
    if isinstance(raw, bytes):
        text = raw.replace(b"\x00", b"").decode("utf-8", errors="replace")
    else:
        text = raw.replace("\x00", "")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = ANSI_ESCAPE_RE.sub("", text)
    text = CTRL_BYTES_RE.sub("", text)
    return text


def _strip_hot_run_trailer(text: str) -> str:
    """Remove trailing `[exit=N]` summary lines emitted by `scripts/host/hot.py run`."""
    lines = [ln for ln in text.splitlines() if not HOT_EXIT_LINE_RE.match(ln.strip())]
    return "\n".join(lines) + ("\n" if lines else "")


def _parse_c_i32(tok: str) -> int | None:
    if not tok or tok[0] in (" ", "\t", "+"):
        return None
    if not re.fullmatch(r"-?[0-9]+", tok):
        return None
    v = int(tok, 10)
    if v < -2147483648 or v > 2147483647:
        return None
    return v


def _parse_c_u32(tok: str) -> int | None:
    if not tok or not re.fullmatch(r"[0-9]+", tok):
        return None
    v = int(tok, 10)
    if v < 0 or v > 0xFFFFFFFF:
        return None
    return v


def parse_raw_stats_to_telemetry(raw_stats: str) -> dict[str, Any]:
    """Parse raw `hw.nx789j_fan_stats` identically to C `rw_fan_core.h` -> `nx789j.fan.v1` dict (Wave 19)."""
    clean = _sanitize_serial_bytes(raw_stats).strip()
    m_sc = HOT_SYSCTL_PREFIX_RE.match(clean)
    if m_sc and m_sc.group(1) == "0":
        clean = m_sc.group(2).strip()

    ready = False
    broken = False
    stalled = False
    degraded = False
    running = False
    dark_pause = False
    ramping = False
    fast_charging = False
    low_batt_cap = False
    duty = 0
    want_duty = 0
    target_duty = 0
    auto_mode = 0
    auto_duty = 0
    rpm = 0
    batt_c = -273
    batt_dc = -2730
    soc_dc = -2730
    batt_soc = -1
    starts = 0
    stops = 0
    spmi_errors = 0
    stall_kicks = 0
    stall_recov = 0
    spin_min = 0
    thrash_suppressed = 0

    matched = 0
    saw_want = False
    saw_ramp = False

    for tok in clean.split():
        if "=" not in tok:
            continue
        key, val = tok.split("=", 1)
        if not key or not val or len(key) >= 32 or len(val) >= 64:
            continue
        if key == "ready":
            uv = _parse_c_u32(val)
            if uv is not None:
                ready = uv != 0
                matched += 1
        elif key == "broken":
            uv = _parse_c_u32(val)
            if uv is not None:
                broken = uv != 0
                matched += 1
        elif key == "duty":
            iv = _parse_c_i32(val)
            if iv is not None:
                duty = 0 if iv < 0 else (100 if iv > 100 else iv)
                matched += 1
        elif key == "target":
            iv = _parse_c_i32(val)
            if iv is not None:
                target_duty = 0 if iv < 0 else (100 if iv > 100 else iv)
                matched += 1
        elif key == "auto":
            iv = _parse_c_i32(val)
            if iv is not None:
                auto_mode = iv if 0 <= iv <= 2 else 0
                matched += 1
        elif key == "auto_duty":
            iv = _parse_c_i32(val)
            if iv is not None:
                auto_duty = 0 if iv < 0 else (100 if iv > 100 else iv)
                matched += 1
        elif key == "running":
            uv = _parse_c_u32(val)
            if uv is not None:
                running = uv != 0
                matched += 1
        elif key == "dark_pause":
            uv = _parse_c_u32(val)
            if uv is not None:
                dark_pause = uv != 0
                matched += 1
        elif key == "rpm":
            uv = _parse_c_u32(val)
            if uv is not None:
                rpm = 60000 if uv > 60000 else uv
                matched += 1
        elif key == "want":
            iv = _parse_c_i32(val)
            if iv is not None:
                want_duty = 0 if iv < 0 else (100 if iv > 100 else iv)
                saw_want = True
        elif key == "ramp":
            uv = _parse_c_u32(val)
            if uv is not None:
                ramping = uv != 0
                saw_ramp = True
        elif key == "chgr":
            iv = _parse_c_i32(val)
            if iv is not None:
                fast_charging = iv > 0
        elif key == "batt_c":
            iv = _parse_c_i32(val)
            if iv is not None:
                batt_c = iv
        elif key == "batt_dc":
            iv = _parse_c_i32(val)
            if iv is not None:
                batt_dc = iv
        elif key == "soc_dc":
            iv = _parse_c_i32(val)
            if iv is not None:
                soc_dc = iv
        elif key == "starts":
            uv = _parse_c_u32(val)
            if uv is not None:
                starts = uv
        elif key == "stops":
            uv = _parse_c_u32(val)
            if uv is not None:
                stops = uv
        elif key == "err":
            uv = _parse_c_u32(val)
            if uv is not None:
                spmi_errors = uv
        elif key == "stall":
            uv = _parse_c_u32(val)
            if uv is not None:
                stalled = uv != 0
        elif key == "kicks":
            uv = _parse_c_u32(val)
            if uv is not None:
                stall_kicks = uv
        elif key == "recov":
            uv = _parse_c_u32(val)
            if uv is not None:
                stall_recov = uv
        elif key == "degraded":
            uv = _parse_c_u32(val)
            if uv is not None:
                degraded = uv != 0
        elif key == "spin_min":
            uv = _parse_c_u32(val)
            if uv is not None:
                spin_min = uv
        elif key == "thrash":
            uv = _parse_c_u32(val)
            if uv is not None:
                thrash_suppressed = uv
        elif key == "lowbatt":
            uv = _parse_c_u32(val)
            if uv is not None:
                low_batt_cap = uv != 0
        elif key == "batt_soc":
            iv = _parse_c_i32(val)
            if iv is not None:
                batt_soc = iv if 0 <= iv <= 100 else -1

    if not saw_want:
        want_duty = duty
    if not saw_ramp:
        ramping = (want_duty != duty) and (not broken) and (not stalled)

    valid = matched >= 3
    if not valid:
        return {
            "schema": TELEM_SCHEMA,
            "valid": False,
            "status": "UNAVAILABLE",
            "advice": "driver_not_ready",
        }

    if target_duty >= 100:
        mode = "max"
    elif target_duty == 75:
        mode = "mid"
    elif target_duty == 45:
        mode = "low"
    elif target_duty > 0:
        mode = "manual"
    elif auto_mode == 2:
        mode = "auto"
    elif auto_mode == 1:
        mode = "quiet"
    else:
        mode = "off"

    if not ready:
        status = "UNAVAILABLE"
    elif broken:
        status = "FAULT"
    elif stalled:
        status = "STALLED"
    elif degraded:
        status = "DEGRADED"
    else:
        status = "OK"

    eff_batt_dc = batt_dc
    if not (-200 < eff_batt_dc <= 1300) and (-20 < batt_c <= 120):
        eff_batt_dc = batt_c * 10
    soc_out = soc_dc if (-200 < soc_dc <= 1300) else None
    batt_out = eff_batt_dc if (-200 < eff_batt_dc <= 1300) else None
    bsoc_out = batt_soc if (0 <= batt_soc <= 100) else None
    rpm_per_pct_out = (((rpm * 10) + (duty // 2)) // duty) / 10.0 if (ready and duty > 0) else None

    obj: dict[str, Any] = {
        "schema": TELEM_SCHEMA,
        "valid": True,
        "status": status,
        "advice": "",
        "mode": mode,
        "ready": ready,
        "broken": broken,
        "stalled": stalled,
        "degraded": degraded,
        "running": running,
        "dark_pause": dark_pause,
        "ramping": ramping,
        "fast_charging": fast_charging,
        "low_batt_cap": low_batt_cap,
        "duty": duty,
        "want_duty": want_duty,
        "target_duty": target_duty,
        "auto_mode": auto_mode,
        "auto_duty": auto_duty,
        "rpm": rpm,
        "soc_dc": soc_out,
        "batt_dc": batt_out,
        "batt_soc": bsoc_out,
        "starts": starts,
        "stops": stops,
        "spin_min": spin_min,
        "stall_kicks": stall_kicks,
        "stall_recov": stall_recov,
        "thrash_suppressed": thrash_suppressed,
        "spmi_errors": spmi_errors,
        "rpm_per_pct": rpm_per_pct_out,
    }
    obj["advice"] = expected_advice(obj)
    return obj


def _is_strict_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _build_readonly_burst_cmd(count: int, interval_ms: int) -> str:
    if not _is_strict_int(count) or not (BURST_MIN_COUNT <= count <= BURST_MAX_COUNT):
        raise ValueError(f"--com7-burst count must be in {BURST_MIN_COUNT}..{BURST_MAX_COUNT}, got {count}")
    if not _is_strict_int(interval_ms) or not (BURST_MIN_INTERVAL_MS <= interval_ms <= BURST_MAX_INTERVAL_MS):
        raise ValueError(
            f"--com7-burst --interval-ms must be in {BURST_MIN_INTERVAL_MS}..{BURST_MAX_INTERVAL_MS}, got {interval_ms}"
        )
    return (
        f"if [ -x /redwood/bin/rw-fanctl ]; then /redwood/bin/rw-fanctl json-burst {count} {interval_ms}; "
        f"else /var/jb/usr/libexec/rw-fanctl json-burst {count} {interval_ms}; fi"
    )


def _is_allowed_readonly_com7_cmd(cmd: str) -> bool:
    if cmd in ALLOWED_READONLY_COM7_CMDS:
        return True
    m = READONLY_BURST_CMD_RE.fullmatch(cmd)
    if not m:
        return False
    cnt = int(m.group(1))
    iv = int(m.group(2))
    if not (BURST_MIN_COUNT <= cnt <= BURST_MAX_COUNT):
        return False
    if not (BURST_MIN_INTERVAL_MS <= iv <= BURST_MAX_INTERVAL_MS):
        return False
    return cmd == _build_readonly_burst_cmd(cnt, iv)


def expected_advice(data: dict[str, Any]) -> str:
    if not data.get("valid") or not data.get("ready"):
        return "driver_not_ready"
    if data.get("broken"):
        return "spmi_hardware_fault_fail_closed"
    if data.get("stalled"):
        return "rotor_blocked_cut_power_run_off_to_reset"
    if data.get("degraded"):
        return "low_rpm_at_high_duty_inspect_intake_dust"
    if data.get("thrash_suppressed", 0) > 0:
        return "healthy_toggle_thrash_guarded"
    return "healthy"


def expected_efficiency_grade(data: dict[str, Any]) -> str:
    """Exact 1:1 Python mirror of C `rw_fan_efficiency_grade()` in `rw_fan_core.h` (Wave 24-25)."""
    if not data.get("valid") or not data.get("ready"):
        return "UNAVAILABLE"
    if data.get("broken"):
        return "FAULT"
    if data.get("stalled"):
        return "STALLED"
    duty = int(data.get("duty", 0) or 0)
    if duty <= 0 or not data.get("running"):
        return "IDLE"
    rpm = int(data.get("rpm", 0) or 0)
    if rpm == 0:
        return "ZERO_RPM"
    x10 = ((rpm * 10) + (duty // 2)) // duty
    if data.get("degraded") or (duty >= 70 and x10 < 1500):
        return "DEGRADED"
    if x10 >= 1900:
        return "OPTIMAL"
    return "NOMINAL"


def parse_efficiency_text(eff_text: str) -> dict[str, Any]:
    """Parse single-line `rw-fanctl efficiency` output into normalized key/value pairs (Wave 25)."""
    out: dict[str, Any] = {"has_grade": False}
    clean = _strip_hot_run_trailer(_sanitize_serial_bytes(eff_text))
    for raw_line in clean.splitlines():
        line = raw_line.strip()
        if not line.startswith("grade=") or "rpm_per_pct=" not in line:
            continue
        out["has_grade"] = True
        for tok in line.split():
            if "=" not in tok:
                continue
            k, v = tok.split("=", 1)
            if k == "duty":
                v = v.rstrip("%")
            out[k] = v
        break
    return out


def extract_efficiency_from_stream(text: str) -> str | None:
    """Extract optional `rw-fanctl efficiency` line from a combined stdin/COM7 stream (Wave 25)."""
    clean = _strip_hot_run_trailer(_sanitize_serial_bytes(text))
    for raw_line in clean.splitlines():
        s = raw_line.strip()
        if s.startswith("grade=") and "rpm_per_pct=" in s:
            return s
    return None


def parse_diag_text(diag_text: str) -> dict[str, Any]:
    """Parse `rw-fanctl diag` multi-line output into normalized fields for cross-check."""
    out: dict[str, Any] = {"has_header": False}
    for raw_line in diag_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line == "NX789J Cooling Fan Diagnostics":
            out["has_header"] = True
            continue
        if line.startswith("status="):
            for tok in line.split():
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    out[k] = v
        elif line.startswith("pwm:"):
            for tok in line[4:].split():
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    out[f"pwm_{k}"] = v.rstrip("%")
        elif line.startswith("tach:"):
            for tok in line[5:].split():
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    out[f"tach_{k}"] = v
        elif line.startswith("thermal:"):
            for tok in line[8:].split():
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    out[f"thermal_{k}"] = v
        elif line.startswith("wear:"):
            for tok in line[5:].split():
                if "=" in tok:
                    k, v = tok.split("=", 1)
                    out[f"wear_{k}"] = v
        elif line.startswith("advice="):
            out["advice"] = line.split("=", 1)[1].strip()
    return out


def extract_json_and_diag_from_stream(text: str) -> tuple[str, str | None, str | None]:
    """Split combined stdin capture into (json_line, optional_diag_text, optional_raw_stats)."""
    clean = _strip_hot_run_trailer(_sanitize_serial_bytes(text))
    lines = clean.splitlines()
    json_line: str | None = None
    diag_lines: list[str] = []
    raw_stats: str | None = None
    in_diag = False

    for line in lines:
        s = line.strip()
        if not s:
            if in_diag:
                in_diag = False
            continue
        if json_line is None and s.startswith("{") and s.endswith("}"):
            json_line = s
            continue
        if s == "NX789J Cooling Fan Diagnostics":
            in_diag = True
            diag_lines = [s]
            continue
        if in_diag:
            diag_lines.append(s)
            if s.startswith("advice="):
                in_diag = False
            continue
        m_sc = HOT_SYSCTL_PREFIX_RE.match(s)
        cand = m_sc.group(2).strip() if (m_sc and m_sc.group(1) == "0") else s
        if raw_stats is None and "ready=" in cand and "broken=" in cand and "duty=" in cand and "rpm=" in cand:
            raw_stats = cand

    if json_line is None:
        if raw_stats is not None:
            json_line = json.dumps(parse_raw_stats_to_telemetry(raw_stats), separators=(",", ":"))
        else:
            raise ValueError("No JSON object line or raw hw.nx789j_fan_stats line found in input stream")
    diag_text = "\n".join(diag_lines) if diag_lines else None
    return json_line, diag_text, raw_stats


def verify_telemetry(
    json_text: str,
    diag_text: str | None = None,
    raw_stats: str | None = None,
    expect_profile: str = "any",
    efficiency_text: str | None = None,
) -> dict[str, Any]:
    """Validate fan telemetry JSON (+ optional diag & raw stats) and return structured verdict."""
    checks: list[dict[str, Any]] = []

    def add_check(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    try:
        data = json.loads(json_text)
    except Exception as exc:
        add_check("json_parse", False, f"Invalid RFC 8259 JSON: {exc}")
        return _finalize_verdict(expect_profile, checks, None)

    if not isinstance(data, dict):
        add_check("json_object", False, f"Expected JSON object, got {type(data).__name__}")
        return _finalize_verdict(expect_profile, checks, None)

    add_check("json_parse", True, "RFC 8259 object decoded")
    add_check("schema_version", data.get("schema") == TELEM_SCHEMA, f"schema={data.get('schema')!r}")
    add_check("valid_flag", isinstance(data.get("valid"), bool) and data.get("valid") is True,
              f"valid={data.get('valid')!r}")

    if data.get("valid") is not True:
        return _finalize_verdict(expect_profile, checks, data)

    # 1. Strict types & physical ranges
    bad_bools = [k for k in BOOL_KEYS if not isinstance(data.get(k), bool)]
    add_check("bool_fields_strict", len(bad_bools) == 0,
              "all 9 bool fields strict" if not bad_bools else f"bad bools: {bad_bools}")

    bad_ints = [k for k in INT_KEYS if not _is_strict_int(data.get(k))]
    add_check("int_fields_strict", len(bad_ints) == 0,
              "all 13 int fields strict" if not bad_ints else f"bad ints: {bad_ints}")

    bad_nullables = [
        k for k in NULLABLE_INT_KEYS
        if data.get(k) is not None and not _is_strict_int(data.get(k))
    ]
    add_check("nullable_int_fields_strict", len(bad_nullables) == 0,
              "all 3 nullable ints valid" if not bad_nullables else f"bad nullables: {bad_nullables}")

    status = data.get("status")
    mode = data.get("mode")
    advice = data.get("advice")
    add_check("enum_status", status in VALID_STATUSES, f"status={status!r}")
    add_check("enum_mode", mode in VALID_MODES, f"mode={mode!r}")

    if bad_bools or bad_ints or bad_nullables:
        return _finalize_verdict(expect_profile, checks, data)

    range_errs: list[str] = []
    for k in ("duty", "want_duty", "target_duty", "auto_duty"):
        if not (0 <= data[k] <= 100):
            range_errs.append(f"{k}={data[k]}")
    if not (0 <= data["auto_mode"] <= 2):
        range_errs.append(f"auto_mode={data['auto_mode']}")
    if not (0 <= data["rpm"] <= 60000):
        range_errs.append(f"rpm={data['rpm']}")
    for k in ("starts", "stops", "spin_min", "stall_kicks", "stall_recov", "thrash_suppressed", "spmi_errors"):
        if data[k] < 0:
            range_errs.append(f"{k}={data[k]}")
    if data["soc_dc"] is not None and not (-200 < data["soc_dc"] <= 1300):
        range_errs.append(f"soc_dc={data['soc_dc']}")
    if data["batt_dc"] is not None and not (-2000 < data["batt_dc"] <= 1200):
        range_errs.append(f"batt_dc={data['batt_dc']}")
    if data["batt_soc"] is not None and not (0 <= data["batt_soc"] <= 100):
        range_errs.append(f"batt_soc={data['batt_soc']}")
    add_check("physical_ranges", len(range_errs) == 0,
              "all ranges within bounds" if not range_errs else ", ".join(range_errs))

    # 2. Core health & state-machine invariants
    if not data["ready"]:
        exp_status = "UNAVAILABLE"
    elif data["broken"]:
        exp_status = "FAULT"
    elif data["stalled"]:
        exp_status = "STALLED"
    elif data["degraded"]:
        exp_status = "DEGRADED"
    else:
        exp_status = "OK"
    add_check("status_matches_flags", status == exp_status, f"got={status} expected={exp_status}")
    exp_adv = expected_advice(data)
    add_check("advice_matches_state", advice == exp_adv, f"got={advice} expected={exp_adv}")

    add_check("v54_dark_pause_removed", data["dark_pause"] is False, f"dark_pause={data['dark_pause']}")
    add_check("wear_starts_ge_stops", data["starts"] >= data["stops"],
              f"starts={data['starts']} stops={data['stops']}")

    # Wave-24 optional zero-breaking rpm_per_pct parity check (legacy 30-field payloads without rpm_per_pct remain 100% PASS)
    if "rpm_per_pct" in data:
        rpp = data["rpm_per_pct"]
        exp_rpp = (((data["rpm"] * 10) + (data["duty"] // 2)) // data["duty"]) / 10.0 if (data["ready"] and data["duty"] > 0) else None
        if exp_rpp is None:
            rpp_ok = rpp is None
        else:
            rpp_ok = isinstance(rpp, (int, float)) and (not isinstance(rpp, bool)) and abs(float(rpp) - exp_rpp) <= 0.11
        add_check("rpm_per_pct_parity", rpp_ok, f"got={rpp!r} expected={exp_rpp!r}")

    # Fault fail-closed invariant
    if data["broken"]:
        fault_ok = (not data["running"]) and data["duty"] == 0 and (not data["ramping"])
        add_check("fault_fail_closed", fault_ok,
                  f"running={data['running']} duty={data['duty']} ramping={data['ramping']}")

    # Wave-7 stall fail-closed invariant
    if data["stalled"]:
        stall_ok = (
            (not data["running"])
            and data["duty"] == 0
            and data["want_duty"] == 0
            and (not data["ramping"])
            and data["stall_kicks"] >= 2
        )
        add_check("wave7_stall_fail_closed", stall_ok,
                  f"running={data['running']} duty={data['duty']} want={data['want_duty']} kicks={data['stall_kicks']}")

    # Wave-9 low-battery gentle cap invariant
    if data["low_batt_cap"]:
        soc_dc = data["soc_dc"]
        batt_dc = data["batt_dc"]
        emergency = (soc_dc is not None and soc_dc >= 860) or (batt_dc is not None and batt_dc >= 440)
        cap_ok = (
            (not data["fast_charging"])
            and data["auto_mode"] in (1, 2)
            and data["target_duty"] == 0
            and (data["batt_soc"] is None or data["batt_soc"] <= 17)
            and (emergency or (data["auto_duty"] <= 65 and data["want_duty"] <= 65))
        )
        add_check("wave9_low_batt_cap", cap_ok,
                  f"batt_soc={data['batt_soc']} chgr={data['fast_charging']} auto_duty={data['auto_duty']} want={data['want_duty']} emergency={emergency}")

    # 3. Optional dual-source cross-check against `rw-fanctl diag`
    if diag_text is not None:
        d = parse_diag_text(diag_text)
        mismatches: list[str] = []
        if not d.get("has_header"):
            mismatches.append("missing_header")
        expected_diag_pairs = {
            "status": str(data["status"]),
            "mode": str(data["mode"]),
            "ready": "1" if data["ready"] else "0",
            "broken": "1" if data["broken"] else "0",
            "stalled": "1" if data["stalled"] else "0",
            "degraded": "1" if data["degraded"] else "0",
            "low_batt_cap": "1" if data["low_batt_cap"] else "0",
            "pwm_active": str(data["duty"]),
            "pwm_want": str(data["want_duty"]),
            "pwm_target": str(data["target_duty"]),
            "pwm_auto": str(data["auto_mode"]),
            "pwm_auto_duty": str(data["auto_duty"]),
            "tach_rpm": str(data["rpm"]),
            "wear_starts": str(data["starts"]),
            "wear_stops": str(data["stops"]),
            "wear_spin_min": str(data["spin_min"]),
            "wear_kicks": str(data["stall_kicks"]),
            "wear_recov": str(data["stall_recov"]),
            "wear_thrash": str(data["thrash_suppressed"]),
            "wear_spmi_err": str(data["spmi_errors"]),
            "advice": str(data["advice"]),
        }
        for k, exp_v in expected_diag_pairs.items():
            got_v = d.get(k)
            if got_v != exp_v:
                mismatches.append(f"{k}:{got_v}!={exp_v}")
        add_check("diag_json_parity", len(mismatches) == 0,
                  "21/21 diag fields match JSON" if not mismatches else "; ".join(mismatches[:8]))

    # 3b. Optional 3-source cross-check against `rw-fanctl efficiency` (Wave 25, gracefully skipped if absent)
    if efficiency_text is not None:
        ef = parse_efficiency_text(efficiency_text)
        ef_mis: list[str] = []
        if not ef.get("has_grade"):
            ef_mis.append("missing_efficiency_line")
        exp_rpp_val = (
            (((data["rpm"] * 10) + (data["duty"] // 2)) // data["duty"]) / 10.0
            if (data["ready"] and data["duty"] > 0)
            else None
        )
        exp_eff_pairs = {
            "grade": expected_efficiency_grade(data),
            "status": str(data["status"]),
            "mode": str(data["mode"]),
            "duty": str(data["duty"]),
            "rpm": str(data["rpm"]),
            "rpm_per_pct": "n/a" if exp_rpp_val is None else f"{exp_rpp_val:.1f}",
            "spin_min": str(data["spin_min"]),
            "advice": str(data["advice"]),
        }
        for k, exp_v in exp_eff_pairs.items():
            got_v = ef.get(k)
            if got_v != exp_v:
                ef_mis.append(f"{k}:{got_v}!={exp_v}")
        add_check(
            "efficiency_json_parity",
            len(ef_mis) == 0,
            "8/8 efficiency fields match JSON" if not ef_mis else "; ".join(ef_mis[:8]),
        )

    # 4. Profile-specific assertions
    if expect_profile in ("boot-idle", "v58-wave6-live", "v58-wave7-live", "v58-wave8-live"):
        boot_ok = (
            status == "OK"
            and mode == "off"
            and (not data["running"])
            and data["duty"] == 0
            and data["want_duty"] == 0
            and data["target_duty"] == 0
            and data["auto_mode"] == 0
            and data["rpm"] == 0
            and data["starts"] == 0
            and data["stops"] == 0
            and data["spmi_errors"] == 0
        )
        add_check("profile_boot_idle_zero_write", boot_ok,
                  f"mode={mode} duty={data['duty']} starts={data['starts']} stops={data['stops']} spmi_err={data['spmi_errors']}")
        if raw_stats is not None:
            gpio_low = "g210=0/0" in raw_stats and "broken=0" in raw_stats and "stall=0" in raw_stats
            add_check("boot_idle_tlmm_g210_low", gpio_low, "g210=0/0 verified" if gpio_low else raw_stats[:120])
        if expect_profile in ("v58-wave6-live", "v58-wave7-live", "v58-wave8-live"):
            live_ok = (
                data["soc_dc"] is not None
                and data["batt_dc"] is not None
                and data["batt_soc"] is not None
                and (300 <= data["soc_dc"] <= 900)
                and (250 <= data["batt_dc"] <= 500)
                and (1 <= data["batt_soc"] <= 100)
                and (not data["low_batt_cap"])
            )
            chk_name = f"profile_{expect_profile.replace('-', '_')}_sensors"
            add_check(
                chk_name,
                live_ok,
                f"soc_dc={data['soc_dc']} batt_dc={data['batt_dc']} batt_soc={data['batt_soc']} low_batt_cap={data['low_batt_cap']}",
            )
    elif expect_profile == "auto-running":
        ok = status == "OK" and mode in ("auto", "quiet") and data["running"] and data["duty"] > 0
        add_check("profile_auto_running", ok, f"status={status} mode={mode} running={data['running']} duty={data['duty']}")
    elif expect_profile == "low-batt-cap":
        ok = data["low_batt_cap"] is True and data["auto_duty"] <= 65 and (not data["fast_charging"])
        add_check("profile_low_batt_cap", ok, f"low_batt_cap={data['low_batt_cap']} auto_duty={data['auto_duty']} batt_soc={data['batt_soc']}")
    elif expect_profile == "stalled":
        ok = status == "STALLED" and data["stalled"] and (not data["running"]) and data["duty"] == 0
        add_check("profile_stalled", ok, f"status={status} stalled={data['stalled']} duty={data['duty']}")
    elif expect_profile == "degraded":
        ok = status == "DEGRADED" and data["degraded"] and (not data["stalled"]) and (not data["broken"])
        add_check("profile_degraded", ok, f"status={status} degraded={data['degraded']} rpm={data['rpm']}")
    elif expect_profile == "thrash-guarded":
        ok = status == "OK" and data["thrash_suppressed"] > 0 and advice == "healthy_toggle_thrash_guarded"
        add_check("profile_thrash_guarded", ok, f"thrash={data['thrash_suppressed']} advice={advice}")
    elif expect_profile == "fault":
        ok = status == "FAULT" and data["broken"] and (not data["running"]) and data["duty"] == 0
        add_check("profile_fault", ok, f"status={status} broken={data['broken']} duty={data['duty']}")

    return _finalize_verdict(expect_profile, checks, data)


def _finalize_verdict(
    profile: str,
    checks: list[dict[str, Any]],
    telemetry: dict[str, Any] | None,
) -> dict[str, Any]:
    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    return {
        "schema": VERIFY_SCHEMA,
        "verdict": "PASS" if failed == 0 and passed > 0 else "FAIL",
        "readonly": True,
        "profile": profile,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "telemetry": telemetry,
    }


MONOTONIC_SERIES_KEYS = (
    "starts",
    "stops",
    "spin_min",
    "stall_kicks",
    "stall_recov",
    "thrash_suppressed",
    "spmi_errors",
)


def parse_series_stream(text: str) -> list[str]:
    """Parse NDJSON lines or a JSON array of telemetry objects into raw JSON strings."""
    stripped = _strip_hot_run_trailer(_sanitize_serial_bytes(text)).strip()
    if not stripped:
        return []
    if stripped.startswith("["):
        arr = json.loads(stripped)
        if not isinstance(arr, list):
            raise ValueError("Series JSON input must be a list or NDJSON stream")
        return [json.dumps(item, separators=(",", ":")) for item in arr]
    lines: list[str] = []
    for raw in stripped.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("{") and s.endswith("}"):
            lines.append(s)
        else:
            raise ValueError(f"Unexpected non-JSON line in series stream: {s[:80]!r}")
    return lines


def verify_series(
    json_lines: list[str],
    sample_interval_ms: int = 500,
    assume_unplugged: bool = False,
) -> dict[str, Any]:
    """Validate multi-sample time-series telemetry invariants (Wave 11)."""
    checks: list[dict[str, Any]] = []

    def add_check(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    add_check("series_min_samples", len(json_lines) >= 2, f"samples={len(json_lines)}")
    if len(json_lines) < 2:
        return {
            "schema": SERIES_SCHEMA,
            "verdict": "FAIL",
            "readonly": True,
            "mode": "series",
            "sample_count": len(json_lines),
            "checks_passed": sum(1 for c in checks if c["ok"]),
            "checks_failed": sum(1 for c in checks if not c["ok"]),
            "checks": checks,
        }

    parsed: list[dict[str, Any]] = []
    bad_samples: list[str] = []
    for idx, jline in enumerate(json_lines):
        res = verify_telemetry(jline, None, None, expect_profile="any")
        if res["verdict"] != "PASS" or not isinstance(res.get("telemetry"), dict):
            failed_names = [c["name"] for c in res.get("checks", []) if not c["ok"]]
            bad_samples.append(f"#{idx}:{failed_names}")
        else:
            parsed.append(res["telemetry"])
    add_check(
        "series_per_sample_valid",
        len(bad_samples) == 0,
        f"{len(parsed)}/{len(json_lines)} samples valid" if not bad_samples else "; ".join(bad_samples[:5]),
    )
    if bad_samples:
        return {
            "schema": SERIES_SCHEMA,
            "verdict": "FAIL",
            "readonly": True,
            "mode": "series",
            "sample_count": len(json_lines),
            "checks_passed": sum(1 for c in checks if c["ok"]),
            "checks_failed": sum(1 for c in checks if not c["ok"]),
            "checks": checks,
        }

    ticks = max(1, (sample_interval_ms + 499) // 500)
    mono_errs: list[str] = []
    slew_errs: list[str] = []
    hyst_errs: list[str] = []
    stall_errs: list[str] = []
    max_up_seen = 0
    max_dn_seen = 0

    for i in range(1, len(parsed)):
        prev = parsed[i - 1]
        cur = parsed[i]

        # 1. Monotonic lifetime counters (never regress within a boot session)
        for k in MONOTONIC_SERIES_KEYS:
            if cur[k] < prev[k]:
                mono_errs.append(f"t{i}.{k}:{prev[k]}->{cur[k]}")

        # 2. Mode-aware Wave-11 duty slew bounds on running-to-running transitions
        prev_d = prev["duty"]
        cur_d = cur["duty"]
        if prev_d > 0 and cur_d > 0 and not cur["broken"] and not cur["stalled"]:
            emg = (
                (cur["soc_dc"] is not None and cur["soc_dc"] >= 860)
                or (cur["batt_dc"] is not None and cur["batt_dc"] >= 440)
            )
            if cur["target_duty"] > 0:
                lim_up, lim_dn = 10 * ticks, 8 * ticks
            elif cur["auto_mode"] == 1:
                lim_up, lim_dn = 5 * ticks, 4 * ticks
            else:
                lim_up, lim_dn = 12 * ticks, 6 * ticks
            if emg:
                lim_up = 20 * ticks
            delta = cur_d - prev_d
            if delta > max_up_seen:
                max_up_seen = delta
            if -delta > max_dn_seen:
                max_dn_seen = -delta
            if delta > lim_up or -delta > lim_dn:
                slew_errs.append(
                    f"t{i}:duty {prev_d}->{cur_d} (d={delta:+d}, lim=+{lim_up}/-{lim_dn}, mode={cur['mode']})"
                )

        # 3. Low-battery 15%..18% hysteresis consistency in auto modes
        if (
            prev["auto_mode"] in (1, 2)
            and cur["auto_mode"] in (1, 2)
            and not prev["fast_charging"]
            and not cur["fast_charging"]
            and cur["batt_soc"] is not None
        ):
            soc = cur["batt_soc"]
            prev_soc = prev["batt_soc"]
            if prev["low_batt_cap"] and not cur["low_batt_cap"] and soc <= 17:
                if assume_unplugged or (prev_soc is not None and soc <= prev_soc):
                    hyst_errs.append(f"t{i}:low_batt_cap dropped at soc={soc}% (<18% hysteresis)")
            if assume_unplugged and not prev["low_batt_cap"] and cur["low_batt_cap"] and soc > 15:
                hyst_errs.append(f"t{i}:low_batt_cap engaged prematurely at soc={soc}% (>15%)")

        # 4. Stall latch integrity (cannot silently clear without OFF or restart)
        if prev["stalled"] and not cur["stalled"]:
            if cur["mode"] != "off" and cur["starts"] == prev["starts"]:
                stall_errs.append(f"t{i}:stalled cleared without OFF/restart (mode={cur['mode']})")

    # 5. Wave-15 thermal-efficiency slope anomaly detection:
    #    Flag >=3 consecutive high-duty (>=90%) samples with sub-nominal RPM (0 < rpm < duty*150)
    #    accompanied by monotonic non-cooling temperature rise (SoC >= +4.0C or Batt >= +2.0C).
    #    False-positive immune when RPM >= duty*150 (healthy full-speed cooling) or temp stabilizes/drops.
    eff_errs: list[str] = []
    max_low_eff_streak = 0
    eff_streak: list[int] = []

    def _eval_eff_streak(indices: list[int]) -> None:
        if len(indices) < 3:
            return
        soc_seq = [parsed[idx]["soc_dc"] for idx in indices if parsed[idx]["soc_dc"] is not None]
        batt_seq = [parsed[idx]["batt_dc"] for idx in indices if parsed[idx]["batt_dc"] is not None]
        soc_d = (soc_seq[-1] - soc_seq[0]) if len(soc_seq) >= 3 else 0
        batt_d = (batt_seq[-1] - batt_seq[0]) if len(batt_seq) >= 3 else 0
        soc_climb = (
            len(soc_seq) >= 3
            and soc_d >= 40
            and all(soc_seq[j] >= soc_seq[j - 1] for j in range(1, len(soc_seq)))
        )
        batt_climb = (
            len(batt_seq) >= 3
            and batt_d >= 20
            and all(batt_seq[j] >= batt_seq[j - 1] for j in range(1, len(batt_seq)))
        )
        if soc_climb or batt_climb:
            s0 = parsed[indices[0]]
            s1 = parsed[indices[-1]]
            eff_errs.append(
                f"t{indices[0]}..t{indices[-1]}:high-duty({s0['duty']}..{s1['duty']}%) "
                f"low-RPM({s0['rpm']}..{s1['rpm']}) thermal runaway "
                f"(soc_delta_dc={soc_d:+d}, batt_delta_dc={batt_d:+d})"
            )

    for idx, s in enumerate(parsed):
        is_low_eff = (
            (not s["broken"])
            and (not s["stalled"])
            and s["duty"] >= 90
            and 0 < s["rpm"] < (s["duty"] * 150)
        )
        if is_low_eff:
            eff_streak.append(idx)
            if len(eff_streak) > max_low_eff_streak:
                max_low_eff_streak = len(eff_streak)
        else:
            _eval_eff_streak(eff_streak)
            eff_streak = []
    _eval_eff_streak(eff_streak)

    soc_all = [s["soc_dc"] for s in parsed if s["soc_dc"] is not None]
    batt_all = [s["batt_dc"] for s in parsed if s["batt_dc"] is not None]
    soc_delta_dc = (soc_all[-1] - soc_all[0]) if len(soc_all) >= 2 else None
    batt_delta_dc = (batt_all[-1] - batt_all[0]) if len(batt_all) >= 2 else None

    add_check(
        "series_monotonic_counters",
        len(mono_errs) == 0,
        f"7 lifetime counters monotonic across {len(parsed)} samples" if not mono_errs else "; ".join(mono_errs[:6]),
    )
    add_check(
        "series_duty_slew_bound",
        len(slew_errs) == 0,
        f"slew bounded (max +{max_up_seen}%/-{max_dn_seen}%, ticks={ticks})" if not slew_errs else "; ".join(slew_errs[:6]),
    )
    add_check(
        "series_low_batt_hysteresis",
        len(hyst_errs) == 0,
        "15%..18% hysteresis consistent" if not hyst_errs else "; ".join(hyst_errs[:6]),
    )
    add_check(
        "series_stall_latch_integrity",
        len(stall_errs) == 0,
        "stall latch transitions valid" if not stall_errs else "; ".join(stall_errs[:6]),
    )
    add_check(
        "series_thermal_efficiency",
        len(eff_errs) == 0,
        (
            f"thermal efficiency nominal (high_duty_low_rpm_streak={max_low_eff_streak}, "
            f"soc_delta_dc={soc_delta_dc}, batt_delta_dc={batt_delta_dc})"
        )
        if not eff_errs
        else "; ".join(eff_errs[:4]),
    )

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    transitions = sum(1 for i in range(1, len(parsed)) if parsed[i]["status"] != parsed[i - 1]["status"])
    return {
        "schema": SERIES_SCHEMA,
        "verdict": "PASS" if failed == 0 and passed > 0 else "FAIL",
        "readonly": True,
        "mode": "series",
        "sample_count": len(parsed),
        "sample_interval_ms": sample_interval_ms,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "summary": {
            "duty_min": min(s["duty"] for s in parsed),
            "duty_max": max(s["duty"] for s in parsed),
            "rpm_min": min(s["rpm"] for s in parsed),
            "rpm_max": max(s["rpm"] for s in parsed),
            "max_up_delta": max_up_seen,
            "max_down_delta": max_dn_seen,
            "status_transitions": transitions,
            "final_status": parsed[-1]["status"],
            "final_spin_min": parsed[-1]["spin_min"],
            "soc_delta_dc": soc_delta_dc,
            "batt_delta_dc": batt_delta_dc,
            "high_duty_low_rpm_streak": max_low_eff_streak,
        },
    }


def _make_series_fixtures() -> tuple[dict[str, tuple[list[str], bool]], list[tuple[str, list[str], bool]]]:
    """Build deterministic Wave-11..15 positive & negative time-series fixtures."""
    base_obj = json.loads(_make_fixture("boot-idle")[0])

    def mk(**kw: Any) -> str:
        d = dict(base_obj)
        d.update(kw)
        if "rpm_per_pct" not in kw:
            d["rpm_per_pct"] = (
                (((d["rpm"] * 10) + (d["duty"] // 2)) // d["duty"]) / 10.0
                if (d.get("ready") and d.get("duty", 0) > 0)
                else None
            )
        return json.dumps(d, separators=(",", ":"))

    # Positive 1: Quiet Auto (+5%/-4%) cold start -> climb -> gentle cooldown -> stop
    s_quiet = [
        mk(mode="quiet", auto_mode=1, auto_duty=55, want_duty=55, duty=0, running=False, starts=0, stops=0),
        mk(mode="quiet", auto_mode=1, auto_duty=55, want_duty=55, duty=35, running=True, ramping=True, rpm=7200, starts=1, stops=0),
        mk(mode="quiet", auto_mode=1, auto_duty=55, want_duty=55, duty=40, running=True, ramping=True, rpm=8400, starts=1, stops=0),
        mk(mode="quiet", auto_mode=1, auto_duty=55, want_duty=55, duty=45, running=True, ramping=True, rpm=9600, starts=1, stops=0),
        mk(mode="quiet", auto_mode=1, auto_duty=55, want_duty=55, duty=50, running=True, ramping=True, rpm=10800, starts=1, stops=0),
        mk(mode="quiet", auto_mode=1, auto_duty=55, want_duty=55, duty=55, running=True, ramping=False, rpm=12000, starts=1, stops=0, spin_min=1),
        mk(mode="quiet", auto_mode=1, auto_duty=0, want_duty=0, duty=51, running=True, ramping=True, rpm=11000, starts=1, stops=0, spin_min=1),
        mk(mode="quiet", auto_mode=1, auto_duty=0, want_duty=0, duty=47, running=True, ramping=True, rpm=10100, starts=1, stops=0, spin_min=1),
        mk(mode="quiet", auto_mode=1, auto_duty=0, want_duty=0, duty=43, running=True, ramping=True, rpm=9100, starts=1, stops=0, spin_min=2),
        mk(mode="quiet", auto_mode=1, auto_duty=0, want_duty=0, duty=39, running=True, ramping=True, rpm=8200, starts=1, stops=0, spin_min=2),
        mk(mode="quiet", auto_mode=1, auto_duty=0, want_duty=0, duty=35, running=True, ramping=True, rpm=7300, starts=1, stops=0, spin_min=2),
        mk(mode="quiet", auto_mode=1, auto_duty=0, want_duty=0, duty=0, running=False, ramping=False, rpm=0, starts=1, stops=1, spin_min=2),
    ]

    # Positive 2: Low-battery 15%..18% hysteresis hold + clean release at 18%
    s_lowbatt = [
        mk(mode="auto", auto_mode=2, auto_duty=80, want_duty=80, duty=75, running=True, ramping=True, rpm=15800, batt_soc=17, low_batt_cap=False, starts=2, stops=1, spin_min=5),
        mk(mode="auto", auto_mode=2, auto_duty=65, want_duty=65, duty=69, running=True, ramping=True, rpm=14600, batt_soc=15, low_batt_cap=True, starts=2, stops=1, spin_min=5),
        mk(mode="auto", auto_mode=2, auto_duty=65, want_duty=65, duty=65, running=True, ramping=False, rpm=14100, batt_soc=16, low_batt_cap=True, starts=2, stops=1, spin_min=6),
        mk(mode="auto", auto_mode=2, auto_duty=65, want_duty=65, duty=65, running=True, ramping=False, rpm=14100, batt_soc=17, low_batt_cap=True, starts=2, stops=1, spin_min=6),
        mk(mode="auto", auto_mode=2, auto_duty=80, want_duty=80, duty=73, running=True, ramping=True, rpm=15400, batt_soc=18, low_batt_cap=False, starts=2, stops=1, spin_min=7),
    ]

    # Positive 3: Smart Auto high-load +12% surge + stall fail-closed -> explicit OFF reset
    s_smart_stall = [
        mk(mode="auto", auto_mode=2, auto_duty=100, want_duty=100, duty=35, running=True, ramping=True, rpm=7400, starts=3, stops=2, spin_min=10),
        mk(mode="auto", auto_mode=2, auto_duty=100, want_duty=100, duty=47, running=True, ramping=True, rpm=10000, starts=3, stops=2, spin_min=10),
        mk(mode="auto", auto_mode=2, auto_duty=100, want_duty=100, duty=59, running=True, ramping=True, rpm=12600, starts=3, stops=2, spin_min=10),
        mk(mode="auto", auto_mode=2, auto_duty=100, want_duty=100, duty=71, running=True, ramping=True, rpm=15200, starts=3, stops=2, spin_min=11),
        mk(status="STALLED", advice="rotor_blocked_cut_power_run_off_to_reset", mode="auto", auto_mode=2, auto_duty=100, want_duty=0, duty=0, running=False, ramping=False, rpm=0, stalled=True, stall_kicks=2, starts=3, stops=3, spin_min=11),
        mk(status="OK", advice="healthy", mode="off", auto_mode=0, auto_duty=0, want_duty=0, duty=0, running=False, ramping=False, rpm=0, stalled=False, stall_kicks=2, starts=3, stops=3, spin_min=11),
    ]

    # Positive 4 (Wave 15): High-duty healthy full-speed cooling (RPM >= duty*150, temps stabilize/drop)
    s_highload_cool = [
        mk(mode="auto", auto_mode=2, auto_duty=100, want_duty=100, duty=95, running=True, ramping=True, rpm=21000, soc_dc=760, batt_dc=410, starts=5, stops=4, spin_min=20),
        mk(mode="auto", auto_mode=2, auto_duty=100, want_duty=100, duty=100, running=True, ramping=False, rpm=22100, soc_dc=770, batt_dc=412, starts=5, stops=4, spin_min=20),
        mk(mode="auto", auto_mode=2, auto_duty=100, want_duty=100, duty=100, running=True, ramping=False, rpm=22200, soc_dc=765, batt_dc=408, starts=5, stops=4, spin_min=21),
        mk(mode="auto", auto_mode=2, auto_duty=100, want_duty=100, duty=100, running=True, ramping=False, rpm=22150, soc_dc=750, batt_dc=402, starts=5, stops=4, spin_min=21),
    ]

    pos = {
        "series_quiet_ramp_and_cooldown": (s_quiet, False),
        "series_low_batt_hysteresis": (s_lowbatt, True),
        "series_smart_highload_and_stall": (s_smart_stall, False),
        "series_highload_healthy_cooling": (s_highload_cool, False),
    }

    # Negative tamper series (must FAIL cleanly!)
    neg_wear = [
        mk(mode="auto", auto_mode=2, auto_duty=60, want_duty=60, duty=60, running=True, rpm=13000, starts=4, stops=3, spin_min=10),
        mk(mode="auto", auto_mode=2, auto_duty=60, want_duty=60, duty=60, running=True, rpm=13000, starts=4, stops=3, spin_min=9),
    ]
    neg_slew = [
        mk(mode="quiet", auto_mode=1, auto_duty=80, want_duty=80, duty=45, running=True, ramping=True, rpm=9600, starts=1, stops=0),
        mk(mode="quiet", auto_mode=1, auto_duty=80, want_duty=80, duty=80, running=True, ramping=False, rpm=17000, starts=1, stops=0),
    ]
    neg_hyst = [
        mk(mode="auto", auto_mode=2, auto_duty=65, want_duty=65, duty=65, running=True, rpm=14000, batt_soc=15, low_batt_cap=True, starts=2, stops=1),
        mk(mode="auto", auto_mode=2, auto_duty=80, want_duty=80, duty=73, running=True, ramping=True, rpm=15500, batt_soc=16, low_batt_cap=False, starts=2, stops=1),
    ]
    neg_thermal_runaway = [
        mk(mode="auto", auto_mode=2, auto_duty=100, want_duty=100, duty=95, running=True, ramping=True, rpm=9600, soc_dc=720, batt_dc=400, starts=6, stops=5, spin_min=25),
        mk(mode="auto", auto_mode=2, auto_duty=100, want_duty=100, duty=100, running=True, ramping=False, rpm=9400, soc_dc=740, batt_dc=408, starts=6, stops=5, spin_min=25),
        mk(mode="auto", auto_mode=2, auto_duty=100, want_duty=100, duty=100, running=True, ramping=False, rpm=9300, soc_dc=765, batt_dc=416, starts=6, stops=5, spin_min=26),
        mk(mode="auto", auto_mode=2, auto_duty=100, want_duty=100, duty=100, running=True, ramping=False, rpm=9200, soc_dc=790, batt_dc=424, starts=6, stops=5, spin_min=26),
    ]
    neg = [
        ("tamper_series_wear_regression", neg_wear, False),
        ("tamper_series_slew_jump", neg_slew, False),
        ("tamper_series_lowbatt_chatter", neg_hyst, True),
        ("tamper_series_thermal_runaway_low_rpm", neg_thermal_runaway, False),
    ]
    return pos, neg


def run_offline_series_suite() -> dict[str, Any]:
    pos, neg = _make_series_fixtures()
    all_ok = True
    total_passed = 0
    total_failed = 0
    series_results: dict[str, Any] = {}
    for name, (lines, unp) in pos.items():
        r = verify_series(lines, sample_interval_ms=500, assume_unplugged=unp)
        series_results[name] = {
            "verdict": r["verdict"],
            "sample_count": r["sample_count"],
            "checks_passed": r["checks_passed"],
            "checks_failed": r["checks_failed"],
        }
        total_passed += r["checks_passed"]
        total_failed += r["checks_failed"]
        if r["verdict"] != "PASS":
            all_ok = False

    neg_results: dict[str, str] = {}
    for name, lines, unp in neg:
        r = verify_series(lines, sample_interval_ms=500, assume_unplugged=unp)
        caught = r["verdict"] == "FAIL"
        neg_results[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    total_samples = sum(v["sample_count"] for v in series_results.values())
    return {
        "schema": SERIES_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "mode": "offline-fixture-series",
        "sample_count": total_samples,
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "series": series_results,
        "negative_guards": neg_results,
    }


READY_LINE_RE = re.compile(
    r"rm-fan:\s+ready\s+\(OFF at boot,\s*0 hw writes;\s*pwm190=a(\d+)/o(\d+)\s+"
    r"lpg1eb=a(\d+)/o(\d+)/s0x([0-9a-fA-F]+).*?0x1ee hard-skipped\)"
)
SPMI_ERR_RE = re.compile(r"rm-fan:\s+PM8550@1\s+.*\b(status=0x|readback=0x)")


def verify_serial_log(log_text: str, expect_boot_silent: bool = False) -> dict[str, Any]:
    """Audit COM6 / kernel boot serial log for rm-fan zero-write & safety invariants (Wave 14-18)."""
    log_text = _sanitize_serial_bytes(log_text)
    checks: list[dict[str, Any]] = []

    def add_check(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    ready_match = None
    fail_closed_lines: list[str] = []
    stall_fail_lines: list[str] = []
    disabled_lines: list[str] = []
    spmi_err_lines: list[str] = []
    cc_fan_err_lines: list[str] = []
    starts_logged = 0
    stops_logged = 0
    kicks_logged = 0
    recov_logged = 0
    deg_logged = 0
    deg_cleared = 0
    orderly_shutdown = False
    rm_fan_line_count = 0

    for raw in log_text.splitlines():
        s = raw.strip()
        if not s:
            continue
        if "--- orderly restart" in s or "--- orderly poweroff" in s:
            orderly_shutdown = True
        if "[cc-fan]" in s and "failed" in s.lower():
            cc_fan_err_lines.append(s[:140])
        if "rm-fan:" not in s:
            continue
        rm_fan_line_count += 1
        m = READY_LINE_RE.search(s)
        if m:
            ready_match = m
        if "rm-fan: STALL FAIL-CLOSED" in s:
            stall_fail_lines.append(s[:140])
        elif "rm-fan: FAIL-CLOSED" in s:
            fail_closed_lines.append(s[:140])
        if "unavailable; disabled" in s or "invalid (" in s:
            disabled_lines.append(s[:140])
        if SPMI_ERR_RE.search(s):
            spmi_err_lines.append(s[:140])
        if "rm-fan: started duty=" in s:
            starts_logged += 1
        if "rm-fan: stopped (" in s:
            stops_logged += 1
        if "kick-retry " in s:
            kicks_logged += 1
        if "rm-fan: stall recovered" in s:
            recov_logged += 1
        if "rm-fan: low-RPM degradation detected" in s:
            deg_logged += 1
        if "rm-fan: RPM degradation cleared" in s:
            deg_cleared += 1

    add_check(
        "serial_ready_zero_write_banner",
        ready_match is not None,
        (
            f"pwm190=a{ready_match.group(1)}/o{ready_match.group(2)} "
            f"lpg1eb=a{ready_match.group(3)}/o{ready_match.group(4)} 0x1ee=hard-skipped"
        )
        if ready_match
        else "Missing canonical `rm-fan: ready (OFF at boot, 0 hw writes; ... 0x1ee hard-skipped)` banner",
    )
    if ready_match is not None:
        owners_ok = (ready_match.group(2) == "0" and ready_match.group(4) == "0")
        add_check(
            "serial_spmi_owner_apss",
            owners_ok,
            f"pwm190_owner={ready_match.group(2)} lpg1eb_owner={ready_match.group(4)}",
        )
    add_check(
        "serial_zero_hw_fail_closed",
        len(fail_closed_lines) == 0 and len(disabled_lines) == 0,
        "0 hardware FAIL-CLOSED / disabled events"
        if (not fail_closed_lines and not disabled_lines)
        else "; ".join((fail_closed_lines + disabled_lines)[:3]),
    )
    add_check(
        "serial_zero_stall_fail_closed",
        len(stall_fail_lines) == 0,
        "0 STALL FAIL-CLOSED events" if not stall_fail_lines else "; ".join(stall_fail_lines[:3]),
    )
    add_check(
        "serial_zero_spmi_errors",
        len(spmi_err_lines) == 0,
        "0 SPMI status/readback errors" if not spmi_err_lines else "; ".join(spmi_err_lines[:3]),
    )
    add_check(
        "serial_zero_cc_fan_errors",
        len(cc_fan_err_lines) == 0,
        "0 [cc-fan] userland errors" if not cc_fan_err_lines else "; ".join(cc_fan_err_lines[:3]),
    )
    if expect_boot_silent:
        add_check(
            "serial_boot_silent_zero_starts",
            starts_logged == 0,
            f"starts_logged={starts_logged}",
        )

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    return {
        "schema": SERIAL_SCHEMA,
        "verdict": "PASS" if failed == 0 and passed > 0 else "FAIL",
        "readonly": True,
        "mode": "serial-log",
        "expect_boot_silent": expect_boot_silent,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
        "serial_summary": {
            "rm_fan_lines": rm_fan_line_count,
            "ready_verified": ready_match is not None,
            "starts_logged": starts_logged,
            "stops_logged": stops_logged,
            "kick_retries_logged": kicks_logged,
            "stall_recoveries_logged": recov_logged,
            "degradation_events_logged": deg_logged,
            "degradation_cleared_logged": deg_cleared,
            "orderly_shutdown": orderly_shutdown,
        },
    }


def run_offline_serial_suite() -> dict[str, Any]:
    """Deterministic offline COM6 serial log audit suite (2 positive + 3 negative tamper)."""
    clean_ready = (
        "[    2.418] rm-fan: ready (OFF at boot, 0 hw writes; "
        "pwm190=a611/o0 lpg1eb=a616/o0/s0xb clk=1 div=1 m=0 max=511 period=40000ns; 0x1ee hard-skipped)\n"
    )
    pos_cases = {
        "serial_boot_silent": (
            clean_ready + "[   18.220] --- orderly restart requested by iOS ---\n",
            True,
        ),
        "serial_active_run_and_recover": (
            clean_ready
            + "[   42.100] rm-fan: started duty=35% (pwm=179/511 inv=1 period=40000ns c210=0x100 g210=1/1 starts=1)\n"
            + "[   48.200] rm-fan: 0-RPM stall at duty=50%; kick-retry 1/2\n"
            + "[   49.900] rm-fan: stall recovered rpm=18400 (kicks=1 recov=1)\n"
            + "[   90.000] rm-fan: stopped (stops=1)\n",
            False,
        ),
    }
    neg_cases = [
        (
            "tamper_serial_spmi_fail_closed",
            clean_ready + "[   44.000] rm-fan: FAIL-CLOSED (failed to program PWM/GPIO9): disabling fan permanently for this run\n",
            False,
        ),
        (
            "tamper_serial_stall_fail_closed",
            clean_ready + "[   55.000] rm-fan: STALL FAIL-CLOSED (kicks=2 trips=1): cutting power; set OFF to reset\n",
            False,
        ),
        (
            "tamper_serial_missing_0x1ee_skip",
            "[    2.418] rm-fan: ready (OFF at boot, 0 hw writes; pwm190=a611/o0 lpg1eb=a616/o0/s0xb)\n",
            True,
        ),
    ]

    all_ok = True
    total_passed = 0
    total_failed = 0
    serial_results: dict[str, Any] = {}
    for name, (txt, silent) in pos_cases.items():
        r = verify_serial_log(txt, expect_boot_silent=silent)
        serial_results[name] = {
            "verdict": r["verdict"],
            "checks_passed": r["checks_passed"],
            "checks_failed": r["checks_failed"],
        }
        total_passed += r["checks_passed"]
        total_failed += r["checks_failed"]
        if r["verdict"] != "PASS":
            all_ok = False

    neg_results: dict[str, str] = {}
    for name, txt, silent in neg_cases:
        r = verify_serial_log(txt, expect_boot_silent=silent)
        caught = r["verdict"] == "FAIL"
        neg_results[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    return {
        "schema": SERIAL_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "mode": "offline-fixture-serial-all",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "serial_suites": serial_results,
        "negative_guards": neg_results,
    }


def _make_fixture(profile: str) -> tuple[str, str, str | None]:
    """Deterministic offline mock fixtures covering all Wave 6-9 operational states."""
    base: dict[str, Any] = {
        "schema": TELEM_SCHEMA,
        "valid": True,
        "status": "OK",
        "advice": "healthy",
        "mode": "off",
        "ready": True,
        "broken": False,
        "stalled": False,
        "degraded": False,
        "running": False,
        "dark_pause": False,
        "ramping": False,
        "fast_charging": False,
        "low_batt_cap": False,
        "duty": 0,
        "want_duty": 0,
        "target_duty": 0,
        "auto_mode": 0,
        "auto_duty": 0,
        "rpm": 0,
        "soc_dc": 420,
        "batt_dc": 310,
        "batt_soc": 78,
        "starts": 0,
        "stops": 0,
        "spin_min": 0,
        "stall_kicks": 0,
        "stall_recov": 0,
        "thrash_suppressed": 0,
        "spmi_errors": 0,
    }
    raw_stats: str | None = None

    if profile == "boot-idle":
        raw_stats = (
            "ready=1 broken=0 duty=0 target=0 auto=0 auto_duty=0 running=0 dark_pause=0 "
            "rpm=0 pulses=0 starts=0 stops=0 c210=0x100 g210=0/0 batt_dc=310 soc_dc=420 "
            "err=0 want=0 ramp=0 chgr=0 stall=0 kicks=0 recov=0 degraded=0 spin_min=0 "
            "thrash=0 lowbatt=0 batt_soc=78"
        )
    elif profile == "v58-wave6-live":
        # Exact NX789J live hardware capture from t155-full-platform-v58-wave6 (#1081):
        # batt_c=35 batt_dc=400 soc_dc=515 err=0 lowbatt=0 batt_soc=45
        base.update(soc_dc=515, batt_dc=400, batt_soc=45)
        raw_stats = (
            "ready=1 broken=0 duty=0 target=0 auto=0 auto_duty=0 running=0 dark_pause=0 "
            "rpm=0 pulses=0 starts=0 stops=0 c210=0x100 g210=0/0 batt_c=35 batt_dc=400 "
            "soc_dc=515 err=0 want=0 ramp=0 chgr=0 stall=0 kicks=0 recov=0 degraded=0 "
            "spin_min=0 thrash=0 lowbatt=0 batt_soc=45"
        )
    elif profile == "v58-wave7-live":
        # Exact NX789J live hardware capture from v58-wave7 (#1158, 76.1s boot, 0 .ips crashes):
        # ready=1 broken=0 err=0 batt_c=35 batt_dc=430 soc_dc=580 batt_soc=36
        base.update(soc_dc=580, batt_dc=430, batt_soc=36)
        raw_stats = (
            "ready=1 broken=0 duty=0 target=0 auto=0 auto_duty=0 running=0 dark_pause=0 "
            "rpm=0 pulses=0 starts=0 stops=0 c210=0x100 g210=0/0 batt_c=35 batt_dc=430 "
            "soc_dc=580 err=0 want=0 ramp=0 chgr=0 stall=0 kicks=0 recov=0 degraded=0 "
            "spin_min=0 thrash=0 lowbatt=0 batt_soc=36"
        )
    elif profile == "v58-wave8-live":
        # Sanitized NX789J live silicon baseline from v58-wave8 (#1196, 75.5s boot, 0 .ips crashes, 12/14 COM7 PASS)
        base.update(soc_dc=545, batt_dc=415, batt_soc=40)
        raw_stats = (
            "ready=1 broken=0 duty=0 target=0 auto=0 auto_duty=0 running=0 dark_pause=0 "
            "rpm=0 pulses=0 starts=0 stops=0 c210=0x100 g210=0/0 batt_c=35 batt_dc=415 "
            "soc_dc=545 err=0 want=0 ramp=0 chgr=0 stall=0 kicks=0 recov=0 degraded=0 "
            "spin_min=0 thrash=0 lowbatt=0 batt_soc=40"
        )
    elif profile == "auto-running":
        base.update(
            mode="auto", running=True, duty=62, want_duty=62, auto_mode=2, auto_duty=62,
            rpm=13400, soc_dc=685, batt_dc=388, starts=4, stops=3, spin_min=18,
        )
    elif profile == "low-batt-cap":
        base.update(
            mode="auto", running=True, low_batt_cap=True, duty=65, want_duty=65,
            auto_mode=2, auto_duty=65, rpm=14200, soc_dc=730, batt_dc=402,
            batt_soc=14, starts=8, stops=7, spin_min=31,
        )
    elif profile == "stalled":
        base.update(
            status="STALLED", advice="rotor_blocked_cut_power_run_off_to_reset",
            mode="mid", stalled=True, running=False, duty=0, want_duty=0,
            target_duty=75, rpm=0, soc_dc=650, batt_dc=385,
            starts=5, stops=5, spin_min=12, stall_kicks=2, stall_recov=0,
        )
    elif profile == "degraded":
        base.update(
            status="DEGRADED", advice="low_rpm_at_high_duty_inspect_intake_dust",
            mode="mid", degraded=True, running=True, duty=75, want_duty=75,
            target_duty=75, rpm=5800, soc_dc=690, batt_dc=390,
            starts=14, stops=13, spin_min=42,
        )
    elif profile == "thrash-guarded":
        base.update(
            advice="healthy_toggle_thrash_guarded", mode="auto", running=True,
            duty=50, want_duty=50, auto_mode=2, auto_duty=50, rpm=11200,
            starts=9, stops=8, spin_min=15, thrash_suppressed=3,
        )
    elif profile == "fault":
        base.update(
            status="FAULT", advice="spmi_hardware_fault_fail_closed",
            mode="off", broken=True, running=False, duty=0, want_duty=0,
            spmi_errors=4, starts=2, stops=2, spin_min=1,
        )
    else:
        raise ValueError(f"Unknown offline fixture profile: {profile}")

    soc_s = "n/a" if base["soc_dc"] is None else f"{base['soc_dc'] / 10:.1f}°C"
    batt_s = "n/a" if base["batt_dc"] is None else f"{base['batt_dc'] / 10:.1f}°C"
    bsoc_i = -1 if base["batt_soc"] is None else base["batt_soc"]
    diag = (
        "NX789J Cooling Fan Diagnostics\n"
        f"status={base['status']} mode={base['mode']} ready={int(base['ready'])} "
        f"broken={int(base['broken'])} stalled={int(base['stalled'])} "
        f"degraded={int(base['degraded'])} low_batt_cap={int(base['low_batt_cap'])}\n"
        f"pwm: active={base['duty']}% want={base['want_duty']}% target={base['target_duty']}% "
        f"auto={base['auto_mode']} auto_duty={base['auto_duty']}% "
        f"ramp={int(base['ramping'])} chgr_fast={int(base['fast_charging'])}\n"
        f"tach: rpm={base['rpm']} running={int(base['running'])} dark_pause={int(base['dark_pause'])}\n"
        f"thermal: soc={soc_s} batt={batt_s} batt_soc={bsoc_i}\n"
        f"wear: starts={base['starts']} stops={base['stops']} spin_min={base['spin_min']} "
        f"kicks={base['stall_kicks']} recov={base['stall_recov']} "
        f"thrash={base['thrash_suppressed']} spmi_err={base['spmi_errors']}\n"
        f"advice={base['advice']}\n"
    )
    base["rpm_per_pct"] = (
        (((base["rpm"] * 10) + (base["duty"] // 2)) // base["duty"]) / 10.0
        if (base["ready"] and base["duty"] > 0)
        else None
    )
    return json.dumps(base, separators=(",", ":")), diag, raw_stats


def _make_efficiency_text_from_json(jtxt: str) -> str:
    obj = json.loads(jtxt)
    grade = expected_efficiency_grade(obj)
    rpp = obj.get("rpm_per_pct")
    rpp_s = "n/a" if rpp is None else f"{float(rpp):.1f}"
    soc_s = "n/a" if obj.get("soc_dc") is None else f"{obj['soc_dc'] / 10:.1f}°C"
    batt_s = "n/a" if obj.get("batt_dc") is None else f"{obj['batt_dc'] / 10:.1f}°C"
    return (
        f"grade={grade} status={obj['status']} mode={obj['mode']} duty={obj['duty']}% "
        f"rpm={obj['rpm']} rpm_per_pct={rpp_s} spin_min={obj['spin_min']} "
        f"soc={soc_s} batt={batt_s} advice={obj['advice']}\n"
    )


def run_offline_suite(fixture: str) -> dict[str, Any]:
    if fixture == "series":
        return run_offline_series_suite()
    if fixture in ("serial", "serial-all"):
        return run_offline_serial_suite()
    if fixture == "diff-all":
        return run_offline_diff_suite()
    if fixture == "bundle-all":
        return run_offline_bundle_suite()
    if fixture == "trend-all":
        return run_offline_trend_suite()
    if fixture != "all":
        jtxt, dtxt, rtxt = _make_fixture(fixture)
        return verify_telemetry(
            jtxt, dtxt, rtxt, expect_profile=fixture, efficiency_text=_make_efficiency_text_from_json(jtxt)
        )

    profiles = (
        "boot-idle",
        "v58-wave6-live",
        "v58-wave7-live",
        "v58-wave8-live",
        "auto-running",
        "low-batt-cap",
        "stalled",
        "degraded",
        "thrash-guarded",
        "fault",
    )
    results: dict[str, Any] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0
    for prof in profiles:
        jtxt, dtxt, rtxt = _make_fixture(prof)
        res = verify_telemetry(
            jtxt, dtxt, rtxt, expect_profile=prof, efficiency_text=_make_efficiency_text_from_json(jtxt)
        )
        results[prof] = {
            "verdict": res["verdict"],
            "checks_passed": res["checks_passed"],
            "checks_failed": res["checks_failed"],
        }
        total_passed += res["checks_passed"]
        total_failed += res["checks_failed"]
        if res["verdict"] != "PASS":
            all_ok = False

    # Negative tamper checks (must FAIL cleanly!)
    tamper_cases: list[tuple[str, str, str | None, str | None, str]] = []
    # 1) Boot-idle with non-zero hardware starts must FAIL
    bad_boot = json.loads(_make_fixture("boot-idle")[0])
    bad_boot["starts"] = 1
    tamper_cases.append(("tamper_boot_nonzero_starts", json.dumps(bad_boot), None, None, "boot-idle"))
    # 2) Stalled while still running must FAIL
    bad_stall = json.loads(_make_fixture("stalled")[0])
    bad_stall["running"] = True
    bad_stall["duty"] = 75
    tamper_cases.append(("tamper_stalled_still_running", json.dumps(bad_stall), None, None, "stalled"))
    # 3) Low-batt cap exceeded (>65%) without overheat must FAIL
    bad_lb = json.loads(_make_fixture("low-batt-cap")[0])
    bad_lb["auto_duty"] = 85
    bad_lb["want_duty"] = 85
    tamper_cases.append(("tamper_low_batt_exceeded", json.dumps(bad_lb), None, None, "low-batt-cap"))
    # 4) JSON vs diag status mismatch must FAIL
    j_ok, d_ok, _ = _make_fixture("auto-running")
    tamper_cases.append(("tamper_diag_mismatch", j_ok, d_ok.replace("status=OK", "status=FAULT"), None, "auto-running"))
    # 5) JSON vs efficiency grade/rpm_per_pct mismatch must FAIL (Wave 25 3-source parity)
    ef_ok = _make_efficiency_text_from_json(j_ok)
    tamper_cases.append(("tamper_efficiency_mismatch", j_ok, d_ok, ef_ok.replace("grade=OPTIMAL", "grade=DEGRADED"), "auto-running"))

    neg_results: dict[str, str] = {}
    for name, jt, dt, eft, prof in tamper_cases:
        r = verify_telemetry(jt, dt, None, expect_profile=prof, efficiency_text=eft)
        caught = r["verdict"] == "FAIL"
        neg_results[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    series_suite = run_offline_series_suite()
    total_passed += series_suite["checks_passed"]
    total_failed += series_suite["checks_failed"]
    if series_suite["verdict"] != "PASS":
        all_ok = False
    neg_results.update(series_suite["negative_guards"])

    serial_suite = run_offline_serial_suite()
    total_passed += serial_suite["checks_passed"]
    total_failed += serial_suite["checks_failed"]
    if serial_suite["verdict"] != "PASS":
        all_ok = False
    neg_results.update(serial_suite["negative_guards"])

    return {
        "schema": VERIFY_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "mode": "offline-fixture-all",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "profiles": results,
        "series": series_suite["series"],
        "serial_suites": serial_suite["serial_suites"],
        "negative_guards": neg_results,
    }


def _find_hot_py(explicit: str | None) -> Path:
    if explicit:
        p = Path(explicit)
        if p.is_file():
            return p
        raise FileNotFoundError(f"Specified hot.py not found: {explicit}")
    repo_root = Path(__file__).resolve().parents[2]
    for cand in (
        repo_root / "scripts" / "host" / "hot.py",
        repo_root / "scripts" / "hot.py",
        repo_root / "tools" / "hot.py",
        Path("hot.py"),
    ):
        if cand.is_file():
            return cand
    raise FileNotFoundError("hot.py not found; pass --hot-py PATH or use --stdin")


def _validate_com7_retry_args(retries: int, retry_delay_ms: int) -> None:
    if retries < 0 or retries > COM7_MAX_RETRIES:
        raise ValueError(f"--com7-retries must be in 0..{COM7_MAX_RETRIES}, got {retries}")
    if retry_delay_ms < 10 or retry_delay_ms > 5000:
        raise ValueError(f"--com7-retry-delay-ms must be in 10..5000, got {retry_delay_ms}")


def _is_transient_com7_error(exc: Exception) -> bool:
    """Return True ONLY for transient COM7 serial/transport errors; NEVER retry allowlist/arg/contract failures."""
    if isinstance(exc, subprocess.TimeoutExpired):
        return True
    if isinstance(exc, (FileNotFoundError, ValueError)):
        return False
    msg = str(exc).lower()
    if any(tok in msg for tok in NON_TRANSIENT_COM7_PATTERNS):
        return False
    if any(tok in msg for tok in TRANSIENT_COM7_PATTERNS):
        return True
    if "rc=" in msg and msg.rstrip().endswith(":"):
        return True
    return False


def _call_with_com7_retries(
    fn: Any,
    retries: int = 0,
    retry_delay_ms: int = 200,
    retry_stats: dict[str, int] | None = None,
) -> Any:
    _validate_com7_retry_args(retries, retry_delay_ms)
    for attempt in range(retries + 1):
        if retry_stats is not None:
            retry_stats["calls"] = retry_stats.get("calls", 0) + 1
        try:
            return fn()
        except Exception as exc:
            if attempt < retries and _is_transient_com7_error(exc):
                if retry_stats is not None:
                    retry_stats["retries"] = retry_stats.get("retries", 0) + 1
                time.sleep((retry_delay_ms * (attempt + 1)) / 1000.0)
                continue
            raise


def _make_com7_transport_summary(retries: int, retry_delay_ms: int, retry_stats: dict[str, int]) -> dict[str, int]:
    return {
        "retries_configured": int(retries),
        "retry_delay_ms": int(retry_delay_ms),
        "transient_retries_used": int(retry_stats.get("retries", 0)),
        "calls": int(retry_stats.get("calls", 0)),
    }


def _run_readonly_com7_sysctl(
    hot_py: Path,
    port: str,
    name: str,
    timeout_s: int,
    retries: int = 0,
    retry_delay_ms: int = 200,
    retry_stats: dict[str, int] | None = None,
) -> str:
    """Execute a strictly allowlisted read-only `hot.py sysctl <name>` (zero value arg, zero writes, Wave 18-21)."""
    if name not in ALLOWED_READONLY_SYSCTLS:
        raise RuntimeError(f"Refusing non-allowlisted / non-readonly sysctl: {name}")

    def _once() -> str:
        proc = subprocess.run(
            [sys.executable, str(hot_py), "--port", port, "sysctl", name],
            capture_output=True,
            text=False,
            timeout=timeout_s,
        )
        out = _sanitize_serial_bytes(proc.stdout)
        err = _sanitize_serial_bytes(proc.stderr)
        if proc.returncode != 0 and not out.strip():
            raise RuntimeError(f"COM7 read-only sysctl failed (rc={proc.returncode}): {err.strip() or 'empty output'}")
        if not out.strip():
            raise RuntimeError("COM7 read-only sysctl returned empty output")
        for line in out.splitlines():
            s = line.strip()
            m = HOT_SYSCTL_PREFIX_RE.match(s)
            if m:
                st = int(m.group(1))
                if st != 0:
                    raise RuntimeError(f"COM7 sysctl {name} returned status={st}: {m.group(2)}")
                return m.group(2).strip()
            if "ready=" in s and "duty=" in s:
                return s
        return out.strip()

    return str(_call_with_com7_retries(_once, retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=retry_stats))


def _run_readonly_com7_cmd(
    hot_py: Path,
    port: str,
    cmd: str,
    timeout_s: int,
    retries: int = 0,
    retry_delay_ms: int = 200,
    retry_stats: dict[str, int] | None = None,
) -> str:
    """Execute a strictly allowlisted read-only command via real `scripts/host/hot.py run /var/jb/usr/bin/sh -c`."""
    if not _is_allowed_readonly_com7_cmd(cmd):
        raise RuntimeError(f"Refusing non-allowlisted / non-readonly command: {cmd}")

    def _once() -> str:
        proc = subprocess.run(
            [sys.executable, str(hot_py), "--port", port, "run", HOT_RUN_SH, "-c", cmd],
            capture_output=True,
            text=False,
            timeout=timeout_s,
        )
        out = _strip_hot_run_trailer(_sanitize_serial_bytes(proc.stdout))
        err = _sanitize_serial_bytes(proc.stderr)
        if proc.returncode != 0 and not out.strip():
            raise RuntimeError(f"COM7 read-only command failed (rc={proc.returncode}): {err.strip() or 'empty output'}")
        if not out.strip():
            raise RuntimeError("COM7 read-only command returned empty output")
        return out

    return str(_call_with_com7_retries(_once, retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=retry_stats))


def _extract_first_json_line(text: str) -> str | None:
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            return s
    return None


def _extract_raw_stats_line(text: str) -> str | None:
    for line in text.splitlines():
        s = line.strip()
        if "ready=" in s and "duty=" in s:
            return s
    return None


def _run_readonly_com7_stat(
    hot_py: Path,
    port: str,
    remote_path: str,
    timeout_s: int,
    retries: int = 0,
    retry_delay_ms: int = 200,
    retry_stats: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Execute a strictly allowlisted read-only `hot.py stat <path>` (zero writes, zero PII, Wave 20-21)."""
    if remote_path not in ALLOWED_READONLY_STAT_PATHS:
        raise RuntimeError(f"Refusing non-allowlisted stat path: {remote_path}")

    def _once() -> dict[str, Any]:
        proc = subprocess.run(
            [sys.executable, str(hot_py), "--port", port, "stat", remote_path],
            capture_output=True,
            text=False,
            timeout=timeout_s,
        )
        out = _sanitize_serial_bytes(proc.stdout)
        err = _sanitize_serial_bytes(proc.stderr)
        if not out.strip() and (proc.returncode != 0 or err.strip()):
            raise RuntimeError(f"COM7 read-only stat failed (rc={proc.returncode}): {err.strip() or 'empty output'}")
        for line in out.splitlines():
            s = line.strip()
            m = HOT_SYSCTL_PREFIX_RE.match(s)
            if not m:
                continue
            st = int(m.group(1))
            body = m.group(2).strip()
            if st != 0:
                return {"present": False, "path": remote_path, "status": st, "detail": body}
            fm = HOT_STAT_FIELDS_RE.search(body)
            if fm:
                kind = fm.group(1)
                mode_str = fm.group(2)
                size = int(fm.group(3))
                link = (fm.group(4) or "").strip()
                mode_val = int(mode_str, 8)
                executable = kind == "symlink" or ((mode_val & 0o111) != 0)
                present = kind == "symlink" or (kind == "file" and size > 0)
                return {
                    "present": present,
                    "path": remote_path,
                    "status": 0,
                    "type": kind,
                    "mode": mode_str,
                    "size": size,
                    "executable": executable,
                    "link": link,
                }
            return {"present": True, "path": remote_path, "status": 0, "detail": body}
        return {
            "present": False,
            "path": remote_path,
            "status": proc.returncode if proc.returncode != 0 else -1,
            "detail": out.strip()[:120],
        }

    return dict(_call_with_com7_retries(_once, retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=retry_stats))


def probe_install_assets_com7(
    hot_py: Path,
    port: str,
    timeout_s: int,
    retries: int = 0,
    retry_delay_ms: int = 200,
    retry_stats: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Read-only `hot.py stat` verification of deployed CC Fan userland assets (Wave 20-21)."""
    assets: dict[str, Any] = {}
    for key, candidates in CC_FAN_INSTALL_CANDIDATES.items():
        found: dict[str, Any] | None = None
        last_res: dict[str, Any] = {"present": False, "path": candidates[0], "status": 2}
        for path in candidates:
            res = _run_readonly_com7_stat(
                hot_py, port, path, timeout_s,
                retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=retry_stats,
            )
            last_res = res
            if res.get("present"):
                found = res
                break
        assets[key] = found if found is not None else last_res

    ks = _run_readonly_com7_stat(
        hot_py, port, CC_FAN_KILL_SWITCH_PATH, timeout_s,
        retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=retry_stats,
    )
    ks_active = bool(ks.get("status") == 0)
    all_ok = (
        all(bool(assets[k].get("present")) and bool(assets[k].get("executable", True)) for k in CC_FAN_INSTALL_CANDIDATES)
        and (not ks_active)
    )
    return {
        "bundle": assets["bundle"],
        "support_dylib": assets["support_dylib"],
        "rw_fanctl": assets["rw_fanctl"],
        "kill_switch_active": ks_active,
        "kill_switch_path": CC_FAN_KILL_SWITCH_PATH,
        "all_present": all_ok,
    }


def _attach_install_checks(verdict: dict[str, Any], probe: dict[str, Any]) -> None:
    """Attach Wave-20 read-only install probe checks to a COM7 live verdict."""
    verdict["install_probe"] = probe
    checks = verdict.setdefault("checks", [])
    items = (
        ("install_cc_bundle_present", "bundle"),
        ("install_support_dylib_present", "support_dylib"),
        ("install_rw_fanctl_present", "rw_fanctl"),
    )
    for chk_name, key in items:
        info = probe.get(key) or {}
        ok = bool(info.get("present")) and bool(info.get("executable", True))
        detail = (
            f"{info.get('path')} (type={info.get('type', '?')} mode={info.get('mode', '?')} size={info.get('size', 0)})"
            if ok
            else f"missing or non-executable: {info.get('path')} (status={info.get('status')})"
        )
        checks.append({"name": chk_name, "ok": ok, "detail": detail})
        if ok:
            verdict["checks_passed"] = int(verdict.get("checks_passed", 0)) + 1
        else:
            verdict["checks_failed"] = int(verdict.get("checks_failed", 0)) + 1
            verdict["verdict"] = "FAIL"

    ks_ok = not bool(probe.get("kill_switch_active"))
    checks.append({
        "name": "install_kill_switch_clear",
        "ok": ks_ok,
        "detail": "kill-switch absent (enabled)" if ks_ok else f"kill-switch active at {probe.get('kill_switch_path')}",
    })
    if ks_ok:
        verdict["checks_passed"] = int(verdict.get("checks_passed", 0)) + 1
    else:
        verdict["checks_failed"] = int(verdict.get("checks_failed", 0)) + 1
        verdict["verdict"] = "FAIL"


def run_com7_live(
    port: str,
    hot_py_arg: str | None,
    expect_profile: str,
    timeout_s: int,
    sysctl_only: bool = False,
    check_install: bool = False,
    retries: int = 0,
    retry_delay_ms: int = 200,
    retry_stats: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Read-only live capture over COM7 via real `scripts/host/hot.py` (OP_SYSCTL + seamless fallback + transient retries, Wave 19-21)."""
    _validate_com7_retry_args(retries, retry_delay_ms)
    rstats = retry_stats if retry_stats is not None else {"calls": 0, "retries": 0}
    hot_py = _find_hot_py(hot_py_arg)
    stats_out = _run_readonly_com7_sysctl(
        hot_py, port, "hw.nx789j_fan_stats", timeout_s,
        retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=rstats,
    )
    raw_stats = _extract_raw_stats_line(stats_out)

    if sysctl_only:
        if raw_stats is None:
            verdict = _finalize_verdict(
                expect_profile,
                [{"name": "com7_sysctl_capture", "ok": False, "detail": f"No fan stats in sysctl output: {stats_out[:160]!r}"}],
                None,
            )
            verdict["com7_transport"] = _make_com7_transport_summary(retries, retry_delay_ms, rstats)
            return verdict
        jline = json.dumps(parse_raw_stats_to_telemetry(raw_stats), separators=(",", ":"))
        verdict = verify_telemetry(jline, None, raw_stats, expect_profile=expect_profile)
        verdict["capture_source"] = "com7-sysctl-only"
        if check_install:
            _attach_install_checks(
                verdict,
                probe_install_assets_com7(
                    hot_py, port, timeout_s,
                    retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=rstats,
                ),
            )
        verdict["com7_transport"] = _make_com7_transport_summary(retries, retry_delay_ms, rstats)
        return verdict

    jline: str | None = None
    diag_out: str | None = None
    fallback_reason: str | None = None
    try:
        json_out = _run_readonly_com7_cmd(
            hot_py, port, READONLY_JSON_CMD, timeout_s,
            retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=rstats,
        )
        jline = _extract_first_json_line(json_out)
        if jline is None:
            if "usage:" in json_out.lower():
                fallback_reason = "legacy_rw_fanctl_no_json"
            else:
                fallback_reason = "rw_fanctl_json_no_payload"
    except Exception as exc:
        fallback_reason = f"rw_fanctl_run_unavailable:{str(exc)[:80]}"

    if jline is not None:
        eff_out: str | None = None
        try:
            d_raw = _run_readonly_com7_cmd(
                hot_py, port, READONLY_DIAG_CMD, timeout_s,
                retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=rstats,
            )
            if "NX789J Cooling Fan Diagnostics" in d_raw:
                diag_out = d_raw
        except Exception:
            diag_out = None
        try:
            e_raw = _run_readonly_com7_cmd(
                hot_py, port, READONLY_EFFICIENCY_CMD, timeout_s,
                retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=rstats,
            )
            if "usage:" not in e_raw.lower():
                eff_out = extract_efficiency_from_stream(e_raw)
        except Exception:
            eff_out = None
        verdict = verify_telemetry(
            jline, diag_out, raw_stats, expect_profile=expect_profile, efficiency_text=eff_out
        )
        verdict["capture_source"] = (
            "com7-rw-fanctl+efficiency+sysctl" if eff_out is not None else "com7-rw-fanctl+sysctl"
        )
        if check_install:
            _attach_install_checks(
                verdict,
                probe_install_assets_com7(
                    hot_py, port, timeout_s,
                    retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=rstats,
                ),
            )
        verdict["com7_transport"] = _make_com7_transport_summary(retries, retry_delay_ms, rstats)
        return verdict

    if raw_stats is not None:
        jline = json.dumps(parse_raw_stats_to_telemetry(raw_stats), separators=(",", ":"))
        verdict = verify_telemetry(jline, None, raw_stats, expect_profile=expect_profile)
        verdict["capture_source"] = "com7-sysctl-fallback"
        verdict["fallback_reason"] = fallback_reason or "rw_fanctl_json_unavailable"
        if check_install:
            _attach_install_checks(
                verdict,
                probe_install_assets_com7(
                    hot_py, port, timeout_s,
                    retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=rstats,
                ),
            )
        verdict["com7_transport"] = _make_com7_transport_summary(retries, retry_delay_ms, rstats)
        return verdict

    verdict = _finalize_verdict(
        expect_profile,
        [{"name": "com7_json_capture", "ok": False, "detail": f"Both rw-fanctl json ({fallback_reason}) and sysctl failed"}],
        None,
    )
    verdict["com7_transport"] = _make_com7_transport_summary(retries, retry_delay_ms, rstats)
    return verdict


def run_com7_series_live(
    count: int,
    port: str,
    interval_ms: int,
    hot_py_arg: str | None,
    timeout_s: int,
    assume_unplugged: bool = False,
    series_out: str | None = None,
    captured_out: list[dict[str, Any]] | None = None,
    sysctl_only: bool = False,
    retries: int = 0,
    retry_delay_ms: int = 200,
    retry_stats: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Read-only live multi-sample time-series capture over COM7 (Wave 12-21, seamless sysctl fallback + retries)."""
    _validate_com7_retry_args(retries, retry_delay_ms)
    if count < 2 or count > 60:
        raise ValueError(f"--com7-series count must be in 2..60, got {count}")
    if interval_ms < 10 or interval_ms > 30000:
        raise ValueError(f"--interval-ms must be in 10..30000, got {interval_ms}")

    rstats = retry_stats if retry_stats is not None else {"calls": 0, "retries": 0}
    hot_py = _find_hot_py(hot_py_arg)
    samples: list[str] = []
    use_sysctl = sysctl_only
    capture_source = "com7-sysctl-only" if sysctl_only else "com7-rw-fanctl"
    fallback_reason: str | None = None

    for i in range(count):
        t0 = time.monotonic()
        jline: str | None = None
        raw_diag = ""
        if not use_sysctl:
            try:
                raw_out = _run_readonly_com7_cmd(
                    hot_py, port, READONLY_JSON_CMD, timeout_s,
                    retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=rstats,
                )
                raw_diag = raw_out
                jline = _extract_first_json_line(raw_out)
            except Exception as exc:
                raw_diag = str(exc)
                jline = None
            if jline is None and i == 0:
                use_sysctl = True
                capture_source = "com7-sysctl-fallback"
                fallback_reason = "legacy_rw_fanctl_no_json" if "usage:" in raw_diag.lower() else "rw_fanctl_json_unavailable"

        if use_sysctl:
            stats_out = _run_readonly_com7_sysctl(
                hot_py, port, "hw.nx789j_fan_stats", timeout_s,
                retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=rstats,
            )
            raw_diag = stats_out
            rs = _extract_raw_stats_line(stats_out)
            if rs is not None:
                jline = json.dumps(parse_raw_stats_to_telemetry(rs), separators=(",", ":"))

        if jline is None:
            return {
                "schema": SERIES_SCHEMA,
                "verdict": "FAIL",
                "readonly": True,
                "mode": "com7-series",
                "port": port,
                "capture_source": capture_source,
                "requested_samples": count,
                "captured_samples": len(samples),
                "interval_ms": interval_ms,
                "com7_transport": _make_com7_transport_summary(retries, retry_delay_ms, rstats),
                "checks_passed": 0,
                "checks_failed": 1,
                "checks": [
                    {
                        "name": "com7_series_capture",
                        "ok": False,
                        "detail": f"Sample #{i} contained no JSON/stats: {raw_diag[:160]!r}",
                    }
                ],
            }
        samples.append(jline)
        if captured_out is not None:
            try:
                obj = json.loads(jline)
                if isinstance(obj, dict):
                    captured_out.append(obj)
            except Exception:
                pass
        if i + 1 < count:
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            rem_s = (interval_ms - elapsed_ms) / 1000.0
            if rem_s > 0.0:
                time.sleep(rem_s)

    if series_out:
        Path(series_out).write_text("\n".join(samples) + "\n", encoding="utf-8", newline="\n")

    verdict = verify_series(samples, sample_interval_ms=interval_ms, assume_unplugged=assume_unplugged)
    verdict["mode"] = "com7-series"
    verdict["port"] = port
    verdict["capture_source"] = capture_source
    if fallback_reason:
        verdict["fallback_reason"] = fallback_reason
    verdict["requested_samples"] = count
    verdict["captured_samples"] = len(samples)
    verdict["interval_ms"] = interval_ms
    verdict["com7_transport"] = _make_com7_transport_summary(retries, retry_delay_ms, rstats)
    return verdict


def run_com7_burst_live(
    count: int,
    port: str,
    interval_ms: int,
    hot_py_arg: str | None,
    timeout_s: int,
    assume_unplugged: bool = False,
    series_out: str | None = None,
    captured_out: list[dict[str, Any]] | None = None,
    retries: int = 0,
    retry_delay_ms: int = 200,
    retry_stats: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Read-only single-exec live burst NDJSON capture via `rw-fanctl json-burst` over COM7 (Wave 16-21)."""
    _validate_com7_retry_args(retries, retry_delay_ms)
    cmd = _build_readonly_burst_cmd(count, interval_ms)
    rstats = retry_stats if retry_stats is not None else {"calls": 0, "retries": 0}
    hot_py = _find_hot_py(hot_py_arg)
    effective_timeout = max(timeout_s, int((count * interval_ms) / 1000.0) + 15)
    raw_out = _run_readonly_com7_cmd(
        hot_py, port, cmd, effective_timeout,
        retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=rstats,
    )

    samples: list[str] = []
    for line in raw_out.splitlines():
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            samples.append(s)
            if captured_out is not None:
                try:
                    obj = json.loads(s)
                    if isinstance(obj, dict):
                        captured_out.append(obj)
                except Exception:
                    pass

    if len(samples) < 2:
        return {
            "schema": SERIES_SCHEMA,
            "verdict": "FAIL",
            "readonly": True,
            "mode": "com7-burst",
            "port": port,
            "single_exec_burst": True,
            "requested_samples": count,
            "captured_samples": len(samples),
            "interval_ms": interval_ms,
            "com7_transport": _make_com7_transport_summary(retries, retry_delay_ms, rstats),
            "checks_passed": 0,
            "checks_failed": 1,
            "checks": [
                {
                    "name": "com7_burst_sample_count",
                    "ok": False,
                    "detail": f"Expected {count} JSON frames from single burst exec, captured {len(samples)}",
                }
            ],
        }

    if series_out:
        Path(series_out).write_text("\n".join(samples) + "\n", encoding="utf-8", newline="\n")

    verdict = verify_series(samples, sample_interval_ms=interval_ms, assume_unplugged=assume_unplugged)
    count_ok = len(samples) == count
    verdict["checks"].append(
        {
            "name": "com7_burst_sample_count",
            "ok": count_ok,
            "detail": (
                f"captured {len(samples)}/{count} frames in single read-only exec"
                if count_ok
                else f"frame drop/mismatch: expected {count} frames, captured {len(samples)}"
            ),
        }
    )
    if count_ok:
        verdict["checks_passed"] += 1
    else:
        verdict["checks_failed"] += 1
        verdict["verdict"] = "FAIL"

    verdict["mode"] = "com7-burst"
    verdict["port"] = port
    verdict["single_exec_burst"] = True
    verdict["requested_samples"] = count
    verdict["captured_samples"] = len(samples)
    verdict["interval_ms"] = interval_ms
    verdict["com7_transport"] = _make_com7_transport_summary(retries, retry_delay_ms, rstats)
    return verdict


VALID_COMPARE_SCHEMAS = frozenset({VERIFY_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA})


def compare_reports(
    base: dict[str, Any],
    cur: dict[str, Any],
    base_label: str = "base",
    cur_label: str = "current",
) -> dict[str, Any]:
    """Strictly read-only cross-wave regression comparison (`nx789j.fan.diff.v1`, Wave 17)."""
    regressions: list[dict[str, str]] = []
    improvements: list[dict[str, str]] = []
    metric_deltas: list[dict[str, str]] = []

    def add_reg(code: str, severity: str, detail: str) -> None:
        regressions.append({"code": code, "severity": severity, "detail": detail})

    def add_imp(code: str, detail: str) -> None:
        improvements.append({"code": code, "detail": detail})

    def add_metric(metric: str, bval: Any, cval: Any, status: str) -> None:
        metric_deltas.append({"metric": metric, "base": str(bval), "cur": str(cval), "status": status})

    base_schema = str(base.get("schema", "unknown"))
    cur_schema = str(cur.get("schema", "unknown"))
    base_verdict = str(base.get("verdict", "FAIL"))
    cur_verdict = str(cur.get("verdict", "FAIL"))
    b_pass = int(base.get("checks_passed", 0) or 0)
    c_pass = int(cur.get("checks_passed", 0) or 0)
    b_fail = int(base.get("checks_failed", 0) or 0)
    c_fail = int(cur.get("checks_failed", 0) or 0)

    if base_schema not in VALID_COMPARE_SCHEMAS or cur_schema not in VALID_COMPARE_SCHEMAS:
        add_reg("unsupported_schema", "P0", f"base={base_schema} cur={cur_schema}")
    elif base_schema != cur_schema:
        add_reg("schema_mismatch", "P0", f"cannot compare base={base_schema} against cur={cur_schema}")

    if cur.get("readonly") is not True:
        add_reg("readonly_guard_lost", "P0", f"cur.readonly={cur.get('readonly')!r} (must be True)")

    add_metric(
        "verdict",
        base_verdict,
        cur_verdict,
        "REGRESSION" if (base_verdict == "PASS" and cur_verdict != "PASS")
        else ("IMPROVED" if (base_verdict != "PASS" and cur_verdict == "PASS") else "OK"),
    )
    add_metric(
        "checks_passed",
        b_pass,
        f"{c_pass} ({c_pass - b_pass:+d})",
        "IMPROVED" if c_pass > b_pass else ("REGRESSION" if c_pass < b_pass and c_fail > b_fail else "OK"),
    )
    add_metric(
        "checks_failed",
        b_fail,
        f"{c_fail} ({c_fail - b_fail:+d})",
        "REGRESSION" if c_fail > b_fail else ("IMPROVED" if c_fail < b_fail else "OK"),
    )

    if base_verdict == "PASS" and cur_verdict != "PASS":
        add_reg("verdict_regressed", "P0", f"verdict dropped {base_verdict} -> {cur_verdict}")
    elif base_verdict != "PASS" and cur_verdict == "PASS":
        add_imp("verdict_recovered", f"verdict recovered {base_verdict} -> {cur_verdict}")

    if c_fail > b_fail:
        add_reg("checks_failed_increased", "P0", f"checks_failed increased {b_fail} -> {c_fail}")
    elif c_fail < b_fail:
        add_imp("checks_failed_reduced", f"checks_failed reduced {b_fail} -> {c_fail}")
    elif c_pass > b_pass:
        add_imp("checks_expanded", f"checks_passed expanded {b_pass} -> {c_pass}")

    # Per-check diff
    b_checks = {
        str(c["name"]): bool(c.get("ok"))
        for c in (base.get("checks") or [])
        if isinstance(c, dict) and "name" in c
    }
    c_checks = {
        str(c["name"]): bool(c.get("ok"))
        for c in (cur.get("checks") or [])
        if isinstance(c, dict) and "name" in c
    }
    for name, b_ok in b_checks.items():
        if name in c_checks:
            if b_ok and not c_checks[name]:
                add_reg("check_regressed", "P0", f"check `{name}` regressed PASS -> FAIL")
            elif (not b_ok) and c_checks[name]:
                add_imp("check_fixed", f"check `{name}` fixed FAIL -> PASS")

    # Suite-level dicts (profiles, series, serial_suites)
    for field, code_prefix in (
        ("profiles", "profile"),
        ("series", "series_suite"),
        ("serial_suites", "serial_suite"),
    ):
        bm = base.get(field)
        cm = cur.get(field)
        if isinstance(bm, dict) and isinstance(cm, dict):
            for k, bv in bm.items():
                b_v = bv.get("verdict") if isinstance(bv, dict) else None
                cv = cm.get(k)
                c_v = cv.get("verdict") if isinstance(cv, dict) else "MISSING"
                if b_v == "PASS" and c_v != "PASS":
                    add_reg(f"{code_prefix}_regressed", "P0", f"{field}[{k}]: {b_v} -> {c_v}")
                elif b_v != "PASS" and c_v == "PASS":
                    add_imp(f"{code_prefix}_recovered", f"{field}[{k}]: {b_v} -> {c_v}")

    # Negative tamper guards must NEVER slip from CAUGHT -> MISSED/MISSING
    b_ng = base.get("negative_guards")
    c_ng = cur.get("negative_guards")
    if isinstance(b_ng, dict) and isinstance(c_ng, dict):
        for k, b_st in b_ng.items():
            c_st = c_ng.get(k, "MISSING")
            if b_st == "CAUGHT" and c_st != "CAUGHT":
                add_reg("negative_guard_regressed", "P0", f"tamper `{k}` slipped {b_st} -> {c_st}")
            elif b_st != "CAUGHT" and c_st == "CAUGHT":
                add_imp("negative_guard_fixed", f"tamper `{k}` fixed {b_st} -> {c_st}")

    # Single-snapshot telemetry regressions
    bt = base.get("telemetry")
    ct = cur.get("telemetry")
    if isinstance(bt, dict) and isinstance(ct, dict):
        b_err = int(bt.get("spmi_errors", 0) or 0)
        c_err = int(ct.get("spmi_errors", 0) or 0)
        add_metric("spmi_errors", b_err, c_err, "REGRESSION" if c_err > b_err else "OK")
        if c_err > b_err:
            add_reg("spmi_errors_increased", "P0", f"spmi_errors increased {b_err} -> {c_err}")

        if (not bt.get("broken")) and ct.get("broken"):
            add_reg("hardware_fault_new", "P0", "broken transitioned False -> True (SPMI fail-closed)")
        elif bt.get("broken") and (not ct.get("broken")):
            add_imp("hardware_fault_cleared", "broken cleared True -> False")

        b_kicks = int(bt.get("stall_kicks", 0) or 0)
        c_kicks = int(ct.get("stall_kicks", 0) or 0)
        if ((not bt.get("stalled")) and ct.get("stalled")) or c_kicks > b_kicks:
            add_reg(
                "stall_regressed",
                "P0",
                f"stalled={bt.get('stalled')}->{ct.get('stalled')}, stall_kicks={b_kicks}->{c_kicks}",
            )
        elif bt.get("stalled") and (not ct.get("stalled")):
            add_imp("stall_cleared", "stalled cleared True -> False")

        if (not bt.get("degraded")) and ct.get("degraded"):
            add_reg("degraded_new", "P1", "low-RPM intake degradation newly flagged")
        elif bt.get("degraded") and (not ct.get("degraded")):
            add_imp("degraded_cleared", "degraded cleared True -> False")

        if ct.get("dark_pause") is True:
            add_reg("dark_pause_reintroduced", "P0", "v54 dark_pause=False invariant violated")

        if cur.get("profile") == "boot-idle" and (int(ct.get("starts", 0) or 0) > 0 or int(ct.get("duty", 0) or 0) > 0):
            add_reg("boot_idle_nonzero_write", "P0", f"boot-idle starts={ct.get('starts')} duty={ct.get('duty')}")

    # Multi-sample time-series summary regressions
    bs = base.get("summary")
    cs = cur.get("summary")
    if isinstance(bs, dict) and isinstance(cs, dict):
        b_up = int(bs.get("max_up_delta", 0) or 0)
        c_up = int(cs.get("max_up_delta", 0) or 0)
        b_dn = int(bs.get("max_down_delta", 0) or 0)
        c_dn = int(cs.get("max_down_delta", 0) or 0)
        add_metric("max_slew", f"+{b_up}%/-{b_dn}%", f"+{c_up}%/-{c_dn}%", "REGRESSION" if (c_up > b_up and c_up > 12) or (c_dn > b_dn and c_dn > 8) else "OK")
        if c_up > b_up and c_up > 12:
            add_reg("slew_up_regressed", "P1", f"max_up_delta worsened +{b_up}% -> +{c_up}% (>12% cap)")
        if c_dn > b_dn and c_dn > 8:
            add_reg("slew_down_regressed", "P1", f"max_down_delta worsened -{b_dn}% -> -{c_dn}% (>8% cap)")

        b_strk = int(bs.get("high_duty_low_rpm_streak", 0) or 0)
        c_strk = int(cs.get("high_duty_low_rpm_streak", 0) or 0)
        add_metric(
            "high_duty_low_rpm_streak",
            b_strk,
            c_strk,
            "REGRESSION" if (c_strk > b_strk and c_strk >= 3) else ("IMPROVED" if c_strk < b_strk else "OK"),
        )
        if c_strk > b_strk and c_strk >= 3:
            add_reg("thermal_low_rpm_streak_worsened", "P1", f"high_duty_low_rpm_streak worsened {b_strk} -> {c_strk}")
        elif c_strk < b_strk:
            add_imp("thermal_low_rpm_streak_reduced", f"high_duty_low_rpm_streak reduced {b_strk} -> {c_strk}")

        b_fs = str(bs.get("final_status", "?"))
        c_fs = str(cs.get("final_status", "?"))
        add_metric("final_status", b_fs, c_fs, "REGRESSION" if (b_fs == "OK" and c_fs != "OK") else "OK")
        if b_fs == "OK" and c_fs != "OK":
            add_reg("final_status_degraded", "P0", f"series final_status degraded {b_fs} -> {c_fs}")

    # COM6 serial boot-log regressions
    bser = base.get("serial_summary")
    cser = cur.get("serial_summary")
    if isinstance(bser, dict) and isinstance(cser, dict):
        b_rdy = bool(bser.get("ready_verified"))
        c_rdy = bool(cser.get("ready_verified"))
        add_metric("serial_ready_0x1ee_skip", b_rdy, c_rdy, "REGRESSION" if (b_rdy and not c_rdy) else "OK")
        if b_rdy and not c_rdy:
            add_reg("serial_ready_lost", "P0", "COM6 rm-fan ready / 0x1ee hard-skip banner lost")
        elif (not b_rdy) and c_rdy:
            add_imp("serial_ready_restored", "COM6 rm-fan ready / 0x1ee hard-skip banner restored")

        c_starts = int(cser.get("starts_logged", 0) or 0)
        b_starts = int(bser.get("starts_logged", 0) or 0)
        add_metric("serial_starts_logged", b_starts, c_starts, "REGRESSION" if (cur.get("expect_boot_silent") and c_starts > 0) else "OK")
        if cur.get("expect_boot_silent") and c_starts > 0:
            add_reg("serial_boot_silent_broken", "P0", f"boot-silent log recorded {c_starts} unsolicited fan starts")

    if regressions:
        diff_verdict = "REGRESSION"
    elif cur_verdict == "PASS":
        diff_verdict = "PASS"
    else:
        diff_verdict = "FAIL"

    return {
        "schema": DIFF_SCHEMA,
        "verdict": diff_verdict,
        "readonly": True,
        "mode": "compare",
        "base_label": base_label,
        "cur_label": cur_label,
        "base_schema": base_schema,
        "cur_schema": cur_schema,
        "regression_count": len(regressions),
        "improvement_count": len(improvements),
        "checks_passed": c_pass,
        "checks_failed": len(regressions) if regressions else c_fail,
        "diff_summary": {
            "base_verdict": base_verdict,
            "cur_verdict": cur_verdict,
            "base_checks_passed": b_pass,
            "cur_checks_passed": c_pass,
            "checks_passed_delta": c_pass - b_pass,
            "base_checks_failed": b_fail,
            "cur_checks_failed": c_fail,
            "checks_failed_delta": c_fail - b_fail,
        },
        "metric_deltas": metric_deltas,
        "regressions": regressions,
        "improvements": improvements,
    }


def run_offline_diff_suite() -> dict[str, Any]:
    """Deterministic offline cross-wave `--compare` regression test suite (`nx789j.fan.diff.v1`, Wave 17)."""
    import copy

    base_all = run_offline_suite("all")
    cur_all_exp = copy.deepcopy(base_all)
    cur_all_exp["checks_passed"] = base_all["checks_passed"] + 4

    pos_s, _ = _make_series_fixtures()
    q_lines, _ = pos_s["series_quiet_ramp_and_cooldown"]
    base_ser = verify_series(q_lines, sample_interval_ms=500, assume_unplugged=False)
    cur_ser_same = copy.deepcopy(base_ser)

    j_run, d_run, _ = _make_fixture("auto-running")
    cur_sng_ok = verify_telemetry(j_run, d_run, None, expect_profile="auto-running")
    base_sng_stalled = copy.deepcopy(cur_sng_ok)
    base_sng_stalled["verdict"] = "FAIL"
    base_sng_stalled["checks_failed"] = 1
    base_sng_stalled["telemetry"]["stalled"] = True
    base_sng_stalled["telemetry"]["status"] = "STALLED"

    j_w6, d_w6, r_w6 = _make_fixture("v58-wave6-live")
    j_w7, d_w7, r_w7 = _make_fixture("v58-wave7-live")
    j_w8, d_w8, r_w8 = _make_fixture("v58-wave8-live")
    base_w6_live = verify_telemetry(j_w6, d_w6, r_w6, expect_profile="v58-wave6-live")
    cur_w7_live = verify_telemetry(j_w7, d_w7, r_w7, expect_profile="v58-wave7-live")
    cur_w8_live = verify_telemetry(j_w8, d_w8, r_w8, expect_profile="v58-wave8-live")

    pos_cases = {
        "diff_all_expanded_pass": (base_all, cur_all_exp, "base_all", "cur_all_expanded"),
        "diff_series_steady_pass": (base_ser, cur_ser_same, "base_series", "cur_series"),
        "diff_stall_recovered_improvement": (base_sng_stalled, cur_sng_ok, "stalled_base", "recovered_cur"),
        "diff_v58w6_to_v58w7_live_pass": (base_w6_live, cur_w7_live, "v58-wave6-live", "v58-wave7-live"),
        "diff_v58w7_to_v58w8_live_pass": (cur_w7_live, cur_w8_live, "v58-wave7-live", "v58-wave8-live"),
    }

    # Negative regression guards (each MUST return verdict=="REGRESSION" with expected codes)
    cur_sng_fault = copy.deepcopy(cur_sng_ok)
    cur_sng_fault["verdict"] = "FAIL"
    cur_sng_fault["checks_failed"] = 2
    cur_sng_fault["telemetry"]["spmi_errors"] = 2
    cur_sng_fault["telemetry"]["broken"] = True
    cur_sng_fault["telemetry"]["dark_pause"] = True

    cur_ser_reg = copy.deepcopy(base_ser)
    cur_ser_reg["summary"]["max_up_delta"] = 18
    cur_ser_reg["summary"]["high_duty_low_rpm_streak"] = 4
    cur_ser_reg["summary"]["final_status"] = "DEGRADED"

    clean_com6 = (
        "[    2.418] rm-fan: ready (OFF at boot, 0 hw writes; "
        "pwm190=a611/o0 lpg1eb=a616/o0/s0xb clk=1 div=1 m=0 max=511 period=40000ns; 0x1ee hard-skipped)\n"
        "[   18.220] --- orderly restart requested by iOS ---\n"
    )
    base_com6 = verify_serial_log(clean_com6, expect_boot_silent=True)
    cur_com6_reg = copy.deepcopy(base_com6)
    cur_com6_reg["verdict"] = "FAIL"
    cur_com6_reg["serial_summary"]["ready_verified"] = False
    cur_com6_reg["serial_summary"]["starts_logged"] = 1

    cur_all_slip = copy.deepcopy(base_all)
    cur_all_slip["negative_guards"]["tamper_boot_nonzero_starts"] = "MISSED"

    neg_cases = [
        (
            "guard_diff_spmi_fault_regression",
            cur_sng_ok,
            cur_sng_fault,
            {"spmi_errors_increased", "hardware_fault_new", "dark_pause_reintroduced"},
        ),
        (
            "guard_diff_series_slew_thermal_regression",
            base_ser,
            cur_ser_reg,
            {"slew_up_regressed", "thermal_low_rpm_streak_worsened", "final_status_degraded"},
        ),
        (
            "guard_diff_serial_boot_regression",
            base_com6,
            cur_com6_reg,
            {"serial_ready_lost", "serial_boot_silent_broken"},
        ),
        (
            "guard_diff_negative_guard_slip",
            base_all,
            cur_all_slip,
            {"negative_guard_regressed"},
        ),
        (
            "guard_diff_schema_mismatch",
            base_ser,
            base_com6,
            {"schema_mismatch"},
        ),
    ]

    all_ok = True
    total_passed = 0
    total_failed = 0
    diff_suites: dict[str, Any] = {}
    metric_deltas: list[dict[str, str]] = []
    for name, (b_obj, c_obj, b_lbl, c_lbl) in pos_cases.items():
        r = compare_reports(b_obj, c_obj, base_label=b_lbl, cur_label=c_lbl)
        ok = r["verdict"] == "PASS" and r["regression_count"] == 0
        diff_suites[name] = {
            "verdict": "PASS" if ok else "FAIL",
            "regression_count": r["regression_count"],
            "improvement_count": r["improvement_count"],
        }
        metric_deltas.append({
            "metric": name,
            "base": r["diff_summary"]["base_verdict"],
            "cur": f"{r['diff_summary']['cur_verdict']} (imp={r['improvement_count']})",
            "status": "OK" if ok else "REGRESSION",
        })
        if ok:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    neg_results: dict[str, str] = {}
    for name, b_obj, c_obj, req_codes in neg_cases:
        r = compare_reports(b_obj, c_obj, base_label="base", cur_label=name)
        got_codes = {x["code"] for x in r["regressions"]}
        caught = r["verdict"] == "REGRESSION" and req_codes.issubset(got_codes)
        neg_results[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    return {
        "schema": DIFF_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "mode": "offline-fixture-diff-all",
        "base_label": "baseline_fixtures",
        "cur_label": "wave17_candidates",
        "regression_count": 0 if all_ok else total_failed,
        "improvement_count": sum(v["improvement_count"] for v in diff_suites.values()),
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "diff_summary": {
            "base_verdict": "PASS",
            "cur_verdict": "PASS" if all_ok else "FAIL",
            "base_checks_passed": total_passed,
            "cur_checks_passed": total_passed,
            "checks_passed_delta": 0,
            "base_checks_failed": 0,
            "cur_checks_failed": total_failed,
            "checks_failed_delta": total_failed,
        },
        "diff_suites": diff_suites,
        "metric_deltas": metric_deltas,
        "negative_guards": neg_results,
        "regressions": [],
        "improvements": [{"code": "offline_diff_suite_verified", "detail": f"{len(pos_cases)} positive diffs + {len(neg_cases)} regression guards caught"}],
    }


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _fmt_dc(dc: Any) -> str:
    if _is_strict_int(dc):
        return f"{dc / 10.0:.1f} C"
    return "n/a"


def _fmt_delta_dc(dc: Any) -> str:
    if _is_strict_int(dc):
        return f"{dc / 10.0:+.1f} C"
    return "n/a"


def _render_svg_waveform(samples: list[dict[str, Any]]) -> str:
    """Render self-contained inline dual-axis Duty (%) + RPM SVG chart (zero JS/CDN)."""
    valid_samples = [
        s for s in samples
        if isinstance(s, dict) and _is_strict_int(s.get("duty")) and _is_strict_int(s.get("rpm"))
    ]
    if not valid_samples:
        return (
            '<svg viewBox="0 0 720 110" width="100%" role="img" aria-label="No telemetry waveform">'
            '<rect x="0" y="0" width="720" height="110" rx="10" fill="#0f172a"/>'
            '<text x="360" y="60" text-anchor="middle" fill="#94a3b8" font-family="monospace" font-size="13">'
            'No numeric telemetry samples available for waveform chart</text></svg>'
        )

    if len(valid_samples) == 1:
        s = valid_samples[0]
        duty = max(0, min(100, s["duty"]))
        rpm = max(0, min(60000, s["rpm"]))
        rpm_pct = min(100.0, (rpm / 23000.0) * 100.0)
        d_w = int(round(duty * 4.8))
        r_w = int(round(rpm_pct * 4.8))
        return (
            '<svg viewBox="0 0 720 140" width="100%" role="img" aria-label="Fan snapshot gauges">'
            '<rect x="0" y="0" width="720" height="140" rx="10" fill="#0f172a"/>'
            '<text x="20" y="28" fill="#e2e8f0" font-family="sans-serif" font-size="13" font-weight="600">'
            'Single-Snapshot Telemetry Gauge</text>'
            '<text x="20" y="62" fill="#38bdf8" font-family="monospace" font-size="12">PWM Duty</text>'
            '<rect x="120" y="48" width="480" height="18" rx="4" fill="#1e293b"/>'
            f'<rect x="120" y="48" width="{d_w}" height="18" rx="4" fill="#38bdf8"/>'
            f'<text x="612" y="62" fill="#e2e8f0" font-family="monospace" font-size="12">{duty}%</text>'
            '<text x="20" y="102" fill="#fbbf24" font-family="monospace" font-size="12">Hall RPM</text>'
            '<rect x="120" y="88" width="480" height="18" rx="4" fill="#1e293b"/>'
            f'<rect x="120" y="88" width="{r_w}" height="18" rx="4" fill="#fbbf24"/>'
            f'<text x="612" y="102" fill="#e2e8f0" font-family="monospace" font-size="12">{rpm} RPM</text>'
            '</svg>'
        )

    w, h = 720, 250
    pl, pr, pt, pb = 54, 68, 34, 34
    cw = w - pl - pr
    ch = h - pt - pb
    n = len(valid_samples)
    peak_rpm = max(s["rpm"] for s in valid_samples)
    rpm_ceil = max(24000, ((peak_rpm + 3999) // 4000) * 4000)

    def px(i: int) -> float:
        return pl + (cw * i) / max(1, n - 1)

    def py_duty(d: int) -> float:
        return pt + ch - (ch * max(0, min(100, d))) / 100.0

    def py_rpm(r: int) -> float:
        return pt + ch - (ch * max(0, min(rpm_ceil, r))) / float(rpm_ceil)

    parts: list[str] = [
        f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="Dual-axis Duty and RPM waveform">',
        f'<rect x="0" y="0" width="{w}" height="{h}" rx="10" fill="#0f172a"/>',
        '<text x="20" y="21" fill="#e2e8f0" font-family="sans-serif" font-size="12" font-weight="600">'
        'Dual-Axis Waveform: PWM Duty (%) vs Hall Tachometer (RPM)</text>',
        '<rect x="470" y="11" width="12" height="4" fill="#38bdf8"/>'
        '<text x="486" y="17" fill="#38bdf8" font-family="monospace" font-size="11">Duty (%)</text>',
        '<rect x="565" y="11" width="12" height="4" fill="#fbbf24"/>'
        '<text x="581" y="17" fill="#fbbf24" font-family="monospace" font-size="11">RPM</text>',
    ]

    for pct in (0, 25, 50, 75, 100):
        y = py_duty(pct)
        rpm_lbl = int(round((rpm_ceil * pct) / 100.0))
        parts.append(f'<line x1="{pl}" y1="{y:.1f}" x2="{w - pr}" y2="{y:.1f}" stroke="#1e293b" stroke-width="1"/>')
        parts.append(
            f'<text x="{pl - 8}" y="{y + 4:.1f}" text-anchor="end" fill="#38bdf8" font-family="monospace" font-size="10">{pct}%</text>'
        )
        parts.append(
            f'<text x="{w - pr + 8}" y="{y + 4:.1f}" text-anchor="start" fill="#fbbf24" font-family="monospace" font-size="10">{rpm_lbl}</text>'
        )

    if any(s.get("low_batt_cap") for s in valid_samples):
        y65 = py_duty(65)
        parts.append(
            f'<line x1="{pl}" y1="{y65:.1f}" x2="{w - pr}" y2="{y65:.1f}" stroke="#f87171" stroke-width="1" stroke-dasharray="4,3"/>'
        )
        parts.append(
            f'<text x="{pl + 6}" y="{y65 - 4:.1f}" fill="#f87171" font-family="monospace" font-size="10">Low-Batt Cap 65%</text>'
        )

    duty_pts = " ".join(f"{px(i):.1f},{py_duty(s['duty']):.1f}" for i, s in enumerate(valid_samples))
    rpm_pts = " ".join(f"{px(i):.1f},{py_rpm(s['rpm']):.1f}" for i, s in enumerate(valid_samples))
    parts.append(f'<polyline fill="none" stroke="#38bdf8" stroke-width="2.5" points="{duty_pts}"/>')
    parts.append(f'<polyline fill="none" stroke="#fbbf24" stroke-width="2" stroke-dasharray="5,3" points="{rpm_pts}"/>')

    for i, s in enumerate(valid_samples):
        x = px(i)
        yd = py_duty(s["duty"])
        yr = py_rpm(s["rpm"])
        tip = _esc(f"t{i}: duty={s['duty']}% rpm={s['rpm']} mode={s.get('mode','?')} status={s.get('status','?')}")
        parts.append(f'<circle cx="{x:.1f}" cy="{yd:.1f}" r="3.2" fill="#38bdf8"><title>{tip}</title></circle>')
        parts.append(f'<circle cx="{x:.1f}" cy="{yr:.1f}" r="2.8" fill="#fbbf24"><title>{tip}</title></circle>')
        if n <= 16 or i in (0, n // 2, n - 1):
            parts.append(
                f'<text x="{x:.1f}" y="{h - 12}" text-anchor="middle" fill="#94a3b8" font-family="monospace" font-size="10">t{i}</text>'
            )

    parts.append("</svg>")
    return "".join(parts)


def compute_wave_trend(entries: list[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    """Strictly read-only multi-wave 3-way trend evolution (`nx789j.fan.trend.v1`, Wave 23)."""
    if len(entries) < 2:
        raise ValueError(f"--trend requires at least 2 verdict JSON files, got {len(entries)}")

    rows: list[dict[str, Any]] = []
    regressions: list[dict[str, str]] = []
    improvements: list[dict[str, str]] = []

    def add_reg(code: str, severity: str, detail: str) -> None:
        regressions.append({"code": code, "severity": severity, "detail": detail})

    def add_imp(code: str, detail: str) -> None:
        improvements.append({"code": code, "detail": detail})

    for idx, (label, obj) in enumerate(entries):
        if not isinstance(obj, dict):
            add_reg("invalid_wave_entry", "P0", f"wave[{idx}] ({label}) is not a JSON object")
            continue
        sch = str(obj.get("schema", "unknown"))
        if sch not in VALID_COMPARE_SCHEMAS:
            add_reg("unsupported_schema", "P0", f"wave[{idx}] ({label}) has unsupported schema={sch}")
        if obj.get("readonly") is not True:
            add_reg("readonly_guard_lost", "P0", f"wave[{idx}] ({label}) readonly={obj.get('readonly')!r}")

        ver = str(obj.get("verdict", "FAIL"))
        c_pass = int(obj.get("checks_passed", 0) or 0)
        c_fail = int(obj.get("checks_failed", 0) or 0)
        tot = c_pass + c_fail
        pass_rate = round((c_pass * 100.0) / tot, 1) if tot > 0 else 0.0

        telem = obj.get("telemetry") if isinstance(obj.get("telemetry"), dict) else None
        summ = obj.get("summary") if isinstance(obj.get("summary"), dict) else None

        spmi_err = int(telem.get("spmi_errors", 0) or 0) if telem else 0
        dark_pause = bool(telem.get("dark_pause")) if telem else False
        broken = bool(telem.get("broken")) if telem else False
        duty = telem.get("duty") if telem is not None else (summ.get("duty_max") if summ is not None else None)
        rpm = telem.get("rpm") if telem is not None else (summ.get("rpm_max") if summ is not None else None)
        spin_min = telem.get("spin_min") if telem is not None else (summ.get("final_spin_min") if summ is not None else None)
        rpm_eff: float | None = None
        if isinstance(duty, int) and duty > 0 and isinstance(rpm, int):
            rpm_eff = round(rpm / float(duty), 1)
        soc_dc = telem.get("soc_dc") if telem is not None else None
        batt_dc = telem.get("batt_dc") if telem is not None else None
        batt_soc = telem.get("batt_soc") if telem is not None else None

        row = {
            "wave": label,
            "schema": sch,
            "verdict": ver,
            "checks_passed": c_pass,
            "checks_failed": c_fail,
            "pass_rate_pct": pass_rate,
            "spmi_errors": spmi_err,
            "dark_pause": dark_pause,
            "broken": broken,
            "duty": duty,
            "rpm": rpm,
            "rpm_efficiency": rpm_eff,
            "spin_min": spin_min,
            "soc_dc": soc_dc,
            "batt_dc": batt_dc,
            "batt_soc": batt_soc,
        }
        if rows:
            prev = rows[-1]
            if prev["verdict"] == "PASS" and ver != "PASS":
                add_reg("trend_verdict_regressed", "P0", f"{prev['wave']} -> {label}: verdict PASS -> {ver}")
            elif prev["verdict"] != "PASS" and ver == "PASS":
                add_imp("trend_verdict_recovered", f"{prev['wave']} -> {label}: verdict {prev['verdict']} -> PASS")

            if spmi_err > prev["spmi_errors"]:
                add_reg("trend_spmi_errors_increased", "P0", f"{prev['wave']} -> {label}: spmi_errors {prev['spmi_errors']} -> {spmi_err}")
            elif prev["spmi_errors"] > 0 and spmi_err == 0:
                add_imp("trend_spmi_errors_cleared", f"{prev['wave']} -> {label}: spmi_errors {prev['spmi_errors']} -> 0")

            if (not prev["dark_pause"]) and dark_pause:
                add_reg("trend_dark_pause_reintroduced", "P0", f"{prev['wave']} -> {label}: dark_pause reintroduced (False -> True)")
            if (not prev["broken"]) and broken:
                add_reg("trend_hardware_fault_new", "P0", f"{prev['wave']} -> {label}: broken tripped (False -> True)")

            p_duty = prev.get("duty")
            p_eff = prev.get("rpm_efficiency")
            if (
                isinstance(p_duty, int) and p_duty >= 70
                and isinstance(duty, int) and duty >= 70
                and isinstance(p_eff, (int, float)) and p_eff >= 150.0
                and isinstance(rpm_eff, (int, float)) and rpm_eff < (p_eff * 0.65)
            ):
                add_reg(
                    "trend_rpm_efficiency_collapsed",
                    "P1",
                    f"{prev['wave']} -> {label}: rpm_efficiency dropped {p_eff:.1f} -> {rpm_eff:.1f} RPM/% at duty={duty}%",
                )
            elif (
                isinstance(p_eff, (int, float)) and p_eff < 140.0
                and isinstance(rpm_eff, (int, float)) and rpm_eff >= 180.0
            ):
                add_imp(
                    "trend_rpm_efficiency_recovered",
                    f"{prev['wave']} -> {label}: rpm_efficiency recovered {p_eff:.1f} -> {rpm_eff:.1f} RPM/%",
                )

            if prev["schema"] == sch and c_pass > prev["checks_passed"] and c_fail <= prev["checks_failed"]:
                add_imp("trend_checks_expanded", f"{prev['wave']} -> {label}: checks_passed {prev['checks_passed']} -> {c_pass}")
        rows.append(row)

    pass_waves = sum(1 for r in rows if r["verdict"] == "PASS")
    fail_waves = len(rows) - pass_waves
    eff_vals = [float(r["rpm_efficiency"]) for r in rows if isinstance(r["rpm_efficiency"], (int, float))]
    spin_vals = [int(r["spin_min"]) for r in rows if isinstance(r["spin_min"], int)]
    spmi_max = max((int(r["spmi_errors"]) for r in rows), default=0)
    latest_pass = bool(rows) and rows[-1]["verdict"] == "PASS"

    if regressions:
        trend_verdict = "REGRESSION"
    elif latest_pass:
        trend_verdict = "PASS"
    else:
        trend_verdict = "FAIL"

    return {
        "schema": TREND_SCHEMA,
        "verdict": trend_verdict,
        "readonly": True,
        "mode": "trend",
        "wave_count": len(rows),
        "regression_count": len(regressions),
        "improvement_count": len(improvements),
        "checks_passed": rows[-1]["checks_passed"] if rows else 0,
        "checks_failed": len(regressions) if regressions else (rows[-1]["checks_failed"] if rows else 1),
        "trend_summary": {
            "wave_count": len(rows),
            "pass_waves": pass_waves,
            "fail_waves": fail_waves,
            "first_wave": rows[0]["wave"] if rows else "?",
            "latest_wave": rows[-1]["wave"] if rows else "?",
            "checks_passed_delta": (rows[-1]["checks_passed"] - rows[0]["checks_passed"]) if len(rows) >= 2 else 0,
            "spmi_errors_max": spmi_max,
            "max_spin_min": max(spin_vals) if spin_vals else 0,
            "rpm_efficiency_latest": eff_vals[-1] if eff_vals else None,
            "rpm_efficiency_min": min(eff_vals) if eff_vals else None,
            "rpm_efficiency_max": max(eff_vals) if eff_vals else None,
        },
        "rows": rows,
        "regressions": regressions,
        "improvements": improvements,
    }


TREND_CSV_COLUMNS = (
    "wave",
    "schema",
    "verdict",
    "checks_passed",
    "checks_failed",
    "pass_rate_pct",
    "spmi_errors",
    "dark_pause",
    "broken",
    "duty",
    "rpm",
    "rpm_efficiency",
    "spin_min",
    "soc_dc",
    "batt_dc",
    "batt_soc",
)


def _natural_wave_sort_key(path: Path) -> tuple[tuple[int, int | str], ...]:
    """Natural alphanumeric sort key so `v58-wave6` < `v58-wave7` < `v58-wave10` (Wave 26)."""
    parts = re.split(r"(\d+)", path.stem.lower())
    out: list[tuple[int, int | str]] = []
    for tok in parts:
        if not tok:
            continue
        if tok.isdigit():
            out.append((0, int(tok)))
        else:
            out.append((1, tok))
    return tuple(out)


def load_trend_dir_entries(trend_dir: Path) -> list[tuple[str, dict[str, Any]]]:
    """Strictly read-only natural-order discovery of >=2 fan verdict JSONs inside `trend_dir` (Wave 26)."""
    if not trend_dir.is_dir():
        raise FileNotFoundError(f"--trend-dir directory not found: {trend_dir}")
    entries: list[tuple[str, dict[str, Any]]] = []
    for fp in sorted(trend_dir.glob("*.json"), key=_natural_wave_sort_key):
        if fp.is_symlink() or not fp.is_file() or fp.name == "bundle_manifest.json":
            continue
        try:
            obj = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:
            continue
        if isinstance(obj, dict) and str(obj.get("schema", "")) in VALID_COMPARE_SCHEMAS:
            entries.append((fp.stem, obj))
    if len(entries) < 2:
        raise ValueError(f"--trend-dir {trend_dir} contains fewer than 2 valid fan verdict JSONs (found {len(entries)})")
    return entries


def render_trend_csv(verdict: dict[str, Any]) -> str:
    """Render pure-LF RFC-4180 CSV trend ledger from a `nx789j.fan.trend.v1` verdict (Wave 26)."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(TREND_CSV_COLUMNS)
    for row in verdict.get("rows") or []:
        if not isinstance(row, dict):
            continue
        writer.writerow(["" if row.get(col) is None else row.get(col) for col in TREND_CSV_COLUMNS])
    return buf.getvalue()


def run_offline_trend_suite() -> dict[str, Any]:
    """Deterministic offline multi-wave trend suite (`nx789j.fan.trend.v1`, Wave 23)."""
    import copy

    j_w6, d_w6, r_w6 = _make_fixture("v58-wave6-live")
    j_w7, d_w7, r_w7 = _make_fixture("v58-wave7-live")
    j_w8, d_w8, r_w8 = _make_fixture("v58-wave8-live")
    v_w6 = verify_telemetry(j_w6, d_w6, r_w6, expect_profile="v58-wave6-live", efficiency_text=_make_efficiency_text_from_json(j_w6))
    v_w7 = verify_telemetry(j_w7, d_w7, r_w7, expect_profile="v58-wave7-live", efficiency_text=_make_efficiency_text_from_json(j_w7))
    v_w8 = verify_telemetry(j_w8, d_w8, r_w8, expect_profile="v58-wave8-live", efficiency_text=_make_efficiency_text_from_json(j_w8))

    j_run, d_run, _ = _make_fixture("auto-running")
    v_run1 = verify_telemetry(j_run, d_run, None, expect_profile="auto-running")
    v_run2 = copy.deepcopy(v_run1)
    v_run2["telemetry"]["duty"] = 75
    v_run2["telemetry"]["want_duty"] = 75
    v_run2["telemetry"]["auto_duty"] = 75
    v_run2["telemetry"]["rpm"] = 16500
    v_run2["telemetry"]["spin_min"] = 42
    v_run3 = copy.deepcopy(v_run2)
    v_run3["telemetry"]["duty"] = 85
    v_run3["telemetry"]["want_duty"] = 85
    v_run3["telemetry"]["auto_duty"] = 85
    v_run3["telemetry"]["rpm"] = 18700
    v_run3["telemetry"]["spin_min"] = 95

    pos_specs = (
        ("trend_v58_3wave_live_silicon", [("v58-wave6-live", v_w6), ("v58-wave7-live", v_w7), ("v58-wave8-live", v_w8)]),
        ("trend_3wave_thermal_efficiency", [("wave21-run", v_run1), ("wave22-run", v_run2), ("wave23-run", v_run3)]),
    )

    v_spmi_bad = copy.deepcopy(v_w7)
    v_spmi_bad["telemetry"]["spmi_errors"] = 2
    v_spmi_bad["verdict"] = "FAIL"
    v_spmi_bad["checks_failed"] = 1

    v_dark_bad = copy.deepcopy(v_w7)
    v_dark_bad["telemetry"]["dark_pause"] = True
    v_dark_bad["verdict"] = "FAIL"
    v_dark_bad["checks_failed"] = 1

    v_eff_bad = copy.deepcopy(v_run3)
    v_eff_bad["telemetry"]["duty"] = 85
    v_eff_bad["telemetry"]["rpm"] = 7200  # 84.7 RPM/% vs 220.0 RPM/% -> -61.5% collapse!

    neg_specs = (
        ("tamper_trend_spmi_regression", [("v58-wave6-live", v_w6), ("v58-wave7-spmi-err", v_spmi_bad)], "trend_spmi_errors_increased"),
        ("tamper_trend_dark_pause_reintroduced", [("v58-wave6-live", v_w6), ("v58-wave7-dark", v_dark_bad)], "trend_dark_pause_reintroduced"),
        ("tamper_trend_rpm_efficiency_collapse", [("wave22-run", v_run2), ("wave23-dusty", v_eff_bad)], "trend_rpm_efficiency_collapsed"),
    )

    all_ok = True
    total_passed = 0
    total_failed = 0
    trend_suites: dict[str, Any] = {}
    neg_results: dict[str, str] = {}
    preview_rows: list[dict[str, Any]] = []
    preview_summary: dict[str, Any] = {}

    for name, entries in pos_specs:
        res = compute_wave_trend(entries)
        ok = res["verdict"] == "PASS" and res["regression_count"] == 0
        trend_suites[name] = {
            "verdict": res["verdict"],
            "wave_count": res["wave_count"],
            "regression_count": res["regression_count"],
            "improvement_count": res["improvement_count"],
            "max_spin_min": res["trend_summary"]["max_spin_min"],
            "rpm_efficiency_latest": res["trend_summary"]["rpm_efficiency_latest"],
        }
        if name == "trend_3wave_thermal_efficiency":
            preview_rows = res["rows"]
            preview_summary = res["trend_summary"]
        if ok:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    for name, entries, req_code in neg_specs:
        res = compute_wave_trend(entries)
        codes = {r["code"] for r in res["regressions"]}
        caught = res["verdict"] == "REGRESSION" and req_code in codes
        neg_results[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False

    return {
        "schema": TREND_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "mode": "offline-fixture-trend-all",
        "wave_count": len(preview_rows),
        "regression_count": 0 if all_ok else total_failed,
        "improvement_count": sum(s["improvement_count"] for s in trend_suites.values()),
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "trend_summary": preview_summary,
        "rows": preview_rows,
        "trend_suites": trend_suites,
        "negative_guards": neg_results,
    }


def _render_trend_svg(verdict: dict[str, Any]) -> str:
    """Render standalone zero-JS inline dark-theme SVG multi-wave trend chart (Wave 23)."""
    rows = verdict.get("rows") or []
    w, h = 640, 185
    if not rows:
        return (
            f'<svg viewBox="0 0 {w} {h}" '
            'style="width:100%;max-width:640px;background:#0f172a;border-radius:10px;">'
            '<text x="20" y="95" fill="#94a3b8" font-family="monospace" font-size="13">'
            'No wave rows available for trend chart</text></svg>'
        )
    max_pass = max(max(int(r.get("checks_passed", 0) or 0) for r in rows), 1)
    n = len(rows)
    left, right, top, bottom = 52, 595, 36, 146
    span_w = max(right - left, 1)
    bar_slot = span_w / float(n)
    bar_w = max(18.0, min(64.0, bar_slot * 0.56))
    parts = [
        f'<svg viewBox="0 0 {w} {h}" '
        'style="width:100%;max-width:640px;background:#0f172a;border-radius:10px;border:1px solid #1e293b;">',
        '<text x="20" y="22" fill="#e2e8f0" font-family="monospace" font-size="12" font-weight="700">'
        'Multi-Wave Evolution (Checks PASS / RPM Efficiency / SPMI Errors)</text>',
        f'<line x1="{left}" y1="{bottom}" x2="{right}" y2="{bottom}" stroke="#334155" stroke-width="1"/>',
    ]
    eff_pts: list[str] = []
    for idx, r in enumerate(rows):
        cx = left + (idx + 0.5) * bar_slot
        bx = cx - bar_w / 2.0
        cp = int(r.get("checks_passed", 0) or 0)
        bh = int(round((bottom - top) * (cp / float(max_pass))))
        by = bottom - bh
        fill = "#4ade80" if r.get("verdict") == "PASS" else "#f87171"
        lbl = _esc(str(r.get("wave", f"w{idx}"))[:14])
        eff = r.get("rpm_efficiency")
        eff_txt = f"{eff:.0f}r/%" if isinstance(eff, (int, float)) else "idle"
        parts.append(f'<rect x="{bx:.1f}" y="{by}" width="{bar_w:.1f}" height="{max(bh, 4)}" rx="4" fill="{fill}"/>')
        parts.append(f'<text x="{cx:.1f}" y="{max(by - 5, 34)}" text-anchor="middle" fill="#e2e8f0" font-family="monospace" font-size="10">{cp} ({_esc(eff_txt)})</text>')
        parts.append(f'<text x="{cx:.1f}" y="{bottom + 16}" text-anchor="middle" fill="#94a3b8" font-family="monospace" font-size="10">{lbl}</text>')
        if isinstance(eff, (int, float)):
            ey = bottom - int(round((bottom - top) * min(float(eff), 260.0) / 260.0))
            eff_pts.append(f"{cx:.1f},{ey}")
    if len(eff_pts) >= 2:
        parts.append(f'<polyline fill="none" stroke="#38bdf8" stroke-width="2" points="{" ".join(eff_pts)}"/>')
    parts.append('</svg>')
    return "".join(parts)


def _render_diff_svg(verdict: dict[str, Any]) -> str:
    """Render self-contained inline SVG bar summary for cross-wave diff reports (zero JS/CDN)."""
    ds = verdict.get("diff_summary") or {}
    b_pass = max(0, int(ds.get("base_checks_passed", 0) or 0))
    c_pass = max(0, int(ds.get("cur_checks_passed", 0) or 0))
    regs = max(0, int(verdict.get("regression_count", 0) or 0))
    imps = max(0, int(verdict.get("improvement_count", 0) or 0))
    scale = max(1, b_pass, c_pass, regs, imps)
    bw = int(round((b_pass / float(scale)) * 420.0))
    cw = int(round((c_pass / float(scale)) * 420.0))
    rw = int(round((regs / float(scale)) * 420.0))
    iw = int(round((imps / float(scale)) * 420.0))
    return (
        '<svg viewBox="0 0 720 170" width="100%" role="img" aria-label="Cross-wave diff summary">'
        '<rect x="0" y="0" width="720" height="170" rx="10" fill="#0f172a"/>'
        '<text x="20" y="26" fill="#e2e8f0" font-family="sans-serif" font-size="13" font-weight="600">'
        'Cross-Wave Diff Summary (Base vs Current)</text>'
        '<text x="20" y="58" fill="#94a3b8" font-family="monospace" font-size="11">Base PASS</text>'
        '<rect x="135" y="46" width="420" height="14" rx="4" fill="#1e293b"/>'
        f'<rect x="135" y="46" width="{bw}" height="14" rx="4" fill="#38bdf8"/>'
        f'<text x="568" y="58" fill="#e2e8f0" font-family="monospace" font-size="11">{b_pass}</text>'
        '<text x="20" y="88" fill="#94a3b8" font-family="monospace" font-size="11">Current PASS</text>'
        '<rect x="135" y="76" width="420" height="14" rx="4" fill="#1e293b"/>'
        f'<rect x="135" y="76" width="{cw}" height="14" rx="4" fill="#4ade80"/>'
        f'<text x="568" y="88" fill="#e2e8f0" font-family="monospace" font-size="11">{c_pass}</text>'
        '<text x="20" y="118" fill="#94a3b8" font-family="monospace" font-size="11">Improvements</text>'
        '<rect x="135" y="106" width="420" height="14" rx="4" fill="#1e293b"/>'
        f'<rect x="135" y="106" width="{iw}" height="14" rx="4" fill="#22c55e"/>'
        f'<text x="568" y="118" fill="#4ade80" font-family="monospace" font-size="11">{imps}</text>'
        '<text x="20" y="148" fill="#94a3b8" font-family="monospace" font-size="11">Regressions</text>'
        '<rect x="135" y="136" width="420" height="14" rx="4" fill="#1e293b"/>'
        f'<rect x="135" y="136" width="{rw}" height="14" rx="4" fill="#f87171"/>'
        f'<text x="568" y="148" fill="#f87171" font-family="monospace" font-size="11">{regs}</text>'
        '</svg>'
    )


def render_report_html(verdict: dict[str, Any], samples: list[dict[str, Any]] | None = None) -> str:
    """Render standalone zero-CDN XSS-safe dark HTML diagnostic report (pure LF)."""
    v_str = str(verdict.get("verdict", "FAIL"))
    badge_bg = "#16a34a" if v_str == "PASS" else "#dc2626"
    mode = verdict.get("mode") or verdict.get("profile") or "single"
    passed = verdict.get("checks_passed", 0)
    failed = verdict.get("checks_failed", 0)
    sample_list = samples if samples is not None else []
    if not sample_list and isinstance(verdict.get("telemetry"), dict):
        sample_list = [verdict["telemetry"]]

    serial_summary = verdict.get("serial_summary")
    diff_summary = verdict.get("diff_summary")
    trend_summary = verdict.get("trend_summary")
    if isinstance(diff_summary, dict):
        svg_html = f'<div class="chart">{_render_diff_svg(verdict)}</div>\n'
    elif isinstance(trend_summary, dict):
        svg_html = f'<div class="chart">{_render_trend_svg(verdict)}</div>\n'
    elif bool(sample_list) or (
        not isinstance(serial_summary, dict)
        and not isinstance(verdict.get("serial_suites"), dict)
        and verdict.get("schema") != BUNDLE_VERIFY_SCHEMA
    ):
        svg_html = f'<div class="chart">{_render_svg_waveform(sample_list)}</div>\n'
    else:
        svg_html = ""

    cards: list[tuple[str, str]] = [
        ("Verdict", v_str),
        ("Mode", str(mode)),
        ("Read-Only Guard", "ENFORCED" if verdict.get("readonly") else "UNKNOWN"),
        ("Checks", f"{passed} PASS / {failed} FAIL"),
    ]
    com7_tr = verdict.get("com7_transport")
    if isinstance(com7_tr, dict):
        cards.append((
            "COM7 Transport",
            f"calls={com7_tr.get('calls', 0)} retries={com7_tr.get('transient_retries_used', 0)}/{com7_tr.get('retries_configured', 0)}",
        ))
    if verdict.get("schema") == BUNDLE_VERIFY_SCHEMA:
        cards.append(("Manifest Verdict", str(verdict.get("manifest_verdict") or "UNKNOWN")))
        cards.append(("Require Pass", "YES" if verdict.get("require_pass") else "NO"))
    summary = verdict.get("summary")
    telem = verdict.get("telemetry")
    if isinstance(diff_summary, dict):
        cards.extend([
            ("Base -> Cur", f"{diff_summary.get('base_verdict', '?')} -> {diff_summary.get('cur_verdict', '?')}"),
            ("Checks Delta", f"{diff_summary.get('checks_passed_delta', 0):+d} pass / {diff_summary.get('checks_failed_delta', 0):+d} fail"),
            ("Regressions", str(verdict.get("regression_count", 0))),
            ("Improvements", str(verdict.get("improvement_count", 0))),
        ])
    elif isinstance(trend_summary, dict):
        eff_l = trend_summary.get("rpm_efficiency_latest")
        cards.extend([
            ("Waves (PASS/Total)", f"{trend_summary.get('pass_waves', 0)}/{trend_summary.get('wave_count', 0)}"),
            ("Max Spin / SPMI Err", f"{trend_summary.get('max_spin_min', 0)}m / {trend_summary.get('spmi_errors_max', 0)}"),
            ("RPM Efficiency", f"{eff_l:.1f} RPM/%" if isinstance(eff_l, (int, float)) else "idle"),
            ("Regressions / Impr", f"{verdict.get('regression_count', 0)} / {verdict.get('improvement_count', 0)}"),
        ])
    elif isinstance(summary, dict):
        cards.extend([
            ("Duty Range", f"{summary.get('duty_min', 0)}% .. {summary.get('duty_max', 0)}%"),
            ("RPM Range", f"{summary.get('rpm_min', 0)} .. {summary.get('rpm_max', 0)}"),
            ("Max Slew", f"+{summary.get('max_up_delta', 0)}% / -{summary.get('max_down_delta', 0)}%"),
            (
                "Thermal Delta",
                f"SoC {_fmt_delta_dc(summary.get('soc_delta_dc'))} | Batt {_fmt_delta_dc(summary.get('batt_delta_dc'))}",
            ),
            ("Final Status / Spin", f"{summary.get('final_status', '?')} / {summary.get('final_spin_min', 0)} min"),
        ])
    elif isinstance(serial_summary, dict):
        cards.extend([
            ("COM6 Ready Banner", "VERIFIED (0x1ee skip)" if serial_summary.get("ready_verified") else "MISSING"),
            ("rm-fan Log Lines", str(serial_summary.get("rm_fan_lines", 0))),
            ("Starts / Stops", f"{serial_summary.get('starts_logged', 0)} / {serial_summary.get('stops_logged', 0)}"),
            (
                "Kicks / Recov / Orderly",
                f"{serial_summary.get('kick_retries_logged', 0)} / "
                f"{serial_summary.get('stall_recoveries_logged', 0)} / "
                f"{'YES' if serial_summary.get('orderly_shutdown') else 'NO'}",
            ),
        ])
    elif isinstance(telem, dict):
        cards.extend([
            ("Status / Mode", f"{telem.get('status', '?')} / {telem.get('mode', '?')}"),
            ("PWM / RPM", f"{telem.get('duty', 0)}% / {telem.get('rpm', 0)} RPM"),
            ("Thermal", f"SoC {_fmt_dc(telem.get('soc_dc'))} | Batt {_fmt_dc(telem.get('batt_dc'))}"),
            ("Wear / Advice", f"spin={telem.get('spin_min', 0)}m | {telem.get('advice', '?')}"),
        ])

    card_html = "".join(
        f'<div class="card"><div class="lbl">{_esc(k)}</div><div class="val">{_esc(v)}</div></div>'
        for k, v in cards
    )

    err_html = ""
    if verdict.get("error"):
        err_html = f'<div class="err"><strong>Error:</strong> {_esc(verdict["error"])}</div>'

    tables_html: list[str] = []
    if isinstance(verdict.get("regressions"), list) and verdict["regressions"]:
        rows = "".join(
            f'<tr><td>{_esc(r.get("code"))}</td>'
            f'<td class="bad">{_esc(r.get("severity", "P0"))}</td>'
            f'<td>{_esc(r.get("detail", ""))}</td></tr>'
            for r in verdict["regressions"]
        )
        tables_html.append(
            '<h2>Regressions Detected</h2>'
            '<table><thead><tr><th>Code</th><th>Severity</th><th>Detail</th></tr></thead>'
            f'<tbody>{rows}</tbody></table>'
        )
    if isinstance(verdict.get("improvements"), list) and verdict["improvements"]:
        rows = "".join(
            f'<tr><td class="ok">{_esc(imp.get("code"))}</td>'
            f'<td>{_esc(imp.get("detail", ""))}</td></tr>'
            for imp in verdict["improvements"]
        )
        tables_html.append(
            '<h2>Improvements</h2>'
            '<table><thead><tr><th>Code</th><th>Detail</th></tr></thead>'
            f'<tbody>{rows}</tbody></table>'
        )
    if isinstance(verdict.get("metric_deltas"), list) and verdict["metric_deltas"]:
        rows = "".join(
            f'<tr><td>{_esc(m.get("metric"))}</td>'
            f'<td>{_esc(m.get("base"))}</td>'
            f'<td>{_esc(m.get("cur"))}</td>'
            f'<td class="{"bad" if m.get("status") == "REGRESSION" else "ok"}">{_esc(m.get("status"))}</td></tr>'
            for m in verdict["metric_deltas"]
        )
        tables_html.append(
            f'<h2>Cross-Wave Metric Deltas ({_esc(verdict.get("base_label", "base"))} vs {_esc(verdict.get("cur_label", "current"))})</h2>'
            '<table><thead><tr><th>Metric</th><th>Base</th><th>Current</th><th>Status</th></tr></thead>'
            f'<tbody>{rows}</tbody></table>'
        )
    if isinstance(verdict.get("checks"), list) and verdict["checks"]:
        rows = "".join(
            f'<tr><td>{_esc(c.get("name"))}</td>'
            f'<td class="{"ok" if c.get("ok") else "bad"}">{"PASS" if c.get("ok") else "FAIL"}</td>'
            f'<td>{_esc(c.get("detail", ""))}</td></tr>'
            for c in verdict["checks"]
        )
        tables_html.append(
            '<h2>Verification Checks</h2>'
            '<table><thead><tr><th>Check</th><th>Result</th><th>Detail</th></tr></thead>'
            f'<tbody>{rows}</tbody></table>'
        )
    if isinstance(verdict.get("profiles"), dict):
        rows = "".join(
            f'<tr><td>{_esc(k)}</td>'
            f'<td class="{"ok" if v.get("verdict") == "PASS" else "bad"}">{_esc(v.get("verdict"))}</td>'
            f'<td>{_esc(v.get("checks_passed", 0))} pass / {_esc(v.get("checks_failed", 0))} fail</td></tr>'
            for k, v in verdict["profiles"].items()
        )
        tables_html.append(
            '<h2>Offline Profiles</h2>'
            '<table><thead><tr><th>Profile</th><th>Verdict</th><th>Counts</th></tr></thead>'
            f'<tbody>{rows}</tbody></table>'
        )
    if isinstance(verdict.get("series"), dict):
        rows = "".join(
            f'<tr><td>{_esc(k)}</td>'
            f'<td class="{"ok" if v.get("verdict") == "PASS" else "bad"}">{_esc(v.get("verdict"))}</td>'
            f'<td>{_esc(v.get("sample_count", 0))} samples ({_esc(v.get("checks_passed", 0))} pass)</td></tr>'
            for k, v in verdict["series"].items()
        )
        tables_html.append(
            '<h2>Time-Series Suites</h2>'
            '<table><thead><tr><th>Suite</th><th>Verdict</th><th>Samples</th></tr></thead>'
            f'<tbody>{rows}</tbody></table>'
        )
    if isinstance(verdict.get("serial_suites"), dict):
        rows = "".join(
            f'<tr><td>{_esc(k)}</td>'
            f'<td class="{"ok" if v.get("verdict") == "PASS" else "bad"}">{_esc(v.get("verdict"))}</td>'
            f'<td>{_esc(v.get("checks_passed", 0))} pass / {_esc(v.get("checks_failed", 0))} fail</td></tr>'
            for k, v in verdict["serial_suites"].items()
        )
        tables_html.append(
            '<h2>COM6 Serial Boot Suites</h2>'
            '<table><thead><tr><th>Serial Suite</th><th>Verdict</th><th>Counts</th></tr></thead>'
            f'<tbody>{rows}</tbody></table>'
        )
    if isinstance(verdict.get("install_probe"), dict):
        ip = verdict["install_probe"]
        rows_list: list[str] = []
        for asset_k in ("bundle", "support_dylib", "rw_fanctl"):
            a = ip.get(asset_k) or {}
            ok = bool(a.get("present")) and bool(a.get("executable", True))
            rows_list.append(
                f'<tr><td>{_esc(asset_k)}</td>'
                f'<td class="{"ok" if ok else "bad"}">{"PRESENT" if ok else "MISSING"}</td>'
                f'<td>{_esc(a.get("path", "?"))} (mode={_esc(a.get("mode", "?"))} size={_esc(a.get("size", 0))})</td></tr>'
            )
        ks_ok = not bool(ip.get("kill_switch_active"))
        rows_list.append(
            f'<tr><td>kill_switch</td>'
            f'<td class="{"ok" if ks_ok else "bad"}">{"CLEAR" if ks_ok else "ACTIVE"}</td>'
            f'<td>{_esc(ip.get("kill_switch_path", CC_FAN_KILL_SWITCH_PATH))}</td></tr>'
        )
        tables_html.append(
            '<h2>Userland Install Probe (RO stat)</h2>'
            '<table><thead><tr><th>Asset</th><th>State</th><th>Path / Meta</th></tr></thead>'
            f'<tbody>{"".join(rows_list)}</tbody></table>'
        )
    if isinstance(verdict.get("rows"), list) and verdict["rows"]:
        rows_tr_list: list[str] = []
        for r in verdict["rows"]:
            eff_v = r.get("rpm_efficiency")
            eff_str = f"{eff_v:.1f}" if isinstance(eff_v, (int, float)) else "-"
            rows_tr_list.append(
                f'<tr><td>{_esc(r.get("wave"))}</td>'
                f'<td class="{"ok" if r.get("verdict") == "PASS" else "bad"}">{_esc(r.get("verdict"))}</td>'
                f'<td>{_esc(r.get("checks_passed", 0))}/{_esc(r.get("checks_failed", 0))}</td>'
                f'<td>{_esc(r.get("spmi_errors", 0))}</td>'
                f'<td>{_esc(r.get("spin_min") if r.get("spin_min") is not None else "-")}</td>'
                f'<td>{_esc(eff_str)}</td></tr>'
            )
        tables_html.append(
            '<h2>Multi-Wave Evolution Trend</h2>'
            '<table><thead><tr><th>Wave</th><th>Verdict</th><th>Pass/Fail</th><th>SPMI Err</th><th>SpinMin</th><th>RPM/%</th></tr></thead>'
            f'<tbody>{"".join(rows_tr_list)}</tbody></table>'
        )
    if isinstance(verdict.get("trend_suites"), dict):
        rows_ts = "".join(
            f'<tr><td>{_esc(k)}</td>'
            f'<td class="{"ok" if v.get("verdict") == "PASS" else "bad"}">{_esc(v.get("verdict"))}</td>'
            f'<td>{_esc(v.get("wave_count", 0))} waves (reg={_esc(v.get("regression_count", 0))}, spin={_esc(v.get("max_spin_min", 0))}m)</td></tr>'
            for k, v in verdict["trend_suites"].items()
        )
        tables_html.append(
            '<h2>Trend Evolution Suites</h2>'
            '<table><thead><tr><th>Suite</th><th>Verdict</th><th>Details</th></tr></thead>'
            f'<tbody>{rows_ts}</tbody></table>'
        )
    if isinstance(verdict.get("bundles"), dict):
        rows = "".join(
            f'<tr><td>{_esc(k)}</td>'
            f'<td class="{"ok" if v.get("verdict") == "PASS" else "bad"}">{_esc(v.get("verdict"))}</td>'
            f'<td>{_esc(v.get("manifest_schema", "?"))} ({_esc(v.get("checks_passed", 0))} pass / {_esc(v.get("checks_failed", 0))} fail)</td></tr>'
            for k, v in verdict["bundles"].items()
        )
        tables_html.append(
            '<h2>Signed Bundle Audits</h2>'
            '<table><thead><tr><th>Bundle</th><th>Verdict</th><th>Details</th></tr></thead>'
            f'<tbody>{rows}</tbody></table>'
        )
    if isinstance(verdict.get("negative_guards"), dict):
        rows = "".join(
            f'<tr><td>{_esc(k)}</td>'
            f'<td class="{"ok" if v == "CAUGHT" else "bad"}">{_esc(v)}</td></tr>'
            for k, v in verdict["negative_guards"].items()
        )
        tables_html.append(
            '<h2>Negative Tamper Guards</h2>'
            '<table><thead><tr><th>Tamper Case</th><th>Guard</th></tr></thead>'
            f'<tbody>{rows}</tbody></table>'
        )

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        "<title>NX789J Cooling Fan Verification Report</title>\n"
        "<style>\n"
        "body{margin:0;padding:24px;background:#020617;color:#e2e8f0;font-family:-apple-system,Segoe UI,sans-serif;}\n"
        ".wrap{max-width:920px;margin:0 auto;}\n"
        ".hdr{display:flex;align-items:center;justify-content:space-between;margin-bottom:18px;}\n"
        ".badge{padding:6px 14px;border-radius:999px;font-weight:700;color:#fff;font-size:13px;}\n"
        ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin:16px 0;}\n"
        ".card{background:#0f172a;border:1px solid #1e293b;border-radius:10px;padding:12px 14px;}\n"
        ".lbl{color:#94a3b8;font-size:11px;text-transform:uppercase;letter-spacing:.04em;}\n"
        ".val{margin-top:6px;font-size:15px;font-weight:600;font-family:monospace;}\n"
        ".err{background:#450a0a;border:1px solid #dc2626;border-radius:8px;padding:12px;margin:12px 0;font-family:monospace;}\n"
        "h1{margin:0;font-size:20px;} h2{margin:22px 0 10px;font-size:15px;color:#cbd5e1;}\n"
        "table{width:100%;border-collapse:collapse;background:#0f172a;border-radius:10px;overflow:hidden;font-size:13px;}\n"
        "th,td{padding:8px 12px;border-bottom:1px solid #1e293b;text-align:left;font-family:monospace;}\n"
        "th{background:#1e293b;color:#cbd5e1;} .ok{color:#4ade80;font-weight:700;} .bad{color:#f87171;font-weight:700;}\n"
        ".foot{margin-top:20px;color:#64748b;font-size:11px;font-family:monospace;}\n"
        "</style>\n</head>\n<body>\n<div class=\"wrap\">\n"
        f'<div class="hdr"><h1>NX789J Cooling Fan Verification Report</h1>'
        f'<span class="badge" style="background:{badge_bg}">{_esc(v_str)}</span></div>\n'
        f"{err_html}\n"
        f'<div class="grid">{card_html}</div>\n'
        f"{svg_html}"
        f'{"".join(tables_html)}\n'
        f'<div class="foot">schema={_esc(verdict.get("schema", VERIFY_SCHEMA))} | readonly={_esc(verdict.get("readonly", True))}</div>\n'
        "</div>\n</body>\n</html>\n"
    )


def render_report_markdown(verdict: dict[str, Any], samples: list[dict[str, Any]] | None = None) -> str:
    """Render self-contained GitHub-Flavored Markdown verification report (pure LF)."""
    v_str = str(verdict.get("verdict", "FAIL"))
    mode = verdict.get("mode") or verdict.get("profile") or "single"
    lines = [
        f"# NX789J Cooling Fan Verification Report ({v_str})",
        "",
        f"- **Schema**: `{verdict.get('schema', VERIFY_SCHEMA)}`",
        f"- **Verdict**: **{v_str}** (`readonly={verdict.get('readonly', True)}`)",
        f"- **Mode**: `{mode}`",
        f"- **Checks**: `{verdict.get('checks_passed', 0)} PASS` / `{verdict.get('checks_failed', 0)} FAIL`",
    ]
    if verdict.get("error"):
        lines.append(f"- **Error**: `{verdict['error']}`")
    com7_tr = verdict.get("com7_transport")
    if isinstance(com7_tr, dict):
        lines.append(
            f"- **COM7 Transport**: `calls={com7_tr.get('calls', 0)}` "
            f"`retries={com7_tr.get('transient_retries_used', 0)}/{com7_tr.get('retries_configured', 0)}` "
            f"`delay_ms={com7_tr.get('retry_delay_ms', 0)}`"
        )
    if verdict.get("schema") == BUNDLE_VERIFY_SCHEMA:
        lines.append(
            f"- **Bundle Audit**: `manifest_verdict={verdict.get('manifest_verdict')}` "
            f"`manifest_schema={verdict.get('manifest_schema')}` `require_pass={verdict.get('require_pass', False)}`"
        )

    diff_summary = verdict.get("diff_summary")
    if isinstance(diff_summary, dict):
        lines.extend([
            "",
            f"## Cross-Wave Diff Summary (`{verdict.get('base_label', 'base')}` -> `{verdict.get('cur_label', 'current')}`)",
            "",
            "| Metric | Base | Current | Status |",
            "| --- | --- | --- | --- |",
        ])
        for m in verdict.get("metric_deltas") or []:
            lines.append(f"| `{m.get('metric', '?')}` | `{m.get('base', '?')}` | `{m.get('cur', '?')}` | **{m.get('status', 'OK')}** |")
        if verdict.get("regressions"):
            lines.extend(["", "## Regressions Detected", "", "| Code | Severity | Detail |", "| --- | --- | --- |"])
            for r in verdict["regressions"]:
                det = str(r.get("detail", "")).replace("|", "\\|")
                lines.append(f"| `{r.get('code', '?')}` | **{r.get('severity', 'P0')}** | {det} |")
        if verdict.get("improvements"):
            lines.extend(["", "## Improvements", "", "| Code | Detail |", "| --- | --- |"])
            for imp in verdict["improvements"]:
                det = str(imp.get("detail", "")).replace("|", "\\|")
                lines.append(f"| `{imp.get('code', '?')}` | {det} |")

    summary = verdict.get("summary")
    if isinstance(summary, dict):
        lines.extend([
            "",
            "## Waveform Summary",
            "",
            "| Metric | Value |",
            "| --- | --- |",
            f"| Duty Range | `{summary.get('duty_min', 0)}% .. {summary.get('duty_max', 0)}%` |",
            f"| RPM Range | `{summary.get('rpm_min', 0)} .. {summary.get('rpm_max', 0)} RPM` |",
            f"| Max Slew | `+{summary.get('max_up_delta', 0)}% / -{summary.get('max_down_delta', 0)}%` |",
            f"| Thermal Delta (SoC / Batt) | `{_fmt_delta_dc(summary.get('soc_delta_dc'))}` / `{_fmt_delta_dc(summary.get('batt_delta_dc'))}` |",
            f"| High-Duty Low-RPM Streak | `{summary.get('high_duty_low_rpm_streak', 0)}` |",
            f"| Status Transitions | `{summary.get('status_transitions', 0)}` |",
            f"| Final Status / Spin | `{summary.get('final_status', '?')}` / `{summary.get('final_spin_min', 0)} min` |",
        ])

    serial_summary = verdict.get("serial_summary")
    if isinstance(serial_summary, dict):
        lines.extend([
            "",
            "## COM6 Serial Boot Summary",
            "",
            "| Metric | Value |",
            "| --- | --- |",
            f"| Ready Banner (0x1ee skip) | `{'VERIFIED' if serial_summary.get('ready_verified') else 'MISSING'}` |",
            f"| rm-fan Log Lines | `{serial_summary.get('rm_fan_lines', 0)}` |",
            f"| Starts / Stops Logged | `{serial_summary.get('starts_logged', 0)}` / `{serial_summary.get('stops_logged', 0)}` |",
            f"| Kick Retries / Recoveries | `{serial_summary.get('kick_retries_logged', 0)}` / `{serial_summary.get('stall_recoveries_logged', 0)}` |",
            f"| Degradation / Cleared | `{serial_summary.get('degradation_events_logged', 0)}` / `{serial_summary.get('degradation_cleared_logged', 0)}` |",
            f"| Orderly Shutdown | `{'YES' if serial_summary.get('orderly_shutdown') else 'NO'}` |",
        ])

    sample_list = samples if samples is not None else []
    if not sample_list and isinstance(verdict.get("telemetry"), dict):
        sample_list = [verdict["telemetry"]]
    if sample_list:
        lines.extend([
            "",
            "## Telemetry Samples",
            "",
            "| # | Status | Mode | Duty | RPM | SoC | Batt | SOC% | LowBatt | SpinMin |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ])
        for idx, s in enumerate(sample_list):
            if not isinstance(s, dict):
                continue
            bsoc = "n/a" if s.get("batt_soc") is None else f"{s.get('batt_soc')}%"
            lines.append(
                f"| t{idx} | `{s.get('status', '?')}` | `{s.get('mode', '?')}` | "
                f"`{s.get('duty', 0)}%` | `{s.get('rpm', 0)}` | `{_fmt_dc(s.get('soc_dc'))}` | "
                f"`{_fmt_dc(s.get('batt_dc'))}` | `{bsoc}` | `{s.get('low_batt_cap', False)}` | "
                f"`{s.get('spin_min', 0)}` |"
            )

    if isinstance(verdict.get("checks"), list) and verdict["checks"]:
        lines.extend([
            "",
            "## Verification Checks",
            "",
            "| Check | Result | Detail |",
            "| --- | --- | --- |",
        ])
        for c in verdict["checks"]:
            res = "PASS" if c.get("ok") else "FAIL"
            det = str(c.get("detail", "")).replace("|", "\\|")
            lines.append(f"| `{c.get('name', '?')}` | **{res}** | {det} |")

    if isinstance(verdict.get("profiles"), dict):
        lines.extend(["", "## Offline Profiles", "", "| Profile | Verdict | Checks |", "| --- | --- | --- |"])
        for k, v in verdict["profiles"].items():
            lines.append(f"| `{k}` | **{v.get('verdict')}** | `{v.get('checks_passed', 0)}/{v.get('checks_failed', 0)}` |")

    if isinstance(verdict.get("series"), dict):
        lines.extend(["", "## Time-Series Suites", "", "| Suite | Verdict | Samples |", "| --- | --- | --- |"])
        for k, v in verdict["series"].items():
            lines.append(f"| `{k}` | **{v.get('verdict')}** | `{v.get('sample_count', 0)}` (`{v.get('checks_passed', 0)}` pass) |")

    if isinstance(verdict.get("serial_suites"), dict):
        lines.extend(["", "## COM6 Serial Boot Suites", "", "| Serial Suite | Verdict | Checks |", "| --- | --- | --- |"])
        for k, v in verdict["serial_suites"].items():
            lines.append(f"| `{k}` | **{v.get('verdict')}** | `{v.get('checks_passed', 0)}/{v.get('checks_failed', 0)}` |")

    if isinstance(verdict.get("install_probe"), dict):
        ip = verdict["install_probe"]
        lines.extend(["", "## Userland Install Probe (RO stat)", "", "| Asset | State | Path / Meta |", "| --- | --- | --- |"])
        for asset_k in ("bundle", "support_dylib", "rw_fanctl"):
            a = ip.get(asset_k) or {}
            ok = bool(a.get("present")) and bool(a.get("executable", True))
            lines.append(
                f"| `{asset_k}` | **{'PRESENT' if ok else 'MISSING'}** | "
                f"`{a.get('path', '?')}` (`mode={a.get('mode', '?')}` `size={a.get('size', 0)}`) |"
            )
        ks_ok = not bool(ip.get("kill_switch_active"))
        lines.append(f"| `kill_switch` | **{'CLEAR' if ks_ok else 'ACTIVE'}** | `{ip.get('kill_switch_path', CC_FAN_KILL_SWITCH_PATH)}` |")

    if isinstance(verdict.get("rows"), list) and verdict["rows"]:
        lines.extend([
            "",
            "## Multi-Wave Evolution Trend",
            "",
            "| Wave | Verdict | Checks | SPMI Err | SpinMin | RPM/% |",
            "| --- | --- | --- | --- | --- | --- |",
        ])
        for r in verdict["rows"]:
            eff_s = f"{r['rpm_efficiency']:.1f}" if isinstance(r.get("rpm_efficiency"), (int, float)) else "-"
            sp_s = "-" if r.get("spin_min") is None else str(r["spin_min"])
            lines.append(
                f"| `{r.get('wave', '?')}` | **{r.get('verdict', '?')}** | "
                f"`{r.get('checks_passed', 0)}/{r.get('checks_failed', 0)}` | "
                f"`{r.get('spmi_errors', 0)}` | `{sp_s}` | `{eff_s}` |"
            )
        if not isinstance(diff_summary, dict):
            if verdict.get("regressions"):
                lines.extend(["", "## Regressions Detected", "", "| Code | Severity | Detail |", "| --- | --- | --- |"])
                for reg in verdict["regressions"]:
                    det = str(reg.get("detail", "")).replace("|", "\\|")
                    lines.append(f"| `{reg.get('code', '?')}` | **{reg.get('severity', 'P0')}** | {det} |")
            if verdict.get("improvements"):
                lines.extend(["", "## Improvements", "", "| Code | Detail |", "| --- | --- |"])
                for imp in verdict["improvements"]:
                    det = str(imp.get("detail", "")).replace("|", "\\|")
                    lines.append(f"| `{imp.get('code', '?')}` | {det} |")

    if isinstance(verdict.get("trend_suites"), dict):
        lines.extend(["", "## Trend Evolution Suites", "", "| Suite | Verdict | Waves / Max Spin |", "| --- | --- | --- |"])
        for k, v in verdict["trend_suites"].items():
            lines.append(f"| `{k}` | **{v.get('verdict')}** | `{v.get('wave_count', 0)}` waves (`spin={v.get('max_spin_min', 0)}m`) |")

    if isinstance(verdict.get("bundles"), dict):
        lines.extend(["", "## Signed Bundle Audits", "", "| Bundle | Verdict | Schema / Checks |", "| --- | --- | --- |"])
        for k, v in verdict["bundles"].items():
            lines.append(
                f"| `{k}` | **{v.get('verdict')}** | "
                f"`{v.get('manifest_schema', '?')}` (`{v.get('checks_passed', 0)}/{v.get('checks_failed', 0)}`) |"
            )

    if isinstance(verdict.get("negative_guards"), dict):
        lines.extend(["", "## Negative Tamper Guards", "", "| Tamper Case | Guard |", "| --- | --- |"])
        for k, v in verdict["negative_guards"].items():
            lines.append(f"| `{k}` | **{v}** |")

    return "\n".join(lines) + "\n"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _verdict_safety_invariants_ok(verdict: dict[str, Any]) -> bool:
    if verdict.get("readonly") is not True:
        return False
    telem = verdict.get("telemetry")
    if isinstance(telem, dict) and telem.get("dark_pause") is True:
        return False
    return True


def export_verification_bundle(
    bundle_dir: Path,
    verdict: dict[str, Any],
    report_samples: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Export self-contained pure-LF signed archive bundle (`verdict.json`, `report.html`, `report.md`, optional `trend.csv` for trend verdicts, `bundle_manifest.json`, `SHA256SUMS.txt`)."""
    bundle_dir.mkdir(parents=True, exist_ok=True)
    verdict_schema = str(verdict.get("schema", VERIFY_SCHEMA))
    _, exp_signed, _ = _bundle_file_sets(verdict_schema)
    content_map = {
        "verdict.json": json.dumps(verdict, ensure_ascii=False, indent=2) + "\n",
        "report.html": render_report_html(verdict, report_samples),
        "report.md": render_report_markdown(verdict, report_samples),
    }
    if verdict_schema == TREND_SCHEMA:
        content_map["trend.csv"] = render_trend_csv(verdict)
    artifacts: list[dict[str, Any]] = []
    for name in sorted(content_map):
        fp = bundle_dir / name
        fp.write_text(content_map[name], encoding="utf-8", newline="\n")
        raw = fp.read_bytes()
        artifacts.append({"path": name, "bytes": len(raw), "sha256": _sha256_bytes(raw)})

    safety_ok = _verdict_safety_invariants_ok(verdict)
    manifest = {
        "schema": BUNDLE_MANIFEST_SCHEMA,
        "readonly": True,
        "verdict_schema": verdict_schema,
        "verdict": str(verdict.get("verdict", "FAIL")),
        "overall_pass": verdict.get("verdict") == "PASS",
        "safety_invariants_ok": safety_ok,
        "mode": str(verdict.get("mode") or verdict.get("profile") or "single"),
        "checks_passed": int(verdict.get("checks_passed", 0) or 0),
        "checks_failed": int(verdict.get("checks_failed", 0) or 0),
        "artifact_count": len(artifacts),
        "artifacts": artifacts,
    }
    man_path = bundle_dir / "bundle_manifest.json"
    man_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")

    sum_lines = []
    for name in sorted(exp_signed):
        raw = (bundle_dir / name).read_bytes()
        sum_lines.append(f"{_sha256_bytes(raw)}  {name}")
    (bundle_dir / "SHA256SUMS.txt").write_text("\n".join(sum_lines) + "\n", encoding="utf-8", newline="\n")
    return manifest


def verify_verification_bundle(bundle_dir: Path, require_pass: bool = False) -> dict[str, Any]:
    """Strictly read-only 7-check cryptographic, pure-LF, zero-CDN/XSS & contract tamper auditor (`nx789j.fan.bundle_verify.v1`)."""
    checks: list[dict[str, Any]] = []

    def add_chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    dir_ok = bundle_dir.is_dir() and not bundle_dir.is_symlink()

    # 1. Manifest & required files structure (6-file set incl. trend.csv for TREND_SCHEMA; 5-file set otherwise)
    man: dict[str, Any] = {}
    man_ok = False
    exp_content, exp_signed, exp_all = _bundle_file_sets(None)
    missing_files: list[str] = []
    symlink_files: list[str] = []
    if dir_ok:
        mp = bundle_dir / "bundle_manifest.json"
        if mp.is_file() and not mp.is_symlink():
            try:
                loaded = json.loads(mp.read_text(encoding="utf-8"))
                if (
                    isinstance(loaded, dict)
                    and loaded.get("schema") == BUNDLE_MANIFEST_SCHEMA
                    and loaded.get("readonly") is True
                    and isinstance(loaded.get("artifacts"), list)
                ):
                    v_sch = str(loaded.get("verdict_schema", ""))
                    exp_content, exp_signed, exp_all = _bundle_file_sets(v_sch)
                    art_paths = [str(a.get("path", "")) for a in loaded["artifacts"] if isinstance(a, dict)]
                    cnt_ok = ("artifact_count" not in loaded) or (int(loaded.get("artifact_count", -1)) == len(exp_content))
                    if sorted(art_paths) == list(exp_content) and cnt_ok:
                        man = loaded
                        man_ok = True
            except Exception:
                man_ok = False
        for fname in sorted(exp_all):
            fp = bundle_dir / fname
            if fp.is_symlink():
                symlink_files.append(fname)
            elif not fp.is_file():
                missing_files.append(fname)
    add_chk(
        "bundle_manifest_valid",
        dir_ok and man_ok and not missing_files and not symlink_files,
        f"dir_ok={dir_ok} manifest_ok={man_ok} expected_files={len(exp_all)} missing={missing_files} symlinks={symlink_files}",
    )

    # 2. Cryptographic SHA256SUMS.txt + manifest artifacts byte/hash verification
    sum_errs: list[str] = []
    listed_signed: list[str] = []
    sums_path = bundle_dir / "SHA256SUMS.txt"
    if dir_ok and sums_path.is_file() and not sums_path.is_symlink():
        try:
            lines = [ln for ln in sums_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        except Exception as exc:
            lines = []
            sum_errs.append(f"read_err:{exc}")
        if not lines:
            sum_errs.append("empty_sha256sums")
        for ln in lines:
            m = SHA256_LINE_RE.match(ln)
            if not m:
                sum_errs.append(f"malformed_line:{ln[:48]}")
                continue
            exp_hex, fname = m.group(1), m.group(2)
            listed_signed.append(fname)
            fp = bundle_dir / fname
            if not fp.is_file() or fp.is_symlink():
                sum_errs.append(f"missing:{fname}")
                continue
            if _sha256_bytes(fp.read_bytes()) != exp_hex:
                sum_errs.append(f"sha256_mismatch:{fname}")
        if sorted(listed_signed) != list(exp_signed):
            sum_errs.append(f"signed_set_mismatch:{sorted(listed_signed)}")
    else:
        sum_errs.append("missing_sha256sums")

    if man_ok and dir_ok:
        for art in man["artifacts"]:
            fname = str(art.get("path", ""))
            fp = bundle_dir / fname
            if not fp.is_file() or fp.is_symlink():
                sum_errs.append(f"manifest_missing:{fname}")
                continue
            raw = fp.read_bytes()
            if len(raw) != int(art.get("bytes", -1)) or _sha256_bytes(raw) != str(art.get("sha256", "")):
                sum_errs.append(f"manifest_mismatch:{fname}")
    else:
        sum_errs.append("manifest_unverifiable")
    add_chk(
        "bundle_sha256sums_verified",
        len(sum_errs) == 0,
        f"all {len(exp_signed)} signed files & {len(exp_content)} manifest artifacts match SHA-256" if not sum_errs else f"errors={sum_errs[:5]}",
    )

    # 3. Zero untracked rogue files or subdirectories inside bundle_dir
    untracked: list[str] = []
    if dir_ok:
        for entry in sorted(bundle_dir.rglob("*")):
            rel = entry.relative_to(bundle_dir).as_posix()
            if entry.is_dir() or entry.is_symlink() or rel not in exp_all:
                untracked.append(rel)
    add_chk(
        "bundle_zero_untracked_files",
        dir_ok and len(untracked) == 0,
        f"exact {len(exp_all)}-file bundle set (0 untracked/subdirs)" if (dir_ok and not untracked) else f"untracked={untracked[:5]}",
    )

    # 4. Pure LF (zero CR bytes across every file in bundle_dir)
    cr_files: list[str] = []
    checked_lf = 0
    if dir_ok:
        for entry in sorted(bundle_dir.rglob("*")):
            if entry.is_file() and not entry.is_symlink():
                checked_lf += 1
                if b"\r" in entry.read_bytes():
                    cr_files.append(entry.relative_to(bundle_dir).as_posix())
    add_chk(
        "bundle_pure_lf",
        dir_ok and checked_lf >= len(exp_all) and len(cr_files) == 0,
        f"checked={checked_lf} cr_files={cr_files[:5]}",
    )

    # 5. Offline HTML zero-CDN & zero-XSS/script audit
    html_issues: list[str] = []
    hp = bundle_dir / "report.html"
    if dir_ok and hp.is_file() and not hp.is_symlink():
        htxt = hp.read_text(encoding="utf-8", errors="replace")
        hlow = htxt.lower()
        if not htxt.startswith("<!DOCTYPE html>"):
            html_issues.append("missing_doctype")
        if "<script" in hlow:
            html_issues.append("script_tag_detected")
        if "http://" in hlow or "https://" in hlow:
            html_issues.append("external_url_detected")
        if any(tok in hlow for tok in ("javascript:", "onerror=", "onload=")):
            html_issues.append("inline_js_handler_detected")
    else:
        html_issues.append("missing_report_html")
    add_chk(
        "bundle_html_zero_cdn_xss",
        len(html_issues) == 0,
        "report.html verified offline/zero-CDN/zero-script" if not html_issues else f"issues={html_issues}",
    )

    # 6. Verdict JSON contract, manifest consistency & trend.csv cross-parity
    vobj: dict[str, Any] = {}
    v_issues: list[str] = []
    vp = bundle_dir / "verdict.json"
    if dir_ok and vp.is_file() and not vp.is_symlink():
        try:
            loaded_v = json.loads(vp.read_text(encoding="utf-8"))
            if isinstance(loaded_v, dict):
                vobj = loaded_v
            else:
                v_issues.append("verdict_not_object")
        except Exception as exc:
            v_issues.append(f"verdict_parse_err:{exc}")
    else:
        v_issues.append("missing_verdict_json")

    if vobj:
        if vobj.get("schema") not in VALID_BUNDLE_VERDICT_SCHEMAS:
            v_issues.append(f"invalid_schema:{vobj.get('schema')}")
        if vobj.get("readonly") is not True:
            v_issues.append("verdict_not_readonly")
        if vobj.get("verdict") not in {"PASS", "FAIL", "REGRESSION"}:
            v_issues.append(f"invalid_verdict:{vobj.get('verdict')}")
        if man_ok:
            if str(vobj.get("schema")) != str(man.get("verdict_schema")):
                v_issues.append("manifest_schema_drift")
            if str(vobj.get("verdict")) != str(man.get("verdict")):
                v_issues.append("manifest_verdict_drift")
            if int(vobj.get("checks_passed", 0) or 0) != int(man.get("checks_passed", -1)):
                v_issues.append("manifest_checks_passed_drift")
            if int(vobj.get("checks_failed", 0) or 0) != int(man.get("checks_failed", -1)):
                v_issues.append("manifest_checks_failed_drift")
            if (vobj.get("verdict") == "PASS") != bool(man.get("overall_pass")):
                v_issues.append("manifest_overall_pass_drift")
        if vobj.get("schema") == TREND_SCHEMA:
            cp = bundle_dir / "trend.csv"
            if not cp.is_file() or cp.is_symlink():
                v_issues.append("missing_trend_csv")
            else:
                try:
                    csv_rows = list(csv.reader(io.StringIO(cp.read_text(encoding="utf-8"))))
                    v_rows = [r for r in (vobj.get("rows") or []) if isinstance(r, dict)]
                    if not csv_rows or tuple(csv_rows[0]) != TREND_CSV_COLUMNS:
                        v_issues.append("trend_csv_header_mismatch")
                    elif len(csv_rows) - 1 != len(v_rows):
                        v_issues.append(f"trend_csv_row_count_drift:{len(csv_rows) - 1}!={len(v_rows)}")
                    else:
                        for i_r, vr in enumerate(v_rows):
                            got_w = csv_rows[i_r + 1][0] if csv_rows[i_r + 1] else ""
                            exp_w = "" if vr.get("wave") is None else str(vr.get("wave"))
                            if got_w != exp_w:
                                v_issues.append(f"trend_csv_wave_drift:{i_r}:{got_w}!={exp_w}")
                                break
                except Exception as exc:
                    v_issues.append(f"trend_csv_parse_err:{exc}")
    add_chk(
        "bundle_verdict_contract_valid",
        bool(vobj) and man_ok and len(v_issues) == 0,
        f"schema={vobj.get('schema')} verdict={vobj.get('verdict')} issues={v_issues[:5]}",
    )

    # 7. Safety invariants & optional --require-pass gate
    safety_v = _verdict_safety_invariants_ok(vobj) if vobj else False
    safety_m = bool(man.get("safety_invariants_ok")) if man_ok else False
    pass_gate = (vobj.get("verdict") == "PASS" and bool(man.get("overall_pass"))) if require_pass else True
    add_chk(
        "bundle_safety_invariants_ok",
        safety_v and safety_m and pass_gate,
        f"safety_verdict={safety_v} safety_manifest={safety_m} require_pass={require_pass} verdict={vobj.get('verdict')}",
    )

    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    return {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "verdict": "PASS" if failed == 0 else "FAIL",
        "readonly": True,
        "mode": "verify-bundle",
        "bundle_dir": str(bundle_dir),
        "require_pass": bool(require_pass),
        "manifest_verdict": man.get("verdict") if man_ok else None,
        "manifest_schema": man.get("verdict_schema") if man_ok else None,
        "artifact_count": len(man.get("artifacts") or []) if man_ok else 0,
        "checks_passed": passed,
        "checks_failed": failed,
        "checks": checks,
    }


def _resign_bundle_for_self_test(bundle_dir: Path) -> None:
    man_p = bundle_dir / "bundle_manifest.json"
    man = json.loads(man_p.read_text(encoding="utf-8"))
    _, exp_signed, _ = _bundle_file_sets(str(man.get("verdict_schema", "")))
    for art in man["artifacts"]:
        raw_b = (bundle_dir / art["path"]).read_bytes()
        art["bytes"] = len(raw_b)
        art["sha256"] = _sha256_bytes(raw_b)
    man["artifact_count"] = len(man["artifacts"])
    man_p.write_text(json.dumps(man, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    sum_lines = [
        f"{_sha256_bytes((bundle_dir / fname).read_bytes())}  {fname}"
        for fname in sorted(exp_signed)
    ]
    (bundle_dir / "SHA256SUMS.txt").write_text("\n".join(sum_lines) + "\n", encoding="utf-8", newline="\n")


def run_offline_bundle_suite() -> dict[str, Any]:
    """Self-contained offline signed-bundle export + 7-check audit + 8 tamper-guard CI suite (Wave 22-27)."""
    all_ok = True
    total_passed = 0
    total_failed = 0
    bundle_results: dict[str, Any] = {}
    neg_results: dict[str, str] = {}

    pos_s, _ = _make_series_fixtures()
    q_lines, _ = pos_s["series_quiet_ramp_and_cooldown"]
    sample_series = [json.loads(x) for x in q_lines]

    bad_boot_obj = json.loads(_make_fixture("boot-idle")[0])
    bad_boot_obj["starts"] = 1
    fail_verdict = verify_telemetry(json.dumps(bad_boot_obj, separators=(",", ":")), None, None, expect_profile="boot-idle")

    with tempfile.TemporaryDirectory(prefix="cc_fan_bundle_ci_") as td:
        tdp = Path(td)
        positive_specs = (
            ("verify_all_bundle", run_offline_suite("all"), sample_series, True),
            ("series_bundle", run_offline_series_suite(), sample_series, True),
            ("serial_bundle", run_offline_serial_suite(), [], True),
            ("diff_bundle", run_offline_diff_suite(), [], True),
            ("trend_bundle", run_offline_trend_suite(), [], True),
            ("fail_verdict_integrity_bundle", fail_verdict, [bad_boot_obj], False),
        )
        base_dir: Path | None = None
        trend_dir: Path | None = None
        fail_dir: Path | None = None
        for bname, vobj, smps, req_pass in positive_specs:
            bdir = tdp / bname
            export_verification_bundle(bdir, vobj, smps)
            if bname == "verify_all_bundle":
                base_dir = bdir
            elif bname == "trend_bundle":
                trend_dir = bdir
            elif bname == "fail_verdict_integrity_bundle":
                fail_dir = bdir
            aud = verify_verification_bundle(bdir, require_pass=req_pass)
            bundle_results[bname] = {
                "verdict": aud["verdict"],
                "manifest_schema": aud.get("manifest_schema"),
                "manifest_verdict": aud.get("manifest_verdict"),
                "artifact_count": aud.get("artifact_count", 0),
                "require_pass": req_pass,
                "checks_passed": aud["checks_passed"],
                "checks_failed": aud["checks_failed"],
            }
            total_passed += aud["checks_passed"]
            total_failed += aud["checks_failed"]
            if aud["verdict"] != "PASS":
                all_ok = False

        assert base_dir is not None and trend_dir is not None and fail_dir is not None

        def _check_tamper(name: str, target_dir: Path, expect_failed_chk: str, require_pass: bool = False, expect_sha_ok: bool | None = None) -> None:
            nonlocal all_ok, total_passed, total_failed
            aud = verify_verification_bundle(target_dir, require_pass=require_pass)
            cmap = {c["name"]: c["ok"] for c in aud["checks"]}
            caught = (aud["verdict"] == "FAIL") and (cmap.get(expect_failed_chk) is False)
            if expect_sha_ok is not None:
                caught = caught and (cmap.get("bundle_sha256sums_verified") is expect_sha_ok)
            neg_results[name] = "CAUGHT" if caught else "MISSED"
            if caught:
                total_passed += 1
            else:
                total_failed += 1
                all_ok = False

        # 1. 1-byte tamper in verdict.json -> caught by bundle_sha256sums_verified
        t1 = tdp / "tamper_1byte"
        shutil.copytree(base_dir, t1)
        (t1 / "verdict.json").write_bytes((t1 / "verdict.json").read_bytes() + b" ")
        _check_tamper("tamper_bundle_1byte_verdict", t1, "bundle_sha256sums_verified", expect_sha_ok=False)

        # 2. Untracked rogue file -> caught by bundle_zero_untracked_files
        t2 = tdp / "tamper_untracked"
        shutil.copytree(base_dir, t2)
        (t2 / "injected.txt").write_text("rogue\n", encoding="utf-8", newline="\n")
        _check_tamper("tamper_bundle_untracked_file", t2, "bundle_zero_untracked_files")

        # 3. Re-signed CRLF injection in report.md -> caught independently by bundle_pure_lf
        t3 = tdp / "tamper_crlf"
        shutil.copytree(base_dir, t3)
        mp3 = t3 / "report.md"
        mp3.write_bytes(mp3.read_bytes().replace(b"\n", b"\r\n"))
        _resign_bundle_for_self_test(t3)
        _check_tamper("tamper_bundle_crlf_resigned", t3, "bundle_pure_lf", expect_sha_ok=True)

        # 4. Re-signed <script> XSS injection in report.html -> caught independently by bundle_html_zero_cdn_xss
        t4 = tdp / "tamper_xss"
        shutil.copytree(base_dir, t4)
        hp4 = t4 / "report.html"
        hp4.write_text(hp4.read_text(encoding="utf-8") + "<script>alert(1)</script>\n", encoding="utf-8", newline="\n")
        _resign_bundle_for_self_test(t4)
        _check_tamper("tamper_bundle_xss_resigned", t4, "bundle_html_zero_cdn_xss", expect_sha_ok=True)

        # 5. Valid FAIL verdict bundle audited with require_pass=True -> caught by bundle_safety_invariants_ok
        _check_tamper("tamper_bundle_require_pass_on_fail", fail_dir, "bundle_safety_invariants_ok", require_pass=True, expect_sha_ok=True)

        # 6. Nonexistent bundle directory -> caught cleanly by bundle_manifest_valid
        _check_tamper("tamper_bundle_missing_dir", tdp / "does_not_exist", "bundle_manifest_valid")

        # 7. Wave-27: 1-byte tamper in embedded signed trend.csv -> caught by bundle_sha256sums_verified
        t7 = tdp / "tamper_trend_csv_1byte"
        shutil.copytree(trend_dir, t7)
        (t7 / "trend.csv").write_bytes((t7 / "trend.csv").read_bytes() + b" ")
        _check_tamper("tamper_bundle_trend_csv_1byte", t7, "bundle_sha256sums_verified", expect_sha_ok=False)

        # 8. Wave-27: Re-signed trend.csv row truncation -> caught independently by bundle_verdict_contract_valid
        t8 = tdp / "tamper_trend_csv_row_drift"
        shutil.copytree(trend_dir, t8)
        cp8 = t8 / "trend.csv"
        c_lines = cp8.read_text(encoding="utf-8").splitlines()
        cp8.write_text("\n".join(c_lines[:-1]) + "\n", encoding="utf-8", newline="\n")
        _resign_bundle_for_self_test(t8)
        _check_tamper("tamper_bundle_trend_csv_row_drift_resigned", t8, "bundle_verdict_contract_valid", expect_sha_ok=True)

    return {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "mode": "offline-fixture-bundle-all",
        "manifest_verdict": "PASS" if all_ok else "FAIL",
        "manifest_schema": BUNDLE_MANIFEST_SCHEMA,
        "require_pass": True,
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "bundles": bundle_results,
        "negative_guards": neg_results,
    }


def _write_optional_outputs(
    verdict: dict[str, Any],
    report_samples: list[dict[str, Any]],
    json_out: str | None,
    report_html: str | None,
    report_md: str | None,
    csv_out: str | None = None,
) -> str:
    out_s = json.dumps(verdict, ensure_ascii=False, indent=2) + "\n"
    if json_out:
        Path(json_out).write_text(out_s, encoding="utf-8", newline="\n")
    if report_html:
        Path(report_html).write_text(render_report_html(verdict, report_samples), encoding="utf-8", newline="\n")
    if report_md:
        Path(report_md).write_text(render_report_markdown(verdict, report_samples), encoding="utf-8", newline="\n")
    if csv_out:
        Path(csv_out).write_text(render_trend_csv(verdict), encoding="utf-8", newline="\n")
    return out_s


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Zero-write NX789J cooling fan acceptance verifier (Wave 6-27).")
    src = ap.add_mutually_exclusive_group(required=False)
    src.add_argument(
        "--offline-fixture",
        choices=("all", "series", "serial", "serial-all", "diff-all", "bundle-all", "trend-all", "boot-idle", "v58-wave6-live", "v58-wave7-live", "v58-wave8-live", "auto-running", "low-batt-cap", "stalled", "degraded", "thrash-guarded", "fault"),
        help="Run deterministic offline fixture verification (host CI).",
    )
    src.add_argument("--stdin", action="store_true", help="Read rw-fanctl json (+ optional diag/raw stats) from stdin.")
    src.add_argument("--json-file", help="Path to captured `rw-fanctl json` output file.")
    src.add_argument("--series", metavar="PATH", help="Path to NDJSON or JSON-array time-series capture of `rw-fanctl json`.")
    src.add_argument("--series-stdin", action="store_true", help="Read NDJSON or JSON-array time-series capture from stdin.")
    src.add_argument("--serial-log", metavar="PATH", help="Path to captured COM6 boot serial log for read-only rm-fan audit.")
    src.add_argument("--serial-stdin", action="store_true", help="Read COM6 boot serial log from stdin for read-only rm-fan audit.")
    src.add_argument("--com7", help="Serial port (e.g. COM7) for Coordinator's strictly read-only live verification.")
    src.add_argument(
        "--com7-series",
        type=int,
        metavar="N",
        help="Collect N strictly read-only live JSON samples via COM7 and run time-series invariant checks (2..60).",
    )
    src.add_argument(
        "--com7-burst",
        type=int,
        metavar="N",
        help="Collect N fixed-cadence read-only NDJSON samples in ONE `rw-fanctl json-burst` COM7 exec (2..30).",
    )
    src.add_argument(
        "--compare",
        nargs=2,
        metavar=("BASE_JSON", "CUR_JSON"),
        help="Read-only cross-wave diff gate (`nx789j.fan.diff.v1`, exit code 2 on regression).",
    )
    src.add_argument(
        "--trend",
        nargs="+",
        metavar="WAVE_JSON",
        help="Read-only multi-wave 3-way trend evolution across >=2 wave verdicts (`nx789j.fan.trend.v1`, exit code 2 on regression).",
    )
    src.add_argument(
        "--trend-dir",
        metavar="DIR",
        help="Strictly read-only natural-order discovery of >=2 wave verdict JSONs in DIR for trend evolution (`nx789j.fan.trend.v1`).",
    )
    src.add_argument(
        "--verify-bundle",
        metavar="DIR",
        help="Strictly read-only 7-check cryptographic, pure-LF, zero-CDN/XSS & contract tamper audit (`nx789j.fan.bundle_verify.v1`, exit code 2 on failure).",
    )

    ap.add_argument(
        "--com7-sysctl-only",
        action="store_true",
        help="Zero-shell pure OP_SYSCTL read-only capture (`hot.py sysctl hw.nx789j_fan_stats`); works standalone or with --com7 / --com7-series.",
    )
    ap.add_argument(
        "--check-install",
        action="store_true",
        help="In --com7 / --com7-sysctl-only, also probe installed CC Fan userland assets via strictly allowlisted read-only `hot.py stat`.",
    )
    ap.add_argument("--port", default="COM7", help="Serial port for --com7-series / --com7-burst / --com7-sysctl-only mode (default: COM7).")
    ap.add_argument(
        "--com7-retries",
        type=int,
        default=0,
        help="Bounded transient COM7 serial/transport retries (0..3, default: 0; NEVER retries contract FAIL or allowlist refusals).",
    )
    ap.add_argument(
        "--com7-retry-delay-ms",
        type=int,
        default=200,
        help="Base linear backoff delay in ms between transient COM7 retries (10..5000, default: 200).",
    )
    ap.add_argument("--diag-file", help="Optional path to captured `rw-fanctl diag` output for dual-source parity check.")
    ap.add_argument("--efficiency-file", help="Optional path to captured `rw-fanctl efficiency` output for 3-source parity check.")
    ap.add_argument("--raw-stats", help="Optional raw `hw.nx789j_fan_stats` line for GPIO g210=0/0 boot verification.")
    ap.add_argument("--raw-stats-file", help="Optional path to raw `hw.nx789j_fan_stats` line.")
    ap.add_argument("--expect-boot-silent", action="store_true", help="In --serial-log/--serial-stdin, require 0 fan starts during boot.")
    ap.add_argument(
        "--interval-ms",
        "--sample-interval-ms",
        dest="interval_ms",
        type=int,
        default=500,
        help="Sampling interval in ms for --series / --com7-series / --com7-burst (default: 500).",
    )
    ap.add_argument("--assume-unplugged", action="store_true", help="Enforce strict unplugged 15%%..18%% low-batt hysteresis in series modes.")
    ap.add_argument("--series-out", help="Optional path to save captured NDJSON stream in --com7-series / --com7-burst mode.")
    ap.add_argument("--hot-py", help="Explicit path to hot.py (for --com7 / --com7-series / --com7-burst mode).")
    ap.add_argument("--timeout", type=int, default=15, help="Per-command timeout in seconds for COM7 modes.")
    ap.add_argument(
        "--expect-profile",
        choices=VALID_PROFILES,
        default="any",
        help="Expected operational profile to enforce.",
    )
    ap.add_argument("--json-out", help="Optional path to write the strict JSON verdict.")
    ap.add_argument("--report-html", help="Optional path to write standalone offline HTML report with inline dual-axis SVG.")
    ap.add_argument("--report-md", help="Optional path to write GitHub-Flavored Markdown verification report.")
    ap.add_argument("--csv-out", help="Optional path to write pure-LF RFC-4180 CSV ledger for --trend / --trend-dir / trend-all.")
    ap.add_argument(
        "--export-bundle",
        metavar="DIR",
        help="Export self-contained signed archive bundle (verdict.json + report.html + report.md [+ trend.csv for trend verdicts] + bundle_manifest.json + SHA256SUMS.txt).",
    )
    ap.add_argument(
        "--require-pass",
        action="store_true",
        help="In --verify-bundle mode, also require the archived verdict to be PASS (else exit code 2).",
    )
    args = ap.parse_args(argv)

    report_samples: list[dict[str, Any]] = []
    com7_retry_stats: dict[str, int] = {"calls": 0, "retries": 0}
    used_com7 = False
    try:
        if args.verify_bundle and args.export_bundle:
            raise ValueError("--export-bundle cannot be combined with read-only --verify-bundle")
        if args.offline_fixture:
            verdict = run_offline_suite(args.offline_fixture)
            if args.offline_fixture in ("all", "series"):
                pos_s, _ = _make_series_fixtures()
                q_lines, _ = pos_s["series_quiet_ramp_and_cooldown"]
                report_samples = [json.loads(x) for x in q_lines]
            elif isinstance(verdict.get("telemetry"), dict):
                report_samples = [verdict["telemetry"]]
        elif args.verify_bundle:
            verdict = verify_verification_bundle(Path(args.verify_bundle), require_pass=args.require_pass)
        elif args.com7_series is not None:
            used_com7 = True
            verdict = run_com7_series_live(
                count=args.com7_series,
                port=args.port,
                interval_ms=args.interval_ms,
                hot_py_arg=args.hot_py,
                timeout_s=args.timeout,
                assume_unplugged=args.assume_unplugged,
                series_out=args.series_out,
                captured_out=report_samples,
                sysctl_only=args.com7_sysctl_only,
                retries=args.com7_retries,
                retry_delay_ms=args.com7_retry_delay_ms,
                retry_stats=com7_retry_stats,
            )
        elif args.com7_burst is not None:
            used_com7 = True
            verdict = run_com7_burst_live(
                count=args.com7_burst,
                port=args.port,
                interval_ms=args.interval_ms,
                hot_py_arg=args.hot_py,
                timeout_s=args.timeout,
                assume_unplugged=args.assume_unplugged,
                series_out=args.series_out,
                captured_out=report_samples,
                retries=args.com7_retries,
                retry_delay_ms=args.com7_retry_delay_ms,
                retry_stats=com7_retry_stats,
            )
        elif args.series:
            lines = parse_series_stream(Path(args.series).read_text(encoding="utf-8"))
            verdict = verify_series(lines, sample_interval_ms=args.interval_ms, assume_unplugged=args.assume_unplugged)
            for ln in lines:
                try:
                    o = json.loads(ln)
                    if isinstance(o, dict):
                        report_samples.append(o)
                except Exception:
                    pass
        elif args.series_stdin:
            lines = parse_series_stream(sys.stdin.read())
            verdict = verify_series(lines, sample_interval_ms=args.interval_ms, assume_unplugged=args.assume_unplugged)
            for ln in lines:
                try:
                    o = json.loads(ln)
                    if isinstance(o, dict):
                        report_samples.append(o)
                except Exception:
                    pass
        elif args.serial_log:
            txt = _sanitize_serial_bytes(Path(args.serial_log).read_bytes())
            verdict = verify_serial_log(txt, expect_boot_silent=args.expect_boot_silent)
        elif args.serial_stdin:
            verdict = verify_serial_log(sys.stdin.read(), expect_boot_silent=args.expect_boot_silent)
        elif args.stdin:
            stream = sys.stdin.read()
            jline, diag_inline, stats_inline = extract_json_and_diag_from_stream(stream)
            diag_txt = Path(args.diag_file).read_text(encoding="utf-8") if args.diag_file else diag_inline
            eff_txt = Path(args.efficiency_file).read_text(encoding="utf-8") if args.efficiency_file else extract_efficiency_from_stream(stream)
            raw_stats = args.raw_stats or (
                Path(args.raw_stats_file).read_text(encoding="utf-8").strip() if args.raw_stats_file else stats_inline
            )
            verdict = verify_telemetry(jline, diag_txt, raw_stats, expect_profile=args.expect_profile, efficiency_text=eff_txt)
        elif args.json_file:
            jline = Path(args.json_file).read_text(encoding="utf-8").strip()
            diag_txt = Path(args.diag_file).read_text(encoding="utf-8") if args.diag_file else None
            eff_txt = Path(args.efficiency_file).read_text(encoding="utf-8") if args.efficiency_file else None
            raw_stats = args.raw_stats or (
                Path(args.raw_stats_file).read_text(encoding="utf-8").strip() if args.raw_stats_file else None
            )
            verdict = verify_telemetry(jline, diag_txt, raw_stats, expect_profile=args.expect_profile, efficiency_text=eff_txt)
        elif args.compare is not None:
            bp = Path(args.compare[0])
            cp = Path(args.compare[1])
            base_obj = json.loads(bp.read_text(encoding="utf-8"))
            cur_obj = json.loads(cp.read_text(encoding="utf-8"))
            if not isinstance(base_obj, dict) or not isinstance(cur_obj, dict):
                raise ValueError("--compare inputs must both be JSON objects")
            verdict = compare_reports(base_obj, cur_obj, base_label=bp.name, cur_label=cp.name)
        elif args.trend is not None:
            if len(args.trend) < 2:
                raise ValueError("--trend requires at least 2 verdict JSON files")
            entries: list[tuple[str, dict[str, Any]]] = []
            for p_str in args.trend:
                p = Path(p_str)
                obj = json.loads(p.read_text(encoding="utf-8"))
                if not isinstance(obj, dict):
                    raise ValueError(f"--trend input {p_str} must be a JSON object")
                entries.append((p.stem, obj))
            verdict = compute_wave_trend(entries)
        elif args.trend_dir is not None:
            entries = load_trend_dir_entries(Path(args.trend_dir))
            verdict = compute_wave_trend(entries)
            verdict["mode"] = "trend-dir"
            verdict["trend_dir"] = str(args.trend_dir)
        elif args.com7:
            used_com7 = True
            verdict = run_com7_live(
                args.com7,
                args.hot_py,
                args.expect_profile,
                args.timeout,
                sysctl_only=args.com7_sysctl_only,
                check_install=args.check_install,
                retries=args.com7_retries,
                retry_delay_ms=args.com7_retry_delay_ms,
                retry_stats=com7_retry_stats,
            )
        elif args.com7_sysctl_only:
            used_com7 = True
            verdict = run_com7_live(
                args.port,
                args.hot_py,
                args.expect_profile,
                args.timeout,
                sysctl_only=True,
                check_install=args.check_install,
                retries=args.com7_retries,
                retry_delay_ms=args.com7_retry_delay_ms,
                retry_stats=com7_retry_stats,
            )
        else:
            ap.error("one of --offline-fixture/--stdin/--json-file/--series/--series-stdin/--serial-log/--serial-stdin/--com7/--com7-sysctl-only/--com7-series/--com7-burst/--compare/--verify-bundle is required")
    except Exception as exc:
        verdict = {
            "schema": VERIFY_SCHEMA,
            "verdict": "FAIL",
            "readonly": True,
            "error": str(exc),
        }
        if used_com7:
            verdict["com7_transport"] = _make_com7_transport_summary(
                args.com7_retries, args.com7_retry_delay_ms, com7_retry_stats
            )
        out_s = _write_optional_outputs(verdict, report_samples, args.json_out, args.report_html, args.report_md, args.csv_out)
        sys.stdout.write(out_s)
        return 2

    if args.export_bundle:
        export_verification_bundle(Path(args.export_bundle), verdict, report_samples)

    out_s = _write_optional_outputs(verdict, report_samples, args.json_out, args.report_html, args.report_md, args.csv_out)
    sys.stdout.write(out_s)
    v_state = verdict.get("verdict")
    if v_state == "PASS":
        return 0
    if v_state == "REGRESSION":
        return 2
    if verdict.get("schema") == BUNDLE_VERIFY_SCHEMA:
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
