#!/usr/bin/env python3
"""Zero-write read-only live acceptance verifier for NX789J iOS 26 baseband userland.

Strictly READ-ONLY: NEVER writes sysctls, never mutates CarrierBundles or plists,
never kills/restarts CommCenter or abm-helper, never flashes, and never touches
boot_b / vendor_boot_b / LUN 5.

Supported schemas & modes (all strictly read-only, zero PII):
  - `nx789j.bb_userland.verify.v1` : single-shot log/ps/crash/bootargs audit
    (`--offline-fixture all`, `--stdin`, `--bundle-file`, `--log-file`, `--com7`)
  - `nx789j.bb_userland.series.v1` : multi-sample soak stability & zero-restart audit
    (`--offline-fixture series-all`, `--series`, `--series-stdin`, `--com7 --com7-series N`)
  - `nx789j.bb_userland.serial.v1` : COM6 boot / serial log replay audit
    (`--offline-fixture serial-all`, `--serial-log PATH`)
  - `nx789j.bb_userland.diff.v1`   : cross-wave baseline vs candidate regression gate
    (`--offline-fixture diff-all`, `--compare BASE_JSON CAND_JSON`, exit rc=2 on regression)
  - `nx789j.bb_userland.trend.v1`  : multi-wave chronological evolution & regression gate
    (`--offline-fixture trend-all`, `--trend WAVE1.json WAVE2.json [...]`, exit rc=2 on regression)

Optional zero-CDN, zero-JS offline morning diagnostic reports:
  - `--report-html PATH` (inline HTML5 SVG + strict `html.escape(..., quote=True)`)
  - `--report-md PATH`   (concise pure-LF Markdown summary)

Exit codes: `0` on PASS, `2` on cross-wave `--compare`/`--trend` REGRESSION or `--verify-bundle` tamper, `1` on FAIL/error.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import html
import io
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

VERIFY_SCHEMA = "nx789j.bb_userland.verify.v1"
SERIES_SCHEMA = "nx789j.bb_userland.series.v1"
SERIAL_SCHEMA = "nx789j.bb_userland.serial.v1"
DIFF_SCHEMA = "nx789j.bb_userland.diff.v1"
TREND_SCHEMA = "nx789j.bb_userland.trend.v1"
BUNDLE_SCHEMA = "nx789j.bb_userland.bundle.v1"
BUNDLE_VERIFY_SCHEMA = "nx789j.bb_userland.bundle_verify.v1"
VALID_TREND_INPUT_SCHEMAS = (VERIFY_SCHEMA, SERIES_SCHEMA, SERIAL_SCHEMA)

VALID_PROFILES = (
    "any",
    "boot-ready",
    "ims-ready",
    "volte-active",
    "wave7-compat",
)

VALID_SERIES_MODES = (
    "auto",
    "boot-soak",
    "ims-soak",
    "volte-soak",
    "wave7-compat",
)

SERIES_MODE_TO_PROFILE = {
    "auto": "any",
    "boot-soak": "boot-ready",
    "ims-soak": "ims-ready",
    "volte-soak": "volte-active",
    "wave7-compat": "wave7-compat",
}

SINGLE_FIXTURES = (
    "all",
    "boot-ready",
    "ims-ready",
    "volte-active",
    "wave7-compat",
    "live-v58-wave6-com7",
    "live-v58-wave7-unicom-com7",
    "fault-prologue",
    "fault-skywalk",
    "fault-pdp-cap",
    "fault-emerg-ext",
    "fault-crash",
    "fault-pid-mismatch",
    "fault-bootarg",
    "fault-pii",
)

SERIES_FIXTURES = (
    "series-all",
    "series-boot-soak",
    "series-ims-soak",
    "series-fault-restart",
    "series-fault-crash",
    "series-fault-cap-regress",
    "series-fault-warning",
)

SERIAL_FIXTURES = (
    "serial-all",
    "serial-boot-clean",
    "serial-kernel-only",
    "serial-v58-wave6-live",
    "serial-v58-wave7-unicom-live",
    "serial-v58-wave9-live",
    "serial-fault-crash",
    "serial-fault-fail-closed",
    "serial-fault-bootarg",
    "serial-fault-pii",
)

DIFF_FIXTURES = (
    "diff-all",
    "diff-steady",
    "diff-improved",
    "diff-live-v58-w6-to-w7",
    "diff-reg-cap-lost",
    "diff-reg-crash",
    "diff-reg-restart",
    "diff-reg-pii",
    "diff-reg-hang",
)

BUNDLE_FIXTURES = (
    "bundle-all",
)

TREND_FIXTURES = (
    "trend-all",
)

ALL_FIXTURES = (
    SINGLE_FIXTURES + SERIES_FIXTURES + SERIAL_FIXTURES + DIFF_FIXTURES + BUNDLE_FIXTURES + TREND_FIXTURES
)

# Strictly read-only commands used in --com7 / --com7-series mode (enforced by whitelist + token guard).
READONLY_LOG_CMD = "cat /tmp/hakios_bb26.log 2>/dev/null || true"
READONLY_PS_CMD = "ps aux | grep -E '[C]ommCenter|[a]bm-helper' || true"
READONLY_CRASH_CMD = (
    "ls -1t /var/mobile/Library/Logs/CrashReporter /Library/Logs/CrashReporter 2>/dev/null "
    "| grep -iE '(CommCenter|abm-helper)' | head -n 20 || true"
)
READONLY_BOOTARGS_CMD = "sysctl -n kern.bootargs 2>/dev/null || true"

ALLOWED_READONLY_COM7_CMDS = frozenset({
    READONLY_LOG_CMD,
    READONLY_PS_CMD,
    READONLY_CRASH_CMD,
    READONLY_BOOTARGS_CMD,
})

FORBIDDEN_WRITE_TOKENS = (
    "sysctl -w",
    "nvram ",
    "kill ",
    "killall",
    "pkill",
    "launchctl",
    "reboot",
    "halt",
    "shutdown",
    "rm ",
    "mv ",
    "cp ",
    "dd ",
    "chmod",
    "chown",
    "fastboot",
    "flash",
    " >",
    ">>",
    "tee ",
    "plutil",
    "defaults write",
)

FORBIDDEN_BOOTARG_KEYS = (
    "bb_sms_fallback",
    "bb_pkt_filter",
    "bb_dsds_dual_sa",
    "bb_pdp_count",
    "bb_emerg_qmi_ext",
)

POLICY_INIT_KEYS = (
    "fake_boot",
    "ap_media",
    "block_resets",
    "no_reset_panic",
    "no_esim",
    "no_skywalk",
    "sms_fb",
    "no_pkt_flt",
    "no_dual_sa",
    "pdp_cap",
    "no_emerg_ext",
)

# Zero-PII guard: detects unmasked IMEI / IMSI / ICCID / MSISDN leaks without logging raw values.
PII_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("labeled_imei", re.compile(r"\bimei\s*[:=]\s*['\"]?\d{14,16}\b", re.I)),
    ("labeled_imsi", re.compile(r"\bimsi\s*[:=]\s*['\"]?\d{14,15}\b", re.I)),
    ("labeled_iccid", re.compile(r"\biccid\s*[:=]\s*['\"]?\d{18,20}[0-9A-Fa-f]?\b", re.I)),
    ("labeled_msisdn", re.compile(r"\b(?:msisdn|mdn|phone_?number)\s*[:=]\s*['\"]?\+?\d{10,15}\b", re.I)),
    ("raw_cn_iccid", re.compile(r"(?<![0-9A-Fa-f])8986\d{15,16}(?![0-9A-Fa-f])")),
    ("raw_cn_imsi", re.compile(r"(?<![0-9A-Fa-f])460(?:0[0-9]|1[0-5]|20)\d{10}(?![0-9A-Fa-f])")),
)

CRASH_PROC_RE = re.compile(
    r"(?:CommCenter|abm-helper).*\.(?:ips|crash)(?:\.synced)?$",
    re.I,
)

SERIAL_CRASH_LINE_RE = re.compile(
    r"(?:CommCenter|abm-helper).*(?:\bEXC_BAD_ACCESS\b|\bEXC_CRASH\b|\bSIGSEGV\b|\bSIGABRT\b|\bSIGBUS\b|\bSIGKILL\b|\bPAC\s+(?:auth|failure)\b|\bfatal\s+error\b|\bpanic\b|\babort(?:ed|ing)?\b|\bcrashed\b|\bjetsam\b|\bwatchdog\s+timeout\b)"
    r"|(?:\bEXC_BAD_ACCESS\b|\bEXC_CRASH\b|\bSIGSEGV\b|\bSIGABRT\b|\bPAC\s+auth\s+fail\b).*(?:CommCenter|abm-helper)",
    re.I,
)

SERIAL_BOOT_SIGNAL_RE = re.compile(
    r"(?:hakios-bb:|hakios_bb|AppleBaseband|CommCenter|abm-helper|kern\.bootargs|boot-args|bb_fake_boot=|bb_ap_media=)",
    re.I,
)

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _strip_ansi(text: str) -> str:
    """Strip terminal ANSI escape sequences from raw COM6 serial or hot.py streams."""
    return ANSI_ESCAPE_RE.sub("", text) if "\x1b" in text else text

SAMPLE_DELIM_RE = re.compile(
    r"^\s*(?:---+\s*SAMPLE(?:\s+([^\r\n-]+?))?\s*---+|\[\s*SAMPLE(?:\s+([^\]]+?))?\s*\]|===+\s*SAMPLE(?:\s+([^\r\n=]+?))?\s*===+)\s*$",
    re.I,
)

INIT_RE = re.compile(r"^hakios-bb:\s+init\s+(.+)$")
MG_RE = re.compile(r"^hakios-bb:\s+mg\s+HasBaseband=(\d+)\s+cellular-data=(\d+)\s*$")
SKYWALK_RE = re.compile(
    r"^hakios-bb:\s+PSVoiceOnApUseSkywalk\s+(\d+)\s*->\s*(\d+)\s+\(once=(-?\d+)\s+flag=(\d+)->(\d+)\s+addr=(0x[0-9a-fA-F]+)\)\s*$"
)
CAP_BOOL_RE = re.compile(
    r"^hakios-bb:\s+(capabilities::[A-Za-z0-9_:]+)\s+(\d+)\s*->\s*(\d+)\s+\(flag=(0x[0-9a-fA-F]+)\s+guard=(0x[0-9a-fA-F]+)\)\s*$"
)
CAP_SCALAR_RE = re.compile(
    r"^hakios-bb:\s+(capabilities::[A-Za-z0-9_:]+)\s+(\d+)\s*->\s*(\d+)\s+\(val=(0x[0-9a-fA-F]+)\s+width=(\d+)\s+guard=(0x[0-9a-fA-F]+)\)\s*$"
)
IMS_PATCH_RE = re.compile(
    r"^hakios-bb:\s+patched\s+IMSConfig\s+plist\s+\(src=([^\s)]+)\s+count=(\d+)(?:\s+ap=(\d+)\s+sms_fb=(\d+))?\)\s*$"
)
VERIFY_SKIP_RE = re.compile(
    r"^hakios-bb:\s+skip\s+IMSConfig\s+patch\s+during\s+CarrierBundle\s+verify\s+\(src=([^\s)]+)\s+depth=(\d+)\s+count=(\d+)\)\s*$"
)
SHOULD_AP_RE = re.compile(
    r"^hakios-bb:\s+shouldUseAPMediaStack\(wifi=(\d+)\s+apOnly=(\d+)\s+cs=(\d+)\)\s*->\s*(\d+)\s+\(count=(\d+)\)\s*$"
)
IPT_ARMED_RE = re.compile(
    r"^hakios-bb:\s+ipt\s+rtp\s+guard\s+armed\s+\(queue_slot=(0x[0-9a-fA-F]+)\s+mgr_slot=(0x[0-9a-fA-F]+)\s+span=(0x[0-9a-fA-F]+)\s+rel=(\d+)\)\s*$"
)
RTP_ALIAS_RE = re.compile(
    r"^hakios-bb:\s+aliased\s+RTPManager::m_controllers\[Baseband\(2\)\]\s*->\s*AVCRTPStackController\s+\(status=(\d+)\s+rtp=(0x[0-9a-fA-F]+)\s+avc=(0x[0-9a-fA-F]+)\s+prev_qmi=(0x[0-9a-fA-F]+)\s+released=(\d+)\)\s*$"
)

FAIL_CLOSED_PATTERNS = (
    "prologue mismatch",
    "layout mismatch",
    "guard uninitialized",
    "slot span invalid",
    "symbols unavailable",
    "unsupported scalar width",
    "buffer too small",
    "refusing unsafe write",
)


def assert_readonly_command(cmd: str, *, enforce_whitelist: bool = True) -> None:
    """Reject any command not in the strict read-only whitelist or containing write tokens."""
    stripped = cmd.strip()
    if enforce_whitelist and stripped not in ALLOWED_READONLY_COM7_CMDS:
        raise RuntimeError(f"Refusing non-whitelisted COM7 command: {cmd}")
    low = f" {stripped.lower()} "
    sanitized = re.sub(r"2>/dev/null", "", low)
    for tok in FORBIDDEN_WRITE_TOKENS:
        if tok in sanitized:
            raise RuntimeError(f"Refusing non-readonly command (matched {tok!r}): {cmd}")


def scan_zero_pii(*texts: str) -> List[str]:
    """Return PII category names detected across input texts (NEVER returns raw PII digits)."""
    hits: List[str] = []
    combined = "\n".join(t for t in texts if t)
    if not combined:
        return hits
    for cat, rx in PII_PATTERNS:
        if rx.search(combined) and cat not in hits:
            hits.append(cat)
    return hits


def _parse_int(val: str, base: int = 10) -> Optional[int]:
    try:
        return int(val, base)
    except ValueError:
        return None


def _extract_latest_commcenter_session(lines: Sequence[str]) -> Tuple[List[str], int]:
    """Slice `/tmp/hakios_bb26.log` from the latest `init proc=CommCenter` line onward."""
    cc_starts: List[int] = []
    for idx, raw in enumerate(lines):
        s = raw.strip()
        m = INIT_RE.match(s)
        if m:
            kv = dict(tok.split("=", 1) for tok in m.group(1).split() if "=" in tok)
            if kv.get("proc") == "CommCenter":
                cc_starts.append(idx)
    if not cc_starts:
        return [ln.strip() for ln in lines if ln.strip()], 0

    start = cc_starts[-1]
    out: List[str] = []
    in_other_proc = False
    for raw in lines[start:]:
        s = raw.strip()
        if not s:
            continue
        m = INIT_RE.match(s)
        if m:
            kv = dict(tok.split("=", 1) for tok in m.group(1).split() if "=" in tok)
            proc = kv.get("proc")
            if proc == "CommCenter":
                in_other_proc = False
                out.append(s)
            else:
                in_other_proc = True
            continue
        if in_other_proc:
            if any(k in s for k in ("IMSConfig", "shouldUseAPMediaStack", "RTPManager", "PSVoiceOnApUseSkywalk", "ipt rtp guard")):
                in_other_proc = False
                out.append(s)
            continue
        out.append(s)
    return out, len(cc_starts)


def parse_bb26_log(text: str) -> Dict[str, Any]:
    """Parse `/tmp/hakios_bb26.log` (latest CommCenter session) with zero PII."""
    raw_lines = text.splitlines()
    session_lines, cc_init_count = _extract_latest_commcenter_session(raw_lines)

    init_kv: Dict[str, Any] = {}
    abm_init_seen = False
    for raw in raw_lines:
        m = INIT_RE.match(raw.strip())
        if m and "proc=abm-helper" in m.group(1):
            abm_init_seen = True

    mg: Dict[str, Optional[int]] = {"has_baseband": None, "cellular_data": None}
    skywalk: Dict[str, Any] = {"present": False, "before": None, "after": None, "flag_after": None}
    caps: Dict[str, Dict[str, Any]] = {}
    ipt_guard: Dict[str, Any] = {"armed": False, "span": None, "rel": None}
    rtp_alias: Dict[str, Any] = {"aliased": False, "status": None, "released": None}
    ims_patches: Dict[str, Any] = {"count": 0, "ap_count": 0, "sms_fb_max": 0, "sources": []}
    verify_skips = 0
    should_ap_calls: List[Dict[str, int]] = []
    fail_closed_warnings: List[str] = []

    for line in session_lines:
        low = line.lower()
        for pat in FAIL_CLOSED_PATTERNS:
            if pat in low:
                fail_closed_warnings.append(pat)

        m = INIT_RE.match(line)
        if m:
            for tok in m.group(1).split():
                if "=" not in tok:
                    continue
                k, v = tok.split("=", 1)
                if k == "proc":
                    init_kv[k] = v
                else:
                    iv = _parse_int(v)
                    init_kv[k] = iv if iv is not None else v
            continue

        m = MG_RE.match(line)
        if m:
            mg["has_baseband"] = int(m.group(1))
            mg["cellular_data"] = int(m.group(2))
            continue

        m = SKYWALK_RE.match(line)
        if m:
            skywalk = {
                "present": True,
                "before": int(m.group(1)),
                "after": int(m.group(2)),
                "once": int(m.group(3)),
                "flag_before": int(m.group(4)),
                "flag_after": int(m.group(5)),
            }
            continue

        m = CAP_BOOL_RE.match(line)
        if m:
            caps[m.group(1)] = {
                "before": int(m.group(2)),
                "after": int(m.group(3)),
                "width": 1,
                "kind": "bool",
            }
            continue

        m = CAP_SCALAR_RE.match(line)
        if m:
            caps[m.group(1)] = {
                "before": int(m.group(2)),
                "after": int(m.group(3)),
                "width": int(m.group(5)),
                "kind": "scalar",
            }
            continue

        m = IPT_ARMED_RE.match(line)
        if m:
            ipt_guard = {
                "armed": True,
                "span": int(m.group(3), 16),
                "rel": int(m.group(4)),
            }
            continue

        m = RTP_ALIAS_RE.match(line)
        if m:
            rtp_alias = {
                "aliased": True,
                "status": int(m.group(1)),
                "released": int(m.group(5)),
            }
            continue

        m = IMS_PATCH_RE.match(line)
        if m:
            src = m.group(1)
            cnt = int(m.group(2))
            ap = int(m.group(3)) if m.group(3) is not None else 1
            sms_fb = int(m.group(4)) if m.group(4) is not None else 0
            ims_patches["count"] = max(ims_patches["count"], cnt)
            if ap == 1:
                ims_patches["ap_count"] += 1
            ims_patches["sms_fb_max"] = max(ims_patches["sms_fb_max"], sms_fb)
            if src not in ims_patches["sources"]:
                ims_patches["sources"].append(src)
            continue

        m = VERIFY_SKIP_RE.match(line)
        if m:
            verify_skips = max(verify_skips, int(m.group(3)))
            continue

        m = SHOULD_AP_RE.match(line)
        if m:
            should_ap_calls.append({
                "wifi": int(m.group(1)),
                "ap_only": int(m.group(2)),
                "cs": int(m.group(3)),
                "ret": int(m.group(4)),
            })
            continue

    return {
        "present": bool(init_kv),
        "commcenter_init_count": cc_init_count,
        "abm_helper_init_seen": abm_init_seen,
        "init": init_kv,
        "mobilegestalt": mg,
        "skywalk": skywalk,
        "capabilities": caps,
        "ipt_guard": ipt_guard,
        "rtp_alias": rtp_alias,
        "ims_patches": ims_patches,
        "verify_guard_skips": verify_skips,
        "should_ap_calls": should_ap_calls,
        "fail_closed_warnings": fail_closed_warnings,
    }


def parse_ps_output(text: str) -> Dict[str, Any]:
    """Detect live `CommCenter` and `abm-helper` processes and zombie states from `ps aux` or `hot.py ps`."""
    procs: Dict[str, List[Dict[str, Any]]] = {"CommCenter": [], "abm-helper": []}
    for raw in text.splitlines():
        line = raw.strip()
        if (
            not line
            or line.startswith("USER ")
            or line.startswith("PID ")
            or line.startswith("error ")
            or line.startswith("status=")
            or line.startswith("[exit=")
            or "grep " in line
        ):
            continue
        parts = line.split(None, 10)
        pid: Optional[int] = None
        stat = "S"
        cmd = ""
        if len(parts) >= 11 and _parse_int(parts[1]) is not None:
            pid = _parse_int(parts[1])
            stat = parts[7]
            cmd = parts[10]
        else:
            # Native `hot.py ps` (OP_PS: `PID\tPPID\tCOMM`) or compact `PID /path/to/exe`
            short_parts = line.split(None, 2)
            if len(short_parts) == 3 and _parse_int(short_parts[0]) is not None and _parse_int(short_parts[1]) is not None:
                pid = _parse_int(short_parts[0])
                cmd = short_parts[2]
            elif len(short_parts) >= 2 and _parse_int(short_parts[0]) is not None:
                pid = _parse_int(short_parts[0])
                cmd = short_parts[-1]
        if pid is None or not cmd:
            continue
        base_exe = cmd.split()[0].rsplit("/", 1)[-1]
        entry = {"pid": pid, "stat": stat, "zombie": stat.upper().startswith("Z")}
        if base_exe == "CommCenter":
            procs["CommCenter"].append(entry)
        elif base_exe == "abm-helper":
            procs["abm-helper"].append(entry)

    cc_pids = [p["pid"] for p in procs["CommCenter"] if not p["zombie"]]
    return {
        "present": bool(text.strip()),
        "commcenter_alive": bool(cc_pids),
        "commcenter_pids": cc_pids,
        "abm_helper_alive": any(not p["zombie"] for p in procs["abm-helper"]),
        "zombies": [
            f"{k}:{p['pid']}"
            for k, plist in procs.items()
            for p in plist
            if p["zombie"]
        ],
    }


def parse_crash_list(text: str) -> List[str]:
    """Extract CommCenter / abm-helper `.ips` / `.crash` filenames from CrashReporter listing."""
    hits: List[str] = []
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("["):
            continue
        name = s.rsplit("/", 1)[-1]
        if CRASH_PROC_RE.search(name):
            hits.append(name)
    return hits


def parse_bootargs_audit(text: str) -> Dict[str, Any]:
    """Verify zero forbidden Wave 6/7/8 boot-arg tokens appear in `kern.bootargs`."""
    cleaned_lines = [
        ln.strip()
        for ln in text.splitlines()
        if ln.strip() and not re.match(r"^\[exit=\d+\]$", ln.strip())
    ]
    raw = " ".join(cleaned_lines).strip()
    if raw.startswith("status="):
        m_st = re.match(r"^status=(\d+)\s*:\s*(.*)$", raw)
        if m_st:
            if int(m_st.group(1)) != 0:
                return {
                    "present": False,
                    "token_count": 0,
                    "forbidden_tokens": [],
                }
            raw = m_st.group(2).strip()
    if raw.startswith("kern.bootargs:"):
        raw = raw.split(":", 1)[1].strip()
    raw = raw.replace("\x00", " ").strip()
    tokens = raw.split() if raw else []
    found_forbidden: List[str] = []
    for tok in tokens:
        key = tok.split("=", 1)[0].strip("'\"")
        if key in FORBIDDEN_BOOTARG_KEYS and key not in found_forbidden:
            found_forbidden.append(key)
    return {
        "present": bool(raw),
        "token_count": len(tokens),
        "forbidden_tokens": found_forbidden,
    }


def split_combined_bundle(text: str) -> Dict[str, str]:
    """Split a combined `--stdin` or bundle text into log/ps/crashes/bootargs sections."""
    sections: Dict[str, List[str]] = {"log": [], "ps": [], "crashes": [], "bootargs": []}
    cur: Optional[str] = None
    header_map = {
        "[LOG]": "log",
        "[LOGS]": "log",
        "[BB26_LOG]": "log",
        "[PS]": "ps",
        "[CRASHES]": "crashes",
        "[CRASH]": "crashes",
        "[BOOTARGS]": "bootargs",
    }
    for raw in text.splitlines():
        s = raw.strip()
        if s.upper() in header_map:
            cur = header_map[s.upper()]
            continue
        if cur is not None:
            sections[cur].append(raw)
            continue
        if s.startswith("hakios-bb:"):
            sections["log"].append(raw)
        elif (
            s.startswith("kern.bootargs:")
            or any(k in s for k in ("bb_fake_boot=", "bb_ap_media=", "serial=", "debug="))
            and "hakios-bb:" not in s
            and len(s.split(None, 10)) < 11
        ):
            sections["bootargs"].append(raw)
        elif CRASH_PROC_RE.search(s.rsplit("/", 1)[-1]) and len(s.split()) == 1:
            sections["crashes"].append(raw)
        elif len(s.split(None, 10)) >= 11 and _parse_int(s.split(None, 10)[1]) is not None:
            sections["ps"].append(raw)
        elif (
            len(s.split()) in (2, 3)
            and _parse_int(s.split()[0]) is not None
            and s.split()[-1].rsplit("/", 1)[-1] in ("CommCenter", "abm-helper")
        ):
            sections["ps"].append(raw)
    return {k: "\n".join(v) for k, v in sections.items()}


def verify_bb_userland_live(
    log_text: str,
    ps_text: str = "",
    crash_text: str = "",
    bootargs_text: str = "",
    expect_profile: str = "any",
    require_ps: bool = True,
) -> Dict[str, Any]:
    """Evaluate all read-only NX789J baseband userland invariants and emit strict JSON verdict."""
    if expect_profile not in VALID_PROFILES:
        raise ValueError(f"Unknown profile {expect_profile!r}; expected one of {VALID_PROFILES}")

    log = parse_bb26_log(log_text)
    ps = parse_ps_output(ps_text)
    crashes = parse_crash_list(crash_text)
    ba = parse_bootargs_audit(bootargs_text)
    pii_hits = scan_zero_pii(log_text, ps_text, crash_text, bootargs_text)

    checks: List[Dict[str, Any]] = []
    failures: List[str] = []

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    init = log["init"]
    caps = log["capabilities"]

    # 0. Strict zero-PII guard
    _chk("bb26_zero_pii", len(pii_hits) == 0, f"pii_categories={pii_hits}")

    # 1. Core constructor init & MobileGestalt
    _chk(
        "bb26_commcenter_init_present",
        bool(log["present"] and init.get("proc") == "CommCenter" and isinstance(init.get("pid"), int)),
        f"proc={init.get('proc')} pid={init.get('pid')} init_count={log['commcenter_init_count']}",
    )
    _chk(
        "bb26_zero_fail_closed_warnings",
        len(log["fail_closed_warnings"]) == 0,
        f"warnings={log['fail_closed_warnings'][:5]}",
    )
    mg = log["mobilegestalt"]
    _chk(
        "bb26_mobilegestalt_ready",
        mg["has_baseband"] == 1 and mg["cellular_data"] == 1,
        f"HasBaseband={mg['has_baseband']} cellular_data={mg['cellular_data']}",
    )

    # 2. Fake boot, reset-panic guard & no-eSIM alignment
    if init.get("fake_boot") == 1:
        sb = caps.get("capabilities::abs::shouldBoot")
        _chk("cap_should_boot_zero", bool(sb and sb["after"] == 0), f"entry={sb}")
    if init.get("no_reset_panic") == 1:
        sp = caps.get("capabilities::abs::shouldPanicOnBasebandReset")
        _chk("cap_no_panic_on_reset", bool(sp and sp["after"] == 0), f"entry={sp}")
    if init.get("no_esim") == 1:
        pp = caps.get("capabilities::ct::getProvisioningProfileSupport")
        vs = caps.get("capabilities::ct::supportedVinylSlotCount")
        _chk(
            "cap_no_esim_vinyl_zero",
            bool(pp and pp["after"] == 0 and pp["width"] == 4 and vs and vs["after"] == 0 and vs["width"] == 8),
            f"prov={pp} vinyl={vs}",
        )

    # 3. AP Media Stack & NoSkywalk
    if init.get("no_skywalk") == 1:
        sw = log["skywalk"]
        _chk(
            "skywalk_disabled",
            bool(sw["present"] and sw["after"] == 0),
            f"before={sw.get('before')} after={sw.get('after')} flag_after={sw.get('flag_after')}",
        )
    if init.get("ap_media") == 1:
        ig = log["ipt_guard"]
        _chk(
            "ipt_rtp_guard_armed",
            bool(ig["armed"] and ig["span"] == 0x20 and ig["rel"] == 1),
            f"armed={ig['armed']} span={hex(ig['span']) if ig['span'] is not None else None} rel={ig['rel']}",
        )

    # 4. Wave 6 capability overrides
    if init.get("no_pkt_flt") == 1:
        pf = caps.get("capabilities::radio::getPacketFilteringVersion")
        _chk(
            "wave6_pkt_filter_disabled",
            bool(pf and pf["after"] == 0 and pf["width"] == 4),
            f"entry={pf}",
        )
    if init.get("no_dual_sa") == 1:
        dsa = caps.get("capabilities::ct::supportsSimultaneousNRStandaloneInDualSIMMode")
        _chk(
            "wave6_dsds_dual_sa_disabled",
            bool(dsa and dsa["after"] == 0 and dsa["width"] == 1),
            f"entry={dsa}",
        )

    # 5. Wave 7 PDP context slot alignment (10 -> 4)
    pdp_cap = init.get("pdp_cap")
    if isinstance(pdp_cap, int) and pdp_cap > 0:
        pdp_ov = caps.get("capabilities::ct::supportedPDPContextCount")
        _chk(
            "wave7_pdp_count_aligned",
            bool(pdp_ov and pdp_ov["after"] == pdp_cap and pdp_ov["width"] == 8 and 1 <= pdp_cap <= 10),
            f"init_pdp_cap={pdp_cap} override={pdp_ov}",
        )

    # 6. Wave 8 Emergency QMI extensions override (1 -> 0)
    no_emerg_ext = init.get("no_emerg_ext")
    if no_emerg_ext == 1:
        ee = caps.get("capabilities::ct::supportsEmergencyQMIExtensions")
        _chk(
            "wave8_emerg_qmi_ext_disabled",
            bool(ee and ee["after"] == 0 and ee["width"] == 1),
            f"entry={ee}",
        )
    elif expect_profile in ("boot-ready", "ims-ready", "volte-active"):
        _chk(
            "wave8_emerg_qmi_ext_present",
            False,
            f"no_emerg_ext missing or disabled in init (got {no_emerg_ext}); use --expect-profile wave7-compat for pre-Wave8 logs",
        )

    # 7. Profile-specific runtime checks (IMSConfig + RTP alias + shouldUseAPMediaStack)
    if expect_profile in ("ims-ready", "volte-active"):
        ip = log["ims_patches"]
        _chk(
            "profile_ims_config_patched",
            ip["count"] >= 1 and ip["ap_count"] >= 1,
            f"count={ip['count']} ap_count={ip['ap_count']} sms_fb_max={ip['sms_fb_max']} sources={ip['sources']}",
        )
        if init.get("sms_fb") == 1:
            _chk(
                "profile_wave6_sms_fallback_applied",
                ip["sms_fb_max"] >= 1,
                f"sms_fb_max={ip['sms_fb_max']}",
            )
        ra = log["rtp_alias"]
        _chk(
            "profile_belt2_rtp_aliased",
            bool(ra["aliased"] and ra["status"] in (1, 2)),
            f"aliased={ra['aliased']} status={ra['status']} released={ra['released']}",
        )
    if expect_profile == "volte-active":
        non_cs_true = [c for c in log["should_ap_calls"] if c["cs"] == 0 and c["ret"] == 1]
        cs_bad = [c for c in log["should_ap_calls"] if c["cs"] == 1 and c["ret"] != 0]
        _chk(
            "profile_volte_should_use_ap_active",
            len(non_cs_true) >= 1 and len(cs_bad) == 0,
            f"non_cs_true={len(non_cs_true)} cs_bad={len(cs_bad)}",
        )
    if expect_profile == "wave7-compat":
        _chk(
            "profile_wave7_pdp_cap_4",
            pdp_cap == 4,
            f"pdp_cap={pdp_cap}",
        )

    # 8. Live process liveness & PID parity
    if require_ps or ps["present"]:
        _chk("proc_commcenter_alive", bool(ps["commcenter_alive"]), f"pids={ps['commcenter_pids']}")
        _chk("proc_zero_zombies", len(ps["zombies"]) == 0, f"zombies={ps['zombies']}")
        init_pid = init.get("pid")
        if isinstance(init_pid, int) and ps["commcenter_pids"]:
            _chk(
                "proc_commcenter_pid_matches_log",
                init_pid in ps["commcenter_pids"],
                f"log_pid={init_pid} live_pids={ps['commcenter_pids']}",
            )

    # 9. Zero CrashReporter `.ips` / `.crash`
    _chk("crashreporter_zero_bb_ips", len(crashes) == 0, f"count={len(crashes)} files={crashes[:5]}")

    # 10. Zero forbidden Wave 6/7/8 boot-args
    if ba["present"]:
        _chk(
            "bootargs_zero_forbidden_wave678_tokens",
            len(ba["forbidden_tokens"]) == 0,
            f"forbidden={ba['forbidden_tokens']} token_count={ba['token_count']}",
        )

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed

    pdp_ov_ent = caps.get("capabilities::ct::supportedPDPContextCount")
    dsa_ov_ent = caps.get("capabilities::ct::supportsSimultaneousNRStandaloneInDualSIMMode")
    prov_ov_ent = caps.get("capabilities::ct::getProvisioningProfileSupport")
    vin_ov_ent = caps.get("capabilities::ct::supportedVinylSlotCount")
    ee_ov_ent = caps.get("capabilities::ct::supportsEmergencyQMIExtensions")
    hotspot_pdp_aligned = bool(init.get("pdp_cap") == 4 and pdp_ov_ent and pdp_ov_ent.get("after") == 4)
    dsds_dual_sa_aligned = bool(init.get("no_dual_sa") == 1 and dsa_ov_ent and dsa_ov_ent.get("after") == 0)
    no_esim_physical_dsds_aligned = bool(
        init.get("no_esim") == 1
        and prov_ov_ent
        and prov_ov_ent.get("after") == 0
        and vin_ov_ent
        and vin_ov_ent.get("after") == 0
    )
    emerg_standard_qmi_aligned = bool(init.get("no_emerg_ext") == 1 and ee_ov_ent and ee_ov_ent.get("after") == 0)

    return {
        "schema": VERIFY_SCHEMA,
        "verdict": "PASS" if failed == 0 else "FAIL",
        "readonly": True,
        "zero_pii_ok": len(pii_hits) == 0,
        "lun5_touched": False,
        "profile": expect_profile,
        "checks_passed": passed,
        "checks_failed": failed,
        "failures": failures,
        "checks": checks,
        "parsed": {
            "log": log,
            "processes": {
                "commcenter_alive": ps["commcenter_alive"],
                "commcenter_pids": ps["commcenter_pids"],
                "abm_helper_alive": ps["abm_helper_alive"],
                "zombies": ps["zombies"],
            },
            "crashes": crashes,
            "bootargs": ba,
            "pii_categories": pii_hits,
            "wave9_readiness": {
                "hotspot_pdp_aligned": hotspot_pdp_aligned,
                "dsds_dual_sa_aligned": dsds_dual_sa_aligned,
                "no_esim_physical_dsds_aligned": no_esim_physical_dsds_aligned,
                "emerg_standard_qmi_aligned": emerg_standard_qmi_aligned,
                "all_wave6789_aligned": (
                    hotspot_pdp_aligned
                    and dsds_dual_sa_aligned
                    and no_esim_physical_dsds_aligned
                    and emerg_standard_qmi_aligned
                ),
            },
        },
    }


def _normalize_sample_item(item: Any, idx: int) -> Dict[str, Any]:
    """Normalize a series sample item (dict or combined bundle text) into canonical fields."""
    if isinstance(item, str):
        sec = split_combined_bundle(item)
        return {
            "label": f"t{idx}",
            "log": sec["log"],
            "ps": sec["ps"],
            "crashes": sec["crashes"],
            "bootargs": sec["bootargs"],
        }
    if not isinstance(item, dict):
        raise ValueError(f"Unsupported series sample type at index {idx}: {type(item).__name__}")
    label = str(item.get("label") or f"t{idx}")
    if "bundle" in item and isinstance(item["bundle"], str):
        sec = split_combined_bundle(item["bundle"])
    else:
        sec = {"log": "", "ps": "", "crashes": "", "bootargs": ""}
    log_s = str(item.get("log", sec["log"]) or "")
    ps_s = str(item.get("ps", sec["ps"]) or "")
    cr_s = str(item.get("crashes", item.get("crash", sec["crashes"])) or "")
    ba_s = str(item.get("bootargs", sec["bootargs"]) or "")
    out: Dict[str, Any] = {"label": label, "log": log_s, "ps": ps_s, "crashes": cr_s, "bootargs": ba_s}
    if "ts_ms" in item and isinstance(item["ts_ms"], (int, float)):
        out["ts_ms"] = int(item["ts_ms"])
    return out


def load_series_text(raw: str) -> List[Dict[str, Any]]:
    """Parse multi-sample series input (JSON array, wrapped JSON, NDJSON, or `--- SAMPLE ---` blocks)."""
    stripped = raw.strip()
    if not stripped:
        return []

    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, list):
                return [_normalize_sample_item(x, i) for i, x in enumerate(obj)]
            if isinstance(obj, dict) and isinstance(obj.get("samples"), list):
                return [_normalize_sample_item(x, i) for i, x in enumerate(obj["samples"])]
            if isinstance(obj, dict):
                return [_normalize_sample_item(obj, 0)]
        except json.JSONDecodeError:
            pass

        nd_items: List[Dict[str, Any]] = []
        nd_ok = True
        for line in stripped.splitlines():
            s = line.strip()
            if not s:
                continue
            try:
                rec = json.loads(s)
            except json.JSONDecodeError:
                nd_ok = False
                break
            nd_items.append(_normalize_sample_item(rec, len(nd_items)))
        if nd_ok and nd_items:
            return nd_items

    blocks: List[Tuple[Optional[str], List[str]]] = []
    cur_label: Optional[str] = None
    cur_lines: List[str] = []
    saw_delim = False
    for line in raw.splitlines():
        m = SAMPLE_DELIM_RE.match(line)
        if m:
            saw_delim = True
            if any(ln.strip() for ln in cur_lines):
                blocks.append((cur_label, cur_lines))
            lbl = next((g.strip() for g in m.groups() if g and g.strip()), None)
            cur_label = lbl
            cur_lines = []
            continue
        cur_lines.append(line)
    if any(ln.strip() for ln in cur_lines):
        blocks.append((cur_label, cur_lines))

    if not saw_delim and len(blocks) <= 1:
        return [_normalize_sample_item(raw, 0)] if stripped else []

    samples: List[Dict[str, Any]] = []
    for idx, (lbl, blines) in enumerate(blocks):
        sec = split_combined_bundle("\n".join(blines))
        samples.append({
            "label": lbl or f"t{idx}",
            "log": sec["log"],
            "ps": sec["ps"],
            "crashes": sec["crashes"],
            "bootargs": sec["bootargs"],
        })
    return samples


def verify_bb_userland_series(
    samples: Sequence[Any],
    series_mode: str = "auto",
    require_ps: bool = True,
    source_mode: Optional[str] = None,
) -> Dict[str, Any]:
    """Evaluate multi-sample baseband userland stability & zero-restart invariants."""
    if series_mode not in VALID_SERIES_MODES:
        raise ValueError(f"Unknown series_mode {series_mode!r}; expected one of {VALID_SERIES_MODES}")

    expect_profile = SERIES_MODE_TO_PROFILE[series_mode]
    norm_samples = [_normalize_sample_item(s, i) for i, s in enumerate(samples)]

    checks: List[Dict[str, Any]] = []
    failures: List[str] = []

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    _chk("series_min_samples", len(norm_samples) >= 2, f"sample_count={len(norm_samples)} (min=2)")

    per_sample: List[Dict[str, Any]] = []
    timeline: List[Dict[str, Any]] = []
    all_pii_ok = True

    for idx, samp in enumerate(norm_samples):
        s_res = verify_bb_userland_live(
            log_text=samp["log"],
            ps_text=samp["ps"],
            crash_text=samp["crashes"],
            bootargs_text=samp["bootargs"],
            expect_profile=expect_profile,
            require_ps=require_ps,
        )
        per_sample.append(s_res)
        if not s_res.get("zero_pii_ok", True):
            all_pii_ok = False
        p_log = s_res["parsed"]["log"]
        p_init = p_log["init"]
        p_crashes = s_res["parsed"]["crashes"]
        timeline.append({
            "index": idx,
            "label": samp["label"],
            "verdict": s_res["verdict"],
            "pid": p_init.get("pid"),
            "commcenter_init_count": p_log["commcenter_init_count"],
            "checks_passed": s_res["checks_passed"],
            "checks_failed": s_res["checks_failed"],
            "ims_patch_count": p_log["ims_patches"]["count"],
            "verify_guard_skips": p_log["verify_guard_skips"],
            "rtp_aliased": bool(p_log["rtp_alias"]["aliased"]),
            "should_ap_calls": len(p_log["should_ap_calls"]),
            "crash_count": len(p_crashes),
            "warning_count": len(p_log["fail_closed_warnings"]),
        })

    _chk("series_zero_pii", all_pii_ok, f"zero_pii_ok={all_pii_ok}")

    failed_indices = [
        f"{t['label']}(#{t['index']}:{per_sample[t['index']]['failures'][0] if per_sample[t['index']]['failures'] else 'fail'})"
        for t in timeline
        if t["verdict"] != "PASS"
    ]
    _chk(
        "series_all_samples_pass",
        len(norm_samples) >= 2 and len(failed_indices) == 0,
        f"passed={len(norm_samples) - len(failed_indices)}/{len(norm_samples)} failed={failed_indices[:4]}",
    )

    init_pids = [t["pid"] for t in timeline]
    valid_pids = [p for p in init_pids if isinstance(p, int)]
    unique_pids = sorted(set(valid_pids))
    init_counts = [t["commcenter_init_count"] for t in timeline]
    init_delta = (max(init_counts) - min(init_counts)) if init_counts else 0
    ps_pid_drift: List[str] = []
    if len(unique_pids) == 1:
        exp_pid = unique_pids[0]
        for idx, s_res in enumerate(per_sample):
            live_pids = s_res["parsed"]["processes"]["commcenter_pids"]
            if live_pids and exp_pid not in live_pids:
                ps_pid_drift.append(f"t{idx}:live={live_pids}")

    pid_stable = (
        len(norm_samples) >= 2
        and len(valid_pids) == len(norm_samples)
        and len(unique_pids) == 1
        and init_delta == 0
        and len(ps_pid_drift) == 0
    )
    _chk(
        "series_zero_commcenter_pid_restart",
        pid_stable,
        f"pids={init_pids} init_counts={init_counts} init_delta={init_delta} ps_drift={ps_pid_drift}",
    )

    total_crashes = sum(t["crash_count"] for t in timeline)
    crash_samples = [t["label"] for t in timeline if t["crash_count"] > 0]
    _chk(
        "series_zero_new_crashes",
        total_crashes == 0,
        f"total_crashes={total_crashes} samples={crash_samples[:5]}",
    )

    total_warnings = sum(t["warning_count"] for t in timeline)
    warn_samples = [t["label"] for t in timeline if t["warning_count"] > 0]
    _chk(
        "series_zero_new_fail_closed_warnings",
        total_warnings == 0,
        f"total_warnings={total_warnings} samples={warn_samples[:5]}",
    )

    policy_diffs: List[str] = []
    cap_diffs: List[str] = []
    if len(per_sample) >= 2:
        base_init = per_sample[0]["parsed"]["log"]["init"]
        base_caps = per_sample[0]["parsed"]["log"]["capabilities"]
        for idx in range(1, len(per_sample)):
            cur_init = per_sample[idx]["parsed"]["log"]["init"]
            cur_caps = per_sample[idx]["parsed"]["log"]["capabilities"]
            for k in POLICY_INIT_KEYS:
                if base_init.get(k) != cur_init.get(k):
                    policy_diffs.append(f"t{idx}:{k}({base_init.get(k)}->{cur_init.get(k)})")
            for cname, b_ent in base_caps.items():
                c_ent = cur_caps.get(cname)
                if c_ent is None or c_ent.get("after") != b_ent.get("after"):
                    cap_diffs.append(
                        f"t{idx}:{cname.rsplit('::', 1)[-1]}({b_ent.get('after')}->{c_ent.get('after') if c_ent else None})"
                    )
    policy_stable = len(norm_samples) >= 2 and len(policy_diffs) == 0 and len(cap_diffs) == 0
    _chk(
        "series_policy_capability_invariant",
        policy_stable,
        f"policy_diffs={policy_diffs[:4]} cap_diffs={cap_diffs[:4]}",
    )

    mono_issues: List[str] = []
    seen_rtp = False
    for idx, t in enumerate(timeline):
        if idx > 0:
            prev = timeline[idx - 1]
            if t["ims_patch_count"] < prev["ims_patch_count"]:
                mono_issues.append(f"t{idx}:ims_patches({prev['ims_patch_count']}->{t['ims_patch_count']})")
            if t["verify_guard_skips"] < prev["verify_guard_skips"]:
                mono_issues.append(f"t{idx}:verify_skips({prev['verify_guard_skips']}->{t['verify_guard_skips']})")
        if seen_rtp and not t["rtp_aliased"]:
            mono_issues.append(f"t{idx}:rtp_alias_regressed(True->False)")
        if t["rtp_aliased"]:
            seen_rtp = True
    _chk(
        "series_monotonic_ims_and_rtp_stability",
        len(mono_issues) == 0,
        f"issues={mono_issues[:4]} ims_max={max((t['ims_patch_count'] for t in timeline), default=0)} rtp_ever={seen_rtp}",
    )

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    mode_tag = source_mode or f"series-{series_mode}"
    last_parsed = per_sample[-1]["parsed"] if per_sample else {}
    return {
        "schema": SERIES_SCHEMA,
        "verdict": "PASS" if failed == 0 else "FAIL",
        "readonly": True,
        "zero_pii_ok": all_pii_ok,
        "lun5_touched": False,
        "mode": mode_tag,
        "series_mode": series_mode,
        "expect_profile": expect_profile,
        "sample_count": len(norm_samples),
        "checks_passed": passed,
        "checks_failed": failed,
        "failures": failures,
        "checks": checks,
        "summary": {
            "sample_count": len(norm_samples),
            "samples_passed": sum(1 for t in timeline if t["verdict"] == "PASS"),
            "samples_failed": sum(1 for t in timeline if t["verdict"] != "PASS"),
            "pid_stable": pid_stable,
            "observed_pids": unique_pids,
            "init_count_delta": init_delta,
            "total_crashes": total_crashes,
            "total_warnings": total_warnings,
            "ims_patches_max": max((t["ims_patch_count"] for t in timeline), default=0),
            "rtp_aliased_any": seen_rtp,
            "policy_stable": policy_stable,
        },
        "timeline": timeline,
        "latest_parsed": last_parsed,
    }


def verify_bb_userland_serial_log(text: str, *, mode: str = "serial-log") -> Dict[str, Any]:
    """Read-only replay audit of a captured COM6 boot/serial log (`nx789j.bb_userland.serial.v1`)."""
    clean_text = _strip_ansi(text)
    lines = clean_text.splitlines()
    pii_hits = scan_zero_pii(clean_text)

    bb_lines: List[str] = []
    bootarg_lines: List[str] = []
    crash_hits: List[str] = []
    fail_closed_hits: List[str] = []
    signal_count = 0

    for raw in lines:
        s = raw.strip()
        if not s:
            continue
        if SERIAL_BOOT_SIGNAL_RE.search(s):
            signal_count += 1
        idx_bb = s.find("hakios-bb:")
        if idx_bb >= 0:
            bb_part = s[idx_bb:]
            bb_lines.append(bb_part)
            low_bb = bb_part.lower()
            for pat in FAIL_CLOSED_PATTERNS:
                if pat in low_bb and pat not in fail_closed_hits:
                    fail_closed_hits.append(pat)
        if any(k in s for k in ("kern.bootargs", "boot-args", "bb_fake_boot=", "bb_ap_media=", "bb_pdp_count=", "bb_emerg_qmi_ext=", "bb_sms_fallback=", "bb_pkt_filter=", "bb_dsds_dual_sa=")):
            if idx_bb < 0:
                bootarg_lines.append(s)
        if SERIAL_CRASH_LINE_RE.search(s):
            crash_hits.append(s[:140])

    ba_forbidden: List[str] = []
    for bl in bootarg_lines:
        for tok in re.split(r"[\s,;'\"]+", bl):
            key = tok.split("=", 1)[0]
            if key in FORBIDDEN_BOOTARG_KEYS and key not in ba_forbidden:
                ba_forbidden.append(key)

    checks: List[Dict[str, Any]] = []
    failures: List[str] = []

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    _chk("serial_zero_pii", len(pii_hits) == 0, f"pii_categories={pii_hits}")
    _chk("serial_boot_signal_present", signal_count >= 1, f"signal_lines={signal_count} total_lines={len(lines)}")
    _chk("serial_zero_forbidden_bootargs", len(ba_forbidden) == 0, f"forbidden={ba_forbidden}")
    _chk("serial_zero_commcenter_fatal_crash", len(crash_hits) == 0, f"crash_lines={len(crash_hits)}")
    _chk("serial_zero_fail_closed_warnings", len(fail_closed_hits) == 0, f"warnings={fail_closed_hits}")

    bb_parsed: Optional[Dict[str, Any]] = None
    if bb_lines:
        bb_parsed = parse_bb26_log("\n".join(bb_lines))
        init = bb_parsed["init"]
        _chk(
            "serial_bb26_init_valid",
            bool(bb_parsed["present"] and init.get("proc") == "CommCenter" and isinstance(init.get("pid"), int)),
            f"proc={init.get('proc')} pid={init.get('pid')} init_count={bb_parsed['commcenter_init_count']}",
        )
        _chk(
            "serial_bb26_single_commcenter_session",
            bb_parsed["commcenter_init_count"] <= 1,
            f"commcenter_init_count={bb_parsed['commcenter_init_count']}",
        )
        caps = bb_parsed["capabilities"]
        if init.get("no_emerg_ext") == 1:
            ee = caps.get("capabilities::ct::supportsEmergencyQMIExtensions")
            _chk("serial_wave8_emerg_ext_zero", bool(ee and ee["after"] == 0), f"entry={ee}")
        if isinstance(init.get("pdp_cap"), int) and init["pdp_cap"] > 0:
            pdp = caps.get("capabilities::ct::supportedPDPContextCount")
            _chk("serial_wave7_pdp_aligned", bool(pdp and pdp["after"] == init["pdp_cap"]), f"entry={pdp}")

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    return {
        "schema": SERIAL_SCHEMA,
        "verdict": "PASS" if failed == 0 else "FAIL",
        "readonly": True,
        "zero_pii_ok": len(pii_hits) == 0,
        "lun5_touched": False,
        "mode": mode,
        "checks_passed": passed,
        "checks_failed": failed,
        "failures": failures,
        "checks": checks,
        "summary": {
            "total_lines": len(lines),
            "signal_lines": signal_count,
            "bb26_lines": len(bb_lines),
            "crash_line_count": len(crash_hits),
            "fail_closed_count": len(fail_closed_hits),
            "forbidden_bootargs": ba_forbidden,
            "commcenter_init_count": bb_parsed["commcenter_init_count"] if bb_parsed else 0,
        },
    }


def _extract_verdict_snapshot(obj: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize either `verify.v1` or `series.v1` payload into comparable metrics for `--compare`."""
    schema = str(obj.get("schema") or "")
    parsed = obj.get("parsed") if isinstance(obj.get("parsed"), dict) else obj.get("latest_parsed")
    if not isinstance(parsed, dict):
        parsed = {}
    log = parsed.get("log") if isinstance(parsed.get("log"), dict) else {}
    procs = parsed.get("processes") if isinstance(parsed.get("processes"), dict) else {}
    crashes = parsed.get("crashes") if isinstance(parsed.get("crashes"), list) else []
    ba = parsed.get("bootargs") if isinstance(parsed.get("bootargs"), dict) else {}
    ser_sum = obj.get("summary") if isinstance(obj.get("summary"), dict) and schema == SERIES_SCHEMA else None

    init = log.get("init") if isinstance(log.get("init"), dict) else {}
    caps = log.get("capabilities") if isinstance(log.get("capabilities"), dict) else {}
    sky = log.get("skywalk") if isinstance(log.get("skywalk"), dict) else {}
    ipt = log.get("ipt_guard") if isinstance(log.get("ipt_guard"), dict) else {}
    rtp = log.get("rtp_alias") if isinstance(log.get("rtp_alias"), dict) else {}
    ims = log.get("ims_patches") if isinstance(log.get("ims_patches"), dict) else {}
    warns = log.get("fail_closed_warnings") if isinstance(log.get("fail_closed_warnings"), list) else []

    raw_dump = json.dumps(obj, ensure_ascii=False)
    pii_cats = list(dict.fromkeys(
        [str(x) for x in (parsed.get("pii_categories") or []) if x]
        + scan_zero_pii(raw_dump)
    ))
    zero_pii_ok = bool(obj.get("zero_pii_ok", True)) and len(pii_cats) == 0

    crash_count = int(ser_sum.get("total_crashes", 0)) if ser_sum is not None else len(crashes)
    warn_count = int(ser_sum.get("total_warnings", 0)) if ser_sum is not None else len(warns)
    init_count = int(log.get("commcenter_init_count") or 0)
    if ser_sum is not None:
        pid_stable = bool(ser_sum.get("pid_stable", False))
        init_delta = int(ser_sum.get("init_count_delta") or 0)
    else:
        pid_stable = True
        init_delta = 0

    check_map: Dict[str, bool] = {}
    if isinstance(obj.get("checks"), list):
        for c in obj["checks"]:
            if isinstance(c, dict) and c.get("name"):
                check_map[str(c["name"])] = bool(c.get("pass"))

    return {
        "schema": schema,
        "verdict": str(obj.get("verdict") or "FAIL").upper(),
        "readonly": bool(obj.get("readonly", True)),
        "zero_pii_ok": zero_pii_ok,
        "pii_categories": pii_cats,
        "checks_passed": int(obj.get("checks_passed") or 0),
        "checks_failed": int(obj.get("checks_failed") or 0),
        "check_map": check_map,
        "init": init,
        "capabilities": caps,
        "skywalk_after": sky.get("after") if sky.get("present") else None,
        "ipt_armed": bool(ipt.get("armed")),
        "rtp_aliased": bool(rtp.get("aliased")) or bool(ser_sum and ser_sum.get("rtp_aliased_any")),
        "ims_patch_count": max(int(ims.get("count") or 0), int(ser_sum.get("ims_patches_max") or 0) if ser_sum else 0),
        "commcenter_alive": procs.get("commcenter_alive") if procs else None,
        "zombies": list(procs.get("zombies") or []) if procs else [],
        "commcenter_init_count": init_count,
        "pid_stable": pid_stable,
        "init_count_delta": init_delta,
        "crash_count": crash_count,
        "crashes": [str(x) for x in crashes],
        "warning_count": warn_count,
        "forbidden_bootargs": list(ba.get("forbidden_tokens") or []),
    }


def compare_bb_userland_verdicts(
    base_obj: Dict[str, Any],
    cand_obj: Dict[str, Any],
    *,
    base_label: str = "baseline",
    cand_label: str = "candidate",
) -> Dict[str, Any]:
    """Cross-wave regression gate (`nx789j.bb_userland.diff.v1`). Regression => `verdict=REGRESSION` (rc=2)."""
    b = _extract_verdict_snapshot(base_obj)
    c = _extract_verdict_snapshot(cand_obj)

    regressions: List[Dict[str, str]] = []
    improvements: List[str] = []

    def _reg(code: str, detail: str) -> None:
        regressions.append({"code": code, "detail": detail})

    # 1. Safety invariants: readonly & zero-PII
    if not c["readonly"]:
        _reg("NON_READONLY_BREACH", "candidate verdict reported readonly=false")
    if not c["zero_pii_ok"]:
        _reg("PII_LEAK_REGRESSION", f"PII leak detected in candidate (categories={c['pii_categories']})")

    # 2. Verdict & check failure count regression
    if b["verdict"] == "PASS" and c["verdict"] != "PASS":
        _reg("VERDICT_REGRESSION", f"verdict regressed {b['verdict']} -> {c['verdict']}")
    elif b["verdict"] != "PASS" and c["verdict"] == "PASS":
        improvements.append(f"verdict improved {b['verdict']} -> PASS")
    if c["checks_failed"] > b["checks_failed"]:
        _reg("CHECKS_FAILED_INCREASED", f"checks_failed increased {b['checks_failed']} -> {c['checks_failed']}")
    elif c["checks_failed"] < b["checks_failed"]:
        improvements.append(f"checks_failed reduced {b['checks_failed']} -> {c['checks_failed']}")

    # 3. Capability override loss & policy regression
    for cname, bent in b["capabilities"].items():
        if not isinstance(bent, dict):
            continue
        cent = c["capabilities"].get(cname)
        short = cname.rsplit("::", 1)[-1]
        if cent is None or not isinstance(cent, dict):
            _reg("CAPABILITY_OVERRIDE_LOST", f"{short} missing in candidate (baseline after={bent.get('after')})")
        elif cent.get("after") != bent.get("after"):
            _reg("CAPABILITY_OVERRIDE_LOST", f"{short} regressed {bent.get('after')} -> {cent.get('after')}")
    for pk in POLICY_INIT_KEYS:
        bv = b["init"].get(pk)
        cv = c["init"].get(pk)
        if isinstance(bv, int) and bv > 0 and (cv is None or cv != bv):
            _reg("POLICY_FLAG_REGRESSION", f"init.{pk} changed {bv} -> {cv}")
    if b["skywalk_after"] == 0 and c["skywalk_after"] != 0:
        _reg("CAPABILITY_OVERRIDE_LOST", f"PSVoiceOnApUseSkywalk regressed 0 -> {c['skywalk_after']}")
    if b["ipt_armed"] and not c["ipt_armed"]:
        _reg("CAPABILITY_OVERRIDE_LOST", "ipt rtp guard lost (armed True -> False)")
    if b["rtp_aliased"] and not c["rtp_aliased"]:
        _reg("IMS_RTP_ALIAS_REGRESSION", "RTPManager Baseband(2)->AVCRTPStackController alias lost")
    if b["ims_patch_count"] >= 1 and c["ims_patch_count"] == 0:
        _reg("IMS_CONFIG_PATCH_LOST", f"IMSConfig patches dropped {b['ims_patch_count']} -> 0")

    # 4. New crashes & fail-closed warnings
    if c["crash_count"] > b["crash_count"]:
        _reg("NEW_CRASH_REGRESSION", f"CrashReporter entries increased {b['crash_count']} -> {c['crash_count']} ({c['crashes'][:3]})")
    if c["warning_count"] > b["warning_count"]:
        _reg("NEW_FAIL_CLOSED_WARNING", f"fail-closed warnings increased {b['warning_count']} -> {c['warning_count']}")

    # 5. CommCenter restart / hang / zombie regression
    if b["commcenter_alive"] is True and c["commcenter_alive"] is False:
        _reg("COMMCENTER_DEAD_OR_HANG", "CommCenter live process disappeared (alive True -> False)")
    if len(c["zombies"]) > len(b["zombies"]):
        _reg("COMMCENTER_ZOMBIE_HANG", f"zombie processes increased {b['zombies']} -> {c['zombies']}")
    if b["commcenter_init_count"] >= 1 and c["commcenter_init_count"] > b["commcenter_init_count"]:
        _reg("COMMCENTER_RESTART_REGRESSION", f"commcenter_init_count increased {b['commcenter_init_count']} -> {c['commcenter_init_count']}")
    if b["pid_stable"] and not c["pid_stable"]:
        _reg("COMMCENTER_RESTART_REGRESSION", f"series pid_stable regressed True -> False (init_delta={c['init_count_delta']})")
    if b["check_map"].get("proc_commcenter_pid_matches_log") is True and c["check_map"].get("proc_commcenter_pid_matches_log") is False:
        _reg("COMMCENTER_RESTART_REGRESSION", "proc_commcenter_pid_matches_log regressed True -> False")

    # 6. Forbidden boot-arg introduction
    new_ba = [t for t in c["forbidden_bootargs"] if t not in b["forbidden_bootargs"]]
    if new_ba:
        _reg("FORBIDDEN_BOOTARG_INTRODUCED", f"forbidden boot-args added: {new_ba}")

    is_reg = len(regressions) > 0
    if is_reg:
        status = "REGRESSION"
        verdict = "REGRESSION"
    elif improvements or c["checks_passed"] > b["checks_passed"] or c["ims_patch_count"] > b["ims_patch_count"]:
        status = "IMPROVED"
        verdict = "PASS"
    else:
        status = "NO_REGRESSION"
        verdict = "PASS"

    deltas = [
        {"metric": "checks_passed", "base": b["checks_passed"], "cand": c["checks_passed"], "delta": c["checks_passed"] - b["checks_passed"]},
        {"metric": "checks_failed", "base": b["checks_failed"], "cand": c["checks_failed"], "delta": c["checks_failed"] - b["checks_failed"]},
        {"metric": "crash_count", "base": b["crash_count"], "cand": c["crash_count"], "delta": c["crash_count"] - b["crash_count"]},
        {"metric": "warning_count", "base": b["warning_count"], "cand": c["warning_count"], "delta": c["warning_count"] - b["warning_count"]},
        {"metric": "commcenter_init_count", "base": b["commcenter_init_count"], "cand": c["commcenter_init_count"], "delta": c["commcenter_init_count"] - b["commcenter_init_count"]},
        {"metric": "ims_patch_count", "base": b["ims_patch_count"], "cand": c["ims_patch_count"], "delta": c["ims_patch_count"] - b["ims_patch_count"]},
    ]

    checks_list = [
        {"name": "diff_zero_pii", "pass": c["zero_pii_ok"], "detail": f"base={b['zero_pii_ok']} cand={c['zero_pii_ok']}"},
        {"name": "diff_no_verdict_regression", "pass": not (b["verdict"] == "PASS" and c["verdict"] != "PASS"), "detail": f"{b['verdict']} -> {c['verdict']}"},
        {"name": "diff_no_capability_loss", "pass": not any(r["code"] in ("CAPABILITY_OVERRIDE_LOST", "POLICY_FLAG_REGRESSION", "IMS_RTP_ALIAS_REGRESSION", "IMS_CONFIG_PATCH_LOST") for r in regressions), "detail": f"caps={len(b['capabilities'])}->{len(c['capabilities'])}"},
        {"name": "diff_no_new_crashes_or_warnings", "pass": c["crash_count"] <= b["crash_count"] and c["warning_count"] <= b["warning_count"], "detail": f"crashes={b['crash_count']}->{c['crash_count']} warns={b['warning_count']}->{c['warning_count']}"},
        {"name": "diff_no_commcenter_restart_or_hang", "pass": not any(r["code"] in ("COMMCENTER_DEAD_OR_HANG", "COMMCENTER_ZOMBIE_HANG", "COMMCENTER_RESTART_REGRESSION") for r in regressions), "detail": f"alive={b['commcenter_alive']}->{c['commcenter_alive']} init={b['commcenter_init_count']}->{c['commcenter_init_count']}"},
    ]
    c_pass = sum(1 for x in checks_list if x["pass"])
    c_fail = len(checks_list) - c_pass
    return {
        "schema": DIFF_SCHEMA,
        "verdict": verdict,
        "status": status,
        "regression": is_reg,
        "readonly": True,
        "zero_pii_ok": b["zero_pii_ok"] and c["zero_pii_ok"],
        "lun5_touched": False,
        "mode": "compare",
        "base_label": base_label,
        "cand_label": cand_label,
        "base_schema": b["schema"],
        "cand_schema": c["schema"],
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "regressions": regressions,
        "improvements": improvements,
        "failures": [f"{r['code']}: {r['detail']}" for r in regressions],
        "deltas": deltas,
        "checks": checks_list,
    }


def compute_bb_userland_trend(entries: Sequence[Tuple[str, Dict[str, Any]]]) -> Dict[str, Any]:
    """Strictly read-only multi-wave chronological evolution & regression gate (`nx789j.bb_userland.trend.v1`)."""
    if len(entries) < 2:
        raise ValueError(f"--trend requires at least 2 verdict JSON files, got {len(entries)}")

    rows: List[Dict[str, Any]] = []
    regressions: List[Dict[str, str]] = []
    improvements: List[str] = []
    snaps: List[Tuple[str, Dict[str, Any], Dict[str, Any]]] = []

    def _add_reg(code: str, detail: str, wave_from: str = "", wave_to: str = "") -> None:
        item: Dict[str, str] = {"code": code, "detail": detail}
        if wave_from:
            item["wave_from"] = wave_from
        if wave_to:
            item["wave_to"] = wave_to
        regressions.append(item)

    for idx, (label, obj) in enumerate(entries):
        if not isinstance(obj, dict):
            _add_reg("INVALID_WAVE_ENTRY", f"wave[{idx}] ({label}) is not a JSON object", wave_to=label)
            continue
        sch = str(obj.get("schema") or "unknown")
        if sch not in VALID_TREND_INPUT_SCHEMAS:
            _add_reg("UNSUPPORTED_SCHEMA", f"wave[{idx}] ({label}) has unsupported schema={sch}", wave_to=label)
        snap = _extract_verdict_snapshot(obj)
        if not snap["readonly"]:
            _add_reg("NON_READONLY_BREACH", f"wave[{idx}] ({label}) reported readonly=false", wave_to=label)
        if not snap["zero_pii_ok"]:
            _add_reg("PII_LEAK_REGRESSION", f"wave[{idx}] ({label}) leaked PII ({snap['pii_categories']})", wave_to=label)

        parsed = obj.get("parsed") if isinstance(obj.get("parsed"), dict) else (obj.get("latest_parsed") if isinstance(obj.get("latest_parsed"), dict) else {})
        p_log = parsed.get("log") if isinstance(parsed.get("log"), dict) else {}
        p_ims = p_log.get("ims_patches") if isinstance(p_log.get("ims_patches"), dict) else {}
        p_w9 = parsed.get("wave9_readiness") if isinstance(parsed.get("wave9_readiness"), dict) else {}
        sms_fb_max = int(p_ims.get("sms_fb_max") or 0)
        w9_aligned = bool(p_w9.get("all_wave6789_aligned"))

        cp = snap["checks_passed"]
        cf = snap["checks_failed"]
        tot = cp + cf
        pass_rate = round((cp * 100.0) / tot, 1) if tot > 0 else 0.0

        row = {
            "wave": label,
            "schema": sch,
            "verdict": snap["verdict"],
            "checks_passed": cp,
            "checks_failed": cf,
            "pass_rate_pct": pass_rate,
            "zero_pii_ok": snap["zero_pii_ok"],
            "crash_count": snap["crash_count"],
            "warning_count": snap["warning_count"],
            "commcenter_alive": snap["commcenter_alive"],
            "commcenter_init_count": snap["commcenter_init_count"],
            "cap_override_count": len(snap["capabilities"]),
            "ims_patch_count": snap["ims_patch_count"],
            "sms_fb_patches": sms_fb_max,
            "rtp_aliased": snap["rtp_aliased"],
            "wave9_aligned": w9_aligned,
        }

        if snaps:
            prev_lbl, prev_obj, prev_snap = snaps[-1]
            step_diff = compare_bb_userland_verdicts(prev_obj, obj, base_label=prev_lbl, cand_label=label)
            for reg in step_diff["regressions"]:
                # Avoid duplicating PII/readonly already flagged at single-wave level for same wave
                if reg["code"] in ("PII_LEAK_REGRESSION", "NON_READONLY_BREACH") and any(
                    r["code"] == reg["code"] and r.get("wave_to") == label for r in regressions
                ):
                    continue
                _add_reg(reg["code"], f"{prev_lbl} -> {label}: {reg['detail']}", wave_from=prev_lbl, wave_to=label)
            for imp in step_diff["improvements"]:
                improvements.append(f"{prev_lbl} -> {label}: {imp}")
            if snap["checks_passed"] > prev_snap["checks_passed"] and snap["checks_failed"] <= prev_snap["checks_failed"]:
                improvements.append(f"{prev_lbl} -> {label}: checks_passed {prev_snap['checks_passed']} -> {snap['checks_passed']}")
            if (not prev_snap["rtp_aliased"]) and snap["rtp_aliased"]:
                improvements.append(f"{prev_lbl} -> {label}: Belt #2 RTP alias activated")
            if prev_snap["ims_patch_count"] == 0 and snap["ims_patch_count"] > 0:
                improvements.append(f"{prev_lbl} -> {label}: IMSConfig patching active ({snap['ims_patch_count']})")

        rows.append(row)
        snaps.append((label, obj, snap))

    is_reg = len(regressions) > 0
    latest_pass = bool(rows) and rows[-1]["verdict"] == "PASS"
    if is_reg:
        verdict = "REGRESSION"
        status = "REGRESSION"
    elif latest_pass and improvements:
        verdict = "PASS"
        status = "IMPROVED"
    elif latest_pass:
        verdict = "PASS"
        status = "STEADY"
    else:
        verdict = "FAIL"
        status = "FAIL"

    pass_waves = sum(1 for r in rows if r["verdict"] == "PASS")
    fail_waves = len(rows) - pass_waves
    all_zero_pii = bool(rows) and all(bool(r["zero_pii_ok"]) for r in rows)
    checks_delta = (rows[-1]["checks_passed"] - rows[0]["checks_passed"]) if len(rows) >= 2 else 0

    checks_list = [
        {"name": "trend_min_two_waves", "pass": len(rows) >= 2, "detail": f"waves={len(rows)}"},
        {"name": "trend_zero_pii_all_waves", "pass": all_zero_pii, "detail": f"all_zero_pii={all_zero_pii}"},
        {"name": "trend_zero_regressions", "pass": not is_reg, "detail": f"regressions={len(regressions)}"},
        {"name": "trend_latest_wave_pass", "pass": latest_pass, "detail": f"latest={rows[-1]['wave'] if rows else '?'} verdict={rows[-1]['verdict'] if rows else 'FAIL'}"},
        {"name": "trend_zero_crashes_latest", "pass": bool(rows) and rows[-1]["crash_count"] == 0, "detail": f"max_crashes={max((r['crash_count'] for r in rows), default=0)}"},
    ]
    c_pass = sum(1 for x in checks_list if x["pass"])
    c_fail = len(checks_list) - c_pass
    failures = [f"{r['code']}: {r['detail']}" for r in regressions]
    if not failures and not latest_pass:
        failures.append(f"LATEST_WAVE_FAIL: {rows[-1]['wave'] if rows else '?'} verdict={rows[-1]['verdict'] if rows else 'FAIL'}")

    return {
        "schema": TREND_SCHEMA,
        "verdict": verdict,
        "status": status,
        "regression": is_reg,
        "readonly": True,
        "zero_pii_ok": all_zero_pii,
        "lun5_touched": False,
        "mode": "trend",
        "wave_count": len(rows),
        "regression_count": len(regressions),
        "improvement_count": len(improvements),
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "failures": failures,
        "trend_summary": {
            "wave_count": len(rows),
            "pass_waves": pass_waves,
            "fail_waves": fail_waves,
            "first_wave": rows[0]["wave"] if rows else "?",
            "latest_wave": rows[-1]["wave"] if rows else "?",
            "checks_passed_delta": checks_delta,
            "ims_patches_max": max((int(r["ims_patch_count"]) for r in rows), default=0),
            "sms_fb_patches_max": max((int(r["sms_fb_patches"]) for r in rows), default=0),
            "crash_count_max": max((int(r["crash_count"]) for r in rows), default=0),
            "all_zero_pii": all_zero_pii,
            "all_wave9_aligned_latest": bool(rows[-1]["wave9_aligned"]) if rows else False,
        },
        "rows": rows,
        "regressions": regressions,
        "improvements": improvements,
        "checks": checks_list,
    }


TREND_CSV_COLUMNS = (
    "wave",
    "schema",
    "verdict",
    "checks_passed",
    "checks_failed",
    "pass_rate_pct",
    "cap_override_count",
    "ims_patch_count",
    "sms_fb_patches",
    "rtp_aliased",
    "wave9_aligned",
    "crash_count",
    "warning_count",
    "zero_pii_ok",
)


def _natural_wave_sort_key(name: str) -> Tuple[Tuple[int, Any], ...]:
    """Natural numeric sort key so `v58-wave6 < v58-wave7 < v58-wave10`."""
    parts = re.split(r"(\d+)", name.lower())
    return tuple((0, int(p)) if p.isdigit() else (1, p) for p in parts if p != "")


def _canonical_wave_key(name: str) -> str:
    """Canonicalize flat JSON stems and signed bundle dir names for same-wave deduplication."""
    s = re.sub(r"[_\s]+", "-", name.strip().lower())
    s = re.sub(r"(?:-(?:bundle|signed|verdict|archive))+$", "", s)
    return s or name.strip().lower()


def load_trend_dir_entries(
    trend_dir: pathlib.Path,
    *,
    verify_bundles: bool = True,
) -> List[Tuple[str, Dict[str, Any]]]:
    """Read-only auto-discovery of chronological wave verdicts/bundles in `trend_dir`.

    Deduplicates same-wave flat JSON vs signed bundle subdirectory pairs by strictly
    preferring the 7-gate verified signed bundle. Any tampered signed bundle fails closed.
    """
    if not trend_dir.exists() or not trend_dir.is_dir() or trend_dir.is_symlink():
        raise ValueError(f"--trend-dir path must be an existing non-symlink directory: {trend_dir}")

    # Map canonical wave key -> (is_signed_bundle, label, obj)
    by_wave: Dict[str, Tuple[bool, str, Dict[str, Any]]] = {}

    def _consider(label: str, obj: Dict[str, Any], is_signed: bool) -> None:
        ckey = _canonical_wave_key(label)
        existing = by_wave.get(ckey)
        if existing is None:
            by_wave[ckey] = (is_signed, label, obj)
            return
        ex_signed, ex_label, _ = existing
        # Strictly prefer 7-gate verified signed bundle over flat/unsigned JSON; deterministic tie-break
        if is_signed and not ex_signed:
            by_wave[ckey] = (is_signed, label, obj)
        elif is_signed == ex_signed and _natural_wave_sort_key(label) < _natural_wave_sort_key(ex_label):
            by_wave[ckey] = (is_signed, label, obj)

    for child in sorted(trend_dir.iterdir(), key=lambda p: _natural_wave_sort_key(p.name)):
        if child.is_symlink() or child.name.startswith("."):
            continue
        if child.is_file():
            if child.suffix.lower() != ".json" or child.name == "bundle_manifest.json":
                continue
            try:
                obj = json.loads(child.read_text(encoding="utf-8"))
            except Exception:
                continue
            if isinstance(obj, dict) and obj.get("schema") in VALID_TREND_INPUT_SCHEMAS:
                _consider(child.stem, obj, is_signed=False)
        elif child.is_dir():
            man_p = child / "bundle_manifest.json"
            sums_p = child / "SHA256SUMS.txt"
            is_signed = (
                man_p.is_file() and not man_p.is_symlink()
                and sums_p.is_file() and not sums_p.is_symlink()
            )
            man_prim_schema = ""
            cand_files: List[pathlib.Path] = []
            if man_p.is_file() and not man_p.is_symlink():
                try:
                    man = json.loads(man_p.read_text(encoding="utf-8"))
                    if isinstance(man, dict):
                        man_prim_schema = str(man.get("primary_schema") or "")
                        prim_rel = str(man.get("primary_artifact") or "")
                        s_ok, fp, _ = _is_safe_bundle_relpath(child, prim_rel)
                        if s_ok and fp is not None and fp.is_file():
                            cand_files.append(fp)
                except Exception:
                    if is_signed and verify_bundles:
                        raise ValueError(f"Tampered signed bundle in --trend-dir: {child.name}: invalid bundle_manifest.json")
            if is_signed and verify_bundles and man_prim_schema in ("", *VALID_TREND_INPUT_SCHEMAS):
                vb = verify_bb_userland_bundle(child, require_pass=False)
                if vb["verdict"] != "PASS":
                    raise ValueError(
                        f"Tampered signed bundle in --trend-dir: {child.name}: {vb['failures'][:2]}"
                    )
            for pname in ("bb_userland_verdict.json", "bb_userland_series.json", "bb_userland_serial.json"):
                fp = child / pname
                if fp.is_file() and not fp.is_symlink() and fp not in cand_files:
                    cand_files.append(fp)
            matched_obj: Optional[Dict[str, Any]] = None
            for fp in cand_files:
                try:
                    obj = json.loads(fp.read_text(encoding="utf-8"))
                except Exception:
                    continue
                if isinstance(obj, dict) and obj.get("schema") in VALID_TREND_INPUT_SCHEMAS:
                    matched_obj = obj
                    break
            if matched_obj is not None:
                _consider(child.name, matched_obj, is_signed=is_signed)

    ordered = sorted(by_wave.items(), key=lambda kv: _natural_wave_sort_key(kv[0]))
    discovered = [(lbl, obj) for _, (_, lbl, obj) in ordered]
    if len(discovered) < 2:
        raise ValueError(
            f"--trend-dir {trend_dir} requires at least 2 valid wave verdict JSONs, found {len(discovered)}"
        )
    return discovered


def load_trend_input_path(
    path: pathlib.Path,
    *,
    verify_signed_inputs: bool = False,
) -> Tuple[str, Dict[str, Any], bool]:
    """Load one `--trend` input (either flat verdict JSON or signed bundle directory)."""
    if path.is_symlink() or not path.exists():
        raise ValueError(f"Missing or symlinked --trend input: {path}")
    if path.is_dir():
        man_p = path / "bundle_manifest.json"
        sums_p = path / "SHA256SUMS.txt"
        is_signed = (
            man_p.is_file() and not man_p.is_symlink()
            and sums_p.is_file() and not sums_p.is_symlink()
        )
        if is_signed and verify_signed_inputs:
            vb = verify_bb_userland_bundle(path, require_pass=False)
            if vb["verdict"] != "PASS":
                raise ValueError(f"SIGNED_INPUT_TAMPERED: {path.name}: {vb['failures'][:2]}")
        cand_files: List[pathlib.Path] = []
        if man_p.is_file() and not man_p.is_symlink():
            try:
                man = json.loads(man_p.read_text(encoding="utf-8"))
                prim_rel = str(man.get("primary_artifact") or "") if isinstance(man, dict) else ""
                s_ok, fp, _ = _is_safe_bundle_relpath(path, prim_rel)
                if s_ok and fp is not None and fp.is_file():
                    cand_files.append(fp)
            except Exception as exc:
                raise ValueError(f"SIGNED_INPUT_TAMPERED: {path.name}: invalid manifest ({exc})")
        for pname in ("bb_userland_verdict.json", "bb_userland_series.json", "bb_userland_serial.json"):
            fp = path / pname
            if fp.is_file() and not fp.is_symlink() and fp not in cand_files:
                cand_files.append(fp)
        for fp in cand_files:
            obj = json.loads(fp.read_text(encoding="utf-8"))
            if isinstance(obj, dict) and obj.get("schema") in VALID_TREND_INPUT_SCHEMAS:
                return path.name, obj, is_signed
        raise ValueError(f"No valid trend verdict JSON found in directory: {path}")
    if not path.is_file():
        raise ValueError(f"Missing --trend JSON file: {path}")
    obj = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(obj, dict):
        raise ValueError(f"--trend input {path} must be a JSON object")
    return path.stem, obj, False


def render_trend_csv(res: Dict[str, Any]) -> str:
    """Render pure-LF RFC-4180 CSV ledger for `nx789j.bb_userland.trend.v1` reports (zero PII)."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(list(TREND_CSV_COLUMNS))
    rows = res.get("rows") if isinstance(res.get("rows"), list) else []
    for r in rows:
        if not isinstance(r, dict):
            continue
        writer.writerow([r.get(col, "") for col in TREND_CSV_COLUMNS])
    return buf.getvalue().replace("\r\n", "\n").replace("\r", "\n")


def _make_fixture(name: str) -> Tuple[str, str, str, str, str]:
    """Return (log, ps, crashes, bootargs, expect_profile) deterministic CI fixtures."""
    ps_ok = (
        "root   241  0.3  0.4 380000 18200 ??  Ss  02:00AM 0:01.05 /usr/libexec/abm-helper\n"
        "mobile 318  1.2  1.8 890000 64200 ??  Ss  02:00AM 0:11.40 /System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter\n"
    )
    bootargs_ok = "serial=3 debug=0x8 bb_fake_boot=1 bb_ap_media=1 bb_no_esim=1 bb_skywalk=0\n"

    abm_hdr = (
        "hakios-bb: init proc=abm-helper pid=241 fake_boot=1 ap_media=0 block_resets=0 no_reset_panic=1 "
        "no_esim=1 no_skywalk=0 sms_fb=0 no_pkt_flt=0 no_dual_sa=0 pdp_cap=0 no_emerg_ext=0\n"
        "hakios-bb: mg HasBaseband=1 cellular-data=1\n"
        "hakios-bb: capabilities::abs::shouldBoot 1 -> 0 (flag=0x1ed0aa4ca guard=0x1ed0aa560)\n"
    )
    cc_boot_w8 = (
        "hakios-bb: init proc=CommCenter pid=318 fake_boot=1 ap_media=1 block_resets=0 no_reset_panic=1 "
        "no_esim=1 no_skywalk=1 sms_fb=1 no_pkt_flt=1 no_dual_sa=1 pdp_cap=4 no_emerg_ext=1\n"
        "hakios-bb: mg HasBaseband=1 cellular-data=1\n"
        "hakios-bb: ipt rtp guard armed (queue_slot=0x280f64a60 mgr_slot=0x280f64a40 span=0x20 rel=1)\n"
        "hakios-bb: PSVoiceOnApUseSkywalk 0 -> 0 (once=0 flag=0->1 addr=0x2808a86d0)\n"
        "hakios-bb: capabilities::abs::shouldBoot 1 -> 0 (flag=0x1ed0aa4ca guard=0x1ed0aa560)\n"
        "hakios-bb: capabilities::abs::shouldPanicOnBasebandReset 1 -> 0 (flag=0x1ed0aa4ce guard=0x1ed0aa590)\n"
        "hakios-bb: capabilities::ct::getProvisioningProfileSupport 1 -> 0 (val=0x1ed0aaf94 width=4 guard=0x1ed0ab460)\n"
        "hakios-bb: capabilities::ct::supportedVinylSlotCount 1 -> 0 (val=0x1ed0ab170 width=8 guard=0x1ed0ab178)\n"
        "hakios-bb: capabilities::radio::getPacketFilteringVersion 3 -> 0 (val=0x1ed0ab988 width=4 guard=0x1ed0aba08)\n"
        "hakios-bb: capabilities::ct::supportsSimultaneousNRStandaloneInDualSIMMode 1 -> 0 (val=0x1ed0aaf1d width=1 guard=0x1ed0ab560)\n"
        "hakios-bb: capabilities::ct::supportedPDPContextCount 10 -> 4 (val=0x1ed0ab280 width=8 guard=0x1ed0ab288)\n"
        "hakios-bb: capabilities::ct::supportsEmergencyQMIExtensions 1 -> 0 (val=0x1ed0aaf0a width=1 guard=0x1ed0ab4c0)\n"
    )
    ims_lines = (
        "hakios-bb: skip IMSConfig patch during CarrierBundle verify (src=CFPropertyListCreateWithStream depth=1 count=1)\n"
        "hakios-bb: patched IMSConfig plist (src=dictAfterMergingPlistsAtPath count=1 ap=1 sms_fb=1)\n"
        "hakios-bb: aliased RTPManager::m_controllers[Baseband(2)] -> AVCRTPStackController (status=1 rtp=0x120040000 avc=0x120050100 prev_qmi=0x120050800 released=1)\n"
    )
    volte_lines = (
        "hakios-bb: shouldUseAPMediaStack(wifi=0 apOnly=0 cs=0) -> 1 (count=1)\n"
    )

    if name == "boot-ready":
        return abm_hdr + cc_boot_w8, ps_ok, "", bootargs_ok, "boot-ready"
    if name == "ims-ready":
        return abm_hdr + cc_boot_w8 + ims_lines, ps_ok, "", bootargs_ok, "ims-ready"
    if name == "volte-active":
        return abm_hdr + cc_boot_w8 + ims_lines + volte_lines, ps_ok, "", bootargs_ok, "volte-active"
    if name == "wave7-compat":
        w7_log = cc_boot_w8.replace(" no_emerg_ext=1", "").replace(
            "hakios-bb: capabilities::ct::supportsEmergencyQMIExtensions 1 -> 0 (val=0x1ed0aaf0a width=1 guard=0x1ed0ab4c0)\n",
            "",
        )
        return w7_log + ims_lines, ps_ok, "", bootargs_ok, "wave7-compat"
    if name == "live-v58-wave6-com7":
        # Desensitized real-hardware v58-wave6 COM7 capture (#1117: 18/18 PASS, CommCenter pid=30, native hot.py ps/sysctl)
        live_abm = abm_hdr.replace("pid=241", "pid=29")
        live_cc = cc_boot_w8.replace("pid=318", "pid=30")
        live_ps = "1\t0\tlaunchd\n29\t1\tabm-helper\n30\t1\tCommCenter\n"
        live_ba = (
            "status=0: serial=3 debug=0x8 keepsyms=1 -v rd=md0 "
            "bb_fake_boot=1 bb_ap_media=1 bb_no_esim=1 bb_skywalk=0\x00\n"
        )
        return live_abm + live_cc, live_ps, "", live_ba, "boot-ready"
    if name == "live-v58-wave7-unicom-com7":
        # Desensitized real-hardware v58-wave7 COM7 capture (#1158: China Unicom online, pdp0+pdp1 live IMS/VoLTE, 22/22 PASS)
        live_abm = abm_hdr.replace("pid=241", "pid=30")
        live_cc = cc_boot_w8.replace("pid=318", "pid=31")
        live_ims = (
            "hakios-bb: skip IMSConfig patch during CarrierBundle verify (src=CFPropertyListCreateWithStream depth=1 count=2)\n"
            "hakios-bb: patched IMSConfig plist (src=dictAfterMergingPlistsAtPath count=2 ap=1 sms_fb=2)\n"
            "hakios-bb: aliased RTPManager::m_controllers[Baseband(2)] -> AVCRTPStackController (status=1 rtp=0x120040000 avc=0x120050100 prev_qmi=0x120050800 released=1)\n"
            "hakios-bb: shouldUseAPMediaStack(wifi=0 apOnly=0 cs=0) -> 1 (count=2)\n"
        )
        live_ps = "1\t0\tlaunchd\n30\t1\tabm-helper\n31\t1\tCommCenter\n"
        live_ba = (
            "status=0: serial=3 debug=0x8 keepsyms=1 -v rd=md0 psci_cl5_bright=2 "
            "bb_fake_boot=1 bb_ap_media=1 bb_no_esim=1 bb_skywalk=0\x00\n"
        )
        return live_abm + live_cc + live_ims, live_ps, "", live_ba, "volte-active"
    if name == "fault-prologue":
        bad = cc_boot_w8.replace(
            "hakios-bb: capabilities::ct::supportedPDPContextCount 10 -> 4 (val=0x1ed0ab280 width=8 guard=0x1ed0ab288)\n",
            "hakios-bb: capabilities::ct::supportedPDPContextCount framed prologue mismatch at 0x1cde14468 (refusing unsafe write)\n",
        )
        return bad, ps_ok, "", bootargs_ok, "boot-ready"
    if name == "fault-skywalk":
        bad = cc_boot_w8.replace("PSVoiceOnApUseSkywalk 0 -> 0", "PSVoiceOnApUseSkywalk 1 -> 1")
        return bad, ps_ok, "", bootargs_ok, "boot-ready"
    if name == "fault-pdp-cap":
        bad = cc_boot_w8.replace("supportedPDPContextCount 10 -> 4", "supportedPDPContextCount 10 -> 10")
        return bad, ps_ok, "", bootargs_ok, "boot-ready"
    if name == "fault-emerg-ext":
        bad = cc_boot_w8.replace("supportsEmergencyQMIExtensions 1 -> 0", "supportsEmergencyQMIExtensions 1 -> 1")
        return bad, ps_ok, "", bootargs_ok, "boot-ready"
    if name == "fault-crash":
        return abm_hdr + cc_boot_w8 + ims_lines, ps_ok, "CommCenter-2026-12-07-055500.ips\n", bootargs_ok, "ims-ready"
    if name == "fault-pid-mismatch":
        return abm_hdr + cc_boot_w8, ps_ok.replace(" 318 ", " 999 "), "", bootargs_ok, "boot-ready"
    if name == "fault-bootarg":
        return abm_hdr + cc_boot_w8, ps_ok, "", bootargs_ok.strip() + " bb_pdp_count=4\n", "boot-ready"
    if name == "fault-pii":
        return abm_hdr + cc_boot_w8 + "hakios-bb: debug IMSI=460001234567890\n", ps_ok, "", bootargs_ok, "boot-ready"

    raise ValueError(f"Unknown fixture: {name}")


def _make_series_fixture(name: str) -> Tuple[List[Dict[str, Any]], str]:
    """Return (samples, series_mode) deterministic multi-sample soak CI fixtures."""
    boot_log, ps_ok, _, ba_ok, _ = _make_fixture("boot-ready")
    ims_log, _, _, _, _ = _make_fixture("ims-ready")

    if name == "series-boot-soak":
        samples = [
            {"label": f"boot_t{i}", "log": boot_log, "ps": ps_ok, "crashes": "", "bootargs": ba_ok}
            for i in range(3)
        ]
        return samples, "boot-soak"

    if name == "series-ims-soak":
        s0 = ims_log
        s1 = (
            s0
            + "hakios-bb: patched IMSConfig plist (src=CFPropertyListCreateWithStream count=2 ap=1 sms_fb=1)\n"
            + "hakios-bb: shouldUseAPMediaStack(wifi=0 apOnly=0 cs=0) -> 1 (count=1)\n"
        )
        s2 = (
            s1
            + "hakios-bb: skip IMSConfig patch during CarrierBundle verify (src=CFPropertyListCreateWithStream depth=1 count=2)\n"
            + "hakios-bb: shouldUseAPMediaStack(wifi=0 apOnly=0 cs=0) -> 1 (count=2)\n"
        )
        s3 = (
            s2
            + "hakios-bb: patched IMSConfig plist (src=dictAfterMergingPlistsAtPath count=3 ap=1 sms_fb=1)\n"
            + "hakios-bb: shouldUseAPMediaStack(wifi=0 apOnly=0 cs=0) -> 1 (count=3)\n"
        )
        samples = [
            {"label": "ims_t0", "log": s0, "ps": ps_ok, "crashes": "", "bootargs": ba_ok},
            {"label": "ims_t1", "log": s1, "ps": ps_ok, "crashes": "", "bootargs": ba_ok},
            {"label": "ims_t2", "log": s2, "ps": ps_ok, "crashes": "", "bootargs": ba_ok},
            {"label": "ims_t3", "log": s3, "ps": ps_ok, "crashes": "", "bootargs": ba_ok},
        ]
        return samples, "ims-soak"

    if name == "series-fault-restart":
        restarted_cc = boot_log.split("hakios-bb: init proc=CommCenter", 1)[1]
        restarted_block = "hakios-bb: init proc=CommCenter" + restarted_cc.replace("pid=318", "pid=412")
        samples = [
            {"label": "t0", "log": boot_log, "ps": ps_ok, "crashes": "", "bootargs": ba_ok},
            {"label": "t1", "log": boot_log, "ps": ps_ok, "crashes": "", "bootargs": ba_ok},
            {"label": "t2_restarted", "log": boot_log + restarted_block, "ps": ps_ok.replace(" 318 ", " 412 "), "crashes": "", "bootargs": ba_ok},
        ]
        return samples, "boot-soak"

    if name == "series-fault-crash":
        samples = [
            {"label": "t0", "log": ims_log, "ps": ps_ok, "crashes": "", "bootargs": ba_ok},
            {"label": "t1_crash", "log": ims_log, "ps": ps_ok, "crashes": "CommCenter-2026-12-07-061200.ips\n", "bootargs": ba_ok},
            {"label": "t2", "log": ims_log, "ps": ps_ok, "crashes": "CommCenter-2026-12-07-061200.ips\n", "bootargs": ba_ok},
        ]
        return samples, "ims-soak"

    if name == "series-fault-cap-regress":
        regressed = boot_log.replace("pdp_cap=4", "pdp_cap=10").replace(
            "supportedPDPContextCount 10 -> 4",
            "supportedPDPContextCount 10 -> 10",
        )
        samples = [
            {"label": "t0", "log": boot_log, "ps": ps_ok, "crashes": "", "bootargs": ba_ok},
            {"label": "t1_regress", "log": regressed, "ps": ps_ok, "crashes": "", "bootargs": ba_ok},
        ]
        return samples, "boot-soak"

    if name == "series-fault-warning":
        warn_log = (
            ims_log
            + "hakios-bb: capabilities::ct::supportsEmergencyQMIExtensions framed prologue mismatch at 0x1cde2f738 (refusing unsafe write)\n"
        )
        samples = [
            {"label": "t0", "log": ims_log, "ps": ps_ok, "crashes": "", "bootargs": ba_ok},
            {"label": "t1_warn", "log": warn_log, "ps": ps_ok, "crashes": "", "bootargs": ba_ok},
        ]
        return samples, "ims-soak"

    raise ValueError(f"Unknown series fixture: {name}")


def _make_serial_fixture(name: str) -> str:
    """Return deterministic COM6 serial log capture text for offline CI replay."""
    boot_log, _, _, ba_ok, _ = _make_fixture("boot-ready")
    kernel_hdr = (
        "[0.120] XNU-12377 NX789J boot-args: " + ba_ok.strip() + "\n"
        "[1.450] hakios_bb: AppleBaseband virtual QMUX bridge online (pdp_max=4)\n"
        "[4.800] launchd: com.apple.CommCenter started\n"
    )
    if name == "serial-boot-clean":
        return kernel_hdr + boot_log
    if name == "serial-kernel-only":
        return kernel_hdr
    if name == "serial-v58-wave6-live":
        # Desensitized real-hardware v58-wave6 COM6 capture (ANSI escapes + ns timestamp + pid=30 + zero PII false positive)
        live_log, _, _, _, _ = _make_fixture("live-v58-wave6-com7")
        return (
            "\x1b[32m[1765063509123456]\x1b[0m XNU-12377 NX789J boot-args: "
            "serial=3 debug=0x8 keepsyms=1 bb_fake_boot=1 bb_ap_media=1 bb_no_esim=1 bb_skywalk=0\n"
            "[1765063510450000] hakios_bb: AppleBaseband virtual QMUX bridge online (pdp_max=4)\n"
            "[1765063514800000] launchd: com.apple.CommCenter started (pid=30)\n"
            + live_log
        )
    if name == "serial-v58-wave7-unicom-live":
        # Desensitized real-hardware v58-wave7 COM6 capture (#1158: MPSS running 0 SSR, IPA st=4 DATA_READY, pdp1 IMS active)
        w7_log, _, _, _, _ = _make_fixture("live-v58-wave7-unicom-com7")
        return (
            "\x1b[32m[1765067390123456]\x1b[0m XNU-12377 NX789J boot-args: "
            "serial=3 debug=0x8 keepsyms=1 psci_cl5_bright=2 bb_fake_boot=1 bb_ap_media=1 bb_no_esim=1 bb_skywalk=0\n"
            "[1765067392400000] mpss: state=running ssr(c=0,r=0/3) rmtfs(o=2,a=1,r=3/4194304B,e=0) guard(efs_fsg_ro=1)\n"
            "[1765067395120000] hakios_bb: ipa st=4 (DATA_READY) tx(52/10749B,d=0) rx(39/12944B,d=0) pdp1(tx=22/6897B,rx=18/5355B)\n"
            "[1765067397800000] launchd: com.apple.CommCenter started (pid=31)\n"
            + w7_log
        )
    if name == "serial-v58-wave9-live":
        # Desensitized real-hardware v58-wave9 COM6 capture (72.3s record cold boot, MPSS READY 577ms, ZERO LUN5 writes)
        return (
            "\x1b[32m[1765071633100000]\x1b[0m XNU-12377 NX789J boot-args: "
            "serial=3 debug=0x8 keepsyms=1 psci_cl5_bright=2 bb_fake_boot=1 bb_ap_media=1 bb_no_esim=1 bb_skywalk=0\n"
            "[1765071634200000] mpss-m1: EFS gate load rc=0 ready=1 (fs1=4194304 fs2=4194304 fsg=4194304 fsc=131072; ZERO LUN5 writes)\n"
            "[1765071634350000] mpss-m1: M3 virtual baseband bridge bound (bb=1, bb_ipa=1; yielding DMS/NAS/WDS to CommCenter)\n"
            "[1765071634927000] mpss-m1: boot #0 MPSS READY in 577 ms (hakios_mpss_state=1)\n"
            "[1765071634930000] mpss-m1: EFS golden fsg locked read-only post-boot (ZERO LUN5 writes)\n"
            "[1765071635100000] mpss-m1: QRTR NEW_SERVER -> node 0: core=4/4 (pd64/rmtfs14/dhms52/ssreq53), tftp4096=16/16, ipa49=1/1\n"
            "[1765071635200000] mpss-m1: rmtfs OPEN \"/boot/modem_fs1\" -> caller=1 (EFS-RAM-shadow, sz=4194304 B, reconn=0, zero LUN5 writes)\n"
            "[1765071636800000] hakios_bb: AppleBaseband virtual QMUX bridge online (pdp_max=4)\n"
        )
    if name == "serial-fault-crash":
        return kernel_hdr + "[12.301] CommCenter[318]: EXC_BAD_ACCESS (SIGSEGV) PAC auth failure at 0x1cde2f738\n"
    if name == "serial-fault-fail-closed":
        return (
            kernel_hdr
            + "hakios-bb: capabilities::ct::supportsEmergencyQMIExtensions framed prologue mismatch at 0x1cde2f738 (refusing unsafe write)\n"
        )
    if name == "serial-fault-bootarg":
        return kernel_hdr.replace("bb_skywalk=0", "bb_skywalk=0 bb_emerg_qmi_ext=0")
    if name == "serial-fault-pii":
        return kernel_hdr + "[6.010] console: leaked ICCID=89860012345678901234\n"
    raise ValueError(f"Unknown serial fixture: {name}")


def _make_diff_fixture(name: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Return (base_verdict, cand_verdict) deterministic cross-wave compare fixtures."""
    log_i, ps_ok, _, ba_ok, _ = _make_fixture("ims-ready")
    log_v, _, _, _, _ = _make_fixture("volte-active")
    base_ims = verify_bb_userland_live(log_i, ps_ok, "", ba_ok, expect_profile="ims-ready")
    cand_volte = verify_bb_userland_live(log_v, ps_ok, "", ba_ok, expect_profile="volte-active")

    if name == "diff-steady":
        return base_ims, verify_bb_userland_live(log_i, ps_ok, "", ba_ok, expect_profile="ims-ready")
    if name == "diff-improved":
        return base_ims, cand_volte
    if name == "diff-live-v58-w6-to-w7":
        w6_log, w6_ps, _, w6_ba, _ = _make_fixture("live-v58-wave6-com7")
        w7_log, w7_ps, _, w7_ba, _ = _make_fixture("live-v58-wave7-unicom-com7")
        base_w6 = verify_bb_userland_live(w6_log, w6_ps, "", w6_ba, expect_profile="boot-ready")
        cand_w7 = verify_bb_userland_live(w7_log, w7_ps, "", w7_ba, expect_profile="volte-active")
        return base_w6, cand_w7
    if name == "diff-reg-cap-lost":
        bad_log = log_i.replace("supportsEmergencyQMIExtensions 1 -> 0", "supportsEmergencyQMIExtensions 1 -> 1")
        return base_ims, verify_bb_userland_live(bad_log, ps_ok, "", ba_ok, expect_profile="ims-ready")
    if name == "diff-reg-crash":
        return base_ims, verify_bb_userland_live(log_i, ps_ok, "CommCenter-2026-12-07-065000.ips\n", ba_ok, expect_profile="ims-ready")
    if name == "diff-reg-restart":
        restarted_cc = log_i.split("hakios-bb: init proc=CommCenter", 1)[1]
        cand_log = log_i + "hakios-bb: init proc=CommCenter" + restarted_cc.replace("pid=318", "pid=455")
        return base_ims, verify_bb_userland_live(cand_log, ps_ok.replace(" 318 ", " 455 "), "", ba_ok, expect_profile="ims-ready")
    if name == "diff-reg-pii":
        pii_log = log_i + "hakios-bb: leaked IMEI=351234567890123\n"
        return base_ims, verify_bb_userland_live(pii_log, ps_ok, "", ba_ok, expect_profile="ims-ready")
    if name == "diff-reg-hang":
        dead_ps = "root   241  0.3  0.4 380000 18200 ??  Ss  02:00AM 0:01.05 /usr/libexec/abm-helper\n"
        return base_ims, verify_bb_userland_live(log_i, dead_ps, "", ba_ok, expect_profile="ims-ready")
    raise ValueError(f"Unknown diff fixture: {name}")


def run_offline_series_suite(fixture: str) -> Dict[str, Any]:
    """Run one or all offline time-series soak fixtures (`schema="nx789j.bb_userland.series.v1"`)."""
    if fixture != "series-all":
        samples, smode = _make_series_fixture(fixture)
        return verify_bb_userland_series(samples, series_mode=smode, source_mode=f"offline-fixture-{fixture}")

    healthy = ("series-boot-soak", "series-ims-soak")
    negatives = (
        "series-fault-restart",
        "series-fault-crash",
        "series-fault-cap-regress",
        "series-fault-warning",
    )

    profile_results: Dict[str, Any] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0
    total_samples = 0
    failures: List[str] = []
    showcase_timeline: List[Dict[str, Any]] = []

    for name in healthy:
        samples, smode = _make_series_fixture(name)
        res = verify_bb_userland_series(samples, series_mode=smode, source_mode=f"offline-fixture-{name}")
        profile_results[name] = {
            "verdict": res["verdict"],
            "sample_count": res["sample_count"],
            "checks_passed": res["checks_passed"],
            "checks_failed": res["checks_failed"],
        }
        total_passed += res["checks_passed"]
        total_failed += res["checks_failed"]
        total_samples += res["sample_count"]
        if name == "series-ims-soak":
            showcase_timeline = res["timeline"]
        if res["verdict"] != "PASS":
            all_ok = False
            failures.extend(f"{name}: {f}" for f in res["failures"])

    neg_results: Dict[str, str] = {}
    for name in negatives:
        samples, smode = _make_series_fixture(name)
        res = verify_bb_userland_series(samples, series_mode=smode, source_mode=f"offline-fixture-{name}")
        caught = res["verdict"] == "FAIL"
        neg_results[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False
            failures.append(f"{name}: expected FAIL but got PASS")

    return {
        "schema": SERIES_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "mode": "offline-fixture-series-all",
        "sample_count": total_samples,
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "failures": failures,
        "profiles": profile_results,
        "negative_guards": neg_results,
        "timeline": showcase_timeline,
    }


def run_offline_serial_suite(fixture: str) -> Dict[str, Any]:
    """Run one or all offline COM6 serial-log fixtures (`schema="nx789j.bb_userland.serial.v1"`)."""
    if fixture != "serial-all":
        return verify_bb_userland_serial_log(_make_serial_fixture(fixture), mode=f"offline-fixture-{fixture}")

    healthy = (
        "serial-boot-clean",
        "serial-kernel-only",
        "serial-v58-wave6-live",
        "serial-v58-wave7-unicom-live",
        "serial-v58-wave9-live",
    )
    negatives = (
        "serial-fault-crash",
        "serial-fault-fail-closed",
        "serial-fault-bootarg",
        "serial-fault-pii",
    )
    scenarios: Dict[str, Any] = {}
    neg_results: Dict[str, str] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0
    failures: List[str] = []

    for name in healthy:
        res = verify_bb_userland_serial_log(_make_serial_fixture(name), mode=f"offline-fixture-{name}")
        scenarios[name] = {
            "verdict": res["verdict"],
            "checks_passed": res["checks_passed"],
            "checks_failed": res["checks_failed"],
        }
        total_passed += res["checks_passed"]
        total_failed += res["checks_failed"]
        if res["verdict"] != "PASS":
            all_ok = False
            failures.extend(f"{name}: {f}" for f in res["failures"])

    for name in negatives:
        res = verify_bb_userland_serial_log(_make_serial_fixture(name), mode=f"offline-fixture-{name}")
        caught = res["verdict"] == "FAIL"
        neg_results[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False
            failures.append(f"{name}: expected FAIL but got PASS")

    return {
        "schema": SERIAL_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "mode": "offline-fixture-serial-all",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "failures": failures,
        "scenarios": scenarios,
        "negative_guards": neg_results,
    }


def run_offline_diff_suite(fixture: str) -> Dict[str, Any]:
    """Run one or all cross-wave diff fixtures (`schema="nx789j.bb_userland.diff.v1"`)."""
    if fixture != "diff-all":
        b, c = _make_diff_fixture(fixture)
        return compare_bb_userland_verdicts(b, c, base_label=f"{fixture}:base", cand_label=f"{fixture}:cand")

    healthy = ("diff-steady", "diff-improved", "diff-live-v58-w6-to-w7")
    negatives = (
        "diff-reg-cap-lost",
        "diff-reg-crash",
        "diff-reg-restart",
        "diff-reg-pii",
        "diff-reg-hang",
    )
    scenarios: Dict[str, Any] = {}
    neg_results: Dict[str, str] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0
    failures: List[str] = []
    showcase_deltas: List[Dict[str, Any]] = []

    for name in healthy:
        b, c = _make_diff_fixture(name)
        res = compare_bb_userland_verdicts(b, c, base_label=f"{name}:base", cand_label=f"{name}:cand")
        scenarios[name] = {
            "verdict": res["verdict"],
            "status": res["status"],
            "checks_passed": res["checks_passed"],
            "checks_failed": res["checks_failed"],
        }
        total_passed += res["checks_passed"]
        total_failed += res["checks_failed"]
        if name == "diff-improved":
            showcase_deltas = res["deltas"]
        if res["regression"] or res["verdict"] != "PASS":
            all_ok = False
            failures.extend(f"{name}: {f}" for f in res["failures"])

    for name in negatives:
        b, c = _make_diff_fixture(name)
        res = compare_bb_userland_verdicts(b, c, base_label=f"{name}:base", cand_label=f"{name}:cand")
        caught = bool(res["regression"]) and res["verdict"] == "REGRESSION"
        neg_results[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False
            failures.append(f"{name}: expected REGRESSION but got {res['verdict']}")

    return {
        "schema": DIFF_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "status": "NO_REGRESSION" if all_ok else "REGRESSION",
        "regression": not all_ok,
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "mode": "offline-fixture-diff-all",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "failures": failures,
        "profiles": scenarios,
        "negative_guards": neg_results,
        "deltas": showcase_deltas,
    }


def run_offline_bundle_suite(fixture: str) -> Dict[str, Any]:
    """Run self-contained offline tamper-evident signed bundle CI (`--offline-fixture bundle-all`, 49/0 PASS)."""
    if fixture != "bundle-all":
        raise ValueError(f"Unknown bundle fixture: {fixture}")

    profiles: Dict[str, Any] = {}
    neg_results: Dict[str, str] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0
    failures: List[str] = []

    with tempfile.TemporaryDirectory(prefix="bb_bundle_ci_") as td:
        root = pathlib.Path(td)
        clean_all_dir: Optional[pathlib.Path] = None
        fail_bundle_dir: Optional[pathlib.Path] = None

        bundle_specs = (
            ("bundle-verify-all", "all", True),
            ("bundle-series-all", "series-all", True),
            ("bundle-serial-all", "serial-all", True),
            ("bundle-diff-all", "diff-all", True),
            ("bundle-trend-all", "trend-all", True),
            ("bundle-fail-verdict-integrity", "fault-emerg-ext", False),
        )
        for tag, fx, req_pass in bundle_specs:
            bdir = root / tag
            verdict = run_offline_suite(fx)
            export_bb_userland_bundle(verdict, bdir)
            vb = verify_bb_userland_bundle(bdir, require_pass=req_pass)
            profiles[tag] = {
                "verdict": vb["verdict"],
                "checks_passed": vb["checks_passed"],
                "checks_failed": vb["checks_failed"],
            }
            total_passed += vb["checks_passed"]
            total_failed += vb["checks_failed"]
            if vb["verdict"] != "PASS":
                all_ok = False
                failures.extend(f"{tag}: {f}" for f in vb["failures"])
            if tag == "bundle-verify-all":
                clean_all_dir = bdir
            elif tag == "bundle-fail-verdict-integrity":
                fail_bundle_dir = bdir

        assert clean_all_dir is not None and fail_bundle_dir is not None
        tamper_specs = (
            "tamper-sha256-mismatch",
            "tamper-rogue-file",
            "tamper-crlf-inject",
            "tamper-html-cdn-script",
            "tamper-pii-inject",
            "tamper-path-traversal",
            "tamper-require-pass-on-fail",
        )
        for tname in tamper_specs:
            if tname == "tamper-require-pass-on-fail":
                vb_bad = verify_bb_userland_bundle(fail_bundle_dir, require_pass=True)
            else:
                tdir = root / tname
                shutil.copytree(clean_all_dir, tdir)
                if tname == "tamper-sha256-mismatch":
                    vp = tdir / "bb_userland_verdict.json"
                    _write_lf(vp, vp.read_text(encoding="utf-8") + " \n")
                elif tname == "tamper-rogue-file":
                    _write_lf(tdir / "rogue.txt", "untracked\n")
                elif tname == "tamper-crlf-inject":
                    mp = tdir / "bb_userland_report.md"
                    mp.write_bytes(mp.read_bytes().replace(b"\n", b"\r\n"))
                elif tname == "tamper-html-cdn-script":
                    hp = tdir / "bb_userland_report.html"
                    _write_lf(hp, hp.read_text(encoding="utf-8") + "<script src='https://cdn.example/x.js'></script>\n")
                elif tname == "tamper-pii-inject":
                    mp = tdir / "bb_userland_report.md"
                    _write_lf(mp, mp.read_text(encoding="utf-8") + "IMSI=460001234567890\n")
                elif tname == "tamper-path-traversal":
                    sp = tdir / "SHA256SUMS.txt"
                    _write_lf(sp, sp.read_text(encoding="utf-8") + ("0" * 64) + "  ../escape.txt\n")
                vb_bad = verify_bb_userland_bundle(tdir, require_pass=False)
            caught = vb_bad["verdict"] == "FAIL"
            neg_results[tname] = "CAUGHT" if caught else "MISSED"
            if caught:
                total_passed += 1
            else:
                total_failed += 1
                all_ok = False
                failures.append(f"{tname}: expected FAIL but got PASS")

    return {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "mode": "offline-fixture-bundle-all",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "failures": failures,
        "profiles": profiles,
        "negative_guards": neg_results,
    }


def run_offline_trend_suite(fixture: str) -> Dict[str, Any]:
    """Run deterministic multi-wave evolution & regression trend CI (`--offline-fixture trend-all`)."""
    if fixture != "trend-all":
        raise ValueError(f"Unknown trend fixture: {fixture}")

    w6_log, w6_ps, _, w6_ba, _ = _make_fixture("live-v58-wave6-com7")
    ims_log, ims_ps, _, ims_ba, _ = _make_fixture("ims-ready")
    w7_log, w7_ps, _, w7_ba, _ = _make_fixture("live-v58-wave7-unicom-com7")

    v_w6 = verify_bb_userland_live(w6_log, w6_ps, "", w6_ba, expect_profile="boot-ready")
    v_ims = verify_bb_userland_live(ims_log, ims_ps, "", ims_ba, expect_profile="ims-ready")
    v_w7 = verify_bb_userland_live(w7_log, w7_ps, "", w7_ba, expect_profile="volte-active")
    v_w8_rc1 = verify_bb_userland_live(w7_log, w7_ps, "", w7_ba, expect_profile="volte-active")
    v_w8_rc2 = verify_bb_userland_live(w7_log, w7_ps, "", w7_ba, expect_profile="volte-active")

    pos_specs: Tuple[Tuple[str, List[Tuple[str, Dict[str, Any]]], str], ...] = (
        ("trend-v58-w6-to-w7-live", [("v58-wave6-com7", v_w6), ("v58-wave7-unicom-com7", v_w7)], "IMPROVED"),
        (
            "trend-3wave-lifecycle",
            [("v58-wave6-boot", v_w6), ("v58-wave7-ims", v_ims), ("v58-wave7-unicom-volte", v_w7)],
            "IMPROVED",
        ),
        (
            "trend-3wave-steady-volte",
            [("v58-wave7-unicom", v_w7), ("v58-wave8-rc1", v_w8_rc1), ("v58-wave8-rc2", v_w8_rc2)],
            "STEADY",
        ),
    )

    bad_cap_log = w7_log.replace("supportsEmergencyQMIExtensions 1 -> 0", "supportsEmergencyQMIExtensions 1 -> 1")
    v_bad_cap = verify_bb_userland_live(bad_cap_log, w7_ps, "", w7_ba, expect_profile="volte-active")
    v_bad_crash = verify_bb_userland_live(w7_log, w7_ps, "CommCenter-2026-12-07-090000.ips\n", w7_ba, expect_profile="volte-active")
    v_bad_pii = verify_bb_userland_live(w7_log + "hakios-bb: leaked IMSI=460011234567890\n", w7_ps, "", w7_ba, expect_profile="volte-active")
    dead_ps = "root   30  0.2  0.3 380000 18200 ??  Ss  08:20AM 0:01.02 /usr/libexec/abm-helper\n"
    v_bad_hang = verify_bb_userland_live(w7_log, dead_ps, "", w7_ba, expect_profile="volte-active")
    no_rtp_log = "\n".join(ln for ln in w7_log.splitlines() if "aliased RTPManager" not in ln) + "\n"
    v_bad_rtp = verify_bb_userland_live(no_rtp_log, w7_ps, "", w7_ba, expect_profile="ims-ready")

    neg_specs: Tuple[Tuple[str, List[Tuple[str, Dict[str, Any]]], str], ...] = (
        ("trend-reg-cap-lost", [("v58-w6", v_w6), ("v58-w7", v_w7), ("v58-w8-bad-cap", v_bad_cap)], "CAPABILITY_OVERRIDE_LOST"),
        ("trend-reg-crash", [("v58-w6", v_w6), ("v58-w7", v_w7), ("v58-w8-crash", v_bad_crash)], "NEW_CRASH_REGRESSION"),
        ("trend-reg-pii", [("v58-w6", v_w6), ("v58-w7", v_w7), ("v58-w8-pii", v_bad_pii)], "PII_LEAK_REGRESSION"),
        ("trend-reg-hang", [("v58-w6", v_w6), ("v58-w7", v_w7), ("v58-w8-hang", v_bad_hang)], "COMMCENTER_DEAD_OR_HANG"),
        ("trend-reg-rtp-lost", [("v58-w6", v_w6), ("v58-w7", v_w7), ("v58-w8-no-rtp", v_bad_rtp)], "IMS_RTP_ALIAS_REGRESSION"),
    )

    profiles: Dict[str, Any] = {}
    neg_results: Dict[str, str] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0
    failures: List[str] = []
    preview_rows: List[Dict[str, Any]] = []
    preview_summary: Dict[str, Any] = {}
    total_imps = 0

    for name, entries, exp_status in pos_specs:
        res = compute_bb_userland_trend(entries)
        ok = res["verdict"] == "PASS" and not res["regression"] and res["status"] == exp_status
        profiles[name] = {
            "verdict": res["verdict"],
            "status": res["status"],
            "wave_count": res["wave_count"],
            "checks_passed": res["checks_passed"],
            "checks_failed": res["checks_failed"],
        }
        total_imps += int(res["improvement_count"])
        if name == "trend-3wave-lifecycle":
            preview_rows = res["rows"]
            preview_summary = res["trend_summary"]
        if ok:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False
            failures.append(f"{name}: expected PASS/{exp_status}, got {res['verdict']}/{res['status']} ({res['failures']})")

    # 4th positive suite: --trend-dir natural wave ordering (`v58-wave6 < v58-wave7 < v58-wave10`) + CSV pure-LF check
    with tempfile.TemporaryDirectory(prefix="bb_trend_dir_ci_") as td:
        troot = pathlib.Path(td)
        _write_lf(troot / "v58-wave10.json", json.dumps(v_w7, indent=2) + "\n")
        _write_lf(troot / "v58-wave6.json", json.dumps(v_w6, indent=2) + "\n")
        export_bb_userland_bundle(v_ims, troot / "v58-wave7_bundle")
        _write_lf(troot / "unrelated_note.json", json.dumps({"note": "skip_me"}) + "\n")
        td_entries = load_trend_dir_entries(troot)
        td_labels = [lbl for lbl, _ in td_entries]
        td_res = compute_bb_userland_trend(td_entries)
        td_csv = render_trend_csv(td_res)
        td_csv_lines = td_csv.splitlines()
        td_ok = (
            td_labels == ["v58-wave6", "v58-wave7_bundle", "v58-wave10"]
            and td_res["verdict"] == "PASS"
            and td_res["status"] == "IMPROVED"
            and "\r" not in td_csv
            and len(td_csv_lines) == 4
            and td_csv_lines[0] == ",".join(TREND_CSV_COLUMNS)
        )
        profiles["trend-dir-natural-order"] = {
            "verdict": "PASS" if td_ok else "FAIL",
            "status": td_res["status"],
            "wave_count": td_res["wave_count"],
            "checks_passed": td_res["checks_passed"],
            "checks_failed": td_res["checks_failed"],
        }
        total_imps += int(td_res["improvement_count"])
        if td_ok:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False
            failures.append(f"trend-dir-natural-order: labels={td_labels} verdict={td_res['verdict']}")

    # 5th positive suite: same-wave dual-source dedup preferring 7-gate verified signed bundle over flat JSON
    with tempfile.TemporaryDirectory(prefix="bb_trend_dedup_ci_") as td:
        droot = pathlib.Path(td)
        _write_lf(droot / "v58-wave6.json", json.dumps(v_w6, indent=2) + "\n")
        _write_lf(droot / "v58-wave7.json", json.dumps(v_w6, indent=2) + "\n")  # stale flat boot-ready (ims=0)
        export_bb_userland_bundle(v_ims, droot / "v58-wave7_bundle")            # verified signed ims-ready (ims>=1)
        _write_lf(droot / "v58-wave10.json", json.dumps(v_w7, indent=2) + "\n")
        dd_entries = load_trend_dir_entries(droot, verify_bundles=True)
        dd_labels = [lbl for lbl, _ in dd_entries]
        dd_res = compute_bb_userland_trend(dd_entries)
        dd_ok = (
            dd_labels == ["v58-wave6", "v58-wave7_bundle", "v58-wave10"]
            and dd_res["verdict"] == "PASS"
            and dd_res["status"] == "IMPROVED"
            and len(dd_res["rows"]) == 3
            and int(dd_res["rows"][1]["ims_patch_count"]) >= 1
        )
        profiles["trend-dir-signed-dedup"] = {
            "verdict": "PASS" if dd_ok else "FAIL",
            "status": dd_res["status"],
            "wave_count": dd_res["wave_count"],
            "checks_passed": dd_res["checks_passed"],
            "checks_failed": dd_res["checks_failed"],
        }
        total_imps += int(dd_res["improvement_count"])
        if dd_ok:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False
            failures.append(f"trend-dir-signed-dedup: labels={dd_labels} verdict={dd_res['verdict']}")

    # 6th negative guard: tampered signed bundle in --trend-dir MUST fail closed (never silently fall back to flat JSON)
    with tempfile.TemporaryDirectory(prefix="bb_trend_tamper_ci_") as td:
        broot = pathlib.Path(td)
        _write_lf(broot / "v58-wave6.json", json.dumps(v_w6, indent=2) + "\n")
        _write_lf(broot / "v58-wave7.json", json.dumps(v_w6, indent=2) + "\n")
        bsub = broot / "v58-wave7_bundle"
        export_bb_userland_bundle(v_ims, bsub)
        vp = bsub / "bb_userland_verdict.json"
        _write_lf(vp, vp.read_text(encoding="utf-8") + " \n")
        caught_tamper = False
        try:
            load_trend_dir_entries(broot, verify_bundles=True)
        except ValueError as exc:
            caught_tamper = "Tampered signed bundle" in str(exc)
        neg_results["trend-dir-tampered-bundle-rejected"] = "CAUGHT" if caught_tamper else "MISSED"
        if caught_tamper:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False
            failures.append("trend-dir-tampered-bundle-rejected: expected ValueError on tampered signed bundle")

    # 6th positive suite & 7th negative guard: explicit --verify-signed-inputs on signed bundle inputs for --trend
    with tempfile.TemporaryDirectory(prefix="bb_trend_vsi_ci_") as td:
        vroot = pathlib.Path(td)
        b_w6 = vroot / "v58-wave6_bundle"
        b_w7 = vroot / "v58-wave7_bundle"
        export_bb_userland_bundle(v_w6, b_w6)
        export_bb_userland_bundle(v_w7, b_w7)
        l6, o6, s6 = load_trend_input_path(b_w6, verify_signed_inputs=True)
        l7, o7, s7 = load_trend_input_path(b_w7, verify_signed_inputs=True)
        vsi_res = compute_bb_userland_trend([(l6, o6), (l7, o7)])
        vsi_out = vroot / "out_trend_bundle"
        export_bb_userland_bundle(vsi_res, vsi_out)
        vsi_vb = verify_bb_userland_bundle(vsi_out, require_pass=True)
        vsi_ok = s6 and s7 and vsi_res["verdict"] == "PASS" and vsi_res["status"] == "IMPROVED" and vsi_vb["verdict"] == "PASS"
        profiles["trend-verify-signed-inputs-bundle"] = {
            "verdict": "PASS" if vsi_ok else "FAIL",
            "status": vsi_res["status"],
            "wave_count": vsi_res["wave_count"],
            "checks_passed": vsi_res["checks_passed"],
            "checks_failed": vsi_res["checks_failed"],
        }
        total_imps += int(vsi_res["improvement_count"])
        if vsi_ok:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False
            failures.append("trend-verify-signed-inputs-bundle: signed input trend export+verify failed")

        # Tamper 1 byte in b_w7 and prove load_trend_input_path(..., verify_signed_inputs=True) fails closed
        t_vp = b_w7 / "bb_userland_verdict.json"
        _write_lf(t_vp, t_vp.read_text(encoding="utf-8") + " \n")
        caught_vsi = False
        try:
            load_trend_input_path(b_w7, verify_signed_inputs=True)
        except ValueError as exc:
            caught_vsi = "SIGNED_INPUT_TAMPERED" in str(exc)
        neg_results["trend-cli-signed-input-tampered"] = "CAUGHT" if caught_vsi else "MISSED"
        if caught_vsi:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False
            failures.append("trend-cli-signed-input-tampered: expected SIGNED_INPUT_TAMPERED")

    for name, entries, req_code in neg_specs:
        res = compute_bb_userland_trend(entries)
        codes = {r["code"] for r in res["regressions"]}
        caught = res["verdict"] == "REGRESSION" and res["regression"] is True and req_code in codes
        neg_results[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False
            failures.append(f"{name}: expected REGRESSION with {req_code}, got {res['verdict']} codes={sorted(codes)}")

    return {
        "schema": TREND_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "status": "IMPROVED" if all_ok else "FAIL",
        "regression": False if all_ok else True,
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "mode": "offline-fixture-trend-all",
        "wave_count": len(preview_rows),
        "regression_count": 0 if all_ok else total_failed,
        "improvement_count": total_imps,
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "failures": failures,
        "trend_summary": preview_summary,
        "rows": preview_rows,
        "profiles": profiles,
        "negative_guards": neg_results,
    }


def run_offline_suite(fixture: str) -> Dict[str, Any]:
    if fixture in SERIES_FIXTURES:
        return run_offline_series_suite(fixture)
    if fixture in SERIAL_FIXTURES:
        return run_offline_serial_suite(fixture)
    if fixture in DIFF_FIXTURES:
        return run_offline_diff_suite(fixture)
    if fixture in BUNDLE_FIXTURES:
        return run_offline_bundle_suite(fixture)
    if fixture in TREND_FIXTURES:
        return run_offline_trend_suite(fixture)

    if fixture != "all":
        log, ps, crashes, ba, prof = _make_fixture(fixture)
        return verify_bb_userland_live(log, ps, crashes, ba, expect_profile=prof)

    healthy_profiles = (
        "boot-ready",
        "ims-ready",
        "volte-active",
        "wave7-compat",
        "live-v58-wave6-com7",
        "live-v58-wave7-unicom-com7",
    )
    profile_results: Dict[str, Any] = {}
    all_ok = True
    total_passed = 0
    total_failed = 0
    failures: List[str] = []

    for name in healthy_profiles:
        log, ps, crashes, ba, prof = _make_fixture(name)
        res = verify_bb_userland_live(log, ps, crashes, ba, expect_profile=prof)
        profile_results[name] = {
            "verdict": res["verdict"],
            "checks_passed": res["checks_passed"],
            "checks_failed": res["checks_failed"],
        }
        total_passed += res["checks_passed"]
        total_failed += res["checks_failed"]
        if res["verdict"] != "PASS":
            all_ok = False
            failures.extend(f"{name}: {f}" for f in res["failures"])

    neg_names = (
        "fault-prologue",
        "fault-skywalk",
        "fault-pdp-cap",
        "fault-emerg-ext",
        "fault-crash",
        "fault-pid-mismatch",
        "fault-bootarg",
        "fault-pii",
    )
    neg_results: Dict[str, str] = {}
    for name in neg_names:
        log, ps, crashes, ba, prof = _make_fixture(name)
        res = verify_bb_userland_live(log, ps, crashes, ba, expect_profile=prof)
        caught = res["verdict"] == "FAIL"
        neg_results[name] = "CAUGHT" if caught else "MISSED"
        if caught:
            total_passed += 1
        else:
            total_failed += 1
            all_ok = False
            failures.append(f"{name}: expected FAIL but got PASS")

    return {
        "schema": VERIFY_SCHEMA,
        "verdict": "PASS" if all_ok else "FAIL",
        "readonly": True,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "mode": "offline-fixture-all",
        "checks_passed": total_passed,
        "checks_failed": total_failed,
        "failures": failures,
        "profiles": profile_results,
        "negative_guards": neg_results,
    }


def _find_hot_py(explicit: Optional[str]) -> pathlib.Path:
    if explicit:
        p = pathlib.Path(explicit)
        if p.is_file():
            return p
        raise FileNotFoundError(f"Specified hot.py not found: {explicit}")
    repo_root = pathlib.Path(__file__).resolve().parents[2]
    for cand in (
        repo_root / "scripts" / "host" / "hot.py",
        repo_root / "scripts" / "hot.py",
        repo_root / "tools" / "hot.py",
        pathlib.Path("hot.py"),
    ):
        if cand.is_file():
            return cand
    raise FileNotFoundError("hot.py not found; pass --hot-py PATH or use --stdin / --bundle-file")


HOT_SHELL = "/var/jb/usr/bin/sh"
HOT_PATH_EXPORT = "export PATH=/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/bin:/usr/sbin:/sbin:/usr/bin:/bin"
READONLY_PULL_LOG_PATH = "/tmp/hakios_bb26.log"
ALLOWED_READONLY_PULL_PATHS = frozenset({READONLY_PULL_LOG_PATH})


def _build_hot_py_argv(
    hot_py: pathlib.Path,
    port: str,
    cmd: str,
    *,
    shell: str = HOT_SHELL,
    force_shell: bool = False,
) -> List[str]:
    """Build strictly read-only `scripts/host/hot.py` argv (`sysctl` or `run /var/jb/usr/bin/sh -c`)."""
    assert_readonly_command(cmd, enforce_whitelist=True)
    if cmd == READONLY_BOOTARGS_CMD and not force_shell:
        return [sys.executable, str(hot_py), "--port", port, "sysctl", "kern.bootargs"]
    return [sys.executable, str(hot_py), "--port", port, "run", shell, "-c", f"{HOT_PATH_EXPORT}; {cmd}"]


def _build_hot_py_pull_argv(
    hot_py: pathlib.Path,
    port: str,
    remote_path: str,
    local_path: pathlib.Path,
) -> List[str]:
    """Build strictly whitelisted read-only `hot.py pull` argv (zero device writes)."""
    if remote_path not in ALLOWED_READONLY_PULL_PATHS:
        raise RuntimeError(f"Refusing non-whitelisted COM7 pull path: {remote_path}")
    return [sys.executable, str(hot_py), "--port", port, "pull", remote_path, str(local_path)]


def _build_hot_py_ps_argv(hot_py: pathlib.Path, port: str) -> List[str]:
    """Build strictly read-only native `hot.py ps` (OP_PS) argv."""
    return [sys.executable, str(hot_py), "--port", port, "ps"]


def _strip_hot_run_trailer(text: str) -> str:
    """Strip ANSI escapes and trailing `[exit=N]` status line emitted by `scripts/host/hot.py run`."""
    lines = _strip_ansi(text).splitlines()
    while lines and re.match(r"^\[exit=-?\d+\]$", lines[-1].strip()):
        lines.pop()
    return ("\n".join(lines) + "\n") if lines else ""


def _run_readonly_com7_cmd(
    hot_py: pathlib.Path,
    port: str,
    cmd: str,
    timeout_s: int,
    *,
    force_shell: bool = False,
) -> str:
    """Execute a strictly whitelisted read-only command via scripts/host/hot.py over COM7 (zero writes)."""
    argv = _build_hot_py_argv(hot_py, port, cmd, force_shell=force_shell)
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired:
        return ""
    combined = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    if (
        proc.returncode != 0
        and len(argv) >= 6
        and argv[4] == "run"
        and argv[5] == HOT_SHELL
        and "RUN error" in combined
        and "No such file" in combined
    ):
        fb_argv = _build_hot_py_argv(hot_py, port, cmd, shell="/bin/sh", force_shell=True)
        try:
            proc2 = subprocess.run(
                fb_argv,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
            )
            combined = (proc2.stdout or "") + ("\n" + proc2.stderr if proc2.stderr else "")
        except subprocess.TimeoutExpired:
            return ""
    return _strip_hot_run_trailer(combined)


def _run_readonly_com7_log(hot_py: pathlib.Path, port: str, timeout_s: int) -> str:
    """Read `/tmp/hakios_bb26.log` via native `hot.py pull` first, falling back to `hot.py run /var/jb/usr/bin/sh -c`."""
    with tempfile.TemporaryDirectory(prefix="bb26_pull_") as td:
        local_tmp = pathlib.Path(td) / "hakios_bb26.log"
        argv = _build_hot_py_pull_argv(hot_py, port, READONLY_PULL_LOG_PATH, local_tmp)
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
            )
            if proc.returncode == 0 and local_tmp.is_file():
                data = local_tmp.read_text(encoding="utf-8", errors="replace")
                if data.strip():
                    return data
        except subprocess.TimeoutExpired:
            pass
    return _run_readonly_com7_cmd(hot_py, port, READONLY_LOG_CMD, timeout_s)


def _run_readonly_com7_ps(hot_py: pathlib.Path, port: str, timeout_s: int) -> str:
    """Read process table via `run /var/jb/usr/bin/sh -c ps aux`, falling back to native `hot.py ps` (OP_PS)."""
    out = _run_readonly_com7_cmd(hot_py, port, READONLY_PS_CMD, timeout_s)
    parsed = parse_ps_output(out)
    if parsed["commcenter_alive"] or parsed["zombies"]:
        return out
    try:
        proc = subprocess.run(
            _build_hot_py_ps_argv(hot_py, port),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
        )
        native = _strip_hot_run_trailer(proc.stdout or "")
        return native if (proc.returncode == 0 and native.strip()) else out
    except subprocess.TimeoutExpired:
        return out


def _run_readonly_com7_bootargs(hot_py: pathlib.Path, port: str, timeout_s: int) -> str:
    """Read `kern.bootargs` via native `hot.py sysctl` first, falling back to `hot.py run /var/jb/usr/bin/sh -c`."""
    out = _run_readonly_com7_cmd(hot_py, port, READONLY_BOOTARGS_CMD, timeout_s, force_shell=False)
    if parse_bootargs_audit(out)["present"]:
        return out
    return _run_readonly_com7_cmd(hot_py, port, READONLY_BOOTARGS_CMD, timeout_s, force_shell=True)


def _make_live_com7_exec(hot_py: pathlib.Path, port: str, timeout_s: int) -> Callable[[str], str]:
    """Dispatch each whitelisted read-only query to the optimal `hot.py` primitive (`pull`/`ps`/`sysctl`/`run`)."""
    def _exec(cmd: str) -> str:
        assert_readonly_command(cmd, enforce_whitelist=True)
        if cmd == READONLY_LOG_CMD:
            return _run_readonly_com7_log(hot_py, port, timeout_s)
        if cmd == READONLY_PS_CMD:
            return _run_readonly_com7_ps(hot_py, port, timeout_s)
        if cmd == READONLY_BOOTARGS_CMD:
            return _run_readonly_com7_bootargs(hot_py, port, timeout_s)
        return _run_readonly_com7_cmd(hot_py, port, cmd, timeout_s)
    return _exec


def _capture_com7_sample(
    exec_fn: Callable[[str], str],
    label: str,
    *,
    retries: int = 1,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Dict[str, Any]:
    """Capture one strictly read-only telemetry snapshot over COM7 with optional transient retries."""
    if not (1 <= retries <= 5):
        raise ValueError(f"--com7-retries must be between 1 and 5 (got {retries})")
    snap: Dict[str, Any] = {"label": label, "log": "", "ps": "", "crashes": "", "bootargs": ""}
    for attempt in range(retries):
        snap = {
            "label": label,
            "log": exec_fn(READONLY_LOG_CMD),
            "ps": exec_fn(READONLY_PS_CMD),
            "crashes": exec_fn(READONLY_CRASH_CMD),
            "bootargs": exec_fn(READONLY_BOOTARGS_CMD),
        }
        has_log = bool(snap["log"].strip())
        has_cc = parse_ps_output(snap["ps"])["commcenter_alive"]
        if has_log and has_cc:
            break
        if attempt + 1 < retries:
            sleep_fn(0.25)
    return snap


def run_com7_live(
    port: str,
    hot_py_arg: Optional[str],
    expect_profile: str,
    timeout_s: int,
    transport_fn: Optional[Callable[[str], str]] = None,
    retries: int = 1,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> Dict[str, Any]:
    """Read-only live single-shot capture over COM7 (or mock transport in CI)."""
    if not (1 <= retries <= 5):
        raise ValueError(f"--com7-retries must be between 1 and 5 (got {retries})")
    if transport_fn is None:
        hot_py = _find_hot_py(hot_py_arg)
        _exec = _make_live_com7_exec(hot_py, port, timeout_s)
    else:
        def _exec(cmd: str) -> str:
            assert_readonly_command(cmd, enforce_whitelist=True)
            return transport_fn(cmd)

    snap = _capture_com7_sample(_exec, "live_t0", retries=retries, sleep_fn=sleep_fn)
    return verify_bb_userland_live(
        log_text=snap["log"],
        ps_text=snap["ps"],
        crash_text=snap["crashes"],
        bootargs_text=snap["bootargs"],
        expect_profile=expect_profile,
        require_ps=True,
    )


def run_com7_series(
    port: str,
    hot_py_arg: Optional[str],
    count: int,
    interval_ms: int,
    series_mode: str,
    timeout_s: int,
    transport_fn: Optional[Callable[[str], str]] = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    retries: int = 1,
) -> Dict[str, Any]:
    """Read-only multi-sample live soak capture over COM7 (2 <= count <= 60, zero writes)."""
    if not (2 <= count <= 60):
        raise ValueError(f"--com7-series count must be between 2 and 60 (got {count})")
    if not (0 <= interval_ms <= 60000):
        raise ValueError(f"--interval-ms must be between 0 and 60000 (got {interval_ms})")
    if not (1 <= retries <= 5):
        raise ValueError(f"--com7-retries must be between 1 and 5 (got {retries})")

    if transport_fn is None:
        hot_py = _find_hot_py(hot_py_arg)
        _exec = _make_live_com7_exec(hot_py, port, timeout_s)
    else:
        def _exec(cmd: str) -> str:
            assert_readonly_command(cmd, enforce_whitelist=True)
            return transport_fn(cmd)

    samples: List[Dict[str, Any]] = []
    for idx in range(count):
        samples.append(_capture_com7_sample(_exec, f"com7_t{idx}", retries=retries, sleep_fn=sleep_fn))
        if idx + 1 < count and interval_ms > 0:
            sleep_fn(interval_ms / 1000.0)

    return verify_bb_userland_series(
        samples,
        series_mode=series_mode,
        require_ps=True,
        source_mode="live-com7-series",
    )


def _h(val: Any) -> str:
    """Strict HTML attribute/body escape for zero-XSS offline HTML reports."""
    return html.escape(str(val), quote=True)


def _render_svg_timeline(timeline: Sequence[Dict[str, Any]]) -> str:
    """Render self-contained inline HTML5 SVG timeline for multi-sample series telemetry."""
    n = len(timeline)
    if n == 0:
        return ""
    w, h = 720, 210
    pad_l, pad_r, pad_t, pad_b = 48, 24, 28, 42
    plot_w = w - pad_l - pad_r
    plot_h = h - pad_t - pad_b
    max_chk = max((int(t.get("checks_passed", 0)) + int(t.get("checks_failed", 0)) for t in timeline), default=1)
    max_chk = max(max_chk, 1)
    max_ims = max((int(t.get("ims_patch_count", 0)) for t in timeline), default=1)
    max_ims = max(max_ims, 1)

    parts: List[str] = [
        f"<svg viewBox=\"0 0 {w} {h}\" role=\"img\" aria-label=\"Baseband Userland Soak Timeline\" "
        f"style=\"width:100%;max-width:{w}px;height:auto;background:#0f172a;border:1px solid #334155;border-radius:8px;display:block;\">",
        f"<text x=\"{pad_l}\" y=\"18\" fill=\"#cbd5e1\" font-size=\"12\" font-weight=\"700\">"
        f"Sample Stability Timeline (Checks Passed Bars · IMS Patch Trend · Verdict Dots)</text>",
        f"<line x1=\"{pad_l}\" y1=\"{pad_t + plot_h}\" x2=\"{w - pad_r}\" y2=\"{pad_t + plot_h}\" stroke=\"#475569\" stroke-width=\"1\"/>",
        f"<line x1=\"{pad_l}\" y1=\"{pad_t}\" x2=\"{pad_l}\" y2=\"{pad_t + plot_h}\" stroke=\"#475569\" stroke-width=\"1\"/>",
    ]

    step = plot_w / max(n, 1)
    bar_w = min(44.0, max(14.0, step * 0.42))
    ims_pts: List[str] = []

    for i, t in enumerate(timeline):
        cx = pad_l + step * (i + 0.5)
        cp = int(t.get("checks_passed", 0))
        cf = int(t.get("checks_failed", 0))
        ims = int(t.get("ims_patch_count", 0))
        ok = str(t.get("verdict") or "") == "PASS" and cf == 0
        bar_h = (cp / max_chk) * (plot_h * 0.72)
        by = pad_t + plot_h - bar_h
        col = "#22c55e" if ok else "#ef4444"
        lbl = _h(t.get("label", f"t{i}"))
        pid_s = _h(t.get("pid", "-"))
        parts.append(
            f"<rect x=\"{cx - bar_w / 2.0:.1f}\" y=\"{by:.1f}\" width=\"{bar_w:.1f}\" height=\"{max(bar_h, 2.0):.1f}\" "
            f"rx=\"3\" fill=\"{col}\" fill-opacity=\"0.35\" stroke=\"{col}\" stroke-width=\"1.2\">"
            f"<title>{lbl}: verdict={_h(t.get('verdict'))} pid={pid_s} checks={cp}/{cp + cf} ims={ims}</title></rect>"
        )
        ims_y = pad_t + plot_h - (ims / max_ims) * (plot_h * 0.82) - 4.0
        ims_pts.append(f"{cx:.1f},{ims_y:.1f}")
        parts.append(f"<circle cx=\"{cx:.1f}\" cy=\"{ims_y:.1f}\" r=\"4\" fill=\"#38bdf8\" stroke=\"#0f172a\" stroke-width=\"1.5\"/>")
        parts.append(f"<circle cx=\"{cx:.1f}\" cy=\"{pad_t + 8}\" r=\"4.5\" fill=\"{col}\"/>")
        parts.append(f"<text x=\"{cx:.1f}\" y=\"{pad_t + plot_h + 15}\" text-anchor=\"middle\" fill=\"#cbd5e1\" font-size=\"10\">{lbl}</text>")
        parts.append(f"<text x=\"{cx:.1f}\" y=\"{pad_t + plot_h + 29}\" text-anchor=\"middle\" fill=\"#94a3b8\" font-size=\"9\">pid:{pid_s}</text>")

    if len(ims_pts) >= 2:
        parts.append(f"<polyline fill=\"none\" stroke=\"#38bdf8\" stroke-width=\"2\" points=\"{' '.join(ims_pts)}\"/>")
    parts.append("</svg>")
    return "\n".join(parts)


def _render_svg_diff(deltas: Sequence[Dict[str, Any]]) -> str:
    """Render side-by-side inline HTML5 SVG comparison bars for `--compare` verdicts."""
    if not deltas:
        return ""
    w = 700
    row_h = 30
    h = 38 + len(deltas) * row_h + 12
    max_v = max((max(int(d.get("base", 0)), int(d.get("cand", 0))) for d in deltas), default=1)
    max_v = max(max_v, 1)
    lbl_x, bar_x, bar_max = 12, 185, 420

    parts = [
        f"<svg viewBox=\"0 0 {w} {h}\" role=\"img\" aria-label=\"Cross-Wave Comparison Delta Chart\" "
        f"style=\"width:100%;max-width:{w}px;height:auto;background:#0f172a;border:1px solid #334155;border-radius:8px;display:block;\">",
        f"<text x=\"{lbl_x}\" y=\"20\" fill=\"#cbd5e1\" font-size=\"12\" font-weight=\"700\">"
        f"Cross-Wave Delta (Slate=Baseline · Cyan/Green/Red=Candidate)</text>",
    ]
    bad_up = {"checks_failed", "crash_count", "warning_count", "commcenter_init_count"}
    for i, d in enumerate(deltas):
        y = 34 + i * row_h
        m = str(d.get("metric") or "-")
        bv = int(d.get("base") or 0)
        cv = int(d.get("cand") or 0)
        bw = (bv / max_v) * bar_max
        cw = (cv / max_v) * bar_max
        if m in bad_up:
            ccol = "#ef4444" if cv > bv else ("#22c55e" if cv < bv else "#38bdf8")
        else:
            ccol = "#ef4444" if cv < bv else ("#22c55e" if cv > bv else "#38bdf8")
        parts.append(f"<text x=\"{lbl_x}\" y=\"{y + 15}\" fill=\"#cbd5e1\" font-size=\"11\">{_h(m)}</text>")
        parts.append(f"<rect x=\"{bar_x}\" y=\"{y + 2}\" width=\"{max(bw, 2.0):.1f}\" height=\"9\" rx=\"2\" fill=\"#64748b\"/>")
        parts.append(f"<rect x=\"{bar_x}\" y=\"{y + 13}\" width=\"{max(cw, 2.0):.1f}\" height=\"9\" rx=\"2\" fill=\"{ccol}\"/>")
        parts.append(f"<text x=\"{bar_x + bar_max + 10}\" y=\"{y + 16}\" fill=\"#e2e8f0\" font-size=\"10\">{bv} -&gt; {cv} ({cv - bv:+d})</text>")
    parts.append("</svg>")
    return "\n".join(parts)


def _render_svg_trend(rows: Sequence[Dict[str, Any]]) -> str:
    """Render standalone zero-JS inline HTML5 SVG multi-wave evolution chart for `--trend`."""
    if not rows:
        return ""
    w, h = 700, 196
    pad_l, pad_r, pad_t, pad_b = 46, 26, 30, 44
    plot_w = w - pad_l - pad_r
    plot_h = h - pad_t - pad_b
    n = len(rows)
    max_chk = max((int(r.get("checks_passed") or 0) + int(r.get("checks_failed") or 0) for r in rows), default=1)
    max_chk = max(max_chk, 1)
    max_ims = max((int(r.get("ims_patch_count") or 0) for r in rows), default=1)
    max_ims = max(max_ims, 1)

    parts = [
        f"<svg viewBox=\"0 0 {w} {h}\" role=\"img\" aria-label=\"Multi-Wave Baseband Userland Trend Chart\" "
        f"style=\"width:100%;max-width:{w}px;height:auto;background:#0f172a;border:1px solid #334155;border-radius:8px;display:block;\">",
        f"<text x=\"{pad_l}\" y=\"18\" fill=\"#cbd5e1\" font-size=\"12\" font-weight=\"700\">"
        f"Multi-Wave Evolution (Green=Checks Passed · Cyan=IMS Patches · Dots=Verdict)</text>",
        f"<line x1=\"{pad_l}\" y1=\"{pad_t + plot_h}\" x2=\"{w - pad_r}\" y2=\"{pad_t + plot_h}\" stroke=\"#475569\" stroke-width=\"1\"/>",
    ]
    chk_pts: List[str] = []
    ims_pts: List[str] = []
    step_x = plot_w / max(n, 1)
    for i, r in enumerate(rows):
        cx = pad_l + step_x * (i + 0.5)
        cp = int(r.get("checks_passed") or 0)
        cf = int(r.get("checks_failed") or 0)
        ims = int(r.get("ims_patch_count") or 0)
        ok = str(r.get("verdict")) == "PASS"
        col = "#22c55e" if ok else "#ef4444"
        lbl = _h(str(r.get("wave") or f"w{i}")[:18])
        cy = pad_t + plot_h - (cp / max_chk) * (plot_h * 0.80) - 6.0
        iy = pad_t + plot_h - (ims / max_ims) * (plot_h * 0.68) - 4.0
        chk_pts.append(f"{cx:.1f},{cy:.1f}")
        ims_pts.append(f"{cx:.1f},{iy:.1f}")
        parts.append(f"<circle cx=\"{cx:.1f}\" cy=\"{cy:.1f}\" r=\"4.5\" fill=\"{col}\" stroke=\"#0f172a\" stroke-width=\"1.5\"/>")
        parts.append(f"<circle cx=\"{cx:.1f}\" cy=\"{iy:.1f}\" r=\"3.5\" fill=\"#38bdf8\" stroke=\"#0f172a\" stroke-width=\"1.2\"/>")
        parts.append(f"<text x=\"{cx:.1f}\" y=\"{pad_t + plot_h + 15}\" text-anchor=\"middle\" fill=\"#cbd5e1\" font-size=\"10\">{lbl}</text>")
        parts.append(f"<text x=\"{cx:.1f}\" y=\"{pad_t + plot_h + 30}\" text-anchor=\"middle\" fill=\"#94a3b8\" font-size=\"9\">{cp}/{cp + cf} ims:{ims}</text>")

    if len(chk_pts) >= 2:
        parts.append(f"<polyline fill=\"none\" stroke=\"#22c55e\" stroke-width=\"2\" points=\"{' '.join(chk_pts)}\"/>")
    if len(ims_pts) >= 2:
        parts.append(f"<polyline fill=\"none\" stroke=\"#38bdf8\" stroke-width=\"1.8\" stroke-dasharray=\"4,3\" points=\"{' '.join(ims_pts)}\"/>")
    parts.append("</svg>")
    return "\n".join(parts)


def _render_svg_kpi_bar(passed: int, failed: int) -> str:
    """Render compact inline HTML5 SVG pass/fail gauge bar for single-shot or suite reports."""
    total = max(passed + failed, 1)
    pct = (passed / total) * 100.0
    w, h = 640, 56
    bar_x, bar_y, bar_w, bar_h = 16, 26, 608, 16
    fill_w = max(0.0, min(float(bar_w), bar_w * (passed / total)))
    col = "#22c55e" if failed == 0 else "#ef4444"
    return (
        f"<svg viewBox=\"0 0 {w} {h}\" role=\"img\" aria-label=\"Check Pass Ratio\" "
        f"style=\"width:100%;max-width:{w}px;height:auto;background:#0f172a;border:1px solid #334155;border-radius:8px;display:block;\">\n"
        f"<text x=\"{bar_x}\" y=\"18\" fill=\"#cbd5e1\" font-size=\"11\" font-weight=\"700\">"
        f"Invariant Pass Ratio: {passed}/{passed + failed} ({pct:.1f}%)</text>\n"
        f"<rect x=\"{bar_x}\" y=\"{bar_y}\" width=\"{bar_w}\" height=\"{bar_h}\" rx=\"4\" fill=\"#1e293b\" stroke=\"#334155\"/>\n"
        f"<rect x=\"{bar_x}\" y=\"{bar_y}\" width=\"{fill_w:.1f}\" height=\"{bar_h}\" rx=\"4\" fill=\"{col}\"/>\n"
        "</svg>"
    )


def render_md_report(res: Dict[str, Any], title: str = "NX789J Baseband Userland Diagnostic Report") -> str:
    """Render concise pure-LF Markdown morning diagnostic report (zero PII)."""
    schema = str(res.get("schema") or VERIFY_SCHEMA)
    verdict = str(res.get("verdict") or "FAIL")
    cp = int(res.get("checks_passed") or 0)
    cf = int(res.get("checks_failed") or 0)
    mode = str(res.get("mode") or res.get("profile") or "-")
    lines = [
        f"# {title}",
        f"- **Verdict**: **{verdict}** | **Schema**: `{schema}` | **Mode/Profile**: `{mode}` | **Read-Only**: `{bool(res.get('readonly', True))}` | **Zero-PII**: `{bool(res.get('zero_pii_ok', True))}`",
        f"- **Checks**: `{cp} passed / {cf} failed`",
    ]

    summary = res.get("summary")
    if isinstance(summary, dict) and schema == SERIES_SCHEMA:
        lines.append(
            f"- **Series Stability**: samples=`{summary.get('samples_passed')}/{summary.get('sample_count')}`, "
            f"pid_stable=`{summary.get('pid_stable')}`, pids=`{summary.get('observed_pids')}`, "
            f"crashes=`{summary.get('total_crashes')}`, warnings=`{summary.get('total_warnings')}`, "
            f"policy_stable=`{summary.get('policy_stable')}`"
        )
    elif isinstance(summary, dict) and schema == SERIAL_SCHEMA:
        lines.append(
            f"- **Serial Log Replay**: lines=`{summary.get('total_lines')}`, signals=`{summary.get('signal_lines')}`, "
            f"bb26_lines=`{summary.get('bb26_lines')}`, crash_lines=`{summary.get('crash_line_count')}`, "
            f"fail_closed=`{summary.get('fail_closed_count')}`"
        )
    elif schema == TREND_SCHEMA and isinstance(res.get("trend_summary"), dict):
        ts = res["trend_summary"]
        lines.append(
            f"- **Multi-Wave Trend**: status=`{res.get('status')}`, waves=`{ts.get('pass_waves')}/{ts.get('wave_count')}` PASS, "
            f"span=`{ts.get('first_wave')} -> {ts.get('latest_wave')}`, "
            f"checks_delta=`{int(ts.get('checks_passed_delta') or 0):+d}`, "
            f"ims_max=`{ts.get('ims_patches_max')}`, max_crashes=`{ts.get('crash_count_max')}`"
        )

    trend_rows = res.get("rows")
    if isinstance(trend_rows, list) and trend_rows and schema == TREND_SCHEMA:
        lines.extend([
            "",
            "## Multi-Wave Trend History",
            "| Wave | Verdict | Checks | Pass% | Caps | IMS | RTP Alias | Crashes | Zero-PII |",
            "| --- | :---: | :---: | ---: | ---: | ---: | :---: | ---: | :---: |",
        ])
        for r in trend_rows:
            lines.append(
                f"| `{r.get('wave')}` | **{r.get('verdict')}** | {r.get('checks_passed')}/{int(r.get('checks_passed') or 0) + int(r.get('checks_failed') or 0)} "
                f"| {r.get('pass_rate_pct')}% | {r.get('cap_override_count')} | {r.get('ims_patch_count')} "
                f"| {r.get('rtp_aliased')} | {r.get('crash_count')} | {r.get('zero_pii_ok')} |"
            )

    deltas = res.get("deltas")
    if isinstance(deltas, list) and deltas:
        lines.extend([
            "",
            "## Cross-Wave Deltas",
            "| Metric | Baseline | Candidate | Delta |",
            "| --- | ---: | ---: | ---: |",
        ])
        for d in deltas:
            lines.append(f"| `{d.get('metric')}` | {d.get('base')} | {d.get('cand')} | {int(d.get('delta') or 0):+d} |")

    checks = res.get("checks")
    if isinstance(checks, list) and checks:
        lines.extend([
            "",
            "## Checks",
            "| Check | Result | Detail |",
            "| --- | :---: | --- |",
        ])
        for c in checks:
            st = "PASS" if c.get("pass") else "FAIL"
            det = str(c.get("detail") or "").replace("|", "\\|").replace("\n", " ")
            lines.append(f"| `{c.get('name', '-')}` | **{st}** | {det} |")

    profiles = res.get("profiles") or res.get("scenarios")
    if isinstance(profiles, dict) and profiles:
        lines.extend([
            "",
            "## Offline Suite Scenarios",
            "| Scenario | Verdict | Passed | Failed |",
            "| --- | :---: | ---: | ---: |",
        ])
        for pname, pinfo in profiles.items():
            lines.append(
                f"| `{pname}` | **{pinfo.get('verdict')}** | {pinfo.get('checks_passed', 0)} | {pinfo.get('checks_failed', 0)} |"
            )

    neg = res.get("negative_guards")
    if isinstance(neg, dict) and neg:
        lines.extend([
            "",
            "## Negative Fault Guards",
            "| Fault Scenario | Guard Outcome |",
            "| --- | :---: |",
        ])
        for fname, outcome in neg.items():
            lines.append(f"| `{fname}` | **{outcome}** |")

    timeline = res.get("timeline")
    if isinstance(timeline, list) and timeline:
        lines.extend([
            "",
            "## Time-Series Samples",
            "| # | Label | Verdict | PID | Init Cnt | IMS Patches | RTP Alias | Crashes | Warnings |",
            "| ---: | --- | :---: | ---: | ---: | ---: | :---: | ---: | ---: |",
        ])
        for t in timeline:
            lines.append(
                f"| {t.get('index')} | `{t.get('label')}` | **{t.get('verdict')}** | {t.get('pid')} "
                f"| {t.get('commcenter_init_count')} | {t.get('ims_patch_count')} "
                f"| {t.get('rtp_aliased')} | {t.get('crash_count')} | {t.get('warning_count')} |"
            )

    failures = res.get("failures") or []
    lines.extend(["", "## Failures / Regressions"])
    if failures:
        for f in failures:
            lines.append(f"- {str(f).replace(chr(10), ' ')}")
    else:
        lines.append("- None — all read-only baseband userland invariants intact.")

    return "\n".join(lines) + "\n"


def render_html_report(res: Dict[str, Any], title: str = "NX789J Baseband Userland Diagnostic Report") -> str:
    """Render single-file zero-CDN, zero-JS offline HTML5 report with inline SVG & strict XSS escaping."""
    schema = str(res.get("schema") or VERIFY_SCHEMA)
    verdict = str(res.get("verdict") or "FAIL")
    cp = int(res.get("checks_passed") or 0)
    cf = int(res.get("checks_failed") or 0)
    mode = str(res.get("mode") or res.get("profile") or "-")
    ro_ok = bool(res.get("readonly", True))
    pii_ok = bool(res.get("zero_pii_ok", True))
    badge_cls = "badge-pass" if verdict == "PASS" else "badge-fail"
    if verdict == "REGRESSION":
        badge_txt = f"REGRESSION — {len(res.get('regressions') or [])} BLOCKER(S)"
    elif verdict == "PASS":
        badge_txt = "PASS — ALL INVARIANTS INTACT"
    else:
        badge_txt = f"FAIL — {cf} CHECK(S) FAILED"

    timeline = res.get("timeline") if isinstance(res.get("timeline"), list) else []
    deltas = res.get("deltas") if isinstance(res.get("deltas"), list) else []
    trend_rows = res.get("rows") if (schema == TREND_SCHEMA and isinstance(res.get("rows"), list)) else []
    if timeline:
        svg_block = _render_svg_timeline(timeline)
    elif trend_rows:
        svg_block = _render_svg_trend(trend_rows)
    elif deltas:
        svg_block = _render_svg_diff(deltas)
    else:
        svg_block = _render_svg_kpi_bar(cp, cf)

    summary = res.get("summary") if isinstance(res.get("summary"), dict) else None
    if summary is not None and schema == SERIES_SCHEMA:
        extra_kpi = (
            f"<div class=\"kpi {'kpi-ok' if summary.get('pid_stable') else 'kpi-bad'}\">"
            f"<div class=\"kpi-lbl\">CommCenter PID Stability</div>"
            f"<div class=\"kpi-val\">{'ZERO RESTARTS' if summary.get('pid_stable') else 'RESTART DETECTED'}</div>"
            f"<div class=\"kpi-sub\">PIDs: {_h(summary.get('observed_pids'))} · Δinit={_h(summary.get('init_count_delta'))}</div></div>"
            f"<div class=\"kpi {'kpi-ok' if summary.get('total_crashes') == 0 else 'kpi-bad'}\">"
            f"<div class=\"kpi-lbl\">Soak Crashes / Warnings</div>"
            f"<div class=\"kpi-val\">{_h(summary.get('total_crashes'))} / {_h(summary.get('total_warnings'))}</div>"
            f"<div class=\"kpi-sub\">Samples: {_h(summary.get('samples_passed'))}/{_h(summary.get('sample_count'))}</div></div>"
        )
    elif schema == DIFF_SCHEMA:
        regs = res.get("regressions") or []
        extra_kpi = (
            f"<div class=\"kpi {'kpi-ok' if not res.get('regression') else 'kpi-bad'}\">"
            f"<div class=\"kpi-lbl\">Diff Outcome</div>"
            f"<div class=\"kpi-val\">{_h(res.get('status', verdict))}</div>"
            f"<div class=\"kpi-sub\">{_h(res.get('base_label', 'base'))} -&gt; {_h(res.get('cand_label', 'cand'))}</div></div>"
            f"<div class=\"kpi {'kpi-ok' if len(regs) == 0 else 'kpi-bad'}\">"
            f"<div class=\"kpi-lbl\">Regressions Found</div>"
            f"<div class=\"kpi-val\">{len(regs)}</div>"
            f"<div class=\"kpi-sub\">Exit rc=2 on regression</div></div>"
        )
    elif schema == TREND_SCHEMA:
        ts = res.get("trend_summary") if isinstance(res.get("trend_summary"), dict) else {}
        regs = res.get("regressions") or []
        extra_kpi = (
            f"<div class=\"kpi {'kpi-ok' if not res.get('regression') else 'kpi-bad'}\">"
            f"<div class=\"kpi-lbl\">Trend Status</div>"
            f"<div class=\"kpi-val\">{_h(res.get('status', verdict))}</div>"
            f"<div class=\"kpi-sub\">{_h(ts.get('first_wave', '-'))} -&gt; {_h(ts.get('latest_wave', '-'))} ({_h(ts.get('pass_waves', 0))}/{_h(ts.get('wave_count', 0))} PASS)</div></div>"
            f"<div class=\"kpi {'kpi-ok' if len(regs) == 0 else 'kpi-bad'}\">"
            f"<div class=\"kpi-lbl\">Trend Regressions</div>"
            f"<div class=\"kpi-val\">{len(regs)}</div>"
            f"<div class=\"kpi-sub\">Improvements: {_h(res.get('improvement_count', 0))} · Exit rc=2 on regression</div></div>"
        )
    else:
        parsed = res.get("parsed") if isinstance(res.get("parsed"), dict) else {}
        p_log = parsed.get("log") if isinstance(parsed.get("log"), dict) else {}
        p_init = p_log.get("init") if isinstance(p_log.get("init"), dict) else {}
        p_cr = parsed.get("crashes") if isinstance(parsed.get("crashes"), list) else []
        extra_kpi = (
            f"<div class=\"kpi\"><div class=\"kpi-lbl\">Mode / Profile</div>"
            f"<div class=\"kpi-val\">{_h(mode)}</div>"
            f"<div class=\"kpi-sub\">PID: {_h(p_init.get('pid', '-'))}</div></div>"
            f"<div class=\"kpi {'kpi-ok' if len(p_cr) == 0 else 'kpi-bad'}\">"
            f"<div class=\"kpi-lbl\">CrashReporter Entries</div>"
            f"<div class=\"kpi-val\">{len(p_cr)}</div>"
            f"<div class=\"kpi-sub\">{_h(', '.join(p_cr[:2]) if p_cr else 'zero .ips/.crash')}</div></div>"
        )

    sections: List[str] = []

    if trend_rows:
        t_rows = []
        for r in trend_rows:
            ok = str(r.get("verdict")) == "PASS"
            pcls = "pill-ok" if ok else "pill-bad"
            tot_r = int(r.get("checks_passed") or 0) + int(r.get("checks_failed") or 0)
            t_rows.append(
                f"<tr><td><code>{_h(r.get('wave'))}</code></td>"
                f"<td><span class=\"pill {pcls}\">{_h(r.get('verdict'))}</span></td>"
                f"<td>{_h(r.get('checks_passed'))}/{tot_r}</td>"
                f"<td>{_h(r.get('cap_override_count'))}</td>"
                f"<td>{_h(r.get('ims_patch_count'))}</td>"
                f"<td>{_h(r.get('rtp_aliased'))}</td>"
                f"<td>{_h(r.get('crash_count'))}</td>"
                f"<td>{_h(r.get('zero_pii_ok'))}</td></tr>"
            )
        sections.append(
            "<section class=\"card\"><h2>Multi-Wave Evolution Table</h2><div class=\"tbl-wrap\"><table>"
            "<thead><tr><th>Wave</th><th>Verdict</th><th>Checks</th><th>Caps</th>"
            "<th>IMS</th><th>RTP Alias</th><th>Crashes</th><th>Zero-PII</th></tr></thead>"
            "<tbody>" + "\n".join(t_rows) + "</tbody></table></div></section>"
        )

    if deltas:
        rows = [
            f"<tr><td><code>{_h(d.get('metric'))}</code></td><td>{_h(d.get('base'))}</td>"
            f"<td>{_h(d.get('cand'))}</td><td><code>{int(d.get('delta') or 0):+d}</code></td></tr>"
            for d in deltas
        ]
        sections.append(
            "<section class=\"card\"><h2>Cross-Wave Metric Deltas</h2><div class=\"tbl-wrap\"><table>"
            "<thead><tr><th>Metric</th><th>Baseline</th><th>Candidate</th><th>Delta</th></tr></thead>"
            "<tbody>" + "\n".join(rows) + "</tbody></table></div></section>"
        )

    checks = res.get("checks")
    if isinstance(checks, list) and checks:
        rows = []
        for c in checks:
            ok = bool(c.get("pass"))
            pcls = "pill-ok" if ok else "pill-bad"
            rows.append(
                f"<tr><td><code>{_h(c.get('name', '-'))}</code></td>"
                f"<td><span class=\"pill {pcls}\">{'PASS' if ok else 'FAIL'}</span></td>"
                f"<td><code>{_h(c.get('detail', ''))}</code></td></tr>"
            )
        sections.append(
            "<section class=\"card\"><h2>Invariant Checks</h2><div class=\"tbl-wrap\"><table>"
            "<thead><tr><th>Check</th><th>Result</th><th>Detail</th></tr></thead>"
            "<tbody>" + "\n".join(rows) + "</tbody></table></div></section>"
        )

    profiles = res.get("profiles") or res.get("scenarios")
    if isinstance(profiles, dict) and profiles:
        rows = []
        for pname, pinfo in profiles.items():
            ok = str(pinfo.get("verdict")) == "PASS"
            pcls = "pill-ok" if ok else "pill-bad"
            rows.append(
                f"<tr><td><code>{_h(pname)}</code></td>"
                f"<td><span class=\"pill {pcls}\">{_h(pinfo.get('verdict'))}</span></td>"
                f"<td>{_h(pinfo.get('checks_passed', 0))}</td>"
                f"<td>{_h(pinfo.get('checks_failed', 0))}</td></tr>"
            )
        sections.append(
            "<section class=\"card\"><h2>Offline Suite Scenarios</h2><div class=\"tbl-wrap\"><table>"
            "<thead><tr><th>Scenario</th><th>Verdict</th><th>Passed</th><th>Failed</th></tr></thead>"
            "<tbody>" + "\n".join(rows) + "</tbody></table></div></section>"
        )

    neg = res.get("negative_guards")
    if isinstance(neg, dict) and neg:
        rows = []
        for fname, outcome in neg.items():
            ok = str(outcome) == "CAUGHT"
            pcls = "pill-ok" if ok else "pill-bad"
            rows.append(
                f"<tr><td><code>{_h(fname)}</code></td>"
                f"<td><span class=\"pill {pcls}\">{_h(outcome)}</span></td></tr>"
            )
        sections.append(
            "<section class=\"card\"><h2>Negative Tamper &amp; Fault Guards</h2><div class=\"tbl-wrap\"><table>"
            "<thead><tr><th>Fault Scenario</th><th>Outcome</th></tr></thead>"
            "<tbody>" + "\n".join(rows) + "</tbody></table></div></section>"
        )

    if timeline:
        rows = []
        for t in timeline:
            ok = str(t.get("verdict")) == "PASS"
            pcls = "pill-ok" if ok else "pill-bad"
            rows.append(
                f"<tr><td>{_h(t.get('index'))}</td><td><code>{_h(t.get('label'))}</code></td>"
                f"<td><span class=\"pill {pcls}\">{_h(t.get('verdict'))}</span></td>"
                f"<td>{_h(t.get('pid'))}</td><td>{_h(t.get('commcenter_init_count'))}</td>"
                f"<td>{_h(t.get('ims_patch_count'))}</td><td>{_h(t.get('rtp_aliased'))}</td>"
                f"<td>{_h(t.get('crash_count'))}</td><td>{_h(t.get('warning_count'))}</td></tr>"
            )
        sections.append(
            "<section class=\"card\"><h2>Per-Sample Stability Table</h2><div class=\"tbl-wrap\"><table>"
            "<thead><tr><th>#</th><th>Label</th><th>Verdict</th><th>PID</th><th>Init</th>"
            "<th>IMS Patches</th><th>RTP Alias</th><th>Crashes</th><th>Warnings</th></tr></thead>"
            "<tbody>" + "\n".join(rows) + "</tbody></table></div></section>"
        )

    failures = res.get("failures") or []
    if failures:
        fail_items = "\n".join(f"<li><code>{_h(f)}</code></li>" for f in failures)
        sections.append(f"<section class=\"card\"><h2>Failures / Regressions</h2><ul>{fail_items}</ul></section>")

    css = (
        "body{margin:0;padding:24px;background:#0b1120;color:#e2e8f0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;line-height:1.45;}"
        ".wrap{max-width:1120px;margin:0 auto;}header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;margin-bottom:18px;}"
        "h1{margin:0;font-size:1.45rem;color:#f8fafc;}h2{margin:0 0 10px 0;font-size:1.0rem;color:#38bdf8;}"
        ".badge-pass{background:#14532d;color:#86efac;border:1px solid #22c55e;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.82rem;}"
        ".badge-fail{background:#7f1d1d;color:#fecaca;border:1px solid #ef4444;padding:6px 14px;border-radius:999px;font-weight:700;font-size:0.82rem;}"
        ".kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-bottom:16px;}"
        ".kpi{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:12px;}.kpi-lbl{font-size:0.74rem;color:#94a3b8;text-transform:uppercase;}"
        ".kpi-val{font-size:1.25rem;font-weight:700;margin-top:4px;color:#f8fafc;}.kpi-sub{font-size:0.78rem;color:#94a3b8;margin-top:2px;}"
        ".kpi-ok .kpi-val{color:#4ade80;}.kpi-bad .kpi-val{color:#f87171;}"
        ".card{background:#1e293b;border:1px solid #334155;border-radius:10px;padding:16px;margin-bottom:14px;}"
        ".tbl-wrap{overflow-x:auto;}table{width:100%;border-collapse:collapse;font-size:0.84rem;}"
        "th,td{text-align:left;padding:7px 9px;border-bottom:1px solid #334155;vertical-align:top;}th{color:#94a3b8;background:#162033;}"
        "code{background:#0f172a;padding:1px 5px;border-radius:4px;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:0.82em;color:#cbd5e1;word-break:break-word;}"
        ".pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:0.74rem;font-weight:700;}"
        ".pill-ok{background:#14532d;color:#86efac;}.pill-bad{background:#7f1d1d;color:#fecaca;}"
        "footer{color:#64748b;font-size:0.78rem;text-align:center;margin-top:18px;}"
    )

    chk_cls = "kpi-ok" if cf == 0 and verdict == "PASS" else "kpi-bad"
    saf_ok = ro_ok and pii_ok
    saf_cls = "kpi-ok" if saf_ok else "kpi-bad"

    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\"/>\n"
        f"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/>\n<title>{_h(title)}</title>\n"
        f"<style>{css}</style>\n</head>\n<body><div class=\"wrap\">\n"
        f"<header><div><h1>{_h(title)}</h1>"
        f"<div class=\"kpi-sub\">Schema: <code>{_h(schema)}</code> | Zero-CDN Self-Contained Offline Report</div></div>"
        f"<div class=\"{badge_cls}\">{_h(badge_txt)}</div></header>\n"
        "<div class=\"kpis\">"
        f"<div class=\"kpi {chk_cls}\"><div class=\"kpi-lbl\">Checks Passing</div><div class=\"kpi-val\">{cp} / {cp + cf}</div><div class=\"kpi-sub\">{cf} failed</div></div>"
        f"<div class=\"kpi {saf_cls}\"><div class=\"kpi-lbl\">Safety &amp; Zero-PII</div><div class=\"kpi-val\">{'INTACT' if saf_ok else 'BREACH'}</div><div class=\"kpi-sub\">RO={ro_ok} · Zero-PII={pii_ok} · LUN5=False</div></div>"
        + extra_kpi
        + "</div>\n"
        + f"<section class=\"card\"><h2>Visual Telemetry</h2>{svg_block}</section>\n"
        + "\n".join(sections)
        + "\n<footer>Generated offline by scripts/userland/verify_bb_userland_live.py (zero CDN, zero JS).</footer>\n"
        + "</div></body>\n</html>\n"
    )


def _write_lf(path: pathlib.Path, content: str) -> None:
    """Write UTF-8 file with guaranteed pure LF (`\\n`, CR=0) on all platforms."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as f:
        f.write(content.replace("\r\n", "\n").replace("\r", "\n"))


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_safe_bundle_relpath(bundle_dir: pathlib.Path, rel: str) -> Tuple[bool, Optional[pathlib.Path], str]:
    """Reject path traversal (`..`), absolute/drive paths, backslashes, and symlink escapes."""
    if not rel or "\x00" in rel or "\\" in rel or rel.startswith("/"):
        return False, None, f"UNSAFE_PATH:{rel[:60]}"
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts) or ":" in parts[0]:
        return False, None, f"TRAVERSAL_OR_DRIVE:{rel[:60]}"
    base_res = bundle_dir.resolve()
    cand = bundle_dir.joinpath(*parts)
    if cand.is_symlink():
        return False, None, f"SYMLINK_FORBIDDEN:{rel}"
    try:
        cand_res = cand.resolve(strict=False)
        cand_res.relative_to(base_res)
    except Exception:
        return False, None, f"OUTSIDE_BUNDLE:{rel[:60]}"
    return True, cand, ""


def export_bb_userland_bundle(
    verdict: Dict[str, Any],
    bundle_dir: pathlib.Path,
    *,
    title: str = "NX789J Baseband Userland Diagnostic Report",
) -> Dict[str, Any]:
    """Export tamper-evident pure-LF zero-CDN archive bundle (`bundle_manifest.json` + GNU `SHA256SUMS.txt`)."""
    bundle_dir.mkdir(parents=True, exist_ok=True)
    schema = str(verdict.get("schema") or VERIFY_SCHEMA)
    if schema == DIFF_SCHEMA:
        primary_name = "bb_userland_diff.json"
    elif schema == TREND_SCHEMA:
        primary_name = "bb_userland_trend.json"
    elif schema == SERIAL_SCHEMA:
        primary_name = "bb_userland_serial.json"
    elif schema == SERIES_SCHEMA:
        primary_name = "bb_userland_series.json"
    else:
        primary_name = "bb_userland_verdict.json"

    _write_lf(bundle_dir / primary_name, json.dumps(verdict, indent=2, ensure_ascii=False) + "\n")
    _write_lf(bundle_dir / "bb_userland_report.html", render_html_report(verdict, title=title))
    _write_lf(bundle_dir / "bb_userland_report.md", render_md_report(verdict, title=title))
    trend_csv_path = bundle_dir / "bb_userland_trend.csv"
    if schema == TREND_SCHEMA:
        _write_lf(trend_csv_path, render_trend_csv(verdict))
    elif trend_csv_path.is_file() and not trend_csv_path.is_symlink():
        trend_csv_path.unlink()

    artifacts: List[Dict[str, Any]] = []
    for fp in sorted(bundle_dir.rglob("*")):
        if not fp.is_file() or fp.is_symlink() or fp.name in ("bundle_manifest.json", "SHA256SUMS.txt"):
            continue
        raw = fp.read_bytes()
        rel = fp.relative_to(bundle_dir).as_posix()
        artifacts.append({"path": rel, "bytes": len(raw), "sha256": _sha256_bytes(raw)})

    overall_pass = str(verdict.get("verdict") or "") == "PASS"
    zero_pii = bool(verdict.get("zero_pii_ok", True))
    ro_ok = bool(verdict.get("readonly", True))
    lun5_ok = verdict.get("lun5_touched", False) is False
    safety_ok = ro_ok and zero_pii and lun5_ok

    manifest: Dict[str, Any] = {
        "schema": BUNDLE_SCHEMA,
        "readonly": True,
        "zero_pii_ok": zero_pii,
        "lun5_touched": False,
        "verdict": "PASS" if overall_pass else "FAIL",
        "overall_pass": overall_pass,
        "safety_invariants_ok": safety_ok,
        "primary_schema": schema,
        "primary_artifact": primary_name,
        "diff_schema": DIFF_SCHEMA,
        "artifact_count": len(artifacts) + 1,
        "artifacts": artifacts,
    }
    man_txt = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    _write_lf(bundle_dir / "bundle_manifest.json", man_txt)
    man_sha = _sha256_bytes((bundle_dir / "bundle_manifest.json").read_bytes())

    sum_entries = sorted(
        [(a["path"], a["sha256"]) for a in artifacts] + [("bundle_manifest.json", man_sha)],
        key=lambda x: x[0],
    )
    sums_txt = "".join(f"{h}  {p}\n" for p, h in sum_entries)
    _write_lf(bundle_dir / "SHA256SUMS.txt", sums_txt)
    return manifest


def verify_bb_userland_bundle(
    bundle_dir: pathlib.Path,
    *,
    require_pass: bool = False,
) -> Dict[str, Any]:
    """Strictly read-only 7-gate tamper-evident archive auditor (`nx789j.bb_userland.bundle_verify.v1`)."""
    checks: List[Dict[str, Any]] = []
    failures: List[str] = []

    def _chk(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "pass": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    dir_ok = bundle_dir.is_dir() and not bundle_dir.is_symlink()
    man_path = bundle_dir / "bundle_manifest.json"
    sums_path = bundle_dir / "SHA256SUMS.txt"

    # Gate 1: Directory, core manifest & structure
    man: Dict[str, Any] = {}
    man_ok = False
    prim_ok = False
    if dir_ok and man_path.is_file() and not man_path.is_symlink() and sums_path.is_file() and not sums_path.is_symlink():
        try:
            loaded = json.loads(man_path.read_text(encoding="utf-8"))
            if (
                isinstance(loaded, dict)
                and loaded.get("schema") == BUNDLE_SCHEMA
                and loaded.get("readonly") is True
                and loaded.get("lun5_touched") is False
                and isinstance(loaded.get("artifacts"), list)
                and len(loaded["artifacts"]) >= 1
            ):
                man = loaded
                man_ok = True
                prim_rel = str(man.get("primary_artifact") or "")
                s_ok, prim_fp, _ = _is_safe_bundle_relpath(bundle_dir, prim_rel)
                prim_ok = bool(s_ok and prim_fp is not None and prim_fp.is_file())
        except Exception:
            man_ok = False
    _chk(
        "bundle_manifest_and_core_valid",
        dir_ok and man_ok and prim_ok,
        f"dir={dir_ok} manifest_ok={man_ok} primary_ok={prim_ok} schema={man.get('schema')}",
    )

    # Gate 2: GNU SHA256SUMS.txt cryptographic hashes, manifest parity & path-traversal guard
    sum_errs: List[str] = []
    tracked_paths: set[str] = set()
    if dir_ok and sums_path.is_file() and not sums_path.is_symlink():
        sum_lines = [ln for ln in sums_path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        if not sum_lines:
            sum_errs.append("EMPTY_SHA256SUMS")
        for ln in sum_lines:
            parts = ln.split("  ", 1)
            if len(parts) != 2:
                sum_errs.append(f"MALFORMED_LINE:{ln[:48]}")
                continue
            exp_hex, rel_p = parts[0].strip().lower(), parts[1].strip()
            if not re.fullmatch(r"[0-9a-f]{64}", exp_hex):
                sum_errs.append(f"BAD_SHA256_HEX:{rel_p[:40]}")
                continue
            safe_ok, fp, why = _is_safe_bundle_relpath(bundle_dir, rel_p)
            if not safe_ok or fp is None:
                sum_errs.append(why)
                continue
            if rel_p in tracked_paths:
                sum_errs.append(f"DUPLICATE_ENTRY:{rel_p}")
                continue
            tracked_paths.add(rel_p)
            if not fp.is_file():
                sum_errs.append(f"MISSING_FILE:{rel_p}")
                continue
            if _sha256_bytes(fp.read_bytes()) != exp_hex:
                sum_errs.append(f"SHA256_MISMATCH:{rel_p}")
        if "bundle_manifest.json" not in tracked_paths:
            sum_errs.append("UNTRACKED_MANIFEST")
    else:
        sum_errs.append("MISSING_SHA256SUMS_TXT")

    if man_ok and dir_ok:
        for art in man.get("artifacts", []):
            if not isinstance(art, dict):
                sum_errs.append("BAD_ARTIFACT_ENTRY")
                continue
            rel = str(art.get("path") or "")
            safe_ok, fp, why = _is_safe_bundle_relpath(bundle_dir, rel)
            if not safe_ok or fp is None:
                sum_errs.append(f"MANIFEST_{why}")
                continue
            if rel not in tracked_paths:
                sum_errs.append(f"MANIFEST_NOT_IN_SUMS:{rel}")
                continue
            if not fp.is_file():
                sum_errs.append(f"MANIFEST_MISSING:{rel}")
                continue
            raw = fp.read_bytes()
            if len(raw) != int(art.get("bytes") or -1) or _sha256_bytes(raw) != str(art.get("sha256") or "").lower():
                sum_errs.append(f"MANIFEST_MISMATCH:{rel}")
    _chk(
        "bundle_sha256sums_and_path_safety",
        len(sum_errs) == 0,
        f"verified={len(tracked_paths)} errs={sum_errs[:5]}",
    )

    # Gate 3: Zero untracked rogue files or symlinks inside bundle_dir
    untracked: List[str] = []
    if dir_ok and sums_path.is_file():
        for fp in sorted(bundle_dir.rglob("*")):
            if fp.is_symlink():
                untracked.append(f"SYMLINK:{fp.relative_to(bundle_dir).as_posix()}")
                continue
            if not fp.is_file() or fp.name == "SHA256SUMS.txt":
                continue
            rel = fp.relative_to(bundle_dir).as_posix()
            if rel not in tracked_paths:
                untracked.append(rel)
    _chk(
        "bundle_zero_untracked_files",
        dir_ok and sums_path.is_file() and len(untracked) == 0,
        f"tracked={len(tracked_paths)} untracked={untracked[:5]}",
    )

    # Gate 4: Pure LF (CR=0) across all text artifacts
    text_exts = {".json", ".html", ".md", ".txt", ".csv", ".log"}
    cr_files: List[str] = []
    if dir_ok:
        for fp in sorted(bundle_dir.rglob("*")):
            if fp.is_file() and not fp.is_symlink() and fp.suffix.lower() in text_exts:
                if b"\r" in fp.read_bytes():
                    cr_files.append(fp.relative_to(bundle_dir).as_posix())
    _chk(
        "bundle_pure_lf_clean",
        dir_ok and len(cr_files) == 0,
        f"cr_files={cr_files[:5]}",
    )

    # Gate 5: Zero-CDN & zero-<script> HTML5 + inline SVG audit
    html_issues: List[str] = []
    html_checked = 0
    if dir_ok:
        for fp in sorted(bundle_dir.rglob("*.html")):
            if not fp.is_file() or fp.is_symlink():
                continue
            html_checked += 1
            rel = fp.relative_to(bundle_dir).as_posix()
            txt = fp.read_text(encoding="utf-8", errors="replace")
            low = txt.lower()
            if not txt.startswith("<!DOCTYPE html>"):
                html_issues.append(f"{rel}:missing_doctype")
            if "<svg " not in txt or "</svg>" not in txt:
                html_issues.append(f"{rel}:missing_svg")
            if "http://" in low or "https://" in low:
                html_issues.append(f"{rel}:external_url")
            if "<script" in low:
                html_issues.append(f"{rel}:script_tag")
    _chk(
        "bundle_html_zero_cdn_and_xss_safe",
        html_checked >= 1 and len(html_issues) == 0,
        f"html_checked={html_checked} issues={html_issues[:5]}",
    )

    # Gate 6: Zero-PII hygiene across ALL text artifacts
    pii_issues: List[str] = []
    if dir_ok:
        for fp in sorted(bundle_dir.rglob("*")):
            if fp.is_file() and not fp.is_symlink() and fp.suffix.lower() in text_exts:
                hits = scan_zero_pii(fp.read_text(encoding="utf-8", errors="replace"))
                if hits:
                    pii_issues.append(f"{fp.relative_to(bundle_dir).as_posix()}:{hits}")
    zero_pii_ok = len(pii_issues) == 0
    _chk(
        "bundle_zero_pii_hygiene",
        dir_ok and zero_pii_ok,
        f"pii_issues={pii_issues[:5]}",
    )

    # Gate 7: JSON contracts parseable, readonly/zero-LUN5/zero-PII & optional --require-pass gate
    json_issues: List[str] = []
    json_checked = 0
    if dir_ok:
        for fp in sorted(bundle_dir.rglob("*.json")):
            if not fp.is_file() or fp.is_symlink():
                continue
            json_checked += 1
            rel = fp.relative_to(bundle_dir).as_posix()
            try:
                doc = json.loads(fp.read_text(encoding="utf-8"))
            except Exception as exc:
                json_issues.append(f"{rel}:invalid_json({exc})")
                continue
            if not isinstance(doc, dict):
                json_issues.append(f"{rel}:not_dict")
                continue
            if doc.get("readonly") is not True:
                json_issues.append(f"{rel}:not_readonly")
            if doc.get("lun5_touched", False) is not False:
                json_issues.append(f"{rel}:lun5_touched")
            if doc.get("zero_pii_ok", True) is not True:
                json_issues.append(f"{rel}:zero_pii_false")
            sch = str(doc.get("schema") or "")
            if sch == DIFF_SCHEMA and ("verdict" not in doc or "checks_failed" not in doc or "regression" not in doc):
                json_issues.append(f"{rel}:bad_diff_contract")
            if sch == TREND_SCHEMA and ("verdict" not in doc or "wave_count" not in doc or "regression" not in doc or not isinstance(doc.get("rows"), list)):
                json_issues.append(f"{rel}:bad_trend_contract")
    if man_ok and man.get("primary_schema") == TREND_SCHEMA:
        tcsv = bundle_dir / "bb_userland_trend.csv"
        if "bb_userland_trend.csv" not in tracked_paths or not tcsv.is_file():
            json_issues.append("missing_signed_trend_csv")
        else:
            first_csv_ln = tcsv.read_text(encoding="utf-8", errors="replace").splitlines()[:1]
            if not first_csv_ln or first_csv_ln[0] != ",".join(TREND_CSV_COLUMNS):
                json_issues.append("bad_trend_csv_header")
    saf_ok = bool(man.get("safety_invariants_ok", False)) if man_ok else False
    ver_ok = bool(man.get("overall_pass", False)) if man_ok else False
    gate_ok = json_checked >= 2 and len(json_issues) == 0 and saf_ok and (ver_ok if require_pass else True)
    _chk(
        "bundle_json_contracts_and_safety_gate",
        gate_ok,
        f"json_checked={json_checked} safety_ok={saf_ok} overall_pass={ver_ok} require_pass={require_pass} issues={json_issues[:5]}",
    )

    passed = sum(1 for c in checks if c["pass"])
    failed = len(checks) - passed
    overall = failed == 0
    return {
        "schema": BUNDLE_VERIFY_SCHEMA,
        "verdict": "PASS" if overall else "FAIL",
        "overall_pass": overall,
        "readonly": True,
        "zero_pii_ok": zero_pii_ok and saf_ok,
        "lun5_touched": False,
        "mode": "verify-bundle",
        "bundle_dir": str(bundle_dir),
        "artifact_count": int(man.get("artifact_count") or 0) if man_ok else 0,
        "checks_passed": passed,
        "checks_failed": failed,
        "failures": failures,
        "checks": checks,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Zero-write read-only NX789J baseband userland verifier (verify/series/serial/diff/trend v1)"
    )
    ap.add_argument(
        "--offline-fixture",
        choices=ALL_FIXTURES,
        metavar="FIXTURE",
        help="all, series-all, serial-all, diff-all; bundle-all, trend-all",
    )
    ap.add_argument("--stdin", action="store_true", help="Read combined telemetry stream from stdin")
    ap.add_argument("--bundle-file", type=pathlib.Path, help="Read combined telemetry stream from file")
    ap.add_argument("--log-file", type=pathlib.Path, help="Captured `/tmp/hakios_bb26.log` file")
    ap.add_argument("--ps-file", type=pathlib.Path, help="Captured `ps aux` output file")
    ap.add_argument("--crash-file", type=pathlib.Path, help="Captured CrashReporter listing file")
    ap.add_argument("--bootargs-file", type=pathlib.Path, help="Captured `sysctl -n kern.bootargs` file")
    ap.add_argument("--serial-log", type=pathlib.Path, help="Replay audit a captured COM6 boot/serial log file")
    ap.add_argument("--series", type=pathlib.Path, help="Read multi-sample series file (JSON/NDJSON/delimited)")
    ap.add_argument("--series-stdin", action="store_true", help="Read multi-sample series stream from stdin")
    ap.add_argument("--series-mode", choices=VALID_SERIES_MODES, default="auto", help="Expected series soak mode")
    ap.add_argument(
        "--compare",
        nargs=2,
        metavar=("BASE_JSON", "CAND_JSON"),
        type=pathlib.Path,
        help="Cross-wave regression diff (nx789j.bb_userland.diff.v1, rc=2 on regression)",
    )
    ap.add_argument(
        "--trend",
        nargs="+",
        metavar="WAVE_JSON",
        type=pathlib.Path,
        help="Multi-wave chronological trend (>=2 verdict JSONs, rc=2 on regression)",
    )
    ap.add_argument(
        "--trend-dir",
        metavar="DIR",
        type=pathlib.Path,
        help="Auto-discover wave verdicts/bundles in DIR in natural order (rc=2 on regression)",
    )
    ap.add_argument("--com7", help="Run strictly read-only live check via hot.py on COM port (e.g. COM7)")
    ap.add_argument("--com7-series", type=int, metavar="N", help="Capture N (2..60) sequential read-only COM7 samples")
    ap.add_argument("--com7-retries", type=int, default=1, metavar="R", help="Read-only transient COM7 retries (1..5, default: 1)")
    ap.add_argument("--interval-ms", type=int, default=500, help="Delay ms between --com7-series samples (default: 500)")
    ap.add_argument("--hot-py", help="Path to hot.py for --com7 / --com7-series mode")
    ap.add_argument("--timeout", type=int, default=15, help="Per-command timeout seconds in --com7 mode (default: 15)")
    ap.add_argument("--expect-profile", choices=VALID_PROFILES, default="any", help="Expected baseband userland profile")
    ap.add_argument("--no-require-ps", action="store_true", help="Do not fail if ps output is omitted")
    ap.add_argument("--json-out", type=pathlib.Path, help="Write JSON verdict to file")
    ap.add_argument("--report-html", type=pathlib.Path, help="Write zero-CDN offline HTML5 + SVG report to file")
    ap.add_argument("--report-md", type=pathlib.Path, help="Write Markdown morning diagnostic report to file")
    ap.add_argument(
        "--report-csv",
        "--csv-out",
        dest="report_csv",
        type=pathlib.Path,
        help="Write pure-LF RFC-4180 CSV ledger for --trend / --trend-dir / trend-all",
    )
    ap.add_argument(
        "--export-bundle",
        type=pathlib.Path,
        metavar="DIR",
        help="Export signed pure-LF zero-CDN archive bundle (bundle_manifest.json + SHA256SUMS.txt)",
    )
    ap.add_argument(
        "--verify-bundle",
        type=pathlib.Path,
        metavar="DIR",
        help="Read-only 7-gate tamper-evident audit of an exported archive bundle (rc=2 on tamper)",
    )
    ap.add_argument(
        "--require-pass",
        action="store_true",
        help="With --verify-bundle, also require bundle overall_pass == true",
    )
    ap.add_argument(
        "--verify-signed-inputs",
        action="store_true",
        help="Verify 7-gate integrity of signed inputs in --trend/--trend-dir/--export-bundle (rc=2 on tamper)",
    )
    args = ap.parse_args(argv)

    if args.com7_series is not None and not args.com7:
        ap.error("--com7-series requires --com7 PORT")
    if args.verify_bundle and args.export_bundle:
        ap.error("--verify-bundle cannot be combined with --export-bundle")
    if args.trend and (args.com7 or args.com7_series is not None):
        ap.error("--trend cannot be combined with --com7 or --com7-series")
    if args.trend_dir and (args.com7 or args.com7_series is not None or args.trend):
        ap.error("--trend-dir cannot be combined with --com7, --com7-series, or --trend")
    if args.trend is not None and len(args.trend) < 2:
        ap.error("--trend requires at least 2 verdict JSON files")

    if args.verify_bundle:
        res = verify_bb_userland_bundle(args.verify_bundle, require_pass=args.require_pass)
    elif args.offline_fixture:
        res = run_offline_suite(args.offline_fixture)
    elif args.trend_dir:
        try:
            td_entries = load_trend_dir_entries(args.trend_dir, verify_bundles=True)
        except ValueError as exc:
            ap.error(str(exc))
        res = compute_bb_userland_trend(td_entries)
        if args.verify_signed_inputs:
            res["signed_inputs_verified"] = True
            res["input_integrity_errors"] = []
    elif args.trend:
        trend_entries: List[Tuple[str, Dict[str, Any]]] = []
        signed_seen = 0
        for wp in args.trend:
            try:
                lbl, obj, is_s = load_trend_input_path(wp, verify_signed_inputs=args.verify_signed_inputs)
            except ValueError as exc:
                ap.error(str(exc))
            if is_s:
                signed_seen += 1
            trend_entries.append((lbl, obj))
        res = compute_bb_userland_trend(trend_entries)
        if args.verify_signed_inputs:
            res["signed_inputs_verified"] = signed_seen
            res["input_integrity_errors"] = []
    elif args.compare:
        base_p, cand_p = args.compare
        base_obj = json.loads(base_p.read_text(encoding="utf-8"))
        cand_obj = json.loads(cand_p.read_text(encoding="utf-8"))
        res = compare_bb_userland_verdicts(base_obj, cand_obj, base_label=base_p.name, cand_label=cand_p.name)
    elif args.serial_log:
        raw_ser = args.serial_log.read_text(encoding="utf-8", errors="replace")
        res = verify_bb_userland_serial_log(raw_ser, mode="serial-log")
    elif args.com7 and args.com7_series is not None:
        res = run_com7_series(
            port=args.com7,
            hot_py_arg=args.hot_py,
            count=args.com7_series,
            interval_ms=args.interval_ms,
            series_mode=args.series_mode,
            timeout_s=args.timeout,
            retries=args.com7_retries,
        )
    elif args.com7:
        res = run_com7_live(
            args.com7,
            args.hot_py,
            args.expect_profile,
            args.timeout,
            retries=args.com7_retries,
        )
    elif args.series or args.series_stdin:
        raw = sys.stdin.read() if args.series_stdin else args.series.read_text(encoding="utf-8", errors="replace")
        samples = load_series_text(raw)
        res = verify_bb_userland_series(
            samples,
            series_mode=args.series_mode,
            require_ps=not args.no_require_ps,
            source_mode="series-stdin" if args.series_stdin else "series-file",
        )
    elif args.stdin or args.bundle_file:
        raw = sys.stdin.read() if args.stdin else args.bundle_file.read_text(encoding="utf-8", errors="replace")
        sec = split_combined_bundle(raw)
        if args.log_file and args.log_file.exists():
            sec["log"] = args.log_file.read_text(encoding="utf-8", errors="replace")
        if args.ps_file and args.ps_file.exists():
            sec["ps"] = args.ps_file.read_text(encoding="utf-8", errors="replace")
        if args.crash_file and args.crash_file.exists():
            sec["crashes"] = args.crash_file.read_text(encoding="utf-8", errors="replace")
        if args.bootargs_file and args.bootargs_file.exists():
            sec["bootargs"] = args.bootargs_file.read_text(encoding="utf-8", errors="replace")
        res = verify_bb_userland_live(
            log_text=sec["log"],
            ps_text=sec["ps"],
            crash_text=sec["crashes"],
            bootargs_text=sec["bootargs"],
            expect_profile=args.expect_profile,
            require_ps=not args.no_require_ps,
        )
    elif args.log_file:
        log_t = args.log_file.read_text(encoding="utf-8", errors="replace") if args.log_file.exists() else ""
        ps_t = args.ps_file.read_text(encoding="utf-8", errors="replace") if (args.ps_file and args.ps_file.exists()) else ""
        crash_t = args.crash_file.read_text(encoding="utf-8", errors="replace") if (args.crash_file and args.crash_file.exists()) else ""
        ba_t = args.bootargs_file.read_text(encoding="utf-8", errors="replace") if (args.bootargs_file and args.bootargs_file.exists()) else ""
        res = verify_bb_userland_live(
            log_text=log_t,
            ps_text=ps_t,
            crash_text=crash_t,
            bootargs_text=ba_t,
            expect_profile=args.expect_profile,
            require_ps=(not args.no_require_ps) and bool(args.ps_file),
        )
    else:
        ap.error("Specify one of --offline-fixture, --compare, --verify-bundle, --serial-log, --series, --series-stdin, --stdin, --bundle-file, --log-file, or --com7")

    out_txt = json.dumps(res, indent=2, ensure_ascii=False)
    print(out_txt)
    if args.json_out:
        _write_lf(args.json_out, out_txt + "\n")
    if args.report_html:
        _write_lf(args.report_html, render_html_report(res))
    if args.report_md:
        _write_lf(args.report_md, render_md_report(res))
    if args.report_csv:
        if res.get("schema") != TREND_SCHEMA:
            ap.error("--report-csv requires --trend, --trend-dir, or --offline-fixture trend-all")
        _write_lf(args.report_csv, render_trend_csv(res))
    if args.export_bundle:
        export_bb_userland_bundle(res, args.export_bundle)
        if args.verify_signed_inputs:
            self_vb = verify_bb_userland_bundle(args.export_bundle, require_pass=False)
            if self_vb["verdict"] != "PASS":
                ap.error(f"Post-export 7-gate self-verification failed: {self_vb['failures'][:3]}")

    if res.get("schema") in (DIFF_SCHEMA, TREND_SCHEMA) and res.get("regression"):
        return 2
    if res.get("schema") == BUNDLE_VERIFY_SCHEMA and res["verdict"] != "PASS":
        return 2
    return 0 if res["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
