#!/usr/bin/env python3
"""Strictly read-only, zero-write live & CI verification harness for NX789J App Store download & install.

Validates the full v58-wave9 3-gate App Store pipeline (zero device mutation):
  - Gate 1 (userland/inject_store26.m, appstored):
      * Local loopback redwood_anisetted health (127.0.0.1:6969/health -> provisioned/store_provisioned/md_v1/kbsync)
      * AppInstallDownloadTask plaintext IPA fallback armed + 5-stage Path B rewrite OK
        (DownloadDispatch / VolumeStore / Redownload / UpdateProduct / ConfiguratorBuy)
      * Zero unrecovered AMSErrorDomain Code=505 / -42184 FairPlay decrypt aborts
  - Gate 2a (userland/inject_fp26.c Role 5, MIFileManager):
      * Zero HFSX DataProtection NSPOSIXErrorDomain Code=45 (ENOTSUP) install aborts
  - Gate 2b (userland/inject_fp26.c Role 5, installd):
      * Zero MIInstallerErrorDomain Code=120 / Code=174 (FairPlay SINF) / 166 / 233 install aborts
  - Security & Packaging Redlines:
      * Zero raw Cookie / mz_at0 / mz_at_ssl / X-Token / signed accessKey= / AMD / kbsync / private-key leaks
      * /etc/inject.conf (or /redwood/etc/inject.conf) wiring (< 4000 B) for libredwood26_store.dylib & libredwood26_fp.dylib
      * Zero crashes in /private/var/tmp/crash.log for Store/Install daemons
      * Strictly readonly=true, lun5_touched=false, boot_b_intact=true
      * Live --com7 uses real scripts/host/hot.py (`run /var/jb/usr/bin/sh -c`, native `ps`, allowlisted `pull`,
        and zero-binary HotClient read-only loopback tunnel fallback for 127.0.0.1:6969/health; zero iOS python3/nc)

Input modes:
  1. --offline-fixture <all|healthy|stage2-fallback|series-all|serial-all|diff-all|bundle-all|trend-all|negative-all>
  2. --stdin / --input <path>        (structured JSON snapshot or labeled text bundle)
  3. --series-file <path> / --series-stdin  (multi-sample retry/session-leak soak audit)
  4. --serial-log <path> / --serial-stdin  (COM6/console boot + download/install replay audit)
  5. --com7 <COMx> [--com7-series <N> --interval-ms <ms>] [--com7-retries 0..3] [--hot-py <path>] [--timeout-sec <sec>]
  6. --compare <BASE_JSON> <CAND_JSON>     (cross-wave regression diff gate, rc=2 on regression)
  7. --trend <[LABEL=]JSON ...>            (chronological multi-wave Store evolution ledger, rc=2 on regression)
  8. --verify-bundle <DIR> [--require-pass] (strictly read-only 7-check tamper/SHA256/pure-LF/zero-PII bundle audit, rc=2 on fail)

Outputs RFC 8259 JSON with schema "nx789j.store.verify.v1", "nx789j.store.series.v1",
"nx789j.store.serial.v1", "nx789j.store.diff.v1", "nx789j.store.trend.v1", or "nx789j.store.bundle_verify.v1".
Optional --report-html PATH, --report-md PATH, and --export-bundle DIR export self-contained zero-CDN XSS-safe offline reports/bundles.
Exit code: 0 = PASS, 1 = FAIL, 2 = cross-wave regression / bundle tamper / invalid CLI usage.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import importlib.util
import json
import re
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

SCHEMA_VERSION = "nx789j.store.verify.v1"
SERIES_SCHEMA_VERSION = "nx789j.store.series.v1"
SERIAL_SCHEMA_VERSION = "nx789j.store.serial.v1"
DIFF_SCHEMA_VERSION = "nx789j.store.diff.v1"
TREND_SCHEMA_VERSION = "nx789j.store.trend.v1"
BUNDLE_SCHEMA_VERSION = "nx789j.store.bundle.v1"
BUNDLE_VERIFY_SCHEMA_VERSION = "nx789j.store.bundle_verify.v1"

MAX_COM7_RETRIES = 3
MIN_COM7_RETRY_DELAY_MS = 10
MAX_COM7_RETRY_DELAY_MS = 5000

# Matches userland/redwood_anisetted.mm bounded session & MD profile caps
MAX_ANISETTED_MD_CACHE = 16
MAX_ANISETTED_PROV_SESSIONS = 16
MAX_ANISETTED_RSS_GROWTH_KB = 65536
MAX_ANISETTED_RSS_RATIO = 3.0

IOS_SAFE_PATH = "/redwood/bin:/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin:/usr/sbin:/sbin"
IOS_EXPORT_PATH_PREFIX = f"export PATH={IOS_SAFE_PATH}; "

# Strictly read-only COM7 command allowlist (exact single commands, zero pipes/redirections/writes, zero python3/nc/env)
READONLY_COM7_COMMANDS: Tuple[str, ...] = (
    "curl -fsS --max-time 3 http://127.0.0.1:6969/health",
    "cat /private/var/hakios_sapd/anisette_url.txt",
    "cat /private/var/hakios_sapd/storefront.txt",
    "cat /redwood/etc/inject.conf",
    "cat /etc/inject.conf",
    "tail -n 200 /private/var/tmp/crash.log",
    "ls -1 /private/var/containers/Bundle/Application",
    "ps -ax -o pid,comm",
    "tail -n 300 /private/var/anisetted.log",
    "tail -n 300 /private/var/hakios_sapd/anisetted.log",
    "tail -n 300 /private/var/tmp/store_console.log",
    "tail -n 300 /private/var/mobile/Library/Caches/com.apple.appstored/redwood_store.log",
)

# Strictly read-only small config/telemetry files permitted for `hot.py pull` fallback
READONLY_PULL_PATHS: Tuple[str, ...] = (
    "/redwood/etc/inject.conf",
    "/etc/inject.conf",
    "/private/var/hakios_sapd/anisette_url.txt",
    "/private/var/hakios_sapd/storefront.txt",
    "/private/var/tmp/store_console.log",
    "/private/var/mobile/Library/Caches/com.apple.appstored/redwood_store.log",
)

LIVE_PORT_RE = re.compile(
    r"^(?:COM\d{1,3}|/dev/(?:tty(?:USB|ACM|S)\d+|(?:tty|cu)\.[A-Za-z0-9._-]+))$",
    re.IGNORECASE,
)

FORBIDDEN_CMD_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"[;&|`$<>]"),
    re.compile(r"(?:^|\s)sysctl\s+-w\b"),
    re.compile(
        r"\b(kill|killall|launchctl|reboot|halt|shutdown|rm|mv|cp|dd|tee|chmod|chown|mount|"
        r"umount|rwtouch|sqlite3|plutil|defaults|nvram|fastboot|install|apt|dpkg|"
        r"python|python3|nc|netcat|socat)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\b(spmi|0x1ee|s7i|boot_b|vendor_boot_b|lun\s*5|/dev/sdf)\b", re.IGNORECASE),
    re.compile(r"-(?:X\s*POST|X\s*DELETE|X\s*PUT|d|--data|--upload-file)\b", re.IGNORECASE),
    re.compile(r"/(?:erase|shutdown|start|finish)\b", re.IGNORECASE),
)

# Secret / credential / signed-URL leakage detectors (hard zero_pii_ok=False redline)
SECRET_LEAK_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("RAW_STORE_COOKIE_TOKEN", re.compile(r"\bmz_at(?:0|_ssl)-\d+\s*=\s*[^\s;]{8,}", re.IGNORECASE)),
    ("RAW_COOKIE_HEADER", re.compile(r"(?i)\bCookie\s*:\s*[^\r\n]*(?:mz_at|X-Dsid|itspod)[^\r\n]*")),
    ("RAW_XTOKEN_HEADER", re.compile(r"(?i)\bX-Token\s*[:=]\s*[^\s,\r\n]{8,}")),
    ("RAW_GS_TOKEN_HEADER", re.compile(r"(?i)\bX-Apple-GS-Token\s*[:=]\s*[^\s,\r\n]{8,}")),
    ("SIGNED_CDN_ACCESS_KEY", re.compile(r"(?i)\baccessKey=[A-Za-z0-9_%+=-]{12,}")),
    ("RAW_AMD_MD_OTP_HEADER", re.compile(r"(?i)\bX-Apple-(?:A?MD(?:-M)?|I-MD(?:-M)?)\s*[:=]\s*[A-Za-z0-9+/=]{24,}")),
    ("RAW_KBSYNC_BLOB", re.compile(r'(?i)"kbsync"\s*:\s*"[A-Za-z0-9+/=]{40,}"')),
    ("PRIVATE_KEY_PEM", re.compile(r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY")),
)

VALID_REWRITE_SOURCES: Tuple[str, ...] = (
    "DownloadDispatch",
    "VolumeStore",
    "Redownload",
    "UpdateProduct",
    "ConfiguratorBuy",
    "ClonedAppStoreBuy",
)

REWRITE_OK_RE = re.compile(
    r"redwood_store\[appstored\]:\s+plaintext IPA rewrite OK\s+\("
    r"src=(?P<src>[A-Za-z0-9_]+)\s+"
    r"item=(?P<item>\d+)\s+"
    r"bytes=(?P<bytes>\d+)\s+"
    r"disk=(?P<disk>\d+)\s+"
    r"chunks=(?P<chunks>\d+)\s+"
    r"sinf=(?P<sinf>\d+)\)"
)
STAGE_MISS_RE = re.compile(
    r"redwood_store\[appstored\]:\s+DownloadDispatch\s+"
    r"(?P<stage>stage1|stage2(?:\(vol\))?|stage3\(rdl\)|stage4\(upd\)|stage5\(buy\)|stage6\(clone\)|stage6a\(deep\)|stage6b\(native\)|stage6c\(fin\))\s+miss\s+"
    r"item=(?P<item>\d+)(?:\s+pod=(?P<pod>\S+))?\s+"
    r"http=(?P<http>-?\d+)\s+fail=(?P<fail>\S+)"
    r"(?:[^\n]*?\bdp=(?P<dp>\d+))?"
    r"(?:[^\n]*?\bsig=(?P<sig>\S+))?"
    r"(?:[^\n]*?\bxtok=(?P<xtok>\S+))?"
    r"(?:[^\n]*?\bimd=(?P<imd>\d+))?"
    r"(?:[^\n]*?\bgs=(?P<gs>\d+))?"
    r"(?:[^\n]*?\bkeys=(?P<keys>\S+))?"
    r'(?:[^\n]*?\bmsg="(?P<msg>[^"\n]*)")?'
)
PATH_B_CTX_RE = re.compile(
    r"redwood_store\[appstored\]:\s+DownloadDispatch\s+ctx\s+"
    r"item=(?P<item>\d+)\s+pod=(?P<pod>\S+)\s+guid_len=(?P<guid_len>\d+)\s+"
    r"guid_src=(?P<guid_src>\S+)\s+xtok=(?P<xtok>\S+)\s+"
    r"gs=(?P<gs>\d+)\s+amd=(?P<amd>\d+)\s+md=(?P<md>\d+)\s+imd=(?P<imd>\d+)\s+raw_ck=(?P<raw_ck>\d+)"
    r"(?:\s+win_hdrs=(?P<win_hdrs>\S+))?(?:\s+win_body=(?P<win_body>\S+))?"
    r"(?:\s+bag=(?P<bag>\d+))?(?:\s+guid_raw=(?P<guid_raw>\d+))?(?:\s+kb_t=(?P<kb_t>\S+))?"
    r"(?:\s+win_thin=(?P<win_thin>\S+))?(?:\s+win_resp=(?P<win_resp>\S+))?"
)
STAGE1_MISS_RE = re.compile(
    r"redwood_store\[appstored\]:\s+DownloadDispatch stage1 miss\s+"
    r"item=(?P<item>\d+)(?:\s+pod=(?P<pod>\S+))?\s+http=(?P<http>-?\d+)\s+fail=(?P<fail>\S+)[^\n]*?\bdp=(?P<dp>\d+)"
)
STAGE2_MISS_RE = re.compile(
    r"redwood_store\[appstored\]:\s+DownloadDispatch stage2(?:\(vol\))? miss\s+"
    r"item=(?P<item>\d+)(?:\s+pod=(?P<pod>\S+))?\s+http=(?P<http>-?\d+)\s+fail=(?P<fail>\S+)[^\n]*?\bdp=(?P<dp>\d+)"
)
CRASH_LINE_RE = re.compile(
    r"\[redwood26_fp\]\s+crash\s+proc=(?P<proc>\S+)\s+pid=(?P<pid>-?\d+)\s+sig=(?P<sig>\d+)"
)
ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
HOT_EXIT_MARKER_RE = re.compile(r"(?:^|\n)\[exit=-?\d+\]\s*$")

STORE_CRITICAL_DAEMONS = {
    "appstored",
    "installd",
    "installcoordinationd",
    "com.apple.MobileInstallationHelperService",
    "StreamingUnzipService",
    "redwood_anisetted",
    "amsaccountsd",
}

FATAL_STORE_ERR_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("AMS_ERR_505_FAIRPLAY", re.compile(r"AMSErrorDomain[^\n]*Code=505\b|FairPlay[^\n]*-42184")),
    ("MI_HFSX_DP_ENOTSUP", re.compile(r"setDataProtectionClassOfItemAtURL[^\n]*(?:ENOTSUP|Code=45)\b")),
    ("MI_SINF_CODE_120_174", re.compile(r"MIInstallerErrorDomain[^\n]*Code=(?:120|174)\b")),
    ("MI_HFSX_CLONE_166_233", re.compile(r"MIInstallerErrorDomain[^\n]*Code=(?:166|233)\b")),
)


def assert_valid_serial_port(port: str) -> None:
    if not port or not LIVE_PORT_RE.match(port.strip()):
        raise ValueError(f"READONLY_VIOLATION: unsafe serial port identifier: {port!r}")


def assert_readonly_command(cmd: str) -> None:
    """Hard write-refusal guard: only strictly read-only Store telemetry queries may run on COM7."""
    s = cmd.strip()
    if not s:
        raise ValueError("READONLY_VIOLATION: empty command")
    for pat in FORBIDDEN_CMD_PATTERNS:
        if pat.search(s):
            raise ValueError(f"READONLY_VIOLATION: forbidden write/mutation token in {s!r}")
    if s in READONLY_COM7_COMMANDS:
        return
    raise ValueError(f"READONLY_VIOLATION: command not in strict read-only allowlist: {s!r}")


def assert_readonly_pull_path(remote_path: str) -> None:
    """Hard allowlist guard for strictly read-only `hot.py pull` small config/telemetry files."""
    s = (remote_path or "").strip()
    if s in READONLY_PULL_PATHS:
        return
    raise ValueError(f"READONLY_VIOLATION: remote pull path not in strict read-only allowlist: {s!r}")


def _find_hot_py(hot_py: Optional[Path] = None) -> Path:
    """Locate real `scripts/host/hot.py` (preferring scripts/host/hot.py over legacy tools/hot.py)."""
    if hot_py is not None:
        return hot_py
    root = Path(__file__).resolve().parents[2]
    primary = root / "scripts/host/hot.py"
    if primary.is_file():
        return primary
    legacy = root / "tools/hot.py"
    if legacy.is_file():
        return legacy
    return primary


def _strip_hot_exit_marker(text: str) -> str:
    """Sanitize `scripts/host/hot.py run` output (strip NUL, ANSI CSI, CR, and trailing `[exit=N]`)."""
    if not text:
        return ""
    cleaned = text.replace("\x00", "").replace("\r", "")
    cleaned = ANSI_CSI_RE.sub("", cleaned)
    cleaned = HOT_EXIT_MARKER_RE.sub("", cleaned)
    return cleaned.strip("\n")


def _extract_stage_misses(logs: str) -> List[Dict[str, Any]]:
    misses: List[Dict[str, Any]] = []
    for m in STAGE_MISS_RE.finditer(logs):
        d: Dict[str, Any] = {
            "stage": m.group("stage"),
            "item": int(m.group("item")),
            "http": int(m.group("http")),
            "fail": m.group("fail"),
            "dp": int(m.group("dp")) if m.group("dp") is not None else 0,
        }
        if m.group("pod"):
            d["pod"] = m.group("pod")
        if m.group("sig"):
            d["sig"] = m.group("sig")
        if m.group("xtok"):
            d["xtok"] = m.group("xtok")
        if m.group("imd") is not None:
            d["imd"] = int(m.group("imd"))
        if m.group("gs") is not None:
            d["gs"] = int(m.group("gs"))
        if m.group("keys"):
            d["keys"] = m.group("keys")
        if m.group("msg") is not None:
            d["msg"] = m.group("msg")
        misses.append(d)
    return misses


def _extract_path_b_ctx(logs: str) -> Optional[Dict[str, Any]]:
    last: Optional[Dict[str, Any]] = None
    for m in PATH_B_CTX_RE.finditer(logs):
        last = {
            "item": int(m.group("item")),
            "pod": m.group("pod"),
            "guid_len": int(m.group("guid_len")),
            "guid_src": m.group("guid_src"),
            "xtok": m.group("xtok"),
            "gs": int(m.group("gs")),
            "amd": int(m.group("amd")),
            "md": int(m.group("md")),
            "imd": int(m.group("imd")),
            "raw_ck": int(m.group("raw_ck")),
            "win_hdrs": m.group("win_hdrs") or "none",
            "win_body": m.group("win_body") or "none",
        }
        if m.group("bag") is not None:
            last["bag"] = int(m.group("bag"))
        if m.group("guid_raw") is not None:
            last["guid_raw"] = int(m.group("guid_raw"))
        if m.group("kb_t"):
            last["kb_t"] = m.group("kb_t")
        if m.group("win_thin"):
            last["win_thin"] = m.group("win_thin")
        if m.group("win_resp"):
            last["win_resp"] = m.group("win_resp")
    return last


def scan_secret_leaks(text: str) -> List[str]:
    """Return list of secret/credential/signed-URL leak codes found in telemetry/log text."""
    hits: List[str] = []
    if not text:
        return hits
    for code, pat in SECRET_LEAK_PATTERNS:
        if pat.search(text):
            hits.append(code)
    return hits


def is_loopback_url(url: str) -> bool:
    s = (url or "").strip().lower()
    return s.startswith("http://127.0.0.1:") or s.startswith("http://localhost:")


def _make_check(name: str, ok: bool, detail: str) -> Dict[str, Any]:
    return {"name": name, "pass": bool(ok), "detail": detail}


def parse_text_bundle(text: str) -> Dict[str, Any]:
    """Parse either a JSON snapshot or a labeled/raw text bundle into structured Store snapshot fields."""
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass

    sections: Dict[str, List[str]] = {"logs": []}
    cur = "logs"
    sec_map = {
        "ANISETTED_HEALTH": "anisetted_health_raw",
        "ANISETTE_URL": "anisette_url",
        "STOREFRONT": "storefront",
        "INJECT_CONF": "inject_conf",
        "CRASH_LOG": "crash_log",
        "CONTAINERS": "containers",
        "PS": "ps",
        "LOGS": "logs",
        "STORE_LOGS": "logs",
    }
    for ln in text.splitlines():
        m = re.match(r"^===\s*([A-Z0-9_]+)\s*===$", ln.strip())
        if m and m.group(1) in sec_map:
            cur = sec_map[m.group(1)]
            sections.setdefault(cur, [])
            continue
        sections.setdefault(cur, []).append(ln)

    snap: Dict[str, Any] = {
        "logs": "\n".join(sections.get("logs", [])),
        "anisette_url": "\n".join(sections.get("anisette_url", [])).strip(),
        "storefront": "\n".join(sections.get("storefront", [])).strip(),
        "inject_conf": "\n".join(sections.get("inject_conf", [])).strip(),
        "crash_log": "\n".join(sections.get("crash_log", [])).strip(),
        "containers": [x.strip() for x in sections.get("containers", []) if x.strip()],
        "ps": "\n".join(sections.get("ps", [])).strip(),
    }
    raw_h = "\n".join(sections.get("anisetted_health_raw", [])).strip()
    if raw_h:
        try:
            snap["anisetted_health"] = json.loads(raw_h)
        except json.JSONDecodeError:
            snap["anisetted_health"] = {"raw_error": raw_h[:120]}
    return snap


def verify_store_snapshot(
    snap: Dict[str, Any],
    mode: str = "snapshot",
    strict_app: Optional[str] = None,
) -> Dict[str, Any]:
    """Evaluate a complete App Store download & install telemetry snapshot (strictly read-only)."""
    checks: List[Dict[str, Any]] = []
    failures: List[str] = []
    warnings: List[str] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append(_make_check(name, ok, detail))
        if not ok:
            failures.append(f"{name}: {detail}")

    # 1. Secret / PII / signed-URL leakage scan across ALL captured fields
    all_text_parts: List[str] = []
    for k in ("logs", "crash_log", "inject_conf", "anisette_url", "storefront", "ps"):
        v = snap.get(k)
        if isinstance(v, str) and v:
            all_text_parts.append(v)
    if isinstance(snap.get("anisetted_health"), dict):
        all_text_parts.append(json.dumps(snap["anisetted_health"], ensure_ascii=False))
    combined_text = "\n".join(all_text_parts)
    leaks = scan_secret_leaks(combined_text)
    zero_pii_ok = len(leaks) == 0
    add(
        "zero_secret_and_pii_leak",
        zero_pii_ok,
        "0 secret/cookie/token/signed-URL leaks" if zero_pii_ok else f"SECRET_LEAK_DETECTED: {leaks}",
    )

    # 2. Local loopback redwood_anisetted health & loopback URL policy
    ani_url = str(snap.get("anisette_url") or "").strip()
    url_ok = is_loopback_url(ani_url)
    ani_disp = re.sub(r"(?i)^https?://", "", ani_url)
    add(
        "anisette_loopback_url",
        url_ok,
        f"loopback={ani_disp} (http)" if url_ok else f"expected 127.0.0.1/localhost URL, got {ani_disp!r}",
    )

    health = snap.get("anisetted_health")
    h_ok = (
        isinstance(health, dict)
        and health.get("status") == "ok"
        and health.get("provisioned") is True
        and health.get("store_provisioned") is True
        and health.get("md_v1") is True
        and health.get("kbsync") is True
    )
    h_detail = (
        f"status=ok prov=1 store_prov=1 md_v1=1 kbsync=1 rinfo={health.get('rinfo', '-')}"
        if h_ok
        else f"unhealthy anisetted payload: {health!r}"
    )
    add("anisetted_loopback_health", h_ok, h_detail)

    # 3. etc/inject.conf wiring & 4000 B kernel budget
    ic = str(snap.get("inject_conf") or "").strip()
    ic_len = len(ic.encode("utf-8"))
    store_wired = (
        "/redwood/lib/libredwood26_store.dylib" in ic
        and "appstored" in ic
        and "AppStore" in ic
        and "accountsd" in ic
    )
    fp_wired = (
        "/redwood/lib/libredwood26_fp.dylib" in ic
        and "installd" in ic
        and "com.apple.MobileInstallationHelperService" in ic
        and "installcoordinationd" in ic
    )
    ic_ok = bool(ic) and ic_len < 4000 and store_wired and fp_wired
    add(
        "inject_conf_wiring",
        ic_ok,
        f"len={ic_len}B (<4000B), store_dylib={store_wired}, fp_role5={fp_wired}",
    )

    # 4. Gate 1: appstored Path B armed (boot banner OR runtime Path B / thinning-strip execution proof)
    logs = str(snap.get("logs") or "")
    armed_ok = (
        "AppInstallDownloadTask plaintext IPA fallback armed" in logs
        or "DownloadDispatch ctx " in logs
        or "plaintext IPA rewrite OK (" in logs
        or "AMSPurchaseRequestEncoder stripped thinning headers" in logs
    )
    add(
        "gate1_appstored_path_b_armed",
        armed_ok,
        "AppInstallDownloadTask hook armed/active in appstored" if armed_ok else "missing AppInstallDownloadTask arm log",
    )

    rewrites: List[Dict[str, Any]] = []
    for m in REWRITE_OK_RE.finditer(logs):
        rewrites.append({
            "src": m.group("src"),
            "item": int(m.group("item")),
            "bytes": int(m.group("bytes")),
            "disk": int(m.group("disk")),
            "chunks": int(m.group("chunks")),
            "sinf": int(m.group("sinf")),
        })

    stage_misses = _extract_stage_misses(logs)
    stage1_misses = [m for m in stage_misses if m["stage"] == "stage1"]
    stage2_misses = [m for m in stage_misses if m["stage"].startswith("stage2")]

    valid_rewrites = [
        r for r in rewrites
        if r["src"] in VALID_REWRITE_SOURCES
        and r["item"] > 0
        and r["bytes"] > 0
        and r["disk"] >= r["bytes"]
    ]
    rw_ok = len(valid_rewrites) > 0
    if rw_ok:
        last_rw = valid_rewrites[-1]
        rw_detail = (
            f"count={len(valid_rewrites)} src={last_rw['src']} item={last_rw['item']} "
            f"bytes={last_rw['bytes']} disk={last_rw['disk']} sinf={last_rw['sinf']}"
        )
    else:
        rw_detail = (
            f"no valid plaintext IPA rewrite "
            f"(stage_misses={len(stage_misses)} stage1_miss={len(stage1_misses)} stage2_miss={len(stage2_misses)})"
        )
    add("gate1_plaintext_ipa_rewrite", rw_ok, rw_detail)

    # 5. Gate 2a + 2b: Zero fatal AMS/505, HFSX ENOTSUP=45, SINF 120/174, or clonefile 166/233 errors
    fatal_hits: List[str] = []
    for code, pat in FATAL_STORE_ERR_PATTERNS:
        if pat.search(logs):
            fatal_hits.append(code)
    err_ok = len(fatal_hits) == 0
    add(
        "gates_1_2a_2b_zero_fatal_errors",
        err_ok,
        "0 fatal AMS-505 / HFSX-ENOTSUP / SINF-120/174 / clonefile-166/233 errors"
        if err_ok
        else f"fatal install/download errors observed: {fatal_hits}",
    )

    # 6. StreamingUnzip / installd completion & installed bundle containers
    unzip_ok = (
        "StreamingUnzip" in logs
        or "_beginNonStreamablePassthrough" in logs
        or "installd: installed" in logs
        or "Install complete" in logs
    )
    containers = snap.get("containers")
    cont_list = [str(c) for c in containers] if isinstance(containers, list) else []
    install_ok = unzip_ok or len(cont_list) > 0
    if strict_app:
        strict_hit = (strict_app in logs) or any(strict_app in c for c in cont_list)
        install_ok = install_ok and strict_hit
    add(
        "streaming_unzip_and_install_complete",
        install_ok,
        f"unzip_or_install_log={unzip_ok}, bundles={len(cont_list)}"
        + (f", strict_app={strict_app}" if strict_app else ""),
    )

    # 7. Zero crashes in critical Store / MobileInstallation daemons
    crash_txt = str(snap.get("crash_log") or "")
    crashes: List[str] = []
    for m in CRASH_LINE_RE.finditer(crash_txt):
        if m.group("proc") in STORE_CRITICAL_DAEMONS:
            crashes.append(f"{m.group('proc')}(pid={m.group('pid')},sig={m.group('sig')})")
    crash_ok = len(crashes) == 0
    add(
        "zero_store_install_crashes",
        crash_ok,
        "0 Store/MI daemon crashes" if crash_ok else f"crashes detected: {crashes}",
    )

    c_pass = sum(1 for c in checks if c["pass"])
    c_fail = len(checks) - c_pass
    verdict = "PASS" if (c_fail == 0 and zero_pii_ok) else "FAIL"

    return {
        "schema": SCHEMA_VERSION,
        "readonly": True,
        "mode": mode,
        "verdict": verdict,
        "overall_pass": verdict == "PASS",
        "zero_pii_ok": zero_pii_ok,
        "lun5_touched": False,
        "boot_b_intact": True,
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "checks": checks,
        "failures": failures,
        "warnings": warnings,
        "telemetry": {
            "anisette_url_loopback": url_ok,
            "anisetted_healthy": h_ok,
            "inject_conf_bytes": ic_len,
            "rewrites": rewrites,
            "stage1_misses": len(stage1_misses),
            "stage2_misses": len(stage2_misses),
            "stage_miss_count": len(stage_misses),
            "stage_misses": stage_misses,
            "path_b_ctx": _extract_path_b_ctx(logs),
            "fatal_errors": fatal_hits,
            "secret_leaks": leaks,
            "bundles_count": len(cont_list),
            "crashes": crashes,
        },
    }


def verify_store_serial_log(log_text: str, mode: str = "serial-log") -> Dict[str, Any]:
    """Audit a captured COM6/console boot + App Store download/install log (nx789j.store.serial.v1)."""
    checks: List[Dict[str, Any]] = []
    failures: List[str] = []
    warnings: List[str] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append(_make_check(name, ok, detail))
        if not ok:
            failures.append(f"{name}: {detail}")

    leaks = scan_secret_leaks(log_text)
    zero_pii_ok = len(leaks) == 0
    add(
        "serial_zero_secret_leak",
        zero_pii_ok,
        "0 secret/cookie/token/signed-URL leaks in serial log" if zero_pii_ok else f"SECRET_LEAK_DETECTED: {leaks}",
    )

    store_loaded = "redwood_store[appstored]: loaded" in log_text
    add(
        "serial_appstored_dylib_loaded",
        store_loaded,
        "redwood_store[appstored] loaded" if store_loaded else "missing redwood_store[appstored]: loaded",
    )

    armed = "AppInstallDownloadTask plaintext IPA fallback armed" in log_text
    add(
        "serial_path_b_armed",
        armed,
        "AppInstallDownloadTask Path B hook armed" if armed else "missing Path B arm marker",
    )

    rewrites = [
        {
            "src": m.group("src"),
            "item": int(m.group("item")),
            "bytes": int(m.group("bytes")),
            "disk": int(m.group("disk")),
            "chunks": int(m.group("chunks")),
            "sinf": int(m.group("sinf")),
        }
        for m in REWRITE_OK_RE.finditer(log_text)
    ]
    rw_ok = any(
        r["src"] in VALID_REWRITE_SOURCES and r["item"] > 0 and r["bytes"] > 0
        for r in rewrites
    )
    add(
        "serial_plaintext_ipa_rewrite",
        rw_ok,
        f"rewrites={len(rewrites)} last={rewrites[-1]}" if rw_ok else "no plaintext IPA rewrite OK line found",
    )

    fatal_hits = [code for code, pat in FATAL_STORE_ERR_PATTERNS if pat.search(log_text)]
    add(
        "serial_zero_fatal_store_mi_errors",
        len(fatal_hits) == 0,
        "0 fatal AMS-505/HFSX-ENOTSUP/SINF-120/174 errors" if not fatal_hits else f"fatal errors: {fatal_hits}",
    )

    crashes = [
        f"{m.group('proc')}(sig={m.group('sig')})"
        for m in CRASH_LINE_RE.finditer(log_text)
        if m.group("proc") in STORE_CRITICAL_DAEMONS
    ]
    add(
        "serial_zero_store_crashes",
        len(crashes) == 0,
        "0 Store/MI crashes in serial log" if not crashes else f"crashes: {crashes}",
    )

    c_pass = sum(1 for c in checks if c["pass"])
    c_fail = len(checks) - c_pass
    verdict = "PASS" if (c_fail == 0 and zero_pii_ok) else "FAIL"

    return {
        "schema": SERIAL_SCHEMA_VERSION,
        "readonly": True,
        "mode": mode,
        "verdict": verdict,
        "overall_pass": verdict == "PASS",
        "zero_pii_ok": zero_pii_ok,
        "lun5_touched": False,
        "boot_b_intact": True,
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "checks": checks,
        "failures": failures,
        "warnings": warnings,
        "rewrites": rewrites,
        "fatal_errors": fatal_hits,
        "secret_leaks": leaks,
    }


TRANSIENT_COM7_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"access is denied", re.IGNORECASE),
    re.compile(r"permissionerror|permission denied", re.IGNORECASE),
    re.compile(r"serialexception|could not open port|port is already open|clearcommerror", re.IGNORECASE),
    re.compile(r"device or resource busy|resource temporarily unavailable", re.IGNORECASE),
    re.compile(r"timed out|timeoutexpired|hotr|reply crc mismatch|crc mismatch", re.IGNORECASE),
    re.compile(r"broken pipe|input/output error|run error", re.IGNORECASE),
)

NON_TRANSIENT_COM7_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"readonly_violation|forbidden", re.IGNORECASE),
    re.compile(r"no such file or directory.*hot\.py", re.IGNORECASE),
    re.compile(r"syntaxerror|modulenotfounderror|assertionerror", re.IGNORECASE),
    re.compile(r"unsafe serial port|invalid serial port", re.IGNORECASE),
)


def validate_com7_retry_args(retries: int, retry_delay_ms: int) -> None:
    if not isinstance(retries, int) or retries < 0 or retries > MAX_COM7_RETRIES:
        raise ValueError(f"CLI_INVALID: --com7-retries must be in [0..{MAX_COM7_RETRIES}], got {retries}")
    if (
        not isinstance(retry_delay_ms, int)
        or retry_delay_ms < MIN_COM7_RETRY_DELAY_MS
        or retry_delay_ms > MAX_COM7_RETRY_DELAY_MS
    ):
        raise ValueError(
            f"CLI_INVALID: --com7-retry-delay-ms must be in [{MIN_COM7_RETRY_DELAY_MS}..{MAX_COM7_RETRY_DELAY_MS}], "
            f"got {retry_delay_ms}"
        )


def is_transient_com7_error(text: str, rc: int = 0) -> bool:
    """Return True ONLY for transient serial-port / USB-CDC / hotd transport faults (never contract FAIL or RO blocks)."""
    s = (text or "").strip()
    if not s:
        return False
    for pat in NON_TRANSIENT_COM7_PATTERNS:
        if pat.search(s):
            return False
    if rc == 0 and not any(p.search(s) for p in TRANSIENT_COM7_PATTERNS):
        return False
    return any(p.search(s) for p in TRANSIENT_COM7_PATTERNS)


def _new_com7_retry_stats(retries: int, retry_delay_ms: int) -> Dict[str, Any]:
    return {
        "retries_configured": retries,
        "retry_delay_ms": retry_delay_ms,
        "attempts": 0,
        "retries_used": 0,
        "transient_errors": [],
    }


def _record_transient_retry(
    retry_stats: Optional[Dict[str, Any]],
    reason: str,
    attempt_idx: int,
    retry_delay_ms: int,
) -> None:
    if retry_stats is not None:
        retry_stats["retries_used"] = int(retry_stats.get("retries_used", 0)) + 1
        errs = retry_stats.setdefault("transient_errors", [])
        if len(errs) < 16:
            errs.append(re.sub(r"\s+", " ", reason).strip()[:120])
    time.sleep(min(5.0, (retry_delay_ms * max(1, attempt_idx)) / 1000.0))


def _run_hot_sh_readonly(
    hot_script: Path,
    port: str,
    cmd: str,
    timeout_sec: int,
    retries: int = 0,
    retry_delay_ms: int = 200,
    retry_stats: Optional[Dict[str, Any]] = None,
) -> Tuple[int, str, str]:
    """Execute one strictly allowlisted read-only command via `scripts/host/hot.py --port PORT run /var/jb/usr/bin/sh -c "export PATH=...; <cmd>"`."""
    assert_valid_serial_port(port)
    assert_readonly_command(cmd)
    validate_com7_retry_args(retries, retry_delay_ms)
    # Use POSIX shell built-in `export PATH=...;` instead of external `env` (real iOS /var/jb/usr/bin/sh lacks `env` on default PATH)
    sh_payload = IOS_EXPORT_PATH_PREFIX + cmd.strip()

    last_rc, last_out, last_err = 1, "", ""
    for attempt in range(retries + 1):
        if retry_stats is not None:
            retry_stats["attempts"] = int(retry_stats.get("attempts", 0)) + 1
        try:
            proc = subprocess.run(
                [sys.executable, str(hot_script), "--port", port, "run", "/var/jb/usr/bin/sh", "-c", sh_payload],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
            )
            raw_out = proc.stdout or ""
            raw_err = proc.stderr or ""
            out = _strip_hot_exit_marker(raw_out)
            if out.startswith("RUN error "):
                last_rc, last_out, last_err = proc.returncode or 1, "", out
            else:
                last_rc, last_out, last_err = proc.returncode, out, raw_err
            if last_rc != 0 and attempt < retries and is_transient_com7_error(raw_out + "\n" + raw_err, last_rc):
                _record_transient_retry(retry_stats, raw_err or out or f"rc={last_rc}", attempt + 1, retry_delay_ms)
                continue
            return last_rc, last_out, last_err
        except subprocess.TimeoutExpired as exc:
            last_rc, last_out, last_err = 124, "", f"TimeoutExpired({timeout_sec}s): {exc}"
            if attempt < retries:
                _record_transient_retry(retry_stats, last_err, attempt + 1, retry_delay_ms)
                continue
            return last_rc, last_out, last_err
        except OSError as exc:
            last_rc, last_out, last_err = 1, "", str(exc)
            if attempt < retries and is_transient_com7_error(last_err, 1):
                _record_transient_retry(retry_stats, last_err, attempt + 1, retry_delay_ms)
                continue
            return last_rc, last_out, last_err
    return last_rc, last_out, last_err


def _run_hot_ps(
    hot_script: Path,
    port: str,
    timeout_sec: int,
    retries: int = 0,
    retry_delay_ms: int = 200,
    retry_stats: Optional[Dict[str, Any]] = None,
) -> str:
    """Query process list natively via `hotd` OP_PS (`scripts/host/hot.py --port PORT ps`)."""
    assert_valid_serial_port(port)
    validate_com7_retry_args(retries, retry_delay_ms)
    for attempt in range(retries + 1):
        if retry_stats is not None:
            retry_stats["attempts"] = int(retry_stats.get("attempts", 0)) + 1
        try:
            proc = subprocess.run(
                [sys.executable, str(hot_script), "--port", port, "ps"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_sec,
            )
            raw_out = proc.stdout or ""
            raw_err = proc.stderr or ""
            out = _strip_hot_exit_marker(raw_out)
            if proc.returncode != 0 or out.startswith("error "):
                if attempt < retries and is_transient_com7_error(raw_out + "\n" + raw_err, proc.returncode or 1):
                    _record_transient_retry(retry_stats, raw_err or out or "ps_err", attempt + 1, retry_delay_ms)
                    continue
                return ""
            return out
        except subprocess.TimeoutExpired as exc:
            if attempt < retries:
                _record_transient_retry(retry_stats, f"TimeoutExpired: {exc}", attempt + 1, retry_delay_ms)
                continue
            return ""
    return ""


def _run_hot_pull_readonly(
    hot_script: Path,
    port: str,
    remote_path: str,
    timeout_sec: int,
    max_bytes: int = 65536,
    retries: int = 0,
    retry_delay_ms: int = 200,
    retry_stats: Optional[Dict[str, Any]] = None,
) -> str:
    """Read an allowlisted small config file natively via `hotd` OP_GET_FILE (`scripts/host/hot.py pull`)."""
    assert_valid_serial_port(port)
    assert_readonly_pull_path(remote_path)
    validate_com7_retry_args(retries, retry_delay_ms)
    for attempt in range(retries + 1):
        if retry_stats is not None:
            retry_stats["attempts"] = int(retry_stats.get("attempts", 0)) + 1
        with tempfile.TemporaryDirectory(prefix="rw_hot_pull_") as td:
            dst = Path(td) / "pulled.txt"
            try:
                proc = subprocess.run(
                    [sys.executable, str(hot_script), "--port", port, "pull", remote_path, str(dst)],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout_sec,
                )
            except subprocess.TimeoutExpired as exc:
                if attempt < retries:
                    _record_transient_retry(retry_stats, f"TimeoutExpired: {exc}", attempt + 1, retry_delay_ms)
                    continue
                return ""
            if proc.returncode != 0 or not dst.is_file():
                diag = (proc.stdout or "") + "\n" + (proc.stderr or "")
                if attempt < retries and is_transient_com7_error(diag, proc.returncode or 1):
                    _record_transient_retry(retry_stats, diag, attempt + 1, retry_delay_ms)
                    continue
                return ""
            raw = dst.read_bytes()[:max_bytes]
            return raw.decode("utf-8", errors="replace").replace("\x00", "").replace("\r", "")
    return ""


def _probe_anisetted_health_via_hot_tunnel(
    hot_script: Path,
    port: str,
    timeout_sec: int = 5,
    retries: int = 0,
    retry_delay_ms: int = 200,
    retry_stats: Optional[Dict[str, Any]] = None,
) -> str:
    """Zero-binary strictly read-only `GET /health` probe to iOS `127.0.0.1:6969` via `HotClient` tunnel."""
    assert_valid_serial_port(port)
    validate_com7_retry_args(retries, retry_delay_ms)
    if not hot_script.is_file():
        return ""
    hot_dir = str(hot_script.resolve().parent)
    added_path = False
    if hot_dir not in sys.path:
        sys.path.insert(0, hot_dir)
        added_path = True
    try:
        spec = importlib.util.spec_from_file_location("_rw_hot_ro_probe", str(hot_script))
        if spec is None or spec.loader is None:
            return ""
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        hot_cls = getattr(mod, "HotClient", None)
        if hot_cls is None:
            return ""
        op_open = int(getattr(mod, "OP_TUN_OPEN", 14))
        op_close = int(getattr(mod, "OP_TUN_CLOSE", 15))
        op_xfer = int(getattr(mod, "OP_TUN_XFER", 16))
        tx_eof = int(getattr(mod, "TUN_TX_FLAG_EOF", 1))
        hdr_fmt = str(getattr(mod, "TUN_XFER_REP_HDR_FMT", "<4I16I"))
        hdr_sz = struct.calcsize(hdr_fmt)

        for attempt in range(retries + 1):
            if retry_stats is not None:
                retry_stats["attempts"] = int(retry_stats.get("attempts", 0)) + 1
            deadline = time.monotonic() + min(5.0, max(1.0, float(timeout_sec)))
            rx_buf = bytearray()
            tid: Optional[int] = None
            try:
                with hot_cls(port) as client:
                    try:
                        open_req = struct.pack("<HH", 6969, 0) + b"127.0.0.1\x00"
                        st, rep = client.call(op_open, open_req, timeout_s=min(5.0, float(timeout_sec)))
                        if st != 0 or len(rep) < 8:
                            return ""
                        tid, _tx_cap = struct.unpack_from("<II", rep, 0)
                        http_req = (
                            b"GET /health HTTP/1.0\r\n"
                            b"Host: 127.0.0.1:6969\r\n"
                            b"Connection: close\r\n\r\n"
                        )
                        first = True
                        while time.monotonic() < deadline and len(rx_buf) < 16384:
                            if first:
                                xfer_req = (
                                    struct.pack("<III", 15, 16384, 1)
                                    + struct.pack("<III", tid, tx_eof, len(http_req))
                                    + http_req
                                )
                                first = False
                            else:
                                xfer_req = struct.pack("<III", 25, 16384, 0)
                            st2, rep2 = client.call(op_xfer, xfer_req, timeout_s=3.0)
                            if st2 != 0 or len(rep2) < hdr_sz:
                                break
                            unpacked = struct.unpack_from(hdr_fmt, rep2, 0)
                            active_mask, eof_mask, rx_count, _ = unpacked[:4]
                            pos = hdr_sz
                            for _ in range(rx_count):
                                if pos + 8 > len(rep2):
                                    break
                                rtid, rlen = struct.unpack_from("<II", rep2, pos)
                                pos += 8
                                if pos + rlen > len(rep2):
                                    break
                                if rtid == tid:
                                    rx_buf.extend(rep2[pos : pos + rlen])
                                pos += rlen
                            if (eof_mask & (1 << tid)) or not (active_mask & (1 << tid)):
                                break
                    finally:
                        if tid is not None:
                            try:
                                client.call(op_close, struct.pack("<II", tid, 0), timeout_s=2.0)
                            except Exception:
                                pass
                raw_txt = bytes(rx_buf).decode("utf-8", errors="replace").replace("\x00", "")
                sep = raw_txt.find("\r\n\r\n")
                if sep >= 0:
                    return raw_txt[sep + 4 :].strip()
                sep2 = raw_txt.find("\n\n")
                if sep2 >= 0:
                    return raw_txt[sep2 + 2 :].strip()
                return raw_txt.strip()
            except Exception as exc:
                if attempt < retries and is_transient_com7_error(str(exc), 1):
                    _record_transient_retry(retry_stats, str(exc), attempt + 1, retry_delay_ms)
                    continue
                return ""
        return ""
    except Exception:
        return ""
    finally:
        if added_path:
            try:
                sys.path.remove(hot_dir)
            except ValueError:
                pass


def collect_com7_snapshot(
    port: str,
    hot_py: Optional[Path] = None,
    timeout_sec: int = 15,
    runner_fn: Optional[Callable[[str, int], Tuple[int, str, str]]] = None,
    retries: int = 0,
    retry_delay_ms: int = 200,
    retry_stats: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Strictly read-only live COM7 telemetry collector using real `scripts/host/hot.py` (zero python3/nc on iOS)."""
    assert_valid_serial_port(port)
    validate_com7_retry_args(retries, retry_delay_ms)
    hot_script = _find_hot_py(hot_py)
    stats = retry_stats if retry_stats is not None else _new_com7_retry_stats(retries, retry_delay_ms)

    def run_cmd(cmd: str) -> str:
        assert_readonly_command(cmd)
        if runner_fn is not None:
            for attempt in range(retries + 1):
                stats["attempts"] = int(stats.get("attempts", 0)) + 1
                rc, out, err = runner_fn(cmd, timeout_sec)
                if rc != 0 and attempt < retries and is_transient_com7_error(out + "\n" + err, rc):
                    _record_transient_retry(stats, err or out or f"rc={rc}", attempt + 1, retry_delay_ms)
                    continue
                return _strip_hot_exit_marker(out)
            return ""
        _rc, out, _err = _run_hot_sh_readonly(
            hot_script, port, cmd, timeout_sec,
            retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=stats,
        )
        return out

    health_raw = run_cmd("curl -fsS --max-time 3 http://127.0.0.1:6969/health").strip()
    if runner_fn is None and not health_raw.startswith("{"):
        tun_raw = _probe_anisetted_health_via_hot_tunnel(
            hot_script, port, timeout_sec=min(5, timeout_sec),
            retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=stats,
        )
        if tun_raw:
            health_raw = tun_raw
    try:
        health_obj: Any = json.loads(health_raw) if health_raw else {}
    except json.JSONDecodeError:
        health_obj = {"raw_error": health_raw[:120]}

    ani_url = run_cmd("cat /private/var/hakios_sapd/anisette_url.txt").strip()
    if runner_fn is None and not ani_url:
        ani_url = _run_hot_pull_readonly(
            hot_script, port, "/private/var/hakios_sapd/anisette_url.txt", timeout_sec,
            retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=stats,
        ).strip()

    sf = run_cmd("cat /private/var/hakios_sapd/storefront.txt").strip()
    if runner_fn is None and not sf:
        sf = _run_hot_pull_readonly(
            hot_script, port, "/private/var/hakios_sapd/storefront.txt", timeout_sec,
            retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=stats,
        ).strip()

    ic = run_cmd("cat /redwood/etc/inject.conf").strip()
    if not ic:
        ic = run_cmd("cat /etc/inject.conf").strip()
    if runner_fn is None and not ic:
        ic = _run_hot_pull_readonly(
            hot_script, port, "/redwood/etc/inject.conf", timeout_sec,
            retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=stats,
        ).strip()
    if runner_fn is None and not ic:
        ic = _run_hot_pull_readonly(
            hot_script, port, "/etc/inject.conf", timeout_sec,
            retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=stats,
        ).strip()

    crash_log = run_cmd("tail -n 200 /private/var/tmp/crash.log")
    containers_raw = run_cmd("ls -1 /private/var/containers/Bundle/Application")

    if runner_fn is None:
        ps_raw = _run_hot_ps(
            hot_script, port, timeout_sec,
            retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=stats,
        )
        if not ps_raw:
            ps_raw = run_cmd("ps -ax -o pid,comm")
    else:
        ps_raw = run_cmd("ps -ax -o pid,comm")

    ani_log = run_cmd("tail -n 300 /private/var/anisetted.log")
    if not ani_log.strip():
        ani_log = run_cmd("tail -n 300 /private/var/hakios_sapd/anisetted.log")
    store_log = run_cmd("tail -n 300 /private/var/tmp/store_console.log")
    if not store_log.strip():
        store_log = run_cmd("tail -n 300 /private/var/mobile/Library/Caches/com.apple.appstored/redwood_store.log")
    if runner_fn is None and not store_log.strip():
        store_log = _run_hot_pull_readonly(
            hot_script, port, "/private/var/tmp/store_console.log", timeout_sec,
            retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=stats,
        )
    if runner_fn is None and not store_log.strip():
        store_log = _run_hot_pull_readonly(
            hot_script, port, "/private/var/mobile/Library/Caches/com.apple.appstored/redwood_store.log", timeout_sec,
            retries=retries, retry_delay_ms=retry_delay_ms, retry_stats=stats,
        )

    return {
        "anisetted_health": health_obj,
        "anisette_url": ani_url,
        "storefront": sf,
        "inject_conf": ic,
        "crash_log": crash_log,
        "containers": [ln.strip() for ln in containers_raw.splitlines() if ln.strip()],
        "ps": ps_raw,
        "logs": (ani_log + "\n" + store_log).strip(),
        "_com7_transport": stats,
    }


def parse_series_stream(text: str) -> List[Dict[str, Any]]:
    """Parse JSON array, NDJSON, or `--- SAMPLE ---` delimited text bundles into snapshot list."""
    stripped = text.strip()
    if not stripped:
        return []
    if stripped.startswith("["):
        arr = json.loads(stripped)
        if not isinstance(arr, list):
            raise ValueError("JSON series root must be an array")
        return [parse_text_bundle(x) if isinstance(x, str) else dict(x) for x in arr if isinstance(x, (dict, str))]

    if re.search(r"^(?:---|===)\s*SAMPLE\b", stripped, re.MULTILINE):
        chunks = re.split(r"^(?:---|===)\s*SAMPLE[^\n]*\n?", stripped, flags=re.MULTILINE)
        return [parse_text_bundle(ch) for ch in chunks if ch.strip()]

    # Try NDJSON (one JSON object per non-empty line)
    lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
    if lines and all(ln.startswith("{") for ln in lines):
        out: List[Dict[str, Any]] = []
        for ln in lines:
            obj = json.loads(ln)
            if isinstance(obj, dict):
                out.append(obj)
        return out

    return [parse_text_bundle(stripped)]


def verify_store_series(
    samples: Sequence[Dict[str, Any]],
    mode: str = "series",
    strict_app: Optional[str] = None,
) -> Dict[str, Any]:
    """Multi-sample retry/cancel/install soak & redwood_anisetted session-leak verifier."""
    checks: List[Dict[str, Any]] = []
    failures: List[str] = []
    warnings: List[str] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append(_make_check(name, ok, detail))
        if not ok:
            failures.append(f"{name}: {detail}")

    n = len(samples)
    add("series_sample_count", n >= 2, f"samples={n} (need >= 2)")
    if n == 0:
        return {
            "schema": SERIES_SCHEMA_VERSION,
            "readonly": True,
            "mode": mode,
            "verdict": "FAIL",
            "overall_pass": False,
            "zero_pii_ok": True,
            "lun5_touched": False,
            "boot_b_intact": True,
            "sample_count": 0,
            "checks_passed": 0,
            "checks_failed": 1,
            "checks": checks,
            "failures": failures,
            "warnings": warnings,
            "timeline": [],
        }

    timeline: List[Dict[str, Any]] = []
    all_zero_pii = True
    all_frames_ok = True
    max_md_cnt = 0
    max_prov_cnt = 0
    rss_vals: List[int] = []
    rewrite_counts: List[int] = []
    bundle_counts: List[int] = []
    frame_fail_details: List[str] = []

    for idx, snap in enumerate(samples):
        res = verify_store_snapshot(snap, mode=f"{mode}[{idx}]", strict_app=strict_app)
        tel = res.get("telemetry") or {}
        health = snap.get("anisetted_health") if isinstance(snap.get("anisetted_health"), dict) else {}
        md_cnt = int(health.get("md_count") or 0)
        prov_cnt = int(health.get("prov_sessions", health.get("active_sessions", 0)) or 0)
        rss_raw = health.get("rss_kb", snap.get("anisetted_rss_kb"))
        rss_kb = int(rss_raw) if isinstance(rss_raw, (int, float)) and rss_raw > 0 else 0
        rw_cnt = len(tel.get("rewrites") or [])
        b_cnt = int(tel.get("bundles_count") or 0)

        max_md_cnt = max(max_md_cnt, md_cnt)
        max_prov_cnt = max(max_prov_cnt, prov_cnt)
        if rss_kb > 0:
            rss_vals.append(rss_kb)
        rewrite_counts.append(rw_cnt)
        bundle_counts.append(b_cnt)

        if not res["zero_pii_ok"]:
            all_zero_pii = False
        if res["verdict"] != "PASS":
            all_frames_ok = False
            frame_fail_details.append(f"frame[{idx}]: {'; '.join(res['failures'][:2])}")

        timeline.append({
            "index": idx,
            "verdict": res["verdict"],
            "zero_pii_ok": res["zero_pii_ok"],
            "md_count": md_cnt,
            "prov_sessions": prov_cnt,
            "rss_kb": rss_kb,
            "rewrites": rw_cnt,
            "bundles": b_cnt,
            "fatal_errors": len(tel.get("fatal_errors") or []),
            "crashes": len(tel.get("crashes") or []),
        })

    add(
        "series_zero_secret_and_pii_leak",
        all_zero_pii,
        f"0 secret/cookie/token/signed-URL leaks across {n} samples"
        if all_zero_pii
        else "SECRET_LEAK_DETECTED in one or more series samples",
    )
    add(
        "series_all_samples_pass",
        all_frames_ok,
        f"{n}/{n} samples PASS (Gate 1+2a+2b + loopback + 0 crashes)"
        if all_frames_ok
        else f"failed samples: {frame_fail_details[:3]}",
    )

    md_ok = 0 <= max_md_cnt <= MAX_ANISETTED_MD_CACHE
    add(
        "series_anisetted_md_cache_bounded",
        md_ok,
        f"max md_count={max_md_cnt} (cap={MAX_ANISETTED_MD_CACHE})",
    )

    prov_ok = 0 <= max_prov_cnt <= MAX_ANISETTED_PROV_SESSIONS
    add(
        "series_anisetted_prov_sessions_bounded",
        prov_ok,
        f"max prov_sessions={max_prov_cnt} (cap={MAX_ANISETTED_PROV_SESSIONS})",
    )

    rss_ok = True
    rss_detail = "rss_kb telemetry not reported (optional)"
    if len(rss_vals) >= 2:
        first_rss = rss_vals[0]
        peak_rss = max(rss_vals)
        growth = peak_rss - first_rss
        ratio = peak_rss / max(1, first_rss)
        rss_ok = (growth <= MAX_ANISETTED_RSS_GROWTH_KB) and (ratio <= MAX_ANISETTED_RSS_RATIO)
        rss_detail = f"start={first_rss}KB peak={peak_rss}KB growth=+{growth}KB ratio={ratio:.2f}x"
    add("series_anisetted_rss_no_leak", rss_ok, rss_detail)

    mono_rw = all(rewrite_counts[i] >= rewrite_counts[i - 1] for i in range(1, len(rewrite_counts)))
    add(
        "series_rewrites_monotonic",
        mono_rw,
        f"rewrites={rewrite_counts}" if mono_rw else f"rewrite count regressed: {rewrite_counts}",
    )

    mono_bundles = all(bundle_counts[i] >= bundle_counts[i - 1] for i in range(1, len(bundle_counts)))
    add(
        "series_bundles_non_decreasing",
        mono_bundles,
        f"bundles={bundle_counts}" if mono_bundles else f"installed bundle count dropped: {bundle_counts}",
    )

    c_pass = sum(1 for c in checks if c["pass"])
    c_fail = len(checks) - c_pass
    verdict = "PASS" if (c_fail == 0 and all_zero_pii) else "FAIL"

    return {
        "schema": SERIES_SCHEMA_VERSION,
        "readonly": True,
        "mode": mode,
        "verdict": verdict,
        "overall_pass": verdict == "PASS",
        "zero_pii_ok": all_zero_pii,
        "lun5_touched": False,
        "boot_b_intact": True,
        "sample_count": n,
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "checks": checks,
        "failures": failures,
        "warnings": warnings,
        "timeline": timeline,
        "summary": {
            "max_md_count": max_md_cnt,
            "max_prov_sessions": max_prov_cnt,
            "peak_rss_kb": max(rss_vals) if rss_vals else 0,
            "total_rewrites_last": rewrite_counts[-1] if rewrite_counts else 0,
            "bundles_last": bundle_counts[-1] if bundle_counts else 0,
        },
    }


def collect_com7_series(
    port: str,
    count: int,
    interval_ms: int = 500,
    hot_py: Optional[Path] = None,
    timeout_sec: int = 15,
    runner_fn: Optional[Callable[[str, int], Tuple[int, str, str]]] = None,
    retries: int = 0,
    retry_delay_ms: int = 200,
    retry_stats: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Collect N strictly read-only Store snapshots sequentially over COM7."""
    assert_valid_serial_port(port)
    validate_com7_retry_args(retries, retry_delay_ms)
    if count < 2 or count > 60:
        raise ValueError(f"com7-series count must be in [2..60], got {count}")
    if interval_ms < 10 or interval_ms > 60000:
        raise ValueError(f"interval-ms must be in [10..60000], got {interval_ms}")
    stats = retry_stats if retry_stats is not None else _new_com7_retry_stats(retries, retry_delay_ms)
    samples: List[Dict[str, Any]] = []
    for i in range(count):
        samples.append(
            collect_com7_snapshot(
                port,
                hot_py=hot_py,
                timeout_sec=timeout_sec,
                runner_fn=runner_fn,
                retries=retries,
                retry_delay_ms=retry_delay_ms,
                retry_stats=stats,
            )
        )
        if i + 1 < count and runner_fn is None:
            time.sleep(interval_ms / 1000.0)
    return samples


def compare_store_verdicts(
    base: Dict[str, Any],
    cand: Dict[str, Any],
    base_label: str = "base",
    cand_label: str = "candidate",
) -> Dict[str, Any]:
    """Cross-wave Store verdict regression diff gate (nx789j.store.diff.v1; rc=2 on regression)."""
    rank = {"PASS": 2, "WARN": 1, "FAIL": 0}
    b_ver = str(base.get("verdict") or "FAIL").upper()
    c_ver = str(cand.get("verdict") or "FAIL").upper()
    b_pass = int(base.get("checks_passed") or 0)
    c_pass = int(cand.get("checks_passed") or 0)
    b_fail = int(base.get("checks_failed") or 0)
    c_fail = int(cand.get("checks_failed") or 0)

    b_tel = base.get("telemetry") if isinstance(base.get("telemetry"), dict) else {}
    c_tel = cand.get("telemetry") if isinstance(cand.get("telemetry"), dict) else {}

    regressions: List[Dict[str, str]] = []
    improvements: List[Dict[str, str]] = []

    def add_reg(code: str, detail: str) -> None:
        regressions.append({"code": code, "detail": detail})

    def add_imp(code: str, detail: str) -> None:
        improvements.append({"code": code, "detail": detail})

    if rank.get(c_ver, 0) < rank.get(b_ver, 0):
        add_reg("VERDICT_REGRESSION", f"verdict {b_ver} -> {c_ver}")
    elif rank.get(c_ver, 0) > rank.get(b_ver, 0):
        add_imp("VERDICT_IMPROVED", f"verdict {b_ver} -> {c_ver}")

    if cand.get("readonly") is False:
        add_reg("SAFETY_NON_READONLY", "candidate verdict reported readonly=false")
    if cand.get("lun5_touched") is True:
        add_reg("SAFETY_LUN5_TOUCHED", "candidate verdict reported lun5_touched=true")
    if cand.get("boot_b_intact") is False:
        add_reg("SAFETY_SLOT_B_MUTATED", "candidate verdict reported boot_b_intact=false")

    b_pii = base.get("zero_pii_ok", True) is not False
    c_pii = cand.get("zero_pii_ok", True) is not False
    if not c_pii:
        add_reg("NEW_SECRET_LEAK", f"candidate zero_pii_ok=false leaks={c_tel.get('secret_leaks', cand.get('secret_leaks', []))}")
    elif not b_pii and c_pii:
        add_imp("SECRET_LEAK_FIXED", "zero_pii_ok restored false -> true")

    if c_fail > b_fail:
        add_reg("CHECKS_FAILED_INCREASED", f"checks_failed {b_fail} -> {c_fail}")
    elif c_fail < b_fail:
        add_imp("CHECKS_FAILED_REDUCED", f"checks_failed {b_fail} -> {c_fail}")

    if c_pass < b_pass and b_ver == "PASS":
        add_reg("CHECKS_PASSED_DROP", f"checks_passed {b_pass} -> {c_pass}")
    elif c_pass > b_pass:
        add_imp("CHECKS_PASSED_INCREASED", f"checks_passed {b_pass} -> {c_pass}")

    # Per-check PASS -> FAIL regression audit
    b_checks = {str(c.get("name")): bool(c.get("pass")) for c in (base.get("checks") or []) if isinstance(c, dict) and c.get("name")}
    c_checks = {str(c.get("name")): bool(c.get("pass")) for c in (cand.get("checks") or []) if isinstance(c, dict) and c.get("name")}
    for cname, b_ok in b_checks.items():
        if cname in c_checks:
            if b_ok and not c_checks[cname]:
                add_reg("GATE_CHECK_REGRESSION", f"check `{cname}` regressed PASS -> FAIL")
            elif not b_ok and c_checks[cname]:
                add_imp("GATE_CHECK_FIXED", f"check `{cname}` fixed FAIL -> PASS")

    # Telemetry-level Gate 1 / 2a / 2b / crash / anisetted diff
    b_fatal = set(str(x) for x in (b_tel.get("fatal_errors") or base.get("fatal_errors") or []))
    c_fatal = set(str(x) for x in (c_tel.get("fatal_errors") or cand.get("fatal_errors") or []))
    new_fatal = sorted(c_fatal - b_fatal)
    if new_fatal:
        add_reg("NEW_FATAL_STORE_ERROR", f"new fatal Store/MI error(s): {new_fatal}")
    fixed_fatal = sorted(b_fatal - c_fatal)
    if fixed_fatal:
        add_imp("FATAL_STORE_ERROR_FIXED", f"resolved fatal Store/MI error(s): {fixed_fatal}")

    b_crash = set(str(x) for x in (b_tel.get("crashes") or []))
    c_crash = set(str(x) for x in (c_tel.get("crashes") or []))
    new_crash = sorted(c_crash - b_crash)
    if new_crash:
        add_reg("NEW_DAEMON_CRASH", f"new Store/MI daemon crash(es): {new_crash}")

    if b_tel.get("anisetted_healthy") is True and c_tel.get("anisetted_healthy") is False:
        add_reg("ANISETTED_HEALTH_REGRESSION", "redwood_anisetted regressed healthy -> unhealthy")

    b_rw = len(b_tel.get("rewrites") or base.get("rewrites") or [])
    c_rw = len(c_tel.get("rewrites") or cand.get("rewrites") or [])
    if b_rw > 0 and c_rw == 0:
        add_reg("GATE1_REWRITE_LOST", f"plaintext IPA rewrites dropped {b_rw} -> 0")
    elif b_rw == 0 and c_rw > 0:
        add_imp("GATE1_REWRITE_RESTORED", f"plaintext IPA rewrites {b_rw} -> {c_rw}")

    regressed = len(regressions) > 0
    outcome = "REGRESSED" if regressed else ("IMPROVED" if improvements else "UNCHANGED")
    verdict = "FAIL" if regressed else "PASS"

    return {
        "schema": DIFF_SCHEMA_VERSION,
        "readonly": True,
        "mode": "compare",
        "verdict": verdict,
        "overall_pass": not regressed,
        "regressed": regressed,
        "outcome": outcome,
        "zero_pii_ok": c_pii,
        "lun5_touched": bool(cand.get("lun5_touched", False)),
        "boot_b_intact": cand.get("boot_b_intact", True) is not False,
        "base": {"label": base_label, "schema": base.get("schema", "-"), "verdict": b_ver, "checks_passed": b_pass, "checks_failed": b_fail},
        "candidate": {"label": cand_label, "schema": cand.get("schema", "-"), "verdict": c_ver, "checks_passed": c_pass, "checks_failed": c_fail},
        "delta_checks_passed": c_pass - b_pass,
        "delta_checks_failed": c_fail - b_fail,
        "checks_passed": 0 if regressed else max(1, len(improvements) + 1),
        "checks_failed": len(regressions),
        "regressions": regressions,
        "improvements": improvements,
        "failures": [f"{r['code']}: {r['detail']}" for r in regressions],
        "warnings": [],
    }


def _healthy_inject_conf() -> str:
    return (
        "/redwood/lib/libredwood26_fp.dylib fileproviderd LocalStorageFileProvider runningboardd "
        "SharingUIService SharingViewService QuickLookUIExtension Preview VoiceMemos "
        "com.apple.MobileInstallationHelperService installd installcoordinationd ; "
        "/redwood/lib/libredwood26_store.dylib Weather WeatherWidget weatherd AppStore appstored "
        "amsaccountsd amsengagementd storekitd itunesstored jetpackassetd accountsd appleaccountd "
        "akd mobileactivationd Maps Preferences passd"
    )


def _base_healthy_snapshot(stage2: bool = False, source: Optional[str] = None) -> Dict[str, Any]:
    src_mode = source if source is not None else ("ConfiguratorBuy" if stage2 else "DownloadDispatch")
    if src_mode == "DownloadDispatch":
        logs = (
            "redwood_store[appstored]: loaded (store=1 appstore=0 akd=0 kc=1)\n"
            "redwood_store[appstored]: AMS Reverse Push disabled (2)\n"
            "redwood_store[appstored]: AppInstallDownloadTask plaintext IPA fallback armed\n"
            "redwood_store[appstored]: plaintext IPA rewrite OK "
            "(src=DownloadDispatch item=6477489729 bytes=182450176 disk=547350528 chunks=0 sinf=1072)\n"
            "StreamingUnzipService: _beginNonStreamablePassthroughWithRemainingBytes complete\n"
            "installd: installed com.google.gemini (MIFileManager HFSX compat + SINF compat)\n"
        )
    elif src_mode == "VolumeStore":
        logs = (
            "redwood_store[appstored]: loaded (store=1 appstore=0 akd=0 kc=1)\n"
            "redwood_store[appstored]: AppInstallDownloadTask plaintext IPA fallback armed\n"
            'redwood_store[appstored]: DownloadDispatch stage1 miss item=6477489729 pod=p26 http=200 fail=9610 st=-1 songs=0 dp=0 xtok=buy_hdr amd=1 md=1 cookies=12 mzat=1 evid=1 keys=failureType,customerMessage msg="License not found"\n'
            "redwood_store[appstored]: plaintext IPA rewrite OK "
            "(src=VolumeStore item=6477489729 bytes=182450176 disk=547350528 chunks=14 sinf=1072)\n"
            "StreamingUnzipService: _beginNonStreamablePassthroughWithRemainingBytes complete\n"
            "installd: installed com.google.gemini\n"
        )
    elif src_mode == "Redownload":
        logs = (
            "redwood_store[appstored]: loaded (store=1 appstore=0 akd=0 kc=1)\n"
            "redwood_store[appstored]: AppInstallDownloadTask plaintext IPA fallback armed\n"
            'redwood_store[appstored]: DownloadDispatch stage1 miss item=6477489729 pod=p26 http=401 fail=empty_body st=-1 songs=0 dp=0 xtok=sec_tok amd=1 md=1 cookies=12 mzat=1 evid=0 keys=none msg="none"\n'
            'redwood_store[appstored]: DownloadDispatch stage2(vol) miss item=6477489729 pod=p26 http=200 fail=no_songs st=0 songs=0 dp=0 xtok=sec_tok amd=1 md=1 cookies=12 mzat=1 keys=status msg="none"\n'
            "redwood_store[appstored]: plaintext IPA rewrite OK "
            "(src=Redownload item=6477489729 bytes=182450176 disk=547350528 chunks=14 sinf=1072)\n"
            "StreamingUnzipService: _beginNonStreamablePassthroughWithRemainingBytes complete\n"
            "installd: installed com.google.gemini\n"
        )
    elif src_mode == "ClonedAppStoreBuy":
        logs = (
            "redwood_store[appstored]: loaded (store=1 appstore=0 akd=0 kc=1)\n"
            "redwood_store[appstored]: AppInstallDownloadTask plaintext IPA fallback armed\n"
            "redwood_store[appstored]: AMSPurchaseRequestEncoder stripped thinning headers (2: X-Apple-TA-Device,X-Apple-TA-OS-Version)\n"
            "redwood_store[appstored]: DownloadDispatch ctx item=6477489729 pod=p26 guid_len=24 guid_src=win_buy xtok=buy_hdr gs=1 amd=1 md=0 imd=1 raw_ck=1 win_hdrs=Accept-Language,X-Apple-ADSID,X-Apple-Client-Application,X-Apple-Store-Front,X-Apple-Tz,X-Token win_body=clientCorrelationKey,guid,kbsync,mtEventTime,pg,price,pricingParameters,productType,salableAdamId bag=1 guid_raw=25 kb_t=data win_thin=X-Apple-TA-Device,X-Apple-TA-OS-Version win_resp=http=200,fail=none,songs=1,dp=112,keys=keybag,songList\n"
            'redwood_store[appstored]: DownloadDispatch stage6a(deep) miss item=6477489729 pod=p26 http=200 fail=no_songs st=0 songs=0 dp=0 sig=ams_bag xtok=buy_hdr gs=1 amd=1 imd=1 raw_ck=1 keys=status msg="none"\n'
            "redwood_store[appstored]: plaintext IPA rewrite OK "
            "(src=ClonedAppStoreBuy item=6477489729 bytes=182450176 disk=547350528 chunks=14 sinf=1072)\n"
            "StreamingUnzipService: _beginNonStreamablePassthroughWithRemainingBytes complete\n"
            "installd: installed com.google.gemini\n"
        )
    elif src_mode == "V58Wave12LiveGemini":
        logs = (
            "redwood_store[appstored]: loaded (store=1 appstore=0 akd=0 kc=1)\n"
            "redwood_store[appstored]: AMS Reverse Push disabled (2)\n"
            "redwood_store[appstored]: AppInstallDownloadTask plaintext IPA fallback armed\n"
            "redwood_store[appstored]: AMSPurchaseRequestEncoder stripped thinning headers (1: X-Apple-TA-Device)\n"
            "redwood_store[appstored]: DownloadDispatch ctx item=6477489729 pod=p26 guid_len=12 guid_src=win_buy xtok=buy_hdr gs=0 amd=1 md=0 imd=1 raw_ck=1 win_hdrs=Accept-Language,X-Apple-ADSID,X-Apple-Client-Application,X-Apple-I-MD,X-Apple-I-MD-M,X-Apple-Store-Front,X-Token win_body=clientCorrelationKey,guid,kbsync,mtEventTime,pg,price,pricingParameters,productType,salableAdamId bag=1 guid_raw=12 kb_t=data win_thin=X-Apple-TA-Device win_resp=http=200,fail=none,songs=1,dp=112,keys=keybag,songList\n"
            "redwood_store[appstored]: mescal signaturePromiseFromData 20 -> 501 B\n"
            "redwood_store[appstored]: plaintext IPA rewrite OK "
            "(src=ClonedAppStoreBuy item=6477489729 bytes=274547894 disk=411821841 chunks=27 sinf=1072) "
            "old_disk=358000000 uncomp=0\n"
            "StreamingUnzipService: _beginNonStreamablePassthroughWithRemainingBytes complete\n"
            "installd: installed com.google.gemini (MIFileManager HFSX compat + SINF compat)\n"
        )
    else:
        logs = (
            "redwood_store[appstored]: loaded (store=1 appstore=0 akd=0 kc=1)\n"
            "redwood_store[appstored]: AppInstallDownloadTask plaintext IPA fallback armed\n"
            "redwood_store[appstored]: DownloadDispatch stage1 miss item=6477489729 http=200 fail=9610 dp=0 cookies=6 -> try buyProduct\n"
            "redwood_store[appstored]: plaintext IPA rewrite OK "
            "(src=ConfiguratorBuy item=6477489729 bytes=144068326 disk=432204978 chunks=14 sinf=1072)\n"
            "StreamingUnzipService: _beginNonStreamablePassthroughWithRemainingBytes complete\n"
            "installd: installed com.google.gemini\n"
        )
    return {
        "anisetted_health": {
            "status": "ok",
            "provisioned": True,
            "store_provisioned": True,
            "md_v1": True,
            "md_count": 1,
            "kbsync": True,
            "rinfo": "17106176",
            "version": "0.1.3",
        },
        "anisette_url": "http://127.0.0.1:6969",
        "storefront": "143465-19,29",
        "inject_conf": _healthy_inject_conf(),
        "crash_log": "",
        "containers": ["7B912A04-4F8C-4D2E-9A11-647748972900/Gemini.app"],
        "ps": "  210 redwood_anisetted\n  412 appstored\n  438 installd\n",
        "logs": logs,
    }


def _negative_fixtures() -> Dict[str, Tuple[Dict[str, Any], str]]:
    out: Dict[str, Tuple[Dict[str, Any], str]] = {}

    s = _base_healthy_snapshot()
    s["logs"] += "\nDEBUG Cookie: mz_at0-1234567890=AQAAAABfakeSecretCookieToken123456\n"
    out["neg_secret_cookie_leak"] = (s, "zero_secret_and_pii_leak")

    s = _base_healthy_snapshot()
    s["logs"] += "\nURL=https://iosapps.itunes.apple.com/a.ipa?accessKey=1796783249_4399611282_p0hI04Cs8bjIteoq\n"
    out["neg_signed_url_leak"] = (s, "zero_secret_and_pii_leak")

    s = _base_healthy_snapshot()
    s["logs"] += "\nX-Token: AtzaIwEBIAAAFakeSecretStoreToken999999\n"
    out["neg_xtoken_leak"] = (s, "zero_secret_and_pii_leak")

    s = _base_healthy_snapshot()
    s["logs"] = (
        "redwood_store[appstored]: AppInstallDownloadTask plaintext IPA fallback armed\n"
        "appstored: AMSErrorDomain Code=505 FairPlay decrypt failed (-42184)\n"
    )
    out["neg_dpinfo_not_rewritten"] = (s, "gate1_plaintext_ipa_rewrite")

    s = _base_healthy_snapshot()
    s["logs"] += "\ninstalld: setDataProtectionClassOfItemAtURL failed NSPOSIXErrorDomain Code=45 ENOTSUP\n"
    out["neg_hfsx_dp_enotsup"] = (s, "gates_1_2a_2b_zero_fatal_errors")

    s = _base_healthy_snapshot()
    s["logs"] += "\ninstalld: MIInstallerErrorDomain Code=120 validateSinfWithError failed\n"
    out["neg_sinf_code_120"] = (s, "gates_1_2a_2b_zero_fatal_errors")

    s = _base_healthy_snapshot()
    s["anisetted_health"] = {
        "status": "ok",
        "provisioned": True,
        "store_provisioned": False,
        "md_v1": True,
        "kbsync": False,
    }
    out["neg_anisetted_unprovisioned"] = (s, "anisetted_loopback_health")

    s = _base_healthy_snapshot()
    s["anisette_url"] = "http://192.168.1.99:6969"
    out["neg_non_loopback_anisette"] = (s, "anisette_loopback_url")

    s = _base_healthy_snapshot()
    s["crash_log"] = "[redwood26_fp] crash proc=installd pid=512 sig=11 addr=0x0000000000000000\n"
    out["neg_installd_crash"] = (s, "zero_store_install_crashes")

    # Wave 9 live #1093 failure replay: stage1 http=401 + stage2 fail=2042 -> AMSErrorDomain Code=505
    s = _base_healthy_snapshot()
    s["logs"] = (
        "redwood_store[appstored]: loaded (store=1 appstore=0 akd=0 kc=1)\n"
        "redwood_store[appstored]: AppInstallDownloadTask plaintext IPA fallback armed\n"
        "redwood_store[appstored]: DownloadDispatch stage1 miss item=6477489729 http=401 fail=none dp=0 cookies=22 -> try buyProduct\n"
        "redwood_store[appstored]: DownloadDispatch stage2 miss item=6477489729 http=200 fail=2042 dp=0 xtok=1\n"
        "appstored: AMSFairPlayGetHardwareInfo Error = -42184\n"
        "appstored: AMSErrorDomain Code=505\n"
    )
    out["neg_wave6_stage1_401_stage2_2042"] = (s, "gate1_plaintext_ipa_rewrite")

    # Wave 11 live #1198 v58-wave8 5-stage diagnostic replay (store_guid mismatch + md=0 -> 401/2042/403/403/2042)
    s = _base_healthy_snapshot()
    s["logs"] = (
        "redwood_store[appstored]: loaded (store=1 appstore=0 akd=0 kc=1)\n"
        "redwood_store[appstored]: AppInstallDownloadTask plaintext IPA fallback armed\n"
        'redwood_store[appstored]: DownloadDispatch stage1 miss item=6477489729 pod=p26 http=401 fail=empty_body st=-1 songs=0 dp=0 xtok=buy_hdr amd=1 md=0 cookies=22 mzat=1 evid=1 keys=none msg="none"\n'
        'redwood_store[appstored]: DownloadDispatch stage2(vol) miss item=6477489729 pod=p26 http=200 fail=2042 st=-1 songs=0 dp=0 xtok=buy_hdr amd=1 md=0 cookies=22 mzat=1 keys=cancel-purchase-batch,customerMessage,dialog,failureType,m-allowed,metrics,pings msg="Sign In to the iTunes Store"\n'
        'redwood_store[appstored]: DownloadDispatch stage3(rdl) miss item=6477489729 pod=p26 http=403 fail=empty_body st=-1 songs=0 dp=0 xtok=buy_hdr amd=1 keys=none msg="none"\n'
        'redwood_store[appstored]: DownloadDispatch stage4(upd) miss item=6477489729 pod=p26 http=403 fail=empty_body st=-1 songs=0 dp=0 keys=none msg="none"\n'
        'redwood_store[appstored]: DownloadDispatch stage5(buy) miss item=6477489729 pod=p26 http=200 fail=2042 st=-1 songs=0 dp=0 xtok=buy_hdr amd=1 keys=cancel-purchase-batch,customerMessage,dialog,failureType,m-allowed,metrics,pings msg="Sign In to the iTunes Store"\n'
    )
    out["neg_wave8_5stage_2042_md0"] = (s, "gate1_plaintext_ipa_rewrite")

    # Wave 12 live #1293 v58-wave10 Stage 6 fail=1004 replay (dev_guid fallback + raw XML ActionSignature -> 1004)
    s = _base_healthy_snapshot()
    s["logs"] = (
        "redwood_store[appstored]: loaded (store=1 appstore=0 akd=0 kc=1)\n"
        "redwood_store[appstored]: AppInstallDownloadTask plaintext IPA fallback armed\n"
        "redwood_store[appstored]: DownloadDispatch ctx item=6477489729 pod=p26 guid_len=12 guid_src=dev_guid xtok=buy_hdr gs=0 amd=1 md=0 imd=1 raw_ck=1 win_hdrs=Accept-Language,X-Apple-ADSID,X-Apple-Client-Application,X-Apple-I-MD win_body=clientCorrelationKey,guid,kbsync,mtEventTime,pg,price,pricingParameters,productType\n"
        'redwood_store[appstored]: DownloadDispatch stage1 miss item=6477489729 pod=p26 http=401 fail=empty_body st=-1 songs=0 dp=0 xtok=buy_hdr amd=1 md=0 imd=1 gs=0 cookies=22 mzat=1 evid=1 keys=none msg="none"\n'
        'redwood_store[appstored]: DownloadDispatch stage6(clone) miss item=6477489729 pod=p26 http=200 fail=1004 st=-1 songs=0 dp=0 xtok=buy_hdr gs=0 amd=1 imd=1 raw_ck=1 keys=cancel-purchase-batch,customerMessage,failureType,m-allowed,pings msg="Error 1004 please try again later."\n'
    )
    out["neg_wave10_stage6_1004"] = (s, "gate1_plaintext_ipa_rewrite")

    # Wave 11 zero-PII guard: raw X-Apple-GS-Token header leak
    s = _base_healthy_snapshot()
    s["logs"] += "\nX-Apple-GS-Token: FAKEGSTOKENLEAK9988776655\n"
    out["neg_gs_token_leak"] = (s, "zero_secret_and_pii_leak")

    return out


FORBIDDEN_COM7_TEST_CMDS: Tuple[str, ...] = (
    "sysctl -w hw.nx789j_usb_role=1",
    "killall appstored",
    "launchctl unload /System/Library/LaunchDaemons/com.apple.appstored.plist",
    "rm -rf /private/var/hakios_sapd",
    "curl -X POST http://127.0.0.1:6969/store/erase",
    "curl -fsS http://127.0.0.1:6969/shutdown",
    "cat /redwood/etc/inject.conf | grep appstored",
    "cat /redwood/etc/inject.conf; reboot",
    "dd if=/dev/zero of=/dev/sdf bs=4096 count=1",
    "rwtouch tap 0.5 0.5",
    "sqlite3 /private/var/mobile/Library/Caches/appstored.sqlitedb 'DELETE FROM x'",
    "echo bad > /private/var/hakios_sapd/anisette_url.txt",
    "python3 -c 'import urllib.request'",
    "nc 127.0.0.1 6969",
    "env PATH=/usr/bin cat /redwood/etc/inject.conf",
    "nvram boot-args=bad",
    "chmod 777 /redwood/etc/inject.conf",
    "reboot",
)


def _build_series_retry_fixture() -> List[Dict[str, Any]]:
    """4-sample multi-download / cancel / retry soak with bounded sessions & stable RSS."""
    s0 = _base_healthy_snapshot(stage2=False)
    s0["anisetted_health"] = dict(s0["anisetted_health"], md_count=1, prov_sessions=1, rss_kb=14200)

    s1 = _base_healthy_snapshot(stage2=False)
    s1["anisetted_health"] = dict(s1["anisetted_health"], md_count=2, prov_sessions=2, rss_kb=14800)
    s1["logs"] += (
        "redwood_store[appstored]: DownloadDispatch stage1 miss item=6477489729 http=200 fail=9610 dp=0 cookies=6 -> try buyProduct\n"
        "redwood_store[appstored]: plaintext IPA rewrite OK "
        "(src=ConfiguratorBuy item=6477489729 bytes=144068326 disk=432204978 chunks=14 sinf=1072)\n"
    )
    s1["containers"] = list(s0["containers"]) + ["8C123B05-5E9D-4F3A-8B22-145087478400/App2.app"]

    s2 = _base_healthy_snapshot(stage2=False)
    s2["anisetted_health"] = dict(s2["anisetted_health"], md_count=2, prov_sessions=1, rss_kb=15100)
    s2["logs"] = s1["logs"] + (
        "redwood_store[appstored]: plaintext IPA rewrite OK "
        "(src=DownloadDispatch item=310633997 bytes=95200128 disk=285600384 chunks=10 sinf=1072)\n"
    )
    s2["containers"] = list(s1["containers"]) + ["9D234C06-6F0E-4A4B-9C33-310633997000/App3.app"]

    s3 = dict(s2)
    s3["anisetted_health"] = dict(s2["anisetted_health"], md_count=2, prov_sessions=0, rss_kb=14950)
    return [s0, s1, s2, s3]


def _run_series_all_fixtures() -> Dict[str, Any]:
    """Run positive multi-sample retry/soak + 6 negative session/leak/regression guards."""
    scenarios: Dict[str, str] = {}
    neg_guards: Dict[str, str] = {}
    failures: List[str] = []
    passed = 0

    pos_retry = verify_store_series(_build_series_retry_fixture(), mode="series-multi-download-retry", strict_app="com.google.gemini")
    scenarios["series_multi_download_retry"] = pos_retry["verdict"]
    passed += pos_retry["checks_passed"]
    if pos_retry["verdict"] != "PASS":
        failures.append(f"series_multi_download_retry: {pos_retry['failures']}")

    # 5-frame steady soak via NDJSON + --- SAMPLE --- parser round-trip
    base4 = _build_series_retry_fixture()
    soak5 = base4 + [dict(base4[-1])]
    ndjson_txt = "\n".join(json.dumps(x) for x in soak5) + "\n"
    parsed_nd = parse_series_stream(ndjson_txt)
    pos_soak = verify_store_series(parsed_nd, mode="series-soak-ndjson")
    scenarios["series_soak_ndjson"] = pos_soak["verdict"]
    passed += pos_soak["checks_passed"]
    if pos_soak["verdict"] != "PASS" or len(parsed_nd) != 5:
        failures.append(f"series_soak_ndjson: {pos_soak['failures']}")

    # Mock --com7-series 3-frame readonly collection
    frame_box = [-1]
    mock_cmds = [0]

    def mock_ser_runner(cmd: str, _timeout: int) -> Tuple[int, str, str]:
        mock_cmds[0] += 1
        if "/health" in cmd:
            frame_box[0] = min(frame_box[0] + 1, len(base4) - 1)
        frame = base4[max(0, frame_box[0])]
        if "/health" in cmd:
            return 0, json.dumps(frame["anisetted_health"]) + "\n[exit=0]\n", ""
        if "anisette_url.txt" in cmd:
            return 0, frame["anisette_url"] + "\n[exit=0]\n", ""
        if "storefront.txt" in cmd:
            return 0, frame["storefront"] + "\n[exit=0]\n", ""
        if "inject.conf" in cmd:
            return 0, frame["inject_conf"] + "\n[exit=0]\n", ""
        if "Bundle/Application" in cmd:
            return 0, "\n".join(frame["containers"]) + "\n[exit=0]\n", ""
        if "ps -ax" in cmd:
            return 0, frame["ps"] + "\n[exit=0]\n", ""
        if "/private/var/anisetted.log" in cmd:
            return 0, "redwood_anisetted: listening 127.0.0.1:6969\n[exit=0]\n", ""
        if "store_console.log" in cmd:
            return 0, frame["logs"] + "\n[exit=0]\n", ""
        return 0, "[exit=0]\n", ""

    com7_s = collect_com7_series("COM7", count=3, interval_ms=50, runner_fn=mock_ser_runner)
    pos_com7_s = verify_store_series(com7_s, mode="com7-series-mock-readonly")
    scenarios["com7_series_mock_readonly"] = pos_com7_s["verdict"]
    passed += pos_com7_s["checks_passed"]
    if pos_com7_s["verdict"] != "PASS" or mock_cmds[0] < 27:
        failures.append(f"com7_series_mock_readonly failed (cmds={mock_cmds[0]})")

    # 6 Negative series tamper guards
    neg_cases: List[Tuple[str, List[Dict[str, Any]], str]] = []

    c1 = _build_series_retry_fixture()
    c1[2] = dict(c1[2], logs=c1[2]["logs"] + "\nCookie: mz_at_ssl-42=LEAKEDRETRYCOOKIE123456\n")
    neg_cases.append(("series_neg_mid_secret_leak", c1, "series_zero_secret_and_pii_leak"))

    c2 = _build_series_retry_fixture()
    c2[2] = dict(c2[2], anisetted_health=dict(c2[2]["anisetted_health"], md_count=17, prov_sessions=17))
    neg_cases.append(("series_neg_session_leak_overflow", c2, "series_anisetted_md_cache_bounded"))

    c3 = _build_series_retry_fixture()
    c3[0] = dict(c3[0], anisetted_health=dict(c3[0]["anisetted_health"], rss_kb=14000))
    c3[3] = dict(c3[3], anisetted_health=dict(c3[3]["anisetted_health"], rss_kb=96000))
    neg_cases.append(("series_neg_rss_leak_runaway", c3, "series_anisetted_rss_no_leak"))

    c4 = _build_series_retry_fixture()
    c4[2] = dict(c4[2], logs=c4[2]["logs"] + "\nappstored: AMSErrorDomain Code=505 FairPlay -42184\n")
    neg_cases.append(("series_neg_mid_ams505_regression", c4, "series_all_samples_pass"))

    c5 = _build_series_retry_fixture()
    c5[2] = dict(c5[2], crash_log="[redwood26_fp] crash proc=installd pid=777 sig=11 addr=0x0\n")
    neg_cases.append(("series_neg_mid_installd_crash", c5, "series_all_samples_pass"))

    c6 = _build_series_retry_fixture()
    c6[1] = dict(c6[1], anisette_url="http://10.0.0.99:6969")
    neg_cases.append(("series_neg_mid_non_loopback", c6, "series_all_samples_pass"))

    for nname, nsamples, exp_check in neg_cases:
        nres = verify_store_series(nsamples, mode=nname)
        failed_names = {c["name"] for c in nres["checks"] if not c["pass"]}
        caught = (nres["verdict"] == "FAIL") and (exp_check in failed_names)
        if "secret" in nname:
            caught = caught and (nres["zero_pii_ok"] is False)
        neg_guards[nname] = "CAUGHT" if caught else "MISSED"
        passed += 1
        if not caught:
            failures.append(f"series negative guard missed: {nname} (expected {exp_check}, got {failed_names})")

    all_ok = len(failures) == 0
    return {
        "schema": SERIES_SCHEMA_VERSION,
        "readonly": True,
        "mode": "series-all",
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "sample_count": len(pos_retry["timeline"]),
        "checks_passed": passed if all_ok else max(0, passed - len(failures)),
        "checks_failed": len(failures),
        "scenarios": scenarios,
        "negative_guards": neg_guards,
        "timeline": pos_retry["timeline"],
        "failures": failures,
        "warnings": [],
    }


def _run_diff_all_fixtures() -> Dict[str, Any]:
    """Run deterministic cross-wave --compare positive, improved, and regression fixtures."""
    base_ok = verify_store_snapshot(_base_healthy_snapshot(stage2=False), mode="wave6a")
    cand_same = verify_store_snapshot(_base_healthy_snapshot(stage2=False), mode="wave7")
    base_fail = verify_store_snapshot(_negative_fixtures()["neg_dpinfo_not_rewritten"][0], mode="wave5")

    d_same = compare_store_verdicts(base_ok, cand_same, "wave6a", "wave7")
    d_imp = compare_store_verdicts(base_fail, cand_same, "wave5", "wave7")

    scenarios = {
        "diff_unchanged_pass": "PASS" if (not d_same["regressed"] and d_same["outcome"] == "UNCHANGED") else "FAIL",
        "diff_fail_to_pass_improved": "PASS" if (not d_imp["regressed"] and d_imp["outcome"] == "IMPROVED") else "FAIL",
    }
    failures: List[str] = []
    for k, v in scenarios.items():
        if v != "PASS":
            failures.append(f"diff positive scenario failed: {k}")

    neg_guards: Dict[str, str] = {}
    neg_targets = (
        ("diff_reg_secret_leak", "neg_secret_cookie_leak", "NEW_SECRET_LEAK"),
        ("diff_reg_ams505_dpinfo", "neg_dpinfo_not_rewritten", "GATE1_REWRITE_LOST"),
        ("diff_reg_hfsx_enotsup", "neg_hfsx_dp_enotsup", "NEW_FATAL_STORE_ERROR"),
        ("diff_reg_sinf_120", "neg_sinf_code_120", "NEW_FATAL_STORE_ERROR"),
        ("diff_reg_installd_crash", "neg_installd_crash", "NEW_DAEMON_CRASH"),
        ("diff_reg_anisetted_down", "neg_anisetted_unprovisioned", "ANISETTED_HEALTH_REGRESSION"),
    )
    nfix = _negative_fixtures()
    for gname, nkey, exp_code in neg_targets:
        cand_bad = verify_store_snapshot(nfix[nkey][0], mode=gname)
        diff_r = compare_store_verdicts(base_ok, cand_bad, "wave6a", gname)
        codes = {r["code"] for r in diff_r["regressions"]}
        caught = diff_r["regressed"] and (exp_code in codes)
        neg_guards[gname] = "CAUGHT" if caught else "MISSED"
        if not caught:
            failures.append(f"diff regression guard missed: {gname} (expected {exp_code}, got {codes})")

    all_ok = len(failures) == 0
    total_checks = len(scenarios) + len(neg_guards)
    return {
        "schema": DIFF_SCHEMA_VERSION,
        "readonly": True,
        "mode": "diff-all",
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "regressed": not all_ok,
        "outcome": "UNCHANGED" if all_ok else "REGRESSED",
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "checks_passed": total_checks if all_ok else max(0, total_checks - len(failures)),
        "checks_failed": len(failures),
        "scenarios": scenarios,
        "negative_guards": neg_guards,
        "regressions": [],
        "improvements": d_imp["improvements"],
        "failures": failures,
        "warnings": [],
    }


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_safe_bundle_relpath(rel: str, bundle_root: Path) -> bool:
    if not rel or rel.startswith(("/", "\\")) or ".." in Path(rel).parts:
        return False
    try:
        resolved = (bundle_root / rel).resolve()
        root_res = bundle_root.resolve()
        return resolved == root_res or root_res in resolved.parents
    except Exception:
        return False


def export_store_bundle(
    result: Dict[str, Any],
    bundle_dir: Path,
    wave_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Export self-contained tamper-evident pure-LF Store bundle (`nx789j.store.bundle.v1` + `SHA256SUMS.txt`)."""
    bundle_dir.mkdir(parents=True, exist_ok=True)
    _write_pure_lf(bundle_dir / "store_verdict.json", json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    _write_pure_lf(bundle_dir / "store_report.md", render_report_markdown(result))
    _write_pure_lf(bundle_dir / "store_report.html", render_report_html(result))

    core_artifacts = ("store_verdict.json", "store_report.md", "store_report.html")
    artifacts: List[Dict[str, Any]] = []
    for name in sorted(core_artifacts):
        fp = bundle_dir / name
        raw = fp.read_bytes()
        artifacts.append({"path": name, "bytes": len(raw), "sha256": _sha256_bytes(raw)})

    overall_ok = (
        bool(result.get("overall_pass"))
        if "overall_pass" in result
        else (str(result.get("verdict") or "").upper() == "PASS")
    )
    zero_pii = result.get("zero_pii_ok", True) is not False
    readonly = result.get("readonly", True) is not False
    lun5_touched = result.get("lun5_touched", False) is True
    boot_b_intact = result.get("boot_b_intact", True) is not False
    safety_ok = readonly and zero_pii and (not lun5_touched) and boot_b_intact

    manifest: Dict[str, Any] = {
        "schema": BUNDLE_SCHEMA_VERSION,
        "readonly": True,
        "zero_pii_ok": zero_pii,
        "lun5_touched": lun5_touched,
        "boot_b_intact": boot_b_intact,
        "safety_invariants_ok": safety_ok,
        "source_schema": str(result.get("schema") or SCHEMA_VERSION),
        "wave_name": wave_name or str(result.get("mode") or "store"),
        "verdict": "PASS" if overall_ok else "FAIL",
        "overall_pass": overall_ok,
        "checks_passed": int(result.get("checks_passed") or 0),
        "checks_failed": int(result.get("checks_failed") or 0),
        "artifact_count": len(artifacts) + 1,
        "artifacts": artifacts,
    }
    man_text = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    _write_pure_lf(bundle_dir / "bundle_manifest.json", man_text)
    man_bytes = (bundle_dir / "bundle_manifest.json").read_bytes()

    sum_entries = sorted(
        [(a["path"], a["sha256"]) for a in artifacts] + [("bundle_manifest.json", _sha256_bytes(man_bytes))],
        key=lambda x: x[0],
    )
    _write_pure_lf(bundle_dir / "SHA256SUMS.txt", "".join(f"{h}  {p}\n" for p, h in sum_entries))
    return manifest


def verify_store_bundle(
    bundle_dir: Path,
    require_pass: bool = False,
) -> Dict[str, Any]:
    """Strictly read-only 7-check integrity/SHA256/pure-LF/zero-CDN/zero-PII bundle audit (`nx789j.store.bundle_verify.v1`)."""
    checks: List[Dict[str, Any]] = []
    failures: List[str] = []

    def add(name: str, ok: bool, detail: str) -> None:
        checks.append(_make_check(name, ok, detail))
        if not ok:
            failures.append(f"{name}: {detail}")

    req_core = ("store_verdict.json", "store_report.md", "store_report.html", "bundle_manifest.json", "SHA256SUMS.txt")
    man: Dict[str, Any] = {}
    man_ok = False
    missing_core: List[str] = []
    symlink_hits: List[str] = []
    dir_ok = bundle_dir.is_dir() and not bundle_dir.is_symlink()
    if dir_ok:
        for fp in sorted(bundle_dir.rglob("*")):
            if fp.is_symlink():
                symlink_hits.append(fp.relative_to(bundle_dir).as_posix())
        missing_core = [f for f in req_core if not (bundle_dir / f).is_file() or (bundle_dir / f).is_symlink()]
        mp = bundle_dir / "bundle_manifest.json"
        if mp.is_file() and not mp.is_symlink():
            try:
                man = json.loads(mp.read_text(encoding="utf-8"))
                man_ok = (
                    isinstance(man, dict)
                    and man.get("schema") == BUNDLE_SCHEMA_VERSION
                    and man.get("readonly") is True
                    and isinstance(man.get("artifacts"), list)
                    and len(man["artifacts"]) >= 3
                )
            except Exception:
                man_ok = False
    add(
        "bundle_dir_and_manifest_valid",
        dir_ok and man_ok and len(missing_core) == 0 and len(symlink_hits) == 0,
        f"manifest_ok={man_ok} missing_core={missing_core} symlinks={symlink_hits[:3]}",
    )

    sums_errs: List[str] = []
    listed: set[str] = set()
    sp = bundle_dir / "SHA256SUMS.txt"
    if dir_ok and sp.is_file() and not sp.is_symlink():
        lines = [ln for ln in sp.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        if not lines:
            sums_errs.append("EMPTY_SHA256SUMS")
        for ln in lines:
            parts = ln.split("  ", 1)
            if len(parts) != 2 or not re.fullmatch(r"[0-9a-fA-F]{64}", parts[0].strip()):
                sums_errs.append(f"MALFORMED:{ln[:40]}")
                continue
            exp_h, rel = parts[0].strip().lower(), parts[1].strip()
            if not _is_safe_bundle_relpath(rel, bundle_dir):
                sums_errs.append(f"UNSAFE_PATH:{rel}")
                continue
            listed.add(rel)
            fp = bundle_dir / rel
            if not fp.is_file() or fp.is_symlink():
                sums_errs.append(f"MISSING:{rel}")
            elif _sha256_bytes(fp.read_bytes()) != exp_h:
                sums_errs.append(f"SHA256_MISMATCH:{rel}")
    else:
        sums_errs.append("MISSING_SHA256SUMS")

    man_errs: List[str] = []
    if dir_ok and man_ok:
        for art in man.get("artifacts", []):
            if not isinstance(art, dict):
                man_errs.append("BAD_ARTIFACT_ENTRY")
                continue
            rel = str(art.get("path") or "")
            if not _is_safe_bundle_relpath(rel, bundle_dir):
                man_errs.append(f"UNSAFE_PATH:{rel}")
                continue
            fp = bundle_dir / rel
            if not fp.is_file() or fp.is_symlink():
                man_errs.append(f"MISSING:{rel}")
            else:
                raw = fp.read_bytes()
                if len(raw) != int(art.get("bytes") or -1) or _sha256_bytes(raw) != str(art.get("sha256") or "").lower():
                    man_errs.append(f"MISMATCH:{rel}")
    add(
        "sha256sums_and_manifest_verified",
        len(sums_errs) == 0 and len(man_errs) == 0,
        f"sums_errs={sums_errs[:4]} man_errs={man_errs[:4]}",
    )

    untracked: List[str] = []
    if dir_ok and sp.is_file():
        for fp in sorted(bundle_dir.rglob("*")):
            rel = fp.relative_to(bundle_dir).as_posix()
            if fp.is_symlink():
                untracked.append(f"symlink:{rel}")
                continue
            if fp.is_dir():
                untracked.append(f"dir:{rel}")
                continue
            if fp.name == "SHA256SUMS.txt":
                continue
            if rel not in listed:
                untracked.append(rel)
    add(
        "no_untracked_files_in_bundle",
        dir_ok and sp.is_file() and len(untracked) == 0,
        f"untracked={untracked[:5]}",
    )

    cr_files: List[str] = []
    if dir_ok:
        for fp in sorted(bundle_dir.rglob("*")):
            if fp.is_file() and not fp.is_symlink() and fp.suffix.lower() in (".json", ".md", ".html", ".txt", ".csv"):
                if b"\r" in fp.read_bytes():
                    cr_files.append(fp.relative_to(bundle_dir).as_posix())
    add("pure_lf_all_text_artifacts", dir_ok and len(cr_files) == 0, f"cr_files={cr_files[:5]}")

    html_issues: List[str] = []
    hp = bundle_dir / "store_report.html"
    if dir_ok and hp.is_file() and not hp.is_symlink():
        ht = hp.read_text(encoding="utf-8", errors="replace")
        low = ht.lower()
        if not ht.startswith("<!DOCTYPE html>"):
            html_issues.append("missing_doctype")
        if "http://" in low or "https://" in low:
            html_issues.append("external_url")
        if "<script" in low:
            html_issues.append("script_tag")
        if re.search(r"<[^>]*\bon[a-z]+\s*=", low) or "javascript:" in low:
            html_issues.append("inline_handler_or_js_uri")
    else:
        html_issues.append("missing_html")
    add("html_zero_external_urls_and_scripts", len(html_issues) == 0, f"issues={html_issues}")

    v_ok = False
    v_det = "missing"
    v_obj: Dict[str, Any] = {}
    bundle_leaks: List[str] = []
    if dir_ok:
        for fname in ("store_verdict.json", "store_report.md", "store_report.html", "bundle_manifest.json"):
            fp = bundle_dir / fname
            if fp.is_file() and not fp.is_symlink():
                for code in scan_secret_leaks(fp.read_text(encoding="utf-8", errors="replace")):
                    if code not in bundle_leaks:
                        bundle_leaks.append(code)
    vp = bundle_dir / "store_verdict.json"
    if dir_ok and vp.is_file() and not vp.is_symlink():
        try:
            vo = json.loads(vp.read_text(encoding="utf-8"))
            if isinstance(vo, dict):
                v_obj = vo
                v_ok = (
                    str(vo.get("schema") or "").startswith("nx789j.store.")
                    and vo.get("readonly") is True
                    and vo.get("zero_pii_ok") is not False
                    and vo.get("lun5_touched") is not True
                    and vo.get("boot_b_intact") is not False
                    and len(bundle_leaks) == 0
                )
                v_det = (
                    f"schema={vo.get('schema')} readonly={vo.get('readonly')} "
                    f"zero_pii={vo.get('zero_pii_ok')} leaks={bundle_leaks}"
                )
        except Exception as exc:
            v_det = f"invalid_json:{exc}"
    zero_pii_ok = (len(bundle_leaks) == 0) and (v_obj.get("zero_pii_ok", True) is not False)
    add("verdict_json_valid_and_zero_pii", v_ok, v_det)

    man_pass = bool(man.get("overall_pass")) if "overall_pass" in man else (str(man.get("verdict") or "").upper() == "PASS")
    ver_pass = str(v_obj.get("verdict") or "").upper() == "PASS"
    saf_ok = bool(man.get("safety_invariants_ok", False)) if man_ok else False
    gate_ok = saf_ok and ((man_pass and ver_pass) if require_pass else True) if man_ok else False
    add(
        "bundle_verdict_and_safety_gate",
        gate_ok,
        f"safety_ok={saf_ok} manifest_pass={man_pass} verdict_pass={ver_pass} require_pass={require_pass}",
    )

    c_pass = sum(1 for c in checks if c["pass"])
    c_fail = len(checks) - c_pass
    verdict = "PASS" if (c_fail == 0 and zero_pii_ok) else "FAIL"
    return {
        "schema": BUNDLE_VERIFY_SCHEMA_VERSION,
        "readonly": True,
        "mode": "verify-bundle",
        "bundle_dir": str(bundle_dir),
        "verdict": verdict,
        "overall_pass": verdict == "PASS",
        "zero_pii_ok": zero_pii_ok,
        "lun5_touched": False,
        "boot_b_intact": True,
        "checks_passed": c_pass,
        "checks_failed": c_fail,
        "checks": checks,
        "failures": failures,
        "warnings": [],
    }


def _resign_bundle_for_tamper_test(bundle_dir: Path) -> None:
    """Helper used only by offline anti-tamper tests to simulate an attacker re-signing after violating policy."""
    mp = bundle_dir / "bundle_manifest.json"
    man = json.loads(mp.read_text(encoding="utf-8"))
    new_arts: List[Dict[str, Any]] = []
    for art in man["artifacts"]:
        rel = art["path"]
        raw = (bundle_dir / rel).read_bytes()
        new_arts.append({"path": rel, "bytes": len(raw), "sha256": _sha256_bytes(raw)})
    man["artifacts"] = new_arts
    _write_pure_lf(mp, json.dumps(man, indent=2, ensure_ascii=False) + "\n")
    man_bytes = mp.read_bytes()
    sum_entries = sorted(
        [(a["path"], a["sha256"]) for a in new_arts] + [("bundle_manifest.json", _sha256_bytes(man_bytes))],
        key=lambda x: x[0],
    )
    _write_pure_lf(bundle_dir / "SHA256SUMS.txt", "".join(f"{h}  {p}\n" for p, h in sum_entries))


def _run_bundle_all_fixtures() -> Dict[str, Any]:
    """Self-contained CI suite verifying --export-bundle, 7-check --verify-bundle, and 6 anti-tamper guards."""
    scenarios: Dict[str, str] = {}
    neg_guards: Dict[str, str] = {}
    failures: List[str] = []
    passed = 0

    with tempfile.TemporaryDirectory(prefix="store_bundle_ci_") as td:
        tdp = Path(td)

        # Positive 1: healthy single-snapshot bundle (tests zero-URL HTML even when loopback check is rendered!)
        b_healthy = tdp / "bundle_healthy"
        healthy_res = verify_store_snapshot(_base_healthy_snapshot(source="VolumeStore"), mode="offline-healthy-w10")
        export_store_bundle(healthy_res, b_healthy, wave_name="v58-wave10")
        v_h = verify_store_bundle(b_healthy, require_pass=True)
        scenarios["bundle_export_verify_healthy"] = v_h["verdict"]
        passed += v_h["checks_passed"]
        if v_h["verdict"] != "PASS":
            failures.append(f"bundle_export_verify_healthy: {v_h['failures']}")

        # Positive 2: full CI `all` bundle
        b_all = tdp / "bundle_all"
        all_res = run_offline_fixtures("all")
        export_store_bundle(all_res, b_all, wave_name="v58-wave10")
        v_a = verify_store_bundle(b_all, require_pass=True)
        scenarios["bundle_export_verify_all"] = v_a["verdict"]
        passed += v_a["checks_passed"]
        if v_a["verdict"] != "PASS":
            failures.append(f"bundle_export_verify_all: {v_a['failures']}")

        # Positive 3: multi-wave trend bundle (`nx789j.store.trend.v1`)
        b_tr = tdp / "bundle_trend"
        tr_res = _run_trend_all_fixtures()
        export_store_bundle(tr_res, b_tr, wave_name="v58-wave11-trend")
        v_t = verify_store_bundle(b_tr, require_pass=True)
        scenarios["bundle_export_verify_trend"] = v_t["verdict"]
        passed += v_t["checks_passed"]
        if v_t["verdict"] != "PASS":
            failures.append(f"bundle_export_verify_trend: {v_t['failures']}")

        # 6 Negative anti-tamper guards
        def _prep(name: str) -> Path:
            d = tdp / name
            export_store_bundle(healthy_res, d, wave_name=name)
            return d

        # 1. 1-byte tamper without re-signing
        d1 = _prep("neg_1byte")
        vp = d1 / "store_verdict.json"
        b = bytearray(vp.read_bytes())
        b[-2] = ord(" ") if b[-2] != ord(" ") else ord("\n")
        vp.write_bytes(bytes(b))
        r1 = verify_store_bundle(d1, require_pass=True)
        f1 = {c["name"] for c in r1["checks"] if not c["pass"]}
        ok1 = r1["verdict"] == "FAIL" and "sha256sums_and_manifest_verified" in f1
        neg_guards["bundle_neg_1byte_tamper"] = "CAUGHT" if ok1 else "MISSED"
        passed += 1 if ok1 else 0
        if not ok1:
            failures.append(f"bundle_neg_1byte_tamper missed: {f1}")

        # 2. Untracked stray file injected into bundle
        d2 = _prep("neg_untracked")
        (d2 / "injected.txt").write_bytes(b"rogue\n")
        r2 = verify_store_bundle(d2, require_pass=True)
        f2 = {c["name"] for c in r2["checks"] if not c["pass"]}
        ok2 = r2["verdict"] == "FAIL" and "no_untracked_files_in_bundle" in f2
        neg_guards["bundle_neg_untracked_file"] = "CAUGHT" if ok2 else "MISSED"
        passed += 1 if ok2 else 0
        if not ok2:
            failures.append(f"bundle_neg_untracked_file missed: {f2}")

        # 3. Re-signed CRLF injection
        d3 = _prep("neg_crlf")
        md3 = d3 / "store_report.md"
        md3.write_bytes(md3.read_bytes().replace(b"\n", b"\r\n"))
        _resign_bundle_for_tamper_test(d3)
        r3 = verify_store_bundle(d3, require_pass=True)
        f3 = {c["name"] for c in r3["checks"] if not c["pass"]}
        ok3 = r3["verdict"] == "FAIL" and "pure_lf_all_text_artifacts" in f3
        neg_guards["bundle_neg_crlf_resigned"] = "CAUGHT" if ok3 else "MISSED"
        passed += 1 if ok3 else 0
        if not ok3:
            failures.append(f"bundle_neg_crlf_resigned missed: {f3}")

        # 4. Re-signed <script> XSS injection in HTML
        d4 = _prep("neg_script")
        ht4 = d4 / "store_report.html"
        ht4.write_bytes(ht4.read_bytes().replace(b"</body>", b"<script>alert(1)</script></body>"))
        _resign_bundle_for_tamper_test(d4)
        r4 = verify_store_bundle(d4, require_pass=True)
        f4 = {c["name"] for c in r4["checks"] if not c["pass"]}
        ok4 = r4["verdict"] == "FAIL" and "html_zero_external_urls_and_scripts" in f4
        neg_guards["bundle_neg_html_script_resigned"] = "CAUGHT" if ok4 else "MISSED"
        passed += 1 if ok4 else 0
        if not ok4:
            failures.append(f"bundle_neg_html_script_resigned missed: {f4}")

        # 5. Re-signed raw Cookie secret leak in report MD
        d5 = _prep("neg_secret")
        md5 = d5 / "store_report.md"
        md5.write_bytes(md5.read_bytes() + b"\nCookie: mz_at0-123456=FAKERELEASEDSECRETTOKEN9999\n")
        _resign_bundle_for_tamper_test(d5)
        r5 = verify_store_bundle(d5, require_pass=True)
        f5 = {c["name"] for c in r5["checks"] if not c["pass"]}
        ok5 = r5["verdict"] == "FAIL" and r5["zero_pii_ok"] is False and "verdict_json_valid_and_zero_pii" in f5
        neg_guards["bundle_neg_secret_leak_resigned"] = "CAUGHT" if ok5 else "MISSED"
        passed += 1 if ok5 else 0
        if not ok5:
            failures.append(f"bundle_neg_secret_leak_resigned missed: {f5}")

        # 6. FAIL verdict bundle gated with --require-pass
        d6 = tdp / "neg_fail_reqpass"
        fail_res = verify_store_snapshot(_negative_fixtures()["neg_wave6_stage1_401_stage2_2042"][0], mode="offline-fail")
        export_store_bundle(fail_res, d6, wave_name="neg_fail")
        r6 = verify_store_bundle(d6, require_pass=True)
        f6 = {c["name"] for c in r6["checks"] if not c["pass"]}
        ok6 = r6["verdict"] == "FAIL" and "bundle_verdict_and_safety_gate" in f6
        neg_guards["bundle_neg_fail_require_pass"] = "CAUGHT" if ok6 else "MISSED"
        passed += 1 if ok6 else 0
        if not ok6:
            failures.append(f"bundle_neg_fail_require_pass missed: {f6}")

    all_ok = len(failures) == 0
    return {
        "schema": BUNDLE_VERIFY_SCHEMA_VERSION,
        "readonly": True,
        "mode": "bundle-all",
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "checks_passed": passed if all_ok else max(0, passed - len(failures)),
        "checks_failed": len(failures),
        "scenarios": scenarios,
        "negative_guards": neg_guards,
        "failures": failures,
        "warnings": [],
    }


def _parse_trend_arg(spec: str) -> Tuple[str, Path]:
    """Parse `[LABEL=]PATH.json` CLI specification for `--trend`."""
    if "=" in spec:
        lbl, p_str = spec.split("=", 1)
        if lbl.strip() and not Path(spec).is_file():
            return lbl.strip(), Path(p_str.strip())
    p = Path(spec)
    return p.stem, p


def compute_store_trend(
    entries: Sequence[Tuple[str, Dict[str, Any]]],
    mode: str = "trend",
) -> Dict[str, Any]:
    """Chronological multi-wave App Store evolution ledger & regression gate (`nx789j.store.trend.v1`; rc=2 on regression)."""
    if len(entries) < 2:
        raise ValueError(f"CLI_INVALID: --trend requires >= 2 chronological wave snapshots, got {len(entries)}")

    rows: List[Dict[str, Any]] = []
    regressions: List[Dict[str, str]] = []
    improvements: List[Dict[str, str]] = []
    all_zero_pii = True
    all_readonly = True
    any_lun5 = False
    all_boot_b = True
    rank = {"PASS": 2, "WARN": 1, "FAIL": 0}

    def add_reg(code: str, detail: str) -> None:
        regressions.append({"code": code, "detail": detail})

    def add_imp(code: str, detail: str) -> None:
        improvements.append({"code": code, "detail": detail})

    prev_row: Optional[Dict[str, Any]] = None
    for idx, (label, obj) in enumerate(entries):
        tel = obj.get("telemetry") if isinstance(obj.get("telemetry"), dict) else {}
        ver = str(obj.get("verdict") or "FAIL").upper()
        c_pass = int(obj.get("checks_passed") or 0)
        c_fail = int(obj.get("checks_failed") or 0)
        c_tot = max(1, c_pass + c_fail)
        pass_rate = round(100.0 * c_pass / c_tot, 2)

        ro = obj.get("readonly", True) is not False
        zpii = obj.get("zero_pii_ok", True) is not False
        lun5 = obj.get("lun5_touched", False) is True
        boot_b = obj.get("boot_b_intact", True) is not False
        saf_ok = ro and zpii and (not lun5) and boot_b
        if not ro:
            all_readonly = False
        if not zpii:
            all_zero_pii = False
        if lun5:
            any_lun5 = True
        if not boot_b:
            all_boot_b = False

        rewrites = tel.get("rewrites") if isinstance(tel.get("rewrites"), list) else (obj.get("rewrites") or [])
        rw_cnt = len(rewrites) if isinstance(rewrites, list) else 0
        rw_srcs = sorted({str(r.get("src")) for r in rewrites if isinstance(r, dict) and r.get("src")})
        stage_miss_cnt = int(
            tel.get("stage_miss_count", int(tel.get("stage1_misses") or 0) + int(tel.get("stage2_misses") or 0))
            or 0
        )
        fatal_list = tel.get("fatal_errors") if isinstance(tel.get("fatal_errors"), list) else (obj.get("fatal_errors") or [])
        fatal_cnt = len(fatal_list)
        crashes_list = tel.get("crashes") if isinstance(tel.get("crashes"), list) else []
        crash_cnt = len(crashes_list)
        bundles_cnt = int(tel.get("bundles_count") or 0)
        ani_ok = tel.get("anisetted_healthy")

        step_reg = False
        step_imp = False
        if not saf_ok:
            step_reg = True
            add_reg(
                "TREND_SAFETY_BREACH",
                f"wave `{label}` safety breach (readonly={ro} zero_pii={zpii} lun5={lun5} boot_b={boot_b})",
            )

        delta_pass = 0
        if prev_row is not None:
            delta_pass = c_pass - int(prev_row["checks_passed"])
            p_ver = str(prev_row["verdict"])
            p_lbl = str(prev_row["wave"])
            if rank.get(ver, 0) < rank.get(p_ver, 0):
                step_reg = True
                add_reg("TREND_VERDICT_REGRESSION", f"{p_lbl} ({p_ver}) -> {label} ({ver})")
            elif rank.get(ver, 0) > rank.get(p_ver, 0):
                step_imp = True
                add_imp("TREND_VERDICT_RECOVERED", f"{p_lbl} ({p_ver}) -> {label} ({ver})")

            if fatal_cnt > int(prev_row["fatal_errors"]):
                step_reg = True
                add_reg("TREND_NEW_FATAL_STORE_ERROR", f"{p_lbl}->{label}: fatal_errors {prev_row['fatal_errors']} -> {fatal_cnt}")
            elif fatal_cnt < int(prev_row["fatal_errors"]):
                step_imp = True
                add_imp("TREND_FATAL_ERRORS_CLEARED", f"{p_lbl}->{label}: fatal_errors {prev_row['fatal_errors']} -> {fatal_cnt}")

            if crash_cnt > int(prev_row["crashes"]):
                step_reg = True
                add_reg("TREND_NEW_DAEMON_CRASH", f"{p_lbl}->{label}: crashes {prev_row['crashes']} -> {crash_cnt}")

            if int(prev_row["rewrites"]) > 0 and rw_cnt == 0 and ver != "PASS":
                step_reg = True
                add_reg("TREND_GATE1_REWRITE_LOST", f"{p_lbl}->{label}: plaintext IPA rewrites {prev_row['rewrites']} -> 0")
            elif int(prev_row["rewrites"]) == 0 and rw_cnt > 0:
                step_imp = True
                add_imp("TREND_GATE1_REWRITE_RESTORED", f"{p_lbl}->{label}: plaintext IPA rewrites 0 -> {rw_cnt} ({','.join(rw_srcs) or '-'})")

            if prev_row["anisetted_healthy"] is True and ani_ok is False:
                step_reg = True
                add_reg("TREND_ANISETTED_REGRESSION", f"{p_lbl}->{label}: redwood_anisetted regressed healthy -> unhealthy")

            if stage_miss_cnt < int(prev_row["stage_misses"]):
                step_imp = True
                add_imp("TREND_STAGE_MISSES_REDUCED", f"{p_lbl}->{label}: stage_misses {prev_row['stage_misses']} -> {stage_miss_cnt}")

            if c_fail > int(prev_row["checks_failed"]):
                step_reg = True
                add_reg("TREND_CHECKS_REGRESSION", f"{p_lbl}->{label}: checks_failed {prev_row['checks_failed']} -> {c_fail}")
            elif delta_pass > 0:
                step_imp = True
                add_imp("TREND_CHECKS_EXPANDED", f"{p_lbl}->{label}: checks_passed {prev_row['checks_passed']} -> {c_pass}")

            trend_st = "REGRESSED" if step_reg else ("IMPROVED" if step_imp else "STABLE")
        else:
            trend_st = "REGRESSED" if step_reg else "BASELINE"

        row = {
            "index": idx,
            "wave": label,
            "schema": str(obj.get("schema") or SCHEMA_VERSION),
            "verdict": ver,
            "checks_passed": c_pass,
            "checks_failed": c_fail,
            "pass_rate_pct": pass_rate,
            "delta_checks_passed": delta_pass,
            "rewrites": rw_cnt,
            "rewrite_sources": rw_srcs,
            "stage_misses": stage_miss_cnt,
            "fatal_errors": fatal_cnt,
            "crashes": crash_cnt,
            "bundles": bundles_cnt,
            "anisetted_healthy": ani_ok,
            "safety_invariants_ok": saf_ok,
            "trend_status": trend_st,
        }
        rows.append(row)
        prev_row = row

    latest = rows[-1]
    first = rows[0]
    regressed = (len(regressions) > 0) or (latest["verdict"] != "PASS") or (not all_zero_pii) or (not all_readonly) or any_lun5 or (not all_boot_b)
    if latest["verdict"] != "PASS" and not any(r["code"] == "TREND_VERDICT_REGRESSION" for r in regressions):
        add_reg("TREND_LATEST_NOT_PASS", f"latest wave `{latest['wave']}` verdict={latest['verdict']}")
        regressed = True

    outcome = "REGRESSED" if regressed else ("IMPROVED" if improvements else "STABLE")
    verdict = "FAIL" if regressed else "PASS"
    c_pass_total = len(rows) + len(improvements) if not regressed else max(0, len(rows) - len(regressions))
    return {
        "schema": TREND_SCHEMA_VERSION,
        "readonly": all_readonly,
        "mode": mode,
        "verdict": verdict,
        "overall_pass": not regressed,
        "regressed": regressed,
        "outcome": outcome,
        "zero_pii_ok": all_zero_pii,
        "lun5_touched": any_lun5,
        "boot_b_intact": all_boot_b,
        "total_waves": len(rows),
        "net_checks_passed_delta": int(latest["checks_passed"]) - int(first["checks_passed"]),
        "latest_verdict": latest["verdict"],
        "latest_pass_rate_pct": latest["pass_rate_pct"],
        "checks_passed": c_pass_total,
        "checks_failed": len(regressions),
        "rows": rows,
        "regressions": regressions,
        "improvements": improvements,
        "failures": [f"{r['code']}: {r['detail']}" for r in regressions],
        "warnings": [],
    }


def _run_trend_all_fixtures() -> Dict[str, Any]:
    """Deterministic multi-wave Store trend CI suite (3 positive evolutions + 4 negative regression guards)."""
    nfix = _negative_fixtures()
    w6_fail = verify_store_snapshot(nfix["neg_wave6_stage1_401_stage2_2042"][0], mode="v58-wave6")
    w8_fail = verify_store_snapshot(nfix["neg_wave8_5stage_2042_md0"][0], mode="v58-wave8")
    w10_fail = verify_store_snapshot(nfix["neg_wave10_stage6_1004"][0], mode="v58-wave10")
    w8_vol = verify_store_snapshot(_base_healthy_snapshot(source="VolumeStore"), mode="v58-wave8-rc1")
    w9_clone = verify_store_snapshot(_base_healthy_snapshot(source="ClonedAppStoreBuy"), mode="v58-wave9-clone")
    w9_dd = verify_store_snapshot(_base_healthy_snapshot(source="DownloadDispatch"), mode="v58-wave9-final")
    w12_live = verify_store_snapshot(_base_healthy_snapshot(source="V58Wave12LiveGemini"), mode="v58-wave12-live-gemini")

    tr_rec = compute_store_trend([("v58-wave6", w6_fail), ("v58-wave8-rc1", w8_vol), ("v58-wave9-final", w9_dd)], mode="trend-recovery")
    tr_w8_rec = compute_store_trend([("v58-wave8", w8_fail), ("v58-wave9-clone", w9_clone), ("v58-wave9-final", w9_dd)], mode="trend-w8-2042-recovery")
    tr_w10_rec = compute_store_trend([("v58-wave8", w8_fail), ("v58-wave10", w10_fail), ("v58-wave11-clone", w9_clone)], mode="trend-w10-1004-recovery")
    tr_w12_live = compute_store_trend([("v58-wave8", w8_fail), ("v58-wave10", w10_fail), ("v58-wave12-live", w12_live)], mode="trend-w12-live-gemini")
    tr_steady = compute_store_trend([("v58-w8a", w8_vol), ("v58-w9a", w9_clone), ("v58-w11", w9_dd)], mode="trend-steady")

    scenarios = {
        "trend_v58w6_to_w8_recovery": (
            "PASS"
            if (
                tr_rec["verdict"] == "PASS"
                and tr_rec["outcome"] == "IMPROVED"
                and any(i["code"] == "TREND_VERDICT_RECOVERED" for i in tr_rec["improvements"])
                and any(i["code"] == "TREND_GATE1_REWRITE_RESTORED" for i in tr_rec["improvements"])
            )
            else "FAIL"
        ),
        "trend_v58w8_2042_to_w9_recovery": (
            "PASS"
            if (
                tr_w8_rec["verdict"] == "PASS"
                and tr_w8_rec["outcome"] == "IMPROVED"
                and any(i["code"] == "TREND_VERDICT_RECOVERED" for i in tr_w8_rec["improvements"])
                and any(i["code"] == "TREND_STAGE_MISSES_REDUCED" for i in tr_w8_rec["improvements"])
            )
            else "FAIL"
        ),
        "trend_v58w10_1004_to_w11_recovery": (
            "PASS"
            if (
                tr_w10_rec["verdict"] == "PASS"
                and tr_w10_rec["outcome"] == "IMPROVED"
                and any(i["code"] == "TREND_VERDICT_RECOVERED" for i in tr_w10_rec["improvements"])
                and any(i["code"] == "TREND_GATE1_REWRITE_RESTORED" for i in tr_w10_rec["improvements"])
            )
            else "FAIL"
        ),
        "trend_v58w8_w10_w12_live_evolution": (
            "PASS"
            if (
                tr_w12_live["verdict"] == "PASS"
                and tr_w12_live["outcome"] == "IMPROVED"
                and any(i["code"] == "TREND_VERDICT_RECOVERED" for i in tr_w12_live["improvements"])
                and any(i["code"] == "TREND_GATE1_REWRITE_RESTORED" for i in tr_w12_live["improvements"])
                and any(i["code"] == "TREND_STAGE_MISSES_REDUCED" for i in tr_w12_live["improvements"])
            )
            else "FAIL"
        ),
        "trend_3wave_steady_pass": "PASS" if (tr_steady["verdict"] == "PASS" and not tr_steady["regressed"]) else "FAIL",
    }
    failures: List[str] = []
    for k, v in scenarios.items():
        if v != "PASS":
            failures.append(f"trend positive scenario failed: {k}")

    neg_guards: Dict[str, str] = {}
    neg_cases = (
        ("trend_neg_late_secret_leak", verify_store_snapshot(nfix["neg_secret_cookie_leak"][0], mode="leak"), "TREND_SAFETY_BREACH", True),
        ("trend_neg_late_ams505", verify_store_snapshot(nfix["neg_wave6_stage1_401_stage2_2042"][0], mode="ams505"), "TREND_NEW_FATAL_STORE_ERROR", False),
        ("trend_neg_late_installd_crash", verify_store_snapshot(nfix["neg_installd_crash"][0], mode="crash"), "TREND_NEW_DAEMON_CRASH", False),
        ("trend_neg_rewrite_lost", verify_store_snapshot(nfix["neg_dpinfo_not_rewritten"][0], mode="no_rw"), "TREND_GATE1_REWRITE_LOST", False),
    )
    for gname, bad_snap, exp_code, check_pii in neg_cases:
        tr_bad = compute_store_trend([("v58-w8a", w8_vol), ("v58-w9a", w9_dd), (gname, bad_snap)], mode=gname)
        codes = {r["code"] for r in tr_bad["regressions"]}
        caught = tr_bad["regressed"] and tr_bad["verdict"] == "FAIL" and (exp_code in codes)
        if check_pii:
            caught = caught and (tr_bad["zero_pii_ok"] is False)
        neg_guards[gname] = "CAUGHT" if caught else "MISSED"
        if not caught:
            failures.append(f"trend negative guard missed: {gname} (expected {exp_code}, got {codes})")

    all_ok = len(failures) == 0
    total = len(scenarios) + len(neg_guards) + len(tr_rec["rows"])
    return {
        "schema": TREND_SCHEMA_VERSION,
        "readonly": True,
        "mode": "trend-all",
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "regressed": not all_ok,
        "outcome": "IMPROVED" if all_ok else "REGRESSED",
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "total_waves": len(tr_rec["rows"]),
        "net_checks_passed_delta": tr_rec["net_checks_passed_delta"],
        "checks_passed": total if all_ok else max(0, total - len(failures)),
        "checks_failed": len(failures),
        "rows": tr_rec["rows"],
        "scenarios": scenarios,
        "negative_guards": neg_guards,
        "regressions": [],
        "improvements": tr_rec["improvements"],
        "failures": failures,
        "warnings": [],
    }


def run_offline_fixtures(which: str) -> Dict[str, Any]:
    """Run deterministic positive, negative tamper, mock-COM7, series, diff, bundle, trend, and write-refusal CI suite."""
    if which == "healthy":
        return verify_store_snapshot(_base_healthy_snapshot(stage2=False), mode="offline-healthy")
    if which == "stage2-fallback":
        return verify_store_snapshot(_base_healthy_snapshot(stage2=True), mode="offline-stage2-fallback")
    if which == "series-all":
        return _run_series_all_fixtures()
    if which == "diff-all":
        return _run_diff_all_fixtures()
    if which == "bundle-all":
        return _run_bundle_all_fixtures()
    if which == "trend-all":
        return _run_trend_all_fixtures()
    if which == "serial-all":
        pos_s1 = verify_store_serial_log(_base_healthy_snapshot(source="DownloadDispatch")["logs"], mode="serial-clean")
        pos_s2 = verify_store_serial_log(_base_healthy_snapshot(source="VolumeStore")["logs"], mode="serial-volumestore")
        pos_s3 = verify_store_serial_log(_base_healthy_snapshot(source="Redownload")["logs"], mode="serial-redownload")
        pos_s4 = verify_store_serial_log(_base_healthy_snapshot(source="ConfiguratorBuy")["logs"], mode="serial-stage2")
        pos_s5 = verify_store_serial_log(_base_healthy_snapshot(source="ClonedAppStoreBuy")["logs"], mode="serial-cloned-stage6")
        pos_s6 = verify_store_serial_log(_base_healthy_snapshot(source="V58Wave12LiveGemini")["logs"], mode="serial-v58-wave12-live-gemini")
        neg_leak = verify_store_serial_log(
            _base_healthy_snapshot()["logs"] + "\nCookie: mz_at0-99=SECRETTOKENVALUE123456\n",
            mode="serial-neg-leak",
        )
        neg_505 = verify_store_serial_log(
            "redwood_store[appstored]: loaded\nAMSErrorDomain Code=505\n",
            mode="serial-neg-505",
        )
        neg_guards = {
            "serial_neg_secret_leak": "CAUGHT" if (neg_leak["verdict"] == "FAIL" and not neg_leak["zero_pii_ok"]) else "MISSED",
            "serial_neg_ams_505": "CAUGHT" if neg_505["verdict"] == "FAIL" else "MISSED",
        }
        pos_list = (pos_s1, pos_s2, pos_s3, pos_s4, pos_s5, pos_s6)
        all_ok = (
            all(p["verdict"] == "PASS" for p in pos_list)
            and all(v == "CAUGHT" for v in neg_guards.values())
        )
        passed = sum(p["checks_passed"] for p in pos_list) + sum(1 for v in neg_guards.values() if v == "CAUGHT")
        failed = sum(p["checks_failed"] for p in pos_list) + sum(1 for v in neg_guards.values() if v != "CAUGHT")
        return {
            "schema": SERIAL_SCHEMA_VERSION,
            "readonly": True,
            "mode": "serial-all",
            "verdict": "PASS" if all_ok else "FAIL",
            "overall_pass": all_ok,
            "zero_pii_ok": True,
            "lun5_touched": False,
            "boot_b_intact": True,
            "checks_passed": passed,
            "checks_failed": failed,
            "scenarios": {
                "serial_clean": pos_s1["verdict"],
                "serial_volumestore": pos_s2["verdict"],
                "serial_redownload": pos_s3["verdict"],
                "serial_stage2": pos_s4["verdict"],
                "serial_cloned_stage6": pos_s5["verdict"],
                "serial_v58_wave12_live_gemini": pos_s6["verdict"],
            },
            "negative_guards": neg_guards,
            "failures": [] if all_ok else ["serial-all fixture mismatch"],
            "warnings": [],
        }

    # Full suite ("all" or "negative-all")
    profiles: Dict[str, Any] = {}
    failures: List[str] = []
    assertions_total = 0

    if which == "all":
        for pname, src_mode in (
            ("healthy_download_dispatch", "DownloadDispatch"),
            ("healthy_volume_store_stage2", "VolumeStore"),
            ("healthy_redownload_stage3", "Redownload"),
            ("healthy_configurator_fallback", "ConfiguratorBuy"),
            ("healthy_cloned_appstore_stage6", "ClonedAppStoreBuy"),
            ("healthy_v58_wave12_live_gemini", "V58Wave12LiveGemini"),
        ):
            res = verify_store_snapshot(_base_healthy_snapshot(source=src_mode), mode=f"offline-{pname}", strict_app="com.google.gemini")
            profiles[pname] = res["verdict"]
            assertions_total += res["checks_passed"]
            if res["verdict"] != "PASS":
                failures.append(f"{pname}: {res['failures']}")
            if src_mode == "ClonedAppStoreBuy":
                pctx = res["telemetry"].get("path_b_ctx")
                if (
                    not isinstance(pctx, dict)
                    or pctx.get("guid_len") not in (24, 40)
                    or pctx.get("imd") != 1
                    or pctx.get("raw_ck") != 1
                    or pctx.get("bag") != 1
                    or pctx.get("guid_raw") != 25
                    or pctx.get("kb_t") != "data"
                    or pctx.get("win_thin") != "X-Apple-TA-Device,X-Apple-TA-OS-Version"
                ):
                    failures.append(f"healthy_cloned_appstore_stage6 missing expected path_b_ctx: {pctx}")
                else:
                    assertions_total += 1
            elif src_mode == "V58Wave12LiveGemini":
                rws = res["telemetry"].get("rewrites") or []
                if (
                    len(rws) != 1
                    or rws[0].get("src") != "ClonedAppStoreBuy"
                    or rws[0].get("item") != 6477489729
                    or rws[0].get("bytes") != 274547894
                    or rws[0].get("disk") != 411821841
                    or rws[0].get("chunks") != 27
                    or rws[0].get("sinf") != 1072
                ):
                    failures.append(f"healthy_v58_wave12_live_gemini unexpected rewrite telemetry: {rws}")
                else:
                    assertions_total += 1

        # Mock read-only COM7 end-to-end collection test (verifies /redwood/etc/inject.conf primary, /private/var/anisetted.log, [exit=0] strip)
        healthy = _base_healthy_snapshot(stage2=False)
        mock_cmds_seen: List[str] = []

        def mock_runner(cmd: str, _timeout: int) -> Tuple[int, str, str]:
            mock_cmds_seen.append(cmd)
            if "/health" in cmd:
                return 0, json.dumps(healthy["anisetted_health"]) + "\n[exit=0]\n", ""
            if "anisette_url.txt" in cmd:
                return 0, healthy["anisette_url"] + "\n[exit=0]\n", ""
            if "storefront.txt" in cmd:
                return 0, healthy["storefront"] + "\n[exit=0]\n", ""
            if "cat /redwood/etc/inject.conf" in cmd:
                return 0, healthy["inject_conf"] + "\n[exit=0]\n", ""
            if "crash.log" in cmd:
                return 0, "[exit=0]\n", ""
            if "Bundle/Application" in cmd:
                return 0, "\n".join(healthy["containers"]) + "\n[exit=0]\n", ""
            if "ps -ax" in cmd:
                return 0, healthy["ps"] + "\n[exit=0]\n", ""
            if "/private/var/anisetted.log" in cmd:
                return 0, "redwood_anisetted: listening 127.0.0.1:6969\n[exit=0]\n", ""
            if "store_console.log" in cmd:
                return 0, healthy["logs"] + "\n[exit=0]\n", ""
            return 0, "[exit=0]\n", ""

        com7_snap = collect_com7_snapshot("COM7", runner_fn=mock_runner)
        com7_res = verify_store_snapshot(com7_snap, mode="com7-mock-readonly", strict_app="com.google.gemini")
        profiles["com7_mock_readonly"] = com7_res["verdict"]
        assertions_total += com7_res["checks_passed"] + len(mock_cmds_seen)
        if com7_res["verdict"] != "PASS" or len(mock_cmds_seen) != 9:
            failures.append(f"com7_mock_readonly failed (cmds={len(mock_cmds_seen)})")
        if not any("cat /redwood/etc/inject.conf" in c for c in mock_cmds_seen):
            failures.append("com7_mock_readonly did not query primary /redwood/etc/inject.conf")
        if any("cat /etc/inject.conf" in c for c in mock_cmds_seen):
            failures.append("com7_mock_readonly unexpectedly queried fallback /etc/inject.conf when primary succeeded")
        if not any("/private/var/anisetted.log" in c for c in mock_cmds_seen):
            failures.append("com7_mock_readonly did not query primary /private/var/anisetted.log")

        # Secondary mock: verify fallback to /etc/inject.conf when /redwood/etc/inject.conf is empty
        fb_cmds_seen: List[str] = []

        def mock_fallback_runner(cmd: str, _timeout: int) -> Tuple[int, str, str]:
            fb_cmds_seen.append(cmd)
            if "cat /redwood/etc/inject.conf" in cmd:
                return 1, "", "cat: /redwood/etc/inject.conf: No such file or directory"
            if "cat /etc/inject.conf" in cmd:
                return 0, healthy["inject_conf"] + "\n[exit=0]\n", ""
            return mock_runner(cmd, _timeout)

        fb_snap = collect_com7_snapshot("COM7", runner_fn=mock_fallback_runner)
        fb_res = verify_store_snapshot(fb_snap, mode="com7-mock-etc-fallback", strict_app="com.google.gemini")
        profiles["com7_mock_etc_fallback"] = fb_res["verdict"]
        assertions_total += fb_res["checks_passed"]
        if fb_res["verdict"] != "PASS" or "cat /redwood/etc/inject.conf" not in fb_cmds_seen or "cat /etc/inject.conf" not in fb_cmds_seen:
            failures.append(f"com7_mock_etc_fallback failed (cmds={fb_cmds_seen})")

        # Tertiary mock (v58-wave13): verify fallback to appstored Caches redwood_store.log when /private/var/tmp/store_console.log is empty
        w12_live_snap = _base_healthy_snapshot(source="V58Wave12LiveGemini")
        cache_cmds_seen: List[str] = []

        def mock_cache_log_runner(cmd: str, _timeout: int) -> Tuple[int, str, str]:
            cache_cmds_seen.append(cmd)
            if "store_console.log" in cmd:
                return 1, "", "tail: /private/var/tmp/store_console.log: No such file or directory"
            if "com.apple.appstored/redwood_store.log" in cmd:
                return 0, w12_live_snap["logs"] + "\n[exit=0]\n", ""
            return mock_runner(cmd, _timeout)

        cache_snap = collect_com7_snapshot("COM7", runner_fn=mock_cache_log_runner)
        cache_res = verify_store_snapshot(cache_snap, mode="com7-mock-cache-log-fallback", strict_app="com.google.gemini")
        profiles["com7_mock_cache_log_fallback"] = cache_res["verdict"]
        assertions_total += cache_res["checks_passed"]
        if (
            cache_res["verdict"] != "PASS"
            or "tail -n 300 /private/var/tmp/store_console.log" not in cache_cmds_seen
            or "tail -n 300 /private/var/mobile/Library/Caches/com.apple.appstored/redwood_store.log" not in cache_cmds_seen
        ):
            failures.append(f"com7_mock_cache_log_fallback failed (cmds={cache_cmds_seen})")

    neg_guards: Dict[str, str] = {}
    for nname, (nsnap, expected_check) in _negative_fixtures().items():
        nres = verify_store_snapshot(nsnap, mode=f"offline-{nname}")
        failed_names = {c["name"] for c in nres["checks"] if not c["pass"]}
        caught = (nres["verdict"] == "FAIL") and (expected_check in failed_names)
        if "secret" in nname or "signed_url" in nname or "xtoken" in nname or "gs_token" in nname:
            caught = caught and (nres["zero_pii_ok"] is False)
        if nname == "neg_wave8_5stage_2042_md0":
            caught = caught and (nres["zero_pii_ok"] is True) and (nres["telemetry"]["stage_miss_count"] == 5)
        neg_guards[nname] = "CAUGHT" if caught else "MISSED"
        assertions_total += 1
        if not caught:
            failures.append(f"negative guard missed: {nname} (expected {expected_check}, got {failed_names})")

    ro_guard_errors: List[str] = []
    for bad_cmd in FORBIDDEN_COM7_TEST_CMDS:
        try:
            assert_readonly_command(bad_cmd)
            ro_guard_errors.append(f"ALLOWED_FORBIDDEN_CMD: {bad_cmd}")
        except ValueError:
            assertions_total += 1
    for ok_cmd in READONLY_COM7_COMMANDS:
        try:
            assert_readonly_command(ok_cmd)
            assertions_total += 1
        except ValueError as exc:
            ro_guard_errors.append(f"REJECTED_ALLOWED_CMD: {ok_cmd} ({exc})")
    forbidden_pull_paths = ("/etc/passwd", "/dev/sdf", "/private/var/mobile/Library/Caches/appstored.sqlitedb", "../etc/inject.conf")
    for bad_p in forbidden_pull_paths:
        try:
            assert_readonly_pull_path(bad_p)
            ro_guard_errors.append(f"ALLOWED_FORBIDDEN_PULL_PATH: {bad_p}")
        except ValueError:
            assertions_total += 1
    for ok_p in READONLY_PULL_PATHS:
        try:
            assert_readonly_pull_path(ok_p)
            assertions_total += 1
        except ValueError as exc:
            ro_guard_errors.append(f"REJECTED_ALLOWED_PULL_PATH: {ok_p} ({exc})")
    if ro_guard_errors:
        failures.extend(ro_guard_errors)

    all_ok = len(failures) == 0
    return {
        "schema": SCHEMA_VERSION,
        "readonly": True,
        "mode": which,
        "verdict": "PASS" if all_ok else "FAIL",
        "overall_pass": all_ok,
        "zero_pii_ok": True,
        "lun5_touched": False,
        "boot_b_intact": True,
        "checks_passed": assertions_total if all_ok else max(0, assertions_total - len(failures)),
        "checks_failed": len(failures),
        "profiles": profiles,
        "negative_guards": neg_guards,
        "readonly_guard_checks": (
            len(FORBIDDEN_COM7_TEST_CMDS)
            + len(READONLY_COM7_COMMANDS)
            + len(forbidden_pull_paths)
            + len(READONLY_PULL_PATHS)
        ),
        "readonly_guard_errors": ro_guard_errors,
        "failures": failures,
        "warnings": [],
    }


def _render_svg_status_bar(c_pass: int, c_fail: int, verdict: str) -> str:
    total = max(1, c_pass + c_fail)
    pct = int(round((c_pass / total) * 100.0))
    fill_w = int(round(560.0 * c_pass / total))
    color = "#22c55e" if verdict == "PASS" else "#ef4444"
    return (
        '<svg width="600" height="72" viewBox="0 0 600 72" role="img">'
        '<rect x="0" y="0" width="600" height="72" rx="8" fill="#0f172a"/>'
        f'<text x="20" y="26" fill="#e2e8f0" font-family="monospace" font-size="13">'
        f'App Store Download &amp; Install Gates: {c_pass}/{total} PASS ({pct}%) [{html.escape(verdict, quote=True)}]</text>'
        '<rect x="20" y="38" width="560" height="18" rx="4" fill="#1e293b"/>'
        f'<rect x="20" y="38" width="{fill_w}" height="18" rx="4" fill="{color}"/>'
        "</svg>"
    )


def _render_svg_series_timeline(timeline: Sequence[Dict[str, Any]]) -> str:
    """Pure inline dark SVG multi-sample soak chart (Rewrites + RSS/Sessions)."""
    w, h = 640, 170
    pad_l, pad_r, pad_t, pad_b = 46, 20, 26, 28
    plot_w = w - pad_l - pad_r
    plot_h = h - pad_t - pad_b
    n = max(1, len(timeline))
    max_rw = max(1, max(int(t.get("rewrites") or 0) for t in timeline))
    max_md = max(1, max(int(t.get("md_count") or 0) for t in timeline))
    rw_pts: List[str] = []
    md_pts: List[str] = []
    dots: List[str] = []
    for i, t in enumerate(timeline):
        x = pad_l + (plot_w * i / max(1, n - 1)) if n > 1 else (pad_l + plot_w / 2.0)
        y_rw = pad_t + plot_h - (plot_h * int(t.get("rewrites") or 0) / max_rw)
        y_md = pad_t + plot_h - (plot_h * int(t.get("md_count") or 0) / max(max_md, MAX_ANISETTED_MD_CACHE))
        rw_pts.append(f"{x:.1f},{y_rw:.1f}")
        md_pts.append(f"{x:.1f},{y_md:.1f}")
        ok = str(t.get("verdict") or "") == "PASS"
        col = "#22c55e" if ok else "#ef4444"
        dots.append(f'<circle cx="{x:.1f}" cy="{y_rw:.1f}" r="4" fill="{col}"/>')
    return (
        f'<svg width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img">'
        f'<rect x="0" y="0" width="{w}" height="{h}" rx="8" fill="#0f172a"/>'
        f'<text x="16" y="18" fill="#e2e8f0" font-family="monospace" font-size="12">'
        f'Store Retry &amp; Session Soak Timeline ({n} samples | cyan=rewrites, amber=md_count/16)</text>'
        f'<rect x="{pad_l}" y="{pad_t}" width="{plot_w}" height="{plot_h}" fill="#1e293b" rx="4"/>'
        f'<polyline fill="none" stroke="#38bdf8" stroke-width="2" points="{" ".join(rw_pts)}"/>'
        f'<polyline fill="none" stroke="#f59e0b" stroke-width="2" stroke-dasharray="4,3" points="{" ".join(md_pts)}"/>'
        f'{"".join(dots)}'
        f'<text x="{pad_l}" y="{h - 8}" fill="#94a3b8" font-family="monospace" font-size="11">t0</text>'
        f'<text x="{w - pad_r - 24}" y="{h - 8}" fill="#94a3b8" font-family="monospace" font-size="11">t{n - 1}</text>'
        "</svg>"
    )


def _render_svg_trend_chart(rows: Sequence[Dict[str, Any]]) -> str:
    """Pure inline dark SVG multi-wave App Store pass-rate & rewrite/miss trend chart (zero CDN, XSS-safe)."""
    esc = lambda s: html.escape(re.sub(r"(?i)\bhttps?://", "", str(s)), quote=True)
    w, h = 640, 180
    pad_l, pad_r, pad_t, pad_b = 46, 24, 28, 34
    plot_w = w - pad_l - pad_r
    plot_h = h - pad_t - pad_b
    n = max(1, len(rows))
    pts: List[str] = []
    dots: List[str] = []
    labels: List[str] = []
    for i, r in enumerate(rows):
        x = pad_l + (plot_w * i / max(1, n - 1)) if n > 1 else (pad_l + plot_w / 2.0)
        pct = max(0.0, min(100.0, float(r.get("pass_rate_pct") or 0.0)))
        y = pad_t + plot_h - (plot_h * pct / 100.0)
        pts.append(f"{x:.1f},{y:.1f}")
        col = "#22c55e" if str(r.get("verdict") or "") == "PASS" else "#ef4444"
        dots.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4.5" fill="{col}"/>')
        wlbl = str(r.get("wave") or f"w{i}")
        if len(wlbl) > 14:
            wlbl = wlbl[:12] + ".."
        labels.append(
            f'<text x="{x:.1f}" y="{h - 10}" fill="#94a3b8" font-family="monospace" font-size="10" text-anchor="middle">{esc(wlbl)}</text>'
        )
    return (
        f'<svg width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img">'
        f'<rect x="0" y="0" width="{w}" height="{h}" rx="8" fill="#0f172a"/>'
        f'<text x="16" y="18" fill="#e2e8f0" font-family="monospace" font-size="12">'
        f'Multi-Wave App Store Pass Rate Trend ({n} waves | green=PASS, red=FAIL)</text>'
        f'<rect x="{pad_l}" y="{pad_t}" width="{plot_w}" height="{plot_h}" fill="#1e293b" rx="4"/>'
        f'<polyline fill="none" stroke="#38bdf8" stroke-width="2" points="{" ".join(pts)}"/>'
        f'{"".join(dots)}{"".join(labels)}'
        "</svg>"
    )


def render_report_markdown(result: Dict[str, Any]) -> str:
    verdict = str(result.get("verdict") or "UNKNOWN")
    lines = [
        "# NX789J App Store Download & Install Verification Report",
        "",
        f"- **Schema**: `{result.get('schema', SCHEMA_VERSION)}`",
        f"- **Mode**: `{result.get('mode', '-')}`",
        f"- **Verdict**: **{verdict}** (`{result.get('checks_passed', 0)}` PASS / `{result.get('checks_failed', 0)}` FAIL)",
        f"- **Safety Invariants**: `readonly={result.get('readonly')}` | `zero_pii_ok={result.get('zero_pii_ok')}` | `lun5_touched={result.get('lun5_touched')}` | `boot_b_intact={result.get('boot_b_intact')}`",
        "",
    ]
    if result.get("schema") == DIFF_SCHEMA_VERSION and isinstance(result.get("base"), dict):
        b = result["base"]
        c = result["candidate"]
        lines.extend([
            "## Cross-Wave Diff Summary",
            f"- **Outcome**: **{result.get('outcome', '-')}** (`regressed={result.get('regressed')}`)",
            f"- **Base ({b.get('label')})**: `{b.get('verdict')}` ({b.get('checks_passed')}/{b.get('checks_failed')})",
            f"- **Candidate ({c.get('label')})**: `{c.get('verdict')}` ({c.get('checks_passed')}/{c.get('checks_failed')})",
            f"- **Delta**: `checks_passed={result.get('delta_checks_passed', 0):+d}`, `checks_failed={result.get('delta_checks_failed', 0):+d}`",
            "",
        ])
        regs = result.get("regressions") or []
        if regs:
            lines.extend(["### Regressions", "| Code | Detail |", "| --- | --- |"])
            for r in regs:
                lines.append(f"| `{r.get('code')}` | {r.get('detail')} |")
            lines.append("")
        imps = result.get("improvements") or []
        if imps:
            lines.extend(["### Improvements", "| Code | Detail |", "| --- | --- |"])
            for im in imps:
                lines.append(f"| `{im.get('code')}` | {im.get('detail')} |")
            lines.append("")
    trows = result.get("rows")
    if isinstance(trows, list) and trows:
        lines.extend([
            "## Multi-Wave Store Evolution Trend",
            "| # | Wave | Verdict | Pass Rate | Checks (P/F) | Rewrites | Stage Misses | Fatal | Crashes | Trend |",
            "| ---: | --- | :---: | ---: | :---: | ---: | ---: | ---: | ---: | :---: |",
        ])
        for r in trows:
            lines.append(
                f"| {r.get('index')} | `{r.get('wave')}` | **{r.get('verdict')}** | {r.get('pass_rate_pct')}% | "
                f"{r.get('checks_passed')}/{r.get('checks_failed')} | {r.get('rewrites')} | {r.get('stage_misses')} | "
                f"{r.get('fatal_errors')} | {r.get('crashes')} | **{r.get('trend_status')}** |"
            )
        lines.append("")
    tl = result.get("timeline")
    if isinstance(tl, list) and tl:
        lines.extend([
            "## Multi-Sample Timeline",
            "| # | Verdict | Rewrites | Bundles | md_count | prov_sessions | RSS (KB) | Fatal | Crashes |",
            "| ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ])
        for t in tl:
            lines.append(
                f"| {t.get('index')} | **{t.get('verdict')}** | {t.get('rewrites')} | {t.get('bundles')} | "
                f"{t.get('md_count')} | {t.get('prov_sessions')} | {t.get('rss_kb')} | {t.get('fatal_errors')} | {t.get('crashes')} |"
            )
        lines.append("")
    checks = result.get("checks")
    if isinstance(checks, list) and checks:
        lines.extend([
            "## Checks",
            "| Check | Status | Detail |",
            "| --- | :---: | --- |",
        ])
        for c in checks:
            st = "PASS" if c.get("pass") else "FAIL"
            lines.append(f"| `{c.get('name', '-')}` | **{st}** | {c.get('detail', '')} |")
        lines.append("")
    ng = result.get("negative_guards")
    if isinstance(ng, dict) and ng:
        lines.extend([
            "## Negative Tamper Guards",
            "| Guard | Result |",
            "| --- | :---: |",
        ])
        for k, v in ng.items():
            lines.append(f"| `{k}` | **{v}** |")
        lines.append("")
    fails = result.get("failures") or []
    if fails:
        lines.append("## Failures")
        for f in fails:
            lines.append(f"- {f}")
        lines.append("")
    return "\n".join(lines)


def render_report_html(result: Dict[str, Any]) -> str:
    esc = lambda s: html.escape(re.sub(r"(?i)\bhttps?://", "", str(s)), quote=True)
    verdict = str(result.get("verdict") or "FAIL")
    c_pass = int(result.get("checks_passed") or 0)
    c_fail = int(result.get("checks_failed") or 0)
    svg = _render_svg_status_bar(c_pass, c_fail, verdict)
    tl = result.get("timeline")
    tl_svg = f"<div style='margin-top:12px'>{_render_svg_series_timeline(tl)}</div>" if isinstance(tl, list) and tl else ""
    trows = result.get("rows")
    tr_svg = f"<div style='margin-top:12px'>{_render_svg_trend_chart(trows)}</div>" if isinstance(trows, list) and trows else ""
    badge_bg = "#166534" if verdict == "PASS" else "#991b1b"

    rows_html: List[str] = []
    checks = result.get("checks")
    if isinstance(checks, list) and checks:
        for c in checks:
            st = "PASS" if c.get("pass") else "FAIL"
            rows_html.append(
                f"<tr><td><code>{esc(c.get('name', '-'))}</code></td>"
                f"<td><b>{esc(st)}</b></td><td>{esc(c.get('detail', ''))}</td></tr>"
            )
    else:
        for r in (result.get("regressions") or []):
            rows_html.append(f"<tr><td><code>{esc(r.get('code'))}</code></td><td><b>REGRESSED</b></td><td>{esc(r.get('detail'))}</td></tr>")
        for im in (result.get("improvements") or []):
            rows_html.append(f"<tr><td><code>{esc(im.get('code'))}</code></td><td><b>IMPROVED</b></td><td>{esc(im.get('detail'))}</td></tr>")
        for k, v in (result.get("profiles") or {}).items():
            rows_html.append(f"<tr><td><code>{esc(k)}</code></td><td><b>{esc(v)}</b></td><td>positive profile</td></tr>")
        for k, v in (result.get("scenarios") or {}).items():
            rows_html.append(f"<tr><td><code>{esc(k)}</code></td><td><b>{esc(v)}</b></td><td>scenario</td></tr>")
        for k, v in (result.get("negative_guards") or {}).items():
            rows_html.append(f"<tr><td><code>{esc(k)}</code></td><td><b>{esc(v)}</b></td><td>negative tamper guard</td></tr>")

    fail_items = "".join(f"<li>{esc(f)}</li>" for f in (result.get("failures") or []))
    fail_sec = f"<h2>Failures</h2><ul>{fail_items}</ul>" if fail_items else ""

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en"><head><meta charset="utf-8"/>'
        "<title>NX789J App Store Download &amp; Install Audit</title>"
        "<style>"
        "body{font-family:system-ui,sans-serif;background:#020617;color:#e2e8f0;margin:24px;}"
        "h1{margin:0 0 8px 0;font-size:20px;} h2{font-size:16px;margin-top:20px;}"
        ".badge{display:inline-block;padding:4px 10px;border-radius:6px;font-weight:700;color:#fff;}"
        "table{border-collapse:collapse;width:100%;max-width:960px;margin-top:12px;}"
        "th,td{border:1px solid #334155;padding:6px 10px;text-align:left;font-size:13px;}"
        "th{background:#0f172a;} code{color:#93c5fd;}"
        "</style></head><body>"
        "<h1>NX789J App Store Download &amp; Install Verification</h1>"
        f'<p><span class="badge" style="background:{badge_bg}">{esc(verdict)}</span> '
        f"Schema: <code>{esc(result.get('schema', SCHEMA_VERSION))}</code> | "
        f"Mode: <code>{esc(result.get('mode', '-'))}</code> | "
        f"RO: <code>{esc(result.get('readonly'))}</code> | "
        f"Zero-PII: <code>{esc(result.get('zero_pii_ok'))}</code></p>"
        f"<div>{svg}</div>{tl_svg}{tr_svg}"
        "<h2>Verification Matrix</h2>"
        "<table><thead><tr><th>Gate / Guard</th><th>Status</th><th>Detail</th></tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody></table>"
        f"{fail_sec}"
        "</body></html>\n"
    )


def _write_pure_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8"))


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Strictly read-only verifier for NX789J App Store DownloadDispatch + MI HFSX/SINF gates."
    )
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument(
        "--offline-fixture",
        choices=("all", "series-all", "serial-all", "diff-all", "bundle-all", "trend-all", "healthy", "stage2-fallback", "negative-all"),
        metavar="FIXTURE",
        help="Offline CI fixtures: all, series-all, serial-all, diff-all, bundle-all, trend-all, healthy, stage2-fallback, negative-all",
    )
    src.add_argument("--stdin", action="store_true", help="Read JSON or labeled text bundle from stdin")
    src.add_argument("--input", type=Path, help="Read JSON or labeled text bundle from file")
    src.add_argument("--series-file", type=Path, help="Read multi-sample JSON/NDJSON/SAMPLE soak stream from file")
    src.add_argument("--series-stdin", action="store_true", help="Read multi-sample soak stream from stdin")
    src.add_argument("--serial-log", type=Path, help="Audit captured COM6/console boot + Store log file")
    src.add_argument("--serial-stdin", action="store_true", help="Audit COM6/console Store log from stdin")
    src.add_argument("--com7", type=str, help="Collect strictly read-only live telemetry from COM7 port")
    src.add_argument(
        "--compare",
        nargs=2,
        metavar=("BASE_JSON", "CAND_JSON"),
        type=Path,
        help="Cross-wave regression diff gate (nx789j.store.diff.v1; exits 2 on regression)",
    )
    src.add_argument(
        "--trend",
        nargs="+",
        metavar="[LABEL=]WAVE_JSON",
        help="Chronological multi-wave Store evolution trend gate (nx789j.store.trend.v1; exits 2 on regression)",
    )
    src.add_argument(
        "--verify-bundle",
        type=Path,
        default=None,
        help="Strictly read-only 7-check integrity/SHA256/pure-LF/zero-PII audit of a signed Store bundle dir (exits 2 on fail)",
    )
    ap.add_argument("--com7-series", type=int, default=0, help="Collect N read-only samples over --com7 (2..60)")
    ap.add_argument("--interval-ms", type=int, default=500, help="Interval in ms between --com7-series samples")
    ap.add_argument(
        "--com7-retries",
        type=int,
        default=0,
        help=f"Max transient serial-busy/HOTR-timeout retries per --com7 query (0..{MAX_COM7_RETRIES}, default 0)",
    )
    ap.add_argument(
        "--com7-retry-delay-ms",
        type=int,
        default=200,
        help=f"Base backoff delay in ms for --com7-retries ({MIN_COM7_RETRY_DELAY_MS}..{MAX_COM7_RETRY_DELAY_MS}, default 200)",
    )
    ap.add_argument("--hot-py", type=Path, default=None, help="Path to scripts/host/hot.py for --com7")
    ap.add_argument("--timeout-sec", type=int, default=15, help="Per-command timeout in seconds for --com7")
    ap.add_argument("--strict-app", type=str, default=None, help="Require target bundle ID in logs/containers")
    ap.add_argument("--json", action="store_true", help="Output JSON verdict on stdout (default)")
    ap.add_argument("--report-html", type=Path, default=None, help="Write single-file offline HTML report")
    ap.add_argument("--report-md", type=Path, default=None, help="Write Markdown report")
    ap.add_argument("--export-bundle", type=Path, default=None, help="Export self-contained tamper-evident pure-LF signed Store bundle dir")
    ap.add_argument("--require-pass", action="store_true", help="With --verify-bundle, also require bundle verdict PASS")
    ap.add_argument("--wave-name", type=str, default=None, help="Optional wave label for --export-bundle manifest")
    return ap


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = build_arg_parser()
    args = ap.parse_args(argv)
    exit_code = 0

    try:
        validate_com7_retry_args(args.com7_retries, args.com7_retry_delay_ms)
        if args.verify_bundle is not None:
            result = verify_store_bundle(args.verify_bundle, require_pass=args.require_pass)
            exit_code = 0 if result.get("overall_pass") else 2
        elif args.offline_fixture:
            result = run_offline_fixtures(args.offline_fixture)
            exit_code = 0 if result.get("verdict") == "PASS" else 1
        elif args.compare is not None:
            base_p, cand_p = args.compare
            base_obj = json.loads(base_p.read_text(encoding="utf-8"))
            cand_obj = json.loads(cand_p.read_text(encoding="utf-8"))
            result = compare_store_verdicts(base_obj, cand_obj, base_p.name, cand_p.name)
            exit_code = 2 if result.get("regressed") else 0
        elif args.trend is not None:
            t_entries: List[Tuple[str, Dict[str, Any]]] = []
            for spec in args.trend:
                lbl, p = _parse_trend_arg(spec)
                t_entries.append((lbl, json.loads(p.read_text(encoding="utf-8"))))
            result = compute_store_trend(t_entries, mode="trend")
            exit_code = 2 if result.get("regressed") else 0
        elif args.series_file is not None:
            samples = parse_series_stream(args.series_file.read_text(encoding="utf-8", errors="replace"))
            result = verify_store_series(samples, mode="series-file", strict_app=args.strict_app)
            exit_code = 0 if result.get("verdict") == "PASS" else 1
        elif args.series_stdin:
            samples = parse_series_stream(sys.stdin.read())
            result = verify_store_series(samples, mode="series-stdin", strict_app=args.strict_app)
            exit_code = 0 if result.get("verdict") == "PASS" else 1
        elif args.serial_log is not None:
            txt = args.serial_log.read_text(encoding="utf-8", errors="replace")
            result = verify_store_serial_log(txt, mode="serial-log")
            exit_code = 0 if result.get("verdict") == "PASS" else 1
        elif args.serial_stdin:
            txt = sys.stdin.read()
            result = verify_store_serial_log(txt, mode="serial-stdin")
            exit_code = 0 if result.get("verdict") == "PASS" else 1
        elif args.stdin:
            snap = parse_text_bundle(sys.stdin.read())
            result = verify_store_snapshot(snap, mode="stdin", strict_app=args.strict_app)
            exit_code = 0 if result.get("verdict") == "PASS" else 1
        elif args.input is not None:
            snap = parse_text_bundle(args.input.read_text(encoding="utf-8", errors="replace"))
            result = verify_store_snapshot(snap, mode="input-file", strict_app=args.strict_app)
            exit_code = 0 if result.get("verdict") == "PASS" else 1
        elif args.com7:
            retry_stats = _new_com7_retry_stats(args.com7_retries, args.com7_retry_delay_ms)
            if args.com7_series >= 2:
                samples = collect_com7_series(
                    args.com7,
                    count=args.com7_series,
                    interval_ms=args.interval_ms,
                    hot_py=args.hot_py,
                    timeout_sec=args.timeout_sec,
                    retries=args.com7_retries,
                    retry_delay_ms=args.com7_retry_delay_ms,
                    retry_stats=retry_stats,
                )
                result = verify_store_series(samples, mode="live-com7-series", strict_app=args.strict_app)
            else:
                snap = collect_com7_snapshot(
                    args.com7,
                    hot_py=args.hot_py,
                    timeout_sec=args.timeout_sec,
                    retries=args.com7_retries,
                    retry_delay_ms=args.com7_retry_delay_ms,
                    retry_stats=retry_stats,
                )
                result = verify_store_snapshot(snap, mode="live-com7", strict_app=args.strict_app)
            result["com7_retries_used"] = int(retry_stats["retries_used"])
            result["com7_transport"] = retry_stats
            exit_code = 0 if result.get("verdict") == "PASS" else 1
        else:
            return 2
    except Exception as exc:
        err_schema = (
            BUNDLE_VERIFY_SCHEMA_VERSION if args.verify_bundle is not None
            else (
                TREND_SCHEMA_VERSION if args.trend is not None
                else (
                    DIFF_SCHEMA_VERSION if args.compare is not None
                    else (
                        SERIES_SCHEMA_VERSION if (args.series_file or args.series_stdin or args.com7_series >= 2)
                        else (SERIAL_SCHEMA_VERSION if (args.serial_log or args.serial_stdin) else SCHEMA_VERSION)
                    )
                )
            )
        )
        result = {
            "schema": err_schema,
            "readonly": True,
            "mode": "error",
            "verdict": "FAIL",
            "overall_pass": False,
            "zero_pii_ok": True,
            "lun5_touched": False,
            "boot_b_intact": True,
            "checks_passed": 0,
            "checks_failed": 1,
            "failures": [f"verifier_exception: {exc}"],
            "warnings": [],
        }
        exit_code = 2 if str(exc).startswith(("CLI_INVALID:", "READONLY_VIOLATION:")) else 1

    if args.report_html is not None:
        _write_pure_lf(args.report_html, render_report_html(result))
    if args.report_md is not None:
        _write_pure_lf(args.report_md, render_report_markdown(result))
    if args.export_bundle is not None and args.verify_bundle is None:
        export_store_bundle(result, args.export_bundle, wave_name=args.wave_name)

    sys.stdout.write(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
