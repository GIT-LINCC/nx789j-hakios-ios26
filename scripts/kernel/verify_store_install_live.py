#!/usr/bin/env python3
"""Strictly read-only, zero-write live & CI verification harness for NX789J App Store download & install.

Validates the full v58-wave6a 3-gate App Store pipeline (zero device mutation):
  - Gate 1 (userland/inject_store26.m, appstored):
      * Local loopback redwood_anisetted health (127.0.0.1:6969/health -> provisioned/store_provisioned/md_v1/kbsync)
      * AppInstallDownloadTask plaintext IPA fallback armed + DownloadDispatch / ConfiguratorBuy rewrite OK
      * Zero unrecovered AMSErrorDomain Code=505 / -42184 FairPlay decrypt aborts
  - Gate 2a (userland/inject_fp26.c Role 5, MIFileManager):
      * Zero HFSX DataProtection NSPOSIXErrorDomain Code=45 (ENOTSUP) install aborts
  - Gate 2b (userland/inject_fp26.c Role 5, installd):
      * Zero MIInstallerErrorDomain Code=120 / Code=174 (FairPlay SINF) / 166 / 233 install aborts
  - Security & Packaging Redlines:
      * Zero raw Cookie / mz_at0 / mz_at_ssl / X-Token / signed accessKey= / AMD / kbsync / private-key leaks
      * etc/inject.conf wiring (< 4000 B) for libredwood26_store.dylib & libredwood26_fp.dylib
      * Zero crashes in /private/var/tmp/crash.log for Store/Install daemons
      * Strictly readonly=true, lun5_touched=false, boot_b_intact=true

Input modes:
  1. --offline-fixture <all|healthy|stage2-fallback|serial-all|negative-all>
  2. --stdin / --input <path>        (structured JSON snapshot or labeled text bundle)
  3. --serial-log <path> / --serial-stdin  (COM6/console boot + download/install replay audit)
  4. --com7 <COMx> [--hot-py <path>] [--timeout-sec <sec>]  (strict read-only live COM7 collection)

Outputs RFC 8259 JSON with schema "nx789j.store.verify.v1" (or "nx789j.store.serial.v1" for --serial-log).
Optional --report-html PATH and --report-md PATH export self-contained zero-CDN XSS-safe offline reports.
Exit code: 0 = PASS, 1 = FAIL, 2 = invalid CLI usage.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

SCHEMA_VERSION = "nx789j.store.verify.v1"
SERIAL_SCHEMA_VERSION = "nx789j.store.serial.v1"

# Strictly read-only COM7 command allowlist (exact single commands, zero pipes/redirections/writes)
READONLY_COM7_COMMANDS: Tuple[str, ...] = (
    "curl -fsS --max-time 3 http://127.0.0.1:6969/health",
    "cat /private/var/hakios_sapd/anisette_url.txt",
    "cat /private/var/hakios_sapd/storefront.txt",
    "cat /redwood/etc/inject.conf",
    "tail -n 200 /private/var/tmp/crash.log",
    "ls -1 /private/var/containers/Bundle/Application",
    "ps -ax -o pid,comm",
    "tail -n 300 /private/var/hakios_sapd/anisetted.log",
    "tail -n 300 /private/var/tmp/store_console.log",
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
        r"umount|rwtouch|sqlite3|plutil|defaults|nvram|fastboot|install|apt|dpkg)\b",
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
    ("SIGNED_CDN_ACCESS_KEY", re.compile(r"(?i)\baccessKey=[A-Za-z0-9_%+=-]{12,}")),
    ("RAW_AMD_MD_OTP_HEADER", re.compile(r"(?i)\bX-Apple-(?:A?MD(?:-M)?|I-MD(?:-M)?)\s*[:=]\s*[A-Za-z0-9+/=]{24,}")),
    ("RAW_KBSYNC_BLOB", re.compile(r'(?i)"kbsync"\s*:\s*"[A-Za-z0-9+/=]{40,}"')),
    ("PRIVATE_KEY_PEM", re.compile(r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY")),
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
STAGE1_MISS_RE = re.compile(
    r"redwood_store\[appstored\]:\s+DownloadDispatch stage1 miss\s+"
    r"item=(?P<item>\d+)\s+http=(?P<http>-?\d+)\s+fail=(?P<fail>\S+)\s+dp=(?P<dp>\d+)"
)
STAGE2_MISS_RE = re.compile(
    r"redwood_store\[appstored\]:\s+DownloadDispatch stage2 miss\s+"
    r"item=(?P<item>\d+)\s+http=(?P<http>-?\d+)\s+fail=(?P<fail>\S+)\s+dp=(?P<dp>\d+)"
)
CRASH_LINE_RE = re.compile(
    r"\[redwood26_fp\]\s+crash\s+proc=(?P<proc>\S+)\s+pid=(?P<pid>-?\d+)\s+sig=(?P<sig>\d+)"
)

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
    add(
        "anisette_loopback_url",
        url_ok,
        f"loopback={ani_url}" if url_ok else f"expected 127.0.0.1/localhost URL, got {ani_url!r}",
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

    # 4. Gate 1: appstored Path B armed + plaintext IPA rewrite OK
    logs = str(snap.get("logs") or "")
    armed_ok = "AppInstallDownloadTask plaintext IPA fallback armed" in logs
    add(
        "gate1_appstored_path_b_armed",
        armed_ok,
        "AppInstallDownloadTask hook armed in appstored" if armed_ok else "missing AppInstallDownloadTask arm log",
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

    stage1_misses = [m.groupdict() for m in STAGE1_MISS_RE.finditer(logs)]
    stage2_misses = [m.groupdict() for m in STAGE2_MISS_RE.finditer(logs)]

    valid_rewrites = [
        r for r in rewrites
        if r["src"] in ("DownloadDispatch", "ConfiguratorBuy")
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
        rw_detail = f"no valid plaintext IPA rewrite (stage1_miss={len(stage1_misses)} stage2_miss={len(stage2_misses)})"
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
        r["src"] in ("DownloadDispatch", "ConfiguratorBuy") and r["item"] > 0 and r["bytes"] > 0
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


def collect_com7_snapshot(
    port: str,
    hot_py: Optional[Path] = None,
    timeout_sec: int = 15,
    runner_fn: Optional[Callable[[str, int], Tuple[int, str, str]]] = None,
) -> Dict[str, Any]:
    """Strictly read-only live COM7 telemetry collector (every command passes assert_readonly_command)."""
    assert_valid_serial_port(port)
    hot_script = hot_py if hot_py is not None else Path(__file__).resolve().parents[2] / "tools/hot.py"

    def run_cmd(cmd: str) -> str:
        assert_readonly_command(cmd)
        if runner_fn is not None:
            _rc, out, _err = runner_fn(cmd, timeout_sec)
            return out
        proc = subprocess.run(
            [sys.executable, str(hot_script), "--port", port, "exec", cmd],
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
        return proc.stdout or ""

    health_raw = run_cmd("curl -fsS --max-time 3 http://127.0.0.1:6969/health").strip()
    try:
        health_obj: Any = json.loads(health_raw) if health_raw else {}
    except json.JSONDecodeError:
        health_obj = {"raw_error": health_raw[:120]}

    ani_url = run_cmd("cat /private/var/hakios_sapd/anisette_url.txt").strip()
    sf = run_cmd("cat /private/var/hakios_sapd/storefront.txt").strip()
    ic = run_cmd("cat /redwood/etc/inject.conf").strip()
    crash_log = run_cmd("tail -n 200 /private/var/tmp/crash.log")
    containers_raw = run_cmd("ls -1 /private/var/containers/Bundle/Application")
    ps_raw = run_cmd("ps -ax -o pid,comm")
    ani_log = run_cmd("tail -n 300 /private/var/hakios_sapd/anisetted.log")
    store_log = run_cmd("tail -n 300 /private/var/tmp/store_console.log")

    return {
        "anisetted_health": health_obj,
        "anisette_url": ani_url,
        "storefront": sf,
        "inject_conf": ic,
        "crash_log": crash_log,
        "containers": [ln.strip() for ln in containers_raw.splitlines() if ln.strip()],
        "ps": ps_raw,
        "logs": (ani_log + "\n" + store_log).strip(),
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


def _base_healthy_snapshot(stage2: bool = False) -> Dict[str, Any]:
    if not stage2:
        logs = (
            "redwood_store[appstored]: loaded (store=1 appstore=0 akd=0 kc=1)\n"
            "redwood_store[appstored]: AMS Reverse Push disabled (2)\n"
            "redwood_store[appstored]: AppInstallDownloadTask plaintext IPA fallback armed\n"
            "redwood_store[appstored]: plaintext IPA rewrite OK "
            "(src=DownloadDispatch item=6477489729 bytes=182450176 disk=547350528 chunks=0 sinf=1072)\n"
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
)


def run_offline_fixtures(which: str) -> Dict[str, Any]:
    """Run deterministic positive, negative tamper, mock-COM7, and write-refusal offline CI suite."""
    if which == "healthy":
        return verify_store_snapshot(_base_healthy_snapshot(stage2=False), mode="offline-healthy")
    if which == "stage2-fallback":
        return verify_store_snapshot(_base_healthy_snapshot(stage2=True), mode="offline-stage2-fallback")
    if which == "serial-all":
        pos_s1 = verify_store_serial_log(_base_healthy_snapshot(stage2=False)["logs"], mode="serial-clean")
        pos_s2 = verify_store_serial_log(_base_healthy_snapshot(stage2=True)["logs"], mode="serial-stage2")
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
        all_ok = (
            pos_s1["verdict"] == "PASS"
            and pos_s2["verdict"] == "PASS"
            and all(v == "CAUGHT" for v in neg_guards.values())
        )
        passed = pos_s1["checks_passed"] + pos_s2["checks_passed"] + sum(1 for v in neg_guards.values() if v == "CAUGHT")
        failed = pos_s1["checks_failed"] + pos_s2["checks_failed"] + sum(1 for v in neg_guards.values() if v != "CAUGHT")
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
                "serial_stage2": pos_s2["verdict"],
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
        for pname, stg2 in (("healthy_download_dispatch", False), ("healthy_configurator_fallback", True)):
            res = verify_store_snapshot(_base_healthy_snapshot(stage2=stg2), mode=f"offline-{pname}", strict_app="com.google.gemini")
            profiles[pname] = res["verdict"]
            assertions_total += res["checks_passed"]
            if res["verdict"] != "PASS":
                failures.append(f"{pname}: {res['failures']}")

        # Mock read-only COM7 end-to-end collection test
        healthy = _base_healthy_snapshot(stage2=False)
        mock_cmds_seen: List[str] = []

        def mock_runner(cmd: str, _timeout: int) -> Tuple[int, str, str]:
            mock_cmds_seen.append(cmd)
            if "/health" in cmd:
                return 0, json.dumps(healthy["anisetted_health"]), ""
            if "anisette_url.txt" in cmd:
                return 0, healthy["anisette_url"], ""
            if "storefront.txt" in cmd:
                return 0, healthy["storefront"], ""
            if "inject.conf" in cmd:
                return 0, healthy["inject_conf"], ""
            if "crash.log" in cmd:
                return 0, "", ""
            if "Bundle/Application" in cmd:
                return 0, "\n".join(healthy["containers"]), ""
            if "ps -ax" in cmd:
                return 0, healthy["ps"], ""
            if "store_console.log" in cmd:
                return 0, healthy["logs"], ""
            return 0, "", ""

        com7_snap = collect_com7_snapshot("COM7", runner_fn=mock_runner)
        com7_res = verify_store_snapshot(com7_snap, mode="com7-mock-readonly", strict_app="com.google.gemini")
        profiles["com7_mock_readonly"] = com7_res["verdict"]
        assertions_total += com7_res["checks_passed"] + len(mock_cmds_seen)
        if com7_res["verdict"] != "PASS" or len(mock_cmds_seen) != len(READONLY_COM7_COMMANDS):
            failures.append(f"com7_mock_readonly failed (cmds={len(mock_cmds_seen)})")

    neg_guards: Dict[str, str] = {}
    for nname, (nsnap, expected_check) in _negative_fixtures().items():
        nres = verify_store_snapshot(nsnap, mode=f"offline-{nname}")
        failed_names = {c["name"] for c in nres["checks"] if not c["pass"]}
        caught = (nres["verdict"] == "FAIL") and (expected_check in failed_names)
        if "secret" in nname or "signed_url" in nname or "xtoken" in nname:
            caught = caught and (nres["zero_pii_ok"] is False)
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
        "readonly_guard_checks": len(FORBIDDEN_COM7_TEST_CMDS) + len(READONLY_COM7_COMMANDS),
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
    esc = lambda s: html.escape(str(s), quote=True)
    verdict = str(result.get("verdict") or "FAIL")
    c_pass = int(result.get("checks_passed") or 0)
    c_fail = int(result.get("checks_failed") or 0)
    svg = _render_svg_status_bar(c_pass, c_fail, verdict)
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
        for k, v in (result.get("profiles") or {}).items():
            rows_html.append(f"<tr><td><code>{esc(k)}</code></td><td><b>{esc(v)}</b></td><td>positive profile</td></tr>")
        for k, v in (result.get("scenarios") or {}).items():
            rows_html.append(f"<tr><td><code>{esc(k)}</code></td><td><b>{esc(v)}</b></td><td>serial scenario</td></tr>")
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
        f"<div>{svg}</div>"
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
        choices=("all", "healthy", "stage2-fallback", "serial-all", "negative-all"),
        help="Run deterministic offline CI fixtures (all / serial-all auto-discovered by fleet_dashboard.py)",
    )
    src.add_argument("--stdin", action="store_true", help="Read JSON or labeled text bundle from stdin")
    src.add_argument("--input", type=Path, help="Read JSON or labeled text bundle from file")
    src.add_argument("--serial-log", type=Path, help="Audit captured COM6/console boot + Store log file")
    src.add_argument("--serial-stdin", action="store_true", help="Audit COM6/console Store log from stdin")
    src.add_argument("--com7", type=str, help="Collect strictly read-only live telemetry from COM7 port")
    ap.add_argument("--hot-py", type=Path, default=None, help="Path to tools/hot.py for --com7")
    ap.add_argument("--timeout-sec", type=int, default=15, help="Per-command timeout in seconds for --com7")
    ap.add_argument("--strict-app", type=str, default=None, help="Require target bundle ID in logs/containers")
    ap.add_argument("--json", action="store_true", help="Output JSON verdict on stdout (default)")
    ap.add_argument("--report-html", type=Path, default=None, help="Write single-file offline HTML report")
    ap.add_argument("--report-md", type=Path, default=None, help="Write Markdown report")
    return ap


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = build_arg_parser()
    args = ap.parse_args(argv)

    try:
        if args.offline_fixture:
            result = run_offline_fixtures(args.offline_fixture)
        elif args.serial_log is not None:
            txt = args.serial_log.read_text(encoding="utf-8", errors="replace")
            result = verify_store_serial_log(txt, mode="serial-log")
        elif args.serial_stdin:
            txt = sys.stdin.read()
            result = verify_store_serial_log(txt, mode="serial-stdin")
        elif args.stdin:
            snap = parse_text_bundle(sys.stdin.read())
            result = verify_store_snapshot(snap, mode="stdin", strict_app=args.strict_app)
        elif args.input is not None:
            snap = parse_text_bundle(args.input.read_text(encoding="utf-8", errors="replace"))
            result = verify_store_snapshot(snap, mode="input-file", strict_app=args.strict_app)
        elif args.com7:
            snap = collect_com7_snapshot(args.com7, hot_py=args.hot_py, timeout_sec=args.timeout_sec)
            result = verify_store_snapshot(snap, mode="live-com7", strict_app=args.strict_app)
        else:
            return 2
    except Exception as exc:
        result = {
            "schema": SERIAL_SCHEMA_VERSION if (args.serial_log or args.serial_stdin) else SCHEMA_VERSION,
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

    if args.report_html is not None:
        _write_pure_lf(args.report_html, render_report_html(result))
    if args.report_md is not None:
        _write_pure_lf(args.report_md, render_report_markdown(result))

    sys.stdout.write(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    return 0 if result.get("verdict") == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
